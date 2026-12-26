# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Kory Heard
#
# The wake cases build linux_signalfd_wake.c and run one of its subtests.  No
# case sets a timeout: no subtest waits on anything but its own events.
#
# The mask cases replace the mask of a signalfd so that it takes in a signal
# already pending; ptrace_requeue has a native debugger (linux_signalfd_ptrace.c)
# hand a signal back after the tracee blocked it.  Both must wake waiters.
#
# The order cases check, with DTrace, the two orders that the wakeups rest on:
#
# hook_order: the process_signal handler that wakes signalfd waiters runs with
#   the signal in the pending set.  A kqueue registration tests that set
#   without the process lock, so a handler that ran earlier could activate it,
#   have it test the old set and be deactivated with the signal unreported.
# poll_record_order: linux_signalfd_poll() records the poller under the
#   process lock it tested the pending set with.  A signal sent between a test
#   and a record made without it would find nobody to wake.
# read_unblocked_order: a pending signal of the mask that interrupts a
#   blocked read in a thread where it is unblocked with a handler is
#   returned by the read, as on Linux, not given up to the handler.  The D
#   clause raises the signal in the reader once it is asleep in the read.
#
# Losing a wakeup takes a race; a wrong order shows on every run.
#
# signalfd_wake_head DESCR [PROG]: kyua refuses a property that is set twice.
signalfd_wake_head()
{
	atf_set "descr" "$1"
	atf_set "require.arch" "amd64"
	atf_set "require.progs" "clang ld.lld${2:+ $2}"
	atf_set "require.kmods" "linux64"
}
signalfd_wake_build()
{
	atf_check -s exit:0 -o empty -e empty clang --target=x86_64-linux-gnu \
	    -fuse-ld=lld -nostdlib -static -fno-stack-protector -fno-builtin \
	    -O2 -Wall -Wextra -Werror -o signalfd_wake \
	    "$(atf_get_srcdir)/linux_signalfd_wake.c"
}
signalfd_wake_run()
{
	signalfd_wake_build
	./signalfd_wake "$1" 2>stderr.txt; rc=$?
	cat stderr.txt >&2
	[ $rc -eq 0 ] || atf_fail "$1: exit status $rc"
}
atf_test_case ready_after_create
ready_after_create_head() { signalfd_wake_head "Linux signalfd reports a signal sent right after it was created"; }
ready_after_create_body() { signalfd_wake_run ready_after_create; }
atf_test_case wake_epoll
wake_epoll_head() { signalfd_wake_head "A signal activates an epoll registration made on a Linux signalfd before it"; }
wake_epoll_body() { signalfd_wake_run wake_epoll; }
atf_test_case wake_epoll_after_close
wake_epoll_after_close_head() { signalfd_wake_head "Closing one Linux signalfd keeps the epoll wakeups of another"; }
wake_epoll_after_close_body() { signalfd_wake_run wake_epoll_after_close; }
atf_test_case wake_poll
wake_poll_head() { signalfd_wake_head "A signal wakes a thread asleep in poll on a Linux signalfd"; }
wake_poll_body() { signalfd_wake_run wake_poll; }
atf_test_case mask_epoll
mask_epoll_head() { signalfd_wake_head "Replacing a Linux signalfd's mask to take in a pending signal activates its epoll registration"; }
mask_epoll_body() { signalfd_wake_run mask_epoll; }
atf_test_case mask_poll
mask_poll_head() { signalfd_wake_head "Replacing a Linux signalfd's mask to take in a pending signal wakes a thread asleep in poll on it"; }
mask_poll_body() { signalfd_wake_run mask_poll; }
atf_test_case mask_read
mask_read_head() { signalfd_wake_head "A blocked read of a Linux signalfd follows a replacement of its mask"; }
mask_read_body() { signalfd_wake_run mask_read; }
atf_test_case ptrace_requeue
ptrace_requeue_head()
{
	signalfd_wake_head "A signal a debugger hands back after the tracee blocked it activates a Linux signalfd's epoll registration" cc
	atf_set "require.user" "root"
}
ptrace_requeue_body()
{
	# linux_signalfd_ptrace.c is the native debugger; its comment has the
	# steps.  Every wait in it ends on a stop, an exit or a byte.
	signalfd_wake_build
	atf_check -s exit:0 -o empty -e empty cc -O2 -Wall -Werror \
	    -o signalfd_ptrace "$(atf_get_srcdir)/linux_signalfd_ptrace.c"
	./signalfd_ptrace ./signalfd_wake 2>stderr.txt; rc=$?
	cat stderr.txt >&2
	[ $rc -eq 0 ] || atf_fail "ptrace_requeue: exit status $rc"
}
# signalfd_order_run SUBTEST LINE CLAUSES: run SUBTEST with the D CLAUSES
# enabled; everything that they print must be LINE, at least once.
signalfd_order_head()
{
	signalfd_wake_head "$1" dtrace
	atf_set "require.user" "root"
}
signalfd_order_run()
{
	for m in dtrace fbt sdt; do
		kldstat -q -m $m || atf_skip "DEFERRED_GUEST_SETUP: the $m" \
		    "module is not loaded; boot with dtraceall_load=YES"
	done
	signalfd_wake_build
	mkfifo go.fifo || atf_fail "mkfifo"
	exec 3<>go.fifo
	# The program starts once BEGIN has run, so with every probe enabled.
	# DTrace ends with this shell, whatever the program did.
	{
		read go <&3
		[ "$go" = enabled ] || exit 0
		./signalfd_wake "$1" 2>stderr.txt
		echo $? >status
	} &
	runner=$!
	cat >order.d <<EOF2
#pragma D option destructive
#pragma D option quiet

BEGIN
{
	system("echo enabled >go.fifo");
}

$3

proc:::exit
/pid == \$1/
{
	exit(0);
}
EOF2
	dtrace -s order.d $runner >order.out 2>dtrace.err; rc=$?
	# Ends the runner if dtrace failed before BEGIN.
	echo failed >&3
	wait $runner
	cat dtrace.err >&2
	[ $rc -eq 0 ] || atf_fail "dtrace: exit status $rc"
	cat stderr.txt >&2
	atf_check -o inline:"0\n" cat status
	# dtrace ends its output with an empty line even when quiet.
	sed '/^$/d' order.out | sort -u >order.lines
	# Its own one-line reason, so that a wrong order is told apart from a
	# failure of the steps above.
	[ "$(cat order.lines)" = "$2" ] ||
	    atf_fail "order: got '$(tr '\n' ';' <order.lines)' want '$2'"
}
atf_test_case hook_order
hook_order_head() { signalfd_order_head "The signalfd wakeup hook runs with the signal queued"; }
hook_order_body()
{
	# tdsendsignal() queues the signal with sigqueue_add() and calls the
	# hook directly, in the sending thread, so a thread-local flag set
	# when sigqueue_add() succeeds tells whether the hook runs after it.
	# The earlier clause read p_sigqueue.sq_signals.__bits[0] and dtrace
	# exited 1 in guests; the cause, a libdtrace typing refusal, is
	# unconfirmed: 5bsd-issues/2026-12-23-libdtrace-typing-refuses-member-array-index.md.
	signalfd_order_run wake_epoll "hook: signal queued" '
fbt:kernel:sigqueue_add:entry
/execname == "signalfd_wake" && (int)arg1 == SIGUSR1/
{
	self->adding = 1;
}

fbt:kernel:sigqueue_add:return
/self->adding/
{
	self->adding = 0;
	self->queued = arg1 == 0;
}

fbt:linux64:linux_signalfd_signal:entry
/execname == "signalfd_wake" && (int)arg2 == SIGUSR1/
{
	printf("hook: signal %s\n", self->queued ? "queued" : "not queued");
	self->queued = 0;
}'
}
atf_test_case poll_record_order
poll_record_order_head() { signalfd_order_head "poll on a Linux signalfd records the poller under the process lock"; }
poll_record_order_body()
{
	# ready_after_create polls once with nothing pending.  The low three
	# bits of mtx_lock are flags (MTX_FLAGMASK).
	signalfd_order_run ready_after_create "record: process lock held" '
fbt:linux64:linux_signalfd_poll:entry
/execname == "signalfd_wake"/
{
	self->inpoll = 1;
}

fbt:kernel:selrecord:entry
/self->inpoll/
{
	this->owner = curthread->td_proc->p_mtx.mtx_lock & ~0x7UL;
	printf("record: process lock %s\n",
	    this->owner == (uintptr_t)curthread ? "held" : "not held");
}

fbt:linux64:linux_signalfd_poll:return
/self->inpoll/
{
	self->inpoll = 0;
}'
}
atf_test_case read_unblocked_order
read_unblocked_order_head() { signalfd_order_head "A blocked Linux signalfd read returns a signal of its mask that interrupts it"; }
read_unblocked_order_body()
{
	# raise() posts the signal to the sleeping reader at its next signal
	# check (the sleep queue checks again), once: the read must then take
	# it.  The read sleeps only in "lsfread".  "sigwait" is the sleep of
	# kern_sigtimedwait(), where the signal is waited for and taken
	# whatever the read does next: a read that sleeps there first (the
	# zero-timeout take of the branch's first version, or the kernel
	# before the branch) passes the program and fails the order line.
	signalfd_order_run read_unblocked "raise: reader asleep in lsfread" '
int raised;

sched:::sleep
/execname == "signalfd_wake" && !raised &&
    (stringof(curthread->td_wmesg) == "lsfread" ||
    stringof(curthread->td_wmesg) == "sigwait")/
{
	raised = 1;
	raise(SIGUSR1);
	printf("raise: reader asleep in %s\n", stringof(curthread->td_wmesg));
}'
}
atf_init_test_cases()
{
	atf_add_test_case ready_after_create
	atf_add_test_case wake_epoll
	atf_add_test_case wake_epoll_after_close
	atf_add_test_case wake_poll
	atf_add_test_case mask_epoll
	atf_add_test_case mask_poll
	atf_add_test_case mask_read
	atf_add_test_case ptrace_requeue
	atf_add_test_case hook_order
	atf_add_test_case poll_record_order
	atf_add_test_case read_unblocked_order
}
