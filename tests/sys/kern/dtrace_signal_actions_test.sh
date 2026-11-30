#
# SPDX-License-Identifier: BSD-2-Clause
#
# Copyright (c) 2026 Kory Heard
#
# DTrace's stop() and raise() actions run in probe context, where nothing
# may take a lock or fire another probe.  They used to send their signal
# there with kern_psignal(), which takes the process lock and fires
# proc:::signal-send in tdsendsignal():
#
# - with that probe enabled, the first stop() or raise() ended in
#   "panic: Recursing into dtrace_probe()";
# - from a profile probe or sched:::sleep, the process lock was taken with a
#   spin lock or in a critical section (a WITNESS panic);
# - raise(0) reached tdsendsignal()'s "invalid signal 0" panic.
#
# Now the action records its request in the thread, as on illumos, and the
# thread sends the signal at its next signal check: before it returns to
# user mode, before it sleeps interruptibly (also for a request made on the
# way into the sleep), or as it exits.
#
# The target is the child of dtrace_signal_actions_helper, which starts its
# work when the BEGIN clause sends it SIGUSR1, so every probe is enabled by
# then; the helper reports how the child's wait(2) ended.
#

# signum NAME: the number of signal NAME.  sh(1)'s kill -l takes no name
# argument (kill -l NAME exits with an error, which broke the case list
# before 12d4e036ac3); it lists the names in signal-number order from 1.
signum()
{
	local n=0 s

	for s in $(kill -l); do
		n=$((n + 1))
		[ "$s" = "$1" ] && { echo $n; return; }
	done
}

SIGTERM=$(signum TERM)
SIGSTOP=$(signum STOP)
SIGUSR2=$(signum USR2)

# require_modules MODULE...: skip unless dtrace and the provider modules are
# loaded (the plane refuses a late kldload).
require_modules()
{
	for m in dtrace "$@"; do
		kldstat -q -m "$m" || atf_skip "DEFERRED_GUEST_SETUP: the $m" \
		    "module is not loaded; boot with dtraceall_load=YES"
	done
}

# start_target MODE: start the helper in MODE; leaves the target's pid in
# target.pid.  The FIFO is held open for reading here, so a helper that dies
# before it writes the pid ends the read at once.
start_target()
{
	mkfifo pid.fifo || atf_fail "mkfifo"
	exec 3<> pid.fifo
	{
		"$(atf_get_srcdir)/dtrace_signal_actions_helper" "$1" pid.fifo \
		    > helper.out 2> helper.err ||
		    echo "helper failed: $?" >&3
	} &
	echo $! > helper.pid
	read target <&3
	case "$target" in
	''|*[!0-9]*)
		atf_fail "no target pid: $target $(cat helper.err)" ;;
	esac
	echo "$target" > target.pid
}

# run_dtrace send|nosend CLAUSE: run a destructive D script, with
# proc:::signal-send enabled or not, the target started by BEGIN and CLAUSE;
# $1 is the target, $2 the helper (its parent).  The output is in dtrace.out.
run_dtrace()
{
	if [ "$1" = send ]; then
		send='proc:::signal-send { sends++; }'
	else
		send=
	fi
	cat > actions.d <<EOF2
#pragma D option destructive
#pragma D option quiet

$send

BEGIN
{
	system("kill -USR1 %d", \$1);
}

$2
EOF2
	# dtrace refuses a macro argument that the script does not use.
	args=$(cat target.pid)
	case "$2" in
	*'$2'*) args="$args $(ps -o ppid= -p "$args")" ;;
	esac
	atf_check -s exit:0 -o save:dtrace.out -e ignore \
	    dtrace -s actions.d $args
}

# target_ended "HOW N"...: wait for the helper and check how its targets
# ended, one line each.
target_ended()
{
	wait "$(cat helper.pid)"
	rm -f helper.pid
	printf '%s\n' "$@" > expected.out
	atf_check -o file:expected.out cat helper.out
}

common_head()
{
	atf_set require.user root
	atf_set require.progs dtrace
}

common_cleanup()
{
	[ -f target.pid ] && kill -KILL "$(cat target.pid)" 2> /dev/null
	[ -f helper.pid ] && kill -KILL "$(cat helper.pid)" 2> /dev/null
	return 0
}

atf_test_case stop_in_syscall cleanup
stop_in_syscall_head()
{
	atf_set descr "stop() in a system call with proc:::signal-send enabled"
	common_head
}
stop_in_syscall_body()
{
	require_modules sdt systrace
	start_target getpid
	run_dtrace send \
	    'syscall::getpid:entry /pid == $1/ { stop(); exit(0); }'
	target_ended "stopped $SIGSTOP"
}
stop_in_syscall_cleanup()
{
	common_cleanup
}

atf_test_case stop_in_sleep cleanup
stop_in_sleep_head()
{
	atf_set descr "stop() before an endless interruptible sleep stops the process in the sleep"
	common_head
}
stop_in_sleep_body()
{
	require_modules sdt systrace
	start_target read
	run_dtrace send 'syscall::read:entry /pid == $1/ { stop(); exit(0); }'
	target_ended "stopped $SIGSTOP"
}
stop_in_sleep_cleanup()
{
	common_cleanup
}

atf_test_case stop_in_sched_sleep cleanup
stop_in_sched_sleep_head()
{
	atf_set descr "stop() from sched:::sleep, after the sleep's signal check, stops the process in an endless sleep"
	common_head
}
stop_in_sched_sleep_body()
{
	require_modules sdt systrace
	start_target read
	# armed is read in a predicate before any clause assigns it.
	run_dtrace nosend \
	    'int armed;
	     sched:::sleep /pid == $1 && armed/ { stop(); exit(0); }
	     syscall::read:entry /pid == $1/ { armed = 1; }'
	target_ended "stopped $SIGSTOP"
}
stop_in_sched_sleep_cleanup()
{
	common_cleanup
}

atf_test_case stop_in_sleep_sigcont_eintr cleanup
stop_in_sleep_sigcont_eintr_head()
{
	atf_set descr "a stop() from sched:::sleep ends the sleep: after SIGCONT the read returns EINTR"
	common_head
}
stop_in_sleep_sigcont_eintr_body()
{
	require_modules sdt systrace
	start_target contread
	# The stop the sleep's check posts ends the sleep with EINTR
	# (thread_suspend_check(1)); the thread stops at the user boundary,
	# and after SIGCONT read(2) returns -1 and the child exits 72.
	run_dtrace nosend \
	    'sched:::sleep /pid == $1 && armed/ { armed = 0; stop(); }
	     syscall::read:entry /pid == $1/ { armed = 1; }
	     proc:::exit /pid == $1/ { exit(0); }'
	target_ended "stopped $SIGSTOP" "exited 72"
}
stop_in_sleep_sigcont_eintr_cleanup()
{
	common_cleanup
}

atf_test_case stop_in_interrupt cleanup
stop_in_interrupt_head()
{
	atf_set descr "stop() from the clock interrupt while the process spins in user mode"
	common_head
}
stop_in_interrupt_body()
{
	require_modules sdt profile
	start_target spin
	run_dtrace send 'profile-997 /pid == $1/ { stop(); exit(0); }'
	target_ended "stopped $SIGSTOP"
}
stop_in_interrupt_cleanup()
{
	common_cleanup
}

atf_test_case stop_in_interrupt_nosend cleanup
stop_in_interrupt_nosend_head()
{
	atf_set descr "stop() from the clock interrupt without proc:::signal-send"
	common_head
}
stop_in_interrupt_nosend_body()
{
	require_modules profile
	start_target spin
	run_dtrace nosend 'profile-997 /pid == $1/ { stop(); exit(0); }'
	target_ended "stopped $SIGSTOP"
}
stop_in_interrupt_nosend_cleanup()
{
	common_cleanup
}

atf_test_case stop_on_second_thread cleanup
stop_on_second_thread_head()
{
	atf_set descr "stop() on the second thread of a process stops the whole process"
	common_head
}
stop_on_second_thread_body()
{
	require_modules sdt systrace
	start_target thread
	run_dtrace send \
	    'syscall::getpid:entry /pid == $1/ { stop(); exit(0); }'
	target_ended "stopped $SIGSTOP"
}
stop_on_second_thread_cleanup()
{
	common_cleanup
}

atf_test_case stop_at_exit cleanup
stop_at_exit_head()
{
	atf_set descr "stop() at _exit(2) entry stops the process before it exits"
	common_head
}
stop_at_exit_body()
{
	require_modules systrace
	start_target exit
	# systrace names system call 1 as syscalls.master does: _exit.
	run_dtrace nosend \
	    'syscall::_exit:entry /pid == $1/ { stop(); exit(0); }'
	target_ended "stopped $SIGSTOP"
}
stop_at_exit_cleanup()
{
	common_cleanup
}

atf_test_case stop_not_rearmed cleanup
stop_not_rearmed_head()
{
	atf_set descr "a stop() made by the SIGSTOP of stop() does not stop the process again after SIGCONT"
	common_head
}
stop_not_rearmed_body()
{
	require_modules sdt systrace
	start_target cont
	run_dtrace nosend \
	    'syscall::getpid:entry /pid == $1 && !armed/ { armed = 1; stop(); }
	     proc:::signal-send /args[1]->p_pid == $1 && args[2] == SIGSTOP/
	     { stop(); }
	     proc:::signal-send /args[1]->p_pid == $1 && args[2] == SIGCONT/
	     { exit(0); }'
	target_ended "stopped $SIGSTOP" "exited 0"
}
stop_not_rearmed_cleanup()
{
	common_cleanup
}

atf_test_case exit_stop_not_inherited cleanup
exit_stop_not_inherited_head()
{
	atf_set descr "a stop() made after exit(2) has sent its signals does not reach the next process"
	common_head
}
exit_stop_not_inherited_body()
{
	require_modules sdt
	start_target recycle
	run_dtrace nosend \
	    'proc:::exit /pid == $1/
	     { stop(); first = (uintptr_t)curthread->td_proc; }
	     proc:::create /args[1]->p_pid == $2 && first != 0/
	     { printf("%s\n", arg0 == first ? "same_proc" : "other_proc");
	       exit(0); }'
	target_ended "exited 0" "exited 0"
	grep -q same_proc dtrace.out || atf_skip "DEFERRED_GUEST_SETUP: the" \
	    "next fork did not get the exited process back from UMA"
}
exit_stop_not_inherited_cleanup()
{
	common_cleanup
}

atf_test_case raise_in_syscall cleanup
raise_in_syscall_head()
{
	atf_set descr "raise() in a system call with proc:::signal-send enabled"
	common_head
}
raise_in_syscall_body()
{
	require_modules sdt systrace
	start_target getpid
	run_dtrace send \
	    'syscall::getpid:entry /pid == $1/ { raise(SIGUSR2); exit(0); }'
	target_ended "signaled $SIGUSR2"
}
raise_in_syscall_cleanup()
{
	common_cleanup
}

atf_test_case raise_in_sleep cleanup
raise_in_sleep_head()
{
	atf_set descr "raise() before an endless interruptible sleep ends the sleep"
	common_head
}
raise_in_sleep_body()
{
	require_modules sdt systrace
	start_target read
	run_dtrace send \
	    'syscall::read:entry /pid == $1/ { raise(SIGUSR2); exit(0); }'
	target_ended "signaled $SIGUSR2"
}
raise_in_sleep_cleanup()
{
	common_cleanup
}

atf_test_case raise_at_thread_exit cleanup
raise_at_thread_exit_head()
{
	atf_set descr "raise() at thr_exit(2) entry of a second thread reaches the process"
	common_head
}
raise_at_thread_exit_body()
{
	require_modules sdt systrace
	start_target threxit
	# The join returns at thr_exit(2)'s wakeup, before kern_thr_exit()
	# sends the request, and a signal still pending at _exit(2) is not
	# delivered.  So the main thread blocks SIGUSR2 and unblocks it only
	# at the SIGUSR1 sent here once the thread is gone: proc:::lwp-exit
	# fires after tdsigcleanup() has left the signal to the process.
	run_dtrace nosend \
	    'syscall::thr_exit:entry /pid == $1/ { raise(SIGUSR2); }
	     proc:::lwp-exit /pid == $1 && !sent/
	     { sent = 1; system("kill -USR1 %d", $1); }
	     proc:::exit /pid == $1/ { exit(0); }'
	target_ended "signaled $SIGUSR2"
}
raise_at_thread_exit_cleanup()
{
	common_cleanup
}

atf_test_case raise_in_copy_file_range cleanup
raise_in_copy_file_range_head()
{
	atf_set descr "raise() at copy_file_range(2) entry is sent from sig_intr() in the copy loop"
	common_head
}
raise_in_copy_file_range_body()
{
	require_modules sdt systrace fbt
	start_target copy
	# Record the sender at tdsendsignal(): the compiler may inline
	# kern_psignal() into its callers, and an inlined call fires no fbt
	# probe.
	run_dtrace nosend \
	    'syscall::copy_file_range:entry /pid == $1 && !raised/
	     { raised = 1; raise(SIGUSR2); }
	     fbt::vn_generic_copy_file_range:entry /pid == $1/ { generic = 1; }
	     fbt::tdsendsignal:entry /pid == $1 && arg2 == SIGUSR2/ { stack(); }
	     proc:::exit /pid == $1/ { printf("generic %d\n", generic); exit(0); }'
	target_ended "signaled $SIGUSR2"
	grep -q "generic 1" dtrace.out || atf_skip "DEFERRED_GUEST_SETUP: the" \
	    "work directory's file system has its own copy_file_range"
	# The request was sent where the copy checks for signals.
	grep -q "sig_intr+" dtrace.out ||
	    atf_fail "SIGUSR2 not sent from sig_intr(): $(cat dtrace.out)"
}
raise_in_copy_file_range_cleanup()
{
	common_cleanup
}

atf_test_case raise_zero cleanup
raise_zero_head()
{
	atf_set descr "raise(0) sends nothing"
	common_head
}
raise_zero_body()
{
	require_modules sdt systrace
	start_target getpid
	run_dtrace send \
	    'syscall::getpid:entry /pid == $1/ { raise(0); exit(0); }'
	# The target is still running: the first signal it gets is ours.
	kill -TERM "$(cat target.pid)" || atf_fail "the target is gone"
	target_ended "signaled $SIGTERM"
}
raise_zero_cleanup()
{
	common_cleanup
}

atf_init_test_cases()
{
	atf_add_test_case stop_in_syscall
	atf_add_test_case stop_in_sleep
	atf_add_test_case stop_in_sched_sleep
	atf_add_test_case stop_in_sleep_sigcont_eintr
	atf_add_test_case stop_in_interrupt
	atf_add_test_case stop_in_interrupt_nosend
	atf_add_test_case stop_on_second_thread
	atf_add_test_case stop_at_exit
	atf_add_test_case stop_not_rearmed
	atf_add_test_case exit_stop_not_inherited
	atf_add_test_case raise_in_syscall
	atf_add_test_case raise_in_sleep
	atf_add_test_case raise_at_thread_exit
	atf_add_test_case raise_in_copy_file_range
	atf_add_test_case raise_zero
}
