#
# SPDX-License-Identifier: BSD-2-Clause
#
# Copyright (c) 2026 Kory Heard
#
# DTrace's stop() and raise() actions run in probe context, where nothing
# may take a lock or fire another probe.  They used to send their signal
# there with kern_psignal(), which takes the process lock and fires the
# proc:::signal-send probe in tdsendsignal(): with that probe enabled, the
# first stop() or raise() ended in
#
#	panic: Recursing into dtrace_probe().
#
# and raise(0) reached tdsendsignal()'s "invalid signal 0" panic.  Now the
# action records its request in the thread, as on illumos, and the signal is
# sent where the thread next checks for signals: before it returns to user
# mode or goes to sleep interruptibly.
#
# Every case enables proc:::signal-send.  The target is the child of
# dtrace_signal_actions_helper, which starts its work when the BEGIN clause
# sends it SIGUSR1, so every probe is enabled by then; the helper reports how
# the child's wait(2) ended.  The cases cover an action in a system call that
# returns at once, on the way into a sleep that never ends by itself (the
# request must be acted on there, not after the sleep), from the clock
# interrupt while the target spins in user mode, and on a second thread of
# the target.
#

SIGTERM=15
SIGSTOP=17
SIGUSR2=31

# start_target MODE: start the helper in MODE; leaves the helper's pid in
# helper.pid and the target's in target.pid.
start_target()
{
	mkfifo pid.fifo || atf_fail "mkfifo"
	"$(atf_get_srcdir)/dtrace_signal_actions_helper" "$1" pid.fifo \
	    > helper.out 2> helper.err &
	echo $! > helper.pid
	read target < pid.fifo
	[ -n "$target" ] || atf_fail "no target pid: $(cat helper.err)"
	echo "$target" > target.pid
}

# run_dtrace CLAUSE: run a destructive D script with proc:::signal-send
# enabled, the target started by BEGIN and CLAUSE, which ends with exit(0).
run_dtrace()
{
	cat > actions.d <<EOF
#pragma D option destructive
#pragma D option quiet

proc:::signal-send
{
	sends++;
}

BEGIN
{
	system("kill -USR1 %d", \$1);
}

$1
EOF
	atf_check -s exit:0 -o ignore -e ignore \
	    dtrace -s actions.d "$(cat target.pid)"
}

# target_ended "HOW N": wait for the helper and check how its target ended.
target_ended()
{
	wait "$(cat helper.pid)"
	rm -f helper.pid
	atf_check_equal "$1" "$(cat helper.out)"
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
	start_target getpid
	run_dtrace 'syscall::getpid:entry /pid == $1/ { stop(); exit(0); }'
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
	start_target read
	run_dtrace 'syscall::read:entry /pid == $1/ { stop(); exit(0); }'
	target_ended "stopped $SIGSTOP"
}
stop_in_sleep_cleanup()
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
	start_target spin
	run_dtrace 'profile-997 /pid == $1/ { stop(); exit(0); }'
	target_ended "stopped $SIGSTOP"
}
stop_in_interrupt_cleanup()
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
	start_target thread
	run_dtrace 'syscall::getpid:entry /pid == $1/ { stop(); exit(0); }'
	target_ended "stopped $SIGSTOP"
}
stop_on_second_thread_cleanup()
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
	start_target getpid
	run_dtrace 'syscall::getpid:entry /pid == $1/ { raise(SIGUSR2); exit(0); }'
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
	start_target read
	run_dtrace 'syscall::read:entry /pid == $1/ { raise(SIGUSR2); exit(0); }'
	target_ended "signaled $SIGUSR2"
}
raise_in_sleep_cleanup()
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
	start_target getpid
	run_dtrace 'syscall::getpid:entry /pid == $1/ { raise(0); exit(0); }'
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
	atf_add_test_case stop_in_interrupt
	atf_add_test_case stop_on_second_thread
	atf_add_test_case raise_in_syscall
	atf_add_test_case raise_in_sleep
	atf_add_test_case raise_zero
}
