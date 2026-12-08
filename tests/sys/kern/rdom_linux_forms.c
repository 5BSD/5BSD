/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard <koryheard@icloud.com> */
/*
 * P6 of the rdom(4) slice E0b pins (design rdom-e0b-membership.md, section
 * 9.1): the Linux64 process-creation, reaping and exit forms that E0b edits
 * underneath (do_fork, proc_reap, exit).  One static freestanding binary; the
 * mode is argv[1]: fork, clone, vfork, clone_vm, clone_thread, exit_group,
 * wait4, waitid.  Exit status 0 = the mode's checks held; otherwise the
 * failed check number.  Built and run by rdom_linux_pins_test.sh.
 *
 * "vfork" is the CLONE_VM|CLONE_VFORK clone on a fresh stack: a raw vfork
 * syscall returns into a frame the parent shares, which a freestanding helper
 * cannot do safely (glibc's wrapper pops the return address first).
 */
#include "linux_test.h"

static int shared_flag;
static long thread_pid, thread_tid;

static int
f_fork(void *arg)
{
	long ppid;

	ppid = (long)arg;
	return (sys0(SYS_getppid) == ppid ? 11 : 12);
}

static int
f_flag(void *arg)
{

	(void)arg;
	shared_flag = 21;
	return (13);
}

static int
f_vm(void *arg)
{

	(void)arg;
	shared_flag = 31;
	return (17);
}

static int
f_thread(void *arg)
{

	(void)arg;
	thread_pid = sys0(SYS_getpid);
	thread_tid = sys0(SYS_gettid);
	return (0);
}

static int
f_group_exit(void *arg)
{

	(void)arg;
	(void)sys1(SYS_exit_group, 9);
	return (0);
}

static int
f_spin_with_group_exit(void *arg)
{
	struct thread t;

	(void)arg;
	if (thread_create(&t, f_group_exit, 0) != 0)
		return (50);
	for (;;)
		(void)sys0(SYS_sched_yield);
	return (0);
}

/* clone(2) on a fresh stack for a non-thread child (no CLONE_THREAD). */
static long
clone_stack(unsigned long flags, int (*fn)(void *), void *arg, void **stackp)
{
	unsigned long sz;
	long r;
	void *stack;

	sz = 256 * 1024;
	r = call(SYS_mmap, 0, sz, PROT_READ | PROT_WRITE,
	    MAP_PRIVATE | MAP_ANONYMOUS | MAP_STACK, -1, 0);
	if (r < 0)
		return (r);
	stack = (void *)r;
	*stackp = stack;
	return (__thread_clone(flags, (char *)stack + sz, 0, 0, fn,
	    arg));
}

static int
wait_status(long pid, int want)
{
	int status;

	status = 0;
	if (sys4(SYS_wait4, pid, &status, 0, 0) != pid)
		return (0);
	return ((status & 0x7f) == 0 && ((status >> 8) & 0xff) == want);
}

static int
test(int argc, char **argv, char **envp)
{
	void *stack;
	long pid, ppid;
	int si[32], status;
	struct thread t;

	(void)envp;
	if (argc < 2)
		return (1);
	ppid = sys0(SYS_getpid);

	if (xstreq(argv[1], "fork")) {
		if (run_child(f_fork, (void *)ppid) != 11)
			return (2);
		return (0);
	}
	if (xstreq(argv[1], "clone")) {
		/* a fork-style clone: SIGCHLD, no new stack */
		pid = call(SYS_clone, SIGCHLD, 0, 0, 0, 0, 0);
		if (pid < 0)
			return (2);
		if (pid == 0)
			(void)sys1(SYS_exit_group, 12);
		if (!wait_status(pid, 12))
			return (3);
		return (0);
	}
	if (xstreq(argv[1], "vfork")) {
		shared_flag = 0;
		pid = clone_stack(CLONE_VM | CLONE_VFORK | SIGCHLD, f_flag,
		    0, &stack);
		if (pid <= 0)
			return (2);
		/* the parent ran again only after the child exited */
		if (shared_flag != 21)
			return (3);
		if (!wait_status(pid, 13))
			return (4);
		return (0);
	}
	if (xstreq(argv[1], "clone_vm")) {
		shared_flag = 0;
		pid = clone_stack(CLONE_VM | SIGCHLD, f_vm, 0, &stack);
		if (pid <= 0)
			return (2);
		if (!wait_status(pid, 17))
			return (3);
		if (shared_flag != 31)
			return (4);
		return (0);
	}
	if (xstreq(argv[1], "clone_thread")) {
		if (thread_create(&t, f_thread, 0) != 0)
			return (2);
		if (thread_join(&t) != 0)
			return (3);
		/* same process, different task id */
		if (thread_pid != ppid)
			return (4);
		if (thread_tid == ppid || thread_tid <= 0)
			return (5);
		return (0);
	}
	if (xstreq(argv[1], "exit_group")) {
		/* exit_group from a thread ends the process with its status */
		if (run_child(f_spin_with_group_exit, 0) != 9)
			return (2);
		return (0);
	}
	if (xstreq(argv[1], "wait4")) {
		pid = fork_process();
		if (pid < 0)
			return (2);
		if (pid == 0)
			(void)sys1(SYS_exit_group, 3);
		if (!wait_status(pid, 3))
			return (3);
		if (sys4(SYS_wait4, pid, &status, WNOHANG, 0) != -ECHILD)
			return (4);
		return (0);
	}
	if (xstreq(argv[1], "waitid")) {
		int i;

		pid = fork_process();
		if (pid < 0)
			return (2);
		if (pid == 0)
			(void)sys1(SYS_exit_group, 4);
		/* WNOWAIT leaves the zombie; the answer is the same twice */
		for (i = 0; i < 2; i++) {
			xmemset(si, 0, sizeof(si));
			if (sys5(SYS_waitid, P_PID, pid, si,
			    WEXITED | WNOWAIT, 0) != 0)
				return (3);
			if (si[4] != pid || si[2] != 1 || si[6] != 4)
				return (4);
		}
		if (!wait_status(pid, 4))
			return (5);
		if (sys4(SYS_wait4, pid, &status, WNOHANG, 0) != -ECHILD)
			return (6);
		return (0);
	}
	return (1);
}
