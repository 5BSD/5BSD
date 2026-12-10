/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard <koryheard@icloud.com> */
/*
 * X1 of the rdom(4) slice E0b matrix (design rdom-e0b-membership.md, section
 * 9.2), the Linux64 half: the process-creating forms.  A static freestanding
 * Linux binary, run by rdom_linux_native (a native process that is already a
 * member of a domain) through rdom_linux_member_test.sh.  The mode is
 * argv[1]: fork, clone, vfork or clone_vm.  Each makes one child that reports
 * its pid on fd 4 and then blocks reading fd 3 until the driver closes it, so
 * the driver can read the child's resource domain while it exists.  Exit
 * status 0 = the mode's checks held; otherwise the failed check number.
 */
#include "linux_test.h"

static int
hold(void *arg)
{
	long pid;
	char c;

	(void)arg;
	pid = sys0(SYS_getpid);
	if (sys3(SYS_write, 4, (long)&pid, sizeof(pid)) != sizeof(pid))
		return (91);
	(void)sys3(SYS_read, 3, (long)&c, 1);
	return (0);
}

static long
clone_stack(unsigned long flags, int (*fn)(void *), void *arg)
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
	return (__thread_clone(flags, (char *)stack + sz, 0, 0, fn, arg));
}

static int
wait_ok(long pid)
{
	int status;

	status = 0;
	if (sys4(SYS_wait4, pid, (long)&status, 0, 0) != pid)
		return (0);
	return ((status & 0x7f) == 0 && ((status >> 8) & 0xff) == 0);
}

static int
test(int argc, char **argv, char **envp)
{
	long pid;

	(void)envp;
	if (argc < 2)
		return (1);
	if (xstreq(argv[1], "fork")) {
		pid = fork_process();
		if (pid < 0)
			return (2);
		if (pid == 0)
			(void)sys1(SYS_exit_group, hold(0));
		return (wait_ok(pid) ? 0 : 3);
	}
	if (xstreq(argv[1], "clone")) {
		pid = call(SYS_clone, SIGCHLD, 0, 0, 0, 0, 0);
		if (pid < 0)
			return (2);
		if (pid == 0)
			(void)sys1(SYS_exit_group, hold(0));
		return (wait_ok(pid) ? 0 : 3);
	}
	if (xstreq(argv[1], "vfork")) {
		pid = clone_stack(CLONE_VM | CLONE_VFORK | SIGCHLD, hold, 0);
		if (pid <= 0)
			return (2);
		return (wait_ok(pid) ? 0 : 3);
	}
	if (xstreq(argv[1], "clone_vm")) {
		pid = clone_stack(CLONE_VM | SIGCHLD, hold, 0);
		if (pid <= 0)
			return (2);
		return (wait_ok(pid) ? 0 : 3);
	}
	return (1);
}
