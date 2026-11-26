/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * dq_execguard_test's Linux half: a freestanding amd64 Linux program, built
 * at buildworld time (Makefile) as dq_owner_linux is.  It makes a process
 * that shares its working directory state (clone with CLONE_FS), which
 * executes ./image with the test's marker; it waits for it and exits with
 * its exit status (100 + the Linux errno when the execve fails, 120 when
 * the clone or the wait does).
 */

#include "dq_linux.h"

#define	LINUX_CLONE_FS		0x200
#define	LINUX_SIGCHLD		17

void	_start(void);

#define	SC1(n, a)		linux_syscall((n), (long)(a), 0, 0, 0, 0, 0)
#define	SC3(n, a, b, c)							\
	linux_syscall((n), (long)(a), (long)(b), (long)(c), 0, 0, 0)

__attribute__((force_align_arg_pointer)) void
_start(void)
{
	static char image[] = "./image";
	static char marker[] = "dqeg-marker";
	char *argv[] = { image, marker, 0 };
	char *envp[] = { 0 };
	long child, r;
	int status;

	/* No CLONE_VM: the child runs on its copy of this stack. */
	child = SC3(LINUX_SYS_clone, LINUX_CLONE_FS | LINUX_SIGCHLD, 0, 0);
	if (child == 0) {
		r = SC3(LINUX_SYS_execve, image, argv, envp);
		(void)SC1(LINUX_SYS_exit_group, 100 - r);
	}
	if (child < 0)
		(void)SC1(LINUX_SYS_exit_group, 120);
	status = 0;
	if (linux_syscall(LINUX_SYS_wait4, child, (long)&status, 0, 0, 0,
	    0) != child)
		(void)SC1(LINUX_SYS_exit_group, 120);
	(void)SC1(LINUX_SYS_exit_group, (status >> 8) & 0xff);
	for (;;)
		;
}
