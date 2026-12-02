/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * dq_mmap_test's Linux half (linux64_mapping_keeps_file, C9 D2): a
 * freestanding amd64 Linux program, built at buildworld time (Makefile)
 * as dq_owner_linux is.  It reads two descriptor numbers from its
 * standard input (the served file, then the real file), and for each
 * takes flock(LOCK_EX), maps one page shared and readable, reads it and
 * closes the descriptor; it writes the six results (as long: 0, the
 * mapping's address, or a negated Linux errno) to its standard output.
 * Then it waits for one byte, unmaps both, writes one byte, and exits
 * when its standard input ends.
 */

#include "dq_linux.h"

#define	LINUX_SYS_munmap	11
#define	LINUX_SYS_flock		73
#define	LINUX_LOCK_EX		2
#define	LINUX_PROT_READ		1
#define	LINUX_MAP_SHARED	1
#define	PAGE			4096

void	_start(void);

#define	SC1(n, a)		linux_syscall((n), (long)(a), 0, 0, 0, 0, 0)
#define	SC2(n, a, b)		linux_syscall((n), (long)(a), (long)(b), 0, 0, \
				    0, 0)
#define	SC3(n, a, b, c)							\
	linux_syscall((n), (long)(a), (long)(b), (long)(c), 0, 0, 0)

__attribute__((force_align_arg_pointer)) void
_start(void)
{
	long fd[2], r[6];
	volatile char *p[2];
	char b;
	int i;

	if (SC3(LINUX_SYS_read, 0, fd, sizeof(fd)) != (long)sizeof(fd))
		(void)SC1(LINUX_SYS_exit_group, 3);
	for (i = 0; i < 2; i++) {
		r[i] = SC2(LINUX_SYS_flock, fd[i], LINUX_LOCK_EX);
		r[2 + i] = linux_syscall(LINUX_SYS_mmap, 0, PAGE,
		    LINUX_PROT_READ, LINUX_MAP_SHARED, fd[i], 0);
		p[i] = (volatile char *)r[2 + i];
		if (r[2 + i] >= 0)
			(void)p[i][0];
	}
	for (i = 0; i < 2; i++)
		r[4 + i] = SC1(LINUX_SYS_close, fd[i]);
	(void)SC3(LINUX_SYS_write, 1, r, sizeof(r));
	if (SC3(LINUX_SYS_read, 0, &b, 1) != 1)
		(void)SC1(LINUX_SYS_exit_group, 4);
	for (i = 0; i < 2; i++)
		if (r[2 + i] >= 0)
			(void)SC2(LINUX_SYS_munmap, (long)p[i], PAGE);
	(void)SC3(LINUX_SYS_write, 1, "m", 1);
	(void)SC3(LINUX_SYS_read, 0, &b, 1);
	(void)SC1(LINUX_SYS_exit_group, 0);
	for (;;)
		;
}
