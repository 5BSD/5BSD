/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * dq_realp_test's Linux program (CF-K2 rows R5-M2 (d) and (e)): a
 * freestanding amd64 Linux program, built at buildworld time (Makefile)
 * as dq_confine_linux is.  The only way to ask FreeBSD's namei for RINROOT
 * or NOXDEV is the Linux openat2(2) (linux_file.c: RESOLVE_IN_ROOT sets
 * RINROOT, RESOLVE_NO_XDEV sets NOXDEV).
 *
 * It inherits the served start directory as descriptor 3 and reads its
 * request from descriptor 4: the resolve flags as 8 bytes (host order),
 * then the path and its NUL.  It calls openat2(3, path, {O_RDONLY, 0,
 * resolve}) and exits with the Linux errno of that call, or 0 when it
 * succeeded; 120 when the request could not be read.
 */

#include "dq_linux.h"

#define	START_FD		3
#define	REQUEST_FD		4

struct linux_open_how {
	unsigned long	flags;
	unsigned long	mode;
	unsigned long	resolve;
};

void	_start(void);

__attribute__((force_align_arg_pointer)) void
_start(void)
{
	static char req[1024];
	struct linux_open_how how;
	unsigned long resolve;
	long fd, n, got;
	int i;

	got = 0;
	for (;;) {
		n = linux_syscall(LINUX_SYS_read, REQUEST_FD, (long)(req + got),
		    (long)(sizeof(req) - 1 - got), 0, 0, 0);
		if (n <= 0)
			break;
		got += n;
		if (got == (long)sizeof(req) - 1)
			break;
	}
	if (got < 9 || req[got - 1] != '\0')
		(void)linux_syscall(LINUX_SYS_exit_group, 120, 0, 0, 0, 0, 0);
	resolve = 0;
	for (i = 7; i >= 0; i--)
		resolve = (resolve << 8) | (unsigned char)req[i];
	how.flags = 0;			/* O_RDONLY */
	how.mode = 0;
	how.resolve = resolve;
	fd = linux_syscall(LINUX_SYS_openat2, START_FD, (long)(req + 8),
	    (long)&how, (long)sizeof(how), 0, 0);
	if (fd >= 0) {
		(void)linux_syscall(LINUX_SYS_close, fd, 0, 0, 0, 0, 0);
		fd = 0;
	}
	(void)linux_syscall(LINUX_SYS_exit_group, -fd, 0, 0, 0, 0, 0);
	for (;;)
		;
}
