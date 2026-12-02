/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * dq_confine_pins_test's Linux program (CF0-19): a freestanding amd64
 * Linux program, built at buildworld time (Makefile) with
 *   clang --target=x86_64-linux-gnu -fuse-ld=lld -nostdlib -static ...
 * It opens /etc/cf0 and exits with the Linux errno of that open, or 0
 * when it succeeded.
 */

#include "dq_linux.h"

#define	LINUX_O_RDONLY		0

void	_start(void);

__attribute__((force_align_arg_pointer)) void
_start(void)
{
	static const char path[] = "/etc/cf0";
	long fd;

	fd = linux_syscall(LINUX_SYS_open, (long)path, LINUX_O_RDONLY, 0, 0, 0,
	    0);
	if (fd >= 0) {
		(void)linux_syscall(LINUX_SYS_close, fd, 0, 0, 0, 0, 0);
		fd = 0;
	}
	(void)linux_syscall(LINUX_SYS_exit_group, -fd, 0, 0, 0, 0, 0);
	for (;;)
		;
}
