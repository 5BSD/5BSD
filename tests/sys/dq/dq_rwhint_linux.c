/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * dq_group_test's Linux half of the write-life hint rows (R2-12): a
 * freestanding amd64 Linux program, built at buildworld time (Makefile)
 * with
 *   clang --target=x86_64-linux-gnu -fuse-ld=lld -nostdlib -static ...
 * It inherits two descriptors of one file, 9 and 10 (two opens of a vnode,
 * or two served objects of one identity), and exits with a bit for each
 * fcntl(2) call that did not answer as Linux does.  The test says what to
 * expect by the descriptors it passes besides those two:
 * - descriptor 11 open: the caller may set the hint (the file's owner, or
 *   privileged): it is set to RWH_WRITE_LIFE_SHORT and reads back through
 *   both descriptors (one hint per file), a hint past
 *   RWH_WRITE_LIFE_EXTREME is EINVAL and a bad pointer EFAULT;
 * - descriptor 11 closed: setting is EPERM, decided before the argument is
 *   read (a bad pointer is EPERM too), and the hint is unchanged;
 * - descriptor 12 open: the hint already reads RWH_WRITE_LIFE_SHORT on
 *   descriptor 9 when the program starts (else 0).
 */

#include "dq_linux.h"

#define	RWH_FD			9
#define	RWH_FD2			10
#define	RWH_MAYSET_FD		11
#define	RWH_PRESET_FD		12

#define	LINUX_SYS_fcntl		72
#define	LINUX_F_GETFD		1
#define	LINUX_F_GET_RW_HINT	1035	/* F_LINUX_SPECIFIC_BASE + 11 */
#define	LINUX_F_SET_RW_HINT	1036	/* F_LINUX_SPECIFIC_BASE + 12 */
#define	LINUX_RWH_WRITE_LIFE_SHORT	2
#define	LINUX_RWH_WRITE_LIFE_EXTREME	5

#define	LINUX_EPERM		1
#define	LINUX_EFAULT		14
#define	LINUX_EINVAL		22

void	_start(void);

static long
get_hint(int fd, unsigned long *hint)
{

	*hint = ~0UL;
	return (linux_syscall(LINUX_SYS_fcntl, fd, LINUX_F_GET_RW_HINT,
	    (long)hint, 0, 0, 0));
}

static long
set_hint(int fd, const unsigned long *hint)
{

	return (linux_syscall(LINUX_SYS_fcntl, fd, LINUX_F_SET_RW_HINT,
	    (long)hint, 0, 0, 0));
}

static int
fd_open(int fd)
{

	return (linux_syscall(LINUX_SYS_fcntl, fd, LINUX_F_GETFD, 0, 0, 0,
	    0) >= 0);
}

__attribute__((force_align_arg_pointer)) void
_start(void)
{
	unsigned long h, start, v;
	int bad;

	bad = 0;
	start = fd_open(RWH_PRESET_FD) ? LINUX_RWH_WRITE_LIFE_SHORT : 0;
	if (get_hint(RWH_FD, &h) != 0 || h != start)
		bad |= 0x01;
	if (fd_open(RWH_MAYSET_FD)) {
		v = LINUX_RWH_WRITE_LIFE_SHORT;
		if (set_hint(RWH_FD, &v) != 0)
			bad |= 0x02;
		if (get_hint(RWH_FD, &h) != 0 || h != LINUX_RWH_WRITE_LIFE_SHORT)
			bad |= 0x04;
		if (get_hint(RWH_FD2, &h) != 0 ||
		    h != LINUX_RWH_WRITE_LIFE_SHORT)
			bad |= 0x08;
		v = LINUX_RWH_WRITE_LIFE_EXTREME + 1;
		if (set_hint(RWH_FD, &v) != -LINUX_EINVAL)
			bad |= 0x10;
		if (set_hint(RWH_FD, (const unsigned long *)0) != -LINUX_EFAULT)
			bad |= 0x20;
	} else {
		if (set_hint(RWH_FD, (const unsigned long *)0) != -LINUX_EPERM)
			bad |= 0x02;
		v = LINUX_RWH_WRITE_LIFE_SHORT;
		if (set_hint(RWH_FD, &v) != -LINUX_EPERM)
			bad |= 0x04;
		if (get_hint(RWH_FD, &h) != 0 || h != start)
			bad |= 0x08;
	}
	(void)linux_syscall(LINUX_SYS_exit_group, bad, 0, 0, 0, 0, 0);
	for (;;)
		;
}
