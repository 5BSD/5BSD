/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * dq_owner_test's Linux half: a freestanding amd64 Linux program, built at
 * buildworld time (Makefile) with
 *   clang --target=x86_64-linux-gnu -fuse-ld=lld -nostdlib -static ...
 * It reads four words from its standard input (mode, pid, queue descriptor
 * number, ordinary descriptor number) and writes the raw result of each
 * call (a descriptor, 0, or a negated Linux errno) to its standard output
 * as an array of long.
 *
 * Mode 0: pidfd_open(pid), then pidfd_getfd of the two numbers.
 * Mode 1: it opens a queue itself, makes a process that shares its
 * descriptor table (clone with CLONE_FILES), and both call
 * unshare(CLONE_FILES); the sharer also reads the queue.
 * Mode 2: it opens a queue itself, makes a process that shares its
 * working-directory state and not its table (clone with CLONE_FS), calls
 * unshare(CLONE_FS), then reads the queue without blocking.
 * Mode 3: as mode 2 without the sharer, so the state it unshares is used
 * by no other process.
 * Mode 4: no queue; see unshare_cwd_rows().
 */

#include "dq_linux.h"

#define	NRES			10

#define	LINUX_O_RDWR		2
#define	LINUX_FIONBIO		0x5421
#define	LINUX_CLONE_FS		0x200
#define	LINUX_CLONE_FILES	0x400
#define	LINUX_SIGCHLD		17
#define	LINUX_SYS_getcwd	79
#define	LINUX_SYS_chdir		80

void	_start(void);

#define	SC1(n, a)		linux_syscall((n), (long)(a), 0, 0, 0, 0, 0)
#define	SC3(n, a, b, c)							\
	linux_syscall((n), (long)(a), (long)(b), (long)(c), 0, 0, 0)

static void
unshare_rows(long *r)
{
	static char buf[4096];
	long c[2], child, q;
	int on, p1[2], p2[2];
	char b;

	on = 1;
	q = SC3(LINUX_SYS_open, "/dev/dq", LINUX_O_RDWR, 0);
	r[3] = q;
	if (SC1(LINUX_SYS_pipe, p1) != 0 || SC1(LINUX_SYS_pipe, p2) != 0)
		return;
	/* No CLONE_VM: the child runs on its copy of this stack. */
	child = SC3(LINUX_SYS_clone, LINUX_CLONE_FILES | LINUX_SIGCHLD, 0, 0);
	r[4] = child;
	if (child == 0) {
		c[0] = SC1(LINUX_SYS_unshare, LINUX_CLONE_FILES);
		c[1] = SC3(LINUX_SYS_read, q, buf, sizeof(buf));
		(void)SC3(LINUX_SYS_write, p1[1], c, sizeof(c));
		/* Stay in the table until the owner has tried too. */
		(void)SC3(LINUX_SYS_read, p2[0], &b, 1);
		(void)SC1(LINUX_SYS_exit_group, 0);
	}
	if (child < 0)
		return;
	if (SC3(LINUX_SYS_read, p1[0], c, sizeof(c)) == (long)sizeof(c)) {
		r[5] = c[0];
		r[6] = c[1];
	}
	r[7] = SC1(LINUX_SYS_unshare, LINUX_CLONE_FILES);
	r[8] = SC3(LINUX_SYS_ioctl, q, LINUX_FIONBIO, &on);
	r[9] = SC3(LINUX_SYS_read, q, buf, sizeof(buf));
	(void)SC3(LINUX_SYS_write, p2[1], "x", 1);
	(void)linux_syscall(LINUX_SYS_wait4, child, 0, 0, 0, 0, 0);
}

/*
 * Modes 2 and 3: r[3] the queue, r[4] the sharer (0 without one), r[7]
 * unshare(CLONE_FS), r[8] FIONBIO and r[9] the read of the queue after it:
 * -EAGAIN while the queue lives, -ENXIO once it has died.
 */
static void
unshare_fs_rows(long *r, int shared)
{
	static char buf[4096];
	long child, q;
	int on, p2[2];
	char b;

	on = 1;
	q = SC3(LINUX_SYS_open, "/dev/dq", LINUX_O_RDWR, 0);
	r[3] = q;
	if (q < 0 || SC1(LINUX_SYS_pipe, p2) != 0)
		return;
	child = 0;
	if (shared) {
		/* No CLONE_VM: the child runs on its copy of this stack. */
		child = SC3(LINUX_SYS_clone, LINUX_CLONE_FS | LINUX_SIGCHLD,
		    0, 0);
		if (child == 0) {
			/* Keep the shared state until the owner is done. */
			(void)SC3(LINUX_SYS_read, p2[0], &b, 1);
			(void)SC1(LINUX_SYS_exit_group, 0);
		}
		r[4] = child;
		if (child < 0)
			return;
	}
	r[7] = SC1(LINUX_SYS_unshare, LINUX_CLONE_FS);
	r[8] = SC3(LINUX_SYS_ioctl, q, LINUX_FIONBIO, &on);
	r[9] = SC3(LINUX_SYS_read, q, buf, sizeof(buf));
	if (child > 0) {
		(void)SC3(LINUX_SYS_write, p2[1], "x", 1);
		(void)linux_syscall(LINUX_SYS_wait4, child, 0, 0, 0, 0, 0);
	}
}

/*
 * Mode 4 (no queue): whether a process that shares this one's
 * working-directory state (clone with CLONE_FS) follows this one's chdir
 * to a directory above the start one, first without and then after this
 * one's unshare(CLONE_FS).  r[0] and r[2]: the sharer's getcwd equals this
 * one's new cwd (1), equals the start directory (0), neither (2), or a
 * negated errno; r[1] the unshare; r[3] this process is back in the start
 * directory (1).  Paths are compared as getcwd gives them, so the Linux
 * ABI's path translation does not matter.
 */
#define	CWDLEN	256

static int
same(const char *a, const char *b)
{

	while (*a != '\0' && *a == *b) {
		a++;
		b++;
	}
	return (*a == *b);
}

static long
fs_phase(int unshare, long *ur, const char *home)
{
	static char mine[CWDLEN], theirs[CWDLEN];
	long child, n, rep;
	int p1[2], p2[2];
	char b;

	if (SC1(LINUX_SYS_pipe, p1) != 0 || SC1(LINUX_SYS_pipe, p2) != 0)
		return (-1000);
	/* No CLONE_VM: the child runs on its copy of this stack. */
	child = SC3(LINUX_SYS_clone, LINUX_CLONE_FS | LINUX_SIGCHLD, 0, 0);
	if (child == 0) {
		(void)SC3(LINUX_SYS_read, p2[0], &b, 1);
		n = SC3(LINUX_SYS_getcwd, theirs, sizeof(theirs), 0);
		if (n < 0)
			theirs[0] = '\0';
		(void)SC3(LINUX_SYS_write, p1[1], theirs, sizeof(theirs));
		(void)SC1(LINUX_SYS_exit_group, 0);
	}
	if (child < 0)
		return (child);
	if (unshare)
		*ur = SC1(LINUX_SYS_unshare, LINUX_CLONE_FS);
	rep = SC1(LINUX_SYS_chdir, "..");
	(void)SC3(LINUX_SYS_write, p2[1], "x", 1);
	if (rep == 0) {
		rep = SC3(LINUX_SYS_getcwd, mine, sizeof(mine), 0);
		if (SC3(LINUX_SYS_read, p1[0], theirs, sizeof(theirs)) !=
		    (long)sizeof(theirs))
			rep = -1001;
		if (rep >= 0)
			rep = same(theirs, mine) ? 1 : same(theirs, home) ? 0 :
			    2;
	}
	(void)linux_syscall(LINUX_SYS_wait4, child, 0, 0, 0, 0, 0);
	(void)SC1(LINUX_SYS_close, p1[0]);
	(void)SC1(LINUX_SYS_close, p1[1]);
	(void)SC1(LINUX_SYS_close, p2[0]);
	(void)SC1(LINUX_SYS_close, p2[1]);
	/* Back home: after the unshare this moves this process alone. */
	(void)SC1(LINUX_SYS_chdir, home);
	return (rep);
}

static void
unshare_cwd_rows(long *r)
{
	static char home[CWDLEN], now[CWDLEN];

	if (SC3(LINUX_SYS_getcwd, home, sizeof(home), 0) < 0)
		return;
	r[0] = fs_phase(0, &r[1], home);
	r[2] = fs_phase(1, &r[1], home);
	r[3] = SC3(LINUX_SYS_getcwd, now, sizeof(now), 0) >= 0 &&
	    same(now, home);
}

__attribute__((force_align_arg_pointer)) void
_start(void)
{
	long in[4], r[NRES];
	int i;

	for (i = 0; i < NRES; i++)
		r[i] = 0x5555;
	if (SC3(LINUX_SYS_read, 0, in, sizeof(in)) != (long)sizeof(in))
		(void)SC1(LINUX_SYS_exit_group, 3);
	if (in[0] == 0) {
		r[0] = SC3(LINUX_SYS_pidfd_open, in[1], 0, 0);
		r[1] = SC3(LINUX_SYS_pidfd_getfd, r[0], in[2], 0);
		r[2] = SC3(LINUX_SYS_pidfd_getfd, r[0], in[3], 0);
	} else if (in[0] == 1)
		unshare_rows(r);
	else if (in[0] == 2 || in[0] == 3)
		unshare_fs_rows(r, in[0] == 2);
	else
		unshare_cwd_rows(r);
	(void)SC3(LINUX_SYS_write, 1, r, sizeof(r));
	(void)SC1(LINUX_SYS_exit_group, 0);
	for (;;)
		;
}
