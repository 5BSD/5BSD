/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * dq_follow_pins_test's Linux half (FS0, dq-supervision-follows-
 * responsibility.md 8.1): a freestanding amd64 Linux program, built at
 * buildworld time (Makefile) as dq_owner_linux is.  It reads three words
 * from its standard input (mode, a, b) and writes its results to its
 * standard output as an array of NRES long (a pid, 0, a count, or a
 * negated Linux errno).
 *
 * Mode 0 (P2): r[0] the pid of a clone(CLONE_VFORK | CLONE_VM) child and
 * r[1] its stat of "dqt-probe-lvfork" (0, or the negated errno, through its
 * exit status); r[2] the pid of a clone(CLONE_FS) child, r[3] its stat of
 * "dqt-probe-lfs", r[4] its unshare(CLONE_FS) and r[5] its stat of
 * "dqt-probe-lunshare" after the unshare.
 * Mode 1 (P4L): execveat(a, "", ..., AT_EMPTY_PATH) of "image chain 21
 * ./path_image"; on failure r[0] is its result.
 * Mode 2 (P18): for pid a and then pid b, six results each: a read of
 * lp/<pid>/environ (bytes), getdents64 of lp/<pid>/fd and lp/<pid>/fdinfo
 * (bytes of the first batch), and readlink of lp/<pid>/exe, cwd and root
 * (length).  Paths are relative: the Linux ABI's path translation does not
 * apply, and lp is the case's own linprocfs mount.
 */

#include "dq_linux.h"

#define	NRES			12

#define	LINUX_SYS_readlink	89
#define	LINUX_SYS_getdents64	217
#define	LINUX_SYS_execveat	322

#define	LINUX_AT_FDCWD		(-100)
#define	LINUX_AT_EMPTY_PATH	0x1000
#define	LINUX_O_DIRECTORY	0x10000
#define	LINUX_CLONE_VM		0x100
#define	LINUX_CLONE_FS		0x200
#define	LINUX_CLONE_VFORK	0x4000
#define	LINUX_SIGCHLD		17

void	_start(void);

#define	SC1(n, a)		linux_syscall((n), (long)(a), 0, 0, 0, 0, 0)
#define	SC3(n, a, b, c)							\
	linux_syscall((n), (long)(a), (long)(b), (long)(c), 0, 0, 0)

static char statbuf[256];

static long
probe(const char *path)
{

	return (linux_syscall(LINUX_SYS_newfstatat, LINUX_AT_FDCWD,
	    (long)path, (long)statbuf, 0, 0, 0));
}

static void
clone_rows(long *r)
{
	long child, res[3];
	int p[2], status;

	/*
	 * CLONE_VFORK | CLONE_VM: the child runs on this stack while this
	 * process waits, as vfork(2); it makes one call and exits.
	 */
	child = SC3(LINUX_SYS_clone, LINUX_CLONE_VFORK | LINUX_CLONE_VM |
	    LINUX_SIGCHLD, 0, 0);
	if (child == 0)
		(void)SC1(LINUX_SYS_exit_group, -probe("dqt-probe-lvfork"));
	r[0] = child;
	if (child > 0) {
		status = 0;
		if (linux_syscall(LINUX_SYS_wait4, child, (long)&status, 0, 0,
		    0, 0) == child)
			r[1] = -((status >> 8) & 0xff);
	}
	if (SC1(LINUX_SYS_pipe, p) != 0)
		return;
	/* CLONE_FS, no CLONE_VM: the child runs on its copy of this stack. */
	child = SC3(LINUX_SYS_clone, LINUX_CLONE_FS | LINUX_SIGCHLD, 0, 0);
	if (child == 0) {
		res[0] = probe("dqt-probe-lfs");
		res[1] = SC1(LINUX_SYS_unshare, LINUX_CLONE_FS);
		res[2] = probe("dqt-probe-lunshare");
		(void)SC3(LINUX_SYS_write, p[1], res, sizeof(res));
		(void)SC1(LINUX_SYS_exit_group, 0);
	}
	r[2] = child;
	if (child < 0)
		return;
	if (SC3(LINUX_SYS_read, p[0], res, sizeof(res)) == (long)sizeof(res)) {
		r[3] = res[0];
		r[4] = res[1];
		r[5] = res[2];
	}
	(void)linux_syscall(LINUX_SYS_wait4, child, 0, 0, 0, 0, 0);
}

static void
execveat_row(long *r, long fd)
{
	static char image[] = "fx_image";
	static char chain[] = "chain";
	static char mfd[] = "21";
	static char path[] = "./path_image";
	static char empty[] = "";
	char *argv[] = { image, chain, mfd, path, 0 };
	char *envp[] = { 0 };

	r[0] = linux_syscall(LINUX_SYS_execveat, fd, (long)empty, (long)argv,
	    (long)envp, LINUX_AT_EMPTY_PATH, 0);
}

/* "lp/<pid>/<node>" into buf. */
static void
node_path(char *buf, long pid, const char *node)
{
	char digits[24];
	int i, n;

	buf[0] = 'l';
	buf[1] = 'p';
	buf[2] = '/';
	n = 0;
	do {
		digits[n++] = (char)('0' + pid % 10);
		pid /= 10;
	} while (pid > 0 && n < (int)sizeof(digits));
	for (i = 0; i < n; i++)
		buf[3 + i] = digits[n - 1 - i];
	buf[3 + n] = '/';
	for (i = 0; node[i] != '\0'; i++)
		buf[4 + n + i] = node[i];
	buf[4 + n + i] = '\0';
}

static long
read_node(long pid)
{
	static char buf[4096];
	char path[64];
	long fd, n;

	node_path(path, pid, "environ");
	fd = SC3(LINUX_SYS_open, path, 0, 0);
	if (fd < 0)
		return (fd);
	n = SC3(LINUX_SYS_read, fd, buf, sizeof(buf));
	(void)SC1(LINUX_SYS_close, fd);
	return (n);
}

static long
list_node(long pid, const char *node)
{
	static char buf[4096];
	char path[64];
	long fd, n;

	node_path(path, pid, node);
	fd = SC3(LINUX_SYS_open, path, LINUX_O_DIRECTORY, 0);
	if (fd < 0)
		return (fd);
	n = SC3(LINUX_SYS_getdents64, fd, buf, sizeof(buf));
	(void)SC1(LINUX_SYS_close, fd);
	return (n);
}

static long
link_node(long pid, const char *node)
{
	static char buf[1024];
	char path[64];

	node_path(path, pid, node);
	return (SC3(LINUX_SYS_readlink, path, buf, sizeof(buf)));
}

static void
inspect_rows(long *r, long pid)
{

	r[0] = read_node(pid);
	r[1] = list_node(pid, "fd");
	r[2] = list_node(pid, "fdinfo");
	r[3] = link_node(pid, "exe");
	r[4] = link_node(pid, "cwd");
	r[5] = link_node(pid, "root");
}

__attribute__((force_align_arg_pointer)) void
_start(void)
{
	long in[3], r[NRES];
	int i;

	for (i = 0; i < NRES; i++)
		r[i] = 0x5555;
	if (SC3(LINUX_SYS_read, 0, in, sizeof(in)) != (long)sizeof(in))
		(void)SC1(LINUX_SYS_exit_group, 3);
	if (in[0] == 0)
		clone_rows(r);
	else if (in[0] == 1)
		execveat_row(r, in[1]);
	else {
		inspect_rows(r, in[1]);
		inspect_rows(r + 6, in[2]);
	}
	(void)SC3(LINUX_SYS_write, 1, r, sizeof(r));
	(void)SC1(LINUX_SYS_exit_group, 0);
	for (;;)
		;
}
