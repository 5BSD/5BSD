/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * dq_control_test's Linux half (FK3, dq-supervision-follows-
 * responsibility.md 4.4 R-D14, 8.2 D-1, D-2, D-6): a freestanding amd64
 * Linux program, built at buildworld time (Makefile) as dq_follow_linux
 * is.  It reads three words from its standard input (mode, pid, address)
 * and writes NRES longs to its standard output, each a result or a negated
 * Linux errno, from the Linux control routes against pid:
 *
 *   r[0]  ptrace(PTRACE_ATTACH); when it succeeds, the stop is waited for
 *         and PTRACE_DETACH follows (its result in r[8]);
 *   r[1]  process_vm_readv of 8 bytes at address;
 *   r[2]  process_vm_writev of the same 8 bytes back (r[1] must be 8, or
 *         the write goes from a zeroed buffer of a target that refused);
 *   r[3]  pidfd_open(pid), and r[4] pidfd_getfd(that, 0);
 *   r[5]  prlimit64(pid, RLIMIT_NOFILE, new, NULL), new being the limits
 *         read first (prlimit64 with only an old pointer: r[9]);
 *   r[6]  open of lp/<pid>/mem (ENOENT when the node is hidden);
 *   r[7]  open of lp/<pid>/fd/0.
 *   r[10] get_robust_list(pid) (a Linux target only; FK3 review 1 L-1).
 *
 * Paths are relative (lp is the case's linprocfs mount): the Linux ABI's
 * path translation does not apply.
 *
 * Mode 0 runs the rows above.  Mode 1 makes this program a Linux target:
 * it writes its pid (one long) and then reads its standard input until end
 * of file.
 */

#include "dq_linux.h"

#define	NRES			11

#define	LINUX_SYS_ptrace	101
#define	LINUX_SYS_prlimit64	302
#define	LINUX_SYS_process_vm_readv	310
#define	LINUX_SYS_process_vm_writev	311

#define	LINUX_PTRACE_ATTACH	16
#define	LINUX_PTRACE_DETACH	17
#define	LINUX_RLIMIT_NOFILE	7
#define	LINUX_WALL		0x40000000
#define	LINUX_SYS_getpid	39
#define	LINUX_SYS_get_robust_list	274

void	_start(void);

#define	SC1(n, a)		linux_syscall((n), (long)(a), 0, 0, 0, 0, 0)
#define	SC3(n, a, b, c)							\
	linux_syscall((n), (long)(a), (long)(b), (long)(c), 0, 0, 0)

struct l_iovec {
	void		*iov_base;
	unsigned long	 iov_len;
};

struct l_rlimit64 {
	unsigned long	rlim_cur;
	unsigned long	rlim_max;
};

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
open_node(long pid, const char *node)
{
	char path[64];
	long fd;

	node_path(path, pid, node);
	fd = SC3(LINUX_SYS_open, path, 0, 0);
	if (fd >= 0) {
		(void)SC1(LINUX_SYS_close, fd);
		return (0);
	}
	return (fd);
}

static void
control_rows(long *r, long pid, long addr)
{
	static char word[8];
	static long robust_head, robust_len;
	struct l_iovec local, remote;
	struct l_rlimit64 lim;
	long pidfd, fd;
	int status;

	r[0] = linux_syscall(LINUX_SYS_ptrace, LINUX_PTRACE_ATTACH, pid, 0, 0,
	    0, 0);
	if (r[0] == 0) {
		status = 0;
		(void)linux_syscall(LINUX_SYS_wait4, pid, (long)&status,
		    LINUX_WALL, 0, 0, 0);
		r[8] = linux_syscall(LINUX_SYS_ptrace, LINUX_PTRACE_DETACH,
		    pid, 0, 0, 0, 0);
	}
	local.iov_base = word;
	local.iov_len = sizeof(word);
	remote.iov_base = (void *)addr;
	remote.iov_len = sizeof(word);
	r[1] = linux_syscall(LINUX_SYS_process_vm_readv, pid, (long)&local, 1,
	    (long)&remote, 1, 0);
	r[2] = linux_syscall(LINUX_SYS_process_vm_writev, pid, (long)&local, 1,
	    (long)&remote, 1, 0);
	pidfd = SC3(LINUX_SYS_pidfd_open, pid, 0, 0);
	r[3] = pidfd < 0 ? pidfd : 0;
	if (pidfd >= 0) {
		fd = SC3(LINUX_SYS_pidfd_getfd, pidfd, 0, 0);
		r[4] = fd < 0 ? fd : 0;
		if (fd >= 0)
			(void)SC1(LINUX_SYS_close, fd);
		(void)SC1(LINUX_SYS_close, pidfd);
	}
	r[9] = linux_syscall(LINUX_SYS_prlimit64, pid, LINUX_RLIMIT_NOFILE, 0,
	    (long)&lim, 0, 0);
	if (r[9] == 0)
		r[5] = linux_syscall(LINUX_SYS_prlimit64, pid,
		    LINUX_RLIMIT_NOFILE, (long)&lim, 0, 0, 0);
	r[6] = open_node(pid, "mem");
	r[7] = open_node(pid, "fd/0");
	r[10] = linux_syscall(LINUX_SYS_get_robust_list, pid,
	    (long)&robust_head, (long)&robust_len, 0, 0, 0);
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
	if (in[0] == 1) {
		/* A Linux target: its pid, then wait for end of file. */
		r[0] = SC1(LINUX_SYS_getpid, 0);
		(void)SC3(LINUX_SYS_write, 1, r, sizeof(r[0]));
		while (SC3(LINUX_SYS_read, 0, in, sizeof(in)) > 0)
			;
		(void)SC1(LINUX_SYS_exit_group, 0);
	}
	control_rows(r, in[1], in[2]);
	(void)SC3(LINUX_SYS_write, 1, r, sizeof(r));
	(void)SC1(LINUX_SYS_exit_group, 0);
	for (;;)
		;
}
