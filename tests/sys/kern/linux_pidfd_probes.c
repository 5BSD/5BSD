/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
/*
 * One pidfd call per run, for linux_pidfd_test:probes_fire_once_per_event,
 * which counts the linuxulator pidfd probes each run fires.
 * Usage: linux_pidfd_probes row.  Exit status 0 when the call had the
 * outcome its row names, otherwise the number of the failed check.
 */
#include "linux_test.h"

#define	T_SYS_setuid	105
#define	T_RLIMIT_NOFILE	7
#define	T_NOBODY	65534

static long
pidfd_open(long pid)
{

	return (sys2(SYS_pidfd_open, pid, 0));
}

static long
pidfd_send_signal(long fd, long sig)
{

	return (sys4(SYS_pidfd_send_signal, fd, sig, 0, 0));
}

/* An unprivileged child's signal to its parent, which root owns. */
static int
send_refused(void *arg __attribute__((unused)))
{
	long fd;

	if (sys1(T_SYS_setuid, T_NOBODY) != 0)
		return (1);
	fd = pidfd_open(sys0(SYS_getppid));
	if (fd < 0)
		return (2);
	if (pidfd_send_signal(fd, SIGTERM) != -EPERM)
		return (3);
	return (0);
}

/* The default action of SIGTERM ends the child. */
static int
send_delivered(void)
{
	struct timespec forever = { 1L << 30, 0 };
	long child, fd;
	int status;

	child = fork_process();
	if (child < 0)
		return (1);
	if (child == 0) {
		for (;;)
			(void)sys2(SYS_nanosleep, &forever, 0);
	}
	fd = pidfd_open(child);
	if (fd < 0 || pidfd_send_signal(fd, SIGTERM) != 0) {
		(void)sys2(SYS_kill, child, SIGKILL);
		return (2);
	}
	status = 0;
	if (sys4(SYS_wait4, child, &status, 0, 0) != child)
		return (3);
	if ((status & 0x7f) != SIGTERM)
		return (4);
	return (0);
}

static int
test(int argc, char **argv, char **envp __attribute__((unused)))
{
	struct rlimit nofile = { 0, 0 };
	const char *row;
	long fd, me;

	if (argc != 2)
		return (100);
	row = argv[1];
	me = sys0(SYS_getpid);

	if (xstreq(row, "open_fails")) {
		/* The process is found and no descriptor is left for it. */
		if (sys2(SYS_setrlimit, T_RLIMIT_NOFILE, &nofile) != 0)
			return (1);
		return (pidfd_open(me) == -EMFILE ? 0 : 2);
	}
	if (xstreq(row, "sig_refused")) {
		/* 11-13: the child's failed check. */
		fd = run_child(send_refused, 0);
		return (fd == 0 ? 0 : (int)(10 + fd));
	}
	if (xstreq(row, "sig_sent")) {
		fd = send_delivered();
		return (fd == 0 ? 0 : (int)(20 + fd));
	}

	fd = pidfd_open(me);
	if (fd < 0)
		return (30);
	if (xstreq(row, "open"))
		return (0);
	if (xstreq(row, "getfd"))
		return (sys3(SYS_pidfd_getfd, fd, fd, 0) >= 0 ? 0 : 31);
	if (xstreq(row, "getfd_fails"))
		return (sys3(SYS_pidfd_getfd, fd, 9999, 0) == -EBADF ? 0 : 32);
	if (xstreq(row, "sig_zero"))
		return (pidfd_send_signal(fd, 0) == 0 ? 0 : 33);
	return (101);
}
