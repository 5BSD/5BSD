/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 */

/*
 * Native driver of X1's Linux64 half (rdom(4) slice E0b, design
 * rdom-e0b-membership.md, section 9.2): creates a domain, joins it, and runs
 * a Linux helper (rdom_linux_member.c) that makes one child with a
 * process-creating form.  The child reports its pid and blocks until the
 * driver closes the gate, so the driver can read the child's domain, which
 * must be its own, and see the domain's count rise.  Usage:
 *
 *	rdom_linux_native helper mode
 *
 * Exit status 0 = every check held; otherwise the failed check's line.
 */

#include <sys/param.h>
#include <sys/ioctl.h>
#include <sys/rdom.h>
#include <sys/sysctl.h>
#include <sys/user.h>
#include <sys/wait.h>

#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define	CHECKEQ(a, b) do {						\
	long a_ = (long)(a), b_ = (long)(b);				\
	if (a_ != b_) {							\
		fprintf(stderr, "FAIL line %d: %s == %s: %ld vs %ld\n",	\
		    __LINE__, #a, #b, a_, b_);				\
		exit(__LINE__ % 255 + 1);				\
	}								\
} while (0)

#define	CHECK(cond) do {						\
	if (!(cond)) {							\
		fprintf(stderr, "FAIL line %d: %s (errno %d)\n",	\
		    __LINE__, #cond, errno);				\
		exit(__LINE__ % 255 + 1);				\
	}								\
} while (0)

static int ctl;

static uint64_t
ki_rdom_of(pid_t pid)
{
	struct kinfo_proc kp;
	size_t len;
	int mib[4];

	mib[0] = CTL_KERN;
	mib[1] = KERN_PROC;
	mib[2] = KERN_PROC_PID;
	mib[3] = pid;
	len = sizeof(kp);
	if (sysctl(mib, 4, &kp, &len, NULL, 0) != 0 || len != sizeof(kp))
		return (0);
	return (kp.ki_rdom);
}

static long
members(int fd)
{
	struct rdom_info i;

	memset(&i, 0, sizeof(i));
	i.version = RDOM_VERSION;
	i.size = sizeof(i);
	i.fd = fd;
	if (ioctl(ctl, RDOM_INFO, &i) != 0)
		return (-1);
	return ((long)i.state.members);
}

int
main(int argc, char *argv[])
{
	struct rdom_root r;
	struct rdom_open o;
	int gate[2], ready[2], st;
	long pid;
	pid_t helper;
	int i;

	if (argc != 3)
		errx(2, "usage: rdom_linux_native helper mode");
	ctl = open("/dev/rdom", O_RDWR | O_CLOEXEC);
	CHECK(ctl >= 0);
	/* out of the way of the helper's fds 3 and 4 */
	i = fcntl(ctl, F_DUPFD_CLOEXEC, 10);
	CHECK(i >= 10);
	(void)close(ctl);
	ctl = i;
	memset(&r, 0, sizeof(r));
	r.version = RDOM_VERSION;
	r.size = sizeof(r);
	CHECK(ioctl(ctl, RDOM_ROOT, &r) == 0);
	memset(&o, 0, sizeof(o));
	o.version = RDOM_VERSION;
	o.size = sizeof(o);
	o.parent_fd = r.fd;
	o.flags = RDOM_CREATE;
	o.key_len = strlen("x1linux");
	memcpy(o.boot, r.boot, sizeof(o.boot));
	memcpy(o.key, "x1linux", o.key_len);
	CHECK(ioctl(ctl, RDOM_OPEN, &o) == 0);
	CHECK(rdom_join(o.fd) == 0);
	CHECK(ki_rdom_of(getpid()) == o.id);
	CHECK(members(o.fd) == 1);
	/* the gate is fd 3 for the helper, the ready pipe fd 4 */
	CHECK(pipe(gate) == 0 && pipe(ready) == 0);
	helper = fork();
	CHECK(helper >= 0);
	if (helper == 0) {
		(void)close(ctl);
		/* the helper's gate is fd 3, its ready pipe fd 4 */
		if (dup2(gate[0], 3) != 3 || dup2(ready[1], 4) != 4)
			_exit(126);
		(void)close(gate[1]);
		(void)close(ready[0]);
		execl(argv[1], argv[1], argv[2], (char *)NULL);
		_exit(127);
	}
	(void)close(gate[0]);
	(void)close(ready[1]);
	CHECK(read(ready[0], &pid, sizeof(pid)) == sizeof(pid));
	/* the child is in our domain, and counted: us, the helper, the child */
	CHECK(ki_rdom_of(pid) == o.id);
	CHECK(ki_rdom_of(helper) == o.id);
	CHECKEQ(members(o.fd), 3);
	(void)close(gate[1]);
	CHECK(waitpid(helper, &st, 0) == helper);
	CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0);
	CHECK(members(o.fd) == 1);
	/* leave nothing behind: retire the domain (we stay a member) */
	{
		struct rdom_retire rt;

		memset(&rt, 0, sizeof(rt));
		rt.version = RDOM_VERSION;
		rt.size = sizeof(rt);
		rt.fd = o.fd;
		memcpy(rt.boot, r.boot, sizeof(rt.boot));
		rt.id = o.id;
		CHECK(ioctl(ctl, RDOM_RETIRE, &rt) == 0);
	}
	return (0);
}
