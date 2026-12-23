/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * What a handle verb sees when another thread acts between the verb's
 * dispatch checks and the verb itself, and which ioctls need the namespace
 * gate at all.
 *
 * invalidate_races_parked_verb and fionbio_takes_no_gate park a verb inside
 * the kernel and need the test kernel (GENERIC-TEST, ZFSHANDLE_TEST_HOOKS);
 * elsewhere they skip with DEFERRED_TEST_KERNEL_TIER.
 *
 * fionbio_takes_no_gate documents a change, not a behaviour that was always
 * there: it fails by design on a kernel that answers FIONBIO and FIOASYNC
 * under the gate, where they waited for the running verb.  The other cases
 * hold on both.
 *
 * Every wait is for an event: a pipe, a child's exit or the park point's
 * wakeup.  A verb that wrongly waits for the parked one ends the park and
 * leaves its pid in test_park_collider, so the case fails and does not hang.
 */

#include <sys/param.h>
#include <sys/event.h>
#include <sys/filio.h>
#include <sys/ioctl.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <sys/wait.h>

#include <poll.h>
#include <trustedzfs.h>

#include "zfshandle_test_helpers.h"

#define	PARK_VERB	"debug.zfshandle.test_park_verb"
#define	PARK_WAIT	"debug.zfshandle.test_park_wait"
#define	PARK_RELEASE	"debug.zfshandle.test_park_release"
#define	PARK_COLLIDER	"debug.zfshandle.test_park_collider"

struct child {
	pid_t	pid;
	int	go;		/* a byte starts the child */
	int	result;		/* the child's errno */
};

static void
zht_setup(const atf_tc_t *tc, char *ds, size_t dslen)
{
	zht_require(tc);
	zht_pool_create(tc);
	snprintf(ds, dslen, "%s/data", zht_pool);
	ATF_REQUIRE_EQ(0, zht_systemf("zfs create %s", ds));
}

static void
require_hooks(void)
{
	size_t len;

	len = 0;
	if (sysctlbyname(PARK_WAIT, NULL, &len, NULL, 0) != 0)
		atf_tc_skip("DEFERRED_TEST_KERNEL_TIER: needs the park point "
		    "of the test kernel (GENERIC-TEST, %s)", PARK_WAIT);
}

/* Write one knob: 0 or the errno. */
static int
knob_write(const char *knob, int v)
{

	return (sysctlbyname(knob, NULL, NULL, &v, sizeof(v)) == 0 ? 0 :
	    errno);
}

static pid_t
park_collider(void)
{
	size_t len;
	int v;

	len = sizeof(v);
	ATF_REQUIRE_MSG(sysctlbyname(PARK_COLLIDER, &v, &len, NULL, 0) == 0,
	    "%s: %s", PARK_COLLIDER, strerror(errno));
	return (v);
}

/* Fork a child that runs fn(fd) once told to, and reports what it returns. */
static void
child_start(struct child *c, int (*fn)(int), int fd)
{
	int error, go[2], result[2];
	char b;

	ATF_REQUIRE_EQ(0, pipe(go));
	ATF_REQUIRE_EQ(0, pipe(result));
	c->pid = fork();
	ATF_REQUIRE_MSG(c->pid != -1, "fork: %s", strerror(errno));
	if (c->pid == 0) {
		close(go[1]);
		close(result[0]);
		/* End of file: the parent is gone. */
		if (read(go[0], &b, 1) != 1)
			_exit(1);
		error = fn(fd);
		_exit(write(result[1], &error, sizeof(error)) ==
		    (ssize_t)sizeof(error) ? 0 : 1);
	}
	close(go[0]);
	close(result[1]);
	c->go = go[1];
	c->result = result[0];
}

static void
child_go(struct child *c)
{

	ATF_REQUIRE_EQ(1, write(c->go, "g", 1));
}

/* Wait for the child's report and its exit. */
static int
child_result(struct child *c, const char *what)
{
	int error, status;

	ATF_REQUIRE_MSG(read(c->result, &error, sizeof(error)) ==
	    (ssize_t)sizeof(error), "%s: the child ended without a report",
	    what);
	ATF_REQUIRE_EQ(c->pid, waitpid(c->pid, &status, 0));
	ATF_REQUIRE_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "%s: child status %#x", what, status);
	close(c->go);
	close(c->result);
	return (error);
}

/* Arm the park point for the child, start it, and wait until it is parked. */
static void
child_park(struct child *c, const char *what)
{
	int error;

	error = knob_write(PARK_VERB, c->pid);
	ATF_REQUIRE_MSG(error == 0, "arm %s: %s", what, strerror(error));
	child_go(c);
	error = knob_write(PARK_WAIT, 1);
	ATF_REQUIRE_MSG(error == 0, "%s did not park: %s", what,
	    strerror(error));
}

/* The cleanup routine is another process: end a park the body left. */
static void
park_cleanup(void)
{

	(void)knob_write(PARK_RELEASE, 1);
}

static int
do_stat(int fd)
{
	struct zfd_stat_args st;

	return (zfd_stat(fd, &st) == 0 ? 0 : errno);
}

static int
do_snapshot(int fd)
{

	return (zfd_snapshot(fd, "parked") == 0 ? 0 : errno);
}

/*
 * FIONBIO and FIOASYNC on and off again.  ioctl(2) calls the descriptor only
 * when the flag changes, so each of the four calls reaches the handle.
 */
static int
do_file_flags(int fd)
{
	static const u_long cmds[] = { FIONBIO, FIOASYNC };
	u_int i;
	int on;

	for (i = 0; i < nitems(cmds); i++) {
		for (on = 1; on >= 0; on--) {
			if (ioctl(fd, cmds[i], &on) != 0)
				return (errno);
		}
	}
	return (0);
}

static int
readable(int fd)
{
	struct pollfd pfd = { .fd = fd, .events = POLLIN };

	ATF_REQUIRE(poll(&pfd, 1, 0) >= 0);
	return ((pfd.revents & POLLIN) != 0);
}

/*
 * Z1.  A verb that passed the dispatch check of a valid handle is parked;
 * the dataset is destroyed and another verb finds that out and invalidates
 * the handle.  The parked verb answers ENXIO from its own lookup, and the
 * next verb answers ENXIO at dispatch: ZFD_DERIVE never looks the dataset
 * up, so only the published invalidation can refuse it.
 */
ATF_TC_WITH_CLEANUP(invalidate_races_parked_verb);
ATF_TC_HEAD(invalidate_races_parked_verb, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "a handle invalidated under a parked verb: ENXIO from that verb "
	    "and from the next one");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(invalidate_races_parked_verb, tc)
{
	struct child a;
	struct kevent kev;
	struct timespec ts = { 0, 0 };
	char ds[256];
	int error, fd, kq, n;

	require_hooks();
	zht_setup(tc, ds, sizeof(ds));
	fd = zht_open_req(ds, 0, 0);
	kq = kqueue();
	ATF_REQUIRE(kq >= 0);
	EV_SET(&kev, fd, EVFILT_READ, EV_ADD, 0, 0, NULL);
	ATF_REQUIRE_EQ(0, kevent(kq, &kev, 1, NULL, 0, NULL));

	child_start(&a, do_stat, fd);
	child_park(&a, "ZFD_STAT");

	ATF_REQUIRE_EQ(0, zht_systemf("zfs destroy %s", ds));
	/* Nothing has looked yet: the handle still counts as valid. */
	ATF_REQUIRE_EQ(0, readable(fd));
	error = do_stat(fd);
	ATF_REQUIRE_MSG(error == ENXIO, "ZFD_STAT after the destroy: %s",
	    strerror(error));

	ATF_CHECK_MSG(readable(fd),
	    "poll does not report the invalidated handle");
	n = kevent(kq, NULL, 0, &kev, 1, &ts);
	ATF_CHECK_MSG(n == 1, "kevent on the invalidated handle: %d", n);
	ATF_CHECK_EQ_MSG(0, park_collider(),
	    "pid %d ended the park at the gate", (int)park_collider());

	ATF_REQUIRE_EQ(0, knob_write(PARK_RELEASE, 1));
	error = child_result(&a, "ZFD_STAT");
	ATF_CHECK_MSG(error == ENXIO, "the parked ZFD_STAT: %s",
	    strerror(error));

	n = zfd_derive(fd, 0);
	ATF_REQUIRE_MSG(n == -1,
	    "ZFD_DERIVE passed the dispatch check of an invalidated handle");
	ATF_REQUIRE_MSG(errno == ENXIO, "ZFD_DERIVE: %s", strerror(errno));

	close(kq);
	close(fd);
}
ATF_TC_CLEANUP(invalidate_races_parked_verb, tc)
{
	park_cleanup();
	zht_pool_cleanup(tc);
}

/* Z2.  FIONBIO and FIOASYNC answer 0 on every kind of handle, valid or not. */
ATF_TC_WITH_CLEANUP(fionbio_every_handle);
ATF_TC_HEAD(fionbio_every_handle, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "FIONBIO and FIOASYNC succeed on pool, dataset, spent and "
	    "invalidated handles");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(fionbio_every_handle, tc)
{
	char ds[256];
	int error, fd, out, sfd, zpd;

	zht_setup(tc, ds, sizeof(ds));

	zpd = tzfs_pool_open(zht_pool, 0);
	ATF_REQUIRE_MSG(zpd >= 0, "tzfs_pool_open: %s", strerror(errno));
	error = do_file_flags(zpd);
	ATF_CHECK_MSG(error == 0, "pool handle: %s", strerror(error));

	fd = zht_open_req(ds, 0, 0);
	error = do_file_flags(fd);
	ATF_CHECK_MSG(error == 0, "dataset handle: %s", strerror(error));

	/* A completed send spends a send-once handle. */
	ATF_REQUIRE_EQ(0, zht_systemf("zfs snapshot %s@s", ds));
	sfd = tzfs_open(ds, ZH_SEND, ZHF_SEND_ONCE | ZHF_SEND_CONSUME);
	ATF_REQUIRE_MSG(sfd >= 0, "tzfs_open: %s", strerror(errno));
	out = open("/dev/null", O_WRONLY);
	ATF_REQUIRE(out >= 0);
	ATF_REQUIRE_MSG(tzfs_send(sfd, "s", NULL, out, 0) == 0,
	    "tzfs_send: %s", strerror(errno));
	ATF_REQUIRE_ERRNO(ENXIO, zfd_derive(sfd, 0) == -1);
	error = do_file_flags(sfd);
	ATF_CHECK_MSG(error == 0, "spent handle: %s", strerror(error));
	close(out);
	close(sfd);

	ATF_REQUIRE_EQ(0, zht_systemf("zfs destroy -r %s", ds));
	/* Invalidation is lazy; see that this handle really is invalid. */
	ATF_REQUIRE_EQ(ENXIO, do_stat(fd));
	ATF_REQUIRE_ERRNO(ENXIO, zfd_derive(fd, 0) == -1);
	error = do_file_flags(fd);
	ATF_CHECK_MSG(error == 0, "invalidated handle: %s", strerror(error));

	close(fd);
	close(zpd);
}
ATF_TC_CLEANUP(fionbio_every_handle, tc)
{
	zht_pool_cleanup(tc);
}

/*
 * Z3.  FIONBIO and FIOASYNC return while a mutating verb is parked with the
 * gate held exclusive.  No zfs(8) or zpool(8) runs while it is parked: they
 * would wait for the gate.
 */
ATF_TC_WITH_CLEANUP(fionbio_takes_no_gate);
ATF_TC_HEAD(fionbio_takes_no_gate, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "FIONBIO and FIOASYNC return while a verb holds the namespace "
	    "gate exclusive");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(fionbio_takes_no_gate, tc)
{
	struct child a, b;
	char ds[256];
	pid_t pid;
	int error, fd;

	require_hooks();
	zht_setup(tc, ds, sizeof(ds));
	fd = zht_open_req(ds, ZH_SNAPSHOT, 0);

	child_start(&a, do_snapshot, fd);
	child_start(&b, do_file_flags, fd);
	child_park(&a, "ZFD_SNAPSHOT");

	child_go(&b);
	error = child_result(&b, "FIONBIO/FIOASYNC");
	ATF_CHECK_MSG(error == 0, "FIONBIO/FIOASYNC: %s", strerror(error));

	pid = park_collider();
	ATF_REQUIRE_MSG(pid != b.pid,
	    "FIONBIO/FIOASYNC waited at the namespace gate behind a parked "
	    "exclusive verb");
	ATF_REQUIRE_MSG(pid == 0,
	    "another process's handle verb (pid %d) ended the park", (int)pid);
	/* Still parked: the wait returns at once, or says ESRCH. */
	error = knob_write(PARK_WAIT, 1);
	ATF_REQUIRE_MSG(error == 0, "ZFD_SNAPSHOT left the park early: %s",
	    strerror(error));

	ATF_REQUIRE_EQ(0, knob_write(PARK_RELEASE, 1));
	error = child_result(&a, "ZFD_SNAPSHOT");
	ATF_REQUIRE_MSG(error == 0, "the parked ZFD_SNAPSHOT: %s",
	    strerror(error));
	close(fd);
}
ATF_TC_CLEANUP(fionbio_takes_no_gate, tc)
{
	park_cleanup();
	zht_pool_cleanup(tc);
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, invalidate_races_parked_verb);
	ATF_TP_ADD_TC(tp, fionbio_every_handle);
	ATF_TP_ADD_TC(tp, fionbio_takes_no_gate);
	return (atf_no_error());
}
