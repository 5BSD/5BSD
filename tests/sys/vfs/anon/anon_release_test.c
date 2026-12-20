/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * The last anchor's release of an anonymous mount beside a competing
 * unmount, and orphans (anonymous-mounts-tmpfs-nullfs.md, 3.1, 3.3 and
 * section 12; issue 2026-12-06-anon-release-races-failed-fsid-unmount-orphan.md).
 *
 * The races are made deterministic with the test kernel's unmount hold
 * (options VFS_TEST_HOOKS, GENERIC-TEST): a non-forced or forced unmount by
 * FSID is held after it has set MNTK_UNMOUNT, the last anchor is closed in
 * a child, and a guest dtrace(1) reports whether that close sleeps in the
 * release's wait ("anonrel") or returns.  R1-6 and R1-7 hold a TrustedZFS
 * verb's deferred anchor drop instead (the anchor drop hold of the same
 * option, keyed to the pid of the child expected to drop, so the case's own
 * exit can never park on it).  Without the holds the cases skip
 * with DEFERRED_TEST_KERNEL_TIER.  Every wait is on an event: the hold's
 * own wait sysctl, a pipe, a child's exit, or the observer's output.
 */

#include <sys/param.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/wait.h>

#include <signal.h>

#include <trustedzfs.h>

#include "zfshandle_test_helpers.h"
#include "anon_test.h"
#include "test_common.h"	/* tests/sys/security/oes */

#define	ANON_SIZE	"4m"
#define	HOLD_FSID	"debug.vfs.test_unmount_hold_fsid"
#define	HOLD_WAIT	"debug.vfs.test_unmount_hold_wait"
#define	HOLD_RELEASE	"debug.vfs.test_unmount_hold_release"
#define	FAIL_FSID	"debug.vfs.test_unmount_fail_fsid"
#define	DROP_FSID	"debug.vfs.test_unmount_drop_hold_fsid"
#define	DROP_WAIT	"debug.vfs.test_unmount_drop_hold_wait"
#define	DROP_RELEASE	"debug.vfs.test_unmount_drop_hold_release"
#define	DROP_PID	"debug.vfs.test_unmount_drop_hold_pid"
/* The wait message of the release's wait (vfs_anon_release()). */
#define	RELEASE_WMESG	"anonrel"
/* The work-directory file naming the case's mount for its cleanup. */
#define	FSID_FILE	"fsid"

static void
require_hooks(void)
{
	size_t len;

	len = 0;
	if (sysctlbyname(HOLD_FSID, NULL, &len, NULL, 0) != 0)
		atf_tc_skip("DEFERRED_TEST_KERNEL_TIER: needs the unmount hold "
		    "of the test kernel (GENERIC-TEST, %s)", HOLD_FSID);
}

static void
set_fsid(const char *knob, const fsid_t *fsid)
{

	ATF_REQUIRE_MSG(sysctlbyname(knob, NULL, NULL, fsid,
	    sizeof(*fsid)) == 0, "%s: %s", knob, strerror(errno));
}

static void
hold_write(const char *knob)
{
	int one = 1;

	ATF_REQUIRE_MSG(sysctlbyname(knob, NULL, NULL, &one,
	    sizeof(one)) == 0, "%s: %s", knob, strerror(errno));
}

/*
 * R1-6 and R1-7 need the anchor drop hold too.  A test kernel that has the
 * unmount hold but not the drop hold predates it: a failure, not a tier
 * skip (a stale GENERIC-TEST must not pass silently).
 */
static void
require_drop_hold(void)
{
	size_t len;

	require_hooks();
	len = 0;
	if (sysctlbyname(DROP_PID, NULL, &len, NULL, 0) != 0)
		atf_tc_fail("the test kernel predates %s (rebuild GENERIC-TEST)",
		    DROP_PID);
}

/*
 * Arm the drop hold for one anchor drop of fsid by pid only (a child that
 * waits for its go), so no other drop, the case's own exit included, can
 * park.
 */
static void
arm_drop(pid_t pid, const fsid_t *fsid)
{
	int p;

	p = (int)pid;
	ATF_REQUIRE_MSG(sysctlbyname(DROP_PID, NULL, NULL, &p,
	    sizeof(p)) == 0, "%s: %s", DROP_PID, strerror(errno));
	set_fsid(DROP_FSID, fsid);
}

/* Disarm the drop hold (the dropper it named is gone). */
static void
disarm_drop(void)
{
	static const fsid_t zero;
	int p = 0;

	(void)sysctlbyname(DROP_PID, NULL, NULL, &p, sizeof(p));
	(void)sysctlbyname(DROP_FSID, NULL, NULL, &zero, sizeof(zero));
}

/* Remember the mount for the cleanup, which runs in another process. */
static void
save_fsid(const fsid_t *fsid)
{
	FILE *f;

	f = fopen(FSID_FILE, "w");
	ATF_REQUIRE(f != NULL);
	ATF_REQUIRE(fwrite(fsid, sizeof(*fsid), 1, f) == 1);
	ATF_REQUIRE(fclose(f) == 0);
}

/*
 * Cleanup: let any held unmount or drop go, disarm every point, and force the
 * case's mount off the list if it is still there.
 */
static void
release_cleanup(void)
{
	static const fsid_t zero;
	char name[64];
	fsid_t fsid;
	FILE *f;
	int one = 1, zpid = 0;

	(void)sysctlbyname(HOLD_RELEASE, NULL, NULL, &one, sizeof(one));
	(void)sysctlbyname(HOLD_FSID, NULL, NULL, &zero, sizeof(zero));
	(void)sysctlbyname(FAIL_FSID, NULL, NULL, &zero, sizeof(zero));
	(void)sysctlbyname(DROP_FSID, NULL, NULL, &zero, sizeof(zero));
	(void)sysctlbyname(DROP_PID, NULL, NULL, &zpid, sizeof(zpid));
	(void)sysctlbyname(DROP_RELEASE, NULL, NULL, &one, sizeof(one));
	f = fopen(FSID_FILE, "r");
	if (f == NULL)
		return;
	if (fread(&fsid, sizeof(fsid), 1, f) == 1) {
		anon_fsid_name(&fsid, name, sizeof(name));
		(void)unmount(name, MNT_BYFSID | MNT_FORCE);
	}
	fclose(f);
}

static int
anon_tmpfs_req(void)
{
	struct anon_iov a;
	int fd;

	memset(&a, 0, sizeof(a));
	anon_iov_add(&a, "size", ANON_SIZE);
	fd = mount_anon("tmpfs", a.iov, a.n, -1, 0);
	ATF_REQUIRE_MSG(fd >= 0, "mount_anon tmpfs: %s", strerror(errno));
	return (fd);
}

/*
 * A child that unmounts by FSID with flags once told to on a pipe; it holds
 * no anchor (a copy would anchor the mount itself).  Exits with the errno.
 */
static pid_t
unmounter(const char *fsidname, int flags, int *gop)
{
	pid_t pid;
	int go[2];
	char c;

	ATF_REQUIRE(pipe(go) == 0);
	(void)fflush(NULL);
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		if (dup2(go[0], 3) != 3)
			_exit(126);
		closefrom(4);
		if (read(3, &c, 1) != 1)
			_exit(125);
		_exit(unmount(fsidname, MNT_BYFSID | flags) == 0 ? 0 : errno);
	}
	close(go[0]);
	*gop = go[1];
	return (pid);
}

/*
 * A child holding anchor as its only descriptor besides the pipe; told to,
 * it closes the anchor (the mount's last) and exits 0, or with close's
 * errno.
 */
static pid_t
closer(int anchor, int *gop)
{
	pid_t pid;
	int go[2];
	char c;

	ATF_REQUIRE(pipe(go) == 0);
	(void)fflush(NULL);
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		int a, g;

		/* Above the low descriptors, so the dup2s cannot collide. */
		a = fcntl(anchor, F_DUPFD, 10);
		g = fcntl(go[0], F_DUPFD, 10);
		if (a < 0 || g < 0 || dup2(g, 3) != 3 || dup2(a, 4) != 4)
			_exit(126);
		closefrom(5);
		if (read(3, &c, 1) != 1)
			_exit(125);
		_exit(close(4) == 0 ? 0 : errno);
	}
	close(go[0]);
	*gop = go[1];
	return (pid);
}

/*
 * The observer: a guest dtrace(1) whose clauses match only the watched pid,
 * passed as the macro argument $1 so dtrace never grabs it.  "slept" when
 * it sleeps with the wait message wmesg, "exited" when it exits; extra:
 * more clauses (D program text, $1 the watched pid).
 */
static FILE *
observer_x(pid_t watched, const char *wmesg, const char *extra,
    pid_t *dtracep)
{
	char pidarg[32], script[1024], line[128];
	FILE *out;
	pid_t pid;
	int pout[2];
	bool armed;

	ATF_REQUIRE(pipe(pout) == 0);
	snprintf(pidarg, sizeof(pidarg), "%d", (int)watched);
	ATF_REQUIRE((size_t)snprintf(script, sizeof(script),
	    "BEGIN { printf(\"armed\\n\"); } %s "
	    "sched:::sleep /pid == $1 && "
	    "stringof(curthread->td_wmesg) == \"%s\"/ "
	    "{ printf(\"slept\\n\"); exit(0); } "
	    "proc:::exit /pid == $1/ "
	    "{ printf(\"exited\\n\"); exit(0); }", extra, wmesg) <
	    sizeof(script));
	(void)fflush(NULL);
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		if (dup2(pout[1], STDOUT_FILENO) != STDOUT_FILENO)
			_exit(126);
		closefrom(3);
		execl("/usr/sbin/dtrace", "dtrace", "-q", "-n", script,
		    pidarg, (char *)NULL);
		_exit(127);
	}
	close(pout[1]);
	out = fdopen(pout[0], "r");
	ATF_REQUIRE(out != NULL);
	armed = false;
	while (!armed && fgets(line, sizeof(line), out) != NULL)
		armed = strcmp(line, "armed\n") == 0;
	ATF_REQUIRE_MSG(armed, "dtrace exited before arming");
	*dtracep = pid;
	return (out);
}

static FILE *
observer(pid_t watched, const char *wmesg, pid_t *dtracep)
{

	return (observer_x(watched, wmesg, "", dtracep));
}

/*
 * Everything the observer printed until its exit: true for the sleep it
 * watches for.  With joinedp, "anon-mount N" lines (observer_x's extra
 * clause; DTrace does not order lines from different CPUs) leave the last
 * N there, -1 when none came.  dtrace(1) ends its output with an empty
 * line after exit(), which carries nothing.
 */
static bool
observed_wait_x(FILE *out, pid_t dtrace, int *joinedp)
{
	char line[128];
	int n, status;
	bool ended, waited;

	ended = waited = false;
	if (joinedp != NULL)
		*joinedp = -1;
	while (fgets(line, sizeof(line), out) != NULL) {
		if (strcmp(line, "\n") == 0)
			continue;
		if (strcmp(line, "slept\n") == 0)
			ended = waited = true;
		else if (strcmp(line, "exited\n") == 0)
			ended = true;
		else if (joinedp != NULL &&
		    sscanf(line, "anon-mount %d", &n) == 1)
			*joinedp = n;
		else
			ATF_REQUIRE_MSG(false, "unexpected observer line "
			    "\"%.*s\"", (int)strcspn(line, "\n"), line);
	}
	fclose(out);
	status = anon_wait_exit(dtrace);
	ATF_REQUIRE_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "dtrace: status %#x", status);
	ATF_REQUIRE_MSG(ended, "dtrace exited with no event");
	return (waited);
}

static bool
observed_wait(FILE *out, pid_t dtrace)
{

	return (observed_wait_x(out, dtrace, NULL));
}

static int
exit_code(pid_t pid)
{
	int status;

	status = anon_wait_exit(pid);
	ATF_REQUIRE_MSG(WIFEXITED(status), "child %d: status %#x", (int)pid,
	    status);
	return (WEXITSTATUS(status));
}

/*
 * With dtrace, the case also needs dtraceall, which the plane refuses to
 * load late: preload it (Makefile).
 */
#define	RELEASE_CASE(name, descr, dtrace)				\
	ATF_TC_WITH_CLEANUP(name);					\
	ATF_TC_HEAD(name, tc)						\
	{								\
		atf_tc_set_md_var(tc, "descr", descr);			\
		atf_tc_set_md_var(tc, "require.user", "root");		\
		if (dtrace) {						\
			atf_tc_set_md_var(tc, "require.progs",		\
			    "dtrace");					\
			atf_tc_set_md_var(tc, "require.kmods",		\
			    "dtraceall");				\
		}							\
		atf_tc_set_md_var(tc, "is.exclusive", "true");		\
		atf_tc_set_md_var(tc, "timeout", "300");		\
	}								\
	ATF_TC_CLEANUP(name, tc)					\
	{								\
		release_cleanup();					\
	}

/*
 * R1-0 (stays: dounmount() for every caller but the anchor's release).  An
 * unmount by FSID while another unmount of the mount is in progress fails
 * EBUSY, forced or not, and the first unmount's failure leaves the mount
 * as it was.  The release's own errno (EINPROGRESS, MNT_BYCAP only) never
 * reaches unmount(2).
 */
RELEASE_CASE(r1_competing_unmount_ebusy,
    "R1-0: an unmount beside an unmount in progress fails EBUSY, forced or "
    "not (unchanged for every caller but the anchor's release)", false);
ATF_TC_BODY(r1_competing_unmount_ebusy, tc)
{
	char fsidname[64];
	fsid_t fsid;
	pid_t um;
	u_int mounts, orphans;
	int anchor, f, go;

	require_hooks();
	mounts = ANON_MOUNTS();
	orphans = ANON_ORPHANS();
	anchor = anon_tmpfs_req();
	anon_fsid_of(anchor, &fsid);
	save_fsid(&fsid);
	anon_fsid_name(&fsid, fsidname, sizeof(fsidname));
	f = openat(anchor, "busy", O_CREAT | O_RDWR, 0600);
	ATF_REQUIRE(f >= 0);

	set_fsid(HOLD_FSID, &fsid);
	um = unmounter(fsidname, 0, &go);
	ATF_REQUIRE(write(go, "g", 1) == 1);
	hold_write(HOLD_WAIT);
	ATF_CHECK_ERRNO(EBUSY, unmount(fsidname, MNT_BYFSID) == -1);
	ATF_CHECK_ERRNO(EBUSY,
	    unmount(fsidname, MNT_BYFSID | MNT_FORCE) == -1);
	hold_write(HOLD_RELEASE);
	ATF_CHECK_EQ_MSG(EBUSY, exit_code(um),
	    "the held non-forced unmount with a file open did not fail EBUSY");
	close(go);

	ATF_CHECK(anon_listed(&fsid, NULL));
	ATF_CHECK_EQ(orphans, ANON_ORPHANS());
	ATF_CHECK(write(f, "x", 1) == 1);
	ATF_REQUIRE(close(f) == 0);
	ATF_REQUIRE(close(anchor) == 0);
	ATF_CHECK(!anon_listed(&fsid, NULL));
	ATF_CHECK_EQ(mounts, ANON_MOUNTS());
	ATF_CHECK_EQ(orphans, ANON_ORPHANS());
}

/*
 * The race of the orphan issue, route 1: the last anchor closes while an
 * unmount by FSID is held past its MNTK_UNMOUNT test.  The closer must sleep
 * in the release's wait (first event "anonrel"), and when the held unmount
 * ends the release finishes the job.  With forced false, the held unmount
 * is not forced and fails EBUSY (a file is open inside), and the release
 * then unmounts; with forced true, the held unmount succeeds and the release
 * is woken by vfs_mount_destroy() and drops its reference (no "mntref"
 * deadlock).  Either way the mount is gone and no orphan is left.
 */
static void
release_race(bool forced)
{
	char fsidname[64];
	fsid_t fsid;
	FILE *out;
	pid_t cl, dtrace, um;
	u_int mounts, orphans;
	int anchor, clgo, f, umgo;
	bool waited;

	require_hooks();
	mounts = ANON_MOUNTS();
	orphans = ANON_ORPHANS();
	anchor = anon_tmpfs_req();
	anon_fsid_of(anchor, &fsid);
	save_fsid(&fsid);
	anon_fsid_name(&fsid, fsidname, sizeof(fsidname));
	f = openat(anchor, "busy", O_CREAT | O_RDWR, 0600);
	ATF_REQUIRE(f >= 0);
	cl = closer(anchor, &clgo);
	ATF_REQUIRE(close(anchor) == 0);	/* the closer's is the last */

	set_fsid(HOLD_FSID, &fsid);
	um = unmounter(fsidname, forced ? MNT_FORCE : 0, &umgo);
	ATF_REQUIRE(write(umgo, "g", 1) == 1);
	hold_write(HOLD_WAIT);

	out = observer(cl, RELEASE_WMESG, &dtrace);
	ATF_REQUIRE(write(clgo, "g", 1) == 1);
	waited = observed_wait(out, dtrace);
	hold_write(HOLD_RELEASE);
	ATF_CHECK_EQ_MSG(forced ? 0 : EBUSY, exit_code(um),
	    "the held unmount (forced %d)", forced);
	ATF_CHECK_EQ_MSG(0, exit_code(cl), "the last anchor's close");
	close(umgo);
	close(clgo);
	ATF_REQUIRE_MSG(waited, "the last anchor's release returned beside "
	    "the unmount in progress instead of waiting for it (orphans %u, "
	    "listed %d)", ANON_ORPHANS() - orphans, anon_listed(&fsid, NULL));
	ATF_CHECK_MSG(!anon_listed(&fsid, NULL),
	    "the mount is still listed after both unmounts");
	ATF_CHECK_EQ(mounts, ANON_MOUNTS());
	ATF_CHECK_EQ(orphans, ANON_ORPHANS());
	close(f);
}

RELEASE_CASE(r1_release_waits_failed_unmount,
    "R1-1: the last anchor's release waits for a held non-forced FSID "
    "unmount, which fails, then unmounts: no orphan", true);
ATF_TC_BODY(r1_release_waits_failed_unmount, tc)
{

	release_race(false);
}

RELEASE_CASE(r1_release_waits_succeeded_unmount,
    "R1-2: the last anchor's release waits for a held forced FSID unmount, "
    "which succeeds, and lets its vfs_mount_destroy() finish", true);
ATF_TC_BODY(r1_release_waits_succeeded_unmount, tc)
{

	release_race(true);
}

/*
 * R1-3 (3.3, the cause left).  A release whose forced VFS_UNMOUNT fails
 * leaves the mount listed with no anchor: counted in vfs.anon_orphans until
 * a forced unmount by FSID removes it (until mapped-state K1).
 */
RELEASE_CASE(r1_orphan_counted_and_forced_off,
    "R1-3: a failed release leaves a counted orphan; a forced FSID unmount "
    "removes it", false);
ATF_TC_BODY(r1_orphan_counted_and_forced_off, tc)
{
	char fsidname[64];
	fsid_t fsid;
	u_int mounts, orphans;
	int anchor;

	require_hooks();
	mounts = ANON_MOUNTS();
	orphans = ANON_ORPHANS();
	anchor = anon_tmpfs_req();
	anon_fsid_of(anchor, &fsid);
	save_fsid(&fsid);
	anon_fsid_name(&fsid, fsidname, sizeof(fsidname));
	set_fsid(FAIL_FSID, &fsid);
	ATF_REQUIRE(close(anchor) == 0);
	ATF_CHECK_MSG(anon_listed(&fsid, NULL),
	    "the failed release unlisted the mount");
	ATF_CHECK_EQ(mounts + 1, ANON_MOUNTS());
	ATF_CHECK_EQ(orphans + 1, ANON_ORPHANS());
	ATF_CHECK_MSG(unmount(fsidname, MNT_BYFSID | MNT_FORCE) == 0,
	    "forced FSID unmount of the orphan: %s", strerror(errno));
	ATF_CHECK(!anon_listed(&fsid, NULL));
	ATF_CHECK_EQ(mounts, ANON_MOUNTS());
	ATF_CHECK_EQ(orphans, ANON_ORPHANS());
}

/*
 * R1-4 (AM3 review 1 L5).  A TrustedZFS dataset whose last anchor's release
 * failed is an orphan; the next claim adopts it through vfs_anon_join():
 * the same mount, the count stops, the data is there, and the new anchors'
 * close unmounts it.
 */
ATF_TC_WITH_CLEANUP(r1_zfs_orphan_adopted);
ATF_TC_HEAD(r1_zfs_orphan_adopted, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "R1-4: a TrustedZFS orphan is adopted by the next claim through "
	    "vfs_anon_join()");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.progs", "zpool zfs");
	atf_tc_set_md_var(tc, "is.exclusive", "true");
	atf_tc_set_md_var(tc, "timeout", "300");
}
ATF_TC_CLEANUP(r1_zfs_orphan_adopted, tc)
{

	release_cleanup();
	zht_pool_cleanup(tc);
}
ATF_TC_BODY(r1_zfs_orphan_adopted, tc)
{
	char data[16], ds[256];
	fsid_t fsid, fsid2;
	u_int mounts, orphans;
	ssize_t n;
	int dirfd, dirfd2, fd, zfd, zfd2;

	require_hooks();
	zht_require(tc);
	zht_pool_create(tc);
	snprintf(ds, sizeof(ds), "%s/data", zht_pool);
	ATF_REQUIRE_EQ(0, zht_systemf("zfs create -o mountpoint=none %s", ds));
	mounts = ANON_MOUNTS();
	orphans = ANON_ORPHANS();

	zfd = tzfs_open(ds, ZH_MOUNT, 0);
	ATF_REQUIRE_MSG(zfd >= 0, "tzfs_open %s: %s", ds, strerror(errno));
	dirfd = tzfs_mount(zfd, false);
	ATF_REQUIRE_MSG(dirfd >= 0, "tzfs_mount: %s", strerror(errno));
	fd = openat(dirfd, "kept", O_CREAT | O_WRONLY, 0644);
	ATF_REQUIRE(fd >= 0);
	ATF_REQUIRE(write(fd, "orphan", 6) == 6);
	ATF_REQUIRE(close(fd) == 0);
	anon_fsid_of(dirfd, &fsid);
	save_fsid(&fsid);

	set_fsid(FAIL_FSID, &fsid);
	ATF_REQUIRE(close(dirfd) == 0);
	ATF_REQUIRE(close(zfd) == 0);
	ATF_REQUIRE_MSG(anon_listed(&fsid, NULL),
	    "the failed release unlisted the mount");
	ATF_CHECK_EQ(mounts + 1, ANON_MOUNTS());
	ATF_CHECK_EQ(orphans + 1, ANON_ORPHANS());

	zfd2 = tzfs_open(ds, ZH_MOUNT, 0);
	ATF_REQUIRE_MSG(zfd2 >= 0, "tzfs_open %s: %s", ds, strerror(errno));
	dirfd2 = tzfs_mount(zfd2, false);
	ATF_REQUIRE_MSG(dirfd2 >= 0, "claim of the orphan: %s",
	    strerror(errno));
	anon_fsid_of(dirfd2, &fsid2);
	ATF_CHECK_MSG(memcmp(&fsid, &fsid2, sizeof(fsid)) == 0,
	    "the claim mounted afresh instead of adopting the orphan");
	ATF_CHECK_EQ(mounts + 1, ANON_MOUNTS());
	ATF_CHECK_EQ(orphans, ANON_ORPHANS());
	fd = openat(dirfd2, "kept", O_RDONLY);
	ATF_REQUIRE(fd >= 0);
	n = read(fd, data, sizeof(data));
	ATF_CHECK(n == 6 && memcmp(data, "orphan", 6) == 0);
	close(fd);

	ATF_REQUIRE(close(dirfd2) == 0);
	ATF_REQUIRE(close(zfd2) == 0);
	ATF_CHECK(!anon_listed(&fsid, NULL));
	ATF_CHECK_EQ(mounts, ANON_MOUNTS());
	ATF_CHECK_EQ(orphans, ANON_ORPHANS());
}


/*
 * A child that runs one TrustedZFS verb on zfd once told to: ZFD_UNMOUNT
 * (unmount true) or ZFD_INFO, a read verb.  Exits 0, or with the errno.
 */
static pid_t
verb_child(int zfd, bool unmount, int *gop)
{
	struct zfd_info_args info;
	pid_t pid;
	int go[2];
	char c;

	ATF_REQUIRE(pipe(go) == 0);
	(void)fflush(NULL);
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		close(go[1]);
		if (read(go[0], &c, 1) != 1)
			_exit(125);
		if (unmount)
			_exit(tzfs_unmount(zfd) == 0 ? 0 : errno);
		memset(&info, 0, sizeof(info));
		_exit(tzfs_info(zfd, &info) == 0 ? 0 : errno);
	}
	close(go[0]);
	*gop = go[1];
	return (pid);
}

/*
 * R1-5 (anon-mounts-r1 review 1 L1).  ZFD_UNMOUNT drops a handle's anchor;
 * when it is the last and an unmount by FSID is in progress, the release
 * waits for that unmount (R1-1).  The wait must not hold the TrustedZFS
 * namespace lock, which every verb takes: a read verb on the dataset runs
 * to its end meanwhile instead of sleeping on the lock.  Before the fix the
 * drop ran under the lock held exclusive.
 */
ATF_TC_WITH_CLEANUP(r1_zfs_release_wait_outside_namespace_lock);
ATF_TC_HEAD(r1_zfs_release_wait_outside_namespace_lock, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "R1-5: a ZFD_UNMOUNT whose last-anchor release waits for a held "
	    "FSID unmount does not hold the TrustedZFS namespace lock");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.progs", "dtrace zpool zfs");
	atf_tc_set_md_var(tc, "require.kmods", "dtraceall");
	atf_tc_set_md_var(tc, "is.exclusive", "true");
	atf_tc_set_md_var(tc, "timeout", "300");
}
ATF_TC_CLEANUP(r1_zfs_release_wait_outside_namespace_lock, tc)
{

	release_cleanup();
	zht_pool_cleanup(tc);
}
ATF_TC_BODY(r1_zfs_release_wait_outside_namespace_lock, tc)
{
	char ds[256], fsidname[64];
	fsid_t fsid;
	FILE *out;
	pid_t dtrace, rd, um, un;
	u_int mounts, orphans;
	int dirfd, f, rdgo, umgo, ungo, zfd;
	bool unmount_waited, verb_waited;

	require_hooks();
	zht_require(tc);
	zht_pool_create(tc);
	snprintf(ds, sizeof(ds), "%s/data", zht_pool);
	ATF_REQUIRE_EQ(0, zht_systemf("zfs create -o mountpoint=none %s", ds));
	mounts = ANON_MOUNTS();
	orphans = ANON_ORPHANS();

	zfd = tzfs_open(ds, ZH_MOUNT, 0);
	ATF_REQUIRE_MSG(zfd >= 0, "tzfs_open %s: %s", ds, strerror(errno));
	dirfd = tzfs_mount(zfd, false);
	ATF_REQUIRE_MSG(dirfd >= 0, "tzfs_mount: %s", strerror(errno));
	anon_fsid_of(dirfd, &fsid);
	save_fsid(&fsid);
	anon_fsid_name(&fsid, fsidname, sizeof(fsidname));
	/* A file open inside: the held non-forced unmount then fails. */
	f = openat(dirfd, "busy", O_CREAT | O_RDWR, 0600);
	ATF_REQUIRE(f >= 0);
	ATF_REQUIRE(close(dirfd) == 0);	/* the handle's anchor is the last */
	un = verb_child(zfd, true, &ungo);
	rd = verb_child(zfd, false, &rdgo);

	set_fsid(HOLD_FSID, &fsid);
	um = unmounter(fsidname, 0, &umgo);
	ATF_REQUIRE(write(umgo, "g", 1) == 1);
	hold_write(HOLD_WAIT);

	out = observer(un, RELEASE_WMESG, &dtrace);
	ATF_REQUIRE(write(ungo, "g", 1) == 1);
	unmount_waited = observed_wait(out, dtrace);
	/* ZFD_UNMOUNT now waits for the held unmount, wherever it waits. */
	out = observer(rd, "TrustedZFS namespace", &dtrace);
	ATF_REQUIRE(write(rdgo, "g", 1) == 1);
	verb_waited = observed_wait(out, dtrace);
	hold_write(HOLD_RELEASE);
	ATF_CHECK_EQ_MSG(EBUSY, exit_code(um), "the held unmount");
	ATF_CHECK_EQ_MSG(0, exit_code(un), "ZFD_UNMOUNT");
	ATF_CHECK_EQ_MSG(0, exit_code(rd), "ZFD_INFO");
	close(umgo);
	close(ungo);
	close(rdgo);
	ATF_REQUIRE_MSG(unmount_waited, "the last anchor's release returned "
	    "beside the unmount in progress instead of waiting for it");
	ATF_CHECK_MSG(!verb_waited, "ZFD_INFO slept on the TrustedZFS "
	    "namespace lock while ZFD_UNMOUNT's release waited");
	ATF_CHECK(!anon_listed(&fsid, NULL));
	ATF_CHECK_EQ(mounts, ANON_MOUNTS());
	ATF_CHECK_EQ(orphans, ANON_ORPHANS());
	close(f);
	ATF_REQUIRE(close(zfd) == 0);
}


/* The report of mount_child(): ZFD_MOUNT's errno. */
struct mount_rep {
	int	error;
};

/*
 * A child that runs ZFD_MOUNT (read-only when rdonly) on zfd once told to,
 * writes a struct mount_rep to *repp's pipe and exits 0; the root
 * descriptor it got closes at its exit, the handle's own anchor stays
 * (the handle is the case's file).
 */
static pid_t
mount_child(int zfd, bool rdonly, int *gop, int *repp)
{
	struct mount_rep rep;
	pid_t pid;
	int go[2], out[2];
	char c;

	ATF_REQUIRE(pipe(go) == 0);
	ATF_REQUIRE(pipe(out) == 0);
	(void)fflush(NULL);
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		close(go[1]);
		close(out[0]);
		if (read(go[0], &c, 1) != 1)
			_exit(125);
		memset(&rep, 0, sizeof(rep));
		if (tzfs_mount(zfd, rdonly) < 0)
			rep.error = errno;
		_exit(write(out[1], &rep, sizeof(rep)) == sizeof(rep) ? 0 :
		    123);
	}
	close(go[0]);
	close(out[1]);
	*gop = go[1];
	*repp = out[0];
	return (pid);
}

/*
 * Wait until the anchor drop hold holds a drop (its wait sysctl, written
 * in a child), or until pid exits first, which then never dropped an
 * anchor of the armed mount: false, with pid's status in *statusp and
 * the hold disarmed.
 */
static bool
drop_held_or_exit(pid_t pid, int *statusp)
{
	pid_t got, w;
	int one, status;

	(void)fflush(NULL);
	w = fork();
	ATF_REQUIRE(w >= 0);
	if (w == 0) {
		one = 1;
		_exit(sysctlbyname(DROP_WAIT, NULL, NULL, &one,
		    sizeof(one)) == 0 ? 0 : 1);
	}
	while ((got = waitpid(-1, &status, 0)) == -1)
		ATF_REQUIRE_MSG(errno == EINTR, "waitpid: %s", strerror(errno));
	ATF_REQUIRE_MSG(got == w || got == pid, "child %d exited", (int)got);
	if (got == w) {
		ATF_REQUIRE_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
		    "%s: status %#x", DROP_WAIT, status);
		return (true);
	}
	*statusp = status;
	disarm_drop();
	(void)kill(w, SIGKILL);
	(void)anon_wait_exit(w);
	return (false);
}

static void
mount_report(int rep, struct mount_rep *r)
{

	ATF_REQUIRE_EQ_MSG((ssize_t)sizeof(*r), read(rep, r, sizeof(*r)),
	    "no report from the ZFD_MOUNT child");
	close(rep);
}

/*
 * R1-6 (followups review 1 L4).  A ZFD_MOUNT refused for its mode (a
 * read-only claim of a read-write mount: EEXIST) gives back the anchor its
 * join took after the namespace lock, as ZFD_UNMOUNT does (R1-5): while
 * that drop is held (debug.vfs.test_unmount_drop_hold_fsid), a read verb
 * on the dataset runs to its end instead of sleeping on the lock.
 */
ATF_TC_WITH_CLEANUP(r1_zfs_mismatch_drop_outside_namespace_lock);
ATF_TC_HEAD(r1_zfs_mismatch_drop_outside_namespace_lock, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "R1-6: a ZFD_MOUNT refused for its mode drops its joined anchor "
	    "without the TrustedZFS namespace lock");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.progs", "dtrace zpool zfs");
	atf_tc_set_md_var(tc, "require.kmods", "dtraceall");
	atf_tc_set_md_var(tc, "is.exclusive", "true");
	atf_tc_set_md_var(tc, "timeout", "300");
}
ATF_TC_CLEANUP(r1_zfs_mismatch_drop_outside_namespace_lock, tc)
{

	release_cleanup();
	zht_pool_cleanup(tc);
}
ATF_TC_BODY(r1_zfs_mismatch_drop_outside_namespace_lock, tc)
{
	struct mount_rep rep;
	char ds[256];
	fsid_t fsid;
	FILE *out;
	pid_t dtrace, mc, rd;
	u_int mounts;
	int dirfd, mcgo, mcrep, rdgo, status, zfd, zfd2;
	bool verb_waited;

	require_drop_hold();
	zht_require(tc);
	zht_pool_create(tc);
	snprintf(ds, sizeof(ds), "%s/data", zht_pool);
	ATF_REQUIRE_EQ(0, zht_systemf("zfs create -o mountpoint=none %s", ds));

	zfd = tzfs_open(ds, ZH_MOUNT, 0);
	ATF_REQUIRE_MSG(zfd >= 0, "tzfs_open %s: %s", ds, strerror(errno));
	dirfd = tzfs_mount(zfd, false);
	ATF_REQUIRE_MSG(dirfd >= 0, "tzfs_mount: %s", strerror(errno));
	anon_fsid_of(dirfd, &fsid);
	save_fsid(&fsid);
	mounts = ANON_MOUNTS();
	zfd2 = tzfs_open(ds, ZH_MOUNT, 0);
	ATF_REQUIRE_MSG(zfd2 >= 0, "tzfs_open %s: %s", ds, strerror(errno));

	mc = mount_child(zfd2, true, &mcgo, &mcrep);
	arm_drop(mc, &fsid);
	ATF_REQUIRE(write(mcgo, "g", 1) == 1);
	status = 0;
	ATF_REQUIRE_MSG(drop_held_or_exit(mc, &status), "the refused "
	    "ZFD_MOUNT ended (status %#x) without dropping an anchor", status);
	/* The mismatch drop is held, wherever it is. */
	rd = verb_child(zfd, false, &rdgo);
	out = observer(rd, "TrustedZFS namespace", &dtrace);
	ATF_REQUIRE(write(rdgo, "g", 1) == 1);
	verb_waited = observed_wait(out, dtrace);
	hold_write(DROP_RELEASE);
	ATF_CHECK_EQ_MSG(0, exit_code(mc), "the ZFD_MOUNT child");
	mount_report(mcrep, &rep);
	ATF_CHECK_EQ_MSG(EEXIST, rep.error, "read-only claim of a read-write "
	    "mount: %s", strerror(rep.error));
	ATF_CHECK_EQ_MSG(0, exit_code(rd), "ZFD_INFO");
	close(mcgo);
	close(rdgo);
	ATF_CHECK_MSG(!verb_waited, "ZFD_INFO slept on the TrustedZFS "
	    "namespace lock while the refused ZFD_MOUNT's drop was held");
	/* Not the last anchor: the mount stays for zfd's. */
	ATF_CHECK(anon_listed(&fsid, NULL));
	ATF_CHECK_EQ(mounts, ANON_MOUNTS());
	ATF_REQUIRE(close(zfd2) == 0);
	ATF_REQUIRE(close(dirfd) == 0);
	ATF_REQUIRE(close(zfd) == 0);
	ATF_CHECK(!anon_listed(&fsid, NULL));
	ATF_CHECK_EQ(mounts - 1, ANON_MOUNTS());
}

/*
 * R1-7 (followups review 1 L4).  Between ZFD_UNMOUNT's unlock and its
 * deferred drop (held here) the mount is still anchored and not busy: a
 * ZFD_MOUNT of the same mode on another handle joins it (trustedzfs:::
 * anon-mount reports a join; a ZFS fsid would not tell a fresh mount of
 * the same dataset apart) without waiting on the namespace lock, as
 * zfshandle.h's anchor contract allows.  The unmount's drop is then not
 * the last, and the mount stays for the joiner's handle.
 */
ATF_TC_WITH_CLEANUP(r1_zfs_join_before_deferred_drop);
ATF_TC_HEAD(r1_zfs_join_before_deferred_drop, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "R1-7: a ZFD_MOUNT between ZFD_UNMOUNT's unlock and its deferred "
	    "drop joins the still-anchored mount");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.progs", "dtrace zpool zfs");
	atf_tc_set_md_var(tc, "require.kmods", "dtraceall");
	atf_tc_set_md_var(tc, "is.exclusive", "true");
	atf_tc_set_md_var(tc, "timeout", "300");
}
ATF_TC_CLEANUP(r1_zfs_join_before_deferred_drop, tc)
{

	release_cleanup();
	zht_pool_cleanup(tc);
}
ATF_TC_BODY(r1_zfs_join_before_deferred_drop, tc)
{
	struct mount_rep rep;
	char ds[256];
	fsid_t fsid;
	FILE *out;
	pid_t dtrace, mc, un;
	u_int mounts;
	int dirfd, joined, mcgo, mcrep, status, ungo, zfd, zfd2;
	bool mount_waited;

	require_drop_hold();
	zht_require(tc);
	zht_pool_create(tc);
	snprintf(ds, sizeof(ds), "%s/data", zht_pool);
	ATF_REQUIRE_EQ(0, zht_systemf("zfs create -o mountpoint=none %s", ds));

	zfd = tzfs_open(ds, ZH_MOUNT, 0);
	ATF_REQUIRE_MSG(zfd >= 0, "tzfs_open %s: %s", ds, strerror(errno));
	dirfd = tzfs_mount(zfd, false);
	ATF_REQUIRE_MSG(dirfd >= 0, "tzfs_mount: %s", strerror(errno));
	anon_fsid_of(dirfd, &fsid);
	save_fsid(&fsid);
	mounts = ANON_MOUNTS();
	ATF_REQUIRE(close(dirfd) == 0);	/* the handle's anchor is the last */
	zfd2 = tzfs_open(ds, ZH_MOUNT, 0);
	ATF_REQUIRE_MSG(zfd2 >= 0, "tzfs_open %s: %s", ds, strerror(errno));

	un = verb_child(zfd, true, &ungo);
	arm_drop(un, &fsid);
	ATF_REQUIRE(write(ungo, "g", 1) == 1);
	status = 0;
	ATF_REQUIRE_MSG(drop_held_or_exit(un, &status), "ZFD_UNMOUNT ended "
	    "(status %#x) without dropping its anchor", status);
	mc = mount_child(zfd2, false, &mcgo, &mcrep);
	/* arg2 of anon-mount: 1 for a join, 0 for a mount made afresh. */
	out = observer_x(mc, "TrustedZFS namespace",
	    "trustedzfs:::anon-mount /pid == $1/ "
	    "{ printf(\"anon-mount %d\\n\", (int)arg2); }", &dtrace);
	ATF_REQUIRE(write(mcgo, "g", 1) == 1);
	mount_waited = observed_wait_x(out, dtrace, &joined);
	hold_write(DROP_RELEASE);
	ATF_CHECK_EQ_MSG(0, exit_code(un), "ZFD_UNMOUNT");
	ATF_CHECK_EQ_MSG(0, exit_code(mc), "the ZFD_MOUNT child");
	mount_report(mcrep, &rep);
	close(ungo);
	close(mcgo);
	ATF_CHECK_MSG(!mount_waited, "ZFD_MOUNT slept on the TrustedZFS "
	    "namespace lock while ZFD_UNMOUNT's drop was held");
	ATF_REQUIRE_EQ_MSG(0, rep.error, "ZFD_MOUNT in the window: %s",
	    strerror(rep.error));
	ATF_CHECK_EQ_MSG(1, joined, "ZFD_MOUNT in the window: anon-mount "
	    "joined %d (1: joined, 0: mounted afresh, -1: no probe)", joined);
	ATF_CHECK(anon_listed(&fsid, NULL));
	ATF_CHECK_EQ(mounts, ANON_MOUNTS());
	ATF_REQUIRE(close(zfd2) == 0);
	ATF_CHECK(!anon_listed(&fsid, NULL));
	ATF_CHECK_EQ(mounts - 1, ANON_MOUNTS());
	ATF_REQUIRE(close(zfd) == 0);
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, r1_competing_unmount_ebusy);
	ATF_TP_ADD_TC(tp, r1_release_waits_failed_unmount);
	ATF_TP_ADD_TC(tp, r1_release_waits_succeeded_unmount);
	ATF_TP_ADD_TC(tp, r1_orphan_counted_and_forced_off);
	ATF_TP_ADD_TC(tp, r1_zfs_orphan_adopted);
	ATF_TP_ADD_TC(tp, r1_zfs_release_wait_outside_namespace_lock);
	ATF_TP_ADD_TC(tp, r1_zfs_mismatch_drop_outside_namespace_lock);
	ATF_TP_ADD_TC(tp, r1_zfs_join_before_deferred_drop);
	return (atf_no_error());
}
