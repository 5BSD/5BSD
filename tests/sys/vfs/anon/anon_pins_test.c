/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * Pins of the anonymous-mount behaviour the anonymous tmpfs/nullfs design
 * builds on (anonymous-mounts-tmpfs-nullfs.md, slice AM0, section 5.1).
 * Each case states what holds today; the ones the design changes say in
 * which slice they flip.
 *
 * AP-H3s (shutdown with a live anchor slept in "mntref" until the anchor
 * closed) was described only: it would hang the guest.  Since AM3 no
 * unmount waits for any anchor, and the guest shutdown case that replaces it
 * (AM-Z) holds anchors with anon_hold across a reboot(2) from the run's
 * shutdown script (vm-provider SHUTDOWN_SCRIPT).
 */

#include <sys/param.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/user.h>

#include <dirent.h>
#include <trustedzfs.h>

#include "zfshandle_test_helpers.h"
#include "anon_test.h"
#include "test_common.h"	/* tests/sys/security/oes */

/* A TrustedZFS dataset of the case's private pool, mountable by handle. */
static void
anon_zfs_setup(const atf_tc_t *tc, char *ds, size_t dslen)
{

	zht_require(tc);
	zht_pool_create(tc);
	snprintf(ds, dslen, "%s/data", zht_pool);
	ATF_REQUIRE_EQ(0, zht_systemf("zfs create %s", ds));
}

/* Claim ds with ZFD_MOUNT: *zfdp is the handle, the return the root fd. */
static int
anon_zfs_claim(const char *ds, int *zfdp)
{
	int dirfd;

	*zfdp = tzfs_open(ds, ZH_MOUNT, 0);
	ATF_REQUIRE_MSG(*zfdp >= 0, "tzfs_open %s: %s", ds, strerror(errno));
	dirfd = tzfs_mount(*zfdp, false);
	ATF_REQUIRE_MSG(dirfd >= 0, "tzfs_mount %s: %s", ds, strerror(errno));
	return (dirfd);
}

static void
anon_write_file(int dirfd, const char *name, const char *data)
{
	int fd;

	fd = openat(dirfd, name, O_CREAT | O_WRONLY | O_TRUNC, 0644);
	ATF_REQUIRE_MSG(fd >= 0, "create %s: %s", name, strerror(errno));
	ATF_REQUIRE_EQ((ssize_t)strlen(data), write(fd, data, strlen(data)));
	ATF_REQUIRE(close(fd) == 0);
}

#define	ANON_ZFS_CASE(name, descr)					\
	ATF_TC_WITH_CLEANUP(name);					\
	ATF_TC_HEAD(name, tc)						\
	{								\
		atf_tc_set_md_var(tc, "descr", descr);			\
		atf_tc_set_md_var(tc, "require.user", "root");		\
		atf_tc_set_md_var(tc, "require.progs", "zpool zfs");	\
		atf_tc_set_md_var(tc, "is.exclusive", "true");		\
	}								\
	ATF_TC_CLEANUP(name, tc)					\
	{								\
		zht_pool_cleanup(tc);					\
	}

/*
 * AP-Z1 (stays).  The root descriptor ZFD_MOUNT returns anchors the mount:
 * the handle's close leaves it, the root descriptor's close unmounts.
 */
ANON_ZFS_CASE(apz1_root_close_unmounts,
    "AP-Z1: the TrustedZFS root descriptor anchors; its close unmounts");
ATF_TC_BODY(apz1_root_close_unmounts, tc)
{
	char ds[256];
	fsid_t fsid;
	struct statfs sfs;
	int dirfd, zfd;

	anon_zfs_setup(tc, ds, sizeof(ds));
	dirfd = anon_zfs_claim(ds, &zfd);
	anon_fsid_of(dirfd, &fsid);
	ATF_REQUIRE(anon_listed(&fsid, &sfs));
	ATF_CHECK_STREQ(ANON_FSPATH, sfs.f_mntonname);

	ATF_REQUIRE(close(zfd) == 0);
	ATF_CHECK_MSG(anon_listed(&fsid, NULL),
	    "the handle's close unmounted while the root fd anchors");
	anon_write_file(dirfd, "still", "here");
	ATF_REQUIRE(close(dirfd) == 0);
	ATF_CHECK_MSG(!anon_listed(&fsid, NULL),
	    "the last anchor's close left the mount listed");
}

/* AP-Z1 (stays).  A second handle that joins the mount keeps it. */
ANON_ZFS_CASE(apz1_join_keeps_mount,
    "AP-Z1: a joined second TrustedZFS handle keeps the mount");
ATF_TC_BODY(apz1_join_keeps_mount, tc)
{
	char ds[256];
	fsid_t fsid, fsid2;
	int dirfd, dirfd2, zfd, zfd2;

	anon_zfs_setup(tc, ds, sizeof(ds));
	dirfd = anon_zfs_claim(ds, &zfd);
	anon_fsid_of(dirfd, &fsid);
	dirfd2 = anon_zfs_claim(ds, &zfd2);
	anon_fsid_of(dirfd2, &fsid2);
	ATF_REQUIRE_MSG(memcmp(&fsid, &fsid2, sizeof(fsid)) == 0,
	    "the second claim made a second mount instead of joining");

	ATF_REQUIRE(close(zfd) == 0);
	ATF_REQUIRE(close(dirfd) == 0);
	ATF_CHECK_MSG(anon_listed(&fsid, NULL),
	    "the first claimant's closes unmounted a joined mount");
	anon_write_file(dirfd2, "joined", "yes");
	ATF_REQUIRE(close(zfd2) == 0);
	ATF_REQUIRE(close(dirfd2) == 0);
	ATF_CHECK(!anon_listed(&fsid, NULL));
}

/*
 * AM-Z (AM3).  The root descriptor ZFD_MOUNT returns is an anchor of the VFS
 * anchor record: kinfo_file marks it (procstat's "anon_anchor") and only it,
 * it is close-on-exec, and the mount is counted in vfs.anon_mounts and goes
 * with its anchors.
 */
ANON_ZFS_CASE(amz_zfs_anchor_record,
    "AM-Z: the TrustedZFS root descriptor is an anchor of the VFS record");
ATF_TC_BODY(amz_zfs_anchor_record, tc)
{
	struct kinfo_file kif;
	char ds[256];
	fsid_t fsid;
	u_int base;
	int dirfd, sub, zfd;

	anon_zfs_setup(tc, ds, sizeof(ds));
	base = ANON_MOUNTS();
	dirfd = anon_zfs_claim(ds, &zfd);
	anon_fsid_of(dirfd, &fsid);
	ATF_CHECK_EQ(base + 1, ANON_MOUNTS());
	ATF_CHECK((fcntl(dirfd, F_GETFD) & FD_CLOEXEC) != 0);
	memset(&kif, 0, sizeof(kif));
	kif.kf_structsize = sizeof(kif);
	ATF_REQUIRE(fcntl(dirfd, F_KINFO, &kif) == 0);
	ATF_CHECK_EQ(KF_TYPE_VNODE, kif.kf_type);
	ATF_CHECK_MSG((kif.kf_flags & KF_FLAG_ANON_ANCHOR) != 0,
	    "the ZFS root descriptor is not marked as an anchor");
	ATF_REQUIRE(mkdirat(dirfd, "d", 0755) == 0);
	sub = openat(dirfd, "d", O_RDONLY | O_DIRECTORY);
	ATF_REQUIRE(sub >= 0);
	memset(&kif, 0, sizeof(kif));
	kif.kf_structsize = sizeof(kif);
	ATF_REQUIRE(fcntl(sub, F_KINFO, &kif) == 0);
	ATF_CHECK((kif.kf_flags & KF_FLAG_ANON_ANCHOR) == 0);
	close(sub);

	ATF_REQUIRE(close(dirfd) == 0);
	ATF_CHECK_MSG(anon_listed(&fsid, NULL),
	    "the root descriptor's close unmounted while the handle anchors");
	ATF_REQUIRE(close(zfd) == 0);
	ATF_CHECK(!anon_listed(&fsid, NULL));
	ATF_CHECK_EQ(base, ANON_MOUNTS());
	ATF_CHECK_EQ(0, ANON_ORPHANS());
}

/*
 * AM-Z (AM3 review 1 L4).  A read-only claim mounts the dataset read-only
 * (MNT_RDONLY before VFS_MOUNT, as a path "mount -r" does): fstatfs shows
 * it and writes through the root fail EROFS.  A read-write join of it fails
 * EROFS, a read-only join shares it; and the reverse, a read-only join of a
 * read-write mount, fails EEXIST.  A refused join leaves the mount alone.
 */
ANON_ZFS_CASE(amz_zfs_rdonly_claim,
    "AM-Z: a read-only TrustedZFS claim, and joins of the other mode");
ATF_TC_BODY(amz_zfs_rdonly_claim, tc)
{
	char ds[256];
	struct statfs sfs;
	fsid_t fsid, fsid2;
	int dirfd, dirfd2, zfd, zfd2;

	anon_zfs_setup(tc, ds, sizeof(ds));
	zfd = tzfs_open(ds, ZH_MOUNT, 0);
	ATF_REQUIRE_MSG(zfd >= 0, "tzfs_open %s: %s", ds, strerror(errno));
	dirfd = tzfs_mount(zfd, true);
	ATF_REQUIRE_MSG(dirfd >= 0, "read-only tzfs_mount: %s",
	    strerror(errno));
	ATF_REQUIRE(fstatfs(dirfd, &sfs) == 0);
	fsid = sfs.f_fsid;
	ATF_CHECK_MSG((sfs.f_flags & MNT_RDONLY) != 0,
	    "a read-only claim is mounted read-write");
	ATF_CHECK_ERRNO(EROFS, openat(dirfd, "x", O_CREAT | O_WRONLY,
	    0644) == -1);
	ATF_CHECK_ERRNO(EROFS, mkdirat(dirfd, "d", 0755) == -1);

	zfd2 = tzfs_open(ds, ZH_MOUNT, 0);
	ATF_REQUIRE(zfd2 >= 0);
	ATF_CHECK_ERRNO(EROFS, tzfs_mount(zfd2, false) == -1);
	ATF_CHECK(anon_listed(&fsid, NULL));
	dirfd2 = tzfs_mount(zfd2, true);
	ATF_REQUIRE_MSG(dirfd2 >= 0, "read-only join: %s", strerror(errno));
	anon_fsid_of(dirfd2, &fsid2);
	ATF_CHECK_MSG(memcmp(&fsid, &fsid2, sizeof(fsid)) == 0,
	    "the read-only join made a second mount");
	ATF_REQUIRE(close(dirfd2) == 0);
	ATF_REQUIRE(close(zfd2) == 0);
	ATF_REQUIRE(close(dirfd) == 0);
	ATF_REQUIRE(close(zfd) == 0);
	ATF_CHECK(!anon_listed(&fsid, NULL));

	dirfd = anon_zfs_claim(ds, &zfd);
	anon_fsid_of(dirfd, &fsid);
	zfd2 = tzfs_open(ds, ZH_MOUNT, 0);
	ATF_REQUIRE(zfd2 >= 0);
	ATF_CHECK_ERRNO(EEXIST, tzfs_mount(zfd2, true) == -1);
	ATF_CHECK(anon_listed(&fsid, NULL));
	anon_write_file(dirfd, "rw", "still");
	ATF_REQUIRE(close(zfd2) == 0);
	ATF_REQUIRE(close(dirfd) == 0);
	ATF_REQUIRE(close(zfd) == 0);
	ATF_CHECK(!anon_listed(&fsid, NULL));
	ATF_CHECK_EQ(0, ANON_ORPHANS());
}

/* Is fd the directory (dev, ino) of want? */
static bool
anon_same_dir(int fd, const struct stat *want)
{
	struct stat st;

	if (fstat(fd, &st) != 0)
		return (false);
	return (st.st_dev == want->st_dev && st.st_ino == want->st_ino);
}

static void
apz2_walks(int dirfd, const struct stat *root)
{
	int cwd, fd;

	fd = openat(dirfd, "..", O_RDONLY | O_DIRECTORY);
	ATF_REQUIRE_MSG(fd >= 0, "openat(root, \"..\"): %s", strerror(errno));
	ATF_CHECK_MSG(anon_same_dir(fd, root), "\"..\" left the root");
	close(fd);
	fd = openat(dirfd, "sub/../../..", O_RDONLY | O_DIRECTORY);
	ATF_REQUIRE_MSG(fd >= 0, "sub/../../..: %s", strerror(errno));
	ATF_CHECK_MSG(anon_same_dir(fd, root), "sub/../../.. left the root");
	close(fd);

	cwd = open(".", O_RDONLY | O_DIRECTORY);
	ATF_REQUIRE(cwd >= 0);
	ATF_REQUIRE(fchdir(dirfd) == 0);
	fd = open("../..", O_RDONLY | O_DIRECTORY);
	ATF_REQUIRE(fchdir(cwd) == 0);
	close(cwd);
	ATF_REQUIRE_MSG(fd >= 0, "cwd ../..: %s", strerror(errno));
	ATF_CHECK_MSG(anon_same_dir(fd, root), "cwd ../.. left the root");
	close(fd);
}

/* AP-Z2 (stays).  ".." at an anonymous root stays at the root. */
ANON_ZFS_CASE(apz2_dotdot_stays,
    "AP-Z2: \"..\" from an anonymous root stays, lockless and locked walks");
ATF_TC_BODY(apz2_dotdot_stays, tc)
{
	char ds[256];
	struct stat root;
	int dirfd, fast, off, on, zfd;

	anon_zfs_setup(tc, ds, sizeof(ds));
	dirfd = anon_zfs_claim(ds, &zfd);
	ATF_REQUIRE(fstat(dirfd, &root) == 0);
	ATF_REQUIRE(mkdirat(dirfd, "sub", 0755) == 0);

	on = 1;
	off = 0;
	fast = anon_sysctl_int("vfs.cache.param.fast_lookup", &on);
	printf("fast lookup on: active=%d\n",
	    anon_sysctl_int("vfs.cache.param.fast_lookup_active", NULL));
	apz2_walks(dirfd, &root);
	(void)anon_sysctl_int("vfs.cache.param.fast_lookup", &off);
	apz2_walks(dirfd, &root);
	(void)anon_sysctl_int("vfs.cache.param.fast_lookup", &fast);

	close(zfd);
	close(dirfd);
}

/*
 * AP-Z3 helpers.  The unmounter waits on a pipe, then unmounts by FSID; it
 * holds no copy of any descriptor (a copy of an anchor would anchor the
 * mount itself).  The observer is a guest dtrace(1) whose clauses match only
 * the unmounter's pid, passed as the macro argument $1 so that dtrace never
 * grabs it: "mntref" when it sleeps on the "mntref" wait message
 * (vfs_mount_destroy() waiting for mount references), "exited" when it
 * exits.  One -n program: every program must use the macro argument.
 */
static pid_t
apz3_unmounter(const char *fsidname, int *gop)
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
		_exit(unmount(fsidname, MNT_BYFSID | MNT_FORCE) == 0 ? 0 :
		    errno);
	}
	close(go[0]);
	*gop = go[1];
	return (pid);
}

static FILE *
apz3_observer(pid_t watched, pid_t *dtracep)
{
	char pidarg[32], line[128];
	FILE *out;
	pid_t pid;
	int pout[2];
	bool armed;

	ATF_REQUIRE(pipe(pout) == 0);
	snprintf(pidarg, sizeof(pidarg), "%d", (int)watched);
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		if (dup2(pout[1], STDOUT_FILENO) != STDOUT_FILENO)
			_exit(126);
		closefrom(3);
		execl("/usr/sbin/dtrace", "dtrace", "-q", "-n",
		    "BEGIN { printf(\"armed\\n\"); } "
		    "sched:::sleep /pid == $1 && "
		    "stringof(curthread->td_wmesg) == \"mntref\"/ "
		    "{ printf(\"mntref\\n\"); exit(0); } "
		    "proc:::exit /pid == $1/ "
		    "{ printf(\"exited\\n\"); exit(0); }",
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

/*
 * Everything the observer reports until it exits (its first matching
 * clause ends it; records already in its buffers are still printed).
 */
static void
apz3_collect(FILE *out, pid_t dtrace, bool *mntref, bool *exited)
{
	char line[128];
	int status;

	*mntref = *exited = false;
	while (fgets(line, sizeof(line), out) != NULL) {
		if (strcmp(line, "mntref\n") == 0)
			*mntref = true;
		if (strcmp(line, "exited\n") == 0)
			*exited = true;
	}
	fclose(out);
	status = anon_wait_exit(dtrace);
	ATF_REQUIRE_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "dtrace: status %#x", status);
}

/* Does dirfd/name hold exactly data? */
static bool
apz3_file_is(int dirfd, const char *name, const char *data)
{
	char buf[64];
	ssize_t n;
	int fd;

	fd = openat(dirfd, name, O_RDONLY);
	if (fd < 0)
		return (false);
	n = read(fd, buf, sizeof(buf));
	close(fd);
	return (n == (ssize_t)strlen(data) && memcmp(buf, data, n) == 0);
}

#define	APZ3_HEAD(tc)							\
	atf_tc_set_md_var(tc, "require.user", "root");			\
	/* The plane refuses a late kldload: preload it (Makefile). */	\
	atf_tc_set_md_var(tc, "require.kmods", "dtraceall");		\
	atf_tc_set_md_var(tc, "is.exclusive", "true");			\
	atf_tc_set_md_var(tc, "timeout", "300")

/*
 * AP-Z3 (flipped in AM3; EPERM once mapped-state K1 lands).  An unmount by
 * FSID of an anchored anonymous ZFS mount completes while the anchors are
 * still open: they hold the anchor record, never a mount reference, so
 * vfs_mount_destroy() has nothing of theirs to wait for in "mntref".  The
 * observer's first event must be the unmounter's exit; a kernel that still
 * waits reports the "mntref" sleep first and fails here, and the case then
 * closes the anchors so that the unmount can finish.  The anchors then
 * answer as any directory of a forcibly unmounted file system; a new claim
 * of the dataset, with the old anchors still open, mounts it afresh; and the
 * old anchors' last close leaves that new mount alone.  apz3_control is the
 * same observer on an unmount that never had anything to wait for.
 */
ATF_TC_WITH_CLEANUP(apz3_fsid_unmount_no_anchor_wait);
ATF_TC_HEAD(apz3_fsid_unmount_no_anchor_wait, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "AP-Z3: FSID unmount of an anchored anonymous ZFS mount completes "
	    "without waiting for its anchors");
	atf_tc_set_md_var(tc, "require.progs", "zpool zfs dtrace");
	APZ3_HEAD(tc);
}
ATF_TC_CLEANUP(apz3_fsid_unmount_no_anchor_wait, tc)
{

	(void)unmount("z3ctl", MNT_FORCE);
	zht_pool_cleanup(tc);
}
ATF_TC_BODY(apz3_fsid_unmount_no_anchor_wait, tc)
{
	char ctl[PATH_MAX], ds[256], fsidname[64], line[128];
	fsid_t fsid, fsid2;
	FILE *out;
	pid_t dtrace, unmounter;
	u_int base;
	int dirfd, dirfd2, go, status, zfd, zfd2;
	bool exited, mntref;

	anon_zfs_setup(tc, ds, sizeof(ds));
	base = ANON_MOUNTS();
	dirfd = anon_zfs_claim(ds, &zfd);
	anon_write_file(dirfd, "kept", "on disk");
	anon_fsid_of(dirfd, &fsid);
	ATF_CHECK_EQ(base + 1, ANON_MOUNTS());
	anon_fsid_name(&fsid, fsidname, sizeof(fsidname));
	unmounter = apz3_unmounter(fsidname, &go);
	out = apz3_observer(unmounter, &dtrace);

	/* Release the unmounter; its first event must be its exit. */
	ATF_REQUIRE(write(go, "g", 1) == 1);
	ATF_REQUIRE_MSG(fgets(line, sizeof(line), out) != NULL,
	    "dtrace exited with no event");
	if (strcmp(line, "exited\n") != 0) {
		/* Let the waiting unmount finish before failing. */
		close(zfd);
		close(dirfd);
		(void)anon_wait_exit(unmounter);
		atf_tc_fail("first event \"%.*s\": the FSID unmount waited "
		    "for the anchors", (int)strcspn(line, "\n"), line);
	}
	apz3_collect(out, dtrace, &mntref, &exited);
	status = anon_wait_exit(unmounter);
	ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "FSID unmount: status %#x", status);
	ATF_CHECK_MSG(!mntref, "the unmounter slept in mntref");
	close(go);

	/* Anchors still open, the mount gone and not orphaned. */
	ATF_CHECK(!anon_listed(&fsid, NULL));
	ATF_CHECK_EQ(base, ANON_MOUNTS());
	ATF_CHECK_EQ(0, ANON_ORPHANS());
	anon_workpath("z3ctl", ctl, sizeof(ctl));
	anon_check_dead(dirfd, ctl);

	/* The dataset mounts afresh while the dead anchors are open. */
	dirfd2 = anon_zfs_claim(ds, &zfd2);
	anon_fsid_of(dirfd2, &fsid2);
	ATF_CHECK(anon_listed(&fsid2, NULL));
	ATF_CHECK_EQ(base + 1, ANON_MOUNTS());
	ATF_CHECK_MSG(apz3_file_is(dirfd2, "kept", "on disk"),
	    "the new mount lost the data the old one wrote");

	/* The dead anchors' last close is not the new mount's. */
	ATF_REQUIRE(close(zfd) == 0);
	ATF_REQUIRE(close(dirfd) == 0);
	ATF_CHECK_MSG(anon_listed(&fsid2, NULL),
	    "closing the old anchors unmounted the new mount");
	anon_write_file(dirfd2, "after", "the old anchors");
	ATF_REQUIRE(close(zfd2) == 0);
	ATF_REQUIRE(close(dirfd2) == 0);
	ATF_CHECK(!anon_listed(&fsid2, NULL));
	ATF_CHECK_EQ(base, ANON_MOUNTS());
	ATF_CHECK_EQ(0, ANON_ORPHANS());
}

ATF_TC_WITH_CLEANUP(apz3_control);
ATF_TC_HEAD(apz3_control, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "AP-Z3 control: the same observer on an FSID unmount of an "
	    "unanchored path tmpfs sees the exit and no mntref sleep");
	atf_tc_set_md_var(tc, "require.progs", "dtrace");
	APZ3_HEAD(tc);
}
ATF_TC_CLEANUP(apz3_control, tc)
{

	(void)unmount("z3", MNT_FORCE);
}
ATF_TC_BODY(apz3_control, tc)
{
	char dir[PATH_MAX], fsidname[64];
	struct statfs sfs;
	FILE *out;
	pid_t dtrace, unmounter;
	int go, status;
	bool exited, mntref;

	anon_workpath("z3", dir, sizeof(dir));
	anon_mkdir(dir);
	ATF_REQUIRE_MSG(anon_nmount("tmpfs", dir, "tmpfs", MNT_NOSUID,
	    "size", "1m", NULL) == 0, "tmpfs: %s", strerror(errno));
	ATF_REQUIRE(statfs(dir, &sfs) == 0);
	anon_fsid_name(&sfs.f_fsid, fsidname, sizeof(fsidname));
	unmounter = apz3_unmounter(fsidname, &go);
	out = apz3_observer(unmounter, &dtrace);
	ATF_REQUIRE(write(go, "g", 1) == 1);
	apz3_collect(out, dtrace, &mntref, &exited);
	status = anon_wait_exit(unmounter);
	ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "FSID unmount: status %#x", status);
	ATF_CHECK_MSG(exited, "the observer missed the unmounter's exit");
	ATF_CHECK_MSG(!mntref, "an unanchored unmount slept in mntref");
	ATF_CHECK(!anon_listed(&sfs.f_fsid, NULL));
	close(go);
}

/*
 * AP-Z4 (stays).  The lower of a path nullfs: a plain unmount is EBUSY
 * while the upper is registered; a forced one is EBUSY too unless
 * vfs.recursive_forced_unmount is set, and then the upper is unmounted
 * first, through the deferred queue, before the forced unmount returns.
 */
ATF_TC_WITH_CLEANUP(apz4_nullfs_lower_unmount);
ATF_TC_HEAD(apz4_nullfs_lower_unmount, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "AP-Z4: unmount of a path nullfs's lower: EBUSY, forced EBUSY, "
	    "recursive forced unmounts the upper first");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "is.exclusive", "true");
}
ATF_TC_BODY(apz4_nullfs_lower_unmount, tc)
{
	char lower[PATH_MAX], lowerdir[PATH_MAX], upper[PATH_MAX];
	struct statfs lsfs, usfs;
	int off, on, saved;

	anon_workpath("lower", lower, sizeof(lower));
	anon_workpath("upper", upper, sizeof(upper));
	anon_mkdir(lower);
	anon_mkdir(upper);
	ATF_REQUIRE_MSG(anon_nmount("tmpfs", lower, "tmpfs", MNT_NOSUID,
	    "size", "4m", NULL) == 0, "tmpfs: %s", strerror(errno));
	ATF_REQUIRE(statfs(lower, &lsfs) == 0);
	snprintf(lowerdir, sizeof(lowerdir), "%s/dir", lower);
	anon_mkdir(lowerdir);
	ATF_REQUIRE_MSG(anon_nmount("nullfs", upper, lowerdir, 0, NULL) == 0,
	    "nullfs: %s", strerror(errno));
	ATF_REQUIRE(statfs(upper, &usfs) == 0);
	ATF_REQUIRE_STREQ("nullfs", usfs.f_fstypename);

	on = 1;
	off = 0;
	saved = anon_sysctl_int("vfs.recursive_forced_unmount", &off);
	ATF_CHECK_ERRNO(EBUSY, unmount(lower, 0) == -1);
	ATF_CHECK_ERRNO(EBUSY, unmount(lower, MNT_FORCE) == -1);
	ATF_CHECK(anon_listed(&usfs.f_fsid, NULL));
	(void)anon_sysctl_int("vfs.recursive_forced_unmount", &on);
	ATF_CHECK_MSG(unmount(lower, MNT_FORCE) == 0,
	    "recursive forced unmount: %s", strerror(errno));
	(void)anon_sysctl_int("vfs.recursive_forced_unmount", &saved);
	ATF_CHECK_MSG(!anon_listed(&usfs.f_fsid, NULL),
	    "the upper survived the recursive forced unmount");
	ATF_CHECK(!anon_listed(&lsfs.f_fsid, NULL));
}
ATF_TC_CLEANUP(apz4_nullfs_lower_unmount, tc)
{

	(void)unmount("upper", MNT_FORCE);
	(void)unmount("lower", MNT_FORCE);
}

/* AP-N1 (stays).  Path tmpfs and nullfs mounts and their flags. */
ATF_TC_WITH_CLEANUP(apn1_path_mounts);
ATF_TC_HEAD(apn1_path_mounts, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "AP-N1: path tmpfs and nullfs mounts: ro, nosuid, privlocks");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "is.exclusive", "true");
}
ATF_TC_BODY(apn1_path_mounts, tc)
{
	char t[PATH_MAX], n[PATH_MAX], f[PATH_MAX];
	struct statfs sfs;

	anon_workpath("t", t, sizeof(t));
	anon_workpath("n", n, sizeof(n));
	anon_mkdir(t);
	anon_mkdir(n);

	ATF_REQUIRE_MSG(anon_nmount("tmpfs", t, "tmpfs", MNT_NOSUID,
	    "size", "4m", NULL) == 0, "tmpfs: %s", strerror(errno));
	ATF_REQUIRE(statfs(t, &sfs) == 0);
	ATF_CHECK_STREQ("tmpfs", sfs.f_fstypename);
	ATF_CHECK_STREQ(t, sfs.f_mntonname);
	ATF_CHECK((sfs.f_flags & MNT_NOSUID) != 0);
	ATF_CHECK((sfs.f_flags & MNT_RDONLY) == 0);
	snprintf(f, sizeof(f), "%s/file", t);
	ATF_REQUIRE(close(open(f, O_CREAT | O_WRONLY, 0644)) == 0);

	/* nullfs privlocks needs a read-only mount. */
	ATF_CHECK_ERRNO(EINVAL, anon_nmount("nullfs", n, t, 0,
	    "privlocks", NULL, NULL) == -1);
	ATF_REQUIRE_MSG(anon_nmount("nullfs", n, t, MNT_RDONLY, "ro", NULL,
	    "privlocks", NULL, NULL) == 0, "nullfs ro privlocks: %s",
	    strerror(errno));
	ATF_REQUIRE(statfs(n, &sfs) == 0);
	ATF_CHECK_STREQ("nullfs", sfs.f_fstypename);
	ATF_CHECK_STREQ(t, sfs.f_mntfromname);
	ATF_CHECK((sfs.f_flags & MNT_RDONLY) != 0);
	snprintf(f, sizeof(f), "%s/other", n);
	ATF_CHECK_ERRNO(EROFS, open(f, O_CREAT | O_WRONLY, 0644) == -1);
	ATF_REQUIRE(unmount(n, 0) == 0);
	ATF_REQUIRE(unmount(t, 0) == 0);

	/* A read-only tmpfs. */
	ATF_REQUIRE_MSG(anon_nmount("tmpfs", t, "tmpfs", MNT_RDONLY, "ro",
	    NULL, "size", "4m", NULL) == 0, "tmpfs ro: %s", strerror(errno));
	ATF_REQUIRE(statfs(t, &sfs) == 0);
	ATF_CHECK((sfs.f_flags & MNT_RDONLY) != 0);
	snprintf(f, sizeof(f), "%s/file", t);
	ATF_CHECK_ERRNO(EROFS, open(f, O_CREAT | O_WRONLY, 0644) == -1);
	ATF_REQUIRE(unmount(t, 0) == 0);
}
ATF_TC_CLEANUP(apn1_path_mounts, tc)
{

	(void)unmount("n", MNT_FORCE);
	(void)unmount("t", MNT_FORCE);
}

/*
 * AP-H1a (flipped in AM1).  A path nullfs whose lower directory is inside
 * a TrustedZFS anonymous mount ("from" relative to a working directory in
 * it) is refused ENOENT: nothing registers as an upper of an anonymous
 * mount.  On dev it mounted, served the dataset by path and left it an
 * anchorless orphan at the anchors' close (issue
 * 2026-12-06-anonymous-mount-stackable-by-path-nullfs.md).  The anchors'
 * close now unmounts.
 */
ANON_ZFS_CASE(aph1a_nullfs_over_anon,
    "AP-H1a: a path nullfs over a directory in an anonymous ZFS mount "
    "is ENOENT");
ATF_TC_BODY(aph1a_nullfs_over_anon, tc)
{
	char ds[256], mnt[PATH_MAX];
	fsid_t fsid;
	struct statfs sfs;
	int cwd, dirfd, error, zfd;

	anon_workpath("mnt", mnt, sizeof(mnt));
	anon_mkdir(mnt);
	anon_zfs_setup(tc, ds, sizeof(ds));
	dirfd = anon_zfs_claim(ds, &zfd);
	anon_fsid_of(dirfd, &fsid);
	anon_write_file(dirfd, "f", "anon data");

	cwd = open(".", O_RDONLY | O_DIRECTORY);
	ATF_REQUIRE(cwd >= 0);
	ATF_REQUIRE(fchdir(dirfd) == 0);
	error = anon_nmount("nullfs", mnt, ".", 0, NULL) == 0 ? 0 : errno;
	ATF_REQUIRE(fchdir(cwd) == 0);
	close(cwd);
	if (error == 0)
		(void)unmount(mnt, MNT_FORCE);
	ATF_CHECK_EQ_MSG(ENOENT, error, "nullfs over the anonymous mount: %s",
	    strerror(error));
	ATF_REQUIRE(statfs(mnt, &sfs) == 0);
	ATF_CHECK(memcmp(&sfs.f_fsid, &fsid, sizeof(fsid)) != 0);

	close(dirfd);
	close(zfd);
	ATF_CHECK_MSG(!anon_listed(&fsid, NULL),
	    "the anchors' close left the anonymous mount listed");
}

/*
 * AM-13, path form, over a TrustedZFS anonymous mount (AM1): a unionfs
 * whose upper layer is a directory inside an anonymous mount is refused
 * ENOENT by the same registration.
 */
ATF_TC_WITH_CLEANUP(am13_unionfs_over_zfs_anon);
ATF_TC_HEAD(am13_unionfs_over_zfs_anon, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "AM-13: a path unionfs over a directory in an anonymous ZFS mount "
	    "is ENOENT");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.progs", "zpool zfs");
	atf_tc_set_md_var(tc, "require.kmods", "unionfs");
	atf_tc_set_md_var(tc, "is.exclusive", "true");
}
ATF_TC_CLEANUP(am13_unionfs_over_zfs_anon, tc)
{
	zht_pool_cleanup(tc);
}
ATF_TC_BODY(am13_unionfs_over_zfs_anon, tc)
{
	char ds[256], mnt[PATH_MAX];
	fsid_t fsid;
	int cwd, dirfd, error, zfd;

	anon_workpath("umnt", mnt, sizeof(mnt));
	anon_mkdir(mnt);
	anon_zfs_setup(tc, ds, sizeof(ds));
	dirfd = anon_zfs_claim(ds, &zfd);
	anon_fsid_of(dirfd, &fsid);

	cwd = open(".", O_RDONLY | O_DIRECTORY);
	ATF_REQUIRE(cwd >= 0);
	ATF_REQUIRE(fchdir(dirfd) == 0);
	error = anon_nmount("unionfs", mnt, ".", 0, NULL) == 0 ? 0 : errno;
	ATF_REQUIRE(fchdir(cwd) == 0);
	close(cwd);
	if (error == 0)
		(void)unmount(mnt, MNT_FORCE);
	ATF_CHECK_EQ_MSG(ENOENT, error, "unionfs over the anonymous mount: %s",
	    strerror(error));
	close(dirfd);
	close(zfd);
	ATF_CHECK(!anon_listed(&fsid, NULL));
}

/*
 * AM-13, anonymous form, over a TrustedZFS anonymous mount (AM2): an
 * anonymous nullfs whose lower is the root or a directory of an anonymous
 * ZFS mount is ENOENT, and the root descriptor's close still unmounts.
 */
ANON_ZFS_CASE(am13_anon_nullfs_over_zfs_anon,
    "AM-13: mount_anon(nullfs) over an anonymous ZFS mount is ENOENT");
ATF_TC_BODY(am13_anon_nullfs_over_zfs_anon, tc)
{
	char ds[256];
	fsid_t fsid;
	int d, dirfd, error, fd, zfd;

	anon_zfs_setup(tc, ds, sizeof(ds));
	dirfd = anon_zfs_claim(ds, &zfd);
	anon_fsid_of(dirfd, &fsid);
	ATF_REQUIRE(mkdirat(dirfd, "d", 0755) == 0);
	d = openat(dirfd, "d", O_RDONLY | O_DIRECTORY);
	ATF_REQUIRE(d >= 0);
	fd = mount_anon("nullfs", NULL, 0, d, 0);
	error = fd >= 0 ? 0 : errno;
	if (fd >= 0)
		close(fd);
	ATF_CHECK_EQ_MSG(ENOENT, error, "nullfs over a directory of the "
	    "anonymous ZFS mount: %s", strerror(error));
	fd = mount_anon("nullfs", NULL, 0, dirfd, 0);
	error = fd >= 0 ? 0 : errno;
	if (fd >= 0)
		close(fd);
	ATF_CHECK_EQ_MSG(ENOENT, error, "nullfs over the anonymous ZFS root: "
	    "%s", strerror(error));
	close(d);
	close(zfd);
	close(dirfd);
	ATF_CHECK(!anon_listed(&fsid, NULL));
}

/* AP-H1b (stays).  No path mount on a directory in an anonymous mount. */
ANON_ZFS_CASE(aph1b_nmount_inside_anon,
    "AP-H1b: nmount on a directory inside an anonymous mount is ENOENT");
ATF_TC_BODY(aph1b_nmount_inside_anon, tc)
{
	char ds[256];
	int cwd, dirfd, error, zfd;

	anon_zfs_setup(tc, ds, sizeof(ds));
	dirfd = anon_zfs_claim(ds, &zfd);
	ATF_REQUIRE(mkdirat(dirfd, "in", 0755) == 0);

	cwd = open(".", O_RDONLY | O_DIRECTORY);
	ATF_REQUIRE(cwd >= 0);
	ATF_REQUIRE(fchdir(dirfd) == 0);
	error = anon_nmount("tmpfs", "in", "tmpfs", MNT_NOSUID, "size", "1m",
	    NULL) == 0 ? 0 : errno;
	if (error == 0) {
		/* Not reachable by path: unmount the stray mount by fsid. */
		struct statfs sfs;
		char name[64];

		ATF_REQUIRE(statfs("in", &sfs) == 0);
		anon_fsid_name(&sfs.f_fsid, name, sizeof(name));
		(void)unmount(name, MNT_BYFSID | MNT_FORCE);
	}
	ATF_REQUIRE(fchdir(cwd) == 0);
	close(cwd);
	ATF_CHECK_EQ_MSG(ENOENT, error, "nmount inside: %s", strerror(error));
	close(zfd);
	close(dirfd);
}

/*
 * AP-H1c (flipped in AM1).  No update reaches an anonymous mount: nmount
 * (MNT_UPDATE) with fspath "." from a working directory at its root is
 * EINVAL, as for a vnode that is not a mount root, and the flags stay.  On
 * dev it succeeded and could set MNT_UNION, after which a getdirentries(2)
 * of the root reaching the end followed the NULL covered vnode.
 */
ANON_ZFS_CASE(aph1c_update_reaches_anon,
    "AP-H1c: nmount(MNT_UPDATE) of an anonymous mount's root is EINVAL");
ATF_TC_BODY(aph1c_update_reaches_anon, tc)
{
	char ds[256], buf[4096];
	struct statfs sfs;
	off_t base;
	int cwd, dirfd, error, zfd;

	anon_zfs_setup(tc, ds, sizeof(ds));
	dirfd = anon_zfs_claim(ds, &zfd);
	cwd = open(".", O_RDONLY | O_DIRECTORY);
	ATF_REQUIRE(cwd >= 0);
	ATF_REQUIRE(fchdir(dirfd) == 0);
	error = anon_nmount("zfs", ".", ds, MNT_UPDATE | MNT_UNION, NULL) == 0 ?
	    0 : errno;
	ATF_REQUIRE(fchdir(cwd) == 0);
	close(cwd);
	ATF_REQUIRE(fstatfs(dirfd, &sfs) == 0);
	ATF_CHECK_EQ_MSG(EINVAL, error, "update of the anonymous mount: %s",
	    strerror(error));
	ATF_CHECK_MSG((sfs.f_flags & MNT_UNION) == 0, "MNT_UNION was set");
	/*
	 * The root reads to its end (no covered vnode is followed).  Not with
	 * MNT_UNION set: on a kernel without the fix that read panics, and
	 * the check above has already failed.
	 */
	if ((sfs.f_flags & MNT_UNION) == 0) {
		base = 0;
		while (getdirentries(dirfd, buf, sizeof(buf), &base) > 0)
			;
	}
	close(zfd);
	close(dirfd);
}

/*
 * AP-M1 helper.  A child unmounts by name ("[anon]", MNT_FORCE); the child
 * holds no anchor.  Its exit and VQ_UNMOUNT are the events: if the mount
 * leaves the list while the child still runs, the forced unmount has taken
 * it and the child sleeps in vfs_mount_destroy() on the anchors' mount
 * references, so the anchors are closed then, which lets it finish.  Never
 * a blocking unmount in the test process: on a kernel that finds the mount
 * by name that sleep would outlive the case.  Returns the child's errno (0:
 * it unmounted); *gone tells whether the mount left the list before the
 * child exited.
 */
static int
apm1_by_name(int *dirfdp, int *zfdp, const fsid_t *fsid, bool *gone)
{
	struct kevent kev;
	pid_t pid;
	int go[2], kq, n, status;
	bool exited;
	char c;

	*gone = false;
	kq = kqueue();
	ATF_REQUIRE(kq >= 0);
	EV_SET(&kev, 0, EVFILT_FS, EV_ADD | EV_CLEAR, VQ_UNMOUNT, 0, NULL);
	ATF_REQUIRE(kevent(kq, &kev, 1, NULL, 0, NULL) == 0);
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
		_exit(unmount(ANON_FSPATH, MNT_FORCE) == 0 ? 0 : errno);
	}
	close(go[0]);
	EV_SET(&kev, pid, EVFILT_PROC, EV_ADD, NOTE_EXIT, 0, NULL);
	ATF_REQUIRE(kevent(kq, &kev, 1, NULL, 0, NULL) == 0);
	ATF_REQUIRE(write(go[1], "g", 1) == 1);
	close(go[1]);
	exited = false;
	while (!exited) {
		n = kevent(kq, NULL, 0, &kev, 1, NULL);
		ATF_REQUIRE(n == 1 || (n == -1 && errno == EINTR));
		if (n != 1)
			continue;
		if (kev.filter == EVFILT_PROC)
			exited = true;
		else if (!*gone && !anon_listed(fsid, NULL)) {
			*gone = true;
			close(*zfdp);
			close(*dirfdp);
			*zfdp = *dirfdp = -1;
		}
	}
	close(kq);
	status = anon_wait_exit(pid);
	ATF_REQUIRE_MSG(WIFEXITED(status), "unmounter: status %#x", status);
	return (WEXITSTATUS(status));
}

/*
 * AP-M1 (flipped in AM1).  unmount(2) by name never finds an anonymous
 * mount: "[anon]" is a label, not a name, so the call is EINVAL as for any
 * non-mount point and the mount stays.  On dev it found the last "[anon]"
 * mount listed and a forced unmount took it.  Other anonymous mounts the
 * guest has (a TrustedZFS store started at boot) are a baseline: the case
 * needs only that its own mount is the last "[anon]" listed, the one the
 * dev search takes, and that the others are still there at its end
 * (review 2 of AM1, N2).
 */
static bool
anon_last_listed(const fsid_t *fsid)
{
	struct statfs *sfs;
	int i, last, n;
	bool mine;

	n = getfsstat(NULL, 0, MNT_NOWAIT);
	ATF_REQUIRE(n > 0);
	sfs = calloc(n + 16, sizeof(*sfs));
	ATF_REQUIRE(sfs != NULL);
	n = getfsstat(sfs, (long)(n + 16) * sizeof(*sfs), MNT_NOWAIT);
	ATF_REQUIRE(n > 0);
	for (last = -1, i = 0; i < n; i++)
		if (strcmp(sfs[i].f_mntonname, ANON_FSPATH) == 0)
			last = i;
	mine = last != -1 &&
	    memcmp(&sfs[last].f_fsid, fsid, sizeof(*fsid)) == 0;
	free(sfs);
	return (mine);
}

ANON_ZFS_CASE(apm1_unmount_by_name,
    "AP-M1: unmount(\"[anon]\") is EINVAL and leaves the anonymous mount");
ATF_TC_BODY(apm1_unmount_by_name, tc)
{
	char ds[256];
	fsid_t fsid;
	int base, dirfd, error, zfd;
	bool gone;

	base = anon_count();
	anon_zfs_setup(tc, ds, sizeof(ds));
	dirfd = anon_zfs_claim(ds, &zfd);
	anon_fsid_of(dirfd, &fsid);
	ATF_REQUIRE_EQ_MSG(base + 1, anon_count(),
	    "another anonymous mount came or went during the claim");
	ATF_REQUIRE_MSG(anon_last_listed(&fsid),
	    "the case's mount is not the last anonymous mount listed");
	error = apm1_by_name(&dirfd, &zfd, &fsid, &gone);
	ATF_CHECK_MSG(!gone, "unmount by name took the anonymous mount");
	ATF_CHECK_EQ_MSG(EINVAL, error, "unmount(\"[anon]\"): %s",
	    strerror(error));
	if (!gone) {
		ATF_CHECK(anon_listed(&fsid, NULL));
		ATF_CHECK_EQ(base + 1, anon_count());
	}
	if (zfd != -1)
		close(zfd);
	if (dirfd != -1)
		close(dirfd);
	ATF_CHECK(!anon_listed(&fsid, NULL));
	ATF_CHECK_EQ_MSG(base, anon_count(),
	    "the guest's other anonymous mounts changed");
}

/*
 * AP-M3 (flipped in AM1).  A TrustedZFS anchor's claim emits the mount
 * events a path mount emits (devctl MOUNT, VQ_MOUNT, oes(4) NOTIFY_MOUNT)
 * and its last close the unmount events, so observers see pairs; on dev the
 * claim emitted none.  All three channels deliver in order, so the UNMOUNT
 * of the case's mount is the marker that its MOUNT was delivered first.
 * The claim and the close are made by an actor child: an oes(4) client
 * never sees the events of its own reader, the test.
 */
struct apm3_seen {
	bool	devd_mount, devd_unmount;
	bool	vq_mount, vq_unmount;
	bool	oes_mount, oes_unmount;
};

static void
apm3_actor(const char *ds, int report)
{
	fsid_t fsid;
	int dirfd, zfd;

	zfd = tzfs_open(ds, ZH_MOUNT, 0);
	if (zfd < 0)
		_exit(10);
	dirfd = tzfs_mount(zfd, false);
	if (dirfd < 0)
		_exit(11);
	{
		struct statfs sfs;

		if (fstatfs(dirfd, &sfs) != 0)
			_exit(12);
		fsid = sfs.f_fsid;
	}
	if (write(report, &fsid, sizeof(fsid)) != sizeof(fsid))
		_exit(13);
	close(zfd);
	close(dirfd);
	_exit(0);
}

static void
apm3_collect(const char *ds, int oesfd, int kq, int devd, const fsid_t *fsid,
    struct apm3_seen *seen)
{
	test_msg_buf buf;
	oes_message_t *msg = &buf.msg;
	char fsidstr[64], ev[2048];
	u_int vq;

	/* devd: everything up to this mount's UNMOUNT. */
	anon_fsid_devctl(fsid, fsidstr, sizeof(fsidstr));
	while (!seen->devd_unmount) {
		ATF_REQUIRE_MSG(devd_next(devd, ev, sizeof(ev)),
		    "devd closed the client");
		if (devd_is(ev, "MOUNT", fsidstr))
			seen->devd_mount = true;
		if (devd_is(ev, "UNMOUNT", fsidstr))
			seen->devd_unmount = true;
	}
	/* VQ_*: raised synchronously, already pending. */
	/*
	 * EVFILT_FS hints are not per mount: any mount sets them.  The case
	 * runs alone (is.exclusive); devd's fsid and oes's source attribute
	 * the events to this mount.
	 */
	vq = anon_vq_read(kq);
	seen->vq_mount = (vq & VQ_MOUNT) != 0;
	seen->vq_unmount = (vq & VQ_UNMOUNT) != 0;
	/* oes: everything up to the NOTIFY_UNMOUNT whose source is ds. */
	while (!seen->oes_unmount) {
		ATF_REQUIRE_MSG(test_wait_event(oesfd, msg, -1) == 0,
		    "oes read: %s", strerror(errno));
		ATF_REQUIRE_MSG(msg->em_event != OES_EVENT_NOTIFY_LOST,
		    "oes lost events: the case cannot be judged");
		if (msg->em_event == OES_EVENT_NOTIFY_MOUNT &&
		    strcmp(oes_msg_string(msg,
		    msg->em_event_data.mount.source_off), ds) == 0)
			seen->oes_mount = true;
		if (msg->em_event == OES_EVENT_NOTIFY_UNMOUNT &&
		    strcmp(oes_msg_string(msg,
		    msg->em_event_data.unmount.source_off), ds) == 0)
			seen->oes_unmount = true;
	}
}

static int
apm3_oes_open(void)
{
	struct oes_mode_args mode;
	struct oes_subscribe_args sub;
	oes_event_type_t events[] = {
		OES_EVENT_NOTIFY_MOUNT, OES_EVENT_NOTIFY_UNMOUNT,
	};
	int fd;

	fd = open("/dev/oes", O_RDWR | O_CLOEXEC);
	ATF_REQUIRE_MSG(fd >= 0, "/dev/oes: %s", strerror(errno));
	memset(&mode, 0, sizeof(mode));
	mode.ema_mode = OES_MODE_NOTIFY;
	ATF_REQUIRE(ioctl(fd, OES_IOC_SET_MODE, &mode) == 0);
	memset(&sub, 0, sizeof(sub));
	sub.esa_events = events;
	sub.esa_count = nitems(events);
	sub.esa_flags = OES_SUB_REPLACE;
	ATF_REQUIRE(ioctl(fd, OES_IOC_SUBSCRIBE, &sub) == 0);
	return (fd);
}

ANON_ZFS_CASE(apm3_zfs_anchor_events,
    "AP-M3: a TrustedZFS anchor emits mount and unmount events in pairs");
ATF_TC_BODY(apm3_zfs_anchor_events, tc)
{
	struct apm3_seen seen;
	char ds[256];
	fsid_t fsid;
	pid_t actor;
	int devd, kq, oesfd, report[2], status;

	anon_zfs_setup(tc, ds, sizeof(ds));
	devd = devd_open();
	oesfd = apm3_oes_open();
	kq = anon_vq_open();
	(void)anon_vq_read(kq);

	ATF_REQUIRE(pipe(report) == 0);
	(void)fflush(NULL);
	actor = fork();
	ATF_REQUIRE(actor >= 0);
	if (actor == 0) {
		close(report[0]);
		apm3_actor(ds, report[1]);
	}
	close(report[1]);
	ATF_REQUIRE_EQ((ssize_t)sizeof(fsid), read(report[0], &fsid,
	    sizeof(fsid)));
	status = anon_wait_exit(actor);
	ATF_REQUIRE_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "actor: status %#x", status);

	memset(&seen, 0, sizeof(seen));
	apm3_collect(ds, oesfd, kq, devd, &fsid, &seen);
	ATF_CHECK(seen.devd_unmount);
	ATF_CHECK(seen.vq_unmount);
	ATF_CHECK(seen.oes_unmount);
	ATF_CHECK_MSG(seen.devd_mount, "no devctl MOUNT for a ZFS anchor");
	ATF_CHECK_MSG(seen.vq_mount, "no VQ_MOUNT for a ZFS anchor");
	ATF_CHECK_MSG(seen.oes_mount, "no NOTIFY_MOUNT for a ZFS anchor");
	close(oesfd);
	close(kq);
	close(devd);
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, apz1_root_close_unmounts);
	ATF_TP_ADD_TC(tp, apz1_join_keeps_mount);
	ATF_TP_ADD_TC(tp, amz_zfs_anchor_record);
	ATF_TP_ADD_TC(tp, amz_zfs_rdonly_claim);
	ATF_TP_ADD_TC(tp, apz2_dotdot_stays);
	ATF_TP_ADD_TC(tp, apz3_fsid_unmount_no_anchor_wait);
	ATF_TP_ADD_TC(tp, apz3_control);
	ATF_TP_ADD_TC(tp, apz4_nullfs_lower_unmount);
	ATF_TP_ADD_TC(tp, apn1_path_mounts);
	ATF_TP_ADD_TC(tp, aph1a_nullfs_over_anon);
	ATF_TP_ADD_TC(tp, am13_unionfs_over_zfs_anon);
	ATF_TP_ADD_TC(tp, am13_anon_nullfs_over_zfs_anon);
	ATF_TP_ADD_TC(tp, aph1b_nmount_inside_anon);
	ATF_TP_ADD_TC(tp, aph1c_update_reaches_anon);
	ATF_TP_ADD_TC(tp, apm1_unmount_by_name);
	ATF_TP_ADD_TC(tp, apm3_zfs_anchor_events);
	return (atf_no_error());
}
