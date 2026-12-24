/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

/*
 * Power loss with a volatile write cache (mapped-state design 13.3,
 * mapstate_vcache_test; slice T0).  g_vcache, a test-only GEOM class,
 * holds writes until BIO_FLUSH and on a cut lets none of the unflushed
 * sectors, or a seeded subset of them in a seeded order, reach the disk
 * below.  The post-crash image is a copy of that disk.
 *
 * The vcache_* cases pin the class itself.  The others put a store on it:
 *   - UFS: fsync(2) sends no BIO_FLUSH (Q22, H1), so the commits that
 *     returned durable are not on the disk after a cut (today's behaviour,
 *     pinned); after a cut that lets some sectors land, a DERIVED store is
 *     rebuilt whole, never served stale; with the cache write-through
 *     (passthrough) the new store's data file is on the disk (its name is
 *     synced), and every durable commit survives (UFS fdatasync(2) writes
 *     the inode of a file that grew);
 *   - ZFS: every durable commit survives a cut, whichever sectors land
 *     (ZFS flushes before a synchronous write returns).  A cut suspends
 *     the pool; after the copy is taken the cache is rearmed and the pool
 *     resumed and exported (stack_cut(); the design's Q-T0-4 replacement
 *     for "export -f", accepted by the owner on 2026-12-12).
 * The cases need the GENERIC-TEST kernel (DEFERRED_TEST_KERNEL_TIER), the
 * ZFS ones a ZFS root (DEFERRED_ZFS_ROOT_TIER).
 */

#include <sys/param.h>
#include <sys/mount.h>
#include <sys/procctl.h>
#include <sys/stat.h>

#include <signal.h>

#include "mapstate_vcache.h"
#include "mapstate_work.h"

#define	SECTOR		DEV_BSIZE	/* md(4)'s sector */

/* Byte b in every byte of sector s of /dev/dev. */
static void
dev_write(const char *dev, off_t s, uint8_t b)
{
	char path[PATH_MAX];
	uint8_t buf[SECTOR];
	int fd;

	snprintf(path, sizeof(path), "/dev/%s", dev);
	fd = open(path, O_RDWR);
	ATF_REQUIRE_MSG(fd >= 0, "%s: %s", path, strerror(errno));
	memset(buf, b, sizeof(buf));
	ATF_REQUIRE_MSG(pwrite(fd, buf, sizeof(buf), s * SECTOR) ==
	    (ssize_t)sizeof(buf), "write %s sector %jd: %s", path,
	    (intmax_t)s, strerror(errno));
	(void)close(fd);
}

/* The first byte of sector s of /dev/dev, or -errno. */
static int
dev_read(const char *dev, off_t s)
{
	char path[PATH_MAX];
	uint8_t buf[SECTOR];
	int fd, rc;

	snprintf(path, sizeof(path), "/dev/%s", dev);
	fd = open(path, O_RDONLY);
	if (fd < 0)
		return (-errno);
	rc = pread(fd, buf, sizeof(buf), s * SECTOR) == (ssize_t)sizeof(buf) ?
	    buf[0] : -errno;
	(void)close(fd);
	return (rc);
}

#define	VC_TC(name)							\
	ATF_TC_WITH_CLEANUP(name);					\
	ATF_TC_HEAD(name, tc)						\
	{								\
		atf_tc_set_md_var(tc, "require.user", "root");		\
		atf_tc_set_md_var(tc, "is.exclusive", "true");		\
	}								\
	ATF_TC_CLEANUP(name, tc)					\
	{								\
		vc_cleanup();						\
	}

/* A disk sized for the class cases, cached whole. */
#define	SMALL_DISK	(64 * SECTOR)

/*
 * Writes are cached: reads see them over the disk below, which does not
 * have them until a flush writes them there.
 */
VC_TC(vcache_write_back_and_flush);
ATF_TC_BODY(vcache_write_back_and_flush, tc)
{
	char md[32], vc[48];
	off_t s;

	VC_REQUIRE();
	vc_md(SMALL_DISK, md, sizeof(md));
	dev_write(md, 9, 0x99);		/* on the disk before the cache */
	vc_create(md, SMALL_DISK, vc, sizeof(vc));
	for (s = 0; s < 8; s++)
		dev_write(vc, s, (uint8_t)(s + 1));
	for (s = 0; s < 8; s++) {
		ATF_REQUIRE_EQ(s + 1, dev_read(vc, s));
		ATF_REQUIRE_EQ_MSG(0, dev_read(md, s), "sector %jd reached the "
		    "disk before a flush", (intmax_t)s);
	}
	ATF_REQUIRE_EQ(0x99, dev_read(vc, 9));
	vc_flush_dev(vc);
	for (s = 0; s < 8; s++)
		ATF_REQUIRE_EQ_MSG(s + 1, dev_read(md, s), "sector %jd not on "
		    "the disk after a flush", (intmax_t)s);
}

/* cut drop: nothing unflushed lands; I/O fails with ENXIO until rearm. */
VC_TC(vcache_cut_drop);
ATF_TC_BODY(vcache_cut_drop, tc)
{
	char md[32], vc[48];
	off_t s;

	VC_REQUIRE();
	vc_md(SMALL_DISK, md, sizeof(md));
	vc_create(md, SMALL_DISK, vc, sizeof(vc));
	dev_write(vc, 0, 0x11);
	vc_flush_dev(vc);
	for (s = 1; s < 8; s++)
		dev_write(vc, s, 0x22);
	VC_OK(vc_ctl("cut", vc, NULL, 0, "mode", "drop"));
	ATF_REQUIRE_EQ(-ENXIO, dev_read(vc, 0));
	ATF_REQUIRE_EQ(0x11, dev_read(md, 0));
	for (s = 1; s < 8; s++)
		ATF_REQUIRE_EQ_MSG(0, dev_read(md, s), "sector %jd landed "
		    "after cut drop", (intmax_t)s);
	VC_OK(vc_ctl("rearm", vc, NULL, 0, NULL, NULL));
	ATF_REQUIRE_EQ(0x11, dev_read(vc, 0));
	ATF_REQUIRE_EQ(0, dev_read(vc, 1));
}

/* The sectors of the disk below holding b, as a mask of 64. */
static uint64_t
landed(const char *md, uint8_t b)
{
	uint64_t m;
	off_t s;

	for (m = 0, s = 0; s < 64; s++)
		if (dev_read(md, s) == b)
			m |= (uint64_t)1 << s;
	return (m);
}

/*
 * cut reorder seed=N: a subset of the cached sectors chosen by the seed
 * lands, the same subset for the same seed.  The seed is the test
 * variable "seed" (1 by default).
 */
VC_TC(vcache_cut_reorder_seeded);
ATF_TC_BODY(vcache_cut_reorder_seeded, tc)
{
	char md[32], vc[48];
	uint64_t m[2];
	intmax_t seed;
	off_t s;
	int run;

	VC_REQUIRE();
	seed = strtoimax(atf_tc_get_config_var_wd(tc, "seed", "1"), NULL, 10);
	for (run = 0; run < 2; run++) {
		vc_md(SMALL_DISK, md, sizeof(md));
		vc_create(md, SMALL_DISK, vc, sizeof(vc));
		for (s = 0; s < 64; s++)
			dev_write(vc, s, 0x33);
		VC_OK(vc_ctl("cut", vc, "seed", seed, "mode", "reorder"));
		m[run] = landed(md, 0x33);
		printf("seed %jd: sectors landed %#jx\n", seed,
		    (uintmax_t)m[run]);
		VC_OK(vc_ctl("destroy", vc, "force", 1, NULL, NULL));
	}
	ATF_REQUIRE_MSG(m[0] == m[1], "seed %jd: %#jx, then %#jx", seed,
	    (uintmax_t)m[0], (uintmax_t)m[1]);
	ATF_REQUIRE_MSG(m[0] != 0 && m[0] != UINT64_MAX, "seed %jd: %#jx is "
	    "not a proper subset of 64 sectors", seed, (uintmax_t)m[0]);
}

/*
 * A full cache writes its oldest record (by last write) to the disk
 * below first; the rest is lost at a cut.
 */
VC_TC(vcache_full_writes_back_oldest);
ATF_TC_BODY(vcache_full_writes_back_oldest, tc)
{
	char md[32], vc[48];

	VC_REQUIRE();
	vc_md(SMALL_DISK, md, sizeof(md));
	vc_create(md, 2 * SECTOR, vc, sizeof(vc));
	dev_write(vc, 0, 0x40);
	dev_write(vc, 1, 0x41);
	dev_write(vc, 0, 0x42);		/* sector 1 is now the oldest */
	dev_write(vc, 2, 0x43);		/* full: sector 1 goes to disk */
	VC_OK(vc_ctl("cut", vc, NULL, 0, "mode", "drop"));
	ATF_REQUIRE_EQ(0, dev_read(md, 0));
	ATF_REQUIRE_EQ(0x41, dev_read(md, 1));
	ATF_REQUIRE_EQ(0, dev_read(md, 2));
}

/* passthrough: what the cache held lands, and every write lands at once. */
VC_TC(vcache_passthrough);
ATF_TC_BODY(vcache_passthrough, tc)
{
	char md[32], vc[48];

	VC_REQUIRE();
	vc_md(SMALL_DISK, md, sizeof(md));
	vc_create(md, SMALL_DISK, vc, sizeof(vc));
	dev_write(vc, 0, 0x50);
	VC_OK(vc_ctl("passthrough", vc, "on", 1, NULL, NULL));
	ATF_REQUIRE_EQ(0x50, dev_read(md, 0));
	dev_write(vc, 1, 0x51);
	VC_OK(vc_ctl("cut", vc, NULL, 0, "mode", "drop"));
	ATF_REQUIRE_EQ(0x50, dev_read(md, 0));
	ATF_REQUIRE_EQ(0x51, dev_read(md, 1));
}

/*
 * A write held in the queue: the class's hold, then a child that writes
 * byte b to sector s of vc (its exit status is the write's errno, 0 for
 * success), and an event (G_VCACHE_IOC_WAITQ on fd) once it is queued.
 */
static pid_t
held_write(const char *vc, int fd, off_t s, uint8_t b)
{
	char path[PATH_MAX];
	uint8_t buf[SECTOR];
	pid_t pid;
	int n = 1, wfd;

	VC_OK(vc_ctl("hold", vc, "on", 1, NULL, NULL));
	snprintf(path, sizeof(path), "/dev/%s", vc);
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		memset(buf, b, sizeof(buf));
		if ((wfd = open(path, O_RDWR)) < 0)
			_exit(errno);
		_exit(pwrite(wfd, buf, sizeof(buf), s * SECTOR) ==
		    (ssize_t)sizeof(buf) ? 0 : errno);
	}
	ATF_REQUIRE_MSG(ioctl(fd, VC_IOC_WAITQ, &n) == 0, "waitq: %s",
	    strerror(errno));
	return (pid);
}

/* The held write's errno (0: it succeeded). */
static int
held_write_errno(pid_t pid)
{
	int status;

	ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
	ATF_REQUIRE_MSG(WIFEXITED(status), "writer status %#x", status);
	return (WEXITSTATUS(status));
}

/* A cut finds a request still queued: it fails with ENXIO, lands nothing. */
VC_TC(vcache_cut_fails_queued);
ATF_TC_BODY(vcache_cut_fails_queued, tc)
{
	char md[32], vc[48], path[PATH_MAX];
	pid_t pid;
	int fd;

	VC_REQUIRE();
	vc_md(SMALL_DISK, md, sizeof(md));
	vc_create(md, SMALL_DISK, vc, sizeof(vc));
	VC_OK(vc_ctl("passthrough", vc, "on", 1, NULL, NULL));
	snprintf(path, sizeof(path), "/dev/%s", vc);
	ATF_REQUIRE((fd = open(path, O_RDONLY)) >= 0);
	pid = held_write(vc, fd, 3, 0x77);
	VC_OK(vc_ctl("cut", vc, NULL, 0, "mode", "drop"));
	ATF_REQUIRE_EQ_MSG(ENXIO, held_write_errno(pid), "a request queued "
	    "at the cut did not fail with ENXIO");
	VC_OK(vc_ctl("rearm", vc, NULL, 0, NULL, NULL));
	VC_OK(vc_ctl("hold", vc, "on", 0, NULL, NULL));
	ATF_REQUIRE_EQ(0, dev_read(md, 3));
	(void)close(fd);
}

/*
 * A forced destroy finds a request still queued: it fails with ENXIO, as
 * at power off, and never waits for a worker that is gone.
 */
VC_TC(vcache_destroy_fails_queued);
ATF_TC_BODY(vcache_destroy_fails_queued, tc)
{
	char md[32], vc[48], path[PATH_MAX];
	pid_t pid;
	int fd;

	VC_REQUIRE();
	vc_md(SMALL_DISK, md, sizeof(md));
	vc_create(md, SMALL_DISK, vc, sizeof(vc));
	VC_OK(vc_ctl("passthrough", vc, "on", 1, NULL, NULL));
	snprintf(path, sizeof(path), "/dev/%s", vc);
	ATF_REQUIRE((fd = open(path, O_RDONLY)) >= 0);
	pid = held_write(vc, fd, 4, 0x78);
	VC_OK(vc_ctl("destroy", vc, "force", 1, NULL, NULL));
	ATF_REQUIRE_EQ_MSG(ENXIO, held_write_errno(pid), "a request queued "
	    "at a forced destroy did not fail with ENXIO");
	ATF_REQUIRE_EQ(0, dev_read(md, 4));
	(void)close(fd);
}

/*
 * A verb sent to a geom destroyed with "force" fails with ENXIO: the
 * worker that carries out verbs is gone, and power is off.  The destroyed
 * geom stays listed until the last access to its provider goes, and g_dev
 * drops a destroyed device's access from a later GEOM event, so the case
 * above met it by chance (its cleanup's rearm).  Here a thread parked in
 * the device (G_VCACHE_IOC_PARK) keeps devfs from finishing the device's
 * destruction, so every verb below meets the destroyed geom.  A verb used
 * to wait for the stopped worker in the GEOM event thread, with the
 * topology lock, and so stopped GEOM for good: this case then never ends
 * (issue 2026-12-14-g-vcache-verb-after-forced-destroy-wedges-geom).
 */
VC_TC(vcache_verb_after_forced_destroy);
ATF_TC_BODY(vcache_verb_after_forced_destroy, tc)
{
	static const struct {
		const char	*verb, *iname;
		intmax_t	 ival;
		const char	*sname, *sval;
	} v[] = {
		{ "rearm", NULL, 0, NULL, NULL },
		{ "cut", NULL, 0, "mode", "drop" },
		{ "cut", "seed", 1, "mode", "reorder" },
		{ "passthrough", "on", 1, NULL, NULL },
		{ "passthrough", "on", 0, NULL, NULL },
		{ "hold", "on", 1, NULL, NULL },
		{ "hold", "on", 0, NULL, NULL },
	};
	char md[32], vc[48], path[PATH_MAX], want[128];
	uint8_t buf[SECTOR];
	const char *e;
	pid_t parent, pid;
	size_t i;
	int fd, n = 1, p[2], sig = SIGKILL, status;
	char ready;

	VC_REQUIRE();
	vc_md(SMALL_DISK, md, sizeof(md));
	vc_create(md, SMALL_DISK, vc, sizeof(vc));
	snprintf(path, sizeof(path), "/dev/%s", vc);
	ATF_REQUIRE((fd = open(path, O_RDONLY)) >= 0);
	ATF_REQUIRE(pipe(p) == 0);
	parent = getpid();
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		/*
		 * A parked child keeps the destroyed device's destruction,
		 * and so taskqueue_thread, waiting: it must not outlive the
		 * test, also when the program runs outside kyua (whose
		 * process-group kill would end it).  It dies with its
		 * parent, and parks only once that is armed and its parent
		 * is still the test.
		 */
		(void)close(p[0]);
		ready = procctl(P_PID, 0, PROC_PDEATHSIG_CTL, &sig) == 0 &&
		    getppid() == parent ? 'y' : 'n';
		if (write(p[1], &ready, 1) != 1 || ready != 'y')
			_exit(1);
		(void)close(p[1]);
		(void)ioctl(fd, VC_IOC_PARK);
		_exit(0);
	}
	(void)close(p[1]);
	ATF_REQUIRE_MSG(read(p[0], &ready, 1) == 1 && ready == 'y',
	    "the child could not arm its parent-death signal");
	(void)close(p[0]);
	ATF_REQUIRE_MSG(ioctl(fd, VC_IOC_WAITPARK, &n) == 0, "waitpark: %s",
	    strerror(errno));
	VC_OK(vc_ctl("destroy", vc, "force", 1, NULL, NULL));
	for (i = 0; i < nitems(v); i++) {
		e = vc_ctl(v[i].verb, vc, v[i].iname, v[i].ival, v[i].sname,
		    v[i].sval);
		snprintf(want, sizeof(want), "%s %s: error %d.", v[i].verb, vc,
		    ENXIO);
		ATF_CHECK_MSG(e != NULL && strcmp(e, want) == 0,
		    "%s (%s %jd) after a forced destroy: %s, not \"%s\"",
		    v[i].verb, v[i].sval != NULL ? v[i].sval : "-",
		    v[i].ival, e != NULL ? e : "succeeded", want);
	}
	/*
	 * devfs refuses I/O on the destroyed device (dev_refthread() once
	 * its destruction is scheduled), so this read never reaches
	 * g_vcache: it shows only that the device is going.  The geom's own
	 * refusal of I/O after a stop is pinned by vcache_destroy_fails_queued.
	 */
	ATF_CHECK_MSG(pread(fd, buf, sizeof(buf), 0) == -1 && errno == ENXIO,
	    "read after a forced destroy: %s", strerror(errno));
	ATF_REQUIRE(kill(pid, SIGTERM) == 0);
	ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
	ATF_REQUIRE_MSG(WIFSIGNALED(status) && WTERMSIG(status) == SIGTERM,
	    "parked child status %#x", status);
	(void)close(fd);
}

static uint32_t work_schema_flags;

/* In a child, on the mount: every batch committed, then no close. */
static void
work(void *arg)
{
	struct mapstate_schema s = mt_schema(work_schema_flags);
	struct mapstate *ms;
	uint32_t oflags = *(uint32_t *)arg;
	int dfd, k;

	dfd = open(".", O_RDONLY | O_DIRECTORY);
	MT_CHILD_OK(mapstate_open(dfd, &s, MAPSTATE_O_CREATE | oflags, &ms));
	for (k = 1; k <= WL_BATCHES; k++)
		MT_CHILD_OK(wl_batch(ms, k));
	/* Every commit returned, durable: the service dies with the power. */
}

static void
run_work(struct stack *st, uint32_t sflags, uint32_t oflags)
{

	work_schema_flags = sflags;
	ATF_REQUIRE(chdir(st->mnt) == 0);
	mt_in_child(work, &oflags);
}

/*
 * UFS, the cut lets nothing unflushed land: the store's durable commits
 * are not on the disk.  Today's behaviour, pinned (Q22, H1): fsync(2) on
 * UFS sends no BIO_FLUSH, so the cache never wrote them below.
 */
VC_TC(ufs_durable_commits_lost_without_flush);
ATF_TC_BODY(ufs_durable_commits_lost_without_flush, tc)
{
	struct stack st;
	struct stat sb;

	VC_REQUIRE();
	stack_ufs(&st, false);
	run_work(&st, MAPSTATE_S_DURABLE, 0);
	stack_cut(&st, "drop", 0);
	ATF_REQUIRE_MSG(stat(MT_DATA, &sb) != 0 && stat(MT_EPOCH, &sb) != 0,
	    "the store reached the disk below: UFS flushed the cache (the H1 "
	    "pin no longer holds; update issue Q22)");
}

/*
 * UFS, the cut lets a seeded subset land: whatever the copy holds, a
 * DERIVED store is rebuilt whole (the ladder's system-crash rule on a
 * file system without write order) or is not there; never served.
 */
VC_TC(ufs_cut_reorder_never_served_stale);
ATF_TC_BODY(ufs_cut_reorder_never_served_stale, tc)
{
	struct mapstate_schema s = mt_schema(MAPSTATE_S_DURABLE);
	struct stack st;
	struct stat sb;
	struct mapstate *ms;
	intmax_t seed;
	int dfd, rc;

	VC_REQUIRE();
	seed = strtoimax(atf_tc_get_config_var_wd(tc, "seed", "1"), NULL, 10);
	stack_ufs(&st, false);
	run_work(&st, MAPSTATE_S_DURABLE, 0);
	stack_cut(&st, "reorder", seed);
	if (stat(MT_EPOCH, &sb) == 0)
		vc_other_boot();
	dfd = mt_dirfd();
	rc = mapstate_open(dfd, &s, 0, &ms);
	(void)close(dfd);
	printf("seed %jd: open after the cut: %d (%s)\n", seed, rc,
	    mapstate_errdetail());
	ATF_REQUIRE_MSG(rc == MAPSTATE_REBUILD || rc == ENOENT, "seed %jd: "
	    "open %d, want a rebuild or no store", seed, rc);
	if (rc == MAPSTATE_REBUILD) {
		ATF_REQUIRE_EQ(0, wl_state(ms));
		MT_OK(mapstate_close(ms));
	}
}

/*
 * UFS with the cache write-through:
 *   - the new store's data file is on the disk: libmapstate syncs the
 *     store directory before renaming it into place (issue
 *     2026-12-11-mapstate-new-store-data-file-name-not-synced);
 *   - every durable commit survives: fdatasync(2) writes the inode and
 *     the block pointers of a file that grew (FreeBSD 8ff663dde22,
 *     1498efc4243, 26d84bb8bf9 and e8534ba3ad3; issue
 *     2026-12-12-ufs-fdatasync-soft-updates-extension-not-durable).
 */
VC_TC(ufs_passthrough_keeps_durable);
ATF_TC_BODY(ufs_passthrough_keeps_durable, tc)
{
	struct mapstate_schema s = mt_schema(MAPSTATE_S_DURABLE |
	    MAPSTATE_S_PRIMARY);
	struct stack st;
	struct stat sb;
	struct mapstate *ms;

	VC_REQUIRE();
	stack_ufs(&st, true);
	run_work(&st, MAPSTATE_S_DURABLE | MAPSTATE_S_PRIMARY,
	    MAPSTATE_O_WEAK_DURABILITY);
	stack_cut(&st, "drop", 0);
	ATF_REQUIRE_MSG(stat(MT_DATA, &sb) == 0, "the store's data file is "
	    "not on the disk: its name was not synced");
	vc_other_boot();
	/* PRIMARY after another boot on UFS: verified, then served. */
	ms = mt_open(&s, MAPSTATE_O_WEAK_DURABILITY, 0);
	ATF_REQUIRE_EQ_MSG(WL_BATCHES, wl_state(ms), "the store holds batch "
	    "%d of %d", wl_state(ms), WL_BATCHES);
	MT_OK(mapstate_close(ms));
}

static void
zfs_durable(const char *mode, intmax_t seed)
{
	struct mapstate_schema s = mt_schema(MAPSTATE_S_DURABLE);
	struct stack st;
	struct mapstate *ms;

	stack_zfs(&st);
	run_work(&st, MAPSTATE_S_DURABLE, MAPSTATE_O_SYNC_CHECKED);
	stack_cut(&st, mode, seed);
	vc_other_boot();
	/* Another boot on ZFS (ordered): verified, then served. */
	ms = mt_open(&s, MAPSTATE_O_SYNC_CHECKED, 0);
	ATF_REQUIRE_EQ_MSG(WL_BATCHES, wl_state(ms), "%s cut: the store "
	    "holds batch %d of %d", mode, wl_state(ms), WL_BATCHES);
	MT_OK(mapstate_close(ms));
}

/* ZFS, a cut lets nothing unflushed land: every durable commit survives. */
VC_TC(zfs_durable_survives_cut_drop);
ATF_TC_BODY(zfs_durable_survives_cut_drop, tc)
{

	VC_REQUIRE();
	MT_REQUIRE_ZFS();
	zfs_durable("drop", 0);
}

/* ZFS, a cut lets a seeded subset land: every durable commit survives. */
VC_TC(zfs_durable_survives_cut_reorder);
ATF_TC_BODY(zfs_durable_survives_cut_reorder, tc)
{

	VC_REQUIRE();
	MT_REQUIRE_ZFS();
	zfs_durable("reorder", strtoimax(atf_tc_get_config_var_wd(tc, "seed",
	    "1"), NULL, 10));
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, vcache_write_back_and_flush);
	ATF_TP_ADD_TC(tp, vcache_cut_drop);
	ATF_TP_ADD_TC(tp, vcache_cut_reorder_seeded);
	ATF_TP_ADD_TC(tp, vcache_full_writes_back_oldest);
	ATF_TP_ADD_TC(tp, vcache_passthrough);
	ATF_TP_ADD_TC(tp, vcache_cut_fails_queued);
	ATF_TP_ADD_TC(tp, vcache_destroy_fails_queued);
	ATF_TP_ADD_TC(tp, vcache_verb_after_forced_destroy);
	ATF_TP_ADD_TC(tp, ufs_durable_commits_lost_without_flush);
	ATF_TP_ADD_TC(tp, ufs_cut_reorder_never_served_stale);
	ATF_TP_ADD_TC(tp, ufs_passthrough_keeps_durable);
	ATF_TP_ADD_TC(tp, zfs_durable_survives_cut_drop);
	ATF_TP_ADD_TC(tp, zfs_durable_survives_cut_reorder);
	return (atf_no_error());
}
