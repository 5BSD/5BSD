/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

/*
 * Helpers for the g_vcache cases (mapped-state design 13.3, slice T0):
 * swap-backed md(4) disks, a g_vcache geom on one, simulated power cuts,
 * and the post-crash image as a copy of the disk below the cache.  Every
 * device, mount and pool made is listed in the work directory's file
 * "vc.resources", which a case's cleanup reads (vc_cleanup()).
 *
 * g_vcache exists only in a test kernel (options GEOM_VCACHE_TEST);
 * VC_REQUIRE() skips with DEFERRED_TEST_KERNEL_TIER elsewhere.
 */

#ifndef _MAPSTATE_VCACHE_H_
#define	_MAPSTATE_VCACHE_H_

#include <sys/param.h>
#include <sys/disk.h>
#include <sys/ioctl.h>
#include <sys/mount.h>

#include <inttypes.h>
#include <libgeom.h>
#include <stdarg.h>

#include "mapstate_test.h"

/* sys/geom/vcache/g_vcache.h, which the tests do not install. */
#define	VC_CLASS	"VCACHE"
#define	VC_VERSION	1
#define	VC_SUFFIX	".vcache"
#define	VC_IOC_WAITQ	_IOW('V', 1, int)	/* G_VCACHE_IOC_WAITQ */
#define	VC_IOC_PARK	_IO('V', 2)		/* G_VCACHE_IOC_PARK */
#define	VC_IOC_WAITPARK	_IOW('V', 3, int)	/* G_VCACHE_IOC_WAITPARK */

#define	VC_RESOURCES	"vc.resources"

/* The work directory's VC_RESOURCES, whatever the working directory. */
static char vc_respath[PATH_MAX] = VC_RESOURCES;

/* Run a command; its exit status (printed first). */
static __printflike(1, 2) int
vc_sh(const char *fmt, ...)
{
	char cmd[PATH_MAX * 2];
	va_list ap;

	va_start(ap, fmt);
	(void)vsnprintf(cmd, sizeof(cmd), fmt, ap);
	va_end(ap);
	printf("+ %s\n", cmd);
	fflush(stdout);
	return (system(cmd));
}

/*
 * Note a resource for vc_cleanup(): "md NAME", "vc NAME", "mnt PATH",
 * "dir PATH" or "pool NAME".
 */
static inline void
vc_note(const char *kind, const char *name)
{
	FILE *f;

	f = fopen(vc_respath, "a");
	ATF_REQUIRE(f != NULL);
	fprintf(f, "%s %s\n", kind, name);
	(void)fclose(f);
}

/* Whether the running kernel has the VCACHE class. */
static inline bool
vc_class_present(void)
{
	struct gmesh mesh;
	struct gclass *cl;
	bool found;

	if (geom_gettree(&mesh) != 0)
		return (false);
	found = false;
	LIST_FOREACH(cl, &mesh.lg_class, lg_class)
		if (strcmp(cl->lg_name, VC_CLASS) == 0)
			found = true;
	geom_deletetree(&mesh);
	return (found);
}

#define	VC_REQUIRE() do {						\
	char vc_cwd_[PATH_MAX];						\
									\
	if (!vc_class_present())					\
		atf_tc_skip("DEFERRED_TEST_KERNEL_TIER: the kernel "	\
		    "has no g_vcache (options GEOM_VCACHE_TEST, "	\
		    "GENERIC-TEST)");					\
	ATF_REQUIRE(getcwd(vc_cwd_, sizeof(vc_cwd_)) != NULL);		\
	snprintf(vc_respath, sizeof(vc_respath), "%s/%s", vc_cwd_,	\
	    VC_RESOURCES);						\
} while (0)

/*
 * A gctl request to the class: verb on name, with at most one integer
 * parameter (iname, ival) and one string parameter (sname, sval).  NULL,
 * or the class's error.
 */
static inline const char *
vc_ctl(const char *verb, const char *name, const char *iname, intmax_t ival,
    const char *sname, const char *sval)
{
	struct gctl_req *r;
	static char err[256];
	const char *e;
	uint32_t version = VC_VERSION;
	int nargs = 1, flag;

	r = gctl_get_handle();
	gctl_ro_param(r, "class", -1, VC_CLASS);
	gctl_ro_param(r, "verb", -1, verb);
	gctl_ro_param(r, "version", sizeof(version), &version);
	gctl_ro_param(r, "nargs", sizeof(nargs), &nargs);
	gctl_ro_param(r, "arg0", -1, name);
	if (iname != NULL) {
		/* "force" and "on" are ints in the kernel; "size", "seed" not. */
		if (strcmp(iname, "force") == 0 || strcmp(iname, "on") == 0) {
			flag = (int)ival;
			gctl_ro_param(r, iname, sizeof(flag), &flag);
		} else
			gctl_ro_param(r, iname, sizeof(ival), &ival);
	}
	if (sname != NULL)
		gctl_ro_param(r, sname, -1, sval);
	e = gctl_issue(r);
	if (e != NULL)
		strlcpy(err, e, sizeof(err));
	gctl_free(r);
	return (e != NULL ? err : NULL);
}

#define	VC_OK(expr) do {						\
	const char *vc_e_ = (expr);					\
	ATF_REQUIRE_MSG(vc_e_ == NULL, "%s: %s", #expr, vc_e_);	\
} while (0)

/* A swap-backed md(4) disk of bytes bytes; its name in md. */
static inline void
vc_md(off_t bytes, char *md, size_t len)
{
	char line[64];
	FILE *f;

	/* The "b" suffix is bytes (mdconfig(8)). */
	snprintf(line, sizeof(line), "mdconfig -a -t swap -s %jdb",
	    (intmax_t)bytes);
	f = popen(line, "r");
	ATF_REQUIRE(f != NULL && fgets(line, sizeof(line), f) != NULL);
	ATF_REQUIRE(pclose(f) == 0);
	line[strcspn(line, "\n")] = '\0';
	strlcpy(md, line, len);
	vc_note("md", md);
}

/* A g_vcache geom on md caching up to bytes; its device name in vc. */
static inline void
vc_create(const char *md, off_t bytes, char *vc, size_t len)
{

	VC_OK(vc_ctl("create", md, "size", (intmax_t)bytes, NULL, NULL));
	snprintf(vc, len, "%s%s", md, VC_SUFFIX);
	vc_note("vc", vc);
}

/* The post-crash image: a new md holding a copy of md's bytes. */
static inline void
vc_copy(const char *md, off_t bytes, char *copy, size_t len)
{

	vc_md(bytes, copy, len);
	ATF_REQUIRE(vc_sh("dd if=/dev/%s of=/dev/%s bs=%d status=none", md,
	    copy, MAXPHYS) == 0);
}

/* The device's sectors written so far reach the disk below. */
static inline void
vc_flush_dev(const char *dev)
{
	char path[PATH_MAX];
	int fd;

	snprintf(path, sizeof(path), "/dev/%s", dev);
	fd = open(path, O_RDWR);
	ATF_REQUIRE_MSG(fd >= 0, "%s: %s", path, strerror(errno));
	ATF_REQUIRE_MSG(ioctl(fd, DIOCGFLUSH) == 0, "DIOCGFLUSH %s: %s", path,
	    strerror(errno));
	(void)close(fd);
}

/*
 * The epoch file of the store in the working directory gets another boot
 * id, as a reboot would leave it: the ladder sees a system crash.
 */
static inline void
vc_other_boot(void)
{
	uint8_t e[EPT_SIZE];
	struct stat sb;
	int i;

	/*
	 * A cut can land the epoch file's creation without its write: a
	 * short epoch is the library's "garbled" case already, left as is.
	 */
	if (stat(MT_EPOCH, &sb) != 0 || sb.st_size != EPT_SIZE)
		return;
	mt_epoch_read(e);
	for (i = 0; i < 16; i++)
		e[EPT_BOOTID + i] ^= 0xff;
	mt_epoch_write(e, true);
}

/*
 * The stores.  The disk holds a store of the test schema; the cache holds
 * the whole disk, so nothing is written back before a flush.
 */
#define	STORE_DISK	((off_t)128 << 20)	/* ZFS's 64 MB minimum, x2 */

struct stack {
	char	md[32], vc[48], copy[32];
	char	mnt[PATH_MAX], pool[32];
	bool	zfs;
};

static inline void
stack_ufs(struct stack *st, bool passthrough)
{
	char cwd[PATH_MAX];

	memset(st, 0, sizeof(*st));
	ATF_REQUIRE(getcwd(cwd, sizeof(cwd)) != NULL);
	snprintf(st->mnt, sizeof(st->mnt), "%s/mnt", cwd);
	vc_md(STORE_DISK, st->md, sizeof(st->md));
	/* Made on the disk itself: the file system is durable to begin with. */
	ATF_REQUIRE(vc_sh("newfs -U /dev/%s > /dev/null", st->md) == 0);
	vc_create(st->md, STORE_DISK, st->vc, sizeof(st->vc));
	if (passthrough)
		VC_OK(vc_ctl("passthrough", st->vc, "on", 1, NULL, NULL));
	ATF_REQUIRE(mkdir(st->mnt, 0755) == 0);
	ATF_REQUIRE(vc_sh("mount /dev/%s %s", st->vc, st->mnt) == 0);
	vc_note("mnt", st->mnt);
}

static inline void
stack_zfs(struct stack *st)
{

	memset(st, 0, sizeof(*st));
	st->zfs = true;
	/*
	 * Mounted outside the work directory: a pool that cannot be resumed
	 * stays suspended, and kyua's unmount of a work directory under it
	 * would sleep for ever.
	 */
	snprintf(st->pool, sizeof(st->pool), "vc%d", (int)getpid());
	snprintf(st->mnt, sizeof(st->mnt), "/var/tmp/mapstate-%s", st->pool);
	vc_md(STORE_DISK, st->md, sizeof(st->md));
	vc_create(st->md, STORE_DISK, st->vc, sizeof(st->vc));
	vc_note("dir", st->mnt);
	/*
	 * failmode=continue changes nothing the cases rely on: a cut
	 * suspends the pool whatever its failmode (stack_cut()).  It keeps
	 * reads of a damaged pool answering EIO instead of waiting.
	 */
	ATF_REQUIRE(vc_sh("zpool create -o failmode=continue -O sync=standard "
	    "-O mountpoint=%s %s /dev/%s", st->mnt, st->pool, st->vc) == 0);
	vc_note("pool", st->pool);
}

/* Whether a pool is suspended (zpool(8) health "SUSPENDED"). */
static inline bool
vc_suspended(const char *pool)
{

	return (vc_sh("zpool list -H -o health %s | grep -qx SUSPENDED",
	    pool) == 0);
}

/* Whether path is the root of a mounted file system. */
static inline bool
vc_mounted(const char *path)
{
	struct statfs sfs;

	return (statfs(path, &sfs) == 0 &&
	    strcmp(sfs.f_mntonname, path) == 0);
}

/*
 * The power cut and the reboot: the cut, the copy of the disk below, the
 * old stack torn down, the copy checked and mounted at the same place.
 * The working directory is then the mount.
 */
static inline void
stack_cut(struct stack *st, const char *mode, intmax_t seed)
{

	ATF_REQUIRE(chdir("/") == 0);
	if (strcmp(mode, "drop") == 0)
		VC_OK(vc_ctl("cut", st->vc, NULL, 0, "mode", "drop"));
	else
		VC_OK(vc_ctl("cut", st->vc, "seed", seed, "mode", "reorder"));
	vc_copy(st->md, STORE_DISK, st->copy, sizeof(st->copy));
	if (st->zfs) {
		/*
		 * Q-T0-4: the writes the cut failed suspend the pool whatever
		 * its failmode (zio_done suspends a failed write that cannot
		 * fail), and no export, forced or not, returns while it is
		 * suspended.  The copy is already taken, so the cache is
		 * rearmed, the pool resumed onto the disk below and exported.
		 * A pool that does not resume (no valid label reached the
		 * disk) is left suspended, outside the work directory.
		 */
		VC_OK(vc_ctl("rearm", st->vc, NULL, 0, NULL, NULL));
		(void)vc_sh("zpool clear %s", st->pool);
		ATF_REQUIRE_MSG(!vc_suspended(st->pool), "pool %s did not "
		    "resume after the cut: the disk below holds no valid "
		    "label, so the pool stays suspended", st->pool);
		ATF_REQUIRE(vc_sh("zpool export %s", st->pool) == 0);
		VC_OK(vc_ctl("destroy", st->vc, "force", 1, NULL, NULL));
		ATF_REQUIRE(vc_sh("zpool import -d /dev/%s %s", st->copy,
		    st->pool) == 0);
	} else {
		/*
		 * A cut may already have unmounted the file system: UFS
		 * unmounts itself when its disk answers ENXIO (ffs_fsfail).
		 */
		if (vc_sh("umount -f %s", st->mnt) != 0)
			ATF_REQUIRE_MSG(!vc_mounted(st->mnt),
			    "%s is still mounted after the cut", st->mnt);
		VC_OK(vc_ctl("destroy", st->vc, "force", 1, NULL, NULL));
		ATF_REQUIRE(vc_sh("fsck_ffs -y /dev/%s > /dev/null", st->copy) ==
		    0);
		ATF_REQUIRE(vc_sh("mount /dev/%s %s", st->copy, st->mnt) == 0);
	}
	ATF_REQUIRE(chdir(st->mnt) == 0);
}

/* After a case's cut: the copy's pool or mount, and the disks, gone. */
static inline void
stack_teardown(struct stack *st)
{

	ATF_REQUIRE(chdir("/") == 0);
	if (st->zfs)
		ATF_REQUIRE(vc_sh("zpool export %s", st->pool) == 0);
	else
		ATF_REQUIRE(vc_sh("umount %s", st->mnt) == 0);
	ATF_REQUIRE(vc_sh("mdconfig -d -u %s", st->copy) == 0);
	ATF_REQUIRE(vc_sh("mdconfig -d -u %s", st->md) == 0);
	ATF_REQUIRE(rmdir(st->mnt) == 0);
}

/* VC_RESOURCES whole, NUL-terminated (any number of lines), or NULL. */
static inline char *
vc_resources(void)
{
	struct stat sb;
	char *buf;
	int fd;

	if ((fd = open(VC_RESOURCES, O_RDONLY)) < 0)
		return (NULL);
	buf = NULL;
	if (fstat(fd, &sb) == 0 && (buf = malloc((size_t)sb.st_size + 1)) !=
	    NULL) {
		if (read(fd, buf, (size_t)sb.st_size) != sb.st_size) {
			free(buf);
			buf = NULL;
		} else
			buf[sb.st_size] = '\0';
	}
	(void)close(fd);
	return (buf);
}

/* Undo the resources of one kind, newest first. */
static inline void
vc_cleanup_kind(const char *want)
{
	char *buf, *line, kind[8], name[PATH_MAX];
	size_t n;

	if ((buf = vc_resources()) == NULL)
		return;
	for (n = strlen(buf); n > 0; ) {
		if (buf[n - 1] == '\n')
			buf[--n] = '\0';
		line = memrchr(buf, '\n', n);
		line = line == NULL ? buf : line + 1;
		n = (size_t)(line - buf);
		if (sscanf(line, "%7s %1023s", kind, name) != 2 ||
		    strcmp(kind, want) != 0)
			continue;
		if (strcmp(kind, "vc") == 0)
			(void)vc_ctl("destroy", name, "force", 1, NULL, NULL);
		else if (strcmp(kind, "pool") == 0) {
			/* Never an export of a suspended pool: it sleeps. */
			(void)vc_sh("zpool clear %s", name);
			if (!vc_suspended(name))
				(void)vc_sh("zpool export -f %s || "
				    "zpool destroy -f %s", name, name);
		} else if (strcmp(kind, "mnt") == 0)
			(void)vc_sh("umount -f %s", name);
		else if (strcmp(kind, "dir") == 0)
			(void)rmdir(name);
		else if (strcmp(kind, "md") == 0)
			(void)vc_sh("mdconfig -d -u %s", name);
	}
	free(buf);
}

/*
 * Undo what VC_RESOURCES lists (a case's cleanup), by kind: the caches
 * rearmed (a cut pool stays suspended until then), then the pools and
 * mounts, the mount points, the caches, and last the disks under them.
 * A pool that stays suspended is left, mounted outside the work
 * directory; vm-provider lists it in the run's verdict.
 */
static inline void
vc_cleanup(void)
{
	char *buf, *line;

	if ((buf = vc_resources()) != NULL) {
		for (line = strtok(buf, "\n"); line != NULL;
		    line = strtok(NULL, "\n"))
			if (strncmp(line, "vc ", 3) == 0)
				(void)vc_ctl("rearm", line + 3, NULL, 0, NULL,
				    NULL);
		free(buf);
	}
	vc_cleanup_kind("pool");
	vc_cleanup_kind("mnt");
	vc_cleanup_kind("dir");
	vc_cleanup_kind("vc");
	vc_cleanup_kind("md");
}

#endif /* !_MAPSTATE_VCACHE_H_ */
