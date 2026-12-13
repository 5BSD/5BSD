/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * vn_fullpath_under(9) (dq-supervision-follows-responsibility.md X-D4,
 * slice GX0, G-3): the path of a vnode from a root directory, failing
 * closed.  Driven through the test-kernel sysctl debug.dq.fullpath_under
 * (options DQ_FAULT_INJECTION), which takes a file and a root by
 * descriptor and runs the walk dq(4) runs for DQ_IOC_EXEC_FD.
 *
 * Rows, each with the lockless walk off (vfs.cache.param.fast_lookup=0:
 * the locked walk alone) and on (the lockless walk first, the locked one
 * when it gives up):
 *   - under the root: the path from the root; the root itself is "/";
 *   - outside the root, the global root itself, a directory of the global
 *     root: ENOENT, never a host path;
 *   - across a mount point under the root (a VV_ROOT crossing): the path;
 *     a mount outside the root: ENOENT;
 *   - a nullfs mount under the root: its upper vnode has the path, its
 *     lower vnode (the same file through the lower file system) ENOENT;
 *   - a walk made to fail (debug.dq.fullpath_fail, as a name the cache
 *     does not hold): ENOENT, once;
 *   - the global root as the root: the global path (vn_fullpath_global).
 */

#include <sys/param.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/uio.h>

#include <atf-c.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "dqt.h"

/* struct dq_faultinj_fullpath of sys/dev/dq/dq_faultinj.c. */
struct fp_req {
	int32_t		fp_fd;
	int32_t		fp_rootfd;
	int32_t		fp_error;
	int32_t		fp_mode;	/* 0 vn_fullpath_under, 1 its lock-free
					   half (vn_fullpath_under_smr) */
	char		fp_path[MAXPATHLEN];
};

#define	FP_SYSCTL	"debug.dq.fullpath_under"
#define	FP_FAIL		"debug.dq.fullpath_fail"
#define	FAST_LOOKUP	"vfs.cache.param.fast_lookup"
#define	SMR_ABORT	"debug.dq.dest_smr_abort"

static int walk_mode;		/* fp_mode of the next walks */

/* The walk of path's file from rootfd: its errno; the path in out. */
static int
walk(const char *path, int rootfd, char *out, size_t outlen)
{
	struct fp_req r;
	size_t len;
	int fd;

	fd = open(path, O_RDONLY | O_DIRECTORY);
	if (fd == -1)
		fd = open(path, O_RDONLY);
	ATF_REQUIRE_MSG(fd != -1, "open %s: %s", path, strerror(errno));
	memset(&r, 0, sizeof(r));
	r.fp_fd = fd;
	r.fp_rootfd = rootfd;
	r.fp_mode = walk_mode;
	len = sizeof(r);
	ATF_REQUIRE_MSG(sysctlbyname(FP_SYSCTL, &r, &len, &r, sizeof(r)) == 0,
	    "%s: %s", FP_SYSCTL, strerror(errno));
	ATF_REQUIRE_EQ(sizeof(r), len);
	(void)close(fd);
	if (out != NULL)
		(void)strlcpy(out, r.fp_path, outlen);
	return (r.fp_error);
}

static void
check_under(const char *what, const char *path, int rootfd, const char *want)
{
	char got[MAXPATHLEN];
	int error;

	error = walk(path, rootfd, got, sizeof(got));
	ATF_CHECK_EQ_MSG(0, error, "%s (%s): %s", what, path, strerror(error));
	if (error == 0)
		ATF_CHECK_STREQ_MSG(want, got, "%s (%s)", what, path);
}

static void
check_outside(const char *what, const char *path, int rootfd)
{
	char got[MAXPATHLEN];
	int error;

	error = walk(path, rootfd, got, sizeof(got));
	ATF_CHECK_EQ_MSG(ENOENT, error, "%s (%s): %s, path \"%s\"", what, path,
	    strerror(error), got);
	ATF_CHECK_STREQ_MSG("", got, "%s (%s): a path for a refusal", what,
	    path);
}

static int
mount_fs(const char *type, const char *target, const char *src)
{
	struct iovec iov[6];
	int n;

	iov[0].iov_base = __DECONST(char *, "fstype");
	iov[0].iov_len = sizeof("fstype");
	iov[1].iov_base = __DECONST(char *, type);
	iov[1].iov_len = strlen(type) + 1;
	iov[2].iov_base = __DECONST(char *, "fspath");
	iov[2].iov_len = sizeof("fspath");
	iov[3].iov_base = __DECONST(char *, target);
	iov[3].iov_len = strlen(target) + 1;
	n = 4;
	if (src != NULL) {
		iov[4].iov_base = __DECONST(char *, "target");
		iov[4].iov_len = sizeof("target");
		iov[5].iov_base = __DECONST(char *, src);
		iov[5].iov_len = strlen(src) + 1;
		n = 6;
	}
	return (nmount(iov, n, 0));
}

static void
mount_at(const char *type, const char *dir, const char *src)
{
	char abs[PATH_MAX], sabs[PATH_MAX];

	ATF_REQUIRE_EQ(0, mkdir(dir, 0755));
	ATF_REQUIRE(realpath(dir, abs) != NULL);
	if (src != NULL)
		ATF_REQUIRE(realpath(src, sabs) != NULL);
	ATF_REQUIRE_MSG(mount_fs(type, abs, src != NULL ? sabs : NULL) == 0,
	    "mount %s at %s: %s", type, abs, strerror(errno));
}

static void
unmount_quiet(const char *dir)
{
	char abs[PATH_MAX];

	if (realpath(dir, abs) != NULL)
		(void)unmount(abs, MNT_FORCE);
}

static void
make_file(const char *path)
{
	int fd;

	fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
	ATF_REQUIRE_MSG(fd != -1, "%s: %s", path, strerror(errno));
	ATF_REQUIRE_EQ(0, close(fd));
}

static int
fast_lookup(int v)
{
	size_t len;
	int old;

	len = sizeof(old);
	ATF_REQUIRE_MSG(sysctlbyname(FAST_LOOKUP, &old, &len, &v,
	    sizeof(v)) == 0, "%s: %s", FAST_LOOKUP, strerror(errno));
	return (old);
}

static int
fast_lookup_active(void)
{
	size_t len;
	int v;

	len = sizeof(v);
	ATF_REQUIRE(sysctlbyname("vfs.cache.param.fast_lookup_active", &v,
	    &len, NULL, 0) == 0);
	return (v);
}

/*
 * The tree, in the work directory:
 *   R/            the root
 *   R/sub/f       under it
 *   R/mnt/        a tmpfs; R/mnt/g on it
 *   R/n/          a nullfs of L; R/n/h is L/h
 *   L/h           the nullfs's lower file, outside R
 *   out           outside R
 *   omnt/         a tmpfs outside R; omnt/k on it
 */
static void
tree_make(void)
{

	ATF_REQUIRE_EQ(0, mkdir("R", 0755));
	ATF_REQUIRE_EQ(0, mkdir("R/sub", 0755));
	make_file("R/sub/f");
	make_file("out");
	mount_at("tmpfs", "R/mnt", NULL);
	make_file("R/mnt/g");
	ATF_REQUIRE_EQ(0, mkdir("L", 0755));
	make_file("L/h");
	mount_at("nullfs", "R/n", "L");
	mount_at("tmpfs", "omnt", NULL);
	make_file("omnt/k");
}

static void
tree_unmount(void)
{

	unmount_quiet("omnt");
	unmount_quiet("R/n");
	unmount_quiet("R/mnt");
}

static void
rows(const char *mode)
{
	char got[MAXPATHLEN], hostf[PATH_MAX], hosto[PATH_MAX], what[64];
	u_int fails;
	size_t len;
	int error, rootfd, slash;

	rootfd = open("R", O_RDONLY | O_DIRECTORY);
	ATF_REQUIRE(rootfd != -1);
	slash = open("/", O_RDONLY | O_DIRECTORY);
	ATF_REQUIRE(slash != -1);

#define	W(s)	(snprintf(what, sizeof(what), "%s, %s", mode, (s)), what)
	check_under(W("under"), "R/sub/f", rootfd, "/sub/f");
	check_under(W("under, a directory"), "R/sub", rootfd, "/sub");
	check_under(W("the root"), "R", rootfd, "/");
	check_outside(W("outside"), "out", rootfd);
	check_outside(W("the global root"), "/", rootfd);
	check_outside(W("a directory of the global root"), "/bin",
	    rootfd);
	check_under(W("across a mount point"), "R/mnt/g", rootfd, "/mnt/g");
	check_under(W("a mount's root"), "R/mnt", rootfd, "/mnt");
	check_outside(W("a mount outside"), "omnt/k", rootfd);
	check_under(W("nullfs upper"), "R/n/h", rootfd, "/n/h");
	check_outside(W("nullfs lower"), "L/h", rootfd);

	/* A failed walk: once, ENOENT, then the walk again. */
	fails = 1;
	ATF_REQUIRE_EQ(0, sysctlbyname(FP_FAIL, NULL, NULL, &fails,
	    sizeof(fails)));
	error = walk("R/sub/f", rootfd, got, sizeof(got));
	ATF_CHECK_EQ_MSG(ENOENT, error, "%s: %s", W("failed walk"),
	    strerror(error));
	len = sizeof(fails);
	ATF_REQUIRE_EQ(0, sysctlbyname(FP_FAIL, &fails, &len, NULL, 0));
	ATF_CHECK_EQ_MSG(0u, fails, "%s: the knob was not taken", what);
	check_under(W("after the failed walk"), "R/sub/f", rootfd, "/sub/f");

	/* The global root as the root: the global path. */
	ATF_REQUIRE(realpath("R/sub/f", hostf) != NULL);
	ATF_REQUIRE(realpath("out", hosto) != NULL);
	check_under(W("the global root as the root"), "R/sub/f", slash,
	    hostf);
	check_under(W("the global root as the root, outside"), "out", slash,
	    hosto);
#undef	W
	(void)close(slash);
	(void)close(rootfd);
}

ATF_TC_WITH_CLEANUP(fullpath_under);
ATF_TC_HEAD(fullpath_under, tc)
{
	atf_tc_set_md_var(tc, "descr", "G-3: vn_fullpath_under gives the "
	    "path from the root for a file under it (also across a mount "
	    "point and through a nullfs upper vnode), and ENOENT for a file "
	    "outside it, the global root, a nullfs lower vnode and a failed "
	    "walk, with the lockless walk off and on; with the global root "
	    "as the root it gives the global path");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(fullpath_under, tc)
{
	int saved;

	dqt_require_fault_knob(FP_FAIL);
	tree_make();
	saved = fast_lookup(0);
	rows("locked walk");
	(void)fast_lookup(1);
	/*
	 * A MAC policy with lookup hooks keeps the lockless walk off; then
	 * the rows above run again unchanged, which the output says.
	 */
	if (fast_lookup_active() == 0)
		printf("vfs.cache.param.fast_lookup_active is 0: the lockless "
		    "walk is off on this kernel; both passes ran the locked "
		    "walk\n");
	rows("lockless walk");
	(void)fast_lookup(saved);
	tree_unmount();
}
ATF_TC_CLEANUP(fullpath_under, tc)
{
	int one;

	one = 1;
	(void)sysctlbyname(FAST_LOOKUP, NULL, NULL, &one, sizeof(one));
	one = 0;
	(void)sysctlbyname(FP_FAIL, NULL, NULL, &one, sizeof(one));
	tree_unmount();
}

/*
 * SR-P16 (standing-rules-write-only-and-destinations.md, slice SR-W): the
 * lock-free half of vn_fullpath_under alone (vn_fullpath_under_smr), the
 * walk a rename or link destination check runs under the destination's
 * vnode locks.  It is gated on vfs.cache.param.fast_lookup alone, not on
 * the MAC lookup hooks that keep fast lookup off on 5BSD kernels, so these
 * rows exercise its exits there: a directory under the root, the root, a
 * mount crossed under the root, a directory outside (ENOENT, strict), a
 * nullfs lower directory (ENOENT); the walk made to give up (-1); and with
 * fast_lookup 0, -1 (the administrator's switch).  Directories only: a
 * file has no ".." entry for the walk (the check names directories).
 * Closes 2026-12-05-vn-fullpath-under-lockless-exits-untested.md.
 */
static int
walk_smr(const char *path, int rootfd, char *out, size_t outlen)
{
	char abs[PATH_MAX];
	int error, fd;

	/*
	 * Enter every name up from the global root in the cache, as the
	 * lookup a destination check follows did.
	 */
	ATF_REQUIRE_MSG(realpath(path, abs) != NULL, "realpath %s: %s", path,
	    strerror(errno));
	fd = open(abs, O_RDONLY | O_DIRECTORY);
	ATF_REQUIRE_MSG(fd != -1, "open %s: %s", path, strerror(errno));
	(void)close(fd);
	walk_mode = 1;
	error = walk(path, rootfd, out, outlen);
	walk_mode = 0;
	return (error);
}

ATF_TC_WITH_CLEANUP(fullpath_under_smr);
ATF_TC_HEAD(fullpath_under_smr, tc)
{
	atf_tc_set_md_var(tc, "descr", "SR-P16: vn_fullpath_under_smr gives "
	    "the path of a directory under the root (also the root and across "
	    "a mount point), ENOENT outside it and for a nullfs lower "
	    "directory, -1 when it gives up or fast_lookup is 0, with MAC "
	    "lookup hooks loaded");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(fullpath_under_smr, tc)
{
	char got[MAXPATHLEN];
	u_int aborts;
	size_t len;
	int error, rootfd, saved;

	dqt_require_fault_knob(SMR_ABORT);
	tree_make();
	ATF_REQUIRE_EQ(0, mkdir("R/mnt/d", 0755));
	ATF_REQUIRE_EQ(0, mkdir("L/d", 0755));
	saved = fast_lookup(1);
	if (fast_lookup_active() != 0)
		printf("vfs.cache.param.fast_lookup_active is 1: no MAC lookup "
		    "hooks on this kernel\n");
	rootfd = open("R", O_RDONLY | O_DIRECTORY);
	ATF_REQUIRE(rootfd != -1);

	error = walk_smr("R/sub", rootfd, got, sizeof(got));
	ATF_CHECK_EQ_MSG(0, error, "under: %d", error);
	ATF_CHECK_STREQ("/sub", got);
	error = walk_smr("R", rootfd, got, sizeof(got));
	ATF_CHECK_EQ_MSG(0, error, "the root: %d", error);
	ATF_CHECK_STREQ("/", got);
	error = walk_smr("R/mnt/d", rootfd, got, sizeof(got));
	ATF_CHECK_EQ_MSG(0, error, "across a mount point: %d", error);
	ATF_CHECK_STREQ("/mnt/d", got);
	error = walk_smr("L", rootfd, got, sizeof(got));
	ATF_CHECK_EQ_MSG(ENOENT, error, "outside: %d", error);
	ATF_CHECK_STREQ("", got);
	error = walk_smr("L/d", rootfd, got, sizeof(got));
	ATF_CHECK_EQ_MSG(ENOENT, error, "nullfs lower: %d", error);
	/* The walk made to give up: -1, the knob taken. */
	aborts = 1;
	ATF_REQUIRE_EQ(0, sysctlbyname(SMR_ABORT, NULL, NULL, &aborts,
	    sizeof(aborts)));
	error = walk_smr("R/sub", rootfd, got, sizeof(got));
	ATF_CHECK_EQ_MSG(-1, error, "forced abort: %d", error);
	len = sizeof(aborts);
	ATF_REQUIRE_EQ(0, sysctlbyname(SMR_ABORT, &aborts, &len, NULL, 0));
	ATF_CHECK_EQ(0u, aborts);
	/* The administrator's switch. */
	(void)fast_lookup(0);
	error = walk_smr("R/sub", rootfd, got, sizeof(got));
	ATF_CHECK_EQ_MSG(-1, error, "fast_lookup 0: %d", error);
	/* No anonymous mount exists on this tree to walk from. */
	printf("an anonymous mount: not pinnable on this tree\n");
	(void)fast_lookup(saved);
	(void)close(rootfd);
	tree_unmount();
}
ATF_TC_CLEANUP(fullpath_under_smr, tc)
{
	int one;

	one = 1;
	(void)sysctlbyname(FAST_LOOKUP, NULL, NULL, &one, sizeof(one));
	one = 0;
	(void)sysctlbyname(SMR_ABORT, NULL, NULL, &one, sizeof(one));
	tree_unmount();
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, fullpath_under);
	ATF_TP_ADD_TC(tp, fullpath_under_smr);
	return (atf_no_error());
}
