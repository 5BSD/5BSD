/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * mount_anon(2) with nullfs: a view of a directory given by a descriptor
 * (anonymous-mounts-tmpfs-nullfs.md, slice AM2: tests AM-6b, AM-7, AM-7b,
 * AM-8, AM-10 and the anonymous cases of AM-13; the DTYPE_DQ lowerfd of
 * AM-6b is in tests/sys/dq/dq_resolve_test, AM-12 is the WITNESS verdict
 * of the run).
 */

#include <sys/param.h>
#include <sys/capsicum.h>
#include <sys/filio.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/uio.h>
#include <sys/user.h>
#include <sys/wait.h>

#include <dirent.h>

#include "anon_test.h"

#define	MD_SAVED	"am10-md.unit"

static u_int
gauge(const char *name)
{
	size_t len;
	u_int v;

	len = sizeof(v);
	ATF_REQUIRE_MSG(sysctlbyname(name, &v, &len, NULL, 0) == 0,
	    "%s: %s", name, strerror(errno));
	return (v);
}

#define	ANON_MOUNTS()	gauge("vfs.anon_mounts")
#define	ANON_ORPHANS()	gauge("vfs.anon_orphans")

/* mount_anon("nullfs") over lowerfd with the name/value pairs given. */
static int
anon_nullfs(int lowerfd, int flags, ...)
{
	struct anon_iov a;
	const char *name, *val;
	va_list ap;

	memset(&a, 0, sizeof(a));
	va_start(ap, flags);
	while ((name = va_arg(ap, const char *)) != NULL) {
		val = va_arg(ap, const char *);
		anon_iov_add(&a, name, val);
	}
	va_end(ap);
	return (mount_anon("nullfs", a.n == 0 ? NULL : a.iov, a.n, lowerfd,
	    flags));
}

static int
anon_nullfs_req(int lowerfd, int flags)
{
	int fd;

	fd = anon_nullfs(lowerfd, flags, NULL);
	ATF_REQUIRE_MSG(fd >= 0, "mount_anon nullfs: %s", strerror(errno));
	return (fd);
}

static int
anon_tmpfs_req(void)
{
	struct iovec iov[2];
	int fd;

	iov[0].iov_base = __DECONST(char *, "size");
	iov[0].iov_len = sizeof("size");
	iov[1].iov_base = __DECONST(char *, "4m");
	iov[1].iov_len = sizeof("4m");
	fd = mount_anon("tmpfs", iov, nitems(iov), -1, 0);
	ATF_REQUIRE_MSG(fd >= 0, "mount_anon tmpfs: %s", strerror(errno));
	return (fd);
}

/* A directory of the work directory, made if needed, and opened. */
static int
work_dir(const char *name)
{
	char path[PATH_MAX];
	int fd;

	anon_workpath(name, path, sizeof(path));
	anon_mkdir(path);
	fd = open(path, O_RDONLY | O_DIRECTORY);
	ATF_REQUIRE_MSG(fd >= 0, "open %s: %s", path, strerror(errno));
	return (fd);
}

static void
put_file(int dirfd, const char *name, const char *data)
{
	int fd;

	fd = openat(dirfd, name, O_CREAT | O_RDWR | O_TRUNC, 0644);
	ATF_REQUIRE_MSG(fd >= 0, "create %s: %s", name, strerror(errno));
	ATF_REQUIRE_EQ((ssize_t)strlen(data), write(fd, data, strlen(data)));
	ATF_REQUIRE(close(fd) == 0);
}

static bool
file_is(int dirfd, const char *name, const char *data)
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

/* Refusal check: the call failed with want and mounted nothing. */
static void
refused(int want, const char *what, int fd)
{
	int error = errno;

	if (fd >= 0) {
		close(fd);
		ATF_CHECK_MSG(false, "%s: mounted", what);
		return;
	}
	ATF_CHECK_EQ_MSG(want, error, "%s: %s (want %s)", what,
	    strerror(error), strerror(want));
}

static bool
same_file(int a, int b)
{
	struct stat sa, sb;

	ATF_REQUIRE(fstat(a, &sa) == 0);
	ATF_REQUIRE(fstat(b, &sb) == 0);
	return (sa.st_dev == sb.st_dev && sa.st_ino == sb.st_ino);
}

static bool
rights_equal(int a, int b)
{
	cap_rights_t ra, rb;

	ATF_REQUIRE(cap_rights_get(a, &ra) == 0);
	ATF_REQUIRE(cap_rights_get(b, &rb) == 0);
	return (cap_rights_contains(&ra, &rb) && cap_rights_contains(&rb, &ra));
}

/* fd limited to every right but 'right' (CAP_LOOKUP and CAP_FSTAT kept). */
static void
limit_without(int fd, uint64_t right)
{
	cap_rights_t r;

	CAP_ALL(&r);
	cap_rights_clear(&r, right);
	cap_rights_set(&r, CAP_LOOKUP, CAP_FSTAT);
	ATF_REQUIRE_MSG(cap_rights_limit(fd, &r) == 0, "cap_rights_limit: %s",
	    strerror(errno));
}

static bool
view_rdonly(int anchor)
{
	struct statfs sfs;

	ATF_REQUIRE(fstatfs(anchor, &sfs) == 0);
	return ((sfs.f_flags & MNT_RDONLY) != 0);
}

/* Run fn in a child; its exit status is the errno it saw (0: mounted). */
static int
in_child(int (*fn)(void *), void *arg)
{
	pid_t pid;
	int status;

	(void)fflush(NULL);
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0)
		_exit(fn(arg));
	status = anon_wait_exit(pid);
	ATF_REQUIRE_MSG(WIFEXITED(status), "child: %#x", status);
	return (WEXITSTATUS(status));
}

#define	ANON_CASE(name, descr)						\
	ATF_TC(name);							\
	ATF_TC_HEAD(name, tc)						\
	{								\
		atf_tc_set_md_var(tc, "descr", descr);			\
		atf_tc_set_md_var(tc, "require.user", "root");		\
		atf_tc_set_md_var(tc, "is.exclusive", "true");		\
	}

/*
 * A nullfs view: a mount of the lower directory with no mount point, named
 * "[anon]", whose anchor's last close unmounts it and leaves the lower.
 */
ANON_CASE(nullfs_lifecycle,
    "AM2: an anonymous nullfs view of a directory lives as long as its "
    "anchor");
ATF_TC_BODY(nullfs_lifecycle, tc)
{
	struct kinfo_file kif;
	struct statfs sfs;
	fsid_t fsid;
	u_int base;
	int anchor, lower;

	lower = work_dir("lower");
	put_file(lower, "f", "lower data");
	base = ANON_MOUNTS();
	anchor = anon_nullfs_req(lower, 0);
	ATF_CHECK_EQ(base + 1, ANON_MOUNTS());
	ATF_REQUIRE(fstatfs(anchor, &sfs) == 0);
	ATF_CHECK_STREQ("nullfs", sfs.f_fstypename);
	ATF_CHECK_STREQ(ANON_FSPATH, sfs.f_mntonname);
	ATF_CHECK_STREQ(ANON_FSPATH, sfs.f_mntfromname);
	ATF_CHECK((sfs.f_flags & MNT_NOSUID) != 0);
	ATF_CHECK((sfs.f_flags & MNT_RDONLY) == 0);
	fsid = sfs.f_fsid;
	ATF_CHECK(anon_listed(&fsid, NULL));
	ATF_CHECK_MSG(!same_file(anchor, lower),
	    "the view's root is the lower vnode itself");

	/* A view: the lower's files, and writes reach the lower. */
	ATF_CHECK(file_is(anchor, "f", "lower data"));
	put_file(anchor, "g", "view data");
	ATF_CHECK(file_is(lower, "g", "view data"));

	memset(&kif, 0, sizeof(kif));
	kif.kf_structsize = sizeof(kif);
	ATF_REQUIRE(fcntl(anchor, F_KINFO, &kif) == 0);
	ATF_CHECK_EQ(KF_TYPE_VNODE, kif.kf_type);
	ATF_CHECK((kif.kf_flags & KF_FLAG_ANON_ANCHOR) != 0);
	ATF_CHECK((fcntl(anchor, F_GETFD) & FD_CLOEXEC) == 0);

	ATF_REQUIRE(close(anchor) == 0);
	ATF_CHECK(!anon_listed(&fsid, NULL));
	ATF_CHECK_EQ(base, ANON_MOUNTS());
	ATF_CHECK_EQ(0, ANON_ORPHANS());
	ATF_CHECK(file_is(lower, "f", "lower data"));
	ATF_CHECK(file_is(lower, "g", "view data"));

	/* MOUNT_ANON_RDONLY and MOUNT_ANON_CLOEXEC with a full lowerfd. */
	anchor = anon_nullfs_req(lower, MOUNT_ANON_RDONLY | MOUNT_ANON_CLOEXEC);
	ATF_CHECK(view_rdonly(anchor));
	ATF_CHECK((fcntl(anchor, F_GETFD) & FD_CLOEXEC) != 0);
	ATF_CHECK_ERRNO(EROFS, openat(anchor, "h", O_CREAT | O_WRONLY,
	    0644) == -1);
	ATF_REQUIRE(close(anchor) == 0);
	ATF_CHECK_EQ(base, ANON_MOUNTS());
	close(lower);
}

static int
nullfs_as_nobody(void *arg)
{
	int fd, lowerfd = *(int *)arg;

	if (setgroups(0, NULL) != 0 || setgid(65534) != 0 ||
	    setuid(65534) != 0)
		return (100);
	/* A file lowerfd: the privilege is checked first. */
	fd = anon_nullfs(lowerfd, 0, NULL);
	if (fd >= 0) {
		close(fd);
		return (0);
	}
	return (errno);
}

/*
 * nullfs options: the type's own (as mount_nullfs(8)), "privlocks" only on
 * a read-only view; the generic and namespace names are refused.  Errno
 * order: flags, then the privilege, then lowerfd, then the options.
 */
ANON_CASE(nullfs_options_and_order,
    "AM2: nullfs options, privlocks only read-only, errno order around "
    "lowerfd");
ATF_TC_BODY(nullfs_options_and_order, tc)
{
	u_int base;
	int file, fd, lower;

	lower = work_dir("lower");
	put_file(lower, "file", "x");
	file = openat(lower, "file", O_RDONLY);
	ATF_REQUIRE(file >= 0);
	base = ANON_MOUNTS();

	fd = anon_nullfs(lower, 0, "cache", NULL, NULL);
	ATF_CHECK_MSG(fd >= 0, "cache: %s", strerror(errno));
	close(fd);
	fd = anon_nullfs(lower, 0, "nocache", NULL, "nounixbypass", NULL,
	    NULL);
	ATF_CHECK_MSG(fd >= 0, "nocache, nounixbypass: %s", strerror(errno));
	close(fd);
	fd = anon_nullfs(lower, 0, "unixbypass", NULL, NULL);
	ATF_CHECK_MSG(fd >= 0, "unixbypass: %s", strerror(errno));
	close(fd);
	refused(EINVAL, "privlocks on a read-write view",
	    anon_nullfs(lower, 0, "privlocks", NULL, NULL));
	fd = anon_nullfs(lower, MOUNT_ANON_RDONLY, "privlocks", NULL, NULL);
	ATF_CHECK_MSG(fd >= 0, "privlocks read-only: %s", strerror(errno));
	close(fd);
	refused(EINVAL, "from", anon_nullfs(lower, 0, "from", "/", NULL));
	refused(EINVAL, "target", anon_nullfs(lower, 0, "target", "/",
	    NULL));
	refused(EINVAL, "fspath", anon_nullfs(lower, 0, "fspath", "/", NULL));
	refused(EINVAL, "ro", anon_nullfs(lower, 0, "ro", NULL, NULL));
	refused(EINVAL, "rw", anon_nullfs(lower, 0, "rw", NULL, NULL));
	refused(EINVAL, "union", anon_nullfs(lower, 0, "union", NULL, NULL));
	refused(EINVAL, "size, a tmpfs option",
	    anon_nullfs(lower, 0, "size", "1m", NULL));

	/* Order: flags before lowerfd, lowerfd before the options. */
	refused(EINVAL, "unknown flag with a file lowerfd",
	    anon_nullfs(file, 0x100, NULL));
	refused(ENOTDIR, "file lowerfd with an unknown option",
	    anon_nullfs(file, 0, "nosuchoption", NULL, NULL));
	ATF_CHECK_EQ_MSG(EPERM, in_child(nullfs_as_nobody, &file),
	    "nobody with a file lowerfd");
	ATF_CHECK_EQ(base, ANON_MOUNTS());
	ATF_CHECK_EQ(0, ANON_ORPHANS());
	close(file);
	close(lower);
}

/*
 * AM-6b: lowerfd must be a vnode (EINVAL) directory (ENOTDIR) with
 * CAP_LOOKUP and CAP_FSTAT (ENOTCAPABLE, before the type of file).
 */
ANON_CASE(am6b_lowerfd,
    "AM-6b: lowerfd rights ENOTCAPABLE, non-vnode EINVAL, file ENOTDIR, "
    "bad EBADF");
ATF_TC_BODY(am6b_lowerfd, tc)
{
	cap_rights_t r;
	u_int base;
	int closed, fd, kq, lower, p[2], s[2];

	lower = work_dir("lower");
	put_file(lower, "file", "x");
	base = ANON_MOUNTS();

	fd = openat(lower, ".", O_RDONLY | O_DIRECTORY);
	ATF_REQUIRE(fd >= 0);
	ATF_REQUIRE(cap_rights_limit(fd, cap_rights_init(&r, CAP_FSTAT,
	    CAP_READ, CAP_FCHDIR)) == 0);
	refused(ENOTCAPABLE, "lowerfd without CAP_LOOKUP",
	    anon_nullfs(fd, 0, NULL));
	close(fd);
	fd = openat(lower, ".", O_RDONLY | O_DIRECTORY);
	ATF_REQUIRE(fd >= 0);
	ATF_REQUIRE(cap_rights_limit(fd, cap_rights_init(&r, CAP_LOOKUP,
	    CAP_READ)) == 0);
	refused(ENOTCAPABLE, "lowerfd without CAP_FSTAT",
	    anon_nullfs(fd, 0, NULL));
	close(fd);

	ATF_REQUIRE(socketpair(PF_LOCAL, SOCK_STREAM, 0, s) == 0);
	refused(EINVAL, "socket lowerfd", anon_nullfs(s[0], 0, NULL));
	ATF_REQUIRE(cap_rights_limit(s[1], cap_rights_init(&r, CAP_READ)) ==
	    0);
	refused(ENOTCAPABLE, "socket lowerfd without the rights",
	    anon_nullfs(s[1], 0, NULL));
	close(s[0]);
	close(s[1]);
	ATF_REQUIRE(pipe(p) == 0);
	refused(EINVAL, "pipe lowerfd", anon_nullfs(p[0], 0, NULL));
	close(p[0]);
	close(p[1]);
	kq = kqueue();
	ATF_REQUIRE(kq >= 0);
	refused(EINVAL, "kqueue lowerfd", anon_nullfs(kq, 0, NULL));
	close(kq);

	fd = openat(lower, "file", O_RDONLY);
	ATF_REQUIRE(fd >= 0);
	refused(ENOTDIR, "file lowerfd", anon_nullfs(fd, 0, NULL));
	close(fd);
	fd = openat(lower, "file", O_PATH);
	ATF_REQUIRE(fd >= 0);
	refused(ENOTDIR, "O_PATH file lowerfd", anon_nullfs(fd, 0, NULL));
	close(fd);

	refused(EBADF, "lowerfd -1", anon_nullfs(-1, 0, NULL));
	closed = openat(lower, ".", O_RDONLY | O_DIRECTORY);
	ATF_REQUIRE(closed >= 0);
	close(closed);
	refused(EBADF, "closed lowerfd", anon_nullfs(closed, 0, NULL));

	/* An O_PATH directory is a lower: no read right is needed. */
	fd = openat(lower, ".", O_PATH | O_DIRECTORY);
	ATF_REQUIRE(fd >= 0);
	closed = anon_nullfs(fd, 0, NULL);
	ATF_CHECK_MSG(closed >= 0, "O_PATH directory lowerfd: %s",
	    strerror(errno));
	if (closed >= 0)
		close(closed);
	close(fd);

	ATF_CHECK_EQ(base, ANON_MOUNTS());
	ATF_CHECK_EQ(0, ANON_ORPHANS());
	close(lower);
}

/*
 * AM-6b, a dead lowerfd: a directory of a file system that was forcibly
 * unmounted is ENOENT (design 3.7), and nothing is mounted.  The forced
 * unmount reclaims the directory's vnode before unmount(2) returns, so the
 * order is the calls' own.
 */
ATF_TC_WITH_CLEANUP(am6b_dead_lowerfd);
ATF_TC_HEAD(am6b_dead_lowerfd, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "AM-6b: a lowerfd whose file system was forcibly unmounted is "
	    "ENOENT");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "is.exclusive", "true");
}
ATF_TC_BODY(am6b_dead_lowerfd, tc)
{
	char mnt[PATH_MAX];
	u_int base;
	int dir, root;

	anon_workpath("dead", mnt, sizeof(mnt));
	anon_mkdir(mnt);
	ATF_REQUIRE_MSG(anon_nmount("tmpfs", mnt, "tmpfs", MNT_NOSUID,
	    "size", "1m", NULL) == 0, "tmpfs: %s", strerror(errno));
	root = open(mnt, O_RDONLY | O_DIRECTORY);
	ATF_REQUIRE(root >= 0);
	ATF_REQUIRE(mkdirat(root, "d", 0755) == 0);
	dir = openat(root, "d", O_RDONLY | O_DIRECTORY);
	ATF_REQUIRE(dir >= 0);
	base = ANON_MOUNTS();
	ATF_REQUIRE(unmount(mnt, MNT_FORCE) == 0);
	refused(ENOENT, "the dead root of a forcibly unmounted tmpfs",
	    anon_nullfs(root, 0, NULL));
	refused(ENOENT, "a dead directory of a forcibly unmounted tmpfs",
	    anon_nullfs(dir, 0, NULL));
	ATF_CHECK_EQ(base, ANON_MOUNTS());
	close(dir);
	close(root);
}
ATF_TC_CLEANUP(am6b_dead_lowerfd, tc)
{

	(void)unmount("dead", MNT_FORCE);
}

/* The write set of design 2.2(5): any one missing makes the view read-only. */
static const struct {
	const char	*name;
	uint64_t	 right;
} write_set[] = {
#define	W(r)	{ #r, r }
	W(CAP_WRITE), W(CAP_CREATE), W(CAP_FTRUNCATE), W(CAP_MKDIRAT),
	W(CAP_MKFIFOAT), W(CAP_MKNODAT), W(CAP_SYMLINKAT), W(CAP_BINDAT),
	W(CAP_LINKAT_SOURCE), W(CAP_LINKAT_TARGET), W(CAP_RENAMEAT_SOURCE),
	W(CAP_RENAMEAT_TARGET), W(CAP_UNLINKAT), W(CAP_FCHMOD),
	W(CAP_FCHOWN), W(CAP_FCHFLAGS), W(CAP_FUTIMES), W(CAP_EXTATTR_SET),
	W(CAP_EXTATTR_DELETE), W(CAP_ACL_SET), W(CAP_ACL_DELETE),
#undef W
};

/*
 * AM-7: a lowerfd lacking one right of the write set gives a read-only
 * view: writes are EROFS where the rights pass them, the rights refuse
 * the rest, and descriptors opened through the anchor carry the limits.
 */
ANON_CASE(am7_forced_rdonly,
    "AM-7: a lowerfd lacking a write-set right gives a read-only view "
    "whose derived descriptors are limited");
ATF_TC_BODY(am7_forced_rdonly, tc)
{
	cap_rights_t r;
	u_int base, i;
	int anchor, f, fd, lower;

	lower = work_dir("lower");
	put_file(lower, "existing", "x");
	base = ANON_MOUNTS();

	/* Each right alone. */
	for (i = 0; i < nitems(write_set); i++) {
		fd = openat(lower, ".", O_RDONLY | O_DIRECTORY);
		ATF_REQUIRE(fd >= 0);
		limit_without(fd, write_set[i].right);
		anchor = anon_nullfs(fd, 0, NULL);
		ATF_CHECK_MSG(anchor >= 0, "without %s: %s",
		    write_set[i].name, strerror(errno));
		if (anchor >= 0) {
			ATF_CHECK_MSG(view_rdonly(anchor),
			    "without %s: the view is writable",
			    write_set[i].name);
			ATF_CHECK_MSG(rights_equal(anchor, fd),
			    "without %s: the anchor's rights differ",
			    write_set[i].name);
			close(anchor);
		}
		close(fd);
	}
	/*
	 * The whole set keeps it writable (CAP_FSTATFS only to read the
	 * flags back).
	 */
	fd = openat(lower, ".", O_RDONLY | O_DIRECTORY);
	ATF_REQUIRE(fd >= 0);
	cap_rights_init(&r, CAP_LOOKUP, CAP_FSTAT, CAP_FSTATFS);
	for (i = 0; i < nitems(write_set); i++)
		cap_rights_set(&r, write_set[i].right);
	ATF_REQUIRE(cap_rights_limit(fd, &r) == 0);
	anchor = anon_nullfs_req(fd, 0);
	ATF_CHECK_MSG(!view_rdonly(anchor),
	    "the full write set gave a read-only view");
	close(anchor);
	close(fd);

	/* The design's case: only CAP_UNLINKAT removed, in depth. */
	fd = openat(lower, ".", O_RDONLY | O_DIRECTORY);
	ATF_REQUIRE(fd >= 0);
	limit_without(fd, CAP_UNLINKAT);
	anchor = anon_nullfs_req(fd, 0);
	ATF_CHECK(view_rdonly(anchor));
	ATF_CHECK_ERRNO(EROFS, openat(anchor, "new", O_CREAT | O_WRONLY,
	    0644) == -1);
	ATF_CHECK_ERRNO(EROFS, openat(anchor, "existing", O_WRONLY) == -1);
	ATF_CHECK_ERRNO(EROFS, mkdirat(anchor, "dir", 0755) == -1);
	ATF_CHECK_ERRNO(EROFS, fchmodat(anchor, "existing", 0600, 0) == -1);
	/* The rights refuse first what they lack. */
	ATF_CHECK_ERRNO(ENOTCAPABLE, unlinkat(anchor, "existing", 0) == -1);
	f = openat(anchor, "existing", O_RDONLY);
	ATF_REQUIRE_MSG(f >= 0, "read through the view: %s", strerror(errno));
	ATF_REQUIRE(cap_rights_get(f, &r) == 0);
	ATF_CHECK_MSG(!cap_rights_is_set(&r, CAP_UNLINKAT),
	    "a descriptor opened through the anchor has CAP_UNLINKAT");
	ATF_CHECK(cap_rights_is_set(&r, CAP_READ));
	ATF_CHECK_ERRNO(EROFS, futimens(f, NULL) == -1);
	close(f);
	ATF_CHECK(file_is(lower, "existing", "x"));
	ATF_CHECK_ERRNO(ENOENT, faccessat(lower, "new", F_OK, 0) == -1);
	close(anchor);
	close(fd);

	ATF_CHECK_EQ(base, ANON_MOUNTS());
	ATF_CHECK_EQ(0, ANON_ORPHANS());
	close(lower);
}

static void
send_fd(int sock, int fd)
{
	char cbuf[CMSG_SPACE(sizeof(int))], b = 'x';
	struct msghdr msg;
	struct cmsghdr *cm;
	struct iovec iov;

	memset(&msg, 0, sizeof(msg));
	memset(cbuf, 0, sizeof(cbuf));
	iov.iov_base = &b;
	iov.iov_len = 1;
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	msg.msg_control = cbuf;
	msg.msg_controllen = sizeof(cbuf);
	cm = CMSG_FIRSTHDR(&msg);
	cm->cmsg_level = SOL_SOCKET;
	cm->cmsg_type = SCM_RIGHTS;
	cm->cmsg_len = CMSG_LEN(sizeof(int));
	memcpy(CMSG_DATA(cm), &fd, sizeof(int));
	ATF_REQUIRE_EQ(1, sendmsg(sock, &msg, 0));
}

static int
recv_fd(int sock)
{
	char cbuf[CMSG_SPACE(sizeof(int))], b;
	struct msghdr msg;
	struct cmsghdr *cm;
	struct iovec iov;
	int fd;

	memset(&msg, 0, sizeof(msg));
	iov.iov_base = &b;
	iov.iov_len = 1;
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	msg.msg_control = cbuf;
	msg.msg_controllen = sizeof(cbuf);
	ATF_REQUIRE_EQ(1, recvmsg(sock, &msg, 0));
	cm = CMSG_FIRSTHDR(&msg);
	ATF_REQUIRE(cm != NULL && cm->cmsg_type == SCM_RIGHTS);
	memcpy(&fd, CMSG_DATA(cm), sizeof(int));
	return (fd);
}

/* Send fd from sock to peer: 0, or the errno; a sent copy is closed. */
static int
send_errno(int sock, int peer, int fd)
{
	char cbuf[CMSG_SPACE(sizeof(int))], b = 'x';
	struct msghdr msg;
	struct cmsghdr *cm;
	struct iovec iov;

	memset(&msg, 0, sizeof(msg));
	memset(cbuf, 0, sizeof(cbuf));
	iov.iov_base = &b;
	iov.iov_len = 1;
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	msg.msg_control = cbuf;
	msg.msg_controllen = sizeof(cbuf);
	cm = CMSG_FIRSTHDR(&msg);
	cm->cmsg_level = SOL_SOCKET;
	cm->cmsg_type = SCM_RIGHTS;
	cm->cmsg_len = CMSG_LEN(sizeof(int));
	memcpy(CMSG_DATA(cm), &fd, sizeof(int));
	if (sendmsg(sock, &msg, 0) != 1)
		return (errno);
	close(recv_fd(peer));
	return (0);
}

/* Does fd's kinfo (procstat -C) have any of these KF_FLAG_* flags? */
static bool
kinfo_flags(int fd, int mask)
{
	struct kinfo_file kif;

	memset(&kif, 0, sizeof(kif));
	kif.kf_structsize = sizeof(kif);
	ATF_REQUIRE(fcntl(fd, F_KINFO, &kif) == 0);
	return ((kif.kf_flags & mask) != 0);
}

/*
 * In a child in capability mode: mount a view of lowerfd, look up "sub"
 * through it, send the anchor on sock.  Returns the child's errno (0: all
 * done).  The child uses no ATF.
 */
static int
in_capmode_mount(int lowerfd, int sock)
{
	char cbuf[CMSG_SPACE(sizeof(int))], b = 'a';
	struct msghdr msg;
	struct cmsghdr *cm;
	struct iovec iov;
	pid_t pid;
	int anchor, status, sub;

	(void)fflush(NULL);
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		if (cap_enter() != 0)
			_exit(100);
		anchor = mount_anon("nullfs", NULL, 0, lowerfd, 0);
		if (anchor < 0)
			_exit(errno);
		sub = openat(anchor, "sub", O_RDONLY | O_DIRECTORY);
		if (sub < 0)
			_exit(101);
		close(sub);
		memset(&msg, 0, sizeof(msg));
		memset(cbuf, 0, sizeof(cbuf));
		iov.iov_base = &b;
		iov.iov_len = 1;
		msg.msg_iov = &iov;
		msg.msg_iovlen = 1;
		msg.msg_control = cbuf;
		msg.msg_controllen = sizeof(cbuf);
		cm = CMSG_FIRSTHDR(&msg);
		cm->cmsg_level = SOL_SOCKET;
		cm->cmsg_type = SCM_RIGHTS;
		cm->cmsg_len = CMSG_LEN(sizeof(int));
		memcpy(CMSG_DATA(cm), &anchor, sizeof(int));
		if (sendmsg(sock, &msg, 0) != 1)
			_exit(102);
		_exit(0);
	}
	status = anon_wait_exit(pid);
	ATF_REQUIRE_MSG(WIFEXITED(status), "capability-mode child: %#x",
	    status);
	return (WEXITSTATUS(status));
}

static int
xfer_state(int fd)
{
	int st;

	ATF_REQUIRE(cap_xfer_get(fd, &st) == 0);
	return (st);
}

/*
 * AM-7b: the derived-descriptor rule.  The anchor is never looser than
 * lowerfd: transfer state and ceiling, close-on-exec and close-on-fork
 * states, rights and ioctl/fcntl limits, the capability-mode lookup flag
 * and O_RESOLVE_BENEATH all carry over.
 */
ANON_CASE(am7b_derived_descriptor_rule,
    "AM-7b: the anchor keeps lowerfd's transfer state and ceiling, "
    "Boundary states, limits and O_RESOLVE_BENEATH");
ATF_TC_BODY(am7b_derived_descriptor_rule, tc)
{
	cap_rights_t r, got;
	cap_ioctl_t ioc[4];
	uint32_t fcntls;
	u_int base;
	int anchor, fd, got_fd, lower, s[2], st;
	ssize_t n;

	lower = work_dir("lower");
	ATF_REQUIRE(mkdirat(lower, "sub", 0755) == 0);
	ATF_REQUIRE(symlinkat("/etc", lower, "abs") == 0);
	ATF_REQUIRE(symlinkat("sub", lower, "rel") == 0);
	base = ANON_MOUNTS();

	/* Defaults: a default lowerfd gives a default anchor. */
	anchor = anon_nullfs_req(lower, 0);
	ATF_CHECK_EQ(CAP_XFER_UNLIMITED, xfer_state(anchor));
	ATF_CHECK(rights_equal(anchor, lower));
	fd = openat(anchor, "abs", O_RDONLY | O_DIRECTORY);
	ATF_CHECK_MSG(fd >= 0, "an absolute link through a default anchor: "
	    "%s", strerror(errno));
	close(fd);
	close(anchor);

	/* Never-send gives never-send; send-once gives send-once. */
	fd = openat(lower, ".", O_RDONLY | O_DIRECTORY);
	ATF_REQUIRE(fd >= 0);
	ATF_REQUIRE(cap_xfer_limit(fd, CAP_XFER_NONE) == 0);
	anchor = anon_nullfs_req(fd, 0);
	ATF_CHECK_EQ(CAP_XFER_NONE, xfer_state(anchor));
	ATF_REQUIRE(socketpair(PF_LOCAL, SOCK_STREAM, 0, s) == 0);
	ATF_CHECK_MSG(send_errno(s[0], s[1], anchor) != 0,
	    "a never-send anchor was sent");
	close(anchor);
	close(fd);
	fd = openat(lower, ".", O_RDONLY | O_DIRECTORY);
	ATF_REQUIRE(fd >= 0);
	ATF_REQUIRE(cap_xfer_limit(fd, CAP_XFER_ONCE) == 0);
	anchor = anon_nullfs_req(fd, 0);
	ATF_CHECK_EQ(CAP_XFER_ONCE, xfer_state(anchor));
	close(anchor);
	close(fd);

	/* The transfer ceiling: what a received anchor holds. */
	fd = openat(lower, ".", O_RDONLY | O_DIRECTORY);
	ATF_REQUIRE(fd >= 0);
	cap_rights_init(&r, CAP_LOOKUP, CAP_FSTAT, CAP_READ, CAP_FCHDIR);
	ATF_REQUIRE(cap_xfer_rights_limit(fd, &r) == 0);
	anchor = anon_nullfs_req(fd, 0);
	ATF_CHECK(rights_equal(anchor, fd));
	send_fd(s[0], anchor);
	got_fd = recv_fd(s[1]);
	ATF_REQUIRE(cap_rights_get(got_fd, &got) == 0);
	ATF_CHECK_MSG(cap_rights_contains(&r, &got) &&
	    cap_rights_contains(&got, &r),
	    "the received anchor's rights are not lowerfd's ceiling");
	close(got_fd);
	close(anchor);
	close(fd);
	/* Control: no ceiling, the received anchor keeps every right. */
	anchor = anon_nullfs_req(lower, 0);
	send_fd(s[0], anchor);
	got_fd = recv_fd(s[1]);
	ATF_CHECK(rights_equal(got_fd, lower));
	close(got_fd);
	close(anchor);
	/* A ceiling with an ioctl list: the received anchor gets the list. */
	fd = openat(lower, ".", O_RDONLY | O_DIRECTORY);
	ATF_REQUIRE(fd >= 0);
	ioc[0] = FIONREAD;
	ATF_REQUIRE(cap_xfer_ioctls_limit(fd, ioc, 1) == 0);
	anchor = anon_nullfs_req(fd, 0);
	ATF_CHECK_EQ(CAP_IOCTLS_ALL, cap_ioctls_get(anchor, NULL, 0));
	send_fd(s[0], anchor);
	got_fd = recv_fd(s[1]);
	n = cap_ioctls_get(got_fd, ioc, nitems(ioc));
	ATF_CHECK_EQ_MSG(1, n, "received anchor: %zd ioctls", n);
	if (n == 1)
		ATF_CHECK_EQ((cap_ioctl_t)FIONREAD, ioc[0]);
	close(got_fd);
	close(anchor);
	close(fd);
	close(s[0]);
	close(s[1]);

	/* Close-on-exec and close-on-fork states. */
	fd = openat(lower, ".", O_RDONLY | O_DIRECTORY);
	ATF_REQUIRE(fd >= 0);
	ATF_REQUIRE(cap_cloexec_limit(fd, CAP_CLOEXEC_LOCKED) == 0);
	ATF_REQUIRE(cap_clofork_limit(fd, CAP_CLOFORK_LOCKED) == 0);
	anchor = anon_nullfs_req(fd, 0);
	ATF_REQUIRE(cap_cloexec_get(anchor, &st) == 0);
	ATF_CHECK_EQ(CAP_CLOEXEC_LOCKED, st);
	ATF_REQUIRE(cap_clofork_get(anchor, &st) == 0);
	ATF_CHECK_EQ(CAP_CLOFORK_LOCKED, st);
	close(anchor);
	close(fd);

	/* Rights and the ioctl and fcntl limits. */
	fd = openat(lower, ".", O_RDONLY | O_DIRECTORY);
	ATF_REQUIRE(fd >= 0);
	ATF_REQUIRE(cap_rights_limit(fd, cap_rights_init(&r, CAP_LOOKUP,
	    CAP_FSTAT, CAP_READ, CAP_IOCTL, CAP_FCNTL)) == 0);
	ioc[0] = FIONREAD;
	ATF_REQUIRE(cap_ioctls_limit(fd, ioc, 1) == 0);
	ATF_REQUIRE(cap_fcntls_limit(fd, CAP_FCNTL_GETFL) == 0);
	anchor = anon_nullfs_req(fd, 0);
	ATF_CHECK(rights_equal(anchor, fd));
	n = cap_ioctls_get(anchor, ioc, nitems(ioc));
	ATF_CHECK_EQ(1, n);
	if (n == 1)
		ATF_CHECK_EQ((cap_ioctl_t)FIONREAD, ioc[0]);
	ATF_REQUIRE(cap_fcntls_get(anchor, &fcntls) == 0);
	ATF_CHECK_EQ((uint32_t)CAP_FCNTL_GETFL, fcntls);
	close(anchor);
	close(fd);

	/* O_RESOLVE_BENEATH: an absolute link inside the view is refused. */
	fd = openat(lower, ".", O_RDONLY | O_DIRECTORY);
	ATF_REQUIRE(fd >= 0);
	ATF_REQUIRE(fcntl(fd, F_SETFD, FD_RESOLVE_BENEATH) == 0);
	anchor = anon_nullfs_req(fd, 0);
	ATF_CHECK((fcntl(anchor, F_GETFD) & FD_RESOLVE_BENEATH) != 0);
	ATF_CHECK_ERRNO(ENOTCAPABLE, openat(anchor, "abs",
	    O_RDONLY | O_DIRECTORY) == -1);
	got_fd = openat(anchor, "rel", O_RDONLY | O_DIRECTORY);
	ATF_CHECK_MSG(got_fd >= 0, "a relative link beneath the anchor: %s",
	    strerror(errno));
	close(got_fd);
	close(anchor);
	close(fd);

	/*
	 * The capability-mode lookup flag: refused outside capability mode
	 * (as the start of a lookup is), and no mount is made; a caller in
	 * capability mode mounts, and the anchor keeps the flag.
	 */
	fd = openat(lower, ".", O_RDONLY | O_DIRECTORY);
	ATF_REQUIRE(fd >= 0);
	ATF_REQUIRE(cap_lookup_capmode(fd) == 0);
	refused(ENOTCAPABLE, "a lookup-capmode lowerfd outside capability mode",
	    anon_nullfs(fd, 0, NULL));
	ATF_CHECK_EQ(base, ANON_MOUNTS());
	ATF_REQUIRE(socketpair(PF_LOCAL, SOCK_STREAM, 0, s) == 0);
	/* Only a child that sent the anchor leaves one to receive. */
	ATF_REQUIRE_EQ_MSG(0, in_capmode_mount(fd, s[0]),
	    "a lookup-capmode lowerfd in capability mode");
	got_fd = recv_fd(s[1]);
	ATF_CHECK(kinfo_flags(got_fd, KF_FLAG_LOOKUP_CAPMODE));
	ATF_CHECK_ERRNO(ENOTCAPABLE, openat(got_fd, "sub",
	    O_RDONLY | O_DIRECTORY) == -1);
	close(got_fd);
	close(s[0]);
	close(s[1]);
	close(fd);

	/* The capability-mode mmap flag. */
	fd = openat(lower, ".", O_RDONLY | O_DIRECTORY);
	ATF_REQUIRE(fd >= 0);
	ATF_REQUIRE(cap_mmap_capmode(fd) == 0);
	anchor = anon_nullfs_req(fd, 0);
	ATF_CHECK(kinfo_flags(anchor, KF_FLAG_MMAP_CAPMODE));
	close(anchor);
	close(fd);
	anchor = anon_nullfs_req(lower, 0);
	ATF_CHECK(!kinfo_flags(anchor,
	    KF_FLAG_MMAP_CAPMODE | KF_FLAG_LOOKUP_CAPMODE));
	close(anchor);

	ATF_CHECK_EQ(base, ANON_MOUNTS());
	ATF_CHECK_EQ(0, ANON_ORPHANS());
	close(lower);
}

/*
 * A caller in capability mode makes a view from a lowerfd (the form
 * capability-mode programs use): the anchor has lowerfd's rights, and a
 * lowerfd without the write set gives a read-only view.
 */
ANON_CASE(am6c_nullfs_capability_mode,
    "AM2: mount_anon(nullfs) from capability mode with a limited and a "
    "full lowerfd");
ATF_TC_BODY(am6c_nullfs_capability_mode, tc)
{
	cap_rights_t r;
	u_int base;
	int anchor, fd, lower, s[2];

	lower = work_dir("lower");
	ATF_REQUIRE(mkdirat(lower, "sub", 0755) == 0);
	base = ANON_MOUNTS();
	ATF_REQUIRE(socketpair(PF_LOCAL, SOCK_STREAM, 0, s) == 0);

	fd = openat(lower, ".", O_RDONLY | O_DIRECTORY);
	ATF_REQUIRE(fd >= 0);
	ATF_REQUIRE(cap_rights_limit(fd, cap_rights_init(&r, CAP_LOOKUP,
	    CAP_FSTAT, CAP_FSTATFS, CAP_READ)) == 0);
	/* Only a child that sent the anchor leaves one to receive. */
	ATF_REQUIRE_EQ_MSG(0, in_capmode_mount(fd, s[0]),
	    "a limited lowerfd in capability mode");
	anchor = recv_fd(s[1]);
	ATF_CHECK(rights_equal(anchor, fd));
	ATF_CHECK(view_rdonly(anchor));
	close(anchor);
	close(fd);

	/* Only a child that sent the anchor leaves one to receive. */
	ATF_REQUIRE_EQ_MSG(0, in_capmode_mount(lower, s[0]),
	    "a full lowerfd in capability mode");
	anchor = recv_fd(s[1]);
	ATF_CHECK(rights_equal(anchor, lower));
	ATF_CHECK(!view_rdonly(anchor));
	close(anchor);

	close(s[0]);
	close(s[1]);
	ATF_CHECK_EQ(base, ANON_MOUNTS());
	ATF_CHECK_EQ(0, ANON_ORPHANS());
	close(lower);
}

/*
 * AM-8: ".." at the root of an anonymous nullfs stays there: the view's
 * root is the lower directory, and its parent, outside the view, is never
 * reached.
 */
ANON_CASE(am8_dotdot_stays,
    "AM-8: .. at the anonymous nullfs root stays inside the view");
ATF_TC_BODY(am8_dotdot_stays, tc)
{
	int anchor, cwd, fd, inner, lower, top;

	top = work_dir("top");
	put_file(top, "marker", "outside");
	ATF_REQUIRE(mkdirat(top, "view", 0755) == 0);
	ATF_REQUIRE(mkdirat(top, "view/inner", 0755) == 0);
	ATF_REQUIRE(mkdirat(top, "view/inner/deep", 0755) == 0);
	lower = openat(top, "view", O_RDONLY | O_DIRECTORY);
	ATF_REQUIRE(lower >= 0);
	anchor = anon_nullfs_req(lower, 0);

	fd = openat(anchor, "..", O_RDONLY | O_DIRECTORY);
	ATF_REQUIRE_MSG(fd >= 0, "..: %s", strerror(errno));
	ATF_CHECK_MSG(same_file(fd, anchor), "openat(anchor, \"..\") left "
	    "the root");
	close(fd);
	fd = openat(anchor, "../..", O_RDONLY | O_DIRECTORY);
	ATF_REQUIRE(fd >= 0);
	ATF_CHECK(same_file(fd, anchor));
	close(fd);
	ATF_CHECK_ERRNO(ENOENT, openat(anchor, "../marker", O_RDONLY) == -1);
	fd = openat(anchor, "inner/deep/../../..", O_RDONLY | O_DIRECTORY);
	ATF_REQUIRE(fd >= 0);
	ATF_CHECK(same_file(fd, anchor));
	close(fd);
	inner = openat(anchor, "inner/deep", O_RDONLY | O_DIRECTORY);
	ATF_REQUIRE(inner >= 0);
	fd = openat(inner, "../../..", O_RDONLY | O_DIRECTORY);
	ATF_REQUIRE(fd >= 0);
	ATF_CHECK(same_file(fd, anchor));
	close(fd);
	ATF_CHECK_ERRNO(ENOENT, openat(inner, "../../../marker",
	    O_RDONLY) == -1);
	close(inner);

	/* The same through a working directory in the view. */
	cwd = open(".", O_RDONLY | O_DIRECTORY);
	ATF_REQUIRE(cwd >= 0);
	ATF_REQUIRE(fchdir(anchor) == 0);
	fd = open("..", O_RDONLY | O_DIRECTORY);
	ATF_REQUIRE(fchdir(cwd) == 0);
	ATF_REQUIRE(fd >= 0);
	ATF_CHECK(same_file(fd, anchor));
	close(fd);
	close(cwd);

	close(anchor);
	close(lower);
	close(top);
}

/*
 * The errno each operation gives on a directory descriptor (0: success),
 * to compare an anchor whose mount another route unmounted with any
 * directory of a forcibly unmounted file system.
 */
struct dead_answers {
	int	fstat, openat, getdents, fchdir;
};

static void
dead_answers(int fd, struct dead_answers *d)
{
	struct stat st;
	char buf[4096];
	int cwd, f;

	d->fstat = fstat(fd, &st) == 0 ? 0 : errno;
	f = openat(fd, "x", O_RDONLY);
	d->openat = f >= 0 ? 0 : errno;
	if (f >= 0)
		close(f);
	d->getdents = getdents(fd, buf, sizeof(buf)) >= 0 ? 0 : errno;
	cwd = open(".", O_RDONLY | O_DIRECTORY);
	ATF_REQUIRE(cwd >= 0);
	d->fchdir = fchdir(fd) == 0 ? 0 : errno;
	ATF_REQUIRE(fchdir(cwd) == 0);
	close(cwd);
}

static void
run_cmd(const char *cmd, char *out, size_t len)
{
	FILE *fp;

	fp = popen(cmd, "r");
	ATF_REQUIRE(fp != NULL);
	out[0] = '\0';
	if (fgets(out, (int)len, fp) != NULL)
		out[strcspn(out, "\n")] = '\0';
	ATF_REQUIRE_EQ_MSG(0, pclose(fp), "%s: %s", cmd, out);
}

/*
 * AM-10: an anonymous nullfs over a UFS directory is an upper of the UFS.
 * Plain and forced unmounts of the UFS are EBUSY; with
 * vfs.recursive_forced_unmount the forced unmount completes while the
 * anchor is still open (the deferred queue unmounts the view, and no
 * unmount waits for an anchor holder), the anchor then answers as any
 * directory of a forcibly unmounted file system, and its close is a no-op.
 */
ATF_TC_WITH_CLEANUP(am10_recursive_forced_unmount);
ATF_TC_HEAD(am10_recursive_forced_unmount, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "AM-10: forced recursive unmount of the lower UFS unmounts the "
	    "anonymous view without waiting for its anchor");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.progs", "mdconfig newfs");
	atf_tc_set_md_var(tc, "is.exclusive", "true");
}
ATF_TC_BODY(am10_recursive_forced_unmount, tc)
{
	struct dead_answers want, got;
	char md[64], cmd[128], mnt[PATH_MAX], ctl[PATH_MAX], dev[80];
	struct statfs sfs;
	fsid_t vfsid;
	FILE *fp;
	u_int base;
	int anchor, ctlfd, kq, lower, mntfd, off, on, saved;

	run_cmd("mdconfig -a -t swap -s 32m", md, sizeof(md));
	ATF_REQUIRE_MSG(strncmp(md, "md", 2) == 0, "mdconfig: %s", md);
	fp = fopen(MD_SAVED, "w");
	ATF_REQUIRE(fp != NULL);
	fprintf(fp, "%s\n", md);
	ATF_REQUIRE(fclose(fp) == 0);
	snprintf(cmd, sizeof(cmd), "newfs /dev/%s >/dev/null && echo ok", md);
	run_cmd(cmd, dev, sizeof(dev));
	ATF_REQUIRE_STREQ("ok", dev);
	snprintf(dev, sizeof(dev), "/dev/%s", md);
	anon_workpath("ufs", mnt, sizeof(mnt));
	anon_mkdir(mnt);
	ATF_REQUIRE_MSG(anon_nmount("ufs", mnt, dev, 0, NULL) == 0,
	    "mount ufs: %s", strerror(errno));
	mntfd = open(mnt, O_RDONLY | O_DIRECTORY);
	ATF_REQUIRE(mntfd >= 0);
	ATF_REQUIRE(mkdirat(mntfd, "dir", 0755) == 0);
	lower = openat(mntfd, "dir", O_RDONLY | O_DIRECTORY);
	ATF_REQUIRE(lower >= 0);
	close(mntfd);

	base = ANON_MOUNTS();
	anchor = anon_nullfs_req(lower, 0);
	close(lower);
	put_file(anchor, "f", "on ufs");
	ATF_REQUIRE(fstatfs(anchor, &sfs) == 0);
	vfsid = sfs.f_fsid;

	off = 0;
	on = 1;
	saved = anon_sysctl_int("vfs.recursive_forced_unmount", &off);
	ATF_CHECK_ERRNO(EBUSY, unmount(mnt, 0) == -1);
	ATF_CHECK_ERRNO(EBUSY, unmount(mnt, MNT_FORCE) == -1);
	ATF_CHECK(anon_listed(&vfsid, NULL));
	ATF_CHECK(file_is(anchor, "f", "on ufs"));

	kq = anon_vq_open();
	(void)anon_sysctl_int("vfs.recursive_forced_unmount", &on);
	ATF_CHECK_MSG(unmount(mnt, MNT_FORCE) == 0,
	    "recursive forced unmount: %s", strerror(errno));
	(void)anon_sysctl_int("vfs.recursive_forced_unmount", &saved);
	ATF_CHECK((anon_vq_read(kq) & VQ_UNMOUNT) != 0);
	close(kq);
	/* The anchor is still open; the view is gone and not orphaned. */
	ATF_CHECK_MSG(!anon_listed(&vfsid, NULL),
	    "the view survived the recursive forced unmount");
	ATF_CHECK_EQ(base, ANON_MOUNTS());
	ATF_CHECK_EQ(0, ANON_ORPHANS());

	/* Control: a directory of a forcibly unmounted path tmpfs. */
	anon_workpath("ctl", ctl, sizeof(ctl));
	anon_mkdir(ctl);
	ATF_REQUIRE_MSG(anon_nmount("tmpfs", ctl, "tmpfs", MNT_NOSUID,
	    "size", "1m", NULL) == 0, "control tmpfs: %s", strerror(errno));
	ctlfd = open(ctl, O_RDONLY | O_DIRECTORY);
	ATF_REQUIRE(ctlfd >= 0);
	ATF_REQUIRE(unmount(ctl, MNT_FORCE) == 0);
	dead_answers(ctlfd, &want);
	close(ctlfd);
	dead_answers(anchor, &got);
	ATF_CHECK_EQ_MSG(want.fstat, got.fstat, "fstat: %s, want %s",
	    strerror(got.fstat), strerror(want.fstat));
	ATF_CHECK_EQ_MSG(want.openat, got.openat, "openat: %s, want %s",
	    strerror(got.openat), strerror(want.openat));
	ATF_CHECK_EQ_MSG(want.getdents, got.getdents, "getdents: %s, want "
	    "%s", strerror(got.getdents), strerror(want.getdents));
	ATF_CHECK_EQ_MSG(want.fchdir, got.fchdir, "fchdir: %s, want %s",
	    strerror(got.fchdir), strerror(want.fchdir));

	ATF_REQUIRE(close(anchor) == 0);
	ATF_CHECK_EQ(base, ANON_MOUNTS());
	ATF_CHECK_EQ(0, ANON_ORPHANS());
}
ATF_TC_CLEANUP(am10_recursive_forced_unmount, tc)
{
	char unit[64], cmd[128];
	FILE *fp;

	(void)unmount("ufs", MNT_FORCE);
	(void)unmount("ctl", MNT_FORCE);
	fp = fopen(MD_SAVED, "r");
	if (fp == NULL)
		return;
	if (fgets(unit, sizeof(unit), fp) != NULL) {
		unit[strcspn(unit, "\n")] = '\0';
		snprintf(cmd, sizeof(cmd), "mdconfig -d -u %s", unit);
		(void)system(cmd);
	}
	(void)fclose(fp);
}

/*
 * AM-13, anonymous cases: an anonymous nullfs whose lower is inside an
 * anonymous mount (a tmpfs, the tmpfs anchor itself, another view) is
 * ENOENT, as is a path nullfs over a directory in a view; the anchors'
 * closes then unmount cleanly.
 */
ANON_CASE(am13_anon_nullfs_stacking,
    "AM-13: an anonymous nullfs over anything inside an anonymous mount, "
    "and a path nullfs inside a view, are ENOENT");
ATF_TC_BODY(am13_anon_nullfs_stacking, tc)
{
	char mnt[PATH_MAX];
	fsid_t tfsid, vfsid;
	u_int base;
	int cwd, d, error, lower, t, v;

	base = ANON_MOUNTS();
	t = anon_tmpfs_req();
	anon_fsid_of(t, &tfsid);
	ATF_REQUIRE(mkdirat(t, "d", 0755) == 0);
	d = openat(t, "d", O_RDONLY | O_DIRECTORY);
	ATF_REQUIRE(d >= 0);
	refused(ENOENT, "nullfs over a directory in an anonymous tmpfs",
	    anon_nullfs(d, 0, NULL));
	refused(ENOENT, "nullfs over an anonymous tmpfs's anchor",
	    anon_nullfs(t, 0, NULL));
	close(d);

	lower = work_dir("lower");
	v = anon_nullfs_req(lower, 0);
	anon_fsid_of(v, &vfsid);
	ATF_REQUIRE(mkdirat(v, "inner", 0755) == 0);
	d = openat(v, "inner", O_RDONLY | O_DIRECTORY);
	ATF_REQUIRE(d >= 0);
	refused(ENOENT, "nullfs over a directory in a view",
	    anon_nullfs(d, 0, NULL));
	refused(ENOENT, "nullfs over a view's anchor", anon_nullfs(v, 0, NULL));
	close(d);
	anon_workpath("mnt", mnt, sizeof(mnt));
	anon_mkdir(mnt);
	cwd = open(".", O_RDONLY | O_DIRECTORY);
	ATF_REQUIRE(cwd >= 0);
	ATF_REQUIRE(fchdir(v) == 0);
	error = anon_nmount("nullfs", mnt, "inner", 0, NULL) == 0 ? 0 : errno;
	ATF_REQUIRE(fchdir(cwd) == 0);
	close(cwd);
	if (error == 0)
		(void)unmount(mnt, MNT_FORCE);
	ATF_CHECK_EQ_MSG(ENOENT, error, "path nullfs inside a view: %s",
	    strerror(error));
	ATF_CHECK_EQ(base + 2, ANON_MOUNTS());

	ATF_REQUIRE(close(v) == 0);
	ATF_REQUIRE(close(t) == 0);
	ATF_CHECK(!anon_listed(&tfsid, NULL));
	ATF_CHECK(!anon_listed(&vfsid, NULL));
	ATF_CHECK_EQ(base, ANON_MOUNTS());
	ATF_CHECK_EQ(0, ANON_ORPHANS());
	close(lower);
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, nullfs_lifecycle);
	ATF_TP_ADD_TC(tp, nullfs_options_and_order);
	ATF_TP_ADD_TC(tp, am6b_lowerfd);
	ATF_TP_ADD_TC(tp, am6b_dead_lowerfd);
	ATF_TP_ADD_TC(tp, am6c_nullfs_capability_mode);
	ATF_TP_ADD_TC(tp, am7_forced_rdonly);
	ATF_TP_ADD_TC(tp, am7b_derived_descriptor_rule);
	ATF_TP_ADD_TC(tp, am8_dotdot_stays);
	ATF_TP_ADD_TC(tp, am10_recursive_forced_unmount);
	ATF_TP_ADD_TC(tp, am13_anon_nullfs_stacking);
	return (atf_no_error());
}
