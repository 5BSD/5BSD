/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * mount_anon(2) with tmpfs (anonymous-mounts-tmpfs-nullfs.md, slice AM1,
 * tests AM-1 to AM-6a, AM-9, AM-11, AM-13, AM-15 to AM-17; AM-14 is in
 * tests/sys/dq/dq_resolve_test, AM-12 is the WITNESS verdict of the run).
 */

#include <sys/param.h>
#include <sys/capsicum.h>
#include <sys/ioctl.h>
#include <sys/jail.h>
#include <sys/linker.h>
#include <sys/module.h>
#include <sys/mount.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/uio.h>
#include <sys/user.h>
#include <sys/wait.h>

#include <dirent.h>
#include <jail.h>

#include "anon_test.h"
#include "test_common.h"	/* tests/sys/security/oes */

#define	ANON_SIZE	"4m"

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

/* mount_anon("tmpfs") with size and the extra name/value pairs given. */
static int
anon_tmpfs(int flags, ...)
{
	struct anon_iov a;
	const char *name, *val;
	va_list ap;

	memset(&a, 0, sizeof(a));
	anon_iov_add(&a, "size", ANON_SIZE);
	va_start(ap, flags);
	while ((name = va_arg(ap, const char *)) != NULL) {
		val = va_arg(ap, const char *);
		anon_iov_add(&a, name, val);
	}
	va_end(ap);
	return (mount_anon("tmpfs", a.iov, a.n, -1, flags));
}

static int
anon_tmpfs_req(int flags)
{
	int fd;

	fd = anon_tmpfs(flags, NULL);
	ATF_REQUIRE_MSG(fd >= 0, "mount_anon tmpfs: %s", strerror(errno));
	return (fd);
}

static void
put_file(int dirfd, const char *name, const char *data)
{
	int fd;

	fd = openat(dirfd, name, O_CREAT | O_RDWR | O_TRUNC, 0600);
	ATF_REQUIRE_MSG(fd >= 0, "create %s: %s", name, strerror(errno));
	ATF_REQUIRE_EQ((ssize_t)strlen(data), write(fd, data, strlen(data)));
	ATF_REQUIRE(close(fd) == 0);
}

/* put_file() for a forked child, which must not use ATF. */
static bool
put_file_rc(int dirfd, const char *name, const char *data)
{
	int fd;
	bool ok;

	fd = openat(dirfd, name, O_CREAT | O_RDWR | O_TRUNC, 0600);
	if (fd < 0)
		return (false);
	ok = write(fd, data, strlen(data)) == (ssize_t)strlen(data);
	return (close(fd) == 0 && ok);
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

#define	ANON_CASE(name, descr)						\
	ATF_TC(name);							\
	ATF_TC_HEAD(name, tc)						\
	{								\
		atf_tc_set_md_var(tc, "descr", descr);			\
		atf_tc_set_md_var(tc, "require.user", "root");		\
		atf_tc_set_md_var(tc, "is.exclusive", "true");		\
	}

/* AM-1: create, write, last close unmounts. */
ANON_CASE(am1_lifecycle,
    "AM-1: an anonymous tmpfs lives exactly as long as its anchor");
ATF_TC_BODY(am1_lifecycle, tc)
{
	struct kinfo_file kif;
	struct statfs sfs;
	struct stat st;
	fsid_t fsid;
	u_int base;
	int fd, flags, sub;

	base = ANON_MOUNTS();
	fd = anon_tmpfs_req(0);
	ATF_CHECK_EQ(base + 1, ANON_MOUNTS());
	flags = fcntl(fd, F_GETFD);
	ATF_CHECK((flags & FD_CLOEXEC) == 0);
	ATF_REQUIRE(fstatfs(fd, &sfs) == 0);
	ATF_CHECK_STREQ("tmpfs", sfs.f_fstypename);
	ATF_CHECK_STREQ(ANON_FSPATH, sfs.f_mntonname);
	ATF_CHECK((sfs.f_flags & MNT_NOSUID) != 0);
	ATF_CHECK((sfs.f_flags & MNT_RDONLY) == 0);
	fsid = sfs.f_fsid;
	ATF_CHECK(anon_listed(&fsid, NULL));
	/* No covered vnode: the root is the mounter's, 0700. */
	ATF_REQUIRE(fstat(fd, &st) == 0);
	ATF_CHECK(S_ISDIR(st.st_mode));
	ATF_CHECK_EQ(0700, st.st_mode & ALLPERMS);
	ATF_CHECK_EQ(getuid(), st.st_uid);
	ATF_CHECK_EQ(getgid(), st.st_gid);

	put_file(fd, "f", "data");
	ATF_REQUIRE(mkdirat(fd, "d", 0755) == 0);
	ATF_CHECK(file_is(fd, "f", "data"));

	/* kinfo_file marks the anchor (procstat's "anon_anchor"), only it. */
	memset(&kif, 0, sizeof(kif));
	kif.kf_structsize = sizeof(kif);
	ATF_REQUIRE(fcntl(fd, F_KINFO, &kif) == 0);
	ATF_CHECK_EQ(KF_TYPE_VNODE, kif.kf_type);
	ATF_CHECK((kif.kf_flags & KF_FLAG_ANON_ANCHOR) != 0);
	sub = openat(fd, "d", O_RDONLY | O_DIRECTORY);
	ATF_REQUIRE(sub >= 0);
	memset(&kif, 0, sizeof(kif));
	kif.kf_structsize = sizeof(kif);
	ATF_REQUIRE(fcntl(sub, F_KINFO, &kif) == 0);
	ATF_CHECK((kif.kf_flags & KF_FLAG_ANON_ANCHOR) == 0);
	close(sub);

	ATF_REQUIRE(close(fd) == 0);
	ATF_CHECK(!anon_listed(&fsid, NULL));
	ATF_CHECK_EQ(base, ANON_MOUNTS());
	ATF_CHECK_EQ(0, ANON_ORPHANS());

	/* MOUNT_ANON_CLOEXEC. */
	fd = anon_tmpfs_req(MOUNT_ANON_CLOEXEC);
	ATF_CHECK((fcntl(fd, F_GETFD) & FD_CLOEXEC) != 0);
	ATF_REQUIRE(close(fd) == 0);
	ATF_CHECK_EQ(base, ANON_MOUNTS());
}

/* AM-2: an anchor passed by SCM_RIGHTS keeps the mount past its creator. */
ANON_CASE(am2_scm_rights_keeps,
    "AM-2: an anchor passed by SCM_RIGHTS keeps the mount after the "
    "creator exits");
ATF_TC_BODY(am2_scm_rights_keeps, tc)
{
	char cbuf[CMSG_SPACE(sizeof(int))], b;
	struct msghdr msg;
	struct cmsghdr *cm;
	struct iovec iov;
	fsid_t fsid;
	pid_t pid;
	u_int base;
	int fd, sv[2], status;

	base = ANON_MOUNTS();
	ATF_REQUIRE(socketpair(PF_LOCAL, SOCK_STREAM, 0, sv) == 0);
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		close(sv[0]);
		fd = anon_tmpfs(0, NULL);
		if (fd < 0)
			_exit(10);
		if (!put_file_rc(fd, "from-child", "hello"))
			_exit(12);
		memset(&msg, 0, sizeof(msg));
		memset(cbuf, 0, sizeof(cbuf));
		b = 'x';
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
		_exit(sendmsg(sv[1], &msg, 0) == 1 ? 0 : 11);
	}
	close(sv[1]);
	status = anon_wait_exit(pid);
	ATF_REQUIRE_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "creator: %#x", status);
	memset(&msg, 0, sizeof(msg));
	iov.iov_base = &b;
	iov.iov_len = 1;
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	msg.msg_control = cbuf;
	msg.msg_controllen = sizeof(cbuf);
	ATF_REQUIRE_EQ(1, recvmsg(sv[0], &msg, 0));
	cm = CMSG_FIRSTHDR(&msg);
	ATF_REQUIRE(cm != NULL && cm->cmsg_type == SCM_RIGHTS);
	memcpy(&fd, CMSG_DATA(cm), sizeof(int));
	close(sv[0]);

	anon_fsid_of(fd, &fsid);
	ATF_CHECK(anon_listed(&fsid, NULL));
	ATF_CHECK(file_is(fd, "from-child", "hello"));
	ATF_CHECK_EQ(base + 1, ANON_MOUNTS());
	ATF_REQUIRE(close(fd) == 0);
	ATF_CHECK(!anon_listed(&fsid, NULL));
	ATF_CHECK_EQ(base, ANON_MOUNTS());
}

/* AM-3: the anchor's close dooms files still open inside (owner Q2). */
ANON_CASE(am3_open_file_doomed,
    "AM-3: closing the anchor unmounts; files open inside are doomed");
ATF_TC_BODY(am3_open_file_doomed, tc)
{
	char buf[8];
	fsid_t fsid;
	int dfd, fd, f;

	fd = anon_tmpfs_req(0);
	anon_fsid_of(fd, &fsid);
	put_file(fd, "f", "data");
	f = openat(fd, "f", O_RDWR);
	ATF_REQUIRE(f >= 0);
	ATF_REQUIRE(mkdirat(fd, "d", 0755) == 0);
	dfd = openat(fd, "d", O_RDONLY | O_DIRECTORY);
	ATF_REQUIRE(dfd >= 0);

	ATF_REQUIRE(close(fd) == 0);
	ATF_CHECK_MSG(!anon_listed(&fsid, NULL),
	    "open files kept the mount after its anchor closed");
	ATF_CHECK_EQ(-1, read(f, buf, sizeof(buf)));
	ATF_CHECK_EQ(-1, write(f, "x", 1));
	ATF_CHECK_EQ(-1, openat(dfd, "g", O_CREAT | O_RDWR, 0600));
	close(f);
	close(dfd);
}

/* Refusal helper for AM-4: name/value with a valid size. */
static void
refused(int want, const char *what, int fd)
{

	if (fd >= 0) {
		close(fd);
		ATF_CHECK_MSG(false, "%s: mounted", what);
		return;
	}
	ATF_CHECK_EQ_MSG(want, errno, "%s: %s (want %s)", what,
	    strerror(errno), strerror(want));
}

/* AM-4: options, flags, the type, and an install failure. */
ANON_CASE(am4_options_and_flags,
    "AM-4: size required, generic and namespace names refused, flags, "
    "unknown type, EMFILE leaves nothing mounted");
ATF_TC_BODY(am4_options_and_flags, tc)
{
	static const char *const generic[] = {
		"ro", "rdonly", "rw", "noro", "nosuid", "suid", "noexec",
		"exec", "union", "multilabel", "async", "noasync", "export",
		"update", "force", "reload", "suiddir", "automounted", "nocover",
		"cover", "emptydir", "snapshot", "noatime", "atime",
		"nosymfollow", "symfollow", "sync", "noclusterr", "noclusterw",
		"autoro", "fstype", "fspath", "from", "target",
	};
	struct anon_iov a;
	struct statfs sfs;
	struct rlimit rl;
	struct iovec odd[3];
	char errbuf[256], sizebuf[32];
	u_int base, i;
	pid_t pid;
	int fd, status;

	base = ANON_MOUNTS();

	/* size: required, and not zero (tmpfs reads 0 as no limit). */
	memset(&a, 0, sizeof(a));
	refused(EINVAL, "no options", mount_anon("tmpfs", NULL, 0, -1, 0));
	anon_iov_add(&a, "inodes", "100");
	refused(EINVAL, "no size", mount_anon("tmpfs", a.iov, a.n, -1, 0));
	memset(&a, 0, sizeof(a));
	anon_iov_add(&a, "size", "0");
	refused(EINVAL, "size=0", mount_anon("tmpfs", a.iov, a.n, -1, 0));
	/* Above OFF_MAX - PAGE_SIZE tmpfs reads no limit too; at it, a cap. */
	snprintf(sizebuf, sizeof(sizebuf), "%jd",
	    (intmax_t)(OFF_MAX - getpagesize() + 1));
	memset(&a, 0, sizeof(a));
	anon_iov_add(&a, "size", sizebuf);
	refused(EINVAL, "size above the bound", mount_anon("tmpfs", a.iov, a.n,
	    -1, 0));
	memset(&a, 0, sizeof(a));
	anon_iov_add(&a, "size", "9223372036854775807");
	refused(EINVAL, "size OFF_MAX", mount_anon("tmpfs", a.iov, a.n, -1, 0));
	snprintf(sizebuf, sizeof(sizebuf), "%jd",
	    (intmax_t)(OFF_MAX - getpagesize()));
	memset(&a, 0, sizeof(a));
	anon_iov_add(&a, "size", sizebuf);
	fd = mount_anon("tmpfs", a.iov, a.n, -1, 0);
	ATF_CHECK_MSG(fd >= 0, "size at the bound: %s", strerror(errno));
	if (fd >= 0)
		close(fd);

	for (i = 0; i < nitems(generic); i++)
		refused(EINVAL, generic[i], anon_tmpfs(0, generic[i],
		    "tmpfs", NULL));
	refused(EINVAL, "unlisted tmpfs name",
	    anon_tmpfs(0, "bogus", "1", NULL));
	refused(EINVAL, "nosymfollow flag-style",
	    anon_tmpfs(0, "nosymfollow", NULL, NULL));
	/* "errmsg" is copied out as for nmount(2). */
	memset(&a, 0, sizeof(a));
	memset(errbuf, 0, sizeof(errbuf));
	anon_iov_add(&a, "size", ANON_SIZE);
	anon_iov_add(&a, "bogus", "1");
	anon_iov_add(&a, "errmsg", "");
	a.iov[a.n - 1].iov_base = errbuf;
	a.iov[a.n - 1].iov_len = sizeof(errbuf);
	refused(EINVAL, "unlisted name with errmsg",
	    mount_anon("tmpfs", a.iov, a.n, -1, 0));
	ATF_CHECK_MSG(strstr(errbuf, "bogus") != NULL, "errmsg: \"%s\"",
	    errbuf);

	/* Arguments. */
	refused(EINVAL, "unknown flag bit", anon_tmpfs(0x100));
	memset(&a, 0, sizeof(a));
	anon_iov_add(&a, "size", ANON_SIZE);
	refused(EINVAL, "lowerfd for tmpfs",
	    mount_anon("tmpfs", a.iov, a.n, 0, 0));
	memcpy(odd, a.iov, sizeof(odd[0]) * 2);
	odd[2] = odd[0];
	refused(EINVAL, "odd iovcnt", mount_anon("tmpfs", odd, 3, -1, 0));
	refused(EFAULT, "bad iov", mount_anon("tmpfs", (struct iovec *)1,
	    2, -1, 0));
	refused(EFAULT, "bad fstype", mount_anon((const char *)1, a.iov,
	    a.n, -1, 0));

	/* The type. */
	refused(EOPNOTSUPP, "unknown type",
	    mount_anon("nosuchfs", a.iov, a.n, -1, 0));
	refused(EOPNOTSUPP, "ufs", mount_anon("ufs", a.iov, a.n, -1, 0));
	refused(EOPNOTSUPP, "devfs", mount_anon("devfs", a.iov, a.n, -1, 0));
	ATF_CHECK_EQ(base, ANON_MOUNTS());

	/* MOUNT_ANON_RDONLY and the others. */
	fd = anon_tmpfs_req(MOUNT_ANON_RDONLY | MOUNT_ANON_NOEXEC |
	    MOUNT_ANON_NOATIME);
	ATF_REQUIRE(fstatfs(fd, &sfs) == 0);
	ATF_CHECK((sfs.f_flags & MNT_RDONLY) != 0);
	ATF_CHECK((sfs.f_flags & MNT_NOEXEC) != 0);
	ATF_CHECK((sfs.f_flags & MNT_NOATIME) != 0);
	ATF_CHECK((sfs.f_flags & MNT_NOSUID) != 0);
	ATF_CHECK_ERRNO(EROFS, openat(fd, "f", O_CREAT | O_RDWR, 0600) == -1);
	ATF_CHECK_ERRNO(EROFS, mkdirat(fd, "d", 0755) == -1);
	close(fd);
	ATF_CHECK_EQ(base, ANON_MOUNTS());

	/* No descriptor number left: EMFILE after the mount, released. */
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		rl.rlim_cur = rl.rlim_max = 32;
		if (setrlimit(RLIMIT_NOFILE, &rl) != 0)
			_exit(10);
		while (dup(0) >= 0)
			;
		if (errno != EMFILE)
			_exit(11);
		fd = anon_tmpfs(0, NULL);
		if (fd >= 0)
			_exit(12);
		_exit(errno == EMFILE ? 0 : 13);
	}
	status = anon_wait_exit(pid);
	ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "EMFILE child: %#x", status);
	ATF_CHECK_EQ_MSG(base, ANON_MOUNTS(),
	    "the install failure left a mount behind");
	ATF_CHECK_EQ(0, ANON_ORPHANS());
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

static int
try_as_nobody(void *arg __unused)
{
	int fd;

	if (setgroups(0, NULL) != 0 || setgid(65534) != 0 ||
	    setuid(65534) != 0)
		return (100);
	fd = anon_tmpfs(0, NULL);
	if (fd >= 0) {
		close(fd);
		return (0);
	}
	return (errno);
}

struct jail_try {
	const char	*path;
	bool		 allow_tmpfs;
	char		 mntonname[MNAMELEN];
	fsid_t		 fsid;
};

static int
try_in_jail(void *arg)
{
	struct jail_try *j = arg;
	struct statfs sfs;
	int fd, jid;

	jid = jail_setv(JAIL_CREATE | JAIL_ATTACH, "path", j->path,
	    "enforce_statfs", "1", "allow.mount", "true",
	    "allow.mount.tmpfs", j->allow_tmpfs ? "true" : "false", NULL);
	if (jid < 0)
		return (101);
	fd = anon_tmpfs(0, NULL);
	if (fd < 0)
		return (errno);
	/* AM-11: a jailed creator sees "[restricted]" and no fsid. */
	if (fstatfs(fd, &sfs) != 0)
		return (102);
	if (strcmp(sfs.f_mntonname, "[restricted]") != 0)
		return (103);
	if (sfs.f_fsid.val[0] != 0 || sfs.f_fsid.val[1] != 0)
		return (104);
	if (!put_file_rc(fd, "jailed", "yes"))
		return (105);
	close(fd);
	return (0);
}

/* AM-5: privilege; vfs.usermount is not consulted; the jail's permission. */
ANON_CASE(am5_privilege,
    "AM-5: non-root refused with usermount 0 and 1; a jail needs "
    "allow.mount.tmpfs");
ATF_TC_BODY(am5_privilege, tc)
{
	struct jail_try j;
	char cwd[PATH_MAX];
	u_int base;
	int off, on, saved;

	base = ANON_MOUNTS();
	off = 0;
	on = 1;
	saved = anon_sysctl_int("vfs.usermount", &off);
	ATF_CHECK_EQ(EPERM, in_child(try_as_nobody, NULL));
	(void)anon_sysctl_int("vfs.usermount", &on);
	ATF_CHECK_EQ_MSG(EPERM, in_child(try_as_nobody, NULL),
	    "vfs.usermount=1 let an unprivileged caller mount");
	(void)anon_sysctl_int("vfs.usermount", &saved);

	ATF_REQUIRE(getcwd(cwd, sizeof(cwd)) != NULL);
	memset(&j, 0, sizeof(j));
	j.path = cwd;
	j.allow_tmpfs = false;
	ATF_CHECK_EQ(EPERM, in_child(try_in_jail, &j));
	j.allow_tmpfs = true;
	ATF_CHECK_EQ_MSG(0, in_child(try_in_jail, &j),
	    "jailed with allow.mount.tmpfs (101 jail, 103 name, 104 fsid)");
	ATF_CHECK_EQ(base, ANON_MOUNTS());
}

static int
try_capmode(void *arg __unused)
{
	int fd;

	if (cap_enter() != 0)
		return (100);
	fd = anon_tmpfs(0, NULL);
	if (fd < 0)
		return (errno);
	if (!put_file_rc(fd, "capmode", "yes") ||
	    !file_is(fd, "capmode", "yes"))
		return (101);
	close(fd);
	return (0);
}

/* AM-6a: allowed in capability mode. */
ANON_CASE(am6a_capability_mode,
    "AM-6a: mount_anon(tmpfs) is allowed in capability mode");
ATF_TC_BODY(am6a_capability_mode, tc)
{
	u_int base;

	base = ANON_MOUNTS();
	ATF_CHECK_EQ(0, in_child(try_capmode, NULL));
	ATF_CHECK_EQ(base, ANON_MOUNTS());
}

/* AM-9: an unprivileged last closer unmounts (kernel credential). */
ANON_CASE(am9_unprivileged_last_close,
    "AM-9: an unprivileged holder's last close unmounts");
ATF_TC_BODY(am9_unprivileged_last_close, tc)
{
	fsid_t fsid;
	pid_t pid;
	u_int base;
	int fd, go[2], status;
	char c;

	base = ANON_MOUNTS();
	fd = anon_tmpfs_req(0);
	anon_fsid_of(fd, &fsid);
	ATF_REQUIRE(pipe(go) == 0);
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		close(go[1]);
		if (setgroups(0, NULL) != 0 || setgid(65534) != 0 ||
		    setuid(65534) != 0)
			_exit(10);
		if (read(go[0], &c, 1) != 1)
			_exit(11);
		_exit(close(fd) == 0 ? 0 : 12);
	}
	close(go[0]);
	ATF_REQUIRE(close(fd) == 0);
	ATF_CHECK(anon_listed(&fsid, NULL));
	ATF_REQUIRE(write(go[1], "g", 1) == 1);
	status = anon_wait_exit(pid);
	ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "holder: %#x", status);
	close(go[1]);
	ATF_CHECK_MSG(!anon_listed(&fsid, NULL),
	    "an unprivileged last close left the mount");
	ATF_CHECK_EQ(base, ANON_MOUNTS());
	ATF_CHECK_EQ(0, ANON_ORPHANS());
}

/* AM-11: statfs of the anchor, unjailed (the jailed form is in AM-5). */
ANON_CASE(am11_statfs_names,
    "AM-11: an anonymous tmpfs is \"[anon]\" by both names");
ATF_TC_BODY(am11_statfs_names, tc)
{
	struct statfs sfs, listed;
	int fd;

	fd = anon_tmpfs_req(0);
	ATF_REQUIRE(fstatfs(fd, &sfs) == 0);
	ATF_CHECK_STREQ(ANON_FSPATH, sfs.f_mntonname);
	ATF_CHECK_STREQ(ANON_FSPATH, sfs.f_mntfromname);
	ATF_REQUIRE(anon_listed(&sfs.f_fsid, &listed));
	ATF_CHECK_STREQ(ANON_FSPATH, listed.f_mntonname);
	ATF_CHECK_STREQ(ANON_FSPATH, listed.f_mntfromname);
	close(fd);
}

/* AM-13: no path nullfs or unionfs over a directory in an anonymous tmpfs. */
static void
am13_stack(const char *fstype)
{
	char mnt[PATH_MAX];
	fsid_t fsid;
	u_int base;
	int cwd, error, fd;

	base = ANON_MOUNTS();
	anon_workpath("mnt", mnt, sizeof(mnt));
	anon_mkdir(mnt);
	fd = anon_tmpfs_req(0);
	anon_fsid_of(fd, &fsid);
	ATF_REQUIRE(mkdirat(fd, "lower", 0755) == 0);
	cwd = open(".", O_RDONLY | O_DIRECTORY);
	ATF_REQUIRE(cwd >= 0);
	ATF_REQUIRE(fchdir(fd) == 0);
	error = anon_nmount(fstype, mnt, "lower", 0, NULL) == 0 ? 0 : errno;
	ATF_REQUIRE(fchdir(cwd) == 0);
	close(cwd);
	if (error == 0)
		(void)unmount(mnt, MNT_FORCE);
	ATF_CHECK_EQ_MSG(ENOENT, error, "%s over an anonymous tmpfs: %s",
	    fstype, strerror(error));
	ATF_REQUIRE(close(fd) == 0);
	ATF_CHECK(!anon_listed(&fsid, NULL));
	ATF_CHECK_EQ(base, ANON_MOUNTS());
	ATF_CHECK_EQ(0, ANON_ORPHANS());
}

ANON_CASE(am13_nullfs_over_anon_tmpfs,
    "AM-13: a path nullfs over a directory in an anonymous tmpfs is ENOENT");
ATF_TC_BODY(am13_nullfs_over_anon_tmpfs, tc)
{

	am13_stack("nullfs");
}

ATF_TC(am13_unionfs_over_anon_tmpfs);
ATF_TC_HEAD(am13_unionfs_over_anon_tmpfs, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "AM-13: a path unionfs over a directory in an anonymous tmpfs "
	    "is ENOENT");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.kmods", "unionfs");
	atf_tc_set_md_var(tc, "is.exclusive", "true");
}
ATF_TC_BODY(am13_unionfs_over_anon_tmpfs, tc)
{

	am13_stack("unionfs");
}

/*
 * AM-15: the events of an anonymous tmpfs come in pairs: devctl MOUNT and
 * UNMOUNT, VQ_MOUNT and VQ_UNMOUNT, oes(4) NOTIFY_MOUNT and NOTIFY_UNMOUNT.
 * An actor child mounts and closes (an oes client never sees its own
 * reader's events); each channel delivers in order, so this mount's UNMOUNT
 * marks the end of what to read.  oes events carry no fsid: they are told
 * apart by the actor's pid, which makes only this mount, and by fstype.
 */
static void
am15_actor(int report)
{
	fsid_t fsid;
	int fd;

	fd = anon_tmpfs(0, NULL);
	if (fd < 0)
		_exit(10);
	anon_fsid_of(fd, &fsid);
	if (write(report, &fsid, sizeof(fsid)) != sizeof(fsid))
		_exit(11);
	close(fd);
	_exit(0);
}

ANON_CASE(am15_events_in_pairs,
    "AM-15: devctl, VQ and oes mount and unmount events in pairs");
ATF_TC_BODY(am15_events_in_pairs, tc)
{
	struct oes_mode_args mode;
	struct oes_subscribe_args sub;
	oes_event_type_t events[] = {
		OES_EVENT_NOTIFY_MOUNT, OES_EVENT_NOTIFY_UNMOUNT,
	};
	test_msg_buf buf;
	oes_message_t *msg = &buf.msg;
	char fsidstr[64], ev[2048];
	bool dm, du, om, ou;
	fsid_t fsid;
	pid_t actor;
	u_int vq;
	int devd, kq, oesfd, report[2], status;

	devd = devd_open();
	oesfd = open("/dev/oes", O_RDWR | O_CLOEXEC);
	ATF_REQUIRE_MSG(oesfd >= 0, "/dev/oes: %s", strerror(errno));
	memset(&mode, 0, sizeof(mode));
	mode.ema_mode = OES_MODE_NOTIFY;
	ATF_REQUIRE(ioctl(oesfd, OES_IOC_SET_MODE, &mode) == 0);
	memset(&sub, 0, sizeof(sub));
	sub.esa_events = events;
	sub.esa_count = nitems(events);
	sub.esa_flags = OES_SUB_REPLACE;
	ATF_REQUIRE(ioctl(oesfd, OES_IOC_SUBSCRIBE, &sub) == 0);
	kq = anon_vq_open();
	(void)anon_vq_read(kq);

	ATF_REQUIRE(pipe(report) == 0);
	(void)fflush(NULL);
	actor = fork();
	ATF_REQUIRE(actor >= 0);
	if (actor == 0) {
		close(report[0]);
		am15_actor(report[1]);
	}
	close(report[1]);
	ATF_REQUIRE_EQ((ssize_t)sizeof(fsid), read(report[0], &fsid,
	    sizeof(fsid)));
	status = anon_wait_exit(actor);
	ATF_REQUIRE_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "actor: %#x", status);

	anon_fsid_devctl(&fsid, fsidstr, sizeof(fsidstr));
	dm = du = false;
	while (!du) {
		ATF_REQUIRE_MSG(devd_next(devd, ev, sizeof(ev)),
		    "devd closed the client");
		if (devd_is(ev, "MOUNT", fsidstr)) {
			dm = true;
			ATF_CHECK_MSG(strstr(ev, "mount-point=\"[anon]\"") !=
			    NULL, "devctl MOUNT: %s", ev);
		}
		if (devd_is(ev, "UNMOUNT", fsidstr))
			du = true;
	}
	ATF_CHECK_MSG(dm, "no devctl MOUNT before the UNMOUNT");
	/*
	 * EVFILT_FS hints are not per mount: any mount sets them.  The case
	 * runs alone (is.exclusive); devd's fsid and oes's pid and fstype
	 * attribute the events to this mount.
	 */
	vq = anon_vq_read(kq);
	ATF_CHECK((vq & VQ_MOUNT) != 0);
	ATF_CHECK((vq & VQ_UNMOUNT) != 0);

	om = ou = false;
	while (!ou) {
		ATF_REQUIRE_MSG(test_wait_event(oesfd, msg, -1) == 0,
		    "oes read: %s", strerror(errno));
		ATF_REQUIRE_MSG(msg->em_event != OES_EVENT_NOTIFY_LOST,
		    "oes lost events: the case cannot be judged");
		if (msg->em_process.ep_pid != actor)
			continue;
		if (msg->em_event == OES_EVENT_NOTIFY_MOUNT &&
		    strcmp(msg->em_event_data.mount.fstype, "tmpfs") == 0)
			om = true;
		if (msg->em_event == OES_EVENT_NOTIFY_UNMOUNT &&
		    strcmp(msg->em_event_data.unmount.fstype, "tmpfs") == 0)
			ou = true;
	}
	ATF_CHECK_MSG(om, "no NOTIFY_MOUNT before the NOTIFY_UNMOUNT");
	close(oesfd);
	close(kq);
	close(devd);
}

/* AM-16: no module load: a type not loaded is EOPNOTSUPP and stays so. */
ANON_CASE(am16_no_autoload,
    "AM-16: mount_anon of a type not loaded does not load it");
ATF_TC_BODY(am16_no_autoload, tc)
{
	struct anon_iov a;

	if (modfind("ext2fs") != -1)
		atf_tc_skip("ext2fs is loaded in this guest: nothing to prove");
	memset(&a, 0, sizeof(a));
	anon_iov_add(&a, "size", ANON_SIZE);
	refused(EOPNOTSUPP, "ext2fs", mount_anon("ext2fs", a.iov, a.n, -1, 0));
	ATF_CHECK_MSG(modfind("ext2fs") == -1, "mount_anon loaded ext2fs");
	ATF_CHECK_MSG(kldfind("ext2fs.ko") == -1,
	    "mount_anon loaded ext2fs.ko");
}

/*
 * AM-17: close contexts.  An anchor left only in an unreachable SCM_RIGHTS
 * cycle is released by the descriptor garbage collector's thread; one held
 * only by an exiting process is released at its exit.
 */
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

ANON_CASE(am17_close_contexts,
    "AM-17: an anchor in an unreachable SCM_RIGHTS cycle is released by "
    "the collector; one held by an exiting process at its exit");
ATF_TC_BODY(am17_close_contexts, tc)
{
	struct kevent kev;
	fsid_t fsid;
	pid_t pid;
	u_int base;
	int fd, go[2], kq, status, sv[2];
	char c;

	base = ANON_MOUNTS();

	/* The collector: a socket pair holding the anchor and each other. */
	fd = anon_tmpfs_req(0);
	anon_fsid_of(fd, &fsid);
	ATF_REQUIRE(socketpair(PF_LOCAL, SOCK_DGRAM, 0, sv) == 0);
	send_fd(sv[0], fd);
	send_fd(sv[0], sv[0]);
	send_fd(sv[1], sv[1]);
	kq = anon_vq_open();
	(void)anon_vq_read(kq);
	close(fd);
	close(sv[0]);
	close(sv[1]);
	ATF_CHECK(anon_listed(&fsid, NULL));
	/*
	 * The cycle's sockets are never detached, so nothing has scheduled the
	 * collector yet: the detach of another unix socket does, while rights
	 * are in flight.  Its unmount of the anchor's mount drops the gauge at
	 * the mountlist removal and then raises VQ_UNMOUNT; wait for those
	 * events, not a guessed delay.  Not for the mount's absence from
	 * getfsstat(2): that skips a mount whose unmount is still running
	 * (vfs_busy fails), before the removal.
	 */
	EV_SET(&kev, 0, EVFILT_FS, EV_ADD | EV_CLEAR, VQ_UNMOUNT, 0, NULL);
	ATF_REQUIRE(kevent(kq, &kev, 1, NULL, 0, NULL) == 0);
	ATF_REQUIRE(socketpair(PF_LOCAL, SOCK_DGRAM, 0, sv) == 0);
	close(sv[0]);
	close(sv[1]);
	while (ANON_MOUNTS() != base)
		ATF_REQUIRE(kevent(kq, NULL, 0, &kev, 1, NULL) == 1);
	ATF_CHECK(!anon_listed(&fsid, NULL));
	ATF_CHECK_EQ(0, ANON_ORPHANS());
	close(kq);

	/* Exit: the holder's exit closes the last anchor. */
	ATF_REQUIRE(pipe(go) == 0);
	fd = anon_tmpfs_req(0);
	anon_fsid_of(fd, &fsid);
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		close(go[1]);
		(void)read(go[0], &c, 1);
		_exit(0);
	}
	close(go[0]);
	close(fd);
	ATF_CHECK(anon_listed(&fsid, NULL));
	close(go[1]);
	status = anon_wait_exit(pid);
	ATF_CHECK(WIFEXITED(status));
	ATF_CHECK_MSG(!anon_listed(&fsid, NULL),
	    "the holder's exit left the mount");
	ATF_CHECK_EQ(base, ANON_MOUNTS());
}

/*
 * AM-18 (review 1 H1): no update reaches an anonymous mount.  A relative
 * fspath from a working directory at its root names it, and nmount
 * (MNT_UPDATE) is EINVAL for host root and for a jailed root with
 * allow.mount.tmpfs: the creator's flags stay, no MNT_UNION is set, and the
 * root reads to its end.
 */
static int
try_update(int fd, bool export)
{
	char buf[4096];
	struct statfs sfs;
	off_t base;
	int cwd, error;

	cwd = open(".", O_RDONLY | O_DIRECTORY);
	if (cwd < 0 || fchdir(fd) != 0)
		return (100);
	/*
	 * "export" only for host root: in a jail it is PRIV_VFS_MOUNT_EXPORTED,
	 * refused EPERM before any update is looked at.
	 */
	if (export)
		error = anon_nmount("tmpfs", ".", "tmpfs",
		    MNT_UPDATE | MNT_UNION, "export", NULL, NULL) == 0 ? 0 :
		    errno;
	else
		error = anon_nmount("tmpfs", ".", "tmpfs",
		    MNT_UPDATE | MNT_UNION, NULL) == 0 ? 0 : errno;
	if (fchdir(cwd) != 0)
		return (101);
	close(cwd);
	if (fstatfs(fd, &sfs) != 0)
		return (102);
	if ((sfs.f_flags & (MNT_RDONLY | MNT_NOSUID)) !=
	    (MNT_RDONLY | MNT_NOSUID) || (sfs.f_flags & MNT_UNION) != 0)
		return (103);
	base = 0;
	while (getdirentries(fd, buf, sizeof(buf), &base) > 0)
		;
	return (error);
}

static int
try_update_in_jail(void *arg)
{
	struct jail_try *j = arg;
	int error, fd;

	if (jail_setv(JAIL_CREATE | JAIL_ATTACH, "path", j->path,
	    "enforce_statfs", "1", "allow.mount", "true",
	    "allow.mount.tmpfs", "true", NULL) < 0)
		return (110);
	fd = anon_tmpfs(MOUNT_ANON_RDONLY, NULL);
	if (fd < 0)
		return (111);
	error = try_update(fd, false);
	close(fd);
	return (error);
}

ANON_CASE(am18_no_update,
    "AM-18: nmount(MNT_UPDATE) of an anonymous tmpfs is EINVAL, host and "
    "jailed root");
ATF_TC_BODY(am18_no_update, tc)
{
	struct jail_try j;
	char cwd[PATH_MAX];
	u_int base;
	int fd, rc;

	base = ANON_MOUNTS();
	fd = anon_tmpfs_req(MOUNT_ANON_RDONLY);
	rc = try_update(fd, true);
	ATF_CHECK_EQ_MSG(EINVAL, rc,
	    "host root: %d (100-103: setup, flags changed)", rc);
	close(fd);
	ATF_REQUIRE(getcwd(cwd, sizeof(cwd)) != NULL);
	memset(&j, 0, sizeof(j));
	j.path = cwd;
	rc = in_child(try_update_in_jail, &j);
	ATF_CHECK_EQ_MSG(EINVAL, rc,
	    "jailed root: %d (100-111: setup, flags changed)", rc);
	ATF_CHECK_EQ(base, ANON_MOUNTS());
}

/* AM-19 (review 1 M1): unmount(2) by name never finds an anonymous mount. */
ANON_CASE(am19_no_unmount_by_name,
    "AM-19: unmount(\"[anon]\") is EINVAL and the anonymous tmpfs stays");
ATF_TC_BODY(am19_no_unmount_by_name, tc)
{
	fsid_t fsid;
	u_int base;
	int fd;

	base = ANON_MOUNTS();
	fd = anon_tmpfs_req(0);
	anon_fsid_of(fd, &fsid);
	ATF_CHECK_ERRNO(EINVAL, unmount(ANON_FSPATH, MNT_FORCE) == -1);
	ATF_CHECK_ERRNO(EINVAL, unmount(ANON_FSPATH, 0) == -1);
	ATF_CHECK(anon_listed(&fsid, NULL));
	put_file(fd, "alive", "yes");
	close(fd);
	ATF_CHECK(!anon_listed(&fsid, NULL));
	ATF_CHECK_EQ(base, ANON_MOUNTS());
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, am1_lifecycle);
	ATF_TP_ADD_TC(tp, am2_scm_rights_keeps);
	ATF_TP_ADD_TC(tp, am3_open_file_doomed);
	ATF_TP_ADD_TC(tp, am4_options_and_flags);
	ATF_TP_ADD_TC(tp, am5_privilege);
	ATF_TP_ADD_TC(tp, am6a_capability_mode);
	ATF_TP_ADD_TC(tp, am9_unprivileged_last_close);
	ATF_TP_ADD_TC(tp, am11_statfs_names);
	ATF_TP_ADD_TC(tp, am13_nullfs_over_anon_tmpfs);
	ATF_TP_ADD_TC(tp, am13_unionfs_over_anon_tmpfs);
	ATF_TP_ADD_TC(tp, am15_events_in_pairs);
	ATF_TP_ADD_TC(tp, am16_no_autoload);
	ATF_TP_ADD_TC(tp, am17_close_contexts);
	ATF_TP_ADD_TC(tp, am18_no_update);
	ATF_TP_ADD_TC(tp, am19_no_unmount_by_name);
	return (atf_no_error());
}
