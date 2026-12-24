/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * Shared helpers for the anonymous-mount tests (design
 * anonymous-mounts-tmpfs-nullfs.md, section 5).  Every wait here is on an
 * event: a devd(8) client socket, an EVFILT_FS kevent, a child's exit, a
 * pipe, or a blocking read of an oes(4) client.  A wait that never ends is
 * bounded by the case's ATF timeout, never by a guessed delay.
 */

#ifndef _ANON_TEST_H_
#define	_ANON_TEST_H_

#include <sys/param.h>
#include <sys/event.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/wait.h>

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <atf-c.h>

#define	ANON_FSPATH	"[anon]"
#define	DEVD_PIPE	"/var/run/devd.seqpacket.pipe"

/* Build an nmount(2) iovec from name/value string pairs. */
struct anon_iov {
	struct iovec	iov[32];
	u_int		n;
};

static inline void
anon_iov_add(struct anon_iov *a, const char *name, const char *val)
{

	ATF_REQUIRE(a->n + 2 <= nitems(a->iov));
	a->iov[a->n].iov_base = __DECONST(char *, name);
	a->iov[a->n].iov_len = strlen(name) + 1;
	a->n++;
	a->iov[a->n].iov_base = __DECONST(char *, val);
	a->iov[a->n].iov_len = val == NULL ? 0 : strlen(val) + 1;
	a->n++;
}

/* A path mount of fstype on fspath; extra name/value pairs, NULL ended. */
static inline int
anon_nmount(const char *fstype, const char *fspath, const char *from,
    uint64_t flags, ...)
{
	struct anon_iov a;
	const char *name, *val;
	va_list ap;

	memset(&a, 0, sizeof(a));
	anon_iov_add(&a, "fstype", fstype);
	anon_iov_add(&a, "fspath", fspath);
	if (from != NULL)
		anon_iov_add(&a, "from", from);
	va_start(ap, flags);
	while ((name = va_arg(ap, const char *)) != NULL) {
		val = va_arg(ap, const char *);
		anon_iov_add(&a, name, val);
	}
	va_end(ap);
	return (nmount(a.iov, a.n, (int)flags));
}

/* Absolute path of name in the case's work directory. */
static inline void
anon_workpath(const char *name, char *buf, size_t len)
{
	char cwd[PATH_MAX];

	ATF_REQUIRE(getcwd(cwd, sizeof(cwd)) != NULL);
	ATF_REQUIRE((size_t)snprintf(buf, len, "%s/%s", cwd, name) < len);
}

static inline void
anon_mkdir(const char *path)
{

	ATF_REQUIRE_MSG(mkdir(path, 0755) == 0 || errno == EEXIST,
	    "mkdir %s: %s", path, strerror(errno));
}

/* Is a mount with this fsid on the mount list, and with which names? */
static inline bool
anon_listed(const fsid_t *fsid, struct statfs *out)
{
	struct statfs *sfs;
	int i, n;
	bool found;

	n = getfsstat(NULL, 0, MNT_NOWAIT);
	ATF_REQUIRE(n > 0);
	sfs = calloc(n + 16, sizeof(*sfs));
	ATF_REQUIRE(sfs != NULL);
	n = getfsstat(sfs, (long)(n + 16) * sizeof(*sfs), MNT_NOWAIT);
	ATF_REQUIRE(n > 0);
	found = false;
	for (i = 0; i < n; i++) {
		if (memcmp(&sfs[i].f_fsid, fsid, sizeof(*fsid)) != 0)
			continue;
		found = true;
		if (out != NULL)
			*out = sfs[i];
		break;
	}
	free(sfs);
	return (found);
}

/* Number of mounts on the list whose mount-on name is "[anon]". */
static inline int
anon_count(void)
{
	struct statfs *sfs;
	int c, i, n;

	n = getfsstat(NULL, 0, MNT_NOWAIT);
	ATF_REQUIRE(n > 0);
	sfs = calloc(n + 16, sizeof(*sfs));
	ATF_REQUIRE(sfs != NULL);
	n = getfsstat(sfs, (long)(n + 16) * sizeof(*sfs), MNT_NOWAIT);
	ATF_REQUIRE(n > 0);
	for (c = 0, i = 0; i < n; i++)
		if (strcmp(sfs[i].f_mntonname, ANON_FSPATH) == 0)
			c++;
	free(sfs);
	return (c);
}

static inline void
anon_fsid_of(int fd, fsid_t *fsid)
{
	struct statfs sfs;

	ATF_REQUIRE(fstatfs(fd, &sfs) == 0);
	*fsid = sfs.f_fsid;
}

/* The fsid as mount_devctl_event() prints it: "fsid=0x" + bytes. */
static inline void
anon_fsid_devctl(const fsid_t *fsid, char *buf, size_t len)
{
	const uint8_t *cp = (const uint8_t *)fsid;
	size_t i, off;

	off = snprintf(buf, len, "fsid=0x");
	for (i = 0; i < sizeof(*fsid) && off + 3 <= len; i++)
		off += snprintf(buf + off, len - off, "%02x", cp[i]);
}

/* The unmount(2) MNT_BYFSID name of a mount. */
static inline void
anon_fsid_name(const fsid_t *fsid, char *buf, size_t len)
{

	snprintf(buf, len, "FSID:%d:%d", fsid->val[0], fsid->val[1]);
}

/* sysctl int read and write; returns the old value. */
static inline int
anon_sysctl_int(const char *name, const int *newval)
{
	size_t len;
	int old;

	len = sizeof(old);
	ATF_REQUIRE_MSG(sysctlbyname(name, &old, &len, newval,
	    newval != NULL ? sizeof(*newval) : 0) == 0, "sysctl %s: %s", name,
	    strerror(errno));
	return (old);
}

/* A vfs gauge (vfs.anon_mounts, vfs.anon_orphans). */
static inline u_int
anon_gauge(const char *name)
{
	size_t len;
	u_int v;

	len = sizeof(v);
	ATF_REQUIRE_MSG(sysctlbyname(name, &v, &len, NULL, 0) == 0,
	    "%s: %s", name, strerror(errno));
	return (v);
}

#define	ANON_MOUNTS()	anon_gauge("vfs.anon_mounts")
#define	ANON_ORPHANS()	anon_gauge("vfs.anon_orphans")

/*
 * The errno each operation gives on a directory descriptor (0: success),
 * to compare an anchor whose mount another route unmounted with any
 * directory of a forcibly unmounted file system.
 */
struct dead_answers {
	int	fstat, openat, getdents, fchdir;
};

static inline void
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

/* fd answers as a directory of a forcibly unmounted path tmpfs at ctl. */
static inline void
anon_check_dead(int fd, const char *ctl)
{
	struct dead_answers want, got;
	int ctlfd;

	anon_mkdir(ctl);
	ATF_REQUIRE_MSG(anon_nmount("tmpfs", ctl, "tmpfs", MNT_NOSUID,
	    "size", "1m", NULL) == 0, "control tmpfs: %s", strerror(errno));
	ctlfd = open(ctl, O_RDONLY | O_DIRECTORY);
	ATF_REQUIRE(ctlfd >= 0);
	ATF_REQUIRE(unmount(ctl, MNT_FORCE) == 0);
	dead_answers(ctlfd, &want);
	close(ctlfd);
	dead_answers(fd, &got);
	ATF_CHECK_EQ_MSG(want.fstat, got.fstat, "fstat: %d, want %d",
	    got.fstat, want.fstat);
	ATF_CHECK_EQ_MSG(want.openat, got.openat, "openat: %d, want %d",
	    got.openat, want.openat);
	ATF_CHECK_EQ_MSG(want.getdents, got.getdents, "getdents: %d, want %d",
	    got.getdents, want.getdents);
	ATF_CHECK_EQ_MSG(want.fchdir, got.fchdir, "fchdir: %d, want %d",
	    got.fchdir, want.fchdir);
}

/* EVFILT_FS: the VQ_* hints raised since the last call. */
static inline int
anon_vq_open(void)
{
	struct kevent kev;
	int kq;

	kq = kqueue();
	ATF_REQUIRE(kq >= 0);
	EV_SET(&kev, 0, EVFILT_FS, EV_ADD | EV_CLEAR, VQ_MOUNT | VQ_UNMOUNT,
	    0, NULL);
	ATF_REQUIRE(kevent(kq, &kev, 1, NULL, 0, NULL) == 0);
	return (kq);
}

/*
 * Every hint raised since the last read.  The caller has made the events it
 * wants (synchronous mount and unmount calls) before it reads, so the knote
 * is active and kevent returns at once.
 */
static inline u_int
anon_vq_read(int kq)
{
	struct kevent kev;
	struct timespec zero = { 0, 0 };
	int n;

	n = kevent(kq, NULL, 0, &kev, 1, &zero);
	ATF_REQUIRE(n >= 0);
	return (n == 0 ? 0 : (u_int)kev.fflags);
}

/* Reap a child: blocks until it exits, returns its wait status. */
static inline int
anon_wait_exit(pid_t pid)
{
	int status;

	while (waitpid(pid, &status, 0) == -1)
		ATF_REQUIRE(errno == EINTR);
	return (status);
}

/*
 * devd(8) client.  devd forwards each devctl(4) event to every client.
 * The connection is synchronised with a marker event: a path tmpfs mount
 * and unmount in the work directory, whose UNMOUNT the client must see, so
 * that every later event is known to reach it.
 */
static inline bool
devd_next(int fd, char *buf, size_t len)
{
	ssize_t n;

	do {
		n = recv(fd, buf, len - 1, 0);
	} while (n < 0 && errno == EINTR);
	if (n <= 0)
		return (false);
	buf[n] = '\0';
	return (true);
}

static inline bool
devd_is(const char *ev, const char *type, const char *fsidstr)
{
	char want[32];

	snprintf(want, sizeof(want), "type=%s ", type);
	return (strstr(ev, "system=VFS") != NULL &&
	    strstr(ev, want) != NULL && strstr(ev, fsidstr) != NULL);
}

static inline int
devd_open(void)
{
	struct sockaddr_un sun;
	struct statfs sfs;
	char mdir[PATH_MAX], fsidstr[64], ev[2048];
	int fd;

	fd = socket(PF_LOCAL, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
	ATF_REQUIRE(fd >= 0);
	memset(&sun, 0, sizeof(sun));
	sun.sun_family = AF_LOCAL;
	strlcpy(sun.sun_path, DEVD_PIPE, sizeof(sun.sun_path));
	if (connect(fd, (struct sockaddr *)&sun, sizeof(sun)) != 0) {
		close(fd);
		atf_tc_skip("DEFERRED_GUEST_SETUP: devd is not running "
		    "(%s: %s)", DEVD_PIPE, strerror(errno));
	}
	anon_workpath("devd_marker", mdir, sizeof(mdir));
	anon_mkdir(mdir);
	ATF_REQUIRE_MSG(anon_nmount("tmpfs", mdir, "tmpfs", MNT_NOSUID,
	    "size", "1m", NULL) == 0, "marker tmpfs: %s", strerror(errno));
	ATF_REQUIRE(statfs(mdir, &sfs) == 0);
	ATF_REQUIRE(unmount(mdir, 0) == 0);
	anon_fsid_devctl(&sfs.f_fsid, fsidstr, sizeof(fsidstr));
	for (;;) {
		ATF_REQUIRE_MSG(devd_next(fd, ev, sizeof(ev)),
		    "devd closed the client before the marker arrived");
		if (devd_is(ev, "UNMOUNT", fsidstr))
			break;
	}
	return (fd);
}

#endif /* !_ANON_TEST_H_ */
