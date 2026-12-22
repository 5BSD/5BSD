/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * R's mounts (confine-and-learning-mode.md 5.2.2, 5.3.1; TA6, TA8):
 *
 *  - the root mirror: R, a read-only nullfs of the host's "/", nounixbypass
 *    and privlocks (K1);
 *  - further host mounts, mirrored lazily at their own host paths when the
 *    overlay's ensure() asks (once per device: the overlay records it and
 *    the controller calls dq_overlay_mirror_forget() when the mirror goes),
 *    parents first, with the same options; never devfs or fdescfs, nor a
 *    mount whose type is in mirror_exclude, at or under the staging root,
 *    or at or under another jail's path unless that path is in
 *    mirror_include (R2-H1);
 *  - teardown children first, and on VQ_UNMOUNT the record of a mirror
 *    whose host mount went away;
 *  - the session devfs with its ruleset made current and applied (R2-L7,
 *    R3-M2).
 *
 * Where a mirror goes (reviews 1-3).  The host mount of a device is found
 * by walking each getfsstat(2) name from the host "/" with O_NOFOLLOW (a
 * stale name under a directory a user renamed reaches nothing), and its
 * root is opened the same way and checked by fsid.  The mount itself is
 * made by the mounter, chrooted to R: a read-only nullfs of that verified
 * root descriptor (from "."), at the name inside R, with nocover (no mount
 * covers a mount root, R's own included).  The one new nullfs under R
 * must be at that name and be reached from R without a link; any other
 * landing is undone and ends the session, because nmount(2) has already
 * moved every root and working directory on the covered vnode
 * (mountcheckdirs) and that cannot be undone.  Unmounts go by fsid only,
 * a mount being picked by its recorded name as a string (review 2, H1).
 *
 * The other jails' paths (other_jails, 5.3.7) are read at start and again
 * on every EVFILT_JAIL NOTE_JAIL_CHILD event of prison 0
 * (cf_mirrors_jails_refresh, called by the controller): a jail is hidden
 * from the moment that event is read.  A refresh that cannot complete
 * (allocation) leaves the list unknown, and every name is then refused
 * (fail closed).
 *
 * ensure() runs on the overlay's worker threads under the overlay's mirror
 * mutex; ms_mtx orders it with the controller's VQ_UNMOUNT handling and the
 * teardown, ms_jlock (read) the policy's lookups with a refresh (write).
 */

#include <sys/param.h>
#include <sys/ioctl.h>
#include <sys/jail.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/uio.h>

#include <fs/devfs/devfs.h>

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <jail.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <unistd.h>

#include "bsdconfine.h"

static const char *const cf_mirror_opts[] = { "ro", "nounixbypass",
    "privlocks", NULL };
/*
 * A lazy mirror never covers a mount root (review 3, H1): not R's own root,
 * which a name resolving to "/" in the mounter's chroot would reach, nor
 * another mirror's.  Of host mounts stacked at one name, the one a walk
 * meets when the session first reaches the name is mirrored
 * (cf_mirror_ensure).  One case is refused (review 4, L1): a mount the host
 * stacks later over a mount this session has already mirrored gets EBUSY,
 * lookups into it fail and the session keeps showing the lower one; that
 * fails closed (an error, never another file system's content).
 */
static const char *const cf_lazy_opts[] = { "ro", "nounixbypass",
    "privlocks", "nocover", NULL };

/* File system types never mirrored, whatever mirror_exclude says (L2). */
static const char *const cf_never[] = { "devfs", "fdescfs" };

struct cf_mirror {
	char	 m_host[MNAMELEN];	/* the host mount's f_mntonname */
	fsid_t	 m_fsid;		/* the host mount's */
	fsid_t	 m_mfsid;		/* the mirror's */
	dev_t	 m_dev;			/* the host mount's device */
};

struct cf_mirrors {
	pthread_mutex_t	 ms_mtx;
	char		 ms_R[PATH_MAX];
	int		 ms_Rfd;	/* R, for the mount point walks */
	int		 ms_rootfd;	/* the host "/", for the source walks */
	char		 ms_staging[PATH_MAX];
	char *const	*ms_exclude;
	int		 ms_nexclude;
	char *const	*ms_include;
	int		 ms_ninclude;
	int		 ms_n, ms_cap;
	struct cf_mirror *ms_m;		/* in mount order: parents first */
	void		(*ms_forget)(void *, dev_t);
	void		*ms_forget_arg;
	/*
	 * Devices whose mirror went, told to ms_forget once ms_mtx is
	 * dropped: the overlay calls the ensure callback (which takes
	 * ms_mtx) under its own mirror lock, so that lock is never taken
	 * under ms_mtx.
	 */
	dev_t		*ms_gone;
	int		 ms_ngone, ms_capgone;
	bool		 ms_gone_lost;

	/* The mounter's socket, and how a failure ends the session. */
	int		 ms_msock;
	/* The test kernel's pause point (review 3, L2), or "". */
	char		 ms_pause[PATH_MAX];
	void		(*ms_fatal)(void *);
	void		*ms_fatal_arg;

	/* The other jails' paths (other_jails). */
	pthread_rwlock_t ms_jlock;
	char		**ms_jails;
	int		 ms_njails;
	bool		 ms_jails_unknown;
};

int
cf_nmount(const char *fstype, const char *from, const char *on,
    const char *const *flags)
{
	struct iovec iov[32];
	int n;

	n = 0;
#define	KV(k, v) do {							\
	iov[n].iov_base = __DECONST(char *, (k));			\
	iov[n].iov_len = strlen(k) + 1;					\
	n++;								\
	iov[n].iov_base = __DECONST(char *, (v));			\
	iov[n].iov_len = (v) == NULL ? 0 : strlen(v) + 1;		\
	n++;								\
} while (0)
	KV("fstype", fstype);
	KV("fspath", on);
	if (from != NULL)
		KV("from", from);
	for (; flags != NULL && *flags != NULL && n + 2 <= (int)nitems(iov);
	    flags++)
		KV(*flags, (const char *)NULL);
#undef KV
	return (nmount(iov, (u_int)n, 0) == 0 ? 0 : errno);
}

/* path is dir, or under it, by component. */
bool
cf_under(const char *path, const char *dir)
{
	size_t len;

	len = strlen(dir);
	while (len > 1 && dir[len - 1] == '/')
		len--;
	if (len == 1 && dir[0] == '/')
		return (true);
	return (strncmp(path, dir, len) == 0 &&
	    (path[len] == '\0' || path[len] == '/'));
}

/*
 * A forced unmount by fsid: unmount(2) with MNT_BYFSID takes the fsid as
 * the text "FSID:val0:val1", as umount(8) writes it.
 */
int
cf_unmount_fsid(const fsid_t *fsid)
{
	char buf[64];

	snprintf(buf, sizeof(buf), "FSID:%d:%d", fsid->val[0], fsid->val[1]);
	return (unmount(buf, MNT_FORCE | MNT_BYFSID));
}

/*
 * Unmount every mount whose recorded name is at or under dir, each by its
 * fsid (review 2, H1: a name is matched as a string, never looked up, so a
 * link a host user put on the way cannot turn it into another mount), the
 * latest mounted first: the mount list holds a child after its parent, as
 * vfs_unmountall relies on (review 3, L1; a name's length is not the
 * order after a rename).  Forced: what is left of a session belongs to no
 * one.  ENOENT is a mount already gone.  Returns the first other error.
 */
int
cf_unmount_under(const char *dir)
{
	struct statfs *m;
	fsid_t fsid;
	char name[MNAMELEN];
	int i, n, error;

	for (;;) {
		n = getmntinfo(&m, MNT_NOWAIT);
		if (n <= 0)
			return (errno);
		for (i = n - 1; i >= 0; i--)
			if (cf_under(m[i].f_mntonname, dir))
				break;
		if (i < 0)
			return (0);
		fsid = m[i].f_fsid;
		strlcpy(name, m[i].f_mntonname, sizeof(name));
		if (cf_unmount_fsid(&fsid) != 0 && errno != ENOENT) {
			error = errno;
			syslog(LOG_ERR, "unmount %s (by fsid): %s", name,
			    strerror(error));
			return (error);
		}
	}
}

struct cf_mirrors *
cf_mirrors_create(const char *R, const char *staging, char *const *exclude,
    int nexclude, char *const *include, int ninclude)
{
	struct cf_mirrors *ms;

	if ((ms = calloc(1, sizeof(*ms))) == NULL)
		return (NULL);
	pthread_mutex_init(&ms->ms_mtx, NULL);
	pthread_rwlock_init(&ms->ms_jlock, NULL);
	strlcpy(ms->ms_R, R, sizeof(ms->ms_R));
	strlcpy(ms->ms_staging, staging, sizeof(ms->ms_staging));
	ms->ms_exclude = exclude;
	ms->ms_nexclude = nexclude;
	ms->ms_include = include;
	ms->ms_ninclude = ninclude;
	ms->ms_msock = -1;
	ms->ms_Rfd = ms->ms_rootfd = -1;
	ms->ms_jails_unknown = true;	/* until the first refresh */
	return (ms);
}

void
cf_mirrors_set_forget(struct cf_mirrors *ms, void (*fn)(void *, dev_t),
    void *arg)
{

	pthread_mutex_lock(&ms->ms_mtx);
	ms->ms_forget = fn;
	ms->ms_forget_arg = arg;
	pthread_mutex_unlock(&ms->ms_mtx);
}

int
cf_mirror_root(struct cf_mirrors *ms)
{
	int error;

	if ((error = cf_nmount("nullfs", "/", ms->ms_R, cf_mirror_opts)) != 0)
		return (error);
	ms->ms_Rfd = open(ms->ms_R, O_SEARCH | O_DIRECTORY | O_CLOEXEC);
	ms->ms_rootfd = open("/", O_SEARCH | O_DIRECTORY | O_CLOEXEC);
	if (ms->ms_Rfd < 0 || ms->ms_rootfd < 0)
		return (errno);
	return (0);
}

/*
 * Read the other jails' paths: every jail but prison 0 and the sessions'
 * own (under the staging root) whose path mirror_include does not list.
 * On failure the list is unknown and cf_mirrors_hidden() hides everything.
 */
int
cf_mirrors_jails_refresh(struct cf_mirrors *ms)
{
	char jpath[MAXPATHLEN], **list, **grown;
	struct iovec iov[4];
	int jid, n, i, error;

	list = NULL;
	n = 0;
	jid = 0;
	error = 0;
	for (;;) {
		iov[0].iov_base = __DECONST(char *, "lastjid");
		iov[0].iov_len = sizeof("lastjid");
		iov[1].iov_base = &jid;
		iov[1].iov_len = sizeof(jid);
		iov[2].iov_base = __DECONST(char *, "path");
		iov[2].iov_len = sizeof("path");
		iov[3].iov_base = jpath;
		iov[3].iov_len = sizeof(jpath);
		if ((jid = jail_get(iov, 4, 0)) < 0) {
			if (errno != ENOENT)
				error = errno;
			break;
		}
		if (strcmp(jpath, "/") == 0 || cf_under(jpath, ms->ms_staging))
			continue;
		for (i = 0; i < ms->ms_ninclude; i++)
			if (strcmp(ms->ms_include[i], jpath) == 0)
				break;
		if (i < ms->ms_ninclude)
			continue;
		grown = reallocarray(list, (size_t)n + 1, sizeof(*list));
		if (grown == NULL) {
			error = ENOMEM;
			break;
		}
		list = grown;
		if ((list[n] = strdup(jpath)) == NULL) {
			error = ENOMEM;
			break;
		}
		n++;
	}
	pthread_rwlock_wrlock(&ms->ms_jlock);
	for (i = 0; i < ms->ms_njails; i++)
		free(ms->ms_jails[i]);
	free(ms->ms_jails);
	ms->ms_jails = list;
	ms->ms_njails = n;
	ms->ms_jails_unknown = error != 0;
	pthread_rwlock_unlock(&ms->ms_jlock);
	if (error != 0)
		syslog(LOG_ERR, "the jail list: %s: every name is refused",
		    strerror(error));
	return (error);
}

/*
 * A name the session must not see: the staging root (1), and other jails'
 * paths (2, the jail's path copied to jroot when it is not NULL).  -1 when
 * the jail list is unknown (the caller fails closed).
 */
int
cf_mirrors_hidden(struct cf_mirrors *ms, const char *path, char *jroot,
    size_t jlen)
{
	int i, hit;

	if (cf_under(path, ms->ms_staging))
		return (1);
	pthread_rwlock_rdlock(&ms->ms_jlock);
	hit = ms->ms_jails_unknown ? -1 : 0;
	for (i = 0; hit == 0 && i < ms->ms_njails; i++)
		if (cf_under(path, ms->ms_jails[i])) {
			hit = 2;
			if (jroot != NULL)
				strlcpy(jroot, ms->ms_jails[i], jlen);
		}
	pthread_rwlock_unlock(&ms->ms_jlock);
	return (hit);
}

static bool
cf_excluded(struct cf_mirrors *ms, const struct statfs *sf)
{
	size_t k;
	int i;

	for (k = 0; k < nitems(cf_never); k++)
		if (strcmp(sf->f_fstypename, cf_never[k]) == 0)
			return (true);
	for (i = 0; i < ms->ms_nexclude; i++)
		if (strcmp(sf->f_fstypename, ms->ms_exclude[i]) == 0)
			return (true);
	return (cf_mirrors_hidden(ms, sf->f_mntonname, NULL, 0) != 0);
}

/*
 * Walk rel (no leading "/") from dirfd one component at a time, never
 * following a symbolic link; the final directory's descriptor, or -1 with
 * errno (ELOOP/ENOTDIR for a link on the way).
 */
int
cf_walk_nofollow(int dirfd, const char *rel)
{
	char buf[PATH_MAX], *p, *c;
	int fd, nfd;

	if (strlcpy(buf, rel, sizeof(buf)) >= sizeof(buf)) {
		errno = ENAMETOOLONG;
		return (-1);
	}
	fd = openat(dirfd, ".", O_SEARCH | O_DIRECTORY | O_CLOEXEC);
	for (p = buf; fd >= 0 && (c = strsep(&p, "/")) != NULL;) {
		if (*c == '\0')
			continue;
		if (strcmp(c, "..") == 0 || strcmp(c, ".") == 0) {
			(void)close(fd);
			errno = EINVAL;
			return (-1);
		}
		nfd = openat(fd, c, O_SEARCH | O_DIRECTORY | O_NOFOLLOW |
		    O_CLOEXEC);
		(void)close(fd);
		fd = nfd;
	}
	return (fd);
}

static bool
cf_fsid_eq(const fsid_t *a, const fsid_t *b)
{

	return (memcmp(a, b, sizeof(*a)) == 0);
}

/*
 * Mirror the host mount sf at its own path in R (M2's rules, above).
 * Called with ms_mtx held.
 */
/*
 * The session cannot go on safely: tell the controller (it ends the
 * session, as an unknown jail list does).
 */
static void
cf_mirrors_fail(struct cf_mirrors *ms, const char *why)
{

	syslog(LOG_CRIT, "%s: the session ends", why);
	if (ms->ms_fatal != NULL)
		ms->ms_fatal(ms->ms_fatal_arg);
}

/* Unmount one of this session's mirrors by fsid; failing that, end. */
static int
cf_mirror_undo(struct cf_mirrors *ms, const fsid_t *fsid, const char *name)
{
	fsid_t f;
	char n[MNAMELEN];
	int error;

	f = *fsid;
	strlcpy(n, name, sizeof(n));
	if (cf_unmount_fsid(&f) == 0)
		return (0);
	error = errno;
	syslog(LOG_CRIT, "unmount %s (by fsid): %s", n, strerror(error));
	cf_mirrors_fail(ms, "a mirror could not be undone");
	return (error);
}

/*
 * The mounter (review 2, M1), a child of the controller forked before
 * the overlay's threads: chrooted to R, it serves one request at a time,
 * {the host mount's name, its root's descriptor}, with a read-only nullfs
 * of that descriptor (its working directory, from ".") at the name inside
 * R.  The answer is the errno.  Descriptors: 3 its socket, 4 R.
 */
void
cf_mounter_main(void)
{
	struct msghdr msg;
	struct cmsghdr *cm;
	struct iovec iov;
	char name[MNAMELEN], cbuf[CMSG_SPACE(sizeof(int))];
	ssize_t n;
	int fd, error;

	if (fchroot(4) != 0 || chdir("/") != 0)
		_exit(1);
	(void)close(4);
	for (;;) {
		memset(&msg, 0, sizeof(msg));
		iov.iov_base = name;
		iov.iov_len = sizeof(name) - 1;
		msg.msg_iov = &iov;
		msg.msg_iovlen = 1;
		msg.msg_control = cbuf;
		msg.msg_controllen = sizeof(cbuf);
		n = recvmsg(3, &msg, MSG_CMSG_CLOEXEC);
		if (n <= 0)
			_exit(0);
		name[n] = '\0';
		fd = -1;
		cm = CMSG_FIRSTHDR(&msg);
		if (cm != NULL && cm->cmsg_level == SOL_SOCKET &&
		    cm->cmsg_type == SCM_RIGHTS &&
		    cm->cmsg_len == CMSG_LEN(sizeof(int)))
			memcpy(&fd, CMSG_DATA(cm), sizeof(int));
		if (fd < 0 || name[0] != '/')
			error = EINVAL;
		else if (fchdir(fd) != 0)
			error = errno;
		else
			error = cf_nmount("nullfs", ".", name, cf_lazy_opts);
		if (fd >= 0)
			(void)close(fd);
		(void)chdir("/");
		if (send(3, &error, sizeof(error), 0) != sizeof(error))
			_exit(0);
	}
}

void
cf_mirrors_set_mounter(struct cf_mirrors *ms, int sock,
    void (*fatal)(void *), void *arg)
{

	pthread_mutex_lock(&ms->ms_mtx);
	ms->ms_msock = sock;
	ms->ms_fatal = fatal;
	ms->ms_fatal_arg = arg;
	pthread_mutex_unlock(&ms->ms_mtx);
}

/*
 * A test kernel's pause points (review 3, L2; core-a-r5): when the test
 * made the FIFO <base>.at, the controller writes what (and its pid) to it
 * (the open waits for the test to read) and then waits for a byte on
 * <base>.go.  Blocking opens and reads only: no polling.  Only on a kernel
 * built with options DQ_TEST_OPEN (debug.dq.unverified_open exists), which
 * is never published (sys/conf/test-options).
 */
bool
cf_test_kernel(void)
{
	size_t len;

	return (sysctlbyname("debug.dq.unverified_open", NULL, &len, NULL,
	    0) == 0);
}

void
cf_test_pause_at(const char *base, const char *what)
{
	char at[PATH_MAX], go[PATH_MAX], b;
	struct stat st;
	int fd;

	snprintf(at, sizeof(at), "%s.at", base);
	snprintf(go, sizeof(go), "%s.go", base);
	if (lstat(at, &st) != 0 || !S_ISFIFO(st.st_mode))
		return;
	if ((fd = open(at, O_WRONLY | O_CLOEXEC)) >= 0) {
		(void)dprintf(fd, "%s %d\n", what, (int)getpid());
		(void)close(fd);
	}
	if ((fd = open(go, O_RDONLY | O_CLOEXEC)) >= 0) {
		(void)read(fd, &b, 1);
		(void)close(fd);
	}
}

/*
 * The mirror pause point, between the source walk and the mount: base
 * <CF_TEST_PAUSE_DIR>/<sid>, what the host mount's name.
 */
void
cf_mirrors_set_pause(struct cf_mirrors *ms, const char *sid)
{

	if (!cf_test_kernel())
		return;
	snprintf(ms->ms_pause, sizeof(ms->ms_pause), "%s/%s",
	    CF_TEST_PAUSE_DIR, sid);
}

static void
cf_test_pause(struct cf_mirrors *ms, const char *host)
{

	if (ms->ms_pause[0] != '\0')
		cf_test_pause_at(ms->ms_pause, host);
}

/* Ask the mounter (under ms_mtx: one request at a time). */
static int
cf_mounter_call(struct cf_mirrors *ms, int srcfd, const char *name)
{
	struct msghdr msg;
	struct cmsghdr *cm;
	struct iovec iov;
	char cbuf[CMSG_SPACE(sizeof(int))];
	int error;

	if (ms->ms_msock < 0)
		return (ENXIO);
	memset(&msg, 0, sizeof(msg));
	memset(cbuf, 0, sizeof(cbuf));
	iov.iov_base = __DECONST(char *, name);
	iov.iov_len = strlen(name);
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	msg.msg_control = cbuf;
	msg.msg_controllen = sizeof(cbuf);
	cm = CMSG_FIRSTHDR(&msg);
	cm->cmsg_level = SOL_SOCKET;
	cm->cmsg_type = SCM_RIGHTS;
	cm->cmsg_len = CMSG_LEN(sizeof(int));
	memcpy(CMSG_DATA(cm), &srcfd, sizeof(int));
	if (sendmsg(ms->ms_msock, &msg, MSG_NOSIGNAL) < 0 ||
	    recv(ms->ms_msock, &error, sizeof(error), 0) != sizeof(error)) {
		cf_mirrors_fail(ms, "the mounter is gone");
		return (EIO);
	}
	return (error);
}

static int
cf_mirror_add(struct cf_mirrors *ms, const struct statfs *sf)
{
	struct cf_mirror *grown;
	struct statfs ssf, msf, *before, *after;
	struct stat sst, mst;
	char on[PATH_MAX], host[MNAMELEN];
	const char *rel, *why;
	int srcfd, onfd, upfd, nb, na, i, j, error, nnew, at;
	fsid_t mfsid, hfsid, *bf;

	/* getmntinfo(3)'s buffer is reused below: keep what is needed. */
	strlcpy(host, sf->f_mntonname, sizeof(host));
	hfsid = sf->f_fsid;
	if (ms->ms_n == ms->ms_cap) {
		grown = reallocarray(ms->ms_m, (size_t)ms->ms_cap + 16,
		    sizeof(*ms->ms_m));
		if (grown == NULL)
			return (ENOMEM);
		ms->ms_m = grown;
		ms->ms_cap += 16;
	}
	if (snprintf(on, sizeof(on), "%s%s", ms->ms_R, host) >=
	    (int)sizeof(on))
		return (ENAMETOOLONG);
	rel = host + 1;
	/* The source: that mount's root, reached without a link. */
	if ((srcfd = cf_walk_nofollow(ms->ms_rootfd, rel)) < 0)
		return (errno == ELOOP || errno == ENOTDIR ? EACCES : errno);
	upfd = openat(srcfd, "..", O_SEARCH | O_DIRECTORY | O_CLOEXEC);
	error = 0;
	if (fstatfs(srcfd, &ssf) != 0 || fstat(srcfd, &sst) != 0 ||
	    upfd < 0 || fstatfs(upfd, &msf) != 0)
		error = errno;
	else if (!cf_fsid_eq(&ssf.f_fsid, &hfsid) ||
	    cf_fsid_eq(&msf.f_fsid, &hfsid))
		error = EACCES;		/* not that mount's root */
	if (upfd >= 0)
		(void)close(upfd);
	if (error != 0) {
		(void)close(srcfd);
		return (error);
	}
	/*
	 * The mount, by the mounter (review 2, M1): chrooted to R, it mounts
	 * a nullfs of the verified source descriptor (from ".", its working
	 * directory) on the name inside R, with nocover.  The mounts under R
	 * are this controller's alone (one at a time, under ms_mtx), so the
	 * new one is the nullfs under R, R itself included, that was not
	 * there before (review 2, M2: never another session's, whose names
	 * are under its own R).  It must be exactly one, at on, and reached
	 * from R without a link; anything else is undone and ends the
	 * session (review 3, H1): nmount(2) has already moved every root and
	 * working directory on the covered vnode, which no unmount undoes.
	 */
	nb = getmntinfo(&before, MNT_NOWAIT);
	if (nb <= 0 || (bf = calloc((size_t)nb, sizeof(*bf))) == NULL) {
		(void)close(srcfd);
		return (nb <= 0 ? EIO : ENOMEM);
	}
	for (i = 0; i < nb; i++)
		bf[i] = before[i].f_fsid;
	cf_test_pause(ms, host);
	error = cf_mounter_call(ms, srcfd, host);
	(void)close(srcfd);
	na = getmntinfo(&after, MNT_NOWAIT);
	if (na <= 0) {
		free(bf);
		if (error == 0) {
			cf_mirrors_fail(ms, "the mount table could not be "
			    "read after a mirror's mount");
			return (EIO);
		}
		return (error);
	}
	nnew = 0;
	at = -1;
	for (i = 0; i < na; i++) {
		if (strcmp(after[i].f_fstypename, "nullfs") != 0 ||
		    !cf_under(after[i].f_mntonname, ms->ms_R))
			continue;
		for (j = 0; j < nb; j++)
			if (cf_fsid_eq(&bf[j], &after[i].f_fsid))
				break;
		if (j < nb)
			continue;
		nnew++;
		if (strcmp(after[i].f_mntonname, on) == 0)
			at = i;
	}
	if (nnew == 0 && error != 0) {
		/* Nothing was mounted (nocover's EBUSY, among others). */
		free(bf);
		return (error);
	}
	why = NULL;
	if (nnew == 0)
		why = "a mirror the mounter reported made was not found";
	else if (nnew > 1 || at < 0)
		why = "a mirror landed where it was not asked for";
	else if (error != 0)
		why = "a mirror the mounter did not answer for was made";
	if (why != NULL) {
		for (i = 0; i < na; i++) {
			if (strcmp(after[i].f_fstypename, "nullfs") != 0 ||
			    !cf_under(after[i].f_mntonname, ms->ms_R))
				continue;
			for (j = 0; j < nb; j++)
				if (cf_fsid_eq(&bf[j], &after[i].f_fsid))
					break;
			if (j < nb)
				continue;
			syslog(LOG_ERR, "mirror of %s landed at %s: unmounted",
			    host, after[i].f_mntonname);
			(void)cf_mirror_undo(ms, &after[i].f_fsid,
			    after[i].f_mntonname);
		}
		free(bf);
		cf_mirrors_fail(ms, why);
		return (EACCES);
	}
	free(bf);
	mfsid = after[at].f_fsid;
	/* Walk the mount point again: it must be the new mirror of the root. */
	if ((onfd = cf_walk_nofollow(ms->ms_Rfd, rel)) < 0)
		error = EACCES;
	else {
		if (fstatfs(onfd, &msf) != 0 || fstat(onfd, &mst) != 0)
			error = errno;
		else if (!cf_fsid_eq(&msf.f_fsid, &mfsid) ||
		    mst.st_ino != sst.st_ino)
			error = EACCES;
		(void)close(onfd);
	}
	if (error != 0) {
		syslog(LOG_ERR, "mirror of %s at %s is not reached without "
		    "a link: unmounted", host, on);
		(void)cf_mirror_undo(ms, &mfsid, on);
		cf_mirrors_fail(ms, "a mirror was reached through a link");
		return (error);
	}
	strlcpy(ms->ms_m[ms->ms_n].m_host, host, sizeof(ms->ms_m[0].m_host));
	ms->ms_m[ms->ms_n].m_fsid = hfsid;
	ms->ms_m[ms->ms_n].m_mfsid = mfsid;
	ms->ms_m[ms->ms_n].m_dev = sst.st_dev;
	ms->ms_n++;
	return (0);
}

static bool
cf_mirrored(struct cf_mirrors *ms, const fsid_t *fsid)
{
	int i;

	for (i = 0; i < ms->ms_n; i++)
		if (cf_fsid_eq(&ms->ms_m[i].m_fsid, fsid))
			return (true);
	return (false);
}

/*
 * dq_overlay_set_mirror's callback: mirror the host mount whose root's
 * st_dev is dev, and every
 * unmirrored mount on the way to it, shortest name first.  ENOENT for a
 * mount the session may not see.
 */
/*
 * The mount whose root a no-link walk of the first len bytes of name
 * reaches, by fsid among those recorded at that name; -1 for none (the
 * name is stale for all of them, or a link is on the way).
 */
static int
cf_mount_at(struct cf_mirrors *ms, const struct statfs *mnts, int n,
    const char *name, size_t len)
{
	char path[MNAMELEN];
	struct statfs sf;
	int fd, j, at;

	if (len >= sizeof(path))
		return (-1);
	memcpy(path, name, len);
	path[len] = '\0';
	if ((fd = cf_walk_nofollow(ms->ms_rootfd, path + 1)) < 0)
		return (-1);
	at = -1;
	if (fstatfs(fd, &sf) == 0)
		for (j = 0; j < n; j++)
			if (strcmp(mnts[j].f_mntonname, path) == 0 &&
			    cf_fsid_eq(&mnts[j].f_fsid, &sf.f_fsid))
				at = j;
	(void)close(fd);
	return (at);
}

int
cf_mirror_ensure(void *arg, dev_t dev)
{
	struct cf_mirrors *ms = arg;
	struct statfs *mnts, *m;
	size_t len, tl;
	int i, n, error, target, top;

	pthread_mutex_lock(&ms->ms_mtx);
	error = ENOENT;
	mnts = NULL;
	n = getmntinfo(&m, MNT_NOWAIT);
	if (n <= 0) {
		error = EIO;
		goto out;
	}
	/* A copy: cf_mirror_add reads the mount table again. */
	if ((mnts = calloc((size_t)n, sizeof(*mnts))) == NULL) {
		error = ENOMEM;
		goto out;
	}
	memcpy(mnts, m, (size_t)n * sizeof(*mnts));
	/*
	 * The mount of that device: its root, reached from the host "/" with
	 * no link followed (a stale name reaches nothing or another device).
	 */
	target = -1;
	for (i = 0; i < n; i++) {
		struct stat st;
		struct statfs tsf;
		int fd;

		if (strcmp(mnts[i].f_mntonname, "/") == 0)
			continue;
		fd = cf_walk_nofollow(ms->ms_rootfd, mnts[i].f_mntonname + 1);
		if (fd < 0)
			continue;
		/* That device's mount, and the entry the walk reached (L2). */
		if (fstat(fd, &st) == 0 && st.st_dev == dev &&
		    fstatfs(fd, &tsf) == 0 &&
		    cf_fsid_eq(&tsf.f_fsid, &mnts[i].f_fsid))
			target = i;
		(void)close(fd);
	}
	if (target < 0)
		goto out;
	if (cf_excluded(ms, &mnts[target]))
		goto out;
	tl = strlen(mnts[target].f_mntonname);
	/*
	 * Parents first: for each name that is a prefix of the target's, the
	 * mount a walk of that name meets now, without a link (review 4, L2:
	 * mount-list order is mount order, not visibility, and a renamed
	 * directory can leave a later mount with a stale name): the target
	 * itself at its own length, which its walk verified; for a parent,
	 * the mount whose fsid the walk of the parent's name reaches.  Mounts
	 * that one covers, and stale names, are never mirrored.
	 */
	for (len = 2; len <= tl; len++) {
		if (mnts[target].f_mntonname[len] != '\0' &&
		    mnts[target].f_mntonname[len] != '/')
			continue;
		top = len == tl ? target : cf_mount_at(ms, mnts, n,
		    mnts[target].f_mntonname, len);
		if (top < 0 || cf_mirrored(ms, &mnts[top].f_fsid))
			continue;
		if (cf_excluded(ms, &mnts[top]))
			goto out;
		if ((error = cf_mirror_add(ms, &mnts[top])) != 0) {
			syslog(LOG_ERR, "mirror %s: %s",
			    mnts[top].f_mntonname, strerror(error));
			goto out;
		}
	}
	error = 0;
out:
	pthread_mutex_unlock(&ms->ms_mtx);
	free(mnts);
	return (error);
}

/*
 * Forget the mirror at index i and every mirror under it, unmounting what
 * is still mounted; the overlay asks again for those devices.  ms_mtx held.
 */
/* Record dev for ms_forget (under ms_mtx). */
static void
cf_mirror_gone(struct cf_mirrors *ms, dev_t dev)
{
	dev_t *grown;

	if (ms->ms_ngone == ms->ms_capgone) {
		grown = reallocarray(ms->ms_gone, (size_t)ms->ms_capgone + 8,
		    sizeof(*grown));
		if (grown == NULL) {
			ms->ms_gone_lost = true;
			return;
		}
		ms->ms_gone = grown;
		ms->ms_capgone += 8;
	}
	ms->ms_gone[ms->ms_ngone++] = dev;
}

static void
cf_mirror_drop(struct cf_mirrors *ms, int i)
{
	char on[PATH_MAX];
	char host[MNAMELEN];
	int j, k;

	strlcpy(host, ms->ms_m[i].m_host, sizeof(host));
	(void)snprintf(on, sizeof(on), "%s%s", ms->ms_R, host);
	if (cf_unmount_under(on) != 0)
		cf_mirrors_fail(ms, "a mirror could not be unmounted");
	for (j = k = 0; j < ms->ms_n; j++) {
		if (!cf_under(ms->ms_m[j].m_host, host)) {
			ms->ms_m[k++] = ms->ms_m[j];
			continue;
		}
		if (ms->ms_forget != NULL)
			cf_mirror_gone(ms, ms->ms_m[j].m_dev);
	}
	ms->ms_n = k;
}

/*
 * EVFILT_FS VQ_UNMOUNT: drop the record of every mirror whose host mount
 * is gone (by fsid) or which is itself gone (the kernel's recursive forced
 * unmount takes it with the host mount).
 */
int
cf_mirrors_vq_unmount(struct cf_mirrors *ms)
{
	struct statfs *mnts;
	void (*fn)(void *, dev_t);
	void *arg;
	dev_t *gone;
	int i, j, n, ngone;
	bool host, mirror, lost;

	pthread_mutex_lock(&ms->ms_mtx);
	n = getmntinfo(&mnts, MNT_NOWAIT);
	for (i = 0; n > 0 && i < ms->ms_n; i++) {
		host = mirror = false;
		for (j = 0; j < n; j++) {
			if (cf_fsid_eq(&mnts[j].f_fsid, &ms->ms_m[i].m_fsid))
				host = true;
			if (cf_fsid_eq(&mnts[j].f_fsid, &ms->ms_m[i].m_mfsid))
				mirror = true;
		}
		if (!host || !mirror) {
			syslog(LOG_INFO, "host mount %s or its mirror is gone: "
			    "the mirror is dropped", ms->ms_m[i].m_host);
			cf_mirror_drop(ms, i);
			i = -1;		/* the list changed: from the start */
		}
	}
	gone = ms->ms_gone;
	ngone = ms->ms_ngone;
	lost = ms->ms_gone_lost;
	ms->ms_gone = NULL;
	ms->ms_ngone = ms->ms_capgone = 0;
	ms->ms_gone_lost = false;
	fn = ms->ms_forget;
	arg = ms->ms_forget_arg;
	pthread_mutex_unlock(&ms->ms_mtx);
	for (i = 0; fn != NULL && i < ngone; i++)
		fn(arg, gone[i]);
	free(gone);
	if (lost)	/* review 2, L7: fail closed */
		cf_mirrors_fail(ms, "a dropped mirror could not be "
		    "recorded for the overlay");
	return (0);
}

/* Every lazily made mirror, children first (seal step 5). */
void
cf_mirrors_teardown(struct cf_mirrors *ms)
{

	pthread_mutex_lock(&ms->ms_mtx);
	ms->ms_forget = NULL;
	while (ms->ms_n > 0)
		cf_mirror_drop(ms, ms->ms_n - 1);
	/* R's own unmount (the controller's, next) needs these closed. */
	if (ms->ms_Rfd >= 0)
		(void)close(ms->ms_Rfd);
	if (ms->ms_rootfd >= 0)
		(void)close(ms->ms_rootfd);
	ms->ms_Rfd = ms->ms_rootfd = -1;
	pthread_mutex_unlock(&ms->ms_mtx);
}

/*
 * The ruleset number for a name: a number as is, otherwise the
 * "[name=N]" header of devfs.rules(5) in the defaults or the local file.
 */
int
cf_devfs_ruleset_resolve(const char *name)
{
	static const char *const files[] = { CF_DEVFS_RULES_LOCAL,
	    CF_DEVFS_RULES };
	char line[256], *p, *e;
	size_t nl, i;
	long v;
	FILE *fp;

	v = strtol(name, &e, 10);
	if (*name != '\0' && *e == '\0')
		return (v > 0 && v < 65536 ? (int)v : -1);
	nl = strlen(name);
	for (i = 0; i < nitems(files); i++) {
		if ((fp = fopen(files[i], "re")) == NULL)
			continue;
		while (fgets(line, sizeof(line), fp) != NULL) {
			p = line;
			while (isspace((unsigned char)*p))
				p++;
			if (*p != '[' || strncmp(p + 1, name, nl) != 0 ||
			    p[1 + nl] != '=')
				continue;
			v = strtol(p + 2 + nl, &e, 10);
			if (*e == ']' && v > 0 && v < 65536) {
				fclose(fp);
				return ((int)v);
			}
		}
		fclose(fp);
	}
	return (-1);
}

/*
 * The session devfs (TA8): mount it, make the ruleset its current one
 * (DEVFSIO_SUSE, so nodes created later get it too) and apply it to the
 * nodes there are (DEVFSIO_SAPPLY), as jail(8) does.  A ruleset with no
 * rules (rc never loaded it) would show every host device: refused.
 */
int
cf_devfs_setup(const char *devdir, int ruleset)
{
	struct devfs_rule dr;
	devfs_rsnum rs;
	int fd, error;

	error = cf_nmount("devfs", "devfs", devdir, NULL);
	if (error != 0)
		return (error);
	fd = open(devdir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (fd < 0)
		return (errno);
	rs = (devfs_rsnum)ruleset;
	memset(&dr, 0, sizeof(dr));
	dr.dr_magic = DEVFS_MAGIC;
	dr.dr_id = mkrid(rs, 0);
	if (ioctl(fd, DEVFSIO_RGETNEXT, &dr) != 0 ||
	    rid2rsn(dr.dr_id) != rs) {
		syslog(LOG_ERR, "devfs ruleset %d has no rules: refused",
		    ruleset);
		(void)close(fd);
		return (ENOENT);
	}
	if (ioctl(fd, DEVFSIO_SUSE, &rs) != 0 ||
	    ioctl(fd, DEVFSIO_SAPPLY, &rs) != 0) {
		error = errno;
		(void)close(fd);
		return (error);
	}
	(void)close(fd);
	return (0);
}
