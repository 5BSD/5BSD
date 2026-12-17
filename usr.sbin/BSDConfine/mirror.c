/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * R's mounts (confine-and-learning-mode.md 5.2.2, 5.3.1; TA6, TA8):
 *
 *  - the root mirror: R, a read-only nullfs of the host's "/", nounixbypass
 *    and privlocks (K1);
 *  - further host mounts, mirrored lazily at their own host paths when the
 *    overlay's ensure() asks, parents first, with the same options; never a
 *    mount whose type is in mirror_exclude, at or under the staging root,
 *    or at or under another jail's path unless that path is in
 *    mirror_include (R2-H1);
 *  - teardown children first, and on VQ_UNMOUNT the mirror of a host
 *    mount that went away;
 *  - the session devfs with its ruleset made current and applied (R2-L7,
 *    R3-M2).
 *
 * ensure() runs on the overlay's worker threads; one mutex orders it with
 * the controller's VQ_UNMOUNT handling and the teardown.
 */

#include <sys/param.h>
#include <sys/ioctl.h>
#include <sys/jail.h>
#include <sys/mount.h>
#include <sys/stat.h>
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

static void	cf_mirror_drop(struct cf_mirrors *ms, int i);

static const char *const cf_mirror_opts[] = { "ro", "nounixbypass",
    "privlocks", NULL };

struct cf_mirror {
	char	 m_host[MNAMELEN];	/* the host mount's f_mntonname */
	fsid_t	 m_fsid;		/* the host mount's */
	dev_t	 m_dev;			/* st_dev of its root */
};

struct cf_mirrors {
	pthread_mutex_t	 ms_mtx;
	char		 ms_R[PATH_MAX];
	char		 ms_staging[PATH_MAX];
	char *const	*ms_exclude;
	int		 ms_nexclude;
	char *const	*ms_include;
	int		 ms_ninclude;
	int		 ms_n, ms_cap;
	struct cf_mirror *ms_m;		/* in mount order: parents first */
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
static bool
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
 * Unmount every mount at or under dir, the deepest first (the longest
 * name, so children go before their parents).  Forced: what is left of a
 * session belongs to no one.  Returns the first error, after trying all.
 */
int
cf_unmount_under(const char *dir)
{
	struct statfs *m;
	int i, n, best, error, first;
	size_t bl;

	first = 0;
	for (;;) {
		n = getmntinfo(&m, MNT_NOWAIT);
		if (n <= 0)
			return (errno);
		best = -1;
		bl = 0;
		for (i = 0; i < n; i++)
			if (cf_under(m[i].f_mntonname, dir) &&
			    strlen(m[i].f_mntonname) >= bl) {
				bl = strlen(m[i].f_mntonname);
				best = i;
			}
		if (best < 0)
			return (first);
		if (unmount(m[best].f_mntonname, MNT_FORCE) != 0) {
			error = errno;
			syslog(LOG_ERR, "unmount %s: %m", m[best].f_mntonname);
			if (first == 0)
				first = error;
			/* By fsid, once: a covered name cannot be named. */
			if (unmount((char *)&m[best].f_fsid,
			    MNT_FORCE | MNT_BYFSID) != 0)
				return (first);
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
	strlcpy(ms->ms_R, R, sizeof(ms->ms_R));
	strlcpy(ms->ms_staging, staging, sizeof(ms->ms_staging));
	ms->ms_exclude = exclude;
	ms->ms_nexclude = nexclude;
	ms->ms_include = include;
	ms->ms_ninclude = ninclude;
	return (ms);
}

int
cf_mirror_root(struct cf_mirrors *ms)
{

	return (cf_nmount("nullfs", "/", ms->ms_R, cf_mirror_opts));
}

/*
 * Another jail's path (not prison 0's, not a session's own: those are
 * under the staging root) that mirror_include does not list.  Read with
 * lastjid iteration each time, so jails made after the session started
 * count too (5.3.1).
 */
bool
cf_mirrors_jail_path(struct cf_mirrors *ms, const char *path)
{
	char jpath[MAXPATHLEN];
	struct iovec iov[4];
	int jid, i;
	bool hit;

	hit = false;
	jid = 0;
	for (;;) {
		iov[0].iov_base = __DECONST(char *, "lastjid");
		iov[0].iov_len = sizeof("lastjid");
		iov[1].iov_base = &jid;
		iov[1].iov_len = sizeof(jid);
		iov[2].iov_base = __DECONST(char *, "path");
		iov[2].iov_len = sizeof("path");
		iov[3].iov_base = jpath;
		iov[3].iov_len = sizeof(jpath);
		jid = jail_get(iov, 4, 0);
		if (jid < 0)
			break;
		if (strcmp(jpath, "/") == 0 ||
		    cf_under(jpath, ms->ms_staging) ||
		    !cf_under(path, jpath))
			continue;
		for (i = 0; i < ms->ms_ninclude; i++)
			if (strcmp(ms->ms_include[i], jpath) == 0)
				break;
		if (i == ms->ms_ninclude) {
			hit = true;
			break;
		}
	}
	return (hit);
}

static bool
cf_excluded(struct cf_mirrors *ms, const struct statfs *sf)
{
	int i;

	for (i = 0; i < ms->ms_nexclude; i++)
		if (strcmp(sf->f_fstypename, ms->ms_exclude[i]) == 0)
			return (true);
	return (cf_under(sf->f_mntonname, ms->ms_staging) ||
	    cf_mirrors_jail_path(ms, sf->f_mntonname));
}

static int
cf_mirror_add(struct cf_mirrors *ms, const struct statfs *sf, dev_t dev)
{
	struct cf_mirror *grown;
	char on[PATH_MAX];
	int error;

	if (ms->ms_n == ms->ms_cap) {
		grown = reallocarray(ms->ms_m, ms->ms_cap + 16,
		    sizeof(*ms->ms_m));
		if (grown == NULL)
			return (ENOMEM);
		ms->ms_m = grown;
		ms->ms_cap += 16;
	}
	if (snprintf(on, sizeof(on), "%s%s", ms->ms_R, sf->f_mntonname) >=
	    (int)sizeof(on))
		return (ENAMETOOLONG);
	error = cf_nmount("nullfs", sf->f_mntonname, on, cf_mirror_opts);
	if (error != 0)
		return (error);
	strlcpy(ms->ms_m[ms->ms_n].m_host, sf->f_mntonname,
	    sizeof(ms->ms_m[0].m_host));
	ms->ms_m[ms->ms_n].m_fsid = sf->f_fsid;
	ms->ms_m[ms->ms_n].m_dev = dev;
	ms->ms_n++;
	return (0);
}

static bool
cf_mirrored(struct cf_mirrors *ms, const char *host)
{
	int i;

	for (i = 0; i < ms->ms_n; i++)
		if (strcmp(ms->ms_m[i].m_host, host) == 0)
			return (true);
	return (false);
}

/*
 * dq_overlay_set_mirror's callback: mirror the host mount whose root
 * device is dev, and every unmirrored mount on the way to it, shortest
 * name first.  ENOENT for a mount the session may not see.
 */
int
cf_mirror_ensure(void *arg, dev_t dev)
{
	struct cf_mirrors *ms = arg;
	struct statfs *mnts;
	struct stat st;
	size_t len, tl;
	int i, j, n, error, target;

	pthread_mutex_lock(&ms->ms_mtx);
	for (i = 0; i < ms->ms_n; i++) {
		struct statfs msf;
		char on[PATH_MAX];

		if (ms->ms_m[i].m_dev != dev)
			continue;
		/*
		 * Still mounted?  A host forced unmount with
		 * vfs.recursive_forced_unmount takes the mirror with it
		 * before this controller's VQ_UNMOUNT event is read.
		 */
		(void)snprintf(on, sizeof(on), "%s%s", ms->ms_R,
		    ms->ms_m[i].m_host);
		if (statfs(on, &msf) == 0 &&
		    strcmp(msf.f_mntonname, on) == 0) {
			pthread_mutex_unlock(&ms->ms_mtx);
			return (0);
		}
		cf_mirror_drop(ms, i);
		break;
	}
	error = 0;
	if (stat("/", &st) == 0 && st.st_dev == dev)
		goto out;	/* R itself */
	error = ENOENT;
	n = getmntinfo(&mnts, MNT_NOWAIT);
	if (n <= 0) {
		error = EIO;
		goto out;
	}
	target = -1;
	for (i = 0; i < n; i++) {
		if (strcmp(mnts[i].f_mntonname, "/") == 0 ||
		    stat(mnts[i].f_mntonname, &st) != 0 || st.st_dev != dev)
			continue;
		/* The topmost mount at that name is the one a walk meets. */
		target = i;
	}
	if (target < 0 || cf_excluded(ms, &mnts[target]))
		goto out;
	tl = strlen(mnts[target].f_mntonname);
	/* Parents first: each mount whose name is a prefix of the target's. */
	for (len = 2; len <= tl; len++) {
		if (mnts[target].f_mntonname[len] != '\0' &&
		    mnts[target].f_mntonname[len] != '/')
			continue;
		for (j = 0; j < n; j++) {
			if (strlen(mnts[j].f_mntonname) != len ||
			    strncmp(mnts[j].f_mntonname,
			    mnts[target].f_mntonname, len) != 0 ||
			    cf_mirrored(ms, mnts[j].f_mntonname))
				continue;
			if (cf_excluded(ms, &mnts[j]))
				goto out;
			if (stat(mnts[j].f_mntonname, &st) != 0) {
				error = errno;
				goto out;
			}
			if ((error = cf_mirror_add(ms, &mnts[j],
			    st.st_dev)) != 0) {
				syslog(LOG_ERR, "mirror %s: %s",
				    mnts[j].f_mntonname, strerror(error));
				goto out;
			}
		}
	}
	error = 0;
out:
	pthread_mutex_unlock(&ms->ms_mtx);
	return (error);
}

/* Unmount the mirror at index i and every mirror under it. */
static void
cf_mirror_drop(struct cf_mirrors *ms, int i)
{
	char on[PATH_MAX];
	char host[MNAMELEN];
	int j, k;

	strlcpy(host, ms->ms_m[i].m_host, sizeof(host));
	(void)snprintf(on, sizeof(on), "%s%s", ms->ms_R, host);
	(void)cf_unmount_under(on);
	for (j = k = 0; j < ms->ms_n; j++)
		if (!cf_under(ms->ms_m[j].m_host, host))
			ms->ms_m[k++] = ms->ms_m[j];
	ms->ms_n = k;
}

/*
 * EVFILT_FS VQ_UNMOUNT: drop the mirror of every host mount that is gone
 * (by name and fsid: a new mount at the same name is another mount).
 */
int
cf_mirrors_vq_unmount(struct cf_mirrors *ms)
{
	struct statfs *mnts;
	int i, j, n;
	bool live;

	pthread_mutex_lock(&ms->ms_mtx);
	n = getmntinfo(&mnts, MNT_NOWAIT);
	for (i = 0; n > 0 && i < ms->ms_n; i++) {
		live = false;
		for (j = 0; j < n; j++)
			if (strcmp(mnts[j].f_mntonname,
			    ms->ms_m[i].m_host) == 0 &&
			    memcmp(&mnts[j].f_fsid, &ms->ms_m[i].m_fsid,
			    sizeof(fsid_t)) == 0)
				live = true;
		if (!live) {
			syslog(LOG_INFO, "host mount %s gone: its mirror is "
			    "unmounted", ms->ms_m[i].m_host);
			cf_mirror_drop(ms, i);
			i = -1;		/* the list changed: from the start */
		}
	}
	pthread_mutex_unlock(&ms->ms_mtx);
	return (0);
}

/* Every lazily made mirror, children first (seal step 5). */
void
cf_mirrors_teardown(struct cf_mirrors *ms)
{

	pthread_mutex_lock(&ms->ms_mtx);
	while (ms->ms_n > 0)
		cf_mirror_drop(ms, ms->ms_n - 1);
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
