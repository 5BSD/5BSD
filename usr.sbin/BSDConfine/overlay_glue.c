/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * The session's overlay policy and its allowed host sockets
 * (confine-and-learning-mode.md 5.3.7, 5.5.2; slice CF2b).
 *
 * Hidden classes (5.3.7).  A hidden name is absent (ENOENT) and never
 * listed.
 *  - Every credential: the staging root, every other jail's path
 *    (other_jails; mirror.c keeps the list), and ".confine-sock" at the
 *    root of a host file system (every session's link directories, R5-L1).
 *  - caller_secrets (patterns relative to the caller's home),
 *    host_secrets (absolute patterns; one that matches the caller's home
 *    or a directory above it is not applied to that caller, so /root is
 *    hidden from everyone but root) and other_homes (the home of every
 *    account with a uid at or above pw.conf(5)'s minuid, but the
 *    caller's) apply only to names the
 *    session's credential could open for read (TB3): hiding what the
 *    kernel already refuses changes nothing.  The kernel decides that, by
 *    the actor's faccessat(2) of the class's matched node (actor.c); a
 *    verdict is kept for the node's (dev, ino, ctime), which every mode,
 *    owner or ACL change moves.
 *  - Only names a lower node has are judged against those three: the
 *    classes hide host data, and a name the session made (upper only) is
 *    its own.
 *  - Both the view path and the lower node's host path (n_lpath) are
 *    judged.  After a directory redirect (D1), `mv ~/.ssh ~/.s` shows the
 *    lower ~/.ssh/id_ed25519 as ~/.s/id_ed25519; the host path still
 *    matches.  A view path that matches while its lower node's host path
 *    does not (the session moved a lower node to a secret's name) is
 *    hidden without the readability check.
 *  - --expose lifts the credential-dependent classes and other_jails for
 *    one subtree: a name at or under an exposed path, and the directories
 *    on the way to it.  The staging root and .confine-sock are never
 *    lifted: they are containment, not privacy.
 *
 * Each hidden name a lookup reached (not a listing) is recorded once per
 * matched node: a review notice in the index (dq_overlay_notice,
 * DQ_OVERLAY_N_HIDDEN) and, for the end-of-session hint (D6), the class
 * and the node, which --expose would lift.  A read of a system_credentials
 * name is flagged once (DQ_OVERLAY_N_FLAGGED); it is not hidden.
 *
 * Patterns are fnmatch(3) patterns with FNM_PATHNAME, each matched against
 * as many leading components of a path as it has, so a pattern matches a
 * node and everything under it.  The directory part before the first
 * component with a wildcard, the caller's home and every other home are
 * resolved with realpath(3) at session start, because the view resolves
 * symbolic links (FreeBSD's /home is often a link to /usr/home).
 *
 * Allowed host sockets (5.5.2).  For each socket of unix_allow_default
 * the controller hard-links the socket node into a private directory on
 * the socket's own file system, <mount point>/.confine-sock/<sid>, root
 * 0711, recorded in the header before it is made, and mounts a read-only
 * unixbypass nullfs of that directory at R/.confine/hsock/<rand>, rand
 * 128 bits from arc4random_buf(3) (TB2).  Only the links are in it, never
 * the socket's own directory (TB4).  A connect to the socket's view name
 * is answered REAL to /.confine/hsock/<rand>/<link>; every component
 * belongs to the controller.  An EVFILT_VNODE watch on each socket's host
 * directory re-links a socket its daemon made again (TB6, D7); a connect
 * racing it gets ECONNREFUSED, as on the host while the daemon restarts.
 * A socket that cannot be linked is not allowed; the caller's stderr says
 * why and the session goes on.
 *
 * Locking.  The configuration and the sockets' links are fixed before the
 * workers start and read without a lock.  g_nmtx guards the notice
 * records, g_rmtx the readability cache; neither is held across a call
 * out (the actor, the index).  The re-link runs on the controller's main
 * thread only.
 */

#include <sys/param.h>
#include <sys/event.h>
#include <sys/mount.h>
#include <sys/stat.h>

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <fnmatch.h>
#include <pthread.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <ucl.h>
#include <unistd.h>

#include <libdq.h>

#include "bsdconfine.h"

#define	CF_CLS_CALLER	0
#define	CF_CLS_HOST	1
#define	CF_CLS_HOMES	2
#define	CF_CLS_JAILS	3
static const char *const cf_cls_names[] = { "caller_secrets",
    "host_secrets", "other_homes", "other_jails" };

struct cf_list {
	char		**l_v;
	int		  l_n;
};

/* A hidden node a lookup reached, or a flagged one read. */
struct cf_note {
	int		 n_cls;		/* CF_CLS_*, or -1: flagged */
	char		*n_path;
};

/* A readability verdict, kept for the node's identity and ctime. */
struct cf_rd {
	dev_t		 r_dev;
	ino_t		 r_ino;
	struct timespec	 r_ctime;
	bool		 r_readable;
};

/* An allowed socket's file system: its link directory and hsock mount. */
struct cf_sockfs {
	fsid_t		 f_fsid;
	char		 f_mnt[MNAMELEN];
	int		 f_privfd;	/* <mnt>/.confine-sock/<sid> */
	char		 f_rand[2 * 16 + 1];	/* TB2: 128 bits, in hex */
};

/* A host directory holding allowed sockets: one EVFILT_VNODE watch. */
struct cf_sockdir {
	int		 d_fd;
	int		 d_pfd;		/* its parent, watched while the
					   directory is gone (-1: none) */
	char		 d_path[PATH_MAX];
};

struct cf_sock {
	char		 s_path[PATH_MAX];	/* host path = view path */
	char		 s_name[NAME_MAX + 1];
	char		 s_link[NAME_MAX + 1];
	char		 s_real[PATH_MAX];	/* /.confine/hsock/<rand>/<link> */
	struct cf_sockfs *s_fs;
	struct cf_sockdir *s_dir;
	bool		 s_ok;
};

static struct {
	const struct cf_cred *g_cred;
	const char	*g_sid;
	const char	*g_R;
	int		 g_lowerfd;
	struct cf_mirrors *g_ms;
	struct dq_overlay *g_o;
	char		 g_home[PATH_MAX];	/* "" when unresolved */
	struct cf_list	 g_caller, g_host, g_flag, g_homes, g_expose;

	pthread_mutex_t	 g_nmtx;
	struct cf_note	*g_notes;
	size_t		 g_nnotes, g_capnotes;

	pthread_mutex_t	 g_rmtx;
	struct cf_rd	*g_rd;
	size_t		 g_nrd, g_caprd;

	struct cf_sock	 g_socks[CF_MAXLIST];
	int		 g_nsocks;
	struct cf_sockfs g_fss[CF_MAXLIST];
	int		 g_nfss;
	struct cf_sockdir g_dirs[CF_MAXLIST];
	int		 g_ndirs;
	int		 g_kq;		/* the controller's: the watches */
} g = {
	.g_kq = -1,
	.g_lowerfd = -1,
	.g_nmtx = PTHREAD_MUTEX_INITIALIZER,
	.g_rmtx = PTHREAD_MUTEX_INITIALIZER,
};

static int
cf_list_add(struct cf_list *l, const char *s)
{
	char **v;

	if ((v = reallocarray(l->l_v, (size_t)l->l_n + 1, sizeof(*v))) ==
	    NULL)
		return (ENOMEM);
	l->l_v = v;
	if ((v[l->l_n] = strdup(s)) == NULL)
		return (ENOMEM);
	l->l_n++;
	return (0);
}

/*
 * A pattern as the view spells it: the leading directories before the
 * first component with a wildcard resolved with realpath(3) when they
 * exist; the pattern unchanged otherwise.
 */
static int
cf_pattern_resolve(const char *pat, char *out, size_t len)
{
	char dir[PATH_MAX], real[PATH_MAX];
	const char *w, *cut;

	if (pat[0] != '/' || strstr(pat, "/../") != NULL ||
	    strstr(pat, "/./") != NULL)
		return (EINVAL);
	w = strpbrk(pat, "*?[");
	cut = w == NULL ? pat + strlen(pat) : w;
	while (cut > pat && *cut != '/')
		cut--;
	if (cut == pat || (size_t)(cut - pat) >= sizeof(dir)) {
		strlcpy(out, pat, len);
		return (0);
	}
	memcpy(dir, pat, (size_t)(cut - pat));
	dir[cut - pat] = '\0';
	if (realpath(dir, real) == NULL) {
		strlcpy(out, pat, len);
		return (0);
	}
	if ((size_t)snprintf(out, len, "%s%s", strcmp(real, "/") == 0 ? "" :
	    real, cut) >= len)
		return (ENAMETOOLONG);
	return (0);
}

/*
 * Does pat match path, or the ancestor of path with as many components as
 * pat has?  The matched prefix goes to out.
 */
static bool
cf_pat_prefix(const char *pat, const char *path, char *out, size_t len)
{
	const char *s, *t;
	int want, k;

	if (path[0] != '/')
		return (false);
	for (want = 0, s = pat; *s != '\0'; s++)
		if (*s == '/')
			want++;
	if (want == 0)
		return (false);
	for (k = 0, t = path; k < want; k++) {
		if (*t != '/' || t[1] == '\0')
			return (false);
		t = strchrnul(t + 1, '/');
	}
	if ((size_t)(t - path) >= len)
		return (false);
	memcpy(out, path, (size_t)(t - path));
	out[t - path] = '\0';
	return (fnmatch(pat, out, FNM_PATHNAME) == 0);
}

static int
cf_strcmp_p(const void *a, const void *b)
{

	return (strcmp(*(char *const *)a, *(char *const *)b));
}

/* An other user's home at or above path (each ancestor, binary search). */
static bool
cf_homes_prefix(const char *path, char *out, size_t len)
{
	const char *t;
	char *key;

	for (t = path; *t == '/' && t[1] != '\0';) {
		t = strchrnul(t + 1, '/');
		if ((size_t)(t - path) >= len)
			return (false);
		memcpy(out, path, (size_t)(t - path));
		out[t - path] = '\0';
		key = out;
		if (bsearch(&key, g.g_homes.l_v, (size_t)g.g_homes.l_n,
		    sizeof(*g.g_homes.l_v), cf_strcmp_p) != NULL)
			return (true);
	}
	return (false);
}

/* A credential-dependent class of path, its matched node in root. */
static int
cf_secret(const char *path, char *root, size_t len)
{
	int i;

	for (i = 0; i < g.g_caller.l_n; i++)
		if (cf_pat_prefix(g.g_caller.l_v[i], path, root, len))
			return (CF_CLS_CALLER);
	for (i = 0; i < g.g_host.l_n; i++)
		if (cf_pat_prefix(g.g_host.l_v[i], path, root, len) &&
		    (g.g_home[0] == '\0' || !cf_under(g.g_home, root)))
			return (CF_CLS_HOST);
	if (cf_homes_prefix(path, root, len))
		return (CF_CLS_HOMES);
	return (-1);
}

/*
 * --expose of a jail's path: exactly that path, as mirror_include names a
 * jail (review 1, L6), so the jail's mounts are mirrored when it shows.
 */
static bool
cf_exposed_exactly(const char *jroot)
{
	int i;

	for (i = 0; i < g.g_expose.l_n; i++)
		if (strcmp(g.g_expose.l_v[i], jroot) == 0)
			return (true);
	return (false);
}

/* --expose: path at or under an exposed path, or on the way to one. */
static bool
cf_lifted(const char *path)
{
	int i;

	for (i = 0; i < g.g_expose.l_n; i++)
		if (cf_under(path, g.g_expose.l_v[i]) ||
		    cf_under(g.g_expose.l_v[i], path))
			return (true);
	return (false);
}

/*
 * ".confine-sock" at the root of a host file system: some component of
 * path is that name and its parent is a mount root (its device differs
 * from its own parent's, or it is "/").
 */
static bool
cf_sockdir_name(const char *path)
{
	char parent[PATH_MAX], up[PATH_MAX];
	struct stat ps, us;
	const char *s;
	size_t l;

	for (s = path; (s = strstr(s, "/" CF_SOCKDIR)) != NULL; s++) {
		l = sizeof(CF_SOCKDIR);
		if (s[l] != '\0' && s[l] != '/')
			continue;
		if (s == path)
			return (true);	/* /.confine-sock */
		if ((size_t)(s - path) >= sizeof(parent))
			return (true);	/* fail closed */
		memcpy(parent, path, (size_t)(s - path));
		parent[s - path] = '\0';
		strlcpy(up, parent, sizeof(up));
		*strrchr(up, '/') = '\0';
		if (fstatat(g.g_lowerfd, parent + 1, &ps,
		    AT_SYMLINK_NOFOLLOW) != 0)
			continue;	/* no such host directory */
		if (fstatat(g.g_lowerfd, up[0] == '\0' ? "." : up + 1, &us,
		    AT_SYMLINK_NOFOLLOW) != 0 || us.st_dev != ps.st_dev)
			return (true);
	}
	return (false);
}

/*
 * Could the session's credential read the lower node root (5.3.7
 * precedence, TB3)?  A file: R_OK.  A directory: R_OK or X_OK (review 1,
 * M2): a search-only directory (a 0711 home) still lets the credential
 * open the readable files under it.  Root's credential can.  The node is
 * opened first and its identity read from the descriptor, so the verdict
 * is kept for the node it describes (L1).  Only a node that is gone
 * (ENOENT, ENOTDIR) is "not readable"; any other failure, and an actor
 * that cannot answer, count as readable, so the name is hidden (fail
 * closed).
 */
static bool
cf_readable(const char *root)
{
	struct stat st;
	size_t i;
	int fd, error;
	bool r;

	if (g.g_cred->cc_uid == 0)
		return (true);
	fd = openat(g.g_lowerfd, root[1] == '\0' ? "." : root + 1,
	    O_PATH | O_NOFOLLOW | O_CLOEXEC);
	if (fd < 0)
		return (errno != ENOENT && errno != ENOTDIR);
	if (fstat(fd, &st) != 0) {
		(void)close(fd);
		return (true);
	}
	pthread_mutex_lock(&g.g_rmtx);
	for (i = 0; i < g.g_nrd; i++)
		if (g.g_rd[i].r_dev == st.st_dev &&
		    g.g_rd[i].r_ino == st.st_ino &&
		    timespeccmp(&g.g_rd[i].r_ctime, &st.st_ctim, ==)) {
			r = g.g_rd[i].r_readable;
			pthread_mutex_unlock(&g.g_rmtx);
			(void)close(fd);
			return (r);
		}
	pthread_mutex_unlock(&g.g_rmtx);
	error = cf_actor_readable(fd, g.g_cred->cc_uid, g.g_cred->cc_gid,
	    R_OK);
	if (error == EACCES && S_ISDIR(st.st_mode))
		error = cf_actor_readable(fd, g.g_cred->cc_uid,
		    g.g_cred->cc_gid, X_OK);
	(void)close(fd);
	r = error != EACCES && error != EPERM;	/* else hidden: fail closed */
	pthread_mutex_lock(&g.g_rmtx);
	for (i = 0; i < g.g_nrd; i++)
		if (g.g_rd[i].r_dev == st.st_dev &&
		    g.g_rd[i].r_ino == st.st_ino)
			break;
	if (i == g.g_nrd && g.g_nrd == g.g_caprd) {
		struct cf_rd *n;
		size_t cap = g.g_caprd == 0 ? 16 : 2 * g.g_caprd;

		if ((n = reallocarray(g.g_rd, cap, sizeof(*n))) != NULL) {
			g.g_rd = n;
			g.g_caprd = cap;
		}
	}
	if (i < g.g_caprd) {
		g.g_rd[i].r_dev = st.st_dev;
		g.g_rd[i].r_ino = st.st_ino;
		g.g_rd[i].r_ctime = st.st_ctim;
		g.g_rd[i].r_readable = r;
		if (i == g.g_nrd)
			g.g_nrd++;
	}
	pthread_mutex_unlock(&g.g_rmtx);
	return (r);
}

/*
 * Record a hidden node (cls) or a flagged read (-1) once: a review notice
 * in the index, and the node for the end-of-session hint.  The index
 * append is made outside g_nmtx.
 */
static void
cf_note(int cls, const char *path)
{
	struct cf_note *n;
	size_t i;
	char *p;

	pthread_mutex_lock(&g.g_nmtx);
	for (i = 0; i < g.g_nnotes; i++)
		if (g.g_notes[i].n_cls == cls &&
		    strcmp(g.g_notes[i].n_path, path) == 0) {
			pthread_mutex_unlock(&g.g_nmtx);
			return;
		}
	if (g.g_nnotes == g.g_capnotes) {
		size_t cap = g.g_capnotes == 0 ? 16 : 2 * g.g_capnotes;

		if ((n = reallocarray(g.g_notes, cap, sizeof(*n))) == NULL) {
			pthread_mutex_unlock(&g.g_nmtx);
			syslog(LOG_ERR, "session %s: notice %s: %m", g.g_sid,
			    path);
			return;
		}
		g.g_notes = n;
		g.g_capnotes = cap;
	}
	if ((p = strdup(path)) == NULL) {
		pthread_mutex_unlock(&g.g_nmtx);
		return;
	}
	g.g_notes[g.g_nnotes].n_cls = cls;
	g.g_notes[g.g_nnotes].n_path = p;
	g.g_nnotes++;
	pthread_mutex_unlock(&g.g_nmtx);
	if (g.g_o != NULL && dq_overlay_notice(g.g_o, cls < 0 ?
	    DQ_OVERLAY_N_FLAGGED : DQ_OVERLAY_N_HIDDEN, path) != 0)
		syslog(LOG_ERR, "session %s: notice %s: %m", g.g_sid, path);
}

static const struct cf_sock *
cf_sock_find(const char *path)
{
	int i;

	for (i = 0; i < g.g_nsocks; i++)
		if (g.g_socks[i].s_ok && strcmp(g.g_socks[i].s_path, path) == 0)
			return (&g.g_socks[i]);
	return (NULL);
}

int
cf_glue_policy(void *arg __unused, const struct dq_event *ev __unused,
    const struct dq_resolve_body *rb, const struct dq_overlay_name *n,
    struct dq_overlay_verdict *v)
{
	const struct cf_sock *s;
	const char *p[2];
	char root[PATH_MAX];
	int np, i, r, cls;
	bool listing;

	listing = (n->n_access & DQ_OVERLAY_A_LIST) != 0;
	np = 0;
	p[np++] = n->n_path;
	if (n->n_lpath != NULL && strcmp(n->n_lpath, n->n_path) != 0)
		p[np++] = n->n_lpath;

	/* Every credential: the staging root, other jails, .confine-sock. */
	for (i = 0; i < np; i++) {
		r = cf_mirrors_hidden(g.g_ms, p[i], root, sizeof(root));
		if (r < 0) {
			v->v_verdict = DQ_OVERLAY_END;	/* fail closed */
			return (0);
		}
		if (r == 1 || (r == 2 && !cf_exposed_exactly(root)) ||
		    cf_sockdir_name(p[i])) {
			if (r == 2 && !listing)
				cf_note(CF_CLS_JAILS, root);
			v->v_verdict = DQ_OVERLAY_HIDE;
			return (0);
		}
	}

	if (n->n_lpath != NULL) {
		/* The host node: hidden when the session could read it (TB3). */
		if ((cls = cf_secret(n->n_lpath, root, sizeof(root))) >= 0 &&
		    !cf_lifted(n->n_lpath) && cf_readable(root)) {
			if (!listing)
				cf_note(cls, root);
			v->v_verdict = DQ_OVERLAY_HIDE;
			return (0);
		}
		/* A lower node the session moved to a secret's name. */
		if (np == 2 && (cls = cf_secret(n->n_path, root,
		    sizeof(root))) >= 0 && !cf_lifted(n->n_path)) {
			if (!listing)
				cf_note(cls, root);
			v->v_verdict = DQ_OVERLAY_HIDE;
			return (0);
		}
		/* system_credentials: visible; each read is flagged once. */
		if ((n->n_access & DQ_OVERLAY_A_READ) != 0)
			for (i = 0; i < g.g_flag.l_n; i++)
				if (cf_pat_prefix(g.g_flag.l_v[i],
				    n->n_lpath, root, sizeof(root))) {
					cf_note(-1, n->n_lpath);
					break;
				}
	}

	/* An allowed host socket's own lower name (5.5.2). */
	if (rb != NULL && rb->drs_op == DQ_ROP_CONNECT && np == 1 &&
	    n->n_lpath != NULL && (s = cf_sock_find(n->n_path)) != NULL)
		v->v_real = s->s_real;
	return (0);
}

/*
 * pw.conf(5)'s minuid: the lowest uid pw(8) gives a new login account.
 * The file is read as pw(8) reads it (a keyword, then its value after
 * blanks or "="; "#" starts a comment); without the file or the key,
 * pw(8)'s own default, the start of its uid range.
 */
#define	CF_PW_CONF		"/etc/pw.conf"
#define	CF_PW_MINUID_DEFAULT	1000	/* pw(8): the default "minuid" */
static uid_t
cf_pw_minuid(void)
{
	char *line, *k, *v, *end, *save;
	size_t cap;
	unsigned long n;
	uid_t min;
	FILE *fp;

	min = CF_PW_MINUID_DEFAULT;
	if ((fp = fopen(CF_PW_CONF, "re")) == NULL)
		return (min);
	line = NULL;
	cap = 0;
	while (getline(&line, &cap, fp) > 0) {
		if ((k = strtok_r(line, " \t\r\n=", &save)) == NULL ||
		    *k == '#' || strcmp(k, "minuid") != 0)
			continue;
		if ((v = strtok_r(NULL, " \t\r\n,=", &save)) == NULL)
			continue;
		errno = 0;
		n = strtoul(v, &end, 0);
		if (errno == 0 && *end == '\0' && n <= UID_MAX)
			min = (uid_t)n;
	}
	free(line);
	fclose(fp);
	return (min);
}

/*
 * The session's classes, before any thread starts (the password database
 * is read here, never on a worker).
 */
int
cf_glue_init(const struct cf_glue_conf *gc, char *errbuf, size_t errlen)
{
	struct passwd *pw;
	char buf[PATH_MAX], real[PATH_MAX];
	uid_t minuid;
	int i, error;

	g.g_cred = gc->gc_cred;
	g.g_sid = gc->gc_sid;
	g.g_R = gc->gc_R;
	g.g_lowerfd = gc->gc_lowerfd;
	g.g_ms = gc->gc_ms;
	g.g_home[0] = '\0';
	if ((pw = getpwuid(g.g_cred->cc_uid)) != NULL &&
	    pw->pw_dir[0] == '/' && realpath(pw->pw_dir, real) != NULL)
		strlcpy(g.g_home, real, sizeof(g.g_home));
	error = 0;
	for (i = 0; error == 0 && i < gc->gc_ncaller; i++) {
		if (g.g_home[0] == '\0')
			break;	/* no home: nothing of it to hide */
		if (gc->gc_caller[i][0] == '/' ||
		    (size_t)snprintf(buf, sizeof(buf), "%s/%s",
		    strcmp(g.g_home, "/") == 0 ? "" : g.g_home,
		    gc->gc_caller[i]) >= sizeof(buf) ||
		    cf_pattern_resolve(buf, real, sizeof(real)) != 0) {
			snprintf(errbuf, errlen, "caller_secrets: %s: a "
			    "pattern relative to the home", gc->gc_caller[i]);
			return (EINVAL);
		}
		error = cf_list_add(&g.g_caller, real);
	}
	for (i = 0; error == 0 && i < gc->gc_nhost; i++) {
		if (cf_pattern_resolve(gc->gc_host[i], real, sizeof(real)) !=
		    0) {
			snprintf(errbuf, errlen, "host_secrets: %s: an "
			    "absolute pattern", gc->gc_host[i]);
			return (EINVAL);
		}
		error = cf_list_add(&g.g_host, real);
		/*
		 * A pattern with no wildcard whose last component is itself a
		 * symbolic link (/root -> /usr/root): the node the view
		 * reaches is its target, added as a second pattern (L3).
		 */
		if (error == 0 && strpbrk(gc->gc_host[i], "*?[") == NULL &&
		    realpath(gc->gc_host[i], buf) != NULL &&
		    strcmp(buf, real) != 0)
			error = cf_list_add(&g.g_host, buf);
	}
	for (i = 0; error == 0 && i < gc->gc_nflag; i++) {
		if (cf_pattern_resolve(gc->gc_flag[i], real, sizeof(real)) !=
		    0) {
			snprintf(errbuf, errlen, "system_credentials: %s: an "
			    "absolute pattern", gc->gc_flag[i]);
			return (EINVAL);
		}
		error = cf_list_add(&g.g_flag, real);
	}
	for (i = 0; error == 0 && i < gc->gc_nexpose; i++) {
		if (realpath(gc->gc_expose[i], real) == NULL)
			strlcpy(real, gc->gc_expose[i], sizeof(real));
		error = cf_list_add(&g.g_expose, real);
	}
	/*
	 * other_homes: the homes of login accounts (uid at or above pw.conf's
	 * minuid) but the caller's; system accounts' homes (man's
	 * /usr/share/man, unbound's) stay visible.  "/" and the caller's
	 * home's ancestors are not homes to hide.
	 */
	minuid = cf_pw_minuid();
	setpwent();
	while (error == 0 && (pw = getpwent()) != NULL) {
		if (pw->pw_uid < minuid)
			continue;
		if (pw->pw_dir[0] != '/' || realpath(pw->pw_dir, real) == NULL)
			continue;	/* no such directory: nothing shown */
		if (strcmp(real, "/") == 0 || (g.g_home[0] != '\0' &&
		    cf_under(g.g_home, real)))
			continue;
		error = cf_list_add(&g.g_homes, real);
	}
	endpwent();
	if (error != 0) {
		snprintf(errbuf, errlen, "the hidden classes: %s",
		    strerror(error));
		return (error);
	}
	qsort(g.g_homes.l_v, (size_t)g.g_homes.l_n, sizeof(*g.g_homes.l_v),
	    cf_strcmp_p);
	return (0);
}

void
cf_glue_set_overlay(struct dq_overlay *o)
{

	g.g_o = o;
}

/*
 * The caller's home as the policy resolved it (realpath), for the review's
 * "~/" patterns at seal (CF2c); NULL when it has none.
 */
const char *
cf_glue_home(void)
{

	return (g.g_home[0] != '\0' ? g.g_home : NULL);
}

/*
 * The hidden nodes for the end-of-session hint (D6), for CF_CTL_HIDDEN:
 * a u32 count of the nodes left out past CONFINE_HIDDEN_MAX, then
 * "class\0path\0" for each node kept.
 */
int
cf_glue_hidden(void **bufp, size_t *lenp)
{
	uint32_t more;
	size_t i, len, kept;
	char *buf, *p;

	pthread_mutex_lock(&g.g_nmtx);
	len = sizeof(more);
	for (i = kept = 0; i < g.g_nnotes; i++)
		if (g.g_notes[i].n_cls >= 0 && kept < CONFINE_HIDDEN_MAX) {
			len += strlen(cf_cls_names[g.g_notes[i].n_cls]) + 1 +
			    strlen(g.g_notes[i].n_path) + 1;
			kept++;
		}
	more = 0;
	for (i = 0; i < g.g_nnotes; i++)
		if (g.g_notes[i].n_cls >= 0)
			more++;
	more -= (uint32_t)kept;
	if ((buf = malloc(len)) == NULL) {
		pthread_mutex_unlock(&g.g_nmtx);
		return (ENOMEM);
	}
	memcpy(buf, &more, sizeof(more));
	p = buf + sizeof(more);
	for (i = kept = 0; i < g.g_nnotes && kept < CONFINE_HIDDEN_MAX; i++) {
		if (g.g_notes[i].n_cls < 0)
			continue;
		p = stpcpy(p, cf_cls_names[g.g_notes[i].n_cls]) + 1;
		p = stpcpy(p, g.g_notes[i].n_path) + 1;
		kept++;
	}
	pthread_mutex_unlock(&g.g_nmtx);
	*bufp = buf;
	*lenp = len;
	return (0);
}

/*
 * Allowed host sockets (5.5.2).
 */

static void
cf_fsid_text(const fsid_t *f, char *out, size_t len)
{

	snprintf(out, len, "FSID:%d:%d", f->val[0], f->val[1]);
}

/*
 * <mnt>/.confine-sock: the mount root reached without a link and checked
 * to be the file system fsid, then .confine-sock under it, made when
 * absent (root 0711), and accepted only as a root-owned directory of that
 * file system that no one else may write (a host user cannot plant it).
 */
static int
cf_sockroot(int rootfd, const char *mnt, const fsid_t *fsid, bool make,
    int *csfdp)
{
	struct statfs sf;
	struct stat st;
	int mfd, cs, error;

	mfd = cf_walk_nofollow(rootfd, mnt + 1);
	if (mfd < 0)
		return (errno);
	if (fstatfs(mfd, &sf) != 0 || memcmp(&sf.f_fsid, fsid,
	    sizeof(*fsid)) != 0 || strcmp(sf.f_mntonname, mnt) != 0) {
		(void)close(mfd);
		return (ESTALE);
	}
	if (make && mkdirat(mfd, CF_SOCKDIR, 0711) != 0 && errno != EEXIST) {
		error = errno;
		(void)close(mfd);
		return (error);
	}
	cs = openat(mfd, CF_SOCKDIR, O_SEARCH | O_DIRECTORY | O_NOFOLLOW |
	    O_CLOEXEC);
	error = cs < 0 ? errno : 0;
	(void)close(mfd);
	if (error != 0)
		return (error);
	if (fstat(cs, &st) != 0 || fstatfs(cs, &sf) != 0 ||
	    !S_ISDIR(st.st_mode) || st.st_uid != 0 ||
	    (st.st_mode & (S_IWGRP | S_IWOTH)) != 0 ||
	    memcmp(&sf.f_fsid, fsid, sizeof(*fsid)) != 0) {
		(void)close(cs);
		return (EPERM);
	}
	*csfdp = cs;
	return (0);
}

/* The file system of an allowed socket: its link directory and mount. */
static int
cf_sockfs_get(int sdirfd, int skelfd, const struct statfs *sf,
    struct cf_sockfs **fsp)
{
	struct cf_sockfs *fs;
	ucl_object_t *rec;
	char fsid[64], on[PATH_MAX];
	uint8_t rnd[16];
	int i, cs, error;
	static const char *const opts[] = { "ro", "unixbypass", NULL };

	for (i = 0; i < g.g_nfss; i++)
		if (memcmp(&g.g_fss[i].f_fsid, &sf->f_fsid,
		    sizeof(sf->f_fsid)) == 0) {
			*fsp = &g.g_fss[i];
			return (g.g_fss[i].f_privfd >= 0 ? 0 : ENXIO);
		}
	if (g.g_nfss == CF_MAXLIST)
		return (E2BIG);
	fs = &g.g_fss[g.g_nfss++];
	fs->f_fsid = sf->f_fsid;
	fs->f_privfd = -1;
	strlcpy(fs->f_mnt, sf->f_mntonname, sizeof(fs->f_mnt));
	*fsp = fs;
	/* Recorded before it is made: removal at seal or daemon start. */
	cf_fsid_text(&sf->f_fsid, fsid, sizeof(fsid));
	rec = ucl_object_typed_new(UCL_OBJECT);
	if (rec == NULL)
		return (ENOMEM);
	ucl_object_insert_key(rec, ucl_object_fromstring(fs->f_mnt), "mount",
	    0, false);
	ucl_object_insert_key(rec, ucl_object_fromstring(fsid), "fsid", 0,
	    false);
	if ((error = cf_header_append(sdirfd, "sockdirs", rec)) != 0)
		return (error);
	if ((error = cf_sockroot(g.g_lowerfd, fs->f_mnt, &fs->f_fsid, true,
	    &cs)) != 0)
		return (error);
	if (mkdirat(cs, g.g_sid, 0711) != 0) {
		error = errno;
		(void)close(cs);
		return (error);
	}
	fs->f_privfd = openat(cs, g.g_sid, O_SEARCH | O_DIRECTORY |
	    O_NOFOLLOW | O_CLOEXEC);
	error = fs->f_privfd < 0 ? errno : 0;
	(void)close(cs);
	if (error != 0)
		return (error);
	/* TB2: the mount's name, 128 random bits. */
	arc4random_buf(rnd, sizeof(rnd));
	for (i = 0; i < (int)sizeof(rnd); i++)
		snprintf(fs->f_rand + 2 * i, 3, "%02x", rnd[i]);
	if (mkdirat(skelfd, fs->f_rand, 0755) != 0)
		return (errno);
	/*
	 * The source is the private directory itself ("." after fchdir), so
	 * no host name is looked up for it; the mount point is under R, whose
	 * ancestors only root may search.
	 */
	snprintf(on, sizeof(on), "%s" CF_R_HSOCK "/%s", g.g_R, fs->f_rand);
	if (fchdir(fs->f_privfd) != 0)
		return (errno);
	error = cf_nmount("nullfs", ".", on, opts);
	if (fchdir(g.g_lowerfd) != 0 && error == 0)
		error = errno;
	return (error);
}

/*
 * Link the socket's current node into its private directory (TB6).  The
 * link is kept when it is a socket, whichever socket the name held by
 * then.  EAGAIN when the name changed between the stat and the link (gone,
 * or no longer a socket): the change is an event on the watched directory,
 * which tries again (review 1, L5).
 */
static int
cf_sock_link(struct cf_sock *s)
{
	struct stat st, lt;

	if (fstatat(s->s_dir->d_fd, s->s_name, &st, AT_SYMLINK_NOFOLLOW) !=
	    0)
		return (errno);
	if (!S_ISSOCK(st.st_mode))
		return (ENOTSOCK);
	if (linkat(s->s_dir->d_fd, s->s_name, s->s_fs->f_privfd, s->s_link,
	    0) != 0)
		return (errno == ENOENT ? EAGAIN : errno);
	if (fstatat(s->s_fs->f_privfd, s->s_link, &lt, AT_SYMLINK_NOFOLLOW) !=
	    0 || !S_ISSOCK(lt.st_mode)) {
		(void)unlinkat(s->s_fs->f_privfd, s->s_link, 0);
		return (EAGAIN);
	}
	return (0);
}

int
cf_hsock_setup(int sdirfd, int skelfd, char *const *paths, int n, int errfd)
{
	struct cf_sock *s;
	struct statfs sf;
	const char *slash;
	char dir[PATH_MAX];
	int i, j, k, error;

	for (i = 0; i < n && g.g_nsocks < CF_MAXLIST; i++) {
		s = &g.g_socks[g.g_nsocks++];
		memset(s, 0, sizeof(*s));
		strlcpy(s->s_path, paths[i], sizeof(s->s_path));
		error = 0;
		slash = strrchr(paths[i], '/');
		if (paths[i][0] != '/' || slash == NULL || slash[1] == '\0' ||
		    strlen(slash + 1) > NAME_MAX)
			error = EINVAL;
		if (error == 0) {
			strlcpy(s->s_name, slash + 1, sizeof(s->s_name));
			snprintf(dir, sizeof(dir), "%.*s",
			    (int)(slash - paths[i]), paths[i]);
			for (j = 0; j < g.g_ndirs; j++)
				if (strcmp(g.g_dirs[j].d_path, dir[0] == '\0' ?
				    "/" : dir) == 0)
					break;
			if (j == g.g_ndirs) {
				g.g_dirs[j].d_pfd = -1;
				g.g_dirs[j].d_fd = cf_walk_nofollow(
				    g.g_lowerfd, dir[0] == '\0' ? "" : dir + 1);
				strlcpy(g.g_dirs[j].d_path, dir[0] == '\0' ?
				    "/" : dir, sizeof(g.g_dirs[j].d_path));
				if (g.g_dirs[j].d_fd < 0)
					error = errno;
				else
					g.g_ndirs++;
			}
			s->s_dir = &g.g_dirs[j];
		}
		if (error == 0 && fstatfs(s->s_dir->d_fd, &sf) != 0)
			error = errno;
		if (error == 0)
			error = cf_sockfs_get(sdirfd, skelfd, &sf, &s->s_fs);
		if (error == 0) {
			/* A link name unique in its directory. */
			strlcpy(s->s_link, s->s_name, sizeof(s->s_link));
			for (k = 1, j = 0; j < g.g_nsocks - 1; j++)
				if (g.g_socks[j].s_fs == s->s_fs &&
				    strcmp(g.g_socks[j].s_link, s->s_link) == 0) {
					snprintf(s->s_link, sizeof(s->s_link),
					    "%.*s.%d", NAME_MAX - 12, s->s_name,
					    k++);
					j = -1;
				}
			error = cf_sock_link(s);
			/* Raced: allowed, linked when the watch sees it. */
			if (error == EAGAIN)
				error = 0;
		}
		if (error == 0 && (size_t)snprintf(s->s_real,
		    sizeof(s->s_real), CF_R_HSOCK "/%s/%s", s->s_fs->f_rand,
		    s->s_link) >= sizeof(s->s_real))
			error = ENAMETOOLONG;
		if (error != 0) {
			/* Not allowed in this session; it goes on (5.5.2). */
			syslog(LOG_NOTICE, "session %s: allowed socket %s: %s",
			    g.g_sid, paths[i], strerror(error));
			if (errfd >= 0)
				dprintf(errfd, "confine: %s is not allowed in "
				    "this session: %s\n", paths[i],
				    strerror(error));
			continue;
		}
		s->s_ok = true;
	}
	return (0);
}

/*
 * The EVFILT_VNODE watches on the sockets' directories (TB6, D7), then
 * one pass of the re-link check for each, so a socket made again between
 * its link and its watch is not missed.
 */
int
cf_hsock_watch(int kq)
{
	struct kevent kev;
	int i;

	g.g_kq = kq;
	for (i = 0; i < g.g_ndirs; i++) {
		EV_SET(&kev, g.g_dirs[i].d_fd, EVFILT_VNODE, EV_ADD | EV_CLEAR,
		    NOTE_WRITE | NOTE_DELETE | NOTE_RENAME, 0, &g.g_dirs[i]);
		if (kevent(kq, &kev, 1, NULL, 0, NULL) != 0)
			return (errno);
		kev.fflags = 0;
		cf_hsock_event(&kev);
	}
	return (0);
}

/*
 * While the directory is gone, its parent (reached without a link) is
 * watched for NOTE_WRITE, so the directory's return is an event (review 1
 * round 2, L3: the old vnode gets no event after its rmdir).
 */
static void
cf_hsock_watch_parent(struct cf_sockdir *d)
{
	struct kevent kev;
	char parent[PATH_MAX], *slash;
	int fd;

	if (d->d_pfd >= 0)
		return;
	strlcpy(parent, d->d_path, sizeof(parent));
	if ((slash = strrchr(parent, '/')) == NULL)
		return;
	*slash = '\0';
	fd = cf_walk_nofollow(g.g_lowerfd, parent[0] == '\0' ? "" :
	    parent + 1);
	if (fd < 0) {
		syslog(LOG_ERR, "session %s: allowed socket directory %s: its "
		    "parent: %m", g.g_sid, d->d_path);
		return;
	}
	EV_SET(&kev, fd, EVFILT_VNODE, EV_ADD | EV_CLEAR, NOTE_WRITE, 0, d);
	if (kevent(g.g_kq, &kev, 1, NULL, 0, NULL) != 0) {
		syslog(LOG_ERR, "session %s: allowed socket directory %s: "
		    "parent watch: %m", g.g_sid, d->d_path);
		(void)close(fd);
		return;
	}
	d->d_pfd = fd;
}

/*
 * The watched directory itself was removed or renamed (its daemon's
 * runtime directory made again): watch the directory now at its path,
 * reached without a link, instead of the old vnode (review 1, L5).  A
 * directory not there yet: its parent is watched until it is (L3 of
 * round 2), and its sockets refuse meanwhile (ECONNREFUSED or ENOENT), as
 * on the host.  Once it is watched again, the parent's watch goes.
 */
static void
cf_hsock_rearm(struct cf_sockdir *d)
{
	struct kevent kev;
	int fd;

	fd = cf_walk_nofollow(g.g_lowerfd, d->d_path[1] == '\0' ? "" :
	    d->d_path + 1);
	if (fd < 0) {
		syslog(LOG_NOTICE, "session %s: allowed socket directory %s: "
		    "%m; waiting for it", g.g_sid, d->d_path);
		cf_hsock_watch_parent(d);
		return;
	}
	EV_SET(&kev, fd, EVFILT_VNODE, EV_ADD | EV_CLEAR, NOTE_WRITE |
	    NOTE_DELETE | NOTE_RENAME, 0, d);
	if (kevent(g.g_kq, &kev, 1, NULL, 0, NULL) != 0) {
		syslog(LOG_ERR, "session %s: allowed socket directory %s: "
		    "watch: %m", g.g_sid, d->d_path);
		(void)close(fd);
		return;
	}
	(void)close(d->d_fd);	/* its knote goes with it */
	d->d_fd = fd;
	if (d->d_pfd >= 0) {
		(void)close(d->d_pfd);
		d->d_pfd = -1;
	}
}

/*
 * A socket directory changed: each allowed socket in it whose name now
 * holds another node than its link is linked again (its daemon made it
 * again), and a link whose socket is gone is removed.
 */
void
cf_hsock_event(const struct kevent *kev)
{
	struct cf_sockdir *d = kev->udata;
	struct cf_sock *s;
	struct stat st, lt;
	bool have, linked;
	int i, error;

	if ((kev->fflags & (NOTE_DELETE | NOTE_RENAME)) != 0 ||
	    (d->d_pfd >= 0 && (int)kev->ident == d->d_pfd))
		cf_hsock_rearm(d);
	for (i = 0; i < g.g_nsocks; i++) {
		s = &g.g_socks[i];
		if (!s->s_ok || s->s_dir != d)
			continue;
		have = fstatat(d->d_fd, s->s_name, &st, AT_SYMLINK_NOFOLLOW) ==
		    0 && S_ISSOCK(st.st_mode);
		linked = fstatat(s->s_fs->f_privfd, s->s_link, &lt,
		    AT_SYMLINK_NOFOLLOW) == 0;
		if (have && linked && st.st_dev == lt.st_dev &&
		    st.st_ino == lt.st_ino)
			continue;
		if (linked && unlinkat(s->s_fs->f_privfd, s->s_link, 0) != 0) {
			syslog(LOG_ERR, "session %s: allowed socket %s: "
			    "unlink: %m", g.g_sid, s->s_path);
			continue;
		}
		if (!have)
			continue;
		if ((error = cf_sock_link(s)) != 0)
			syslog(LOG_ERR, "session %s: allowed socket %s: "
			    "link: %s", g.g_sid, s->s_path, strerror(error));
		else
			syslog(LOG_NOTICE, "session %s: allowed socket %s "
			    "linked again", g.g_sid, s->s_path);
	}
}

/*
 * Remove the session's link directories the header records (seal, and
 * the daemon's abort and recovery: 5.5.2, 5.12): each mount root reached
 * without a link and checked by fsid, then .confine-sock/<sid>, its
 * entries and itself.  A directory already gone is done; the first other
 * failure is returned after every directory was tried.
 */
int
cf_sockdirs_remove(int sdirfd, const char *sid)
{
	ucl_object_t *l;
	const ucl_object_t *e, *m, *f;
	ucl_object_iter_t it;
	struct dirent *de;
	fsid_t fsid;
	DIR *dir;
	int rootfd, cs, pd, fd, error, first;

	if ((l = cf_header_list(sdirfd, "sockdirs")) == NULL)
		return (errno == ENOENT ? 0 : errno);
	if ((rootfd = open("/", O_SEARCH | O_DIRECTORY | O_CLOEXEC)) < 0) {
		error = errno;
		ucl_object_unref(l);
		return (error);
	}
	first = 0;
	it = NULL;
	while ((e = ucl_object_iterate(l, &it, true)) != NULL) {
		m = ucl_object_lookup(e, "mount");
		f = ucl_object_lookup(e, "fsid");
		error = 0;
		if (m == NULL || f == NULL || ucl_object_type(m) != UCL_STRING ||
		    ucl_object_type(f) != UCL_STRING ||
		    ucl_object_tostring(m)[0] != '/' ||
		    sscanf(ucl_object_tostring(f), "FSID:%d:%d", &fsid.val[0],
		    &fsid.val[1]) != 2)
			error = EINVAL;
		if (error == 0)
			error = cf_sockroot(rootfd, ucl_object_tostring(m),
			    &fsid, false, &cs);
		if (error == ENOENT || error == ESTALE) {
			error = 0;	/* never made, or that mount is gone */
			continue;
		}
		if (error == 0) {
			pd = openat(cs, sid, O_RDONLY | O_DIRECTORY |
			    O_NOFOLLOW | O_CLOEXEC);
			if (pd < 0)
				error = errno == ENOENT ? 0 : errno;
			else if ((fd = dup(pd)) < 0 ||
			    (dir = fdopendir(fd)) == NULL) {
				error = errno;
				if (fd >= 0)
					(void)close(fd);
				(void)close(pd);
				pd = -1;
			} else {
				struct cf_list names = { NULL, 0 };
				int k;

				/* The names first, then the unlinks (L5). */
				while (error == 0 &&
				    (de = readdir(dir)) != NULL)
					if (strcmp(de->d_name, ".") != 0 &&
					    strcmp(de->d_name, "..") != 0)
						error = cf_list_add(&names,
						    de->d_name);
				closedir(dir);
				for (k = 0; k < names.l_n; k++) {
					if (unlinkat(pd, names.l_v[k], 0) !=
					    0 && errno != ENOENT && error == 0)
						error = errno;
					free(names.l_v[k]);
				}
				free(names.l_v);
				(void)close(pd);
				if (error == 0 && unlinkat(cs, sid,
				    AT_REMOVEDIR) != 0 && errno != ENOENT)
					error = errno;
			}
			(void)close(cs);
		}
		if (error != 0) {
			syslog(LOG_ERR, "session %s: link directory %s/"
			    CF_SOCKDIR "/%s: %s", sid,
			    ucl_object_tostring(m), sid, strerror(error));
			if (first == 0)
				first = error;
		}
	}
	ucl_object_unref(l);
	(void)close(rootfd);
	return (first);
}
