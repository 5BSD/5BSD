/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * libdq: dq_swap_names (C16, dq-transparency rev 6 T-S01 and T-S11).  A
 * SWAP answer substitutes one open; every other call that names the same
 * path would still reach the original.  The map names the substitutes:
 * a later RESOLVE of a mapped name from a real start is answered REAL to
 * the substitute's path (stat, lstat, access, chmod, utimes, pathconf,
 * chdir, exec, readlink, realpath, getfh, mkdir and the other operations
 * the kernel performs on a path), and unlink, rename and link are
 * performed here on the substitute and answered OK.
 *
 * A name is a directory and a last component.  The directory is held open
 * (O_PATH), so its identity cannot be reused while the name is mapped, and
 * an event's name is found by walking the requester's path to its last
 * directory and comparing that directory's identity and the component.
 * The walk is namei's, for the requester (review 1: H1, M1, M2):
 * component by component with openat(O_PATH | O_DIRECTORY | O_NOFOLLOW)
 * from "/" or the start hint; the requester's search permission checked
 * (dq_access) on every directory before a component is looked up in it,
 * "." and ".." included; symbolic links of every component but the last
 * followed (the link's own directory searched, then its target from "/"
 * or that directory); ".." the physical parent.  An action is made only
 * "at" the directory descriptors the walk returned and at the substitute's
 * own directory descriptor, never on a path the kernel would resolve
 * again, so a component replaced after the checks (a directory swapped for
 * a symbolic link) changes nothing.  A walk that fails leaves the event to
 * the caller when no side of it is mapped: a PASS makes the kernel fail
 * the same way, with the requester's own credential and in its own order.
 * Neither side mapped is always left to the caller, so this process never
 * acts on a name of the requester's that names no substitute.
 *
 * The walk runs in this process's namespace, which is the requester's only
 * when the kernel says so: a lookup marked DQ_RF_OTHERROOT (another root,
 * or a jail the queue owner cannot see), by a requester in a jail, from a
 * served start or under a served root, of the kernel's own classes, or
 * restricted (capability mode, BENEATH, RESOLVE_IN_ROOT, NO_XDEV) cannot
 * be mapped and is left to the caller.
 *
 * A removed name stays removed (review 1, M3, the overlay rule): unlink
 * and rename away keep the entry as a whiteout, which answers ENOENT to
 * every lookup; an open with O_CREAT is the caller's to answer with a new
 * file (dq_swap_answer() maps the name to it), and a rename or link onto a
 * whiteout places the file at the removed substitute's name.  The
 * original under the name is not reached again through the map.
 */

#include <sys/param.h>
#include <sys/stat.h>
#include <sys/user.h>

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "libdq.h"

/* A walk's result that is not an errno: the name cannot be placed here. */
#define	SN_UNPLACED	(-1)

/*
 * An entry is immutable once installed and freed with its last reference:
 * a lookup holds it across the system calls it makes, and a change
 * installs a new entry in its place.
 */
struct sn_ent {
	atomic_uint	 e_ref;
	char		*e_base;	/* the name's last component */
	int		 e_pfd;		/* O_PATH: the name's directory */
	dev_t		 e_pdev;	/* its identity, pinned by e_pfd */
	ino_t		 e_pino;
	bool		 e_whiteout;	/* removed: the name answers ENOENT */
	int		 e_sdfd;	/* O_PATH: the substitute's directory */
	char		*e_sbase;	/* the substitute's name there */
	char		*e_subst;	/* its absolute path (REAL answers) */
	dev_t		 e_dev;		/* the substitute (live entries) */
	ino_t		 e_ino;
};

struct dq_swap_names {
	int		 s_q;
	pthread_mutex_t	 s_mtx;		/* s_ent, s_n, s_cap; no system call
					   is made under it */
	struct sn_ent	**s_ent;
	size_t		 s_n, s_cap;
	void		(*s_hook)(void *, int);	/* tests (DQ_SWAP_CP_*) */
	void		*s_hookarg;
};

/* One side of an event: the requester's path walked. */
struct sn_side {
	int		 sd_rc;		/* 0, an errno, or SN_UNPLACED */
	int		 sd_dfd;	/* sd_rc 0: the last directory */
	struct stat	 sd_dst;	/* its stat */
	char		 sd_base[NAME_MAX + 1];
	bool		 sd_trailing;	/* the path ended in '/' */
	struct sn_ent	*sd_e;		/* the mapped entry, held, or NULL */
};

static void
sn_ent_free(struct sn_ent *e)
{

	if (e->e_pfd != -1)
		(void)close(e->e_pfd);
	if (e->e_sdfd != -1)
		(void)close(e->e_sdfd);
	free(e->e_base);
	free(e->e_sbase);
	free(e->e_subst);
	free(e);
}

static void
sn_rele(struct sn_ent *e)
{

	if (e != NULL && atomic_fetch_sub(&e->e_ref, 1) == 1)
		sn_ent_free(e);
}

/*
 * A duplicate of a directory descriptor this library holds, close-on-fork
 * and close-on-exec, as every descriptor it opens: the caller's children
 * (dqswap's pdfork child, which enters a jail) must not inherit the held
 * directories (jail_attach(2) and chroot(2) refuse a process with an open
 * directory).  One reopen of the same directory (O_EMPTY_PATH) sets both
 * flags at once, so no concurrent fork or exec sees the new descriptor
 * without them.
 */
static int
sn_dup(int fd)
{

	return (openat(fd, "", O_PATH | O_EMPTY_PATH | O_DIRECTORY |
	    O_CLOEXEC | O_CLOFORK));
}

/*
 * A new whiteout entry (one reference, not installed): base in the
 * directory pfd of identity (pdev, pino), its substitute's place sbase in
 * the directory sdfd, whose path is subst.  The descriptors are
 * duplicated.  sn_ent_live() makes it name a file before it is installed.
 */
static struct sn_ent *
sn_ent_new(const char *base, int pfd, dev_t pdev, ino_t pino, int sdfd,
    const char *sbase, const char *subst)
{
	struct sn_ent *e;

	e = calloc(1, sizeof(*e));
	if (e == NULL)
		return (NULL);
	atomic_init(&e->e_ref, 1);
	e->e_pfd = sn_dup(pfd);		/* both are directories */
	e->e_sdfd = sn_dup(sdfd);
	e->e_base = strdup(base);
	e->e_sbase = strdup(sbase);
	e->e_subst = strdup(subst);
	if (e->e_pfd == -1 || e->e_sdfd == -1 || e->e_base == NULL ||
	    e->e_sbase == NULL || e->e_subst == NULL) {
		sn_ent_free(e);
		return (NULL);
	}
	e->e_pdev = pdev;
	e->e_pino = pino;
	e->e_whiteout = true;
	return (e);
}

/* A whiteout entry of e's name at e's substitute's place. */
static struct sn_ent *
sn_ent_like(const struct sn_ent *e)
{

	return (sn_ent_new(e->e_base, e->e_pfd, e->e_pdev, e->e_pino,
	    e->e_sdfd, e->e_sbase, e->e_subst));
}

/* Before it is installed: e names the file st at its place. */
static void
sn_ent_live(struct sn_ent *e, const struct stat *st)
{

	e->e_whiteout = false;
	e->e_dev = st->st_dev;
	e->e_ino = st->st_ino;
}

/* The index of the entry of (dev, ino, base), or -1; s_mtx held. */
static ssize_t
sn_find(const struct dq_swap_names *sn, dev_t dev, ino_t ino,
    const char *base)
{
	size_t i;

	for (i = 0; i < sn->s_n; i++)
		if (sn->s_ent[i]->e_pdev == dev &&
		    sn->s_ent[i]->e_pino == ino &&
		    strcmp(sn->s_ent[i]->e_base, base) == 0)
			return ((ssize_t)i);
	return (-1);
}

/*
 * Install e (the map takes its reference), replacing its name's entry.
 * Replacing allocates nothing; only a new name can fail (ENOMEM).
 */
static int
sn_install(struct dq_swap_names *sn, struct sn_ent *e)
{
	struct sn_ent **ne, *old;
	ssize_t i;

	old = NULL;
	pthread_mutex_lock(&sn->s_mtx);
	i = sn_find(sn, e->e_pdev, e->e_pino, e->e_base);
	if (i >= 0) {
		old = sn->s_ent[i];
		sn->s_ent[i] = e;
	} else {
		if (sn->s_n == sn->s_cap) {
			ne = reallocarray(sn->s_ent, sn->s_cap == 0 ? 8 :
			    sn->s_cap * 2, sizeof(*ne));
			if (ne == NULL) {
				pthread_mutex_unlock(&sn->s_mtx);
				sn_rele(e);
				return (ENOMEM);
			}
			sn->s_ent = ne;
			sn->s_cap = sn->s_cap == 0 ? 8 : sn->s_cap * 2;
		}
		sn->s_ent[sn->s_n++] = e;
	}
	pthread_mutex_unlock(&sn->s_mtx);
	sn_rele(old);
	return (0);
}

/* Remove e if it is still its name's entry. */
static void
sn_uninstall(struct dq_swap_names *sn, struct sn_ent *e)
{
	struct sn_ent *old;
	ssize_t i;

	old = NULL;
	pthread_mutex_lock(&sn->s_mtx);
	i = sn_find(sn, e->e_pdev, e->e_pino, e->e_base);
	if (i >= 0 && sn->s_ent[i] == e) {
		old = e;
		sn->s_ent[i] = sn->s_ent[--sn->s_n];
	}
	pthread_mutex_unlock(&sn->s_mtx);
	sn_rele(old);
}

/* Whether some entry's last component is base (a walk is worth making). */
static bool
sn_has_base(struct dq_swap_names *sn, const char *base)
{
	size_t i;
	bool found;

	found = false;
	pthread_mutex_lock(&sn->s_mtx);
	for (i = 0; i < sn->s_n && !found; i++)
		found = strcmp(sn->s_ent[i]->e_base, base) == 0;
	pthread_mutex_unlock(&sn->s_mtx);
	return (found);
}

/*
 * The entry of base in the directory pst, held, or NULL.  A live entry
 * whose substitute is no longer the file that was mapped (removed or
 * replaced by someone other than this map) ends the mapping.
 */
static struct sn_ent *
sn_get(struct dq_swap_names *sn, const struct stat *pst, const char *base)
{
	struct sn_ent *e;
	struct stat st;
	ssize_t i;

	e = NULL;
	pthread_mutex_lock(&sn->s_mtx);
	i = sn_find(sn, pst->st_dev, pst->st_ino, base);
	if (i >= 0) {
		e = sn->s_ent[i];
		atomic_fetch_add(&e->e_ref, 1);
	}
	pthread_mutex_unlock(&sn->s_mtx);
	if (e == NULL || e->e_whiteout)
		return (e);
	if (fstatat(e->e_sdfd, e->e_sbase, &st, AT_SYMLINK_NOFOLLOW) != 0 ||
	    !S_ISREG(st.st_mode) || st.st_dev != e->e_dev ||
	    st.st_ino != e->e_ino) {
		sn_uninstall(sn, e);
		sn_rele(e);
		return (NULL);
	}
	return (e);
}

static void
sn_hook(struct dq_swap_names *sn, int point)
{

	if (sn->s_hook != NULL)
		sn->s_hook(sn->s_hookarg, point);
}

/*
 * The last component of path (trailing slashes ignored) into out: false
 * when there is none ("", only slashes), it is "." or "..", or too long.
 */
static bool
sn_lastcomp(const char *path, char *out, size_t len)
{
	size_t end, start;

	end = strlen(path);
	while (end > 0 && path[end - 1] == '/')
		end--;
	start = end;
	while (start > 0 && path[start - 1] != '/')
		start--;
	if (end == start || end - start >= len)
		return (false);
	memcpy(out, path + start, end - start);
	out[end - start] = '\0';
	return (strcmp(out, ".") != 0 && strcmp(out, "..") != 0);
}

static int
sn_open_root(void)
{

	return (open("/", O_PATH | O_DIRECTORY | O_CLOEXEC | O_CLOFORK));
}

/*
 * The start hint's directory (an absolute canonical path, vn_fullpath's):
 * opened component by component without following any link, and without
 * the requester's checks, which namei does not make on the directories
 * above its start.  -1 when it cannot be opened.
 */
static int
sn_open_start(const char *sp)
{
	char comp[NAME_MAX + 1];
	const char *p;
	size_t n;
	int dfd, nfd;

	dfd = sn_open_root();
	for (p = sp; dfd != -1;) {
		while (*p == '/')
			p++;
		if (*p == '\0')
			break;
		n = strcspn(p, "/");
		if (n > NAME_MAX || (n == 1 && p[0] == '.') ||
		    (n == 2 && p[0] == '.' && p[1] == '.')) {
			(void)close(dfd);
			return (-1);
		}
		memcpy(comp, p, n);
		comp[n] = '\0';
		p += n;
		nfd = openat(dfd, comp, O_PATH | O_DIRECTORY | O_NOFOLLOW |
		    O_CLOEXEC | O_CLOFORK);
		(void)close(dfd);
		dfd = nfd;
	}
	return (dfd);
}

/*
 * Walk path as namei does for the requester (cred; NULL for this process's
 * own names, unchecked); see the comment at the top.  0 with w->sd_dfd an
 * O_PATH descriptor of the last directory, w->sd_dst its stat and
 * w->sd_base the last component; or the errno the walk ends with; or
 * SN_UNPLACED (no start, a start that cannot be opened, no last
 * component).  nosym: a link on the way is ELOOP (DQ_RF_NOSYMLINKS).
 */
static int
sn_walk(const struct dq_cred *cred, const char *path, const char *sp,
    bool hint, bool nosym, struct sn_side *w)
{
	char buf[PATH_MAX], nb[PATH_MAX], comp[NAME_MAX + 1];
	const char *p, *cstart, *next, *q;
	struct stat st;
	ssize_t ll;
	size_t n, rest;
	int dfd, error, nfd, nlinks;

	w->sd_dfd = -1;
	w->sd_trailing = false;
	if (strlcpy(buf, path, sizeof(buf)) >= sizeof(buf))
		return (ENAMETOOLONG);
	if (buf[0] == '/')
		dfd = sn_open_root();
	else if (hint && sp != NULL && sp[0] == '/')
		dfd = sn_open_start(sp);
	else
		return (SN_UNPLACED);
	if (dfd == -1)
		return (SN_UNPLACED);
	nlinks = 0;
	for (p = buf;;) {
		while (*p == '/')
			p++;
		if (*p == '\0') {
			error = SN_UNPLACED;	/* a directory, no name */
			break;
		}
		cstart = p;
		n = strcspn(p, "/");
		next = p + n;
		for (q = next; *q == '/'; q++)
			;
		if (n > NAME_MAX) {
			error = ENAMETOOLONG;
			break;
		}
		memcpy(comp, p, n);
		comp[n] = '\0';
		/* namei: search on the directory before each component. */
		if (fstat(dfd, &st) != 0) {
			error = errno;
			break;
		}
		if (cred != NULL &&
		    (error = dq_access(cred, &st, X_OK, NULL)) != 0)
			break;
		if (*q == '\0') {
			if (strcmp(comp, ".") == 0 || strcmp(comp, "..") == 0) {
				error = SN_UNPLACED;
				break;
			}
			strlcpy(w->sd_base, comp, sizeof(w->sd_base));
			w->sd_trailing = *next == '/';
			w->sd_dst = st;
			w->sd_dfd = dfd;
			return (0);
		}
		p = next;
		if (strcmp(comp, ".") == 0)
			continue;
		if (strcmp(comp, "..") == 0) {
			/* The physical parent; "/" stays (the process root). */
			nfd = openat(dfd, "..", O_PATH | O_DIRECTORY |
			    O_CLOEXEC | O_CLOFORK);
			if (nfd == -1) {
				error = errno;
				break;
			}
			(void)close(dfd);
			dfd = nfd;
			continue;
		}
		if (fstatat(dfd, comp, &st, AT_SYMLINK_NOFOLLOW) != 0) {
			error = errno;
			break;
		}
		if (S_ISLNK(st.st_mode)) {
			if (nosym || ++nlinks > MAXSYMLINKS) {
				error = ELOOP;
				break;
			}
			ll = readlinkat(dfd, comp, nb, sizeof(nb));
			if (ll < 0) {
				error = errno;
				break;
			}
			if (ll == 0) {
				error = ENOENT;
				break;
			}
			/* The target, then the rest ("/..." from p). */
			rest = strlen(p);
			if ((size_t)ll + rest >= sizeof(nb)) {
				error = ENAMETOOLONG;
				break;
			}
			memcpy(nb + ll, p, rest + 1);
			memcpy(buf, nb, (size_t)ll + rest + 1);
			p = buf;
			if (buf[0] == '/') {
				nfd = sn_open_root();
				if (nfd == -1) {
					error = errno;
					break;
				}
				(void)close(dfd);
				dfd = nfd;
			}
			continue;
		}
		if (!S_ISDIR(st.st_mode)) {
			error = ENOTDIR;
			break;
		}
		nfd = openat(dfd, comp, O_PATH | O_DIRECTORY | O_NOFOLLOW |
		    O_CLOEXEC | O_CLOFORK);
		if (nfd == -1) {
			error = errno;
			/*
			 * Replaced since the fstatat (by a link or a file):
			 * look at it again, counted with the links so that a
			 * component that keeps changing ends the walk.
			 */
			if ((error == ELOOP || error == EMLINK ||
			    error == ENOTDIR) && ++nlinks <= MAXSYMLINKS) {
				p = cstart;
				continue;
			}
			break;
		}
		(void)close(dfd);
		dfd = nfd;
	}
	(void)close(dfd);
	return (error);
}

/*
 * Whether path (the event's first, or with second its second) can be
 * named in this process's namespace: not a jailed requester, not
 * DQ_RF_OTHERROOT, a user lookup from a real start without a served root,
 * not restricted.
 */
static bool
sn_nameable(const struct dq_event *ev, const struct dq_resolve_body *rb,
    const char *path, bool second)
{

	if (ev->de_caller.dc_jid != 0 ||
	    (ev->de_caller.dc_flags & DQ_CALLER_F_KERNEL) != 0 ||
	    rb->drs_flags != DQ_RCLASS_USER || rb->drs_root != 0 ||
	    path == NULL || path[0] == '\0' ||
	    (rb->drs_rflags & (DQ_RF_OTHERROOT | DQ_RF_STRICTREL |
	    DQ_RF_BENEATH | DQ_RF_RINROOT | DQ_RF_NOXDEV |
	    DQ_RF_EMPTYPATH)) != 0)
		return (false);
	if (!second)
		return (rb->drs_start_kind != DQ_START_SERVED);
	return (rb->drs_start2_kind != DQ_START_SERVED &&
	    (rb->drs_rflags & (DQ_RF_STRICTREL2 | DQ_RF_BENEATH2)) == 0);
}

/* Walk one side of the event and find its entry (sd_e). */
static void
sn_side_resolve(struct dq_swap_names *sn, const struct dq_event *ev,
    const struct dq_resolve_body *rb, const struct dq_cred *cred,
    const char *path, const char *sp, bool second, struct sn_side *sd)
{
	uint32_t hintflag;

	sd->sd_e = NULL;
	sd->sd_dfd = -1;
	sd->sd_trailing = false;
	hintflag = second ? DQ_RF_STARTPATH2_VALID : DQ_RF_STARTPATH_VALID;
	if (!sn_nameable(ev, rb, path, second)) {
		sd->sd_rc = SN_UNPLACED;
		return;
	}
	sd->sd_rc = sn_walk(cred, path, sp, (rb->drs_rflags & hintflag) != 0,
	    !second && (rb->drs_rflags & DQ_RF_NOSYMLINKS) != 0, sd);
	if (sd->sd_rc == 0)
		sd->sd_e = sn_get(sn, &sd->sd_dst, sd->sd_base);
}

static void
sn_side_done(struct sn_side *sd)
{

	if (sd->sd_dfd != -1)
		(void)close(sd->sd_dfd);
	sd->sd_dfd = -1;
	sn_rele(sd->sd_e);
	sd->sd_e = NULL;
}

/*
 * The removal checks of a name in the directory dst whose file is fst:
 * write on the directory, then the sticky rule (ufs_delete_denied's
 * order, mode bits only).
 */
static int
sn_remove_check(const struct dq_cred *cred, const struct stat *dst,
    const struct stat *fst)
{
	int error;

	error = dq_access(cred, dst, W_OK, NULL);
	if (error == 0 && (dst->st_mode & S_ISTXT) != 0 &&
	    cred->dcr_uid != dst->st_uid && cred->dcr_uid != fst->st_uid &&
	    (cred->dcr_priv & DQ_SAPRIV_ADMIN) == 0)
		error = EPERM;
	return (error);
}

/* Split an absolute path into its directory (opened O_PATH) and base. */
static int
sn_open_parent(const char *path, char *base, size_t len)
{
	char dir[PATH_MAX];
	char *slash;

	if (strlcpy(dir, path, sizeof(dir)) >= sizeof(dir)) {
		errno = ENAMETOOLONG;
		return (-1);
	}
	slash = strrchr(dir, '/');
	if (slash == NULL || slash[1] == '\0' ||
	    strlcpy(base, slash + 1, len) >= len) {
		errno = EINVAL;
		return (-1);
	}
	if (slash == dir)
		slash[1] = '\0';
	else
		*slash = '\0';
	return (open(dir, O_PATH | O_DIRECTORY | O_CLOEXEC | O_CLOFORK));
}

/*
 * Map the name (base in the directory pfd, pst) to the regular file whose
 * real path is subst and identity st: the substitute's directory is opened
 * and the file found there again by identity.  sn_map_entry() makes the
 * entry (not installed), sn_map() installs it too.
 */
static int
sn_map_entry(const char *base, int pfd, const struct stat *pst,
    const char *subst, const struct stat *st, struct sn_ent **ep)
{
	char sbase[NAME_MAX + 1];
	struct sn_ent *e;
	struct stat ss;
	int sdfd;

	sdfd = sn_open_parent(subst, sbase, sizeof(sbase));
	if (sdfd == -1)
		return (errno);
	if (fstatat(sdfd, sbase, &ss, AT_SYMLINK_NOFOLLOW) != 0 ||
	    !S_ISREG(ss.st_mode) || ss.st_dev != st->st_dev ||
	    ss.st_ino != st->st_ino) {
		(void)close(sdfd);
		return (ESTALE);
	}
	e = sn_ent_new(base, pfd, pst->st_dev, pst->st_ino, sdfd, sbase,
	    subst);
	(void)close(sdfd);
	if (e == NULL)
		return (ENOMEM);
	sn_ent_live(e, &ss);
	*ep = e;
	return (0);
}

static int
sn_map(struct dq_swap_names *sn, const char *base, int pfd,
    const struct stat *pst, const char *subst, const struct stat *st)
{
	struct sn_ent *e;
	int error;

	error = sn_map_entry(base, pfd, pst, subst, st, &e);
	if (error != 0)
		return (error);
	return (sn_install(sn, e));
}

struct dq_swap_names *
dq_swap_names_create(int q)
{
	struct dq_swap_names *sn;

	sn = calloc(1, sizeof(*sn));
	if (sn == NULL)
		return (NULL);
	sn->s_q = q;
	if (pthread_mutex_init(&sn->s_mtx, NULL) != 0) {
		free(sn);
		errno = ENOMEM;
		return (NULL);
	}
	return (sn);
}

void
dq_swap_names_destroy(struct dq_swap_names *sn)
{
	size_t i;

	if (sn == NULL)
		return;
	for (i = 0; i < sn->s_n; i++)
		sn_rele(sn->s_ent[i]);
	free(sn->s_ent);
	pthread_mutex_destroy(&sn->s_mtx);
	free(sn);
}

int
dq_swap_names_set_hook(struct dq_swap_names *sn, void (*hook)(void *, int),
    void *arg)
{

	if (sn == NULL) {
		errno = EINVAL;
		return (-1);
	}
	sn->s_hook = hook;
	sn->s_hookarg = arg;
	return (0);
}

int
dq_swap_names_add(struct dq_swap_names *sn, const char *name,
    const char *subst)
{
	char real[PATH_MAX];
	struct sn_side sd;
	struct stat st;
	int error;

	if (sn == NULL || name == NULL || subst == NULL || name[0] != '/' ||
	    subst[0] != '/') {
		errno = EINVAL;
		return (-1);
	}
	if (realpath(subst, real) == NULL || stat(real, &st) != 0)
		return (-1);
	if (!S_ISREG(st.st_mode)) {
		errno = EFTYPE;
		return (-1);
	}
	/* The name is this process's own: its directory, unchecked. */
	error = sn_walk(NULL, name, NULL, false, false, &sd);
	if (error == 0 && sd.sd_trailing) {
		(void)close(sd.sd_dfd);
		error = SN_UNPLACED;
	}
	if (error != 0) {
		errno = error == SN_UNPLACED ? EINVAL : error;
		return (-1);
	}
	error = sn_map(sn, sd.sd_base, sd.sd_dfd, &sd.sd_dst, real, &st);
	(void)close(sd.sd_dfd);
	if (error != 0) {
		errno = error;
		return (-1);
	}
	return (0);
}

/* Answer the event with error (0: OK, which the caller checked it takes). */
static int
sn_reply(struct dq_swap_names *sn, uint64_t id,
    const struct dq_resolve_body *rb, int error)
{
	int r;

	/* An errno the system call cannot return is EIO (D191). */
	if (error != 0 && !dq_resolve_errno_allowed_ev(rb, error))
		error = EIO;
	r = error == 0 ? dq_reply_resolve_ok(sn->s_q, id) :
	    dq_reply_resolve_errno(sn->s_q, id, error);
	if (r != 0 && errno != ESRCH)
		return (-1);
	return (1);
}

int
dq_swap_answer(struct dq_swap_names *sn, const struct dq_event *ev, int fd,
    const char *subst, uint32_t flags, const struct dq_limits *lim)
{
	const struct dq_resolve_body *rb;
	const char *path, *sp;
	struct kinfo_file kif;
	struct dq_cred cred;
	struct sn_side sd;
	struct sn_ent *e;
	struct stat st, fst;
	char real[PATH_MAX];
	int error, oflags, r;
	bool exists;

	if (dq_event_resolve(ev, &rb, &path, NULL, &sp, NULL) != 0 ||
	    dq_event_cred(ev, &cred) != 0)
		return (-1);
	oflags = (int)rb->drs_mode;
	sn_side_resolve(sn, ev, rb, &cred, path, sp, false, &sd);
	error = 0;
	if (sd.sd_rc != 0 && sd.sd_rc != SN_UNPLACED) {
		/* The walk's own refusal: search, a missing directory. */
		error = sd.sd_rc;
	} else if (sd.sd_rc == 0) {
		/*
		 * The name checks of the open it replaces.  A removed name
		 * is gone (ENOENT without O_CREAT) and a substituted one
		 * exists (EEXIST under O_CREAT | O_EXCL); whether a name
		 * the map does not hold exists is the caller's own open
		 * (dq(4)).  To create, write on the parent.
		 */
		if (sd.sd_e != NULL)
			exists = !sd.sd_e->e_whiteout;
		else
			exists = (oflags & O_CREAT) == 0 ||
			    fstatat(sd.sd_dfd, sd.sd_base, &st,
			    AT_SYMLINK_NOFOLLOW) == 0 || errno != ENOENT;
		if (sd.sd_e != NULL && !exists && (oflags & O_CREAT) == 0)
			error = ENOENT;
		else if (sd.sd_e != NULL && exists &&
		    (oflags & (O_CREAT | O_EXCL)) == (O_CREAT | O_EXCL))
			error = EEXIST;
		else if (!exists)
			error = dq_access(&cred, &sd.sd_dst, W_OK, NULL);
	}
	if (error != 0) {
		sn_side_done(&sd);
		if (!dq_resolve_errno_allowed_ev(rb, error))
			error = EIO;
		if (dq_reply_resolve_errno(sn->s_q, ev->de_id, error) != 0 &&
		    errno != ESRCH)
			return (-1);
		return (1);
	}
	/*
	 * The name will be the substitute's when the substitute is a file
	 * with a name: a regular file on a vnode (KF_TYPE_VNODE).  Its entry
	 * is made before the reply, from subst (absolute, made canonical as
	 * dq_swap_names_add's) or else the path the kernel gives the
	 * descriptor (F_KINFO), and the file found there again by identity.
	 * Such a file the kernel cannot name (a file just made with O_CREAT
	 * has no name-cache entry on UFS, and vn_fullpath(9) does not search
	 * a directory for a file; an unlinked file has no name at all) and no
	 * subst, or a subst that is not the file, fails here, before the
	 * reply: an answer whose name the map then loses would leave the
	 * program's file unreachable under its name.  A substitute that is
	 * no vnode (POSIX shm, memfd_create(2)) is not mapped here: the
	 * kernel's SWAP takes vnode files only (open_swap_admit(): EOPNOTSUPP),
	 * so its own refusal is what the caller gets, not a mapping error.
	 */
	e = NULL;
	memset(&kif, 0, sizeof(kif));
	kif.kf_structsize = sizeof(kif);
	error = fstat(fd, &fst) != 0 || fcntl(fd, F_KINFO, &kif) != 0 ?
	    errno : 0;
	if (error == 0 && subst != NULL && subst[0] != '/')
		error = EINVAL;		/* as dq_swap_names_add() */
	if (error == 0 && sd.sd_rc == 0 && kif.kf_type == KF_TYPE_VNODE &&
	    S_ISREG(fst.st_mode)) {
		if (subst != NULL) {
			if (realpath(subst, real) == NULL)
				error = errno;
		} else if (kif.kf_path[0] != '/')
			error = ENOENT;
		else
			strlcpy(real, kif.kf_path, sizeof(real));
		if (error == 0)
			error = sn_map_entry(sd.sd_base, sd.sd_dfd,
			    &sd.sd_dst, real, &fst, &e);
	}
	r = error != 0 ? -1 :
	    dq_reply_resolve_swap_limits(sn->s_q, ev->de_id, fd, flags, lim);
	if (r != 0) {
		if (error == 0)
			error = errno;
		sn_rele(e);
		sn_side_done(&sd);
		errno = error;
		return (-1);
	}
	/*
	 * Taken: the program's file is the substitute; map its name.  Only
	 * a name not yet in the map allocates: ENOMEM there leaves it
	 * unmapped after the reply (libdq.3 BUGS).
	 */
	if (e != NULL)
		(void)sn_install(sn, e);
	sn_side_done(&sd);
	return (0);
}

/* unlink(2) of a mapped name: the substitute, by identity, at its place. */
static int
sn_unlink(struct dq_swap_names *sn, const struct dq_event *ev,
    const struct dq_resolve_body *rb, const struct dq_cred *cred,
    struct sn_side *sd)
{
	struct sn_ent *e, *w;
	struct stat st;
	int error, sfd;

	e = sd->sd_e;
	if (e->e_whiteout)
		return (sn_reply(sn, ev->de_id, rb, ENOENT));
	if (sd->sd_trailing)
		return (sn_reply(sn, ev->de_id, rb, ENOTDIR));
	if (!dq_resolve_accepts(rb, DQ_RESOLVE_OK))
		return (sn_reply(sn, ev->de_id, rb, EIO));
	sfd = openat(e->e_sdfd, e->e_sbase, O_PATH | O_NOFOLLOW | O_CLOEXEC |
	    O_CLOFORK);
	if (sfd == -1)
		return (sn_reply(sn, ev->de_id, rb, EIO));
	error = fstat(sfd, &st) != 0 || st.st_dev != e->e_dev ||
	    st.st_ino != e->e_ino ? EIO : 0;
	if (error == 0)
		error = sn_remove_check(cred, &sd->sd_dst, &st);
	/* Made before the act, so that the act is never left unrecorded. */
	w = NULL;
	if (error == 0 && (w = sn_ent_like(e)) == NULL)
		error = ENOMEM;
	if (error == 0) {
		sn_hook(sn, DQ_SWAP_CP_CHECKED);
		/* Only while the name still is that file (else EDEADLK). */
		if (funlinkat(e->e_sdfd, e->e_sbase, sfd, 0) != 0)
			error = errno == EDEADLK ? EIO : errno;
	}
	(void)close(sfd);
	if (error == 0)
		error = sn_install(sn, w);	/* replaces e: no allocation */
	else
		sn_rele(w);
	return (sn_reply(sn, ev->de_id, rb, error));
}

/*
 * The checks of one side of a rename or link after its walk, in the order
 * the kernel's lookups make them: the walk's errno (EXDEV for a name that
 * cannot be placed, as across file systems); a removed name does not
 * exist; a trailing slash on a file is ENOTDIR.  *st gets the file the
 * name holds when *exists.
 */
static int
sn_side_file(const struct sn_side *sd, struct stat *st, bool *exists)
{
	struct sn_ent *e;

	*exists = false;
	if (sd->sd_rc == SN_UNPLACED)
		return (EXDEV);
	if (sd->sd_rc != 0)
		return (sd->sd_rc);
	e = sd->sd_e;
	if (e != NULL) {
		if (e->e_whiteout)
			return (0);
		if (fstatat(e->e_sdfd, e->e_sbase, st,
		    AT_SYMLINK_NOFOLLOW) != 0)
			return (EIO);
		*exists = true;
	} else if (fstatat(sd->sd_dfd, sd->sd_base, st,
	    AT_SYMLINK_NOFOLLOW) == 0)
		*exists = true;
	else if (errno != ENOENT)
		return (errno);
	if (*exists && sd->sd_trailing && !S_ISDIR(st->st_mode))
		return (ENOTDIR);
	return (0);
}

/* Where a side's name is acted on: the substitute's place, or its own. */
static void
sn_side_at(const struct sn_side *sd, int *dfdp, char *name, size_t len)
{

	if (sd->sd_e != NULL) {
		*dfdp = sd->sd_e->e_sdfd;
		strlcpy(name, sd->sd_e->e_sbase, len);
	} else {
		*dfdp = sd->sd_dfd;
		strlcpy(name, sd->sd_base, len);
		/* The requester's trailing slash, for the kernel to judge. */
		if (sd->sd_trailing)
			strlcat(name, "/", len);
	}
}

/* Whether the file at (dfd, name) is st. */
static bool
sn_is(int dfd, const char *name, const struct stat *st, struct stat *now)
{

	return (fstatat(dfd, name, now, AT_SYMLINK_NOFOLLOW) == 0 &&
	    now->st_dev == st->st_dev && now->st_ino == st->st_ino);
}

/*
 * After an undo that failed (review 2 L5): the name at (dfd, name), at a
 * substitute's place, holds a file other than the one checked.  It is
 * removed by its own identity (funlinkat with a descriptor opened on it),
 * so a later dq_swap_names_add() of that substitute path cannot serve it;
 * the file checked, if it is there after all, is kept.  When even that
 * fails the name stays removed in the map (a whiteout) and the stray file
 * stays in the controller's directory.
 */
static void
sn_drop_unchecked(int dfd, const char *name, const struct stat *checked)
{
	struct stat st;
	int fd;

	fd = openat(dfd, name, O_PATH | O_NOFOLLOW | O_CLOEXEC |
	    O_CLOFORK);
	if (fd == -1)
		return;
	if (fstat(fd, &st) == 0 && (st.st_dev != checked->st_dev ||
	    st.st_ino != checked->st_ino))
		(void)funlinkat(dfd, name, fd, 0);
	(void)close(fd);
}

/*
 * rename(2) with a mapped side: the source's checks, then the target's,
 * then renameat2 at the walked descriptors.  What lands at either end must
 * be the file checked: otherwise it is moved back and the call fails, so
 * a requester racing its own directory (or one that can write the
 * substitute's) cannot place, or move, another file there.
 */
static int
sn_rename(struct dq_swap_names *sn, const struct dq_event *ev,
    const struct dq_resolve_body *rb, const struct dq_cred *cred,
    struct sn_side *s1, struct sn_side *s2)
{
	char n1[NAME_MAX + 2], n2[NAME_MAX + 2];
	struct stat st1, st2, land1, land2;
	struct sn_ent *w1, *w2;
	unsigned int rflags;
	int d1, d2, error;
	bool ex1, ex2, exchange, bad;

	rflags = rb->drs_mode;
	exchange = (rflags & AT_RENAME_EXCHANGE) != 0;
	/* The source: it exists, its directory's write, the sticky rule. */
	error = sn_side_file(s1, &st1, &ex1);
	if (error == 0 && !ex1)
		error = ENOENT;
	if (error == 0)
		error = sn_remove_check(cred, &s1->sd_dst, &st1);
	/* The target: its directory's write; the sticky rule if it exists. */
	if (error == 0)
		error = sn_side_file(s2, &st2, &ex2);
	if (error == 0)
		error = ex2 ? sn_remove_check(cred, &s2->sd_dst, &st2) :
		    dq_access(cred, &s2->sd_dst, W_OK, NULL);
	if (error == 0 && exchange && !ex2)
		error = ENOENT;
	if (error == 0 && !dq_resolve_accepts(rb, DQ_RESOLVE_OK))
		error = EIO;
	if (error != 0)
		return (sn_reply(sn, ev->de_id, rb, error));
	/* The same file under both names: nothing to do (kern_renameat). */
	if (s1->sd_e != NULL && s1->sd_e == s2->sd_e)
		return (sn_reply(sn, ev->de_id, rb, 0));
	/*
	 * Only a regular file is placed at a substitute's place (the map
	 * names regular files); another kind is EXDEV, as across file
	 * systems.
	 */
	if ((s2->sd_e != NULL && !S_ISREG(st1.st_mode)) ||
	    (s1->sd_e != NULL && exchange && !S_ISREG(st2.st_mode)))
		return (sn_reply(sn, ev->de_id, rb, EXDEV));
	/* The new entries, made before the act. */
	w1 = s1->sd_e != NULL ? sn_ent_like(s1->sd_e) : NULL;
	w2 = s2->sd_e != NULL ? sn_ent_like(s2->sd_e) : NULL;
	if ((s1->sd_e != NULL && w1 == NULL) ||
	    (s2->sd_e != NULL && w2 == NULL)) {
		sn_rele(w1);
		sn_rele(w2);
		return (sn_reply(sn, ev->de_id, rb, ENOMEM));
	}
	sn_side_at(s1, &d1, n1, sizeof(n1));
	sn_side_at(s2, &d2, n2, sizeof(n2));
	sn_hook(sn, DQ_SWAP_CP_CHECKED);
	if (renameat2(d1, n1, d2, n2, rflags) != 0) {
		error = errno;
		sn_rele(w1);
		sn_rele(w2);
		return (sn_reply(sn, ev->de_id, rb, error));
	}
	/*
	 * What landed is the file checked, at either end (review 2 L4: also
	 * when the substitute is the source, so whatever stood at its place
	 * is never moved unchecked).  The requester's trailing slash is not
	 * part of the name looked at.
	 */
	bad = !sn_is(d2, s2->sd_e != NULL ? n2 : s2->sd_base, &st1, &land2) ||
	    (exchange && !sn_is(d1, s1->sd_e != NULL ? n1 : s1->sd_base, &st2,
	    &land1));
	if (bad) {
		/*
		 * Back where it came from.  Failing that, a substitute's
		 * place holding a file nobody checked has it removed by
		 * identity, and its name stays removed.
		 */
		if (renameat2(d2, n2, d1, n1, exchange ? AT_RENAME_EXCHANGE :
		    AT_RENAME_NOREPLACE) == 0) {
			sn_rele(w1);
			sn_rele(w2);
		} else {
			if (w2 != NULL)
				sn_drop_unchecked(d2, n2, &st1);
			if (w1 != NULL && exchange)
				sn_drop_unchecked(d1, n1, &st2);
			if (w1 != NULL)
				(void)sn_install(sn, w1);
			if (w2 != NULL)
				(void)sn_install(sn, w2);
		}
		return (sn_reply(sn, ev->de_id, rb, EIO));
	}
	/*
	 * The names: a mapped target holds, at its place, what was renamed
	 * onto it; a mapped source is removed (a whiteout), or under
	 * RENAME_EXCHANGE holds what the target had.  Each replaces its
	 * name's entry, which allocates nothing.
	 */
	error = 0;
	if (w2 != NULL) {
		sn_ent_live(w2, &land2);
		error = sn_install(sn, w2);
	}
	if (w1 != NULL) {
		if (exchange)
			sn_ent_live(w1, &land1);
		if (sn_install(sn, w1) != 0)
			error = ENOMEM;
	}
	return (sn_reply(sn, ev->de_id, rb, error));
}

/*
 * link(2) with a mapped side: the source exists and is no directory
 * (EPERM); the target's walk; EEXIST for a target that exists; the target
 * directory's write (kern_linkat, ufs_lookup_ino).  linkat at the walked
 * descriptors, the last component not followed; the new name must then be
 * the file checked, or it is removed again (funlinkat, by that file's
 * identity) and the call fails.  (linkat(AT_EMPTY_PATH) of the checked
 * descriptor would need PRIV_VFS_FHOPEN, which an unprivileged controller
 * such as dqswap(8)'s does not have.)
 */
static int
sn_link(struct dq_swap_names *sn, const struct dq_event *ev,
    const struct dq_resolve_body *rb, const struct dq_cred *cred,
    struct sn_side *s1, struct sn_side *s2)
{
	char n1[NAME_MAX + 2], n2[NAME_MAX + 2];
	struct stat st1, st2, sst;
	struct sn_ent *w2;
	int d1, d2, error;
	bool ex1, ex2;

	error = sn_side_file(s1, &st1, &ex1);
	if (error == 0 && !ex1)
		error = ENOENT;
	if (error == 0 && S_ISDIR(st1.st_mode))
		error = EPERM;
	if (error == 0)
		error = sn_side_file(s2, &st2, &ex2);
	if (error == 0 && ex2)
		error = EEXIST;
	if (error == 0)
		error = dq_access(cred, &s2->sd_dst, W_OK, NULL);
	if (error == 0 && s2->sd_e != NULL && !S_ISREG(st1.st_mode))
		error = EXDEV;
	if (error == 0 && !dq_resolve_accepts(rb, DQ_RESOLVE_OK))
		error = EIO;
	if (error != 0)
		return (sn_reply(sn, ev->de_id, rb, error));
	sn_side_at(s1, &d1, n1, sizeof(n1));
	sn_side_at(s2, &d2, n2, sizeof(n2));
	if (s1->sd_e == NULL)
		strlcpy(n1, s1->sd_base, sizeof(n1));	/* no trailing '/' */
	w2 = NULL;
	if (s2->sd_e != NULL && (w2 = sn_ent_like(s2->sd_e)) == NULL)
		return (sn_reply(sn, ev->de_id, rb, ENOMEM));
	sn_hook(sn, DQ_SWAP_CP_CHECKED);
	if (linkat(d1, n1, d2, n2, 0) != 0)
		error = errno;
	else if (!sn_is(d2, n2, &st1, &sst)) {
		/* Not the file checked: take the new name away again. */
		sn_drop_unchecked(d2, n2, &st1);
		error = EIO;
	}
	if (w2 != NULL && error == 0) {
		sn_ent_live(w2, &sst);
		error = sn_install(sn, w2);
	} else
		sn_rele(w2);
	return (sn_reply(sn, ev->de_id, rb, error));
}

int
dq_swap_names_resolve(struct dq_swap_names *sn, const struct dq_event *ev)
{
	const struct dq_resolve_body *rb;
	const char *path, *path2, *sp, *sp2;
	char b1[NAME_MAX + 1], b2[NAME_MAX + 1];
	struct dq_cred cred;
	struct sn_side s1, s2;
	struct sn_ent *e;
	bool two;
	int rv;

	if (ev->de_op != DQ_OP_RESOLVE)
		return (0);
	if (dq_event_resolve(ev, &rb, &path, &path2, &sp, &sp2) != 0)
		return (0);
	two = rb->drs_op == DQ_ROP_RENAME || rb->drs_op == DQ_ROP_LINK;
	/* No entry has the last component: nothing to walk. */
	if (!(sn_lastcomp(path, b1, sizeof(b1)) && sn_has_base(sn, b1)) &&
	    !(two && path2 != NULL && sn_lastcomp(path2, b2, sizeof(b2)) &&
	    sn_has_base(sn, b2)))
		return (0);
	if (dq_event_cred(ev, &cred) != 0)
		return (0);
	s2.sd_e = NULL;
	s2.sd_dfd = -1;
	sn_side_resolve(sn, ev, rb, &cred, path, sp, false, &s1);
	if (two)
		sn_side_resolve(sn, ev, rb, &cred, path2, sp2, true, &s2);
	rv = 0;
	if (s1.sd_e == NULL && s2.sd_e == NULL) {
		/*
		 * Not about a mapped name, or a walk that failed: the caller
		 * passes it, and the kernel's own lookup with the
		 * requester's credential decides, in its own order.
		 */
		goto out;
	}
	e = s1.sd_e;
	switch (rb->drs_op) {
	case DQ_ROP_RENAME:
		rv = sn_rename(sn, ev, rb, &cred, &s1, &s2);
		break;
	case DQ_ROP_LINK:
		rv = sn_link(sn, ev, rb, &cred, &s1, &s2);
		break;
	case DQ_ROP_UNLINK:
		rv = sn_unlink(sn, ev, rb, &cred, &s1);
		break;
	case DQ_ROP_OPEN:
		/*
		 * The caller swaps, or not.  A removed name without
		 * O_CREAT is gone; with O_CREAT the caller answers it with
		 * a new file (dq_swap_answer), never PASS.
		 */
		if (e->e_whiteout && ((int)rb->drs_mode & O_CREAT) == 0)
			rv = sn_reply(sn, ev->de_id, rb, ENOENT);
		break;
	case DQ_ROP_MKDIR:
	case DQ_ROP_MKFIFO:
	case DQ_ROP_MKNOD:
	case DQ_ROP_SYMLINK:
	case DQ_ROP_BIND:
		/*
		 * Creating at a mapped name: the substitute exists (REAL,
		 * the kernel answers EEXIST).  A removed name cannot take
		 * another kind of file: refused (libdq(3) BUGS).
		 */
		if (e->e_whiteout) {
			rv = sn_reply(sn, ev->de_id, rb, EPERM);
			break;
		}
		/* FALLTHROUGH */
	default:
		/* A single-path lookup of a mapped name: the substitute. */
		if (e->e_whiteout)
			rv = sn_reply(sn, ev->de_id, rb, ENOENT);
		else if (s1.sd_trailing)
			rv = sn_reply(sn, ev->de_id, rb, ENOTDIR);
		else if (!dq_resolve_accepts(rb, DQ_RESOLVE_REAL))
			/* Never the original: refused. */
			rv = sn_reply(sn, ev->de_id, rb, EIO);
		else if (dq_reply_resolve_real(sn->s_q, ev->de_id,
		    e->e_subst) != 0 && errno != ESRCH)
			rv = -1;
		else
			rv = 1;
		break;
	}
out:
	sn_side_done(&s1);
	sn_side_done(&s2);
	return (rv);
}
