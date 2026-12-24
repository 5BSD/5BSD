/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * libdq: dq_swap_names (C16, dq-transparency rev 6 T-S01 and T-S11).  A
 * SWAP answer substitutes one open; every other call that names the same
 * path would still reach the original.  The map names the substitutes:
 * a later RESOLVE of a mapped name from a real start is answered REAL to
 * the substitute's path (stat, lstat, access, chmod, utimes, pathconf,
 * chdir, exec, readlink, realpath, getfh, mkdir and the other creating
 * operations), unlink and rename and link are performed here on the
 * substitute and answered OK, and the requester's name checks that a
 * substitution skips (search on the directories of the name it asked
 * for, write on its parent to create or remove, the sticky rule) are made
 * with dq_access() before any answer.
 *
 * A name is the event's path made absolute with its start hint and
 * normalized lexically, as the swapped open's was; it is compared as a
 * string (another name of the file, a link or a ".." through a symbolic
 * link, is another name).  A lookup without a hint (DQ_RF_STARTPATH_VALID
 * unset for a relative path), by a requester in a jail (its names are the
 * jail's), from a served start or under a served root, of the kernel's
 * own classes, or restricted, cannot be mapped and is left to the caller.
 * Unlink and rename remove the name from the map;
 * the original file is not touched and is seen again under it.
 */

#include <sys/param.h>
#include <sys/stat.h>
#include <sys/user.h>

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "libdq.h"
#include "libdq_walk.h"

struct dq_swap_name {
	char	*sn_name;	/* normalized absolute name the program uses */
	char	*sn_subst;	/* the substitute's real path */
	dev_t	 sn_dev;	/* its identity when mapped */
	ino_t	 sn_ino;
};

struct dq_swap_names {
	int			 s_q;
	pthread_mutex_t		 s_mtx;	/* the map; answers are made outside */
	struct dq_swap_name	*s_ent;
	size_t			 s_n, s_cap;
};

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
	for (i = 0; i < sn->s_n; i++) {
		free(sn->s_ent[i].sn_name);
		free(sn->s_ent[i].sn_subst);
	}
	free(sn->s_ent);
	pthread_mutex_destroy(&sn->s_mtx);
	free(sn);
}

/* The entry of name, or -1; s_mtx held. */
static ssize_t
sn_find(const struct dq_swap_names *sn, const char *name)
{
	size_t i;

	for (i = 0; i < sn->s_n; i++)
		if (strcmp(sn->s_ent[i].sn_name, name) == 0)
			return ((ssize_t)i);
	return (-1);
}

/* Map name (normalized absolute) to subst with its identity st. */
static int
sn_put(struct dq_swap_names *sn, const char *name, const char *subst,
    const struct stat *st)
{
	struct dq_swap_name *e, *ne;
	char *n, *s;
	ssize_t i;

	n = strdup(name);
	s = strdup(subst);
	if (n == NULL || s == NULL) {
		free(n);
		free(s);
		return (ENOMEM);
	}
	pthread_mutex_lock(&sn->s_mtx);
	i = sn_find(sn, name);
	if (i < 0) {
		if (sn->s_n == sn->s_cap) {
			ne = reallocarray(sn->s_ent, sn->s_cap == 0 ? 8 :
			    sn->s_cap * 2, sizeof(*ne));
			if (ne == NULL) {
				pthread_mutex_unlock(&sn->s_mtx);
				free(n);
				free(s);
				return (ENOMEM);
			}
			sn->s_ent = ne;
			sn->s_cap = sn->s_cap == 0 ? 8 : sn->s_cap * 2;
		}
		i = (ssize_t)sn->s_n++;
	} else {
		free(sn->s_ent[i].sn_name);
		free(sn->s_ent[i].sn_subst);
	}
	e = &sn->s_ent[i];
	e->sn_name = n;
	e->sn_subst = s;
	e->sn_dev = st->st_dev;
	e->sn_ino = st->st_ino;
	pthread_mutex_unlock(&sn->s_mtx);
	return (0);
}

static void
sn_remove(struct dq_swap_names *sn, const char *name)
{
	ssize_t i;

	pthread_mutex_lock(&sn->s_mtx);
	i = sn_find(sn, name);
	if (i >= 0) {
		free(sn->s_ent[i].sn_name);
		free(sn->s_ent[i].sn_subst);
		sn->s_ent[i] = sn->s_ent[--sn->s_n];
	}
	pthread_mutex_unlock(&sn->s_mtx);
}

/*
 * The substitute of name, copied into subst, while it is still the file
 * that was mapped (a replaced substitute ends the mapping): true, or
 * false when name is not mapped.
 */
static bool
sn_lookup(struct dq_swap_names *sn, const char *name, char *subst,
    size_t len)
{
	struct stat st;
	dev_t dev;
	ino_t ino;
	ssize_t i;
	bool ok;

	dev = 0;
	ino = 0;

	pthread_mutex_lock(&sn->s_mtx);
	i = sn_find(sn, name);
	ok = i >= 0 && strlcpy(subst, sn->s_ent[i].sn_subst, len) < len;
	if (ok) {
		dev = sn->s_ent[i].sn_dev;
		ino = sn->s_ent[i].sn_ino;
	}
	pthread_mutex_unlock(&sn->s_mtx);
	if (!ok)
		return (false);
	if (lstat(subst, &st) != 0 || !S_ISREG(st.st_mode) ||
	    st.st_dev != dev || st.st_ino != ino) {
		sn_remove(sn, name);
		return (false);
	}
	return (true);
}

int
dq_swap_names_add(struct dq_swap_names *sn, const char *name,
    const char *subst)
{
	char norm[PATH_MAX], real[PATH_MAX];
	struct stat st;
	int error;

	if (name == NULL || subst == NULL || name[0] != '/' ||
	    subst[0] != '/') {
		errno = EINVAL;
		return (-1);
	}
	if (dq_walk_normalize(name, norm, sizeof(norm)) != 0) {
		errno = ENAMETOOLONG;
		return (-1);
	}
	if (realpath(subst, real) == NULL || stat(real, &st) != 0)
		return (-1);
	if (!S_ISREG(st.st_mode)) {
		errno = EFTYPE;
		return (-1);
	}
	error = sn_put(sn, norm, real, &st);
	if (error != 0) {
		errno = error;
		return (-1);
	}
	return (0);
}

/*
 * The event's name for path (sp its start hint, valid when hint): 0 with
 * the normalized absolute name, or ENOENT when it cannot be mapped: a
 * requester in a jail this process sees (its names are the jail's), a
 * served root, a kernel or restricted lookup, a relative path without a
 * hint.
 */
static int
sn_name(const struct dq_event *ev, const struct dq_resolve_body *rb,
    const char *path, const char *sp,
    bool hint, char *out, size_t len)
{
	char tmp[PATH_MAX * 2];

	if (ev->de_caller.dc_jid != 0 ||
	    rb->drs_flags != DQ_RCLASS_USER || rb->drs_root != 0 ||
	    path[0] == '\0' || (rb->drs_rflags & (DQ_RF_STRICTREL |
	    DQ_RF_BENEATH | DQ_RF_RINROOT)) != 0)
		return (ENOENT);
	if (path[0] == '/')
		strlcpy(tmp, path, sizeof(tmp));
	else if (hint && sp != NULL && sp[0] == '/')
		snprintf(tmp, sizeof(tmp), "%s/%s", sp, path);
	else
		return (ENOENT);
	return (dq_walk_normalize(tmp, out, len) != 0 ? ENOENT : 0);
}

/*
 * The requester's search permission on every directory of name's parent
 * (canonical: realpath(3) of the parent, so a symbolic link in it is the
 * directory it reaches), then mode on that parent; *pst gets the
 * parent's stat.  The checks the kernel's walk would make and a
 * substitution skips (T-S11).
 */
static int
sn_name_dac(const struct dq_cred *cred, const char *name, int mode,
    struct stat *pst)
{
	char parent[PATH_MAX], canon[PATH_MAX], pre[PATH_MAX];
	struct stat st;
	const char *p;
	char *slash;
	int error;

	strlcpy(parent, name, sizeof(parent));
	slash = strrchr(parent, '/');
	if (slash == parent)
		slash[1] = '\0';
	else if (slash != NULL)
		*slash = '\0';
	if (realpath(parent, canon) == NULL)
		return (errno);
	/* "/", then each prefix: every directory the walk searches. */
	strlcpy(pre, "/", sizeof(pre));
	for (p = canon;;) {
		if (stat(pre, &st) != 0)
			return (errno);
		if (!S_ISDIR(st.st_mode))
			return (ENOTDIR);
		error = dq_access(cred, &st, X_OK, NULL);
		if (error != 0)
			return (error);
		while (*p == '/')
			p++;
		if (*p == '\0')
			break;
		if (strcmp(pre, "/") != 0)
			strlcat(pre, "/", sizeof(pre));
		strncat(pre, p, strcspn(p, "/"));
		p += strcspn(p, "/");
	}
	*pst = st;
	return (mode != 0 ? dq_access(cred, &st, mode, NULL) : 0);
}

/* Removing name, whose file is st: the parent's write, the sticky rule. */
static int
sn_remove_dac(const struct dq_cred *cred, const char *name,
    const struct stat *st)
{
	struct stat pst;
	int error;

	error = sn_name_dac(cred, name, W_OK, &pst);
	if (error == 0 && (pst.st_mode & S_ISTXT) != 0 &&
	    cred->dcr_uid != pst.st_uid && cred->dcr_uid != st->st_uid &&
	    (cred->dcr_priv & DQ_SAPRIV_ADMIN) == 0)
		error = EPERM;
	return (error);
}

int
dq_swap_answer(struct dq_swap_names *sn, const struct dq_event *ev, int fd,
    uint32_t flags, const struct dq_limits *lim)
{
	const struct dq_resolve_body *rb;
	const char *path, *sp;
	struct kinfo_file kif;
	struct dq_cred cred;
	struct stat st, pst;
	char name[PATH_MAX];
	int error, mode;
	bool named;

	if (dq_event_resolve(ev, &rb, &path, NULL, &sp, NULL) != 0 ||
	    dq_event_cred(ev, &cred) != 0)
		return (-1);
	named = sn_name(ev, rb, path, sp, (rb->drs_rflags &
	    DQ_RF_STARTPATH_VALID) != 0, name, sizeof(name)) == 0;
	if (named) {
		/*
		 * The name checks of the open it replaces: search on the
		 * name's directories; to create a name that does not
		 * exist, write on its parent.
		 */
		mode = ((int)rb->drs_mode & O_CREAT) != 0 &&
		    lstat(name, &st) != 0 && errno == ENOENT ? W_OK : 0;
		error = sn_name_dac(&cred, name, mode, &pst);
		if (error != 0) {
			if (dq_reply_resolve_errno(sn->s_q, ev->de_id,
			    error) != 0 && errno != ESRCH)
				return (-1);
			return (1);
		}
	}
	memset(&kif, 0, sizeof(kif));
	kif.kf_structsize = sizeof(kif);
	if (fstat(fd, &st) != 0 || fcntl(fd, F_KINFO, &kif) != 0)
		return (-1);
	if (dq_reply_resolve_swap_limits(sn->s_q, ev->de_id, fd, flags,
	    lim) != 0)
		return (-1);
	/* Taken: the program's file is the substitute; map its name. */
	if (named && kif.kf_path[0] == '/' && S_ISREG(st.st_mode))
		(void)sn_put(sn, name, kif.kf_path, &st);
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
dq_swap_names_resolve(struct dq_swap_names *sn, const struct dq_event *ev)
{
	const struct dq_resolve_body *rb;
	const char *path, *path2, *sp, *sp2;
	struct dq_cred cred;
	struct stat st, st2, pst;
	char name[PATH_MAX], name2[PATH_MAX];
	char subst[PATH_MAX], subst2[PATH_MAX], real2[PATH_MAX];
	bool m1, m2;
	int error;

	if (ev->de_op != DQ_OP_RESOLVE)
		return (0);
	if (dq_event_resolve(ev, &rb, &path, &path2, &sp, &sp2) != 0)
		return (0);
	if (rb->drs_op == DQ_ROP_OPEN)
		return (0);	/* the caller swaps, or not */
	m1 = sn_name(ev, rb, path, sp, (rb->drs_rflags &
	    DQ_RF_STARTPATH_VALID) != 0, name, sizeof(name)) == 0 &&
	    sn_lookup(sn, name, subst, sizeof(subst));
	m2 = false;
	if (rb->drs_op == DQ_ROP_RENAME || rb->drs_op == DQ_ROP_LINK) {
		if (sn_name(ev, rb, path2, sp2, (rb->drs_rflags &
		    DQ_RF_STARTPATH2_VALID) != 0, name2, sizeof(name2)) != 0) {
			/*
			 * The other name cannot be placed (no hint): a
			 * mapped name is not renamed or linked to a place
			 * this process cannot name; as across file systems.
			 */
			if (!m1)
				return (0);
			return (dq_resolve_accepts(rb, DQ_RESOLVE_OK) ?
			    sn_reply(sn, ev->de_id, rb, EXDEV) : 0);
		}
		m2 = sn_lookup(sn, name2, subst2, sizeof(subst2));
	}
	if (!m1 && !m2)
		return (0);
	if (dq_event_cred(ev, &cred) != 0)
		return (0);
	switch (rb->drs_op) {
	case DQ_ROP_UNLINK:
		if (!m1 || !dq_resolve_accepts(rb, DQ_RESOLVE_OK))
			return (0);
		if (lstat(subst, &st) != 0)
			return (sn_reply(sn, ev->de_id, rb, errno));
		error = sn_remove_dac(&cred, name, &st);
		if (error == 0 && unlink(subst) != 0)
			error = errno;
		if (error == 0)
			sn_remove(sn, name);
		return (sn_reply(sn, ev->de_id, rb, error));
	case DQ_ROP_RENAME:
	case DQ_ROP_LINK:
		if (!dq_resolve_accepts(rb, DQ_RESOLVE_OK))
			return (0);
		if (rb->drs_op == DQ_ROP_LINK && m2)
			return (sn_reply(sn, ev->de_id, rb, EEXIST));
		/* The source: the substitute, or the name's real file. */
		if (lstat(m1 ? subst : name, &st) != 0)
			return (sn_reply(sn, ev->de_id, rb, errno));
		error = rb->drs_op == DQ_ROP_RENAME ?
		    sn_remove_dac(&cred, name, &st) :
		    sn_name_dac(&cred, name, 0, &pst);
		/* The target: the substitute, or the name in place. */
		strlcpy(real2, m2 ? subst2 : name2, sizeof(real2));
		if (error == 0 && m2)
			error = lstat(subst2, &st2) != 0 ? errno :
			    sn_remove_dac(&cred, name2, &st2);
		else if (error == 0)
			error = sn_name_dac(&cred, name2, W_OK, &pst);
		if (error == 0 && (rb->drs_op == DQ_ROP_RENAME ?
		    renameat2(AT_FDCWD, m1 ? subst : name, AT_FDCWD, real2,
		    rb->drs_mode) : linkat(AT_FDCWD, subst, AT_FDCWD, real2,
		    0)) != 0)
			error = errno;
		if (error == 0 && rb->drs_op == DQ_ROP_RENAME) {
			if (m1)
				sn_remove(sn, name);
			if (m2 && lstat(real2, &st) == 0)
				(void)sn_put(sn, name2, real2, &st);
		}
		return (sn_reply(sn, ev->de_id, rb, error));
	default:
		break;
	}
	/* A single-path lookup of a mapped name: the substitute (REAL). */
	if (!m1 || !dq_resolve_accepts(rb, DQ_RESOLVE_REAL))
		return (0);
	error = (rb->drs_rflags & DQ_RF_TRAILINGSLASH) != 0 ? ENOTDIR :
	    sn_name_dac(&cred, name, 0, &pst);
	if (error != 0)
		return (sn_reply(sn, ev->de_id, rb, error));
	if (dq_reply_resolve_real(sn->s_q, ev->de_id, subst) != 0 &&
	    errno != ESRCH)
		return (-1);
	return (1);
}
