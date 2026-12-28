/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * libdq's overlay (confine slice CF1; confine-and-learning-mode.md rev
 * 3.3, 5.3): a copy-on-write view served to the processes attached to a
 * queue, whose served root it is.
 *
 * Two layers: lower, the controller's host "/" (ol_lowerfd), and upper,
 * the session's staging directory (ol_upperfd), which the session's root
 * R mounts at ol_upper_real.  A view path names the upper node of the
 * same path if there is one, else the lower node of its parent's lower
 * directory (a redirected directory's lower part is its origin), unless
 * the index whites the name out.  Names are walked with libdq's walker
 * (libdq_walk.c) over that merge; ol_upper_real/X is another name of X
 * (H9), and names at or under ol_dev_real are R's own devfs and fdescfs,
 * never walked on the host (R5-M5, TO15).
 *
 * The answers (5.3.1): directories are served (merged listings, the
 * identity of the lower directory where there is one, the host mount's
 * st_dev for both layers: D4, R5-M1); every other node is REAL, or REALP
 * under a restricted lookup, to its layer's path in R.  A write-class use
 * of a lower file copies it up first (libdq_overlay_copy.c); namespace
 * changes are made in upper by the actor, with the session's credential,
 * so the kernel decides them (5.3.4); the index records what the view
 * owes the lower layer (libdq_overlay_index.c).
 */

#include <sys/param.h>
#include <sys/elf32.h>
#include <sys/elf64.h>
#include <sys/event.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysctl.h>

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <pthread.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "libdq.h"
#include "libdq_overlay_impl.h"
#include "libdq_overlay_interp.h"
#include "libdq_walk.h"

/* An upper-only directory's presented st_ino (no lower inode collides). */
#define	OVL_INO_UPPER		(UINT64_C(1) << 63)

/* What one consultation carries through the answer. */
struct ovl_ctx {
	struct dq_overlay *c_o;
	const struct dq_event *c_ev;
	const struct dq_resolve_body *c_rb;
	const char	*c_startfs;	/* the start's presented fstypename */
	char		 c_startfsbuf[DQ_MFSNAMELEN];
	bool		 c_nopolicy;	/* listings: every name counts */
	/* The walker's cache: the nodes of the path walked last. */
	struct ovl_wnode {
		size_t		 wn_len;	/* rel length (0: the root) */
		struct ovl_node	 wn_node;
	}		*c_stack;
	size_t		 c_depth, c_cap;
	char		 c_rel[PATH_MAX];	/* the stack's deepest rel */
	/* The requester's credential for the walk's search checks (H5). */
	bool		 c_credok;
	uid_t		 c_uid;
	gid_t		 c_gid;
	gid_t		*c_grp;
	int		 c_ngrp;
};

/*
 * Small helpers.
 */

/* A view path's upper path below ol_upperfd ("." for the root). */
const char *
ovl_urel(const char *vpath)
{

	return (vpath[0] == '/' && vpath[1] == '\0' ? "." : vpath + 1);
}

static void
ovl_parent(const char *vpath, char *out, size_t len)
{

	strlcpy(out, vpath, len);
	dq_walk_pop(out);
}

static const char *
ovl_base(const char *vpath)
{
	const char *s;

	s = strrchr(vpath, '/');
	return (s == NULL ? vpath : s + 1);
}

static void
ovl_join(char *out, size_t len, const char *dir, const char *name)
{

	snprintf(out, len, "%s%s%s", dir, strcmp(dir, "/") == 0 ? "" : "/",
	    name);
}

void
ovl_crashpoint(struct dq_overlay *o, int point)
{

	if (o->o_crash != NULL)
		o->o_crash(o->o_crash_arg, point);
}

/*
 * The per-directory locks (5.3.8): a mutation in a directory holds its
 * view path's lock, two in string order; a copy-up holds its parent's
 * while it renames into place.  Ancestors are never taken while a
 * descendant is held (parents are copied up before).
 */
struct ovl_dirlock *
ovl_dirlock_take(struct dq_overlay *o, const char *path) __no_lock_analysis
{
	struct ovl_dirlock *dl;

	pthread_mutex_lock(&o->o_dirmtx);
	for (dl = o->o_dirlocks; dl != NULL; dl = dl->dl_next)
		if (strcmp(dl->dl_path, path) == 0)
			break;
	if (dl == NULL) {
		dl = calloc(1, sizeof(*dl));
		if (dl == NULL || (dl->dl_path = strdup(path)) == NULL) {
			/* Out of memory: the caller fails ENOMEM. */
			free(dl);
			pthread_mutex_unlock(&o->o_dirmtx);
			return (NULL);
		}
		pthread_mutex_init(&dl->dl_mtx, NULL);
		dl->dl_next = o->o_dirlocks;
		o->o_dirlocks = dl;
	}
	dl->dl_refs++;
	pthread_mutex_unlock(&o->o_dirmtx);
	pthread_mutex_lock(&dl->dl_mtx);
	return (dl);
}

void
ovl_dirlock_drop(struct dq_overlay *o, struct ovl_dirlock *dl)
    __no_lock_analysis
{
	struct ovl_dirlock **pp;

	if (dl == NULL)
		return;
	pthread_mutex_unlock(&dl->dl_mtx);
	pthread_mutex_lock(&o->o_dirmtx);
	if (--dl->dl_refs == 0) {
		for (pp = &o->o_dirlocks; *pp != dl; pp = &(*pp)->dl_next)
			;
		*pp = dl->dl_next;
		pthread_mutex_destroy(&dl->dl_mtx);
		free(dl->dl_path);
		free(dl);
	}
	pthread_mutex_unlock(&o->o_dirmtx);
}

/* Two directories' locks, in string order, once if they are the same. */
static void
ovl_dirlock_take2(struct dq_overlay *o, const char *a, const char *b,
    struct ovl_dirlock **dla, struct ovl_dirlock **dlb) __no_lock_analysis
{
	int c;

	c = strcmp(a, b);
	*dlb = NULL;
	if (c == 0)
		*dla = ovl_dirlock_take(o, a);
	else if (c < 0) {
		*dla = ovl_dirlock_take(o, a);
		*dlb = ovl_dirlock_take(o, b);
	} else {
		*dlb = ovl_dirlock_take(o, b);
		*dla = ovl_dirlock_take(o, a);
	}
}

static void
ovl_dirlock_drop2(struct dq_overlay *o, struct ovl_dirlock *dla,
    struct ovl_dirlock *dlb) __no_lock_analysis
{

	if (dlb != NULL)
		ovl_dirlock_drop(o, dlb);
	ovl_dirlock_drop(o, dla);
}

/*
 * The locks of up to three directories (NULL: none), each once, in string
 * order: a mutation's parents and the directory a filler goes into (L3 of
 * review 2: its flags are cleared around the filler, which a copy-up into
 * that directory, holding its lock, must not see).  ENOMEM leaves none.
 */
struct ovl_dirlocks {
	const char	*ls_path[3];
	struct ovl_dirlock *ls_dl[3];
	int		 ls_n;
};

static void
ovl_dirlocks_drop(struct dq_overlay *o, struct ovl_dirlocks *ls)
    __no_lock_analysis
{

	while (ls->ls_n > 0) {
		ls->ls_n--;
		ovl_dirlock_drop(o, ls->ls_dl[ls->ls_n]);
	}
}

static int
ovl_dirlocks_take(struct dq_overlay *o, struct ovl_dirlocks *ls,
    const char *a, const char *b, const char *c) __no_lock_analysis
{
	const char *p[3] = { a, b, c }, *t;
	int i, j, n;

	n = 0;
	for (i = 0; i < 3; i++) {
		if (p[i] == NULL)
			continue;
		for (j = 0; j < n && strcmp(p[j], p[i]) != 0; j++)
			;
		if (j == n)
			p[n++] = p[i];
	}
	for (i = 1; i < n; i++)
		for (j = i; j > 0 && strcmp(p[j - 1], p[j]) > 0; j--) {
			t = p[j];
			p[j] = p[j - 1];
			p[j - 1] = t;
		}
	ls->ls_n = 0;
	for (i = 0; i < n; i++) {
		ls->ls_path[i] = p[i];
		if ((ls->ls_dl[i] = ovl_dirlock_take(o, p[i])) == NULL) {
			ovl_dirlocks_drop(o, ls);
			return (ENOMEM);
		}
		ls->ls_n = i + 1;
	}
	return (0);
}

static bool
ovl_dirlocks_held(const struct ovl_dirlocks *ls, const char *path)
{
	int i;

	for (i = 0; i < ls->ls_n; i++)
		if (strcmp(ls->ls_path[i], path) == 0)
			return (true);
	return (false);
}

/*
 * The merge (5.3.1, 5.3.2).
 */
static int
ovl_root_node(struct dq_overlay *o, struct ovl_node *n)
{

	memset(n, 0, sizeof(*n));
	if (fstat(o->o_upperfd, &n->n_ust) != 0 ||
	    fstat(o->o_lowerfd, &n->n_lst) != 0)
		return (errno);
	n->n_exists = n->n_upper = n->n_lower = n->n_ldir = true;
	n->n_hostdev = n->n_lst.st_dev;
	n->n_lrel[0] = '\0';
	return (0);
}

/* The upper name is not the view's (the staging temporaries, a pending
   placeholder, a transient name a mutation made). */
static bool
ovl_upper_hidden(struct dq_overlay *o, const char *pv, const char *name,
    const struct ovl_entry *e)
{

	if (strcmp(pv, "/") == 0 && strcmp(name, OVL_TMPDIR) == 0)
		return (true);
	(void)o;
	return (e != NULL && (e->e_flags & (OVL_E_PENDING |
	    OVL_E_TRANSIENT)) != 0);
}

/*
 * The node of name in the merged directory p (pv its view path, cv the
 * child's).  ENOENT for a name under /proc, which has no names (rev 3.3).
 */
static int
ovl_node_child(struct dq_overlay *o, const struct ovl_node *p,
    const char *pv, const char *name, const char *cv, struct ovl_node *c)
{
	struct ovl_entry *e;
	char lrel[PATH_MAX];
	const char *origin;
	bool white;

	memset(c, 0, sizeof(*c));
	if (strcmp(pv, "/proc") == 0)
		return (0);
	pthread_rwlock_rdlock(&o->o_idxlock);
	e = ovl_map_get(&o->o_map, cv);
	white = e != NULL && (e->e_flags & OVL_E_WHITEOUT) != 0;
	origin = NULL;
	if (e != NULL && (e->e_flags & OVL_E_REDIRECT) != 0 &&
	    e->e_origin != NULL)
		strlcpy(lrel, e->e_origin + 1, sizeof(lrel)), origin = lrel;
	if (p->n_upper && S_ISDIR(p->n_ust.st_mode) &&
	    !ovl_upper_hidden(o, pv, name, e) &&
	    fstatat(o->o_upperfd, ovl_urel(cv), &c->n_ust,
	    AT_SYMLINK_NOFOLLOW | AT_RESOLVE_BENEATH) == 0)
		c->n_upper = true;
	pthread_rwlock_unlock(&o->o_idxlock);

	/* The lower candidate: the redirect origin, or the natural name. */
	if (origin != NULL) {
		if (fstatat(o->o_lowerfd, origin, &c->n_lst,
		    AT_SYMLINK_NOFOLLOW) == 0 && S_ISDIR(c->n_lst.st_mode)) {
			strlcpy(c->n_lrel, origin, sizeof(c->n_lrel));
			c->n_lower = c->n_redirect = true;
		}
	} else if (p->n_ldir && !white) {
		if (p->n_lrel[0] == '\0')
			strlcpy(lrel, name, sizeof(lrel));
		else if ((size_t)snprintf(lrel, sizeof(lrel), "%s/%s",
		    p->n_lrel, name) >= sizeof(lrel))
			return (ENAMETOOLONG);
		if (fstatat(o->o_lowerfd, lrel, &c->n_lst,
		    AT_SYMLINK_NOFOLLOW) == 0) {
			strlcpy(c->n_lrel, lrel, sizeof(c->n_lrel));
			c->n_lower = c->n_lname = true;
		}
	}
	if (c->n_upper) {
		c->n_exists = true;
		/* Merged only directory over directory. */
		c->n_ldir = S_ISDIR(c->n_ust.st_mode) && c->n_lower &&
		    S_ISDIR(c->n_lst.st_mode);
		if (!c->n_ldir)
			c->n_lower = c->n_redirect = false;
	} else if (c->n_lower) {
		c->n_exists = true;
		c->n_ldir = S_ISDIR(c->n_lst.st_mode);
	}
	if (c->n_ldir || (c->n_lower && !c->n_upper))
		c->n_hostdev = c->n_lst.st_dev;
	else
		c->n_hostdev = p->n_hostdev;
	return (0);
}

/*
 * The node of a view path (absolute, normalized, no symbolic link
 * between its components): ENOTDIR when a component is not a directory.
 */
int
ovl_node_get(struct dq_overlay *o, const char *vpath, struct ovl_node *n)
{
	struct ovl_node *p;
	char pv[PATH_MAX], cv[PATH_MAX], name[NAME_MAX + 1];
	const char *s, *t;
	int error;

	error = ovl_root_node(o, n);
	if (error != 0 || strcmp(vpath, "/") == 0)
		return (error);
	if ((p = malloc(sizeof(*p))) == NULL)
		return (ENOMEM);
	strlcpy(pv, "/", sizeof(pv));
	for (s = vpath + 1; *s != '\0'; s = *t == '/' ? t + 1 : t) {
		t = strchrnul(s, '/');
		if ((size_t)(t - s) > NAME_MAX) {
			error = ENAMETOOLONG;
			break;
		}
		if (!n->n_exists) {
			error = ENOENT;
			break;
		}
		if ((n->n_upper ? !S_ISDIR(n->n_ust.st_mode) :
		    !S_ISDIR(n->n_lst.st_mode))) {
			error = ENOTDIR;
			break;
		}
		memcpy(name, s, t - s);
		name[t - s] = '\0';
		ovl_join(cv, sizeof(cv), pv, name);
		*p = *n;
		if ((error = ovl_node_child(o, p, pv, name, cv, n)) != 0)
			break;
		strlcpy(pv, cv, sizeof(pv));
	}
	free(p);
	return (error);
}

static mode_t
ovl_node_type(const struct ovl_node *n)
{

	if (!n->n_exists)
		return (0);
	return ((n->n_upper ? n->n_ust.st_mode : n->n_lst.st_mode) & S_IFMT);
}

/* The stat of the node the kernel reaches (a file's layer). */
static const struct stat *
ovl_node_st(const struct ovl_node *n)
{

	return (n->n_upper ? &n->n_ust : &n->n_lst);
}

/*
 * The walker over the merge (libdq_walk.h).  The view's rel is its path
 * below "/"; the nodes of the last path walked are kept, so a walk costs
 * one lookup per component.
 */
static int
ovl_ctx_node(struct ovl_ctx *c, const char *rel, struct ovl_node *out)
{
	struct dq_overlay *o = c->c_o;
	struct ovl_wnode *wn;
	char pv[PATH_MAX], cv[PATH_MAX], name[NAME_MAX + 1];
	const char *s, *t;
	size_t keep, len, i;
	int error;

	len = strlen(rel);
	/* The deepest cached prefix of rel at a component boundary. */
	keep = 0;
	for (i = c->c_depth; i > 0; i--) {
		wn = &c->c_stack[i - 1];
		if (wn->wn_len <= len && strncmp(c->c_rel, rel,
		    wn->wn_len) == 0 && (rel[wn->wn_len] == '\0' ||
		    rel[wn->wn_len] == '/' || wn->wn_len == 0)) {
			keep = i;
			break;
		}
	}
	if (keep == 0) {
		if (c->c_cap == 0) {
			c->c_stack = malloc(8 * sizeof(*c->c_stack));
			if (c->c_stack == NULL)
				return (ENOMEM);
			c->c_cap = 8;
		}
		error = ovl_root_node(o, &c->c_stack[0].wn_node);
		if (error != 0)
			return (error);
		c->c_stack[0].wn_len = 0;
		keep = 1;
	}
	c->c_depth = keep;
	wn = &c->c_stack[keep - 1];
	strlcpy(c->c_rel, rel, sizeof(c->c_rel));
	s = rel + wn->wn_len;
	while (*s == '/')
		s++;
	snprintf(pv, sizeof(pv), "/%.*s", (int)wn->wn_len, rel);
	for (; *s != '\0'; s = *t == '/' ? t + 1 : t) {
		t = strchrnul(s, '/');
		wn = &c->c_stack[c->c_depth - 1];
		if (!wn->wn_node.n_exists)
			return (ENOENT);
		if (ovl_node_type(&wn->wn_node) != S_IFDIR)
			return (ENOTDIR);
		if ((size_t)(t - s) > NAME_MAX)
			return (ENAMETOOLONG);
		memcpy(name, s, t - s);
		name[t - s] = '\0';
		ovl_join(cv, sizeof(cv), pv, name);
		if (c->c_depth == c->c_cap) {
			struct ovl_wnode *ns;

			ns = reallocarray(c->c_stack, c->c_cap * 2,
			    sizeof(*ns));
			if (ns == NULL)
				return (ENOMEM);
			c->c_stack = ns;
			c->c_cap *= 2;
			wn = &c->c_stack[c->c_depth - 1];
		}
		error = ovl_node_child(o, &wn->wn_node, pv, name, cv,
		    &c->c_stack[c->c_depth].wn_node);
		if (error != 0)
			return (error);
		c->c_stack[c->c_depth].wn_len = (size_t)(t - rel);
		c->c_depth++;
		strlcpy(pv, cv, sizeof(pv));
	}
	*out = c->c_stack[c->c_depth - 1].wn_node;
	return (0);
}

/* The policy's verdict on a name (5.3.7). */
static void
ovl_verdict(struct ovl_ctx *c, const char *vpath, const struct ovl_node *n,
    uint32_t access, struct dq_overlay_verdict *v)
{
	struct dq_overlay *o = c->c_o;
	struct dq_overlay_name nm;
	struct ovl_entry *e;
	char lpath[PATH_MAX];

	memset(v, 0, sizeof(*v));
	if (o->o_policy == NULL)
		return;
	memset(&nm, 0, sizeof(nm));
	nm.n_path = vpath;
	if (n != NULL && n->n_exists && (n->n_lower || n->n_lname)) {
		/* The lower node's own host path (D5; a D1 origin's). */
		snprintf(lpath, sizeof(lpath), "/%s", n->n_lrel);
		nm.n_lpath = lpath;
	}
	nm.n_type = n != NULL ? ovl_node_type(n) : 0;
	nm.n_layer = n == NULL || !n->n_exists ? DQ_OVERLAY_L_NONE :
	    n->n_upper ? DQ_OVERLAY_L_UPPER : DQ_OVERLAY_L_LOWER;
	nm.n_access = access;
	if (n != NULL && n->n_upper) {
		pthread_rwlock_rdlock(&o->o_idxlock);
		e = ovl_map_get(&o->o_map, vpath);
		if (!n->n_lower && (e == NULL ||
		    (e->e_flags & OVL_E_COPYUP) == 0))
			nm.n_flags |= DQ_OVERLAY_NF_CREATED;
		pthread_rwlock_unlock(&o->o_idxlock);
	}
	if (o->o_policy(o->o_policy_arg, c->c_ev, c->c_rb, &nm, v) != 0) {
		v->v_verdict = DQ_OVERLAY_DENY;
		v->v_errno = EIO;
	}
}

/*
 * The requester's credential for search checks: the effective ids, the
 * real ones for access(2) (faccessat(2) with AT_EACCESS, which the event
 * does not tell, is checked with the real ids too), and the user's login
 * groups, as the actor's access check takes them: a RESOLVE event carries
 * no supplementary groups before ux-6 (O-1).  The overlay keeps the last
 * user's groups.
 */
static int
ovl_ctx_cred(struct ovl_ctx *c)
{
	struct dq_overlay *o = c->c_o;
	const struct dq_caller *dc = &c->c_ev->de_caller;
	struct passwd pwd, *pw;
	char *pwbuf;
	long ngmax, pwlen;
	int n;

	if (c->c_credok)
		return (0);
	if (c->c_rb != NULL && c->c_rb->drs_op == DQ_ROP_ACCESS &&
	    c->c_rb->drs_syscall != SYS_eaccess) {
		c->c_uid = (uid_t)dc->dc_uid;
		c->c_gid = (gid_t)dc->dc_gid;
	} else {
		c->c_uid = (uid_t)dc->dc_euid;
		c->c_gid = (gid_t)dc->dc_egid;
	}
	c->c_ngrp = 0;
	if (c->c_uid == 0) {
		c->c_credok = true;	/* PRIV_VFS_LOOKUP */
		return (0);
	}
	ngmax = sysconf(_SC_NGROUPS_MAX) + 1;
	pthread_mutex_lock(&o->o_grpmtx);
	if (o->o_ngrp < 0 || o->o_grpuid != c->c_uid ||
	    o->o_grpgid != c->c_gid) {
		free(o->o_grp);
		o->o_grp = malloc((size_t)ngmax * sizeof(*o->o_grp));
		pwlen = sysconf(_SC_GETPW_R_SIZE_MAX);
		pwbuf = malloc(pwlen > 0 ? (size_t)pwlen : PATH_MAX);
		n = (int)ngmax;
		pw = NULL;
		if (o->o_grp == NULL || pwbuf == NULL ||
		    getpwuid_r(c->c_uid, &pwd, pwbuf, pwlen > 0 ?
		    (size_t)pwlen : PATH_MAX, &pw) != 0 || pw == NULL ||
		    getgrouplist(pw->pw_name, c->c_gid, o->o_grp, &n) != 0) {
			/* No such user, or too many groups: the gid alone. */
			n = 1;
			if (o->o_grp != NULL)
				o->o_grp[0] = c->c_gid;
		}
		free(pwbuf);
		o->o_ngrp = o->o_grp != NULL ? n : -1;
		o->o_grpuid = c->c_uid;
		o->o_grpgid = c->c_gid;
	}
	if (o->o_ngrp > 0 &&
	    (c->c_grp = malloc((size_t)o->o_ngrp * sizeof(gid_t))) != NULL) {
		memcpy(c->c_grp, o->o_grp, (size_t)o->o_ngrp * sizeof(gid_t));
		c->c_ngrp = o->o_ngrp;
	}
	pthread_mutex_unlock(&o->o_grpmtx);
	if (c->c_grp == NULL)
		return (ENOMEM);
	c->c_credok = true;
	return (0);
}

/*
 * Search permission on a directory a lookup passes through (H5), as
 * vaccess(9) decides VEXEC from its owner, group and mode: the owner's
 * class only for its owner, then the group's, then the others'.  The
 * kernel checks it only on a served lookup's last directory; the
 * intermediate ones are the controller's to check (dq.4).  Mode bits
 * only: ACLs of the view's directories are not evaluated (5.11).
 */
static int
ovl_search_ok(struct ovl_ctx *c, const struct stat *st)
{
	int error, i;

	if (c->c_ev == NULL)
		return (0);
	if ((error = ovl_ctx_cred(c)) != 0)
		return (error);
	if (c->c_uid == 0)
		return (0);
	if (st->st_uid == c->c_uid)
		return ((st->st_mode & S_IXUSR) != 0 ? 0 : EACCES);
	if (st->st_gid == c->c_gid)
		return ((st->st_mode & S_IXGRP) != 0 ? 0 : EACCES);
	for (i = 0; i < c->c_ngrp; i++)
		if (c->c_grp[i] == st->st_gid)
			return ((st->st_mode & S_IXGRP) != 0 ? 0 : EACCES);
	return ((st->st_mode & S_IXOTH) != 0 ? 0 : EACCES);
}

static int
ovl_wlstat(void *arg, const char *rel, struct stat *st)
{
	struct ovl_ctx *c = arg;
	struct dq_overlay_verdict v;
	struct ovl_node n;
	char vpath[PATH_MAX], prel[PATH_MAX], *slash;
	int error;

	error = 0;
	if (rel[0] != '\0') {
		/* The directory the name is looked up in: searchable? */
		strlcpy(prel, rel, sizeof(prel));
		slash = strrchr(prel, '/');
		if (slash != NULL)
			*slash = '\0';
		else
			prel[0] = '\0';
		error = ovl_ctx_node(c, prel, &n);
		if (error == 0 && n.n_exists &&
		    ovl_node_type(&n) == S_IFDIR)
			error = ovl_search_ok(c, ovl_node_st(&n));
	}
	if (error == 0)
		error = ovl_ctx_node(c, rel, &n);
	if (error == 0 && !n.n_exists)
		error = ENOENT;
	if (error == 0 && rel[0] != '\0') {
		snprintf(vpath, sizeof(vpath), "/%s", rel);
		ovl_verdict(c, vpath, &n, DQ_OVERLAY_A_WALK, &v);
		if (v.v_verdict == DQ_OVERLAY_HIDE)
			error = ENOENT;
	}
	if (error != 0) {
		errno = error;
		return (-1);
	}
	*st = *ovl_node_st(&n);
	return (0);
}

static ssize_t
ovl_wreadlink(void *arg, const char *rel, char *buf, size_t len)
{
	struct ovl_ctx *c = arg;
	struct ovl_node n;
	int error;

	error = ovl_ctx_node(c, rel, &n);
	if (error == 0 && !n.n_exists)
		error = ENOENT;
	if (error != 0) {
		errno = error;
		return (-1);
	}
	if (n.n_upper)
		return (readlinkat(c->c_o->o_upperfd, rel[0] != '\0' ? rel : ".",
		    buf, len));
	return (readlinkat(c->c_o->o_lowerfd, n.n_lrel, buf, len));
}

static bool
ovl_wdir_local(void *arg, const char *rel)
{
	struct ovl_ctx *c = arg;
	struct statfs sfs;
	struct ovl_node n;
	int fd, rv;

	if (ovl_ctx_node(c, rel, &n) != 0 || !n.n_exists)
		return (true);	/* the lookup itself will fail */
	if (n.n_lower)
		fd = openat(c->c_o->o_lowerfd, n.n_lrel[0] != '\0' ?
		    n.n_lrel : ".", O_PATH | O_DIRECTORY | O_CLOEXEC);
	else
		fd = openat(c->c_o->o_upperfd, rel[0] != '\0' ? rel : ".",
		    O_PATH | O_DIRECTORY | O_CLOEXEC | O_RESOLVE_BENEATH);
	if (fd < 0)
		return (true);
	rv = fstatfs(fd, &sfs);
	close(fd);
	return (rv != 0 || (sfs.f_flags & MNT_LOCAL) != 0);
}

static bool
ovl_walias(void *arg, const char *rel)
{
	struct ovl_ctx *c = arg;

	return (strcmp(rel, c->c_o->o_upper_real + 1) == 0);
}

static bool
ovl_wboundary(void *arg, const char *rel)
{
	struct ovl_ctx *c = arg;

	return (strcmp(rel, c->c_o->o_dev_real + 1) == 0);
}

static const struct dq_walk_ops ovl_wops = {
	.wo_lstat = ovl_wlstat,
	.wo_readlink = ovl_wreadlink,
	.wo_dir_local = ovl_wdir_local,
	.wo_alias = ovl_walias,
	.wo_boundary = ovl_wboundary,
};

/* Walk a path of the event in the view; rootv "/" (the served root). */
static int
ovl_walk(struct ovl_ctx *c, const char *path, const char *start,
    bool startvalid, bool follow, uint32_t rf, struct dq_walk_res *res)
{
	struct dq_walk w;
	bool mine;
	int error;

	w.w_ops = &ovl_wops;
	w.w_arg = c;
	w.w_prefix = "/";
	w.w_prefixlen = 1;
	w.w_follow_out = true;
	w.w_search = NULL;	/* the view's lstat checks search (H5) */
	w.w_sarg = NULL;
	error = dq_walk_lookup(&w, path, start, startvalid, follow, rf, "/",
	    res, &mine);
	if (error == 0 && !mine)
		error = EIO;	/* every name is inside the view */
	return (error);
}

/*
 * Identities.
 */

/* The statfs of the host mount a directory belongs to. */
static int
ovl_hoststatfs(struct dq_overlay *o, const struct ovl_node *n,
    const char *vpath, struct statfs *sfs)
{
	char p[PATH_MAX];
	struct ovl_node pn;
	int fd, rv;

	if (n->n_ldir || (n->n_lower && !n->n_upper)) {
		fd = openat(o->o_lowerfd, n->n_lrel[0] != '\0' ? n->n_lrel :
		    ".", O_PATH | O_NOFOLLOW | O_CLOEXEC);
		if (fd < 0)
			return (errno);
		rv = fstatfs(fd, sfs);
		close(fd);
		return (rv == 0 ? 0 : errno);
	}
	/* An upper-only node: its nearest lower ancestor's host mount. */
	strlcpy(p, vpath, sizeof(p));
	while (strcmp(p, "/") != 0) {
		dq_walk_pop(p);
		if (ovl_node_get(o, p, &pn) == 0 && pn.n_ldir)
			return (ovl_hoststatfs(o, &pn, p, sfs));
	}
	return (fstatfs(o->o_lowerfd, sfs) == 0 ? 0 : errno);
}

static uint64_t
ovl_dir_ino(const struct ovl_node *n)
{

	return (n->n_ldir ? (uint64_t)n->n_lst.st_ino :
	    (uint64_t)n->n_ust.st_ino | OVL_INO_UPPER);
}

static int ovl_snapshot(struct ovl_ctx *c, const char *vpath,
    const struct ovl_node *n, struct ovl_snap *snap, unsigned *subdirsp);
static void ovl_snap_free(struct ovl_snap *snap);

/*
 * A served directory answers every ACL call on its descriptor EOPNOTSUPP
 * (dq.4, "ACLs, extended attributes"), so its pathconf says it has no
 * ACLs: a program that asks first (cp(1) -R and mv(1) across file
 * systems ask _PC_ACL_NFS4, then _PC_ACL_EXTENDED, and fail on an ACL
 * call they were told would work) skips them, as on a file system
 * mounted without ACLs.  A path's ACL calls are still answered REAL to
 * the directory's layer.
 */
static void
ovl_dir_noacl(struct dq_ident_file *ident)
{
	static const int names[] = { DQ_PC_ACL_EXTENDED, DQ_PC_ACL_NFS4 };
	size_t i;

	for (i = 0; i < nitems(names); i++) {
		ident->di_pathconf.dp_valid |= (uint64_t)1 << names[i];
		ident->di_pathconf.dp_value[names[i]] = 0;
	}
}

/*
 * A merged directory's presented identity (5.3.2): dev the host mount's
 * (D4), ino, gen and size the lower directory's where there is one (a
 * redirect's origin's), owner, mode, flags and times the upper one's
 * once it exists (changes land there), st_nlink 2 and its listed
 * subdirectories.
 */
static int
ovl_dir_ident(struct ovl_ctx *c, const char *vpath, const struct ovl_node *n,
    struct dq_ident_file *ident)
{
	struct dq_overlay *o = c->c_o;
	struct ovl_snap snap;
	struct statfs sfs;
	struct stat st;
	const struct stat *meta;
	unsigned subdirs;
	int error, fd;

	error = ovl_hoststatfs(o, n, vpath, &sfs);
	if (error != 0)
		return (error);
	st = n->n_ldir ? n->n_lst : n->n_ust;
	meta = n->n_upper ? &n->n_ust : &n->n_lst;
	st.st_mode = meta->st_mode;
	st.st_uid = meta->st_uid;
	st.st_gid = meta->st_gid;
	st.st_flags = meta->st_flags;
	st.st_atim = meta->st_atim;
	st.st_mtim = meta->st_mtim;
	st.st_ctim = meta->st_ctim;
	st.st_dev = n->n_hostdev;
	st.st_ino = (ino_t)ovl_dir_ino(n);
	error = ovl_snapshot(c, vpath, n, &snap, &subdirs);
	if (error != 0)
		return (error);
	ovl_snap_free(&snap);
	st.st_nlink = 2 + subdirs;
	if (n->n_ldir)
		fd = openat(o->o_lowerfd, n->n_lrel[0] != '\0' ? n->n_lrel :
		    ".", O_PATH | O_DIRECTORY | O_CLOEXEC);
	else
		fd = openat(o->o_upperfd, ovl_urel(vpath), O_PATH | O_DIRECTORY |
		    O_NOFOLLOW | O_CLOEXEC | O_RESOLVE_BENEATH);
	if (dq_ident_from_stat(ident, vpath, &st, &sfs, fd) != 0)
		error = errno;
	else
		ovl_dir_noacl(ident);
	if (fd >= 0)
		close(fd);
	return (error);
}

/*
 * A non-directory's presented identity, for REALP, statfs and realpath:
 * its own attributes, the host mount's device (D4: REALP's device serves
 * only the kernel's NOXDEV check).
 */
static int
ovl_file_ident(struct ovl_ctx *c, const char *vpath, const struct ovl_node *n,
    struct dq_ident_file *ident, bool layerfs)
{
	struct dq_overlay *o = c->c_o;
	struct statfs sfs, hsfs;
	struct stat st;
	int error, fd;

	if (ovl_node_type(n) == S_IFDIR)
		return (ovl_dir_ident(c, vpath, n, ident));
	fd = n->n_upper ? openat(o->o_upperfd, ovl_urel(vpath), O_PATH |
	    O_NOFOLLOW | O_CLOEXEC | O_RESOLVE_BENEATH) :
	    openat(o->o_lowerfd, n->n_lrel, O_PATH | O_NOFOLLOW | O_CLOEXEC);
	if (fd < 0)
		return (errno);
	error = 0;
	if (fstatfs(fd, &sfs) != 0)
		error = errno;
	else if ((error = ovl_hoststatfs(o, n, vpath, &hsfs)) == 0) {
		/*
		 * The layer's file system (statfs, R2-L4) under the view's
		 * mount name, which must be a prefix of the view path (the
		 * staging mount's name is not); otherwise the host mount's.
		 */
		if (layerfs)
			strlcpy(sfs.f_mntonname, hsfs.f_mntonname,
			    sizeof(sfs.f_mntonname));
		else
			sfs = hsfs;
	}
	if (error == 0) {
		st = *ovl_node_st(n);
		if (!layerfs)
			st.st_dev = n->n_hostdev;
		if (dq_ident_from_stat(ident, vpath, &st, &sfs, fd) != 0)
			error = errno;
	}
	close(fd);
	return (error);
}

/*
 * Served directories.
 */
static struct ovl_obj *
ovl_obj_find(struct dq_overlay *o, uint64_t id)
{
	struct ovl_obj *ob;

	LIST_FOREACH(ob, &o->o_objs, ob_link)
		if (ob->ob_id == id)
			return (ob);
	return (NULL);
}

static struct ovl_obj *
ovl_obj_alloc(const char *vpath, const struct dq_ident_file *ident)
{
	struct ovl_obj *ob;

	if ((ob = calloc(1, sizeof(*ob))) == NULL ||
	    (ob->ob_path = strdup(vpath)) == NULL) {
		free(ob);
		return (NULL);
	}
	ob->ob_ident = *ident;
	ob->ob_lockfd = -1;
	atomic_init(&ob->ob_refs, 1);	/* the list's */
	pthread_mutex_init(&ob->ob_mtx, NULL);
	return (ob);
}

static struct ovl_obj *
ovl_obj_add(struct dq_overlay *o, uint64_t id, const char *vpath,
    const struct dq_ident_file *ident)
{
	struct ovl_obj *ob;

	if ((ob = ovl_obj_alloc(vpath, ident)) == NULL)
		return (NULL);
	ob->ob_id = id;
	pthread_mutex_lock(&o->o_objlock);
	LIST_INSERT_HEAD(&o->o_objs, ob, ob_link);
	pthread_mutex_unlock(&o->o_objlock);
	return (ob);
}

static void
ovl_obj_free(struct ovl_obj *ob)
{

	if (ob->ob_snap != NULL) {
		ovl_snap_free(ob->ob_snap);
		free(ob->ob_snap);
	}
	if (ob->ob_lockfd >= 0)
		close(ob->ob_lockfd);
	pthread_mutex_destroy(&ob->ob_mtx);
	free(ob->ob_path);
	free(ob);
}

/*
 * A served directory is used by a worker after o_objlock is dropped (a
 * listing, a lock, an attribute change), while its CLOSE may reach
 * another worker (M5): each user holds a reference, taken under
 * o_objlock, and the last one frees it.
 */
static void
ovl_obj_hold(struct ovl_obj *ob)
{

	atomic_fetch_add_explicit(&ob->ob_refs, 1, memory_order_relaxed);
}

static void
ovl_obj_rele(struct ovl_obj *ob)
{

	if (atomic_fetch_sub_explicit(&ob->ob_refs, 1,
	    memory_order_acq_rel) == 1)
		ovl_obj_free(ob);
}

static void
ovl_dir_policy(struct dq_policy *pol)
{

	dq_policy_default_dir(pol);
	pol->dp_events = DQ_EVENTS_CLOSE;
	/*
	 * No deadline on a served directory's operations (a listing under
	 * load must not fail EIO), as DQ_QF_NODEADLINE gives the session's
	 * lookups (K2b): a local disk's semantics; the controller's death
	 * still ends every wait.
	 */
	pol->dp_deadline_ms = 0;
}

/* Answer with a served directory (TO6: directories are never REAL). */
static int
ovl_reply_dir(struct ovl_ctx *c, const char *vpath, const struct ovl_node *n)
{
	struct dq_overlay *o = c->c_o;
	struct dq_ident_file *ident;
	struct dq_policy pol;
	struct ovl_obj *ob;
	uint64_t id;
	int error;

	if ((ident = malloc(sizeof(*ident))) == NULL)
		return (dq_reply_resolve_errno(o->o_q, c->c_ev->de_id, EIO));
	error = ovl_dir_ident(c, vpath, n, ident);
	if (error != 0) {
		free(ident);
		return (dq_reply_resolve_errno(o->o_q, c->c_ev->de_id,
		    dq_resolve_errno_allowed_ev(c->c_rb, error) ? error :
		    EIO));
	}
	ovl_dir_policy(&pol);
	ob = ovl_obj_alloc(vpath, ident);
	if (ob == NULL) {
		free(ident);
		return (dq_reply_resolve_errno(o->o_q, c->c_ev->de_id, EIO));
	}
	/*
	 * In the table before any worker can see an operation on it: the
	 * requester may use the descriptor as soon as the reply lands, and
	 * another worker then looks the object up (an operation on an
	 * object not yet added was answered EIO).
	 */
	id = 0;
	pthread_mutex_lock(&o->o_objlock);
	if (dq_reply_resolve_fd(o->o_q, c->c_ev->de_id, DQ_KIND_DIR, 0, ident,
	    &pol, &id, NULL) != 0) {
		error = errno;
		pthread_mutex_unlock(&o->o_objlock);
		ovl_obj_rele(ob);
		free(ident);
		if (error == ESRCH)
			return (0);
		return (dq_reply_resolve_errno(o->o_q, c->c_ev->de_id, EIO));
	}
	ob->ob_id = id;
	LIST_INSERT_HEAD(&o->o_objs, ob, ob_link);
	pthread_mutex_unlock(&o->o_objlock);
	free(ident);
	return (0);
}

/*
 * After a change in a directory: every live served object of it takes
 * its new identity (SETIDENT), and its knotes the note (D198).
 */
void
ovl_refresh_dir(struct dq_overlay *o, const char *vpath, uint32_t note)
{
	struct dq_ident_file *ident;
	struct ovl_ctx c;
	struct ovl_node n;
	struct ovl_obj *ob;
	bool have;

	/* Any live object of it at all?  Then its identity, unlocked. */
	have = false;
	pthread_mutex_lock(&o->o_objlock);
	LIST_FOREACH(ob, &o->o_objs, ob_link)
		if (strcmp(ob->ob_path, vpath) == 0)
			have = true;
	pthread_mutex_unlock(&o->o_objlock);
	if (!have || (ident = malloc(sizeof(*ident))) == NULL)
		return;
	memset(&c, 0, sizeof(c));
	c.c_o = o;
	if (ovl_node_get(o, vpath, &n) != 0 || !n.n_exists ||
	    ovl_dir_ident(&c, vpath, &n, ident) != 0) {
		free(ident);
		return;
	}
	pthread_mutex_lock(&o->o_objlock);
	LIST_FOREACH(ob, &o->o_objs, ob_link) {
		if (strcmp(ob->ob_path, vpath) != 0)
			continue;
		/* The kernel keeps dev, ino and gen: they never change. */
		ident->di_dev = ob->ob_ident.di_dev;
		ident->di_ino = ob->ob_ident.di_ino;
		ident->di_gen = ob->ob_ident.di_gen;
		if (dq_set_ident(o->o_q, ob->ob_id, ident) == 0)
			ob->ob_ident = *ident;
		if (note != 0)
			(void)dq_push_vnode_note(o->o_q, ob->ob_id, note);
		/* The next listing from the start sees the change. */
	}
	pthread_mutex_unlock(&o->o_objlock);
	free(ident);
}

/* A directory renamed: the presented paths of its live objects follow. */
static void
ovl_objs_rename(struct dq_overlay *o, const char *from, const char *to)
{
	struct ovl_obj *ob;
	char np[PATH_MAX];
	size_t flen;

	flen = strlen(from);
	pthread_mutex_lock(&o->o_objlock);
	LIST_FOREACH(ob, &o->o_objs, ob_link) {
		if (!ovl_path_under(ob->ob_path, from))
			continue;
		if ((size_t)snprintf(np, sizeof(np), "%s%s", to,
		    ob->ob_path + flen) >= sizeof(np))
			continue;
		free(ob->ob_path);
		ob->ob_path = strdup(np);
		if (ob->ob_path == NULL)
			ob->ob_path = strdup("/");
		strlcpy(ob->ob_ident.di_path, np, sizeof(ob->ob_ident.di_path));
		ob->ob_ident.di_pathlen = (uint32_t)strlen(np);
		(void)dq_set_ident(o->o_q, ob->ob_id, &ob->ob_ident);
		if (strcmp(np, to) == 0)
			(void)dq_push_vnode_note(o->o_q, ob->ob_id,
			    NOTE_RENAME);
	}
	pthread_mutex_unlock(&o->o_objlock);
}

/*
 * Merged listings (5.3.2): upper's names, then lower's that upper does
 * not shadow and the index does not white out; hidden names (5.3.7) and
 * the staging temporaries left out; d_fileno what stat of the name shows.
 */
static void
ovl_snap_free(struct ovl_snap *snap)
{
	size_t i;

	for (i = 0; i < snap->s_n; i++)
		free(snap->s_ents[i].d_name);
	free(snap->s_ents);
	snap->s_ents = NULL;
	snap->s_n = 0;
}

static int
ovl_snap_add(struct ovl_snap *snap, size_t *cap, const char *name,
    uint64_t fileno, uint8_t type)
{
	struct ovl_dent *n;

	if (snap->s_n == *cap) {
		n = reallocarray(snap->s_ents, *cap * 2 + 16, sizeof(*n));
		if (n == NULL)
			return (ENOMEM);
		snap->s_ents = n;
		*cap = *cap * 2 + 16;
	}
	if ((snap->s_ents[snap->s_n].d_name = strdup(name)) == NULL)
		return (ENOMEM);
	snap->s_ents[snap->s_n].d_fileno = fileno;
	snap->s_ents[snap->s_n].d_type = type;
	snap->s_n++;
	return (0);
}

static int
ovl_namecmp(const void *a, const void *b)
{

	return (strcmp(*(const char *const *)a, *(const char *const *)b));
}

/* The names of one layer's directory, sorted (to merge). */
static int
ovl_layer_names(int fd, char ***namesp, size_t *np)
{
	struct dirent *de;
	char **names, **nn;
	size_t n, cap;
	DIR *d;

	*namesp = NULL;
	*np = 0;
	if ((d = fdopendir(fd)) == NULL) {
		close(fd);
		return (errno);
	}
	names = NULL;
	n = cap = 0;
	while ((de = readdir(d)) != NULL) {
		if (strcmp(de->d_name, ".") == 0 ||
		    strcmp(de->d_name, "..") == 0)
			continue;
		if (n == cap) {
			nn = reallocarray(names, cap * 2 + 16, sizeof(*nn));
			if (nn == NULL)
				break;
			names = nn;
			cap = cap * 2 + 16;
		}
		if ((names[n] = strdup(de->d_name)) == NULL)
			break;
		n++;
	}
	closedir(d);
	qsort(names, n, sizeof(*names), ovl_namecmp);
	*namesp = names;
	*np = n;
	return (0);
}

static void
ovl_names_free(char **names, size_t n)
{

	while (n > 0)
		free(names[--n]);
	free(names);
}

static int
ovl_snapshot(struct ovl_ctx *c, const char *vpath, const struct ovl_node *n,
    struct ovl_snap *snap, unsigned *subdirsp)
{
	struct dq_overlay *o = c->c_o;
	struct dq_overlay_verdict v;
	struct ovl_node cn, pn;
	char **un, **ln, cv[PATH_MAX], pv[PATH_MAX];
	const char *name;
	size_t nu, nl, cap, iu, il;
	unsigned subdirs;
	mode_t type;
	int error, fd;

	memset(snap, 0, sizeof(*snap));
	cap = 0;
	subdirs = 0;
	un = ln = NULL;
	nu = nl = 0;
	error = 0;
	if (strcmp(vpath, "/proc") != 0) {
		if (n->n_upper && S_ISDIR(n->n_ust.st_mode)) {
			fd = openat(o->o_upperfd, ovl_urel(vpath), O_RDONLY |
			    O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC |
			    O_RESOLVE_BENEATH);
			error = fd < 0 ? errno : ovl_layer_names(fd, &un, &nu);
		}
		if (error == 0 && n->n_ldir) {
			fd = openat(o->o_lowerfd, n->n_lrel[0] != '\0' ?
			    n->n_lrel : ".", O_RDONLY | O_DIRECTORY |
			    O_NOFOLLOW | O_CLOEXEC);
			error = fd < 0 ? errno : ovl_layer_names(fd, &ln, &nl);
		}
	}
	/* The union of the two sorted lists, each name once. */
	for (iu = il = 0; error == 0 && (iu < nu || il < nl);) {
		if (il >= nl || (iu < nu && strcmp(un[iu], ln[il]) <= 0)) {
			name = un[iu];
			if (il < nl && strcmp(un[iu], ln[il]) == 0)
				il++;
			iu++;
		} else
			name = ln[il++];
		ovl_join(cv, sizeof(cv), vpath, name);
		if (ovl_node_child(o, n, vpath, name, cv, &cn) != 0 ||
		    !cn.n_exists)
			continue;	/* whited out, or hidden in upper */
		if (!c->c_nopolicy) {
			ovl_verdict(c, cv, &cn, DQ_OVERLAY_A_LIST, &v);
			if (v.v_verdict == DQ_OVERLAY_HIDE)
				continue;
		}
		type = ovl_node_type(&cn);
		if (type == S_IFDIR)
			subdirs++;
		error = ovl_snap_add(snap, &cap, ovl_base(cv), type == S_IFDIR ?
		    ovl_dir_ino(&cn) : (uint64_t)ovl_node_st(&cn)->st_ino,
		    IFTODT(type));
	}
	ovl_names_free(un, nu);
	ovl_names_free(ln, nl);
	if (error == 0) {
		/* "." and "..": the presented directories'. */
		error = ovl_snap_add(snap, &cap, ".", ovl_dir_ino(n), DT_DIR);
		ovl_parent(vpath, pv, sizeof(pv));
		if (error == 0)
			error = ovl_node_get(o, pv, &pn);
		if (error == 0)
			error = ovl_snap_add(snap, &cap, "..", ovl_dir_ino(&pn),
			    DT_DIR);
		if (error == 0 && snap->s_n > 2) {
			/* "." and ".." first, as file systems list them. */
			struct ovl_dent d0, d1;

			d0 = snap->s_ents[snap->s_n - 2];
			d1 = snap->s_ents[snap->s_n - 1];
			memmove(&snap->s_ents[2], &snap->s_ents[0],
			    (snap->s_n - 2) * sizeof(*snap->s_ents));
			snap->s_ents[0] = d0;
			snap->s_ents[1] = d1;
		}
	}
	if (error != 0)
		ovl_snap_free(snap);
	else if (subdirsp != NULL)
		*subdirsp = subdirs;
	return (error);
}

/* Whether a merged directory lists anything (hidden names count). */
static int
ovl_dir_empty(struct dq_overlay *o, const char *vpath,
    const struct ovl_node *n, bool *emptyp)
{
	struct ovl_ctx c;
	struct ovl_snap snap;
	int error;

	memset(&c, 0, sizeof(c));
	c.c_o = o;
	c.c_nopolicy = true;	/* a hidden name keeps it non-empty */
	error = ovl_snapshot(&c, vpath, n, &snap, NULL);
	if (error != 0)
		return (error);
	*emptyp = snap.s_n <= 2;
	ovl_snap_free(&snap);
	return (0);
}

/*
 * Answers.
 */
static int
ovl_errno(struct ovl_ctx *c, int error)
{
	const struct dq_resolve_body *rb = c->c_rb;

	if (error <= 0 || !(c->c_startfs != NULL ?
	    dq_resolve_errno_allowed_ev_fs(rb, c->c_startfs, error) :
	    dq_resolve_errno_allowed_ev(rb, error)))
		error = EIO;
	return (dq_reply_resolve_errno(c->c_o->o_q, c->c_ev->de_id, error));
}

/*
 * A copy-up's failure: EAGAIN is a change of the view under it (another
 * mutation won the name), so the event is resolved again in the view as
 * it now is; anything else is the answer.
 */
static int
ovl_copyup_errno(struct ovl_ctx *c, int error)
{

	if (error == EAGAIN)
		return (ovl_resolve_event(c->c_o, c->c_ev));
	return (ovl_errno(c, error));
}

/* Mirror the host mount of dev in R before a REAL into it (D18). */
static int
ovl_ensure(struct dq_overlay *o, dev_t dev)
{
	dev_t *n;
	size_t i;
	int error;

	if (o->o_ensure == NULL || dev == o->o_rootdev)
		return (0);
	pthread_mutex_lock(&o->o_mirmtx);
	for (i = 0; i < o->o_nmirrored; i++)
		if (o->o_mirrored[i] == dev) {
			pthread_mutex_unlock(&o->o_mirmtx);
			return (0);
		}
	/* Under the mutex: a second REAL into the mount waits for it. */
	error = o->o_ensure(o->o_ensure_arg, dev);
	if (error == 0) {
		if (o->o_nmirrored == o->o_capmirrored) {
			n = reallocarray(o->o_mirrored, o->o_capmirrored * 2 + 4,
			    sizeof(*n));
			if (n != NULL) {
				o->o_mirrored = n;
				o->o_capmirrored = o->o_capmirrored * 2 + 4;
			}
		}
		if (o->o_nmirrored < o->o_capmirrored)
			o->o_mirrored[o->o_nmirrored++] = dev;
	}
	pthread_mutex_unlock(&o->o_mirmtx);
	return (error);
}

/* The R path of a node (TO10: one of the layout's prefixes). */
static int
ovl_realpath(struct dq_overlay *o, const char *vpath,
    const struct ovl_node *n, char *out, size_t len)
{
	int r;

	if (n->n_upper)
		r = snprintf(out, len, "%s%s", o->o_upper_real,
		    strcmp(vpath, "/") == 0 ? "" : vpath);
	else
		r = snprintf(out, len, "%s/%s", o->o_lower_real, n->n_lrel);
	return (r < 0 || (size_t)r >= len || (size_t)r >= DQ_PATH_MAX ?
	    ENAMETOOLONG : 0);
}

/*
 * REAL, or REALP for a restricted lookup (G1), to a node's layer: the
 * kernel then reaches the real node with the program's credential.
 */
static int
ovl_reply_real(struct ovl_ctx *c, const char *vpath, const struct ovl_node *n)
{
	struct dq_overlay *o = c->c_o;
	struct dq_ident_file *ident;
	char real[PATH_MAX];
	int error, ret;

	error = ovl_realpath(o, vpath, n, real, sizeof(real));
	if (error == 0 && !n->n_upper)
		error = ovl_ensure(o, n->n_lst.st_dev);
	if (error != 0)
		return (ovl_errno(c, error));
	if (dq_resolve_accepts(c->c_rb, DQ_RESOLVE_REAL))
		return (dq_reply_resolve_real(o->o_q, c->c_ev->de_id, real));
	if (!dq_resolve_accepts(c->c_rb, DQ_RESOLVE_REALP))
		return (ovl_errno(c, (c->c_rb->drs_rflags & (DQ_RF_STRICTREL |
		    DQ_RF_BENEATH | DQ_RF_RINROOT)) != 0 ? ENOTCAPABLE :
		    EACCES));
	if ((ident = malloc(sizeof(*ident))) == NULL)
		return (ovl_errno(c, EIO));
	if (!n->n_exists) {
		/*
		 * A name the kernel creates (O_CREAT, bind): it has no
		 * identity yet, so its directory's, under its own name; the
		 * kernel checks only the path and the device (K2a).
		 */
		struct ovl_node pn;
		char pv[PATH_MAX];

		ovl_parent(vpath, pv, sizeof(pv));
		error = ovl_node_get(o, pv, &pn);
		if (error == 0)
			error = ovl_dir_ident(c, pv, &pn, ident);
		if (error == 0) {
			strlcpy(ident->di_path, vpath, sizeof(ident->di_path));
			ident->di_pathlen = (uint32_t)strlen(ident->di_path);
		}
	} else
		error = ovl_file_ident(c, vpath, n, ident, false);
	ret = error != 0 ? ovl_errno(c, error) :
	    dq_reply_resolve_realp(o->o_q, c->c_ev->de_id, ident, real);
	free(ident);
	return (ret);
}

/* ATTR of a node's presented identity (stat of a directory, realpath). */
static int
ovl_reply_attr(struct ovl_ctx *c, const char *vpath, const struct ovl_node *n,
    bool layerfs)
{
	struct dq_ident_file *ident;
	int error, ret;

	if ((ident = malloc(sizeof(*ident))) == NULL)
		return (ovl_errno(c, EIO));
	error = ovl_file_ident(c, vpath, n, ident, layerfs);
	ret = error != 0 ? ovl_errno(c, error) :
	    dq_reply_resolve_attr(c->c_o->o_q, c->c_ev->de_id, ident);
	free(ident);
	return (ret);
}

/*
 * Linux images (D16, rev 3.1 R5-L4): what the kernel's brand selection
 * would run under the Linux ABI.  A FreeBSD brand (note or EI_OSABI)
 * always wins; otherwise a Linux ABI note, EI_OSABI ELFOSABI_LINUX, a
 * Linux brand's PT_INTERP, or, with no brand at all, a Linux fallback
 * brand (kern.elfNN.fallback_brand).
 */
static bool
ovl_interp_linux(struct dq_overlay *o, const char *interp)
{
	char *const *p;
	size_t i;

	if (o->o_interps != NULL) {
		for (p = o->o_interps; *p != NULL; p++)
			if (strcmp(*p, interp) == 0)
				return (true);
		return (false);
	}
	for (i = 0; i < nitems(ovl_linux_interps); i++)
		if (strcmp(ovl_linux_interps[i], interp) == 0)
			return (true);
	return (false);
}

/* One PT_NOTE segment: 1 Linux ABI tag, 2 FreeBSD, 0 neither. */
static int
ovl_note_brand(int fd, off_t off, size_t len)
{
	unsigned char *buf, *p, *end;
	uint32_t namesz, descsz, type;
	int brand;

	/* The kernel parses no note segment over a page (parse_notes). */
	if (len == 0 || len > (size_t)PAGE_SIZE ||
	    (buf = malloc(len)) == NULL)
		return (0);
	brand = 0;
	if (pread(fd, buf, len, off) != (ssize_t)len) {
		free(buf);
		return (0);
	}
	end = buf + len;
	for (p = buf; p + 12 <= end; ) {
		memcpy(&namesz, p, 4);
		memcpy(&descsz, p + 4, 4);
		memcpy(&type, p + 8, 4);
		p += 12;
		if (namesz > (size_t)(end - p) ||
		    roundup2(namesz, 4) + (size_t)descsz > (size_t)(end - p))
			break;
		if (type == 1 && namesz == 8 && memcmp(p, "FreeBSD", 8) == 0)
			brand = 2;
		else if (type == 1 && namesz == 4 && memcmp(p, "GNU", 4) == 0 &&
		    descsz >= 4 && brand == 0) {
			uint32_t os;

			memcpy(&os, p + roundup2(namesz, 4), 4);
			if (os == 0)		/* ELF_NOTE_OS_LINUX */
				brand = 1;
		}
		p += roundup2(namesz, 4) + roundup2(descsz, 4);
	}
	free(buf);
	return (brand);
}

static bool
ovl_image_linux(struct dq_overlay *o, int fd)
{
	Elf64_Ehdr eh;
	Elf64_Phdr ph;
	Elf32_Ehdr eh32;
	Elf32_Phdr ph32;
	char interp[PATH_MAX], name[64];
	size_t len;
	int brand, fb, i, nph;
	bool is64, haveinterp;
	off_t phoff;
	size_t phsz;

	if (pread(fd, &eh, sizeof(eh), 0) < (ssize_t)EI_NIDENT ||
	    memcmp(eh.e_ident, ELFMAG, SELFMAG) != 0)
		return (false);		/* not ELF: a script, or ENOEXEC */
	is64 = eh.e_ident[EI_CLASS] == ELFCLASS64;
	if (eh.e_ident[EI_OSABI] == ELFOSABI_FREEBSD)
		return (false);
	if (!is64) {
		if (pread(fd, &eh32, sizeof(eh32), 0) != sizeof(eh32))
			return (false);
		phoff = eh32.e_phoff;
		nph = eh32.e_phnum;
		phsz = sizeof(ph32);
	} else {
		phoff = (off_t)eh.e_phoff;
		nph = eh.e_phnum;
		phsz = sizeof(ph);
	}
	brand = eh.e_ident[EI_OSABI] == ELFOSABI_LINUX ? 1 : 0;
	haveinterp = false;
	for (i = 0; i < nph; i++) {
		uint32_t type;
		off_t off;
		size_t sz;

		if (is64) {
			if (pread(fd, &ph, phsz, phoff + (off_t)i * phsz) !=
			    (ssize_t)phsz)
				return (false);
			type = ph.p_type;
			off = (off_t)ph.p_offset;
			sz = (size_t)ph.p_filesz;
		} else {
			if (pread(fd, &ph32, phsz, phoff + (off_t)i * phsz) !=
			    (ssize_t)phsz)
				return (false);
			type = ph32.p_type;
			off = ph32.p_offset;
			sz = ph32.p_filesz;
		}
		if (type == PT_NOTE) {
			int nb = ovl_note_brand(fd, off, sz);

			if (nb == 2)
				return (false);
			if (nb == 1)
				brand = 1;
		} else if (type == PT_INTERP && sz > 0 && sz < sizeof(interp)) {
			if (pread(fd, interp, sz, off) != (ssize_t)sz)
				return (false);
			interp[sz - 1] = '\0';
			haveinterp = true;
		}
	}
	if (brand == 1)
		return (true);
	if (haveinterp && ovl_interp_linux(o, interp))
		return (true);
	/* FreeBSD's own run-time linkers brand an image by PT_INTERP. */
	if (haveinterp && (strcmp(interp, "/libexec/ld-elf.so.1") == 0 ||
	    strcmp(interp, "/libexec/ld-elf32.so.1") == 0))
		return (false);
	/* No brand at all: the kernel's fallback brand decides. */
	snprintf(name, sizeof(name), "kern.elf%d.fallback_brand",
	    is64 ? 64 : 32);
	len = sizeof(fb);
	return (sysctlbyname(name, &fb, &len, NULL, 0) == 0 &&
	    fb == ELFOSABI_LINUX);
}

static int ovl_access_fd(struct dq_overlay *, int, int,
    const struct dq_event *);

/*
 * ENOEXEC and a review notice for a Linux image the requester may
 * execute; 0 otherwise.  An image the requester may not execute is left
 * to the kernel, whose own check answers first (EACCES), as it does
 * before it reads an image (L3): the controller, which reads as root,
 * tells nothing of an image the requester cannot run.
 */
static int
ovl_check_exec(struct ovl_ctx *c, const char *vpath, const struct ovl_node *n)
{
	struct dq_overlay *o = c->c_o;
	bool linux_;
	int fd;

	fd = n->n_upper ? openat(o->o_upperfd, ovl_urel(vpath), O_RDONLY |
	    O_NOFOLLOW | O_CLOEXEC | O_RESOLVE_BENEATH) :
	    openat(o->o_lowerfd, n->n_lrel, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
	if (fd < 0)
		return (0);	/* the kernel's own open says why */
	linux_ = ovl_image_linux(o, fd);
	if (linux_ && ovl_access_fd(o, fd, X_OK, c->c_ev) != 0)
		linux_ = false;
	close(fd);
	if (!linux_)
		return (0);
	(void)ovl_rec_notice(o, DQ_OVERLAY_N_LINUX, vpath);
	return (ENOEXEC);
}

/*
 * The actor (5.3.4).  Without one, nothing changes: EROFS.
 */
static int
ovl_act(struct dq_overlay *o, struct dq_overlay_mut *m)
{

	if (o->o_actor == NULL)
		return (EROFS);
	return (o->o_actor(o->o_actor_arg, m));
}

/* The kernel's verdict for the requester on a node (the actor's). */
static int
ovl_access_fd(struct dq_overlay *o, int fd, int mode,
    const struct dq_event *ev)
{
	struct dq_overlay_mut m;

	memset(&m, 0, sizeof(m));
	m.m_op = DQ_OVERLAY_M_ACCESS;
	m.m_dfd = m.m_dfd2 = -1;
	m.m_fd = fd;
	m.m_access = mode;
	m.m_euid = (uid_t)ev->de_caller.dc_euid;
	m.m_egid = (gid_t)ev->de_caller.dc_egid;
	return (ovl_act(o, &m));
}

/* The kernel's verdict on a lower node before a copy-up (5.3.3 step 1). */
static int
ovl_access(struct dq_overlay *o, const struct ovl_node *n, int mode,
    const struct dq_event *ev)
{
	int error, fd;

	fd = openat(o->o_lowerfd, n->n_lrel, O_PATH | O_NOFOLLOW | O_CLOEXEC);
	if (fd < 0)
		return (errno);
	error = ovl_access_fd(o, fd, mode, ev);
	close(fd);
	return (error);
}

/*
 * A copy-up, then the event again (on a copy thread, R5-M3): the access
 * check first, which may answer at once (R6-2).
 */
static int
ovl_copy_then(struct ovl_ctx *c, const char *vpath, const struct ovl_node *n,
    int mode)
{
	int error;

	if ((c->c_o->o_flags & DQ_OVERLAY_F_READONLY) != 0)
		return (ovl_errno(c, EROFS));
	if (mode != 0 && (error = ovl_access(c->c_o, n, mode, c->c_ev)) != 0)
		return (ovl_errno(c, error));
	error = ovl_copy_enqueue(c->c_o, vpath, c->c_ev);
	return (error != 0 ? ovl_errno(c, error) : 0);
}

/*
 * A placeholder (5.3.4 step 3): a node of the lower node's type, owner,
 * mode and flags at vpath in upper, made in the temporaries and renamed
 * in, so a crash leaves it in the index or nowhere.  With filler, a
 * directory placeholder holds one transient entry: the merged directory
 * is not empty, and the kernel then answers in its own order (EPERM for
 * the sticky rule before ENOTEMPTY).
 */
struct ovl_ph {
	char		 ph_path[PATH_MAX];	/* view path; "" none */
	char		 ph_fill[PATH_MAX];	/* the transient entry */
	struct stat	 ph_st;
	int		 ph_tfd;
	char		 ph_tname[40];
};

static void
ovl_rand(char *buf, size_t len)
{
	uint8_t r[16];
	size_t i;

	arc4random_buf(r, sizeof(r));
	for (i = 0; i < sizeof(r) && 2 * i + 2 < len; i++)
		snprintf(buf + 2 * i, 3, "%02x", r[i]);
}

/* Make the placeholder in the temporaries (no index state yet). */
static int
ovl_ph_make(struct dq_overlay *o, struct ovl_ph *ph, const char *vpath,
    const struct ovl_node *n)
{
	const struct stat *lst = &n->n_lst;
	char tgt[PATH_MAX];
	ssize_t got;
	int error, fd;

	memset(ph, 0, sizeof(*ph));
	strlcpy(ph->ph_path, vpath, sizeof(ph->ph_path));
	ph->ph_tfd = openat(o->o_upperfd, OVL_TMPDIR, O_RDONLY | O_DIRECTORY |
	    O_NOFOLLOW | O_CLOEXEC);
	if (ph->ph_tfd < 0)
		return (errno);
	ovl_rand(ph->ph_tname, sizeof(ph->ph_tname));
	switch (lst->st_mode & S_IFMT) {
	case S_IFDIR:
		error = mkdirat(ph->ph_tfd, ph->ph_tname, 0700) == 0 ? 0 : errno;
		break;
	case S_IFLNK:
		got = readlinkat(o->o_lowerfd, n->n_lrel, tgt, sizeof(tgt) - 1);
		if (got < 0)
			error = errno;
		else {
			tgt[got] = '\0';
			error = symlinkat(tgt, ph->ph_tfd, ph->ph_tname) == 0 ?
			    0 : errno;
		}
		break;
	case S_IFIFO:
		error = mkfifoat(ph->ph_tfd, ph->ph_tname, 0600) == 0 ? 0 :
		    errno;
		break;
	default:
		/* A file, and the kinds never copied: an empty file. */
		fd = openat(ph->ph_tfd, ph->ph_tname, O_WRONLY | O_CREAT |
		    O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
		error = fd < 0 ? errno : 0;
		if (fd >= 0)
			close(fd);
		break;
	}
	if (error == 0 && (fchownat(ph->ph_tfd, ph->ph_tname, lst->st_uid,
	    lst->st_gid, AT_SYMLINK_NOFOLLOW) != 0 ||
	    (fchmodat(ph->ph_tfd, ph->ph_tname, lst->st_mode & ALLPERMS,
	    AT_SYMLINK_NOFOLLOW) != 0 && !S_ISLNK(lst->st_mode))))
		error = errno;
	if (error == 0 && fstatat(ph->ph_tfd, ph->ph_tname, &ph->ph_st,
	    AT_SYMLINK_NOFOLLOW) != 0)
		error = errno;
	if (error != 0) {
		(void)unlinkat(ph->ph_tfd, ph->ph_tname, S_ISDIR(lst->st_mode) ?
		    AT_REMOVEDIR : 0);
		close(ph->ph_tfd);
		ph->ph_path[0] = '\0';
	}
	return (error);
}

/*
 * A filler's name in the directory vpath (made later by ovl_fill_make):
 * chosen before the intent, which records it, so reconciliation removes
 * it whatever the crash left.
 */
static void
ovl_fill_name(struct ovl_ph *ph, const char *vpath)
{
	char fname[64];

	strlcpy(fname, ".confine-ne-", sizeof(fname));
	ovl_rand(fname + strlen(fname), sizeof(fname) - strlen(fname));
	ovl_join(ph->ph_fill, sizeof(ph->ph_fill), vpath, fname);
}

/*
 * The filler: a hidden empty file that keeps a directory non-empty, made
 * in it with its entry-refusing flags cleared for the moment (the intent
 * recorded them, i_pflags), so the kernel then answers in its own order
 * (ENOTEMPTY before an immutable directory's EPERM on UFS).
 */
static int
ovl_fill_make(struct dq_overlay *o, struct ovl_ph *ph)
{
	struct ovl_entry *e;
	u_long flags;
	int dfd, error, fd;

	pthread_rwlock_wrlock(&o->o_idxlock);
	if ((e = ovl_map_add(&o->o_map, ph->ph_fill)) != NULL)
		e->e_flags |= OVL_E_TRANSIENT;
	pthread_rwlock_unlock(&o->o_idxlock);
	if (e == NULL)
		return (ENOMEM);
	if ((error = ovl_entrydir(o, ph->ph_fill, &dfd, &flags)) != 0)
		return (error);
	fd = openat(dfd, strrchr(ph->ph_fill, '/') + 1, O_WRONLY | O_CREAT |
	    O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
	error = fd < 0 ? errno : 0;
	if (fd >= 0)
		close(fd);
	ovl_entrydir_restore(dfd, flags);
	close(dfd);
	return (error);
}

/* The entry-refusing flags of an upper directory, for the intent. */
static uint32_t
ovl_noentry_flags(struct dq_overlay *o, const char *vpath)
{
	struct stat st;

	if (fstatat(o->o_upperfd, ovl_urel(vpath), &st, AT_SYMLINK_NOFOLLOW |
	    AT_RESOLVE_BENEATH) != 0 || (st.st_flags & OVL_NOENTRY_FLAGS) == 0)
		return (0);
	return ((uint32_t)st.st_flags);
}

/*
 * Into place, its filler (if named) in it, flags last (an immutable flag
 * would refuse the rename and the filler).
 */
static int
ovl_ph_place(struct dq_overlay *o, struct ovl_ph *ph, int dfd,
    const char *name, const struct ovl_node *n)
{
	int error;

	if (renameat(ph->ph_tfd, ph->ph_tname, dfd, name) != 0)
		return (errno);
	error = ph->ph_fill[0] != '\0' ? ovl_fill_make(o, ph) : 0;
	if (error == 0 && n->n_lst.st_flags != 0 &&
	    chflagsat(dfd, name, n->n_lst.st_flags, AT_SYMLINK_NOFOLLOW) != 0)
		error = errno;
	return (error);
}

/* Remove a placeholder (and its filler) the mutation did not consume. */
static void
ovl_ph_undo(struct dq_overlay *o, struct ovl_ph *ph)
{
	struct stat st;
	const char *rel;
	u_long flags;
	bool mine;
	int dfd;

	rel = ph->ph_path[0] != '\0' ? ovl_urel(ph->ph_path) : NULL;
	mine = rel != NULL && fstatat(o->o_upperfd, rel, &st,
	    AT_SYMLINK_NOFOLLOW | AT_RESOLVE_BENEATH) == 0 &&
	    st.st_dev == ph->ph_st.st_dev && st.st_ino == ph->ph_st.st_ino;
	if (mine)
		(void)chflagsat(o->o_upperfd, rel, 0, AT_SYMLINK_NOFOLLOW |
		    AT_RESOLVE_BENEATH);
	if (ph->ph_fill[0] != '\0') {
		if (ovl_entrydir(o, ph->ph_fill, &dfd, &flags) == 0) {
			(void)unlinkat(dfd, strrchr(ph->ph_fill, '/') + 1, 0);
			ovl_entrydir_restore(dfd, flags);
			close(dfd);
		}
		pthread_rwlock_wrlock(&o->o_idxlock);
		ovl_map_del(&o->o_map, ph->ph_fill);
		pthread_rwlock_unlock(&o->o_idxlock);
		ph->ph_fill[0] = '\0';
	}
	if (rel == NULL)
		return;
	if (mine)
		(void)unlinkat(o->o_upperfd, rel, (S_ISDIR(st.st_mode) ?
		    AT_REMOVEDIR : 0) | AT_RESOLVE_BENEATH);
	/* Still in the temporaries if it never went into place. */
	(void)unlinkat(ph->ph_tfd, ph->ph_tname, 0);
	(void)unlinkat(ph->ph_tfd, ph->ph_tname, AT_REMOVEDIR);
}

static void
ovl_ph_close(struct ovl_ph *ph)
{

	if (ph->ph_tfd > 0)
		close(ph->ph_tfd);
	ph->ph_tfd = -1;
}

/* Mark (or unmark) a name whose upper node is a pending placeholder. */
static void
ovl_pending(struct dq_overlay *o, const char *vpath, bool on)
{
	struct ovl_entry *e;

	pthread_rwlock_wrlock(&o->o_idxlock);
	if (on) {
		if ((e = ovl_map_add(&o->o_map, vpath)) != NULL) {
			e->e_pending++;
			e->e_flags |= OVL_E_PENDING;
		}
	} else if ((e = ovl_map_get(&o->o_map, vpath)) != NULL) {
		if (--e->e_pending == 0)
			e->e_flags &= ~OVL_E_PENDING;
		ovl_map_gc(&o->o_map, vpath);
	}
	pthread_rwlock_unlock(&o->o_idxlock);
}

/*
 * The upper directory of a view path, opened one component at a time,
 * none followed if it is a link: it stays beneath upper as an
 * O_RESOLVE_BENEATH walk would, but the descriptor does not carry
 * FD_RESOLVE_BENEATH, under which rename(2) of a directory is
 * ENOTCAPABLE (kern_renameat): the actor and the copy-ups rename
 * directories relative to these.
 */
int
ovl_upper_dir(struct dq_overlay *o, const char *vpath, int *dfdp)
{
	char name[NAME_MAX + 1];
	const char *s, *t;
	int fd, nfd;

	fd = openat(o->o_upperfd, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	for (s = vpath; fd >= 0 && *s != '\0'; s = t) {
		while (*s == '/')
			s++;
		if (*s == '\0')
			break;
		t = strchrnul(s, '/');
		if ((size_t)(t - s) > NAME_MAX) {
			close(fd);
			return (ENAMETOOLONG);
		}
		memcpy(name, s, t - s);
		name[t - s] = '\0';
		nfd = openat(fd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW |
		    O_CLOEXEC);
		close(fd);
		fd = nfd;
	}
	*dfdp = fd;
	return (fd < 0 ? errno : 0);
}

/* The upper parent directory of vpath, opened for the actor. */
static int
ovl_upper_dirfd(struct dq_overlay *o, const char *vpath, int *dfdp)
{
	char pv[PATH_MAX];

	ovl_parent(vpath, pv, sizeof(pv));
	return (ovl_upper_dir(o, pv, dfdp));
}

/* The notes of a namespace change on both parents' live objects. */
static void
ovl_notes(struct dq_overlay *o, uint32_t op, const char *pv, const char *pv2,
    bool dir)
{
	uint32_t note;

	note = NOTE_WRITE;
	if (dir)
		note |= NOTE_LINK;
	if (op == DQ_ROP_RENAME && pv2 != NULL && strcmp(pv, pv2) != 0)
		note |= NOTE_EXTEND;
	ovl_refresh_dir(o, pv, note);
	if (pv2 != NULL && strcmp(pv, pv2) != 0)
		ovl_refresh_dir(o, pv2, note);
}

/*
 * The creating operations (mkdir, mknod, mkfifo, symlink): in upper by
 * the actor.  They make no index state (upper holds them), so no record.
 */
static int
ovl_create(struct ovl_ctx *c, const char *vpath, const char *target)
{
	struct dq_overlay *o = c->c_o;
	const struct dq_resolve_body *rb = c->c_rb;
	struct dq_overlay_mut m;
	struct ovl_dirlock *dl;
	struct ovl_node n;
	char pv[PATH_MAX];
	int dfd, error;

	ovl_parent(vpath, pv, sizeof(pv));
	if (strcmp(pv, "/proc") == 0)
		return (ovl_errno(c, ENOENT));	/* D24 */
	if ((o->o_flags & DQ_OVERLAY_F_READONLY) != 0)
		return (ovl_errno(c, EROFS));
	error = ovl_copyup_parents(o, vpath);
	if (error != 0)
		return (ovl_copyup_errno(c, error));
	/*
	 * An observation point (tests): the mutation is past the fill check
	 * at the event's start and about to wait for its locks.  Gated as
	 * every crash point is (ovl_crashpoint: nothing without a hook), so
	 * it costs one pointer test and changes nothing.
	 */
	ovl_crashpoint(o, DQ_OVERLAY_CP_MUT_LOCKWAIT);
	pthread_rwlock_rdlock(&o->o_renamelock);
	dl = ovl_dirlock_take(o, pv);
	error = dl == NULL ? ENOMEM : ovl_node_get(o, vpath, &n);
	/* A rename's fill on the name: again, to be held (H1). */
	if (error == 0 && ovl_rfill_held(o, vpath, NULL, false))
		error = EAGAIN;
	if (error == 0 && n.n_exists)
		error = EEXIST;
	if (error == 0)
		error = ovl_upper_dirfd(o, vpath, &dfd);
	if (error == 0) {
		memset(&m, 0, sizeof(m));
		m.m_op = rb->drs_op;
		m.m_dfd = dfd;
		m.m_dpath = ovl_urel(pv);
		m.m_dfd2 = m.m_fd = -1;
		m.m_name = ovl_base(vpath);
		m.m_mode = rb->drs_cmode;
		if (rb->drs_op == DQ_ROP_MKNOD)
			m.m_mode |= rb->drs_mode & S_IFMT;
		m.m_dev = (dev_t)rb->drs_dev;
		m.m_target = target;
		error = ovl_act(o, &m);
		if (error == 0 && fsync(dfd) != 0)
			error = errno;
		close(dfd);
	}
	ovl_dirlock_drop(o, dl);
	pthread_rwlock_unlock(&o->o_renamelock);
	if (error == EAGAIN)
		return (ovl_resolve_event(o, c->c_ev));
	if (error == 0) {
		ovl_notes(o, rb->drs_op, pv, NULL, rb->drs_op == DQ_ROP_MKDIR);
		return (dq_reply_resolve_ok(o->o_q, c->c_ev->de_id));
	}
	return (ovl_errno(c, error));
}

/* unlink(2) and rmdir(2) (5.3.4). */
static int
ovl_remove(struct ovl_ctx *c, const char *vpath)
{
	struct dq_overlay *o = c->c_o;
	const struct dq_resolve_body *rb = c->c_rb;
	struct dq_overlay_mut m;
	struct ovl_intent in;
	struct ovl_dirlocks ls;
	struct ovl_node n;
	struct ovl_ph ph;
	char pv[PATH_MAX];
	int dfd, error;
	bool empty, dir, haveintent;

	if ((o->o_flags & DQ_OVERLAY_F_READONLY) != 0)
		return (ovl_errno(c, EROFS));
	if (strcmp(vpath, "/") == 0)
		return (ovl_errno(c, rb->drs_op == DQ_ROP_RMDIR ? EBUSY :
		    EPERM));
	error = ovl_copyup_parents(o, vpath);
	if (error != 0)
		return (ovl_copyup_errno(c, error));
	ovl_parent(vpath, pv, sizeof(pv));
	memset(&ph, 0, sizeof(ph));
	ph.ph_tfd = -1;
	memset(&in, 0, sizeof(in));
	haveintent = false;
	dfd = -1;
	/* A directory's own lock too: a filler may go into it (L3). */
	memset(&n, 0, sizeof(n));
	dir = ovl_node_get(o, vpath, &n) == 0 && n.n_exists &&
	    ovl_node_type(&n) == S_IFDIR;
	/*
	 * An observation point (tests): the mutation is past the fill check
	 * at the event's start and about to wait for its locks.  Gated as
	 * every crash point is (ovl_crashpoint: nothing without a hook), so
	 * it costs one pointer test and changes nothing.
	 */
	ovl_crashpoint(o, DQ_OVERLAY_CP_MUT_LOCKWAIT);
	pthread_rwlock_rdlock(&o->o_renamelock);
	error = ovl_dirlocks_take(o, &ls, pv, dir ? vpath : NULL, NULL);
	memset(&n, 0, sizeof(n));
	/*
	 * A rename's fill on the name, or (rmdir) below it: again, to be
	 * held (H1).
	 */
	if (error == 0 && ovl_rfill_held(o, vpath, NULL, dir))
		error = EAGAIN;
	if (error == 0)
		error = ovl_node_get(o, vpath, &n);
	if (error == 0 && !n.n_exists)
		error = ENOENT;
	dir = error == 0 && ovl_node_type(&n) == S_IFDIR;
	if (dir && !ovl_dirlocks_held(&ls, vpath))
		error = EAGAIN;		/* became a directory: again */
	if (error == 0 && dir && n.n_ldir) {
		struct ovl_node pn;

		/* A host mount point: rmdir(2) of a mounted-on directory. */
		error = ovl_node_get(o, pv, &pn);
		if (error == 0 && pn.n_hostdev != n.n_hostdev)
			error = EBUSY;
	}
	empty = true;
	if (error == 0 && dir)
		error = ovl_dir_empty(o, vpath, &n, &empty);
	if (error == 0)
		error = ovl_upper_dirfd(o, vpath, &dfd);
	if (error == 0 && !n.n_upper) {
		/* A lower-only name: its placeholder, in the temporaries. */
		error = ovl_ph_make(o, &ph, vpath, &n);
		if (error == 0) {
			in.i_ph[0] = ph.ph_path;
			in.i_phtmp[0] = ph.ph_tname;
			in.i_phkind[0] = ph.ph_st.st_mode & S_IFMT;
			in.i_phdev[0] = ph.ph_st.st_dev;
			in.i_phino[0] = ph.ph_st.st_ino;
		}
	} else if (error == 0) {
		/* The upper node itself; its lower part, if merged. */
		in.i_phdev[0] = n.n_ust.st_dev;
		in.i_phino[0] = n.n_ust.st_ino;
		if (dir && !empty)
			in.i_pflags = ovl_noentry_flags(o, vpath);
	}
	if (error == 0 && dir && !empty) {
		/* What the merge lists and upper may not hold: a filler. */
		ovl_fill_name(&ph, vpath);
		in.i_fill = ph.ph_fill;
	}
	if (error == 0) {
		in.i_type = OVL_R_MUT_INTENT;
		in.i_op = rb->drs_op;
		in.i_path = __DECONST(char *, vpath);
		if (n.n_lname) {
			in.i_flags |= OVL_I_LOWER;
			ovl_base_from_stat(&in.i_base, &n.n_lst);
		}
		if (dir)
			in.i_flags |= OVL_I_DIR;
		error = ovl_rec_intent(o, &in);
		haveintent = error == 0;
	}
	/* Nothing is placed in upper before its intent is durable (H3). */
	if (error == 0)
		ovl_crashpoint(o, DQ_OVERLAY_CP_MUT_INTENT);
	if (error == 0 && !n.n_upper) {
		ovl_pending(o, vpath, true);
		error = ovl_ph_place(o, &ph, dfd, ovl_base(vpath), &n);
	} else if (error == 0 && ph.ph_fill[0] != '\0')
		error = ovl_fill_make(o, &ph);
	if (error == 0)
		ovl_crashpoint(o, DQ_OVERLAY_CP_MUT_PLACED);
	if (error == 0) {
		memset(&m, 0, sizeof(m));
		m.m_op = rb->drs_op;
		m.m_dfd = dfd;
		m.m_dpath = ovl_urel(pv);
		m.m_dfd2 = m.m_fd = -1;
		m.m_name = ovl_base(vpath);
		if (!n.n_upper) {
			m.m_placeholders[0].p_type = ph.ph_st.st_mode & S_IFMT;
			m.m_placeholders[0].p_dev = ph.ph_st.st_dev;
			m.m_placeholders[0].p_ino = ph.ph_st.st_ino;
		}
		error = ovl_act(o, &m);
		if (error == 0) {
			ovl_crashpoint(o, DQ_OVERLAY_CP_MUT_ACTED);
			if (fsync(dfd) != 0)
				error = errno;
		}
	}
	if (error == 0 && haveintent)
		error = ovl_rec_mut_commit(o, &in);
	if (error == 0) {
		pthread_rwlock_wrlock(&o->o_idxlock);
		ovl_apply_commit(o, &in);
		pthread_rwlock_unlock(&o->o_idxlock);
		if (ph.ph_fill[0] != '\0') {
			pthread_rwlock_wrlock(&o->o_idxlock);
			ovl_map_del(&o->o_map, ph.ph_fill);
			pthread_rwlock_unlock(&o->o_idxlock);
		}
	} else {
		ovl_ph_undo(o, &ph);
		if (haveintent)
			(void)ovl_rec_abort(o, &in);
	}
	if (!n.n_upper && haveintent)
		ovl_pending(o, vpath, false);
	ovl_ph_close(&ph);
	if (dfd >= 0)
		close(dfd);
	ovl_dirlocks_drop(o, &ls);
	pthread_rwlock_unlock(&o->o_renamelock);
	if (error == EAGAIN)
		return (ovl_resolve_event(o, c->c_ev));
	if (error != 0)
		return (ovl_errno(c, error));
	ovl_notes(o, rb->drs_op, pv, NULL, dir);
	return (dq_reply_resolve_ok(o->o_q, c->c_ev->de_id));
}

/*
 * rename(2) and link(2) (5.3.4): sources with a lower part are copied up
 * first (a file in full, on a copy thread; a directory by redirect:
 * metadata only, rev 3 D1), lower-only targets get placeholders, and the
 * actor's single renameat(2) or linkat(2) is the commit point (R5-M4).
 */
static int ovl_upper_remove_id(struct dq_overlay *, const char *,
    uint64_t, uint64_t);

/*
 * A lower non-directory renamed onto a name with no upper node
 * (5.3.4, CF1 review 1 M2; design "CF2b implementation", the M2 order).
 * The kernel's verdict comes first, on a placeholder, and the content
 * only after it:
 *
 *  1. parents copied up (metadata); the rename lock (shared) and both
 *     parents' locks;
 *  2. a placeholder of the source (its type, owner, mode, flags; empty),
 *     and of a lower-only target, in the temporaries; the intent
 *     MUT_INTENT{RENAME_FILL} records both and the source's base;
 *  3. the fill job is registered in the pool's job map under both names
 *     (ovl_rfill_register; not runnable yet), so from here on every event
 *     on them is held, and a mutation that takes one of these locks after
 *     this one finds it (ovl_rfill_held: review 1, H1); both names are
 *     marked pending (the view shows them as before), the placeholders
 *     placed, and the actor's renameat(2) of the source placeholder onto
 *     the target is the verdict.  Refused: the placeholders go, MUT_ABORT,
 *     the job is cancelled (its held events resolved again), the kernel's
 *     errno; nothing was copied;
 *  4. allowed: the renamed placeholder is removed (by identity: it served
 *     the verdict only, so no process can open it while the fill runs),
 *     the job made runnable and the locks dropped; a copy thread fills the
 *     target from the lower source (ovl_rfill_run), records OVL_R_FILL
 *     with the copy's base and hash, renames the copy into place, commits
 *     as a rename and answers the rename.
 *
 * With trial (O-2, a rename across host mounts), step 4 instead aborts and
 * answers EXDEV: the lookup's refusals (the sticky rule, search, write on
 * the target directory) come before EXDEV, as on FreeBSD.  The trial's
 * placeholder carries none of the source's immutable, append-only or
 * no-unlink flags: FreeBSD checks those in VOP_RENAME, after EXDEV (review
 * 1, L2).  Only a target with no upper node takes this path, so undoing
 * the rename (a crash before the fill commits, a failed fill, a trial)
 * needs nothing but the placeholder's removal; a target with an upper
 * node keeps the copy-first order (the rename replaces it).
 */
static int
ovl_rename_lower(struct ovl_ctx *c, const char *src, const char *dst,
    bool trial) __no_lock_analysis
{
	struct dq_overlay *o = c->c_o;
	const struct dq_resolve_body *rb = c->c_rb;
	struct dq_overlay_mut m;
	struct ovl_dirlocks ls;
	struct ovl_node sn, dn;
	struct ovl_ph ps, pt;
	struct ovl_fill *f;
	struct ovl_job *j;
	char spv[PATH_MAX], dpv[PATH_MAX];
	int dfd, dfd2, error;
	bool haveintent, pending, renamed;

	ovl_parent(src, spv, sizeof(spv));
	ovl_parent(dst, dpv, sizeof(dpv));
	error = ovl_copyup_parents(o, src);
	if (error == 0)
		error = ovl_copyup_parents(o, dst);
	if (error != 0)
		return (ovl_copyup_errno(c, error));
	if ((f = calloc(1, sizeof(*f))) == NULL)
		return (ovl_errno(c, ENOMEM));
	/*
	 * An observation point (tests): the mutation is past the fill check
	 * at the event's start and about to wait for its locks.  Gated as
	 * every crash point is (ovl_crashpoint: nothing without a hook), so
	 * it costs one pointer test and changes nothing.
	 */
	ovl_crashpoint(o, DQ_OVERLAY_CP_MUT_LOCKWAIT);
	pthread_rwlock_rdlock(&o->o_renamelock);
	error = ovl_dirlocks_take(o, &ls, spv, dpv, NULL);
	memset(&ps, 0, sizeof(ps));
	memset(&pt, 0, sizeof(pt));
	ps.ph_tfd = pt.ph_tfd = -1;
	dfd = dfd2 = -1;
	j = NULL;
	haveintent = pending = renamed = false;
	/* Another rename's fill on these names: resolve again, held (H1). */
	if (error == 0 && ovl_rfill_held(o, src, dst, false))
		error = EAGAIN;
	/* Again under the locks: the state the actor will act on. */
	if (error == 0 && (error = ovl_node_get(o, src, &sn)) == 0 &&
	    !sn.n_exists)
		error = ENOENT;
	if (error == 0)
		error = ovl_node_get(o, dst, &dn);
	if (error == 0 && (sn.n_upper || ovl_node_type(&sn) == S_IFDIR ||
	    (dn.n_exists && dn.n_upper)))
		error = EAGAIN;		/* raced: resolve again */
	if (error == 0 && trial)
		/*
		 * The flags FreeBSD checks in VOP_RENAME, after EXDEV, are not
		 * the trial's (L2): only the lookup's refusals come first.
		 */
		sn.n_lst.st_flags &= ~(SF_IMMUTABLE | UF_IMMUTABLE |
		    SF_APPEND | UF_APPEND | SF_NOUNLINK | UF_NOUNLINK);
	if (error == 0)
		error = ovl_upper_dirfd(o, src, &dfd);
	if (error == 0)
		error = ovl_upper_dirfd(o, dst, &dfd2);
	if (error == 0)
		error = ovl_ph_make(o, &ps, src, &sn);
	if (error == 0 && dn.n_exists)
		error = ovl_ph_make(o, &pt, dst, &dn);
	if (error == 0) {
		f->f_in.i_type = OVL_R_MUT_INTENT;
		f->f_in.i_op = OVL_OP_RENAME_FILL;
		f->f_in.i_flags = OVL_I_LOWER | (dn.n_exists ? OVL_I_LOWER2 :
		    0) | (trial ? OVL_I_TRIAL : 0);
		f->f_in.i_path = strdup(src);
		f->f_in.i_path2 = strdup(dst);
		if (f->f_in.i_path == NULL || f->f_in.i_path2 == NULL)
			error = ENOMEM;
		ovl_base_from_stat(&f->f_in.i_base, &sn.n_lst);
		if (dn.n_exists)
			ovl_base_from_stat(&f->f_in.i_base2, &dn.n_lst);
		f->f_in.i_udev = (uint64_t)ps.ph_st.st_dev;
		f->f_in.i_uino = (uint64_t)ps.ph_st.st_ino;
		f->f_in.i_ph[0] = ps.ph_path;
		f->f_in.i_phtmp[0] = ps.ph_tname;
		f->f_in.i_phkind[0] = ps.ph_st.st_mode & S_IFMT;
		f->f_in.i_phdev[0] = (uint64_t)ps.ph_st.st_dev;
		f->f_in.i_phino[0] = (uint64_t)ps.ph_st.st_ino;
		if (dn.n_exists) {
			f->f_in.i_ph[1] = pt.ph_path;
			f->f_in.i_phtmp[1] = pt.ph_tname;
			f->f_in.i_phkind[1] = pt.ph_st.st_mode & S_IFMT;
			f->f_in.i_phdev[1] = (uint64_t)pt.ph_st.st_dev;
			f->f_in.i_phino[1] = (uint64_t)pt.ph_st.st_ino;
		}
	}
	if (error == 0) {
		error = ovl_rec_intent(o, &f->f_in);
		haveintent = error == 0;
	}
	/* The placeholders' names stay the ph buffers'; f owns its paths. */
	f->f_in.i_ph[0] = f->f_in.i_ph[1] = NULL;
	f->f_in.i_phtmp[0] = f->f_in.i_phtmp[1] = NULL;
	if (error == 0)
		ovl_crashpoint(o, DQ_OVERLAY_CP_MUT_INTENT);
	if (error == 0) {
		strlcpy(f->f_lrel, sn.n_lrel, sizeof(f->f_lrel));
		f->f_lst = sn.n_lst;
		if ((f->f_ev = malloc(c->c_ev->de_size)) == NULL)
			error = ENOMEM;
		else
			memcpy(f->f_ev, c->c_ev, c->c_ev->de_size);
	}
	if (error == 0 && (j = ovl_rfill_register(o, f)) == NULL)
		error = ENOMEM;
	if (error == 0) {
		ovl_pending(o, src, true);
		ovl_pending(o, dst, true);
		pending = true;
		error = ovl_ph_place(o, &ps, dfd, ovl_base(src), &sn);
	}
	if (error == 0 && dn.n_exists)
		error = ovl_ph_place(o, &pt, dfd2, ovl_base(dst), &dn);
	if (error == 0)
		ovl_crashpoint(o, DQ_OVERLAY_CP_MUT_PLACED);
	if (error == 0) {
		memset(&m, 0, sizeof(m));
		m.m_op = DQ_ROP_RENAME;
		m.m_flags = rb->drs_mode;
		m.m_dfd = dfd;
		m.m_dfd2 = dfd2;
		m.m_dpath = ovl_urel(spv);
		m.m_dpath2 = ovl_urel(dpv);
		m.m_fd = -1;
		m.m_name = ovl_base(src);
		m.m_name2 = ovl_base(dst);
		m.m_placeholders[0].p_type = ps.ph_st.st_mode & S_IFMT;
		m.m_placeholders[0].p_dev = ps.ph_st.st_dev;
		m.m_placeholders[0].p_ino = ps.ph_st.st_ino;
		if (dn.n_exists) {
			m.m_placeholders[1].p_type = pt.ph_st.st_mode & S_IFMT;
			m.m_placeholders[1].p_dev = pt.ph_st.st_dev;
			m.m_placeholders[1].p_ino = pt.ph_st.st_ino;
		}
		error = ovl_act(o, &m);
		renamed = error == 0;
		if (renamed && (fsync(dfd) != 0 || fsync(dfd2) != 0))
			error = errno;
	}
	if (renamed)
		ovl_crashpoint(o, DQ_OVERLAY_CP_FILL_RENAMED);
	/*
	 * The renamed placeholder served the verdict only: it goes now, by
	 * identity, so nothing can open or write it while the fill runs.
	 */
	if (renamed) {
		int rerr;

		rerr = ovl_upper_remove_id(o, dst, (uint64_t)ps.ph_st.st_dev,
		    (uint64_t)ps.ph_st.st_ino);
		if (rerr != 0 && error == 0)
			error = rerr;
		if (rerr == 0 && fsync(dfd2) != 0 && error == 0)
			error = errno;
	}
	if (error == 0 && trial)
		error = EXDEV;		/* O-2: allowed, but across mounts */
	if (error == 0 && (error = ovl_rfill_queue(o, j)) == 0) {
		ovl_ph_close(&ps);
		ovl_ph_close(&pt);
		close(dfd);
		close(dfd2);
		ovl_dirlocks_drop(o, &ls);
		pthread_rwlock_unlock(&o->o_renamelock);
		return (0);
	}
	/*
	 * Refused, failed, or a trial: as before the rename.  A renamed
	 * placeholder still at the target (its removal above failed) is
	 * removed again; if it stays, the intent is left unaborted and the
	 * names pending, so the view never shows it and recovery removes it
	 * by identity, and the session ends (review 1 round 2, L2).
	 */
	if (renamed) {
		int rerr;

		rerr = ovl_upper_remove_id(o, dst, (uint64_t)ps.ph_st.st_dev,
		    (uint64_t)ps.ph_st.st_ino);
		if (rerr != 0 && rerr != ENOENT && rerr != ESTALE) {
			/* dq_serve_overlay() then returns ECANCELED. */
			atomic_store(&o->o_ended, true);
			haveintent = pending = false;	/* recovery's */
			error = EIO;
		}
	}
	ovl_ph_undo(o, &ps);
	ovl_ph_undo(o, &pt);
	if (haveintent)
		(void)ovl_rec_abort(o, &f->f_in);
	if (pending) {
		ovl_pending(o, src, false);
		ovl_pending(o, dst, false);
	}
	ovl_ph_close(&ps);
	ovl_ph_close(&pt);
	if (dfd >= 0)
		close(dfd);
	if (dfd2 >= 0)
		close(dfd2);
	ovl_dirlocks_drop(o, &ls);
	pthread_rwlock_unlock(&o->o_renamelock);
	if (j != NULL)
		ovl_rfill_cancel(o, j);	/* its held events, again */
	ovl_rfill_free(f);
	if (error == EAGAIN)
		return (ovl_resolve_event(o, c->c_ev));
	return (ovl_errno(c, error));
}

void
ovl_rfill_free(struct ovl_fill *f)
{

	if (f == NULL)
		return;
	free(f->f_in.i_path);
	free(f->f_in.i_path2);
	free(f->f_in.i_ctmp);
	free(f->f_ev);
	free(f);
}

/* A node of this identity at vpath in upper goes, flags first. */
static int
ovl_upper_remove_id(struct dq_overlay *o, const char *vpath, uint64_t dev,
    uint64_t ino)
{
	struct stat st;
	const char *rel = ovl_urel(vpath);

	if (fstatat(o->o_upperfd, rel, &st, AT_SYMLINK_NOFOLLOW |
	    AT_RESOLVE_BENEATH) != 0)
		return (errno);
	if ((uint64_t)st.st_dev != dev || (uint64_t)st.st_ino != ino)
		return (ESTALE);
	(void)chflagsat(o->o_upperfd, rel, 0, AT_SYMLINK_NOFOLLOW |
	    AT_RESOLVE_BENEATH);
	return (unlinkat(o->o_upperfd, rel, (S_ISDIR(st.st_mode) ?
	    AT_REMOVEDIR : 0) | AT_RESOLVE_BENEATH) == 0 ? 0 : errno);
}

/*
 * The fill (step 4 of ovl_rename_lower), on a copy thread: the lower
 * source copied complete into the temporaries and recorded (OVL_R_FILL,
 * with the copy's base and hash: M1), then, under the rename lock and the
 * target parent's lock, renamed into place, its times and flags set, the
 * rename committed and answered.  A node at the target is replaced, as
 * rename(2) replaces it: only a creation whose event passed the fill
 * check before the job was registered can be there (the job holds every
 * later event on the name; the creation paths check again just before
 * their REAL reply), which is the serial "create, then rename".
 * On a failure a placed copy goes (by identity), the rename is aborted,
 * and the copy's errno answered through rename(2)'s set: the view is as
 * before the rename.
 */
void
ovl_rfill_run(struct dq_overlay *o, struct ovl_fill *f) __no_lock_analysis
{
	struct ovl_intent *in = &f->f_in;
	const struct dq_event *ev = f->f_ev;
	const struct dq_resolve_body *rb;
	struct ovl_dirlock *dl;
	struct ovl_base b;
	struct stat lst, tst;
	struct timespec ts[2];
	char tname[40], spv[PATH_MAX], dpv[PATH_MAX];
	const char *name;
	int dfd, error, lfd, tfd, ufd;
	bool placed;

	ovl_parent(in->i_path, spv, sizeof(spv));
	ovl_parent(in->i_path2, dpv, sizeof(dpv));
	name = ovl_base(in->i_path2);
	lst = f->f_lst;
	lfd = ufd = dfd = -1;
	placed = false;
	tname[0] = '\0';
	tfd = openat(o->o_upperfd, OVL_TMPDIR, O_RDONLY | O_DIRECTORY |
	    O_NOFOLLOW | O_CLOEXEC);
	error = tfd < 0 ? errno : 0;
	if (error == 0)
		error = ovl_copy_make(o, f->f_lrel, in->i_path2, tfd, tname,
		    sizeof(tname), &lst, &tst, &b, &lfd, &ufd);
	if (error == 0) {
		/* The base is the source's as the copy found it. */
		in->i_base = b;
		in->i_fdev = (uint64_t)tst.st_dev;
		in->i_fino = (uint64_t)tst.st_ino;
		if ((in->i_ctmp = strdup(tname)) == NULL)
			error = ENOMEM;
	}
	if (error == 0)
		error = ovl_rec_fill(o, in);
	if (error == 0) {
		in->i_filled = true;
		ovl_crashpoint(o, DQ_OVERLAY_CP_FILL_COPIED);
	}
	pthread_rwlock_rdlock(&o->o_renamelock);
	dl = ovl_dirlock_take(o, dpv);
	if (error == 0 && dl == NULL)
		error = ENOMEM;
	if (error == 0)
		error = ovl_upper_dir(o, dpv, &dfd);
	if (error == 0 && renameat(tfd, tname, dfd, name) != 0)
		error = errno;
	placed = error == 0;
	if (placed) {
		ovl_crashpoint(o, DQ_OVERLAY_CP_FILL_PLACED);
		ts[0] = lst.st_atim;
		ts[1] = lst.st_mtim;
		if (utimensat(dfd, name, ts, AT_SYMLINK_NOFOLLOW) != 0 ||
		    (lst.st_flags != 0 && chflagsat(dfd, name, lst.st_flags,
		    AT_SYMLINK_NOFOLLOW) != 0)) {
			error = EIO;
			(void)ovl_rec_notice(o, DQ_OVERLAY_N_UNREPRESENTABLE,
			    in->i_path2);
		}
		if (error == 0 && fsync(dfd) != 0)
			error = errno;
	}
	if (error == 0)
		error = ovl_rec_mut_commit(o, in);
	if (error == 0) {
		pthread_rwlock_wrlock(&o->o_idxlock);
		ovl_apply_commit(o, in);
		pthread_rwlock_unlock(&o->o_idxlock);
	} else {
		/* As before the rename: a copy of ours placed goes. */
		if (placed)
			(void)ovl_upper_remove_id(o, in->i_path2, in->i_fdev,
			    in->i_fino);
		(void)ovl_rec_abort(o, in);
	}
	ovl_pending(o, in->i_path, false);
	ovl_pending(o, in->i_path2, false);
	if (dl != NULL)
		ovl_dirlock_drop(o, dl);
	pthread_rwlock_unlock(&o->o_renamelock);
	if (!placed && tname[0] != '\0')
		(void)unlinkat(tfd, tname, 0);
	if (dfd >= 0)
		close(dfd);
	if (ufd >= 0)
		close(ufd);
	if (lfd >= 0)
		close(lfd);
	if (tfd >= 0)
		close(tfd);
	/* The rename's own answer; ESRCH (the requester left) is normal. */
	if (error == 0) {
		ovl_notes(o, DQ_ROP_RENAME, spv, dpv, false);
		(void)dq_reply_resolve_ok(o->o_q, ev->de_id);
	} else if (dq_event_resolve(ev, &rb, NULL, NULL, NULL, NULL) == 0)
		(void)dq_reply_resolve_errno(o->o_q, ev->de_id,
		    dq_resolve_errno_allowed_ev(rb, error) ? error : EIO);
}

static int
ovl_rename(struct ovl_ctx *c, const char *src, const char *dst)
    __no_lock_analysis
{
	struct dq_overlay *o = c->c_o;
	const struct dq_resolve_body *rb = c->c_rb;
	struct dq_overlay_mut m;
	struct ovl_intent in;
	struct ovl_dirlocks ls;
	struct ovl_node sn, dn, dpn;
	struct ovl_ph ph;
	struct stat ust;
	char spv[PATH_MAX], dpv[PATH_MAX], origin[PATH_MAX];
	int dfd, dfd2, error;
	bool link_, sdir, redirect, excl, haveintent, madecopy, pending, m2;

	link_ = rb->drs_op == DQ_ROP_LINK;
	if ((o->o_flags & DQ_OVERLAY_F_READONLY) != 0)
		return (ovl_errno(c, EROFS));
	error = ovl_node_get(o, src, &sn);
	if (error != 0)
		return (ovl_errno(c, error));
	if (!sn.n_exists)
		return (ovl_errno(c, ENOENT));
	sdir = ovl_node_type(&sn) == S_IFDIR;
	if (link_ && sdir)
		return (ovl_errno(c, EPERM));
	ovl_parent(src, spv, sizeof(spv));
	ovl_parent(dst, dpv, sizeof(dpv));
	if (strcmp(dpv, "/proc") == 0)
		return (ovl_errno(c, ENOENT));	/* D24 */
	if ((error = ovl_node_get(o, dst, &dn)) != 0 ||
	    (error = ovl_node_get(o, dpv, &dpn)) != 0)
		return (ovl_errno(c, error));
	if (link_ && dn.n_exists)
		return (ovl_errno(c, EEXIST));
	if (strcmp(src, dst) == 0 || (dn.n_exists &&
	    ovl_node_st(&dn)->st_dev == ovl_node_st(&sn)->st_dev &&
	    ovl_node_st(&dn)->st_ino == ovl_node_st(&sn)->st_ino))
		/* The same file: rename(2) does nothing; link(2) EEXIST. */
		return (link_ ? ovl_errno(c, EEXIST) :
		    dq_reply_resolve_ok(o->o_q, c->c_ev->de_id));
	/*
	 * A lower non-directory onto a name with no upper node: the kernel's
	 * verdict on a placeholder first, the content after (M2); across
	 * real mounts (D2) that verdict, then EXDEV (O-2).  Sockets and
	 * devices are never copied (EPERM, as before).
	 */
	m2 = !link_ && !sdir && !sn.n_upper && !(dn.n_exists && dn.n_upper) &&
	    !S_ISSOCK(sn.n_lst.st_mode) && !S_ISCHR(sn.n_lst.st_mode) &&
	    !S_ISBLK(sn.n_lst.st_mode);
	if (sn.n_hostdev != dpn.n_hostdev)
		return (m2 ? ovl_rename_lower(c, src, dst, true) :
		    ovl_errno(c, EXDEV));
	redirect = !link_ && sdir && sn.n_ldir;
	if (m2)
		return (ovl_rename_lower(c, src, dst, false));
	if (!sdir && !sn.n_upper)
		/* A file in full first, on a copy thread; then again. */
		return (ovl_copy_then(c, src, &sn, 0));
	/* Both parent chains in upper (and a redirect's source, metadata). */
	madecopy = false;
	error = ovl_copyup_parents(o, src);
	if (error == 0)
		error = ovl_copyup_parents(o, dst);
	if (error == 0 && redirect && !sn.n_upper) {
		error = ovl_copyup_node(o, src, false);
		madecopy = error == 0;
	}
	if (error != 0)
		return (ovl_copyup_errno(c, error));

	excl = sdir;	/* a directory's names all move */
	/*
	 * An observation point (tests): the mutation is past the fill check
	 * at the event's start and about to wait for its locks.  Gated as
	 * every crash point is (ovl_crashpoint: nothing without a hook), so
	 * it costs one pointer test and changes nothing.
	 */
	ovl_crashpoint(o, DQ_OVERLAY_CP_MUT_LOCKWAIT);
	if (excl)
		pthread_rwlock_wrlock(&o->o_renamelock);
	else
		pthread_rwlock_rdlock(&o->o_renamelock);
	/* A target directory's own lock too: a filler may go into it (L3). */
	error = ovl_dirlocks_take(o, &ls, spv, dpv, dn.n_exists &&
	    ovl_node_type(&dn) == S_IFDIR ? dst : NULL);
	memset(&ph, 0, sizeof(ph));
	ph.ph_tfd = -1;
	memset(&in, 0, sizeof(in));
	haveintent = pending = false;
	dfd = dfd2 = -1;
	/*
	 * A rename's fill on either name, or (a directory) below the source
	 * or the target: again, to be held (H1).
	 */
	if (error == 0 && ovl_rfill_held(o, src, dst, true))
		error = EAGAIN;
	/* Again under the locks: the state the actor will act on. */
	if (error == 0 && (error = ovl_node_get(o, src, &sn)) == 0 &&
	    !sn.n_exists)
		error = ENOENT;
	if (error == 0 && !sn.n_upper)
		error = EAGAIN;		/* raced: resolve again below */
	if (error == 0)
		error = ovl_node_get(o, dst, &dn);
	if (error == 0 && link_ && dn.n_exists)
		error = EEXIST;
	if (error == 0)
		error = ovl_upper_dirfd(o, src, &dfd);
	if (error == 0)
		error = ovl_upper_dirfd(o, dst, &dfd2);
	if (error == 0 && dn.n_exists && ovl_node_type(&dn) == S_IFDIR &&
	    !ovl_dirlocks_held(&ls, dst))
		error = EAGAIN;		/* became a directory: again */
	if (error == 0 && dn.n_exists && ovl_node_type(&dn) == S_IFDIR &&
	    (!dn.n_upper || dn.n_ldir)) {
		/*
		 * A target directory with a lower part that lists names: a
		 * filler in it, so the kernel answers ENOTEMPTY in its own
		 * order and nothing of the lower part is whited out (H1).
		 * Its upper part may be empty (a creation under it copied it
		 * up with no entries).
		 */
		bool empty = true;

		error = ovl_dir_empty(o, dst, &dn, &empty);
		if (error == 0 && !empty) {
			ovl_fill_name(&ph, dst);
			in.i_fill = ph.ph_fill;
			if (dn.n_upper)
				in.i_pflags = ovl_noentry_flags(o, dst);
		}
	}
	if (error == 0 && dn.n_exists && !dn.n_upper) {
		/* A lower-only target: a placeholder of its type. */
		char fill[PATH_MAX];

		strlcpy(fill, ph.ph_fill, sizeof(fill));
		error = ovl_ph_make(o, &ph, dst, &dn);
		strlcpy(ph.ph_fill, fill, sizeof(ph.ph_fill));
		if (error == 0) {
			in.i_ph[1] = ph.ph_path;
			in.i_phtmp[1] = ph.ph_tname;
			in.i_phkind[1] = ph.ph_st.st_mode & S_IFMT;
			in.i_phdev[1] = ph.ph_st.st_dev;
			in.i_phino[1] = ph.ph_st.st_ino;
			in.i_flags |= OVL_I_LOWER2;
			ovl_base_from_stat(&in.i_base2, &dn.n_lst);
		}
	} else if (error == 0 && dn.n_exists && dn.n_lname) {
		in.i_flags |= OVL_I_LOWER2;
		ovl_base_from_stat(&in.i_base2, &dn.n_lst);
	}
	if (error == 0 && fstatat(o->o_upperfd, ovl_urel(src), &ust,
	    AT_SYMLINK_NOFOLLOW | AT_RESOLVE_BENEATH) != 0)
		error = errno;
	if (error == 0 && !link_) {
		in.i_type = OVL_R_MUT_INTENT;
		in.i_op = redirect ? OVL_OP_REDIRECT : DQ_ROP_RENAME;
		in.i_path = __DECONST(char *, src);
		in.i_path2 = __DECONST(char *, dst);
		in.i_udev = ust.st_dev;
		in.i_uino = ust.st_ino;
		if (sdir)
			in.i_flags |= OVL_I_DIR;
		if (madecopy)
			in.i_flags |= OVL_I_MADECOPY;
		if (sn.n_lname) {
			in.i_flags |= OVL_I_LOWER;
			ovl_base_from_stat(&in.i_base, &sn.n_lst);
		}
		if (redirect) {
			snprintf(origin, sizeof(origin), "/%s", sn.n_lrel);
			in.i_origin = origin;
		}
		error = ovl_rec_intent(o, &in);
		haveintent = error == 0;
		if (error == 0 && redirect)
			ovl_crashpoint(o, DQ_OVERLAY_CP_REDIRECT_COPIED);
	}
	/* Nothing is placed in upper before its intent is durable (H3). */
	if (error == 0 && haveintent)
		ovl_crashpoint(o, DQ_OVERLAY_CP_MUT_INTENT);
	if (error == 0 && in.i_ph[1] != NULL) {
		ovl_pending(o, dst, true);
		pending = true;
		error = ovl_ph_place(o, &ph, dfd2, ovl_base(dst), &dn);
	} else if (error == 0 && ph.ph_fill[0] != '\0')
		error = ovl_fill_make(o, &ph);
	if (error == 0 && haveintent)
		ovl_crashpoint(o, DQ_OVERLAY_CP_MUT_PLACED);
	if (error == 0) {
		memset(&m, 0, sizeof(m));
		m.m_op = rb->drs_op;
		m.m_flags = link_ ? 0 : rb->drs_mode;
		m.m_dfd = dfd;
		m.m_dfd2 = dfd2;
		m.m_dpath = ovl_urel(spv);
		m.m_dpath2 = ovl_urel(dpv);
		m.m_fd = -1;
		m.m_name = ovl_base(src);
		m.m_name2 = ovl_base(dst);
		if (ph.ph_path[0] != '\0') {
			m.m_placeholders[1].p_type = ph.ph_st.st_mode & S_IFMT;
			m.m_placeholders[1].p_dev = ph.ph_st.st_dev;
			m.m_placeholders[1].p_ino = ph.ph_st.st_ino;
		}
		error = ovl_act(o, &m);
		if (error == 0) {
			ovl_crashpoint(o, redirect ?
			    DQ_OVERLAY_CP_REDIRECT_RENAMED :
			    DQ_OVERLAY_CP_MUT_ACTED);
			if (fsync(dfd) != 0 || fsync(dfd2) != 0)
				error = errno;
		}
	}
	if (error == 0 && haveintent)
		error = ovl_rec_mut_commit(o, &in);
	if (error == 0) {
		if (haveintent) {
			pthread_rwlock_wrlock(&o->o_idxlock);
			ovl_apply_commit(o, &in);
			pthread_rwlock_unlock(&o->o_idxlock);
		}
		if (ph.ph_fill[0] != '\0') {
			/* The filler went with the replaced placeholder. */
			pthread_rwlock_wrlock(&o->o_idxlock);
			ovl_map_del(&o->o_map, ph.ph_fill);
			pthread_rwlock_unlock(&o->o_idxlock);
		}
		if (sdir)
			ovl_objs_rename(o, src, dst);
	} else {
		ovl_ph_undo(o, &ph);
		if (madecopy && haveintent) {
			/* Step 1's metadata-only copy goes (R5-M4). */
			(void)chflagsat(o->o_upperfd, ovl_urel(src), 0,
			    AT_SYMLINK_NOFOLLOW | AT_RESOLVE_BENEATH);
			(void)unlinkat(o->o_upperfd, ovl_urel(src),
			    AT_REMOVEDIR | AT_RESOLVE_BENEATH);
		}
		if (haveintent)
			(void)ovl_rec_abort(o, &in);
	}
	if (pending)
		ovl_pending(o, dst, false);
	ovl_ph_close(&ph);
	if (dfd >= 0)
		close(dfd);
	if (dfd2 >= 0)
		close(dfd2);
	ovl_dirlocks_drop(o, &ls);
	pthread_rwlock_unlock(&o->o_renamelock);
	if (error == EAGAIN)
		return (ovl_resolve_event(o, c->c_ev));
	if (error != 0)
		return (ovl_errno(c, error));
	ovl_notes(o, rb->drs_op, spv, dpv, sdir);
	return (dq_reply_resolve_ok(o->o_q, c->c_ev->de_id));
}

/*
 * Attribute changes of a directory (by path, or through a served
 * descriptor ob): copy it up, the actor applies them.  The rename lock
 * (shared) and the locks of the directory's parent and of the directory
 * itself are held across the resolve and the actor's call (M6): a
 * directory rename (exclusive) cannot move the name meanwhile, an
 * object's path is read under them (renames keep it current), and a
 * copy-up's rename into the directory, which clears and restores its
 * flags, cannot interleave with a change of them.
 */
static int
ovl_dir_setattr(struct dq_overlay *o, const char *path, struct ovl_obj *ob,
    const struct dq_setattr_body *sb) __no_lock_analysis
{
	struct dq_overlay_mut m;
	struct ovl_dirlock *dl, *dl2;
	struct ovl_node n;
	char vpath[PATH_MAX], pv[PATH_MAX];
	int dfd, error;

	if ((o->o_flags & DQ_OVERLAY_F_READONLY) != 0)
		return (EROFS);
	if ((sb->dsa_mask & DQ_SETATTR_SIZE) != 0)
		return (EISDIR);
	for (;;) {
		if (ob != NULL) {
			pthread_mutex_lock(&o->o_objlock);
			strlcpy(vpath, ob->ob_path, sizeof(vpath));
			pthread_mutex_unlock(&o->o_objlock);
		} else
			strlcpy(vpath, path, sizeof(vpath));
		/* EAGAIN: a change of the view under the copy; again. */
		if ((error = ovl_copyup_dir(o, vpath)) != EAGAIN)
			break;
	}
	if (error != 0)
		return (error);
	pthread_rwlock_rdlock(&o->o_renamelock);
	if (ob != NULL) {
		pthread_mutex_lock(&o->o_objlock);
		strlcpy(vpath, ob->ob_path, sizeof(vpath));
		pthread_mutex_unlock(&o->o_objlock);
	}
	ovl_parent(vpath, pv, sizeof(pv));
	if (strcmp(vpath, "/") == 0) {
		dl = ovl_dirlock_take(o, "/");
		dl2 = NULL;
	} else
		ovl_dirlock_take2(o, pv, vpath, &dl, &dl2);
	error = dl == NULL || (strcmp(vpath, "/") != 0 && dl2 == NULL) ?
	    ENOMEM : ovl_node_get(o, vpath, &n);
	if (error == 0 && (!n.n_exists || ovl_node_type(&n) != S_IFDIR))
		error = ENOENT;		/* removed meanwhile */
	else if (error == 0 && !n.n_upper && strcmp(vpath, "/") != 0)
		error = EIO;		/* its copy undone meanwhile */
	memset(&m, 0, sizeof(m));
	m.m_op = DQ_ROP_SETATTR;
	m.m_dfd2 = m.m_fd = -1;
	m.m_setattr = *sb;
	if (error == 0 && strcmp(vpath, "/") == 0) {
		m.m_dfd = o->o_upperfd;
		m.m_dpath = ".";
		m.m_name = ".";
		error = ovl_act(o, &m);
	} else if (error == 0) {
		error = ovl_upper_dirfd(o, vpath, &dfd);
		if (error == 0) {
			m.m_dfd = dfd;
			m.m_dpath = ovl_urel(pv);
			m.m_name = ovl_base(vpath);
			error = ovl_act(o, &m);
			close(dfd);
		}
	}
	ovl_dirlock_drop2(o, dl, dl2);
	pthread_rwlock_unlock(&o->o_renamelock);
	if (error == 0)
		ovl_refresh_dir(o, vpath, NOTE_ATTRIB);
	return (error);
}

/*
 * Starts.
 */

/* A real path in R as the view path it shows (a hint of a REAL walk). */
static int
ovl_view_of_real(struct dq_overlay *o, const char *real, char *out,
    size_t len)
{
	struct ovl_entry *e;
	const char *best;
	size_t i, blen, ulen;

	ulen = strlen(o->o_upper_real);
	if (strncmp(real, o->o_upper_real, ulen) == 0 &&
	    (real[ulen] == '\0' || real[ulen] == '/')) {
		strlcpy(out, real[ulen] == '\0' ? "/" : real + ulen, len);
		return (0);
	}
	/* A lower path under a redirect's origin shows at its new name. */
	best = NULL;
	blen = 0;
	pthread_rwlock_rdlock(&o->o_idxlock);
	for (i = 0; i < o->o_map.m_size; i++)
		for (e = o->o_map.m_tab[i]; e != NULL; e = e->e_next)
			if ((e->e_flags & OVL_E_REDIRECT) != 0 &&
			    e->e_origin != NULL &&
			    ovl_path_under(real, e->e_origin) &&
			    strlen(e->e_origin) > blen) {
				best = e->e_path;
				blen = strlen(e->e_origin);
				snprintf(out, len, "%s%s", best, real + blen);
			}
	pthread_rwlock_unlock(&o->o_idxlock);
	if (best == NULL)
		strlcpy(out, real, len);
	return (0);
}

/*
 * The real-start rule (rev 3 G2; coordinator decision 2026-12-04): a
 * lookup from a real directory of the session's devfs or fdescfs that
 * stays inside that mount, read lexically, is PASS; any other is answered
 * in the view.  *viewp gets the view path to walk (absolute).
 */
static bool
ovl_devstart(struct dq_overlay *o, const char *hint, const char *path,
    char *view, size_t vlen)
{
	char mnt[PATH_MAX], fdmnt[PATH_MAX], joined[PATH_MAX * 2];
	struct stat a, b;
	const char *p, *q;
	int depth;
	size_t ml;

	snprintf(mnt, sizeof(mnt), "%s", o->o_dev_real);
	snprintf(fdmnt, sizeof(fdmnt), "%s/fd", o->o_dev_real);
	/* /dev/fd is its own mount when R has the session's fdescfs. */
	if (ovl_path_under(hint, fdmnt) && o->o_devfd >= 0 &&
	    fstat(o->o_devfd, &a) == 0 &&
	    fstatat(o->o_devfd, "fd", &b, AT_SYMLINK_NOFOLLOW) == 0 &&
	    a.st_dev != b.st_dev)
		strlcpy(mnt, fdmnt, sizeof(mnt));
	ml = strlen(mnt);
	depth = 0;
	for (p = hint + ml; *p != '\0'; p = q) {
		while (*p == '/')
			p++;
		if (*p == '\0')
			break;
		q = strchrnul(p, '/');
		depth++;
	}
	if (path[0] != '/') {
		for (p = path; *p != '\0'; p = q) {
			while (*p == '/')
				p++;
			if (*p == '\0')
				break;
			q = strchrnul(p, '/');
			if (q - p == 2 && p[0] == '.' && p[1] == '.') {
				if (--depth < 0)
					break;
			} else if (!(q - p == 1 && p[0] == '.'))
				depth++;
		}
		if (depth >= 0)
			return (true);
	}
	snprintf(joined, sizeof(joined), "%s/%s", hint, path);
	if (path[0] == '/' || dq_walk_normalize(joined, view, vlen) != 0)
		strlcpy(view, path[0] == '/' ? path : "/", vlen);
	return (false);
}

/*
 * The answer of a resolution: the table of 5.3.1.
 */
static bool
ovl_xattr_set(uint32_t syscall)
{

	switch (syscall) {
	case SYS_extattr_set_file:
	case SYS_extattr_set_link:
	case SYS_extattr_delete_file:
	case SYS_extattr_delete_link:
	case SYS___acl_set_file:
	case SYS___acl_set_link:
	case SYS___acl_delete_file:
	case SYS___acl_delete_link:
		return (true);
	default:
		return (false);
	}
}

/* Under /dev: R's own devfs and fdescfs (R5-M5, TO15). */
static int
ovl_answer_boundary(struct ovl_ctx *c, const struct dq_walk_res *res)
{
	struct dq_overlay *o = c->c_o;
	struct dq_ident_file *ident;
	struct statfs sfs;
	struct stat st;
	const char *below;
	int error, ret;

	below = res->tr_name + strlen(o->o_dev_real);
	while (*below == '/')
		below++;
	if (c->c_rb->drs_op == DQ_ROP_REVOKE) {
		/* D22, R5-L6: absent ENOENT, a session device EPERM. */
		if (o->o_devfd < 0)
			return (ovl_errno(c, EPERM));
		if (fstatat(o->o_devfd, *below == '\0' ? "." : below, &st,
		    0) != 0)
			return (ovl_errno(c, ENOENT));
		return (ovl_errno(c, S_ISCHR(st.st_mode) ? EPERM : EINVAL));
	}
	if (dq_resolve_accepts(c->c_rb, DQ_RESOLVE_REAL))
		return (dq_reply_resolve_real(o->o_q, c->c_ev->de_id,
		    res->tr_name));
	if (!dq_resolve_accepts(c->c_rb, DQ_RESOLVE_REALP) || o->o_devfd < 0)
		return (ovl_errno(c, ENOTCAPABLE));
	/* REALP: the identity of the node in R's devfs, the view's path. */
	if (fstatat(o->o_devfd, *below == '\0' ? "." : below, &st,
	    AT_SYMLINK_NOFOLLOW) != 0)
		return (ovl_errno(c, errno));
	if (fstatfs(o->o_devfd, &sfs) != 0 ||
	    (ident = malloc(sizeof(*ident))) == NULL)
		return (ovl_errno(c, EIO));
	error = dq_ident_from_stat(ident, res->tr_name, &st, &sfs, -1) != 0 ?
	    errno : 0;
	ret = error != 0 ? ovl_errno(c, error) :
	    dq_reply_resolve_realp(o->o_q, c->c_ev->de_id, ident,
	    res->tr_name);
	free(ident);
	return (ret);
}

static int
ovl_answer(struct ovl_ctx *c, const char *path, struct dq_walk_res *res,
    struct dq_walk_res *res2, const char *path2,
    const struct dq_setattr_body *sb)
{
	struct dq_overlay *o = c->c_o;
	const struct dq_resolve_body *rb = c->c_rb;
	struct dq_overlay_verdict v;
	struct ovl_node n;
	const char *vpath;
	mode_t type;
	uint32_t access;
	int error, flags;
	bool wr;

	if (res->tr_boundary)
		return (ovl_answer_boundary(c, res));
	vpath = res->tr_name;
	/*
	 * A rename being filled (5.3.4, M2): an event on either of its names,
	 * or a rename or rmdir of a directory above them, waits for the fill
	 * job and is resolved again after it (as a copy-up's waiters are);
	 * no worker waits.
	 */
	error = ovl_rfill_attach(o, vpath, res2 != NULL && !res2->tr_boundary ?
	    res2->tr_name : NULL, rb->drs_op == DQ_ROP_RENAME ||
	    rb->drs_op == DQ_ROP_RMDIR, c->c_ev);
	if (error == 0)
		return (0);
	if (error != ENOENT)
		return (ovl_errno(c, error));
	if (res->tr_exists) {
		error = ovl_node_get(o, vpath, &n);
		if (error != 0)
			return (ovl_errno(c, error));
	} else
		memset(&n, 0, sizeof(n));
	type = ovl_node_type(&n);

	/* The policy's verdict on the name acted on (5.3.7). */
	flags = (int)rb->drs_mode;
	switch (rb->drs_op) {
	case DQ_ROP_OPEN:
		wr = (flags & O_ACCMODE) != O_RDONLY ||
		    (flags & (O_TRUNC | O_EXLOCK | O_SHLOCK)) != 0;
		access = !n.n_exists ? DQ_OVERLAY_A_CREATE : wr ?
		    DQ_OVERLAY_A_WRITE : (flags & O_EXEC) != 0 ?
		    DQ_OVERLAY_A_EXEC : DQ_OVERLAY_A_READ;
		break;
	case DQ_ROP_EXEC:
	case DQ_ROP_EXEC_INTERP:
		access = DQ_OVERLAY_A_EXEC;
		break;
	case DQ_ROP_SETATTR:
	case DQ_ROP_TRUNCATE:
		access = rb->drs_op == DQ_ROP_TRUNCATE ? DQ_OVERLAY_A_WRITE :
		    DQ_OVERLAY_A_META;
		break;
	case DQ_ROP_MKDIR: case DQ_ROP_MKNOD: case DQ_ROP_MKFIFO:
	case DQ_ROP_SYMLINK: case DQ_ROP_BIND:
		access = DQ_OVERLAY_A_CREATE;
		break;
	case DQ_ROP_UNLINK: case DQ_ROP_RMDIR: case DQ_ROP_RENAME:
		access = DQ_OVERLAY_A_DELETE;
		break;
	case DQ_ROP_XATTR:
	case DQ_ROP_ACL:
		access = ovl_xattr_set(rb->drs_syscall) ? DQ_OVERLAY_A_META :
		    DQ_OVERLAY_A_READ;
		break;
	default:
		access = DQ_OVERLAY_A_READ;
		break;
	}
	ovl_verdict(c, vpath, &n, access, &v);
	switch (v.v_verdict) {
	case DQ_OVERLAY_PASS:
		break;
	case DQ_OVERLAY_HIDE:
		return (ovl_errno(c, ENOENT));
	case DQ_OVERLAY_END:
		atomic_store(&o->o_ended, true);
		return (ovl_errno(c, EIO));
	default:
		return (ovl_errno(c, v.v_errno != 0 &&
		    dq_resolve_errno_allowed_ev(rb, v.v_errno) ? v.v_errno :
		    EACCES));
	}

	switch (rb->drs_op) {
	case DQ_ROP_OPEN:
		if (n.n_exists && (flags & (O_CREAT | O_EXCL)) ==
		    (O_CREAT | O_EXCL))
			return (ovl_errno(c, EEXIST));	/* TO2 */
		if (!n.n_exists) {
			if ((flags & O_CREAT) == 0)
				return (ovl_errno(c, ENOENT));
			if ((o->o_flags & DQ_OVERLAY_F_READONLY) != 0)
				return (ovl_errno(c, EROFS));
			/* A new name: parents in upper; the kernel creates. */
			{
				char pv[PATH_MAX];

				ovl_parent(vpath, pv, sizeof(pv));
				if (strcmp(pv, "/proc") == 0)
					return (ovl_errno(c, ENOENT));
			}
			error = ovl_copyup_parents(o, vpath);
			if (error != 0)
				return (ovl_copyup_errno(c, error));
			/*
			 * A rename's fill registered on the name since the
			 * check at the top: again, to be held (review 1
			 * round 2, L1; one atomic load with no fill).
			 */
			if (ovl_rfill_held(o, vpath, NULL, false))
				return (ovl_resolve_event(o, c->c_ev));
			n.n_upper = true;
			return (ovl_reply_real(c, vpath, &n));
		}
		if (type == S_IFDIR)
			return (ovl_reply_dir(c, vpath, &n));
		if (type == S_IFIFO && !n.n_upper)
			return (ovl_errno(c, EACCES));	/* D17 */
		if ((type == S_IFCHR || type == S_IFBLK) && !n.n_upper)
			return (ovl_errno(c, EACCES));	/* host devices */
		if (type != S_IFREG)
			return (ovl_reply_real(c, vpath, &n));
		if ((flags & O_EXEC) != 0 &&
		    (error = ovl_check_exec(c, vpath, &n)) != 0)
			return (ovl_errno(c, error));
		wr = (flags & O_ACCMODE) != O_RDONLY ||
		    (flags & (O_TRUNC | O_EXLOCK | O_SHLOCK)) != 0;
		if (wr && (o->o_flags & DQ_OVERLAY_F_READONLY) != 0 &&
		    (flags & (O_EXLOCK | O_SHLOCK)) == 0)
			return (ovl_errno(c, EROFS));
		if (wr && !n.n_upper) {
			/* The open's own access (a lock: its mode, 5.3.3). */
			int mode;

			mode = ((flags & O_ACCMODE) != O_WRONLY ? R_OK : 0) |
			    ((flags & O_ACCMODE) != O_RDONLY ||
			    (flags & O_TRUNC) != 0 ? W_OK : 0);
			return (ovl_copy_then(c, vpath, &n, mode));
		}
		return (ovl_reply_real(c, vpath, &n));

	case DQ_ROP_STAT:
	case DQ_ROP_ACCESS:
		if (!n.n_exists)
			return (ovl_errno(c, ENOENT));
		if (rb->drs_errset == DQ_ES_STATFS ||
		    rb->drs_errset == DQ_ES_PATHCONF)
			/* R2-L4: the holding layer's statfs and pathconf. */
			return (ovl_reply_attr(c, vpath, &n,
			    rb->drs_errset == DQ_ES_STATFS && type != S_IFDIR));
		if (type == S_IFDIR)
			return (ovl_reply_attr(c, vpath, &n, false));
		return (ovl_reply_real(c, vpath, &n));	/* R5-M1 */

	case DQ_ROP_REALPATH:
		if (!n.n_exists)
			return (ovl_errno(c, ENOENT));
		return (ovl_reply_attr(c, vpath, &n, false));

	case DQ_ROP_READLINK:
		if (!n.n_exists)
			return (ovl_errno(c, ENOENT));
		if (type != S_IFLNK)
			return (ovl_errno(c, EINVAL));
		{
			struct dq_ident_file *ident;
			char tgt[PATH_MAX];
			ssize_t got;
			int ret;

			got = n.n_upper ? readlinkat(o->o_upperfd,
			    ovl_urel(vpath), tgt, sizeof(tgt) - 1) :
			    readlinkat(o->o_lowerfd, n.n_lrel, tgt,
			    sizeof(tgt) - 1);
			if (got < 0)
				return (ovl_errno(c, errno));
			tgt[got] = '\0';
			if ((ident = malloc(sizeof(*ident))) == NULL)
				return (ovl_errno(c, EIO));
			error = ovl_file_ident(c, vpath, &n, ident, true);
			if (error == 0) {
				ident->di_size = (uint64_t)got;
				ret = dq_reply_resolve_link(o->o_q,
				    c->c_ev->de_id, ident, tgt);
			} else
				ret = ovl_errno(c, error);
			free(ident);
			return (ret);
		}

	case DQ_ROP_GETFH:
		if (!n.n_exists)
			return (ovl_errno(c, ENOENT));
		if (type == S_IFDIR)
			return (ovl_errno(c, EPERM));	/* PRIV_VFS_GETFH */
		return (ovl_reply_real(c, vpath, &n));

	case DQ_ROP_SETATTR:
	case DQ_ROP_TRUNCATE:
		if (!n.n_exists)
			return (ovl_errno(c, ENOENT));
		if (type == S_IFDIR) {
			if (rb->drs_op == DQ_ROP_TRUNCATE)
				return (ovl_errno(c, EISDIR));
			if (sb == NULL)
				return (ovl_errno(c, EIO));
			error = ovl_dir_setattr(o, vpath, NULL, sb);
			return (error != 0 ? ovl_errno(c, error) :
			    dq_reply_resolve_ok(o->o_q, c->c_ev->de_id));
		}
		if ((o->o_flags & DQ_OVERLAY_F_READONLY) != 0)
			return (ovl_errno(c, EROFS));
		if (n.n_upper)
			return (ovl_reply_real(c, vpath, &n));
		if (type == S_IFCHR || type == S_IFBLK || type == S_IFSOCK)
			return (ovl_errno(c, EPERM));
		/*
		 * Truncation needs write access, checked first (5.3.3 step
		 * 1); chmod, chown, chflags and utimes have the owner's and
		 * privilege's rules, which the kernel applies to the exact
		 * copy (H2): a refused change leaves a copy identical to its
		 * base, which is no change (TO7).
		 */
		return (ovl_copy_then(c, vpath, &n, type == S_IFREG &&
		    (rb->drs_op == DQ_ROP_TRUNCATE || (sb != NULL &&
		    (sb->dsa_mask & DQ_SETATTR_SIZE) != 0)) ? W_OK : 0));

	case DQ_ROP_EXEC:
	case DQ_ROP_EXEC_INTERP:
		if (!n.n_exists)
			return (ovl_errno(c, ENOENT));
		if (type != S_IFREG)
			return (ovl_errno(c, EACCES));
		if ((error = ovl_check_exec(c, vpath, &n)) != 0)
			return (ovl_errno(c, error));
		return (ovl_reply_real(c, vpath, &n));

	case DQ_ROP_CHDIR:
	case DQ_ROP_CHROOT:
		if (!n.n_exists)
			return (ovl_errno(c, ENOENT));
		if (type != S_IFDIR)
			return (ovl_errno(c, ENOTDIR));
		return (ovl_reply_dir(c, vpath, &n));

	case DQ_ROP_MKDIR:
	case DQ_ROP_MKNOD:
	case DQ_ROP_MKFIFO:
	case DQ_ROP_SYMLINK:
		if (n.n_exists)
			return (ovl_errno(c, EEXIST));
		return (ovl_create(c, vpath, rb->drs_op == DQ_ROP_SYMLINK ?
		    path2 : NULL));

	case DQ_ROP_UNLINK:
	case DQ_ROP_RMDIR:
		if (!n.n_exists)
			return (ovl_errno(c, ENOENT));
		{
			const char *last;
			size_t pl;

			/* "x/." and "x/..": what namei refuses. */
			pl = strlen(path);
			while (pl > 1 && path[pl - 1] == '/')
				pl--;
			last = path + pl;
			while (last > path && last[-1] != '/')
				last--;
			if (pl - (size_t)(last - path) == 1 && last[0] == '.')
				return (ovl_errno(c, EINVAL));
			if (pl - (size_t)(last - path) == 2 &&
			    last[0] == '.' && last[1] == '.')
				return (ovl_errno(c, ENOTEMPTY));
		}
		return (ovl_remove(c, vpath));

	case DQ_ROP_RENAME:
	case DQ_ROP_LINK:
		if (!res->tr_exists)
			return (ovl_errno(c, ENOENT));
		if (res2 == NULL || res2->tr_boundary)
			return (ovl_errno(c, EXDEV));
		return (ovl_rename(c, vpath, res2->tr_name));

	case DQ_ROP_BIND:
		/* 5.5.2: a session socket in upper; the kernel binds. */
		if (n.n_exists)
			return (ovl_reply_real(c, vpath, &n));	/* EADDRINUSE */
		if ((o->o_flags & DQ_OVERLAY_F_READONLY) != 0)
			return (ovl_errno(c, EROFS));
		error = ovl_copyup_parents(o, vpath);
		if (error != 0)
			return (ovl_copyup_errno(c, error));
		if (ovl_rfill_held(o, vpath, NULL, false))
			return (ovl_resolve_event(o, c->c_ev));	/* R2 L1 */
		n.n_upper = true;
		return (ovl_reply_real(c, vpath, &n));

	case DQ_ROP_CONNECT:
		if (!n.n_exists)
			return (ovl_errno(c, ENOENT));
		if (v.v_real != NULL && !n.n_upper &&
		    dq_resolve_accepts(rb, DQ_RESOLVE_REAL))
			/* An allowed host socket (the policy's link). */
			return (dq_reply_resolve_real(o->o_q, c->c_ev->de_id,
			    v.v_real));
		/* A lower socket through the nounixbypass mirror: refused. */
		return (ovl_reply_real(c, vpath, &n));

	case DQ_ROP_XATTR:
	case DQ_ROP_ACL:
		if (!n.n_exists)
			return (ovl_errno(c, ENOENT));
		if (ovl_xattr_set(rb->drs_syscall) && !n.n_upper) {
			if ((o->o_flags & DQ_OVERLAY_F_READONLY) != 0)
				return (ovl_errno(c, EROFS));
			if (type == S_IFDIR) {
				error = ovl_copyup_dir(o, vpath);
				if (error != 0)
					return (ovl_copyup_errno(c, error));
				if ((error = ovl_node_get(o, vpath, &n)) != 0)
					return (ovl_errno(c, error));
			} else
				/* Owner or privilege, the kernel's (H2). */
				return (ovl_copy_then(c, vpath, &n, 0));
		}
		/*
		 * The real node's attributes: a call that installs nothing
		 * and changes no working directory, so a directory's layer
		 * node is answered REAL too.
		 */
		return (ovl_reply_real(c, vpath, &n));

	case DQ_ROP_REVOKE:
		/* D22, R5-L6: absent first; then EINVAL (no device here). */
		if (!n.n_exists)
			return (ovl_errno(c, ENOENT));
		return (ovl_errno(c, EINVAL));

	case DQ_ROP_INTERNAL:
		if (rb->drs_errset == DQ_ES_UNDELETE)
			return (ovl_errno(c, ENOENT));	/* no whiteouts shown */
		if (!n.n_exists)
			return (ovl_errno(c, ENOENT));
		return (ovl_reply_real(c, vpath, &n));

	default:
		/* inotify and the rest: the real node (no descriptor). */
		if (!n.n_exists)
			return (ovl_errno(c, ENOENT));
		return (ovl_reply_real(c, vpath, &n));
	}
}

/*
 * One RESOLVE event: the starts, the walk, the answer.
 */
int
ovl_resolve_event(struct dq_overlay *o, const struct dq_event *ev)
{
	const struct dq_resolve_body *rb;
	const struct dq_setattr_body *sb;
	const char *path, *path2, *sp, *sp2, *rootpath;
	struct dq_walk_res *res, *res2;
	struct ovl_obj *ob;
	struct ovl_ctx c;
	char *view, *path1;
	uint64_t root;
	uint32_t rf;
	bool follow, restricted, sv;
	int error, ret;

	if (dq_event_resolve_ext(ev, &rb, &path, &path2, &sp, &sp2, &sb) != 0 ||
	    dq_event_resolve_root(ev, &rb, &root, &rootpath) != 0)
		return (dq_reply_resolve_errno(o->o_q, ev->de_id, EIO));
	memset(&c, 0, sizeof(c));
	c.c_o = o;
	c.c_ev = ev;
	c.c_rb = rb;
	if (!atomic_load(&o->o_reconciled) || atomic_load(&o->o_ended))
		return (ovl_errno(&c, EIO));	/* TO12 */
	/* Socket creation names nothing (the network is the session's). */
	if (rb->drs_start_kind == DQ_START_NONE)
		return (dq_resolve_accepts(rb, DQ_RESOLVE_PASS) ?
		    dq_reply_resolve_pass(o->o_q, ev->de_id) :
		    ovl_errno(&c, EACCES));
	/* The served root must be the overlay's root (D184). */
	pthread_mutex_lock(&o->o_objlock);
	ob = root != 0 ? ovl_obj_find(o, root) : NULL;
	sv = ob != NULL && strcmp(ob->ob_path, "/") == 0 &&
	    strcmp(rootpath, "/") == 0;
	if (sv && rb->drs_start_kind == DQ_START_SERVED) {
		ob = ovl_obj_find(o, rb->drs_start);
		sv = ob != NULL && (rb->drs_rflags & DQ_RF_STARTPATH_VALID) !=
		    0 && strcmp(ob->ob_path, sp) == 0;
		if (sv) {
			strlcpy(c.c_startfsbuf,
			    ob->ob_ident.di_statfs.ds_fstypename,
			    sizeof(c.c_startfsbuf));
			c.c_startfs = c.c_startfsbuf;
		}
	}
	pthread_mutex_unlock(&o->o_objlock);
	if (!sv)
		return (ovl_errno(&c, EIO));
	res = calloc(2, sizeof(*res));
	view = malloc(PATH_MAX);
	path1 = malloc(PATH_MAX * 2);
	if (res == NULL || view == NULL || path1 == NULL) {
		free(res);
		free(view);
		free(path1);
		return (ovl_errno(&c, EIO));
	}
	res2 = &res[1];
	follow = (rb->drs_rflags & DQ_RF_NOFOLLOW) == 0 ||
	    (rb->drs_rflags & DQ_RF_TRAILINGSLASH) != 0;
	switch (rb->drs_op) {
	case DQ_ROP_MKDIR: case DQ_ROP_MKNOD: case DQ_ROP_MKFIFO:
	case DQ_ROP_SYMLINK: case DQ_ROP_UNLINK: case DQ_ROP_RMDIR:
	case DQ_ROP_RENAME: case DQ_ROP_BIND:
		follow = false;		/* they act on the last name itself */
		break;
	}
	rf = rb->drs_rflags & (DQ_RF_STRICTREL | DQ_RF_BENEATH | DQ_RF_RINROOT);
	restricted = rf != 0;
	ret = 0;
	error = 0;
	switch (rb->drs_start_kind) {
	case DQ_START_SERVED:
		if ((rb->drs_rflags & DQ_RF_RESTRICTED_RESTART) != 0 &&
		    rb->drs_start2_kind == DQ_START_REAL_SYMDIR) {
			/*
			 * A link the real walk of a REALP answer met, its
			 * target relative: the rest from the link's
			 * directory, which must be under the start; the
			 * walk keeps the original restriction from it.
			 */
			if ((rb->drs_rflags & DQ_RF_STARTPATH2_VALID) == 0) {
				error = EIO;
				break;
			}
			ovl_view_of_real(o, sp2, view, PATH_MAX);
			if (!ovl_path_under(view, sp)) {
				error = ENOTCAPABLE;
				break;
			}
			{
				const char *below;

				/* The link's directory below the start. */
				below = strcmp(sp, "/") == 0 ? view :
				    view + strlen(sp);
				while (*below == '/')
					below++;
				snprintf(path1, PATH_MAX * 2, "%s%s%s", below,
				    below[0] != '\0' ? "/" : "", path);
			}
			error = ovl_walk(&c, path1, sp, true, follow, rf, res);
			break;
		}
		error = ovl_walk(&c, path, sp,
		    (rb->drs_rflags & DQ_RF_STARTPATH_VALID) != 0, follow,
		    rf, res);
		break;
	case DQ_START_REAL_SYMDIR:
		/* A relative link met by a REAL walk: the view's answer. */
		if ((rb->drs_rflags & DQ_RF_STARTPATH_VALID) == 0) {
			error = EIO;
			break;
		}
		if (ovl_path_under(sp, o->o_dev_real)) {
			if (ovl_devstart(o, sp, path, view, PATH_MAX)) {
				ret = dq_resolve_accepts(rb, DQ_RESOLVE_PASS) ?
				    dq_reply_resolve_pass(o->o_q, ev->de_id) :
				    ovl_errno(&c, EACCES);
				goto out;
			}
			error = ovl_walk(&c, view, "/", true, follow, 0, res);
			break;
		}
		ovl_view_of_real(o, sp, view, PATH_MAX);
		error = ovl_walk(&c, path, view, true, follow, 0, res);
		break;
	case DQ_START_REAL_CWD:
	case DQ_START_REAL_DIRFD:
		/* Only R's devfs and fdescfs are real directories. */
		if ((rb->drs_rflags & DQ_RF_STARTPATH_VALID) != 0 &&
		    ovl_path_under(sp, o->o_dev_real) && !restricted) {
			if (ovl_devstart(o, sp, path, view, PATH_MAX)) {
				ret = dq_resolve_accepts(rb, DQ_RESOLVE_PASS) ?
				    dq_reply_resolve_pass(o->o_q, ev->de_id) :
				    ovl_errno(&c, EACCES);
				goto out;
			}
			error = ovl_walk(&c, view, "/", true, follow, 0, res);
			break;
		}
		error = EACCES;		/* M4 */
		break;
	default:
		error = EACCES;
		break;
	}
	if (error == 0 && (rb->drs_op == DQ_ROP_RENAME ||
	    rb->drs_op == DQ_ROP_LINK) && path2[0] != '\0') {
		uint32_t rf2;

		if (rb->drs_start2_kind != DQ_START_SERVED) {
			error = EXDEV;
		} else {
			pthread_mutex_lock(&o->o_objlock);
			ob = ovl_obj_find(o, rb->drs_start2);
			sv = ob != NULL && (rb->drs_rflags &
			    DQ_RF_STARTPATH2_VALID) != 0 &&
			    strcmp(ob->ob_path, sp2) == 0;
			pthread_mutex_unlock(&o->o_objlock);
			rf2 = ((rb->drs_rflags & DQ_RF_STRICTREL2) != 0 ?
			    DQ_RF_STRICTREL : 0) | ((rb->drs_rflags &
			    DQ_RF_BENEATH2) != 0 ? DQ_RF_BENEATH : 0);
			error = sv ? ovl_walk(&c, path2, sp2, true, false, rf2,
			    res2) : EIO;
		}
	}
	if (error != 0)
		ret = ovl_errno(&c, error);
	else
		ret = ovl_answer(&c, path, res, res2, path2, sb);
out:
	free(c.c_stack);
	free(c.c_grp);
	free(res);
	free(view);
	free(path1);
	return (ret);
}

/*
 * Object operations on a served directory (5.3.2).
 */
static int
ovl_readdir(struct dq_overlay *o, struct ovl_obj *ob, const char *vp,
    const struct dq_event *ev)
{
	const struct dq_readdir_body *rd;
	struct ovl_ctx c;
	struct ovl_node n;
	struct ovl_snap *snap;
	unsigned char *buf;
	size_t len, i;
	uint64_t cookie;
	int error, ret;

	if (dq_event_readdir(ev, &rd) != 0)
		return (dq_reply(o->o_q, ev->de_id, EIO, NULL, 0));
	pthread_mutex_lock(&ob->ob_mtx);
	cookie = rd->drd_cookie;
	if (cookie == 0 || ob->ob_snap == NULL) {
		/* A snapshot at a rewind (D11); its cookies index it. */
		memset(&c, 0, sizeof(c));
		c.c_o = o;
		c.c_ev = ev;
		snap = calloc(1, sizeof(*snap));
		error = snap == NULL ? ENOMEM : 0;
		if (error == 0)
			error = ovl_node_get(o, vp, &n);
		if (error == 0 && !n.n_exists)
			error = ENOENT;
		if (error == 0)
			error = ovl_snapshot(&c, vp, &n, snap, NULL);
		if (error != 0) {
			free(snap);
			pthread_mutex_unlock(&ob->ob_mtx);
			return (dq_reply(o->o_q, ev->de_id,
			    error == ENOENT ? ENOENT : EIO, NULL, 0));
		}
		if (ob->ob_snap != NULL) {
			ovl_snap_free(ob->ob_snap);
			free(ob->ob_snap);
		}
		ob->ob_snap = snap;
	}
	snap = ob->ob_snap;
	if ((buf = malloc(rd->drd_len)) == NULL) {
		pthread_mutex_unlock(&ob->ob_mtx);
		return (dq_reply(o->o_q, ev->de_id, EIO, NULL, 0));
	}
	len = 0;
	for (i = (size_t)cookie; i < snap->s_n; i++)
		if (dq_dirent_add(buf, rd->drd_len, &len,
		    snap->s_ents[i].d_fileno, i + 1, snap->s_ents[i].d_type,
		    snap->s_ents[i].d_name) != 0)
			break;
	ret = dq_reply_readdir(o->o_q, ev->de_id, i, i >= snap->s_n, buf,
	    len);
	pthread_mutex_unlock(&ob->ob_mtx);
	free(buf);
	return (ret);
}

/* The lock surrogate meta/locks/<dev>.<ino> (5.3.2): session locks only. */
static int
ovl_lockfd(struct dq_overlay *o, struct ovl_obj *ob)
{
	char name[64];

	if (ob->ob_lockfd >= 0)
		return (ob->ob_lockfd);
	(void)mkdirat(o->o_metafd, "locks", 0700);
	snprintf(name, sizeof(name), "locks/%ju.%ju",
	    (uintmax_t)ob->ob_ident.di_dev, (uintmax_t)ob->ob_ident.di_ino);
	ob->ob_lockfd = openat(o->o_metafd, name, O_RDWR | O_CREAT |
	    O_NOFOLLOW | O_CLOEXEC | O_RESOLVE_BENEATH, 0600);
	return (ob->ob_lockfd);
}

static int
ovl_object_event(struct dq_overlay *o, const struct dq_event *ev,
    const void *body, size_t bodylen)
{
	const struct dq_setattr_body *sb;
	struct dq_serve_opts opts;
	struct ovl_obj *ob;
	char vp[PATH_MAX];
	int error, fd, ret;

	pthread_mutex_lock(&o->o_objlock);
	ob = ovl_obj_find(o, ev->de_object);
	if (ob != NULL) {
		strlcpy(vp, ob->ob_path, sizeof(vp));
		ovl_obj_hold(ob);
	}
	pthread_mutex_unlock(&o->o_objlock);
	if (ob == NULL)
		return (ev->de_id == 0 ? 0 : dq_reply(o->o_q, ev->de_id, EIO,
		    NULL, 0));
	switch (ev->de_op) {
	case DQ_OP_READDIR:
		ret = ovl_readdir(o, ob, vp, ev);
		ovl_obj_rele(ob);
		return (ret);
	case DQ_OP_GETATTR:
		pthread_mutex_lock(&o->o_objlock);
		ret = dq_reply(o->o_q, ev->de_id, 0, &ob->ob_ident,
		    sizeof(ob->ob_ident));
		pthread_mutex_unlock(&o->o_objlock);
		ovl_obj_rele(ob);
		return (ret);
	case DQ_OP_SETATTR:
		if (dq_event_setattr(ev, &sb) != 0)
			error = EIO;
		else
			error = ovl_dir_setattr(o, NULL, ob, sb);
		ovl_obj_rele(ob);
		return (dq_reply(o->o_q, ev->de_id, error != 0 &&
		    !dq_reply_errno_allowed(DQ_OP_SETATTR, error) ? EIO : error,
		    NULL, 0));
	case DQ_OP_FSYNC:
		/* The directory's entries are upper's, synced as they change. */
		ovl_obj_rele(ob);
		return (dq_reply(o->o_q, ev->de_id, 0, NULL, 0));
	default:
		break;
	}
	/*
	 * Locks: the private surrogate (5.3.2), so a directory's locks
	 * coordinate session processes only.  The records (CLOSE, RELEASE,
	 * INTERRUPT, UNLOCK_ALL) only update the lock state.
	 */
	fd = -1;
	if (ev->de_op == DQ_OP_LOCK) {
		pthread_mutex_lock(&ob->ob_mtx);
		fd = ovl_lockfd(o, ob);
		pthread_mutex_unlock(&ob->ob_mtx);
	}
	memset(&opts, 0, sizeof(opts));
	opts.so_state = o->o_lockstate;
	opts.so_ident = &ob->ob_ident;
	ret = dq_serve_file(o->o_q, ev, body, bodylen, fd, &opts);
	if ((ev->de_op == DQ_OP_CLOSE &&
	    (ev->de_flags & DQ_EVENT_F_MAPPED) == 0) ||
	    ev->de_op == DQ_OP_RELEASE) {
		/* Out of the list once; users still in it keep it alive. */
		bool listed;

		pthread_mutex_lock(&o->o_objlock);
		listed = ovl_obj_find(o, ob->ob_id) == ob;
		if (listed)
			LIST_REMOVE(ob, ob_link);
		pthread_mutex_unlock(&o->o_objlock);
		if (listed)
			ovl_obj_rele(ob);	/* the list's */
	}
	ovl_obj_rele(ob);
	return (ret);
}

/*
 * The interface.
 */
struct dq_overlay *
dq_overlay_create(int q, const struct dq_overlay_layout *l, uint32_t flags)
{
	struct dq_overlay *o;
	struct stat st;
	int error;

	if (l == NULL || (flags & ~DQ_OVERLAY_F_READONLY) != 0 ||
	    l->ol_lowerfd < 0 || l->ol_upperfd < 0 || l->ol_metafd < 0 ||
	    l->ol_lower_real == NULL || l->ol_upper_real == NULL ||
	    l->ol_dev_real == NULL || l->ol_upper_real[0] != '/' ||
	    l->ol_dev_real[0] != '/' || l->ol_upper_real[1] == '\0' ||
	    l->ol_dev_real[1] == '\0' ||
	    (l->ol_lower_real[0] != '\0' && l->ol_lower_real[0] != '/')) {
		errno = EINVAL;
		return (NULL);
	}
	if ((o = calloc(1, sizeof(*o))) == NULL)
		return (NULL);
	o->o_q = q;
	o->o_lowerfd = l->ol_lowerfd;
	o->o_upperfd = l->ol_upperfd;
	o->o_metafd = l->ol_metafd;
	o->o_devfd = l->ol_devfd;
	o->o_indexfd = -1;
	o->o_flags = flags;
	atomic_init(&o->o_reconciled, false);
	atomic_init(&o->o_ended, false);
	pthread_rwlock_init(&o->o_idxlock, NULL);
	pthread_rwlock_init(&o->o_renamelock, NULL);
	pthread_mutex_init(&o->o_appmtx, NULL);
	pthread_cond_init(&o->o_appcv, NULL);
	pthread_cond_init(&o->o_donecv, NULL);
	pthread_mutex_init(&o->o_dirmtx, NULL);
	pthread_mutex_init(&o->o_objlock, NULL);
	pthread_mutex_init(&o->o_mirmtx, NULL);
	pthread_mutex_init(&o->o_grpmtx, NULL);
	o->o_ngrp = -1;
	pthread_mutex_init(&o->o_copylock, NULL);
	pthread_cond_init(&o->o_copycv, NULL);
	STAILQ_INIT(&o->o_appq);
	STAILQ_INIT(&o->o_notices);
	STAILQ_INIT(&o->o_gone);
	LIST_INIT(&o->o_intents);
	LIST_INIT(&o->o_objs);
	TAILQ_INIT(&o->o_jobq);
	LIST_INIT(&o->o_jobs);
	if ((o->o_lower_real = strdup(l->ol_lower_real)) == NULL ||
	    (o->o_upper_real = strdup(l->ol_upper_real)) == NULL ||
	    (o->o_dev_real = strdup(l->ol_dev_real)) == NULL) {
		error = ENOMEM;
		goto fail;
	}
	/* Trailing slashes off: the prefixes are compared by component. */
	while (strlen(o->o_lower_real) > 0 &&
	    o->o_lower_real[strlen(o->o_lower_real) - 1] == '/')
		o->o_lower_real[strlen(o->o_lower_real) - 1] = '\0';
	if (fstat(o->o_lowerfd, &st) != 0) {
		error = errno;
		goto fail;
	}
	o->o_rootdev = st.st_dev;
	/* The temporaries' directory (L5): root's, never shown. */
	if (mkdirat(o->o_upperfd, OVL_TMPDIR, 0700) != 0 && errno != EEXIST) {
		error = errno;
		goto fail;
	}
	if ((o->o_lockstate = dq_serve_state_create()) == NULL) {
		error = ENOMEM;
		goto fail;
	}
	if ((error = ovl_index_open(o)) != 0)
		goto fail;
	if ((error = ovl_copy_start(o)) != 0)
		goto fail;
	return (o);
fail:
	dq_overlay_destroy(o);
	errno = error;
	return (NULL);
}

int
dq_overlay_reconcile(struct dq_overlay *o)
{
	int error;

	error = ovl_index_reconcile(o);
	if (error != 0) {
		errno = error;
		return (-1);
	}
	atomic_store(&o->o_reconciled, true);
	return (0);
}

int
dq_overlay_root(struct dq_overlay *o, const char *cwd, int *rootfdp,
    int *cwdfdp)
{
	struct dq_ident_file *ident;
	struct dq_policy pol;
	struct ovl_ctx c;
	struct ovl_node n;
	char vcwd[PATH_MAX];
	const char *paths[2];
	uint64_t id;
	int error, fd, fds[2], i;

	if (cwd == NULL)
		cwd = "/";
	if (cwd[0] != '/' || dq_walk_normalize(cwd, vcwd, sizeof(vcwd)) != 0) {
		errno = EINVAL;
		return (-1);
	}
	if (!atomic_load(&o->o_reconciled)) {
		errno = EBUSY;	/* TO12 */
		return (-1);
	}
	if ((ident = malloc(sizeof(*ident))) == NULL)
		return (-1);
	memset(&c, 0, sizeof(c));
	c.c_o = o;
	paths[0] = "/";
	paths[1] = vcwd;
	fds[0] = fds[1] = -1;
	error = 0;
	for (i = 0; i < 2 && error == 0; i++) {
		if (i == 1 && cwdfdp == NULL)
			break;
		if ((error = ovl_node_get(o, paths[i], &n)) != 0)
			break;
		if (!n.n_exists || ovl_node_type(&n) != S_IFDIR) {
			error = !n.n_exists ? ENOENT : ENOTDIR;
			break;
		}
		if ((error = ovl_dir_ident(&c, paths[i], &n, ident)) != 0)
			break;
		ovl_dir_policy(&pol);
		if (dq_mint_dir(o->o_q, ident, &pol, &id, &fd, NULL) != 0) {
			error = errno;
			break;
		}
		if (ovl_obj_add(o, id, paths[i], ident) == NULL) {
			close(fd);
			error = ENOMEM;
			break;
		}
		fds[i] = fd;
	}
	free(ident);
	if (error != 0) {
		for (i = 0; i < 2; i++)
			if (fds[i] >= 0)
				close(fds[i]);
		errno = error;
		return (-1);
	}
	*rootfdp = fds[0];
	if (cwdfdp != NULL)
		*cwdfdp = fds[1];
	return (0);
}

/*
 * A notice for the review (what the policy hid or flagged), recorded in
 * the index and reported by dq_overlay_changes() as DQ_OVERLAY_C_NOTICE.
 * The policy callback may call it.
 */
int
dq_overlay_notice(struct dq_overlay *o, uint32_t code, const char *path)
{
	int error;

	if ((code != DQ_OVERLAY_N_HIDDEN && code != DQ_OVERLAY_N_FLAGGED) ||
	    path == NULL || path[0] != '/') {
		errno = EINVAL;
		return (-1);
	}
	if ((error = ovl_rec_notice(o, code, path)) != 0) {
		errno = error;
		return (-1);
	}
	return (0);
}

int
dq_overlay_set_policy(struct dq_overlay *o, dq_overlay_policy_fn *fn,
    void *arg)
{

	o->o_policy = fn;
	o->o_policy_arg = arg;
	return (0);
}

int
dq_overlay_set_actor(struct dq_overlay *o,
    int (*act)(void *, const struct dq_overlay_mut *), void *arg)
{

	o->o_actor = act;
	o->o_actor_arg = arg;
	return (0);
}

int
dq_overlay_set_mirror(struct dq_overlay *o, int (*ensure)(void *, dev_t),
    void *arg)
{

	o->o_ensure = ensure;
	o->o_ensure_arg = arg;
	return (0);
}

/*
 * The controller unmounted the mirror of dev, or the kernel took it with a
 * forced unmount of the host mount: the next REAL into a mount of that
 * device asks the mirror callback again.  0, or ENOENT when dev was not
 * recorded.
 */
int
dq_overlay_mirror_forget(struct dq_overlay *o, dev_t dev)
{
	size_t i;
	int error;

	error = ENOENT;
	pthread_mutex_lock(&o->o_mirmtx);
	for (i = 0; i < o->o_nmirrored; i++)
		if (o->o_mirrored[i] == dev) {
			o->o_mirrored[i] = o->o_mirrored[--o->o_nmirrored];
			error = 0;
			break;
		}
	pthread_mutex_unlock(&o->o_mirmtx);
	if (error != 0) {
		errno = error;
		return (-1);
	}
	return (0);
}

int
dq_overlay_set_interpreters(struct dq_overlay *o, const char *const *paths)
{
	char **list;
	size_t i, n;

	for (n = 0; paths != NULL && paths[n] != NULL; n++)
		;
	if (paths == NULL) {
		list = NULL;
	} else {
		if ((list = calloc(n + 1, sizeof(*list))) == NULL)
			return (-1);
		for (i = 0; i < n; i++)
			if ((list[i] = strdup(paths[i])) == NULL) {
				while (i > 0)
					free(list[--i]);
				free(list);
				return (-1);
			}
	}
	if (o->o_interps != NULL) {
		for (i = 0; o->o_interps[i] != NULL; i++)
			free(o->o_interps[i]);
		free(o->o_interps);
	}
	o->o_interps = list;
	return (0);
}

int
dq_overlay_set_crashhook(struct dq_overlay *o, void (*hook)(void *, int),
    void *arg)
{

	o->o_crash = hook;
	o->o_crash_arg = arg;
	return (0);
}

/*
 * A RESOLVE event answered, failing closed: an answer the kernel refused
 * (EINVAL: the event stays in flight) would hold the requester, with no
 * deadline under DQ_QF_NODEADLINE: EIO instead.  ESRCH: the event is
 * gone.  The workers and the copy threads both answer through it.
 */
int
ovl_resolve_answer(struct dq_overlay *o, const struct dq_event *ev)
{
	int error, ret;

	ret = ovl_resolve_event(o, ev);
	if (ret != 0 && errno != ESRCH) {
		error = errno;
		(void)dq_reply_resolve_errno(o->o_q, ev->de_id, EIO);
		errno = error;
	}
	return (ret);
}

int
dq_serve_overlay(struct dq_overlay *o, const struct dq_event *ev,
    const void *body, size_t bodylen)
{
	int ret;

	if (ev->de_op == DQ_OP_RESOLVE) {
		ret = ovl_resolve_answer(o, ev);
		if (atomic_load(&o->o_ended)) {
			errno = ECANCELED;
			return (-1);
		}
		return (ret);
	}
	if (ev->de_object == 0)
		return (dq_serve_file(o->o_q, ev, body, bodylen, -1, NULL));
	return (ovl_object_event(o, ev, body, bodylen));
}

/*
 * The change set (5.8.1): computed from upper and the index.  A copy
 * identical to its base (content hash and metadata) is no change (TO7).
 */
struct ovl_changes {
	struct dq_overlay_change *ch;
	size_t		 n, cap;
	int		 error;
};

static void
ovl_base_out(struct dq_overlay_base *out, const struct ovl_base *b)
{

	memset(out, 0, sizeof(*out));
	out->b_dev = (dev_t)b->b_dev;
	out->b_ino = (ino_t)b->b_ino;
	out->b_gen = b->b_gen;
	out->b_size = (off_t)b->b_size;
	out->b_mtime.tv_sec = b->b_mtime_sec;
	out->b_mtime.tv_nsec = b->b_mtime_nsec;
	out->b_ctime.tv_sec = b->b_ctime_sec;
	out->b_ctime.tv_nsec = b->b_ctime_nsec;
	out->b_mode = (mode_t)b->b_mode;
	out->b_uid = (uid_t)b->b_uid;
	out->b_gid = (gid_t)b->b_gid;
	out->b_flags = b->b_flags;
	out->b_hashed = (int)b->b_hashed;
	memcpy(out->b_sha256, b->b_sha256, sizeof(out->b_sha256));
}

static void
ovl_change(struct ovl_changes *cs, uint32_t kind, const char *path,
    const char *origin, const struct ovl_base *base, const struct stat *ust,
    uint32_t notice)
{
	struct dq_overlay_change *c, *n;

	if (cs->error != 0)
		return;
	if (cs->n == cs->cap) {
		n = reallocarray(cs->ch, cs->cap * 2 + 16, sizeof(*n));
		if (n == NULL) {
			cs->error = ENOMEM;
			return;
		}
		cs->ch = n;
		cs->cap = cs->cap * 2 + 16;
	}
	c = &cs->ch[cs->n];
	memset(c, 0, sizeof(*c));
	c->c_kind = kind;
	c->c_notice = notice;
	c->c_path = strdup(path);
	c->c_origin = origin != NULL ? strdup(origin) : NULL;
	if (c->c_path == NULL || (origin != NULL && c->c_origin == NULL)) {
		free(__DECONST(char *, c->c_path));
		free(__DECONST(char *, c->c_origin));
		cs->error = ENOMEM;
		return;
	}
	if (base != NULL) {
		c->c_hasbase = 1;
		ovl_base_out(&c->c_base, base);
	}
	if (ust != NULL) {
		c->c_hasupper = 1;
		c->c_upper_st = *ust;
	}
	cs->n++;
}

/* A copy still equal to its base: content, owner, mode, flags, size. */
static bool
ovl_copy_identical(struct dq_overlay *o, const char *vpath,
    const struct ovl_node *n, const struct ovl_base *b)
{
	char lt[PATH_MAX], ut[PATH_MAX];
	uint8_t h[32];
	ssize_t ll, ul;
	int fd, lfd;
	bool eq;

	if (n->n_ust.st_uid != b->b_uid || n->n_ust.st_gid != b->b_gid ||
	    (n->n_ust.st_mode & (S_IFMT | ALLPERMS)) !=
	    (b->b_mode & (S_IFMT | ALLPERMS)) ||
	    n->n_ust.st_flags != b->b_flags)
		return (false);
	if (S_ISLNK(n->n_ust.st_mode)) {
		/* The base's target is the lower link's (never written). */
		ul = readlinkat(o->o_upperfd, ovl_urel(vpath), ut, sizeof(ut));
		ll = n->n_lrel[0] != '\0' ? readlinkat(o->o_lowerfd, n->n_lrel,
		    lt, sizeof(lt)) : -1;
		return (ul >= 0 && ul == ll && memcmp(ut, lt, ul) == 0);
	}
	if (!S_ISREG(n->n_ust.st_mode))
		return (true);
	if ((uint64_t)n->n_ust.st_size != b->b_size || !b->b_hashed)
		return (false);
	fd = openat(o->o_upperfd, ovl_urel(vpath), O_RDONLY | O_NOFOLLOW |
	    O_CLOEXEC | O_RESOLVE_BENEATH);
	if (fd < 0)
		return (false);
	eq = ovl_sha256_fd(fd, h) == 0 && memcmp(h, b->b_sha256,
	    sizeof(h)) == 0;
	/* ACL and extended attributes: as the lower node has them now. */
	if (eq && n->n_lrel[0] != '\0') {
		lfd = openat(o->o_lowerfd, n->n_lrel, O_RDONLY | O_NOFOLLOW |
		    O_CLOEXEC);
		eq = lfd >= 0 && ovl_meta_equal(lfd, &n->n_lst, fd,
		    &n->n_ust, false) == 0;
		if (lfd >= 0)
			close(lfd);
	}
	close(fd);
	return (eq);
}

static void
ovl_changes_dir(struct dq_overlay *o, struct ovl_changes *cs,
    const char *vpath)
{
	struct ovl_entry *e, ec;
	struct ovl_node n;
	struct dirent *de;
	char cv[PATH_MAX];
	bool white, copy, redirect;
	DIR *d;
	int fd, lfd, ufd;

	fd = openat(o->o_upperfd, ovl_urel(vpath), O_RDONLY | O_DIRECTORY |
	    O_NOFOLLOW | O_CLOEXEC | O_RESOLVE_BENEATH);
	if (fd < 0 || (d = fdopendir(fd)) == NULL) {
		if (fd >= 0)
			close(fd);
		cs->error = errno;
		return;
	}
	while (cs->error == 0 && (de = readdir(d)) != NULL) {
		if (strcmp(de->d_name, ".") == 0 ||
		    strcmp(de->d_name, "..") == 0 ||
		    (strcmp(vpath, "/") == 0 &&
		    strcmp(de->d_name, OVL_TMPDIR) == 0))
			continue;
		ovl_join(cv, sizeof(cv), vpath, de->d_name);
		pthread_rwlock_rdlock(&o->o_idxlock);
		e = ovl_map_get(&o->o_map, cv);
		memset(&ec, 0, sizeof(ec));
		if (e != NULL)
			ec = *e;
		pthread_rwlock_unlock(&o->o_idxlock);
		/*
		 * After dq_overlay_quiesce() nothing can complete a pending
		 * change: the set would silently lack it.
		 */
		if ((ec.e_flags & OVL_E_PENDING) != 0 && o->o_copythr == NULL) {
			cs->error = EBUSY;
			break;
		}
		if ((ec.e_flags & (OVL_E_TRANSIENT | OVL_E_PENDING)) != 0)
			continue;
		if (ovl_node_get(o, cv, &n) != 0 || !n.n_upper)
			continue;
		white = (ec.e_flags & OVL_E_WHITEOUT) != 0;
		copy = (ec.e_flags & OVL_E_COPYUP) != 0;
		redirect = (ec.e_flags & OVL_E_REDIRECT) != 0;
		if (S_ISSOCK(n.n_ust.st_mode))
			continue;	/* never applied (5.5.2) */
		if (S_ISDIR(n.n_ust.st_mode)) {
			if (redirect)
				ovl_change(cs, DQ_OVERLAY_C_REDIRECT, cv,
				    ec.e_origin, &ec.e_obase, &n.n_ust, 0);
			if (n.n_ldir) {
				/* A copied-up directory: its attributes. */
				lfd = openat(o->o_lowerfd, n.n_lrel[0] !=
				    '\0' ? n.n_lrel : ".", O_RDONLY |
				    O_DIRECTORY | O_CLOEXEC);
				ufd = openat(o->o_upperfd, ovl_urel(cv),
				    O_RDONLY | O_DIRECTORY | O_NOFOLLOW |
				    O_CLOEXEC | O_RESOLVE_BENEATH);
				if (lfd < 0 || ufd < 0 || ovl_meta_equal(lfd,
				    &n.n_lst, ufd, &n.n_ust, false) != 0) {
					struct ovl_base b;

					ovl_base_from_stat(&b, &n.n_lst);
					ovl_change(cs, DQ_OVERLAY_C_META, cv,
					    NULL, copy ? &ec.e_cbase : &b,
					    &n.n_ust, 0);
				}
				if (lfd >= 0)
					close(lfd);
				if (ufd >= 0)
					close(ufd);
			} else if (!redirect)
				ovl_change(cs, DQ_OVERLAY_C_CREATED, cv, NULL,
				    white ? &ec.e_wbase : NULL, &n.n_ust, 0);
			ovl_changes_dir(o, cs, cv);
			continue;
		}
		if (copy) {
			if (!ovl_copy_identical(o, cv, &n, &ec.e_cbase))
				ovl_change(cs, DQ_OVERLAY_C_MODIFIED, cv, NULL,
				    &ec.e_cbase, &n.n_ust, 0);
		} else if (white)
			ovl_change(cs, DQ_OVERLAY_C_MODIFIED, cv, NULL,
			    &ec.e_wbase, &n.n_ust, 0);
		else
			ovl_change(cs, DQ_OVERLAY_C_CREATED, cv, NULL, NULL,
			    &n.n_ust, 0);
	}
	closedir(d);
}

static int
ovl_change_cmp(const void *a, const void *b)
{
	const struct dq_overlay_change *x = a, *y = b;
	int c;

	c = strcmp(x->c_path, y->c_path);
	return (c != 0 ? c : (int)x->c_kind - (int)y->c_kind);
}

int
dq_overlay_changes(struct dq_overlay *o,
    int (*cb)(void *, const struct dq_overlay_change *), void *arg)
{
	struct ovl_changes cs;
	struct ovl_notice *nt;
	struct ovl_entry *e;
	struct stat st;
	size_t i;
	int ret;

	memset(&cs, 0, sizeof(cs));
	ovl_changes_dir(o, &cs, "/");
	/* Deleted lower names: whiteouts upper does not fill. */
	pthread_rwlock_rdlock(&o->o_idxlock);
	for (i = 0; i < o->o_map.m_size && cs.error == 0; i++)
		for (e = o->o_map.m_tab[i]; e != NULL; e = e->e_next)
			if ((e->e_flags & OVL_E_PENDING) != 0 &&
			    o->o_copythr == NULL)
				cs.error = EBUSY;	/* quiesced, not complete */
			else if ((e->e_flags & (OVL_E_WHITEOUT |
			    OVL_E_BYREDIRECT)) == OVL_E_WHITEOUT &&
			    fstatat(o->o_upperfd, ovl_urel(e->e_path), &st,
			    AT_SYMLINK_NOFOLLOW | AT_RESOLVE_BENEATH) != 0)
				ovl_change(&cs, DQ_OVERLAY_C_DELETED, e->e_path,
				    NULL, &e->e_wbase, NULL, 0);
	STAILQ_FOREACH(nt, &o->o_gone, n_link)
		ovl_change(&cs, DQ_OVERLAY_C_DELETED, nt->n_path, NULL,
		    &nt->n_base, NULL, 0);
	STAILQ_FOREACH(nt, &o->o_notices, n_link)
		ovl_change(&cs, DQ_OVERLAY_C_NOTICE, nt->n_path, NULL, NULL,
		    NULL, nt->n_code);
	pthread_rwlock_unlock(&o->o_idxlock);
	ret = 0;
	if (cs.error == 0) {
		qsort(cs.ch, cs.n, sizeof(*cs.ch), ovl_change_cmp);
		for (i = 0; i < cs.n && ret == 0; i++)
			ret = cb(arg, &cs.ch[i]);
	}
	for (i = 0; i < cs.n; i++) {
		free(__DECONST(char *, cs.ch[i].c_path));
		free(__DECONST(char *, cs.ch[i].c_origin));
	}
	free(cs.ch);
	if (cs.error != 0) {
		errno = cs.error;
		return (-1);
	}
	return (ret);
}

/*
 * Wait for every queued copy and rename fill to finish, then stop the copy
 * threads.  After it nothing the overlay owns writes under upper or the
 * index; dq_overlay_changes() then refuses (EBUSY) an entry still pending.
 * Idempotent; dq_overlay_destroy() calls it too.
 */
void
dq_overlay_quiesce(struct dq_overlay *o)
{

	if (o != NULL)
		ovl_copy_stop(o);
}

void
dq_overlay_destroy(struct dq_overlay *o)
{
	struct ovl_obj *ob;
	size_t i;

	if (o == NULL)
		return;
	ovl_copy_stop(o);
	ovl_index_close(o);
	while ((ob = LIST_FIRST(&o->o_objs)) != NULL) {
		LIST_REMOVE(ob, ob_link);
		ovl_obj_rele(ob);
	}
	ovl_map_free(&o->o_map);
	if (o->o_lockstate != NULL)
		dq_serve_state_destroy(o->o_lockstate);
	if (o->o_interps != NULL) {
		for (i = 0; o->o_interps[i] != NULL; i++)
			free(o->o_interps[i]);
		free(o->o_interps);
	}
	free(o->o_mirrored);
	free(o->o_grp);
	free(o->o_lower_real);
	free(o->o_upper_real);
	free(o->o_dev_real);
	pthread_rwlock_destroy(&o->o_idxlock);
	pthread_rwlock_destroy(&o->o_renamelock);
	pthread_mutex_destroy(&o->o_appmtx);
	pthread_cond_destroy(&o->o_appcv);
	pthread_cond_destroy(&o->o_donecv);
	pthread_mutex_destroy(&o->o_dirmtx);
	pthread_mutex_destroy(&o->o_objlock);
	pthread_mutex_destroy(&o->o_mirmtx);
	pthread_mutex_destroy(&o->o_grpmtx);
	pthread_mutex_destroy(&o->o_copylock);
	pthread_cond_destroy(&o->o_copycv);
	free(o);
}
