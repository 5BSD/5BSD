/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * libdq: dq_serve_tree(), the controller of the served-tree oracle (D173),
 * stage 1c-iii-a mode: every start stays real.  A directory tree held open
 * at rootfd (the backing tree) is presented at a real-namespace directory
 * (the prefix).  A RESOLVE whose path, made absolute with the event's
 * start hint and normalized, names something under the prefix is answered
 * from the backing tree: open with FD (a served regular file), stat,
 * access and realpath with ATTR, readlink with LINK, chmod, chown,
 * utimes, chflags and truncate with FD of the target (the kernel applies
 * D96; the object's SETATTR follows), and the mutating operations with OK
 * after performing them.  A served object's di_path is the real-namespace
 * name the process resolved, never the backing path (D174's real-root
 * contract).  Everything else is PASSed: names outside the prefix, the
 * kernel's own lookups, non-regular objects, and every event whose accept
 * set lacks the kind the answer would need.
 *
 * Stage 1c-iii-b mode (DQ_TREE_F_SERVED): dq_tree_root() mints the tree's
 * root as a served directory, a lookup start for the attached processes
 * that inherit it.  A lookup from a served start (DQ_START_SERVED, whose
 * hint is the start's presented path) is answered as above, never PASS:
 * directories are served (FD of a DIR, READDIR from getdirentries(2) of
 * the backing directory, cookies being its offsets), a final symbolic
 * link under O_PATH | O_NOFOLLOW is a served SYMLINK, and a device, FIFO
 * or socket node, an AF_UNIX connect or bind, a name outside the prefix,
 * and the operations the tree does not serve are answered REAL with the
 * real path (the backing path for names under the prefix), when the
 * event accepts it.  A symbolic link in the backing tree leading out of
 * the prefix is followed by REAL too.  DQ_TREE_F_EXEC_REAL answers exec,
 * and an O_EXEC open of a regular file, REAL as well.
 *
 * Stage 1c-iii-c (DQ_TREE_F_ROOT, with DQ_TREE_F_SERVED): the attached
 * processes' served roots are directories of the tree (ATTACH's
 * da_rootfd, or a chroot answered with one).  Each event names the
 * process's own root (drs_root and its path, D184), possibly nested
 * inside the tree.  A lookup from a served start is walked inside the
 * tree as chroot(2) walks it from that root: absolute names and a backing
 * symbolic link's absolute target start at it, and ".." stops at it (the
 * controller clamps; the kernel's guard refuses any answer outside it,
 * D174).  A root outside the tree, or a served start whose hint is
 * missing or not its own path, is EIO, never walked from the real "/".
 * CHDIR and CHROOT of a directory are answered FD of a served DIR
 * (ENOTDIR for anything else), and the exec interpreter's consultation at
 * the served root (EXEC_INTERP, D175) REAL of the backing interpreter, so
 * the interpreter comes from the tree.  A real-start name outside the
 * tree is EACCES unless DQ_TREE_F_OUTSIDE_PASS PASSes it.
 *
 * DQ_TREE_F_SWAP (C6, owner Q5 "real files first", with Q1 = (b)): an
 * open of a regular file (not O_PATH) is answered SWAP with the backing
 * file, opened afresh with the request's flags (dq_tree_swap_ok,
 * dq_tree_swap_oflags, dq_tree_swap), wherever the event takes SWAP; the
 * rest stays as above, and without the flag every open is served (the
 * oracle's reference).
 */

#include <sys/param.h>
#include <sys/event.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/user.h>

#include <errno.h>
#include <fcntl.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "libdq.h"
#include "libdq_walk.h"

struct dq_tree_obj {
	uint64_t		 to_id;
	int			 to_fd;		/* the backing file */
	uint32_t		 to_kind;	/* DQ_KIND_* */
	struct dq_ident_file	 to_ident;
};

struct dq_tree {
	int			 t_q;
	int			 t_rootfd;
	uint32_t		 t_flags;
	char			 t_prefix[PATH_MAX];
	size_t			 t_prefixlen;
	char			 t_realroot[PATH_MAX]; /* rootfd's real path */
	struct dq_serve_state	*t_state;
	struct dq_tree_obj	**t_objs;
	size_t			 t_nobjs, t_cap;
	_Atomic uint64_t	 t_groups_unknown;	/* C14 counters */
	_Atomic uint64_t	 t_owner_kept;
};

/* The backing tree, confined: every *at below rootfd resolves beneath it. */
#define	DQ_TREE_AT	AT_RESOLVE_BENEATH
#define	DQ_TREE_O	(O_RESOLVE_BENEATH | O_CLOEXEC)

/* readlinkat(2) of a backing node through a confined O_PATH open. */
static ssize_t
dq_tree_readlink(struct dq_tree *t, const char *rel, char *buf, size_t len)
{
	ssize_t n;
	int error, fd;

	fd = openat(t->t_rootfd, rel, O_PATH | O_NOFOLLOW | DQ_TREE_O);
	if (fd < 0)
		return (-1);
	n = readlinkat(fd, "", buf, len);
	error = errno;
	close(fd);
	errno = error;
	return (n);
}

/*
 * The directory holding a backing path and its last component, for the
 * operations with no confining flag (mkdirat, mkfifoat, mknodat,
 * symlinkat, renameat, linkat's second path): the parent is opened
 * O_RESOLVE_BENEATH, and the name has no '/' (tr_rel never holds "..").
 */
static int
dq_tree_parent(struct dq_tree *t, const char *rel, int *dfdp,
    const char **namep)
{
	char parent[PATH_MAX];
	const char *slash;

	slash = strrchr(rel, '/');
	if (slash == NULL) {
		strlcpy(parent, ".", sizeof(parent));
		*namep = rel;
	} else {
		if ((size_t)(slash - rel) >= sizeof(parent))
			return (ENAMETOOLONG);
		memcpy(parent, rel, slash - rel);
		parent[slash - rel] = '\0';
		*namep = slash + 1;
	}
	*dfdp = openat(t->t_rootfd, parent, O_RDONLY | O_DIRECTORY |
	    DQ_TREE_O);
	return (*dfdp < 0 ? errno : 0);
}

/* The tree as a view of the walker (libdq_walk.h): its backing directory. */
static int
dq_tree_wlstat(void *arg, const char *rel, struct stat *st)
{
	struct dq_tree *t = arg;

	if (rel[0] == '\0')
		return (fstat(t->t_rootfd, st));
	return (fstatat(t->t_rootfd, rel, st, AT_SYMLINK_NOFOLLOW |
	    DQ_TREE_AT));
}

static ssize_t
dq_tree_wreadlink(void *arg, const char *rel, char *buf, size_t len)
{

	return (dq_tree_readlink(arg, rel, buf, len));
}

/*
 * Is the backing directory a ".." leaves on a local file system
 * (nameicap_check_dotdot's MNT_LOCAL test, round 4)?
 */
static bool
dq_tree_wdir_local(void *arg, const char *rel)
{
	struct dq_tree *t = arg;
	struct statfs sfs;
	int fd, rv;

	fd = openat(t->t_rootfd, rel[0] != '\0' ? rel : ".",
	    O_PATH | O_DIRECTORY | DQ_TREE_O);
	if (fd < 0)
		return (true);	/* the lookup itself will fail */
	rv = fstatfs(fd, &sfs);
	close(fd);
	return (rv != 0 || (sfs.f_flags & MNT_LOCAL) != 0);
}

static const struct dq_walk_ops dq_tree_wops = {
	.wo_lstat = dq_tree_wlstat,
	.wo_readlink = dq_tree_wreadlink,
	.wo_dir_local = dq_tree_wdir_local,
};

/*
 * The requester's DAC in the backing tree (C14, D196): dq_access() with
 * the event's credential, a refusal for want of the groups not posted
 * counted.  Mode bits only (dq(4), libdq(3)).
 */
static int
dq_tree_access(struct dq_tree *t, const struct dq_cred *cred,
    const struct stat *st, int mode)
{
	int error, flags;

	error = dq_access(cred, st, mode, &flags);
	if ((flags & DQ_ACCESS_F_GROUPS_UNKNOWN) != 0)
		atomic_fetch_add(&t->t_groups_unknown, 1);
	return (error);
}

struct dq_tree_srch {
	struct dq_tree		*s_t;
	const struct dq_cred	*s_cred;
};

/* The walker's search check: X_OK on the backing directory rel. */
static int
dq_tree_search(void *arg, const char *rel)
{
	struct dq_tree_srch *s = arg;
	struct stat st;

	if (fstatat(s->s_t->t_rootfd, rel[0] != '\0' ? rel : ".", &st,
	    AT_SYMLINK_NOFOLLOW | DQ_TREE_AT) != 0)
		return (errno);
	if (!S_ISDIR(st.st_mode))
		return (ENOTDIR);
	return (dq_tree_access(s->s_t, s->s_cred, &st, X_OK));
}

/*
 * dq_walk_lookup() over the backing tree (libdq_walk.c says how), with the
 * requester's search permission on every directory walked (cred NULL:
 * none checked).
 */
static int
dq_tree_lookup(struct dq_tree *t, const struct dq_cred *cred,
    const char *path, const char *start, bool startvalid, bool follow,
    uint32_t rf, const char *rootv, struct dq_walk_res *res, bool *minep)
{
	struct dq_tree_srch s;
	struct dq_walk w;

	w.w_ops = &dq_tree_wops;
	w.w_arg = t;
	w.w_prefix = t->t_prefix;
	w.w_prefixlen = t->t_prefixlen;
	w.w_follow_out = (t->t_flags & DQ_TREE_F_SERVED) != 0;
	s.s_t = t;
	s.s_cred = cred;
	w.w_search = cred != NULL ? dq_tree_search : NULL;
	w.w_sarg = &s;
	return (dq_walk_lookup(&w, path, start, startvalid, follow, rf, rootv,
	    res, minep));
}

static void
dq_tree_mntonname(const struct dq_tree *t, char *mnt, size_t size)
{
	char tmp[PATH_MAX];
	const char *below;
	size_t rlen;
	int n;

	rlen = strlen(t->t_realroot);
	if (rlen > 0 && strncmp(mnt, t->t_realroot, rlen) == 0 &&
	    (rlen == 1 || mnt[rlen] == '\0' || mnt[rlen] == '/')) {
		below = rlen == 1 ? mnt + 1 : mnt + rlen;
		if (*below == '/')
			below++;
		if (*below == '\0')
			n = snprintf(tmp, sizeof(tmp), "%s", t->t_prefix);
		else
			n = snprintf(tmp, sizeof(tmp), "%s/%s",
			    t->t_prefixlen == 1 ? "" : t->t_prefix, below);
		if (n > 0 && (size_t)n < size) {
			strlcpy(mnt, tmp, size);
			return;
		}
	} else if (rlen > 0 && strcmp(t->t_prefix, t->t_realroot) == 0)
		return;
	strlcpy(mnt, "/", size);
}

/* The identity of a backing node, presented under its resolved name. */
static int
dq_tree_ident(struct dq_tree *t, const struct dq_walk_res *res,
    struct dq_ident_file *ident)
{
	struct statfs sfs;
	int fd, error;

	fd = openat(t->t_rootfd, res->tr_rel, O_PATH | O_NOFOLLOW | DQ_TREE_O);
	if (fd < 0)
		return (errno);
	error = 0;
	if (fstatfs(fd, &sfs) != 0)
		error = errno;
	else {
		dq_tree_mntonname(t, sfs.f_mntonname, sizeof(sfs.f_mntonname));
		/*
		 * pathconf(2) values, as dq_ident_from_lstat gives them:
		 * fpathconf(2) answers through the O_PATH | O_NOFOLLOW
		 * descriptor's vnode, a symbolic link's for a link, as
		 * lpathconf(2) does.  A directory without them makes
		 * pathconf(2) EINVAL (sysconf(_SC_TTY_NAME_MAX) asks "/dev/").
		 */
		if (dq_ident_from_stat(ident, res->tr_name, &res->tr_st, &sfs,
		    fd) != 0)
			error = errno;
	}
	close(fd);
	return (error);
}

static int
dq_tree_add(struct dq_tree *t, uint64_t id, int fd, uint32_t kind,
    const struct dq_ident_file *ident)
{
	struct dq_tree_obj **n, *o;

	if (t->t_nobjs == t->t_cap) {
		n = reallocarray(t->t_objs, t->t_cap * 2 + 8, sizeof(*n));
		if (n == NULL)
			return (-1);
		t->t_objs = n;
		t->t_cap = t->t_cap * 2 + 8;
	}
	o = malloc(sizeof(*o));
	if (o == NULL)
		return (-1);
	o->to_id = id;
	o->to_fd = fd;
	o->to_kind = kind;
	o->to_ident = *ident;
	t->t_objs[t->t_nobjs++] = o;
	return (0);
}

static struct dq_tree_obj *
dq_tree_find(struct dq_tree *t, uint64_t id, size_t *ip)
{
	size_t i;

	for (i = 0; i < t->t_nobjs; i++) {
		if (t->t_objs[i]->to_id == id) {
			if (ip != NULL)
				*ip = i;
			return (t->t_objs[i]);
		}
	}
	return (NULL);
}

/*
 * Mint the answer: the backing file open for what the object will need,
 * kept in the table under the id the kernel returned.  A directory's
 * backing descriptor reads its entries; a symbolic link's is O_PATH and
 * the answer carries its target.
 */
static int
dq_tree_reply_fd(struct dq_tree *t, uint64_t evid,
    const struct dq_walk_res *res, bool write, uint32_t mflags)
{
	struct dq_ident_file *ident;
	struct dq_policy pol;
	char tgt[PATH_MAX];
	uint64_t id;
	ssize_t n;
	uint32_t kind;
	int fd, error;

	kind = S_ISDIR(res->tr_st.st_mode) ? DQ_KIND_DIR :
	    S_ISLNK(res->tr_st.st_mode) ? DQ_KIND_SYMLINK : DQ_KIND_FILE;
	if (kind == DQ_KIND_DIR)
		fd = openat(t->t_rootfd, res->tr_rel, O_RDONLY | O_DIRECTORY |
		    O_NOFOLLOW | DQ_TREE_O);
	else if (kind == DQ_KIND_SYMLINK) {
		fd = openat(t->t_rootfd, res->tr_rel, O_PATH | O_NOFOLLOW |
		    DQ_TREE_O);
		n = fd < 0 ? -1 : readlinkat(fd, "", tgt, sizeof(tgt) - 1);
		/* An empty target is a link too (readlink(2) returns 0). */
		if (n < 0) {
			error = errno;
			if (fd >= 0)
				close(fd);
			return (dq_reply_resolve_errno(t->t_q, evid, error));
		}
		tgt[n] = '\0';
	} else {
		fd = openat(t->t_rootfd, res->tr_rel,
		    (write ? O_RDWR : O_RDONLY) | O_NOFOLLOW | DQ_TREE_O);
		if (fd < 0 && !write)
			fd = openat(t->t_rootfd, res->tr_rel, O_RESOLVE_BENEATH |
			    O_PATH |
			    O_NOFOLLOW | O_CLOEXEC);
	}
	if (fd < 0)
		return (dq_reply_resolve_errno(t->t_q, evid, errno));
	ident = malloc(sizeof(*ident));
	if (ident == NULL) {
		close(fd);
		return (-1);
	}
	error = dq_tree_ident(t, res, ident);
	if (error != 0) {
		free(ident);
		close(fd);
		return (dq_reply_resolve_errno(t->t_q, evid, error));
	}
	if (kind == DQ_KIND_FILE)
		dq_policy_default(&pol);
	else
		dq_policy_default_dir(&pol);
	pol.dp_events = DQ_EVENTS_CLOSE;
	/*
	 * Extended attributes from the backing file (a symbolic link's
	 * through its O_PATH descriptor); no ACLs: no served access check
	 * evaluates one yet (C20 review 1 H1).
	 */
	pol.dp_events |= DQ_EVENTS_EXTATTR;
	if ((t->t_flags & DQ_TREE_F_WRITE) != 0 && write &&
	    kind == DQ_KIND_FILE) {
		pol.dp_write = DQ_EVENT;
		mflags |= DQ_MINT_F_WRITE;
	}
	id = 0;
	if ((kind == DQ_KIND_SYMLINK ?
	    dq_reply_resolve_fd_symlink(t->t_q, evid, ident, &pol, tgt, &id,
	    NULL) :
	    dq_reply_resolve_fd(t->t_q, evid, kind, mflags, ident, &pol, &id,
	    NULL)) != 0) {
		error = errno;
		free(ident);
		close(fd);
		/* Never leave the event in flight: the requester gets EIO. */
		if (error == ESRCH)
			return (0);
		return (dq_reply_resolve_errno(t->t_q, evid, EIO));
	}
	if (dq_tree_add(t, id, fd, kind, ident) != 0)
		close(fd);	/* its CLOSE finds nothing */
	free(ident);
	return (0);
}

/*
 * DQ_TREE_F_SWAP (C6, owner Q5 with Q1 = (b)): may the regular file an
 * open names be handed over by substitution (DQ_RESOLVE_SWAP) instead of
 * served?  The event must take SWAP (the kernel withholds it from a
 * restricted lookup from a served start and from a caller that takes the
 * file itself), and the request must be one a regular file answers (no
 * O_DIRECTORY, no trailing slash: open_swap_admit would refuse the file
 * EFTYPE).
 *
 * The baseline is the fully served mode, where every data operation is
 * already this process's and the kernel adds the requester-side rules
 * (D195's set-id clear, C11's RLIMIT_FSIZE).  A substituted file keeps
 * the credential of this process's open (dq(4)), and VOP_WRITE runs with
 * it, so a write through it decides PRIV_VFS_RETAINSUGID (ufs_write) by
 * this process, and a file the creating open makes is this process's.
 * So:
 * - an O_PATH open is never substituted: it reads and writes nothing, so
 *   a real file gains it nothing, and what it is for, naming the file to
 *   *at(2) calls (AT_EMPTY_PATH, funlinkat's descriptor check), fstatfs(2)
 *   and the lock release at its close(2), a served root answers only for
 *   a served object: a real descriptor there is a real start (D170's
 *   EDEADLK, the outside rule's EACCES), shows the raw mount name, and
 *   its close releases no served lock (p6s suites_swap);
 * - a read-class open (O_RDONLY without O_TRUNC, O_EXEC) of an existing
 *   file is substituted for any requester: nothing decides by credential
 *   on that file after the open, and the kernel checks the requester's
 *   own MAC and DAC permission before it installs the file
 *   (open_swap_check);
 * - a write-class (FWRITE or O_TRUNC) or creating open only for a
 *   requester whose effective uid is this process's, read at the decision
 *   (a controller that lowers its credential after creating the tree is
 *   compared as it now is), and not 0: equal euid 0 is not equal
 *   privilege (a NOPRIVS, MAC-restricted or jailed root would write and
 *   create with this process's privilege; review 1 M1).  Root requesters'
 *   and other uids' writes stay served, where D195 applies, until the
 *   tree opens as the requester (C14);
 * - and a write-class open of an existing file only while no served
 *   object of the same file (dev, ino) is live in this tree: writes that
 *   reach the backing file past this process would leave that object's
 *   presented size, times and pages stale (review 1 M2).  A served open
 *   made later beside a live substituted writer still sees only what this
 *   process restates (libdq(3)).
 */
static bool
dq_tree_swap_ok(const struct dq_tree *t, const struct dq_event *ev,
    const struct dq_resolve_body *rb, int flags, bool create,
    const struct stat *st)
{
	size_t i;
	uid_t euid;

	if ((t->t_flags & DQ_TREE_F_SWAP) == 0 ||
	    !dq_resolve_accepts(rb, DQ_RESOLVE_SWAP))
		return (false);
	if ((flags & (O_DIRECTORY | O_PATH)) != 0 ||
	    (rb->drs_rflags & DQ_RF_TRAILINGSLASH) != 0)
		return (false);
	if (!create && (flags & O_ACCMODE) == O_RDONLY &&
	    (flags & O_TRUNC) == 0)
		return (true);
	euid = geteuid();
	if (euid == 0 || ev->de_caller.dc_euid != (uint32_t)euid)
		return (false);
	if (!create) {
		for (i = 0; i < t->t_nobjs; i++) {
			if (t->t_objs[i]->to_kind == DQ_KIND_FILE &&
			    t->t_objs[i]->to_ident.di_dev == (uint64_t)st->st_dev &&
			    t->t_objs[i]->to_ident.di_ino == (uint64_t)st->st_ino)
				return (false);
		}
	}
	return (true);
}

/*
 * The flags of the substituting open: the request's access mode and the
 * status flags open_swap_admit compares (FAPPEND, FNONBLOCK, FFSYNC,
 * FDSYNC, O_DIRECT, FASYNC), never O_TRUNC (the kernel truncates after
 * the requester's own write check), never a lock (the program takes its
 * own), with O_CLOEXEC (DQ_TREE_O) and O_CLOFORK so that no image this
 * process execs and no child it forks shares the file.
 * The creating open of an O_CREAT | O_EXCL request with O_SHLOCK or
 * O_EXLOCK takes the requested flock itself, as base's F_FIRSTOPEN does,
 * so the program's lock converts it without waiting.
 * O_PATH never reaches here: dq_tree_swap_ok() serves every O_PATH open.
 */
#define	DQ_TREE_SWAP_OFLAGS	(O_ACCMODE | O_EXEC | O_APPEND | \
	O_NONBLOCK | O_FSYNC | O_DSYNC | O_DIRECT | O_ASYNC)

static int
dq_tree_swap_oflags(int flags, bool create)
{
	int o;

	o = (flags & DQ_TREE_SWAP_OFLAGS) | O_NOFOLLOW | O_RESOLVE_BENEATH |
	    O_CLOEXEC | O_CLOFORK;
	if (create) {
		o |= O_CREAT | O_EXCL;
		if ((flags & (O_CREAT | O_EXCL)) == (O_CREAT | O_EXCL))
			o |= flags & (O_SHLOCK | O_EXLOCK);
	}
	return (o);
}

/*
 * Hand fd over (DQ_RESOLVE_SWAP).  True: answered, *retp the result (the
 * kernel closed fd with the take, or the event was gone and fd is closed
 * here).  False: the kernel refused the file or the reply, the event is
 * still in flight and fd is closed here; the caller serves the open, as
 * the fully served mode would.
 */
static bool
dq_tree_swap(struct dq_tree *t, uint64_t evid, int fd, bool created,
    int *retp)
{
	int error;

	if (dq_reply_resolve_swap(t->t_q, evid, fd,
	    created ? DQ_SWAP_F_CREATED : 0) == 0) {
		*retp = 0;
		return (true);
	}
	error = errno;
	if (error == ECANCELED) {
		/* Taken, the program gone: fd went with the take. */
		*retp = 0;
		return (true);
	}
	close(fd);
	if (error == ESRCH) {
		errno = error;
		*retp = -1;
		return (true);
	}
	return (false);
}

/*
 * The real path of a normalized name (iii-b): under the prefix, the
 * backing node's (rootfd's real path and the backing path); outside it,
 * the name itself, which is a real-namespace name.
 */
static int
dq_tree_realpath(const struct dq_tree *t, const char *norm, char *out,
    size_t outlen)
{
	const char *below;
	char tmp[PATH_MAX * 2];

	below = dq_walk_below(t->t_prefix, t->t_prefixlen, norm);
	if (below == NULL)
		return (strlcpy(out, norm, outlen) >= outlen ? ENAMETOOLONG : 0);
	if (t->t_realroot[0] == '\0')
		return (EIO);
	snprintf(tmp, sizeof(tmp), "%s/%s", t->t_realroot, below);
	return (dq_walk_normalize(tmp, out, outlen));
}

/*
 * What a name the tree does not serve gets (iii-b): PASS when the event
 * takes it (a real start), else REAL of the real path when it takes that,
 * else the errno (ENOTCAPABLE for a restricted lookup, where the real
 * namespace cannot be reached).
 */
static int
dq_tree_unserved(struct dq_tree *t, uint64_t evid,
    const struct dq_resolve_body *rb, const char *norm, int error)
{
	char real[PATH_MAX];

	if (dq_resolve_accepts(rb, DQ_RESOLVE_PASS))
		return (dq_reply_resolve_pass(t->t_q, evid));
	if (norm != NULL && dq_resolve_accepts(rb, DQ_RESOLVE_REAL) &&
	    dq_tree_realpath(t, norm, real, sizeof(real)) == 0)
		return (dq_reply_resolve_real(t->t_q, evid, real));
	if ((rb->drs_rflags & (DQ_RF_STRICTREL | DQ_RF_BENEATH |
	    DQ_RF_RINROOT)) != 0)
		error = ENOTCAPABLE;
	if (error <= 0 || !dq_resolve_errno_allowed_ev(rb, error))
		error = EIO;
	return (dq_reply_resolve_errno(t->t_q, evid, error));
}

/*
 * A lookup's errno, by the event's set for the file system of its start,
 * as the kernel classes it (dq_resolve_reply_errno_allowed; audit fix
 * review 1 F4): from a served start of this tree, the file system that
 * object was presented on (over a fusefs or NFS backing a daemon's or a
 * server's errno passes as FreeBSD passes it); from a real start, or a
 * served start this tree did not mint, the local sets.
 */
static int
dq_tree_errno(struct dq_tree *t, uint64_t evid,
    const struct dq_resolve_body *rb, int error)
{
	const struct dq_tree_obj *o;

	o = rb->drs_start_kind == DQ_START_SERVED ?
	    dq_tree_find(t, rb->drs_start, NULL) : NULL;
	if (error > 0 && !(o != NULL ?
	    dq_resolve_errno_allowed_ev_fs(rb,
	    o->to_ident.di_statfs.ds_fstypename, error) :
	    dq_resolve_errno_allowed_ev(rb, error)))
		error = EIO;
	if (error <= 0)
		error = EIO;
	return (dq_reply_resolve_errno(t->t_q, evid, error));
}

/*
 * After a namespace change (ux-5, D198): the identity of the backing file
 * of (dev, ino) as it now is, built fresh from fstat(2) and fstatfs(2) of
 * the backing file (its link count and change time, and its st_ino, which
 * an msdosfs rename moves with the directory entry, so a file that takes
 * the old entry is not a sibling of theirs: audit fix review 1 F10, as
 * msdosfs_rename rehashes the vnode in the same call), with the presented
 * statfs kept and a renamed entry's new path, pushed with SETIDENT before
 * the operation is answered.  Every field is the backing file's own: a
 * tree object's cached copy may be older than another object's write, and
 * SETIDENT applies to the identity's whole group (C10), so a stale size
 * pushed through one object would shrink every sibling and drop a
 * mapping's dirty pages (C10 review 1 H2).  One push per identity: the
 * kernel applies it to the group.  An object whose st_ino the change
 * moved is pushed too (each object of the old key moves to the new one
 * only with an answer of its own).  Every tree object of the identity
 * takes the fresh copy.
 */
static void
dq_tree_refresh_ident(struct dq_tree *t, dev_t dev, ino_t ino,
    const char *newpath)
{
	struct dq_tree_obj *o;
	struct dq_ident_file *id;
	struct statfs sfs;
	struct stat st;
	size_t i;
	bool pushed;

	id = NULL;
	pushed = false;
	for (i = 0; i < t->t_nobjs; i++) {
		o = t->t_objs[i];
		if (o->to_ident.di_dev != (uint64_t)dev ||
		    o->to_ident.di_ino != (uint64_t)ino)
			continue;
		if (id == NULL) {
			if (fstat(o->to_fd, &st) != 0 ||
			    fstatfs(o->to_fd, &sfs) != 0 ||
			    (id = malloc(sizeof(*id))) == NULL)
				return;
			if (dq_ident_from_stat(id, newpath != NULL &&
			    strlen(newpath) < sizeof(id->di_path) ? newpath :
			    o->to_ident.di_path, &st, &sfs, o->to_fd) == -1) {
				free(id);
				return;
			}
			id->di_statfs = o->to_ident.di_statfs;
		}
		if (!pushed || id->di_ino != o->to_ident.di_ino) {
			/* An object the program closed since needs nothing. */
			if (dq_set_ident(t->t_q, o->to_id, id) == 0 ||
			    errno == ESRCH)
				pushed = true;
		}
		o->to_ident = *id;
	}
	free(id);
}

/* A note on every object of a backing file's identity (D198). */
static void
dq_tree_note(struct dq_tree *t, const struct stat *st, uint32_t note)
{

	if (note != 0)
		(void)dq_push_notify_ident(t->t_q, (uint64_t)st->st_dev,
		    (uint64_t)st->st_ino, note);
}

/*
 * The notes of a namespace change the kernel cannot raise (ux-5, D198), as
 * FreeBSD's vop post hooks raise them (vfs_subr.c): the parents' (the
 * kernel raises them only for a name that is one component of a served
 * start; a second one is harmless), the removed, renamed, replaced or
 * linked entry's, and the identities those entries now present.  before
 * and before2 are the entries as they were (tr_exists, tr_st).
 */
static void
dq_tree_notes(struct dq_tree *t, const struct dq_resolve_body *rb,
    const struct dq_walk_res *res, const struct dq_walk_res *res2,
    int dfd, int dfd2)
{
	struct stat d, d2;
	uint32_t hint;
	bool fdir, tdir, same;

	if (fstat(dfd, &d) != 0)
		return;
	if (dfd2 >= 0 && fstat(dfd2, &d2) != 0)
		return;
	switch (rb->drs_op) {
	case DQ_ROP_MKDIR:
	case DQ_ROP_RMDIR:
		dq_tree_note(t, &d, NOTE_WRITE | NOTE_LINK);
		break;
	case DQ_ROP_MKFIFO:
	case DQ_ROP_MKNOD:
	case DQ_ROP_SYMLINK:
	case DQ_ROP_UNLINK:
		dq_tree_note(t, &d, NOTE_WRITE);
		break;
	case DQ_ROP_LINK:
		dq_tree_note(t, &d2, NOTE_WRITE);
		if (res->tr_exists) {
			dq_tree_note(t, &res->tr_st, NOTE_LINK);
			dq_tree_refresh_ident(t, res->tr_st.st_dev,
			    res->tr_st.st_ino, NULL);
		}
		break;
	case DQ_ROP_RENAME:
		/* vop_rename_post. */
		fdir = res->tr_exists && S_ISDIR(res->tr_st.st_mode);
		tdir = res2->tr_exists && S_ISDIR(res2->tr_st.st_mode);
		same = d.st_dev == d2.st_dev && d.st_ino == d2.st_ino;
		hint = NOTE_WRITE;
		if (same) {
			if (tdir)
				hint |= NOTE_LINK;
			dq_tree_note(t, &d, hint);
		} else {
			hint |= NOTE_EXTEND;
			if (fdir)
				hint |= NOTE_LINK;
			dq_tree_note(t, &d, hint);
			if (fdir && tdir)
				hint &= ~NOTE_LINK;
			dq_tree_note(t, &d2, hint);
		}
		if (res->tr_exists) {
			dq_tree_note(t, &res->tr_st, NOTE_RENAME);
			dq_tree_refresh_ident(t, res->tr_st.st_dev,
			    res->tr_st.st_ino, res2->tr_name[0] != '\0' ?
			    res2->tr_name : NULL);
		}
		if (res2->tr_exists && (res2->tr_st.st_dev !=
		    res->tr_st.st_dev || res2->tr_st.st_ino !=
		    res->tr_st.st_ino)) {
			dq_tree_note(t, &res2->tr_st, NOTE_DELETE);
			dq_tree_refresh_ident(t, res2->tr_st.st_dev,
			    res2->tr_st.st_ino, NULL);
		}
		return;
	default:
		break;
	}
	if ((rb->drs_op == DQ_ROP_UNLINK || rb->drs_op == DQ_ROP_RMDIR) &&
	    res->tr_exists) {
		dq_tree_note(t, &res->tr_st, NOTE_DELETE);
		dq_tree_refresh_ident(t, res->tr_st.st_dev, res->tr_st.st_ino,
		    NULL);
	}
}

/* The stat of a backing name's parent directory (C14). */
static int
dq_tree_parent_st(struct dq_tree *t, const char *rel, struct stat *pst)
{
	char parent[PATH_MAX];
	const char *slash;

	slash = strrchr(rel, '/');
	if (slash == NULL)
		strlcpy(parent, ".", sizeof(parent));
	else {
		if ((size_t)(slash - rel) >= sizeof(parent))
			return (ENAMETOOLONG);
		memcpy(parent, rel, slash - rel);
		parent[slash - rel] = '\0';
	}
	return (fstatat(t->t_rootfd, parent, pst, AT_SYMLINK_NOFOLLOW |
	    DQ_TREE_AT) != 0 ? errno : 0);
}

/* Do two backing names have the same parent directory? */
static bool
dq_tree_same_parent(const char *a, const char *b)
{
	const char *sa, *sb;
	size_t la, lb;

	sa = strrchr(a, '/');
	sb = strrchr(b, '/');
	la = sa == NULL ? 0 : (size_t)(sa - a);
	lb = sb == NULL ? 0 : (size_t)(sb - b);
	return (la == lb && strncmp(a, b, la) == 0);
}

/*
 * Creating a name that does not exist (C14): write permission on its
 * parent, as ufs_lookup asks of CREATE and RENAME at the last component.
 */
static int
dq_tree_dac_create(struct dq_tree *t, const struct dq_cred *cred,
    const struct dq_walk_res *res, struct stat *pst)
{
	int error;

	error = dq_tree_parent_st(t, res->tr_rel, pst);
	if (error == 0)
		error = dq_tree_access(t, cred, pst, W_OK);
	return (error);
}

/*
 * Removing (or renaming away, or replacing) an existing name (C14): write
 * permission on its parent, then the sticky rule: in a S_ISTXT directory
 * only the owner of the directory or of the file, or a requester with
 * DQ_SAPRIV_ADMIN, may (ufs_lookup's two VADMIN tests), else EPERM.
 */
static int
dq_tree_dac_remove(struct dq_tree *t, const struct dq_cred *cred,
    const struct dq_walk_res *res)
{
	struct stat pst;
	int error;

	error = dq_tree_parent_st(t, res->tr_rel, &pst);
	if (error == 0)
		error = dq_tree_access(t, cred, &pst, W_OK);
	if (error == 0 && (pst.st_mode & S_ISTXT) != 0 &&
	    cred->dcr_uid != pst.st_uid &&
	    cred->dcr_uid != res->tr_st.st_uid &&
	    (cred->dcr_priv & DQ_SAPRIV_ADMIN) == 0)
		error = EPERM;
	return (error);
}

/*
 * A name the tree created becomes the requester's (C14, ufs_makeinode):
 * its uid and the parent's gid, and S_ISGID cleared unless the requester
 * is in that group or holds DQ_SAPRIV_SETGID.  The name is fd when
 * fd >= 0, else name under dfd (not followed).  0 when given; EACCES,
 * for the caller to undo the creation, when this process cannot change
 * the owner (or clear S_ISGID), unless DQ_TREE_F_OWNER_KEEP lets the
 * name stay this process's (counted in tc_owner_kept).
 */
static int
dq_tree_own(struct dq_tree *t, const struct dq_cred *cred, int fd, int dfd,
    const char *name, const struct stat *pst)
{
	struct stat st;
	int r;

	if (fd >= 0)
		r = fchown(fd, cred->dcr_uid, pst->st_gid);
	else
		r = fchownat(dfd, name, cred->dcr_uid, pst->st_gid,
		    AT_SYMLINK_NOFOLLOW);
	if (r != 0) {
		/*
		 * Base never makes a name another user owns: refused,
		 * unless the controller opted to keep it (counted,
		 * review 1 M1).
		 */
		if ((t->t_flags & DQ_TREE_F_OWNER_KEEP) == 0)
			return (EACCES);
		atomic_fetch_add(&t->t_owner_kept, 1);
		return (0);
	}
	if (dq_cred_groupmember(cred, pst->st_gid) ||
	    (cred->dcr_priv & DQ_SAPRIV_SETGID) != 0)
		return (0);
	r = fd >= 0 ? fstat(fd, &st) : fstatat(dfd, name, &st,
	    AT_SYMLINK_NOFOLLOW);
	if (r == 0 && !S_ISLNK(st.st_mode) && (st.st_mode & S_ISGID) != 0)
		r = fd >= 0 ? fchmod(fd, st.st_mode & ~S_ISGID & ALLPERMS) :
		    fchmodat(dfd, name, st.st_mode & ~S_ISGID & ALLPERMS,
		    AT_SYMLINK_NOFOLLOW);
	return (r != 0 && (t->t_flags & DQ_TREE_F_OWNER_KEEP) == 0 ?
	    EACCES : 0);
}

/*
 * The requester's DAC of a creating or removing operation (C14), in the
 * order the file system decides: the first name's (a missing name to
 * remove is the operation's own ENOENT), then the second's, then a
 * directory moved to another parent needs write permission on itself
 * (ufs_rename, to rewrite its ".."); an existing name to create is the
 * operation's EEXIST.  *createp says the operation makes a new name,
 * whose parent's stat is *pst.
 */
static int
dq_tree_dac_mutate(struct dq_tree *t, const struct dq_cred *cred,
    const struct dq_resolve_body *rb, const struct dq_walk_res *res,
    const struct dq_walk_res *res2, struct stat *pst, bool *createp)
{
	struct stat pst2;
	int error;

	*createp = false;
	switch (rb->drs_op) {
	case DQ_ROP_MKDIR:
	case DQ_ROP_MKFIFO:
	case DQ_ROP_MKNOD:
	case DQ_ROP_SYMLINK:
		if (res->tr_exists)
			return (0);
		*createp = true;
		return (dq_tree_dac_create(t, cred, res, pst));
	case DQ_ROP_UNLINK:
	case DQ_ROP_RMDIR:
		return (res->tr_exists ? dq_tree_dac_remove(t, cred, res) : 0);
	case DQ_ROP_LINK:
		if (!res->tr_exists)
			return (0);
		/* kern_linkat: a directory is EPERM before the target. */
		if (S_ISDIR(res->tr_st.st_mode))
			return (EPERM);
		if (res2->tr_exists)
			return (0);
		return (dq_tree_dac_create(t, cred, res2, &pst2));
	case DQ_ROP_RENAME:
		if (!res->tr_exists)
			return (0);
		error = dq_tree_dac_remove(t, cred, res);
		if (error == 0)
			error = res2->tr_exists ?
			    dq_tree_dac_remove(t, cred, res2) :
			    dq_tree_dac_create(t, cred, res2, &pst2);
		if (error == 0 && S_ISDIR(res->tr_st.st_mode) &&
		    !dq_tree_same_parent(res->tr_rel, res2->tr_rel))
			error = dq_tree_access(t, cred, &res->tr_st, W_OK);
		return (error);
	default:
		return (0);
	}
}

/*
 * A creating or removing operation, performed in the backing tree; on
 * success its notes and the identities it changed are pushed.
 */
static int
dq_tree_mutate(struct dq_tree *t, const struct dq_cred *cred,
    const struct dq_resolve_body *rb, const struct dq_walk_res *res,
    const struct dq_walk_res *res2, const char *path2)
{
	const char *name, *name2;
	struct stat pst;
	int dfd, dfd2, error, r;
	bool create;

	error = dq_tree_dac_mutate(t, cred, rb, res, res2, &pst, &create);
	if (error != 0)
		return (error);
	/* Each name through its confined parent directory (round 3). */
	error = dq_tree_parent(t, res->tr_rel, &dfd, &name);
	if (error != 0)
		return (error);
	dfd2 = -1;
	name2 = NULL;
	if (rb->drs_op == DQ_ROP_RENAME || rb->drs_op == DQ_ROP_LINK) {
		error = dq_tree_parent(t, res2->tr_rel, &dfd2, &name2);
		if (error != 0) {
			close(dfd);
			return (error);
		}
	}
	switch (rb->drs_op) {
	case DQ_ROP_MKDIR:
		r = mkdirat(dfd, name, rb->drs_cmode);
		break;
	case DQ_ROP_MKFIFO:
		r = mkfifoat(dfd, name, rb->drs_cmode);
		break;
	case DQ_ROP_MKNOD:
		r = mknodat(dfd, name, (rb->drs_mode & S_IFMT) | rb->drs_cmode,
		    (dev_t)rb->drs_dev);
		break;
	case DQ_ROP_UNLINK:
		r = unlinkat(dfd, name, 0);
		break;
	case DQ_ROP_RMDIR:
		r = unlinkat(dfd, name, AT_REMOVEDIR);
		break;
	case DQ_ROP_SYMLINK:
		r = symlinkat(path2, dfd, name);
		break;
	case DQ_ROP_RENAME:
		/* drs_mode holds renameat2's flags (AT_RENAME_NOREPLACE). */
		r = renameat2(dfd, name, dfd2, name2, rb->drs_mode);
		break;
	case DQ_ROP_LINK:
		r = linkat(dfd, name, dfd2, name2, 0);
		break;
	default:
		r = -1;
		errno = EIO;
		break;
	}
	error = r != 0 ? errno : 0;
	/* The new name is the requester's (C14); undone if it cannot be. */
	if (error == 0 && create) {
		error = dq_tree_own(t, cred, -1, dfd, name, &pst);
		if (error != 0)
			(void)unlinkat(dfd, name, rb->drs_op == DQ_ROP_MKDIR ?
			    AT_REMOVEDIR : 0);
	}
	if (error == 0)
		dq_tree_notes(t, rb, res, res2, dfd, dfd2);
	close(dfd);
	if (dfd2 >= 0)
		close(dfd2);
	return (error);
}

/* REAL of a name's real path when the event takes it, else unserved. */
static int
dq_tree_real(struct dq_tree *t, uint64_t evid,
    const struct dq_resolve_body *rb, const char *norm)
{
	char real[PATH_MAX];

	if (norm != NULL && norm[0] != '\0' &&
	    dq_resolve_accepts(rb, DQ_RESOLVE_REAL) &&
	    dq_tree_realpath(t, norm, real, sizeof(real)) == 0)
		return (dq_reply_resolve_real(t->t_q, evid, real));
	return (dq_tree_unserved(t, evid, rb, norm, EACCES));
}

/*
 * The process's served root relative to the tree, from the event (D184):
 * 0 and rootv when the root is one of the tree's directories; ENOENT when
 * the root is real or the tree is not served as a root; EIO for a root
 * outside the tree (never walked from the real "/").
 */
static int
dq_tree_rootv(struct dq_tree *t, const struct dq_event *ev,
    char *rootv, size_t len)
{
	const struct dq_resolve_body *rb;
	const char *rp, *v;
	uint64_t root;

	if ((t->t_flags & DQ_TREE_F_ROOT) == 0 ||
	    dq_event_resolve_root(ev, &rb, &root, &rp) != 0 || root == 0)
		return (ENOENT);
	if (dq_tree_find(t, root, NULL) == NULL ||
	    (v = dq_walk_vname(t->t_prefix, t->t_prefixlen, rp)) == NULL)
		return (EIO);
	strlcpy(rootv, v, len);
	return (0);
}

/*
 * A served start's hint must be that object's own presented path (D184):
 * a missing or different one is EIO, never a walk from "/".
 */
static bool
dq_tree_start_ok(struct dq_tree *t, uint32_t kind, uint64_t start,
    bool valid, const char *hint)
{
	struct dq_tree_obj *o;

	if (kind != DQ_START_SERVED)
		return (true);
	o = dq_tree_find(t, start, NULL);
	return (o != NULL && valid && strcmp(o->to_ident.di_path, hint) == 0);
}

/*
 * A name outside the tree from a real start, under the tree as root
 * (D184): EACCES unless DQ_TREE_F_OUTSIDE_PASS lets it through as an
 * unserved name (PASS from a real start).
 */
static int
dq_tree_outside(struct dq_tree *t, uint64_t evid,
    const struct dq_resolve_body *rb, const char *norm, int error)
{

	if ((t->t_flags & (DQ_TREE_F_ROOT | DQ_TREE_F_OUTSIDE_PASS)) ==
	    DQ_TREE_F_ROOT && rb->drs_start_kind != DQ_START_SERVED)
		return (dq_tree_errno(t, evid, rb, EACCES));
	return (dq_tree_unserved(t, evid, rb, norm, error));
}

/*
 * A core file's name from a served start (C18, DQ_ROP_COREDUMP, class 3):
 * REAL of the backing name, walked as the process would walk it (the
 * search checks with its credential; the last component not followed,
 * since the core is opened O_NOFOLLOW).  The kernel then creates or
 * truncates it with the process's credential, as a chroot(8) of the
 * tree would; a name outside the tree is EACCES (no core).
 */
static int
dq_tree_core(struct dq_tree *t, uint64_t evid,
    const struct dq_resolve_body *rb, const struct dq_cred *cred,
    const char *path, const char *sp, bool spvalid, const char *rootv)
{
	struct dq_walk_res *res;
	bool mine;
	int error, ret;

	res = calloc(1, sizeof(*res));
	if (res == NULL)
		return (dq_reply_resolve_errno(t->t_q, evid, EIO));
	error = dq_tree_lookup(t, cred, path, sp, spvalid, false, 0, rootv,
	    res, &mine);
	if (error == 0 && !mine)
		error = EACCES;
	if (error == 0)
		ret = dq_tree_real(t, evid, rb, res->tr_name);
	else
		ret = dq_tree_errno(t, evid, rb, error);
	free(res);
	return (ret);
}

/* EXEC_INTERP at the served root: the backing interpreter (iii-c). */
static int
dq_tree_interp(struct dq_tree *t, uint64_t evid,
    const struct dq_resolve_body *rb, const struct dq_cred *cred,
    const char *path, const char *sp,
    bool spvalid, const char *rootv)
{
	struct dq_walk_res *res;
	bool mine;
	int error, ret;

	res = calloc(1, sizeof(*res));
	if (res == NULL)
		return (dq_reply_resolve_errno(t->t_q, evid, EIO));
	error = dq_tree_lookup(t, cred, path, sp, spvalid, true, 0,
	    rootv != NULL ? rootv : "/", res, &mine);
	if (error == 0 && (!mine || !res->tr_exists))
		error = ENOENT;
	if (error == 0)
		ret = dq_tree_real(t, evid, rb, res->tr_name);
	else
		ret = dq_tree_errno(t, evid, rb, error);
	free(res);
	return (ret);
}

static int
dq_tree_resolve(struct dq_tree *t, const struct dq_event *ev)
{
	const struct dq_resolve_body *rb;
	const struct dq_setattr_body *sb;
	const char *path, *path2, *sp, *sp2;
	const char *norm;
	struct dq_walk_res *res, *res2;
	struct dq_ident_file *ident;
	char tgt[PATH_MAX];
	struct stat pst, sst;
	struct dq_cred cred;
	uint32_t want, mflags, rf2;
	ssize_t n;
	int error, fd, ret, flags, sfd, serr;
	char rootv[PATH_MAX];
	bool follow, mine, mine2, served, swap, writable;

	if (dq_event_resolve_ext(ev, &rb, &path, &path2, &sp, &sp2, &sb) != 0 ||
	    dq_event_cred(ev, &cred) != 0)
		return (dq_reply_resolve_errno(t->t_q, ev->de_id, EIO));
	error = dq_tree_rootv(t, ev, rootv, sizeof(rootv));
	if (error == EIO)
		return (dq_tree_errno(t, ev->de_id, rb, EIO));
	if (error != 0)
		rootv[0] = '\0';
	if (!dq_tree_start_ok(t, rb->drs_start_kind, rb->drs_start,
	    (rb->drs_rflags & DQ_RF_STARTPATH_VALID) != 0, sp) ||
	    !dq_tree_start_ok(t, rb->drs_start2_kind, rb->drs_start2,
	    (rb->drs_rflags & DQ_RF_STARTPATH2_VALID) != 0, sp2))
		return (dq_tree_errno(t, ev->de_id, rb, EIO));
	/*
	 * A core file's name from a served start (C18): REAL of the
	 * backing name.  From a real start it is the kernel's own lookup
	 * below, passed.
	 */
	if (rb->drs_op == DQ_ROP_COREDUMP &&
	    rb->drs_start_kind == DQ_START_SERVED &&
	    dq_tree_find(t, rb->drs_start, NULL) != NULL)
		return (dq_tree_core(t, ev->de_id, rb, &cred, path, sp,
		    (rb->drs_rflags & DQ_RF_STARTPATH_VALID) != 0,
		    rootv[0] != '\0' ? rootv : NULL));
	/*
	 * The exec interpreter at the served root (iii-c, D175): REAL of the
	 * tree's own interpreter, so it comes from the tree.
	 */
	if (rb->drs_op == DQ_ROP_EXEC_INTERP &&
	    rb->drs_start_kind == DQ_START_SERVED &&
	    (t->t_flags & DQ_TREE_F_ROOT) != 0 &&
	    dq_tree_find(t, rb->drs_start, NULL) != NULL)
		return (dq_tree_interp(t, ev->de_id, rb, &cred, path, sp,
		    (rb->drs_rflags & DQ_RF_STARTPATH_VALID) != 0,
		    rootv[0] != '\0' ? rootv : NULL));
	/*
	 * The kernel's own lookups and every non-path consultation.  A
	 * served start (iii-b) must be one of this tree's directories; its
	 * hint is that directory's presented path.  A symlink
	 * re-consultation of a relative target starts at the link's
	 * directory (REAL_SYMDIR), whose real path is the hint.
	 */
	if (rb->drs_flags != DQ_RCLASS_USER ||
	    (rb->drs_start_kind != DQ_START_REAL_ROOT &&
	    rb->drs_start_kind != DQ_START_REAL_CWD &&
	    rb->drs_start_kind != DQ_START_REAL_DIRFD &&
	    rb->drs_start_kind != DQ_START_REAL_SYMDIR &&
	    rb->drs_start_kind != DQ_START_SERVED))
		return (dq_tree_unserved(t, ev->de_id, rb, NULL, EACCES));
	if (rb->drs_start_kind == DQ_START_SERVED &&
	    dq_tree_find(t, rb->drs_start, NULL) == NULL)
		return (dq_tree_errno(t, ev->de_id, rb, EIO));
	res = calloc(2, sizeof(*res));
	ident = malloc(sizeof(*ident));
	if (res == NULL || ident == NULL) {
		free(res);
		free(ident);
		return (dq_reply_resolve_errno(t->t_q, ev->de_id, EIO));
	}
	res2 = &res[1];
	sfd = -1;	/* a substituting open not yet handed over (C6) */
	/*
	 * Resolve the path(s) as namei would, through the backing tree
	 * inside the prefix (round 2: no lexical "..").
	 */
	follow = (rb->drs_rflags & DQ_RF_NOFOLLOW) == 0 ||
	    (rb->drs_rflags & DQ_RF_TRAILINGSLASH) != 0;
	mine2 = false;
	/*
	 * A restricted real lookup takes PASS only: the kernel's own walk
	 * holds it inside its start (no walk here).
	 */
	if (dq_resolve_accepts(rb, DQ_RESOLVE_PASS) &&
	    (rb->drs_accept & ~DQ_RACCEPT(DQ_RESOLVE_PASS)) == 0) {
		ret = dq_tree_outside(t, ev->de_id, rb, NULL, EACCES);
		goto out;
	}
	/* Each path under its own restrictions (round 3). */
	rf2 = ((rb->drs_rflags & DQ_RF_STRICTREL2) != 0 ? DQ_RF_STRICTREL :
	    0) | ((rb->drs_rflags & DQ_RF_BENEATH2) != 0 ? DQ_RF_BENEATH : 0);
	error = dq_tree_lookup(t, &cred, path, sp,
	    (rb->drs_rflags & DQ_RF_STARTPATH_VALID) != 0, follow,
	    rb->drs_rflags & (DQ_RF_STRICTREL | DQ_RF_BENEATH | DQ_RF_RINROOT),
	    rootv[0] != '\0' && rb->drs_start_kind == DQ_START_SERVED ?
	    rootv : NULL, res, &mine);
	if (error == 0 && (rb->drs_op == DQ_ROP_RENAME ||
	    rb->drs_op == DQ_ROP_LINK) && path2[0] != '\0')
		error = dq_tree_lookup(t, &cred, path2, sp2,
		    (rb->drs_rflags & DQ_RF_STARTPATH2_VALID) != 0, false, rf2,
		    rootv[0] != '\0' && rb->drs_start2_kind == DQ_START_SERVED ?
		    rootv : NULL, res2, &mine2);
	if (error != 0) {
		ret = dq_tree_errno(t, ev->de_id, rb, error);
		goto out;
	}
	norm = res->tr_name[0] != '\0' ? res->tr_name : NULL;
	if (rb->drs_op == DQ_ROP_RENAME || rb->drs_op == DQ_ROP_LINK) {
		if (!mine && !mine2) {
			ret = dq_tree_outside(t, ev->de_id, rb, NULL, EXDEV);
			goto out;
		}
		if (mine != mine2) {
			ret = dq_tree_errno(t, ev->de_id, rb, EXDEV);
			goto out;
		}
	} else if (!mine) {
		ret = dq_tree_outside(t, ev->de_id, rb, norm, EACCES);
		goto out;
	}

	/* The kind this operation is answered with. */
	switch (rb->drs_op) {
	case DQ_ROP_OPEN:
	case DQ_ROP_SETATTR:
	case DQ_ROP_TRUNCATE:
		want = DQ_RESOLVE_FD;
		break;
	case DQ_ROP_STAT:
	case DQ_ROP_ACCESS:
	case DQ_ROP_REALPATH:
		want = DQ_RESOLVE_ATTR;
		break;
	case DQ_ROP_READLINK:
		want = DQ_RESOLVE_LINK;
		break;
	case DQ_ROP_MKDIR: case DQ_ROP_MKNOD: case DQ_ROP_MKFIFO:
	case DQ_ROP_UNLINK: case DQ_ROP_RMDIR: case DQ_ROP_SYMLINK:
	case DQ_ROP_RENAME: case DQ_ROP_LINK:
		want = DQ_RESOLVE_OK;
		break;
	case DQ_ROP_EXEC:
		/* DQ_TREE_F_EXEC_REAL: the backing binary runs (D167). */
		if ((t->t_flags & DQ_TREE_F_EXEC_REAL) != 0 &&
		    dq_resolve_accepts(rb, DQ_RESOLVE_REAL))
			ret = dq_tree_real(t, ev->de_id, rb, norm);
		else
			ret = dq_tree_errno(t, ev->de_id, rb, EACCES);
		goto out;
	case DQ_ROP_XATTR:
	case DQ_ROP_ACL:
		/* The object's own EXTATTR and ACL events (C20). */
		want = DQ_RESOLVE_FD;
		break;
	case DQ_ROP_CHDIR:
	case DQ_ROP_CHROOT:
		/* A served directory becomes the cwd or root (iii-c). */
		if ((t->t_flags & DQ_TREE_F_SERVED) == 0 ||
		    !dq_resolve_accepts(rb, DQ_RESOLVE_FD)) {
			ret = dq_tree_unserved(t, ev->de_id, rb, norm, EACCES);
			goto out;
		}
		if (!res->tr_exists)
			ret = dq_tree_errno(t, ev->de_id, rb, ENOENT);
		else if (!S_ISDIR(res->tr_st.st_mode))
			ret = dq_tree_errno(t, ev->de_id, rb, ENOTDIR);
		else
			ret = dq_tree_reply_fd(t, ev->de_id, res, false, 0);
		goto out;
	case DQ_ROP_CONNECT:
	case DQ_ROP_BIND:
		/* A socket node is the backing one (iii-b). */
		if ((t->t_flags & DQ_TREE_F_SERVED) != 0)
			ret = dq_tree_real(t, ev->de_id, rb, norm);
		else
			ret = dq_tree_unserved(t, ev->de_id, rb, norm, EACCES);
		goto out;
	default:
		ret = dq_tree_unserved(t, ev->de_id, rb, norm, EACCES);
		goto out;
	}
	/* A restricted real lookup takes PASS only: the real namespace. */
	if (!dq_resolve_accepts(rb, want)) {
		ret = dq_tree_unserved(t, ev->de_id, rb, norm, EACCES);
		goto out;
	}
	writable = (t->t_flags & DQ_TREE_F_WRITE) != 0;

	served = (t->t_flags & DQ_TREE_F_SERVED) != 0;
	ret = 0;
	error = 0;
	switch (rb->drs_op) {
	case DQ_ROP_OPEN:
		flags = (int)rb->drs_mode;
		mflags = 0;
		if (res->tr_exists && (flags & (O_CREAT | O_EXCL)) ==
		    (O_CREAT | O_EXCL)) {
			error = EEXIST;
			break;
		}
		if (!res->tr_exists) {
			if ((flags & O_CREAT) == 0) {
				error = ENOENT;
				break;
			}
			if (!writable) {
				error = EROFS;
				break;
			}
			/* Write permission on the parent (C14). */
			error = dq_tree_dac_create(t, &cred, res, &pst);
			if (error != 0)
				break;
			/*
			 * Substituted (C6), the creating open is the file
			 * handed over, with the request's flags; served, it
			 * only creates.
			 */
			swap = dq_tree_swap_ok(t, ev, rb, flags, true,
			    NULL);
			fd = openat(t->t_rootfd, res->tr_rel, swap ?
			    dq_tree_swap_oflags(flags, true) :
			    O_CREAT | O_EXCL | O_WRONLY | DQ_TREE_O, rb->drs_cmode);
			if (fd < 0) {
				error = errno;
				break;
			}
			/*
			 * The requester's file (C14): its uid, the parent's
			 * gid; undone when it cannot be given.
			 */
			error = dq_tree_own(t, &cred, fd, -1, NULL, &pst);
			if (error != 0) {
				close(fd);
				(void)unlinkat(t->t_rootfd, res->tr_rel,
				    DQ_TREE_AT);
				break;
			}
			if (fstat(fd, &res->tr_st) != 0) {
				error = errno;
				close(fd);
				break;
			}
			if (swap)
				sfd = fd;
			else
				close(fd);
			res->tr_exists = true;
			mflags |= DQ_MINT_F_CREATED;
		}
		if (served && S_ISDIR(res->tr_st.st_mode)) {
			/* A served directory; the kernel applies EISDIR. */
			ret = dq_tree_reply_fd(t, ev->de_id, res, false, 0);
			goto out;
		}
		if (served && S_ISLNK(res->tr_st.st_mode)) {
			/* A final symlink, not followed: O_PATH only. */
			if ((flags & O_PATH) == 0) {
				error = EMLINK;
				break;
			}
			ret = dq_tree_reply_fd(t, ev->de_id, res, false, 0);
			goto out;
		}
		if (!S_ISREG(res->tr_st.st_mode)) {
			/* A device, FIFO or socket: the backing node. */
			ret = served ? dq_tree_real(t, ev->de_id, rb, norm) :
			    dq_tree_unserved(t, ev->de_id, rb, norm, EACCES);
			goto out;
		}
		/*
		 * O_EXEC, with or without O_PATH: a served file cannot be
		 * executed (the kernel refuses FEXEC of one, and fexecve(2)
		 * needs a vnode), so where exec runs the backing binary the
		 * descriptor for fexecve(2) is the backing file's too, with
		 * the real open's VEXEC check.
		 */
		if ((flags & O_EXEC) != 0 &&
		    (t->t_flags & DQ_TREE_F_EXEC_REAL) != 0) {
			ret = dq_tree_real(t, ev->de_id, rb, norm);
			goto out;
		}
		/*
		 * O_TRUNC is applied by the kernel through the object after
		 * its access check (a SETATTR); the backing file opens for
		 * writing when the open writes or truncates.
		 */
		if (!writable && ((flags & O_ACCMODE) != O_RDONLY ||
		    (flags & O_TRUNC) != 0)) {
			error = EROFS;
			break;
		}
		/*
		 * C6: the real file, opened afresh for this answer, unless
		 * this process's own open fails or finds another object than
		 * the walk did (a name replaced in between): then served.
		 */
		if (sfd < 0 && dq_tree_swap_ok(t, ev, rb, flags, false,
		    &res->tr_st)) {
			sfd = openat(t->t_rootfd, res->tr_rel,
			    dq_tree_swap_oflags(flags, false));
			if (sfd >= 0 && (fstat(sfd, &sst) != 0 ||
			    !S_ISREG(sst.st_mode) ||
			    sst.st_dev != res->tr_st.st_dev ||
			    sst.st_ino != res->tr_st.st_ino)) {
				close(sfd);
				sfd = -1;
			}
		}
		if (sfd >= 0) {
			fd = sfd;
			sfd = -1;
			if (dq_tree_swap(t, ev->de_id, fd,
			    (mflags & DQ_MINT_F_CREATED) != 0, &ret))
				goto out;
		}
		ret = dq_tree_reply_fd(t, ev->de_id, res,
		    (flags & O_ACCMODE) != O_RDONLY || (flags & O_TRUNC) != 0,
		    mflags);
		goto out;
	case DQ_ROP_XATTR:
	case DQ_ROP_ACL:
		/*
		 * The path forms run the object's EXTATTR or ACL event (C20):
		 * the kernel checks the requester against the identity, the
		 * backing file answers, a read-only tree refuses the changes
		 * there (dq_serve_tree).  Another node type is the backing
		 * one, as for SETATTR.
		 */
		if (!res->tr_exists) {
			error = ENOENT;
			break;
		}
		if (!S_ISREG(res->tr_st.st_mode) && !(served &&
		    (S_ISDIR(res->tr_st.st_mode) ||
		    S_ISLNK(res->tr_st.st_mode)))) {
			ret = served ? dq_tree_real(t, ev->de_id, rb, norm) :
			    dq_tree_unserved(t, ev->de_id, rb, norm, EACCES);
			goto out;
		}
		ret = dq_tree_reply_fd(t, ev->de_id, res, false, 0);
		goto out;
	case DQ_ROP_SETATTR:
	case DQ_ROP_TRUNCATE:
		if (!res->tr_exists) {
			error = ENOENT;
			break;
		}
		if (served && rb->drs_op == DQ_ROP_TRUNCATE &&
		    S_ISDIR(res->tr_st.st_mode)) {
			error = EISDIR;
			break;
		}
		if (!S_ISREG(res->tr_st.st_mode) && !(served &&
		    (S_ISDIR(res->tr_st.st_mode) ||
		    S_ISLNK(res->tr_st.st_mode)))) {
			ret = served ? dq_tree_real(t, ev->de_id, rb, norm) :
			    dq_tree_unserved(t, ev->de_id, rb, norm, EACCES);
			goto out;
		}
		if (!writable) {
			error = EROFS;
			break;
		}
		/* The kernel applies D96 through the FD and posts SETATTR. */
		ret = dq_tree_reply_fd(t, ev->de_id, res,
		    rb->drs_op == DQ_ROP_TRUNCATE, 0);
		goto out;
	case DQ_ROP_STAT:
	case DQ_ROP_ACCESS:
	case DQ_ROP_REALPATH:
		if (!res->tr_exists) {
			error = ENOENT;
			break;
		}
		error = dq_tree_ident(t, res, ident);
		if (error == 0)
			ret = dq_reply_resolve_attr(t->t_q, ev->de_id, ident);
		break;
	case DQ_ROP_READLINK:
		if (!res->tr_exists) {
			error = ENOENT;
			break;
		}
		if (!S_ISLNK(res->tr_st.st_mode)) {
			error = EINVAL;
			break;
		}
		n = dq_tree_readlink(t, res->tr_rel, tgt, sizeof(tgt) - 1);
		/* An empty target: LINK of 0 bytes, as readlink(2) gives. */
		if (n < 0) {
			error = errno;
			break;
		}
		tgt[n] = '\0';
		error = dq_tree_ident(t, res, ident);
		if (error == 0) {
			ident->di_size = (uint64_t)n;
			ret = dq_reply_resolve_link(t->t_q, ev->de_id, ident,
			    tgt);
		}
		break;
	default:
		/* The creating and removing operations: OK once done. */
		error = writable ? dq_tree_mutate(t, &cred, rb, res, res2,
		    path2) :
		    EROFS;
		break;
	}
	if (error != 0)
		ret = dq_tree_errno(t, ev->de_id, rb, error);
	else if (want == DQ_RESOLVE_OK)
		ret = dq_reply_resolve_ok(t->t_q, ev->de_id);
out:
	if (sfd >= 0) {
		serr = errno;
		close(sfd);
		errno = serr;
	}
	free(res);
	free(ident);
	return (ret);
}

struct dq_tree *
dq_tree_create(int q, int rootfd, const char *prefix, uint32_t flags)
{
	struct kinfo_file kif;
	struct dq_tree *t;

	if (prefix == NULL || prefix[0] != '/' ||
	    (flags & ~(DQ_TREE_F_WRITE | DQ_TREE_F_SERVED |
	    DQ_TREE_F_EXEC_REAL | DQ_TREE_F_ROOT |
	    DQ_TREE_F_OUTSIDE_PASS | DQ_TREE_F_SWAP |
	    DQ_TREE_F_OWNER_KEEP)) != 0 ||
	    ((flags & DQ_TREE_F_ROOT) != 0 &&
	    (flags & DQ_TREE_F_SERVED) == 0)) {
		errno = EINVAL;
		return (NULL);
	}
	t = calloc(1, sizeof(*t));
	if (t == NULL)
		return (NULL);
	if (dq_walk_normalize(prefix, t->t_prefix, sizeof(t->t_prefix)) != 0) {
		free(t);
		errno = ENAMETOOLONG;
		return (NULL);
	}
	t->t_prefixlen = strlen(t->t_prefix);
	t->t_q = q;
	t->t_rootfd = rootfd;
	t->t_flags = flags;
	t->t_state = dq_serve_state_create();
	/* The backing tree's real path, for REAL answers (iii-b). */
	kif.kf_structsize = sizeof(kif);
	if (fcntl(rootfd, F_KINFO, &kif) == 0 && kif.kf_path[0] == '/' &&
	    dq_walk_normalize(kif.kf_path, t->t_realroot,
	    sizeof(t->t_realroot)) != 0)
		t->t_realroot[0] = '\0';
	return (t);
}

/*
 * iii-b: mint the tree's root as a served directory presented at the
 * prefix, owned by the tree (its backing descriptor reads the entries).
 * The returned descriptor is the controller's; an attached child that
 * inherits it starts lookups there.
 */
int
dq_tree_root(struct dq_tree *t, int *fdp, uint64_t *objectp)
{
	struct dq_ident_file *ident;
	struct dq_policy pol;
	uint64_t id;
	int bfd, error, fd;

	if ((t->t_flags & DQ_TREE_F_SERVED) == 0) {
		errno = EINVAL;
		return (-1);
	}
	ident = malloc(sizeof(*ident));
	if (ident == NULL)
		return (-1);
	bfd = openat(t->t_rootfd, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (bfd < 0 || dq_ident_from_lstat(ident, t->t_prefix, t->t_rootfd,
	    ".") != 0) {
		error = errno;
		goto fail;
	}
	dq_tree_mntonname(t, ident->di_statfs.ds_mntonname,
	    sizeof(ident->di_statfs.ds_mntonname));
	dq_policy_default_dir(&pol);
	/* Extended attributes from the backing directory; no ACLs (C20). */
	pol.dp_events = DQ_EVENTS_CLOSE | DQ_EVENTS_EXTATTR;
	if (dq_mint_dir(t->t_q, ident, &pol, &id, &fd, NULL) != 0 ||
	    dq_tree_add(t, id, bfd, DQ_KIND_DIR, ident) != 0) {
		error = errno;
		goto fail;
	}
	free(ident);
	*fdp = fd;
	if (objectp != NULL)
		*objectp = id;
	return (0);
fail:
	if (bfd >= 0)
		close(bfd);
	free(ident);
	errno = error;
	return (-1);
}

void
dq_tree_destroy(struct dq_tree *t)
{
	size_t i;

	if (t == NULL)
		return;
	for (i = 0; i < t->t_nobjs; i++) {
		close(t->t_objs[i]->to_fd);
		free(t->t_objs[i]);
	}
	free(t->t_objs);
	if (t->t_state != NULL)
		dq_serve_state_destroy(t->t_state);
	free(t);
}

int
dq_tree_objects(const struct dq_tree *t)
{

	return ((int)t->t_nobjs);
}

void
dq_tree_get_counts(const struct dq_tree *t, struct dq_tree_counts *c)
{

	c->tc_groups_unknown = atomic_load(&t->t_groups_unknown);
	c->tc_owner_kept = atomic_load(&t->t_owner_kept);
}

/* An extended attribute or ACL change (C20). */
static bool
dq_tree_attr_change(const struct dq_event *ev)
{
	const struct dq_extattr_body *xb;
	const struct dq_acl_body *ab;

	if (ev->de_op == DQ_OP_EXTATTR)
		return (dq_event_extattr(ev, &xb, NULL, NULL, NULL) == 0 &&
		    (xb->dxa_op == DQ_XA_SET || xb->dxa_op == DQ_XA_DELETE));
	if (ev->de_op == DQ_OP_ACL)
		return (dq_event_acl(ev, &ab, NULL) == 0 &&
		    (ab->dac_op == DQ_ACL_SET || ab->dac_op == DQ_ACL_DELETE));
	return (false);
}

int
dq_serve_tree(struct dq_tree *t, const struct dq_event *ev, const void *body,
    size_t bodylen)
{
	struct dq_serve_opts opts;
	struct dq_tree_obj *o;
	size_t i;
	int error, ret;

	if (ev->de_op == DQ_OP_RESOLVE) {
		ret = dq_tree_resolve(t, ev);
		/*
		 * An answer the kernel refused (EINVAL: the event stays in
		 * flight) or that could not be built would hold the
		 * requester until its deadline: EIO instead, fail closed.
		 * ESRCH: the event is gone, nothing to answer.
		 */
		if (ret != 0 && errno != ESRCH) {
			error = errno;
			(void)dq_reply_resolve_errno(t->t_q, ev->de_id, EIO);
			errno = error;
		}
		return (ret);
	}
	if (ev->de_object == 0)
		return (dq_serve_file(t->t_q, ev, body, bodylen, -1, NULL));
	o = dq_tree_find(t, ev->de_object, &i);
	if (o == NULL) {
		/* An object this tree never minted (or lost): EIO. */
		if (ev->de_id == 0)
			return (0);
		return (dq_reply(t->t_q, ev->de_id, EIO, NULL, 0));
	}
	/*
	 * A tree served without DQ_TREE_F_WRITE is a read-only file
	 * system: attribute and ACL changes are EROFS (C20), as the
	 * creating and removing operations are at RESOLVE.
	 */
	if ((t->t_flags & DQ_TREE_F_WRITE) == 0 && ev->de_id != 0 &&
	    dq_tree_attr_change(ev))
		return (dq_reply(t->t_q, ev->de_id, EROFS, NULL, 0));
	memset(&opts, 0, sizeof(opts));
	opts.so_state = t->t_state;
	opts.so_ident = &o->to_ident;
	/*
	 * After a write, the whole identity follows the backing file (its
	 * nlink, flags and the rest; the size and times already came with
	 * the reply's post-operation attributes).
	 */
	opts.so_flags = DQ_SERVE_F_SYNC_IDENT;
	ret = dq_serve_file(t->t_q, ev, body, bodylen, o->to_fd, &opts);
	/*
	 * The id ends at a CLOSE, or, when the CLOSE says mappings outlived
	 * the descriptor (DQ_EVENT_F_MAPPED), at the RELEASE that follows:
	 * until then page-ins and write-backs of the mappings are still
	 * served from the backing file (C9).  A RELEASE without its CLOSE (a
	 * CLOSE dropped over the depth) ends it too.
	 */
	if ((ev->de_op == DQ_OP_CLOSE &&
	    (ev->de_flags & DQ_EVENT_F_MAPPED) == 0) ||
	    ev->de_op == DQ_OP_RELEASE) {
		close(o->to_fd);
		free(o);
		t->t_objs[i] = t->t_objs[--t->t_nobjs];
	}
	return (ret);
}
