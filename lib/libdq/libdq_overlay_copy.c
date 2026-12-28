/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * libdq's overlay: copy-up and the copy pool (confine-and-learning-mode.md
 * 5.3.3 and 5.3.8).
 *
 * A copy-up makes the upper node of a view path from its lower node, its
 * parents first (directories with their metadata and no entries).  The
 * node is made in upper/.confine-tmp under a random name: a regular file
 * by copy_file_range(2) (a clone on ZFS within a pool), a directory,
 * symbolic link or FIFO afresh; then owner, mode, ACL and extended
 * attributes; then it is renamed into place, and its times and flags are
 * set last (an immutable flag would refuse the rename, and a directory's
 * rename changes its times).  Metadata upper cannot reproduce exactly is
 * EIO and an "unrepresentable" notice (D10).  The index records the base
 * identity, intent before and commit after, with the SHA-256 of the copy.
 *
 * Content copies run only on the pool's threads (R5-M3, TO13): a worker
 * hands the event over and returns to the queue.  A second consultation
 * of a node whose copy is queued or running is attached to that job
 * (R6-2), and when the job ends every attached event is resolved again
 * by the copy thread, which then finds the upper node and answers it.
 * The pool has kern.smp.cpus threads; jobs beyond that wait in a FIFO.
 */

#include <sys/param.h>
#include <sys/acl.h>
#include <sys/extattr.h>
#include <sys/stat.h>
#include <sys/sysctl.h>

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sha256.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "libdq.h"
#include "libdq_overlay_impl.h"

/* The I/O size of a file's file system, as the stdio buffer takes it. */
static size_t
ovl_iosize(int fd)
{
	struct stat st;

	if (fstat(fd, &st) != 0 || st.st_blksize <= 0)
		return (PAGE_SIZE);
	return (MAX((size_t)st.st_blksize, (size_t)PAGE_SIZE));
}

int
ovl_sha256_fd(int fd, uint8_t out[32])
{
	SHA256_CTX ctx;
	unsigned char *buf;
	size_t bsize;
	off_t off;
	ssize_t n;

	bsize = ovl_iosize(fd);
	if ((buf = malloc(bsize)) == NULL)
		return (ENOMEM);
	SHA256_Init(&ctx);
	for (off = 0;; off += n) {
		n = pread(fd, buf, bsize, off);
		if (n < 0) {
			free(buf);
			return (errno);
		}
		if (n == 0)
			break;
		SHA256_Update(&ctx, buf, (size_t)n);
	}
	SHA256_Final(out, &ctx);
	free(buf);
	return (0);
}

/*
 * The extended attributes of one namespace as a sorted list of
 * name-value pairs, to copy or compare.
 */
static int
ovl_xattrs(int fd, int ns, char **listp, ssize_t *lenp)
{
	ssize_t len;
	char *list;

	*listp = NULL;
	*lenp = 0;
	len = extattr_list_fd(fd, ns, NULL, 0);
	if (len < 0)
		/* No extended attributes in this file system or namespace. */
		return (errno == EOPNOTSUPP || errno == EPERM ? 0 : errno);
	if (len == 0)
		return (0);
	if ((list = malloc((size_t)len)) == NULL)
		return (ENOMEM);
	len = extattr_list_fd(fd, ns, list, (size_t)len);
	if (len < 0) {
		free(list);
		return (errno);
	}
	*listp = list;
	*lenp = len;
	return (0);
}

/* Copy (or, with cmp, compare) one namespace's attributes. */
static int
ovl_xattr_copy(int lfd, int ufd, int ns, bool cmp)
{
	char *list, name[256];
	void *v, *v2;
	ssize_t len, vlen, vlen2, i;
	int error;

	error = ovl_xattrs(lfd, ns, &list, &len);
	if (error != 0)
		return (error);
	for (i = 0; i < len && error == 0; i += 1 + (unsigned char)list[i]) {
		memcpy(name, list + i + 1, (unsigned char)list[i]);
		name[(unsigned char)list[i]] = '\0';
		/* A file system's ACL storage: the ACL calls copy it. */
		if (ns == EXTATTR_NAMESPACE_SYSTEM &&
		    (strncmp(name, "posix1e.", 8) == 0 ||
		    strncmp(name, "nfs4.", 5) == 0))
			continue;
		v = v2 = NULL;
		vlen = extattr_get_fd(lfd, ns, name, NULL, 0);
		if (vlen < 0 || (v = malloc((size_t)vlen + 1)) == NULL ||
		    extattr_get_fd(lfd, ns, name, v, (size_t)vlen) != vlen)
			error = errno != 0 ? errno : ENOMEM;
		else if (cmp) {
			vlen2 = extattr_get_fd(ufd, ns, name, NULL, 0);
			if (vlen2 != vlen ||
			    (v2 = malloc((size_t)vlen2 + 1)) == NULL ||
			    extattr_get_fd(ufd, ns, name, v2, (size_t)vlen2) !=
			    vlen2 || memcmp(v, v2, (size_t)vlen) != 0)
				error = EIO;
		} else if (extattr_set_fd(ufd, ns, name, v, (size_t)vlen) !=
		    vlen)
			error = EIO;	/* upper cannot hold it (D10) */
		free(v);
		free(v2);
	}
	free(list);
	return (error);
}

/* A file's non-trivial ACL, its type through *typep (NULL: none). */
static acl_t
ovl_acl(int fd, acl_type_t *typep)
{
	acl_t acl;
	int trivial;

	if (fpathconf(fd, _PC_ACL_NFS4) > 0)
		*typep = ACL_TYPE_NFS4;
	else if (fpathconf(fd, _PC_ACL_EXTENDED) > 0)
		*typep = ACL_TYPE_ACCESS;
	else
		return (NULL);
	acl = acl_get_fd_np(fd, *typep);
	if (acl == NULL)
		return (NULL);
	if (acl_is_trivial_np(acl, &trivial) == 0 && trivial) {
		acl_free(acl);
		return (NULL);
	}
	return (acl);
}

/* The two ACLs, as text, the same (a missing one is trivial). */
static bool
ovl_acl_equal(int lfd, int ufd)
{
	acl_type_t lt, ut;
	acl_t la, ua;
	char *ls, *us;
	bool eq;

	la = ovl_acl(lfd, &lt);
	ua = ovl_acl(ufd, &ut);
	if (la == NULL || ua == NULL) {
		eq = la == NULL && ua == NULL;
		if (la != NULL)
			acl_free(la);
		if (ua != NULL)
			acl_free(ua);
		return (eq);
	}
	ls = acl_to_text_np(la, NULL, 0);
	us = acl_to_text_np(ua, NULL, 0);
	eq = lt == ut && ls != NULL && us != NULL && strcmp(ls, us) == 0;
	acl_free(ls);
	acl_free(us);
	acl_free(la);
	acl_free(ua);
	return (eq);
}

/*
 * Owner, mode, ACL and extended attributes of an upper node from its
 * lower node (the times and flags come after the rename).  fd-less kinds
 * (symbolic links, FIFOs: lfd/ufd -1) take owner and mode by name.
 */
static int
ovl_copy_meta(int lfd, const struct stat *lst, int ufd, int udfd,
    const char *uname)
{
	acl_type_t type;
	acl_t acl;
	int error, ns;

	if (fchownat(udfd, uname, lst->st_uid, lst->st_gid,
	    AT_SYMLINK_NOFOLLOW) != 0)
		return (errno);
	/* After the owner: chown(2) clears the set-id bits. */
	if (fchmodat(udfd, uname, lst->st_mode & ALLPERMS,
	    AT_SYMLINK_NOFOLLOW) != 0)
		return (S_ISLNK(lst->st_mode) && errno == EOPNOTSUPP ? 0 :
		    errno);
	if (lfd < 0 || ufd < 0)
		return (0);
	if ((acl = ovl_acl(lfd, &type)) != NULL) {
		error = acl_set_fd_np(ufd, acl, type) == 0 ? 0 : EIO;
		acl_free(acl);
		if (error != 0)
			return (error);
	}
	if (S_ISDIR(lst->st_mode) && type == ACL_TYPE_ACCESS &&
	    (acl = acl_get_fd_np(lfd, ACL_TYPE_DEFAULT)) != NULL) {
		error = acl_set_fd_np(ufd, acl, ACL_TYPE_DEFAULT) == 0 ? 0 :
		    EIO;
		acl_free(acl);
		if (error != 0)
			return (error);
	}
	for (ns = EXTATTR_NAMESPACE_USER; ns <= EXTATTR_NAMESPACE_SYSTEM;
	    ns++)
		if ((error = ovl_xattr_copy(lfd, ufd, ns, false)) != 0)
			return (error);
	return (0);
}

/*
 * Whether an upper node is the exact copy of its lower node's metadata
 * (owner, mode, flags, with size a file's size, ACL, extended
 * attributes): 0 or EIO.  The size is not compared right after a copy:
 * a lower file the host writes meanwhile is copied as copy_file_range(2)
 * found it, and accept's conflict check sees the change.
 */
int
ovl_meta_equal(int lfd, const struct stat *lst, int ufd,
    const struct stat *ust, bool size)
{
	int ns;

	if (lst->st_uid != ust->st_uid || lst->st_gid != ust->st_gid ||
	    (lst->st_mode & (S_IFMT | ALLPERMS)) !=
	    (ust->st_mode & (S_IFMT | ALLPERMS)) ||
	    lst->st_flags != ust->st_flags ||
	    (size && S_ISREG(lst->st_mode) && lst->st_size != ust->st_size))
		return (EIO);
	if (lfd < 0 || ufd < 0)
		return (0);
	if (!ovl_acl_equal(lfd, ufd))
		return (EIO);
	for (ns = EXTATTR_NAMESPACE_USER; ns <= EXTATTR_NAMESPACE_SYSTEM; ns++)
		if (ovl_xattr_copy(lfd, ufd, ns, true) != 0)
			return (EIO);
	return (0);
}

/* A random temporary name in .confine-tmp. */
static void
ovl_tmpname(char *buf, size_t len)
{
	uint8_t r[16];
	size_t i;

	arc4random_buf(r, sizeof(r));
	for (i = 0; i < sizeof(r) && 2 * i + 2 < len; i++)
		snprintf(buf + 2 * i, 3, "%02x", r[i]);
}

/* The upper directory of a view path's parent and the last name. */
static int
ovl_upper_parent(struct dq_overlay *o, const char *vpath, int *dfdp,
    const char **namep)
{
	char parent[PATH_MAX];
	const char *slash;

	slash = strrchr(vpath, '/');
	if (slash == NULL || slash[1] == '\0')
		return (EINVAL);
	*namep = slash + 1;
	if (slash == vpath)
		strlcpy(parent, "/", sizeof(parent));
	else {
		if ((size_t)(slash - vpath) >= sizeof(parent))
			return (ENAMETOOLONG);
		memcpy(parent, vpath, slash - vpath);
		parent[slash - vpath] = '\0';
	}
	return (ovl_upper_dir(o, parent, dfdp));
}

static void
ovl_tmp_remove(int tfd, const char *tname, bool dir)
{

	(void)chflagsat(tfd, tname, 0, AT_SYMLINK_NOFOLLOW);
	(void)unlinkat(tfd, tname, dir ? AT_REMOVEDIR : 0);
}

/*
 * The copy of the lower node lrel (lstat *lstp), complete in the
 * temporary directory tfd under a new random name (tname): a regular
 * file's content (copy_file_range(2), a clone on ZFS), its hash, synced;
 * a symbolic link's target; a FIFO; a directory with no entries; then
 * owner, mode, ACL and extended attributes, checked exact (its times and
 * flags are set after it is placed).  *lstp is refreshed from the open
 * lower node and *b is its base identity with the copy's hash; *tstp the
 * copy's lstat.  The lower and upper descriptors (-1 for a link or a
 * FIFO) are left open for the caller in *lfdp and *ufdp.  On an error the
 * caller removes tname when it was made (tname[0] != '\0').  EIO with
 * the "unrepresentable" notice when the metadata cannot be reproduced
 * exactly (D10).
 */
int
ovl_copy_make(struct dq_overlay *o, const char *lrel, const char *vpath,
    int tfd, char *tname, size_t tlen, struct stat *lstp, struct stat *tstp,
    struct ovl_base *b, int *lfdp, int *ufdp)
{
	struct stat lst;
	char tgt[PATH_MAX], name[40];
	off_t inoff, outoff;
	ssize_t got;
	int error, lfd, ufd;
	bool dir, made;

	lst = *lstp;
	dir = S_ISDIR(lst.st_mode);
	lfd = ufd = -1;
	*lfdp = *ufdp = -1;
	error = 0;
	if (!S_ISLNK(lst.st_mode) && !S_ISFIFO(lst.st_mode)) {
		lfd = openat(o->o_lowerfd, lrel[0] != '\0' ? lrel : ".",
		    (dir ? O_RDONLY | O_DIRECTORY : O_RDONLY) | O_NOFOLLOW |
		    O_CLOEXEC);
		if (lfd < 0)
			return (errno);
		*lfdp = lfd;
		if (fstat(lfd, &lst) != 0)
			return (errno);
	}
	ovl_base_from_stat(b, &lst);
	ovl_tmpname(name, sizeof(name));
	if (strlcpy(tname, name, tlen) >= tlen)
		return (ENAMETOOLONG);
	if (dir)
		error = mkdirat(tfd, tname, 0700) == 0 ? 0 : errno;
	else if (S_ISLNK(lst.st_mode)) {
		got = readlinkat(o->o_lowerfd, lrel, tgt, sizeof(tgt) - 1);
		if (got < 0)
			error = errno;
		else {
			tgt[got] = '\0';
			error = symlinkat(tgt, tfd, tname) == 0 ? 0 : errno;
		}
	} else if (S_ISFIFO(lst.st_mode))
		error = mkfifoat(tfd, tname, 0600) == 0 ? 0 : errno;
	made = error == 0;
	if (!dir && S_ISREG(lst.st_mode)) {
		ufd = openat(tfd, tname, O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW |
		    O_CLOEXEC, 0600);
		if (ufd < 0)
			error = errno;
		made = ufd >= 0;
		*ufdp = ufd;
		inoff = outoff = 0;
		while (error == 0) {
			got = copy_file_range(lfd, &inoff, ufd, &outoff,
			    SSIZE_MAX, 0);
			if (got < 0)
				error = errno;
			else if (got == 0)
				break;
		}
		/* The hash of what the session holds: the copy. */
		if (error == 0)
			error = ovl_sha256_fd(ufd, b->b_sha256);
		if (error == 0) {
			b->b_hashed = 1;
			if (fsync(ufd) != 0)
				error = errno;
		}
	}
	if (error != 0) {
		if (!made)
			tname[0] = '\0';	/* nothing to remove */
		return (error);
	}
	if (dir) {
		ufd = openat(tfd, tname, O_RDONLY | O_DIRECTORY | O_NOFOLLOW |
		    O_CLOEXEC);
		*ufdp = ufd;
	}
	error = ovl_copy_meta(lfd, &lst, ufd, tfd, tname);
	if (error == 0 && fstatat(tfd, tname, tstp, AT_SYMLINK_NOFOLLOW) != 0)
		error = errno;
	if (error == 0) {
		struct stat t = *tstp;

		/* Exact before it is placed; its flags are set after. */
		t.st_flags = lst.st_flags;
		if (ovl_meta_equal(lfd, &lst, ufd, &t, false) != 0)
			error = EIO;
	}
	if (error == EIO)
		(void)ovl_rec_notice(o, DQ_OVERLAY_N_UNREPRESENTABLE, vpath);
	*lstp = lst;
	return (error);
}

/*
 * Copy one node up; its parent is in upper.  content: a regular file's
 * bytes (false only for directories, which have none).  0 when the node
 * is in upper afterwards (made here, or there already: a directory
 * another thread copied meanwhile is the same metadata-only copy),
 * EAGAIN when the view changed under it (the caller resolves again), or
 * the errno.
 *
 * The copy is complete in the temporaries (content, hash, owner, mode,
 * ACL, attributes) before anything is recorded; then, under the parent's
 * lock, the intent records its name there and its identity, the rename
 * makes it visible, its times and flags are set, and the commit follows.
 * A crash leaves it in the temporaries (never placed: purged) or at its
 * path with the intent's identity (placed: reconciliation finishes it),
 * and an abort removes only that identity.
 */
int
ovl_copyup_node(struct dq_overlay *o, const char *vpath, bool content)
    __no_lock_analysis
{
	struct ovl_intent in;
	struct ovl_dirlock *dl;
	struct ovl_entry *e;
	struct ovl_node n;
	struct stat lst, pst, tst, ust;
	struct timespec ts[2];
	char tname[40], parent[PATH_MAX];
	const char *name;
	int dfd, error, lfd, tfd, ufd;
	bool dir, haveintent, locked, placed;

	(void)content;
	ufd = -1;
	error = ovl_node_get(o, vpath, &n);
	if (error != 0)
		return (error);
	if (!n.n_exists)
		return (ENOENT);
	if (n.n_upper)
		return (0);
	lst = n.n_lst;
	dir = S_ISDIR(lst.st_mode);
	if (S_ISSOCK(lst.st_mode) || S_ISCHR(lst.st_mode) ||
	    S_ISBLK(lst.st_mode))
		return (EPERM);		/* never copied (rev 1, 5.3.3) */
	lfd = -1;
	/* One name, not followed: no FD_RESOLVE_BENEATH (ovl_upper_dir). */
	tfd = openat(o->o_upperfd, OVL_TMPDIR, O_RDONLY | O_DIRECTORY |
	    O_NOFOLLOW | O_CLOEXEC);
	if (tfd < 0)
		return (errno);
	memset(&in, 0, sizeof(in));
	in.i_type = OVL_R_COPYUP_INTENT;
	in.i_path = __DECONST(char *, vpath);
	in.i_ctmp = tname;
	haveintent = locked = placed = false;
	dl = NULL;
	dfd = -1;
	tname[0] = '\0';

	/* The node, complete, in the temporary directory. */
	error = ovl_copy_make(o, n.n_lrel, vpath, tfd, tname, sizeof(tname),
	    &lst, &tst, &in.i_base, &lfd, &ufd);
	if (error != 0)
		goto out;
	in.i_kind = lst.st_mode & S_IFMT;
	in.i_udev = (uint64_t)tst.st_dev;
	in.i_uino = (uint64_t)tst.st_ino;

	/*
	 * Into place under the parent's lock, unless the view changed
	 * meanwhile; the intent first.
	 */
	error = ovl_upper_parent(o, vpath, &dfd, &name);
	if (error != 0)
		goto out;
	strlcpy(parent, vpath, sizeof(parent));
	*strrchr(parent, '/') = '\0';
	pthread_rwlock_rdlock(&o->o_renamelock);
	locked = true;
	dl = ovl_dirlock_take(o, parent[0] == '\0' ? "/" : parent);
	pthread_rwlock_rdlock(&o->o_idxlock);
	e = ovl_map_get(&o->o_map, vpath);
	error = dl == NULL ? ENOMEM : e != NULL && (e->e_flags &
	    (OVL_E_WHITEOUT | OVL_E_PENDING)) != 0 ? EAGAIN : 0;
	pthread_rwlock_unlock(&o->o_idxlock);
	if (error == 0 && fstatat(dfd, name, &ust, AT_SYMLINK_NOFOLLOW) == 0)
		/*
		 * Another thread's copy of the same directory (H4: two first
		 * writes under one lower tree) is this one: done.  Anything
		 * else is a change of the view: resolve again.
		 */
		error = dir && S_ISDIR(ust.st_mode) ? EEXIST : EAGAIN;
	/*
	 * A copy-up changes no name of the view: the parent's times (and
	 * flags an immutable or append-only directory refuses the rename
	 * with, M4) are put back after the rename into it.
	 */
	if (error == 0 && fstat(dfd, &pst) != 0)
		error = errno;
	if (error == 0)
		in.i_pflags = pst.st_flags & OVL_NOENTRY_FLAGS ? pst.st_flags :
		    0;
	if (error == 0) {
		error = ovl_rec_intent(o, &in);
		haveintent = error == 0;
	}
	if (error == 0)
		ovl_crashpoint(o, DQ_OVERLAY_CP_COPY_INTENT);
	if (error == 0 && in.i_pflags != 0 && fchflags(dfd, 0) != 0)
		error = errno;
	if (error == 0 && renameat(tfd, tname, dfd, name) != 0)
		error = errno;
	placed = error == 0;
	if (placed && in.i_pflags != 0)
		ovl_crashpoint(o, DQ_OVERLAY_CP_COPY_PARENT);
	ovl_entrydir_restore(dfd, in.i_pflags);
	if (placed) {
		ts[0] = pst.st_atim;
		ts[1] = pst.st_mtim;
		(void)futimens(dfd, ts);
		ovl_crashpoint(o, DQ_OVERLAY_CP_COPY_RENAMED);
		/* Times, then flags; then what upper holds must be exact. */
		ts[0] = lst.st_atim;
		ts[1] = lst.st_mtim;
		if (utimensat(dfd, name, ts, AT_SYMLINK_NOFOLLOW) != 0 ||
		    (lst.st_flags != 0 && chflagsat(dfd, name, lst.st_flags,
		    AT_SYMLINK_NOFOLLOW) != 0) ||
		    fstatat(dfd, name, &ust, AT_SYMLINK_NOFOLLOW) != 0 ||
		    ust.st_flags != lst.st_flags) {
			error = EIO;
			(void)ovl_rec_notice(o, DQ_OVERLAY_N_UNREPRESENTABLE,
			    vpath);
		}
		if (error == 0 && (fsync(dfd) != 0 ||
		    (ufd >= 0 && fsync(ufd) != 0)))
			error = errno;
		if (error == 0)
			error = ovl_rec_copyup_commit(o, &in, &ust);
		if (error == 0) {
			pthread_rwlock_wrlock(&o->o_idxlock);
			ovl_apply_commit(o, &in);
			pthread_rwlock_unlock(&o->o_idxlock);
		} else if (fstatat(dfd, name, &ust, AT_SYMLINK_NOFOLLOW) == 0 &&
		    (uint64_t)ust.st_dev == in.i_udev &&
		    (uint64_t)ust.st_ino == in.i_uino) {
			/* Out of place again, this copy only (by identity). */
			if (in.i_pflags != 0)
				(void)fchflags(dfd, 0);
			(void)chflagsat(dfd, name, 0, AT_SYMLINK_NOFOLLOW);
			(void)unlinkat(dfd, name, dir ? AT_REMOVEDIR : 0);
			ovl_entrydir_restore(dfd, in.i_pflags);
		}
	}
out:
	if (locked) {
		ovl_dirlock_drop(o, dl);
		pthread_rwlock_unlock(&o->o_renamelock);
	}
	if (!placed && tname[0] != '\0')
		ovl_tmp_remove(tfd, tname, dir);
	if (haveintent && error != 0)
		(void)ovl_rec_abort(o, &in);
	if (dfd >= 0)
		close(dfd);
	if (ufd >= 0)
		close(ufd);
	if (lfd >= 0)
		close(lfd);
	close(tfd);
	return (error == EEXIST ? 0 : error);
}

/*
 * Every ancestor of vpath in upper, root first (5.3.3 step 2: parents
 * with metadata, no entries).
 */
int
ovl_copyup_parents(struct dq_overlay *o, const char *vpath)
{
	char p[PATH_MAX];
	char *s;
	int error;

	if (strlcpy(p, vpath, sizeof(p)) >= sizeof(p))
		return (ENAMETOOLONG);
	for (s = p + 1; (s = strchr(s, '/')) != NULL; s++) {
		*s = '\0';
		error = ovl_copyup_node(o, p, false);
		*s = '/';
		if (error != 0)
			return (error);
	}
	return (0);
}

/* A directory and its ancestors in upper (attribute changes on it). */
int
ovl_copyup_dir(struct dq_overlay *o, const char *vpath)
{
	int error;

	if (strcmp(vpath, "/") == 0)
		return (0);
	error = ovl_copyup_parents(o, vpath);
	return (error != 0 ? error : ovl_copyup_node(o, vpath, false));
}

/*
 * The pool.
 */
static void
ovl_waiters_run(struct dq_overlay *o, struct ovl_job *j, int error)
{
	struct ovl_waiter *w;
	const struct dq_event *ev;
	const struct dq_resolve_body *rb;

	while ((w = STAILQ_FIRST(&j->j_waiters)) != NULL) {
		STAILQ_REMOVE_HEAD(&j->j_waiters, w_link);
		ev = w->w_ev;
		if (error == 0 || error == EAGAIN)
			/*
			 * The copy is in place (or the view changed): again,
			 * with dq_serve_overlay()'s fallback, so a refused
			 * answer never leaves the requester waiting (M1).
			 */
			(void)ovl_resolve_answer(o, ev);
		else if (dq_event_resolve(ev, &rb, NULL, NULL, NULL,
		    NULL) == 0)
			/* ESRCH: the requester left meanwhile, which is normal. */
			(void)dq_reply_resolve_errno(o->o_q, ev->de_id,
			    dq_resolve_errno_allowed_ev(rb, error) ? error :
			    EIO);
		free(w->w_ev);
		free(w);
	}
}

static void *
ovl_copy_thread(void *arg)
{
	struct dq_overlay *o = arg;
	struct ovl_job *j;
	int error;

	pthread_mutex_lock(&o->o_copylock);
	for (;;) {
		while (TAILQ_EMPTY(&o->o_jobq) && !o->o_copystop)
			pthread_cond_wait(&o->o_copycv, &o->o_copylock);
		if ((j = TAILQ_FIRST(&o->o_jobq)) == NULL)
			break;
		TAILQ_REMOVE(&o->o_jobq, j, j_link);
		pthread_mutex_unlock(&o->o_copylock);
		ovl_crashpoint(o, DQ_OVERLAY_CP_COPY_JOB);

		if (j->j_fill != NULL) {
			/*
			 * A rename's fill answers the rename itself; the
			 * events held on its names are resolved again.
			 */
			ovl_rfill_run(o, j->j_fill);
			error = EAGAIN;
		} else {
			error = ovl_copyup_parents(o, j->j_path);
			if (error == 0)
				error = ovl_copyup_node(o, j->j_path, true);
		}

		/* No more waiters attach once the job leaves the map. */
		pthread_mutex_lock(&o->o_copylock);
		LIST_REMOVE(j, j_hlink);
		if (j->j_fill != NULL)
			atomic_fetch_sub(&o->o_nfills, 1);
		pthread_mutex_unlock(&o->o_copylock);
		ovl_waiters_run(o, j, error);
		if (j->j_fill != NULL)
			ovl_rfill_free(j->j_fill);
		free(j->j_path);
		free(j->j_path2);
		free(j);
		pthread_mutex_lock(&o->o_copylock);
	}
	pthread_mutex_unlock(&o->o_copylock);
	return (NULL);
}

/*
 * Hand an event over to the pool: attach it to the job of vpath, or queue
 * one.  The caller has run the event's own access check (5.3.3 step 1).
 */
int
ovl_copy_enqueue(struct dq_overlay *o, const char *vpath,
    const struct dq_event *ev)
{
	struct ovl_waiter *w;
	struct ovl_job *j;

	if ((w = calloc(1, sizeof(*w))) == NULL ||
	    (w->w_ev = malloc(ev->de_size)) == NULL) {
		free(w);
		return (ENOMEM);
	}
	memcpy(w->w_ev, ev, ev->de_size);
	w->w_evlen = ev->de_size;
	pthread_mutex_lock(&o->o_copylock);
	if (o->o_copystop) {
		/* No thread would run it: the caller answers EIO. */
		pthread_mutex_unlock(&o->o_copylock);
		free(w->w_ev);
		free(w);
		return (EIO);
	}
	LIST_FOREACH(j, &o->o_jobs, j_hlink)
		if (j->j_fill == NULL && strcmp(j->j_path, vpath) == 0)
			break;
	if (j == NULL) {
		if ((j = calloc(1, sizeof(*j))) == NULL ||
		    (j->j_path = strdup(vpath)) == NULL) {
			pthread_mutex_unlock(&o->o_copylock);
			free(j);
			free(w->w_ev);
			free(w);
			return (ENOMEM);
		}
		STAILQ_INIT(&j->j_waiters);
		LIST_INSERT_HEAD(&o->o_jobs, j, j_hlink);
		TAILQ_INSERT_TAIL(&o->o_jobq, j, j_link);
		pthread_cond_signal(&o->o_copycv);
	}
	STAILQ_INSERT_TAIL(&j->j_waiters, w, w_link);
	pthread_mutex_unlock(&o->o_copylock);
	return (0);
}

/*
 * A rename's fill job (5.3.4, M2), in three steps.  ovl_rfill_register()
 * puts it in o_jobs under both of the rename's names, not yet runnable,
 * while the rename holds its directory locks and before its placeholders
 * are placed: from then on every event on the names is held by
 * ovl_rfill_attach(), and every mutation that takes one of those locks
 * after the rename finds it (ovl_rfill_held) and resolves again, to be
 * held.  ovl_rfill_queue() makes it runnable after the verdict;
 * ovl_rfill_cancel() takes it out after a refusal and resolves its held
 * events again.  NULL (ENOMEM) when the job cannot be made.
 */
struct ovl_job *
ovl_rfill_register(struct dq_overlay *o, struct ovl_fill *f)
{
	struct ovl_job *j;

	if ((j = calloc(1, sizeof(*j))) == NULL ||
	    (j->j_path = strdup(f->f_in.i_path2)) == NULL ||
	    (j->j_path2 = strdup(f->f_in.i_path)) == NULL) {
		if (j != NULL) {
			free(j->j_path);
			free(j);
		}
		return (NULL);
	}
	j->j_fill = f;
	STAILQ_INIT(&j->j_waiters);
	pthread_mutex_lock(&o->o_copylock);
	LIST_INSERT_HEAD(&o->o_jobs, j, j_hlink);
	atomic_fetch_add(&o->o_nfills, 1);
	pthread_mutex_unlock(&o->o_copylock);
	return (j);
}

/* Runnable (after the verdict); ENXIO when the pool is stopping. */
int
ovl_rfill_queue(struct dq_overlay *o, struct ovl_job *j)
{

	pthread_mutex_lock(&o->o_copylock);
	if (o->o_copystop) {
		pthread_mutex_unlock(&o->o_copylock);
		return (ENXIO);
	}
	TAILQ_INSERT_TAIL(&o->o_jobq, j, j_link);
	pthread_cond_signal(&o->o_copycv);
	pthread_mutex_unlock(&o->o_copylock);
	return (0);
}

/*
 * Out of the map before it ran (a refusal, a trial, a failure before the
 * fill): its held events are resolved again.  The fill itself stays the
 * caller's.  Called with no overlay lock held.
 */
void
ovl_rfill_cancel(struct dq_overlay *o, struct ovl_job *j)
{

	pthread_mutex_lock(&o->o_copylock);
	LIST_REMOVE(j, j_hlink);
	atomic_fetch_sub(&o->o_nfills, 1);
	pthread_mutex_unlock(&o->o_copylock);
	ovl_waiters_run(o, j, EAGAIN);
	free(j->j_path);
	free(j->j_path2);
	free(j);
}

/* A name the event acts on is a fill's, or (ancestors) is above one. */
static bool
ovl_rfill_hits(const struct ovl_job *j, const char *p, bool ancestors)
{

	if (p == NULL)
		return (false);
	if (strcmp(p, j->j_path) == 0 || strcmp(p, j->j_path2) == 0)
		return (true);
	return (ancestors && (ovl_path_under(j->j_path, p) ||
	    ovl_path_under(j->j_path2, p)));
}

/*
 * Is a fill registered on a name this mutation acts on (or, with
 * ancestors, below a directory it renames or removes)?  Under the
 * mutation's directory locks: a true answer is EAGAIN for it, which
 * resolves the event again and holds it on the job (review 1, H1).  No
 * fill costs one atomic load.
 */
bool
ovl_rfill_held(struct dq_overlay *o, const char *path, const char *path2,
    bool ancestors)
{
	struct ovl_job *j;
	bool hit;

	if (atomic_load(&o->o_nfills) == 0)
		return (false);
	hit = false;
	pthread_mutex_lock(&o->o_copylock);
	LIST_FOREACH(j, &o->o_jobs, j_hlink)
		if (j->j_fill != NULL && (ovl_rfill_hits(j, path, ancestors) ||
		    ovl_rfill_hits(j, path2, ancestors))) {
			hit = true;
			break;
		}
	pthread_mutex_unlock(&o->o_copylock);
	return (hit);
}

/*
 * Hold ev on the fill whose names it acts on (path, path2; with ancestors,
 * a directory above them, for a rename or rmdir that would move or remove
 * them): 0 when held (resolved again when the fill ends), ENOENT when no
 * fill is concerned.  No fill running costs one atomic load.
 */
int
ovl_rfill_attach(struct dq_overlay *o, const char *path, const char *path2,
    bool ancestors, const struct dq_event *ev)
{
	struct ovl_waiter *w;
	struct ovl_job *j;

	if (atomic_load(&o->o_nfills) == 0)
		return (ENOENT);
	if ((w = calloc(1, sizeof(*w))) == NULL ||
	    (w->w_ev = malloc(ev->de_size)) == NULL) {
		free(w);
		return (ENOMEM);
	}
	memcpy(w->w_ev, ev, ev->de_size);
	w->w_evlen = ev->de_size;
	pthread_mutex_lock(&o->o_copylock);
	LIST_FOREACH(j, &o->o_jobs, j_hlink)
		if (j->j_fill != NULL && (ovl_rfill_hits(j, path, ancestors) ||
		    ovl_rfill_hits(j, path2, ancestors)))
			break;
	if (j != NULL)
		STAILQ_INSERT_TAIL(&j->j_waiters, w, w_link);
	pthread_mutex_unlock(&o->o_copylock);
	if (j == NULL) {
		free(w->w_ev);
		free(w);
		return (ENOENT);
	}
	return (0);
}

int
ovl_copy_start(struct dq_overlay *o)
{
	size_t len;
	int cpus, error, i;

	len = sizeof(cpus);
	if (sysctlbyname("kern.smp.cpus", &cpus, &len, NULL, 0) != 0 ||
	    cpus < 1)
		cpus = 1;
	o->o_copythr = calloc((size_t)cpus, sizeof(*o->o_copythr));
	if (o->o_copythr == NULL)
		return (ENOMEM);
	for (i = 0; i < cpus; i++) {
		error = pthread_create(&o->o_copythr[i], NULL, ovl_copy_thread,
		    o);
		if (error != 0)
			return (error);
		o->o_ncopythr++;
	}
	return (0);
}

/* Stop the pool: queued jobs still run, then the threads exit. */
void
ovl_copy_stop(struct dq_overlay *o)
{
	int i;

	if (o->o_copythr == NULL)
		return;	/* stopped already (dq_overlay_quiesce) */
	pthread_mutex_lock(&o->o_copylock);
	o->o_copystop = true;
	pthread_cond_broadcast(&o->o_copycv);
	pthread_mutex_unlock(&o->o_copylock);
	for (i = 0; i < o->o_ncopythr; i++)
		pthread_join(o->o_copythr[i], NULL);
	free(o->o_copythr);
	o->o_copythr = NULL;
	o->o_ncopythr = 0;
}
