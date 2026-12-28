/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * DescriptorQueue: the dq fileops for DQ_KIND_FILE.
 *
 * A served file is a struct file with this table and no vnode.  Every
 * answer a regular file gives from its vnode this table gives from the
 * presented identity or from the controller: fstat, fstatfs, fpathconf,
 * F_KINFO and realpath read the identity; read and write post READ and
 * WRITE events; truncate, fchmod, fchown, futimens and fchflags post
 * SETATTR after the permission rules a vnode applies (D96); fsync,
 * fallocate, fspacectl, the record locks and (under dp_ioctl = EVENT) the
 * ioctls a regular file does not answer locally are events too.  Seek,
 * poll, kqueue and the ioctls a regular file answers from its vnode's
 * state alone stay local.  A descriptor minted without DQ_MINT_F_WRITE is
 * read-only: the mutating operations answer what a read-only descriptor on
 * a real file answers (D87), and dq(4) lists each one.
 */

#include "opt_dq.h"

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/acl.h>
#include <sys/capsicum.h>
#include <sys/event.h>
#include <sys/fcntl.h>
#include <sys/file.h>
#include <sys/filedesc.h>
#include <sys/filio.h>
#include <sys/ioccom.h>
#include <sys/kernel.h>
#include <sys/limits.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/mutex.h>
#include <sys/poll.h>
#include <sys/priv.h>
#include <sys/proc.h>
#include <sys/dqres.h>
#include <sys/extattr.h>
#include <sys/rangelock.h>
#include <sys/refcount.h>
#include <sys/rwlock.h>
#include <sys/selinfo.h>
#include <sys/sf_buf.h>
#include <sys/stat.h>
#include <sys/sysent.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <sys/unistd.h>
#include <sys/user.h>
#include <sys/vnode.h>

#include <crypto/siphash/siphash.h>

#include <security/mac/mac_framework.h>

#include <vm/vm.h>
#include <vm/vm_param.h>
#include <vm/pmap.h>
#include <vm/vm_extern.h>
#include <vm/vm_map.h>
#include <vm/vm_object.h>
#include <vm/vm_page.h>
#include <vm/vm_pager.h>


#include <dev/dq/dq.h>
#include <dev/dq/dq_kern.h>
#include <dev/dq/dq_var.h>

_Static_assert(DQ_MNAMELEN == MNAMELEN, "DQ_MNAMELEN");
_Static_assert(DQ_MFSNAMELEN == MFSNAMELEN, "DQ_MFSNAMELEN");
/* ux-9 (rev 8 ABI table): 24 + name, 16 + struct acl; padded to 8. */
_Static_assert(sizeof(struct dq_extattr_body) == 24, "dq_extattr_body");
_Static_assert(sizeof(struct dq_acl_body) == 16, "dq_acl_body");
_Static_assert((sizeof(struct dq_acl_body) + sizeof(struct acl)) % 8 == 0,
    "dq_acl_body + struct acl");

/*
 * O_PATH (D133, plan 4.7, D244): a served file opened O_PATH gets
 * dq_path_fileops, which mirrors path_fileops member by member: no data,
 * no mode or owner change through it, no seek, mapping or flock(2) and
 * record locks, POLLNVAL, kevent only when FKQALLOWED, no locks but the
 * POSIX release of a close; stat, statfs, pathconf, kinfo, fcntl, fsync,
 * setattr, ACLs and extended attributes as on the object.  Code outside
 * this file that tests for path_fileops by identity tests for this table
 * through the open flag (FILE_IS_OPATH()); dq_file_bind() asserts that
 * the two agree.
 */
#define	DQ_OPATH(fp)	((fp)->f_ops == &dq_path_fileops)
#define	DQ_FILEOPS(fp)	((fp)->f_ops == &dq_fileops || DQ_OPATH(fp))

static fo_rdwr_t	dq_read;
static fo_rdwr_t	dq_write;
static fo_truncate_t	dq_truncate;
static fo_ioctl_t	dq_ioctl;
static fo_poll_t	dq_poll;
static fo_kqfilter_t	dq_kqfilter;
static fo_stat_t	dq_stat;
static fo_close_t	dq_close;
static fo_chmod_t	dq_chmod;
static fo_chown_t	dq_chown;
static fo_seek_t	dq_seek;
static fo_fill_kinfo_t	dq_fill_kinfo;
static fo_mmap_t	dq_mmap;
static fo_add_seals_t	dq_add_seals;
static fo_get_seals_t	dq_get_seals;
static fo_fallocate_t	dq_fallocate;
static fo_fspacectl_t	dq_fspacectl;
static fo_pathconf_t	dq_pathconf;
static fo_statfs_t	dq_statfs;
static fo_fsync_t	dq_fsync;
static fo_setattr_t	dq_setattr;
static fo_fadvise_t	dq_fadvise;
static fo_readdir_t	dq_readdir;
static fo_acl_t		dq_acl;
static fo_extattr_t	dq_extattr;
static fo_fcntl_t	dq_fcntl;
static fo_advlock_t	dq_advlock;
static fo_sendfile_t	dq_sendfile;

/*
 * DFLAG_FLOCK | DFLAG_RECLOCK: locks are LOCK events (D98).
 * DFLAG_PRIVWRITE: a private mapping is copy-on-write in an anonymous
 * shadow and needs no write right on the descriptor (D103).
 */
const struct fileops dq_fileops = {
	.fo_read = dq_read,
	.fo_write = dq_write,
	.fo_truncate = dq_truncate,
	.fo_ioctl = dq_ioctl,
	.fo_poll = dq_poll,
	.fo_kqfilter = dq_kqfilter,
	.fo_stat = dq_stat,
	.fo_close = dq_close,
	.fo_chmod = dq_chmod,
	.fo_chown = dq_chown,
	.fo_sendfile = dq_sendfile,
	.fo_seek = dq_seek,
	.fo_fill_kinfo = dq_fill_kinfo,
	.fo_mmap = dq_mmap,
	.fo_add_seals = dq_add_seals,
	.fo_get_seals = dq_get_seals,
	.fo_fallocate = dq_fallocate,
	.fo_fspacectl = dq_fspacectl,
	.fo_cmp = file_kcmp_generic,
	.fo_pathconf = dq_pathconf,
	.fo_statfs = dq_statfs,
	.fo_fsync = dq_fsync,
	.fo_setattr = dq_setattr,
	.fo_fadvise = dq_fadvise,
	.fo_readdir = dq_readdir,
	.fo_copy_file_range = file_generic_copy_range,
	.fo_acl = dq_acl,
	.fo_extattr = dq_extattr,
	.fo_fcntl = dq_fcntl,
	.fo_advlock = dq_advlock,
	.fo_flags = DFLAG_PASSABLE | DFLAG_SEEKABLE | DFLAG_FLOCK |
	    DFLAG_RECLOCK | DFLAG_PRIVWRITE,
};

static fo_rdwr_t	dq_path_readwrite;
static fo_truncate_t	dq_path_truncate;
static fo_ioctl_t	dq_path_ioctl;
static fo_poll_t	dq_path_poll;
static fo_chmod_t	dq_path_chmod;
static fo_chown_t	dq_path_chown;
static fo_sendfile_t	dq_path_sendfile;

/* An O_PATH served file (D244): path_fileops' members, the object's. */
static const struct fileops dq_path_fileops = {
	.fo_read = dq_path_readwrite,
	.fo_write = dq_path_readwrite,
	.fo_truncate = dq_path_truncate,
	.fo_ioctl = dq_path_ioctl,
	.fo_poll = dq_path_poll,
	.fo_kqfilter = dq_kqfilter,
	.fo_stat = dq_stat,
	.fo_close = dq_close,
	.fo_chmod = dq_path_chmod,
	.fo_chown = dq_path_chown,
	.fo_sendfile = dq_path_sendfile,
	.fo_fill_kinfo = dq_fill_kinfo,
	.fo_cmp = file_kcmp_generic,
	.fo_pathconf = dq_pathconf,
	.fo_statfs = dq_statfs,
	.fo_fsync = dq_fsync,
	.fo_setattr = dq_setattr,
	.fo_acl = dq_acl,
	.fo_extattr = dq_extattr,
	.fo_fcntl = dq_fcntl,
	.fo_advlock = dq_advlock,
	.fo_flags = DFLAG_PASSABLE,	/* neither FLOCK nor RECLOCK */
};

static int
dq_path_readwrite(struct file *fp __unused, struct uio *uio __unused,
    struct ucred *active_cred __unused, int flags __unused,
    struct thread *td __unused)
{

	return (EBADF);
}

/* badfo_truncate()'s answer; ftruncate(2) refuses the open mode first. */
static int
dq_path_truncate(struct file *fp __unused, off_t length __unused,
    struct ucred *active_cred __unused, struct thread *td __unused)
{

	return (EINVAL);
}

static int
dq_path_ioctl(struct file *fp __unused, u_long com __unused,
    void *data __unused, struct ucred *active_cred __unused,
    struct thread *td __unused)
{

	return (EBADF);
}

static int
dq_path_poll(struct file *fp __unused, int events __unused,
    struct ucred *active_cred __unused, struct thread *td __unused)
{

	return (POLLNVAL);
}

static int
dq_path_chmod(struct file *fp __unused, mode_t mode __unused,
    struct ucred *active_cred __unused, struct thread *td __unused)
{

	return (EBADF);
}

static int
dq_path_chown(struct file *fp __unused, uid_t uid __unused,
    gid_t gid __unused, struct ucred *active_cred __unused,
    struct thread *td __unused)
{

	return (EBADF);
}

static int
dq_path_sendfile(struct file *fp __unused, int sockfd __unused,
    struct uio *hdr_uio __unused, struct uio *trl_uio __unused,
    off_t offset __unused, size_t nbytes __unused, off_t *sent __unused,
    int flags __unused, struct thread *td __unused)
{

	return (EBADF);
}

/*
 * Lock owners for flock(2) and OFD locks (D98, B6): a keyed hash of the
 * struct file pointer, as fusefs derives them, so the id is stable across
 * dup and fork, distinct per open and discloses no kernel address.  The
 * key is drawn once, at device initialisation.
 */
static uint8_t dq_lock_owner_key[SIPHASH_KEY_LENGTH];

void
dq_file_init(void)
{

	arc4random_buf(dq_lock_owner_key, sizeof(dq_lock_owner_key));
}

static uint64_t
dq_lock_owner(void *id, int flags)
{
	SIPHASH_CTX ctx;

	if ((flags & (F_FLOCK | F_OFD)) != 0)
		return (SipHashX(&ctx, 2, 4, dq_lock_owner_key, &id, sizeof(id)));
	/* The leader: what closef, fdclearlocks and fcntl pass as id. */
	return ((uint64_t)((struct proc *)id)->p_pid);
}

/*
 * Identity and policy validation (design 7.4, dq(4)).  Each refusal names
 * its reason so a controller can fix what it presented.
 */

bool
dq_path_normalized(const char *path, size_t len)
{
	size_t i, start;

	if (len == 0 || path[0] != '/')
		return (false);
	if (len == 1)
		return (true);
	if (path[len - 1] == '/')
		return (false);
	for (i = 1; i <= len; i++) {
		if (i == len || path[i] == '/') {
			/* The component [start, i). */
			for (start = i; start > 0 && path[start - 1] != '/';
			    start--)
				;
			if (i == start)
				return (false);	/* empty: "//" */
			if (path[start] == '.' && (i - start == 1 ||
			    (i - start == 2 && path[start + 1] == '.')))
				return (false);
		}
	}
	return (true);
}

static bool
dq_string_terminated(const char *s, size_t size)
{

	return (strnlen(s, size) < size);
}

static bool
dq_time_valid(const struct dq_timespec *ts)
{

	return (ts->tv_nsec >= 0 && ts->tv_nsec < 1000000000L);
}

/*
 * The file flags a vnode accepts: ufs_setattr's set (the "settable" masks
 * of sys/stat.h cover every bit of a 32-bit word, so the ufs list is the
 * rule).  SETATTR sets no other, and an identity presents no other (the
 * rest of sys/stat.h's are not used by FreeBSD).
 */
#define	DQ_FLAGS_SETTABLE	(SF_APPEND | SF_ARCHIVED | SF_IMMUTABLE | \
	SF_NOUNLINK | SF_SNAPSHOT | UF_APPEND | UF_ARCHIVE | UF_HIDDEN | \
	UF_IMMUTABLE | UF_NODUMP | UF_NOUNLINK | UF_OFFLINE | UF_OPAQUE | \
	UF_READONLY | UF_REPARSE | UF_SPARSE | UF_SYSTEM | UF_NOCACHE)

/*
 * A statfs a FreeBSD file system can report (rev 8 2.4): no more free
 * blocks or files than there are, available blocks no more than free (a
 * negative count is the reserve in use), a non-zero block and I/O size, a
 * name length a component can have, and a type name.
 */
static bool
dq_statfs_possible(const struct dq_statfs *ds)
{

	return (ds->ds_bfree <= ds->ds_blocks &&
	    (ds->ds_bavail < 0 || (uint64_t)ds->ds_bavail <= ds->ds_bfree) &&
	    (ds->ds_ffree < 0 || (uint64_t)ds->ds_ffree <= ds->ds_files) &&
	    ds->ds_bsize != 0 && ds->ds_iosize != 0 &&
	    ds->ds_namemax <= NAME_MAX && ds->ds_fstypename[0] != '\0');
}

/* The pathconf values a kernel answers within their limits (rev 8 2.4). */
static bool
dq_pathconf_possible(const struct dq_pathconf *pc)
{

	return (((pc->dp_valid & ((uint64_t)1 << DQ_PC_NAME_MAX)) == 0 ||
	    (pc->dp_value[DQ_PC_NAME_MAX] >= 1 &&
	    pc->dp_value[DQ_PC_NAME_MAX] <= NAME_MAX)) &&
	    ((pc->dp_valid & ((uint64_t)1 << DQ_PC_LINK_MAX)) == 0 ||
	    pc->dp_value[DQ_PC_LINK_MAX] >= 1) &&
	    ((pc->dp_valid & ((uint64_t)1 << DQ_PC_PATH_MAX)) == 0 ||
	    pc->dp_value[DQ_PC_PATH_MAX] == PATH_MAX));
}

int
dq_ident_validate(u_int kind, const struct dq_ident_file *di, int *reason)
{
	const struct dq_statfs *ds;
	size_t mlen;
	mode_t type;

	*reason = DQ_REASON_NONE;
	switch (kind) {
	case DQ_KIND_FILE:
		type = S_IFREG;
		break;
	case DQ_KIND_DIR:		/* 1c-iii-b, D168 */
		type = S_IFDIR;
		break;
	case DQ_KIND_SYMLINK:		/* 1c-iii-b, D168: the size is the
					   target's length, 0 for an empty
					   target as symlink(2) allows */
		type = S_IFLNK;
		if (di->di_size >= DQ_PATH_MAX) {
			*reason = DQ_REASON_SIZE;
			return (EINVAL);
		}
		break;
	case DQ_KIND_ANY:
		/*
		 * A RESOLVE ATTR or LINK identity (D160): attributes only, no
		 * object, so any file type, and the block size is what the
		 * presented node has (not 0).
		 */
		type = di->di_mode & S_IFMT;
		switch (type) {
		case S_IFREG: case S_IFDIR: case S_IFLNK: case S_IFIFO:
		case S_IFSOCK: case S_IFCHR: case S_IFBLK: case S_IFWHT:
			break;
		default:
			*reason = DQ_REASON_TYPE;
			return (EINVAL);
		}
		break;
	default:
		*reason = DQ_REASON_KIND;
		return (EINVAL);
	}
	if (di->di_pathlen == 0 || di->di_pathlen >= DQ_PATH_MAX ||
	    di->di_path[di->di_pathlen] != '\0' ||
	    strnlen(di->di_path, DQ_PATH_MAX) != di->di_pathlen ||
	    !dq_path_normalized(di->di_path, di->di_pathlen)) {
		*reason = DQ_REASON_PATH;
		return (EINVAL);
	}
	ds = &di->di_statfs;
	if (!dq_string_terminated(ds->ds_mntonname, DQ_MNAMELEN) ||
	    !dq_string_terminated(ds->ds_mntfromname, DQ_MNAMELEN) ||
	    !dq_string_terminated(ds->ds_fstypename, DQ_MFSNAMELEN)) {
		*reason = DQ_REASON_STRING;
		return (EINVAL);
	}
	mlen = strlen(ds->ds_mntonname);
	if (mlen == 0 || ds->ds_mntonname[0] != '/' ||
	    strncmp(ds->ds_mntonname, di->di_path, mlen) != 0 ||
	    (mlen > 1 && di->di_pathlen > mlen && di->di_path[mlen] != '/') ||
	    (mlen > 1 && ds->ds_mntonname[mlen - 1] == '/')) {
		*reason = DQ_REASON_MNTNAME;
		return (EINVAL);
	}
	if (ds->ds_namemax == 0) {
		*reason = DQ_REASON_NAMEMAX;
		return (EINVAL);
	}
	if (!dq_statfs_possible(ds)) {
		*reason = DQ_REASON_STATFS;
		return (EINVAL);
	}
	if ((di->di_mode & ~(S_IFMT | ALLPERMS)) != 0) {
		*reason = DQ_REASON_MODE;
		return (EINVAL);
	}
	if ((di->di_mode & S_IFMT) != type) {
		*reason = DQ_REASON_TYPE;
		return (EINVAL);
	}
	/*
	 * D195: set-id bits may be presented by an object as by an ATTR
	 * answer; they are never honoured (a served image never execs
	 * set-id, I5) and a write or chown clears them as ufs does.
	 */
	if ((di->di_uid == (uint32_t)(uid_t)-1) ||
	    (di->di_gid == (uint32_t)(gid_t)-1)) {
		*reason = DQ_REASON_OWNER;	/* VNOVAL: no owner */
		return (EINVAL);
	}
	if ((di->di_flags & ~DQ_FLAGS_SETTABLE) != 0) {
		*reason = DQ_REASON_STFLAGS;
		return (EINVAL);
	}
	if (kind == DQ_KIND_ANY ? di->di_blksize == 0 :
	    di->di_blksize < PAGE_SIZE) {
		*reason = DQ_REASON_BLKSIZE;
		return (EINVAL);
	}
	if (di->di_size > OFF_MAX) {
		*reason = DQ_REASON_SIZE;
		return (EINVAL);
	}
	if (!dq_time_valid(&di->di_atime) || !dq_time_valid(&di->di_mtime) ||
	    !dq_time_valid(&di->di_ctime) || !dq_time_valid(&di->di_birthtime)) {
		*reason = DQ_REASON_TIME;
		return (EINVAL);
	}
	if ((DQ_PC_NCOUNT < 64 &&
	    (di->di_pathconf.dp_valid & ~(((uint64_t)1 << DQ_PC_NCOUNT) - 1)) != 0) ||
	    !dq_pathconf_possible(&di->di_pathconf)) {
		*reason = DQ_REASON_PATHCONF;
		return (EINVAL);
	}
	if (di->di_pad0 != 0 || ds->ds_pad0 != 0 || ds->ds_pad1 != 0) {
		*reason = DQ_REASON_VERSION;
		return (EINVAL);
	}
	return (0);
}

/*
 * The set stage 1b accepts (plan section 3): writes, locks and ioctls as
 * events, the data cache, shared writable mappings when writes are served
 * (N13), no exec; GETATTR and CLOSE are the optional events.
 */
int
dq_policy_validate(const struct dq_policy *pol, int *reason)
{

	*reason = DQ_REASON_POLICY;
	if (pol->dp_cache != DQ_CACHE_NONE && pol->dp_cache != DQ_CACHE_ATTR &&
	    pol->dp_cache != DQ_CACHE_DATA)
		return (EINVAL);
	if (pol->dp_write != DQ_DENY && pol->dp_write != DQ_EVENT)
		return (EINVAL);
	if (pol->dp_mmap_shared_write != DQ_DENY &&
	    (pol->dp_mmap_shared_write != DQ_ALLOW ||
	    pol->dp_write != DQ_EVENT))
		return (EINVAL);
	if (pol->dp_exec != DQ_DENY || pol->dp_lock != DQ_EVENT)
		return (EINVAL);
	if (pol->dp_ioctl != DQ_DENY && pol->dp_ioctl != DQ_EVENT)
		return (EINVAL);
	if (pol->dp_deadline_ms < DQ_DEADLINE_DEFAULT)
		return (EINVAL);
	if ((pol->dp_events & ~(DQ_EVENTS_GETATTR | DQ_EVENTS_CLOSE |
	    DQ_EVENTS_EXTATTR | DQ_EVENTS_ACL)) != 0)
		return (EINVAL);
	/*
	 * ACL events wait for presented ACLs (C20 re-check 1 R1-1): every
	 * served access check reads mode bits, so an ACL a controller showed
	 * would not be enforced.  A test kernel's knob admits the bit for
	 * the pins of the machinery.
	 */
	if ((pol->dp_events & DQ_EVENTS_ACL) != 0
#ifdef DQ_FAULT_INJECTION
	    && !dq_faultinj_admit_acl_events()
#endif
	    ) {
		*reason = DQ_REASON_ACLEVENTS;
		return (EINVAL);
	}
	if ((pol->dp_flags & ~DQ_PF_VALID) != 0)
		return (EINVAL);
	*reason = DQ_REASON_RIGHTS;
	if (pol->dp_rights_version != CAP_RIGHTS_VERSION ||
	    !cap_rights_is_valid(&pol->dp_rights))
		return (EINVAL);
	*reason = DQ_REASON_NONE;
	return (0);
}

/*
 * The policy a kind admits (D168).  A directory is never written,
 * executed or mapped shared and caches at most its attributes; a symbolic
 * link is an O_PATH object: everything DENY, locks as events, no data
 * cache.
 */
int
dq_policy_validate_kind(u_int kind, const struct dq_policy *pol, int *reason)
{
	int error;

	error = dq_policy_validate(pol, reason);
	if (error != 0)
		return (error);
	switch (kind) {
	case DQ_KIND_FILE:
		return (0);
	case DQ_KIND_DIR:
	case DQ_KIND_SYMLINK:
		if (pol->dp_write != DQ_DENY || pol->dp_exec != DQ_DENY ||
		    pol->dp_mmap_shared_write != DQ_DENY ||
		    (pol->dp_cache != DQ_CACHE_NONE &&
		    pol->dp_cache != DQ_CACHE_ATTR) ||
		    (kind == DQ_KIND_SYMLINK && pol->dp_ioctl != DQ_DENY)) {
			*reason = DQ_REASON_POLICY;
			return (EINVAL);
		}
		return (0);
	default:
		*reason = DQ_REASON_KIND;
		return (EINVAL);
	}
}

/*
 * A new identity for a live object (SETIDENT, a GETATTR reply): its own
 * kind's rules, and a symbolic link's size stays its target's length.
 * N3 (rev 8 2.4): st_dev and st_gen, and the file system's id, are fixed
 * for a vnode's life on every file system, so they are for an object's:
 * an identity that changes one is refused.  st_ino is not: msdosfs takes
 * a file's from its directory entry, which a rename moves
 * (msdosfs_getattr, msdosfs_rename), and fusefs from each attribute reply
 * (fuse_internal_cache_attrs), so a new st_ino is accepted and the object
 * is re-indexed under it (audit 2026-12-02 1g).  *reasonp gets the reason.
 */
int
dq_object_ident_check(struct dq_object *o, const struct dq_ident_file *ident,
    int *reasonp)
{
	int error;
	bool same;

	if (dq_ident_validate(o->o_kind, ident, reasonp) != 0)
		return (EINVAL);
	if (o->o_kind == DQ_KIND_SYMLINK && ident->di_size != o->o_targetlen) {
		*reasonp = DQ_REASON_SIZE;
		return (EINVAL);
	}
	DQO_LOCK(o);
	same = o->o_ident.di_dev == ident->di_dev &&
	    o->o_ident.di_gen == ident->di_gen &&
	    o->o_ident.di_statfs.ds_fsid[0] == ident->di_statfs.ds_fsid[0] &&
	    o->o_ident.di_statfs.ds_fsid[1] == ident->di_statfs.ds_fsid[1];
	/* The policy is fixed at mint but for DQ_EVENTS_CLOSE (C20). */
	error = dq_ident_policy_check(ident, &o->o_policy, reasonp);
	DQO_UNLOCK(o);
	if (!same) {
		*reasonp = DQ_REASON_IDENT;
		return (EINVAL);
	}
	return (error);
}

/*
 * Install the minted descriptor in the controller (D86): the rights the
 * policy names, O_CLOEXEC, and CAP_XFER_NONE so it cannot be sent; it
 * reaches a requester by inheritance until RESOLVE installs it (1c).  The
 * access mode is fixed here as open(2) fixes it (D95).
 */
int
dq_file_install(struct thread *td, struct dq_object *o,
    const struct dq_policy *pol, u_int mflags, int *fdp)
{
	struct fdinstall_prop prop = { .fip_xfer_state = CAP_XFER_NONE };
	struct filecaps fcaps;
	struct file *fp;
	int error;

	error = falloc_noinstall(td, &fp);
	if (error != 0) {
		/*
		 * No file ever referenced it; retire it here, post no CLOSE,
		 * and drop its pager object as dq_close would.
		 */
		DQO_LOCK(o);
		o->o_policy.dp_events &= ~DQ_EVENTS_CLOSE;
		DQO_UNLOCK(o);
		dq_object_vm_unbound(o);
		dq_object_retire(o, td);
		return (error);
	}
	dq_object_hold(o);	/* the struct file's reference */
	DQO_LOCK(o);
	o->o_fp = fp;
	DQO_UNLOCK(o);
	/*
	 * The policy's rights, with the fcntl and ioctl sets a
	 * cap_rights_limit(2) to those rights would leave (kern_cap_rights_limit):
	 * everything when the right is held, nothing when it is not.
	 */
	filecaps_fill(&fcaps);
	fcaps.fc_rights = pol->dp_rights;
	if (!cap_rights_is_set(&fcaps.fc_rights, CAP_FCNTL))
		fcaps.fc_fcntls = 0;
	if (!cap_rights_is_set(&fcaps.fc_rights, CAP_IOCTL))
		fcaps.fc_nioctls = 0;
	finit(fp, FREAD | ((mflags & DQ_MINT_F_WRITE) != 0 ? FWRITE : 0),
	    DTYPE_DQ, o, &dq_fileops);
	error = finstall_prop(td, fp, fdp, O_CLOEXEC, &fcaps, &prop);
	if (error != 0) {
		filecaps_free(&fcaps);
		DQO_LOCK(o);
		o->o_policy.dp_events &= ~DQ_EVENTS_CLOSE;
		DQO_UNLOCK(o);
	} else {
		/* NOTE_OPEN reaches the identity's other objects (B7). */
		dq_object_knote_siblings(o, NOTE_OPEN);
	}
	/* On failure this is the last file reference: dq_close retires it. */
	fdrop(fp, td);
	return (error);
}

/*
 * Bind a RESOLVE FD answer to a new file in the requester's thread (D159):
 * f_cred is the requester's, the object's creation reference becomes the
 * file's, and the file is returned referenced, not installed.  A file
 * that cannot be allocated (ENFILE) or an object revoked, or whose queue
 * closed, since the reply (EIO) retires the object (D171).  fflags are
 * the open flags (FREAD, FWRITE, O_PATH, ...).
 */
static int	dq_object_usable(struct dq_object *o);

int
dq_file_bind(struct thread *td, struct dq_object *o, int fflags,
    struct file **fpp)
{
	struct file *fp;
	int error;

	*fpp = NULL;
	/* debug.dq.fail_bind_enfile: falloc's ENFILE, for the tests. */
	error = dq_fault_inject(&dq_fail_bind_enfile) ? ENFILE :
	    falloc_noinstall(td, &fp);
	if (error != 0) {
		dq_object_retire_unbound(o, td);
		return (error);
	}
	if (dq_object_usable(o) != 0) {
		falloc_abort(td, fp);
		dq_object_retire_unbound(o, td);
		return (EIO);
	}
	DQO_LOCK(o);
	o->o_fp = fp;
	DQO_UNLOCK(o);
	finit(fp, fflags & FMASK, DTYPE_DQ, o, (fflags & O_PATH) != 0 ?
	    &dq_path_fileops : &dq_fileops);
	KASSERT(DQ_OPATH(fp) == ((fp->f_flag & O_PATH) != 0),
	    ("%s: O_PATH flag and table disagree, f_flag %#x", __func__,
	    fp->f_flag));
	/* NOTE_OPEN reaches the identity's other objects (B7). */
	dq_object_knote_siblings(o, NOTE_OPEN);
	*fpp = fp;
	return (0);
}

/* Fire the object's EVFILT knotes.  The caller holds o_mtx. */
void
dq_file_knote(struct dq_object *o, long hint)
{

	DQO_LOCK_ASSERT(o);
	KNOTE_LOCKED(&o->o_sel.si_note, hint);
}

/*
 * Answer numbers (C10; review 2, review 3 and the bad-fix audit).  Every
 * answer that sets an identity's presented attributes is numbered under
 * q_mtx from its queue's q_agen, in the order the controller gave it: a
 * reply (ev_agen, at DQ_IOC_REPLY), SETIDENT, and the mint or RESOLVE FD
 * answer that created the object (dq_object_link_locked).  Each presented
 * attribute remembers the number it was last set from (o_gen[]).  A value
 * is applied only when its number is newer, so answers applied in the order
 * their requesters wake, not the order they were given, never put an older
 * value over a newer one, while a newer one replaces whatever is presented:
 * a smaller size after another party truncated the backing file, a
 * modification time of now after futimens(2) set it in the future.  The
 * numbering is per queue, so the objects of one identity share it and an
 * answer applied to the whole identity group (dq_object_ident_apply) is
 * ordered the same way on each of them.  Number 0 is the kernel's own, for
 * a read served from the pages, which had no answer: it records nothing,
 * and its stamp only ever moves the time forward (R5-L3).
 */
bool
dq_object_gen_newer(struct dq_object *o, int field, uint64_t agen)
{

	DQO_LOCK_ASSERT(o);
	if (agen == 0)
		return (true);
	if (agen <= o->o_gen[field])
		return (false);
	o->o_gen[field] = agen;
	if (field == DQ_GEN_SIZE)
		dq_object_proofs_prune(o, agen);
	return (true);
}

/*
 * A reply's post-operation block, copied to *pa (unaligned after a READ's
 * data): whether it is well formed for op, its size no smaller than
 * minsize.  dq_object_postop_fill ignores a block that is not.
 */
static bool
dq_postop_block(const struct dq_data *reply, uint32_t op, uint64_t minsize,
    struct dq_postop_attr *pa)
{
	uint32_t allowed;

	memcpy(pa, reply->dd_bytes + reply->dd_plen, sizeof(*pa));
	allowed = op == DQ_OP_READ ? DQ_PA_ATIME : DQ_PA_VALID;
	return ((pa->dpa_valid & ~allowed) == 0 && pa->dpa_pad == 0 &&
	    ((pa->dpa_valid & DQ_PA_SIZE) == 0 ||
	    (pa->dpa_size <= OFF_MAX && pa->dpa_size >= minsize)) &&
	    ((pa->dpa_valid & DQ_PA_MTIME) == 0 ||
	    dq_time_valid(&pa->dpa_mtime)) &&
	    ((pa->dpa_valid & DQ_PA_CTIME) == 0 ||
	    dq_time_valid(&pa->dpa_ctime)) &&
	    ((pa->dpa_valid & DQ_PA_ATIME) == 0 ||
	    dq_time_valid(&pa->dpa_atime)));
}

/*
 * An absolute size (a post-operation block, a GETATTR answer, SETIDENT, a
 * SETATTR of the size), by the number rule (o_mtx held).  Returns whether
 * the presented size changed; the pager's size must then follow
 * (dq_object_sync_vmsize, with no dq lock).
 */
bool
dq_object_postop_size(struct dq_object *o, uint64_t size, uint64_t agen)
{
	struct dq_sizeproof *sp;

	DQO_LOCK_ASSERT(o);
	if (!dq_object_gen_newer(o, DQ_GEN_SIZE, agen))
		return (false);
	/*
	 * A reply older than a write or allocation whose own reply proved a
	 * larger size cannot bring the size below that proof: the proof was
	 * answered later, so the file was at least that large then (review
	 * 2 #7).  The first proof newer than this reply has the largest end
	 * of all newer ones (o_proofs: ends fall as numbers rise).  A reply
	 * newer than every proof can (another party truncated it).
	 */
	TAILQ_FOREACH(sp, &o->o_proofs, sp_link) {
		if (sp->sp_gen > agen) {
			if (size < sp->sp_end)
				size = sp->sp_end;
			break;
		}
	}
	if (size == o->o_ident.di_size)
		return (false);
	o->o_ident.di_size = size;
	return (true);
}

/*
 * The proofs at or below gen are dropped (o_mtx held): the size's number
 * moved past them, so no reply that old is applied any more, or gen is
 * below the queue's low-water mark (dq_agen_done), so every reply that old
 * has been applied and none is left for them to hold up (C10; issue
 * 2026-11-20-dq-size-proof-staircase-unbounded).
 */
void
dq_object_proofs_prune(struct dq_object *o, uint64_t gen)
{
	struct dq_sizeproof *sp;

	while ((sp = TAILQ_FIRST(&o->o_proofs)) != NULL && sp->sp_gen <= gen) {
		TAILQ_REMOVE(&o->o_proofs, sp, sp_link);
		free(sp, M_DQ);
		DQ_FI_GAUGE(DQ_FI_PROOFS_LIVE, -1);
	}
}

/*
 * The size a write or an allocation proves (its end), with its reply's
 * number (o_mtx held): it grows the size unless a newer answer set it, and
 * is kept as a floor that older replies' sizes cannot go below (review 3:
 * one floor is not enough; after A (number 5, end 8192) and C (number 7,
 * end 10), B (number 4, size 4096) must still not go below 8192).  The
 * proofs form a staircase: a proof no newer and no larger than another is
 * dropped.  It does not set the size's number: the proof is only a lower
 * bound, and an older reply may report a larger size.  *spare is the
 * caller's entry, allocated with no lock held; it is taken (set to NULL)
 * when kept.  The proof is kept even when the reply carries a size block
 * of its own, which is applied after it in the same answer; the block's
 * number then prunes it.  The staircase is bounded by the numbered replies
 * still to be applied: dq_agen_done's low-water mark prunes the rest.
 * Returns whether the size grew.
 */
bool
dq_object_size_proven(struct dq_object *o, uint64_t end, uint64_t agen,
    struct dq_sizeproof **spare)
{
	struct dq_sizeproof *sp, *sptmp, *after;

	DQO_LOCK_ASSERT(o);
	if (agen != 0 && agen > o->o_gen[DQ_GEN_SIZE]) {
		after = NULL;
		TAILQ_FOREACH_SAFE(sp, &o->o_proofs, sp_link, sptmp) {
			if (sp->sp_gen >= agen && sp->sp_end >= end)
				goto dominated;
			if (sp->sp_gen <= agen && sp->sp_end <= end) {
				TAILQ_REMOVE(&o->o_proofs, sp, sp_link);
				free(sp, M_DQ);
				DQ_FI_GAUGE(DQ_FI_PROOFS_LIVE, -1);
			} else if (sp->sp_gen < agen)
				after = sp;
		}
		sp = *spare;
		*spare = NULL;
		KASSERT(sp != NULL, ("dq: no spare size proof"));
		DQ_FI_GAUGE(DQ_FI_PROOFS_LIVE, 1);
		sp->sp_gen = agen;
		sp->sp_end = end;
		if (after != NULL)
			TAILQ_INSERT_AFTER(&o->o_proofs, after, sp, sp_link);
		else
			TAILQ_INSERT_HEAD(&o->o_proofs, sp, sp_link);
	}
dominated:
	if (end <= o->o_ident.di_size || agen <= o->o_gen[DQ_GEN_SIZE])
		return (false);
	o->o_ident.di_size = end;
	return (true);
}

static int
dq_ts_cmp(const struct dq_timespec *a, const struct dq_timespec *b)
{

	if (a->tv_sec != b->tv_sec)
		return (a->tv_sec < b->tv_sec ? -1 : 1);
	if (a->tv_nsec != b->tv_nsec)
		return (a->tv_nsec < b->tv_nsec ? -1 : 1);
	return (0);
}

/*
 * One time of an answer.  An absolute value or a numbered stamp follows the
 * number rule; a stamp with no number (a read served from the pages) only
 * moves the time forward, so it never takes back a newer answer's time.
 */
static bool
dq_apply_time(struct dq_object *o, struct dq_timespec *cur,
    const struct dq_timespec *ts, int field, uint64_t gen, bool stamp)
{

	if (gen == 0 && stamp) {
		if (dq_ts_cmp(ts, cur) <= 0)
			return (false);
	} else if (!dq_object_gen_newer(o, field, gen))
		return (false);
	*cur = *ts;
	return (true);
}

/*
 * Apply an answer to one object (o_mtx held).  Returns DQ_AR_*: the
 * presented size changed (and grew), an attribute was set.  *spare is the
 * entry a DQ_AP_END proof may keep (dq_object_size_proven).
 */
static int
dq_object_apply_locked(struct dq_object *o, const struct dq_apply *ap,
    struct dq_sizeproof **spare)
{
	struct dq_ident_file *di;
	const struct dq_ident_file *src;
	uint64_t gen, old;
	uint32_t all, set, st;
	int r;

	DQO_LOCK_ASSERT(o);
	di = &o->o_ident;
	gen = ap->ap_gen;
	set = ap->ap_set;
	st = ap->ap_stamp;
	all = set | st;
	r = 0;
	old = di->di_size;
	if ((set & DQ_AP_END) != 0)
		(void)dq_object_size_proven(o, ap->ap_end, gen, spare);
	if ((set & DQ_AP_SIZE) != 0)
		(void)dq_object_postop_size(o, ap->ap_size, gen);
	if (di->di_size != old)
		r |= DQ_AR_SIZE | (di->di_size > old ? DQ_AR_GREW : 0);
	if ((set & DQ_AP_BLOCKS) != 0 &&
	    dq_object_gen_newer(o, DQ_GEN_BLOCKS, gen)) {
		di->di_blocks = ap->ap_blocks;
		r |= DQ_AR_ATTR;
	}
	if ((all & DQ_AP_ATIME) != 0 && dq_apply_time(o, &di->di_atime,
	    &ap->ap_atime, DQ_GEN_ATIME, gen, (st & DQ_AP_ATIME) != 0))
		r |= DQ_AR_ATTR;
	if ((all & DQ_AP_MTIME) != 0 && dq_apply_time(o, &di->di_mtime,
	    &ap->ap_mtime, DQ_GEN_MTIME, gen, (st & DQ_AP_MTIME) != 0))
		r |= DQ_AR_ATTR;
	if ((all & DQ_AP_CTIME) != 0 && dq_apply_time(o, &di->di_ctime,
	    &ap->ap_ctime, DQ_GEN_CTIME, gen, (st & DQ_AP_CTIME) != 0))
		r |= DQ_AR_ATTR;
	if ((all & DQ_AP_BTIME) != 0 && dq_apply_time(o, &di->di_birthtime,
	    &ap->ap_btime, DQ_GEN_BIRTHTIME, gen, (st & DQ_AP_BTIME) != 0))
		r |= DQ_AR_ATTR;
	if ((set & DQ_AP_MODE) != 0 &&
	    dq_object_gen_newer(o, DQ_GEN_MODE, gen)) {
		di->di_mode = (di->di_mode & S_IFMT) | (ap->ap_mode & ~S_IFMT);
		/* A clearing answered after this mode still applies to it. */
		if (o->o_clrgen > gen)
			di->di_mode &= ~(S_ISUID | S_ISGID);
		r |= DQ_AR_ATTR;
	}
	/*
	 * D195's implied clearing is relative (ufs_chown, ffs_write): it
	 * applies to the mode as it is when no newer mode was set, and
	 * records no number of the mode, so an older absolute mode applied
	 * after it is not lost; that one is cleared too (o_clrgen), as the
	 * real file's mode ends whichever order the answers are applied in.
	 */
	if ((set & DQ_AP_CLRSETID) != 0 &&
	    (gen == 0 || gen > o->o_gen[DQ_GEN_MODE])) {
		di->di_mode &= ~(S_ISUID | S_ISGID);
		if (gen > o->o_clrgen)
			o->o_clrgen = gen;
		r |= DQ_AR_ATTR;
	}
	if ((set & DQ_AP_UID) != 0 && dq_object_gen_newer(o, DQ_GEN_UID, gen)) {
		di->di_uid = ap->ap_uid;
		r |= DQ_AR_ATTR;
	}
	if ((set & DQ_AP_GID) != 0 && dq_object_gen_newer(o, DQ_GEN_GID, gen)) {
		di->di_gid = ap->ap_gid;
		r |= DQ_AR_ATTR;
	}
	if ((set & DQ_AP_FLAGS) != 0 &&
	    dq_object_gen_newer(o, DQ_GEN_FLAGS, gen)) {
		di->di_flags = ap->ap_fflags;
		r |= DQ_AR_ATTR;
	}
	if ((set & DQ_AP_NLINK) != 0 &&
	    dq_object_gen_newer(o, DQ_GEN_NLINK, gen)) {
		di->di_nlink = ap->ap_nlink;
		r |= DQ_AR_ATTR;
	}
	/*
	 * The rest of a whole identity (a GETATTR answer, SETIDENT), one
	 * group: an older answer applied after a newer one no longer brings
	 * back the path or the file system it described (R5-L1).  di_dev is
	 * fixed for the object's life (N3); di_ino is not (audit 1g), and it
	 * moves the object in the identity index, which needs q_mtx: it is
	 * applied by dq_object_ident_set before the walk (DQ_GEN_INO), never
	 * here.
	 */
	if ((set & DQ_AP_OTHER) != 0 &&
	    dq_object_gen_newer(o, DQ_GEN_OTHER, gen)) {
		src = ap->ap_ident;
		KASSERT(src->di_dev == di->di_dev,
		    ("dq: object %p st_dev changed", o));
		di->di_gen = src->di_gen;
		di->di_filerev = src->di_filerev;
		di->di_blksize = src->di_blksize;
		di->di_rdev = src->di_rdev;
		di->di_pathlen = src->di_pathlen;
		memcpy(di->di_path, src->di_path, sizeof(di->di_path));
		di->di_statfs = src->di_statfs;
		di->di_pathconf = src->di_pathconf;
		r |= DQ_AR_ATTR;
	}
	return (r);
}

/* The notes an applied answer raises on one object. */
static long
dq_apply_hint(const struct dq_apply *ap, int r)
{
	long hint;

	hint = ap->ap_hint;
	if (hint != 0 && (r & DQ_AR_GREW) != 0)
		hint |= NOTE_EXTEND;
	return (hint);
}

/*
 * A read's walk (R5-M1): its atime moved the object's by at least the
 * timestamp grain.  FreeBSD records no per-file-system granularity, so the
 * grain is DQ_ATIME_GRAIN for every presentation; a coarser file system
 * only walks more often.
 */
static bool
dq_atime_moved(const struct dq_timespec *was, const struct dq_timespec *now)
{
	int64_t d;

	d = now->tv_sec - was->tv_sec;
	if (d < 0)
		d = -d;
	return (d > DQ_ATIME_GRAIN || (d == DQ_ATIME_GRAIN &&
	    (now->tv_sec > was->tv_sec ? now->tv_nsec >= was->tv_nsec :
	    was->tv_nsec >= now->tv_nsec)));
}

/* The probe's applied bits: 1, the size; 2, an attribute. */
static inline int
dq_apply_bits(int r)
{

	return (((r & DQ_AR_SIZE) != 0 ? 1 : 0) |
	    ((r & DQ_AR_ATTR) != 0 ? 2 : 0));
}

/*
 * Apply an answer to o and, when it walks, to every other object of its
 * identity on the queue (C10, D243), so that all descriptors of one served
 * file present one size, one set of attributes and one set of notes, and
 * their resident pages carry the bytes a write wrote, as the descriptors of
 * one vnode do.  No dq lock is held; it may sleep.
 *
 * o first, under its o_mtx: the size and attribute rules, then its notes
 * (ap_hint unless DQ_APF_SIBNOTE, plus NOTE_EXTEND when the size grew).  The
 * answer walks when DQ_APF_WALK and o_hassib; a read's atime walks only
 * when it moved o's atime by the grain or a sibling has an EVFILT_VNODE
 * knote (o_sibwatch, R5-M1).  The siblings are held (dq_object_group_hold),
 * q_mtx is dropped, and each is applied in turn under its own o_mtx alone,
 * never two at once: the same rules with the answer's number, so an older
 * answer is skipped on every member alike; notes on the live ones with a
 * descriptor; then, with no dq lock, its pager size follows and the written
 * bytes go into its resident pages through a real VM reference
 * (dq_object_vm_hold), which a closed-but-mapped sibling still has.
 * Finally the waiter's numbered reply is done (ar), and the size proofs
 * below the queue's low-water mark are dropped from every object touched.
 * Returns o's DQ_AR_*.
 */
int
dq_object_ident_apply(struct dq_object *o, const struct dq_apply *ap,
    struct dq_agenrec *ar)
{
	struct dq_object *sib[DQ_APPLY_SIBS], **sibs, *s;
	struct dq_timespec was;
	struct dq_sizeproof *spare;
	struct dq_queue *q;
	vm_object_t obj;
	uint64_t low;
	u_int cap, i, n;
	long hint;
	int r, rs;
	bool proofs, walk;

	SDT_PROBE2(dq, , , ident__apply__start, o, ap->ap_gen);
	q = o->o_queue;
	spare = (ap->ap_set & DQ_AP_END) != 0 ?
	    malloc(sizeof(*spare), M_DQ, M_WAITOK) : NULL;
	DQO_LOCK(o);
	was = o->o_ident.di_atime;
	r = dq_object_apply_locked(o, ap, &spare);
	proofs = !TAILQ_EMPTY(&o->o_proofs);
	hint = dq_apply_hint(ap, r);
	if (hint != 0 && (ap->ap_flags & DQ_APF_SIBNOTE) == 0)
		dq_file_knote(o, hint);
	walk = (ap->ap_flags & DQ_APF_WALK) != 0 && o->o_hassib;
	if (walk && (ap->ap_flags & DQ_APF_READ) != 0)
		walk = o->o_sibwatch || dq_atime_moved(&was,
		    &o->o_ident.di_atime);
	DQO_UNLOCK(o);
	free(spare, M_DQ);	/* NULL when kept */
	if ((r & DQ_AR_SIZE) != 0)
		dq_object_sync_vmsize(o);	/* B10 */
	SDT_PROBE4(dq, , , ident__apply, o, ap->ap_gen, dq_apply_bits(r), 0);

	sibs = sib;
	cap = nitems(sib);
	n = 0;
	if (walk) {
		DQ_FI_COUNT(DQ_FI_IDENT_WALKS);
		n = dq_object_group_hold(o, &sibs, &cap);
	}
	for (i = 0; i < n; i++) {
		s = sibs[i];
		spare = (ap->ap_set & DQ_AP_END) != 0 ?
		    malloc(sizeof(*spare), M_DQ, M_WAITOK) : NULL;
		DQO_LOCK(s);
		rs = dq_object_apply_locked(s, ap, &spare);
		hint = dq_apply_hint(ap, rs);
		/* Recheck: a revoke or a last close may have come since. */
		if (hint != 0 && s->o_state == DQ_OBJ_LIVE && !s->o_fdclosed &&
		    !s->o_closing) {
			dq_file_knote(s, hint);
			SDT_PROBE3(dq, , , knote__identity, s, hint, n);
		}
		DQO_UNLOCK(s);
		free(spare, M_DQ);
		if ((rs & DQ_AR_SIZE) != 0)
			dq_object_sync_vmsize(s);
		if (ap->ap_data != NULL && dq_object_vm_hold(s, &obj)) {
			dq_pager_write_resident(s, obj, ap->ap_off,
			    ap->ap_data, ap->ap_len, ap->ap_gen);
			dq_object_vm_drop(s, obj);
		}
		SDT_PROBE4(dq, , , ident__apply, s, ap->ap_gen,
		    dq_apply_bits(rs), n);
	}
	if (ar != NULL && ar->ar_linked) {
		low = dq_agen_done(q, ar);
		if (proofs) {
			DQO_LOCK(o);
			dq_object_proofs_prune(o, low - 1);
			DQO_UNLOCK(o);
		}
		for (i = 0; i < n; i++) {
			DQO_LOCK(sibs[i]);
			dq_object_proofs_prune(sibs[i], low - 1);
			DQO_UNLOCK(sibs[i]);
		}
	}
	for (i = 0; i < n; i++)
		dq_object_rele(sibs[i]);
	if (sibs != sib)
		free(sibs, M_DQ);
	return (r);
}

/*
 * A whole identity (a GETATTR answer, SETIDENT) applied to o's group with
 * its number gen: every field but the key, absolute (C10).
 *
 * The key first.  st_ino may change where the file system changes it (an
 * msdosfs rename, fusefs; audit 1g) and follows the number rule
 * (DQ_GEN_INO, audit fix review 1 F2): a newer one, or a newer answer for
 * an object an answer took out of the index (o_unkeyed, A1), moves o in
 * the index with its lock marks exchanged (dq_object_rekey_locked) before
 * the walk, so the group the rest is applied to is the new key's.  Only o
 * moves: the old key's other objects keep it until their own answer (one
 * of them may be another file that took the old number).
 */
void
dq_object_ident_set(struct dq_object *o, const struct dq_ident_file *di,
    uint64_t gen, long hint, struct dq_agenrec *ar)
{
	struct dq_apply ap;
	struct dq_queue *q;
	bool rekey;

	q = o->o_queue;
	DQ_LOCK(q);
	DQO_LOCK(o);
	rekey = dq_object_gen_newer(o, DQ_GEN_INO, gen) &&
	    (o->o_hashed ? o->o_hino != di->di_ino : o->o_unkeyed);
	if (rekey)
		o->o_ident.di_ino = di->di_ino;
	DQO_UNLOCK(o);
	if (rekey)
		dq_object_rekey_locked(q, o, di);
	DQ_UNLOCK(q);

	bzero(&ap, sizeof(ap));
	ap.ap_gen = gen;
	ap.ap_set = DQ_AP_IDENT;
	ap.ap_flags = DQ_APF_WALK;
	ap.ap_hint = hint;
	ap.ap_size = di->di_size;
	ap.ap_blocks = di->di_blocks;
	ap.ap_atime = di->di_atime;
	ap.ap_mtime = di->di_mtime;
	ap.ap_ctime = di->di_ctime;
	ap.ap_btime = di->di_birthtime;
	ap.ap_mode = di->di_mode;
	ap.ap_uid = di->di_uid;
	ap.ap_gid = di->di_gid;
	ap.ap_fflags = di->di_flags;
	ap.ap_nlink = di->di_nlink;
	ap.ap_ident = di;
	(void)dq_object_ident_apply(o, &ap, ar);
}

/*
 * The times (and the size and blocks) after a served operation (T-A02,
 * Q2), into *ap: the controller's post-operation attributes when its reply
 * carried a valid block, else the kernel's stamp, as the file systems under
 * vn_write and vn_read stamp: mtime and ctime for an operation that changed
 * the file (op WRITE with done > 0 bytes, FALLOCATE, FSPACECTL, SETATTR of
 * the size), atime for every successful READ chunk, the one at the end of
 * the file included, unless the presented file system is MNT_NOATIME or
 * MNT_RDONLY (ffs_read, zfs_read).  DQ_PF_NO_STAMP leaves the times to the
 * controller.  A block that fails its checks (minsize: the size the
 * operation itself proves) is ignored and counted, never an error: the
 * operation has happened.  A deallocation changes no size (vn_deallocate),
 * so an FSPACECTL block's size is not applied.  The caller applies *ap
 * (dq_object_ident_apply) with the reply's number, 0 for a read served from
 * the pages.  No dq lock is held.
 */
void
dq_object_postop_fill(struct dq_object *o, uint32_t op,
    const struct dq_data *reply, uint64_t minsize, size_t done,
    struct dq_apply *ap)
{
	struct dq_postop_attr pa;
	struct dq_timespec ts;
	struct timespec now;
	bool block, nostamp, stamp;

	block = reply != NULL && reply->dd_postop;
#ifdef DQ_FAULT_INJECTION
	if (block)
		dq_faultinj_postop_apply_pause();
#endif
	if (block && !dq_postop_block(reply, op, minsize, &pa)) {
		SDT_PROBE4(dq, , , postop__attr, o, op, pa.dpa_valid, EINVAL);
		counter_u64_add(dq_postop_ignored, 1);
		block = false;
	}
	if (block) {
		if ((pa.dpa_valid & DQ_PA_SIZE) != 0 && op != DQ_OP_FSPACECTL) {
			ap->ap_set |= DQ_AP_SIZE;
			ap->ap_size = pa.dpa_size;
		}
		if ((pa.dpa_valid & DQ_PA_MTIME) != 0) {
			ap->ap_set |= DQ_AP_MTIME;
			ap->ap_mtime = pa.dpa_mtime;
		}
		if ((pa.dpa_valid & DQ_PA_CTIME) != 0) {
			ap->ap_set |= DQ_AP_CTIME;
			ap->ap_ctime = pa.dpa_ctime;
		}
		if ((pa.dpa_valid & DQ_PA_ATIME) != 0) {
			ap->ap_set |= DQ_AP_ATIME;
			ap->ap_atime = pa.dpa_atime;
		}
		if ((pa.dpa_valid & DQ_PA_BLOCKS) != 0) {
			ap->ap_set |= DQ_AP_BLOCKS;
			ap->ap_blocks = pa.dpa_blocks;
		}
		SDT_PROBE4(dq, , , postop__attr, o, op, pa.dpa_valid, 0);
		return;
	}
	DQO_LOCK(o);
	nostamp = (o->o_policy.dp_flags & DQ_PF_NO_STAMP) != 0;
	if (op == DQ_OP_READ)
		stamp = (o->o_ident.di_statfs.ds_flags &
		    (MNT_NOATIME | MNT_RDONLY)) == 0;
	else
		stamp = op != DQ_OP_WRITE || done > 0;
	DQO_UNLOCK(o);
	if (nostamp || !stamp)
		return;
	vfs_timestamp(&now);
	ts.tv_sec = now.tv_sec;
	ts.tv_nsec = now.tv_nsec;
	if (op == DQ_OP_READ) {
		ap->ap_stamp |= DQ_AP_ATIME;
		ap->ap_atime = ts;
	} else {
		ap->ap_stamp |= DQ_AP_MTIME | DQ_AP_CTIME;
		ap->ap_mtime = ts;
		ap->ap_ctime = ts;
	}
}

static inline struct dq_object *
dq_fp_object(struct file *fp)
{

	KASSERT(DQ_FILEOPS(fp), ("dq: not a dq object"));
	return (fp->f_data);
}

/*
 * 15.4, run before the operation takes foffset or a rangelock: a
 * controller operating on its own served descriptor must be refused, not
 * left asleep (uninterruptibly, in rangelock_*lock) behind a requester
 * whose event only that controller can answer.  dq_event_post_wait checks
 * again for the operations that take no lock first.
 */
static int
dq_deadlock_check(struct dq_object *o, struct thread *td)
{

	return (dq_caller_holds_queue(o->o_queue, td) ? EDEADLK : 0);
}

/*
 * EIO once revoked or once the controller is gone (I10, 15.8).
 *
 * No lock: CLOSING is set once and o_state leaves LIVE once, each by a
 * release store under its lock (dq_queue_die, dq_object_revoke_locked), and
 * the loads are acquire loads, so a call ordered after the revoke or the
 * die, as any hand-over between the two threads orders it, is refused here.
 * A call that passed this test is no different from one that released o_mtx
 * just before the store: the post tests both again under q_mtx and o_mtx
 * (dq_event_post_wait_ev), and a revoke fails the events already posted.
 */
static int
dq_object_usable(struct dq_object *o)
{

	if ((atomic_load_acq_int(&o->o_queue->q_flags) & DQ_Q_CLOSING) != 0)
		return (EIO);
	if (atomic_load_acq_int(&o->o_state) != DQ_OBJ_LIVE)
		return (EIO);
	return (0);
}

int
dq_file_ident(struct file *fp, struct dq_ident_file *ident, uint64_t *objectp,
    uint64_t *imageidp)
{
	struct dq_object *o;

	if (fp->f_type != DTYPE_DQ || !DQ_FILEOPS(fp))
		return (ENOTTY);
	o = fp->f_data;
	DQO_LOCK(o);
	*ident = o->o_ident;
	DQO_UNLOCK(o);
	*objectp = o->o_id;
	*imageidp = o->o_queue->q_cred->cr_imageid;
	return (0);
}

struct ucred *
dq_file_cred(struct file *fp)
{
	struct dq_object *o;

	if (fp->f_type != DTYPE_DQ || !DQ_FILEOPS(fp))
		return (NULL);
	o = fp->f_data;
	return (o->o_queue->q_cred);
}

/*
 * Data
 */

/*
 * A uio is advanced by uiomove as it copies, so a copy that fails or a
 * write the controller took only part of has to be undone: snapshot the
 * iovecs before, restore after, and advance by the accepted count.
 */
struct dq_uio_save {
	struct iovec	*us_iov;
	struct iovec	*us_iovsave;
	int		 us_iovcnt;
	ssize_t		 us_resid;
	off_t		 us_offset;
};

static void
dq_uio_snapshot(struct uio *uio, struct dq_uio_save *us)
{

	us->us_iov = uio->uio_iov;
	us->us_iovcnt = uio->uio_iovcnt;
	us->us_resid = uio->uio_resid;
	us->us_offset = uio->uio_offset;
	memcpy(us->us_iovsave, us->us_iov,
	    (size_t)us->us_iovcnt * sizeof(struct iovec));
}

static void
dq_uio_restore(struct uio *uio, const struct dq_uio_save *us)
{

	memcpy(us->us_iov, us->us_iovsave,
	    (size_t)us->us_iovcnt * sizeof(struct iovec));
	uio->uio_iov = us->us_iov;
	uio->uio_iovcnt = us->us_iovcnt;
	uio->uio_resid = us->us_resid;
	uio->uio_offset = us->us_offset;
}

/* Advance the iovecs and resid by n bytes without touching the offset. */
static void
dq_uio_advance(struct uio *uio, size_t n)
{
	struct iovec *iov;
	size_t cnt;

	while (n > 0) {
		iov = uio->uio_iov;
		cnt = MIN(iov->iov_len, n);
		iov->iov_base = (char *)iov->iov_base + cnt;
		iov->iov_len -= cnt;
		if (iov->iov_len == 0) {
			uio->uio_iov++;
			uio->uio_iovcnt--;
		}
		uio->uio_resid -= cnt;
		n -= cnt;
	}
}

/* A fileop answered here, with no event: dq:::fop-local, then the answer. */
static inline int
dq_fop_local(struct file *fp, int op, int error)
{

	SDT_PROBE3(dq, , , fop__local, fp, op, error);
	return (error);
}

/*
 * dp_cache = NONE or ATTR: one READ per max_io chunk, in order; a short
 * answer is the end of the file.
 */
static int
dq_read_events(struct dq_object *o, struct uio *uio, struct thread *td)
{
	struct dq_read_body rb;
	struct dq_data *reply;
	struct dq_agenrec ar;
	struct dq_apply ap;
	size_t replylen, chunk;
	int error, rerror;

	error = 0;
	while (uio->uio_resid > 0) {
		chunk = MIN((size_t)uio->uio_resid, (size_t)dq_max_io);
		if ((off_t)chunk > OFF_MAX - uio->uio_offset)
			chunk = OFF_MAX - uio->uio_offset;
		if (chunk == 0)
			break;
		rb.dr_offset = uio->uio_offset;
		rb.dr_len = chunk;
		rb.dr_pad0 = 0;
		error = dq_event_post_wait_agen(o, DQ_OP_READ, &rb, sizeof(rb),
		    td, 0, &reply, &rerror, &ar);
		if (error != 0)
			break;
		if (rerror != 0) {
			dq_reply_free(reply);
			error = rerror;
			break;
		}
		replylen = reply != NULL ? reply->dd_plen : 0;
		if (replylen != 0)
			error = uiomove(reply->dd_bytes, replylen, uio);
		/*
		 * The access time, to the identity's group when it moved by
		 * the grain or a sibling watches, which then gets NOTE_READ
		 * (dq_read raises the reader's own).
		 */
		bzero(&ap, sizeof(ap));
		ap.ap_gen = ar.ar_gen;
		ap.ap_flags = DQ_APF_WALK | DQ_APF_READ | DQ_APF_SIBNOTE;
		ap.ap_hint = NOTE_READ;
		if (error == 0)
			dq_object_postop_fill(o, DQ_OP_READ, reply, 0,
			    replylen, &ap);
		else
			ap.ap_flags = ap.ap_hint = 0;
		(void)dq_object_ident_apply(o, &ap, &ar);
		dq_reply_free(reply);
		if (error != 0 || replylen < chunk)
			break;	/* a short answer is the end of the file */
	}
	return (error);
}

/*
 * dp_cache = DATA (D103): read(2) is served from the object's pages, as
 * uiomove_object serves shm; a miss pages in through the pager (a READ for
 * whole pages, with read-ahead up to VM_INITIAL_PAGEIN pages, waited for as
 * a fault waits).  The page is wired, not busy, across the copy, so a
 * destination that maps the same page can fault it in.  The end of the
 * file is the size the pager object follows (o_vmsize, read under its
 * lock), so a page past the object's end is never zero-filled into the
 * cache while an identity change is still being applied.
 */
static int
dq_read_cached(struct dq_object *o, struct uio *uio)
{
	vm_object_t obj;
	vm_page_t m;
	off_t nsize, size;
	size_t pgoff, tlen;
	int error, npages, rv;

	obj = o->o_object;
	error = 0;
	while (uio->uio_resid > 0) {
		VM_OBJECT_WLOCK(obj);
		size = o->o_vmsize;
		if (uio->uio_offset >= size) {
			VM_OBJECT_WUNLOCK(obj);
			break;
		}
		pgoff = uio->uio_offset & PAGE_MASK;
		tlen = MIN(PAGE_SIZE - pgoff, (size_t)uio->uio_resid);
		tlen = MIN(tlen, (size_t)(size - uio->uio_offset));
		npages = howmany(MIN((off_t)uio->uio_resid,
		    size - uio->uio_offset) + pgoff, PAGE_SIZE);
		rv = vm_page_grab_valid(&m, obj, OFF_TO_IDX(uio->uio_offset),
		    VM_ALLOC_NORMAL | VM_ALLOC_WIRED | VM_ALLOC_NOBUSY |
		    VM_ALLOC_COUNT(MIN(npages, VM_ALLOC_COUNT_MAX)));
		VM_OBJECT_WUNLOCK(obj);
		if (rv == VM_PAGER_BAD)
			break;		/* the size shrank under us */
		if (rv != VM_PAGER_OK) {
			/*
			 * A shrink fails the page-ins reaching past it: look
			 * again at the new size before calling it an error.
			 */
			VM_OBJECT_WLOCK(obj);
			nsize = o->o_vmsize;
			VM_OBJECT_WUNLOCK(obj);
			if (uio->uio_offset >= nsize)
				break;
			if (nsize != size)
				continue;
			error = EIO;
			break;
		}
		error = uiomove_fromphys(&m, pgoff, tlen, uio);
		vm_page_unwire(m, PQ_ACTIVE);
		if (error != 0)
			break;
	}
	return (error);
}

static int
dq_read(struct file *fp, struct uio *uio, struct ucred *active_cred __unused,
    int flags, struct thread *td)
{
	struct dq_apply ap;
	struct dq_object *o;
	void *cookie;
	off_t start, end;
	ssize_t resid;
	int error;
	bool cached;

	o = dq_fp_object(fp);
	/* vn_read: read(2) of a directory is EISDIR (D168, the ufs oracle). */
	if (o->o_kind != DQ_KIND_FILE)
		return (EISDIR);
	error = dq_object_usable(o);
	if (error != 0)
		return (error);
	if (uio->uio_resid == 0)
		return (0);
	error = dq_deadlock_check(o, td);
	if (error != 0)
		return (error);
	/* A test kernel parks a read that passed its tests, before its post. */
	DQ_FI_PAUSE(DQ_FI_USABLE, 1);

	foffset_lock_uio(fp, uio, flags);
	start = uio->uio_offset;
	if (start < 0) {
		error = EINVAL;
		goto out_offset;
	}
	end = uio->uio_resid > OFF_MAX - start ? OFF_MAX :
	    start + uio->uio_resid;
	cookie = rangelock_rlock(&o->o_rl, start, end);
	DQO_LOCK(o);
	cached = o->o_policy.dp_cache == DQ_CACHE_DATA;
	DQO_UNLOCK(o);
	if (cached) {
		resid = uio->uio_resid;
		error = dq_read_cached(o, uio);
		/*
		 * No event carried the times: the kernel's stamp (T-A02),
		 * for any read that asked for bytes, as ffs_read stamps.
		 */
		if (error == 0 && resid > 0) {
			bzero(&ap, sizeof(ap));
			ap.ap_flags = DQ_APF_WALK | DQ_APF_READ |
			    DQ_APF_SIBNOTE;
			ap.ap_hint = NOTE_READ;
			dq_object_postop_fill(o, DQ_OP_READ, NULL, 0,
			    resid - uio->uio_resid, &ap);
			(void)dq_object_ident_apply(o, &ap, NULL);
		}
	} else
		error = dq_read_events(o, uio, td);
	rangelock_unlock(&o->o_rl, cookie);
	if (error == 0) {
		/* As the VOP_READ post hook raises it (D100). */
		DQO_LOCK(o);
		dq_file_knote(o, NOTE_READ);
		DQO_UNLOCK(o);
	}
out_offset:
	foffset_unlock_uio(fp, uio, flags);
	return (error);
}

static void	dq_write_clear_setid(struct dq_object *o, struct ucred *cred,
	    struct thread *td);

/*
 * D95: a write is one WRITE event per max_io chunk, in order, each carrying
 * its data, under the implicit-offset lock and the range lock vn_io_fault
 * would take.  The controller answers the count it took and the offset it
 * wrote at (the authoritative EOF of an append is the controller's); the
 * kernel moves the implicit offset to offset + written, extends di_size and
 * raises NOTE_WRITE (+ NOTE_EXTEND).  A failure after accepted chunks
 * ends the call with the short count (D194, as ZFS does); no rollback is
 * made (ufs's IO_UNIT is a per-filesystem property; declared).
 * RLIMIT_FSIZE is applied as the filesystems under vn_write apply it (N3).
 */
static int
dq_write(struct file *fp, struct uio *uio, struct ucred *active_cred __unused,
    int flags, struct thread *td)
{
	struct dq_object *o;
	struct dq_write_body *wb;
	const struct dq_write_reply *wr;
	struct dq_data *reply;
	struct dq_agenrec ar;
	struct dq_apply ap;
	struct dq_uio_save us;
	void *cookie;
	ssize_t resid, resid_adj, done;
	off_t start, lim, newend, woff;
	size_t chunk, bodylen, written;
	uint32_t wflags;
	int error, rerror;
	bool append;

	o = dq_fp_object(fp);
	error = dq_object_usable(o);
	if (error != 0)
		return (error);
	if (uio->uio_resid == 0)
		return (0);	/* posts nothing, after the checks */
	error = dq_deadlock_check(o, td);
	if (error != 0)
		return (error);

	/* The flags as vn_write computes ioflag: a full sync dominates. */
	append = (flags & FOF_APPEND) != 0 ||
	    ((fp->f_flag & O_APPEND) != 0 && (flags & FOF_NOAPPEND) == 0);
	wflags = append ? DQ_WRITE_F_APPEND : 0;
	if ((flags & FOF_SYNC) != 0 || (fp->f_flag & O_FSYNC) != 0)
		wflags |= DQ_WRITE_F_SYNC;
	else if ((flags & FOF_DSYNC) != 0 || (fp->f_flag & O_DSYNC) != 0)
		wflags |= DQ_WRITE_F_DSYNC;

	us.us_iovsave = malloc((size_t)uio->uio_iovcnt * sizeof(struct iovec),
	    M_DQ, M_WAITOK);
	resid_adj = 0;
	done = 0;
	foffset_lock_uio(fp, uio, flags);
	start = uio->uio_offset;
	if (start < 0) {
		error = EINVAL;
		goto out_offset;
	}
	/*
	 * RLIMIT_FSIZE as vn_rlimit_fsizex applies it for a VOP_WRITE: clamp
	 * the request to the limit, or EFBIG with SIGXFSZ when the offset is
	 * already past it.  An append is measured at the identity's size,
	 * the best the kernel knows before the controller names the EOF.  The
	 * clamped tail is given back to the uio at the end, unwritten
	 * (vn_rlimit_fsizex_res).
	 */
	if (append) {
		DQO_LOCK(o);
		lim = o->o_ident.di_size;
		DQO_UNLOCK(o);
	} else
		lim = start;
	resid = uio->uio_resid;
	error = rlimit_fsize_check(lim, &resid, 0, true, td);
	if (error != 0)
		goto out_offset;
	resid_adj = uio->uio_resid - resid;
	uio->uio_resid = resid;

	/* vn_io_fault's rule: appenders and implicit offsets take the whole file. */
	if ((fp->f_flag & O_APPEND) != 0 ||
	    (flags & (FOF_OFFSET | FOF_APPEND)) != FOF_OFFSET)
		cookie = rangelock_wlock(&o->o_rl, 0, OFF_MAX);
	else
		cookie = rangelock_wlock(&o->o_rl, start,
		    resid > OFF_MAX - start ? OFF_MAX : start + resid);

	while (uio->uio_resid > 0) {
		chunk = MIN((size_t)uio->uio_resid, (size_t)dq_max_io);
		if (!append && (off_t)chunk > OFF_MAX - uio->uio_offset) {
			chunk = OFF_MAX - uio->uio_offset;
			if (chunk == 0) {
				error = EFBIG;
				break;
			}
		}
		bodylen = roundup2(sizeof(*wb) + chunk, 8);
		wb = malloc(bodylen, M_DQ, M_WAITOK | M_ZERO);
		wb->dw_offset = uio->uio_offset;
		wb->dw_len = chunk;
		wb->dw_flags = wflags;
		/*
		 * The data is copied in under the range lock only.  The uio
		 * is restored afterwards in every case and advanced by what
		 * the controller took: a fault or a refusal leaves the chunk
		 * unwritten, a short write leaves its tail.
		 */
		dq_uio_snapshot(uio, &us);
		error = uiomove(wb + 1, chunk, uio);
		dq_uio_restore(uio, &us);
		if (error != 0) {
			free(wb, M_DQ);
			break;
		}
		error = dq_event_post_wait_agen(o, DQ_OP_WRITE, wb, bodylen,
		    td, 0, &reply, &rerror, &ar);
		if (error != 0) {
			free(wb, M_DQ);
			break;
		}
		if (rerror != 0) {
			free(wb, M_DQ);
			dq_reply_free(reply);
			error = rerror;
			break;
		}
		/* The reply path validated the size and the bounds (N2). */
		wr = (const struct dq_write_reply *)reply->dd_bytes;
		written = wr->dwr_written;
		woff = wr->dwr_offset;
		/*
		 * Accepted: the cached pages the bytes cover take them, valid
		 * and as clean as they were (D103), so mappings and DATA reads
		 * see the write, by the write's number (M2).
		 */
		/* A test holds an older write's copy behind a newer one's (M2). */
		DQ_FI_PAUSE(DQ_FI_WRITE_APPLY, 1);
		dq_pager_write_resident(o, o->o_object, woff,
		    (const char *)(wb + 1), written, ar.ar_gen);

		dq_uio_advance(uio, written);
		/*
		 * Only the implicit offset follows the controller's word; a
		 * positioned write leaves f_offset alone (foffset_unlock_uio
		 * with FOF_OFFSET) and its uio offset merely advances.
		 */
		if ((flags & FOF_OFFSET) == 0)
			uio->uio_offset = woff + written;
		else
			uio->uio_offset += written;
		done += written;
		newend = woff + written;
		/*
		 * The size the write proves, unless a newer answer set the
		 * size (another party may have truncated the file since), the
		 * times and the controller's size (T-A02, Q2), NOTE_WRITE
		 * (+ NOTE_EXTEND); to the identity's whole group, whose
		 * resident pages also take the bytes (C10, D243).  The body
		 * is freed only after (R2-L5).
		 */
		bzero(&ap, sizeof(ap));
		ap.ap_gen = ar.ar_gen;
		ap.ap_set = DQ_AP_END;
		ap.ap_end = (uint64_t)newend;
		ap.ap_flags = DQ_APF_WALK;
		ap.ap_hint = written != 0 ? NOTE_WRITE : 0;
		ap.ap_data = (const char *)(wb + 1);
		ap.ap_off = woff;
		ap.ap_len = written;
		dq_object_postop_fill(o, DQ_OP_WRITE, reply, newend, written,
		    &ap);
		(void)dq_object_ident_apply(o, &ap, &ar);
		free(wb, M_DQ);
		dq_reply_free(reply);
		if (written < chunk)
			break;	/* a short write ends the call */
	}
	rangelock_unlock(&o->o_rl, cookie);
	/*
	 * The short count (D194, ZFS's rule and POSIX's): once a chunk was
	 * accepted, an error that ends the call (the controller's errno, a
	 * deadline, a revoke, the signal of an intr object) gives the count
	 * moved and is not reported; the offset and the size already
	 * follow the accepted bytes.  dofilewrite applies the same rule to
	 * an interruption; the callers that do not (aio, the Linux bridges)
	 * get it here.  EFAULT from the caller's buffer is kept, as zfs_write
	 * keeps it (review 1 L5).
	 */
	if (done != 0 && error != EFAULT)
		error = 0;
	/* D195: ordered after the write's last chunk, before the offset. */
	if (done != 0)
		dq_write_clear_setid(o, fp->f_cred, td);
out_offset:
	uio->uio_resid += resid_adj;
	foffset_unlock_uio(fp, uio, flags);
	free(us.us_iovsave, M_DQ);
	return (error);
}

/*
 * Attributes
 */

/*
 * Under DQ_EVENTS_GETATTR, the controller's identity before an answer that
 * depends on it (fstat, and the size an lseek(SEEK_END), FIONREAD or a
 * lock's SEEK_END reads, as a vnode's VOP_GETATTR gives the file's size
 * now): a GETATTR whose answer is applied to the identity's group with its
 * number (C10), so an answer older than a write's does not undo it (review
 * 2 #6).  The reply path validated it against the kind.  0 without the
 * event, or once revoked or the queue closed (the frozen identity answers).
 */
static int
dq_ident_refresh(struct dq_object *o, struct thread *td, bool *postedp)
{
	struct dq_data *reply;
	struct dq_agenrec ar;
	bool event;
	int error, rerror;

	DQO_LOCK(o);
	event = (o->o_policy.dp_events & DQ_EVENTS_GETATTR) != 0 &&
	    o->o_state == DQ_OBJ_LIVE &&
	    (atomic_load_acq_int(&o->o_queue->q_flags) & DQ_Q_CLOSING) == 0;
	DQO_UNLOCK(o);
	if (postedp != NULL)
		*postedp = event;
	if (!event)
		return (0);
	error = dq_event_post_wait_agen(o, DQ_OP_GETATTR, NULL, 0, td, 0,
	    &reply, &rerror, &ar);
	if (error != 0)
		return (error);
	if (rerror != 0) {
		dq_reply_free(reply);
		return (rerror);
	}
	/* A test holds this answer's apply behind a newer one's. */
	DQ_FI_PAUSE(DQ_FI_GETATTR_APPLY, 1);
	dq_object_ident_set(o, (const struct dq_ident_file *)reply->dd_bytes,
	    ar.ar_gen, 0, &ar);
	dq_reply_free(reply);
	return (0);
}

static int
dq_stat(struct file *fp, struct stat *sb, struct ucred *active_cred)
{
	struct dq_object *o;
	struct dq_ident_file *di;
	int error;
	bool group;

	o = dq_fp_object(fp);
	error = dq_ident_refresh(o, curthread, NULL);
	if (error != 0)
		return (error);
	/* After a revoke the frozen identity keeps answering (design 9). */
	di = malloc(sizeof(*di), M_DQ, M_WAITOK);
	DQO_LOCK(o);
	*di = o->o_ident;
	group = o->o_hassib && o->o_state == DQ_OBJ_LIVE;
	DQO_UNLOCK(o);
	/* One file, one access time (C10 review 1 M3). */
	if (group)
		dq_object_group_atime(o, &di->di_atime);
	dqres_ident_to_stat(di, active_cred, sb);
	free(di, M_DQ);
	return (0);
}

/*
 * The identity's statfs as the reader sees it (D201): the mount name
 * presented against the reader's served root and the jail rule applied,
 * as statfs(2) of a name answered DQ_RESOLVE_ATTR gives it.
 */
static int
dq_statfs(struct file *fp, struct statfs *buf, struct thread *td)
{
	struct dq_object *o;
	struct dq_statfs *ds;

	o = dq_fp_object(fp);
	ds = malloc(sizeof(*ds), M_DQ, M_WAITOK);
	DQO_LOCK(o);
	*ds = o->o_ident.di_statfs;
	DQO_UNLOCK(o);
	dqres_statfs_present(td, o->o_queue->q_gid, ds, buf);
	free(ds, M_DQ);
	return (dq_fop_local(fp, DQ_FOP_STATFS, 0));
}

/*
 * The identity's answer, through the routine a name answered ATTR uses
 * (dqres_ident_pathconf), so fpathconf(2) and pathconf(2) cannot differ.
 * _PC_ASYNC_IO never arrives here: kern_fpathconf answers it for every
 * descriptor before the fileop.
 */
static int
dq_pathconf(struct file *fp, int name, long *valuep, struct thread *td __unused)
{
	struct dq_object *o;
	int error;

	o = dq_fp_object(fp);
	DQO_LOCK(o);
	error = dqres_ident_pathconf(&o->o_ident, name, valuep);
	DQO_UNLOCK(o);
	return (dq_fop_local(fp, DQ_FOP_PATHCONF, error));
}

static int
dq_fill_kinfo(struct file *fp, struct kinfo_file *kif,
    struct filedesc *fdp __unused)
{
	struct dq_object *o;
	struct dq_ident_file *di;

	o = dq_fp_object(fp);
	di = malloc(sizeof(*di), M_DQ, M_WAITOK);
	DQO_LOCK(o);
	*di = o->o_ident;
	DQO_UNLOCK(o);
	kif->kf_type = KF_TYPE_VNODE;
	kif->kf_un.kf_file.kf_file_type = o->o_kind == DQ_KIND_DIR ?
	    KF_VTYPE_VDIR : o->o_kind == DQ_KIND_SYMLINK ? KF_VTYPE_VLNK :
	    KF_VTYPE_VREG;
	/*
	 * The path presented against the reader (D174): curthread is the
	 * sysctl's or linprocfs's reader, never the target.  A path the
	 * reader's served root does not contain is empty, as an
	 * unreachable vnode's.
	 */
	if (dqres_present_viewer(curthread, o->o_queue->q_gid, di->di_path,
	    di->di_pathlen, kif->kf_path, sizeof(kif->kf_path)) != 0)
		kif->kf_path[0] = '\0';
	kif->kf_un.kf_file.kf_file_fsid = di->di_dev;
	kif->kf_un.kf_file.kf_file_fsid_freebsd11 = di->di_dev;
	kif->kf_un.kf_file.kf_file_fileid = di->di_ino;
	kif->kf_un.kf_file.kf_file_mode = di->di_mode;
	kif->kf_un.kf_file.kf_file_size = di->di_size;
	kif->kf_un.kf_file.kf_file_rdev = di->di_rdev;
	kif->kf_un.kf_file.kf_file_rdev_freebsd11 = di->di_rdev;
	kif->kf_un.kf_file.kf_file_nlink = di->di_nlink;
	free(di, M_DQ);
	return (0);
}

/*
 * SETATTR (D96, N4).  Before posting, the kernel applies to the presented
 * identity and the requester's credential the DAC and privilege rules a
 * vnode applies, in ufs_setattr's order, so the controller is asked only
 * what it alone can decide (a read-only backing store, stale state).
 */
#define	DQ_FLAGS_LOCKED		(SF_IMMUTABLE | UF_IMMUTABLE | SF_APPEND | \
	UF_APPEND)
#define	DQ_SETATTR_TIMES	(DQ_SETATTR_ATIME | DQ_SETATTR_MTIME | \
	DQ_SETATTR_BIRTHTIME)

static int
dq_setattr_check(const struct dq_ident_file *di, const struct dq_setattr_body *sb,
    struct ucred *cred)
{
	uint32_t mask, curflags, newflags, mode;
	uid_t uid;
	gid_t gid;
	int error;

	mask = sb->dsa_mask;
	curflags = di->di_flags;
	newflags = curflags;
	if ((mask & DQ_SETATTR_FLAGS) != 0) {
		if ((sb->dsa_flags & ~DQ_FLAGS_SETTABLE) != 0)
			return (EOPNOTSUPP);
		/* Only VADMIN may modify the flags. */
		error = vaccess(IFTOVT(di->di_mode), di->di_mode, di->di_uid, di->di_gid,
		    VADMIN, cred);
		if (error != 0)
			return (error);
		/*
		 * Unprivileged processes may not unset system flags, or
		 * modify flags while any system flag is set; privileged
		 * ones may not touch system flags under securelevel > 0
		 * while any is set, and never toggle the snapshot flag.
		 */
		if (!priv_check_cred(cred, PRIV_VFS_SYSFLAGS)) {
			if ((curflags & (SF_NOUNLINK | SF_IMMUTABLE |
			    SF_APPEND)) != 0) {
				error = securelevel_gt(cred, 0);
				if (error != 0)
					return (error);
			}
			if (((sb->dsa_flags ^ curflags) & SF_SNAPSHOT) != 0)
				return (EPERM);
		} else {
			if ((curflags & (SF_NOUNLINK | SF_IMMUTABLE |
			    SF_APPEND)) != 0 ||
			    ((sb->dsa_flags ^ curflags) & SF_SETTABLE) != 0)
				return (EPERM);
		}
		newflags = sb->dsa_flags;
	}
	/*
	 * Immutable or append: no other attribute changes.  Evaluated on the
	 * flags being set (the plan refuses the rest with EPERM where ufs
	 * would silently skip them after setting the flags) or, when none
	 * are, on the current ones, where ufs refuses even an empty change.
	 */
	if ((newflags & DQ_FLAGS_LOCKED) != 0 &&
	    ((mask & DQ_SETATTR_FLAGS) == 0 ||
	    (mask & ~(DQ_SETATTR_FLAGS | DQ_SETATTR_F_UTIMES_NULL)) != 0))
		return (EPERM);
	if ((mask & (DQ_SETATTR_UID | DQ_SETATTR_GID)) != 0) {
		uid = (mask & DQ_SETATTR_UID) != 0 ? sb->dsa_uid : di->di_uid;
		gid = (mask & DQ_SETATTR_GID) != 0 ? sb->dsa_gid : di->di_gid;
		error = vaccess(IFTOVT(di->di_mode), di->di_mode, di->di_uid, di->di_gid,
		    VADMIN, cred);
		if (error != 0)
			return (error);
		/*
		 * Giving the file away, or to a group the caller is not a
		 * member of, takes privilege (ufs_chown, shm_chown).
		 */
		if (((uid != di->di_uid && uid != cred->cr_uid) ||
		    (gid != di->di_gid && !groupmember(gid, cred))) &&
		    (error = priv_check_cred(cred, PRIV_VFS_CHOWN)) != 0)
			return (error);
	}
	if ((mask & DQ_SETATTR_SIZE) != 0 && (curflags & SF_SNAPSHOT) != 0)
		return (EPERM);	/* a snapshot is not truncated (ufs) */
	if ((mask & DQ_SETATTR_TIMES) != 0) {
		if ((curflags & SF_SNAPSHOT) != 0)
			return (EPERM);
		/*
		 * vn_utimes_perm without a vnode: VWRITE_ATTRIBUTES is the
		 * owner or PRIV_VFS_ADMIN (vop_stdaccessx maps it to VADMIN);
		 * with a NULL utimes argument, write permission suffices.
		 */
		error = vaccess(IFTOVT(di->di_mode), di->di_mode, di->di_uid, di->di_gid,
		    VADMIN, cred);
		if (error != 0 && (mask & DQ_SETATTR_F_UTIMES_NULL) != 0)
			error = vaccess(IFTOVT(di->di_mode), di->di_mode, di->di_uid,
			    di->di_gid, VWRITE, cred);
		if (error != 0)
			return (error);
	}
	if ((mask & DQ_SETATTR_MODE) != 0) {
		mode = sb->dsa_mode;
		/* A snapshot never becomes writable or executable (ufs). */
		if ((curflags & SF_SNAPSHOT) != 0 &&
		    (mode & (S_IXUSR | S_IWUSR | S_IXGRP | S_IWGRP | S_IXOTH |
		    S_IWOTH)) != 0)
			return (EPERM);
		/* ufs_chmod: VWRITE_ACL, which is VADMIN here. */
		error = vaccess(IFTOVT(di->di_mode), di->di_mode, di->di_uid, di->di_gid,
		    VADMIN, cred);
		if (error != 0)
			return (error);
		/* The sticky bit on a non-directory takes privilege. */
		if ((mode & S_ISTXT) != 0 && !S_ISDIR(di->di_mode) &&
		    priv_check_cred(cred, PRIV_VFS_STICKYFILE) != 0)
			return (EFTYPE);
		if (!groupmember(di->di_gid, cred) && (mode & S_ISGID) != 0) {
			error = priv_check_cred(cred, PRIV_VFS_SETGID);
			if (error != 0)
				return (error);
		}
		if ((mode & S_ISUID) != 0 && di->di_uid != cred->cr_uid) {
			error = priv_check_cred(cred, PRIV_VFS_ADMIN);
			if (error != 0)
				return (error);
		}
		/*
		 * D195: the set-id bits are ufs_chmod's to decide, above; a
		 * served identity may present them and never honours them
		 * (I5: a served image never execs set-id).
		 */
	}
	return (0);
}

/*
 * D195: the set-id bits a write clears, as ffs_write clears them in the
 * inode with no ufs_setattr check (ffs_vnops.c, the fusefs precedent
 * fuse_internal_clear_suid_on_write): after a write that moved a byte,
 * by a credential without PRIV_VFS_RETAINSUGID (the write's, fp->f_cred,
 * as ffs_write's a_cred).  The kernel asks the controller, which changes
 * its backing file, with a SETATTR it marks DQ_SETATTR_F_IMPLIED.  The
 * wait is the object's deadline and no signal ends it.  The write's own
 * result stands whatever happens; a refusal or a deadline leaves the bits
 * in the identity, as in the backing file, and is counted
 * (ds2_implied_failed) and traced (dq:::implied-setattr).
 */
static void
dq_write_clear_setid(struct dq_object *o, struct ucred *cred,
    struct thread *td)
{
	struct dq_setattr_body sb;
	struct dq_data *reply;
	struct dq_queue *q;
	struct dq_agenrec ar;
	struct dq_apply ap;
	struct timespec now;
	uint32_t mode;
	int error, rerror;

	DQO_LOCK(o);
	mode = o->o_ident.di_mode;
	DQO_UNLOCK(o);
	if ((mode & (S_ISUID | S_ISGID)) == 0 ||
	    priv_check_cred(cred, PRIV_VFS_RETAINSUGID) == 0)
		return;
	bzero(&sb, sizeof(sb));
	sb.dsa_mask = DQ_SETATTR_MODE | DQ_SETATTR_F_IMPLIED;
	sb.dsa_mode = mode & ALLPERMS & ~(S_ISUID | S_ISGID);
	error = dq_event_post_wait_agen(o, DQ_OP_SETATTR, &sb, sizeof(sb), td,
	    DQ_POST_UNINTR, &reply, &rerror, &ar);
	if (error == 0) {
		dq_reply_free(reply);
		error = rerror;
	}
	if (error != 0) {
		q = o->o_queue;
		DQ_LOCK(q);
		q->q_stats.ds2_implied_failed++;
		DQ_UNLOCK(q);
		SDT_PROBE3(dq, , , implied__setattr, q, o, error);
		return;
	}
	/*
	 * Relative, as ffs_write clears the bits in the inode: a chmod
	 * answered meanwhile keeps its other bits (review 2 finding 5).  To
	 * the identity's group (C10).
	 */
	bzero(&ap, sizeof(ap));
	ap.ap_gen = ar.ar_gen;
	ap.ap_set = DQ_AP_CLRSETID;
	ap.ap_flags = DQ_APF_WALK;
	ap.ap_hint = NOTE_ATTRIB;
	DQO_LOCK(o);
	if ((o->o_policy.dp_flags & DQ_PF_NO_STAMP) == 0) {
		vfs_timestamp(&now);
		ap.ap_stamp = DQ_AP_CTIME;
		ap.ap_ctime.tv_sec = now.tv_sec;
		ap.ap_ctime.tv_nsec = now.tv_nsec;
	}
	DQO_UNLOCK(o);
	(void)dq_object_ident_apply(o, &ap, &ar);
}

/*
 * Check, post, apply.  On success the requested fields become the
 * identity, a modification time earlier than the birth time pulls the
 * birth time back with it (vn_setattr), ctime is now and NOTE_ATTRIB is
 * raised; the controller may SETIDENT the rest at any time.  An empty mask
 * (fchown(fd, -1, -1)) posts nothing once the immutable rule passed.
 */
static int
dq_setattr_post(struct dq_object *o, struct dq_setattr_body *sb,
    struct ucred *cred, struct thread *td)
{
	struct dq_ident_file *di;
	struct dq_data *reply;
	struct dq_agenrec ar;
	struct dq_apply ap;
	struct dq_timespec ts;
	struct timespec now;
	uint32_t mask;
	int error, rerror;

	error = dq_object_usable(o);
	if (error != 0)
		return (error);
	error = dq_deadlock_check(o, td);
	if (error != 0)
		return (error);
	di = malloc(sizeof(*di), M_DQ, M_WAITOK);
	DQO_LOCK(o);
	*di = o->o_ident;
	DQO_UNLOCK(o);
	error = dq_setattr_check(di, sb, cred);
	/*
	 * D195: a chown that gives the file to another owner or group
	 * clears the set-id bits for a credential without
	 * PRIV_VFS_RETAINSUGID (ufs_chown), in the same event, as fusefs
	 * folds them; the mask has no mode of its own (no system call
	 * builds both).
	 */
	if (error == 0 && (sb->dsa_mask & DQ_SETATTR_MODE) == 0 &&
	    (di->di_mode & (S_ISUID | S_ISGID)) != 0 &&
	    (((sb->dsa_mask & DQ_SETATTR_UID) != 0 &&
	    sb->dsa_uid != di->di_uid) ||
	    ((sb->dsa_mask & DQ_SETATTR_GID) != 0 &&
	    sb->dsa_gid != di->di_gid)) &&
	    priv_check_cred(cred, PRIV_VFS_RETAINSUGID) != 0) {
		sb->dsa_mask |= DQ_SETATTR_MODE | DQ_SETATTR_F_IMPLIED;
		sb->dsa_mode = di->di_mode & ALLPERMS & ~(S_ISUID | S_ISGID);
	}
	/*
	 * RLIMIT_FSIZE is the truncation's last check, as ufs_setattr
	 * applies vn_rlimit_trunc only after the flag, owner and snapshot
	 * rules: a refused truncation raises no SIGXFSZ.
	 */
	if (error == 0 && (sb->dsa_mask & DQ_SETATTR_SIZE) != 0)
		error = vn_rlimit_trunc(sb->dsa_size, td);
	if (error == 0 && (sb->dsa_mask & DQ_SETATTR_MTIME) != 0 &&
	    (sb->dsa_mask & DQ_SETATTR_BIRTHTIME) == 0 &&
	    (sb->dsa_mtime.tv_sec < di->di_birthtime.tv_sec ||
	    (sb->dsa_mtime.tv_sec == di->di_birthtime.tv_sec &&
	    sb->dsa_mtime.tv_nsec < di->di_birthtime.tv_nsec))) {
		sb->dsa_birthtime = sb->dsa_mtime;
		sb->dsa_mask |= DQ_SETATTR_BIRTHTIME;
	}
	free(di, M_DQ);
	if (error != 0)
		return (error);
	if ((sb->dsa_mask & ~DQ_SETATTR_F_UTIMES_NULL) == 0)
		return (0);
	if ((sb->dsa_mask & DQ_SETATTR_MODE) != 0)
		sb->dsa_mode &= ALLPERMS;	/* as ufs_chmod applies it */

	error = dq_event_post_wait_agen(o, DQ_OP_SETATTR, sb, sizeof(*sb), td,
	    0, &reply, &rerror, &ar);
	if (error != 0)
		return (error);
	dq_reply_free(reply);
	if (rerror != 0)
		return (rerror);
	/* A test holds this answer's apply behind a newer one's. */
	DQ_FI_PAUSE(DQ_FI_SETATTR_APPLY, 1);

	/*
	 * The requested fields by the number rule, each by its own number:
	 * an older reply, applied after a newer GETATTR answer or chmod,
	 * does not undo it, and an older chown is not lost to a newer chmod.
	 * The size is absolute (a truncation older than a write's proof does
	 * not undo the write, dq_object_postop_size).  To the identity's
	 * whole group, with NOTE_ATTRIB (+ NOTE_EXTEND where it grew, the
	 * vnode post hook's), and the pager sizes follow (C10, T-A29).
	 */
	mask = sb->dsa_mask;
	bzero(&ap, sizeof(ap));
	ap.ap_gen = ar.ar_gen;
	ap.ap_flags = DQ_APF_WALK;
	ap.ap_hint = NOTE_ATTRIB;
	if ((mask & DQ_SETATTR_MODE) != 0) {
		/* D195's implied clearing is relative (ufs_chown). */
		if ((mask & DQ_SETATTR_F_IMPLIED) != 0)
			ap.ap_set |= DQ_AP_CLRSETID;
		else {
			ap.ap_set |= DQ_AP_MODE;
			ap.ap_mode = sb->dsa_mode;
		}
	}
	if ((mask & DQ_SETATTR_UID) != 0) {
		ap.ap_set |= DQ_AP_UID;
		ap.ap_uid = sb->dsa_uid;
	}
	if ((mask & DQ_SETATTR_GID) != 0) {
		ap.ap_set |= DQ_AP_GID;
		ap.ap_gid = sb->dsa_gid;
	}
	if ((mask & DQ_SETATTR_SIZE) != 0) {
		ap.ap_set |= DQ_AP_SIZE;
		ap.ap_size = sb->dsa_size;
	}
	if ((mask & DQ_SETATTR_FLAGS) != 0) {
		ap.ap_set |= DQ_AP_FLAGS;
		ap.ap_fflags = sb->dsa_flags;
	}
	if ((mask & DQ_SETATTR_ATIME) != 0) {
		ap.ap_set |= DQ_AP_ATIME;
		ap.ap_atime = sb->dsa_atime;
	}
	if ((mask & DQ_SETATTR_MTIME) != 0) {
		ap.ap_set |= DQ_AP_MTIME;
		ap.ap_mtime = sb->dsa_mtime;
	}
	if ((mask & DQ_SETATTR_BIRTHTIME) != 0) {
		ap.ap_set |= DQ_AP_BTIME;
		ap.ap_btime = sb->dsa_birthtime;
	}
	/*
	 * The change time, and for a truncation the data's (ffs_truncate),
	 * unless the controller keeps the times (DQ_PF_NO_STAMP, review 1
	 * L4).
	 */
	DQO_LOCK(o);
	if ((o->o_policy.dp_flags & DQ_PF_NO_STAMP) == 0) {
		vfs_timestamp(&now);
		ts.tv_sec = now.tv_sec;
		ts.tv_nsec = now.tv_nsec;
		ap.ap_stamp |= DQ_AP_CTIME;
		ap.ap_ctime = ts;
		if ((mask & (DQ_SETATTR_SIZE | DQ_SETATTR_MTIME)) ==
		    DQ_SETATTR_SIZE) {
			ap.ap_stamp |= DQ_AP_MTIME;
			ap.ap_mtime = ts;
		}
	}
	DQO_UNLOCK(o);
	(void)dq_object_ident_apply(o, &ap, &ar);
	return (0);
}

/*
 * ftruncate(2): a negative length and a descriptor without FWRITE are the
 * generic layer's EINVAL.  The whole range is locked so a split write is
 * not half before and half after the truncation (vn_truncate), and the
 * limit is vn_rlimit_trunc's (SIGXFSZ and EFBIG past RLIMIT_FSIZE),
 * applied in dq_setattr_post after the permission rules.
 */
static int
dq_truncate(struct file *fp, off_t length, struct ucred *active_cred,
    struct thread *td)
{
	struct dq_object *o;
	struct dq_setattr_body sb;
	void *cookie;
	int error;

	o = dq_fp_object(fp);
	error = dq_object_usable(o);
	if (error != 0)
		return (error);
	error = dq_deadlock_check(o, td);	/* before the rangelock */
	if (error != 0)
		return (error);
	bzero(&sb, sizeof(sb));
	sb.dsa_mask = DQ_SETATTR_SIZE;
	sb.dsa_size = length;
	cookie = rangelock_wlock(&o->o_rl, 0, OFF_MAX);
	error = dq_setattr_post(o, &sb, active_cred, td);
	rangelock_unlock(&o->o_rl, cookie);
	return (error);
}

static int
dq_chmod(struct file *fp, mode_t mode, struct ucred *active_cred,
    struct thread *td)
{
	struct dq_setattr_body sb;

	bzero(&sb, sizeof(sb));
	sb.dsa_mask = DQ_SETATTR_MODE;
	sb.dsa_mode = mode;
	return (dq_setattr_post(dq_fp_object(fp), &sb, active_cred, td));
}

static int
dq_chown(struct file *fp, uid_t uid, gid_t gid, struct ucred *active_cred,
    struct thread *td)
{
	struct dq_setattr_body sb;

	bzero(&sb, sizeof(sb));
	if (uid != (uid_t)-1) {
		sb.dsa_mask |= DQ_SETATTR_UID;
		sb.dsa_uid = uid;
	}
	if (gid != (gid_t)-1) {
		sb.dsa_mask |= DQ_SETATTR_GID;
		sb.dsa_gid = gid;
	}
	return (dq_setattr_post(dq_fp_object(fp), &sb, active_cred, td));
}

/*
 * The whole vattr (futimens, fchflags, fdescfs): size, mode and owner go
 * through their direct operations as every fo_setattr body does; the times
 * and flags are one SETATTR.  A flags word wider than st_flags has unknown
 * bits by definition.
 *
 * The system calls that take a descriptor refuse an O_PATH one before they
 * come here (getvnode_fp()), so an O_PATH file arrives only for a change
 * made by name: through /dev/fd/N or an empty path.  There a vnode opened
 * O_PATH takes mode, owner, times and flags and refuses a new size with
 * EBADF (fdesc_setattr()), and so does this: the table's own fchmod(2) and
 * fchown(2) refusals are not consulted, and the change is one SETATTR.
 */
static int
dq_setattr(struct file *fp, struct vattr *vap, struct ucred *active_cred,
    struct thread *td)
{
	struct dq_setattr_body sb;
	int error;

	bzero(&sb, sizeof(sb));
	if (DQ_OPATH(fp)) {
		if (vap->va_size != VNOVAL)
			return (EBADF);
		if (vap->va_mode != (mode_t)VNOVAL) {
			sb.dsa_mask |= DQ_SETATTR_MODE;
			sb.dsa_mode = vap->va_mode;
		}
		if (vap->va_uid != (uid_t)VNOVAL) {
			sb.dsa_mask |= DQ_SETATTR_UID;
			sb.dsa_uid = vap->va_uid;
		}
		if (vap->va_gid != (gid_t)VNOVAL) {
			sb.dsa_mask |= DQ_SETATTR_GID;
			sb.dsa_gid = vap->va_gid;
		}
	} else {
		error = file_setattr_direct(fp, vap, active_cred, td);
		if (error != 0)
			return (error);
	}
	if (vap->va_flags != VNOVAL) {
		if (vap->va_flags > UINT32_MAX)
			return (EOPNOTSUPP);
		sb.dsa_mask |= DQ_SETATTR_FLAGS;
		sb.dsa_flags = vap->va_flags;
	}
	if (vap->va_atime.tv_sec != VNOVAL) {
		sb.dsa_mask |= DQ_SETATTR_ATIME;
		sb.dsa_atime.tv_sec = vap->va_atime.tv_sec;
		sb.dsa_atime.tv_nsec = vap->va_atime.tv_nsec;
	}
	if (vap->va_mtime.tv_sec != VNOVAL) {
		sb.dsa_mask |= DQ_SETATTR_MTIME;
		sb.dsa_mtime.tv_sec = vap->va_mtime.tv_sec;
		sb.dsa_mtime.tv_nsec = vap->va_mtime.tv_nsec;
	}
	if (vap->va_birthtime.tv_sec != VNOVAL) {
		sb.dsa_mask |= DQ_SETATTR_BIRTHTIME;
		sb.dsa_birthtime.tv_sec = vap->va_birthtime.tv_sec;
		sb.dsa_birthtime.tv_nsec = vap->va_birthtime.tv_nsec;
	}
	if (sb.dsa_mask == 0)
		return (0);
	if ((vap->va_vaflags & VA_UTIMES_NULL) != 0)
		sb.dsa_mask |= DQ_SETATTR_F_UTIMES_NULL;
	return (dq_setattr_post(dq_fp_object(fp), &sb, active_cred, td));
}

/*
 * Space (D95).  The generic layer validated the range (offset >= 0, len >
 * 0, offset + len <= OFF_MAX) and FWRITE.  No RLIMIT_FSIZE: vn_fallocate
 * applies none (N3).  The range is locked as vn_deallocate_impl locks it.
 */
static int
dq_fallocate(struct file *fp, off_t offset, off_t len, struct thread *td)
{
	struct dq_object *o;
	struct dq_fallocate_body fb;
	struct dq_data *reply;
	struct dq_agenrec ar;
	struct dq_apply ap;
	void *cookie;
	uint64_t end;
	int error, rerror;

	o = dq_fp_object(fp);
	error = dq_object_usable(o);
	if (error != 0)
		return (error);
	error = dq_deadlock_check(o, td);
	if (error != 0)
		return (error);
	fb.dfa_offset = offset;
	fb.dfa_len = len;
	cookie = rangelock_wlock(&o->o_rl, offset, offset + len);
	error = dq_event_post_wait_agen(o, DQ_OP_FALLOCATE, &fb, sizeof(fb), td,
	    0, &reply, &rerror, &ar);
	if (error == 0 && rerror != 0) {
		dq_reply_free(reply);
		error = rerror;
	} else if (error == 0) {
		/* As a write's: the end it proves, to the group (C10). */
		end = (uint64_t)offset + (uint64_t)len;
		bzero(&ap, sizeof(ap));
		ap.ap_gen = ar.ar_gen;
		ap.ap_set = DQ_AP_END;
		ap.ap_end = end;
		ap.ap_flags = DQ_APF_WALK;
		ap.ap_hint = NOTE_WRITE;
		dq_object_postop_fill(o, DQ_OP_FALLOCATE, reply, end, 0, &ap);
		(void)dq_object_ident_apply(o, &ap, &ar);
		dq_reply_free(reply);
	}
	rangelock_unlock(&o->o_rl, cookie);
	return (error);
}

static int
dq_fspacectl(struct file *fp, int cmd, off_t *offset, off_t *length,
    int flags, struct ucred *active_cred __unused, struct thread *td)
{
	struct dq_object *o;
	struct dq_fspacectl_body sb;
	const struct dq_fspacectl_reply *sr;
	struct dq_data *reply;
	struct dq_agenrec ar;
	struct dq_apply ap;
	void *cookie;
	int error, rerror;

	o = dq_fp_object(fp);
	error = dq_object_usable(o);
	if (error != 0)
		return (error);
	error = dq_deadlock_check(o, td);
	if (error != 0)
		return (error);
	sb.dsc_cmd = cmd;
	sb.dsc_flags = flags;
	sb.dsc_offset = *offset;
	sb.dsc_len = *length;
	cookie = rangelock_wlock(&o->o_rl, *offset, *offset + *length);
	error = dq_event_post_wait_agen(o, DQ_OP_FSPACECTL, &sb, sizeof(sb), td,
	    0, &reply, &rerror, &ar);
	if (error == 0 && rerror == 0) {
		/* Validated by the reply path against the invariant. */
		sr = (const struct dq_fspacectl_reply *)reply->dd_bytes;
		*offset = sr->dscr_offset;
		*length = sr->dscr_len;
		/*
		 * NOTE_WRITE (B7) and the times, to the group (C10); a
		 * deallocation proves no size.
		 */
		bzero(&ap, sizeof(ap));
		ap.ap_gen = ar.ar_gen;
		ap.ap_flags = DQ_APF_WALK;
		ap.ap_hint = NOTE_WRITE;
		dq_object_postop_fill(o, DQ_OP_FSPACECTL, reply, 0, 0, &ap);
		(void)dq_object_ident_apply(o, &ap, &ar);
	}
	if (error == 0) {
		dq_reply_free(reply);
		error = rerror;
	}
	rangelock_unlock(&o->o_rl, cookie);
	return (error);
}

/*
 * N10: FSYNC posts whenever the policy serves writes, whatever this
 * descriptor's FWRITE (another descriptor may have written); under
 * dp_write = DENY nothing is ever dirty and the answer is 0 locally.  D42:
 * the dirty pages of shared mappings are written back first and their
 * WRITE_ASYNC completions waited for, so the controller's FSYNC covers
 * them; a page it refused is EIO here.
 */
static int
dq_fsync(struct file *fp, int mode, struct thread *td)
{
	struct dq_object *o;
	struct dq_fsync_body fb;
	struct dq_data *reply;
	vm_object_t obj;
	bool event, flushed;
	int error, rerror;

	o = dq_fp_object(fp);
	DQO_LOCK(o);
	event = o->o_policy.dp_write == DQ_EVENT;
	DQO_UNLOCK(o);
	if (!event)
		return (0);
	error = dq_object_usable(o);
	if (error != 0)
		return (error);
	error = dq_deadlock_check(o, td);
	if (error != 0)
		return (error);
	obj = o->o_object;
	VM_OBJECT_WLOCK(obj);
	flushed = dq_pager_flush(o, obj, 0, IDX_TO_OFF(obj->size), TRUE,
	    FALSE);
	VM_OBJECT_WUNLOCK(obj);
	if (!flushed)
		return (EIO);
	fb.dfs_mode = mode;
	fb.dfs_pad0 = 0;
	error = dq_event_post_wait(o, DQ_OP_FSYNC, &fb, sizeof(fb), td, 0,
	    &reply, &rerror);
	if (error != 0)
		return (error);
	dq_reply_free(reply);
	return (rerror);
}

/*
 * Locks (D98, B6, N11).  Every lock operation is a LOCK event the
 * requester waits for without a deadline (a blocked SETLKW is legitimate
 * for any length of time; a signal posts INTERRUPT as for any delivered
 * event); the controller owns the lock table and its deadlock detection.
 * The close-time unlocks (F_CLOSEUNLCK from closef, fdclearlocks and the
 * fcntl race recheck; FHASLOCK/FHASOFDLOCK in dq_close) post UNLOCK_ALL
 * without waiting, and only when a LOCK of that kind was ever posted on
 * the object (D14's fast path).
 */
static int
dq_advlock(struct file *fp, void *id, int op, struct flock *fl, int flags,
    struct thread *td)
{
	struct dq_object *o;
	struct dq_lock_body lb;
	struct dq_unlock_all_body ub;
	const struct dq_lock_reply *lr;
	struct dq_data *reply;
	off_t start, end, oadd, size;
	uint32_t kind, kindbit;
	int error, rerror;
	bool posted;

	/* path_advlock: only the POSIX release a close owes. */
	if (DQ_OPATH(fp) && (op != F_UNLCK || (flags & F_POSIX) == 0))
		return (EBADF);
	o = dq_fp_object(fp);
	if ((flags & F_FLOCK) != 0) {
		kind = DQ_LOCK_FLOCK;
		kindbit = DQ_LOCKED_FLOCK;
	} else if ((flags & F_OFD) != 0) {
		kind = DQ_LOCK_OFD;
		kindbit = DQ_LOCKED_OFD;
	} else if ((flags & F_POSIX) != 0) {
		kind = DQ_LOCK_POSIX;
		kindbit = DQ_LOCKED_POSIX;
	} else
		return (EINVAL);	/* F_REMOTE: no remote owner exists */

	if ((flags & F_CLOSEUNLCK) != 0) {
		KASSERT(op == F_UNLCK && kind == DQ_LOCK_POSIX,
		    ("dq: F_CLOSEUNLCK with op %d flags %#x", op, flags));
		DQO_LOCK(o);
		posted = (o->o_locked & kindbit) != 0 &&
		    o->o_state == DQ_OBJ_LIVE;
		DQO_UNLOCK(o);
		if (posted) {
			ub.dua_kind = kind;
			ub.dua_pad0 = 0;
			ub.dua_owner = dq_lock_owner(id, flags);
			dq_event_post_nowait(o->o_queue, o, DQ_OP_UNLOCK_ALL, &ub,
			    sizeof(ub), td);
		}
		return (0);
	}

	error = dq_object_usable(o);
	if (error != 0)
		return (error);
	bzero(&lb, sizeof(lb));
	switch (op) {
	case F_GETLK:
		lb.dl_op = DQ_LOCK_GETLK;
		break;
	case F_SETLK:
	case F_SETLKW:
		if (fl->l_type == F_UNLCK)
			lb.dl_op = DQ_LOCK_UNLCK;
		else
			lb.dl_op = (op == F_SETLKW || (flags & F_WAIT) != 0) ?
			    DQ_LOCK_SETLKW : DQ_LOCK_SETLK;
		break;
	case F_UNLCK:
		lb.dl_op = DQ_LOCK_UNLCK;
		break;
	default:
		return (EINVAL);	/* F_UNLCKSYS, F_CANCEL */
	}
	if (fl->l_type != F_RDLCK && fl->l_type != F_WRLCK &&
	    fl->l_type != F_UNLCK)
		return (EINVAL);

	/* The range as lf_advlock normalises it (kern_lockf.c). */
	switch (fl->l_whence) {
	case SEEK_SET:
	case SEEK_CUR:	/* fcntl added the offset already */
		start = fl->l_start;
		break;
	case SEEK_END:
		/* The end of the file as the controller has it now (C10). */
		error = dq_ident_refresh(o, curthread, NULL);
		if (error != 0)
			return (error);
		DQO_LOCK(o);
		size = o->o_ident.di_size;
		DQO_UNLOCK(o);
		if (fl->l_start > 0 && size > OFF_MAX - fl->l_start)
			return (EOVERFLOW);
		start = size + fl->l_start;
		break;
	default:
		return (EINVAL);
	}
	if (start < 0)
		return (EINVAL);
	if (fl->l_len < 0) {
		if (start == 0)
			return (EINVAL);
		end = start - 1;
		start += fl->l_len;
		if (start < 0)
			return (EINVAL);
	} else if (fl->l_len == 0) {
		end = OFF_MAX;
	} else {
		oadd = fl->l_len - 1;
		if (oadd > OFF_MAX - start)
			return (EOVERFLOW);
		end = start + oadd;
	}
	lb.dl_kind = kind;
	lb.dl_type = fl->l_type;
	lb.dl_start = start;
	lb.dl_len = end == OFF_MAX ? 0 : end - start + 1;
	lb.dl_owner = dq_lock_owner(id, flags);
	lb.dl_pid = kind == DQ_LOCK_POSIX ? ((struct proc *)id)->p_pid : -1;

	/*
	 * Recorded before the wait: a SETLKW the requester abandons may
	 * still be granted by a controller that has not yet seen the
	 * INTERRUPT, and the close-time UNLOCK_ALL must then reach it.
	 */
	if (lb.dl_op == DQ_LOCK_SETLK || lb.dl_op == DQ_LOCK_SETLKW) {
		/* A controller refused with EDEADLK leaves no mark behind. */
		error = dq_deadlock_check(o, td);
		if (error != 0)
			return (error);
		/* POSIX: every sibling of the identity too (B4). */
		dq_object_mark_locked(o, kindbit);
	}
	error = dq_event_post_wait(o, DQ_OP_LOCK, &lb, sizeof(lb), td,
	    DQ_POST_NODEADLINE | DQ_POST_LOCK, &reply, &rerror);
	if (error != 0)
		return (error);
	if (rerror == 0 && lb.dl_op == DQ_LOCK_GETLK) {
		/* Validated by the reply path as fusefs validates it. */
		lr = (const struct dq_lock_reply *)reply->dd_bytes;
		fl->l_type = lr->dlr_type;
		fl->l_whence = SEEK_SET;
		if (lr->dlr_type != F_UNLCK) {
			fl->l_start = lr->dlr_start;
			fl->l_len = lr->dlr_len;
			fl->l_pid = lr->dlr_pid;
			fl->l_sysid = 0;
		}
	}
	dq_reply_free(reply);
	return (rerror);
}

/*
 * Local answers
 */

/*
 * An ioctl served as an IOCTL event: the parameter in for IOC_IN (and the
 * int of an int-sized IOC_VOID command), the reply's bytes out for
 * IOC_OUT.  Returns the posting error or the supervisor's errno.
 */
static int
dq_ioctl_post(struct dq_object *o, u_long com, void *data, struct thread *td)
{
	struct dq_ioctl_body *ib;
	struct dq_data *reply;
	size_t inlen, parmlen, bodylen;
	int error, rerror;

	error = dq_object_usable(o);
	if (error != 0)
		return (error);

	parmlen = IOCPARM_LEN(com);
	if ((com & IOC_IN) != 0)
		inlen = parmlen;
	else if ((com & IOC_VOID) != 0 && parmlen == sizeof(int))
		inlen = sizeof(int);	/* sys_ioctl: data points at the int */
	else
		inlen = 0;
	bodylen = roundup2(sizeof(*ib) + inlen, 8);
	ib = malloc(bodylen, M_DQ, M_WAITOK | M_ZERO);
	ib->dio_cmd = com;
	ib->dio_len = inlen;
	if (inlen != 0)
		memcpy(ib + 1, data, inlen);
	error = dq_event_post_wait(o, DQ_OP_IOCTL, ib, bodylen, td, 0, &reply,
	    &rerror);
	free(ib, M_DQ);
	if (error != 0)
		return (error);
	if (rerror == 0 && (com & IOC_OUT) != 0) {
		/* The reply path required exactly IOCPARM_LEN bytes. */
		memcpy(data, reply->dd_bytes, parmlen);
	}
	dq_reply_free(reply);
	return (rerror);
}

/*
 * FIOSEEKDATA and FIOSEEKHOLE, for dq_ioctl and for lseek(2)'s SEEK_DATA
 * and SEEK_HOLE (dq_seek), as vn_bmap_seekhole answers them for a vnode.
 * Anything but a regular file is ENOTTY.  The start is checked against
 * the presented size first: before 0 or at or past the end is ENXIO, with
 * no event.  Under dp_ioctl = EVENT the supervisor's answer gives the
 * holes (C21), bounded by the presented size, which is the file the
 * program sees: data at or past the end is ENXIO, a hole past the end is
 * the end, and an answer before the start breaks vn_bmap_seekhole's
 * contract and is EIO, as an impossible reply is.  A supervisor that
 * answers ENOTTY, and dp_ioctl = DENY, leave the presented size's answer:
 * the whole file is data, as on a file system without holes.  *localp
 * says whether the answer was the kernel's alone (the caller's
 * dq:::fop-local probe), not an event's.
 */
static int
dq_seekhole(struct dq_object *o, u_long com, off_t *offp, struct thread *td,
    bool *localp)
{
	off_t size, start;
	bool event;
	int error;

	*localp = true;
	if (o->o_kind != DQ_KIND_FILE)
		return (ENOTTY);
	DQO_LOCK(o);
	size = o->o_ident.di_size;
	event = o->o_policy.dp_ioctl == DQ_EVENT;
	DQO_UNLOCK(o);
	start = *offp;
	if (start < 0 || start >= size)
		return (ENXIO);
	if (event) {
		*localp = false;
		error = dq_ioctl_post(o, com, offp, td);
		if (error != ENOTTY) {
			if (error != 0)
				return (error);
			if (*offp < start)
				return (EIO);
			DQO_LOCK(o);
			size = o->o_ident.di_size;
			DQO_UNLOCK(o);
			if (com == FIOSEEKDATA && *offp >= size)
				return (ENXIO);
			if (com == FIOSEEKHOLE && *offp > size)
				*offp = size;
			return (0);
		}
		/* Not answered: the presented size's answer, as under DENY. */
		*offp = start;
		DQO_LOCK(o);
		size = o->o_ident.di_size;
		DQO_UNLOCK(o);
		if (start >= size)
			return (ENXIO);
	}
	if (com == FIOSEEKHOLE)
		*offp = size;
	return (0);
}

/*
 * The ioctls a regular file answers from state the identity carries stay
 * local; everything else is an IOCTL event under dp_ioctl = EVENT (D99,
 * N6), carrying the generic layer's post-copyin argument for IOC_IN
 * commands and the integer of an int-sized IOC_VOID command, never a raw
 * pointer value.  The kernel cannot tell a pointer-embedding command from
 * its number: the controller refuses what it cannot serve with ENOTTY.
 * FIOSEEKDATA and FIOSEEKHOLE, and lseek(2)'s SEEK_DATA and SEEK_HOLE
 * through them, are events under dp_ioctl = EVENT, so the holes are the
 * backing file's (C21); under DENY the whole presented size is data, as
 * on a file system without holes.
 */
static int
dq_ioctl(struct file *fp, u_long com, void *data, struct ucred *active_cred,
    struct thread *td)
{
	struct dq_object *o;
	off_t size;
	bool event, local, refreshed;
	int error;

	o = dq_fp_object(fp);
	refreshed = false;
	/* FIONREAD: the end of the file as the controller has it (C10). */
	if (com == FIONREAD) {
		error = dq_ident_refresh(o, td, &refreshed);
		if (error != 0)
			return (error);
	}
	DQO_LOCK(o);
	size = o->o_ident.di_size;
	event = o->o_policy.dp_ioctl == DQ_EVENT;
	DQO_UNLOCK(o);
	switch (com) {
	case FIONREAD:
		/* As vn_ioctl: the int truncation is the real file's too. */
		*(int *)data = size - fp->f_offset;
		/* fop-local only when no GETATTR was posted (review 1 L4). */
		return (refreshed ? 0 : dq_fop_local(fp, DQ_FOP_IOCTL, 0));
	case FIONBIO:
	case FIOASYNC:
		return (dq_fop_local(fp, DQ_FOP_IOCTL, 0));
	case FIOSEEKDATA:
	case FIOSEEKHOLE:
		error = dq_seekhole(o, com, data, td, &local);
		return (local ? dq_fop_local(fp, DQ_FOP_IOCTL, error) : error);
	case FIOBMAP2:
		/* No VOP_BMAP to run; declared. */
		return (dq_fop_local(fp, DQ_FOP_IOCTL, EOPNOTSUPP));
	default:
		break;
	}
	if (!event)	/* dp_ioctl = DENY */
		return (dq_fop_local(fp, DQ_FOP_IOCTL, ENOTTY));
	return (dq_ioctl_post(o, com, data, td));
}

static int
dq_poll(struct file *fp __unused, int events,
    struct ucred *active_cred __unused, struct thread *td __unused)
{

	return (poll_no_poll(events));
}

static void
dq_kqdetach(struct knote *kn)
{
	struct dq_object *o = kn->kn_hook;

	knlist_remove(&o->o_sel.si_note, kn, 0);
	/* A sibling's read raises NOTE_READ here no more (C10, R5-M2). */
	if (kn->kn_filter == EVFILT_VNODE)
		dq_object_vnknotes(o, -1);
}

static int
dq_kqread(struct knote *kn, long hint)
{
	struct dq_object *o = kn->kn_hook;

	DQO_LOCK_ASSERT(o);
	if (hint == NOTE_REVOKE || o->o_state != DQ_OBJ_LIVE) {
		kn->kn_flags |= (EV_EOF | EV_ONESHOT);
		return (1);
	}
	kn->kn_data = o->o_ident.di_size - kn->kn_fp->f_offset;
	return ((kn->kn_sfflags & NOTE_FILE_POLL) != 0 || kn->kn_data != 0);
}

static int
dq_kqwrite(struct knote *kn, long hint)
{
	struct dq_object *o = kn->kn_hook;

	DQO_LOCK_ASSERT(o);
	if (hint == NOTE_REVOKE || o->o_state != DQ_OBJ_LIVE)
		kn->kn_flags |= (EV_EOF | EV_ONESHOT);
	kn->kn_data = 0;
	return (1);
}

static int
dq_kqvnode(struct knote *kn, long hint)
{
	struct dq_object *o = kn->kn_hook;

	DQO_LOCK_ASSERT(o);
	if ((kn->kn_sfflags & hint) != 0)
		kn->kn_fflags |= hint;
	if (hint == NOTE_REVOKE || o->o_state != DQ_OBJ_LIVE) {
		kn->kn_flags |= EV_EOF;
		return (1);
	}
	return (kn->kn_fflags != 0);
}

static const struct filterops dq_rfiltops = {
	.f_isfd = 1,
	.f_detach = dq_kqdetach,
	.f_event = dq_kqread,
};
static const struct filterops dq_wfiltops = {
	.f_isfd = 1,
	.f_detach = dq_kqdetach,
	.f_event = dq_kqwrite,
};
static const struct filterops dq_vfiltops = {
	.f_isfd = 1,
	.f_detach = dq_kqdetach,
	.f_event = dq_kqvnode,
};

static int
dq_kqfilter(struct file *fp, struct knote *kn)
{
	struct dq_object *o;

	if (DQ_OPATH(fp) && (fp->f_flag & FKQALLOWED) == 0)
		return (EBADF);
	o = dq_fp_object(fp);
	switch (kn->kn_filter) {
	case EVFILT_READ:
		kn->kn_fop = &dq_rfiltops;
		break;
	case EVFILT_WRITE:
		kn->kn_fop = &dq_wfiltops;
		break;
	case EVFILT_VNODE:
		kn->kn_fop = &dq_vfiltops;
		break;
	default:
		return (EINVAL);
	}
	kn->kn_hook = o;
	knlist_add(&o->o_sel.si_note, kn, 0);
	/* A sibling's read now raises NOTE_READ here (C10, R5-M2). */
	if (kn->kn_filter == EVFILT_VNODE)
		dq_object_vnknotes(o, 1);
	return (0);
}

static int
dq_seek(struct file *fp, off_t offset, int whence, struct thread *td)
{
	struct dq_object *o;
	off_t foffset, size;
	bool local;
	int error;

	o = dq_fp_object(fp);
	if (whence == L_INCR && offset == 0) {
		foffset = foffset_get(fp);
		if (__predict_false(foffset < 0))
			return (EOVERFLOW);
		td->td_uretoff.tdu_off = foffset;
		return (0);
	}
	/* The end of the file as the controller has it now (C10). */
	if (whence == L_XTND) {
		error = dq_ident_refresh(o, td, NULL);
		if (error != 0)
			return (error);
	}
	DQO_LOCK(o);
	size = o->o_ident.di_size;
	DQO_UNLOCK(o);
	foffset = foffset_lock(fp, 0);
	error = 0;
	local = true;
	switch (whence) {
	case L_INCR:
		if (foffset < 0 || (offset > 0 && foffset > OFF_MAX - offset)) {
			error = EOVERFLOW;
			break;
		}
		offset += foffset;
		break;
	case L_XTND:
		if (offset > 0 && size > OFF_MAX - offset) {
			error = EOVERFLOW;
			break;
		}
		offset += size;
		break;
	case L_SET:
		break;
	case SEEK_DATA:
	case SEEK_HOLE:
		/*
		 * vn_seek: the FIOSEEKDATA or FIOSEEKHOLE ioctl answers (an
		 * event under dp_ioctl = EVENT, C21), and its ENOTTY is
		 * EINVAL.  The helper, not dq_ioctl, so the one probe fired is
		 * this seek's.
		 */
		error = dq_seekhole(o, whence == SEEK_DATA ? FIOSEEKDATA :
		    FIOSEEKHOLE, &offset, td, &local);
		if (error == ENOTTY)
			error = EINVAL;
		break;
	default:
		error = EINVAL;
	}
	if (error == 0 && offset < 0)
		error = EINVAL;
	if (error == 0) {
		DQO_LOCK(o);
		dq_file_knote(o, 0);
		DQO_UNLOCK(o);
		td->td_uretoff.tdu_off = offset;
	}
	foffset_unlock(fp, offset, error != 0 ? FOF_NOUPDATE : 0);
	return (local ? dq_fop_local(fp, DQ_FOP_SEEK, error) : error);
}

/*
 * fcntl_ofd_check() for a served file (C21): F_OFD_* locks as on a vnode of
 * the file system the identity presents, by its name (ds_fstypename, NUL
 * terminated at every identity's arrival, dq_ident_validate): 0
 * when that file system is registered with VFCF_OFDLOCKS, else EOPNOTSUPP,
 * as for a file system without them.  A revoked object answers as a
 * revoked vnode does (no mount: EOPNOTSUPP).
 */
static int
dq_object_ofd_check(struct dq_object *o)
{
	struct vfsconf *vfsp;
	char name[DQ_MFSNAMELEN];
	int error;

	DQO_LOCK(o);
	if (o->o_state == DQ_OBJ_REVOKED) {
		DQO_UNLOCK(o);
		return (EOPNOTSUPP);
	}
	memcpy(name, o->o_ident.di_statfs.ds_fstypename, sizeof(name));
	DQO_UNLOCK(o);
	vfsp = vfs_byname(name);
	if (vfsp == NULL)
		return (EOPNOTSUPP);
	error = (vfsp->vfc_flags & VFCF_OFDLOCKS) != 0 ? 0 : EOPNOTSUPP;
	vfs_unref_vfsconf(vfsp);
	return (error);
}

/*
 * VADMIN on the presented identity, as VOP_ACCESS(VADMIN) answers for a
 * vnode: the owner, else PRIV_VFS_ADMIN (vaccess).
 */
static int
dq_object_admin_check(struct dq_object *o, struct ucred *cred)
{
	mode_t mode;
	uid_t uid;
	gid_t gid;

	DQO_LOCK(o);
	mode = o->o_ident.di_mode;
	uid = o->o_ident.di_uid;
	gid = o->o_ident.di_gid;
	DQO_UNLOCK(o);
	return (vaccess(IFTOVT(mode), mode, uid, gid, VADMIN, cred));
}

static int
dq_fcntl(struct file *fp, int cmd, intptr_t arg, struct thread *td)
{
	int error;

	switch (cmd) {
	case F_READAHEAD:
		/* vn_fcntl: read-ahead exists for a regular file only. */
		if (dq_fp_object(fp)->o_kind != DQ_KIND_FILE) {
			error = ENOTTY;
			break;
		}
		/* No read-ahead exists to size; the flag is kept as vn_fcntl keeps it. */
		if (arg >= 0)
			atomic_set_int(&fp->f_flag, FRDAHEAD);
		else
			atomic_clear_int(&fp->f_flag, FRDAHEAD);
		error = 0;
		break;
	case F_ISUNIONSTACK:
		td->td_retval[0] = 0;
		error = 0;
		break;
	case F_GET_RW_HINT:
		/* The identity's hint, shared by its group (vn_fcntl's v_write_hint). */
		td->td_retval[0] = atomic_load_short(&dq_fp_object(fp)->o_rwhint);
		error = 0;
		break;
	case F_OFD_CHECK:
		error = dq_object_ofd_check(dq_fp_object(fp));
		break;
	case F_RW_HINT_CHECK:
	case F_SET_RW_HINT:
		/*
		 * vn_fcntl's VOP_ACCESS(VADMIN), on the presented identity: the
		 * owner, or PRIV_VFS_ADMIN.  The hint has no consumer, as a
		 * vnode's has none; it is stored and read back (R2-12).
		 */
		error = dq_object_admin_check(dq_fp_object(fp), td->td_ucred);
		if (error == 0 && cmd == F_SET_RW_HINT)
			dq_object_rwhint_set(dq_fp_object(fp), (uint16_t)arg);
		break;
	default:
		error = EINVAL;
		break;
	}
	return (dq_fop_local(fp, DQ_FOP_FCNTL, error));
}

/*
 * mmap(2) (D103), in shm_mmap's and vn_mmap's shape.  maxprot: READ with
 * FREAD, EXECUTE unless the presented filesystem is MNT_NOEXEC (as
 * vn_mmap); a private mapping may always be written (copy-on-write into an
 * anonymous shadow: DFLAG_PRIVWRITE); a shared one only with FWRITE and
 * dp_mmap_shared_write = ALLOW, else PROT_WRITE is EACCES as on a read-only
 * descriptor; then the capability's maximum.  mac_file_check_mmap ran at
 * the boundary.  The mapping owner follows vn_mmap's predicate (C9, D2):
 * the mapping holds the pager object, which holds o until its last
 * reference, and the open file only for a Linux 64-bit process mapping
 * into its own map, as vn_mmap holds the file for that ABI (a mapping
 * holds the struct file on Linux).  So a native process's last close is
 * the descriptor's: its flock/OFD release, NOTE_CLOSE and CLOSE happen
 * there, and a mapping that outlives it keeps page service.  dq_fileops
 * does not carry DFLAG_VNODE_OPENFILE: the pages need the dq object, not
 * the open file.
 */
static int
dq_mmap(struct file *fp, vm_map_t map, vm_offset_t *addr, vm_size_t size,
    vm_prot_t prot, vm_prot_t cap_maxprot, int flags, vm_ooffset_t foff,
    struct thread *td)
{
	struct dq_object *o;
	struct file *owner;
	vm_object_t obj;
	vm_prot_t maxprot;
	uint64_t fsflags;
	uint32_t sharedw;
	bool writecnt;
	int error;

	o = dq_fp_object(fp);
	DQO_LOCK(o);
	fsflags = o->o_ident.di_statfs.ds_flags;
	sharedw = o->o_policy.dp_mmap_shared_write;
	DQO_UNLOCK(o);

	if ((fsflags & MNT_NOEXEC) != 0) {
		maxprot = VM_PROT_NONE;
		if ((prot & VM_PROT_EXECUTE) != 0)
			return (EACCES);
	} else
		maxprot = VM_PROT_EXECUTE;
	if ((fp->f_flag & FREAD) != 0)
		maxprot |= VM_PROT_READ;
	else if ((prot & VM_PROT_READ) != 0)
		return (EACCES);
	writecnt = false;
	if ((flags & MAP_SHARED) != 0) {
		if ((fp->f_flag & FWRITE) != 0 && sharedw == DQ_ALLOW)
			maxprot |= VM_PROT_WRITE;
		else if ((prot & VM_PROT_WRITE) != 0)
			return (EACCES);
	} else
		maxprot |= VM_PROT_WRITE;
	maxprot &= cap_maxprot;
	if ((flags & MAP_SHARED) != 0 && (maxprot & VM_PROT_WRITE) != 0)
		writecnt = true;

	/* As vn_mmap and shm_mmap: an offset inside the object, no wrap. */
	if (size > OFF_MAX || foff > OFF_MAX - size)
		return (EINVAL);
	/*
	 * vm_mmap_vnode, after vn_mmap's protection checks: only a regular
	 * file maps (EINVAL, the oracle); then a revoked object or a gone
	 * controller (EIO).
	 */
	if (o->o_kind != DQ_KIND_FILE)
		return (EINVAL);
	error = dq_object_usable(o);
	if (error != 0)
		return (error);

	obj = o->o_object;
	vm_object_reference(obj);
	if (writecnt)
		vm_pager_update_writecount(obj, 0, size);
	/* vn_mmap has no own-map test; no Linux64 path maps another map. */
	owner = map == &td->td_proc->p_vmspace->vm_map &&
	    SV_PROC_ABI(td->td_proc) == SV_ABI_LINUX &&
	    !SV_PROC_FLAG(td->td_proc, SV_ILP32) ? fp : NULL;
	error = vm_mmap_file(map, addr, size, prot, maxprot, flags, obj, foff,
	    writecnt, td, owner);
	if (error != 0) {
		if (writecnt)
			vm_pager_release_writecount(obj, 0, size);
		vm_object_deallocate(obj);
	}
	return (error);
}

/*
 * sendfile(2) (D104): the table answers; the f_type switch in
 * sendfile_getobj gains no arm.  The source is the object's pager object,
 * referenced while the transfer runs; its size is the pager's (o_vmsize,
 * which follows the identity), re-read for each chunk, and a revoked
 * object stops the transfer with EIO.  The syscall runs no file hook, so the read admission is checked
 * here (N8).  Pages are filled by getpages_async (READ_ASYNC).
 */
static int
dq_sendfile_getsize(struct sendfile_src *ss, struct thread *td __unused,
    off_t *sizep)
{
	struct dq_object *o;
	int error;

	o = ss->ss_priv;
	error = dq_object_usable(o);
	if (error != 0)
		return (error);
	/* The pager's size, as vnode sendfile uses vnp_size. */
	*sizep = dq_object_vmsize(o);
	return (0);
}

static void
dq_sendfile_accessed(struct sendfile_src *ss)
{
	struct dq_object *o;

	o = ss->ss_priv;
	DQO_LOCK(o);
	dq_file_knote(o, NOTE_READ);
	DQO_UNLOCK(o);
}

static void
dq_sendfile_release(struct sendfile_src *ss)
{

	vm_object_deallocate(ss->ss_obj);
}

static const struct sendfile_src_ops dq_sendfile_ops = {
	.ss_getsize = dq_sendfile_getsize,
	.ss_accessed = dq_sendfile_accessed,
	.ss_release = dq_sendfile_release,
};

static int
dq_sendfile(struct file *fp, int sockfd, struct uio *hdr_uio,
    struct uio *trl_uio, off_t offset, size_t nbytes, off_t *sent, int flags,
    struct thread *td)
{
	struct dq_object *o;
	struct sendfile_src ss;
	int error;

	o = dq_fp_object(fp);
	if (sent != NULL)
		*sent = 0;
	/* sendfile_getobj: a directory has no pages to send. */
	if (o->o_kind != DQ_KIND_FILE)
		return (EINVAL);
	error = dq_object_usable(o);
	if (error == 0)
		error = dq_deadlock_check(o, td);
	if (error == 0)
		error = mac_file_check_read(td->td_ucred, fp->f_cred, fp);
	if (error != 0)
		return (error);
	bzero(&ss, sizeof(ss));
	ss.ss_ops = &dq_sendfile_ops;
	ss.ss_obj = o->o_object;
	ss.ss_priv = o;
	ss.ss_size = dq_object_vmsize(o);
	vm_object_reference(ss.ss_obj);
	return (sendfile_send(&ss, sockfd, hdr_uio, trl_uio, offset, nbytes,
	    sent, flags, td));
}

static int
dq_add_seals(struct file *fp __unused, int flags __unused)
{

	return (EINVAL);
}

static int
dq_get_seals(struct file *fp __unused, int *flags __unused)
{

	return (EINVAL);
}

/*
 * vn_fadvise: a regular file accepts the advice; anything else is ENODEV.
 * Nothing is kept: no read-ahead exists to steer.
 */
static int
dq_fadvise(struct file *fp, off_t offset __unused, off_t len __unused,
    int advice __unused, struct thread *td __unused)
{

	return (dq_fop_local(fp, DQ_FOP_FADVISE,
	    dq_fp_object(fp)->o_kind != DQ_KIND_FILE ? ENODEV : 0));
}

static int
dq_readdir(struct file *fp, struct uio *uio, off_t *basep, struct thread *td)
{
	struct dq_object *o;

	o = dq_fp_object(fp);
	if (o->o_kind != DQ_KIND_DIR)
		return (ENOTDIR);	/* getdirentries on a regular file */
	return (dq_dir_readdir(fp, o, uio, basep, td));
}

/*
 * The object-level setattr (D96) without fo_chmod's and fo_chown's O_PATH
 * gate: a SETATTR answered FD on a SYMLINK object (lchmod, lchown,
 * lutimes, 1c-iii-b, D160) and fchmodat/fchownat(fd, "", AT_EMPTY_PATH)
 * of an O_PATH served descriptor, which a vnode's O_PATH descriptor
 * allows (D164).
 */
int
dq_file_object_setattr(struct file *fp, struct dq_setattr_body *sb,
    struct ucred *cred, struct thread *td)
{

	if (fp->f_type != DTYPE_DQ || !DQ_FILEOPS(fp))
		return (EBADF);
	return (dq_setattr_post(fp->f_data, sb, cred, td));
}

/* A served symbolic link's target, an M_TEMP copy (EINVAL otherwise). */
int
dq_file_target(struct file *fp, char **targetp, size_t *lenp)
{
	struct dq_object *o;
	char *t;

	*targetp = NULL;
	if (fp->f_type != DTYPE_DQ || !DQ_FILEOPS(fp))
		return (EINVAL);
	o = fp->f_data;
	if (o->o_kind != DQ_KIND_SYMLINK || o->o_target == NULL)
		return (EINVAL);
	/* Fixed before the object was linked: no lock needed. */
	t = malloc(o->o_targetlen + 1, M_TEMP, M_WAITOK);
	memcpy(t, o->o_target, o->o_targetlen + 1);
	*targetp = t;
	*lenp = o->o_targetlen;
	return (0);
}

/*
 * A served descriptor as a lookup start (D162, D163): its kind and id,
 * EACCES for an unattached caller (q, the binding's queue, NULL), EDEADLK
 * for one attached to another queue or holding this one, EIO once revoked
 * or closing.
 */
int
dq_file_start(struct file *fp, struct dq_queue *q, struct thread *td,
    uint32_t *kindp, uint64_t *objectp)
{
	struct dq_object *o;

	if (fp->f_type != DTYPE_DQ || !DQ_FILEOPS(fp))
		return (ENOTTY);
	o = fp->f_data;
	*kindp = o->o_kind;
	*objectp = o->o_id;
	/*
	 * An unattached process (the controller included) gets EACCES, as
	 * for a directory it may not search (D184); one attached to another
	 * queue, or holding this one, EDEADLK.
	 */
	if (q == NULL)
		return (EACCES);
	if (o->o_queue != q || dq_caller_holds_queue(o->o_queue, td))
		return (EDEADLK);
	return (dq_object_usable(o));
}

/* dro_file_objid: the id is fixed at creation (no lock). */
uint64_t
dq_file_objid(struct file *fp)
{

	if (fp->f_type != DTYPE_DQ || !DQ_FILEOPS(fp) ||
	    fp->f_data == NULL)
		return (0);
	return (((struct dq_object *)fp->f_data)->o_id);
}

/*
 * ATTACH's cwd must be its root or a served directory under it (D184):
 * its di_path at or under the root's, at a component boundary (D174).
 * Both are live served directories of the queue (dq_file_attach_start).
 */
int
dq_file_attach_under(struct file *cwdfp, struct file *rootfp)
{
	struct dq_ident_file *ci, *ri;
	uint64_t qgid;
	int error;
	bool closed;

	if (cwdfp->f_data == rootfp->f_data)
		return (0);
	ci = malloc(sizeof(*ci), M_DQ, M_WAITOK);
	ri = malloc(sizeof(*ri), M_DQ, M_WAITOK);
	error = dqres_file_ident(cwdfp, ci, &qgid, &closed);
	if (error == 0)
		error = dqres_file_ident(rootfp, ri, &qgid, &closed);
	if (error == 0 && !dqres_path_under(ri->di_path, ri->di_pathlen,
	    ci->di_path, ci->di_pathlen))
		error = EINVAL;
	free(ci, M_DQ);
	free(ri, M_DQ);
	return (error);
}

/* dro_file_kind: the kind is fixed at creation (no lock). */
uint32_t
dq_file_kind(struct file *fp)
{

	if (fp->f_type != DTYPE_DQ || !DQ_FILEOPS(fp) ||
	    fp->f_data == NULL)
		return (0);
	return (((struct dq_object *)fp->f_data)->o_kind);
}

/*
 * ATTACH's served starts (D169): a live served directory of q.  The
 * descriptor is the controller's own; its struct file is shared with the
 * attachment (f_cred and f_flag are not consulted for lookups).
 */
int
dq_file_attach_start(struct file *fp, struct dq_queue *q)
{
	struct dq_object *o;

	if (fp->f_type != DTYPE_DQ || !DQ_FILEOPS(fp))
		return (EINVAL);
	o = fp->f_data;
	if (o->o_queue != q)
		return (EINVAL);
	if (o->o_kind != DQ_KIND_DIR)
		return (ENOTDIR);
	return (dq_object_usable(o));
}

/*
 * The consistency rule of the presented statfs (ux-9, D208): an identity
 * that claims ACL support (MNT_ACLS, MNT_NFS4ACLS) belongs to an object
 * whose ACL operations are events, so statfs(2), pathconf(2) and the ACL
 * calls agree.  Checked at MINT (both forms), SETIDENT and a GETATTR
 * answer.
 */
int
dq_ident_policy_check(const struct dq_ident_file *di,
    const struct dq_policy *pol, int *reasonp)
{

	if ((di->di_statfs.ds_flags & (MNT_ACLS | MNT_NFS4ACLS)) != 0 &&
	    (pol->dp_events & DQ_EVENTS_ACL) == 0) {
		*reasonp = DQ_REASON_ACLS;
		return (EINVAL);
	}
	return (0);
}

/*
 * After a SET or DELETE of an extended attribute or an ACL (C20): the
 * change time, unless the controller keeps the times, NOTE_ATTRIB, and a
 * mode the ACL set (setmode), to the identity's group by the number rule.
 */
static void
dq_attr_changed(struct dq_object *o, struct dq_agenrec *ar, bool setmode,
    mode_t mode)
{
	struct dq_apply ap;
	struct timespec now;

	bzero(&ap, sizeof(ap));
	ap.ap_gen = ar->ar_gen;
	ap.ap_flags = DQ_APF_WALK;
	ap.ap_hint = NOTE_ATTRIB;
	if (setmode) {
		ap.ap_set |= DQ_AP_MODE;
		ap.ap_mode = mode;
	}
	DQO_LOCK(o);
	if ((o->o_policy.dp_flags & DQ_PF_NO_STAMP) == 0) {
		vfs_timestamp(&now);
		ap.ap_stamp |= DQ_AP_CTIME;
		ap.ap_ctime.tv_sec = now.tv_sec;
		ap.ap_ctime.tv_nsec = now.tv_nsec;
	}
	DQO_UNLOCK(o);
	(void)dq_object_ident_apply(o, &ap, ar);
}

/*
 * The object's events and identity for an extended attribute or ACL
 * operation, after the generic refusals (C20): EIO once revoked or the
 * controller gone, EDEADLK for the controller itself, EOPNOTSUPP without
 * the policy's event bit (what a file system without the feature
 * answers).  *dip is the caller's to free.
 */
static int
dq_attr_object(struct file *fp, struct thread *td, uint32_t event,
    struct dq_object **op, struct dq_ident_file **dip)
{
	struct dq_object *o;
	uint32_t events;
	int error;

	o = dq_fp_object(fp);
	error = dq_object_usable(o);
	if (error == 0)
		error = dq_deadlock_check(o, td);
	if (error != 0)
		return (error);
	*dip = malloc(sizeof(**dip), M_DQ, M_WAITOK);
	DQO_LOCK(o);
	events = o->o_policy.dp_events;
	**dip = o->o_ident;
	DQO_UNLOCK(o);
	if ((events & event) == 0) {
		free(*dip, M_DQ);
		*dip = NULL;
		return (EOPNOTSUPP);
	}
	*op = o;
	return (0);
}

/*
 * The kernel's checks of an extended attribute operation on the presented
 * identity, in ffs's order (ffs_setextattr, ffs_deleteextattr) and with
 * extattr_check_cred(9)'s namespace rule.
 */
static int
dq_extattr_check(const struct dq_ident_file *di, int op, int attrnamespace,
    const char *attrname, size_t nbytes, struct ucred *cred)
{
	bool write;

	write = op == FO_EXTATTR_SET || op == FO_EXTATTR_DELETE;
	if (write && attrname[0] == '\0')
		return (EINVAL);
	if (write && (di->di_statfs.ds_flags & MNT_RDONLY) != 0)
		return (EROFS);
	if (op == FO_EXTATTR_SET && nbytes > dq_max_io)
		return (EINVAL);
	switch (attrnamespace) {
	case EXTATTR_NAMESPACE_SYSTEM:
		return (priv_check_cred(cred, PRIV_VFS_EXTATTR_SYSTEM));
	case EXTATTR_NAMESPACE_USER:
		return (dqres_ident_access(di, write ? VWRITE : VREAD, cred));
	default:
		return (EPERM);
	}
}

/*
 * fo_extattr of a served object (ux-9, C20; D208): an EXTATTR event under
 * DQ_EVENTS_EXTATTR, EOPNOTSUPP otherwise (dq(4) Extended attributes).
 * data is the caller's user buffer (SET, GET); auio the list's, of either
 * segment.  extattr_*_vp's own refusal of a length past IOSIZE_MAX comes
 * first; td_retval is set as theirs is.
 */
static int
dq_extattr(struct file *fp, int op, int attrnamespace, const char *attrname,
    void *data, size_t nbytes, struct uio *auio, struct thread *td)
{
	struct dq_object *o;
	struct dq_ident_file *di;
	struct dq_extattr_body *xb;
	const struct dq_extattr_reply *xr;
	struct dq_data *reply;
	struct dq_agenrec ar;
	size_t bodylen, namelen, want;
	char *p;
	uint32_t xop;
	int error, rerror;
	bool write;

	switch (op) {
	case FO_EXTATTR_GET:
		xop = DQ_XA_GET;
		break;
	case FO_EXTATTR_SET:
		xop = DQ_XA_SET;
		break;
	case FO_EXTATTR_DELETE:
		xop = DQ_XA_DELETE;
		break;
	case FO_EXTATTR_LIST:
		xop = DQ_XA_LIST;
		break;
	default:
		return (EINVAL);
	}
	write = op == FO_EXTATTR_SET || op == FO_EXTATTR_DELETE;
	if (op == FO_EXTATTR_LIST ? auio != NULL &&
	    auio->uio_resid > IOSIZE_MAX : nbytes > IOSIZE_MAX)
		return (EINVAL);
	error = dq_attr_object(fp, td, DQ_EVENTS_EXTATTR, &o, &di);
	if (error != 0)
		return (error);
	error = dq_extattr_check(di, op, attrnamespace, attrname, nbytes,
	    td->td_ucred);
	free(di, M_DQ);
	if (error != 0)
		return (error);

	namelen = op == FO_EXTATTR_LIST ? 0 : strlen(attrname);
	/* Records are padded to 8 bytes with zeros (dq.h). */
	bodylen = roundup2(sizeof(*xb) + (op == FO_EXTATTR_LIST ? 0 :
	    namelen + 1) + (op == FO_EXTATTR_SET ? nbytes : 0), 8);
	xb = malloc(bodylen, M_DQ, M_WAITOK | M_ZERO);
	xb->dxa_op = xop;
	xb->dxa_namespace = attrnamespace;
	xb->dxa_namelen = namelen;
	p = (char *)(xb + 1);
	if (op != FO_EXTATTR_LIST) {
		memcpy(p, attrname, namelen);	/* NUL: M_ZERO */
		p += namelen + 1;
	}
	switch (op) {
	case FO_EXTATTR_SET:
		xb->dxa_len = nbytes;
		error = nbytes != 0 ? copyin(data, p, nbytes) : 0;
		break;
	case FO_EXTATTR_GET:
	case FO_EXTATTR_LIST:
		want = op == FO_EXTATTR_GET ? (data != NULL ? nbytes : 0) :
		    (auio != NULL ? auio->uio_resid : 0);
		if ((op == FO_EXTATTR_GET && data == NULL) ||
		    (op == FO_EXTATTR_LIST && auio == NULL))
			xb->dxa_flags = DQ_XA_F_SIZE;
		else
			xb->dxa_len = MIN(want, dq_max_io - sizeof(*xr));
		break;
	default:
		break;
	}
	if (error != 0) {
		free(xb, M_DQ);
		return (error);
	}
	if (write)
		error = dq_event_post_wait_agen(o, DQ_OP_EXTATTR, xb, bodylen,
		    td, 0, &reply, &rerror, &ar);
	else
		error = dq_event_post_wait(o, DQ_OP_EXTATTR, xb, bodylen, td,
		    0, &reply, &rerror);
	free(xb, M_DQ);
	if (error != 0)
		return (error);
	if (rerror != 0) {
		dq_reply_free(reply);
		return (rerror);
	}
	switch (op) {
	case FO_EXTATTR_SET:
		td->td_retval[0] = nbytes;
		/* FALLTHROUGH */
	case FO_EXTATTR_DELETE:
		dq_reply_free(reply);
		dq_attr_changed(o, &ar, false, 0);
		return (0);
	default:
		break;
	}
	/* dq_reply_validate checked the size and the list's entries. */
	xr = (const struct dq_extattr_reply *)reply->dd_bytes;
	error = 0;
	if (op == FO_EXTATTR_GET && data != NULL)
		error = copyout(xr + 1, data, xr->dxar_size);
	else if (op == FO_EXTATTR_LIST && auio != NULL)
		error = uiomove(__DECONST(void *, xr + 1), xr->dxar_size, auio);
	if (error == 0)
		td->td_retval[0] = xr->dxar_size;
	dq_reply_free(reply);
	return (error);
}

/*
 * Whether an ACL of type suits a file of the presented file system
 * (mntflags) and kind, as ufs_aclcheck(9) decides it: the ACL a SET or
 * CHECK carries, and the one a GET's reply answers (getreply: an empty
 * POSIX.1e DEFAULT ACL, a directory's absent default, is allowed).
 */
int
dq_acl_valid(uint64_t mntflags, int type, struct acl *aclp, bool isdir,
    bool getreply)
{

	if ((mntflags & (MNT_ACLS | MNT_NFS4ACLS)) == 0)
		return (EOPNOTSUPP);
	if (type == ACL_TYPE_NFS4) {
		if ((mntflags & MNT_NFS4ACLS) == 0)
			return (EINVAL);
		/* Room for chmod's split and the canonical six (ufs). */
		if (!getreply && aclp->acl_cnt > (ACL_MAX_ENTRIES - 6) / 2)
			return (ENOSPC);
		return (acl_nfs4_check(aclp, isdir));
	}
	if ((mntflags & MNT_ACLS) == 0)
		return (EINVAL);
	switch (type) {
	case ACL_TYPE_ACCESS:
		break;
	case ACL_TYPE_DEFAULT:
		if (!isdir)
			return (EINVAL);
		if (getreply && aclp->acl_cnt == 0)
			return (0);
		break;
	default:
		return (EINVAL);
	}
	if (aclp->acl_cnt > OLDACL_MAX_ENTRIES)
		return (EINVAL);
	return (acl_posix1e_check(aclp));
}

/*
 * The EXTATTR reply against its event (C20; dq.h): an errno, SET and
 * DELETE carry nothing; a size-only GET or LIST the reply header alone,
 * with a size a system call can return; any other GET or LIST the header
 * and exactly dxar_size <= dxa_len bytes, a list made of whole entries
 * (a length byte 1..EXTATTR_MAXNAMELEN, that many bytes, no NUL).  q_mtx
 * held; nothing sleeps.
 */
int
dq_extattr_reply_validate(const struct dq_event_k *ev, int rerrno,
    const void *buf, size_t len)
{
	const struct dq_extattr_body *xb;
	const struct dq_extattr_reply *xr;
	const unsigned char *p, *end;
	size_t n;

	if (rerrno != 0)
		return (len == 0 ? 0 : EINVAL);
	xb = (const struct dq_extattr_body *)((const char *)&ev->ev_hdr +
	    sizeof(struct dq_event));
	if (xb->dxa_op == DQ_XA_SET || xb->dxa_op == DQ_XA_DELETE)
		return (len == 0 ? 0 : EINVAL);
	if (len < sizeof(*xr))
		return (EINVAL);
	xr = buf;
	if ((xb->dxa_flags & DQ_XA_F_SIZE) != 0)
		return (len == sizeof(*xr) && xr->dxar_size <= IOSIZE_MAX ?
		    0 : EINVAL);
	if (xr->dxar_size > xb->dxa_len || len != sizeof(*xr) + xr->dxar_size)
		return (EINVAL);
	if (xb->dxa_op != DQ_XA_LIST)
		return (0);
	p = (const unsigned char *)(xr + 1);
	end = p + xr->dxar_size;
	while (p < end) {
		n = *p++;
		if (n == 0 || n > EXTATTR_MAXNAMELEN || n > (size_t)(end - p) ||
		    memchr(p, '\0', n) != NULL)
			return (EINVAL);
		p += n;
	}
	return (0);
}

/*
 * The ACL reply against its event (C20): an errno, SET, DELETE and CHECK
 * carry nothing; a GET a struct acl the object's presented file system
 * and kind take for the type (dq_acl_valid).  q_mtx held.
 */
int
dq_acl_reply_validate(const struct dq_event_k *ev, int rerrno,
    const void *buf, size_t len)
{
	const struct dq_acl_body *ab;
	const struct acl *a;
	struct dq_object *o;
	uint64_t mnt;
	bool isdir;

	if (rerrno != 0)
		return (len == 0 ? 0 : EINVAL);
	ab = (const struct dq_acl_body *)((const char *)&ev->ev_hdr +
	    sizeof(struct dq_event));
	if (ab->dac_op != DQ_ACL_GET)
		return (len == 0 ? 0 : EINVAL);
	if (len != sizeof(*a))
		return (EINVAL);
	a = buf;
	if (a->acl_maxcnt != ACL_MAX_ENTRIES)
		return (EINVAL);
	o = ev->ev_object;
	DQO_LOCK(o);
	mnt = o->o_ident.di_statfs.ds_flags;
	isdir = (o->o_ident.di_mode & S_IFMT) == S_IFDIR;
	DQO_UNLOCK(o);
	/* The validators read the ACL only. */
	return (dq_acl_valid(mnt, ab->dac_type, __DECONST(struct acl *, a),
	    isdir, true) == 0 ? 0 : EINVAL);
}

/*
 * The kernel's checks of an ACL operation on the presented identity, in
 * ufs_getacl(), ufs_setacl() and ufs_aclcheck()'s order (C20).  type is
 * the new type; kacl the ACL of a SET or CHECK.
 */
static int
dq_acl_check(const struct dq_ident_file *di, int op, int type,
    struct acl *kacl, struct ucred *cred)
{
	uint64_t mnt;
	bool isdir;
	int error;

	mnt = di->di_statfs.ds_flags;
	isdir = (di->di_mode & S_IFMT) == S_IFDIR;
	if ((mnt & (MNT_ACLS | MNT_NFS4ACLS)) == 0)
		return (EOPNOTSUPP);
	switch (op) {
	case FO_ACL_GET:
		if (type == ACL_TYPE_NFS4) {
			if ((mnt & MNT_NFS4ACLS) == 0)
				return (EINVAL);
			/*
			 * VREAD_ACL: the mode bits never deny it
			 * (vfs_unixify_accmode), so nothing to check.
			 */
			return (0);
		}
		if ((mnt & MNT_ACLS) == 0)
			return (EINVAL);
		/* ufs_get_oldacl: a default ACL only of a directory. */
		if (type == ACL_TYPE_DEFAULT)
			return (isdir ? 0 : EINVAL);
		return (type == ACL_TYPE_ACCESS ? 0 : EINVAL);
	case FO_ACL_CHECK:
		return (dq_acl_valid(mnt, type, kacl, isdir, false));
	case FO_ACL_SET:
	case FO_ACL_DELETE:
		break;
	default:
		return (EINVAL);
	}
	if (type == ACL_TYPE_NFS4) {
		if ((mnt & MNT_NFS4ACLS) == 0)
			return (EINVAL);
		if ((mnt & MNT_RDONLY) != 0)
			return (EROFS);
		if (op == FO_ACL_DELETE)
			return (EINVAL);	/* ufs_setacl_nfs4: no ACL */
		error = dq_acl_valid(mnt, type, kacl, isdir, false);
	} else {
		if ((mnt & MNT_ACLS) == 0)
			return (EINVAL);
		if (op == FO_ACL_SET)
			error = dq_acl_valid(mnt, type, kacl, isdir, false);
		else if (type != ACL_TYPE_DEFAULT)
			error = EINVAL;
		else
			error = isdir ? 0 : ENOTDIR;
		if (error == 0 && (mnt & MNT_RDONLY) != 0)
			error = EROFS;
	}
	if (error != 0)
		return (error);
	if ((di->di_flags & (SF_IMMUTABLE | UF_IMMUTABLE | SF_APPEND |
	    UF_APPEND)) != 0)
		return (EPERM);
	/* VWRITE_ACL is VADMIN on mode bits (vfs_unixify_accmode). */
	return (dqres_ident_access(di, VADMIN, cred));
}

/*
 * fo_acl of a served object (ux-9, C20; D208): an ACL event under
 * DQ_EVENTS_ACL, EOPNOTSUPP otherwise.  aclp is the caller's user buffer,
 * of the old layout for an ACL_TYPE_*_OLD type (vacl_* copy as theirs):
 * a SET's or CHECK's is copied in first, as vacl_set_acl copies it before
 * anything else, and a GET's copied out last.
 */
static int
dq_acl(struct file *fp, int op, int type, struct acl *aclp, struct thread *td)
{
	struct dq_object *o;
	struct dq_ident_file *di;
	struct dq_acl_body *ab;
	struct dq_data *reply;
	struct dq_agenrec ar;
	struct acl *kacl;
	size_t bodylen;
	mode_t mode;
	uint32_t aop;
	int error, ntype, rerror;
	bool carries, setmode;

	switch (op) {
	case FO_ACL_GET:
		aop = DQ_ACL_GET;
		break;
	case FO_ACL_SET:
		aop = DQ_ACL_SET;
		break;
	case FO_ACL_DELETE:
		aop = DQ_ACL_DELETE;
		break;
	case FO_ACL_CHECK:
		aop = DQ_ACL_CHECK;
		break;
	default:
		return (EINVAL);
	}
	carries = op == FO_ACL_SET || op == FO_ACL_CHECK;
	ntype = acl_type_unold(type);
	bodylen = sizeof(*ab) + (carries ? sizeof(struct acl) : 0);
	ab = malloc(bodylen, M_DQ, M_WAITOK | M_ZERO);
	kacl = carries ? (struct acl *)(ab + 1) : NULL;
	if (carries) {
		error = acl_copyin(aclp, kacl, type);
		if (error != 0) {
			free(ab, M_DQ);
			return (error);
		}
	}
	error = dq_attr_object(fp, td, DQ_EVENTS_ACL, &o, &di);
	if (error != 0) {
		free(ab, M_DQ);
		return (error);
	}
	error = dq_acl_check(di, op, ntype, kacl, td->td_ucred);
	mode = di->di_mode & ALLPERMS;
	free(di, M_DQ);
	if (error != 0) {
		free(ab, M_DQ);
		return (error);
	}
	ab->dac_op = aop;
	ab->dac_type = ntype;
	if (op == FO_ACL_SET || op == FO_ACL_DELETE)
		error = dq_event_post_wait_agen(o, DQ_OP_ACL, ab, bodylen, td,
		    0, &reply, &rerror, &ar);
	else
		error = dq_event_post_wait(o, DQ_OP_ACL, ab, bodylen, td, 0,
		    &reply, &rerror);
	if (error != 0 || rerror != 0) {
		if (error == 0)
			dq_reply_free(reply);
		free(ab, M_DQ);
		return (error != 0 ? error : rerror);
	}
	switch (op) {
	case FO_ACL_SET:
		/* The mode the ACL sets, as ufs syncs the inode from it. */
		setmode = true;
		if (ntype == ACL_TYPE_NFS4)
			acl_nfs4_sync_mode_from_acl(&mode, kacl);
		else if (ntype == ACL_TYPE_ACCESS)
			mode = (mode & ACL_PRESERVE_MASK) |
			    acl_posix1e_acl_to_mode(kacl);
		else
			setmode = false;
		dq_reply_free(reply);
		dq_attr_changed(o, &ar, setmode, mode);
		break;
	case FO_ACL_DELETE:
		dq_reply_free(reply);
		dq_attr_changed(o, &ar, false, 0);
		break;
	case FO_ACL_GET:
		/* dq_reply_validate checked the ACL for the type and kind. */
		error = acl_copyout((const struct acl *)reply->dd_bytes, aclp,
		    type);
		dq_reply_free(reply);
		break;
	default:
		dq_reply_free(reply);
		break;
	}
	free(ab, M_DQ);
	return (error);
}

/*
 * The last reference: descriptor entries, SCM_RIGHTS in flight,
 * attachments, and a Linux 64-bit process's mappings (dq_mmap); a native
 * process's mappings hold the pager object, not the file (C9).  td may be
 * NULL (closef_nothread from the unix-domain garbage collector).  Never
 * waits for the controller: the flock/OFD release vn_closefile owes the
 * open file is an UNLOCK_ALL posted without waiting.  It does wait,
 * without a signal ending the wait, for a reply ioctl that is inside
 * mac_file_notify_reply with this file (dq_object_close_begin): kernel
 * code on the controller's thread, which the hook's contract bounds.
 * NOTE_CLOSE (CLOSE_WRITE for a writable descriptor) reaches the
 * identity's other objects (B7) before the id retires.
 */
static int
dq_close(struct file *fp, struct thread *td)
{
	struct dq_object *o;
	struct dq_unlock_all_body ub;
	u_int locked;
	bool live;

	o = dq_fp_object(fp);
	/*
	 * Replies telling the policies about this file finish first: they
	 * hold no reference on it (dq_queue_reply).
	 */
	dq_object_close_begin(o);
	if ((fp->f_flag & (FHASLOCK | FHASOFDLOCK)) != 0) {
		DQO_LOCK(o);
		locked = o->o_locked;
		live = o->o_state == DQ_OBJ_LIVE;
		DQO_UNLOCK(o);
		ub.dua_pad0 = 0;
		ub.dua_owner = dq_lock_owner(fp, F_FLOCK);
		if (live && (fp->f_flag & FHASLOCK) != 0 &&
		    (locked & DQ_LOCKED_FLOCK) != 0) {
			ub.dua_kind = DQ_LOCK_FLOCK;
			dq_event_post_nowait(o->o_queue, o, DQ_OP_UNLOCK_ALL, &ub,
			    sizeof(ub), td);
		}
		if (live && (fp->f_flag & FHASOFDLOCK) != 0 &&
		    (locked & DQ_LOCKED_OFD) != 0) {
			ub.dua_kind = DQ_LOCK_OFD;
			dq_event_post_nowait(o->o_queue, o, DQ_OP_UNLOCK_ALL, &ub,
			    sizeof(ub), td);
		}
	}
	dq_object_knote_siblings(o,
	    (fp->f_flag & FWRITE) != 0 ? NOTE_CLOSE_WRITE : NOTE_CLOSE);
	fp->f_data = NULL;
	/*
	 * What was written through MAP_SHARED is not lost: the dirty pages are
	 * written back by the deferred close on dq_taskq, now or, for a shared
	 * writable mapping that outlives the descriptor, at its last unmap;
	 * the id ends with CLOSE, or with CLOSE+MAPPED and later RELEASE when
	 * mappings outlive it.  It records the CLOSE subscription and
	 * allocates the records here (they may sleep for memory, as the
	 * UNLOCK_ALL posts above); nothing waits for the controller (I11).
	 * The file's reference on o passes to the task.
	 */
	dq_object_close_deferred(o, td, fp->f_cred);
	return (0);
}
