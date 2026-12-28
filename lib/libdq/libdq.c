/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * libdq: the controller side of a DescriptorQueue.  See libdq.h.
 */

#include <sys/param.h>
#define	_ACL_PRIVATE		/* struct acl, the EXTATTR/ACL bodies (C20) */
#include <sys/acl.h>
#include <sys/ioctl.h>
#include <sys/sysctl.h>

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* The dense pathconf index table is instantiated in this file only. */
#define	DQ_WANT_PC_NAMES
#include "libdq.h"

#include <dev/dq/dq_errsets.h>

#include <capability.h>

/*
 * Queue
 */

static size_t	dq_dispatch_bufsize(void);

int	_dq_postop_probe(void) __hidden;

int
dq_open(void)
{
	int error, q;

	q = open(DQ_DEVICE, O_RDWR | O_CLOEXEC | O_CLOFORK);
	if (q == -1)
		return (-1);
	/*
	 * Size dq_dispatch()'s buffer and learn whether the kernel takes
	 * post-operation blocks now: a queue is opened before the
	 * controller restricts itself, and both are kept for the process.
	 * The feature's absence (ENOENT) is an answer; any other failure to
	 * read it is dq_open's, not a silent fallback to no blocks.
	 */
	(void)dq_dispatch_bufsize();
	if (_dq_postop_probe() == -1) {
		error = errno;
		(void)close(q);
		errno = error;
		return (-1);
	}
	return (q);
}

int
dq_get_stats(int fd, struct dq_stats *st)
{

	memset(st, 0, sizeof(*st));
	return (ioctl(fd, DQ_IOC_GET_STATS, st));
}

/*
 * Whether the kernel takes post-operation blocks (FEATURE(dq_postop)):
 * 0 not read yet, 1 yes, 2 no.  dq_open() reads it before the controller
 * restricts itself; a controller that opened /dev/dq itself has it read
 * at its first block (libdq_serve.c).  The feature's absence (ENOENT) is
 * an answer; any other failure to read it is an error (-1, errno), never
 * a silent fallback to no blocks.
 */
static atomic_int _dq_postop_kernel;

int
_dq_postop_probe(void)
{
	size_t len;
	int feature, k;

	k = atomic_load_explicit(&_dq_postop_kernel, memory_order_relaxed);
	if (k != 0)
		return (k);
	feature = 0;
	len = sizeof(feature);
	if (sysctlbyname("kern.features.dq_postop", &feature, &len, NULL,
	    0) == -1) {
		if (errno != ENOENT)
			return (-1);
		feature = 0;
	}
	k = feature != 0 ? 1 : 2;
	atomic_store_explicit(&_dq_postop_kernel, k, memory_order_relaxed);
	return (k);
}

/*
 * The size of the caller's struct dq_stats2 comes with it (the
 * dq_get_stats2 macro of libdq.h), so a program built against another
 * size fails with EINVAL instead of having the kernel's struct written
 * past its own.
 */
int
dq_get_stats2_sized(int fd, struct dq_stats2 *st, size_t size)
{

	if (size != sizeof(*st)) {
		errno = EINVAL;
		return (-1);
	}
	memset(st, 0, sizeof(*st));
	return (ioctl(fd, DQ_IOC_GET_STATS2, st));
}

/*
 * The function of programs built before the size came with the call: it
 * cannot know their struct's size, so it refuses (EINVAL) rather than
 * write the kernel's into it.
 */
int
(dq_get_stats2)(int fd __unused, struct dq_stats2 *st __unused)
{

	errno = EINVAL;
	return (-1);
}

int
dq_set_queue_depth(int q, uint32_t depth)
{

	return (ioctl(q, DQ_IOC_SET_QUEUE_DEPTH, &depth));
}

int
dq_queue_set_flags(int q, uint32_t set, uint32_t clear, uint32_t *oldp)
{
	struct dq_queue_flags qf;

	memset(&qf, 0, sizeof(qf));
	qf.dqf_set = set;
	qf.dqf_clear = clear;
	if (ioctl(q, DQ_IOC_QUEUE_FLAGS, &qf) == -1)
		return (-1);
	if (oldp != NULL)
		*oldp = qf.dqf_old;
	return (0);
}

int
dq_queue_execdecide(int q, int on, int *wasp)
{
	uint32_t old;

	if (dq_queue_set_flags(q, on ? DQ_QF_EXECDECIDE : 0,
	    on ? 0 : DQ_QF_EXECDECIDE, &old) == -1)
		return (-1);
	if (wasp != NULL)
		*wasp = (old & DQ_QF_EXECDECIDE) != 0;
	return (0);
}

/*
 * Identity and policy
 */

void
dq_policy_default(struct dq_policy *pol)
{

	memset(pol, 0, sizeof(*pol));
	pol->dp_cache = DQ_CACHE_NONE;
	pol->dp_write = DQ_DENY;
	pol->dp_exec = DQ_DENY;
	pol->dp_mmap_shared_write = DQ_DENY;
	pol->dp_lock = DQ_EVENT;
	pol->dp_ioctl = DQ_DENY;
	pol->dp_deadline_ms = DQ_DEADLINE_DEFAULT;
	pol->dp_events = 0;
	pol->dp_rights_version = CAP_RIGHTS_VERSION;
	cap_rights_init(&pol->dp_rights);
	CAP_ALL(&pol->dp_rights);
}

static void
dq_timespec_set(struct dq_timespec *dt, const struct timespec *ts)
{

	dt->tv_sec = ts->tv_sec;
	dt->tv_nsec = ts->tv_nsec;
}

int
dq_ident_from_stat(struct dq_ident_file *di, const char *path,
    const struct stat *st, const struct statfs *sfs, int fd)
{
	struct dq_statfs *ds;
	size_t len;
	long pagesize, value;
	int i, saved;

	if (path == NULL || st == NULL || sfs == NULL) {
		errno = EINVAL;
		return (-1);
	}
	len = strlen(path);
	if (len == 0) {
		errno = EINVAL;
		return (-1);
	}
	if (len >= DQ_PATH_MAX) {
		errno = ENAMETOOLONG;
		return (-1);
	}
	/* fpathconf(2) below sets errno; a successful call leaves it alone. */
	saved = errno;

	memset(di, 0, sizeof(*di));
	di->di_dev = st->st_dev;
	di->di_ino = st->st_ino;
	di->di_gen = st->st_gen;
	di->di_filerev = st->st_filerev;
	di->di_mode = st->st_mode;
	di->di_nlink = st->st_nlink;
	di->di_uid = st->st_uid;
	di->di_gid = st->st_gid;
	di->di_size = st->st_size;
	di->di_blocks = st->st_blocks;
	/*
	 * vop_stdstat floors st_blksize at PAGE_SIZE and the kernel refuses a
	 * smaller value (DQ_REASON_BLKSIZE); a filesystem that reports less
	 * is floored here the same way.
	 */
	pagesize = getpagesize();
	di->di_blksize = st->st_blksize < (blksize_t)pagesize ?
	    (uint32_t)pagesize : (uint32_t)st->st_blksize;
	di->di_flags = st->st_flags;
	di->di_rdev = st->st_rdev;
	dq_timespec_set(&di->di_atime, &st->st_atim);
	dq_timespec_set(&di->di_mtime, &st->st_mtim);
	dq_timespec_set(&di->di_ctime, &st->st_ctim);
	dq_timespec_set(&di->di_birthtime, &st->st_birthtim);
	di->di_pathlen = (uint32_t)len;
	memcpy(di->di_path, path, len);

	ds = &di->di_statfs;
	ds->ds_type = sfs->f_type;
	/*
	 * ACL support is presented only by a controller that serves the ACL
	 * calls with an evaluation of its own (DQ_EVENTS_ACL; the kernel
	 * refuses the claim otherwise, C20); libdq serves none.
	 */
	ds->ds_flags = sfs->f_flags & ~(uint64_t)(MNT_ACLS | MNT_NFS4ACLS);
	ds->ds_bsize = sfs->f_bsize;
	ds->ds_iosize = sfs->f_iosize;
	ds->ds_blocks = sfs->f_blocks;
	ds->ds_bfree = sfs->f_bfree;
	ds->ds_bavail = sfs->f_bavail;
	ds->ds_files = sfs->f_files;
	ds->ds_ffree = sfs->f_ffree;
	ds->ds_syncwrites = sfs->f_syncwrites;
	ds->ds_asyncwrites = sfs->f_asyncwrites;
	ds->ds_syncreads = sfs->f_syncreads;
	ds->ds_asyncreads = sfs->f_asyncreads;
	ds->ds_nvnodelistsize = sfs->f_nvnodelistsize;
	ds->ds_namemax = sfs->f_namemax;
	ds->ds_owner = sfs->f_owner;
	ds->ds_fsid[0] = sfs->f_fsid.val[0];
	ds->ds_fsid[1] = sfs->f_fsid.val[1];
	strlcpy(ds->ds_fstypename, sfs->f_fstypename, sizeof(ds->ds_fstypename));
	strlcpy(ds->ds_mntfromname, sfs->f_mntfromname,
	    sizeof(ds->ds_mntfromname));
	strlcpy(ds->ds_mntonname, sfs->f_mntonname, sizeof(ds->ds_mntonname));

	/*
	 * A name the filesystem cannot answer stays out of dp_valid so the
	 * served descriptor refuses it the same way (EINVAL).  fpathconf(2)
	 * returns -1 with errno untouched for a genuine "no limit" answer,
	 * which is a valid value.
	 */
	if (fd >= 0) {
		for (i = 0; i < DQ_PC_NCOUNT; i++) {
			errno = 0;
			value = fpathconf(fd, dq_pc_names[i]);
			if (value == -1 && errno != 0)
				continue;
			di->di_pathconf.dp_valid |= (uint64_t)1 << i;
			di->di_pathconf.dp_value[i] = value;
		}
		/*
		 * ACLs as a file system mounted without them answers, with
		 * the statfs above (C20): cp(1) and mv(1) then copy none
		 * from a served object instead of failing on its EOPNOTSUPP.
		 */
		di->di_pathconf.dp_value[DQ_PC_ACL_EXTENDED] = 0;
		di->di_pathconf.dp_value[DQ_PC_ACL_NFS4] = 0;
	}
	errno = saved;
	return (0);
}

/*
 * Objects
 */

int
dq_mint_file(int q, const struct dq_ident_file *ident,
    const struct dq_policy *pol, uint64_t *object, int *fd, int *reason)
{

	return (dq_mint_file_flags(q, ident, pol, 0, object, fd, reason));
}

int
dq_mint_file_flags(int q, const struct dq_ident_file *ident,
    const struct dq_policy *pol, uint32_t flags, uint64_t *object, int *fd,
    int *reason)
{
	struct dq_mint_args *args;
	int error, rv;

	/* 3976 bytes: kept off the stack of callers that mint in threads. */
	args = calloc(1, sizeof(*args));
	if (args == NULL)
		return (-1);
	args->dm_version = DQ_API_VERSION;
	args->dm_kind = DQ_KIND_FILE;
	args->dm_ident = *ident;
	args->dm_policy = *pol;
	args->dm_flags = flags;
	/*
	 * A failing ioctl copies its argument back to nobody, so the kernel
	 * stores the reason through this pointer: enum dq_reason on EINVAL,
	 * DQ_REASON_NONE on success.  Any other failure writes nothing, so
	 * the caller's variable is cleared here first.
	 */
	args->dm_reasonp = reason;
	if (reason != NULL)
		*reason = DQ_REASON_NONE;
	rv = ioctl(q, DQ_IOC_MINT, args);
	error = errno;
	if (rv == 0) {
		*object = args->dm_object;
		*fd = args->dm_fd;
	}
	free(args);
	errno = error;
	return (rv);
}

int
dq_mint_observer(int q, uint32_t flags)
{
	struct dq_observer_args args;

	memset(&args, 0, sizeof(args));
	args.do_version = DQ_API_VERSION;
	args.do_flags = flags;
	args.do_fd = -1;
	if (ioctl(q, DQ_IOC_MINT_OBSERVER, &args) == -1)
		return (-1);
	return (args.do_fd);
}

int
dq_revoke(int q, uint64_t object)
{
	struct dq_object_args args;

	memset(&args, 0, sizeof(args));
	args.doa_version = DQ_API_VERSION;
	args.doa_object = object;
	return (ioctl(q, DQ_IOC_REVOKE, &args));
}

int
dq_set_ident(int q, uint64_t object, const struct dq_ident_file *ident)
{
	struct dq_setident_args *args;
	int error, rv;

	args = calloc(1, sizeof(*args));
	if (args == NULL)
		return (-1);
	args->dsi_version = DQ_API_VERSION;
	args->dsi_object = object;
	args->dsi_ident = *ident;
	rv = ioctl(q, DQ_IOC_SETIDENT, args);
	error = errno;
	free(args);
	errno = error;
	return (rv);
}

int
dq_set_policy(int q, uint64_t object, const struct dq_policy *pol)
{
	struct dq_setpolicy_args args;

	memset(&args, 0, sizeof(args));
	args.dsp_version = DQ_API_VERSION;
	args.dsp_object = object;
	args.dsp_policy = *pol;
	return (ioctl(q, DQ_IOC_SETPOLICY, &args));
}

int
dq_push_vnode_note(int q, uint64_t object, uint32_t note)
{
	struct dq_push_args args;

	memset(&args, 0, sizeof(args));
	args.dp_version = DQ_API_VERSION;
	args.dp_op = DQ_PUSH_NOTIFY_VNODE;
	args.dp_object = object;
	args.dp_note = note;
	return (ioctl(q, DQ_IOC_PUSH, &args));
}

int
dq_push_notify_ident(int q, uint64_t dev, uint64_t ino, uint32_t note)
{
	struct dq_push_args args;

	memset(&args, 0, sizeof(args));
	args.dp_version = DQ_API_VERSION;
	args.dp_op = DQ_PUSH_NOTIFY_IDENT;
	args.dp_note = note;
	args.dp_dev = dev;
	args.dp_ino = ino;
	return (ioctl(q, DQ_IOC_PUSH, &args));
}

int
dq_push_invalidate(int q, uint64_t object, uint64_t offset, uint64_t len)
{
	struct dq_push_args args;

	memset(&args, 0, sizeof(args));
	args.dp_version = DQ_API_VERSION;
	args.dp_op = DQ_PUSH_INVALIDATE;
	args.dp_object = object;
	args.dp_offset = offset;
	args.dp_len = len;
	return (ioctl(q, DQ_IOC_PUSH, &args));
}

/*
 * Events
 */

int
dq_read_events(int fd, void *buf, size_t len, ssize_t *got)
{
	ssize_t n;

	n = read(fd, buf, len);
	if (n < 0)
		return (-1);
	*got = n;
	return (0);
}

/*
 * A record is whole when its header fits, de_size is at least a header and
 * a multiple of 8 (the ABI invariant), and it ends within the buffer.
 */
static const struct dq_event *
dq_event_at(const char *base, size_t len, size_t off)
{
	const struct dq_event *ev;

	if (off > len || len - off < sizeof(*ev))
		return (NULL);
	ev = (const struct dq_event *)(const void *)(base + off);
	if (ev->de_size < sizeof(*ev) || ev->de_size % 8 != 0 ||
	    ev->de_size > len - off)
		return (NULL);
	return (ev);
}

const struct dq_event *
dq_event_first(const void *buf, size_t len)
{

	return (dq_event_at(buf, len, 0));
}

const struct dq_event *
dq_event_next(const void *buf, size_t len, const struct dq_event *ev)
{
	size_t off;

	off = (size_t)((const char *)(const void *)ev - (const char *)buf);
	return (dq_event_at(buf, len, off + ev->de_size));
}

const void *
dq_event_body(const struct dq_event *ev, size_t *bodylen)
{

	if (bodylen != NULL)
		*bodylen = ev->de_size - sizeof(*ev);
	return ((const char *)(const void *)ev + sizeof(*ev));
}

/*
 * Typed accessors: the record is of op and its body, fixed part and the
 * payload a length field counts, lies within de_size (the record is padded
 * to 8, so the payload may be shorter than what follows the fixed part).
 */
static int
dq_event_fixed(const struct dq_event *ev, uint32_t op, size_t fixed,
    const void **bodyp)
{
	size_t bodylen;

	if (ev == NULL || bodyp == NULL || ev->de_op != op ||
	    ev->de_size < sizeof(*ev)) {
		errno = EINVAL;
		return (-1);
	}
	bodylen = ev->de_size - sizeof(*ev);
	if (bodylen < fixed) {
		errno = EINVAL;
		return (-1);
	}
	*bodyp = dq_event_body(ev, NULL);
	return (0);
}

/* A payload of len bytes after a fixed part of fixed bytes fits the record. */
static int
dq_event_payload(const struct dq_event *ev, size_t fixed, size_t len,
    const void **datap, size_t *lenp)
{
	size_t bodylen;

	bodylen = ev->de_size - sizeof(*ev);
	if (len > bodylen - fixed) {
		errno = EINVAL;
		return (-1);
	}
	if (datap != NULL)
		*datap = len != 0 ?
		    (const char *)dq_event_body(ev, NULL) + fixed : NULL;
	if (lenp != NULL)
		*lenp = len;
	return (0);
}

/* READ_ASYNC has the READ body, WRITE_ASYNC the WRITE body (1b-ii). */
int
dq_event_read(const struct dq_event *ev, const struct dq_read_body **body)
{

	return (dq_event_fixed(ev, ev != NULL && ev->de_op == DQ_OP_READ_ASYNC ?
	    DQ_OP_READ_ASYNC : DQ_OP_READ, sizeof(**body),
	    (const void **)body));
}

int
dq_event_write(const struct dq_event *ev, const struct dq_write_body **body,
    const void **data, size_t *len)
{

	if (dq_event_fixed(ev, ev != NULL && ev->de_op == DQ_OP_WRITE_ASYNC ?
	    DQ_OP_WRITE_ASYNC : DQ_OP_WRITE, sizeof(**body),
	    (const void **)body) != 0)
		return (-1);
	return (dq_event_payload(ev, sizeof(**body), (*body)->dw_len, data,
	    len));
}

int
dq_event_setattr(const struct dq_event *ev,
    const struct dq_setattr_body **body)
{

	return (dq_event_fixed(ev, DQ_OP_SETATTR, sizeof(**body),
	    (const void **)body));
}

int
dq_event_fsync(const struct dq_event *ev, const struct dq_fsync_body **body)
{

	return (dq_event_fixed(ev, DQ_OP_FSYNC, sizeof(**body),
	    (const void **)body));
}

int
dq_event_fallocate(const struct dq_event *ev,
    const struct dq_fallocate_body **body)
{

	return (dq_event_fixed(ev, DQ_OP_FALLOCATE, sizeof(**body),
	    (const void **)body));
}

int
dq_event_fspacectl(const struct dq_event *ev,
    const struct dq_fspacectl_body **body)
{

	return (dq_event_fixed(ev, DQ_OP_FSPACECTL, sizeof(**body),
	    (const void **)body));
}

int
dq_event_lock(const struct dq_event *ev, const struct dq_lock_body **body)
{

	return (dq_event_fixed(ev, DQ_OP_LOCK, sizeof(**body),
	    (const void **)body));
}

int
dq_event_unlock_all(const struct dq_event *ev,
    const struct dq_unlock_all_body **body)
{

	return (dq_event_fixed(ev, DQ_OP_UNLOCK_ALL, sizeof(**body),
	    (const void **)body));
}

int
dq_event_ioctl(const struct dq_event *ev, const struct dq_ioctl_body **body,
    const void **in, size_t *len)
{

	if (dq_event_fixed(ev, DQ_OP_IOCTL, sizeof(**body),
	    (const void **)body) != 0)
		return (-1);
	return (dq_event_payload(ev, sizeof(**body), (*body)->dio_len, in,
	    len));
}

int
dq_event_interrupt(const struct dq_event *ev,
    const struct dq_interrupt_body **body)
{

	return (dq_event_fixed(ev, DQ_OP_INTERRUPT, sizeof(**body),
	    (const void **)body));
}

/*
 * An observer's copy of a reply: the bytes follow the record only on a
 * DQ_OBS_F_DATA observer (the record is then header, record and
 * roundup(len, 8) bytes); a non-data observer's copy of a reply that had a
 * body is flagged DQ_EVENT_F_NODATA and *data is NULL.
 */
int
dq_event_reply_record(const struct dq_event *ev,
    const struct dq_reply_record **rr, const void **data, size_t *len)
{
	size_t bodylen;

	if (dq_event_fixed(ev, DQ_OP_REPLY, sizeof(**rr),
	    (const void **)rr) != 0)
		return (-1);
	bodylen = ev->de_size - sizeof(*ev);
	if (len != NULL)
		*len = (*rr)->drr_len;
	if (data != NULL)
		*data = NULL;
	if ((ev->de_flags & DQ_EVENT_F_NODATA) != 0 || (*rr)->drr_len == 0)
		return (0);
	if (bodylen - sizeof(**rr) < (*rr)->drr_len) {
		errno = EINVAL;
		return (-1);
	}
	if (data != NULL)
		*data = (const char *)(const void *)(*rr + 1);
	return (0);
}

/*
 * N5, D191: the kernel's errno sets (<dev/dq/dq_errsets.h>, generated from
 * the kernel's audit file), so a controller can see which of its errnos
 * reach the requester as themselves.  For an object operation, its set;
 * for DQ_OP_RESOLVE, whether some lookup's set has it (the event decides:
 * dq_resolve_errno_allowed_ev).  EINTR is the kernel's alone (D193).
 */
int
dq_reply_errno_allowed(uint32_t op, int error)
{
	uint32_t es;

	if (error == 0)
		return (1);
	if (op == DQ_OP_RESOLVE) {
		for (es = 1; es < DQ_ES_READ; es++)
			if (dq_errset_allows(es, error))
				return (1);
		return (0);
	}
	es = dq_errset_of_op(op);
	return (es == 0 ? error != EINTR : dq_errset_allows(es, error));
}

/*
 * The same for an object presented on the file system fstypename (its
 * ds_fstypename): a fusefs daemon's and an NFS server's errnos pass as
 * FreeBSD passes them (audit 2026-12-02 1b).
 */
int
dq_reply_errno_allowed_fs(uint32_t op, const char *fstypename, int error)
{
	uint32_t es;

	if (error == 0)
		return (1);
	if (op == DQ_OP_RESOLVE)
		return (dq_reply_errno_allowed(op, error));
	es = dq_errset_of_op(op);
	return (es == 0 ? error != EINTR : dq_errset_allows_fs(es,
	    dq_errset_fs_class(fstypename), error));
}

/* The default set of a lookup operation (the kernel's dq_intent_enter). */
int
dq_resolve_errno_allowed(uint32_t rop, int error)
{

	return (dq_errset_allows(dq_errset_of_rop(rop), error));
}

int
dq_reply(int q, uint64_t id, int error, const void *data, size_t len)
{
	struct dq_reply r;

	if (len > UINT32_MAX || (len != 0 && data == NULL)) {
		errno = EINVAL;
		return (-1);
	}
	memset(&r, 0, sizeof(r));
	r.dr_version = DQ_API_VERSION;
	r.dr_id = id;
	r.dr_errno = error;
	r.dr_len = (uint32_t)len;
	r.dr_data = data;
	return (ioctl(q, DQ_IOC_REPLY, &r));
}

/*
 * Answer blocks (dq(4), DQ_RR_F_LIMITS): what a RESOLVE answer to an open
 * installs, narrowed.  dq_limits_init() starts with nothing set; each
 * setter sets one part (EINVAL for a value outside it).
 */
void
dq_limits_init(struct dq_limits *lim)
{

	memset(lim, 0, sizeof(*lim));
	lim->dl_block.dfl_rights_version = CAP_RIGHTS_VERSION;
}

int
dq_limits_rights(struct dq_limits *lim, const cap_rights_t *rights)
{

	if (rights == NULL || !cap_rights_is_valid(rights)) {
		errno = EINVAL;
		return (-1);
	}
	lim->dl_block.dfl_rights = *rights;
	lim->dl_block.dfl_flags |= DQ_FDL_RIGHTS;
	return (0);
}

int
dq_limits_fcntls(struct dq_limits *lim, uint32_t fcntls)
{

	if ((fcntls & ~CAP_FCNTL_ALL) != 0) {
		errno = EINVAL;
		return (-1);
	}
	lim->dl_block.dfl_fcntls = fcntls;
	lim->dl_block.dfl_flags |= DQ_FDL_FCNTLS;
	return (0);
}

int
dq_limits_ioctls(struct dq_limits *lim, const cap_ioctl_t *cmds,
    size_t ncmds)
{

	if (ncmds > DQ_FDL_IOCTLS_MAX || (ncmds != 0 && cmds == NULL)) {
		errno = EINVAL;
		return (-1);
	}
	lim->dl_ioctls = cmds;
	lim->dl_block.dfl_nioctls = (uint32_t)ncmds;
	lim->dl_block.dfl_flags |= DQ_FDL_IOCTLS;
	return (0);
}

int
dq_limits_xfer_rights(struct dq_limits *lim, const cap_rights_t *rights)
{

	if (rights == NULL || !cap_rights_is_valid(rights)) {
		errno = EINVAL;
		return (-1);
	}
	lim->dl_block.dfl_xfer_rights = *rights;
	lim->dl_block.dfl_flags |= DQ_FDL_XFER_RIGHTS;
	return (0);
}

int
dq_limits_xfer_fcntls(struct dq_limits *lim, uint32_t fcntls)
{

	if ((fcntls & ~CAP_FCNTL_ALL) != 0) {
		errno = EINVAL;
		return (-1);
	}
	lim->dl_block.dfl_xfer_fcntls = fcntls;
	lim->dl_block.dfl_flags |= DQ_FDL_XFER_FCNTLS;
	return (0);
}

int
dq_limits_xfer_ioctls(struct dq_limits *lim, const cap_ioctl_t *cmds,
    size_t ncmds)
{

	if (ncmds > DQ_FDL_IOCTLS_MAX || (ncmds != 0 && cmds == NULL)) {
		errno = EINVAL;
		return (-1);
	}
	lim->dl_xfer_ioctls = cmds;
	lim->dl_block.dfl_xfer_nioctls = (uint32_t)ncmds;
	lim->dl_block.dfl_flags |= DQ_FDL_XFER_IOCTLS;
	return (0);
}

int
dq_limits_xfer(struct dq_limits *lim, int state)
{

	if (state != CAP_XFER_UNLIMITED && state != CAP_XFER_ONCE &&
	    state != CAP_XFER_NONE) {
		errno = EINVAL;
		return (-1);
	}
	lim->dl_block.dfl_xfer_state = (uint8_t)state;
	lim->dl_block.dfl_flags |= DQ_FDL_XFER;
	return (0);
}

int
dq_limits_cloexec(struct dq_limits *lim, int state)
{

	if (state != CAP_CLOEXEC_UNLOCKED && state != CAP_CLOEXEC_ONCE &&
	    state != CAP_CLOEXEC_LOCKED) {
		errno = EINVAL;
		return (-1);
	}
	lim->dl_block.dfl_cloexec_state = (uint8_t)state;
	lim->dl_block.dfl_flags |= DQ_FDL_CLOEXEC;
	return (0);
}

int
dq_limits_clofork(struct dq_limits *lim, int state)
{

	if (state != CAP_CLOFORK_UNLOCKED && state != CAP_CLOFORK_ONCE &&
	    state != CAP_CLOFORK_LOCKED) {
		errno = EINVAL;
		return (-1);
	}
	lim->dl_block.dfl_clofork_state = (uint8_t)state;
	lim->dl_block.dfl_flags |= DQ_FDL_CLOFORK;
	return (0);
}

/*
 * A RESOLVE reply, with lim's block as its trailer when lim is not NULL:
 * the descriptor's ioctl commands, the transfer ceiling's, then the block.
 */
static int
dq_reply_lim(int q, uint64_t id, const void *data, size_t len,
    const struct dq_limits *lim)
{
	struct dq_resolve_reply *rr;
	const struct dq_fd_limits *dfl;
	size_t i, n, xn, tlen;
	uint64_t cmd;
	char *buf, *p;
	int error, ret;

	if (lim == NULL)
		return (dq_reply(q, id, 0, data, len));
	dfl = &lim->dl_block;
	n = dfl->dfl_nioctls;
	xn = dfl->dfl_xfer_nioctls;
	tlen = (n + xn) * sizeof(cmd) + sizeof(*dfl);
	buf = malloc(len + tlen);
	if (buf == NULL)
		return (-1);
	memcpy(buf, data, len);
	rr = (struct dq_resolve_reply *)(void *)buf;
	rr->drr_flags |= DQ_RR_F_LIMITS;
	p = buf + len;
	for (i = 0; i < n; i++, p += sizeof(cmd)) {
		cmd = lim->dl_ioctls[i];
		memcpy(p, &cmd, sizeof(cmd));
	}
	for (i = 0; i < xn; i++, p += sizeof(cmd)) {
		cmd = lim->dl_xfer_ioctls[i];
		memcpy(p, &cmd, sizeof(cmd));
	}
	memcpy(p, dfl, sizeof(*dfl));
	ret = dq_reply(q, id, 0, buf, len + tlen);
	error = errno;
	free(buf);
	errno = error;
	return (ret);
}

int
dq_reply_postop(int q, uint64_t id, const void *data, size_t len,
    const struct dq_postop_attr *pa)
{
	struct dq_reply r;
	char *buf;
	int error, rv;

	if (pa == NULL || len > UINT32_MAX - sizeof(*pa) ||
	    (len != 0 && data == NULL)) {
		errno = EINVAL;
		return (-1);
	}
	buf = malloc(len + sizeof(*pa));
	if (buf == NULL)
		return (-1);
	if (len != 0)
		memcpy(buf, data, len);
	memcpy(buf + len, pa, sizeof(*pa));
	memset(&r, 0, sizeof(r));
	r.dr_version = DQ_API_VERSION;
	r.dr_flags = DQ_REPLY_F_POSTOP;
	r.dr_id = id;
	r.dr_len = (uint32_t)(len + sizeof(*pa));
	r.dr_data = buf;
	rv = ioctl(q, DQ_IOC_REPLY, &r);
	error = errno;
	free(buf);
	errno = error;
	return (rv);
}

void
dq_postop_from_stat(struct dq_postop_attr *pa, const struct stat *sb,
    uint32_t valid)
{

	memset(pa, 0, sizeof(*pa));
	pa->dpa_valid = valid & DQ_PA_VALID;
	pa->dpa_size = (uint64_t)sb->st_size;
	pa->dpa_mtime.tv_sec = sb->st_mtim.tv_sec;
	pa->dpa_mtime.tv_nsec = sb->st_mtim.tv_nsec;
	pa->dpa_ctime.tv_sec = sb->st_ctim.tv_sec;
	pa->dpa_ctime.tv_nsec = sb->st_ctim.tv_nsec;
	pa->dpa_atime.tv_sec = sb->st_atim.tv_sec;
	pa->dpa_atime.tv_nsec = sb->st_atim.tv_nsec;
	pa->dpa_blocks = (uint64_t)sb->st_blocks;
}

int
dq_reply_write(int q, uint64_t id, uint64_t written, uint64_t offset)
{
	struct dq_write_reply wr;

	wr.dwr_written = written;
	wr.dwr_offset = offset;
	return (dq_reply(q, id, 0, &wr, sizeof(wr)));
}

int
dq_reply_fspacectl(int q, uint64_t id, uint64_t offset, uint64_t len)
{
	struct dq_fspacectl_reply sr;

	sr.dscr_offset = offset;
	sr.dscr_len = len;
	return (dq_reply(q, id, 0, &sr, sizeof(sr)));
}

int
dq_reply_lock(int q, uint64_t id, const struct dq_lock_reply *lr)
{

	if (lr == NULL) {
		errno = EINVAL;
		return (-1);
	}
	return (dq_reply(q, id, 0, lr, sizeof(*lr)));
}

int
dq_reply_ioctl(int q, uint64_t id, int error, const void *out, size_t len)
{

	return (dq_reply(q, id, error, out, len));
}

/*
 * The largest record a queue can post is a header, a WRITE body and
 * kern.dq.max_io data bytes; the dispatch buffer is sized once from the
 * sysctl so a single read never answers ENOBUFS.  dq_open() fills the cache
 * first, before any cap_enter(2) (kern.dq.max_io is CTLFLAG_CAPRD as well).
 */
static size_t
dq_dispatch_bufsize(void)
{
	static size_t size;
	u_int max_io;
	size_t len;

	if (size != 0)
		return (size);
	len = sizeof(max_io);
	if (sysctlbyname("kern.dq.max_io", &max_io, &len, NULL, 0) != 0)
		max_io = 131072;
	size = sizeof(struct dq_event) + sizeof(struct dq_write_body) +
	    roundup2((size_t)max_io, 8);
	return (size);
}

/*
 * The records read with the batch after the one the handler stopped on
 * were taken off the queue and no other read sees them: each that has a
 * waiter (an id) is answered EIO now, so its requester fails at once
 * instead of at its deadline (a lock, which has none, would wait for a
 * signal).  Records without an id (CLOSE, INTERRUPT, UNLOCK_ALL) are
 * left: the queue's close or a later UNLOCK_ALL settles their state.  An
 * answer that finds its event gone (ESRCH) is not an error.
 */
static void
dq_dispatch_fail_rest(int q, const char *buf, size_t got,
    const struct dq_event *stop)
{
	const struct dq_event *ev;
	int error;

	error = errno;
	for (ev = dq_event_next(buf, got, stop); ev != NULL;
	    ev = dq_event_next(buf, got, ev)) {
		if (ev->de_id == 0 || (ev->de_flags & DQ_EVENT_F_OBSERVED) != 0)
			continue;
		if (ev->de_op == DQ_OP_RESOLVE)
			(void)dq_reply_resolve_errno(q, ev->de_id, EIO);
		else
			(void)dq_reply(q, ev->de_id, EIO, NULL, 0);
	}
	errno = error;
}

int
dq_dispatch(int q, dq_handler_t handler, void *arg)
{
	const struct dq_event *ev;
	const void *body;
	char *buf;
	size_t bodylen, size;
	ssize_t got;
	int error, n;

	size = dq_dispatch_bufsize();
	buf = malloc(size);
	if (buf == NULL)
		return (-1);
	if (dq_read_events(q, buf, size, &got) != 0) {
		error = errno;
		free(buf);
		errno = error;
		return (-1);
	}
	n = 0;
	for (ev = dq_event_first(buf, (size_t)got); ev != NULL;
	    ev = dq_event_next(buf, (size_t)got, ev)) {
		body = dq_event_body(ev, &bodylen);
		n++;
		if (handler(q, ev, body, bodylen, arg) != 0) {
			dq_dispatch_fail_rest(q, buf, (size_t)got, ev);
			break;
		}
	}
	free(buf);
	return (n);
}

/*
 * The dq.observe service
 */

int
dq_observe_connect(void)
{
	int dev, error, svc;

	dev = open(DQ_MAC_CAPABILITY_DEVICE, O_RDWR | O_CLOEXEC);
	if (dev == -1)
		return (-1);
	svc = capability_service_connect(dev, DQ_OBSERVE_SERVICE);
	error = errno;
	(void)close(dev);
	errno = error;
	return (svc);
}

/*
 * A list reply is a header followed by whole entries; anything else from
 * the service is EPROTO.  The reply capacity is passed through because the
 * kernel fills as many entries as fit.
 */
static int
dq_observe_list(int svc, uint32_t op, uint64_t queue, uint64_t first,
    void *entries, size_t entrysize, size_t nbuf, size_t *count,
    uint64_t *total)
{
	struct dqo_request req;
	struct dqo_reply_hdr *hdr;
	char *reply;
	size_t capacity, nfds, replylen;
	int error;

	if (nbuf != 0 && entries == NULL) {
		errno = EINVAL;
		return (-1);
	}
	capacity = sizeof(*hdr) + nbuf * entrysize;
	reply = calloc(1, capacity);
	if (reply == NULL)
		return (-1);
	memset(&req, 0, sizeof(req));
	req.dr_version = DQ_OBSERVE_VERSION;
	req.dr_op = op;
	req.dr_queue = queue;
	req.dr_first = first;
	replylen = capacity;
	nfds = 0;
	if (capability_kernel_call(svc, &req, sizeof(req), NULL, 0, reply,
	    &replylen, NULL, &nfds) != 0) {
		error = errno;
		free(reply);
		errno = error;
		return (-1);
	}
	hdr = (struct dqo_reply_hdr *)(void *)reply;
	if (replylen < sizeof(*hdr) || hdr->dh_version != DQ_OBSERVE_VERSION ||
	    hdr->dh_count > nbuf ||
	    replylen != sizeof(*hdr) + (size_t)hdr->dh_count * entrysize) {
		free(reply);
		errno = EPROTO;
		return (-1);
	}
	if (hdr->dh_count != 0)
		memcpy(entries, hdr + 1, (size_t)hdr->dh_count * entrysize);
	if (count != NULL)
		*count = hdr->dh_count;
	if (total != NULL)
		*total = hdr->dh_total;
	free(reply);
	return (0);
}

int
dq_observe_list_queues(int svc, uint64_t first, struct dqo_queue_info *buf,
    size_t nbuf, size_t *count, uint64_t *total)
{

	return (dq_observe_list(svc, DQO_OP_LIST_QUEUES, 0, first, buf,
	    sizeof(*buf), nbuf, count, total));
}

int
dq_observe_list_objects(int svc, uint64_t queue, uint64_t first,
    struct dqo_object_info *buf, size_t nbuf, size_t *count, uint64_t *total)
{

	return (dq_observe_list(svc, DQO_OP_LIST_OBJECTS, queue, first, buf,
	    sizeof(*buf), nbuf, count, total));
}

int
dq_observe_subscribe(int svc, uint64_t queue)
{
	struct dqo_request req;
	struct dqo_subscribe_reply rep;

	memset(&req, 0, sizeof(req));
	req.dr_version = DQ_OBSERVE_VERSION;
	req.dr_op = DQO_OP_SUBSCRIBE;
	req.dr_queue = queue;
	/*
	 * The service installs the observer in the caller itself, rights-
	 * limited and locked like an ioctl-minted one (a framework reply fd
	 * would carry full rights), and names it in the reply body.
	 */
	memset(&rep, 0, sizeof(rep));
	if (capability_service_call(svc, &req, sizeof(req), &rep,
	    sizeof(rep)) != 0)
		return (-1);
	if (rep.sr_hdr.dh_version != DQ_OBSERVE_VERSION || rep.sr_fd < 0) {
		errno = EPROTO;
		return (-1);
	}
	return (rep.sr_fd);
}

/*
 * Resolution (stage 1c)
 */

int
dq_attach(int q, int procfd)
{

	return (dq_attach_starts(q, procfd, -1, -1));
}

/*
 * ATTACH with served starts (D169, 1c-iii-c): rootfd and cwdfd are -1 or
 * served directories of q the caller holds; the attachment shares their
 * struct file (closing the caller's descriptor keeps the start alive).
 */
int
dq_attach_starts(int q, int procfd, int rootfd, int cwdfd)
{

	return (dq_attach_starts_flags(q, procfd, rootfd, cwdfd, 0));
}

int
dq_attach_starts_flags(int q, int procfd, int rootfd, int cwdfd,
    uint32_t flags)
{
	struct dq_attach_args args;

	memset(&args, 0, sizeof(args));
	args.da_version = DQ_API_VERSION;
	args.da_procfd = procfd;
	args.da_rootfd = rootfd;
	args.da_cwdfd = cwdfd;
	args.da_flags = flags;
	return (ioctl(q, DQ_IOC_ATTACH, &args));
}

/*
 * The exec guard.
 */
int
dq_execguard_bind(int q, uint32_t flags)
{
	struct dq_execguard_bind b;

	memset(&b, 0, sizeof(b));
	b.dgb_version = DQ_API_VERSION;
	b.dgb_flags = flags;
	return (ioctl(q, DQ_IOC_EXECGUARD_BIND, &b));
}

int
dq_execguard_arm(int q)
{

	return (ioctl(q, DQ_IOC_EXECGUARD_ARM));
}

int
dq_execguard_watch(int q, const struct dq_execguard_watch *w)
{

	return (ioctl(q, DQ_IOC_EXECGUARD_WATCH, w));
}

int
dq_exec_attach_token(int q, int *fdp, uint64_t *idp, uint64_t *ownerp)
{
	struct dq_attach_token t;

	if (fdp == NULL) {
		errno = EINVAL;
		return (-1);
	}
	memset(&t, 0, sizeof(t));
	t.dat_version = DQ_API_VERSION;
	t.dat_fd = -1;
	if (ioctl(q, DQ_IOC_EXEC_ATTACH_TOKEN, &t) != 0)
		return (-1);
	*fdp = t.dat_fd;
	if (idp != NULL)
		*idp = t.dat_token_id;
	if (ownerp != NULL)
		*ownerp = t.dat_owner_token;
	return (0);
}

int
dq_exec_token_info(int q, int fd, struct dq_attach_token_info *ti)
{

	if (ti == NULL) {
		errno = EINVAL;
		return (-1);
	}
	memset(ti, 0, sizeof(*ti));
	ti->dti_fd = fd;
	return (ioctl(q, DQ_IOC_EXEC_TOKEN_INFO, ti));
}

/*
 * An EXEC_DECIDE record: the body, then eight strings whose lengths the
 * body gives, each followed by its NUL, then the argv and environment
 * bytes; everything inside the record.
 */
int
dq_event_exec(const struct dq_event *ev, const struct dq_exec_event **bodyp,
    struct dq_exec_strings *sp)
{
	const struct dq_exec_event *de;
	const char *s, *outs[8];
	size_t bodylen, lens[8], need;
	int i;

	if (dq_event_fixed(ev, DQ_OP_EXEC_DECIDE, sizeof(*de),
	    (const void **)&de) != 0)
		return (-1);
	if (de->dxe_version != DQ_EXEC_EVENT_VERSION) {
		errno = EINVAL;
		return (-1);
	}
	bodylen = ev->de_size - sizeof(*ev);
	lens[0] = de->dxe_named_len;
	lens[1] = de->dxe_exec_len;
	lens[2] = de->dxe_image_global_len;
	lens[3] = de->dxe_named_global_len;
	lens[4] = de->dxe_cwd_global_len;
	lens[5] = de->dxe_root_global_len;
	lens[6] = de->dxe_jailname_len;
	lens[7] = de->dxe_interp_len;
	need = sizeof(*de);
	for (i = 0; i < 8; i++) {
		if (lens[i] >= bodylen) {	/* also keeps the sum small */
			errno = EINVAL;
			return (-1);
		}
		need += lens[i] + 1;
	}
	if (de->dxe_argv_len >= bodylen || de->dxe_env_len >= bodylen ||
	    need + de->dxe_argv_len + de->dxe_env_len > bodylen) {
		errno = EINVAL;
		return (-1);
	}
	s = (const char *)(const void *)(de + 1);
	for (i = 0; i < 8; i++) {
		if (s[lens[i]] != '\0' || strnlen(s, lens[i]) != lens[i]) {
			errno = EINVAL;
			return (-1);
		}
		outs[i] = s;
		s += lens[i] + 1;
	}
	if (sp != NULL) {
		sp->named = outs[0];
		sp->exec = outs[1];
		sp->image_global = outs[2];
		sp->named_global = outs[3];
		sp->cwd_global = outs[4];
		sp->root_global = outs[5];
		sp->jailname = outs[6];
		sp->interp = outs[7];
		sp->argv = s;
		sp->argv_len = de->dxe_argv_len;
		sp->env = s + de->dxe_argv_len;
		sp->env_len = de->dxe_env_len;
	}
	if (bodyp != NULL)
		*bodyp = de;
	return (0);
}

int
dq_event_exec_result(const struct dq_event *ev,
    const struct dq_exec_result **resultp)
{

	return (dq_event_fixed(ev, DQ_OP_EXEC_RESULT,
	    sizeof(struct dq_exec_result), (const void **)resultp));
}

void
dq_exec_answer_init(struct dq_exec_answer *a, uint32_t verdict)
{

	memset(a, 0, sizeof(*a));
	a->dxa_verdict = verdict;
	a->dxa_rootfd = -1;
	a->dxa_cwdfd = -1;
	a->dxa_bootfd = -1;
	a->dxa_tokenfd = -1;
}

int
dq_reply_exec(int q, uint64_t id, const struct dq_exec_answer *a)
{

	if (a == NULL) {
		errno = EINVAL;
		return (-1);
	}
	return (dq_reply(q, id, 0, a, sizeof(*a)));
}

int
dq_exec_fd(int q, uint64_t event, uint32_t which, int tokenfd, int *fdp)
{
	struct dq_exec_fd xf;

	if (fdp == NULL) {
		errno = EINVAL;
		return (-1);
	}
	memset(&xf, 0, sizeof(xf));
	xf.dxf_event = event;
	xf.dxf_which = which;
	xf.dxf_tokenfd = tokenfd;
	xf.dxf_fd = -1;
	if (ioctl(q, DQ_IOC_EXEC_FD, &xf) != 0)
		return (-1);
	*fdp = xf.dxf_fd;
	return (0);
}

int
dq_exec_offer_check(int q, uint64_t event, int tokenfd, uint32_t *resultp)
{
	struct dq_exec_offer_check oc;

	if (resultp == NULL) {
		errno = EINVAL;
		return (-1);
	}
	memset(&oc, 0, sizeof(oc));
	oc.doc_event = event;
	oc.doc_tokenfd = tokenfd;
	if (ioctl(q, DQ_IOC_EXEC_OFFER_CHECK, &oc) != 0)
		return (-1);
	*resultp = oc.doc_result;
	return (0);
}

/*
 * Standing rules.  The path is copied with its length; the kernel checks
 * the rest (dq(4)).
 */
int
dq_standing_add_defaults(int q, int rootfd,
    uint64_t ids[DQ_STANDING_DEFAULTS], uint32_t *setp)
{
	static const char *const folders[DQ_STANDING_DEFAULTS] = {
		DQ_STANDING_SB_SYSTEM, DQ_STANDING_SB_APPS,
	};
	uint64_t got[DQ_STANDING_DEFAULTS];
	uint32_t flags, ops, set;
	int i, j, save;

	set = DQ_STANDING_DEFAULTS_FULL;
	flags = DQ_STANDING_F_SUBTREE | DQ_STANDING_F_WRITES;
	ops = DQ_STANDING_OPS_INSTALL_WRITE;
	for (i = 0; i < DQ_STANDING_DEFAULTS; i++) {
		if (dq_standing_add(q, rootfd, folders[i], flags, ops,
		    DQ_STANDING_ERRNO, EACCES, &got[i]) == 0)
			continue;
		/*
		 * The add checks the rule before its root (dq(4)): EINVAL
		 * at the first add is a kernel without the write-only rules
		 * or the two-path operations.  Install FK2's set instead.
		 */
		if (i == 0 && errno == EINVAL &&
		    set == DQ_STANDING_DEFAULTS_FULL) {
			set = DQ_STANDING_DEFAULTS_FK2;
			flags = DQ_STANDING_F_SUBTREE;
			ops = DQ_STANDING_OPS_INSTALL_WRITE_FK2;
			i = -1;
			continue;
		}
		save = errno;
		for (j = 0; j < i; j++)
			(void)dq_standing_del(q, got[j]);
		errno = save;
		return (-1);
	}
	if (ids != NULL)
		memcpy(ids, got, sizeof(got));
	if (setp != NULL)
		*setp = set;
	return (0);
}

int
dq_standing_add(int q, int rootfd, const char *path, uint32_t flags,
    uint32_t ops, uint32_t action, int error, uint64_t *idp)
{

	return (dq_standing_add_limits(q, rootfd, path, flags, ops, action,
	    error, NULL, idp));
}

/*
 * A standing rule; with lim, a PASS rule for opens whose answer block is
 * lim's (DQ_STANDING_F_LIMITS): the two ioctl lists share dqs_ioctls.
 */
int
dq_standing_add_limits(int q, int rootfd, const char *path, uint32_t flags,
    uint32_t ops, uint32_t action, int error, const struct dq_limits *lim,
    uint64_t *idp)
{
	struct dq_standing_rule r;
	struct dq_standing_rule_v1 v1;
	size_t i, len, n, xn;

	if (path == NULL) {
		errno = EINVAL;
		return (-1);
	}
	len = strlen(path);
	if (len >= DQ_PATH_MAX) {
		errno = ENAMETOOLONG;
		return (-1);
	}
	memset(&r, 0, sizeof(r));
	if (lim != NULL) {
		n = lim->dl_block.dfl_nioctls;
		xn = lim->dl_block.dfl_xfer_nioctls;
		if (n + xn > nitems(r.dqs_ioctls)) {
			errno = EINVAL;
			return (-1);
		}
		flags |= DQ_STANDING_F_LIMITS;
		r.dqs_limits = lim->dl_block;
		for (i = 0; i < n; i++)
			r.dqs_ioctls[i] = lim->dl_ioctls[i];
		for (i = 0; i < xn; i++)
			r.dqs_ioctls[n + i] = lim->dl_xfer_ioctls[i];
	}
	r.dqs_version = DQ_API_VERSION;
	r.dqs_flags = flags;
	r.dqs_ops = ops;
	r.dqs_action = action;
	r.dqs_errno = error;
	r.dqs_rootfd = rootfd;
	r.dqs_pathlen = (uint32_t)len;
	memcpy(r.dqs_path, path, len);
	/*
	 * A rule without a block goes in the layout that has none
	 * (DQ_IOC_STANDING_ADD_V1, its leading part), which every kernel
	 * with standing rules takes.
	 */
	if (lim == NULL) {
		_Static_assert(sizeof(v1) == __offsetof(struct dq_standing_rule,
		    dqs_limits), "the rev 1 layout leads the rule");
		memcpy(&v1, &r, sizeof(v1));
		if (ioctl(q, DQ_IOC_STANDING_ADD_V1, &v1) == -1)
			return (-1);
		r.dqs_id = v1.dqs_id;
	} else if (ioctl(q, DQ_IOC_STANDING_ADD, &r) == -1)
		return (-1);
	if (idp != NULL)
		*idp = r.dqs_id;
	return (0);
}

int
dq_standing_del(int q, uint64_t id)
{

	return (ioctl(q, DQ_IOC_STANDING_DEL, &id));
}

int
dq_standing_flush(int q)
{

	return (ioctl(q, DQ_IOC_STANDING_FLUSH));
}

/*
 * A RESOLVE body is the fixed part, then four NUL-terminated strings
 * whose lengths (without the NUL) the fixed part gives; the record is
 * padded to 8.  Every string must end inside the record at its stated
 * length.
 */
int
dq_event_resolve(const struct dq_event *ev, const struct dq_resolve_body **body,
    const char **path, const char **path2, const char **startpath,
    const char **startpath2)
{
	const struct dq_resolve_body *rb;
	const char *s;
	size_t bodylen, need, lens[5];
	const char **outs[5];
	int i;

	if (dq_event_fixed(ev, DQ_OP_RESOLVE, sizeof(*rb),
	    (const void **)&rb) != 0)
		return (-1);
	bodylen = ev->de_size - sizeof(*ev);
	lens[0] = rb->drs_pathlen;
	lens[1] = rb->drs_path2len;
	lens[2] = rb->drs_startpathlen;
	lens[3] = rb->drs_startpath2len;
	lens[4] = rb->drs_rootpathlen;
	need = sizeof(*rb);
	for (i = 0; i < 5; i++) {
		if (lens[i] >= bodylen) {	/* also keeps the sum small */
			errno = EINVAL;
			return (-1);
		}
		need += lens[i] + 1;
	}
	if (need > bodylen) {
		errno = EINVAL;
		return (-1);
	}
	outs[0] = path;
	outs[1] = path2;
	outs[2] = startpath;
	outs[3] = startpath2;
	outs[4] = NULL;
	s = (const char *)(const void *)(rb + 1);
	for (i = 0; i < 5; i++) {
		if (s[lens[i]] != '\0' || strnlen(s, lens[i]) != lens[i]) {
			errno = EINVAL;
			return (-1);
		}
		if (outs[i] != NULL)
			*outs[i] = s;
		s += lens[i] + 1;
	}
	if (body != NULL)
		*body = rb;
	return (0);
}

/*
 * The process's served root (1c-iii-c): its object (0 when the root is
 * real) and its presented path, the fifth string.
 */
int
dq_event_resolve_root(const struct dq_event *ev,
    const struct dq_resolve_body **body, uint64_t *rootp,
    const char **rootpathp)
{
	const struct dq_resolve_body *rb;
	const char *sp2;

	if (dq_event_resolve(ev, &rb, NULL, NULL, NULL, &sp2) != 0)
		return (-1);
	if (body != NULL)
		*body = rb;
	*rootp = rb->drs_root;
	*rootpathp = sp2 + rb->drs_startpath2len + 1;
	return (0);
}

int
dq_reply_resolve_pass(int q, uint64_t id)
{

	return (dq_reply_resolve_pass_limits(q, id, NULL));
}

int
dq_reply_resolve_pass_limits(int q, uint64_t id, const struct dq_limits *lim)
{
	struct dq_resolve_reply rr;

	memset(&rr, 0, sizeof(rr));
	rr.drr_kind = DQ_RESOLVE_PASS;
	return (dq_reply_lim(q, id, &rr, sizeof(rr), lim));
}

int
dq_reply_resolve_errno(int q, uint64_t id, int error)
{

	if (error <= 0) {
		errno = EINVAL;
		return (-1);
	}
	return (dq_reply(q, id, error, NULL, 0));
}

int
dq_reply_resolve_swap(int q, uint64_t id, int fd, uint32_t flags)
{

	return (dq_reply_resolve_swap_limits(q, id, fd, flags, NULL));
}

int
dq_reply_resolve_swap_limits(int q, uint64_t id, int fd, uint32_t flags,
    const struct dq_limits *lim)
{
	struct {
		struct dq_resolve_reply	rr;
		struct dq_resolve_swap	rw;
	} r;
	int ret;

	memset(&r, 0, sizeof(r));
	r.rr.drr_kind = DQ_RESOLVE_SWAP;
	r.rw.drw_fd = fd;
	r.rw.drw_flags = flags;
	ret = dq_reply_lim(q, id, &r, sizeof(r), lim);
	if (ret == -1 && errno == EBUSY)
		ret = dq_reply_lim(q, id, &r, sizeof(r), lim);
	return (ret);
}

int
dq_resolve_accepts(const struct dq_resolve_body *rb, uint32_t kind)
{

	return (kind < 32 && (rb->drs_accept & DQ_RACCEPT(kind)) != 0);
}

/* The event's own set and context rules, as the kernel checks them. */
int
dq_resolve_errno_allowed_ev(const struct dq_resolve_body *rb, int error)
{

	/* The controller knows its starts' kinds; this is the upper bound. */
	return (dq_errset_event_allows(rb->drs_op, rb->drs_errset,
	    rb->drs_mode, rb->drs_rflags, 1, error));
}

/* The same when the lookup's start is presented on fstypename. */
int
dq_resolve_errno_allowed_ev_fs(const struct dq_resolve_body *rb,
    const char *fstypename, int error)
{

	return (dq_errset_event_allows_fs(rb->drs_op, rb->drs_errset,
	    rb->drs_mode, rb->drs_rflags, 1, dq_errset_fs_class(fstypename),
	    error));
}

int
dq_event_resolve_ext(const struct dq_event *ev,
    const struct dq_resolve_body **body, const char **path,
    const char **path2, const char **startpath, const char **startpath2,
    const struct dq_setattr_body **setattr)
{
	const struct dq_resolve_body *rb;
	size_t bodylen, off;

	if (dq_event_resolve(ev, &rb, path, path2, startpath,
	    startpath2) != 0)
		return (-1);
	if (body != NULL)
		*body = rb;
	if (setattr == NULL)
		return (0);
	*setattr = NULL;
	if (rb->drs_op != DQ_ROP_SETATTR && rb->drs_op != DQ_ROP_TRUNCATE)
		return (0);
	bodylen = ev->de_size - sizeof(*ev);
	off = sizeof(*rb) + rb->drs_pathlen + 1 + rb->drs_path2len + 1 +
	    rb->drs_startpathlen + 1 + rb->drs_startpath2len + 1 +
	    rb->drs_rootpathlen + 1;
	off = (off + 7) & ~(size_t)7;
	if (off + sizeof(**setattr) > bodylen) {
		errno = EINVAL;
		return (-1);
	}
	*setattr = (const struct dq_setattr_body *)(const void *)
	    ((const char *)rb + off);
	return (0);
}

/*
 * The requester's credential of a RESOLVE (C14, D196): the ids the lookup
 * runs with (the real ones under DQ_RF_REALIDS), the posted supplementary
 * groups and the privileges the kernel evaluated.  The group array is
 * checked to lie after the strings and the SETATTR body, 8-aligned and
 * inside the record; anything else is EINVAL.
 */
int
dq_event_cred(const struct dq_event *ev, struct dq_cred *cred)
{
	const struct dq_resolve_body *rb;
	size_t bodylen, min;

	if (dq_event_resolve(ev, &rb, NULL, NULL, NULL, NULL) != 0)
		return (-1);
	bodylen = ev->de_size - sizeof(*ev);
	min = sizeof(*rb) + rb->drs_pathlen + 1 + rb->drs_path2len + 1 +
	    rb->drs_startpathlen + 1 + rb->drs_startpath2len + 1 +
	    rb->drs_rootpathlen + 1;
	min = (min + 7) & ~(size_t)7;
	if (rb->drs_op == DQ_ROP_SETATTR || rb->drs_op == DQ_ROP_TRUNCATE)
		min += sizeof(struct dq_setattr_body);
	if (rb->drs_ngroups > DQ_NGROUPS_MAX || (rb->drs_ngroups == 0 &&
	    rb->drs_groupoff != 0) || (rb->drs_ngroups != 0 &&
	    ((rb->drs_groupoff & 7) != 0 || rb->drs_groupoff < min ||
	    rb->drs_groupoff > bodylen ||
	    (bodylen - rb->drs_groupoff) / sizeof(uint32_t) <
	    rb->drs_ngroups))) {
		errno = EINVAL;
		return (-1);
	}
	memset(cred, 0, sizeof(*cred));
	if ((rb->drs_rflags & DQ_RF_REALIDS) != 0) {
		cred->dcr_uid = (uid_t)ev->de_caller.dc_uid;
		cred->dcr_gid = (gid_t)ev->de_caller.dc_gid;
	} else {
		cred->dcr_uid = (uid_t)ev->de_caller.dc_euid;
		cred->dcr_gid = (gid_t)ev->de_caller.dc_egid;
	}
	cred->dcr_ngroups = rb->drs_ngroups;
	cred->dcr_groups = rb->drs_ngroups == 0 ? NULL :
	    (const uint32_t *)(const void *)((const char *)rb +
	    rb->drs_groupoff);
	cred->dcr_priv = rb->drs_priv;
	cred->dcr_truncated = (rb->drs_rflags & DQ_RF_GROUPS_TRUNC) != 0;
	return (0);
}

/* Is gid the credential's group (effective or supplementary)? */
int
dq_cred_groupmember(const struct dq_cred *cred, gid_t gid)
{
	uint32_t i;

	if (gid == cred->dcr_gid)
		return (1);
	for (i = 0; i < cred->dcr_ngroups; i++)
		if ((gid_t)cred->dcr_groups[i] == gid)
			return (1);
	return (0);
}

/*
 * vaccess(9) for a controller (C14, D196): the owner's class for the
 * owner, else the group's for a member, else the others'; what the class
 * does not grant is granted by the privilege bits the kernel evaluated
 * (DQ_SAPRIV_LOOKUP for a directory's search, EXEC for a file with an x
 * bit, READ, WRITE, ADMIN).  Mode bits only: ACLs are not evaluated.
 *
 * With DQ_RF_GROUPS_TRUNC, a requester that is not the owner and whose
 * posted groups do not hold the file's group might be a member through a
 * group not posted.  When the group's class and the others' class decide
 * this request differently, membership matters and is unknown: only what
 * both classes grant counts, the privileges may grant the rest, and
 * otherwise the answer is a refusal (never the others' class, which can
 * grant what a member is denied), and *flagsp gets
 * DQ_ACCESS_F_GROUPS_UNKNOWN.
 *
 * Returns 0, EACCES, or EPERM when DQ_ACCESS_ADMIN was asked for.
 */
int
dq_access(const struct dq_cred *cred, const struct stat *st, int mode,
    int *flagsp)
{
	int dac, priv, want, gbits, obits;
	bool unknown;

	if (flagsp != NULL)
		*flagsp = 0;
	want = mode & (R_OK | W_OK | X_OK | DQ_ACCESS_ADMIN);
	dac = 0;
	unknown = false;
	if (cred->dcr_uid == st->st_uid) {
		dac |= DQ_ACCESS_ADMIN;
		if ((st->st_mode & S_IRUSR) != 0)
			dac |= R_OK;
		if ((st->st_mode & S_IWUSR) != 0)
			dac |= W_OK;
		if ((st->st_mode & S_IXUSR) != 0)
			dac |= X_OK;
	} else {
		gbits = ((st->st_mode & S_IRGRP) != 0 ? R_OK : 0) |
		    ((st->st_mode & S_IWGRP) != 0 ? W_OK : 0) |
		    ((st->st_mode & S_IXGRP) != 0 ? X_OK : 0);
		obits = ((st->st_mode & S_IROTH) != 0 ? R_OK : 0) |
		    ((st->st_mode & S_IWOTH) != 0 ? W_OK : 0) |
		    ((st->st_mode & S_IXOTH) != 0 ? X_OK : 0);
		if (dq_cred_groupmember(cred, st->st_gid))
			dac = gbits;
		else if (cred->dcr_truncated && (gbits & want) !=
		    (obits & want)) {
			/*
			 * Membership unknown: only what both classes grant
			 * is granted; the privileges may grant the rest
			 * (review 1 L3), else a refusal, never "other".
			 */
			dac = gbits & obits;
			unknown = true;
		} else
			dac = obits;
	}
	if ((want & dac) == want)
		return (0);
	priv = 0;
	if ((want & X_OK) != 0 && (dac & X_OK) == 0) {
		if (S_ISDIR(st->st_mode)) {
			if ((cred->dcr_priv & DQ_SAPRIV_LOOKUP) != 0)
				priv |= X_OK;
		} else if ((st->st_mode & (S_IXUSR | S_IXGRP | S_IXOTH)) != 0 &&
		    (cred->dcr_priv & DQ_SAPRIV_EXEC) != 0)
			priv |= X_OK;
	}
	if ((want & R_OK) != 0 && (dac & R_OK) == 0 &&
	    (cred->dcr_priv & DQ_SAPRIV_READ) != 0)
		priv |= R_OK;
	if ((want & W_OK) != 0 && (dac & W_OK) == 0 &&
	    (cred->dcr_priv & DQ_SAPRIV_WRITE) != 0)
		priv |= W_OK;
	if ((want & DQ_ACCESS_ADMIN) != 0 && (dac & DQ_ACCESS_ADMIN) == 0 &&
	    (cred->dcr_priv & DQ_SAPRIV_ADMIN) != 0)
		priv |= DQ_ACCESS_ADMIN;
	if ((want & (dac | priv)) == want)
		return (0);
	if (unknown && flagsp != NULL)
		*flagsp |= DQ_ACCESS_F_GROUPS_UNKNOWN;
	return ((want & DQ_ACCESS_ADMIN) != 0 ? EPERM : EACCES);
}

int
dq_reply_resolve_fd(int q, uint64_t id, uint32_t kind, uint32_t flags,
    const struct dq_ident_file *ident, const struct dq_policy *pol,
    uint64_t *objectp, int32_t *reasonp)
{

	return (dq_reply_resolve_fd_limits(q, id, kind, flags, ident, pol,
	    objectp, reasonp, NULL));
}

int
dq_reply_resolve_fd_limits(int q, uint64_t id, uint32_t kind, uint32_t flags,
    const struct dq_ident_file *ident, const struct dq_policy *pol,
    uint64_t *objectp, int32_t *reasonp, const struct dq_limits *lim)
{
	struct {
		struct dq_resolve_reply	rr;
		struct dq_resolve_mint	rm;
	} *r;
	int error, ret;

	if (ident == NULL || pol == NULL || objectp == NULL) {
		errno = EINVAL;
		return (-1);
	}
	r = calloc(1, sizeof(*r));
	if (r == NULL)
		return (-1);
	r->rr.drr_kind = DQ_RESOLVE_FD;
	r->rm.drm_kind = kind;
	r->rm.drm_flags = flags;
	r->rm.drm_ident = *ident;
	r->rm.drm_policy = *pol;
	r->rm.drm_objectp = objectp;
	r->rm.drm_reasonp = reasonp;
	ret = dq_reply_lim(q, id, r, sizeof(*r), lim);
	error = errno;
	free(r);
	errno = error;
	return (ret);
}

int
dq_reply_resolve_attr(int q, uint64_t id, const struct dq_ident_file *ident)
{
	struct {
		struct dq_resolve_reply	rr;
		struct dq_resolve_attr	ra;
	} *r;
	int error, ret;

	r = calloc(1, sizeof(*r));
	if (r == NULL)
		return (-1);
	r->rr.drr_kind = DQ_RESOLVE_ATTR;
	r->ra.dra_ident = *ident;
	ret = dq_reply(q, id, 0, r, sizeof(*r));
	error = errno;
	free(r);
	errno = error;
	return (ret);
}

int
dq_reply_resolve_link(int q, uint64_t id, const struct dq_ident_file *ident,
    const char *target)
{
	struct dq_resolve_reply *rr;
	struct dq_resolve_attr *ra;
	struct dq_resolve_target *rt;
	size_t len, tlen;
	char *buf;
	int error, ret;

	/* A symlink's target may be empty, as symlink(2) allows. */
	tlen = strlen(target);
	if (tlen >= DQ_PATH_MAX) {
		errno = EINVAL;
		return (-1);
	}
	len = sizeof(*rr) + sizeof(*ra) + ((sizeof(*rt) + tlen + 1 + 7) &
	    ~(size_t)7);
	buf = calloc(1, len);
	if (buf == NULL)
		return (-1);
	rr = (struct dq_resolve_reply *)(void *)buf;
	ra = (struct dq_resolve_attr *)(void *)(rr + 1);
	rt = (struct dq_resolve_target *)(void *)(ra + 1);
	rr->drr_kind = DQ_RESOLVE_LINK;
	ra->dra_ident = *ident;
	rt->drt_len = (uint32_t)tlen;
	memcpy(rt->drt_target, target, tlen);
	ret = dq_reply(q, id, 0, buf, len);
	error = errno;
	free(buf);
	errno = error;
	return (ret);
}

int
dq_reply_resolve_ok(int q, uint64_t id)
{
	struct dq_resolve_reply rr;

	memset(&rr, 0, sizeof(rr));
	rr.drr_kind = DQ_RESOLVE_OK;
	return (dq_reply(q, id, 0, &rr, sizeof(rr)));
}

/*
 * Served directories and symbolic links, REAL answers (stage 1c-iii-b).
 */

/*
 * A directory's or a symbolic link's policy (D168): nothing is written,
 * executed or mapped shared, no data cache, no ioctl; locks are events;
 * every right.
 */
void
dq_policy_default_dir(struct dq_policy *pol)
{

	dq_policy_default(pol);
}

int
dq_mint_dir(int q, const struct dq_ident_file *ident,
    const struct dq_policy *pol, uint64_t *object, int *fd, int *reason)
{
	struct dq_mint_args *args;
	int error, rv;

	args = calloc(1, sizeof(*args));
	if (args == NULL)
		return (-1);
	args->dm_version = DQ_API_VERSION;
	args->dm_kind = DQ_KIND_DIR;
	args->dm_ident = *ident;
	args->dm_policy = *pol;
	args->dm_reasonp = reason;
	if (reason != NULL)
		*reason = DQ_REASON_NONE;
	rv = ioctl(q, DQ_IOC_MINT, args);
	error = errno;
	if (rv == 0) {
		*object = args->dm_object;
		*fd = args->dm_fd;
	}
	free(args);
	errno = error;
	return (rv);
}

/*
 * The identity of name relative to dirfd without following a final
 * symbolic link, presented as presented; pathconf from an O_PATH |
 * O_NOFOLLOW open, which answers for the link itself as lpathconf(2)
 * does.
 */
int
dq_ident_from_lstat(struct dq_ident_file *ident, const char *presented,
    int dirfd, const char *name)
{
	struct statfs sfs;
	struct stat st;
	int error, fd, rv;

	fd = openat(dirfd, name, O_PATH | O_NOFOLLOW | O_CLOEXEC);
	if (fd < 0)
		return (-1);
	rv = -1;
	if (fstatat(dirfd, name, &st, AT_SYMLINK_NOFOLLOW) == 0 &&
	    fstatfs(fd, &sfs) == 0)
		rv = dq_ident_from_stat(ident, presented, &st, &sfs, fd);
	error = errno;
	close(fd);
	errno = error;
	return (rv);
}

/* A target payload: drt_len bytes, NUL, zeros to the next 8 bytes. */
static size_t
dq_target_size(size_t tlen)
{

	return ((sizeof(struct dq_resolve_target) + tlen + 1 + 7) &
	    ~(size_t)7);
}

int
dq_reply_resolve_fd_symlink(int q, uint64_t id,
    const struct dq_ident_file *ident, const struct dq_policy *pol,
    const char *target, uint64_t *objectp, int32_t *reasonp)
{
	struct dq_resolve_reply *rr;
	struct dq_resolve_mint *rm;
	struct dq_resolve_target *rt;
	size_t len, tlen;
	char *buf;
	int error, ret;

	if (ident == NULL || pol == NULL || target == NULL || objectp == NULL) {
		errno = EINVAL;
		return (-1);
	}
	/* A symlink's target may be empty, as symlink(2) allows. */
	tlen = strlen(target);
	if (tlen >= DQ_PATH_MAX) {
		errno = EINVAL;
		return (-1);
	}
	len = sizeof(*rr) + sizeof(*rm) + dq_target_size(tlen);
	buf = calloc(1, len);
	if (buf == NULL)
		return (-1);
	rr = (struct dq_resolve_reply *)(void *)buf;
	rm = (struct dq_resolve_mint *)(void *)(rr + 1);
	rt = (struct dq_resolve_target *)(void *)(rm + 1);
	rr->drr_kind = DQ_RESOLVE_FD;
	rm->drm_kind = DQ_KIND_SYMLINK;
	rm->drm_ident = *ident;
	rm->drm_ident.di_size = tlen;
	rm->drm_policy = *pol;
	rm->drm_objectp = objectp;
	rm->drm_reasonp = reasonp;
	rt->drt_len = (uint32_t)tlen;
	memcpy(rt->drt_target, target, tlen);
	ret = dq_reply(q, id, 0, buf, len);
	error = errno;
	free(buf);
	errno = error;
	return (ret);
}

int
dq_reply_resolve_real(int q, uint64_t id, const char *path)
{

	return (dq_reply_resolve_real_limits(q, id, path, NULL));
}

int
dq_reply_resolve_real_limits(int q, uint64_t id, const char *path,
    const struct dq_limits *lim)
{
	struct dq_resolve_reply *rr;
	struct dq_resolve_target *rt;
	size_t len, tlen;
	char *buf;
	int error, ret;

	if (path == NULL || path[0] != '/') {
		errno = EINVAL;
		return (-1);
	}
	tlen = strlen(path);
	if (tlen >= DQ_PATH_MAX) {
		errno = ENAMETOOLONG;
		return (-1);
	}
	len = sizeof(*rr) + dq_target_size(tlen);
	buf = calloc(1, len);
	if (buf == NULL)
		return (-1);
	rr = (struct dq_resolve_reply *)(void *)buf;
	rt = (struct dq_resolve_target *)(void *)(rr + 1);
	rr->drr_kind = DQ_RESOLVE_REAL;
	rt->drt_len = (uint32_t)tlen;
	memcpy(rt->drt_target, path, tlen);
	ret = dq_reply_lim(q, id, buf, len, lim);
	error = errno;
	free(buf);
	errno = error;
	return (ret);
}

/*
 * REALP (K2a): the presented identity, then the real path as REAL's.  The
 * kernel validates both (EINVAL); only the path's shape is checked here.
 */
int
dq_reply_resolve_realp(int q, uint64_t id, const struct dq_ident_file *ident,
    const char *realpath)
{

	return (dq_reply_resolve_realp_limits(q, id, ident, realpath, NULL));
}

int
dq_reply_resolve_realp_limits(int q, uint64_t id,
    const struct dq_ident_file *ident, const char *realpath,
    const struct dq_limits *lim)
{
	struct dq_resolve_reply *rr;
	struct dq_resolve_attr *ra;
	struct dq_resolve_target *rt;
	size_t len, tlen;
	char *buf;
	int error, ret;

	if (ident == NULL || realpath == NULL || realpath[0] != '/') {
		errno = EINVAL;
		return (-1);
	}
	tlen = strlen(realpath);
	if (tlen >= DQ_PATH_MAX) {
		errno = ENAMETOOLONG;
		return (-1);
	}
	len = sizeof(*rr) + sizeof(*ra) + dq_target_size(tlen);
	buf = calloc(1, len);
	if (buf == NULL)
		return (-1);
	rr = (struct dq_resolve_reply *)(void *)buf;
	ra = (struct dq_resolve_attr *)(void *)(rr + 1);
	rt = (struct dq_resolve_target *)(void *)(ra + 1);
	rr->drr_kind = DQ_RESOLVE_REALP;
	ra->dra_ident = *ident;
	rt->drt_len = (uint32_t)tlen;
	memcpy(rt->drt_target, realpath, tlen);
	ret = dq_reply_lim(q, id, buf, len, lim);
	error = errno;
	free(buf);
	errno = error;
	return (ret);
}

int
dq_event_readdir(const struct dq_event *ev,
    const struct dq_readdir_body **body)
{

	return (dq_event_fixed(ev, DQ_OP_READDIR, sizeof(**body),
	    (const void **)body));
}

/*
 * Append one struct dirent record (d_reclen padded to 8) to buf, which
 * holds *lenp bytes of cap; ENOSPC when it does not fit.
 */
int
dq_dirent_add(void *buf, size_t cap, size_t *lenp, uint64_t fileno,
    uint64_t off, uint8_t type, const char *name)
{
	struct dirent *dp;
	size_t namlen, reclen;

	namlen = strlen(name);
	if (namlen == 0 || namlen > MAXNAMLEN || strchr(name, '/') != NULL) {
		errno = EINVAL;
		return (-1);
	}
	reclen = _GENERIC_DIRLEN(namlen);
	if (*lenp > cap || cap - *lenp < reclen) {
		errno = ENOSPC;
		return (-1);
	}
	dp = (struct dirent *)(void *)((char *)buf + *lenp);
	memset(dp, 0, reclen);
	dp->d_fileno = fileno;
	dp->d_off = (off_t)off;
	dp->d_reclen = (uint16_t)reclen;
	dp->d_type = type;
	dp->d_namlen = (uint16_t)namlen;
	memcpy(dp->d_name, name, namlen);
	*lenp += reclen;
	return (0);
}

int
dq_reply_readdir(int q, uint64_t id, uint64_t next, int eof,
    const void *records, size_t len)
{
	struct dq_readdir_reply *rr;
	char *buf;
	int error, ret;

	buf = calloc(1, sizeof(*rr) + len);
	if (buf == NULL)
		return (-1);
	rr = (struct dq_readdir_reply *)(void *)buf;
	rr->drdr_next = next;
	rr->drdr_eof = eof != 0;
	rr->drdr_len = (uint32_t)len;
	if (len != 0)
		memcpy(rr + 1, records, len);
	ret = dq_reply(q, id, 0, buf, sizeof(*rr) + len);
	error = errno;
	free(buf);
	errno = error;
	return (ret);
}

/*
 * Extended attributes and ACLs (ux-9, C20; dq(4)).
 */
int
dq_event_extattr(const struct dq_event *ev,
    const struct dq_extattr_body **body, const char **name,
    const void **value, size_t *valuelen)
{
	const char *n;
	size_t bodylen, off;

	if (dq_event_fixed(ev, DQ_OP_EXTATTR, sizeof(**body),
	    (const void **)body) != 0)
		return (-1);
	bodylen = ev->de_size - sizeof(*ev);
	off = sizeof(**body);
	n = NULL;
	if ((*body)->dxa_op != DQ_XA_LIST) {
		/* The name and its NUL, no inner NUL. */
		if ((*body)->dxa_namelen >= bodylen - off) {
			errno = EINVAL;
			return (-1);
		}
		n = (const char *)dq_event_body(ev, NULL) + off;
		if (n[(*body)->dxa_namelen] != '\0' ||
		    strlen(n) != (*body)->dxa_namelen) {
			errno = EINVAL;
			return (-1);
		}
		off += (*body)->dxa_namelen + 1;
	}
	if (name != NULL)
		*name = n;
	if ((*body)->dxa_op != DQ_XA_SET) {
		if (value != NULL)
			*value = NULL;
		if (valuelen != NULL)
			*valuelen = 0;
		return (0);
	}
	return (dq_event_payload(ev, off, (*body)->dxa_len, value, valuelen));
}

int
dq_event_acl(const struct dq_event *ev, const struct dq_acl_body **body,
    const struct acl **acl)
{
	const void *p;
	size_t len;

	if (dq_event_fixed(ev, DQ_OP_ACL, sizeof(**body),
	    (const void **)body) != 0)
		return (-1);
	if ((*body)->dac_op != DQ_ACL_SET && (*body)->dac_op != DQ_ACL_CHECK) {
		if (acl != NULL)
			*acl = NULL;
		return (0);
	}
	if (dq_event_payload(ev, sizeof(**body), sizeof(struct acl), &p,
	    &len) != 0)
		return (-1);
	if (acl != NULL)
		*acl = p;
	return (0);
}

int
dq_reply_extattr(int q, uint64_t id, uint64_t size, const void *data,
    size_t len)
{
	struct dq_extattr_reply *xr;
	char *buf;
	int error, ret;

	if ((data != NULL && size != len) || (data == NULL && len != 0)) {
		errno = EINVAL;
		return (-1);
	}
	buf = calloc(1, sizeof(*xr) + len);
	if (buf == NULL)
		return (-1);
	xr = (struct dq_extattr_reply *)(void *)buf;
	xr->dxar_size = size;
	if (len != 0)
		memcpy(xr + 1, data, len);
	ret = dq_reply(q, id, 0, buf, sizeof(*xr) + len);
	error = errno;
	free(buf);
	errno = error;
	return (ret);
}

int
dq_reply_acl(int q, uint64_t id, const struct acl *acl)
{

	return (dq_reply(q, id, 0, acl, sizeof(*acl)));
}

/*
 * Served jails (dq(4) "Served jails").
 */
int
dq_jail_bind(int q, int jailfd, int rootfd, uint32_t flags, int *jidp,
    uint64_t *serialp)
{
	struct dq_jail_bind b;

	memset(&b, 0, sizeof(b));
	b.djb_version = DQ_API_VERSION;
	b.djb_flags = flags;
	b.djb_jailfd = jailfd;
	b.djb_rootfd = rootfd;
	if (ioctl(q, DQ_IOC_JAIL_BIND, &b) != 0)
		return (-1);
	if (jidp != NULL)
		*jidp = b.djb_jid;
	if (serialp != NULL)
		*serialp = b.djb_serial;
	return (0);
}

int
dq_event_follow(const struct dq_event *ev, struct dq_follow_record *rec)
{
	struct dq_follow_record r;
	const void *body;
	size_t bodylen;

	if (ev == NULL || rec == NULL || ev->de_op != DQ_OP_FOLLOW ||
	    ev->de_size < sizeof(*ev) + sizeof(*rec)) {
		errno = EINVAL;
		return (-1);
	}
	body = dq_event_body(ev, &bodylen);
	if (bodylen < sizeof(*rec)) {
		errno = EINVAL;
		return (-1);
	}
	/* *rec is written only for a record that is accepted. */
	memcpy(&r, body, sizeof(r));
	if (r.dfr_version != DQ_FOLLOW_VERSION) {
		errno = EINVAL;
		return (-1);
	}
	*rec = r;
	return (0);
}

int
dq_event_jail(const struct dq_event *ev, struct dq_jail_record *rec,
    const char **name)
{
	const char *body, *n;
	size_t bodylen;

	if (ev == NULL || rec == NULL || ev->de_op != DQ_OP_JAIL ||
	    ev->de_size < sizeof(*ev) + sizeof(*rec)) {
		errno = EINVAL;
		return (-1);
	}
	body = dq_event_body(ev, &bodylen);
	memcpy(rec, body, sizeof(*rec));
	n = body + sizeof(*rec);
	if (rec->djr_namelen >= bodylen - sizeof(*rec) ||
	    n[rec->djr_namelen] != '\0') {
		errno = EINVAL;
		return (-1);
	}
	if (name != NULL)
		*name = n;
	return (0);
}
