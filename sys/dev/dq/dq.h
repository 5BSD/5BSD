/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * DescriptorQueue (dq): the installed ABI between the kernel and a
 * controller.
 *
 * A controller opens /dev/dq (one open is one queue), mints descriptors
 * that present an identity of its choosing, reads the operations the
 * kernel turns into events, and answers them.  Everything here is fixed
 * width, native byte order, LP64 only, and additive: a field is never
 * moved or retyped; new fields take pad space or extend a struct behind a
 * larger de_size/dm_version.  See dq(4) and the chapter
 * docs/book/src/capability/descriptor-queue.md.
 */

#ifndef _DEV_DQ_DQ_H_
#define	_DEV_DQ_DQ_H_

#include <sys/types.h>
#include <sys/ioccom.h>
#include <sys/capsicum.h>

#if !defined(__LP64__)
#error "DescriptorQueue is LP64 only"
#endif

/*
 * ufs/ufs/dinode.h defines di_rdev as a macro (di_db[0]); any source that
 * includes it before this header (the NFS server does, through its port
 * headers) would turn struct dq_ident_file's di_rdev into a zero-length
 * array and change the layout.  The identity's field names are ABI, so
 * the macro is suspended for this header instead.
 */
#pragma push_macro("di_rdev")
#undef di_rdev
/* sys/bus.h defines dr_data (struct dq_reply's field name is ABI). */
#pragma push_macro("dr_data")
#undef dr_data

/*
 * The version every ioctl argument carries and every event header
 * reports; the kernel accepts this one only.  2 (D184): the RESOLVE body
 * grew from 96 to 112 bytes and moved its strings (drs_root,
 * drs_rootpathlen, the served root's path), which a version-1 controller
 * would misparse.  The unix-illusion rev 8 2.3 growth to 128 bytes is
 * made in place under the same number: the owner's rule of 2026-11-15,
 * no version bumps of any kind before 5BSD 1.0, ABIs change in place.
 */
#define	DQ_API_VERSION		2

#define	DQ_PATH_MAX		1024	/* presented path, NUL included */
#define	DQ_MNAMELEN		1024	/* == MNAMELEN, sys/mount.h */
#define	DQ_MFSNAMELEN		16	/* == MFSNAMELEN */
#define	DQ_NGROUPS_MAX		1023	/* == NGROUPS_MAX, sys/syslimits.h */

/*
 * Kinds (design 7.3).  Stage 1a serves DQ_KIND_FILE; stage 1c-iii-b adds
 * DQ_KIND_DIR (MINT and RESOLVE FD) and DQ_KIND_SYMLINK (RESOLVE FD only,
 * O_PATH | O_NOFOLLOW opens); the others are reserved numbers so the ABI
 * does not move when they arrive.
 */
enum dq_kind {
	DQ_KIND_FILE = 1,
	DQ_KIND_DIR = 2,
	DQ_KIND_SYMLINK = 3,
	DQ_KIND_SOCKET = 4,
	DQ_KIND_CDEV = 5,
};

struct dq_timespec {
	int64_t		tv_sec;
	int64_t		tv_nsec;
};

/*
 * Presented identity (design 7.4).  Every field fstat(2), fstatfs(2),
 * fpathconf(2), F_KINFO and realpath(3) can answer comes from here; the
 * kernel validates it at MINT and SETIDENT (dq(4) lists the rules) and
 * forces what it must (statfs f_version).
 */
struct dq_statfs {
	uint32_t	ds_type;		/* f_type */
	uint32_t	ds_pad0;
	uint64_t	ds_flags;		/* f_flags (MNT_*) */
	uint64_t	ds_bsize;
	uint64_t	ds_iosize;
	uint64_t	ds_blocks;
	uint64_t	ds_bfree;
	int64_t		ds_bavail;
	uint64_t	ds_files;
	int64_t		ds_ffree;
	uint64_t	ds_syncwrites;
	uint64_t	ds_asyncwrites;
	uint64_t	ds_syncreads;
	uint64_t	ds_asyncreads;
	uint32_t	ds_nvnodelistsize;
	uint32_t	ds_namemax;
	uint32_t	ds_owner;
	uint32_t	ds_pad1;
	uint32_t	ds_fsid[2];
	char		ds_fstypename[DQ_MFSNAMELEN];
	char		ds_mntfromname[DQ_MNAMELEN];
	char		ds_mntonname[DQ_MNAMELEN];	/* a component-boundary
							   prefix of di_path */
};

/*
 * pathconf(2): the _PC_* constants are sparse, so the identity uses a
 * dense index.  dq_pc_names[] maps each DQ_PC_* to its _PC_* constant and
 * is shared by the kernel, libdq and the tests (define DQ_WANT_PC_NAMES).
 * A bit set in dp_valid means dp_value[i] is the answer; a name a regular
 * file can answer that dp_valid lacks is EINVAL, as on a filesystem
 * without it.  _PC_ASYNC_IO is answered by the kernel before dispatch.
 */
enum dq_pc {
	DQ_PC_LINK_MAX = 0,
	DQ_PC_MAX_CANON,
	DQ_PC_MAX_INPUT,
	DQ_PC_NAME_MAX,
	DQ_PC_PATH_MAX,
	DQ_PC_PIPE_BUF,
	DQ_PC_CHOWN_RESTRICTED,
	DQ_PC_NO_TRUNC,
	DQ_PC_VDISABLE,
	DQ_PC_ASYNC_IO,
	DQ_PC_PRIO_IO,
	DQ_PC_SYNC_IO,
	DQ_PC_ALLOC_SIZE_MIN,
	DQ_PC_FILESIZEBITS,
	DQ_PC_REC_INCR_XFER_SIZE,
	DQ_PC_REC_MAX_XFER_SIZE,
	DQ_PC_REC_MIN_XFER_SIZE,
	DQ_PC_REC_XFER_ALIGN,
	DQ_PC_SYMLINK_MAX,
	DQ_PC_ACL_EXTENDED,
	DQ_PC_ACL_PATH_MAX,
	DQ_PC_CAP_PRESENT,
	DQ_PC_INF_PRESENT,
	DQ_PC_MAC_PRESENT,
	DQ_PC_ACL_NFS4,
	DQ_PC_DEALLOC_PRESENT,
	DQ_PC_NAMEDATTR_ENABLED,
	DQ_PC_HAS_NAMEDATTR,
	DQ_PC_HAS_HIDDENSYSTEM,
	DQ_PC_CLONE_BLKSIZE,
	DQ_PC_CASE_INSENSITIVE,
	DQ_PC_MIN_HOLE_SIZE,
	DQ_PC_NCOUNT
};
#define	DQ_PC_SLOTS		64

struct dq_pathconf {
	uint64_t	dp_valid;		/* bit i: dp_value[i] answers */
	int64_t		dp_value[DQ_PC_SLOTS];
};

#if defined(_KERNEL) || defined(DQ_WANT_PC_NAMES)
#include <sys/unistd.h>
static const int dq_pc_names[DQ_PC_NCOUNT] = {
	[DQ_PC_LINK_MAX] = _PC_LINK_MAX,
	[DQ_PC_MAX_CANON] = _PC_MAX_CANON,
	[DQ_PC_MAX_INPUT] = _PC_MAX_INPUT,
	[DQ_PC_NAME_MAX] = _PC_NAME_MAX,
	[DQ_PC_PATH_MAX] = _PC_PATH_MAX,
	[DQ_PC_PIPE_BUF] = _PC_PIPE_BUF,
	[DQ_PC_CHOWN_RESTRICTED] = _PC_CHOWN_RESTRICTED,
	[DQ_PC_NO_TRUNC] = _PC_NO_TRUNC,
	[DQ_PC_VDISABLE] = _PC_VDISABLE,
	[DQ_PC_ASYNC_IO] = _PC_ASYNC_IO,
	[DQ_PC_PRIO_IO] = _PC_PRIO_IO,
	[DQ_PC_SYNC_IO] = _PC_SYNC_IO,
	[DQ_PC_ALLOC_SIZE_MIN] = _PC_ALLOC_SIZE_MIN,
	[DQ_PC_FILESIZEBITS] = _PC_FILESIZEBITS,
	[DQ_PC_REC_INCR_XFER_SIZE] = _PC_REC_INCR_XFER_SIZE,
	[DQ_PC_REC_MAX_XFER_SIZE] = _PC_REC_MAX_XFER_SIZE,
	[DQ_PC_REC_MIN_XFER_SIZE] = _PC_REC_MIN_XFER_SIZE,
	[DQ_PC_REC_XFER_ALIGN] = _PC_REC_XFER_ALIGN,
	[DQ_PC_SYMLINK_MAX] = _PC_SYMLINK_MAX,
	[DQ_PC_ACL_EXTENDED] = _PC_ACL_EXTENDED,
	[DQ_PC_ACL_PATH_MAX] = _PC_ACL_PATH_MAX,
	[DQ_PC_CAP_PRESENT] = _PC_CAP_PRESENT,
	[DQ_PC_INF_PRESENT] = _PC_INF_PRESENT,
	[DQ_PC_MAC_PRESENT] = _PC_MAC_PRESENT,
	[DQ_PC_ACL_NFS4] = _PC_ACL_NFS4,
	[DQ_PC_DEALLOC_PRESENT] = _PC_DEALLOC_PRESENT,
	[DQ_PC_NAMEDATTR_ENABLED] = _PC_NAMEDATTR_ENABLED,
	[DQ_PC_HAS_NAMEDATTR] = _PC_HAS_NAMEDATTR,
	[DQ_PC_HAS_HIDDENSYSTEM] = _PC_HAS_HIDDENSYSTEM,
	[DQ_PC_CLONE_BLKSIZE] = _PC_CLONE_BLKSIZE,
	[DQ_PC_CASE_INSENSITIVE] = _PC_CASE_INSENSITIVE,
	[DQ_PC_MIN_HOLE_SIZE] = _PC_MIN_HOLE_SIZE,
};
#endif

struct dq_ident_file {
	uint64_t	di_dev;			/* st_dev */
	uint64_t	di_ino;			/* st_ino */
	uint64_t	di_gen;			/* st_gen */
	uint64_t	di_filerev;		/* st_filerev */
	uint32_t	di_mode;		/* S_IFMT bits match the kind;
						   set-id bits may be presented,
						   never honoured (D195) */
	uint32_t	di_nlink;
	uint32_t	di_uid;
	uint32_t	di_gid;
	uint64_t	di_size;
	uint64_t	di_blocks;
	uint32_t	di_blksize;		/* >= PAGE_SIZE */
	uint32_t	di_flags;		/* st_flags */
	uint64_t	di_rdev;
	struct dq_timespec di_atime;
	struct dq_timespec di_mtime;
	struct dq_timespec di_ctime;
	struct dq_timespec di_birthtime;
	uint32_t	di_pathlen;		/* strlen(di_path), 1..DQ_PATH_MAX-1 */
	uint32_t	di_pad0;
	char		di_path[DQ_PATH_MAX];	/* absolute, normalized */
	struct dq_statfs di_statfs;
	struct dq_pathconf di_pathconf;
};

/*
 * Policy (design 7.5).  The answers are distinct values so a wrong value
 * for a field is EINVAL rather than a silent reinterpretation.
 */
enum dq_cache {
	DQ_CACHE_NONE = 0,	/* read(2) always posts; pages exist only
				   while mapped or wired; fstat posts only
				   under DQ_EVENTS_GETATTR */
	DQ_CACHE_ATTR = 1,	/* attributes from the identity */
	DQ_CACHE_DATA = 2,	/* attributes and pages: read(2) is served
				   from cached pages, a miss posts READ for
				   whole pages; INVALIDATE drops them */
};
enum dq_answer {
	DQ_DENY = 0,
	DQ_EVENT = 1,
	DQ_ALLOW = 2,
};
#define	DQ_DEADLINE_DEFAULT	(-1)	/* kern.dq.default_deadline_ms */
#define	DQ_EVENTS_GETATTR	0x00000001	/* fstat is an event */
#define	DQ_EVENTS_CLOSE		0x00000002	/* last reference posts CLOSE */
#define	DQ_EVENTS_RCVD		0x00000004	/* stage 2 */
#define	DQ_EVENTS_SOCKOPT	0x00000008	/* stage 2 */
#define	DQ_EVENTS_SET_TEXT	0x00000010	/* stage 3 */
#define	DQ_EVENTS_EXTATTR	0x00000020	/* extattr_*(2) are EXTATTR
						   events; without it they are
						   EOPNOTSUPP (ux-9, C20) */
#define	DQ_EVENTS_ACL		0x00000040	/* __acl_*(2) are ACL events;
						   without it EOPNOTSUPP, and
						   the presented statfs may not
						   claim MNT_ACLS or
						   MNT_NFS4ACLS (ux-9, C20);
						   refused for now
						   (DQ_REASON_ACLEVENTS) */

struct dq_policy {
	uint32_t	dp_cache;		/* enum dq_cache */
	uint32_t	dp_write;		/* DQ_DENY | DQ_EVENT */
	uint32_t	dp_exec;		/* DQ_DENY | DQ_ALLOW */
	uint32_t	dp_mmap_shared_write;	/* DQ_DENY | DQ_ALLOW (ALLOW needs
						   dp_write == DQ_EVENT) */
	uint32_t	dp_lock;		/* DQ_EVENT */
	uint32_t	dp_ioctl;		/* DQ_DENY | DQ_EVENT */
	int32_t		dp_deadline_ms;		/* DQ_DEADLINE_DEFAULT, 0 = none, or ms */
	uint32_t	dp_events;		/* DQ_EVENTS_* */
	uint32_t	dp_rights_version;	/* CAP_RIGHTS_VERSION dp_rights was built with */
	uint32_t	dp_flags;		/* DQ_PF_* (was dp_pad0, zero) */
	cap_rights_t	dp_rights;		/* rights of the minted descriptor */
};
/*
 * DQ_PF_INTR: the requester's waits for this object's data and attribute
 * events end on a signal (EINTR, or a short count), as an NFS intr mount's
 * do, a mutation marked delivered never with a restart; without it no
 * signal ends them, as a local file system's I/O, and only the answer, the
 * deadline, SIGKILL or the process exiting does.
 * DQ_PF_NO_STAMP: the controller keeps the object's times itself (with
 * SETIDENT, GETATTR or the post-operation attributes of its replies); the
 * kernel does not stamp them after an operation that carried none.
 * 0x00000002 is reserved (DQ_PF_WRITE_UNIT).
 */
#define	DQ_PF_INTR		0x00000001
#define	DQ_PF_NO_STAMP		0x00000004
#define	DQ_PF_VALID		(DQ_PF_INTR | DQ_PF_NO_STAMP)

/*
 * Event header (design 8.1).  de_size is the whole record, header and
 * body; records are packed back to back in a read(2) buffer.
 */
struct dq_caller {
	int32_t		dc_pid;
	int32_t		dc_ppid;
	int32_t		dc_tid;
	uint32_t	dc_uid;
	uint32_t	dc_euid;
	uint32_t	dc_gid;
	uint32_t	dc_egid;
	uint32_t	dc_jid;			/* as the queue owner's jail sees it:
						   0 for a jail it cannot see */
	uint64_t	dc_imageid;		/* image id (audit_token(3)), 0 for a
						   kernel credential */
	uint32_t	dc_flags;		/* DQ_CALLER_F_* */
	uint32_t	dc_pad0;
};
#define	DQ_CALLER_F_KERNEL	0x00000001	/* a kernel thread or no thread
						   posted it (pid 0) */
#define	DQ_CALLER_F_ATTACHED	0x00000002	/* the caller's process is
						   attached (RESOLVE, 1c) */
#define	DQ_CALLER_F_FOLLOW	0x00000004	/* the caller's process is
						   launched for this queue,
						   pending its exec's commit
						   (EXEC_DECIDE) */

struct dq_event {
	uint32_t	de_version;		/* DQ_API_VERSION */
	uint32_t	de_size;		/* header + body, bytes; always a
						   multiple of 8 */
	uint32_t	de_op;			/* enum dq_op */
	uint32_t	de_flags;		/* DQ_EVENT_F_* */
	uint64_t	de_id;			/* reply token, unique per queue;
						   0 for records needing no reply */
	uint64_t	de_object;		/* object id; 0 = queue-level */
	uint64_t	de_seq;			/* per-queue sequence; a gap is a drop */
	struct dq_caller de_caller;
	struct dq_timespec de_time;		/* CLOCK_MONOTONIC */
};
#define	DQ_EVENT_F_OBSERVED	0x00000001	/* a copy on an observer queue */
#define	DQ_EVENT_F_NODATA	0x00000002	/* observer copy with the data
						   removed, lengths kept */
#define	DQ_EVENT_F_MAPPED	0x00000004	/* CLOSE: VM references remained
						   at the last close; the id lives
						   until DQ_OP_RELEASE */

enum dq_op {
	DQ_OP_READ = 1,
	DQ_OP_READ_ASYNC = 2,
	DQ_OP_WRITE = 3,
	DQ_OP_WRITE_ASYNC = 4,
	DQ_OP_GETATTR = 5,
	DQ_OP_SETATTR = 6,
	DQ_OP_FSYNC = 7,
	DQ_OP_FALLOCATE = 8,
	DQ_OP_FSPACECTL = 9,
	DQ_OP_IOCTL = 10,
	DQ_OP_LOCK = 11,
	DQ_OP_UNLOCK_ALL = 12,
	DQ_OP_READDIR = 13,
	DQ_OP_RESOLVE = 14,
	DQ_OP_SET_TEXT = 15,
	DQ_OP_UNSET_TEXT = 16,
	DQ_OP_CLOSE = 17,
	DQ_OP_INTERRUPT = 18,
	DQ_OP_RELEASE = 19,	/* the last VM reference of an object whose
				   CLOSE carried DQ_EVENT_F_MAPPED is gone;
				   a record, no reply */
	DQ_OP_EXTATTR = 20,	/* an extended attribute operation of a served
				   object under DQ_EVENTS_EXTATTR (ux-9, C20) */
	DQ_OP_ACL = 21,		/* an ACL operation of a served object under
				   DQ_EVENTS_ACL (ux-9, C20) */
	/* The exec guard queue only (see below). */
	DQ_OP_EXEC_DECIDE = 23,	/* a held exec: answer struct dq_exec_answer */
	DQ_OP_EXEC_RESULT = 24,	/* how a decided exec ended; no reply */
	DQ_OP_JAIL = 48,	/* a served-jail record, no reply (struct
				   dq_jail_record) */
	DQ_OP_FOLLOW = 49,	/* a process attached by following its
				   responsible process, no reply (struct
				   dq_follow_record) */
	DQ_OP_REPLY = 64,	/* observer record of a controller reply */
};

/*
 * Post-operation attributes (DQ_REPLY_F_POSTOP): what the controller's
 * backing file says after the operation, appended to the reply of a
 * WRITE, FALLOCATE or FSPACECTL (any of the fields), or of a READ
 * (DQ_PA_ATIME alone), as an NFS server returns wcc data.  The fields
 * dpa_valid names become the presented identity's; the kernel stamps
 * none of the times itself then.  A size below what the operation itself
 * proves (WRITE: dwr_offset + dwr_written; FALLOCATE: the range's end), a
 * time with tv_nsec outside 0..999999999, a size above OFF_MAX, an
 * unknown bit or a non-zero dpa_pad make the block ignored and counted
 * (kern.dq.postop_ignored, dq:::postop-attr), never an error on an operation
 * that has already happened; the kernel then stamps as without one.
 */
struct dq_postop_attr {
	uint32_t	dpa_valid;		/* DQ_PA_* */
	uint32_t	dpa_pad;
	uint64_t	dpa_size;
	struct dq_timespec dpa_mtime;
	struct dq_timespec dpa_ctime;
	struct dq_timespec dpa_atime;
	uint64_t	dpa_blocks;
};
#define	DQ_PA_SIZE		0x00000001
#define	DQ_PA_MTIME		0x00000002
#define	DQ_PA_CTIME		0x00000004
#define	DQ_PA_BLOCKS		0x00000008
#define	DQ_PA_ATIME		0x00000010
#define	DQ_PA_VALID		(DQ_PA_SIZE | DQ_PA_MTIME | DQ_PA_CTIME | \
	    DQ_PA_BLOCKS | DQ_PA_ATIME)

/* Bodies.  READ: reply is errno + up to dr_len bytes (short = EOF). */
struct dq_read_body {
	uint64_t	dr_offset;
	uint32_t	dr_len;
	uint32_t	dr_pad0;
};

/*
 * Page operations (stage 1b-ii, design 10).  READ is also what a page fault
 * posts (page-aligned dr_offset, dr_len up to the end of the file).
 * READ_ASYNC (sendfile(2) filling pages) has the READ body and is answered
 * as READ: errno + up to dr_len bytes, a short reply being the end of the
 * file.  WRITE_ASYNC (writeback of dirty pages of a shared mapping: msync,
 * fsync, the page daemon) has the WRITE body, dw_flags 0, followed by the
 * page data, and is answered as WRITE: errno + struct dq_write_reply with
 * dwr_offset == dw_offset.  Neither has a waiting requester: the caller is
 * DQ_CALLER_F_KERNEL for WRITE_ASYNC, the queue enforces a deadline on both
 * (the policy's, else kern.dq.default_deadline_ms, else 30 s: a page never
 * waits forever), and a deadline that passes after the controller read the
 * event posts INTERRUPT.  The REPLY ioctl returns before the pages are
 * finished; msync(MS_SYNC) and fsync wait for that, not for the reply.
 */
/* GETATTR: no body; reply is errno + one struct dq_ident_file. */
/* CLOSE: no body, no reply. */
struct dq_interrupt_body {		/* no reply; de_id is 0 */
	uint64_t	din_id;		/* the abandoned event */
};
struct dq_reply_record {		/* observer copy of a reply (DQ_OP_REPLY) */
	uint64_t	drr_id;
	int32_t		drr_errno;
	uint32_t	drr_len;
};

/*
 * READDIR (stage 1c-iii-b, DQ_KIND_DIR): getdirentries(2) on a served
 * directory.  drd_cookie is the descriptor's offset, which holds the
 * controller's cookie (0 at open; lseek(2) sets it).  The reply is errno,
 * or struct dq_readdir_reply followed by drdr_len bytes of struct dirent
 * records as getdirentries(2) returns them: each d_reclen a multiple of 8,
 * at least GENERIC_DIRSIZ, d_namlen 1..MAXNAMLEN, the name NUL-terminated
 * with no '/' and no inner NUL, d_type a DT_* value; drdr_len <= drd_len
 * and the sum of the records; drdr_next (the cookie after them) <=
 * OFF_MAX.  Zero bytes with drdr_eof == 0 is refused.  A malformed reply
 * is EINVAL to the controller and the event stays in flight.
 */
struct dq_readdir_body {
	uint64_t	drd_cookie;
	uint32_t	drd_len;		/* <= kern.dq.max_io - 16 */
	uint32_t	drd_pad0;
};
struct dq_readdir_reply {
	uint64_t	drdr_next;		/* the cookie after these records */
	uint32_t	drdr_eof;		/* 1: no more entries */
	uint32_t	drdr_len;		/* record bytes that follow */
};

/*
 * Stage 1b-i bodies (design 8.2, D95-D99).  A variable-length body carries
 * its payload right after the fixed part; the record (de_size) is padded to
 * a multiple of 8 with zeros and the length field counts the payload alone.
 * The reply errnos a controller may answer are allow-listed per operation
 * in dq(4); any other errno reaches the requester as EIO and is counted in
 * ds2_bad_replies.  A reply body of the wrong size is EINVAL to the
 * controller and leaves the event in flight.
 */

/* WRITE: data[dw_len] follows; reply is errno + struct dq_write_reply. */
struct dq_write_body {
	uint64_t	dw_offset;	/* advisory under DQ_WRITE_F_APPEND */
	uint32_t	dw_len;		/* data bytes, <= kern.dq.max_io */
	uint32_t	dw_flags;	/* DQ_WRITE_F_* */
};
#define	DQ_WRITE_F_APPEND	0x00000001	/* at the controller's EOF */
#define	DQ_WRITE_F_SYNC		0x00000002	/* O_SYNC: data and metadata */
#define	DQ_WRITE_F_DSYNC	0x00000004	/* O_DSYNC: data only */
struct dq_write_reply {
	uint64_t	dwr_written;	/* <= dw_len; less is a short write */
	uint64_t	dwr_offset;	/* where the bytes went; the implicit
					   file offset becomes offset+written */
};

/* SETATTR: reply is errno.  Times are realtime, like the identity's. */
struct dq_setattr_body {
	uint32_t	dsa_mask;	/* DQ_SETATTR_* */
	uint32_t	dsa_mode;	/* ALLPERMS bits */
	uint32_t	dsa_uid;
	uint32_t	dsa_gid;
	uint64_t	dsa_size;
	uint32_t	dsa_flags;	/* st_flags */
	uint32_t	dsa_priv;	/* DQ_SAPRIV_* (was dsa_pad0): RESOLVE
					   events only, 0 in object SETATTR */
	struct dq_timespec dsa_atime;
	struct dq_timespec dsa_mtime;
	struct dq_timespec dsa_birthtime;
};
#define	DQ_SETATTR_MODE		0x00000001
#define	DQ_SETATTR_UID		0x00000002
#define	DQ_SETATTR_GID		0x00000004
#define	DQ_SETATTR_SIZE		0x00000008	/* ftruncate */
#define	DQ_SETATTR_FLAGS	0x00000010	/* fchflags */
#define	DQ_SETATTR_ATIME	0x00000020
#define	DQ_SETATTR_MTIME	0x00000040
#define	DQ_SETATTR_BIRTHTIME	0x00000080
#define	DQ_SETATTR_F_UTIMES_NULL 0x00000100	/* utimes(2) with a NULL
						   argument: the times are now;
						   VWRITE sufficed */
#define	DQ_SETATTR_ATIME_NOW	0x00000200	/* RESOLVE: UTIME_NOW, the
						   kernel's time is in dsa_atime */
#define	DQ_SETATTR_MTIME_NOW	0x00000400
#define	DQ_SETATTR_F_IMPLIED	0x00000800	/* object SETATTR (D195): the
						   kernel clears the set-id bits
						   after a write or with a chown;
						   with DQ_SETATTR_MODE it means
						   "clear S_ISUID|S_ISGID from the
						   current mode" (relative, as
						   ffs_write); dsa_mode is the
						   kernel's view, informative */
/*
 * dsa_priv (RESOLVE SETATTR/TRUNCATE, 1c-iii): the privileges the kernel
 * evaluated on the requester's credential for this operation only (chmod:
 * ADMIN and SETGID; chown: CHOWN and ADMIN; chflags: SYSFLAGS and ADMIN;
 * utimes: ADMIN), so the controller applies the D96 rules without
 * guessing.  A bit not evaluated is 0.
 */
#define	DQ_SAPRIV_ADMIN		0x00000001	/* PRIV_VFS_ADMIN */
#define	DQ_SAPRIV_CHOWN		0x00000002	/* PRIV_VFS_CHOWN */
#define	DQ_SAPRIV_SETGID	0x00000004	/* PRIV_VFS_SETGID */
#define	DQ_SAPRIV_SYSFLAGS	0x00000008	/* PRIV_VFS_SYSFLAGS */
#define	DQ_SAPRIV_SECURELEVEL	0x00000010	/* securelevel_gt(cred, 0) == 0
						   (chflags only) */
/*
 * drs_priv only (RESOLVE, C14, D196): the rest of the PRIV_VFS_* checks
 * vaccess(9) and the file systems make, in the same namespace.  Which
 * bits are evaluated follows the operation (dq(4)): every path operation
 * LOOKUP (search of a directory); open READ, WRITE and EXEC by its
 * access mode, a create also SETGID; access(2) READ, WRITE, EXEC by its
 * mode; remove and rename ADMIN (the sticky rule) and WRITE; link LINK
 * and WRITE; the creating operations WRITE and SETGID, mknod MKNOD_DEV;
 * chmod adds STICKYFILE and chown RETAINSUGID to dsa_priv's bits.
 */
#define	DQ_SAPRIV_LOOKUP	0x00000020	/* PRIV_VFS_LOOKUP */
#define	DQ_SAPRIV_READ		0x00000040	/* PRIV_VFS_READ */
#define	DQ_SAPRIV_WRITE		0x00000080	/* PRIV_VFS_WRITE */
#define	DQ_SAPRIV_EXEC		0x00000100	/* PRIV_VFS_EXEC */
#define	DQ_SAPRIV_STICKYFILE	0x00000200	/* PRIV_VFS_STICKYFILE */
#define	DQ_SAPRIV_LINK		0x00000400	/* PRIV_VFS_LINK */
#define	DQ_SAPRIV_MKNOD_DEV	0x00000800	/* PRIV_VFS_MKNOD_DEV */
#define	DQ_SAPRIV_RETAINSUGID	0x00001000	/* PRIV_VFS_RETAINSUGID */

/* FSYNC: reply is errno. */
struct dq_fsync_body {
	uint32_t	dfs_mode;	/* the fo_fsync mode word: MNT_WAIT */
	uint32_t	dfs_pad0;
};

/* FALLOCATE: reply is errno; the kernel extends di_size to offset+len. */
struct dq_fallocate_body {
	uint64_t	dfa_offset;
	uint64_t	dfa_len;
};

/* FSPACECTL: reply is errno + struct dq_fspacectl_reply. */
struct dq_fspacectl_body {
	uint32_t	dsc_cmd;	/* SPACECTL_DEALLOC */
	uint32_t	dsc_flags;	/* SPACECTL_F_* */
	uint64_t	dsc_offset;
	uint64_t	dsc_len;
};
struct dq_fspacectl_reply {		/* the range left to do */
	uint64_t	dscr_offset;	/* dsc_offset..dsc_offset + dsc_len */
	uint64_t	dscr_len;	/* 0, or offset + len == dsc_offset +
					   dsc_len */
};

/*
 * LOCK: reply is errno, plus struct dq_lock_reply for DQ_LOCK_GETLK.
 * Types are F_RDLCK, F_WRLCK and F_UNLCK of <fcntl.h>; start and len are
 * normalised as lockf(9) normalises them (whence SEEK_SET, negative lengths
 * folded, SEEK_END resolved from di_size; len 0 = to the end of the file).
 * The owner is the process leader's pid for POSIX locks and a keyed hash
 * of the open file for flock(2) and OFD locks: stable across dup and fork,
 * distinct per open, never a kernel pointer.  pid is the owner's pid for
 * POSIX locks and -1 otherwise, as lockf(9) reports it.
 */
struct dq_lock_body {
	uint32_t	dl_op;		/* DQ_LOCK_* */
	uint32_t	dl_kind;	/* DQ_LOCK_POSIX, _FLOCK, _OFD */
	uint32_t	dl_type;	/* F_RDLCK, F_WRLCK, F_UNLCK */
	uint32_t	dl_pad0;
	int64_t		dl_start;
	int64_t		dl_len;
	uint64_t	dl_owner;
	int32_t		dl_pid;
	int32_t		dl_pad1;
};
#define	DQ_LOCK_GETLK		1
#define	DQ_LOCK_SETLK		2
#define	DQ_LOCK_SETLKW		3	/* the requester waits; no deadline */
#define	DQ_LOCK_UNLCK		4
#define	DQ_LOCK_POSIX		1
#define	DQ_LOCK_FLOCK		2
#define	DQ_LOCK_OFD		3
struct dq_lock_reply {			/* GETLK: the blocking lock, or F_UNLCK */
	uint32_t	dlr_type;
	uint32_t	dlr_pad0;
	int64_t		dlr_start;
	int64_t		dlr_len;
	int32_t		dlr_pid;
	int32_t		dlr_pad1;
};

/*
 * UNLOCK_ALL: no reply.  Every lock of this kind held by this owner on the
 * object is gone: posted by close for the POSIX locks a process owes and
 * for the flock/OFD locks of a closing open file, only when a LOCK of that
 * kind was ever posted on the object (D14).
 */
struct dq_unlock_all_body {
	uint32_t	dua_kind;
	uint32_t	dua_pad0;
	uint64_t	dua_owner;
};

/*
 * IOCTL: in[dio_len] follows: the argument of an IOC_IN command and the
 * integer of an IOC_VOID command with an int-sized argument; nothing for
 * IOC_VOID with size 0 or for IOC_OUT alone.  Reply is errno + out[len],
 * where len must be IOCPARM_LEN(cmd) when the command is IOC_OUT and errno
 * is 0, and 0 otherwise.  A command whose argument embeds pointers cannot
 * be served; the controller answers ENOTTY.
 */
struct dq_ioctl_body {
	uint64_t	dio_cmd;
	uint32_t	dio_len;
	uint32_t	dio_pad0;
};

/*
 * EXTATTR (ux-9, C20; D208): extattr_get_fd(2) and its relatives on a
 * served object whose policy has DQ_EVENTS_EXTATTR, and their path forms
 * on a name answered FD.  The body is struct dq_extattr_body, then for
 * GET, SET and DELETE dxa_namelen bytes of the attribute name and a NUL,
 * then for SET dxa_len bytes of the value.  The kernel checked first, as
 * ffs and extattr_check_cred(9) check on the presented identity: an empty
 * name (SET, DELETE) EINVAL; a read-only presented file system (SET,
 * DELETE) EROFS; a value one event cannot carry (more than
 * kern.dq.max_io bytes) EINVAL, as ffs refuses one larger than its area;
 * then the namespace: SYSTEM needs PRIV_VFS_EXTATTR_SYSTEM, USER the
 * requester's VREAD (GET, LIST) or VWRITE (SET, DELETE) on the identity
 * (EROFS, EPERM for an immutable file, then the mode bits), any other
 * namespace EPERM.
 *
 * Reply: SET and DELETE errno.  GET and LIST errno, or struct
 * dq_extattr_reply: alone with DQ_XA_F_SIZE (the caller passed no buffer),
 * dxar_size then being the value's (the list's) size; otherwise followed
 * by exactly dxar_size <= dxa_len bytes of the value or of the list (each
 * entry a length byte 1..EXTATTR_MAXNAMELEN and that many name bytes, no
 * NUL, the entries filling dxar_size exactly).  A value cut at dxa_len is
 * what ufs gives a short buffer; ERANGE is what ZFS gives.  dxa_len is
 * the caller's buffer clamped to kern.dq.max_io less the reply header.
 * A malformed reply is EINVAL to the controller and the event stays in
 * flight.  A SET or DELETE that succeeded stamps the change time (unless
 * DQ_PF_NO_STAMP) and posts NOTE_ATTRIB, as vop_setextattr_post does.
 */
struct dq_extattr_body {
	uint32_t	dxa_op;		/* DQ_XA_* */
	int32_t		dxa_namespace;	/* EXTATTR_NAMESPACE_USER, _SYSTEM */
	uint32_t	dxa_namelen;	/* 1..EXTATTR_MAXNAMELEN (GET may be
					   0); 0 and no name for LIST */
	uint32_t	dxa_len;	/* SET: the value's bytes; GET, LIST:
					   the buffer; 0 with DQ_XA_F_SIZE */
	uint32_t	dxa_flags;	/* DQ_XA_F_* */
	uint32_t	dxa_pad0;	/* 0 */
};
#define	DQ_XA_GET		1
#define	DQ_XA_SET		2
#define	DQ_XA_DELETE		3
#define	DQ_XA_LIST		4
#define	DQ_XA_F_SIZE		0x00000001	/* GET, LIST: the size only */
struct dq_extattr_reply {
	uint64_t	dxar_size;
};

/*
 * ACL (ux-9, C20; D208): __acl_get_fd(2) and its relatives on a served
 * object whose policy has DQ_EVENTS_ACL, and their path forms on a name
 * answered FD.  The body is struct dq_acl_body, followed for SET and CHECK
 * by a struct acl of <sys/acl.h> (acl_maxcnt ACL_MAX_ENTRIES; a request
 * of an ACL_TYPE_*_OLD type already converted, dac_type the new type).
 * The kernel checked first, in ufs's order, on the presented statfs and
 * identity: neither MNT_ACLS nor MNT_NFS4ACLS EOPNOTSUPP; ACL_TYPE_NFS4
 * without MNT_NFS4ACLS, or another type without MNT_ACLS, EINVAL; for SET
 * and CHECK an ACL the type cannot take (an unknown type, DEFAULT of a
 * non-directory, too many entries, what acl_posix1e_check(9) or
 * acl_nfs4_check(9) refuses) its errno (ENOSPC for an NFSv4 ACL with
 * more than (ACL_MAX_ENTRIES - 6) / 2 entries); DELETE of a POSIX.1e
 * ACL other than DEFAULT EINVAL and of a non-directory's ENOTDIR, of an
 * NFSv4 ACL EINVAL after EROFS; for SET and DELETE a read-only presented
 * file system EROFS, an immutable or append-only file EPERM, then the
 * owner or PRIV_VFS_ADMIN (VADMIN, VWRITE_ACL).
 *
 * Reply: SET, DELETE and CHECK errno.  GET errno, or a struct acl the
 * kernel checks as it checks a SET's (acl_maxcnt ACL_MAX_ENTRIES; at most
 * OLDACL_MAX_ENTRIES entries for a POSIX.1e type).  A malformed reply is
 * EINVAL to the controller and the event stays in flight.  A SET or
 * DELETE that succeeded stamps the change time (unless DQ_PF_NO_STAMP)
 * and posts NOTE_ATTRIB; a POSIX.1e ACCESS ACL also sets the presented
 * permission bits from the ACL (acl_posix1e_acl_to_mode(9)) and an NFSv4
 * ACL from acl_nfs4_sync_mode_from_acl(9), as ufs does.  The kernel's own
 * permission checks on a served object (open, access(2), the checks
 * above) use the presented mode bits, not an ACL (dq(4)).
 */
struct dq_acl_body {
	uint32_t	dac_op;		/* DQ_ACL_* */
	int32_t		dac_type;	/* ACL_TYPE_ACCESS, _DEFAULT, _NFS4 */
	uint32_t	dac_flags;	/* 0 */
	uint32_t	dac_pad0;	/* 0 */
};
#define	DQ_ACL_GET		1
#define	DQ_ACL_SET		2
#define	DQ_ACL_DELETE		3
#define	DQ_ACL_CHECK		4

/*
 * Replies.  dr_data points at dr_len bytes in the controller's memory;
 * the kernel copies them before taking any lock.
 */
struct dq_reply {
	uint32_t	dr_version;
	uint32_t	dr_flags;		/* DQ_REPLY_F_* (was dr_pad0, zero) */
	uint64_t	dr_id;
	int32_t		dr_errno;		/* 0 or an errno */
	uint32_t	dr_len;			/* <= kern.dq.max_io */
	const void	*dr_data;
};

/*
 * DQ_REPLY_F_POSTOP: the last sizeof(struct dq_postop_attr) bytes of
 * dr_data are post-operation attributes; the rest is the reply as without
 * them.  For a READ, WRITE, FALLOCATE or FSPACECTL that succeeded only
 * (EINVAL otherwise, and for a reply shorter than the block).
 */
#define	DQ_REPLY_F_POSTOP	0x00000001
#define	DQ_REPLY_F_VALID	(DQ_REPLY_F_POSTOP)

/* MINT refusal reasons, written through dm_reasonp with EINVAL. */
enum dq_reason {
	DQ_REASON_NONE = 0,
	DQ_REASON_VERSION,	/* dm_version */
	DQ_REASON_KIND,		/* kind not served */
	DQ_REASON_PATH,		/* di_path not absolute/normalized/terminated */
	DQ_REASON_MNTNAME,	/* ds_mntonname not a component prefix */
	DQ_REASON_TYPE,		/* S_IFMT bits do not match the kind */
	DQ_REASON_SETID,	/* S_ISUID or S_ISGID present */
	DQ_REASON_BLKSIZE,	/* di_blksize < PAGE_SIZE */
	DQ_REASON_STRING,	/* a statfs string not NUL-terminated */
	DQ_REASON_SIZE,		/* di_size > OFF_MAX */
	DQ_REASON_TIME,		/* tv_nsec out of range */
	DQ_REASON_MODE,		/* bits outside S_IFMT|07777 */
	DQ_REASON_POLICY,	/* a policy value outside its range or this stage */
	DQ_REASON_RIGHTS,	/* dp_rights_version / cap_rights version */
	DQ_REASON_PATHCONF,	/* dp_valid names an unknown slot */
	DQ_REASON_NAMEMAX,	/* ds_namemax == 0 */
	DQ_REASON_FLAGS,	/* dm_flags unknown, or DQ_MINT_F_WRITE without
				   dp_write == DQ_EVENT */
	DQ_REASON_TARGET,	/* a bad symlink target or REAL path (1c-iii) */
	/* Structural validity (unix-illusion rev 8 2.4, D191). */
	DQ_REASON_IDENT,	/* di_dev, di_gen or ds_fsid changed for a live
				   object (N3; di_ino may change, and an answer
				   presenting another file at a live object's
				   key is accepted: A1 takes the stale one out
				   of the identity index) */
	DQ_REASON_OWNER,	/* di_uid or di_gid is (uid_t)-1 (VNOVAL) */
	DQ_REASON_STFLAGS,	/* di_flags outside the settable flags */
	DQ_REASON_NLINK,	/* di_nlink 0 for an existing name */
	DQ_REASON_STATFS,	/* an impossible statfs (free > total, a zero
				   block or I/O size, namemax > NAME_MAX, no
				   type name) */
	DQ_REASON_LOCK,		/* a GETLK answer that does not overlap or
				   conflict with the request (N4) */
	DQ_REASON_ACLS,		/* the presented statfs claims MNT_ACLS or
				   MNT_NFS4ACLS for an object whose policy
				   lacks DQ_EVENTS_ACL (ux-9, C20) */
	DQ_REASON_ACLEVENTS,	/* a policy with DQ_EVENTS_ACL: refused until
				   the kernel can enforce presented ACLs (C20
				   re-check 1 R1-1; a test kernel's
				   debug.dq.admit_acl_events admits it) */
};

/*
 * MINT flags.  DQ_MINT_F_WRITE installs the descriptor FREAD|FWRITE (as
 * open(2) fixes the access mode at open) and needs dp_write == DQ_EVENT;
 * without it the descriptor is read-only whatever the policy says.
 */
#define	DQ_MINT_F_WRITE		0x00000001
#define	DQ_MINT_F_CREATED	0x00000002	/* RESOLVE FD only: this open
						   created the file (O_CREAT in
						   drs_mode); DAC is not checked */

struct dq_mint_args {
	uint32_t	dm_version;		/* DQ_API_VERSION */
	uint32_t	dm_kind;		/* enum dq_kind */
	struct dq_ident_file dm_ident;
	struct dq_policy dm_policy;
	uint64_t	dm_object;		/* out: object id */
	int32_t		dm_fd;			/* out: the minted descriptor */
	uint32_t	dm_flags;		/* DQ_MINT_F_* (was dm_pad0, zero) */
	int32_t		*dm_reasonp;		/* optional: receives enum dq_reason
						   on EINVAL (an ioctl that fails
						   copies its argument back to
						   nobody), DQ_REASON_NONE on 0 */
};

#define	DQ_OBS_F_DATA		0x00000001	/* copies carry data bodies */
struct dq_observer_args {
	uint32_t	do_version;
	uint32_t	do_flags;		/* DQ_OBS_F_* */
	int32_t		do_fd;			/* out */
	int32_t		do_pad0;
};

struct dq_object_args {
	uint32_t	doa_version;
	uint32_t	doa_pad0;
	uint64_t	doa_object;
};

struct dq_setident_args {
	uint32_t	dsi_version;
	uint32_t	dsi_pad0;
	uint64_t	dsi_object;
	struct dq_ident_file dsi_ident;
};

struct dq_setpolicy_args {
	uint32_t	dsp_version;
	uint32_t	dsp_pad0;
	uint64_t	dsp_object;
	struct dq_policy dsp_policy;
};

struct dq_stats {
	uint32_t	ds_version;
	uint32_t	ds_pad0;
	uint64_t	ds_queue_id;		/* kernel-wide, never reused */
	uint64_t	ds_events_posted;
	uint64_t	ds_events_delivered;
	uint64_t	ds_events_dropped;	/* queue full; each left a seq gap */
	uint64_t	ds_replies;
	uint64_t	ds_late_replies;	/* replies to unknown ids */
	uint64_t	ds_interrupts;
	uint64_t	ds_deadline_misses;
	uint64_t	ds_objects_live;
	uint64_t	ds_objects_total;
	uint64_t	ds_objects_revoked;
	uint64_t	ds_inflight;		/* delivered, awaiting reply */
	uint64_t	ds_queue_depth;
	uint64_t	ds_queue_current;
	uint64_t	ds_queue_highwater;
	uint64_t	ds_queue_bytes;
	uint64_t	ds_observers;
};

/*
 * GET_STATS2 (B8): dq_stats is frozen (its size is in the command word);
 * everything new goes here.  ds2_size is written by the kernel.
 *
 * The struct is DQ_STATS2_WORDS 64-bit words; the words no counter uses
 * yet (DQ_STATS2_RESERVED, what is left of them) read 0.  A new counter
 * adds one to DQ_STATS2_USED, and the reserved tail shrinks by one, so
 * the size, and with it DQ_IOC_GET_STATS2's command word, stays the same
 * until the tail is used up; then DQ_STATS2_WORDS grows by a 64-byte
 * cache line (8 words) and the command word changes once (owner,
 * 2026-11-19: grow, keep spare room; nothing to stay compatible with
 * before 1.0).  libdq passes the caller's size (dq_get_stats2), so a
 * program built against another size fails cleanly.
 */
#define	DQ_STATS2_WORDS		50	/* the size in words: 400 bytes */
#define	DQ_STATS2_USED		45	/* the words before ds2_reserved */
#define	DQ_STATS2_RESERVED	(DQ_STATS2_WORDS - DQ_STATS2_USED)
struct dq_stats2 {
	uint32_t	ds2_size;		/* sizeof(struct dq_stats2) */
	uint32_t	ds2_pad0;
	uint64_t	ds2_queue_id;
	uint64_t	ds2_events_posted;
	uint64_t	ds2_events_delivered;
	uint64_t	ds2_events_dropped;
	uint64_t	ds2_replies;
	uint64_t	ds2_late_replies;
	uint64_t	ds2_interrupts;
	uint64_t	ds2_deadline_misses;
	uint64_t	ds2_objects_live;
	uint64_t	ds2_objects_total;
	uint64_t	ds2_objects_revoked;
	uint64_t	ds2_inflight;
	uint64_t	ds2_queue_depth;
	uint64_t	ds2_queue_current;
	uint64_t	ds2_queue_highwater;
	uint64_t	ds2_queue_bytes;
	uint64_t	ds2_observers;
	uint64_t	ds2_locks;		/* LOCK events posted */
	uint64_t	ds2_pushes;		/* PUSH ioctls applied */
	uint64_t	ds2_bad_replies;	/* reply errno outside the per-op
						   allow-list: the requester got EIO */
	uint64_t	ds2_async_pending;	/* READ_ASYNC/WRITE_ASYNC posted
						   and not yet completed (now) */
	uint64_t	ds2_async_bytes;	/* their bytes, bounded by
						   kern.dq.max_inflight_bytes (now) */
	uint64_t	ds2_async_deadlines;	/* async events failed by their
						   deadline (total) */
	uint64_t	ds2_overdepth;		/* UNLOCK_ALL/INTERRUPT queued past
						   the depth (never dropped) */
	uint64_t	ds2_close_dropped;	/* dirty pages dropped after the
						   last close because their
						   write-back failed or expired */
	uint64_t	ds2_task_drops;		/* records a task could not
						   allocate: a completion's
						   INTERRUPT (the late reply
						   gets ESRCH), a closed
						   object's CLOSE past the page
						   deadline */
	uint64_t	ds2_resolves;		/* RESOLVE events posted (1c) */
	uint64_t	ds2_resolve_pass;	/* answered PASS */
	uint64_t	ds2_resolve_kernel;	/* class 2/3 consultations */
	uint64_t	ds2_resolve_unmarked;	/* unmarked user-space lookups
						   (a ledger failure; dqpass
						   asserts 0) */
	uint64_t	ds2_resolve_failclosed;	/* refused without an answer:
						   dead binding, deadline, held
						   lock */
	uint64_t	ds2_attached;		/* ATTACHes committed */
	uint64_t	ds2_resolve_served;	/* answered FD, ATTR, LINK or OK
						   (1c-iii) */
	uint64_t	ds2_resolve_retired;	/* served objects retired before
						   a descriptor was installed */
	uint64_t	ds2_resolve_exdev;	/* refused EXDEV with no event
						   (1c-iii-b/c) */
	uint64_t	ds2_readdirs;		/* READDIR events (1c-iii-b) */
	uint64_t	ds2_abi_data;		/* answers refused as impossible
						   for a kernel: an identity, a
						   statfs or a lock outside the
						   structure rules (rev 8 2.4) */
	uint64_t	ds2_full_waits;		/* waited posts that waited for a
						   slot of a full queue */
	uint64_t	ds2_standing_pass;	/* lookups a standing rule passed,
						   no event posted */
	uint64_t	ds2_standing_deny;	/* lookups a standing rule answered
						   an errno, no event posted */
	uint64_t	ds2_reserved_notes;	/* reserved: ds2_notes_raised */
	uint64_t	ds2_quota_waiters;	/* gauge: waited posts in a wait
						   for an in-flight quota now */
	uint64_t	ds2_implied_failed;	/* the set-id clearing SETATTR of
						   a write or chown (D195) was
						   refused or expired: the bits
						   stayed */
	uint64_t	ds2_holder_scans;	/* EDEADLK tests of this queue that
						   scanned the caller's descriptor
						   table: one that has held a
						   pinned file */
	uint64_t	ds2_reserved[DQ_STATS2_RESERVED];	/* 0 */
};

/*
 * PUSH: the controller tells the kernel something about an object.
 * DQ_PUSH_NOTIFY_VNODE raises dp_note on the object's EVFILT_VNODE knotes
 * for what happened elsewhere (NOTE_DELETE, LINK, RENAME; WRITE, EXTEND,
 * ATTRIB caused by others, SETIDENT carrying the attributes themselves).
 * NOTE_REVOKE belongs to the REVOKE ioctl.  DQ_PUSH_INVALIDATE drops the
 * object's clean cached pages in [dp_offset, dp_offset + dp_len) (dp_len 0:
 * to the end), so the next access faults or reads them again; dirty pages
 * of shared mappings the controller has not yet seen survive and are
 * written back (OBJPR_CLEANONLY).  dp_note is 0 for it and the range is 0
 * for NOTIFY_VNODE.  DQ_PUSH_NOTIFY_IDENT (ux-5, D198) raises dp_note, as
 * NOTIFY_VNODE checks it, on every live object of the identity (dp_dev,
 * dp_ino) on the queue that has a descriptor, none being no error;
 * dp_object is 0.  The 24-byte stage 1b-i layout (no range) is still
 * accepted under its own command word for NOTIFY_VNODE.
 */
struct dq_push_args {
	uint32_t	dp_version;
	uint32_t	dp_op;			/* DQ_PUSH_* */
	uint64_t	dp_object;
	uint32_t	dp_note;		/* NOTE_* of <sys/event.h> */
	uint32_t	dp_pad0;
	union {
		struct {
			uint64_t dp_offset;	/* INVALIDATE: page-rounded
						   out */
			uint64_t dp_len;	/* INVALIDATE: 0 = to the end */
		};
		struct {
			uint64_t dp_dev;	/* NOTIFY_IDENT: di_dev */
			uint64_t dp_ino;	/* NOTIFY_IDENT: di_ino */
		};
	};
};
#define	DQ_PUSH_NOTIFY_VNODE	1
#define	DQ_PUSH_INVALIDATE	2
#define	DQ_PUSH_NOTIFY_IDENT	3

/*
 * Ioctls on the queue, group 'j' (the only unused letter near 'q'/'Q').
 * 10 is ATTACH (stage 1c); 23, 24, 29, 37, 38, 46 and 47 are the exec
 * guard's (capability-broker-rules.md 4.21); 40-42 are the standing
 * rules, and 43-45 are reserved for their decision cache
 * (dq-standing-decisions.md).  11 and 21 stay unused: the superseded
 * launch design (capability-broker-launch.md D37) published them for its
 * registration.
 */
#define	DQ_IOC_MINT		_IOWR('j', 1, struct dq_mint_args)
#define	DQ_IOC_MINT_OBSERVER	_IOWR('j', 2, struct dq_observer_args)
#define	DQ_IOC_REPLY		_IOW('j', 3, struct dq_reply)
#define	DQ_IOC_REVOKE		_IOW('j', 4, struct dq_object_args)
#define	DQ_IOC_SETIDENT		_IOW('j', 5, struct dq_setident_args)
#define	DQ_IOC_SETPOLICY	_IOW('j', 6, struct dq_setpolicy_args)
#define	DQ_IOC_GET_STATS	_IOR('j', 7, struct dq_stats)
#define	DQ_IOC_SET_QUEUE_DEPTH	_IOW('j', 8, uint32_t)
#define	DQ_IOC_PUSH		_IOW('j', 9, struct dq_push_args)
#define	DQ_IOC_GET_STATS2	_IOR('j', 12, struct dq_stats2)

/*
 * QUEUE_FLAGS: the controller's queue-wide choices.  dqf_set and
 * dqf_clear (disjoint) are applied and dqf_old receives the flags from
 * before.  DQ_QF_INTR: the requesters' own lookups (RESOLVE) end on a
 * signal, with the first consultation's ERESTART (an NFS intr mount; EINTR
 * for a mutation marked delivered); without it they wait as a local file
 * system's lookups do.  DQ_QF_NODEADLINE: the requesters' own lookups
 * (class 1, no lock held) wait with no deadline instead of
 * kern.dq.default_deadline_ms (an NFS hard mount); the wait still ends on
 * SIGKILL, the requester's exit and the queue's death, and on a caught
 * signal with DQ_QF_INTR.  Kernel consumers' and kernel lookups (classes
 * 2 and 3) keep their bound.  DQ_QF_EXECDECIDE: every exec of a process
 * attached to the queue is held after its lookups and posted as
 * DQ_OP_EXEC_DECIDE with DQ_EXEC_F_SUPERVISED, PASS or DENY (EACCES,
 * EPERM) answering it (dq(4) "Exec decisions of attached processes"); it
 * applies to execs that start after the call returns.  The exec guard's
 * queue may not set it (EINVAL), and a queue with it may not be bound as
 * the guard's (EBUSY).
 */
struct dq_queue_flags {
	uint32_t	dqf_set;
	uint32_t	dqf_clear;
	uint32_t	dqf_old;		/* out */
	uint32_t	dqf_pad0;
};
#define	DQ_QF_INTR		0x00000001
#define	DQ_QF_NODEADLINE	0x00000002
#define	DQ_QF_EXECDECIDE	0x00000004
#define	DQ_QF_VALID		(DQ_QF_INTR | DQ_QF_NODEADLINE | \
	    DQ_QF_EXECDECIDE)
#define	DQ_IOC_QUEUE_FLAGS	_IOWR('j', 13, struct dq_queue_flags)

/*
 * Stage 1c: resolution (design 11).  A process attached to a queue
 * (DQ_IOC_ATTACH) has every name it resolves posted as a queue-level
 * RESOLVE event (de_object 0) before the lookup runs; the controller
 * answers PASS (the lookup proceeds unchanged) or an errno (the syscall
 * fails with it).  Series 1c-iii adds the served answers below; series
 * 1c-iii-b makes a served directory (DQ_KIND_DIR) a lookup start for the
 * processes attached to its queue: such a lookup is posted with
 * DQ_START_SERVED and drs_start = the directory's object, and never
 * accepts PASS.
 *
 * RESOLVE body: struct dq_resolve_body, then drs_pathlen bytes of path,
 * NUL, drs_path2len bytes of the second path (RENAME, LINK), NUL,
 * drs_startpathlen bytes of the start hint, NUL, drs_startpath2len bytes
 * of the second path's start hint, NUL, drs_rootpathlen bytes of the
 * process's served root's di_path (1c-iii-c), NUL; the record is padded
 * to a multiple of 8.  drs_root is that root's object (0 when the root is
 * real; then the fifth string is empty): a controller resolves absolute
 * names, absolute symbolic link targets and ".." at the root against it,
 * as chroot(2) does.  Every length excludes its NUL.  The second path has
 * its own start kind (drs_start2_kind, from its own dirfd and leading
 * '/'; 0 when there is no second path); a hint is present only when
 * DQ_RF_STARTPATH_VALID (path) or DQ_RF_STARTPATH2_VALID (path2) is set.
 * drs_rflags describe the first path's lookup; the second path's own
 * lookup flags are not known when the event is posted.
 *
 * The requester's credential (ux-6, C14): the event header has its user
 * and group ids; the body adds its supplementary groups (cr_groups, not
 * the effective gid) and the privileges the kernel evaluated for this
 * operation.  drs_ngroups group ids (uint32_t) start drs_groupoff bytes
 * from the start of the body, 8-aligned, after the strings and the
 * SETATTR body; at most DQ_NGROUPS_MAX are posted, and DQ_RF_GROUPS_TRUNC
 * says there were more (kern.ngroups raised).  drs_groupoff is 0 when
 * drs_ngroups is.  drs_priv holds DQ_SAPRIV_* bits evaluated on the
 * credential the lookup runs with (the real ids under DQ_RF_REALIDS),
 * for the bits this operation can need only; a bit not evaluated is 0.
 */
struct dq_resolve_body {
	uint32_t	drs_op;			/* DQ_ROP_* */
	uint32_t	drs_rflags;		/* DQ_RF_* */
	uint32_t	drs_start_kind;		/* DQ_START_* */
	uint32_t	drs_flags;		/* DQ_RCLASS_* (D127) */
	uint64_t	drs_start;		/* served start object; 0 */
	uint32_t	drs_mode;		/* open flags, mkdir mode, ... */
	uint32_t	drs_syscall;		/* the requester's syscall number */
	uint64_t	drs_dev;		/* mknod dev */
	uint32_t	drs_start2_kind;
	uint32_t	drs_pathlen;
	uint32_t	drs_path2len;
	uint32_t	drs_startpathlen;
	uint64_t	drs_start2;
	uint64_t	drs_object;		/* a served fd argument */
	int32_t		drs_domain;		/* sockets (1c-ii) */
	int32_t		drs_type;
	int32_t		drs_protocol;
	uint32_t	drs_cmode;		/* creation mode after the umask
						   (was drs_pad0, 1c-iii) */
	uint32_t	drs_startpath2len;	/* path2's start hint */
	uint32_t	drs_accept;		/* DQ_RACCEPT(DQ_RESOLVE_*): the
						   answers this event takes (was
						   drs_pad1, 1c-iii) */
	uint64_t	drs_root;		/* the served root's object, or
						   0 (D184) */
	uint32_t	drs_rootpathlen;	/* its path, the 5th string */
	uint32_t	drs_pad2;		/* 0 */
	/* Unix-illusion rev 8 2.3: appended once, 112 -> 128 bytes. */
	uint32_t	drs_errset;		/* DQ_ES_*: the errnos this event's
						   system call can return (D191) */
	uint32_t	drs_ngroups;		/* supplementary groups posted,
						   <= DQ_NGROUPS_MAX (C14) */
	uint32_t	drs_priv;		/* DQ_SAPRIV_* (C14) */
	uint32_t	drs_groupoff;		/* the group array's offset from
						   the body, or 0 (C14) */
};

/*
 * The largest RESOLVE record (rev 8 2.3): the header, the body, five
 * strings of at most DQ_PATH_MAX bytes each with its NUL (path, path2,
 * the two start hints and the served root) padded to 8, a SETATTR body,
 * and room for DQ_NGROUPS_MAX group ids (ux-6).  A controller reading
 * with a buffer of at least this many bytes never gets ENOBUFS for a
 * RESOLVE event (dq(4), Reading the queue).
 */
#define	DQ_RESOLVE_EVENT_MAX						\
	(sizeof(struct dq_event) +					\
	__align_up(sizeof(struct dq_resolve_body) + 5 * DQ_PATH_MAX, 8) + \
	sizeof(struct dq_setattr_body) +				\
	__align_up(DQ_NGROUPS_MAX * sizeof(uint32_t), 8))

/*
 * Errno sets (drs_errset, D191): which errnos a reply may carry, one set
 * per system call, from sys/dev/dq/dq_errsets_audit.txt (dq_errsets.h is
 * generated from it).  1-63 name lookups, 64 and up object operations.
 * The values are ABI.
 */
#define	DQ_ES_OPEN		1
#define	DQ_ES_STAT		2
#define	DQ_ES_STATFS		3
#define	DQ_ES_PATHCONF		4
#define	DQ_ES_ACCESS		5
#define	DQ_ES_READLINK		6
#define	DQ_ES_REALPATH		7
#define	DQ_ES_GETFH		8
#define	DQ_ES_UNLINK		9
#define	DQ_ES_RMDIR		10
#define	DQ_ES_RENAME		11
#define	DQ_ES_LINK		12
#define	DQ_ES_SYMLINK		13
#define	DQ_ES_MKDIR		14
#define	DQ_ES_MKNOD		15
#define	DQ_ES_MKFIFO		16
#define	DQ_ES_CHMOD		17
#define	DQ_ES_CHOWN		18
#define	DQ_ES_CHFLAGS		19
#define	DQ_ES_UTIMES		20
#define	DQ_ES_TRUNCATE		21
#define	DQ_ES_EXECVE		22
#define	DQ_ES_CONNECT		23
#define	DQ_ES_BIND		24
#define	DQ_ES_SOCKET		25
#define	DQ_ES_SOCKETPAIR	26
#define	DQ_ES_CHDIR		27
#define	DQ_ES_CHROOT		28
#define	DQ_ES_INOTIFY		29
#define	DQ_ES_EXTATTR		30
#define	DQ_ES_ACL		31
#define	DQ_ES_REVOKE		32
#define	DQ_ES_INTERNAL		33	/* a kernel consumer's lookup with
						   no set of its own */
#define	DQ_ES_KTRACE		34
#define	DQ_ES_ACCT		35
#define	DQ_ES_SWAPON		36	/* swapon(2), swapoff(2) */
#define	DQ_ES_KLDLOAD		37
#define	DQ_ES_MOUNT		38	/* mount(2), nmount(2) */
#define	DQ_ES_UNMOUNT		39
#define	DQ_ES_QUOTACTL		40
#define	DQ_ES_JAIL		41
#define	DQ_ES_UNDELETE		42
#define	DQ_ES_MAC		43	/* __mac_get_path, __mac_set_path */
#define	DQ_ES_AUDITCTL		44
#define	DQ_ES_NFSSVC		45
#define	DQ_ES_VERIEXEC		46
#define	DQ_ES_EXTATTRCTL	47
#define	DQ_ES_COREDUMP		48	/* a core file's name (C18) */
#define	DQ_ES_READ		64
#define	DQ_ES_GETATTR		65
#define	DQ_ES_WRITE		66
#define	DQ_ES_SETATTR		67
#define	DQ_ES_FSYNC		68
#define	DQ_ES_FALLOCATE		69
#define	DQ_ES_FSPACECTL		70
#define	DQ_ES_LOCK		71
#define	DQ_ES_IOCTL		72
#define	DQ_ES_READDIR		73
#define	DQ_ES_FEXTATTR		74	/* DQ_OP_EXTATTR: extattr_*_fd(2) (C20) */
#define	DQ_ES_FACL		75	/* DQ_OP_ACL: __acl_*_fd(2) (C20) */
#define	DQ_RACCEPT(k)		(1u << (k))

/* Operations (drs_op). */
#define	DQ_ROP_OPEN		1
#define	DQ_ROP_STAT		2
#define	DQ_ROP_ACCESS		3
#define	DQ_ROP_READLINK		4
#define	DQ_ROP_REALPATH		5
#define	DQ_ROP_GETFH		6
#define	DQ_ROP_UNLINK		7
#define	DQ_ROP_RMDIR		8
#define	DQ_ROP_RENAME		9
#define	DQ_ROP_LINK		10
#define	DQ_ROP_SYMLINK		11
#define	DQ_ROP_MKDIR		12
#define	DQ_ROP_MKNOD		13
#define	DQ_ROP_MKFIFO		14
#define	DQ_ROP_SETATTR		15
#define	DQ_ROP_TRUNCATE		16
#define	DQ_ROP_EXEC		17
#define	DQ_ROP_EXEC_INTERP	18
#define	DQ_ROP_CONNECT		19
#define	DQ_ROP_BIND		20
#define	DQ_ROP_SOCKET		21
#define	DQ_ROP_SOCKETPAIR	22
#define	DQ_ROP_CHDIR		23
#define	DQ_ROP_CHROOT		24
#define	DQ_ROP_INOTIFY		25
#define	DQ_ROP_XATTR		26
#define	DQ_ROP_ACL		27
#define	DQ_ROP_REVOKE		28
#define	DQ_ROP_INTERNAL		29
#define	DQ_ROP_COREDUMP		30	/* a core file's name (ux-8, C18) */
#define	DQ_ROP_MAX		30

/* Lookup flags (drs_rflags). */
#define	DQ_RF_USER		0x00000001	/* user-origin (class 1) */
#define	DQ_RF_STRICTREL		0x00000002	/* capability-mode relative */
#define	DQ_RF_BENEATH		0x00000004	/* O_RESOLVE_BENEATH */
#define	DQ_RF_RINROOT		0x00000008	/* resolve in a scoped root */
#define	DQ_RF_NOFOLLOW		0x00000010
#define	DQ_RF_EMPTYPATH		0x00000020
#define	DQ_RF_FSEARCH		0x00000040
#define	DQ_RF_NOSYMLINKS	0x00000080
#define	DQ_RF_NOMAGICLINKS	0x00000100
#define	DQ_RF_NOXDEV		0x00000200
#define	DQ_RF_TRAILINGSLASH	0x00000400
#define	DQ_RF_STARTPATH_VALID	0x00000800	/* the start hint is present */
#define	DQ_RF_SYMLINK_RESTART	0x00001000	/* re-consulted at an absolute
						   symlink (1c-iii) */
#define	DQ_RF_ABSTRACT		0x00002000	/* AF_UNIX abstract name (1c-ii) */
#define	DQ_RF_KCONSUMER		0x00004000	/* the object goes to the kernel
						   (class 2) */
#define	DQ_RF_STARTPATH2_VALID	0x00008000	/* path2's start hint is present */
#define	DQ_RF_STRICTREL2	0x00010000	/* path2's start is capability-
						   mode or limited-rights
						   relative (1c-iii-b) */
#define	DQ_RF_BENEATH2		0x00020000	/* path2's start descriptor is
						   FD_RESOLVE_BENEATH */
#define	DQ_RF_RESTRICTED_RESTART 0x00040000	/* with DQ_RF_SYMLINK_RESTART:
						   a link met by the real walk
						   of a REALP answer, posted
						   with the original
						   restrictions and served
						   start (K2a) */
#define	DQ_RF_NOINSTALL		0x00080000	/* an open whose file goes to the
						   kernel, not into the table:
						   no answer block (EINVAL) */
#define	DQ_RF_GROUPS_TRUNC	0x00100000	/* the requester has more than
						   DQ_NGROUPS_MAX supplementary
						   groups: the first ones are
						   posted (ux-6, C14) */
#define	DQ_RF_REALIDS		0x00200000	/* the lookup runs with the real
						   uid and gid (dc_uid, dc_gid):
						   access(2), faccessat(2)
						   without AT_EACCESS (C14) */
#define	DQ_RF_OTHERROOT		0x00400000	/* a user-class lookup whose
						   names are not the queue
						   owner's: the requester's
						   root (or Linux ABI root)
						   is not the owner's root,
						   or it is in a jail the
						   owner cannot see (dc_jid
						   0); its absolute names and
						   start hints are relative
						   to that root (C16) */

/* Start kinds (drs_start_kind). */
#define	DQ_START_SERVED		1	/* drs_start names it (1c-iii) */
#define	DQ_START_REAL_CWD	2
#define	DQ_START_REAL_ROOT	3	/* absolute path */
#define	DQ_START_REAL_DIRFD	4
#define	DQ_START_NONE		5	/* sockets */
#define	DQ_START_REAL_SYMDIR	6	/* a relative symlink's directory: a
					   re-consultation of a PASSed lookup
					   (DQ_RF_SYMLINK_RESTART); the hint
					   is that directory (1c-iii-b) */

/* Lookup classes (drs_flags, D127). */
#define	DQ_RCLASS_USER		1	/* the requester's own path */
#define	DQ_RCLASS_KCONSUMER	2	/* a user path for a kernel consumer */
#define	DQ_RCLASS_KERNEL	3	/* a kernel-origin lookup (EXEC_INTERP) */

/*
 * The reply body: struct dq_resolve_reply, then the kind's payload (1c-iii).
 * The kernel publishes the kinds an event accepts in drs_accept; any other
 * kind is EINVAL to the controller and the event stays in flight.
 *
 *	PASS, OK	the reply alone (8 bytes)
 *	FD		+ struct dq_resolve_mint (3976 bytes): a served object
 *			minted at the reply, installed in the requester
 *	ATTR		+ struct dq_resolve_attr (3904): attributes only
 *	LINK		+ struct dq_resolve_attr (S_ISLNK, di_size == drt_len)
 *			+ struct dq_resolve_target (<= 4936)
 *	REAL		+ struct dq_resolve_target (1c-iii-b): an absolute,
 *			normalized real path the lookup continues from
 *	REALP		+ struct dq_resolve_attr (the presented identity of
 *			the result, dra_ident.di_path its view path)
 *			+ struct dq_resolve_target (the real path, as REAL's):
 *			REAL for a restricted lookup from a served start
 *			(K2a; <= 8008)
 *	FD (SYMLINK)	+ struct dq_resolve_mint + struct dq_resolve_target
 *			(the link's target, drt_len == di_size; <= 5008)
 *
 * A target is drt_len bytes, a NUL, and zeros to the next 8-byte boundary;
 * no inner NUL.  An errno reply carries no body.  The reply may be up to
 * MAX(kern.dq.max_io, DQ_RESOLVE_REPLY_MAX) bytes.
 *
 * The answer block (design dq-jail-scope-and-capmode Part C): with
 * DQ_RR_F_LIMITS in drr_flags, the reply ends with a trailer after the
 * kind's payload: dfl_nioctls uint64_t ioctl commands, then
 * dfl_xfer_nioctls more, then struct dq_fd_limits.  It is accepted only
 * for an open (DQ_ROP_OPEN) answered PASS, FD, REAL, REALP or SWAP, never
 * for an open that installs no descriptor (DQ_RF_NOINSTALL); otherwise, or
 * malformed, the reply is EINVAL and the event stays in flight.  The
 * entry the open installs gets, part by part, the tighter of what the
 * kernel installs without a block and the block: rights, fcntl limit and
 * ioctl list as cap_rights_limit(2), cap_fcntls_limit(2) and
 * cap_ioctls_limit(2) leave them; the transfer ceiling as
 * cap_xfer_rights_limit(2) and its relatives; the transfer, close-on-exec
 * and close-on-fork states in the order cap_xfer_limit(2),
 * cap_cloexec_limit(2) and cap_clofork_limit(2) use.  Nothing a block
 * names widens an entry: a part looser than the kernel's is clipped
 * (kern.dq.limits_clipped).  With DQ_FDL_RIGHTS the rights must hold
 * every right the open's own flags need (cap_rights of open(2): CAP_READ,
 * CAP_WRITE, CAP_SEEK, CAP_CREATE, CAP_FTRUNCATE, CAP_FSYNC, CAP_FLOCK,
 * CAP_FEXECVE as drs_mode asks), or the reply is EINVAL before the open
 * creates or truncates anything.  Several answers to one open (a REAL
 * rewrite, a REALP walk's links) accumulate: each block tightens what the
 * earlier ones left.  A part whose flag is clear must be zero.
 */
struct dq_resolve_reply {
	uint32_t	drr_kind;		/* DQ_RESOLVE_* */
	uint32_t	drr_flags;		/* DQ_RR_F_* (was drr_pad0) */
};
#define	DQ_RR_F_LIMITS		0x00000001	/* a dq_fd_limits trailer */
#define	DQ_RR_F_VALID		DQ_RR_F_LIMITS
#define	DQ_RESOLVE_PASS		1
#define	DQ_RESOLVE_FD		2	/* + struct dq_resolve_mint (iii) */
#define	DQ_RESOLVE_ATTR		3	/* (iii) */
#define	DQ_RESOLVE_LINK		4	/* (iii) */
#define	DQ_RESOLVE_OK		5	/* (iii) */
#define	DQ_RESOLVE_REAL		6	/* + struct dq_resolve_target (iii-b) */
#define	DQ_RESOLVE_SWAP		7	/* + struct dq_resolve_swap */
#define	DQ_RESOLVE_REALP	8	/* + struct dq_resolve_attr
					   + struct dq_resolve_target (K2a) */
/*
 * The reply bound.  The largest payload (REALP, 8008 bytes) and the
 * largest trailer (2 x 256 commands and the block, 4160) fit.
 */
#define	DQ_RESOLVE_REPLY_MAX	12288

/*
 * The answer block (DQ_RR_F_LIMITS).  dfl_flags names the parts that
 * apply; a part left out is what the kernel installs anyway.  Rights are
 * built with dfl_rights_version CAP_RIGHTS_VERSION; dfl_nioctls (with
 * DQ_FDL_IOCTLS) and dfl_xfer_nioctls (with DQ_FDL_XFER_IOCTLS) count the
 * commands before the block, at most 256 each.  States are CAP_XFER_*,
 * CAP_CLOEXEC_* and CAP_CLOFORK_* of <sys/capsicum.h>.
 */
#define	DQ_FDL_RIGHTS		0x00000001	/* dfl_rights */
#define	DQ_FDL_FCNTLS		0x00000002	/* dfl_fcntls */
#define	DQ_FDL_IOCTLS		0x00000004	/* the first list */
#define	DQ_FDL_XFER_RIGHTS	0x00000008	/* dfl_xfer_rights: ceiling */
#define	DQ_FDL_XFER_FCNTLS	0x00000010	/* dfl_xfer_fcntls */
#define	DQ_FDL_XFER		0x00000020	/* dfl_xfer_state */
#define	DQ_FDL_CLOEXEC		0x00000040	/* dfl_cloexec_state */
#define	DQ_FDL_CLOFORK		0x00000080	/* dfl_clofork_state */
#define	DQ_FDL_XFER_IOCTLS	0x00000100	/* the second list */
#define	DQ_FDL_VALID		0x000001ff
#define	DQ_FDL_IOCTLS_MAX	256		/* as cap_ioctls_limit(2) */
struct dq_fd_limits {
	uint32_t	dfl_flags;		/* DQ_FDL_* */
	uint32_t	dfl_rights_version;	/* CAP_RIGHTS_VERSION */
	cap_rights_t	dfl_rights;
	cap_rights_t	dfl_xfer_rights;
	uint32_t	dfl_fcntls;		/* CAP_FCNTL_* */
	uint32_t	dfl_xfer_fcntls;
	uint32_t	dfl_nioctls;
	uint8_t		dfl_xfer_state;
	uint8_t		dfl_cloexec_state;
	uint8_t		dfl_clofork_state;
	uint8_t		dfl_pad0;		/* 0 */
	uint32_t	dfl_xfer_nioctls;
	uint32_t	dfl_spare;		/* 0 */
};

/*
 * SWAP: the open file behind drw_fd, a descriptor of the replying
 * process, becomes the result of the program's open(2).  The program then
 * holds the real open file; no later operation on it reaches the queue.
 * Offered (drs_accept) for DQ_ROP_OPEN where FD is.
 *
 * The file must be a vnode file opened for this answer and referenced by
 * nothing else (EBUSY); a regular file or a directory, or any vnode when
 * both it and the request are O_PATH (EOPNOTSUPP otherwise); with the
 * request's access mode and status flags (EFTYPE), opened without
 * O_TRUNC: the kernel truncates for an O_TRUNC request once the program's
 * own write permission is checked.  The entry must be transferable
 * (ENOTCAPABLE); the rights installed are the entry's, limited by its
 * transfer ceiling.  A refused reply consumes nothing and leaves the
 * event in flight.  After a successful reply the replying process closes
 * drw_fd.
 *
 * At completion the program's thread checks its own MAC and DAC
 * permission on the object, as its own open would have; a refusal there
 * is the program's errno and is not reported to the replying process.
 *
 * No pointers: the layout is the same for every controller ABI.
 */
struct dq_resolve_swap {
	int32_t		drw_fd;
	uint32_t	drw_flags;		/* DQ_SWAP_F_* */
	uint64_t	drw_spare[3];		/* 0 */
};
#define	DQ_SWAP_F_NOXFER	0x00000001	/* install as CAP_XFER_NONE */
/*			0x00000002	   reserved */
#define	DQ_SWAP_F_CREATED	0x00000004	/* the file did not exist and
						   was created for this O_CREAT
						   request (EINVAL without
						   O_CREAT): the program's
						   access check is skipped, and
						   the file not truncated, if it
						   is a regular file the
						   program's effective uid owns
						   with no immutable or
						   append-only flag; otherwise
						   the flag is ignored */
#define	DQ_SWAP_F_VALID		(DQ_SWAP_F_NOXFER | DQ_SWAP_F_CREATED)

struct dq_resolve_attr {		/* ATTR, LINK, REALP */
	uint32_t	dra_flags;		/* 0 */
	uint32_t	dra_pad0;
	struct dq_ident_file dra_ident;		/* any S_IFMT; set-id bits allowed */
};

struct dq_resolve_target {		/* LINK, REAL, REALP */
	uint32_t	drt_len;		/* 1..DQ_PATH_MAX-1, NUL excluded */
	uint32_t	drt_pad0;
	char		drt_target[];		/* drt_len bytes, NUL, zero pad */
};

/*
 * FD: the object is minted at the reply.  *drm_objectp receives its id
 * and *drm_reasonp DQ_REASON_NONE (or the refusal reason with EINVAL)
 * before the object is linked; on any later failure of the reply
 * *drm_objectp is undefined (zeroed where possible) and the id is never
 * used.  Native LP64 controllers only (the pointers are native).
 */
struct dq_resolve_mint {		/* stage 1c-iii */
	uint32_t	drm_kind;		/* DQ_KIND_FILE, _DIR, _SYMLINK */
	uint32_t	drm_flags;		/* DQ_MINT_F_WRITE, _CREATED */
	struct dq_ident_file drm_ident;
	struct dq_policy drm_policy;
	uint64_t	*drm_objectp;		/* out, before linking */
	int32_t		*drm_reasonp;		/* optional */
};

/*
 * ATTACH (D138): attach the process named by the process descriptor
 * da_procfd to this queue.  It must be a child that has not exec'd, not
 * already attached, not sharing its pwddesc or descriptor table, holding
 * no descriptor of this queue, and debuggable by the caller.  ATTACH sets
 * P2_NO_NEW_PRIVS on it (D150).  da_rootfd and da_cwdfd (1c-iii-c, D169)
 * are -1 or live served directories (DQ_KIND_DIR) of this queue held by
 * the caller, which become the process's served root and cwd (EINVAL for
 * another descriptor, ENOTDIR for another kind, EIO once revoked); the
 * attachment holds the controller's struct file itself.  With a root and
 * no cwd the cwd is the root (EIO if the root's reference count is
 * exhausted); a cwd must be the root or a served directory under it
 * (EINVAL).  Open directories (D184): with a root, the child's table is
 * held to chroot(2)'s rule exactly (kern.chroot_allow_open_directories,
 * EPERM), so with the default of 1 an unchrooted child keeps its open
 * real directories.  DQ_ATTACH_F_NODIRS, with or without a root, refuses
 * any open real directory instead (EBUSY).  Other da_flags bits are
 * EINVAL.
 */
#define	DQ_ATTACH_F_NODIRS	0x00000001
struct dq_attach_args {
	uint32_t	da_version;
	int32_t		da_procfd;
	int32_t		da_rootfd;		/* -1 or a served DIR */
	int32_t		da_cwdfd;		/* -1 or a served DIR */
	uint32_t	da_flags;		/* DQ_ATTACH_F_* */
	uint32_t	da_pad0;
};
#define	DQ_IOC_ATTACH		_IOW('j', 10, struct dq_attach_args)

/*
 * Served jails (dq(4) "Served jails"): DQ_IOC_JAIL_BIND binds the queue to
 * the jail djb_jailfd names (a jail descriptor with CAP_JAIL_SET whose
 * credential holds PRIV_JAIL_SET), strictly beneath the caller's jail and
 * empty with every jail beneath it.  From then on every process that comes
 * to be in that subtree is attached to this queue.  djb_rootfd, -1 or a
 * served directory of this queue, is every entrant's served root and cwd
 * (the jail must then have no child jails).  DQ_JAIL_F_WAIT sleeps until
 * the subtree is empty instead of EBUSY; DQ_JAIL_F_SETID lets set-id work
 * inside the jail (entrants get no P2_NO_NEW_PRIVS).  Errnos, in order:
 * EINVAL (version, flags, pads, djb_serial nonzero), EPERM (the caller is
 * attached), djb_rootfd's (EBADF, EINVAL, ENOTDIR, EIO), djb_jailfd's
 * (EBADF, ENOTCAPABLE, EINVAL, ENOENT), EPERM (no PRIV_JAIL_SET), ENOENT
 * (not alive), EPERM (not strictly beneath the caller's jail), EBUSY (a
 * live binding on the jail or beneath it, any binding above it), EBUSY (a
 * process or an entry in the subtree; with WAIT: EINTR, ERESTART, or
 * ENOENT when the jail dies), EBUSY (a served root and child jails),
 * ENXIO (the queue is closing).  Out: djb_jid, and djb_serial, the jail
 * record's serial that its DQ_OP_JAIL records carry.
 */
#define	DQ_JAIL_F_WAIT		0x00000008	/* wait for an empty subtree */
#define	DQ_JAIL_F_SETID		0x00000010	/* set-id inside the jail */
#define	DQ_JAIL_F_VALID		(DQ_JAIL_F_WAIT | DQ_JAIL_F_SETID)
struct dq_jail_bind {
	uint32_t	djb_version;		/* DQ_API_VERSION */
	uint32_t	djb_flags;		/* DQ_JAIL_F_* */
	int32_t		djb_jailfd;		/* jail descriptor, CAP_JAIL_SET */
	int32_t		djb_rootfd;		/* -1 or a served DIR of this
						   queue: every entrant's served
						   root and cwd */
	int32_t		djb_jid;		/* out: the jid bound */
	uint32_t	djb_pad0;		/* 0 */
	uint64_t	djb_serial;		/* out: the jail record serial;
						   in: 0 */
};
#define	DQ_IOC_JAIL_BIND	_IOWR('j', 48, struct dq_jail_bind)

/*
 * DQ_OP_JAIL: what a served jail's controller is told (de_id 0, no reply,
 * de_object 0).  CHILD announces a jail: one created beneath a bound jail,
 * posted before the new jail is alive, so before any event from it (a full
 * queue fails the creation, EAGAIN, and no GONE follows); and each jail
 * beneath the bound one at the bind, posted before the bind returns, over
 * the queue depth.  The bound jail itself is announced by the bind's
 * djb_serial.  ENTER: a process entered a bound jail from outside the
 * binding, posted before it returns to user mode, so before its first
 * RESOLVE (the header's dc_jid is the jail it came from).  GONE: an
 * announced jail began dying, its creation failed included; every
 * announced jail gets exactly one GONE, and no other jail gets one.  ENTER
 * and GONE are dropped on a full queue (a gap in de_seq).  Records about one jail carry the same
 * djr_serial, never reused: pair them by it (a jid is only a label, and is
 * reused).  The jail's name, as the binder's jail sees it, follows the
 * structure: djr_namelen bytes, a NUL, zeros to 8 bytes.
 */
#define	DQ_JAIL_CHILD		1	/* created beneath a bound jail */
#define	DQ_JAIL_ENTER		2	/* a process entered from outside */
#define	DQ_JAIL_GONE		3	/* the jail began dying */
struct dq_jail_record {
	uint32_t	djr_kind;		/* DQ_JAIL_* */
	int32_t		djr_jid;		/* the jail this record is about */
	int32_t		djr_parent_jid;		/* CHILD: its parent; else 0 */
	int32_t		djr_pid;		/* ENTER: the entrant; else 0 */
	uint64_t	djr_token[8];		/* ENTER: the entrant's audit
						   token (audit_token_t); else 0 */
	uint32_t	djr_namelen;		/* bytes of name, no NUL */
	uint32_t	djr_pad0;
	uint64_t	djr_serial;		/* the jail record's serial */
	/* name: the jail's hierarchical name, NUL, zeros to 8 bytes */
};

/*
 * Standing rules (dq-standing-decisions, stage 1): answers the queue gives
 * without posting RESOLVE.  A rule names a root (a directory; the lookup's
 * process root must be it), a normalized absolute path under that root,
 * exact or with everything beneath it, the operations it covers and the
 * answer.  A rule is a function of (root, op, open class, class, path text)
 * only.  Among the rules that fit an event the longest path wins.
 *
 * DQ_STANDING_F_LIMITS (design dq-jail-scope-and-capmode Part C, BR2): a
 * PASS rule for DQ_ROP_OPEN only carries an answer block, dqs_limits, as a
 * PASS reply's (Answer blocks in dq(4)); its ioctl commands are
 * dqs_ioctls, the descriptor's dfl_nioctls and then the transfer
 * ceiling's dfl_xfer_nioctls, together at most DQ_FDL_IOCTLS_MAX.  A rule
 * whose block does not cover a matched open's flags does not decide that
 * open: the event is posted.  Without the flag the block and the commands
 * are zero.  The layout before the block is struct dq_standing_rule_v1,
 * still accepted as DQ_IOC_STANDING_ADD_V1.
 *
 * Slice SR-W (standing-rules-write-only-and-destinations.md):
 * DQ_STANDING_F_WRITES limits a rule to write-class events (opens that
 * write, create or truncate; extattr and ACL set and delete; every
 * operation that changes a name or a file).  RENAME and LINK may be named
 * by ERRNO and ASK rules: the source is matched at the consultation, the
 * destination after its lookup, on the directory the walk reached.  A
 * SUBTREE ERRNO rule also refuses a RENAME, RMDIR, UNLINK, SYMLINK or LINK
 * destination whose name is a proper ancestor of its path.  ERRNO and ASK
 * rules match a relative name through its start hint (DQ_RF_STARTPATH_VALID);
 * PASS rules decide absolute names only.
 */
struct dq_standing_rule {
	uint32_t	dqs_version;		/* DQ_API_VERSION */
	uint32_t	dqs_flags;		/* DQ_STANDING_F_* */
	uint32_t	dqs_ops;		/* DQ_STANDING_OP(DQ_ROP_*) only */
	uint32_t	dqs_action;		/* DQ_STANDING_PASS, _ERRNO, _ASK */
	int32_t		dqs_errno;		/* _ERRNO: the answer; else 0 */
	int32_t		dqs_rootfd;		/* a directory, or -1 for the
						   caller's own root */
	uint32_t	dqs_pathlen;		/* NUL excluded */
	uint32_t	dqs_pad0;		/* 0 */
	uint64_t	dqs_id;			/* out */
	char		dqs_path[DQ_PATH_MAX];	/* NUL-terminated */
	struct dq_fd_limits dqs_limits;		/* DQ_STANDING_F_LIMITS */
	uint64_t	dqs_ioctls[DQ_FDL_IOCTLS_MAX];
};
struct dq_standing_rule_v1 {
	uint32_t	dqs_version;
	uint32_t	dqs_flags;
	uint32_t	dqs_ops;
	uint32_t	dqs_action;
	int32_t		dqs_errno;
	int32_t		dqs_rootfd;
	uint32_t	dqs_pathlen;
	uint32_t	dqs_pad0;
	uint64_t	dqs_id;
	char		dqs_path[DQ_PATH_MAX];
};
#define	DQ_STANDING_F_SUBTREE		0x00000001
#define	DQ_STANDING_F_OPEN_WRITE	0x00000002	/* write-class opens */
#define	DQ_STANDING_F_LIMITS		0x00000004	/* dqs_limits applies */
#define	DQ_STANDING_F_WRITES		0x00000008	/* write-class events
							   only (SR-W) */
#define	DQ_STANDING_F_VALID		0x0000000f
#define	DQ_STANDING_OP(rop)		(1u << (rop))
#define	DQ_STANDING_PASS		1
#define	DQ_STANDING_ERRNO		2
#define	DQ_STANDING_ASK			3
#define	DQ_STANDING_MAX			128	/* rules per queue */

#define	DQ_IOC_STANDING_ADD	_IOWR('j', 40, struct dq_standing_rule)
#define	DQ_IOC_STANDING_ADD_V1	_IOWR('j', 40, struct dq_standing_rule_v1)
#define	DQ_IOC_STANDING_DEL	_IOW('j', 41, uint64_t)
#define	DQ_IOC_STANDING_FLUSH	_IO('j', 42)


/*
 * The exec guard (capability-broker-rules.md rev 3.1; dq(4) EXEC GUARD).
 *
 * One process at a time binds its queue as the exec guard queue
 * (EXECGUARD_BIND): an excluded (Core) process whose software authority
 * carries CAP_AUTH_ROLE_EXECGUARD and whose image passes the Veriexec floor,
 * or root on a test kernel (options DQ_TEST_OPEN with
 * debug.dq.unverified_open=1).  With DQ_EXECGUARD_F_PREPARE the binding is
 * prepared, not live, until EXECGUARD_ARM: until then no exec is posted.
 * While it is live, an exec of an unattached process that is not Core and
 * not the guard's own child is held after every MAC check and before the
 * point of no return, and posted as DQ_OP_EXEC_DECIDE (body: struct
 * dq_exec_event, then its strings).  The guard answers with DQ_IOC_REPLY,
 * dr_len 48, dr_data a struct dq_exec_answer: PASS (the exec runs), DENY
 * (it fails with EACCES or EPERM) or ATTACH (the process is attached at
 * its commit to the queue an exec attach token names).  A refused reply
 * leaves the event pending: the guard may answer again within the
 * deadline.  A guard that does not answer by dxe_deadline_ns, or dies,
 * lets the exec run (fail-open; required scopes, which fail closed, come
 * with a later slice).  The binding ends when the guard process exits or
 * executes: its queue dies with it.
 *
 * A Capability Broker (a supervisor whose authority also carries
 * CAP_AUTH_ROLE_DQ_EXECATTACH) mints exec attach tokens for its own queue
 * (EXEC_ATTACH_TOKEN) and hands one to the guard.  A token is only a
 * direction: nothing but the guard's ATTACH answer, OFFER_CHECK and
 * EXEC_FD read it, and every attach rule is applied against the token
 * queue's own credential.  Tokens die with their queue.
 */
struct dq_execguard_bind {
	uint32_t	dgb_version;		/* DQ_API_VERSION */
	int32_t		dgb_jid;		/* must be 0 (reserved hook) */
	uint32_t	dgb_flags;		/* DQ_EXECGUARD_F_* */
	uint32_t	dgb_pad0;
};
#define	DQ_EXECGUARD_F_PREPARE	0x00000001	/* bound, not live until ARM */
#define	DQ_EXECGUARD_F_VALID	(DQ_EXECGUARD_F_PREPARE)

/* WATCH: the jails the guard wants events for; none means every jail. */
#define	DQ_EXECGUARD_WATCH_MAX	16
#define	DQ_WATCH_SUBJAILS	0x00000001
struct dq_execguard_watch {
	uint32_t	dgw_version;		/* DQ_API_VERSION */
	uint32_t	dgw_count;		/* 0: watch every prison */
	int32_t		dgw_jid[DQ_EXECGUARD_WATCH_MAX];
	uint32_t	dgw_flags[DQ_EXECGUARD_WATCH_MAX];	/* DQ_WATCH_* */
};

struct dq_attach_token {
	uint32_t	dat_version;		/* DQ_API_VERSION */
	uint32_t	dat_flags;		/* 0 */
	int32_t		dat_fd;			/* out: the token */
	uint32_t	dat_pad0;
	uint64_t	dat_token_id;		/* out */
	uint64_t	dat_owner_token;	/* out: the queue owner's token */
};
#define	DQ_TOKEN_LIVE		1
#define	DQ_TOKEN_DEAD		2
struct dq_attach_token_info {
	int32_t		dti_fd;			/* in: a token descriptor */
	uint32_t	dti_state;		/* out: DQ_TOKEN_* */
	int32_t		dti_owner_pid;		/* out: at the mint */
	int32_t		dti_owner_jid;
	uint64_t	dti_owner_coalition;	/* 0: none known */
	uint64_t	dti_token_id;
	uint64_t	dti_owner_token;
	uint64_t	dti_owner_imageid;	/* the owner's image id at the
						   mint (audit_token(3)) */
};

/* EXEC_FD: a read-only descriptor of a pending event's image. */
struct dq_exec_fd {
	uint64_t	dxf_event;		/* de_id of a pending EXEC_DECIDE */
	uint32_t	dxf_which;		/* DQ_EXEC_FD_* | SEND_ONCE */
	int32_t		dxf_tokenfd;		/* SEND_ONCE: a Broker's token;
						   else -1 */
	int32_t		dxf_fd;			/* out */
	uint32_t	dxf_pad0;
};
#define	DQ_EXEC_FD_IMAGE	1
#define	DQ_EXEC_FD_NAMED	2		/* the #! script or binmisc file */
#define	DQ_EXEC_FD_MAPPED	3		/* reserved: mapping decisions */
#define	DQ_EXEC_FD_F_SEND_ONCE	0x00000100	/* opened with the token queue's
						   credential, transferable
						   once */

/* OFFER_CHECK: the ATTACH validation of a token, without answering. */
struct dq_exec_offer_check {
	uint64_t	doc_event;		/* de_id of a pending EXEC_DECIDE */
	int32_t		doc_tokenfd;
	uint32_t	doc_result;		/* out: 0 or the ATTACH errno */
};

/* The image and the named file, as the kernel found them. */
struct dq_exec_file {
	uint64_t	def_fsid;
	uint64_t	def_fileid;
	uint64_t	def_gen;
	uint64_t	def_size;
	int64_t		def_mtime_sec;
	int64_t		def_mtime_nsec;
	int64_t		def_ctime_sec;
	int64_t		def_ctime_nsec;
	uint64_t	def_filerev;
	uint32_t	def_mode;
	uint32_t	def_uid;
	uint32_t	def_gid;
	uint32_t	def_flags;		/* chflags(2) */
	uint32_t	def_fp_algo;		/* 0 none, 1 SHA-256, 2 SHA-384,
						   3 SHA-512 (Veriexec) */
	uint32_t	def_mntflags;		/* DQ_EXEC_MNT_* */
	uint8_t		def_fp[64];
};
#define	DQ_EXEC_MNT_STABLE	0x0001
#define	DQ_EXEC_MNT_USER	0x0002
#define	DQ_EXEC_MNT_LOCAL	0x0004
#define	DQ_EXEC_MNT_NOSUID	0x0008
#define	DQ_EXEC_MNT_RDONLY	0x0010

/*
 * DQ_OP_FOLLOW (dq-supervision-follows-responsibility.md 5.1): a process
 * that responsibility_set(2) attributed, before its first exec, to a
 * process attached to this queue became attached to it at that exec's
 * commit, immediately before the old image is torn down.  Queue-level (de_id
 * 0, de_object 0), no reply; posted by the attached process's own thread,
 * so before its new image's first RESOLVE and before the run-time linker's
 * EXEC_INTERP.  Lossy, as a served jail's ENTER: dropped on a full queue (a
 * gap in de_seq; kern.dq.follow.dropped).  The process got the binding only:
 * no served cwd or root, its real directories kept.  Its credential is the
 * one its launcher gave it (a set-id image runs without the id change).
 * Audit-token uniqueids are never reused, so dfr_token names the process
 * alone.
 */
#define	DQ_FOLLOW_F_INHERITED	0x00000001	/* by fork from a follow-pending
						   launcher */
#define	DQ_FOLLOW_F_REQ_SERVED	0x00000002	/* the requester's record had a
						   served cwd or root (this
						   process got none) */
struct dq_follow_record {
	uint32_t	dfr_version;		/* 1 */
	uint32_t	dfr_flags;		/* DQ_FOLLOW_F_* */
	int32_t		dfr_pid;
	int32_t		dfr_ppid;
	uint64_t	dfr_token[8];		/* at the commit (old execgen) */
	uint64_t	dfr_responsible[8];	/* the responsible process, as
						   filled at the attribution */
	uint64_t	dfr_setter[8];		/* the caller of
						   responsibility_set(2) */
	uint32_t	dfr_ruid, dfr_euid, dfr_svuid;
	uint32_t	dfr_rgid, dfr_egid, dfr_svgid;
	int32_t		dfr_jid;		/* the process's jail */
	int32_t		dfr_setter_pid;
	struct dq_exec_file dfr_image;		/* the image being activated */
};
#define	DQ_FOLLOW_VERSION	1

#define	DQ_EXEC_F_SCRIPT	0x00000001	/* the named file is a #! script */
#define	DQ_EXEC_F_BINMISC	0x00000002	/* ... a binmisc image */
#define	DQ_EXEC_F_FEXECVE	0x00000004
#define	DQ_EXEC_F_TRACED	0x00000008
#define	DQ_EXEC_F_SETID		0x00000010	/* the image is set-id for the
						   caller (attached: no
						   privilege) */
#define	DQ_EXEC_F_REQUIRED	0x00000020	/* a required scope matched */
/*	0x00000040	reserved (rev 2.1 SYSTEM) */
#define	DQ_EXEC_F_ARGS_TRUNC	0x00000080
#define	DQ_EXEC_F_ENV_TRUNC	0x00000100
#define	DQ_EXEC_F_GROUPS_TRUNC	0x00000200
#define	DQ_EXEC_F_NAME_UNKNOWN	0x00000400	/* a global name is unknown */
#define	DQ_EXEC_F_NAMED_FD	0x00000800	/* exec'd from a descriptor */
#define	DQ_EXEC_F_BASE_MUTED	0x00001000	/* opted-out guard queue only */
#define	DQ_EXEC_F_CORE_LAUNCHER	0x00002000	/* an excluded process execs */
#define	DQ_EXEC_F_UNSTABLE	0x00004000	/* image not on a stable mount */
#define	DQ_EXEC_F_NAMED_UNSTABLE 0x00008000
#define	DQ_EXEC_F_UNREADABLE	0x00010000	/* DAC would refuse EXEC_FD */
#define	DQ_EXEC_F_NAMED_MUTABLE	0x00020000	/* at least: the script is
						   writable by the caller */
#define	DQ_EXEC_F_TRANSITION	0x00040000	/* MAC transition: ATTACH refused */
#define	DQ_EXEC_F_BASE_RUNNER	0x00080000	/* base code runner */
#define	DQ_EXEC_F_QUEUE_OWNER	0x00100000	/* owns a dq queue: ATTACH refused */
#define	DQ_EXEC_F_ATTACH_ONLY	0x00200000	/* PASS refused */
#define	DQ_EXEC_F_SUPERVISOR_IMAGE 0x00400000	/* the image's authority has
						   CAP_AUTH_ROLE_DQ_SUPERVISOR:
						   ATTACH refused */
/*	0x00800000	reserved (confine CHROOTED) */
#define	DQ_EXEC_F_SUPERVISED	0x01000000	/* an attached (or launched)
						   process's exec, posted to
						   its own queue
						   (DQ_QF_EXECDECIDE): PASS
						   or DENY only; names are
						   relative to the queue
						   owner's root */
#define	DQ_EXEC_ABI_NATIVE	1
#define	DQ_EXEC_ABI_LINUX	2
#define	DQ_EXEC_ELF_DYN		0x0001
#define	DQ_EXEC_ELF_INTERP	0x0002
#define	DQ_EXEC_ELF_FCTL	0x0004
#define	DQ_EXEC_ELF_WXNEEDED	0x0008

/*
 * EXEC_DECIDE body.  The strings follow, each NUL-terminated and counted
 * without its NUL in its _len field: named (as the exec named it), exec
 * (the path in the process's root), image_global, named_global, cwd_global,
 * root_global (global names; empty and DQ_EXEC_F_NAME_UNKNOWN when unknown),
 * jailname, interp (PT_INTERP), then dxe_argv_len bytes of argv strings and
 * dxe_env_len bytes of environment strings (whole strings, NULs included,
 * bounded by kern.dq.exec_args_max: DQ_EXEC_F_*_TRUNC); the record is
 * padded to a multiple of 8.  Credentials and ids are the process's before
 * the exec.
 */
struct dq_exec_event {
	uint32_t	dxe_version;		/* 1 */
	uint32_t	dxe_flags;		/* DQ_EXEC_F_* */
	uint64_t	dxe_scope_id;		/* matching required scope, or 0 */
	uint32_t	dxe_scope_flags;
	uint32_t	dxe_abi;		/* DQ_EXEC_ABI_* */
	struct dq_exec_file dxe_image;
	struct dq_exec_file dxe_named;		/* zero if not #!/binmisc */
	uint16_t	dxe_e_type;
	uint16_t	dxe_e_machine;
	uint32_t	dxe_elf_flags;		/* DQ_EXEC_ELF_* */
	uint32_t	dxe_fctl0;
	uint32_t	dxe_osrel;
	uint32_t	dxe_ruid, dxe_euid, dxe_svuid;
	uint32_t	dxe_rgid, dxe_egid, dxe_svgid;
	uint32_t	dxe_ngroups;		/* total */
	uint32_t	dxe_pad0;
	uint32_t	dxe_groups[16];
	char		dxe_login[40];
	int32_t		dxe_pid, dxe_ppid, dxe_oppid;
	int32_t		dxe_pgid, dxe_sid, dxe_jid;
	int32_t		dxe_responsible_pid;	/* responsibility_set(2) */
	uint32_t	dxe_pad1;
	uint64_t	dxe_tty;		/* NODEV if none */
	uint64_t	dxe_coalition;		/* 0: none known */
	uint64_t	dxe_responsible_coalition;
	uint32_t	dxe_argc, dxe_envc;	/* totals */
	uint32_t	dxe_named_len;
	uint32_t	dxe_exec_len;
	uint32_t	dxe_image_global_len;
	uint32_t	dxe_named_global_len;
	uint32_t	dxe_cwd_global_len;
	uint32_t	dxe_root_global_len;
	uint32_t	dxe_jailname_len;
	uint32_t	dxe_interp_len;
	uint32_t	dxe_argv_len;		/* whole strings, NULs included */
	uint32_t	dxe_env_len;
	uint8_t		dxe_signing[128];	/* reserved: 0 */
	uint64_t	dxe_parent_owner_token;	/* the queue-owner token this
						   process inherited (one
						   generation), or 0 */
	uint64_t	dxe_deadline_ns;	/* CLOCK_MONOTONIC, absolute: when
						   the kernel stops waiting */
	uint8_t		dxe_spare[24];		/* 0 */
};
#define	DQ_EXEC_EVENT_VERSION	1

/* The answer to EXEC_DECIDE (dr_len 48). */
#define	DQ_EXEC_PASS		1
#define	DQ_EXEC_ATTACH		2
#define	DQ_EXEC_DENY		3
#define	DQ_EXEC_A_MUTE		0x00000001	/* the verdict cache (later) */
/*	0x00000002	reserved (rev 2.1 MUTE_ANYRULE) */
#define	DQ_EXEC_A_MUTE_RUNNER	0x00000004	/* allow MUTE of a code runner */
#define	DQ_EXEC_A_NODIRS	0x00000008	/* ATTACH: as DQ_ATTACH_F_NODIRS */
/*			0x00000040	   reserved: DQ_EXEC_A_LIMITS, an answer
					   block for dxa_bootfd (design Part C,
					   Q30), EINVAL until a guard answer
					   installs a descriptor */
#define	DQ_EXEC_A_VALID		(DQ_EXEC_A_MUTE | DQ_EXEC_A_MUTE_RUNNER | \
	    DQ_EXEC_A_NODIRS)
struct dq_exec_answer {
	uint32_t	dxa_verdict;		/* DQ_EXEC_PASS, _ATTACH, _DENY */
	uint32_t	dxa_flags;		/* DQ_EXEC_A_* */
	int32_t		dxa_errno;		/* DENY: EACCES or EPERM; else 0 */
	int32_t		dxa_rootfd;		/* ATTACH: -1 or a directory served
						   by the token's queue */
	int32_t		dxa_cwdfd;		/* ATTACH: -1 or likewise */
	int32_t		dxa_bootfd;		/* -1 */
	uint32_t	dxa_ttl_s;		/* MUTE: 0 = until invalid */
	uint32_t	dxa_pad0;
	int32_t		dxa_tokenfd;		/* ATTACH: an exec attach token;
						   else -1 */
	uint32_t	dxa_pad1;
	uint64_t	dxa_spare;
};

/* EXEC_RESULT body: how a decided exec ended (no reply). */
struct dq_exec_result {
	uint64_t	dxr_event;		/* the EXEC_DECIDE's de_id */
	int32_t		dxr_errno;		/* 0: the image runs */
	uint32_t	dxr_flags;		/* DQ_EXEC_R_* */
	uint64_t	dxr_token_id;		/* ATTACHED: the token's id */
};
#define	DQ_EXEC_R_ATTACHED	0x00000001	/* attached at the commit */
#define	DQ_EXEC_R_FOLLOWED	0x00000002	/* a launched process, attached
						   at the commit (FOLLOW) */

#define	DQ_IOC_EXEC_ATTACH_TOKEN _IOWR('j', 46, struct dq_attach_token)
#define	DQ_IOC_EXEC_TOKEN_INFO	_IOWR('j', 47, struct dq_attach_token_info)
#define	DQ_IOC_EXECGUARD_BIND	_IOW('j', 23, struct dq_execguard_bind)
#define	DQ_IOC_EXECGUARD_WATCH	_IOW('j', 24, struct dq_execguard_watch)
#define	DQ_IOC_EXEC_FD		_IOWR('j', 29, struct dq_exec_fd)
#define	DQ_IOC_EXECGUARD_ARM	_IO('j', 37)
#define	DQ_IOC_EXEC_OFFER_CHECK	_IOWR('j', 38, struct dq_exec_offer_check)

#ifdef _KERNEL
/* The stage 1b-i PUSH layout, before the INVALIDATE range (24 bytes). */
struct dq_push_args_v1 {
	uint32_t	dp_version;
	uint32_t	dp_op;
	uint64_t	dp_object;
	uint32_t	dp_note;
	uint32_t	dp_pad0;
};
#define	DQ_IOC_PUSH_V1		_IOW('j', 9, struct dq_push_args_v1)
_Static_assert(sizeof(struct dq_push_args_v1) == 24, "dq_push_args_v1");
#endif

/* Layout is part of the ABI. */
_Static_assert(sizeof(struct dq_timespec) == 16, "dq_timespec");
_Static_assert(sizeof(struct dq_statfs) == 2192, "dq_statfs");
_Static_assert(sizeof(struct dq_pathconf) == 520, "dq_pathconf");
_Static_assert(sizeof(struct dq_ident_file) == 3888, "dq_ident_file");
_Static_assert(sizeof(struct dq_policy) == 56, "dq_policy");
_Static_assert(sizeof(struct dq_caller) == 48, "dq_caller");
_Static_assert(sizeof(struct dq_event) == 104, "dq_event");
_Static_assert(sizeof(struct dq_read_body) == 16, "dq_read_body");
_Static_assert(sizeof(struct dq_postop_attr) == 72, "dq_postop_attr");
_Static_assert(sizeof(struct dq_resolve_swap) == 32, "dq_resolve_swap");
_Static_assert(sizeof(struct dq_reply) == 32, "dq_reply");
_Static_assert(sizeof(struct dq_mint_args) == 3976, "dq_mint_args");
_Static_assert(sizeof(struct dq_stats) == 144, "dq_stats");
_Static_assert(sizeof(struct dq_interrupt_body) == 8, "dq_interrupt_body");
_Static_assert(sizeof(struct dq_reply_record) == 16, "dq_reply_record");
_Static_assert(sizeof(struct dq_write_body) == 16, "dq_write_body");
_Static_assert(sizeof(struct dq_write_reply) == 16, "dq_write_reply");
_Static_assert(sizeof(struct dq_setattr_body) == 80, "dq_setattr_body");
_Static_assert(sizeof(struct dq_fsync_body) == 8, "dq_fsync_body");
_Static_assert(sizeof(struct dq_fallocate_body) == 16, "dq_fallocate_body");
_Static_assert(sizeof(struct dq_fspacectl_body) == 24, "dq_fspacectl_body");
_Static_assert(sizeof(struct dq_fspacectl_reply) == 16, "dq_fspacectl_reply");
_Static_assert(sizeof(struct dq_lock_body) == 48, "dq_lock_body");
_Static_assert(sizeof(struct dq_lock_reply) == 32, "dq_lock_reply");
_Static_assert(sizeof(struct dq_unlock_all_body) == 16, "dq_unlock_all_body");
_Static_assert(sizeof(struct dq_ioctl_body) == 16, "dq_ioctl_body");
_Static_assert(sizeof(struct dq_stats2) == DQ_STATS2_WORDS * 8 &&
    __offsetof(struct dq_stats2, ds2_reserved) == DQ_STATS2_USED * 8,
    "dq_stats2: DQ_STATS2_USED counts the words before ds2_reserved");
_Static_assert(sizeof(struct dq_stats2) == 400, "dq_stats2");
_Static_assert(sizeof(struct dq_queue_flags) == 16, "dq_queue_flags");
/* The DQ_EXEC_F_* bits are pairwise disjoint: the OR's popcount is theirs. */
#define	DQ_EXEC_F_ALL_DEFINED	(DQ_EXEC_F_SCRIPT | DQ_EXEC_F_BINMISC |	\
	    DQ_EXEC_F_FEXECVE | DQ_EXEC_F_TRACED | DQ_EXEC_F_SETID |		\
	    DQ_EXEC_F_REQUIRED | DQ_EXEC_F_ARGS_TRUNC | DQ_EXEC_F_ENV_TRUNC |	\
	    DQ_EXEC_F_GROUPS_TRUNC | DQ_EXEC_F_NAME_UNKNOWN |			\
	    DQ_EXEC_F_NAMED_FD | DQ_EXEC_F_BASE_MUTED |			\
	    DQ_EXEC_F_CORE_LAUNCHER | DQ_EXEC_F_UNSTABLE |			\
	    DQ_EXEC_F_NAMED_UNSTABLE | DQ_EXEC_F_UNREADABLE |			\
	    DQ_EXEC_F_NAMED_MUTABLE | DQ_EXEC_F_TRANSITION |			\
	    DQ_EXEC_F_BASE_RUNNER | DQ_EXEC_F_QUEUE_OWNER |			\
	    DQ_EXEC_F_ATTACH_ONLY | DQ_EXEC_F_SUPERVISOR_IMAGE |		\
	    DQ_EXEC_F_SUPERVISED)
_Static_assert(__builtin_popcount(DQ_EXEC_F_ALL_DEFINED) == 23,
    "DQ_EXEC_F_* bits overlap");
_Static_assert(sizeof(struct dq_push_args) == 40, "dq_push_args");
_Static_assert(sizeof(struct dq_resolve_body) == 128, "dq_resolve_body");
_Static_assert(__offsetof(struct dq_resolve_body, drs_errset) == 112 &&
    __offsetof(struct dq_resolve_body, drs_ngroups) == 116 &&
    __offsetof(struct dq_resolve_body, drs_priv) == 120 &&
    __offsetof(struct dq_resolve_body, drs_groupoff) == 124,
    "dq_resolve_body: the unix-illusion rev 8 2.3 fields are appended");
_Static_assert(DQ_RESOLVE_EVENT_MAX == 9528, "DQ_RESOLVE_EVENT_MAX");
_Static_assert(__offsetof(struct dq_resolve_body, drs_root) == 96 &&
    __offsetof(struct dq_resolve_body, drs_rootpathlen) == 104 &&
    __offsetof(struct dq_resolve_body, drs_pad2) == 108,
    "dq_resolve_body: the 1c-iii-c served root is appended");
_Static_assert(__offsetof(struct dq_resolve_body, drs_cmode) == 84 &&
    __offsetof(struct dq_resolve_body, drs_startpath2len) == 88 &&
    __offsetof(struct dq_resolve_body, drs_accept) == 92,
    "dq_resolve_body: the 1c-i additions are appended");
_Static_assert(__offsetof(struct dq_setattr_body, dsa_priv) == 28,
    "dq_setattr_body: dsa_priv");
_Static_assert(sizeof(struct dq_resolve_attr) == 3896, "dq_resolve_attr");
_Static_assert(sizeof(struct dq_resolve_target) == 8, "dq_resolve_target");
_Static_assert(sizeof(struct dq_resolve_reply) + sizeof(struct dq_resolve_mint) +
    sizeof(struct dq_resolve_target) + DQ_PATH_MAX <= DQ_RESOLVE_REPLY_MAX,
    "an FD reply fits");
_Static_assert(sizeof(struct dq_resolve_reply) + sizeof(struct dq_resolve_attr) +
    sizeof(struct dq_resolve_target) + DQ_PATH_MAX <= DQ_RESOLVE_REPLY_MAX,
    "a LINK or REALP reply fits");
_Static_assert(sizeof(struct dq_resolve_reply) == 8, "dq_resolve_reply");
_Static_assert(sizeof(struct dq_fd_limits) == 64, "dq_fd_limits");
_Static_assert(sizeof(struct dq_resolve_reply) + sizeof(struct dq_resolve_attr) +
    sizeof(struct dq_resolve_target) + DQ_PATH_MAX +
    2 * DQ_FDL_IOCTLS_MAX * sizeof(uint64_t) + sizeof(struct dq_fd_limits) <=
    DQ_RESOLVE_REPLY_MAX, "a REALP reply with the largest trailer fits");
_Static_assert(sizeof(struct dq_resolve_mint) == 3968, "dq_resolve_mint");
_Static_assert(sizeof(struct dq_attach_args) == 24, "dq_attach_args");
_Static_assert(sizeof(struct dq_jail_bind) == 32, "dq_jail_bind");
_Static_assert(sizeof(struct dq_jail_record) == 96, "dq_jail_record");
_Static_assert(sizeof(struct dq_follow_record) == 400, "dq_follow_record");
_Static_assert(sizeof(struct dq_standing_rule_v1) == 1064,
    "dq_standing_rule_v1");
_Static_assert(sizeof(struct dq_standing_rule) == 1064 +
    sizeof(struct dq_fd_limits) + DQ_FDL_IOCTLS_MAX * sizeof(uint64_t) &&
    __offsetof(struct dq_standing_rule, dqs_limits) == 1064,
    "dq_standing_rule: the block is appended");
_Static_assert(__offsetof(struct dq_standing_rule, dqs_id) == 32 &&
    __offsetof(struct dq_standing_rule, dqs_path) == 40,
    "dq_standing_rule: no padding");
_Static_assert(__offsetof(struct dq_stats2, ds2_full_waits) == 304 &&
    __offsetof(struct dq_stats2, ds2_standing_pass) == 312 &&
    __offsetof(struct dq_stats2, ds2_quota_waiters) == 336 &&
    __offsetof(struct dq_stats2, ds2_implied_failed) == 344 &&
    __offsetof(struct dq_stats2, ds2_holder_scans) == 352 &&
    __offsetof(struct dq_stats2, ds2_reserved) == 360,
    "dq_stats2: the counters, then the reserved words");
_Static_assert(sizeof(struct dq_readdir_body) == 16, "dq_readdir_body");
_Static_assert(sizeof(struct dq_execguard_bind) == 16, "dq_execguard_bind");
_Static_assert(sizeof(struct dq_execguard_watch) == 136, "dq_execguard_watch");
_Static_assert(sizeof(struct dq_attach_token) == 32, "dq_attach_token");
_Static_assert(sizeof(struct dq_attach_token_info) == 48,
    "dq_attach_token_info");
_Static_assert(sizeof(struct dq_exec_fd) == 24, "dq_exec_fd");
_Static_assert(sizeof(struct dq_exec_offer_check) == 16,
    "dq_exec_offer_check");
_Static_assert(sizeof(struct dq_exec_file) == 160, "dq_exec_file");
_Static_assert(sizeof(struct dq_exec_event) == 768, "dq_exec_event");
_Static_assert(__offsetof(struct dq_exec_event, dxe_signing) == 600 &&
    __offsetof(struct dq_exec_event, dxe_parent_owner_token) == 728 &&
    __offsetof(struct dq_exec_event, dxe_deadline_ns) == 736 &&
    __offsetof(struct dq_exec_event, dxe_spare) == 744,
    "dq_exec_event: the rev 3.1 offsets");
_Static_assert(sizeof(struct dq_exec_answer) == 48, "dq_exec_answer");
_Static_assert(sizeof(struct dq_exec_result) == 24, "dq_exec_result");
_Static_assert((DQ_EXEC_A_NODIRS & DQ_ATTACH_F_NODIRS) == 0 &&
    (DQ_EXEC_A_MUTE & DQ_EXEC_A_NODIRS) == 0,
    "an answer's NODIRS is its own bit (F1)");
_Static_assert(sizeof(struct dq_readdir_reply) == 16, "dq_readdir_reply");
_Static_assert(sizeof(struct dq_resolve_reply) + sizeof(struct dq_resolve_mint) +
    sizeof(struct dq_resolve_target) + DQ_PATH_MAX == 5008,
    "the largest FD (SYMLINK) reply");

#pragma pop_macro("dr_data")
#pragma pop_macro("di_rdev")

#endif /* !_DEV_DQ_DQ_H_ */
