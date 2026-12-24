/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * TrustedZFS dataset handles: capability file descriptors over the ZFS
 * management plane.  See docs/trustedzfs-design.md.
 *
 * A handle pins a dataset by (pool guid, dsobj, dataset guid) and carries a
 * rights mask fixed at creation.  Handles are minted by name via an ioctl on
 * /dev/zfs (the only name-based step) and thereafter addressed only through
 * the descriptor; they may be narrowed (ZFD_DERIVE), extended down the
 * namespace (ZFD_OPENAT, subtree handles only), passed over unix sockets,
 * and further confined with cap_rights_limit()/cap_ioctls_limit().
 */

#ifndef _SYS_ZFSHANDLE_H_
#define	_SYS_ZFSHANDLE_H_

#include <sys/ioccom.h>
#include <sys/types.h>

#if !defined(__LP64__)
#error "TrustedZFS is available only with a 64-bit kernel and user ABI"
#endif

#define	ZFSHANDLE_NAME_MAX	256	/* == ZFS_MAX_DATASET_NAME_LEN */

/*
 * Rights.  ZH_PROPS_READ and ZH_EVENT are implicit: they are granted to
 * every handle at mint time and cannot be dropped, since a handle that can
 * be neither inspected nor watched is useless.
 */
#define	ZH_PROPS_READ	0x0000000000000001ULL	/* get props/stat/list */
#define	ZH_PROPS_WRITE	0x0000000000000002ULL	/* set properties */
#define	ZH_SNAPSHOT	0x0000000000000004ULL	/* create snapshots */
#define	ZH_SNAP_DESTROY	0x0000000000000008ULL	/* destroy snapshots */
#define	ZH_ROLLBACK	0x0000000000000010ULL	/* rollback to snapshot */
#define	ZH_CLONE_SRC	0x0000000000000020ULL	/* act as clone origin */
#define	ZH_CREATE	0x0000000000000040ULL	/* create children */
#define	ZH_DESTROY	0x0000000000000080ULL	/* destroy datasets */
#define	ZH_SEND		0x0000000000000100ULL	/* serialize as stream */
#define	ZH_RECV		0x0000000000000200ULL	/* receive streams */
#define	ZH_MOUNT	0x0000000000000400ULL	/* anonymous mount / blkopen */
#define	ZH_HOLD		0x0000000000000800ULL	/* snapshot holds */
#define	ZH_EVENT	0x0000000000001000ULL	/* kqueue (implicit) */
#define	ZH_SCRUB	0x0000000000002000ULL	/* pool handles: scrub ctl */
#define	ZH_RENAME	0x0000000000004000ULL	/* rename datasets */
#define	ZH_PROMOTE	0x0000000000008000ULL	/* promote clones */
#define	ZH_BOOKMARK	0x0000000000010000ULL	/* create bookmarks */
#define	ZH_RELEASE	0x0000000000020000ULL	/* release snapshot holds */

#define	ZH_IMPLICIT_RIGHTS	(ZH_PROPS_READ | ZH_EVENT)
#define	ZH_ALL_RIGHTS		0x000000000003ffffULL

/* Handle flags. */
#define	ZHF_SUBTREE	0x00000001	/* handle covers descendants */
#define	ZHF_SEND_ONCE	0x00000002	/* one successful send per lineage */
#define	ZHF_SEND_CONSUME 0x00000004	/* invalidate lineage after send */
#define	ZHF_ALL		(ZHF_SUBTREE | ZHF_SEND_ONCE | ZHF_SEND_CONSUME)

/*
 * Kernel-enforced operation ceilings.  Unlike cap_ioctls_limit(2), this
 * ceiling belongs to the handle object and is inherited by every descriptor
 * returned from it.  The libtrustedzfs TZFS_OP_* names map directly to these
 * bits.
 */
typedef uint64_t zfd_opset_t;

#define	ZFD_OP_INFO			(UINT64_C(1) << 0)
#define	ZFD_OP_DERIVE			(UINT64_C(1) << 1)
#define	ZFD_OP_OPENAT			(UINT64_C(1) << 2)
#define	ZFD_OP_STAT			(UINT64_C(1) << 3)
#define	ZFD_OP_GET_PROPS		(UINT64_C(1) << 4)
#define	ZFD_OP_GET_ONE_PROP		(UINT64_C(1) << 5)
#define	ZFD_OP_LIST_CHILDREN		(UINT64_C(1) << 6)
#define	ZFD_OP_LIST_SNAPSHOTS		(UINT64_C(1) << 7)
#define	ZFD_OP_HOLDS			(UINT64_C(1) << 8)
#define	ZFD_OP_LIST_BOOKMARKS		(UINT64_C(1) << 9)
#define	ZFD_OP_SET_PROP			(UINT64_C(1) << 10)
#define	ZFD_OP_INHERIT			(UINT64_C(1) << 11)
#define	ZFD_OP_SNAPSHOT			(UINT64_C(1) << 12)
#define	ZFD_OP_BOOKMARK			(UINT64_C(1) << 13)
#define	ZFD_OP_SNAP_DESTROY		(UINT64_C(1) << 14)
#define	ZFD_OP_DESTROY_BOOKMARK		(UINT64_C(1) << 15)
#define	ZFD_OP_ROLLBACK			(UINT64_C(1) << 16)
#define	ZFD_OP_CREATE			(UINT64_C(1) << 17)
#define	ZFD_OP_DESTROY			(UINT64_C(1) << 18)
#define	ZFD_OP_RENAME			(UINT64_C(1) << 19)
#define	ZFD_OP_CLONE			(UINT64_C(1) << 20)
#define	ZFD_OP_PROMOTE			(UINT64_C(1) << 21)
#define	ZFD_OP_SEND			(UINT64_C(1) << 22)
#define	ZFD_OP_RECV			(UINT64_C(1) << 23)
#define	ZFD_OP_HOLD			(UINT64_C(1) << 24)
#define	ZFD_OP_RELEASE			(UINT64_C(1) << 25)
#define	ZFD_OP_BLKOPEN			(UINT64_C(1) << 26)
#define	ZFD_OP_MOUNT			(UINT64_C(1) << 27)
#define	ZFD_OP_UNMOUNT			(UINT64_C(1) << 28)
#define	ZFD_OP_CLONE_SOURCE		(UINT64_C(1) << 30)

#define	ZFD_OP_POOL_STAT		(UINT64_C(1) << 32)
#define	ZFD_OP_POOL_GET_PROPS		(UINT64_C(1) << 33)
#define	ZFD_OP_POOL_SET_PROP		(UINT64_C(1) << 34)
#define	ZFD_OP_POOL_SCRUB		(UINT64_C(1) << 35)
#define	ZFD_OP_POOL_ROOT_OPEN		(UINT64_C(1) << 36)

#define	ZFD_OP_COMMON_ALL	(ZFD_OP_INFO | ZFD_OP_DERIVE)
#define	ZFD_OP_DATASET_ALL	(ZFD_OP_COMMON_ALL | ZFD_OP_OPENAT | \
	ZFD_OP_STAT | ZFD_OP_GET_PROPS | ZFD_OP_GET_ONE_PROP | \
	ZFD_OP_LIST_CHILDREN | ZFD_OP_LIST_SNAPSHOTS | ZFD_OP_HOLDS | \
	ZFD_OP_LIST_BOOKMARKS | ZFD_OP_SET_PROP | ZFD_OP_INHERIT | \
	ZFD_OP_SNAPSHOT | ZFD_OP_BOOKMARK | ZFD_OP_SNAP_DESTROY | \
	ZFD_OP_DESTROY_BOOKMARK | ZFD_OP_ROLLBACK | ZFD_OP_CREATE | \
	ZFD_OP_DESTROY | ZFD_OP_RENAME | ZFD_OP_CLONE | ZFD_OP_PROMOTE | \
	ZFD_OP_SEND | ZFD_OP_RECV | ZFD_OP_HOLD | ZFD_OP_RELEASE | \
	ZFD_OP_BLKOPEN | ZFD_OP_MOUNT | ZFD_OP_UNMOUNT | \
	ZFD_OP_CLONE_SOURCE)
#define	ZFD_OP_POOL_ALL	(ZFD_OP_COMMON_ALL | ZFD_OP_POOL_STAT | \
	ZFD_OP_POOL_GET_PROPS | ZFD_OP_POOL_SET_PROP | ZFD_OP_POOL_SCRUB | \
	ZFD_OP_POOL_ROOT_OPEN)

/*
 * Minting (on /dev/zfs).  Command numbers live above the upstream OpenZFS
 * ioctl vector range and are intercepted in zfsdev_ioctl() before the
 * zfs_iocparm_t envelope check.
 */
struct zfs_dataset_open_args {
	char		zdo_name[ZFSHANDLE_NAME_MAX];	/* in: dataset name */
	uint64_t	zdo_rights;			/* in: ZH_* mask */
	uint32_t	zdo_flags;			/* in: ZHF_* */
	int32_t		zdo_fd;				/* out: handle fd */
};

#define	ZFS_IOC_DATASET_OPEN	_IOWR('Z', 0xf0, struct zfs_dataset_open_args)

/*
 * Pool handles (Phase 4): deliberately thin.  Same descriptor type, pool
 * scope: ZPD_STAT/props/scrub plus the one-way ZPD_ROOT_OPEN bridge down
 * to a dataset handle.  Import/export/vdev surgery are NOT delegable.
 */
struct zfs_pool_open_args {
	char		zpo_name[ZFSHANDLE_NAME_MAX];	/* in: pool name */
	uint64_t	zpo_rights;			/* in: ZH_* mask */
	int32_t		zpo_fd;				/* out: handle fd */
	uint32_t	zpo_pad;
};

#define	ZFS_IOC_POOL_OPEN	_IOWR('Z', 0xf1, struct zfs_pool_open_args)

struct zpd_stat_args {
	uint64_t	zp_guid;		/* out */
	uint64_t	zp_size;		/* out: bytes */
	uint64_t	zp_alloc;		/* out: bytes */
	uint64_t	zp_free;		/* out: bytes */
	uint32_t	zp_state;		/* out: pool_state_t */
	uint32_t	zp_scan_func;		/* out: 0 none, 1 scrub, 2 resilver */
	uint32_t	zp_scan_state;		/* out: dsl_scan_state_t */
	uint32_t	zp_pad;
	uint64_t	zp_scan_examined;	/* out: bytes */
	uint64_t	zp_scan_to_examine;	/* out: bytes */
};

#define	ZPD_SCRUB_STOP	0
#define	ZPD_SCRUB_START	1
#define	ZPD_SCRUB_PAUSE	2

struct zpd_scrub_args {
	uint32_t	zs_cmd;			/* in: ZPD_SCRUB_* */
	uint32_t	zs_pad;
};

struct zpd_root_open_args {
	uint64_t	zr_rights;		/* in: dataset rights subset */
	uint32_t	zr_flags;		/* in: ZHF_* */
	int32_t		zr_fd;			/* out: dataset handle fd */
};

#define	ZPD_STAT	_IOR('z', 0x15, struct zpd_stat_args)
#define	ZPD_GET_PROPS	_IOWR('z', 0x16, struct zfd_get_props_args)
#define	ZPD_SET_PROP	_IOW('z', 0x17, struct zfd_set_prop_args)
#define	ZPD_SCRUB	_IOW('z', 0x18, struct zpd_scrub_args)
#define	ZPD_ROOT_OPEN	_IOWR('z', 0x19, struct zpd_root_open_args)

/*
 * Handle operations (fo_ioctl on the handle fd).  Every command is gated on
 * the rights mask; all of them can additionally be allowlisted per-fd with
 * cap_ioctls_limit(2).
 */
struct zfd_info_args {
	uint64_t	zi_ds_guid;		/* out */
	uint64_t	zi_pool_guid;		/* out */
	uint64_t	zi_rights;		/* out */
	uint32_t	zi_flags;		/* out: ZHF_* */
	uint32_t	zi_valid;		/* out: 0 = invalidated */
	char		zi_name[ZFSHANDLE_NAME_MAX]; /* out: current name */
};

struct zfd_derive_args {
	uint64_t	zd_rights;		/* in: subset of parent */
	int32_t		zd_fd;			/* out: new handle fd */
	uint32_t	zd_pad;
};

struct zfd_limit_args {
	zfd_opset_t	zl_ops;		/* in: subset of current ceiling */
};

struct zfd_openat_args {
	char		zo_relname[ZFSHANDLE_NAME_MAX]; /* in: child or @snap */
	uint64_t	zo_rights;		/* in: subset of parent */
	uint32_t	zo_flags;		/* in: ZHF_* for the child */
	int32_t		zo_fd;			/* out: new handle fd */
};

struct zfd_stat_args {
	uint64_t	zs_ds_guid;		/* out */
	uint64_t	zs_referenced;		/* out: bytes */
	uint64_t	zs_available;		/* out: bytes */
	uint64_t	zs_creation_txg;	/* out */
};

struct zfd_snapshot_args {
	char		zsn_snapname[ZFSHANDLE_NAME_MAX]; /* in: component */
};

struct zfd_rollback_args {
	char		zr_snapname[ZFSHANDLE_NAME_MAX]; /* in: component or "" */
};

struct zfd_get_props_args {
	uint64_t	zgp_buf;		/* in: user buffer address */
	uint64_t	zgp_buflen;		/* in: buffer size */
	uint64_t	zgp_size;		/* out: packed nvlist size */
};

/*
 * Enumeration (implicit ZH_PROPS_READ).  LIST_CHILDREN and LIST_SNAPS
 * return a packed nvlist whose keys are the full dataset/snapshot names
 * (values are boolean_t present), via the same buffer protocol as
 * GET_PROPS: the kernel iterates the whole set, cursor-free from the
 * caller's view.  LIST_CHILDREN requires a subtree handle.  HOLDS and
 * LIST_BOOKMARKS reuse the same struct and protocol.
 */

/* Single-property read: the cheap monitor primitive next to STAT. */
struct zfd_get_one_prop_args {
	char		zgo_name[ZFSHANDLE_NAME_MAX];	/* in: property */
	char		zgo_strval[ZFSHANDLE_NAME_MAX];	/* out: string form */
	uint64_t	zgo_intval;			/* out: numeric form */
	uint32_t	zgo_is_string;			/* out: which is live */
	uint32_t	zgo_source;			/* out: zprop_source_t */
};

struct zfd_inherit_args {
	char		zin_name[ZFSHANDLE_NAME_MAX];	/* in: property */
	uint32_t	zin_received;			/* in: revert to recv'd */
	uint32_t	zin_pad;
};

struct zfd_bookmark_args {
	char		zbm_snapname[ZFSHANDLE_NAME_MAX]; /* in: source snap
			    component; "" if handle is a snapshot handle */
	char		zbm_bookname[ZFSHANDLE_NAME_MAX]; /* in: bookmark
			    component (the part after '#') */
};

struct zfd_set_prop_args {
	char		zsp_name[ZFSHANDLE_NAME_MAX];	/* in: property name */
	char		zsp_strval[ZFSHANDLE_NAME_MAX];	/* in: string value */
	uint64_t	zsp_intval;		/* in: numeric value */
	uint32_t	zsp_is_string;		/* in: which value is live */
	uint32_t	zsp_pad;
};

/* Dataset lifecycle (Phase 2). */
#define	ZFD_TYPE_FILESYSTEM	0
#define	ZFD_TYPE_VOLUME		1

struct zfd_create_args {
	char		zc_relname[ZFSHANDLE_NAME_MAX];	/* in: child name */
	uint32_t	zc_type;		/* in: ZFD_TYPE_* */
	uint32_t	zc_handle_flags;	/* in: ZHF_* for child handle */
	uint64_t	zc_volsize;		/* in: volumes only */
	uint64_t	zc_volblocksize;	/* in: 0 = default */
	int32_t		zc_fd;			/* out: child handle fd */
	uint32_t	zc_pad;
};

struct zfd_destroy_args {
	char		zd_relname[ZFSHANDLE_NAME_MAX]; /* in: "" = self */
};

struct zfd_rename_args {
	char		zr_from[ZFSHANDLE_NAME_MAX];	/* in: descendant name */
	char		zr_to[ZFSHANDLE_NAME_MAX];	/* in: new relative name */
};

struct zfd_clone_args {
	char		zc_relname[ZFSHANDLE_NAME_MAX];	/* in: clone name here */
	char		zc_origin_snap[ZFSHANDLE_NAME_MAX]; /* in: snap component
			    on the origin handle; "" if origin is a snapshot
			    handle already */
	int32_t		zc_origin_fd;		/* in: handle w/ ZH_CLONE_SRC */
	int32_t		zc_fd;			/* out: clone handle fd */
};

/* Streams (Phase 2). */
#define	ZFD_SEND_EMBED		0x01
#define	ZFD_SEND_LARGEBLOCK	0x02
#define	ZFD_SEND_COMPRESS	0x04
#define	ZFD_SEND_RAW		0x08
/*
 * Send-once semantics (enforced in kernel handle state, so they survive
 * SCM_RIGHTS and cannot be evaded by a non-cooperating holder).  The
 * output fd is never touched by the kernel — closing it is the caller's
 * business; these flags govern the SEND right on the handle itself:
 * ZHF_SEND_ONCE is fixed when the handle is minted and, after one successful
 * send in that handle lineage, refuses further sends (EALREADY).
 * ZHF_SEND_CONSUME implies ZHF_SEND_ONCE and additionally invalidates every
 * handle in the lineage after the successful send (ENXIO except INFO).
 */
#define	ZFD_SEND_ALL		(ZFD_SEND_EMBED | ZFD_SEND_LARGEBLOCK | \
	ZFD_SEND_COMPRESS | ZFD_SEND_RAW)

struct zfd_send_args {
	char		zs_snapname[ZFSHANDLE_NAME_MAX]; /* in: snap component;
			    "" if this handle is a snapshot handle */
	char		zs_fromsnap[ZFSHANDLE_NAME_MAX]; /* in: incremental
			    source component, "" = full stream */
	int32_t		zs_out_fd;		/* in: stream sink (CAP_WRITE) */
	uint32_t	zs_flags;		/* in: ZFD_SEND_* */
};

#define	ZFD_BEGIN_RECORD_SIZE	312	/* sizeof(dmu_replay_record_t) */

struct zfd_recv_args {
	char		zr_reltarget[ZFSHANDLE_NAME_MAX]; /* in: "child@snap"
			    or "@snap" */
	int32_t		zr_input_fd;		/* in: stream source (CAP_READ) */
	uint32_t	zr_force;		/* in: rollback target first */
	uint8_t		zr_begin_record[ZFD_BEGIN_RECORD_SIZE]; /* in: the
			    stream's BEGIN record, read by the caller */
};

#define	ZFD_HOLD_TAG_MAX	256

struct zfd_hold_args {
	char		zh_snapname[ZFSHANDLE_NAME_MAX]; /* in: snap component;
			    "" if this handle is a snapshot handle */
	char		zh_tag[ZFD_HOLD_TAG_MAX];	/* in: hold tag */
};

/* zvol data-plane bridge (Phase 3 slice). */
struct zfd_blkopen_args {
	uint32_t	zb_write;		/* in: 0 = read-only */
	int32_t		zb_fd;			/* out: block device fd */
};

/*
 * Anonymous mount (Phase 3): mount the handle's filesystem WITHOUT
 * attaching it to the global namespace and return a directory fd of its
 * root.  The mount is invisible to path lookup; the dirfd (openat/
 * getdirentries/mmap under it) is the only way in.  One anonymous mount
 * per dataset, shared: a later ZFD_MOUNT on any handle to the same dataset
 * joins it.  The handles that mounted or joined and every root dirfd are
 * anchors; ZFD_UNMOUNT or closing the handle drops the handle's anchor,
 * closing a root dirfd drops that one; the last anchor unmounts (forcibly,
 * so any remaining derived descriptors fail).  ".." at the root stays put.
 * One anchor per handle.
 *
 * A claim that finds the dataset's mount in its last anchor's teardown
 * fails EBUSY, or with ZFD_MOUNT_F_WAIT sleeps (interruptibly, with no
 * timeout) until the teardown has ended, then claims afresh.  A mount being
 * unmounted by another route (an unmount by fsid, shutdown) fails EBUSY at
 * once either way: that unmount's end does not end the dataset's entry.
 */
struct zfd_mount_args {
	uint32_t	zm_rdonly;		/* in: 0 = read-write */
	int32_t		zm_fd;			/* out: root directory fd */
	uint32_t	zm_flags;		/* in: ZFD_MOUNT_F_* */
};

#define	ZFD_MOUNT_F_WAIT	0x00000001u	/* wait out a teardown */
#define	ZFD_MOUNT_F_ALL		ZFD_MOUNT_F_WAIT

#define	ZFD_INFO	_IOR('z', 0x01, struct zfd_info_args)
#define	ZFD_DERIVE	_IOWR('z', 0x02, struct zfd_derive_args)
#define	ZFD_OPENAT	_IOWR('z', 0x03, struct zfd_openat_args)
#define	ZFD_STAT	_IOR('z', 0x04, struct zfd_stat_args)
#define	ZFD_SNAPSHOT	_IOW('z', 0x05, struct zfd_snapshot_args)
#define	ZFD_SNAP_DESTROY _IOW('z', 0x06, struct zfd_snapshot_args)
#define	ZFD_ROLLBACK	_IOW('z', 0x07, struct zfd_rollback_args)
#define	ZFD_GET_PROPS	_IOWR('z', 0x08, struct zfd_get_props_args)
#define	ZFD_SET_PROP	_IOW('z', 0x09, struct zfd_set_prop_args)
#define	ZFD_CREATE	_IOWR('z', 0x0a, struct zfd_create_args)
#define	ZFD_DESTROY	_IOW('z', 0x0b, struct zfd_destroy_args)
#define	ZFD_RENAME	_IOW('z', 0x0c, struct zfd_rename_args)
#define	ZFD_CLONE	_IOWR('z', 0x0d, struct zfd_clone_args)
#define	ZFD_SEND	_IOW('z', 0x0e, struct zfd_send_args)
#define	ZFD_RECV	_IOW('z', 0x0f, struct zfd_recv_args)
#define	ZFD_HOLD	_IOW('z', 0x10, struct zfd_hold_args)
#define	ZFD_RELEASE	_IOW('z', 0x11, struct zfd_hold_args)
#define	ZFD_BLKOPEN	_IOWR('z', 0x12, struct zfd_blkopen_args)
#define	ZFD_MOUNT	_IOWR('z', 0x13, struct zfd_mount_args)
#define	ZFD_UNMOUNT	_IO('z', 0x14)
/* 0x15-0x19 reserved for the ZPD_* pool verbs above. */
#define	ZFD_LIST_CHILDREN _IOWR('z', 0x1a, struct zfd_get_props_args)
#define	ZFD_LIST_SNAPS	_IOWR('z', 0x1b, struct zfd_get_props_args)
#define	ZFD_GET_ONE_PROP _IOWR('z', 0x1c, struct zfd_get_one_prop_args)
#define	ZFD_HOLDS	_IOWR('z', 0x1d, struct zfd_get_props_args)
#define	ZFD_INHERIT	_IOW('z', 0x1e, struct zfd_inherit_args)
#define	ZFD_PROMOTE	_IO('z', 0x1f)
#define	ZFD_BOOKMARK	_IOW('z', 0x20, struct zfd_bookmark_args)
#define	ZFD_LIST_BOOKMARKS _IOWR('z', 0x21, struct zfd_get_props_args)
#define	ZFD_DESTROY_BOOKMARK _IOW('z', 0x22, struct zfd_bookmark_args)
/* 0x23-0x24 reserved; blocking name-based waits are intentionally absent. */
#define	ZFD_LIMIT	_IOW('z', 0x25, struct zfd_limit_args)
/* 0x26-0x2e reserved for retired BIP ioctls. */

/* Bound kernel memory used by one cursor-free enumeration operation. */
#define	ZFSHANDLE_ENUM_MAX_ENTRIES	16384

#ifdef _KERNEL
/* Shared immutable command classification; unknown commands have no grant bit. */
static __inline zfd_opset_t
zfd_command_operation(u_long cmd)
{

	switch (cmd) {
	case ZFD_INFO: return (ZFD_OP_INFO);
	case ZFD_DERIVE: return (ZFD_OP_DERIVE);
	case ZFD_OPENAT: return (ZFD_OP_OPENAT);
	case ZFD_STAT: return (ZFD_OP_STAT);
	case ZFD_GET_PROPS: return (ZFD_OP_GET_PROPS);
	case ZFD_GET_ONE_PROP: return (ZFD_OP_GET_ONE_PROP);
	case ZFD_LIST_CHILDREN: return (ZFD_OP_LIST_CHILDREN);
	case ZFD_LIST_SNAPS: return (ZFD_OP_LIST_SNAPSHOTS);
	case ZFD_HOLDS: return (ZFD_OP_HOLDS);
	case ZFD_LIST_BOOKMARKS: return (ZFD_OP_LIST_BOOKMARKS);
	case ZFD_SET_PROP: return (ZFD_OP_SET_PROP);
	case ZFD_INHERIT: return (ZFD_OP_INHERIT);
	case ZFD_SNAPSHOT: return (ZFD_OP_SNAPSHOT);
	case ZFD_BOOKMARK: return (ZFD_OP_BOOKMARK);
	case ZFD_SNAP_DESTROY: return (ZFD_OP_SNAP_DESTROY);
	case ZFD_DESTROY_BOOKMARK: return (ZFD_OP_DESTROY_BOOKMARK);
	case ZFD_ROLLBACK: return (ZFD_OP_ROLLBACK);
	case ZFD_CREATE: return (ZFD_OP_CREATE);
	case ZFD_DESTROY: return (ZFD_OP_DESTROY);
	case ZFD_RENAME: return (ZFD_OP_RENAME);
	case ZFD_CLONE: return (ZFD_OP_CLONE);
	case ZFD_PROMOTE: return (ZFD_OP_PROMOTE);
	case ZFD_SEND: return (ZFD_OP_SEND);
	case ZFD_RECV: return (ZFD_OP_RECV);
	case ZFD_HOLD: return (ZFD_OP_HOLD);
	case ZFD_RELEASE: return (ZFD_OP_RELEASE);
	case ZFD_BLKOPEN: return (ZFD_OP_BLKOPEN);
	case ZFD_MOUNT: return (ZFD_OP_MOUNT);
	case ZFD_UNMOUNT: return (ZFD_OP_UNMOUNT);
	case ZPD_STAT: return (ZFD_OP_POOL_STAT);
	case ZPD_GET_PROPS: return (ZFD_OP_POOL_GET_PROPS);
	case ZPD_SET_PROP: return (ZFD_OP_POOL_SET_PROP);
	case ZPD_SCRUB: return (ZFD_OP_POOL_SCRUB);
	case ZPD_ROOT_OPEN: return (ZFD_OP_POOL_ROOT_OPEN);
	default: return (0);
	}
}

struct thread;

/* Hooks called from the FreeBSD zfs module's /dev/zfs ioctl entry. */
int	zfs_handle_is_mint_ioctl(u_long cmd);
int	zfs_handle_mint_ioctl(u_long cmd, void *arg, struct thread *td);
void	zfs_handle_init(void);
void	zfs_handle_fini(void);
int	zfs_handle_busy(void);
void	zfs_handle_upstream_enter(void);
void	zfs_handle_upstream_exit(void);
void	zfs_handle_mint_enter(void);
void	zfs_handle_mint_exit(void);
#endif

#endif /* !_SYS_ZFSHANDLE_H_ */
