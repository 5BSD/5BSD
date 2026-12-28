#!/bin/sh
#
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
#
# The driver of the DescriptorQueue errno audit (D191): every reviewed row
# list, cut list and skip list (each with its reason), from which
#	sh tools/dq/errset-audit.sh generate sys > sys/dev/dq/dq_errsets_audit.txt
# rebuilds sys/dev/dq/dq_errsets_audit.txt byte for byte; then the header
# and expected modes rebuild dq_errsets.h and dq_errsets.expected.  Man
# rows come from the baseline pages (BASE, a commit of this repository);
# VOP rows from the groups below, each with one cited source line of the
# tree.  Reviews: dq-transparency-2-ux1 reviews 1-4.
#
# usage: errset-audit-rows.sh SRCDIR	(the sys directory)
set -e
[ $# -eq 1 ] || { echo "usage: $0 SRCDIR" >&2; exit 2; }
SYS=$(cd "$1" && pwd)
W=$(cd "$SYS/.." && pwd)
SRC=$W
BASE=3f330ee172d
T=$(cd "$(dirname "$0")" && pwd)/errset-audit.sh

manrows()	# set page
{
	git -C $SRC show $BASE:$2 | awk -v s="$1" -v p="$(basename $2)" '
	    /^\.Sh ERRORS/ { e = 1; next } /^\.Sh/ { e = 0 }
	    e && /^\.It Bq Er/ { if (!($4 in seen)) { seen[$4] = 1;
	        printf("row\t%s\t%s\tman\t%s@%s\n", s, $4, p, "'$BASE'") } }'
}

vop()		# set errno cite...
{
	s=$1; e=$2; shift 2
	printf 'row\t%s\t%s\tvop\t%s\n' "$s" "$e" "$*"
}

code()		# set errno cite...
{
	s=$1; e=$2; shift 2
	printf 'row\t%s\t%s\tcode\t%s\n' "$s" "$e" "$*"
}

# The VOP pass (tools/dq/errset-audit.sh vop: the transitive closure of
# each operation within the file systems), filtered by review.  Not
# carried, as file-system-internal errnos no system call returns:
#	EBADRPC (nfs RPC decoding, mapped), EDOOFUS and EINPROGRESS (lockf
#	internal and asynchronous), EIDRM (ufs dirhash and nfs attribute-cache
#	restarts), ENOSYS (fusefs maps a daemon's "not implemented"), ENOMEM
#	(allocation inside a VOP, outside exec), EALREADY (vfs_write_suspend),
#	ECANCELED (dmu_tx_abort), ECHILD and EDOM (ZFS vdev internals),
#	ERPCMISMATCH (devfs rule parsing), E2BIG (msdosfs pcbmap's and ZFS
#	zap's internal sentinel: consumed by every caller, review 2 (b));
#	ENOLCK outside LOCK (ncl_flush consumes it and retries; softdep);
#	fusefs EAGAIN from fuse_vnode_alloc (LK_NOWAIT only for the
#	readdir prefetch, which consumes it: fuse_internal.c:837); ZFS
#	common-code EAGAIN (dsl_dir_tempreserve_space turns it into
#	ERESTART, dsl_dir.c:1450, which dmu_tx_assign waits out; zap_fat
#	handles its own, zap_fat.c:905/965);
#	ENOATTR only where an attribute is named (EXTATTR, ACL, and OPEN with
#	O_NAMEDATTR, a context rule).
# VOP_SKIP leaves those occurrences out before the first citation is
# chosen, so another path returning the same errno is still cited.
VSKIP="E2BIG:fs/msdosfs E2BIG:contrib/openzfs ENOLCK:ncl_flush EAGAIN:fs/fuse/fuse_node.c EAGAIN:contrib/openzfs/module/zfs ESHUTDOWN:contrib/openzfs ESRCH:dnode_next_offset ESRCH:dnode_next_offset_level ESRCH:dmu_object_next ENAMETOOLONG:fzap_checkname EOVERFLOW:contrib/openzfs/module/zfs/zap.c EOVERFLOW:zap_entry_read EOVERFLOW:zap_entry_read_name EOVERFLOW:zfs_setattr ENAMETOOLONG:mbnambuf_write EFBIG:nfsrpc_writerpc ENOSPC:dnode_hold_impl EEXIST:dnode_hold_impl EBUSY:zfs_ereport_post EBUSY:softdep_sync_buf ENODEV:nfscl_adddevinfo EISDIR:nfscl_getstateid ENAMETOOLONG:dmu_snapshot_list_next EBUSY:zfs_blkptr_verify EBUSY:jwait EFBIG:nfsrpc_readrpc EFBIG:ufs_getlbns EISDIR:zfs_setattr"
# Review 3: the walk stops at a vop_inactive or vop_reclaim implementation
# (the tool), and gives only the own errnos of snapshot automount
# (mount_snapshot: EBUSY, ENODEV and the like) and of an SA lookup
# (sa_lookup_impl: the update path below it is not a lookup's).
export VOP_LEAF="mount_snapshot sa_lookup_impl sa_attr_op zil_commit"
# Not walked at all (review 3): FMA reports and prefetch return nothing to
# the caller; a microzap is upgraded only by an add (the create sets carry
# ENOSPC, EDQUOT and EEXIST by hand rows).
VCUT="zfs_ereport_post dbuf_prefetch dmu_prefetch_dnode mzap_upgrade softdep_prealloc"
# Why the skips above (review 3): ZFS ESHUTDOWN tells dmu_tx_assign or
# txg_wait_synced_flags the pool is suspended, mapped to ERESTART or EIO
# (dmu_tx.c:1263-1295, zfs_vnops.c:1863, zil.c:3295); dnode_next_offset's
# ESRCH is its "no more data" sentinel; dnode_hold_impl's ENOSPC and EEXIST
# are allocation-mode results; softdep_sync_buf's EBUSY is VCHR only;
# nfscl_adddevinfo is pNFS device bookkeeping; nfscl_getstateid's EISDIR
# is for a non-regular file, which read and write never pass;
# dmu_snapshot_list_next's ENAMETOOLONG is a buffer-size check its
# zfsctl caller sizes; zfs_blkptr_verify's EBUSY is BLK_CONFIG_NEEDED_TRY
# only, which arc_read retries with NEEDED (arc.c:6139); jwait's EBUSY is
# MNT_NOWAIT only (a background flush); nfsrpc_readrpc's EFBIG is past
# nm_maxfilesize, which ncl_bioread (the READ row) checks first;
# ufs_getlbns's EFBIG is a block past the largest file, which ffs_write
# and ufs_bmap_seekdata (offset below i_size) check first; zfs_setattr's
# EISDIR truncates a directory, which kern_truncate refuses first and a
# served regular file never is.  softdep_prealloc's ENOSPC reaches only
# ffs_reallocblks, whose failure cluster_write ignores.  dmu_object_next's
# ESRCH is its "no more objects" sentinel; fzap_checkname's ENAMETOOLONG
# checks a zap entry name, which ZFS's internal zaps (FUID, SA registry,
# quota) never exceed (user names are checked by namei first);
# mbnambuf_write's ENAMETOOLONG becomes win2unixfn's bad checksum
# (msdosfs_vnops.c:1684, an entry skipped); nfsrpc_writerpc's EFBIG is past
# nm_maxfilesize, which ncl_write (the WRITE row) checks first.  zap.c's
# EOVERFLOW (zap.c:242) is num_integers < 1, which no FreeBSD caller
# passes (review 4 L2); zap_entry_read's (zap_leaf.c:514) is a stored value
# longer than the caller's buffer, and the ZFS zaps a system call reads
# (directory entries, FUIDs, the SA registry) have fixed value sizes.
# zfs_setattr's EOVERFLOW (zfs_vnops_os.c:2380) is i386-only:
# TIMESPEC_OVERFLOW is a 32-bit check only under __i386__
# (include/os/freebsd/spl/sys/time.h:54-56), and 5BSD builds no i386
# kernel (final check of review 4).
vopx()		# set vop... [-- func...]
{
	s=$1
	VOP_SKIP="$VSKIP $XSKIP" VOP_CUT="$VCUT $XCUT" sh $T vop $SYS "$@" | awk -F '\t' -v s="$s" '
	    $3 ~ /^(EBADRPC|EDOOFUS|EINPROGRESS|EIDRM|ENOSYS|ENOMEM|EALREADY|ECANCELED|ECHILD|EDOM|ERPCMISMATCH|E2BIG)$/ { next }
	    $3 == "ENOLCK" && s != "LOCK" { next }
	    $3 == "ENOATTR" && s != "EXTATTR" && s != "ACL" && s != "FEXTATTR" && s != "FACL" && s != "OPEN" { next }
	    { print }'
}

namei()		# every set whose syscall walks a path
{
	vop $1 EACCES kern/vfs_lookup.c:1715 "(lookup: VEXEC on a directory)"
	vop $1 ENOENT kern/vfs_lookup.c:1598 "(lookup: no such component)"
	vop $1 ENOTDIR kern/vfs_lookup.c:1105 "(lookup: a non-directory component)"
	vop $1 ENAMETOOLONG kern/vfs_lookup.c:1429 "(lookup: NAME_MAX)"
	vop $1 ELOOP kern/vfs_lookup.c:683 "(namei: MAXSYMLINKS)"
	vop $1 EIO kern/vfs_bio.c:4020 "(bufwait: a failed metadata read)"
	vop $1 EINTEGRITY ufs/ffs/ffs_subr.c:294 "(ffs_load_inode: inode check-hash)"
	vop $1 ESTALE fs/nfs/nfs_commonsubs.c:5430 "(nfsclient: stale handle, forced dismount)"
	vop $1 ETIMEDOUT fs/nfs/nfs_commonkrpc.c:1074 "(nfsclient: soft mount timeout)"
	vop $1 EOPNOTSUPP kern/vfs_default.c:163 "(vop_eopnotsupp: a file system without the VOP)"
	fuserows $1
}

# fusefs and nfsclient (review 2 A5, coordinator decision): the errnos the
# kernel itself originates for them are in every set whose operations
# they implement; an errno a fusefs daemon or an NFS server chooses is not
# (it reaches the requester as EIO, as a misbehaving daemon's would).
# unionfs: a lookup of a directory only the lower layer has makes a shadow
# directory on the upper one (union_vnops.c:348-369, unionfs_mkshadowdir
# -> VOP_MKDIR, union_subr.c:998), so any path walk on a unionfs can fail
# as an upper-layer mkdir does (review 3 keeps these).
shadowrows()
{
	for e in ENOSPC EDQUOT EROFS EMLINK EUSERS EEXIST; do
		vop $1 $e fs/unionfs/union_subr.c:998 "(unionfs_mkshadowdir: the upper layer's VOP_MKDIR, from unionfs_lookup, union_vnops.c:348)"
	done
}

# ZFS snapshot automount: a path through .zfs/snapshot/NAME mounts the
# snapshot (zfsctl_snapdir_lookup -> mount_snapshot, zfs_ctldir.c:1017);
# the walk stops at mount_snapshot (review 3), whose own errnos are these.
snaprows()
{
	vop $1 ENODEV contrib/openzfs/module/os/freebsd/spl/spl_vfs.c:142 "(mount_snapshot: vfs_byname_kld found no zfs)"
	vop $1 EBUSY contrib/openzfs/module/os/freebsd/spl/spl_vfs.c:154 "(mount_snapshot: a mount on the directory exists or is in progress)"
}

fuserows()
{
	vop $1 ENOTCONN fs/fuse/fuse_ipc.c:1015 "(fdisp_wait_answ: the daemon died while the request waited)"
	vop $1 ENXIO fs/fuse/fuse_vnops.c:515 "(fuse_isdeadfs: the session is closing)"
}

creates()
{
	vop $1 EISDIR kern/vfs_lookup.c:1109 "(lookup: the degenerate name \"/\" of a CREATE, DELETE or RENAME)"
	vop $1 ENOSPC ufs/ffs/ffs_alloc.c:257 "(ffs_alloc: no free block)"
	vop $1 EDQUOT ufs/ufs/ufs_quota.c:278 "(chkdq: over the block limit)"
	vop $1 EROFS kern/vfs_lookup.c:1651 "(lookup: CREATE/RENAME on a read-only mount)"
}

removes()
{
	creates $1
	vop $1 EBUSY kern/vfs_syscalls.c:2782 "(kern_funlinkat: VV_ROOT; rmdir :5835, rename :5472)"
}

setattrs()
{
	vop $1 ENOSPC contrib/openzfs/module/zfs/dsl_dir.c:1322 "(ZFS dmu tx: no space for the attribute change)"
	vop $1 EDQUOT ufs/ufs/ufs_quota.c:278 "(ufs_chown chkdq; ZFS dsl_dir.c:882)"
	vop $1 EROFS ufs/ufs/ufs_vnops.c:669 "(ufs_setattr: read-only mount)"
}

lookupset()	# name value page[,page] groups... [: vop... [-- func...]]
{
	n=$1; v=$2; pages=$3; shift 3
	printf 'set\t%s\t%s\tlookup\n' "$n" "$v"
	for p in $(echo $pages | tr , ' '); do manrows $n $p; done
	namei $n
	while [ $# -gt 0 ] && [ "$1" != ":" ]; do $1 $n; shift; done
	[ "$1" = ":" ] && shift
	# Branch-only lookup rows (review 3): nfs_lookup's EISDIR is the
	# RENAME branch (nfs_clvnops.c:1463), msdosfs_lookup_ino's EBUSY the
	# DELETE one (msdosfs_lookup.c:498); DELETE is unlink, rmdir and the
	# rename source.
	# ufs_lookup_ino's EISDIR (ufs_lookup.c:629, the target "."),
	# nfs_lookup's EROFS (:1245) are DELETE (or RENAME) only too.
	XSKIP=""
	[ $n = RENAME ] || XSKIP="EISDIR:nfs_lookup"
	case $n in UNLINK|RMDIR|RENAME) ;;
	*) XSKIP="$XSKIP EBUSY:msdosfs_lookup_ino EISDIR:ufs_lookup_ino EROFS:nfs_lookup";;
	esac
	# The setattr VOPs' EISDIR is a size change (ufs_setattr, truncate's).
	# fuse_vnop_advlock's EOVERFLOW (fuse_vnops.c:607) is the SEEK_END
	# branch; an open-time lock (O_EXLOCK, O_SHLOCK) is SEEK_SET.
	case $n in OPEN) XSKIP="$XSKIP EOVERFLOW:fuse_vnop_advlock";; esac
	case $n in CHMOD|CHOWN|CHFLAGS|UTIMES) XSKIP="$XSKIP EISDIR:ufs_setattr EISDIR:nfs_setattr EISDIR:msdosfs_setattr EISDIR:null_setattr EISDIR:tmpfs_chsize EISDIR:fuse_vnop_setattr EISDIR:deextend EISDIR:fuse_vnode_savesize";; esac
	# ncl_bioread's EFBIG is a regular file's offset (nfs_clbio.c:461).
	case $n in READLINK) XSKIP="$XSKIP EFBIG:ncl_bioread";; esac
	# msdosfs_lookup_ino's EISDIR (msdosfs_lookup.c:546) is the RENAME one.
	case $n in RENAME) ;;
	*) XSKIP="$XSKIP EISDIR:msdosfs_lookup_ino";;
	esac
	# zfs_lookup makes an extended-attribute directory only for a named
	# attribute lookup (LOOKUP_XATTR with CREATE_XATTR_DIR).
	case $n in OPEN|EXTATTR) XCUT="";; *) XCUT="zfs_make_xattrdir";; esac
	# Every path walk reaches VOP_LOOKUP (review 2 A1).
	vopx $n lookup cachedlookup "$@"
	XSKIP="" XCUT=""
	shadowrows $n
	snaprows $n
	echo
}

cat <<'EOF'
# The per-syscall errno sets of the DescriptorQueue (unix-illusion plan
# rev 8 section 2.2, D191).  This reviewed file is the source of truth;
# sys/dev/dq/dq_errsets.h and tests/sys/dq/dq_errsets.expected are
# generated from it by tools/dq/errset-audit.sh ("check" confirms both are
# current), and dq_abi_test:errset_matrix holds the kernel to the expected
# file.
#
# A set is what a FreeBSD kernel can return for that system call:
#
#	the ERRORS of its manual page at the pre-dq baseline 3f330ee172d
#	  (rows "man"),
#	| the errnos the in-tree file systems (ufs/ffs, ZFS, tmpfs, nfsclient,
#	  msdosfs) and the generic layer return on the VOPs it reaches (rows
#	  "vop", each citing one source line of dev 6f1081343c2),
#	| the errnos of a non-VOP code path the page omits (rows "code"),
#	- the kernel-only errnos ("kernelonly", with the sets they apply to;
#	  "keep" exempts one set).
#
# The "vop" rows are the transitive closure of each operation's VOPs
# (VOP_LOOKUP and VOP_CACHEDLOOKUP for every path walk) within the file
# systems, the generic layer only through named functions (vaccess,
# extattr_check_cred, lf_advlock), from tools/dq/errset-audit.sh vop.
# Review dropped the internal errnos listed in the generator's filter
# (sentinels the callers consume: msdosfs and ZFS zap E2BIG, fusefs
# prefetch and ZFS dsl/zap EAGAIN, ncl_flush
# ENOLCK; lockf EDOOFUS/EINPROGRESS; dirhash EIDRM; nfs EBADRPC; fusefs
# ENOSYS; VOP ENOMEM; vfs_write_suspend EALREADY; ZFS ECANCELED, ECHILD,
# EDOM; devfs ERPCMISMATCH).
#
# Review 3 (coordinator decision: the sets stay per system call, rev 8
# 2.2): rows the code never returns to the system call are struck.  The
# walk does not enter vop_inactive/vop_reclaim implementations or void
# functions, gives only mount_snapshot's, sa_lookup_impl's, sa_attr_op's
# and zil_commit's own errnos, skips FMA reports, prefetch and microzap
# upgrades, and reads no comments.  Consumed values are skipped where they
# arise: ZFS ESHUTDOWN (dmu_tx_assign, txg_wait_synced_flags), the
# dnode_next_offset/dmu_object_next ESRCH sentinels, dnode_hold_impl's
# allocation-mode ENOSPC/EEXIST, zfs_blkptr_verify's retried EBUSY,
# jwait's and softdep_sync_buf's NOWAIT EBUSY, pNFS device bookkeeping,
# fzap_checkname on internal zap names, msdosfs's bad-checksum
# ENAMETOOLONG, the nfs RPC EFBIG checked first by ncl_bioread/ncl_write.
# Branch-only rows are struck per set: nfs_lookup's RENAME EISDIR,
# msdosfs/ufs/nfs DELETE-only EBUSY/EISDIR/EROFS, the setattr VOPs'
# directory-size EISDIR outside TRUNCATE, ZFS xattr-directory creation
# outside OPEN and EXTATTR.  Kept as real (review 3): the unionfs shadow
# directory rows (a lookup can mkdir on the upper layer) and the snapshot
# automount EBUSY/ENODEV, both hand rows below each lookup set.
#
# fusefs and nfsclient: the errnos the kernel originates for them
# (fusefs ENOTCONN for a dead daemon, ENXIO for a closing session; the
# nfsclient's own errnos) are in every set whose operations they
# implement.  An errno a fusefs daemon or an NFS server chooses is not in
# these sets, but FreeBSD passes it through (audit 2026-12-02 1b): fusefs
# gives the program any daemon errno 1..ELAST (fuse_device.c:642-650; EIO
# only out of range), and the NFS client an NFSv2/v3 status below 10000 as
# the errno itself (nfscl_maperr, nfs_clport.c:1132-1133).  So an object
# presented on such a file system ("presented", by ds_fstypename) has a
# wider set: for fusefs, 1..ELAST without the kernel-only rows of scope
# "all" and of the set itself (a lookup's own refusals, EDEADLK and EXDEV,
# are a daemon's to give); for nfs, the set and the RFC 1813 status list
# ("nfsrow").  The generated header has both (dq_errset_allows_fs), and
# the expected file lists them as "@fusefs" and "@nfs" lines.
#
# Context rules that narrow a set by the event (open flags, a restricted
# lookup) are code, in dq_resolve.c and libdq.c, and are listed at the end
# for the reader.
#
# Directives (tab-separated):
#	set	NAME	VALUE	lookup|object	DQ_ES_NAME = VALUE (dq.h)
#	row	NAME	ERRNO	man|vop|code	citation
#	kernelonly	ERRNO	all|lookup|NAME	reason
#	keep	NAME	ERRNO	reason
#	presented	FSTYPE	rule	a presented file system's wider sets
#	nfsrow	ERRNO	citation	an RFC 1813 status the NFS client passes
#	rop	DQ_ROP_X	NAME	the default set of a lookup operation
#	op	DQ_OP_X	NAME	the set of an object operation
#
# Sets 1-63 are lookups (drs_errset of a RESOLVE event); 64 and up are the
# object operations.  A value is ABI: never renumbered.

kernelonly	EFAULT	all	a bad user address is the kernel's
kernelonly	EBADF	all	descriptors are the kernel's
kernelonly	EMFILE	all	descriptor limits are kernel verdicts (A7)
kernelonly	ENFILE	all	file-table limits are kernel verdicts (A7)
kernelonly	ECAPMODE	all	capability mode is the kernel's
kernelonly	EINTR	all	only the kernel's own wait is interrupted (D193)
kernelonly	ENOTCAPABLE	all	allowed only to a restricted lookup (D158; a context rule)
kernelonly	EDEADLK	lookup	a lookup verdict of the kernel (the controller's own process)
kernelonly	ENOMEM	EXECVE	exec's ENOMEM is the kernel's image activation
kernelonly	EXDEV	lookup	cross-device refusals are the kernel's (D170, D175)
keep	RENAME	EXDEV	another device, the controller's answer
keep	LINK	EXDEV	another device, the controller's answer
kernelonly	EPIPE	WRITE	a regular file never answers it (N5: no SIGPIPE on a controller's word)
kernelonly	EAGAIN	WRITE	a regular file never blocks (rev 8 2.2)
# WRITE keeps ENXIO (review 2, the fusefs/NFS scope decision): rev 8 2.2's
# "a regular file has no device" misses fuse_isdeadfs (fuse_vnops.c:2794)
# and ffs_fsfail_cleanup (ffs_vnops.c:1095), both on a regular file.
kernelonly	EAGAIN	READ	a regular file never blocks
kernelonly	ESPIPE	READ	a served file is seekable (the descriptor checks it)
kernelonly	ESPIPE	FALLOCATE	a served file is seekable
kernelonly	ESPIPE	FSPACECTL	a served file is seekable
kernelonly	EMFILE	LOCK	fcntl(2)'s F_DUPFD errno, no lock's
kernelonly	ESRCH	LOCK	fcntl(2)'s F_SETOWN errno, no lock's
kernelonly	ENOTTY	LOCK	fcntl(2)'s errno for a terminal command, no lock's
kernelonly	EBUSY	LOCK	fcntl(2)'s F_SETOWN errno, no lock's
kernelonly	EPERM	LOCK	fcntl(2)'s F_SETOWN errno, no lock's

presented	fusefs	fuse_device.c:642-650: a daemon's errno 1..ELAST is passed through
presented	nfs	nfs_clport.c:1132-1133 nfscl_maperr: an NFSv2/v3 status below 10000 is the errno
nfsrow	EPERM	RFC 1813 2.6 NFS3ERR_PERM
nfsrow	ENOENT	RFC 1813 2.6 NFS3ERR_NOENT
nfsrow	EIO	RFC 1813 2.6 NFS3ERR_IO
nfsrow	ENXIO	RFC 1813 2.6 NFS3ERR_NXIO
nfsrow	EACCES	RFC 1813 2.6 NFS3ERR_ACCES
nfsrow	EEXIST	RFC 1813 2.6 NFS3ERR_EXIST
nfsrow	EXDEV	RFC 1813 2.6 NFS3ERR_XDEV
nfsrow	ENODEV	RFC 1813 2.6 NFS3ERR_NODEV
nfsrow	ENOTDIR	RFC 1813 2.6 NFS3ERR_NOTDIR
nfsrow	EISDIR	RFC 1813 2.6 NFS3ERR_ISDIR
nfsrow	EINVAL	RFC 1813 2.6 NFS3ERR_INVAL
nfsrow	EFBIG	RFC 1813 2.6 NFS3ERR_FBIG
nfsrow	ENOSPC	RFC 1813 2.6 NFS3ERR_NOSPC
nfsrow	EROFS	RFC 1813 2.6 NFS3ERR_ROFS
nfsrow	EMLINK	RFC 1813 2.6 NFS3ERR_MLINK
nfsrow	ENAMETOOLONG	RFC 1813 2.6 NFS3ERR_NAMETOOLONG
nfsrow	ENOTEMPTY	RFC 1813 2.6 NFS3ERR_NOTEMPTY
nfsrow	EDQUOT	RFC 1813 2.6 NFS3ERR_DQUOT
nfsrow	ESTALE	RFC 1813 2.6 NFS3ERR_STALE
nfsrow	EREMOTE	RFC 1813 2.6 NFS3ERR_REMOTE

EOF

lookupset OPEN 1 lib/libsys/open.2 creates : create open access accessx advlock setattr -- vaccess vn_open_vnode vn_open_cred_impl
code OPEN EEXIST kern/vfs_vnops.c:1328 "(vn_open_cred: O_CREAT|O_EXCL of an existing name; context rule)"
code OPEN ENXIO kern/vfs_vnops.c:3922 "(vn_seekhole, and a device without a driver)"
echo
lookupset STAT 2 lib/libsys/stat.2 : getattr
lookupset STATFS 3 lib/libsys/statfs.2 : statfs -- ffs_statfs zfs_statfs tmpfs_statfs nfs_statfs msdosfs_statfs
lookupset PATHCONF 4 lib/libsys/pathconf.2 : pathconf
lookupset ACCESS 5 lib/libsys/access.2 : access accessx -- vaccess
lookupset READLINK 6 lib/libsys/readlink.2 : readlink
lookupset REALPATH 7 lib/libc/stdlib/realpath.3 : getattr vptocnp
lookupset GETFH 8 lib/libsys/getfh.2 : vptofh
lookupset UNLINK 9 lib/libsys/unlink.2 removes : remove -- vaccess
lookupset RMDIR 10 lib/libsys/rmdir.2 removes : rmdir -- vaccess
lookupset RENAME 11 lib/libsys/rename.2 removes : rename -- vaccess
lookupset LINK 12 lib/libsys/link.2 creates : link -- vaccess
lookupset SYMLINK 13 lib/libsys/symlink.2 creates : symlink -- vaccess
lookupset MKDIR 14 lib/libsys/mkdir.2 creates : mkdir -- vaccess
lookupset MKNOD 15 lib/libsys/mknod.2 creates : mknod -- vaccess
lookupset MKFIFO 16 lib/libsys/mkfifo.2 creates : mknod -- vaccess
lookupset CHMOD 17 lib/libsys/chmod.2 setattrs : setattr -- vaccess
lookupset CHOWN 18 lib/libsys/chown.2 setattrs : setattr -- vaccess
lookupset CHFLAGS 19 lib/libsys/chflags.2 setattrs : setattr -- vaccess
lookupset UTIMES 20 lib/libsys/utimes.2,lib/libsys/utimensat.2 setattrs : setattr -- vaccess
lookupset TRUNCATE 21 lib/libsys/truncate.2 setattrs : setattr -- vaccess
lookupset EXECVE 22 lib/libsys/execve.2 : access accessx open getattr -- vaccess
lookupset CONNECT 23 lib/libsys/connect.2 : access accessx -- vaccess
code CONNECT EPROTOTYPE kern/uipc_usrreq.c:1291 "(unp_connect: a socket of another type)"
echo
lookupset BIND 24 lib/libsys/bind.2 creates : create -- vaccess
printf 'set\tSOCKET\t25\tlookup\n'
manrows SOCKET lib/libsys/socket.2
code SOCKET EOPNOTSUPP kern/uipc_usrreq.c:1623 "(a protocol without the operation)"
echo
printf 'set\tSOCKETPAIR\t26\tlookup\n'
manrows SOCKETPAIR lib/libsys/socketpair.2
code SOCKETPAIR EACCES kern/uipc_syscalls.c:699 "(mac_socket_check_create: a policy's denial)"
code SOCKETPAIR EPERM kern/uipc_syscalls.c:699 "(mac_socket_check_create: a policy's denial)"
code SOCKETPAIR EPROTOTYPE kern/uipc_socket.c:1092 "(socreate_find: a type the protocol lacks)"
code SOCKETPAIR ENOBUFS kern/uipc_socket.c:1118 "(socreate_proto: soalloc failed)"
echo
lookupset CHDIR 27 lib/libsys/chdir.2 : access accessx -- vaccess
lookupset CHROOT 28 lib/libsys/chroot.2 : access accessx -- vaccess
lookupset INOTIFY 29 lib/libsys/inotify.2
lookupset EXTATTR 30 lib/libsys/extattr_get_file.2 setattrs : getextattr setextattr deleteextattr listextattr -- extattr_check_cred
lookupset ACL 31 lib/libc/posix1e/acl_get.3,lib/libc/posix1e/acl_set.3 setattrs : getacl setacl aclcheck -- vaccess vaccess_acl_posix1e vaccess_acl_nfs4
lookupset REVOKE 32 lib/libsys/revoke.2 : getattr revoke
lookupset INTERNAL 33 ""
lookupset KTRACE 34 lib/libsys/ktrace.2 creates : create open
lookupset ACCT 35 lib/libsys/acct.2 : open
vop ACCT EISDIR kern/kern_acct.c:221 "(acct opens FWRITE|O_APPEND: vn_open_vnode, vfs_vnops.c:1483-1485, a directory; review 4 L1)"
lookupset SWAPON 36 lib/libsys/swapon.2 : open
lookupset KLDLOAD 37 lib/libsys/kldload.2 : open
lookupset MOUNT 38 lib/libsys/mount.2
lookupset UNMOUNT 39 lib/libsys/mount.2
lookupset QUOTACTL 40 lib/libsys/quotactl.2
lookupset JAIL 41 lib/libsys/jail.2
lookupset UNDELETE 42 lib/libsys/undelete.2 creates : whiteout
lookupset MAC 43 lib/libc/posix1e/mac_get.3,lib/libc/posix1e/mac_set.3
lookupset AUDITCTL 44 contrib/openbsm/man/auditctl.2 : open
vop AUDITCTL EISDIR security/audit/audit_syscalls.c:827 "(AUDIT_OPEN_FLAGS include a write: vn_open_vnode, vfs_vnops.c:1483-1485, a directory; review 4 L1)"
lookupset NFSSVC 45 lib/libsys/nfssvc.2
lookupset VERIEXEC 46 ""
lookupset EXTATTRCTL 47 lib/libsys/extattr_get_file.2
# The core file of an attached process (C18, ux-8 D202): corefile_open's
# vn_open_cred, O_CREAT | FWRITE | O_NOFOLLOW (and O_EXCL for P_SUGID),
# coredump_vnode.c; core(5) lists no errors.
lookupset COREDUMP 48 "" creates : create open

objset()	# name value
{
	printf 'set\t%s\t%s\tobject\n' "$1" "$2"
}
nfsrows()	# every object operation (rev 8 2.2)
{
	fuserows $1
	vop $1 ESTALE fs/nfs/nfs_commonsubs.c:5430 "(nfsclient: stale handle, forced dismount)"
	vop $1 ETIMEDOUT fs/nfs/nfs_commonkrpc.c:1074 "(nfsclient: soft mount timeout)"
	vop $1 EIO kern/vfs_bio.c:4020 "(bufwait: a failed buffer)"
}
nfsdeferred()	# the write errors an nfsclient flush returns later
{
	for e in EACCES EPERM EFBIG EROFS; do
		vop $1 $e fs/nfsclient/nfs_clvnops.c:3393 "(ncl_flush: a write RPC's error kept in n_error, NWRITEERR; nfs_clbio.c:1771)"
	done
}
objset READ 64
nfsrows READ
code READ EACCES kern/vfs_vnops.c:2315 "(vn_read: mac_vnode_check_read)"
vop READ EINTEGRITY ufs/ffs/ffs_subr.c:294 "(check-hash of the metadata a read walks)"
vop READ EOPNOTSUPP kern/vfs_default.c:163 "(vop_eopnotsupp)"
XSKIP="EROFS:zfs_zaccess_dataset_check"	# a read-only check: no write mask
vopx READ read
XSKIP=""
echo
objset GETATTR 65
nfsrows GETATTR
code GETATTR EACCES security/mac/mac_vfs.c:1093 "(mac_vnode_check_stat, from vn_stat)"
vop GETATTR EINTEGRITY ufs/ffs/ffs_subr.c:294 "(inode check-hash)"
code GETATTR EOVERFLOW kern/vfs_syscalls.c:3227 "(freebsd11_cvtstat: a value stat cannot hold)"
XSKIP="EROFS:zfs_zaccess_dataset_check"	# a read-only check: no write mask
vopx GETATTR getattr
XSKIP=""
echo
objset WRITE 66
nfsrows WRITE
vop WRITE ENOSPC ufs/ffs/ffs_alloc.c:257 "(ffs_alloc)"
vop WRITE EDQUOT ufs/ufs/ufs_quota.c:278 "(chkdq)"
vop WRITE EINTEGRITY ufs/ffs/ffs_subr.c:294 "(check-hash of the metadata a write walks)"
vop WRITE EOPNOTSUPP kern/vfs_default.c:163 "(vop_eopnotsupp)"
XSKIP="EISDIR:msdosfs_write EISDIR:deextend"	# a served file is no directory
vopx WRITE write -- vaccess
XSKIP=""
echo
objset SETATTR 67
nfsrows SETATTR
vop SETATTR EINTEGRITY ufs/ffs/ffs_subr.c:294 "(inode check-hash)"
vop SETATTR EDQUOT ufs/ufs/ufs_quota.c:278 "(ufs_chown chkdq)"
vop SETATTR ENOSPC contrib/openzfs/module/zfs/dsl_dir.c:1322 "(ZFS dmu tx)"
XSKIP="EISDIR:ufs_setattr EISDIR:nfs_setattr EISDIR:msdosfs_setattr EISDIR:null_setattr EISDIR:tmpfs_chsize EISDIR:fuse_vnop_setattr EISDIR:deextend EISDIR:fuse_vnode_savesize"	# a size change of a directory: a served file is none
vopx SETATTR setattr -- vaccess
XSKIP=""
echo
objset FSYNC 68
manrows FSYNC lib/libsys/fsync.2
nfsrows FSYNC
vop FSYNC ENOSPC ufs/ffs/ffs_alloc.c:257 "(ffs_alloc on write-back)"
vop FSYNC EDQUOT ufs/ufs/ufs_quota.c:278 "(chkdq on write-back)"
vop FSYNC EOPNOTSUPP kern/vfs_default.c:163 "(vop_eopnotsupp)"
nfsdeferred FSYNC
vopx FSYNC fsync
echo
objset FALLOCATE 69
manrows FALLOCATE lib/libsys/posix_fallocate.2
nfsrows FALLOCATE
vop FALLOCATE EDQUOT ufs/ufs/ufs_quota.c:278 "(chkdq)"
nfsdeferred FALLOCATE
vopx FALLOCATE allocate
echo
objset FSPACECTL 70
manrows FSPACECTL lib/libsys/fspacectl.2
nfsrows FSPACECTL
nfsdeferred FSPACECTL
vopx FSPACECTL deallocate
echo
objset LOCK 71
manrows LOCK lib/libsys/fcntl.2
manrows LOCK lib/libsys/flock.2
nfsrows LOCK
vopx LOCK advlock advlockasync -- lf_advlock lf_advlockasync
# unionfs_advlock copies a lower-only file up before locking
# (union_vnops.c:2368): the upper layer's create and write errors
# (review 4 finding 1; EEXIST and EROFS come from the walk).
for e in ENOSPC EDQUOT EUSERS; do
	vop LOCK $e fs/unionfs/union_vnops.c:2368 "(unionfs_advlock -> unionfs_copyfile: the upper layer's create and write)"
done
echo
objset IOCTL 72
manrows IOCTL lib/libsys/ioctl.2
nfsrows IOCTL
code IOCTL EPERM kern/vfs_subr.c:5746 "(vaccess VADMIN, an ioctl's own privilege check)"
code IOCTL ENXIO kern/vfs_vnops.c:3922 "(a device without a driver)"
XSKIP="*:fs/devfs *:fs/fdescfs EFBIG:sa_build_layouts EFBIG:sa_resize_spill"	# served kinds are files and directories; review 3
vopx IOCTL ioctl
XSKIP=""
echo
objset READDIR 73
manrows READDIR lib/libsys/getdirentries.2
nfsrows READDIR
code READDIR EACCES kern/vfs_subr.c:5746 "(vaccess: a directory read without VREAD)"
XSKIP="EROFS:zfs_zaccess_dataset_check EFBIG:ncl_bioread"	# a read-only check; ncl_bioread's EFBIG is not VDIR's
vopx READDIR readdir
XSKIP=""
echo
# The object operations EXTATTR and ACL (C20 review 1 L4): the path
# forms' sets without the lookup rows (a descriptor call walks no name,
# so a missing attribute is ENOATTR, never ENOENT).
objset FEXTATTR 74
nfsrows FEXTATTR
setattrs FEXTATTR
vop FEXTATTR EINTEGRITY ufs/ffs/ffs_subr.c:294 "(inode check-hash)"
# ZFS turns its xattr lookups' ENOENT into ENOATTR (zfs_getextattr,
# zfs_vnops_os.c:6108-6116) before the call sees it; ENOENT reaches the
# call through unionfs's copy-up of a set (re-check 1 R1-2); nfscl_maperr's
# ENOENT is an NFS server's status (the nfs rule).
XSKIP="ENOENT:contrib/openzfs ENOENT:nfscl_maperr"
vopx FEXTATTR getextattr setextattr deleteextattr listextattr -- extattr_check_cred
XSKIP=""
echo
objset FACL 75
nfsrows FACL
setattrs FACL
vop FACL EINTEGRITY ufs/ffs/ffs_subr.c:294 "(inode check-hash)"
# nfscl_maperr's ENOENT is an NFS server's status (the nfs rule: a
# server-chosen errno is not in a set).
XSKIP="ENOENT:nfscl_maperr"
vopx FACL getacl setacl aclcheck -- vaccess vaccess_acl_posix1e vaccess_acl_nfs4
XSKIP=""
echo
cat <<'EOF'
# The default set of each lookup operation (dq_intent_enter); the entry
# points of STAT, SETATTR and INTERNAL name theirs (dq_intent_errset), and
# the ledger checks that each does.
rop	DQ_ROP_OPEN	OPEN
rop	DQ_ROP_STAT	STAT
rop	DQ_ROP_ACCESS	ACCESS
rop	DQ_ROP_READLINK	READLINK
rop	DQ_ROP_REALPATH	REALPATH
rop	DQ_ROP_GETFH	GETFH
rop	DQ_ROP_UNLINK	UNLINK
rop	DQ_ROP_RMDIR	RMDIR
rop	DQ_ROP_RENAME	RENAME
rop	DQ_ROP_LINK	LINK
rop	DQ_ROP_SYMLINK	SYMLINK
rop	DQ_ROP_MKDIR	MKDIR
rop	DQ_ROP_MKNOD	MKNOD
rop	DQ_ROP_MKFIFO	MKFIFO
rop	DQ_ROP_SETATTR	CHMOD
rop	DQ_ROP_TRUNCATE	TRUNCATE
rop	DQ_ROP_EXEC	EXECVE
rop	DQ_ROP_EXEC_INTERP	EXECVE
rop	DQ_ROP_CONNECT	CONNECT
rop	DQ_ROP_BIND	BIND
rop	DQ_ROP_SOCKET	SOCKET
rop	DQ_ROP_SOCKETPAIR	SOCKETPAIR
rop	DQ_ROP_CHDIR	CHDIR
rop	DQ_ROP_CHROOT	CHROOT
rop	DQ_ROP_INOTIFY	INOTIFY
rop	DQ_ROP_XATTR	EXTATTR
rop	DQ_ROP_ACL	ACL
rop	DQ_ROP_REVOKE	REVOKE
rop	DQ_ROP_INTERNAL	INTERNAL
rop	DQ_ROP_COREDUMP	COREDUMP

op	DQ_OP_READ	READ
op	DQ_OP_READ_ASYNC	READ
op	DQ_OP_GETATTR	GETATTR
op	DQ_OP_WRITE	WRITE
op	DQ_OP_WRITE_ASYNC	WRITE
op	DQ_OP_SETATTR	SETATTR
op	DQ_OP_FSYNC	FSYNC
op	DQ_OP_FALLOCATE	FALLOCATE
op	DQ_OP_FSPACECTL	FSPACECTL
op	DQ_OP_LOCK	LOCK
op	DQ_OP_IOCTL	IOCTL
op	DQ_OP_READDIR	READDIR
op	DQ_OP_EXTATTR	FEXTATTR
op	DQ_OP_ACL	FACL

# Context rules (code, not sets), each citing the FreeBSD source:
#
# OPEN	EISDIR	only with O_CREAT (any access mode; vfs_vnops.c:1336) or with
#		FWRITE or O_TRUNC and without O_PATH (vfs_vnops.c:1485)
# OPEN	EMLINK	only with O_NOFOLLOW and not O_PATH without O_EXEC
#		(vfs_vnops.c:1474)
# OPEN	EROFS	only with FWRITE, O_TRUNC or O_CREAT (vfs_vnops.c write
#		access; vfs_lookup.c:1651 CREATE of a new name)
# OPEN	EAGAIN	only with O_NONBLOCK and O_EXLOCK or O_SHLOCK
#		(vn_open_vnode_advlock without F_WAIT, vfs_vnops.c:1446)
# OPEN	EEXIST	only with O_CREAT|O_EXCL (vfs_vnops.c:1328)
# any	ENOTCAPABLE	only for a lookup restricted to a subtree (STRICTREL,
#		BENEATH, RINROOT and their path2 forms; D158)
EOF
