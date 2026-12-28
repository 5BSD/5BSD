/*-
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Copyright (c) 1982, 1986, 1989, 1993
 *	The Regents of the University of California.  All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. Neither the name of the University nor the names of its contributors
 *    may be used to endorse or promote products derived from this software
 *    without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */

#ifndef _SYS_FILE_H_
#define	_SYS_FILE_H_

#ifndef _KERNEL
#include <sys/types.h> /* XXX */
#include <sys/fcntl.h>
#include <sys/unistd.h>
#else
#include <sys/errno.h>
#include <sys/_lock.h>
#include <sys/_mutex.h>
#include <sys/_null.h>
#include <sys/queue.h>
#include <sys/refcount.h>
#include <vm/vm.h>

struct filedesc;
struct proc;
struct stat;
struct thread;
struct uio;
struct knote;
struct vnode;
struct nameidata;

#endif /* _KERNEL */

#define	DTYPE_NONE	0	/* not yet initialized */
#define	DTYPE_VNODE	1	/* file */
#define	DTYPE_SOCKET	2	/* communications endpoint */
#define	DTYPE_PIPE	3	/* pipe */
#define	DTYPE_FIFO	4	/* fifo (named pipe) */
#define	DTYPE_KQUEUE	5	/* event queue */
#define	DTYPE_CRYPTO	6	/* crypto */
#define	DTYPE_MQUEUE	7	/* posix message queue */
#define	DTYPE_SHM	8	/* swap-backed shared memory */
#define	DTYPE_SEM	9	/* posix semaphore */
#define	DTYPE_PTS	10	/* pseudo teletype master device */
#define	DTYPE_DEV	11	/* Device specific fd type */
#define	DTYPE_PROCDESC	12	/* process descriptor */
#define	DTYPE_EVENTFD	13	/* eventfd */
#define	DTYPE_TIMERFD	14	/* timerfd */
#define	DTYPE_INOTIFY	15	/* inotify descriptor */
#define	DTYPE_JAILDESC	16	/* jail descriptor */
#define	DTYPE_NTSYNC	17	/* /dev/ntsync */
/* 5BSD-local types start at 128 so new FreeBSD types cannot collide. */
#define	DTYPE_MAC_CAPABILITY	128	/* mac_capability capability descriptor */
#define	DTYPE_ENVFD	129	/* environment value descriptor */
#define	DTYPE_ZFSHANDLE	130	/* TrustedZFS dataset handle */
#define	DTYPE_LINUXPIDFD 131	/* Linux pidfd (compat/linux) */
#define	DTYPE_LINUXSIGNALFD 132	/* Linux signalfd (compat/linux) */
#define	DTYPE_LINUXPERF 133	/* Linux perf event (compat/linux) */
#define	DTYPE_DQ	134	/* DescriptorQueue served object (dev/dq) */
#define	DTYPE_RDOM	135	/* resource domain (rdom(4)) */
#define	DTYPE_AUTHISSUER 136	/* launch authority issuer (auth_issuer(2)) */
#define	DTYPE_LAUNCHGRANT 137	/* launch grant (auth_grant(2)) */
#define	DTYPE_CHANNEL	138	/* channel end, listener, connector (channel(4)) */
#define	DTYPE_IFNET	139	/* network interface (ifnet(2)) */
#define	DTYPE_VNET	140	/* virtual network stack (vnet(2)) */
#define	DTYPE_PGRPDESC	141
#define	DTYPE_SESSDESC	142

#ifdef _KERNEL

struct file;
struct filecaps;
struct acl;
struct flock;
struct kaiocb;
struct kinfo_file;
struct statfs;
struct ucred;
struct vattr;

#define	FOF_OFFSET	0x01	/* Use the offset in uio argument */
#define	FOF_NOLOCK	0x02	/* Do not take FOFFSET_LOCK */
#define	FOF_NEXTOFF_R	0x04	/* Also update f_nextoff[UIO_READ] */
#define	FOF_NEXTOFF_W	0x08	/* Also update f_nextoff[UIO_WRITE] */
#define	FOF_NOUPDATE	0x10	/* Do not update f_offset */
#define	FOF_SYNC	0x20	/* Per-write full synchronous completion */
#define	FOF_DSYNC	0x40	/* Per-write data synchronous completion */
#define	FOF_APPEND	0x80	/* Append this write */
#define	FOF_NOAPPEND	0x100	/* Ignore O_APPEND for this write */
#define	FOF_NOSIGPIPE	0x200	/* Suppress SIGPIPE for this write */
#define	FOF_STREAM	0x400	/* io_uring: ignore stream offsets, poll I/O */
#define	FOF_NBIO	0x800	/* Nonblocking I/O for this operation */
off_t foffset_lock(struct file *fp, int flags);
void foffset_lock_pair(struct file *fp1, off_t *off1p, struct file *fp2,
    off_t *off2p, int flags);
void foffset_lock_uio(struct file *fp, struct uio *uio, int flags);
void foffset_unlock(struct file *fp, off_t val, int flags);
void foffset_unlock_uio(struct file *fp, struct uio *uio, int flags);
void fsetfl_lock(struct file *fp);
void fsetfl_unlock(struct file *fp);

static inline off_t
foffset_get(struct file *fp)
{

	return (foffset_lock(fp, FOF_NOLOCK));
}

typedef int fo_rdwr_t(struct file *fp, struct uio *uio,
		    struct ucred *active_cred, int flags,
		    struct thread *td);
typedef	int fo_truncate_t(struct file *fp, off_t length,
		    struct ucred *active_cred, struct thread *td);
typedef	int fo_ioctl_t(struct file *fp, u_long com, void *data,
		    struct ucred *active_cred, struct thread *td);
typedef	int fo_poll_t(struct file *fp, int events,
		    struct ucred *active_cred, struct thread *td);
typedef	int fo_kqfilter_t(struct file *fp, struct knote *kn);
typedef	int fo_stat_t(struct file *fp, struct stat *sb,
		    struct ucred *active_cred);
typedef	int fo_close_t(struct file *fp, struct thread *td);
typedef	void fo_fdclose_t(struct file *fp, int fd, struct thread *td);
typedef	int fo_chmod_t(struct file *fp, mode_t mode,
		    struct ucred *active_cred, struct thread *td);
typedef	int fo_chown_t(struct file *fp, uid_t uid, gid_t gid,
		    struct ucred *active_cred, struct thread *td);
typedef int fo_sendfile_t(struct file *fp, int sockfd, struct uio *hdr_uio,
		    struct uio *trl_uio, off_t offset, size_t nbytes,
		    off_t *sent, int flags, struct thread *td);
typedef int fo_seek_t(struct file *fp, off_t offset, int whence,
		    struct thread *td);
typedef int fo_fill_kinfo_t(struct file *fp, struct kinfo_file *kif,
		    struct filedesc *fdp);
typedef int fo_mmap_t(struct file *fp, vm_map_t map, vm_offset_t *addr,
		    vm_size_t size, vm_prot_t prot, vm_prot_t cap_maxprot,
		    int flags, vm_ooffset_t foff, struct thread *td);
typedef int fo_aio_queue_t(struct file *fp, struct kaiocb *job);
typedef int fo_add_seals_t(struct file *fp, int flags);
typedef int fo_get_seals_t(struct file *fp, int *flags);
typedef int fo_fallocate_t(struct file *fp, off_t offset, off_t len,
		    struct thread *td);
typedef int fo_fspacectl_t(struct file *fp, int cmd,
		    off_t *offset, off_t *length, int flags,
		    struct ucred *active_cred, struct thread *td);
typedef int fo_cmp_t(struct file *fp, struct file *fp1, struct thread *td);
typedef	int fo_fork_t(struct filedesc *fdp, struct file *fp, struct file **fp1,
		    struct proc *p1, struct thread *td);
typedef int fo_pathconf_t(struct file *fp, int name, long *valuep,
		    struct thread *td);
typedef int fo_statfs_t(struct file *fp, struct statfs *buf,
		    struct thread *td);
typedef int fo_fsync_t(struct file *fp, int mode, struct thread *td);
typedef int fo_setattr_t(struct file *fp, struct vattr *vap,
		    struct ucred *active_cred, struct thread *td);
typedef int fo_fadvise_t(struct file *fp, off_t offset, off_t len,
		    int advice, struct thread *td);
typedef int fo_readdir_t(struct file *fp, struct uio *uio, off_t *basep,
		    struct thread *td);
typedef int fo_copy_file_range_t(struct file *infp, off_t *inoffp,
		    struct file *outfp, off_t *outoffp, size_t *lenp,
		    unsigned int flags, struct thread *td);
typedef int fo_acl_t(struct file *fp, int op, int type, struct acl *aclp,
		    struct thread *td);
typedef int fo_extattr_t(struct file *fp, int op, int attrnamespace,
		    const char *attrname, void *data, size_t nbytes,
		    struct uio *auio, struct thread *td);
typedef int fo_fcntl_t(struct file *fp, int cmd, intptr_t arg,
		    struct thread *td);
typedef int fo_advlock_t(struct file *fp, void *id, int op,
		    struct flock *fl, int flags, struct thread *td);
typedef int fo_spare_t(struct file *fp);

/* fo_extattr operations: set and get use data/nbytes, list uses auio. */
#define	FO_EXTATTR_SET		0
#define	FO_EXTATTR_GET		1
#define	FO_EXTATTR_DELETE	2
#define	FO_EXTATTR_LIST		3

/* fo_acl operations. */
#define	FO_ACL_GET	0	/* __acl_get_fd(2): copy the ACL out to aclp */
#define	FO_ACL_SET	1	/* __acl_set_fd(2): set the ACL from aclp */
#define	FO_ACL_DELETE	2	/* __acl_delete_fd(2) */
#define	FO_ACL_CHECK	3	/* __acl_aclcheck_fd(2): validate aclp */

/* fo_fsync modes. */
#define	FO_FSYNC_FULL	0	/* fsync(2): data and metadata */
#define	FO_FSYNC_DATA	1	/* fdatasync(2): data only */
#define	FO_FSYNC_FS	2	/* the whole filesystem the file is on */
typedef	int fo_flags_t;

struct fileops {
	fo_rdwr_t	*fo_read;
	fo_rdwr_t	*fo_write;
	fo_truncate_t	*fo_truncate;
	fo_ioctl_t	*fo_ioctl;
	fo_poll_t	*fo_poll;
	fo_kqfilter_t	*fo_kqfilter;
	fo_stat_t	*fo_stat;
	fo_close_t	*fo_close;
	fo_fdclose_t	*fo_fdclose;
	fo_chmod_t	*fo_chmod;
	fo_chown_t	*fo_chown;
	fo_sendfile_t	*fo_sendfile;
	fo_seek_t	*fo_seek;
	fo_fill_kinfo_t	*fo_fill_kinfo;
	fo_mmap_t	*fo_mmap;
	fo_aio_queue_t	*fo_aio_queue;
	fo_add_seals_t	*fo_add_seals;
	fo_get_seals_t	*fo_get_seals;
	fo_fallocate_t	*fo_fallocate;
	fo_fspacectl_t	*fo_fspacectl;
	fo_cmp_t	*fo_cmp;
	fo_fork_t	*fo_fork;
	fo_pathconf_t	*fo_pathconf;
	fo_statfs_t	*fo_statfs;
	fo_fsync_t	*fo_fsync;
	fo_setattr_t	*fo_setattr;
	fo_fadvise_t	*fo_fadvise;
	fo_readdir_t	*fo_readdir;
	fo_copy_file_range_t *fo_copy_file_range;
	fo_acl_t	*fo_acl;
	fo_extattr_t	*fo_extattr;
	fo_fcntl_t	*fo_fcntl;
	fo_advlock_t	*fo_advlock;
	fo_spare_t	*fo_spares[4];	/* Spare slots */
	fo_flags_t	fo_flags;	/* DFLAG_* below */
};

#define DFLAG_PASSABLE	0x01	/* may be passed via unix sockets. */
#define DFLAG_SEEKABLE	0x02	/* seekable / nonsequential */
#define	DFLAG_FORK	0x04	/* copy on fork */
#define DFLAG_VNODE_OPENFILE 0x08 /* per-open vnode lifetime */
#define DFLAG_VNODE_NOSHAREDMAP 0x10 /* only private mappings allowed */
#define DFLAG_VNODE_STREAM 0x20 /* no shared file offset */
#define	DFLAG_PRIVWRITE	0x40	/* private mappings are copy-on-write and
				   need no write right on the descriptor */
#define	DFLAG_FLOCK	0x80	/* takes flock(2) locks */
#define	DFLAG_RECLOCK	0x100	/* takes fcntl(2) record locks */
#endif /* _KERNEL */

#if defined(_KERNEL) || defined(_WANT_FILE)
/*
 * Kernel descriptor table.
 * One entry for each open kernel vnode and socket.
 *
 * Below is the list of locks that protects members in struct file.
 *
 * (a) f_vnode lock required (shared allows both reads and writes)
 * (f) updated with atomics and blocking on sleepq
 * (d) cdevpriv_mtx
 * none	not locked
 */

#if __BSD_VISIBLE
struct fadvise_info {
	int		fa_advice;	/* (f) FADV_* type. */
	off_t		fa_start;	/* (f) Region start. */
	off_t		fa_end;		/* (f) Region end. */
};

struct file {
	volatile u_int	f_flag;		/* see fcntl.h */
	volatile u_int 	f_count;	/* reference count */
	void		*f_data;	/* file descriptor specific data */
	const struct fileops *f_ops;	/* File operations */
	struct vnode 	*f_vnode;	/* NULL or applicable vnode */
	struct ucred	*f_cred;	/* associated credentials. */
	short		f_type;		/* descriptor type */
	short		f_vflags;	/* (f) Sleep lock flags for members */
	bool		f_created;	/* open created this file */
	/*
	 *  DTYPE_VNODE specific fields.
	 */
	union {
		int16_t	f_seqcount[2];	/* (a) Count of seq. reads and writes. */
		int	f_pipegen;
		int	f_pdflags;	/* Per-file flags for procdesc. */
	};
	off_t		f_nextoff[2];	/* next expected read/write offset. */
	union {
		struct cdev_privdata *fvn_cdevpriv;
					/* (d) Private data for the cdev. */
		struct fadvise_info *fvn_advice;
	} f_vnun;
	/*
	 *  DFLAG_SEEKABLE specific fields
	 */
	off_t		f_offset;
};

#define	f_cdevpriv	f_vnun.fvn_cdevpriv
#define	f_advice	f_vnun.fvn_advice

#define	FILE_V_FOFFSET_LOCKED		0x0001
#define	FILE_V_FOFFSET_LOCK_WAITING	0x0002
#define	FILE_V_SETFL_LOCKED		0x0004
#define	FILE_V_SETFL_LOCK_WAITING	0x0008
#endif /* __BSD_VISIBLE */

#endif /* _KERNEL || _WANT_FILE */

/*
 * Userland version of struct file, for sysctl
 */
#if __BSD_VISIBLE
struct xfile {
	ksize_t	xf_size;	/* size of struct xfile */
	pid_t	xf_pid;		/* owning process */
	uid_t	xf_uid;		/* effective uid of owning process */
	int	xf_fd;		/* descriptor number */
	int	_xf_int_pad1;
	kvaddr_t xf_file;	/* address of struct file */
	short	xf_type;	/* descriptor type */
	short	_xf_short_pad1;
	int	xf_count;	/* reference count */
	int	xf_msgcount;	/* references from message queue */
	int	_xf_int_pad2;
	off_t	xf_offset;	/* file offset */
	kvaddr_t xf_data;	/* file descriptor specific data */
	kvaddr_t xf_vnode;	/* vnode pointer */
	u_int	xf_flag;	/* flags (see fcntl.h) */
	int	_xf_int_pad3;
	int64_t	_xf_int64_pad[6];
};
#endif /* __BSD_VISIBLE */

#ifdef _KERNEL

extern const struct fileops vnops;
extern const struct fileops badfileops;
extern const struct fileops path_fileops;
extern const struct fileops socketops;

/*
 * An O_PATH descriptor, whichever table answers for it: path_fileops for a
 * vnode, the descriptor queue's own for a served file.
 */
#define	FILE_IS_OPATH(fp)						\
	((fp)->f_ops == &path_fileops ||				\
	    ((fp)->f_type == DTYPE_DQ && ((fp)->f_flag & O_PATH) != 0))

extern int maxfiles;		/* kernel limit on number of open files */
extern int maxfilesperproc;	/* per process limit on number of open files */

int fget(struct thread *td, int fd, const cap_rights_t *rightsp,
    struct file **fpp);
int fget_mmap(struct thread *td, int fd, const cap_rights_t *rightsp,
    vm_prot_t *maxprotp, uint8_t *fde_flagsp, struct file **fpp);
int fget_read(struct thread *td, int fd, const cap_rights_t *rightsp,
    struct file **fpp);
int fget_write(struct thread *td, int fd, const cap_rights_t *rightsp,
    struct file **fpp);
int fget_fcntl(struct thread *td, int fd, const cap_rights_t *rightsp,
    int needfcntl, struct file **fpp);
int _fdrop(struct file *fp, struct thread *td);
int fget_remote(struct thread *td, struct proc *p, int fd,
    struct filecaps *fcaps, uint8_t *fd_flags, struct file **fpp);
int fdup_remote(struct thread *td, struct proc *p, int fd, int flags,
    int *newfdp);
int fget_remote_foreach(struct thread *td, struct proc *p,
    int (*fn)(struct proc *, int, struct file *, void *), void *arg);

fo_rdwr_t	invfo_rdwr;
fo_truncate_t	invfo_truncate;
fo_ioctl_t	invfo_ioctl;
fo_poll_t	invfo_poll;
fo_kqfilter_t	invfo_kqfilter;
fo_chmod_t	invfo_chmod;
fo_chown_t	invfo_chown;
fo_sendfile_t	invfo_sendfile;
fo_pathconf_t	invfo_pathconf;
fo_statfs_t	invfo_statfs;
fo_fsync_t	invfo_fsync;
fo_setattr_t	invfo_setattr;
int file_setattr_direct(struct file *, struct vattr *, struct ucred *,
	    struct thread *);
/* The write size limits (RLIMIT_FSIZE, maxfsz) with no vnode: vfs_vnops.c. */
int rlimit_fsize_check(off_t offset, ssize_t *resid, off_t maxfsz, bool adj,
	    struct thread *td);
fo_fadvise_t	invfo_fadvise;
fo_readdir_t	invfo_readdir;
fo_copy_file_range_t invfo_copy_file_range;
fo_acl_t	invfo_acl;
fo_extattr_t	invfo_extattr;
fo_fcntl_t	invfo_fcntl;
fo_advlock_t	invfo_advlock;
fo_stat_t	vn_statfile;
fo_sendfile_t	vn_sendfile;
fo_seek_t	vn_seek;
fo_fill_kinfo_t	vn_fill_kinfo;
fo_kqfilter_t	vn_kqfilter_opath;
fo_pathconf_t	vn_pathconf;
fo_statfs_t	vn_statfs;
fo_fsync_t	vn_fsync;
fo_setattr_t	vn_setattr;
fo_fadvise_t	vn_fadvise;
fo_readdir_t	vn_readdir;
fo_copy_file_range_t vn_copy_range;
fo_copy_file_range_t file_generic_copy_range;
fo_acl_t	vn_acl;
fo_extattr_t	vn_extattr;
fo_fcntl_t	vn_fcntl;
fo_advlock_t	vn_advlock;
/*
 * For descriptor types that carry a vnode only on some creation paths
 * (FIFOs and anonymous pipes, pseudo-terminal masters, linuxkpi files): the
 * vn_* answer when the vnode is there, the type-neutral default when it is
 * not.
 */
fo_pathconf_t	vn_pathconf_opt;
fo_statfs_t	vn_statfs_opt;
fo_fsync_t	vn_fsync_opt;
fo_setattr_t	vn_setattr_opt;
fo_readdir_t	vn_readdir_opt;
fo_acl_t	vn_acl_opt;
fo_extattr_t	vn_extattr_opt;
int vn_fill_kinfo_vnode(struct vnode *vp, struct kinfo_file *kif);
int file_kcmp_generic(struct file *fp1, struct file *fp2, struct thread *td);

void finit(struct file *, u_int, short, void *, const struct fileops *);
void finit_vnode(struct file *, u_int, void *, const struct fileops *);
int fgetvp(struct thread *td, int fd, const cap_rights_t *rightsp,
    struct vnode **vpp);
int fgetvp_exec(struct thread *td, int fd, const cap_rights_t *rightsp,
    struct vnode **vpp);
int fgetvp_rights(struct thread *td, int fd, const cap_rights_t *needrightsp,
    struct filecaps *havecaps, struct vnode **vpp);
int fgetvp_read(struct thread *td, int fd, const cap_rights_t *rightsp,
    struct vnode **vpp);
int fgetvp_write(struct thread *td, int fd, const cap_rights_t *rightsp,
    struct vnode **vpp);
int fgetvp_lookup_smr(struct nameidata *ndp, struct vnode **vpp, int *flagsp);
int fgetvp_lookup(struct nameidata *ndp, struct vnode **vpp);
int fgetvp_lookup_start(struct nameidata *ndp, struct vnode **vpp,
    struct file **dqfpp);

static __inline __result_use_check bool
fhold(struct file *fp)
{
	return (refcount_acquire_checked(&fp->f_count));
}

#define	fdrop(fp, td)		({				\
	struct file *_fp;					\
	int _error;						\
								\
	_error = 0;						\
	_fp = (fp);						\
	if (__predict_false(refcount_release(&_fp->f_count)))	\
		_error = _fdrop(_fp, td);			\
	_error;							\
})

#define	fdrop_close(fp, td)		({			\
	struct file *_fp;					\
	int _error;						\
								\
	_error = 0;						\
	_fp = (fp);						\
	if (__predict_true(refcount_release(&_fp->f_count)))	\
		_error = _fdrop(_fp, td);			\
	_error;							\
})

static __inline fo_rdwr_t	fo_read;
static __inline fo_rdwr_t	fo_write;
static __inline fo_truncate_t	fo_truncate;
static __inline fo_ioctl_t	fo_ioctl;
static __inline fo_poll_t	fo_poll;
static __inline fo_kqfilter_t	fo_kqfilter;
static __inline fo_stat_t	fo_stat;
static __inline fo_close_t	fo_close;
static __inline fo_chmod_t	fo_chmod;
static __inline fo_chown_t	fo_chown;
static __inline fo_sendfile_t	fo_sendfile;

static __inline int
fo_read(struct file *fp, struct uio *uio, struct ucred *active_cred,
    int flags, struct thread *td)
{

	return ((*fp->f_ops->fo_read)(fp, uio, active_cred, flags, td));
}

static __inline int
fo_write(struct file *fp, struct uio *uio, struct ucred *active_cred,
    int flags, struct thread *td)
{

	return ((*fp->f_ops->fo_write)(fp, uio, active_cred, flags, td));
}

static __inline int
fo_truncate(struct file *fp, off_t length, struct ucred *active_cred,
    struct thread *td)
{

	return ((*fp->f_ops->fo_truncate)(fp, length, active_cred, td));
}

static __inline int
fo_ioctl(struct file *fp, u_long com, void *data, struct ucred *active_cred,
    struct thread *td)
{

	return ((*fp->f_ops->fo_ioctl)(fp, com, data, active_cred, td));
}

static __inline int
fo_poll(struct file *fp, int events, struct ucred *active_cred,
    struct thread *td)
{

	return ((*fp->f_ops->fo_poll)(fp, events, active_cred, td));
}

static __inline int
fo_stat(struct file *fp, struct stat *sb, struct ucred *active_cred)
{

	return ((*fp->f_ops->fo_stat)(fp, sb, active_cred));
}

static __inline int
fo_close(struct file *fp, struct thread *td)
{

	return ((*fp->f_ops->fo_close)(fp, td));
}

static __inline int
fo_kqfilter(struct file *fp, struct knote *kn)
{

	return ((*fp->f_ops->fo_kqfilter)(fp, kn));
}

static __inline int
fo_chmod(struct file *fp, mode_t mode, struct ucred *active_cred,
    struct thread *td)
{

	return ((*fp->f_ops->fo_chmod)(fp, mode, active_cred, td));
}

static __inline int
fo_chown(struct file *fp, uid_t uid, gid_t gid, struct ucred *active_cred,
    struct thread *td)
{

	return ((*fp->f_ops->fo_chown)(fp, uid, gid, active_cred, td));
}

static __inline int
fo_sendfile(struct file *fp, int sockfd, struct uio *hdr_uio,
    struct uio *trl_uio, off_t offset, size_t nbytes, off_t *sent, int flags,
    struct thread *td)
{

	return ((*fp->f_ops->fo_sendfile)(fp, sockfd, hdr_uio, trl_uio, offset,
	    nbytes, sent, flags, td));
}

static __inline int
fo_seek(struct file *fp, off_t offset, int whence, struct thread *td)
{

	return ((*fp->f_ops->fo_seek)(fp, offset, whence, td));
}

static __inline int
fo_fill_kinfo(struct file *fp, struct kinfo_file *kif, struct filedesc *fdp)
{

	return ((*fp->f_ops->fo_fill_kinfo)(fp, kif, fdp));
}

static __inline int
fo_mmap(struct file *fp, vm_map_t map, vm_offset_t *addr, vm_size_t size,
    vm_prot_t prot, vm_prot_t cap_maxprot, int flags, vm_ooffset_t foff,
    struct thread *td)
{

	if (fp->f_ops->fo_mmap == NULL)
		return (ENODEV);
	return ((*fp->f_ops->fo_mmap)(fp, map, addr, size, prot, cap_maxprot,
	    flags, foff, td));
}

/*
 * Descriptor types that never carry a vnode leave the slot NULL and get the
 * fpathconf(2) answer they always had.
 */
static __inline int
fo_pathconf(struct file *fp, int name, long *valuep, struct thread *td)
{

	if (fp->f_ops->fo_pathconf == NULL)
		return (invfo_pathconf(fp, name, valuep, td));
	return ((*fp->f_ops->fo_pathconf)(fp, name, valuep, td));
}

static __inline int
fo_statfs(struct file *fp, struct statfs *buf, struct thread *td)
{

	if (fp->f_ops->fo_statfs == NULL)
		return (invfo_statfs(fp, buf, td));
	return ((*fp->f_ops->fo_statfs)(fp, buf, td));
}

static __inline int
fo_fsync(struct file *fp, int mode, struct thread *td)
{

	if (fp->f_ops->fo_fsync == NULL)
		return (invfo_fsync(fp, mode, td));
	return ((*fp->f_ops->fo_fsync)(fp, mode, td));
}

/*
 * Set the attributes named in *vap (VNOVAL leaves a field alone).  Size,
 * mode and owner have their own operations and every body applies them
 * through those (file_setattr_direct()); times and flags are the body's.
 * futimes(2) and futimens(2) call it for every file; the other callers
 * only for a file served through a descriptor queue.
 */
static __inline int
fo_setattr(struct file *fp, struct vattr *vap, struct ucred *active_cred,
    struct thread *td)
{

	if (fp->f_ops->fo_setattr == NULL)
		return (invfo_setattr(fp, vap, active_cred, td));
	return ((*fp->f_ops->fo_setattr)(fp, vap, active_cred, td));
}

/*
 * posix_fadvise(2) with an already validated range and advice.  The
 * descriptor decides whether it has anything to advise about.
 */
static __inline int
fo_fadvise(struct file *fp, off_t offset, off_t len, int advice,
    struct thread *td)
{

	if (fp->f_ops->fo_fadvise == NULL)
		return (invfo_fadvise(fp, offset, len, advice, td));
	return ((*fp->f_ops->fo_fadvise)(fp, offset, len, advice, td));
}

/*
 * Read directory entries into uio from uio_offset, leaving uio_offset at the
 * next entry and *basep at the offset the read began from.  The caller holds
 * the file's offset lock.
 */
static __inline int
fo_readdir(struct file *fp, struct uio *uio, off_t *basep, struct thread *td)
{

	if (fp->f_ops->fo_readdir == NULL)
		return (invfo_readdir(fp, uio, basep, td));
	return ((*fp->f_ops->fo_readdir)(fp, uio, basep, td));
}

/*
 * copy_file_range(2) between two descriptors, dispatched on the input
 * file's table; *lenp is the requested length in and the copied length
 * out.  The caller holds both files' offset locks.
 */
static __inline int
fo_copy_file_range(struct file *infp, off_t *inoffp, struct file *outfp,
    off_t *outoffp, size_t *lenp, unsigned int flags, struct thread *td)
{

	if (infp->f_ops->fo_copy_file_range == NULL)
		return (invfo_copy_file_range(infp, inoffp, outfp, outoffp,
		    lenp, flags, td));
	return ((*infp->f_ops->fo_copy_file_range)(infp, inoffp, outfp,
	    outoffp, lenp, flags, td));
}

/* The __acl_*_fd(2) family: op is FO_ACL_*, type an acl_type_t. */
static __inline int
fo_acl(struct file *fp, int op, int type, struct acl *aclp,
    struct thread *td)
{

	if (fp->f_ops->fo_acl == NULL)
		return (invfo_acl(fp, op, type, aclp, td));
	return ((*fp->f_ops->fo_acl)(fp, op, type, aclp, td));
}

/*
 * The extattr_*_fd(2) family: op is FO_EXTATTR_*; set and get take a user
 * buffer in data/nbytes (get with NULL data returns the size), list fills
 * auio, delete takes neither.
 */
static __inline int
fo_extattr(struct file *fp, int op, int attrnamespace, const char *attrname,
    void *data, size_t nbytes, struct uio *auio, struct thread *td)
{

	if (fp->f_ops->fo_extattr == NULL)
		return (invfo_extattr(fp, op, attrnamespace, attrname, data,
		    nbytes, auio, td));
	return ((*fp->f_ops->fo_extattr)(fp, op, attrnamespace, attrname, data,
	    nbytes, auio, td));
}

/*
 * The fcntl(2) commands a descriptor type answers for itself; results that
 * are values go to td_retval[0] as kern_fcntl() does.
 */
static __inline int
fo_fcntl(struct file *fp, int cmd, intptr_t arg, struct thread *td)
{

	if (fp->f_ops->fo_fcntl == NULL)
		return (invfo_fcntl(fp, cmd, arg, td));
	return ((*fp->f_ops->fo_fcntl)(fp, cmd, arg, td));
}

/*
 * Advisory locks: flock(2) (F_FLOCK, id is the file), the fcntl(2) record
 * locks (F_POSIX with the process leader as id, F_OFD with the file) and
 * the unlock every close owes POSIX locks.  A table without it takes no
 * locks; callers decide what that means for their system call.
 */
static __inline int
fo_advlock(struct file *fp, void *id, int op, struct flock *fl, int flags,
    struct thread *td)
{

	if (fp->f_ops->fo_advlock == NULL)
		return (invfo_advlock(fp, id, op, fl, flags, td));
	return ((*fp->f_ops->fo_advlock)(fp, id, op, fl, flags, td));
}

static __inline int
fo_aio_queue(struct file *fp, struct kaiocb *job)
{

	return ((*fp->f_ops->fo_aio_queue)(fp, job));
}

static __inline int
fo_add_seals(struct file *fp, int seals)
{

	if (fp->f_ops->fo_add_seals == NULL)
		return (EINVAL);
	return ((*fp->f_ops->fo_add_seals)(fp, seals));
}

static __inline int
fo_get_seals(struct file *fp, int *seals)
{

	if (fp->f_ops->fo_get_seals == NULL)
		return (EINVAL);
	return ((*fp->f_ops->fo_get_seals)(fp, seals));
}

static __inline int
fo_fallocate(struct file *fp, off_t offset, off_t len, struct thread *td)
{

	if (fp->f_ops->fo_fallocate == NULL)
		return (ENODEV);
	return ((*fp->f_ops->fo_fallocate)(fp, offset, len, td));
}

static __inline int
fo_fspacectl(struct file *fp, int cmd, off_t *offset, off_t *length,
    int flags, struct ucred *active_cred, struct thread *td)
{

	if (fp->f_ops->fo_fspacectl == NULL)
		return (ENODEV);
	return ((*fp->f_ops->fo_fspacectl)(fp, cmd, offset, length, flags,
	    active_cred, td));
}

static __inline int
fo_cmp(struct file *fp1, struct file *fp2, struct thread *td)
{

	if (fp1->f_ops->fo_cmp == NULL)
		return (ENODEV);
	return ((*fp1->f_ops->fo_cmp)(fp1, fp2, td));
}

#endif /* _KERNEL */

#endif /* !SYS_FILE_H */
