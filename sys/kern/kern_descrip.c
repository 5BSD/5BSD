/*-
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Copyright (c) 1982, 1986, 1989, 1991, 1993
 *	The Regents of the University of California.  All rights reserved.
 * (c) UNIX System Laboratories, Inc.
 * All or some portions of this file are derived from material licensed
 * to the University of California by American Telephone and Telegraph
 * Co. or Unix System Laboratories, Inc. and are reproduced herein with
 * the permission of UNIX System Laboratories, Inc.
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

#include "opt_capsicum.h"
#include "opt_ddb.h"
#include "opt_ktrace.h"

#define EXTERR_CATEGORY	EXTERR_CAT_FILEDESC
#include <sys/systm.h>
#include <sys/capsicum.h>
#include <sys/channelvar.h>
#include <sys/conf.h>
#include <sys/exterrvar.h>
#include <sys/fcntl.h>
#include <sys/file.h>
#include <sys/inotify.h>
#include <sys/filedesc.h>
#include <sys/filio.h>
#include <sys/jail.h>
#include <sys/kernel.h>
#include <sys/limits.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mount.h>
#include <sys/mutex.h>
#include <sys/namei.h>
#include <sys/selinfo.h>
#include <sys/poll.h>
#include <sys/priv.h>
#include <sys/proc.h>
#include <sys/protosw.h>
#include <sys/racct.h>
#include <sys/resourcevar.h>
#include <sys/sbuf.h>
#include <sys/signalvar.h>
#include <sys/kdb.h>
#include <sys/sdt.h>
#include <sys/smr.h>
#include <sys/stat.h>
#include <sys/sx.h>
#include <sys/syscallsubr.h>
#include <sys/sysctl.h>
#include <sys/sysproto.h>
#include <sys/unistd.h>
#include <sys/user.h>
#include <sys/vnode.h>
#include <sys/ktrace.h>
#include <sys/dqres.h>

#include <net/vnet.h>

#include <security/audit/audit.h>

#ifdef MAC
#include <security/mac/mac_framework.h>
#endif

#include <vm/uma.h>
#include <vm/vm.h>

#include <ddb/ddb.h>

SDT_PROVIDER_DECLARE(capsicum);
SDT_PROBE_DECLARE(capsicum, , , lookup__capmode__deny);
SDT_PROBE_DECLARE(fd, , , xfer__deny);
SDT_PROBE_DECLARE(fd, , , xfer__consume);

static MALLOC_DEFINE(M_FILEDESC, "filedesc", "Open file descriptor table");
static MALLOC_DEFINE(M_PWD, "pwd", "Descriptor table vnodes");
static MALLOC_DEFINE(M_PWDDESC, "pwddesc", "Pwd descriptors");
static MALLOC_DEFINE(M_FILEDESC_TO_LEADER, "filedesc_to_leader",
    "file desc to leader structures");
static MALLOC_DEFINE(M_SIGIO, "sigio", "sigio structures");
MALLOC_DEFINE(M_FILECAPS, "filecaps", "descriptor capabilities");

MALLOC_DECLARE(M_FADVISE);

SDT_PROVIDER_DEFINE(fd);
/*
 * Descriptor operations: a default answered for a table without the member
 * (invfo), and a system call refused a descriptor before looking at its
 * arguments (refused: why is the DFLAG_* bit the table lacks, or 0 for an
 * O_PATH descriptor).
 */
SDT_PROBE_DEFINE3(fd, , , invfo, "const char *", "struct file *", "int");
SDT_PROBE_DEFINE4(fd, , , refused, "const char *", "struct file *", "int",
    "int");
/* Operation boundaries; see tools/test/system-tracing/COVERAGE-THIRTEENTH. */
SDT_PROBE_DEFINE3(fd, , , advlock__start,
    "struct vnode *", "int", "int");
SDT_PROBE_DEFINE3(fd, , , advlock__done,
    "struct vnode *", "int", "int");
SDT_PROBE_DEFINE6(fd, , , install,
    "struct file *", "int", "pid_t", "struct ucred *", "short", "int");
SDT_PROBE_DEFINE6(fd, , , dup,
    "struct file *", "int", "int", "pid_t", "struct ucred *", "short");
SDT_PROBE_DEFINE6(fd, , , close,
    "struct file *", "int", "pid_t", "struct ucred *", "short", "u_int");
SDT_PROBE_DEFINE6(fd, , , fork__inherit,
    "struct file *", "int", "pid_t", "pid_t", "struct ucred *", "short");
SDT_PROBE_DEFINE4(fd, , , cloexec__enforce,
    "struct file *", "int", "pid_t", "short");
SDT_PROBE_DEFINE4(fd, , , clofork__enforce,
    "struct file *", "int", "pid_t", "short");
SDT_PROBE_DEFINE6(fd, , , cloexec__consume,
    "struct file *", "int", "pid_t", "struct ucred *", "short", "int");
SDT_PROBE_DEFINE6(fd, , , clofork__consume,
    "struct file *", "int", "pid_t", "pid_t", "struct ucred *", "short");

static __read_mostly uma_zone_t file_zone;
static __read_mostly uma_zone_t filedesc0_zone;
__read_mostly uma_zone_t pwd_zone;
VFS_SMR_DECLARE;

static int	closefp(struct filedesc *fdp, int fd, struct file *fp,
		    struct thread *td, bool holdleaders, bool audit);
static void	export_file_to_kinfo(struct file *fp, int fd,
		    cap_rights_t *rightsp, struct kinfo_file *kif,
		    struct filedesc *fdp, int flags);
static int	fd_first_free(struct filedesc *fdp, int low, int size);
static struct filedesc *fdcopy_internal(struct filedesc *fdp,
    struct proc *p1, bool isfork, bool reject_lossy);
static void	fdescfree_fds(struct thread *td, struct filedesc *fdp);
static void	fdgrowtable(struct filedesc *fdp, int nfd);
static void	fdgrowtable_exp(struct filedesc *fdp, int nfd);
static void	fdunused(struct filedesc *fdp, int fd);
static void	fdused(struct filedesc *fdp, int fd);
static int	fget_unlocked_seq(struct thread *td, int fd,
		    const cap_rights_t *needrightsp, uint8_t *flagsp,
		    struct file **fpp, seqc_t *seqp);
static int	getmaxfd(struct thread *td);
static u_long	*filecaps_copy_prep(const struct filecaps *src);
static void	filecaps_copy_finish(const struct filecaps *src,
		    struct filecaps *dst, u_long *ioctls);
static void	filecaps_free_ioctl(struct filecaps *fcaps);
static u_long 	*filecaps_free_prep(struct filecaps *fcaps);
static void	filecaps_free_finish(u_long *ioctls);

static struct pwd *pwd_alloc(void);

/*
 * PIN: every table entry for a pinned file (FPINNED, set by the
 * DescriptorQueue device on the file it opens and never cleared) carries
 * the three locked states, so the file is absent after fork and exec and is
 * refused on every transfer path.  The states only ever tighten
 * (sys_capability.c), dup copies them, and _finstall_prop() forces them.
 * _finstall_prop() is also the only way a pinned file enters a table from
 * outside it, and it marks the table there (fd_pinned, never cleared): a
 * table without the mark has never held a pinned file.
 */
#define	FDE_PIN_ASSERT(fde)						\
	KASSERT(((fde)->fde_file->f_flag & FPINNED) == 0 ||		\
	    ((fde)->fde_xfer_state == CAP_XFER_NONE &&			\
	    (fde)->fde_cloexec_state == CAP_CLOEXEC_LOCKED &&		\
	    (fde)->fde_clofork_state == CAP_CLOFORK_LOCKED),		\
	    ("%s: pinned file %p without its states", __func__,	\
	    (fde)->fde_file))

/*
 * Each process has:
 *
 * - An array of open file descriptors (fd_ofiles)
 * - An array of file flags (fd_ofileflags)
 * - A bitmap recording which descriptors are in use (fd_map)
 *
 * A process starts out with NDFILE descriptors.  The value of NDFILE has
 * been selected based the historical limit of 20 open files, and an
 * assumption that the majority of processes, especially short-lived
 * processes like shells, will never need more.
 *
 * If this initial allocation is exhausted, a larger descriptor table and
 * map are allocated dynamically, and the pointers in the process's struct
 * filedesc are updated to point to those.  This is repeated every time
 * the process runs out of file descriptors (provided it hasn't hit its
 * resource limit).
 *
 * Since threads may hold references to individual descriptor table
 * entries, the tables are never freed.  Instead, they are placed on a
 * linked list and freed only when the struct filedesc is released.
 */
#define NDFILE		20
#define NDSLOTSIZE	sizeof(NDSLOTTYPE)
#define	NDENTRIES	(NDSLOTSIZE * __CHAR_BIT)
#define NDSLOT(x)	((x) / NDENTRIES)
#define NDBIT(x)	((NDSLOTTYPE)1 << ((x) % NDENTRIES))
#define	NDSLOTS(x)	(((x) + NDENTRIES - 1) / NDENTRIES)

#define	FILEDESC_FOREACH_FDE(fdp, _iterator, _fde)				\
	struct filedesc *_fdp = (fdp);						\
	int _lastfile = fdlastfile_single(_fdp);				\
	for (_iterator = 0; _iterator <= _lastfile; _iterator++)		\
		if ((_fde = &_fdp->fd_ofiles[_iterator])->fde_file != NULL)

#define	FILEDESC_FOREACH_FP(fdp, _iterator, _fp)				\
	struct filedesc *_fdp = (fdp);						\
	int _lastfile = fdlastfile_single(_fdp);				\
	for (_iterator = 0; _iterator <= _lastfile; _iterator++)		\
		if ((_fp = _fdp->fd_ofiles[_iterator].fde_file) != NULL)

/*
 * SLIST entry used to keep track of ofiles which must be reclaimed when
 * the process exits.
 */
struct freetable {
	struct fdescenttbl *ft_table;
	SLIST_ENTRY(freetable) ft_next;
};

/*
 * Initial allocation: a filedesc structure + the head of SLIST used to
 * keep track of old ofiles + enough space for NDFILE descriptors.
 */

struct fdescenttbl0 {
	int	fdt_nfiles;
	struct	filedescent fdt_ofiles[NDFILE];
};

struct filedesc0 {
	struct filedesc fd_fd;
	SLIST_HEAD(, freetable) fd_free;
	struct	fdescenttbl0 fd_dfiles;
	NDSLOTTYPE fd_dmap[NDSLOTS(NDFILE)];
};

/*
 * Descriptor management.
 */
static int __exclusive_cache_line openfiles; /* actual number of open files */
struct mtx sigio_lock;		/* mtx to protect pointers to sigio */

/*
 * If low >= size, just return low. Otherwise find the first zero bit in the
 * given bitmap, starting at low and not exceeding size - 1. Return size if
 * not found.
 */
static int
fd_first_free(struct filedesc *fdp, int low, int size)
{
	NDSLOTTYPE *map = fdp->fd_map;
	NDSLOTTYPE mask;
	int off, maxoff;

	if (low >= size)
		return (low);

	off = NDSLOT(low);
	if (low % NDENTRIES) {
		mask = ~(~(NDSLOTTYPE)0 >> (NDENTRIES - (low % NDENTRIES)));
		if ((mask &= ~map[off]) != 0UL)
			return (off * NDENTRIES + ffsl(mask) - 1);
		++off;
	}
	for (maxoff = NDSLOTS(size); off < maxoff; ++off)
		if (map[off] != ~0UL)
			return (off * NDENTRIES + ffsl(~map[off]) - 1);
	return (size);
}

/*
 * Find the last used fd.
 *
 * Call this variant if fdp can't be modified by anyone else (e.g, during exec).
 * Otherwise use fdlastfile.
 */
int
fdlastfile_single(struct filedesc *fdp)
{
	NDSLOTTYPE *map = fdp->fd_map;
	int off, minoff;

	off = NDSLOT(fdp->fd_nfiles - 1);
	for (minoff = NDSLOT(0); off >= minoff; --off)
		if (map[off] != 0)
			return (off * NDENTRIES + flsl(map[off]) - 1);
	return (-1);
}

int
fdlastfile(struct filedesc *fdp)
{

	FILEDESC_LOCK_ASSERT(fdp);
	return (fdlastfile_single(fdp));
}

static int
fdisused(struct filedesc *fdp, int fd)
{

	KASSERT(fd >= 0 && fd < fdp->fd_nfiles,
	    ("file descriptor %d out of range (0, %d)", fd, fdp->fd_nfiles));

	return ((fdp->fd_map[NDSLOT(fd)] & NDBIT(fd)) != 0);
}

/*
 * Mark a file descriptor as used.
 */
static void
fdused_init(struct filedesc *fdp, int fd)
{

	KASSERT(!fdisused(fdp, fd), ("fd=%d is already used", fd));

	fdp->fd_map[NDSLOT(fd)] |= NDBIT(fd);
}

static void
fdused(struct filedesc *fdp, int fd)
{

	FILEDESC_XLOCK_ASSERT(fdp);

	fdused_init(fdp, fd);
	if (fd == fdp->fd_freefile)
		fdp->fd_freefile++;
}

/*
 * Mark a file descriptor as unused.
 */
static void
fdunused(struct filedesc *fdp, int fd)
{

	FILEDESC_XLOCK_ASSERT(fdp);

	KASSERT(fdisused(fdp, fd), ("fd=%d is already unused", fd));
	KASSERT(fdp->fd_ofiles[fd].fde_file == NULL,
	    ("fd=%d is still in use", fd));

	fdp->fd_map[NDSLOT(fd)] &= ~NDBIT(fd);
	if (fd < fdp->fd_freefile)
		fdp->fd_freefile = fd;
}

/*
 * Free a file descriptor.
 *
 * Avoid some work if fdp is about to be destroyed.
 */
static inline void
fdefree_last(struct filedescent *fde)
{

	filecaps_free(&fde->fde_caps);
	filecaps_free(&fde->fde_xfer_caps);
}

static inline void
fdfree(struct filedesc *fdp, int fd)
{
	struct filedescent *fde;

	FILEDESC_XLOCK_ASSERT(fdp);
	fde = &fdp->fd_ofiles[fd];
#ifdef CAPABILITIES
	seqc_write_begin(&fde->fde_seqc);
#endif
	fde->fde_file = NULL;
	fde->fde_xfer_state = CAP_XFER_UNLIMITED;
	fde->fde_cloexec_state = CAP_CLOEXEC_UNLOCKED;
	fde->fde_clofork_state = CAP_CLOFORK_UNLOCKED;
#ifdef CAPABILITIES
	seqc_write_end(&fde->fde_seqc);
#endif
	fdefree_last(fde);
	fdunused(fdp, fd);
}

/*
 * System calls on descriptors.
 */
#ifndef _SYS_SYSPROTO_H_
struct getdtablesize_args {
	int	dummy;
};
#endif
/* ARGSUSED */
int
sys_getdtablesize(struct thread *td, struct getdtablesize_args *uap)
{
#ifdef	RACCT
	uint64_t lim;
#endif

	td->td_retval[0] = getmaxfd(td);
#ifdef	RACCT
	PROC_LOCK(td->td_proc);
	lim = racct_get_limit(td->td_proc, RACCT_NOFILE);
	PROC_UNLOCK(td->td_proc);
	if (lim < td->td_retval[0])
		td->td_retval[0] = lim;
#endif
	return (0);
}

/*
 * Duplicate a file descriptor to a particular value.
 *
 * Note: keep in mind that a potential race condition exists when closing
 * descriptors from a shared descriptor table (via rfork).
 */
#ifndef _SYS_SYSPROTO_H_
struct dup2_args {
	u_int	from;
	u_int	to;
};
#endif
/* ARGSUSED */
int
sys_dup2(struct thread *td, struct dup2_args *uap)
{

	return (kern_dup(td, FDDUP_FIXED, 0, (int)uap->from, (int)uap->to));
}

/*
 * Duplicate a file descriptor.
 */
#ifndef _SYS_SYSPROTO_H_
struct dup_args {
	u_int	fd;
};
#endif
/* ARGSUSED */
int
sys_dup(struct thread *td, struct dup_args *uap)
{

	return (kern_dup(td, FDDUP_NORMAL, 0, (int)uap->fd, 0));
}

/*
 * The file control system call.
 */
#ifndef _SYS_SYSPROTO_H_
struct fcntl_args {
	int	fd;
	int	cmd;
	long	arg;
};
#endif
/* ARGSUSED */
int
sys_fcntl(struct thread *td, struct fcntl_args *uap)
{

	return (kern_fcntl_freebsd(td, uap->fd, uap->cmd, uap->arg));
}

int
kern_fcntl_freebsd(struct thread *td, int fd, int cmd, intptr_t arg)
{
	struct flock fl;
	struct __oflock ofl;
	intptr_t arg1;
	int error, newcmd;

	error = 0;
	newcmd = cmd;
	switch (cmd) {
	case F_OGETLK:
	case F_OSETLK:
	case F_OSETLKW:
		/*
		 * Convert old flock structure to new.
		 */
		error = copyin((void *)arg, &ofl, sizeof(ofl));
		fl.l_start = ofl.l_start;
		fl.l_len = ofl.l_len;
		fl.l_pid = ofl.l_pid;
		fl.l_type = ofl.l_type;
		fl.l_whence = ofl.l_whence;
		fl.l_sysid = 0;

		switch (cmd) {
		case F_OGETLK:
			newcmd = F_GETLK;
			break;
		case F_OSETLK:
			newcmd = F_SETLK;
			break;
		case F_OSETLKW:
			newcmd = F_SETLKW;
			break;
		}
		arg1 = (intptr_t)&fl;
		break;
	case F_GETLK:
	case F_SETLK:
	case F_SETLKW:
	case F_SETLK_REMOTE:
	case F_OFD_GETLK:
	case F_OFD_SETLK:
	case F_OFD_SETLKW:
		error = copyin((void *)arg, &fl, sizeof(fl));
		arg1 = (intptr_t)&fl;
		break;
	default:
		arg1 = arg;
		break;
	}
	if (error)
		return (error);
	error = kern_fcntl(td, fd, newcmd, arg1);
	if (error)
		return (error);
	if (cmd == F_OGETLK) {
		ofl.l_start = fl.l_start;
		ofl.l_len = fl.l_len;
		ofl.l_pid = fl.l_pid;
		ofl.l_type = fl.l_type;
		ofl.l_whence = fl.l_whence;
		error = copyout(&ofl, (void *)arg, sizeof(ofl));
	} else if (cmd == F_GETLK || cmd == F_OFD_GETLK) {
		error = copyout(&fl, (void *)arg, sizeof(fl));
	}
	return (error);
}

struct flags_trans_elem {
	u_int f;
	u_int t;
};

static u_int
flags_trans(const struct flags_trans_elem *ftes, int nitems, u_int from_flags)
{
	u_int res;
	int i;

	res = 0;
	for (i = 0; i < nitems; i++) {
		if ((from_flags & ftes[i].f) != 0)
			res |= ftes[i].t;
	}
	return (res);
}

static uint8_t
fd_to_fde_flags(int fd_flags)
{
	static const struct flags_trans_elem fd_to_fde_flags_s[] = {
		{ .f = FD_CLOEXEC,		.t = UF_EXCLOSE },
		{ .f = FD_CLOFORK,		.t = UF_FOCLOSE },
		{ .f = FD_RESOLVE_BENEATH,	.t = UF_RESOLVE_BENEATH },
	};

	return (flags_trans(fd_to_fde_flags_s, nitems(fd_to_fde_flags_s),
	    fd_flags));
}

static int
fde_to_fd_flags(uint8_t fde_flags)
{
	static const struct flags_trans_elem fde_to_fd_flags_s[] = {
		{ .f = UF_EXCLOSE,		.t = FD_CLOEXEC },
		{ .f = UF_FOCLOSE,		.t = FD_CLOFORK },
		{ .f = UF_RESOLVE_BENEATH,	.t = FD_RESOLVE_BENEATH },
	};

	return (flags_trans(fde_to_fd_flags_s, nitems(fde_to_fd_flags_s),
	    fde_flags));
}

static uint8_t
fddup_to_fde_flags(int fddup_flags)
{
	static const struct flags_trans_elem fddup_to_fde_flags_s[] = {
		{ .f = FDDUP_FLAG_CLOEXEC,	.t = UF_EXCLOSE },
		{ .f = FDDUP_FLAG_CLOFORK,	.t = UF_FOCLOSE },
	};

	return (flags_trans(fddup_to_fde_flags_s, nitems(fddup_to_fde_flags_s),
	    fddup_flags));
}

static uint8_t
close_range_to_fde_flags(int close_range_flags)
{
	static const struct flags_trans_elem close_range_to_fde_flags_s[] = {
		{ .f = CLOSE_RANGE_CLOEXEC,	.t = UF_EXCLOSE },
		{ .f = CLOSE_RANGE_CLOFORK,	.t = UF_FOCLOSE },
	};

	return (flags_trans(close_range_to_fde_flags_s,
	   nitems(close_range_to_fde_flags_s), close_range_flags));
}

static uint8_t
open_to_fde_flags(int open_flags, bool sticky_orb)
{
	static const struct flags_trans_elem open_to_fde_flags_s[] = {
		{ .f = O_CLOEXEC,		.t = UF_EXCLOSE },
		{ .f = O_CLOFORK,		.t = UF_FOCLOSE },
		{ .f = O_RESOLVE_BENEATH,	.t = UF_RESOLVE_BENEATH },
	};
#if defined(__clang__) && __clang_major__ >= 19
	_Static_assert(open_to_fde_flags_s[nitems(open_to_fde_flags_s) - 1].f ==
	    O_RESOLVE_BENEATH, "O_RESOLVE_BENEATH must be last, for sticky_orb");
#endif

	return (flags_trans(open_to_fde_flags_s, nitems(open_to_fde_flags_s) -
	    (sticky_orb ? 0 : 1), open_flags));
}

/*
 * Validate filesystem support while excluding vnode reclamation.  A served
 * file answers by the file system its identity presents (F_OFD_CHECK).
 */
static int
fcntl_ofd_check(struct file *fp, const struct flock *flp)
{
	struct vnode *vp;
	int error;

	if (flp->l_pid != 0)
		return (EINVAL);
	/* A served file answers by the file system it presents (C21). */
	if (fp->f_type == DTYPE_DQ)
		return (fo_fcntl(fp, F_OFD_CHECK, 0, curthread));
	vp = fp->f_vnode;
	error = vn_lock(vp, LK_SHARED | LK_RETRY);
	if (error != 0)
		return (error);
	if (vp->v_mount == NULL ||
	    (vp->v_mount->mnt_vfc->vfc_flags & VFCF_OFDLOCKS) == 0)
		error = EOPNOTSUPP;
	VOP_UNLOCK(vp);
	return (error);
}

int
kern_fcntl(struct thread *td, int fd, int cmd, intptr_t arg)
{
	struct filedesc *fdp;
	struct flock *flp;
	struct file *fp, *fp2;
	struct filedescent *fde;
	struct proc *p;
	struct kinfo_file *kif;
	int error, flg, kif_sz, seals, tmp, got_set, got_cleared;
	off_t foffset;
	int flags;

	error = 0;
	flg = F_POSIX;
	p = td->td_proc;
	fdp = p->p_fd;

	AUDIT_ARG_FD(cmd);
	AUDIT_ARG_CMD(cmd);
#ifdef MAC
	/*
	 * The policy sees every command on the descriptor before the cases
	 * below take their own references; the extra lookup is paid only
	 * while a policy registers the hook.
	 *
	 * The check is advisory per descriptor number: the reference is
	 * dropped here and each case looks fd up again, so a concurrent
	 * dup2(2) or close(2) can make the command act on a different file
	 * than the one the policy checked.  A policy that needs its decision
	 * bound to the file acted on must not rely on this hook as it is;
	 * see docs/macf-new-hooks.md, mac_file_check_fcntl.
	 */
	if (mac_file_check_fcntl_enabled()) {
		error = fget_unlocked(td, fd, &cap_no_rights, &fp);
		if (error != 0)
			return (error);
		error = mac_file_check_fcntl(td->td_ucred, fp, fd, cmd, arg);
		fdrop(fp, td);
		if (error != 0)
			return (error);
	}
#endif
	switch (cmd) {
	case F_DUPFD:
		tmp = arg;
		error = kern_dup(td, FDDUP_FCNTL, 0, fd, tmp);
		break;

	case F_DUPFD_CLOEXEC:
		tmp = arg;
		error = kern_dup(td, FDDUP_FCNTL, FDDUP_FLAG_CLOEXEC, fd, tmp);
		break;

	case F_DUPFD_CLOFORK:
		tmp = arg;
		error = kern_dup(td, FDDUP_FCNTL, FDDUP_FLAG_CLOFORK, fd, tmp);
		break;

	case F_DUP2FD:
		tmp = arg;
		error = kern_dup(td, FDDUP_FIXED, 0, fd, tmp);
		break;

	case F_DUP2FD_CLOEXEC:
		tmp = arg;
		error = kern_dup(td, FDDUP_FIXED, FDDUP_FLAG_CLOEXEC, fd, tmp);
		break;

	case F_GETFD:
		error = EBADF;
		FILEDESC_SLOCK(fdp);
		fde = fdeget_noref(fdp, fd);
		if (fde != NULL) {
			td->td_retval[0] = fde_to_fd_flags(fde->fde_flags);
			error = 0;
		}
		FILEDESC_SUNLOCK(fdp);
		break;

	case F_SETFD:
		error = EBADF;
		FILEDESC_XLOCK(fdp);
		fde = fdeget_noref(fdp, fd);
		if (fde != NULL) {
			/*
			 * UF_RESOLVE_BENEATH is sticky and cannot be cleared.
			 */
			fde->fde_flags = (fde->fde_flags &
			    ~(UF_EXCLOSE | UF_FOCLOSE)) | fd_to_fde_flags(arg);
			error = 0;
		}
		FILEDESC_XUNLOCK(fdp);
		break;

	case F_GETFL:
		error = fget_fcntl(td, fd, &cap_fcntl_rights, F_GETFL, &fp);
		if (error != 0)
			break;
		td->td_retval[0] = OFLAGS(fp->f_flag &
		    ~(FHASOFDLOCK | FPINNED));
		fdrop(fp, td);
		break;

	case F_SETFL:
		error = fget_fcntl(td, fd, &cap_fcntl_rights, F_SETFL, &fp);
		if (error != 0)
			break;
		if (FILE_IS_OPATH(fp)) {
			fdrop(fp, td);
			error = EBADF;
			break;
		}
		fsetfl_lock(fp);
		do {
			tmp = flg = fp->f_flag;
			tmp &= ~FCNTLFLAGS;
			tmp |= FFLAGS(arg & ~O_ACCMODE) & FCNTLFLAGS;
		} while (atomic_cmpset_int(&fp->f_flag, flg, tmp) == 0);
		got_set = tmp & ~flg;
		got_cleared = flg & ~tmp;
		if (((got_set | got_cleared) & FNONBLOCK) != 0) {
			tmp = fp->f_flag & FNONBLOCK;
			error = fo_ioctl(fp, FIONBIO, &tmp, td->td_ucred, td);
			if (error != 0)
				goto revert_flags;
		}
		if (((got_set | got_cleared) & FASYNC) != 0) {
			tmp = fp->f_flag & FASYNC;
			error = fo_ioctl(fp, FIOASYNC, &tmp, td->td_ucred, td);
			if (error != 0)
				goto revert_nonblock;
		}
		fsetfl_unlock(fp);
		fdrop(fp, td);
		break;
revert_nonblock:
		if (((got_set | got_cleared) & FNONBLOCK) != 0) {
			tmp = ~fp->f_flag & FNONBLOCK;
			(void)fo_ioctl(fp, FIONBIO, &tmp, td->td_ucred, td);
		}
revert_flags:
		/*
		 * Undo what this call changed and nothing else: a flag that
		 * was set before and that the call did not touch stays set.
		 */
		do {
			tmp = flg = fp->f_flag;
			tmp |= got_cleared;
			tmp &= ~got_set;
		} while (atomic_cmpset_int(&fp->f_flag, flg, tmp) == 0);
		fsetfl_unlock(fp);
		fdrop(fp, td);
		break;

	case F_GETOWN:
		error = fget_fcntl(td, fd, &cap_fcntl_rights, F_GETOWN, &fp);
		if (error != 0)
			break;
		error = fo_ioctl(fp, FIOGETOWN, &tmp, td->td_ucred, td);
		if (error == 0)
			td->td_retval[0] = tmp;
		fdrop(fp, td);
		break;

	case F_SETOWN:
		error = fget_fcntl(td, fd, &cap_fcntl_rights, F_SETOWN, &fp);
		if (error != 0)
			break;
		tmp = arg;
		error = fo_ioctl(fp, FIOSETOWN, &tmp, td->td_ucred, td);
		fdrop(fp, td);
		break;

	case F_SETLK_REMOTE:
		error = priv_check(td, PRIV_NFS_LOCKD);
		if (error != 0)
			return (error);
		flg = F_REMOTE;
		goto do_setlk;

	case F_OFD_SETLK:
	case F_OFD_SETLKW:
		flg = F_OFD;
		if (cmd == F_OFD_SETLKW)
			flg |= F_WAIT;
		goto do_setlk;

	case F_SETLKW:
		flg |= F_WAIT;
		/* FALLTHROUGH F_SETLK */

	case F_SETLK:
	do_setlk:
		flp = (struct flock *)arg;
		if ((flg & F_REMOTE) != 0 && flp->l_sysid == 0) {
			error = EINVAL;
			break;
		}

		error = fget_unlocked(td, fd, &cap_flock_rights, &fp);
		if (error != 0)
			break;
		/*
		 * A descriptor whose table takes no record locks is refused
		 * before the lock argument is looked at, as the type test
		 * was.
		 */
		if ((fp->f_ops->fo_flags & DFLAG_RECLOCK) == 0) {
			SDT_PROBE4(fd, , , refused, "fcntl", fp, DFLAG_RECLOCK,
			    EBADF);
			error = EBADF;
			fdrop(fp, td);
			break;
		}
#ifdef MAC
		error = mac_file_check_lock(td->td_ucred, fp, fd,
		    flp->l_type == F_UNLCK || flp->l_type == F_UNLCKSYS ?
		    F_UNLCK : (flg & F_WAIT) != 0 ? F_SETLKW : F_SETLK, flp);
		if (error != 0) {
			fdrop(fp, td);
			break;
		}
#endif
		if ((flg & F_OFD) != 0) {
			error = fcntl_ofd_check(fp, flp);
			if (error != 0) {
				fdrop(fp, td);
				break;
			}
		}

		if (flp->l_whence == SEEK_CUR) {
			foffset = foffset_get(fp);
			if (foffset < 0 ||
			    (flp->l_start > 0 &&
			     foffset > OFF_MAX - flp->l_start)) {
				error = EOVERFLOW;
				fdrop(fp, td);
				break;
			}
			flp->l_start += foffset;
		}

		if ((flg & F_OFD) != 0)
			atomic_set_int(&fp->f_flag, FHASOFDLOCK);
		switch (flp->l_type) {
		case F_RDLCK:
			if ((fp->f_flag & FREAD) == 0) {
				error = EBADF;
				break;
			}
			if ((flg & F_OFD) == 0 &&
			    (p->p_leader->p_flag & P_ADVLOCK) == 0) {
				PROC_LOCK(p->p_leader);
				p->p_leader->p_flag |= P_ADVLOCK;
				PROC_UNLOCK(p->p_leader);
			}
			error = fo_advlock(fp, (flg & F_OFD) != 0 ?
			    (caddr_t)fp : (caddr_t)p->p_leader, F_SETLK,
			    flp, flg, td);
			break;
		case F_WRLCK:
			if ((fp->f_flag & FWRITE) == 0) {
				error = EBADF;
				break;
			}
			if ((flg & F_OFD) == 0 &&
			    (p->p_leader->p_flag & P_ADVLOCK) == 0) {
				PROC_LOCK(p->p_leader);
				p->p_leader->p_flag |= P_ADVLOCK;
				PROC_UNLOCK(p->p_leader);
			}
			error = fo_advlock(fp, (flg & F_OFD) != 0 ?
			    (caddr_t)fp : (caddr_t)p->p_leader, F_SETLK,
			    flp, flg, td);
			break;
		case F_UNLCK:
			error = fo_advlock(fp, (flg & F_OFD) != 0 ?
			    (caddr_t)fp : (caddr_t)p->p_leader, F_UNLCK,
			    flp, flg, td);
			break;
		case F_UNLCKSYS:
			if (flg != F_REMOTE) {
				error = EINVAL;
				break;
			}
			error = fo_advlock(fp, (caddr_t)p->p_leader,
			    F_UNLCKSYS, flp, flg, td);
			break;
		default:
			error = EINVAL;
			break;
		}
		if (error != 0 || (flg & F_OFD) != 0 ||
		    flp->l_type == F_UNLCK ||
		    flp->l_type == F_UNLCKSYS) {
			fdrop(fp, td);
			break;
		}

		/*
		 * Check for a race with close.
		 *
		 * The vnode is now advisory locked (or unlocked, but this case
		 * is not really important) as the caller requested.
		 * We had to drop the filedesc lock, so we need to recheck if
		 * the descriptor is still valid, because if it was closed
		 * in the meantime we need to remove advisory lock from the
		 * vnode - close on any descriptor leading to an advisory
		 * locked vnode, removes that lock.
		 * We will return 0 on purpose in that case, as the result of
		 * successful advisory lock might have been externally visible
		 * already. This is fine - effectively we pretend to the caller
		 * that the closing thread was a bit slower and that the
		 * advisory lock succeeded before the close.
		 */
		error = fget_unlocked(td, fd, &cap_no_rights, &fp2);
		if (error != 0) {
			fdrop(fp, td);
			break;
		}
		if (fp != fp2) {
			flp->l_whence = SEEK_SET;
			flp->l_start = 0;
			flp->l_len = 0;
			flp->l_type = F_UNLCK;
			(void) fo_advlock(fp, (caddr_t)p->p_leader,
			    F_UNLCK, flp, F_POSIX | F_CLOSEUNLCK, td);
		}
		fdrop(fp, td);
		fdrop(fp2, td);
		break;

	case F_OFD_GETLK:
		flg = F_OFD;
		/* FALLTHROUGH */
	case F_GETLK:
		error = fget_unlocked(td, fd, &cap_flock_rights, &fp);
		if (error != 0)
			break;
		if ((fp->f_ops->fo_flags & DFLAG_RECLOCK) == 0) {
			SDT_PROBE4(fd, , , refused, "fcntl", fp, DFLAG_RECLOCK,
			    EBADF);
			error = EBADF;
			fdrop(fp, td);
			break;
		}
		flp = (struct flock *)arg;
		if (flp->l_type != F_RDLCK && flp->l_type != F_WRLCK &&
		    flp->l_type != F_UNLCK) {
			error = EINVAL;
			fdrop(fp, td);
			break;
		}
#ifdef MAC
		error = mac_file_check_lock(td->td_ucred, fp, fd, F_GETLK, flp);
		if (error != 0) {
			fdrop(fp, td);
			break;
		}
#endif
		if ((flg & F_OFD) != 0) {
			error = fcntl_ofd_check(fp, flp);
			if (error != 0) {
				fdrop(fp, td);
				break;
			}
		}

		if (flp->l_whence == SEEK_CUR) {
			foffset = foffset_get(fp);
			if ((flp->l_start > 0 &&
			    foffset > OFF_MAX - flp->l_start) ||
			    (flp->l_start < 0 &&
			    foffset < OFF_MIN - flp->l_start)) {
				error = EOVERFLOW;
				fdrop(fp, td);
				break;
			}
			flp->l_start += foffset;
		}
		error = fo_advlock(fp, (flg & F_OFD) != 0 ?
		    (caddr_t)fp : (caddr_t)p->p_leader, F_GETLK, flp, flg, td);
		fdrop(fp, td);
		break;

	case F_ADD_SEALS:
		error = fget_unlocked(td, fd, &cap_no_rights, &fp);
		if (error != 0)
			break;
		error = fo_add_seals(fp, arg);
		fdrop(fp, td);
		break;

	case F_GET_SEALS:
		error = fget_unlocked(td, fd, &cap_no_rights, &fp);
		if (error != 0)
			break;
		if (fo_get_seals(fp, &seals) == 0)
			td->td_retval[0] = seals;
		else
			error = EINVAL;
		fdrop(fp, td);
		break;

	case F_RDAHEAD:
		arg = arg ? 128 * 1024: 0;
		/* FALLTHROUGH */
	case F_READAHEAD:
		error = fget_unlocked(td, fd, &cap_fcntl_readahead_rights, &fp);
		if (error != 0)
			break;
		/* Read-ahead was never settable on an O_PATH descriptor. */
		if ((fp->f_flag & O_PATH) != 0) {
			SDT_PROBE4(fd, , , refused, "fcntl", fp, 0, EBADF);
			fdrop(fp, td);
			error = EBADF;
			break;
		}
		error = fo_fcntl(fp, F_READAHEAD, arg, td);
		fdrop(fp, td);
		break;

	case F_ISUNIONSTACK:
		/*
		 * Check if the file is part of a union stack (either the
		 * "union" flag from mount(2) or unionfs).
		 *
		 * Prior to introduction of this op libc's readdir would call
		 * fstatfs(2), in effect unnecessarily copying kilobytes of
		 * data just to check fs name and a mount flag.
		 *
		 * Fixing the code to handle everything in the kernel instead
		 * is a non-trivial endeavor and has low priority, thus this
		 * horrible kludge facilitates the current behavior in a much
		 * cheaper manner until someone(tm) sorts this out.
		 */
		error = fget_unlocked(td, fd, &cap_no_rights, &fp);
		if (error != 0)
			break;
		error = fo_fcntl(fp, F_ISUNIONSTACK, arg, td);
		fdrop(fp, td);
		break;

	case F_KINFO:
		if (CAP_TRACING(td))
			ktrcapfail(CAPFAIL_SYSCALL, &cmd);
		if (IN_CAPABILITY_MODE(td)) {
			error = ECAPMODE;
			break;
		}
		error = copyin((void *)arg, &kif_sz, sizeof(kif_sz));
		if (error != 0)
			break;
		if (kif_sz != sizeof(*kif)) {
			error = EINVAL;
			break;
		}
		kif = malloc(sizeof(*kif), M_TEMP, M_WAITOK | M_ZERO);
		FILEDESC_SLOCK(fdp);
		error = fget_cap_noref(fdp, fd, &cap_fcntl_rights, &fp, NULL);
		if (error == 0 && fhold(fp)) {
			export_file_to_kinfo(fp, fd, NULL, kif, fdp, 0);
			FILEDESC_SUNLOCK(fdp);
			fdrop(fp, td);
			if ((kif->kf_status & KF_ATTR_VALID) != 0) {
				kif->kf_structsize = sizeof(*kif);
				error = copyout(kif, (void *)arg, sizeof(*kif));
			} else {
				error = EBADF;
			}
		} else {
			FILEDESC_SUNLOCK(fdp);
			if (error == 0)
				error = EBADF;
		}
		free(kif, M_TEMP);
		break;

	default:
		if ((cmd & ((1u << F_DUP3FD_SHIFT) - 1)) != F_DUP3FD)
			return (EXTERROR(EINVAL, "invalid fcntl cmd"));
		/* Handle F_DUP3FD */
		flags = (cmd >> F_DUP3FD_SHIFT);
		if ((flags & ~(FD_CLOEXEC | FD_CLOFORK)) != 0)
			return (EXTERROR(EINVAL, "invalid flags for F_DUP3FD"));
		tmp = arg;
		error = kern_dup(td, FDDUP_FIXED,
		    ((flags & FD_CLOEXEC) != 0 ? FDDUP_FLAG_CLOEXEC : 0) |
		    ((flags & FD_CLOFORK) != 0 ? FDDUP_FLAG_CLOFORK : 0),
		    fd, tmp);
		break;
	}
	return (error);
}

static int
getmaxfd(struct thread *td)
{

	return (min((int)lim_cur(td, RLIMIT_NOFILE), maxfilesperproc));
}

/*
 * Common code for dup, dup2, fcntl(F_DUPFD) and fcntl(F_DUP2FD).
 */
int
kern_dup(struct thread *td, u_int mode, int flags, int oldd, int newd)
{
	struct filedesc *fdp;
	struct filedescent *oldfde, *newfde;
	struct proc *p;
	struct file *delfp, *oldfp;
	u_long *oioctls, *oxioctls, *nioctls, *nxioctls;
	int error, maxfd;

	p = td->td_proc;
	fdp = p->p_fd;
	oioctls = NULL;
	oxioctls = NULL;

	MPASS((flags & ~(FDDUP_FLAG_CLOEXEC | FDDUP_FLAG_CLOFORK)) == 0);
	MPASS(mode < FDDUP_LASTMODE);

	AUDIT_ARG_FD(oldd);
	/* XXXRW: if (flags & FDDUP_FIXED) AUDIT_ARG_FD2(newd); */

	/*
	 * Verify we have a valid descriptor to dup from and possibly to
	 * dup to. Unlike dup() and dup2(), fcntl()'s F_DUPFD should
	 * return EINVAL when the new descriptor is out of bounds.
	 */
	if (oldd < 0)
		return (EBADF);
	if (newd < 0)
		return (mode == FDDUP_FCNTL ? EINVAL : EBADF);
	maxfd = getmaxfd(td);
	if (newd >= maxfd)
		return (mode == FDDUP_FCNTL ? EINVAL : EBADF);

	error = EBADF;
	FILEDESC_XLOCK(fdp);
	if (fget_noref(fdp, oldd) == NULL)
		goto unlock;
	if (mode == FDDUP_FIXED && oldd == newd) {
		td->td_retval[0] = newd;
		fdp->fd_ofiles[newd].fde_flags |= fddup_to_fde_flags(flags);
		error = 0;
		goto unlock;
	}

	oldfde = &fdp->fd_ofiles[oldd];
	oldfp = oldfde->fde_file;
#ifdef MAC
	error = mac_file_check_dup(td->td_ucred, oldfp, oldd);
	if (error != 0)
		goto unlock;
#endif
	if (!fhold(oldfp)) {
		/* The MAC check above may have cleared error. */
		error = EBADF;
		goto unlock;
	}

	/*
	 * If the caller specified a file descriptor, make sure the file
	 * table is large enough to hold it, and grab it.  Otherwise, just
	 * allocate a new descriptor the usual way.
	 */
	switch (mode) {
	case FDDUP_NORMAL:
	case FDDUP_FCNTL:
		if ((error = fdalloc(td, newd, &newd)) != 0) {
			fdrop(oldfp, td);
			goto unlock;
		}
		break;
	case FDDUP_FIXED:
		if (newd >= fdp->fd_nfiles) {
			/*
			 * The resource limits are here instead of e.g.
			 * fdalloc(), because the file descriptor table may be
			 * shared between processes, so we can't really use
			 * racct_add()/racct_sub().  Instead of counting the
			 * number of actually allocated descriptors, just put
			 * the limit on the size of the file descriptor table.
			 */
#ifdef RACCT
			if (RACCT_ENABLED()) {
				error = racct_set_unlocked(p, RACCT_NOFILE, newd + 1);
				if (error != 0) {
					error = EMFILE;
					fdrop(oldfp, td);
					goto unlock;
				}
			}
#endif
			fdgrowtable_exp(fdp, newd + 1);
		}
		if (!fdisused(fdp, newd))
			fdused(fdp, newd);
		break;
	default:
		KASSERT(0, ("%s unsupported mode %d", __func__, mode));
	}

	KASSERT(oldd != newd, ("new fd is same as old"));

	/* Refetch oldfde because the table may have grown and old one freed. */
	oldfde = &fdp->fd_ofiles[oldd];
	KASSERT(oldfp == oldfde->fde_file,
	    ("fdt_ofiles shift from growth observed at fd %d",
	    oldd));

	newfde = &fdp->fd_ofiles[newd];
	delfp = newfde->fde_file;

	nioctls = filecaps_copy_prep(&oldfde->fde_caps);
	nxioctls = filecaps_copy_prep(&oldfde->fde_xfer_caps);

	/*
	 * Duplicate the source descriptor.
	 */
#ifdef CAPABILITIES
	seqc_write_begin(&newfde->fde_seqc);
#endif
	oioctls = filecaps_free_prep(&newfde->fde_caps);
	oxioctls = filecaps_free_prep(&newfde->fde_xfer_caps);
	fde_copy(oldfde, newfde);
	filecaps_copy_finish(&oldfde->fde_caps, &newfde->fde_caps,
	    nioctls);
	filecaps_copy_finish(&oldfde->fde_xfer_caps,
	    &newfde->fde_xfer_caps, nxioctls);
	newfde->fde_flags = (oldfde->fde_flags & ~(UF_EXCLOSE | UF_FOCLOSE)) |
	    fddup_to_fde_flags(flags);
	/*
	 * The states came with fde_copy.  The two flags above are rewritten
	 * from the dup's own, as for any entry; fork and exec act on the
	 * states.
	 */
	FDE_PIN_ASSERT(newfde);
#ifdef CAPABILITIES
	seqc_write_end(&newfde->fde_seqc);
#endif
	td->td_retval[0] = newd;
	SDT_PROBE6(fd, , , dup, oldfp, oldd, newd, p->p_pid,
	    td->td_ucred, oldfp->f_type);

	error = 0;

	if (delfp != NULL) {
		(void) closefp(fdp, newd, delfp, td, true, false);
		FILEDESC_UNLOCK_ASSERT(fdp);
	} else {
unlock:
		FILEDESC_XUNLOCK(fdp);
	}

	filecaps_free_finish(oioctls);
	filecaps_free_finish(oxioctls);
	return (error);
}

static void
sigiofree(struct sigio *sigio)
{
	crfree(sigio->sio_ucred);
	free(sigio, M_SIGIO);
}

static struct sigio *
funsetown_locked(struct sigio *sigio)
{
	struct proc *p;
	struct pgrp *pg;

	SIGIO_ASSERT_LOCKED();

	if (sigio == NULL)
		return (NULL);
	*sigio->sio_myref = NULL;
	if (sigio->sio_pgid < 0) {
		pg = sigio->sio_pgrp;
		PGRP_LOCK(pg);
		SLIST_REMOVE(&pg->pg_sigiolst, sigio, sigio, sio_pgsigio);
		PGRP_UNLOCK(pg);
	} else {
		p = sigio->sio_proc;
		PROC_LOCK(p);
		SLIST_REMOVE(&p->p_sigiolst, sigio, sigio, sio_pgsigio);
		PROC_UNLOCK(p);
	}
	return (sigio);
}

/*
 * If sigio is on the list associated with a process or process group,
 * disable signalling from the device, remove sigio from the list and
 * free sigio.
 */
void
funsetown(struct sigio **sigiop)
{
	struct sigio *sigio;

	/* Racy check, consumers must provide synchronization. */
	if (*sigiop == NULL)
		return;

	SIGIO_LOCK();
	sigio = funsetown_locked(*sigiop);
	SIGIO_UNLOCK();
	if (sigio != NULL)
		sigiofree(sigio);
}

/*
 * Free a list of sigio structures.  The caller must ensure that new sigio
 * structures cannot be added after this point.  For process groups this is
 * guaranteed using the proctree lock; for processes, the P_WEXIT flag serves
 * as an interlock.
 */
void
funsetownlst(struct sigiolst *sigiolst)
{
	struct proc *p;
	struct pgrp *pg;
	struct sigio *sigio, *tmp;

	/* Racy check. */
	sigio = SLIST_FIRST(sigiolst);
	if (sigio == NULL)
		return;

	p = NULL;
	pg = NULL;

	SIGIO_LOCK();
	sigio = SLIST_FIRST(sigiolst);
	if (sigio == NULL) {
		SIGIO_UNLOCK();
		return;
	}

	/*
	 * Every entry of the list should belong to a single proc or pgrp.
	 */
	if (sigio->sio_pgid < 0) {
		pg = sigio->sio_pgrp;
		sx_assert(&proctree_lock, SX_XLOCKED);
		PGRP_LOCK(pg);
	} else /* if (sigio->sio_pgid > 0) */ {
		p = sigio->sio_proc;
		PROC_LOCK(p);
		KASSERT((p->p_flag & P_WEXIT) != 0,
		    ("%s: process %p is not exiting", __func__, p));
	}

	SLIST_FOREACH(sigio, sigiolst, sio_pgsigio) {
		*sigio->sio_myref = NULL;
		if (pg != NULL) {
			KASSERT(sigio->sio_pgid < 0,
			    ("Proc sigio in pgrp sigio list"));
			KASSERT(sigio->sio_pgrp == pg,
			    ("Bogus pgrp in sigio list"));
		} else /* if (p != NULL) */ {
			KASSERT(sigio->sio_pgid > 0,
			    ("Pgrp sigio in proc sigio list"));
			KASSERT(sigio->sio_proc == p,
			    ("Bogus proc in sigio list"));
		}
	}

	if (pg != NULL)
		PGRP_UNLOCK(pg);
	else
		PROC_UNLOCK(p);
	SIGIO_UNLOCK();

	SLIST_FOREACH_SAFE(sigio, sigiolst, sio_pgsigio, tmp)
		sigiofree(sigio);
}

/*
 * This is common code for FIOSETOWN ioctl called by fcntl(fd, F_SETOWN, arg).
 *
 * After permission checking, add a sigio structure to the sigio list for
 * the process or process group.
 */
int
fsetown(pid_t pgid, struct sigio **sigiop)
{
	struct proc *proc;
	struct pgrp *pgrp;
	struct sigio *osigio, *sigio;
	int ret;

	if (pgid == 0) {
		funsetown(sigiop);
		return (0);
	}

	sigio = malloc(sizeof(struct sigio), M_SIGIO, M_WAITOK);
	sigio->sio_pgid = pgid;
	sigio->sio_ucred = crhold(curthread->td_ucred);
	sigio->sio_myref = sigiop;

	ret = 0;
	if (pgid > 0) {
		ret = pget(pgid, PGET_NOTWEXIT | PGET_NOTID | PGET_HOLD, &proc);
		SIGIO_LOCK();
		osigio = funsetown_locked(*sigiop);
		if (ret == 0) {
			PROC_LOCK(proc);
			_PRELE(proc);
			if ((proc->p_flag & P_WEXIT) != 0) {
				ret = ESRCH;
			} else if (proc->p_session !=
			    curthread->td_proc->p_session) {
				/*
				 * Policy - Don't allow a process to FSETOWN a
				 * process in another session.
				 *
				 * Remove this test to allow maximum flexibility
				 * or restrict FSETOWN to the current process or
				 * process group for maximum safety.
				 */
				ret = EPERM;
			} else {
				sigio->sio_proc = proc;
				SLIST_INSERT_HEAD(&proc->p_sigiolst, sigio,
				    sio_pgsigio);
			}
			PROC_UNLOCK(proc);
		}
	} else /* if (pgid < 0) */ {
		sx_slock(&proctree_lock);
		SIGIO_LOCK();
		osigio = funsetown_locked(*sigiop);
		pgrp = pgfind(-pgid);
		if (pgrp == NULL) {
			ret = ESRCH;
		} else {
			if (pgrp->pg_session != curthread->td_proc->p_session) {
				/*
				 * Policy - Don't allow a process to FSETOWN a
				 * process in another session.
				 *
				 * Remove this test to allow maximum flexibility
				 * or restrict FSETOWN to the current process or
				 * process group for maximum safety.
				 */
				ret = EPERM;
			} else {
				sigio->sio_pgrp = pgrp;
				SLIST_INSERT_HEAD(&pgrp->pg_sigiolst, sigio,
				    sio_pgsigio);
			}
			PGRP_UNLOCK(pgrp);
		}
		sx_sunlock(&proctree_lock);
	}
	if (ret == 0)
		*sigiop = sigio;
	SIGIO_UNLOCK();
	if (osigio != NULL)
		sigiofree(osigio);
	if (ret != 0)
		sigiofree(sigio);
	return (ret);
}

/*
 * This is common code for FIOGETOWN ioctl called by fcntl(fd, F_GETOWN, arg).
 */
pid_t
fgetown(struct sigio **sigiop)
{
	pid_t pgid;

	SIGIO_LOCK();
	pgid = (*sigiop != NULL) ? (*sigiop)->sio_pgid : 0;
	SIGIO_UNLOCK();
	return (pgid);
}

static int
closefp_impl(struct filedesc *fdp, int fd, struct file *fp, struct thread *td,
    bool audit)
{
	bool chan;
	int error;

	FILEDESC_XLOCK_ASSERT(fdp);

	/*
	 * We now hold the fp reference that used to be owned by the
	 * descriptor array.  We have to unlock the FILEDESC *AFTER*
	 * knote_fdclose to prevent a race of the fd getting opened, a knote
	 * added, and deleteing a knote for the new fd.
	 */
	if (__predict_false(!TAILQ_EMPTY(&fdp->fd_kqlist)))
		knote_fdclose(td, fd);

	if (fp->f_ops->fo_fdclose != NULL)
		fp->f_ops->fo_fdclose(fp, fd, td);
	SDT_PROBE6(fd, , , close, fp, fd, td->td_proc->p_pid,
	    td->td_ucred, fp->f_type, refcount_load(&fp->f_count));
	FILEDESC_XUNLOCK(fdp);

#ifdef MAC
	mac_file_notify_close(td->td_ucred, fp, fd);
#endif
#ifdef AUDIT
	if (AUDITING_TD(td) && audit)
		audit_sysclose(td, fd, fp);
#endif
	/* fp may be freed by closef(). */
	chan = fp->f_type == DTYPE_CHANNEL;
	error = closef(fp, td);
	/*
	 * A channel descriptor's reference is gone: the cycle collector may
	 * now find what only queues hold (channel(4), sys_channel.c).
	 */
	if (chan)
		chan_gc_closed();

	/*
	 * All paths leading up to closefp() will have already removed or
	 * replaced the fd in the filedesc table, so a restart would not
	 * operate on the same file.
	 */
	if (error == ERESTART)
		error = EINTR;

	return (error);
}

static int
closefp_hl(struct filedesc *fdp, int fd, struct file *fp, struct thread *td,
    bool holdleaders, bool audit)
{
	int error;

	FILEDESC_XLOCK_ASSERT(fdp);

	if (holdleaders) {
		if (td->td_proc->p_fdtol != NULL) {
			/*
			 * Ask fdfree() to sleep to ensure that all relevant
			 * process leaders can be traversed in closef().
			 */
			fdp->fd_holdleaderscount++;
		} else {
			holdleaders = false;
		}
	}

	error = closefp_impl(fdp, fd, fp, td, audit);
	if (holdleaders) {
		FILEDESC_XLOCK(fdp);
		fdp->fd_holdleaderscount--;
		if (fdp->fd_holdleaderscount == 0 &&
		    fdp->fd_holdleaderswakeup != 0) {
			fdp->fd_holdleaderswakeup = 0;
			wakeup(&fdp->fd_holdleaderscount);
		}
		FILEDESC_XUNLOCK(fdp);
	}
	return (error);
}

static int
closefp(struct filedesc *fdp, int fd, struct file *fp, struct thread *td,
    bool holdleaders, bool audit)
{

	FILEDESC_XLOCK_ASSERT(fdp);

	if (__predict_false(td->td_proc->p_fdtol != NULL)) {
		return (closefp_hl(fdp, fd, fp, td, holdleaders, audit));
	} else {
		return (closefp_impl(fdp, fd, fp, td, audit));
	}
}

/*
 * Close a file descriptor.
 */
#ifndef _SYS_SYSPROTO_H_
struct close_args {
	int     fd;
};
#endif
/* ARGSUSED */
int
sys_close(struct thread *td, struct close_args *uap)
{

	return (kern_close(td, uap->fd));
}

int
kern_close(struct thread *td, int fd)
{
	struct filedesc *fdp;
	struct file *fp;

	fdp = td->td_proc->p_fd;

	FILEDESC_XLOCK(fdp);
	if ((fp = fget_noref(fdp, fd)) == NULL) {
		FILEDESC_XUNLOCK(fdp);
		return (EBADF);
	}
	fdfree(fdp, fd);

	/* closefp() drops the FILEDESC lock for us. */
	return (closefp(fdp, fd, fp, td, true, true));
}

void
fdinstall_prop_tighten(struct fdinstall_prop *dst,
    const struct fdinstall_prop *src)
{

	dst->fip_xfer_state = cap_state_tighter(CAP_STATE_XFER,
	    dst->fip_xfer_state, src->fip_xfer_state);
	dst->fip_cloexec_state = cap_state_tighter(CAP_STATE_CLOEXEC,
	    dst->fip_cloexec_state, src->fip_cloexec_state);
	dst->fip_clofork_state = cap_state_tighter(CAP_STATE_CLOFORK,
	    dst->fip_clofork_state, src->fip_clofork_state);
	dst->fip_fde_flags |= src->fip_fde_flags &
	    (UF_MMAP_CAPMODE | UF_LOOKUP_CAPMODE);
}

/*
 * A reopen of the file behind entry fd carries the entry's Boundary states,
 * capability-mode flags and, with xcaps, its transfer ceiling, as a
 * transfer does (fdxfer_source_locked), so the new entry is never looser
 * than the one it was made from.  *prop becomes the tighter of itself and
 * the entry's states; *xcaps (may be NULL) the entry's ceiling, or, when
 * already set (valid rights), the intersection of both.  An entry that no
 * longer holds fp (closed or replaced since the lookup took fp) is EBADF;
 * any entry that still holds it is one the process has.
 */
int
fdprop_reopen(struct filedesc *fdp, int fd, const struct file *fp,
    struct fdinstall_prop *prop, struct filecaps *xcaps)
{
	struct filedescent *fde;
	struct fdinstall_prop src;
	struct filecaps ceiling;
	int error;

	FILEDESC_SLOCK(fdp);
	fde = fdeget_noref(fdp, fd);
	if (fde == NULL || fde->fde_file != fp) {
		error = EBADF;
	} else {
		src.fip_xfer_state = fde->fde_xfer_state;
		src.fip_cloexec_state = fde->fde_cloexec_state;
		src.fip_clofork_state = fde->fde_clofork_state;
		src.fip_fde_flags = fde->fde_flags;
		fdinstall_prop_tighten(prop, &src);
		if (xcaps != NULL && !cap_rights_is_valid(&xcaps->fc_rights))
			(void)filecaps_copy(&fde->fde_xfer_caps, xcaps, true);
		else if (xcaps != NULL) {
			(void)filecaps_copy(&fde->fde_xfer_caps, &ceiling,
			    true);
			filecaps_restrict(xcaps, &ceiling);
			filecaps_free(&ceiling);
		}
		error = 0;
	}
	FILEDESC_SUNLOCK(fdp);
	return (error);
}

/*
 * Capture a reopen's current caps, descriptor flags, Boundary states and
 * transfer ceiling from one entry.  The caller holds fp; all output
 * pointers and needed are non-NULL, and caps and xcaps must be empty.
 * A replacement with a different file fails before properties are returned.
 * A same-file replacement is permitted, but all properties come from that
 * replacement, not a mixture.
 */
int
fdprop_reopen_snapshot(struct filedesc *fdp, int fd, const struct file *fp,
    const cap_rights_t *needed, struct fdinstall_prop *prop,
    struct filecaps *caps, struct filecaps *xcaps, uint8_t *flagsp)
{
	struct filedescent *fde;
	struct fdinstall_prop src;
	int error;

	MPASS(needed != NULL && prop != NULL && caps != NULL &&
	    xcaps != NULL && flagsp != NULL);
	MPASS(caps->fc_ioctls == NULL && xcaps->fc_ioctls == NULL);
	MPASS(!cap_rights_is_valid(&caps->fc_rights));
	MPASS(!cap_rights_is_valid(&xcaps->fc_rights));
	FILEDESC_SLOCK(fdp);
	fde = fdeget_noref(fdp, fd);
	if (fde == NULL || fde->fde_file != fp) {
		error = EBADF;
		goto out;
	}
#ifdef CAPABILITIES
	error = cap_check(cap_rights_fde_inline(fde), needed);
	if (error != 0)
		goto out;
	(void)filecaps_copy(&fde->fde_caps, caps, true);
#else
	(void)needed;
	filecaps_fill(caps);
#endif
	(void)filecaps_copy(&fde->fde_xfer_caps, xcaps, true);
	src.fip_xfer_state = fde->fde_xfer_state;
	src.fip_cloexec_state = fde->fde_cloexec_state;
	src.fip_clofork_state = fde->fde_clofork_state;
	src.fip_fde_flags = fde->fde_flags;
	fdinstall_prop_tighten(prop, &src);
	*flagsp = fde->fde_flags;
	error = 0;
out:
	FILEDESC_SUNLOCK(fdp);
	return (error);
}

/*
 * Close descriptor fd of the current process, whose file fp a transfer
 * has just taken (fdxfer_source_locked, with its own reference), as
 * close(2) closes it: the entry goes, knotes, fo_fdclose, the MAC and
 * audit notifications and closef (the process's POSIX locks on a vnode
 * are released).  fp stays alive on the taker's reference.  Called with
 * the table exclusively locked; returns with it unlocked.  The result of
 * the close is not reported: the take has succeeded.
 */
void
fdclose_taken(struct thread *td, struct filedesc *fdp, int fd,
    struct file *fp)
{

	FILEDESC_XLOCK_ASSERT(fdp);
	MPASS(fdp == td->td_proc->p_fd);
	MPASS(fget_noref(fdp, fd) == fp);
	MPASS(refcount_load(&fp->f_count) >= 2);
	fdfree(fdp, fd);
	(void)closefp(fdp, fd, fp, td, true, true);
}

static int
close_range_flags(struct thread *td, u_int lowfd, u_int highfd, int flags)
{
	struct filedesc *fdp;
	struct fdescenttbl *fdt;
	struct filedescent *fde;
	int fd, fde_flags;

	fde_flags = close_range_to_fde_flags(flags);
	fdp = td->td_proc->p_fd;
	FILEDESC_XLOCK(fdp);
	fdt = atomic_load_ptr(&fdp->fd_files);
	highfd = MIN(highfd, fdt->fdt_nfiles - 1);
	fd = lowfd;
	if (__predict_false(fd > highfd)) {
		goto out_locked;
	}
	for (; fd <= highfd; fd++) {
		fde = &fdt->fdt_ofiles[fd];
		if (fde->fde_file != NULL)
			fde->fde_flags |= fde_flags;
	}
out_locked:
	FILEDESC_XUNLOCK(fdp);
	return (0);
}

static int
close_range_impl(struct thread *td, u_int lowfd, u_int highfd)
{
	struct filedesc *fdp;
	const struct fdescenttbl *fdt;
	struct file *fp;
	int fd;

	fdp = td->td_proc->p_fd;
	FILEDESC_XLOCK(fdp);
	fdt = atomic_load_ptr(&fdp->fd_files);
	highfd = MIN(highfd, fdt->fdt_nfiles - 1);
	fd = lowfd;
	if (__predict_false(fd > highfd)) {
		goto out_locked;
	}
	for (;;) {
		fp = fdt->fdt_ofiles[fd].fde_file;
		if (fp == NULL) {
			if (fd == highfd)
				goto out_locked;
		} else {
			fdfree(fdp, fd);
			(void) closefp(fdp, fd, fp, td, true, true);
			if (fd == highfd)
				goto out_unlocked;
			FILEDESC_XLOCK(fdp);
			fdt = atomic_load_ptr(&fdp->fd_files);
		}
		fd++;
	}
out_locked:
	FILEDESC_XUNLOCK(fdp);
out_unlocked:
	return (0);
}

int
kern_close_range(struct thread *td, int flags, u_int lowfd, u_int highfd)
{

	/*
	 * Check this prior to clamping; closefrom(3) with only fd 0, 1, and 2
	 * open should not be a usage error.  From a close_range() perspective,
	 * close_range(3, ~0U, 0) in the same scenario should also likely not
	 * be a usage error as all fd above 3 are in-fact already closed.
	 */
	if (highfd < lowfd) {
		return (EINVAL);
	}

	if ((flags & (CLOSE_RANGE_CLOEXEC | CLOSE_RANGE_CLOFORK)) != 0)
		return (close_range_flags(td, lowfd, highfd, flags));

	return (close_range_impl(td, lowfd, highfd));
}

#ifndef _SYS_SYSPROTO_H_
struct close_range_args {
	u_int	lowfd;
	u_int	highfd;
	int	flags;
};
#endif
int
sys_close_range(struct thread *td, struct close_range_args *uap)
{

	AUDIT_ARG_FD(uap->lowfd);
	AUDIT_ARG_CMD(uap->highfd);
	AUDIT_ARG_FFLAGS(uap->flags);

	if ((uap->flags & ~(CLOSE_RANGE_CLOEXEC | CLOSE_RANGE_CLOFORK)) != 0)
		return (EINVAL);
	return (kern_close_range(td, uap->flags, uap->lowfd, uap->highfd));
}

#ifdef COMPAT_FREEBSD12
/*
 * Close open file descriptors.
 */
#ifndef _SYS_SYSPROTO_H_
struct freebsd12_closefrom_args {
	int	lowfd;
};
#endif
/* ARGSUSED */
int
freebsd12_closefrom(struct thread *td, struct freebsd12_closefrom_args *uap)
{
	u_int lowfd;

	AUDIT_ARG_FD(uap->lowfd);

	/*
	 * Treat negative starting file descriptor values identical to
	 * closefrom(0) which closes all files.
	 */
	lowfd = MAX(0, uap->lowfd);
	return (kern_close_range(td, 0, lowfd, ~0U));
}
#endif	/* COMPAT_FREEBSD12 */

#if defined(COMPAT_43)
/*
 * Return status information about a file descriptor.
 */
#ifndef _SYS_SYSPROTO_H_
struct ofstat_args {
	int	fd;
	struct	ostat *sb;
};
#endif
/* ARGSUSED */
int
ofstat(struct thread *td, struct ofstat_args *uap)
{
	struct ostat oub;
	struct stat ub;
	int error;

	error = kern_fstat(td, uap->fd, &ub);
	if (error == 0) {
		cvtstat(&ub, &oub);
		error = copyout(&oub, uap->sb, sizeof(oub));
	}
	return (error);
}
#endif /* COMPAT_43 */

#if defined(COMPAT_FREEBSD11)
int
freebsd11_fstat(struct thread *td, struct freebsd11_fstat_args *uap)
{
	struct stat sb;
	struct freebsd11_stat osb;
	int error;

	error = kern_fstat(td, uap->fd, &sb);
	if (error != 0)
		return (error);
	error = freebsd11_cvtstat(&sb, &osb);
	if (error == 0)
		error = copyout(&osb, uap->sb, sizeof(osb));
	return (error);
}
#endif	/* COMPAT_FREEBSD11 */

/*
 * Return status information about a file descriptor.
 */
#ifndef _SYS_SYSPROTO_H_
struct fstat_args {
	int	fd;
	struct	stat *sb;
};
#endif
/* ARGSUSED */
int
sys_fstat(struct thread *td, struct fstat_args *uap)
{
	struct stat ub;
	int error;

	error = kern_fstat(td, uap->fd, &ub);
	if (error == 0)
		error = copyout(&ub, uap->sb, sizeof(ub));
	return (error);
}

int
kern_fstat(struct thread *td, int fd, struct stat *sbp)
{
	struct file *fp;
	int error;

	AUDIT_ARG_FD(fd);

	error = fget(td, fd, &cap_fstat_rights, &fp);
	if (__predict_false(error != 0))
		return (error);

	AUDIT_ARG_FILE(td->td_proc, fp);
#ifdef MAC
	error = mac_file_check_stat(td->td_ucred, fp->f_cred, fp);
	if (error != 0) {
		fdrop(fp, td);
		return (error);
	}
#endif

	sbp->st_filerev = 0;
	sbp->st_bsdflags = 0;
	error = fo_stat(fp, sbp, td->td_ucred);
	fdrop(fp, td);
#ifdef __STAT_TIME_T_EXT
	sbp->st_atim_ext = 0;
	sbp->st_mtim_ext = 0;
	sbp->st_ctim_ext = 0;
	sbp->st_btim_ext = 0;
#endif
#ifdef KTRACE
	if (KTRPOINT(td, KTR_STRUCT))
		ktrstat_error(sbp, error);
#endif
	return (error);
}

#if defined(COMPAT_FREEBSD11)
/*
 * Return status information about a file descriptor.
 */
#ifndef _SYS_SYSPROTO_H_
struct freebsd11_nfstat_args {
	int	fd;
	struct	nstat *sb;
};
#endif
/* ARGSUSED */
int
freebsd11_nfstat(struct thread *td, struct freebsd11_nfstat_args *uap)
{
	struct nstat nub;
	struct stat ub;
	int error;

	error = kern_fstat(td, uap->fd, &ub);
	if (error != 0)
		return (error);
	error = freebsd11_cvtnstat(&ub, &nub);
	if (error != 0)
		error = copyout(&nub, uap->sb, sizeof(nub));
	return (error);
}
#endif /* COMPAT_FREEBSD11 */

/*
 * Return pathconf information about a file descriptor.
 */
#ifndef _SYS_SYSPROTO_H_
struct fpathconf_args {
	int	fd;
	int	name;
};
#endif
/* ARGSUSED */
int
sys_fpathconf(struct thread *td, struct fpathconf_args *uap)
{
	long value;
	int error;

	error = kern_fpathconf(td, uap->fd, uap->name, &value);
	if (error == 0)
		td->td_retval[0] = value;
	return (error);
}

int
kern_fpathconf(struct thread *td, int fd, int name, long *valuep)
{
	struct file *fp;
	int error;

	error = fget(td, fd, &cap_fpathconf_rights, &fp);
	if (error != 0)
		return (error);

	if (name == _PC_ASYNC_IO) {
		*valuep = _POSIX_ASYNCHRONOUS_IO;
		error = 0;
	} else
		error = fo_pathconf(fp, name, valuep, td);
	fdrop(fp, td);
	return (error);
}

/*
 * Copy filecaps structure allocating memory for ioctls array if needed.
 *
 * The last parameter indicates whether the fdtable is locked. If it is not and
 * ioctls are encountered, copying fails and the caller must lock the table.
 *
 * Note that if the table was not locked, the caller has to check the relevant
 * sequence counter to determine whether the operation was successful.
 */
bool
filecaps_copy(const struct filecaps *src, struct filecaps *dst, bool locked)
{
	size_t size;

	if (src->fc_ioctls != NULL && !locked)
		return (false);
	memcpy(dst, src, sizeof(*src));
	if (src->fc_ioctls == NULL)
		return (true);

	KASSERT(src->fc_nioctls > 0,
	    ("fc_ioctls != NULL, but fc_nioctls=%hd", src->fc_nioctls));

	size = sizeof(src->fc_ioctls[0]) * src->fc_nioctls;
	dst->fc_ioctls = malloc(size, M_FILECAPS, M_WAITOK);
	memcpy(dst->fc_ioctls, src->fc_ioctls, size);
	return (true);
}

static u_long *
filecaps_copy_prep(const struct filecaps *src)
{
	u_long *ioctls;
	size_t size;

	if (__predict_true(src->fc_ioctls == NULL))
		return (NULL);

	KASSERT(src->fc_nioctls > 0,
	    ("fc_ioctls != NULL, but fc_nioctls=%hd", src->fc_nioctls));

	size = sizeof(src->fc_ioctls[0]) * src->fc_nioctls;
	ioctls = malloc(size, M_FILECAPS, M_WAITOK);
	return (ioctls);
}

static void
filecaps_copy_finish(const struct filecaps *src, struct filecaps *dst,
    u_long *ioctls)
{
	size_t size;

	*dst = *src;
	if (__predict_true(src->fc_ioctls == NULL)) {
		MPASS(ioctls == NULL);
		return;
	}

	size = sizeof(src->fc_ioctls[0]) * src->fc_nioctls;
	dst->fc_ioctls = ioctls;
	bcopy(src->fc_ioctls, dst->fc_ioctls, size);
}

/*
 * Move filecaps structure to the new place and clear the old place.
 */
void
filecaps_move(struct filecaps *src, struct filecaps *dst)
{

	*dst = *src;
	bzero(src, sizeof(*src));
}

/*
 * Fill the given filecaps structure with full rights.
 */
void
filecaps_fill(struct filecaps *fcaps)
{

	CAP_ALL(&fcaps->fc_rights);
	fcaps->fc_ioctls = NULL;
	fcaps->fc_nioctls = -1;
	fcaps->fc_fcntls = CAP_FCNTL_ALL;
}

/*
 * Intersect a descriptor's effective rights with a transfer ceiling.
 * Preserve the cap_rights_t metadata by expressing intersection in terms
 * of cap_rights_remove().
 */
void
filecaps_restrict(struct filecaps *dst, const struct filecaps *limit)
{
	cap_rights_t remove;
	u_long *cmds;
	int i, j, lnioctls, ncmds;

	remove = dst->fc_rights;
	cap_rights_remove(&remove, &limit->fc_rights);
	cap_rights_remove(&dst->fc_rights, &remove);
	dst->fc_fcntls &= limit->fc_fcntls;

	if (!cap_rights_is_set(&dst->fc_rights, CAP_FCNTL))
		dst->fc_fcntls = 0;

	if (!cap_rights_is_set(&dst->fc_rights, CAP_IOCTL)) {
		filecaps_free_ioctl(dst);
		dst->fc_nioctls = 0;
		return;
	}

	/*
	 * A positive count with no list is a list that was dropped (see
	 * fgetvp_lookup()); it cannot be intersected, so fail closed and
	 * treat it as permitting no ioctls rather than dereferencing it.
	 */
	if (dst->fc_nioctls > 0 && dst->fc_ioctls == NULL)
		dst->fc_nioctls = 0;
	lnioctls = limit->fc_nioctls;
	if (lnioctls > 0 && limit->fc_ioctls == NULL)
		lnioctls = 0;

	if (lnioctls == -1)
		return;
	if (dst->fc_nioctls == -1) {
		filecaps_free_ioctl(dst);
		if (lnioctls == 0) {
			dst->fc_nioctls = 0;
			return;
		}
		dst->fc_ioctls = mallocarray(lnioctls,
		    sizeof(dst->fc_ioctls[0]), M_FILECAPS, M_WAITOK);
		memcpy(dst->fc_ioctls, limit->fc_ioctls,
		    lnioctls * sizeof(dst->fc_ioctls[0]));
		dst->fc_nioctls = lnioctls;
		return;
	}

	ncmds = 0;
	cmds = NULL;
	if (dst->fc_nioctls != 0 && lnioctls != 0) {
		/*
		 * One slot per entry of dst: a list may name a command more
		 * than once (cap_ioctls_limit(2) accepts that), and every
		 * copy that the limit allows is kept, so the intersection can
		 * be longer than the limit's list.
		 */
		cmds = mallocarray(dst->fc_nioctls, sizeof(cmds[0]), M_FILECAPS,
		    M_WAITOK);
		for (i = 0; i < dst->fc_nioctls; i++) {
			for (j = 0; j < lnioctls; j++) {
				if (dst->fc_ioctls[i] == limit->fc_ioctls[j]) {
					KASSERT(ncmds < dst->fc_nioctls,
					    ("%s: %d commands kept of %d", __func__,
					    ncmds, dst->fc_nioctls));
					cmds[ncmds++] = dst->fc_ioctls[i];
					break;
				}
			}
		}
	}
	filecaps_free_ioctl(dst);
	if (ncmds == 0) {
		free(cmds, M_FILECAPS);
		cmds = NULL;
	}
	dst->fc_ioctls = cmds;
	dst->fc_nioctls = ncmds;
}

/*
 * Ceilings on an entry to be installed (struct fdlimits, sys/filedesc.h).
 */
void
fdlimits_init(struct fdlimits *fl)
{

	bzero(fl, sizeof(*fl));
	filecaps_fill(&fl->fl_caps);
	filecaps_fill(&fl->fl_xcaps);
}

void
fdlimits_free(struct fdlimits *fl)
{

	filecaps_free(&fl->fl_caps);
	filecaps_free(&fl->fl_xcaps);
	bzero(fl, sizeof(*fl));
}

void
fdlimits_tighten(struct fdlimits *dst, const struct fdlimits *src)
{

	filecaps_restrict(&dst->fl_caps, &src->fl_caps);
	filecaps_restrict(&dst->fl_xcaps, &src->fl_xcaps);
	fdinstall_prop_tighten(&dst->fl_prop, &src->fl_prop);
	dst->fl_set |= src->fl_set;
}

/*
 * Does limit ask for more than have holds, in the parts named (rights,
 * fcntls, ioctls)?  A named ioctl list asks for each of its commands.
 */
static bool
filecaps_exceeds(const struct filecaps *limit, const struct filecaps *have,
    bool rights, bool fcntls, bool ioctls)
{
	int i, j;

	if (rights && !cap_rights_contains(&have->fc_rights,
	    &limit->fc_rights))
		return (true);
	if (fcntls && (limit->fc_fcntls & ~have->fc_fcntls) != 0)
		return (true);
	if (!ioctls || have->fc_nioctls == -1)
		return (false);
	for (i = 0; i < limit->fc_nioctls; i++) {
		for (j = 0; j < have->fc_nioctls; j++)
			if (have->fc_ioctls != NULL &&
			    have->fc_ioctls[j] == limit->fc_ioctls[i])
				break;
		if (j == have->fc_nioctls)
			return (true);
	}
	return (false);
}

bool
fdlimits_apply(const struct fdlimits *lim, struct filecaps *fcaps,
    struct fdinstall_prop *prop, struct filecaps *xcaps)
{
	bool clipped;

	clipped = filecaps_exceeds(&lim->fl_caps, fcaps,
	    (lim->fl_set & FDL_RIGHTS) != 0, (lim->fl_set & FDL_FCNTLS) != 0,
	    (lim->fl_set & FDL_IOCTLS) != 0) ||
	    filecaps_exceeds(&lim->fl_xcaps, xcaps,
	    (lim->fl_set & FDL_XRIGHTS) != 0,
	    (lim->fl_set & FDL_XFCNTLS) != 0,
	    (lim->fl_set & FDL_XIOCTLS) != 0);
	if ((lim->fl_set & FDL_XFER) != 0)
		clipped |= cap_state_tighter(CAP_STATE_XFER,
		    prop->fip_xfer_state, lim->fl_prop.fip_xfer_state) !=
		    lim->fl_prop.fip_xfer_state;
	if ((lim->fl_set & FDL_CLOEXEC) != 0)
		clipped |= cap_state_tighter(CAP_STATE_CLOEXEC,
		    prop->fip_cloexec_state, lim->fl_prop.fip_cloexec_state) !=
		    lim->fl_prop.fip_cloexec_state;
	if ((lim->fl_set & FDL_CLOFORK) != 0)
		clipped |= cap_state_tighter(CAP_STATE_CLOFORK,
		    prop->fip_clofork_state, lim->fl_prop.fip_clofork_state) !=
		    lim->fl_prop.fip_clofork_state;
	filecaps_restrict(fcaps, &lim->fl_caps);
	filecaps_restrict(xcaps, &lim->fl_xcaps);
	fdinstall_prop_tighten(prop, &lim->fl_prop);
	return (clipped);
}

/*
 * Find the intersection of two filecaps structures and store the result in the
 * first structure.  This is a destructive operation on the src structure.
 */
void
filecaps_intersect(struct filecaps *src, struct filecaps *dst)
{

	/* A dropped ioctl list permits nothing; see filecaps_restrict(). */
	if (src->fc_nioctls > 0 && src->fc_ioctls == NULL)
		src->fc_nioctls = 0;
	if (dst->fc_nioctls > 0 && dst->fc_ioctls == NULL)
		dst->fc_nioctls = 0;
	cap_rights_intersect(&dst->fc_rights, &src->fc_rights);
	dst->fc_fcntls &= src->fc_fcntls;
	if (dst->fc_nioctls == -1) {
		dst->fc_ioctls = src->fc_ioctls;
		dst->fc_nioctls = src->fc_nioctls;
		src->fc_ioctls = NULL;
	} else if (src->fc_nioctls != -1) {
		int count;

		/*
		 * ioctl lists are usually short, so this dumb merge is fine.
		 * We could alternately sort both lists and walk them in
		 * parallel.
		 */
		count = 0;
		for (int i = 0; i < dst->fc_nioctls; i++) {
			bool found;

			found = false;
			for (int j = 0; j < src->fc_nioctls; j++) {
				if (dst->fc_ioctls[i] == src->fc_ioctls[j]) {
					count++;
					found = true;
					break;
				}
			}
			if (!found) {
				if (i != dst->fc_nioctls - 1)
					dst->fc_ioctls[i] =
					    dst->fc_ioctls[dst->fc_nioctls - 1];
				dst->fc_nioctls--;
				i--;
			}
		}
		dst->fc_nioctls = count;
	}
	if (dst->fc_nioctls == 0)
		filecaps_free_ioctl(dst);
	filecaps_free(src);
}

/*
 * Free memory allocated within filecaps structure.
 */
static void
filecaps_free_ioctl(struct filecaps *fcaps)
{

	free(fcaps->fc_ioctls, M_FILECAPS);
	fcaps->fc_ioctls = NULL;
}

void
filecaps_free(struct filecaps *fcaps)
{

	filecaps_free_ioctl(fcaps);
	bzero(fcaps, sizeof(*fcaps));
}

bool
filecaps_full(const struct filecaps *fcaps)
{
	cap_rights_t allrights;

	CAP_ALL(&allrights);
	return (cap_rights_contains(&fcaps->fc_rights, &allrights) &&
	    fcaps->fc_fcntls == CAP_FCNTL_ALL && fcaps->fc_nioctls == -1);
}

static u_long *
filecaps_free_prep(struct filecaps *fcaps)
{
	u_long *ioctls;

	ioctls = fcaps->fc_ioctls;
	bzero(fcaps, sizeof(*fcaps));
	return (ioctls);
}

static void
filecaps_free_finish(u_long *ioctls)
{

	free(ioctls, M_FILECAPS);
}

/*
 * Validate the given filecaps structure.
 */
static void
filecaps_validate(const struct filecaps *fcaps, const char *func)
{

	KASSERT(cap_rights_is_valid(&fcaps->fc_rights),
	    ("%s: invalid rights", func));
	KASSERT((fcaps->fc_fcntls & ~CAP_FCNTL_ALL) == 0,
	    ("%s: invalid fcntls", func));
	KASSERT(fcaps->fc_fcntls == 0 ||
	    cap_rights_is_set(&fcaps->fc_rights, CAP_FCNTL),
	    ("%s: fcntls without CAP_FCNTL", func));
	/*
	 * open calls without WANTIOCTLCAPS free caps but leave the counter
	 */
#if 0
	KASSERT(fcaps->fc_ioctls != NULL ? fcaps->fc_nioctls > 0 :
	    (fcaps->fc_nioctls == -1 || fcaps->fc_nioctls == 0),
	    ("%s: invalid ioctls", func));
#endif
	KASSERT(fcaps->fc_nioctls == 0 ||
	    cap_rights_is_set(&fcaps->fc_rights, CAP_IOCTL),
	    ("%s: ioctls without CAP_IOCTL", func));
}

static void
fdgrowtable_exp(struct filedesc *fdp, int nfd)
{
	int nfd1;

	FILEDESC_XLOCK_ASSERT(fdp);

	nfd1 = fdp->fd_nfiles * 2;
	if (nfd1 < nfd)
		nfd1 = nfd;
	fdgrowtable(fdp, nfd1);
}

/*
 * Grow the file table to accommodate (at least) nfd descriptors.
 * fdroom() predicts the size fdalloc() asks for (and charges to racct);
 * keep the two in step.
 */
static void
fdgrowtable(struct filedesc *fdp, int nfd)
{
	struct filedesc0 *fdp0;
	struct freetable *ft;
	struct fdescenttbl *ntable;
	struct fdescenttbl *otable;
	int nnfiles, onfiles;
	NDSLOTTYPE *nmap, *omap;

	KASSERT(fdp->fd_nfiles > 0, ("zero-length file table"));
	KASSERT(fdp->fd_nfiles >= NDFILE, ("file table of length %d shorter "
	    "than NDFILE (%d)", fdp->fd_nfiles, NDFILE));
	KASSERT(fdp->fd_nfiles == NDFILE || fdp->fd_nfiles % NDENTRIES == 0,
	    ("file table of length %d should be multiple of NDENTRIES (%zu)",
	    fdp->fd_nfiles, NDENTRIES));
	KASSERT((fdp->fd_nfiles == NDFILE) == ((intptr_t)fdp->fd_files -
	    offsetof(struct filedesc0, fd_dfiles) == (intptr_t)fdp -
	    offsetof(struct filedesc0, fd_fd)), ("file table of length %d "
	    "should have %s table", fdp->fd_nfiles, fdp->fd_nfiles == NDFILE ?
	    "initial" : "dynamic"));
	KASSERT((NDSLOTS(fdp->fd_nfiles) <= NDSLOTS(NDFILE)) == ((intptr_t)
	    fdp->fd_map - offsetof(struct filedesc0, fd_dmap) == (intptr_t)fdp -
	    offsetof(struct filedesc0, fd_fd)), ("file table of length %d "
	    "should have %s map", fdp->fd_nfiles, NDSLOTS(fdp->fd_nfiles) <=
	    NDSLOTS(NDFILE) ? "initial" : "dynamic"));

	/* save old values */
	onfiles = fdp->fd_nfiles;
	otable = fdp->fd_files;
	omap = fdp->fd_map;

	/* compute the size of the new table */
	nnfiles = NDSLOTS(nfd) * NDENTRIES; /* round up */
	if (nnfiles <= onfiles)
		/* the table is already large enough */
		return;

	/*
	 * Allocate a new table.  We need enough space for the number of
	 * entries, file entries themselves and the struct freetable we will use
	 * when we decommission the table and place it on the freelist.
	 * We place the struct freetable in the middle so we don't have
	 * to worry about padding.
	 */
	ntable = malloc(offsetof(struct fdescenttbl, fdt_ofiles) +
	    nnfiles * sizeof(ntable->fdt_ofiles[0]) +
	    sizeof(struct freetable),
	    M_FILEDESC, M_ZERO | M_WAITOK);
	/* copy the old data */
	ntable->fdt_nfiles = nnfiles;
	memcpy(ntable->fdt_ofiles, otable->fdt_ofiles,
	    onfiles * sizeof(ntable->fdt_ofiles[0]));

	/*
	 * Allocate a new map only if the old one is not large enough.
	 *
	 * The initial struct filedesc0 object contains a table and map sized
	 * for NDFILE (20) entries which means the initial map can accomodate
	 * up to NDENTRIES (32 or 64) before requiring reallocation.
	 *
	 * As the new table size (nnfiles) is always rounded up to a multiple
	 * of NDENTRIES, the map will be fully utilised following the first
	 * enlargement, whether it is still the initial map (which will be the
	 * case if nnfiles == NDENTRIES) or if a new one that has has been
	 * allocated (which will be the case if nnfiles == X*NDENTRIES for some
	 * X > 1). In either case, subsequent enlargements will always allocate
	 * a new map to go along with the new table.
	 */
	if (NDSLOTS(nnfiles) > NDSLOTS(onfiles)) {
		nmap = malloc(NDSLOTS(nnfiles) * NDSLOTSIZE, M_FILEDESC,
		    M_ZERO | M_WAITOK);
		/* copy over the old data and update the pointer */
		memcpy(nmap, omap, NDSLOTS(onfiles) * sizeof(*omap));
		fdp->fd_map = nmap;
	} else {
		nmap = NULL;
	}

	/*
	 * Make sure that ntable is correctly initialized before we replace
	 * fd_files poiner. Otherwise fget_unlocked() may see inconsistent
	 * data.
	 */
	atomic_store_rel_ptr((volatile void *)&fdp->fd_files, (uintptr_t)ntable);

	/*
	 * Free the old file table when not shared by other threads or processes.
	 * The old file table is considered to be shared when either are true:
	 * - The process has more than one thread.
	 * - The file descriptor table has been shared via fdshare().
	 *
	 * When shared, the old file table will be placed on a freelist
	 * which will be processed when the struct filedesc is released.
	 *
	 * Note that if onfiles == NDFILE, we're dealing with the original
	 * static allocation contained within (struct filedesc0 *)fdp,
	 * which must not be freed.
	 */
	if (onfiles > NDFILE) {
		/*
		 * Note we may be called here from fdinit while allocating a
		 * table for a new process in which case ->p_fd points
		 * elsewhere.
		 */
		if (curproc->p_fd != fdp || FILEDESC_IS_ONLY_USER(fdp)) {
			free(otable, M_FILEDESC);
		} else {
			ft = (struct freetable *)&otable->fdt_ofiles[onfiles];
			fdp0 = (struct filedesc0 *)fdp;
			ft->ft_table = otable;
			SLIST_INSERT_HEAD(&fdp0->fd_free, ft, ft_next);
		}
	}
	/*
	 * The map does not have the same possibility of threads still
	 * holding references to it.  So always free it as long as it
	 * does not reference the original static allocation and a new
	 * map was allocated.
	 */
	if (nmap != NULL && NDSLOTS(onfiles) > NDSLOTS(NDFILE))
		free(omap, M_FILEDESC);
}

/*
 * Allocate a file descriptor for the process.
 */
int
fdalloc(struct thread *td, int minfd, int *result)
{
	struct proc *p = td->td_proc;
	struct filedesc *fdp = p->p_fd;
	int fd, maxfd, allocfd;
#ifdef RACCT
	int error;
#endif

	FILEDESC_XLOCK_ASSERT(fdp);

	if (fdp->fd_freefile > minfd)
		minfd = fdp->fd_freefile;

	maxfd = getmaxfd(td);

	/*
	 * Search the bitmap for a free descriptor starting at minfd.
	 * If none is found, grow the file table.
	 */
	fd = fd_first_free(fdp, minfd, fdp->fd_nfiles);
	if (__predict_false(fd >= maxfd))
		return (EMFILE);
	if (__predict_false(fd >= fdp->fd_nfiles)) {
		/* fdroom() repeats this growth and limit test: keep in step. */
		allocfd = min(fd * 2, maxfd);
#ifdef RACCT
		if (RACCT_ENABLED()) {
			error = racct_set_unlocked(p, RACCT_NOFILE, allocfd);
			if (error != 0)
				return (EMFILE);
		}
#endif
		/*
		 * fd is already equal to first free descriptor >= minfd, so
		 * we only need to grow the table and we are done.
		 */
		fdgrowtable_exp(fdp, allocfd);
	}

	/*
	 * Perform some sanity checks, then mark the file descriptor as
	 * used and return it to the caller.
	 */
	KASSERT(fd >= 0 && fd < min(maxfd, fdp->fd_nfiles),
	    ("invalid descriptor %d", fd));
	KASSERT(!fdisused(fdp, fd),
	    ("fd_first_free() returned non-free descriptor"));
	KASSERT(fdp->fd_ofiles[fd].fde_file == NULL,
	    ("file descriptor isn't free"));
	fdused(fdp, fd);
	*result = fd;
	return (0);
}

/*
 * Allocate n file descriptors for the process.
 */
int
fdallocn(struct thread *td, int minfd, int *fds, int n)
{
	struct proc *p = td->td_proc;
	struct filedesc *fdp = p->p_fd;
	int i;

	FILEDESC_XLOCK_ASSERT(fdp);

	for (i = 0; i < n; i++)
		if (fdalloc(td, 0, &fds[i]) != 0)
			break;

	if (i < n) {
		for (i--; i >= 0; i--)
			fdunused(fdp, fds[i]);
		return (EMFILE);
	}

	return (0);
}

/*
 * Give back n descriptors fdallocn() reserved and nothing was installed
 * in, the table still exclusively locked since: a receive that reserves
 * its slots before it takes a message and then cannot take it
 * (channel(4)).
 */
void
fdunallocn(struct thread *td, const int *fds, int n)
{
	struct filedesc *fdp = td->td_proc->p_fd;
	int i;

	FILEDESC_XLOCK_ASSERT(fdp);
	for (i = 0; i < n; i++)
		fdunused(fdp, fds[i]);
}

/*
 * Whether n more descriptors would fit in td's table now, by fdalloc's
 * limit test: the first n free descriptors from fd_freefile must be below
 * getmaxfd (RLIMIT_NOFILE, maxfilesperproc), and growing the table to hold
 * them must stay within the racct NOFILE deny limit.  Nothing is reserved,
 * the table is not grown and racct is not charged (racct_get_available
 * instead of racct_set, so no rctl log/signal action runs).  Returns 0 or
 * EMFILE; a later fdalloc can still fail if the table fills meanwhile.
 * kern_socket and kern_socketpair of a DescriptorQueue-attached process
 * use it to refuse with EMFILE before the consultation, as upstream's
 * falloc-first order would (D155).
 */
int
fdroom(struct thread *td, int n)
{
	struct proc *p;
	struct filedesc *fdp;
	int error, fd, maxfd, nfiles;

	MPASS(n > 0);
	p = td->td_proc;
	fdp = p->p_fd;
	maxfd = getmaxfd(td);
	error = 0;
	FILEDESC_SLOCK(fdp);
	nfiles = fdp->fd_nfiles;
	fd = fdp->fd_freefile - 1;
	while (n-- > 0) {
		fd = fd_first_free(fdp, fd + 1, fdp->fd_nfiles);
		if (__predict_false(fd >= maxfd)) {
			error = EMFILE;
			break;
		}
		if (fd >= nfiles)
			nfiles = min(fd * 2, maxfd);
	}
#ifdef RACCT
	if (error == 0 && RACCT_ENABLED() && nfiles > fdp->fd_nfiles &&
	    (uint64_t)nfiles > racct_get_available(p, RACCT_NOFILE))
		error = EMFILE;
#endif
	FILEDESC_SUNLOCK(fdp);
	return (error);
}

/*
 * Create a new open file structure and allocate a file descriptor for the
 * process that refers to it.  We add one reference to the file for the
 * descriptor table and one reference for resultfp. This is to prevent us
 * being preempted and the entry in the descriptor table closed after we
 * release the FILEDESC lock.
 */
int
falloc_caps(struct thread *td, struct file **resultfp, int *resultfd, int flags,
    struct filecaps *fcaps)
{
	struct file *fp;
	int error, fd;

	MPASS(resultfp != NULL);
	MPASS(resultfd != NULL);

	error = _falloc_noinstall(td, &fp, 2);
	if (__predict_false(error != 0)) {
		return (error);
	}

	error = finstall_refed(td, fp, &fd, flags, fcaps);
	if (__predict_false(error != 0)) {
		falloc_abort(td, fp);
		return (error);
	}

	*resultfp = fp;
	*resultfd = fd;

	return (0);
}

/*
 * Create a new open file structure without allocating a file descriptor.
 */
int
_falloc_noinstall(struct thread *td, struct file **resultfp, u_int n)
{
	struct file *fp;
	int maxuserfiles = maxfiles - (maxfiles / 20);
	int openfiles_new;
	static struct timeval lastfail;
	static int curfail;

	KASSERT(resultfp != NULL, ("%s: resultfp == NULL", __func__));
	MPASS(n > 0);

	openfiles_new = atomic_fetchadd_int(&openfiles, 1) + 1;
	if ((openfiles_new >= maxuserfiles &&
	    priv_check(td, PRIV_MAXFILES) != 0) ||
	    openfiles_new >= maxfiles) {
		atomic_subtract_int(&openfiles, 1);
		if (ppsratecheck(&lastfail, &curfail, 1)) {
			printf("kern.maxfiles limit exceeded by uid %i, (%s) "
			    "please see tuning(7).\n", td->td_ucred->cr_ruid, td->td_proc->p_comm);
		}
		return (ENFILE);
	}
	fp = uma_zalloc(file_zone, M_WAITOK);
	bzero(fp, sizeof(*fp));
	refcount_init(&fp->f_count, n);
	fp->f_cred = crhold(td->td_ucred);
	fp->f_ops = &badfileops;
	*resultfp = fp;
	return (0);
}

void
falloc_abort(struct thread *td, struct file *fp)
{

	/*
	 * For assertion purposes.
	 */
	refcount_init(&fp->f_count, 0);
	_fdrop(fp, td);
}

/*
 * Install a file in a file descriptor table.
 */
void
_finstall(struct filedesc *fdp, struct file *fp, int fd, int flags,
    struct filecaps *fcaps)
{

	_finstall_prop(fdp, fp, fd, flags, fcaps, NULL);
}

/*
 * Install a file with optional non-default descriptor propagation states.
 * The entry is initialized while the descriptor table remains exclusively
 * locked, so no fork, exec, or transfer can observe default states first.
 * A pinned file gets the pinned states whatever the caller asked for.
 */
void
_finstall_prop(struct filedesc *fdp, struct file *fp, int fd, int flags,
    struct filecaps *fcaps, const struct fdinstall_prop *prop)
{

	_finstall_prop_xcaps(fdp, fp, fd, flags, fcaps, prop, NULL);
}

void
_finstall_prop_xcaps(struct filedesc *fdp, struct file *fp, int fd,
    int flags, struct filecaps *fcaps, const struct fdinstall_prop *prop,
    struct filecaps *xcaps)
{
	struct filedescent *fde;

	MPASS(fp != NULL);
	if (fcaps != NULL)
		filecaps_validate(fcaps, __func__);
	MPASS(prop == NULL || prop->fip_xfer_state <= CAP_XFER_NONE);
	MPASS(prop == NULL ||
	    prop->fip_cloexec_state <= CAP_CLOEXEC_ONCE);
	MPASS(prop == NULL ||
	    prop->fip_clofork_state <= CAP_CLOFORK_ONCE);
	MPASS(prop == NULL || (prop->fip_fde_flags &
	    ~(UF_MMAP_CAPMODE | UF_LOOKUP_CAPMODE)) == 0);
	FILEDESC_XLOCK_ASSERT(fdp);

	fde = &fdp->fd_ofiles[fd];
#ifdef CAPABILITIES
	seqc_write_begin(&fde->fde_seqc);
#endif
	fde->fde_file = fp;
	fde->fde_flags = open_to_fde_flags(flags, true);
	if (prop == NULL) {
		fde->fde_xfer_state = CAP_XFER_UNLIMITED;
		fde->fde_cloexec_state = CAP_CLOEXEC_UNLOCKED;
		fde->fde_clofork_state = CAP_CLOFORK_UNLOCKED;
	} else {
		fde->fde_xfer_state = prop->fip_xfer_state;
		fde->fde_cloexec_state = prop->fip_cloexec_state;
		fde->fde_clofork_state = prop->fip_clofork_state;
		/*
		 * Capability-mode restrictions carried by a transferred
		 * descriptor are set inside the same seqc section as the
		 * file pointer, so no lockless lookup can see the new
		 * entry without them.
		 */
		fde->fde_flags |= prop->fip_fde_flags &
		    (UF_MMAP_CAPMODE | UF_LOOKUP_CAPMODE);
	}
	if (__predict_false((fp->f_flag & FPINNED) != 0)) {
		fde->fde_xfer_state = CAP_XFER_NONE;
		fde->fde_cloexec_state = CAP_CLOEXEC_LOCKED;
		fde->fde_clofork_state = CAP_CLOFORK_LOCKED;
		fde->fde_flags |= UF_EXCLOSE | UF_FOCLOSE;
		/*
		 * Mark the table inside the entry's seqc section, so that
		 * no lookup, locked or lockless, finds the file here before
		 * the mark is set (dq_caller_holds_queue()).
		 */
		atomic_store_rel_int(&fdp->fd_pinned, 1);
	}
	FDE_PIN_ASSERT(fde);
	if (fcaps != NULL)
		filecaps_move(fcaps, &fde->fde_caps);
	else
		filecaps_fill(&fde->fde_caps);
	if (xcaps != NULL)
		filecaps_move(xcaps, &fde->fde_xfer_caps);
	else
		filecaps_fill(&fde->fde_xfer_caps);
#ifdef CAPABILITIES
	seqc_write_end(&fde->fde_seqc);
#endif
}

int
finstall_refed(struct thread *td, struct file *fp, int *fd, int flags,
    struct filecaps *fcaps)
{

	return (finstall_refed_prop(td, fp, fd, flags, fcaps, NULL));
}

int
finstall_refed_prop(struct thread *td, struct file *fp, int *fd, int flags,
    struct filecaps *fcaps, const struct fdinstall_prop *prop)
{

	return (finstall_refed_gate(td, fp, fd, flags, fcaps, prop, NULL));
}

/*
 * As finstall_refed_prop(), through a gate: a last test that stays true
 * until the file is visible in the table.
 *
 * 'fg_enter' is called once, on the installing thread, with its process's
 * descriptor table exclusively locked and a number allocated.  It may
 * acquire one non-sleepable mutex and, when it returns 0, leaves it held;
 * 'fg_exit' is then called exactly once, after the entry is written, and
 * releases it.  So what 'fg_enter' tested under that mutex cannot change
 * before the entry exists.  If 'fg_enter' returns non-zero it holds
 * nothing: the number is released, the value is returned, nothing is
 * installed and, as for an allocation failure, the caller keeps the file
 * reference and 'fcaps'.  Neither callback sleeps.  An allocation failure
 * (EMFILE) comes before the gate.  'gate' NULL is finstall_refed_prop().
 */
int
finstall_refed_gate(struct thread *td, struct file *fp, int *fd, int flags,
    struct filecaps *fcaps, const struct fdinstall_prop *prop,
    const struct fdinstall_gate *gate)
{

	return (finstall_refed_gate_xcaps(td, fp, fd, flags, fcaps, prop, NULL,
	    gate));
}

/*
 * As finstall_refed_gate(), with the entry's transfer ceiling (xcaps,
 * consumed on success like fcaps; NULL: everything).
 */
int
finstall_refed_gate_xcaps(struct thread *td, struct file *fp, int *fd,
    int flags, struct filecaps *fcaps, const struct fdinstall_prop *prop,
    struct filecaps *xcaps, const struct fdinstall_gate *gate)
{
	struct filedesc *fdp = td->td_proc->p_fd;
	int error;

	MPASS(fd != NULL);

	FILEDESC_XLOCK(fdp);
	error = fdalloc(td, 0, fd);
	if (error == 0 && gate != NULL) {
		error = gate->fg_enter(gate->fg_arg);
		if (error != 0)
			fdunused(fdp, *fd);
	}
	if (__predict_true(error == 0)) {
		_finstall_prop_xcaps(fdp, fp, *fd, flags, fcaps, prop, xcaps);
		if (gate != NULL)
			gate->fg_exit(gate->fg_arg);
		SDT_PROBE6(fd, , , install, fp, *fd, td->td_proc->p_pid,
		    td->td_ucred, fp->f_type, flags);
	}
	FILEDESC_XUNLOCK(fdp);
	return (error);
}

int
finstall(struct thread *td, struct file *fp, int *fd, int flags,
    struct filecaps *fcaps)
{

	return (finstall_prop(td, fp, fd, flags, fcaps, NULL));
}

int
finstall_prop(struct thread *td, struct file *fp, int *fd, int flags,
    struct filecaps *fcaps, const struct fdinstall_prop *prop)
{
	int error;

	MPASS(fd != NULL);

	if (!fhold(fp))
		return (EBADF);
	error = finstall_refed_prop(td, fp, fd, flags, fcaps, prop);
	if (__predict_false(error != 0)) {
		fdrop(fp, td);
	}
	return (error);
}

/*
 * Build a new filedesc structure from another.
 *
 * If fdp is not NULL, return with it shared locked.
 */
struct filedesc *
fdinit(void)
{
	struct filedesc0 *newfdp0;
	struct filedesc *newfdp;

	newfdp0 = uma_zalloc(filedesc0_zone, M_WAITOK | M_ZERO);
	newfdp = &newfdp0->fd_fd;

	/* Create the file descriptor table. */
	FILEDESC_LOCK_INIT(newfdp);
	refcount_init(&newfdp->fd_refcnt, 1);
	refcount_init(&newfdp->fd_holdcnt, 1);
	newfdp->fd_map = newfdp0->fd_dmap;
	newfdp->fd_files = (struct fdescenttbl *)&newfdp0->fd_dfiles;
	newfdp->fd_files->fdt_nfiles = NDFILE;

	return (newfdp);
}

/*
 * Build a pwddesc structure from another.
 * Copy the current, root, and jail root vnode references.
 *
 * If pdp is not NULL and keeplock is true, return with it (exclusively) locked.
 */
struct pwddesc *
pdinit(struct pwddesc *pdp, bool keeplock)
{
	struct pwddesc *newpdp;
	struct pwd *newpwd;
	struct dqres *prealloc;

	newpdp = malloc(sizeof(*newpdp), M_PWDDESC, M_WAITOK | M_ZERO);

	PWDDESC_LOCK_INIT(newpdp);
	refcount_init(&newpdp->pd_refcount, 1);
	newpdp->pd_cmask = CMASK;
	newpdp->pd_procs = 1;

	if (pdp == NULL) {
		newpwd = pwd_alloc();
		smr_serialized_store(&newpdp->pd_pwd, newpwd, true);
		return (newpdp);
	}

	/*
	 * The DescriptorQueue attachment is copied with the directories
	 * (D123): its record is allocated before the lock and the test
	 * repeated under it, since an ATTACH may commit in between.
	 */
	prealloc = atomic_load_ptr(&pdp->pd_dqres) != NULL ?
	    dqres_alloc(M_WAITOK) : NULL;
	PWDDESC_XLOCK(pdp);
	while (pdp->pd_dqres != NULL && prealloc == NULL) {
		PWDDESC_XUNLOCK(pdp);
		prealloc = dqres_alloc(M_WAITOK);
		PWDDESC_XLOCK(pdp);
	}
	dqres_pd_inherit_locked(newpdp, pdp, &prealloc);
	newpwd = pwd_hold_pwddesc(pdp);
	smr_serialized_store(&newpdp->pd_pwd, newpwd, true);
	if (!keeplock)
		PWDDESC_XUNLOCK(pdp);
	if (prealloc != NULL)
		dqres_free_unused(prealloc);
	return (newpdp);
}

/*
 * Hold either filedesc or pwddesc of the passed process.
 *
 * The process lock is used to synchronize against the target exiting and
 * freeing the data.
 *
 * Clearing can be ilustrated in 3 steps:
 * 1. set the pointer to NULL. Either routine can race against it, hence
 *   atomic_load_ptr.
 * 2. observe the process lock as not taken. Until then fdhold/pdhold can
 *   race to either still see the pointer or find NULL. It is still safe to
 *   grab a reference as clearing is stalled.
 * 3. after the lock is observed as not taken, any fdhold/pdhold calls are
 *   guaranteed to see NULL, making it safe to finish clearing
 */
struct filedesc *
fdhold(struct proc *p)
{
	struct filedesc *fdp;

	PROC_LOCK_ASSERT(p, MA_OWNED);
	fdp = atomic_load_ptr(&p->p_fd);
	if (fdp != NULL)
		refcount_acquire(&fdp->fd_holdcnt);
	return (fdp);
}

/*
 * 5BSD: pdhold, pddrop and pdref are exported (upstream keeps the first
 * two static) for dq(4), whose queue holds its owner's pwddesc so that
 * another thread can read the owner's root (dq owner pwddesc,
 * dq-supervision-follows-responsibility.md 6.2a).
 */
struct pwddesc *
pdhold(struct proc *p)
{
	struct pwddesc *pdp;

	PROC_LOCK_ASSERT(p, MA_OWNED);
	pdp = atomic_load_ptr(&p->p_pd);
	if (pdp != NULL)
		refcount_acquire(&pdp->pd_refcount);
	return (pdp);
}

/* 5BSD: one more reference of a pwddesc already held (see pdhold). */
void
pdref(struct pwddesc *pdp)
{

	refcount_acquire(&pdp->pd_refcount);
}

void
fddrop(struct filedesc *fdp)
{

	if (refcount_load(&fdp->fd_holdcnt) > 1) {
		if (refcount_release(&fdp->fd_holdcnt) == 0)
			return;
	}

	FILEDESC_LOCK_DESTROY(fdp);
	uma_zfree(filedesc0_zone, fdp);
}

void
pddrop(struct pwddesc *pdp)
{
	struct pwd *pwd;
	struct dqres *dr;

	if (refcount_release_if_not_last(&pdp->pd_refcount))
		return;

	PWDDESC_XLOCK(pdp);
	if (refcount_release(&pdp->pd_refcount) == 0) {
		PWDDESC_XUNLOCK(pdp);
		return;
	}
	pwd = PWDDESC_XLOCKED_LOAD_PWD(pdp);
	pwd_set(pdp, NULL);
	dr = pdp->pd_dqres;
	pdp->pd_dqres = NULL;
	PWDDESC_XUNLOCK(pdp);
	pwd_drop(pwd);
	dqres_pd_release(dr);	/* after unlocking (D123) */

	PWDDESC_LOCK_DESTROY(pdp);
	free(pdp, M_PWDDESC);
}

/*
 * Share a filedesc structure.
 */
struct filedesc *
fdshare(struct filedesc *fdp)
{

	refcount_acquire(&fdp->fd_refcnt);
	return (fdp);
}

/*
 * Share a pwddesc structure.
 */
struct pwddesc *
pdshare(struct pwddesc *pdp)
{
	refcount_acquire(&pdp->pd_refcount);
	PWDDESC_XLOCK(pdp);
	pdp->pd_procs++;
	PWDDESC_XUNLOCK(pdp);
	return (pdp);
}

/*
 * Unshare a filedesc structure, if necessary by making a copy
 */
void
fdunshare(struct thread *td)
{
	struct filedesc *tmp;
	struct proc *p = td->td_proc;

	if (refcount_load(&p->p_fd->fd_refcnt) == 1)
		return;

	/*
	 * The process leaves a table others keep.  Its queues are pinned to
	 * that table and the copy omits them: they die here.
	 */
	DQRES_OWNER_GONE(p);
	tmp = fdcopy(p->p_fd, p, false);
	fdescfree(td);
	p->p_fd = tmp;
}

/*
 * fdunshare() in two steps, for a caller that checks the table it would get
 * before it changes the process (the exec guard's attach at an exec's
 * commit, which must leave a refused process unchanged): the private copy,
 * or NULL when the table is not shared; then exactly one of
 * fdunshare_install() and fdunshare_discard().
 */
struct filedesc *
fdunshare_copy(struct thread *td)
{
	struct proc *p;

	p = td->td_proc;
	if (refcount_load(&p->p_fd->fd_refcnt) == 1)
		return (NULL);
	return (fdcopy(p->p_fd, p, false));
}

void
fdunshare_install(struct thread *td, struct filedesc *tmp)
{
	struct proc *p;

	if (tmp == NULL)
		return;
	p = td->td_proc;
	/* As fdunshare(): the queues pinned to the shared table die. */
	DQRES_OWNER_GONE(p);
	fdescfree(td);
	p->p_fd = tmp;
}

void
fdunshare_discard(struct thread *td, struct filedesc *tmp)
{

	if (tmp == NULL)
		return;
	if (refcount_release(&tmp->fd_refcnt))
		fdescfree_fds(td, tmp);
}

/*
 * Linux unshare must retain every descriptor and its open description.  The
 * native fork copy path can omit or recreate descriptors, including kqueues
 * that back Linux epoll.  Reject such tables during the source snapshot.
 */
int
fdunshare_preserving(struct thread *td)
{
	struct filedesc *tmp;
	struct proc *p;

	p = td->td_proc;
	if (refcount_load(&p->p_fd->fd_refcnt) == 1)
		return (0);
	tmp = fdcopy_internal(p->p_fd, p, false, true);
	if (tmp == NULL)
		return (EINVAL);
	fdescfree(td);
	p->p_fd = tmp;
	return (0);
}

/*
 * Unshare a pwddesc structure.
 */
void
pdunshare(struct thread *td)
{
	struct pwddesc *pdp;
	struct proc *p;
	u_int procs;

	p = td->td_proc;
	/*
	 * Not shared.  5BSD: counted in processes, not references, so that
	 * a pdhold by anything else (a sysctl reader, a dq queue holding its
	 * owner's pwddesc) does not force a copy (dq owner pwddesc,
	 * dq-supervision-follows-responsibility.md 6.2a).
	 */
	pdp = p->p_pd;
	PWDDESC_XLOCK(pdp);
	procs = pdp->pd_procs;
	PWDDESC_XUNLOCK(pdp);
	if (procs == 1)
		return;

	/*
	 * 5BSD: the process leaves a working-directory state others keep.
	 * Its queues are pinned to its tables: they die here, as in
	 * fdunshare (dq owner pwddesc, 6.2a).
	 */
	DQRES_OWNER_GONE(p);
	pdp = pdcopy(p->p_pd);
	pd_replace(td, pdp);
}

/*
 * Replace the process's pwddesc (D147): pdunshare and fork_norfproc's
 * RFCFDG.  Under PROC_LOCK -> PWDDESC_XLOCK(old), the section ATTACH
 * commits in, the new pwddesc (not yet published, so unlocked) takes the
 * old one's binding if they differ; the record is pre-allocated with both
 * locks dropped and the test repeated.  pdhold readers take PROC_LOCK, so
 * the store needs no PROC_WAIT_UNLOCKED.
 */
void
pd_replace(struct thread *td, struct pwddesc *newpdp)
{
	struct proc *p;
	struct pwddesc *old;
	struct dqres *prealloc, *stale;

	p = td->td_proc;
	old = p->p_pd;
	MPASS(old != NULL && old != newpdp);
	prealloc = stale = NULL;
	for (;;) {
		PROC_LOCK(p);
		PWDDESC_XLOCK(old);
		if (!dqres_same_binding(old->pd_dqres, newpdp->pd_dqres)) {
			if (old->pd_dqres != NULL && prealloc == NULL) {
				PWDDESC_XUNLOCK(old);
				PROC_UNLOCK(p);
				prealloc = dqres_alloc(M_WAITOK);
				continue;
			}
			stale = newpdp->pd_dqres;
			newpdp->pd_dqres = NULL;
			dqres_pd_inherit_locked(newpdp, old, &prealloc);
		}
		old->pd_procs--;
		atomic_store_ptr(&p->p_pd, newpdp);
		PWDDESC_XUNLOCK(old);
		PROC_UNLOCK(p);
		break;
	}
	pddrop(old);
	dqres_pd_release(stale);
	if (prealloc != NULL)
		dqres_free_unused(prealloc);
}

/*
 * Copy a filedesc structure.  A NULL pointer in returns a NULL reference,
 * this is to ease callers, not catch errors.  If isfork is true, consume
 * CAP_CLOFORK_ONCE states while constructing the child's table.  Internal
 * copies used to unshare a table must not consume a fork boundary.  A Linux
 * unshare copy rejects entries that this native copy would omit or recreate.
 */
static struct filedesc *
fdcopy_internal(struct filedesc *fdp, struct proc *p1, bool isfork,
    bool reject_lossy)
{
	struct filedesc *newfdp;
	struct filedescent *nfde, *ofde;
	struct file *fp;
	int i, lastfile;
	bool fork_pass;

	MPASS(fdp != NULL);

	fork_pass = false;
	newfdp = fdinit();
	/*
	 * CAP_CLOFORK_ONCE consumption mutates the source table.  A real fork
	 * therefore takes the exclusive lock so the first of concurrent forks
	 * consumes it atomically.  Preserve the shared-lock path for internal
	 * copies that do not cross a fork boundary.
	 */
	if (isfork)
		FILEDESC_XLOCK(fdp);
	else
		FILEDESC_SLOCK(fdp);
	for (;;) {
		lastfile = fdlastfile(fdp);
		if (lastfile < newfdp->fd_nfiles)
			break;
		if (isfork)
			FILEDESC_XUNLOCK(fdp);
		else
			FILEDESC_SUNLOCK(fdp);
		fdgrowtable(newfdp, lastfile + 1);
		if (isfork)
			FILEDESC_XLOCK(fdp);
		else
			FILEDESC_SLOCK(fdp);
	}
	if (reject_lossy) {
		FILEDESC_FOREACH_FDE(fdp, i, ofde) {
			const struct fileops *ops;

			ops = ofde->fde_file->f_ops;
			if ((ops->fo_flags & DFLAG_FORK) != 0 ||
			    (ops->fo_flags & DFLAG_PASSABLE) == 0 ||
			    (ofde->fde_flags & UF_FOCLOSE) != 0 ||
			    ofde->fde_clofork_state == CAP_CLOFORK_LOCKED) {
				FILEDESC_SUNLOCK(fdp);
				(void)refcount_release(&newfdp->fd_refcnt);
				fdescfree_fds(curthread, newfdp);
				return (NULL);
			}
		}
	}

	/*
	 * Copy all passable descriptors (i.e. not kqueue), and
	 * prepare to handle copyable but not passable descriptors
	 * (kqueues).
	 *
	 * The pass to handle copying is performed after all passable
	 * files are installed into the new file descriptor's table,
	 * since kqueues need all referenced file descriptors already
	 * valid, including other kqueues. For the same reason the
	 * copying is done in two passes by itself, first installing
	 * not fully initialized ('empty') copyable files into the new
	 * fd table, and then giving the subsystems a second chance to
	 * really fill the copied file backing structure with the
	 * content.
	 */
	newfdp->fd_freefile = fdp->fd_freefile;
	FILEDESC_FOREACH_FDE(fdp, i, ofde) {
		const struct fileops *ops;

		ops = ofde->fde_file->f_ops;
		fp = NULL;
		if ((ops->fo_flags & DFLAG_FORK) != 0 &&
		    (ofde->fde_flags & UF_FOCLOSE) == 0 &&
		    ofde->fde_clofork_state != CAP_CLOFORK_LOCKED) {
			if (ops->fo_fork(newfdp, ofde->fde_file, &fp, p1,
			    curthread) != 0) {
				/*
				 * The slot stays empty in the child; keep
				 * the free-fd hint at or below the lowest
				 * free slot or later allocations skip it
				 * (and fdcheckstd() asserts).
				 */
				if (i < newfdp->fd_freefile)
					newfdp->fd_freefile = i;
				continue;
			}
			fork_pass = true;
		} else if ((ops->fo_flags & DFLAG_PASSABLE) == 0 ||
		    (ofde->fde_flags & UF_FOCLOSE) != 0 ||
		    ofde->fde_clofork_state == CAP_CLOFORK_LOCKED ||
		    !fhold(ofde->fde_file)) {
			if (ofde->fde_clofork_state == CAP_CLOFORK_LOCKED)
				SDT_PROBE4(fd, , , clofork__enforce,
				    ofde->fde_file, i,
				    curthread->td_proc->p_pid,
				    ofde->fde_file->f_type);
			if (i < newfdp->fd_freefile)
				newfdp->fd_freefile = i;
			continue;
		}
		KASSERT((ofde->fde_file->f_flag & FPINNED) == 0,
		    ("%s: pinned file %p copied to another table", __func__,
		    ofde->fde_file));
		nfde = &newfdp->fd_ofiles[i];
		*nfde = *ofde;
		if (fp != NULL)
			nfde->fde_file = fp;
		filecaps_copy(&ofde->fde_caps, &nfde->fde_caps, true);
		filecaps_copy(&ofde->fde_xfer_caps, &nfde->fde_xfer_caps,
		    true);
		if (isfork &&
		    ofde->fde_clofork_state == CAP_CLOFORK_ONCE) {
			ofde->fde_clofork_state = CAP_CLOFORK_LOCKED;
			nfde->fde_clofork_state = CAP_CLOFORK_LOCKED;
			SDT_PROBE6(fd, , , clofork__consume,
			    nfde->fde_file, i, curthread->td_proc->p_pid,
			    p1->p_pid, curthread->td_ucred,
			    nfde->fde_file->f_type);
		}
		fdused_init(newfdp, i);
		SDT_PROBE6(fd, , , fork__inherit, nfde->fde_file, i,
		    curthread->td_proc->p_pid, p1->p_pid, curthread->td_ucred,
		    nfde->fde_file->f_type);
	}
	MPASS(newfdp->fd_freefile != -1);
	if (isfork)
		FILEDESC_XUNLOCK(fdp);
	else
		FILEDESC_SUNLOCK(fdp);

	/*
	 * Now handle copying kqueues, since all fds, including
	 * kqueues, are in place.
	 */
	if (__predict_false(fork_pass)) {
		FILEDESC_FOREACH_FDE(newfdp, i, nfde) {
			const struct fileops *ops;

			ops = nfde->fde_file->f_ops;
			if ((ops->fo_flags & DFLAG_FORK) == 0 ||
			    nfde->fde_file == NULL)
				continue;
			ops->fo_fork(newfdp, NULL, &nfde->fde_file, p1,
			    curthread);
		}
	}
	return (newfdp);
}

struct filedesc *
fdcopy(struct filedesc *fdp, struct proc *p1, bool isfork)
{
	return (fdcopy_internal(fdp, p1, isfork, false));
}

/*
 * Copy a pwddesc structure.
 */
struct pwddesc *
pdcopy(struct pwddesc *pdp)
{
	struct pwddesc *newpdp;

	MPASS(pdp != NULL);

	newpdp = pdinit(pdp, true);
	newpdp->pd_cmask = pdp->pd_cmask;
	PWDDESC_XUNLOCK(pdp);
	return (newpdp);
}

/* A pdcopy() result that was never installed. */
void
pdcopy_discard(struct pwddesc *pdp)
{

	KASSERT(refcount_load(&pdp->pd_refcount) == 1,
	    ("pdcopy_discard: pwddesc %p is in use", pdp));
	pddrop(pdp);
}

/*
 * Clear POSIX style locks. This is only used when fdp looses a reference (i.e.
 * one of processes using it exits) and the table used to be shared.
 */
static void
fdclearlocks(struct thread *td)
{
	struct filedesc *fdp;
	struct filedesc_to_leader *fdtol;
	struct flock lf;
	struct file *fp;
	struct proc *p;
	int i;

	p = td->td_proc;
	fdp = p->p_fd;
	fdtol = p->p_fdtol;
	MPASS(fdtol != NULL);

	FILEDESC_XLOCK(fdp);
	KASSERT(fdtol->fdl_refcount > 0,
	    ("filedesc_to_refcount botch: fdl_refcount=%d",
	    fdtol->fdl_refcount));
	if (fdtol->fdl_refcount == 1 &&
	    (p->p_leader->p_flag & P_ADVLOCK) != 0) {
		FILEDESC_FOREACH_FP(fdp, i, fp) {
			if (fp->f_ops->fo_advlock == NULL ||
			    !fhold(fp))
				continue;
			FILEDESC_XUNLOCK(fdp);
			lf.l_whence = SEEK_SET;
			lf.l_start = 0;
			lf.l_len = 0;
			lf.l_type = F_UNLCK;
			(void) fo_advlock(fp,
			    (caddr_t)p->p_leader, F_UNLCK,
			    &lf, F_POSIX | F_CLOSEUNLCK, td);
			FILEDESC_XLOCK(fdp);
			fdrop(fp, td);
		}
	}
retry:
	if (fdtol->fdl_refcount == 1) {
		if (fdp->fd_holdleaderscount > 0 &&
		    (p->p_leader->p_flag & P_ADVLOCK) != 0) {
			/*
			 * close() or kern_dup() has cleared a reference
			 * in a shared file descriptor table.
			 */
			fdp->fd_holdleaderswakeup = 1;
			sx_sleep(&fdp->fd_holdleaderscount,
			    FILEDESC_LOCK(fdp), PLOCK, "fdlhold", 0);
			goto retry;
		}
		if (fdtol->fdl_holdcount > 0) {
			/*
			 * Ensure that fdtol->fdl_leader remains
			 * valid in closef().
			 */
			fdtol->fdl_wakeup = 1;
			sx_sleep(fdtol, FILEDESC_LOCK(fdp), PLOCK,
			    "fdlhold", 0);
			goto retry;
		}
	}
	fdtol->fdl_refcount--;
	if (fdtol->fdl_refcount == 0 &&
	    fdtol->fdl_holdcount == 0) {
		fdtol->fdl_next->fdl_prev = fdtol->fdl_prev;
		fdtol->fdl_prev->fdl_next = fdtol->fdl_next;
	} else
		fdtol = NULL;
	p->p_fdtol = NULL;
	FILEDESC_XUNLOCK(fdp);
	if (fdtol != NULL)
		free(fdtol, M_FILEDESC_TO_LEADER);
}

/*
 * Release a filedesc structure.
 */
static void
fdescfree_fds(struct thread *td, struct filedesc *fdp)
{
	struct filedesc0 *fdp0;
	struct freetable *ft, *tft;
	struct filedescent *fde;
	struct file *fp;
	int i;

	KASSERT(refcount_load(&fdp->fd_refcnt) == 0,
	    ("%s: fd table %p carries references", __func__, fdp));

	/*
	 * Serialize with threads iterating over the table, if any.
	 */
	if (refcount_load(&fdp->fd_holdcnt) > 1) {
		FILEDESC_XLOCK(fdp);
		FILEDESC_XUNLOCK(fdp);
	}

	FILEDESC_FOREACH_FDE(fdp, i, fde) {
		fp = fde->fde_file;
		fdefree_last(fde);
		(void) closef(fp, td);
	}

	if (NDSLOTS(fdp->fd_nfiles) > NDSLOTS(NDFILE))
		free(fdp->fd_map, M_FILEDESC);
	if (fdp->fd_nfiles > NDFILE)
		free(fdp->fd_files, M_FILEDESC);

	fdp0 = (struct filedesc0 *)fdp;
	SLIST_FOREACH_SAFE(ft, &fdp0->fd_free, ft_next, tft)
		free(ft->ft_table, M_FILEDESC);

	fddrop(fdp);
}

void
fdescfree(struct thread *td)
{
	struct proc *p;
	struct filedesc *fdp;

	p = td->td_proc;
	fdp = p->p_fd;
	MPASS(fdp != NULL);

#ifdef RACCT
	if (RACCT_ENABLED())
		racct_set_unlocked(p, RACCT_NOFILE, 0);
#endif

	if (p->p_fdtol != NULL)
		fdclearlocks(td);

	/*
	 * Check fdhold for an explanation.
	 */
	atomic_store_ptr(&p->p_fd, NULL);
	atomic_thread_fence_seq_cst();
	PROC_WAIT_UNLOCKED(p);

	if (refcount_release(&fdp->fd_refcnt) == 0)
		return;

	fdescfree_fds(td, fdp);
}

void
pdescfree(struct thread *td)
{
	struct proc *p;
	struct pwddesc *pdp;

	p = td->td_proc;
	pdp = p->p_pd;
	MPASS(pdp != NULL);

	/*
	 * Check pdhold for an explanation.
	 */
	atomic_store_ptr(&p->p_pd, NULL);
	atomic_thread_fence_seq_cst();
	PROC_WAIT_UNLOCKED(p);

	PWDDESC_XLOCK(pdp);
	pdp->pd_procs--;
	PWDDESC_XUNLOCK(pdp);
	pddrop(pdp);
}

/*
 * For setugid programs, we don't want to people to use that setugidness
 * to generate error messages which write to a file which otherwise would
 * otherwise be off-limits to the process.  We check for filesystems where
 * the vnode can change out from under us after execve (like [lin]procfs).
 *
 * Since fdsetugidsafety calls this only for fd 0, 1 and 2, this check is
 * sufficient.  We also don't check for setugidness since we know we are.
 */
static bool
is_unsafe(struct file *fp)
{
	struct vnode *vp;

	if (fp->f_type != DTYPE_VNODE)
		return (false);

	vp = fp->f_vnode;
	return ((vp->v_vflag & VV_PROCDEP) != 0);
}

/*
 * Make this setguid thing safe, if at all possible.
 */
void
fdsetugidsafety(struct thread *td)
{
	struct filedesc *fdp;
	struct file *fp;
	int i;

	fdp = td->td_proc->p_fd;
	KASSERT(refcount_load(&fdp->fd_refcnt) == 1,
	    ("the fdtable should not be shared"));
	MPASS(fdp->fd_nfiles >= 3);
	for (i = 0; i <= 2; i++) {
		fp = fdp->fd_ofiles[i].fde_file;
		if (fp != NULL && is_unsafe(fp)) {
			FILEDESC_XLOCK(fdp);
			knote_fdclose(td, i);
			/*
			 * NULL-out descriptor prior to close to avoid
			 * a race while close blocks.
			 */
			fdfree(fdp, i);
			FILEDESC_XUNLOCK(fdp);
			(void) closef(fp, td);
		}
	}
}

/*
 * If a specific file object occupies a specific file descriptor, close the
 * file descriptor entry and drop a reference on the file object.  This is a
 * convenience function to handle a subsequent error in a function that calls
 * falloc() that handles the race that another thread might have closed the
 * file descriptor out from under the thread creating the file object.
 */
void
fdclose(struct thread *td, struct file *fp, int idx)
{
	struct filedesc *fdp = td->td_proc->p_fd;

	FILEDESC_XLOCK(fdp);
	if (fdp->fd_ofiles[idx].fde_file == fp) {
		fdfree(fdp, idx);
		FILEDESC_XUNLOCK(fdp);
		fdrop(fp, td);
	} else
		FILEDESC_XUNLOCK(fdp);
}

/*
 * Close any files on exec?
 */
void
fdcloseexec(struct thread *td, struct ucred *newcred)
{
	struct filedesc *fdp;
	struct filedescent *fde;
	struct file *fp;
	int i;

	fdp = td->td_proc->p_fd;
	KASSERT(refcount_load(&fdp->fd_refcnt) == 1,
	    ("the fdtable should not be shared"));
	FILEDESC_FOREACH_FDE(fdp, i, fde) {
		fp = fde->fde_file;
		if (fp->f_type == DTYPE_MQUEUE ||
		    (fde->fde_flags & UF_EXCLOSE) ||
		    fde->fde_cloexec_state == CAP_CLOEXEC_LOCKED) {
			if (fde->fde_cloexec_state == CAP_CLOEXEC_LOCKED)
				SDT_PROBE4(fd, , , cloexec__enforce,
				    fp, i, td->td_proc->p_pid,
				    fp->f_type);
			FILEDESC_XLOCK(fdp);
			fdfree(fdp, i);
			(void) closefp(fdp, i, fp, td, false, false);
			FILEDESC_UNLOCK_ASSERT(fdp);
		} else {
			FILEDESC_XLOCK(fdp);
#ifdef MAC
			if (mac_file_check_inherit(td->td_ucred,
			    newcred, fp, i) != 0) {
				fdfree(fdp, i);
				(void) closefp(fdp, i, fp, td, false, false);
				FILEDESC_UNLOCK_ASSERT(fdp);
				continue;
			}
#endif
			if (fde->fde_cloexec_state == CAP_CLOEXEC_ONCE) {
				fde->fde_cloexec_state = CAP_CLOEXEC_LOCKED;
				SDT_PROBE6(fd, , , cloexec__consume, fp, i,
				    td->td_proc->p_pid, td->td_ucred,
				    fp->f_type, CAP_CLOEXEC_LOCKED);
			}
			if (fde->fde_flags & UF_FOCLOSE) {
				/*
				 * https://austingroupbugs.net/view.php?id=1851
				 * FD_CLOFORK should not be preserved across exec
				 */
				fde->fde_flags &= ~UF_FOCLOSE;
			}
			FILEDESC_XUNLOCK(fdp);
		}
	}
}

/*
 * It is unsafe for set[ug]id processes to be started with file
 * descriptors 0..2 closed, as these descriptors are given implicit
 * significance in the Standard C library.  fdcheckstd() will create a
 * descriptor referencing /dev/null for each of stdin, stdout, and
 * stderr that is not already open.
 */
int
fdcheckstd(struct thread *td)
{
	struct filedesc *fdp;
	register_t save;
	int i, error, devnull;

	fdp = td->td_proc->p_fd;
	KASSERT(refcount_load(&fdp->fd_refcnt) == 1,
	    ("the fdtable should not be shared"));
	MPASS(fdp->fd_nfiles >= 3);
	devnull = -1;
	for (i = 0; i <= 2; i++) {
		if (fdp->fd_ofiles[i].fde_file != NULL)
			continue;

		save = td->td_retval[0];
		if (devnull != -1) {
			error = kern_dup(td, FDDUP_FIXED, 0, devnull, i);
		} else {
			error = kern_openat(td, AT_FDCWD, "/dev/null",
			    UIO_SYSSPACE, O_RDWR, 0);
			if (error == 0) {
				devnull = td->td_retval[0];
				KASSERT(devnull == i, ("we didn't get our fd"));
			}
		}
		td->td_retval[0] = save;
		if (error != 0)
			return (error);
	}
	return (0);
}

/*
 * Internal form of close.  Decrement reference count on file structure.
 * Note: td may be NULL when closing a file that was being passed in a
 * message.
 */
int
closef(struct file *fp, struct thread *td)
{
	struct flock lf;
	struct filedesc_to_leader *fdtol;
	struct filedesc *fdp;
	int error, close_error;

	MPASS(td != NULL);
	error = (fp->f_ops->fo_flags & DFLAG_VNODE_OPENFILE) != 0 ?
	    vn_file_close_fd(fp, td) : 0;

	/*
	 * POSIX record locking dictates that any close releases ALL
	 * locks owned by this process.  This is handled by setting
	 * a flag in the unlock to free ONLY locks obeying POSIX
	 * semantics, and not to free BSD-style file locks.
	 * If the descriptor was in a message, POSIX-style locks
	 * aren't passed with the descriptor, and the thread pointer
	 * will be NULL.  Callers should be careful only to pass a
	 * NULL thread pointer when there really is no owning
	 * context that might have locks, or the locks will be
	 * leaked.
	 *
	 * F_CLOSEUNLCK tells the table this is the close's unlock-all, not
	 * a user's F_UNLCK: a table that keeps its locks outside the kernel
	 * answers without waiting.
	 */
	if (fp->f_ops->fo_advlock != NULL) {
		if ((td->td_proc->p_leader->p_flag & P_ADVLOCK) != 0) {
			lf.l_whence = SEEK_SET;
			lf.l_start = 0;
			lf.l_len = 0;
			lf.l_type = F_UNLCK;
			(void) fo_advlock(fp, (caddr_t)td->td_proc->p_leader,
			    F_UNLCK, &lf, F_POSIX | F_CLOSEUNLCK, td);
		}
		fdtol = td->td_proc->p_fdtol;
		if (fdtol != NULL) {
			/*
			 * Handle special case where file descriptor table is
			 * shared between multiple process leaders.
			 */
			fdp = td->td_proc->p_fd;
			FILEDESC_XLOCK(fdp);
			for (fdtol = fdtol->fdl_next;
			    fdtol != td->td_proc->p_fdtol;
			    fdtol = fdtol->fdl_next) {
				if ((fdtol->fdl_leader->p_flag &
				    P_ADVLOCK) == 0)
					continue;
				fdtol->fdl_holdcount++;
				FILEDESC_XUNLOCK(fdp);
				lf.l_whence = SEEK_SET;
				lf.l_start = 0;
				lf.l_len = 0;
				lf.l_type = F_UNLCK;
				(void) fo_advlock(fp,
				    (caddr_t)fdtol->fdl_leader, F_UNLCK, &lf,
				    F_POSIX | F_CLOSEUNLCK, td);
				FILEDESC_XLOCK(fdp);
				fdtol->fdl_holdcount--;
				if (fdtol->fdl_holdcount == 0 &&
				    fdtol->fdl_wakeup != 0) {
					fdtol->fdl_wakeup = 0;
					wakeup(fdtol);
				}
			}
			FILEDESC_XUNLOCK(fdp);
		}
	}
	close_error = fdrop_close(fp, td);
	return (error != 0 ? error : close_error);
}

/*
 * Hack for file descriptor passing code.
 */
void
closef_nothread(struct file *fp)
{

	fdrop(fp, NULL);
}

/*
 * Initialize the file pointer with the specified properties.
 *
 * The ops are set with release semantics to be certain that the flags, type,
 * and data are visible when ops is.  This is to prevent ops methods from being
 * called with bad data.
 */
void
finit(struct file *fp, u_int flag, short type, void *data,
    const struct fileops *ops)
{
	fp->f_data = data;
	fp->f_flag = flag;
	fp->f_type = type;
	atomic_store_rel_ptr((volatile uintptr_t *)&fp->f_ops, (uintptr_t)ops);
}

void
finit_vnode(struct file *fp, u_int flag, void *data, const struct fileops *ops)
{
	fp->f_seqcount[UIO_READ] = 1;
	fp->f_seqcount[UIO_WRITE] = 1;
	finit(fp, (flag & FMASK) | (fp->f_flag & (FHASLOCK | FHASOFDLOCK)),
	    DTYPE_VNODE, data, ops);
}

int
fget_cap_noref(struct filedesc *fdp, int fd, const cap_rights_t *needrightsp,
    struct file **fpp, struct filecaps *havecapsp)
{
	struct filedescent *fde;
	int error;

	FILEDESC_LOCK_ASSERT(fdp);

	*fpp = NULL;
	fde = fdeget_noref(fdp, fd);
	if (fde == NULL) {
		error = EBADF;
		goto out;
	}

#ifdef CAPABILITIES
	error = cap_check(cap_rights_fde_inline(fde), needrightsp);
	if (error != 0)
		goto out;
#endif

	if (havecapsp != NULL)
		filecaps_copy(&fde->fde_caps, havecapsp, true);

	*fpp = fde->fde_file;

	error = 0;
out:
	return (error);
}

#ifdef CAPABILITIES
int
fget_cap(struct thread *td, int fd, const cap_rights_t *needrightsp,
    uint8_t *flagsp, struct file **fpp, struct filecaps *havecapsp)
{
	struct filedesc *fdp = td->td_proc->p_fd;
	int error;
	struct file *fp;
	seqc_t seq;

	*fpp = NULL;
	for (;;) {
		error = fget_unlocked_seq(td, fd, needrightsp, flagsp, &fp,
		    &seq);
		if (error != 0)
			return (error);

		if (havecapsp != NULL) {
			if (!filecaps_copy(&fdp->fd_ofiles[fd].fde_caps,
			    havecapsp, false)) {
				fdrop(fp, td);
				goto get_locked;
			}
		}

		if (!fd_modified(fdp, fd, seq))
			break;
		fdrop(fp, td);
	}

	*fpp = fp;
	return (0);

get_locked:
	/*
	 * The entry may have changed since the lockless read: the file, its
	 * capabilities and its flags (UF_RESOLVE_BENEATH, UF_LOOKUP_CAPMODE)
	 * all come from this one locked read.
	 */
	FILEDESC_SLOCK(fdp);
	error = fget_cap_noref(fdp, fd, needrightsp, fpp, havecapsp);
	if (error == 0 && !fhold(*fpp))
		error = EBADF;
	if (error == 0 && flagsp != NULL)
		*flagsp = fdeget_noref(fdp, fd)->fde_flags;
	FILEDESC_SUNLOCK(fdp);
	return (error);
}
#else
int
fget_cap(struct thread *td, int fd, const cap_rights_t *needrightsp,
    uint8_t *flagsp, struct file **fpp, struct filecaps *havecapsp)
{
	int error;
	error = fget_unlocked_flags(td, fd, needrightsp, flagsp, fpp);
	if (havecapsp != NULL && error == 0)
		filecaps_fill(havecapsp);

	return (error);
}
#endif

int
fget_remote(struct thread *td, struct proc *p, int fd, struct filecaps *fcaps,
    uint8_t *fd_flags, struct file **fpp)
{
	struct filedesc *fdp;
	struct file *fp;
	int error;
	bool copied __diagused;

	/*
	 * Both fcaps and fd_flags must be either requested together,
	 * or not at all.
	 */
	MPASS((!(fcaps == NULL) ^ (fd_flags == NULL)));

	if (p == td->td_proc && fcaps == NULL)	/* curproc */
		return (fget_unlocked(td, fd, &cap_no_rights, fpp));

	PROC_LOCK(p);
	fdp = fdhold(p);
	PROC_UNLOCK(p);
	if (fdp == NULL)
		return (ENOENT);
	FILEDESC_SLOCK(fdp);
	if (refcount_load(&fdp->fd_refcnt) != 0) {
		fp = fget_noref(fdp, fd);
		if (fp != NULL && fhold(fp)) {
			*fpp = fp;
			if (fd_flags != NULL) {
				*fd_flags = fde_to_fd_flags(fdp->fd_ofiles[fd].
				    fde_flags);
			}
			if (fcaps != NULL) {
				copied = filecaps_copy(
				    &fdp->fd_ofiles[fd].fde_caps, fcaps, true);
				MPASS(copied);
			}
			error = 0;
		} else {
			error = EBADF;
		}
	} else {
		error = ENOENT;
	}
	FILEDESC_SUNLOCK(fdp);
	fddrop(fdp);
	return (error);
}

/*
 * The source half of a descriptor transfer out of a table by number:
 * fdup_remote() and the swap core (kern_fdswap.c).  'fdp' is exclusively
 * locked by the caller.  In this order:
 *  - no open entry, or an entry that is no longer '*fpp' when the caller
 *    already holds a file there: EBADF;
 *  - a file type that cannot be passed: EOPNOTSUPP;
 *  - a CAP_XFER_NONE entry: ENOTCAPABLE;
 *  - with FDXFER_PLAIN in 'xflags', an entry with a state of its own to
 *    carry (a locked close-on-exec or close-on-fork state,
 *    UF_MMAP_CAPMODE, UF_LOOKUP_CAPMODE or UF_RESOLVE_BENEATH): EFTYPE.
 *    A transfer that stands for the receiver's own open (a swap) carries
 *    none of them;
 *  - 'admit', if given, with the file and the rights that would be
 *    transferred (the entry's, limited by its transfer ceiling); it runs
 *    under the table lock, so it must not sleep, and its error is
 *    returned;
 * and only then, with nothing left that policy can refuse: a reference is
 * taken
 * (unless the caller came with one), a CAP_XFER_ONCE entry is consumed,
 * and '*fcaps', '*prop' and O_RESOLVE_BENEATH in '*flagsp' describe the
 * entry to install.  No MAC hook runs here: the receive check is the
 * receiver's.  'srcpid' is the pid the fd probes report for the source.
 * On error nothing is consumed and '*fcaps' holds nothing; a reference
 * the caller came with stays the caller's.
 */
int
fdxfer_source_locked(struct thread *td, struct filedesc *fdp, int fd,
    pid_t srcpid, int xflags, struct file **fpp, struct filecaps *fcaps,
    struct fdinstall_prop *prop, int *flagsp,
    int (*admit)(struct file *, const cap_rights_t *, void *), void *arg)
{
	struct filedescent *fde;
	struct file *fp;
	int error;

	FILEDESC_XLOCK_ASSERT(fdp);
	MPASS((xflags & ~FDXFER_PLAIN) == 0);
	fp = *fpp;
	fde = fdeget_noref(fdp, fd);
	if (fde == NULL || (fp != NULL && fde->fde_file != fp))
		return (EBADF);
	if ((fde->fde_file->f_ops->fo_flags & DFLAG_PASSABLE) == 0)
		return (EOPNOTSUPP);
	if (fde->fde_xfer_state == CAP_XFER_NONE) {
		SDT_PROBE6(fd, , , xfer__deny, fde->fde_file, fd, srcpid,
		    td->td_ucred, fde->fde_file->f_type, ENOTCAPABLE);
		return (ENOTCAPABLE);
	}
	/* Before filecaps_copy: nothing to free on this refusal. */
	if ((xflags & FDXFER_PLAIN) != 0 &&
	    (fde->fde_cloexec_state != CAP_CLOEXEC_UNLOCKED ||
	    fde->fde_clofork_state != CAP_CLOFORK_UNLOCKED ||
	    (fde->fde_flags & (UF_MMAP_CAPMODE | UF_LOOKUP_CAPMODE |
	    UF_RESOLVE_BENEATH)) != 0))
		return (EFTYPE);
	filecaps_copy(&fde->fde_caps, fcaps, true);
	filecaps_restrict(fcaps, &fde->fde_xfer_caps);
	if (admit != NULL) {
		error = admit(fde->fde_file, &fcaps->fc_rights, arg);
		if (error != 0) {
			filecaps_free(fcaps);
			return (error);
		}
	}
	if (fp == NULL) {
		if (!fhold(fde->fde_file)) {
			filecaps_free(fcaps);
			return (EBADF);
		}
		fp = fde->fde_file;
	}
	if (fde->fde_xfer_state == CAP_XFER_ONCE) {
		fde->fde_xfer_state = CAP_XFER_NONE;
		prop->fip_xfer_state = CAP_XFER_NONE;
		SDT_PROBE6(fd, , , xfer__consume, fp, fd, srcpid,
		    td->td_ucred, fp->f_type, 1);
	} else
		prop->fip_xfer_state = fde->fde_xfer_state;
	prop->fip_cloexec_state = fde->fde_cloexec_state;
	prop->fip_clofork_state = fde->fde_clofork_state;
	prop->fip_fde_flags = fde->fde_flags &
	    (UF_MMAP_CAPMODE | UF_LOOKUP_CAPMODE);
	if ((fde->fde_flags & UF_RESOLVE_BENEATH) != 0)
		*flagsp |= O_RESOLVE_BENEATH;
	*fpp = fp;
	return (0);
}

/*
 * Duplicate descriptor 'fd' of process 'p' into the current process, for
 * pddupfd(2) and Linux pidfd_getfd(2).  The caller holds 'p', keeps it from
 * exec'ing and has checked p_candebug(); 'flags' are extra open flags
 * (O_CLOEXEC) for the new descriptor, whose number is returned in '*newfdp'.
 *
 * Copying a descriptor out of another process is a descriptor transfer, so
 * it obeys the same 5BSD policy as SCM_RIGHTS (unp_internalize() and
 * unp_externalize()):
 *  - a CAP_XFER_NONE source is refused with ENOTCAPABLE;
 *  - a CAP_XFER_ONCE source is consumed while the source table is
 *    exclusively locked, so only one transfer can win;
 *  - the copied rights, fcntls and ioctls are limited by the source's
 *    transfer ceiling (fde_xfer_caps);
 *  - the transfer, close-on-exec and close-on-fork states,
 *    UF_RESOLVE_BENEATH and UF_MMAP_CAPMODE/UF_LOOKUP_CAPMODE carry over
 *    to the new entry, which is installed with them in place.
 * Non-passable files (kqueues) are refused with EOPNOTSUPP.  ENOENT means
 * the target's descriptor table is gone.
 *
 * A CAP_XFER_ONCE source stays consumed if installing the copy then fails
 * for lack of a free descriptor in the caller's table, as when an
 * SCM_RIGHTS receiver cannot allocate descriptors.
 */
int
fdup_remote(struct thread *td, struct proc *p, int fd, int flags,
    int *newfdp)
{
	struct filedesc *fdp;
	struct file *fp;
	struct filecaps fcaps;
	struct fdinstall_prop prop;
	struct prison *pr1, *pr2;
	int error;

	PROC_LOCK(p);
	fdp = fdhold(p);
	PROC_UNLOCK(p);
	if (fdp == NULL)
		return (ENOENT);

	fp = NULL;
#ifdef MAC
	/*
	 * Ask the receive check first, without the source table locked;
	 * the entry is re-validated below before anything is consumed.
	 */
	FILEDESC_SLOCK(fdp);
	if (refcount_load(&fdp->fd_refcnt) == 0)
		error = ENOENT;
	else if ((fp = fget_noref(fdp, fd)) == NULL || !fhold(fp)) {
		fp = NULL;
		error = EBADF;
	} else
		error = 0;
	FILEDESC_SUNLOCK(fdp);
	if (error == 0)
		error = mac_file_check_receive(td->td_ucred, fp);
	if (error != 0)
		goto out;
#endif

	FILEDESC_XLOCK(fdp);
	if (refcount_load(&fdp->fd_refcnt) == 0) {
		error = ENOENT;
		goto unlock;
	}
	error = fdxfer_source_locked(td, fdp, fd, p->p_pid, 0, &fp, &fcaps,
	    &prop, &flags, NULL, NULL);
	if (error != 0)
		goto unlock;
	FILEDESC_XUNLOCK(fdp);
	fddrop(fdp);

	/* As externalize_fdflags(): a dirfd must not escape a jail root. */
	pr1 = fp->f_cred->cr_prison;
	pr2 = td->td_ucred->cr_prison;
	if (pr1 != pr2 && pr1->pr_root != pr2->pr_root && pr2 != &prison0)
		flags |= O_RESOLVE_BENEATH;

	error = finstall_refed_prop(td, fp, newfdp, flags, &fcaps, &prop);
	if (error != 0) {
		filecaps_free(&fcaps);
		fdrop(fp, td);
	}
	return (error);

unlock:
	FILEDESC_XUNLOCK(fdp);
#ifdef MAC
out:
#endif
	fddrop(fdp);
	if (fp != NULL)
		fdrop(fp, td);
	return (error);
}

int
fget_remote_foreach(struct thread *td, struct proc *p,
    int (*fn)(struct proc *, int, struct file *, void *), void *arg)
{
	struct filedesc *fdp;
	struct fdescenttbl *fdt;
	struct file *fp;
	int error, error1, fd, highfd;

	error = 0;
	PROC_LOCK(p);
	fdp = fdhold(p);
	PROC_UNLOCK(p);
	if (fdp == NULL)
		return (ENOENT);

	FILEDESC_SLOCK(fdp);
	if (refcount_load(&fdp->fd_refcnt) != 0) {
		fdt = atomic_load_ptr(&fdp->fd_files);
		highfd = fdt->fdt_nfiles - 1;
		FILEDESC_SUNLOCK(fdp);
	} else {
		error = ENOENT;
		FILEDESC_SUNLOCK(fdp);
		goto out;
	}

	for (fd = 0; fd <= highfd; fd++) {
		error1 = fget_remote(td, p, fd, NULL, NULL, &fp);
		if (error1 != 0)
			continue;
		error = fn(p, fd, fp, arg);
		fdrop(fp, td);
		if (error != 0)
			break;
	}
out:
	fddrop(fdp);
	return (error);
}

#ifdef CAPABILITIES
int
fgetvp_lookup_smr(struct nameidata *ndp, struct vnode **vpp, int *flagsp)
{
	const struct filedescent *fde;
	const struct fdescenttbl *fdt;
	struct filedesc *fdp;
	struct file *fp;
	struct vnode *vp;
	const cap_rights_t *haverights;
	cap_rights_t rights;
	seqc_t seq;
	int fd, flags;

	VFS_SMR_ASSERT_ENTERED();

	fd = ndp->ni_dirfd;
	rights = *ndp->ni_rightsneeded;
	cap_rights_set_one(&rights, CAP_LOOKUP);

	fdp = curproc->p_fd;
	fdt = fdp->fd_files;
	if (__predict_false((u_int)fd >= fdt->fdt_nfiles))
		return (EBADF);
	seq = seqc_read_notmodify(fd_seqc(fdt, fd));
	fde = &fdt->fdt_ofiles[fd];
	haverights = cap_rights_fde_inline(fde);
	fp = fde->fde_file;
	if (__predict_false(fp == NULL))
		return (EAGAIN);
	if (__predict_false(cap_check_inline_transient(haverights, &rights)))
		return (EAGAIN);
	flags = fp->f_flag & FSEARCH;
	flags |= (fde->fde_flags & UF_RESOLVE_BENEATH) != 0 ?
	    O_RESOLVE_BENEATH : 0;
	if (__predict_false((fde->fde_flags & UF_LOOKUP_CAPMODE) != 0 &&
	    !IN_CAPABILITY_MODE(curthread)))
		return (EAGAIN);
	vp = fp->f_vnode;
	if (__predict_false(vp == NULL)) {
		return (EAGAIN);
	}
	if (!filecaps_copy(&fde->fde_caps, &ndp->ni_filecaps, false)) {
		return (EAGAIN);
	}
	/*
	 * Use an acquire barrier to force re-reading of fdt so it is
	 * refreshed for verification.
	 */
	atomic_thread_fence_acq();
	fdt = fdp->fd_files;
	if (__predict_false(!seqc_consistent_no_fence(fd_seqc(fdt, fd), seq)))
		return (EAGAIN);
	/*
	 * If file descriptor doesn't have all rights,
	 * all lookups relative to it must also be
	 * strictly relative.
	 *
	 * Not yet supported by fast path.
	 */
	if (!filecaps_full(&ndp->ni_filecaps)) {
#ifdef notyet
		ndp->ni_lcf |= NI_LCF_STRICTREL;
#else
		return (EAGAIN);
#endif
	}
	*vpp = vp;
	*flagsp = flags;
	return (0);
}
#else
int
fgetvp_lookup_smr(struct nameidata *ndp, struct vnode **vpp, int *flagsp)
{
	const struct filedescent *fde;
	const struct fdescenttbl *fdt;
	struct filedesc *fdp;
	struct file *fp;
	struct vnode *vp;
	int fd, flags;

	VFS_SMR_ASSERT_ENTERED();

	fd = ndp->ni_dirfd;
	fdp = curproc->p_fd;
	fdt = fdp->fd_files;
	if (__predict_false((u_int)fd >= fdt->fdt_nfiles))
		return (EBADF);
	fde = &fdt->fdt_ofiles[fd];
	fp = fde->fde_file;
	if (__predict_false(fp == NULL))
		return (EAGAIN);
	flags = fp->f_flag & FSEARCH;
	flags |= (fde->fde_flags & UF_RESOLVE_BENEATH) != 0 ?
	    O_RESOLVE_BENEATH : 0;
	if (__predict_false((fde->fde_flags & UF_LOOKUP_CAPMODE) != 0 &&
	    !IN_CAPABILITY_MODE(curthread)))
		return (EAGAIN);
	vp = fp->f_vnode;
	if (__predict_false(vp == NULL || vp->v_type != VDIR)) {
		return (EAGAIN);
	}
	/*
	 * Use an acquire barrier to force re-reading of fdt so it is
	 * refreshed for verification.
	 */
	atomic_thread_fence_acq();
	fdt = fdp->fd_files;
	if (__predict_false(fp != fdt->fdt_ofiles[fd].fde_file))
		return (EAGAIN);
	filecaps_fill(&ndp->ni_filecaps);
	*vpp = vp;
	*flagsp = flags;
	return (0);
}
#endif

/*
 * The start of a lookup relative to ni_dirfd.  A vnode is returned
 * referenced in *vpp.  A vnode-less descriptor is ENOTDIR, except that
 * with dqfpp a DescriptorQueue served directory may be the start (stage
 * 1c-iii-b, D162): the dqres vector decides (dqres_lookup_start), and the
 * file is returned held in *dqfpp with *vpp NULL, the descriptor's
 * O_RESOLVE_BENEATH and capability restrictions applied exactly as for a
 * vnode.  nameidata does not grow.
 */
int
fgetvp_lookup(struct nameidata *ndp, struct vnode **vpp)
{

	return (fgetvp_lookup_start(ndp, vpp, NULL));
}

int
fgetvp_lookup_start(struct nameidata *ndp, struct vnode **vpp,
    struct file **dqfpp)
{
	struct thread *td;
	struct file *fp;
	struct vnode *vp;
	struct componentname *cnp;
	cap_rights_t rights;
	int error;
	uint8_t flags;

	if (dqfpp != NULL)
		*dqfpp = NULL;
	td = curthread;
	rights = *ndp->ni_rightsneeded;
	cap_rights_set_one(&rights, CAP_LOOKUP);
	cnp = &ndp->ni_cnd;

	error = fget_cap(td, ndp->ni_dirfd, &rights, &flags, &fp,
	    &ndp->ni_filecaps);
	if (__predict_false(error != 0))
		return (error);
	if (__predict_false(fp->f_ops == &badfileops)) {
		error = EBADF;
		goto out_free;
	}
	if (__predict_false((flags & UF_LOOKUP_CAPMODE) != 0 &&
	    !IN_CAPABILITY_MODE(td))) {
		SDT_PROBE6(capsicum, , , lookup__capmode__deny,
		    ndp->ni_dirfd, td->td_proc->p_pid, td->td_ucred,
		    0, 0, ENOTCAPABLE);
		error = ENOTCAPABLE;
		goto out_free;
	}
	/*
	 * An empty path names the descriptor itself: an O_EMPTY_PATH open
	 * (ISOPEN) is a reopen of its file, and the new entry keeps this
	 * entry's Boundary states (ni_fdprop) and, for an open that frees
	 * what namei returns (WANTIOCTLCAPS), its transfer ceiling
	 * (ni_xfercaps).  Other empty-path lookups (fstatat, statx with
	 * AT_EMPTY_PATH) install nothing and skip this.
	 */
	if ((cnp->cn_flags & (EMPTYPATH | ISOPEN)) == (EMPTYPATH | ISOPEN) &&
	    cnp->cn_pnbuf[0] == '\0') {
		error = fdprop_reopen(td->td_proc->p_fd, ndp->ni_dirfd, fp,
		    &ndp->ni_fdprop, (cnp->cn_flags & WANTIOCTLCAPS) != 0 ?
		    &ndp->ni_xfercaps : NULL);
		if (error != 0)
			goto out_free;
	}
	vp = fp->f_vnode;
	if (__predict_false(vp == NULL)) {
		error = ENOTDIR;
		if (dqfpp != NULL && fp->f_type == DTYPE_DQ)
			error = dqres_lookup_start(ndp, fp);
		if (error != 0)
			goto out_free;
	} else
		vrefact(vp);
	/*
	 * XXX does not check for VDIR, handled by namei_setup
	 */
	if ((fp->f_flag & FSEARCH) != 0)
		cnp->cn_flags |= NOEXECCHECK;
	if ((flags & UF_RESOLVE_BENEATH) != 0) {
		cnp->cn_flags |= RBENEATH;
		ndp->ni_resflags |= NIRES_BENEATH;
	}
	if (vp == NULL)
		*dqfpp = fp;	/* the served start keeps the reference */
	else
		fdrop(fp, td);

#ifdef CAPABILITIES
	/*
	 * If file descriptor doesn't have all rights,
	 * all lookups relative to it must also be
	 * strictly relative.
	 */
	if (!filecaps_full(&ndp->ni_filecaps)) {
		ndp->ni_lcf |= NI_LCF_STRICTREL;
		ndp->ni_resflags |= NIRES_STRICTREL;
	}
#endif

	/*
	 * TODO: avoid copying ioctl caps if it can be helped to begin with
	 */
	if ((cnp->cn_flags & WANTIOCTLCAPS) == 0) {
		filecaps_free_ioctl(&ndp->ni_filecaps);
		/*
		 * Keep the filecaps consistent: a list-limited set whose list
		 * is dropped permits no ioctls.  Leaving fc_nioctls positive
		 * with a NULL list makes filecaps_restrict() (fdescfs nodup
		 * handoff) dereference NULL.  Fullness (-1) is unchanged.
		 */
		if (ndp->ni_filecaps.fc_nioctls > 0)
			ndp->ni_filecaps.fc_nioctls = 0;
	}

	*vpp = vp;
	return (0);

out_free:
	filecaps_free(&ndp->ni_filecaps);
	fdrop(fp, td);
	return (error);
}

/*
 * Fetch the descriptor locklessly.
 *
 * We avoid fdrop() races by never raising a refcount above 0.  To accomplish
 * this we have to use a cmpset loop rather than an atomic_add.  The descriptor
 * must be re-verified once we acquire a reference to be certain that the
 * identity is still correct and we did not lose a race due to preemption.
 *
 * Force a reload of fdt when looping. Another thread could reallocate
 * the table before this fd was closed, so it is possible that there is
 * a stale fp pointer in cached version.
 */
#ifdef CAPABILITIES
static int
fget_unlocked_seq(struct thread *td, int fd, const cap_rights_t *needrightsp,
    uint8_t *flagsp, struct file **fpp, seqc_t *seqp)
{
	struct filedesc *fdp;
	const struct filedescent *fde;
	const struct fdescenttbl *fdt;
	struct file *fp;
	seqc_t seq;
	cap_rights_t haverights;
	int error;
	uint8_t flags;

	fdp = td->td_proc->p_fd;
	fdt = fdp->fd_files;
	if (__predict_false((u_int)fd >= fdt->fdt_nfiles))
		return (EBADF);

	for (;;) {
		seq = seqc_read_notmodify(fd_seqc(fdt, fd));
		fde = &fdt->fdt_ofiles[fd];
		haverights = *cap_rights_fde_inline(fde);
		fp = fde->fde_file;
		flags = fde->fde_flags;
		if (__predict_false(fp == NULL)) {
			if (seqc_consistent(fd_seqc(fdt, fd), seq))
				return (EBADF);
			fdt = atomic_load_ptr(&fdp->fd_files);
			continue;
		}
		error = cap_check_inline(&haverights, needrightsp);
		if (__predict_false(error != 0)) {
			if (seqc_consistent(fd_seqc(fdt, fd), seq))
				return (error);
			fdt = atomic_load_ptr(&fdp->fd_files);
			continue;
		}
		if (__predict_false(!refcount_acquire_if_not_zero(&fp->f_count))) {
			fdt = atomic_load_ptr(&fdp->fd_files);
			continue;
		}
		/*
		 * Use an acquire barrier to force re-reading of fdt so it is
		 * refreshed for verification.
		 */
		atomic_thread_fence_acq();
		fdt = fdp->fd_files;
		if (seqc_consistent_no_fence(fd_seqc(fdt, fd), seq))
			break;
		fdrop(fp, td);
	}
	*fpp = fp;
	if (flagsp != NULL)
		*flagsp = flags;
	if (seqp != NULL)
		*seqp = seq;
	return (0);
}
#else
static int
fget_unlocked_seq(struct thread *td, int fd, const cap_rights_t *needrightsp,
    uint8_t *flagsp, struct file **fpp, seqc_t *seqp __unused)
{
	struct filedesc *fdp;
	const struct fdescenttbl *fdt;
	struct file *fp;
	uint8_t flags;

	fdp = td->td_proc->p_fd;
	fdt = fdp->fd_files;
	if (__predict_false((u_int)fd >= fdt->fdt_nfiles))
		return (EBADF);

	for (;;) {
		fp = fdt->fdt_ofiles[fd].fde_file;
		flags = fdt->fdt_ofiles[fd].fde_flags;
		if (__predict_false(fp == NULL))
			return (EBADF);
		if (__predict_false(!refcount_acquire_if_not_zero(&fp->f_count))) {
			fdt = atomic_load_ptr(&fdp->fd_files);
			continue;
		}
		/*
		 * Use an acquire barrier to force re-reading of fdt so it is
		 * refreshed for verification.
		 */
		atomic_thread_fence_acq();
		fdt = fdp->fd_files;
		if (__predict_true(fp == fdt->fdt_ofiles[fd].fde_file))
			break;
		fdrop(fp, td);
	}
	if (flagsp != NULL)
		*flagsp = flags;
	*fpp = fp;
	return (0);
}
#endif

/*
 * See the comments in fget_unlocked_seq for an explanation of how this works.
 *
 * This is a simplified variant which bails out to the aforementioned routine
 * if anything goes wrong. In practice this only happens when userspace is
 * racing with itself.
 */
int
fget_unlocked_flags(struct thread *td, int fd, const cap_rights_t *needrightsp,
    uint8_t *flagsp, struct file **fpp)
{
	struct filedesc *fdp;
#ifdef CAPABILITIES
	const struct filedescent *fde;
#endif
	const struct fdescenttbl *fdt;
	struct file *fp;
#ifdef CAPABILITIES
	seqc_t seq;
	const cap_rights_t *haverights;
#endif
	uint8_t flags;

	fdp = td->td_proc->p_fd;
	fdt = fdp->fd_files;
	if (__predict_false((u_int)fd >= fdt->fdt_nfiles)) {
		*fpp = NULL;
		return (EBADF);
	}
#ifdef CAPABILITIES
	seq = seqc_read_notmodify(fd_seqc(fdt, fd));
	fde = &fdt->fdt_ofiles[fd];
	haverights = cap_rights_fde_inline(fde);
	fp = fde->fde_file;
	flags = fde->fde_flags;
#else
	fp = fdt->fdt_ofiles[fd].fde_file;
	flags = fdt->fdt_ofiles[fd].fde_flags;
#endif
	if (__predict_false(fp == NULL))
		goto out_fallback;
#ifdef CAPABILITIES
	if (__predict_false(cap_check_inline_transient(haverights, needrightsp)))
		goto out_fallback;
#endif
	if (__predict_false(!refcount_acquire_if_not_zero(&fp->f_count)))
		goto out_fallback;

	/*
	 * Use an acquire barrier to force re-reading of fdt so it is
	 * refreshed for verification.
	 */
	atomic_thread_fence_acq();
	fdt = fdp->fd_files;
#ifdef	CAPABILITIES
	if (__predict_false(!seqc_consistent_no_fence(fd_seqc(fdt, fd), seq)))
#else
	if (__predict_false(fp != fdt->fdt_ofiles[fd].fde_file))
#endif
		goto out_fdrop;
	*fpp = fp;
	if (flagsp != NULL)
		*flagsp = flags;
	return (0);
out_fdrop:
	fdrop(fp, td);
out_fallback:
	*fpp = NULL;
	return (fget_unlocked_seq(td, fd, needrightsp, flagsp, fpp, NULL));
}

int
fget_unlocked(struct thread *td, int fd, const cap_rights_t *needrightsp,
    struct file **fpp)
{
	return (fget_unlocked_flags(td, fd, needrightsp, NULL, fpp));
}

/*
 * Translate fd -> file when the caller guarantees the file descriptor table
 * can't be changed by others.
 *
 * Note this does not mean the file object itself is only visible to the caller,
 * merely that it wont disappear without having to be referenced.
 *
 * Must be paired with fput_only_user.
 */
#ifdef	CAPABILITIES
int
fget_only_user(struct filedesc *fdp, int fd, const cap_rights_t *needrightsp,
    struct file **fpp)
{
	const struct filedescent *fde;
	const struct fdescenttbl *fdt;
	const cap_rights_t *haverights;
	struct file *fp;
	int error;

	MPASS(FILEDESC_IS_ONLY_USER(fdp));

	*fpp = NULL;
	if (__predict_false(fd >= fdp->fd_nfiles))
		return (EBADF);

	fdt = fdp->fd_files;
	fde = &fdt->fdt_ofiles[fd];
	fp = fde->fde_file;
	if (__predict_false(fp == NULL))
		return (EBADF);
	MPASS(refcount_load(&fp->f_count) > 0);
	haverights = cap_rights_fde_inline(fde);
	error = cap_check_inline(haverights, needrightsp);
	if (__predict_false(error != 0))
		return (error);
	*fpp = fp;
	return (0);
}
#else
int
fget_only_user(struct filedesc *fdp, int fd, const cap_rights_t *needrightsp,
    struct file **fpp)
{
	struct file *fp;

	MPASS(FILEDESC_IS_ONLY_USER(fdp));

	*fpp = NULL;
	if (__predict_false(fd >= fdp->fd_nfiles))
		return (EBADF);

	fp = fdp->fd_ofiles[fd].fde_file;
	if (__predict_false(fp == NULL))
		return (EBADF);

	MPASS(refcount_load(&fp->f_count) > 0);
	*fpp = fp;
	return (0);
}
#endif

/*
 * Extract the file pointer associated with the specified descriptor for the
 * current user process.
 *
 * If the descriptor doesn't exist or doesn't match 'flags', EBADF is
 * returned.
 *
 * File's rights will be checked against the capability rights mask.
 *
 * If an error occurred the non-zero error is returned and *fpp is set to
 * NULL.  Otherwise *fpp is held and set and zero is returned.  Caller is
 * responsible for fdrop().
 */
static __inline int
_fget(struct thread *td, int fd, struct file **fpp, int flags,
    const cap_rights_t *needrightsp)
{
	struct file *fp;
	int error;

	*fpp = NULL;
	error = fget_unlocked(td, fd, needrightsp, &fp);
	if (__predict_false(error != 0))
		return (error);
	if (__predict_false(fp->f_ops == &badfileops)) {
		fdrop(fp, td);
		return (EBADF);
	}

	/*
	 * FREAD and FWRITE failure return EBADF as per POSIX.
	 */
	error = 0;
	switch (flags) {
	case FREAD:
	case FWRITE:
		if ((fp->f_flag & flags) == 0)
			error = EBADF;
		break;
	case FEXEC:
		if (!FILE_IS_OPATH(fp) &&
		    ((fp->f_flag & (FREAD | FEXEC)) == 0 ||
		    (fp->f_flag & FWRITE) != 0))
			error = EBADF;
		break;
	case 0:
		break;
	default:
		KASSERT(0, ("wrong flags"));
	}

	if (error != 0) {
		fdrop(fp, td);
		return (error);
	}

	*fpp = fp;
	return (0);
}

int
fget(struct thread *td, int fd, const cap_rights_t *rightsp, struct file **fpp)
{

	return (_fget(td, fd, fpp, 0, rightsp));
}

int
fget_mmap(struct thread *td, int fd, const cap_rights_t *rightsp,
    vm_prot_t *maxprotp, uint8_t *fde_flagsp, struct file **fpp)
{
	int error;
#ifndef CAPABILITIES
	error = _fget(td, fd, fpp, 0, rightsp);
	if (maxprotp != NULL)
		*maxprotp = VM_PROT_ALL;
	if (fde_flagsp != NULL)
		*fde_flagsp = 0;
	return (error);
#else
	cap_rights_t fdrights;
	struct filedesc *fdp;
	struct file *fp;
	uint8_t fde_flags;
	seqc_t seq;

	*fpp = NULL;
	fdp = td->td_proc->p_fd;
	MPASS(cap_rights_is_set(rightsp, CAP_MMAP));
	for (;;) {
		error = fget_unlocked_seq(td, fd, rightsp, &fde_flags,
		    &fp, &seq);
		if (__predict_false(error != 0))
			return (error);
		if (__predict_false(fp->f_ops == &badfileops)) {
			fdrop(fp, td);
			return (EBADF);
		}
		if (maxprotp != NULL)
			fdrights = *cap_rights(fdp, fd);
		if (!fd_modified(fdp, fd, seq))
			break;
		fdrop(fp, td);
	}

	/*
	 * If requested, convert capability rights to access flags.
	 */
	if (maxprotp != NULL)
		*maxprotp = cap_rights_to_vmprot(&fdrights);
	if (fde_flagsp != NULL)
		*fde_flagsp = fde_flags;
	*fpp = fp;
	return (0);
#endif
}

int
fget_read(struct thread *td, int fd, const cap_rights_t *rightsp,
    struct file **fpp)
{

	return (_fget(td, fd, fpp, FREAD, rightsp));
}

int
fget_write(struct thread *td, int fd, const cap_rights_t *rightsp,
    struct file **fpp)
{

	return (_fget(td, fd, fpp, FWRITE, rightsp));
}

int
fget_fcntl(struct thread *td, int fd, const cap_rights_t *rightsp,
    int needfcntl, struct file **fpp)
{
#ifndef CAPABILITIES
	return (fget_unlocked(td, fd, rightsp, fpp));
#else
	struct filedesc *fdp = td->td_proc->p_fd;
	struct file *fp;
	int error;
	seqc_t seq;

	*fpp = NULL;
	MPASS(cap_rights_is_set(rightsp, CAP_FCNTL));
	for (;;) {
		error = fget_unlocked_seq(td, fd, rightsp, NULL, &fp, &seq);
		if (error != 0)
			return (error);
		error = cap_fcntl_check(fdp, fd, needfcntl);
		if (!fd_modified(fdp, fd, seq))
			break;
		fdrop(fp, td);
	}
	if (error != 0) {
		fdrop(fp, td);
		return (error);
	}
	*fpp = fp;
	return (0);
#endif
}

/* The vnode of a held file, referenced; EINVAL for a file without one. */
static __inline int
_fgetvp_file(struct file *fp, struct vnode **vpp)
{

	if (fp->f_vnode == NULL)
		return (EINVAL);
	*vpp = fp->f_vnode;
	vrefact(*vpp);
	return (0);
}

/*
 * Like fget() but loads the underlying vnode, or returns an error if the
 * descriptor does not represent a vnode.  Note that pipes use vnodes but
 * never have VM objects.  The returned vnode will be vref()'d.
 *
 * XXX: what about the unused flags ?
 */
static __inline int
_fgetvp(struct thread *td, int fd, int flags, const cap_rights_t *needrightsp,
    struct vnode **vpp)
{
	struct file *fp;
	int error;

	*vpp = NULL;
	error = _fget(td, fd, &fp, flags, needrightsp);
	if (error != 0)
		return (error);
	error = _fgetvp_file(fp, vpp);
	fdrop(fp, td);

	return (error);
}

int
fgetvp(struct thread *td, int fd, const cap_rights_t *rightsp,
    struct vnode **vpp)
{

	return (_fgetvp(td, fd, 0, rightsp, vpp));
}

int
fgetvp_rights(struct thread *td, int fd, const cap_rights_t *needrightsp,
    struct filecaps *havecaps, struct vnode **vpp)
{
	struct filecaps caps;
	struct file *fp;
	int error;

	error = fget_cap(td, fd, needrightsp, NULL, &fp, &caps);
	if (error != 0)
		return (error);
	if (fp->f_ops == &badfileops) {
		error = EBADF;
		goto out;
	}
	if (fp->f_vnode == NULL) {
		error = EINVAL;
		goto out;
	}

	*havecaps = caps;
	*vpp = fp->f_vnode;
	vrefact(*vpp);
	fdrop(fp, td);

	return (0);
out:
	filecaps_free(&caps);
	fdrop(fp, td);
	return (error);
}

int
fgetvp_read(struct thread *td, int fd, const cap_rights_t *rightsp,
    struct vnode **vpp)
{

	return (_fgetvp(td, fd, FREAD, rightsp, vpp));
}

/*
 * fexecve(2)'s image.  A served file (DTYPE_DQ) has no vnode and no image
 * source yet: EACCES, as for a file the caller may not execute, where the
 * generic answer for a descriptor without a vnode is EINVAL.
 */
int
fgetvp_exec(struct thread *td, int fd, const cap_rights_t *rightsp,
    struct vnode **vpp)
{
	struct file *fp;
	int error;

	*vpp = NULL;
	error = _fget(td, fd, &fp, FEXEC, rightsp);
	if (error != 0)
		return (error);
	error = fp->f_type == DTYPE_DQ ? EACCES : _fgetvp_file(fp, vpp);
	fdrop(fp, td);
	return (error);
}

#ifdef notyet
int
fgetvp_write(struct thread *td, int fd, const cap_rights_t *rightsp,
    struct vnode **vpp)
{

	return (_fgetvp(td, fd, FWRITE, rightsp, vpp));
}
#endif

/*
 * Handle the last reference to a file being closed.
 *
 * Without the noinline attribute clang keeps inlining the func thorough this
 * file when fdrop is used.
 */
int __noinline
_fdrop(struct file *fp, struct thread *td)
{
	int error;

	KASSERT(refcount_load(&fp->f_count) == 0,
	    ("fdrop: fp %p count %d", fp, refcount_load(&fp->f_count)));

	error = fo_close(fp, td);
	vn_inotify_path_drop(fp);
	atomic_subtract_int(&openfiles, 1);
	crfree(fp->f_cred);
	free(fp->f_advice, M_FADVISE);
	uma_zfree(file_zone, fp);

	return (error);
}

/*
 * Apply an advisory lock on a file descriptor.
 *
 * Just attempt to get a record lock of the requested type on the entire file
 * (l_whence = SEEK_SET, l_start = 0, l_len = 0).
 */
#ifndef _SYS_SYSPROTO_H_
struct flock_args {
	int	fd;
	int	how;
};
#endif
/* ARGSUSED */
int
sys_flock(struct thread *td, struct flock_args *uap)
{
	struct file *fp;
	struct flock lf;
	int error;

	error = fget(td, uap->fd, &cap_flock_rights, &fp);
	if (error != 0)
		return (error);
	/*
	 * A table that takes no flock(2) locks, or an anonymous pipe (which
	 * shares the FIFO table), is refused as the type test did.
	 */
	if ((fp->f_ops->fo_flags & DFLAG_FLOCK) == 0 ||
	    fp->f_type == DTYPE_PIPE) {
		SDT_PROBE4(fd, , , refused, "flock", fp, DFLAG_FLOCK,
		    EOPNOTSUPP);
		error = EOPNOTSUPP;
		goto done;
	}
	lf.l_whence = SEEK_SET;
	lf.l_start = 0;
	lf.l_len = 0;
	if ((uap->how & LOCK_UN) != 0)
		lf.l_type = F_UNLCK;
	else if ((uap->how & LOCK_EX) != 0)
		lf.l_type = F_WRLCK;
	else if ((uap->how & LOCK_SH) != 0)
		lf.l_type = F_RDLCK;
	else {
		error = EBADF;
		goto done;
	}
#ifdef MAC
	error = mac_file_check_lock(td->td_ucred, fp, uap->fd,
	    lf.l_type == F_UNLCK ? F_UNLCK :
	    (uap->how & LOCK_NB) != 0 ? F_SETLK : F_SETLKW, &lf);
	if (error != 0)
		goto done;
#endif
	if (lf.l_type == F_UNLCK) {
		atomic_clear_int(&fp->f_flag, FHASLOCK);
		error = fo_advlock(fp, (caddr_t)fp, F_UNLCK, &lf, F_FLOCK, td);
		/*
		 * The mark is cleared before the unlock so that a request
		 * granted meanwhile, which marks the file again, keeps its
		 * mark.  An unlock that fails may leave the lock held, and the
		 * last close releases only a marked file: mark it again.  A
		 * mark without a lock costs one unlock at close.
		 */
		if (error != 0)
			atomic_set_int(&fp->f_flag, FHASLOCK);
		goto done;
	}
	atomic_set_int(&fp->f_flag, FHASLOCK);
	error = fo_advlock(fp, (caddr_t)fp, F_SETLK, &lf,
	    (uap->how & LOCK_NB) ? F_FLOCK : F_FLOCK | F_WAIT, td);
	if (error == 0) {
		/*
		 * A granted request marks the open file again.  The mark set
		 * before the request may be gone: every descriptor of the
		 * open file reaches the same struct file, and a LOCK_UN
		 * through any of them clears the mark while this request
		 * sleeps or races it.  The last close unlocks only a marked
		 * file, so a lock granted to an unmarked one would stay on
		 * the vnode with no open file to release it.  A LOCK_UN that
		 * clears the mark set here goes on to unlock after this
		 * grant, and one whose unlock fails marks the file again; a
		 * mark without a lock costs one unlock at close.
		 */
		atomic_set_int(&fp->f_flag, FHASLOCK);
	}
done:
	fdrop(fp, td);
	return (error);
}
/*
 * Duplicate the specified descriptor to a free descriptor.
 */
int
dupfdopen(struct thread *td, struct filedesc *fdp, int dfd, int mode,
    int openerror, int *indxp)
{

	return (dupfdopen_limits(td, fdp, dfd, mode, openerror, indxp, NULL,
	    NULL, NULL, NULL));
}

/*
 * The limited copy of entry fde for dupfdopen_limits: its rights, transfer
 * ceiling and states, each the tighter of the entry's and lim's.
 * True when lim asked for more than the entry holds (fdlimits_apply).
 */
static bool
dupfdopen_limit(const struct filedescent *fde, const struct fdlimits *lim,
    struct filecaps *caps, struct filecaps *xcaps, struct fdinstall_prop *prop)
{

	filecaps_copy(&fde->fde_caps, caps, true);
	filecaps_copy(&fde->fde_xfer_caps, xcaps, true);
	prop->fip_xfer_state = fde->fde_xfer_state;
	prop->fip_cloexec_state = fde->fde_cloexec_state;
	prop->fip_clofork_state = fde->fde_clofork_state;
	prop->fip_fde_flags = 0;
	return (fdlimits_apply(lim, caps, prop, xcaps));
}

/*
 * As dupfdopen, the new entry no looser than lim (dq(4)'s answer block):
 * the limited copy is made before the entry is written, so the entry never
 * exists with the source's looser rights or states.  With lim, *rightsp,
 * *propp and *clippedp (each may be NULL) receive what the new entry got,
 * for the caller's note (dqres_limits_note).
 */
int
dupfdopen_limits(struct thread *td, struct filedesc *fdp, int dfd, int mode,
    int openerror, int *indxp, const struct fdlimits *lim,
    cap_rights_t *rightsp, struct fdinstall_prop *propp, bool *clippedp)
{
	struct filedescent *newfde, *oldfde;
	struct filecaps caps, xcaps;
	struct fdinstall_prop prop;
	bool clipped;
	struct file *fp;
	u_long *ioctls, *xioctls;
	int error, indx;

	KASSERT(openerror == ENODEV || openerror == ENXIO,
	    ("unexpected error %d in %s", openerror, __func__));

	/*
	 * If the to-be-dup'd fd number is greater than the allowed number
	 * of file descriptors, or the fd to be dup'd has already been
	 * closed, then reject.
	 */
	FILEDESC_XLOCK(fdp);
	if ((fp = fget_noref(fdp, dfd)) == NULL) {
		FILEDESC_XUNLOCK(fdp);
		return (EBADF);
	}

	error = fdalloc(td, 0, &indx);
	if (error != 0) {
		FILEDESC_XUNLOCK(fdp);
		return (error);
	}

	/*
	 * There are two cases of interest here.
	 *
	 * For ENODEV simply dup (dfd) to file descriptor (indx) and return.
	 *
	 * For ENXIO steal away the file structure from (dfd) and store it in
	 * (indx).  (dfd) is effectively closed by this operation.
	 */
	ioctls = xioctls = NULL;
	clipped = false;
	switch (openerror) {
	case ENODEV:
		/*
		 * Check that the mode the file is being opened for is a
		 * subset of the mode of the existing descriptor.
		 */
		if (((mode & (FREAD|FWRITE)) | fp->f_flag) != fp->f_flag) {
			fdunused(fdp, indx);
			FILEDESC_XUNLOCK(fdp);
			return (EACCES);
		}
		if (!fhold(fp)) {
			fdunused(fdp, indx);
			FILEDESC_XUNLOCK(fdp);
			return (EBADF);
		}
		newfde = &fdp->fd_ofiles[indx];
		oldfde = &fdp->fd_ofiles[dfd];
		if (lim != NULL)
			clipped = dupfdopen_limit(oldfde, lim, &caps, &xcaps,
			    &prop);
		else {
			ioctls = filecaps_copy_prep(&oldfde->fde_caps);
			xioctls = filecaps_copy_prep(&oldfde->fde_xfer_caps);
		}
#ifdef CAPABILITIES
		seqc_write_begin(&newfde->fde_seqc);
#endif
		fde_copy(oldfde, newfde);
		if (lim != NULL) {
			newfde->fde_caps = caps;
			newfde->fde_xfer_caps = xcaps;
			newfde->fde_xfer_state = prop.fip_xfer_state;
			newfde->fde_cloexec_state = prop.fip_cloexec_state;
			newfde->fde_clofork_state = prop.fip_clofork_state;
		} else {
			filecaps_copy_finish(&oldfde->fde_caps,
			    &newfde->fde_caps, ioctls);
			filecaps_copy_finish(&oldfde->fde_xfer_caps,
			    &newfde->fde_xfer_caps, xioctls);
		}
#ifdef CAPABILITIES
		seqc_write_end(&newfde->fde_seqc);
#endif
		ioctls = xioctls = NULL;
		break;
	case ENXIO:
		/*
		 * Steal away the file pointer from dfd and stuff it into indx.
		 */
		newfde = &fdp->fd_ofiles[indx];
		oldfde = &fdp->fd_ofiles[dfd];
		if (lim != NULL) {
			clipped = dupfdopen_limit(oldfde, lim, &caps, &xcaps,
			    &prop);
			/* The source's lists go with it; freed below. */
			ioctls = oldfde->fde_caps.fc_ioctls;
			xioctls = oldfde->fde_xfer_caps.fc_ioctls;
		}
#ifdef CAPABILITIES
		seqc_write_begin(&oldfde->fde_seqc);
		seqc_write_begin(&newfde->fde_seqc);
#endif
		fde_copy(oldfde, newfde);
		if (lim != NULL) {
			newfde->fde_caps = caps;
			newfde->fde_xfer_caps = xcaps;
			newfde->fde_xfer_state = prop.fip_xfer_state;
			newfde->fde_cloexec_state = prop.fip_cloexec_state;
			newfde->fde_clofork_state = prop.fip_clofork_state;
		}
		if (lim != NULL) {
			/* No stale list pointers left in the unused slot. */
			oldfde->fde_caps.fc_ioctls = NULL;
			oldfde->fde_xfer_caps.fc_ioctls = NULL;
		}
		oldfde->fde_file = NULL;
		fdunused(fdp, dfd);
#ifdef CAPABILITIES
		seqc_write_end(&newfde->fde_seqc);
		seqc_write_end(&oldfde->fde_seqc);
#endif
		break;
	}
	FILEDESC_XUNLOCK(fdp);
	free(ioctls, M_FILECAPS);
	free(xioctls, M_FILECAPS);
	if (lim != NULL) {
		if (rightsp != NULL)
			*rightsp = caps.fc_rights;
		if (propp != NULL)
			*propp = prop;
		if (clippedp != NULL)
			*clippedp = clipped;
	}
	*indxp = indx;
	return (0);
}

/*
 * This sysctl determines if we will allow a process to chroot(2) if it
 * has a directory open:
 *	0: disallowed for all processes.
 *	1: allowed for processes that were not already chroot(2)'ed.
 *	2: allowed for all processes.
 */

static int chroot_allow_open_directories = 1;

SYSCTL_INT(_kern, OID_AUTO, chroot_allow_open_directories, CTLFLAG_RW,
    &chroot_allow_open_directories, 0,
    "Allow a process to chroot(2) if it has a directory open");

/*
 * Helper function for raised chroot(2) security function:  Refuse if
 * any filedescriptors are open directories.  With served, a
 * DescriptorQueue served directory counts too (D169): it is a lookup
 * start only for a process attached to its queue, so only those callers
 * pass it.  With skip_cloexec, a close-on-exec descriptor does not count:
 * the exec guard's attach is made in an exec whose fdcloseexec() closes
 * it before the new image runs.
 */
static int
chroot_refuse_vdir_fds(struct filedesc *fdp, bool served, bool skip_cloexec)
{
	struct filedescent *fde;
	struct vnode *vp;
	struct file *fp;
	int i;

	FILEDESC_LOCK_ASSERT(fdp);

	FILEDESC_FOREACH_FDE(fdp, i, fde) {
		if (skip_cloexec && (fde->fde_flags & UF_EXCLOSE) != 0)
			continue;
		fp = fde->fde_file;
		if (fp->f_type == DTYPE_VNODE) {
			vp = fp->f_vnode;
			if (vp->v_type == VDIR)
				return (EPERM);
		}
		/* dqres_file_is_dir takes no lock. */
		if (served && fp->f_type == DTYPE_DQ && dqres_file_is_dir(fp))
			return (EPERM);
	}
	return (0);
}

/*
 * chroot(2)'s rule for open directories, kern.chroot_allow_open_directories
 * above, on the table fdp of the pwddesc pdp: a process already chrooted
 * (by a real root, or by a served one, D169) may not chroot again with a
 * directory open unless the sysctl is 2, and with 0 no process may.
 * served as for chroot_refuse_vdir_fds.
 */
static int
chroot_open_dirs_check(struct filedesc *fdp, struct pwddesc *pdp,
    bool served, bool skip_cloexec)
{
	struct pwd *pwd;
	struct dqres *dr;
	bool chrooted;

	FILEDESC_LOCK_ASSERT(fdp);
	PWDDESC_ASSERT_XLOCKED(pdp);
	pwd = PWDDESC_XLOCKED_LOAD_PWD(pdp);
	dr = pdp->pd_dqres;
	chrooted = pwd->pwd_rdir != rootvnode ||
	    (dr != NULL && dr->dr_root != NULL);
	if (chroot_allow_open_directories == 0 ||
	    (chroot_allow_open_directories == 1 && chrooted))
		return (chroot_refuse_vdir_fds(fdp, served, skip_cloexec));
	return (0);
}

/*
 * An attached pwddesc's served cwd or root (D169): detach the file the
 * caller replaces or clears, under PWDDESC_XLOCK, with its reference;
 * the caller drops it after unlocking (fdrop never runs under the
 * mutex).
 */
static struct file *
pwd_dqres_take(struct pwddesc *pdp, bool root)
{
	struct dqres *dr;
	struct file *fp;

	PWDDESC_ASSERT_XLOCKED(pdp);
	dr = pdp->pd_dqres;
	if (dr == NULL)
		return (NULL);
	if (root) {
		fp = dr->dr_root;
		dr->dr_root = NULL;
		dr->dr_flags &= ~DR_ROOT_DEAD;
	} else {
		fp = dr->dr_cwd;
		dr->dr_cwd = NULL;
		dr->dr_flags &= ~DR_CWD_DEAD;
	}
	return (fp);
}

/*
 * A start snapshot (struct dqres_snap, D177) of the record under
 * PWDDESC_XLOCK: fhold of dr_cwd and dr_root, and their DR_*_DEAD bits
 * (set here too when fhold fails on a reference count about to
 * overflow).  All zero when pdp is not attached.
 */
static void
pwd_dqres_hold_locked(struct pwddesc *pdp, struct dqres_snap *snap)
{
	struct dqres *dr;

	PWDDESC_ASSERT_XLOCKED(pdp);
	bzero(snap, sizeof(*snap));
	dr = pdp->pd_dqres;
	if (dr == NULL)
		return;
	snap->dsn_flags = dr->dr_flags & (DR_CWD_DEAD | DR_ROOT_DEAD);
	if (dr->dr_cwd != NULL) {
		if (fhold(dr->dr_cwd))
			snap->dsn_cwd = dr->dr_cwd;
		else
			snap->dsn_flags |= DR_CWD_DEAD;
	}
	if (dr->dr_root != NULL) {
		if (fhold(dr->dr_root))
			snap->dsn_root = dr->dr_root;
		else
			snap->dsn_flags |= DR_ROOT_DEAD;
	}
}

/*
 * The start snapshot of an attached process (D177): the pwd and the
 * served cwd and root, held in one PWDDESC_XLOCK section, so a
 * concurrent chdir or chroot never yields a real pwd from one side of
 * the change and a served directory from the other.  The caller drops
 * the pwd and releases the snapshot (dqres_snap_release).
 */
struct pwd *
pwd_hold_dqres(struct thread *td, struct dqres_snap *snap)
{
	struct pwddesc *pdp;
	struct pwd *pwd;

	pdp = td->td_proc->p_pd;
	PWDDESC_XLOCK(pdp);
	pwd = pwd_hold_pwddesc(pdp);
	MPASS(pwd != NULL);
	pwd_dqres_hold_locked(pdp, snap);
	if (pdp->pd_dqres != NULL) {
		snap->dsn_rdir = pwd->pwd_rdir;
		snap->dsn_native = pwd->pwd_adir == pwd->pwd_rdir;
	}
	PWDDESC_XUNLOCK(pdp);
	return (pwd);
}

/*
 * The snapshot of another process (kinfo, linprocfs) or of the current
 * one (getcwd, execpath), as pwd_hold_proc takes its pwd: p must be held
 * unless it is curproc, which cannot exit under its own thread.  All zero
 * when p has no pwddesc left.
 */
void
pwd_dqres_proc(struct proc *p, struct dqres_snap *snap)
{
	struct pwddesc *pdp;

	if (p != curproc)
		PROC_ASSERT_HELD(p);
	bzero(snap, sizeof(*snap));
	PROC_LOCK(p);
	pdp = pdhold(p);
	PROC_UNLOCK(p);
	if (pdp == NULL)
		return;
	PWDDESC_XLOCK(pdp);
	pwd_dqres_hold_locked(pdp, snap);
	PWDDESC_XUNLOCK(pdp);
	pddrop(pdp);
}

/* dqres_snap_release's slow path: the references, with no lock held. */
void
dqres_snap_drop(struct dqres_snap *snap)
{

	if (snap->dsn_cwd != NULL) {
		fdrop(snap->dsn_cwd, curthread);
		snap->dsn_cwd = NULL;
	}
	if (snap->dsn_root != NULL) {
		fdrop(snap->dsn_root, curthread);
		snap->dsn_root = NULL;
	}
}

/*
 * ATTACH's open-directory rule for the child (D184).  With a served root
 * the child is chrooted, so chroot(2)'s rule applies exactly (its served
 * directories counted, as it is about to be attached): with the default
 * kern.chroot_allow_open_directories=1 an unchrooted child keeps its open
 * directories.  DQ_ATTACH_F_NODIRS, with or without a root, refuses any
 * open real directory with EBUSY whatever the sysctl says, in place of
 * chroot's rule; served directories stay, being lookups the controller
 * answers.  skip_cloexec: the exec guard's attach at exec, where the
 * close-on-exec descriptors are closed before the image runs.
 */
int
dqres_attach_dirs_check(struct filedesc *fdp, struct pwddesc *pdp,
    bool root, bool nodirs, bool skip_cloexec)
{

	if (nodirs)
		return (chroot_refuse_vdir_fds(fdp, false, skip_cloexec) != 0 ?
		    EBUSY : 0);
	if (root)
		return (chroot_open_dirs_check(fdp, pdp, true, skip_cloexec));
	return (0);
}

/*
 * A served directory becomes the cwd (D169): fp (referenced) is
 * consumed.  The real pd_pwd is unchanged (I13).
 */
void
dqres_set_cwd(struct thread *td, struct file *fp)
{
	struct pwddesc *pdp;
	struct file *old;

	KASSERT(dqres_file_is_dir(fp), ("dqres_set_cwd: fp %p", fp));
	pdp = td->td_proc->p_pd;
	PWDDESC_XLOCK(pdp);
	KASSERT(pdp->pd_dqres != NULL, ("dqres_set_cwd: not attached"));
	old = pwd_dqres_take(pdp, false);
	pdp->pd_dqres->dr_cwd = fp;
	PWDDESC_XUNLOCK(pdp);
	if (old != NULL)
		fdrop(old, td);
}

/*
 * A served directory becomes the root (D169), under chroot(2)'s rules:
 * the caller made the privilege check, the open-directory rule is made
 * here.  fp (referenced) is consumed.  Lock order as pwd_chroot:
 * FILEDESC_SLOCK -> PWDDESC_XLOCK.
 */
int
dqres_set_root(struct thread *td, struct file *fp)
{
	struct pwddesc *pdp;
	struct filedesc *fdp;
	struct file *old;
	int error;

	KASSERT(dqres_file_is_dir(fp), ("dqres_set_root: fp %p", fp));
	fdp = td->td_proc->p_fd;
	pdp = td->td_proc->p_pd;
	FILEDESC_SLOCK(fdp);
	PWDDESC_XLOCK(pdp);
	KASSERT(pdp->pd_dqres != NULL, ("dqres_set_root: not attached"));
	error = chroot_open_dirs_check(fdp, pdp, true, false);
	FILEDESC_SUNLOCK(fdp);
	old = NULL;
	if (error == 0) {
		old = pwd_dqres_take(pdp, true);
		pdp->pd_dqres->dr_root = fp;
		fp = NULL;
	}
	PWDDESC_XUNLOCK(pdp);
	if (old != NULL)
		fdrop(old, td);
	if (fp != NULL)
		fdrop(fp, td);
	return (error);
}

static void
pwd_fill(struct pwd *oldpwd, struct pwd *newpwd)
{

	if (newpwd->pwd_cdir == NULL && oldpwd->pwd_cdir != NULL) {
		vrefact(oldpwd->pwd_cdir);
		newpwd->pwd_cdir = oldpwd->pwd_cdir;
	}

	if (newpwd->pwd_rdir == NULL && oldpwd->pwd_rdir != NULL) {
		vrefact(oldpwd->pwd_rdir);
		newpwd->pwd_rdir = oldpwd->pwd_rdir;
	}

	if (newpwd->pwd_jdir == NULL && oldpwd->pwd_jdir != NULL) {
		vrefact(oldpwd->pwd_jdir);
		newpwd->pwd_jdir = oldpwd->pwd_jdir;
	}

	if (newpwd->pwd_adir == NULL && oldpwd->pwd_adir != NULL) {
		vrefact(oldpwd->pwd_adir);
		newpwd->pwd_adir = oldpwd->pwd_adir;
	}
}

struct pwd *
pwd_hold_pwddesc(struct pwddesc *pdp)
{
	struct pwd *pwd;

	PWDDESC_ASSERT_XLOCKED(pdp);
	pwd = PWDDESC_XLOCKED_LOAD_PWD(pdp);
	if (pwd != NULL)
		refcount_acquire(&pwd->pwd_refcount);
	return (pwd);
}

bool
pwd_hold_smr(struct pwd *pwd)
{

	MPASS(pwd != NULL);
	if (__predict_true(refcount_acquire_if_not_zero(&pwd->pwd_refcount))) {
		return (true);
	}
	return (false);
}

struct pwd *
pwd_hold(struct thread *td)
{
	struct pwddesc *pdp;
	struct pwd *pwd;

	pdp = td->td_proc->p_pd;

	vfs_smr_enter();
	pwd = vfs_smr_entered_load(&pdp->pd_pwd);
	if (pwd_hold_smr(pwd)) {
		vfs_smr_exit();
		return (pwd);
	}
	vfs_smr_exit();
	PWDDESC_XLOCK(pdp);
	pwd = pwd_hold_pwddesc(pdp);
	MPASS(pwd != NULL);
	PWDDESC_XUNLOCK(pdp);
	return (pwd);
}

struct pwd *
pwd_hold_proc(struct proc *p)
{
	struct pwddesc *pdp;
	struct pwd *pwd;

	PROC_ASSERT_HELD(p);
	PROC_LOCK(p);
	pdp = pdhold(p);
	MPASS(pdp != NULL);
	PROC_UNLOCK(p);

	PWDDESC_XLOCK(pdp);
	pwd = pwd_hold_pwddesc(pdp);
	MPASS(pwd != NULL);
	PWDDESC_XUNLOCK(pdp);
	pddrop(pdp);
	return (pwd);
}

static struct pwd *
pwd_alloc(void)
{
	struct pwd *pwd;

	pwd = uma_zalloc_smr(pwd_zone, M_WAITOK);
	bzero(pwd, sizeof(*pwd));
	refcount_init(&pwd->pwd_refcount, 1);
	return (pwd);
}

void
pwd_drop(struct pwd *pwd)
{

	if (!refcount_release(&pwd->pwd_refcount))
		return;

	if (pwd->pwd_cdir != NULL)
		vrele(pwd->pwd_cdir);
	if (pwd->pwd_rdir != NULL)
		vrele(pwd->pwd_rdir);
	if (pwd->pwd_jdir != NULL)
		vrele(pwd->pwd_jdir);
	if (pwd->pwd_adir != NULL)
		vrele(pwd->pwd_adir);
	uma_zfree_smr(pwd_zone, pwd);
}

/*
* The caller is responsible for invoking priv_check() and
* mac_vnode_check_chroot() to authorize this operation.
*/
int
pwd_chroot(struct thread *td, struct vnode *vp)
{
	struct pwddesc *pdp;
	struct filedesc *fdp;
	struct pwd *newpwd, *oldpwd;
	struct file *dqfp;
	int error;

	fdp = td->td_proc->p_fd;
	pdp = td->td_proc->p_pd;
	newpwd = pwd_alloc();
	FILEDESC_SLOCK(fdp);
	PWDDESC_XLOCK(pdp);
	oldpwd = PWDDESC_XLOCKED_LOAD_PWD(pdp);
	error = chroot_open_dirs_check(fdp, pdp, pdp->pd_dqres != NULL,
	    false);
	FILEDESC_SUNLOCK(fdp);
	if (error != 0) {
		PWDDESC_XUNLOCK(pdp);
		pwd_drop(newpwd);
		return (error);
	}

	vrefact(vp);
	newpwd->pwd_rdir = vp;
	vrefact(vp);
	newpwd->pwd_adir = vp;
	if (oldpwd->pwd_jdir == NULL) {
		vrefact(vp);
		newpwd->pwd_jdir = vp;
	}
	pwd_fill(oldpwd, newpwd);
	pwd_set(pdp, newpwd);
	/* A real chroot clears a served root (D169). */
	dqfp = pwd_dqres_take(pdp, true);
	PWDDESC_XUNLOCK(pdp);
	pwd_drop(oldpwd);
	if (dqfp != NULL)
		fdrop(dqfp, td);
	return (0);
}

void
pwd_chdir(struct thread *td, struct vnode *vp)
{
	struct pwddesc *pdp;
	struct pwd *newpwd, *oldpwd;
	struct file *dqfp;

	VNPASS(vp->v_usecount > 0, vp);

	newpwd = pwd_alloc();
	pdp = td->td_proc->p_pd;
	PWDDESC_XLOCK(pdp);
	oldpwd = PWDDESC_XLOCKED_LOAD_PWD(pdp);
	newpwd->pwd_cdir = vp;
	pwd_fill(oldpwd, newpwd);
	pwd_set(pdp, newpwd);
	/* A real chdir clears a served cwd (D169). */
	dqfp = pwd_dqres_take(pdp, false);
	PWDDESC_XUNLOCK(pdp);
	pwd_drop(oldpwd);
	if (dqfp != NULL)
		fdrop(dqfp, td);
}

/*
 * Process is transitioning to/from a non-native ABI.
 */
void
pwd_altroot(struct thread *td, struct vnode *altroot_vp)
{
	struct pwddesc *pdp;
	struct pwd *newpwd, *oldpwd;

	newpwd = pwd_alloc();
	pdp = td->td_proc->p_pd;
	PWDDESC_XLOCK(pdp);
	oldpwd = PWDDESC_XLOCKED_LOAD_PWD(pdp);
	if (altroot_vp != NULL) {
		/*
		 * Native process to a non-native ABI.
		 */

		vrefact(altroot_vp);
		newpwd->pwd_adir = altroot_vp;
	} else {
		/*
		 * Non-native process to the native ABI.
		 */

		vrefact(oldpwd->pwd_rdir);
		newpwd->pwd_adir = oldpwd->pwd_rdir;
	}
	pwd_fill(oldpwd, newpwd);
	pwd_set(pdp, newpwd);
	PWDDESC_XUNLOCK(pdp);
	pwd_drop(oldpwd);
}

/*
 * jail_attach(2) changes both root and working directories.  de is the
 * entry's served-jail decision (dqres_jail_entry_check): an entrant of a
 * bound jail is attached here, in the section that switches the root.
 */
int
pwd_chroot_chdir(struct thread *td, struct vnode *vp, struct dqres_entry *de)
{
	struct pwddesc *pdp;
	struct filedesc *fdp;
	struct pwd *newpwd, *oldpwd;
	struct dqres *dr __diagused;
	struct proc *p;
	int error;
	bool proclock;

	p = td->td_proc;
	fdp = p->p_fd;
	pdp = p->p_pd;
	newpwd = pwd_alloc();
	FILEDESC_SLOCK(fdp);
	/* ATTACH's order: the record and its process flags go together. */
	proclock = de->de_binding != NULL;
	if (proclock)
		PROC_LOCK(p);
	PWDDESC_XLOCK(pdp);
	oldpwd = PWDDESC_XLOCKED_LOAD_PWD(pdp);
	/*
	 * I5 (D137) and I5j: an attached process's entry is decided here,
	 * under the lock ATTACH commits under, so the two cannot interleave;
	 * so is a served jail's entrant (E3-E6).  Then the open-directory
	 * rule (E7), with served directories too under a served root.
	 */
	error = dqres_jail_entry_locked(td, fdp, pdp, de);
	if (error == 0)
		error = chroot_refuse_vdir_fds(fdp, de->de_served, false);
	FILEDESC_SUNLOCK(fdp);
	if (error != 0) {
		PWDDESC_XUNLOCK(pdp);
		if (proclock)
			PROC_UNLOCK(p);
		pwd_drop(newpwd);
		return (error);
	}

	vrefact(vp);
	newpwd->pwd_rdir = vp;
	vrefact(vp);
	newpwd->pwd_cdir = vp;
	if (oldpwd->pwd_jdir == NULL) {
		vrefact(vp);
		newpwd->pwd_jdir = vp;
	}
	vrefact(vp);
	newpwd->pwd_adir = vp;
	pwd_fill(oldpwd, newpwd);
	pwd_set(pdp, newpwd);
	/*
	 * An unattached entrant of a bound jail is attached now; a mover
	 * (I5j) keeps its record, which has no served cwd or root to clear.
	 */
	dr = pdp->pd_dqres;
	if (de->de_install)
		dqres_jail_install(td, pdp, de);
	MPASS(de->de_install ? pdp->pd_dqres != NULL && dr == NULL :
	    pdp->pd_dqres == dr && (dr == NULL ||
	    (dr->dr_cwd == NULL && dr->dr_root == NULL)));
	/*
	 * The process now has the jail's directories and its old credential
	 * until do_jail_attach() publishes the new one (and counts it out):
	 * dqres_attach() refuses it in between, so an attachment is decided
	 * either above, by the entry rules, or after the move is complete.
	 */
	pdp->pd_jailmoves++;
	PWDDESC_XUNLOCK(pdp);
	if (proclock)
		PROC_UNLOCK(p);
	pwd_drop(oldpwd);
	return (0);
}

void
pwd_ensure_dirs(void)
{
	struct pwddesc *pdp;
	struct pwd *oldpwd, *newpwd;

	pdp = curproc->p_pd;
	PWDDESC_XLOCK(pdp);
	oldpwd = PWDDESC_XLOCKED_LOAD_PWD(pdp);
	if (oldpwd->pwd_cdir != NULL && oldpwd->pwd_rdir != NULL &&
	    oldpwd->pwd_adir != NULL) {
		PWDDESC_XUNLOCK(pdp);
		return;
	}
	PWDDESC_XUNLOCK(pdp);

	newpwd = pwd_alloc();
	PWDDESC_XLOCK(pdp);
	oldpwd = PWDDESC_XLOCKED_LOAD_PWD(pdp);
	pwd_fill(oldpwd, newpwd);
	if (newpwd->pwd_cdir == NULL) {
		vrefact(rootvnode);
		newpwd->pwd_cdir = rootvnode;
	}
	if (newpwd->pwd_rdir == NULL) {
		vrefact(rootvnode);
		newpwd->pwd_rdir = rootvnode;
	}
	if (newpwd->pwd_adir == NULL) {
		vrefact(rootvnode);
		newpwd->pwd_adir = rootvnode;
	}
	pwd_set(pdp, newpwd);
	PWDDESC_XUNLOCK(pdp);
	pwd_drop(oldpwd);
}

void
pwd_set_rootvnode(void)
{
	struct pwddesc *pdp;
	struct pwd *oldpwd, *newpwd;

	pdp = curproc->p_pd;

	newpwd = pwd_alloc();
	PWDDESC_XLOCK(pdp);
	oldpwd = PWDDESC_XLOCKED_LOAD_PWD(pdp);
	vrefact(rootvnode);
	newpwd->pwd_cdir = rootvnode;
	vrefact(rootvnode);
	newpwd->pwd_rdir = rootvnode;
	vrefact(rootvnode);
	newpwd->pwd_adir = rootvnode;
	pwd_fill(oldpwd, newpwd);
	pwd_set(pdp, newpwd);
	PWDDESC_XUNLOCK(pdp);
	pwd_drop(oldpwd);
}

/*
 * Scan all active processes and prisons to see if any of them have a current
 * or root directory of `olddp'. If so, replace them with the new mount point.
 */
void
mountcheckdirs(struct vnode *olddp, struct vnode *newdp)
{
	struct pwddesc *pdp;
	struct pwd *newpwd, *oldpwd;
	struct prison *pr;
	struct proc *p;
	int nrele;

	if (vrefcnt(olddp) == 1)
		return;
	nrele = 0;
	newpwd = pwd_alloc();
	sx_slock(&allproc_lock);
	FOREACH_PROC_IN_SYSTEM(p) {
		PROC_LOCK(p);
		pdp = pdhold(p);
		PROC_UNLOCK(p);
		if (pdp == NULL)
			continue;
		PWDDESC_XLOCK(pdp);
		oldpwd = PWDDESC_XLOCKED_LOAD_PWD(pdp);
		if (oldpwd == NULL ||
		    (oldpwd->pwd_cdir != olddp &&
		    oldpwd->pwd_rdir != olddp &&
		    oldpwd->pwd_jdir != olddp &&
		    oldpwd->pwd_adir != olddp)) {
			PWDDESC_XUNLOCK(pdp);
			pddrop(pdp);
			continue;
		}
		if (oldpwd->pwd_cdir == olddp) {
			vrefact(newdp);
			newpwd->pwd_cdir = newdp;
		}
		if (oldpwd->pwd_rdir == olddp) {
			vrefact(newdp);
			newpwd->pwd_rdir = newdp;
		}
		if (oldpwd->pwd_jdir == olddp) {
			vrefact(newdp);
			newpwd->pwd_jdir = newdp;
		}
		if (oldpwd->pwd_adir == olddp) {
			vrefact(newdp);
			newpwd->pwd_adir = newdp;
		}
		pwd_fill(oldpwd, newpwd);
		pwd_set(pdp, newpwd);
		PWDDESC_XUNLOCK(pdp);
		pwd_drop(oldpwd);
		pddrop(pdp);
		newpwd = pwd_alloc();
	}
	sx_sunlock(&allproc_lock);
	pwd_drop(newpwd);
	if (rootvnode == olddp) {
		vrefact(newdp);
		rootvnode = newdp;
		nrele++;
	}
	mtx_lock(&prison0.pr_mtx);
	if (prison0.pr_root == olddp) {
		vrefact(newdp);
		prison0.pr_root = newdp;
		nrele++;
	}
	mtx_unlock(&prison0.pr_mtx);
	sx_slock(&allprison_lock);
	TAILQ_FOREACH(pr, &allprison, pr_list) {
		mtx_lock(&pr->pr_mtx);
		if (pr->pr_root == olddp) {
			vrefact(newdp);
			pr->pr_root = newdp;
			nrele++;
		}
		mtx_unlock(&pr->pr_mtx);
	}
	sx_sunlock(&allprison_lock);
	while (nrele--)
		vrele(olddp);
}

int
descrip_check_write_mp(struct filedesc *fdp, struct mount *mp)
{
	struct file *fp;
	struct vnode *vp;
	int error, i;

	error = 0;
	FILEDESC_SLOCK(fdp);
	FILEDESC_FOREACH_FP(fdp, i, fp) {
		if (fp->f_type != DTYPE_VNODE ||
		    (atomic_load_int(&fp->f_flag) & FWRITE) == 0)
			continue;
		vp = fp->f_vnode;
		if (vp->v_mount == mp) {
			error = EDEADLK;
			break;
		}
	}
	FILEDESC_SUNLOCK(fdp);
	return (error);
}

struct filedesc_to_leader *
filedesc_to_leader_alloc(struct filedesc_to_leader *old, struct filedesc *fdp,
    struct proc *leader)
{
	struct filedesc_to_leader *fdtol;

	fdtol = malloc(sizeof(struct filedesc_to_leader),
	    M_FILEDESC_TO_LEADER, M_WAITOK);
	fdtol->fdl_refcount = 1;
	fdtol->fdl_holdcount = 0;
	fdtol->fdl_wakeup = 0;
	fdtol->fdl_leader = leader;
	if (old != NULL) {
		FILEDESC_XLOCK(fdp);
		fdtol->fdl_next = old->fdl_next;
		fdtol->fdl_prev = old;
		old->fdl_next = fdtol;
		fdtol->fdl_next->fdl_prev = fdtol;
		FILEDESC_XUNLOCK(fdp);
	} else {
		fdtol->fdl_next = fdtol;
		fdtol->fdl_prev = fdtol;
	}
	return (fdtol);
}

struct filedesc_to_leader *
filedesc_to_leader_share(struct filedesc_to_leader *fdtol, struct filedesc *fdp)
{
	FILEDESC_XLOCK(fdp);
	fdtol->fdl_refcount++;
	FILEDESC_XUNLOCK(fdp);
	return (fdtol);
}

static int
filedesc_nfiles(struct filedesc *fdp)
{
	NDSLOTTYPE *map;
	int count, off, minoff;

	if (fdp == NULL)
		return (0);
	count = 0;
	FILEDESC_SLOCK(fdp);
	map = fdp->fd_map;
	off = NDSLOT(fdp->fd_nfiles - 1);
	for (minoff = NDSLOT(0); off >= minoff; --off)
		count += bitcountl(map[off]);
	FILEDESC_SUNLOCK(fdp);
	return (count);
}

int
proc_nfiles(struct proc *p)
{
	struct filedesc *fdp;
	int res;

	PROC_LOCK(p);
	fdp = fdhold(p);
	PROC_UNLOCK(p);
	res = filedesc_nfiles(fdp);
	fddrop(fdp);
	return (res);
}

static int
sysctl_kern_proc_nfds(SYSCTL_HANDLER_ARGS)
{
	u_int namelen;
	int count;

	namelen = arg2;
	if (namelen != 1)
		return (EINVAL);

	if (*(int *)arg1 != 0)
		return (EINVAL);

	count = filedesc_nfiles(curproc->p_fd);
	return (SYSCTL_OUT(req, &count, sizeof(count)));
}

static SYSCTL_NODE(_kern_proc, KERN_PROC_NFDS, nfds,
    CTLFLAG_RD|CTLFLAG_CAPRD|CTLFLAG_MPSAFE, sysctl_kern_proc_nfds,
    "Number of open file descriptors");

/*
 * Get file structures globally.
 */
static int
sysctl_kern_file(SYSCTL_HANDLER_ARGS)
{
	struct xfile xf;
	struct kern_file_proc {
		struct filedesc *fdp;
		pid_t	pid;
		uid_t	uid;
	} *procs;
	struct filedesc *fdp;
	struct file *fp;
	struct proc *p;
	int error, i, n, nheld, size;

	error = sysctl_wire_old_buffer(req, 0);
	if (error != 0)
		return (error);
	if (req->oldptr == NULL) {
		n = 0;
		sx_slock(&allproc_lock);
		FOREACH_PROC_IN_SYSTEM(p) {
			PROC_LOCK(p);
			if (p->p_state == PRS_NEW) {
				PROC_UNLOCK(p);
				continue;
			}
			fdp = fdhold(p);
			PROC_UNLOCK(p);
			if (fdp == NULL)
				continue;
			/* overestimates sparse tables. */
			n += fdp->fd_nfiles;
			fddrop(fdp);
		}
		sx_sunlock(&allproc_lock);
		return (SYSCTL_OUT(req, 0, n * sizeof(xf)));
	}

	/*
	 * Hold the descriptor table of every visible process first, and read
	 * the tables once allproc_lock is dropped.  A table lock is held
	 * across vnode locks (knote_fdclose() at close(2)), and vnode-locked
	 * paths take proctree_lock (the last close of a controlling terminal
	 * in devfs_close()), which orders before allproc_lock: taking a
	 * table lock under allproc_lock would close that cycle.  The snapshot
	 * costs a reference and 16 bytes per process for the duration of the
	 * call, sized by nprocs (bounded by maxproc).
	 */
	size = nprocs + 16;
	for (;;) {
		procs = mallocarray(size, sizeof(*procs), M_TEMP, M_WAITOK);
		sx_slock(&allproc_lock);
		n = 0;
		FOREACH_PROC_IN_SYSTEM(p)
			n++;
		if (n <= size)
			break;
		sx_sunlock(&allproc_lock);
		free(procs, M_TEMP);
		size = n + 16;
	}
	nheld = 0;
	FOREACH_PROC_IN_SYSTEM(p) {
		PROC_LOCK(p);
		if (p->p_state == PRS_NEW) {
			PROC_UNLOCK(p);
			continue;
		}
		if (p_cansee(req->td, p) != 0) {
			PROC_UNLOCK(p);
			continue;
		}
		fdp = fdhold(p);
		if (fdp != NULL) {
			procs[nheld].fdp = fdp;
			procs[nheld].pid = p->p_pid;
			procs[nheld].uid = p->p_ucred->cr_uid;
			nheld++;
		}
		PROC_UNLOCK(p);
	}
	sx_sunlock(&allproc_lock);

	error = 0;
	bzero(&xf, sizeof(xf));
	xf.xf_size = sizeof(xf);
	for (i = 0; i < nheld; i++) {
		fdp = procs[i].fdp;
		if (error != 0)
			goto nextproc;
		xf.xf_pid = procs[i].pid;
		xf.xf_uid = procs[i].uid;
		FILEDESC_SLOCK(fdp);
		if (refcount_load(&fdp->fd_refcnt) == 0) {
			FILEDESC_SUNLOCK(fdp);
			goto nextproc;
		}
		FILEDESC_FOREACH_FP(fdp, n, fp) {
			xf.xf_fd = n;
			xf.xf_file = (uintptr_t)fp;
			xf.xf_data = (uintptr_t)fp->f_data;
			xf.xf_vnode = (uintptr_t)fp->f_vnode;
			xf.xf_type = (uintptr_t)fp->f_type;
			xf.xf_count = refcount_load(&fp->f_count);
			xf.xf_msgcount = 0;
			xf.xf_offset = foffset_get(fp);
			xf.xf_flag = fp->f_flag;
			error = SYSCTL_OUT(req, &xf, sizeof(xf));

			/*
			 * There is no need to re-check the fdtable refcount
			 * here since the filedesc lock is not dropped in the
			 * loop body.
			 */
			if (error != 0)
				break;
		}
		FILEDESC_SUNLOCK(fdp);
nextproc:
		fddrop(fdp);
	}
	free(procs, M_TEMP);
	return (error);
}

SYSCTL_PROC(_kern, KERN_FILE, file, CTLTYPE_OPAQUE|CTLFLAG_RD|CTLFLAG_MPSAFE,
    0, 0, sysctl_kern_file, "S,xfile", "Entire file table");

#ifdef KINFO_FILE_SIZE
CTASSERT(sizeof(struct kinfo_file) == KINFO_FILE_SIZE);
#endif

static int
xlate_fflags(int fflags)
{
	static const struct {
		int	fflag;
		int	kf_fflag;
	} fflags_table[] = {
		{ FAPPEND, KF_FLAG_APPEND },
		{ FASYNC, KF_FLAG_ASYNC },
		{ FFSYNC, KF_FLAG_FSYNC },
		{ FHASLOCK, KF_FLAG_HASLOCK },
		{ FNONBLOCK, KF_FLAG_NONBLOCK },
		{ FREAD, KF_FLAG_READ },
		{ FWRITE, KF_FLAG_WRITE },
		{ O_CREAT, KF_FLAG_CREAT },
		{ O_DIRECT, KF_FLAG_DIRECT },
		{ O_EXCL, KF_FLAG_EXCL },
		{ O_EXEC, KF_FLAG_EXEC },
		{ O_EXLOCK, KF_FLAG_EXLOCK },
		{ O_NOFOLLOW, KF_FLAG_NOFOLLOW },
		{ O_SHLOCK, KF_FLAG_SHLOCK },
		{ O_TRUNC, KF_FLAG_TRUNC }
	};
	unsigned int i;
	int kflags;

	kflags = 0;
	for (i = 0; i < nitems(fflags_table); i++)
		if (fflags & fflags_table[i].fflag)
			kflags |=  fflags_table[i].kf_fflag;
	return (kflags);
}

/* Trim unused data from kf_path by truncating the structure size. */
void
pack_kinfo(struct kinfo_file *kif)
{

	kif->kf_structsize = offsetof(struct kinfo_file, kf_path) +
	    strlen(kif->kf_path) + 1;
	kif->kf_structsize = roundup(kif->kf_structsize, sizeof(uint64_t));
}

static void
export_file_to_kinfo(struct file *fp, int fd, cap_rights_t *rightsp,
    struct kinfo_file *kif, struct filedesc *fdp, int flags)
{
	int error;

	bzero(kif, sizeof(*kif));

	/* Set a default type to allow for empty fill_kinfo() methods. */
	kif->kf_type = KF_TYPE_UNKNOWN;
	kif->kf_flags = xlate_fflags(fp->f_flag);
	if (fd >= 0 && fdp != NULL) {
		const struct filedescent *fde = &fdp->fd_ofiles[fd];
		uint8_t fde_flags = fde->fde_flags;

		if (fde_flags & UF_MMAP_CAPMODE)
			kif->kf_flags |= KF_FLAG_MMAP_CAPMODE;
		if (fde_flags & UF_LOOKUP_CAPMODE)
			kif->kf_flags |= KF_FLAG_LOOKUP_CAPMODE;
		if (fde->fde_xfer_state == CAP_XFER_ONCE)
			kif->kf_flags |= KF_FLAG_XFER_ONCE;
		else if (fde->fde_xfer_state == CAP_XFER_NONE)
			kif->kf_flags |= KF_FLAG_XFER_NONE;
		if (fde->fde_cloexec_state == CAP_CLOEXEC_ONCE)
			kif->kf_flags |= KF_FLAG_CLOEXEC_ONCE;
		else if (fde->fde_cloexec_state == CAP_CLOEXEC_LOCKED)
			kif->kf_flags |= KF_FLAG_CLOEXEC_LOCKED;
		if (fde->fde_clofork_state == CAP_CLOFORK_ONCE)
			kif->kf_flags |= KF_FLAG_CLOFORK_ONCE;
		else if (fde->fde_clofork_state == CAP_CLOFORK_LOCKED)
			kif->kf_flags |= KF_FLAG_CLOFORK_LOCKED;
	}
	if (rightsp != NULL)
		kif->kf_cap_rights = *rightsp;
	else
		cap_rights_init_zero(&kif->kf_cap_rights);
	kif->kf_fd = fd;
	kif->kf_ref_count = refcount_load(&fp->f_count);
	kif->kf_offset = foffset_get(fp);

	/*
	 * This may drop the filedesc lock, so the 'fp' cannot be
	 * accessed after this call.
	 */
	error = fo_fill_kinfo(fp, kif, fdp);
	if (error == 0)
		kif->kf_status |= KF_ATTR_VALID;
	if ((flags & KERN_FILEDESC_PACK_KINFO) != 0)
		pack_kinfo(kif);
	else
		kif->kf_structsize = roundup2(sizeof(*kif), sizeof(uint64_t));
}

static void
export_vnode_to_kinfo(struct vnode *vp, int fd, int fflags,
    struct kinfo_file *kif, int flags)
{
	int error;

	bzero(kif, sizeof(*kif));

	kif->kf_type = KF_TYPE_VNODE;
	error = vn_fill_kinfo_vnode(vp, kif);
	if (error == 0)
		kif->kf_status |= KF_ATTR_VALID;
	kif->kf_flags = xlate_fflags(fflags);
	cap_rights_init_zero(&kif->kf_cap_rights);
	kif->kf_fd = fd;
	kif->kf_ref_count = -1;
	kif->kf_offset = -1;
	if ((flags & KERN_FILEDESC_PACK_KINFO) != 0)
		pack_kinfo(kif);
	else
		kif->kf_structsize = roundup2(sizeof(*kif), sizeof(uint64_t));
	vrele(vp);
}

struct export_fd_buf {
	struct filedesc		*fdp;
	struct pwddesc	*pdp;
	struct sbuf 		*sb;
	ssize_t			remainder;
	struct kinfo_file	kif;
	int			flags;
};

static int
export_kinfo_to_sb(struct export_fd_buf *efbuf)
{
	struct kinfo_file *kif;

	kif = &efbuf->kif;
	if (efbuf->remainder != -1) {
		if (efbuf->remainder < kif->kf_structsize)
			return (ENOMEM);
		efbuf->remainder -= kif->kf_structsize;
	}
	if (sbuf_bcat(efbuf->sb, kif, kif->kf_structsize) != 0)
		return (sbuf_error(efbuf->sb));
	return (0);
}

static int
export_file_to_sb(struct file *fp, int fd, cap_rights_t *rightsp,
    struct export_fd_buf *efbuf)
{
	int error;

	if (efbuf->remainder == 0)
		return (ENOMEM);
	export_file_to_kinfo(fp, fd, rightsp, &efbuf->kif, efbuf->fdp,
	    efbuf->flags);
	FILEDESC_SUNLOCK(efbuf->fdp);
	error = export_kinfo_to_sb(efbuf);
	FILEDESC_SLOCK(efbuf->fdp);
	return (error);
}

static int
export_vnode_to_sb(struct vnode *vp, int fd, int fflags,
    struct export_fd_buf *efbuf)
{
	int error;

	if (efbuf->remainder == 0)
		return (ENOMEM);
	if (efbuf->pdp != NULL)
		PWDDESC_XUNLOCK(efbuf->pdp);
	export_vnode_to_kinfo(vp, fd, fflags, &efbuf->kif, efbuf->flags);
	error = export_kinfo_to_sb(efbuf);
	if (efbuf->pdp != NULL)
		PWDDESC_XLOCK(efbuf->pdp);
	return (error);
}

/*
 * A served cwd or root row (D169, D174): the file (held by the caller)
 * is exported with no lock held, so dq's fill_kinfo, which may sleep,
 * can present its path against the reader.
 */
static int
export_dqres_to_sb(struct file *fp, int fd, struct export_fd_buf *efbuf)
{

	if (efbuf->remainder == 0)
		return (ENOMEM);
	export_file_to_kinfo(fp, fd, NULL, &efbuf->kif, NULL, efbuf->flags);
	/* As the real CWD and ROOT rows: FREAD, whatever the file's flags. */
	efbuf->kif.kf_flags = KF_FLAG_READ;
	return (export_kinfo_to_sb(efbuf));
}

/*
 * A dead served cwd or root's row (DR_*_DEAD, D200): the row a reclaimed
 * directory gives, as export_vnode_to_kinfo fills it for a VBAD vnode
 * (vn_fullpath and VOP_GETATTR fail: an empty path, no KF_ATTR_VALID).
 */
static int
export_dead_to_sb(int fd, struct export_fd_buf *efbuf)
{
	struct kinfo_file *kif;

	if (efbuf->remainder == 0)
		return (ENOMEM);
	kif = &efbuf->kif;
	bzero(kif, sizeof(*kif));
	kif->kf_type = KF_TYPE_VNODE;
	kif->kf_un.kf_file.kf_file_type = KF_VTYPE_VBAD;
	kif->kf_flags = xlate_fflags(FREAD);
	cap_rights_init_zero(&kif->kf_cap_rights);
	kif->kf_fd = fd;
	kif->kf_ref_count = -1;
	kif->kf_offset = -1;
	if ((efbuf->flags & KERN_FILEDESC_PACK_KINFO) != 0)
		pack_kinfo(kif);
	else
		kif->kf_structsize = roundup2(sizeof(*kif), sizeof(uint64_t));
	return (export_kinfo_to_sb(efbuf));
}

/*
 * The CWD or ROOT row of a pwddesc (efbuf->pdp, locked): the served
 * directory when there is one, a dead one's row, or the real vnode's
 * (D200).  Each is exported with the lock dropped and retaken, as
 * export_vnode_to_sb does for a real row, so the rows keep their place
 * (CWD, ROOT, JAIL) and dq's fill_kinfo may sleep.  served is held by
 * the caller's snapshot; vp belongs to a pwd the caller holds, or is
 * NULL.
 */
static int
export_pwd_dir_to_sb(struct vnode *vp, struct file *served, bool dead,
    int fd, struct export_fd_buf *efbuf)
{
	int error;

	PWDDESC_ASSERT_XLOCKED(efbuf->pdp);
	if (served == NULL && !dead) {
		if (vp == NULL)
			return (0);
		vrefact(vp);
		return (export_vnode_to_sb(vp, fd, FREAD, efbuf));
	}
	PWDDESC_XUNLOCK(efbuf->pdp);
	if (served != NULL)
		error = export_dqres_to_sb(served, fd, efbuf);
	else
		error = export_dead_to_sb(fd, efbuf);
	PWDDESC_XLOCK(efbuf->pdp);
	return (error);
}

/*
 * Store a process file descriptor information to sbuf.
 *
 * Takes a locked proc as argument, and returns with the proc unlocked.
 */
int
kern_proc_filedesc_out(struct proc *p,  struct sbuf *sb, ssize_t maxlen,
    int flags)
{
	struct file *fp;
	struct filedesc *fdp;
	struct pwddesc *pdp;
	struct export_fd_buf *efbuf;
	struct vnode *cttyvp, *textvp, *tracevp;
	struct dqres_snap snap;
	struct pwd *pwd;
	int error, i;
	cap_rights_t rights;

	PROC_LOCK_ASSERT(p, MA_OWNED);

	/* ktrace vnode */
	tracevp = ktr_get_tracevp(p, true);
	/* text vnode */
	textvp = p->p_textvp;
	if (textvp != NULL)
		vrefact(textvp);
	/* Controlling tty. */
	cttyvp = NULL;
	if (p->p_pgrp != NULL && p->p_pgrp->pg_session != NULL) {
		cttyvp = p->p_pgrp->pg_session->s_ttyvp;
		if (cttyvp != NULL)
			vrefact(cttyvp);
	}
	fdp = fdhold(p);
	pdp = pdhold(p);
	PROC_UNLOCK(p);

	efbuf = malloc(sizeof(*efbuf), M_TEMP, M_WAITOK);
	efbuf->fdp = NULL;
	efbuf->pdp = NULL;
	efbuf->sb = sb;
	efbuf->remainder = maxlen;
	efbuf->flags = flags;

	error = 0;
	if (tracevp != NULL)
		error = export_vnode_to_sb(tracevp, KF_FD_TYPE_TRACE,
		    FREAD | FWRITE, efbuf);
	if (error == 0 && textvp != NULL)
		error = export_vnode_to_sb(textvp, KF_FD_TYPE_TEXT, FREAD,
		    efbuf);
	if (error == 0 && cttyvp != NULL)
		error = export_vnode_to_sb(cttyvp, KF_FD_TYPE_CTTY,
		    FREAD | FWRITE, efbuf);
	if (error != 0 || pdp == NULL || fdp == NULL)
		goto fail;
	efbuf->fdp = fdp;
	efbuf->pdp = pdp;
	PWDDESC_XLOCK(pdp);
	pwd = pwd_hold_pwddesc(pdp);
	/*
	 * A served cwd or root (D169) replaces the real row in its place,
	 * and a dead one (DR_*_DEAD) is a reclaimed directory's row, never
	 * the real directory's (D200).  The snapshot holds the served
	 * files until the rows are out; it is released unlocked.
	 */
	pwd_dqres_hold_locked(pdp, &snap);
	/* working directory */
	error = export_pwd_dir_to_sb(pwd != NULL ? pwd->pwd_cdir : NULL,
	    snap.dsn_cwd, (snap.dsn_flags & DR_CWD_DEAD) != 0, KF_FD_TYPE_CWD,
	    efbuf);
	/* root directory */
	if (error == 0)
		error = export_pwd_dir_to_sb(pwd != NULL ? pwd->pwd_rdir : NULL,
		    snap.dsn_root, (snap.dsn_flags & DR_ROOT_DEAD) != 0,
		    KF_FD_TYPE_ROOT, efbuf);
	/* jail directory */
	if (error == 0 && pwd != NULL && pwd->pwd_jdir != NULL) {
		vrefact(pwd->pwd_jdir);
		error = export_vnode_to_sb(pwd->pwd_jdir, KF_FD_TYPE_JAIL,
		    FREAD, efbuf);
	}
	PWDDESC_XUNLOCK(pdp);
	dqres_snap_release(&snap);
	if (pwd != NULL)
		pwd_drop(pwd);
	if (error != 0)
		goto fail;
	FILEDESC_SLOCK(fdp);
	if (refcount_load(&fdp->fd_refcnt) == 0)
		goto skip;
	FILEDESC_FOREACH_FP(fdp, i, fp) {
#ifdef CAPABILITIES
		rights = *cap_rights(fdp, i);
#else /* !CAPABILITIES */
		rights = cap_no_rights;
#endif
		/*
		 * Create sysctl entry.  It is OK to drop the filedesc
		 * lock inside of export_file_to_sb() as we will
		 * re-validate and re-evaluate its properties when the
		 * loop continues.
		 */
		error = export_file_to_sb(fp, i, &rights, efbuf);
		if (error != 0 || refcount_load(&fdp->fd_refcnt) == 0)
			break;
	}
skip:
	FILEDESC_SUNLOCK(fdp);
fail:
	if (fdp != NULL)
		fddrop(fdp);
	if (pdp != NULL)
		pddrop(pdp);
	free(efbuf, M_TEMP);
	return (error);
}

#define FILEDESC_SBUF_SIZE	(sizeof(struct kinfo_file) * 5)

/*
 * Get per-process file descriptors for use by procstat(1), et al.
 */
static int
sysctl_kern_proc_filedesc(SYSCTL_HANDLER_ARGS)
{
	struct sbuf sb;
	struct proc *p;
	ssize_t maxlen;
	u_int namelen;
	int error, error2, *name;

	namelen = arg2;
	if (namelen != 1)
		return (EINVAL);

	name = (int *)arg1;

	sbuf_new_for_sysctl(&sb, NULL, FILEDESC_SBUF_SIZE, req);
	sbuf_clear_flags(&sb, SBUF_INCLUDENUL);
	error = pget((pid_t)name[0], PGET_CANDEBUG | PGET_NOTWEXIT, &p);
	if (error != 0) {
		sbuf_delete(&sb);
		return (error);
	}
	maxlen = req->oldptr != NULL ? req->oldlen : -1;
	error = kern_proc_filedesc_out(p, &sb, maxlen,
	    KERN_FILEDESC_PACK_KINFO);
	error2 = sbuf_finish(&sb);
	sbuf_delete(&sb);
	return (error != 0 ? error : error2);
}


int
vntype_to_kinfo(int vtype)
{
	struct {
		int	vtype;
		int	kf_vtype;
	} vtypes_table[] = {
		{ VBAD, KF_VTYPE_VBAD },
		{ VBLK, KF_VTYPE_VBLK },
		{ VCHR, KF_VTYPE_VCHR },
		{ VDIR, KF_VTYPE_VDIR },
		{ VFIFO, KF_VTYPE_VFIFO },
		{ VLNK, KF_VTYPE_VLNK },
		{ VNON, KF_VTYPE_VNON },
		{ VREG, KF_VTYPE_VREG },
		{ VSOCK, KF_VTYPE_VSOCK }
	};
	unsigned int i;

	/*
	 * Perform vtype translation.
	 */
	for (i = 0; i < nitems(vtypes_table); i++)
		if (vtypes_table[i].vtype == vtype)
			return (vtypes_table[i].kf_vtype);

	return (KF_VTYPE_UNKNOWN);
}

static SYSCTL_NODE(_kern_proc, KERN_PROC_FILEDESC, filedesc,
    CTLFLAG_RD|CTLFLAG_MPSAFE, sysctl_kern_proc_filedesc,
    "Process filedesc entries");

/*
 * Store a process current working directory information to sbuf.
 *
 * Takes a locked proc as argument, and returns with the proc unlocked.
 */
int
kern_proc_cwd_out(struct proc *p,  struct sbuf *sb, ssize_t maxlen)
{
	struct pwddesc *pdp;
	struct pwd *pwd;
	struct export_fd_buf *efbuf;
	struct vnode *cdir;
	struct dqres_snap snap;
	int error;

	PROC_LOCK_ASSERT(p, MA_OWNED);

	pdp = pdhold(p);
	PROC_UNLOCK(p);
	if (pdp == NULL)
		return (EINVAL);

	efbuf = malloc(sizeof(*efbuf), M_TEMP, M_WAITOK);
	efbuf->fdp = NULL;
	efbuf->pdp = pdp;
	efbuf->sb = sb;
	efbuf->remainder = maxlen;
	efbuf->flags = 0;

	PWDDESC_XLOCK(pdp);
	pwd = PWDDESC_XLOCKED_LOAD_PWD(pdp);
	cdir = pwd->pwd_cdir;
	/* A served cwd (D169, D174), or a dead one's row (D200). */
	pwd_dqres_hold_locked(pdp, &snap);
	if (cdir == NULL && snap.dsn_cwd == NULL &&
	    (snap.dsn_flags & DR_CWD_DEAD) == 0)
		error = EINVAL;
	else
		error = export_pwd_dir_to_sb(cdir, snap.dsn_cwd,
		    (snap.dsn_flags & DR_CWD_DEAD) != 0, KF_FD_TYPE_CWD, efbuf);
	PWDDESC_XUNLOCK(pdp);
	dqres_snap_release(&snap);
	pddrop(pdp);
	free(efbuf, M_TEMP);
	return (error);
}

/*
 * Get per-process current working directory.
 */
static int
sysctl_kern_proc_cwd(SYSCTL_HANDLER_ARGS)
{
	struct sbuf sb;
	struct proc *p;
	ssize_t maxlen;
	u_int namelen;
	int error, error2, *name;

	namelen = arg2;
	if (namelen != 1)
		return (EINVAL);

	name = (int *)arg1;

	sbuf_new_for_sysctl(&sb, NULL, sizeof(struct kinfo_file), req);
	sbuf_clear_flags(&sb, SBUF_INCLUDENUL);
	error = pget((pid_t)name[0], PGET_CANDEBUG | PGET_NOTWEXIT, &p);
	if (error != 0) {
		sbuf_delete(&sb);
		return (error);
	}
	maxlen = req->oldptr != NULL ? req->oldlen : -1;
	error = kern_proc_cwd_out(p, &sb, maxlen);
	error2 = sbuf_finish(&sb);
	sbuf_delete(&sb);
	return (error != 0 ? error : error2);
}

static SYSCTL_NODE(_kern_proc, KERN_PROC_CWD, cwd, CTLFLAG_RD|CTLFLAG_MPSAFE,
    sysctl_kern_proc_cwd, "Process current working directory");

#ifdef DDB
/*
 * For the purposes of debugging, generate a human-readable string for the
 * file type.
 */
static const char *
file_type_to_name(short type)
{

	switch (type) {
	case 0:
		return ("zero");
	case DTYPE_VNODE:
		return ("vnode");
	case DTYPE_SOCKET:
		return ("socket");
	case DTYPE_PIPE:
		return ("pipe");
	case DTYPE_FIFO:
		return ("fifo");
	case DTYPE_KQUEUE:
		return ("kqueue");
	case DTYPE_CRYPTO:
		return ("crypto");
	case DTYPE_MQUEUE:
		return ("mqueue");
	case DTYPE_SHM:
		return ("shm");
	case DTYPE_SEM:
		return ("ksem");
	case DTYPE_PTS:
		return ("pts");
	case DTYPE_DEV:
		return ("dev");
	case DTYPE_PGRPDESC:
		return ("pgrpdesc");
	case DTYPE_SESSDESC:
		return ("sessdesc");
	case DTYPE_IFNET:
		return ("ifnet");
	case DTYPE_INOTIFY:
		return ("inotify");
	case DTYPE_NTSYNC:
		return ("ntsync");
	case DTYPE_LINUXPIDFD:
		return ("pidfd");
	case DTYPE_LINUXSIGNALFD:
		return ("signalfd");
	case DTYPE_LINUXPERF:
		return ("perf");
	case DTYPE_PROCDESC:
		return ("proc");
	case DTYPE_EVENTFD:
		return ("eventfd");
	case DTYPE_TIMERFD:
		return ("timerfd");
	case DTYPE_JAILDESC:
		return ("jail");
	case DTYPE_MAC_CAPABILITY:
		return ("mac_capability");
	case DTYPE_ENVFD:
		return ("envfd");
	case DTYPE_ZFSHANDLE:
		return ("zfshandle");
	case DTYPE_AUTHISSUER:
		return ("authissuer");
	case DTYPE_LAUNCHGRANT:
		return ("launchgrant");
	case DTYPE_CHANNEL:
		return ("channel");
	case DTYPE_DQ:
		return ("dq");
	case DTYPE_RDOM:
		return ("rdom");
	case DTYPE_VNET:
		return ("vnet");
	default:
		return ("unkn");
	}
}

/*
 * For the purposes of debugging, identify a process (if any, perhaps one of
 * many) that references the passed file in its file descriptor array. Return
 * NULL if none.
 */
static struct proc *
file_to_first_proc(struct file *fp)
{
	struct filedesc *fdp;
	struct proc *p;
	int n;

	FOREACH_PROC_IN_SYSTEM(p) {
		if (p->p_state == PRS_NEW)
			continue;
		fdp = p->p_fd;
		if (fdp == NULL)
			continue;
		for (n = 0; n < fdp->fd_nfiles; n++) {
			if (fp == fdp->fd_ofiles[n].fde_file)
				return (p);
		}
	}
	return (NULL);
}

static void
db_print_file(struct file *fp, int header)
{
#define XPTRWIDTH ((int)howmany(sizeof(void *) * NBBY, 4))
	struct proc *p;

	if (header)
		db_printf("%*s %14s %*s %8s %4s %5s %6s %*s %5s %s\n",
		    XPTRWIDTH, "File", "Type", XPTRWIDTH, "Data", "Flag",
		    "GCFl", "Count", "MCount", XPTRWIDTH, "Vnode", "FPID",
		    "FCmd");
	p = file_to_first_proc(fp);
	db_printf("%*p %14s %*p %08x %04x %5d %6d %*p %5d %s\n", XPTRWIDTH,
	    fp, file_type_to_name(fp->f_type), XPTRWIDTH, fp->f_data,
	    fp->f_flag, 0, refcount_load(&fp->f_count), 0, XPTRWIDTH, fp->f_vnode,
	    p != NULL ? p->p_pid : -1, p != NULL ? p->p_comm : "-");

#undef XPTRWIDTH
}

DB_SHOW_COMMAND(file, db_show_file)
{
	struct file *fp;

	if (!have_addr) {
		db_printf("usage: show file <addr>\n");
		return;
	}
	fp = (struct file *)addr;
	db_print_file(fp, 1);
}

DB_SHOW_COMMAND_FLAGS(files, db_show_files, DB_CMD_MEMSAFE)
{
	struct filedesc *fdp;
	struct file *fp;
	struct proc *p;
	int header;
	int n;

	header = 1;
	FOREACH_PROC_IN_SYSTEM(p) {
		if (p->p_state == PRS_NEW)
			continue;
		if ((fdp = p->p_fd) == NULL)
			continue;
		for (n = 0; n < fdp->fd_nfiles; ++n) {
			if ((fp = fdp->fd_ofiles[n].fde_file) == NULL)
				continue;
			db_print_file(fp, header);
			header = 0;
		}
	}
}
#endif

SYSCTL_INT(_kern, KERN_MAXFILESPERPROC, maxfilesperproc,
    CTLFLAG_RWTUN | CTLFLAG_NOFETCH,
    &maxfilesperproc, 0, "Maximum files allowed open per process");

SYSCTL_INT(_kern, KERN_MAXFILES, maxfiles, CTLFLAG_RWTUN | CTLFLAG_NOFETCH,
    &maxfiles, 0, "Maximum number of files");

SYSCTL_INT(_kern, OID_AUTO, openfiles, CTLFLAG_RD,
    &openfiles, 0, "System-wide number of open files");

/* ARGSUSED*/
static void
filelistinit(void *dummy)
{

	file_zone = uma_zcreate("Files", sizeof(struct file), NULL, NULL,
	    NULL, NULL, UMA_ALIGN_PTR, UMA_ZONE_NOFREE);
	filedesc0_zone = uma_zcreate("filedesc0", sizeof(struct filedesc0),
	    NULL, NULL, NULL, NULL, UMA_ALIGN_PTR, 0);
	pwd_zone = uma_zcreate("PWD", sizeof(struct pwd), NULL, NULL,
	    NULL, NULL, UMA_ALIGN_PTR, UMA_ZONE_SMR);
	/*
	 * XXXMJG this is a temporary hack due to boot ordering issues against
	 * the vnode zone.
	 */
	vfs_smr = uma_zone_get_smr(pwd_zone);
	mtx_init(&sigio_lock, "sigio lock", NULL, MTX_DEF);
}
SYSINIT(select, SI_SUB_LOCK, SI_ORDER_FIRST, filelistinit, NULL);

/*-------------------------------------------------------------------*/

static int
badfo_readwrite(struct file *fp, struct uio *uio, struct ucred *active_cred,
    int flags, struct thread *td)
{

	return (EBADF);
}

static int
badfo_truncate(struct file *fp, off_t length, struct ucred *active_cred,
    struct thread *td)
{

	return (EINVAL);
}

static int
badfo_ioctl(struct file *fp, u_long com, void *data, struct ucred *active_cred,
    struct thread *td)
{

	return (EBADF);
}

static int
badfo_poll(struct file *fp, int events, struct ucred *active_cred,
    struct thread *td)
{

	return (0);
}

static int
badfo_kqfilter(struct file *fp, struct knote *kn)
{

	return (EBADF);
}

static int
badfo_stat(struct file *fp, struct stat *sb, struct ucred *active_cred)
{

	return (EBADF);
}

static int
badfo_close(struct file *fp, struct thread *td)
{

	return (0);
}

static int
badfo_chmod(struct file *fp, mode_t mode, struct ucred *active_cred,
    struct thread *td)
{

	return (EBADF);
}

static int
badfo_chown(struct file *fp, uid_t uid, gid_t gid, struct ucred *active_cred,
    struct thread *td)
{

	return (EBADF);
}

static int
badfo_sendfile(struct file *fp, int sockfd, struct uio *hdr_uio,
    struct uio *trl_uio, off_t offset, size_t nbytes, off_t *sent, int flags,
    struct thread *td)
{

	return (EBADF);
}

static int
badfo_fill_kinfo(struct file *fp, struct kinfo_file *kif, struct filedesc *fdp)
{

	return (0);
}

const struct fileops badfileops = {
	.fo_read = badfo_readwrite,
	.fo_write = badfo_readwrite,
	.fo_truncate = badfo_truncate,
	.fo_ioctl = badfo_ioctl,
	.fo_poll = badfo_poll,
	.fo_kqfilter = badfo_kqfilter,
	.fo_stat = badfo_stat,
	.fo_close = badfo_close,
	.fo_chmod = badfo_chmod,
	.fo_chown = badfo_chown,
	.fo_sendfile = badfo_sendfile,
	.fo_fill_kinfo = badfo_fill_kinfo,
};

static int
path_poll(struct file *fp, int events, struct ucred *active_cred,
    struct thread *td)
{
	return (POLLNVAL);
}

static int
path_close(struct file *fp, struct thread *td)
{
	MPASS(fp->f_type == DTYPE_VNODE);
	fp->f_ops = &badfileops;
	vrele(fp->f_vnode);
	return (0);
}

static fo_advlock_t path_advlock;

const struct fileops path_fileops = {
	.fo_read = badfo_readwrite,
	.fo_write = badfo_readwrite,
	.fo_truncate = badfo_truncate,
	.fo_ioctl = badfo_ioctl,
	.fo_poll = path_poll,
	.fo_kqfilter = vn_kqfilter_opath,
	.fo_stat = vn_statfile,
	.fo_close = path_close,
	.fo_chmod = badfo_chmod,
	.fo_chown = badfo_chown,
	.fo_sendfile = badfo_sendfile,
	.fo_fill_kinfo = vn_fill_kinfo,
	.fo_cmp = vn_cmp,
	.fo_pathconf = vn_pathconf,
	.fo_statfs = vn_statfs,
	.fo_fsync = vn_fsync,
	.fo_setattr = vn_setattr,
	.fo_acl = vn_acl,
	.fo_extattr = vn_extattr,
	.fo_fcntl = vn_fcntl,
	.fo_advlock = path_advlock,
	.fo_flags = DFLAG_PASSABLE,	/* neither FLOCK nor RECLOCK */
};

int
invfo_rdwr(struct file *fp, struct uio *uio, struct ucred *active_cred,
    int flags, struct thread *td)
{

	SDT_PROBE3(fd, , , invfo, "rdwr", fp, EOPNOTSUPP);
	return (EOPNOTSUPP);
}

int
invfo_truncate(struct file *fp, off_t length, struct ucred *active_cred,
    struct thread *td)
{

	SDT_PROBE3(fd, , , invfo, "truncate", fp, EINVAL);
	return (EINVAL);
}

int
invfo_ioctl(struct file *fp, u_long com, void *data,
    struct ucred *active_cred, struct thread *td)
{

	SDT_PROBE3(fd, , , invfo, "ioctl", fp, ENOTTY);
	return (ENOTTY);
}

int
invfo_poll(struct file *fp, int events, struct ucred *active_cred,
    struct thread *td)
{

	return (poll_no_poll(events));
}

int
invfo_kqfilter(struct file *fp, struct knote *kn)
{

	SDT_PROBE3(fd, , , invfo, "kqfilter", fp, EINVAL);
	return (EINVAL);
}

int
invfo_chmod(struct file *fp, mode_t mode, struct ucred *active_cred,
    struct thread *td)
{

	SDT_PROBE3(fd, , , invfo, "chmod", fp, EINVAL);
	return (EINVAL);
}

int
invfo_chown(struct file *fp, uid_t uid, gid_t gid, struct ucred *active_cred,
    struct thread *td)
{

	SDT_PROBE3(fd, , , invfo, "chown", fp, EINVAL);
	return (EINVAL);
}

int
invfo_pathconf(struct file *fp, int name, long *valuep, struct thread *td)
{

	SDT_PROBE3(fd, , , invfo, "pathconf", fp, EOPNOTSUPP);
	return (EOPNOTSUPP);
}

/* What getvnode_path() returned for a descriptor with no vnode. */
int
invfo_statfs(struct file *fp, struct statfs *buf, struct thread *td)
{

	SDT_PROBE3(fd, , , invfo, "statfs", fp, EINVAL);
	return (EINVAL);
}

/* What getvnode() returned for a descriptor with no vnode. */
int
invfo_fsync(struct file *fp, int mode, struct thread *td)
{

	SDT_PROBE3(fd, , , invfo, "fsync", fp, EINVAL);
	return (EINVAL);
}

/*
 * The attributes that have direct operations, size, mode and owner,
 * applied through the descriptor's table in that order: the table's own
 * answers stand (badfo_* for an O_PATH descriptor, a type's EINVAL, the
 * vnode bodies' audit records).  For mode and owner the vnode's MAC check
 * comes ahead of the table, as in fchmod(2) and fchown(2); fo_truncate
 * makes its own.  Every fo_setattr body starts here; the rest of the vattr
 * is the body's own.
 */
int
file_setattr_direct(struct file *fp, struct vattr *vap,
    struct ucred *active_cred, struct thread *td)
{
#ifdef MAC
	struct vnode *vp;
#endif
	int error;

	if (vap->va_size != VNOVAL) {
		error = fo_truncate(fp, vap->va_size, active_cred, td);
		if (error != 0)
			return (error);
	}
#ifdef MAC
	vp = fp->f_vnode;
#endif
	if (vap->va_mode != (mode_t)VNOVAL) {
#ifdef MAC
		if (vp != NULL) {
			vn_lock(vp, LK_SHARED | LK_RETRY);
			error = mac_vnode_check_setmode(active_cred, vp,
			    vap->va_mode & ALLPERMS);
			VOP_UNLOCK(vp);
			if (error != 0)
				return (error);
		}
#endif
		error = fo_chmod(fp, vap->va_mode, active_cred, td);
		if (error != 0)
			return (error);
	}
	if (vap->va_uid != VNOVAL || vap->va_gid != VNOVAL) {
#ifdef MAC
		if (vp != NULL) {
			vn_lock(vp, LK_SHARED | LK_RETRY);
			error = mac_vnode_check_setowner(active_cred, vp,
			    vap->va_uid, vap->va_gid);
			VOP_UNLOCK(vp);
			if (error != 0)
				return (error);
		}
#endif
		return (fo_chown(fp, vap->va_uid, vap->va_gid, active_cred,
		    td));
	}
	return (0);
}

/*
 * A table without the member still takes the whole vattr: size, mode and
 * owner go to their direct operations; times and flags have no taker on
 * such a descriptor and get what getvnode() returned.
 */
int
invfo_setattr(struct file *fp, struct vattr *vap, struct ucred *active_cred,
    struct thread *td)
{
	int error;

	error = file_setattr_direct(fp, vap, active_cred, td);
	if (error != 0)
		return (error);
	if (vap->va_atime.tv_sec == VNOVAL && vap->va_mtime.tv_sec == VNOVAL &&
	    vap->va_birthtime.tv_sec == VNOVAL && vap->va_flags == VNOVAL)
		return (0);
	SDT_PROBE3(fd, , , invfo, "setattr", fp, EINVAL);
	return (EINVAL);
}

/* posix_fadvise(2) on something that is not a file: no device to advise. */
int
invfo_fadvise(struct file *fp, off_t offset, off_t len, int advice,
    struct thread *td)
{

	SDT_PROBE3(fd, , , invfo, "fadvise", fp, ENODEV);
	return (ENODEV);
}

/* What getvnode() returned for a descriptor with no vnode. */
int
invfo_readdir(struct file *fp, struct uio *uio, off_t *basep,
    struct thread *td)
{

	SDT_PROBE3(fd, , , invfo, "readdir", fp, EINVAL);
	return (EINVAL);
}

int
invfo_copy_file_range(struct file *infp, off_t *inoffp, struct file *outfp,
    off_t *outoffp, size_t *lenp, unsigned int flags, struct thread *td)
{

	SDT_PROBE3(fd, , , invfo, "copy_file_range", infp, EINVAL);
	return (EINVAL);
}

/* What getvnode_path() returned for a descriptor with no vnode. */
int
invfo_acl(struct file *fp, int op, int type, struct acl *aclp,
    struct thread *td)
{

	SDT_PROBE3(fd, , , invfo, "acl", fp, EINVAL);
	return (EINVAL);
}

int
invfo_extattr(struct file *fp, int op, int attrnamespace,
    const char *attrname, void *data, size_t nbytes, struct uio *auio,
    struct thread *td)
{

	SDT_PROBE3(fd, , , invfo, "extattr", fp, EINVAL);
	return (EINVAL);
}

/* What the f_type tests in kern_fcntl() gave a descriptor with no vnode. */
int
invfo_fcntl(struct file *fp, int cmd, intptr_t arg, struct thread *td)
{

	SDT_PROBE3(fd, , , invfo, "fcntl", fp, EBADF);
	return (EBADF);
}

/*
 * What the type tests gave a descriptor that takes no locks.  flock(2)
 * never reaches here (it refuses a table without DFLAG_FLOCK with
 * EOPNOTSUPP first); the record locks and the close-time unlock get EBADF.
 */
int
invfo_advlock(struct file *fp, void *id, int op, struct flock *fl, int flags,
    struct thread *td)
{

	SDT_PROBE3(fd, , , invfo, "advlock", fp, EBADF);
	return (EBADF);
}

/*
 * An O_PATH descriptor takes no locks, but closing one is a close of the
 * file, which releases the process's POSIX locks on it as any close does.
 */
static int
path_advlock(struct file *fp, void *id, int op, struct flock *fl, int flags,
    struct thread *td)
{

	if (op == F_UNLCK && (flags & F_POSIX) != 0)
		return (vn_advlock(fp, id, op, fl, flags, td));
	return (invfo_advlock(fp, id, op, fl, flags, td));
}

int
invfo_sendfile(struct file *fp, int sockfd, struct uio *hdr_uio,
    struct uio *trl_uio, off_t offset, size_t nbytes, off_t *sent, int flags,
    struct thread *td)
{

	SDT_PROBE3(fd, , , invfo, "sendfile", fp, EINVAL);
	return (EINVAL);
}

/*-------------------------------------------------------------------*/

/*
 * File Descriptor pseudo-device driver (/dev/fd/).
 *
 * Opening minor device N dup()s the file (if any) connected to file
 * descriptor N belonging to the calling process.  Note that this driver
 * consists of only the ``open()'' routine, because all subsequent
 * references to this file will be direct to the other driver.
 *
 * XXX: we could give this one a cloning event handler if necessary.
 */

/* ARGSUSED */
static int
fdopen(struct cdev *dev, int mode, int type, struct thread *td)
{

	/*
	 * XXX Kludge: set curthread->td_dupfd to contain the value of the
	 * the file descriptor being sought for duplication. The error
	 * return ensures that the vnode for this device will be released
	 * by vn_open. Open will detect this special error and take the
	 * actions in dupfdopen below. Other callers of vn_open or VOP_OPEN
	 * will simply report the error.
	 */
	td->td_dupfd = dev2unit(dev);
	return (ENODEV);
}

static struct cdevsw fildesc_cdevsw = {
	.d_version =	D_VERSION,
	.d_open =	fdopen,
	.d_name =	"FD",
};

static void
fildesc_drvinit(void *unused)
{
	struct cdev *dev;

	dev = make_dev_credf(MAKEDEV_ETERNAL, &fildesc_cdevsw, 0, NULL,
	    UID_ROOT, GID_WHEEL, 0666, "fd/0");
	make_dev_alias(dev, "stdin");
	dev = make_dev_credf(MAKEDEV_ETERNAL, &fildesc_cdevsw, 1, NULL,
	    UID_ROOT, GID_WHEEL, 0666, "fd/1");
	make_dev_alias(dev, "stdout");
	dev = make_dev_credf(MAKEDEV_ETERNAL, &fildesc_cdevsw, 2, NULL,
	    UID_ROOT, GID_WHEEL, 0666, "fd/2");
	make_dev_alias(dev, "stderr");
}

SYSINIT(fildescdev, SI_SUB_DRIVERS, SI_ORDER_MIDDLE, fildesc_drvinit, NULL);
