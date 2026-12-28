/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard <kory@5bsd.org>
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */

/*
 * Linux signalfd(2)/signalfd4(2).
 *
 * A signalfd is a descriptor that dequeues signals: read(2) on it behaves
 * like sigtimedwait(2) on the descriptor's mask for the *reading* thread
 * (its own queue plus the process queue), returning one struct
 * signalfd_siginfo per signal; poll/epoll report it readable when a signal
 * in the mask is pending for the reader.  The signals are consumed from the
 * queues exactly as sigtimedwait(2) consumes them, so nothing here needs to
 * intercept normal delivery: as on Linux, the descriptor is only useful for
 * signals the reader keeps blocked.
 *
 * Wakeups: tdsendsignal() invokes the process_signal eventhandler once a
 * signal is queued, still under the process lock.  Every signalfd whose mask
 * contains the signal is woken; poll re-checks the reader's own pending set,
 * so a wakeup for another process's signal is merely spurious.  The
 * descriptor is not tied to the creating process (a forked child reading
 * the inherited descriptor sees its own signals, as on Linux).  While no
 * signalfd exists the hook returns without taking the list mutex; see
 * linux_signalfd_count.
 *
 * Replacing the mask (signalfd4() on an existing descriptor) wakes every
 * poller, knote and reader of the descriptor, and each tests the pending set
 * again against the new mask.  A blocked read therefore sleeps on the
 * descriptor, not in kern_sigtimedwait(), whose wait set is fixed when it
 * starts: it takes signals with kern_sigtake(), which never sleeps and reads
 * the mask under the process lock it takes with, and sleeps until the hook
 * or a mask replacement moves lsf_gen.  Like a Linux
 * signalfd read, it leaves the signals of the mask blocked while it waits.
 * A signal of the mask that is unblocked in the reading thread ends the
 * sleep; the read then takes it once more and returns it, so it is not
 * delivered to a handler (Linux takes it before it looks for a signal).
 * Only when that take finds nothing does the read fail with EINTR.
 */

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/capsicum.h>
#include <sys/eventhandler.h>
#include <sys/fcntl.h>
#include <sys/file.h>
#include <sys/filedesc.h>
#include <sys/filio.h>
#include <sys/kernel.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mutex.h>
#include <sys/poll.h>
#include <sys/proc.h>
#include <sys/queue.h>
#include <sys/selinfo.h>
#include <sys/signalvar.h>
#include <sys/stat.h>
#include <sys/syscallsubr.h>
#include <sys/sysproto.h>
#include <sys/uio.h>
#include <sys/user.h>

#include <machine/../linux/linux.h>
#include <machine/../linux/linux_proto.h>

#include <compat/linux/linux_dtrace.h>
#include <compat/linux/linux_file.h>
#include <compat/linux/linux_signal.h>
#include <compat/linux/linux_signalfd.h>
#include <compat/linux/linux_util.h>

LIN_SDT_PROVIDER_DECLARE(LINUX_DTRACE);
/* signalfd(2): descriptor created; signal noticed for a listener; record read. */
LIN_SDT_PROBE_DEFINE2(signalfd, linux_signalfd_common, create, "int", "int");
LIN_SDT_PROBE_DEFINE1(signalfd, linux_signalfd_signal, notify, "int");
LIN_SDT_PROBE_DEFINE1(signalfd, linux_signalfd_read, dequeued, "int");

struct linux_signalfd {
	LIST_ENTRY(linux_signalfd) lsf_link;	/* (l) */
	sigset_t	lsf_mask;		/* (m) native signal set */
	int		lsf_flags;		/* (m) LSF_NONBLOCK */
	u_int		lsf_gen;		/* (m) moved by every wakeup */
	struct mtx	lsf_mtx;
	struct selinfo	lsf_sel;		/* (m) */
};
#define	LSF_NONBLOCK	0x0001

#define	LSF_LOCK(lsf)		mtx_lock(&(lsf)->lsf_mtx)
#define	LSF_UNLOCK(lsf)		mtx_unlock(&(lsf)->lsf_mtx)

/*
 * Knote hint of a mask replacement.  The hook passes a process pointer,
 * which is never 1.
 */
#define	LSF_KN_MASK		((long)1)

static LIST_HEAD(, linux_signalfd) linux_signalfd_list =
    LIST_HEAD_INITIALIZER(linux_signalfd_list);
static struct mtx linux_signalfd_list_mtx;
static eventhandler_tag linux_signalfd_tag;

/*
 * The number of signalfds on the list.  It is changed with the list mutex
 * held and published with a release store; the process_signal hook reads
 * it without the mutex and has nothing to do while it is zero.
 *
 * The hook only wakes threads already recorded on a signalfd's selinfo or
 * knote list, and a thread can be recorded only through linux_signalfd_ops,
 * which finit() publishes after the insert has counted the signalfd.  A hook
 * that read zero therefore ran before any signalfd had a waiter, as a walk
 * that found the list empty did.
 *
 * The count does not order a waiter's own test of the pending set against
 * the sender.  Poll tests and records under the process lock.  The kqueue
 * tests do not take it; linux_signalfd_kqevent() says why they need not.
 */
static u_int linux_signalfd_count;

static fo_rdwr_t	linux_signalfd_read;
static fo_rdwr_t	linux_signalfd_write;
static fo_ioctl_t	linux_signalfd_ioctl;
static fo_poll_t	linux_signalfd_poll;
static fo_kqfilter_t	linux_signalfd_kqfilter;
static fo_stat_t	linux_signalfd_stat;
static fo_close_t	linux_signalfd_close;
static fo_fill_kinfo_t	linux_signalfd_fill_kinfo;

static const struct fileops linux_signalfd_ops = {
	.fo_read = linux_signalfd_read,
	.fo_write = linux_signalfd_write,
	.fo_truncate = invfo_truncate,
	.fo_ioctl = linux_signalfd_ioctl,
	.fo_poll = linux_signalfd_poll,
	.fo_kqfilter = linux_signalfd_kqfilter,
	.fo_stat = linux_signalfd_stat,
	.fo_close = linux_signalfd_close,
	.fo_chmod = invfo_chmod,
	.fo_chown = invfo_chown,
	.fo_sendfile = invfo_sendfile,
	.fo_fill_kinfo = linux_signalfd_fill_kinfo,
	.fo_cmp = file_kcmp_generic,
	.fo_flags = DFLAG_PASSABLE,
};

/* Is a signal from the mask pending for this thread (or its process)? */
static bool
linux_signalfd_pending(struct thread *td, const sigset_t *mask)
{
	struct proc *p;
	sigset_t set;

	p = td->td_proc;
	PROC_LOCK_ASSERT(p, MA_OWNED);
	set = td->td_sigqueue.sq_signals;
	SIGSETOR(set, p->p_sigqueue.sq_signals);
	SIGSETAND(set, *mask);
	return (!SIGISEMPTY(set));
}

/*
 * tdsendsignal() hook: wake every signalfd interested in this signal.
 * Pollers re-check their own pending set, but an EPOLLET (EV_CLEAR) knote is
 * re-armed by any activation.  Pass the target process so that only knotes
 * registered from that process fire, as Linux wakes only the target's
 * signalfd wait queue.  This runs for every signal sent to any process while
 * the module is loaded, so it leaves at once when no signalfd exists.
 */
static void
linux_signalfd_signal(void *arg __unused, struct proc *p, int sig)
{
	struct linux_signalfd *lsf;

	if (atomic_load_acq_int(&linux_signalfd_count) == 0)
		return;
	mtx_lock(&linux_signalfd_list_mtx);
	LIST_FOREACH(lsf, &linux_signalfd_list, lsf_link) {
		LSF_LOCK(lsf);
		if (SIGISMEMBER(lsf->lsf_mask, sig)) {
			lsf->lsf_gen++;
			wakeup(&lsf->lsf_gen);
			selwakeuppri(&lsf->lsf_sel, PSOCK);
			KNOTE_LOCKED(&lsf->lsf_sel.si_note,
			    (long)(uintptr_t)p);
			LIN_SDT_PROBE1(signalfd, linux_signalfd_signal, notify, sig);
		}
		LSF_UNLOCK(lsf);
	}
	mtx_unlock(&linux_signalfd_list_mtx);
}

/* Fill the 128-byte Linux record from a dequeued signal. */
static void
linux_signalfd_fill(const ksiginfo_t *ksi, struct l_signalfd_siginfo *ssi)
{
	l_siginfo_t lsi;
	int sig;

	bzero(ssi, sizeof(*ssi));
	bzero(&lsi, sizeof(lsi));
	sig = bsd_to_linux_signal(ksi->ksi_signo);
	siginfo_to_lsiginfo(&ksi->ksi_info, &lsi, sig);
	ssi->ssi_signo = lsi.lsi_signo;
	ssi->ssi_errno = lsi.lsi_errno;
	ssi->ssi_code = lsi.lsi_code;
	switch (sig) {
	case LINUX_SIGCHLD:
		ssi->ssi_pid = lsi.lsi_pid;
		ssi->ssi_uid = lsi.lsi_uid;
		ssi->ssi_status = lsi.lsi_status;
		ssi->ssi_utime = lsi.lsi_utime;
		ssi->ssi_stime = lsi.lsi_stime;
		break;
	case LINUX_SIGILL:
	case LINUX_SIGFPE:
	case LINUX_SIGSEGV:
	case LINUX_SIGBUS:
		ssi->ssi_addr = lsi.lsi_addr;
		break;
	case LINUX_SIGPOLL:
		ssi->ssi_band = lsi.lsi_band;
		ssi->ssi_fd = lsi.lsi_fd;
		break;
	default:
		ssi->ssi_pid = lsi.lsi_pid;
		ssi->ssi_uid = lsi.lsi_uid;
		if (lsi.lsi_code == LINUX_SI_TIMER) {
			ssi->ssi_tid = lsi.lsi_tid;
			ssi->ssi_overrun = lsi.lsi_overrun;
		}
		ssi->ssi_int = lsi.lsi_int;
		ssi->ssi_ptr = lsi.lsi_ptr;
		break;
	}
	if (lsi.lsi_code == LINUX_SI_QUEUE || lsi.lsi_code == LINUX_SI_TIMER ||
	    lsi.lsi_code == LINUX_SI_MESGQ || lsi.lsi_code == LINUX_SI_ASYNCIO) {
		ssi->ssi_int = lsi.lsi_int;
		ssi->ssi_ptr = lsi.lsi_ptr;
	}
}

/* A read's take: the mask and lsf_gen, read under the process lock. */
struct linux_signalfd_take {
	struct linux_signalfd	*lt_lsf;
	u_int			lt_gen;
};

/* kern_sigtake() wait set; lock order: process lock, then lsf_mtx. */
static void
linux_signalfd_take_mask(void *arg, sigset_t *set)
{
	struct linux_signalfd_take *lt = arg;

	LSF_LOCK(lt->lt_lsf);
	*set = lt->lt_lsf->lsf_mask;
	lt->lt_gen = lt->lt_lsf->lsf_gen;
	LSF_UNLOCK(lt->lt_lsf);
}

static int
linux_signalfd_read(struct file *fp, struct uio *uio, struct ucred *cred,
    int flags, struct thread *td)
{
	struct linux_signalfd *lsf;
	struct linux_signalfd_take lt;
	struct l_signalfd_siginfo ssi;
	ksiginfo_t ksi;
	int error, intr, n;
	bool nonblock;

	lsf = fp->f_data;
	if (uio->uio_resid < (ssize_t)sizeof(ssi))
		return (EINVAL);
	LSF_LOCK(lsf);
	nonblock = (lsf->lsf_flags & LSF_NONBLOCK) != 0 ||
	    (fp->f_flag & FNONBLOCK) != 0;
	LSF_UNLOCK(lsf);
	lt.lt_lsf = lsf;
	n = 0;
	intr = 0;
	error = 0;
	while (uio->uio_resid >= (ssize_t)sizeof(ssi)) {
		/*
		 * Take without sleeping, the mask read under the process lock
		 * that the take holds (kern_sigtake()): a replacement either
		 * precedes the take or moves lsf_gen after it, so a signal
		 * sent after a replacement is never taken with the old mask.
		 * Linux's signalfd_dequeue() reads ctx->sigmask under siglock
		 * in the same way.  A zero-timeout kern_sigtimedwait() always
		 * sleeps once, with an expired absolute deadline, until the
		 * callout runs: waiting with the old mask.
		 */
		ksiginfo_init(&ksi);
		error = kern_sigtake(td, linux_signalfd_take_mask, &lt, &ksi);
		/*
		 * The first record blocks unless the descriptor is
		 * non-blocking; further records are taken only if already
		 * pending, as Linux does.  A signal queued after the take
		 * looked moves lsf_gen once it is queued (the hook), and so
		 * does a mask replacement, both under lsf_mtx: sleep only if
		 * neither happened since the take read the mask.
		 */
		if (error == EAGAIN && n == 0 && !nonblock && intr == 0) {
			LSF_LOCK(lsf);
			if (lsf->lsf_gen == lt.lt_gen)
				error = msleep(&lsf->lsf_gen, &lsf->lsf_mtx,
				    PSOCK | PCATCH, "lsfread", 0);
			else
				error = 0;
			LSF_UNLOCK(lsf);
			if (error == 0)
				continue;
			/*
			 * A signal ended the sleep.  If it is one of the mask,
			 * unblocked in this thread, it is still pending: take
			 * it once more before reporting the interruption, as
			 * Linux takes a signal of the mask before it looks for
			 * one (and kern_sigtimedwait() did, waiting for it).
			 */
			if (error == EINTR || error == ERESTART) {
				intr = error;
				continue;
			}
		}
		if (error == EAGAIN && intr != 0 && n == 0)
			error = intr;
		if (error != 0) {
			if (error == EAGAIN && n > 0)
				error = 0;
			else if (error == ERESTART)
				error = EINTR;
			break;
		}
		linux_signalfd_fill(&ksi, &ssi);
		LIN_SDT_PROBE1(signalfd, linux_signalfd_read, dequeued,
		    ksi.ksi_signo);
		error = uiomove(&ssi, sizeof(ssi), uio);
		if (error != 0)
			break;
		n++;
	}
	if (n > 0)
		return (0);
	return (error);
}

static int
linux_signalfd_write(struct file *fp, struct uio *uio, struct ucred *cred,
    int flags, struct thread *td)
{

	return (EINVAL);
}

static int
linux_signalfd_ioctl(struct file *fp, u_long cmd, void *data,
    struct ucred *active_cred, struct thread *td)
{
	struct linux_signalfd *lsf;

	lsf = fp->f_data;
	switch (cmd) {
	case FIONBIO:
		LSF_LOCK(lsf);
		if (*(int *)data != 0)
			lsf->lsf_flags |= LSF_NONBLOCK;
		else
			lsf->lsf_flags &= ~LSF_NONBLOCK;
		LSF_UNLOCK(lsf);
		return (0);
	case FIOASYNC:
		return (0);
	default:
		return (ENOTTY);
	}
}

static int
linux_signalfd_poll(struct file *fp, int events, struct ucred *active_cred,
    struct thread *td)
{
	struct linux_signalfd *lsf;
	struct proc *p;
	sigset_t mask;
	int revents;

	lsf = fp->f_data;
	p = td->td_proc;
	revents = 0;
	LSF_LOCK(lsf);
	mask = lsf->lsf_mask;
	LSF_UNLOCK(lsf);
	/*
	 * Test and record under one hold of the process lock.  A sender holds
	 * it across the queueing of the signal and the process_signal hook, so
	 * either the test sees the signal or the hook sees the record.
	 */
	PROC_LOCK(p);
	if (linux_signalfd_pending(td, &mask))
		revents = events & (POLLIN | POLLRDNORM);
	if (revents == 0) {
		LSF_LOCK(lsf);
		selrecord(td, &lsf->lsf_sel);
		LSF_UNLOCK(lsf);
	}
	PROC_UNLOCK(p);
	return (revents);
}

static void
linux_signalfd_kqdetach(struct knote *kn)
{
	struct linux_signalfd *lsf;

	lsf = kn->kn_fp->f_data;
	knlist_remove(&lsf->lsf_sel.si_note, kn, 0);
}

/*
 * The knote is evaluated for the thread registering or polling the kqueue;
 * pending signals are looked up for the current thread, which is what a
 * Linux epoll on a signalfd reports too (the poller's own signals).
 */
static int
linux_signalfd_kqevent(struct knote *kn, long hint)
{
	struct linux_signalfd *lsf;
	struct thread *td;
	struct proc *p;
	sigset_t set;

	lsf = kn->kn_fp->f_data;
	mtx_assert(&lsf->lsf_mtx, MA_OWNED);
	/*
	 * From the process_signal hook the signal is already queued: report
	 * ready.  The hint is the target process; a signal for any other
	 * process must not activate this knote, or EPOLLET would report an
	 * already-seen record again.
	 */
	/*
	 * A mask replacement: activate, and let kqueue_scan() decide.  It
	 * evaluates every knote that is not EV_ONESHOT (a Linux epoll makes
	 * none) again with hint 0, in the waiting thread: against that
	 * thread's pending set and the new mask, below.
	 */
	if (hint == LSF_KN_MASK) {
		kn->kn_data = 0;
		return (1);
	}
	if (hint != 0) {
		if (kn->kn_hook != NULL &&
		    (void *)(uintptr_t)hint != kn->kn_hook)
			return (0);
		kn->kn_data = 0;
		return (1);
	}
	td = curthread;
	p = td->td_proc;
	/*
	 * Registration and kqueue_scan() come here with the signalfd mutex
	 * held.  It is taken after the process lock, so read the pending
	 * bitmasks without that lock.  The hook takes this mutex after the
	 * signal's bit is set: if it already ran, the bit is seen here, and
	 * if it has yet to run, it will activate the knote.
	 */
	set = td->td_sigqueue.sq_signals;
	SIGSETOR(set, p->p_sigqueue.sq_signals);
	SIGSETAND(set, lsf->lsf_mask);
	kn->kn_data = 0;
	return (!SIGISEMPTY(set));
}

/* A knote copied into a forked child's kqueue follows the child. */
static int
linux_signalfd_kqcopy(struct knote *kn, struct proc *p1)
{

	kn->kn_hook = p1;
	return (0);
}

static const struct filterops linux_signalfd_rfiltops = {
	.f_isfd = 1,
	.f_detach = linux_signalfd_kqdetach,
	.f_event = linux_signalfd_kqevent,
	.f_copy = linux_signalfd_kqcopy,
};

static int
linux_signalfd_kqfilter(struct file *fp, struct knote *kn)
{
	struct linux_signalfd *lsf;

	lsf = fp->f_data;
	switch (kn->kn_filter) {
	case EVFILT_READ:
		kn->kn_fop = &linux_signalfd_rfiltops;
		/*
		 * As with Linux epoll_ctl(), notification follows the process
		 * that registered the descriptor.  Only compared, never
		 * dereferenced, so a stale pointer costs a spurious wakeup.
		 */
		kn->kn_hook = curproc;
		knlist_add(&lsf->lsf_sel.si_note, kn, 0);
		return (0);
	default:
		return (EINVAL);
	}
}

static int
linux_signalfd_stat(struct file *fp, struct stat *sb,
    struct ucred *active_cred)
{

	/* Linux reports an anonymous inode. */
	bzero(sb, sizeof(*sb));
	sb->st_mode = S_IFREG | S_IRUSR | S_IWUSR;
	sb->st_nlink = 1;
	return (0);
}

static int
linux_signalfd_close(struct file *fp, struct thread *td)
{
	struct linux_signalfd *lsf;

	lsf = fp->f_data;
	fp->f_ops = &badfileops;
	fp->f_data = NULL;
	mtx_lock(&linux_signalfd_list_mtx);
	LIST_REMOVE(lsf, lsf_link);
	atomic_store_rel_int(&linux_signalfd_count, linux_signalfd_count - 1);
	mtx_unlock(&linux_signalfd_list_mtx);
	seldrain(&lsf->lsf_sel);
	knlist_destroy(&lsf->lsf_sel.si_note);
	mtx_destroy(&lsf->lsf_mtx);
	free(lsf, M_LINUX);
	return (0);
}

static int
linux_signalfd_fill_kinfo(struct file *fp, struct kinfo_file *kif,
    struct filedesc *fdp)
{

	struct linux_signalfd *lsf = fp->f_data;

	LSF_LOCK(lsf);
	kif->kf_un.kf_signalfd.kf_signalfd_mask = lsf->lsf_mask;
	LSF_UNLOCK(lsf);
	kif->kf_type = KF_TYPE_LINUXSIGNALFD;
	return (0);
}

/*
 * signalfd4(fd, mask, sizemask, flags): create (fd == -1) or replace the
 * mask of an existing signalfd.  SIGKILL and SIGSTOP are silently dropped
 * from the mask, as on Linux.
 */
static int
linux_signalfd_common(struct thread *td, int fd, l_sigset_t *umask,
    l_size_t sizemask, int flags)
{
	struct linux_signalfd *lsf;
	struct file *fp;
	sigset_t mask;
	int error, fflags, newfd;

	if (sizemask != sizeof(l_sigset_t))
		return (EINVAL);
	if ((flags & ~(LINUX_SFD_CLOEXEC | LINUX_SFD_NONBLOCK)) != 0)
		return (EINVAL);
	if (umask == NULL)
		return (EFAULT);
	error = linux_copyin_sigset(td, umask, sizemask, &mask, NULL);
	if (error != 0)
		return (error);
	SIGDELSET(mask, SIGKILL);
	SIGDELSET(mask, SIGSTOP);

	if (fd != -1) {
		error = fget(td, fd, &cap_no_rights, &fp);
		if (error != 0)
			return (error);
		if (fp->f_ops != &linux_signalfd_ops) {
			fdrop(fp, td);
			return (EINVAL);
		}
		lsf = fp->f_data;
		LSF_LOCK(lsf);
		lsf->lsf_mask = mask;
		/*
		 * A signal already pending may be in the new mask.  Wake the
		 * descriptor's readers, pollers and knotes to test again.
		 */
		lsf->lsf_gen++;
		wakeup(&lsf->lsf_gen);
		selwakeuppri(&lsf->lsf_sel, PSOCK);
		KNOTE_LOCKED(&lsf->lsf_sel.si_note, LSF_KN_MASK);
		LSF_UNLOCK(lsf);
		fdrop(fp, td);
		td->td_retval[0] = fd;
		return (0);
	}

	lsf = malloc(sizeof(*lsf), M_LINUX, M_WAITOK | M_ZERO);
	mtx_init(&lsf->lsf_mtx, "lsignalfd", NULL, MTX_DEF);
	knlist_init_mtx(&lsf->lsf_sel.si_note, &lsf->lsf_mtx);
	lsf->lsf_mask = mask;
	if ((flags & LINUX_SFD_NONBLOCK) != 0)
		lsf->lsf_flags |= LSF_NONBLOCK;
	fflags = FREAD | FWRITE;	/* write() is EINVAL, not EBADF */
	if ((flags & LINUX_SFD_NONBLOCK) != 0)
		fflags |= FNONBLOCK;
	error = falloc(td, &fp, &newfd,
	    (flags & LINUX_SFD_CLOEXEC) != 0 ? O_CLOEXEC : 0);
	if (error != 0) {
		knlist_destroy(&lsf->lsf_sel.si_note);
		mtx_destroy(&lsf->lsf_mtx);
		free(lsf, M_LINUX);
		return (error);
	}
	mtx_lock(&linux_signalfd_list_mtx);
	LIST_INSERT_HEAD(&linux_signalfd_list, lsf, lsf_link);
	atomic_store_rel_int(&linux_signalfd_count, linux_signalfd_count + 1);
	mtx_unlock(&linux_signalfd_list_mtx);
	/*
	 * Only now can the descriptor gain a poller or a knote: the count
	 * must already include this signalfd (see linux_signalfd_count).
	 */
	finit(fp, fflags, DTYPE_LINUXSIGNALFD, lsf, &linux_signalfd_ops);
	fdrop(fp, td);
	td->td_retval[0] = newfd;
	LIN_SDT_PROBE2(signalfd, linux_signalfd_common, create, newfd, fd);
	return (0);
}

int
linux_signalfd4(struct thread *td, struct linux_signalfd4_args *args)
{

	return (linux_signalfd_common(td, args->fd, PTRIN(args->mask),
	    args->sizemask, args->flags));
}

#ifdef LINUX_LEGACY_SYSCALLS
int
linux_signalfd(struct thread *td, struct linux_signalfd_args *args)
{

	return (linux_signalfd_common(td, args->fd, PTRIN(args->mask),
	    args->sizemask, 0));
}
#endif

static void
linux_signalfd_init(void *arg __unused)
{

	mtx_init(&linux_signalfd_list_mtx, "lsignalfdlist", NULL, MTX_DEF);
	linux_signalfd_tag = EVENTHANDLER_REGISTER(process_signal,
	    linux_signalfd_signal, NULL, EVENTHANDLER_PRI_ANY);
}
SYSINIT(linux_signalfd, SI_SUB_TASKQ, SI_ORDER_ANY, linux_signalfd_init,
    NULL);

static void
linux_signalfd_uninit(void *arg __unused)
{

	EVENTHANDLER_DEREGISTER(process_signal, linux_signalfd_tag);
	mtx_destroy(&linux_signalfd_list_mtx);
}
SYSUNINIT(linux_signalfd, SI_SUB_TASKQ, SI_ORDER_ANY, linux_signalfd_uninit,
    NULL);
