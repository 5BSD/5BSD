/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2009, 2016 Robert N. M. Watson
 * All rights reserved.
 *
 * This software was developed at the University of Cambridge Computer
 * Laboratory with support from a grant from Google, Inc.
 *
 * Portions of this software were developed by BAE Systems, the University of
 * Cambridge Computer Laboratory, and Memorial University under DARPA/AFRL
 * contract FA8650-15-C-7558 ("CADETS"), as part of the DARPA Transparent
 * Computing (TC) research program.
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

/*-
 * FreeBSD process descriptor facility.
 *
 * Some processes are represented by a file descriptor, which will be used in
 * preference to signaling and pids for the purposes of process management,
 * and is, in effect, a form of capability.  When a process descriptor is
 * used with a process, it ceases to be visible to certain traditional UNIX
 * process facilities, such as waitpid(2).
 *
 * Some semantics:
 *
 * - A process has at most one procdesc object, but several process
 *   descriptor files can refer to it (pdfork(2), pdopenpid(2),
 *   pdopentoken(2) each make one).  A file may be shared by duplicated
 *   descriptors held by many processes, or be in flight between processes
 *   over a local domain socket.
 * - The release of a file without PD_DAEMON (F_PD_NOKILL), that is the
 *   close of its last reference, terminates a live process with SIGKILL,
 *   even while another file for it stays open.  The release of the last
 *   file also detaches the procdesc and reparents the process to its
 *   reaper so that there's a process to reap it when it's done exiting.
 * - If the process exits before the descriptor is closed, it will not
 *   generate SIGCHLD on termination, or be picked up by waitpid().
 * - The pdkill(2) system call may be used to deliver a signal to the process
 *   using its process descriptor.
 * - The pdself(2) system call allows a process in capability mode to create
 *   a process descriptor for itself (PDF_SELF).  When the described process
 *   itself closes a descriptor for itself, it is never killed; the last such
 *   close simply detaches the descriptor (reparenting to the reaper only if
 *   no waitpid() reference remains, as for any last close).  Any other
 *   process closing a descriptor gets normal kill-on-close semantics.
 * - The pdcmp(2) system call compares two process descriptors and reports
 *   whether they refer to the same process.
 */

#include <sys/param.h>
#include <sys/capsicum.h>
#include <sys/event.h>
#include <sys/fcntl.h>
#include <sys/file.h>
#include <sys/filedesc.h>
#include <sys/imgact.h>
#include <sys/kernel.h>
#include <sys/lock.h>
#include <sys/mutex.h>
#include <sys/poll.h>
#include <sys/proc.h>
#include <sys/procdesc.h>
#include <sys/resourcevar.h>
#include <sys/sdt.h>
#include <sys/signalvar.h>
#include <sys/stat.h>
#include <sys/syscallsubr.h>
#include <sys/sysproto.h>
#include <sys/sysctl.h>
#include <sys/systm.h>

#include <sys/ucred.h>
#include <sys/user.h>

#include <bsm/audit_token.h>
#include <security/audit/audit.h>

#include <vm/uma.h>

/* Operation boundaries; see tools/test/system-tracing/COVERAGE-THIRTEENTH. */
SDT_PROVIDER_DEFINE(procdescriptor);
SDT_PROBE_DEFINE2(procdescriptor, , , open__start,
    "pid_t", "int");
SDT_PROBE_DEFINE3(procdescriptor, , , open__done,
    "pid_t", "int", "int");
SDT_PROBE_DEFINE2(procdescriptor, , , transfer__start,
    "int", "int");
SDT_PROBE_DEFINE3(procdescriptor, , , transfer__done,
    "int", "int", "int");

SDT_PROBE_DECLARE(capsicum, , , pdfork);
SDT_PROBE_DECLARE(capsicum, , , pdclose);

FEATURE(process_descriptors, "Process Descriptors");

MALLOC_DEFINE(M_PROCDESC, "procdesc", "process descriptors");

static fo_poll_t	procdesc_poll;
static fo_kqfilter_t	procdesc_kqfilter;
static fo_stat_t	procdesc_stat;
static fo_ioctl_t	procdesc_ioctl;
static fo_close_t	procdesc_close;
static fo_fill_kinfo_t	procdesc_fill_kinfo;
static fo_cmp_t		procdesc_cmp;

static const struct fileops procdesc_ops = {
	.fo_read = invfo_rdwr,
	.fo_write = invfo_rdwr,
	.fo_truncate = invfo_truncate,
	.fo_ioctl = procdesc_ioctl,
	.fo_poll = procdesc_poll,
	.fo_kqfilter = procdesc_kqfilter,
	.fo_stat = procdesc_stat,
	.fo_close = procdesc_close,
	.fo_chmod = invfo_chmod,
	.fo_chown = invfo_chown,
	.fo_sendfile = invfo_sendfile,
	.fo_fill_kinfo = procdesc_fill_kinfo,
	.fo_cmp = procdesc_cmp,
	.fo_flags = DFLAG_PASSABLE,
};

/*
 * Function to be used by procstat(1) sysctls when returning procdesc
 * information.
 */
pid_t
procdesc_pid(struct file *fp_procdesc)
{
	struct procdesc *pd;

	KASSERT(fp_procdesc->f_type == DTYPE_PROCDESC,
	   ("procdesc_pid: !procdesc"));

	pd = fp_procdesc->f_data;
	return (pd->pd_pid);
}

/*
 * Retrieve the PID associated with a process descriptor.
 */
int
kern_pdgetpid(struct thread *td, int fd, const cap_rights_t *rightsp,
    pid_t *pidp)
{
	struct file *fp;
	int error;

	error = fget_procdesc(td, fd, rightsp, EBADF, &fp, NULL, NULL);
	if (error == 0)
		*pidp = procdesc_pid(fp);
	if (fp != NULL)
		fdrop(fp, td);
	return (error);
}

/*
 * System call to return the pid of a process given its process descriptor.
 */
int
sys_pdgetpid(struct thread *td, struct pdgetpid_args *uap)
{
	pid_t pid;
	int error;

	AUDIT_ARG_FD(uap->fd);
	error = kern_pdgetpid(td, uap->fd, &cap_pdgetpid_rights, &pid);
	if (error == 0)
		error = copyout(&pid, uap->pidp, sizeof(pid));
	return (error);
}

static struct procdesc *
procdesc_alloc(int flags)
{
	struct procdesc *pd;

	pd = malloc(sizeof(*pd), M_PROCDESC, M_WAITOK | M_ZERO);
	pd->pd_flags = 0;
	pd->pd_pid = -1;
	PROCDESC_LOCK_INIT(pd);
	knlist_init_mtx(&pd->pd_selinfo.si_note, &pd->pd_lock);

	/*
	 * Process descriptors start out with two references: one from their
	 * struct file, and the other from their struct proc.
	 */
	refcount_init(&pd->pd_refcount, 2);
	pd->pd_fpcount = 1;

	return (pd);
}

/*
 * When a new process is forked by pdfork(), a file descriptor is allocated
 * by the fork code first, then the process is forked, and then we get a
 * chance to set up the process descriptor.  Failure is not permitted at this
 * point, so procdesc_new() must succeed.
 */
void
procdesc_new(struct proc *p, int flags)
{
	struct procdesc *pd;

	pd = procdesc_alloc(flags);
	pd->pd_proc = p;
	pd->pd_pid = p->p_pid;
	MPASS(p->p_procdesc == NULL);
	p->p_procdesc = pd;

	SDT_PROBE3(capsicum, , , pdfork, curproc->p_pid, p->p_pid, flags);
}

static int
pdtofdflags(int flags)
{
	int fflags;

	fflags = 0;
	if (flags & PD_CLOEXEC)
		fflags |= O_CLOEXEC;
	return (fflags);
}

/*
 * Create a new process decriptor for the process that refers to it.
 */
int
procdesc_falloc(struct thread *td, struct file **resultfp, int *resultfd,
    int flags, struct filecaps *fcaps)
{
	int error;

	error = falloc_caps(td, resultfp, resultfd, pdtofdflags(flags), fcaps);
	if (error == 0 && (flags & PD_DAEMON) != 0)
		(*resultfp)->f_pdflags |= F_PD_NOKILL;
	return (error);
}

/*
 * Initialize a file with a process descriptor.
 */
void
procdesc_finit(struct procdesc *pdp, struct file *fp)
{

	finit(fp, FREAD | FWRITE, DTYPE_PROCDESC, pdp, &procdesc_ops);
}

static void
procdesc_destroy(struct procdesc *pd)
{
	knlist_destroy(&pd->pd_selinfo.si_note);
	PROCDESC_LOCK_DESTROY(pd);
	free(pd, M_PROCDESC);
}

static void
procdesc_free(struct procdesc *pd)
{

	/*
	 * When the last reference is released, we assert that the descriptor
	 * has been closed, but not that the process has exited, as we will
	 * detach the descriptor before the process dies if the descript is
	 * closed, as we can't wait synchronously.
	 */
	if (refcount_release(&pd->pd_refcount)) {
		KASSERT(pd->pd_proc == NULL,
		    ("procdesc_free: pd_proc != NULL"));
		KASSERT(pd->pd_fpcount == 0,
		    ("procdesc_free: not closed %p %d", pd, pd->pd_fpcount));

		if (pd->pd_pid != -1)
			proc_id_clear(PROC_ID_PID, pd->pd_pid);

		seldrain(&pd->pd_selinfo);
		procdesc_destroy(pd);
	}
}

/*
 * procdesc_exit() - notify a process descriptor that its process is exiting.
 * We use the proctree_lock to ensure that process exit either happens
 * strictly before or strictly after a concurrent call to procdesc_close().
 * Return true if the process' parent is responsible for reaping the child,
 * false otherwise.
 */
bool
procdesc_exit(struct proc *p)
{
	struct procdesc *pd;

	sx_assert(&proctree_lock, SA_XLOCKED);
	PROC_LOCK_ASSERT(p, MA_OWNED);
	MPASS((p->p_flag & P_WEXIT) != 0);

	pd = p->p_procdesc;
	if (pd == NULL)
		goto out;

	PROCDESC_LOCK(pd);
	KASSERT(pd->pd_fpcount > 0, ("%s: closed procdesc %p", __func__, pd));

	/* proctree_lock excludes fork, reap, and reaper ownership changes.
	 * Reaper descendants are abandoned only when this process is reaped;
	 * record the census now, while ownership is still meaningful. */
	pd->pd_reaper_exit = PD_REAPER_EXITED;
	if ((p->p_treeflag & P_TREE_REAPER) != 0) {
		pd->pd_reaper_exit |= PD_REAPER_OWNED;
		if (LIST_EMPTY(&p->p_reaplist))
			pd->pd_reaper_exit |= PD_REAPER_EMPTY;
	}
	pd->pd_flags |= PDF_EXITED;
	pd->pd_xexit = p->p_xexit;
	pd->pd_xsig = p->p_xsig;

	selwakeup(&pd->pd_selinfo);
	KNOTE_LOCKED(&pd->pd_selinfo.si_note, NOTE_EXIT | NOTE_PDSIGCHLD);
	PROCDESC_UNLOCK(pd);

	/* Wakeup all waiters for this procdesc' process exit. */
	wakeup(&p->p_procdesc);
out:
	return ((p->p_zombieref & PZOMBIEREF_PARENT) != 0);
}

void
procdesc_jobstate(struct proc *p)
{
	struct procdesc *pd;

	PROC_LOCK_ASSERT(p, MA_OWNED);
	pd = p->p_procdesc;
	if (pd == NULL)
		return;

	PROCDESC_LOCK(pd);
	KNOTE_LOCKED(&pd->pd_selinfo.si_note, NOTE_PDSIGCHLD);
	PROCDESC_UNLOCK(pd);
	wakeup(&p->p_procdesc);
}

void
procdesc_fork(struct proc *p, pid_t child_pid)
{
	struct procdesc *pd;

	PROC_LOCK(p);
	pd = p->p_procdesc;
	if (pd != NULL) {
		PROCDESC_LOCK(pd);
		pd->pd_last_child = child_pid;
		KNOTE_LOCKED(&pd->pd_selinfo.si_note, NOTE_FORK);
		PROCDESC_UNLOCK(pd);
	}
	PROC_UNLOCK(p);
}

void
procdesc_fill_winfo(struct procdesc *pd, bool proc_locked)
{
	struct proc *p;

	sx_assert(&proctree_lock, SA_XLOCKED);

	if ((pd->pd_flags & (PDF_EXITED | PDF_EXIT_INFO)) == PDF_EXITED) {
		pd->pd_flags |= PDF_EXIT_INFO;
		p = pd->pd_proc;
		if (!proc_locked)
			PROC_LOCK(p);
		wait_fill_siginfo(p, &pd->pd_siginfo);
		wait_fill_wrusage(p, &pd->pd_wrusage);
		if (!proc_locked)
			PROC_UNLOCK(p);
	}
}

/*
 * procdesc_knote() - deliver a kqueue event to procdesc listeners.
 * Used by exec, cap_enter, jail_attach, credential change, and chroot
 * paths to notify NOTE_EXEC, NOTE_CAPMODE, NOTE_JAILED, NOTE_SETUID,
 * and NOTE_CHROOT.  NOTE_FORK is delivered by procdesc_fork().
 *
 * Caller must hold PROC_LOCK(p); it is not dropped.  Like upstream's
 * procdesc_fork() and procdesc_jobstate(), p_procdesc is read under the
 * process lock alone, without proctree_lock.  That is sufficient because:
 *
 * - Every store to p_procdesc of a process that can be the target here is
 *   made with PROC_LOCK(p) held: procdesc_close() (last close, which clears
 *   it), pdopenpid1() (via pget()) and sys_pdself().  procdesc_new() runs
 *   while the child is still PRS_NEW and cannot be found by pfind()/pget()
 *   or run code of its own, and procdesc_reap() runs only for a zombie that
 *   proc_reap() has already unhashed, which never reaches this function.
 * - The process's reference on pd is released (procdesc_free()) by
 *   procdesc_close() inside the same PROC_LOCK section that clears
 *   p_procdesc, so a pd observed under PROC_LOCK stays allocated at least
 *   until the process lock is dropped.
 *
 * Not taking proctree_lock matters: callers hold other locks.  do_execve()
 * calls this with the image vnode locked, and sleeping on proctree_lock
 * there recorded a vnode -> proctree lock order that, together with
 * proctree -> allproc -> filedesc (sysctl_kern_file) and filedesc -> vnode
 * (knote_fdclose -> filt_vfsdetach), formed a WITNESS cycle.  Keeping the
 * process lock held also lets credential-changing callers deliver
 * NOTE_SETUID without exposing a half-finished update.
 */
void
procdesc_knote(struct proc *p, int event)
{
	struct procdesc *pd;

	PROC_LOCK_ASSERT(p, MA_OWNED);

	pd = p->p_procdesc;
	if (pd != NULL) {
		PROCDESC_LOCK(pd);
		KNOTE_LOCKED(&pd->pd_selinfo.si_note, event);
		PROCDESC_UNLOCK(pd);
	}
}

/*
 * When a process descriptor is reaped, perhaps as a result of close(), release
 * the process's reference on the process descriptor.
 */
void
procdesc_reap(struct proc *p)
{
	struct procdesc *pd;

	sx_assert(&proctree_lock, SA_XLOCKED);
	KASSERT(p->p_procdesc != NULL, ("procdesc_reap: p_procdesc == NULL"));

	pd = p->p_procdesc;
	procdesc_fill_winfo(pd, false);
	pd->pd_proc = NULL;
	p->p_procdesc = NULL;
	procdesc_free(pd);
}

static void
procdesc_close_tail(struct file *fp, struct procdesc *pd, struct proc *p,
    bool self)
{
	bool kill;

	kill = !self && (fp->f_pdflags & F_PD_NOKILL) == 0;
	if (kill)
		kern_psignal(p, SIGKILL);
	SDT_PROBE3(capsicum, , , pdclose, p->p_pid, pd->pd_flags, kill);
	PROC_UNLOCK(p);
	sx_xunlock(&proctree_lock);
}

/*
 * procdesc_close() - close of a process descriptor file.  If the process is
 * still running, terminate with SIGKILL (unless the file was opened with
 * PD_DAEMON, i.e. F_PD_NOKILL is set) and, on the last close, let its reaper
 * clean up the mess; if not, we have to clean up the zombie ourselves.
 *
 * 5BSD: if the described process itself closes a descriptor for itself
 * (pdself(2), PDF_SELF), the close never kills it; the last such close just
 * detaches the descriptor.  It is reparented to its reaper only when no
 * waitpid() reference (PZOMBIEREF_PARENT) remains, as for any last close,
 * so that its zombie can still be collected.
 */
static int
procdesc_close(struct file *fp, struct thread *td)
{
	struct procdesc *pd;
	struct proc *p;
	bool self;

	KASSERT(fp->f_type == DTYPE_PROCDESC, ("procdesc_close: !procdesc"));

	pd = fp->f_data;
	fp->f_ops = &badfileops;
	fp->f_data = NULL;

	sx_xlock(&proctree_lock);
	PROCDESC_LOCK(pd);
	MPASS(pd->pd_fpcount > 0);
	pd->pd_fpcount--;
	PROCDESC_UNLOCK(pd);
	p = pd->pd_proc;
	if (p == NULL) {
		/*
		 * This is the case where process' exit status was already
		 * collected and procdesc_reap() was already called.
		 */
		sx_xunlock(&proctree_lock);
	} else {
		PROC_LOCK(p);
		AUDIT_ARG_PROCESS(p);
		/*
		 * 5BSD: the described process is closing a descriptor for
		 * itself (pdself(2)).  Such a close never kills it; the last
		 * close just detaches (see procdesc_close_tail()).
		 *
		 * td is NULL when the last close comes from disposing
		 * an un-received process descriptor queued in a unix
		 * socket's SCM_RIGHTS (unp_discard -> closef_nothread ->
		 * fdrop(fp, NULL)) -- e.g. a signal-killed holder tearing
		 * the socket down.  That is never the described process
		 * detaching itself, so it must not be treated as a self
		 * close (dereferencing td->td_proc faulted); it gets the
		 * normal kill/reparent handling below, which uses only
		 * curthread and honours F_PD_NOKILL.
		 *
		 * A self-closing process cannot be a zombie.
		 */
		self = td != NULL && p == td->td_proc;
		if (pd->pd_fpcount == 0) /* last procdesc */ {
			/*
			 * If the process is not yet dead, we need to kill it,
			 * but we can't wait around synchronously for it to go
			 * away, as that path leads to madness (and deadlocks).
			 * First, detach the process from its descriptor so that
			 * its exit status will be reported normally.  The file
			 * still holds its own reference on pd, released below.
			 */
			pd->pd_proc = NULL;
			p->p_procdesc = NULL;
			pd->pd_pid = -1;
			procdesc_free(pd);
			if (p->p_state == PRS_ZOMBIE) {
				proc_reap(curthread, p, NULL, 0,
				    PZOMBIEREF_PROCDESC);
				goto out;
			}

			/*
			 * Not a zombie, and no more opened process
			 * descriptors. Clear PZOMBIEREF_PROCDESC
			 * since right now nobody would call
			 * proc_reap(p, PZOMBIEREF_PROCDESC).  The
			 * flag is re-added if pdopenpid() is called.
			 */
			p->p_zombieref &= ~PZOMBIEREF_PROCDESC;

			/*
			 * A reference for waitpid() or failed
			 * finstall() should not cause reaping.
			 */
			if ((fp->f_pdflags & F_PD_NOFINSTALL) == 0 &&
			    (p->p_zombieref & PZOMBIEREF_PARENT) == 0) {
				/*
				 * Next, reparent it to its reaper
				 * (usually init(8)) so that there's
				 * someone to pick up the pieces;
				 * finally, terminate with prejudice.
				 */
				p->p_sigparent = SIGCHLD;
				if ((p->p_flag & P_TRACED) == 0) {
					proc_reparent(p, p->p_reaper, true);
				} else {
					proc_clear_orphan(p);
					p->p_oppid = p->p_reaper->p_pid;
					proc_add_orphan(p, p->p_reaper);
				}
			}

			procdesc_close_tail(fp, pd, p, self);
		} else {
			procdesc_close_tail(fp, pd, p, self);
		}
	}
out:
	/*
	 * Release the file descriptor's reference on the process descriptor.
	 */
	procdesc_free(pd);
	return (0);
}

static int
procdesc_poll(struct file *fp, int events, struct ucred *active_cred,
    struct thread *td)
{
	struct procdesc *pd;
	int revents;

	revents = 0;
	pd = fp->f_data;
	PROCDESC_LOCK(pd);
	if ((atomic_load_int(&pd->pd_flags) & PDF_EXITED) != 0)
		revents |= POLLHUP;
	else
		selrecord(td, &pd->pd_selinfo);
	PROCDESC_UNLOCK(pd);
	return (revents);
}

static void
procdesc_kqops_detach(struct knote *kn)
{
	struct procdesc *pd;

	pd = kn->kn_fp->f_data;
	knlist_remove(&pd->pd_selinfo.si_note, kn, 0);
}

static int
procdesc_kqops_event(struct knote *kn, long hint)
{
	struct procdesc *pd;
	struct proc *p;
	u_int event;

	pd = kn->kn_fp->f_data;
	if (hint == 0) {
		/*
		 * Initial test after registration.  Generate notes in
		 * case the process already terminated before
		 * registration, or is stopped, or traced, with an event
		 * pending.
		 */
		p = pd->pd_proc;
		if ((atomic_load_int(&pd->pd_flags) & PDF_EXITED) != 0)
			event = NOTE_EXIT | NOTE_PDSIGCHLD;
		else if ((atomic_load_int(&p->p_flag) & (P_STOPPED_SIG |
		    P_STOPPED_TRACE)) != 0)
			event = NOTE_PDSIGCHLD;
		else
			event = 0;
	} else {
		/* Mask off extra data. */
		event = (u_int)hint & NOTE_PCTRLMASK;
	}

	/* If the user is interested in this event, record it. */
	if ((kn->kn_sfflags & event) != 0)
		kn->kn_fflags |= kn->kn_sfflags & event;

	/* Report exit status */
	if ((kn->kn_fflags & NOTE_EXIT) != 0)
		kn->kn_data = KW_EXITCODE(pd->pd_xexit, pd->pd_xsig);

	/* Process is gone, so flag the event as finished. */
	if ((event & NOTE_REAP) != 0 ||
	    ((event & NOTE_EXIT) != 0 && (kn->kn_sfflags & NOTE_REAP) == 0)) {
		kn->kn_flags |= EV_EOF | EV_ONESHOT;
		if (kn->kn_fflags == 0)
			kn->kn_flags |= EV_DROP;
		return (1);
	}

	if ((kn->kn_fflags & NOTE_FORK) != 0)
		kn->kn_data = pd->pd_last_child;

	return (kn->kn_fflags != 0);
}

static const struct filterops procdesc_kqops = {
	.f_isfd = 1,
	.f_detach = procdesc_kqops_detach,
	.f_event = procdesc_kqops_event,
	.f_copy = knote_triv_copy,
};

static int
procdesc_kqfilter(struct file *fp, struct knote *kn)
{
	struct procdesc *pd;

	pd = fp->f_data;
	switch (kn->kn_filter) {
	case EVFILT_PROCDESC:
		kn->kn_fop = &procdesc_kqops;
		kn->kn_flags |= EV_CLEAR;
		knlist_add(&pd->pd_selinfo.si_note, kn, 0);
		return (0);
	default:
		return (EINVAL);
	}
}

static int
procdesc_stat(struct file *fp, struct stat *sb, struct ucred *active_cred)
{
	struct procdesc *pd;
	struct timeval pstart, boottime;

	/*
	 * XXXRW: Perhaps we should cache some more information from the
	 * process so that we can return it reliably here even after it has
	 * died.  For example, caching its credential data.
	 */
	bzero(sb, sizeof(*sb));
	pd = fp->f_data;
	sx_slock(&proctree_lock);
	if (pd->pd_proc != NULL) {
		PROC_LOCK(pd->pd_proc);
		AUDIT_ARG_PROCESS(pd->pd_proc);

		/* Set birth and [acm] times to process start time. */
		pstart = pd->pd_proc->p_stats->p_start;
		getboottime(&boottime);
		timevaladd(&pstart, &boottime);
		TIMEVAL_TO_TIMESPEC(&pstart, &sb->st_birthtim);
		sb->st_atim = sb->st_birthtim;
		sb->st_ctim = sb->st_birthtim;
		sb->st_mtim = sb->st_birthtim;
		if (pd->pd_proc->p_state != PRS_ZOMBIE)
			sb->st_mode = S_IFREG | S_IRWXU;
		else
			sb->st_mode = S_IFREG;
		sb->st_uid = pd->pd_proc->p_ucred->cr_ruid;
		sb->st_gid = pd->pd_proc->p_ucred->cr_rgid;
		PROC_UNLOCK(pd->pd_proc);
	} else
		sb->st_mode = S_IFREG;
	sx_sunlock(&proctree_lock);
	return (0);
}

static int
procdesc_ioctl(struct file *fp, u_long command, void *data,
    struct ucred *active_cred __unused, struct thread *td __unused)
{
	struct pd_birth_identity *identity;
	struct procdesc *pd;
	struct proc *p;
	int error = 0;

	if (command == PDIOC_GET_REAPER_EXIT) {
		struct pd_reaper_exit *snapshot = data;

		bzero(snapshot, sizeof(*snapshot));
		pd = fp->f_data;
		PROCDESC_LOCK(pd);
		if ((pd->pd_flags & PDF_EXITED) != 0)
			snapshot->flags = pd->pd_reaper_exit;
		PROCDESC_UNLOCK(pd);
		return (0);
	}
	if (command != PDIOC_GET_BIRTH_IDENTITY)
		return (ENOTTY);
	identity = data;
	bzero(identity, sizeof(*identity));
	pd = fp->f_data;
	sx_slock(&proctree_lock);
	p = pd->pd_proc;
	if (p == NULL)
		error = ESRCH;
	else {
		PROC_LOCK(p);
		if ((p->p_flag & P_WEXIT) != 0 || p->p_stats == NULL)
			error = ESRCH;
		else {
			identity->pid = p->p_pid;
			identity->start_sec =
			    (uint64_t)p->p_stats->p_start.tv_sec;
			identity->start_usec =
			    (uint64_t)p->p_stats->p_start.tv_usec;
		}
		PROC_UNLOCK(p);
	}
	sx_sunlock(&proctree_lock);
	return (error);
}

static int
procdesc_fill_kinfo(struct file *fp, struct kinfo_file *kif,
    struct filedesc *fdp)
{
	struct procdesc *pdp;

	kif->kf_type = KF_TYPE_PROCDESC;
	pdp = fp->f_data;
	kif->kf_un.kf_proc.kf_pid = pdp->pd_pid;
	return (0);
}

static int
procdesc_cmp(struct file *fp1, struct file *fp2, struct thread *td)
{
	struct procdesc *pdp1, *pdp2;

	if (fp2->f_type != DTYPE_PROCDESC)
		return (3);
	pdp1 = fp1->f_data;
	pdp2 = fp2->f_data;
	return (kcmp_cmp((uintptr_t)pdp1->pd_pid, (uintptr_t)pdp2->pd_pid));
}

static int
pdopenpid1(struct thread *td, pid_t pid, const audit_token_t *tok,
    struct procdesc **pdf, struct file *fp)
{
	struct proc *p;
	struct procdesc *pd;
	int error;

	sx_assert(&proctree_lock, SX_XLOCKED);

	if (tok == NULL) {
		error = pget(pid, PGET_NOTID | PGET_CANDEBUG, &p);
		if (error != 0)
			return (error);
	} else {
		/*
		 * pdopentoken(2): the process at the token's pid must be the
		 * one the token names, whoever may debug it; another process
		 * there means the named one is gone.
		 */
		error = pget(pid, PGET_NOTID, &p);
		if (error != 0)
			return (error);
		if (!audit_token_match_proc(p, tok, 0)) {
			PROC_UNLOCK(p);
			return (ESRCH);
		}
		error = p_candebug(td, p);
		if (error != 0) {
			PROC_UNLOCK(p);
			return (error);
		}
	}
	if ((p->p_flag & (P_SYSTEM | P_WEXIT)) != 0) {
		PROC_UNLOCK(p);
		return (EBUSY);
	}
	error = p_canopen(td, p);
	if (error != 0) {
		PROC_UNLOCK(p);
		return (error);
	}

	pd = p->p_procdesc;
	if (pd != NULL) {
		MPASS((p->p_zombieref & PZOMBIEREF_PROCDESC) != 0);
		refcount_acquire(&pd->pd_refcount);
		PROCDESC_LOCK(pd);
		MPASS(pd->pd_fpcount > 0);
		pd->pd_fpcount++;
		PROCDESC_UNLOCK(pd);
	} else {
		pd = *pdf;
		*pdf = NULL;
		pd->pd_proc = p;
		pd->pd_pid = p->p_pid;
		p->p_procdesc = pd;
		MPASS((p->p_zombieref & PZOMBIEREF_PROCDESC) == 0);
		p->p_zombieref |= PZOMBIEREF_PROCDESC;
	}
	procdesc_finit(pd, fp);
	PROC_UNLOCK(p);
	return (0);
}

static int
kern_pdopenpid(struct thread *td, pid_t pid, const audit_token_t *tok,
    int flags)
{
	struct file *fp;
	struct procdesc *pdf;
	struct filecaps fcaps;
	int error, fd, fflags;

	SDT_PROBE2(procdescriptor, , , open__start, (pid), (flags));
	error = falloc_noinstall(td, &fp);
	if (error != 0) {
		SDT_PROBE3(procdescriptor, , , open__done,
		    (pid), (flags), (error));
		return (error);
	}
	fflags = pdtofdflags(flags);
	pdf = procdesc_alloc(flags);
	if ((flags & PD_DAEMON) != 0)
		fp->f_pdflags |= F_PD_NOKILL;
	filecaps_fill(&fcaps);
	cap_rights_clear(&fcaps.fc_rights, CAP_PDSETPGRP);
	if ((flags & PD_PTRACE_CAP) == 0)
		cap_rights_clear(&fcaps.fc_rights, CAP_PTRACE);

	sx_xlock(&proctree_lock);
	error = pdopenpid1(td, pid, tok, &pdf, fp);
	sx_xunlock(&proctree_lock);

	if (error == 0) {
		error = finstall(td, fp, &fd, fflags, &fcaps);
		if (error == 0) {
			td->td_retval[0] = fd;
		} else {
			/*
			 * Not killing the target process if cannot
			 * return file descriptor to userspace.
			 */
			fp->f_pdflags |= F_PD_NOKILL | F_PD_NOFINSTALL;
			filecaps_free(&fcaps);
		}
	} else if (IN_CAPABILITY_MODE(td)) {
		error = ECAPMODE;
	}

	fdrop(fp, td);

	if (pdf != NULL) {
		MPASS(pdf->pd_refcount == 2);
		MPASS(pdf->pd_fpcount == 1);
		MPASS(pdf->pd_proc == NULL);
		MPASS(pdf->pd_pid == -1);
		procdesc_destroy(pdf);
	}
	SDT_PROBE3(procdescriptor, , , open__done, (pid), (flags), (error));
	return (error);
}

int
sys_pdopenpid(struct thread *td, struct pdopenpid_args *args)
{
	AUDIT_ARG_PID(args->pid);
	AUDIT_ARG_FFLAGS(args->flags);

	if ((args->flags & ~(PD_ALLOWED_AT_OPENPID)) != 0)
		return (EINVAL);
	return (kern_pdopenpid(td, args->pid, NULL, args->flags));
}

/*
 * pdopentoken(2): pdopenpid(2) of the process an audit token names
 * (audit_token(3)), refused with ESRCH when the pid now names another
 * process or another exec of it.
 */
int
sys_pdopentoken(struct thread *td, struct pdopentoken_args *args)
{
	audit_token_t tok;
	int error;

	AUDIT_ARG_FFLAGS(args->flags);
	if ((args->flags & ~(PD_ALLOWED_AT_OPENPID)) != 0)
		return (EINVAL);
	error = copyin(args->tok, &tok, sizeof(tok));
	if (error != 0)
		return (error);
	AUDIT_ARG_PID(audit_token_to_pid(&tok));
	return (kern_pdopenpid(td, audit_token_to_pid(&tok), &tok,
	    args->flags));
}

/*
 * Get the file/process descriptor/process from the procdesc file
 * descriptor.  The process descriptor and process returns are
 * optional.  If requested to return the process, the proctree lock
 * must be held, and the process will be returned locked.
 *
 * The caller must fdrop(*pfp) if *pfp != NULL, regardless of the
 * error returned, after the proctree_lock is unlocked.
 * procdesc_close() takes the proctree_lock.
 */
int
fget_procdesc(struct thread *td, int pdfd, const cap_rights_t *cap_rights,
    int wrong_type_error, struct file **pfp, struct procdesc **pdp,
    struct proc **pp)
{
	struct file *fp;
	struct procdesc *pd;
	struct proc *p;
	int error;

	if (pp != NULL)
		sx_assert(&proctree_lock, SX_LOCKED);

	*pfp = NULL;
	error = fget(td, pdfd, cap_rights, &fp);
	if (error != 0)
		return (error);
	*pfp = fp;
	if (fp->f_type != DTYPE_PROCDESC)
		return (wrong_type_error);
	pd = fp->f_data;
	if (pp != NULL) {
		p = pd->pd_proc;
		if (p == NULL) {
			return (ESRCH);
		} else {
			*pp = p;
			PROC_LOCK(p);
		}
	}
	if (pdp != NULL)
		*pdp = pd;
	return (0);
}

static int
kern_pddupfd(struct thread *td, int pdfd, int fd, int flags)
{
	struct proc *p;
	struct file *pfp;
	int error, fdr;

	SDT_PROBE2(procdescriptor, , , transfer__start, (pdfd), (fd));
	sx_slock(&proctree_lock);
	error = fget_procdesc(td, pdfd, &cap_pddupfd_rights, EINVAL, &pfp,
	    NULL, &p);
	if (error == 0) {
		if ((p->p_flag & P_WEXIT) != 0) {
			error = ESRCH;
			PROC_UNLOCK(p);
		} else {
			_PHOLD(p);
		}
	}
	sx_sunlock(&proctree_lock);
	if (error != 0)
		goto out;
	AUDIT_ARG_PROCESS(p);
	PROC_LOCK_ASSERT(p, MA_OWNED);

	/*
	 * Block the target process from entering execve().
	 * We need to ensure that the p_cancontrol() predicate
	 * is stable until the fdup_remote() call ends even
	 * after the process lock is dropped.  For that, the
	 * process must not change uid/suid.
	 */
	execve_block_wait(td, p);
	/* Taking p's descriptor controls p (FK3, R-D14). */
	error = p_cancontrol(td, p);

	if (error == 0) {
		PROC_UNLOCK(p);
		/*
		 * 5BSD: the copy is a descriptor transfer and obeys the
		 * source's transfer state and ceiling, as SCM_RIGHTS does.
		 */
		error = fdup_remote(td, p, fd, O_CLOEXEC, &fdr);
		if (error == 0)
			td->td_retval[0] = fdr;
		PROC_LOCK(p);
	}
	execve_unblock(td, p);
	_PRELE(p);
	PROC_UNLOCK(p);
out:
	if (pfp != NULL)
		fdrop(pfp, td);
	SDT_PROBE3(procdescriptor, , , transfer__done, (pdfd), (fd), (error));
	return (error);
}

int
sys_pddupfd(struct thread *td, struct pddupfd_args *args)
{
	if (args->flags != 0)
		return (EINVAL);
	return (kern_pddupfd(td, args->pd, args->fd, args->flags));
}

/*
 * pdself(2) -- create a process descriptor for the calling process.
 *
 * This is a capability-mode-only system call (SYF_CAPREQUIRED).  It takes
 * no process identifier argument; it always describes the caller.  The
 * returned file descriptor can be passed over a unix-domain socket to a
 * supervisor that can then pdkill/pdwait/pdgetpid the caller.
 *
 * If the caller has no process descriptor yet, a new one is allocated and
 * marked PDF_SELF.  If it already has one (e.g. from pdfork(2) or
 * pdopenpid(2)), a new file referencing the same process descriptor is
 * returned, as pdopenpid(2) does.  PD_DAEMON is per-file (F_PD_NOKILL).
 *
 * procdesc_close() never kills the described process when it closes a
 * descriptor for itself; the last such close just detaches.  Any other
 * process closing a descriptor gets normal procdesc semantics: SIGKILL
 * (unless the file has F_PD_NOKILL) and, on last close, reparent.
 */
int
sys_pdself(struct thread *td, struct pdself_args *uap)
{
	struct procdesc *pd, *pdf;
	struct proc *p;
	struct file *fp;
	struct filecaps fcaps;
	int flags, fd, error;

	fd = -1;
	flags = uap->flags;
	AUDIT_ARG_FFLAGS(flags);
	/*
	 * Same flags as pdopenpid(2); PD_NOWAITPID only makes sense at
	 * fork time.
	 */
	if ((flags & ~PD_ALLOWED_AT_OPENPID) != 0)
		return (EINVAL);

	p = td->td_proc;

	/*
	 * Allocate everything before acquiring proctree_lock so that
	 * we never sleep (M_WAITOK) while holding the lock.
	 */
	error = falloc_noinstall(td, &fp);
	if (error != 0)
		return (error);
	pdf = procdesc_alloc(flags);
	if ((flags & PD_DAEMON) != 0)
		fp->f_pdflags |= F_PD_NOKILL;
	filecaps_fill(&fcaps);
	if ((flags & PD_PTRACE_CAP) == 0)
		cap_rights_clear(&fcaps.fc_rights, CAP_PTRACE);

	sx_xlock(&proctree_lock);
	PROC_LOCK(p);
	if ((p->p_flag & P_WEXIT) != 0) {
		error = ESRCH;
	} else {
		pd = p->p_procdesc;
		if (pd != NULL) {
			MPASS((p->p_zombieref & PZOMBIEREF_PROCDESC) != 0);
			refcount_acquire(&pd->pd_refcount);
			PROCDESC_LOCK(pd);
			MPASS(pd->pd_fpcount > 0);
			pd->pd_fpcount++;
			PROCDESC_UNLOCK(pd);
		} else {
			pd = pdf;
			pdf = NULL;
			pd->pd_flags |= PDF_SELF;
			pd->pd_proc = p;
			pd->pd_pid = p->p_pid;
			p->p_procdesc = pd;
			MPASS((p->p_zombieref & PZOMBIEREF_PROCDESC) == 0);
			p->p_zombieref |= PZOMBIEREF_PROCDESC;
		}
		procdesc_finit(pd, fp);
	}
	PROC_UNLOCK(p);
	sx_xunlock(&proctree_lock);

	if (error == 0) {
		error = finstall(td, fp, &fd, pdtofdflags(flags), &fcaps);
		if (error != 0) {
			/*
			 * The close of the uninstalled file below is a
			 * self-close and therefore never kills the caller.
			 */
			fp->f_pdflags |= F_PD_NOKILL | F_PD_NOFINSTALL;
			filecaps_free(&fcaps);
		}
	}
	fdrop(fp, td);

	if (pdf != NULL) {
		MPASS(pdf->pd_proc == NULL);
		procdesc_destroy(pdf);
	}
	if (error != 0)
		return (error);

	AUDIT_ARG_FD(fd);
	/*
	 * If copyout fails the descriptor is still live; the caller can't
	 * use it, but close-on-exec or process exit will clean it up.  This
	 * matches pdfork(2) behaviour.
	 */
	error = copyout(&fd, uap->fdp, sizeof(fd));
	td->td_retval[0] = 0;
	return (error);
}

/*
 * pdcmp(2) -- compare two process descriptors.
 *
 * Returns 0 in *result if both file descriptors refer to the same process,
 * non-zero otherwise.  Both arguments must be process descriptors.
 * This is a pure descriptor operation with no ambient authority.
 */
int
sys_pdcmp(struct thread *td, struct pdcmp_args *uap)
{
	struct file *fp1, *fp2;
	struct procdesc *pd1, *pd2;
	int result, error;

	AUDIT_ARG_FD(uap->fd1);
	AUDIT_ARG_VALUE(uap->fd2);

	fp1 = fp2 = NULL;
	result = 0;
	error = fget_procdesc(td, uap->fd1, &cap_pdgetpid_rights, EINVAL, &fp1,
	    &pd1, NULL);
	if (error != 0)
		goto out;
	error = fget_procdesc(td, uap->fd2, &cap_pdgetpid_rights, EINVAL, &fp2,
	    &pd2, NULL);
	if (error != 0)
		goto out;

	/*
	 * Compare cached PIDs.  Two descriptors refer to the same process
	 * if and only if their pd_pid values match.  pd_pid is set at
	 * creation and only reset to -1 inside procdesc_close() after the
	 * file's f_data pointer has already been severed, so any fget()
	 * reference (including ours) keeps the value stable.
	 */
	result = (pd1->pd_pid != pd2->pd_pid);
out:
	if (fp2 != NULL)
		fdrop(fp2, td);
	if (fp1 != NULL)
		fdrop(fp1, td);
	if (error != 0)
		return (error);
	return (copyout(&result, uap->result, sizeof(result)));
}

/*
 * System call to query whether the described process is in capability mode.
 * Returns td_retval[0] = 1 if in capability mode, 0 otherwise.
 */
int
sys_pdincapmode(struct thread *td, struct pdincapmode_args *uap)
{
	struct file *fp;
	struct proc *p;
	int error;

	AUDIT_ARG_FD(uap->fd);
	sx_slock(&proctree_lock);
	error = fget_procdesc(td, uap->fd, &cap_pdgetpid_rights, EINVAL, &fp,
	    NULL, &p);
	if (error == 0) {
		/*
		 * The descriptor keeps an exited process's zombie
		 * (PZOMBIEREF_PROCDESC) until it is closed, so a non-NULL
		 * pd_proc does not mean the process is alive.  As with
		 * pddupfd(2), report an exiting or exited process as ESRCH.
		 */
		if ((p->p_flag & P_WEXIT) != 0)
			error = ESRCH;
		else
			td->td_retval[0] =
			    (p->p_ucred->cr_flags & CRED_FLAG_CAPMODE) != 0;
		PROC_UNLOCK(p);
	}
	sx_sunlock(&proctree_lock);
	if (fp != NULL)
		fdrop(fp, td);
	return (error);
}

/*
 * The object owns one reference until pgdelete or final sess_release.
 * Compare the record itself under proctree_lock. No back pointer can
 * dangle and a retained file cannot keep the group or tty alive.
 */
static void
jobdesc_init(struct job_identity *job, short type)
{

	refcount_init(&job->refs, 1);
	mtx_init(&job->lock, "jobdesc", NULL, MTX_DEF);
	knlist_init_mtx(&job->events.si_note, &job->lock);
	LIST_INIT(&job->watches);
	job->type = type;
}

struct job_identity *
jobdesc_hold(struct job_identity **slot, short type, pid_t id)
{
	struct job_identity *job;

	sx_assert(&proctree_lock, SX_XLOCKED);
	job = *slot;
	if (job == NULL) {
		job = malloc(sizeof(*job), M_PROCDESC, M_NOWAIT | M_ZERO);
		if (job == NULL)
			return (NULL);
		jobdesc_init(job, type);
		job->id = id;
		*slot = job;
	}
	refcount_acquire(&job->refs);
	return (job);
}

void
jobdesc_drop(struct job_identity *job)
{

	if (job != NULL && refcount_release(&job->refs)) {
		seldrain(&job->events);
		knlist_destroy(&job->events.si_note);
		mtx_destroy(&job->lock);
		free(job, M_PROCDESC);
	}
}

/* A watcher holds a job reference. Callbacks only enqueue work. */
bool
jobdesc_watch(struct job_identity *job, struct job_watch *watch)
{
	bool armed;

	mtx_lock(&job->lock);
	armed = !job->ended && !job->owner_closed;
	if (armed) {
		watch->armed = true;
		LIST_INSERT_HEAD(&job->watches, watch, link);
	}
	mtx_unlock(&job->lock);
	return (armed);
}

bool
jobdesc_unwatch(struct job_identity *job, struct job_watch *watch)
{
	bool armed;

	mtx_lock(&job->lock);
	armed = watch->armed;
	if (armed) {
		LIST_REMOVE(watch, link);
		watch->armed = false;
	}
	mtx_unlock(&job->lock);
	return (armed);
}

static void
jobdesc_notify(struct job_identity *job)
{
	struct job_watch *watch;

	mtx_assert(&job->lock, MA_OWNED);
	while ((watch = LIST_FIRST(&job->watches)) != NULL) {
		LIST_REMOVE(watch, link);
		watch->armed = false;
		watch->notify(watch->arg);
	}
}

/* Drop the object's reference only after delivering the terminal event. */
void
jobdesc_end(struct job_identity *job)
{

	if (job == NULL)
		return;
	mtx_lock(&job->lock);
	job->ended = true;
	jobdesc_notify(job);
	selwakeup(&job->events);
	KNOTE_LOCKED(&job->events.si_note, NOTE_EXIT);
	mtx_unlock(&job->lock);
	jobdesc_drop(job);
}

static int
jobdesc_poll(struct file *fp, int events __unused, struct ucred *cred __unused,
    struct thread *td)
{
	struct job_identity *job = fp->f_data;
	int ready;

	mtx_lock(&job->lock);
	ready = job->ended ? POLLHUP : 0;
	if (!job->ended)
		selrecord(td, &job->events);
	mtx_unlock(&job->lock);
	return (ready);
}

static void
jobdesc_detach(struct knote *kn)
{
	struct job_identity *job = kn->kn_fp->f_data;

	knlist_remove(&job->events.si_note, kn, 0);
}

static int
jobdesc_event(struct knote *kn, long hint __unused)
{
	struct job_identity *job = kn->kn_fp->f_data;

	mtx_assert(&job->lock, MA_OWNED);
	if (!job->ended)
		return (0);
	kn->kn_fflags = NOTE_EXIT;
	kn->kn_flags |= EV_EOF | EV_ONESHOT;
	kn->kn_data = 0;
	return (1);
}

static const struct filterops jobdesc_kqops = {
	.f_isfd = 1,
	.f_detach = jobdesc_detach,
	.f_event = jobdesc_event,
	.f_copy = knote_triv_copy,
};

static int
jobdesc_kqfilter(struct file *fp, struct knote *kn)
{
	struct job_identity *job = fp->f_data;

	if (kn->kn_filter != EVFILT_PROCDESC || kn->kn_sfflags != NOTE_EXIT)
		return (EINVAL);
	kn->kn_fop = &jobdesc_kqops;
	kn->kn_flags |= EV_CLEAR;
	knlist_add(&job->events.si_note, kn, 0);
	return (0);
}

/*
 * Teardown targets the current members, with the saved authority of
 * the creator or enlisting client, never that of a worker thread.
 * proctree_lock stabilizes membership and all pg_hash links. No ID
 * lookup alone authorizes delivery, even after leader/ID reuse.
 */
static int
jobdesc_walk(struct job_identity *job, struct ucred *cred, int sig,
    struct proc *skip, bool *live)
{
	struct pgrp *pg;
	struct proc *p;
	u_long first, last, i;
	int error, result;

	if (job->type == DTYPE_PGRPDESC)
		first = last = job->id & pgrphash;
	else {
		first = 0;
		last = pgrphash;
	}
	result = 0;
	sx_slock(&proctree_lock);
	for (i = first; i <= last; i++) {
		LIST_FOREACH(pg, &pgrphashtbl[i], pg_hash) {
			if (job->type == DTYPE_PGRPDESC ? pg->pg_job != job :
			    pg->pg_session->s_job != job)
				continue;
			PGRP_LOCK(pg);
			LIST_FOREACH(p, &pg->pg_members, p_pglist) {
				if (p == skip || p->p_pid <= 1)
					continue;
				PROC_LOCK(p);
				if (p->p_state == PRS_NORMAL &&
				    (p->p_flag & (P_SYSTEM | P_WEXIT)) == 0) {
					if (live != NULL) {
						*live = true;
						PROC_UNLOCK(p);
						PGRP_UNLOCK(pg);
						sx_sunlock(&proctree_lock);
						return (0);
					}
					error = cr_cansignal(cred, p, sig);
					if (error == 0)
						kern_psignal(p, sig);
					else if (result == 0)
						result = error;
				}
				PROC_UNLOCK(p);
			}
			PGRP_UNLOCK(pg);
		}
	}
	sx_sunlock(&proctree_lock);
	return (result);
}

bool
jobdesc_has_live(struct job_identity *job)
{
	bool live = false;

	(void)jobdesc_walk(job, NULL, 0, NULL, &live);
	return (live);
}

int
jobdesc_signal(struct job_identity *job, struct ucred *cred, int sig,
    struct proc *skip)
{

	if (sig == 0)
		return (0);
	return (jobdesc_walk(job, cred, sig, skip, NULL));
}

static int
jobdesc_close(struct file *fp, struct thread *td __unused)
{
	struct job_identity *job = fp->f_data;

	if ((fp->f_pdflags & F_JOB_OWNER) != 0) {
		mtx_lock(&job->lock);
		job->owner_closed = true;
		jobdesc_notify(job);
		mtx_unlock(&job->lock);
		(void)jobdesc_signal(job, fp->f_cred, SIGKILL, NULL);
	}
	jobdesc_drop(job);
	return (0);
}

static int
jobdesc_stat(struct file *fp __unused, struct stat *sb, struct ucred *cred __unused)
{

	bzero(sb, sizeof(*sb));
	sb->st_mode = S_IFREG | S_IRUSR;
	sb->st_nlink = 1;
	return (0);
}

static int
jobdesc_fill_kinfo(struct file *fp, struct kinfo_file *kif,
    struct filedesc *fdp __unused)
{
	const struct job_identity *job = fp->f_data;

	kif->kf_type = job->type == DTYPE_PGRPDESC ?
	    KF_TYPE_PGRPDESC : KF_TYPE_SESSDESC;
	kif->kf_un.kf_proc.kf_pid = job->id;
	return (0);
}

static const struct fileops jobdesc_ops = {
	.fo_read = invfo_rdwr,
	.fo_write = invfo_rdwr,
	.fo_truncate = invfo_truncate,
	.fo_ioctl = invfo_ioctl,
	.fo_poll = jobdesc_poll,
	.fo_kqfilter = jobdesc_kqfilter,
	.fo_stat = jobdesc_stat,
	.fo_close = jobdesc_close,
	.fo_chmod = invfo_chmod,
	.fo_chown = invfo_chown,
	.fo_sendfile = invfo_sendfile,
	.fo_fill_kinfo = jobdesc_fill_kinfo,
	.fo_flags = DFLAG_PASSABLE,
};

int
jobdesc_get(struct thread *td, int fd, short type, uint64_t right,
    struct job_identity **job)
{
	cap_rights_t rights;
	struct file *fp;
	int error;

	error = fget(td, fd, cap_rights_init(&rights, right), &fp);
	if (error != 0)
		return (error);
	if (fp->f_ops != &jobdesc_ops || fp->f_type != type)
		error = EINVAL;
	else {
		*job = fp->f_data;
		refcount_acquire(&(*job)->refs);
	}
	fdrop(fp, td);
	return (error);
}

/* Reserve the slot before setsid/setpgid. finit publishes the identity. */
static int
jobdesc_new(struct thread *td, struct job_identity *snapshot,
    struct procdesc *target, short type, uint64_t extra, int flags)
{
	struct filecaps caps = { 0 };
	struct job_identity *job;
	struct file *fp;
	int error, fd;

	if ((flags & ~JOBDESC_OWN) != 0)
		return (EINVAL);
	cap_rights_init(&caps.fc_rights, CAP_FSTAT, CAP_EVENT,
	    CAP_PDGETPID | extra);
	error = falloc_caps(td, &fp, &fd, O_CLOEXEC, &caps);
	if (error != 0) {
		jobdesc_drop(snapshot);
		return (error);
	}
	job = snapshot;
	if (job == NULL) {
		job = malloc(sizeof(*job), M_PROCDESC, M_WAITOK | M_ZERO);
		jobdesc_init(job, type);
		if (type == DTYPE_SESSDESC)
			error = jobdesc_setsid(td, job);
		else
			error = jobdesc_setpgid(td, target, NULL, job);
	}
	if (error != 0) {
		fdclose(td, fp, fd);
		jobdesc_drop(job);
	} else {
		fp->f_pdflags = (flags & JOBDESC_OWN) != 0 ? F_JOB_OWNER : 0;
		finit(fp, FREAD, type, job, &jobdesc_ops);
		td->td_retval[0] = fd;
	}
	fdrop(fp, td);
	return (error);
}

int
jobdesc_install(struct thread *td, struct job_identity *job,
    uint64_t extra)
{

	return (jobdesc_new(td, job, NULL, job->type, extra, 0));
}

static int
jobdesc_lookup(struct thread *td, int fd, short type)
{
	struct job_identity *job = NULL;
	struct file *fp;
	struct proc *p;
	int error;

	sx_xlock(&proctree_lock);
	error = fget_procdesc(td, fd, &cap_pdgetpid_rights, EINVAL,
	    &fp, NULL, &p);
	if (error == 0) {
		if (p->p_pgrp == NULL || (p->p_flag & P_WEXIT) != 0)
			error = ESRCH;
		else if (type == DTYPE_PGRPDESC)
			job = jobdesc_hold(&p->p_pgrp->pg_job, type, p->p_pgid);
		else
			job = jobdesc_hold(&p->p_session->s_job, type,
			    p->p_session->s_sid);
		PROC_UNLOCK(p);
	}
	sx_xunlock(&proctree_lock);
	if (fp != NULL)
		fdrop(fp, td);
	if (error != 0)
		return (error);
	return (job == NULL ? ENOMEM : jobdesc_install(td, job, 0));
}

int
sys_pdgetpgrp(struct thread *td, struct pdgetpgrp_args *uap)
{

	return (jobdesc_lookup(td, uap->pd, DTYPE_PGRPDESC));
}

int
sys_pdgetsid(struct thread *td, struct pdgetsid_args *uap)
{

	return (jobdesc_lookup(td, uap->pd, DTYPE_SESSDESC));
}

static int
jobdesc_id(struct thread *td, int fd, short type)
{
	struct job_identity *job;
	int error;

	error = jobdesc_get(td, fd, type, CAP_PDGETPID, &job);
	if (error == 0) {
		td->td_retval[0] = job->id;
		jobdesc_drop(job);
	}
	return (error);
}

int
sys_pgdgetid(struct thread *td, struct pgdgetid_args *uap)
{

	return (jobdesc_id(td, uap->fd, DTYPE_PGRPDESC));
}

int
sys_sdgetid(struct thread *td, struct sdgetid_args *uap)
{

	return (jobdesc_id(td, uap->fd, DTYPE_SESSDESC));
}

int
sys_sdcreate(struct thread *td, struct sdcreate_args *uap)
{

	return (jobdesc_new(td, NULL, NULL, DTYPE_SESSDESC,
	    CAP_PDWAIT | CAP_JOB_TERMINATE, uap->flags));
}

static int
jobdesc_move(struct thread *td, int fd, const struct job_identity *group,
    int flags)
{
	cap_rights_t rights;
	struct procdesc *pd;
	struct file *fp;
	int error;

	error = fget_procdesc(td, fd, cap_rights_init(&rights, CAP_PDSETPGRP),
	    EINVAL, &fp, &pd, NULL);
	if (error == 0) {
		if (group == NULL)
			error = jobdesc_new(td, NULL, pd, DTYPE_PGRPDESC,
			    CAP_PDKILL | CAP_PDWAIT | CAP_PGJOIN |
			    CAP_PGFOREGROUND | CAP_JOB_TERMINATE, flags);
		else
			error = jobdesc_setpgid(td, pd, group, NULL);
	}
	if (fp != NULL)
		fdrop(fp, td);
	return (error);
}

int
sys_pgdcreate(struct thread *td, struct pgdcreate_args *uap)
{

	return (jobdesc_move(td, uap->pd, NULL, uap->flags));
}

int
sys_pdsetpgid(struct thread *td, struct pdsetpgid_args *uap)
{
	struct job_identity *group;
	int error;

	error = jobdesc_get(td, uap->pgd, DTYPE_PGRPDESC, CAP_PGJOIN, &group);
	if (error != 0)
		return (error);
	error = jobdesc_move(td, uap->pd, group, 0);
	jobdesc_drop(group);
	return (error);
}
