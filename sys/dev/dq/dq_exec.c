/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * DescriptorQueue: the exec guard (capability-broker-rules.md rev 3.1).
 *
 * The binding (4.3).  One queue at a time is the exec guard queue.  The
 * binder must own it, be unattached, share neither its descriptor table
 * nor its pwddesc, and be Core (P2_CAP_EXCLUDED) with p_execguard, which
 * an excluded exec whose authority carries CAP_AUTH_ROLE_EXECGUARD sets,
 * and its image must pass the Veriexec floor; on a test kernel with test
 * access (options DQ_TEST_OPEN, debug.dq.unverified_open=1) root may bind
 * instead.  A binding made with DQ_EXECGUARD_F_PREPARE is not consulted
 * until DQ_IOC_EXECGUARD_ARM.  The guard queue's ioctls (ARM, WATCH,
 * TOKEN_INFO, and the decision's) are refused with EPERM on any other
 * queue and to any process but the binder, compared by pointer and pid
 * because struct proc is type-stable.
 *
 * Lifetime.  A queue is pinned to its opener (dq_dev.c): it cannot reach a
 * child, survive an exec or be sent, and it dies when its owner exits,
 * execs or leaves a table it shares (DQRES_OWNER_GONE), whoever still
 * holds the file.  The binding therefore ends exactly with the guard
 * process or its image, in the queue's die section: dq_exec_queue_dying()
 * clears the pointer, then waits out every reader that loaded it
 * (execguard epoch) before the binding's queue reference goes.  The die
 * itself fails the queue's pending events with EIO.  The design's second
 * guard, an unbind from exit1, is the same die reached through
 * DQRES_OWNER_GONE, which exit1 calls before the table goes.
 *
 * Exec attach tokens (4.8.2).  A Broker mints them for its own queue: a
 * DTYPE_DEV descriptor with its own table (as the observer and the
 * authority lease control are), close-on-exec locked, transferable.  A
 * token names the queue through a counted anchor the queue clears in its
 * die section, so a token never keeps a queue alive and dies with it.
 * Nothing but the guard's ioctls read a token.
 *
 * Lock order: dq_execguard_mtx is taken with no dq lock held; q_mtx may be
 * taken under it (the bind's CLOSING test), never the reverse.  ta_mtx, an
 * anchor's, is a leaf.
 */

#include "opt_dq.h"

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/capsicum.h>
#include <sys/epoch.h>
#include <sys/execpolicy.h>
#include <sys/fcntl.h>
#include <sys/file.h>
#include <sys/filedesc.h>
#include <sys/jail.h>
#include <sys/kernel.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mutex.h>
#include <sys/osd.h>
#include <sys/priv.h>
#include <sys/proc.h>
#include <sys/refcount.h>
#include <sys/sdt.h>
#include <sys/stat.h>
#include <sys/sx.h>
#include <sys/sysctl.h>
#include <sys/ucred.h>
#include <sys/user.h>
#include <sys/vnode.h>
#include <sys/cap_authority.h>
#include <sys/dqres.h>

#include <dev/mac_capability/mac_capability_label.h>
#include <dev/dq/dq.h>
#include <dev/dq/dq_var.h>

SDT_PROVIDER_DECLARE(execguard);
/* A bind or ARM (pid, errno); the guard queue's death (pid). */
SDT_PROBE_DEFINE2(execguard, , , guard__bind, "pid_t", "int");
SDT_PROBE_DEFINE2(execguard, , , guard__arm, "pid_t", "int");
SDT_PROBE_DEFINE1(execguard, , , guard__death, "pid_t");
/* A token minted (queue, token id); a queue's tokens died (queue). */
SDT_PROBE_DEFINE2(execguard, , , token__mint, "struct dq_queue *",
    "uint64_t");
SDT_PROBE_DEFINE1(execguard, , , token__dead, "struct dq_queue *");

SYSCTL_DECL(_kern_dq);
static SYSCTL_NODE(_kern_dq, OID_AUTO, execguard,
    CTLFLAG_RD | CTLFLAG_MPSAFE, 0, "The exec guard binding");

/*
 * The binding.  dq_execguard_q is written under dq_execguard_mtx and read
 * with acquire inside the execguard epoch by an exec's decision, which
 * takes its queue reference before it leaves the section.
 */
static struct mtx dq_execguard_mtx;
static struct dq_queue *dq_execguard_q;
static struct proc *dq_execguard_proc;	/* compared, never dereferenced */
static pid_t dq_execguard_pid;
static u_int dq_execguard_armed;
static bool dq_execguard_draining;	/* a dead binding's teardown runs */
static epoch_t dq_execguard_epoch;

/* The watch list: no entry watches every prison.  Entries hold a prison. */
struct dq_execguard_watched {
	struct prison	*pr;
	bool		 subjails;
};
static struct dq_execguard_watched dq_execguard_watch[DQ_EXECGUARD_WATCH_MAX];
static u_int dq_execguard_nwatch;
static osd_method_t dq_execguard_osd_methods[PR_MAXMETHOD];
static int dq_execguard_osd_slot;

/*
 * Tokens
 */

struct dq_token_anchor {
	u_int		 ta_refs;	/* the queue's, and one per token */
	struct mtx	 ta_mtx;
	struct dq_queue	*ta_q;		/* NULL once the queue began to die */
};

struct dq_exec_token {
	struct dq_token_anchor *tk_anchor;
	uint64_t	 tk_id;
	uint64_t	 tk_owner_token;
	uint64_t	 tk_owner_coalition;
	uint64_t	 tk_owner_nonce;
	pid_t		 tk_owner_pid;
	int		 tk_owner_jid;
	bool		 tk_test;	/* minted through the test binding */
};

static uint64_t dq_exec_token_next;

static fo_close_t	dq_token_close;
static fo_stat_t	dq_token_stat;
static fo_fill_kinfo_t	dq_token_fill_kinfo;

static const struct fileops dq_token_fileops = {
	.fo_read = invfo_rdwr,
	.fo_write = invfo_rdwr,
	.fo_truncate = invfo_truncate,
	.fo_ioctl = invfo_ioctl,
	.fo_poll = invfo_poll,
	.fo_kqfilter = invfo_kqfilter,
	.fo_stat = dq_token_stat,
	.fo_close = dq_token_close,
	.fo_chmod = invfo_chmod,
	.fo_chown = invfo_chown,
	.fo_sendfile = invfo_sendfile,
	.fo_fill_kinfo = dq_token_fill_kinfo,
	.fo_cmp = file_kcmp_generic,
	.fo_flags = DFLAG_PASSABLE,
};

static void
dq_token_anchor_rele(struct dq_token_anchor *ta)
{

	if (!refcount_release(&ta->ta_refs))
		return;
	KASSERT(ta->ta_q == NULL, ("dq: freeing a live token anchor"));
	mtx_destroy(&ta->ta_mtx);
	free(ta, M_DQ);
}

static int
dq_token_close(struct file *fp, struct thread *td __unused)
{
	struct dq_exec_token *tk;

	tk = fp->f_data;
	fp->f_data = NULL;
	if (tk != NULL) {
		dq_token_anchor_rele(tk->tk_anchor);
		free(tk, M_DQ);
	}
	return (0);
}

static int
dq_token_stat(struct file *fp __unused, struct stat *sb,
    struct ucred *active_cred __unused)
{

	bzero(sb, sizeof(*sb));
	sb->st_mode = S_IFCHR | S_IRUSR;
	sb->st_blksize = PAGE_SIZE;
	return (0);
}

static int
dq_token_fill_kinfo(struct file *fp __unused, struct kinfo_file *kif,
    struct filedesc *fdp __unused)
{

	kif->kf_type = KF_TYPE_DEV;
	strlcpy(kif->kf_path, "dq-exec-token", sizeof(kif->kf_path));
	return (0);
}

/* The token behind fd, held as fp: EBADF for anything else. */
int
dq_exec_token_get(struct thread *td, int fd, struct file **fpp,
    struct dq_exec_token **tkp)
{
	struct file *fp;
	int error;

	error = fget(td, fd, &cap_no_rights, &fp);
	if (error != 0)
		return (error);
	if (fp->f_ops != &dq_token_fileops || fp->f_data == NULL) {
		fdrop(fp, td);
		return (EBADF);
	}
	*fpp = fp;
	*tkp = fp->f_data;
	return (0);
}

/*
 * The process behind a queue's owner, for checks of its authority: the
 * pid the queue recorded, if the process with it is still the owner (the
 * pointer compared, as dq_queue_enter does).  Locked, or NULL.  The owner
 * is read first, under q_mtx alone: no dq lock is taken under a process
 * lock.  An owner that leaves afterwards kills the queue, which the
 * caller's own CLOSING tests see.
 */
static struct proc *
dq_exec_owner_locked(struct dq_queue *q)
{
	struct proc *owner, *p;

	DQ_LOCK(q);
	owner = (q->q_flags & DQ_Q_CLOSING) != 0 ? NULL : q->q_owner;
	DQ_UNLOCK(q);
	if (owner == NULL)
		return (NULL);
	p = pfind(q->q_pid);
	if (p == NULL)
		return (NULL);
	if (p != owner) {
		PROC_UNLOCK(p);
		return (NULL);
	}
	return (p);
}

/* p may mint exec attach tokens: an unattached Broker (4.8.2).  Locked. */
static bool
dq_exec_broker_eligible_locked(struct proc *p)
{
	uint32_t roles;
	bool managed;

	PROC_LOCK_ASSERT(p, MA_OWNED);
	if (dqres_cred_change_refused(p))
		return (false);
	roles = cap_authority_roles_locked(p, &managed);
	return (managed &&
	    (roles & (CAP_AUTH_ROLE_DQ_SUPERVISOR |
	    CAP_AUTH_ROLE_DQ_EXECATTACH)) ==
	    (CAP_AUTH_ROLE_DQ_SUPERVISOR | CAP_AUTH_ROLE_DQ_EXECATTACH));
}

/*
 * The token's queue, held, if the queue lives and its owner may still
 * hand processes to it; else ESRCH.  The owner's authority cannot gain
 * roles; an exec kills the queue, an attach strips the authority.
 */
int
dq_exec_token_queue(struct dq_exec_token *tk, struct dq_queue **qp)
{
	struct dq_token_anchor *ta;
	struct dq_queue *q;
	struct proc *p;
	bool ok;

	*qp = NULL;
	ta = tk->tk_anchor;
	mtx_lock(&ta->ta_mtx);
	q = ta->ta_q;
	if (q != NULL)
		dq_queue_hold(q);
	mtx_unlock(&ta->ta_mtx);
	if (q == NULL)
		return (ESRCH);
	if (!tk->tk_test) {
		p = dq_exec_owner_locked(q);
		ok = p != NULL && dq_exec_broker_eligible_locked(p);
		if (p != NULL)
			PROC_UNLOCK(p);
	} else {
		DQ_LOCK(q);
		ok = (q->q_flags & DQ_Q_CLOSING) == 0;
		DQ_UNLOCK(q);
	}
	if (!ok) {
		dq_queue_rele(q);
		return (ESRCH);
	}
	*qp = q;
	return (0);
}

/*
 * The identity of the owner that TOKEN_INFO reports to the guard, for its
 * registration check (4.11): today the credential's per-exec nonce, which
 * the kernel audit token replaces (owner decision 2026-11-25); kept behind
 * this one helper for that change.
 */
static uint64_t
dq_exec_owner_identity(struct ucred *cred)
{

	return (mac_capability_proc_nonce(cred));
}

/* May td mint tokens (or bind) as root on a test kernel? */
static bool
dq_exec_test_root(struct thread *td __unused)
{

#ifdef DQ_TEST_OPEN
	return (dq_testopen_root(td));
#else
	return (false);
#endif
}

int
dq_exec_token_mint(struct dq_queue *q, struct dq_attach_token *args,
    struct thread *td)
{
	struct fdinstall_prop prop = {
		.fip_xfer_state = CAP_XFER_UNLIMITED,
		.fip_cloexec_state = CAP_CLOEXEC_LOCKED,
		.fip_clofork_state = CAP_CLOFORK_UNLOCKED,
	};
	struct mac_capability_proc_coalition co;
	struct dq_token_anchor *ta, *newta;
	struct dq_exec_token *tk;
	struct filecaps fcaps;
	struct proc *p;
	struct file *fp;
	struct vnode *vp;
	bool eligible, test;
	int error;

	if (args->dat_version != DQ_API_VERSION || args->dat_flags != 0 ||
	    args->dat_pad0 != 0)
		return (EINVAL);
	mtx_lock(&dq_execguard_mtx);
	error = dq_execguard_q == q ? EINVAL : 0;
	mtx_unlock(&dq_execguard_mtx);
	if (error != 0)
		return (error);
	p = td->td_proc;
	test = false;
	PROC_LOCK(p);
	eligible = dq_exec_broker_eligible_locked(p);
	vp = p->p_textvp;
	if (vp != NULL)
		vref(vp);
	PROC_UNLOCK(p);
	if (eligible) {
		/* The supervisors' Veriexec floor (lg-3). */
		error = execpolicy_veriexec_verified(vp, td);
	} else if (dq_exec_test_root(td)) {
		PROC_LOCK(p);
		error = dqres_cred_change_refused(p) ? EPERM : 0;
		PROC_UNLOCK(p);
		test = true;
	} else
		error = EPERM;
	if (vp != NULL)
		vrele(vp);
	if (error != 0)
		return (error);

	/* The queue's anchor, made at its first token. */
	newta = malloc(sizeof(*newta), M_DQ, M_WAITOK | M_ZERO);
	mtx_init(&newta->ta_mtx, "dq token anchor", NULL, MTX_DEF);
	refcount_init(&newta->ta_refs, 1);	/* the queue's */
	DQ_LOCK(q);
	if ((q->q_flags & DQ_Q_CLOSING) != 0) {
		DQ_UNLOCK(q);
		mtx_destroy(&newta->ta_mtx);
		free(newta, M_DQ);
		return (ENXIO);
	}
	if (q->q_anchor == NULL) {
		newta->ta_q = q;
		q->q_anchor = newta;
		newta = NULL;
	}
	ta = q->q_anchor;
	refcount_acquire(&ta->ta_refs);		/* the token's */
	DQ_UNLOCK(q);
	if (newta != NULL) {
		mtx_destroy(&newta->ta_mtx);
		free(newta, M_DQ);
	}

	tk = malloc(sizeof(*tk), M_DQ, M_WAITOK | M_ZERO);
	tk->tk_anchor = ta;
	tk->tk_id = atomic_fetchadd_64(&dq_exec_token_next, 1) + 1;
	tk->tk_owner_token = q->q_owner_token;
	tk->tk_owner_pid = p->p_pid;
	tk->tk_owner_jid = td->td_ucred->cr_prison->pr_id;
	tk->tk_owner_nonce = dq_exec_owner_identity(td->td_ucred);
	tk->tk_test = test;
	PROC_LOCK(p);
	if (mac_capability_proc_coalition(p, &co))
		tk->tk_owner_coalition = co.id;
	PROC_UNLOCK(p);

	error = falloc_noinstall(td, &fp);
	if (error != 0) {
		dq_token_anchor_rele(ta);
		free(tk, M_DQ);
		return (error);
	}
	finit(fp, FREAD, DTYPE_DEV, tk, &dq_token_fileops);
	filecaps_init(&fcaps);
	cap_rights_init(&fcaps.fc_rights, CAP_FSTAT, CAP_IOCTL);
	error = finstall_prop(td, fp, &args->dat_fd, O_CLOEXEC, &fcaps, &prop);
	if (error != 0)
		filecaps_free(&fcaps);
	else {
		args->dat_token_id = tk->tk_id;
		args->dat_owner_token = tk->tk_owner_token;
		SDT_PROBE2(execguard, , , token__mint, q, tk->tk_id);
	}
	fdrop(fp, td);		/* on failure dq_token_close runs */
	return (error);
}

/*
 * The queue dies (dq_queue_die, before its teardown): its tokens are dead
 * from here on, and the queue lets go of the anchor.
 */
static void
dq_exec_tokens_die(struct dq_queue *q)
{
	struct dq_token_anchor *ta;

	DQ_LOCK(q);
	ta = q->q_anchor;
	q->q_anchor = NULL;
	DQ_UNLOCK(q);
	if (ta == NULL)
		return;
	mtx_lock(&ta->ta_mtx);
	ta->ta_q = NULL;
	mtx_unlock(&ta->ta_mtx);
	SDT_PROBE1(execguard, , , token__dead, q);
	dq_token_anchor_rele(ta);
}

/*
 * The binding
 */

/*
 * Is td the bound guard, operating the guard queue?  EPERM otherwise
 * (4.3 E10; per ioctl).
 */
int
dq_execguard_check(struct dq_queue *q, struct thread *td)
{
	int error;

	mtx_lock(&dq_execguard_mtx);
	error = dq_execguard_q == q && dq_execguard_proc == td->td_proc &&
	    dq_execguard_pid == td->td_proc->p_pid ? 0 : EPERM;
	mtx_unlock(&dq_execguard_mtx);
	return (error);
}

/* Items 2, 3 and 8 of 4.3: Core with the role and a verified image. */
static int
dq_execguard_legitimate(struct thread *td)
{
	struct proc *p;
	struct vnode *vp;
	bool core;
	int error;

	p = td->td_proc;
	PROC_LOCK(p);
	core = P_CAP_EXCLUDED(p) && p->p_execguard;
	vp = p->p_textvp;
	if (vp != NULL)
		vref(vp);
	PROC_UNLOCK(p);
	if (core)
		error = execpolicy_veriexec_verified(vp, td);
	else
		error = dq_exec_test_root(td) ? 0 : EPERM;
	if (vp != NULL)
		vrele(vp);
	return (error);
}

int
dq_execguard_bind(struct dq_queue *q, const struct dq_execguard_bind *b,
    struct thread *td)
{
	struct pwddesc *pdp;
	struct proc *p;
	bool attached, shared;
	int error;

	p = td->td_proc;
	if (b->dgb_version != DQ_API_VERSION ||
	    (b->dgb_flags & ~DQ_EXECGUARD_F_VALID) != 0 || b->dgb_pad0 != 0 ||
	    b->dgb_jid != 0) {
		error = EINVAL;
		goto out;
	}
	error = dq_execguard_legitimate(td);
	if (error != 0)
		goto out;
	PROC_LOCK(p);
	attached = dqres_cred_change_refused(p);
	PROC_UNLOCK(p);
	if (attached) {
		error = EPERM;
		goto out;
	}
	/*
	 * Item 6: nobody else shares the table or the pwddesc, so the queue
	 * and the binding end with this process (a sharer could not use them
	 * anyway: dq_queue_enter and dq_execguard_check compare the owner).
	 */
	pdp = p->p_pd;
	PWDDESC_XLOCK(pdp);
	shared = pdp->pd_procs != 1 ||
	    refcount_load(&p->p_fd->fd_refcnt) != 1;
	PWDDESC_XUNLOCK(pdp);
	if (shared) {
		error = EBUSY;
		goto out;
	}
	mtx_lock(&dq_execguard_mtx);
	if (dq_execguard_q != NULL || dq_execguard_draining)
		error = EBUSY;
	else {
		DQ_LOCK(q);
		if ((q->q_flags & DQ_Q_CLOSING) != 0)
			error = ENXIO;
		DQ_UNLOCK(q);
	}
	if (error == 0) {
		dq_queue_hold(q);	/* the binding's */
		dq_execguard_proc = p;
		dq_execguard_pid = p->p_pid;
		atomic_store_rel_int(&dq_execguard_armed,
		    (b->dgb_flags & DQ_EXECGUARD_F_PREPARE) == 0);
		atomic_store_rel_ptr((volatile uintptr_t *)&dq_execguard_q,
		    (uintptr_t)q);
	}
	mtx_unlock(&dq_execguard_mtx);
out:
	SDT_PROBE2(execguard, , , guard__bind, p->p_pid, error);
	return (error);
}

int
dq_execguard_arm(struct dq_queue *q, struct thread *td)
{
	int error;

	mtx_lock(&dq_execguard_mtx);
	if (dq_execguard_q != q || dq_execguard_proc != td->td_proc ||
	    dq_execguard_pid != td->td_proc->p_pid)
		error = EPERM;
	else if (atomic_load_int(&dq_execguard_armed) != 0)
		error = EALREADY;
	else {
		atomic_store_rel_int(&dq_execguard_armed, 1);
		error = 0;
	}
	mtx_unlock(&dq_execguard_mtx);
	SDT_PROBE2(execguard, , , guard__arm, td->td_proc->p_pid, error);
	return (error);
}

/* Release a watch list taken out from under dq_execguard_mtx. */
static void
dq_execguard_watch_free(struct dq_execguard_watched *w, u_int n)
{
	u_int i;

	for (i = 0; i < n; i++)
		prison_free(w[i].pr);
}

int
dq_execguard_set_watch(struct dq_queue *q, const struct dq_execguard_watch *w,
    struct thread *td)
{
	struct dq_execguard_watched nw[DQ_EXECGUARD_WATCH_MAX];
	struct dq_execguard_watched old[DQ_EXECGUARD_WATCH_MAX];
	struct prison *pr;
	u_int i, n, nold;
	int error;

	error = dq_execguard_check(q, td);
	if (error != 0)
		return (error);
	if (w->dgw_version != DQ_API_VERSION ||
	    w->dgw_count > DQ_EXECGUARD_WATCH_MAX)
		return (EINVAL);
	for (i = 0; i < w->dgw_count; i++) {
		if ((w->dgw_flags[i] & ~DQ_WATCH_SUBJAILS) != 0)
			return (EINVAL);
	}
	for (i = w->dgw_count; i < DQ_EXECGUARD_WATCH_MAX; i++) {
		if (w->dgw_jid[i] != 0 || w->dgw_flags[i] != 0)
			return (EINVAL);
	}
	n = 0;
	sx_slock(&allprison_lock);
	for (i = 0; i < w->dgw_count; i++) {
		if (w->dgw_jid[i] == 0) {
			prison_hold(&prison0);
			pr = &prison0;
		} else {
			pr = prison_find_child(td->td_ucred->cr_prison,
			    w->dgw_jid[i]);
			if (pr == NULL || !prison_isalive(pr)) {
				if (pr != NULL)
					mtx_unlock(&pr->pr_mtx);
				error = ESRCH;
				break;
			}
			prison_hold_locked(pr);
			mtx_unlock(&pr->pr_mtx);
		}
		nw[n].pr = pr;
		nw[n].subjails = (w->dgw_flags[i] & DQ_WATCH_SUBJAILS) != 0;
		n++;
	}
	sx_sunlock(&allprison_lock);
	if (error != 0) {
		dq_execguard_watch_free(nw, n);
		return (error);
	}
	mtx_lock(&dq_execguard_mtx);
	if (dq_execguard_q != q) {
		/* The binding died meanwhile. */
		mtx_unlock(&dq_execguard_mtx);
		dq_execguard_watch_free(nw, n);
		return (EPERM);
	}
	nold = dq_execguard_nwatch;
	memcpy(old, dq_execguard_watch, nold * sizeof(old[0]));
	memcpy(dq_execguard_watch, nw, n * sizeof(nw[0]));
	dq_execguard_nwatch = n;
	mtx_unlock(&dq_execguard_mtx);
	dq_execguard_watch_free(old, nold);
	return (0);
}

/* A removed jail leaves the watch list (its entry would match nothing). */
static int
dq_execguard_jail_remove(void *obj, void *data __unused)
{
	struct dq_execguard_watched gone[DQ_EXECGUARD_WATCH_MAX];
	struct prison *pr;
	u_int i, j, ngone;

	pr = obj;
	ngone = 0;
	mtx_lock(&dq_execguard_mtx);
	for (i = j = 0; i < dq_execguard_nwatch; i++) {
		if (dq_execguard_watch[i].pr == pr)
			gone[ngone++] = dq_execguard_watch[i];
		else
			dq_execguard_watch[j++] = dq_execguard_watch[i];
	}
	dq_execguard_nwatch = j;
	mtx_unlock(&dq_execguard_mtx);
	dq_execguard_watch_free(gone, ngone);
	return (0);
}

/*
 * The queue is dying (dq_queue_die, right after it set CLOSING): its
 * tokens die, and if it is the guard queue the binding ends.  New readers
 * find no guard; the epoch wait lets every reader that loaded the pointer
 * take its reference (and see CLOSING) before the binding's reference
 * goes.  New binds wait out the teardown with EBUSY.
 */
void
dq_exec_queue_dying(struct dq_queue *q)
{
	struct dq_execguard_watched old[DQ_EXECGUARD_WATCH_MAX];
	pid_t pid;
	u_int nold;
	bool was;

	dq_exec_tokens_die(q);
	nold = 0;
	mtx_lock(&dq_execguard_mtx);
	was = dq_execguard_q == q;
	if (was) {
		atomic_store_rel_ptr((volatile uintptr_t *)&dq_execguard_q,
		    (uintptr_t)NULL);
		atomic_store_rel_int(&dq_execguard_armed, 0);
		pid = dq_execguard_pid;
		dq_execguard_proc = NULL;
		dq_execguard_pid = 0;
		dq_execguard_draining = true;
		nold = dq_execguard_nwatch;
		memcpy(old, dq_execguard_watch, nold * sizeof(old[0]));
		dq_execguard_nwatch = 0;
	}
	mtx_unlock(&dq_execguard_mtx);
	if (!was)
		return;
	SDT_PROBE1(execguard, , , guard__death, pid);
	epoch_wait_preempt(dq_execguard_epoch);
	dq_execguard_watch_free(old, nold);
	mtx_lock(&dq_execguard_mtx);
	dq_execguard_draining = false;
	mtx_unlock(&dq_execguard_mtx);
	dq_queue_rele(q);	/* the binding's */
}

static int
dq_execguard_sysctl_bound(SYSCTL_HANDLER_ARGS)
{
	int v;

	mtx_lock(&dq_execguard_mtx);
	v = dq_execguard_q != NULL ? 1 : 0;
	mtx_unlock(&dq_execguard_mtx);
	return (sysctl_handle_int(oidp, &v, 0, req));
}
SYSCTL_PROC(_kern_dq_execguard, OID_AUTO, bound,
    CTLTYPE_INT | CTLFLAG_RD | CTLFLAG_MPSAFE, NULL, 0,
    dq_execguard_sysctl_bound, "I", "An exec guard queue is bound");

static int
dq_execguard_sysctl_pid(SYSCTL_HANDLER_ARGS)
{
	int v;

	mtx_lock(&dq_execguard_mtx);
	v = dq_execguard_q != NULL ? dq_execguard_pid : 0;
	mtx_unlock(&dq_execguard_mtx);
	/* The guard is in prison0 (4.3 item 4): not shown inside a jail. */
	if (jailed(req->td->td_ucred))
		v = 0;
	return (sysctl_handle_int(oidp, &v, 0, req));
}
SYSCTL_PROC(_kern_dq_execguard, OID_AUTO, pid,
    CTLTYPE_INT | CTLFLAG_RD | CTLFLAG_MPSAFE, NULL, 0,
    dq_execguard_sysctl_pid, "I", "The exec guard's pid (0: none)");

/*
 * TOKEN_INFO (guard only, also while prepared): a token's state and its
 * owner as minted.
 */
int
dq_exec_token_info(struct dq_queue *q, struct dq_attach_token_info *ti,
    struct thread *td)
{
	struct dq_exec_token *tk;
	struct dq_queue *tq;
	struct file *fp;
	int error;

	error = dq_execguard_check(q, td);
	if (error != 0)
		return (error);
	error = dq_exec_token_get(td, ti->dti_fd, &fp, &tk);
	if (error != 0)
		return (error);
	error = dq_exec_token_queue(tk, &tq);
	ti->dti_state = error == 0 ? DQ_TOKEN_LIVE : DQ_TOKEN_DEAD;
	if (tq != NULL)
		dq_queue_rele(tq);
	ti->dti_owner_pid = tk->tk_owner_pid;
	ti->dti_owner_jid = tk->tk_owner_jid;
	ti->dti_owner_coalition = tk->tk_owner_coalition;
	ti->dti_token_id = tk->tk_id;
	ti->dti_owner_token = tk->tk_owner_token;
	ti->dti_owner_nonce = tk->tk_owner_nonce;
	fdrop(fp, td);
	return (0);
}

void
dq_exec_init(void)
{

	mtx_init(&dq_execguard_mtx, "dq execguard", NULL, MTX_DEF);
	dq_execguard_epoch = epoch_alloc("dq execguard", EPOCH_PREEMPT);
	dq_execguard_osd_methods[PR_METHOD_REMOVE] = dq_execguard_jail_remove;
	dq_execguard_osd_slot = osd_jail_register(NULL,
	    dq_execguard_osd_methods);
}
