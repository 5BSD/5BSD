/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * DescriptorQueue: the exec guard (capability-broker-rules.md rev 3.1).
 *
 * The binding (4.3).  One queue at a time is the exec guard queue.  The
 * binder must own it, be in prison0 and stay there (its events carry host
 * names; dq_execguard_jail_attach), be unattached, share neither its
 * descriptor table nor its pwddesc, and be Core (P2_CAP_EXCLUDED) with
 * p_execguard, which an excluded exec whose authority carries
 * CAP_AUTH_ROLE_EXECGUARD sets, and its image must pass the Veriexec
 * floor; on a test kernel with test access (options DQ_TEST_OPEN,
 * debug.dq.unverified_open=1) root may bind instead of Core.  A binding
 * made with DQ_EXECGUARD_F_PREPARE is not consulted
 * until DQ_IOC_EXECGUARD_ARM.  The guard queue's ioctls (ARM, WATCH,
 * TOKEN_INFO, and the decision's) are refused with EPERM on any other
 * queue and to any process but the binder, compared by pointer and pid
 * because struct proc is type-stable.
 *
 * Lifetime.  A queue is pinned to its opener (dq_dev.c): it cannot reach a
 * child, survive an exec or be sent, and it dies when its owner exits,
 * execs or leaves a table or a working-directory state it shares
 * (DQRES_OWNER_GONE, five call sites: exit1, do_execve, fdunshare and
 * fdunshare_install, fork_norfproc's RFCFDG, pdunshare), whoever still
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
 * Nothing but the guard's ioctls read a token.  EXEC_FD with SEND_ONCE
 * opens a held exec's file for a token's Broker: when that Broker's root
 * is not the global root (a jailed or chrooted owner), only a file the
 * walk finds under that root (dq_exec_fd_reach).
 *
 * Decisions (4.2, 4.5, 4.7, 4.8).  dq is the exec hold's guard phase
 * (<sys/execpolicy.h>), active while a guard is bound.  An exec that is
 * not Core, not attached, not the guard's own child's first and in a
 * watched jail is posted to an armed guard as DQ_OP_EXEC_DECIDE with the
 * process, its credentials and the image (struct dq_exec_event and its
 * strings) and waits, catching signals, until the exec's one deadline.
 * The guard's reply is validated before the queue lock (the token, the
 * directories it names, the target against the token queue's credential:
 * dq_exec_reply_pre), so every refusal leaves the event pending.  ATTACH
 * is recorded and committed immediately before exec_new_vmspace().  A
 * guard that does not answer, or dies, lets the exec run (fail-open; the
 * required scopes that fail closed are the next slice), a full guard
 * queue waits for a slot within the same deadline, and the guard learns
 * how a decided exec ended (DQ_OP_EXEC_RESULT).  Rows 7-10 and 12 of 4.5
 * (required scopes, base mutes, the verdict cache) are not built yet; an
 * answer that asks for a MUTE is refused, so a guard never believes it
 * muted.
 *
 * Exec decisions of attached processes
 * (dq-supervision-follows-responsibility.md Part X).  A queue with
 * DQ_QF_EXECDECIDE decides the execs of the processes attached to it: dq
 * is also the exec hold's supervisor phase (EXEC_HOLD_PHASE_BROKER),
 * active while any queue has the bit (dq_queue_flags: one active
 * reference per flagged queue).  Such an exec is posted to its own queue
 * as DQ_OP_EXEC_DECIDE with DQ_EXEC_F_SUPERVISED, its names relative to
 * the queue owner's root (read from the queue's hold of the owner's
 * pwddesc, dq_queue_owner_pwd), and waits catching signals until the
 * exec's one deadline; the answer is PASS or DENY (EACCES, EPERM), and
 * no answer, a full queue at the deadline or a dead queue is EIO (fail
 * closed).  The reply is authorised by queue ownership, as every reply
 * is, and validated by the hold's kind (xh_flags & DQ_EXEC_F_SUPERVISED);
 * EXEC_FD serves the owner, against its own credential, a file found
 * under its root.  The guard decides unattached execs and the supervisor
 * attached ones, so no exec is decided twice (F6): the guard queue may
 * not set the bit, and a queue with it may not be bound as the guard's.
 *
 * Lock order: dq_execguard_mtx is taken with no dq lock held; q_mtx may be
 * taken under it (the bind's CLOSING test), never the reverse.  ta_mtx, an
 * anchor's, is a leaf.  A target's process lock is taken with no dq lock
 * held (the reply's p_canlaunchattach, the event's process facts).
 */

#include "opt_dq.h"

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/capsicum.h>
#include <sys/counter.h>
#include <sys/epoch.h>
#include <sys/execpolicy.h>
#include <sys/imgact.h>
#include <sys/mount.h>
#include <sys/namei.h>
#include <sys/syslog.h>
#include <sys/sysent.h>
#include <sys/tty.h>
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

#include <bsm/audit_token.h>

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
/* A decision (pid, verdict DQ_EXEC_* or 0 for none, EXECGUARD_R_*, errno). */
SDT_PROBE_DEFINE4(execguard, , , decision, "pid_t", "int", "int", "int");
/* A reply refused (event id, errno); a commit (pid, token id, errno). */
SDT_PROBE_DEFINE2(execguard, , , reply__refuse, "uint64_t", "int");
SDT_PROBE_DEFINE3(execguard, , , commit, "pid_t", "uint64_t", "int");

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

/*
 * The watch list, published whole: a decision reads it inside the execguard
 * epoch without a lock; a change (under dq_execguard_mtx) stores a new list
 * and frees the old one after an epoch wait.  NULL, or wl_all, watches
 * every prison.  Entries hold their prison; a removed jail's entry is
 * dropped, and a list whose entries are all gone watches nothing (it does
 * not fall back to every prison).
 */
struct dq_execguard_watched {
	struct prison	*pr;
	bool		 subjails;
};
struct dq_execguard_wlist {
	bool		 wl_all;
	u_int		 wl_n;
	struct dq_execguard_watched wl_w[DQ_EXECGUARD_WATCH_MAX];
};
static struct dq_execguard_wlist *dq_execguard_wl;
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
	uint64_t	 tk_owner_imageid;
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
	/*
	 * Really attached, never a pending follow (dq-supervision-follows-
	 * responsibility.md 3.2, L12): a Broker is a running image, and a
	 * follow exists only before a process's first exec.
	 */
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
		/* Really attached (L12): the caller is the queue owner. */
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
	/*
	 * The owner's image id (audit_token(3)), which TOKEN_INFO reports
	 * to the guard for its registration check (4.11).
	 */
	tk->tk_owner_imageid = td->td_ucred->cr_imageid;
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

bool
dq_execguard_lock_queue(struct dq_queue *q)
{

	mtx_lock(&dq_execguard_mtx);
	return (dq_execguard_q == q);
}

void
dq_execguard_unlock(void)
{

	mtx_unlock(&dq_execguard_mtx);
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
	/*
	 * The guard is in prison0 (4.3 item 4; L-5 of
	 * dq-supervision-follows-responsibility.md): its events carry host
	 * paths (dq_exec_global), which no jailed process may receive.  The
	 * first of the legitimacy checks, so that it covers the test-root
	 * binding too.  A bound or prepared guard cannot enter a jail later
	 * (dq_execguard_jail_attach).
	 */
	if (jailed(td->td_ucred)) {
		error = EPERM;
		goto out;
	}
	error = dq_execguard_legitimate(td);
	if (error != 0)
		goto out;
	PROC_LOCK(p);
	/* Really attached (L12): the caller is the guard queue's owner. */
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
		/*
		 * X-D8: a queue that decides its attached processes' execs
		 * is never the guard's (dq_queue_flags tests the binding
		 * under the same two locks).
		 */
		else if ((q->q_qflags & DQ_QF_EXECDECIDE) != 0)
			error = EBUSY;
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
		/* Execs ask the guard phase from here on (row 1). */
		exec_hold_set_active(EXEC_HOLD_PHASE_GUARD, true);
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

/* A list that is no longer published, after the epoch wait. */
static void
dq_execguard_wl_free(struct dq_execguard_wlist *wl)
{
	u_int i;

	if (wl == NULL)
		return;
	for (i = 0; i < wl->wl_n; i++)
		prison_free(wl->wl_w[i].pr);
	free(wl, M_DQ);
}

/* Publish wl (dq_execguard_mtx held); the old list is returned. */
static struct dq_execguard_wlist *
dq_execguard_wl_swap_locked(struct dq_execguard_wlist *wl)
{
	struct dq_execguard_wlist *old;

	mtx_assert(&dq_execguard_mtx, MA_OWNED);
	old = dq_execguard_wl;
	atomic_store_rel_ptr((volatile uintptr_t *)&dq_execguard_wl,
	    (uintptr_t)wl);
	return (old);
}

/* After a swap: no reader still sees old once this returns. */
static void
dq_execguard_wl_retire(struct dq_execguard_wlist *old)
{

	if (old == NULL)
		return;
	epoch_wait_preempt(dq_execguard_epoch);
	dq_execguard_wl_free(old);
}

int
dq_execguard_set_watch(struct dq_queue *q, const struct dq_execguard_watch *w,
    struct thread *td)
{
	struct dq_execguard_wlist *nw, *old;
	struct prison *pr;
	u_int i;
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
	nw = malloc(sizeof(*nw), M_DQ, M_WAITOK | M_ZERO);
	nw->wl_all = w->dgw_count == 0;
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
		nw->wl_w[nw->wl_n].pr = pr;
		nw->wl_w[nw->wl_n].subjails =
		    (w->dgw_flags[i] & DQ_WATCH_SUBJAILS) != 0;
		nw->wl_n++;
	}
	sx_sunlock(&allprison_lock);
	if (error != 0) {
		dq_execguard_wl_free(nw);
		return (error);
	}
	mtx_lock(&dq_execguard_mtx);
	if (dq_execguard_q != q) {
		/* The binding died meanwhile. */
		mtx_unlock(&dq_execguard_mtx);
		dq_execguard_wl_free(nw);
		return (EPERM);
	}
	old = dq_execguard_wl_swap_locked(nw);
	mtx_unlock(&dq_execguard_mtx);
	dq_execguard_wl_retire(old);
	return (0);
}

/*
 * The guard stays in prison0 (L-5): a bound or prepared guard may not
 * enter a jail, EPERM from jail_attach(2) (PR_METHOD_ATTACH, called before
 * the process changes; data is the attaching thread).  BIND refuses a
 * jailed caller, so with this the binder is in prison0 for the whole
 * binding.  No thread of the binder can enter a jail while another is
 * inside BIND: every attach path first single-threads the process at the
 * user boundary (prison_attach_thread_single, SINGLE_BOUNDARY), and
 * BIND's window has no interruptible sleep, so an attach either ends
 * before BIND starts (BIND then sees the jail) or waits until BIND has
 * published the binding (and is refused here).  This holds as long as
 * kern_jail.c keeps that single-threading.  The revert call kern_jail.c
 * makes after a refusal passes the old prison and is refused again,
 * which it ignores.
 */
static int
dq_execguard_jail_attach(void *obj __unused, void *data)
{
	struct thread *td;
	int error;

	td = data;
	mtx_lock(&dq_execguard_mtx);
	error = dq_execguard_q != NULL && dq_execguard_proc == td->td_proc &&
	    dq_execguard_pid == td->td_proc->p_pid ? EPERM : 0;
	mtx_unlock(&dq_execguard_mtx);
	return (error);
}

/*
 * A removed jail leaves the watch list: its entry would match nothing,
 * and it holds the prison.  The list stays a list (wl_all unchanged).
 */
static int
dq_execguard_jail_remove(void *obj, void *data __unused)
{
	struct dq_execguard_wlist *nw, *old;
	struct prison *pr;
	u_int i;
	bool listed;

	pr = obj;
	nw = malloc(sizeof(*nw), M_DQ, M_WAITOK | M_ZERO);
	mtx_lock(&dq_execguard_mtx);
	old = dq_execguard_wl;
	listed = false;
	for (i = 0; old != NULL && i < old->wl_n; i++)
		listed |= old->wl_w[i].pr == pr;
	if (!listed) {
		mtx_unlock(&dq_execguard_mtx);
		free(nw, M_DQ);
		return (0);
	}
	nw->wl_all = old->wl_all;
	for (i = 0; i < old->wl_n; i++) {
		if (old->wl_w[i].pr == pr)
			continue;
		/* The new list holds its own reference. */
		prison_hold(old->wl_w[i].pr);
		nw->wl_w[nw->wl_n++] = old->wl_w[i];
	}
	old = dq_execguard_wl_swap_locked(nw);
	mtx_unlock(&dq_execguard_mtx);
	dq_execguard_wl_retire(old);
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
	struct dq_execguard_wlist *old;
	pid_t pid __sdt_used;
	bool was;

	dq_exec_tokens_die(q);
	old = NULL;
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
		exec_hold_set_active(EXEC_HOLD_PHASE_GUARD, false);
		old = dq_execguard_wl_swap_locked(NULL);
	}
	mtx_unlock(&dq_execguard_mtx);
	if (!was)
		return;
	SDT_PROBE1(execguard, , , guard__death, pid);
	epoch_wait_preempt(dq_execguard_epoch);
	dq_execguard_wl_free(old);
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
	ti->dti_owner_imageid = tk->tk_owner_imageid;
	fdrop(fp, td);
	return (0);
}

/*
 * Decisions
 */

/*
 * The reasons of a decision: the rows of 4.5 and the failure rows of
 * 4.8.5 (the numbers dtrace-observability.md 5.7.3 assigns; 29 and 30 are
 * this slice's), each with its kern.dq.exec counter, from one list so the
 * probe and the counter cannot disagree.
 */
#define	DQ_EXEC_REASONS(X)						\
	X(CORE_SKIP, 1, core_skip, "Execs of Core images, never held")	\
	X(ENFORCE_OFF, 2, enforce_off,					\
	    "Execs run unheld: the test kernel's guard is not enforced")	\
	X(ATTACHED, 3, attached,					\
	    "Execs of attached processes, their Broker's to decide")	\
	X(GUARDCHILD, 4, guardchild,					\
	    "First execs of the guard's own children")			\
	X(UNWATCHED, 5, unwatched, "Execs in jails the guard does not watch") \
	X(NOGUARD, 10, noguard,						\
	    "Execs while the guard is prepared or dying")		\
	X(FAILOPEN, 11, failopen,					\
	    "Execs that ran without the guard's answer")		\
	X(POSTED, 14, posted, "Execs posted to the guard")		\
	X(HOLDCAP, 15, holdcap, "Execs refused at the caps")		\
	X(TIMEOUT, 16, timeout, "Decisions that reached the deadline")	\
	X(DEAD, 17, dead, "Decisions the guard's death ended")		\
	X(DEADLK, 19, deadlk, "Execs of a process holding the guard queue") \
	X(INTR, 20, intr, "Decisions a signal ended")			\
	X(REPLY_REFUSED, 23, reply_refused,				\
	    "Guard answers refused at the reply")			\
	X(ATTACH_COMMIT, 29, attach_commit, "Execs attached at their commit") \
	X(COMMIT_REFUSED, 30, commit_refused,				\
	    "Attaches refused at the commit")

#define	DQ_EXEC_X_ENUM(n, v, s, d)	DQX_##n,
enum dq_exec_reason_idx { DQ_EXEC_REASONS(DQ_EXEC_X_ENUM) DQX_N };
#define	DQ_EXEC_X_CODE(n, v, s, d)	[DQX_##n] = v,
static const int dq_exec_reason_code[DQX_N] __sdt_used = {
	DQ_EXEC_REASONS(DQ_EXEC_X_CODE)
};
static counter_u64_t dq_exec_counters[DQX_N];

static SYSCTL_NODE(_kern_dq, OID_AUTO, exec, CTLFLAG_RD | CTLFLAG_MPSAFE, 0,
    "The exec guard's decisions");
#define	DQ_EXEC_X_SYSCTL(n, v, s, d)					\
	SYSCTL_COUNTER_U64(_kern_dq_exec, OID_AUTO, s, CTLFLAG_RD,	\
	    &dq_exec_counters[DQX_##n], d);
DQ_EXEC_REASONS(DQ_EXEC_X_SYSCTL)

static u_int dq_exec_args_max = 16384;
SYSCTL_UINT(_kern_dq, OID_AUTO, exec_args_max, CTLFLAG_RWTUN,
    &dq_exec_args_max, 0,
    "Bytes of argv and environment an exec decision carries at most");

static void
dq_exec_count(enum dq_exec_reason_idx r)
{

	counter_u64_add(dq_exec_counters[r], 1);
}

static void
dq_exec_decision(pid_t pid, int verdict, enum dq_exec_reason_idx r,
    int error)
{

	dq_exec_count(r);
	SDT_PROBE4(execguard, , , decision, pid, verdict,
	    dq_exec_reason_code[r], error);
}

/* Fail-open and fail-closed outcomes are logged, at most once a second. */
static struct timeval dq_exec_log_last;
static int dq_exec_log_pps;

static void
dq_exec_log(struct proc *p, const char *reason, bool denied)
{

	if (ppsratecheck(&dq_exec_log_last, &dq_exec_log_pps, 1))
		log(LOG_NOTICE, "execguard: %s pid %d: %s: %s\n", p->p_comm,
		    p->p_pid, reason, denied ? "denied" : "passed");
}

/*
 * A held exec as dq keeps it: the process (PHOLD, so it cannot finish
 * exiting while the guard's reply thread looks at it), the image and the
 * named file (referenced), the event's flags, and the guard's validated
 * answer once it came (moved in under the guard queue's lock).  The exec
 * thread holds one reference, the EXEC_DECIDE event another.
 */
struct dq_exec_ans {
	uint32_t	 xa_verdict;
	uint32_t	 xa_flags;		/* DQ_EXEC_A_* */
	int		 xa_errno;		/* DENY */
	struct dq_queue	*xa_tq;			/* ATTACH: the token's, held */
	uint64_t	 xa_token_id;
	struct file	*xa_rootfp;		/* ATTACH: held, or NULL */
	struct file	*xa_cwdfp;
};

struct dq_exec_hold {
	u_int		 xh_refs;
	struct proc	*xh_proc;
	struct vnode	*xh_vp;
	struct vnode	*xh_named;
	uint32_t	 xh_flags;		/* dxe_flags; DQ_EXEC_F_SUPERVISED:
						   the supervisor's hold */
	uint32_t	 xh_reach;		/* supervised: XH_REACH_*, the
						   files whose names the walk
						   found under the owner's
						   root at the post */
	struct dq_exec_ans *xh_ans;		/* the posting queue's q_mtx */
};
#define	XH_REACH_IMAGE		0x0001
#define	XH_REACH_NAMED		0x0002

/* What the exec phase keeps in imgp->broker_pending for the commit. */
struct dq_exec_pending {
	struct dq_queue	*xp_gq;			/* held: EXEC_RESULT's */
	uint64_t	 xp_event;
	struct dq_exec_ans *xp_ans;
	bool		 xp_attached;
};

static void
dq_exec_ans_free(struct dq_exec_ans *xa, struct thread *td)
{

	if (xa == NULL)
		return;
	if (xa->xa_rootfp != NULL)
		fdrop(xa->xa_rootfp, td);
	if (xa->xa_cwdfp != NULL)
		fdrop(xa->xa_cwdfp, td);
	if (xa->xa_tq != NULL)
		dq_queue_rele(xa->xa_tq);
	free(xa, M_DQ);
}

void
dq_exec_hold_ref(struct dq_exec_hold *xh)
{

	refcount_acquire(&xh->xh_refs);
}

/* With no dq lock held: PRELE takes the process lock. */
void
dq_exec_hold_rele(struct dq_exec_hold *xh)
{

	if (!refcount_release(&xh->xh_refs))
		return;
	dq_exec_ans_free(xh->xh_ans, curthread);
	if (xh->xh_named != NULL)
		vrele(xh->xh_named);
	vrele(xh->xh_vp);
	PRELE(xh->xh_proc);
	free(xh, M_DQ);
}

/* The guard queue, held, if one is bound, armed and not dying. */
static struct dq_queue *
dq_execguard_get(bool *boundp, uint64_t *ownerp)
{
	struct epoch_tracker et;
	struct dq_queue *q, *gq;

	gq = NULL;
	*boundp = false;
	*ownerp = 0;
	epoch_enter_preempt(dq_execguard_epoch, &et);
	q = (struct dq_queue *)atomic_load_acq_ptr(
	    (volatile uintptr_t *)&dq_execguard_q);
	if (q != NULL) {
		*boundp = true;
		*ownerp = q->q_owner_token;
		if (atomic_load_acq_int(&dq_execguard_armed) != 0) {
			DQ_LOCK(q);
			if ((q->q_flags & DQ_Q_CLOSING) == 0) {
				dq_queue_hold(q);
				gq = q;
			}
			DQ_UNLOCK(q);
		}
	}
	epoch_exit_preempt(dq_execguard_epoch, &et);
	return (gq);
}

/* Is a process in prison pr watched (row 6)?  Lock-free (the epoch). */
static bool
dq_execguard_watches(struct prison *pr)
{
	struct dq_execguard_wlist *wl;
	struct epoch_tracker et;
	u_int i;
	bool watched;

	epoch_enter_preempt(dq_execguard_epoch, &et);
	wl = (struct dq_execguard_wlist *)atomic_load_acq_ptr(
	    (volatile uintptr_t *)&dq_execguard_wl);
	watched = wl == NULL || wl->wl_all;
	for (i = 0; wl != NULL && i < wl->wl_n && !watched; i++) {
		if (wl->wl_w[i].pr == pr || (wl->wl_w[i].subjails &&
		    prison_ischild(wl->wl_w[i].pr, pr)))
			watched = true;
	}
	epoch_exit_preempt(dq_execguard_epoch, &et);
	return (watched);
}

/*
 * The event body
 */

struct dq_exec_strs {
	char		*s[8];		/* named .. interp, NUL-terminated */
	char		*freebuf[6];
	char		 jail[MAXHOSTNAMELEN];
};

#define	DQ_EXEC_S_NAMED		0
#define	DQ_EXEC_S_EXEC		1
#define	DQ_EXEC_S_IMAGE_G	2
#define	DQ_EXEC_S_NAMED_G	3
#define	DQ_EXEC_S_CWD_G		4
#define	DQ_EXEC_S_ROOT_G	5
#define	DQ_EXEC_S_JAIL		6
#define	DQ_EXEC_S_INTERP	7

/*
 * A name of vp into s[i]: its global name for the guard (rdir NULL), or,
 * for a supervised event, its name under rdir, the queue owner's root
 * (T6: a walk that fails closed, so a jailed owner never receives a name
 * outside its root); unknown (and flagged) on failure.  True when the
 * name was found.
 */
static bool
dq_exec_global(struct dq_exec_strs *st, int i, int fi, struct vnode *vp,
    struct vnode *rdir, uint32_t *flagsp)
{
	char *ret, *fb;
	int error;

	st->s[i] = __DECONST(char *, "");
	if (vp == NULL)
		return (false);
	error = rdir == NULL ? vn_fullpath_global(vp, &ret, &fb) :
	    dq_fullpath_under(vp, rdir, &ret, &fb);
	if (error != 0) {
		*flagsp |= DQ_EXEC_F_NAME_UNKNOWN;
		return (false);
	}
	st->s[i] = ret;
	st->freebuf[fi] = fb;
	return (true);
}

void
dq_exec_file_fill(struct dq_exec_file *df, const struct vattr *va,
    struct vnode *vp)
{
	struct mount *mp;
	uint64_t mflag;

	df->def_fsid = va->va_fsid;
	df->def_fileid = va->va_fileid;
	df->def_gen = va->va_gen;
	df->def_size = va->va_size;
	df->def_mtime_sec = va->va_mtime.tv_sec;
	df->def_mtime_nsec = va->va_mtime.tv_nsec;
	df->def_ctime_sec = va->va_ctime.tv_sec;
	df->def_ctime_nsec = va->va_ctime.tv_nsec;
	df->def_filerev = va->va_filerev;
	df->def_mode = (uint32_t)va->va_type == VDIR ? (S_IFDIR | va->va_mode) :
	    (S_IFREG | va->va_mode);
	df->def_uid = va->va_uid;
	df->def_gid = va->va_gid;
	df->def_flags = (uint32_t)va->va_flags;
	mp = vp->v_mount;
	if (mp != NULL) {
		mflag = mp->mnt_flag;
		/* Stable mounts (MNTK_STABLE_ATTR) come with the cache. */
		if ((mflag & MNT_USER) != 0)
			df->def_mntflags |= DQ_EXEC_MNT_USER;
		if ((mflag & MNT_LOCAL) != 0)
			df->def_mntflags |= DQ_EXEC_MNT_LOCAL;
		if ((mflag & MNT_NOSUID) != 0)
			df->def_mntflags |= DQ_EXEC_MNT_NOSUID;
		if ((mflag & MNT_RDONLY) != 0)
			df->def_mntflags |= DQ_EXEC_MNT_RDONLY;
	}
}

/*
 * Whole strings of [from, to) into out, at most cap bytes; true when some
 * did not fit.  Returns the bytes copied.
 */
static size_t
dq_exec_strings(char *out, const char *from, const char *to, size_t cap,
    bool *truncp)
{
	const char *p;
	size_t len, n;

	n = 0;
	*truncp = false;
	for (p = from; p < to; p += len) {
		len = strnlen(p, (size_t)(to - p)) + 1;
		if (n + len > cap) {
			*truncp = true;
			break;
		}
		memcpy(out + n, p, len);
		n += len;
	}
	return (n);
}

/*
 * Build the EXEC_DECIDE body: struct dq_exec_event, the strings, padded
 * to 8.  Sleeps (attributes, names); no lock is held.  At most
 * 768 + 8 * DQ_PATH_MAX + kern.dq.exec_args_max bytes.  gq is the queue
 * the event goes to.  ordir is NULL for the guard (global names); for a
 * supervised event it is the queue owner's root: the names are relative
 * to it, the files found under it are recorded in xh_reach, and the jail
 * is named as the owner's jail sees it: *oprp is that jail, held (the
 * caller passes it to the post and frees it), NULL for the guard.
 */
static void
dq_exec_body(struct thread *td, struct image_params *imgp,
    struct sysentvec *sv, const struct exec_elf_facts *ex,
    struct dq_queue *gq, struct vnode *ordir, struct dq_exec_hold *xh,
    char **bodyp, size_t *lenp, struct prison **oprp)
{
	struct mac_capability_proc_coalition co;
	audit_token_t rtok;
	struct dq_exec_strs st;
	struct dq_exec_event *de;
	struct image_args *args;
	struct session *sess;
	struct vattr nva;
	struct ucred *cred;
	struct prison *opr;
	struct proc *p;
	struct pwd *pwd;
	const char *envv;
	size_t argcap, lens[8], len, n, off;
	uint32_t flags;
	char *body;
	int i, jid;
	bool trunc;

	p = td->td_proc;
	cred = td->td_ucred;
	args = imgp->args;
	memset(&st, 0, sizeof(st));
	flags = ordir != NULL ? DQ_EXEC_F_SUPERVISED : 0;
	xh->xh_reach = 0;

	/* Names. */
	st.s[DQ_EXEC_S_NAMED] = __DECONST(char *,
	    imgp->broker_named_vp != NULL ? (imgp->broker_named != NULL ?
	    imgp->broker_named : "") : (args->fname != NULL ? args->fname :
	    ""));
	st.s[DQ_EXEC_S_EXEC] = __DECONST(char *,
	    imgp->execpath != NULL ? imgp->execpath : "");
	if (dq_exec_global(&st, DQ_EXEC_S_IMAGE_G, 0, imgp->vp, ordir,
	    &flags))
		xh->xh_reach |= XH_REACH_IMAGE;
	if (dq_exec_global(&st, DQ_EXEC_S_NAMED_G, 1, imgp->broker_named_vp,
	    ordir, &flags))
		xh->xh_reach |= XH_REACH_NAMED;
	pwd = pwd_hold(td);
	(void)dq_exec_global(&st, DQ_EXEC_S_CWD_G, 2, pwd->pwd_cdir, ordir,
	    &flags);
	(void)dq_exec_global(&st, DQ_EXEC_S_ROOT_G, 3, pwd->pwd_rdir, ordir,
	    &flags);
	pwd_drop(pwd);
	/*
	 * A supervised event names the jail as the owner's current jail sees
	 * it (R-16): q_owner_pr, held across the naming, since jail_attach
	 * moves it.  The id goes with the name (L6): a jail the owner's jail
	 * can see keeps its id, as ps(1) shows it there (ki_jid); one it
	 * cannot see (a process attached on the host, outside the jail the
	 * owner entered afterwards) has no name and id 0, so the id and the
	 * name always agree.  The event header's dc_jid follows the same rule
	 * (dq_event_enqueue_locked) against the same jail: the hold goes back
	 * in *oprp and rides on the posted event (ev_owner_pr), so an owner's
	 * jail_attach after this point cannot make the two disagree.
	 */
	opr = NULL;
	if (ordir != NULL) {
		DQ_LOCK(gq);
		opr = gq->q_owner_pr;
		prison_hold(opr);
		DQ_UNLOCK(gq);
	}
	jid = cred->cr_prison->pr_id;
	mtx_lock(&cred->cr_prison->pr_mtx);
	if (ordir == NULL)
		strlcpy(st.jail, cred->cr_prison->pr_name, sizeof(st.jail));
	else if (cred->cr_prison == opr || prison_ischild(opr,
	    cred->cr_prison))
		strlcpy(st.jail, prison_name(opr, cred->cr_prison),
		    sizeof(st.jail));
	else
		jid = 0;
	mtx_unlock(&cred->cr_prison->pr_mtx);
	st.s[DQ_EXEC_S_JAIL] = st.jail;
	st.s[DQ_EXEC_S_INTERP] = __DECONST(char *,
	    ex->interp != NULL ? ex->interp : "");
	len = sizeof(*de);
	for (i = 0; i < 8; i++) {
		lens[i] = strlen(st.s[i]);
		if (lens[i] >= DQ_PATH_MAX) {
			/* Longer than any name the ABI carries. */
			lens[i] = 0;
			flags |= DQ_EXEC_F_NAME_UNKNOWN;
		}
		len += lens[i] + 1;
	}
	/* argv and envp take what kern.dq.max_io leaves, up to their own cap. */
	argcap = dq_max_io > len + 8 ? MIN(dq_exec_args_max,
	    dq_max_io - len - 8) : 0;
	body = malloc(roundup2(len + argcap, 8), M_DQ, M_WAITOK | M_ZERO);
	de = (struct dq_exec_event *)body;
	off = sizeof(*de);
	for (i = 0; i < 8; i++) {
		memcpy(body + off, st.s[i], lens[i]);
		off += lens[i] + 1;
	}
	envv = exec_args_get_begin_envv(args);
	n = dq_exec_strings(body + off, args->begin_argv, envv, argcap, &trunc);
	de->dxe_argv_len = (uint32_t)n;
	if (trunc)
		flags |= DQ_EXEC_F_ARGS_TRUNC;
	off += n;
	argcap -= n;
	n = dq_exec_strings(body + off, envv, args->endp, argcap, &trunc);
	de->dxe_env_len = (uint32_t)n;
	if (trunc)
		flags |= DQ_EXEC_F_ENV_TRUNC;
	off += n;
	for (i = 0; i < 6; i++)
		free(st.freebuf[i], M_TEMP);

	de->dxe_version = DQ_EXEC_EVENT_VERSION;
	de->dxe_abi = (sv->sv_flags & SV_ABI_MASK) == SV_ABI_LINUX ?
	    DQ_EXEC_ABI_LINUX : DQ_EXEC_ABI_NATIVE;
	dq_exec_file_fill(&de->dxe_image, imgp->attr, imgp->vp);
	if (imgp->broker_named_vp != NULL) {
		vn_lock(imgp->broker_named_vp, LK_SHARED | LK_RETRY);
		if (VOP_GETATTR(imgp->broker_named_vp, &nva, cred) == 0)
			dq_exec_file_fill(&de->dxe_named, &nva,
			    imgp->broker_named_vp);
		/* At least: the script is writable by the caller (L-a). */
		if (VOP_ACCESS(imgp->broker_named_vp, VWRITE, cred, td) == 0)
			flags |= DQ_EXEC_F_NAMED_MUTABLE;
		VOP_UNLOCK(imgp->broker_named_vp);
		flags |= DQ_EXEC_F_NAMED_UNSTABLE;
	}
	/* DAC only, against the posting queue's credential (N7). */
	vn_lock(imgp->vp, LK_SHARED | LK_RETRY);
	if (VOP_ACCESS(imgp->vp, VREAD, gq->q_cred, td) != 0)
		flags |= DQ_EXEC_F_UNREADABLE;
	VOP_UNLOCK(imgp->vp);
	de->dxe_e_type = ex->e_type;
	de->dxe_e_machine = ex->e_machine;
	de->dxe_elf_flags = ex->flags;
	de->dxe_fctl0 = ex->fctl0;
	de->dxe_osrel = (uint32_t)ex->osrel;

	/* Every image is unstable until stable mounts are marked (cache). */
	flags |= DQ_EXEC_F_UNSTABLE;
	if ((imgp->interpreted & IMGACT_SHELL) != 0)
		flags |= DQ_EXEC_F_SCRIPT;
	if ((imgp->interpreted & IMGACT_BINMISC) != 0)
		flags |= DQ_EXEC_F_BINMISC;
	if ((imgp->broker_named_vp != NULL ? imgp->broker_named :
	    args->fname) == NULL)
		flags |= DQ_EXEC_F_FEXECVE | DQ_EXEC_F_NAMED_FD;
	if (imgp->credential_setid)
		flags |= DQ_EXEC_F_SETID;
	if ((imgp->imgp_flags & IMGP_MAC_WILL_TRANSITION) != 0)
		flags |= DQ_EXEC_F_TRANSITION;
	if ((imgp->authority_roles & CAP_AUTH_ROLE_DQ_SUPERVISOR) != 0)
		flags |= DQ_EXEC_F_SUPERVISOR_IMAGE;
	if (dq_proc_owns_queue(p))
		flags |= DQ_EXEC_F_QUEUE_OWNER;

	de->dxe_ruid = cred->cr_ruid;
	de->dxe_euid = cred->cr_uid;
	de->dxe_svuid = cred->cr_svuid;
	de->dxe_rgid = cred->cr_rgid;
	de->dxe_egid = cred->cr_gid;
	de->dxe_svgid = cred->cr_svgid;
	de->dxe_ngroups = (uint32_t)cred->cr_ngroups;
	for (i = 0; i < cred->cr_ngroups && i < 16; i++)
		de->dxe_groups[i] = cred->cr_groups[i];
	if (cred->cr_ngroups > 16)
		flags |= DQ_EXEC_F_GROUPS_TRUNC;
	de->dxe_jid = jid;
	de->dxe_tty = NODEV;
	de->dxe_parent_owner_token = p->p_dqbroker_token;
	de->dxe_deadline_ns = (uint64_t)sbttons(exec_hold_deadline(imgp));
	de->dxe_argc = (uint32_t)args->argc;
	de->dxe_envc = (uint32_t)args->envc;
	de->dxe_named_len = (uint32_t)lens[DQ_EXEC_S_NAMED];
	de->dxe_exec_len = (uint32_t)lens[DQ_EXEC_S_EXEC];
	de->dxe_image_global_len = (uint32_t)lens[DQ_EXEC_S_IMAGE_G];
	de->dxe_named_global_len = (uint32_t)lens[DQ_EXEC_S_NAMED_G];
	de->dxe_cwd_global_len = (uint32_t)lens[DQ_EXEC_S_CWD_G];
	de->dxe_root_global_len = (uint32_t)lens[DQ_EXEC_S_ROOT_G];
	de->dxe_jailname_len = (uint32_t)lens[DQ_EXEC_S_JAIL];
	de->dxe_interp_len = (uint32_t)lens[DQ_EXEC_S_INTERP];

	PROC_LOCK(p);
	if (P_CAP_EXCLUDED(p))
		flags |= DQ_EXEC_F_CORE_LAUNCHER;
	if ((p->p_flag & P_TRACED) != 0)
		flags |= DQ_EXEC_F_TRACED;
	de->dxe_pid = p->p_pid;
	de->dxe_ppid = p->p_pptr != NULL ? p->p_pptr->p_pid : 0;
	de->dxe_oppid = p->p_oppid;
	/* responsibility_set(2): the process's own pid when it is its own. */
	audit_token_responsible(p, &rtok);
	de->dxe_responsible_pid = audit_token_to_pid(&rtok);
	if (p->p_pgrp != NULL) {
		de->dxe_pgid = p->p_pgrp->pg_id;
		sess = p->p_pgrp->pg_session;
		SESS_LOCK(sess);
		de->dxe_sid = sess->s_sid;
		strlcpy(de->dxe_login, sess->s_login, sizeof(de->dxe_login));
		if ((p->p_flag & P_CONTROLT) != 0 && sess->s_ttyp != NULL)
			de->dxe_tty = tty_udev(sess->s_ttyp);
		SESS_UNLOCK(sess);
	}
	if (mac_capability_proc_coalition(p, &co)) {
		de->dxe_coalition = co.id;
		de->dxe_responsible_coalition = co.responsible_id;
	}
	PROC_UNLOCK(p);
	de->dxe_flags = flags;
	xh->xh_flags = flags;
	*bodyp = body;
	*lenp = roundup2(off, 8);
	*oprp = opr;
}

/*
 * The exec phase
 */

/*
 * Admission's first question (4.8.4): may the guard hold this exec at all?
 * Not PID 1's, not that of a process excluded now (a Core exec is never
 * held; an excluded launcher's child whose exec is not Core reserves at
 * the take), not that of an attached or follow-pending process (row 4:
 * its own supervisor decides; a follow-pending exec runs as attached,
 * dq-supervision-follows-responsibility.md 3.2 L5).  Lock-free.
 */
static bool
dq_exec_admit_wants(struct thread *td)
{
	struct proc *p;

	p = td->td_proc;
	return (p != initproc &&
	    (atomic_load_int(&p->p_flag2) & P2_CAP_EXCLUDED) == 0 &&
	    !DQRES_EXEC_AS_ATTACHED_UNLOCKED(p));
}

/*
 * Admission's question when the caps are full: will this exec run whatever
 * its image, by a row that needs no image (4.5)?  Row 3 (enforcement off),
 * row 5 (the guard's child; a set-id exec of it is held after all and
 * reserves at the take), row 6 (a prison the guard does not watch), rows 1
 * and 11 (no armed guard).  Rows 2 and 4 are admission's own (a process
 * excluded now, an attached or follow-pending one).  Lock-free but for the
 * binding's epoch.
 */
static bool
dq_exec_admit_exempt(struct thread *td)
{
	struct proc *p;
	uint64_t owner;
	bool bound, exempt;
	struct dq_queue *gq;

	if (!execguard_enforced())
		return (true);
	p = td->td_proc;
	gq = dq_execguard_get(&bound, &owner);
	if (gq == NULL)
		exempt = true;
	else if (p->p_dqbroker_token != 0 && p->p_dqbroker_token == owner)
		exempt = true;
	else
		exempt = !dq_execguard_watches(td->td_ucred->cr_prison);
	if (gq != NULL)
		dq_queue_rele(gq);
	return (exempt);
}

static int
dq_exec_decide(struct thread *td, struct image_params *imgp,
    struct sysentvec *sv, const struct exec_elf_facts *ex, bool *keepp)
{
	struct dq_exec_pending *xp;
	struct dq_exec_hold *xh;
	struct dq_exec_ans *xa;
	struct dq_queue *gq;
	struct dq_data *reply;
	struct prison *opr;
	struct proc *p;
	uint64_t event, owner;
	sbintime_t deadline;
	size_t len;
	char *body;
	int error, verdict;
	bool attached, bound, missed;

	p = td->td_proc;
	*keepp = false;
	/* Row 2: Core is never held. */
	if (imgp->cap_will_exclude) {
		dq_exec_decision(p->p_pid, 0, DQX_CORE_SKIP, 0);
		return (0);
	}
	/* Row 3: a test kernel booted with security.execguard.enforce=0. */
	if (!execguard_enforced()) {
		dq_exec_decision(p->p_pid, 0, DQX_ENFORCE_OFF, 0);
		return (0);
	}
	/*
	 * Row 4: an attached process's exec is its Broker's (DQ_ROP_EXEC), and
	 * so is a follow-pending one's, which attaches at its commit
	 * (dq-supervision-follows-responsibility.md 3.2, 6.6): never the
	 * guard's.
	 */
	PROC_LOCK(p);
	attached = dqres_exec_as_attached(p);
	PROC_UNLOCK(p);
	if (attached) {
		dq_exec_decision(p->p_pid, 0, DQX_ATTACHED, 0);
		return (0);
	}
	gq = dq_execguard_get(&bound, &owner);
	/* Row 5: the guard's own child, once, never across set-id. */
	if (bound && p->p_dqbroker_token != 0 &&
	    p->p_dqbroker_token == owner && !imgp->credential_setid) {
		dq_exec_decision(p->p_pid, 0, DQX_GUARDCHILD, 0);
		error = 0;
		goto out;
	}
	/* Row 6: a jail the guard does not watch (no required scope yet). */
	if (bound && !dq_execguard_watches(td->td_ucred->cr_prison)) {
		dq_exec_decision(p->p_pid, 0, DQX_UNWATCHED, 0);
		error = 0;
		goto out;
	}
	/* Row 11: bound, but prepared or dying. */
	if (gq == NULL) {
		dq_exec_decision(p->p_pid, 0, DQX_NOGUARD, 0);
		dq_exec_count(DQX_FAILOPEN);
		dq_exec_log(p, "no guard", false);
		return (0);
	}

	/*
	 * Row 13: the caps, then the post.  The take refuses an exec whose
	 * admission reached the deadline (EACCES, holdcap), and for one that
	 * admission let through without room counts it against the global
	 * cap at once and waits within the deadline for its buckets (EACCES
	 * at the deadline or with the global cap full); a signal there ends
	 * the exec as one during the wait below does.  The wait holds gq's
	 * reference, which only keeps the queue's memory: a guard that dies
	 * meanwhile fails its pending decisions, whose room going back wakes
	 * this wait.
	 */
	error = exec_hold_take(imgp);
	if (error == EINTR || error == ERESTART) {
		dq_exec_decision(p->p_pid, 0, DQX_INTR, error);
		goto out;
	}
	if (error != 0) {
		dq_exec_decision(p->p_pid, 0, DQX_HOLDCAP, error);
		dq_exec_log(p, "hold caps", true);
		goto out;
	}
	xh = malloc(sizeof(*xh), M_DQ, M_WAITOK | M_ZERO);
	refcount_init(&xh->xh_refs, 1);
	PHOLD(p);
	xh->xh_proc = p;
	vref(imgp->vp);
	xh->xh_vp = imgp->vp;
	if (imgp->broker_named_vp != NULL) {
		vref(imgp->broker_named_vp);
		xh->xh_named = imgp->broker_named_vp;
	}
	dq_exec_body(td, imgp, sv, ex, gq, NULL, xh, &body, &len, &opr);
	MPASS(opr == NULL);
	deadline = exec_hold_deadline(imgp);
	dq_exec_count(DQX_POSTED);
	error = dq_event_post_wait_exec(gq, body, len, td, deadline, xh, NULL,
	    0, &reply, &event, &missed);
	free(body, M_DQ);
	dq_reply_free(reply);
	xa = NULL;
	if (error == 0) {
		/* The answer moved in at the reply, under the queue's lock. */
		DQ_LOCK(gq);
		xa = xh->xh_ans;
		xh->xh_ans = NULL;
		DQ_UNLOCK(gq);
		KASSERT(xa != NULL, ("dq: an EXEC_DECIDE reply without an "
		    "answer"));
		if (xa == NULL)
			error = EIO;
	}
	dq_exec_hold_rele(xh);
	switch (error) {
	case 0:
		break;
	case EDEADLK:
		dq_exec_decision(p->p_pid, 0, DQX_DEADLK, EACCES);
		dq_exec_log(p, "holds the guard queue", true);
		error = EACCES;
		goto out;
	case EINTR:
	case ERESTART:
		/*
		 * A signal: EXEC_DECIDE changes nothing, delivered or not,
		 * so under SA_RESTART execve(2) is restarted from the start
		 * (dq-delivered-mutation-wait: only a delivered mutation
		 * must not be); the guard's late answer finds no event.
		 */
		dq_exec_decision(p->p_pid, 0, DQX_INTR, error);
		goto out;
	default:
		/*
		 * EIO: the deadline passed, or the guard closed or died
		 * meanwhile; a full guard queue was waited for within the
		 * same deadline (D205).  Without a required scope the exec
		 * runs.  The post says which (missed): a guard that died
		 * before the deadline is "guard gone" however late this
		 * thread runs after it (debug.dq.exec_hold_pause point 4
		 * parks it here).
		 */
		DQ_FI_PAUSE(DQ_FI_EXEC_HOLD, 4);
		if (missed) {
			dq_exec_decision(p->p_pid, 0, DQX_TIMEOUT, 0);
			dq_exec_log(p, "timeout", false);
		} else {
			dq_exec_decision(p->p_pid, 0, DQX_DEAD, 0);
			dq_exec_log(p, "guard gone", false);
		}
		dq_exec_count(DQX_FAILOPEN);
		error = 0;
		goto out;
	}
	/* The answer: kept for the commit and the result. */
	verdict = (int)xa->xa_verdict;
	error = verdict == DQ_EXEC_DENY ? xa->xa_errno : 0;
	/* Counted as posted above. */
	SDT_PROBE4(execguard, , , decision, p->p_pid, verdict,
	    dq_exec_reason_code[DQX_POSTED], error);
	xp = malloc(sizeof(*xp), M_DQ, M_WAITOK | M_ZERO);
	xp->xp_gq = gq;
	gq = NULL;
	xp->xp_event = event;
	xp->xp_ans = xa;
	imgp->broker_pending = xp;
	*keepp = true;
out:
	if (gq != NULL)
		dq_queue_rele(gq);
	return (error);
}

/*
 * The commit of an ATTACH, immediately before exec_new_vmspace().  The
 * token queue must still live (EACCES otherwise); every attach rule is
 * checked again on the tables the process will have, and only then are
 * they unshared and the process attached (dqres_exec_attach); the
 * open-directory rule refuses with EPERM.  On an error the exec fails
 * before its point of no return, and the process is unchanged.
 */
static int
dq_exec_commit(struct thread *td, struct image_params *imgp)
{
	struct dq_exec_pending *xp;
	struct dq_exec_ans *xa;
	struct proc *p;
	bool closing;
	int error;

	xp = imgp->broker_pending;
	if (xp == NULL || xp->xp_ans->xa_verdict != DQ_EXEC_ATTACH)
		return (0);
	/*
	 * Row 2: a Core exec is never held.  The process may still carry
	 * P2_CAP_EXCLUDED, from an excluded launcher (DQ_EXEC_F_CORE_LAUNCHER):
	 * the attach clears it, as 4.15 says.
	 */
	KASSERT(!imgp->cap_will_exclude,
	    ("dq_exec_commit: process %d's exec is Core", td->td_proc->p_pid));
	xa = xp->xp_ans;
	p = td->td_proc;
#ifdef DQ_FAULT_INJECTION
	dq_faultinj_exec_commit_park();
#endif
	DQ_LOCK(xa->xa_tq);
	closing = (xa->xa_tq->q_flags & DQ_Q_CLOSING) != 0;
	DQ_UNLOCK(xa->xa_tq);
	if (closing) {
		error = EACCES;
		goto refused;
	}
	/*
	 * dqres_exec_attach() unshares the tables, as the exec would at
	 * once, after it checked the copies: a refusal changes nothing.
	 */
	error = dq_queue_exec_attach(xa->xa_tq, td, &xa->xa_cwdfp,
	    &xa->xa_rootfp, (xa->xa_flags & DQ_EXEC_A_NODIRS) != 0 ?
	    DQ_ATTACH_F_NODIRS : 0);
	if (error != 0) {
		if (error != EPERM)
			error = EACCES;
		goto refused;
	}
	xp->xp_attached = true;
	dq_exec_count(DQX_ATTACH_COMMIT);
	SDT_PROBE3(execguard, , , commit, p->p_pid, xa->xa_token_id, 0);
	return (0);
refused:
	dq_exec_count(DQX_COMMIT_REFUSED);
	SDT_PROBE3(execguard, , , commit, p->p_pid, xa->xa_token_id, error);
	dq_exec_log(p, "attach refused at the commit", true);
	return (error);
}

/* How a decided exec ended, to the guard (no reply). */
static void
dq_exec_result(struct image_params *imgp, int error)
{
	struct dq_exec_pending *xp;
	struct dq_exec_result res;

	xp = imgp->broker_pending;
	if (xp == NULL)
		return;
	memset(&res, 0, sizeof(res));
	res.dxr_event = xp->xp_event;
	res.dxr_errno = error;
	if (xp->xp_attached) {
		res.dxr_flags |= DQ_EXEC_R_ATTACHED;
		res.dxr_token_id = xp->xp_ans->xa_token_id;
	}
	dq_event_post_nowait(xp->xp_gq, NULL, DQ_OP_EXEC_RESULT, &res,
	    sizeof(res), curthread);
}

static void
dq_exec_drop(struct image_params *imgp)
{
	struct dq_exec_pending *xp;

	xp = imgp->broker_pending;
	if (xp == NULL)
		return;
	imgp->broker_pending = NULL;
	dq_exec_ans_free(xp->xp_ans, curthread);
	dq_queue_rele(xp->xp_gq);
	free(xp, M_DQ);
}

static const struct exec_hold_ops dq_exec_hold_ops = {
	.eho_decide = dq_exec_decide,
	.eho_commit = dq_exec_commit,
	.eho_result = dq_exec_result,
	.eho_drop = dq_exec_drop,
	.eho_admit_wants = dq_exec_admit_wants,
	.eho_admit_exempt = dq_exec_admit_exempt,
};

/*
 * Exec decisions of attached processes (Part X, the exec hold's phase
 * EXEC_HOLD_PHASE_BROKER)
 */

/* kern.dq.execdecide.*: one counter per outcome, and the probe's reason. */
#define	DQ_XD_REASONS(X)						\
	X(POSTED, 1, posted,						\
	    "Execs of attached processes posted to their own queue")	\
	X(SKIPPED, 2, skipped,						\
	    "Execs of processes attached to the guard queue, not decided") \
	X(DENIED, 3, denied, "Execs their supervisor denied")		\
	X(TIMEOUT, 4, timeout,						\
	    "Exec decisions that reached the deadline (EIO)")		\
	X(DEAD, 5, dead,						\
	    "Exec decisions ended by their queue's death (EIO)")	\
	X(REFUSED_PREPOST, 6, refused_prepost,				\
	    "Launched execs refused before the post (EACCES, EPERM)")	\
	X(CAPPED, 7, capped, "Execs refused at the hold caps (EACCES)")	\
	X(REPLY_REFUSED, 8, reply_refused,				\
	    "Supervisor answers refused at the reply (EINVAL)")

#define	DQ_XD_X_ENUM(n, v, s, d)	DQXD_##n,
enum dq_xd_reason_idx { DQ_XD_REASONS(DQ_XD_X_ENUM) DQXD_N };
#define	DQ_XD_X_CODE(n, v, s, d)	[DQXD_##n] = v,
static const int dq_xd_reason_code[DQXD_N] __sdt_used = {
	DQ_XD_REASONS(DQ_XD_X_CODE)
};
static counter_u64_t dq_xd_counters[DQXD_N];

static SYSCTL_NODE(_kern_dq, OID_AUTO, execdecide,
    CTLFLAG_RD | CTLFLAG_MPSAFE, 0,
    "The exec decisions of attached processes (DQ_QF_EXECDECIDE)");
#define	DQ_XD_X_SYSCTL(n, v, s, d)					\
	SYSCTL_COUNTER_U64(_kern_dq_execdecide, OID_AUTO, s, CTLFLAG_RD, \
	    &dq_xd_counters[DQXD_##n], d);
DQ_XD_REASONS(DQ_XD_X_SYSCTL)

/*
 * A supervised decision (pid, verdict DQ_EXEC_* or 0 for none, the
 * DQ_XD_REASONS code or 0 for an answer, the exec's errno).
 */
SDT_PROBE_DEFINE4(execguard, , , broker__decision, "pid_t", "int", "int",
    "int");

/* r: the outcome counted, or DQXD_N for an answer that counts as posted. */
static void
dq_xd_decision(pid_t pid, int verdict, enum dq_xd_reason_idx r, int error)
{

	if (r != DQXD_N)
		counter_u64_add(dq_xd_counters[r], 1);
	SDT_PROBE4(execguard, , , broker__decision, pid, verdict,
	    r != DQXD_N ? dq_xd_reason_code[r] : 0, error);
}

/* What the phase keeps in imgp->supervised_pending. */
struct dq_xd_pending {
	struct dq_queue	*xd_q;			/* held: EXEC_RESULT's */
	uint64_t	 xd_event;
	bool		 xd_follow;		/* a launched process's exec */
};

/*
 * The binding whose queue may decide p's exec: its attachment's, or, for
 * a process launched for a binding and not yet attached (pending its
 * exec's commit), that binding (*followp).  Not held.  Read without a lock
 * by p's own thread: p_pd and its record change only while p is
 * single-threaded (its exec, RFCFDG, pdunshare) and the record holds its
 * binding for the pwddesc's life, the follow pointer by R-D9's release
 * order.
 */
static struct dqres_binding *
dq_xd_binding(struct proc *p, bool *followp)
{
	struct pwddesc *pdp;
	struct dqres *dr;

	*followp = false;
	pdp = atomic_load_ptr(&p->p_pd);
	dr = pdp != NULL ? atomic_load_ptr(&pdp->pd_dqres) : NULL;
	if (dr != NULL)
		return (dr->dr_binding);
	*followp = true;
	return (dqres_follow_binding(p));
}

/*
 * The queue that decides td's exec: one with DQ_QF_EXECDECIDE that is not
 * the guard queue (X-D8), or NULL.  Lock-free: a set or a clear applies
 * to execs that start after it returned (X-D2).
 */
static struct dq_queue *
dq_xd_queue(struct thread *td, bool *followp, bool *guardp)
{
	struct dqres_binding *b;
	struct dq_queue *q;

	*guardp = false;
	b = dq_xd_binding(td->td_proc, followp);
	if (b == NULL)
		return (NULL);
	q = dq_binding_queue(b);
	if ((atomic_load_acq_int(&q->q_qflags) & DQ_QF_EXECDECIDE) == 0)
		return (NULL);
	/*
	 * The guard queue never has the bit (EINVAL to set it on the bound
	 * guard queue, EBUSY to bind a queue with it, both under
	 * dq_execguard_mtx and q_mtx): with these lock-free reads only a
	 * clear and a bind made in between, during this exec, can show it
	 * here.  Such a queue's processes keep the path lookups alone (R-10).
	 */
	if (q == (struct dq_queue *)atomic_load_acq_ptr(
	    (volatile uintptr_t *)&dq_execguard_q)) {
		*guardp = true;
		return (NULL);
	}
	return (q);
}

/* Admission (X-D5): reserve for an exec its own queue decides.  Lock-free. */
static bool
dq_xd_admit_wants(struct thread *td)
{
	bool follow, guard;

	return (dq_xd_queue(td, &follow, &guard) != NULL);
}

/*
 * The decision (X-D1..X-D5): in the exec'ing thread, the image unlocked,
 * no lock held.  A launched process's exec first passes the follow
 * commit's checks 1-4, so a controller that may not take the process
 * never sees its exec (6.3).  Then the caps (Q14), the owner's root (a
 * queue that died meanwhile is EIO, or EACCES for a launch), the body,
 * named under that root, and the post, waited for, catching signals,
 * until the exec's one deadline (DQ_QF_NODEADLINE does not apply, Q12).
 * PASS runs the exec, DENY fails it with the errno; no answer by the
 * deadline, a full queue at it, or the queue's death is EIO: fail closed.
 */
static int
dq_xd_decide(struct thread *td, struct image_params *imgp,
    struct sysentvec *sv, const struct exec_elf_facts *ex, bool *keepp)
{
	struct dq_xd_pending *xp;
	struct dq_exec_hold *xh;
	struct dq_exec_ans *xa;
	struct dqres_binding *b;
	struct dq_queue *q;
	struct dq_data *reply;
	struct prison *opr;
	struct proc *p;
	struct pwd *opwd;
	uint64_t event;
	sbintime_t deadline;
	size_t len;
	char *body;
	int error, verdict;
	bool follow, guard, missed;

	p = td->td_proc;
	*keepp = false;
	q = dq_xd_queue(td, &follow, &guard);
	if (q == NULL) {
		if (guard)
			dq_xd_decision(p->p_pid, 0, DQXD_SKIPPED, 0);
		return (0);
	}
	/* F4: an attached or launched exec selects no authority. */
	KASSERT(!imgp->cap_will_exclude, ("dq: process %d's supervised exec "
	    "is Core", p->p_pid));
	if (follow) {
		b = dqres_follow_binding(p);
		error = dqres_follow_precheck(td, b);
		if (error != 0) {
			dq_xd_decision(p->p_pid, 0, DQXD_REFUSED_PREPOST,
			    error);
			return (error);
		}
	}
	error = exec_hold_take(imgp);
	if (error != 0) {
		/* EACCES at the caps; EINTR, ERESTART for a signal. */
		dq_xd_decision(p->p_pid, 0, error == EACCES ? DQXD_CAPPED :
		    DQXD_N, error);
		return (error);
	}
	if (dq_queue_owner_pwd(q, &opwd) != 0) {
		error = follow ? EACCES : EIO;
		dq_xd_decision(p->p_pid, 0, DQXD_DEAD, error);
		return (error);
	}
	xh = malloc(sizeof(*xh), M_DQ, M_WAITOK | M_ZERO);
	refcount_init(&xh->xh_refs, 1);
	PHOLD(p);
	xh->xh_proc = p;
	vref(imgp->vp);
	xh->xh_vp = imgp->vp;
	if (imgp->broker_named_vp != NULL) {
		vref(imgp->broker_named_vp);
		xh->xh_named = imgp->broker_named_vp;
	}
	dq_exec_body(td, imgp, sv, ex, q, opwd->pwd_rdir, xh, &body, &len,
	    &opr);
	pwd_drop(opwd);
	/*
	 * The jail is named; an owner's jail_attach here moves q_owner_pr
	 * before the post (debug.dq.exec_hold_pause point 5): the post names
	 * dc_jid against opr, the jail the body used.
	 */
	DQ_FI_PAUSE(DQ_FI_EXEC_HOLD, 5);
	deadline = exec_hold_deadline(imgp);
	dq_xd_decision(p->p_pid, 0, DQXD_POSTED, 0);
	error = dq_event_post_wait_exec(q, body, len, td, deadline, xh, opr,
	    follow ? DQ_CALLER_F_FOLLOW : DQ_CALLER_F_ATTACHED, &reply,
	    &event, &missed);
	free(body, M_DQ);
	if (opr != NULL)
		prison_free(opr);
	dq_reply_free(reply);
	xa = NULL;
	if (error == 0) {
		/* The answer moved in at the reply, under the queue's lock. */
		DQ_LOCK(q);
		xa = xh->xh_ans;
		xh->xh_ans = NULL;
		DQ_UNLOCK(q);
		KASSERT(xa != NULL, ("dq: a supervised EXEC_DECIDE reply "
		    "without an answer"));
		if (xa == NULL)
			error = EIO;
	}
	dq_exec_hold_rele(xh);
	/*
	 * L5: the outcome is classified by what ended the post, never by the
	 * clock read here, which a thread that runs late would put past the
	 * deadline (debug.dq.exec_hold_pause point 3 parks it here).
	 */
	DQ_FI_PAUSE(DQ_FI_EXEC_HOLD, 3);
	switch (error) {
	case 0:
		break;
	case EINTR:
	case ERESTART:
		/* Nothing was decided: a restart posts again. */
		dq_xd_decision(p->p_pid, 0, DQXD_N, error);
		return (error);
	default:
		/*
		 * EIO at the deadline (unanswered, or the queue full until
		 * it) is a timeout.  Otherwise the queue closed or died:
		 * dead, as is EDEADLK, a process that holds its own
		 * controller's queue, which ATTACH refuses.  Fail closed.
		 */
		dq_xd_decision(p->p_pid, 0, missed ? DQXD_TIMEOUT : DQXD_DEAD,
		    EIO);
		return (EIO);
	}
	verdict = (int)xa->xa_verdict;
	error = verdict == DQ_EXEC_DENY ? xa->xa_errno : 0;
	dq_exec_ans_free(xa, td);
	dq_xd_decision(p->p_pid, verdict, verdict == DQ_EXEC_DENY ?
	    DQXD_DENIED : DQXD_N, error);
	/* Kept for EXEC_RESULT, which reports how the exec ended. */
	xp = malloc(sizeof(*xp), M_DQ, M_WAITOK | M_ZERO);
	dq_queue_hold(q);
	xp->xd_q = q;
	xp->xd_event = event;
	xp->xd_follow = follow;
	imgp->supervised_pending = xp;
	*keepp = true;
	return (error);
}

/* Nothing to commit: a launch's attach is the follow commit's. */
static int
dq_xd_commit(struct thread *td __unused, struct image_params *imgp __unused)
{

	return (0);
}

/* How a decided exec ended, to its supervisor (no reply). */
static void
dq_xd_result(struct image_params *imgp, int error)
{
	struct dq_xd_pending *xp;
	struct dq_exec_result res;

	xp = imgp->supervised_pending;
	if (xp == NULL)
		return;
	memset(&res, 0, sizeof(res));
	res.dxr_event = xp->xd_event;
	res.dxr_errno = error;
	/* A launch that ran was attached at its commit (FOLLOW precedes). */
	if (xp->xd_follow && error == 0)
		res.dxr_flags |= DQ_EXEC_R_FOLLOWED;
	dq_event_post_nowait(xp->xd_q, NULL, DQ_OP_EXEC_RESULT, &res,
	    sizeof(res), curthread);
}

static void
dq_xd_drop(struct image_params *imgp)
{
	struct dq_xd_pending *xp;

	xp = imgp->supervised_pending;
	if (xp == NULL)
		return;
	imgp->supervised_pending = NULL;
	dq_queue_rele(xp->xd_q);
	free(xp, M_DQ);
}

static const struct exec_hold_ops dq_xd_hold_ops = {
	.eho_decide = dq_xd_decide,
	.eho_commit = dq_xd_commit,
	.eho_result = dq_xd_result,
	.eho_drop = dq_xd_drop,
	.eho_admit_wants = dq_xd_admit_wants,
};

/*
 * The guard's requests on a held exec
 */

/* The held exec of the delivered EXEC_DECIDE id, referenced; ENOENT. */
static int
dq_exec_find(struct dq_queue *q, uint64_t id, struct dq_exec_hold **xhp)
{
	struct dq_event_k key, *ev;
	int error;

	key.ev_hdr.de_id = id;
	DQ_LOCK(q);
	ev = RB_FIND(dq_inflight_tree, &q->q_inflight, &key);
	if (ev == NULL || ev->ev_hdr.de_op != DQ_OP_EXEC_DECIDE) {
		error = ENOENT;
	} else {
		dq_exec_hold_ref(ev->ev_xhold);
		*xhp = ev->ev_xhold;
		error = 0;
	}
	DQ_UNLOCK(q);
	return (error);
}

/*
 * The ATTACH rules of 4.8.1 for a token, against a held exec: the token's
 * queue, held, in *tqp, or the errno.  The queue must live with an owner
 * that may still be given processes (ESRCH) and not be the guard queue;
 * the exec may not be a MAC transition, a queue owner's, a
 * Broker-to-be's, a #! script's or a binmisc image's (EINVAL, as REPLY); the token queue's credential must be allowed to
 * supervise the process (EPERM).
 */
static int
dq_exec_attach_check(struct dq_queue *gq, struct dq_exec_hold *xh,
    struct dq_exec_token *tk, struct dq_queue **tqp)
{
	struct dq_queue *tq;
	int error;

	*tqp = NULL;
	error = dq_exec_token_queue(tk, &tq);
	if (error != 0)
		return (error);
	if (tq == gq)
		error = EINVAL;
	else if ((xh->xh_flags & (DQ_EXEC_F_TRANSITION | DQ_EXEC_F_QUEUE_OWNER |
	    DQ_EXEC_F_SUPERVISOR_IMAGE | DQ_EXEC_F_SCRIPT |
	    DQ_EXEC_F_BINMISC)) != 0)
		error = EINVAL;
	else {
		PROC_LOCK(xh->xh_proc);
		error = p_canlaunchattach(tq->q_cred, xh->xh_proc) != 0 ?
		    EPERM : 0;
		PROC_UNLOCK(xh->xh_proc);
	}
	if (error != 0) {
		dq_queue_rele(tq);
		return (error);
	}
	*tqp = tq;
	return (0);
}

/* 4.8.1's table, in order, for the answer a and the held exec xh. */
static int
dq_exec_answer_validate(struct dq_queue *gq, struct dq_exec_hold *xh,
    const struct dq_exec_answer *a, struct thread *td,
    struct dq_exec_ans **xap)
{
	struct dq_exec_token *tk;
	struct dq_exec_ans *xa;
	struct file *tfp;
	int error;

	*xap = NULL;
	if (a->dxa_verdict < DQ_EXEC_PASS || a->dxa_verdict > DQ_EXEC_DENY ||
	    (a->dxa_flags & ~DQ_EXEC_A_NODIRS) != 0 || a->dxa_pad0 != 0 ||
	    a->dxa_pad1 != 0 || a->dxa_spare != 0 || a->dxa_ttl_s != 0 ||
	    a->dxa_bootfd != -1)
		return (EINVAL);
	if (a->dxa_verdict == DQ_EXEC_DENY ?
	    (a->dxa_errno != EACCES && a->dxa_errno != EPERM) :
	    a->dxa_errno != 0)
		return (EINVAL);
	if (a->dxa_verdict != DQ_EXEC_ATTACH &&
	    (a->dxa_rootfd != -1 || a->dxa_cwdfd != -1 ||
	    a->dxa_tokenfd != -1 || a->dxa_flags != 0))
		return (EINVAL);
	xa = malloc(sizeof(*xa), M_DQ, M_WAITOK | M_ZERO);
	xa->xa_verdict = a->dxa_verdict;
	xa->xa_flags = a->dxa_flags;
	xa->xa_errno = a->dxa_errno;
	if (a->dxa_verdict != DQ_EXEC_ATTACH) {
		*xap = xa;
		return (0);
	}
	if ((xh->xh_flags & (DQ_EXEC_F_TRANSITION | DQ_EXEC_F_QUEUE_OWNER |
	    DQ_EXEC_F_SUPERVISOR_IMAGE | DQ_EXEC_F_SCRIPT |
	    DQ_EXEC_F_BINMISC)) != 0) {
		error = EINVAL;
		goto bad;
	}
	error = dq_exec_token_get(td, a->dxa_tokenfd, &tfp, &tk);
	if (error != 0) {
		error = EBADF;
		goto bad;
	}
	xa->xa_token_id = tk->tk_id;
	error = dq_exec_attach_check(gq, xh, tk, &xa->xa_tq);
	fdrop(tfp, td);
	if (error != 0)
		goto bad;
	/* Served starts of the token's queue, as DQ_IOC_ATTACH's (D169). */
	error = dq_attach_start_get(td, xa->xa_tq, a->dxa_cwdfd,
	    &cap_fchdir_rights, &xa->xa_cwdfp);
	if (error == 0)
		error = dq_attach_start_get(td, xa->xa_tq, a->dxa_rootfd,
		    &cap_fchroot_rights, &xa->xa_rootfp);
	if (error == 0 && xa->xa_rootfp != NULL && xa->xa_cwdfp == NULL) {
		if (fhold(xa->xa_rootfp))
			xa->xa_cwdfp = xa->xa_rootfp;
		else
			error = EIO;
	} else if (error == 0 && xa->xa_rootfp != NULL &&
	    xa->xa_cwdfp != xa->xa_rootfp)
		error = dq_file_attach_under(xa->xa_cwdfp, xa->xa_rootfp);
	if (error != 0) {
		error = EINVAL;
		goto bad;
	}
	*xap = xa;
	return (0);
bad:
	dq_exec_ans_free(xa, td);
	return (error);
}

/*
 * A supervised hold's answer (X-D4): PASS, or DENY with EACCES or EPERM
 * (a missing image is the EXEC lookup's ENOENT, and an fexecve has no
 * lookup to answer it); no flags, no descriptors, nothing reserved.
 */
static int
dq_exec_answer_validate_supervised(const struct dq_exec_answer *a,
    struct dq_exec_ans **xap)
{
	struct dq_exec_ans *xa;

	*xap = NULL;
	if ((a->dxa_verdict != DQ_EXEC_PASS &&
	    a->dxa_verdict != DQ_EXEC_DENY) || a->dxa_flags != 0 ||
	    a->dxa_pad0 != 0 || a->dxa_pad1 != 0 || a->dxa_spare != 0 ||
	    a->dxa_ttl_s != 0 || a->dxa_rootfd != -1 || a->dxa_cwdfd != -1 ||
	    a->dxa_tokenfd != -1 || a->dxa_bootfd != -1)
		return (EINVAL);
	if (a->dxa_verdict == DQ_EXEC_DENY ?
	    (a->dxa_errno != EACCES && a->dxa_errno != EPERM) :
	    a->dxa_errno != 0)
		return (EINVAL);
	xa = malloc(sizeof(*xa), M_DQ, M_WAITOK | M_ZERO);
	xa->xa_verdict = a->dxa_verdict;
	xa->xa_errno = a->dxa_errno;
	*xap = xa;
	return (0);
}

int
dq_exec_reply_pre(struct dq_queue *q, const struct dq_reply *r,
    struct dq_data *dd, size_t len, bool postop, struct thread *td,
    struct dq_exec_rctx *xc)
{
	struct dq_exec_answer a;
	int error;
	bool supervised;

	bzero(xc, sizeof(*xc));
	if (dq_exec_find(q, r->dr_id, &xc->xc_xh) != 0)
		return (0);		/* not an exec decision (or gone) */
	/*
	 * A supervised hold's answer is authorised by queue ownership, as
	 * every reply is (dq_queue_enter: only the queue's owner operates
	 * it), and validated by the hold's kind; the guard's answers need
	 * the binding.
	 */
	supervised = (xc->xc_xh->xh_flags & DQ_EXEC_F_SUPERVISED) != 0;
	error = supervised ? 0 : dq_execguard_check(q, td);
	if (error == 0 && (r->dr_errno != 0 || postop ||
	    len != sizeof(a) || dd == NULL))
		error = EINVAL;
	if (error == 0) {
		memcpy(&a, dd->dd_bytes, sizeof(a));
		error = supervised ?
		    dq_exec_answer_validate_supervised(&a, &xc->xc_ans) :
		    dq_exec_answer_validate(q, xc->xc_xh, &a, td,
		    &xc->xc_ans);
	}
	if (error != 0) {
		if (!supervised)
			dq_exec_count(DQX_REPLY_REFUSED);
		else
			counter_u64_add(dq_xd_counters[DQXD_REPLY_REFUSED], 1);
		SDT_PROBE2(execguard, , , reply__refuse, r->dr_id, error);
		dq_exec_reply_done(xc, td);
	}
	return (error);
}

int
dq_exec_reply_commit_locked(struct dq_queue *q, struct dq_event_k *ev,
    struct dq_exec_rctx *xc)
{

	DQ_LOCK_ASSERT(q);
	if (ev->ev_hdr.de_op != DQ_OP_EXEC_DECIDE) {
		KASSERT(xc->xc_xh == NULL, ("dq: an exec answer for op %u",
		    ev->ev_hdr.de_op));
		return (0);
	}
	if (xc->xc_ans == NULL || xc->xc_xh != ev->ev_xhold)
		return (EINVAL);
	KASSERT(ev->ev_xhold->xh_ans == NULL, ("dq: an exec answered twice"));
	ev->ev_xhold->xh_ans = xc->xc_ans;
	xc->xc_ans = NULL;
	return (0);
}

void
dq_exec_reply_done(struct dq_exec_rctx *xc, struct thread *td)
{

	dq_exec_ans_free(xc->xc_ans, td);
	xc->xc_ans = NULL;
	if (xc->xc_xh != NULL)
		dq_exec_hold_rele(xc->xc_xh);
	xc->xc_xh = NULL;
}

/*
 * vn_fullpath_under for dq: the reachability walk of a queue owner's root.
 * On a test kernel debug.dq.fullpath_fail makes the next walks fail as a
 * name the cache does not hold would.
 */
int
dq_fullpath_under(struct vnode *vp, struct vnode *rdir, char **retbuf,
    char **freebuf)
{

#ifdef DQ_FAULT_INJECTION
	if (dq_faultinj_fullpath_fail())
		return (ENOENT);
#endif
	return (vn_fullpath_under(vp, rdir, retbuf, freebuf));
}

/*
 * May the Broker that owns token queue tq receive a descriptor of vp
 * (EXEC_FD with SEND_ONCE)?  Only if vp is under that Broker's root, which
 * is read from the queue's hold of its owner's pwddesc: this thread is the
 * guard's.  A Broker on the host (its root the global root) is not walked.
 * A failed walk refuses, EPERM, so a file is handed out only when the walk
 * shows it under the root (fail closed): a file outside it, a lower vnode
 * of the nullfs mount the Broker's root is on, a name the cache lacks.
 * ESRCH when the queue dies meanwhile, as dq_exec_token_queue answers.
 */
static int
dq_exec_fd_reach(struct dq_queue *tq, struct vnode *vp)
{
	struct pwd *pwd;
	char *freebuf, *path;
	int error;

	if (dq_queue_owner_pwd(tq, &pwd) != 0)
		return (ESRCH);
	error = 0;
	if (pwd->pwd_rdir != rootvnode) {
		if (dq_fullpath_under(vp, pwd->pwd_rdir, &path, &freebuf) == 0)
			free(freebuf, M_TEMP);
		else
			error = EPERM;
	}
	pwd_drop(pwd);
	return (error);
}

/*
 * A read-only descriptor of vp in td's table, opened with the MAC and DAC
 * checks of open(2) against cred; close-on-exec locked, transferable once
 * with sendonce, else not at all.
 */
static int
dq_exec_fd_open(struct thread *td, struct vnode *vp, struct ucred *cred,
    bool sendonce, int *fdp)
{
	struct fdinstall_prop prop = {
		.fip_cloexec_state = CAP_CLOEXEC_LOCKED,
		.fip_clofork_state = CAP_CLOFORK_UNLOCKED,
	};
	struct file *fp;
	int error;

	error = falloc_noinstall(td, &fp);
	if (error != 0)
		return (error);
	vref(vp);
	vn_lock(vp, LK_SHARED | LK_RETRY);
	error = vn_open_vnode(vp, FREAD, cred, td, fp);
	if (error != 0) {
		vput(vp);
		fdrop(fp, td);
		return (error);
	}
	/* As open(2) of a regular file binds it (finit_open). */
	fp->f_vnode = vp;
	if (fp->f_ops == &badfileops)
		finit_vnode(fp, FREAD, NULL, &vnops);
	VOP_UNLOCK(vp);
	prop.fip_xfer_state = sendonce ? CAP_XFER_ONCE : CAP_XFER_NONE;
	error = finstall_prop(td, fp, fdp, O_CLOEXEC, NULL, &prop);
	fdrop(fp, td);
	return (error);
}

/*
 * EXEC_FD for a supervised hold (X-D4, Q20): on the queue the exec was
 * posted to, for its owner (this thread), against the owner's own
 * credential, without a token.  A jailed or chrooted owner gets a file
 * only if the post found its name under the owner's root (xh_reach) and a
 * walk now still does (a rename out of the root since the post refuses):
 * EPERM otherwise.  An owner whose root is the global root is not walked.
 * Any other event of a queue that is not the guard's is EPERM, as before.
 */
static int
dq_exec_fd_supervised(struct dq_queue *q, struct dq_exec_fd *xf,
    struct thread *td)
{
	struct dq_exec_hold *xh;
	struct vnode *vp;
	struct pwd *pwd;
	char *freebuf, *path;
	uint32_t reach;
	int error;

	if (dq_exec_find(q, xf->dxf_event, &xh) != 0)
		return (EPERM);
	if ((xh->xh_flags & DQ_EXEC_F_SUPERVISED) == 0) {
		dq_exec_hold_rele(xh);
		return (EPERM);
	}
	if ((xf->dxf_which != DQ_EXEC_FD_IMAGE &&
	    xf->dxf_which != DQ_EXEC_FD_NAMED) || xf->dxf_pad0 != 0 ||
	    xf->dxf_tokenfd != -1) {
		dq_exec_hold_rele(xh);
		return (EINVAL);
	}
	if (xf->dxf_which == DQ_EXEC_FD_IMAGE) {
		vp = xh->xh_vp;
		reach = XH_REACH_IMAGE;
	} else {
		vp = xh->xh_named;
		reach = XH_REACH_NAMED;
	}
	if (vp == NULL) {
		dq_exec_hold_rele(xh);
		return (ENOENT);
	}
	error = 0;
	pwd = pwd_hold(td);
	if (pwd->pwd_rdir != rootvnode) {
		if ((xh->xh_reach & reach) == 0 ||
		    dq_fullpath_under(vp, pwd->pwd_rdir, &path, &freebuf) != 0)
			error = EPERM;
		else
			free(freebuf, M_TEMP);
	}
	pwd_drop(pwd);
	if (error == 0)
		error = dq_exec_fd_open(td, vp, td->td_ucred, false,
		    &xf->dxf_fd);
	dq_exec_hold_rele(xh);
	return (error);
}

/*
 * EXEC_FD (4.7.3): a read-only descriptor of the held exec's image or
 * named file, opened with the MAC and DAC checks of open(2) against the
 * guard thread's credential, or with SEND_ONCE against a Broker token
 * queue's, then transferable once.  Close-on-exec locked.  With SEND_ONCE
 * the file must also be under the Broker's root (dq_exec_fd_reach).  On
 * a queue that is not the guard's: a supervised hold's file, for its
 * owner (dq_exec_fd_supervised).
 */
int
dq_exec_fd(struct dq_queue *q, struct dq_exec_fd *xf, struct thread *td)
{
	struct dq_exec_token *tk;
	struct dq_exec_hold *xh;
	struct dq_queue *tq;
	struct ucred *cred;
	struct file *tfp;
	struct vnode *vp;
	uint32_t which;
	bool sendonce;
	int error;

	if (dq_execguard_check(q, td) != 0)
		return (dq_exec_fd_supervised(q, xf, td));
	which = xf->dxf_which & ~DQ_EXEC_FD_F_SEND_ONCE;
	sendonce = (xf->dxf_which & DQ_EXEC_FD_F_SEND_ONCE) != 0;
	if ((which != DQ_EXEC_FD_IMAGE && which != DQ_EXEC_FD_NAMED) ||
	    xf->dxf_pad0 != 0 || (sendonce ? xf->dxf_tokenfd == -1 :
	    xf->dxf_tokenfd != -1))
		return (EINVAL);
	error = dq_exec_find(q, xf->dxf_event, &xh);
	if (error != 0)
		return (error);
	tq = NULL;
	cred = td->td_ucred;
	if (sendonce) {
		error = dq_exec_token_get(td, xf->dxf_tokenfd, &tfp, &tk);
		if (error != 0) {
			dq_exec_hold_rele(xh);
			return (EBADF);
		}
		error = dq_exec_token_queue(tk, &tq);
		fdrop(tfp, td);
		if (error != 0) {
			dq_exec_hold_rele(xh);
			return (error);
		}
		cred = tq->q_cred;
	}
	vp = which == DQ_EXEC_FD_IMAGE ? xh->xh_vp : xh->xh_named;
	if (vp == NULL) {
		error = ENOENT;
		goto out;
	}
	if (tq != NULL) {
		error = dq_exec_fd_reach(tq, vp);
		if (error != 0)
			goto out;
	}
	error = dq_exec_fd_open(td, vp, cred, sendonce, &xf->dxf_fd);
out:
	if (tq != NULL)
		dq_queue_rele(tq);
	dq_exec_hold_rele(xh);
	return (error);
}

/*
 * OFFER_CHECK (4.8.6): the ATTACH validation of a token against a held
 * exec, without answering it.
 */
int
dq_exec_offer_check(struct dq_queue *q, struct dq_exec_offer_check *oc,
    struct thread *td)
{
	struct dq_exec_token *tk;
	struct dq_exec_hold *xh;
	struct dq_queue *tq;
	struct file *tfp;
	int error;

	error = dq_execguard_check(q, td);
	if (error != 0)
		return (error);
	error = dq_exec_find(q, oc->doc_event, &xh);
	if (error != 0)
		return (error);
	error = dq_exec_token_get(td, oc->doc_tokenfd, &tfp, &tk);
	if (error != 0) {
		dq_exec_hold_rele(xh);
		return (EBADF);
	}
	oc->doc_result = (uint32_t)dq_exec_attach_check(q, xh, tk, &tq);
	if (tq != NULL)
		dq_queue_rele(tq);
	fdrop(tfp, td);
	dq_exec_hold_rele(xh);
	return (0);
}

void
dq_exec_init(void)
{

	mtx_init(&dq_execguard_mtx, "dq execguard", NULL, MTX_DEF);
	dq_execguard_epoch = epoch_alloc("dq execguard", EPOCH_PREEMPT);
	dq_execguard_osd_methods[PR_METHOD_ATTACH] = dq_execguard_jail_attach;
	dq_execguard_osd_methods[PR_METHOD_REMOVE] = dq_execguard_jail_remove;
	dq_execguard_osd_slot = osd_jail_register(NULL,
	    dq_execguard_osd_methods);
	for (int i = 0; i < DQX_N; i++)
		dq_exec_counters[i] = counter_u64_alloc(M_WAITOK);
	for (int i = 0; i < DQXD_N; i++)
		dq_xd_counters[i] = counter_u64_alloc(M_WAITOK);
	if (exec_hold_register(EXEC_HOLD_PHASE_GUARD, &dq_exec_hold_ops) != 0)
		panic("dq: the exec hold's guard phase is taken");
	if (exec_hold_register(EXEC_HOLD_PHASE_BROKER, &dq_xd_hold_ops) != 0)
		panic("dq: the exec hold's supervisor phase is taken");
}
