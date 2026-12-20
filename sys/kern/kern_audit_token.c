/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

/*
 * The audit token (audit_token(3)): an opaque identity of a process at one
 * point of its life, owned by BSM.  It carries three 64-bit ids beside the
 * pid, jail and user, group and audit ids:
 *
 * uniqueid	set at fork from a sequence kern_fork.c keeps under
 *		procid_lock, never changes and is never reused;
 * execgen	new at fork and at every exec (audit_token_next_execgen());
 * imageid	the credential's (cr_imageid): new at every exec
 *		(audit_token_next_imageid()), shared with forks through the
 *		credential, kept by setuid; 0 for credentials the kernel makes
 *		(crget(), proc0 and kernel processes), which have no image.
 *
 * They are counters, not secrets: what a token authorizes is decided by
 * whoever was handed it, never by its being unguessable.  Each boot starts
 * the three sequences at a random offset (audit_token_boot_offset()), so
 * that a token kept from another boot does not name a process of this one.
 *
 * A token names a process when its pid, uniqueid and execgen match
 * (AUDIT_TOKEN_MAY_EXEC ignores the execgen); an exited process matches
 * only with AUDIT_TOKEN_MAY_EXIT.
 */

#include "opt_dq.h"

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/cap_authority.h>
#include <sys/capsicum.h>
#include <sys/dqres.h>
#include <sys/file.h>
#include <sys/jail.h>
#include <sys/lock.h>
#include <sys/mutex.h>
#include <sys/proc.h>
#include <sys/procdesc.h>
#include <sys/sx.h>
#include <sys/sysproto.h>
#include <sys/ucred.h>

#include <machine/atomic.h>

#include <bsm/audit_token.h>
#include <security/audit/audit.h>

/*
 * The last exec generation and image id handed out.  With the uniqueid
 * sequence (kern_fork.c) they start at the boot's offset.
 */
static uint64_t audit_token_execgen_seq;
static uint64_t audit_token_imageid_seq;

/*
 * The boot's offset of the three sequences, taken once when proc0 is made:
 * random bits 62..32, low 32 bits 0, bit 63 clear.  Each sequence then has
 * at least 2^32 values before bit 63 and about 2^63 before it would wrap,
 * so within a boot values stay unique and increasing, and a token kept
 * from another boot matches a process only by a 1 in 2^31 chance of the
 * same offset.  Not a secret either way (see above).
 */
uint64_t
audit_token_boot_offset(void)
{
	uint32_t r;
	uint64_t offset;

	arc4random_buf(&r, sizeof(r));
	offset = (uint64_t)(r & 0x7fffffff) << 32;
	audit_token_execgen_seq = offset;
	audit_token_imageid_seq = offset;
	return (offset);
}

uint64_t
audit_token_next_execgen(void)
{
	return (atomic_fetchadd_64(&audit_token_execgen_seq, 1) + 1);
}

uint64_t
audit_token_next_imageid(void)
{
	return (atomic_fetchadd_64(&audit_token_imageid_seq, 1) + 1);
}

static void
audit_token_fill_cred(audit_token_t *tok, struct proc *p, uint64_t execgen,
    struct ucred *cred)
{
	tok->__at_w[AUDIT_TOKEN_W_UNIQUEID] = p->p_uniqueid;
	tok->__at_w[AUDIT_TOKEN_W_EXECGEN] = execgen;
	tok->__at_w[AUDIT_TOKEN_W_IMAGEID] = cred->cr_imageid;
	tok->__at_w[AUDIT_TOKEN_W_PID_JID] = AUDIT_TOKEN_PAIR(p->p_pid,
	    cred->cr_prison->pr_id);
	tok->__at_w[AUDIT_TOKEN_W_UIDS] = AUDIT_TOKEN_PAIR(cred->cr_uid,
	    cred->cr_ruid);
	tok->__at_w[AUDIT_TOKEN_W_GIDS] = AUDIT_TOKEN_PAIR(cred->cr_gid,
	    cred->cr_rgid);
	tok->__at_w[AUDIT_TOKEN_W_AUDIT] = AUDIT_TOKEN_PAIR(
	    cred->cr_audit.ai_auid, cred->cr_audit.ai_asid);
	tok->__at_w[AUDIT_TOKEN_W_RESERVED] = 0;
}

/*
 * The token of curthread's process with the thread's credential, as a
 * carrier stamps it at the event.  p_execgen is read without the process
 * lock: only an exec of this process changes it.
 */
void
audit_token_fill(struct thread *td, audit_token_t *tok)
{
	KASSERT(td == curthread, ("audit_token_fill: td %p not curthread",
	    td));
	audit_token_fill_cred(tok, td->td_proc, td->td_proc->p_execgen,
	    td->td_ucred);
}

void
audit_token_fill_proc(struct proc *p, audit_token_t *tok)
{
	PROC_LOCK_ASSERT(p, MA_OWNED);
	audit_token_fill_cred(tok, p, p->p_execgen, p->p_ucred);
}

/*
 * Whether the locked p is the process tok names: same pid and uniqueid,
 * and same execgen unless AUDIT_TOKEN_MAY_EXEC.  Whether p has exited is
 * the caller's question.
 */
bool
audit_token_match_proc(struct proc *p, const audit_token_t *tok, int flags)
{
	PROC_LOCK_ASSERT(p, MA_OWNED);
	return (p->p_pid == audit_token_to_pid(tok) &&
	    p->p_uniqueid == audit_token_to_uniqueid(tok) &&
	    ((flags & AUDIT_TOKEN_MAY_EXEC) != 0 ||
	    p->p_execgen == audit_token_to_execgen(tok)));
}

/*
 * The process tok names, locked, or NULL.  A process that has begun to
 * exit (P_WEXIT), zombies included, is found only with
 * AUDIT_TOKEN_MAY_EXIT.
 */
struct proc *
audit_token_find(const audit_token_t *tok, int flags)
{
	struct proc *p;
	pid_t pid;

	pid = audit_token_to_pid(tok);
	if (pid < 0 || pid > PID_MAX)
		return (NULL);
	p = pfind_any(pid);
	if (p == NULL)
		return (NULL);
	if (!audit_token_match_proc(p, tok, flags) ||
	    ((flags & AUDIT_TOKEN_MAY_EXIT) == 0 &&
	    (p->p_flag & P_WEXIT) != 0)) {
		PROC_UNLOCK(p);
		return (NULL);
	}
	return (p);
}

int
audit_token_check(const audit_token_t *tok, int flags)
{
	struct proc *p;

	p = audit_token_find(tok, flags);
	if (p == NULL)
		return (ESRCH);
	PROC_UNLOCK(p);
	return (0);
}

/*
 * Fill tok from the locked p and unlock it; an exited p is refused unless
 * AUDIT_TOKEN_MAY_EXIT.
 */
static int
audit_token_get_locked(struct proc *p, int flags, audit_token_t *tok)
{
	int error;

	error = 0;
	if ((flags & AUDIT_TOKEN_MAY_EXIT) == 0 && (p->p_flag & P_WEXIT) != 0)
		error = ESRCH;
	else
		audit_token_fill_proc(p, tok);
	PROC_UNLOCK(p);
	return (error);
}

/*
 * audit_token_get(2): the token of the process a process descriptor names
 * (pd >= 0, pid 0), of the caller (pd -1, pid 0), or of a process by pid
 * (pd -1, pid > 0).  The descriptor is the authority: it needs no further
 * check.  By pid, a process the caller may not see (p_cansee()) does not
 * exist, and capability mode refuses the lookup.
 */
int
sys_audit_token_get(struct thread *td, struct audit_token_get_args *uap)
{
	audit_token_t tok;
	struct file *fp;
	struct proc *p;
	int error;

	if (uap->pd >= 0)
		AUDIT_ARG_FD(uap->pd);
	AUDIT_ARG_PID(uap->pid);
	AUDIT_ARG_VALUE(uap->flags);
	if ((uap->flags & ~AUDIT_TOKEN_MAY_EXIT) != 0 || uap->pid < 0 ||
	    (uap->pd >= 0 && uap->pid != 0))
		return (EINVAL);
	if (uap->pd < -1)
		return (EBADF);

	fp = NULL;
	if (uap->pd >= 0) {
		/*
		 * proctree_lock keeps pd_proc; the file is dropped only after
		 * both locks, as its close may take proctree_lock.
		 */
		sx_slock(&proctree_lock);
		error = fget_procdesc(td, uap->pd, &cap_pdgetpid_rights, EBADF,
		    &fp, NULL, &p);
		if (error == 0)
			error = audit_token_get_locked(p, uap->flags, &tok);
		sx_sunlock(&proctree_lock);
		if (fp != NULL)
			fdrop(fp, td);
	} else if (uap->pid == 0) {
		p = td->td_proc;
		PROC_LOCK(p);
		error = audit_token_get_locked(p, uap->flags, &tok);
	} else if (IN_CAPABILITY_MODE(td)) {
		error = ECAPMODE;
	} else {
		error = pget(uap->pid, PGET_NOTID, &p);
		if (error == 0) {
			if (p_cansee(td, p) != 0) {
				PROC_UNLOCK(p);
				error = ESRCH;
			} else
				error = audit_token_get_locked(p, uap->flags,
				    &tok);
		}
	}
	if (error != 0)
		return (error);
	return (copyout(&tok, uap->out, sizeof(tok)));
}

/*
 * audit_token_check(2): 0 if the process the token names exists and the
 * caller may see it, else ESRCH.  In capability mode only the caller and
 * its descendants can match, so a sandbox cannot probe the process table.
 */
int
sys_audit_token_check(struct thread *td, struct audit_token_check_args *uap)
{
	audit_token_t tok;
	struct proc *p;
	int error;

	AUDIT_ARG_VALUE(uap->flags);
	if ((uap->flags & ~(AUDIT_TOKEN_MAY_EXEC | AUDIT_TOKEN_MAY_EXIT)) != 0)
		return (EINVAL);
	error = copyin(uap->tok, &tok, sizeof(tok));
	if (error != 0)
		return (error);
	AUDIT_ARG_PID(audit_token_to_pid(&tok));

	sx_slock(&proctree_lock);
	p = audit_token_find(&tok, uap->flags);
	if (p == NULL) {
		error = ESRCH;
	} else {
		if ((IN_CAPABILITY_MODE(td) && !inferior(p)) ||
		    p_cansee(td, p) != 0)
			error = ESRCH;
		PROC_UNLOCK(p);
	}
	sx_sunlock(&proctree_lock);
	return (error);
}

/*
 * The responsible process (kernel-identity-and-coalitions.md 3.1).  Every
 * process has one: itself (RESP_SELF: proc0, PID 1 and a process that
 * disclaimed), or the process p_responsible names (RESP_TOKEN), a token the
 * kernel filled when it was set.  A fork child of a self-responsible
 * process is attributed to that parent as it was at the fork; any other
 * fork child copies its parent's attribution (do_fork()).  Exec and
 * credential changes keep it.  Tokens are compared by uniqueid: a
 * responsible process's execgen changes at its execs.
 */

/* p's responsible process; p is locked. */
void
audit_token_responsible(struct proc *p, audit_token_t *tok)
{
	PROC_LOCK_ASSERT(p, MA_OWNED);
	KASSERT(p->p_resp_kind == RESP_SELF || p->p_resp_kind == RESP_TOKEN,
	    ("audit_token_responsible: proc %p kind %u", p, p->p_resp_kind));
	if (p->p_resp_kind == RESP_SELF)
		audit_token_fill_proc(p, tok);
	else
		*tok = p->p_responsible;
}

/*
 * Whether the caller may name responsible processes other than itself:
 * CAP_AUTH_ROLE_RESPONSIBILITY in its valid launch grant, or the
 * responsibility right its image took from that role at exec (p_respset,
 * kept when switchboard drops its grant; 3.5 D1).  procctl(2)
 * PROC_DQ_STATUS asks it too: a role holder needs only to see its target.
 * Takes the caller's own process lock.
 */
bool
responsibility_role(struct thread *td)
{
	struct proc *p;
	uint32_t roles;
	bool managed;

	p = td->td_proc;
	PROC_LOCK(p);
	roles = cap_authority_roles_locked(p, &managed);
	if (p->p_respset) {
		managed = true;
		roles |= CAP_AUTH_ROLE_RESPONSIBILITY;
	}
	PROC_UNLOCK(p);
	return (managed && (roles & CAP_AUTH_ROLE_RESPONSIBILITY) != 0);
}

/* The target's state allows an attribution; the target is locked. */
static int
responsibility_target_check(struct proc *p)
{
	PROC_LOCK_ASSERT(p, MA_OWNED);
	if ((p->p_flag & P_WEXIT) != 0)
		return (ESRCH);
	if ((p->p_flag & (P_EXEC | P_INEXEC)) != 0)
		return (EBUSY);
	return (0);
}

/*
 * The token of the third process req names, as the kernel fills it, for a
 * caller with the role: a process that matches by pid and uniqueid (any exec
 * of it, a zombie included), and that the caller may see, by the rule of
 * audit_token_check(2): p_cansee(), and in capability mode only the
 * caller's descendants.  Otherwise ESRCH: the kernel never stores an
 * attribution it cannot verify, and a sandbox cannot probe the process
 * table.  A process that was attached to a dq(4) queue when it began to
 * exit is ESRCH too (dq-supervision-follows-responsibility.md R-D10): its
 * record went with its pwddesc, and a process launched on its behalf would
 * run unsupervised; an unattached zombie stays a valid attribution.  *bp
 * gets the binding of the process's record, held, and *bflagsp what
 * dqres_proc_binding_hold() says of it.  The process's lock spans the
 * P_WEXIT test and the record's read, so its exit cannot fall between them
 * (RR2).  proctree_lock is held (inferior()).
 */
static int
responsibility_lookup(struct thread *td, const audit_token_t *req,
    audit_token_t *tok, struct dqres_binding **bp, uint32_t *bflagsp)
{
	struct proc *q;
	int error;

	sx_assert(&proctree_lock, SX_LOCKED);
	q = audit_token_find(req, AUDIT_TOKEN_MAY_EXEC | AUDIT_TOKEN_MAY_EXIT);
	if (q == NULL)
		return (ESRCH);
	if ((IN_CAPABILITY_MODE(td) && !inferior(q)) || p_cansee(td, q) != 0 ||
	    ((q->p_flag & P_WEXIT) != 0 && q->p_dqexit_attached))
		error = ESRCH;
	else {
		audit_token_fill_proc(q, tok);
		*bp = dqres_proc_binding_hold(q, bflagsp);
		error = 0;
	}
	PROC_UNLOCK(q);
	return (error);
}

/*
 * responsibility_set(2): make the process pd names (pd >= 0, CAP_PDKILL)
 * or the caller (pd -1) responsible for itself (resp NULL), or attribute
 * it to the caller (resp the caller's own token, any exec of it) or, with
 * CAP_AUTH_ROLE_RESPONSIBILITY, to the third process resp names
 * (responsibility_lookup()).  The kernel stores a token it fills itself,
 * never the caller's bytes.  Only before the target's first exec since its
 * fork, while its launcher still decides what it is: a process that has
 * executed, or is executing, is EBUSY (as setpgid(2) after exec); one that
 * is exiting is ESRCH.  Errors come in this order: EINVAL, EBADF, EFAULT,
 * EPERM (before any lookup), the target's (EBADF, ENOTCAPABLE, ESRCH,
 * EBUSY), then the third process's ESRCH.
 *
 * dq(4) supervision follows responsibility (dq-supervision-follows-
 * responsibility.md Part R): attributing a target that has not executed to
 * a responsible process attached to a queue makes the target follow-pending
 * on that binding (dqres_follow_set()); its next exec attaches it.  The
 * errors that adds come after the ones above (R-D6): a self attribution
 * that would create a follow needs p_candebug() of the target (EPERM, or
 * ESRCH for a target the caller may not see); a third process that was
 * attached when it exited is ESRCH; a target whose pending follow the
 * attribution would drop or move is EBUSY.
 */
int
sys_responsibility_set(struct thread *td,
    struct responsibility_set_args *uap)
{
	audit_token_t req, setter, tok;
	struct dqres_binding *b;
	struct file *fp;
	struct proc *p;
	uint32_t bflags;
	bool third;
	int error;
#if defined(DEV_DQ) && defined(DQ_FAULT_INJECTION)
	bool parked;
#endif

	if (uap->pd >= 0)
		AUDIT_ARG_FD(uap->pd);
	AUDIT_ARG_VALUE(uap->flags);
	if (uap->flags != 0)
		return (EINVAL);
	if (uap->pd < -1)
		return (EBADF);
	third = false;
	b = NULL;
	bflags = 0;
	if (uap->resp != NULL) {
		error = copyin(uap->resp, &req, sizeof(req));
		if (error != 0)
			return (error);
		AUDIT_ARG_RESPTOKEN(audit_token_to_pid(&req),
		    audit_token_to_uniqueid(&req));
		p = td->td_proc;
		PROC_LOCK(p);
		if (audit_token_match_proc(p, &req, AUDIT_TOKEN_MAY_EXEC)) {
			audit_token_fill_proc(p, &tok);
			/* The caller names itself: its own binding. */
			b = dqres_proc_binding_hold(p, &bflags);
		} else
			third = true;
		PROC_UNLOCK(p);
		if (third && !responsibility_role(td))
			return (EPERM);
	}
	audit_token_fill(td, &setter);

	/* proctree_lock keeps pd_proc and serves inferior(). */
	fp = NULL;
	sx_slock(&proctree_lock);
	if (uap->pd >= 0) {
		error = fget_procdesc(td, uap->pd, &cap_pdkill_rights, EBADF,
		    &fp, NULL, &p);
		if (error != 0)
			goto out;
	} else {
		p = td->td_proc;
		PROC_LOCK(p);
	}
	AUDIT_ARG_PROCESS(p);
	error = responsibility_target_check(p);
	if (error == 0 && third) {
#if defined(DEV_DQ) && defined(DQ_FAULT_INJECTION)
		/*
		 * debug.dq.follow_park points 1 and 2 (F-20 to F-22): the
		 * target is held, unlocked, and proctree_lock is dropped, so
		 * its exec or fork, or the third process's exit, can complete
		 * while this thread is parked.  Never under PROC_LOCK.
		 */
		parked = dq_faultinj_follow_armed(1) ||
		    dq_faultinj_follow_armed(2);
		if (parked)
			_PHOLD(p);
#endif
		/* The third process's lock is taken alone. */
		PROC_UNLOCK(p);
#if defined(DEV_DQ) && defined(DQ_FAULT_INJECTION)
		if (parked) {
			sx_sunlock(&proctree_lock);
			dq_faultinj_follow_park(1);
			dq_faultinj_follow_park(2);
			sx_slock(&proctree_lock);
		}
#endif
		error = responsibility_lookup(td, &req, &tok, &b, &bflags);
		PROC_LOCK(p);
#if defined(DEV_DQ) && defined(DQ_FAULT_INJECTION)
		if (parked)
			_PRELE(p);
#endif
		if (error == 0)
			error = responsibility_target_check(p);
	}
	if (error == 0)
		error = dqres_follow_set(td, p, uap->resp == NULL ? NULL : b,
		    bflags, !third, &setter);
	if (error == 0) {
		if (uap->resp == NULL) {
			memset(&p->p_responsible, 0, sizeof(p->p_responsible));
			p->p_resp_kind = RESP_SELF;
		} else {
			p->p_responsible = tok;
			p->p_resp_kind = RESP_TOKEN;
		}
	}
	PROC_UNLOCK(p);
out:
	sx_sunlock(&proctree_lock);
	if (fp != NULL)
		fdrop(fp, td);
	/* No lock held: the binding's release takes the queue's mutex. */
	dqres_binding_rele(b);
	return (error);
}
