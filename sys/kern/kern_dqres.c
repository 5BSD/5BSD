/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * DescriptorQueue resolution, the kernel-core shim (D125): the per-pwddesc
 * attachment record and its inheritance (D123, D147), the atomic ATTACH
 * commit (D138, D148), the lookup intents and their content-keyed slots
 * (D126), and the choke point namei_setup calls (D127).  Compiled always;
 * nothing here does anything until dev/dq registers its vector, and no
 * attachment can exist before that.
 *
 * Lock order added: FILEDESC_SLOCK -> PROC_LOCK -> PWDDESC_XLOCK (ATTACH,
 * pd_replace, do_fork's late inheritance).  fdrop of dr_cwd/dr_root and the
 * binding release always happen after unlocking.
 *
 * Served cwd and root (1c-iii-c).  dr_cwd and dr_root each hold one file
 * reference of their own, taken by fhold and released by fdrop with no
 * lock held; they are read and written only under PWDDESC_XLOCK, a
 * mutex, under which nothing sleeps: pointer loads and stores, fhold,
 * pwd_hold_pwddesc and the lock-free dro_file_kind.  Every reader takes a
 * struct dqres_snap (fhold inside that section) and works after
 * unlocking (namei_setup, fetched slots, kinfo, getcwd, linprocfs).  The
 * snapshot namei_setup takes is held by namei until it returns (D177), so
 * a symbolic link re-enters at the root the lookup started under, and a
 * slot fetched ahead keeps the root its start came with.  The root's
 * open-directory checks (dqres_set_root, ATTACH) run under
 * FILEDESC_SLOCK -> PWDDESC_XLOCK, as pwd_chroot's do.  Presenting a path
 * against a viewer (dqres_present_viewer) takes the viewer's PROC_LOCK and
 * then its PWDDESC_XLOCK, one after the other, never nested, and may sleep
 * (M_WAITOK, a served object's o_mtx): it is called with at most an sx
 * held (the target's FILEDESC_SLOCK in kinfo).
 */

#include "opt_capsicum.h"
#include "opt_dq.h"
#include "opt_ktrace.h"

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/capsicum.h>
#include <sys/condvar.h>
#include <sys/counter.h>
#include <sys/eventhandler.h>
#include <sys/cap_authority.h>
#include <sys/event.h>
#include <sys/fcntl.h>
#include <sys/fdswap.h>
#include <sys/file.h>
#include <sys/filedesc.h>
#include <sys/imgact.h>
#include <sys/jail.h>
#include <sys/jaildesc.h>
#include <sys/kernel.h>
#include <sys/ktrace.h>
#include <sys/limits.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mutex.h>
#include <sys/mount.h>
#include <sys/osd.h>
#include <sys/namei.h>
#include <sys/priv.h>
#include <sys/procctl.h>
#include <sys/proc.h>
#include <sys/refcount.h>
#include <sys/dqres.h>
#include <sys/sdt.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sx.h>
#include <sys/syscallsubr.h>
#include <sys/sysctl.h>
#include <sys/taskqueue.h>
#include <sys/un.h>
#include <sys/vnode.h>

#include <dev/dq/dq.h>
#include <dev/dq/dq_errsets.h>

#include <bsm/audit.h>
#include <bsm/audit_token.h>

#include <security/audit/audit.h>

static MALLOC_DEFINE(M_DQRES, "dqres", "DescriptorQueue attachments");

/*
 * The kernel core's half of the supervisor queue.  Nothing fires for an
 * unattached process: every site is behind DQRES_ATTACHED_TD or inside a
 * served lookup.
 */
SDT_PROVIDER_DEFINE(dqres);
/* A lookup from a served start returned: op, answer kind (0: none), errno. */
SDT_PROBE_DEFINE3(dqres, , , namei__served, "uint32_t", "uint32_t", "int");
SDT_PROBE_DEFINE3(dqres, , , subst__refuse, "uint32_t", "int", "int");
SDT_PROBE_DEFINE2(dqres, , , subst__install, "uint32_t", "int");
SDT_PROBE_DEFINE2(dqres, , , subst__consume, "void *", "int");
SDT_PROBE_DEFINE5(dqres, , , limits__apply, "uint32_t", "int",
    "cap_rights_t *", "uint32_t", "bool");
/* A path presented to a viewer: viewer pid, DQRES_PRESENT_*, errno. */
SDT_PROBE_DEFINE3(dqres, , , present, "pid_t", "int", "int");

const struct dqres_ops *dqres_ops;

void
dqres_register(const struct dqres_ops *ops)
{

	KASSERT(dqres_ops == NULL, ("dqres: second registration"));
	atomic_store_rel_ptr((volatile uintptr_t *)&dqres_ops, (uintptr_t)ops);
}

void
dqres_bad_answer(struct thread *td)
{
	struct dqres *dr;

	dr = atomic_load_ptr(&td->td_proc->p_pd->pd_dqres);
	if (dqres_ops != NULL && dr != NULL)
		dqres_ops->dro_bad_answer(dr->dr_binding);
}

bool
dqres_proc_attached(struct proc *p)
{
	struct pwddesc *pdp;

	pdp = atomic_load_ptr(&p->p_pd);
	return (pdp != NULL && atomic_load_ptr(&pdp->pd_dqres) != NULL);
}

/*
 * Take p's pending follow out (PROC_LOCK held), or NULL: the caller has just
 * attached p, or p is exiting, and releases it with dqres_follow_release()
 * with no lock held.  A lockless reader of p_dqfollow (exec admission) finds
 * the binding held throughout: by this reference until the release, and by
 * the record's own from before the take.
 */
static struct dqres_binding *
dqres_follow_take_locked(struct proc *p)
{
	struct dqres_binding *b;

	PROC_LOCK_ASSERT(p, MA_OWNED);
	b = p->p_dqfollow;
	if (__predict_true(b == NULL))
		return (NULL);
	atomic_store_rel_ptr((volatile uintptr_t *)&p->p_dqfollow, 0);
	memset(&p->p_dqfollow_setter, 0, sizeof(p->p_dqfollow_setter));
	p->p_dqfollow_flags = 0;
	return (b);
}

/*
 * Records.
 */

struct dqres *
dqres_alloc(int mflags)
{

	return (malloc(sizeof(struct dqres), M_DQRES, mflags | M_ZERO));
}

void
dqres_free_unused(struct dqres *dr)
{

	free(dr, M_DQRES);
}

bool
dqres_same_binding(const struct dqres *a, const struct dqres *b)
{

	return ((a == NULL ? NULL : a->dr_binding) ==
	    (b == NULL ? NULL : b->dr_binding));
}

/*
 * Copy oldpdp's record into newpdp (D123), with oldpdp exclusively locked
 * and newpdp not yet published.  The record comes from *preallocp, which
 * the caller allocated before taking the lock and must be non-NULL when
 * oldpdp is attached.  An fhold overflow marks the start dead (EIO later).
 */
void
dqres_pd_inherit_locked(struct pwddesc *newpdp, struct pwddesc *oldpdp,
    struct dqres **preallocp)
{
	struct dqres *odr, *ndr;
	bool fail;

	PWDDESC_ASSERT_XLOCKED(oldpdp);
	odr = oldpdp->pd_dqres;
	if (odr == NULL)
		return;
	ndr = *preallocp;
	KASSERT(ndr != NULL, ("dqres: inheritance without a record"));
	*preallocp = NULL;
	dqres_ops->dro_hold(odr->dr_binding);
	ndr->dr_binding = odr->dr_binding;
	ndr->dr_flags = odr->dr_flags;
	fail = false;
#if defined(DEV_DQ) && defined(DQ_FAULT_INJECTION)
	/* debug.dqres.fail_fhold: this inheritance's fholds overflow. */
	fail = dq_faultinj_fhold_fail();
#endif
	if (odr->dr_cwd != NULL) {
		if (!fail && fhold(odr->dr_cwd))
			ndr->dr_cwd = odr->dr_cwd;
		else
			ndr->dr_flags |= DR_CWD_DEAD;
	}
	if (odr->dr_root != NULL) {
		if (!fail && fhold(odr->dr_root))
			ndr->dr_root = odr->dr_root;
		else
			ndr->dr_flags |= DR_ROOT_DEAD;
	}
	newpdp->pd_dqres = ndr;
}

/*
 * The last reference to a record's pwddesc is gone (pddrop) or the record
 * was replaced: release it with no lock held.  fdrop with a NULL thread
 * attributes a CLOSE to the kernel, not to whoever dropped the last
 * reference.
 */
void
dqres_pd_release(struct dqres *dr)
{

	if (dr == NULL)
		return;
	if (dr->dr_cwd != NULL)
		fdrop(dr->dr_cwd, NULL);
	if (dr->dr_root != NULL)
		fdrop(dr->dr_root, NULL);
	if (dr->dr_binding != NULL)
		dqres_ops->dro_rele(dr->dr_binding);
	free(dr, M_DQRES);
}

/*
 * do_fork (D147): the child's pwddesc was chosen before fdcopy, which can
 * sleep; an ATTACH may have committed in between.  Before the child can
 * run, under PROC_LOCK(p1) -> PWDDESC_XLOCK(p1->p_pd) (ATTACH's own
 * section), give the child the parent's binding if it differs.  The
 * record is allocated with both mutexes dropped, then the test is
 * repeated (0c: no M_WAITOK under the mutexes).
 */
void
dqres_fork_late(struct proc *p1, struct pwddesc *child)
{
	struct pwddesc *pdp;
	struct dqres *prealloc, *stale;

	if (dqres_ops == NULL)
		return;
	prealloc = NULL;
	stale = NULL;
	for (;;) {
		PROC_LOCK(p1);
		pdp = p1->p_pd;
		if (pdp == child) {
			/* pdshare: the record is shared with the pwddesc. */
			PROC_UNLOCK(p1);
			break;
		}
		PWDDESC_XLOCK(pdp);
		if (dqres_same_binding(pdp->pd_dqres, child->pd_dqres)) {
			PWDDESC_XUNLOCK(pdp);
			PROC_UNLOCK(p1);
			break;
		}
		if (pdp->pd_dqres != NULL && prealloc == NULL) {
			PWDDESC_XUNLOCK(pdp);
			PROC_UNLOCK(p1);
			prealloc = dqres_alloc(M_WAITOK);
			continue;
		}
		stale = child->pd_dqres;
		child->pd_dqres = NULL;
		dqres_pd_inherit_locked(child, pdp, &prealloc);
		PWDDESC_XUNLOCK(pdp);
		PROC_UNLOCK(p1);
		break;
	}
	dqres_pd_release(stale);
	if (prealloc != NULL)
		dqres_free_unused(prealloc);
}

/*
 * ATTACH (D138, D148).  p is held by the caller.  The table is held under
 * a brief PROC_LOCK (0c), then FILEDESC_SLOCK -> PROC_LOCK ->
 * PWDDESC_XLOCK, every precondition re-checked inside, the table scanned
 * for the queue's own file, and the record installed together with
 * P2_NO_NEW_PRIVS (D150), all in one section.
 */
int
dqres_attach(struct thread *td, struct proc *p, struct dqres_binding *b,
    struct file *qfp, struct file **cwdfpp, struct file **rootfpp,
    uint32_t flags)
{
	struct filedesc *fdp;
	struct fdescenttbl *fdt;
	struct pwddesc *pdp;
	struct dqres_binding *follow;
	struct dqres *dr;
	int error, i, save;

	if (dqres_ops == NULL)
		return (ENXIO);
	if (p == td->td_proc)
		return (EBUSY);
	follow = NULL;
	PROC_LOCK(p);
	if ((p->p_flag & P_WEXIT) != 0) {
		PROC_UNLOCK(p);
		return (ESRCH);
	}
	fdp = fdhold(p);
	PROC_UNLOCK(p);
	if (fdp == NULL)
		return (ESRCH);
	dr = dqres_alloc(M_WAITOK);

	FILEDESC_SLOCK(fdp);
	PROC_LOCK(p);
	pdp = p->p_pd;
	if (pdp == NULL || p->p_fd != fdp) {
		error = pdp == NULL ? ESRCH : EBUSY;
		PROC_UNLOCK(p);
		goto out;
	}
	/*
	 * Under PROC_LOCK, before the pwddesc mutex (review, low).  Base
	 * exclusion defers to the attach's own, narrower rule here
	 * (TDP2_DQ_ATTACH; cap_exclusion_attach_check()).
	 */
	save = curthread_pflags2_set(TDP2_DQ_ATTACH);
	error = p_candebug(td, p);
	curthread_pflags2_restore(save);
	if (error == 0)
		error = cap_exclusion_attach_check(td, p);
	if (error != 0) {
		PROC_UNLOCK(p);
		goto out;
	}
	PWDDESC_XLOCK(pdp);
	if ((p->p_flag & P_WEXIT) != 0) {
		error = ESRCH;
		goto unlock;
	}
	/*
	 * P_EXEC: exec'd since fork (D137; set at the commit point under
	 * PROC_LOCK and not inherited by fork).  A shared pwddesc or table
	 * (pdrfork without RFFDG, Linux CLONE_FS, CLONE_FILES) could carry
	 * the attachment to a process nobody attached (D124, B3).  A process
	 * inside jail_attach(2), with the jail's directories and its old
	 * credential (pd_jailmoves), is in a transition as an exec is: its
	 * entry was decided without an attachment, and the debug check above
	 * saw the credential it is leaving.
	 */
	if ((p->p_flag & (P_EXEC | P_INEXEC)) != 0 || pdp->pd_procs != 1 ||
	    refcount_load(&fdp->fd_refcnt) != 1 || pdp->pd_dqres != NULL ||
	    pdp->pd_jailmoves != 0) {
		error = EBUSY;
		goto unlock;
	}
	/*
	 * A pending follow (dq-supervision-follows-responsibility.md R-D9)
	 * is sticky: another queue's attach is EBUSY; its own binding's
	 * attach takes it over below.
	 */
	if (p->p_dqfollow != NULL && p->p_dqfollow != b) {
		error = EBUSY;
		goto unlock;
	}
	fdt = fdp->fd_files;
	for (i = 0; i < fdt->fdt_nfiles; i++) {
		if (fdt->fdt_ofiles[i].fde_file == qfp) {
			error = EBUSY;
			goto unlock;
		}
	}
	/* A served root is a chroot: its open-directory rule (D184). */
	error = dqres_attach_dirs_check(fdp, pdp, *rootfpp != NULL,
	    (flags & DQ_ATTACH_F_NODIRS) != 0, false);
	if (error != 0)
		goto unlock;
	dqres_ops->dro_hold(b);
	dr->dr_binding = b;
	/* ATTACH's served starts (D169): their references pass here. */
	dr->dr_cwd = *cwdfpp;
	*cwdfpp = NULL;
	dr->dr_root = *rootfpp;
	*rootfpp = NULL;
	pdp->pd_dqres = dr;
	dr = NULL;
	/*
	 * The record holds its own reference now; the follow's is cleared
	 * after it and released after unlocking (L7).
	 */
	follow = dqres_follow_take_locked(p);
	p->p_flag2 |= P2_NO_NEW_PRIVS;
	/* An attached process is never excluded (base exclusion rule 3). */
	cap_exclusion_clear_locked(p, CAPX_CLEAR_DQ_ATTACH);
	/* An attached process acts without its software authority (D336). */
	cap_authority_strip_locked(p);
unlock:
	PWDDESC_XUNLOCK(pdp);
	PROC_UNLOCK(p);
out:
	FILEDESC_SUNLOCK(fdp);
	fddrop(fdp);
	if (dr != NULL)
		dqres_free_unused(dr);
	dqres_follow_release(follow);
	return (error);
}

/*
 * The exec guard's ATTACH at the exec's commit (capability-broker-rules.md
 * 4.15), from dev/dq's exec phase immediately before exec_new_vmspace():
 * td's own process, in exec and single-threaded, attached to b, the
 * binding of the queue whose file is qfp.  As dqres_attach, but neither
 * the debug check (the guard's reply ran p_canlaunchattach against the
 * queue's credential, and nothing can change the credential of a process
 * in exec since) nor the child rule (this is the exec'ing process).
 *
 * The attached process gets tables of its own, as the exec would give it:
 * a shared descriptor table is copied (fdunshare), and so is a shared
 * pwddesc, for every ABI (a Linux CLONE_FS sibling keeps the old one: the
 * attached process's directories are its Broker's).  The rules are checked
 * on the copies before either is installed, so a refusal leaves the
 * process unchanged: the queue's file in the table or an attach already
 * there is EBUSY; the open-directory rule leaves out close-on-exec
 * descriptors, which this exec closes, and refuses with EPERM.  The record
 * is installed with P2_NO_NEW_PRIVS, so a set-id image runs without the
 * privilege, and the process's authority is stripped, so the new image
 * runs without it.
 */
int
dqres_exec_attach(struct thread *td, struct dqres_binding *b, struct file *qfp,
    struct file **cwdfpp, struct file **rootfpp, uint32_t flags)
{
	struct filedesc *fdp, *nfdp;
	struct fdescenttbl *fdt;
	struct pwddesc *pdp, *npdp;
	struct dqres *dr;
	struct proc *p;
	int error, i;

	p = td->td_proc;
	KASSERT((p->p_flag & P_INEXEC) != 0,
	    ("dqres_exec_attach: process %d is not in exec", p->p_pid));
	KASSERT(p->p_numthreads == 1,
	    ("dqres_exec_attach: process %d is not single-threaded",
	    p->p_pid));
	if (dqres_ops == NULL)
		return (ENXIO);

	/* The tables the attach installs, checked before they are. */
	nfdp = fdunshare_copy(td);
	npdp = NULL;
	if (refcount_load(&p->p_pd->pd_refcount) != 1)
		npdp = pdcopy(p->p_pd);
	fdp = nfdp != NULL ? nfdp : p->p_fd;
	pdp = npdp != NULL ? npdp : p->p_pd;
	FILEDESC_SLOCK(fdp);
	PROC_LOCK(p);
	/*
	 * A Core exec is never held (dq_exec_commit() asserts it); the
	 * process may still be excluded from an excluded launcher, and the
	 * attach below clears that.
	 */
	PWDDESC_XLOCK(pdp);
	error = 0;
	if (p->p_pd->pd_dqres != NULL || pdp->pd_dqres != NULL)
		error = EBUSY;
	fdt = fdp->fd_files;
	for (i = 0; error == 0 && i < fdt->fdt_nfiles; i++) {
		if (fdt->fdt_ofiles[i].fde_file == qfp)
			error = EBUSY;
	}
	if (error == 0 && dqres_attach_dirs_check(fdp, pdp, *rootfpp != NULL,
	    (flags & DQ_ATTACH_F_NODIRS) != 0, true) != 0)
		error = EPERM;
	PWDDESC_XUNLOCK(pdp);
	PROC_UNLOCK(p);
	FILEDESC_SUNLOCK(fdp);
	if (error != 0) {
		fdunshare_discard(td, nfdp);
		if (npdp != NULL)
			pdcopy_discard(npdp);
		return (error);
	}

	/*
	 * Install the checked tables.  Nothing below fails: the process is
	 * single-threaded and the tables are its own, so no other process
	 * can add to them.
	 */
	fdunshare_install(td, nfdp);
	if (npdp != NULL)
		pd_replace(td, npdp);
	dr = dqres_alloc(M_WAITOK);
	fdp = p->p_fd;
	FILEDESC_SLOCK(fdp);
	PROC_LOCK(p);
	pdp = p->p_pd;
	PWDDESC_XLOCK(pdp);
	KASSERT(pdp->pd_procs == 1 && refcount_load(&fdp->fd_refcnt) == 1 &&
	    pdp->pd_dqres == NULL,
	    ("dqres_exec_attach: process %d's tables are shared", p->p_pid));
	dqres_ops->dro_hold(b);
	dr->dr_binding = b;
	dr->dr_cwd = *cwdfpp;
	*cwdfpp = NULL;
	dr->dr_root = *rootfpp;
	*rootfpp = NULL;
	pdp->pd_dqres = dr;
	p->p_flag2 |= P2_NO_NEW_PRIVS;
	cap_exclusion_clear_locked(p, CAPX_CLEAR_EXEC_ATTACH);
	cap_authority_strip_locked(p);
	/* The new image is not the guard's or a Broker's helper. */
	p->p_dqbroker_token = 0;
	PWDDESC_XUNLOCK(pdp);
	PROC_UNLOCK(p);
	FILEDESC_SUNLOCK(fdp);
	return (0);
}

/*
 * I5 (D137): a credential change an attached process may not make
 * (setcred, __mac_set_proc, auth_install(2)).  PROC_LOCK held: ATTACH
 * installs the record under it.
 */
bool
dqres_cred_change_refused(struct proc *p)
{

	PROC_LOCK_ASSERT(p, MA_OWNED);
	return (p->p_pd != NULL && p->p_pd->pd_dqres != NULL);
}

int
dqres_kpath_refused(struct thread *td)
{

	if (dqres_ops == NULL || (td->td_pflags2 & TDP2_DQ_NORESOLVE) != 0 ||
	    !dqres_proc_attached(td->td_proc))
		return (0);
	return (EPERM);
}

/*
 * Intents (D126).
 */

void
dq_intent_enter(struct thread *td, struct dq_intent *di, uint32_t op,
    uint32_t flags)
{

	/* Slot 1's ERELOOKUP must never reach syscallret (B1). */
	KASSERT((flags & DQI_PATH2) == 0 || (flags & DQI_NO_ERESTART) != 0,
	    ("dq: DQI_PATH2 intent without DQI_NO_ERESTART"));
	bzero(di, sizeof(*di));
	di->di_op = op;
	di->di_flags = flags;
	di->di_syscall = td->td_sa.code;
	di->di_errset = dq_errset_of_rop(op);
	di->di_prev = td->td_dqintent;
	td->td_dqintent = di;
}

/*
 * An entry point whose wrapper completes served answers (D157): accept is
 * the DQ_RACCEPT() set of FD, ATTR, LINK and OK the completion handles.
 * Only slot 0's class-1 lookup from an unrestricted real start offers them
 * to the controller; the ledger checks every such wrapper has a
 * completion.
 */
void
dq_intent_enter_served(struct thread *td, struct dq_intent *di, uint32_t op,
    uint32_t flags, uint32_t accept)
{

	KASSERT((accept & ~(DQ_RACCEPT(DQ_RESOLVE_FD) |
	    DQ_RACCEPT(DQ_RESOLVE_ATTR) | DQ_RACCEPT(DQ_RESOLVE_LINK) |
	    DQ_RACCEPT(DQ_RESOLVE_OK) | DQ_RACCEPT(DQ_RESOLVE_SWAP))) == 0,
	    ("dq: served kinds %#x", accept));
	dq_intent_enter(td, di, op, flags);
	di->di_flags |= DQI_SERVED;
	di->di_accept = accept;
}

/*
 * Fault injection (D157 test row): debug.dqres.drop_completion = N makes
 * the next N served answers skip their completion, so EDQRESOLVED escapes
 * the wrapper; syscallenter maps it to EIO, and its INVARIANTS assertion
 * is suppressed for that syscall only (TDP2_DQ_INJECTED).
 */
SYSCTL_NODE(_debug, OID_AUTO, dqres, CTLFLAG_RW | CTLFLAG_MPSAFE, 0,
    "DescriptorQueue resolution fault injection");
static u_int dqres_drop_completion;
SYSCTL_UINT(_debug_dqres, OID_AUTO, drop_completion, CTLFLAG_RW,
    &dqres_drop_completion, 0,
    "Drop the completion of the next N served answers (EIO)");

bool
dqres_inject_drop(struct thread *td)
{
	u_int n;

	do {
		n = atomic_load_int(&dqres_drop_completion);
		if (n == 0)
			return (false);
	} while (!atomic_cmpset_int(&dqres_drop_completion, n, n - 1));
	td->td_pflags2 |= TDP2_DQ_INJECTED;
	return (true);
}

/* Release an answer nobody completed (D171). */
static void
dqres_answer_free(struct thread *td, struct dqres_answer *ans)
{

	if (ans->da_obj != NULL || ans->da_swap != NULL)
		dqres_ops->dro_answer_release(td, ans);
	free(ans->da_ident, M_TEMP);
	free(ans->da_target, M_TEMP);
	bzero(ans, sizeof(*ans));
}

void
dq_intent_slot(struct dq_intent *di, int slot, const char *path,
    enum uio_seg seg, int dirfd)
{
	struct dq_islot *s;

	KASSERT(slot >= 0 && slot < DQ_INTENT_SLOTS, ("dq: slot %d", slot));
	s = &di->di_slot[slot];
	s->ds_path = path;
	s->ds_seg = seg;
	s->ds_dirfd = dirfd;
	s->ds_state = DQS_DECLARED;
	/* Only slot 1 of a DQI_PATH2 intent rides on slot 0's event. */
	s->ds_flags = (slot == 1 && (di->di_flags & DQI_PATH2) != 0) ?
	    DQS_F_PATH2 : 0;
}

/*
 * A kernel copy of a path the kernel looks up later through a buffer of
 * its own (AF_UNIX names, kldload's file, mount options): the slot matches
 * that lookup by content (the bytes and the directory descriptor), not by
 * pointer.  It must be consulted ahead with dqres_consult_slot; kpath need
 * only live until then.
 */
void
dq_intent_slot_content(struct dq_intent *di, int slot, const char *kpath,
    int dirfd)
{

	dq_intent_slot(di, slot, kpath, UIO_SYSSPACE, dirfd);
	di->di_slot[slot].ds_flags |= DQS_F_CONTENT;
}

static void
dq_islot_forget(struct dq_islot *s)
{

	if (s->ds_start_vp != NULL) {
		vrele(s->ds_start_vp);
		s->ds_start_vp = NULL;
	}
	if (s->ds_rdir_vp != NULL) {
		vrele(s->ds_rdir_vp);
		s->ds_rdir_vp = NULL;
	}
	if (s->ds_bytes != NULL) {
		free(s->ds_bytes, M_TEMP);
		s->ds_bytes = NULL;
	}
	if (s->ds_real != NULL) {
		free(s->ds_real, M_TEMP);
		s->ds_real = NULL;
	}
	if (s->ds_rstart != NULL) {
		free(s->ds_rstart, M_TEMP);
		s->ds_rstart = NULL;
	}
	s->ds_rlcf = 0;
	s->ds_rdirfd = false;
	s->ds_rcapdotdot = false;
	if (s->ds_root != NULL) {
		fdrop(s->ds_root, curthread);
		s->ds_root = NULL;
	}
	s->ds_rootdead = false;
	s->ds_start_obj = 0;
	s->ds_frf = 0;
	s->ds_ferr = 0;
	s->ds_len = 0;
	s->ds_start_kind = 0;
	s->ds_rflags = 0;
	if (s->ds_state != DQS_UNUSED)
		s->ds_state = DQS_DECLARED;
	s->ds_flags &= ~DQS_F_AHEAD;
}

static void dqres_dest_forget(struct dq_intent *di);
static void dqres_dest_release(struct dq_intent *di);

void
dq_intent_leave(struct thread *td, struct dq_intent *di)
{
	int i;

	KASSERT(td->td_dqintent == di, ("dq: intent %p left out of order",
	    di));
	for (i = 0; i < DQ_INTENT_SLOTS; i++)
		dq_islot_forget(&di->di_slot[i]);
	dqres_dest_forget(di);
	dqres_dest_release(di);
	if (di->di_res.da_kind != 0)
		dqres_answer_free(td, &di->di_res);
	free(di->di_startioctls, M_TEMP);
	if (di->di_haslimits)
		fdlimits_free(&di->di_limits);
	filecaps_free(&di->di_startxcaps);
	td->td_dqintent = di->di_prev;
}

/*
 * Answer blocks (design dq-jail-scope-and-capmode Part C, BR-D4).  An
 * open can be answered more than once (a REAL rewrite, a REALP walk's
 * links, a served root re-entered): every block tightens what the earlier
 * ones left, and none can loosen it.  dev/dq validated the block against
 * the event (an open that installs a descriptor, flags the rights cover);
 * a block that still meets another intent is refused, fail closed.
 */
int
dqres_limits_add(struct thread *td, struct fdlimits *fl)
{
	struct dq_intent *di;

	di = td->td_dqintent;
	if (di == NULL || di->di_op != DQ_ROP_OPEN ||
	    (di->di_flags & DQI_NOINSTALL) != 0) {
		fdlimits_free(fl);
		return (EIO);
	}
	if (!di->di_haslimits) {
		di->di_limits = *fl;
		bzero(fl, sizeof(*fl));
		di->di_haslimits = true;
		return (0);
	}
	fdlimits_tighten(&di->di_limits, fl);
	fdlimits_free(fl);
	return (0);
}

const struct fdlimits *
dqres_open_limits(struct thread *td)
{
	struct dq_intent *di;

	di = td->td_dqintent;
	if (__predict_true(di == NULL) || di->di_op != DQ_ROP_OPEN ||
	    !di->di_haslimits)
		return (NULL);
	return (&di->di_limits);
}

void
dqres_limits_note(struct thread *td, int fd, const cap_rights_t *rights,
    const struct fdinstall_prop *prop, bool clipped)
{
	uint32_t op __sdt_used;
	uint32_t states;

	states = prop->fip_xfer_state | prop->fip_cloexec_state << 8 |
	    prop->fip_clofork_state << 16;
	if (dqres_ops != NULL && dqres_ops->dro_limits_count != NULL)
		dqres_ops->dro_limits_count(clipped);
	op = td->td_dqintent != NULL ? td->td_dqintent->di_op : 0;
	SDT_PROBE5(dqres, , , limits__apply, op, fd, rights, states, clipped);
	AUDIT_ARG_DQLIMITS(rights, states);
}

static int
dq_islot_find(struct dq_intent *di, struct nameidata *ndp)
{
	struct dq_islot *s;
	int i;

	for (i = 0; i < DQ_INTENT_SLOTS; i++) {
		s = &di->di_slot[i];
		if (s->ds_state == DQS_UNUSED ||
		    s->ds_seg != ndp->ni_segflg || s->ds_dirfd != ndp->ni_dirfd)
			continue;
		if ((s->ds_flags & DQS_F_CONTENT) == 0) {
			if (s->ds_path == ndp->ni_dirp)
				return (i);
		} else if (s->ds_bytes != NULL &&
		    strcmp(s->ds_bytes, ndp->ni_cnd.cn_pnbuf) == 0)
			return (i);
	}
	return (-1);
}

/* D127: 1 user-origin, 2 kernel consumer, 3 kernel-origin. */
static uint32_t
dq_islot_class(struct dq_intent *di, struct dq_islot *s)
{

	if ((di->di_flags & DQI_KERNEL) != 0)
		return (3);
	if ((di->di_flags & DQI_USER) != 0 &&
	    (s->ds_flags & DQS_F_KCONSUMER) == 0)
		return (1);
	return (2);
}

static uint32_t
dq_class_rflags(uint32_t class)
{

	return (class == 1 ? DQ_RF_USER : class == 2 ? DQ_RF_KCONSUMER : 0);
}

static bool
dq_path_trailing_slash(const char *path)
{
	size_t len;

	len = strlen(path);
	if (len == 0 || path[len - 1] != '/')
		return (false);
	while (len > 0 && path[len - 1] == '/')
		len--;
	return (len > 0);
}

static uint32_t
dq_rflags(struct nameidata *ndp, uint32_t class)
{
	struct componentname *cnp;
	uint32_t rf;

	cnp = &ndp->ni_cnd;
	rf = dq_class_rflags(class);
	if ((ndp->ni_lcf & NI_LCF_STRICTREL) != 0)
		rf |= DQ_RF_STRICTREL;
	if ((cnp->cn_flags & RBENEATH) != 0)
		rf |= DQ_RF_BENEATH;
	if ((cnp->cn_flags & RINROOT) != 0)
		rf |= DQ_RF_RINROOT;
	if ((cnp->cn_flags & FOLLOW) == 0)
		rf |= DQ_RF_NOFOLLOW;
	if ((cnp->cn_flags & EMPTYPATH) != 0)
		rf |= DQ_RF_EMPTYPATH;
	if ((cnp->cn_flags & NOSYMLINKS) != 0)
		rf |= DQ_RF_NOSYMLINKS;
	if ((cnp->cn_flags & NOMAGICLINKS) != 0)
		rf |= DQ_RF_NOMAGICLINKS;
	if ((cnp->cn_flags & NOXDEV) != 0)
		rf |= DQ_RF_NOXDEV;
	/*
	 * namei sets TRAILINGSLASH only while it walks, after this
	 * consultation; the path says it already: a last component with a
	 * '/' after it ("/" alone has none).
	 */
	if ((cnp->cn_flags & TRAILINGSLASH) != 0 ||
	    dq_path_trailing_slash(cnp->cn_pnbuf))
		rf |= DQ_RF_TRAILINGSLASH;
	return (rf);
}

/*
 * A start hint (D131): the start's path relative to the process's root,
 * or ENOENT when the start is not under that root (Q15).  vn_fullpath
 * stops at the global root as well, and the global path of a start
 * outside a chroot or jail root (a directory descriptor opened before
 * chroot(2), the working directory chroot leaves behind) reads like a
 * path under that root.  So under a root other than the global one the
 * start's global path must lie under the root's, and the hint is what
 * follows; both walks use the root of one held pwd.  The walks can look
 * ".." up (vop_stdvptocnp), a kernel lookup of the consultation itself,
 * exempt.
 */
static int
dq_fullpath(struct vnode *vp, char **retbuf, char **freebuf)
{
	struct pwd *pwd;
	char *path, *pathfree, *rpath, *rpathfree;
	size_t rlen;
	int error, save;

	pwd = pwd_hold(curthread);
	DQRES_NORESOLVE_ENTER(save);
	error = vn_fullpath_global(vp, &path, &pathfree);
	if (error == 0 && pwd->pwd_rdir != NULL &&
	    pwd->pwd_rdir != rootvnode) {
		error = vn_fullpath_global(pwd->pwd_rdir, &rpath, &rpathfree);
		if (error == 0) {
			rlen = strlen(rpath);
			if (rlen == 1)		/* "/" */
				rlen = 0;
			if (strncmp(path, rpath, rlen) != 0 ||
			    (path[rlen] != '/' && path[rlen] != '\0'))
				error = ENOENT;
			else if (path[rlen] == '\0') {
				/* The root itself. */
				path += rlen - 1;
				path[0] = '/';
			} else
				path += rlen;
			free(rpathfree, M_TEMP);
		}
		if (error != 0)
			free(pathfree, M_TEMP);
	}
	DQRES_NORESOLVE_LEAVE(save);
	pwd_drop(pwd);
	if (error == 0) {
		*retbuf = path;
		*freebuf = pathfree;
	}
	return (error);
}

/*
 * The process root a standing rule may match this event under
 * (dq-standing-decisions §4.5), or NULL: a native process's own lookup
 * (an absolute start, or a relative one whose hint dev/dq checks, SR-W
 * 3.2), with neither a served root nor a served descriptor, not RINROOT
 * or ABSTRACT.  Set after dq_req_root, so rq_root is known.  Every other request
 * builder leaves it NULL; dq_standing_decide tests the conditions again.
 */
static struct vnode *
dq_standing_root(const struct dqres_req *rq, const struct dqres_snap *snap)
{

	if (!snap->dsn_native || snap->dsn_rdir == NULL || rq->rq_root != 0 ||
	    rq->rq_object != 0 ||
	    (rq->rq_rflags & (DQ_RF_RINROOT | DQ_RF_ABSTRACT)) != 0)
		return (NULL);
	/*
	 * SR-W 3.2: relative starts too; dev/dq decides a relative name only
	 * through its valid start hint, and only by an ERRNO or ASK rule.
	 */
	return (snap->dsn_rdir);
}

/*
 * The process's served root in an event (D184): its object and di_path,
 * so the controller resolves "/", absolute link targets and ".." at it.
 * rootfp is a snapshot's served root (NULL: real) and dead its
 * DR_ROOT_DEAD.  A dead root, or one whose identity cannot be read, is
 * EIO and nothing is posted: without the root's di_path the kernel could
 * not guard the answer (dq_served_root_guard), and with drs_root 0 the
 * controller would resolve as if the root were real.  *identp is the
 * root's identity (M_TEMP; NULL for a real root), kept for the guard.
 */
static int
dq_req_root(struct dqres_req *rq, struct file *rootfp, bool dead,
    struct dq_ident_file **identp)
{
	struct dq_ident_file *ident;
	uint64_t qgid;
	bool closed;

	*identp = NULL;
	if (dead)
		return (EIO);
	if (rootfp == NULL)
		return (0);
	ident = malloc(sizeof(*ident), M_TEMP, M_WAITOK);
	if (dqres_ops->dro_file_ident(rootfp, ident, &qgid, &closed) != 0) {
		free(ident, M_TEMP);
		return (EIO);
	}
	rq->rq_root = dqres_ops->dro_file_objid(rootfp);
	rq->rq_rootpath = ident->di_path;
	rq->rq_rootpathlen = ident->di_pathlen;
	*identp = ident;
	return (0);
}

/*
 * Under a served root every served answer must be presentable (D174):
 * its di_path at or under the root's.  The controller clamps ".." at the
 * root (D184); this is the kernel's guard, whatever the start.  root is
 * the identity dq_req_root posted (NULL when the root is real), so the
 * answer is checked against the root the controller was told.  OK
 * carries no identity.
 */
static int
dq_served_root_guard(const struct dq_ident_file *root,
    const struct dqres_answer *ans)
{

	if (root == NULL || ans->da_ident == NULL)
		return (0);
	if (!dqres_path_under(root->di_path, root->di_pathlen,
	    ans->da_ident->di_path, ans->da_ident->di_pathlen))
		return (ENOTCAPABLE);
	return (0);
}

/*
 * D165's lexical pre-checks of a path posted before its namei, refused
 * with no event: under STRICTREL or BENEATH an absolute path, RINROOT, a
 * ".." as the first component after empty and "." ones (it names the
 * start's parent), and any ".." when strict (capability mode or a
 * limited-rights descriptor: what namei_setup's NI_LCF_STRICTREL holds
 * before O_RESOLVE_BENEATH is folded in) and vfs.lookup_cap_dotdot is 0;
 * O_RESOLVE_BENEATH alone keeps "..", as namei does.  Everything else is
 * posted: "link/../../x" with link -> a/b is legal and only the
 * controller knows the link; the post-check holds a result inside.
 * With link, p is a symbolic link's text met by a REALP answer's real
 * walk (K2a; namei_handle_root's and nameicap_check_dotdot's refusals of a
 * real start's walk): relative to the link's directory, not the start, so
 * a leading ".." is not refused for itself.
 */
static int
dq_path_precheck(const char *p, uint32_t rflags, bool strict, bool capdotdot,
    bool link)
{
	const char *q;
	size_t n;
	bool first;

	if ((rflags & (DQ_RF_STRICTREL | DQ_RF_BENEATH)) == 0)
		return (0);
	if (p[0] == '/' || (rflags & DQ_RF_RINROOT) != 0)
		return (ENOTCAPABLE);
	first = !link;
	for (;;) {
		while (*p == '/')
			p++;
		if (*p == '\0')
			break;
		for (q = p; *q != '\0' && *q != '/'; q++)
			;
		n = q - p;
		if (n == 2 && p[0] == '.' && p[1] == '.') {
			if (first || (strict && !capdotdot))
				return (ENOTCAPABLE);
		}
		if (!(n == 1 && p[0] == '.'))
			first = false;
		p = q;
	}
	return (0);
}

/*
 * A slot's own directory descriptor, fetched before its namei (round 2 of
 * the 1c-iii-b review): the rights the slot's lookup needs of it
 * (ds_rights) and CAP_LOOKUP, UF_LOOKUP_CAPMODE, and the restrictions it
 * puts on the lookup (limited rights or capability mode: STRICTREL;
 * UF_RESOLVE_BENEATH: BENEATH) recorded in ds_frf.  A served directory of
 * the caller's own queue is the start SERVED, its object, its presented
 * path the hint.  For the second path of a two-path operation, whose
 * namei may never run (an OK answer completes the operation), the errors
 * that namei would return are returned here, before anything is posted:
 * the descriptor's own (EBADF, ENOTCAPABLE), ENOTDIR for a file, and
 * EXDEV for any other served directory (D170).  A slot consulted ahead
 * keeps the old behaviour (its namei runs and fails).  *vpp is a real
 * directory, referenced, or NULL.
 */
static int
dq_islot_fetch_dirfd(struct thread *td, struct dq_islot *s, char **hintp,
    char **freep, struct vnode **vpp)
{
	struct dq_ident_file *ident;
	struct filecaps fcaps;
	struct dqres *dr;
	struct file *fp;
	cap_rights_t rights;
	uint64_t obj, qgid;
	uint32_t kind;
	uint8_t fl;
	int error, serr;
	bool closed, path2;

	*vpp = NULL;
	path2 = (s->ds_flags & DQS_F_PATH2) != 0;
	rights = s->ds_rights != NULL ? *s->ds_rights : cap_no_rights;
	cap_rights_set_one(&rights, CAP_LOOKUP);
	fl = 0;
	error = fget_cap(td, s->ds_dirfd, &rights, &fl, &fp, &fcaps);
	if (error != 0) {
		/*
		 * Its own namei reports it, in FreeBSD's order (round 3);
		 * behind a served first path it is returned early (round 4).
		 */
		s->ds_frf |= DQS_FRF_UNUSABLE;
		if (s->ds_ferr == 0)
			s->ds_ferr = error;
		return (0);
	}
	if ((fl & UF_LOOKUP_CAPMODE) != 0 && !IN_CAPABILITY_MODE(td)) {
		s->ds_frf |= DQS_FRF_UNUSABLE;
		if (s->ds_ferr == 0)
			s->ds_ferr = ENOTCAPABLE;
	}
	if (!filecaps_full(&fcaps) || IN_CAPABILITY_MODE(td))
		s->ds_frf |= DQ_RF_STRICTREL;
	if ((fl & UF_RESOLVE_BENEATH) != 0)
		s->ds_frf |= DQ_RF_BENEATH;
	filecaps_free(&fcaps);
	if (error == 0 && fp->f_vnode != NULL) {
		if (fp->f_vnode->v_type == VDIR || s->ds_bytes[0] == '\0') {
			vref(fp->f_vnode);
			*vpp = fp->f_vnode;
		} else {
			s->ds_frf |= DQS_FRF_UNUSABLE;	/* ENOTDIR at namei */
			if (s->ds_ferr == 0)
				s->ds_ferr = ENOTDIR;
		}
	} else if (error == 0) {
		dr = atomic_load_ptr(&td->td_proc->p_pd->pd_dqres);
		serr = ENOTTY;
		kind = 0;
		if (dr != NULL && fp->f_type == DTYPE_DQ)
			serr = dqres_ops->dro_start(td, dr->dr_binding, fp,
			    &kind, &obj);
		if (serr == 0 && kind == DQ_KIND_DIR &&
		    s->ds_bytes[0] != '\0') {
			s->ds_start_kind = DQ_START_SERVED;
			s->ds_start_obj = obj;
			ident = malloc(sizeof(*ident), M_TEMP, M_WAITOK);
			if (dqres_ops->dro_file_ident(fp, ident, &qgid,
			    &closed) == 0) {
				*hintp = *freep = malloc(ident->di_pathlen + 1,
				    M_TEMP, M_WAITOK);
				memcpy(*hintp, ident->di_path,
				    ident->di_pathlen + 1);
			}
			free(ident, M_TEMP);
		} else if (path2 && kind == DQ_KIND_DIR && serr != EIO &&
		    s->ds_ferr == 0 && s->ds_bytes[0] != '\0') {
			/*
			 * Another queue's served directory (D170): early,
			 * unless an error FreeBSD's lookup gives first (an
			 * empty path's ENOENT, UF_LOOKUP_CAPMODE's
			 * ENOTCAPABLE) is already recorded (round 4b).
			 */
			error = EXDEV;
			if (dr != NULL)
				dqres_ops->dro_exdev(dr->dr_binding);
		} else {
			s->ds_frf |= DQS_FRF_UNUSABLE;	/* its namei says */
			if (s->ds_ferr == 0)
				s->ds_ferr = serr == EIO ? EIO : ENOTDIR;
		}
	}
	fdrop(fp, td);
	return (error);
}

/*
 * A fetched slot whose start is the served cwd (relative, AT_FDCWD) or
 * the served root (absolute) of its snapshot (D177): the start SERVED,
 * its object and di_path the hint.  Only class 1 starts there; a kernel
 * consumer's slot (swapon, kldload, ...) is EXDEV (D175).  A dead or
 * revoked start is EIO, and so is any served start while the root is
 * dead (no root to post or guard by).  *handledp is false when the start
 * is real.
 */
static int
dq_islot_fetch_served(struct thread *td, struct dq_islot *s,
    const struct dqres_snap *snap, bool abs, uint32_t class, char **hintp,
    char **freep, bool *handledp)
{
	struct dq_ident_file *ident;
	struct dqres *dr;
	struct file *fp;
	uint64_t obj, qgid;
	uint32_t kind;
	int error;
	bool closed, dead;

	*handledp = false;
	fp = abs ? s->ds_root : snap->dsn_cwd;
	dead = (snap->dsn_flags & (abs ? DR_ROOT_DEAD : DR_CWD_DEAD)) != 0;
	dr = atomic_load_ptr(&td->td_proc->p_pd->pd_dqres);
	if ((fp == NULL && !dead) || dr == NULL)
		return (0);
	*handledp = true;
	if (class != 1) {
		dqres_ops->dro_exdev(dr->dr_binding);
		return (EXDEV);
	}
	if (dead || s->ds_rootdead)
		return (EIO);
	error = dqres_ops->dro_start(td, dr->dr_binding, fp, &kind, &obj);
	if (error == 0 && kind != DQ_KIND_DIR)
		error = EIO;
	if (error != 0)
		return (error);
	s->ds_start_kind = DQ_START_SERVED;
	s->ds_start_obj = obj;
	ident = malloc(sizeof(*ident), M_TEMP, M_WAITOK);
	if (dqres_ops->dro_file_ident(fp, ident, &qgid, &closed) == 0) {
		*hintp = *freep = malloc(ident->di_pathlen + 1, M_TEMP,
		    M_WAITOK);
		memcpy(*hintp, ident->di_path, ident->di_pathlen + 1);
	}
	free(ident, M_TEMP);
	return (0);
}

/*
 * Consult a declared slot before its own namei (slot 1 of a DQI_PATH2
 * intent, or dqres_consult_slot): copy the declared path, derive the
 * slot's own start kind from its leading '/' and its dirfd, and hold the
 * start it names now: the cwd or the dirfd's vnode, or for an absolute
 * path both roots namei may start at (the ABI root it tries first and the
 * process root of its restart).  The first namei checks it starts there.
 * The start and the served root it is posted with come from one snapshot
 * (D177); the slot keeps the root (ds_root) for its consultation.
 * *hintp is the start hint (best effort, *freep to free; none for an
 * absolute path).
 */
static int
dq_islot_fetch(struct thread *td, struct dq_islot *s, uint32_t class,
    char **hintp, char **freep)
{
	struct dqres_snap snap;
	struct pwd *pwd;
	struct vnode *vp;
	char *buf;
	size_t len;
	int error;
	bool served;

	*hintp = *freep = NULL;
	buf = malloc(MAXPATHLEN, M_TEMP, M_WAITOK);
	if (s->ds_seg == UIO_SYSSPACE)
		error = copystr(s->ds_path, buf, MAXPATHLEN, &len);
	else
		error = copyinstr(s->ds_path, buf, MAXPATHLEN, &len);
	if (error != 0) {
		if ((s->ds_flags & DQS_F_PATH2) == 0) {
			free(buf, M_TEMP);
			return (error);
		}
		/*
		 * A second path that cannot be copied (EFAULT, ENAMETOOLONG)
		 * is deferred with its lookup's other errors (below): it is
		 * posted empty.  kern_renameat and kern_linkat copy it only
		 * in its own namei, after the first path's lookup and
		 * link(2)'s directory test, whose errors come first.
		 */
		buf[0] = '\0';
		len = 1;
		s->ds_frf |= DQS_FRF_UNUSABLE;
		s->ds_ferr = error;
		error = 0;
	}
	s->ds_bytes = buf;
	s->ds_len = len - 1;
	if ((s->ds_flags & DQS_F_CONTENT) != 0)
		s->ds_path = NULL;	/* the caller's copy may go now */
	vp = NULL;
	/*
	 * The errors the slot's own lookup will give, deferred (round 4):
	 * behind a real first path the slot takes PASS only and its namei
	 * reports them in FreeBSD's order; behind a served one they are
	 * returned before posting.  An empty path's ENOENT comes first (namei
	 * refuses it before namei_setup), then capability mode's ECAPMODE at
	 * AT_FDCWD, then the descriptor's.
	 */
	if ((s->ds_flags & DQS_F_PATH2) != 0 && buf[0] == '\0' &&
	    s->ds_ferr == 0) {
		s->ds_frf |= DQS_FRF_UNUSABLE;
		s->ds_ferr = ENOENT;
	}
	if (IN_CAPABILITY_MODE(td)) {
		s->ds_frf |= DQ_RF_STRICTREL;
		if (s->ds_dirfd == AT_FDCWD) {
			s->ds_frf |= DQS_FRF_UNUSABLE;
			if (s->ds_ferr == 0)
				s->ds_ferr = ECAPMODE;
		} else if (buf[0] == '/') {
			/* namei_handle_root under STRICTREL. */
			s->ds_frf |= DQS_FRF_UNUSABLE;
			if (s->ds_ferr == 0)
				s->ds_ferr = ENOTCAPABLE;
		}
	}
	pwd = pwd_hold_dqres(td, &snap);
	KASSERT(s->ds_root == NULL, ("%s: slot root already held", __func__));
	s->ds_root = snap.dsn_root;
	snap.dsn_root = NULL;
	s->ds_rootdead = (snap.dsn_flags & DR_ROOT_DEAD) != 0;
	error = 0;
	/* A served cwd or root (D175, D177). */
	if ((buf[0] == '/' || s->ds_dirfd == AT_FDCWD) && s->ds_ferr == 0 &&
	    buf[0] != '\0') {
		error = dq_islot_fetch_served(td, s, &snap, buf[0] == '/',
		    class, hintp, freep, &served);
		if (error == 0 && served && (s->ds_flags & DQS_F_PATH2) != 0)
			error = dq_path_precheck(buf, s->ds_frf,
			    (s->ds_frf & DQ_RF_STRICTREL) != 0,
			    namei_cap_dotdot(), false);
		if (error != 0 || served)
			goto out;
	}
	if (buf[0] == '/') {
		s->ds_start_kind = DQ_START_REAL_ROOT;
		vref(pwd->pwd_adir);
		s->ds_start_vp = pwd->pwd_adir;
		vref(pwd->pwd_rdir);
		s->ds_rdir_vp = pwd->pwd_rdir;
		goto out;
	} else if (s->ds_dirfd == AT_FDCWD) {
		s->ds_start_kind = DQ_START_REAL_CWD;
		vp = pwd->pwd_cdir;
		vref(vp);
	} else {
		s->ds_start_kind = DQ_START_REAL_DIRFD;
		/* A bad dirfd fails the namei itself; no hint then. */
		error = dq_islot_fetch_dirfd(td, s, hintp, freep, &vp);
		/* A served second start is refused early (D165, round 3). */
		if (error == 0 && (s->ds_flags & DQS_F_PATH2) != 0 &&
		    s->ds_start_kind == DQ_START_SERVED && s->ds_ferr == 0)
			error = dq_path_precheck(buf, s->ds_frf,
			    (s->ds_frf & DQ_RF_STRICTREL) != 0,
			    namei_cap_dotdot(), false);
		if (error != 0) {
			if (vp != NULL)
				vrele(vp);
			goto out;
		}
		if (s->ds_start_kind == DQ_START_SERVED)
			goto out;
	}
	s->ds_start_vp = vp;
	if (vp != NULL && dq_fullpath(vp, hintp, freep) != 0)
		*hintp = *freep = NULL;
out:
	dqres_snap_release(&snap);
	pwd_drop(pwd);
	if (error != 0) {
		free(*freep, M_TEMP);
		*hintp = *freep = NULL;
	}
	return (error);
}

/*
 * Does a carried slot's namei start where the controller was told?  An
 * absolute path starts at the ABI root, or at the process root when namei
 * restarted there (ISRESTARTED).
 */
static bool
dq_islot_start_same(struct dq_islot *s, struct nameidata *ndp,
    struct vnode *dp)
{

	if (s->ds_start_vp == dp)
		return (true);
	return (s->ds_start_kind == DQ_START_REAL_ROOT &&
	    (ndp->ni_cnd.cn_flags & ISRESTARTED) != 0 && s->ds_rdir_vp == dp);
}

/*
 * A carried slot (DQS_CARRIED or bound) whose namei differs from what
 * the controller saw.  It never waits here: slot 1 of a DQI_PATH2 intent
 * drops both slots and answers ERELOOKUP (kern_renameat and kern_linkat
 * loop, consulting both again; dq_intent_enter asserted they are
 * DQI_NO_ERESTART, so this never reaches syscallret); a slot consulted
 * ahead answers EIO.
 */
static int
dq_islot_mismatch(struct dq_intent *di, struct dq_islot *s)
{

	if ((s->ds_flags & DQS_F_PATH2) != 0) {
		MPASS((di->di_flags & (DQI_PATH2 | DQI_NO_ERESTART)) ==
		    (DQI_PATH2 | DQI_NO_ERESTART));
		dq_islot_forget(&di->di_slot[0]);
		dq_islot_forget(s);
		return (ERELOOKUP);
	}
	dq_islot_forget(s);
	return (EIO);
}

/*
 * The accept set (D158, plan 4.2).  Errnos are always accepted
 * (allow-listed).
 *
 * From a real start: PASS always.  REAL (D167) for a class-1 lookup of
 * any intent but DQI_PATH2, without STRICTREL, BENEATH, RINROOT,
 * NOSYMLINKS, NOMAGICLINKS or NOXDEV, not an O_NAMEDATTR open, with a
 * non-empty path.  The entry point's served kinds under the same
 * conditions, only for slot 0 of a DQI_SERVED intent consulted in its own
 * namei (not carried, ahead or content).  An empty path (AT_EMPTY_PATH,
 * O_EMPTY_PATH) names the real descriptor itself: only the real operation
 * applies (a served answer would skip linkat's PRIV_VFS_FHOPEN, make
 * fstatat differ from fstat, or replace a real reopen).
 *
 * From a served start (served): never PASS.  The served kinds of slot 0
 * whatever the restrictions (D165 checks them after the reply), REAL as
 * above; an empty path is an O_EMPTY_PATH open (D164): served kinds only.
 * A re-consultation of a two-path operation's slot 0 (resymlink) takes no
 * served kind: its event does not carry the second path.  REALP (K2a) is
 * REAL for a restricted lookup: offered where the restrictions withhold
 * REAL, for slot 0 of any intent but DQI_PATH2 consulted in its own namei,
 * not an O_NAMEDATTR open, with a non-empty path, and again at the links
 * its real walk meets (DQ_RF_RESTRICTED_RESTART), not at a served root's
 * re-entry.  Its presented identity is what D165 checks; REAL, which has
 * none, stays withheld.
 */
#define	DQ_RF_NOREAL	(DQ_RF_STRICTREL | DQ_RF_BENEATH | DQ_RF_RINROOT | \
	DQ_RF_NOSYMLINKS | DQ_RF_NOMAGICLINKS | DQ_RF_NOXDEV)

static uint32_t
dq_accept(struct dq_intent *di, struct dq_islot *s, int slot, uint32_t class,
    uint32_t rflags, struct nameidata *ndp, bool served, bool resymlink)
{
	uint32_t a;
	bool empty, unrestricted;

	a = served ? 0 : DQ_RACCEPT(DQ_RESOLVE_PASS);
	/*
	 * A core file's name (C18, class 3): PASS from a real start, or
	 * REAL (the controller says where), unrestricted and non-empty.
	 */
	if (s != NULL && class == 3 && di->di_op == DQ_ROP_COREDUMP &&
	    (rflags & DQ_RF_NOREAL) == 0 && ndp->ni_cnd.cn_pnbuf[0] != '\0')
		return (a | DQ_RACCEPT(DQ_RESOLVE_REAL));
	if (s == NULL || class != 1)
		return (a);
	empty = ndp->ni_cnd.cn_pnbuf[0] == '\0';
	unrestricted = (rflags & DQ_RF_NOREAL) == 0 &&
	    (ndp->ni_cnd.cn_flags & OPENNAMED) == 0 && !empty;
	if (unrestricted && (di->di_flags & DQI_PATH2) == 0)
		a |= DQ_RACCEPT(DQ_RESOLVE_REAL);
	if (served && slot == 0 && (rflags & DQ_RF_NOREAL) != 0 &&
	    (!resymlink || (rflags & DQ_RF_RESTRICTED_RESTART) != 0) &&
	    (di->di_flags & DQI_PATH2) == 0 &&
	    (s->ds_flags & (DQS_F_PATH2 | DQS_F_AHEAD | DQS_F_CONTENT)) == 0 &&
	    (ndp->ni_cnd.cn_flags & OPENNAMED) == 0 && !empty)
		a |= DQ_RACCEPT(DQ_RESOLVE_REALP);
	if (slot != 0 || (di->di_flags & DQI_SERVED) == 0 ||
	    (s->ds_flags & (DQS_F_PATH2 | DQS_F_AHEAD | DQS_F_CONTENT)) != 0 ||
	    (resymlink && (di->di_flags & DQI_PATH2) != 0))
		return (a);
	if (served ? (ndp->ni_cnd.cn_flags & OPENNAMED) == 0 : unrestricted)
		a |= di->di_accept;
	/*
	 * D165 checks a served answer against the start's presented path
	 * after the reply.  A swapped real file has no presented path to
	 * check, so a restricted lookup is not offered one.
	 */
	if (served && (rflags & DQ_RF_NOREAL) != 0)
		a &= ~DQ_RACCEPT(DQ_RESOLVE_SWAP);
	return (a);
}

/*
 * A REAL answer (D167): the path namei continues from replaces the whole
 * remaining path, counted as one step toward MAXSYMLINKS (shared with
 * symlinks).  The caller starts again at the process root (ni_rootdir =
 * pwd_rdir, ISRESTARTED: the Linux ABI root's restart never runs after a
 * rewrite) and re-records the audited path.
 */
static int
dq_real_rewrite(struct nameidata *ndp, const char *real)
{
	struct componentname *cnp;
	size_t len, olen;
	bool slash;

	cnp = &ndp->ni_cnd;
	if (ndp->ni_loopcnt++ >= MAXSYMLINKS)
		return (ELOOP);
	/*
	 * A replaced path ending in '/' keeps it (review round 2): "x/" of a
	 * file stays ENOTDIR, an O_CREAT of "new/" ENOENT, and a final
	 * symlink is followed.  The answer is normalized, so only "/" ends
	 * in one already.
	 */
	olen = strlen(cnp->cn_pnbuf);
	len = strlen(real);
	/*
	 * Also after a final "." or ".." (round 3): "file/." stays ENOTDIR.
	 */
	slash = olen > 0 && real[len - 1] != '/' &&
	    (cnp->cn_pnbuf[olen - 1] == '/' ||
	    (cnp->cn_pnbuf[olen - 1] == '.' && (olen == 1 ||
	    cnp->cn_pnbuf[olen - 2] == '/' ||
	    (cnp->cn_pnbuf[olen - 2] == '.' && (olen == 2 ||
	    cnp->cn_pnbuf[olen - 3] == '/')))));
	if (len + (slash ? 1 : 0) + 1 > MAXPATHLEN)
		return (ENAMETOOLONG);
	memcpy(cnp->cn_pnbuf, real, len + 1);
	if (slash) {
		cnp->cn_pnbuf[len++] = '/';
		cnp->cn_pnbuf[len] = '\0';
	}
	cnp->cn_nameptr = cnp->cn_pnbuf;
	ndp->ni_pathlen = len + 1;
	return (0);
}

/*
 * A REALP answer (K2a), after D165 accepted its presented identity: the
 * real path replaces the remaining path as REAL's does, and the walk of
 * it is no longer bound to the start's subtree, which D165 checked on the
 * presented path.  The capability-mode and O_RESOLVE_BENEATH state
 * (NI_LCF_STRICTREL, NI_LCF_CAP_DOTDOT and their ktrace pair, which would
 * otherwise refuse or report the absolute path) is cleared, and
 * NI_LCF_DQREALP set: namei_setup's RINROOT and RBENEATH blocks then skip
 * and the walk lets the real path cross mounts under NOXDEV (checked on
 * the presented device).  The component flags themselves (RBENEATH,
 * RINROOT, NOXDEV) stay in cn_flags: ni_lcf is reset at every namei
 * restart, so a restart (ERESTART, or a caller's NDREINIT loop) is
 * restricted again and replays this answer from the slot.  NOSYMLINKS
 * and NOMAGICLINKS, which do not depend on the start, keep applying.
 * NIRES_STRICTREL and NIRES_BENEATH stay in ni_resflags and ni_filecaps
 * keeps the start descriptor's capabilities (fgetvp_lookup_start), so
 * kern_openat installs the result with the start's rights and inherits
 * O_RESOLVE_BENEATH, as a real openat under STRICTREL does.  Every link
 * the walk meets is consulted again (dq_symlink_restricted).
 *
 * NI_LCF_SCOPEDROOT and ni_rbeneath_dpp are set only by namei_setup's
 * blocks after the served branch: the first rewrite runs before them and
 * every later one on a walk that skips them, so SCOPEDROOT is never set
 * here (asserted); ni_rbeneath_dpp, which holds no reference without it,
 * is cleared.
 */
static int
dq_realp_rewrite(struct nameidata *ndp, const char *real)
{
	int error;

	error = dq_real_rewrite(ndp, real);
	if (error != 0)
		return (error);
	KASSERT((ndp->ni_lcf & NI_LCF_SCOPEDROOT) == 0,
	    ("dq: REALP rewrite of a scoped walk, lcf %#x", ndp->ni_lcf));
	/* Unreferenced without SCOPEDROOT; may be a reused ndp's. */
	ndp->ni_rbeneath_dpp = NULL;
	ndp->ni_lcf &= ~(NI_LCF_STRICTREL | NI_LCF_CAP_DOTDOT |
	    NI_LCF_KTR_FLAGS);
	ndp->ni_lcf |= NI_LCF_DQREALP;
	return (0);
}

/*
 * D165 refused a lookup (rev 3.2, R6-3b): a capability-traced lookup
 * (lcf, its NI_LCF_KTR_FLAGS) reports ENOTCAPABLE as namei reports a
 * capability violation, with the path refused (the presented one after a
 * reply), so ktrace -t p shows what a real start's lookup would show.
 */
static void
dq_capfail(int lcf, int error, const char *path)
{

#ifdef KTRACE
	if (error == ENOTCAPABLE && (lcf & NI_LCF_KTR_FLAGS) != 0)
		ktrcapfail(CAPFAIL_NAMEI, path);
#endif
}

/*
 * A served answer's start capabilities (D159): a served descriptor's
 * (ni_filecaps, from fgetvp_lookup_start), intersected at install; a
 * served cwd or root has none to intersect.
 */
static void
dq_intent_startcaps(struct dq_intent *di, struct nameidata *ndp,
    bool limited)
{

	di->di_startlimited = limited;
	di->di_startrights = ndp->ni_filecaps.fc_rights;
	di->di_startfcntls = ndp->ni_filecaps.fc_fcntls;
	/* An O_EMPTY_PATH reopen's source entry: its states (fdprop_reopen). */
	di->di_startprop = ndp->ni_fdprop;
	filecaps_free(&di->di_startxcaps);
	if (cap_rights_is_valid(&ndp->ni_xfercaps.fc_rights))
		(void)filecaps_copy(&ndp->ni_xfercaps, &di->di_startxcaps,
		    true);
	/* The start's ioctl list, installed as real openat would (D159). */
	free(di->di_startioctls, M_TEMP);
	di->di_startioctls = NULL;
	di->di_startnioctls = ndp->ni_filecaps.fc_nioctls;
	if (ndp->ni_filecaps.fc_nioctls > 0 &&
	    ndp->ni_filecaps.fc_ioctls != NULL) {
		di->di_startioctls = malloc(sizeof(u_long) *
		    ndp->ni_filecaps.fc_nioctls, M_TEMP, M_WAITOK);
		memcpy(di->di_startioctls, ndp->ni_filecaps.fc_ioctls,
		    sizeof(u_long) * ndp->ni_filecaps.fc_nioctls);
	} else if (ndp->ni_filecaps.fc_nioctls > 0)
		di->di_startnioctls = 0;	/* a dropped list permits none */
}

/* The bytes a slot cached are the lookup's. */
static bool
dq_islot_same_bytes(struct dq_islot *s, struct nameidata *ndp, size_t len)
{

	return (s->ds_bytes != NULL && s->ds_len == len &&
	    memcmp(s->ds_bytes, ndp->ni_cnd.cn_pnbuf, len) == 0);
}

/* Cache a REAL answer in a slot (D167), taking the answer's copy. */
static void
dq_islot_take_real(struct dq_islot *s, struct dqres_answer *ans)
{

	free(s->ds_real, M_TEMP);
	s->ds_real = ans->da_target;
	ans->da_target = NULL;
	ans->da_kind = 0;
}

/*
 * The choke point, from namei_setup with the start computed (dp, the root
 * vnode actually used for an absolute path, 0c item 3), references held
 * and no lock taken (D149).  0 continues the lookup unchanged, or with
 * *realp set when a REAL answer (D167) rewrote cn_pnbuf to the real
 * absolute path to start from; an errno ends it (namei_setup releases
 * what it took).
 */
int
dqres_namei(struct nameidata *ndp, struct vnode *dp, bool abs,
    const struct dqres_snap *snap, bool *realp)
{
	struct componentname *cnp;
	struct thread *td;
	struct pwddesc *pdp;
	struct dqres *dr;
	struct dq_intent *di;
	struct dq_islot *s, *s1;
	struct dqres_req rq;
	struct dqres_answer ans;
	struct dq_ident_file *rootid;
	char *fullpath, *freepath, *hint2, *freehint2;
	size_t len;
	uint32_t rflags, start_kind;
	int error, slot;
	bool carried, same;

	td = curthread;
	*realp = false;
	if (dqres_ops == NULL)
		return (0);
	pdp = td->td_proc->p_pd;
	dr = atomic_load_ptr(&pdp->pd_dqres);
	if (dr == NULL)
		return (0);
	cnp = &ndp->ni_cnd;
	di = td->td_dqintent;
	/* Completions perform no lookups (D157). */
	KASSERT(di == NULL || (di->di_flags & DQI_COMPLETING) == 0,
	    ("dq: lookup inside a completion, syscall %d", td->td_sa.code));
	slot = di != NULL ? dq_islot_find(di, ndp) : -1;
	s = slot >= 0 ? &di->di_slot[slot] : NULL;
	carried = s != NULL &&
	    (s->ds_flags & (DQS_F_PATH2 | DQS_F_AHEAD)) != 0 &&
	    (s->ds_state == DQS_CARRIED || s->ds_state == DQS_PASSED);
	/*
	 * An exempt region skips every lookup except one a carried slot
	 * names: that was consulted before the region and is checked here
	 * (never consulted again).
	 */
	if ((td->td_pflags2 & TDP2_DQ_NORESOLVE) != 0 && !carried)
		return (0);

	bzero(&rq, sizeof(rq));
	if (s != NULL) {
		rq.rq_class = dq_islot_class(di, s);
		rq.rq_op = di->di_op;
		rq.rq_mode = di->di_mode;
		rq.rq_write = (di->di_flags & DQI_WRITE) != 0;
		/* A served fd argument goes with the path it names (B4). */
		rq.rq_object = slot == 0 ? di->di_drs_object : 0;
		rq.rq_syscall = di->di_syscall;
		rq.rq_errset = di->di_errset;
		rq.rq_expected_locks = di->di_expected_locks;
		rq.rq_no_erestart = (di->di_flags & DQI_NO_ERESTART) != 0;
	} else {
		/*
		 * Unmarked: a ledger failure (M2), counted.  A user-space
		 * path is consulted anyway as INTERNAL (fail closed by the
		 * controller).  A kernel-space one outside an exempt region
		 * is refused: an exempt site, a refusal or a mark covers
		 * every kernel-space lookup the ledger knows, and one a
		 * racing ATTACH exposes mid-syscall fails closed.
		 */
		dqres_ops->dro_unmarked(dr->dr_binding);
		if (ndp->ni_segflg != UIO_USERSPACE)
			return (EPERM);
		rq.rq_class = 2;
		rq.rq_op = DQ_ROP_INTERNAL;
		rq.rq_syscall = td->td_sa.code;
	}
	if (abs)
		start_kind = DQ_START_REAL_ROOT;
	else if (ndp->ni_dirfd == AT_FDCWD && ndp->ni_startdir == NULL)
		start_kind = DQ_START_REAL_CWD;
	else
		start_kind = DQ_START_REAL_DIRFD;
	rflags = dq_rflags(ndp, rq.rq_class);
	len = strlen(cnp->cn_pnbuf);

	if (carried && s->ds_state == DQS_CARRIED) {
		/*
		 * Consulted before this namei: the first namei binds the
		 * slot when it resolves the bytes the controller saw from
		 * the start it was told, and records its lookup flags.
		 */
		if (s->ds_start_kind == start_kind && s->ds_len == len &&
		    memcmp(s->ds_bytes, cnp->cn_pnbuf, len) == 0 &&
		    dq_islot_start_same(s, ndp, dp)) {
			/* A REAL consulted ahead needs an unrestricted lookup. */
			if (s->ds_real != NULL && (rflags & DQ_RF_NOREAL) != 0)
				return (dq_islot_mismatch(di, s));
			s->ds_rflags = rflags;
			s->ds_state = DQS_PASSED;
			if (s->ds_real != NULL) {
				*realp = true;
				return (dq_real_rewrite(ndp, s->ds_real));
			}
			return (0);
		}
		return (dq_islot_mismatch(di, s));
	}
	if (s != NULL && s->ds_state == DQS_PASSED) {
		/*
		 * A restart: identical content reuses the PASS.  A carried
		 * slot's lookup flags were never posted, so only its bytes
		 * and start are compared (a snapshot's CREATE and DELETE
		 * of the same consulted name, the linker's two classes).
		 */
		same = s->ds_start_kind == start_kind &&
		    (carried || s->ds_rflags == rflags) && s->ds_len == len &&
		    memcmp(s->ds_bytes, cnp->cn_pnbuf, len) == 0 &&
		    (carried ? dq_islot_start_same(s, ndp, dp) :
		    s->ds_start_vp == dp);
		if (same && s->ds_real != NULL) {
			/* An identical restart applies the cached REAL. */
			*realp = true;
			return (dq_real_rewrite(ndp, s->ds_real));
		}
		if (same)
			return (0);
		if (carried)
			return (dq_islot_mismatch(di, s));
	}
	/*
	 * funlinkat/frmdirat with a served descriptor need a served path
	 * start (D170): a real one is EDEADLK, with no event.
	 */
	if (s != NULL && slot == 0 && di->di_drs_object != 0)
		return (EDEADLK);

	rq.rq_rflags = rflags;
	rq.rq_start_kind = start_kind;
	rq.rq_path = cnp->cn_pnbuf;
	rq.rq_pathlen = len;
	rq.rq_accept = dq_accept(di, s, slot, rq.rq_class, rflags, ndp, false,
	    false);
	if (s != NULL && slot == 0) {
		/* D161: what the operation would create or change. */
		rq.rq_cmode = di->di_cmode;
		rq.rq_dev = di->di_dev;
		rq.rq_setattr = di->di_setattr;
		if (di->di_text != NULL) {
			/* SYMLINK: the target is path2, data (no start). */
			rq.rq_path2 = di->di_text;
			rq.rq_path2len = di->di_textlen;
		}
	}
	/*
	 * ERESTART from a slot's first consultation (D149); a later one
	 * restarts only a lookup that creates nothing (dq_resolve_consult).
	 */
	rq.rq_may_restart = s != NULL && s->ds_state == DQS_DECLARED &&
	    (di->di_flags & DQI_NO_ERESTART) == 0;
	s1 = NULL;
	hint2 = freehint2 = NULL;
	if (slot == 0 && (di->di_slot[1].ds_flags & DQS_F_PATH2) != 0) {
		/*
		 * RENAME, LINK: one event, both paths (§1-i.2).  Slot 1 is
		 * carried afresh with every consultation of slot 0, with
		 * its own start kind and hint.
		 */
		s1 = &di->di_slot[1];
		dq_islot_forget(s1);
		error = dq_islot_fetch(td, s1, dq_islot_class(di, s1), &hint2,
		    &freehint2);
		if (error == 0 && s1->ds_start_kind == DQ_START_SERVED) {
			/* Mixed starts (D170): EXDEV, no event. */
			dqres_ops->dro_exdev(dr->dr_binding);
			free(freehint2, M_TEMP);
			error = EXDEV;
		}
		if (error != 0) {
			dq_islot_forget(s1);
			return (error);
		}
		rq.rq_path2 = s1->ds_bytes;
		rq.rq_path2len = s1->ds_len;
		rq.rq_start2_kind = s1->ds_start_kind;
		/*
		 * The second path's own restrictions (review round 2): posted,
		 * and a restricted real second start takes no OK, so its own
		 * namei (the containment walk) runs.
		 */
		if ((s1->ds_frf & DQ_RF_STRICTREL) != 0)
			rq.rq_rflags |= DQ_RF_STRICTREL2;
		if ((s1->ds_frf & DQ_RF_BENEATH) != 0)
			rq.rq_rflags |= DQ_RF_BENEATH2;
		if ((s1->ds_frf & (DQ_RF_STRICTREL | DQ_RF_BENEATH |
		    DQS_FRF_UNUSABLE)) != 0)
			rq.rq_accept &= DQ_RACCEPT(DQ_RESOLVE_PASS);
		if (hint2 != NULL) {
			rq.rq_startpath2 = hint2;
			rq.rq_startpath2len = strlen(hint2);
			rq.rq_rflags |= DQ_RF_STARTPATH2_VALID;
		}
	}
	/* The start hint (D131): best effort, relative to the process root. */
	freepath = NULL;
	if (start_kind != DQ_START_REAL_ROOT && dp != NULL &&
	    dq_fullpath(dp, &fullpath, &freepath) == 0) {
		rq.rq_startpath = fullpath;
		rq.rq_startpathlen = strlen(fullpath);
		rq.rq_rflags |= DQ_RF_STARTPATH_VALID;
	}
	error = dq_req_root(&rq, snap->dsn_root,
	    (snap->dsn_flags & DR_ROOT_DEAD) != 0, &rootid);
	if (error == 0) {
		rq.rq_st_root = dq_standing_root(&rq, snap);
		error = dqres_ops->dro_consult(td, dr->dr_binding, &rq, &ans);
	}
	free(freepath, M_TEMP);
	free(freehint2, M_TEMP);
	if (error != 0) {
		free(rootid, M_TEMP);
		if (s1 != NULL)
			dq_islot_forget(s1);
		return (error);
	}
	/* Under a served root, every served answer from any start (D184). */
	if (ans.da_kind != DQ_RESOLVE_PASS && ans.da_kind != DQ_RESOLVE_REAL)
		error = dq_served_root_guard(rootid, &ans);
	free(rootid, M_TEMP);
	if (error != 0) {
		dqres_answer_free(td, &ans);
		if (s1 != NULL)
			dq_islot_forget(s1);
		return (error);
	}
	if (ans.da_kind == DQ_RESOLVE_REAL) {
		/*
		 * REAL (D167): cached in the slot, so an identical restart
		 * (and a carried slot's own lookup) applies it without
		 * waiting; the lookup continues from the real path.
		 */
		KASSERT(s != NULL && s1 == NULL && (rq.rq_accept &
		    DQ_RACCEPT(DQ_RESOLVE_REAL)) != 0, ("dq: REAL outside %#x",
		    rq.rq_accept));
		dq_islot_forget(s);
		s->ds_bytes = malloc(len + 1, M_TEMP, M_WAITOK);
		memcpy(s->ds_bytes, cnp->cn_pnbuf, len + 1);
		s->ds_len = len;
		s->ds_start_kind = start_kind;
		s->ds_rflags = rflags;
		if (dp != NULL) {
			vref(dp);
			s->ds_start_vp = dp;
		}
		s->ds_state = DQS_PASSED;
		dq_islot_take_real(s, &ans);
		*realp = true;
		return (dq_real_rewrite(ndp, s->ds_real));
	}
	if (ans.da_kind != DQ_RESOLVE_PASS) {
		/*
		 * A served answer (D157): the only producer of EDQRESOLVED.
		 * The lookup ends here; the wrapper's completion takes the
		 * answer from the intent (or dq_intent_leave releases it).
		 * The slot keeps no PASS: a restart consults again.
		 */
		KASSERT(s != NULL && slot == 0 && (rq.rq_accept &
		    DQ_RACCEPT(ans.da_kind)) != 0 && di->di_res.da_kind == 0,
		    ("dq: served answer %u outside %#x", ans.da_kind,
		    rq.rq_accept));
		if (s1 != NULL)
			dq_islot_forget(s1);
		dq_islot_forget(s);
		di->di_res = ans;
		return (EDQRESOLVED);
	}
	if (s != NULL) {
		dq_islot_forget(s);
		s->ds_bytes = malloc(len + 1, M_TEMP, M_WAITOK);
		memcpy(s->ds_bytes, cnp->cn_pnbuf, len + 1);
		s->ds_len = len;
		s->ds_start_kind = start_kind;
		s->ds_rflags = rflags;
		if (dp != NULL) {
			vref(dp);
			s->ds_start_vp = dp;
		}
		s->ds_state = DQS_PASSED;
		if (s1 != NULL)
			s1->ds_state = DQS_CARRIED;
	}
	return (0);
}

/*
 * Served starts (1c-iii-b).
 */

/*
 * Is this lookup an attached process's O_EMPTY_PATH open (D164)?  Then a
 * served descriptor of any kind is its start: the controller reopens it.
 */
static bool
dq_emptypath_open(struct thread *td, struct nameidata *ndp)
{
	struct dq_intent *di;

	di = td->td_dqintent;
	return (di != NULL && di->di_op == DQ_ROP_OPEN &&
	    (di->di_mode & O_EMPTY_PATH) != 0 &&
	    (td->td_pflags2 & TDP2_DQ_NORESOLVE) == 0 &&
	    dq_islot_find(di, ndp) == 0);
}

/*
 * fgetvp_lookup_start's question (D162, D163): may this vnode-less
 * descriptor start the lookup?  An empty path with EMPTYPATH names the
 * descriptor itself: ENOTDIR, so the AT_EMPTY_PATH fallbacks run (D164),
 * except an attached process's O_EMPTY_PATH open of a descriptor of its
 * own queue.  With a path, only a served directory starts, and only
 * inside its attachment: EACCES for an unattached process (the
 * controller included), EDEADLK for one attached elsewhere (D163); EIO
 * once revoked or closing.  Anything else is ENOTDIR, as before.
 */
int
dqres_lookup_start(struct nameidata *ndp, struct file *fp)
{
	struct thread *td;
	struct dqres *dr;
	uint64_t obj;
	uint32_t kind;
	int error;

	td = curthread;
	if (dqres_ops == NULL || fp->f_type != DTYPE_DQ)
		return (ENOTDIR);
	dr = atomic_load_ptr(&td->td_proc->p_pd->pd_dqres);
	error = dqres_ops->dro_start(td, dr != NULL ? dr->dr_binding : NULL,
	    fp, &kind, &obj);
	if (error == ENOTTY)
		return (ENOTDIR);
	if (ndp->ni_cnd.cn_pnbuf[0] == '\0') {
		if (error == 0 && (ndp->ni_cnd.cn_flags & EMPTYPATH) != 0 &&
		    dq_emptypath_open(td, ndp))
			return (0);
		return (ENOTDIR);
	}
	if (kind != DQ_KIND_DIR)
		return (ENOTDIR);
	return (error);
}

/*
 * D165's pre-checks, refused with no event: under STRICTREL or BENEATH
 * an absolute path, RINROOT, a ".." when capability-mode or limited-rights
 * lookups may not use it (vfs.lookup_cap_dotdot=0; O_RESOLVE_BENEATH alone
 * allows it, as namei_setup does), and a ".." as the first component
 * after empty and "." ones (it names the start's parent).  Everything else
 * is posted: "link/../../x" with link -> a/b is legal and only the
 * controller knows the link; the post-check holds the result inside.
 */
static int
dq_served_precheck(struct nameidata *ndp, uint32_t rflags, bool capdotdot)
{

	return (dq_path_precheck(ndp->ni_cnd.cn_pnbuf, rflags,
	    (ndp->ni_lcf & NI_LCF_STRICTREL) != 0, capdotdot, false));
}

/* Is path at or under the directory dir (a component-boundary prefix)? */
bool
dqres_path_under(const char *dir, size_t dlen, const char *path,
    size_t plen)
{

	if (dlen == 1 && dir[0] == '/')
		return (true);
	return (plen >= dlen && memcmp(dir, path, dlen) == 0 &&
	    (plen == dlen || path[dlen] == '/'));
}

/*
 * I8 after the reply (D165): an object, attributes or a link answered to
 * a lookup restricted to the start's subtree must be under the start's
 * presented path; under NOXDEV on the start's file system.  OK carries
 * no identity and is not checked.
 */
static int
dq_served_postcheck(const struct dq_ident_file *start, uint32_t rflags,
    const struct dqres_answer *ans)
{
	const struct dq_ident_file *id;

	id = ans->da_ident;
	if (id == NULL)
		return (0);
	if ((rflags & (DQ_RF_STRICTREL | DQ_RF_BENEATH | DQ_RF_RINROOT)) != 0 &&
	    !dqres_path_under(start->di_path, start->di_pathlen,
	    id->di_path, id->di_pathlen))
		return (ENOTCAPABLE);
	if ((rflags & DQ_RF_NOXDEV) != 0 &&
	    (id->di_statfs.ds_fsid[0] != start->di_statfs.ds_fsid[0] ||
	    id->di_statfs.ds_fsid[1] != start->di_statfs.ds_fsid[1] ||
	    id->di_dev != start->di_dev))
		return (EXDEV);
	return (0);
}

/*
 * namei_setup's served branch (plan 4.5 step 4), with fp (held, consumed)
 * the served start and no vnode taken: a dirfd fgetvp_lookup_start
 * returned (how DQRES_START_DIRFD), or the served cwd or root that
 * dqres_namei_setup_start chose.  Only a class-1 lookup of a marked entry
 * point starts at a served directory, and, at the served root, the exec
 * interpreter's class-3 lookup (D175: REAL or an errno); from a
 * dirfd a kernel consumer, a kernel lookup, an unmarked one and an exempt
 * region get ENOTDIR as for any vnode-less descriptor.  snap is
 * namei_setup's snapshot: its served root is posted and must contain
 * every served answer (D184).
 */
int
dqres_namei_served(struct nameidata *ndp, struct file *fp, int how,
    const struct dqres_snap *snap, bool capdotdot, bool *realp)
{
	struct componentname *cnp;
	struct thread *td;
	struct dqres *dr;
	struct dq_intent *di;
	struct dq_islot *s, *s1;
	struct dq_ident_file *start, *rootid;
	struct dqres_req rq;
	struct dqres_answer ans;
	char *hint2, *freehint2;
	uint64_t obj, qgid;
	uint32_t class, kind, rflags;
	size_t len;
	int error, slot;
	bool carried, closed;

	td = curthread;
	cnp = &ndp->ni_cnd;
	*realp = false;
	start = NULL;
	rootid = NULL;
	class = 1;
	s1 = NULL;
	dr = atomic_load_ptr(&td->td_proc->p_pd->pd_dqres);
	di = td->td_dqintent;
	KASSERT(di == NULL || (di->di_flags & DQI_COMPLETING) == 0,
	    ("dq: lookup inside a completion, syscall %d", td->td_sa.code));
	slot = di != NULL ? dq_islot_find(di, ndp) : -1;
	s = slot >= 0 ? &di->di_slot[slot] : NULL;
	error = 0;
	/*
	 * An exempt region skips every lookup except one a carried or ahead
	 * slot names, checked below as dqres_namei checks it (round 2).
	 */
	if (dr == NULL || ((td->td_pflags2 & TDP2_DQ_NORESOLVE) != 0 &&
	    (s == NULL || (s->ds_flags & (DQS_F_PATH2 | DQS_F_AHEAD)) == 0 ||
	    (s->ds_state != DQS_CARRIED && s->ds_state != DQS_PASSED))))
		error = ENOTDIR;
	else if (s == NULL) {
		/* Unmarked (M2): counted, and no served start. */
		dqres_ops->dro_unmarked(dr->dr_binding);
		error = ENOTDIR;
	} else if ((class = dq_islot_class(di, s)) != 1 &&
	    !(class == 3 && ((how == DQRES_START_ROOT &&
	    di->di_op == DQ_ROP_EXEC_INTERP) ||
	    (how != DQRES_START_DIRFD && di->di_op == DQ_ROP_COREDUMP))))
		error = how == DQRES_START_DIRFD ? ENOTDIR : EXDEV;
	else if ((cnp->cn_flags & OPENNAMED) != 0)
		error = EOPNOTSUPP;		/* D43 */
	else if ((di->di_flags & DQI_REALFD) != 0 && slot == 0)
		error = EDEADLK;		/* D170: a real fd, a served path */
	else if (di->di_op == DQ_ROP_LINK && (di->di_flags & DQI_PATH2) == 0) {
		/* fhlink, fhlinkat into a served directory (D170). */
		dqres_ops->dro_exdev(dr->dr_binding);
		error = EXDEV;
	}
	if (error == 0)
		error = dqres_ops->dro_start(td, dr->dr_binding, fp, &kind,
		    &obj);
	if (error != 0)
		goto out;
	rflags = dq_rflags(ndp, class);
	len = strlen(cnp->cn_pnbuf);
	carried = (s->ds_flags & (DQS_F_PATH2 | DQS_F_AHEAD)) != 0 &&
	    (s->ds_state == DQS_CARRIED || s->ds_state == DQS_PASSED);
	if (carried) {
		/* Consulted ahead from this start: only its REAL applies. */
		if (s->ds_start_kind == DQ_START_SERVED &&
		    s->ds_start_obj == obj && dq_islot_same_bytes(s, ndp, len) &&
		    s->ds_real != NULL && (rflags & DQ_RF_NOREAL) == 0) {
			s->ds_rflags = rflags;
			s->ds_state = DQS_PASSED;
			*realp = true;
			error = dq_real_rewrite(ndp, s->ds_real);
		} else
			error = dq_islot_mismatch(di, s);
		goto out;
	}
	if (s->ds_state == DQS_PASSED && s->ds_start_kind == DQ_START_SERVED &&
	    s->ds_start_obj == obj && s->ds_rflags == rflags &&
	    dq_islot_same_bytes(s, ndp, len) && s->ds_real != NULL) {
		/* An identical restart after REAL or REALP. */
		*realp = true;
		error = s->ds_rstart != NULL ?
		    dq_realp_rewrite(ndp, s->ds_real) :
		    dq_real_rewrite(ndp, s->ds_real);
		goto out;
	}
	error = dq_served_precheck(ndp, rflags, capdotdot);
	if (error != 0) {
		/*
		 * RINROOT under capability mode or O_RESOLVE_BENEATH is
		 * refused without a record, as namei_setup refuses it.
		 */
		if ((rflags & DQ_RF_RINROOT) == 0)
			dq_capfail(ndp->ni_lcf, error, cnp->cn_pnbuf);
		goto out;
	}

	bzero(&rq, sizeof(rq));
	rq.rq_class = class;
	rq.rq_op = di->di_op;
	rq.rq_mode = di->di_mode;
	rq.rq_write = (di->di_flags & DQI_WRITE) != 0;
	rq.rq_object = slot == 0 ? di->di_drs_object : 0;
	rq.rq_syscall = di->di_syscall;
	rq.rq_errset = di->di_errset;
	rq.rq_expected_locks = di->di_expected_locks;
	rq.rq_no_erestart = (di->di_flags & DQI_NO_ERESTART) != 0;
	rq.rq_may_restart = s->ds_state == DQS_DECLARED &&
	    (di->di_flags & DQI_NO_ERESTART) == 0;
	rq.rq_rflags = rflags;
	rq.rq_start_kind = DQ_START_SERVED;
	rq.rq_start = obj;
	rq.rq_path = cnp->cn_pnbuf;
	rq.rq_pathlen = len;
	/* The interpreter from a served root: REAL or an errno (D175). */
	rq.rq_accept = class == 3 ? DQ_RACCEPT(DQ_RESOLVE_REAL) :
	    dq_accept(di, s, slot, 1, rflags, ndp, true, false);
	if (slot == 0) {
		rq.rq_cmode = di->di_cmode;
		rq.rq_dev = di->di_dev;
		rq.rq_setattr = di->di_setattr;
		if (di->di_text != NULL) {
			rq.rq_path2 = di->di_text;
			rq.rq_path2len = di->di_textlen;
		}
	}
	hint2 = freehint2 = NULL;
	if (slot == 0 && (di->di_slot[1].ds_flags & DQS_F_PATH2) != 0) {
		/*
		 * D170: both served on this queue is one event with both
		 * starts; a real (or another queue's) second start is EXDEV.
		 */
		s1 = &di->di_slot[1];
		dq_islot_forget(s1);
		error = dq_islot_fetch(td, s1, dq_islot_class(di, s1), &hint2,
		    &freehint2);
		/*
		 * Behind a served first path the second's own errors come
		 * first, in FreeBSD's order (round 4: an empty path, ECAPMODE,
		 * the descriptor's rights or UF_LOOKUP_CAPMODE, a file), then
		 * mixed starts' EXDEV.
		 */
		if (error == 0 && s1->ds_ferr != 0)
			error = s1->ds_ferr;
		else if (error == 0 && s1->ds_start_kind != DQ_START_SERVED) {
			dqres_ops->dro_exdev(dr->dr_binding);
			error = EXDEV;
		}
		if (error != 0) {
			free(freehint2, M_TEMP);
			dq_islot_forget(s1);
			s1 = NULL;
			goto out;
		}
		rq.rq_path2 = s1->ds_bytes;
		rq.rq_path2len = s1->ds_len;
		rq.rq_start2_kind = DQ_START_SERVED;
		/* Its restrictions were pre-checked; the controller holds them. */
		if ((s1->ds_frf & DQ_RF_STRICTREL) != 0)
			rq.rq_rflags |= DQ_RF_STRICTREL2;
		if ((s1->ds_frf & DQ_RF_BENEATH) != 0)
			rq.rq_rflags |= DQ_RF_BENEATH2;
		rq.rq_start2 = s1->ds_start_obj;
		if (hint2 != NULL) {
			rq.rq_startpath2 = hint2;
			rq.rq_startpath2len = strlen(hint2);
			rq.rq_rflags |= DQ_RF_STARTPATH2_VALID;
		}
	}
	/* The start hint: the served directory's presented path (D174). */
	start = malloc(sizeof(*start), M_TEMP, M_WAITOK);
	if (dqres_ops->dro_file_ident(fp, start, &qgid, &closed) != 0) {
		free(freehint2, M_TEMP);
		error = EIO;
		goto out;
	}
	rq.rq_startpath = start->di_path;
	rq.rq_startpathlen = start->di_pathlen;
	rq.rq_rflags |= DQ_RF_STARTPATH_VALID;
	error = dq_req_root(&rq, snap->dsn_root,
	    (snap->dsn_flags & DR_ROOT_DEAD) != 0, &rootid);
	if (error != 0) {
		free(freehint2, M_TEMP);
		goto out;
	}
	/* Audit (D151, plan 4.13): the raw path and the start object. */
	if (AUDITING_TD(td)) {
		if ((cnp->cn_flags & AUDITVNODE1) != 0)
			AUDIT_ARG_UPATH1_CANON(cnp->cn_pnbuf);
		if ((cnp->cn_flags & AUDITVNODE2) != 0)
			AUDIT_ARG_UPATH2_CANON(cnp->cn_pnbuf);
		AUDIT_ARG_DQSTART(obj);
	}
	error = dqres_ops->dro_consult(td, dr->dr_binding, &rq, &ans);
	free(freehint2, M_TEMP);
	if (error != 0)
		goto out;
	if (ans.da_kind == DQ_RESOLVE_REAL) {
		KASSERT(s1 == NULL, ("dq: REAL for a two-path operation"));
		dq_islot_forget(s);
		s->ds_bytes = malloc(len + 1, M_TEMP, M_WAITOK);
		memcpy(s->ds_bytes, cnp->cn_pnbuf, len + 1);
		s->ds_len = len;
		s->ds_start_kind = DQ_START_SERVED;
		s->ds_start_obj = obj;
		s->ds_rflags = rflags;
		s->ds_state = DQS_PASSED;
		dq_islot_take_real(s, &ans);
		*realp = true;
		error = dq_real_rewrite(ndp, s->ds_real);
		goto out;
	}
	KASSERT(ans.da_kind != DQ_RESOLVE_PASS && slot == 0 &&
	    di->di_res.da_kind == 0, ("dq: served-start answer %u",
	    ans.da_kind));
	error = dq_served_postcheck(start, rflags, &ans);
	if (error == 0)
		error = dq_served_root_guard(rootid, &ans);
	if (error != 0) {
		dq_capfail(ndp->ni_lcf, error, ans.da_ident->di_path);
		/* The object retires (D171). */
		dqres_answer_free(td, &ans);
		goto out;
	}
	if (ans.da_kind == DQ_RESOLVE_REALP) {
		/*
		 * K2a: D165 held on the presented identity, before anything
		 * real is walked.  The slot keeps the answer, so an identical
		 * restart replays it, with the start's identity and ktrace
		 * state, against which every link the real walk meets is
		 * checked and reported (dq_symlink_restricted).
		 */
		KASSERT(s1 == NULL, ("dq: REALP for a two-path operation"));
		dq_islot_forget(s);
		s->ds_bytes = malloc(len + 1, M_TEMP, M_WAITOK);
		memcpy(s->ds_bytes, cnp->cn_pnbuf, len + 1);
		s->ds_len = len;
		s->ds_start_kind = DQ_START_SERVED;
		s->ds_start_obj = obj;
		s->ds_rflags = rflags;
		s->ds_state = DQS_PASSED;
		s->ds_rstart = start;
		start = NULL;
		s->ds_rlcf = ndp->ni_lcf & NI_LCF_KTR_FLAGS;
		s->ds_rdirfd = how == DQRES_START_DIRFD;
		s->ds_rcapdotdot = capdotdot;
		free(ans.da_ident, M_TEMP);
		ans.da_ident = NULL;
		dq_islot_take_real(s, &ans);
		*realp = true;
		error = dq_realp_rewrite(ndp, s->ds_real);
		goto out;
	}
	if (ans.da_kind == DQ_RESOLVE_FD)
		AUDIT_ARG_DQOBJ(ans.da_objid);
	/*
	 * D198: the starts whose name the path is a single component of,
	 * for the parent's note at an OK answer (dqres_note_parent).
	 */
	di->di_noteobj[0] = dqres_single_component(cnp->cn_pnbuf,
	    how == DQRES_START_ROOT) ? obj : 0;
	/* An absolute second path starts at the served root. */
	di->di_noteobj[1] = s1 != NULL && s1->ds_bytes != NULL &&
	    dqres_single_component(s1->ds_bytes, s1->ds_bytes[0] == '/') ?
	    s1->ds_start_obj : 0;
	dq_islot_forget(s);
	di->di_res = ans;
	di->di_startobj = obj;
	di->di_resflags = ndp->ni_resflags;
	/* A served cwd or root has no descriptor rights to intersect. */
	dq_intent_startcaps(di, ndp, how == DQRES_START_DIRFD);
	error = EDQRESOLVED;
out:
	SDT_PROBE3(dqres, , , namei__served, (di != NULL ? di->di_op : 0),
	    (*realp ? (s->ds_rstart != NULL ? DQ_RESOLVE_REALP :
	    DQ_RESOLVE_REAL) : error == EDQRESOLVED ?
	    di->di_res.da_kind : 0), (error == EDQRESOLVED ? 0 : error));
	if (s1 != NULL)
		dq_islot_forget(s1);
	free(rootid, M_TEMP);
	free(start, M_TEMP);
	fdrop(fp, td);
	return (error);
}

/*
 * D172 (a), 1c-iii-c: a symlink with an absolute target met by any lookup
 * of a process with a served root.  A class-1 slot that can wait is
 * consulted again from the served root (start SERVED, the remaining path,
 * DQ_RF_SYMLINK_RESTART), accepting the op's served kinds (slot 0), REAL
 * and an errno; the exec interpreter's class-3 slot REAL or an errno
 * (D175).  A carried second path is EXDEV and a slot consulted ahead or
 * by content EIO (they never wait); a kernel consumer and an unmarked
 * lookup EXDEV (D175); a dead root EIO.  *handledp is false when the
 * root is real.
 */
static int
dq_symlink_served_root(struct nameidata *ndp, struct dqres *dr,
    struct dq_intent *di, const struct dqres_snap *snap, bool *realp,
    bool *handledp)
{
	struct componentname *cnp;
	struct thread *td;
	struct dq_islot *s;
	struct dq_ident_file *start;
	struct dqres_req rq;
	struct dqres_answer ans;
	struct file *rootfp;
	uint64_t obj, qgid;
	uint32_t class, kind;
	int error, slot;
	bool closed;

	td = curthread;
	cnp = &ndp->ni_cnd;
	*handledp = false;
	/*
	 * The served root of namei_setup's snapshot, held for the whole
	 * namei (D177): a racing chroot cannot move the re-entry point to
	 * the real root.
	 */
	rootfp = snap->dsn_root;
	if (rootfp == NULL && (snap->dsn_flags & DR_ROOT_DEAD) == 0)
		return (0);
	*handledp = true;
	start = NULL;
	slot = di != NULL ? dq_islot_find(di, ndp) : -1;
	s = slot >= 0 ? &di->di_slot[slot] : NULL;
	if (s == NULL) {
		dqres_ops->dro_unmarked(dr->dr_binding);
		error = EXDEV;
		goto out;
	}
	KASSERT((di->di_flags & DQI_COMPLETING) == 0,
	    ("dq: lookup inside a completion, syscall %d", td->td_sa.code));
	class = dq_islot_class(di, s);
	if (class == 2 || (class == 3 && di->di_op != DQ_ROP_EXEC_INTERP &&
	    di->di_op != DQ_ROP_COREDUMP) ||
	    (s->ds_flags & DQS_F_PATH2) != 0) {
		dqres_ops->dro_exdev(dr->dr_binding);
		error = EXDEV;
		goto out;
	}
	if ((s->ds_flags & (DQS_F_AHEAD | DQS_F_CONTENT)) != 0 ||
	    rootfp == NULL) {
		error = EIO;
		goto out;
	}
	error = dqres_ops->dro_start(td, dr->dr_binding, rootfp, &kind, &obj);
	if (error != 0)
		goto out;
	start = malloc(sizeof(*start), M_TEMP, M_WAITOK);
	if (dqres_ops->dro_file_ident(rootfp, start, &qgid, &closed) != 0) {
		error = EIO;
		goto out;
	}
	bzero(&rq, sizeof(rq));
	rq.rq_class = class;
	rq.rq_op = di->di_op;
	rq.rq_mode = di->di_mode;
	rq.rq_write = (di->di_flags & DQI_WRITE) != 0;
	rq.rq_object = slot == 0 ? di->di_drs_object : 0;
	rq.rq_syscall = di->di_syscall;
	rq.rq_errset = di->di_errset;
	rq.rq_expected_locks = di->di_expected_locks;
	rq.rq_no_erestart = (di->di_flags & DQI_NO_ERESTART) != 0;
	rq.rq_may_restart = false;
	rq.rq_rflags = dq_rflags(ndp, class) | DQ_RF_SYMLINK_RESTART |
	    DQ_RF_STARTPATH_VALID;
	rq.rq_start_kind = DQ_START_SERVED;
	rq.rq_start = obj;
	rq.rq_startpath = start->di_path;
	rq.rq_startpathlen = start->di_pathlen;
	/* The start is the root: the root is the start's identity. */
	rq.rq_root = obj;
	rq.rq_rootpath = start->di_path;
	rq.rq_rootpathlen = start->di_pathlen;
	rq.rq_path = cnp->cn_pnbuf;
	rq.rq_pathlen = strlen(cnp->cn_pnbuf);
	rq.rq_accept = class == 3 ? DQ_RACCEPT(DQ_RESOLVE_REAL) :
	    dq_accept(di, s, slot, 1, rq.rq_rflags, ndp, true, true);
	if (slot == 0) {
		rq.rq_cmode = di->di_cmode;
		rq.rq_dev = di->di_dev;
		rq.rq_setattr = di->di_setattr;
		if (di->di_text != NULL) {
			rq.rq_path2 = di->di_text;
			rq.rq_path2len = di->di_textlen;
		}
	}
	if (AUDITING_TD(td))
		AUDIT_ARG_DQSTART(obj);
	error = dqres_ops->dro_consult(td, dr->dr_binding, &rq, &ans);
	if (error != 0)
		goto out;
	if (ans.da_kind == DQ_RESOLVE_REAL) {
		*realp = true;
		error = dq_real_rewrite(ndp, ans.da_target);
		free(ans.da_target, M_TEMP);
		goto out;
	}
	KASSERT(ans.da_kind != DQ_RESOLVE_PASS && slot == 0 &&
	    di->di_res.da_kind == 0, ("dq: served-root re-entry answered %u",
	    ans.da_kind));
	/*
	 * D165's post-check from the root as start (NOXDEV), and the guard:
	 * the start is the root, so its identity is the root's.
	 */
	error = dq_served_postcheck(start, rq.rq_rflags, &ans);
	if (error == 0)
		error = dq_served_root_guard(start, &ans);
	if (error != 0) {
		dqres_answer_free(td, &ans);
		goto out;
	}
	if (ans.da_kind == DQ_RESOLVE_FD)
		AUDIT_ARG_DQOBJ(ans.da_objid);
	di->di_res = ans;
	di->di_startobj = obj;
	di->di_resflags = ndp->ni_resflags;
	di->di_startlimited = false;
	memset(&di->di_startprop, 0, sizeof(di->di_startprop));
	filecaps_free(&di->di_startxcaps);
	error = EDQRESOLVED;
out:
	free(start, M_TEMP);
	return (error);
}

/*
 * A link met by the real walk of a REALP answer (K2a): the walk is no
 * longer bound to the start's subtree, so the link is never followed
 * here.  It is consulted again as dqres_namei_symlink consults a PASSed
 * lookup's links (what remains of the path, DQ_RF_SYMLINK_RESTART; for a
 * relative target drs_start2_kind DQ_START_REAL_SYMDIR and, when it can be
 * named, the link's real directory as the second start hint), plus
 * DQ_RF_RESTRICTED_RESTART,
 * the original restrictions and the original served start (its object
 * and presented path).  It takes a served kind, REALP or an errno, never
 * PASS or REAL, and D165 checks the answer against that start, so a link
 * cannot move the result out from under it.  Under capability mode, a
 * limited-rights start or O_RESOLVE_BENEATH an absolute target, and a
 * ".." when vfs.lookup_cap_dotdot is 0, are refused ENOTCAPABLE before
 * posting, as on a real start.  A process that left the queue mid-walk
 * fails closed (EIO).
 */
static int
dq_symlink_restricted(struct nameidata *ndp, struct dqres *dr,
    struct dq_intent *di, struct vnode *dp, const struct dqres_snap *snap,
    bool *realp)
{
	struct componentname *cnp;
	struct thread *td;
	struct dq_islot *s;
	struct dqres_req rq;
	struct dqres_answer ans;
	struct dq_ident_file *rootid;
	char *fullpath, *freepath;
	int error, slot;

	td = curthread;
	cnp = &ndp->ni_cnd;
	slot = di != NULL ? dq_islot_find(di, ndp) : -1;
	if (dqres_ops == NULL || dr == NULL || slot != 0 ||
	    di->di_slot[0].ds_rstart == NULL)
		return (EIO);
	s = &di->di_slot[0];
	KASSERT(s->ds_state == DQS_PASSED &&
	    s->ds_start_kind == DQ_START_SERVED,
	    ("dq: REALP walk of slot state %u", s->ds_state));
	/*
	 * What a real start's walk refuses at a link under capability mode,
	 * a limited-rights descriptor or O_RESOLVE_BENEATH
	 * (namei_handle_root, nameicap_check_dotdot) is refused here, before
	 * anything is posted, with the same ktrace record: an absolute
	 * target, and a ".." when strict and vfs.lookup_cap_dotdot is 0
	 * (coordinator decision 2026-12-04).  A RINROOT-only lookup keeps
	 * posting: an absolute target resolves at its scoped root.
	 */
	error = dq_path_precheck(cnp->cn_pnbuf, s->ds_rflags,
	    (s->ds_rflags & DQ_RF_STRICTREL) != 0, s->ds_rcapdotdot, true);
	if (error != 0) {
		dq_capfail(s->ds_rlcf, error, cnp->cn_pnbuf);
		return (error);
	}
	bzero(&rq, sizeof(rq));
	rq.rq_class = 1;
	rq.rq_op = di->di_op;
	rq.rq_mode = di->di_mode;
	rq.rq_write = (di->di_flags & DQI_WRITE) != 0;
	rq.rq_object = di->di_drs_object;
	rq.rq_syscall = di->di_syscall;
	rq.rq_errset = di->di_errset;
	rq.rq_expected_locks = di->di_expected_locks;
	rq.rq_no_erestart = (di->di_flags & DQI_NO_ERESTART) != 0;
	rq.rq_may_restart = false;
	/* The walk's own flags, and the strictness its rewrite cleared. */
	rq.rq_rflags = dq_rflags(ndp, 1) | (s->ds_rflags & DQ_RF_STRICTREL) |
	    DQ_RF_SYMLINK_RESTART | DQ_RF_RESTRICTED_RESTART |
	    DQ_RF_STARTPATH_VALID;
	rq.rq_start_kind = DQ_START_SERVED;
	rq.rq_start = s->ds_start_obj;
	rq.rq_startpath = s->ds_rstart->di_path;
	rq.rq_startpathlen = s->ds_rstart->di_pathlen;
	rq.rq_path = cnp->cn_pnbuf;
	rq.rq_pathlen = strlen(cnp->cn_pnbuf);
	rq.rq_accept = dq_accept(di, s, 0, 1, rq.rq_rflags, ndp, true, true);
	rq.rq_cmode = di->di_cmode;
	rq.rq_dev = di->di_dev;
	rq.rq_setattr = di->di_setattr;
	if (di->di_text != NULL) {
		rq.rq_path2 = di->di_text;
		rq.rq_path2len = di->di_textlen;
	}
	error = dq_req_root(&rq, snap->dsn_root,
	    (snap->dsn_flags & DR_ROOT_DEAD) != 0, &rootid);
	if (error != 0)
		return (error);
	/*
	 * A relative target is always marked relative to the link's
	 * directory; the hint is left out only when that directory cannot
	 * be named, as for dqres_namei_symlink's DQ_START_REAL_SYMDIR.
	 */
	freepath = NULL;
	if (cnp->cn_pnbuf[0] != '/') {
		rq.rq_start2_kind = DQ_START_REAL_SYMDIR;
		if (dq_fullpath(dp, &fullpath, &freepath) == 0) {
			rq.rq_startpath2 = fullpath;
			rq.rq_startpath2len = strlen(fullpath);
			rq.rq_rflags |= DQ_RF_STARTPATH2_VALID;
		}
	}
	if (AUDITING_TD(td))
		AUDIT_ARG_DQSTART(s->ds_start_obj);
	error = dqres_ops->dro_consult(td, dr->dr_binding, &rq, &ans);
	free(freepath, M_TEMP);
	if (error != 0) {
		free(rootid, M_TEMP);
		return (error);
	}
	KASSERT(ans.da_kind != DQ_RESOLVE_PASS &&
	    ans.da_kind != DQ_RESOLVE_REAL && di->di_res.da_kind == 0,
	    ("dq: restricted re-consultation answered %u", ans.da_kind));
	error = dq_served_postcheck(s->ds_rstart, rq.rq_rflags, &ans);
	if (error == 0)
		error = dq_served_root_guard(rootid, &ans);
	free(rootid, M_TEMP);
	if (error != 0) {
		dq_capfail(s->ds_rlcf, error, ans.da_ident->di_path);
		dqres_answer_free(td, &ans);
		return (error);
	}
	if (ans.da_kind == DQ_RESOLVE_REALP) {
		/* The slot keeps the first answer; this one is the walk's. */
		*realp = true;
		error = dq_realp_rewrite(ndp, ans.da_target);
		dqres_answer_free(td, &ans);
		return (error);
	}
	if (ans.da_kind == DQ_RESOLVE_FD)
		AUDIT_ARG_DQOBJ(ans.da_objid);
	di->di_res = ans;
	di->di_startobj = s->ds_start_obj;
	di->di_resflags = ndp->ni_resflags;
	dq_intent_startcaps(di, ndp, s->ds_rdirfd);
	return (EDQRESOLVED);
}

/*
 * Symlink re-entry (D172 (b)), from namei's loop after the link was read
 * into cn_pnbuf: every symlink a PASSed (or REAL-rewritten) class-1 lookup
 * meets is consulted again with what remains, start REAL_ROOT for an
 * absolute target, REAL_SYMDIR (hint: the link's directory dp) for a
 * relative one, DQ_RF_SYMLINK_RESTART set.  Carried, ahead and content
 * slots keep their PASS (they cannot wait), as do exempt regions,
 * unmarked lookups and capability-restricted ones (CAP_DOTDOT, RINROOT,
 * STRICTREL: never with a tracker).  A signal is EINTR.  The step was
 * counted toward MAXSYMLINKS by namei_follow_link; a REAL answer counts
 * one more.
 */
int
dqres_namei_symlink(struct nameidata *ndp, struct vnode *dp,
    const struct dqres_snap *snap, bool *realp)
{
	struct componentname *cnp;
	struct thread *td;
	struct dqres *dr;
	struct dq_intent *di;
	struct dq_islot *s;
	struct dqres_req rq;
	struct dqres_answer ans;
	struct dq_ident_file *rootid;
	char *fullpath, *freepath;
	int error, slot;
	bool abs, handled;

	td = curthread;
	cnp = &ndp->ni_cnd;
	*realp = false;
	/* The real walk of a REALP answer (K2a): every link, fail closed. */
	if ((ndp->ni_lcf & NI_LCF_DQREALP) != 0)
		return (dq_symlink_restricted(ndp,
		    atomic_load_ptr(&td->td_proc->p_pd->pd_dqres),
		    td->td_dqintent, dp, snap, realp));
	if (dqres_ops == NULL || (td->td_pflags2 & TDP2_DQ_NORESOLVE) != 0)
		return (0);
	dr = atomic_load_ptr(&td->td_proc->p_pd->pd_dqres);
	di = td->td_dqintent;
	if (dr == NULL)
		return (0);
	/*
	 * D172 (a): an absolute target under a served root re-enters at the
	 * served root, unless the lookup is scoped (RINROOT keeps its own
	 * root) or strict (namei_handle_root refuses it).
	 */
	if (cnp->cn_pnbuf[0] == '/' && (cnp->cn_flags & RINROOT) == 0 &&
	    (ndp->ni_lcf & (NI_LCF_STRICTREL | NI_LCF_SCOPEDROOT)) == 0) {
		error = dq_symlink_served_root(ndp, dr, di, snap, realp,
		    &handled);
		if (handled)
			return (error);
	}
	if (di == NULL)
		return (0);
	KASSERT((di->di_flags & DQI_COMPLETING) == 0,
	    ("dq: lookup inside a completion, syscall %d", td->td_sa.code));
	slot = dq_islot_find(di, ndp);
	if (slot < 0)
		return (0);
	s = &di->di_slot[slot];
	if (dq_islot_class(di, s) != 1 || s->ds_state != DQS_PASSED ||
	    (s->ds_flags & (DQS_F_PATH2 | DQS_F_AHEAD | DQS_F_CONTENT)) != 0)
		return (0);
	if ((ndp->ni_lcf & (NI_LCF_STRICTREL | NI_LCF_CAP_DOTDOT |
	    NI_LCF_SCOPEDROOT)) != 0 || (cnp->cn_flags & RINROOT) != 0)
		return (0);
	KASSERT(TAILQ_EMPTY(&ndp->ni_cap_tracker),
	    ("dq: symlink re-consultation with a tracker"));
	abs = cnp->cn_pnbuf[0] == '/';
	bzero(&rq, sizeof(rq));
	rq.rq_class = 1;
	rq.rq_op = di->di_op;
	rq.rq_mode = di->di_mode;
	rq.rq_write = (di->di_flags & DQI_WRITE) != 0;
	rq.rq_object = slot == 0 ? di->di_drs_object : 0;
	rq.rq_syscall = di->di_syscall;
	rq.rq_errset = di->di_errset;
	rq.rq_expected_locks = di->di_expected_locks;
	rq.rq_no_erestart = (di->di_flags & DQI_NO_ERESTART) != 0;
	rq.rq_may_restart = false;
	rq.rq_rflags = dq_rflags(ndp, 1) | DQ_RF_SYMLINK_RESTART;
	rq.rq_start_kind = abs ? DQ_START_REAL_ROOT : DQ_START_REAL_SYMDIR;
	rq.rq_path = cnp->cn_pnbuf;
	rq.rq_pathlen = strlen(cnp->cn_pnbuf);
	rq.rq_accept = dq_accept(di, s, slot, 1, rq.rq_rflags, ndp, false,
	    true);
	if (slot == 0) {
		rq.rq_cmode = di->di_cmode;
		rq.rq_dev = di->di_dev;
		rq.rq_setattr = di->di_setattr;
		if (di->di_text != NULL) {
			rq.rq_path2 = di->di_text;
			rq.rq_path2len = di->di_textlen;
		}
	}
	/* The served root, as the lookup's first consultation had it. */
	error = dq_req_root(&rq, snap->dsn_root,
	    (snap->dsn_flags & DR_ROOT_DEAD) != 0, &rootid);
	if (error != 0)
		return (error);
	freepath = NULL;
	if (!abs && dp != NULL && dq_fullpath(dp, &fullpath, &freepath) == 0) {
		rq.rq_startpath = fullpath;
		rq.rq_startpathlen = strlen(fullpath);
		rq.rq_rflags |= DQ_RF_STARTPATH_VALID;
	}
	rq.rq_st_root = dq_standing_root(&rq, snap);
	error = dqres_ops->dro_consult(td, dr->dr_binding, &rq, &ans);
	free(freepath, M_TEMP);
	if (error != 0) {
		free(rootid, M_TEMP);
		return (error);
	}
	switch (ans.da_kind) {
	case DQ_RESOLVE_PASS:
		break;
	case DQ_RESOLVE_REAL:
		*realp = true;
		error = dq_real_rewrite(ndp, ans.da_target);
		free(ans.da_target, M_TEMP);
		break;
	default:
		KASSERT(slot == 0 && di->di_res.da_kind == 0,
		    ("dq: re-consultation answered %u", ans.da_kind));
		error = dq_served_root_guard(rootid, &ans);
		if (error != 0) {
			dqres_answer_free(td, &ans);
			break;
		}
		di->di_res = ans;
		error = EDQRESOLVED;
		break;
	}
	free(rootid, M_TEMP);
	return (error);
}

/*
 * Served cwd and root as lookup starts (D175, D177), from namei_setup
 * once it chose the real start (*dpp, which the caller releases if this
 * one is used): an absolute path (not RINROOT; namei_handle_root has
 * already made capability mode's test) starts at the snapshot's served
 * root, a relative AT_FDCWD path at its served cwd.  A class-1 slot
 * starts there; so does, at the served root only, the exec interpreter's
 * class-3 lookup.  A kernel consumer's slot, any other class-3 lookup and
 * an unmarked user-space one are EXDEV with no event (an unmarked
 * kernel-space one EPERM, both counted); a dead start is EIO, and so is
 * any served start while the root is dead.  An exempt region keeps the
 * real pd_pwd (kernel-computed paths), except for a slot carried into
 * it.  Returns as dqres_namei_served: 0 with *realp false when the start
 * is real (or the answer was REAL, *realp true), else EDQRESOLVED or an
 * errno.
 */
int
dqres_namei_setup_start(struct nameidata *ndp, const struct dqres_snap *snap,
    bool capdotdot, bool *realp)
{
	struct componentname *cnp;
	struct thread *td;
	struct dqres *dr;
	struct dq_intent *di;
	struct dq_islot *s;
	struct file *fp;
	uint32_t class;
	int slot;
	bool abs, carried, dead;

	*realp = false;
	td = curthread;
	cnp = &ndp->ni_cnd;
	if (dqres_ops == NULL)
		return (0);
	dr = atomic_load_ptr(&td->td_proc->p_pd->pd_dqres);
	if (dr == NULL)
		return (0);
	abs = cnp->cn_pnbuf[0] == '/' && (cnp->cn_flags & RINROOT) == 0;
	if (abs) {
		fp = snap->dsn_root;
		dead = (snap->dsn_flags & DR_ROOT_DEAD) != 0;
	} else if (ndp->ni_dirfd == AT_FDCWD && ndp->ni_startdir == NULL) {
		fp = snap->dsn_cwd;
		dead = (snap->dsn_flags & DR_CWD_DEAD) != 0;
	} else
		return (0);
	if (fp == NULL && !dead)
		return (0);
	di = td->td_dqintent;
	slot = di != NULL ? dq_islot_find(di, ndp) : -1;
	s = slot >= 0 ? &di->di_slot[slot] : NULL;
	carried = s != NULL &&
	    (s->ds_flags & (DQS_F_PATH2 | DQS_F_AHEAD)) != 0 &&
	    (s->ds_state == DQS_CARRIED || s->ds_state == DQS_PASSED);
	if ((td->td_pflags2 & TDP2_DQ_NORESOLVE) != 0 && !carried)
		return (0);
	if (s == NULL) {
		dqres_ops->dro_unmarked(dr->dr_binding);
		return (ndp->ni_segflg == UIO_USERSPACE ? EXDEV : EPERM);
	}
	class = dq_islot_class(di, s);
	if (class == 2 ||
	    (class == 3 && !(abs && di->di_op == DQ_ROP_EXEC_INTERP) &&
	    di->di_op != DQ_ROP_COREDUMP)) {
		dqres_ops->dro_exdev(dr->dr_binding);
		return (EXDEV);
	}
	if (dead || (snap->dsn_flags & DR_ROOT_DEAD) != 0 || !fhold(fp))
		return (EIO);
	return (dqres_namei_served(ndp, fp, abs ? DQRES_START_ROOT :
	    DQRES_START_CWD, snap, capdotdot, realp));
}

/*
 * The presented-path contract (D174, B4).  A served object's di_path is
 * the controller's claim.  Under a served root it is shown relative to
 * the root's di_path, cut at a component boundary (the root itself is
 * "/"); a path not underneath is ENOENT.  Another process's paths are
 * presented against the viewer, as vn_fullpath is relative to the
 * reader's root: a viewer attached to the object's queue with a served
 * root sees them against its own root; every other viewer sees the raw
 * di_path.  A process reading its own paths is its own viewer.  A dead
 * viewer root (DR_ROOT_DEAD) presents nothing (EIO).
 */
static int
dq_present_rel(const char *root, size_t rlen, const char *path, size_t plen,
    char *out, size_t outsz)
{
	const char *rest;
	size_t n;

	if (!dqres_path_under(root, rlen, path, plen))
		return (ENOENT);
	if (rlen == 1 && root[0] == '/')
		rest = path;
	else
		rest = path + rlen;
	n = strlen(rest);
	if (n == 0) {
		rest = "/";
		n = 1;
	}
	if (n + 1 > outsz)
		return (ENAMETOOLONG);
	/* out may be path itself (dqres_present_real): rest is its suffix. */
	memmove(out, rest, n + 1);
	return (0);
}

int
dqres_present_viewer(struct thread *viewer, uint64_t qgid, const char *path,
    size_t pathlen, char *out, size_t outsz)
{
	struct dq_ident_file *root;
	struct dqres_snap snap;
	uint64_t rqgid;
	int error;
	bool closed;

	bzero(&snap, sizeof(snap));
	root = NULL;
	if (dqres_ops != NULL && dqres_proc_attached(viewer->td_proc))
		pwd_dqres_proc(viewer->td_proc, &snap);
	if ((snap.dsn_flags & DR_ROOT_DEAD) != 0) {
		error = EIO;
		goto out;
	}
	if (snap.dsn_root != NULL) {
		root = malloc(sizeof(*root), M_TEMP, M_WAITOK);
		error = dqres_ops->dro_file_ident(snap.dsn_root, root, &rqgid,
		    &closed);
		if (error != 0)
			goto out;
		if (rqgid == qgid) {
			error = dq_present_rel(root->di_path, root->di_pathlen,
			    path, pathlen, out, outsz);
			SDT_PROBE3(dqres, , , present, viewer->td_proc->p_pid,
			    DQRES_PRESENT_SERVED, error);
			goto out;
		}
	}
	/* Any other viewer sees the raw di_path. */
	if (pathlen + 1 > outsz) {
		error = ENAMETOOLONG;
		goto out;
	}
	memcpy(out, path, pathlen);
	out[pathlen] = '\0';
	error = 0;
out:
	dqres_snap_release(&snap);
	free(root, M_TEMP);
	return (error);
}

/*
 * Paths of real objects (vnodes) under a served root (T-A10; owner Q1 =
 * (b), "one rule", 2026-11-26).  A process whose root is served sees a
 * real object as a chroot would: a path at or under the root's presented
 * di_path (component-bounded, D174) is shown relative to the root, as a
 * served object's is; any other path, or any path while the root is dead
 * or its identity cannot be read, is emptied, since the program has no
 * name for it.
 *
 * The kernel trusts di_path: a served root has no real vnode to check it
 * against, so, as with REALP, keeping the rule inside the program's view
 * is the controller's.  vn_fullpath's answer is relative to the viewer's
 * real root (pwd_rdir), and di_path is compared with it as given.  A
 * di_path in that namespace (dq_serve_tree's, made from the backing
 * tree's path in the controller's namespace, which is the reader's when
 * both share a root) shows exactly the objects under the root.  One in
 * another namespace does not only hide paths: it can show an unrelated
 * object (a jailed reader whose jail has a directory of that name), and
 * a di_path of "/" shows every real object's full path.
 *
 * An empty path is what kinfo shows when vn_fullpath fails; fdescfs turns
 * it into ENOENT.  A viewer without a served root sees vn_fullpath's
 * answer unchanged.  Returns 0 (unchanged, or rewritten in place); EIO
 * with path emptied when the root is dead (the controller's death, as
 * getcwd(3) of a served cwd and realpath(3) of a served object answer
 * it); ENOENT with path emptied otherwise.  getcwd(3) and realpath(3)
 * return that errno.
 */
int
dqres_present_real(struct thread *viewer, char *path, size_t size)
{
	struct dq_ident_file *root;
	struct dqres_snap snap;
	uint64_t qgid;
	size_t len;
	int error;
	bool closed;

	bzero(&snap, sizeof(snap));
	root = NULL;
	if (dqres_ops == NULL || !dqres_proc_attached(viewer->td_proc))
		return (0);
	pwd_dqres_proc(viewer->td_proc, &snap);
	error = 0;
	if (snap.dsn_root == NULL && (snap.dsn_flags & DR_ROOT_DEAD) == 0)
		goto out;	/* a real root: vn_fullpath's answer stands */
	error = ENOENT;
	if (snap.dsn_root != NULL && (snap.dsn_flags & DR_ROOT_DEAD) == 0) {
		root = malloc(sizeof(*root), M_TEMP, M_WAITOK);
		len = strnlen(path, size);
		if (len < size && dqres_ops->dro_file_ident(snap.dsn_root,
		    root, &qgid, &closed) == 0)
			/* The result is a suffix of path: rewritten in place. */
			error = dq_present_rel(root->di_path, root->di_pathlen,
			    path, len, path, size);
	}
	if (error != 0) {
		path[0] = '\0';
		error = (snap.dsn_flags & DR_ROOT_DEAD) != 0 ? EIO : ENOENT;
	}
	SDT_PROBE3(dqres, , , present, viewer->td_proc->p_pid,
	    DQRES_PRESENT_REAL, error);
out:
	dqres_snap_release(&snap);
	free(root, M_TEMP);
	return (error);
}

/* A served file's path presented against the viewer (dq's fill_kinfo). */
int
dqres_present_file(struct thread *viewer, struct file *fp, char *out,
    size_t outsz)
{
	struct dq_ident_file *ident;
	uint64_t qgid;
	int error;
	bool closed;

	ident = malloc(sizeof(*ident), M_TEMP, M_WAITOK);
	error = dqres_file_ident(fp, ident, &qgid, &closed);
	if (error == 0)
		error = dqres_present_viewer(viewer, qgid, ident->di_path,
		    ident->di_pathlen, out, outsz);
	free(ident, M_TEMP);
	return (error);
}

/*
 * A served object's f_mntonname presented against its reader (D201).
 * ds_mntonname is a component-boundary prefix of the object's di_path
 * (MINT checks it), in the controller's names.  A reader with a served
 * root of the object's queue (qgid) sees it relative to that root's
 * di_path, and "/" when the mount point is at or above the root, as
 * vn_fullpath stops at the reader's root; a mount neither under nor above
 * the root, a dead root, or one whose identity cannot be read presents
 * no name (empty, as a kinfo path that is not underneath).  Any other
 * reader sees the name raw, as a chrooted, unjailed reader sees a real
 * mount's name.  Returns true when the name was presented against a
 * served root: it is then not a global name, and the jail rule leaves
 * it alone.
 */
bool
dqres_present_mntonname(struct thread *td, uint64_t qgid, char *name,
    size_t size)
{
	struct dq_ident_file *root;
	struct dqres_snap snap;
	uint64_t rqgid;
	size_t len;
	int error;
	bool closed, presented;

	if (dqres_ops == NULL || !dqres_proc_attached(td->td_proc))
		return (false);
	pwd_dqres_proc(td->td_proc, &snap);
	root = NULL;
	presented = false;
	if (snap.dsn_root == NULL && (snap.dsn_flags & DR_ROOT_DEAD) == 0)
		goto out;	/* a real root: the raw name */
	error = EIO;
	if (snap.dsn_root != NULL) {
		root = malloc(sizeof(*root), M_TEMP, M_WAITOK);
		error = dqres_ops->dro_file_ident(snap.dsn_root, root, &rqgid,
		    &closed);
		if (error == 0 && rqgid != qgid)
			goto out;	/* another queue's root: raw */
	}
	presented = true;
	len = strnlen(name, size);
	if (error == 0 && len == size)
		error = ENAMETOOLONG;
	if (error == 0) {
		if (dqres_path_under(name, len, root->di_path,
		    root->di_pathlen))
			/* At or above the root: the root's own mount point. */
			strlcpy(name, "/", size);
		else
			error = dq_present_rel(root->di_path, root->di_pathlen,
			    name, len, name, size);
	}
	if (error != 0)
		name[0] = '\0';
	SDT_PROBE3(dqres, , , present, td->td_proc->p_pid,
	    DQRES_PRESENT_MOUNT, error);
out:
	dqres_snap_release(&snap);
	free(root, M_TEMP);
	return (presented);
}

/*
 * getcwd of an attached process (vn_getcwd, D174): a served cwd's
 * presented path (a revoked one keeps its frozen path); a dead cwd or
 * root EIO; a short buffer ENOMEM, as vn_fullpath answers it.
 * EJUSTRETURN: the cwd is real, and vn_getcwd computes its path, which
 * under a served root it then presents (dqres_present_real, Q1 = (b)).
 * The path is written at the start of buf.
 */
int
dqres_getcwd(struct thread *td, char *buf, size_t *buflenp)
{
	struct dqres_snap snap;
	int error;

	if (dqres_ops == NULL || !dqres_proc_attached(td->td_proc))
		return (EJUSTRETURN);
	pwd_dqres_proc(td->td_proc, &snap);
	if ((snap.dsn_flags & (DR_CWD_DEAD | DR_ROOT_DEAD)) != 0)
		error = EIO;
	else if (snap.dsn_cwd != NULL)
		error = dqres_present_file(td, snap.dsn_cwd, buf, *buflenp);
	else
		error = EJUSTRETURN;
	dqres_snap_release(&snap);
	if (error == ENAMETOOLONG)
		error = ENOMEM;
	if (error == 0)
		*buflenp = strlen(buf) + 1;
	return (error);
}

/*
 * A served cwd or root of another process (linprocfs), presented against
 * the viewer (D174): ENOTTY when that one is real, EIO when dead.
 */
int
dqres_proc_dirpath(struct thread *viewer, struct proc *p, bool root,
    char *buf, size_t len)
{
	struct dqres_snap snap;
	struct file *fp;
	int error;

	if (dqres_ops == NULL || !dqres_proc_attached(p))
		return (ENOTTY);
	pwd_dqres_proc(p, &snap);
	fp = root ? snap.dsn_root : snap.dsn_cwd;
	if (fp != NULL)
		error = dqres_present_file(viewer, fp, buf, len);
	else if ((snap.dsn_flags & (root ? DR_ROOT_DEAD : DR_CWD_DEAD)) != 0)
		error = EIO;
	else
		error = ENOTTY;
	dqres_snap_release(&snap);
	return (error);
}

/*
 * fchdir(2), fchroot(2) of a vnode-less descriptor (D135, D163): a served
 * descriptor held (0), checked as far as the caller's privilege check:
 * UF_RESOLVE_BENEATH ENOTCAPABLE as for a vnode, and UF_LOOKUP_CAPMODE
 * outside capability mode (fchdir_lookup_capmode()).  ENOTTY for any
 * other descriptor (the caller keeps its own error).
 */
int
dqres_fchdir_file(struct thread *td, int fd, const cap_rights_t *rights,
    struct file **fpp)
{
	struct file *fp;
	uint8_t fl;
	int error;

	*fpp = NULL;
	if (dqres_ops == NULL)
		return (ENOTTY);
	error = fget_unlocked_flags(td, fd, rights, &fl, &fp);
	if (error != 0)
		return (ENOTTY);
	if (fp->f_type != DTYPE_DQ) {
		fdrop(fp, td);
		return (ENOTTY);
	}
	if ((fl & UF_RESOLVE_BENEATH) != 0) {
		fdrop(fp, td);
		return (ENOTCAPABLE);
	}
	error = fchdir_lookup_capmode(td, fd, fl);
	if (error != 0) {
		fdrop(fp, td);
		return (error);
	}
	*fpp = fp;
	return (0);
}

/*
 * The served descriptor fchdir(2) or fchroot(2) names: ENOTDIR for any
 * kind but a directory first, as kern_fchdir tests the type before
 * anything else and whatever the caller's attachment or the object's
 * state (the kind is fixed at mint: no lock); then EACCES for an
 * unattached process and EDEADLK for one attached elsewhere (D163), EIO
 * once revoked or closing, then the D166 search check on its identity
 * with the caller's credential.
 */
int
dqres_dir_check(struct thread *td, struct file *fp)
{
	struct dq_ident_file *ident;
	struct dqres *dr;
	uint64_t obj, qgid;
	uint32_t kind;
	int error;
	bool closed;

	if (dqres_ops->dro_file_kind(fp) != DQ_KIND_DIR)
		return (ENOTDIR);
	dr = atomic_load_ptr(&td->td_proc->p_pd->pd_dqres);
	error = dqres_ops->dro_start(td, dr != NULL ? dr->dr_binding : NULL,
	    fp, &kind, &obj);
	if (error != 0)
		return (error == ENOTTY ? ENOTDIR : error);
	KASSERT(kind == DQ_KIND_DIR, ("dq: object kind changed to %u", kind));
	ident = malloc(sizeof(*ident), M_TEMP, M_WAITOK);
	error = dqres_ops->dro_file_ident(fp, ident, &qgid, &closed);
	if (error == 0)
		error = dqres_ident_access(ident, VEXEC, td->td_ucred);
	free(ident, M_TEMP);
	return (error);
}

/*
 * A CHDIR or CHROOT answered FD (D169): a directory (else ENOTDIR), the
 * D166 search check, then a file of the requester (FREAD), held only by
 * dr_*.  Any failure retires the object (D171).
 */
int
dqres_take_dir(struct thread *td, struct dq_intent *di, struct file **fpp)
{
	struct dqres_answer *ans;
	int error;

	*fpp = NULL;
	ans = &di->di_res;
	KASSERT(ans->da_kind == DQ_RESOLVE_FD && ans->da_obj != NULL,
	    ("dq: take_dir of kind %u", ans->da_kind));
	error = ans->da_okind != DQ_KIND_DIR ? ENOTDIR :
	    dqres_ident_access(ans->da_ident, VEXEC, td->td_ucred);
	if (error != 0) {
		dqres_ops->dro_answer_release(td, ans);
		return (error);
	}
	return (dqres_ops->dro_bind(td, ans, FREAD, fpp));
}

/*
 * AT_EXECPATH of a relative exec name under a served cwd or root (D167,
 * C13).  An absolute name is used verbatim by do_execve itself.
 *
 * Under a live served root the name is FreeBSD's (IS_PATH, the image's
 * canonical path) presented by the one rule (owner Q1 = (b)), as
 * kern.proc.pathname shows it to the process: what a chroot gives.  When
 * that has no presented form (IS_PATH gave nothing, or the image lies
 * outside the root's di_path), and under a real or dead root, the name in
 * the served namespace: a relative name joined lexically to the served
 * cwd's presented path (leading "./" dropped), which keeps a symbolic
 * link's name; with no presented cwd, the name as given (FreeBSD's own
 * fallback).
 *
 * ENOTTY: neither the cwd nor the root is served, IS_PATH applies as for
 * any process.  Otherwise 0 with *execpathp set and *freepathp the M_TEMP
 * buffer to free (NULL when *execpathp is fname).  Called where do_execve
 * calls IS_PATH, with the image locked (IS_PATH unlocks it around its
 * walk); dqres_present_real and dqres_present_file read the served
 * root's and cwd's identities as they did here before.
 */
int
dqres_execpath(struct thread *td, struct image_params *imgp,
    const char *fname, char **execpathp, char **freepathp)
{
	struct dqres_snap snap;
	char *buf, *retbuf, *freebuf;
	size_t len, n;
	int error;
	bool liveroot, served;

	*execpathp = NULL;
	*freepathp = NULL;
	if (dqres_ops == NULL || !dqres_proc_attached(td->td_proc))
		return (ENOTTY);
	pwd_dqres_proc(td->td_proc, &snap);
	served = dqres_snap_served(&snap);
	liveroot = snap.dsn_root != NULL &&
	    (snap.dsn_flags & DR_ROOT_DEAD) == 0;
	dqres_snap_release(&snap);
	if (!served)
		return (ENOTTY);
	if (liveroot) {
		retbuf = NULL;
		freebuf = NULL;
		if (IS_PATH(imgp, &retbuf, &freebuf) == 0 && retbuf != NULL &&
		    dqres_present_real(td, retbuf, strlen(retbuf) + 1) == 0) {
			*execpathp = retbuf;
			*freepathp = freebuf;
			return (0);
		}
		free(freebuf, M_TEMP);
	}
	*execpathp = __DECONST(char *, fname);
	pwd_dqres_proc(td->td_proc, &snap);
	if (snap.dsn_cwd == NULL) {
		dqres_snap_release(&snap);
		return (0);
	}
	buf = malloc(MAXPATHLEN, M_TEMP, M_WAITOK);
	error = dqres_present_file(td, snap.dsn_cwd, buf, MAXPATHLEN);
	dqres_snap_release(&snap);
	if (error != 0) {
		free(buf, M_TEMP);
		return (0);
	}
	while (fname[0] == '.' && fname[1] == '/') {
		fname += 2;
		while (fname[0] == '/')
			fname++;
	}
	len = strlen(buf);
	n = strlen(fname);
	if (len + 1 + n + 1 > MAXPATHLEN) {
		free(buf, M_TEMP);
		return (0);
	}
	if (len > 0 && buf[len - 1] != '/')
		buf[len++] = '/';
	memcpy(buf + len, fname, n + 1);
	*execpathp = buf;
	*freepathp = buf;
	return (0);
}

/*
 * funlinkat(2) and frmdirat(2) name the file to remove by descriptor too
 * (D170).  A served descriptor of the caller's queue becomes the event's
 * drs_object, and the path must then start served (a real start is
 * EDEADLK in dqres_namei); a served descriptor of another queue is
 * EDEADLK at once.  An unattached caller keeps the descriptor; its real
 * lookup then names another vnode, which is EACCES for a served
 * descriptor.
 */
int
dqres_unlink_fd(struct thread *td, int fd, const cap_rights_t *rights,
    struct file **fpp)
{
	struct dqres *dr;
	struct dq_intent *di;
	struct file *fp;
	uint64_t obj;
	uint32_t kind;
	int error;

	*fpp = NULL;
	/* A refusal of the rights is the vnode path's to report. */
	if (dqres_ops == NULL || fget(td, fd, rights, &fp) != 0)
		return (ENOTTY);
	if (fp->f_type != DTYPE_DQ) {
		fdrop(fp, td);
		return (ENOTTY);
	}
	dr = atomic_load_ptr(&td->td_proc->p_pd->pd_dqres);
	di = td->td_dqintent;
	if (dr != NULL && di != NULL) {
		error = dqres_ops->dro_start(td, dr->dr_binding, fp, &kind,
		    &obj);
		if (error != 0) {
			fdrop(fp, td);
			return (error);
		}
		di->di_drs_object = obj;
	}
	*fpp = fp;
	return (0);
}

void
dqres_unlink_realfd(struct thread *td)
{
	struct dq_intent *di;

	di = td->td_dqintent;
	if (di != NULL && (di->di_op == DQ_ROP_UNLINK ||
	    di->di_op == DQ_ROP_RMDIR))
		di->di_flags |= DQI_REALFD;
}

/* The object-level setattr of a served descriptor (D160, D164). */
int
dqres_file_setattr(struct thread *td, struct file *fp,
    struct dq_setattr_body *sb)
{

	if (dqres_ops == NULL || fp->f_type != DTYPE_DQ)
		return (EBADF);
	return (dqres_ops->dro_setattr(td, fp, sb));
}

/* A served symlink's target (readlinkat(fd, ""), D164); EINVAL otherwise. */
int
dqres_file_target(struct file *fp, char **targetp, size_t *lenp)
{

	*targetp = NULL;
	if (dqres_ops == NULL || fp->f_type != DTYPE_DQ)
		return (EINVAL);
	return (dqres_ops->dro_target(fp, targetp, lenp));
}

/*
 * Consult a declared slot ahead of its lookup (DQS_F_AHEAD): for a lookup
 * the syscall makes under a lock, with a mount busied or inside an exempt
 * region (swapon and swapoff under swdev_syscall_lock, the quotaon file,
 * kldload's file, mount options, AF_UNIX names), called before that state
 * is entered.  The path is copied, consulted with its own start kind and
 * hint, and the slot is CARRIED until its namei binds it; that namei never
 * waits (EIO on any difference, including a different start vnode).  0
 * when nothing is to be consulted.
 */
int
dqres_consult_slot(struct thread *td, int slot)
{
	struct pwddesc *pdp;
	struct dqres *dr;
	struct dq_intent *di;
	struct dq_islot *s;
	struct dqres_req rq;
	struct dqres_answer ans;
	struct dq_ident_file *rootid;
	char *hint, *freehint;
	int error;

	KASSERT(slot >= 0 && slot < DQ_INTENT_SLOTS, ("dq: slot %d", slot));
	di = td->td_dqintent;
	if (dqres_ops == NULL || di == NULL ||
	    (td->td_pflags2 & TDP2_DQ_NORESOLVE) != 0)
		return (0);
	s = &di->di_slot[slot];
	if (s->ds_state != DQS_DECLARED || (s->ds_flags & DQS_F_PATH2) != 0)
		return (0);
	pdp = td->td_proc->p_pd;
	dr = atomic_load_ptr(&pdp->pd_dqres);
	if (dr == NULL)
		return (0);
	error = dq_islot_fetch(td, s, dq_islot_class(di, s), &hint, &freehint);
	if (error != 0) {
		dq_islot_forget(s);
		return (error);
	}
	bzero(&rq, sizeof(rq));
	rq.rq_class = dq_islot_class(di, s);
	rq.rq_rflags = dq_class_rflags(rq.rq_class);
	rq.rq_op = di->di_op;
	rq.rq_mode = di->di_mode;
	rq.rq_write = (di->di_flags & DQI_WRITE) != 0;
	rq.rq_object = slot == 0 ? di->di_drs_object : 0;
	rq.rq_syscall = di->di_syscall;
	rq.rq_errset = di->di_errset;
	rq.rq_expected_locks = di->di_expected_locks;
	rq.rq_no_erestart = (di->di_flags & DQI_NO_ERESTART) != 0;
	rq.rq_may_restart = !rq.rq_no_erestart;
	rq.rq_start_kind = s->ds_start_kind;
	rq.rq_start = s->ds_start_obj;
	rq.rq_path = s->ds_bytes;
	rq.rq_pathlen = s->ds_len;
	/*
	 * Consulted ahead: PASS from a real start; REAL (D167) for a class-1
	 * slot with a path (applied at its own namei without waiting, which
	 * must then be unrestricted); from a served start REAL only.
	 */
	rq.rq_accept = s->ds_start_kind == DQ_START_SERVED ? 0 :
	    DQ_RACCEPT(DQ_RESOLVE_PASS);
	/*
	 * Not under capability mode, a limited-rights or BENEATH dirfd
	 * (ds_frf): the real lookup's own ENOTCAPABLE must decide there.
	 */
	if (rq.rq_class == 1 && s->ds_len != 0 &&
	    (s->ds_frf & (DQ_RF_STRICTREL | DQ_RF_BENEATH |
	    DQS_FRF_UNUSABLE)) == 0 && !IN_CAPABILITY_MODE(td))
		rq.rq_accept |= DQ_RACCEPT(DQ_RESOLVE_REAL);
	if ((s->ds_frf & DQ_RF_STRICTREL) != 0)
		rq.rq_rflags |= DQ_RF_STRICTREL;
	if ((s->ds_frf & DQ_RF_BENEATH) != 0)
		rq.rq_rflags |= DQ_RF_BENEATH;
	if (hint != NULL) {
		rq.rq_startpath = hint;
		rq.rq_startpathlen = strlen(hint);
		rq.rq_rflags |= DQ_RF_STARTPATH_VALID;
	}
	/* The served root of the start's snapshot (D177, D184). */
	error = dq_req_root(&rq, s->ds_root, s->ds_rootdead, &rootid);
	if (error == 0)
		error = dqres_ops->dro_consult(td, dr->dr_binding, &rq, &ans);
	free(rootid, M_TEMP);
	KASSERT(error != 0 || ans.da_kind == DQ_RESOLVE_PASS ||
	    ans.da_kind == DQ_RESOLVE_REAL,
	    ("dq: ahead slot answered %u", ans.da_kind));
	free(freehint, M_TEMP);
	if (error != 0) {
		dq_islot_forget(s);
		return (error);
	}
	if (ans.da_kind == DQ_RESOLVE_REAL)
		dq_islot_take_real(s, &ans);
	s->ds_flags |= DQS_F_AHEAD;
	s->ds_state = DQS_CARRIED;
	return (0);
}

/*
 * An AF_UNIX name (BIND, CONNECT): the user's own name although the kernel
 * copied the address first, so it is class 1, consulted at the syscall's
 * entry (kern_bindat, kern_connectat, kern_sendit with an address) with no
 * lock held.  A path name is consulted ahead in a content slot of di, which
 * the caller keeps published (*enteredp) until the protocol's own lookup
 * of the same bytes from the same dirfd has run; that lookup is checked
 * against the consulted start and never waits (the datagram send runs it
 * under SOCK_IO_SEND_LOCK).  An abstract (Linux) name, first byte NUL, is
 * looked up nowhere: it is posted with DQ_RF_ABSTRACT, start NONE and the
 * name's bytes after the NUL (they may hold more NULs; the length is
 * exact).
 */
int
dqres_consult_sun(struct thread *td, struct dq_intent *di, uint32_t op,
    int dirfd, const struct sockaddr *sa, bool *enteredp)
{
	const struct sockaddr_un *sun;
	struct pwddesc *pdp;
	struct dqres *dr;
	struct dqres_req rq;
	struct dqres_answer ans;
	char *buf;
	ssize_t len;
	int error;

	*enteredp = false;
	if (sa == NULL || sa->sa_family != AF_LOCAL || dqres_ops == NULL ||
	    (td->td_pflags2 & TDP2_DQ_NORESOLVE) != 0)
		return (0);
	pdp = td->td_proc->p_pd;
	dr = atomic_load_ptr(&pdp->pd_dqres);
	if (dr == NULL)
		return (0);
	sun = (const struct sockaddr_un *)sa;
	len = (ssize_t)sa->sa_len - (ssize_t)offsetof(struct sockaddr_un,
	    sun_path);
	if (len <= 0)
		return (0);		/* unnamed: nothing is looked up */
	if (len > (ssize_t)sizeof(sun->sun_path))
		len = sizeof(sun->sun_path);
	buf = malloc(len + 1, M_TEMP, M_WAITOK);
	memcpy(buf, sun->sun_path, len);
	buf[len] = '\0';
	if (buf[0] != '\0') {
		dq_intent_enter(td, di, op, DQI_USER);
		dq_intent_slot_content(di, 0, buf, dirfd);
		error = dqres_consult_slot(td, 0);
		free(buf, M_TEMP);
		if (error != 0)
			dq_intent_leave(td, di);
		else
			*enteredp = true;
		return (error);
	}
	bzero(&rq, sizeof(rq));
	rq.rq_class = 1;
	rq.rq_op = op;
	rq.rq_syscall = td->td_sa.code;
	rq.rq_may_restart = true;	/* nothing done yet: a restart is clean */
	rq.rq_rflags = DQ_RF_USER | DQ_RF_ABSTRACT;
	rq.rq_start_kind = DQ_START_NONE;
	rq.rq_path = buf + 1;
	rq.rq_pathlen = len - 1;
	rq.rq_accept = DQ_RACCEPT(DQ_RESOLVE_PASS);
	error = dqres_ops->dro_consult(td, dr->dr_binding, &rq, &ans);
	free(buf, M_TEMP);
	return (error);
}

/*
 * socket(2), socketpair(2) (D139): the requester's own request, class 1,
 * consulted after socreate_find and before the jail's address-family test
 * and any descriptor slot, so a refusal leaves nothing behind and a
 * restart is clean.  A dead controller is EACCES here (D136, dev/dq).
 */
int
dqres_consult_socket(struct thread *td, uint32_t op, int domain, int type,
    int protocol)
{
	struct pwddesc *pdp;
	struct dqres *dr;
	struct dqres_req rq;
	struct dqres_answer ans;

	KASSERT(op == DQ_ROP_SOCKET || op == DQ_ROP_SOCKETPAIR,
	    ("dq: socket op %u", op));
	if (dqres_ops == NULL || (td->td_pflags2 & TDP2_DQ_NORESOLVE) != 0)
		return (0);
	pdp = td->td_proc->p_pd;
	dr = atomic_load_ptr(&pdp->pd_dqres);
	if (dr == NULL)
		return (0);
	bzero(&rq, sizeof(rq));
	rq.rq_class = 1;
	rq.rq_op = op;
	rq.rq_syscall = td->td_sa.code;
	rq.rq_may_restart = true;	/* nothing done yet: a restart is clean */
	rq.rq_rflags = DQ_RF_USER;
	rq.rq_start_kind = DQ_START_NONE;
	rq.rq_path = "";
	rq.rq_domain = domain;
	rq.rq_type = type;
	rq.rq_protocol = protocol;
	rq.rq_accept = DQ_RACCEPT(DQ_RESOLVE_PASS);	/* FD sockets: stage 2 */
	return (dqres_ops->dro_consult(td, dr->dr_binding, &rq, &ans));
}

/*
 * D198 (ux-5), the single-component rule (A3): path names an entry of its
 * start directory itself.  Runs of '/' are one, trailing '/'s are dropped
 * (they name the same entry), leading "./" components are removed; what is
 * left must be one non-empty component that is not "." or "..".  An
 * absolute path counts only when its start is the served root, whose
 * entry it then names.
 */
bool
dqres_single_component(const char *path, bool start_is_root)
{
	const char *p, *end;

	p = path;
	if (*p == '/') {
		if (!start_is_root)
			return (false);
		while (*p == '/')
			p++;
	}
	for (;;) {
		/* A leading "." component. */
		if (p[0] == '.' && p[1] == '/') {
			p += 1;
			while (*p == '/')
				p++;
			continue;
		}
		break;
	}
	end = p + strlen(p);
	while (end > p && end[-1] == '/')
		end--;
	if (end == p)
		return (false);
	if (memchr(p, '/', (size_t)(end - p)) != NULL)
		return (false);
	if ((end - p == 1 && p[0] == '.') ||
	    (end - p == 2 && p[0] == '.' && p[1] == '.'))
		return (false);
	return (true);
}

/*
 * D198: the note FreeBSD's vop post hook raises on the parent directory of
 * the entry an operation changed (vfs_subr.c: vop_create_post,
 * vop_mkdir_post, vop_remove_post, ...), for an operation the controller
 * answered OK, raised on the served start it was looked up from when the
 * path is a single component of it, and on the other objects of the
 * start's identity; for each start of a rename, the target directory of a
 * link.  The notes that depend on what the entry was (NOTE_LINK of a
 * renamed directory, NOTE_EXTEND of a move between directories) and the
 * notes of the entry itself are the controller's (DQ_PUSH_NOTIFY_IDENT);
 * funlinkat(2) and frmdirat(2) naming a served descriptor raise
 * NOTE_DELETE on it here.  Nothing on an error.
 */
void
dqres_note_parent(struct thread *td, struct dq_intent *di)
{
	struct dqres *dr;
	uint32_t hint[2];
	int i;

	dr = atomic_load_ptr(&td->td_proc->p_pd->pd_dqres);
	if (dr == NULL)
		return;
	hint[0] = hint[1] = 0;
	switch (di->di_op) {
	case DQ_ROP_OPEN:		/* an FD answer that created the file */
	case DQ_ROP_MKNOD:
	case DQ_ROP_MKFIFO:
	case DQ_ROP_SYMLINK:
	case DQ_ROP_UNLINK:
		hint[0] = NOTE_WRITE;
		break;
	case DQ_ROP_MKDIR:
	case DQ_ROP_RMDIR:
		hint[0] = NOTE_WRITE | NOTE_LINK;
		break;
	case DQ_ROP_RENAME:
		hint[0] = hint[1] = NOTE_WRITE;
		break;
	case DQ_ROP_LINK:
		hint[1] = NOTE_WRITE;	/* the new name's directory */
		break;
	default:
		break;
	}
	for (i = 0; i < 2; i++)
		if (hint[i] != 0 && di->di_noteobj[i] != 0)
			dqres_ops->dro_note(dr->dr_binding, di->di_noteobj[i],
			    hint[i]);
	if ((di->di_op == DQ_ROP_UNLINK || di->di_op == DQ_ROP_RMDIR) &&
	    di->di_drs_object != 0)
		dqres_ops->dro_note(dr->dr_binding, di->di_drs_object,
		    NOTE_DELETE);
}

/*
 * Completions (1c-iii-a, D157-D166).  They run in the requester's thread
 * with DQI_COMPLETING set, after the lookup ended with EDQRESOLVED, and
 * make no lookup.
 */

/* The answer's identity, when the answer is of that kind. */
const struct dq_ident_file *
dqres_ident(struct dq_intent *di, uint32_t kind)
{

	if (di->di_res.da_kind != kind)
		return (NULL);
	return (di->di_res.da_ident);
}

/*
 * An identity as stat(2) presents it, for fstat of a served descriptor
 * (dq_stat) and for a name answered ATTR; no mount-point flag.  st_gen
 * is answered as vn_stat answers it (vop_stat_helper_post): only to a
 * credential with PRIV_VFS_GENERATION.
 */
void
dqres_ident_to_stat(const struct dq_ident_file *di, struct ucred *cred,
    struct stat *sb)
{

	bzero(sb, sizeof(*sb));
	sb->st_dev = di->di_dev;
	sb->st_ino = di->di_ino;
	sb->st_nlink = di->di_nlink;
	sb->st_mode = di->di_mode;
	sb->st_uid = di->di_uid;
	sb->st_gid = di->di_gid;
	sb->st_rdev = di->di_rdev;
	sb->st_atim.tv_sec = di->di_atime.tv_sec;
	sb->st_atim.tv_nsec = di->di_atime.tv_nsec;
	sb->st_mtim.tv_sec = di->di_mtime.tv_sec;
	sb->st_mtim.tv_nsec = di->di_mtime.tv_nsec;
	sb->st_ctim.tv_sec = di->di_ctime.tv_sec;
	sb->st_ctim.tv_nsec = di->di_ctime.tv_nsec;
	sb->st_birthtim.tv_sec = di->di_birthtime.tv_sec;
	sb->st_birthtim.tv_nsec = di->di_birthtime.tv_nsec;
	sb->st_size = di->di_size;
	sb->st_blocks = di->di_blocks;
	sb->st_blksize = di->di_blksize;
	sb->st_flags = di->di_flags;
	sb->st_gen = priv_check_cred_vfs_generation(cred) == 0 ? di->di_gen : 0;
	sb->st_filerev = di->di_filerev;
}

/*
 * A served object's statfs as its reader td sees it (D201), for
 * fstatfs(2) of a served descriptor (dq_statfs) and statfs(2) of a name
 * answered DQ_RESOLVE_ATTR: the identity's fields, f_mntonname presented
 * (dqres_present_mntonname) and, for a jailed reader without
 * PRIV_VFS_GENERATION, enforce_statfs as kern_do_statfs applies it to a
 * real mount (prison_enforce_statfs_presented).  qgid is the object's
 * queue.
 */
void
dqres_statfs_present(struct thread *td, uint64_t qgid,
    const struct dq_statfs *ds, struct statfs *buf)
{
	bool presented;

	bzero(buf, sizeof(*buf));
	buf->f_version = STATFS_VERSION;
	buf->f_type = ds->ds_type;
	buf->f_flags = ds->ds_flags;
	buf->f_bsize = ds->ds_bsize;
	buf->f_iosize = ds->ds_iosize;
	buf->f_blocks = ds->ds_blocks;
	buf->f_bfree = ds->ds_bfree;
	buf->f_bavail = ds->ds_bavail;
	buf->f_files = ds->ds_files;
	buf->f_ffree = ds->ds_ffree;
	buf->f_syncwrites = ds->ds_syncwrites;
	buf->f_asyncwrites = ds->ds_asyncwrites;
	buf->f_syncreads = ds->ds_syncreads;
	buf->f_asyncreads = ds->ds_asyncreads;
	buf->f_nvnodelistsize = ds->ds_nvnodelistsize;
	buf->f_namemax = ds->ds_namemax;
	buf->f_owner = ds->ds_owner;
	buf->f_fsid.val[0] = ds->ds_fsid[0];
	buf->f_fsid.val[1] = ds->ds_fsid[1];
	memcpy(buf->f_fstypename, ds->ds_fstypename, MFSNAMELEN);
	memcpy(buf->f_mntfromname, ds->ds_mntfromname, MNAMELEN);
	memcpy(buf->f_mntonname, ds->ds_mntonname, MNAMELEN);
	presented = dqres_present_mntonname(td, qgid, buf->f_mntonname,
	    sizeof(buf->f_mntonname));
	if (priv_check_cred_vfs_generation(td->td_ucred))
		prison_enforce_statfs_presented(td->td_ucred, buf, presented);
}

/*
 * pathconf from the dense index; a name the identity does not answer is
 * EINVAL; _PC_ASYNC_IO is answered as kern_fpathconf answers it for a
 * vnode (async I/O is available).
 */
int
dqres_ident_pathconf(const struct dq_ident_file *di, int name, long *valuep)
{
	int i;

	if (name == _PC_ASYNC_IO) {
		*valuep = _POSIX_ASYNCHRONOUS_IO;
		return (0);
	}
	for (i = 0; i < DQ_PC_NCOUNT; i++) {
		if (dq_pc_names[i] == name)
			break;
	}
	if (i == DQ_PC_NCOUNT ||
	    (di->di_pathconf.dp_valid & ((uint64_t)1 << i)) == 0)
		return (EINVAL);
	*valuep = di->di_pathconf.dp_value[i];
	return (0);
}

/*
 * Kernel DAC on a presented identity (D166), as ufs_access applies it:
 * EROFS for a write to a regular file, directory or symlink of a
 * read-only file system, EPERM for a write to an immutable or snapshot
 * file, then vaccess against the requester's credential.
 */
int
dqres_ident_access(const struct dq_ident_file *di, int accmode,
    struct ucred *cred)
{
	mode_t type;

	type = di->di_mode & S_IFMT;
	if ((accmode & VWRITE) != 0) {
		if ((di->di_statfs.ds_flags & MNT_RDONLY) != 0 &&
		    (type == S_IFREG || type == S_IFDIR || type == S_IFLNK))
			return (EROFS);
		if ((di->di_flags & (SF_IMMUTABLE | UF_IMMUTABLE |
		    SF_SNAPSHOT)) != 0)
			return (EPERM);
	}
	if (accmode == 0)
		return (0);
	return (vaccess(IFTOVT(di->di_mode), di->di_mode & ALLPERMS,
	    di->di_uid, di->di_gid, accmode, cred));
}

/*
 * O_VERIFY on a served file (D176): it has no fingerprint.  The veriexec
 * policy, compiled in or loaded as a module, registers whether it
 * enforces; without it O_VERIFY is ignored, as for a real file.
 */
static bool (*dqres_veriexec_enforcing)(void);

void
dqres_register_veriexec(bool (*enforcing)(void))
{

	atomic_store_rel_ptr((volatile uintptr_t *)&dqres_veriexec_enforcing,
	    (uintptr_t)enforcing);
}

static int
dqres_verify(int flags)
{
	bool (*enforcing)(void);

	if ((flags & O_VERIFY) == 0)
		return (0);
	enforcing = (bool (*)(void))atomic_load_acq_ptr(
	    (volatile uintptr_t *)&dqres_veriexec_enforcing);
	return (enforcing != NULL && enforcing() ? EAUTH : 0);
}

/*
 * The install gate of the calling thread's queue.  A thread completing a
 * served answer is attached, and an attachment is never removed; were it
 * not, there is no queue to ask and the caller fails closed (false).
 */
static bool
dqres_swap_gate(struct thread *td, struct fdinstall_gate *gate)
{
	struct dqres *dr;

	dr = atomic_load_ptr(&td->td_proc->p_pd->pd_dqres);
	KASSERT(dr != NULL, ("dq: a swap completes in an unattached thread"));
	if (__predict_false(dr == NULL))
		return (false);
	dqres_ops->dro_swap_gate(dr->dr_binding, gate);
	return (true);
}

/*
 * An FD answer for open (D133, D166, D176, D159): flags are the open
 * flags after openflags().  The checks a real open of the presented file
 * would fail, each with the ufs oracle's errno, then the bind.  Any
 * failure retires the object (D171).  The file is returned referenced,
 * not installed.
 */
/*
 * The type rules an open of the presented object meets (D133, D168): a
 * trailing slash names a directory (namei, first); then vn_open_vnode's
 * by kind.
 */
static int
dqres_take_type(const struct dqres_answer *ans, int flags)
{

	if ((ans->da_rflags & DQ_RF_TRAILINGSLASH) != 0 &&
	    ans->da_okind != DQ_KIND_DIR)
		return (ENOTDIR);
	switch (ans->da_okind) {
	case DQ_KIND_SYMLINK:
		/* O_PATH | O_NOFOLLOW only; anything else is EMLINK. */
		if ((flags & O_PATH) == 0 || (flags & FEXEC) != 0)
			return (EMLINK);
		if ((flags & O_DIRECTORY) != 0)
			return (ENOTDIR);
		return (0);
	case DQ_KIND_DIR:
		/* vn_open_cred's O_CREAT of an existing directory. */
		if ((flags & (O_CREAT | O_PATH)) == O_CREAT)
			return (EISDIR);
		if ((flags & O_PATH) == 0 && (flags & (FWRITE | O_TRUNC)) != 0)
			return (EISDIR);
		return (0);
	default:
		return ((flags & O_DIRECTORY) != 0 ? ENOTDIR : 0);
	}
}

int
dqres_take_file(struct thread *td, struct dq_intent *di, int flags,
    struct file **fpp)
{
	struct dqres_answer *ans;
	const struct dq_ident_file *id;
	struct fdinstall_gate gate;
	int accmode, error;
	bool kqok;

	*fpp = NULL;
	ans = &di->di_res;
	if (ans->da_kind == DQ_RESOLVE_SWAP) {
		/*
		 * The real file the supervisor handed over: there is no
		 * object to bind and no presented identity to check.  The
		 * receiver's transfer check first, before the caller acts
		 * on the file; the caller (the open layer) then makes this
		 * thread's own open checks.  The rights and states stay in
		 * the carrier for dqres_install.
		 */
		KASSERT(ans->da_swap != NULL && ans->da_swap->fs_fp != NULL,
		    ("dq: take_file of an empty swap"));
		/*
		 * The supervisor may have gone since it replied.  This
		 * early test is advisory: it fails the open before the lock
		 * and the truncation; the gate at the install decides.
		 */
		if (!dqres_swap_gate(td, &gate))
			error = EIO;
		else
			error = gate.fg_enter(gate.fg_arg);
		if (error == 0) {
			gate.fg_exit(gate.fg_arg);
			error = fdswap_receive(td, ans->da_swap);
		}
		if (error != 0) {
			dqres_ops->dro_answer_release(td, ans);
			return (error);
		}
		*fpp = ans->da_swap->fs_fp;
		ans->da_swap->fs_fp = NULL;
		return (0);
	}
	KASSERT(ans->da_kind == DQ_RESOLVE_FD && ans->da_obj != NULL,
	    ("dq: take_file of kind %u", ans->da_kind));
	id = ans->da_ident;
	error = dqres_take_type(ans, flags);
	if (error == 0 && (ans->da_mflags & DQ_MINT_F_CREATED) == 0) {
		accmode = 0;
		if ((flags & O_PATH) == 0) {
			if ((flags & FREAD) != 0)
				accmode |= VREAD;
			if ((flags & (FWRITE | O_TRUNC)) != 0)
				accmode |= VWRITE;
		}
		/* O_EXEC, or O_SEARCH of a directory: VEXEC (D166). */
		if ((flags & FEXEC) != 0)
			accmode |= VEXEC;
		error = dqres_ident_access(id, accmode, td->td_ucred);
		/* ufs_open: an append-only file opens for append only. */
		if (error == 0 && (id->di_flags & (SF_APPEND | UF_APPEND)) != 0 &&
		    (flags & (FWRITE | O_APPEND)) == FWRITE)
			error = EPERM;
	}
	/*
	 * The mint fixed the access mode (D95); exec is DENY for a file,
	 * while FEXEC on a directory is O_SEARCH (FSEARCH).  O_NAMEDATTR
	 * never reaches a served start (EOPNOTSUPP before posting).
	 */
	if (error == 0 && (flags & FWRITE) != 0 &&
	    (ans->da_mflags & DQ_MINT_F_WRITE) == 0)
		error = EACCES;
	if (error == 0 && (flags & FEXEC) != 0 &&
	    ans->da_okind != DQ_KIND_DIR && (flags & O_PATH) == 0)
		error = EACCES;
	if (error == 0)
		error = dqres_verify(flags);
	if (error != 0) {
		dqres_ops->dro_answer_release(td, ans);
		return (error);
	}
	/* vn_open_vnode: an O_PATH descriptor of a readable node polls. */
	kqok = (flags & O_PATH) != 0 &&
	    dqres_ident_access(id, VREAD, td->td_ucred) == 0;
	error = dqres_ops->dro_bind(td, ans, flags & FMASK, fpp);
	if (error == 0 && kqok)
		atomic_set_int(&(*fpp)->f_flag, FKQALLOWED);
	return (error);
}

/* An FD answer bound with exactly fflags (SETATTR, TRUNCATE). */
int
dqres_take_file_raw(struct thread *td, struct dq_intent *di, int fflags,
    struct file **fpp)
{

	KASSERT(di->di_res.da_kind == DQ_RESOLVE_FD &&
	    di->di_res.da_obj != NULL, ("dq: take_file_raw"));
	/* A symbolic link is an O_PATH object (D168). */
	if (di->di_res.da_okind == DQ_KIND_SYMLINK)
		fflags = O_PATH;
	return (dqres_ops->dro_bind(td, &di->di_res, fflags, fpp));
}

/* No ioctl is allowed: drop a list a swapped entry carried. */
static void
dqres_caps_noioctls(struct filecaps *fc)
{
	struct filecaps list;

	bzero(&list, sizeof(list));
	list.fc_ioctls = fc->fc_ioctls;
	list.fc_nioctls = fc->fc_nioctls;
	filecaps_free(&list);
	fc->fc_ioctls = NULL;
	fc->fc_nioctls = 0;
}

/*
 * Install a served file in the requester's table (D159): the policy's
 * rights with the fcntl and ioctl limits a cap_rights_limit(2) to them
 * leaves, CAP_XFER_NONE until stage 1c-iv, O_CLOEXEC and O_CLOFORK as the
 * open asked; O_RESOLVE_BENEATH never (a BENEATH lookup accepts no served
 * answer).  The file's reference passes to the table; on failure (EMFILE)
 * it is dropped, which retires the object through dq_close.
 */
int
dqres_install(struct thread *td, struct dq_intent *di, struct file *fp,
    int flags, int *fdp)
{
	struct fdinstall_prop prop = { .fip_xfer_state = CAP_XFER_NONE };
	struct fdinstall_prop *pp, applied;
	struct filecaps fcaps, start, xcaps, *fc, *xcp;
	struct fdinstall_gate gate;
	struct fdswap *sw;
	cap_rights_t rights;
	int error;
	bool clipped;

	sw = di->di_res.da_kind == DQ_RESOLVE_SWAP ? di->di_res.da_swap : NULL;
	if (sw != NULL) {
		/*
		 * SWAP: the rights, fcntl limit, ioctl list and propagation
		 * states are those of the supervisor's own entry (limited by
		 * its transfer ceiling), carried since the reply.
		 */
		KASSERT(sw->fs_fp == NULL, ("dq: install over a held swap"));
		fc = &sw->fs_caps;
		pp = &sw->fs_prop;
	} else {
		fc = &fcaps;
		filecaps_fill(fc);
		fc->fc_rights = di->di_res.da_rights;
		pp = &prop;
	}
	if (di->di_startlimited) {
		/*
		 * From a served start (D159, I8): the start descriptor's
		 * rights, fcntl limit and ioctl list intersected with the
		 * policy's (or the swapped entry's), as a real openat under
		 * STRICTREL installs the start's capabilities, and as
		 * cap_rights_limit(2) leaves them: two ioctl lists meet in
		 * their intersection (issue 2026-12-03-dqres-install-two-
		 * ioctl-lists-not-intersected).
		 *
		 * For SWAP this narrows nothing today: a start descriptor
		 * that is limited in any of the three makes the lookup
		 * STRICTREL (filecaps_full), and dq_accept withholds SWAP
		 * from a restricted lookup.  Kept so the rule holds if that
		 * changes.
		 */
		bzero(&start, sizeof(start));
		start.fc_rights = di->di_startrights;
		start.fc_fcntls = di->di_startfcntls;
		start.fc_nioctls = di->di_startnioctls;
		start.fc_ioctls = di->di_startioctls;
		filecaps_restrict(fc, &start);
	}
	if (!cap_rights_is_set(&fc->fc_rights, CAP_FCNTL))
		fc->fc_fcntls = 0;
	/* A list is only copied with CAP_IOCTL held. */
	if (!cap_rights_is_set(&fc->fc_rights, CAP_IOCTL))
		dqres_caps_noioctls(fc);
	/* O_RESOLVE_BENEATH is inherited from a BENEATH start (D159). */
	if ((di->di_resflags & NIRES_BENEATH) != 0)
		flags |= O_RESOLVE_BENEATH;
	flags &= O_CLOEXEC | O_CLOFORK | O_RESOLVE_BENEATH;
	/*
	 * An O_EMPTY_PATH reopen of a served descriptor keeps that entry's
	 * states, as a real descriptor's reopen does (fdprop_reopen).
	 */
	fdinstall_prop_tighten(pp, &di->di_startprop);
	/*
	 * The answer blocks (BR-D4): the entry gets the tighter of the above
	 * and the blocks, never more; an FD answer stays CAP_XFER_NONE
	 * (BR-D7).
	 */
	/*
	 * The transfer ceiling: a served empty-path reopen's start's
	 * (di_startxcaps), then the blocks'.
	 */
	xcp = NULL;
	if (cap_rights_is_valid(&di->di_startxcaps.fc_rights)) {
		(void)filecaps_copy(&di->di_startxcaps, &xcaps, true);
		xcp = &xcaps;
	}
	clipped = false;
	if (di->di_haslimits) {
		if (xcp == NULL) {
			filecaps_fill(&xcaps);
			xcp = &xcaps;
		}
		clipped = fdlimits_apply(&di->di_limits, fc, pp, xcp);
	}
	rights = fc->fc_rights;
	applied = *pp;
	if (sw != NULL) {
		/*
		 * The carrier gets its file back and is consumed, also on
		 * failure.  The entry is written through the queue's gate: a
		 * program whose supervisor is gone is given nothing new, so
		 * once the queue has died the open fails with EIO, as its
		 * lookups do, and nothing is installed.
		 */
		sw->fs_fp = fp;
		if (!dqres_swap_gate(td, &gate)) {
			/* No queue to ask: fail closed, as for a dead one. */
			fdswap_release(sw, td);
			error = EIO;
		} else
			error = fdswap_install(td, sw, flags, &gate, xcp, fdp);
		if (error == 0)
			SDT_PROBE2(dqres, , , subst__install, di->di_op, *fdp);
	} else {
		error = finstall_refed_gate_xcaps(td, fp, fdp, flags, fc, pp,
		    xcp, NULL);
		if (error != 0) {
			filecaps_free(fc);
			fdrop(fp, td);
		}
	}
	if (error != 0) {
		if (xcp != NULL)
			filecaps_free(xcp);
		return (error);
	}
	if (di->di_haslimits)
		dqres_limits_note(td, *fdp, &rights, &applied, clipped);
	return (0);
}

/*
 * A SETATTR answered FD (D160, Q7): the posted change applied through the
 * transient file, under D96's rules as fchmod, fchown, futimens and
 * fchflags apply them to a served descriptor.
 */
int
dqres_setattr_apply(struct thread *td, struct file *fp,
    const struct dq_setattr_body *sb)
{
	struct dq_setattr_body osb;
	struct vattr va;

	/*
	 * Mode and owner through the object-level setattr: as fchmod and
	 * fchown apply D96, without their O_PATH gate, which a SYMLINK
	 * object (always O_PATH: lchmod, lchown) must pass (D160, 1c-iii-b).
	 */
	if ((sb->dsa_mask & (DQ_SETATTR_MODE | DQ_SETATTR_UID |
	    DQ_SETATTR_GID)) != 0) {
		bzero(&osb, sizeof(osb));
		osb.dsa_mask = sb->dsa_mask & (DQ_SETATTR_MODE |
		    DQ_SETATTR_UID | DQ_SETATTR_GID);
		osb.dsa_mode = sb->dsa_mode & ALLPERMS;
		osb.dsa_uid = sb->dsa_uid;
		osb.dsa_gid = sb->dsa_gid;
		return (dqres_file_setattr(td, fp, &osb));
	}
	VATTR_NULL(&va);
	if ((sb->dsa_mask & DQ_SETATTR_FLAGS) != 0)
		va.va_flags = sb->dsa_flags;
	if ((sb->dsa_mask & DQ_SETATTR_ATIME) != 0) {
		va.va_atime.tv_sec = sb->dsa_atime.tv_sec;
		va.va_atime.tv_nsec = sb->dsa_atime.tv_nsec;
	}
	if ((sb->dsa_mask & DQ_SETATTR_MTIME) != 0) {
		va.va_mtime.tv_sec = sb->dsa_mtime.tv_sec;
		va.va_mtime.tv_nsec = sb->dsa_mtime.tv_nsec;
	}
	if ((sb->dsa_mask & DQ_SETATTR_F_UTIMES_NULL) != 0)
		va.va_vaflags |= VA_UTIMES_NULL;
	return (fo_setattr(fp, &va, td->td_ucred, td));
}

/*
 * The DQ_SAPRIV_* bits of which that cred holds (D161, D196): only those
 * an operation needs are asked for, since each priv_check_cred fires the
 * priv SDT probes and the MAC priv hooks.  dsa_priv (SETATTR/TRUNCATE)
 * and drs_priv (every RESOLVE, C14) share the namespace.
 */
uint32_t
dqres_priv_eval(struct ucred *cred, uint32_t which)
{
	static const struct {
		uint32_t	bit;
		int		priv;
	} vfs[] = {
		{ DQ_SAPRIV_ADMIN, PRIV_VFS_ADMIN },
		{ DQ_SAPRIV_CHOWN, PRIV_VFS_CHOWN },
		{ DQ_SAPRIV_SETGID, PRIV_VFS_SETGID },
		{ DQ_SAPRIV_SYSFLAGS, PRIV_VFS_SYSFLAGS },
		{ DQ_SAPRIV_LOOKUP, PRIV_VFS_LOOKUP },
		{ DQ_SAPRIV_READ, PRIV_VFS_READ },
		{ DQ_SAPRIV_WRITE, PRIV_VFS_WRITE },
		{ DQ_SAPRIV_EXEC, PRIV_VFS_EXEC },
		{ DQ_SAPRIV_STICKYFILE, PRIV_VFS_STICKYFILE },
		{ DQ_SAPRIV_LINK, PRIV_VFS_LINK },
		{ DQ_SAPRIV_MKNOD_DEV, PRIV_VFS_MKNOD_DEV },
		{ DQ_SAPRIV_RETAINSUGID, PRIV_VFS_RETAINSUGID },
	};
	uint32_t got;
	u_int i;

	got = 0;
	for (i = 0; i < nitems(vfs); i++)
		if ((which & vfs[i].bit) != 0 &&
		    priv_check_cred(cred, vfs[i].priv) == 0)
			got |= vfs[i].bit;
	if ((which & DQ_SAPRIV_SECURELEVEL) != 0 &&
	    securelevel_gt(cred, 0) == 0)
		got |= DQ_SAPRIV_SECURELEVEL;
	return (got);
}

/* dsa_priv of a RESOLVE SETATTR/TRUNCATE body (D161). */
void
dqres_setattr_priv(struct thread *td, struct dq_setattr_body *sb,
    uint32_t which)
{

	sb->dsa_priv = dqres_priv_eval(td->td_ucred, which);
}

/*
 * AT_EMPTY_PATH on a served descriptor (D164): the lookup of "" from a
 * vnode-less descriptor answered ENOTDIR with NIRES_EMPTYPATH; for a
 * served one the *at call is the descriptor's own operation, with no
 * event, attached or not.  0 and *fpp held for a served descriptor,
 * ENOTDIR (the lookup's answer) for any other.
 */
int
dqres_emptypath_file(struct thread *td, int fd, const cap_rights_t *rights,
    struct file **fpp)
{
	struct file *fp;
	int error;

	*fpp = NULL;
	error = fget(td, fd, rights, &fp);
	if (error != 0)
		return (error);
	if (fp->f_type != DTYPE_DQ) {
		fdrop(fp, td);
		return (ENOTDIR);
	}
	*fpp = fp;
	return (0);
}

/* A served file's identity (ENOTTY for any other file). */
int
dqres_file_ident(struct file *fp, struct dq_ident_file *ident,
    uint64_t *qgidp, bool *closedp)
{

	if (dqres_ops == NULL || fp->f_type != DTYPE_DQ)
		return (ENOTTY);
	return (dqres_ops->dro_file_ident(fp, ident, qgidp, closedp));
}

/* Is fp a served directory?  Lock-free (chroot_refuse_vdir_fds). */
bool
dqres_file_is_dir(struct file *fp)
{

	return (dqres_ops != NULL && fp->f_type == DTYPE_DQ &&
	    dqres_ops->dro_file_kind(fp) == DQ_KIND_DIR);
}

bool
dqres_queue_closed(uint64_t qgid)
{

	if (dqres_ops == NULL)
		return (true);
	return (dqres_ops->dro_queue_closed(qgid));
}


/*
 * Served jails (dq-jail-scope-and-capmode.md Part A): the jail record,
 * kept as jail OSD by this always-compiled file (JS-D2) so that a jail
 * created supervised stays closed whether or not dev/dq is loaded.
 *
 * A record exists for a jail that is supervised (dq.supervised=1, set at
 * creation, never changed, inherited by every jail created beneath), bound
 * (DQ_IOC_JAIL_BIND), or created beneath a bound jail.  It is written only
 * with allprison_lock held exclusively and read with it held at least
 * shared; the OSD slot itself is read and set under the prison mutex, as
 * every jail module does.  Nothing on the lookup, open, socket, fork or
 * exec paths reads it (JI4): entry, creation, the bind and jail_get do.
 *
 * Entry (JS-D7): every route into a jail goes through do_jail_attach and
 * pwd_chroot_chdir.  The record is read there under allprison_lock with
 * the entry's user reference taken, which the bind's emptiness test sees,
 * so the binding cannot change before the install, which happens in
 * pwd_chroot_chdir's locked section together with the root switch.
 *
 * Release (3.11, review 1 H1): the OSD destructor, which every prison
 * reaches, is the one release point.  (Since the prison_deref fix a failed
 * creation also reaches PR_METHOD_REMOVE, which posts GONE for an
 * announced jail; the destructor only releases.)  It runs under the OSD
 * lock (an rmlock read), so it only links the record onto a list and
 * enqueues a task; the task drops the binding and the root with no lock
 * held.  No reference is dropped
 * under allprison_lock, a pwd lock or the OSD lock.
 *
 * Lock order: allprison_lock -> pr_mtx (one at a time); entry adds
 * nothing to pwd_chroot_chdir's FILEDESC_SLOCK -> PROC_LOCK ->
 * PWDDESC_XLOCK (ATTACH's order).  The empty-subtree wait takes only
 * dqres_jailwait_mtx, a leaf, which the release side
 * (dqres_jail_uref_drop) takes under process locks.
 */
static MALLOC_DEFINE(M_DQJAIL, "dqjail", "DescriptorQueue jail records");

struct dqres_jail {
	struct dqres_binding	*dj_binding;	/* held; NULL: not bound */
	struct file		*dj_root;	/* held: DJ_ROOT's served root,
						   or NULL */
	u_int			 dj_flags;
#define	DJ_SUPERVISED		0x0001	/* dq.supervised=1: closed until bound */
#define	DJ_ROOT			0x0002	/* this jail is the binding root */
#define	DJ_SETID		0x0004	/* entrants get DR_SETID (12.4) */
#define	DJ_GONE			0x0010	/* PR_METHOD_REMOVE ran */
#define	DJ_ANNOUNCED		0x0020	/* the controller was told of it: CHILD at
					   creation, CHILD at the bind (a
					   descendant), or djb_serial (the bound
					   jail); only such a jail gets a GONE */
	/*
	 * The records' view of the jail (JS3, 3.12): the serial every record
	 * about it carries, and the jid and name (as dj_viewpr, the binder's
	 * jail, sees it) snapshotted at CHILD or at the bind, which GONE
	 * uses: the GONE of a failed creation runs after the prison is freed.
	 * dj_viewpr is an ancestor of the jail, so it outlives every use
	 * (CHILD, the bind and ENTER, all with the jail held).
	 */
	struct prison		*dj_viewpr;
	uint64_t		 dj_serial;
	int			 dj_jid;
	char			 dj_name[MAXHOSTNAMELEN];
	STAILQ_ENTRY(dqres_jail) dj_rel;	/* a release list */
};
STAILQ_HEAD(dqres_jail_list, dqres_jail);

static u_int dqres_jail_slot;
/* Records set on prisons and not yet destroyed (kern.dq.jail.records). */
static u_int dqres_jail_records;
static struct dqres_jail_list dqres_jail_rel =
    STAILQ_HEAD_INITIALIZER(dqres_jail_rel);
static struct mtx dqres_jail_rel_mtx;
static struct task dqres_jail_rel_task;

/* The empty-subtree wait (12.3). */
/*
 * The empty-subtree wait (12.3, review 1 M1).  A waiting bind registers
 * its jail on dqres_jailwaits; every user-reference release, while at
 * least one bind waits, walks the released jail and its ancestors and
 * wakes only the binds whose jail is among them.  With no waiter, the
 * release costs one load (dqres_jail_uref_dropped(), sys/dqres.h).
 * dqres_jailwait_mtx is a leaf: the release side may hold process locks.
 */
struct dqres_jailwait {
	TAILQ_ENTRY(dqres_jailwait) jw_link;
	struct prison	*jw_pr;		/* the bind's jail, held by the bind */
	u_int		 jw_gen;	/* releases seen in its subtree */
	struct cv	 jw_cv;
};
u_int dqres_jailwaiters;
static TAILQ_HEAD(, dqres_jailwait) dqres_jailwaits =
    TAILQ_HEAD_INITIALIZER(dqres_jailwaits);
static struct mtx dqres_jailwait_mtx;

SDT_PROBE_DEFINE3(dqres, , , jail__bind, "struct dqres_binding *", "int",
    "int");
SDT_PROBE_DEFINE3(dqres, , , jail__enter, "pid_t", "int", "int");
SDT_PROBE_DEFINE3(dqres, , , jail__child, "int", "int", "int");
SDT_PROBE_DEFINE1(dqres, , , jail__gone, "int");

/* dqres:::jail-enter reasons (dq.4): 0 attached, else the refusal E1-E6. */
#define	DQRES_JE_ATTACHED	0
#define	DQRES_JE_CLOSED		1	/* E1: supervised, not bound */
#define	DQRES_JE_DEAD		2	/* E2: the binding's queue is closing */
#define	DQRES_JE_OTHER		3	/* E3: attached to another queue */
#define	DQRES_JE_MOVE		4	/* E4: I5j */
#define	DQRES_JE_OWNER		5	/* E5: a queue owner */
#define	DQRES_JE_SHARED		6	/* E6: shared pwddesc or table */
#define	DQRES_JE_FOLLOW		7	/* a pending follow on another binding
					   (dq-supervision-follows-
					   responsibility.md R-D9) */

#ifdef DEV_DQ
SYSCTL_DECL(_kern_dq);
static SYSCTL_NODE(_kern_dq, OID_AUTO, jail, CTLFLAG_RD | CTLFLAG_MPSAFE, 0,
    "DescriptorQueue served jails");
#define	DQRES_JAIL_COUNTER(name, descr)					\
	static COUNTER_U64_DEFINE_EARLY(dqres_jailc_##name);		\
	SYSCTL_COUNTER_U64(_kern_dq_jail, OID_AUTO, name, CTLFLAG_RD,	\
	    &dqres_jailc_##name, descr)
#else
#define	DQRES_JAIL_COUNTER(name, descr)					\
	static COUNTER_U64_DEFINE_EARLY(dqres_jailc_##name)
#endif
DQRES_JAIL_COUNTER(bound, "Jails bound (DQ_IOC_JAIL_BIND)");
DQRES_JAIL_COUNTER(entered, "Processes attached by entering a served jail");
DQRES_JAIL_COUNTER(refused_closed,
    "Jail entries refused: supervised and not bound (E1)");
DQRES_JAIL_COUNTER(refused_dead,
    "Jail entries refused: the binding's queue is closing (E2)");
DQRES_JAIL_COUNTER(refused_other,
    "Jail entries refused: attached to another queue (E3)");
DQRES_JAIL_COUNTER(refused_move,
    "Jail entries refused: an attached process's move (E4, I5j)");
DQRES_JAIL_COUNTER(refused_owner,
    "Jail entries refused: the entrant owns a queue (E5)");
DQRES_JAIL_COUNTER(refused_shared,
    "Jail entries refused: shared pwddesc or descriptor table (E6)");
DQRES_JAIL_COUNTER(refused_follow,
    "Jail entries refused: a pending follow on another binding");
DQRES_JAIL_COUNTER(child_refused,
    "Child jails refused beneath a served jail");
DQRES_JAIL_COUNTER(wait_releases,
    "Jail user-reference releases seen while a bind waits");
DQRES_JAIL_COUNTER(wait_wakeups,
    "Waiting binds woken by a release in their subtree");
#ifdef DEV_DQ
SYSCTL_UINT(_kern_dq_jail, OID_AUTO, waiters, CTLFLAG_RD,
    &dqres_jailwaiters, 0,
    "Binds waiting for an empty jail (DQ_JAIL_F_WAIT)");
SYSCTL_UINT(_kern_dq_jail, OID_AUTO, records, CTLFLAG_RD,
    &dqres_jail_records, 0,
    "Jail records held by prisons (supervised, bound or beneath a bound jail)");
#endif

SYSCTL_JAIL_PARAM_NODE(dq, "DescriptorQueue");
SYSCTL_JAIL_PARAM(_dq, supervised, CTLTYPE_INT | CTLFLAG_RW, "I",
    "Closed until a supervisor binds it");
SYSCTL_JAIL_PARAM(_dq, state, CTLTYPE_INT | CTLFLAG_RD, "I",
    "0 none, 1 awaiting, 2 bound, 3 orphaned");

/* An entry refusal: count it, fire the probe, EPERM. */
static int
dqres_jail_refuse(struct thread *td, struct prison *pr, int reason)
{

	switch (reason) {
	case DQRES_JE_CLOSED:
		counter_u64_add(dqres_jailc_refused_closed, 1);
		break;
	case DQRES_JE_DEAD:
		counter_u64_add(dqres_jailc_refused_dead, 1);
		break;
	case DQRES_JE_OTHER:
		counter_u64_add(dqres_jailc_refused_other, 1);
		break;
	case DQRES_JE_MOVE:
		counter_u64_add(dqres_jailc_refused_move, 1);
		break;
	case DQRES_JE_OWNER:
		counter_u64_add(dqres_jailc_refused_owner, 1);
		break;
	case DQRES_JE_SHARED:
		counter_u64_add(dqres_jailc_refused_shared, 1);
		break;
	case DQRES_JE_FOLLOW:
		counter_u64_add(dqres_jailc_refused_follow, 1);
		break;
	}
	SDT_PROBE3(dqres, , , jail__enter, td->td_proc->p_pid, pr->pr_id,
	    reason);
	return (EPERM);
}

/* The record of pr, or NULL; allprison_lock held (the slot under pr_mtx). */
static struct dqres_jail *
dqres_jail_get(struct prison *pr)
{
	struct dqres_jail *dj;

	sx_assert(&allprison_lock, SA_LOCKED);
	mtx_lock(&pr->pr_mtx);
	dj = osd_jail_get(pr, dqres_jail_slot);
	mtx_unlock(&pr->pr_mtx);
	return (dj);
}

/* Give pr the record dj (allprison_lock exclusive, pr has none). */
static void
dqres_jail_set(struct prison *pr, struct dqres_jail *dj)
{
	void **rsv;

	sx_assert(&allprison_lock, SA_XLOCKED);
	atomic_add_int(&dqres_jail_records, 1);
	rsv = osd_reserve(dqres_jail_slot);
	mtx_lock(&pr->pr_mtx);
	KASSERT(osd_jail_get(pr, dqres_jail_slot) == NULL,
	    ("dqres: jail %d has a record", pr->pr_id));
	(void)osd_jail_set_reserved(pr, dqres_jail_slot, rsv, dj);
	mtx_unlock(&pr->pr_mtx);
}

static bool
dqres_jail_dead(const struct dqres_jail *dj)
{

	return (dj->dj_binding != NULL &&
	    dqres_ops->dro_binding_dead(dj->dj_binding));
}

/* dq.state (JS-D6). */
static int
dqres_jail_state(const struct dqres_jail *dj)
{

	if (dj == NULL)
		return (0);
	if (dj->dj_binding == NULL)
		return ((dj->dj_flags & DJ_SUPERVISED) != 0 ? 1 : 0);
	return (dqres_jail_dead(dj) ? 3 : 2);
}

/*
 * Jail records (JS3, 3.12): struct dq_jail_record and the name, NUL and
 * zeros to 8 bytes.
 */
struct dqres_jail_rec {
	struct dq_jail_record	jr_rec;
	char			jr_name[roundup2(MAXHOSTNAMELEN + 1, 8)];
};
_Static_assert(sizeof(audit_token_t) ==
    sizeof(((struct dq_jail_record *)0)->djr_token),
    "djr_token holds an audit_token_t");
static uint64_t dqres_jail_serial_next;

/* The record's serial, given once (never reused). */
static void
dqres_jail_serial(struct dqres_jail *dj)
{

	if (dj->dj_serial == 0)
		dj->dj_serial = atomic_fetchadd_64(&dqres_jail_serial_next,
		    1) + 1;
}

/* Snapshot pr's jid and name as viewpr sees it (allprison_lock held). */
static void
dqres_jail_snapshot(struct dqres_jail *dj, struct prison *pr,
    struct prison *viewpr)
{

	sx_assert(&allprison_lock, SA_LOCKED);
	dqres_jail_serial(dj);
	dj->dj_viewpr = viewpr;
	dj->dj_jid = pr->pr_id;
	strlcpy(dj->dj_name, prison_name(viewpr, pr), sizeof(dj->dj_name));
}

/* Fill a record of kind from dj's snapshot; returns the body's length. */
static size_t
dqres_jail_rec_fill(struct dqres_jail_rec *jr, const struct dqres_jail *dj,
    uint32_t kind)
{
	size_t len;

	bzero(jr, sizeof(*jr));
	jr->jr_rec.djr_kind = kind;
	jr->jr_rec.djr_jid = dj->dj_jid;
	jr->jr_rec.djr_serial = dj->dj_serial;
	len = strlcpy(jr->jr_name, dj->dj_name, sizeof(jr->jr_name));
	jr->jr_rec.djr_namelen = len;
	return (sizeof(jr->jr_rec) + roundup2(len + 1, 8));
}

/*
 * CHILD for pr: at its creation (DQRES_JREC_DEPTH: EAGAIN when the queue is
 * full) or at the bind (DQRES_JREC_FORCE: over the depth, bounded by the
 * jails the binder chose to bind).
 */
static int
dqres_jail_post_child(struct dqres_jail *dj, struct prison *pr, int mode)
{
	struct dqres_jail_rec jr;
	size_t len;

	len = dqres_jail_rec_fill(&jr, dj, DQ_JAIL_CHILD);
	jr.jr_rec.djr_parent_jid = pr->pr_parent->pr_id;
	return (dqres_ops->dro_jail_post(dj->dj_binding, &jr, len, mode));
}

/* GONE from dj's snapshot, to its binding; no lock needed by the post. */
static void
dqres_jail_post_gone(struct dqres_jail *dj)
{
	struct dqres_jail_rec jr;
	size_t len;

	len = dqres_jail_rec_fill(&jr, dj, DQ_JAIL_GONE);
	(void)dqres_ops->dro_jail_post(dj->dj_binding, &jr, len,
	    DQRES_JREC_DROP);
	SDT_PROBE1(dqres, , , jail__gone, dj->dj_jid);
}

/* Release what a record (or a carrier of replaced references) holds. */
static void
dqres_jail_drop(struct dqres_jail *dj)
{

	if (dj->dj_root != NULL)
		fdrop(dj->dj_root, NULL);
	if (dj->dj_binding != NULL)
		dqres_ops->dro_rele(dj->dj_binding);
	free(dj, M_DQJAIL);
}

/* The release task: no lock held. */
static void
dqres_jail_release_task(void *arg __unused, int pending __unused)
{
	struct dqres_jail_list list;
	struct dqres_jail *dj;

	STAILQ_INIT(&list);
	mtx_lock(&dqres_jail_rel_mtx);
	STAILQ_CONCAT(&list, &dqres_jail_rel);
	mtx_unlock(&dqres_jail_rel_mtx);
	while ((dj = STAILQ_FIRST(&list)) != NULL) {
		STAILQ_REMOVE_HEAD(&list, dj_rel);
		dqres_jail_drop(dj);
	}
}

/*
 * The OSD destructor, under the OSD lock (an rmlock read; review 1 H1,
 * review 2 N9): it only links the record and enqueues the task.
 */
static void
dqres_jail_destructor(void *data)
{
	struct dqres_jail *dj = data;

	/*
	 * Every prison reaches PR_METHOD_REMOVE before it is freed, a failed
	 * creation too (prison_deref kills a prison that was never alive), so
	 * an announced jail has had its GONE.
	 */
	KASSERT((dj->dj_flags & (DJ_ANNOUNCED | DJ_GONE)) != DJ_ANNOUNCED,
	    ("dqres: announced jail record %p freed without GONE", dj));
	atomic_subtract_int(&dqres_jail_records, 1);
	mtx_lock(&dqres_jail_rel_mtx);
	STAILQ_INSERT_TAIL(&dqres_jail_rel, dj, dj_rel);
	mtx_unlock(&dqres_jail_rel_mtx);
	taskqueue_enqueue(taskqueue_thread, &dqres_jail_rel_task);
}

/*
 * PR_METHOD_CHECK: dq.supervised is 0 or 1 and is set at creation only (an
 * update may repeat the jail's value); dq.state is read-only.
 */
static int
dqres_jail_check(void *obj, void *data)
{
	struct prison *pr = obj;
	struct vfsoptlist *opts = data;
	struct dqres_jail *dj;
	void *p;
	int error, len, v;
	bool cur;

	if (vfs_getopt(opts, "dq.state", &p, &len) == 0)
		return (EINVAL);
	error = vfs_copyopt(opts, "dq.supervised", &v, sizeof(v));
	if (error == ENOENT)
		return (0);
	if (error != 0)
		return (error);
	if (v != 0 && v != 1)
		return (EINVAL);
	/* A prison not yet alive is the one this jail_set creates. */
	if (pr->pr_state == PRISON_STATE_INVALID)
		return (0);
	dj = dqres_jail_get(pr);
	cur = dj != NULL && (dj->dj_flags & DJ_SUPERVISED) != 0;
	return ((v != 0) == cur ? 0 : EINVAL);
}

/*
 * PR_METHOD_CREATE (kern_jail.c, allprison_lock exclusive, the new prison
 * unlocked and not yet alive).  Beneath a supervised or a bound jail the
 * new jail is supervised (JS-D6; an explicit 0 is EPERM).  Beneath a bound jail it gets the
 * parent's binding and set-id rule (JS-D11), not its served root; refused
 * (EPERM) beneath a dead binding, a new acquisition after the controller
 * died (JS-D12), and beneath a binding with a served root.
 */
static int
dqres_jail_create(void *obj, void *data)
{
	struct prison *pr = obj;
	struct vfsoptlist *opts = data;
	struct dqres_jail *dj, *pdj;
	int error, v;
	bool given, supervised;

	sx_assert(&allprison_lock, SA_XLOCKED);
	error = vfs_copyopt(opts, "dq.supervised", &v, sizeof(v));
	given = error == 0;
	if (error != 0 && error != ENOENT)
		return (error);
	error = 0;
	pdj = dqres_jail_get(pr->pr_parent);
	supervised = given && v != 0;
	/* Beneath a supervised or a bound jail: supervised (JS-D6). */
	if (pdj != NULL &&
	    ((pdj->dj_flags & DJ_SUPERVISED) != 0 || pdj->dj_binding != NULL)) {
		if (given && v == 0)
			error = EPERM;
		supervised = true;
	}
	if (error == 0 && pdj != NULL && pdj->dj_binding != NULL &&
	    (dqres_jail_dead(pdj) || ((pdj->dj_flags & DJ_ROOT) != 0 &&
	    pdj->dj_root != NULL)))
		error = EPERM;
	if (error != 0) {
		if (pdj != NULL && pdj->dj_binding != NULL)
			counter_u64_add(dqres_jailc_child_refused, 1);
		SDT_PROBE3(dqres, , , jail__child, pr->pr_parent->pr_id,
		    pr->pr_id, error);
		return (error);
	}
	if (!supervised && (pdj == NULL || pdj->dj_binding == NULL))
		return (0);
	dj = malloc(sizeof(*dj), M_DQJAIL, M_WAITOK | M_ZERO);
	dqres_jail_serial(dj);
	if (supervised)
		dj->dj_flags |= DJ_SUPERVISED;
	if (pdj != NULL && pdj->dj_binding != NULL) {
		dqres_ops->dro_hold(pdj->dj_binding);
		dj->dj_binding = pdj->dj_binding;
		dj->dj_flags |= pdj->dj_flags & DJ_SETID;
		dqres_jail_snapshot(dj, pr, pdj->dj_viewpr);
	}
	dqres_jail_set(pr, dj);
	if (dj->dj_binding == NULL)
		return (0);
	/*
	 * CHILD, before the jail is alive, so before any event from it.  It
	 * counts against the queue depth: a full queue fails the creation
	 * (EAGAIN), so a process inside cannot grow the queue by making
	 * jails.  Not announced, the failed jail gets no GONE at its
	 * PR_METHOD_REMOVE; the record set above goes with the prison.
	 */
	error = dqres_jail_post_child(dj, pr, DQRES_JREC_DEPTH);
	if (error == 0)
		dj->dj_flags |= DJ_ANNOUNCED;
	else
		counter_u64_add(dqres_jailc_child_refused, 1);
	SDT_PROBE3(dqres, , , jail__child, pr->pr_parent->pr_id, pr->pr_id,
	    error);
	return (error);
}

static int
dqres_jail_get_params(void *obj, void *data)
{
	struct prison *pr = obj;
	struct vfsoptlist *opts = data;
	struct dqres_jail *dj;
	int error, state, supervised;

	dj = dqres_jail_get(pr);
	supervised = dj != NULL && (dj->dj_flags & DJ_SUPERVISED) != 0;
	state = dqres_jail_state(dj);
	error = vfs_setopt(opts, "dq.supervised", &supervised,
	    sizeof(supervised));
	if (error != 0 && error != ENOENT)
		return (error);
	error = vfs_setopt(opts, "dq.state", &state, sizeof(state));
	return (error == ENOENT ? 0 : error);
}

/*
 * PR_METHOD_REMOVE (allprison_lock exclusive, the prison unlocked): the
 * jail began dying: GONE to its binding, for a jail its controller was
 * told of.  Nothing is released here (3.11).
 */
static int
dqres_jail_remove(void *obj, void *data __unused)
{
	struct prison *pr = obj;
	struct dqres_jail *dj;

	sx_assert(&allprison_lock, SA_XLOCKED);
	dj = dqres_jail_get(pr);
	if (dj == NULL)
		return (0);
	if (dj->dj_binding != NULL &&
	    (dj->dj_flags & (DJ_ANNOUNCED | DJ_GONE)) == DJ_ANNOUNCED)
		dqres_jail_post_gone(dj);
	dj->dj_flags |= DJ_GONE;
	return (0);
}

/*
 * A user reference of pr was released (prison_uref_released, through
 * dqres_jail_uref_dropped() while a bind waits): wake the binds waiting on
 * pr or an ancestor of it.  May run under process locks (exit1): takes
 * only dqres_jailwait_mtx.  pr is held by the releaser (its credential or
 * prison_deref's hold) and holds its ancestors, so the walk up pr_parent
 * is safe without allprison_lock.  The caller's load of dqres_jailwaiters
 * follows prison_uref_released's seq_cst fence, which pairs with the
 * waiter's fence after its increment (12.3).
 */
void
dqres_jail_uref_drop(struct prison *pr)
{
	struct dqres_jailwait *jw;
	struct prison *a;

	counter_u64_add(dqres_jailc_wait_releases, 1);
	mtx_lock(&dqres_jailwait_mtx);
	TAILQ_FOREACH(jw, &dqres_jailwaits, jw_link) {
		for (a = pr; a != NULL; a = a->pr_parent) {
			if (a == jw->jw_pr) {
				jw->jw_gen++;
				cv_signal(&jw->jw_cv);
				counter_u64_add(dqres_jailc_wait_wakeups, 1);
				break;
			}
		}
	}
	mtx_unlock(&dqres_jailwait_mtx);
}

static void
dqres_jail_init(void *arg __unused)
{
	osd_method_t methods[PR_MAXMETHOD] = {
		[PR_METHOD_CHECK] = dqres_jail_check,
		[PR_METHOD_CREATE] = dqres_jail_create,
		[PR_METHOD_GET] = dqres_jail_get_params,
		[PR_METHOD_REMOVE] = dqres_jail_remove,
	};

	mtx_init(&dqres_jail_rel_mtx, "dqres jail release", NULL, MTX_DEF);
	TASK_INIT(&dqres_jail_rel_task, 0, dqres_jail_release_task, NULL);
	mtx_init(&dqres_jailwait_mtx, "dqres jail wait", NULL, MTX_DEF);
	dqres_jail_slot = osd_jail_register(dqres_jail_destructor, methods);
}
SYSINIT(dqres_jail, SI_SUB_DRIVERS, SI_ORDER_ANY, dqres_jail_init, NULL);

/*
 * The bind's tests B6-B10 of the jail pr and its subtree, allprison_lock
 * exclusive.  Returns 0 or an errno; *busyp tells B9 (a process or an
 * entry in flight somewhere in the subtree, EBUSY), which a waiting bind
 * sleeps on, from the other EBUSY.
 */

/* JS-D5: d and nothing in it, persist and child jails aside. */
static bool
dqres_jail_empty(struct prison *d)
{
	struct prison *c;
	u_int expect;
	bool empty;

	mtx_lock(&d->pr_mtx);
	expect = (d->pr_flags & PR_PERSIST) != 0 ? 1 : 0;
	LIST_FOREACH(c, &d->pr_children, pr_sibling)
		expect++;
	empty = refcount_load(&d->pr_uref) == expect;
	mtx_unlock(&d->pr_mtx);
	/*
	 * JT-B9: no process can be linked to d meanwhile (a fork needs one
	 * inside, an entry holds a user reference the test counted, and exit
	 * unlinks before it releases), so the list is stable unlocked.
	 */
	KASSERT(!empty || LIST_EMPTY(&d->pr_proclist),
	    ("dqres: jail %d empty by its user references, with processes",
	    d->pr_id));
	return (empty);
}

static int
dqres_jail_bind_test(struct thread *td, struct prison *pr, bool served,
    bool *busyp)
{
	struct dqres_jail *dj;
	struct prison *a, *d;
	int descend;

	sx_assert(&allprison_lock, SA_XLOCKED);
	*busyp = false;
	/* B6 */
	if (!prison_isalive(pr))
		return (ENOENT);
	/* B7: never the caller's own jail, an ancestor or a sibling. */
	if (!prison_ischild(td->td_ucred->cr_prison, pr))
		return (EPERM);
	/*
	 * B8: a binding, live or dead, on an ancestor (a take-over starts at
	 * the orphaned root, review 1 Low 1); a live one on the jail or an
	 * alive descendant.
	 */
	for (a = pr->pr_parent; a != NULL; a = a->pr_parent) {
		dj = dqres_jail_get(a);
		if (dj != NULL && dj->dj_binding != NULL)
			return (EBUSY);
	}
	dj = dqres_jail_get(pr);
	if (dj != NULL && dj->dj_binding != NULL && !dqres_jail_dead(dj))
		return (EBUSY);
	FOREACH_PRISON_DESCENDANT(pr, d, descend) {
		if (!prison_isalive(d))
			continue;
		dj = dqres_jail_get(d);
		if (dj != NULL && (dj->dj_flags & DJ_GONE) == 0 &&
		    dj->dj_binding != NULL && !dqres_jail_dead(dj))
			return (EBUSY);
	}
	/* B9, dying descendants included (review 2 N11). */
	*busyp = true;
	if (!dqres_jail_empty(pr))
		return (EBUSY);
	FOREACH_PRISON_DESCENDANT(pr, d, descend) {
		if (!dqres_jail_empty(d))
			return (EBUSY);
	}
	*busyp = false;
	/* B10 */
	if (served && !LIST_EMPTY(&pr->pr_children))
		return (EBUSY);
	return (0);
}

/* Will the bind install into d (alive, not gone)? */
static bool
dqres_jail_bind_target(struct prison *d)
{
	struct dqres_jail *dj;

	if (!prison_isalive(d))
		return (false);
	dj = dqres_jail_get(d);
	return (dj == NULL || (dj->dj_flags & DJ_GONE) == 0);
}

/*
 * Bind d (allprison_lock exclusive): its record, from *spare when it has
 * none, gets b and the flags, and the snapshot of d as viewpr (the
 * binder's jail) sees it; a replaced dead binding and root are moved into
 * a carrier from *spare onto rel, released after unlocking.  Returns the
 * record.
 */
static struct dqres_jail *
dqres_jail_bind_one(struct prison *d, struct dqres_binding *b, u_int flags,
    struct file **rootfpp, struct prison *viewpr, struct dqres_jail_list *spare,
    struct dqres_jail_list *rel)
{
	struct dqres_jail *c, *dj;

	dj = dqres_jail_get(d);
	if (dj == NULL) {
		dj = STAILQ_FIRST(spare);
		STAILQ_REMOVE_HEAD(spare, dj_rel);
		dqres_jail_set(d, dj);
	} else if (dj->dj_binding != NULL || dj->dj_root != NULL) {
		c = STAILQ_FIRST(spare);
		STAILQ_REMOVE_HEAD(spare, dj_rel);
		c->dj_binding = dj->dj_binding;
		c->dj_root = dj->dj_root;
		dj->dj_binding = NULL;
		dj->dj_root = NULL;
		STAILQ_INSERT_TAIL(rel, c, dj_rel);
	}
	dqres_ops->dro_hold(b);
	dj->dj_binding = b;
	/* No CHILD of this binding announced it: the bind did. */
	dj->dj_flags = (dj->dj_flags & ~(DJ_ROOT | DJ_SETID | DJ_ANNOUNCED)) |
	    flags;
	if (rootfpp != NULL) {
		dj->dj_root = *rootfpp;
		*rootfpp = NULL;
	}
	dqres_jail_snapshot(dj, d, viewpr);
	return (dj);
}

/*
 * DQ_IOC_JAIL_BIND (JS-D4, JS-D5, JS-D14; 3.13 B2, B4-B11).  dev/dq ran
 * B1 and B3; *rootfpp (held, or NULL) is consumed on success.
 */
int
dqres_jail_bind(struct thread *td, struct dqres_binding *b,
    struct file **rootfpp, uint32_t flags, int jailfd, int *jidp,
    uint64_t *serialp)
{
	struct dqres_jailwait jw;
	struct dqres_jail_list rel, spare;
	struct dqres_jail *dj;
	struct prison *d, *pr;
	struct ucred *jdcred;
	u_int djflags, gen, need;
	int descend, error;
	bool busy, waiting;

	*jidp = 0;
	*serialp = 0;
	/* B4, B5: the descriptor carries the jail's authority. */
	error = jaildesc_find(td, jailfd, &cap_jail_set_rights, &pr, &jdcred);
	if (error != 0)
		return (error);
	error = priv_check_cred(jdcred, PRIV_JAIL_SET);
	crfree(jdcred);
	if (error != 0) {
		prison_free(pr);
		return (error);
	}
	STAILQ_INIT(&rel);
	STAILQ_INIT(&spare);
	djflags = DJ_ROOT | ((flags & DQ_JAIL_F_SETID) != 0 ? DJ_SETID : 0);
	waiting = (flags & DQ_JAIL_F_WAIT) != 0;
	gen = 0;
	if (waiting) {
		/*
		 * Registered before the count goes up, so a release that sees
		 * the count finds the entry.  Store -> load against
		 * prison_uref_released (12.3, D2).
		 */
		jw.jw_pr = pr;
		jw.jw_gen = 0;
		cv_init(&jw.jw_cv, "dqjwait");
		mtx_lock(&dqres_jailwait_mtx);
		TAILQ_INSERT_TAIL(&dqres_jailwaits, &jw, jw_link);
		mtx_unlock(&dqres_jailwait_mtx);
		atomic_add_int(&dqres_jailwaiters, 1);
		atomic_thread_fence_seq_cst();
	}
	for (;;) {
		if (waiting) {
			mtx_lock(&dqres_jailwait_mtx);
			gen = jw.jw_gen;
			mtx_unlock(&dqres_jailwait_mtx);
		}
		sx_xlock(&allprison_lock);
		error = dqres_jail_bind_test(td, pr, *rootfpp != NULL, &busy);
		/* B11, last. */
		if (error == 0 && dqres_ops->dro_binding_dead(b))
			error = ENXIO;
		if (error == 0) {
			/* The records and carriers the install needs. */
			need = 0;
			if (dqres_jail_bind_target(pr))
				need++;
			FOREACH_PRISON_DESCENDANT(pr, d, descend) {
				if (dqres_jail_bind_target(d))
					need++;
			}
			while (need-- > 0) {
				dj = malloc(sizeof(*dj), M_DQJAIL,
				    M_WAITOK | M_ZERO);
				STAILQ_INSERT_TAIL(&spare, dj, dj_rel);
			}
			/*
			 * The exclusive lock kept the subtree and its emptiness
			 * fixed across the allocations (M_WAITOK, allprison_lock
			 * alone held, as jail creation allocates).
			 */
			dj = dqres_jail_bind_one(pr, b, djflags, rootfpp,
			    td->td_ucred->cr_prison, &spare, &rel);
			/* The bound jail is announced by djb_serial. */
			dj->dj_flags |= DJ_ANNOUNCED;
			*serialp = dj->dj_serial;
			/*
			 * Each jail already beneath it is announced by a CHILD,
			 * parents first (the walk is pre-order), before the
			 * bind returns: over the depth, the binder chose them.
			 */
			FOREACH_PRISON_DESCENDANT(pr, d, descend) {
				if (!dqres_jail_bind_target(d))
					continue;
				dj = dqres_jail_bind_one(d, b, djflags & DJ_SETID,
				    NULL, td->td_ucred->cr_prison, &spare, &rel);
				(void)dqres_jail_post_child(dj, d,
				    DQRES_JREC_FORCE);
				dj->dj_flags |= DJ_ANNOUNCED;
			}
			*jidp = pr->pr_id;
		}
		sx_xunlock(&allprison_lock);
		if (!busy || !waiting)
			break;
		/*
		 * Sleep for the next user-reference release in this subtree,
		 * then re-test.
		 */
		mtx_lock(&dqres_jailwait_mtx);
		error = 0;
		while (gen == jw.jw_gen && error == 0)
			error = cv_wait_sig(&jw.jw_cv, &dqres_jailwait_mtx);
		mtx_unlock(&dqres_jailwait_mtx);
		if (error != 0)
			break;
	}
	if (waiting) {
		mtx_lock(&dqres_jailwait_mtx);
		TAILQ_REMOVE(&dqres_jailwaits, &jw, jw_link);
		mtx_unlock(&dqres_jailwait_mtx);
		atomic_subtract_rel_int(&dqres_jailwaiters, 1);
		cv_destroy(&jw.jw_cv);
	}
	prison_free(pr);
	/* Unused spares (records that existed) and replaced references. */
	while ((dj = STAILQ_FIRST(&spare)) != NULL) {
		STAILQ_REMOVE_HEAD(&spare, dj_rel);
		free(dj, M_DQJAIL);
	}
	while ((dj = STAILQ_FIRST(&rel)) != NULL) {
		STAILQ_REMOVE_HEAD(&rel, dj_rel);
		dqres_jail_drop(dj);
	}
	if (error == 0)
		counter_u64_add(dqres_jailc_bound, 1);
	SDT_PROBE3(dqres, , , jail__bind, b, *jidp, error);
	return (error);
}

/*
 * A jail_socket grants network presence without attaching the process.
 * A bound jail accepts only a caller already attached to that binding;
 * unlike jail entry, this operation never attaches an outside caller.
 * allprison_lock keeps the jail record stable across this check.
 */
int
dqres_jail_socket_check(struct prison *pr, struct thread *td)
{
	struct dqres_jail *dj;
	struct dqres *dr;
	struct proc *p;
	struct pwddesc *pdp;
	bool attached, same;

	sx_assert(&allprison_lock, SX_LOCKED);
	p = td->td_proc;
	if ((p->p_flag2 & P2_DQOWNER) != 0)
		return (dqres_jail_refuse(td, pr, DQRES_JE_OWNER));
	dj = dqres_jail_get(pr);
	pdp = p->p_pd;
	PWDDESC_XLOCK(pdp);
	dr = pdp->pd_dqres;
	attached = dr != NULL;
	same = attached && dj != NULL && dj->dj_binding != NULL &&
	    dr->dr_binding == dj->dj_binding;
	PWDDESC_XUNLOCK(pdp);
	if (dj == NULL || dj->dj_binding == NULL) {
		if (attached)
			return (EPERM);
		if (dj != NULL && (dj->dj_flags & DJ_SUPERVISED) != 0)
			return (dqres_jail_refuse(td, pr, DQRES_JE_CLOSED));
		return (0);
	}
	if (dqres_jail_dead(dj))
		return (dqres_jail_refuse(td, pr, DQRES_JE_DEAD));
	if (!same)
		return (dqres_jail_refuse(td, pr, DQRES_JE_OTHER));
	if (pr != td->td_ucred->cr_prison &&
	    !prison_ischild(td->td_ucred->cr_prison, pr))
		return (dqres_jail_refuse(td, pr, DQRES_JE_MOVE));
	return (0);
}

/*
 * Jail entry, first part (JS-D7, JS-D8, 3.8), from do_jail_attach with
 * allprison_lock held and the entry's user reference taken (so the record
 * cannot change before the install).  An unbound jail: an attached
 * process is refused (I5), a supervised jail is closed (E1), anyone else
 * enters as before.  A bound jail: E2, then the early E3-E5 (the
 * authoritative ones are in dqres_jail_entry_locked); de gets the
 * binding, the served root and a preallocated record.
 */
int
dqres_jail_entry_check(struct prison *pr, struct thread *td,
    struct dqres_entry *de)
{
	struct dqres_jail_rec *jr;
	struct dqres_jail *dj, *odj;
	struct dqres *dr;
	struct proc *p;
	struct pwddesc *pdp;
	bool attached, other, move;

	bzero(de, sizeof(*de));
	de->de_prison = pr;
	p = td->td_proc;
	attached = dqres_proc_attached(p);
	dj = dqres_jail_get(pr);
	if (dj == NULL || dj->dj_binding == NULL) {
		/* I5: an attached process never enters an unbound jail. */
		if (attached)
			return (EPERM);
		if (dj != NULL && (dj->dj_flags & DJ_SUPERVISED) != 0)
			return (dqres_jail_refuse(td, pr, DQRES_JE_CLOSED));
		return (0);
	}
	if (dqres_jail_dead(dj))
		return (dqres_jail_refuse(td, pr, DQRES_JE_DEAD));
	de->de_served = (dj->dj_flags & DJ_ROOT) != 0 && dj->dj_root != NULL;
	if (attached) {
		pdp = p->p_pd;
		PWDDESC_XLOCK(pdp);
		dr = pdp->pd_dqres;
		other = dr != NULL && dr->dr_binding != dj->dj_binding;
		move = dr != NULL && (dr->dr_cwd != NULL ||
		    dr->dr_root != NULL ||
		    (dr->dr_flags & (DR_CWD_DEAD | DR_ROOT_DEAD)) != 0);
		PWDDESC_XUNLOCK(pdp);
		if (other)
			return (dqres_jail_refuse(td, pr, DQRES_JE_OTHER));
		if (move || de->de_served ||
		    !prison_ischild(td->td_ucred->cr_prison, pr))
			return (dqres_jail_refuse(td, pr, DQRES_JE_MOVE));
	} else if ((p->p_flag2 & P2_DQOWNER) != 0)
		return (dqres_jail_refuse(td, pr, DQRES_JE_OWNER));
	dqres_ops->dro_hold(dj->dj_binding);
	de->de_binding = dj->dj_binding;
	if (de->de_served) {
		if (fhold(dj->dj_root))
			de->de_root = dj->dj_root;
		else
			de->de_flags |= DR_ROOT_DEAD | DR_CWD_DEAD;
	}
	if ((dj->dj_flags & DJ_SETID) != 0)
		de->de_flags |= DR_SETID;
	if (!attached)
		de->de_prealloc = dqres_alloc(M_WAITOK);
	/*
	 * ENTER (JS3) for an entrant from outside the binding: from an
	 * unbound jail, or a jail of another binding.  Its credential still
	 * names the jail it comes from.
	 */
	odj = dqres_jail_get(td->td_ucred->cr_prison);
	if (odj == NULL || odj->dj_binding != dj->dj_binding) {
		jr = malloc(sizeof(*jr), M_TEMP, M_WAITOK);
		de->de_reclen = dqres_jail_rec_fill(jr, dj, DQ_JAIL_ENTER);
		de->de_rec = jr;
		dqres_ops->dro_hold(dj->dj_binding);
		de->de_recb = dj->dj_binding;
	}
	return (0);
}

/*
 * The authoritative entry test, in pwd_chroot_chdir's section:
 * FILEDESC_SLOCK, PROC_LOCK when de_binding, PWDDESC_XLOCK.  Sets
 * de_install for an unattached entrant of a bound jail.  E7 (an open
 * directory) is pwd_chroot_chdir's own test, after this.
 */
int
dqres_jail_entry_locked(struct thread *td, struct filedesc *fdp,
    struct pwddesc *pdp, struct dqres_entry *de)
{
	struct dqres *dr;
	struct proc *p;

	PWDDESC_ASSERT_XLOCKED(pdp);
	p = td->td_proc;
	de->de_install = false;
	dr = pdp->pd_dqres;
	if (dr != NULL) {
		/* I5: an attached process never enters an unbound jail. */
		if (de->de_binding == NULL)
			return (EPERM);
		if (dr->dr_binding != de->de_binding)
			return (dqres_jail_refuse(td, de->de_prison,
			    DQRES_JE_OTHER));
		PROC_LOCK_ASSERT(p, MA_OWNED);	/* de_binding: taken */
		/*
		 * I5j: only into a strict descendant of its current jail (its
		 * credential still names it), never with a served cwd or root
		 * of its own, never into a binding with a served root.  The
		 * record is kept as it is: no DR_SETID is gained by moving.
		 */
		if (dr->dr_cwd != NULL || dr->dr_root != NULL ||
		    (dr->dr_flags & (DR_CWD_DEAD | DR_ROOT_DEAD)) != 0 ||
		    de->de_served ||
		    !prison_ischild(p->p_ucred->cr_prison, de->de_prison))
			return (dqres_jail_refuse(td, de->de_prison,
			    DQRES_JE_MOVE));
		return (0);
	}
	if (de->de_binding == NULL)
		return (0);
	PROC_LOCK_ASSERT(p, MA_OWNED);
	/* E5: a queue owner (sticky, dq(4)) inside its own binding (I17). */
	if ((p->p_flag2 & P2_DQOWNER) != 0)
		return (dqres_jail_refuse(td, de->de_prison, DQRES_JE_OWNER));
	/* E6: a sharer outside the jail would be attached too. */
	if (pdp->pd_procs != 1 || refcount_load(&fdp->fd_refcnt) != 1)
		return (dqres_jail_refuse(td, de->de_prison,
		    DQRES_JE_SHARED));
	/*
	 * A pending follow is sticky (dq-supervision-follows-responsibility.md
	 * R-D9): into another binding EPERM; into a jail of its own binding
	 * the entrant attaches, and the install takes the follow over.
	 */
	if (p->p_dqfollow != NULL && p->p_dqfollow != de->de_binding)
		return (dqres_jail_refuse(td, de->de_prison,
		    DQRES_JE_FOLLOW));
	de->de_install = true;
	return (0);
}

/*
 * Install the record (pwd_chroot_chdir, after the pwd switch, same
 * section): ATTACH's three (kern_dqres.c dqres_attach), except that a
 * DQ_JAIL_F_SETID jail gives DR_SETID instead of P2_NO_NEW_PRIVS (12.4).
 */
void
dqres_jail_install(struct thread *td, struct pwddesc *pdp,
    struct dqres_entry *de)
{
	struct dqres *dr;
	struct proc *p;

	PWDDESC_ASSERT_XLOCKED(pdp);
	p = td->td_proc;
	PROC_LOCK_ASSERT(p, MA_OWNED);
	KASSERT(de->de_install && pdp->pd_dqres == NULL &&
	    de->de_prealloc != NULL, ("dqres: jail install of %d", p->p_pid));
	dr = de->de_prealloc;
	de->de_prealloc = NULL;
	dr->dr_binding = de->de_binding;
	de->de_binding = NULL;
	dr->dr_flags = de->de_flags;
	if (de->de_root != NULL) {
		dr->dr_root = de->de_root;
		de->de_root = NULL;
		if (fhold(dr->dr_root))
			dr->dr_cwd = dr->dr_root;
		else
			dr->dr_flags |= DR_CWD_DEAD;
	}
	pdp->pd_dqres = dr;
	/* The follow's reference goes with the entry, after unlocking (L7). */
	KASSERT(p->p_dqfollow == NULL || p->p_dqfollow == dr->dr_binding,
	    ("dqres: jail install of %d following another binding", p->p_pid));
	de->de_follow = dqres_follow_take_locked(p);
	if ((dr->dr_flags & DR_SETID) == 0)
		p->p_flag2 |= P2_NO_NEW_PRIVS;
	/* An attached process is never excluded (base exclusion rule 3). */
	cap_exclusion_clear_locked(p, CAPX_CLEAR_DQ_ATTACH);
	/* An attached process acts without its software authority (D336). */
	cap_authority_strip_locked(p);
}

/* What an entry still holds (a refused or a kept one): no lock held. */
void
dqres_jail_entry_release(struct dqres_entry *de)
{

	if (de->de_rec != NULL)
		free(de->de_rec, M_TEMP);
	if (de->de_recb != NULL)
		dqres_ops->dro_rele(de->de_recb);
	if (de->de_prealloc != NULL)
		dqres_free_unused(de->de_prealloc);
	if (de->de_root != NULL)
		fdrop(de->de_root, NULL);
	if (de->de_binding != NULL)
		dqres_ops->dro_rele(de->de_binding);
	dqres_follow_release(de->de_follow);
	bzero(de, sizeof(*de));
}

/*
 * The entry succeeded (do_jail_attach, no lock held): post ENTER, with the
 * entrant's audit token in its new jail, before it returns to user mode
 * (so before its first RESOLVE), count an attached entrant, and release
 * what was not used.
 */
void
dqres_jail_entered(struct thread *td, struct dqres_entry *de)
{
	struct dqres_jail_rec *jr;
	struct proc *p;

	p = td->td_proc;
	if (de->de_rec != NULL) {
		jr = de->de_rec;
		jr->jr_rec.djr_pid = p->p_pid;
		PROC_LOCK(p);
		audit_token_fill_proc(p,
		    (audit_token_t *)(void *)jr->jr_rec.djr_token);
		PROC_UNLOCK(p);
		(void)dqres_ops->dro_jail_post(de->de_recb, jr, de->de_reclen,
		    DQRES_JREC_DROP);
	}

	if (de->de_install) {
		counter_u64_add(dqres_jailc_entered, 1);
		SDT_PROBE3(dqres, , , jail__enter, td->td_proc->p_pid,
		    de->de_prison->pr_id, DQRES_JE_ATTACHED);
	}
	dqres_jail_entry_release(de);
}

/*
 * I5 for set-id (12.4): an attached process's exec runs set-id images
 * without the id change, and setcred(2) is EPERM, unless it entered a
 * DQ_JAIL_F_SETID jail.
 */
bool
dqres_privchange_refused(struct proc *p)
{
	struct dqres *dr;

	PROC_LOCK_ASSERT(p, MA_OWNED);
	if (p->p_pd == NULL)
		return (false);
	dr = p->p_pd->pd_dqres;
	return (dr != NULL && (dr->dr_flags & DR_SETID) == 0);
}

/*
 * Supervision follows responsibility (dq-supervision-follows-
 * responsibility.md Part R).
 *
 * A responsibility_set(2) that names, for a process T that has not executed
 * since its fork, a responsible process R attached to binding B makes T
 * follow-pending on B: p_dqfollow holds B (dqres_follow_set, under
 * PROC_LOCK(T)).  T is not attached yet, so its launcher's own setcred(2)
 * and auth_install(2) still work; its next exec runs as attached (no
 * authority, never Core, no set-id, no MAC transition, never the exec
 * guard's) and attaches it to B at the commit, immediately before
 * exec_new_vmspace() (dqres_follow_commit), or fails before the point of
 * no return: EACCES when B's queue is closing, EPERM on the attach rules.
 * T gets the binding only: no served cwd or root, flags 0, so its real
 * directories stay and an open one does not refuse.  The controller is
 * told by DQ_OP_FOLLOW.
 *
 * Invariants.  F1: p_dqfollow is set only on a process that is not
 * attached and has not executed (responsibility_set refuses P_EXEC and
 * P_INEXEC, an attach takes it over, fork settles it).  A follow is
 * sticky: only the same binding may be named again (EBUSY), and only an
 * attach to B or the exit ends it.  Nothing on a lookup path reads it.
 *
 * References.  Every p_dqfollow holds one binding reference and counts in
 * kern.dq.follow.pending; dqres_follow_release() drops both, always with no
 * lock held (dro_rele takes the queue's mutex).  An attach installs the
 * record's own reference before it clears p_dqfollow, so a lockless reader
 * never sees a binding without a reference.
 *
 * Locks: responsibility_set takes R's PROC_LOCK -> PWDDESC_XLOCK for R's
 * binding (dqres_proc_binding_hold), then, alone, T's PROC_LOCK; the
 * commit takes FILEDESC_SLOCK and PROC_LOCK of its own process, as ATTACH
 * does.  No new order.
 */
SDT_PROBE_DEFINE3(dqres, , , follow__set, "pid_t", "pid_t", "uint64_t");
SDT_PROBE_DEFINE3(dqres, , , follow__commit, "pid_t", "uint64_t", "int");

/* Pending follows now: a gauge (atomic), not a counter. */
static u_int dqres_follow_pending;

#ifdef DEV_DQ
static SYSCTL_NODE(_kern_dq, OID_AUTO, follow, CTLFLAG_RD | CTLFLAG_MPSAFE, 0,
    "DescriptorQueue supervision follows responsibility");
#define	DQRES_FOLLOW_COUNTER(name, descr)				\
	static COUNTER_U64_DEFINE_EARLY(dqres_followc_##name);		\
	SYSCTL_COUNTER_U64(_kern_dq_follow, OID_AUTO, name, CTLFLAG_RD,	\
	    &dqres_followc_##name, descr)
SYSCTL_UINT(_kern_dq_follow, OID_AUTO, pending, CTLFLAG_RD,
    &dqres_follow_pending, 0,
    "Processes with a pending follow now");
#else
#define	DQRES_FOLLOW_COUNTER(name, descr)				\
	static COUNTER_U64_DEFINE_EARLY(dqres_followc_##name)
#endif
DQRES_FOLLOW_COUNTER(committed,
    "Pending follows attached at their exec's commit");
DQRES_FOLLOW_COUNTER(refused_dead,
    "Follow-pending execs refused: the binding's queue is closing (EACCES; "
    "at the hold point or the commit)");
DQRES_FOLLOW_COUNTER(refused_attach,
    "Follow-pending execs refused by the attach rules (EPERM, EACCES; on a "
    "queue with DQ_QF_EXECDECIDE the decision's precheck counts here too, "
    "with kern.dq.execdecide.refused_prepost)");
DQRES_FOLLOW_COUNTER(refused_owner,
    "Follow-pending execs refused: the process owns a queue (EPERM)");
DQRES_FOLLOW_COUNTER(refused_debug,
    "Self follows refused: the caller may not debug the process");
DQRES_FOLLOW_COUNTER(dropped,
    "DQ_OP_FOLLOW records dropped on a full queue");

/*
 * Does an exec of p run as attached (design 3.2 R-D4 step 2)?  Read once
 * under the lock that sets P_INEXEC, and at the exec guard's row 4.
 */
bool
dqres_exec_as_attached(struct proc *p)
{

	PROC_LOCK_ASSERT(p, MA_OWNED);
	return (dqres_cred_change_refused(p) || p->p_dqfollow != NULL);
}

struct dqres_binding *
dqres_proc_binding_hold(struct proc *p, uint32_t *flagsp)
{
	struct dqres_binding *b;
	struct pwddesc *pdp;
	struct dqres *dr;

	PROC_LOCK_ASSERT(p, MA_OWNED);
	*flagsp = 0;
	pdp = p->p_pd;
	if (dqres_ops == NULL || pdp == NULL)
		return (NULL);
	b = NULL;
	PWDDESC_XLOCK(pdp);
	dr = pdp->pd_dqres;
	if (dr != NULL) {
		b = dr->dr_binding;
		dqres_ops->dro_hold(b);
		if (dr->dr_cwd != NULL || dr->dr_root != NULL ||
		    (dr->dr_flags & (DR_CWD_DEAD | DR_ROOT_DEAD)) != 0)
			*flagsp |= DQ_FOLLOW_F_REQ_SERVED;
	}
	PWDDESC_XUNLOCK(pdp);
	return (b);
}

void
dqres_binding_rele(struct dqres_binding *b)
{

	if (b != NULL)
		dqres_ops->dro_rele(b);
}

void
dqres_follow_release(struct dqres_binding *b)
{

	if (__predict_true(b == NULL))
		return;
	atomic_subtract_int(&dqres_follow_pending, 1);
	dqres_ops->dro_rele(b);
}

/*
 * responsibility_set(2)'s part (design 3.3, R-D6 steps 4 and 5, R-D9).  An
 * attached target keeps its binding, whatever it is attributed to.  A
 * self attribution that would create a follow also needs what ATTACH
 * needs of its caller: p_candebug() under TDP2_DQ_ATTACH, then the attach
 * exclusion rule (M1, L2), so a supervised program cannot put a process it
 * could only signal under its supervisor.  A third party's role is checked
 * by the caller; the commit bounds it by the queue's credential.
 */
int
dqres_follow_set(struct thread *td, struct proc *p, struct dqres_binding *b,
    uint32_t bflags, bool self, const struct audit_token *setter)
{
	struct dqres_binding *cur;
	int error, save;

	PROC_LOCK_ASSERT(p, MA_OWNED);
	if (dqres_cred_change_refused(p))
		return (0);
	cur = p->p_dqfollow;
	if (b != NULL && cur == NULL && self) {
		save = curthread_pflags2_set(TDP2_DQ_ATTACH);
		error = p_candebug(td, p);
		curthread_pflags2_restore(save);
		if (error == 0)
			error = cap_exclusion_attach_check(td, p);
		if (error != 0) {
			counter_u64_add(dqres_followc_refused_debug, 1);
			return (error);
		}
	}
	/* Sticky (Q4): a follow is never dropped or moved. */
	if (cur != NULL && cur != b)
		return (EBUSY);
	if (b == NULL)
		return (0);
	/*
	 * Only the set that creates the follow records its setter and
	 * flags: a later set on the same binding changes nothing for
	 * supervision and was not checked against the target (the self
	 * debug check is a creation's), so it does not rename the setter
	 * that FOLLOW reports.
	 */
	if (cur == NULL) {
		dqres_ops->dro_hold(b);
		atomic_add_int(&dqres_follow_pending, 1);
		p->p_dqfollow_setter = *setter;
		p->p_dqfollow_flags = bflags & DQ_FOLLOW_F_REQ_SERVED;
		atomic_store_rel_ptr((volatile uintptr_t *)&p->p_dqfollow,
		    (uintptr_t)b);
	}
	SDT_PROBE3(dqres, , , follow__set, p->p_pid, td->td_proc->p_pid,
	    dqres_ops->dro_binding_gid(b));
	return (0);
}

/*
 * Checks 1-4 of the commit (design 3.2 R-D4 step 3, 6.3).  td's process is
 * in exec and single-threaded, so nothing a check reads of it changes
 * before the commit but the queue's state, which the commit tests again
 * (RR7).  The open-directory rule is not one of them: with flags 0 and no
 * root it always passes.
 */
int
dqres_follow_precheck(struct thread *td, struct dqres_binding *b)
{
	struct fdescenttbl *fdt;
	struct filedesc *fdp;
	struct file *qfp;
	struct proc *p;
	int error, i;

	p = td->td_proc;
	/* 1: the queue closing, read lock-free, as the guard's commit does. */
	if (dqres_ops->dro_binding_dead(b)) {
		counter_u64_add(dqres_followc_refused_dead, 1);
		return (EACCES);
	}
	/* 2: a queue owner is never attached (I17); its own, sticky flag. */
	if ((p->p_flag2 & P2_DQOWNER) != 0) {
		counter_u64_add(dqres_followc_refused_owner, 1);
		return (EPERM);
	}
	/*
	 * 3: a jailed controller, one whose owner entered a jail after it
	 * opened the queue on the host, is refused (Q9, v1;
	 * dro_binding_jailed): the queue's credential is the opener's, never
	 * a jailed one, so p_canlaunchattach() alone cannot tell.  A chrooted
	 * owner is not refused.  Then who may debug the process may
	 * supervise it, against the queue's credential (the guard's ATTACH
	 * test).  Unlike p_candebug(), that test does not apply P2_NOTRACE:
	 * it protects against a debugger, and the launcher that set it chose
	 * the follow (L1).  Then a record already present, which the attach
	 * would refuse.
	 */
	error = dqres_ops->dro_binding_jailed(b) ? EPERM : 0;
	PROC_LOCK(p);
	if (error == 0 &&
	    p_canlaunchattach(dqres_ops->dro_binding_cred(b), p) != 0)
		error = EPERM;
	if (error == 0 && dqres_cred_change_refused(p))
		error = EACCES;
	PROC_UNLOCK(p);
	/* 4: the queue's own file in the table (the attach's EBUSY). */
	if (error == 0) {
		qfp = dqres_ops->dro_binding_file(b);
		fdp = p->p_fd;
		FILEDESC_SLOCK(fdp);
		fdt = fdp->fd_files;
		for (i = 0; i < fdt->fdt_nfiles; i++) {
			if (fdt->fdt_ofiles[i].fde_file == qfp) {
				error = EACCES;
				break;
			}
		}
		FILEDESC_SUNLOCK(fdp);
	}
	if (error == 0)
		return (0);
	/*
	 * One state, one errno: a queue that began to close since check 1 is
	 * refused as check 1 refuses it (EACCES, refused_dead).
	 */
	if (dqres_ops->dro_binding_dead(b)) {
		counter_u64_add(dqres_followc_refused_dead, 1);
		return (EACCES);
	}
	counter_u64_add(dqres_followc_refused_attach, 1);
	return (error);
}

/*
 * The binding p follows, pending its exec's commit, unheld (Part X's seam
 * with FK1), for p's own thread.  In exec (P_INEXEC) it is stable:
 * responsibility_set(2) and ATTACH refuse a process in exec, so p_dqfollow
 * neither appears nor moves; a jail entry refuses a follow-pending process
 * (DQRES_JE_FOLLOW); and p_dqfollow's own reference keeps the binding until
 * the commit or exit releases it.  Admission (dq_xd_admit_wants) reads it
 * before P_INEXEC, as a hint (a set may still land before the exec
 * starts): the binding is valid there too, since only p's commit, its
 * fork settle and its exit clear a follow, and exit single-threads p
 * first.
 */
struct dqres_binding *
dqres_follow_binding(struct proc *p)
{

	KASSERT(p == curproc, ("dqres_follow_binding: process %d is not "
	    "curproc", p->p_pid));
	return (atomic_load_ptr(&p->p_dqfollow));
}

/*
 * 6.4 (Q11b), X-D5: an exec on a dead binding.  An attached process whose
 * supervisor is gone gets EIO, as its path exec's lookup does; a launched
 * process (pending its follow commit) EACCES, as its commit would, counted
 * as the commit counts it (refused_dead: one state, one counter); both
 * whatever DQ_QF_EXECDECIDE says.  The caller is in its exec, so its
 * record and its follow do not change.
 */
int
dqres_exec_dead(struct thread *td)
{
	struct dqres_binding *b;
	struct dqres *dr;

	if (dqres_ops == NULL)
		return (0);
	dr = atomic_load_ptr(&td->td_proc->p_pd->pd_dqres);
	if (dr != NULL)
		return (dr->dr_binding != NULL &&
		    dqres_ops->dro_binding_dead(dr->dr_binding) ? EIO : 0);
	b = dqres_follow_binding(td->td_proc);
	if (b == NULL || !dqres_ops->dro_binding_dead(b))
		return (0);
	counter_u64_add(dqres_followc_refused_dead, 1);
	return (EACCES);
}

/*
 * The commit (design 3.2 R-D4 step 3), from the ELF activator right after
 * exec_hold_commit(), immediately before exec_new_vmspace().  The checks,
 * then the attach to B with no served directories and flags 0
 * (dqres_exec_attach through the binding's queue), whose errors map as the
 * guard's commit maps them: EPERM kept, anything else EACCES.  On a
 * refusal the process is unchanged and the follow stays pending (T3).  On
 * success the follow is taken over by the record and DQ_OP_FOLLOW posted.
 * A queue that closes after the closing test leaves the process attached
 * to a dead queue (its lookups EIO) or refuses: never unattached (RR7).
 */
int
dqres_follow_commit(struct image_params *imgp)
{
	struct dq_follow_record *rec;
	struct dqres_binding *b, *taken;
	struct thread *td;
	struct ucred *cred;
	struct proc *p;
	uint64_t gid __sdt_used;
	int error;

	p = imgp->proc;
	b = atomic_load_ptr(&p->p_dqfollow);
	if (__predict_true(b == NULL))
		return (0);
	td = curthread;
	KASSERT(td->td_proc == p && (p->p_flag & P_INEXEC) != 0,
	    ("dqres_follow_commit: process %d is not in its own exec",
	    p->p_pid));
	gid = dqres_ops->dro_binding_gid(b);
	error = dqres_follow_precheck(td, b);
#if defined(DEV_DQ) && defined(DQ_FAULT_INJECTION)
	/* debug.dq.follow_park point 3: after the closing test (RR7, F-23). */
	if (error == 0)
		dq_faultinj_follow_park(3);
#endif
	if (error == 0) {
		error = dqres_ops->dro_follow_attach(b, td);
		if (error != 0) {
			if (error != EPERM)
				error = EACCES;
			/*
			 * RR7: a queue that began to close after the checks
			 * (park 3) is refused as check 1 refuses it (EACCES,
			 * refused_dead), the precheck's one-state rule.
			 */
			if (dqres_ops->dro_binding_dead(b)) {
				error = EACCES;
				counter_u64_add(dqres_followc_refused_dead, 1);
			} else
				counter_u64_add(dqres_followc_refused_attach,
				    1);
		}
	}
	if (error != 0) {
		SDT_PROBE3(dqres, , , follow__commit, p->p_pid, gid, error);
		return (error);
	}

	rec = malloc(sizeof(*rec), M_TEMP, M_WAITOK | M_ZERO);
	PROC_LOCK(p);
	rec->dfr_version = DQ_FOLLOW_VERSION;
	rec->dfr_flags = p->p_dqfollow_flags;
	rec->dfr_pid = p->p_pid;
	rec->dfr_ppid = p->p_pptr != NULL ? p->p_pptr->p_pid : 0;
	/* The old execgen: this exec has not changed it yet. */
	audit_token_fill_proc(p, (audit_token_t *)(void *)rec->dfr_token);
	audit_token_responsible(p,
	    (audit_token_t *)(void *)rec->dfr_responsible);
	memcpy(rec->dfr_setter, &p->p_dqfollow_setter,
	    sizeof(rec->dfr_setter));
	rec->dfr_setter_pid = audit_token_to_pid(&p->p_dqfollow_setter);
	cred = p->p_ucred;
	rec->dfr_ruid = cred->cr_ruid;
	rec->dfr_euid = cred->cr_uid;
	rec->dfr_svuid = cred->cr_svuid;
	rec->dfr_rgid = cred->cr_rgid;
	rec->dfr_egid = cred->cr_gid;
	rec->dfr_svgid = cred->cr_svgid;
	rec->dfr_jid = cred->cr_prison->pr_id;
	/* The record installed holds its own reference (L7). */
	taken = dqres_follow_take_locked(p);
	PROC_UNLOCK(p);
	KASSERT(taken == b, ("dqres_follow_commit: process %d's follow changed "
	    "in exec", p->p_pid));
	counter_u64_add(dqres_followc_committed, 1);
	if (dqres_ops->dro_follow_post(b, td, rec, imgp->vp, imgp->attr) != 0)
		counter_u64_add(dqres_followc_dropped, 1);
	free(rec, M_TEMP);
	SDT_PROBE3(dqres, , , follow__commit, p->p_pid, gid, 0);
	dqres_follow_release(taken);
	return (0);
}

/*
 * Fork (L3): struct proc is type-stable, so every member is written.  The
 * child of a follow-pending process follows the same binding
 * (DQ_FOLLOW_F_INHERITED), in the section that copies its attribution, so
 * a child forked before a responsibility_set(2) has neither (RR6).
 */
void
dqres_fork_follow(struct proc *p1, struct proc *p2)
{
	struct dqres_binding *b;

	PROC_LOCK_ASSERT(p1, MA_OWNED);
	p2->p_dqexit_attached = false;
	b = p1->p_dqfollow;
	if (__predict_true(b == NULL)) {
		p2->p_dqfollow = NULL;
		memset(&p2->p_dqfollow_setter, 0,
		    sizeof(p2->p_dqfollow_setter));
		p2->p_dqfollow_flags = 0;
		return;
	}
	dqres_ops->dro_hold(b);
	atomic_add_int(&dqres_follow_pending, 1);
	p2->p_dqfollow = b;
	p2->p_dqfollow_setter = p1->p_dqfollow_setter;
	p2->p_dqfollow_flags = p1->p_dqfollow_flags | DQ_FOLLOW_F_INHERITED;
}

/*
 * After the child's pwddesc is final (dqres_fork_late): an ATTACH of the
 * parent between the copy of its follow and the copy of its record, or a
 * shared pwddesc that was attached meanwhile, left the child attached to
 * the same binding (another queue's ATTACH is refused while the follow is
 * pending).  The follow is then moot (F1).  The child cannot run yet.
 */
void
dqres_fork_follow_settle(struct proc *p2, struct pwddesc *pd)
{
	struct dqres_binding *b;

	if (__predict_true(atomic_load_ptr(&p2->p_dqfollow) == NULL) ||
	    atomic_load_ptr(&pd->pd_dqres) == NULL)
		return;
	PROC_LOCK(p2);
	b = dqres_follow_take_locked(p2);
	PROC_UNLOCK(p2);
#ifdef INVARIANTS
	/*
	 * The record is the follow's binding: another queue's ATTACH is
	 * refused while the follow is pending, and a shared pwddesc can be
	 * neither attached nor entered into a served jail.
	 */
	PWDDESC_XLOCK(pd);
	KASSERT(pd->pd_dqres != NULL && pd->pd_dqres->dr_binding == b,
	    ("dqres_fork_follow_settle: process %d is attached to another "
	    "binding than its follow's", p2->p_pid));
	PWDDESC_XUNLOCK(pd);
#endif
	dqres_follow_release(b);
}

/*
 * exit1's P_WEXIT section (L9, R-D10).  pdescfree() clears p_pd later and
 * waits for the pwddesc's lock holders, so the attached state read here is
 * the one the process exits with.
 */
struct dqres_binding *
dqres_exit_follow(struct proc *p)
{

	PROC_LOCK_ASSERT(p, MA_OWNED);
	p->p_dqexit_attached = dqres_proc_attached(p);
	return (dqres_follow_take_locked(p));
}

/* procctl(2) PROC_DQ_STATUS (design 7, Q10); PROC_LOCK(p) held. */
void
dqres_proc_dq_status(struct proc *p, uint32_t *flagsp, uint64_t *gidp)
{
	struct pwddesc *pdp;
	struct dqres *dr;

	PROC_LOCK_ASSERT(p, MA_OWNED);
	*flagsp = 0;
	*gidp = 0;
	if (dqres_ops == NULL)
		return;
	pdp = p->p_pd;
	if (pdp != NULL) {
		PWDDESC_XLOCK(pdp);
		dr = pdp->pd_dqres;
		if (dr != NULL) {
			*flagsp = PROC_DQ_ATTACHED;
			*gidp = dqres_ops->dro_binding_gid(dr->dr_binding);
		}
		PWDDESC_XUNLOCK(pdp);
	}
	/* A commit installs the record before it clears the follow. */
	if (*flagsp == 0 && p->p_dqfollow != NULL) {
		*flagsp = PROC_DQ_FOLLOW;
		*gidp = dqres_ops->dro_binding_gid(p->p_dqfollow);
	}
}

/*
 * Control routes (dq-supervision-follows-responsibility.md 4.4, R-D14,
 * slice FK3): p_cancontrol()'s dq clause.
 */
SDT_PROBE_DEFINE2(dqres, , , control__refuse, "pid_t", "pid_t");

#ifdef DEV_DQ
static SYSCTL_NODE(_kern_dq, OID_AUTO, control, CTLFLAG_RD | CTLFLAG_MPSAFE,
    0, "DescriptorQueue control routes");
static COUNTER_U64_DEFINE_EARLY(dqres_control_refused);
SYSCTL_COUNTER_U64(_kern_dq_control, OID_AUTO, refused, CTLFLAG_RD,
    &dqres_control_refused,
    "Control routes refused to an attached process (EPERM): the target is "
    "neither attached to its binding nor follow-pending on it");
#else
static COUNTER_U64_DEFINE_EARLY(dqres_control_refused);
#endif

/*
 * After p_candebug(td, p) returned 0 (so p is visible to td and base
 * exclusion passed): a process attached to a binding may control only a
 * process attached to the same binding, or one follow-pending on it.
 * EPERM otherwise.  An unattached caller and a caller acting on itself
 * pass.  So does a thread under TDP2_DQ_ATTACH: ATTACH and the self follow
 * decide by their own rule (they call p_candebug(), not p_cancontrol(),
 * and set the flag only around that call), and the skip keeps any control
 * route reached inside them on that rule.
 *
 * PROC_LOCK(p) held, as for p_candebug().  The target's p_pd is replaced
 * and its record installed under PROC_LOCK(p) (pd_replace, ATTACH, jail
 * entry), and p_dqfollow is written under it; the record is read under the
 * pwddesc mutex, PROC_LOCK -> PWDDESC_XLOCK being the order ATTACH uses.
 *
 * The caller's own record is read without a lock (FK3 review 1 L-3).  A
 * record is never removed from a pwddesc; it goes with the pwddesc.  The
 * caller's p_pd is replaced only by a thread of the caller: exec, rfork
 * (RFCFDG, or RFFDG of a shared pwddesc) and the exec's attach do it
 * single-threaded (no other thread is here), which leaves pdunshare() of
 * a pwddesc shared with another process (Linux unshare(CLONE_FS)).  The
 * old pwddesc then stays held by that other process, so it could be freed
 * under this read only if that process also exited inside the window (a
 * load and one pointer read; the binding is then only compared, never
 * dereferenced).  Taking the caller's pwddesc lock would not close that
 * window (the lock lives in the pwddesc), and a reference needs
 * PROC_LOCK(caller), which would nest under the target's.
 */
int
dqres_control_check(struct thread *td, struct proc *p)
{
	struct dqres_binding *mine;
	struct pwddesc *pdp;
	struct dqres *dr;
	bool same;

	PROC_LOCK_ASSERT(p, MA_OWNED);
	if (dqres_ops == NULL || td->td_proc == p ||
	    (td->td_pflags2 & TDP2_DQ_ATTACH) != 0)
		return (0);
	dr = atomic_load_ptr(&td->td_proc->p_pd->pd_dqres);
	if (__predict_true(dr == NULL))
		return (0);
	mine = dr->dr_binding;
	same = false;
	pdp = p->p_pd;
	if (pdp != NULL) {
		PWDDESC_XLOCK(pdp);
		dr = pdp->pd_dqres;
		same = dr != NULL && dr->dr_binding == mine;
		PWDDESC_XUNLOCK(pdp);
	}
	/* A commit installs the record before it clears the follow. */
	if (!same && p->p_dqfollow == mine)
		same = true;
	if (same)
		return (0);
	counter_u64_add(dqres_control_refused, 1);
	SDT_PROBE2(dqres, , , control__refuse, td->td_proc->p_pid, p->p_pid);
	return (EPERM);
}

/*
 * Standing rules on a rename's or link's destination (slice SR-W,
 * standing-rules-write-only-and-destinations.md rev 3.1, 2.3).
 *
 * After the destination's namei the directory the walk reached (ni_dvp,
 * locked, with a rename's target) is named under the process root and,
 * with the last component, decided by the queue's rules: symbolic links,
 * ".." and relative starts are already resolved.  Under those locks only
 * the lock-free reverse walk is safe (vn_fullpath_under_smr).  When it gives
 * up the directory is held in the intent and the caller redoes the call
 * (ERELOOKUP); dqres_dest_settle names it at the top of the redo with no
 * lock held, and the redo replays the lookups' answers from their slots
 * (the controller is asked once).  On the redo the lock-free walk runs
 * again first; the settled name decides only when it gives up again on
 * the same directory.  A directory with no name under the root (the walk
 * reached the global root: a dirfd from outside a chroot, an unlinked
 * directory, a nullfs lower vnode) matches no rule; one that cannot be
 * named at all is refused when a refusing rule names the operation (Q-W4).
 */
static bool
dqres_dest_applies(struct thread *td, struct dq_intent *di, uint32_t op,
    struct dqres **drp)
{
	struct dqres *dr;
	int i;

	if (dqres_ops == NULL || di == NULL || di->di_op != op ||
	    (di->di_flags & DQI_USER) == 0 || di->di_drs_object != 0)
		return (false);
	dr = atomic_load_ptr(&td->td_proc->p_pd->pd_dqres);
	if (dr == NULL || dr->dr_root != NULL ||
	    !dqres_ops->dro_dest_active(dr->dr_binding))
		return (false);
	/* A served start is the controller's own (dq_standing_root). */
	for (i = 0; i < DQ_INTENT_SLOTS; i++)
		if (di->di_slot[i].ds_state != DQS_UNUSED &&
		    di->di_slot[i].ds_start_kind == DQ_START_SERVED)
			return (false);
	*drp = dr;
	return (true);
}

/*
 * Give up the stored destination.  Inside dqres_dest_check the call's
 * vnode locks are held, and a vrele that drops the last reference runs
 * VOP_INACTIVE, which locks that vnode: so the reference only moves to
 * di_dest_stale (review I-M1), which dqres_dest_release drops where no
 * vnode lock is held.  Between two of those points dqres_dest_check stores
 * at most one directory, so the slot is free.
 */
static void
dqres_dest_forget(struct dq_intent *di)
{

	if (di->di_dest_vp != NULL) {
		KASSERT(di->di_dest_stale == NULL,
		    ("dq: two stale destination references"));
		di->di_dest_stale = di->di_dest_vp;
		di->di_dest_vp = NULL;
	}
	free(di->di_dest_name, M_TEMP);
	di->di_dest_name = NULL;
	di->di_dest_named = false;
	di->di_dest_unnamed = false;
}

/*
 * No vnode lock held: dqres_dest_settle and dq_intent_leave.  Vnode locks
 * are DUPOK, so WITNESS never reports a same-type pair taken by the final
 * vrele's VOP_INACTIVE; the explicit check (WARN_SLEEPOK clear, so a held
 * lockmgr vnode lock counts) catches any caller that holds one (review 2
 * L1).
 */
static void
dqres_dest_release(struct dq_intent *di)
{

	if (di->di_dest_stale != NULL) {
		WITNESS_WARN(WARN_GIANTOK | WARN_PANIC, NULL,
		    "dq: stale destination release");
		vrele(di->di_dest_stale);
		di->di_dest_stale = NULL;
	}
}

bool
dqres_dest_redo(struct thread *td)
{
	struct dq_intent *di;

	di = td->td_dqintent;
	return (di != NULL && di->di_dest_redo);
}

bool
dqres_link_relookup_inject(struct thread *td)
{
#if defined(DEV_DQ) && defined(DQ_FAULT_INJECTION)
	struct proc *p;

	if (!dq_faultinj_link_relookup(td->td_proc->p_pid))
		return (false);
	p = td->td_proc;
	PROC_LOCK(p);
	kern_psignal(p, SIGUSR1);
	PROC_UNLOCK(p);
	return (true);
#else
	return (false);
#endif
}

int
dqres_dest_check(struct thread *td, struct nameidata *ndp, uint32_t op)
{
	struct componentname *cnp;
	struct dq_intent *di;
	struct dqres *dr;
	struct pwd *pwd;
	struct vnode *dvp;
	char *buf, *dir;
	size_t buflen;
	int error;
	bool abort;

	di = td->td_dqintent;
	if (di != NULL)
		di->di_dest_redo = false;
	if (!dqres_dest_applies(td, di, op, &dr))
		return (0);
	pwd = pwd_hold(td);
	/* Native processes only, as every standing rule (dsn_native). */
	if (pwd->pwd_rdir == NULL || pwd->pwd_adir != pwd->pwd_rdir) {
		pwd_drop(pwd);
		return (0);
	}
	dvp = ndp->ni_dvp;
	cnp = &ndp->ni_cnd;
#if defined(DEV_DQ) && defined(DQ_FAULT_INJECTION)
	if (dq_faultinj_dest_name_fail()) {
		dqres_dest_forget(di);
		error = dqres_ops->dro_dest_decide(dr->dr_binding,
		    pwd->pwd_rdir, op, NULL, 0, cnp->cn_nameptr,
		    cnp->cn_namelen);
		pwd_drop(pwd);
		return (error);
	}
#endif
	buf = uma_zalloc(namei_zone, M_WAITOK);
	buflen = MAXPATHLEN;
	abort = false;
#if defined(DEV_DQ) && defined(DQ_FAULT_INJECTION)
	if (dq_faultinj_dest_smr_abort())
		abort = true;
	else
#endif
	{
		error = vn_fullpath_under_smr(dvp, pwd->pwd_rdir, buf, &dir,
		    &buflen);
		abort = error < 0;
	}
	if (!abort) {
		/* A fresh name decides; a settled one is dropped. */
		dqres_dest_forget(di);
		if (error == 0)
			error = dqres_ops->dro_dest_decide(dr->dr_binding,
			    pwd->pwd_rdir, op, dir, strlen(dir),
			    cnp->cn_nameptr, cnp->cn_namelen);
		else if (error == ENOENT)
			error = 0;	/* not under the root: no rule */
		else
			error = dqres_ops->dro_dest_decide(dr->dr_binding,
			    pwd->pwd_rdir, op, NULL, 0, cnp->cn_nameptr,
			    cnp->cn_namelen);
	} else if (di->di_dest_vp == dvp && di->di_dest_named) {
		/* Gave up again on the same directory: its settled name. */
		if (di->di_dest_name != NULL)
			error = dqres_ops->dro_dest_decide(dr->dr_binding,
			    pwd->pwd_rdir, op, di->di_dest_name,
			    strlen(di->di_dest_name), cnp->cn_nameptr,
			    cnp->cn_namelen);
		else if (di->di_dest_unnamed)
			error = dqres_ops->dro_dest_decide(dr->dr_binding,
			    pwd->pwd_rdir, op, NULL, 0, cnp->cn_nameptr,
			    cnp->cn_namelen);
		else
			error = 0;	/* not under the root */
		dqres_dest_forget(di);
	} else {
		/* Name it with no lock held: the caller redoes the call. */
		dqres_dest_forget(di);
		vref(dvp);
		di->di_dest_vp = dvp;
		di->di_dest_redo = true;
		error = ERELOOKUP;
	}
	uma_zfree(namei_zone, buf);
	pwd_drop(pwd);
	return (error);
}

void
dqres_dest_settle(struct thread *td)
{
	struct dq_intent *di;
	struct pwd *pwd;
	char *freebuf, *path;
	int error, save;

	di = td->td_dqintent;
	if (di == NULL)
		return;
	di->di_dest_redo = false;
	dqres_dest_release(di);
	if (di->di_dest_vp == NULL || di->di_dest_named)
		return;
	pwd = pwd_hold(td);
	/* The walk can look ".." up (vop_stdvptocnp): the kernel's own. */
	DQRES_NORESOLVE_ENTER(save);
	error = vn_fullpath_under(di->di_dest_vp, pwd->pwd_rdir, &path,
	    &freebuf);
	DQRES_NORESOLVE_LEAVE(save);
	pwd_drop(pwd);
	if (error == 0) {
		di->di_dest_name = strdup(path, M_TEMP);
		free(freebuf, M_TEMP);
	} else if (error != ENOENT)
		di->di_dest_unnamed = true;
	di->di_dest_named = true;
#if defined(DEV_DQ) && defined(DQ_FAULT_INJECTION)
	/* debug.dq.dest_park (review I-M1 pin): before the redo. */
	dq_faultinj_dest_park();
#endif
}
