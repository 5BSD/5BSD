/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * The exec hold (capability-broker-rules.md 4.2, 4.8.4): phase slots that
 * are read without a lock across the phase's call, the admission wait in
 * exec_alloc_args(), and the caps on execs held at once (global and per
 * real uid).  dq(4)'s exec guard is the one phase today.
 *
 * Slots.  Each slot is { ops, refs, active }.  A caller loads ops with
 * acquire, takes a reference, and loads ops again: NULL means the phase is
 * being unregistered and the reference is given back at once.  A phase
 * that keeps state for the commit or the result keeps its reference in
 * imgp (exec_hold_phases) until exec_hold_drop().  exec_hold_unregister()
 * stores NULL and sleeps until the references are gone; a release that
 * reaches zero while it waits wakes it under exec_hold_mtx, so the wakeup
 * cannot be lost.
 *
 * Cost.  exec_hold_nactive counts the active slots; with none, admission
 * is one load and the decision one load and the store of
 * IMGP_EXEC_HELD_DECIDED.
 *
 * Caps.  security.execguard.hold_max bounds the execs held at once (at
 * most half the exec-args pool, so that execs that are not held, Core's
 * included, always find a buffer), security.execguard.hold_max_uid those of
 * one real uid (ui_execholds).  Admission waits, catching signals, until
 * both are below their caps or the exec's one deadline passes; the phase
 * takes the caps when it posts (exec_hold_take) and gives them back after
 * the wait (exec_hold_release, also run by exec_hold_drop as a backstop).
 * Per-prison caps (4.8.4) are not built yet.
 */

#include "opt_execpolicy.h"

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/execpolicy.h>
#include <sys/imgact.h>
#include <sys/jail.h>
#include <sys/kernel.h>
#include <sys/lock.h>
#include <sys/mutex.h>
#include <sys/priv.h>
#include <sys/proc.h>
#include <sys/refcount.h>
#include <sys/resourcevar.h>
#include <sys/sdt.h>
#include <sys/sysctl.h>
#include <sys/ucred.h>
#include <sys/vnode.h>
#include <sys/dqres.h>

#include <vm/vm.h>
#include <vm/vm_kern.h>

SDT_PROVIDER_DEFINE(execguard);
/* Admission (pid; errno). */
SDT_PROBE_DEFINE1(execguard, , , admit__start, "pid_t");
SDT_PROBE_DEFINE2(execguard, , , admit__done, "pid_t", "int");
/* A phase was asked (pid, image fsid, fileid, gen). */
SDT_PROBE_DEFINE4(execguard, , , hold__start, "pid_t", "uint64_t",
    "uint64_t", "uint64_t");
/* The exec's hold ended (pid, the exec's errno). */
SDT_PROBE_DEFINE2(execguard, , , hold__done, "pid_t", "int");

SYSCTL_NODE(_security, OID_AUTO, execguard,
    CTLFLAG_RW | CTLFLAG_MPSAFE, 0, "Exec guard (capability-broker-rules)");
static SYSCTL_NODE(_kern, OID_AUTO, execguard,
    CTLFLAG_RW | CTLFLAG_MPSAFE, 0, "Exec guard");

struct exec_hold_slot {
	const struct exec_hold_ops *ops;
	volatile u_int	refs;
	bool		active;		/* exec_hold_mtx */
	bool		draining;	/* unregister waits for refs */
};

static struct exec_hold_slot exec_hold_slots[EXEC_HOLD_NPHASES];
static volatile u_int exec_hold_nactive;
static struct mtx exec_hold_mtx;
MTX_SYSINIT(exec_hold, &exec_hold_mtx, "exec hold", MTX_DEF);

/*
 * Admission and the caps, under execguard_admit_mtx: a release wakes the
 * admission waiters with it held, so a waiter that tested the counts under
 * it cannot miss the wakeup.
 */
static struct mtx execguard_admit_mtx;
MTX_SYSINIT(execguard_admit, &execguard_admit_mtx, "execguard admit", MTX_DEF);
static u_int execguard_admit;		/* wait channel */
static u_int execguard_holds;		/* held now, all uids */

static u_int execguard_hold_max;	/* set by execguard_caps_init */
static u_int execguard_hold_max_uid;
static int execguard_deadline_ms = 3000;

#define	EXECGUARD_DEADLINE_MIN_MS	100
#define	EXECGUARD_DEADLINE_MAX_MS	30000

/*
 * The defaults depend on exec_map_entries, which is sized at SI_SUB_KMEM
 * from the CPU count; tunables are fetched before that.  The caps are
 * settled once the exec map exists and before any process can exec.
 */
static u_int
execguard_hold_limit(void)
{

	return (MAX(exec_map_entries / 2, 1));
}

static void
execguard_caps_init(void *arg __unused)
{
	u_int limit;
	int value;

	limit = execguard_hold_limit();
	value = (int)limit;
	TUNABLE_INT_FETCH("security.execguard.hold_max", &value);
	execguard_hold_max = value >= 1 && (u_int)value <= limit ?
	    (u_int)value : limit;
	value = (int)MAX(2, execguard_hold_max / 4);
	TUNABLE_INT_FETCH("security.execguard.hold_max_uid", &value);
	execguard_hold_max_uid = value >= 1 &&
	    (u_int)value <= execguard_hold_max ? (u_int)value :
	    MIN(MAX(2, execguard_hold_max / 4), execguard_hold_max);
	value = execguard_deadline_ms;
	TUNABLE_INT_FETCH("kern.execguard.deadline_ms", &value);
	if (value >= EXECGUARD_DEADLINE_MIN_MS &&
	    value <= EXECGUARD_DEADLINE_MAX_MS)
		execguard_deadline_ms = value;
}
SYSINIT(execguard_caps, SI_SUB_EXEC, SI_ORDER_FIRST, execguard_caps_init,
    NULL);

static int
execguard_sysctl_hold_max(SYSCTL_HANDLER_ARGS)
{
	u_int value;
	int error;

	value = execguard_hold_max;
	error = sysctl_handle_int(oidp, &value, 0, req);
	if (error != 0 || req->newptr == NULL)
		return (error);
	if (value < 1 || value > execguard_hold_limit())
		return (EINVAL);
	mtx_lock(&execguard_admit_mtx);
	execguard_hold_max = value;
	if (execguard_hold_max_uid > value)
		execguard_hold_max_uid = value;
	/* A raised cap admits waiters. */
	wakeup(&execguard_admit);
	mtx_unlock(&execguard_admit_mtx);
	return (0);
}
SYSCTL_PROC(_security_execguard, OID_AUTO, hold_max,
    CTLTYPE_UINT | CTLFLAG_RW | CTLFLAG_MPSAFE, NULL, 0,
    execguard_sysctl_hold_max, "IU",
    "Execs held for a decision at once, all users (at most half the "
    "exec-args pool)");

static int
execguard_sysctl_hold_max_uid(SYSCTL_HANDLER_ARGS)
{
	u_int value;
	int error;

	value = execguard_hold_max_uid;
	error = sysctl_handle_int(oidp, &value, 0, req);
	if (error != 0 || req->newptr == NULL)
		return (error);
	mtx_lock(&execguard_admit_mtx);
	if (value < 1 || value > execguard_hold_max) {
		mtx_unlock(&execguard_admit_mtx);
		return (EINVAL);
	}
	execguard_hold_max_uid = value;
	wakeup(&execguard_admit);
	mtx_unlock(&execguard_admit_mtx);
	return (0);
}
SYSCTL_PROC(_security_execguard, OID_AUTO, hold_max_uid,
    CTLTYPE_UINT | CTLFLAG_RW | CTLFLAG_MPSAFE, NULL, 0,
    execguard_sysctl_hold_max_uid, "IU",
    "Execs of one real uid held for a decision at once");

SYSCTL_UINT(_security_execguard, OID_AUTO, holds, CTLFLAG_RD,
    &execguard_holds, 0, "Execs held for a decision now");

static int
execguard_sysctl_deadline(SYSCTL_HANDLER_ARGS)
{
	int value, error;

	value = execguard_deadline_ms;
	error = sysctl_handle_int(oidp, &value, 0, req);
	if (error != 0 || req->newptr == NULL)
		return (error);
	if (value < EXECGUARD_DEADLINE_MIN_MS ||
	    value > EXECGUARD_DEADLINE_MAX_MS)
		return (EINVAL);
	atomic_store_int(&execguard_deadline_ms, value);
	return (0);
}
SYSCTL_PROC(_kern_execguard, OID_AUTO, deadline_ms,
    CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_MPSAFE, NULL, 0,
    execguard_sysctl_deadline, "I",
    "How long one exec may wait for admission and its decision together, "
    "in milliseconds (100..30000)");

#ifdef CAPABILITY_BROKER_TEST_PERMISSIVE
bool	execguard_test_enforced(void);	/* kern_execpolicy_test.c */
#endif

bool
execguard_enforced(void)
{

#ifdef CAPABILITY_BROKER_TEST_PERMISSIVE
	return (execguard_test_enforced());
#else
	return (true);
#endif
}

/*
 * The Veriexec floor: mac_veriexec, compiled in or preloaded, registers
 * its fingerprint check; without it there is nothing to enforce.
 */
static int (*execpolicy_veriexec)(struct vnode *, struct thread *);

void
execpolicy_register_veriexec(int (*verified)(struct vnode *, struct thread *))
{

	atomic_store_rel_ptr((volatile uintptr_t *)&execpolicy_veriexec,
	    (uintptr_t)verified);
}

int
execpolicy_veriexec_verified(struct vnode *vp, struct thread *td)
{
	int (*verified)(struct vnode *, struct thread *);

	verified = (int (*)(struct vnode *, struct thread *))
	    atomic_load_acq_ptr((volatile uintptr_t *)&execpolicy_veriexec);
	if (verified == NULL)
		return (0);
	if (vp == NULL)
		return (EPERM);
	return (verified(vp, td));
}

/*
 * Slots
 */

int
exec_hold_register(int phase, const struct exec_hold_ops *ops)
{
	struct exec_hold_slot *s;
	int error;

	KASSERT(phase >= 0 && phase < EXEC_HOLD_NPHASES,
	    ("exec_hold_register: phase %d", phase));
	KASSERT(ops != NULL && ops->eho_decide != NULL &&
	    ops->eho_commit != NULL && ops->eho_result != NULL &&
	    ops->eho_drop != NULL, ("exec_hold_register: incomplete ops"));
	s = &exec_hold_slots[phase];
	mtx_lock(&exec_hold_mtx);
	if (s->ops != NULL || s->draining)
		error = EBUSY;
	else {
		s->active = false;
		atomic_store_rel_ptr((volatile uintptr_t *)&s->ops,
		    (uintptr_t)ops);
		error = 0;
	}
	mtx_unlock(&exec_hold_mtx);
	return (error);
}

void
exec_hold_set_active(int phase, bool active)
{
	struct exec_hold_slot *s;

	s = &exec_hold_slots[phase];
	mtx_lock(&exec_hold_mtx);
	KASSERT(s->ops != NULL, ("exec_hold_set_active: phase %d not "
	    "registered", phase));
	if (s->active != active) {
		s->active = active;
		if (active)
			atomic_add_int(&exec_hold_nactive, 1);
		else
			atomic_subtract_int(&exec_hold_nactive, 1);
	}
	mtx_unlock(&exec_hold_mtx);
}

bool
exec_hold_active(void)
{

	return (atomic_load_int(&exec_hold_nactive) != 0);
}

/* A reference on the slot, or NULL when the phase is not consulted. */
static const struct exec_hold_ops *
exec_hold_slot_enter(struct exec_hold_slot *s)
{
	const struct exec_hold_ops *ops;

	ops = (const struct exec_hold_ops *)atomic_load_acq_ptr(
	    (volatile uintptr_t *)&s->ops);
	if (ops == NULL || !atomic_load_bool(&s->active))
		return (NULL);
	refcount_acquire(&s->refs);
	ops = (const struct exec_hold_ops *)atomic_load_acq_ptr(
	    (volatile uintptr_t *)&s->ops);
	if (ops == NULL) {
		/* Being unregistered: give the reference back. */
		if (refcount_release(&s->refs)) {
			atomic_thread_fence_seq_cst();
			if (atomic_load_bool(&s->draining)) {
				mtx_lock(&exec_hold_mtx);
				wakeup(s);
				mtx_unlock(&exec_hold_mtx);
			}
		}
		return (NULL);
	}
	return (ops);
}

static void
exec_hold_slot_leave(struct exec_hold_slot *s)
{

	if (!refcount_release(&s->refs))
		return;
	/*
	 * Against exec_hold_unregister: it sets draining, fences, then reads
	 * refs; this releases, fences, then reads draining.  One of the two
	 * sees the other.  The wakeup is under the mutex the waiter sleeps
	 * with.
	 */
	atomic_thread_fence_seq_cst();
	if (atomic_load_bool(&s->draining)) {
		mtx_lock(&exec_hold_mtx);
		wakeup(s);
		mtx_unlock(&exec_hold_mtx);
	}
}

void
exec_hold_unregister(int phase)
{
	struct exec_hold_slot *s;

	s = &exec_hold_slots[phase];
	mtx_lock(&exec_hold_mtx);
	KASSERT(s->ops != NULL, ("exec_hold_unregister: phase %d", phase));
	if (s->active) {
		s->active = false;
		atomic_subtract_int(&exec_hold_nactive, 1);
	}
	atomic_store_rel_ptr((volatile uintptr_t *)&s->ops, (uintptr_t)NULL);
	s->draining = true;
	atomic_thread_fence_seq_cst();
	while (refcount_load(&s->refs) != 0)
		msleep(s, &exec_hold_mtx, 0, "exhdrn", 0);
	s->draining = false;
	mtx_unlock(&exec_hold_mtx);
}

/*
 * Whether an active phase will not hold this exec whatever it is (the
 * guard's own helpers, decision row 5): such an exec never waits for room
 * it does not take.  Asked only when the caps are full.
 */
static bool
exec_hold_admit_exempt(struct thread *td)
{
	const struct exec_hold_ops *ops;
	struct exec_hold_slot *s;
	int phase;
	bool exempt;

	exempt = false;
	for (phase = 0; phase < EXEC_HOLD_NPHASES && !exempt; phase++) {
		s = &exec_hold_slots[phase];
		ops = exec_hold_slot_enter(s);
		if (ops == NULL)
			continue;
		exempt = ops->eho_admit_exempt != NULL &&
		    ops->eho_admit_exempt(td);
		exec_hold_slot_leave(s);
	}
	return (exempt);
}

/*
 * Admission (4.8.4): before the exec-args buffer, so a held exec never
 * waits holding one.  Returns at once when no phase is active, for PID 1,
 * a Core (excluded) process, an attached one and one a phase exempts (none
 * of them is held), and when the caps have room; otherwise waits for room
 * until the exec's deadline (EACCES), catching signals (EINTR).  The
 * deadline set here is the one the decision posts with.
 */
int
exec_hold_admit(struct thread *td, struct image_args *args)
{
	struct uidinfo *uip;
	struct proc *p;
	sbintime_t deadline;
	int error;

	args->hold_deadline = 0;
	if (__predict_true(!exec_hold_active()))
		return (0);
	p = td->td_proc;
	if (p == initproc ||
	    (atomic_load_int(&p->p_flag2) & P2_CAP_EXCLUDED) != 0 ||
	    dqres_proc_attached(p))
		return (0);
	deadline = getsbinuptime() +
	    (sbintime_t)atomic_load_int(&execguard_deadline_ms) * SBT_1MS;
	args->hold_deadline = deadline;
	uip = td->td_ucred->cr_ruidinfo;
	if (atomic_load_int(&execguard_holds) < execguard_hold_max &&
	    (u_long)atomic_load_long(&uip->ui_execholds) <
	    execguard_hold_max_uid)
		return (0);
	if (exec_hold_admit_exempt(td))
		return (0);
	SDT_PROBE1(execguard, , , admit__start, p->p_pid);
	error = 0;
	mtx_lock(&execguard_admit_mtx);
	while (execguard_holds >= execguard_hold_max ||
	    (u_long)atomic_load_long(&uip->ui_execholds) >=
	    execguard_hold_max_uid) {
		error = msleep_sbt(&execguard_admit, &execguard_admit_mtx,
		    PCATCH, "exadmit", deadline, 0, C_ABSOLUTE);
		if (error == EWOULDBLOCK) {
			error = EACCES;
			break;
		}
		if (error != 0) {
			/* execve(2) is not restarted after a wait. */
			error = EINTR;
			break;
		}
	}
	mtx_unlock(&execguard_admit_mtx);
	SDT_PROBE2(execguard, , , admit__done, p->p_pid, error);
	return (error);
}

sbintime_t
exec_hold_deadline(struct image_params *imgp)
{
	struct image_args *args;

	args = imgp->args;
	if (args->hold_deadline == 0)
		args->hold_deadline = getsbinuptime() +
		    (sbintime_t)atomic_load_int(&execguard_deadline_ms) *
		    SBT_1MS;
	return (args->hold_deadline);
}

/*
 * The caps at the post (row 13).  Admission has let the exec through, but
 * others may have taken the room since: then EACCES, the global count
 * being only a backstop here.
 */
int
exec_hold_take(struct image_params *imgp)
{
	struct uidinfo *uip;

	KASSERT(imgp->exec_hold_uip == NULL, ("exec_hold_take: taken twice"));
	uip = curthread->td_ucred->cr_ruidinfo;
	mtx_lock(&execguard_admit_mtx);
	if (execguard_holds >= execguard_hold_max ||
	    !chgexechold(uip, 1, execguard_hold_max_uid)) {
		mtx_unlock(&execguard_admit_mtx);
		return (EACCES);
	}
	execguard_holds++;
	mtx_unlock(&execguard_admit_mtx);
	uihold(uip);
	imgp->exec_hold_uip = uip;
	return (0);
}

void
exec_hold_release(struct image_params *imgp)
{
	struct uidinfo *uip;

	uip = imgp->exec_hold_uip;
	if (uip == NULL)
		return;
	imgp->exec_hold_uip = NULL;
	mtx_lock(&execguard_admit_mtx);
	KASSERT(execguard_holds > 0, ("exec_hold_release: no hold"));
	execguard_holds--;
	(void)chgexechold(uip, -1, 0);
	wakeup(&execguard_admit);
	mtx_unlock(&execguard_admit_mtx);
	uifree(uip);
}

/*
 * The decision, from the ELF activator right after it unlocked the image
 * (imgact_elf.c).  IMGP_EXEC_HELD_DECIDED is stored first in every case:
 * exec_new_vmspace() refuses an activation that did not come through here
 * while a phase is active.
 */
int
exec_hold(struct image_params *imgp, struct sysentvec *sv,
    const struct exec_elf_facts *ex)
{
	const struct exec_hold_ops *ops;
	struct exec_hold_slot *s;
	int error, phase;
	bool keep;

	imgp->imgp_flags |= IMGP_EXEC_HELD_DECIDED;
	if (__predict_true(!exec_hold_active()))
		return (0);
	error = 0;
	for (phase = 0; phase < EXEC_HOLD_NPHASES && error == 0; phase++) {
		s = &exec_hold_slots[phase];
		/* A #! pass decided already for this phase: never twice. */
		if ((imgp->exec_hold_phases & (1u << phase)) != 0)
			continue;
		ops = exec_hold_slot_enter(s);
		if (ops == NULL)
			continue;
		SDT_PROBE4(execguard, , , hold__start, imgp->proc->p_pid,
		    (uint64_t)imgp->attr->va_fsid,
		    (uint64_t)imgp->attr->va_fileid,
		    (uint64_t)imgp->attr->va_gen);
		keep = false;
		error = ops->eho_decide(curthread, imgp, sv, ex, &keep);
		if (keep)
			imgp->exec_hold_phases |= 1u << phase;
		else
			exec_hold_slot_leave(s);
	}
	return (error);
}

int
exec_hold_commit(struct image_params *imgp)
{
	struct exec_hold_slot *s;
	int error, phase;

	if (__predict_true(imgp->exec_hold_phases == 0))
		return (0);
	for (phase = 0; phase < EXEC_HOLD_NPHASES; phase++) {
		if ((imgp->exec_hold_phases & (1u << phase)) == 0)
			continue;
		s = &exec_hold_slots[phase];
		/* A kept reference keeps ops: unregister waits for it. */
		error = s->ops->eho_commit(curthread, imgp);
		if (error != 0)
			return (error);
	}
	return (0);
}

void
exec_hold_result(struct image_params *imgp, int error)
{
	struct exec_hold_slot *s;
	int phase;

	if (__predict_true(imgp->exec_hold_phases == 0))
		return;
	for (phase = 0; phase < EXEC_HOLD_NPHASES; phase++) {
		if ((imgp->exec_hold_phases & (1u << phase)) == 0)
			continue;
		s = &exec_hold_slots[phase];
		s->ops->eho_result(imgp, error);
	}
	SDT_PROBE2(execguard, , , hold__done, imgp->proc->p_pid, error);
}

void
exec_hold_drop(struct image_params *imgp)
{
	struct exec_hold_slot *s;
	int phase;

	if (__predict_true(imgp->exec_hold_phases == 0 &&
	    imgp->exec_hold_uip == NULL && imgp->broker_named_vp == NULL))
		return;
	for (phase = 0; phase < EXEC_HOLD_NPHASES; phase++) {
		if ((imgp->exec_hold_phases & (1u << phase)) == 0)
			continue;
		s = &exec_hold_slots[phase];
		s->ops->eho_drop(imgp);
		imgp->exec_hold_phases &= ~(1u << phase);
		exec_hold_slot_leave(s);
	}
	/*
	 * A phase gives the caps back after its wait; this is the backstop
	 * for one that failed between the take and the release.
	 */
	exec_hold_release(imgp);
	if (imgp->broker_named_vp != NULL) {
		vrele(imgp->broker_named_vp);
		imgp->broker_named_vp = NULL;
	}
}
