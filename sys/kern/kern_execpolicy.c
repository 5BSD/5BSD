/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * The exec hold (capability-broker-rules.md 4.2, 4.8.4): phase slots that
 * are read without a lock across the phase's call, the admission wait in
 * exec_alloc_args(), and the caps on execs held at once (global and per
 * real uid).  dq(4) has two phases: the exec guard (an unattached
 * process's exec) and the supervisor of an attached process whose queue
 * asked to decide its execs (DQ_QF_EXECDECIDE).  They decide disjoint
 * sets of execs (dq-supervision-follows-responsibility.md 5.3 F6).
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
 * Activation.  The guard's slot has one switch (exec_hold_set_active).
 * The supervisor's slot is turned on by many queues, each holding one
 * active reference while its DQ_QF_EXECDECIDE is set
 * (exec_hold_ref_active): every change of the count, and the 0<->1
 * change of the slot's active flag and of exec_hold_nactive, is one
 * section under exec_hold_mtx, so the flag is derived from the count
 * where the count changes and an exec that starts while some queue's bit
 * is set always finds the slot active (the proof is at dq_queue_flags).
 *
 * Cost.  exec_hold_nactive counts the active slots; with none, admission
 * is one load and the decision one load and the store of
 * IMGP_EXEC_HELD_DECIDED.  With some, admission asks each active phase
 * whether it wants the exec (lock-free) and reserves only when one does.
 *
 * Caps (4.8.4).  security.execguard.hold_max bounds the execs held at once
 * (at most half the exec-args pool, so that execs that are not held,
 * Core's included, always find a buffer).  Below it, buckets: a host
 * process counts against its real uid (ui_execholds,
 * security.execguard.hold_max_uid) and against prison0
 * (security.execguard.hold_max_host); a jailed one against its prison and
 * every ancestor jail (an osd_jail slot per prison), each bounded by
 * security.execguard.hold_max_prison.  The uid and jail defaults are a
 * quarter of hold_max, so that no single uid and no jail tree can reach the
 * global cap; the host's is half of it and always larger than a uid's
 * (owner decision 2026-11-29), so one host user cannot fill the host's
 * share.  A jailed process does not count against a uid: its root is not
 * the host's.
 *
 * Admission reserves.  For an exec some active phase wants (and only
 * then), exec_hold_admit() waits, catching signals, until
 * the global count and every bucket of the exec have room, and takes the
 * room at once, under execguard_admit_mtx, into the exec's image_args.  At
 * the exec's one deadline it goes on without room instead of failing, so
 * the exec's own errors (ENOENT, E2BIG, ...) come first; a held exec is
 * then refused at the take.  The room stays taken while the exec holds its
 * exec-args buffer: exec_free_args() gives it back, so a held exec counts
 * through its commit and activation too (an attached exec's served
 * interpreter lookup included), and the release wakes the waiters under
 * the same mutex, so a waiter that tested the counts cannot miss it.  The
 * take at the post (exec_hold_take()) confirms the reservation, refuses an
 * exec whose admission expired, and reserves for one admission let
 * through without room; that one already holds a buffer, so it is counted
 * against the global cap before it waits for its buckets.  The buffers on
 * the guard's account never exceed hold_max, half the pool.
 */

#include "opt_dq.h"
#include "opt_execpolicy.h"

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/counter.h>
#include <sys/execpolicy.h>
#include <sys/imgact.h>
#include <sys/jail.h>
#include <sys/kernel.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mutex.h>
#include <sys/osd.h>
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
/* Admission (pid; errno, EWOULDBLOCK when it went on without room). */
SDT_PROBE_DEFINE1(execguard, , , admit__start, "pid_t");
SDT_PROBE_DEFINE2(execguard, , , admit__done, "pid_t", "int");
/* A phase was asked (pid, image fsid, fileid, gen). */
SDT_PROBE_DEFINE4(execguard, , , hold__start, "pid_t", "uint64_t",
    "uint64_t", "uint64_t");
/* The exec's hold ended (pid, the exec's errno). */
SDT_PROBE_DEFINE2(execguard, , , hold__done, "pid_t", "int");
/*
 * Room was reserved for an exec (pid, real uid, jid): every reservation,
 * at admission (waited for or not) and at the take, as
 * security.execguard.reserved counts them.
 */
SDT_PROBE_DEFINE3(execguard, , , admit__reserve, "pid_t", "uid_t", "int");

SYSCTL_NODE(_security, OID_AUTO, execguard,
    CTLFLAG_RW | CTLFLAG_MPSAFE, 0, "Exec guard (capability-broker-rules)");

struct exec_hold_slot {
	const struct exec_hold_ops *ops;
	volatile u_int	refs;
	u_int		activerefs;	/* exec_hold_mtx: exec_hold_ref_active */
	bool		active;		/* exec_hold_mtx */
	bool		draining;	/* unregister waits for refs */
};

static struct exec_hold_slot exec_hold_slots[EXEC_HOLD_NPHASES];
static volatile u_int exec_hold_nactive;
static struct mtx exec_hold_mtx;
MTX_SYSINIT(exec_hold, &exec_hold_mtx, "exec hold", MTX_DEF);

/*
 * Admission and the caps, under execguard_admit_mtx: every count below
 * changes under it, and a release wakes the admission waiters with it
 * held.
 */
static struct mtx execguard_admit_mtx;
MTX_SYSINIT(execguard_admit, &execguard_admit_mtx, "execguard admit", MTX_DEF);
static u_int execguard_admit;		/* wait channel */
static u_int execguard_holds;		/* reserved now, all processes */

static u_int execguard_hold_max;	/* set by execguard_caps_init */
static u_int execguard_hold_max_uid;
static u_int execguard_hold_max_prison;	/* each jail tree */
static u_int execguard_hold_max_host;	/* prison0: the host's processes */
static int execguard_deadline_ms = 3000;
/* Every reservation made (execguard_reserved), for tests and monitoring. */
static COUNTER_U64_DEFINE_EARLY(execguard_reserved_count);

#define	EXECGUARD_DEADLINE_MIN_MS	100
#define	EXECGUARD_DEADLINE_MAX_MS	30000

/* A prison's bucket: prison0's here, a jail's in its osd_jail slot. */
struct execguard_bucket {
	u_int		holds;		/* execguard_admit_mtx */
};
static struct execguard_bucket execguard_prison0;
static int execguard_osd_slot;
static MALLOC_DEFINE(M_EXECGUARD, "execguard", "exec hold caps");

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

/* A bucket cap's default: a quarter of hold_max, at least 2, at most it. */
static u_int
execguard_bucket_default(u_int hold_max)
{

	return (MIN(MAX(2, hold_max / 4), hold_max));
}

/*
 * The host's bucket's default (owner decision 2026-11-29): larger than a
 * uid's, so one host user cannot fill the host's share, and at most
 * hold_max: half of it, and never less than one more than the uid
 * default.
 */
static u_int
execguard_host_default(u_int hold_max)
{

	return (MIN(MAX(hold_max / 2, execguard_bucket_default(hold_max) + 1),
	    hold_max));
}

static u_int
execguard_bucket_tunable(const char *name, u_int hold_max, u_int def)
{
	int value;

	value = (int)def;
	TUNABLE_INT_FETCH(name, &value);
	return (value >= 1 && (u_int)value <= hold_max ? (u_int)value : def);
}

static int
execguard_osd_create(void *obj, void *data __unused)
{
	struct execguard_bucket *b;
	struct prison *pr;
	void **rsv;

	pr = obj;
	b = malloc(sizeof(*b), M_EXECGUARD, M_WAITOK | M_ZERO);
	rsv = osd_reserve(execguard_osd_slot);
	mtx_lock(&pr->pr_mtx);
	osd_jail_set_reserved(pr, execguard_osd_slot, rsv, b);
	mtx_unlock(&pr->pr_mtx);
	return (0);
}

static void
execguard_osd_destroy(void *value)
{
	struct execguard_bucket *b;

	b = value;
	/* Every reservation holds its prison: none is left at its end. */
	KASSERT(b->holds == 0, ("execguard: a dying prison holds %u execs",
	    b->holds));
	free(b, M_EXECGUARD);
}

static void
execguard_caps_init(void *arg __unused)
{
	osd_method_t methods[PR_MAXMETHOD] = {
		[PR_METHOD_CREATE] = execguard_osd_create,
	};
	u_int limit;
	int value;

	limit = execguard_hold_limit();
	value = (int)limit;
	TUNABLE_INT_FETCH("security.execguard.hold_max", &value);
	execguard_hold_max = value >= 1 && (u_int)value <= limit ?
	    (u_int)value : limit;
	execguard_hold_max_uid = execguard_bucket_tunable(
	    "security.execguard.hold_max_uid", execguard_hold_max,
	    execguard_bucket_default(execguard_hold_max));
	execguard_hold_max_prison = execguard_bucket_tunable(
	    "security.execguard.hold_max_prison", execguard_hold_max,
	    execguard_bucket_default(execguard_hold_max));
	execguard_hold_max_host = execguard_bucket_tunable(
	    "security.execguard.hold_max_host", execguard_hold_max,
	    execguard_host_default(execguard_hold_max));
	value = execguard_deadline_ms;
	TUNABLE_INT_FETCH("security.execguard.deadline_ms", &value);
	if (value >= EXECGUARD_DEADLINE_MIN_MS &&
	    value <= EXECGUARD_DEADLINE_MAX_MS)
		execguard_deadline_ms = value;
	/* No jail exists yet: every jail gets its bucket at creation. */
	execguard_osd_slot = osd_jail_register(execguard_osd_destroy,
	    methods);
}
SYSINIT(execguard_caps, SI_SUB_EXEC, SI_ORDER_FIRST, execguard_caps_init,
    NULL);

static struct execguard_bucket *
execguard_bucket(struct prison *pr)
{

	if (pr == &prison0)
		return (&execguard_prison0);
	return (osd_jail_get(pr, execguard_osd_slot));
}

/*
 * Room for one more exec held by a process in pr (uip: its real uid's, for
 * a host process only), under every cap.  A jail created before the slot
 * existed has no bucket and is bounded by its ancestors' and the global
 * cap only.
 */
static bool
execguard_buckets_room_locked(struct uidinfo *uip, struct prison *pr)
{
	struct execguard_bucket *b;

	mtx_assert(&execguard_admit_mtx, MA_OWNED);
	if (uip != NULL &&
	    (u_long)uip->ui_execholds >= execguard_hold_max_uid)
		return (false);
	for (; pr != NULL; pr = pr == &prison0 ? NULL : pr->pr_parent) {
		if (pr == &prison0 && uip == NULL)
			break;
		b = execguard_bucket(pr);
		if (b != NULL && b->holds >= (pr == &prison0 ?
		    execguard_hold_max_host : execguard_hold_max_prison))
			return (false);
	}
	return (true);
}

static bool
execguard_room_locked(struct uidinfo *uip, struct prison *pr)
{

	mtx_assert(&execguard_admit_mtx, MA_OWNED);
	return (execguard_holds < execguard_hold_max &&
	    execguard_buckets_room_locked(uip, pr));
}

/* The buckets of the exec only; the global count is charged apart. */
static void
execguard_charge_buckets_locked(struct uidinfo *uip, struct prison *pr,
    int diff)
{
	struct execguard_bucket *b;

	mtx_assert(&execguard_admit_mtx, MA_OWNED);
	if (uip != NULL)
		(void)chgexechold(uip, diff, 0);
	for (; pr != NULL; pr = pr == &prison0 ? NULL : pr->pr_parent) {
		if (pr == &prison0 && uip == NULL)
			break;
		b = execguard_bucket(pr);
		if (b != NULL)
			b->holds += diff;
	}
}

static void
execguard_charge_locked(struct uidinfo *uip, struct prison *pr, int diff)
{

	mtx_assert(&execguard_admit_mtx, MA_OWNED);
	execguard_holds += diff;
	execguard_charge_buckets_locked(uip, pr, diff);
}

/*
 * Store a reservation taken under the lock into args, referenced.  The
 * calling thread's: every reservation is counted and fires
 * execguard:::admit-reserve here.
 */
static void
execguard_reserved(struct image_args *args, struct uidinfo *uip,
    struct prison *pr)
{
	struct thread *td __sdt_used;

	td = curthread;
	counter_u64_add(execguard_reserved_count, 1);
	SDT_PROBE3(execguard, , , admit__reserve, td->td_proc->p_pid,
	    td->td_ucred->cr_ruid, td->td_ucred->cr_prison->pr_id);
	if (uip != NULL)
		uihold(uip);
	prison_hold(pr);
	args->hold_uip = uip;
	args->hold_pr = pr;
}

/* Give back the room args reserved, if any, and wake the waiters. */
void
exec_hold_unreserve(struct image_args *args)
{
	struct uidinfo *uip;
	struct prison *pr;

	pr = args->hold_pr;
	if (pr == NULL)
		return;
	uip = args->hold_uip;
	args->hold_pr = NULL;
	args->hold_uip = NULL;
	mtx_lock(&execguard_admit_mtx);
	KASSERT(execguard_holds > 0, ("exec_hold_unreserve: no hold"));
	execguard_charge_locked(uip, pr, -1);
	wakeup(&execguard_admit);
	mtx_unlock(&execguard_admit_mtx);
	if (uip != NULL)
		uifree(uip);
	prison_free(pr);
}

static int
execguard_sysctl_hold_max(SYSCTL_HANDLER_ARGS)
{
	u_int value;
	int error;

	value = atomic_load_int(&execguard_hold_max);
	error = sysctl_handle_int(oidp, &value, 0, req);
	if (error != 0 || req->newptr == NULL)
		return (error);
	if (value < 1 || value > execguard_hold_limit())
		return (EINVAL);
	mtx_lock(&execguard_admit_mtx);
	execguard_hold_max = value;
	if (execguard_hold_max_uid > value)
		execguard_hold_max_uid = value;
	if (execguard_hold_max_prison > value)
		execguard_hold_max_prison = value;
	if (execguard_hold_max_host > value)
		execguard_hold_max_host = value;
	/* A raised cap admits waiters. */
	wakeup(&execguard_admit);
	mtx_unlock(&execguard_admit_mtx);
	return (0);
}
SYSCTL_PROC(_security_execguard, OID_AUTO, hold_max,
    CTLTYPE_UINT | CTLFLAG_RW | CTLFLAG_MPSAFE, NULL, 0,
    execguard_sysctl_hold_max, "IU",
    "Execs held for a decision at once, all processes (at most half the "
    "exec-args pool)");

/* hold_max_uid, _prison and _host: 1..hold_max (arg1: the cap). */
static int
execguard_sysctl_bucket_max(SYSCTL_HANDLER_ARGS)
{
	u_int *cap, value;
	int error;

	cap = arg1;
	value = atomic_load_int(cap);
	error = sysctl_handle_int(oidp, &value, 0, req);
	if (error != 0 || req->newptr == NULL)
		return (error);
	mtx_lock(&execguard_admit_mtx);
	if (value < 1 || value > execguard_hold_max) {
		mtx_unlock(&execguard_admit_mtx);
		return (EINVAL);
	}
	*cap = value;
	wakeup(&execguard_admit);
	mtx_unlock(&execguard_admit_mtx);
	return (0);
}
SYSCTL_PROC(_security_execguard, OID_AUTO, hold_max_uid,
    CTLTYPE_UINT | CTLFLAG_RW | CTLFLAG_MPSAFE, &execguard_hold_max_uid, 0,
    execguard_sysctl_bucket_max, "IU",
    "Execs of one real uid of the host held for a decision at once");
SYSCTL_PROC(_security_execguard, OID_AUTO, hold_max_prison,
    CTLTYPE_UINT | CTLFLAG_RW | CTLFLAG_MPSAFE, &execguard_hold_max_prison,
    0, execguard_sysctl_bucket_max, "IU",
    "Execs held for a decision at once in one jail and its subjails");
SYSCTL_PROC(_security_execguard, OID_AUTO, hold_max_host,
    CTLTYPE_UINT | CTLFLAG_RW | CTLFLAG_MPSAFE, &execguard_hold_max_host,
    0, execguard_sysctl_bucket_max, "IU",
    "Execs of the host's processes held for a decision at once (larger "
    "than hold_max_uid by default)");

SYSCTL_UINT(_security_execguard, OID_AUTO, holds, CTLFLAG_RD,
    &execguard_holds, 0, "Execs holding room for a decision now");
SYSCTL_COUNTER_U64(_security_execguard, OID_AUTO, reserved, CTLFLAG_RD,
    &execguard_reserved_count,
    "Reservations of room for a decision made since boot (admission and "
    "the take)");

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
SYSCTL_PROC(_security_execguard, OID_AUTO, deadline_ms,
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
	    ops->eho_drop != NULL && ops->eho_admit_wants != NULL,
	    ("exec_hold_register: incomplete ops"));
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
	KASSERT(s->activerefs == 0, ("exec_hold_set_active: phase %d is "
	    "activated by references", phase));
	if (s->active != active) {
		s->active = active;
		if (active)
			atomic_add_int(&exec_hold_nactive, 1);
		else
			atomic_subtract_int(&exec_hold_nactive, 1);
	}
	mtx_unlock(&exec_hold_mtx);
}

/*
 * A phase's active references (one per owner that wants it on).  The 0->1
 * and 1->0 changes set the slot's flag and exec_hold_nactive in the same
 * section as the count, so they cannot disagree with it.
 */
void
exec_hold_ref_active(int phase, int delta)
{
	struct exec_hold_slot *s;

	KASSERT(phase >= 0 && phase < EXEC_HOLD_NPHASES,
	    ("exec_hold_ref_active: phase %d", phase));
	KASSERT(delta == 1 || delta == -1,
	    ("exec_hold_ref_active: delta %d", delta));
	WITNESS_WARN(WARN_GIANTOK | WARN_SLEEPOK, NULL,
	    "exec_hold_ref_active: called with a lock held");
	s = &exec_hold_slots[phase];
	mtx_lock(&exec_hold_mtx);
	KASSERT(s->ops != NULL, ("exec_hold_ref_active: phase %d not "
	    "registered", phase));
	if (delta > 0) {
		KASSERT(s->activerefs != 0 || !s->active,
		    ("exec_hold_ref_active: phase %d switched on by "
		    "exec_hold_set_active", phase));
		if (s->activerefs++ == 0) {
			/* As the clear below, for symmetry. */
			atomic_thread_fence_rel();
			atomic_store_bool(&s->active, true);
			atomic_add_int(&exec_hold_nactive, 1);
		}
	} else {
		KASSERT(s->activerefs > 0, ("exec_hold_ref_active: phase %d "
		    "has no active reference", phase));
		if (--s->activerefs == 0) {
			/*
			 * Both stores release whatever the caller did before
			 * (the queue's die set DQ_Q_CLOSING) to an exec that
			 * sees this slot off or the hold off
			 * (exec_hold_dead()).  atomic(9) has no release store
			 * of a bool: a release fence, then the store.
			 */
			atomic_thread_fence_rel();
			atomic_store_bool(&s->active, false);
			atomic_subtract_rel_int(&exec_hold_nactive, 1);
		}
	}
	mtx_unlock(&exec_hold_mtx);
}

/* security.execguard.phases_active: bit 1 << phase for each active one. */
static int
exec_hold_sysctl_phases_active(SYSCTL_HANDLER_ARGS)
{
	u_int mask;
	int phase;

	mask = 0;
	mtx_lock(&exec_hold_mtx);
	for (phase = 0; phase < EXEC_HOLD_NPHASES; phase++) {
		if (exec_hold_slots[phase].active)
			mask |= 1u << phase;
	}
	mtx_unlock(&exec_hold_mtx);
	return (sysctl_handle_int(oidp, &mask, 0, req));
}
SYSCTL_PROC(_security_execguard, OID_AUTO, phases_active,
    CTLTYPE_UINT | CTLFLAG_RD | CTLFLAG_MPSAFE, NULL, 0,
    exec_hold_sysctl_phases_active, "IU",
    "Exec hold phases consulted now (bit 1 << phase: 1 OES, 2 the exec "
    "guard, 4 attached processes' supervisors)");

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

CTASSERT(nitems(((struct image_params *)NULL)->exec_hold_ops) ==
    EXEC_HOLD_NPHASES);

void
exec_hold_unregister(int phase)
{
	struct exec_hold_slot *s;

	s = &exec_hold_slots[phase];
	mtx_lock(&exec_hold_mtx);
	KASSERT(s->ops != NULL, ("exec_hold_unregister: phase %d", phase));
	KASSERT(s->activerefs == 0, ("exec_hold_unregister: phase %d has %u "
	    "active references", phase, s->activerefs));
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
 * Does some active phase want this exec (eho_admit_wants)?  Admission
 * reserves only then.  Lock-free.
 */
static bool
exec_hold_admit_wanted(struct thread *td)
{
	const struct exec_hold_ops *ops;
	struct exec_hold_slot *s;
	int phase;
	bool wanted;

	wanted = false;
	for (phase = 0; phase < EXEC_HOLD_NPHASES && !wanted; phase++) {
		s = &exec_hold_slots[phase];
		ops = exec_hold_slot_enter(s);
		if (ops == NULL)
			continue;
		wanted = ops->eho_admit_wants(td);
		exec_hold_slot_leave(s);
	}
	return (wanted);
}

/*
 * Whether no active phase will hold this exec whatever it is: each either
 * does not want it, or refines its want away (eho_admit_exempt: the
 * guard's own helpers, decision row 5).  Such an exec never waits for
 * room it does not take.  Asked only when the caps are full; an AND over
 * the phases (dq-supervision-follows-responsibility.md X-D5), so one
 * phase's exemption cannot let through an exec another phase will hold.
 */
static bool
exec_hold_admit_exempt(struct thread *td)
{
	const struct exec_hold_ops *ops;
	struct exec_hold_slot *s;
	int phase;
	bool exempt;

	exempt = true;
	for (phase = 0; phase < EXEC_HOLD_NPHASES && exempt; phase++) {
		s = &exec_hold_slots[phase];
		ops = exec_hold_slot_enter(s);
		if (ops == NULL)
			continue;
		exempt = !ops->eho_admit_wants(td) ||
		    (ops->eho_admit_exempt != NULL &&
		    ops->eho_admit_exempt(td));
		exec_hold_slot_leave(s);
	}
	return (exempt);
}

/*
 * Admission's reservation: room under every cap of the exec, into args,
 * waiting for it until deadline and catching signals: ERESTART under
 * SA_RESTART, else EINTR (nothing has happened yet, so execve(2) is simply
 * restarted).  When the caps are full the phases are first asked whether
 * they will hold this exec at all; *exemptp is set (nothing reserved) when
 * none will.  At the deadline it does not fail: it marks the admission
 * expired and returns 0 with nothing reserved, so the exec goes on to
 * fail for its own reasons first (a missing image is ENOENT, an argument
 * list too long E2BIG), and a held exec is refused at the take (EACCES)
 * only once it is known to be one.
 */
static int
execguard_admit_wait(struct thread *td, struct image_args *args,
    sbintime_t deadline, bool *exemptp)
{
	struct uidinfo *uip;
	struct prison *pr;
	struct proc *p __sdt_used;
	int error;
	bool asked, waited;

	p = td->td_proc;
	pr = td->td_ucred->cr_prison;
	uip = pr == &prison0 ? td->td_ucred->cr_ruidinfo : NULL;
	error = 0;
	asked = waited = false;
	*exemptp = false;
	mtx_lock(&execguard_admit_mtx);
	for (;;) {
		if (execguard_room_locked(uip, pr)) {
			execguard_charge_locked(uip, pr, 1);
			break;
		}
		if (!asked) {
			/*
			 * Full: an exec a phase will never hold need not
			 * wait for room it would not use.  The phase may
			 * not sleep here, but it takes its own locks.
			 */
			asked = true;
			mtx_unlock(&execguard_admit_mtx);
			if (exec_hold_admit_exempt(td)) {
				*exemptp = true;
				return (0);
			}
			mtx_lock(&execguard_admit_mtx);
			continue;
		}
		if (!waited) {
			waited = true;
			SDT_PROBE1(execguard, , , admit__start, p->p_pid);
		}
		error = msleep_sbt(&execguard_admit, &execguard_admit_mtx,
		    PCATCH, "exadmit", deadline, 0, C_ABSOLUTE);
		if (error == EWOULDBLOCK) {
			args->hold_expired = true;
			error = 0;
			break;
		}
		if (error != 0)
			break;			/* EINTR or ERESTART */
	}
	mtx_unlock(&execguard_admit_mtx);
	if (error == 0 && !args->hold_expired)
		execguard_reserved(args, uip, pr);
	/* An expired admission reports EWOULDBLOCK: it goes on without room. */
	if (waited)
		SDT_PROBE2(execguard, , , admit__done, p->p_pid,
		    args->hold_expired ? EWOULDBLOCK : error);
	return (error);
}

/*
 * Admission (4.8.4): before the exec-args buffer, so a held exec never
 * waits holding one.  Returns at once when no phase is active, and for an
 * exec no active phase wants (eho_admit_wants: for the guard, PID 1, a
 * process excluded now and an attached one, 4.8.4; for an attached
 * process's supervisor, any process whose queue does not decide its
 * execs), with nothing reserved and no lock taken; and, when the caps are
 * full, for an exec no phase will hold (exec_hold_admit_exempt()).
 * Otherwise it reserves room (execguard_admit_wait()), waiting until the
 * exec's one deadline, set here, which the decision posts with; an
 * admission that reaches it goes on without room (see there).
 *
 * A process excluded now is not necessarily a Core exec: the child of an
 * excluded launcher keeps P2_CAP_EXCLUDED until its exec says otherwise
 * (cap_will_exclude, known only once the image is), and its non-Core exec
 * is posted (DQ_EXEC_F_CORE_LAUNCHER).  It reserves at the take instead.
 */
int
exec_hold_admit(struct thread *td, struct image_args *args)
{
	sbintime_t deadline;
	bool exempt;

	args->hold_deadline = 0;
	args->hold_expired = false;
	args->hold_uip = NULL;
	args->hold_pr = NULL;
	if (__predict_true(!exec_hold_active()))
		return (0);
	if (!exec_hold_admit_wanted(td))
		return (0);
	deadline = sbinuptime() +
	    (sbintime_t)atomic_load_int(&execguard_deadline_ms) * SBT_1MS;
	args->hold_deadline = deadline;
	return (execguard_admit_wait(td, args, deadline, &exempt));
}

/*
 * The exec's one deadline: admission's, or, for an exec admission let
 * through at once, set at the post (4.8.4: "0 when admission returned at
 * once and then set at row 13").
 */
sbintime_t
exec_hold_deadline(struct image_params *imgp)
{
	struct image_args *args;

	args = imgp->args;
	if (args->hold_deadline == 0)
		args->hold_deadline = sbinuptime() +
		    (sbintime_t)atomic_load_int(&execguard_deadline_ms) *
		    SBT_1MS;
	return (args->hold_deadline);
}

/*
 * The caps at the post (row 13).  An exec admission reserved for has its
 * room.  One whose admission reached the deadline is refused at once
 * (EACCES, holdcap).  One admission let through without a reservation (a
 * process excluded now whose exec is not Core, an excluded launcher's
 * child; an exec admission found exempt that is held after all, a set-id
 * exec of the guard's child; one admitted before the phase was active)
 * reserves here.  It already holds its exec-args buffer, so it takes one
 * unit of the global count at once, before it sleeps, and waits within
 * the exec's deadline only for its uid, host and jail buckets: every
 * buffer on the guard's account is counted, waiting or held, and the
 * global cap (half the pool) keeps the other half for unheld execs, Core
 * included.  It fails with EACCES at once when the global cap itself is
 * full, and at the deadline; a signal is EINTR, or ERESTART under
 * SA_RESTART.  The unit is given back on every failure.
 */
int
exec_hold_take(struct image_params *imgp)
{
	struct image_args *args;
	struct uidinfo *uip;
	struct prison *pr;
	struct thread *td;
	sbintime_t deadline;
	int error;

	args = imgp->args;
	if (args->hold_pr != NULL)
		return (0);
	if (args->hold_expired)
		return (EACCES);
	td = curthread;
	pr = td->td_ucred->cr_prison;
	uip = pr == &prison0 ? td->td_ucred->cr_ruidinfo : NULL;
	deadline = exec_hold_deadline(imgp);
	error = 0;
	mtx_lock(&execguard_admit_mtx);
	if (execguard_holds >= execguard_hold_max) {
		mtx_unlock(&execguard_admit_mtx);
		return (EACCES);
	}
	execguard_holds++;
	while (!execguard_buckets_room_locked(uip, pr)) {
		error = msleep_sbt(&execguard_admit, &execguard_admit_mtx,
		    PCATCH, "exadmit", deadline, 0, C_ABSOLUTE);
		if (error == EWOULDBLOCK)
			error = EACCES;
		if (error != 0)
			break;
	}
	if (error == 0)
		execguard_charge_buckets_locked(uip, pr, 1);
	else {
		execguard_holds--;
		wakeup(&execguard_admit);
	}
	mtx_unlock(&execguard_admit_mtx);
	if (error == 0)
		execguard_reserved(args, uip, pr);
	return (error);
}

/*
 * A supervised exec that no supervisor kept (X-D5, 6.4): if its binding is
 * dead now, it fails closed, EIO for an attached process and EACCES for a
 * launched one, whatever the flag.  Called after the exec saw the phases
 * (exec_hold_nactive, and the supervisor phase its queue's
 * DQ_QF_EXECDECIDE): the queue's die sets DQ_Q_CLOSING and clears the bit
 * (a release store) in one q_mtx section, and only then drops its active
 * reference (exec_hold_ref_active: a release fence and a store of the
 * supervisor slot's active flag, then a release decrement of exec_hold_nactive).  An
 * exec observes the death in one of three ways, each before the acquire
 * fence here:
 *   1. exec_hold_nactive is 0 (exec_hold_active());
 *   2. its queue's bit is clear while the phase stays on for another
 *      queue (dq_xd_queue's acquire load);
 *   3. the supervisor slot is off while another phase (the guard) keeps
 *      exec_hold_nactive above 0 (exec_hold_slot_enter's load of active).
 * Each read is paired with one of the die's release stores, so after the
 * fence the exec sees CLOSING: no exec runs undecided because its
 * supervisor died while it was on its way here.  An exec that a supervisor kept was
 * decided, or failed EIO at the post.
 */
static int
exec_hold_dead(struct image_params *imgp)
{

	if (__predict_true(!imgp->dq_attached))
		return (0);
	atomic_thread_fence_acq();
	return (dqres_exec_dead(curthread));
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

#if defined(DEV_DQ) && defined(DQ_FAULT_INJECTION)
	/* debug.dq.exec_hold_pause 1: an attached exec at its hold point. */
	if (imgp->dq_attached)
		dq_faultinj_exec_hold_pause(1);
#endif
	imgp->imgp_flags |= IMGP_EXEC_HELD_DECIDED;
#if defined(DEV_DQ) && defined(DQ_FAULT_INJECTION)
	/* debug.dq.exec_hold_pause 2: before the phases are read. */
	if (imgp->dq_attached)
		dq_faultinj_exec_hold_pause(2);
#endif
	/*
	 * A supervised exec whose supervisor died after its binding was last
	 * checked (its EXEC lookup's answer, fexecve's descriptor branch)
	 * fails closed after the phases are read, when no supervisor kept
	 * it (exec_hold_dead()): here with every phase off, below after the
	 * phase loop.  One predicted branch for an unattached exec.
	 */
	if (__predict_true(!exec_hold_active()))
		return (exec_hold_dead(imgp));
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
		if (keep) {
			/*
			 * The reference kept for the commit and the result
			 * keeps these ops: exec_hold_unregister() clears the
			 * slot's pointer first, then waits for it.
			 */
			imgp->exec_hold_phases |= 1u << phase;
			imgp->exec_hold_ops[phase] = ops;
		} else
			exec_hold_slot_leave(s);
	}
	/*
	 * T5 (5.3 F6): the guard decides unattached execs and the supervisor
	 * attached ones; no exec is kept by both.
	 */
	KASSERT((imgp->exec_hold_phases & ((1u << EXEC_HOLD_PHASE_GUARD) |
	    (1u << EXEC_HOLD_PHASE_BROKER))) != ((1u << EXEC_HOLD_PHASE_GUARD) |
	    (1u << EXEC_HOLD_PHASE_BROKER)),
	    ("exec_hold: process %d's exec kept by the guard and by its "
	    "supervisor", imgp->proc->p_pid));
	/*
	 * The room stays taken until exec_free_args(): the exec keeps its
	 * buffer through the commit and the activation.
	 */
	/*
	 * ERESTART is -1, which do_execve() reads from an activator as "no
	 * match": the flag tells it this is the restart of a held exec.
	 */
	if (error == ERESTART)
		imgp->exec_hold_restart = true;
	else if (error == 0 && (imgp->exec_hold_phases &
	    (1u << EXEC_HOLD_PHASE_BROKER)) == 0)
		error = exec_hold_dead(imgp);
	return (error);
}

int
exec_hold_commit(struct image_params *imgp)
{
	int error, phase;

	if (__predict_true(imgp->exec_hold_phases == 0))
		return (0);
	for (phase = 0; phase < EXEC_HOLD_NPHASES; phase++) {
		if ((imgp->exec_hold_phases & (1u << phase)) == 0)
			continue;
		error = imgp->exec_hold_ops[phase]->eho_commit(curthread,
		    imgp);
		if (error != 0)
			return (error);
	}
	return (0);
}

void
exec_hold_result(struct image_params *imgp, int error)
{
	int phase;

	if (__predict_true(imgp->exec_hold_phases == 0))
		return;
	for (phase = 0; phase < EXEC_HOLD_NPHASES; phase++) {
		if ((imgp->exec_hold_phases & (1u << phase)) == 0)
			continue;
		imgp->exec_hold_ops[phase]->eho_result(imgp, error);
	}
	SDT_PROBE2(execguard, , , hold__done, imgp->proc->p_pid, error);
}

void
exec_hold_drop(struct image_params *imgp)
{
	struct exec_hold_slot *s;
	int phase;

	if (__predict_true(imgp->exec_hold_phases == 0 &&
	    imgp->broker_named_vp == NULL))
		return;
	for (phase = 0; phase < EXEC_HOLD_NPHASES; phase++) {
		if ((imgp->exec_hold_phases & (1u << phase)) == 0)
			continue;
		s = &exec_hold_slots[phase];
		imgp->exec_hold_ops[phase]->eho_drop(imgp);
		imgp->exec_hold_phases &= ~(1u << phase);
		imgp->exec_hold_ops[phase] = NULL;
		exec_hold_slot_leave(s);
	}
	/* The room goes back with the buffer, in exec_free_args(). */
	if (imgp->broker_named_vp != NULL) {
		vrele(imgp->broker_named_vp);
		imgp->broker_named_vp = NULL;
	}
}
