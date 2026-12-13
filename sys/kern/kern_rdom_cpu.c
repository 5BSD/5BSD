/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

/*
 * Resource domains: CPU bandwidth (rdom(4), slice E2; design
 * rdom-e2-cpu-quota.md).
 *
 * A domain with a quota (nanoseconds per period) bounds the CPU time that
 * the threads of its members, descendant domains included, may consume per
 * period.  Only the ULE scheduler is hooked.
 *
 * Budget.  The group's budget is one 64-bit word, "bw": the epoch tag of the
 * period (24 bits) and the budget used in it (40 bits).  Used is time spent
 * plus time reserved as credit plus debt.  A running thread holds a credit,
 * drawn with one compare-and-set against the quota; it charges the time it
 * has run when it switches out, at the return to user mode and when its
 * credit expires, and returns what it did not use.  Time beyond the credit
 * (kernel time to the next return to user mode, timer latency) is debt: it is
 * added to used unconditionally and, at the boundary, carried into the next
 * period, never forgiven.  Unused budget is not banked.
 *
 * Enforcement.  Nothing here sleeps in the scheduler or holds a lock at a
 * scheduler hook: the hooks run with the thread lock held (switch out) or
 * interrupts disabled (switch in) and touch only atomics, the thread's own
 * fields and a per-CPU callout.  A group that is out of budget parks its
 * threads in an AST handler (TDA_RDOMCPU), at the return to user mode, where
 * no kernel lock is held.  A per-CPU one-shot callout ends the credit of the
 * thread running on that CPU; a per-group callout, armed only while the group
 * is active, ends the period.
 *
 * Locks.  rdom_cpu_sx serializes policy changes and is taken before rdom_lock
 * and allproc_lock; g->lock (a leaf) serializes the period boundary against a
 * policy update.  The hot paths take no lock.
 */

#include "opt_rdom.h"

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/callout.h>
#include <sys/kernel.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mutex.h>
#include <sys/pcpu.h>
#include <sys/priority.h>
#include <sys/proc.h>
#include <sys/rdom.h>
#include <sys/rtprio.h>
#include <sys/sched.h>
#include <sys/sdt.h>
#include <sys/signalvar.h>
#include <sys/sleepqueue.h>
#include <sys/smp.h>
#include <sys/sx.h>
#include <sys/time.h>
#ifdef RDOM_FAULT_INJECTION
#include <sys/rdom_faultinj.h>
#endif

#include <machine/atomic.h>

#ifdef RDOM_FAULT_INJECTION
#define	RDC_MUT(bit)	((atomic_load_int(&rdom_faultinj_cmutate) & (bit)) != 0)
#else
#define	RDC_MUT(bit)	(0)
#endif

SDT_PROVIDER_DECLARE(rdom);
SDT_PROBE_DEFINE3(rdom, , , cpu__charge, "struct rdom_cpu *", "uint64_t",
    "uint64_t");
SDT_PROBE_DEFINE2(rdom, , , cpu__throttle, "struct rdom_cpu *", "uint64_t");
SDT_PROBE_DEFINE2(rdom, , , cpu__unthrottle, "struct rdom_cpu *", "uint64_t");
SDT_PROBE_DEFINE3(rdom, , , cpu__rollover, "struct rdom_cpu *", "uint64_t",
    "uint64_t");
SDT_PROBE_DEFINE1(rdom, , , cpu__park, "struct rdom_cpu *");
SDT_PROBE_DEFINE2(rdom, , , cpu__unpark, "struct rdom_cpu *", "int");

static MALLOC_DEFINE(M_RDOMCPU, "rdomcpu", "Resource domain CPU bandwidth");

static void rdc_period(void *arg);
static void rdc_expire(void *arg);

#define	BW_USED_BITS	40
#define	BW_USED_MASK	((1ULL << BW_USED_BITS) - 1)
#define	BW_EPOCH_MASK	((1U << (64 - BW_USED_BITS)) - 1)

/* A quota leaves as much headroom again in the field for debt. */
CTASSERT(2 * RDOM_CPU_QUOTA_MAX <= BW_USED_MASK + 1);

struct rdom_cpu {
	uint64_t	bw;		/* epoch:24 | used:40 (atomic) */
	uint64_t	quota;		/* RDOM_CPU_UNLIMITED: none (atomic) */
	uint64_t	period;		/* (g->lock, atomic reads) */
	uint64_t	chunk;		/* the most one draw of credit takes */
	uint64_t	tick;		/* grace of a thread that leaves a park */
	sbintime_t	epoch_start;	/* of the current epoch (atomic) */
	u_int		armed;		/* the period timer is armed (atomic) */
	u_int		parked;		/* threads in the park (atomic) */
	struct mtx	lock;		/* period boundary vs policy update */
	struct callout	period_co;
	uint64_t	usage;		/* statistics, all atomic */
	uint64_t	nr_periods;
	uint64_t	nr_throttled;
	uint64_t	throttled_ns;
	uint64_t	overdraw_max;
};

/* One expiry timer per CPU, for the credit of the thread running there. */
struct rdc_pc {
	struct callout	co;
	struct thread	*td;		/* the thread the timer is armed for */
	struct rdom_cpu	*wake;		/* whose parked threads to wake */
#ifdef RDOM_FAULT_INJECTION
	u_int		parks;		/* parks switched out, to be told */
#endif
};
DPCPU_DEFINE_STATIC(struct rdc_pc, rdc_pc);

u_int rdom_cpu_nactive;			/* groups with a quota (atomic) */
static struct sx rdom_cpu_sx;
SX_SYSINIT(rdom_cpu_sx, &rdom_cpu_sx, "rdom cpu policy");

#ifdef RDOM_FAULT_INJECTION
static uint64_t rdc_hooks;
static uint64_t rdc_hook_charges;
#define	RDC_HOOK()	atomic_add_64(&rdc_hooks, 1)
#define	RDC_HOOK_CHARGE() atomic_add_64(&rdc_hook_charges, 1)
#else
#define	RDC_HOOK()	((void)0)
#define	RDC_HOOK_CHARGE() ((void)0)
#endif

static uint64_t
bw_pack(u_int epoch, uint64_t used)
{

	return (((uint64_t)(epoch & BW_EPOCH_MASK) << BW_USED_BITS) | used);
}

static u_int
bw_epoch(uint64_t w)
{

	return ((u_int)(w >> BW_USED_BITS));
}

static uint64_t
bw_used(uint64_t w)
{

	return (w & BW_USED_MASK);
}

/* Charges are rounded up: rounding never adds budget. */
static uint64_t
sbt2ns_up(sbintime_t d)
{

	if (d <= 0)
		return (0);
	return ((uint64_t)__stime64_scale64_ceil(d, 1000000000, SBT_1S));
}

static void
rdc_flag_ast(struct thread *td)
{

	atomic_set_int((volatile u_int *)&td->td_ast, TDAI(TDA_RDOMCPU));
}

static bool
rdc_throttled(struct rdom_cpu *g)
{
	uint64_t quota;

	quota = atomic_load_64(&g->quota);
	return (quota != RDOM_CPU_UNLIMITED &&
	    bw_used(atomic_load_64(&g->bw)) >= quota);
}

/*
 * The period timer.  rdc_period_start() arms it on the first draw after the
 * group was idle; rdc_period() re-arms it while the group stays active.
 */

static void
rdc_period_start(struct rdom_cpu *g)
{
	sbintime_t now;

	if (!atomic_cmpset_int(&g->armed, 0, 1))
		return;
	now = sbinuptime();
	atomic_store_64((volatile uint64_t *)&g->epoch_start, now);
	callout_reset_sbt(&g->period_co,
	    now + nstosbt(atomic_load_64(&g->period)), 0, rdc_period, g,
	    C_ABSOLUTE);
}

/*
 * Add debt to the current epoch.  Saturates at the width of the field; the
 * quota bound keeps real debt far below it.
 */
static void
rdc_add_debt(struct rdom_cpu *g, uint64_t d, bool canarm)
{
	uint64_t w, u;

	w = atomic_load_64(&g->bw);
	do {
		u = bw_used(w);
		u = d > BW_USED_MASK - u ? BW_USED_MASK : u + d;
	} while (!atomic_fcmpset_64(&g->bw, &w, bw_pack(bw_epoch(w), u)));
	atomic_thread_fence_seq_cst();
	/*
	 * A scheduler hook (the thread lock is held) must not take the callout
	 * lock: a debt added there leaves the timer as it is.  It cannot find
	 * the group idle but for a thread that ran a whole period past the end
	 * of its credit; the next draw arms the timer.
	 */
	if (canarm && atomic_load_int(&g->armed) == 0)
		rdc_period_start(g);
}

/*
 * Charge the time the thread has run since its cursor.  Within its credit and
 * epoch the time is already counted in used; beyond it, or in a later epoch,
 * it is debt.  A credit of a past epoch is void (its reservation went with
 * the epoch) and only the time since the boundary is charged to the new one.
 */
static void
rdc_charge(struct td_rdomcpu *tr, struct rdom_cpu *g, sbintime_t now,
    bool canarm)
{
	uint64_t ran, w, d, since;

	if (tr->rc_t0 == 0) {
		tr->rc_t0 = now;
		return;
	}
	ran = sbt2ns_up(now - tr->rc_t0);
	tr->rc_t0 = now;
	if (ran == 0)
		return;
	if (RDC_MUT(RDOM_CMUT_DOUBLE_CHARGE))
		ran *= 2;
	RDC_HOOK_CHARGE();
	atomic_add_64(&g->usage, ran);
	SDT_PROBE3(rdom, , , cpu__charge, g, ran, tr->rc_credit);
	w = atomic_load_64(&g->bw);
	if (tr->rc_epoch == bw_epoch(w) || RDC_MUT(RDOM_CMUT_HONOR_STALE)) {
		if (ran <= tr->rc_credit) {
			tr->rc_credit -= ran;
			return;
		}
		d = ran - tr->rc_credit;
	} else {
		since = sbt2ns_up(now -
		    (sbintime_t)atomic_load_64((volatile uint64_t *)
		    &g->epoch_start));
		d = ran < since ? ran : since;
	}
	tr->rc_credit = 0;
	if (d != 0)
		rdc_add_debt(g, d, canarm);
}

/*
 * Draw a credit.  False if the group is out of budget.  The thread holds
 * no credit on entry.
 */
static bool
rdc_acquire(struct td_rdomcpu *tr, struct rdom_cpu *g)
{
	uint64_t quota, w, u, c;

	tr->rc_credit = 0;
	quota = atomic_load_64(&g->quota);
	if (quota == RDOM_CPU_UNLIMITED)
		return (true);
	w = atomic_load_64(&g->bw);
	for (;;) {
		u = bw_used(w);
		if (u >= quota)
			return (false);
		c = quota - u;
		if (c > g->chunk)
			c = g->chunk;
		if (atomic_fcmpset_64(&g->bw, &w, bw_pack(bw_epoch(w), u + c)))
			break;
	}
	atomic_thread_fence_seq_cst();
	tr->rc_credit = c;
	tr->rc_epoch = bw_epoch(w);
	if (atomic_load_int(&g->armed) == 0)
		rdc_period_start(g);
	return (true);
}

/*
 * Return the credit the thread did not use.  True if a parked thread should
 * be woken because the budget is available again: the caller does it where
 * it may (a scheduler hook defers it to the next switch in).
 */
static bool
rdc_return(struct td_rdomcpu *tr, struct rdom_cpu *g)
{
	uint64_t c, w, u;

	c = tr->rc_credit;
	tr->rc_credit = 0;
	if (c == 0)
		return (false);
	w = atomic_load_64(&g->bw);
	do {
		if (bw_epoch(w) != tr->rc_epoch)
			return (false);	/* the epoch took the reservation */
		u = bw_used(w);
		KASSERT(u >= c, ("rdom cpu %p: returning %ju of %ju used", g,
		    (uintmax_t)c, (uintmax_t)u));
		u = u >= c ? u - c : 0;
	} while (!atomic_fcmpset_64(&g->bw, &w, bw_pack(bw_epoch(w), u)));
	/* The budget is published before the park is looked at (see the park). */
	atomic_thread_fence_seq_cst();
	if (RDC_MUT(RDOM_CMUT_NO_RETURN_WAKE))
		return (false);
	return (atomic_load_int(&g->parked) != 0 && !rdc_throttled(g));
}

/*
 * Arm the expiry timer of this CPU for the end of the thread's credit.  The
 * caller cannot be preempted (interrupts off or in a hook).
 */
static void
rdc_arm_ns(struct thread *td, struct td_rdomcpu *tr, uint64_t ns)
{
	struct rdc_pc *pc;

	pc = DPCPU_PTR(rdc_pc);
	pc->td = td;
	callout_reset_sbt_on(&pc->co, tr->rc_t0 + nstosbt(ns), 0, rdc_expire,
	    NULL, curcpu, C_DIRECT_EXEC | C_ABSOLUTE);
}

/*
 * The credit of the thread running on this CPU is spent (direct callout,
 * interrupt context).  Charge it and draw the next; out of budget, send the
 * thread to the park at its return to user mode, which the return from this
 * interrupt reaches if it was in user mode.
 */
static void
rdc_expire(void *arg __unused)
{
	struct rdc_pc *pc;
	struct td_rdomcpu *tr;
	struct rdom_cpu *g;
	struct thread *td;
	bool wake;

	pc = DPCPU_PTR(rdc_pc);
	td = curthread;
	if (pc->td != td)
		return;			/* the thread it was armed for left */
	tr = td_rdomcpu(td);
	g = tr->rc_grp;
	if (g == NULL) {
		pc->td = NULL;
		return;
	}
#ifdef RDOM_FAULT_INJECTION
	if (atomic_load_int(&rdom_faultinj_cpu_hold) != 0)
		return;
#endif
	rdc_charge(tr, g, sbinuptime(), true);
	wake = rdc_return(tr, g);
	if (rdc_acquire(tr, g)) {
		if (tr->rc_credit != 0)
			rdc_arm_ns(td, tr, tr->rc_credit);
		else
			pc->td = NULL;
	} else {
		pc->td = NULL;
		SDT_PROBE2(rdom, , , cpu__throttle, g, 0);
		thread_lock(td);
		ast_sched_locked(td, TDA_RDOMCPU);
		thread_unlock(td);
	}
	if (wake)
		wakeup(g);
}

/*
 * Scheduler hooks.  All are behind rdom_cpu_nactive (a load and a branch when
 * no quota exists).  switchout runs at the head of sched_ule_switch() with the
 * thread lock held and switchin in mi_switch() with interrupts disabled and
 * no lock held: neither sleeps, takes a lock or allocates.
 */
static void
rdc_clear(struct td_rdomcpu *tr)
{

	tr->rc_grp = NULL;
	tr->rc_credit = 0;
	tr->rc_t0 = 0;
}

void
rdom_cpu_switchout(struct thread *td)
{
	struct rdc_pc *pc;
	struct td_rdomcpu *tr;
	struct rdom_cpu *g;

	RDC_HOOK();
	pc = DPCPU_PTR(rdc_pc);
	if (pc->td == td)
		pc->td = NULL;
	tr = td_rdomcpu(td);
	g = tr->rc_grp;
	if (g == NULL)
		return;
#ifdef RDOM_FAULT_INJECTION
	if (tr->rc_parking != 0)
		pc->parks++;	/* it sleeps: told at the next switch in */
#endif
	if (tr->rc_t0 == 0)
		return;
	rdc_charge(tr, g, sbinuptime(), false);
	if (rdc_return(tr, g) && pc->wake == NULL)
		pc->wake = g;		/* woken by the next thread in */
	tr->rc_t0 = 0;
}

void
rdom_cpu_switchin(struct thread *td)
{
	struct rdc_pc *pc;
	struct td_rdomcpu *tr;
	struct rdom_cpu *g;

	RDC_HOOK();
	pc = DPCPU_PTR(rdc_pc);
	if ((g = pc->wake) != NULL) {
		pc->wake = NULL;
		wakeup(g);
	}
#ifdef RDOM_FAULT_INJECTION
	if (pc->parks != 0) {
		rdom_faultinj_cpu_parked(pc->parks);
		pc->parks = 0;
	}
#endif
	if ((td->td_proc->p_flag & P_SYSTEM) != 0)
		return;
	tr = td_rdomcpu(td);
	/*
	 * Not resolved: a new thread, or a policy event that may change its
	 * group.  It goes on with the group it has until the AST looks again.
	 */
	if (atomic_load_int(&tr->rc_resolved) == 0)
		rdc_flag_ast(td);
	g = tr->rc_grp;
	if (g == NULL)
		return;
	tr->rc_t0 = sbinuptime();
	if (!rdc_acquire(tr, g)) {
		rdc_flag_ast(td);
		return;
	}
	if (tr->rc_credit != 0)
		rdc_arm_ns(td, tr, tr->rc_credit);
}

/* A new thread starts to run (fork_exit()): resolve its group at once. */
void
rdom_cpu_fork_exit(struct thread *td)
{
	struct rdom_cpu *w;

	RDC_HOOK();
	/*
	 * This thread does not come in through mi_switch(): a wake the switch
	 * out before it left for it is told here.
	 */
	critical_enter();
	w = (DPCPU_PTR(rdc_pc))->wake;
	(DPCPU_PTR(rdc_pc))->wake = NULL;
	critical_exit();
	if (w != NULL)
		wakeup(w);
	if ((td->td_proc->p_flag & P_SYSTEM) != 0)
		return;
	rdc_clear(td_rdomcpu(td));
	td_rdomcpu(td)->rc_resolved = 0;
	rdc_flag_ast(td);
}

/* A thread exits (thread_exit(), thread lock held, before sched_throw()). */
void
rdom_cpu_thread_exit(struct thread *td)
{

	rdom_cpu_switchout(td);
	rdc_clear(td_rdomcpu(td));
}

/*
 * Resolve the thread's group: the quota domain on its process's chain.  The
 * process lock holds p_rdom and the domain it pins still.  A thread that
 * resolves to nothing caches that at the generation it read, before the walk,
 * so a change during the walk makes the next hook look again.
 */
static void
rdc_resolve(struct thread *td, struct td_rdomcpu *tr)
{
	struct rdom_cpu *g, *old;
	struct proc *p;
	bool wake;

	if (atomic_load_acq_int(&tr->rc_resolved) != 0)
		return;
	p = td->td_proc;
	g = NULL;
	wake = false;
	PROC_LOCK(p);
	if ((p->p_flag & P_SYSTEM) == 0) {
		g = rdom_cpu_chain(p->p_rdom);
		if (g != NULL && atomic_load_64(&g->quota) ==
		    RDOM_CPU_UNLIMITED)
			g = NULL;
	}
	/*
	 * The same group keeps its credit and its cursor.  Another one is
	 * paid what the thread ran and given back its credit first.  The
	 * old group is alive: the thread is a member of a domain at or below
	 * it, and a domain is freed with no member.  rc_resolved is set under
	 * the process lock, which is what the events that clear it hold.
	 */
	spinlock_enter();
	old = tr->rc_grp;
	if (old != g) {
		if (old != NULL && tr->rc_t0 != 0) {
			rdc_charge(tr, old, sbinuptime(), true);
			wake = rdc_return(tr, old);
		}
		tr->rc_grp = g;
		tr->rc_credit = 0;
		tr->rc_t0 = 0;
	}
	atomic_store_rel_int(&tr->rc_resolved, 1);
	spinlock_exit();
	PROC_UNLOCK(p);
	if (wake)
		wakeup(old);
}

/*
 * The park.  A thread that cannot draw credit sleeps on the group until the
 * budget is back: the boundary of the period (rdc_period()) or credit
 * returned by a running thread, whichever comes first.  The sleep is
 * interruptible, so a signal that kills the process, thread_single() (exec,
 * exit, rdom_join(2), jail attach) and a debugger's stop do not wait for the
 * period.  A thread that leaves the park that way, and so would run on
 * without a credit, is given one tick of grace (no reservation, all debt):
 * its expiry then sends it back here if the group is still out of budget.
 */
static void
rdc_grace(struct thread *td, struct td_rdomcpu *tr, struct rdom_cpu *g)
{

	spinlock_enter();
	tr->rc_credit = 0;
	tr->rc_t0 = sbinuptime();
	rdc_arm_ns(td, tr, g->tick);
	spinlock_exit();
}

static void
ast_rdomcpu(struct thread *td, int tda)
{
	struct td_rdomcpu *tr;
	struct rdom_cpu *g;
	sbintime_t t1;
	int error, flags;
	bool ok, wake;

	tr = td_rdomcpu(td);
	for (;;) {
		rdc_resolve(td, tr);
		g = tr->rc_grp;
		if (g == NULL)
			return;
		/*
		 * Charge, return what is left, draw afresh.  The thread
		 * cannot be switched out or interrupted by its own expiry
		 * timer in between.
		 */
		spinlock_enter();
		rdc_charge(tr, g, sbinuptime(), true);
		wake = rdc_return(tr, g);
		ok = rdc_acquire(tr, g);
		if (ok && tr->rc_credit != 0)
			rdc_arm_ns(td, tr, tr->rc_credit);
		spinlock_exit();
		if (wake)
			wakeup(g);
		if (ok)
			return;
		/*
		 * The AST bits this pass was started with are gone from td_ast,
		 * and a sleep looks at td_ast for a signal or a suspension that
		 * is pending: asleep now, the thread would not see them.  Let
		 * this pass handle them (they follow in this pass) and come
		 * back.
		 */
		if ((tda & (TDAI(TDA_SIG) | TDAI(TDA_SUSPEND))) != 0) {
			rdc_flag_ast(td);
			return;
		}
		/* Out of budget: sleep, unless the budget came back. */
		if (atomic_load_int(&g->armed) == 0)
			rdc_period_start(g);
		t1 = sbinuptime();
		/*
		 * Publish the park, then look at the budget: a thread that
		 * returns credit publishes the budget, then looks at the park
		 * (rdc_return()), and one of the two sees the other.
		 */
		sleepq_lock(g);
		atomic_add_int(&g->parked, 1);
		atomic_thread_fence_seq_cst();
		if (!rdc_throttled(g)) {
			atomic_subtract_int(&g->parked, 1);
			sleepq_release(g);
			continue;
		}
		SDT_PROBE1(rdom, , , cpu__park, g);
		tr->rc_parking = 1;
		flags = SLEEPQ_SLEEP;
		if (!RDC_MUT(RDOM_CMUT_NO_INTR_PARK))
			flags |= SLEEPQ_INTERRUPTIBLE;
		sleepq_add(g, NULL, "rdomcpu", flags, 0);
		if ((flags & SLEEPQ_INTERRUPTIBLE) != 0)
			error = sleepq_wait_sig(g, PUSER);
		else {
			sleepq_wait(g, PUSER);
			error = 0;
		}
		tr->rc_parking = 0;
		atomic_subtract_int(&g->parked, 1);
		atomic_add_64(&g->throttled_ns, sbt2ns_up(sbinuptime() - t1));
		SDT_PROBE2(rdom, , , cpu__unpark, g, error);
		/*
		 * g is alive: this thread is a member of a domain at or below
		 * its domain (moves only deepen), whatever happened while it
		 * slept.
		 */
		if (error != 0) {
			if (tr->rc_grp == g)
				rdc_grace(td, tr, g);
			return;
		}
	}
}

/*
 * The period boundary (callout thread, g->lock held): a new epoch with the
 * debt carried, parked threads let go.  Re-armed while the group is active,
 * that is, while it spent or reserved anything in the epoch that ended.
 */
static void
rdc_rollover(struct rdom_cpu *g)
{
	uint64_t quota, period, w, u0, carry, over;
	sbintime_t now;
	bool keep;

	mtx_assert(&g->lock, MA_OWNED);
	quota = atomic_load_64(&g->quota);
	period = atomic_load_64(&g->period);
	atomic_store_64((volatile uint64_t *)&g->epoch_start,
	    (uint64_t)atomic_load_64((volatile uint64_t *)&g->epoch_start) +
	    nstosbt(period));
	w = atomic_load_64(&g->bw);
	for (;;) {
		u0 = bw_used(w);
		carry = u0 > quota ? u0 - quota : 0;
		if (RDC_MUT(RDOM_CMUT_FORGIVE_DEBT))
			carry = 0;
		if (atomic_fcmpset_64(&g->bw, &w,
		    bw_pack(bw_epoch(w) + 1, carry)))
			break;
	}
	atomic_thread_fence_seq_cst();
	atomic_add_64(&g->nr_periods, 1);
	if (u0 >= quota)
		atomic_add_64(&g->nr_throttled, 1);
	over = u0 > quota ? u0 - quota : 0;
	if (over > atomic_load_64(&g->overdraw_max))
		atomic_store_64(&g->overdraw_max, over);
	SDT_PROBE3(rdom, , , cpu__rollover, g, u0, carry);
	if (!RDC_MUT(RDOM_CMUT_NO_ROLLOVER_WAKE))
		wakeup(g);
	keep = u0 > 0;
	if (keep) {
		callout_reset_sbt(&g->period_co,
		    (sbintime_t)atomic_load_64((volatile uint64_t *)
		    &g->epoch_start) + nstosbt(period), 0, rdc_period, g,
		    C_ABSOLUTE);
		return;
	}
	/*
	 * Idle: no timer until the next draw.  A draw racing with this either
	 * sees armed clear and arms, or is seen here (the fences pair).
	 */
	atomic_store_rel_int(&g->armed, 0);
	atomic_thread_fence_seq_cst();
	if (bw_used(atomic_load_64(&g->bw)) != 0 &&
	    atomic_cmpset_int(&g->armed, 0, 1)) {
		now = sbinuptime();
		atomic_store_64((volatile uint64_t *)&g->epoch_start, now);
		callout_reset_sbt(&g->period_co, now + nstosbt(period), 0,
		    rdc_period, g, C_ABSOLUTE);
	}
}

static void
rdc_period(void *arg)
{
	struct rdom_cpu *g = arg;

#ifdef RDOM_FAULT_INJECTION
	/* A test holds the boundary away: it comes when the test forces it. */
	if (atomic_load_int(&rdom_faultinj_cpu_period_hold) != 0)
		return;
#endif
	mtx_lock(&g->lock);
	if (atomic_load_64(&g->quota) == RDOM_CPU_UNLIMITED)
		atomic_store_rel_int(&g->armed, 0);
	else
		rdc_rollover(g);
	mtx_unlock(&g->lock);
}

/*
 * Policy.
 */
static struct rdom_cpu *
rdc_alloc(void)
{
	struct rdom_cpu *g;

	g = malloc(sizeof(*g), M_RDOMCPU, M_WAITOK | M_ZERO);
	g->quota = RDOM_CPU_UNLIMITED;
	mtx_init(&g->lock, "rdom cpu", NULL, MTX_DEF);
	callout_init(&g->period_co, 1);
	return (g);
}

static void
rdc_destroy(struct rdom_cpu *g)
{

#ifdef RDOM_FAULT_INJECTION
	rdom_faultinj_cpu_destroy();
#endif
	callout_drain(&g->period_co);
	KASSERT(atomic_load_int(&g->parked) == 0,
	    ("rdom cpu %p: freed with %u parked", g, g->parked));
	mtx_destroy(&g->lock);
	free(g, M_RDOMCPU);
}

/*
 * The domain was reclaimed: nothing runs in it and nobody can set it.  The
 * group stops counting at once (a lock-free step, made wherever the last count
 * of the domain was dropped); rdom_cpu_destroy() frees it and drains its
 * callout, so it may sleep and is made from a thread context.
 */
void
rdom_cpu_unhook(struct rdom_cpu *g)
{

	if (atomic_load_64(&g->quota) != RDOM_CPU_UNLIMITED) {
		atomic_store_64(&g->quota, RDOM_CPU_UNLIMITED);
		atomic_subtract_int(&rdom_cpu_nactive, 1);
	}
}

void
rdom_cpu_destroy(struct rdom_cpu *g)
{

	rdc_destroy(g);
}

/* The numbers a group is run with. */
static void
rdc_params(struct rdom_cpu *g, uint64_t quota, uint64_t period)
{
	uint64_t chunk, tick;

	tick = 1000000000ULL / (uint64_t)(stathz != 0 ? stathz : hz);
	chunk = quota / (2 * (uint64_t)mp_ncpus);
	if (chunk < tick)
		chunk = tick;
	if (chunk > quota)
		chunk = quota;
	g->tick = tick;
	atomic_store_64(&g->chunk, chunk);
	atomic_store_64(&g->period, period);
}

/* A new epoch: every credit of the old one is void. */
static void
rdc_new_epoch(struct rdom_cpu *g)
{
	uint64_t w;

	w = atomic_load_64(&g->bw);
	while (!atomic_fcmpset_64(&g->bw, &w, bw_pack(bw_epoch(w) + 1, 0)))
		;
	atomic_thread_fence_seq_cst();
}

/*
 * Every member thread must be timeshare, and every one gets the AST that
 * resolves its group: a thread that is running resolves it at its next return
 * to user mode, a sleeping one at its next switch in.  The class checks and
 * rdom_cpu_class_ok() are ordered by the process lock.
 */
static int
rdc_scan(struct rdom *rd)
{
	struct proc *p;
	struct thread *td;
	int error;

	error = 0;
	sx_slock(&allproc_lock);
	FOREACH_PROC_IN_SYSTEM(p) {
		PROC_LOCK(p);
		if (p->p_state == PRS_NEW || (p->p_flag & P_SYSTEM) != 0 ||
		    !rdom_proc_within(p, rd)) {
			PROC_UNLOCK(p);
			continue;
		}
		FOREACH_THREAD_IN_PROC(p, td) {
			thread_lock(td);
			if (td->td_pri_class != PRI_TIMESHARE)
				error = EBUSY;
			else {
				atomic_store_rel_int(
				    &td_rdomcpu(td)->rc_resolved, 0);
				ast_sched_locked(td, TDA_RDOMCPU);
			}
			thread_unlock(td);
		}
		PROC_UNLOCK(p);
		if (error != 0)
			break;
	}
	sx_sunlock(&allproc_lock);
	return (error);
}

/* The quota is gone: let every parked thread go and void every credit. */
static void
rdc_deactivate(struct rdom *rd, struct rdom_cpu *g)
{

	mtx_lock(&g->lock);
	atomic_store_64(&g->quota, RDOM_CPU_UNLIMITED);
	mtx_unlock(&g->lock);
	rdom_cpu_unclaim(rd);
	atomic_subtract_int(&rdom_cpu_nactive, 1);
	rdc_new_epoch(g);
	if (!RDC_MUT(RDOM_CMUT_CLEAR_NO_WAKE))
		wakeup(g);
	callout_drain(&g->period_co);
	atomic_store_rel_int(&g->armed, 0);
}

int
rdom_cpu_set(struct rdom *rd, uint64_t quota, uint64_t period)
{
	struct rdom_cpu *fresh, *g;
	uint64_t oq, op;
	int error;

	if (quota == RDOM_CPU_UNLIMITED) {
		if (period != 0)
			return (EINVAL);
	} else if (period < RDOM_CPU_PERIOD_MIN ||
	    period > RDOM_CPU_PERIOD_MAX || quota < RDOM_CPU_QUOTA_MIN ||
	    quota > RDOM_CPU_QUOTA_MAX)
		return (EINVAL);
	if (!sched_is_ule()
#ifdef RDOM_FAULT_INJECTION
	    || RDC_MUT(RDOM_CMUT_PRETEND_4BSD)
#endif
	    )
		return (EOPNOTSUPP);

	if (quota == RDOM_CPU_UNLIMITED) {
		sx_xlock(&rdom_cpu_sx);
		g = rdom_cpu_get(rd);
		if (g != NULL && atomic_load_64(&g->quota) !=
		    RDOM_CPU_UNLIMITED)
			rdc_deactivate(rd, g);
		sx_xunlock(&rdom_cpu_sx);
		return (0);
	}

	fresh = rdc_alloc();
	sx_xlock(&rdom_cpu_sx);
	error = rdom_cpu_claim(rd, fresh, &g);
	if (error != 0 || g != fresh)
		rdc_destroy(fresh);
	if (error != 0) {
		sx_xunlock(&rdom_cpu_sx);
		return (error);
	}
	oq = atomic_load_64(&g->quota);
	if (oq != RDOM_CPU_UNLIMITED) {
		/*
		 * A change of an active quota.  It applies to the period in
		 * progress: what was used stays used, so a lowered quota
		 * throttles at the next draw and a raised one lets the
		 * parked go; the group never has the old and the new budget
		 * together.  A new period moves the boundary.
		 */
		op = atomic_load_64(&g->period);
		if (oq != quota || op != period) {
			mtx_lock(&g->lock);
			rdc_params(g, quota, period);
			atomic_store_rel_64(&g->quota, quota);
			if (op != period && atomic_load_int(&g->armed) != 0)
				callout_reset_sbt(&g->period_co,
				    (sbintime_t)atomic_load_64(
				    (volatile uint64_t *)&g->epoch_start) +
				    nstosbt(period), 0, rdc_period, g,
				    C_ABSOLUTE);
			mtx_unlock(&g->lock);
			wakeup(g);
		}
		sx_xunlock(&rdom_cpu_sx);
		return (0);
	}
	/*
	 * A new quota.  A fresh epoch voids whatever an earlier activation
	 * left, then the group is published, the member threads are checked and
	 * every one is told to look its group up again (rdc_scan()).
	 */
	rdc_params(g, quota, period);
	rdc_new_epoch(g);
	atomic_store_64((volatile uint64_t *)&g->epoch_start, sbinuptime());
	atomic_store_rel_64(&g->quota, quota);
	atomic_add_int(&rdom_cpu_nactive, 1);
	atomic_thread_fence_seq_cst();
	error = rdc_scan(rd);
	if (error != 0)
		rdc_deactivate(rd, g);
	sx_xunlock(&rdom_cpu_sx);
	return (error);
}

/*
 * The class gate (D-E2-1).  A thread of a process whose chain carries a quota
 * may not leave the timeshare class.  PROC_LOCK of the thread's process is
 * held, which orders this against the class check of rdc_scan().
 */
bool
rdom_cpu_class_ok(struct thread *td, u_short type)
{
	struct proc *p;

	if (RTP_PRIO_BASE(type) == RTP_PRIO_NORMAL ||
	    __predict_true(atomic_load_int(&rdom_cpu_nactive) == 0))
		return (true);
	p = td->td_proc;
	if ((p->p_flag & P_SYSTEM) != 0 || RDC_MUT(RDOM_CMUT_NO_CLASS_GATE))
		return (true);
	PROC_LOCK_ASSERT(p, MA_OWNED);
	return (rdom_cpu_chain(p->p_rdom) == NULL);
}

/*
 * A process whose thread is not timeshare does not enter a limited chain.
 * (A class change racing with the move is left to the gate above: the
 * thread would be charged and parked like any other.)
 */
int
rdom_cpu_member_ok_locked(struct proc *p, struct rdom *tgt)
{
	struct thread *td;
	int error;

	PROC_LOCK_ASSERT(p, MA_OWNED);
	if (tgt == NULL || atomic_load_int(&rdom_cpu_nactive) == 0 ||
	    (p->p_flag & P_SYSTEM) != 0 || rdom_cpu_chain(tgt) == NULL)
		return (0);
	error = 0;
	FOREACH_THREAD_IN_PROC(p, td) {
		thread_lock(td);
		if (td->td_pri_class != PRI_TIMESHARE)
			error = EPERM;
		thread_unlock(td);
	}
	return (error);
}

int
rdom_cpu_member_ok(struct proc *p, struct rdom *tgt)
{
	int error;

	PROC_LOCK(p);
	error = rdom_cpu_member_ok_locked(p, tgt);
	PROC_UNLOCK(p);
	return (error);
}

/*
 * The process moved to another domain (rdom_move_commit(), PROC_LOCK held).
 * The calling thread, which is the moving process's, pays what it ran to the
 * group it was in, and every thread of the process looks its group up again
 * (the others are held by the single-threading of the move).  The groups of
 * the old chain stay alive: the new domain is below them.
 */
void
rdom_cpu_moved(struct proc *p)
{
	struct td_rdomcpu *tr;
	struct thread *td;
	struct rdom_cpu *g;
	bool wake;

	if (atomic_load_int(&rdom_cpu_nactive) == 0)
		return;
	td = curthread;
	if (td->td_proc == p) {
		tr = td_rdomcpu(td);
		wake = false;
		g = tr->rc_grp;
		spinlock_enter();
		if (g != NULL && tr->rc_t0 != 0) {
			rdc_charge(tr, g, sbinuptime(), true);
			wake = rdc_return(tr, g);
		}
		tr->rc_credit = 0;
		tr->rc_t0 = 0;
		(DPCPU_PTR(rdc_pc))->td = NULL;
		spinlock_exit();
		if (wake)
			wakeup(g);
	}
	FOREACH_THREAD_IN_PROC(p, td) {
		atomic_store_rel_int(&td_rdomcpu(td)->rc_resolved, 0);
		thread_lock(td);
		ast_sched_locked(td, TDA_RDOMCPU);
		thread_unlock(td);
	}
}

void
rdom_cpu_fill(struct rdom_cpu *g, struct rdom_state *st)
{
	uint64_t quota;

	if (g == NULL) {
		st->cpu_quota = RDOM_CPU_UNLIMITED;
		return;
	}
	quota = atomic_load_64(&g->quota);
	st->cpu_quota = quota;
	st->cpu_period = quota == RDOM_CPU_UNLIMITED ? 0 :
	    atomic_load_64(&g->period);
	st->cpu_usage_ns = atomic_load_64(&g->usage);
	st->cpu_nr_periods = atomic_load_64(&g->nr_periods);
	st->cpu_nr_throttled = atomic_load_64(&g->nr_throttled);
	st->cpu_throttled_ns = atomic_load_64(&g->throttled_ns);
	st->cpu_overdraw_max_ns = atomic_load_64(&g->overdraw_max);
}

#ifdef RDOM_FAULT_INJECTION
/* A draw with no thread behind it, for the early-wake case. */
static struct td_rdomcpu rdc_phantom;
static struct mtx rdc_phantom_mtx;
MTX_SYSINIT(rdc_phantom, &rdc_phantom_mtx, "rdom cpu phantom", MTX_DEF);

int
rdom_faultinj_cpu_op(struct rdom *rd, struct rdom_test_cpu *req)
{
	struct rdom_cpu *g;
	uint64_t w;
	bool wake;

	g = rdom_cpu_get(rd);
	switch (req->op) {
	case RDOM_TEST_CPU_STATE:
		req->hooks = atomic_load_64(&rdc_hooks);
		req->hook_charges = atomic_load_64(&rdc_hook_charges);
		if (g == NULL) {
			req->epoch = req->parked = 0;
			req->used = req->chunk = req->armed = 0;
			req->quota = RDOM_CPU_UNLIMITED;
			return (0);
		}
		w = atomic_load_64(&g->bw);
		req->epoch = bw_epoch(w);
		req->used = bw_used(w);
		req->parked = atomic_load_int(&g->parked);
		req->quota = atomic_load_64(&g->quota);
		req->chunk = atomic_load_64(&g->chunk);
		req->armed = atomic_load_int(&g->armed);
		return (0);
	case RDOM_TEST_CPU_ROLLOVER:
		if (g == NULL || atomic_load_64(&g->quota) ==
		    RDOM_CPU_UNLIMITED)
			return (ENXIO);
		mtx_lock(&g->lock);
		/* Pretend the boundary is now: move the grid to this instant. */
		atomic_store_64((volatile uint64_t *)&g->epoch_start,
		    (uint64_t)(sbinuptime() -
		    nstosbt(atomic_load_64(&g->period))));
		rdc_rollover(g);
		mtx_unlock(&g->lock);
		return (0);
	case RDOM_TEST_CPU_RESERVE:
		if (g == NULL || atomic_load_64(&g->quota) ==
		    RDOM_CPU_UNLIMITED)
			return (ENXIO);
		mtx_lock(&rdc_phantom_mtx);
		/* a draw an earlier case left is not returned: it is that group's */
		rdc_phantom.rc_grp = g;
		rdc_phantom.rc_credit = 0;
		w = rdc_acquire(&rdc_phantom, g) ? rdc_phantom.rc_credit : 0;
		mtx_unlock(&rdc_phantom_mtx);
		return (w != 0 ? 0 : EAGAIN);
	case RDOM_TEST_CPU_RETURN:
		mtx_lock(&rdc_phantom_mtx);
		g = rdc_phantom.rc_grp;
		wake = g != NULL && rdc_return(&rdc_phantom, g);
		mtx_unlock(&rdc_phantom_mtx);
		if (wake)
			wakeup(g);
		return (g != NULL ? 0 : ENXIO);
	default:
		return (EINVAL);
	}
}
#endif

static void
rdc_init(void *unused __unused)
{
	int cpu;

	CPU_FOREACH(cpu)
		callout_init(&(DPCPU_ID_PTR(cpu, rdc_pc))->co, 1);
	ast_register(TDA_RDOMCPU, ASTR_ASTF_REQUIRED, 0, ast_rdomcpu);
}
SYSINIT(rdom_cpu, SI_SUB_KICK_SCHEDULER, SI_ORDER_ANY, rdc_init, NULL);
