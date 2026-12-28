/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

/*
 * Resource domains: CPU bandwidth (rdom(4), slices E2 and E2N; design
 * rdom-e2-cpu-quota.md).
 *
 * A domain with a quota (nanoseconds per period) bounds the CPU time that
 * the threads of its members, descendant domains included, may consume per
 * period.  Only the ULE scheduler is hooked.  Quotas nest: the effective
 * quota of a thread is the least over the limited domains on its chain (at
 * most RDOM_CPU_NEST_MAX), and the thread keeps one credit at each level.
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
 * Levels.  A thread draws at every level of its chain, innermost first, all
 * or nothing: a refusal at one level returns what was drawn at the inner ones
 * and the thread parks on the group that refused.  A run is charged to every
 * level, and every level returns its own credit with its own epoch test, so
 * the protocol of one group is repeated, not changed, at each level.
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
#ifdef RDOM_FAULT_INJECTION
static void rdc_phantom_forget(struct rdom_cpu *g);
#endif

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
	/* whose parked threads to wake at the next switch in */
	struct rdom_cpu	*wake[RDOM_CPU_NEST_MAX];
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

/*
 * The groups whose parked threads a return made runnable.  The caller wakes
 * them where it may (a scheduler hook defers them to the next switch in).
 */
struct rdc_wake {
	struct rdom_cpu	*g[RDOM_CPU_NEST_MAX];
	u_int		n;
};

static void
rdc_wake_add(struct rdc_wake *w, struct rdom_cpu *g)
{
	u_int i;

	for (i = 0; i < w->n; i++)
		if (w->g[i] == g)
			return;
	w->g[w->n++] = g;
}

static void
rdc_wake_run(struct rdc_wake *w)
{
	u_int i;

	for (i = 0; i < w->n; i++)
		wakeup(w->g[i]);
	w->n = 0;
}

/* Hand the wakes to the next switch in on this CPU (a slot is not reused). */
static void
rdc_wake_defer(struct rdc_pc *pc, struct rdc_wake *w)
{
	u_int i, j;

	for (i = 0; i < w->n; i++) {
		for (j = 0; j < RDOM_CPU_NEST_MAX; j++) {
			if (pc->wake[j] == w->g[i])
				break;
			if (pc->wake[j] == NULL) {
				pc->wake[j] = w->g[i];
				break;
			}
		}
	}
	w->n = 0;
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
 * Charge the time a thread ran to one level.  Within the credit and epoch of
 * the level the time is already counted in used; beyond it, or in a later
 * epoch, it is debt.  A credit of a past epoch is void (its reservation went
 * with the epoch) and only the time since the boundary is charged to the new
 * one.
 */
static void
rdc_charge_lvl(struct td_rdomcpu_lvl *l, uint64_t ran, sbintime_t now,
    bool canarm)
{
	struct rdom_cpu *g;
	uint64_t w, d, since;

	g = l->lv_grp;
	atomic_add_64(&g->usage, ran);
	SDT_PROBE3(rdom, , , cpu__charge, g, ran, l->lv_credit);
	w = atomic_load_64(&g->bw);
	if (l->lv_epoch == bw_epoch(w) || RDC_MUT(RDOM_CMUT_HONOR_STALE)) {
		if (ran <= l->lv_credit) {
			l->lv_credit -= ran;
			return;
		}
		d = ran - l->lv_credit;
	} else {
		since = sbt2ns_up(now -
		    (sbintime_t)atomic_load_64((volatile uint64_t *)
		    &g->epoch_start));
		d = ran < since ? ran : since;
	}
	l->lv_credit = 0;
	if (d != 0)
		rdc_add_debt(g, d, canarm);
}

/*
 * Charge the time the thread has run since its cursor: one run, charged to
 * every level of its chain.
 */
static void
rdc_charge(struct td_rdomcpu *tr, sbintime_t now, bool canarm)
{
	uint64_t ran;
	u_int i;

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
	if (RDC_MUT(RDOM_CMUT_HALF_CHARGE))
		ran /= 2;
	RDC_HOOK_CHARGE();
	for (i = 0; i < tr->rc_n; i++)
		rdc_charge_lvl(&tr->rc_lv[i], ran, now, canarm);
}

/*
 * Draw a credit of at most cap at one level.  False if the level is out of
 * budget.  A level whose quota is gone meters nothing: no credit, true.
 */
static bool
rdc_draw_lvl(struct td_rdomcpu_lvl *l, uint64_t cap)
{
	struct rdom_cpu *g;
	uint64_t quota, w, u, c;

	g = l->lv_grp;
	l->lv_credit = 0;
	quota = atomic_load_64(&g->quota);
	if (quota == RDOM_CPU_UNLIMITED)
		return (true);
	w = atomic_load_64(&g->bw);
	for (;;) {
		u = bw_used(w);
		if (u >= quota)
			return (false);
		c = quota - u;
		if (c > cap)
			c = cap;
		if (atomic_fcmpset_64(&g->bw, &w, bw_pack(bw_epoch(w), u + c)))
			break;
	}
	atomic_thread_fence_seq_cst();
	l->lv_credit = c;
	l->lv_epoch = bw_epoch(w);
	if (atomic_load_int(&g->armed) == 0)
		rdc_period_start(g);
	return (true);
}

/*
 * Return the credit of one level that the thread did not use.  The group is
 * added to wk if a parked thread should be woken because the budget is
 * available again: the caller wakes where it may (a scheduler hook defers it
 * to the next switch in).
 */
static void
rdc_return_lvl(struct td_rdomcpu_lvl *l, struct rdc_wake *wk)
{
	struct rdom_cpu *g;
	uint64_t c, w, u;

	g = l->lv_grp;
	c = l->lv_credit;
	l->lv_credit = 0;
	if (c == 0)
		return;
	w = atomic_load_64(&g->bw);
	do {
		if (bw_epoch(w) != l->lv_epoch)
			return;		/* the epoch took the reservation */
		u = bw_used(w);
		KASSERT(u >= c, ("rdom cpu %p: returning %ju of %ju used", g,
		    (uintmax_t)c, (uintmax_t)u));
		u = u >= c ? u - c : 0;
	} while (!atomic_fcmpset_64(&g->bw, &w, bw_pack(bw_epoch(w), u)));
	/* The budget is published before the park is looked at (see the park). */
	atomic_thread_fence_seq_cst();
	if (RDC_MUT(RDOM_CMUT_NO_RETURN_WAKE))
		return;
	if (atomic_load_int(&g->parked) != 0 && !rdc_throttled(g))
		rdc_wake_add(wk, g);
}

static void
rdc_return(struct td_rdomcpu *tr, struct rdc_wake *wk)
{
	u_int i;

	for (i = 0; i < tr->rc_n; i++)
		rdc_return_lvl(&tr->rc_lv[i], wk);
}

/*
 * Draw a credit at every level, innermost first, all or nothing.  The thread
 * holds no credit on entry.  A draw is at most the least chunk of the limited
 * levels, and at most what an inner level granted, so an outer level is not
 * asked for more than the thread can use before its least credit ends.  NULL
 * if every level granted; otherwise the group that refused, with what the
 * inner levels granted returned (their wakes in wk).
 */
static struct rdom_cpu *
rdc_acquire(struct td_rdomcpu *tr, struct rdc_wake *wk)
{
	struct td_rdomcpu_lvl *l;
	struct rdom_cpu *g;
	uint64_t cap, ch;
	u_int i, j;

	cap = UINT64_MAX;
	for (i = 0; i < tr->rc_n; i++) {
		l = &tr->rc_lv[i];
		l->lv_credit = 0;
		if (atomic_load_64(&l->lv_grp->quota) != RDOM_CPU_UNLIMITED) {
			ch = atomic_load_64(&l->lv_grp->chunk);
			if (ch < cap)
				cap = ch;
		}
	}
	for (i = 0; i < tr->rc_n; i++) {
		l = &tr->rc_lv[i];
		if (!rdc_draw_lvl(l, cap)) {
			g = l->lv_grp;
			for (j = 0; j < i; j++) {
				/* the mutation forgets the credit instead */
				if (RDC_MUT(RDOM_CMUT_NO_ROLLBACK))
					tr->rc_lv[j].lv_credit = 0;
				else
					rdc_return_lvl(&tr->rc_lv[j], wk);
			}
			return (g);
		}
		if (l->lv_credit != 0 && l->lv_credit < cap)
			cap = l->lv_credit;
	}
	return (NULL);
}

/*
 * Arm the expiry timer of this CPU for the end of the thread's least credit,
 * or let a pending one lapse if it holds none.  The caller cannot be
 * preempted (interrupts off or in a hook).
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

static void
rdc_arm(struct thread *td, struct td_rdomcpu *tr)
{
	uint64_t c, m;
	u_int i;

	m = 0;
	for (i = 0; i < tr->rc_n; i++) {
		c = tr->rc_lv[i].lv_credit;
		if (c != 0 && (m == 0 || c < m))
			m = c;
	}
	if (m != 0)
		rdc_arm_ns(td, tr, m);
	else
		(DPCPU_PTR(rdc_pc))->td = NULL;
}

/*
 * The credit of the thread running on this CPU is spent (direct callout,
 * interrupt context).  Charge it and draw the next at every level; out of
 * budget, send the thread to the park at its return to user mode, which the
 * return from this interrupt reaches if it was in user mode.
 */
static void
rdc_expire(void *arg __unused)
{
	struct rdc_pc *pc;
	struct td_rdomcpu *tr;
	struct rdc_wake wk;
	struct rdom_cpu *g;
	struct thread *td;

	pc = DPCPU_PTR(rdc_pc);
	td = curthread;
	if (pc->td != td)
		return;			/* the thread it was armed for left */
	tr = td_rdomcpu(td);
	if (tr->rc_n == 0) {
		pc->td = NULL;
		return;
	}
#ifdef RDOM_FAULT_INJECTION
	if (atomic_load_int(&rdom_faultinj_cpu_hold) != 0)
		return;
#endif
	wk.n = 0;
	rdc_charge(tr, sbinuptime(), true);
	rdc_return(tr, &wk);
	g = rdc_acquire(tr, &wk);
	if (g == NULL)
		rdc_arm(td, tr);
	else {
		pc->td = NULL;
		SDT_PROBE2(rdom, , , cpu__throttle, g, 0);
		thread_lock(td);
		ast_sched_locked(td, TDA_RDOMCPU);
		thread_unlock(td);
	}
	rdc_wake_run(&wk);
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

	tr->rc_n = 0;
	tr->rc_t0 = 0;
}

void
rdom_cpu_switchout(struct thread *td)
{
	struct rdc_pc *pc;
	struct td_rdomcpu *tr;
	struct rdc_wake wk;

	RDC_HOOK();
	pc = DPCPU_PTR(rdc_pc);
	if (pc->td == td)
		pc->td = NULL;
	tr = td_rdomcpu(td);
	if (tr->rc_n == 0)
		return;
#ifdef RDOM_FAULT_INJECTION
	if (tr->rc_parking != 0)
		pc->parks++;	/* it sleeps: told at the next switch in */
#endif
	if (tr->rc_t0 == 0)
		return;
	wk.n = 0;
	rdc_charge(tr, sbinuptime(), false);
	rdc_return(tr, &wk);
	rdc_wake_defer(pc, &wk);	/* woken by the next thread in */
	tr->rc_t0 = 0;
}

void
rdom_cpu_switchin(struct thread *td)
{
	struct rdc_pc *pc;
	struct td_rdomcpu *tr;
	struct rdc_wake wk;
	struct rdom_cpu *g;
	u_int i;

	RDC_HOOK();
	pc = DPCPU_PTR(rdc_pc);
	for (i = 0; i < RDOM_CPU_NEST_MAX; i++) {
		if ((g = pc->wake[i]) != NULL) {
			pc->wake[i] = NULL;
			wakeup(g);
		}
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
	 * groups.  It goes on with the groups it has until the AST looks again.
	 */
	if (atomic_load_int(&tr->rc_resolved) == 0)
		rdc_flag_ast(td);
	if (tr->rc_n == 0)
		return;
	tr->rc_t0 = sbinuptime();
	wk.n = 0;
	if (rdc_acquire(tr, &wk) != NULL)
		rdc_flag_ast(td);
	else
		rdc_arm(td, tr);
	rdc_wake_run(&wk);
}

/* A new thread starts to run (fork_exit()): resolve its groups at once. */
void
rdom_cpu_fork_exit(struct thread *td)
{
	struct rdom_cpu *w[RDOM_CPU_NEST_MAX];
	struct rdc_pc *pc;
	u_int i;

	RDC_HOOK();
	/*
	 * This thread does not come in through mi_switch(): a wake the switch
	 * out before it left for it is told here.
	 */
	critical_enter();
	pc = DPCPU_PTR(rdc_pc);
	for (i = 0; i < RDOM_CPU_NEST_MAX; i++) {
		w[i] = pc->wake[i];
		pc->wake[i] = NULL;
	}
	critical_exit();
	for (i = 0; i < RDOM_CPU_NEST_MAX; i++)
		if (w[i] != NULL)
			wakeup(w[i]);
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
 * Resolve the thread's groups: the quota domains on its process's chain,
 * innermost first.  The process lock holds p_rdom and the domains it pins
 * still.  A thread whose chain is unchanged keeps its credits and its
 * cursor.  One whose chain changed is paid for what it ran, at the old levels
 * it had, and given those credits back; the new levels start at its next
 * draw.  The old groups are alive: the thread is a member of a domain at or
 * below every one of them, and a domain is freed with no member.
 * rc_resolved is set under the process lock, which is what the events that
 * clear it hold.
 */
static void
rdc_resolve(struct thread *td, struct td_rdomcpu *tr)
{
	struct rdom_cpu *ng[RDOM_CPU_NEST_MAX];
	struct rdc_wake wk;
	struct proc *p;
	u_int i, j, n;
	bool same;

	if (atomic_load_acq_int(&tr->rc_resolved) != 0)
		return;
	p = td->td_proc;
	n = 0;
	wk.n = 0;
	PROC_LOCK(p);
	if ((p->p_flag & P_SYSTEM) == 0) {
		n = rdom_cpu_chain(p->p_rdom, ng, RDOM_CPU_NEST_MAX);
		/* a group whose quota is gone meters nothing: left out */
		for (i = j = 0; i < n; i++)
			if (atomic_load_64(&ng[i]->quota) != RDOM_CPU_UNLIMITED)
				ng[j++] = ng[i];
		n = j;
	}
	spinlock_enter();
	same = n == tr->rc_n;
	for (i = 0; same && i < n; i++)
		same = ng[i] == tr->rc_lv[i].lv_grp;
	if (!same) {
		if (tr->rc_n != 0 && tr->rc_t0 != 0) {
			rdc_charge(tr, sbinuptime(), true);
			rdc_return(tr, &wk);
		}
		for (i = 0; i < n; i++) {
			tr->rc_lv[i].lv_grp = ng[i];
			tr->rc_lv[i].lv_credit = 0;
			tr->rc_lv[i].lv_epoch = 0;
		}
		tr->rc_n = n;
		tr->rc_t0 = 0;
	}
	atomic_store_rel_int(&tr->rc_resolved, 1);
	spinlock_exit();
	PROC_UNLOCK(p);
	rdc_wake_run(&wk);
}

/*
 * The park.  A thread that cannot draw credit at some level sleeps on the
 * group that refused until its budget is back: the boundary of its period
 * (rdc_period()) or credit returned by a running thread, whichever comes
 * first.  A thread parked on a parent is parked for the threads of every
 * child.  The sleep is interruptible, so a signal that kills the process,
 * thread_single() (exec, exit, rdom_join(2), jail attach) and a debugger's
 * stop do not wait for the period.  A thread that leaves the park that way,
 * and so would run on without a credit, is given one tick of grace (no
 * reservation, all debt): its expiry then sends it back here if the group is
 * still out of budget.
 */
static void
rdc_grace(struct thread *td, struct td_rdomcpu *tr, struct rdom_cpu *g)
{
	struct rdc_wake wk;

	/*
	 * The switch in that ended the sleep may have drawn a credit at every
	 * level, the outer ones shared; give it back (epoch checked) rather
	 * than leave the reservation in used until the epoch ends.
	 */
	wk.n = 0;
	spinlock_enter();
	rdc_return(tr, &wk);
	tr->rc_t0 = sbinuptime();
	rdc_arm_ns(td, tr, g->tick);
	spinlock_exit();
	rdc_wake_run(&wk);
}

static void
ast_rdomcpu(struct thread *td, int tda)
{
	struct td_rdomcpu *tr;
	struct rdc_wake wk;
	struct rdom_cpu *g;
	sbintime_t t1;
	int error, flags;

	tr = td_rdomcpu(td);
	for (;;) {
		rdc_resolve(td, tr);
		if (tr->rc_n == 0)
			return;
		/*
		 * Charge, return what is left, draw afresh at every level.  The
		 * thread cannot be switched out or interrupted by its own
		 * expiry timer in between.
		 */
		wk.n = 0;
		spinlock_enter();
		rdc_charge(tr, sbinuptime(), true);
		rdc_return(tr, &wk);
		g = rdc_acquire(tr, &wk);
		if (g == NULL)
			rdc_arm(td, tr);
		spinlock_exit();
		rdc_wake_run(&wk);
		if (g == NULL)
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
		/* Out of budget at g: sleep, unless the budget came back. */
		if (atomic_load_int(&g->armed) == 0)
			rdc_period_start(g);
		t1 = sbinuptime();
		/*
		 * Publish the park, then look at the budget: a thread that
		 * returns credit publishes the budget, then looks at the park
		 * (rdc_return_lvl()), and one of the two sees the other.
		 */
#ifdef RDOM_FAULT_INJECTION
		if (RDC_MUT(RDOM_CMUT_PARK_CHECK_FIRST)) {
			/*
			 * The order before the fix: look, then publish, with a
			 * gate between the two that a test holds shut.
			 */
			if (!rdc_throttled(g))
				continue;
			rdom_faultinj_cpu_park_seen();
			rdom_faultinj_cpu_park_gate();
			sleepq_lock(g);
			atomic_add_int(&g->parked, 1);
		} else
#endif
		{
			sleepq_lock(g);
			atomic_add_int(&g->parked, 1);
			atomic_thread_fence_seq_cst();
			if (!rdc_throttled(g)) {
				atomic_subtract_int(&g->parked, 1);
				sleepq_release(g);
				continue;
			}
#ifdef RDOM_FAULT_INJECTION
			rdom_faultinj_cpu_park_seen();
#endif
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
		 * slept, and only the thread itself changes its levels.
		 */
		if (error != 0) {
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

#ifdef RDOM_FAULT_INJECTION
	rdc_phantom_forget(g);
#endif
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
 * Every thread of the domain and below gets the AST that resolves its groups
 * again: a thread that is running resolves them at its next return to user
 * mode, a sleeping one at its next switch in.  A new quota also needs every
 * member thread to be timeshare (classcheck); the class checks and
 * rdom_cpu_class_ok() are ordered by the process lock.
 */
static int
rdc_scan(struct rdom *rd, bool classcheck)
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
			if (classcheck && td->td_pri_class != PRI_TIMESHARE)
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

/*
 * The quota is gone: let every parked thread go, void every credit and have
 * the threads of the domain and below drop the group at their next return to
 * user mode (they would otherwise be charged to it for as long as any quota
 * exists).
 */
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
	(void)rdc_scan(rd, false);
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
	if ((sched_capabilities() & SCHED_CAP_RDOM_CPU) == 0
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
	error = rdc_scan(rd, true);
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
	struct rdom_cpu *g;
	struct proc *p;

	if (RTP_PRIO_BASE(type) == RTP_PRIO_NORMAL ||
	    __predict_true(atomic_load_int(&rdom_cpu_nactive) == 0))
		return (true);
	p = td->td_proc;
	if ((p->p_flag & P_SYSTEM) != 0 || RDC_MUT(RDOM_CMUT_NO_CLASS_GATE))
		return (true);
	PROC_LOCK_ASSERT(p, MA_OWNED);
	return (rdom_cpu_chain(p->p_rdom, &g, 1) == 0);
}

/*
 * A process whose thread is not timeshare does not enter a limited chain.  A
 * class change racing with the commit of rdom_join(2) is stopped by the check
 * its commit repeats under this lock; one racing with a jail attach, whose
 * commit cannot be refused, is left to the gate above: the thread is charged
 * and parked like any other.
 */
int
rdom_cpu_member_ok_locked(struct proc *p, struct rdom *tgt)
{
	struct rdom_cpu *g;
	struct thread *td;
	int error;

	PROC_LOCK_ASSERT(p, MA_OWNED);
	if (tgt == NULL || atomic_load_int(&rdom_cpu_nactive) == 0 ||
	    (p->p_flag & P_SYSTEM) != 0 || rdom_cpu_chain(tgt, &g, 1) == 0)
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
 * groups it was charged to, and every thread of the process looks its groups
 * up again (the others are held by the single-threading of the move).  The
 * groups of the old chain stay alive: the new domain is below them.
 */
void
rdom_cpu_moved(struct proc *p)
{
	struct td_rdomcpu *tr;
	struct rdc_wake wk;
	struct thread *td;
	u_int i;

	if (atomic_load_int(&rdom_cpu_nactive) == 0)
		return;
	td = curthread;
	if (td->td_proc == p) {
		tr = td_rdomcpu(td);
		wk.n = 0;
		spinlock_enter();
		if (tr->rc_n != 0 && tr->rc_t0 != 0) {
			rdc_charge(tr, sbinuptime(), true);
			rdc_return(tr, &wk);
		}
		for (i = 0; i < tr->rc_n; i++)
			tr->rc_lv[i].lv_credit = 0;
		tr->rc_t0 = 0;
		(DPCPU_PTR(rdc_pc))->td = NULL;
		spinlock_exit();
		rdc_wake_run(&wk);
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

/* The group is being freed: the phantom must not return into it later. */
static void
rdc_phantom_forget(struct rdom_cpu *g)
{

	mtx_lock(&rdc_phantom_mtx);
	if (rdc_phantom.rc_n != 0 && rdc_phantom.rc_lv[0].lv_grp == g)
		rdc_phantom.rc_n = 0;
	mtx_unlock(&rdc_phantom_mtx);
}

int
rdom_faultinj_cpu_op(struct rdom *rd, struct rdom_test_cpu *req)
{
	struct rdc_wake wk;
	struct rdom_cpu *g;
	uint64_t w;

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
		rdc_phantom.rc_n = 1;
		rdc_phantom.rc_lv[0].lv_grp = g;
		w = rdc_draw_lvl(&rdc_phantom.rc_lv[0],
		    atomic_load_64(&g->chunk)) ?
		    rdc_phantom.rc_lv[0].lv_credit : 0;
		mtx_unlock(&rdc_phantom_mtx);
		return (w != 0 ? 0 : EAGAIN);
	case RDOM_TEST_CPU_RETURN:
		wk.n = 0;
		mtx_lock(&rdc_phantom_mtx);
		/* it returns into the group of the domain named, and no other */
		if (g == NULL || rdc_phantom.rc_n == 0 ||
		    rdc_phantom.rc_lv[0].lv_grp != g) {
			mtx_unlock(&rdc_phantom_mtx);
			return (ENXIO);
		}
		rdc_return_lvl(&rdc_phantom.rc_lv[0], &wk);
		mtx_unlock(&rdc_phantom_mtx);
		rdc_wake_run(&wk);
		return (0);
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
