/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * The coalition core in base (kernel-identity-and-coalitions.md section 5,
 * slice C1; sys/coalition.h).
 *
 * A process belongs to at most one coalition.  It is linked by fork (into
 * its parent's coalition, at the point that makes the child visible) or by
 * a first ENLIST or JOIN made before its first exec, and stays a member
 * until it is reaped: a zombie keeps p_coalition and its reference, so it
 * can still be attributed.  It never changes coalition and no route
 * detaches it.
 *
 * Fork admission (fork1(), beside racct_proc_fork()) refuses EAGAIN unless
 * the coalition is ACTIVE and otherwise reserves cc_pending_forks; the link
 * (do_fork(), after PRS_NORMAL, both process locks held) turns the
 * reservation into membership.  A coalition whose termination was requested
 * between the two still links the child, marked as already reached by the
 * current walk, and the link kills it before it runs any user code.
 *
 * Termination (5.3) walks the live members under cc_mtx with an epoch:
 * each step marks the head with the walk's epoch, moves it to the tail,
 * copies its pid and p_uniqueid, drops cc_mtx, re-finds the process by pid,
 * proves it by p_uniqueid and signals it.  A newer walk makes an older one
 * return; SIGKILL is never downgraded by a later, weaker request.
 *
 * Locks: the plane's co_sx, then PROC_LOCK, then cc_mtx.  cc_mtx is a leaf:
 * no other lock is taken and no signal is sent while it is held.  No global
 * lock exists: a fork of a process in no coalition reads p_coalition once
 * and takes nothing.
 */

#include <sys/cdefs.h>
#include "opt_coalition.h"

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/coalition.h>
#include <sys/kernel.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mutex.h>
#include <sys/proc.h>
#include <sys/refcount.h>
#include <sys/resourcevar.h>
#include <sys/sdt.h>
#include <sys/signalvar.h>
#include <sys/sysctl.h>

#include <machine/atomic.h>

#include <vm/vm.h>
#include <vm/vm_param.h>
#include <vm/pmap.h>
#include <vm/vm_map.h>

SDT_PROVIDER_DEFINE(coalition);
SDT_PROBE_DEFINE2(coalition, , , admit__refused, "pid_t", "uint64_t");
SDT_PROBE_DEFINE3(coalition, , , link, "pid_t", "uint64_t", "int");
SDT_PROBE_DEFINE3(coalition, , , walk__signal, "pid_t", "int", "uint64_t");
SDT_PROBE_DEFINE2(coalition, , , leader__exit, "pid_t", "uint64_t");
SDT_PROBE_DEFINE2(coalition, , , exit, "pid_t", "uint64_t");
SDT_PROBE_DEFINE2(coalition, , , reap, "pid_t", "uint64_t");
SDT_PROBE_DEFINE2(coalition, , , terminate__request, "uint64_t", "u_int");

static MALLOC_DEFINE(M_COALITION_CORE, "coalition_core",
    "coalition core snapshots");

static const struct coalition_core_ops *coalition_ops;
static volatile uint64_t coalition_next_id = 1;	/* 0 is never issued */

#ifdef COALITION_TEST_HOOKS
static void	coalition_test_park_link(struct proc *p1);
static void	coalition_test_park_walk(pid_t pid);
#endif

void
coalition_core_register(const struct coalition_core_ops *ops)
{

	KASSERT(coalition_ops == NULL, ("coalition core: second plane"));
	coalition_ops = ops;
}

void
coalition_core_init(struct coalition_core *cc)
{

	mtx_init(&cc->cc_mtx, "coalition core", NULL, MTX_DEF);
	TAILQ_INIT(&cc->cc_procs);
	refcount_init(&cc->cc_refcount, 1);
	cc->cc_state = COALITION_CORE_ACTIVE;
	cc->cc_id = atomic_fetchadd_64(&coalition_next_id, 1);
}

void
coalition_core_ref(struct coalition_core *cc)
{

	refcount_acquire(&cc->cc_refcount);
}

void
coalition_core_rel(struct coalition_core *cc)
{
	struct coalition_core *parent;

	if (!refcount_release(&cc->cc_refcount))
		return;
	KASSERT(TAILQ_EMPTY(&cc->cc_procs) && cc->cc_live == 0 &&
	    cc->cc_zombies == 0 && cc->cc_pending_forks == 0,
	    ("coalition core %ju freed with members", (uintmax_t)cc->cc_id));
	/*
	 * The responsible edge goes last.  Chains are acyclic (checked when
	 * the edge is set), so the recursion is bounded by the chain limit.
	 */
	parent = cc->cc_responsible;
	cc->cc_responsible = NULL;
	mtx_destroy(&cc->cc_mtx);
	coalition_ops->cco_free(cc);
	if (parent != NULL)
		coalition_core_rel(parent);
}

/* TERMINATED once no live member and no admitted fork remains. */
static void
coalition_core_settle_locked(struct coalition_core *cc)
{

	mtx_assert(&cc->cc_mtx, MA_OWNED);
	if (cc->cc_state == COALITION_CORE_TERMINATE_REQUESTED &&
	    cc->cc_live == 0 && cc->cc_pending_forks == 0)
		cc->cc_state = COALITION_CORE_TERMINATED;
}

/*
 * Link p into cc.  The caller holds PROC_LOCK(p) and cc_mtx and has made
 * the reference this membership owns.  walk is the epoch p counts as
 * already reached by.
 */
static void
coalition_core_link_locked(struct coalition_core *cc, struct proc *p,
    uint64_t walk)
{

	PROC_LOCK_ASSERT(p, MA_OWNED);
	mtx_assert(&cc->cc_mtx, MA_OWNED);
	KASSERT(p->p_coalition == NULL, ("pid %d linked twice", p->p_pid));
	TAILQ_INSERT_TAIL(&cc->cc_procs, p, p_coalition_link);
	p->p_coal_walk = walk;
	cc->cc_live++;
	cc->cc_tasks_started++;
	/* Released for coalition_fork_admit()'s unlocked read. */
	atomic_store_rel_ptr((volatile uintptr_t *)&p->p_coalition,
	    (uintptr_t)cc);
}

/*
 * ENLIST of a process descriptor's process, held by the caller.  The
 * target must be in no coalition and must not have exec'd (SQ1: the
 * launcher enlists the child it just forked).
 */
int
coalition_core_enlist(struct coalition_core *cc, struct proc *p)
{
	int error;

	error = 0;
	PROC_LOCK(p);
	if ((p->p_flag & P_WEXIT) != 0 || p->p_state != PRS_NORMAL)
		error = ESRCH;
	else if (p->p_coalition != NULL ||
	    (p->p_flag & (P_EXEC | P_INEXEC)) != 0)
		error = EBUSY;
	else {
		mtx_lock(&cc->cc_mtx);
		if (cc->cc_state != COALITION_CORE_ACTIVE)
			error = ESHUTDOWN;
		else {
			refcount_acquire(&cc->cc_refcount);
			coalition_core_link_locked(cc, p, 0);
		}
		mtx_unlock(&cc->cc_mtx);
	}
	PROC_UNLOCK(p);
	if (error == 0)
		SDT_PROBE3(coalition, , , link, p->p_pid, cc->cc_id, 0);
	return (error);
}

/* JOIN: the calling process, in no coalition, before its first exec. */
int
coalition_core_join(struct coalition_core *cc, struct thread *td)
{
	struct proc *p;
	int error;

	p = td->td_proc;
	error = 0;
	PROC_LOCK(p);
	if (p->p_coalition != NULL || (p->p_flag & (P_EXEC | P_INEXEC)) != 0)
		error = EBUSY;
	else {
		mtx_lock(&cc->cc_mtx);
		if (cc->cc_state != COALITION_CORE_ACTIVE)
			error = ESHUTDOWN;
		else {
			refcount_acquire(&cc->cc_refcount);
			coalition_core_link_locked(cc, p, 0);
		}
		mtx_unlock(&cc->cc_mtx);
	}
	PROC_UNLOCK(p);
	if (error == 0)
		SDT_PROBE3(coalition, , , link, p->p_pid, cc->cc_id, 0);
	return (error);
}

/*
 * Stop taking members.  Returns true for the call that left ACTIVE.  Every
 * request (TERMINATE, GRACEFUL, deadline, leader exit, last close) comes
 * here before any walk.
 */
bool
coalition_core_request_terminate(struct coalition_core *cc)
{
	bool first;

	mtx_lock(&cc->cc_mtx);
	first = cc->cc_state == COALITION_CORE_ACTIVE;
	if (first)
		cc->cc_state = COALITION_CORE_TERMINATE_REQUESTED;
	coalition_core_settle_locked(cc);
	mtx_unlock(&cc->cc_mtx);
	if (first)
		SDT_PROBE2(coalition, , , terminate__request, cc->cc_id,
		    cc->cc_live);
	return (first);
}

/*
 * The walk's signal: SIGKILL dominates; between two other signals the
 * newer request wins.
 */
static int
coalition_walk_signal(int current, int requested)
{

	return (current == SIGKILL ? SIGKILL : requested);
}

/*
 * Signal every live member once (5.3).  The caller requested termination
 * first, so no member can be added while this runs: a late fork link marks
 * its child with the current epoch and kills it itself.  Runs where it may
 * sleep (pfind_any() takes the pid hash lock).  A walk run by a member
 * signals its own process; the signal is delivered when its system call
 * returns.
 */
void
coalition_core_walk(struct coalition_core *cc, int sig)
{
	struct proc *p;
	uint64_t e, uniqueid;
	pid_t pid;
	int s;

	KASSERT(sig > 0 && sig < NSIG, ("coalition walk signal %d", sig));
	mtx_lock(&cc->cc_mtx);
	KASSERT(cc->cc_state != COALITION_CORE_ACTIVE,
	    ("coalition %ju walked while ACTIVE", (uintmax_t)cc->cc_id));
	e = ++cc->cc_walk_epoch;
	cc->cc_walk_sig = coalition_walk_signal(cc->cc_walk_sig, sig);
	for (;;) {
		/* A newer walk carries the later decision to every member. */
		if (cc->cc_walk_epoch != e)
			break;
		p = TAILQ_FIRST(&cc->cc_procs);
		if (p == NULL || p->p_coal_walk >= e)
			break;
		p->p_coal_walk = e;
		TAILQ_REMOVE(&cc->cc_procs, p, p_coalition_link);
		TAILQ_INSERT_TAIL(&cc->cc_procs, p, p_coalition_link);
		/* Immutable after fork; p stays allocated while listed. */
		pid = p->p_pid;
		uniqueid = p->p_uniqueid;
		s = cc->cc_walk_sig;
		mtx_unlock(&cc->cc_mtx);
#ifdef COALITION_TEST_HOOKS
		coalition_test_park_walk(pid);
#endif
		p = pfind_any(pid);
		if (p != NULL) {
			if (p->p_uniqueid == uniqueid && p->p_coalition == cc &&
			    (p->p_flag & P_WEXIT) == 0) {
				SDT_PROBE3(coalition, , , walk__signal, pid, s,
				    e);
				kern_psignal(p, s);
			}
			PROC_UNLOCK(p);
		}
		mtx_lock(&cc->cc_mtx);
	}
	mtx_unlock(&cc->cc_mtx);
}

/* Whether the coalition still takes members (no termination requested). */
bool
coalition_core_active(struct coalition_core *cc)
{
	bool active;

	mtx_lock(&cc->cc_mtx);
	active = cc->cc_state == COALITION_CORE_ACTIVE;
	mtx_unlock(&cc->cc_mtx);
	return (active);
}

void
coalition_core_counts(struct coalition_core *cc,
    struct coalition_core_counts *out)
{

	mtx_lock(&cc->cc_mtx);
	out->ccc_state = cc->cc_state;
	out->ccc_live = cc->cc_live;
	out->ccc_zombies = cc->cc_zombies;
	out->ccc_pending_forks = cc->cc_pending_forks;
	out->ccc_leader_pid = cc->cc_leader_pid;
	mtx_unlock(&cc->cc_mtx);
}

/* User and system time from summed runtime and ticks, as calcru1(). */
static void
coalition_rux_times(const struct coalition_core *cc, uint64_t *up,
    uint64_t *sp)
{
	uint64_t ut, st, it, tt, tu;

	ut = cc->cc_uticks;
	st = cc->cc_sticks;
	it = cc->cc_iticks;
	tt = ut + st + it;
	if (tt == 0) {
		st = 1;
		tt = 1;
	}
	tu = cputick2usec(cc->cc_runtime);
	*up = (uint64_t)(((unsigned __int128)tu * ut) / tt);
	*sp = (uint64_t)(((unsigned __int128)tu * st) / tt);
}

struct coalition_snap {
	pid_t		cs_pid;
	uint64_t	cs_uniqueid;
};

/*
 * RUSAGE: the live members' current usage, read as the walk reads its
 * members (pid and uniqueid copied under cc_mtx, the process re-found and
 * proved without it), plus the reaped members' accumulated usage.  A member
 * that exits meanwhile is skipped; it is counted when it is reaped.
 */
void
coalition_core_usage(struct coalition_core *cc,
    struct coalition_core_usage *out)
{
	struct coalition_snap *snap;
	struct rusage ru;
	struct timeval ut, st;
	struct proc *p;
	struct vmspace *vm;
	uint64_t uu, su;
	u_int i, n, cap;

	memset(out, 0, sizeof(*out));
	snap = NULL;
	cap = 0;
	mtx_lock(&cc->cc_mtx);
	while (cc->cc_live > cap) {
		cap = cc->cc_live;
		mtx_unlock(&cc->cc_mtx);
		free(snap, M_COALITION_CORE);
		snap = malloc(sizeof(*snap) * cap, M_COALITION_CORE, M_WAITOK);
		mtx_lock(&cc->cc_mtx);
	}
	n = 0;
	TAILQ_FOREACH(p, &cc->cc_procs, p_coalition_link) {
		snap[n].cs_pid = p->p_pid;
		snap[n].cs_uniqueid = p->p_uniqueid;
		n++;
	}
	coalition_rux_times(cc, &uu, &su);
	out->ccu_user_usec = uu;
	out->ccu_sys_usec = su;
	out->ccu_inblock = cc->cc_ru.ru_inblock;
	out->ccu_oublock = cc->cc_ru.ru_oublock;
	out->ccu_majflt = cc->cc_ru.ru_majflt;
	out->ccu_minflt = cc->cc_ru.ru_minflt;
	out->ccu_zombies = cc->cc_zombies;
	out->ccu_tasks_started = cc->cc_tasks_started;
	out->ccu_tasks_exited = cc->cc_tasks_exited;
	mtx_unlock(&cc->cc_mtx);

	for (i = 0; i < n; i++) {
		p = pfind_any(snap[i].cs_pid);
		if (p == NULL)
			continue;
		if (p->p_uniqueid != snap[i].cs_uniqueid ||
		    p->p_coalition != cc || (p->p_flag & P_WEXIT) != 0) {
			PROC_UNLOCK(p);
			continue;
		}
		out->ccu_nprocs++;
		out->ccu_nthreads += p->p_numthreads;
		vm = p->p_vmspace;
		if ((p->p_flag & P_SYSTEM) == 0 && vm != NULL) {
			out->ccu_rss_bytes +=
			    (uint64_t)vmspace_resident_count(vm) * PAGE_SIZE;
			out->ccu_vsz_bytes += vm->vm_map.size;
		}
		rufetchcalc(p, &ru, &ut, &st);
		PROC_UNLOCK(p);
		out->ccu_user_usec += (uint64_t)ut.tv_sec * 1000000 +
		    ut.tv_usec;
		out->ccu_sys_usec += (uint64_t)st.tv_sec * 1000000 +
		    st.tv_usec;
		out->ccu_inblock += ru.ru_inblock;
		out->ccu_oublock += ru.ru_oublock;
		out->ccu_majflt += ru.ru_majflt;
		out->ccu_minflt += ru.ru_minflt;
	}
	free(snap, M_COALITION_CORE);
}

/*
 * SET_LEADER with a process descriptor: the process must be a live member
 * of cc.  Its pid and uniqueid are recorded; its exit terminates cc.
 */
int
coalition_core_set_leader(struct coalition_core *cc, struct proc *p)
{
	int error;

	error = 0;
	PROC_LOCK(p);
	if ((p->p_flag & P_WEXIT) != 0 || p->p_coalition != cc)
		error = ESRCH;
	else {
		/* P_WEXIT is set under PROC_LOCK before coalition_proc_exit(). */
		mtx_lock(&cc->cc_mtx);
		cc->cc_leader_pid = p->p_pid;
		cc->cc_leader_uniqueid = p->p_uniqueid;
		mtx_unlock(&cc->cc_mtx);
	}
	PROC_UNLOCK(p);
	return (error);
}

void
coalition_core_clear_leader(struct coalition_core *cc)
{

	mtx_lock(&cc->cc_mtx);
	cc->cc_leader_pid = 0;
	cc->cc_leader_uniqueid = 0;
	mtx_unlock(&cc->cc_mtx);
}

/* The coalition of p, referenced; ESRCH when it has none. */
int
coalition_core_of_proc(struct proc *p, struct coalition_core **ccp)
{
	struct coalition_core *cc;

	PROC_LOCK(p);
	cc = p->p_coalition;
	if (cc != NULL)
		refcount_acquire(&cc->cc_refcount);
	PROC_UNLOCK(p);
	*ccp = cc;
	return (cc != NULL ? 0 : ESRCH);
}

/*
 * kinfo_proc, OES and dq(4): the identity of p's coalition.  The caller
 * holds the process lock, which keeps p_coalition and its reference (a
 * member, zombies included, holds one until it is reaped).  The leader
 * pids are single words written under cc_mtx and read without it.
 */
bool
coalition_proc_info(struct proc *p, struct coalition_info *out)
{
	struct coalition_core *cc, *r;

	PROC_LOCK_ASSERT(p, MA_OWNED);
	cc = p->p_coalition;
	if (cc == NULL)
		return (false);
	out->ci_id = cc->cc_id;
	/* Acquire: the edge's pointer is stored before its id (release). */
	out->ci_responsible_id = atomic_load_acq_64(&cc->cc_responsible_id);
	out->ci_leader_pid =
	    (pid_t)atomic_load_int((volatile u_int *)&cc->cc_leader_pid);
	if (out->ci_responsible_id == 0)
		out->ci_responsible_leader_pid = 0;
	else {
		r = cc->cc_responsible != NULL ? cc->cc_responsible : cc;
		out->ci_responsible_leader_pid =
		    (pid_t)atomic_load_int((volatile u_int *)&r->cc_leader_pid);
	}
	return (true);
}

/*
 * fork1(): admission.  p1 is the forking process.  Its p_coalition is read
 * without its lock: it changes only from NULL to a coalition (a first
 * ENLIST or JOIN before exec), and the link re-reads it under the lock, so
 * a stale NULL is caught there; a non-NULL value is stable while p1 lives.
 */
int
coalition_fork_admit(struct proc *p1, struct coalition_core **ccp)
{
	struct coalition_core *cc;

	*ccp = NULL;
	cc = (struct coalition_core *)atomic_load_acq_ptr(
	    (volatile uintptr_t *)&p1->p_coalition);
	if (cc == NULL)
		return (0);
	mtx_lock(&cc->cc_mtx);
	if (cc->cc_state != COALITION_CORE_ACTIVE) {
		mtx_unlock(&cc->cc_mtx);
		SDT_PROBE2(coalition, , , admit__refused, p1->p_pid, cc->cc_id);
		return (EAGAIN);
	}
	cc->cc_pending_forks++;
	refcount_acquire(&cc->cc_refcount);
	mtx_unlock(&cc->cc_mtx);
	*ccp = cc;
#ifdef COALITION_TEST_HOOKS
	coalition_test_park_link(p1);
#endif
	return (0);
}

/* fork1(): a fork that was admitted failed before its link. */
void
coalition_fork_undo(struct coalition_core *cc)
{

	if (cc == NULL)
		return;
	mtx_lock(&cc->cc_mtx);
	KASSERT(cc->cc_pending_forks != 0, ("coalition fork undo underflow"));
	cc->cc_pending_forks--;
	coalition_core_settle_locked(cc);
	mtx_unlock(&cc->cc_mtx);
	coalition_ops->cco_notify(cc, COALITION_CORE_UNDONE);
	coalition_core_rel(cc);
}

/*
 * do_fork(): the link, after p2 became PRS_NORMAL (pfind_any() can find it,
 * so a walk could), with PROC_LOCK(p1) and PROC_LOCK(p2) held.  The child
 * takes what its parent has now.  A coalition that stopped taking members
 * since admission still links the child, marked as reached by the current
 * walk, and the child is killed here before it can run user code.
 */
void
coalition_fork_link(struct proc *p1, struct proc *p2,
    struct coalition_core *admitted)
{
	struct coalition_core *cc;
	bool late;

	PROC_LOCK_ASSERT(p1, MA_OWNED);
	PROC_LOCK_ASSERT(p2, MA_OWNED);
	cc = p1->p_coalition;
	KASSERT(admitted == NULL || admitted == cc,
	    ("pid %d changed coalition during fork", p1->p_pid));
	if (cc == NULL)
		return;
	mtx_lock(&cc->cc_mtx);
	if (admitted != NULL) {
		/* The admission's reference becomes the membership's. */
		KASSERT(cc->cc_pending_forks != 0, ("coalition link underflow"));
		cc->cc_pending_forks--;
	} else {
		/* The parent was enlisted or joined since admission. */
		refcount_acquire(&cc->cc_refcount);
	}
	late = cc->cc_state != COALITION_CORE_ACTIVE;
	coalition_core_link_locked(cc, p2, late ? cc->cc_walk_epoch : 0);
	mtx_unlock(&cc->cc_mtx);
	SDT_PROBE3(coalition, , , link, p2->p_pid, cc->cc_id, late);
	if (late) {
		proc_wkilled(p2);
		kern_psignal(p2, SIGKILL);
	}
}

/* do_fork(), with no lock held: announce a linked child to the plane. */
void
coalition_fork_done(struct proc *p2)
{
	struct coalition_core *cc;

	/* Set by the link; p2 has not run yet, so it cannot be reaped. */
	cc = p2->p_coalition;
	if (cc != NULL)
		coalition_ops->cco_notify(cc, COALITION_CORE_ADDED);
}

/*
 * exit1(), at the process_exit point (P_WEXIT set, no lock held): the
 * leader's exit terminates its coalition here, in the leader's own context.
 */
void
coalition_proc_exit(struct proc *p)
{
	struct coalition_core *cc;
	bool leader;

	cc = p->p_coalition;
	if (cc == NULL)
		return;
	mtx_lock(&cc->cc_mtx);
	leader = cc->cc_leader_uniqueid != 0 &&
	    cc->cc_leader_uniqueid == p->p_uniqueid;
	if (leader) {
		cc->cc_leader_pid = 0;
		cc->cc_leader_uniqueid = 0;
	}
	mtx_unlock(&cc->cc_mtx);
	if (leader) {
		SDT_PROBE2(coalition, , , leader__exit, p->p_pid, cc->cc_id);
		coalition_ops->cco_leader_exit(cc);
	}
}

/*
 * exit1(), at the process_exit_resources point: the member leaves the live
 * list and becomes a zombie member.  It keeps p_coalition and its reference
 * until coalition_proc_reap().
 */
void
coalition_proc_exit_resources(struct proc *p)
{
	struct coalition_core *cc;

	cc = p->p_coalition;
	if (cc == NULL)
		return;
	mtx_lock(&cc->cc_mtx);
	TAILQ_REMOVE(&cc->cc_procs, p, p_coalition_link);
	KASSERT(cc->cc_live != 0, ("coalition live underflow"));
	cc->cc_live--;
	cc->cc_zombies++;
	cc->cc_tasks_exited++;
	coalition_core_settle_locked(cc);
	mtx_unlock(&cc->cc_mtx);
	SDT_PROBE2(coalition, , , exit, p->p_pid, cc->cc_id);
	coalition_ops->cco_notify(cc, COALITION_CORE_EXITED);
}

/*
 * proc_reap(), after the parent took p's usage: the member's own usage
 * (p_ru less its reaped children's p_cru, field by field; ru_maxrss as a
 * maximum) joins the coalition's, and the membership ends.  p can no longer
 * be found by pid or through allproc.
 */
void
coalition_proc_reap(struct proc *p)
{
	struct coalition_core *cc;
	struct rusage own;
	long *op, *cp, *ap;

	cc = p->p_coalition;
	if (cc == NULL)
		return;
	own = p->p_ru;
	op = &own.ru_first;
	cp = &p->p_stats->p_cru.ru_first;
	for (; op <= &own.ru_last; op++, cp++)
		*op -= *cp;
	mtx_lock(&cc->cc_mtx);
	if (p->p_ru.ru_maxrss > cc->cc_ru.ru_maxrss)
		cc->cc_ru.ru_maxrss = p->p_ru.ru_maxrss;
	ap = &cc->cc_ru.ru_first;
	for (op = &own.ru_first; op <= &own.ru_last; op++, ap++)
		*ap += *op;
	cc->cc_runtime += p->p_rux.rux_runtime - p->p_crux.rux_runtime;
	cc->cc_uticks += p->p_rux.rux_uticks - p->p_crux.rux_uticks;
	cc->cc_sticks += p->p_rux.rux_sticks - p->p_crux.rux_sticks;
	cc->cc_iticks += p->p_rux.rux_iticks - p->p_crux.rux_iticks;
	KASSERT(cc->cc_zombies != 0, ("coalition zombie underflow"));
	cc->cc_zombies--;
	mtx_unlock(&cc->cc_mtx);
	PROC_LOCK(p);
	p->p_coalition = NULL;
	PROC_UNLOCK(p);
	SDT_PROBE2(coalition, , , reap, p->p_pid, cc->cc_id);
	coalition_core_rel(cc);
}

#ifdef COALITION_TEST_HOOKS
/*
 * Test hooks (options COALITION_TEST_HOOKS, a test kernel only: a row of
 * the test-kernel option ledger, sys/conf/test-options, which names this
 * marker and the coalition_test_ symbol prefix).  Two parks, each armed
 * with a pid: the fork link park holds the next fork of that parent
 * between its admission and its link (5.2, terminate_during_fork_link);
 * the walk park holds a walk after it chose that member and before it
 * signals it (5.3, overlapping_walks_terminate).  debug.coalition.
 * test_park_wait blocks until the named park (1 link, 2 walk) holds a
 * thread; test_park_release lets it go.  A parked thread also leaves on a
 * signal.  An unhooked kernel has none of this.
 */
static const char coalition_test_marker[] __used =
    "@(#)5BSD COALITION_TEST_HOOKS test kernel: not for publication";

struct coalition_test_park {
	pid_t		ctp_pid;	/* armed for this pid, 0 = disarmed */
	bool		ctp_held;	/* a thread is parked */
	bool		ctp_release;	/* let it go */
	const char	*ctp_wmesg;
};

static struct mtx coalition_test_mtx;
MTX_SYSINIT(coalition_test, &coalition_test_mtx, "coalition test park",
    MTX_DEF);
static struct coalition_test_park coalition_test_parks[2] = {
	{ .ctp_wmesg = "coallink" },
	{ .ctp_wmesg = "coalwalk" },
};

static void
coalition_test_park(struct coalition_test_park *ctp, pid_t pid)
{

	if (atomic_load_int((volatile u_int *)&ctp->ctp_pid) == 0)
		return;
	mtx_lock(&coalition_test_mtx);
	if (ctp->ctp_pid != pid) {
		mtx_unlock(&coalition_test_mtx);
		return;
	}
	ctp->ctp_pid = 0;
	ctp->ctp_held = true;
	ctp->ctp_release = false;
	wakeup(ctp);
	while (!ctp->ctp_release) {
		if (mtx_sleep(&ctp->ctp_release, &coalition_test_mtx, PCATCH,
		    ctp->ctp_wmesg, 0) != 0)
			break;
	}
	ctp->ctp_held = false;
	wakeup(ctp);
	mtx_unlock(&coalition_test_mtx);
}

static void
coalition_test_park_link(struct proc *p1)
{

	coalition_test_park(&coalition_test_parks[0], p1->p_pid);
}

static void
coalition_test_park_walk(pid_t pid)
{

	coalition_test_park(&coalition_test_parks[1], pid);
}

/* arg2: 0 arm (write a pid), 1 wait until held, 2 release. */
static int
coalition_test_park_sysctl(SYSCTL_HANDLER_ARGS)
{
	struct coalition_test_park *ctp;
	int error, v;

	v = 0;
	error = sysctl_handle_int(oidp, &v, 0, req);
	if (error != 0 || req->newptr == NULL)
		return (error);
	if (arg2 == 0) {
		ctp = arg1;
		if (v < 0)
			return (EINVAL);
		mtx_lock(&coalition_test_mtx);
		ctp->ctp_pid = v;
		mtx_unlock(&coalition_test_mtx);
		return (0);
	}
	if (v != 1 && v != 2)
		return (EINVAL);
	ctp = &coalition_test_parks[v - 1];
	mtx_lock(&coalition_test_mtx);
	if (arg2 == 1) {
		while (!ctp->ctp_held && error == 0)
			error = mtx_sleep(ctp, &coalition_test_mtx, PCATCH,
			    "coalpkw", 0);
	} else {
		ctp->ctp_release = true;
		wakeup(&ctp->ctp_release);
	}
	mtx_unlock(&coalition_test_mtx);
	return (error);
}

static SYSCTL_NODE(_debug, OID_AUTO, coalition, CTLFLAG_RW | CTLFLAG_MPSAFE,
    0, "Coalition core test hooks");
SYSCTL_PROC(_debug_coalition, OID_AUTO, test_park_link,
    CTLTYPE_INT | CTLFLAG_WR | CTLFLAG_MPSAFE, &coalition_test_parks[0], 0,
    coalition_test_park_sysctl, "I",
    "Park the next fork of this parent pid between admission and link");
SYSCTL_PROC(_debug_coalition, OID_AUTO, test_park_walk,
    CTLTYPE_INT | CTLFLAG_WR | CTLFLAG_MPSAFE, &coalition_test_parks[1], 0,
    coalition_test_park_sysctl, "I",
    "Park the next walk step that would signal this pid");
SYSCTL_PROC(_debug_coalition, OID_AUTO, test_park_wait,
    CTLTYPE_INT | CTLFLAG_WR | CTLFLAG_MPSAFE, NULL, 1,
    coalition_test_park_sysctl, "I",
    "Wait until park 1 (link) or 2 (walk) holds a thread");
SYSCTL_PROC(_debug_coalition, OID_AUTO, test_park_release,
    CTLTYPE_INT | CTLFLAG_WR | CTLFLAG_MPSAFE, NULL, 2,
    coalition_test_park_sysctl, "I",
    "Release the thread held by park 1 (link) or 2 (walk)");
#endif /* COALITION_TEST_HOOKS */
