/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * Resource domains: fault injection for the test suites (options
 * RDOM_FAULT_INJECTION).
 *
 * Two kinds of knob, both inert until armed.  Pause points park the next
 * thread that reaches one of the places the race tests must hold, at which
 * no mutex is held; a failure knob makes the next N attaches fail at one of
 * the three exits of do_jail_attach() that nothing else can reach, and one
 * counter makes the next N joins see a process that is not in the domain
 * they decided on.  The pauses are event-driven: the parked thread announces
 * itself and sleeps until the test releases it, with no timeout and no
 * polling.  The sleep is not interruptible, so thread_single()'s weeding of
 * sleepers cannot end it.
 *
 * Everything the option adds is in this file, built only with the option
 * (sys/conf/files); the call sites are under the option.  A kernel built
 * with the option is a test kernel and must never be published.
 * release/scripts/check-test-kernel.sh refuses any kernel or module that
 * carries the marker below or an rdom_faultinj_ symbol; both are in the
 * option's row of sys/conf/test-options, with the knobs.  Do not rename
 * either without changing the ledger in the same change.
 *
 * The option is not available to a module.
 */

#include "opt_rdom.h"

#ifdef KLD_MODULE
#error "options RDOM_FAULT_INJECTION is for the kernel, not for a module"
#endif
#ifndef RDOM_FAULT_INJECTION
#error "kern_rdom_faultinj.c is built only with options RDOM_FAULT_INJECTION"
#endif

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/kernel.h>
#include <sys/lock.h>
#include <sys/mutex.h>
#include <sys/proc.h>
#include <sys/rdom.h>
#include <sys/rdom_faultinj.h>
#include <sys/rwlock.h>
#include <sys/sleepqueue.h>
#include <sys/sysctl.h>
#include <sys/file.h>
#include <sys/filedesc.h>

#include <machine/atomic.h>

/*
 * The publication check searches kernels and modules for this string (its
 * row of sys/conf/test-options).
 */
static const char rdom_faultinj_marker[] __used =
    "@(#)5BSD RDOM_FAULT_INJECTION test kernel: not for publication";

static SYSCTL_NODE(_debug, OID_AUTO, rdom, CTLFLAG_RW | CTLFLAG_MPSAFE, 0,
    "Test kernel only: resource domain fault injection");

/*
 * A write of this to <point>_pause_wait: sleep until wa_count are parked.
 * wa_ms is an optional bound in milliseconds; 0 waits for the event alone
 * (the caller's own timeout, kyua's, is then the only bound).
 */
struct rdom_faultinj_wait {
	uint64_t	wa_count;	/* wait until this many are parked */
	uint32_t	wa_ms;		/* the wait's bound */
	uint32_t	wa_pad;
};

struct rdom_faultinj_point {
	u_int		fp_armed;	/* the next thread parks here */
	u_int		fp_parked;
	uint64_t	fp_gen;		/* releases so far */
};

static struct mtx rdom_faultinj_mtx;
MTX_SYSINIT(rdom_faultinj, &rdom_faultinj_mtx, "rdom faultinj", MTX_DEF);
static struct rdom_faultinj_point rdom_faultinj_points[RDOM_FI_NPAUSE];

/*
 * The place a thread parks: it announces itself, then sleeps until the
 * generation moves.  One-shot: the arming is consumed by the thread that
 * parks.  Holds no lock while asleep (WITNESS warns if the caller holds one).
 */
void
rdom_faultinj_pause(enum rdom_fi_pause point)
{
	struct rdom_faultinj_point *fp;
	uint64_t gen;

	KASSERT(point < RDOM_FI_NPAUSE, ("rdom_faultinj_pause: %d", point));
	fp = &rdom_faultinj_points[point];
	if (atomic_load_int(&fp->fp_armed) == 0)
		return;
	/*
	 * The caller must hold no lock at a pause point: checked here, before
	 * this file's own mutex is taken (the msleep below drops that one).
	 */
	WITNESS_WARN(WARN_GIANTOK | WARN_SLEEPOK, NULL,
	    "rdom: pause point %d with a lock held", point);
	mtx_lock(&rdom_faultinj_mtx);
	if (fp->fp_armed == 0) {
		mtx_unlock(&rdom_faultinj_mtx);
		return;
	}
	fp->fp_armed = 0;
	fp->fp_parked++;
	wakeup(&fp->fp_parked);
	gen = fp->fp_gen;
	while (fp->fp_gen == gen)
		msleep(&fp->fp_gen, &rdom_faultinj_mtx, PPAUSE, "rdomfi", 0);
	fp->fp_parked--;
	mtx_unlock(&rdom_faultinj_mtx);
}

static int
rdom_faultinj_arm_sysctl(SYSCTL_HANDLER_ARGS)
{
	struct rdom_faultinj_point *fp;
	u_int n;
	int error;

	fp = &rdom_faultinj_points[arg2];
	n = atomic_load_int(&fp->fp_armed);
	error = sysctl_handle_int(oidp, &n, 0, req);
	if (error != 0 || req->newptr == NULL)
		return (error);
	if (n > 1)
		return (EINVAL);
	atomic_store_int(&fp->fp_armed, n);
	return (0);
}

/* Sleep until the count of parked threads reaches the request, or its bound. */
static int
rdom_faultinj_wait_sysctl(SYSCTL_HANDLER_ARGS)
{
	struct rdom_faultinj_point *fp;
	struct rdom_faultinj_wait wa;
	sbintime_t deadline;
	int error;

	if (req->newptr == NULL)
		return (SYSCTL_OUT(req, NULL, 0));
	error = SYSCTL_IN(req, &wa, sizeof(wa));
	if (error != 0)
		return (error);
	if (wa.wa_pad != 0)
		return (EINVAL);
	fp = &rdom_faultinj_points[arg2];
	deadline = wa.wa_ms != 0 ?
	    sbinuptime() + (sbintime_t)wa.wa_ms * SBT_1MS : 0;
	mtx_lock(&rdom_faultinj_mtx);
	while (fp->fp_parked < wa.wa_count) {
		error = msleep_sbt(&fp->fp_parked, &rdom_faultinj_mtx, PCATCH,
		    "rdomfw", deadline, 0, deadline != 0 ? C_ABSOLUTE : 0);
		if (error == EWOULDBLOCK) {
			error = ETIMEDOUT;
			break;
		}
		if (error != 0)
			break;
	}
	mtx_unlock(&rdom_faultinj_mtx);
	return (error);
}

static int
rdom_faultinj_release_sysctl(SYSCTL_HANDLER_ARGS)
{
	struct rdom_faultinj_point *fp;
	u_int n;
	int error;

	n = 0;
	error = sysctl_handle_int(oidp, &n, 0, req);
	if (error != 0 || req->newptr == NULL)
		return (error);
	fp = &rdom_faultinj_points[arg2];
	mtx_lock(&rdom_faultinj_mtx);
	fp->fp_gen++;
	wakeup(&fp->fp_gen);
	mtx_unlock(&rdom_faultinj_mtx);
	return (0);
}

#define	RDOM_FAULTINJ_POINT(name, point, what)				\
SYSCTL_PROC(_debug_rdom, OID_AUTO, name##_pause,			\
    CTLTYPE_UINT | CTLFLAG_RW | CTLFLAG_MPSAFE, NULL, (point),		\
    rdom_faultinj_arm_sysctl, "IU",					\
    "Test kernel only: park the next thread " what " (1 arms)");	\
SYSCTL_PROC(_debug_rdom, OID_AUTO, name##_pause_wait,			\
    CTLTYPE_OPAQUE | CTLFLAG_WR | CTLFLAG_MPSAFE, NULL, (point),	\
    rdom_faultinj_wait_sysctl, "S",					\
    "Test kernel only: sleep until N are parked at " #name);		\
SYSCTL_PROC(_debug_rdom, OID_AUTO, name##_pause_release,		\
    CTLTYPE_UINT | CTLFLAG_RW | CTLFLAG_MPSAFE, NULL, (point),		\
    rdom_faultinj_release_sysctl, "IU",					\
    "Test kernel only: let every thread parked at " #name " go")

RDOM_FAULTINJ_POINT(attach_after_acquire, RDOM_FI_ATTACH_AFTER_ACQUIRE,
    "of a jail attach after its member count is taken");
RDOM_FAULTINJ_POINT(attach_before_commit, RDOM_FI_ATTACH_BEFORE_COMMIT,
    "of a jail attach before it publishes the domain");
RDOM_FAULTINJ_POINT(attach_after_commit, RDOM_FI_ATTACH_AFTER_COMMIT,
    "of a jail attach after it published the domain");
RDOM_FAULTINJ_POINT(join_after_acquire, RDOM_FI_JOIN_AFTER_ACQUIRE,
    "of rdom_join(2) after its member count is taken");
RDOM_FAULTINJ_POINT(join_before_store, RDOM_FI_JOIN_BEFORE_STORE,
    "of rdom_join(2) before it publishes the domain");
RDOM_FAULTINJ_POINT(release_before_lock, RDOM_FI_RELEASE_BEFORE_LOCK,
    "releasing a last member count before it takes rdom_lock");
RDOM_FAULTINJ_POINT(reap_before_release, RDOM_FI_REAP_BEFORE_RELEASE,
    "reaping a process before it leaves its domain");

/*
 * Attach failures: debug.rdom.fail_attach_at names the exit (1 the OSD call,
 * 2 the cpuset update, 3 change_dir; 0 off) and fail_attach_hits how many
 * of the next attaches fail there with EIO.  The hook fires after the real
 * call succeeded, replacing the success, so the production unwinding runs.
 */
static u_int rdom_faultinj_fail_at;
static u_int rdom_faultinj_fail_hits;
SYSCTL_UINT(_debug_rdom, OID_AUTO, fail_attach_at, CTLFLAG_RW,
    &rdom_faultinj_fail_at, 0,
    "Test kernel only: attach exit to fail: 1 OSD, 2 cpuset, 3 change_dir");
SYSCTL_UINT(_debug_rdom, OID_AUTO, fail_attach_hits, CTLFLAG_RW,
    &rdom_faultinj_fail_hits, 0,
    "Test kernel only: the next N attaches fail at fail_attach_at");

/* Take one unit of a "next N times" counter; true if there was one. */
static bool
rdom_faultinj_take(u_int *counter)
{
	u_int n;

	n = atomic_load_int(counter);
	while (n != 0)
		if (atomic_fcmpset_int(counter, &n, n - 1))
			return (true);
	return (false);
}

int
rdom_faultinj_attach_fail(enum rdom_fi_fail point)
{

	if (atomic_load_int(&rdom_faultinj_fail_at) != (u_int)point)
		return (0);
	return (rdom_faultinj_take(&rdom_faultinj_fail_hits) ? EIO : 0);
}

/*
 * The next N joins find, at their commit, a process that is not in the
 * domain they decided on.  Only sys_rdom_join() calls this, on its own copy
 * of the decision, so it cannot fail an attach.  The value returned is
 * never dereferenced (rdom_move_commit() only compares it).
 */
static u_int rdom_faultinj_mismatch_hits;
SYSCTL_UINT(_debug_rdom, OID_AUTO, commit_mismatch_hits, CTLFLAG_RW,
    &rdom_faultinj_mismatch_hits, 0,
    "Test kernel only: the next N joins see a changed domain at their commit");

static char rdom_faultinj_bogus;

struct rdom *
rdom_faultinj_commit_mismatch(struct rdom *cur)
{

	if (rdom_faultinj_take(&rdom_faultinj_mismatch_hits))
		return ((struct rdom *)&rdom_faultinj_bogus);
	return (cur);
}

/*
 * Memory counter test driver (slice E1): RDOM_TEST_MEM on /dev/rdom, and the
 * two pause points of the reservation and the survive-misuse knob.
 */
RDOM_FAULTINJ_POINT(mem_before_cas, RDOM_FI_MEM_BEFORE_CAS,
    "of a memory reservation after it read the limit, before it charges");
RDOM_FAULTINJ_POINT(mem_after_cas, RDOM_FI_MEM_AFTER_CAS,
    "of a memory reservation after it charged, before it validates");
RDOM_FAULTINJ_POINT(mem_rmw, RDOM_FI_MEM_RMW,
    "inside the mutated (non-atomic) subtract of a token release");

u_int rdom_faultinj_mutate;
SYSCTL_UINT(_debug_rdom, OID_AUTO, mem_mutate, CTLFLAG_RW,
    &rdom_faultinj_mutate, 0,
    "Test kernel only: turn off counter checks (RDOM_MUT_*), to prove tests");

static u_int rdom_faultinj_mem_misuse_survive;
SYSCTL_UINT(_debug_rdom, OID_AUTO, mem_misuse_survive, CTLFLAG_RW,
    &rdom_faultinj_mem_misuse_survive, 0,
    "Test kernel only: a misused charge token is counted, not a KASSERT");

bool
rdom_faultinj_mem_survive(void)
{

	return (atomic_load_int(&rdom_faultinj_mem_misuse_survive) != 0);
}

static struct rdom_charge rdom_faultinj_slots[RDOM_TEST_SLOTS];

/*
 * Counted charge owners (slice E4-0).  An owner is a pin and a tally of the
 * bytes it holds, the books a vm_object would keep.  A slot is used by one
 * thread at a time (the tests own the slot ranges), so the pin pointer needs
 * no lock; the tally is atomic because DRAIN may run beside a worker.
 */
struct rdom_faultinj_owner {
	struct rdom	*fo_rd;		/* the pin; NULL: slot free */
	uint64_t	 fo_held;
};
static struct rdom_faultinj_owner rdom_faultinj_owners[RDOM_TEST_OWNERS];

/*
 * Destroys of a CPU group made by a thread that may not sleep (the unpin of
 * an owner under the object lock stand-in): the destroy drains a callout.
 */
static u_long rdom_faultinj_cpu_destroy_nosleep;
SYSCTL_ULONG(_debug_rdom, OID_AUTO, cpu_destroy_nosleep, CTLFLAG_RD,
    &rdom_faultinj_cpu_destroy_nosleep, 0,
    "Test kernel only: CPU group destroys made where sleeping is not allowed");

void
rdom_faultinj_cpu_destroy(void)
{

	if (curthread->td_no_sleeping != 0)
		atomic_add_long(&rdom_faultinj_cpu_destroy_nosleep, 1);
}

/* A lock WITNESS takes for the VM object lock class: see the header. */
static struct rwlock rdom_faultinj_objlock;
RW_SYSINIT_FLAGS(rdom_faultinj_objlock, &rdom_faultinj_objlock, "vmobject",
    RW_DUPOK);

static void
rdom_faultinj_own_unpin(struct rdom_faultinj_owner *o)
{
	struct rdom *rd;

	rd = o->fo_rd;
	o->fo_rd = NULL;
	/* A leaked pin (RDOM_TEST_F_LEAK) leaves no tally behind for the slot. */
	atomic_store_64(&o->fo_held, 0);
	rdom_mem_unpin(rd);
}

static void
rdom_faultinj_own_drain(bool subtract)
{
	struct rdom_faultinj_owner *o;
	u_int i;

	for (i = 0; i < RDOM_TEST_OWNERS; i++) {
		o = &rdom_faultinj_owners[i];
		if (o->fo_rd == NULL)
			continue;
		if (subtract)
			(void)rdom_mem_sub(o->fo_rd, atomic_load_64(&o->fo_held));
		atomic_store_64(&o->fo_held, 0);
		rdom_faultinj_own_unpin(o);
	}
}

static int
rdom_faultinj_own_ioctl(struct thread *td, struct rdom_test_mem *req)
{
	struct rdom_mem_seen seen;
	struct rdom_faultinj_owner *o;
	struct file *fp;
	struct rdom *rd;
	uint64_t held;
	bool locked;
	int error;

	if (req->op == RDOM_TEST_MEM_OWN_ABANDON) {
		rdom_faultinj_own_drain(false);
		return (0);
	}
	if (req->slot >= RDOM_TEST_OWNERS)
		return (EINVAL);
	o = &rdom_faultinj_owners[req->slot];
	if (req->op == RDOM_TEST_MEM_OWN_PIN) {
		if (o->fo_rd != NULL)
			return (EBUSY);
		error = rdom_faultinj_fget(td, req->fd, &fp, &rd);
		if (error != 0)
			return (error);
		/* The descriptor's count is the caller's count of the pin. */
		o->fo_rd = rdom_mem_pin(rd);
		fdrop(fp, td);
		/* The root domain pins nothing: its owner is a free slot. */
		return (o->fo_rd == NULL ? ENXIO : 0);
	}
	if (o->fo_rd == NULL)
		return (ENXIO);
	if ((req->flags & ~RDOM_TEST_F_ALL) != 0)
		return (EINVAL);
	locked = (req->flags & RDOM_TEST_F_UNDER_OBJLOCK) != 0;
	if (locked) {
		rw_wlock(&rdom_faultinj_objlock);
		/* The real object lock is an rwlock: nothing may sleep. */
		THREAD_NO_SLEEPING();
	}
	error = 0;
	switch (req->op) {
	case RDOM_TEST_MEM_OWN_ADD:
		bzero(&seen, sizeof(seen));
		error = rdom_mem_add_seen(o->fo_rd, req->bytes, &seen);
		req->after = seen.after;
		req->limit = seen.limit;
		if (error == 0)
			atomic_add_64(&o->fo_held, req->bytes);
		break;
	case RDOM_TEST_MEM_OWN_FORCE:
		if (req->bytes == 0 || req->bytes > RDOM_MEM_MAX) {
			error = EINVAL;
			break;
		}
		rdom_mem_add_force(o->fo_rd, req->bytes);
		atomic_add_64(&o->fo_held, req->bytes);
		break;
	case RDOM_TEST_MEM_OWN_SUB:
		/* Whatever the tally says: a test makes the over-subtract. */
		error = rdom_mem_sub(o->fo_rd, req->bytes);
		/* The tally cannot go below zero; the domain's count can. */
		if (error == 0) {
			held = atomic_load_64(&o->fo_held);
			while (!atomic_fcmpset_64(&o->fo_held, &held,
			    held > req->bytes ? held - req->bytes : 0))
				;
		}
		break;
	case RDOM_TEST_MEM_OWN_SUB_ALL:
		held = atomic_load_64(&o->fo_held);
		if (held != 0) {
			error = rdom_mem_sub(o->fo_rd, held);
			if (error == 0)
				atomic_subtract_64(&o->fo_held, held);
		}
		break;
	case RDOM_TEST_MEM_OWN_UNPIN:
		if (atomic_load_64(&o->fo_held) != 0 &&
		    (req->flags & RDOM_TEST_F_LEAK) == 0)
			error = EBUSY;
		else
			rdom_faultinj_own_unpin(o);
		break;
	case RDOM_TEST_MEM_OWN_FORGET:
		atomic_store_64(&o->fo_held, 0);
		break;
	case RDOM_TEST_MEM_OWN_STATE:
		req->bytes = atomic_load_64(&o->fo_held);
		req->state = 1;
		break;
	default:
		error = EINVAL;
		break;
	}
	if (locked) {
		THREAD_SLEEPING_OK();
		rw_wunlock(&rdom_faultinj_objlock);
	}
	return (error);
}

int
rdom_faultinj_mem_ioctl(struct thread *td, caddr_t data)
{
	struct rdom_test_mem *req = (struct rdom_test_mem *)data;
	struct rdom_mem_seen seen;
	struct rdom_charge *c;
	struct file *fp;
	struct rdom *rd;
	u_int i;
	int error;

	if (req->op == RDOM_TEST_MEM_DRAIN) {
		for (i = 0; i < RDOM_TEST_SLOTS; i++) {
			c = &rdom_faultinj_slots[i];
			switch (atomic_load_int(&c->rc_state)) {
			case RDOM_CH_RESERVED:
				rdom_charge_cancel(c);
				break;
			case RDOM_CH_COMMITTED:
				rdom_charge_release(c);
				break;
			}
		}
		if ((req->flags & RDOM_TEST_F_NO_OWNERS) == 0)
			rdom_faultinj_own_drain(true);
		return (0);
	}
	if (req->op >= RDOM_TEST_MEM_OWN_PIN &&
	    req->op <= RDOM_TEST_MEM_OWN_ABANDON)
		return (rdom_faultinj_own_ioctl(td, req));
	if (req->op == RDOM_TEST_MEM_REPAIR) {
		error = rdom_faultinj_fget(td, req->fd, &fp, &rd);
		if (error != 0)
			return (error);
		rdom_faultinj_mem_repair(rd);
		fdrop(fp, td);
		return (0);
	}
	if (req->op == RDOM_TEST_MEM_SET_LIMIT) {
		error = rdom_faultinj_fget(td, req->fd, &fp, &rd);
		if (error != 0)
			return (error);
		error = rdom_mem_set_limit(rd, req->bytes);
		fdrop(fp, td);
		return (error);
	}
	if (req->slot >= RDOM_TEST_SLOTS)
		return (EINVAL);
	c = &rdom_faultinj_slots[req->slot];
	switch (req->op) {
	case RDOM_TEST_MEM_RESERVE:
		error = rdom_faultinj_fget(td, req->fd, &fp, &rd);
		if (error != 0)
			return (error);
		bzero(&seen, sizeof(seen));
		error = rdom_charge_reserve_seen(rd, c, req->bytes, &seen);
		req->after = seen.after;
		req->limit = seen.limit;
		fdrop(fp, td);
		return (error);
	case RDOM_TEST_MEM_COMMIT:
		rdom_charge_commit(c);
		return (0);
	case RDOM_TEST_MEM_CANCEL:
		rdom_charge_cancel(c);
		return (0);
	case RDOM_TEST_MEM_RELEASE:
		rdom_charge_release(c);
		return (0);
	case RDOM_TEST_MEM_STATE:
		req->state = atomic_load_acq_int(&c->rc_state);
		req->bytes = c->rc_bytes;
		return (0);
	default:
		return (EINVAL);
	}
}

/*
 * CPU bandwidth test hooks (slice E2): the mutation switches, the expiry
 * hold, the count of parks with the event the tests wait on, and the
 * RDOM_TEST_CPU ioctl.
 */
u_int rdom_faultinj_cmutate;
SYSCTL_UINT(_debug_rdom, OID_AUTO, cpu_mutate, CTLFLAG_RW,
    &rdom_faultinj_cmutate, 0,
    "Test kernel only: turn off CPU bandwidth checks (RDOM_CMUT_*)");

u_int rdom_faultinj_cpu_hold;
SYSCTL_UINT(_debug_rdom, OID_AUTO, cpu_expiry_hold, CTLFLAG_RW,
    &rdom_faultinj_cpu_hold, 0,
    "Test kernel only: the per-CPU credit expiry timer does nothing");

u_int rdom_faultinj_cpu_period_hold;
SYSCTL_UINT(_debug_rdom, OID_AUTO, cpu_period_hold, CTLFLAG_RW,
    &rdom_faultinj_cpu_period_hold, 0,
    "Test kernel only: the period timer fires and does nothing");

static uint64_t rdom_faultinj_cpu_parks;
SYSCTL_U64(_debug_rdom, OID_AUTO, cpu_parks, CTLFLAG_RD,
    &rdom_faultinj_cpu_parks, 0,
    "Test kernel only: threads parked by a CPU quota since boot");

/*
 * Called from the next switch in on the CPU (interrupts off, no lock): the
 * threads that went to sleep in the park.  An atomic add and a wakeup, which
 * the waiter below pairs with the sleep queue lock.
 */
void
rdom_faultinj_cpu_parked(u_int n)
{

	atomic_add_64(&rdom_faultinj_cpu_parks, n);
	wakeup(&rdom_faultinj_cpu_parks);
}

/*
 * The order of the park (review 2, M1).  A parker that has looked at the
 * budget and found none counts itself in cpu_park_seen; with the mutation
 * RDOM_CMUT_PARK_CHECK_FIRST it then waits here, between looking and
 * publishing itself, for as long as cpu_park_gate is set, which is the window
 * the order before the fix had.  It spins with interrupts off and no
 * preemption: a sleep here would be a context switch, and the switch hooks
 * draw and return credit, which wakes a thread that has already counted
 * itself as parked and so hides the lost wake the window is for.  Bounded, so
 * a test that dies cannot leave a thread here.
 */
static uint64_t rdom_faultinj_cpu_park_seen_n;
SYSCTL_U64(_debug_rdom, OID_AUTO, cpu_park_seen, CTLFLAG_RD,
    &rdom_faultinj_cpu_park_seen_n, 0,
    "Test kernel only: parks that found the budget exhausted");

static u_int rdom_faultinj_cpu_park_gate_v;
SYSCTL_UINT(_debug_rdom, OID_AUTO, cpu_park_gate, CTLFLAG_RW,
    &rdom_faultinj_cpu_park_gate_v, 0,
    "Test kernel only: hold a mutated parker between looking and publishing");

void
rdom_faultinj_cpu_park_seen(void)
{

	atomic_add_64(&rdom_faultinj_cpu_park_seen_n, 1);
}

void
rdom_faultinj_cpu_park_gate(void)
{
	sbintime_t end;

	end = sbinuptime() + 5 * SBT_1S;
	spinlock_enter();
	while (atomic_load_int(&rdom_faultinj_cpu_park_gate_v) != 0 &&
	    sbinuptime() < end)
		cpu_spinwait();
	spinlock_exit();
}

/* A write of {count, ms} sleeps until cpu_parks reaches count. */
static int
rdom_faultinj_cpu_parks_wait_sysctl(SYSCTL_HANDLER_ARGS)
{
	struct rdom_faultinj_wait wa;
	sbintime_t deadline;
	int error;

	if (req->newptr == NULL)
		return (SYSCTL_OUT(req, NULL, 0));
	error = SYSCTL_IN(req, &wa, sizeof(wa));
	if (error != 0)
		return (error);
	if (wa.wa_pad != 0)
		return (EINVAL);
	deadline = wa.wa_ms != 0 ?
	    sbinuptime() + (sbintime_t)wa.wa_ms * SBT_1MS : 0;
	error = 0;
	for (;;) {
		sleepq_lock(&rdom_faultinj_cpu_parks);
		if (atomic_load_64(&rdom_faultinj_cpu_parks) >= wa.wa_count) {
			sleepq_release(&rdom_faultinj_cpu_parks);
			break;
		}
		sleepq_add(&rdom_faultinj_cpu_parks, NULL, "rdomfp",
		    SLEEPQ_SLEEP | SLEEPQ_INTERRUPTIBLE, 0);
		if (deadline != 0) {
			sleepq_set_timeout_sbt(&rdom_faultinj_cpu_parks,
			    deadline, 0, C_ABSOLUTE);
			error = sleepq_timedwait_sig(&rdom_faultinj_cpu_parks,
			    0);
		} else
			error = sleepq_wait_sig(&rdom_faultinj_cpu_parks, 0);
		if (error == EWOULDBLOCK) {
			error = ETIMEDOUT;
			break;
		}
		if (error != 0)
			break;
	}
	return (error);
}
SYSCTL_PROC(_debug_rdom, OID_AUTO, cpu_parks_wait,
    CTLTYPE_OPAQUE | CTLFLAG_WR | CTLFLAG_MPSAFE, NULL, 0,
    rdom_faultinj_cpu_parks_wait_sysctl, "S",
    "Test kernel only: sleep until N threads have parked since boot");

int
rdom_faultinj_cpu_ioctl(struct thread *td, caddr_t data)
{
	struct rdom_test_cpu *req = (struct rdom_test_cpu *)data;
	struct file *fp;
	struct rdom *rd;
	int error;

	error = rdom_faultinj_fget(td, req->fd, &fp, &rd);
	if (error != 0)
		return (error);
	error = rdom_faultinj_cpu_op(rd, req);
	fdrop(fp, td);
	return (error);
}
