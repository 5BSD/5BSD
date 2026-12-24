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

#include <sys/sx.h>

#include <machine/atomic.h>

#include <vm/vm.h>
#include <vm/vm_param.h>
#include <vm/pmap.h>
#include <vm/vm_map.h>
#include <vm/vm_object.h>
#include <vm/vm_page.h>
#include <vm/vm_pageout.h>
#include <vm/vm_pager.h>
#include <vm/vm_radix.h>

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

/*
 * Membership mutations (RDOM_MMUT_*): the red twins of the E0b X cases.
 * A test that sets one clears it again and repairs what it broke.
 */
u_int rdom_faultinj_mmutate;
SYSCTL_UINT(_debug_rdom, OID_AUTO, member_mutate, CTLFLAG_RW,
    &rdom_faultinj_mmutate, 0,
    "Test kernel only: remove membership steps (RDOM_MMUT_*), to prove tests");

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

/* Every destroy of a CPU group (E4-0 review 2 F2: the positive proof). */
static u_long rdom_faultinj_cpu_destroyed;
SYSCTL_ULONG(_debug_rdom, OID_AUTO, cpu_destroyed, CTLFLAG_RD,
    &rdom_faultinj_cpu_destroyed, 0,
    "Test kernel only: CPU groups destroyed since boot");

void
rdom_faultinj_cpu_destroy(void)
{

	atomic_add_long(&rdom_faultinj_cpu_destroyed, 1);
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
	if (req->op == RDOM_TEST_MEM_DEAD_DRAIN) {
		rdom_faultinj_dead_drain();
		return (0);
	}
	if (req->op == RDOM_TEST_MEM_MEMBER_DROP) {
		error = rdom_faultinj_fget(td, req->fd, &fp, &rd);
		if (error != 0)
			return (error);
		/*
		 * Only after a mutation leaked the count: dropping a count a
		 * live process holds would underflow at its exit.  The test
		 * that leaked it knows it is there.
		 */
		if (rdom_faultinj_member_count(rd) == 0)
			error = EINVAL;
		else
			rdom_member_release(rd);
		fdrop(fp, td);
		return (error);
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

/*
 * The VM integration (slice E4a).  Mutation switches, pause points that
 * only the VM paths reach, the knob that fails the next allocations after
 * their charge, the recount of the domains with a limit, and the driver
 * for the page and object primitives (RDOM_TEST_VM).
 */
u_int rdom_faultinj_vmutate;
SYSCTL_UINT(_debug_rdom, OID_AUTO, vm_mutate, CTLFLAG_RW,
    &rdom_faultinj_vmutate, 0,
    "Test kernel only: turn off VM integration checks (RDOM_MUT_VM_*)");

RDOM_FAULTINJ_POINT(swapon_after_pending, RDOM_FI_SWAPON_AFTER_PENDING,
    "of swapon(2) after it raised its pending count and checked the limits");
RDOM_FAULTINJ_POINT(setter_after_nlimited, RDOM_FI_SETTER_AFTER_NLIMITED,
    "of a memory limit setter after it counted its domain as limited");


static u_int rdom_faultinj_vm_alloc_fail_hits;
SYSCTL_UINT(_debug_rdom, OID_AUTO, vm_alloc_fail_hits, CTLFLAG_RW,
    &rdom_faultinj_vm_alloc_fail_hits, 0,
    "Test kernel only: the next N charged page allocations of an owned "
    "object fail after their charge");

bool
rdom_faultinj_vm_alloc_fail(void)
{

	return (rdom_faultinj_take(&rdom_faultinj_vm_alloc_fail_hits));
}

static u_int rdom_faultinj_vm_defer_fail_hits;
SYSCTL_UINT(_debug_rdom, OID_AUTO, vm_defer_fail_hits, CTLFLAG_RW,
    &rdom_faultinj_vm_defer_fail_hits, 0,
    "Test kernel only: the next N deferred (uncharged) page allocations of an "
    "owned object fail, as for a shortage of physical memory");

bool
rdom_faultinj_vm_defer_fail(void)
{

	return (rdom_faultinj_take(&rdom_faultinj_vm_defer_fail_hits));
}

static u_int rdom_faultinj_vm_contig_fail_hits;
SYSCTL_UINT(_debug_rdom, OID_AUTO, vm_contig_fail_hits, CTLFLAG_RW,
    &rdom_faultinj_vm_contig_fail_hits, 0,
    "Test kernel only: the next N contiguous allocations of an owned object "
    "(POSIX SHM_LARGEPAGE, charged by the caller first) fail, as for a "
    "shortage of physical memory");

bool
rdom_faultinj_vm_contig_fail(void)
{

	return (rdom_faultinj_take(&rdom_faultinj_vm_contig_fail_hits));
}

static int
rdom_faultinj_nlimited_sysctl(SYSCTL_HANDLER_ARGS)
{
	u_int n;

	n = rdom_faultinj_nlimited_recount(false);
	return (sysctl_handle_int(oidp, &n, 0, req));
}
SYSCTL_PROC(_debug_rdom, OID_AUTO, nlimited_recount,
    CTLTYPE_UINT | CTLFLAG_RD | CTLFLAG_MPSAFE, NULL, 0,
    rdom_faultinj_nlimited_sysctl, "IU",
    "Test kernel only: domains with a limit, counted by walking them");

static vm_object_t rdom_faultinj_vmobj[RDOM_TEST_VM_SLOTS];
static vm_page_t rdom_faultinj_vmsurvivor[RDOM_TEST_VM_SLOTS];
static struct sx rdom_faultinj_vmsx;
SX_SYSINIT(rdom_faultinj_vmsx, &rdom_faultinj_vmsx, "rdom vm test");

/* Count the resident pages of an object by their mark. */
static void
rdom_faultinj_vm_count(vm_object_t o, uint64_t *marked, uint64_t *unmarked)
{
	struct pctrie_iter pages;
	vm_page_t m;

	*marked = *unmarked = 0;
	vm_page_iter_init(&pages, o);
	VM_RADIX_FOREACH(m, &pages) {
		if ((m->a.flags & PGA_RDOMCHG) != 0)
			(*marked)++;
		else
			(*unmarked)++;
	}
}

static int
rdom_faultinj_vm_walk(struct rdom_test_vm *req)
{
	vm_object_t obj;
	uint64_t id, marked, unmarked;
	u_int i;

	mtx_lock(&vm_object_list_mtx);
	TAILQ_FOREACH(obj, &vm_object_list, object_list) {
		if (obj->type == OBJT_DEAD || obj->vm_rdom == NULL)
			continue;
		VM_OBJECT_RLOCK(obj);
		if (obj->type == OBJT_DEAD || obj->vm_rdom == NULL) {
			VM_OBJECT_RUNLOCK(obj);
			continue;
		}
		mtx_unlock(&vm_object_list_mtx);
		rdom_faultinj_vm_count(obj, &marked, &unmarked);
		if (obj->type == OBJT_PHYS &&
		    (obj->flags & OBJ_POSIXSHM) != 0) {
			/* Largepage shm is charged in object-sized, unmarked runs. */
			if (marked != 0 || unmarked != obj->rdom_pages)
				req->walk[1]++;
			marked = obj->rdom_pages;
			unmarked = 0;
		} else if (marked != obj->rdom_pages) {
			req->walk[1]++;
		}
		req->walk[0]++;
		req->walk[2] += unmarked;
		req->walk[3] += marked;
		id = rdom_id(obj->vm_rdom);
		for (i = 0; i < req->ndom; i++)
			if (req->dom[i][0] == id)
				break;
		if (i == req->ndom && req->ndom < nitems(req->dom)) {
			req->dom[i][0] = id;
			req->dom[i][1] = 0;
			req->ndom++;
		}
		if (i < req->ndom)
			req->dom[i][1] += obj->rdom_pages;
		VM_OBJECT_RUNLOCK(obj);
		mtx_lock(&vm_object_list_mtx);
	}
	mtx_unlock(&vm_object_list_mtx);
	return (0);
}

/*
 * The truncation of tmpfs and POSIX shm inside a page: zero the first half
 * of the page with vm_page_grab_zero_partial(), which pages a swapped page
 * back in.  Its own row of the site table (class loops: the charge is
 * forced, the swap interlock excludes a limit).
 */
static int
rdom_faultinj_vm_zero_partial(vm_object_t o, vm_pindex_t pindex)
{
	int error;

	VM_OBJECT_WLOCK(o);
	error = vm_page_grab_zero_partial(o, pindex, 0, PAGE_SIZE / 2);
	VM_OBJECT_WUNLOCK(o);
	return (error);
}

static int
rdom_faultinj_vm_op(struct thread *td, struct rdom_test_vm *req)
{
	struct pctrie_iter pages;
	struct file *fp;
	struct rdom *rd;
	vm_object_t o, o2, src;
	vm_ooffset_t off;
	vm_page_t m;
	vm_paddr_t pa;
	int error;

	if (req->slot >= RDOM_TEST_VM_SLOTS || req->slot2 >= RDOM_TEST_VM_SLOTS)
		return (EINVAL);
	o = rdom_faultinj_vmobj[req->slot];
	o2 = rdom_faultinj_vmobj[req->slot2];
	rd = NULL;
	fp = NULL;
	switch (req->op) {
	case RDOM_TEST_VM_CREATE:
		if (o != NULL || req->count == 0)
			return (EBUSY);
		if (req->fd >= 0) {
			error = rdom_faultinj_fget(td, req->fd, &fp, &rd);
			if (error != 0)
				return (error);
		}
		o = vm_object_allocate_anon(req->count, NULL, NULL, rd);
		if (fp != NULL)
			fdrop(fp, td);
		rdom_faultinj_vmobj[req->slot] = o;
		return (0);
	case RDOM_TEST_VM_HAS_ROOM:
		if (req->fd >= 0) {
			error = rdom_faultinj_fget(td, req->fd, &fp, &rd);
			if (error != 0)
				return (error);
		}
		req->out[0] = rdom_mem_has_room(rd, req->count);
		if (fp != NULL)
			fdrop(fp, td);
		return (0);
	case RDOM_TEST_VM_VMOWNER: {
		struct proc *p;

		p = pfind(req->count);
		if (p == NULL)
			return (ESRCH);
		req->out[0] = rdom_id(p->p_vmspace->vm_rdom);
		req->out[1] = rdom_id(p->p_rdom);
		PROC_UNLOCK(p);
		return (0);
	}
	case RDOM_TEST_VM_WITHIN:
		error = rdom_faultinj_fget(td, req->fd, &fp, &rd);
		if (error != 0)
			return (error);
		req->out[0] = rdom_curproc_within(rd);
		fdrop(fp, td);
		return (0);
	case RDOM_TEST_VM_WALK:
		req->ndom = 0;
		memset(req->walk, 0, sizeof(req->walk));
		return (rdom_faultinj_vm_walk(req));
	case RDOM_TEST_VM_SHADOW:
		if (o == NULL || o2 != NULL)
			return (EBUSY);
		if (req->fd >= 0) {
			error = rdom_faultinj_fget(td, req->fd, &fp, &rd);
			if (error != 0)
				return (error);
		} else
			rd = o->vm_rdom;
		src = o;
		off = 0;
		/* A second reference makes the source shared: a shadow is made. */
		vm_object_reference(src);
		vm_object_shadow(&src, &off, ptoa(o->size), NULL, false, rd);
		if (fp != NULL)
			fdrop(fp, td);
		KASSERT(src != o, ("rdom test: no shadow made"));
		rdom_faultinj_vmobj[req->slot2] = src;
		/* Our own reference moves to the shadow's backing reference. */
		rdom_faultinj_vmobj[req->slot] = NULL;
		vm_object_deallocate(o);
		return (0);
	case RDOM_TEST_VM_SURVIVOR_FREE:
		m = rdom_faultinj_vmsurvivor[req->slot];
		if (m == NULL)
			return (ENOENT);
		rdom_faultinj_vmsurvivor[req->slot] = NULL;
		if (vm_page_unwire_noq(m))
			vm_page_free(m);
		return (0);
	default:
		break;
	}
	if (o == NULL)
		return (ENXIO);
	switch (req->op) {
	case RDOM_TEST_VM_ALLOC:
		VM_OBJECT_WLOCK(o);
		m = vm_page_alloc(o, req->pindex, VM_ALLOC_NORMAL |
		    (req->flags & (VM_ALLOC_RDOM_DEFER | VM_ALLOC_RDOM_FORCE)));
		if (m != NULL) {
			vm_page_valid(m);
			vm_page_activate(m);
			vm_page_xunbusy(m);
		}
		VM_OBJECT_WUNLOCK(o);
		return (m == NULL ? ENOMEM : 0);
	case RDOM_TEST_VM_MARK:
		VM_OBJECT_WLOCK(o);
		m = vm_page_lookup(o, req->pindex);
		if (m == NULL)
			error = ENOENT;
		else if ((m->a.flags & PGA_RDOMCHG) != 0)
			error = EBUSY;
		else if (o->vm_rdom == NULL)
			error = EINVAL;
		else
			error = vm_page_rdom_charge_new(m);
		VM_OBJECT_WUNLOCK(o);
		return (error);
	case RDOM_TEST_VM_FREE:
		VM_OBJECT_WLOCK(o);
		m = vm_page_lookup(o, req->pindex);
		if (m == NULL) {
			VM_OBJECT_WUNLOCK(o);
			return (ENOENT);
		}
		if (vm_page_busy_acquire(m, VM_ALLOC_WAITFAIL) == 0) {
			VM_OBJECT_WUNLOCK(o);
			return (EBUSY);
		}
		vm_page_free(m);
		VM_OBJECT_WUNLOCK(o);
		return (0);
	case RDOM_TEST_VM_DESTROY:
		rdom_faultinj_vmobj[req->slot] = NULL;
		vm_object_deallocate(o);
		return (0);
	case RDOM_TEST_VM_WIRE:
		VM_OBJECT_WLOCK(o);
		m = vm_page_lookup(o, req->pindex);
		if (m == NULL || rdom_faultinj_vmsurvivor[req->slot] != NULL) {
			VM_OBJECT_WUNLOCK(o);
			return (EINVAL);
		}
		vm_page_wire(m);
		rdom_faultinj_vmsurvivor[req->slot] = m;
		VM_OBJECT_WUNLOCK(o);
		return (0);
	case RDOM_TEST_VM_COLLAPSE:
		VM_OBJECT_WLOCK(o);
		if ((o->flags & OBJ_ANON) != 0)
			vm_object_collapse(o);
		VM_OBJECT_WUNLOCK(o);
		return (0);
	case RDOM_TEST_VM_RENAME:
		if (o2 == NULL || o == o2)
			return (EINVAL);
		if ((uintptr_t)o < (uintptr_t)o2) {
			VM_OBJECT_WLOCK(o);
			VM_OBJECT_WLOCK(o2);
		} else {
			VM_OBJECT_WLOCK(o2);
			VM_OBJECT_WLOCK(o);
		}
		vm_page_iter_init(&pages, o);
		m = vm_radix_iter_lookup(&pages, req->pindex);
		error = ENOENT;
		if (m != NULL) {
			if (!vm_page_tryxbusy(m))
				error = EBUSY;
			else {
				error = vm_page_iter_rename(&pages, m, o2,
				    req->pindex) ? 0 : ENOMEM;
				vm_page_xunbusy(m);
			}
		}
		VM_OBJECT_WUNLOCK(o2);
		VM_OBJECT_WUNLOCK(o);
		return (error);
	case RDOM_TEST_VM_RECLAIM:
		VM_OBJECT_WLOCK(o);
		m = vm_page_lookup(o, req->pindex);
		pa = m == NULL ? 0 : VM_PAGE_TO_PHYS(m);
		VM_OBJECT_WUNLOCK(o);
		if (m == NULL)
			return (ENOENT);
		/* Free the one page frame the page is in: it is moved. */
		error = vm_page_reclaim_contig(VM_ALLOC_NORMAL, 1, pa,
		    pa + PAGE_SIZE, PAGE_SIZE, 0);
		return (error);
	case RDOM_TEST_VM_SKEW:
		atomic_add_int(&o->rdom_pages, 1);
		return (0);
	case RDOM_TEST_VM_SWAPOUT: {
		bool eio;

		/*
		 * Write the page to swap as the laundry does, but
		 * synchronously, then free it: the swap pager keeps the only
		 * copy, as after a pageout.  The object lock is dropped
		 * inside the write, so the page is looked up again after it.
		 */
		VM_OBJECT_WLOCK(o);
		m = vm_page_lookup(o, req->pindex);
		if (m == NULL) {
			VM_OBJECT_WUNLOCK(o);
			return (ENOENT);
		}
		if (!vm_page_tryxbusy(m)) {
			VM_OBJECT_WUNLOCK(o);
			return (EBUSY);
		}
		if (vm_page_wired(m) || !vm_page_all_valid(m)) {
			vm_page_xunbusy(m);
			VM_OBJECT_WUNLOCK(o);
			return (EINVAL);
		}
		pmap_remove_write(m);
		vm_page_dirty(m);
		(void)vm_pageout_flush(&m, 1, VM_PAGER_PUT_SYNC, &eio);
		error = 0;
		if (eio)
			error = ENOSPC;		/* no swap device or no space */
		else if (!vm_pager_has_page(o, req->pindex, NULL, NULL))
			error = EIO;
		else if ((m = vm_page_lookup(o, req->pindex)) != NULL) {
			/*
			 * As the page daemon frees a clean page: only if no
			 * mapping or wiring appeared while the lock was
			 * dropped.
			 */
			if (!vm_page_tryxbusy(m))
				error = EBUSY;
			else if (!vm_page_try_remove_all(m)) {
				vm_page_xunbusy(m);
				error = EBUSY;
			} else if (m->dirty != 0) {
				vm_page_xunbusy(m);
				error = EAGAIN;
			} else
				vm_page_free(m);
		}
		VM_OBJECT_WUNLOCK(o);
		return (error);
	}
	case RDOM_TEST_VM_ZERO_PARTIAL:
		return (rdom_faultinj_vm_zero_partial(o, req->pindex));
	case RDOM_TEST_VM_STATE:
		VM_OBJECT_RLOCK(o);
		req->out[0] = o->rdom_pages;
		req->out[1] = o->resident_page_count;
		rdom_faultinj_vm_count(o, &req->out[2], &req->out[3]);
		req->out[4] = o->backing_object != NULL;
		req->out[5] = rdom_id(o->vm_rdom);
		VM_OBJECT_RUNLOCK(o);
		return (0);
	default:
		return (EINVAL);
	}
}

int
rdom_faultinj_vm_ioctl(struct thread *td, caddr_t data)
{
	int error;

	sx_xlock(&rdom_faultinj_vmsx);
	error = rdom_faultinj_vm_op(td, (struct rdom_test_vm *)data);
	sx_xunlock(&rdom_faultinj_vmsx);
	return (error);
}
