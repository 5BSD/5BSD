/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Experimental ULE prison-group implementation. Included by sched_ule.c only
 * with SCHED_JAIL_WEIGHTS. No supported-runtime capability is advertised.
 */
#ifndef _KERN_SCHED_ULE_GROUP_H_
#define _KERN_SCHED_ULE_GROUP_H_

#define UG_MAX_GROUPS 256
#define UG_MAX_DEPTH 32
#define UG_WEIGHT_MIN 2
#define UG_WEIGHT_MAX 262144
#define UG_WEIGHT_DEFAULT 1024
#define UG_WEIGHT_SCALE (UINT64_C(1) << 20)
#define UG_SERVICE_SHIFT 32

struct ug_group;
TAILQ_HEAD(ug_threadq, td_sched);
LIST_HEAD(ug_children, ug_group);

/*
 * All mutable fields are protected by ug_lock, below every TDQ lock.
 * Group/per-CPU storage is allocated in sleeping prison creation context.
 * Auxiliary thread links do not replace td_runq or td_rqindex.
 */
struct ug_cpu {
	struct ug_threadq queues[RQ_NQS];
	uint64_t bits[(RQ_NQS + 63) / 64];
	uint64_t runnable;
	uint64_t direct;
	uint64_t queued;
	uint64_t direct_queued;
	uint64_t effective;
	uint64_t direct_effective;
	struct td_sched *scan;
	u_int scan_index;
	/* Local virtual service, NEVER compared with another CPU's history. */
	__uint128_t service;
	__uint128_t direct_service;
	__uint128_t floor;
	bool placed;
	bool direct_placed;
};

struct ug_group {
	struct ug_group *parent;
	struct ug_children children;
	LIST_ENTRY(ug_group) sibling;
	struct ug_cpu *cpu;
	struct prison *prison;
	uint64_t runnable;
	uint64_t direct;
	u_int weight;
	u_int depth;
	u_int slot;
	/* Immutable while linked: ancestors retain their slots through children. */
	uint64_t ancestors[(UG_MAX_GROUPS + 63) / 64];
};

/* Only kernel priority lending populates this per-CPU progress index. */
struct ug_borrow_cpu {
	struct ug_threadq queues[RQ_NQS];
	uint64_t bits[(RQ_NQS + 63) / 64];
};

/* Frozen for one local dispatch; remote demand changes affect the next one. */
struct ug_charge {
	struct ug_group *group;
	uint64_t weight;
	bool direct;
};

struct ug_dispatch {
	struct thread *thread;
	uint64_t runtime;
	u_int count;
	struct ug_charge path[UG_MAX_DEPTH + 1];
};

static struct mtx ug_lock;
static struct ug_group *ug_root;
static u_int ug_groups;
static int ug_supported;
static struct ug_group *ug_slots[UG_MAX_GROUPS];
/* Shared scratch protected by ug_lock, never kernel-stack allocated. */
#ifdef SMP
static uint64_t ug_balance_sums[2][UG_MAX_GROUPS];
#endif
static int ug_cpu_ids[MAXCPU];
static u_int ug_ncpus;

static struct ug_dispatch ug_dispatches[MAXCPU];
static struct ug_borrow_cpu ug_borrowed[MAXCPU];
static struct ug_group ug_root_storage;
static struct ug_cpu ug_root_cpu[MAXCPU];
static MALLOC_DEFINE(M_ULEGROUP, "ulegroup", "ULE jail group queues");

#define UG_LOCK() mtx_lock_spin(&ug_lock)
#define UG_UNLOCK() mtx_unlock_spin(&ug_lock)
#define UG_ASSERT() mtx_assert(&ug_lock, MA_OWNED)

/* A timeshare-class kernel thread may intentionally run at an idle
 * priority (e.g. vmlazyinit). It must retain ULE's global idle precedence,
 * not make a weighted ordinary entity eligible without an ordinary queue. */
static bool
ug_ordinary(struct thread *td)
{

	return (PRI_BASE(td->td_pri_class) == PRI_TIMESHARE &&
	    td->td_priority < PRI_MIN_IDLE && !TD_IS_IDLETHREAD(td));
}

/* ts_cpu may already name a pending migration destination. */
static int
ug_membership_cpu(struct thread *td)
{
	struct td_sched *ts;

	ts = td_get_sched(td);
	if (ts->ts_group_counted)
		return (ts->ts_group_cpu);
	return (TD_IS_RUNNING(td) ? td->td_oncpu : ts->ts_cpu);
}

/* Avoid compiler-runtime 128-bit division in a kernel translation unit. */
static __uint128_t
ug_divide(__uint128_t numerator, uint64_t denominator)
{
	__uint128_t quotient, remainder;
	int bit, shift;

	KASSERT(denominator != 0, ("ULE group zero weight"));
	if ((denominator & (denominator - 1)) == 0)
		return (numerator >> __builtin_ctzll(denominator));
	if ((numerator >> 64) == 0)
		return ((uint64_t)numerator / denominator);
	/* floor(n/d) is unchanged by cancelling d's power-of-two factor.
	 * Keep this after the common narrow path; no extra work for that case.
	 */
	shift = __builtin_ctzll(denominator);
	if (shift != 0) {
		numerator >>= shift;
		denominator >>= shift;
		if ((numerator >> 64) == 0)
			return ((uint64_t)numerator / denominator);
	}
	quotient = (__uint128_t)((uint64_t)(numerator >> 64) /
	    denominator) << 64;
	remainder = (uint64_t)(numerator >> 64) % denominator;
	for (bit = 63; bit >= 0; bit--) {
		remainder = (remainder << 1) | ((numerator >> bit) & 1);
		if (remainder >= denominator) {
			remainder -= denominator;
			quotient |= (__uint128_t)1 << bit;
		}
	}
	return (quotient);
}

/*
 * Runnable demand partitions weight, but does not create group entitlement.
 * Fixed point retains nonzero local weight for the minimum OCI share value.
 */
static uint64_t
ug_weight(struct ug_group *group, int cpu, bool direct)
{
	struct ug_cpu *view;
	uint64_t local, total, weight;

	UG_ASSERT();
	view = &group->cpu[cpu];
	local = direct ? view->direct : view->runnable;
	total = direct ? group->direct : group->runnable;
	KASSERT(local != 0 && total >= local,
	    ("ULE group inconsistent demand"));
	weight = (uint64_t)(direct ? UG_WEIGHT_DEFAULT : group->weight) *
	    UG_WEIGHT_SCALE;
	return (MAX((uint64_t)ug_divide((__uint128_t)weight * local,
	    total), UINT64_C(1)));
}

static void ug_place(struct ug_group *, int, bool);
static void ug_init_ancestors(struct ug_group *);

/* Called exactly at ULE load add/rem, including running threads. */
static void
ug_demand(struct ug_group *leaf, int cpu, bool add)
{
	struct ug_group *group;
	struct ug_cpu *view;

	UG_ASSERT();
	if (add) {
		if (leaf->cpu[cpu].direct == 0)
			ug_place(leaf, cpu, true);
		leaf->direct++;
		leaf->cpu[cpu].direct++;
	} else {
		KASSERT(leaf->direct != 0 && leaf->cpu[cpu].direct != 0,
		    ("ULE group direct demand underflow"));
		leaf->direct--;
		leaf->cpu[cpu].direct--;
	}
	for (group = leaf; group != NULL; group = group->parent) {
		view = &group->cpu[cpu];
		if (add) {
			if (group->parent != NULL && view->runnable == 0)
				ug_place(group, cpu, false);
			group->runnable++;
			view->runnable++;
		} else {
			KASSERT(group->runnable != 0 && view->runnable != 0,
			    ("ULE group ancestor demand underflow"));
			group->runnable--;
			view->runnable--;
		}
	}
}

static void
ug_borrow_remove(struct td_sched *ts, int cpu)
{
	struct ug_borrow_cpu *view;
	u_int index;

	UG_ASSERT();
	if (!ts->ts_borrow_queued)
		return;
	view = &ug_borrowed[cpu];
	index = ts->ts_borrow_priority;
	TAILQ_REMOVE(&view->queues[index], ts, ts_borrow_link);
	if (TAILQ_EMPTY(&view->queues[index]))
		view->bits[index / 64] &= ~(UINT64_C(1) << (index % 64));
	ts->ts_borrow_queued = false;
}

static void
ug_borrow_insert(struct td_sched *ts, struct thread *td, int cpu)
{
	struct ug_borrow_cpu *view;
	u_int index;

	UG_ASSERT();
	if ((td->td_flags & TDF_BORROWING) == 0)
		return;
	KASSERT(!ts->ts_borrow_queued, ("ULE duplicate borrowed owner"));
	view = &ug_borrowed[cpu];
	index = td->td_priority;
	TAILQ_INSERT_TAIL(&view->queues[index], ts, ts_borrow_link);
	view->bits[index / 64] |= UINT64_C(1) << (index % 64);
	ts->ts_borrow_priority = index;
	ts->ts_borrow_queued = true;
}

/* Also handles a lend/unlend whose numeric priority did not change. */
static void
ug_borrow_refresh(struct thread *td)
{
	struct td_sched *ts;
	int cpu;

	THREAD_LOCK_ASSERT(td, MA_OWNED);
	ts = td_get_sched(td);
	if (!ts->ts_group_queued)
		return;
	cpu = ug_membership_cpu(td);
	UG_LOCK();
	ug_borrow_remove(ts, cpu);
	ug_borrow_insert(ts, td, cpu);
	UG_UNLOCK();
}

static struct thread *
ug_borrow_first(int cpu)
{
	struct ug_borrow_cpu *view;
	u_int word, index;

	UG_ASSERT();
	view = &ug_borrowed[cpu];
	for (word = 0; word < nitems(view->bits); word++) {
		if (view->bits[word] == 0)
			continue;
		index = word * 64 + __builtin_ctzll(view->bits[word]);
		return (TAILQ_FIRST(&view->queues[index])->ts_group_thread);
	}
	return (NULL);
}

/* Queue membership uses final existing ULE rqindex, including batch rotation. */
static void
ug_enqueue(struct td_sched *ts, struct thread *td, int cpu, bool head)
{
	struct ug_group *group;
	struct ug_cpu *view;
	u_int index;

	UG_ASSERT();
	KASSERT(!ts->ts_group_queued, ("ULE group duplicate enqueue"));
	group = ts->ts_group;
	view = &group->cpu[cpu];
	index = td->td_rqindex;
	KASSERT(index < RQ_NQS, ("ULE group invalid queue"));
	ts->ts_group_thread = td;
	ts->ts_group_queued = true;
	ug_borrow_insert(ts, td, cpu);
	if (head)
		TAILQ_INSERT_HEAD(&view->queues[index], ts, ts_group_link);
	else
		TAILQ_INSERT_TAIL(&view->queues[index], ts, ts_group_link);
	view->bits[index / 64] |= UINT64_C(1) << (index % 64);
	if (view->direct == 0)
		ug_place(group, cpu, true);
	view->direct_queued++;
	for (; group != NULL; group = group->parent) {
		if (group->parent != NULL && group->cpu[cpu].runnable == 0)
			ug_place(group, cpu, false);
		group->cpu[cpu].queued++;
	}
}

static void
ug_dequeue(struct td_sched *ts, struct thread *td, int cpu)
{
	struct ug_group *group;
	struct ug_cpu *view;
	u_int index;

	UG_ASSERT();
	KASSERT(ts->ts_group_queued && ts->ts_group_thread == td,
	    ("ULE group invalid dequeue"));
	group = ts->ts_group;
	view = &group->cpu[cpu];
	index = td->td_rqindex;
	if (view->scan == ts) {
		view->scan = TAILQ_NEXT(ts, ts_group_link);
		if (view->scan == NULL)
			view->scan_index = (index + 1) % RQ_NQS;
	}
	ug_borrow_remove(ts, cpu);
	TAILQ_REMOVE(&view->queues[index], ts, ts_group_link);
	if (TAILQ_EMPTY(&view->queues[index]))
		view->bits[index / 64] &= ~(UINT64_C(1) << (index % 64));
	ts->ts_group_queued = false;
	KASSERT(view->direct_queued != 0, ("ULE direct queue underflow"));
	view->direct_queued--;
	for (; group != NULL; group = group->parent) {
		KASSERT(group->cpu[cpu].queued != 0,
		    ("ULE ancestor queue underflow"));
		group->cpu[cpu].queued--;
	}
}

/* Bounded priority lookup; no walk over an arbitrary number of threads. */
static struct thread *
ug_first(struct ug_cpu *view, u_int first, u_int last)
{
	struct td_sched *ts;
	u_int index;

	UG_ASSERT();
	for (index = first; index <= last; index++) {
		if ((view->bits[index / 64] &
		    (UINT64_C(1) << (index % 64))) == 0)
			continue;
		ts = TAILQ_FIRST(&view->queues[index]);
		KASSERT(ts != NULL, ("ULE group bitmap mismatch"));
		return (ts->ts_group_thread);
	}
	return (NULL);
}

/*
 * A dormant local entity cannot bring credit from another CPU or accumulate
 * credit while idle. Existing positive local debt is retained.
 */
static void
ug_place(struct ug_group *group, int cpu, bool direct)
{
	struct ug_cpu *view;
	__uint128_t floor;

	UG_ASSERT();
	view = &group->cpu[cpu];
	floor = direct ? view->floor : group->parent->cpu[cpu].floor;
	if (direct) {
		if (!view->direct_placed || view->direct_service < floor)
			view->direct_service = floor;
		view->direct_placed = true;
	} else {
		if (!view->placed || view->service < floor)
			view->service = floor;
		view->placed = true;
	}
}

/*
 * Reweight only at a local dispatch boundary, after its old-weight charge.
 * Remote enqueue/weight updates change demand, not this local service image.
 * Preserve positive service lead in physical-service units. Idle placement
 * discards negative credit; no sleeping entity obtains unlimited credit.
 */
static void
ug_reweight(struct ug_group *group, int cpu, bool direct)
{
	struct ug_cpu *view;
	__uint128_t *service, floor, lag, quotient, remainder;
	uint64_t *previous, weight;

	UG_ASSERT();
	view = &group->cpu[cpu];
	service = direct ? &view->direct_service : &view->service;
	previous = direct ? &view->direct_effective : &view->effective;
	floor = direct ? view->floor : group->parent->cpu[cpu].floor;
	weight = ug_weight(group, cpu, direct);
	if (*previous != 0 && *previous != weight && *service > floor) {
		lag = *service - floor;
		/* Divide first to avoid a needlessly overflowing wide product. */
		quotient = ug_divide(lag, weight);
		remainder = lag - quotient * weight;
		*service = floor + quotient * *previous +
		    ug_divide(remainder * *previous, weight);
	}
	*previous = weight;
}

/*
 * Remove a common CPU-local origin before reweighting. Inactive entities lose
 * negative credit, but retain positive lead. This is not cross-CPU rebasing.
 */
static void
ug_normalize(struct ug_group *group, int cpu)
{
	struct ug_group *child;
	struct ug_cpu *view;
	__uint128_t origin;

	UG_ASSERT();
	view = &group->cpu[cpu];
	origin = view->floor;
	if (origin == 0)
		return;
	view->direct_service = view->direct_service > origin ?
	    view->direct_service - origin : 0;
	LIST_FOREACH(child, &group->children, sibling)
		child->cpu[cpu].service = child->cpu[cpu].service > origin ?
		    child->cpu[cpu].service - origin : 0;
	view->floor = 0;
}

/* Returns a direct-task leaf. At most UG_MAX_GROUPS entities are inspected. */
static struct ug_group *
ug_choose_group(struct ug_group *group, int cpu)
{
	struct ug_group *child, *best;
	struct ug_cpu *view;
	__uint128_t service;
	bool found, direct;

	UG_ASSERT();
	for (;;) {
		ug_normalize(group, cpu);
		view = &group->cpu[cpu];
		best = NULL;
		found = direct = view->direct_queued != 0;
		if (direct)
			ug_reweight(group, cpu, true);
		service = view->direct_service;
		LIST_FOREACH(child, &group->children, sibling) {
			if (child->cpu[cpu].queued == 0)
				continue;
			ug_reweight(child, cpu, false);
			if (!found || child->cpu[cpu].service < service) {
				best = child;
				service = child->cpu[cpu].service;
				found = true;
				direct = false;
			}
		}
		if (!found)
			return (NULL);
		if (view->floor < service)
			view->floor = service;
		if (direct)
			return (group);
		group = best;
	}
}

/*
 * Existing mi_switch() updates td_runtime before invoking the scheduler.
 * The same thread's counter is used; no subtraction of remote CPU clocks.
 * Service units have the existing scheduler's interrupt-accounting limitations.
 */
static void
ug_dispatch_charge(struct thread *td, int cpu, uint64_t runtime)
{
	struct ug_dispatch *dispatch;
	struct ug_charge *charge;
	struct ug_cpu *view;
	__uint128_t amount;
	uint64_t elapsed;
	u_int i;

	UG_ASSERT();
	dispatch = &ug_dispatches[cpu];
	if (dispatch->thread == NULL)
		return;
	KASSERT(dispatch->thread == td, ("ULE group dispatch owner mismatch"));
	KASSERT(runtime >= dispatch->runtime,
	    ("ULE group runtime counter reversed"));
	elapsed = runtime - dispatch->runtime;
	for (i = 0; i < dispatch->count; i++) {
		charge = &dispatch->path[i];
		view = &charge->group->cpu[cpu];
		amount = ug_divide(((__uint128_t)elapsed * UG_WEIGHT_SCALE) <<
		    UG_SERVICE_SHIFT,
		    charge->weight);
		if (charge->direct)
			view->direct_service += amount;
		else
			view->service += amount;
	}
	dispatch->runtime = runtime;
}

static void
ug_dispatch_finish(struct thread *td, int cpu, uint64_t runtime)
{

	ug_dispatch_charge(td, cpu, runtime);
	ug_dispatches[cpu].thread = NULL;
	ug_dispatches[cpu].count = 0;
}

/* proc0_post explicitly resets accounting, not an unexplained counter reversal.
 * Charge completed service in the old epoch; preserve the frozen charge path
 * and weights for the unfinished dispatch in the new zero-based epoch. */
static void
ug_dispatch_reset(struct thread *td, int cpu)
{
	struct ug_dispatch *dispatch;

	UG_ASSERT();
	dispatch = &ug_dispatches[cpu];
	if (dispatch->thread != td)
		return;
	ug_dispatch_charge(td, cpu, td->td_runtime);
	dispatch->runtime = 0;
}

void
sched_jail_runtime_reset(struct thread *td)
{

	THREAD_LOCK_ASSERT(td, MA_OWNED);
	if (!TD_IS_RUNNING(td))
		return;
	UG_LOCK();
	ug_dispatch_reset(td, ug_membership_cpu(td));
	UG_UNLOCK();
}

static void
ug_dispatch_start(struct thread *td, int cpu)
{
	struct ug_dispatch *dispatch;
	struct ug_group *group;
	struct ug_charge *charge;

	UG_ASSERT();
	dispatch = &ug_dispatches[cpu];
	KASSERT(dispatch->thread == NULL, ("ULE group unfinished dispatch"));
	if (!ug_ordinary(td))
		return;
	dispatch->thread = td;
	dispatch->runtime = td->td_runtime;
	group = td_get_sched(td)->ts_group;
	charge = &dispatch->path[dispatch->count++];
	charge->group = group;
	charge->direct = true;
	ug_reweight(group, cpu, true);
	charge->weight = group->cpu[cpu].direct_effective;
	for (; group->parent != NULL; group = group->parent) {
		KASSERT(dispatch->count < nitems(dispatch->path),
		    ("ULE group path overflow"));
		charge = &dispatch->path[dispatch->count++];
		charge->group = group;
		charge->direct = false;
		ug_reweight(group, cpu, false);
		charge->weight = group->cpu[cpu].effective;
	}
}

static struct thread *
ug_choose_thread(struct tdq *tdq)
{
	struct ug_group *group;
	struct ug_cpu *view;
	struct thread *td;
	u_int first;

	UG_ASSERT();
	group = ug_choose_group(ug_root, tdq->tdq_id);
	if (group == NULL)
		return (NULL);
	view = &group->cpu[tdq->tdq_id];
	td = ug_first(view, RQ_RT_POL_MIN, RQ_RT_POL_MAX);
	if (td != NULL)
		return (td);
	first = RQ_TS_POL_MIN + tdq->tdq_ts_deq_off;
	td = ug_first(view, first, RQ_TS_POL_MAX);
	if (td == NULL && first != RQ_TS_POL_MIN)
		td = ug_first(view, RQ_TS_POL_MIN, first - 1);
	KASSERT(td != NULL, ("ULE group eligible without ordinary thread"));
	return (td);
}

static void
ug_init_views(struct ug_group *group)
{
	u_int cpu, queue;

	LIST_INIT(&group->children);
	for (cpu = 0; cpu <= mp_maxid; cpu++)
		for (queue = 0; queue < RQ_NQS; queue++)
			TAILQ_INIT(&group->cpu[cpu].queues[queue]);
}

/* Build only after assigning a slot, under UG_LOCK (root before publication).
 * A linked descendant retains each ancestor prison and thus its slot. Detached
 * groups cannot be scheduled; late destruction never reads these mask bits.
 */
static void
ug_init_ancestors(struct ug_group *group)
{

	UG_ASSERT();
	KASSERT(group->slot < UG_MAX_GROUPS, ("ULE invalid ancestor slot"));
	if (group->parent != NULL)
		memcpy(group->ancestors, group->parent->ancestors,
		    sizeof(group->ancestors));
	else
		bzero(group->ancestors, sizeof(group->ancestors));
	group->ancestors[group->slot / 64] |= UINT64_C(1) <<
	    (group->slot % 64);
}

static void
ug_boot(void)
{
	int cpu;
	u_int queue;

	mtx_init(&ug_lock, "ULE jail groups", NULL, MTX_SPIN);
	ug_root = &ug_root_storage;
	ug_root->cpu = ug_root_cpu;
	ug_root->prison = &prison0;
	ug_root->weight = UG_WEIGHT_DEFAULT;
	ug_init_views(ug_root);
	prison0.pr_sched_group = ug_root;
	td_get_sched(&thread0)->ts_group = ug_root;
	UG_LOCK();
	ug_init_ancestors(ug_root);
	UG_UNLOCK();
	ug_groups = 1;
	ug_slots[0] = ug_root;
	CPU_FOREACH(cpu) {
		ug_cpu_ids[ug_ncpus++] = cpu;
		for (queue = 0; queue < RQ_NQS; queue++)
			TAILQ_INIT(&ug_borrowed[cpu].queues[queue]);
	}
}

/* Called with the new prison retained, before publication/attachment. */
int
sched_jail_create(struct prison *pr)
{
	struct ug_group *group, *parent;
	u_int slot;

	parent = pr->pr_parent->pr_sched_group;
	if (parent == NULL)
		return (EOPNOTSUPP);
	if (parent->depth >= UG_MAX_DEPTH)
		return (E2BIG);
	group = malloc(sizeof(*group), M_ULEGROUP, M_WAITOK | M_ZERO);
	group->cpu = mallocarray(mp_maxid + 1, sizeof(*group->cpu),
	    M_ULEGROUP, M_WAITOK | M_ZERO);
	group->parent = parent;
	group->prison = pr;
	group->weight = UG_WEIGHT_DEFAULT;
	group->depth = parent->depth + 1;
	ug_init_views(group);
	UG_LOCK();
	if (ug_groups == UG_MAX_GROUPS) {
		UG_UNLOCK();
		free(group->cpu, M_ULEGROUP);
		free(group, M_ULEGROUP);
		return (ENOSPC);
	}
	for (slot = 1; slot < UG_MAX_GROUPS; slot++)
		if (ug_slots[slot] == NULL)
			break;
	KASSERT(slot < UG_MAX_GROUPS, ("ULE group slot accounting"));
	group->slot = slot;
	ug_init_ancestors(group);
	ug_slots[slot] = group;
	ug_groups++;
	LIST_INSERT_HEAD(&parent->children, group, sibling);
	pr->pr_sched_group = group;
	UG_UNLOCK();
	return (0);
}

/*
 * Last prison reference, before releasing its parent reference.  allprison_lock
 * and the prison mutex serialize prison teardown; UG_LOCK serializes scheduler
 * topology.  Detach now, while the parent allocation is still retained.  Keep
 * the detached allocation for destruction outside the prison locks.
 */
void
sched_jail_unlink(struct prison *pr)
{
	struct ug_group *group;

	group = pr->pr_sched_group;
	if (group == NULL)
		return;
	UG_LOCK();
	KASSERT(group != ug_root && group->runnable == 0 &&
	    LIST_EMPTY(&group->children), ("ULE jail unlinked while active"));
	if (group->parent != NULL) {
		KASSERT(ug_slots[group->slot] == group,
		    ("ULE jail slot identity changed"));
		ug_slots[group->slot] = NULL;
		LIST_REMOVE(group, sibling);
		group->parent = NULL;
		ug_groups--;
	}
	UG_UNLOCK();
}

/* Already detached: never touch the old parent or a possibly reused slot. */
void
sched_jail_destroy(struct prison *pr)
{
	struct ug_group *group;

	group = pr->pr_sched_group;
	if (group == NULL)
		return;
	KASSERT(group != ug_root && group->parent == NULL &&
	    group->runnable == 0 && LIST_EMPTY(&group->children),
	    ("ULE jail freed before unlink"));
	pr->pr_sched_group = NULL;
	free(group->cpu, M_ULEGROUP);
	free(group, M_ULEGROUP);
}

int
sched_jail_set_weight(struct prison *pr, u_int weight)
{

	if (pr == &prison0 || weight < UG_WEIGHT_MIN || weight > UG_WEIGHT_MAX)
		return (EINVAL);
	if (pr->pr_sched_group == NULL)
		return (EOPNOTSUPP);
	UG_LOCK();
	pr->pr_sched_group->weight = weight;
	/* Each CPU folds the new value into its next dispatch, not a live run. */
	UG_UNLOCK();
	return (0);
}

u_int
sched_jail_get_weight(struct prison *pr)
{
	u_int weight;

	UG_LOCK();
	weight = pr->pr_sched_group->weight;
	UG_UNLOCK();
	return (weight);
}

/*
 * The attach caller retains both prisons and has SINGLE_BOUNDARY quiescence.
 * It must call before dropping old credentials. No allocation or fallible work
 * remains here. Other process threads may be inhibited, but must not execute.
 */
void
sched_jail_attach(struct proc *p, struct prison *pr)
{
	struct ug_group *target;
	struct ug_dispatch *dispatch;
	struct td_sched *ts;
	struct thread *td;
	uint64_t boundary;
	bool counted, queued, running;
	int cpu;

	PROC_LOCK_ASSERT(p, MA_OWNED);
	target = pr->pr_sched_group;
	KASSERT(target != NULL, ("ULE attach without prepared group"));
	FOREACH_THREAD_IN_PROC(p, td) {
		thread_lock(td);
		ts = td_get_sched(td);
		cpu = ug_membership_cpu(td);
		if (ts->ts_group == target) {
			thread_unlock(td);
			continue;
		}
		running = TD_IS_RUNNING(td);
		KASSERT(!running || td == curthread,
		    ("ULE jail attach without thread quiescence"));
		/* Sample before ug_lock: a timecounter callback must not nest it. */
		boundary = running ? td->td_runtime + cpu_ticks() -
		    PCPU_GET(switchtime) : 0;
		UG_LOCK();
		if (running)
			ug_dispatch_finish(td, cpu, boundary);
		queued = ts->ts_group_queued;
		counted = ts->ts_group_counted;
		if (queued)
			ug_dequeue(ts, td, cpu);
		if (counted)
			ug_demand(ts->ts_group, cpu, false);
		ts->ts_group = target;
		if (queued)
			ug_enqueue(ts, td, cpu, false);
		if (counted)
			ug_demand(target, cpu, true);
		if (running) {
			ug_dispatch_start(td, cpu);
			dispatch = &ug_dispatches[cpu];
			if (dispatch->thread != NULL)
				dispatch->runtime = boundary;
		}
		UG_UNLOCK();
		thread_unlock(td);
	}
}

#ifdef SMP
/* Constant per-group candidate budget; a retained cursor avoids head bias. */
static struct thread *
ug_movable(struct ug_cpu *view, int destination)
{
	struct td_sched *ts;
	struct thread *td;
	u_int examined, empty;

	UG_ASSERT();
	empty = 0;
	for (examined = 0; examined < 8;) {
		if (view->scan == NULL)
			view->scan = TAILQ_FIRST(&view->queues[view->scan_index]);
		if (view->scan == NULL) {
			view->scan_index = (view->scan_index + 1) % RQ_NQS;
			if (++empty == RQ_NQS)
				return (NULL);
			continue;
		}
		ts = view->scan;
		view->scan = TAILQ_NEXT(ts, ts_group_link);
		if (view->scan == NULL)
			view->scan_index = (view->scan_index + 1) % RQ_NQS;
		td = ts->ts_group_thread;
		examined++;
		if (THREAD_CAN_MIGRATE(td) && THREAD_CAN_SCHED(td, destination))
			return (td);
	}
	return (NULL);
}

/* Constant membership lookup, including self; NULL means no hypothetical move. */
static bool
ug_contains(struct ug_group *group, struct ug_group *leaf)
{

	return (leaf != NULL &&
	    (leaf->ancestors[group->slot / 64] &
	    (UINT64_C(1) << (group->slot % 64))) != 0);
}

static uint64_t
ug_estimated_weight(struct ug_group *group, struct ug_group *leaf, int cpu,
    int delta, bool direct)
{
	uint64_t local, total, weight;

	local = direct ? group->cpu[cpu].direct : group->cpu[cpu].runnable;
	total = direct ? group->direct : group->runnable;
	if ((direct && group == leaf) || (!direct && ug_contains(group, leaf))) {
		KASSERT(delta >= 0 || local != 0, ("ULE hypothetical load underflow"));
		local = delta < 0 ? local - 1 : local + delta;
	}
	if (local == 0 || total == 0)
		return (0);
	weight = (uint64_t)(direct ? UG_WEIGHT_DEFAULT : group->weight) *
	    UG_WEIGHT_SCALE;
	return (MAX((uint64_t)ug_divide((__uint128_t)weight * local, total),
	    UINT64_C(1)));
}

static void
ug_balance_snapshot(int cpu, uint64_t sums[UG_MAX_GROUPS])
{
	struct ug_group *group;
	u_int slot;

	UG_ASSERT();
	bzero(sums, sizeof(uint64_t) * UG_MAX_GROUPS);
	for (slot = 0; slot < UG_MAX_GROUPS; slot++) {
		group = ug_slots[slot];
		if (group == NULL)
			continue;
		sums[slot] += ug_estimated_weight(group, NULL, cpu, 0, true);
		if (group->parent != NULL)
			sums[group->parent->slot] +=
			    ug_estimated_weight(group, NULL, cpu, 0, false);
	}
}

/*
 * Placement estimate, not the enforcement ledger: Q48 hierarchical fraction
 * of one CPU per direct task. Very small fractions may quantize to zero.
 * Evaluate destination AFTER the proposed move to avoid an empty-CPU windfall.
 * The cached denominator changes only along the hypothetical moved ancestry.
 */
static uint64_t
ug_opportunity(struct ug_group *leaf, int cpu, int delta,
    const uint64_t sums[UG_MAX_GROUPS])
{
	struct ug_group *group, *entity;
	uint64_t portion, denominator, numerator, previous, count;
	bool direct;

	UG_ASSERT();
	count = leaf->cpu[cpu].direct;
	count = delta < 0 ? count - 1 : count + delta;
	if (count == 0)
		return (0);
	portion = UINT64_C(1) << 48;
	group = leaf;
	entity = leaf;
	direct = true;
	for (;;) {
		previous = ug_estimated_weight(entity, NULL, cpu, 0, direct);
		numerator = ug_estimated_weight(entity, leaf, cpu, delta, direct);
		denominator = sums[group->slot] - previous + numerator;
		if (denominator == 0 || numerator == 0)
			return (0);
		portion = ug_divide((__uint128_t)portion * numerator, denominator);
		if (group->parent == NULL)
			break;
		entity = group;
		group = group->parent;
		direct = false;
	}
	return (portion / count);
}

/* Bounded admitted-group scan; per-group task cursors avoid pinned-head bias. */
static struct thread *
ug_balance_candidate(int source, int destination,
    const uint64_t source_sums[UG_MAX_GROUPS],
    const uint64_t destination_sums[UG_MAX_GROUPS], uint64_t *best_gain)
{
	struct ug_group *group;
	struct thread *td, *best;
	uint64_t before, after, gain;
	u_int slot;

	UG_ASSERT();
	best = NULL;
	gain = 0;
	for (slot = 0; slot < UG_MAX_GROUPS; slot++) {
		group = ug_slots[slot];
		if (group == NULL || group->cpu[source].direct_queued == 0)
			continue;
		td = ug_movable(&group->cpu[source], destination);
		if (td == NULL)
			continue;
		before = ug_opportunity(group, source, 0, source_sums);
		after = ug_opportunity(group, destination, 1, destination_sums);
		if (after > before && after - before > gain) {
			gain = after - before;
			best = td;
		}
	}
	*best_gain = gain;
	return (best);
}

#endif /* SMP */

#endif /* _KERN_SCHED_ULE_GROUP_H_ */
