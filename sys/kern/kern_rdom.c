/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * Resource domains, slices E0a and E0b: identity, lifetime, descriptor
 * rights, creation authority, jail binding and process membership.  The
 * memory counter (E1) is accounting without a caller; the CPU bandwidth quota
 * (E2) is enforced and lives in kern_rdom_cpu.c, which kern_rdom.c serves with
 * the structure it hangs on (the group of a domain, one quota per chain).
 * Every other policy request is refused.
 *
 * Objects
 *
 *   A domain is an entry in a tree below the root domain.  A child names its
 *   parent for life (the chain is immutable), is keyed by a name unique among
 *   its siblings while it is ALIVE, and has a 64-bit id that is never
 *   reused (with the boot identity, a stale id cannot be mistaken for a new
 *   domain).  States:
 *
 *	ALIVE	  may be opened by key, bound to jails and have children.
 *	RETIRED   retired by a holder of CAP_RDOM_DELETE.  Retiring is
 *		  recursive (a retired domain cannot keep a live subtree
 *		  nobody can reach), removes the key (the name is free to
 *		  create again) and fences new bindings, new children and new
 *		  opens.  Jails already bound, and open descriptors, are not
 *		  touched.
 *	DEAD	  RETIRED with no references.  Entered and freed in one
 *		  critical section, so it is never observable.
 *
 *   References are counted in the domain: bound jails (prisons), open
 *   descriptors (handles), live child entries (children) and member
 *   processes (members).  The root
 *   domain is static and never retires.  No tombstone is kept: ids only grow,
 *   so a stale open (expected_id of an identity that is gone, retired or
 *   replaced under the same key) is recognised as ESTALE without any record
 *   of the dead domain.
 *
 * Locks (E0a) and what is proved
 *
 *   allprison_lock  ->  rdom_lock
 *
 *   rdom_lock is a leaf mutex.  While it is held this file takes no other
 *   lock except the lockless uidinfo counter (chgrdomcnt) and never sleeps,
 *   never frees a domain, never calls uifree() and never touches a prison's
 *   locks; frees are collected on a list and done after the unlock.  The
 *   only callers that hold a lock above it are the jail hooks, which hold
 *   allprison_lock (shared or exclusive) and no pr_mtx.  The cdev and
 *   descriptor entry points hold no lock.  Nothing here takes allprison_lock,
 *   so an edge rdom_lock -> allprison_lock does not exist.  PROC_LOCK and
 *   rdom_lock are never nested in either direction: a join or attach takes
 *   its member count before PROC_LOCK and releases the old one after it, and
 *   fork inherits with an atomic add.  A member count is released without
 *   the lock unless it is the last (refcount_release_if_not_last); only a
 *   decrement to zero is made under rdom_lock, so no window exists between
 *   members reaching zero and the reclaim of a retired domain.
 *
 *   A domain bound to a prison is released only from rdom_prison_release(),
 *   called from the prison's last-free path, so the domain's last release
 *   always follows the prison's.  A domain is never released by a path that
 *   can reach prison_free().
 *
 * Prison binding (pr_rdom)
 *
 *   pr_rdom, pr_rdom_bound and the prisons count they imply are changed only
 *   with allprison_lock held exclusive, and only while the prison has no
 *   user references beyond its persistence reference and no children, so no
 *   process is in the jail.  Readers hold allprison_lock (shared is enough)
 *   or own the unpublished prison.  The binding is set once explicitly; the
 *   inherited one made at creation may be replaced by that one explicit
 *   bind.  It is dropped at the prison's last free.
 *
 * Creator accounting
 *
 *   A creator in a jail is charged to the topmost jail of its tree, the
 *   ancestor that is a child of prison0 (pr_rdom_made, bounded by
 *   kern.rdom.max_per_prison), so a tenant's nested jails share one cap and
 *   cannot multiply it by children.max.  The top jail outlives its
 *   descendants (each holds its parent), so the pointer a domain keeps is valid
 *   until that jail's own last free, which clears it.  Charge and uncharge are
 *   both under rdom_lock on that one jail, whichever of the domain or the jail
 *   is freed first; a host creator to its real uid (ui_rdomcnt,
 *   kern.rdom.max_per_uid).  A domain remembers a jailed creator's prison
 *   without a reference (a reference could close a cycle with the binding) on
 *   the prison's pr_rdoms list, under rdom_lock; the prison's last free walks
 *   that list (only the domains it created) and clears the pointers before
 *   the prison is freed.
 *
 * Authority
 *
 *   Authority comes from descriptors.  RDOM_ROOT, the only way to a
 *   descriptor over the global root, is refused to a jailed caller (EPERM) and
 *   in capability mode (ECAPMODE); a jail is handed a descriptor for its own
 *   domain by a host opener.  Every other operation works only on descriptors
 *   the caller holds, and a descriptor reaches only its own subtree (there is
 *   no way to open a parent), so a jail cannot name another tenant's domain.
 *   Creation additionally needs PRIV_RDOM_CREATE, which a jail's root has.
 *
 * Memory counter (E1)
 *
 *   Per-domain limit and usage, charged by single-owner tokens that pin the
 *   domain; no lock on the charge path.  See the section before
 *   rdom_move_decide() and rdom-e1-memory-counter.md.  Nothing charges it
 *   before the VM integration (E4).
 *
 * Process membership (E0b)
 *
 *   p_rdom (struct proc) points at the member's domain, NULL for the root.  A
 *   process deepens (NULL to D, D to a descendant) by rdom_join or jail
 *   attach and never moves otherwise.  A jail's binding changes only while
 *   no process is in it (pr_uref above persistence refuses); an attach takes
 *   its user reference before it drops allprison_lock, and its member count,
 *   which is the retired-domain fence (ESTALE), in the same window, so the
 *   binding it saw is the binding it commits and every process in a bound
 *   jail is at or below the binding.  The commit under PROC_LOCK only
 *   publishes a count already held.
 */

#include "opt_rdom.h"

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/capsicum.h>
#include <sys/conf.h>
#include <sys/fcntl.h>
#include <sys/file.h>
#include <sys/filedesc.h>
#include <sys/jail.h>
#include <sys/kernel.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mutex.h>
#include <sys/priv.h>
#include <sys/proc.h>
#include <sys/queue.h>
#include <sys/rdom.h>
#include <sys/refcount.h>
#include <sys/resourcevar.h>
#include <sys/hash.h>
#include <sys/sdt.h>
#include <sys/stack.h>
#include <sys/stat.h>
#include <sys/sx.h>
#include <sys/sysctl.h>
#include <sys/syslog.h>
#include <sys/sysproto.h>
#include <sys/taskqueue.h>
#include <sys/time.h>
#include <sys/tree.h>
#include <sys/ucred.h>
#include <sys/user.h>
#ifdef RDOM_FAULT_INJECTION
#include <sys/rdom_faultinj.h>
#endif

#include <vm/vm.h>
#include <vm/swap_pager.h>
#include <vm/vm_extern.h>

#include <security/audit/audit.h>
#include <security/mac/mac_framework.h>

/*
 * A switch of the test option that turns off one counter check
 * (debug.rdom.mem_mutate); 0 in a kernel without the option.
 */
#ifdef RDOM_FAULT_INJECTION
#define	RDOM_MUT(bit)	((atomic_load_int(&rdom_faultinj_mutate) & (bit)) != 0)
#else
#define	RDOM_MUT(bit)	(0)
#endif

CTASSERT(sizeof(struct rdom_root) == 56);
CTASSERT(sizeof(struct rdom_open) == 136);
CTASSERT(sizeof(struct rdom_state) == 280);
CTASSERT(sizeof(struct rdom_info) == 296);
CTASSERT(sizeof(struct rdom_retire) == 56);
CTASSERT(sizeof(struct rdom_next) == 320);
/* The counters are uint64_t and the misuse count an u_long: LP64 only. */
CTASSERT(sizeof(uint64_t) == sizeof(u_long));
CTASSERT(sizeof(struct rdom_policy) == 40);

static MALLOC_DEFINE(M_RDOM, "rdom", "Resource domains");

enum rdom_st { RDOM_ST_ALIVE, RDOM_ST_RETIRED, RDOM_ST_DEAD };

struct rdom;
RB_HEAD(rdom_keys, rdom);
RB_HEAD(rdom_ids, rdom);

struct rdom {
	RB_ENTRY(rdom)	key_link;	/* parent's by_key while keyed */
	RB_ENTRY(rdom)	id_link;	/* parent's by_id */
	LIST_ENTRY(rdom) creator_link;	/* creator_pr->pr_rdoms */
	struct rdom	*free_next;	/* reap list */
	struct rdom_keys by_key;
	struct rdom_ids	by_id;
	struct rdom	*parent;	/* immutable */
	struct uidinfo	*creator_ui;	/* host creator: held, charged rdomcnt */
	struct prison	*creator_pr;	/* jailed creator: NOT held (see above) */
	uint64_t	id;		/* immutable, never reused */
	u_int		prisons;	/* references */
	u_int		handles;
	u_int		children;
	u_int		members;	/* processes (refcount(9)) */
	u_int		charges;	/* memory tokens (refcount(9)) */
	uint64_t	mem_limit;	/* RDOM_MEM_UNLIMITED if none */
	uint64_t	mem_charged;	/* committed + reserved, inclusive */
	uint64_t	mem_committed;	/* inclusive */
	uint64_t	mem_failcnt;
	uint64_t	mem_counted;	/* counted charges of this level only */
	uint64_t	mem_overcommit;	/* forced charges that ended over */
	uint64_t	mem_oomerr;	/* SIGBUS BUS_OOMERR posted: own refusals */
	uint64_t	mem_oomerr_foreign; /* ... refused for another domain */
	struct rdom_cpu *cpu;	/* CPU bandwidth group, kept once made */
	u_int		cpu_has;	/* it carries a quota (atomic) */
	uint32_t	depth;
	uint32_t	key_len;
	enum rdom_st	state;
	bool		keyed;
	uint8_t		key[RDOM_KEY_MAX];
};

/*
 * Evaluated under rdom_lock.  A lock-free member release only lowers members
 * from a value above one, so a nonzero reading stays nonzero until its
 * holder's own lock-taking release (rdom(4), invariant I9).
 */
#define	RDOM_REFS(rd)	((rd)->prisons + (rd)->handles + (rd)->children + \
			    refcount_load(&(rd)->members) + \
			    (RDOM_MUT(RDOM_MUT_CHARGES_NOT_REFS) ? 0 : \
			    refcount_load(&(rd)->charges)))

static int
rdom_key_cmp(struct rdom *a, struct rdom *b)
{
	int c;

	c = memcmp(a->key, b->key, MIN(a->key_len, b->key_len));
	if (c != 0)
		return (c);
	return ((a->key_len > b->key_len) - (a->key_len < b->key_len));
}

static int
rdom_id_cmp(struct rdom *a, struct rdom *b)
{

	return ((a->id > b->id) - (a->id < b->id));
}

RB_GENERATE_STATIC(rdom_keys, rdom, key_link, rdom_key_cmp);
RB_GENERATE_STATIC(rdom_ids, rdom, id_link, rdom_id_cmp);

static struct rdom root_domain = {
	.id = 1, .state = RDOM_ST_ALIVE, .mem_limit = RDOM_MEM_UNLIMITED
};
static struct mtx rdom_lock;
MTX_SYSINIT(rdom_lock, &rdom_lock, "resource domains", MTX_DEF);
static uint64_t boot_identity[2];
static uint64_t next_id = 2;		/* (rdom_lock) */
static u_int entries;			/* (rdom_lock) live non-root domains */

/* Limits.  Zero refuses every creation. */
static u_int rdom_max = 16384;
static u_int rdom_max_uid = 1024;
static u_int rdom_max_prison = 256;

static SYSCTL_NODE(_kern, OID_AUTO, rdom, CTLFLAG_RD | CTLFLAG_MPSAFE, 0,
    "Resource domains");
SYSCTL_UINT(_kern_rdom, OID_AUTO, max, CTLFLAG_RWTUN, &rdom_max, 0,
    "Maximum live resource domains");
SYSCTL_UINT(_kern_rdom, OID_AUTO, max_per_uid, CTLFLAG_RWTUN, &rdom_max_uid, 0,
    "Maximum live resource domains per creating real uid");
SYSCTL_UINT(_kern_rdom, OID_AUTO, max_per_prison, CTLFLAG_RWTUN,
    &rdom_max_prison, 0,
    "Maximum live resource domains created from one jail");
SYSCTL_UINT(_kern_rdom, OID_AUTO, count, CTLFLAG_RD, &entries, 0,
    "Live resource domains");
static const uint64_t rdom_features = RDOM_CAP_CPU_BANDWIDTH |
    RDOM_CAP_CPU_NESTED;
SYSCTL_U64(_kern_rdom, OID_AUTO, features, CTLFLAG_RD,
    __DECONST(uint64_t *, &rdom_features), 0,
    "Enforcement feature bits (RDOM_CAP_*)");

static fo_stat_t rdom_stat;
static fo_close_t rdom_close;
static fo_fill_kinfo_t rdom_fill_kinfo;

static const struct fileops rdom_ops = {
	.fo_read = invfo_rdwr,
	.fo_write = invfo_rdwr,
	.fo_truncate = invfo_truncate,
	.fo_ioctl = invfo_ioctl,
	.fo_poll = invfo_poll,
	.fo_kqfilter = invfo_kqfilter,
	.fo_stat = rdom_stat,
	.fo_close = rdom_close,
	.fo_chmod = invfo_chmod,
	.fo_chown = invfo_chown,
	.fo_sendfile = invfo_sendfile,
	.fo_fill_kinfo = rdom_fill_kinfo,
	.fo_flags = DFLAG_PASSABLE,
};

static bool
zero_bytes(const void *p, size_t n)
{
	const uint8_t *b = p;

	while (n-- != 0)
		if (*b++ != 0)
			return (false);
	return (true);
}

static bool
same_boot(const uint64_t boot[2])
{

	return (memcmp(boot, boot_identity, sizeof(boot_identity)) == 0);
}

static bool
rdom_below(struct rdom *rd, struct rdom *anc)
{

	for (; rd != NULL; rd = rd->parent)
		if (rd == anc)
			return (true);
	return (false);
}

/*
 * CPU bandwidth (slices E2 and E2N): the structure the groups hang on.  A
 * domain carries at most one group object (made at the first quota and kept
 * until the domain is reclaimed) and cpu_has says whether its quota is in
 * force.  Quotas nest: a thread is charged at every limited level of its
 * chain, so at most RDOM_CPU_NEST_MAX domains on one chain carry a quota
 * (rdom_cpu_claim() holds that bound for the whole subtree it changes).
 */
struct rdom_cpu *
rdom_cpu_get(struct rdom *rd)
{

	return ((struct rdom_cpu *)atomic_load_acq_ptr(
	    (volatile uintptr_t *)&rd->cpu));
}

/*
 * The groups a thread of a process in start is charged to: the quota domains
 * at or above start, innermost first, at most max of them; the count.  Lock
 * free; the caller keeps start alive (the member count of a process under
 * PROC_LOCK, a descriptor, a held count).
 */
u_int
rdom_cpu_chain(struct rdom *start, struct rdom_cpu **out, u_int max)
{
	struct rdom *rd;
	u_int n;

	n = 0;
	for (rd = start; rd != NULL && rd != &root_domain && n < max;
	    rd = rd->parent)
		if (atomic_load_acq_int(&rd->cpu_has) != 0)
			out[n++] = rdom_cpu_get(rd);
	return (n);
}

/* Is the process in rd or in a descendant of it?  PROC_LOCK(p) is held. */
bool
rdom_proc_within(struct proc *p, struct rdom *rd)
{

	PROC_LOCK_ASSERT(p, MA_OWNED);
	return (rdom_below(p->p_rdom, rd));
}

/*
 * The longest run of limited domains below rd (rd itself not counted).
 * rdom_lock is held, a mutex every reference change takes, for the whole
 * walk: the recursion is bounded by RDOM_DEPTH_MAX and the walk by the
 * subtree, at most kern.rdom.max (16384) domains, and a uid holds at most
 * kern.rdom.max_uid (1024) of them.  A per-domain count of limited
 * descendants would make it constant if that ever matters.
 */
static u_int
rdom_cpu_depth_below(struct rdom *rd)
{
	struct rdom *c;
	u_int d, m;

	mtx_assert(&rdom_lock, MA_OWNED);
	m = 0;
	RB_FOREACH(c, rdom_ids, &rd->by_id) {
		d = rdom_cpu_depth_below(c) + (c->cpu_has != 0 ? 1 : 0);
		if (d > m)
			m = d;
	}
	return (m);
}

/*
 * Make rd carry a quota: EBUSY if that would put more than RDOM_CPU_NEST_MAX
 * limited domains on one chain (the limited ancestors, rd, and the longest
 * run of limited descendants).  On success *gp is the group object of rd,
 * which is fresh if rd had none (the caller frees fresh when *gp is something
 * else) and cpu_has is set.  The caller serializes policy changes
 * (rdom_cpu_set()).
 */
int
rdom_cpu_claim(struct rdom *rd, struct rdom_cpu *fresh, struct rdom_cpu **gp)
{
	struct rdom *a;
	u_int above;
	int error;

	if (rd == &root_domain)
		return (EINVAL);
	error = 0;
	mtx_lock(&rdom_lock);
	if (rd->state == RDOM_ST_DEAD)
		error = ESTALE;
	else if (rd->cpu_has != 0)
		*gp = rd->cpu;
	else {
		above = 0;
		for (a = rd->parent; a != NULL && a != &root_domain;
		    a = a->parent)
			if (a->cpu_has != 0)
				above++;
		if (above + 1 + rdom_cpu_depth_below(rd) > RDOM_CPU_NEST_MAX)
			error = EBUSY;
		else {
			if (rd->cpu == NULL)
				atomic_store_rel_ptr((volatile uintptr_t *)
				    &rd->cpu, (uintptr_t)fresh);
			*gp = rd->cpu;
			atomic_store_rel_int(&rd->cpu_has, 1);
		}
	}
	mtx_unlock(&rdom_lock);
	return (error);
}

/* rd no longer carries a quota; its group object stays. */
void
rdom_cpu_unclaim(struct rdom *rd)
{

	mtx_lock(&rdom_lock);
	atomic_store_rel_int(&rd->cpu_has, 0);
	mtx_unlock(&rdom_lock);
}

/*
 * Reclaim.  All of these run with rdom_lock held and only move a domain onto
 * a list; rdom_free_list() does the frees after the unlock.
 */
static void rdom_mem_return_residual(struct rdom *rd);
static void rdom_mem_limit_reclaimed(struct rdom *rd);

static void
rdom_unlink_locked(struct rdom *rd, struct rdom **list)
{
	struct rdom *parent;

	mtx_assert(&rdom_lock, MA_OWNED);
	KASSERT(rd != &root_domain, ("rdom: reclaiming the root"));
	KASSERT(rd->state == RDOM_ST_RETIRED && RDOM_REFS(rd) == 0,
	    ("rdom %ju: reclaim in state %d with %u/%u/%u/%u/%u refs",
	    (uintmax_t)rd->id, rd->state, rd->prisons, rd->handles,
	    rd->children, refcount_load(&rd->members),
	    refcount_load(&rd->charges)));
	KASSERT(RDOM_MUT(RDOM_MUT_ANY) ||
	    (rd->mem_charged == 0 && rd->mem_committed == 0 &&
	    rd->mem_counted == 0),
	    ("rdom %ju: reclaim with %ju bytes charged, %ju committed, "
	    "%ju counted", (uintmax_t)rd->id, (uintmax_t)rd->mem_charged,
	    (uintmax_t)rd->mem_committed, (uintmax_t)rd->mem_counted));
	rdom_mem_limit_reclaimed(rd);
	rdom_mem_return_residual(rd);
	parent = rd->parent;
	rd->state = RDOM_ST_DEAD;
	rd->cpu_has = 0;
	if (rd->keyed) {
		RB_REMOVE(rdom_keys, &parent->by_key, rd);
		rd->keyed = false;
	}
	RB_REMOVE(rdom_ids, &parent->by_id, rd);
	KASSERT(parent->children > 0, ("rdom %ju: children underflow",
	    (uintmax_t)parent->id));
	parent->children--;
	KASSERT(entries > 0, ("rdom: entries underflow"));
	entries--;
	if (rd->creator_pr != NULL) {
		KASSERT(rd->creator_pr->pr_rdom_made > 0,
		    ("rdom: pr_rdom_made underflow"));
		LIST_REMOVE(rd, creator_link);
		rd->creator_pr->pr_rdom_made--;
		rd->creator_pr = NULL;
	}
	if (rd->creator_ui != NULL)
		(void)chgrdomcnt(rd->creator_ui, -1, 0);
	rd->free_next = *list;
	*list = rd;
}

/* A reference was dropped: reclaim rd and any retired ancestors it freed. */
static void
rdom_reap_locked(struct rdom *rd, struct rdom **list)
{
	struct rdom *parent;

	while (rd != &root_domain && rd->state == RDOM_ST_RETIRED &&
	    RDOM_REFS(rd) == 0) {
		parent = rd->parent;
		rdom_unlink_locked(rd, list);
		rd = parent;
	}
}

/*
 * A domain that owns a CPU group is not freed where its last count was
 * dropped: destroying the group drains its period callout, which may sleep, and
 * the drop can be made with a lock that does not allow it (a VM object's, for
 * the owner of a counted charge).  The domain is already unlinked and
 * unreachable; its group has stopped counting.  A task on the system thread
 * queue destroys the group and frees the domain.
 */
static struct mtx rdom_dead_mtx;
MTX_SYSINIT(rdom_dead_mtx, &rdom_dead_mtx, "resource domains dead", MTX_DEF);
static struct rdom *rdom_dead;			/* (rdom_dead_mtx) */
static void rdom_dead_run(void *, int);
static struct task rdom_dead_task = TASK_INITIALIZER(0, rdom_dead_run, NULL);

static void
rdom_dead_run(void *arg __unused, int pending __unused)
{
	struct rdom *list, *rd;

	mtx_lock(&rdom_dead_mtx);
	list = rdom_dead;
	rdom_dead = NULL;
	mtx_unlock(&rdom_dead_mtx);
	while ((rd = list) != NULL) {
		list = rd->free_next;
		rdom_cpu_destroy(rd->cpu);
		free(rd, M_RDOM);
	}
}

static void
rdom_defer_destroy(struct rdom *rd)
{

	mtx_lock(&rdom_dead_mtx);
	rd->free_next = rdom_dead;
	rdom_dead = rd;
	mtx_unlock(&rdom_dead_mtx);
#ifdef RDOM_FAULT_INJECTION
	/*
	 * The c9b red twin: the domain stays on the list until the next
	 * deferred destroy starts the task (a delay, not a leak).
	 */
	if (RDOM_MUT(RDOM_MUT_DEFER_NO_TASK))
		return;
#endif
	taskqueue_enqueue(taskqueue_thread, &rdom_dead_task);
}

#ifdef RDOM_FAULT_INJECTION
/*
 * RDOM_TEST_MEM_DEAD_DRAIN: the destroys deferred so far have run.  The task
 * is started first, so a domain a mutation left on the list (r9b) is freed
 * here too, not by whichever later destroy comes next; with that mutation
 * still on, it is not started (the red twin must still see no destroy).
 */
void
rdom_faultinj_dead_drain(void)
{

	if (!RDOM_MUT(RDOM_MUT_DEFER_NO_TASK))
		taskqueue_enqueue(taskqueue_thread, &rdom_dead_task);
	taskqueue_drain(taskqueue_thread, &rdom_dead_task);
}

/* The member count of a domain the caller pins (RDOM_TEST_MEM_MEMBER_DROP). */
u_int
rdom_faultinj_member_count(struct rdom *rd)
{

	return (refcount_load(&rd->members));
}
#endif

static void
rdom_free_list(struct rdom *list)
{
	struct rdom *rd;

	while ((rd = list) != NULL) {
		list = rd->free_next;
		if (rd->creator_ui != NULL)
			uifree(rd->creator_ui);
#ifdef RDOM_FAULT_INJECTION
		/*
		 * A kernel with a counter check turned off (debug.rdom.
		 * mem_mutate) can reach here with a token outstanding: leak
		 * the domain and its CPU group, so the token's release is not a
		 * use after free.
		 */
		if (refcount_load(&rd->charges) != 0)
			continue;
#endif
		if (rd->cpu != NULL) {
			rdom_cpu_unhook(rd->cpu);
			rdom_defer_destroy(rd);
			continue;
		}
		free(rd, M_RDOM);
	}
}

/*
 * Retire rd and, because nobody can reach them otherwise, every descendant.
 * Recursion depth is bounded by RDOM_DEPTH_MAX.  The caller holds a handle
 * on rd, so rd itself is never reclaimed here.
 */
static void
rdom_retire_locked(struct rdom *rd, struct rdom **list)
{
	struct rdom *c, *tmp;

	mtx_assert(&rdom_lock, MA_OWNED);
	RB_FOREACH_SAFE(c, rdom_ids, &rd->by_id, tmp)
		rdom_retire_locked(c, list);
	if (rd->state == RDOM_ST_ALIVE) {
		rd->state = RDOM_ST_RETIRED;
		if (rd->keyed) {
			RB_REMOVE(rdom_keys, &rd->parent->by_key, rd);
			rd->keyed = false;
		}
	}
	if (RDOM_REFS(rd) == 0 && rd != &root_domain)
		rdom_unlink_locked(rd, list);
}

/* The counter's numbers for rdom_fill_state(); no lock needed. */
static void
rdom_fill_mem(struct rdom *rd, struct rdom_state *st)
{
	uint64_t charged, committed;

	charged = atomic_load_acq_64(&rd->mem_charged);
	committed = atomic_load_acq_64(&rd->mem_committed);
	st->mem_limit = atomic_load_64(&rd->mem_limit);
	st->mem_committed = committed;
	/* Two loads, not a snapshot: never report a negative reserve. */
	st->mem_reserved = charged > committed ? charged - committed : 0;
	st->mem_failcnt = atomic_load_64(&rd->mem_failcnt);
	st->charges = refcount_load(&rd->charges);
	st->mem_counted = atomic_load_64(&rd->mem_counted);
	st->mem_overcommit = atomic_load_64(&rd->mem_overcommit);
	st->mem_oomerr = atomic_load_64(&rd->mem_oomerr);
	st->mem_oomerr_foreign = atomic_load_64(&rd->mem_oomerr_foreign);
}

static void
rdom_fill_state(struct rdom *rd, struct rdom_state *st)
{

	mtx_assert(&rdom_lock, MA_OWNED);
	memset(st, 0, sizeof(*st));
	memcpy(st->boot, boot_identity, sizeof(st->boot));
	st->id = rd->id;
	st->parent_id = rd->parent != NULL ? rd->parent->id : 0;
	st->prisons = rd->prisons;
	st->handles = rd->handles;
	st->children = rd->children;
	st->members = refcount_load(&rd->members);
	rdom_fill_mem(rd, st);
	rdom_cpu_fill(rdom_cpu_get(rd), st);
	st->capabilities = rdom_features;
	st->state = rd->state == RDOM_ST_ALIVE ? RDOM_STATE_ALIVE :
	    RDOM_STATE_RETIRED;
	st->depth = rd->depth;
	st->key_len = rd->key_len;
	memcpy(st->key, rd->key, rd->key_len);
}

/*
 * Descriptors.
 */
static int
rdom_close(struct file *fp, struct thread *td __unused)
{
	struct rdom *rd = fp->f_data, *list;

	list = NULL;
	mtx_lock(&rdom_lock);
	KASSERT(rd->handles > 0, ("rdom %ju: handle underflow",
	    (uintmax_t)rd->id));
	rd->handles--;
	rdom_reap_locked(rd, &list);
	mtx_unlock(&rdom_lock);
	rdom_free_list(list);
	return (0);
}

static int
rdom_stat(struct file *fp, struct stat *sb, struct ucred *cred __unused)
{
	struct rdom *rd = fp->f_data;

	bzero(sb, sizeof(*sb));
	sb->st_mode = S_IFCHR | S_IRUSR | S_IWUSR;
	sb->st_nlink = 1;
	sb->st_ino = rd->id;
	return (0);
}

static int
rdom_fill_kinfo(struct file *fp, struct kinfo_file *kif,
    struct filedesc *fdp __unused)
{
	struct rdom *rd = fp->f_data;

	kif->kf_type = KF_TYPE_RDOM;
	snprintf(kif->kf_path, sizeof(kif->kf_path), "rdom:%ju",
	    (uintmax_t)rd->id);
	return (0);
}

/* Get the descriptor, which must be a domain and carry the needed rights. */
static int
rdom_fget(struct thread *td, int fd, const cap_rights_t *needed,
    struct file **fpp)
{
	struct file *fp;
	int error;

	error = fget(td, fd, needed, &fp);
	if (error != 0)
		return (error);
	if (fp->f_ops != &rdom_ops) {
		fdrop(fp, td);
		return (EINVAL);
	}
	*fpp = fp;
	return (0);
}

/* A new descriptor for rd; the caller has counted the handle. */
static int
rdom_alloc_fd(struct thread *td, struct file **fpp, int *fdp)
{

	return (falloc_caps(td, fpp, fdp, O_CLOEXEC, NULL));
}

static int
rdom_op_root(struct thread *td, struct rdom_root *req)
{
	struct file *fp;
	int error, fd;

	if (req->version != RDOM_VERSION || req->size != sizeof(*req) ||
	    req->reserved0 != 0 ||
	    !zero_bytes(req->reserved, sizeof(req->reserved)))
		return (EINVAL);
	/*
	 * The root descriptor carries every right over every domain, so it
	 * is never an ambient grant: not to a jail (a jail is handed a
	 * descriptor for its own subtree by a host opener) and not in
	 * capability mode.
	 */
	if (IN_CAPABILITY_MODE(td))
		return (ECAPMODE);
	if (jailed(td->td_ucred))
		return (EPERM);
	error = priv_check(td, PRIV_RDOM_CREATE);
	if (error != 0)
		return (error);
	error = rdom_alloc_fd(td, &fp, &fd);
	if (error != 0)
		return (error);
	mtx_lock(&rdom_lock);
	root_domain.handles++;
	finit(fp, FREAD | FWRITE, DTYPE_RDOM, &root_domain, &rdom_ops);
	mtx_unlock(&rdom_lock);
	fdrop(fp, td);
	memcpy(req->boot, boot_identity, sizeof(req->boot));
	req->id = root_domain.id;
	req->fd = fd;
	return (0);
}

static int
rdom_op_open(struct thread *td, struct rdom_open *req)
{
	struct file *pfp, *fp;
	struct rdom *parent, *rd, *candidate, *list;
	struct prison *cpr;
	struct ucred *cred;
	struct rdom key;
	bool create, injail;
	int error, fd;

	if (req->version != RDOM_VERSION || req->size != sizeof(*req) ||
	    (req->flags & ~RDOM_CREATE) != 0 || req->key_len == 0 ||
	    req->key_len > RDOM_KEY_MAX ||
	    !zero_bytes(req->reserved, sizeof(req->reserved)) ||
	    !zero_bytes(req->key + req->key_len, RDOM_KEY_MAX - req->key_len))
		return (EINVAL);
	create = (req->flags & RDOM_CREATE) != 0;
	/* An expected identity is open-only: never create on a stale id. */
	if (req->expected_id != 0 && create)
		return (EINVAL);
	if (!same_boot(req->boot))
		return (ESTALE);
	error = rdom_fget(td, req->parent_fd, &cap_rdom_configure_rights, &pfp);
	if (error != 0)
		return (error);
	parent = pfp->f_data;
	candidate = NULL;
	if (create) {
		error = priv_check(td, PRIV_RDOM_CREATE);
		if (error != 0)
			goto out_pfp;
		candidate = malloc(sizeof(*candidate), M_RDOM,
		    M_WAITOK | M_ZERO);
	}
	error = rdom_alloc_fd(td, &fp, &fd);
	if (error != 0)
		goto out_cand;

	cred = td->td_ucred;
	cpr = cred->cr_prison;
	injail = cpr != &prison0;
	/*
	 * Charge the topmost jail of the creator's tree (the child of prison0
	 * on its parent chain), so nested jails of one tenant share one cap.
	 * The chain is stable: this thread's credential holds cpr, and each
	 * jail holds its parent.
	 */
	while (injail && cpr->pr_parent != &prison0) {
		KASSERT(cpr->pr_parent != NULL, ("rdom: orphan prison"));
		cpr = cpr->pr_parent;
	}
	list = NULL;
	key.key_len = req->key_len;
	memcpy(key.key, req->key, req->key_len);

	mtx_lock(&rdom_lock);
	rd = NULL;
	if (parent->state != RDOM_ST_ALIVE) {
		error = ESTALE;
	} else {
		rd = RB_FIND(rdom_keys, &parent->by_key, &key);
		if (req->expected_id != 0 && req->expected_id >= next_id) {
			error = EINVAL;
		} else if (req->expected_id != 0 &&
		    (rd == NULL || rd->id != req->expected_id)) {
			/* Ids are never reused, so this identity is gone. */
			error = ESTALE;
		} else if (rd == NULL && !create) {
			error = ENOENT;
		} else if (rd == NULL) {
			if (entries >= rdom_max ||
			    parent->depth >= RDOM_DEPTH_MAX ||
			    next_id == UINT64_MAX)
				error = ENOSPC;
			/*
			 * A jailed creator is charged to its jail only, never to
			 * its uid (a jail's root and the host's root are one uid
			 * and must not share a counter); a host creator to its
			 * real uid.
			 */
			else if (injail ? cpr->pr_rdom_made >= rdom_max_prison :
			    (rdom_max_uid == 0 ||
			    !chgrdomcnt(cred->cr_ruidinfo, 1, rdom_max_uid)))
				error = EDQUOT;
			else {
				rd = candidate;
				candidate = NULL;
				rd->parent = parent;
				rd->id = next_id++;
				rd->depth = parent->depth + 1;
				rd->state = RDOM_ST_ALIVE;
				rd->mem_limit = RDOM_MEM_UNLIMITED;
				rd->key_len = req->key_len;
				memcpy(rd->key, req->key, req->key_len);
				RB_INIT(&rd->by_key);
				RB_INIT(&rd->by_id);
				if (injail) {
					rd->creator_pr = cpr;
					LIST_INSERT_HEAD(&cpr->pr_rdoms, rd,
					    creator_link);
					cpr->pr_rdom_made++;
				} else {
					uihold(cred->cr_ruidinfo);
					rd->creator_ui = cred->cr_ruidinfo;
				}
				if (RB_INSERT(rdom_keys, &parent->by_key, rd) !=
				    NULL ||
				    RB_INSERT(rdom_ids, &parent->by_id, rd) !=
				    NULL)
					panic("rdom: duplicate key or id");
				rd->keyed = true;
				parent->children++;
				entries++;
			}
		}
	}
	if (error == 0) {
		KASSERT(rd->state == RDOM_ST_ALIVE,
		    ("rdom %ju: open of a non-alive domain", (uintmax_t)rd->id));
		rd->handles++;
		finit(fp, FREAD | FWRITE, DTYPE_RDOM, rd, &rdom_ops);
		req->id = rd->id;
	}
	mtx_unlock(&rdom_lock);
	if (error != 0) {
		/* fp is still a badfileops file: closing it frees only fd. */
		fdclose(td, fp, fd);
	} else
		req->fd = fd;
	fdrop(fp, td);
	rdom_free_list(list);
out_cand:
	free(candidate, M_RDOM);
out_pfp:
	fdrop(pfp, td);
	return (error);
}

static int
rdom_op_state(struct thread *td, int fd, const cap_rights_t *needed,
    struct rdom_state *st)
{
	struct file *fp;
	int error;

	error = rdom_fget(td, fd, needed, &fp);
	if (error != 0)
		return (error);
	mtx_lock(&rdom_lock);
	rdom_fill_state(fp->f_data, st);
	mtx_unlock(&rdom_lock);
	fdrop(fp, td);
	return (0);
}

static int
rdom_op_info(struct thread *td, struct rdom_info *req)
{

	if (req->version != RDOM_VERSION || req->size != sizeof(*req) ||
	    req->reserved0 != 0 ||
	    !zero_bytes(&req->state, sizeof(req->state)))
		return (EINVAL);
	return (rdom_op_state(td, req->fd, &cap_rdom_observe_rights,
	    &req->state));
}

static int
rdom_op_next(struct thread *td, struct rdom_next *req)
{
	struct file *fp;
	struct rdom *rd, *child;
	struct rdom key;
	int error;

	if (req->version != RDOM_VERSION || req->size != sizeof(*req) ||
	    req->reserved0 != 0 ||
	    !zero_bytes(req->reserved, sizeof(req->reserved)) ||
	    !zero_bytes(&req->state, sizeof(req->state)))
		return (EINVAL);
	error = rdom_fget(td, req->fd, &cap_rdom_observe_rights, &fp);
	if (error != 0)
		return (error);
	rd = fp->f_data;
	error = ENOENT;
	if (req->cursor != UINT64_MAX) {
		key.id = req->cursor + 1;
		mtx_lock(&rdom_lock);
		child = RB_NFIND(rdom_ids, &rd->by_id, &key);
		if (child != NULL) {
			rdom_fill_state(child, &req->state);
			req->cursor = child->id;
			error = 0;
		}
		mtx_unlock(&rdom_lock);
	}
	fdrop(fp, td);
	return (error);
}

static int
rdom_op_retire(struct thread *td, struct rdom_retire *req)
{
	struct file *fp;
	struct rdom *rd, *list;
	int error;

	if (req->version != RDOM_VERSION || req->size != sizeof(*req) ||
	    req->reserved0 != 0 ||
	    !zero_bytes(req->reserved, sizeof(req->reserved)))
		return (EINVAL);
	error = rdom_fget(td, req->fd, &cap_rdom_delete_rights, &fp);
	if (error != 0)
		return (error);
	rd = fp->f_data;
	list = NULL;
	mtx_lock(&rdom_lock);
	if (!same_boot(req->boot) || req->id != rd->id)
		error = ESTALE;
	else if (rd == &root_domain)
		error = EPERM;
	else
		rdom_retire_locked(rd, &list);
	mtx_unlock(&rdom_lock);
	rdom_free_list(list);
	fdrop(fp, td);
	return (error);
}

static int
rdom_op_policy(struct thread *td, struct rdom_policy *req)
{
	struct file *fp;
	int error;

	if (req->version != RDOM_VERSION || req->size != sizeof(*req) ||
	    !zero_bytes(req->reserved, sizeof(req->reserved)))
		return (EINVAL);
	error = rdom_fget(td, req->fd, &cap_rdom_configure_rights, &fp);
	if (error != 0)
		return (error);
	switch (req->knob) {
	case RDOM_KNOB_CPU_BANDWIDTH:
		/* The group's policy: ULE only, one quota per chain. */
		error = rdom_cpu_set(fp->f_data, req->value, req->value2);
		break;
	case RDOM_KNOB_CPU_WEIGHT:
	case RDOM_KNOB_MEMORY:
		if (req->value2 != 0) {
			error = EINVAL;
			break;
		}
		/*
		 * The counter exists (E1) but nothing charges it before the
		 * VM integration (E4): a limit set now would enforce nothing.
		 */
		error = EOPNOTSUPP;
		break;
	default:
		error = EINVAL;
		break;
	}
	fdrop(fp, td);
	return (error);
}

/*
 * Process membership (rdom(4)).
 */
SDT_PROVIDER_DEFINE(rdom);
SDT_PROBE_DEFINE3(rdom, , , member__join, "pid_t", "uint64_t", "u_int");
SDT_PROBE_DEFINE3(rdom, , , member__attach, "pid_t", "uint64_t", "u_int");
SDT_PROBE_DEFINE3(rdom, , , member__inherit, "pid_t", "uint64_t", "u_int");
SDT_PROBE_DEFINE3(rdom, , , member__release, "pid_t", "uint64_t", "u_int");

static uint64_t
rdom_id_of(struct rdom *rd)
{

	return (rd != NULL ? rd->id : root_domain.id);
}

/*
 * A new process takes a count in its parent's domain.  The parent holds one
 * (a release to zero needs no holder), so the count is above zero and the
 * add needs no lock.  Called by do_fork() under the parent's PROC_LOCK.
 */
void
rdom_member_inherit(struct rdom *rd)
{
	u_int old;

	old = refcount_acquire(&rd->members);
	KASSERT(old > 0 && old < REFCOUNT_SATURATION_VALUE / 2,
	    ("rdom %ju: inherit with %u members", (uintmax_t)rd->id, old));
	SDT_PROBE3(rdom, , , member__inherit, curproc->p_pid, rd->id, old + 1);
}

/*
 * Drop a count of the reference kind cnt (the members or the charges of rd).
 * Called with no lock held.  A count that is not the last goes without the
 * lock; the decrement that can reach zero and the reclaim of a retired
 * domain it may allow are one critical section (I9).
 */
static void
rdom_pin_release(struct rdom *rd, u_int *cnt)
{
	struct rdom *list;
	bool last;

	if (refcount_release_if_not_last(cnt))
		return;
#ifdef RDOM_FAULT_INJECTION
	rdom_faultinj_pause(RDOM_FI_RELEASE_BEFORE_LOCK);
#endif
	list = NULL;
	mtx_lock(&rdom_lock);
	last = refcount_release(cnt);
	if (last)
		rdom_reap_locked(rd, &list);
	mtx_unlock(&rdom_lock);
	rdom_free_list(list);
}

#ifdef RDOM_FAULT_INJECTION
/*
 * The X12 red twin (RDOM_MMUT_RELEASE_UNLOCKED): the decrement that can reach
 * zero is made before rdom_lock, and the pause point sits after it.  A
 * retire and the last handle's close in that window reclaim and free the
 * domain, and this thread then reads it: a use after free that memguard
 * (vm.memguard.desc="rdom") turns into a fault here.
 */
static void
rdom_member_release_unlocked(struct rdom *rd)
{
	struct rdom *list;

	if (!refcount_release(&rd->members))
		return;
	rdom_faultinj_pause(RDOM_FI_RELEASE_BEFORE_LOCK);
	list = NULL;
	mtx_lock(&rdom_lock);
	rdom_reap_locked(rd, &list);
	mtx_unlock(&rdom_lock);
	rdom_free_list(list);
}
#endif

void
rdom_member_release(struct rdom *rd)
{

	SDT_PROBE3(rdom, , , member__release, curproc->p_pid, rd->id,
	    refcount_load(&rd->members) - 1);
#ifdef RDOM_FAULT_INJECTION
	if (RDOM_MUT_MEMBER(RDOM_MMUT_RELEASE_UNLOCKED)) {
		rdom_member_release_unlocked(rd);
		return;
	}
#endif
	rdom_pin_release(rd, &rd->members);
}

/* The id of the process's domain; 1 is the root.  PROC_LOCK(p) is held. */
uint64_t
rdom_proc_id(struct proc *p)
{

	PROC_LOCK_ASSERT(p, MA_OWNED);
	return (rdom_id_of(p->p_rdom));
}

/*
 * Memory counter (slice E1; rdom(4), the design rdom-e1-memory-counter.md).
 *
 * A domain keeps mem_charged (committed + reserved) and mem_committed, both
 * inclusive of its descendants, and a limit.  The charge path takes no lock:
 * one compare-and-set per level.  The limit is checked before the charge (so
 * a refusal never touches the counter) and again after it, behind a full
 * fence.  rdom_mem_set_limit() writes the limit, fences and then reads the
 * charge.  In the one order of the two fences either the reserver's charge
 * is before the setter's read (the setter sees it: EBUSY) or the setter's
 * write is before the reserver's re-read (the reserver sees the new limit and
 * backs out), so no charge stays above a successfully lowered limit and no
 * lowering succeeds under an accepted charge.  A reservation may be refused
 * because a concurrent one that is itself refused held a transient charge
 * (a hierarchy undo or a failed lowering); an accepted one never exceeds a
 * limit and no charge is ever lost or doubled.
 *
 * Tokens (struct rdom_charge) are single-owner and every state edge is a
 * compare-and-set, so a double commit, cancel or release is detected whoever
 * races: a KASSERT with INVARIANTS, otherwise counted, logged, ignored.  A
 * token that is not FREE holds a count in rd->charges, part of RDOM_REFS(),
 * so a retired domain and its ancestors (each live child is a count in its
 * parent) stay allocated until the last token is released.
 */
SDT_PROBE_DEFINE3(rdom, , , mem__reserve, "uint64_t", "uint64_t", "uint64_t");
SDT_PROBE_DEFINE3(rdom, , , mem__refuse, "uint64_t", "uint64_t", "uint64_t");
SDT_PROBE_DEFINE2(rdom, , , mem__commit, "uint64_t", "uint64_t");
SDT_PROBE_DEFINE2(rdom, , , mem__cancel, "uint64_t", "uint64_t");
SDT_PROBE_DEFINE2(rdom, , , mem__release, "uint64_t", "uint64_t");
SDT_PROBE_DEFINE3(rdom, , , mem__limit, "uint64_t", "uint64_t", "uint64_t");

static u_long rdom_mem_misuse_count;
SYSCTL_ULONG(_kern_rdom, OID_AUTO, mem_misuse, CTLFLAG_RD,
    &rdom_mem_misuse_count, 0,
    "Memory counter misuse refused (double release, over-subtract, ...)");

static u_long rdom_mem_overcommit_count;
SYSCTL_ULONG(_kern_rdom, OID_AUTO, mem_overcommit, CTLFLAG_RD,
    &rdom_mem_overcommit_count, 0,
    "Forced counted charges that left a domain above a limit");

/*
 * Count a misuse.  False: a test kernel is told to survive it, so the caller
 * only returns.  True: the caller asserts (INVARIANTS) or logs.
 */
static bool
rdom_mem_misuse_hit(void)
{

	atomic_add_long(&rdom_mem_misuse_count, 1);
#ifdef RDOM_FAULT_INJECTION
	if (rdom_faultinj_mem_survive())
		return (false);
#endif
	return (true);
}

/* For the VM integration: count a misuse; true if the caller is to assert. */
bool
rdom_mem_misuse_note(void)
{

	return (rdom_mem_misuse_hit());
}

static void
rdom_charge_misuse(struct rdom_charge *c, const char *op, u_int state)
{
	static struct timeval lasterr;
	static int curerr;

	if (!rdom_mem_misuse_hit())
		return;
	KASSERT(0, ("rdom charge %p: %s in state %u", c, op, state));
	if (ppsratecheck(&lasterr, &curerr, 1))
		log(LOG_ERR, "rdom: charge %p: %s in state %u: ignored\n",
		    c, op, state);
}

static void
rdom_counted_misuse(struct rdom *rd, uint64_t n, uint64_t counted)
{
	static struct timeval lasterr;
	static int curerr;

	if (!rdom_mem_misuse_hit())
		return;
	KASSERT(0, ("rdom %ju: counted charge change of %ju bytes, %ju counted",
	    (uintmax_t)rd->id, (uintmax_t)n, (uintmax_t)counted));
	if (ppsratecheck(&lasterr, &curerr, 1))
		log(LOG_ERR, "rdom %ju: counted charge change of %ju bytes, %ju "
		    "counted: ignored\n", (uintmax_t)rd->id, (uintmax_t)n,
		    (uintmax_t)counted);
}

/*
 * The reclaim of a domain that still has bytes charged: an owner unpinned
 * without subtracting (its own bug; with INVARIANTS the reclaim assertion
 * panics first).  They are counted as a misuse, logged, and taken off every
 * ancestor, which would otherwise carry them for good.  Called with rdom_lock
 * held and no count left in rd, so nothing charges it.
 */
static void
rdom_mem_return_residual(struct rdom *rd)
{
	static struct timeval lasterr;
	static int curerr;
	struct rdom *p;
	uint64_t charged, committed;

	charged = rd->mem_charged;
	committed = rd->mem_committed;
	if ((charged == 0 && committed == 0) || RDOM_MUT(RDOM_MUT_ANY))
		return;
	atomic_add_long(&rdom_mem_misuse_count, 1);
	if (ppsratecheck(&lasterr, &curerr, 1))
		log(LOG_ERR, "rdom %ju: reclaimed with %ju bytes charged, %ju "
		    "committed: returned to the ancestors\n",
		    (uintmax_t)rd->id, (uintmax_t)charged,
		    (uintmax_t)committed);
	for (p = rd->parent; p != &root_domain; p = p->parent) {
		atomic_subtract_64(&p->mem_committed, committed);
		atomic_subtract_64(&p->mem_charged, charged);
	}
	rd->mem_charged = rd->mem_committed = rd->mem_counted = 0;
}

/*
 * One level.  true: charged.  *seen, if given, gets the validated total and
 * the limit it was checked against.
 */
static bool
rdom_mem_charge1(struct rdom *rd, uint64_t n, struct rdom_mem_seen *seen)
{
	uint64_t c, l;

	c = atomic_load_acq_64(&rd->mem_charged);
	for (;;) {
		l = atomic_load_64(&rd->mem_limit);
		if (n > RDOM_MEM_MAX - c || c + n > l)
			goto refuse;
#ifdef RDOM_FAULT_INJECTION
		rdom_faultinj_pause(RDOM_FI_MEM_BEFORE_CAS);
#endif
		if (atomic_fcmpset_64(&rd->mem_charged, &c, c + n))
			break;
	}
#ifdef RDOM_FAULT_INJECTION
	rdom_faultinj_pause(RDOM_FI_MEM_AFTER_CAS);
#endif
	atomic_thread_fence_seq_cst();
	l = atomic_load_64(&rd->mem_limit);
	if (c + n > l && !RDOM_MUT(RDOM_MUT_NO_VALIDATE)) {
		atomic_subtract_64(&rd->mem_charged, n);
		goto refuse;
	}
	if (seen != NULL) {
		seen->after = c + n;
		seen->limit = l;
	}
	return (true);
refuse:
	atomic_add_64(&rd->mem_failcnt, 1);
	SDT_PROBE3(rdom, , , mem__refuse, rd->id, n, c);
	if (seen != NULL) {
		seen->after = c;
		seen->limit = l;
	}
	return (false);
}

/*
 * Subtract from the levels from rd up to, not including, stop.  A committed
 * charge is also taken off mem_committed, before mem_charged, so a reader of
 * both never sees committed above charged by more than a racing pair.
 */
static void
rdom_mem_uncharge(struct rdom *rd, struct rdom *stop, uint64_t n,
    bool committed)
{
	uint64_t old;

	for (; rd != stop && rd != &root_domain; rd = rd->parent) {
		if (committed) {
			old = atomic_fetchadd_64(&rd->mem_committed, -n);
			KASSERT(RDOM_MUT(RDOM_MUT_ANY) || old >= n,
			    ("rdom %ju: committed underflow",
			    (uintmax_t)rd->id));
		}
		if (RDOM_MUT(RDOM_MUT_NONATOMIC_SUB)) {
			old = rd->mem_charged;
#ifdef RDOM_FAULT_INJECTION
			rdom_faultinj_pause(RDOM_FI_MEM_RMW);
#endif
			rd->mem_charged = old - n;
		} else
			old = atomic_fetchadd_64(&rd->mem_charged, -n);
		KASSERT(RDOM_MUT(RDOM_MUT_ANY) || old >= n,
		    ("rdom %ju: charged underflow", (uintmax_t)rd->id));
	}
}

/*
 * Charge n at rd and at every ancestor up to, not including, end (the root
 * for everybody but the mutation that turns propagation off), each level
 * validated against its limit.  All or nothing: ENOMEM leaves nothing
 * charged.  A read-only pass over the levels comes first when there is more
 * than one, so a refusal by an ancestor does not charge, and so briefly
 * hold, the levels below it.  The caller holds a count in rd.
 */
static int
rdom_mem_charge_chain(struct rdom *rd, struct rdom *end, uint64_t n,
    struct rdom_mem_seen *seen)
{
	struct rdom *d;
	uint64_t cur, lim;

	if (rd->parent != end) {
		for (d = rd; d != end; d = d->parent) {
			cur = atomic_load_acq_64(&d->mem_charged);
			lim = atomic_load_64(&d->mem_limit);
			if (n > RDOM_MEM_MAX - cur || cur + n > lim) {
				atomic_add_64(&d->mem_failcnt, 1);
				SDT_PROBE3(rdom, , , mem__refuse, d->id, n, cur);
				if (seen != NULL) {
					seen->after = cur;
					seen->limit = lim;
				}
				return (ENOMEM);
			}
		}
	}
	for (d = rd; d != end; d = d->parent) {
		if (rdom_mem_charge1(d, n, d == rd ? seen : NULL))
			continue;
		if (!RDOM_MUT(RDOM_MUT_NO_UNDO))
			rdom_mem_uncharge(rd, d, n, false);
		return (ENOMEM);
	}
	return (0);
}

int
rdom_charge_reserve_seen(struct rdom *rd, struct rdom_charge *c, uint64_t n,
    struct rdom_mem_seen *seen)
{
	u_int old __diagused;

	if (n == 0 || n > RDOM_MEM_MAX)
		return (EINVAL);
	/* Claim the token: a second reserve of a held token is misuse. */
	if (!atomic_cmpset_acq_int(&c->rc_state, RDOM_CH_FREE, RDOM_CH_BUSY)) {
		rdom_charge_misuse(c, "reserve",
		    atomic_load_int(&c->rc_state));
		return (EINVAL);
	}
	if (rd == &root_domain)
		rd = NULL;
	if (rd != NULL) {
		if (rdom_mem_charge_chain(rd, &root_domain, n, seen) != 0) {
			atomic_store_rel_int(&c->rc_state, RDOM_CH_FREE);
			return (ENOMEM);
		}
		/* The caller's own count keeps rd alive until here. */
		old = refcount_acquire(&rd->charges);
		KASSERT(old < REFCOUNT_SATURATION_VALUE / 2,
		    ("rdom %ju: charge pin with %u tokens", (uintmax_t)rd->id,
		    old));
		SDT_PROBE3(rdom, , , mem__reserve, rd->id, n,
		    atomic_load_64(&rd->mem_charged));
	}
	c->rc_rd = rd;
	c->rc_bytes = n;
	atomic_store_rel_int(&c->rc_state, RDOM_CH_RESERVED);
	return (0);
}

int
rdom_charge_reserve(struct rdom *rd, struct rdom_charge *c, uint64_t n)
{

	return (rdom_charge_reserve_seen(rd, c, n, NULL));
}

void
rdom_charge_commit(struct rdom_charge *c)
{
	struct rdom *rd, *d;
	uint64_t n;

	/* BUSY while the committed counts are added: no other edge can start. */
	if (!atomic_cmpset_acq_int(&c->rc_state, RDOM_CH_RESERVED,
	    RDOM_CH_BUSY)) {
		rdom_charge_misuse(c, "commit", atomic_load_int(&c->rc_state));
		return;
	}
	rd = c->rc_rd;
	n = c->rc_bytes;
	for (d = rd; d != NULL && d != &root_domain; d = d->parent)
		atomic_add_64(&d->mem_committed, n);
	if (rd != NULL)
		SDT_PROBE2(rdom, , , mem__commit, rd->id, n);
	atomic_store_rel_int(&c->rc_state, RDOM_CH_COMMITTED);
}

/* From state RESERVED or COMMITTED (from) to FREE through BUSY. */
static void
rdom_charge_end(struct rdom_charge *c, u_int from, const char *op)
{
	struct rdom *rd;
	uint64_t n;

	if (!atomic_cmpset_acq_int(&c->rc_state, from, RDOM_CH_BUSY) &&
	    !RDOM_MUT(RDOM_MUT_NO_STATE_CHECK)) {
		rdom_charge_misuse(c, op, atomic_load_int(&c->rc_state));
		return;
	}
	rd = c->rc_rd;
	n = c->rc_bytes;
	c->rc_rd = NULL;
	c->rc_bytes = 0;
	if (rd != NULL) {
		rdom_mem_uncharge(rd, NULL, n, from == RDOM_CH_COMMITTED);
		if (from == RDOM_CH_COMMITTED)
			SDT_PROBE2(rdom, , , mem__release, rd->id, n);
		else
			SDT_PROBE2(rdom, , , mem__cancel, rd->id, n);
		/* The last statement that may use rd. */
		atomic_store_rel_int(&c->rc_state, RDOM_CH_FREE);
		rdom_pin_release(rd, &rd->charges);
		return;
	}
	atomic_store_rel_int(&c->rc_state, RDOM_CH_FREE);
}

void
rdom_charge_cancel(struct rdom_charge *c)
{

	rdom_charge_end(c, RDOM_CH_RESERVED, "cancel");
}

void
rdom_charge_release(struct rdom_charge *c)
{

	rdom_charge_end(c, RDOM_CH_COMMITTED, "release");
}

/*
 * Counted charges (slice E4-0; rdom-e1-memory-counter.md, section 11).  The
 * levels the counted calls touch end at the root, or, with the mutation that
 * turns propagation off, at the domain's own parent.
 */
static struct rdom *
rdom_mem_top(struct rdom *rd)
{

	return (RDOM_MUT(RDOM_MUT_COUNTED_NO_ANCESTORS) ? rd->parent :
	    &root_domain);
}

/* Make a charge that is already in mem_charged a committed, counted one. */
static void
rdom_mem_counted_commit(struct rdom *rd, struct rdom *end, uint64_t n)
{
	struct rdom *d;

	atomic_add_64(&rd->mem_counted, n);
	for (d = rd; d != end; d = d->parent)
		atomic_add_64(&d->mem_committed, n);
}

struct rdom *
rdom_mem_pin(struct rdom *rd)
{
	u_int old __diagused;

	if (rd == NULL || rd == &root_domain)
		return (NULL);
	old = refcount_acquire(&rd->charges);
	KASSERT(old < REFCOUNT_SATURATION_VALUE / 2,
	    ("rdom %ju: pin with %u charge counts", (uintmax_t)rd->id, old));
	return (rd);
}

void
rdom_mem_unpin(struct rdom *rd)
{

	if (rd != NULL)
		rdom_pin_release(rd, &rd->charges);
}

int
rdom_mem_add_seen(struct rdom *rd, uint64_t n, struct rdom_mem_seen *seen)
{
	struct rdom *end;
	int error;

	if (n == 0 || n > RDOM_MEM_MAX)
		return (EINVAL);
	if (rd == NULL || rd == &root_domain)
		return (0);
	end = rdom_mem_top(rd);
	if (RDOM_MUT(RDOM_MUT_ADD_NO_LIMIT)) {
		rdom_mem_add_force(rd, n);
		return (0);
	}
	error = rdom_mem_charge_chain(rd, end, n, seen);
	if (error != 0)
		return (error);
	rdom_mem_counted_commit(rd, end, n);
	return (0);
}

int
rdom_mem_add(struct rdom *rd, uint64_t n)
{

	return (rdom_mem_add_seen(rd, n, NULL));
}

/*
 * Charge every level and judge each against its limit afterwards.  The fence
 * is the reserver's (charge, fence, read the limit): a limit lowered at the
 * same time either sees this charge (the lowering is EBUSY) or is seen here
 * (counted as an overcommit), so a lowering that succeeded and a charge that
 * stayed above it are always counted.
 */
void
rdom_mem_add_force(struct rdom *rd, uint64_t n)
{
	struct rdom *d, *end;
	uint64_t c;
	bool over;

	if (rd == NULL || rd == &root_domain)
		return;
	if (n == 0 || n > RDOM_MEM_MAX) {
		rdom_counted_misuse(rd, n, atomic_load_64(&rd->mem_counted));
		return;
	}
	end = rdom_mem_top(rd);
	over = false;
	for (d = rd; d != end; d = d->parent) {
#ifdef RDOM_FAULT_INJECTION
		rdom_faultinj_pause(RDOM_FI_MEM_BEFORE_CAS);
#endif
		c = atomic_fetchadd_64(&d->mem_charged, n);
		/* Bytes of memory: no domain can come near RDOM_MEM_MAX. */
		KASSERT(RDOM_MUT(RDOM_MUT_ANY) || c <= RDOM_MEM_MAX - n,
		    ("rdom %ju: charged overflow",
		    (uintmax_t)d->id));
#ifdef RDOM_FAULT_INJECTION
		rdom_faultinj_pause(RDOM_FI_MEM_AFTER_CAS);
#endif
		atomic_thread_fence_seq_cst();
		if (c + n > atomic_load_64(&d->mem_limit) &&
		    !RDOM_MUT(RDOM_MUT_FORCE_NOT_COUNTED)) {
			atomic_add_64(&d->mem_overcommit, 1);
			over = true;
		}
	}
	if (over)
		atomic_add_long(&rdom_mem_overcommit_count, 1);
	rdom_mem_counted_commit(rd, end, n);
}

int
rdom_mem_sub(struct rdom *rd, uint64_t n)
{
	uint64_t c;

	if (rd == NULL || rd == &root_domain)
		return (0);
	/* Claim the bytes from this level's own total: underflow is exact. */
	c = atomic_load_64(&rd->mem_counted);
	for (;;) {
		if (n == 0 || n > RDOM_MEM_MAX ||
		    (c < n && !RDOM_MUT(RDOM_MUT_SUB_NO_UNDERFLOW))) {
			rdom_counted_misuse(rd, n, c);
			return (EINVAL);
		}
		if (atomic_fcmpset_64(&rd->mem_counted, &c, c - n))
			break;
	}
	rdom_mem_uncharge(rd, rdom_mem_top(rd), n, true);
	return (0);
}

static u_int rdom_nlimited;		/* (a) domains with a limit */
static u_int rdom_swapon_pending;	/* (a) swapon(2) calls in progress */
SYSCTL_UINT(_kern_rdom, OID_AUTO, nlimited, CTLFLAG_RD, &rdom_nlimited, 0,
    "Domains with a memory limit (swap cannot be added while any exists)");

/*
 * The VM integration (slice E4a).
 *
 * rdom_mem_has_room() is a stateless, advisory test: would a charge of n
 * bytes to rd pass the limit of every level now?  It reads mem_charged (which
 * includes reservations of tokens), counts nothing and fires no probe, and
 * for every chain shape, a single level included.  A racing charge can only
 * turn "room" into a later refusal by the charge itself, which is the
 * authority; callers use it to stop retrying, never to admit.
 */
bool
rdom_mem_has_room(struct rdom *rd, uint64_t n)
{
	struct rdom *d;
	uint64_t c;

	if (rd == NULL || rd == &root_domain)
		return (true);
	if (n == 0 || n > RDOM_MEM_MAX)
		return (false);
	for (d = rd; d != &root_domain; d = d->parent) {
		c = atomic_load_acq_64(&d->mem_charged);
		if (n > RDOM_MEM_MAX - c || c + n > atomic_load_64(&d->mem_limit))
			return (false);
	}
	return (true);
}

static u_int
rdom_stack_id(const struct stack *st)
{

	return (hash32_buf(st->pcs, st->depth * sizeof(st->pcs[0]), 0));
}

/* Is the calling process in owner or in a descendant of it? */
bool
rdom_curproc_within(struct rdom *owner)
{
	struct rdom *rd;

	if (owner == NULL || owner == &root_domain)
		return (true);
	rd = (struct rdom *)atomic_load_acq_ptr(
	    (volatile uintptr_t *)&curproc->p_rdom);
	return (rdom_below(rd, owner));
}

/*
 * A refused user fault was posted as SIGBUS BUS_OOMERR to a process of
 * `member` (its domain, NULL if none): count it on that domain only, never
 * on its ancestors (rdom(4), mem_oomerr).
 */
void
rdom_mem_oomerr(struct rdom *member, bool foreign)
{

	if (member == NULL || member == &root_domain)
		return;
	atomic_add_64(foreign ? &member->mem_oomerr_foreign :
	    &member->mem_oomerr, 1);
	/* The test kernel's mutation: the counter walks up the chain too. */
	if (RDOM_MUT_VM(RDOM_MUT_VM_WALK_UP_CHAIN))
		for (member = member->parent; member != NULL &&
		    member != &root_domain; member = member->parent)
			atomic_add_64(foreign ? &member->mem_oomerr_foreign :
			    &member->mem_oomerr, 1);
}

uint64_t
rdom_id(struct rdom *rd)
{

	return (rd == NULL ? 0 : rd->id);
}

static u_long rdom_mem_unclassified_count;
SYSCTL_ULONG(_kern_rdom, OID_AUTO, mem_unclassified, CTLFLAG_RD,
    &rdom_mem_unclassified_count, 0,
    "Page allocations in an owned object by a caller the site table does "
    "not classify (charged by force; a panic with INVARIANTS)");

/*
 * A caller that loops on a refused allocation reached an owned object
 * without saying how it is to be charged: the page is charged by force, the
 * first time per call site (stack id) a line names it, and the count says it
 * happened.  A gate that sees it nonzero has found a site the table does not
 * know.  Not for production use as a policy: a safety valve.
 */
void
rdom_mem_unclassified(void)
{
	static u_int seen[16];
	static u_int nseen;
	struct stack st;
	u_int id, i;

	atomic_add_long(&rdom_mem_unclassified_count, 1);
	stack_zero(&st);
	stack_save(&st);
	KASSERT(0, ("rdom: unclassified page allocation in an owned object, "
	    "stack id %#x", rdom_stack_id(&st)));
	id = rdom_stack_id(&st);
	/* One line per distinct stack (a racy table: at worst a repeat). */
	for (i = 0; i < nseen; i++)
		if (seen[i] == id)
			return;
	if (nseen < nitems(seen))
		seen[nseen++] = id;
	log(LOG_ERR, "rdom: unclassified page allocation in an owned object "
	    "(stack id %#x), charged by force\n", id);
	stack_print_ddb(&st);
}

#ifdef RDOM_FAULT_INJECTION
/* The domains with a limit, counted by walking the tree (a test's recount). */
static u_int
rdom_count_limited(struct rdom *rd)
{
	struct rdom *c;
	u_int n;

	mtx_assert(&rdom_lock, MA_OWNED);
	n = 0;
	RB_FOREACH(c, rdom_ids, &rd->by_id) {
		if (atomic_load_64(&c->mem_limit) != RDOM_MEM_UNLIMITED)
			n++;
		n += rdom_count_limited(c);
	}
	return (n);
}

u_int
rdom_faultinj_nlimited_recount(bool fix)
{
	u_int n;

	mtx_lock(&rdom_lock);
	n = rdom_count_limited(&root_domain);
	if (fix)
		atomic_store_int(&rdom_nlimited, n);
	mtx_unlock(&rdom_lock);
	return (n);
}
#endif

/*
 * Domains that carry a memory limit (kern.rdom.nlimited) and swapon(2) calls
 * in progress.  Memory limits and swap exclude each other (rdom(4), E4a):
 * with swap nothing would say what a page that was written out still costs
 * its domain.  The two sides are a Dekker pair: each raises its own count,
 * fences, and reads the other's, so at least one of them sees the other and
 * refuses (EBUSY).  nlimited moves only inside rdom_mem_set_limit() and the
 * reclaim of a limited domain, always under rdom_lock; swapon_pending from
 * rdom_swapon_begin() to rdom_swapon_end().
 */

/*
 * The one place a limit is stored, for a domain that does not become limited
 * (that transition is counted before the swap check in the setter): keeps
 * nlimited for a limited domain that becomes unlimited.  rdom_lock is held.
 */
static void
rdom_mem_limit_store(struct rdom *rd, uint64_t limit)
{
	uint64_t old;

	mtx_assert(&rdom_lock, MA_OWNED);
	old = atomic_load_64(&rd->mem_limit);
	atomic_store_64(&rd->mem_limit, limit);
	if (old != RDOM_MEM_UNLIMITED && limit == RDOM_MEM_UNLIMITED &&
	    !RDOM_MUT_VM(RDOM_MUT_VM_STORE_BYPASS))
		atomic_subtract_int(&rdom_nlimited, 1);
}

/* A limited domain is reclaimed: it no longer counts.  rdom_lock is held. */
static void
rdom_mem_limit_reclaimed(struct rdom *rd)
{

	mtx_assert(&rdom_lock, MA_OWNED);
	if (atomic_load_64(&rd->mem_limit) != RDOM_MEM_UNLIMITED &&
	    !RDOM_MUT_VM(RDOM_MUT_VM_STORE_BYPASS))
		atomic_subtract_int(&rdom_nlimited, 1);
}

/*
 * Set the limit of rd (the caller holds a count in it).  Setters are
 * serialised by rdom_lock, a leaf, so a refused lowering cannot restore over
 * another setter's value; the charge path never takes it.  Only a lowering
 * is checked against the usage: a limit that is not below the old one cannot
 * make any accepted charge exceed it more than before, and a forced charge
 * may have left the usage above the limit it keeps.
 *
 * A domain that had no limit gets one only while no swap device exists or is
 * being added (EBUSY), see rdom_nlimited above.
 */
int
rdom_mem_set_limit(struct rdom *rd, uint64_t limit)
{
	uint64_t old;
	bool becoming, count;
	int error, pending;

	if (limit != RDOM_MEM_UNLIMITED && limit > RDOM_MEM_MAX)
		return (EINVAL);
	if (rd == &root_domain)
		return (EPERM);
	error = 0;
	count = !RDOM_MUT_VM(RDOM_MUT_VM_STORE_BYPASS);
	mtx_lock(&rdom_lock);
	old = atomic_load_64(&rd->mem_limit);
	becoming = old == RDOM_MEM_UNLIMITED && limit != RDOM_MEM_UNLIMITED;
	if (becoming) {
		if (count)
			atomic_add_int(&rdom_nlimited, 1);
		atomic_thread_fence_seq_cst();
#ifdef RDOM_FAULT_INJECTION
		rdom_faultinj_pause(RDOM_FI_SETTER_AFTER_NLIMITED);
#endif
		/*
		 * Pending first, with acquire, as its own statement: the
		 * operands of one expression are unsequenced, so the compiler
		 * could read nswapdev before the acquire.  See
		 * rdom_swapon_end().
		 */
		pending = atomic_load_acq_int(&rdom_swapon_pending);
		if (pending + swap_pager_nswapdev() != 0) {
			if (count)
				atomic_subtract_int(&rdom_nlimited, 1);
			error = EBUSY;
			goto out;
		}
		atomic_store_64(&rd->mem_limit, limit);
	} else
		rdom_mem_limit_store(rd, limit);
	atomic_thread_fence_seq_cst();
	if ((limit < old || RDOM_MUT(RDOM_MUT_SETLIMIT_ALWAYS)) &&
	    atomic_load_acq_64(&rd->mem_charged) > limit &&
	    !RDOM_MUT(RDOM_MUT_SETLIMIT_NOCHECK)) {
		atomic_store_64(&rd->mem_limit, old);
		if (becoming) {
			if (count)
				atomic_subtract_int(&rdom_nlimited, 1);
		} else if (old != RDOM_MEM_UNLIMITED &&
		    limit == RDOM_MEM_UNLIMITED && count)
			atomic_add_int(&rdom_nlimited, 1);
		error = EBUSY;
	}
out:
	mtx_unlock(&rdom_lock);
	SDT_PROBE3(rdom, , , mem__limit, rd->id, old, error == 0 ? limit : old);
	return (error);
}

/*
 * swapon(2) side of the pair.  rdom_swapon_begin() is called before the
 * device is built and returns EBUSY if any domain has a limit; the caller
 * calls rdom_swapon_end() on every path that follows a success, after the
 * device is published (and counted in nswapdev) or the call failed.  The
 * setter adds nswapdev and the pending calls, so a device that is being
 * added is never invisible to it.
 */
int
rdom_swapon_begin(void)
{

	if (!RDOM_MUT_VM(RDOM_MUT_VM_NO_PENDING))
		atomic_add_int(&rdom_swapon_pending, 1);
	atomic_thread_fence_seq_cst();
	if (atomic_load_int(&rdom_nlimited) != 0) {
		if (!RDOM_MUT_VM(RDOM_MUT_VM_NO_PENDING))
			atomic_subtract_int(&rdom_swapon_pending, 1);
		return (EBUSY);
	}
#ifdef RDOM_FAULT_INJECTION
	/* Parked after the check passed: the setter's side is forced here. */
	rdom_faultinj_pause(RDOM_FI_SWAPON_AFTER_PENDING);
#endif
	return (0);
}

void
rdom_swapon_end(void)
{

	/*
	 * Release: the device is published (nswapdev++, a plain store under
	 * sw_dev_mtx) before the pending count drops, so a setter that reads
	 * the new pending count with acquire (swap_pager_nswapdev()) also sees
	 * the device.  Without the release the pair could both pass on a weakly
	 * ordered machine (arm64).
	 */
	if (!RDOM_MUT_VM(RDOM_MUT_VM_NO_PENDING))
		atomic_subtract_rel_int(&rdom_swapon_pending, 1);
}

/*
 * Moving a process into a domain.  A process deepens only: from the root
 * to any domain, or from a domain to one of its descendants.  Anything at
 * or above where it already is changes nothing; anything else is refused.
 * &root_domain is the root and is the same as NULL here.
 */
enum rdom_move_act
rdom_move_decide(struct rdom *cur, struct rdom *tgt)
{

	if (cur == &root_domain)
		cur = NULL;
	if (tgt == &root_domain)
		tgt = NULL;
	if (tgt == NULL || tgt == cur || rdom_below(cur, tgt))
		return (RDOM_MOVE_NONE);
	if (cur == NULL || rdom_below(tgt, cur))
		return (RDOM_MOVE_DEEPEN);
	return (RDOM_MOVE_REFUSE);
}

/*
 * Decide and, to deepen, take the member count of the target.  This is the
 * retired-domain fence: the state check and the count are one critical
 * section.  Only the calling process can change p_rdom while it is being
 * moved (rdom(4)), so the decision stays valid until the commit.
 */
int
rdom_move_prepare(struct proc *p, struct rdom *tgt, struct rdom_move *rm)
{
	u_int old __diagused;
	int error;

	rm->rm_cur = p->p_rdom;
	rm->rm_acq = NULL;
	switch (rdom_move_decide(rm->rm_cur, tgt)) {
	case RDOM_MOVE_NONE:
		return (0);
	case RDOM_MOVE_REFUSE:
		return (EPERM);
	case RDOM_MOVE_DEEPEN:
		break;
	}
	/*
	 * A process with a thread outside the timeshare class does not enter
	 * a domain whose chain carries a CPU quota (rdom(4), E2).
	 */
	error = rdom_cpu_member_ok(p, tgt);
	if (error != 0)
		return (error);
	mtx_lock(&rdom_lock);
	if (tgt->state != RDOM_ST_ALIVE) {
		mtx_unlock(&rdom_lock);
		return (ESTALE);
	}
	old = refcount_acquire(&tgt->members);
	mtx_unlock(&rdom_lock);
	KASSERT(old < REFCOUNT_SATURATION_VALUE / 2,
	    ("rdom %ju: acquire with %u members", (uintmax_t)tgt->id, old));
	rm->rm_acq = tgt;
	return (0);
}

/*
 * Publish the count taken by rdom_move_prepare().  PROC_LOCK(p) is held.
 * EAGAIN, with nothing changed, if the process is no longer in the domain
 * the decision was made against.  On success *oldp is the domain whose
 * count the caller drops with rdom_move_done() after the unlock.
 */
int
rdom_move_commit(struct proc *p, struct rdom_move *rm, struct rdom **oldp)
{
	struct rdom *old;

	PROC_LOCK_ASSERT(p, MA_OWNED);
	*oldp = NULL;
	if (rm->rm_acq == NULL)
		return (0);
	old = p->p_rdom;
#ifdef RDOM_FAULT_INJECTION
	/*
	 * The X11 red twin: no check that the process is still where the
	 * decision was made; the domain it is in now is the one released.
	 */
	if (RDOM_MUT_MEMBER(RDOM_MMUT_COMMIT_NO_CHECK))
		rm->rm_cur = old;
#endif
	if (old != rm->rm_cur)
		return (EAGAIN);
	atomic_store_rel_ptr((volatile uintptr_t *)&p->p_rdom,
	    (uintptr_t)rm->rm_acq);
	rdom_cpu_moved(p);
	/* The objects the process's vmspace makes follow it (E4a). */
	vm_rdom_process_moved(p);
	SDT_PROBE3(rdom, , , member__attach, p->p_pid, rm->rm_acq->id,
	    refcount_load(&rm->rm_acq->members));
	rm->rm_acq = NULL;
	*oldp = old;
	return (0);
}

/* Drop the count of the domain a process left.  No lock held. */
void
rdom_move_done(struct rdom *old)
{

	if (old != NULL)
		rdom_member_release(old);
}

/* Return a count taken by rdom_move_prepare() and not published. */
void
rdom_move_abort(struct rdom_move *rm)
{
	struct rdom *rd;

	rd = rm->rm_acq;
	if (rd == NULL)
		return;
	rm->rm_acq = NULL;
	rdom_member_release(rd);
}

/*
 * A jail_set(2) that creates and attaches: the same decision as the attach
 * will make, taken before anything is created or announced.  Advisory (a
 * pure read; the attach's prepare is the authority).  allprison_lock is held
 * exclusive.  tgt is the explicit domain, or the parent jail's binding that
 * the new jail will inherit.  An explicit retired domain is left to
 * rdom_prison_bind().
 */
int
rdom_attach_preflight(struct proc *p, struct prison *ppr, struct file *fp)
{
	struct rdom *tgt;
	enum rdom_move_act act;
	int error;

	sx_assert(&allprison_lock, SA_XLOCKED);
	tgt = fp != NULL ? fp->f_data : ppr->pr_rdom;
	if (tgt == &root_domain)
		tgt = NULL;
	act = rdom_move_decide(p->p_rdom, tgt);
	if (act == RDOM_MOVE_REFUSE)
		return (EPERM);
	if (act == RDOM_MOVE_DEEPEN && fp == NULL) {
		mtx_lock(&rdom_lock);
		error = tgt->state != RDOM_ST_ALIVE ? ESTALE : 0;
		mtx_unlock(&rdom_lock);
		return (error);
	}
	return (0);
}

/*
 * rdom_join(2): the calling process enters the domain the descriptor names
 * if that is a descendant of its own (it deepens); the same domain, an
 * ancestor or the root change nothing.  The caller's own call, also when a
 * debugger injects it with PT_SC_REMOTE.
 */
int
sys_rdom_join(struct thread *td, struct rdom_join_args *uap)
{
	struct rdom_move rm = { NULL, NULL };
	struct proc *p;
	struct file *fp;
	struct rdom *tgt, *old;
	char text[32];
	bool single;
	int error;

	p = td->td_proc;
	if (!RDOM_MUT_MEMBER(RDOM_MMUT_JOIN_NO_AUDIT_ARGS)) {	/* X17 twin */
		AUDIT_ARG_FD(uap->fd);
	}
	error = rdom_fget(td, uap->fd, &cap_rdom_attach_rights, &fp);
	if (error != 0)
		return (error);
	tgt = fp->f_data;
	single = false;
	if ((td->td_dbgflags & TDB_SCREMOTEREQ) != 0 &&
	    !RDOM_MUT_MEMBER(RDOM_MMUT_JOIN_SINGLE_INJECTED)) { /* X16 twin */
		/*
		 * A debugger's PT_SC_REMOTE: its trace stop holds every other
		 * thread, and thread_single() would suspend this one against
		 * the debugger's wait.  Defensively refuse if another thread
		 * owns the single-threading, as thread_single() itself does.
		 */
		PROC_LOCK(p);
		if (p->p_singlethread != NULL) {
			PROC_UNLOCK(p);
			fdrop(fp, td);
			return (EBUSY);
		}
		PROC_UNLOCK(p);
	} else if ((atomic_load_int(&p->p_flag) & P_HADTHREADS) != 0 &&
	    !RDOM_MUT_MEMBER(RDOM_MMUT_JOIN_NO_SINGLE)) {	/* X11 red twin */
		PROC_LOCK(p);
		if (thread_single(p, SINGLE_BOUNDARY)) {
			PROC_UNLOCK(p);
			fdrop(fp, td);
			return (ERESTART);
		}
		PROC_UNLOCK(p);
		single = true;
	}
#ifdef MAC
	/* A join that changes nothing needs no decision. */
	if (rdom_move_decide(p->p_rdom, tgt) == RDOM_MOVE_DEEPEN) {
		error = mac_rdom_check_join(td->td_ucred,
		    rdom_id_of(p->p_rdom), rdom_id_of(tgt));
		if (error != 0)
			goto out;
	}
#endif
	error = rdom_move_prepare(p, tgt, &rm);
	if (error != 0)
		goto out;
#ifdef RDOM_FAULT_INJECTION
	rdom_faultinj_pause(RDOM_FI_JOIN_AFTER_ACQUIRE);
	rdom_faultinj_pause(RDOM_FI_JOIN_BEFORE_STORE);
	rm.rm_cur = rdom_faultinj_commit_mismatch(rm.rm_cur);
#endif
	PROC_LOCK(p);
	/*
	 * A thread may have left the timeshare class since the check of
	 * prepare, by another process's rtprio(2): the process lock orders
	 * that with this commit.  (A jail attach cannot be refused here.)
	 */
	error = rdom_cpu_member_ok_locked(p, rm.rm_acq);
	if (error == 0)
		error = rdom_move_commit(p, &rm, &old);
	PROC_UNLOCK(p);
	if (error != 0) {
		rdom_move_abort(&rm);
		goto out;
	}
	SDT_PROBE3(rdom, , , member__join, p->p_pid, rdom_id_of(tgt),
	    refcount_load(&tgt->members));
	rdom_move_done(old);
	snprintf(text, sizeof(text), "rdom=%ju", (uintmax_t)rdom_id_of(tgt));
	if (!RDOM_MUT_MEMBER(RDOM_MMUT_JOIN_NO_AUDIT_ARGS)) {
		AUDIT_ARG_TEXT(text);
	}
out:
	/* The X6 red twin: the siblings stay suspended after the join. */
	if (error == 0 && RDOM_MUT_MEMBER(RDOM_MMUT_JOIN_NO_SINGLE_END))
		single = false;
	if (single) {
		PROC_LOCK(p);
		thread_single_end(p, SINGLE_BOUNDARY);
		PROC_UNLOCK(p);
	}
	fdrop(fp, td);
	return (error);
}

#ifdef RDOM_FAULT_INJECTION
/* After a mutation proof: forget what the broken counter left behind. */
void
rdom_faultinj_mem_repair(struct rdom *rd)
{

	atomic_store_64(&rd->mem_charged, 0);
	atomic_store_64(&rd->mem_committed, 0);
	mtx_lock(&rdom_lock);
	rdom_mem_limit_store(rd, RDOM_MEM_UNLIMITED);
	mtx_unlock(&rdom_lock);
	atomic_store_64(&rd->mem_failcnt, 0);
	atomic_store_64(&rd->mem_counted, 0);
	atomic_store_64(&rd->mem_overcommit, 0);
	atomic_store_64(&rd->mem_oomerr, 0);
	atomic_store_64(&rd->mem_oomerr_foreign, 0);
	/* A mutation that bypassed the helper left the count wrong. */
	(void)rdom_faultinj_nlimited_recount(true);
}

/* The test driver's domain: a descriptor with CAP_RDOM_CONFIGURE. */
int
rdom_faultinj_fget(struct thread *td, int fd, struct file **fpp,
    struct rdom **rdp)
{
	int error;

	error = rdom_fget(td, fd, &cap_rdom_configure_rights, fpp);
	if (error == 0)
		*rdp = (*fpp)->f_data;
	return (error);
}
#endif

/*
 * Jail integration.  See the header comment for the binding rule.
 */
int
rdom_fd_get(struct thread *td, int fd, struct file **fpp)
{

	*fpp = NULL;
	return (rdom_fget(td, fd, &cap_rdom_attach_rights, fpp));
}

/*
 * Bind pr to a domain.  Called with allprison_lock held exclusive, no pr_mtx,
 * pr->pr_parent set, from jail_set.  fp (an ATTACH descriptor from
 * rdom_fd_get) is the explicit request; without it a new jail inherits its
 * parent's domain and an existing jail is left alone.  An inherited binding is
 * taken even if the parent's domain has been retired: retiring does not touch
 * bound jails, and the parent's binding keeps the domain referenced.  Only an
 * explicit bind to a retired domain fails (ENOENT).
 */
int
rdom_prison_bind(struct prison *pr, struct file *fp)
{
	struct rdom *rd, *old, *anc, *list;
	struct prison *parent;
	bool inherit;
	int error;

	sx_assert(&allprison_lock, SA_XLOCKED);
	parent = pr->pr_parent;
	if (parent == NULL)
		return (EPERM);		/* prison0 is bound to the root */
	anc = parent->pr_rdom != NULL ? parent->pr_rdom : &root_domain;
	inherit = fp == NULL;
	if (inherit && pr->pr_rdom_bound)
		return (0);
	if (inherit && pr->pr_rdom != NULL)
		return (0);
	rd = inherit ? anc : fp->f_data;
	if (!inherit) {
		/*
		 * Set once, and only while nobody can be in the jail: a user
		 * reference beyond persistence is a process (attach and fork
		 * take it before they drop allprison_lock; pr_proclist itself
		 * is under allproc_lock).
		 */
		if (pr->pr_rdom_bound ||
		    refcount_load(&pr->pr_uref) >
		    ((pr->pr_flags & PR_PERSIST) != 0 ? 1U : 0U) ||
		    pr->pr_childcount != 0)
			return (EBUSY);
	}
	list = NULL;
	error = 0;
	mtx_lock(&rdom_lock);
	if (!rdom_below(rd, anc))
		error = EPERM;
	else if (!inherit && rd->state != RDOM_ST_ALIVE)
		error = ENOENT;	/* only an explicit bind is fenced */
	else {
		old = pr->pr_rdom;
		if (rd != &root_domain) {
			rd->prisons++;
			pr->pr_rdom = rd;
		} else
			pr->pr_rdom = NULL;
		if (old != NULL) {
			KASSERT(old->prisons > 0, ("rdom %ju: prisons underflow",
			    (uintmax_t)old->id));
			old->prisons--;
			rdom_reap_locked(old, &list);
		}
		if (!inherit)
			pr->pr_rdom_bound = true;
	}
	mtx_unlock(&rdom_lock);
	rdom_free_list(list);
	return (error);
}

uint64_t
rdom_prison_id(struct prison *pr)
{

	sx_assert(&allprison_lock, SA_LOCKED);
	return (pr->pr_rdom != NULL ? pr->pr_rdom->id : root_domain.id);
}

/*
 * The prison's last free: the prison is unreachable.  Drop its binding (the
 * domain may now be reclaimed) and forget it as a creator.
 */
void
rdom_prison_release(struct prison *pr)
{
	struct rdom *rd, *list;

	/*
	 * The prison is unreachable: pr_rdom is stable, and only a creator
	 * removing itself from pr_rdoms (under rdom_lock) can lower
	 * pr_rdom_made.  A prison that never bound or made a domain costs one
	 * load, not the global lock.
	 */
	if (pr->pr_rdom == NULL && atomic_load_int(&pr->pr_rdom_made) == 0)
		return;
	list = NULL;
	mtx_lock(&rdom_lock);
	while ((rd = LIST_FIRST(&pr->pr_rdoms)) != NULL) {
		LIST_REMOVE(rd, creator_link);
		rd->creator_pr = NULL;
		pr->pr_rdom_made--;
	}
	KASSERT(pr->pr_rdom_made == 0, ("rdom: pr_rdom_made leaked"));
	rd = pr->pr_rdom;
	if (rd != NULL) {
		KASSERT(rd->prisons > 0, ("rdom %ju: prisons underflow",
		    (uintmax_t)rd->id));
		rd->prisons--;
		pr->pr_rdom = NULL;
		rdom_reap_locked(rd, &list);
	}
	mtx_unlock(&rdom_lock);
	rdom_free_list(list);
}

/*
 * /dev/rdom.  The device holds no authority: every operation but RDOM_ROOT is
 * judged by the rights of the descriptor it names, and RDOM_ROOT (and domain
 * creation) by PRIV_RDOM_CREATE, which a jail's root holds.
 */
static int
rdom_dev_ioctl(struct cdev *dev __unused, u_long cmd, caddr_t data,
    int flags __unused, struct thread *td)
{

	switch (cmd) {
	case RDOM_ROOT:
		return (rdom_op_root(td, (struct rdom_root *)data));
	case RDOM_OPEN:
		return (rdom_op_open(td, (struct rdom_open *)data));
	case RDOM_INFO:
		return (rdom_op_info(td, (struct rdom_info *)data));
	case RDOM_RETIRE:
		return (rdom_op_retire(td, (struct rdom_retire *)data));
	case RDOM_NEXT:
		return (rdom_op_next(td, (struct rdom_next *)data));
	case RDOM_POLICY:
		return (rdom_op_policy(td, (struct rdom_policy *)data));
#ifdef RDOM_FAULT_INJECTION
	case RDOM_TEST_MEM:
		return (rdom_faultinj_mem_ioctl(td, data));
	case RDOM_TEST_CPU:
		return (rdom_faultinj_cpu_ioctl(td, data));
	case RDOM_TEST_VM:
		return (rdom_faultinj_vm_ioctl(td, data));
#endif
	default:
		return (ENOTTY);
	}
}

static struct cdevsw rdom_cdevsw = {
	.d_version = D_VERSION,
	.d_ioctl = rdom_dev_ioctl,
	.d_name = "rdom",
};

static void
rdom_init(void *unused __unused)
{

	RB_INIT(&root_domain.by_key);
	RB_INIT(&root_domain.by_id);
	do {
		arc4random_buf(boot_identity, sizeof(boot_identity));
	} while (zero_bytes(boot_identity, sizeof(boot_identity)));
	(void)make_dev(&rdom_cdevsw, 0, UID_ROOT, GID_WHEEL, 0666, "rdom");
}
SYSINIT(rdom, SI_SUB_DRIVERS, SI_ORDER_MIDDLE, rdom_init, NULL);
