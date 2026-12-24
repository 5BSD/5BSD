/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

#ifndef _SYS_RDOM_H_
#define	_SYS_RDOM_H_

#include <sys/types.h>
#include <sys/ioccom.h>

/*
 * Resource domains (rdom(4)): an identity and lifetime substrate.  Version 1
 * enforces nothing; every policy request is refused and RDOM_CAP_* stays 0.
 *
 * Every structure is fixed-size, carries no user address and is not
 * supported for 32-bit callers.  Operations are ioctls on /dev/rdom that name
 * resource-domain descriptors by number; the right each operation needs is
 * checked on the named descriptor (CAP_RDOM_*), not on the caller.
 */
#define	RDOM_VERSION		1
#define	RDOM_KEY_MAX		64
#define	RDOM_DEPTH_MAX		32

/* mem_limit: no limit.  A limit is at most RDOM_MEM_MAX. */
#define	RDOM_MEM_UNLIMITED	((uint64_t)-1)
#define	RDOM_MEM_MAX		((uint64_t)0x7fffffffffffffffULL)

/* Memory counter token states (the test driver reports them). */
enum rdom_charge_state {
	RDOM_CH_FREE,
	RDOM_CH_RESERVED,
	RDOM_CH_COMMITTED,
	RDOM_CH_BUSY			/* a cancel or release in progress */
};

/* rdom_open.flags */
#define	RDOM_CREATE		0x1

/* rdom_state.state */
#define	RDOM_STATE_ALIVE	0
#define	RDOM_STATE_RETIRED	1

/* Enforcement feature bits (kern.rdom.features, rdom_state.capabilities). */
#define	RDOM_CAP_CPU_BANDWIDTH	0x1ULL
#define	RDOM_CAP_CPU_WEIGHT	0x2ULL
#define	RDOM_CAP_MEMORY		0x4ULL
/*
 * A quota may be set on a domain and on its ancestors and descendants: the
 * effective quota of a thread is the least over its chain (up to
 * RDOM_CPU_NEST_MAX limited levels).  Without this bit a kernel allows one
 * quota per chain.  A consumer that needs pod and container limits requires
 * it together with RDOM_CAP_CPU_BANDWIDTH.
 */
#define	RDOM_CAP_CPU_NESTED	0x8ULL

/* rdom_policy.knob */
#define	RDOM_KNOB_CPU_BANDWIDTH	1
#define	RDOM_KNOB_CPU_WEIGHT	2
#define	RDOM_KNOB_MEMORY	3

/* RDOM_ROOT: a descriptor with every right for the root domain. */
struct rdom_root {
	uint32_t	version;
	uint32_t	size;
	int32_t		fd;		/* out */
	uint32_t	reserved0;
	uint64_t	boot[2];	/* out: boot identity */
	uint64_t	id;		/* out */
	uint64_t	reserved[2];
};

/*
 * RDOM_OPEN: open or create the child key of the domain parent_fd names
 * (CAP_RDOM_CONFIGURE; creation also needs PRIV_RDOM_CREATE).  The new
 * descriptor carries every right.  boot must be the boot identity.
 * expected_id, if not zero, makes the call open-only and ESTALE unless the
 * key still names exactly that identity.
 */
struct rdom_open {
	uint32_t	version;
	uint32_t	size;
	int32_t		parent_fd;
	int32_t		fd;		/* out */
	uint32_t	flags;
	uint32_t	key_len;
	uint64_t	boot[2];
	uint64_t	expected_id;
	uint64_t	id;		/* out */
	uint8_t		key[RDOM_KEY_MAX];
	uint64_t	reserved[2];
};

/* State of one domain (output only). */
struct rdom_state {
	uint64_t	boot[2];
	uint64_t	id;
	uint64_t	parent_id;	/* 0 for the root */
	uint64_t	prisons;	/* jails bound */
	uint64_t	handles;	/* open descriptors */
	uint64_t	children;	/* live child entries */
	uint64_t	capabilities;	/* RDOM_CAP_*, always 0 */
	uint32_t	state;		/* RDOM_STATE_* */
	uint32_t	depth;
	uint32_t	key_len;
	uint32_t	reserved0;
	uint8_t		key[RDOM_KEY_MAX];
	uint64_t	members;	/* processes in the domain, zombies
					   included; 0 for the root domain */
	uint64_t	mem_oomerr;	/* user faults refused by this domain's own
					   memory limit (E4a): SIGBUS BUS_OOMERR */
	/*
	 * Memory counter (slice E1).  Bytes, inclusive of descendants.  The
	 * numbers are separate atomic loads, exact at quiescence.  Nothing
	 * charges them before the VM integration (E4): they read 0, and
	 * mem_limit RDOM_MEM_UNLIMITED, on every kernel.
	 */
	uint64_t	mem_limit;	/* RDOM_MEM_UNLIMITED if none */
	uint64_t	mem_committed;
	uint64_t	mem_reserved;
	uint64_t	mem_failcnt;	/* reservations this limit refused */
	uint64_t	charges;	/* tokens and pins on this domain itself */
	/*
	 * CPU bandwidth (slice E2), nanoseconds.  The policy of this domain
	 * itself (RDOM_CPU_UNLIMITED and 0 if it has none).  The statistics
	 * are the group's own and read 0 for a domain that never had a
	 * policy.  They map to cgroup v2 cpu.max and cpu.stat.
	 */
	uint64_t	cpu_quota;
	uint64_t	cpu_period;
	uint64_t	cpu_usage_ns;	/* all charged time */
	uint64_t	cpu_nr_periods;	/* period boundaries passed */
	uint64_t	cpu_nr_throttled; /* periods that ended throttled or
					   in debt */
	uint64_t	cpu_throttled_ns; /* time parked, summed over threads */
	uint64_t	cpu_overdraw_max_ns; /* largest per-period excess so
					   far: the measured overshoot */
	/*
	 * Counted memory charges (slice E4-0).  mem_counted is the bytes
	 * charged to this domain itself through the counted interface (not
	 * descendants'; those are in mem_committed too).  mem_overcommit
	 * counts the forced charges that ended above this level's limit.
	 */
	uint64_t	mem_counted;
	uint64_t	mem_overcommit;
	uint64_t	mem_oomerr_foreign; /* BUS_OOMERR refusals of an object
					   another domain owns (E4a) */
};

/* RDOM_INFO (CAP_RDOM_OBSERVE). */
struct rdom_info {
	uint32_t	version;
	uint32_t	size;
	int32_t		fd;
	uint32_t	reserved0;
	struct rdom_state state;	/* out */
};

/* RDOM_RETIRE (CAP_RDOM_DELETE): id must match, else ESTALE. */
struct rdom_retire {
	uint32_t	version;
	uint32_t	size;
	int32_t		fd;
	uint32_t	reserved0;
	uint64_t	boot[2];
	uint64_t	id;
	uint64_t	reserved[2];
};

/*
 * RDOM_NEXT (CAP_RDOM_OBSERVE): the next direct child with an id above
 * cursor, in id order; ENOENT ends.  cursor=0 starts.
 */
struct rdom_next {
	uint32_t	version;
	uint32_t	size;
	int32_t		fd;
	uint32_t	reserved0;
	uint64_t	cursor;		/* in/out */
	uint64_t	reserved[2];
	struct rdom_state state;	/* out */
};

/*
 * RDOM_POLICY (CAP_RDOM_CONFIGURE).  RDOM_KNOB_CPU_BANDWIDTH takes the quota
 * in value and the period in value2, both in nanoseconds; value
 * RDOM_CPU_UNLIMITED, with value2 0, removes the quota.  value2 is 0 for
 * every other knob.  A knob whose enforcement is not implemented fails with
 * EOPNOTSUPP, an unknown one with EINVAL.
 */
struct rdom_policy {
	uint32_t	version;
	uint32_t	size;
	int32_t		fd;
	uint32_t	knob;
	uint64_t	value;
	uint64_t	value2;
	uint64_t	reserved[1];
};

#define	RDOM_CPU_UNLIMITED	UINT64_MAX
#define	RDOM_CPU_PERIOD_MIN	1000000ULL	/* 1 ms */
#define	RDOM_CPU_PERIOD_MAX	1000000000ULL	/* 1 s */
#define	RDOM_CPU_QUOTA_MIN	1000000ULL	/* 1 ms */
#define	RDOM_CPU_QUOTA_MAX	(1ULL << 39)	/* about 550 s */

/* The most limited levels on one chain (a quota at a fifth level is EBUSY). */
#define	RDOM_CPU_NEST_MAX	4

#define	RDOM_ROOT	_IOWR('R', 200, struct rdom_root)
#define	RDOM_OPEN	_IOWR('R', 201, struct rdom_open)
#define	RDOM_INFO	_IOWR('R', 202, struct rdom_info)
#define	RDOM_RETIRE	_IOW('R', 203, struct rdom_retire)
#define	RDOM_NEXT	_IOWR('R', 204, struct rdom_next)
#define	RDOM_POLICY	_IOW('R', 205, struct rdom_policy)

#ifndef _KERNEL
#include <sys/cdefs.h>

__BEGIN_DECLS
int	rdom_join(int fd);
__END_DECLS
#endif

#ifdef _KERNEL
struct file;
struct proc;
struct prison;
struct rdom;
struct thread;

int	rdom_fd_get(struct thread *td, int fd, struct file **fpp);
int	rdom_prison_bind(struct prison *pr, struct file *fp);
uint64_t rdom_prison_id(struct prison *pr);
void	rdom_prison_release(struct prison *pr);

/*
 * Process membership.  p_rdom is the process's domain, NULL for the root
 * domain, and the process holds one count in the domain while it is set.
 */
void	rdom_member_inherit(struct rdom *rd);
void	rdom_member_release(struct rdom *rd);
uint64_t rdom_proc_id(struct proc *p);

/*
 * Moving a process into a domain, shared by rdom_join(2) and jail
 * attach: prepare decides and takes the count, commit publishes it under
 * PROC_LOCK, done drops the old domain's count after the lock, abort
 * returns an unpublished count.  rm_acq is non-NULL only between prepare
 * and commit.
 */
struct rdom_move {
	struct rdom	*rm_cur;	/* the domain decided on; NULL: root */
	struct rdom	*rm_acq;	/* the count taken, or NULL */
};
enum rdom_move_act {
	RDOM_MOVE_NONE,			/* already at or below the target */
	RDOM_MOVE_DEEPEN,
	RDOM_MOVE_REFUSE		/* not comparable */
};
enum rdom_move_act rdom_move_decide(struct rdom *cur, struct rdom *tgt);
int	rdom_move_prepare(struct proc *p, struct rdom *tgt,
	    struct rdom_move *rm);
int	rdom_move_commit(struct proc *p, struct rdom_move *rm,
	    struct rdom **oldp);
void	rdom_move_done(struct rdom *old);
void	rdom_move_abort(struct rdom_move *rm);
int	rdom_attach_preflight(struct proc *p, struct prison *ppr,
	    struct file *fp);

/*
 * Memory counter (rdom(4), slice E1).  A token is one reservation of bytes
 * against a domain and every ancestor but the root; it has one owner at a
 * time and the states below, each edge an atomic compare-and-set, so a
 * second commit, cancel or release of the same token is detected on every
 * kernel (counted, ignored; a panic with INVARIANTS) and charges nothing.
 * A token that is not FREE holds a count in its domain.  The caller of
 * rdom_charge_reserve() holds a count in the domain (a member count, a
 * descriptor, a binding or another token).  A NULL domain, or the root, is
 * not charged: the token still walks its states.
 *
 * Context.  reserve and commit take no lock and never sleep.  cancel and
 * release take none either unless they drop the last count of a domain (a
 * retired one, or one whose last member has gone): that drop takes rdom_lock,
 * a sleep mutex, and then frees the domain (free(9), uifree()), so they must
 * not be called from a spin lock or a critical section, and a caller's own
 * locks must order before rdom_lock (rdom_lock is a leaf: it takes nothing
 * and the code under it sleeps on nothing).  They never sleep: the CPU group
 * of a domain that has one is destroyed by a task (its callout drain may
 * sleep), so a caller may hold a lock that forbids sleeping, such as a VM
 * object's rwlock.  rdom_mem_set_limit() always
 * takes rdom_lock.  A refusal by reserve leaves the token FREE.  E4 states
 * which VM lock is held at its cancel of a failed fault.
 */
struct rdom_charge {
	struct rdom	*rc_rd;
	uint64_t	rc_bytes;
	u_int		rc_state;	/* enum rdom_charge_state, atomic */
};
#define	RDOM_CHARGE_INITIALIZER	{ NULL, 0, RDOM_CH_FREE }

/*
 * What a reservation validated against: on success the lowest level's charged
 * total and limit; on a refusal by the read-only pass the refusing level's
 * (an ancestor's, if it refused), after a race the lowest level's.  For the
 * test driver only: the one production symbol that exists for a test (no cost).
 */
struct rdom_mem_seen {
	uint64_t	after;		/* charged total after it */
	uint64_t	limit;		/* the limit it was checked against */
};
int	rdom_charge_reserve_seen(struct rdom *rd, struct rdom_charge *c,
	    uint64_t n, struct rdom_mem_seen *seen);

/* ENOMEM: a limit refused it.  EINVAL: n is 0 or above RDOM_MEM_MAX. */
int	rdom_charge_reserve(struct rdom *rd, struct rdom_charge *c, uint64_t n);
void	rdom_charge_commit(struct rdom_charge *c);
void	rdom_charge_cancel(struct rdom_charge *c);
void	rdom_charge_release(struct rdom_charge *c);
/*
 * EBUSY if the limit would be lowered below committed + reserved.  The
 * comparison includes the transient charge of a reservation that is being
 * made and may still back out, so EBUSY can be spurious: retry.  A lowering
 * never succeeds under usage that stays.  Only a lowering is checked: a
 * limit that is not below the current one is always accepted, even when a
 * forced charge left the usage above it.
 */
int	rdom_mem_set_limit(struct rdom *rd, uint64_t limit);

/*
 * The VM integration (slice E4a; rdom(4), rdom-e4-memory-vm-integration.md).
 * rdom_mem_has_room(): would a charge of n bytes pass every level now?  A
 * stateless advisory test that counts nothing; the charge is the authority.
 * rdom_curproc_within(): is the calling process in owner or below it?
 * rdom_mem_oomerr(): a refused user fault was posted as SIGBUS BUS_OOMERR to
 * a process of member; count it there only.  rdom_mem_unclassified(): the
 * safety valve of the site table.  rdom_swapon_begin()/end(): memory limits
 * and swap exclude each other (EBUSY both ways).
 */
bool	rdom_mem_misuse_note(void);
bool	rdom_mem_has_room(struct rdom *rd, uint64_t n);
bool	rdom_curproc_within(struct rdom *owner);
void	rdom_mem_oomerr(struct rdom *member, bool foreign);
uint64_t rdom_id(struct rdom *rd);
void	rdom_mem_unclassified(void);
int	rdom_swapon_begin(void);
void	rdom_swapon_end(void);

/*
 * Counted charges (slice E4-0): the interface for an owner that charges and
 * uncharges in small units, one object's pages, with no token to carry.  An
 * owner takes a pin on its domain once, adds and subtracts bytes against the
 * pinned domain, and subtracts everything it added before it drops the pin.
 *
 *	rd = rdom_mem_pin(curproc->p_rdom);	(NULL: no domain; the calls
 *	error = rdom_mem_add(rd, n);		 below are then no-ops)
 *	rdom_mem_sub(rd, n);
 *	rdom_mem_unpin(rd);
 *
 * A counted charge is committed at once: it adds to mem_committed and to
 * mem_counted of the domain, and to mem_committed of every ancestor but the
 * root, as a committed token does, and it is validated against the limit of
 * every level by the same compare-and-set, fence and re-read as a reservation
 * (rdom-e1-memory-counter.md, section 11).  Conservation, at quiescence, for
 * every domain d:
 *
 *	committed(d) = counted(d) + tokens committed on d + sum committed(child)
 *
 * The domain does not know which owner added what: an owner that subtracts
 * more than it added is caught only when the domain's own counted total
 * would go below zero (misuse, below).  The owner keeps its own tally (a
 * vm_object has resident_page_count) and asserts it before it unpins.
 *
 * rdom_mem_add() fails with ENOMEM if the limit of any level refuses it (that
 * level counts a failcnt; nothing is left charged) and with EINVAL for n of 0
 * or above RDOM_MEM_MAX.  rdom_mem_add_force() cannot fail: it charges every
 * level whatever the limits say, and a level it leaves above its limit counts
 * one mem_overcommit (kern.rdom.mem_overcommit counts the calls).  A caller
 * may use it only where it cannot report a refusal and must finish the
 * action.  A limit below the usage a forced charge made cannot be set (EBUSY
 * on a lowering) and every new add is refused until the usage is back under
 * it; raising a limit is never refused.  mem_overcommit is a lower bound of
 * the forced charges that went over: one made while rdom_mem_set_limit() has
 * published a lowering it is about to refuse sees the lowered limit and
 * counts, so a count is not proof that the usage ever exceeded the limit that
 * stands.  The sum of all charges is bounded by the memory of the machine, so
 * the counters cannot wrap (only a KASSERT checks it).
 *
 * rdom_mem_sub() subtracts what an add or a forced add charged.  A subtract
 * of 0, of more than RDOM_MEM_MAX, or of more than the domain's own counted
 * total is misuse: counted in kern.rdom.mem_misuse, a KASSERT with
 * INVARIANTS, otherwise logged and ignored with nothing changed (EINVAL is
 * returned for a test driver; a caller has nothing to do with it).
 *
 * The pin takes a count in the domain like a token (rd->charges), so a retired
 * domain and its ancestors stay allocated until it is dropped.  The caller of
 * rdom_mem_pin() holds a count in rd.  Context as for tokens: add, force and
 * sub take no lock and never sleep; the unpin that drops the last count of a
 * retired domain takes rdom_lock (a leaf mutex) and frees the domain, so it
 * needs no spin lock and no critical section held, and only locks that order
 * before rdom_lock (a VM object's rwlock does).  It does not sleep: the free of
 * a CPU group is made by a task.
 */
struct rdom *rdom_mem_pin(struct rdom *rd);
void	rdom_mem_unpin(struct rdom *rd);
int	rdom_mem_add(struct rdom *rd, uint64_t n);
int	rdom_mem_add_seen(struct rdom *rd, uint64_t n,
	    struct rdom_mem_seen *seen);
void	rdom_mem_add_force(struct rdom *rd, uint64_t n);
int	rdom_mem_sub(struct rdom *rd, uint64_t n);

/*
 * CPU bandwidth (rdom(4), slices E2 and E2N).  ULE timeshare only.  Per
 * thread state is the first member of the ULE td_sched, which follows struct
 * thread.  rc_lv[] are the groups (the quota domains on the chain of the
 * thread's process, innermost first, at most RDOM_CPU_NEST_MAX) the thread is
 * charged to; each pointer is valid for as long as the thread is a member of
 * a domain at or below the group's (moves only deepen and a domain is freed
 * with no member).  rc_resolved is 0 when a policy event asks for the lookup
 * again.  The thread holds, only while it is running, one credit of
 * lv_credit nanoseconds of each group's budget, drawn in epoch lv_epoch of
 * that group.  rc_t0 is the start of the run not yet charged (0: none): one
 * cursor, the same run is charged to every level.  The scheduler fields are
 * protected by the thread lock or, for the running thread, by the CPU it
 * runs on.
 */
struct rdom_cpu;
struct td_rdomcpu_lvl {
	struct rdom_cpu	*lv_grp;
	uint64_t	 lv_credit;
	u_int		 lv_epoch;
};
struct td_rdomcpu {
	sbintime_t	 rc_t0;
	u_int		 rc_resolved;
	u_int		 rc_parking;	/* in the park, sleep add to wake */
	u_int		 rc_n;		/* levels in rc_lv */
	struct td_rdomcpu_lvl rc_lv[RDOM_CPU_NEST_MAX];
};
#define	td_rdomcpu(td)	((struct td_rdomcpu *)((td) + 1))

/*
 * The count of domains with a CPU quota.  Every scheduler hook is behind it:
 * with no quota anywhere a context switch pays one load and one untaken
 * branch.
 */
extern u_int rdom_cpu_nactive;

void	rdom_cpu_switchin(struct thread *td);
void	rdom_cpu_switchout(struct thread *td);
void	rdom_cpu_fork_exit(struct thread *td);
void	rdom_cpu_thread_exit(struct thread *td);
bool	rdom_cpu_class_ok(struct thread *td, u_short type);
int	rdom_cpu_member_ok(struct proc *p, struct rdom *tgt);
int	rdom_cpu_member_ok_locked(struct proc *p, struct rdom *tgt);
void	rdom_cpu_moved(struct proc *p);
int	rdom_cpu_set(struct rdom *rd, uint64_t quota, uint64_t period);
void	rdom_cpu_fill(struct rdom_cpu *g, struct rdom_state *st);
void	rdom_cpu_unhook(struct rdom_cpu *g);
void	rdom_cpu_destroy(struct rdom_cpu *g);

/* The structure the groups hang on (kern_rdom.c). */
u_int	rdom_cpu_chain(struct rdom *start, struct rdom_cpu **out, u_int max);
struct rdom_cpu *rdom_cpu_get(struct rdom *rd);
bool	rdom_proc_within(struct proc *p, struct rdom *rd);
int	rdom_cpu_claim(struct rdom *rd, struct rdom_cpu *fresh,
	    struct rdom_cpu **gp);
void	rdom_cpu_unclaim(struct rdom *rd);

/*
 * A switch of the test option that turns off one check of the VM integration
 * (debug.rdom.vm_mutate, RDOM_MUT_VM_* in <sys/rdom_faultinj.h>); 0 in a
 * kernel without the option.  The including file has included opt_rdom.h.
 */
#ifdef RDOM_FAULT_INJECTION
#include <sys/rdom_faultinj.h>
#define	RDOM_MUT_VM(bit)	((atomic_load_int(&rdom_faultinj_vmutate) & (bit)) != 0)
#define	RDOM_MUT_MEMBER(bit)	((atomic_load_int(&rdom_faultinj_mmutate) & (bit)) != 0)
#else
#define	RDOM_MUT_VM(bit)	(0)
#define	RDOM_MUT_MEMBER(bit)	(0)
#endif

/*
 * Test-kernel fault injection (options RDOM_FAULT_INJECTION): pause points
 * and attach failure points.  The call sites are under the option.
 */
enum rdom_fi_pause {
	RDOM_FI_ATTACH_AFTER_ACQUIRE,
	RDOM_FI_ATTACH_BEFORE_COMMIT,
	RDOM_FI_ATTACH_AFTER_COMMIT,
	RDOM_FI_JOIN_AFTER_ACQUIRE,
	RDOM_FI_JOIN_BEFORE_STORE,
	RDOM_FI_RELEASE_BEFORE_LOCK,
	RDOM_FI_REAP_BEFORE_RELEASE,
	RDOM_FI_MEM_BEFORE_CAS,		/* limit read, charge not yet made */
	RDOM_FI_MEM_AFTER_CAS,		/* charge made, not yet validated */
	RDOM_FI_MEM_RMW,		/* inside the mutated plain subtract */
	RDOM_FI_SWAPON_AFTER_PENDING,	/* swapon: pending raised and checked */
	RDOM_FI_SETTER_AFTER_NLIMITED,	/* limit setter: nlimited raised */

	RDOM_FI_NPAUSE
};
enum rdom_fi_fail {
	RDOM_FI_FAIL_OSD = 1,
	RDOM_FI_FAIL_CPUSET = 2,
	RDOM_FI_FAIL_CHANGE_DIR = 3
};
void	rdom_faultinj_pause(enum rdom_fi_pause point);
int	rdom_faultinj_attach_fail(enum rdom_fi_fail point);
struct rdom *rdom_faultinj_commit_mismatch(struct rdom *cur);
extern u_int rdom_faultinj_mutate;
extern u_int rdom_faultinj_vmutate;	/* RDOM_MUT_VM_* */
extern u_int rdom_faultinj_mmutate;	/* RDOM_MMUT_* */
void	rdom_faultinj_mem_repair(struct rdom *rd);
void	rdom_faultinj_dead_drain(void);
u_int	rdom_faultinj_member_count(struct rdom *rd);
bool	rdom_faultinj_vm_alloc_fail(void);	/* the next owned allocation fails */
bool	rdom_faultinj_vm_defer_fail(void);	/* ... a deferred one: physical shortage */
bool	rdom_faultinj_vm_contig_fail(void);	/* ... a contiguous run of an owned
						   object, after its charge */
int	rdom_faultinj_vm_ioctl(struct thread *td, caddr_t data);
u_int	rdom_faultinj_nlimited_recount(bool fix);
void	rdom_faultinj_cpu_destroy(void);
bool	rdom_faultinj_mem_survive(void);
int	rdom_faultinj_fget(struct thread *td, int fd, struct file **fpp,
	    struct rdom **rdp);
int	rdom_faultinj_mem_ioctl(struct thread *td, caddr_t data);

/* CPU bandwidth (E2) test hooks. */
struct rdom_test_cpu;
extern u_int rdom_faultinj_cmutate;
extern u_int rdom_faultinj_cpu_hold;	/* the expiry timer does nothing */
extern u_int rdom_faultinj_cpu_period_hold; /* so does the period timer */
void	rdom_faultinj_cpu_parked(u_int n);	/* n went to sleep parked */
void	rdom_faultinj_cpu_park_seen(void);	/* a parker saw no budget */
void	rdom_faultinj_cpu_park_gate(void);	/* hold it while the test says */
int	rdom_faultinj_cpu_ioctl(struct thread *td, caddr_t data);
int	rdom_faultinj_cpu_op(struct rdom *rd, struct rdom_test_cpu *req);
#endif

#endif /* !_SYS_RDOM_H_ */
