/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

#ifndef _SYS_RDOM_FAULTINJ_H_
#define	_SYS_RDOM_FAULTINJ_H_

#include <sys/types.h>
#include <sys/ioccom.h>

/*
 * Test kernels only (options RDOM_FAULT_INJECTION): the driver that lets a
 * test program call the memory counter's kernel interface (rdom(4), slice E1).
 * Not installed, and answered with ENOTTY by every kernel built without the
 * option.  The operations work on a static pool of RDOM_TEST_SLOTS tokens
 * that the test names by index; the tests own the slot ranges.
 */
#define	RDOM_TEST_SLOTS		1024

/*
 * Mutation switches of process membership (debug.rdom.member_mutate, slice
 * E0b): each removes one step of the join, attach or release paths so that
 * the red twin of an X case shows the case tests that step.  A kernel
 * without the option has none of them.
 */
#define	RDOM_MMUT_ATTACH_NO_ABORT	0x01	/* a failed attach keeps the
						   member count it took (X8) */
#define	RDOM_MMUT_JOIN_NO_SINGLE	0x02	/* rdom_join(2) does not single-
						   thread the process (X11) */
#define	RDOM_MMUT_ATTACH_NO_SINGLE	0x04	/* nor does a jail attach (X11) */
#define	RDOM_MMUT_COMMIT_NO_CHECK	0x08	/* the commit publishes whatever
						   the process is in (X11) */
#define	RDOM_MMUT_RELEASE_UNLOCKED	0x10	/* a member release decrements
						   before rdom_lock (X12; a use
						   after free) */
#define	RDOM_MMUT_JOIN_SINGLE_INJECTED	0x20	/* an injected (PT_SC_REMOTE)
						   join single-threads (X16;
						   a hang by design) */
#define	RDOM_MMUT_JOIN_NO_SINGLE_END	0x40	/* a successful join leaves the
						   process single-threaded
						   (X6/X16) */
#define	RDOM_MMUT_JOIN_NO_AUDIT_ARGS	0x80	/* a join records neither its
						   descriptor nor its text
						   (X17) */
#define	RDOM_MMUT_ANY			0xff

/*
 * Mutation switches (debug.rdom.mem_mutate): each turns off one check of the
 * counter so the suite can show that the check is what its case tests.  A
 * kernel without the option has none of them.
 */
#define	RDOM_MUT_SETLIMIT_NOCHECK	0x01	/* lowering ignores usage */
#define	RDOM_MUT_NO_UNDO		0x02	/* a refusal keeps lower charges */
#define	RDOM_MUT_NO_STATE_CHECK		0x04	/* token edges are not checked */
#define	RDOM_MUT_CHARGES_NOT_REFS	0x08	/* tokens do not pin the domain */
#define	RDOM_MUT_NO_VALIDATE		0x10	/* no re-read after the charge */
#define	RDOM_MUT_NONATOMIC_SUB		0x20	/* a plain read-modify-write */
#define	RDOM_MUT_SUB_NO_UNDERFLOW	0x40	/* counted over-subtract passes */
#define	RDOM_MUT_ADD_NO_LIMIT		0x80	/* counted add ignores limits */
#define	RDOM_MUT_COUNTED_NO_ANCESTORS	0x100	/* counted calls skip ancestors */
#define	RDOM_MUT_FORCE_NOT_COUNTED	0x200	/* forced charge not counted over */
#define	RDOM_MUT_SETLIMIT_ALWAYS	0x400	/* old rule: raising checks usage */
#define	RDOM_MUT_DEFER_NO_TASK		0x800	/* a deferred destroy is queued but
						   its task is not started */
#define	RDOM_MUT_ANY			0xfff

/*
 * Mutation switches of the VM integration (debug.rdom.vm_mutate, slice E4a):
 * each turns off one check or rule so the suite can show that the check is
 * what its case tests (a named red twin).  A kernel without the option has
 * none of them.
 */
#define	RDOM_MUT_VM_NO_LIMIT_CHECK	0x0001	/* a page charge ignores limits */
#define	RDOM_MUT_VM_HOOK_REFUSES_PLACEHOLDER 0x0002 /* room test before the
						       placeholder: reads refused */
#define	RDOM_MUT_VM_OWNER_FROM_CURPROC	0x0004	/* object owner: current process */
#define	RDOM_MUT_VM_FOREIGN_AS_OWN	0x0008	/* a foreign refusal counts as own */
#define	RDOM_MUT_VM_RENAME_UNCHARGES	0x0010	/* rename drops the charge, no move */
#define	RDOM_MUT_VM_RENAME_NO_CREDIT	0x0020	/* rename-COW across owners: the new
						   owner is not charged */
#define	RDOM_MUT_VM_SUB_SKIPPED		0x0040	/* a page removal does not uncharge */
#define	RDOM_MUT_VM_PREFLIGHT_OFF	0x0080	/* wired copies: no pre-flight */
#define	RDOM_MUT_VM_NO_PENDING		0x0100	/* swapon does not raise pending */
#define	RDOM_MUT_VM_STORE_BYPASS	0x0200	/* limit stored without the count */
#define	RDOM_MUT_VM_NO_UNWIND		0x0400	/* a failed allocation keeps its charge */
#define	RDOM_MUT_VM_DETECT_OFF		0x0800	/* destroy does not check the tally */
#define	RDOM_MUT_VM_TRANSFER_ATTEMPT	0x1000	/* collapse ignores the owners */
#define	RDOM_MUT_VM_WALK_UP_CHAIN	0x2000	/* oomerr counted on every level */
#define	RDOM_MUT_VM_COUNT_IN_TRAP	0x4000	/* oomerr counted at any trap result */
#define	RDOM_MUT_VM_DEFER_REFUSES	0x8000	/* a failed deferred page reports a
						   limit refusal (the old test) */
#define	RDOM_MUT_VM_COALESCE_ANY	0x10000	/* a new mapping extends an
						   adjacent object of another
						   owner (the old behaviour) */
#define	RDOM_MUT_VM_ANY			0x1ffff

#define	RDOM_TEST_MEM_RESERVE	1	/* fd, slot, bytes; out: seen */
#define	RDOM_TEST_MEM_COMMIT	2	/* slot */
#define	RDOM_TEST_MEM_CANCEL	3	/* slot */
#define	RDOM_TEST_MEM_RELEASE	4	/* slot */
#define	RDOM_TEST_MEM_SET_LIMIT	5	/* fd, bytes */
#define	RDOM_TEST_MEM_STATE	6	/* slot; out: bytes, state */
#define	RDOM_TEST_MEM_DRAIN	7	/* cancel or release every held slot */
#define	RDOM_TEST_MEM_REPAIR	8	/* fd: zero its counters (after a mutation) */

/*
 * Counted charges (slice E4-0).  The driver is a pool of RDOM_TEST_OWNERS
 * owners, each a pin on one domain and a tally of the bytes it holds, named
 * by index in `slot` like the tokens (their own index space).  The tally is
 * the owner's own books, the one a vm_object keeps in resident_page_count, so
 * a test can tell what the domain's counters should read.
 */
#define	RDOM_TEST_OWNERS	64

#define	RDOM_TEST_MEM_OWN_PIN	9	/* fd, slot: pin; EBUSY if pinned */
#define	RDOM_TEST_MEM_OWN_ADD	10	/* slot, bytes; out: after, limit */
#define	RDOM_TEST_MEM_OWN_FORCE	11	/* slot, bytes */
#define	RDOM_TEST_MEM_OWN_SUB	12	/* slot, bytes; EINVAL if refused */
#define	RDOM_TEST_MEM_OWN_UNPIN	13	/* slot; EBUSY while it holds bytes */
#define	RDOM_TEST_MEM_OWN_STATE	14	/* slot; out: bytes held, state */
#define	RDOM_TEST_MEM_OWN_SUB_ALL 15	/* slot: subtract all it holds */
#define	RDOM_TEST_MEM_OWN_FORGET 16	/* slot: zero its tally only */
#define	RDOM_TEST_MEM_OWN_ABANDON 17	/* unpin every owner, subtract nothing */
#define	RDOM_TEST_MEM_DEAD_DRAIN 18	/* wait until the deferred destroy of
					   domains with a CPU group has run */
#define	RDOM_TEST_MEM_MEMBER_DROP 19	/* fd: drop one member count of the
					   domain, which a mutation leaked
					   (EINVAL if it has none) */

/*
 * flags, for the OWN_ operations: do the call with an rw lock held (not a
 * sleepable lock: rw locks never are, and the call may not sleep under it)
 * that WITNESS knows by the name of the VM object lock, so that a lock-order
 * reversal against rdom_lock would be reported (E4a asks for exactly this
 * order: object lock, then the counted calls and the last unpin).
 */
#define	RDOM_TEST_F_UNDER_OBJLOCK	0x1
#define	RDOM_TEST_F_NO_OWNERS		0x2	/* DRAIN: tokens only */
#define	RDOM_TEST_F_LEAK		0x4	/* UNPIN: even with bytes held */
#define	RDOM_TEST_F_ALL			0x7

struct rdom_test_mem {
	uint32_t	op;
	int32_t		fd;
	uint32_t	slot;
	uint32_t	state;		/* out: token state (STATE) */
	uint64_t	bytes;		/* in (RESERVE, SET_LIMIT), out (STATE) */
	uint64_t	after;		/* out (RESERVE): charged after */
	uint64_t	limit;		/* out (RESERVE): limit validated against */
	uint64_t	flags;		/* RDOM_TEST_F_* (OWN_ operations) */
	uint64_t	reserved[1];
};

#define	RDOM_TEST_MEM		_IOWR('R', 230, struct rdom_test_mem)

/*
 * CPU bandwidth (slice E2).  Mutation switches (debug.rdom.cpu_mutate): each
 * turns off one check so the suite can show the check is what its case tests.
 */
#define	RDOM_CMUT_DOUBLE_CHARGE		0x01	/* a run is charged twice */
#define	RDOM_CMUT_NO_ROLLOVER_WAKE	0x02	/* a boundary wakes nobody */
#define	RDOM_CMUT_HONOR_STALE		0x04	/* a stale credit counts */
#define	RDOM_CMUT_FORGIVE_DEBT		0x08	/* a boundary forgets debt */
#define	RDOM_CMUT_NO_INTR_PARK		0x10	/* the park sleeps deaf */
#define	RDOM_CMUT_CLEAR_NO_WAKE		0x20	/* clearing wakes nobody */
#define	RDOM_CMUT_NO_CLASS_GATE		0x40	/* no class gate */
#define	RDOM_CMUT_PRETEND_4BSD		0x80	/* not ULE: set refuses */
#define	RDOM_CMUT_NO_RETURN_WAKE	0x100	/* a returned credit wakes nobody */
#define	RDOM_CMUT_PARK_CHECK_FIRST	0x200	/* park looks, then publishes */
#define	RDOM_CMUT_HALF_CHARGE		0x400	/* a run is charged half */
#define	RDOM_CMUT_NO_ROLLBACK		0x800	/* refused: inner credit lost */
#define	RDOM_CMUT_ANY			0xf7f

#define	RDOM_TEST_CPU_ROLLOVER	1	/* fd: end the period now */
#define	RDOM_TEST_CPU_STATE	2	/* fd: read the group's numbers */
#define	RDOM_TEST_CPU_RESERVE	3	/* fd: a thread-less draw of one credit */
#define	RDOM_TEST_CPU_RETURN	4	/* fd: give that credit back */

struct rdom_test_cpu {
	uint32_t	op;
	int32_t		fd;
	uint32_t	epoch;		/* out: epoch tag of the budget word */
	uint32_t	parked;		/* out: threads parked in the group */
	uint64_t	used;		/* out: spent + reserved + debt */
	uint64_t	quota;		/* out */
	uint64_t	chunk;		/* out: the most one draw takes */
	uint64_t	armed;		/* out: the period timer is armed */
	uint64_t	hooks;		/* out: scheduler hook calls */
	uint64_t	hook_charges;	/* out: charges those calls made */
	uint64_t	reserved[2];
};

#define	RDOM_TEST_CPU		_IOWR('R', 231, struct rdom_test_cpu)

/*
 * The VM integration (slice E4a): an in-kernel driver for the page and object
 * primitives, so that their charge, mark and move rules are tested without a
 * process in the way, and the walk that checks the books of every domain
 * against the objects (invariant I1 of rdom-e4-memory-vm-integration.md):
 * per object, rdom_pages equals the number of its resident marked pages; no
 * resident page of an owned object is unmarked; per domain, mem_counted is
 * PAGE_SIZE times the sum of rdom_pages of its objects, which a test compares
 * with RDOM_INFO.  The objects are a table of RDOM_TEST_VM_SLOTS the tests
 * name by index; each holds a reference.  Pages are allocated unbusied.
 */
#define	RDOM_TEST_VM_SLOTS	32
#define	RDOM_TEST_VM_WALK_DOMAINS	16

#define	RDOM_TEST_VM_CREATE	1	/* slot, fd (-1: unowned), count: pages;
				   an owned anonymous object */
#define	RDOM_TEST_VM_ALLOC	2	/* slot, pindex, flags: VM_ALLOC_*; the
				   page stays in the object */
#define	RDOM_TEST_VM_MARK	3	/* slot, pindex: charge and mark the page
				   (a placeholder kept); ENOMEM at a limit */
#define	RDOM_TEST_VM_FREE	4	/* slot, pindex: free the page */
#define	RDOM_TEST_VM_DESTROY	5	/* slot: drop the reference (terminate) */
#define	RDOM_TEST_VM_SHADOW	6	/* slot, slot2, fd (-1: the backing's
				   owner): slot2 shadows slot; slot's own
				   reference is given to the shadow */
#define	RDOM_TEST_VM_COLLAPSE	7	/* slot: vm_object_collapse() */
#define	RDOM_TEST_VM_RENAME	8	/* slot, slot2, pindex: move the page */
#define	RDOM_TEST_VM_STATE	9	/* slot; out: see below */
#define	RDOM_TEST_VM_WALK	10	/* every owned object; out: see below */
#define	RDOM_TEST_VM_SKEW	11	/* slot: rdom_pages++ (a bookkeeping bug) */
#define	RDOM_TEST_VM_HAS_ROOM	12	/* fd, count: bytes; out[0]: 0 or 1 */
#define	RDOM_TEST_VM_RECLAIM	13	/* slot, pindex: replace the page as
				   vm_page_reclaim_run() does */
#define	RDOM_TEST_VM_WIRE	14	/* slot, pindex: wire the page (a
				   survivor of the end of the object) */
#define	RDOM_TEST_VM_SURVIVOR_FREE 15	/* slot: unwire the page WIRE kept */
#define	RDOM_TEST_VM_VMOWNER	17	/* count: pid; out[0]: id of the owner of
				   its address space, [1] of its domain (0: none) */
#define	RDOM_TEST_VM_WITHIN	16	/* fd: out[0]: the calling process is in
				   the domain or below (the foreign test) */
#define	RDOM_TEST_VM_SWAPOUT	18	/* slot, pindex: write the page to swap
				   synchronously and free it; ENOSPC without
				   swap */
#define	RDOM_TEST_VM_ZERO_PARTIAL 19	/* slot, pindex: zero the first half of
				   the page with vm_page_grab_zero_partial() */

/* STATE: out[0] rdom_pages, [1] resident, [2] marked, [3] unmarked, [4] has a
   backing object, [5] owner id (0: none). */
struct rdom_test_vm {
	uint32_t	op;
	int32_t		fd;
	uint32_t	slot;
	uint32_t	slot2;
	uint64_t	pindex;
	uint64_t	count;
	uint64_t	flags;
	uint64_t	out[6];
	/* WALK: owned objects, objects whose tally is wrong, resident unmarked
	   pages in owned objects, marked pages; then up to
	   RDOM_TEST_VM_WALK_DOMAINS {domain id, pages tallied} pairs. */
	uint64_t	walk[4];
	uint64_t	dom[RDOM_TEST_VM_WALK_DOMAINS][2];
	uint64_t	ndom;
};

#define	RDOM_TEST_VM		_IOWR('R', 232, struct rdom_test_vm)

#endif /* !_SYS_RDOM_FAULTINJ_H_ */
