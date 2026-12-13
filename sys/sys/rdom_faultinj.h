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
#define	RDOM_MUT_ANY			0x7ff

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

/*
 * flags, for the OWN_ operations: do the call with a sleepable rw lock held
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

#endif /* !_SYS_RDOM_FAULTINJ_H_ */
