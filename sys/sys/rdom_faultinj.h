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
#define	RDOM_MUT_ANY			0x3f

#define	RDOM_TEST_MEM_RESERVE	1	/* fd, slot, bytes; out: seen */
#define	RDOM_TEST_MEM_COMMIT	2	/* slot */
#define	RDOM_TEST_MEM_CANCEL	3	/* slot */
#define	RDOM_TEST_MEM_RELEASE	4	/* slot */
#define	RDOM_TEST_MEM_SET_LIMIT	5	/* fd, bytes */
#define	RDOM_TEST_MEM_STATE	6	/* slot; out: bytes, state */
#define	RDOM_TEST_MEM_DRAIN	7	/* cancel or release every held slot */
#define	RDOM_TEST_MEM_REPAIR	8	/* fd: zero its counters (after a mutation) */

struct rdom_test_mem {
	uint32_t	op;
	int32_t		fd;
	uint32_t	slot;
	uint32_t	state;		/* out: token state (STATE) */
	uint64_t	bytes;		/* in (RESERVE, SET_LIMIT), out (STATE) */
	uint64_t	after;		/* out (RESERVE): charged after */
	uint64_t	limit;		/* out (RESERVE): limit validated against */
	uint64_t	reserved[2];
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
#define	RDOM_CMUT_PARK_CHECK_FIRST	0x200	/* the park looks, then publishes */
#define	RDOM_CMUT_HALF_CHARGE		0x400	/* a run is charged half */
#define	RDOM_CMUT_NO_ROLLBACK		0x800	/* a refused draw keeps the inner levels */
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
