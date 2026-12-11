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

#endif /* !_SYS_RDOM_FAULTINJ_H_ */
