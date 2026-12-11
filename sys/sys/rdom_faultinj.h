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

#define	RDOM_TEST_MEM_RESERVE	1	/* fd, slot, bytes; out: seen */
#define	RDOM_TEST_MEM_COMMIT	2	/* slot */
#define	RDOM_TEST_MEM_CANCEL	3	/* slot */
#define	RDOM_TEST_MEM_RELEASE	4	/* slot */
#define	RDOM_TEST_MEM_SET_LIMIT	5	/* fd, bytes */
#define	RDOM_TEST_MEM_STATE	6	/* slot; out: bytes, state */
#define	RDOM_TEST_MEM_DRAIN	7	/* cancel or release every held slot */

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
