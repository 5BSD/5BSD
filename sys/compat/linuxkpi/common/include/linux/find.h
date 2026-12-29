/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2024 Lutz Bichler <lutz.bichler@gmail.com>
 * Copyright (c) 2026 Kory Heard
 */

#ifndef _LINUXKPI_FIND_H
#define _LINUXKPI_FIND_H

#include <linux/bitops.h>

/*
 * Runs of equal bits.  A run is a maximal sequence of set (or of clear)
 * bits below "size", reported as the half-open range [start, end).
 *
 * lkpi_bitrun_start() gives the first bit at or after "from" that has the
 * wanted value, or "size" when there is none; lkpi_bitrun_end() gives the
 * end of the run that begins at "start".
 */
static inline unsigned long
lkpi_bitrun_start(const unsigned long *addr, unsigned long size,
    unsigned long from, bool set)
{
	if (from >= size)
		return (size);
	return (set ? find_next_bit(addr, size, from) :
	    find_next_zero_bit(addr, size, from));
}

static inline unsigned long
lkpi_bitrun_end(const unsigned long *addr, unsigned long size,
    unsigned long start, bool set)
{
	return (lkpi_bitrun_start(addr, size, start, !set));
}

/*
 * Visit every run in ascending order.  The loop keeps its position in
 * "end": a run cannot begin at the bit that ended the one before, so the
 * search for the next run starts there.  After the loop "start" is "size".
 */
#define	lkpi_for_each_bitrange(start, end, addr, size, set)		\
	for ((end) = 0;							\
	    ((start) = lkpi_bitrun_start((addr), (size), (end), (set))) < \
	    (size) &&							\
	    ((end) = lkpi_bitrun_end((addr), (size), (start), (set)), true); \
	    )

#define	for_each_set_bitrange(start, end, addr, size)			\
	lkpi_for_each_bitrange(start, end, addr, size, true)
#define	for_each_clear_bitrange(start, end, addr, size)			\
	lkpi_for_each_bitrange(start, end, addr, size, false)

/*
 * Every bit below "size" that is set in either map.  Shaped after
 * for_each_set_bit() in <linux/bitops.h>.
 */
#define	for_each_or_bit(bit, left, right, size)				\
	for ((bit) = find_next_or_bit((left), (right), (size), 0);	\
	    (bit) < (size);						\
	    (bit) = find_next_or_bit((left), (right), (size), (bit) + 1))

#endif /* _LINUXKPI_FIND_H */
