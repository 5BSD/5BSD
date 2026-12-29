/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Lutz Bichler <lutz.bichler@gmail.com>
 */

#ifndef _LINUXKPI_FIND_H
#define _LINUXKPI_FIND_H

#include <linux/bitops.h>

/*
 * Visit every maximal run of clear (or set) bits below "size" as the
 * half-open range [start, end).  The bit at "end" is known not to belong
 * to a run, so the search for the next run resumes after it.
 */
#define	for_each_clear_bitrange(start, end, addr, size)			\
	for ((start) = 0;						\
	    (start) = find_next_zero_bit((addr), (size), (start)),	\
	    (end) = find_next_bit((addr), (size), (start) + 1),		\
	    (start) < (size);						\
	    (start) = (end) + 1)

#define	for_each_set_bitrange(start, end, addr, size)			\
	for ((start) = 0;						\
	    (start) = find_next_bit((addr), (size), (start)),		\
	    (end) = find_next_zero_bit((addr), (size), (start) + 1),	\
	    (start) < (size);						\
	    (start) = (end) + 1)

#define	for_each_or_bit(bit, left, right, size)				\
	for ((bit) = 0;							\
	    (bit) = find_next_or_bit((left), (right), (size), (bit)),	\
	    (bit) < (size);						\
	    (bit)++)

#endif /* _LINUXKPI_FIND_H */
