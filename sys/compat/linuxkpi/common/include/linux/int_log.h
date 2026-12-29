/*-
* SPDX-License-Identifier: BSD-2-Clause
*
* Copyright (c) 2026 Lutz Bichler <lutz.bichler@gmail.com>
*
*/

#ifndef _LINUXKPI_LINUX_INT_LOG_H_
#define _LINUXKPI_LINUX_INT_LOG_H_

#include <sys/types.h>
#include <sys/systm.h>

#include <linux/kernel.h>
#include <linux/math.h>

static u32
intlog2(u32 value)
{
	unsigned int i;
	u32 result, b;
	u64 x;

	if (value == 0)
		return (0);

	i = 31 - __builtin_clz(value);
	x = (u64)value << (31 - i);
	result = i << 24;

	for (b = 1U << 23; b != 0; b >>= 1) {
		x = (x * x) >> 31;
		if (x >= (2ULL << 31)) {
			x >>= 1;
			result |= b;
		}
	}

	return (result);
}

/*
 * log10(v) in units of 2^-24, and 0 for v == 0.
 *
 * log10(v) is log2(v) / log2(10).  intlog2() gives log2(v) in the same
 * units, and log2(10) is 3.321928095 to ten figures, so the quotient is
 * taken in integers with both scaled by 10^9; the product fits 64 bits
 * (below 2^29 * 2^30).
 *
 * Precision: the result is never above the true value and less than two
 * units (2 * 2^-24) below it.  The divisor is exact to 4 parts in 10^11,
 * which is under a hundredth of a unit at the largest result; the rest is
 * intlog2() truncating in each of its 24 squarings (about a quarter of a
 * unit in all) and the two roundings down.  An exact power of ten
 * therefore reads one unit low: intlog10(10) is (1 << 24) - 1.
 */
static inline unsigned int
intlog10(uint32_t v)
{
	return ((unsigned int)((uint64_t)intlog2(v) * 1000000000 /
	    3321928095));
}

#endif /* _LINUXKPI_LINUX_INT_LOG_H_ */
