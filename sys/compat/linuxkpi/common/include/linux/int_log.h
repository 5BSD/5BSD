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

static inline unsigned int
intlog10(uint32_t v)
{
	return ((uint32_t)((intlog2(v) * 646456993ULL) >> 31));
}

#endif /* _LINUXKPI_LINUX_INT_LOG_H_ */
