/*
 * Copyright (c) 2026 Lutz Bichler
 * Copyright (c) 2026 Kory Heard
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <sys/param.h>
#include <sys/systm.h>

#include <linux/string_helpers.h>

/* An unsigned 128-bit number, enough for any size times any block size. */
struct lkpi_u128 {
	uint64_t	hi;
	uint64_t	lo;
};

static struct lkpi_u128
lkpi_u128_mul(uint64_t a, uint64_t b)
{
	const uint64_t al = (uint32_t)a, ah = a >> 32;
	const uint64_t bl = (uint32_t)b, bh = b >> 32;
	struct lkpi_u128 p;
	uint64_t mid;

	/* The middle column cannot overflow: three terms below 2^32 each. */
	mid = ((al * bl) >> 32) + (uint32_t)(ah * bl) + (uint32_t)(al * bh);
	p.lo = (mid << 32) | (uint32_t)(al * bl);
	p.hi = ah * bh + ((ah * bl) >> 32) + ((al * bh) >> 32) + (mid >> 32);
	return (p);
}

/* Divide in place by a divisor below 2^32 and return the remainder. */
static uint32_t
lkpi_u128_div(struct lkpi_u128 *n, uint32_t d)
{
	uint64_t q, r, t;

	r = n->hi % d;
	n->hi /= d;
	t = (r << 32) | (n->lo >> 32);
	q = t / d;
	r = t % d;
	t = (r << 32) | (uint32_t)n->lo;
	n->lo = (q << 32) | (t / d);
	return (t % d);
}

/*
 * Format the byte count "size" * "blk_size" into "buf" with three
 * significant figures and a unit: powers of 1000 (kB, MB, ...) for
 * STRING_UNITS_10, powers of 1024 (KiB, MiB, ...) for STRING_UNITS_2.
 * A count below the first multiple is in bytes and follows the same
 * rule ("1.00 B", "16.0 B", "512 B"), except that zero is "0 B".  The
 * value is rounded to nearest, halves upwards, and a figure that rounds
 * up to a whole next unit is printed in that unit ("1.00 MB", never
 * "1000 kB").  In binary units 1000 to 1023 keep all four digits.
 * Examples: "512 B", "1.00 KiB", "1.50 kB", "16.0 GiB", "931 GiB".
 *
 * The fraction comes from the remainder of the last division only, so a
 * value within one part in "step" below a rounding boundary may round
 * down.
 *
 * Returns what snprintf() returns: the length of the full text, which
 * is cut to fit "len".  A negative "len" is refused: nothing is written
 * and the result is 0.
 */
int
linux_string_get_size(uint64_t size, uint64_t blk_size,
    enum string_size_units units, char *buf, int len)
{
	static const char * const names_10[] =
	    { "B", "kB", "MB", "GB", "TB", "PB", "EB", "ZB", "YB" };
	static const char * const names_2[] =
	    { "B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB", "ZiB", "YiB" };
	const char * const *names;
	struct lkpi_u128 val;
	uint64_t frac, pow10, tmp, whole;
	uint32_t rem, step;
	u_int decimals, digits, unit;

	CTASSERT(nitems(names_10) == nitems(names_2));

	if (len < 0)
		return (0);

	if (units == STRING_UNITS_10) {
		names = names_10;
		step = 1000;
	} else {
		names = names_2;
		step = 1024;
	}

	/* Reduce to a whole part below "step", in the largest unit we name. */
	val = lkpi_u128_mul(size, blk_size);
	rem = 0;
	for (unit = 0; unit < nitems(names_10) - 1 &&
	    (val.hi != 0 || val.lo >= step); unit++)
		rem = lkpi_u128_div(&val, step);
	/* At the largest unit the whole part fits: 2^128 / 10^24 < 2^49. */
	whole = val.lo;

	if (whole == 0 && unit == 0)
		return (snprintf(buf, len, "0 B"));

	for (;;) {
		for (digits = 1, tmp = whole; tmp >= 10; tmp /= 10)
			digits++;
		decimals = digits < 3 ? 3 - digits : 0;
		for (pow10 = 1, tmp = 0; tmp < decimals; tmp++)
			pow10 *= 10;
		frac = ((uint64_t)rem * pow10 + step / 2) / step;
		if (frac < pow10)
			break;
		/* The fraction rounded up to one: carry, then format again. */
		whole++;
		rem = 0;
		if (whole == step && unit < nitems(names_10) - 1) {
			whole = 1;
			unit++;
		}
	}

	if (decimals == 0)
		return (snprintf(buf, len, "%ju %s", (uintmax_t)whole,
		    names[unit]));
	return (snprintf(buf, len, "%ju.%0*ju %s", (uintmax_t)whole,
	    (int)decimals, (uintmax_t)frac, names[unit]));
}
