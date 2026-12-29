/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

/*
 * Header and data-structure cases of the lkpi_xe_test module.  Run in an
 * isolated guest; nothing here needs a device.
 *
 * lkpi_xe_test_headers() is the one entry point (lkpi_xe_test.h).  It
 * runs every case, so that one run reports each failing one, and returns
 * 0 or EINVAL.  The cases keep no state: nothing is left behind.
 *
 * Build with -DLKPI_XE_TEST_RED to compile this file against the headers
 * of 64b07efbc3e (before review round 1): that leaves out the checks that
 * cannot compile there (interfaces added or retyped by the fixes), so
 * that the remaining ones can be shown to fail at run time.
 */

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/kernel.h>

#include <linux/bitmap.h>
#include <linux/cleanup.h>
#include <linux/cper.h>
#include <linux/find.h>
#include <linux/hashtable.h>
#include <linux/hrtimer.h>
#include <linux/i2c.h>
#include <linux/int_log.h>
#include <linux/kfifo.h>
#include <linux/list.h>
#include <linux/mutex.h>
#include <linux/rcupdate.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string_helpers.h>
#include <linux/uuid.h>

#include "lkpi_xe_test.h"

/*
 * kfifo.  Red on 64b07efbc3e: DECLARE_KFIFO*() declared a union, so
 * total, count, first, last and head shared storage; the first check
 * fails (and without it, every put would fail and kfifo_free() would
 * free the fifo size).
 */
static int
th_kfifo(void)
{
	DECLARE_KFIFO_PTR(pf, uint32_t);
	DECLARE_KFIFO(sf, uint8_t, 8);
	uint8_t in[8] = { 1, 2, 3, 4, 5, 6, 7, 8 }, out[8];
	uint32_t v;
	int error = 0, i;
	bool allocated = false;

	memset(&pf, 0, sizeof(pf));
	LKPI_CHECK((void *)&pf.total != (void *)&pf.count &&
	    (void *)&pf.count != (void *)&pf.head &&
	    (void *)&pf.first != (void *)&pf.last);

	/* The ath10k pattern: allocate, fill, overrun, drain, free. */
	LKPI_CHECK(kfifo_alloc(&pf, 4, GFP_KERNEL) == 0);
	allocated = true;
	LKPI_CHECK(pf.head != NULL && pf.total == 4);
	LKPI_CHECK(kfifo_is_empty(&pf) && !kfifo_is_full(&pf));
	for (i = 0; i < 4; i++)
		LKPI_CHECK(kfifo_put(&pf, 100 + i));
	LKPI_CHECK(kfifo_is_full(&pf) && kfifo_len(&pf) == 4);
	LKPI_CHECK(!kfifo_put(&pf, 999));
	for (i = 0; i < 4; i++)
		LKPI_CHECK(kfifo_get(&pf, &v) && v == 100 + i);
	LKPI_CHECK(!kfifo_get(&pf, &v) && kfifo_is_empty(&pf));
	/* Fill and drain again, so that both indices wrap. */
	LKPI_CHECK(kfifo_put(&pf, 7) && kfifo_put(&pf, 8) && kfifo_put(&pf, 9));
	LKPI_CHECK(kfifo_get(&pf, &v) && v == 7);
	LKPI_CHECK(kfifo_put(&pf, 10) && kfifo_put(&pf, 11) &&
	    !kfifo_put(&pf, 12));
	for (i = 8; i < 12; i++)
		LKPI_CHECK(kfifo_get(&pf, &v) && v == i);
	kfifo_free(&pf);
	allocated = false;
	LKPI_CHECK(pf.head == NULL && pf.total == 0);

	/* The static form, and the bulk calls. */
	INIT_KFIFO(sf);
	LKPI_CHECK(sf.total == 8 && kfifo_is_empty(&sf));
#ifndef LKPI_XE_TEST_RED
	LKPI_CHECK(kfifo_in(&sf, in, 6) == 6 && kfifo_len(&sf) == 6);
	memset(out, 0, sizeof(out));
	LKPI_CHECK(kfifo_out_peek(&sf, out, 8) == 6 && kfifo_len(&sf) == 6);
	LKPI_CHECK(memcmp(out, in, 6) == 0);
	LKPI_CHECK(kfifo_out(&sf, out, 4) == 4 && kfifo_len(&sf) == 2);
	/* Six more do not fit beside the two left: all eight slots fill. */
	LKPI_CHECK(kfifo_in(&sf, in, 8) == 6 && kfifo_is_full(&sf));
	memset(out, 0, sizeof(out));
	LKPI_CHECK(kfifo_out(&sf, out, 8) == 8 && kfifo_is_empty(&sf));
	LKPI_CHECK(out[0] == 5 && out[1] == 6 && memcmp(&out[2], in, 6) == 0);
	LKPI_CHECK(kfifo_out(&sf, out, 1) == 0);
#else
	(void)in;
	(void)out;
#endif
out:
	if (allocated)
		kfifo_free(&pf);
	return (error);
}

#ifndef LKPI_XE_TEST_RED
/*
 * The bulk calls count elements: bytes for the generic struct kfifo,
 * whatever the buffer points to, and whole elements for a typed fifo.
 * Every kfifo macro is expanded here or in th_kfifo(), the spin-locked
 * ones included.
 *
 * Red on ceae55a0961: the bulk calls copied "_n" objects of the buffer's
 * type one by one, so kfifo_in(&bf, &rec[0], 4) with a uint32_t buffer
 * stored the low bytes of four words, and the matching kfifo_out() wrote
 * four words where four bytes were asked for.  The buffers below are
 * arrays with guard words so that the old code stays inside them and
 * fails at a check.  A void or structure buffer did not compile there at
 * all, so those lines are left out of a build against it.
 */
struct th_rec {
	uint32_t	a;
	uint16_t	b;
	uint16_t	c;
};

static int
th_kfifo_bytes(void)
{
	static const uint32_t guard = 0xa5a5a5a5;
	struct kfifo bf;
	DECLARE_KFIFO(tf, struct th_rec, 4);
	struct th_rec recs[5], got[5];
	uint32_t word[4] = { 0x11223344, guard, guard, guard };
	uint32_t back[4] = { 0, guard, guard, guard };
	uint8_t bytes[16];
	spinlock_t lock;
	int error = 0, i;
	bool allocated = false;
#ifndef LKPI_XE_TEST_RED2
	const void *cvp;
	void *vp;
#endif

	spin_lock_init(&lock);
	memset(&bf, 0, sizeof(bf));
	LKPI_CHECK(kfifo_alloc(&bf, 16, GFP_KERNEL) == 0);
	allocated = true;
	LKPI_CHECK(kfifo_is_empty(&bf) && !kfifo_is_full(&bf));

	/* One uint32_t is four elements of a byte fifo. */
	LKPI_CHECK(kfifo_in(&bf, &word[0], sizeof(word[0])) == 4);
	LKPI_CHECK(kfifo_len(&bf) == 4);
	LKPI_CHECK(kfifo_out_peek(&bf, &back[0], sizeof(back[0])) == 4);
	LKPI_CHECK(back[0] == word[0] && back[1] == guard &&
	    back[2] == guard && back[3] == guard);
	back[0] = 0;
	LKPI_CHECK(kfifo_out(&bf, &back[0], sizeof(back[0])) == 4);
	LKPI_CHECK(back[0] == word[0] && back[1] == guard &&
	    back[2] == guard && back[3] == guard && kfifo_is_empty(&bf));

	/* A record that wraps: 10 bytes in and out, then 8 across the end. */
	for (i = 0; i < 16; i++)
		bytes[i] = 0x80 + i;
	LKPI_CHECK(kfifo_in(&bf, bytes, 10) == 10);
	LKPI_CHECK(kfifo_out(&bf, bytes, 10) == 10 && bytes[9] == 0x89);
	LKPI_CHECK(bf.first == 14 && bf.last == 14);
#ifndef LKPI_XE_TEST_RED2
	/* A structure as the buffer did not compile on ceae55a0961. */
	recs[0] = (struct th_rec){ 0xdeadbeef, 0x1234, 0x5678 };
	LKPI_CHECK(kfifo_in_spinlocked(&bf, &recs[0], sizeof(recs[0]),
	    &lock) == sizeof(recs[0]));
	memset(got, 0, sizeof(got));
	LKPI_CHECK(kfifo_out_spinlocked(&bf, &got[0], sizeof(got[0]),
	    &lock) == sizeof(got[0]));
	LKPI_CHECK(memcmp(&got[0], &recs[0], sizeof(recs[0])) == 0 &&
	    got[1].a == 0);
#endif
	/* More than fits, and more than is there. */
	LKPI_CHECK(kfifo_in(&bf, bytes, 16) == 16 && kfifo_is_full(&bf));
	LKPI_CHECK(kfifo_in(&bf, bytes, 1) == 0);
	LKPI_CHECK(kfifo_out(&bf, bytes, 10) == 10);
	LKPI_CHECK(kfifo_out(&bf, bytes, 10) == 6 && kfifo_is_empty(&bf));
#ifndef LKPI_XE_TEST_RED2
	/* The buffer of a byte fifo may be void. */
	cvp = &word[0];
	vp = &back[0];
	back[0] = 0;
	LKPI_CHECK(kfifo_in(&bf, cvp, 4) == 4 && kfifo_out(&bf, vp, 4) == 4);
	LKPI_CHECK(back[0] == word[0] && back[1] == guard);
#endif

	/* A typed fifo counts records. */
	INIT_KFIFO(tf);
	for (i = 0; i < 5; i++)
		recs[i] = (struct th_rec){ 1000 + i, 10 + i, 20 + i };
	LKPI_CHECK(kfifo_in(&tf, recs, 3) == 3 && kfifo_len(&tf) == 3);
	LKPI_CHECK(kfifo_put(&tf, recs[3]) && kfifo_is_full(&tf));
	LKPI_CHECK(kfifo_get(&tf, &got[0]) && got[0].a == 1000);
	LKPI_CHECK(kfifo_in_spinlocked(&tf, &recs[3], 2, &lock) == 1);
	memset(got, 0, sizeof(got));
	LKPI_CHECK(kfifo_out_peek(&tf, got, 5) == 4);
	LKPI_CHECK(kfifo_out_spinlocked(&tf, got, 5, &lock) == 4);
	LKPI_CHECK(got[0].a == 1001 && got[1].a == 1002 && got[2].a == 1003 &&
	    got[3].a == 1003 && got[3].c == 23 && got[4].a == 0);
	LKPI_CHECK(kfifo_is_empty(&tf));
out:
	if (allocated)
		kfifo_free(&bf);
	spin_lock_destroy(&lock);
	return (error);
}
#endif /* !LKPI_XE_TEST_RED */

/*
 * bitmap_read()/bitmap_write().  Not red on 64b07efbc3e (the code there
 * was correct; it was replaced for its origin).  These pin the rewrite.
 */
static int
th_bitmap_rw(void)
{
	unsigned long map[3];
	int error = 0;

	/* A field across the word boundary, neighbours all ones. */
	memset(map, 0xff, sizeof(map));
	bitmap_write(map, 0xa5c3, BITS_PER_LONG - 8, 16);
	LKPI_CHECK(map[0] == ((0xc3UL << (BITS_PER_LONG - 8)) |
	    (~0UL >> 8)));
	LKPI_CHECK(map[1] == ((~0UL << 8) | 0xa5UL));
	LKPI_CHECK(map[2] == ~0UL);
	LKPI_CHECK(bitmap_read(map, BITS_PER_LONG - 8, 16) == 0xa5c3);

	/* The same, neighbours all zeroes, widest straddling field. */
	memset(map, 0, sizeof(map));
	bitmap_write(map, ~0UL, 1, BITS_PER_LONG);
	LKPI_CHECK(map[0] == ~1UL && map[1] == 1UL && map[2] == 0);
	LKPI_CHECK(bitmap_read(map, 1, BITS_PER_LONG) == ~0UL);
	LKPI_CHECK(bitmap_read(map, 0, BITS_PER_LONG) == ~1UL);

	/* A whole final word. */
	memset(map, 0, sizeof(map));
	map[0] = 0x1111;
	map[2] = 0x3333;
	bitmap_write(map, 0x0123456789abcdefUL, BITS_PER_LONG, BITS_PER_LONG);
	LKPI_CHECK(map[0] == 0x1111 && map[1] == 0x0123456789abcdefUL &&
	    map[2] == 0x3333);
	LKPI_CHECK(bitmap_read(map, BITS_PER_LONG, BITS_PER_LONG) ==
	    0x0123456789abcdefUL);
	/* A field that ends exactly at the end of a word. */
	LKPI_CHECK(bitmap_read(map, 2 * BITS_PER_LONG - 8, 8) == 0x01);
	bitmap_write(map, 0xfe, 2 * BITS_PER_LONG - 8, 8);
	LKPI_CHECK(map[1] == 0xfe23456789abcdefUL && map[2] == 0x3333);

	/* The value is cut to the field. */
	memset(map, 0, sizeof(map));
	bitmap_write(map, ~0UL, 4, 4);
	LKPI_CHECK(map[0] == 0xf0 && map[1] == 0);
	LKPI_CHECK(bitmap_read(map, 4, 4) == 0xf && bitmap_read(map, 3, 6) == 0x1e);

	/* Widths of zero and of more than a word: nothing read or written. */
	memset(map, 0x5a, sizeof(map));
	bitmap_write(map, 0, 3, 0);
	bitmap_write(map, 0, 3, BITS_PER_LONG + 1);
	LKPI_CHECK(map[0] == 0x5a5a5a5a5a5a5a5aUL && map[1] == map[0]);
	LKPI_CHECK(bitmap_read(map, 3, 0) == 0);
	LKPI_CHECK(bitmap_read(map, 3, BITS_PER_LONG + 1) == 0);
out:
	return (error);
}

struct th_item {
	struct list_head	link;
	int			id;
};

/* True when "head" holds exactly the items ids[0..n) with sound links. */
static bool
th_list_is(struct list_head *head, const int *ids, int n)
{
	struct th_item *it;
	struct list_head *prev;
	int i;

	i = 0;
	prev = head;
	list_for_each_entry(it, head, link) {
		if (i >= n || it->id != ids[i] || it->link.prev != prev)
			return (false);
		prev = &it->link;
		i++;
	}
	return (i == n && head->prev == prev);
}

/*
 * list_cut_before().  Not red on 64b07efbc3e (replaced for its origin);
 * pins the rewrite.
 */
static int
th_list_cut_before(void)
{
	static const int all[] = { 0, 1, 2, 3 };
	struct th_item item[4];
	struct list_head head, cut;
	int error = 0, i;

	INIT_LIST_HEAD(&head);
	for (i = 0; i < 4; i++) {
		item[i].id = i;
		list_add_tail(&item[i].link, &head);
	}

	/* In the middle: 0 and 1 move, 2 and 3 stay.  "cut" starts as junk. */
	memset(&cut, 0xa5, sizeof(cut));
	list_cut_before(&cut, &head, &item[2].link);
	LKPI_CHECK(th_list_is(&cut, &all[0], 2));
	LKPI_CHECK(th_list_is(&head, &all[2], 2));

	/* Before the first entry: nothing moves. */
	memset(&cut, 0xa5, sizeof(cut));
	list_cut_before(&cut, &head, &item[2].link);
	LKPI_CHECK(list_empty(&cut));
	LKPI_CHECK(th_list_is(&head, &all[2], 2));

	/* Before the head itself: everything moves. */
	list_cut_before(&cut, &head, &head);
	LKPI_CHECK(th_list_is(&cut, &all[2], 2));
	LKPI_CHECK(list_empty(&head));

	/* An empty list. */
	memset(&cut, 0xa5, sizeof(cut));
	list_cut_before(&cut, &head, &head);
	LKPI_CHECK(list_empty(&cut) && list_empty(&head));

	/* Before the last entry of a longer list. */
	for (i = 0; i < 4; i++)
		list_add_tail(&item[i].link, &head);
	list_cut_before(&cut, &head, &item[3].link);
	LKPI_CHECK(th_list_is(&cut, &all[0], 3));
	LKPI_CHECK(th_list_is(&head, &all[3], 1));
out:
	return (error);
}

/*
 * for_each_set_bitrange().  Red on 64b07efbc3e: the end of a run was
 * looked for with find_next_bit(), so 0b111 gave [0,1) and then [2,..).
 */
static int
th_bitrange(void)
{
	static const unsigned long want_set[][2] =
	    { { 0, 3 }, { 5, 8 }, { 63, 70 } };
	static const unsigned long want_clear[][2] =
	    { { 3, 5 }, { 8, 63 } };
	unsigned long map[2], start, end;
	u_int n;
	int error = 0;

	/* Bits 0-2, 5-7 and 63-69 of 70; the last run crosses the words. */
	map[0] = 0x07UL | 0xe0UL | (1UL << 63);
	map[1] = 0x3fUL;

	n = 0;
	for_each_set_bitrange(start, end, map, 70) {
		LKPI_CHECK(n < nitems(want_set));
		LKPI_CHECK(start == want_set[n][0] && end == want_set[n][1]);
		n++;
	}
	LKPI_CHECK(n == nitems(want_set));

	n = 0;
	for_each_clear_bitrange(start, end, map, 70) {
		LKPI_CHECK(n < nitems(want_clear));
		LKPI_CHECK(start == want_clear[n][0] && end == want_clear[n][1]);
		n++;
	}
	LKPI_CHECK(n == nitems(want_clear));

	/* No set bit at all, and every bit set. */
	map[0] = map[1] = 0;
	n = 0;
	for_each_set_bitrange(start, end, map, 70)
		n++;
	LKPI_CHECK(n == 0);
	map[0] = map[1] = ~0UL;
	n = 0;
	for_each_set_bitrange(start, end, map, 70) {
		LKPI_CHECK(start == 0 && end == 70);
		n++;
	}
	LKPI_CHECK(n == 1);
out:
	return (error);
}

/*
 * find_next_or_bit().  Red on 64b07efbc3e: with a size that is a
 * multiple of the word size it read the word after both maps (the first
 * check then answers 69), and it did not cut the last word at "size"
 * (the second answers 40).
 */
static int
th_find_or(void)
{
	unsigned long left[2], right[2], bit;
	u_int n;
	int error = 0;

	/* Nothing below 64; the word after the maps must not be looked at. */
	left[0] = right[0] = 0;
	left[1] = 1UL << 5;
	right[1] = 0;
	LKPI_CHECK(find_next_or_bit(left, right, BITS_PER_LONG, 0) ==
	    BITS_PER_LONG);
	LKPI_CHECK(find_next_or_bit(left, right, BITS_PER_LONG, 17) ==
	    BITS_PER_LONG);

	/* A bit beyond "size" in the last word is not a hit. */
	left[0] = 1UL << 40;
	LKPI_CHECK(find_next_or_bit(left, right, 33, 0) == 33);
	LKPI_CHECK(find_next_or_bit(left, right, 41, 0) == 40);

	/* Ordinary hits from either map, in the first and in a later word. */
	left[0] = 1UL << 9;
	right[0] = 1UL << 3;
	left[1] = 0;
	right[1] = 1UL << 2;
	LKPI_CHECK(find_next_or_bit(left, right, 128, 0) == 3);
	LKPI_CHECK(find_next_or_bit(left, right, 128, 4) == 9);
	LKPI_CHECK(find_next_or_bit(left, right, 128, 10) == 66);
	LKPI_CHECK(find_next_or_bit(left, right, 128, 67) == 128);
	LKPI_CHECK(find_next_or_bit(left, right, 128, 128) == 128);

	n = 0;
	for_each_or_bit(bit, left, right, 128) {
		LKPI_CHECK(bit == 3 || bit == 9 || bit == 66);
		n++;
	}
	LKPI_CHECK(n == 3);
out:
	return (error);
}

/*
 * string_get_size().  Red on 64b07efbc3e: there was no space before the
 * unit, the digits were not terminated, and a product below one unit
 * (the first row) formatted an uninitialised remainder.
 */
static int
th_string_get_size(void)
{
	static const struct {
		uint64_t	size;
		uint64_t	blk;
		enum string_size_units units;
		const char	*want;
	} rows[] = {
		{ 1, 512, STRING_UNITS_2, "512 B" },
		/*
		 * Below 100 bytes: three figures as everywhere else.  Red on
		 * ceae55a0961, which printed "1 B", "16 B", "99 B".
		 */
		{ 1, 1, STRING_UNITS_2, "1.00 B" },
		{ 1, 1, STRING_UNITS_10, "1.00 B" },
		{ 16, 1, STRING_UNITS_10, "16.0 B" },
		{ 99, 1, STRING_UNITS_2, "99.0 B" },
		{ 100, 1, STRING_UNITS_2, "100 B" },
		{ 0, 512, STRING_UNITS_2, "0 B" },
		{ 7, 0, STRING_UNITS_10, "0 B" },
		{ 1023, 1, STRING_UNITS_2, "1023 B" },
		{ 999, 1, STRING_UNITS_10, "999 B" },
		{ 2, 512, STRING_UNITS_2, "1.00 KiB" },
		{ 1000, 1, STRING_UNITS_10, "1.00 kB" },
		{ 1500, 1, STRING_UNITS_10, "1.50 kB" },
		{ 1536, 1, STRING_UNITS_2, "1.50 KiB" },
		{ 12345, 1, STRING_UNITS_10, "12.3 kB" },
		{ 123456, 1, STRING_UNITS_10, "123 kB" },
		/* Rounding half upwards, and the carries it causes. */
		{ 1005, 1, STRING_UNITS_10, "1.01 kB" },
		{ 1004, 1, STRING_UNITS_10, "1.00 kB" },
		{ 9995, 1, STRING_UNITS_10, "10.0 kB" },
		{ 99950, 1, STRING_UNITS_10, "100 kB" },
		{ 999499, 1, STRING_UNITS_10, "999 kB" },
		{ 999500, 1, STRING_UNITS_10, "1.00 MB" },
		{ 1023 * 1024, 1, STRING_UNITS_2, "1023 KiB" },
		{ 1024 * 1024 - 1, 1, STRING_UNITS_2, "1.00 MiB" },
		/* A block size, and a product that needs more than 64 bits. */
		{ 16 * 1024 * 1024, 1024, STRING_UNITS_2, "16.0 GiB" },
		{ 1953525168, 512, STRING_UNITS_2, "932 GiB" },
		{ 1953525168, 512, STRING_UNITS_10, "1.00 TB" },
		{ 1ULL << 40, 1ULL << 40, STRING_UNITS_2, "1.00 YiB" },
		{ 1ULL << 40, 3ULL << 30, STRING_UNITS_2, "3.00 ZiB" },
		{ 1ULL << 63, 1ULL << 27, STRING_UNITS_2, "1024 YiB" },
	};
	char buf[32];
	u_int i;
	int error = 0, len;

	for (i = 0; i < nitems(rows); i++) {
		memset(buf, 'x', sizeof(buf));
		len = string_get_size(rows[i].size, rows[i].blk,
		    rows[i].units, buf, sizeof(buf));
		if (len != (int)strlen(rows[i].want) ||
		    strnlen(buf, sizeof(buf)) == sizeof(buf) ||
		    strcmp(buf, rows[i].want) != 0) {
			buf[sizeof(buf) - 1] = '\0';
			printf("LKPI FAIL %s row %u: want \"%s\" got \"%s\" "
			    "(returned %d)\n", __func__, i, rows[i].want,
			    buf, len);
			error = EINVAL;
		}
	}
	if (error != 0)
		goto out;

	/* A short buffer gets a terminated prefix and the full length. */
	memset(buf, 'x', sizeof(buf));
	len = string_get_size(1536, 1, STRING_UNITS_2, buf, 5);
	LKPI_CHECK(len == 8 && strcmp(buf, "1.50") == 0 && buf[5] == 'x');
#ifndef LKPI_XE_TEST_RED
	/* A negative length is refused and nothing is written. */
	memset(buf, 'x', sizeof(buf));
	len = string_get_size(1536, 1, STRING_UNITS_2, buf, -1);
	LKPI_CHECK(len == 0 && buf[0] == 'x');
#endif
out:
	return (error);
}

/*
 * Conditional guards.  Red on 64b07efbc3e: scoped_guard() ran its body
 * although the try-lock failed, and ACQUIRE_ERR() answered 0 for it.
 */
struct th_lock {
	int	held;
	int	unlocks;
	bool	busy;		/* the try-lock fails */
	int	error;		/* th_lock_err() fails with this */
};

static void
th_lock(struct th_lock *l)
{
	l->held++;
}

static void
th_unlock(struct th_lock *l)
{
	l->held--;
	l->unlocks++;
}

static int
th_trylock(struct th_lock *l)
{
	if (l->busy)
		return (0);
	l->held++;
	return (1);
}

static int
th_lock_err(struct th_lock *l)
{
	if (l->error != 0)
		return (l->error);
	l->held++;
	return (0);
}

DEFINE_GUARD(th, struct th_lock *, th_lock(_T), th_unlock(_T))
DEFINE_GUARD_COND(th, _try, th_trylock(_T), _RET != 0)
DEFINE_GUARD_COND(th, _err, th_lock_err(_T), _RET == 0)
#ifndef LKPI_XE_TEST_RED
/* The three-argument form: non-zero means acquired. */
DEFINE_GUARD_COND(th, _try3, th_trylock(_T))
#endif

static int
th_acquire_err_try(struct th_lock *l)
{
	ACQUIRE(th_try, g)(l);
	return (ACQUIRE_ERR(th_try, &g));
}

static int
th_acquire_err_err(struct th_lock *l, int *heldp)
{
	ACQUIRE(th_err, g)(l);
	*heldp = l->held;
	return (ACQUIRE_ERR(th_err, &g));
}

#ifndef LKPI_XE_TEST_RED
static int
th_cond_return(struct th_lock *l, int *ranp)
{
	scoped_cond_guard(th_try3, return (-EBUSY), l) {
		(*ranp)++;
	}
	return (0);
}
#endif

static int
th_cond_guard(void)
{
	struct th_lock l = { 0 };
	int error = 0, held, ran;

	/* The unconditional class always runs its body. */
	ran = 0;
	scoped_guard(th, &l) {
		ran++;
		held = l.held;
	}
	LKPI_CHECK(ran == 1 && held == 1 && l.held == 0 && l.unlocks == 1);

	/* A try-lock that succeeds: body runs once, locked, then unlocks. */
	ran = held = 0;
	scoped_guard(th_try, &l) {
		ran++;
		held = l.held;
	}
	LKPI_CHECK(ran == 1 && held == 1 && l.held == 0 && l.unlocks == 2);
	LKPI_CHECK(th_acquire_err_try(&l) == 0 && l.held == 0 &&
	    l.unlocks == 3);

	/* A try-lock that fails: no body, no unlock, -EBUSY. */
	l.busy = true;
	ran = 0;
	scoped_guard(th_try, &l) {
		ran++;
	}
	LKPI_CHECK(ran == 0);
	LKPI_CHECK(l.held == 0 && l.unlocks == 3);
	LKPI_CHECK(th_acquire_err_try(&l) == -EBUSY);
	LKPI_CHECK(l.held == 0 && l.unlocks == 3);
	l.busy = false;

	/* A lock that fails with an errno: that errno, no unlock. */
	l.error = -EINTR;
	ran = 0;
	scoped_guard(th_err, &l) {
		ran++;
	}
	LKPI_CHECK(ran == 0);
	held = -1;
	LKPI_CHECK(th_acquire_err_err(&l, &held) == -EINTR && held == 0);
	LKPI_CHECK(l.held == 0 && l.unlocks == 3);
	l.error = 0;
	LKPI_CHECK(th_acquire_err_err(&l, &held) == 0 && held == 1);
	LKPI_CHECK(l.held == 0 && l.unlocks == 4);

#ifndef LKPI_XE_TEST_RED
	{
		struct mutex m;
		char *p __free(kfree) = NULL;
		char *q;
		int failed;

		/* scoped_cond_guard(): the fail statement or the body. */
		ran = 0;
		LKPI_CHECK(th_cond_return(&l, &ran) == 0 && ran == 1);
		LKPI_CHECK(l.held == 0 && l.unlocks == 5);
		l.busy = true;
		LKPI_CHECK(th_cond_return(&l, &ran) == -EBUSY && ran == 1);
		ran = failed = 0;
		scoped_cond_guard(th_try3, failed++, &l) {
			ran++;
		}
		LKPI_CHECK(ran == 0 && failed == 1);
		LKPI_CHECK(l.held == 0 && l.unlocks == 5);
		l.busy = false;

		/*
		 * Leaving the body early.  A break or continue in the body
		 * ends the guard and nothing else: the lock is released
		 * once and the enclosing loop goes on.
		 */
		ran = failed = 0;
		for (int pass = 0; pass < 3; pass++) {
			l.busy = pass == 1;
			scoped_cond_guard(th_try3, failed++, &l) {
				ran++;
				if (l.held != 1)
					ran += 100;
				if (pass == 0)
					break;
				continue;
			}
			if (l.held != 0)
				ran += 1000;
			ran += 10;
		}
		l.busy = false;
		LKPI_CHECK(ran == 32 && failed == 1);
		LKPI_CHECK(l.held == 0 && l.unlocks == 7);

		/* The real classes: a mutex this thread already holds. */
		mutex_init(&m);
		mutex_lock(&m);
		ran = 0;
		scoped_guard(mutex_try, &m) {
			ran++;
		}
		if (ran != 0 || !mutex_is_locked(&m)) {
			printf("LKPI FAIL %s: mutex_try ran %d\n", __func__,
			    ran);
			error = EINVAL;
		}
		mutex_unlock(&m);
		scoped_guard(mutex_try, &m) {
			ran += mutex_is_locked(&m) ? 1 : 100;
		}
		scoped_guard(mutex_intr, &m) {
			ran += mutex_is_locked(&m) ? 1 : 100;
		}
		if (ran != 2 || mutex_is_locked(&m)) {
			printf("LKPI FAIL %s: mutex guards ran %d\n",
			    __func__, ran);
			error = EINVAL;
		}
		mutex_destroy(&m);
		if (error != 0)
			goto out;

		/* no_free_ptr() hands the pointer on and disarms __free(). */
		p = kmalloc(16, GFP_KERNEL);
		LKPI_CHECK(p != NULL);
		q = no_free_ptr(p);
		LKPI_CHECK(p == NULL && q != NULL);
		kfree(q);
	}
#endif
out:
	return (error);
}

struct th_obj {
	int			key;
	struct hlist_node	node;
};

/*
 * Hash table.  hash_add_rcu() must publish with a store barrier, which
 * no run can show; the compile-time check below is what fails on
 * 64b07efbc3e (the buckets were plain hlist heads).  The run-time part
 * passes on both and pins the semantics, including the two that dev
 * got wrong: deleting a node that was never added, and deleting inside
 * hash_for_each_safe().
 */
static int
th_hashtable(void)
{
	DECLARE_HASHTABLE(ht, 3);
	struct th_obj obj[20], never, *o;
	struct hlist_node *tmp;
	unsigned long seen;
	int bkt, error = 0, i, n;

#ifndef LKPI_XE_TEST_RED
	_Static_assert(__builtin_types_compatible_p(__typeof(ht[0]),
	    struct lkpi_hash_head),
	    "hash buckets must be the CK_LIST heads hash_add_rcu() needs");
#endif
	LKPI_CHECK(HASH_SIZE(ht) == 8 && HASH_BITS(ht) == 3);
	hash_init(ht);
	LKPI_CHECK(hash_empty(ht));

	memset(obj, 0, sizeof(obj));
	memset(&never, 0, sizeof(never));
	LKPI_CHECK(!hash_hashed(&never.node));
	hash_del(&never.node);
	LKPI_CHECK(!hash_hashed(&never.node) && hash_empty(ht));

	/* More objects than buckets, so chains form. */
	for (i = 0; i < (int)nitems(obj); i++) {
		obj[i].key = i * 7 + 1;
		hash_add_rcu(ht, &obj[i].node, obj[i].key);
		LKPI_CHECK(hash_hashed(&obj[i].node));
	}
	LKPI_CHECK(!hash_empty(ht));

	/* Every key is found exactly once in its bucket. */
	for (i = 0; i < (int)nitems(obj); i++) {
		n = 0;
		hash_for_each_possible_rcu(ht, o, node, obj[i].key)
			if (o->key == obj[i].key)
				n += (o == &obj[i]) ? 1 : 100;
		LKPI_CHECK(n == 1);
	}
	seen = 0;
	hash_for_each(ht, bkt, o, node)
		seen ^= 1UL << (o - obj);
	LKPI_CHECK(seen == (1UL << nitems(obj)) - 1);

	/* Round trip: delete the even ones, the odd ones stay findable. */
	for (i = 0; i < (int)nitems(obj); i += 2) {
		hash_del(&obj[i].node);
		LKPI_CHECK(!hash_hashed(&obj[i].node));
	}
	for (i = 0; i < (int)nitems(obj); i++) {
		n = 0;
		hash_for_each_possible(ht, o, node, obj[i].key)
			if (o == &obj[i])
				n++;
		LKPI_CHECK(n == (i & 1));
	}
	/* Add one back, then empty the table from inside the safe walk. */
	hash_add(ht, &obj[0].node, obj[0].key);
	n = 0;
	hash_for_each_safe(ht, bkt, tmp, o, node) {
		hash_del(&o->node);
		n++;
	}
	LKPI_CHECK(n == (int)nitems(obj) / 2 + 1);
	LKPI_CHECK(hash_empty(ht));
out:
	return (error);
}

#ifndef LKPI_XE_TEST_RED
static struct completion th_timer_done;

static enum hrtimer_restart
th_timer_fired(struct hrtimer *timer __unused)
{
	complete(&th_timer_done);
	return (HRTIMER_NORESTART);
}

/*
 * intlog10(): log10 in units of 2^-24, never above the true value and
 * less than two units below it (linux/int_log.h says why).  The "want"
 * column is floor(log10(v) * 2^24), computed outside the kernel.  The
 * function was rewritten for its origin; both sides pass.
 */
static int
th_intlog10(void)
{
	static const struct {
		uint32_t	v;
		uint32_t	want;
	} rows[] = {
		{ 1, 0 }, { 2, 5050445 }, { 3, 8004766 }, { 7, 14178392 },
		{ 10, 16777216 }, { 99, 33481202 }, { 100, 33554432 },
		{ 1000, 50331648 }, { 1024, 50504452 }, { 65535, 80807012 },
		{ 65536, 80807124 }, { 1000000, 100663296 },
		{ 123456789, 135753094 }, { 1000000000, 150994944 },
		{ 0x7fffffff, 156563803 }, { 0xffffffff, 161614248 },
	};
	uint32_t got, prev;
	u_int i;
	int error = 0;

	LKPI_CHECK(intlog10(0) == 0);
	prev = 0;
	for (i = 0; i < nitems(rows); i++) {
		got = intlog10(rows[i].v);
		if (got > rows[i].want || rows[i].want - got > 2 ||
		    got < prev) {
			printf("LKPI FAIL %s: intlog10(%u) = %u, want %u\n",
			    __func__, rows[i].v, got, rows[i].want);
			error = EINVAL;
		}
		prev = got;
	}
out:
	return (error);
}

/*
 * i2c_master_send() and i2c_master_recv(): one message to or from the
 * client's address through the adapter's transfer function.  The adapter
 * here is only an algorithm; nothing is registered.  The two functions
 * were rewritten for their origin and both sides pass, except the last
 * check: an adapter that reports neither a completed message nor an errno
 * now gives -EIO (ceae55a0961 returned its 0).
 */
static struct i2c_msg th_i2c_seen;
static uint8_t th_i2c_data[4];
static int th_i2c_result;

static int
th_i2c_xfer(struct i2c_adapter *adapter __unused, struct i2c_msg *msgs,
    int nmsgs)
{
	if (nmsgs != 1)
		return (-E2BIG);
	th_i2c_seen = msgs[0];
	if (th_i2c_result == 1 && msgs[0].len <= sizeof(th_i2c_data)) {
		if ((msgs[0].flags & I2C_M_RD) != 0)
			memcpy(msgs[0].buf, th_i2c_data, msgs[0].len);
		else
			memcpy(th_i2c_data, msgs[0].buf, msgs[0].len);
	}
	return (th_i2c_result);
}

static int
th_i2c(void)
{
	static const struct i2c_algorithm algo = { .master_xfer = th_i2c_xfer };
	static const char out[3] = { 0x11, 0x22, 0x33 };
	struct i2c_adapter adapter;
	struct i2c_client client;
	char in[3];
	int error = 0;

	memset(&adapter, 0, sizeof(adapter));
	adapter.algo = &algo;
	memset(&client, 0, sizeof(client));
	client.addr = 0x50;
	client.adapter = &adapter;

	th_i2c_result = 1;
	LKPI_CHECK(i2c_master_send(&client, out, 3) == 3);
	LKPI_CHECK(th_i2c_seen.addr == 0x50 && th_i2c_seen.flags == 0 &&
	    th_i2c_seen.len == 3 && th_i2c_seen.buf == (const uint8_t *)out);
	LKPI_CHECK(memcmp(th_i2c_data, out, 3) == 0);
	memset(in, 0, sizeof(in));
	LKPI_CHECK(i2c_master_recv(&client, in, 3) == 3);
	LKPI_CHECK(th_i2c_seen.flags == I2C_M_RD && th_i2c_seen.len == 3 &&
	    th_i2c_seen.buf == (uint8_t *)in && memcmp(in, out, 3) == 0);
	/* Ten-bit addressing is the client's, and nothing else of its flags. */
	client.flags = I2C_M_TEN | I2C_M_RD;
	LKPI_CHECK(i2c_master_send(&client, out, 1) == 1 &&
	    th_i2c_seen.flags == I2C_M_TEN);
	LKPI_CHECK(i2c_master_recv(&client, in, 2) == 2 &&
	    th_i2c_seen.flags == (I2C_M_TEN | I2C_M_RD));
	client.flags = 0;
	/* The adapter's errno comes back as it is. */
	th_i2c_result = -ENXIO;
	LKPI_CHECK(i2c_master_send(&client, out, 3) == -ENXIO);
	LKPI_CHECK(i2c_master_recv(&client, in, 3) == -ENXIO);
	th_i2c_result = 0;
	LKPI_CHECK(i2c_master_send(&client, out, 3) == -EIO);
	LKPI_CHECK(i2c_master_recv(&client, in, 3) == -EIO);
out:
	return (error);
}
#endif /* !LKPI_XE_TEST_RED */

/*
 * Compile-time and small checks.  None of these compiles or holds on
 * 64b07efbc3e, so they are left out of a red build.
 */
static int
th_small(void)
{
	int error = 0;

#ifndef LKPI_XE_TEST_RED
	struct hrtimer timer;
	guid_t g = GUID_INIT(0x01020304, 0x0506, 0x0708,
	    9, 10, 11, 12, 13, 14, 15, 16);
	const sbintime_t step = nstosbt(10 * NSEC_PER_MSEC);
	sbintime_t before, expiry;
	u64 moved = 0;
	bool armed = false;
	guid_t other, *slots[3] = { &g, &other, NULL };
	int n;

	/* UEFI 2.10 N.2.1: the CPER severities are firmware values. */
	CTASSERT(CPER_SEV_RECOVERABLE == 0 && CPER_SEV_FATAL == 1 &&
	    CPER_SEV_CORRECTED == 2 && CPER_SEV_INFORMATIONAL == 3);

	/*
	 * hrtimer_forward_now() is one expression: it is a whole statement
	 * in front of an else, and its value is the overrun count.
	 *
	 * A timer whose expiry is an hour ahead is left alone and the count
	 * is 0.  Red on ceae55a0961, which re-armed the timer and said 1.
	 */
	hrtimer_setup(&timer, th_timer_fired, CLOCK_MONOTONIC,
	    HRTIMER_MODE_REL);
	armed = true;
	hrtimer_start(&timer, ns_to_ktime(3600 * NSEC_PER_SEC),
	    HRTIMER_MODE_REL);
	expiry = timer.callout.c_time;
	if (moved == 0)
		hrtimer_forward_now(&timer, ns_to_ktime(NSEC_PER_SEC));
	else
		moved = 99;
	LKPI_CHECK(moved == 0 && hrtimer_active(&timer));
	moved = hrtimer_forward_now(&timer, ns_to_ktime(NSEC_PER_SEC));
	LKPI_CHECK(moved == 0 && timer.callout.c_time == expiry);
	LKPI_CHECK(hrtimer_cancel(&timer) == 1 && !hrtimer_active(&timer));

	/*
	 * A timer that expired some intervals ago: the count is the number
	 * of intervals it takes to pass the current time, no more, and the
	 * new expiry is the old one plus that many.  The timer fires after
	 * a millisecond (its handler signals), then at least five 10 ms
	 * intervals are let go by.  Nothing here depends on how late the
	 * thread runs: the count is checked against the two expiry times
	 * and the clock, not against a fixed number.  Red on ceae55a0961,
	 * which said 1.
	 */
	init_completion(&th_timer_done);
	hrtimer_start(&timer, ns_to_ktime(NSEC_PER_MSEC), HRTIMER_MODE_REL);
	wait_for_completion(&th_timer_done);
	expiry = timer.callout.c_time;
	pause_sbt("lkpihr", 5 * step + SBT_1MS, 0, C_HARDCLOCK);
	before = sbinuptime();
	moved = hrtimer_forward_now(&timer, ns_to_ktime(10 * NSEC_PER_MSEC));
	LKPI_CHECK(moved >= 5 && hrtimer_active(&timer));
	LKPI_CHECK(timer.callout.c_time == expiry + (sbintime_t)moved * step);
	LKPI_CHECK(timer.callout.c_time > before);
	LKPI_CHECK(timer.callout.c_time - step <= sbinuptime());
	(void)hrtimer_cancel(&timer);
	/* A fired or cancelled timer may be forwarded again at once: 0. */
	hrtimer_start(&timer, ns_to_ktime(3600 * NSEC_PER_SEC),
	    HRTIMER_MODE_REL);
	LKPI_CHECK(hrtimer_forward_now(&timer, ns_to_ktime(1)) == 0);
	LKPI_CHECK(hrtimer_cancel(&timer) == 1 && !hrtimer_active(&timer));

	/* guid_t is a type of its own again, with upstream's member. */
	LKPI_CHECK(sizeof(g.x) == UUID_SIZE && g.x[0] == 0x04 && g.x[15] == 16);
	LKPI_CHECK(!guid_is_null(&g) && guid_is_null(&guid_null));

	/*
	 * uuid_is_valid(): 8-4-4-4-12 hexadecimal digits, either case.  The
	 * function was rewritten for its origin; these pass on both sides.
	 */
	LKPI_CHECK(uuid_is_valid("01234567-89ab-cdef-0123-456789ABCDEF"));
	LKPI_CHECK(uuid_is_valid("ffffffff-FFFF-0000-aAaA-000000000000"));
	LKPI_CHECK(!uuid_is_valid("01234567-89ab-cdef-0123456789ABCDEF-"));
	LKPI_CHECK(!uuid_is_valid("0123456789ab-cdef-0123-456789ABCDEF--"));
	LKPI_CHECK(!uuid_is_valid("01234567-89ab-cdef-0123-456789ABCDEG"));
	LKPI_CHECK(!uuid_is_valid("g1234567-89ab-cdef-0123-456789ABCDEF"));
	LKPI_CHECK(!uuid_is_valid("01234567_89ab-cdef-0123-456789ABCDEF"));
	LKPI_CHECK(!uuid_is_valid("01234567-89ab-cdef-0123-456789ABCDE"));
	/* A short string is not read past its end. */
	LKPI_CHECK(!uuid_is_valid("") && !uuid_is_valid("0123") &&
	    !uuid_is_valid("01234567-"));
	/* Only the UUID itself is looked at. */
	LKPI_CHECK(uuid_is_valid("01234567-89ab-cdef-0123-456789ABCDEF}tail"));

	/*
	 * rcu_dereference() and its relatives evaluate their argument
	 * once.  (64b07efbc3e evaluated it twice; ceae55a0961 restored
	 * upstream's macros without a test.)
	 */
	n = 0;
	LKPI_CHECK(rcu_dereference(slots[n++]) == &g && n == 1);
	LKPI_CHECK(rcu_access_pointer(slots[n++]) == &other && n == 2);
	LKPI_CHECK(rcu_dereference_raw(slots[n++]) == NULL && n == 3);
	n = 0;
	LKPI_CHECK(rcu_dereference_protected(slots[n++], true) == &g &&
	    n == 1);

	/* Without DEBUG, pr_debug_once() is an expression that does nothing. */
	n = 0;
	if (n == 0)
		pr_debug_once("LKPI not printed %d\n", n++);
	else
		n = 99;
	LKPI_CHECK(n == 0);
out:
	if (armed) {
		hrtimer_cancel(&timer);
		mtx_destroy(&timer.mtx);
	}
#endif
	return (error);
}

int
lkpi_xe_test_headers(void)
{
	static int (* const cases[])(void) = {
		th_kfifo,
#ifndef LKPI_XE_TEST_RED
		th_kfifo_bytes,
		th_intlog10,
		th_i2c,
#endif
		th_bitmap_rw,
		th_list_cut_before,
		th_bitrange,
		th_find_or,
		th_string_get_size,
		th_cond_guard,
		th_hashtable,
		th_small,
	};
	u_int i;
	int error;

	/* Run them all, so that one run reports every failing case. */
	error = 0;
	for (i = 0; i < nitems(cases); i++)
		if (cases[i]() != 0)
			error = EINVAL;
	if (error == 0)
		printf("LKPI HEADERS TEST PASS\n");
	return (error);
}
