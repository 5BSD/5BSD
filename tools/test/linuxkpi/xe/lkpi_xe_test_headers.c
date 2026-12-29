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
#include <linux/kfifo.h>
#include <linux/list.h>
#include <linux/mutex.h>
#include <linux/slab.h>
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
	u64 moved = 0;
	bool armed = false;

	/* UEFI 2.10 N.2.1: the CPER severities are firmware values. */
	CTASSERT(CPER_SEV_RECOVERABLE == 0 && CPER_SEV_FATAL == 1 &&
	    CPER_SEV_CORRECTED == 2 && CPER_SEV_INFORMATIONAL == 3);

	/*
	 * hrtimer_forward_now() is one expression: it is a whole statement
	 * in front of an else, and its value is the number of intervals
	 * added, which is never 0 (linux_hrtimer.c, fixed with this round).
	 * The timer is set an hour out and cancelled.
	 */
	hrtimer_setup(&timer, NULL, CLOCK_MONOTONIC, HRTIMER_MODE_REL);
	armed = true;
	if (moved == 0)
		hrtimer_forward_now(&timer, ns_to_ktime(3600 * NSEC_PER_SEC));
	else
		moved = 99;
	LKPI_CHECK(moved == 0 && hrtimer_active(&timer));
	moved = hrtimer_forward_now(&timer, ns_to_ktime(3600 * NSEC_PER_SEC));
	LKPI_CHECK(moved == 1);
	LKPI_CHECK(hrtimer_cancel(&timer) == 1 && !hrtimer_active(&timer));

	/* guid_t is a type of its own again, with upstream's member. */
	LKPI_CHECK(sizeof(g.x) == UUID_SIZE && g.x[0] == 0x04 && g.x[15] == 16);
	LKPI_CHECK(!guid_is_null(&g) && guid_is_null(&guid_null));

	LKPI_CHECK(uuid_is_valid("01234567-89ab-cdef-0123-456789ABCDEF"));
	LKPI_CHECK(!uuid_is_valid("01234567-89ab-cdef-0123456789ABCDEF-"));
	LKPI_CHECK(!uuid_is_valid("0123456789ab-cdef-0123-456789ABCDEF--"));
	LKPI_CHECK(!uuid_is_valid("01234567-89ab-cdef-0123-456789ABCDEG"));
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
