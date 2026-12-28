/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

/*
 * libmapstate unit tests: schema checks, live and frozen tables, framing
 * and CRC, eviction and counts, features and maintenance stamps, the
 * map-full rule, statistics, fork, cores (mapped-state design rev 2.2.1,
 * sections 4.2-4.3, 6.2, 7.7, 8 and 13.2).
 */

#include <sys/param.h>
#include <sys/mount.h>
#include <sys/mman.h>

#include <sys/file.h>
#include <sys/resource.h>
#include <sys/sysctl.h>
#include <sys/uio.h>

#include <limits.h>
#include <signal.h>

#include "mapstate_test.h"

/* Schema checks. */

ATF_TC_WITHOUT_HEAD(schema_refusals);
ATF_TC_BODY(schema_refusals, tc)
{
	struct mapstate_table t[2];
	struct mapstate_schema s;
	struct mapstate *ms;
	int dfd = mt_dirfd();

#define	REFUSE(what) do {						\
	ATF_REQUIRE_EQ_MSG(EINVAL, mapstate_open(dfd, &s,		\
	    MAPSTATE_O_CREATE, &ms), "%s", what);			\
	ATF_REQUIRE(ms == NULL);					\
} while (0)
#define	RESET() do {							\
	s = mt_schema(0);						\
	memcpy(t, mt_tables, sizeof(t));				\
	s.ms_tables = t;						\
	s.ms_ntables = 2;						\
} while (0)

	RESET(); s.ms_name = "a/b"; REFUSE("slash in the name");
	RESET(); s.ms_name = ""; REFUSE("empty name");
	RESET(); s.ms_name = ".."; REFUSE("dot-dot");
	RESET(); s.ms_flags = 0x80; REFUSE("unknown schema flag");
	RESET(); s.ms_readers = 0; REFUSE("no readers");
	RESET(); s.ms_unclean_max = 0; REFUSE("unclean_max 0");
	RESET(); s.ms_feat_compat = 1; s.ms_feat_incompat = 1;
	REFUSE("one bit in two classes");
	RESET(); t[1].mt_name = "kv"; REFUSE("a table twice");
	/* Table names are identifiers (L1b review 1 M-2). */
	RESET(); t[1].mt_name = "a b"; REFUSE("a space in a table name");
	RESET(); t[1].mt_name = "a\nb"; REFUSE("a newline in a table name");
	RESET(); t[1].mt_name = "a/b"; REFUSE("a slash in a table name");
	RESET(); t[1].mt_name = "caf\xc3\xa9"; REFUSE("non-ASCII table name");
	RESET(); s.ms_name = "ok"; t[1].mt_name = "a_b.c-1";
	MT_OK(mapstate_open(dfd, &s, MAPSTATE_O_CREATE, &ms));
	MT_OK(mapstate_close(ms));
	RESET(); t[0].mt_key_min = 0; REFUSE("empty keys");
	RESET(); t[0].mt_key_min = 9; t[0].mt_key_max = 8; REFUSE("min > max");
	RESET(); t[0].mt_max_entries = 0; REFUSE("no entries");
	RESET(); t[0].mt_kind = 7; REFUSE("unknown kind");
	RESET(); t[0].mt_flags = MAPSTATE_T_ORDER_U64; REFUSE("u64 key size");
	RESET(); t[0].mt_flags = MAPSTATE_T_MULTI; REFUSE("multi sizes");
	RESET(); t[0].mt_flags = MAPSTATE_T_MULTI | MAPSTATE_T_EVICT;
	t[0].mt_val_min = t[0].mt_val_max = 8; REFUSE("multi and evict");
	RESET(); t[0].mt_key_max = 1 << 20; REFUSE("key over LMDB's bound");
	RESET(); t[0].mt_feature = 2; REFUSE("undeclared feature");
	RESET(); t[0].mt_frozen_max_bytes = 4096; REFUSE("live image bound");
	RESET(); t[0].mt_kind = MAPSTATE_FROZEN; t[0].mt_frozen_max_bytes = 8;
	REFUSE("frozen bound under the cdb header");
	RESET(); t[0].mt_kind = MAPSTATE_FROZEN; t[0].mt_flags = MAPSTATE_T_CRC;
	t[0].mt_frozen_max_bytes = 4096; REFUSE("frozen flags");
	RESET();
	ATF_REQUIRE_EQ(EINVAL, mapstate_open(dfd, &s, 0x100, &ms));
	ATF_REQUIRE_EQ(EINVAL, mapstate_open(dfd, &s,
	    MAPSTATE_O_RDONLY | MAPSTATE_O_CREATE, &ms));
	/* Nothing was made by a refusal. */
	ATF_REQUIRE(access(MT_EPOCH, F_OK) != 0 && errno == ENOENT);
	(void)close(dfd);
#undef REFUSE
#undef RESET
}

ATF_TC_WITHOUT_HEAD(create_reopen_close);
ATF_TC_BODY(create_reopen_close, tc)
{
	struct mapstate_schema s = mt_schema(MAPSTATE_S_DURABLE);
	struct mapstate *ms;
	struct stat st;
	int dfd;

	dfd = mt_dirfd();
	ATF_REQUIRE_EQ(ENOENT, mapstate_open(dfd, &s, MAPSTATE_O_SYNC_CHECKED,
	    &ms));
	(void)close(dfd);
	ms = mt_open(&s, MAPSTATE_O_CREATE, 0);
	/* LMDB's default naming: a directory, and the epoch file beside. */
	ATF_REQUIRE(stat(MT_NAME "/data.mdb", &st) == 0);
	ATF_REQUIRE(stat(MT_NAME "/lock.mdb", &st) == 0);
	ATF_REQUIRE(stat(MT_EPOCH, &st) == 0 && st.st_size == EPT_SIZE);
	ATF_REQUIRE((st.st_mode & 0777) == 0600);
	ATF_REQUIRE(stat(MT_NAME, &st) == 0 && (st.st_mode & 0777) == 0700);
	mt_put(ms, T_KV, "k", "v");
	MT_OK(mapstate_close(ms));
	ms = mt_open(&s, 0, 0);
	mt_expect(ms, T_KV, "k", "v");
	MT_OK(mapstate_close(ms));
}

ATF_TC_WITHOUT_HEAD(double_open_ebusy);
ATF_TC_BODY(double_open_ebusy, tc)
{
	struct mapstate_schema s = mt_schema(0);
	struct mapstate *ms, *ms2;
	int dfd;

	ms = mt_open(&s, MAPSTATE_O_CREATE, 0);
	dfd = mt_dirfd();
	/* Checked before the flock(2), which would wait for ourselves. */
	ATF_REQUIRE_EQ(EBUSY, mapstate_open(dfd, &s, 0, &ms2));
	(void)close(dfd);
	MT_OK(mapstate_close(ms));
	ms = mt_open(&s, 0, 0);
	MT_OK(mapstate_close(ms));
}

/* Live tables. */

ATF_TC_WITHOUT_HEAD(live_put_get_del);
ATF_TC_BODY(live_put_get_del, tc)
{
	struct mapstate_schema s = mt_schema(0);
	struct mapstate_txn *tx;
	struct mapstate *ms;
	char big[600];
	uint64_t n, b;
	uint32_t depth, tid;

	ms = mt_open(&s, MAPSTATE_O_CREATE, 0);
	MT_OK(mapstate_table(ms, "u64", &tid));
	ATF_REQUIRE_EQ(T_U64, tid);
	ATF_REQUIRE_EQ(ENOENT, mapstate_table(ms, "nope", &tid));
	mt_expect(ms, T_KV, "a", NULL);
	mt_put(ms, T_KV, "a", "one");
	mt_put(ms, T_KV, "b", "");
	mt_expect(ms, T_KV, "a", "one");
	mt_expect(ms, T_KV, "b", "");
	mt_put(ms, T_KV, "a", "two");
	mt_expect(ms, T_KV, "a", "two");
	MT_OK(mapstate_table_stats(ms, T_KV, &n, &depth, &b));
	ATF_REQUIRE_EQ(2, n);
	MT_OK(mapstate_txn_begin(ms, &tx));
	memset(big, 'x', sizeof(big));
	/* Bounds: key 1..64, value 0..512. */
	ATF_REQUIRE_EQ(EINVAL, mapstate_put(tx, T_KV, "", 0, "v", 1));
	ATF_REQUIRE_EQ(EINVAL, mapstate_put(tx, T_KV, big, 65, "v", 1));
	ATF_REQUIRE_EQ(EINVAL, mapstate_put(tx, T_KV, "k", 1, big, 513));
	ATF_REQUIRE_EQ(EINVAL, mapstate_put(tx, T_FROZEN, "k", 1, "v", 1));
	ATF_REQUIRE_EQ(EINVAL, mapstate_put(tx, T_NTABLES, "k", 1, "v", 1));
	MT_OK(mapstate_put(tx, T_KV, "big", 3, big, 512));
	MT_OK(mapstate_del(tx, T_KV, "b", 1, NULL, 0));
	ATF_REQUIRE_EQ(ENOENT, mapstate_del(tx, T_KV, "b", 1, NULL, 0));
	ATF_REQUIRE_EQ(EINVAL, mapstate_del(tx, T_KV, "a", 1, "x", 1));
	MT_OK(mapstate_txn_commit(tx));
	mt_expect(ms, T_KV, "b", NULL);
	MT_OK(mapstate_table_stats(ms, T_KV, &n, &depth, &b));
	ATF_REQUIRE_EQ(2, n);
	/* An aborted transaction leaves nothing. */
	MT_OK(mapstate_txn_begin(ms, &tx));
	MT_OK(mapstate_put(tx, T_KV, "c", 1, "c", 1));
	mapstate_txn_abort(tx);
	mt_expect(ms, T_KV, "c", NULL);
	MT_OK(mapstate_txn_begin(ms, &tx));
	MT_OK(mapstate_clear(tx, T_KV));
	MT_OK(mapstate_txn_commit(tx));
	mt_expect(ms, T_KV, "a", NULL);
	MT_OK(mapstate_close(ms));
}

ATF_TC_WITHOUT_HEAD(evict_oldest_insert);
ATF_TC_BODY(evict_oldest_insert, tc)
{
	struct mapstate_schema s = mt_schema(0);
	struct mapstate_stats st;
	struct mapstate *ms;
	uint64_t n, b;
	uint32_t depth;

	ms = mt_open(&s, MAPSTATE_O_CREATE, 0);
	/* max_entries 4. */
	mt_put(ms, T_EVICT, "a", "1");
	mt_put(ms, T_EVICT, "b", "2");
	mt_put(ms, T_EVICT, "c", "3");
	mt_put(ms, T_EVICT, "d", "4");
	/* A replace is not an insert: no count, no eviction, same order. */
	mt_put(ms, T_EVICT, "a", "1b");
	MT_OK(mapstate_stats(ms, &st));
	ATF_REQUIRE_EQ(0, st.st_evictions);
	MT_OK(mapstate_table_stats(ms, T_EVICT, &n, &depth, &b));
	ATF_REQUIRE_EQ(4, n);
	/* The fifth insert evicts the oldest insert first. */
	mt_put(ms, T_EVICT, "e", "5");
	mt_expect(ms, T_EVICT, "a", NULL);
	mt_expect(ms, T_EVICT, "b", "2");
	mt_expect(ms, T_EVICT, "e", "5");
	MT_OK(mapstate_stats(ms, &st));
	ATF_REQUIRE_EQ(1, st.st_evictions);
	/* A delete frees its slot: no eviction for the next insert. */
	{
		struct mapstate_txn *tx;

		MT_OK(mapstate_txn_begin(ms, &tx));
		MT_OK(mapstate_del(tx, T_EVICT, "c", 1, NULL, 0));
		MT_OK(mapstate_put(tx, T_EVICT, "f", 1, "6", 1));
		MT_OK(mapstate_txn_commit(tx));
	}
	MT_OK(mapstate_stats(ms, &st));
	ATF_REQUIRE_EQ(1, st.st_evictions);
	mt_expect(ms, T_EVICT, "b", "2");
	mt_put(ms, T_EVICT, "g", "7");
	mt_expect(ms, T_EVICT, "b", NULL);
	mt_expect(ms, T_EVICT, "d", "4");
	MT_OK(mapstate_close(ms));
	/* Counts and order survive a reopen. */
	ms = mt_open(&s, 0, 0);
	mt_put(ms, T_EVICT, "h", "8");
	mt_expect(ms, T_EVICT, "d", NULL);
	mt_expect(ms, T_EVICT, "e", "5");
	MT_OK(mapstate_close(ms));
}

ATF_TC_WITHOUT_HEAD(multi_values_and_bound);
ATF_TC_BODY(multi_values_and_bound, tc)
{
	struct mapstate_schema s = mt_schema(0);
	struct mapstate_view *v;
	struct mapstate_txn *tx;
	struct mapstate *ms;
	const void *vals[20];
	uint64_t x, prev;
	size_t n, i;

	ms = mt_open(&s, MAPSTATE_O_CREATE, 0);
	MT_OK(mapstate_txn_begin(ms, &tx));
	ATF_REQUIRE_EQ(EINVAL, mapstate_put(tx, T_MULTI, "k", 1, "short", 5));
	for (x = 0; x < 16; x++)
		MT_OK(mapstate_put(tx, T_MULTI, x < 10 ? "k" : "j", 1, &x, 8));
	/* A pair already there is no new value. */
	x = 3;
	MT_OK(mapstate_put(tx, T_MULTI, "k", 1, &x, 8));
	/* max_entries 16 counts values. */
	x = 99;
	ATF_REQUIRE_EQ(ENOSPC, mapstate_put(tx, T_MULTI, "k", 1, &x, 8));
	x = 4;
	MT_OK(mapstate_del(tx, T_MULTI, "k", 1, &x, 8));
	x = 99;
	MT_OK(mapstate_put(tx, T_MULTI, "k", 1, &x, 8));
	MT_OK(mapstate_txn_commit(tx));

	MT_OK(mapstate_view_alloc(ms, &v));
	MT_OK(mapstate_view_begin(v));
	n = nitems(vals);
	MT_OK(mapstate_get_multi(v, T_MULTI, "k", 1, vals, &n));
	ATF_REQUIRE_EQ(10, n);
	prev = 0;
	for (i = 0; i < n; i++) {
		/* No alignment promise: copy out. */
		memcpy(&x, vals[i], sizeof(x));
		ATF_REQUIRE(x != 4);
		ATF_REQUIRE(i == 0 || memcmp(&prev, &x, 8) < 0 || x > prev);
		prev = x;
	}
	n = 3;
	ATF_REQUIRE_EQ(ERANGE, mapstate_get_multi(v, T_MULTI, "k", 1, vals,
	    &n));
	ATF_REQUIRE_EQ(10, n);
	n = nitems(vals);
	ATF_REQUIRE_EQ(ENOENT, mapstate_get_multi(v, T_MULTI, "z", 1, vals,
	    &n));
	ATF_REQUIRE_EQ(EINVAL, mapstate_get_multi(v, T_KV, "k", 1, vals, &n));
	mapstate_view_end(v);
	MT_OK(mapstate_txn_begin(ms, &tx));
	MT_OK(mapstate_del(tx, T_MULTI, "k", 1, NULL, 0));
	/* Ten values left the count: there is room again. */
	for (x = 100; x < 110; x++)
		MT_OK(mapstate_put(tx, T_MULTI, "m", 1, &x, 8));
	MT_OK(mapstate_txn_commit(tx));
	MT_OK(mapstate_view_begin(v));
	n = nitems(vals);
	ATF_REQUIRE_EQ(ENOENT, mapstate_get_multi(v, T_MULTI, "k", 1, vals,
	    &n));
	n = nitems(vals);
	MT_OK(mapstate_get_multi(v, T_MULTI, "m", 1, vals, &n));
	ATF_REQUIRE_EQ(10, n);
	mapstate_view_end(v);
	mapstate_view_free(v);
	MT_OK(mapstate_close(ms));
}

struct collect {
	char	keys[16][64];
	size_t	n;
};

static int
collect_cb(const void *k, size_t kl, const void *v, size_t vl, void *arg)
{
	struct collect *c = arg;

	(void)v;
	(void)vl;
	ATF_REQUIRE(c->n < nitems(c->keys) && kl < sizeof(c->keys[0]));
	memcpy(c->keys[c->n], k, kl);
	c->keys[c->n][kl] = '\0';
	c->n++;
	return (0);
}

static int
stop_cb(const void *k, size_t kl, const void *v, size_t vl, void *arg)
{

	(void)k; (void)kl; (void)v; (void)vl;
	return (++*(int *)arg == 2 ? 42 : 0);
}

/* Sum: 1 for "short", 2 for the 4096-byte key of p. */
static int
text_cb(const void *k, size_t kl, const void *v, size_t vl, void *arg)
{
	int *found = arg;

	if (kl == 5 && memcmp(k, "short", 5) == 0 && vl == 6 &&
	    memcmp(v, "second", 6) == 0)
		*found += 1;
	else if (kl == 4096 && ((const char *)k)[4095] == 'p' && vl == 5)
		*found += 2;
	else
		atf_tc_fail("unexpected entry of %zu bytes", kl);
	return (0);
}

ATF_TC_WITHOUT_HEAD(textkey_long_keys);
ATF_TC_BODY(textkey_long_keys, tc)
{
	struct mapstate_schema s = mt_schema(0);
	struct mapstate_view *v;
	struct mapstate *ms;
	char *k1, *k2;
	int found;
	const void *val;
	size_t vlen;

	ms = mt_open(&s, MAPSTATE_O_CREATE, 0);
	k1 = malloc(4097);
	k2 = malloc(4097);
	memset(k1, 'p', 4096);
	k1[4096] = '\0';
	memcpy(k2, k1, 4097);
	k2[4095] = 'q';
	mt_put(ms, T_TEXT, k1, "first");
	mt_put(ms, T_TEXT, "short", "second");
	mt_expect(ms, T_TEXT, k1, "first");
	mt_expect(ms, T_TEXT, k2, NULL);
	mt_expect(ms, T_TEXT, "short", "second");
	MT_OK(mapstate_view_alloc(ms, &v));
	MT_OK(mapstate_view_begin(v));
	MT_OK(mapstate_get(v, T_TEXT, k1, 4096, &val, &vlen));
	ATF_REQUIRE(vlen == 5 && memcmp(val, "first", 5) == 0);
	/* Longer than mt_key_max (4096). */
	ATF_REQUIRE_EQ(EINVAL, mapstate_get(v, T_TEXT, k1, 4097, &val, &vlen));
	/* Iteration gives the text, in hash order; from is refused. */
	ATF_REQUIRE_EQ(EINVAL, mapstate_iter(v, T_TEXT, "s", 1, text_cb,
	    &found));
	found = 0;
	MT_OK(mapstate_iter(v, T_TEXT, NULL, 0, text_cb, &found));
	ATF_REQUIRE_EQ(3, found);
	mapstate_view_end(v);
	mapstate_view_free(v);
	free(k1);
	free(k2);
	MT_OK(mapstate_close(ms));
}

ATF_TC_WITHOUT_HEAD(u64_order_and_iter);
ATF_TC_BODY(u64_order_and_iter, tc)
{
	struct mapstate_schema s = mt_schema(0);
	struct mapstate_view *v;
	struct mapstate_txn *tx;
	struct mapstate *ms;
	struct collect c;
	uint64_t k, from;
	int stop;

	ms = mt_open(&s, MAPSTATE_O_CREATE, 0);
	MT_OK(mapstate_txn_begin(ms, &tx));
	/* Inserted out of order; native integers order numerically. */
	for (k = 10; k >= 1; k--)
		MT_OK(mapstate_put(tx, T_U64, &k, 8, "v", 1));
	k = 256;
	MT_OK(mapstate_put(tx, T_U64, &k, 8, "w", 1));
	ATF_REQUIRE_EQ(EINVAL, mapstate_put(tx, T_U64, "short", 5, "v", 1));
	MT_OK(mapstate_txn_commit(tx));
	MT_OK(mapstate_view_alloc(ms, &v));
	MT_OK(mapstate_view_begin(v));
	memset(&c, 0, sizeof(c));
	from = 9;
	MT_OK(mapstate_iter(v, T_U64, &from, 8, collect_cb, &c));
	ATF_REQUIRE_EQ(3, c.n);
	memcpy(&k, c.keys[0], 8);
	ATF_REQUIRE_EQ(9, k);
	memcpy(&k, c.keys[2], 8);
	ATF_REQUIRE_EQ(256, k);
	stop = 0;
	ATF_REQUIRE_EQ(42, mapstate_iter(v, T_U64, NULL, 0, stop_cb, &stop));
	/* from is a key: 8 bytes here, no shorter (review 1 L5). */
	ATF_REQUIRE_EQ(EINVAL, mapstate_iter(v, T_U64, &from, 4, collect_cb,
	    &c));
	ATF_REQUIRE_EQ(EINVAL, mapstate_iter(v, T_KV, "", 0, collect_cb, &c));
	mapstate_view_end(v);
	mapstate_view_free(v);
	MT_OK(mapstate_close(ms));
}

/* Find a byte string in a file; its offset or -1. */
static off_t
find_in_file(const char *path, const void *pat, size_t plen)
{
	struct stat st;
	uint8_t *p;
	off_t off;
	int fd;

	fd = open(path, O_RDONLY);
	ATF_REQUIRE(fd >= 0);
	ATF_REQUIRE(fstat(fd, &st) == 0);
	p = malloc((size_t)st.st_size);
	ATF_REQUIRE(p != NULL);
	ATF_REQUIRE(pread(fd, p, (size_t)st.st_size, 0) == st.st_size);
	(void)close(fd);
	for (off = 0; off + (off_t)plen <= st.st_size; off++)
		if (memcmp(p + off, pat, plen) == 0) {
			free(p);
			return (off);
		}
	free(p);
	return (-1);
}

static void
flip_byte(const char *path, off_t off)
{
	uint8_t b;
	int fd;

	fd = open(path, O_RDWR);
	ATF_REQUIRE(fd >= 0);
	ATF_REQUIRE(pread(fd, &b, 1, off) == 1);
	b ^= 0x20;
	ATF_REQUIRE(pwrite(fd, &b, 1, off) == 1);
	(void)close(fd);
}

ATF_TC_WITHOUT_HEAD(crc_mismatch_is_a_miss);
ATF_TC_BODY(crc_mismatch_is_a_miss, tc)
{
	struct mapstate_schema s = mt_schema(MAPSTATE_S_DURABLE);
	struct mapstate_stats st;
	struct mapstate *ms;
	off_t off;

	ms = mt_open(&s, MAPSTATE_O_CREATE, 0);
	mt_put(ms, T_CRC, "ck", "CRC-PROTECTED-RECORD-0001");
	mt_put(ms, T_KV, "pk", "PLAIN-UNPROTECTED-RECORD-01");
	MT_OK(mapstate_close(ms));
	/* Flip a value byte of each; the trees stay valid. */
	off = find_in_file(MT_DATA, "CRC-PROTECTED-RECORD-0001", 25);
	ATF_REQUIRE(off >= 0);
	flip_byte(MT_DATA, off + 4);
	off = find_in_file(MT_DATA, "PLAIN-UNPROTECTED-RECORD-01", 27);
	ATF_REQUIRE(off >= 0);
	flip_byte(MT_DATA, off + 4);
	/* A clean store opens without a verify, as designed (R4). */
	ms = mt_open(&s, 0, 0);
	mt_expect(ms, T_CRC, "ck", NULL);
	MT_OK(mapstate_stats(ms, &st));
	ATF_REQUIRE_EQ(1, st.st_crc_mismatch);
	/* The positive control: no CRC, the flipped value is served. */
	mt_expect(ms, T_KV, "pk", "PLAIn-UNPROTECTED-RECORD-01");
	MT_OK(mapstate_close(ms));
}

ATF_TC_WITHOUT_HEAD(get_copy_alignment);
ATF_TC_BODY(get_copy_alignment, tc)
{
	struct mapstate_schema s = mt_schema(0);
	struct mapstate_view *v;
	struct mapstate *ms;
	uint64_t want[16], got[17];
	size_t vlen, i;

	ms = mt_open(&s, MAPSTATE_O_CREATE, 0);
	for (i = 0; i < nitems(want); i++)
		want[i] = 0x0102030405060708ULL * (i + 1);
	{
		struct mapstate_txn *tx;

		MT_OK(mapstate_txn_begin(ms, &tx));
		/* Odd key lengths shift the values off any alignment. */
		MT_OK(mapstate_put(tx, T_KV, "odd", 3, want, sizeof(want)));
		MT_OK(mapstate_txn_commit(tx));
	}
	MT_OK(mapstate_view_alloc(ms, &v));
	MT_OK(mapstate_view_begin(v));
	/* Into a misaligned buffer, then compare. */
	MT_OK(mapstate_get_copy(v, T_KV, "odd", 3, (char *)got + 1,
	    sizeof(want), &vlen));
	ATF_REQUIRE_EQ(sizeof(want), vlen);
	ATF_REQUIRE(memcmp((char *)got + 1, want, sizeof(want)) == 0);
	ATF_REQUIRE_EQ(ERANGE, mapstate_get_copy(v, T_KV, "odd", 3, got, 8,
	    &vlen));
	ATF_REQUIRE_EQ(sizeof(want), vlen);
	mapstate_view_end(v);
	mapstate_view_free(v);
	MT_OK(mapstate_close(ms));
}

/* Frozen tables. */

static void
frozen_fill(struct mapstate *ms, uint32_t tid, int n, const char *tag)
{
	struct mapstate_frozen *fz;
	struct mapstate_txn *tx;
	char k[32], val[64];
	int i;

	MT_OK(mapstate_txn_begin(ms, &tx));
	MT_OK(mapstate_frozen_begin(tx, tid, &fz));
	for (i = 0; i < n; i++) {
		snprintf(k, sizeof(k), "key%05d", i);
		snprintf(val, sizeof(val), "%s-%d", tag, i);
		MT_OK(mapstate_frozen_add(fz, k, strlen(k), val, strlen(val),
		    0));
	}
	MT_OK(mapstate_frozen_commit(fz));
	MT_OK(mapstate_txn_commit(tx));
}

static int
count_cb(const void *k, size_t kl, const void *v, size_t vl, void *arg)
{
	static char last[64];
	int *n = arg;

	(void)v; (void)vl;
	ATF_REQUIRE(kl < sizeof(last));
	/* Records come in key order. */
	if (*n > 0)
		ATF_REQUIRE(strncmp(last, k, kl) < 0);
	memcpy(last, k, kl);
	last[kl] = '\0';
	(*n)++;
	return (0);
}

ATF_TC_WITHOUT_HEAD(frozen_build_lookup_replace);
ATF_TC_BODY(frozen_build_lookup_replace, tc)
{
	struct mapstate_schema s = mt_schema(0);
	struct mapstate_view *v;
	struct mapstate *ms;
	char k[32], want[64];
	uint64_t n, b;
	uint32_t depth;
	int i, cnt;

	ms = mt_open(&s, MAPSTATE_O_CREATE, 0);
	/* No image yet: every key is absent. */
	mt_expect(ms, T_FROZEN, "key00000", NULL);
	frozen_fill(ms, T_FROZEN, 300, "a");
	for (i = 0; i < 300; i++) {
		snprintf(k, sizeof(k), "key%05d", i);
		snprintf(want, sizeof(want), "a-%d", i);
		mt_expect(ms, T_FROZEN, k, want);
	}
	/* Absent keys of the same and other lengths: one compare each. */
	for (i = 300; i < 900; i++) {
		snprintf(k, sizeof(k), "key%05d", i);
		mt_expect(ms, T_FROZEN, k, NULL);
	}
	mt_expect(ms, T_FROZEN, "x", NULL);
	MT_OK(mapstate_table_stats(ms, T_FROZEN, &n, &depth, &b));
	ATF_REQUIRE_EQ(300, n);
	ATF_REQUIRE(b > 0);
	MT_OK(mapstate_view_alloc(ms, &v));
	MT_OK(mapstate_view_begin(v));
	cnt = 0;
	MT_OK(mapstate_iter(v, T_FROZEN, NULL, 0, count_cb, &cnt));
	ATF_REQUIRE_EQ(300, cnt);
	ATF_REQUIRE_EQ(EINVAL, mapstate_iter(v, T_FROZEN, "k", 1, count_cb,
	    &cnt));
	mapstate_view_end(v);
	mapstate_view_free(v);
	/* Replaced whole, in one commit. */
	frozen_fill(ms, T_FROZEN, 50, "b");
	mt_expect(ms, T_FROZEN, "key00010", "b-10");
	mt_expect(ms, T_FROZEN, "key00100", NULL);
	MT_OK(mapstate_close(ms));
	ms = mt_open(&s, 0, 0);
	ATF_REQUIRE_EQ(MAPSTATE_TS_OK, mapstate_table_state(ms, T_FROZEN));
	mt_expect(ms, T_FROZEN, "key00049", "b-49");
	MT_OK(mapstate_close(ms));
}

ATF_TC_WITHOUT_HEAD(frozen_dedupe);
ATF_TC_BODY(frozen_dedupe, tc)
{
	struct mapstate_schema s = mt_schema(0);
	struct mapstate_frozen *fz, *fz2;
	struct mapstate_txn *tx;
	struct mapstate *ms;

	ms = mt_open(&s, MAPSTATE_O_CREATE, 0);
	MT_OK(mapstate_txn_begin(ms, &tx));
	MT_OK(mapstate_frozen_begin(tx, T_FROZEN, &fz));
	ATF_REQUIRE_EQ(EBUSY, mapstate_frozen_begin(tx, T_FROZEN, &fz2));
	ATF_REQUIRE_EQ(EINVAL, mapstate_frozen_begin(tx, T_KV, &fz2));
	MT_OK(mapstate_frozen_add(fz, "k", 1, "first", 5, 0));
	ATF_REQUIRE_EQ(EEXIST, mapstate_frozen_add(fz, "k", 1, "x", 1, 0));
	MT_OK(mapstate_frozen_add(fz, "k", 1, "last", 4, MAPSTATE_FA_REPLACE));
	MT_OK(mapstate_frozen_add(fz, "k2", 2, "", 0, 0));
	ATF_REQUIRE_EQ(EINVAL, mapstate_frozen_add(fz, "", 0, "v", 1, 0));
	ATF_REQUIRE_EQ(EINVAL, mapstate_frozen_add(fz, "k", 1, "v", 1, 0x80));
	/* A commit with a build open is refused; the txn stays usable. */
	ATF_REQUIRE_EQ(EBUSY, mapstate_txn_commit(tx));
	MT_OK(mapstate_frozen_commit(fz));
	MT_OK(mapstate_txn_commit(tx));
	mt_expect(ms, T_FROZEN, "k", "last");
	mt_expect(ms, T_FROZEN, "k2", "");
	MT_OK(mapstate_close(ms));
}

/* Read the store's descriptor of the frozen table, by pread. */
static void
frozen_digest(const char *dir, uint8_t sha[32], uint8_t **img, size_t *len)
{
	uint8_t td[128];
	char path[PATH_MAX];
	size_t vlen;
	int fd;

	snprintf(path, sizeof(path), "%s/" MT_DATA, dir);
	fd = open(path, O_RDONLY);
	ATF_REQUIRE(fd >= 0);
	ATF_REQUIRE_EQ(0, mdb_env_read_fd(fd, 0, MDB_VERIFY_META_LATEST,
	    "ms.meta", "t/frozen", 8, td, sizeof(td), &vlen));
	memcpy(sha, td + 96, 32);
	ATF_REQUIRE_EQ(ERANGE, mdb_env_read_fd(fd, 0, MDB_VERIFY_META_LATEST,
	    "ms.frozen", "frozen", 6, NULL, 0, len));
	*img = malloc(*len);
	ATF_REQUIRE_EQ(0, mdb_env_read_fd(fd, 0, MDB_VERIFY_META_LATEST,
	    "ms.frozen", "frozen", 6, *img, *len, len));
	(void)close(fd);
}

ATF_TC_WITHOUT_HEAD(frozen_deterministic_image);
ATF_TC_BODY(frozen_deterministic_image, tc)
{
	struct mapstate_schema s = mt_schema(0);
	struct mapstate *ms;
	uint8_t sha[3][32], *img[3];
	size_t len[3];
	const char *dirs[] = { "a", "b", "c" };
	int i, dfd;

	for (i = 0; i < 3; i++) {
		ATF_REQUIRE(mkdir(dirs[i], 0700) == 0);
		dfd = open(dirs[i], O_RDONLY | O_DIRECTORY);
		ATF_REQUIRE(dfd >= 0);
		MT_OK(mapstate_open(dfd, &s, MAPSTATE_O_CREATE, &ms));
		(void)close(dfd);
		frozen_fill(ms, T_FROZEN, 200, i < 2 ? "same" : "other");
		MT_OK(mapstate_close(ms));
		frozen_digest(dirs[i], sha[i], &img[i], &len[i]);
	}
	/* Equal input, schema and generation: equal bytes (4.2). */
	ATF_REQUIRE_EQ(len[0], len[1]);
	ATF_REQUIRE(memcmp(img[0], img[1], len[0]) == 0);
	ATF_REQUIRE(memcmp(sha[0], sha[1], 32) == 0);
	ATF_REQUIRE(memcmp(sha[0], sha[2], 32) != 0);
	/* The value is padded to a page at least: an overflow value. */
	ATF_REQUIRE(len[0] >= (size_t)getpagesize());
	for (i = 0; i < 3; i++)
		free(img[i]);
}

ATF_TC_WITHOUT_HEAD(frozen_empty_and_clear);
ATF_TC_BODY(frozen_empty_and_clear, tc)
{
	struct mapstate_schema s = mt_schema(0);
	struct mapstate_view *v;
	struct mapstate_txn *tx;
	struct mapstate *ms;
	int cnt;

	ms = mt_open(&s, MAPSTATE_O_CREATE, 0);
	frozen_fill(ms, T_FROZEN, 0, "e");
	mt_expect(ms, T_FROZEN, "key00000", NULL);
	MT_OK(mapstate_view_alloc(ms, &v));
	MT_OK(mapstate_view_begin(v));
	cnt = 0;
	MT_OK(mapstate_iter(v, T_FROZEN, NULL, 0, count_cb, &cnt));
	ATF_REQUIRE_EQ(0, cnt);
	mapstate_view_end(v);
	frozen_fill(ms, T_FROZEN, 3, "f");
	MT_OK(mapstate_txn_begin(ms, &tx));
	MT_OK(mapstate_clear(tx, T_FROZEN));
	MT_OK(mapstate_txn_commit(tx));
	mt_expect(ms, T_FROZEN, "key00000", NULL);
	mapstate_view_free(v);
	MT_OK(mapstate_close(ms));
	/* A cleared table is no digest failure at the next open. */
	ms = mt_open(&s, 0, 0);
	ATF_REQUIRE_EQ(MAPSTATE_TS_OK, mapstate_table_state(ms, T_FROZEN));
	MT_OK(mapstate_close(ms));
}

ATF_TC_WITHOUT_HEAD(frozen_old_image_until_view_end);
ATF_TC_BODY(frozen_old_image_until_view_end, tc)
{
	struct mapstate_schema s = mt_schema(0);
	struct mapstate_view *v;
	struct mapstate *ms;
	const void *val;
	size_t vlen;

	ms = mt_open(&s, MAPSTATE_O_CREATE, 0);
	frozen_fill(ms, T_FROZEN, 100, "old");
	MT_OK(mapstate_view_alloc(ms, &v));
	MT_OK(mapstate_view_begin(v));
	MT_OK(mapstate_get(v, T_FROZEN, "key00007", 8, &val, &vlen));
	/* Replaced twice while the view holds a pointer into the image. */
	frozen_fill(ms, T_FROZEN, 100, "new");
	frozen_fill(ms, T_FROZEN, 100, "newer");
	ATF_REQUIRE(vlen == 5 && memcmp(val, "old-7", 5) == 0);
	MT_OK(mapstate_get(v, T_FROZEN, "key00008", 8, &val, &vlen));
	ATF_REQUIRE(vlen == 5 && memcmp(val, "old-8", 5) == 0);
	mapstate_view_end(v);
	MT_OK(mapstate_view_begin(v));
	MT_OK(mapstate_get(v, T_FROZEN, "key00008", 8, &val, &vlen));
	ATF_REQUIRE(vlen == 7 && memcmp(val, "newer-8", 7) == 0);
	mapstate_view_end(v);
	mapstate_view_free(v);
	MT_OK(mapstate_close(ms));
}

/*
 * A frozen compile that does not fit is answered ENOSPC and the old
 * tables stay (4.3, L-2): a view held across commits pins every image it
 * could see, so the map's soft bound runs out (L-3).
 */
ATF_TC_WITHOUT_HEAD(map_full_keeps_old_tables);
ATF_TC_BODY(map_full_keeps_old_tables, tc)
{
	static const struct mapstate_table ft[] = {
		{ "f", MAPSTATE_FROZEN, 0, 1, 32, 0, 256, 4096, 1 << 18, 0 },
	};
	struct mapstate_schema s = mt_schema(0);
	struct mapstate_frozen *fz;
	struct mapstate_stats st;
	struct mapstate_view *v;
	struct mapstate_txn *tx;
	struct mapstate *ms;
	char k[32], val[256];
	int i, round, rc;

	s.ms_tables = ft;
	s.ms_ntables = 1;
	s.ms_readers = 1;
	ms = mt_open(&s, MAPSTATE_O_CREATE, 0);
	MT_OK(mapstate_view_alloc(ms, &v));
	MT_OK(mapstate_view_begin(v));
	rc = 0;
	for (round = 0; round < 64 && rc == 0; round++) {
		MT_OK(mapstate_txn_begin(ms, &tx));
		MT_OK(mapstate_frozen_begin(tx, 0, &fz));
		for (i = 0; i < 800; i++) {
			snprintf(k, sizeof(k), "k%d", i);
			memset(val, 'a' + round % 26, 200);
			MT_OK(mapstate_frozen_add(fz, k, strlen(k), val, 200,
			    0));
		}
		rc = mapstate_frozen_commit(fz);
		if (rc == 0)
			rc = mapstate_txn_commit(tx);
		else
			mapstate_txn_abort(tx);
	}
	ATF_REQUIRE_EQ_MSG(ENOSPC, rc, "round %d: %d", round, rc);
	ATF_REQUIRE(round >= 2);
	MT_OK(mapstate_stats(ms, &st));
	ATF_REQUIRE(st.st_map_full >= 1);
	mapstate_view_end(v);
	/* The last committed image is served. */
	MT_OK(mapstate_view_begin(v));
	{
		const void *p;
		size_t vlen;

		MT_OK(mapstate_get(v, 0, "k5", 2, &p, &vlen));
		ATF_REQUIRE(vlen == 200 &&
		    ((const char *)p)[0] == 'a' + (round - 2) % 26);
	}
	mapstate_view_end(v);
	mapstate_view_free(v);
	MT_OK(mapstate_close(ms));
}

/*
 * MAPSTATE_FROZEN_BYTES() bounds a full table: n records of the largest
 * key and value commit under it, at the sizes where cdb(5)'s slot and
 * offset widths change (one record; 205 records, 256 slots; 65536 bytes
 * of data; 52429 records, 65537 slots), and the image is the bound less
 * only those widths' slack and the padding, so the bound is the layout.
 * One record of a 4-byte key and a 16-byte value is bsdexecguard's
 * pol.conf, which a bound of key + value + 24 refused at every compile.
 */
ATF_TC_WITHOUT_HEAD(frozen_bytes_bound);
ATF_TC_BODY(frozen_bytes_bound, tc)
{
	static const struct {
		uint32_t n, k, v;
	} c[] = {
		{ 1, 4, 16 }, { 1, 1, 0 }, { 9, 2, 2 }, { 204, 8, 8 },
		{ 205, 8, 8 }, { 3000, 8, 8 }, { 3300, 8, 8 }, { 52429, 4, 0 },
	};
	struct mapstate_table ft[1];
	struct mapstate_schema s = mt_schema(0);
	struct mapstate_frozen *fz;
	struct mapstate_txn *tx;
	struct mapstate *ms;
	uint8_t k[8], v[16];
	uint64_t bound, bytes, count, slack;
	uint32_t depth, i;
	size_t j;

	memset(v, 'v', sizeof(v));
	for (j = 0; j < nitems(c); j++) {
		memset(ft, 0, sizeof(ft));
		ft[0].mt_name = "f";
		ft[0].mt_kind = MAPSTATE_FROZEN;
		ft[0].mt_key_min = c[j].k;
		ft[0].mt_key_max = c[j].k;
		ft[0].mt_val_min = c[j].v;
		ft[0].mt_val_max = c[j].v;
		ft[0].mt_max_entries = c[j].n;
		bound = MAPSTATE_FROZEN_BYTES(c[j].n, c[j].k, c[j].v);
		ft[0].mt_frozen_max_bytes = bound;
		s.ms_tables = ft;
		s.ms_ntables = 1;
		s.ms_readers = 1;
		MT_OK(mapstate_open_anon(&s, &ms));
		MT_OK(mapstate_txn_begin(ms, &tx));
		MT_OK(mapstate_frozen_begin(tx, 0, &fz));
		for (i = 0; i < c[j].n; i++) {
			memset(k, 'k', sizeof(k));
			le32enc(k, i);
			MT_OK(mapstate_frozen_add(fz, k, c[j].k, v, c[j].v, 0));
		}
		MT_OK(mapstate_frozen_commit(fz));
		MT_OK(mapstate_txn_commit(tx));
		MT_OK(mapstate_table_stats(ms, 0, &count, &depth, &bytes));
		slack = (MAPSTATE_CDB_WORD - 1) * (MAPSTATE_CDB_SLOTS(c[j].n) +
		    c[j].n + 1) + MAPSTATE_CDB_WORD - 1;
		ATF_REQUIRE_MSG(count == c[j].n && bytes <= bound &&
		    bytes + slack >= bound, "%u records of %u+%u: %ju in %ju "
		    "bytes, bound %ju", c[j].n, c[j].k, c[j].v,
		    (uintmax_t)count, (uintmax_t)bytes, (uintmax_t)bound);
		MT_OK(mapstate_close(ms));
	}
}

ATF_TC_WITHOUT_HEAD(source_manifest);
ATF_TC_BODY(source_manifest, tc)
{
	struct mapstate_schema s = mt_schema(0);
	struct mapstate_txn *tx;
	struct mapstate *ms;
	char buf[8192];
	size_t len;

	ms = mt_open(&s, MAPSTATE_O_CREATE, 0);
	len = sizeof(buf);
	ATF_REQUIRE_EQ(ENOENT, mapstate_source_get(ms, buf, &len));
	MT_OK(mapstate_txn_begin(ms, &tx));
	memset(buf, 'm', sizeof(buf));
	ATF_REQUIRE_EQ(EINVAL, mapstate_source_set(tx, buf, 4097));
	MT_OK(mapstate_source_set(tx, "policy.ucl:1234", 15));
	MT_OK(mapstate_txn_commit(tx));
	len = 4;
	ATF_REQUIRE_EQ(ERANGE, mapstate_source_get(ms, buf, &len));
	ATF_REQUIRE_EQ(15, len);
	len = sizeof(buf);
	MT_OK(mapstate_source_get(ms, buf, &len));
	ATF_REQUIRE(len == 15 && memcmp(buf, "policy.ucl:1234", 15) == 0);
	MT_OK(mapstate_close(ms));
}

static const struct mapstate_table feat_tables[] = {
	{ "kv", MAPSTATE_LIVE, 0, 1, 64, 0, 64, 100, 0, 0 },
	{ "idx", MAPSTATE_LIVE, 0, 1, 64, 0, 64, 100, 0, 0x1 },
};

static struct mapstate_schema
feat_schema(bool newer, uint32_t flags)
{
	struct mapstate_schema s = mt_schema(flags);

	s.ms_tables = feat_tables;
	s.ms_ntables = newer ? 2 : 1;
	if (newer) {
		s.ms_feat_compat = 0x1;
		s.ms_feat_ro_compat = 0x2;
		s.ms_feat_incompat = 0x4;
	}
	return (s);
}

ATF_TC_WITHOUT_HEAD(features_need_activate);
ATF_TC_BODY(features_need_activate, tc)
{
	struct mapstate_schema s = feat_schema(true, 0), old = feat_schema(false,
	    0);
	struct mapstate *ms;
	uint64_t m;

	ms = mt_open(&s, MAPSTATE_O_CREATE, 0);
	mt_put(ms, 0, "k", "v");
	/* Compat activates freely; ro_compat and incompat do not (7.7). */
	MT_OK(mapstate_features(ms, MAPSTATE_F_COMPAT, &m));
	ATF_REQUIRE_EQ(0x1, m);
	MT_OK(mapstate_features(ms, MAPSTATE_F_RO_COMPAT, &m));
	ATF_REQUIRE_EQ(0, m);
	MT_OK(mapstate_features(ms, MAPSTATE_F_INCOMPAT, &m));
	ATF_REQUIRE_EQ(0, m);
	MT_OK(mapstate_close(ms));
	/* So the older consumer still opens the store. */
	ms = mt_open(&old, 0, 0);
	mt_expect(ms, 0, "k", "v");
	MT_OK(mapstate_close(ms));
	ms = mt_open(&s, MAPSTATE_O_ACTIVATE, 0);
	mt_put(ms, 0, "k2", "v2");
	MT_OK(mapstate_features(ms, MAPSTATE_F_INCOMPAT, &m));
	ATF_REQUIRE_EQ(0x4, m);
	MT_OK(mapstate_features(ms, MAPSTATE_F_RO_COMPAT, &m));
	ATF_REQUIRE_EQ(0x2, m);
	MT_OK(mapstate_close(ms));
	/* Now the older one refuses: a DERIVED store is rebuilt. */
	ms = mt_open(&old, 0, MAPSTATE_REBUILD);
	mt_expect(ms, 0, "k", NULL);
	MT_OK(mapstate_close(ms));
}

ATF_TC_WITHOUT_HEAD(features_primary_eftype);
ATF_TC_BODY(features_primary_eftype, tc)
{
	struct mapstate_schema s, old;
	struct mapstate_stats st;
	struct mapstate *ms;
	int i;

	s = feat_schema(true, MAPSTATE_S_PRIMARY);
	old = feat_schema(false, MAPSTATE_S_PRIMARY);
	ms = mt_open(&s, MAPSTATE_O_CREATE | MAPSTATE_O_ACTIVATE |
	    MAPSTATE_O_WEAK_DURABILITY, 0);
	mt_put(ms, 0, "k", "v");
	MT_OK(mapstate_close(ms));
	/*
	 * Refusals are no starts of the store: more of them than
	 * ms_unclean_max (2) leave it clean, and the newer consumer opens it
	 * without a verify.
	 */
	for (i = 0; i < 3; i++)
		ms = mt_open(&old, MAPSTATE_O_WEAK_DURABILITY, EFTYPE);
	ms = mt_open(&s, MAPSTATE_O_WEAK_DURABILITY, 0);
	MT_OK(mapstate_stats(ms, &st));
	ATF_REQUIRE_EQ(0, st.st_unclean_starts);
	mt_expect(ms, 0, "k", "v");
	MT_OK(mapstate_close(ms));
}

/*
 * Maintenance stamps (7.7, M-4): a compat table written by a newer
 * consumer, then left unmaintained by an older one's commit, reads as
 * stale until it is redone.
 */
ATF_TC_WITHOUT_HEAD(maintenance_stamps);
ATF_TC_BODY(maintenance_stamps, tc)
{
	struct mapstate_schema s = feat_schema(true, 0), old = feat_schema(false,
	    0);
	struct mapstate_view *v;
	struct mapstate_txn *tx;
	struct mapstate *ms;
	const void *p;
	size_t vlen;

	ms = mt_open(&s, MAPSTATE_O_CREATE, 0);
	mt_put(ms, 1, "i", "derived");
	MT_OK(mapstate_close(ms));
	/* A reopen by the same consumer: maintained, served. */
	ms = mt_open(&s, 0, 0);
	ATF_REQUIRE_EQ(MAPSTATE_TS_OK, mapstate_table_state(ms, 1));
	mt_expect(ms, 1, "i", "derived");
	MT_OK(mapstate_close(ms));
	/* The older consumer commits without knowing the table. */
	ms = mt_open(&old, 0, 0);
	mt_put(ms, 0, "k", "old writer");
	MT_OK(mapstate_close(ms));
	ms = mt_open(&s, 0, 0);
	ATF_REQUIRE_EQ(MAPSTATE_TS_ABSENT, mapstate_table_state(ms, 1));
	MT_OK(mapstate_view_alloc(ms, &v));
	MT_OK(mapstate_view_begin(v));
	ATF_REQUIRE_EQ(ESTALE, mapstate_get(v, 1, "i", 1, &p, &vlen));
	mapstate_view_end(v);
	MT_OK(mapstate_txn_begin(ms, &tx));
	ATF_REQUIRE_EQ(ESTALE, mapstate_put(tx, 1, "j", 1, "x", 1));
	MT_OK(mapstate_clear(tx, 1));
	MT_OK(mapstate_put(tx, 1, "j", 1, "redone", 6));
	MT_OK(mapstate_txn_commit(tx));
	ATF_REQUIRE_EQ(MAPSTATE_TS_OK, mapstate_table_state(ms, 1));
	MT_OK(mapstate_view_begin(v));
	ATF_REQUIRE_EQ(ENOENT, mapstate_get(v, 1, "i", 1, &p, &vlen));
	MT_OK(mapstate_get(v, 1, "j", 1, &p, &vlen));
	mapstate_view_end(v);
	mapstate_view_free(v);
	MT_OK(mapstate_close(ms));
	/* Closed after the redo: maintained at the last commit. */
	ms = mt_open(&s, 0, 0);
	ATF_REQUIRE_EQ(MAPSTATE_TS_OK, mapstate_table_state(ms, 1));
	MT_OK(mapstate_close(ms));
}

ATF_TC_WITHOUT_HEAD(layout_change_is_incompat);
ATF_TC_BODY(layout_change_is_incompat, tc)
{
	struct mapstate_table t[1];
	struct mapstate_schema s = mt_schema(0), s2;
	struct mapstate *ms;

	memcpy(t, mt_tables, sizeof(t));
	s.ms_tables = t;
	s.ms_ntables = 1;
	ms = mt_open(&s, MAPSTATE_O_CREATE, 0);
	mt_put(ms, 0, "k", "v");
	MT_OK(mapstate_close(ms));
	s2 = s;
	t[0].mt_val_max = 100;
	ms = mt_open(&s2, 0, MAPSTATE_REBUILD);
	mt_expect(ms, 0, "k", NULL);
	MT_OK(mapstate_close(ms));
}

/* 6.2: PRIMARY on ZFS opens without MAPSTATE_O_WEAK_DURABILITY. */
ATF_TC_WITHOUT_HEAD(primary_on_zfs_opens);
ATF_TC_BODY(primary_on_zfs_opens, tc)
{
	struct mapstate_schema s = mt_schema(MAPSTATE_S_PRIMARY |
	    MAPSTATE_S_DURABLE);
	struct mapstate *ms;

	MT_REQUIRE_ZFS();
	ms = mt_open(&s, MAPSTATE_O_CREATE, 0);
	mt_put(ms, T_KV, "k", "v");
	MT_OK(mapstate_close(ms));
	ms = mt_open(&s, 0, 0);
	mt_expect(ms, T_KV, "k", "v");
	MT_OK(mapstate_close(ms));
}

/*
 * 6.2: DURABLE on ZFS is refused unless the caller states that it checked
 * the dataset's sync property, which the library cannot read (review 1
 * M2).
 */
ATF_TC_WITHOUT_HEAD(durable_on_zfs_needs_sync_checked);
ATF_TC_BODY(durable_on_zfs_needs_sync_checked, tc)
{
	struct mapstate_schema s = mt_schema(MAPSTATE_S_DURABLE);
	struct mapstate *ms;
	int dfd;

	MT_REQUIRE_ZFS();
	dfd = mt_dirfd();
	ATF_REQUIRE_EQ(EOPNOTSUPP, mapstate_open(dfd, &s, MAPSTATE_O_CREATE,
	    &ms));
	ATF_REQUIRE(strstr(mapstate_errdetail(), "SYNC_CHECKED") != NULL);
	ATF_REQUIRE(access(MT_EPOCH, F_OK) != 0);
	MT_OK(mapstate_open(dfd, &s, MAPSTATE_O_CREATE |
	    MAPSTATE_O_SYNC_CHECKED, &ms));
	MT_OK(mapstate_close(ms));
	/* A read-only open commits nothing: no statement (review 2 N2). */
	MT_OK(mapstate_open(dfd, &s, MAPSTATE_O_RDONLY, &ms));
	MT_OK(mapstate_close(ms));
	/* A lazy store needs no statement. */
	s = mt_schema(0);
	MT_OK(mapstate_open(dfd, &s, 0, &ms));
	MT_OK(mapstate_close(ms));
	(void)close(dfd);
}

/*
 * 6.2: PRIMARY off ZFS is refused unless the consumer accepts the UFS
 * promise with MAPSTATE_O_WEAK_DURABILITY.  The store is made on a tmpfs
 * mounted for the case, so the case runs on every tier.
 */
ATF_TC_WITH_CLEANUP(primary_off_zfs_needs_weak);
ATF_TC_HEAD(primary_off_zfs_needs_weak, tc)
{

	atf_tc_set_md_var(tc, "require.user", "root");
}

ATF_TC_BODY(primary_off_zfs_needs_weak, tc)
{
	struct mapstate_schema s = mt_schema(MAPSTATE_S_PRIMARY |
	    MAPSTATE_S_DURABLE);
	struct iovec iov[4];
	struct mapstate *ms;
	int dfd;

	ATF_REQUIRE(mkdir("tmpfs", 0700) == 0);
	iov[0].iov_base = __DECONST(char *, "fstype");
	iov[0].iov_len = sizeof("fstype");
	iov[1].iov_base = __DECONST(char *, "tmpfs");
	iov[1].iov_len = sizeof("tmpfs");
	iov[2].iov_base = __DECONST(char *, "fspath");
	iov[2].iov_len = sizeof("fspath");
	iov[3].iov_base = __DECONST(char *, "tmpfs");
	iov[3].iov_len = sizeof("tmpfs");
	ATF_REQUIRE_MSG(nmount(iov, 4, 0) == 0, "mount tmpfs: %s",
	    strerror(errno));
	dfd = open("tmpfs", O_RDONLY | O_DIRECTORY);
	ATF_REQUIRE(dfd >= 0);
	ATF_REQUIRE_EQ(EOPNOTSUPP, mapstate_open(dfd, &s, MAPSTATE_O_CREATE,
	    &ms));
	ATF_REQUIRE(strstr(mapstate_errdetail(), "WEAK_DURABILITY") != NULL);
	ATF_REQUIRE(faccessat(dfd, MT_EPOCH, F_OK, 0) != 0);
	MT_OK(mapstate_open(dfd, &s, MAPSTATE_O_CREATE |
	    MAPSTATE_O_WEAK_DURABILITY, &ms));
	MT_OK(mapstate_close(ms));
	(void)close(dfd);
}

ATF_TC_CLEANUP(primary_off_zfs_needs_weak, tc)
{

	(void)unmount("tmpfs", MNT_FORCE);
}

ATF_TC_WITHOUT_HEAD(stats_and_verify);
ATF_TC_BODY(stats_and_verify, tc)
{
	struct mapstate_schema s = mt_schema(0);
	struct mapstate_verify_report r;
	struct mapstate_stats st;
	struct mapstate *ms;
	int i;
	char k[16];

	ms = mt_open(&s, MAPSTATE_O_CREATE, 0);
	for (i = 0; i < 50; i++) {
		snprintf(k, sizeof(k), "k%d", i);
		mt_put(ms, T_KV, k, "value");
	}
	frozen_fill(ms, T_FROZEN, 20, "v");
	MT_OK(mapstate_stats(ms, &st));
	ATF_REQUIRE_EQ(51, st.st_commits);
	ATF_REQUIRE(st.st_generation >= 52);
	ATF_REQUIRE(st.st_pages_used > 2);
	ATF_REQUIRE(st.st_map_bytes > 0 && st.st_file_bytes > 0);
	ATF_REQUIRE_EQ(5, st.st_readers_max);	/* ms_readers + 1 */
	ATF_REQUIRE(st.st_depth_max >= 1);
	MT_OK(mapstate_verify(ms, &r));
	ATF_REQUIRE_EQ(0, r.mvr_frozen_bad);
	ATF_REQUIRE(r.mvr_tree_pages > 0);
	MT_OK(mapstate_close(ms));
}

ATF_TC_WITHOUT_HEAD(views_bounded_by_schema);
ATF_TC_BODY(views_bounded_by_schema, tc)
{
	struct mapstate_schema s = mt_schema(0);
	struct mapstate_view *v[5];
	struct mapstate *ms;
	int i;

	ms = mt_open(&s, MAPSTATE_O_CREATE, 0);
	for (i = 0; i < 4; i++) {
		MT_OK(mapstate_view_alloc(ms, &v[i]));
		MT_OK(mapstate_view_begin(v[i]));
	}
	ATF_REQUIRE_EQ(EAGAIN, mapstate_view_alloc(ms, &v[4]));
	ATF_REQUIRE_EQ(EINVAL, mapstate_view_begin(v[0]));
	/* Views remain: close refuses, and the store stays usable. */
	ATF_REQUIRE_EQ(EBUSY, mapstate_close(ms));
	for (i = 0; i < 4; i++)
		mapstate_view_free(v[i]);
	MT_OK(mapstate_close(ms));
}

static int
prefix_cb(const char *s, size_t len, void *arg)
{
	char *out = arg;

	strncat(out, s, len);
	strcat(out, "|");
	return (0);
}

static int
prefix_stop(const char *s, size_t len, void *arg)
{

	(void)s;
	(void)arg;
	return (len == 2 ? 7 : 0);
}

ATF_TC_WITHOUT_HEAD(prefixes);
ATF_TC_BODY(prefixes, tc)
{
	static const struct {
		const char *s;
		const char *want;
	} cases[] = {
		{ "/a/b/c", "/a/b/c|/a/b|/a|/|" },
		{ "/", "/|" },
		{ "//", "//|/|" },
		{ "/a/b/", "/a/b/|/a/b|/a|/|" },
		{ "a//b", "a//b|a|" },
		{ "abc", "abc|" },
		{ "", "" },
	};
	char out[128];
	size_t i;

	for (i = 0; i < nitems(cases); i++) {
		out[0] = '\0';
		MT_OK(mapstate_prefixes(cases[i].s, strlen(cases[i].s), '/',
		    prefix_cb, out));
		ATF_REQUIRE_MSG(strcmp(out, cases[i].want) == 0,
		    "\"%s\": \"%s\", want \"%s\"", cases[i].s, out,
		    cases[i].want);
	}
	ATF_REQUIRE_EQ(7, mapstate_prefixes("/a/b", 4, '/', prefix_stop,
	    NULL));
}

static void
fork_child(void *arg)
{
	struct mapstate *ms = arg;
	struct mapstate_view *v;
	struct mapstate_txn *tx;
	uint32_t tid;

	/* 8.3: the child's copy is dead; every call says EBADF. */
	if (mapstate_view_alloc(ms, &v) != EBADF ||
	    mapstate_txn_begin(ms, &tx) != EBADF ||
	    mapstate_table(ms, "kv", &tid) != EBADF ||
	    mapstate_close(ms) != EBADF)
		_exit(1);
}

ATF_TC_WITHOUT_HEAD(fork_child_is_dead);
ATF_TC_BODY(fork_child_is_dead, tc)
{
	struct mapstate_schema s = mt_schema(0);
	struct mapstate_view *v;
	struct mapstate *ms;
	const void *p;
	size_t vlen;

	ms = mt_open(&s, MAPSTATE_O_CREATE, 0);
	mt_put(ms, T_KV, "k", "v");
	MT_OK(mapstate_view_alloc(ms, &v));
	MT_OK(mapstate_view_begin(v));
	mt_in_child(fork_child, ms);
	/* A view the child inherited is dead there too. */
	{
		pid_t pid;
		int status;

		pid = fork();
		ATF_REQUIRE(pid >= 0);
		if (pid == 0)
			_exit(mapstate_get(v, T_KV, "k", 1, &p, &vlen) ==
			    EBADF ? 0 : 1);
		ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
		ATF_REQUIRE(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	}
	/* The parent is unaffected. */
	MT_OK(mapstate_get(v, T_KV, "k", 1, &p, &vlen));
	mapstate_view_end(v);
	mapstate_view_free(v);
	mt_put(ms, T_KV, "k2", "v2");
	MT_OK(mapstate_close(ms));
}

ATF_TC_WITHOUT_HEAD(rdonly_open);
ATF_TC_BODY(rdonly_open, tc)
{
	struct mapstate_schema s = mt_schema(0);
	struct mapstate_writer *w;
	struct mapstate_txn *tx;
	struct mapstate *ms;
	uint8_t before[EPT_SIZE], after[EPT_SIZE];

	ms = mt_open(&s, MAPSTATE_O_CREATE, 0);
	mt_put(ms, T_KV, "k", "v");
	MT_OK(mapstate_close(ms));
	mt_epoch_read(before);
	ms = mt_open(&s, MAPSTATE_O_RDONLY, 0);
	mt_expect(ms, T_KV, "k", "v");
	ATF_REQUIRE_EQ(EROFS, mapstate_txn_begin(ms, &tx));
	ATF_REQUIRE_EQ(EROFS, mapstate_writer_start(ms, NULL, NULL, &w));
	MT_OK(mapstate_close(ms));
	/* A read-only open writes no epoch. */
	mt_epoch_read(after);
	ATF_REQUIRE(memcmp(before, after, EPT_SIZE) == 0);
}

/*
 * mapstate_open_stored(): the tables come from the store, in the order of
 * their names, with their definitions; reads work; nothing is written; a
 * write open is refused; a store held by an instance gives EWOULDBLOCK
 * with MAPSTATE_O_NOWAIT.
 */
ATF_TC_WITHOUT_HEAD(open_stored_tables);
ATF_TC_BODY(open_stored_tables, tc)
{
	struct mapstate_schema s = mt_schema(0);
	struct mapstate_table t;
	struct mapstate_txn *tx;
	struct mapstate *ms, *held;
	uint8_t before[EPT_SIZE], after[EPT_SIZE];
	const char *prev;
	uint32_t i, tid;
	pid_t pid;
	int dfd, ready[2], release[2], status;
	char c;

	ms = mt_open(&s, MAPSTATE_O_CREATE, 0);
	mt_put(ms, T_KV, "k", "v");
	frozen_fill(ms, T_FROZEN, 10, "z");
	MT_OK(mapstate_close(ms));
	mt_epoch_read(before);
	dfd = mt_dirfd();
	ATF_REQUIRE_EQ(EINVAL, mapstate_open_stored(dfd, MT_NAME, 0, &ms));
	ATF_REQUIRE_EQ(EINVAL, mapstate_open_stored(dfd, MT_NAME,
	    MAPSTATE_O_RDONLY | MAPSTATE_O_CREATE, &ms));
	MT_OK(mapstate_open_stored(dfd, MT_NAME, MAPSTATE_O_RDONLY, &ms));
	ATF_REQUIRE_EQ(T_NTABLES, mapstate_table_count(ms));
	prev = "";
	for (i = 0; i < T_NTABLES; i++) {
		MT_OK(mapstate_table_info(ms, i, &t));
		ATF_REQUIRE_MSG(strcmp(prev, t.mt_name) < 0,
		    "tables not in name order: %s after %s", t.mt_name, prev);
		prev = t.mt_name;
		MT_OK(mapstate_table(ms, t.mt_name, &tid));
		ATF_REQUIRE_EQ(i, tid);
		ATF_REQUIRE_EQ(MAPSTATE_TS_OK, mapstate_table_state(ms, i));
	}
	ATF_REQUIRE_EQ(EINVAL, mapstate_table_info(ms, T_NTABLES, &t));
	MT_OK(mapstate_table(ms, "kv", &tid));
	MT_OK(mapstate_table_info(ms, tid, &t));
	ATF_REQUIRE(t.mt_kind == mt_tables[T_KV].mt_kind &&
	    t.mt_key_max == mt_tables[T_KV].mt_key_max &&
	    t.mt_val_max == mt_tables[T_KV].mt_val_max &&
	    t.mt_max_entries == mt_tables[T_KV].mt_max_entries);
	mt_expect(ms, tid, "k", "v");
	MT_OK(mapstate_table(ms, "frozen", &tid));
	mt_expect(ms, tid, "key00003", "z-3");
	ATF_REQUIRE_EQ(EROFS, mapstate_txn_begin(ms, &tx));
	MT_OK(mapstate_close(ms));
	mt_epoch_read(after);
	ATF_REQUIRE(memcmp(before, after, EPT_SIZE) == 0);

	/*
	 * An instance in another process holds the store (in this process
	 * the open would be EBUSY: the store is already open here).
	 */
	ATF_REQUIRE(pipe(ready) == 0 && pipe(release) == 0);
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		MT_CHILD_OK(mapstate_open(dfd, &s, 0, &held));
		if (write(ready[1], "r", 1) != 1 ||
		    read(release[0], &c, 1) != 1)
			_exit(2);
		MT_CHILD_OK(mapstate_close(held));
		_exit(0);
	}
	ATF_REQUIRE(read(ready[0], &c, 1) == 1);
	ATF_REQUIRE_EQ(EWOULDBLOCK, mapstate_open_stored(dfd, MT_NAME,
	    MAPSTATE_O_RDONLY | MAPSTATE_O_NOWAIT, &ms));
	ATF_REQUIRE(write(release[1], "g", 1) == 1);
	ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
	ATF_REQUIRE_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "holder status %#x", status);
	(void)close(dfd);
}

/*
 * L1b review 1 H-1: mapstate_open_stored() takes none of the ladder's
 * short cuts.  It verifies every store by pread, refuses one only when
 * no snapshot passes, never writes the epoch or the data file, and
 * reports what a consumer would decide.
 */
static void
stored_crash_child(void *arg __unused)
{
	struct mapstate_schema s = mt_schema(0);
	struct mapstate *ms;
	int dfd;

	dfd = open(".", O_RDONLY | O_DIRECTORY);
	MT_CHILD_OK(mapstate_open(dfd, &s, 0, &ms));
	MT_CHILD_OK(mt_child_put(ms, "k", "after"));
	/* No close: the service crashes. */
}

/* Open stored, read k, and require the store's files unchanged. */
static void
stored_open_unchanged(const char *want_verdict, const char *want_k)
{
	uint8_t eb[EPT_SIZE], ea[EPT_SIZE];
	struct mapstate *ms;
	uint8_t *db, *da;
	size_t dbl, dal;
	uint32_t tid;
	int dfd;

	mt_epoch_read(eb);
	mt_file(MT_DATA, &db, &dbl);
	dfd = mt_dirfd();
	MT_OK(mapstate_open_stored(dfd, MT_NAME, MAPSTATE_O_RDONLY, &ms));
	ATF_REQUIRE_MSG(strstr(mapstate_stored_verdict(ms), want_verdict) !=
	    NULL, "verdict \"%s\", want \"%s\"", mapstate_stored_verdict(ms),
	    want_verdict);
	MT_OK(mapstate_table(ms, "kv", &tid));
	mt_expect(ms, tid, "k", want_k);
	MT_OK(mapstate_close(ms));
	(void)close(dfd);
	mt_epoch_read(ea);
	ATF_REQUIRE_MSG(memcmp(eb, ea, EPT_SIZE) == 0,
	    "the stored open wrote the epoch file");
	mt_file(MT_DATA, &da, &dal);
	ATF_REQUIRE_MSG(dbl == dal && memcmp(db, da, dbl) == 0,
	    "the stored open wrote the data file");
	free(db);
	free(da);
}

ATF_TC_WITHOUT_HEAD(open_stored_unclean_verifies);
ATF_TC_BODY(open_stored_unclean_verifies, tc)
{
	struct mapstate_schema s = mt_schema(0);
	struct mapstate *ms;

	ms = mt_open(&s, MAPSTATE_O_CREATE, 0);
	mt_put(ms, T_KV, "k", "before");
	MT_OK(mapstate_close(ms));
	mt_in_child(stored_crash_child, NULL);
	stored_open_unchanged("not closed in order", "after");
	/* Twice: the unclean count is the store's, not the tool's. */
	stored_open_unchanged("not closed in order", "after");
}

ATF_TC_WITHOUT_HEAD(open_stored_unclean_other_boot_unordered);
ATF_TC_BODY(open_stored_unclean_other_boot_unordered, tc)
{
	struct mapstate_schema s = mt_schema(0);
	struct mapstate *ms;
	uint8_t b[EPT_SIZE];

	ms = mt_open(&s, MAPSTATE_O_CREATE, 0);
	mt_put(ms, T_KV, "k", "before");
	MT_OK(mapstate_close(ms));
	mt_in_child(stored_crash_child, NULL);
	/* Another boot, recorded on UFS: no write order to rely on. */
	mt_epoch_read(b);
	b[EPT_BOOTID] ^= 0xff;
	memset(b + EPT_FSTYPE, 0, EPT_UNCLEAN - EPT_FSTYPE);
	memcpy(b + EPT_FSTYPE, "ufs", 3);
	mt_epoch_write(b, true);
	stored_open_unchanged("a DERIVED consumer would rebuild it", "after");
}

/*
 * A store whose epoch says it was closed in order, with damage the open
 * ladder of a consumer does not look for before it maps the store: the
 * stored open verifies it anyway and refuses it, instead of serving it
 * to reads through the mapping (a live table's leaf page).  The same for
 * damage on ms.meta's own page, which the pread of its header finds.
 */
#define	LIVE_MARKER	"LIVE-VALUE-MARKER"

static void
stored_refuses_damage(const void *marker, size_t mlen)
{
	struct mapstate_schema s = mt_schema(0);
	struct mapstate *ms;
	int dfd;

	ms = mt_open(&s, MAPSTATE_O_CREATE, 0);
	mt_put(ms, T_KV, "k", LIVE_MARKER);
	MT_OK(mapstate_close(ms));
	mt_damage_pages(marker, mlen);
	dfd = mt_dirfd();
	ATF_REQUIRE_EQ_MSG(EINTEGRITY, mapstate_open_stored(dfd, MT_NAME,
	    MAPSTATE_O_RDONLY, &ms), "%s", mapstate_errdetail());
	ATF_REQUIRE(strstr(mapstate_errdetail(), "verify failed") != NULL);
	(void)close(dfd);
}

ATF_TC_WITHOUT_HEAD(open_stored_clean_damaged_table);
ATF_TC_BODY(open_stored_clean_damaged_table, tc)
{

	stored_refuses_damage(LIVE_MARKER, strlen(LIVE_MARKER));
}

ATF_TC_WITHOUT_HEAD(open_stored_clean_damaged_meta);
ATF_TC_BODY(open_stored_clean_damaged_meta, tc)
{

	stored_refuses_damage("MAPSTAT", sizeof("MAPSTAT"));
}

/*
 * L1b review 2 L-A: the stored verdict names what a consumer would do in
 * the cases it left out or misstated.
 */
static void
verdict_has(const char *want)
{
	struct mapstate *ms;
	int dfd;

	dfd = mt_dirfd();
	MT_OK(mapstate_open_stored(dfd, MT_NAME, MAPSTATE_O_RDONLY, &ms));
	ATF_REQUIRE_MSG(strstr(mapstate_stored_verdict(ms), want) != NULL,
	    "verdict \"%s\", want \"%s\"", mapstate_stored_verdict(ms), want);
	MT_OK(mapstate_close(ms));
	(void)close(dfd);
}

/*
 * Damage the root page of the free-page tree the newest meta names: a
 * page a clean consumer's open never reads, only the verify does.
 */
static void
damage_latest_free_root(void)
{
	uint8_t m0[256], m1[256], *m;
	uint64_t t0, t1, root;
	size_t psize = (size_t)getpagesize();
	uint16_t flags;
	int fd;

	fd = open(MT_DATA, O_RDWR);
	ATF_REQUIRE(fd >= 0);
	ATF_REQUIRE(pread(fd, m0, sizeof(m0), 0) == sizeof(m0));
	ATF_REQUIRE(pread(fd, m1, sizeof(m1), (off_t)psize) == sizeof(m1));
	memcpy(&t0, m0 + MM_TXNID, 8);
	memcpy(&t1, m1 + MM_TXNID, 8);
	m = t0 > t1 ? m0 : m1;
	memcpy(&root, m + MM_DBS + DB_ROOT, 8);	/* FREE_DBI is 0 */
	ATF_REQUIRE_MSG(root > 1 && root != UINT64_MAX, "no free-page tree");
	flags = 0;
	ATF_REQUIRE(pwrite(fd, &flags, 2, (off_t)(root * psize + PG_FLAGS)) ==
	    2);
	(void)close(fd);
}

/* Closed in order, the latest snapshot damaged: the trusting consumer. */
ATF_TC_WITHOUT_HEAD(verdict_clean_latest_damaged);
ATF_TC_BODY(verdict_clean_latest_damaged, tc)
{
	struct mapstate_schema s = mt_schema(0);
	struct mapstate *ms;
	int i;

	ms = mt_open(&s, MAPSTATE_O_CREATE, 0);
	/* Commits that free pages, so the free-page tree has a root. */
	for (i = 0; i < 4; i++)
		mt_put(ms, T_KV, "k", i % 2 == 0 ? "even" : "odd");
	MT_OK(mapstate_close(ms));
	damage_latest_free_root();
	verdict_has("a consumer that trusts the clean mark maps the latest "
	    "one");
}

/* The epoch says clean, the store's header disagrees. */
ATF_TC_WITHOUT_HEAD(verdict_clean_mark_disagrees);
ATF_TC_BODY(verdict_clean_mark_disagrees, tc)
{
	struct mapstate_schema s = mt_schema(0);
	struct mapstate *ms;
	uint8_t e[EPT_SIZE];

	ms = mt_open(&s, MAPSTATE_O_CREATE, 0);
	mt_put(ms, T_KV, "k", "v");
	MT_OK(mapstate_close(ms));
	mt_epoch_read(e);
	/* Another clean run's sequence: clean, but not the store's mark. */
	le64enc(e + EPT_OPEN, le64dec(e + EPT_OPEN) + 1);
	le64enc(e + EPT_CLEAN, le64dec(e + EPT_OPEN));
	mt_epoch_write(e, true);
	verdict_has("the epoch and the store disagree on the clean mark");
}

/*
 * L1c review 1 L-7: a clean epoch, but the read of the header in ms.meta
 * finds damage (the latest commit's copy; the previous snapshot's is
 * whole, so the stored open is served from it).
 */
ATF_TC_WITHOUT_HEAD(verdict_header_damage_needs_verify);
ATF_TC_BODY(verdict_header_damage_needs_verify, tc)
{
	struct mapstate_schema s = mt_schema(0);
	struct mapstate *ms;

	ms = mt_open(&s, MAPSTATE_O_CREATE, 0);
	frozen_fill(ms, T_FROZEN, 10, "y");
	frozen_fill(ms, T_FROZEN, 10, "z");
	MT_OK(mapstate_close(ms));
	mt_damage_latest_node("hdr");
	verdict_has("the header read found damage: a consumer would verify "
	    "it");
}

ATF_TC_WITHOUT_HEAD(anon_store);
ATF_TC_BODY(anon_store, tc)
{
	struct mapstate_schema s = mt_schema(MAPSTATE_S_DURABLE);
	struct mapstate *ms, *ms2;

	MT_OK(mapstate_open_anon(&s, &ms));
	/* Anonymous stores share no name: two at once. */
	MT_OK(mapstate_open_anon(&s, &ms2));
	mt_put(ms, T_KV, "k", "anon");
	mt_put(ms, T_EVICT, "e", "x");
	frozen_fill(ms, T_FROZEN, 10, "z");
	mt_expect(ms, T_KV, "k", "anon");
	mt_expect(ms, T_FROZEN, "key00003", "z-3");
	mt_expect(ms2, T_KV, "k", NULL);
	MT_OK(mapstate_sync(ms));
	MT_OK(mapstate_close(ms2));
	MT_OK(mapstate_close(ms));
	/* Nothing in the working directory. */
	ATF_REQUIRE(access(MT_EPOCH, F_OK) != 0 && access(MT_NAME, F_OK) != 0);
}

/*
 * 8.3, L1: the data map is MADV_NOCORE.  A child writes a marker into the
 * store, so this process holds it only in the map; gcore(1) of this
 * process must not contain it.  The positive control is a second marker
 * copied out of the map into the heap, which the core must contain.
 */
ATF_TC(core_excludes_the_store);
ATF_TC_HEAD(core_excludes_the_store, tc)
{

	atf_tc_set_md_var(tc, "require.progs", "/usr/bin/gcore");
}

static void
core_child(void *arg)
{
	struct mapstate_schema *s = arg;
	struct mapstate_txn *tx;
	struct mapstate *ms;
	char m[48];
	int dfd;

	dfd = open(".", O_RDONLY | O_DIRECTORY);
	MT_CHILD_OK(mapstate_open(dfd, s, MAPSTATE_O_CREATE, &ms));
	MT_CHILD_OK(mapstate_txn_begin(ms, &tx));
	/* Built at run time, so the test binary does not contain it. */
	snprintf(m, sizeof(m), "%s-%s-%d", "STORE", "ONLY", 4711);
	MT_CHILD_OK(mapstate_put(tx, T_KV, "only", 4, m, strlen(m)));
	snprintf(m, sizeof(m), "%s-%s-%d", "COPIED", "OUT", 4712);
	MT_CHILD_OK(mapstate_put(tx, T_KV, "copy", 4, m, strlen(m)));
	MT_CHILD_OK(mapstate_txn_commit(tx));
	MT_CHILD_OK(mapstate_close(ms));
}

ATF_TC_BODY(core_excludes_the_store, tc)
{
	struct mapstate_schema s = mt_schema(0);
	struct mapstate_view *v;
	struct mapstate *ms;
	char copy[64], pid[16], m1[48], m2[48];
	const void *p;
	size_t vlen;
	pid_t child;
	int status;

	mt_in_child(core_child, &s);
	ms = mt_open(&s, 0, 0);
	MT_OK(mapstate_view_alloc(ms, &v));
	MT_OK(mapstate_view_begin(v));
	MT_OK(mapstate_get(v, T_KV, "only", 4, &p, &vlen));
	MT_OK(mapstate_get_copy(v, T_KV, "copy", 4, copy, sizeof(copy),
	    &vlen));
	snprintf(pid, sizeof(pid), "%d", (int)getpid());
	child = fork();
	ATF_REQUIRE(child >= 0);
	if (child == 0) {
		int efd;

		efd = open("gcore.err", O_WRONLY | O_CREAT | O_TRUNC, 0600);
		if (efd >= 0)
			(void)dup2(efd, STDERR_FILENO);
		execl("/usr/bin/gcore", "gcore", "-c", "self.core", pid,
		    (char *)NULL);
		_exit(127);
	}
	ATF_REQUIRE(waitpid(child, &status, 0) == child);
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		char err[256];
		ssize_t n;
		int efd;

		n = -1;
		if ((efd = open("gcore.err", O_RDONLY)) >= 0) {
			n = read(efd, err, sizeof(err) - 1);
			(void)close(efd);
		}
		err[n > 0 ? n : 0] = '\0';
		/* An ATF reason is one line. */
		err[strcspn(err, "\n")] = '\0';
		atf_tc_fail("gcore status %#x: %s", status, err);
	}
	snprintf(m1, sizeof(m1), "%s-%s-%d", "STORE", "ONLY", 4711);
	snprintf(m2, sizeof(m2), "%s-%s-%d", "COPIED", "OUT", 4712);
	ATF_REQUIRE_MSG(find_in_file("self.core", m2, strlen(m2)) >= 0,
	    "the control marker is not in the core");
	ATF_REQUIRE_MSG(find_in_file("self.core", m1, strlen(m1)) < 0,
	    "the core holds the store's bytes");
	mapstate_view_end(v);
	mapstate_view_free(v);
	MT_OK(mapstate_close(ms));
}

/*
 * 8.3, L1 again, for the kernel's own core (review 1 L8): a serving child
 * aborts; its core must hold the control marker it copied out and not
 * the store's bytes.
 */
ATF_TC_WITHOUT_HEAD(kernel_core_excludes_the_store);
ATF_TC_BODY(kernel_core_excludes_the_store, tc)
{
	struct mapstate_schema s = mt_schema(0);
	char pattern[MAXPATHLEN], path[MAXPATHLEN], m1[48], m2[48];
	const char *c;
	size_t len, o;
	pid_t child;
	int status, on, compress;

	len = sizeof(on);
	ATF_REQUIRE(sysctlbyname("kern.coredump", &on, &len, NULL, 0) == 0);
	ATF_REQUIRE_MSG(on != 0, "kern.coredump is 0: no core to examine");
	len = sizeof(compress);
	if (sysctlbyname("kern.compress_user_cores", &compress, &len, NULL,
	    0) == 0)
		ATF_REQUIRE_MSG(compress == 0,
		    "kern.compress_user_cores is set: the core is compressed");
	len = sizeof(pattern);
	ATF_REQUIRE(sysctlbyname("kern.corefile", pattern, &len, NULL,
	    0) == 0);
	mt_in_child(core_child, &s);
	child = fork();
	ATF_REQUIRE(child >= 0);
	if (child == 0) {
		struct rlimit rl = { RLIM_INFINITY, RLIM_INFINITY };
		struct mapstate_view *v;
		struct mapstate *ms;
		char copy[64];
		const void *p;
		size_t vlen;
		int dfd;

		dfd = open(".", O_RDONLY | O_DIRECTORY);
		if (setrlimit(RLIMIT_CORE, &rl) != 0)
			_exit(2);
		MT_CHILD_OK(mapstate_open(dfd, &s, 0, &ms));
		MT_CHILD_OK(mapstate_view_alloc(ms, &v));
		MT_CHILD_OK(mapstate_view_begin(v));
		/* In the map only; and a copy on the stack. */
		MT_CHILD_OK(mapstate_get(v, T_KV, "only", 4, &p, &vlen));
		MT_CHILD_OK(mapstate_get_copy(v, T_KV, "copy", 4, copy,
		    sizeof(copy), &vlen));
		abort();
	}
	ATF_REQUIRE(waitpid(child, &status, 0) == child);
	ATF_REQUIRE_MSG(WIFSIGNALED(status) && WCOREDUMP(status),
	    "child status %#x: no core", status);
	/*
	 * kern.corefile, for %N (the command name), %P, %U and %%.  A
	 * strlcpy() or snprintf() result is the length it wanted, so o is
	 * checked after every step: an expansion that does not fit fails.
	 */
	for (c = pattern, o = 0; *c != '\0'; c++) {
		if (o >= sizeof(path) - 1)
			atf_tc_fail("kern.corefile \"%s\" expands past %zu "
			    "bytes", pattern, sizeof(path) - 1);
		if (*c != '%') {
			path[o++] = *c;
			continue;
		}
		switch (*++c) {
		case 'N':
			o += strlcpy(path + o, getprogname(), sizeof(path) - o);
			break;
		case 'P':
			o += snprintf(path + o, sizeof(path) - o, "%d",
			    (int)child);
			break;
		case 'U':
			o += snprintf(path + o, sizeof(path) - o, "%u",
			    (unsigned)getuid());
			break;
		case '%':
			path[o++] = '%';
			break;
		default:
			atf_tc_fail("kern.corefile \"%s\": %%%c not handled",
			    pattern, *c);
		}
	}
	if (o >= sizeof(path))
		atf_tc_fail("kern.corefile \"%s\" expands past %zu bytes",
		    pattern, sizeof(path) - 1);
	path[o] = '\0';
	snprintf(m1, sizeof(m1), "%s-%s-%d", "STORE", "ONLY", 4711);
	snprintf(m2, sizeof(m2), "%s-%s-%d", "COPIED", "OUT", 4712);
	ATF_REQUIRE_MSG(find_in_file(path, m2, strlen(m2)) >= 0,
	    "the control marker is not in the core %s", path);
	ATF_REQUIRE_MSG(find_in_file(path, m1, strlen(m1)) < 0,
	    "the core %s holds the store's bytes", path);
	(void)unlink(path);
}

/*
 * 8.3 (review 1 M1, review 2 N1): a child forked without exec does not keep
 * the store's single-instance lock.  The serving process crashes while its
 * child lives on; the next instance must not wait for the child.  The epoch
 * descriptor is close-on-fork, so this holds for fork(2) and for _Fork(2),
 * which runs no atfork handler.
 */
static void
fork_child_lock_case(pid_t (*forker)(void))
{
	struct mapstate_schema s = mt_schema(0);
	struct mapstate *ms;
	pid_t a;
	int hold[2], status, fd;

	ATF_REQUIRE(pipe(hold) == 0);
	a = fork();
	ATF_REQUIRE(a >= 0);
	if (a == 0) {
		struct mapstate_txn *tx;
		struct mapstate *cms;
		char c;
		int dfd;

		dfd = open(".", O_RDONLY | O_DIRECTORY);
		MT_CHILD_OK(mapstate_open(dfd, &s, MAPSTATE_O_CREATE, &cms));
		MT_CHILD_OK(mapstate_txn_begin(cms, &tx));
		MT_CHILD_OK(mapstate_put(tx, T_KV, "k", 1, "v", 1));
		MT_CHILD_OK(mapstate_txn_commit(tx));
		if (forker() == 0) {
			/* A helper that lives on: until the test is done. */
			(void)close(hold[1]);
			(void)read(hold[0], &c, 1);
			_exit(0);
		}
		_exit(0);		/* the service crashes */
	}
	(void)close(hold[0]);
	ATF_REQUIRE(waitpid(a, &status, 0) == a);
	ATF_REQUIRE(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	/* The helper still runs; the lock must be free (one check). */
	fd = open(MT_EPOCH, O_RDWR);
	ATF_REQUIRE(fd >= 0);
	ATF_REQUIRE_MSG(flock(fd, LOCK_EX | LOCK_NB) == 0,
	    "the forked helper holds the store's lock: %s", strerror(errno));
	(void)close(fd);
	ms = mt_open(&s, 0, 0);
	mt_expect(ms, T_KV, "k", "v");
	MT_OK(mapstate_close(ms));
	(void)close(hold[1]);		/* the helper ends */
}

ATF_TC_WITHOUT_HEAD(fork_child_releases_instance_lock);
ATF_TC_BODY(fork_child_releases_instance_lock, tc)
{

	fork_child_lock_case(fork);
}

/* _Fork(2) runs no atfork handler: only O_CLOFORK keeps the lock out. */
ATF_TC_WITHOUT_HEAD(raw_fork_child_releases_instance_lock);
ATF_TC_BODY(raw_fork_child_releases_instance_lock, tc)
{

	fork_child_lock_case(_Fork);
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, schema_refusals);
	ATF_TP_ADD_TC(tp, create_reopen_close);
	ATF_TP_ADD_TC(tp, double_open_ebusy);
	ATF_TP_ADD_TC(tp, live_put_get_del);
	ATF_TP_ADD_TC(tp, evict_oldest_insert);
	ATF_TP_ADD_TC(tp, multi_values_and_bound);
	ATF_TP_ADD_TC(tp, textkey_long_keys);
	ATF_TP_ADD_TC(tp, u64_order_and_iter);
	ATF_TP_ADD_TC(tp, crc_mismatch_is_a_miss);
	ATF_TP_ADD_TC(tp, get_copy_alignment);
	ATF_TP_ADD_TC(tp, frozen_build_lookup_replace);
	ATF_TP_ADD_TC(tp, frozen_dedupe);
	ATF_TP_ADD_TC(tp, frozen_deterministic_image);
	ATF_TP_ADD_TC(tp, frozen_empty_and_clear);
	ATF_TP_ADD_TC(tp, frozen_old_image_until_view_end);
	ATF_TP_ADD_TC(tp, map_full_keeps_old_tables);
	ATF_TP_ADD_TC(tp, frozen_bytes_bound);
	ATF_TP_ADD_TC(tp, source_manifest);
	ATF_TP_ADD_TC(tp, features_need_activate);
	ATF_TP_ADD_TC(tp, features_primary_eftype);
	ATF_TP_ADD_TC(tp, maintenance_stamps);
	ATF_TP_ADD_TC(tp, layout_change_is_incompat);
	ATF_TP_ADD_TC(tp, primary_on_zfs_opens);
	ATF_TP_ADD_TC(tp, durable_on_zfs_needs_sync_checked);
	ATF_TP_ADD_TC(tp, primary_off_zfs_needs_weak);
	ATF_TP_ADD_TC(tp, stats_and_verify);
	ATF_TP_ADD_TC(tp, views_bounded_by_schema);
	ATF_TP_ADD_TC(tp, prefixes);
	ATF_TP_ADD_TC(tp, fork_child_is_dead);
	ATF_TP_ADD_TC(tp, rdonly_open);
	ATF_TP_ADD_TC(tp, open_stored_tables);
	ATF_TP_ADD_TC(tp, open_stored_unclean_verifies);
	ATF_TP_ADD_TC(tp, open_stored_unclean_other_boot_unordered);
	ATF_TP_ADD_TC(tp, open_stored_clean_damaged_table);
	ATF_TP_ADD_TC(tp, open_stored_clean_damaged_meta);
	ATF_TP_ADD_TC(tp, verdict_clean_latest_damaged);
	ATF_TP_ADD_TC(tp, verdict_clean_mark_disagrees);
	ATF_TP_ADD_TC(tp, verdict_header_damage_needs_verify);
	ATF_TP_ADD_TC(tp, anon_store);
	ATF_TP_ADD_TC(tp, core_excludes_the_store);
	ATF_TP_ADD_TC(tp, kernel_core_excludes_the_store);
	ATF_TP_ADD_TC(tp, fork_child_releases_instance_lock);
	ATF_TP_ADD_TC(tp, raw_fork_child_releases_instance_lock);
	return (atf_no_error());
}
