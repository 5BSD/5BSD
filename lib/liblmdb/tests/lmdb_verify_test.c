/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

/*
 * Pins for the pread verifier and reader of libprivatelmdb (local patch
 * L0-3, mapped-state library slice L0): mdb_env_verify_fd() passes every
 * database shape LMDB writes and both snapshots, fails hand-corrupted pages
 * with the right reason, and agrees with MDB_PREVSNAPSHOT;
 * mdb_env_read_fd() reads what LMDB wrote.
 */

#include <sys/param.h>
#include <sys/mman.h>
#include <sys/stat.h>

#include <atf-c.h>
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "lmdb_test.h"

/*
 * The LMDB 1.0 data file (MDB_DATA_VERSION 3) as mdb.c lays it out.  The
 * corruption cases write into it at these offsets, so they also pin the
 * format the verifier reads.  pgno_t, txnid_t and mdb_size_t are size_t.
 */
#define	SZ		sizeof(size_t)
#define	PG_PGNO		0			/* mp_pgno */
#define	PG_TXNID	SZ			/* mp_txnid */
#define	PG_FLAGS	(2 * SZ + 2)		/* mp_flags */
#define	PG_PAGES	(2 * SZ + 4)		/* mp_pages (overflow) */
#define	PG_LOWER	(2 * SZ + 4)		/* mp_lower */
#define	PG_PTRS		(2 * SZ + 8)		/* PAGEHDRSZ: mp_ptrs[] */
#define	P_META_		0x08
#define	MM_MAGIC	PG_PTRS			/* MDB_meta follows the header */
#define	MM_VERSION	(MM_MAGIC + 4)
#define	MM_MAPSIZE	(PG_PTRS + 8 + sizeof(void *))
#define	MM_DBS		(PG_PTRS + 8 + sizeof(void *) + SZ)
#define	DB_SIZE		(8 + 5 * SZ)		/* MDB_db */
#define	DB_FLAGS	4
#define	DB_DEPTH	6
#define	DB_ENTRIES	(8 + 3 * SZ)
#define	DB_ROOT		(8 + 4 * SZ)
#define	MM_LAST		(MM_DBS + 2 * DB_SIZE)
#define	MM_TXNID	(MM_DBS + 2 * DB_SIZE + SZ)
#define	FREE_DBI_	0
#define	MAIN_DBI_	1
#define	NODE_HDR	8			/* NODESIZE */
#define	F_BIGDATA_	0x01
#define	MDB_ENCRYPT_	0x2000

struct node_hdr {
	uint16_t	lo, hi, flags, ksize;
};

#define	COPY		"copy.mdb"

static void
rd(int fd, off_t off, void *buf, size_t len)
{
	ATF_REQUIRE_EQ(pread(fd, buf, len, off), (ssize_t)len);
}

static void
wr(int fd, off_t off, const void *buf, size_t len)
{
	ATF_REQUIRE_EQ(pwrite(fd, buf, len, off), (ssize_t)len);
}

static size_t
rd_size(int fd, off_t off)
{
	size_t v;

	rd(fd, off, &v, sizeof(v));
	return (v);
}

static void
wr_size(int fd, off_t off, size_t v)
{
	wr(fd, off, &v, sizeof(v));
}

static unsigned int
db_depth(int fd, off_t db)
{
	uint16_t depth;

	rd(fd, db + DB_DEPTH, &depth, sizeof(depth));
	return (depth);
}

/* Offset of the newer meta's record of database dbi. */
static off_t
latest_db(int fd, unsigned int psize, int dbi)
{
	off_t m = rd_size(fd, MM_TXNID) < rd_size(fd, psize + MM_TXNID) ?
	    psize : 0;

	return (m + MM_DBS + dbi * DB_SIZE);
}

/* The node of leaf page \b leaf whose key is \b key (\b klen bytes). */
static off_t
find_node(int fd, off_t leaf, const void *key, size_t klen)
{
	struct node_hdr n;
	uint16_t lower, ptr;
	char kb[64];
	unsigned int i;

	ATF_REQUIRE(klen <= sizeof(kb));
	rd(fd, leaf + PG_LOWER, &lower, sizeof(lower));
	for (i = 0; i < lower / 2u; i++) {
		rd(fd, leaf + PG_PTRS + 2 * i, &ptr, sizeof(ptr));
		rd(fd, leaf + PG_PTRS + ptr, &n, sizeof(n));
		if (n.ksize != klen)
			continue;
		rd(fd, leaf + PG_PTRS + ptr + NODE_HDR, kb, klen);
		if (memcmp(kb, key, klen) == 0)
			return (leaf + PG_PTRS + ptr);
	}
	atf_tc_fail("no node for the key");
}

/* Node 0 of the latest free database's root, which must be its only leaf:
 * an inline record (an 8-byte txnid key, then the IDL). */
static off_t
free_rec(int fd, unsigned int psize, struct node_hdr *n)
{
	off_t free_db, leaf, rec;
	uint16_t ptr;

	free_db = latest_db(fd, psize, FREE_DBI_);
	ATF_REQUIRE_EQ(db_depth(fd, free_db), 1);
	ATF_REQUIRE(rd_size(fd, free_db + DB_ENTRIES) > 0);
	leaf = (off_t)rd_size(fd, free_db + DB_ROOT) * psize;
	rd(fd, leaf + PG_PTRS, &ptr, sizeof(ptr));
	rec = leaf + PG_PTRS + ptr;
	rd(fd, rec, n, sizeof(*n));
	ATF_REQUIRE_EQ(n->flags, 0);
	ATF_REQUIRE_EQ(n->ksize, SZ);
	return (rec);
}

/* Copy LT_DATA to COPY; return a read-write descriptor of the copy. */
static int
copy_data(void)
{
	char buf[65536];
	ssize_t n;
	int in, out;

	ATF_REQUIRE((in = open(LT_DATA, O_RDONLY)) >= 0);
	ATF_REQUIRE((out = open(COPY, O_RDWR | O_CREAT | O_TRUNC, 0600)) >= 0);
	while ((n = read(in, buf, sizeof(buf))) > 0)
		ATF_REQUIRE_EQ(write(out, buf, n), n);
	ATF_REQUIRE_EQ(n, 0);
	close(in);
	return (out);
}

/* Verify the copy, expecting reason \b want (MDB_VERIFY_OK for a pass). */
static void
expect(int fd, unsigned int meta, int want, MDB_verify_report *r)
{
	int rc;

	rc = mdb_env_verify_fd(fd, 0, meta, r);
	printf("verify %s: %s reason %d pgno %jd\n",
	    meta == MDB_VERIFY_META_LATEST ? "latest" : "prev",
	    rc ? mdb_strerror(rc) : "ok", r->mvr_reason,
	    (intmax_t)r->mvr_pgno);
	ATF_REQUIRE_EQ_MSG(rc, want == MDB_VERIFY_OK ? 0 : MDB_CORRUPTED,
	    "%s", mdb_strerror(rc));
	ATF_REQUIRE_EQ(r->mvr_reason, want);
}

/*
 * The small environment of the corruption cases: 40 keys and a named
 * database "big" in the main database (one leaf), a value in "big" that
 * takes overflow pages, and enough commits to leave freelist records.  The
 * last commit changes the main database, so its root differs between the
 * two snapshots.
 */
#define	SMALL_KEYS	40

static unsigned int
small_env(void)
{
	MDB_env *env;
	MDB_txn *txn;
	MDB_dbi big, mdbi;
	MDB_stat st;
	MDB_val k, v;
	char key[16], *blob;
	size_t blen;
	int i;

	lt_mkdir(LT_ENVDIR);
	env = lt_open(LT_ENVDIR, 0, 0, 2, 0);
	LT_OK(mdb_txn_begin(env, NULL, 0, &txn));
	LT_OK(mdb_dbi_open(txn, NULL, 0, &mdbi));
	LT_OK(mdb_dbi_open(txn, "big", MDB_CREATE, &big));
	LT_OK(mdb_stat(txn, mdbi, &st));
	for (i = 0; i < SMALL_KEYS; i++) {
		snprintf(key, sizeof(key), "key%03d", i);
		k = lt_val(key);
		v = lt_val(key);
		LT_OK(mdb_put(txn, mdbi, &k, &v, 0));
	}
	/* Three pages and a little: an overflow run of four pages. */
	blen = 3 * st.ms_psize + 7;
	ATF_REQUIRE((blob = malloc(blen)) != NULL);
	for (i = 0; i < (int)blen; i++)
		blob[i] = (char)(i * 7);
	k = lt_val("blob");
	v.mv_size = blen;
	v.mv_data = blob;
	LT_OK(mdb_put(txn, big, &k, &v, 0));
	LT_OK(mdb_txn_commit(txn));
	free(blob);
	lt_put(env, "ver", "v1");
	lt_put(env, "ver", "v2");
	mdb_env_close(env);
	return (st.ms_psize);
}

ATF_TC_WITHOUT_HEAD(verify_fresh_env);
ATF_TC_BODY(verify_fresh_env, tc)
{
	MDB_verify_report r;
	MDB_env *env;
	int fd;

	lt_mkdir(LT_ENVDIR);
	env = lt_open(LT_ENVDIR, 0, 0, 0, 0);
	mdb_env_close(env);
	ATF_REQUIRE((fd = open(LT_DATA, O_RDONLY)) >= 0);
	expect(fd, MDB_VERIFY_META_LATEST, MDB_VERIFY_OK, &r);
	ATF_CHECK_EQ(r.mvr_last_pgno, 1);
	ATF_CHECK_EQ(r.mvr_tree_pages + r.mvr_free_pages + r.mvr_lost_pages, 0);
	expect(fd, MDB_VERIFY_META_PREV, MDB_VERIFY_OK, &r);
	close(fd);
}

/*
 * Every database shape: named databases with default, reverse and integer
 * keys, sorted duplicates in sub-pages and in sub-databases, fixed-size
 * integer duplicates (LEAF2 pages), overflow values, and a freelist from
 * deletes and rewrites over many commits.  Both snapshots pass, every page
 * is in use or free, and the counts match mdb_stat(3).
 */
#define	RICH_ROUNDS	24
#define	RICH_KEYS	256

ATF_TC_WITHOUT_HEAD(verify_rich_env);
ATF_TC_BODY(verify_rich_env, tc)
{
	static const struct {
		const char	*name;
		unsigned int	flags;
	} dbs[] = {
		{ "plain", 0 },
		{ "rev", MDB_REVERSEKEY },
		{ "int", MDB_INTEGERKEY },
		{ "dup", MDB_DUPSORT },
		{ "fixed", MDB_DUPSORT | MDB_DUPFIXED | MDB_INTEGERDUP },
		{ "big", 0 },
	};
	MDB_dbi dbi[nitems(dbs)], mdbi;
	MDB_verify_report r;
	MDB_env *env;
	MDB_txn *txn;
	MDB_stat st;
	MDB_val k, v;
	uint64_t ik, iv;
	mdb_size_t entries;
	char key[32], val[64], *blob;
	unsigned int d, round;
	int i, fd;

	lt_mkdir(LT_ENVDIR);
	env = lt_open(LT_ENVDIR, 0, 0, nitems(dbs), 64 * 1024 * 1024);
	LT_OK(mdb_txn_begin(env, NULL, 0, &txn));
	for (d = 0; d < nitems(dbs); d++)
		LT_OK(mdb_dbi_open(txn, dbs[d].name, dbs[d].flags | MDB_CREATE,
		    &dbi[d]));
	LT_OK(mdb_dbi_open(txn, NULL, 0, &mdbi));
	LT_OK(mdb_stat(txn, mdbi, &st));
	LT_OK(mdb_txn_commit(txn));
	ATF_REQUIRE((blob = malloc(5 * st.ms_psize)) != NULL);

	for (round = 0; round < RICH_ROUNDS; round++) {
		LT_OK(mdb_txn_begin(env, NULL, 0, &txn));
		for (i = 0; i < RICH_KEYS; i++) {
			snprintf(key, sizeof(key), "k%05d", i);
			snprintf(val, sizeof(val), "r%u-%d", round, i);
			k = lt_val(key);
			v = lt_val(val);
			LT_OK(mdb_put(txn, dbi[0], &k, &v, 0));
			LT_OK(mdb_put(txn, dbi[1], &k, &v, 0));
			ik = (uint64_t)i * RICH_ROUNDS + round;
			k.mv_size = sizeof(ik);
			k.mv_data = &ik;
			LT_OK(mdb_put(txn, dbi[2], &k, &v, 0));
			/* A few duplicates per key: plain values and
			 * sub-pages (LEAF2 ones for "fixed"). */
			k = lt_val(key);
			v = lt_val(val);
			if (i % 16 == round % 16)
				LT_OK(mdb_put(txn, dbi[3], &k, &v, 0));
			iv = (uint64_t)round * RICH_KEYS + i;
			v.mv_size = sizeof(iv);
			v.mv_data = &iv;
			if (i % 8 == 0)
				LT_OK(mdb_put(txn, dbi[4], &k, &v, 0));
			/* Key 0 collects every value: sub-databases. */
			k = lt_val("k00000");
			v = lt_val(val);
			LT_OK(mdb_put(txn, dbi[3], &k, &v, 0));
			v.mv_size = sizeof(iv);
			v.mv_data = &iv;
			LT_OK(mdb_put(txn, dbi[4], &k, &v, 0));
		}
		/* Values of one to five pages, rewritten each round. */
		for (i = 0; i < 8; i++) {
			snprintf(key, sizeof(key), "blob%d", i);
			k = lt_val(key);
			v.mv_size = (size_t)(i % 5 + 1) * st.ms_psize - round;
			memset(blob, 'a' + round, v.mv_size);
			v.mv_data = blob;
			LT_OK(mdb_put(txn, dbi[5], &k, &v, 0));
		}
		/* Deletes, so pages free and merge. */
		for (i = round % 3; i < RICH_KEYS; i += 3) {
			snprintf(key, sizeof(key), "k%05d", i);
			k = lt_val(key);
			if (round % 2)
				(void)mdb_del(txn, dbi[0], &k, NULL);
			else
				(void)mdb_del(txn, dbi[1], &k, NULL);
		}
		LT_OK(mdb_txn_commit(txn));
	}
	free(blob);

	LT_OK(mdb_txn_begin(env, NULL, MDB_RDONLY, &txn));
	LT_OK(mdb_stat(txn, mdbi, &st));
	entries = st.ms_entries;
	for (d = 0; d < nitems(dbs); d++) {
		LT_OK(mdb_stat(txn, dbi[d], &st));
		entries += st.ms_entries;
		printf("%s: depth %u branch %ju leaf %ju overflow %ju "
		    "entries %ju\n", dbs[d].name, st.ms_depth,
		    (uintmax_t)st.ms_branch_pages, (uintmax_t)st.ms_leaf_pages,
		    (uintmax_t)st.ms_overflow_pages, (uintmax_t)st.ms_entries);
	}
	mdb_txn_abort(txn);
	mdb_env_close(env);

	ATF_REQUIRE((fd = open(LT_DATA, O_RDONLY)) >= 0);
	expect(fd, MDB_VERIFY_META_LATEST, MDB_VERIFY_OK, &r);
	ATF_CHECK_EQ(r.mvr_named_dbs, nitems(dbs));
	ATF_CHECK_EQ(r.mvr_entries, entries);
	ATF_CHECK_EQ(r.mvr_lost_pages, 0);
	ATF_CHECK_EQ(r.mvr_tree_pages + r.mvr_free_pages + r.mvr_lost_pages,
	    r.mvr_last_pgno + 1 - 2);
	ATF_CHECK(r.mvr_free_pages > 0);
	expect(fd, MDB_VERIFY_META_PREV, MDB_VERIFY_OK, &r);
	ATF_CHECK_EQ(r.mvr_lost_pages, 0);
	close(fd);
}

/*
 * MDB_PREVSNAPSHOT opens the snapshot that mdb_env_verify_fd(...,
 * MDB_VERIFY_META_PREV) checks: the same transaction, the same last page
 * and the same main database.
 */
ATF_TC_WITHOUT_HEAD(verify_prev_is_prevsnapshot);
ATF_TC_BODY(verify_prev_is_prevsnapshot, tc)
{
	MDB_verify_report latest, prev;
	MDB_envinfo info;
	MDB_env *env;
	MDB_txn *txn;
	MDB_stat st;
	char buf[16];
	int fd;

	(void)small_env();
	ATF_REQUIRE((fd = open(LT_DATA, O_RDONLY)) >= 0);
	expect(fd, MDB_VERIFY_META_LATEST, MDB_VERIFY_OK, &latest);
	expect(fd, MDB_VERIFY_META_PREV, MDB_VERIFY_OK, &prev);
	close(fd);
	ATF_CHECK_EQ(prev.mvr_txnid + 1, latest.mvr_txnid);
	ATF_CHECK(prev.mvr_meta != latest.mvr_meta);

	env = lt_open(LT_ENVDIR, MDB_PREVSNAPSHOT | MDB_RDONLY, 0, 2, 0);
	LT_OK(mdb_env_info(env, &info));
	ATF_CHECK_EQ(info.me_last_txnid, prev.mvr_txnid);
	ATF_CHECK_EQ(info.me_last_pgno, prev.mvr_last_pgno);
	LT_OK(mdb_txn_begin(env, NULL, MDB_RDONLY, &txn));
	ATF_CHECK_EQ(mdb_txn_id(txn), prev.mvr_txnid);
	LT_OK(mdb_stat(txn, MAIN_DBI_, &st));
	mdb_txn_abort(txn);
	ATF_REQUIRE_EQ(lt_get(env, "ver", buf, sizeof(buf)), MDB_SUCCESS);
	ATF_CHECK_STREQ(buf, "v1");
	mdb_env_close(env);
	/* The main database's own items, plus the named database's */
	ATF_CHECK_EQ(prev.mvr_entries, st.ms_entries + 1);
}

/* mdb_env_read_fd() reads LMDB's values from either snapshot. */
ATF_TC_WITHOUT_HEAD(read_fd);
ATF_TC_BODY(read_fd, tc)
{
	MDB_env *env;
	MDB_txn *txn;
	MDB_dbi dup, mdbi;
	MDB_val k, v;
	char buf[64], *blob;
	unsigned int psize;
	size_t len, i;
	int fd;

	psize = small_env();
	env = lt_open(LT_ENVDIR, 0, 0, 3, 0);
	LT_OK(mdb_txn_begin(env, NULL, 0, &txn));
	LT_OK(mdb_dbi_open(txn, NULL, 0, &mdbi));
	LT_OK(mdb_dbi_open(txn, "dup", MDB_CREATE | MDB_DUPSORT, &dup));
	k = lt_val("d");
	v = lt_val("x");
	LT_OK(mdb_put(txn, dup, &k, &v, 0));
	/* A plain key that looks like a database name (it has the NUL). */
	k.mv_size = sizeof("plain");
	k.mv_data = __DECONST(char *, "plain");
	LT_OK(mdb_put(txn, mdbi, &k, &v, 0));
	LT_OK(mdb_txn_commit(txn));
	lt_put(env, "ver", "v3");
	mdb_env_close(env);

	ATF_REQUIRE((fd = open(LT_DATA, O_RDONLY)) >= 0);
	LT_OK(mdb_env_read_fd(fd, 0, MDB_VERIFY_META_LATEST, NULL, "key005",
	    6, buf, sizeof(buf), &len));
	ATF_CHECK(len == 6 && memcmp(buf, "key005", 6) == 0);
	LT_OK(mdb_env_read_fd(fd, psize, MDB_VERIFY_META_LATEST, NULL, "ver",
	    3, buf, sizeof(buf), &len));
	ATF_CHECK(len == 2 && memcmp(buf, "v3", 2) == 0);
	LT_OK(mdb_env_read_fd(fd, 0, MDB_VERIFY_META_PREV, NULL, "ver", 3,
	    buf, sizeof(buf), &len));
	ATF_CHECK(len == 2 && memcmp(buf, "v2", 2) == 0);

	/* The overflow value, after asking its size. */
	LT_RC(ERANGE, mdb_env_read_fd(fd, 0, MDB_VERIFY_META_LATEST, "big",
	    "blob", 4, NULL, 0, &len));
	ATF_REQUIRE_EQ(len, 3 * psize + 7);
	ATF_REQUIRE((blob = malloc(len)) != NULL);
	LT_OK(mdb_env_read_fd(fd, 0, MDB_VERIFY_META_LATEST, "big", "blob", 4,
	    blob, len, &len));
	for (i = 0; i < len; i++)
		if (blob[i] != (char)(i * 7))
			break;
	ATF_CHECK_EQ(i, len);
	free(blob);

	LT_RC(MDB_NOTFOUND, mdb_env_read_fd(fd, 0, MDB_VERIFY_META_LATEST,
	    NULL, "absent", 6, buf, sizeof(buf), &len));
	LT_RC(MDB_NOTFOUND, mdb_env_read_fd(fd, 0, MDB_VERIFY_META_LATEST,
	    "absent", "k", 1, buf, sizeof(buf), &len));
	LT_RC(MDB_INCOMPATIBLE, mdb_env_read_fd(fd, 0, MDB_VERIFY_META_LATEST,
	    "dup", "d", 1, buf, sizeof(buf), &len));
	LT_RC(MDB_INCOMPATIBLE, mdb_env_read_fd(fd, 0, MDB_VERIFY_META_LATEST,
	    "plain", "k", 1, buf, sizeof(buf), &len));
	LT_RC(MDB_INCOMPATIBLE, mdb_env_read_fd(fd, 0, MDB_VERIFY_META_LATEST,
	    NULL, "big", sizeof("big"), buf, sizeof(buf), &len));
	LT_RC(MDB_CORRUPTED, mdb_env_read_fd(fd, psize * 2,
	    MDB_VERIFY_META_LATEST, NULL, "ver", 3, buf, sizeof(buf), &len));
	LT_RC(EINVAL, mdb_env_read_fd(fd, 0, MDB_VERIFY_META_LATEST |
	    MDB_VERIFY_META_PREV, NULL, "ver", 3, buf, sizeof(buf), &len));
	close(fd);
}

/*
 * Hand-corrupted pages fail the verify with their reason.  Each case
 * corrupts a fresh copy of the small environment's data file.
 */
static off_t
main_root_off(int fd, unsigned int psize)
{
	return ((off_t)rd_size(fd, latest_db(fd, psize, MAIN_DBI_) + DB_ROOT) *
	    psize);
}

ATF_TC_WITHOUT_HEAD(corrupt_key_order);
ATF_TC_BODY(corrupt_key_order, tc)
{
	MDB_verify_report r;
	uint16_t ptr[2], tmp;
	unsigned int psize;
	off_t root;
	int fd;

	psize = small_env();
	fd = copy_data();
	root = main_root_off(fd, psize);
	/* The main database is one leaf: swap its first two nodes. */
	ATF_REQUIRE_EQ(db_depth(fd, latest_db(fd, psize, MAIN_DBI_)), 1);
	rd(fd, root + PG_PTRS, ptr, sizeof(ptr));
	tmp = ptr[0];
	ptr[0] = ptr[1];
	ptr[1] = tmp;
	wr(fd, root + PG_PTRS, ptr, sizeof(ptr));
	expect(fd, MDB_VERIFY_META_LATEST, MDB_VERIFY_KEYORDER, &r);
	ATF_CHECK_EQ(r.mvr_pgno, (mdb_size_t)(root / psize));
	close(fd);
}

/*
 * A page newer than its snapshot fails the latest snapshot; the previous
 * snapshot, whose main database root is another page, still passes: the
 * open ladder's fallback to MDB_PREVSNAPSHOT.
 */
ATF_TC_WITHOUT_HEAD(corrupt_txnid_prev_passes);
ATF_TC_BODY(corrupt_txnid_prev_passes, tc)
{
	MDB_verify_report r;
	unsigned int psize;
	off_t root;
	int fd;

	psize = small_env();
	fd = copy_data();
	root = main_root_off(fd, psize);
	wr_size(fd, root + PG_TXNID, rd_size(fd, latest_db(fd, psize, 0) -
	    MM_DBS + MM_TXNID) + 1);
	expect(fd, MDB_VERIFY_META_LATEST, MDB_VERIFY_TXNID, &r);
	expect(fd, MDB_VERIFY_META_PREV, MDB_VERIFY_OK, &r);
	close(fd);
}

ATF_TC_WITHOUT_HEAD(corrupt_page_type);
ATF_TC_BODY(corrupt_page_type, tc)
{
	MDB_verify_report r;
	uint16_t flags = P_META_;
	unsigned int psize;
	int fd;

	psize = small_env();
	fd = copy_data();
	wr(fd, main_root_off(fd, psize) + PG_FLAGS, &flags, sizeof(flags));
	expect(fd, MDB_VERIFY_META_LATEST, MDB_VERIFY_PAGE, &r);
	close(fd);
}

ATF_TC_WITHOUT_HEAD(corrupt_page_number);
ATF_TC_BODY(corrupt_page_number, tc)
{
	MDB_verify_report r;
	unsigned int psize;
	off_t root;
	int fd;

	psize = small_env();
	fd = copy_data();
	root = main_root_off(fd, psize);
	wr_size(fd, root + PG_PGNO, root / psize + 1);
	expect(fd, MDB_VERIFY_META_LATEST, MDB_VERIFY_PAGE, &r);
	close(fd);
}

ATF_TC_WITHOUT_HEAD(corrupt_entry_count);
ATF_TC_BODY(corrupt_entry_count, tc)
{
	MDB_verify_report r;
	unsigned int psize;
	off_t ent;
	int fd;

	psize = small_env();
	fd = copy_data();
	ent = latest_db(fd, psize, MAIN_DBI_) + DB_ENTRIES;
	wr_size(fd, ent, rd_size(fd, ent) + 1);
	expect(fd, MDB_VERIFY_META_LATEST, MDB_VERIFY_COUNT, &r);
	close(fd);
}

/* The overflow run's header disagrees with its node. */
ATF_TC_WITHOUT_HEAD(corrupt_overflow);
ATF_TC_BODY(corrupt_overflow, tc)
{
	MDB_verify_report r;
	MDB_envinfo info;
	MDB_env *env;
	MDB_txn *txn;
	MDB_dbi big;
	MDB_val k = lt_val("blob"), v;
	unsigned int psize;
	uint32_t pages;
	off_t ov;
	int fd;

	psize = small_env();
	env = lt_open(LT_ENVDIR, MDB_RDONLY, 0, 2, 0);
	LT_OK(mdb_env_info(env, &info));
	LT_OK(mdb_txn_begin(env, NULL, MDB_RDONLY, &txn));
	LT_OK(mdb_dbi_open(txn, "big", 0, &big));
	LT_OK(mdb_get(txn, big, &k, &v));
	/* The data follows the run's page header in the map. */
	ov = ((char *)v.mv_data - (char *)info.me_mapaddr) / psize * psize;
	mdb_txn_abort(txn);
	mdb_env_close(env);

	fd = copy_data();
	rd(fd, ov + PG_PAGES, &pages, sizeof(pages));
	ATF_REQUIRE_EQ(pages, 4);
	pages++;
	wr(fd, ov + PG_PAGES, &pages, sizeof(pages));
	expect(fd, MDB_VERIFY_META_LATEST, MDB_VERIFY_OVERFLOW, &r);
	ATF_CHECK_EQ(r.mvr_pgno, (mdb_size_t)(ov / psize));
	close(fd);
}

/*
 * A freelist record that lists a page of the main database: the freelist
 * is walked first, so the main database's root is then reached twice.
 */
ATF_TC_WITHOUT_HEAD(corrupt_freelist_overlaps_tree);
ATF_TC_BODY(corrupt_freelist_overlaps_tree, tc)
{
	MDB_verify_report r;
	struct node_hdr node;
	unsigned int psize;
	size_t idl[2];
	off_t rec;
	int fd;

	psize = small_env();
	fd = copy_data();
	rec = free_rec(fd, psize, &node);
	ATF_REQUIRE((node.lo | (size_t)node.hi << 16) >= sizeof(idl));
	idl[0] = 1;
	idl[1] = main_root_off(fd, psize) / psize;
	wr(fd, rec + NODE_HDR + SZ, idl, sizeof(idl));
	expect(fd, MDB_VERIFY_META_LATEST, MDB_VERIFY_TWICE, &r);
	ATF_CHECK_EQ(r.mvr_pgno, idl[1]);
	close(fd);
}

/* A freelist record whose count exceeds its data. */
ATF_TC_WITHOUT_HEAD(corrupt_freelist_count);
ATF_TC_BODY(corrupt_freelist_count, tc)
{
	MDB_verify_report r;
	struct node_hdr node;
	unsigned int psize;
	size_t n;
	off_t rec;
	int fd;

	psize = small_env();
	fd = copy_data();
	rec = free_rec(fd, psize, &node);
	n = (node.lo | (size_t)node.hi << 16) / SZ;	/* one more than fits */
	wr_size(fd, rec + NODE_HDR + SZ, n);
	expect(fd, MDB_VERIFY_META_LATEST, MDB_VERIFY_FREELIST, &r);
	close(fd);
}

/* A leaf where the record says the tree is deeper. */
ATF_TC_WITHOUT_HEAD(corrupt_depth);
ATF_TC_BODY(corrupt_depth, tc)
{
	MDB_verify_report r;
	unsigned int psize;
	uint16_t depth = 2;
	int fd;

	psize = small_env();
	fd = copy_data();
	wr(fd, latest_db(fd, psize, MAIN_DBI_) + DB_DEPTH, &depth,
	    sizeof(depth));
	expect(fd, MDB_VERIFY_META_LATEST, MDB_VERIFY_DEPTH, &r);
	close(fd);
}

/* A named database record with flags no database can have. */
ATF_TC_WITHOUT_HEAD(corrupt_named_db_record);
ATF_TC_BODY(corrupt_named_db_record, tc)
{
	MDB_verify_report r;
	unsigned int psize;
	uint16_t flags = 0x4000;
	off_t node;
	int fd;

	psize = small_env();
	fd = copy_data();
	node = find_node(fd, main_root_off(fd, psize), "big", sizeof("big"));
	/* The key "big\0" is 4 bytes, even: the MDB_db follows it. */
	wr(fd, node + NODE_HDR + sizeof("big") + DB_FLAGS, &flags,
	    sizeof(flags));
	expect(fd, MDB_VERIFY_META_LATEST, MDB_VERIFY_SUBDB, &r);
	close(fd);
}

/* A node pointer that is odd: outside any node boundary. */
ATF_TC_WITHOUT_HEAD(corrupt_node_pointer);
ATF_TC_BODY(corrupt_node_pointer, tc)
{
	MDB_verify_report r;
	unsigned int psize;
	uint16_t ptr = 1;
	int fd;

	psize = small_env();
	fd = copy_data();
	wr(fd, main_root_off(fd, psize) + PG_PTRS, &ptr, sizeof(ptr));
	expect(fd, MDB_VERIFY_META_LATEST, MDB_VERIFY_NODE, &r);
	close(fd);
}

/* Another data format, and files the verifier cannot read as plain
 * pages (page checksums recorded in page 0's tail; encryption). */
ATF_TC_WITHOUT_HEAD(version_and_incompatible);
ATF_TC_BODY(version_and_incompatible, tc)
{
	MDB_verify_report r;
	unsigned int psize;
	uint32_t version = 999;
	uint16_t v16;
	char buf[16];
	size_t len;
	int fd;

	psize = small_env();
	fd = copy_data();
	wr(fd, MM_VERSION, &version, sizeof(version));
	LT_RC(MDB_VERSION_MISMATCH, mdb_env_verify_fd(fd, 0,
	    MDB_VERIFY_META_LATEST, &r));
	LT_RC(MDB_VERSION_MISMATCH, mdb_env_read_fd(fd, 0,
	    MDB_VERIFY_META_LATEST, NULL, "ver", 3, buf, sizeof(buf), &len));
	close(fd);

	fd = copy_data();
	v16 = 4;	/* a checksum size */
	wr(fd, psize - sizeof(v16), &v16, sizeof(v16));
	LT_RC(MDB_INCOMPATIBLE, mdb_env_verify_fd(fd, 0,
	    MDB_VERIFY_META_LATEST, &r));
	close(fd);

	fd = copy_data();
	rd(fd, MM_DBS + DB_FLAGS, &v16, sizeof(v16));
	v16 |= MDB_ENCRYPT_;
	wr(fd, MM_DBS + DB_FLAGS, &v16, sizeof(v16));
	LT_RC(MDB_INCOMPATIBLE, mdb_env_verify_fd(fd, 0,
	    MDB_VERIFY_META_PREV, &r));
	close(fd);
}

/*
 * Hostile sizes: a meta whose map and last page are huge must fail at
 * once (bounded by the file, never ENOMEM), and an overflow run whose
 * length is huge must fail before a page of it is marked.
 */
ATF_TC_WITHOUT_HEAD(hostile_sizes);
ATF_TC_BODY(hostile_sizes, tc)
{
	static const size_t last[] = { (size_t)1 << 37, (size_t)1 << 50 };
	MDB_verify_report r;
	struct node_hdr node;
	unsigned int psize, i;
	off_t db, leaf, node_off;
	struct {
		size_t	pgno, txnid, pages;
	} ovp;
	int fd, rc;

	psize = small_env();
	for (i = 0; i < nitems(last); i++) {
		fd = copy_data();
		db = latest_db(fd, psize, FREE_DBI_) - MM_DBS;
		wr_size(fd, db + MM_MAPSIZE, (size_t)1 << 60);
		wr_size(fd, db + MM_LAST, last[i]);
		expect(fd, MDB_VERIFY_META_LATEST, MDB_VERIFY_META, &r);
		close(fd);
	}

	/* "blob"'s real overflow reference in "big", its run made 2^37
	 * pages long: refused by the run's range check.  Round 1's mark
	 * refused it with the same reason, so this pins the reason, not the
	 * order of the checks. */
	fd = copy_data();
	node_off = find_node(fd, main_root_off(fd, psize), "big", sizeof("big"));
	db = node_off + NODE_HDR + sizeof("big");
	leaf = (off_t)rd_size(fd, db + DB_ROOT) * psize;
	ATF_REQUIRE_EQ(db_depth(fd, db), 1);
	node_off = find_node(fd, leaf, "blob", 4);
	rd(fd, node_off, &node, sizeof(node));
	ATF_REQUIRE_EQ(node.flags, F_BIGDATA_);
	rd(fd, node_off + NODE_HDR + 4, &ovp, sizeof(ovp));
	ATF_REQUIRE_EQ(ovp.pages, 4);
	ovp.pages = (size_t)1 << 37;
	wr(fd, node_off + NODE_HDR + 4, &ovp, sizeof(ovp));
	rc = mdb_env_verify_fd(fd, 0, MDB_VERIFY_META_LATEST, &r);
	printf("overflow run of 2^37 pages: %s reason %d\n",
	    mdb_strerror(rc), r.mvr_reason);
	ATF_REQUIRE_EQ(rc, MDB_CORRUPTED);
	ATF_CHECK_EQ(r.mvr_reason, MDB_VERIFY_OVERFLOW);
	close(fd);
}

/*
 * Header bytes of the latest snapshot's pages in use that the verifier
 * compares exactly, so that every change of one must be caught:
 *  - the main, "big" and free leaves: number and txnid (mdb_vpage()),
 *    flags (the page type), and the high bytes of lower and upper, which
 *    put either past the page;
 *  - the head of "blob"'s overflow run: number, txnid, flags and run
 *    length (mdb_vover()).
 * mp_pad is not among them.  Most other bytes are payload, free space or
 * free pages, which nothing checks.
 */
struct hdr_pages {
	off_t	leaf[3];
	off_t	ovfl;
};

#define	HDR_LEAF_BYTES	(2 * SZ + 2 + 2)	/* pgno, txnid, flags, 2 high */
#define	HDR_OVFL_BYTES	(2 * SZ + 2 + 4)	/* pgno, txnid, flags, pages */

static void
hdr_pages(int fd, unsigned int psize, struct hdr_pages *h)
{
	struct node_hdr node;
	off_t db, node_off;

	ATF_REQUIRE_EQ(db_depth(fd, latest_db(fd, psize, MAIN_DBI_)), 1);
	h->leaf[0] = main_root_off(fd, psize);
	db = latest_db(fd, psize, FREE_DBI_);
	ATF_REQUIRE_EQ(db_depth(fd, db), 1);
	h->leaf[1] = (off_t)rd_size(fd, db + DB_ROOT) * psize;
	node_off = find_node(fd, h->leaf[0], "big", sizeof("big"));
	db = node_off + NODE_HDR + sizeof("big");
	ATF_REQUIRE_EQ(db_depth(fd, db), 1);
	h->leaf[2] = (off_t)rd_size(fd, db + DB_ROOT) * psize;
	node_off = find_node(fd, h->leaf[2], "blob", 4);
	rd(fd, node_off, &node, sizeof(node));
	ATF_REQUIRE_EQ(node.flags, F_BIGDATA_);
	h->ovfl = (off_t)rd_size(fd, node_off + NODE_HDR + 4) * psize;
}

/* Offset \b off within the page at \b page, or SIZE_MAX if before it. */
static size_t
hdr_off(off_t off, off_t page)
{
	return (off >= page ? (size_t)(off - page) : SIZE_MAX);
}

static bool
hdr_byte(const struct hdr_pages *h, off_t off)
{
	unsigned int i;
	size_t o;

	for (i = 0; i < nitems(h->leaf); i++) {
		o = hdr_off(off, h->leaf[i]);
		if (o < 2 * SZ || o == PG_FLAGS || o == PG_FLAGS + 1 ||
		    o == PG_LOWER + 1 || o == PG_LOWER + 3)
			return (true);
	}
	o = hdr_off(off, h->ovfl);
	return (o < 2 * SZ || (o >= PG_FLAGS && o < PG_PTRS));
}

/*
 * Every single-byte change of the small environment's file, one at a
 * time, on both snapshots and through the reader: the result is always a
 * defined one, nothing faults, and every change of a checked header byte
 * of a page in use (above) is caught.  "Nothing faults" is not "nothing is
 * read out of bounds": the page buffers come from malloc(3).
 */
ATF_TC(byte_flip_fuzz);
ATF_TC_HEAD(byte_flip_fuzz, tc)
{
	atf_tc_set_md_var(tc, "descr", "verifier and reader survive every "
	    "single-byte change of a data file");
	atf_tc_set_md_var(tc, "timeout", "1800");
}
ATF_TC_BODY(byte_flip_fuzz, tc)
{
	MDB_verify_report r;
	struct hdr_pages h;
	struct stat st;
	unsigned char c;
	char buf[64];
	size_t len;
	off_t off;
	unsigned long n[2] = { 0, 0 }, hdr = 0;
	unsigned int psize;
	int fd, mfd, rc, m;

	psize = small_env();
	fd = copy_data();
	ATF_REQUIRE(fstat(fd, &st) == 0);
	hdr_pages(fd, psize, &h);
	/* A memory copy: pread(2) is cheap. */
	ATF_REQUIRE((mfd = memfd_create("byte_flip_fuzz", MFD_CLOEXEC)) >= 0);
	for (off = 0; off < st.st_size; off++) {
		rd(fd, off, &c, 1);
		wr(mfd, off, &c, 1);
	}
	close(fd);
	for (off = 0; off < st.st_size; off++) {
		rd(mfd, off, &c, 1);
		c ^= 0xff;
		wr(mfd, off, &c, 1);
		for (m = MDB_VERIFY_META_LATEST; m <= MDB_VERIFY_META_PREV; m++) {
			rc = mdb_env_verify_fd(mfd, 0, m, &r);
			ATF_REQUIRE_MSG(rc == 0 || rc == MDB_VERSION_MISMATCH ||
			    rc == MDB_INCOMPATIBLE || (rc == MDB_CORRUPTED &&
			    r.mvr_reason > MDB_VERIFY_OK &&
			    r.mvr_reason <= MDB_VERIFY_SUBDB),
			    "offset %jd meta %d: %s reason %d", (intmax_t)off, m,
			    mdb_strerror(rc), r.mvr_reason);
			n[rc != 0]++;
			if (m == MDB_VERIFY_META_LATEST && hdr_byte(&h, off)) {
				ATF_CHECK_MSG(rc == MDB_CORRUPTED,
				    "header offset %jd not caught: %s",
				    (intmax_t)off, mdb_strerror(rc));
				hdr++;
			}
			rc = mdb_env_read_fd(mfd, 0, m, NULL, "ver", 3, buf,
			    sizeof(buf), &len);
			ATF_REQUIRE_MSG(rc == 0 || rc == MDB_NOTFOUND ||
			    rc == MDB_CORRUPTED || rc == MDB_VERSION_MISMATCH ||
			    rc == MDB_INCOMPATIBLE || rc == MDB_BAD_VALSIZE ||
			    rc == ERANGE, "read offset %jd meta %d: %s",
			    (intmax_t)off, m, mdb_strerror(rc));
		}
		c ^= 0xff;
		wr(mfd, off, &c, 1);
	}
	printf("%jd bytes, verifies passed %lu failed %lu, header bytes "
	    "checked %lu\n", (intmax_t)st.st_size, n[0], n[1], hdr);
	ATF_CHECK_EQ(hdr, 3 * HDR_LEAF_BYTES + HDR_OVFL_BYTES);
	close(mfd);
}

/* A file cut short of its pages in use. */
ATF_TC_WITHOUT_HEAD(corrupt_truncated);
ATF_TC_BODY(corrupt_truncated, tc)
{
	MDB_verify_report r;
	unsigned int psize;
	int fd;

	psize = small_env();
	fd = copy_data();
	ATF_REQUIRE(ftruncate(fd, 2 * psize) == 0);
	expect(fd, MDB_VERIFY_META_LATEST, MDB_VERIFY_SHORT, &r);
	expect(fd, MDB_VERIFY_META_PREV, MDB_VERIFY_SHORT, &r);
	close(fd);
}

/* Both meta pages must be valid, whichever snapshot is asked for. */
ATF_TC_WITHOUT_HEAD(corrupt_meta);
ATF_TC_BODY(corrupt_meta, tc)
{
	MDB_verify_report r;
	unsigned int psize;
	uint32_t magic = 0;
	int fd;

	psize = small_env();
	fd = copy_data();
	wr(fd, psize + MM_MAGIC, &magic, sizeof(magic));
	expect(fd, MDB_VERIFY_META_LATEST, MDB_VERIFY_META, &r);
	ATF_CHECK_EQ(r.mvr_pgno, 1);
	expect(fd, MDB_VERIFY_META_PREV, MDB_VERIFY_META, &r);
	close(fd);
}

/* A read error is a failure with its reason and errno, not a signal. */
ATF_TC_WITHOUT_HEAD(read_error_is_a_reason);
ATF_TC_BODY(read_error_is_a_reason, tc)
{
	MDB_verify_report r;
	char buf[16];
	size_t len;
	int fd;

	(void)small_env();
	ATF_REQUIRE((fd = open(LT_DATA, O_WRONLY)) >= 0);
	expect(fd, MDB_VERIFY_META_LATEST, MDB_VERIFY_IO, &r);
	ATF_CHECK_EQ(r.mvr_errno, EBADF);
	/* The reader returns the errno itself. */
	LT_RC(EBADF, mdb_env_read_fd(fd, 0, MDB_VERIFY_META_LATEST, NULL,
	    "ver", 3, buf, sizeof(buf), &len));
	close(fd);
	LT_RC(EINVAL, mdb_env_verify_fd(-1, 0, MDB_VERIFY_META_LATEST, &r));
	LT_RC(EINVAL, mdb_env_verify_fd(0, 0, 0, &r));
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, verify_fresh_env);
	ATF_TP_ADD_TC(tp, verify_rich_env);
	ATF_TP_ADD_TC(tp, verify_prev_is_prevsnapshot);
	ATF_TP_ADD_TC(tp, read_fd);
	ATF_TP_ADD_TC(tp, corrupt_key_order);
	ATF_TP_ADD_TC(tp, corrupt_txnid_prev_passes);
	ATF_TP_ADD_TC(tp, corrupt_page_type);
	ATF_TP_ADD_TC(tp, corrupt_page_number);
	ATF_TP_ADD_TC(tp, corrupt_entry_count);
	ATF_TP_ADD_TC(tp, corrupt_overflow);
	ATF_TP_ADD_TC(tp, corrupt_freelist_overlaps_tree);
	ATF_TP_ADD_TC(tp, corrupt_freelist_count);
	ATF_TP_ADD_TC(tp, corrupt_depth);
	ATF_TP_ADD_TC(tp, corrupt_named_db_record);
	ATF_TP_ADD_TC(tp, corrupt_node_pointer);
	ATF_TP_ADD_TC(tp, version_and_incompatible);
	ATF_TP_ADD_TC(tp, hostile_sizes);
	ATF_TP_ADD_TC(tp, byte_flip_fuzz);
	ATF_TP_ADD_TC(tp, corrupt_truncated);
	ATF_TP_ADD_TC(tp, corrupt_meta);
	ATF_TP_ADD_TC(tp, read_error_is_a_reason);

	return (atf_no_error());
}
