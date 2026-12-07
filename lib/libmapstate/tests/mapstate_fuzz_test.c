/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

/*
 * The deterministic, bounded fuzzer of mapped-state design 13.5 (rev 1
 * 13.5 mapstate_fuzz_test), and the stored open's target (L1c).
 *
 * A seed store holds every kind of table.  The mutator damages a copy of
 * its data file: for every page, a byte flip at a seeded offset, the page
 * zeroed, the page swapped with the next, the file truncated at the page;
 * the meta pages' txnid and main root; and every byte of each frozen
 * image's cdb header.  The number of images is the number of pages and
 * header bytes the seed store has, not a constant.  Each image is opened
 * in a child, whose death by a signal is the failure (a fault), with two
 * properties:
 *   - unclean-flagged: the open rejects or rebuilds the store, or every
 *     later operation (every get, iter, verify, statistics) completes;
 *   - clean-flagged: the verify is skipped, so a fault may occur, but a
 *     restart loop reaches a served store within ms_unclean_max + 1
 *     starts (the H2 bound).
 * The stored open (mapstate_open_stored) is fuzzed on mutated ms.meta
 * descriptors and table names, written through LMDB itself: it refuses,
 * or every operation on every table it lists completes.
 */

#include <sys/param.h>
#include <sys/event.h>
#include <sys/procdesc.h>

#include "mapstate_work.h"

#define	FZ_MARK		"FZREC"		/* in every frozen record */

/*
 * The seed's records per table.  The live table T_KV gets a page's worth
 * of the smallest node the fill writes (16 bytes: an 8-byte node header
 * and a short key and value), more than one leaf holds, so it has a
 * branch page; every other table one record more than the EVICT bound,
 * so the EVICT table has evicted and each kind of page is present
 * without multiplying the pages the mutator visits.
 */
static int
records(uint32_t tid)
{
	uint64_t n;

	n = tid == T_KV ? (uint64_t)getpagesize() / 16 :
	    mt_tables[T_EVICT].mt_max_entries + 1;
	return ((int)MIN(n, mt_tables[tid].mt_max_entries));
}

static void
fill(struct mapstate *ms)
{
	struct mapstate_frozen *fz;
	struct mapstate_txn *tx;
	char k[32], v[32];
	uint64_t u;
	int i;

	MT_OK(mapstate_txn_begin(ms, &tx));
	for (i = 0; i < records(T_KV); i++) {
		snprintf(k, sizeof(k), "k%d", i);
		snprintf(v, sizeof(v), "value-%d", i);
		MT_OK(mapstate_put(tx, T_KV, k, strlen(k), v, strlen(v)));
	}
	for (i = 0; i < records(T_CRC); i++) {
		snprintf(k, sizeof(k), "k%d", i);
		snprintf(v, sizeof(v), "value-%d", i);
		MT_OK(mapstate_put(tx, T_CRC, k, strlen(k), v, strlen(v)));
	}
	for (i = 0; i < records(T_TEXT); i++) {
		snprintf(k, sizeof(k), "/text/%d", i);
		MT_OK(mapstate_put(tx, T_TEXT, k, strlen(k), "t", 1));
	}
	for (i = 0; i < records(T_U64); i++) {
		u = (uint64_t)i;
		MT_OK(mapstate_put(tx, T_U64, &u, sizeof(u), "u", 1));
	}
	/* Past the EVICT bound, so it has evicted. */
	for (i = 0; i < records(T_EVICT); i++) {
		snprintf(k, sizeof(k), "e%d", i);
		MT_OK(mapstate_put(tx, T_EVICT, k, strlen(k), "e", 1));
	}
	MT_OK(mapstate_put(tx, T_MULTI, "m", 1, "AAAAAAAA", 8));
	MT_OK(mapstate_put(tx, T_MULTI, "m", 1, "BBBBBBBB", 8));
	MT_OK(mapstate_frozen_begin(tx, T_FROZEN, &fz));
	for (i = 0; i < records(T_FROZEN); i++) {
		snprintf(k, sizeof(k), "f%d", i);
		snprintf(v, sizeof(v), FZ_MARK "-%d", i);
		MT_OK(mapstate_frozen_add(fz, k, strlen(k), v, strlen(v), 0));
	}
	MT_OK(mapstate_frozen_commit(fz));
	MT_OK(mapstate_source_set(tx, "source", 6));
	MT_OK(mapstate_txn_commit(tx));
}

static int
visit(const void *k, size_t kl, const void *v, size_t vl, void *arg)
{
	size_t *n = arg;

	(void)k;
	(void)v;
	*n += kl + vl;
	return (0);
}

/* Every operation a reader makes, on every table; nothing is asserted. */
static void
every_op(struct mapstate *ms)
{
	struct mapstate_verify_report rep;
	struct mapstate_stats st;
	struct mapstate_view *v;
	const void *p, *vals[4];
	uint64_t e, b, u;
	uint32_t tid, n, d;
	size_t len, sum;
	char k[32], buf[600];
	int i;

	n = mapstate_table_count(ms);
	if (mapstate_view_alloc(ms, &v) != 0)
		return;
	for (tid = 0; tid < n; tid++) {
		if (mapstate_view_begin(v) != 0)
			continue;
		sum = 0;
		(void)mapstate_iter(v, tid, NULL, 0, visit, &sum);
		for (i = 0; i < records(tid); i++) {
			snprintf(k, sizeof(k), tid == T_TEXT ? "/text/%d" :
			    tid == T_FROZEN ? "f%d" : "k%d", i);
			if (tid == T_U64) {
				u = (uint64_t)i;
				(void)mapstate_get(v, tid, &u, sizeof(u), &p,
				    &len);
			} else {
				(void)mapstate_get(v, tid, k, strlen(k), &p,
				    &len);
				(void)mapstate_get_copy(v, tid, k, strlen(k),
				    buf, sizeof(buf), &len);
			}
		}
		len = nitems(vals);
		(void)mapstate_get_multi(v, tid, "m", 1, vals, &len);
		mapstate_view_end(v);
		(void)mapstate_table_stats(ms, tid, &e, &d, &b);
		(void)mapstate_table_state(ms, tid);
	}
	mapstate_view_free(v);
	len = sizeof(buf);
	(void)mapstate_source_get(ms, buf, &len);
	(void)mapstate_stats(ms, &st);
	(void)mapstate_verify(ms, &rep);
}

/* What a start of the store did. */
enum start { S_SERVED, S_REJECTED, S_FAULT };

/* One start in a child: open, every operation, close. */
static enum start
start(bool stored)
{
	struct mapstate_schema s = mt_schema(0);
	struct mapstate *ms;
	struct kevent ev;
	pid_t pid;
	int pd, kq, status, dfd, rc;

	pid = pdfork(&pd, 0);
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		dfd = open(".", O_RDONLY | O_DIRECTORY);
		rc = stored ? mapstate_open_stored(dfd, MT_NAME,
		    MAPSTATE_O_RDONLY, &ms) : mapstate_open(dfd, &s, 0, &ms);
		if (rc != 0 && rc != MAPSTATE_REBUILD)
			_exit(3);
		every_op(ms);
		(void)mapstate_close(ms);
		_exit(0);
	}
	kq = kqueue();
	ATF_REQUIRE(kq >= 0);
	EV_SET(&ev, pd, EVFILT_PROCDESC, EV_ADD, NOTE_EXIT, 0, NULL);
	ATF_REQUIRE(kevent(kq, &ev, 1, &ev, 1, NULL) == 1);
	status = (int)ev.data;
	(void)close(kq);
	(void)close(pd);
	if (WIFSIGNALED(status))
		return (S_FAULT);
	ATF_REQUIRE_MSG(WIFEXITED(status) && (WEXITSTATUS(status) == 0 ||
	    WEXITSTATUS(status) == 3), "child status %#x", status);
	return (WEXITSTATUS(status) == 0 ? S_SERVED : S_REJECTED);
}

/* Mark the epoch clean or unclean, keeping the rest. */
static void
flag(bool clean)
{
	uint8_t e[EPT_SIZE];

	mt_epoch_read(e);
	if (clean)
		memcpy(e + EPT_CLEAN, e + EPT_OPEN, 8);
	else
		le64enc(e + EPT_CLEAN, le64dec(e + EPT_OPEN) - 1);
	le32enc(e + EPT_UNCLEAN, 0);
	le32enc(e + EPT_VERIFY, 0);
	mt_epoch_write(e, true);
}

static void
properties(const struct wl_image *seed, const uint8_t *d, size_t dl,
    const char *what)
{
	struct wl_image im;
	enum start r;
	uint32_t n;

	im = *seed;
	im.data = __DECONST(uint8_t *, d);
	im.dlen = dl;
	/* Unclean-flagged: rejected, rebuilt, or every operation runs. */
	wl_restore(&im);
	flag(false);
	ATF_REQUIRE_MSG(start(false) != S_FAULT, "%s, unclean-flagged: a "
	    "fault", what);
	/* Clean-flagged: served within ms_unclean_max + 1 starts. */
	wl_restore(&im);
	flag(true);
	for (n = 1; n <= mt_schema(0).ms_unclean_max + 1; n++)
		if ((r = start(false)) == S_SERVED)
			break;
	ATF_REQUIRE_MSG(n <= mt_schema(0).ms_unclean_max + 1, "%s, "
	    "clean-flagged: not served within %u starts", what, n - 1);
}

static void
seed_store(struct wl_image *seed)
{
	struct mapstate_schema s = mt_schema(0);
	struct mapstate *ms;

	ms = mt_open(&s, MAPSTATE_O_CREATE, 0);
	fill(ms);
	MT_OK(mapstate_close(ms));
	wl_save(seed);
}

ATF_TC(store_mutations);
ATF_TC_HEAD(store_mutations, tc)
{

	atf_tc_set_md_var(tc, "descr", "every page of a seed store, damaged "
	    "four ways, and the meta and frozen headers: no fault, or a "
	    "served store within ms_unclean_max + 1 starts");
}

ATF_TC_BODY(store_mutations, tc)
{
	struct wl_image seed;
	uint8_t *d;
	size_t psize, pages, p, i, mlen;
	unsigned long sd;
	char what[96];
	uint64_t v;

	sd = strtoul(atf_tc_get_config_var_wd(tc, "seed", "1"), NULL, 10);
	printf("seed %lu (set the test variable seed to repeat)\n", sd);
	srandom((unsigned int)sd);
	seed_store(&seed);
	psize = (size_t)getpagesize();
	pages = seed.dlen / psize;
	d = malloc(seed.dlen);
	ATF_REQUIRE(d != NULL);
	for (p = 0; p < pages; p++) {
		/* A byte flip at a seeded offset of the page. */
		memcpy(d, seed.data, seed.dlen);
		i = p * psize + (size_t)random() % psize;
		d[i] ^= 0xff;
		snprintf(what, sizeof(what), "page %zu, byte %zu flipped", p,
		    i);
		properties(&seed, d, seed.dlen, what);
		/* The page zeroed. */
		memcpy(d, seed.data, seed.dlen);
		memset(d + p * psize, 0, psize);
		snprintf(what, sizeof(what), "page %zu zeroed", p);
		properties(&seed, d, seed.dlen, what);
		/* The page swapped with the next. */
		if (p + 1 < pages) {
			memcpy(d, seed.data, seed.dlen);
			memcpy(d + p * psize, seed.data + (p + 1) * psize,
			    psize);
			memcpy(d + (p + 1) * psize, seed.data + p * psize,
			    psize);
			snprintf(what, sizeof(what), "pages %zu and %zu "
			    "swapped", p, p + 1);
			properties(&seed, d, seed.dlen, what);
		}
		/* The file truncated at the page. */
		if (p > 0) {
			snprintf(what, sizeof(what), "truncated at page %zu",
			    p);
			properties(&seed, seed.data, p * psize, what);
		}
	}
	/* The meta pages: txnid moved on, the main root elsewhere. */
	for (p = 0; p < 2 && p < pages; p++) {
		memcpy(d, seed.data, seed.dlen);
		memcpy(&v, d + p * psize + MM_TXNID, 8);
		v++;
		memcpy(d + p * psize + MM_TXNID, &v, 8);
		snprintf(what, sizeof(what), "meta %zu txnid + 1", p);
		properties(&seed, d, seed.dlen, what);
		memcpy(d, seed.data, seed.dlen);
		v = (uint64_t)random() % pages;
		memcpy(d + p * psize + MM_DBS + MAIN_DBI_ * DB_SIZE + DB_ROOT,
		    &v, 8);
		snprintf(what, sizeof(what), "meta %zu main root %ju", p,
		    (uintmax_t)v);
		properties(&seed, d, seed.dlen, what);
	}
	/*
	 * Each frozen image's cdb header and index: every byte from the cdb
	 * magic to the first record (marked FZ_MARK) of each copy.
	 */
	mlen = strlen("NBCDB");
	for (i = 0; i + mlen <= seed.dlen; i++) {
		size_t j, end;

		if (memcmp(seed.data + i, "NBCDB", mlen) != 0)
			continue;
		for (end = i; end + strlen(FZ_MARK) <= seed.dlen &&
		    memcmp(seed.data + end, FZ_MARK, strlen(FZ_MARK)) != 0;
		    end++)
			;
		for (j = i; j < end; j++) {
			memcpy(d, seed.data, seed.dlen);
			d[j] ^= 0xff;
			snprintf(what, sizeof(what), "cdb header byte %zu "
			    "flipped", j);
			properties(&seed, d, seed.dlen, what);
		}
	}
	free(d);
}

/*
 * The stored open on ms.meta written by LMDB itself: a byte of every
 * 32-bit word of every table descriptor flipped (the descriptor's fields
 * are 32- and 64-bit words), each descriptor cut at every word, and each
 * table name replaced by names the schema refuses.
 */
static void
meta_put(const char *key, size_t klen, const void *val, size_t vlen,
    const char *delkey)
{
	MDB_env *env;
	MDB_txn *txn;
	MDB_dbi dbi;
	MDB_val k, v;
	int rc;

	ATF_REQUIRE(mdb_env_create(&env) == 0);
	ATF_REQUIRE(mdb_env_set_maxdbs(env, 2 * T_NTABLES + 2) == 0);
	ATF_REQUIRE_MSG((rc = mdb_env_open(env, MT_NAME, 0, 0600)) == 0,
	    "mdb_env_open: %s", mdb_strerror(rc));
	ATF_REQUIRE(mdb_txn_begin(env, NULL, 0, &txn) == 0);
	ATF_REQUIRE(mdb_dbi_open(txn, "ms.meta", 0, &dbi) == 0);
	if (delkey != NULL) {
		k.mv_data = __DECONST(char *, delkey);
		k.mv_size = strlen(delkey);
		(void)mdb_del(txn, dbi, &k, NULL);
	}
	k.mv_data = __DECONST(char *, key);
	k.mv_size = klen;
	v.mv_data = __DECONST(void *, val);
	v.mv_size = vlen;
	ATF_REQUIRE(mdb_put(txn, dbi, &k, &v, 0) == 0);
	ATF_REQUIRE(mdb_txn_commit(txn) == 0);
	mdb_env_close(env);
	(void)unlink(MT_NAME "/lock.mdb");
}

static void
meta_get(const char *key, uint8_t *buf, size_t *lenp)
{
	MDB_env *env;
	MDB_txn *txn;
	MDB_dbi dbi;
	MDB_val k, v;

	ATF_REQUIRE(mdb_env_create(&env) == 0);
	ATF_REQUIRE(mdb_env_set_maxdbs(env, 2 * T_NTABLES + 2) == 0);
	ATF_REQUIRE(mdb_env_open(env, MT_NAME, MDB_RDONLY, 0600) == 0);
	ATF_REQUIRE(mdb_txn_begin(env, NULL, MDB_RDONLY, &txn) == 0);
	ATF_REQUIRE(mdb_dbi_open(txn, "ms.meta", 0, &dbi) == 0);
	k.mv_data = __DECONST(char *, key);
	k.mv_size = strlen(key);
	ATF_REQUIRE(mdb_get(txn, dbi, &k, &v) == 0);
	ATF_REQUIRE(v.mv_size <= *lenp);
	memcpy(buf, v.mv_data, v.mv_size);
	*lenp = v.mv_size;
	mdb_txn_abort(txn);
	mdb_env_close(env);
	(void)unlink(MT_NAME "/lock.mdb");
}

static void
stored_property(const char *what)
{

	ATF_REQUIRE_MSG(start(true) != S_FAULT, "%s: the stored open "
	    "faulted", what);
}

ATF_TC_WITHOUT_HEAD(stored_open_mutations);
ATF_TC_BODY(stored_open_mutations, tc)
{
	static const char *bad_names[] = {
		"t/", "t/a b", "t/a\nb", "t/a/b", "t/caf\xc3\xa9", "t/\x01",
	};
	struct wl_image seed;
	uint8_t desc[1024], mut[1024];
	char key[NAME_MAX + 8], what[96];
	size_t dlen, i, j, n;
	uint32_t tid;

	seed_store(&seed);
	for (tid = 0; tid < T_NTABLES; tid++) {
		snprintf(key, sizeof(key), "t/%s", mt_tables[tid].mt_name);
		dlen = sizeof(desc);
		wl_restore(&seed);
		meta_get(key, desc, &dlen);
		/* A byte flipped in every 32-bit word (each field is one). */
		for (i = 0; i < dlen; i += sizeof(uint32_t)) {
			wl_restore(&seed);
			memcpy(mut, desc, dlen);
			mut[i] ^= 0xff;
			meta_put(key, strlen(key), mut, dlen, NULL);
			snprintf(what, sizeof(what), "%s byte %zu", key, i);
			stored_property(what);
		}
		/* Cut short at every 32-bit word boundary. */
		for (i = 0; i < dlen; i += sizeof(uint32_t)) {
			wl_restore(&seed);
			meta_put(key, strlen(key), desc, i, NULL);
			snprintf(what, sizeof(what), "%s cut at %zu", key, i);
			stored_property(what);
		}
		/* Renamed to names the schema refuses, and a NUL inside. */
		for (j = 0; j < nitems(bad_names); j++) {
			wl_restore(&seed);
			meta_put(bad_names[j], strlen(bad_names[j]), desc,
			    dlen, key);
			snprintf(what, sizeof(what), "%s renamed", key);
			stored_property(what);
		}
		wl_restore(&seed);
		n = strlen(key);
		memcpy(mut, key, n);
		mut[n] = '\0';
		mut[n + 1] = 'x';
		meta_put((const char *)mut, n + 2, desc, dlen, key);
		snprintf(what, sizeof(what), "%s with a NUL", key);
		stored_property(what);
	}
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, store_mutations);
	ATF_TP_ADD_TC(tp, stored_open_mutations);
	return (atf_no_error());
}
