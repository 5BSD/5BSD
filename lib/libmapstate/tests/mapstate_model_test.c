/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

/*
 * Model-based test (mapped-state design 13.6; rev 1 13.6
 * mapstate_model_test).  A seeded generator draws operations: put, del,
 * clear, frozen replace, commit, abort, a view check, a reopen.  They run
 * against the library and against an in-test reference.  After every
 * commit, abort and reopen the test compares, for every table: every
 * get, the iteration order and contents, MULTI sets, the EVICT table's
 * newest max_entries by first insertion, the generation (one more per
 * commit), and the entry counts.
 *
 * The sequence ends once it has covered the model: every kind of
 * operation has run, the EVICT table has evicted, a reopen has found a
 * store with records, and there have been as many commits as the key
 * space has keys.  A failing sequence is shrunk (drop one operation while
 * the failure persists) and the minimal one is printed with the seed.
 */

#include <sys/param.h>

#include "mapstate_test.h"

/* The key space: twice the EVICT bound, so it evicts and dels miss. */
static int
nkeys(void)
{

	return ((int)(2 * mt_tables[T_EVICT].mt_max_entries));
}

enum opk { O_PUT, O_DEL, O_CLEAR, O_FROZEN, O_COMMIT, O_ABORT, O_VIEW,
    O_REOPEN, O_NKINDS };

/* The model's tables (a subset of mapstate_test.h's, by id). */
static const uint32_t mtabs[] = { T_KV, T_CRC, T_EVICT, T_MULTI, T_U64 };

struct op {
	enum opk	 k;
	uint32_t	 tid;
	int		 key;
	int		 val;		/* a value number; 0 or 1 for MULTI */
	uint64_t	 fmask;		/* frozen: the keys of the new image */
};

/* The reference: per table and key, present, value and insertion. */
struct ref {
	bool		 has[T_NTABLES][64];
	int		 val[T_NTABLES][64];
	uint64_t	 ins[T_NTABLES][64];	/* EVICT: first insertion */
	bool		 mset[64][2];		/* MULTI: values per key */
	uint64_t	 fmask;
	bool		 fhas;
	uint64_t	 next_ins;
	uint64_t	 gen;
};

static char	failure[256];

static void
keystr(uint32_t tid, int key, void *buf, size_t *len)
{
	uint64_t u;

	if (tid == T_U64) {
		u = (uint64_t)key;
		memcpy(buf, &u, sizeof(u));
		*len = sizeof(u);
		return;
	}
	*len = (size_t)snprintf(buf, 16, "k%02d", key);
}

static void
valstr(uint32_t tid, int val, char *buf, size_t *len)
{

	if (tid == T_MULTI) {
		memset(buf, val != 0 ? 'B' : 'A', 8);
		*len = 8;
		return;
	}
	*len = (size_t)snprintf(buf, 16, "v%d", val);
}

static int
count(const struct ref *r, uint32_t tid)
{
	int c, k;

	for (c = 0, k = 0; k < nkeys(); k++)
		if (tid == T_MULTI)
			c += (int)r->mset[k][0] + (int)r->mset[k][1];
		else
			c += r->has[tid][k];
	return (c);
}

/* Apply one write to the reference, as the library does. */
static void
ref_apply(struct ref *r, const struct op *o)
{
	int k, oldest;
	uint64_t min;

	switch (o->k) {
	case O_PUT:
		if (o->tid == T_MULTI) {
			r->mset[o->key][o->val] = true;
			break;
		}
		if (!r->has[o->tid][o->key] && o->tid == T_EVICT &&
		    count(r, T_EVICT) >=
		    (int)mt_tables[T_EVICT].mt_max_entries) {
			oldest = -1;
			min = UINT64_MAX;
			for (k = 0; k < nkeys(); k++)
				if (r->has[T_EVICT][k] && r->ins[T_EVICT][k] <
				    min) {
					min = r->ins[T_EVICT][k];
					oldest = k;
				}
			r->has[T_EVICT][oldest] = false;
		}
		if (!r->has[o->tid][o->key])
			r->ins[o->tid][o->key] = r->next_ins++;
		r->has[o->tid][o->key] = true;
		r->val[o->tid][o->key] = o->val;
		break;
	case O_DEL:
		if (o->tid == T_MULTI)
			r->mset[o->key][o->val] = false;
		else
			r->has[o->tid][o->key] = false;
		break;
	case O_CLEAR:
		for (k = 0; k < nkeys(); k++) {
			r->has[o->tid][k] = false;
			if (o->tid == T_MULTI)
				r->mset[k][0] = r->mset[k][1] = false;
		}
		break;
	case O_FROZEN:
		r->fmask = o->fmask;
		r->fhas = true;
		break;
	default:
		break;
	}
}

static int
lib_apply(struct mapstate_txn *tx, const struct op *o)
{
	struct mapstate_frozen *fz;
	char kb[16], vb[16];
	size_t kl, vl;
	int k, rc;

	switch (o->k) {
	case O_PUT:
		keystr(o->tid, o->key, kb, &kl);
		valstr(o->tid, o->val, vb, &vl);
		return (mapstate_put(tx, o->tid, kb, kl, vb, vl));
	case O_DEL:
		keystr(o->tid, o->key, kb, &kl);
		valstr(o->tid, o->val, vb, &vl);
		rc = mapstate_del(tx, o->tid, kb, kl, o->tid == T_MULTI ? vb :
		    NULL, o->tid == T_MULTI ? vl : 0);
		return (rc == ENOENT ? 0 : rc);
	case O_CLEAR:
		return (mapstate_clear(tx, o->tid));
	case O_FROZEN:
		if ((rc = mapstate_frozen_begin(tx, T_FROZEN, &fz)) != 0)
			return (rc);
		for (k = 0; k < nkeys(); k++)
			if ((o->fmask & ((uint64_t)1 << k)) != 0) {
				keystr(T_FROZEN, k, kb, &kl);
				if ((rc = mapstate_frozen_add(fz, kb, kl, "f", 1,
				    0)) != 0) {
					mapstate_frozen_abort(fz);
					return (rc);
				}
			}
		return (mapstate_frozen_commit(fz));
	default:
		return (0);
	}
}

struct iterst {
	const struct ref *r;
	uint32_t	 tid;
	int		 last;		/* the last key seen, -1 before any */
	bool		 bad;
};

static int
iter_cb(const void *k, size_t kl, const void *v, size_t vl, void *arg)
{
	struct iterst *is = arg;
	uint64_t u;
	int key;

	(void)v;
	(void)vl;
	if (is->tid == T_U64) {
		memcpy(&u, k, sizeof(u));
		key = (int)u;
	} else if (kl == 3)
		key = (((const char *)k)[1] - '0') * 10 +
		    (((const char *)k)[2] - '0');
	else
		key = -2;
	/* Sorted, and only what the reference has. */
	if (key < 0 || key >= nkeys() || key < is->last ||
	    (is->tid != T_MULTI && (key == is->last ||
	    !is->r->has[is->tid][key])))
		is->bad = true;
	is->last = key;
	return (0);
}

/* Compare the whole store with the reference; false with a message. */
static bool
compare(struct mapstate *ms, const struct ref *r)
{
	struct mapstate_view *v;
	struct iterst is;
	const void *vals[2];
	const void *p;
	char kb[16], vb[16];
	size_t kl, vl, n, len;
	uint64_t e, b;
	uint32_t d, ti, tid;
	int k, rc;

	if (mapstate_view_alloc(ms, &v) != 0 || mapstate_view_begin(v) != 0) {
		snprintf(failure, sizeof(failure), "no view");
		return (false);
	}
	if (mapstate_view_generation(v) != r->gen) {
		snprintf(failure, sizeof(failure), "generation %ju, want %ju",
		    (uintmax_t)mapstate_view_generation(v), (uintmax_t)r->gen);
		goto bad;
	}
	for (ti = 0; ti < nitems(mtabs); ti++) {
		tid = mtabs[ti];
		for (k = 0; k < nkeys(); k++) {
			keystr(tid, k, kb, &kl);
			if (tid == T_MULTI) {
				n = nitems(vals);
				rc = mapstate_get_multi(v, tid, kb, kl, vals,
				    &n);
				if ((rc == ENOENT ? 0 : (int)n) != (int)
				    r->mset[k][0] + (int)r->mset[k][1]) {
					snprintf(failure, sizeof(failure),
					    "multi %d: %zu values", k, n);
					goto bad;
				}
				continue;
			}
			rc = mapstate_get(v, tid, kb, kl, &p, &len);
			valstr(tid, r->val[tid][k], vb, &vl);
			if (r->has[tid][k] ? rc != 0 || len != vl ||
			    memcmp(p, vb, vl) != 0 : rc != ENOENT) {
				snprintf(failure, sizeof(failure), "table %u "
				    "key %d: get %d, want %s", tid, k, rc,
				    r->has[tid][k] ? vb : "none");
				goto bad;
			}
		}
		memset(&is, 0, sizeof(is));
		is.r = r;
		is.tid = tid;
		is.last = -1;
		if (mapstate_iter(v, tid, NULL, 0, iter_cb, &is) != 0 ||
		    is.bad) {
			snprintf(failure, sizeof(failure), "table %u: iter "
			    "out of order or not the reference", tid);
			goto bad;
		}
		if (mapstate_table_stats(ms, tid, &e, &d, &b) != 0 ||
		    e != (uint64_t)count(r, tid)) {
			snprintf(failure, sizeof(failure), "table %u: %ju "
			    "entries, want %d", tid, (uintmax_t)e,
			    count(r, tid));
			goto bad;
		}
	}
	for (k = 0; k < nkeys(); k++) {
		keystr(T_FROZEN, k, kb, &kl);
		rc = mapstate_get(v, T_FROZEN, kb, kl, &p, &len);
		if ((r->fhas && (r->fmask & ((uint64_t)1 << k)) != 0) ?
		    rc != 0 : rc != ENOENT) {
			snprintf(failure, sizeof(failure), "frozen %d: %d", k,
			    rc);
			goto bad;
		}
	}
	mapstate_view_end(v);
	mapstate_view_free(v);
	return (true);
bad:
	mapstate_view_end(v);
	mapstate_view_free(v);
	return (false);
}

static void
fresh(void)
{

	(void)unlink(MT_DATA);
	(void)unlink(MT_NAME "/lock.mdb");
	(void)rmdir(MT_NAME);
	(void)unlink(MT_EPOCH);
}

static struct mapstate *
model_open(bool create)
{
	struct mapstate_schema s = mt_schema(0);
	struct mapstate *ms;
	int dfd, rc;

	dfd = mt_dirfd();
	rc = mapstate_open(dfd, &s, create ? MAPSTATE_O_CREATE : 0, &ms);
	(void)close(dfd);
	return (rc == 0 ? ms : NULL);
}

/* Run a sequence from a fresh store; the index that fails, or n. */
static size_t
run(const struct op *ops, size_t n)
{
	struct mapstate_txn *tx;
	struct mapstate *ms;
	struct ref r, pend;
	size_t i;
	bool dirty;

	fresh();
	memset(&r, 0, sizeof(r));
	r.gen = 1;			/* the store's first commit */
	if ((ms = model_open(true)) == NULL) {
		snprintf(failure, sizeof(failure), "create: %s",
		    mapstate_errdetail());
		return (0);
	}
	tx = NULL;
	pend = r;
	dirty = false;
	for (i = 0; i < n; i++) {
		const struct op *o = &ops[i];

		switch (o->k) {
		case O_PUT:
		case O_DEL:
		case O_CLEAR:
		case O_FROZEN:
			if (tx == NULL) {
				if (mapstate_txn_begin(ms, &tx) != 0)
					goto fail;
				pend = r;
			}
			if (lib_apply(tx, o) != 0) {
				snprintf(failure, sizeof(failure), "op %zu: %s",
				    i, mapstate_errdetail());
				goto fail;
			}
			ref_apply(&pend, o);
			dirty = true;
			break;
		case O_COMMIT:
			if (tx == NULL || !dirty)
				break;
			if (mapstate_txn_commit(tx) != 0)
				goto fail;
			tx = NULL;
			dirty = false;
			pend.gen++;
			r = pend;
			if (!compare(ms, &r))
				goto fail;
			break;
		case O_ABORT:
			if (tx != NULL)
				mapstate_txn_abort(tx);
			tx = NULL;
			dirty = false;
			if (!compare(ms, &r))
				goto fail;
			break;
		case O_VIEW:
			if (tx == NULL && !compare(ms, &r))
				goto fail;
			break;
		case O_REOPEN:
			if (tx != NULL)
				mapstate_txn_abort(tx);
			tx = NULL;
			dirty = false;
			if (mapstate_close(ms) != 0)
				goto fail;
			r.gen++;		/* the close's commit */
			if ((ms = model_open(false)) == NULL) {
				snprintf(failure, sizeof(failure), "reopen: %s",
				    mapstate_errdetail());
				return (i);
			}
			if (!compare(ms, &r))
				goto fail;
			break;
		default:
			break;
		}
	}
	if (tx != NULL)
		mapstate_txn_abort(tx);
	(void)mapstate_close(ms);
	return (n);
fail:
	if (failure[0] == '\0')
		snprintf(failure, sizeof(failure), "op %zu: %s", i,
		    mapstate_errdetail());
	if (tx != NULL)
		mapstate_txn_abort(tx);
	(void)mapstate_close(ms);
	return (i);
}

static struct op
draw(void)
{
	struct op o;

	memset(&o, 0, sizeof(o));
	o.k = (enum opk)(random() % O_NKINDS);
	o.tid = mtabs[random() % nitems(mtabs)];
	o.key = (int)(random() % nkeys());
	o.val = (int)(random() % 2);
	o.fmask = (uint64_t)random() & (((uint64_t)1 << nkeys()) - 1);
	/* EVICT: a put of a present key keeps its insertion; vary values. */
	if (o.tid != T_MULTI)
		o.val = (int)(random() % nkeys());
	return (o);
}

ATF_TC(random_sequences);
ATF_TC_HEAD(random_sequences, tc)
{

	atf_tc_set_md_var(tc, "descr", "a seeded operation sequence against "
	    "a reference, run until it covers the model; shrunk on failure");
}

ATF_TC_BODY(random_sequences, tc)
{
	struct op *ops, *try;
	size_t n, cap, i, j, at;
	bool seen[O_NKINDS], evicted, reopened_full;
	uint64_t commits, inserts;
	unsigned long seed;
	int k;

	seed = strtoul(atf_tc_get_config_var_wd(tc, "seed", "1"), NULL, 10);
	printf("seed %lu (set the test variable seed to repeat)\n", seed);
	srandom((unsigned int)seed);
	memset(seen, 0, sizeof(seen));
	evicted = reopened_full = false;
	commits = inserts = 0;
	cap = (size_t)nkeys();
	ops = calloc(cap, sizeof(*ops));
	ATF_REQUIRE(ops != NULL);
	/* Draw until the sequence covers the model (see above). */
	for (n = 0;; n++) {
		bool all = true;

		if (n == cap) {
			cap *= 2;
			ops = reallocarray(ops, cap, sizeof(*ops));
			ATF_REQUIRE(ops != NULL);
		}
		ops[n] = draw();
		seen[ops[n].k] = true;
		if (ops[n].k == O_COMMIT)
			commits++;
		if (ops[n].k == O_PUT && ops[n].tid == T_EVICT &&
		    ++inserts > mt_tables[T_EVICT].mt_max_entries)
			evicted = true;
		if (ops[n].k == O_REOPEN && inserts > 0)
			reopened_full = true;
		for (k = 0; k < O_NKINDS; k++)
			all = all && seen[k];
		if (all && evicted && reopened_full &&
		    commits >= (uint64_t)nkeys()) {
			n++;
			break;
		}
	}
	failure[0] = '\0';
	at = run(ops, n);
	if (at == n) {
		printf("%zu operations\n", n);
		free(ops);
		return;
	}
	/* Shrink: drop one operation while the failure persists. */
	try = calloc(n, sizeof(*try));
	ATF_REQUIRE(try != NULL);
	n = at + 1;
	for (i = 0; i < n;) {
		for (j = 0; j < n - 1; j++)
			try[j] = ops[j < i ? j : j + 1];
		failure[0] = '\0';
		if (run(try, n - 1) < n - 1) {
			memcpy(ops, try, (n - 1) * sizeof(*ops));
			n--;
		} else
			i++;
	}
	failure[0] = '\0';
	(void)run(ops, n);
	for (i = 0; i < n; i++)
		printf("op %zu: kind %d table %u key %d val %d fmask %#jx\n",
		    i, ops[i].k, ops[i].tid, ops[i].key, ops[i].val,
		    (uintmax_t)ops[i].fmask);
	atf_tc_fail("seed %lu: %zu operations fail: %s", seed, n, failure);
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, random_sequences);
	return (atf_no_error());
}
