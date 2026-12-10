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
 * commit, abort and reopen the test compares, for every table: every get,
 * the iteration (its order, every value, every entry visited once), MULTI
 * value sets, the EVICT table's newest max_entries by first insertion,
 * the generation (one more per commit), and the entry counts.
 *
 * The sequence ends once it has covered the model, judged from the
 * reference's state as the sequence steps it: every kind of operation has
 * been drawn, a committed transaction has evicted from the EVICT table, a
 * reopen has found a store with records, and as many non-empty
 * transactions have committed as the key space has keys.  A failing
 * sequence is shrunk (drop one operation while the failure persists) and
 * the minimal one is printed with the seed.
 */

#include <sys/param.h>

#include "mapstate_test.h"

/*
 * The key space: twice the EVICT bound, so it evicts and dels miss.  The
 * reference holds MODEL_KEYS keys, and a frozen image is a mask of them.
 */
#define	MODEL_KEYS	64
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
	bool		 has[T_NTABLES][MODEL_KEYS];
	int		 val[T_NTABLES][MODEL_KEYS];
	uint64_t	 ins[T_NTABLES][MODEL_KEYS]; /* EVICT: first insertion */
	bool		 mset[MODEL_KEYS][2];	/* MULTI: values per key */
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

/* Apply one write to the reference, as the library does; true: evicted. */
static bool
ref_apply(struct ref *r, const struct op *o)
{
	bool evicted = false;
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
			evicted = true;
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
	return (evicted);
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
	int		 lastval;	/* MULTI: its last value, -1 before */
	int		 visits;
	char		 why[96];
};

/* A MULTI value's number (valstr), or -1 for any other bytes. */
static int
multival(const void *v, size_t vl)
{
	char a[8], b[8];
	size_t l;

	valstr(T_MULTI, 0, a, &l);
	valstr(T_MULTI, 1, b, &l);
	if (vl == l && memcmp(v, a, l) == 0)
		return (0);
	if (vl == l && memcmp(v, b, l) == 0)
		return (1);
	return (-1);
}

static int
iter_cb(const void *k, size_t kl, const void *v, size_t vl, void *arg)
{
	struct iterst *is = arg;
	char vb[16];
	uint64_t u;
	size_t wl;
	int key, mv;

	is->visits++;
	if (is->tid == T_U64) {
		memcpy(&u, k, sizeof(u));
		key = (int)u;
	} else if (kl == 3)
		key = (((const char *)k)[1] - '0') * 10 +
		    (((const char *)k)[2] - '0');
	else
		key = -2;
	/* Sorted, only what the reference has, with its values. */
	if (key < 0 || key >= nkeys() || key < is->last) {
		snprintf(is->why, sizeof(is->why), "key %d after %d", key,
		    is->last);
		return (1);
	}
	if (is->tid == T_MULTI) {
		mv = multival(v, vl);
		if (mv < 0 || !is->r->mset[key][mv] ||
		    (key == is->last && mv <= is->lastval)) {
			snprintf(is->why, sizeof(is->why), "key %d value %d "
			    "after %d", key, mv, is->lastval);
			return (1);
		}
		is->last = key;
		is->lastval = mv;
		return (0);
	}
	valstr(is->tid, is->r->val[is->tid][key], vb, &wl);
	if (key == is->last || !is->r->has[is->tid][key] || vl != wl ||
	    memcmp(v, vb, wl) != 0) {
		snprintf(is->why, sizeof(is->why), "key %d: %s, value "
		    "\"%.*s\"", key, key == is->last ? "repeated" :
		    !is->r->has[is->tid][key] ? "not in the reference" :
		    "not the reference's", (int)MIN(vl, 16), (const char *)v);
		return (1);
	}
	is->last = key;
	return (0);
}

/* MULTI: the values are exactly the set want (by value number). */
static bool
multi_set(const void *const *vals, size_t n, const bool want[2])
{
	bool got[2] = { false, false };
	char a[8];
	size_t i, l;
	int mv;

	valstr(T_MULTI, 0, a, &l);
	for (i = 0; i < n; i++) {
		if ((mv = multival(vals[i], l)) < 0 || got[mv])
			return (false);
		got[mv] = true;
	}
	return (got[0] == want[0] && got[1] == want[1]);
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
				if (rc == ENOENT)
					n = 0;
				else if (rc != 0) {
					snprintf(failure, sizeof(failure),
					    "multi %d: get %d", k, rc);
					goto bad;
				}
				if (!multi_set(vals, n, r->mset[k])) {
					snprintf(failure, sizeof(failure),
					    "multi %d: %zu values, want {%s%s}",
					    k, n, r->mset[k][0] ? " 0" : "",
					    r->mset[k][1] ? " 1" : "");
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
		is.last = is.lastval = -1;
		if ((rc = mapstate_iter(v, tid, NULL, 0, iter_cb, &is)) != 0) {
			snprintf(failure, sizeof(failure), "table %u: iter %d: "
			    "%s", tid, rc, is.why);
			goto bad;
		}
		if (is.visits != count(r, tid)) {
			snprintf(failure, sizeof(failure), "table %u: iter "
			    "visited %d entries, want %d", tid, is.visits,
			    count(r, tid));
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
			(void)ref_apply(&pend, o);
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

/*
 * The model's coverage, from the reference's own state as run() steps it
 * (L1c review 1 L-1): a committed eviction, a reopen of a store with
 * records, and committed (non-empty) transactions.
 */
struct sim {
	struct ref	 r, pend;
	bool		 tx, dirty, pend_evicted;
	bool		 evicted, reopened_full;
	uint64_t	 commits;
};

static bool
ref_empty(const struct ref *r)
{
	uint32_t ti;

	for (ti = 0; ti < nitems(mtabs); ti++)
		if (count(r, mtabs[ti]) != 0)
			return (false);
	return (!r->fhas || r->fmask == 0);
}

static void
sim_step(struct sim *sm, const struct op *o)
{

	switch (o->k) {
	case O_PUT:
	case O_DEL:
	case O_CLEAR:
	case O_FROZEN:
		if (!sm->tx) {
			sm->tx = true;
			sm->pend = sm->r;
			sm->pend_evicted = false;
		}
		if (ref_apply(&sm->pend, o))
			sm->pend_evicted = true;
		sm->dirty = true;
		break;
	case O_COMMIT:
		if (!sm->tx || !sm->dirty)
			break;
		sm->r = sm->pend;
		sm->commits++;
		sm->evicted = sm->evicted || sm->pend_evicted;
		sm->tx = sm->dirty = false;
		break;
	case O_ABORT:
		sm->tx = sm->dirty = false;
		break;
	case O_REOPEN:
		sm->tx = sm->dirty = false;
		if (!ref_empty(&sm->r))
			sm->reopened_full = true;
		break;
	default:
		break;
	}
}

/*
 * The kinds of operation, weighted.  Drawn evenly, the deletes and clears
 * keep the store near empty, so a committed eviction (the coverage rule)
 * took a median of eleven thousand operations and fourteen hundred reopens
 * (a simulation of this generator, 200 seeds); a test that slow ran out
 * kyua's case timeout on a loaded ZFS guest.  A put is drawn as often as
 * the four kinds that discard or shrink state together (del, clear, abort,
 * reopen), and a commit twice as often as the rest, so that puts reach the
 * store: a median of four hundred operations and thirty reopens.
 */
static const enum opk kinds[] = {
	O_PUT, O_PUT, O_PUT, O_PUT, O_DEL, O_CLEAR, O_FROZEN,
	O_COMMIT, O_COMMIT, O_ABORT, O_VIEW, O_REOPEN,
};

static struct op
draw(void)
{
	struct op o;

	memset(&o, 0, sizeof(o));
	o.k = kinds[random() % nitems(kinds)];
	o.tid = mtabs[random() % nitems(mtabs)];
	o.key = (int)(random() % nkeys());
	o.val = (int)(random() % 2);
	o.fmask = (uint64_t)random() & (((uint64_t)1 << nkeys()) - 1);
	/* EVICT: a put of a present key keeps its insertion; vary values. */
	if (o.tid != T_MULTI)
		o.val = (int)(random() % nkeys());
	return (o);
}

static void
print_ops(const struct op *ops, size_t n)
{
	size_t i;

	for (i = 0; i < n; i++)
		printf("op %zu: kind %d table %u key %d val %d fmask %#jx\n",
		    i, ops[i].k, ops[i].tid, ops[i].key, ops[i].val,
		    (uintmax_t)ops[i].fmask);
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
	struct sim sm;
	size_t n, cap, i, j, at;
	bool seen[O_NKINDS];
	unsigned long seed;
	int k;

	seed = strtoul(atf_tc_get_config_var_wd(tc, "seed", "1"), NULL, 10);
	printf("seed %lu (set the test variable seed to repeat)\n", seed);
	srandom((unsigned int)seed);
	/* A frozen image is a mask of the keys: below 64 bits. */
	ATF_REQUIRE_MSG(nkeys() < MODEL_KEYS, "%d keys, the model holds %d",
	    nkeys(), MODEL_KEYS - 1);
	memset(seen, 0, sizeof(seen));
	memset(&sm, 0, sizeof(sm));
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
		sim_step(&sm, &ops[n]);
		for (k = 0; k < O_NKINDS; k++)
			all = all && seen[k];
		if (all && sm.evicted && sm.reopened_full &&
		    sm.commits >= (uint64_t)nkeys()) {
			n++;
			break;
		}
	}
	failure[0] = '\0';
	at = run(ops, n);
	if (at == n) {
		printf("%zu operations, %ju commits\n", n,
		    (uintmax_t)sm.commits);
		free(ops);
		return;
	}
	/*
	 * The failure as found, before shrinking: a shrink that runs out the
	 * case's timeout still leaves it (L1c review 2 L2-3).
	 */
	printf("seed %lu: operation %zu of %zu fails: %s\n", seed, at, n,
	    failure);
	print_ops(ops, at + 1);
	fflush(stdout);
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
	printf("shrunk to %zu operations:\n", n);
	print_ops(ops, n);
	atf_tc_fail("seed %lu: %zu operations fail: %s", seed, n, failure);
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, random_sequences);
	return (atf_no_error());
}
