/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

/*
 * Read views, lookups, and write transactions on live tables: record
 * framing and CRC, eviction of the oldest insert, entry counts,
 * maintenance stamps and feature activation at commit.
 *
 * The read path takes no lock: a view is an LMDB read transaction under
 * MDB_NOTLS, renewed without a system call, and the only shared state it
 * reads besides the mapping is published with release stores (dbi_epoch).
 */

#include <sys/param.h>
#include <sys/endian.h>

#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>

#include "mapstate_impl.h"

int
mapstate_view_alloc(struct mapstate *ms, struct mapstate_view **vp)
{
	struct mapstate_view *v;
	uint32_t n;
	int dead, error, rc;

	*vp = NULL;
	if ((error = ms_dead(ms)) != 0)
		return (error);
	/* The schema states the most views open at once (4.3). */
	n = atomic_fetch_add(&ms->nviews, 1);
	if (n >= ms->schema.ms_readers) {
		atomic_fetch_sub(&ms->nviews, 1);
		ms_detail("store %s: more than ms_readers (%u) views",
		    ms->name, ms->schema.ms_readers);
		return (EAGAIN);
	}
	if ((v = calloc(1, sizeof(*v))) == NULL ||
	    (ms->ntables > 0 &&
	    (v->frames = calloc(ms->ntables, sizeof(*v->frames))) == NULL)) {
		free(v);
		atomic_fetch_sub(&ms->nviews, 1);
		return (ENOMEM);
	}
	v->ms = ms;
	rc = mdb_txn_begin(ms->env, NULL, MDB_RDONLY, &v->txn);
	if (rc == MDB_READERS_FULL) {
		/* Reclaim the slots of processes that are gone, once. */
		if (mdb_reader_check(ms->env, &dead) == 0 && dead > 0)
			atomic_fetch_add_explicit(&ms->st.readers_reclaimed,
			    (uint64_t)dead, memory_order_relaxed);
		rc = mdb_txn_begin(ms->env, NULL, MDB_RDONLY, &v->txn);
	}
	if (rc != 0) {
		free(v->frames);
		free(v);
		atomic_fetch_sub(&ms->nviews, 1);
		return (ms_errno(rc));
	}
	/* Keep the reader slot; begin renews it (MDB_NOTLS). */
	mdb_txn_reset(v->txn);
	*vp = v;
	return (0);
}

int
mapstate_view_begin(struct mapstate_view *v)
{
	int error, rc;

	if ((error = ms_dead(v->ms)) != 0)
		return (error);
	if (v->active)
		return (EINVAL);
	/* Before the renew: DBIs published by then exist in its snapshot. */
	v->epoch = atomic_load_explicit(&v->ms->dbi_epoch,
	    memory_order_acquire);
	if ((rc = mdb_txn_renew(v->txn)) != 0)
		return (ms_errno(rc));
	v->active = true;
	return (0);
}

void
mapstate_view_end(struct mapstate_view *v)
{

	if (!v->active)
		return;
	mdb_txn_reset(v->txn);
	v->active = false;
}

void
mapstate_view_free(struct mapstate_view *v)
{

	if (v == NULL)
		return;
	if (ms_dead(v->ms) == 0) {
		mapstate_view_end(v);
		mdb_txn_abort(v->txn);
	}
	ms_view_frames_drop(v);
	free(v->frames);
	atomic_fetch_sub(&v->ms->nviews, 1);
	free(v);
}

/* The table tid as this view may read it. */
static int
ms_view_table(struct mapstate_view *v, uint32_t tid, struct ms_table **tp)
{
	struct ms_table *t;
	int error;

	if ((error = ms_dead(v->ms)) != 0)
		return (error);
	if (!v->active || tid >= v->ms->ntables)
		return (EINVAL);
	t = &v->ms->tables[tid];
	if (atomic_load_explicit(&t->present_epoch, memory_order_relaxed) >
	    v->epoch)
		return (atomic_load_explicit(&t->state, memory_order_relaxed) ==
		    MAPSTATE_TS_ABSENT ? ESTALE : ENOENT);
	*tp = t;
	return (0);
}

uint64_t
mapstate_view_generation(struct mapstate_view *v)
{
	struct ms_hdr h;
	MDB_val k, d;

	if (ms_dead(v->ms) != 0 || !v->active)
		return (0);
	k.mv_data = __DECONST(char *, MS_KEY_HDR);
	k.mv_size = sizeof(MS_KEY_HDR) - 1;
	if (mdb_get(v->txn, v->ms->metadbi, &k, &d) != 0 ||
	    ms_hdr_decode(d.mv_data, d.mv_size, &h) != 0)
		return (0);
	return (h.commit_seq);
}

/* The key as stored: SHA-256 of the text for TEXTKEY. */
static int
ms_live_key(const struct ms_table *t, const void *key, size_t klen,
    uint8_t hash[MS_SHA256_LEN], MDB_val *mk)
{

	if (klen < t->def.mt_key_min || klen > t->def.mt_key_max)
		return (EINVAL);
	if ((t->def.mt_flags & MAPSTATE_T_TEXTKEY) != 0) {
		ms_sha256(key, klen, hash);
		mk->mv_data = hash;
		mk->mv_size = MS_SHA256_LEN;
	} else {
		mk->mv_data = __DECONST(void *, key);
		mk->mv_size = klen;
	}
	return (0);
}

/* CRC32C of a record: the stored key, then the value without the CRC. */
static uint32_t
ms_record_crc(const struct ms_table *t, const MDB_val *mk, const uint8_t *b,
    size_t len)
{
	uint32_t crc;

	crc = ms_crc32c(0, mk->mv_data, mk->mv_size);
	crc = ms_crc32c(crc, b, t->rf_crc);
	return (ms_crc32c(crc, b + t->rf_crc + RF_CRC_LEN,
	    len - t->rf_crc - RF_CRC_LEN));
}

/*
 * Unframe a stored value.  A CRC mismatch is a miss plus a count; a text
 * key that differs is a miss; a frame too short is damage.
 */
static int
ms_unframe(struct mapstate *ms, const struct ms_table *t, const MDB_val *mk,
    const MDB_val *mv, const void *key, size_t klen, const void **valp,
    size_t *vlenp)
{
	const uint8_t *b = mv->mv_data;
	size_t off, tlen;

	off = (t->def.mt_flags & MAPSTATE_T_TEXTKEY) != 0 ?
	    t->rf_text + RF_TLEN_LEN : t->rf_val;
	if ((t->def.mt_flags & MAPSTATE_T_MULTI) != 0)
		off = 0;
	if (mv->mv_size < off || ((t->def.mt_flags & MAPSTATE_T_MULTI) != 0 &&
	    mv->mv_size != t->stored_val_max))
		return (EINTEGRITY);
	if (t->rf_crc != SIZE_MAX &&
	    le32dec(b + t->rf_crc) != ms_record_crc(t, mk, b, mv->mv_size)) {
		atomic_fetch_add_explicit(&ms->st.crc_mismatch, 1,
		    memory_order_relaxed);
		return (ENOENT);
	}
	if ((t->def.mt_flags & MAPSTATE_T_MULTI) != 0) {
		*valp = b;
		*vlenp = t->def.mt_val_max;
		return (0);
	}
	if ((t->def.mt_flags & MAPSTATE_T_TEXTKEY) != 0) {
		tlen = le32dec(b + t->rf_text);
		if (tlen > mv->mv_size - off)
			return (EINTEGRITY);
		if (key != NULL &&
		    (tlen != klen || memcmp(b + off, key, klen) != 0))
			return (ENOENT);
		off += tlen;
	}
	*valp = b + off;
	*vlenp = mv->mv_size - off;
	return (0);
}

int
mapstate_get(struct mapstate_view *v, uint32_t tid, const void *key,
    size_t klen, const void **valp, size_t *vlenp)
{
	uint8_t hash[MS_SHA256_LEN];
	struct ms_table *t;
	MDB_val mk, mv;
	int error, rc;

	if ((error = ms_view_table(v, tid, &t)) != 0)
		return (error);
	if (t->def.mt_kind == MAPSTATE_FROZEN)
		return (ms_frozen_lookup(v, tid, key, klen, valp, vlenp));
	if ((error = ms_live_key(t, key, klen, hash, &mk)) != 0)
		return (error);
	if ((rc = mdb_get(v->txn, t->dbi, &mk, &mv)) != 0)
		return (ms_errno(rc));
	return (ms_unframe(v->ms, t, &mk, &mv, key, klen, valp, vlenp));
}

/* The alignment-safe form: copy the value out (4.2, M1). */
int
mapstate_get_copy(struct mapstate_view *v, uint32_t tid, const void *key,
    size_t klen, void *buf, size_t buflen, size_t *vlenp)
{
	const void *val;
	size_t vlen;
	int error;

	if ((error = mapstate_get(v, tid, key, klen, &val, &vlen)) != 0)
		return (error);
	*vlenp = vlen;
	if (vlen > buflen)
		return (ERANGE);
	memcpy(buf, val, vlen);
	return (0);
}

/*
 * Every value of a MULTI key.  valsp has room for *nvalsp pointers; on
 * return *nvalsp is the number of values, and ERANGE says the room was
 * short (the first ones are filled).
 */
int
mapstate_get_multi(struct mapstate_view *v, uint32_t tid, const void *key,
    size_t klen, const void **valsp, size_t *nvalsp)
{
	uint8_t hash[MS_SHA256_LEN];
	struct ms_table *t;
	MDB_cursor *c;
	MDB_val mk, mv, one;
	const uint8_t *p;
	const void *val;
	size_t room, n, i, vlen;
	int error, rc;

	if ((error = ms_view_table(v, tid, &t)) != 0)
		return (error);
	if (t->def.mt_kind != MAPSTATE_LIVE ||
	    (t->def.mt_flags & MAPSTATE_T_MULTI) == 0)
		return (EINVAL);
	if ((error = ms_live_key(t, key, klen, hash, &mk)) != 0)
		return (error);
	room = *nvalsp;
	n = 0;
	if ((rc = mdb_cursor_open(v->txn, t->dbi, &c)) != 0)
		return (ms_errno(rc));
	rc = mdb_cursor_get(c, &mk, &mv, MDB_SET);
	if (rc == 0)
		rc = mdb_cursor_get(c, &mk, &mv, MDB_GET_MULTIPLE);
	while (rc == 0) {
		/* A run of fixed-size values, contiguous in one page. */
		p = mv.mv_data;
		for (i = 0; i + t->stored_val_max <= mv.mv_size;
		    i += t->stored_val_max) {
			one.mv_data = __DECONST(uint8_t *, p + i);
			one.mv_size = t->stored_val_max;
			error = ms_unframe(v->ms, t, &mk, &one, NULL, 0, &val,
			    &vlen);
			if (error == ENOENT)
				continue;	/* a CRC mismatch: a miss */
			if (error != 0)
				break;
			if (n < room)
				valsp[n] = val;
			n++;
		}
		if (error != 0 && error != ENOENT)
			break;
		error = 0;
		rc = mdb_cursor_get(c, &mk, &mv, MDB_NEXT_MULTIPLE);
	}
	mdb_cursor_close(c);
	if (error != 0)
		return (error);
	if (rc != MDB_NOTFOUND)
		return (ms_errno(rc));
	if (n == 0)
		return (ENOENT);
	*nvalsp = n;
	return (n > room ? ERANGE : 0);
}

/*
 * Visit the entries of a table in key order from the first key not below
 * from (LIVE; from must be NULL for TEXTKEY and FROZEN tables, whose
 * order is not the key's).  A nonzero return of cb stops the walk and is
 * returned.
 */
int
mapstate_iter(struct mapstate_view *v, uint32_t tid, const void *from,
    size_t fromlen,
    int (*cb)(const void *, size_t, const void *, size_t, void *),
    void *arg)
{
	struct ms_table *t;
	MDB_cursor *c;
	MDB_val mk, mv;
	const void *val, *kp;
	size_t vlen, kl;
	MDB_cursor_op op;
	int error, rc, r;

	if ((error = ms_view_table(v, tid, &t)) != 0)
		return (error);
	if (t->def.mt_kind == MAPSTATE_FROZEN) {
		if (from != NULL)
			return (EINVAL);
		return (ms_frozen_iter(v, tid, cb, arg));
	}
	if (from != NULL && ((t->def.mt_flags & MAPSTATE_T_TEXTKEY) != 0 ||
	    fromlen < t->def.mt_key_min || fromlen > t->def.mt_key_max))
		return (EINVAL);
	if ((rc = mdb_cursor_open(v->txn, t->dbi, &c)) != 0)
		return (ms_errno(rc));
	if (from != NULL) {
		mk.mv_data = __DECONST(void *, from);
		mk.mv_size = fromlen;
		op = MDB_SET_RANGE;
	} else
		op = MDB_FIRST;
	r = 0;
	error = 0;
	while ((rc = mdb_cursor_get(c, &mk, &mv, op)) == 0) {
		op = MDB_NEXT;
		error = ms_unframe(v->ms, t, &mk, &mv, NULL, 0, &val, &vlen);
		if (error == ENOENT)
			continue;
		if (error != 0)
			break;
		kp = mk.mv_data;
		kl = mk.mv_size;
		if ((t->def.mt_flags & MAPSTATE_T_TEXTKEY) != 0) {
			/* The text precedes the value. */
			kl = le32dec((const uint8_t *)mv.mv_data + t->rf_text);
			kp = (const uint8_t *)val - kl;
		}
		if ((r = cb(kp, kl, val, vlen, arg)) != 0)
			break;
	}
	mdb_cursor_close(c);
	if (error != 0 && error != ENOENT)
		return (error);
	if (r != 0)
		return (r);
	return (rc == MDB_NOTFOUND || rc == 0 ? 0 : ms_errno(rc));
}

/*
 * The component-boundary prefixes of s, longest first: s itself, then s
 * cut before each separator that follows a non-separator, then the
 * separator alone when s starts with one.  No state is kept; path
 * semantics stay with the caller (4.4).
 */
int
mapstate_prefixes(const char *s, size_t len, char sep,
    int (*cb)(const char *, size_t, void *), void *arg)
{
	size_t i;
	int r;

	if (len == 0)
		return (0);
	if ((r = cb(s, len, arg)) != 0)
		return (r);
	for (i = len - 1; i >= 1; i--)
		if (s[i] == sep && s[i - 1] != sep && i < len)
			if ((r = cb(s, i, arg)) != 0)
				return (r);
	if (s[0] == sep && len > 1)
		return (cb(s, 1, arg));
	return (0);
}

/* Write transactions. */

int
ms_txn_begin(struct mapstate *ms, struct mapstate_txn **txp)
    __no_lock_analysis
{
	struct mapstate_txn *tx;
	struct ms_table *t;
	uint32_t i;
	int error, rc;

	*txp = NULL;
	if ((error = ms_dead(ms)) != 0)
		return (error);
	if (ms->rdonly)
		return (EROFS);
	if ((tx = calloc(1, sizeof(*tx))) == NULL ||
	    (ms->ntables > 0 &&
	    (tx->t = calloc(ms->ntables, sizeof(*tx->t))) == NULL)) {
		free(tx);
		return (ENOMEM);
	}
	tx->ms = ms;
	/* One write transaction of this process at a time. */
	(void)pthread_mutex_lock(&ms->wlock);
	if ((rc = mdb_txn_begin(ms->env, NULL, 0, &tx->txn)) != 0) {
		(void)pthread_mutex_unlock(&ms->wlock);
		free(tx->t);
		free(tx);
		return (ms_errno(rc));
	}
	tx->hdr = ms->hdr;
	for (i = 0; i < ms->ntables; i++) {
		t = &ms->tables[i];
		tx->t[i].d = t->d;
		if (t->def.mt_kind != MAPSTATE_LIVE || t->have_dbi)
			continue;
		/* A table the store has not had: made by this commit. */
		rc = ms_table_dbis(tx->txn, t, MDB_CREATE);
		if (rc != 0) {
			mdb_txn_abort(tx->txn);
			(void)pthread_mutex_unlock(&ms->wlock);
			free(tx->t);
			free(tx);
			return (ms_errno(rc));
		}
		tx->t[i].create = true;
		tx->t[i].dirty = true;
	}
	*txp = tx;
	return (0);
}

int
mapstate_txn_begin(struct mapstate *ms, struct mapstate_txn **txp)
{

	return (ms_txn_begin(ms, txp));
}

static void
ms_txn_free(struct mapstate_txn *tx) __no_lock_analysis
{

	(void)pthread_mutex_unlock(&tx->ms->wlock);
	free(tx->t);
	free(tx);
}

void
mapstate_txn_abort(struct mapstate_txn *tx)
{

	if (tx == NULL)
		return;
	if (tx->fz != NULL)
		mapstate_frozen_abort(tx->fz);
	if (ms_dead(tx->ms) == 0)
		mdb_txn_abort(tx->txn);
	ms_txn_free(tx);
}

/* An LMDB failure inside a transaction: MAP_FULL is counted (4.3). */
static int
ms_txn_fail(struct mapstate_txn *tx, int rc)
{

	if (rc == MDB_MAP_FULL)
		atomic_fetch_add_explicit(&tx->ms->st.map_full, 1,
		    memory_order_relaxed);
	/* LMDB has put the transaction in its error state. */
	if (rc != MDB_NOTFOUND && rc != MDB_KEYEXIST)
		tx->failed = rc;
	return (ms_errno(rc));
}

/* The live table tid as a write may change it. */
static int
ms_txn_table(struct mapstate_txn *tx, uint32_t tid, struct ms_table **tp)
{
	struct ms_table *t;
	int error;

	if ((error = ms_dead(tx->ms)) != 0)
		return (error);
	if (tx->failed != 0)
		return (ms_errno(tx->failed));
	if (tid >= tx->ms->ntables)
		return (EINVAL);
	t = &tx->ms->tables[tid];
	if (atomic_load_explicit(&t->state, memory_order_relaxed) ==
	    MAPSTATE_TS_ABSENT && !tx->t[tid].cleared)
		return (ESTALE);
	*tp = t;
	return (0);
}

/* Fill a framed value; the CRC last, over everything else. */
static void
ms_frame(const struct ms_table *t, const MDB_val *mk, uint8_t *b, size_t len,
    uint64_t seq, const void *text, size_t tlen, const void *val, size_t vlen)
{
	size_t off;

	if ((t->def.mt_flags & MAPSTATE_T_MULTI) != 0) {
		memcpy(b, val, vlen);
	} else {
		if (t->rf_seq != SIZE_MAX)
			le64enc(b + t->rf_seq, seq);
		off = t->rf_val;
		if ((t->def.mt_flags & MAPSTATE_T_TEXTKEY) != 0) {
			le32enc(b + t->rf_text, (uint32_t)tlen);
			memcpy(b + t->rf_text + RF_TLEN_LEN, text, tlen);
			off = t->rf_text + RF_TLEN_LEN + tlen;
		}
		if (vlen > 0)
			memcpy(b + off, val, vlen);
	}
	if (t->rf_crc != SIZE_MAX)
		le32enc(b + t->rf_crc, ms_record_crc(t, mk, b, len));
}

/* Delete the oldest insert of an EVICT table (4.3). */
static int
ms_evict_one(struct mapstate_txn *tx, uint32_t tid)
{
	struct ms_table *t = &tx->ms->tables[tid];
	MDB_cursor *c;
	MDB_val sk, mk;
	int rc;

	if ((rc = mdb_cursor_open(tx->txn, t->odbi, &c)) != 0)
		return (ms_txn_fail(tx, rc));
	rc = mdb_cursor_get(c, &sk, &mk, MDB_FIRST);
	if (rc == 0)
		rc = mdb_del(tx->txn, t->dbi, &mk, NULL);
	if (rc == 0)
		rc = mdb_cursor_del(c, 0);
	mdb_cursor_close(c);
	if (rc == MDB_NOTFOUND) {
		/* The count says full and the order index is empty. */
		ms_detail("table %s: order index out of step", t->name);
		return (EINTEGRITY);
	}
	if (rc != 0)
		return (ms_txn_fail(tx, rc));
	tx->t[tid].d.count--;
	atomic_fetch_add_explicit(&tx->ms->st.evictions, 1,
	    memory_order_relaxed);
	return (0);
}

int
mapstate_put(struct mapstate_txn *tx, uint32_t tid, const void *key,
    size_t klen, const void *val, size_t vlen)
{
	uint8_t hash[MS_SHA256_LEN];
	struct ms_table *t;
	struct ms_tdesc *d;
	MDB_cursor *c;
	MDB_val mk, mv, sk;
	uint8_t *b;
	uint64_t seq;
	size_t len;
	int error, rc;
	bool exists;

	if ((error = ms_txn_table(tx, tid, &t)) != 0)
		return (error);
	if (t->def.mt_kind != MAPSTATE_LIVE ||
	    vlen < t->def.mt_val_min || vlen > t->def.mt_val_max)
		return (EINVAL);
	if ((error = ms_live_key(t, key, klen, hash, &mk)) != 0)
		return (error);
	d = &tx->t[tid].d;
	if ((t->def.mt_flags & MAPSTATE_T_MULTI) != 0) {
		/* The count is per value (MDB_NODUPDATA). */
		if ((b = malloc(t->stored_val_max)) == NULL)
			return (ENOMEM);
		ms_frame(t, &mk, b, t->stored_val_max, 0, NULL, 0, val, vlen);
		mv.mv_data = b;
		mv.mv_size = t->stored_val_max;
		if ((rc = mdb_cursor_open(tx->txn, t->dbi, &c)) != 0) {
			free(b);
			return (ms_txn_fail(tx, rc));
		}
		rc = mdb_cursor_get(c, &mk, &mv, MDB_GET_BOTH);
		mdb_cursor_close(c);
		mv.mv_data = b;
		mv.mv_size = t->stored_val_max;
		if (rc == 0) {
			free(b);
			return (0);
		}
		if (rc != MDB_NOTFOUND) {
			free(b);
			return (ms_txn_fail(tx, rc));
		}
		if (d->count >= t->def.mt_max_entries) {
			free(b);
			return (ENOSPC);
		}
		rc = mdb_put(tx->txn, t->dbi, &mk, &mv, MDB_NODUPDATA);
		free(b);
		if (rc != 0)
			return (ms_txn_fail(tx, rc));
		d->count++;
		tx->t[tid].dirty = true;
		return (0);
	}

	/* Only inserts count (L-6): look first, then evict before the put. */
	rc = mdb_get(tx->txn, t->dbi, &mk, &mv);
	if (rc != 0 && rc != MDB_NOTFOUND)
		return (ms_txn_fail(tx, rc));
	exists = rc == 0;
	seq = 0;
	if (exists) {
		if (t->rf_seq != SIZE_MAX) {
			if (mv.mv_size < t->rf_seq + RF_SEQ_LEN)
				return (EINTEGRITY);
			seq = le64dec((const uint8_t *)mv.mv_data + t->rf_seq);
		}
	} else {
		if (d->count >= t->def.mt_max_entries) {
			if ((t->def.mt_flags & MAPSTATE_T_EVICT) == 0)
				return (ENOSPC);
			if ((error = ms_evict_one(tx, tid)) != 0)
				return (error);
		}
		seq = d->seq;
	}
	len = t->rf_val + vlen;
	if ((t->def.mt_flags & MAPSTATE_T_TEXTKEY) != 0)
		len = t->rf_text + RF_TLEN_LEN + klen + vlen;
	mv.mv_size = len;
	mv.mv_data = NULL;
	rc = mdb_put(tx->txn, t->dbi, &mk, &mv,
	    MDB_RESERVE | (exists ? 0 : MDB_NOOVERWRITE));
	if (rc != 0)
		return (ms_txn_fail(tx, rc));
	ms_frame(t, &mk, mv.mv_data, len, seq, key, klen, val, vlen);
	if (!exists) {
		if ((t->def.mt_flags & MAPSTATE_T_EVICT) != 0) {
			/* Native order: an MDB_INTEGERKEY index. */
			sk.mv_data = &seq;
			sk.mv_size = sizeof(seq);
			rc = mdb_put(tx->txn, t->odbi, &sk, &mk,
			    MDB_NOOVERWRITE);
			if (rc != 0)
				return (ms_txn_fail(tx, rc));
			d->seq++;
		}
		d->count++;
	}
	tx->t[tid].dirty = true;
	return (0);
}

int
mapstate_del(struct mapstate_txn *tx, uint32_t tid, const void *key,
    size_t klen, const void *val, size_t vlen)
{
	uint8_t hash[MS_SHA256_LEN];
	struct ms_table *t;
	struct ms_tdesc *d;
	MDB_cursor *c;
	MDB_val mk, mv, sk;
	mdb_size_t n;
	uint64_t seq;
	uint8_t *b;
	int error, rc;

	if ((error = ms_txn_table(tx, tid, &t)) != 0)
		return (error);
	if (t->def.mt_kind != MAPSTATE_LIVE)
		return (EINVAL);
	if ((error = ms_live_key(t, key, klen, hash, &mk)) != 0)
		return (error);
	d = &tx->t[tid].d;
	if ((t->def.mt_flags & MAPSTATE_T_MULTI) != 0) {
		if (val != NULL) {
			if (vlen != t->def.mt_val_max)
				return (EINVAL);
			if ((b = malloc(t->stored_val_max)) == NULL)
				return (ENOMEM);
			ms_frame(t, &mk, b, t->stored_val_max, 0, NULL, 0, val,
			    vlen);
			mv.mv_data = b;
			mv.mv_size = t->stored_val_max;
			rc = mdb_del(tx->txn, t->dbi, &mk, &mv);
			free(b);
			if (rc != 0)
				return (ms_txn_fail(tx, rc));
			d->count--;
		} else {
			if ((rc = mdb_cursor_open(tx->txn, t->dbi, &c)) != 0)
				return (ms_txn_fail(tx, rc));
			rc = mdb_cursor_get(c, &mk, &mv, MDB_SET);
			if (rc == 0)
				rc = mdb_cursor_count(c, &n);
			if (rc == 0)
				rc = mdb_cursor_del(c, MDB_NODUPDATA);
			mdb_cursor_close(c);
			if (rc != 0)
				return (ms_txn_fail(tx, rc));
			d->count -= MIN(n, d->count);
		}
		tx->t[tid].dirty = true;
		return (0);
	}
	if (val != NULL)
		return (EINVAL);
	if ((rc = mdb_get(tx->txn, t->dbi, &mk, &mv)) != 0)
		return (ms_txn_fail(tx, rc));
	if (t->rf_seq != SIZE_MAX) {
		if (mv.mv_size < t->rf_seq + RF_SEQ_LEN)
			return (EINTEGRITY);
		seq = le64dec((const uint8_t *)mv.mv_data + t->rf_seq);
		sk.mv_data = &seq;
		sk.mv_size = sizeof(seq);
		rc = mdb_del(tx->txn, t->odbi, &sk, NULL);
		if (rc != 0 && rc != MDB_NOTFOUND)
			return (ms_txn_fail(tx, rc));
	}
	if ((rc = mdb_del(tx->txn, t->dbi, &mk, NULL)) != 0)
		return (ms_txn_fail(tx, rc));
	d->count--;
	tx->t[tid].dirty = true;
	return (0);
}

/*
 * Empty a table.  For a table found stale or damaged at open this is how
 * the consumer starts redoing it: after the commit it is served again.
 */
int
mapstate_clear(struct mapstate_txn *tx, uint32_t tid)
{
	struct ms_table *t;
	struct ms_tdesc *d;
	MDB_val k;
	int error, rc;

	if ((error = ms_dead(tx->ms)) != 0)
		return (error);
	if (tx->failed != 0)
		return (ms_errno(tx->failed));
	if (tid >= tx->ms->ntables)
		return (EINVAL);
	t = &tx->ms->tables[tid];
	d = &tx->t[tid].d;
	if (t->def.mt_kind == MAPSTATE_FROZEN) {
		k.mv_data = t->name;
		k.mv_size = strlen(t->name);
		rc = mdb_del(tx->txn, tx->ms->frozendbi, &k, NULL);
		if (rc != 0 && rc != MDB_NOTFOUND)
			return (ms_txn_fail(tx, rc));
		d->fgen = 0;
		d->flen = 0;
		d->count = 0;
		memset(d->fsha, 0, sizeof(d->fsha));
	} else {
		if ((rc = mdb_drop(tx->txn, t->dbi, 0)) != 0)
			return (ms_txn_fail(tx, rc));
		if ((t->def.mt_flags & MAPSTATE_T_EVICT) != 0 &&
		    (rc = mdb_drop(tx->txn, t->odbi, 0)) != 0)
			return (ms_txn_fail(tx, rc));
		d->count = 0;
	}
	tx->t[tid].cleared = true;
	tx->t[tid].dirty = true;
	return (0);
}

int
mapstate_source_set(struct mapstate_txn *tx, const void *buf, size_t len)
{
	MDB_val k, v;
	int error, rc;

	if ((error = ms_dead(tx->ms)) != 0)
		return (error);
	if (tx->failed != 0)
		return (ms_errno(tx->failed));
	if (len > tx->ms->schema.ms_source_max)
		return (EINVAL);
	k.mv_data = __DECONST(char *, MS_KEY_SRC);
	k.mv_size = sizeof(MS_KEY_SRC) - 1;
	v.mv_data = __DECONST(void *, buf);
	v.mv_size = len;
	if ((rc = mdb_put(tx->txn, tx->ms->metadbi, &k, &v, 0)) != 0)
		return (ms_txn_fail(tx, rc));
	return (0);
}

/*
 * Store a frozen image as the value of its table in ms.frozen: at least
 * one page long, so that LMDB puts it in overflow pages, then the
 * trailer (4.2).
 */
int
ms_txn_put_frozen(struct mapstate_txn *tx, uint32_t tid, const void *img,
    size_t ilen, uint64_t gen, const uint8_t sha[MS_SHA256_LEN])
{
	struct ms_table *t = &tx->ms->tables[tid];
	struct ms_tdesc *d = &tx->t[tid].d;
	MDB_val k, v;
	uint8_t *b;
	int rc;

	k.mv_data = t->name;
	k.mv_size = strlen(t->name);
	v.mv_size = MAX(ilen + FT_SIZE, (size_t)tx->ms->psize);
	v.mv_data = NULL;
	rc = mdb_put(tx->txn, tx->ms->frozendbi, &k, &v, MDB_RESERVE);
	if (rc != 0)
		return (ms_txn_fail(tx, rc));
	b = v.mv_data;
	memcpy(b, img, ilen);
	memset(b + ilen, 0, v.mv_size - ilen - FT_SIZE);
	b += v.mv_size - FT_SIZE;
	le64enc(b + FT_OFF_LEN, ilen);
	le64enc(b + FT_OFF_GEN, gen);
	memcpy(b + FT_OFF_MAGIC, FT_MAGIC, sizeof(FT_MAGIC));
	d->fgen = gen;
	d->flen = ilen;
	memcpy(d->fsha, sha, MS_SHA256_LEN);
	tx->t[tid].cleared = true;
	tx->t[tid].dirty = true;
	return (0);
}

static int
ms_put_desc(struct mapstate_txn *tx, uint32_t i)
{
	char key[NAME_MAX + 8];
	uint8_t b[TD_SIZE];
	MDB_val k, v;
	int rc;

	if (ms_table_key(&tx->ms->tables[i], key, sizeof(key)) != 0)
		return (EINVAL);
	ms_tdesc_encode(&tx->t[i].d, b);
	k.mv_data = key;
	k.mv_size = strlen(key);
	v.mv_data = b;
	v.mv_size = sizeof(b);
	if ((rc = mdb_put(tx->txn, tx->ms->metadbi, &k, &v, 0)) != 0)
		return (ms_txn_fail(tx, rc));
	return (0);
}

int
mapstate_txn_commit(struct mapstate_txn *tx)
{
	struct mapstate *ms = tx->ms;
	struct ms_table *t;
	struct ms_hdr *h = &tx->hdr;
	uint8_t hb[HDR_SIZE];
	MDB_val k, v;
	uint64_t epoch, wmask;
	uint32_t i;
	int error, rc;
	bool publish;

	if ((error = ms_dead(ms)) != 0) {
		ms_txn_free(tx);
		return (error);
	}
	if (tx->fz != NULL) {
		/* A frozen build must be committed or aborted first. */
		return (EBUSY);
	}
	if (tx->failed != 0) {
		error = ms_errno(tx->failed);
		mapstate_txn_abort(tx);
		return (error);
	}
	h->commit_seq++;
	/* Compat features activate freely; the others only if allowed. */
	h->feat[MAPSTATE_F_COMPAT] |= ms->known[MAPSTATE_F_COMPAT];
	if ((ms->oflags & MAPSTATE_O_ACTIVATE) != 0) {
		h->feat[MAPSTATE_F_RO_COMPAT] |= ms->known[MAPSTATE_F_RO_COMPAT];
		h->feat[MAPSTATE_F_INCOMPAT] |= ms->known[MAPSTATE_F_INCOMPAT];
	}
	wmask = ms->known[0] | ms->known[1] | ms->known[2];
	h->writer_mask = wmask;
	memcpy(h->digest, ms->digest, sizeof(h->digest));
	for (i = 0; i < ms->ntables; i++) {
		t = &ms->tables[i];
		/*
		 * Maintenance stamps (7.7): every commit by a writer that
		 * knows a compat table stamps it, unless the table is stale
		 * and was not redone in this commit.
		 */
		if ((t->def.mt_feature & ms->known[MAPSTATE_F_COMPAT]) != 0 &&
		    (atomic_load_explicit(&t->state, memory_order_relaxed) ==
		    MAPSTATE_TS_OK || tx->t[i].cleared)) {
			tx->t[i].d.maint_seq = h->commit_seq;
			tx->t[i].d.maint_mask = wmask;
			tx->t[i].dirty = true;
		}
		if ((tx->t[i].dirty || !t->in_store) &&
		    (error = ms_put_desc(tx, i)) != 0) {
			mapstate_txn_abort(tx);
			return (error);
		}
	}
	ms_hdr_encode(h, hb);
	k.mv_data = __DECONST(char *, MS_KEY_HDR);
	k.mv_size = sizeof(MS_KEY_HDR) - 1;
	v.mv_data = hb;
	v.mv_size = sizeof(hb);
	if ((rc = mdb_put(tx->txn, ms->metadbi, &k, &v, 0)) != 0) {
		error = ms_txn_fail(tx, rc);
		mapstate_txn_abort(tx);
		return (error);
	}
	rc = mdb_txn_commit(tx->txn);
	if (rc != 0) {
		if (rc == MDB_MAP_FULL)
			atomic_fetch_add_explicit(&ms->st.map_full, 1,
			    memory_order_relaxed);
		ms_txn_free(tx);
		return (ms_errno(rc));
	}
	/* Publish, still under wlock; views see new DBIs from epoch on. */
	epoch = atomic_load_explicit(&ms->dbi_epoch, memory_order_relaxed) + 1;
	publish = false;
	ms->hdr = *h;
	ms->have_hdr = true;
	ms->prevsnap = false;
	for (i = 0; i < ms->ntables; i++) {
		t = &ms->tables[i];
		t->d = tx->t[i].d;
		t->in_store = true;
		if (tx->t[i].create)
			t->have_dbi = true;
		if (tx->t[i].create || (tx->t[i].cleared &&
		    atomic_load_explicit(&t->state, memory_order_relaxed) ==
		    MAPSTATE_TS_ABSENT)) {
			atomic_store_explicit(&t->state, MAPSTATE_TS_OK,
			    memory_order_relaxed);
			atomic_store_explicit(&t->present_epoch, epoch,
			    memory_order_relaxed);
			publish = true;
		}
	}
	if (publish)
		atomic_store_explicit(&ms->dbi_epoch, epoch,
		    memory_order_release);
	ms_publish_meta(ms);
	atomic_fetch_add_explicit(&ms->st.commits, 1, memory_order_relaxed);
	if ((ms->schema.ms_flags & MAPSTATE_S_DURABLE) != 0)
		atomic_fetch_add_explicit(&ms->st.syncs, 1,
		    memory_order_relaxed);
	ms_txn_free(tx);
	return (0);
}
