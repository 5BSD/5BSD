/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

/*
 * The group-commit writer (mapped-state design rev 2.2.1, section 6.3).
 *
 * The queue is a lock-free push list: head is an atomic pointer, and an
 * atomic count bounds it at the schema's ms_queue_max records; a record
 * over the bound is dropped and counted (cache semantics).  The design's
 * pseudocode, verbatim:
 *
 * Producer:
 *	if (atomic_fetch_add(&count, 1) >= mw_queue_max) {
 *		atomic_fetch_sub(&count, 1); dropped++ (atomic); free(rec); return EAGAIN;
 *	}
 *	do { old = atomic_load_acquire(&head); rec->next = old; }
 *	while (!atomic_compare_exchange_weak_release(&head, &old, rec));
 *	if (old == NULL) { pthread_mutex_lock(&m); pthread_cond_signal(&cv);
 *		pthread_mutex_unlock(&m); }
 *
 * Writer:
 *	for (;;) {
 *		pthread_mutex_lock(&m);
 *		while (atomic_load_acquire(&head) == NULL && !stopping)
 *			pthread_cond_wait(&cv, &m);
 *		pthread_mutex_unlock(&m);
 *		list = atomic_exchange_acq_rel(&head, NULL);
 *		n = reverse_and_count(list); atomic_fetch_sub(&count, n);
 *		apply all in one txn; commit;
 *		if (atomic_load_acquire(&head) == NULL) idle sync (lazy);
 *	}
 *
 * No lost wake-up: the proof is section 6.3's ("No lost wake-up (proof)").
 * A push whose CAS installs the first node either precedes the writer's
 * test of head under m in head's modification order (the writer does not
 * wait), or follows a test that read NULL, in which case the writer is
 * blocked in cond_wait, which released m atomically, and the push's
 * signal under m wakes it.  Later pushes are taken by the exchange.
 *
 * Two additions, neither of which changes that argument:
 * - the exchange is made while m is still held, and a "busy" flag is set
 *   with it, so that mapstate_writer_drain() can wait, on its own
 *   condition variable, for "queue empty and nothing being applied";
 * - stop sets stopping under m and broadcasts; the writer then applies
 *   what is queued and exits.
 */

#include <sys/types.h>

#include <errno.h>
#include <pthread.h>
#include <stdlib.h>

#include "mapstate_impl.h"

struct mapstate_writer {
	struct mapstate		*ms;
	mapstate_apply_fn	*apply;
	void			*arg;
	_Atomic(struct mapstate_record *) head;
	_Atomic(uint64_t)	 count;
	uint64_t		 queue_max;
	pthread_mutex_t		 m;
	pthread_cond_t		 cv;		/* the writer waits here */
	pthread_cond_t		 idle;		/* drain waits here */
	bool			 stopping;	/* under m */
	bool			 busy;		/* under m: applying a batch */
	uint64_t		 unsynced;	/* writer thread only */
	pthread_t		 thread;
};

static void
mw_drop(struct mapstate_writer *w, struct mapstate_record *list)
{
	struct mapstate_record *r;

	while ((r = list) != NULL) {
		list = r->mr_next;
		free(r);
		atomic_fetch_add_explicit(&w->ms->st.dropped, 1,
		    memory_order_relaxed);
	}
}

/*
 * Apply a batch in one transaction.  A record the consumer's apply
 * function refuses is dropped and counted; an LMDB failure (MAP_FULL
 * included, which is never an eviction trigger) drops the whole batch.
 */
static void
mw_apply(struct mapstate_writer *w, struct mapstate_record *list, uint64_t n)
{
	struct mapstate *ms = w->ms;
	struct mapstate_record *r, *next;
	struct mapstate_txn *tx;
	uint64_t refused;
	int error;

	if (ms_txn_begin(ms, &tx) != 0) {
		mw_drop(w, list);
		return;
	}
	refused = 0;
	for (r = list; r != NULL; r = r->mr_next) {
		error = w->apply(tx, r, w->arg);
		if (tx->failed != 0)
			break;
		if (error != 0)
			refused++;
	}
	if (tx->failed != 0) {
		mapstate_txn_abort(tx);
		mw_drop(w, list);
		return;
	}
	error = mapstate_txn_commit(tx);
	for (r = list; r != NULL; r = next) {
		next = r->mr_next;
		free(r);
	}
	atomic_fetch_add_explicit(&ms->st.dropped, error != 0 ? n : refused,
	    memory_order_relaxed);
	if (error == 0)
		w->unsynced += n - refused;
}

/* A lazy store syncs at idle, and after lazy_max_records if declared. */
static void
mw_sync(struct mapstate_writer *w, bool idle)
{
	struct mapstate *ms = w->ms;
	uint64_t max = ms->schema.ms_lazy_max_records;

	if ((ms->schema.ms_flags & MAPSTATE_S_DURABLE) != 0 || ms->anon ||
	    w->unsynced == 0)
		return;
	if (!idle && (max == 0 || w->unsynced < max))
		return;
	if (mdb_env_sync(ms->env, 1) == 0) {
		atomic_fetch_add_explicit(&ms->st.syncs, 1,
		    memory_order_relaxed);
		w->unsynced = 0;
	}
}

static void *
mw_main(void *arg)
{
	struct mapstate_writer *w = arg;
	struct mapstate_record *list, *r, *rev;
	uint64_t n;
	bool stop;

	for (;;) {
		(void)pthread_mutex_lock(&w->m);
		while (atomic_load_explicit(&w->head, memory_order_acquire) ==
		    NULL && !w->stopping)
			(void)pthread_cond_wait(&w->cv, &w->m);
		stop = w->stopping;
		list = atomic_exchange_explicit(&w->head, NULL,
		    memory_order_acq_rel);
		w->busy = list != NULL;
		(void)pthread_mutex_unlock(&w->m);
		if (list == NULL && stop)
			break;
		/* Reverse to posting order, and count. */
		rev = NULL;
		n = 0;
		while ((r = list) != NULL) {
			list = r->mr_next;
			r->mr_next = rev;
			rev = r;
			n++;
		}
		atomic_fetch_sub_explicit(&w->count, n, memory_order_relaxed);
		mw_apply(w, rev, n);
		mw_sync(w, atomic_load_explicit(&w->head,
		    memory_order_acquire) == NULL);
		(void)pthread_mutex_lock(&w->m);
		w->busy = false;
		if (atomic_load_explicit(&w->head, memory_order_acquire) == NULL)
			(void)pthread_cond_broadcast(&w->idle);
		(void)pthread_mutex_unlock(&w->m);
	}
	mw_sync(w, true);
	return (NULL);
}

int
mapstate_writer_start(struct mapstate *ms, mapstate_apply_fn *apply,
    void *arg, struct mapstate_writer **wp)
{
	struct mapstate_writer *w;
	bool expect;
	int error;

	*wp = NULL;
	if ((error = ms_dead(ms)) != 0)
		return (error);
	if (ms->rdonly)
		return (EROFS);
	if (apply == NULL || ms->schema.ms_queue_max == 0)
		return (EINVAL);
	expect = false;
	if (!atomic_compare_exchange_strong(&ms->writer_active, &expect, true))
		return (EBUSY);
	if ((w = calloc(1, sizeof(*w))) == NULL) {
		atomic_store(&ms->writer_active, false);
		return (ENOMEM);
	}
	w->ms = ms;
	w->apply = apply;
	w->arg = arg;
	w->queue_max = ms->schema.ms_queue_max;
	atomic_init(&w->head, NULL);
	atomic_init(&w->count, 0);
	if ((error = pthread_mutex_init(&w->m, NULL)) != 0)
		goto fail;
	if ((error = pthread_cond_init(&w->cv, NULL)) != 0) {
		(void)pthread_mutex_destroy(&w->m);
		goto fail;
	}
	if ((error = pthread_cond_init(&w->idle, NULL)) != 0) {
		(void)pthread_cond_destroy(&w->cv);
		(void)pthread_mutex_destroy(&w->m);
		goto fail;
	}
	if ((error = pthread_create(&w->thread, NULL, mw_main, w)) != 0) {
		(void)pthread_cond_destroy(&w->idle);
		(void)pthread_cond_destroy(&w->cv);
		(void)pthread_mutex_destroy(&w->m);
		goto fail;
	}
	*wp = w;
	return (0);
fail:
	free(w);
	atomic_store(&ms->writer_active, false);
	return (error);
}

/*
 * Queue a record: lock-free.  The record begins with struct
 * mapstate_record and was allocated with malloc(3); it belongs to the
 * library on every return.  EAGAIN: the queue is at its bound, and the
 * record was dropped and counted.
 */
int
mapstate_writer_post(struct mapstate_writer *w, void *rec)
{
	struct mapstate_record *r = rec, *old;

	if (atomic_fetch_add_explicit(&w->count, 1, memory_order_relaxed) >=
	    w->queue_max) {
		atomic_fetch_sub_explicit(&w->count, 1, memory_order_relaxed);
		atomic_fetch_add_explicit(&w->ms->st.dropped, 1,
		    memory_order_relaxed);
		free(r);
		return (EAGAIN);
	}
	old = atomic_load_explicit(&w->head, memory_order_acquire);
	do {
		r->mr_next = old;
	} while (!atomic_compare_exchange_weak_explicit(&w->head, &old, r,
	    memory_order_release, memory_order_acquire));
	if (old == NULL) {
		(void)pthread_mutex_lock(&w->m);
		(void)pthread_cond_signal(&w->cv);
		(void)pthread_mutex_unlock(&w->m);
	}
	return (0);
}

/* Wait until the queue is empty and no batch is being applied. */
int
mapstate_writer_drain(struct mapstate_writer *w)
{

	(void)pthread_mutex_lock(&w->m);
	while (w->busy ||
	    atomic_load_explicit(&w->head, memory_order_acquire) != NULL)
		(void)pthread_cond_wait(&w->idle, &w->m);
	(void)pthread_mutex_unlock(&w->m);
	return (0);
}

/* Apply what is queued, sync a lazy store, and end the writer. */
void
mapstate_writer_stop(struct mapstate_writer *w)
{

	if (w == NULL)
		return;
	(void)pthread_mutex_lock(&w->m);
	w->stopping = true;
	(void)pthread_cond_broadcast(&w->cv);
	(void)pthread_mutex_unlock(&w->m);
	(void)pthread_join(w->thread, NULL);
	(void)pthread_cond_destroy(&w->idle);
	(void)pthread_cond_destroy(&w->cv);
	(void)pthread_mutex_destroy(&w->m);
	atomic_store(&w->ms->writer_active, false);
	free(w);
}
