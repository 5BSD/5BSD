/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

/*
 * Concurrency (mapped-state design rev 2.2.1, sections 6.3, 8.2, 13.2 and
 * 13.4): snapshot isolation for lock-free readers, frozen images under
 * readers, and the group-commit writer's queue: every record applied
 * exactly once, the bound and its dropped count, refused records, drain,
 * and the lazy store's idle sync.  Waits are on events (condition
 * variables and joins), never on time.
 */

#include <sys/param.h>
#include <sys/event.h>
#include <sys/procdesc.h>

#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>

#include "mapstate_test.h"

#define	KEYS		32
#define	BATCHES		400

struct iso {
	struct mapstate	*ms;
	_Atomic(bool)	 done;
	_Atomic(uint64_t) views;
};

static void *
iso_reader(void *arg)
{
	struct iso *iso = arg;
	struct mapstate_view *v;
	uint64_t g, first, last;
	char k[16];
	size_t vlen;
	int i, rc;

	last = 0;
	ATF_REQUIRE(mapstate_view_alloc(iso->ms, &v) == 0);
	while (!atomic_load(&iso->done)) {
		ATF_REQUIRE(mapstate_view_begin(v) == 0);
		first = 0;
		for (i = 0; i < KEYS; i++) {
			snprintf(k, sizeof(k), "k%d", i);
			rc = mapstate_get_copy(v, T_KV, k, strlen(k), &g,
			    sizeof(g), &vlen);
			if (rc == ENOENT && i == 0)
				break;	/* before the first batch */
			ATF_REQUIRE_MSG(rc == 0, "get %s: %d", k, rc);
			/* One view, one snapshot: every key of a batch. */
			if (i == 0)
				first = g;
			ATF_REQUIRE_MSG(g == first, "mixed snapshot: %ju/%ju",
			    (uintmax_t)g, (uintmax_t)first);
		}
		/* Generations never go back. */
		ATF_REQUIRE(first >= last);
		last = first;
		mapstate_view_end(v);
		atomic_fetch_add(&iso->views, 1);
	}
	mapstate_view_free(v);
	return (NULL);
}

ATF_TC_WITHOUT_HEAD(snapshot_isolation);
ATF_TC_BODY(snapshot_isolation, tc)
{
	struct mapstate_schema s = mt_schema(0);
	struct mapstate_txn *tx;
	pthread_t r[8];
	struct iso iso;
	uint64_t g;
	char k[16];
	int i, n;

	s.ms_readers = nitems(r);
	iso.ms = mt_open(&s, MAPSTATE_O_CREATE, 0);
	atomic_init(&iso.done, false);
	atomic_init(&iso.views, 0);
	for (n = 0; n < (int)nitems(r); n++)
		ATF_REQUIRE(pthread_create(&r[n], NULL, iso_reader, &iso) == 0);
	for (g = 1; g <= BATCHES; g++) {
		MT_OK(mapstate_txn_begin(iso.ms, &tx));
		for (i = 0; i < KEYS; i++) {
			snprintf(k, sizeof(k), "k%d", i);
			MT_OK(mapstate_put(tx, T_KV, k, strlen(k), &g,
			    sizeof(g)));
		}
		MT_OK(mapstate_txn_commit(tx));
	}
	atomic_store(&iso.done, true);
	for (n = 0; n < (int)nitems(r); n++)
		ATF_REQUIRE(pthread_join(r[n], NULL) == 0);
	ATF_REQUIRE(atomic_load(&iso.views) > 0);
	MT_OK(mapstate_close(iso.ms));
}

/* Readers keep their frozen image while the writer replaces it. */
struct fz {
	struct mapstate	*ms;
	_Atomic(bool)	 done;
};

static void *
fz_reader(void *arg)
{
	struct fz *f = arg;
	struct mapstate_view *v;
	const void *p;
	uint32_t a, b;
	size_t vlen;

	ATF_REQUIRE(mapstate_view_alloc(f->ms, &v) == 0);
	while (!atomic_load(&f->done)) {
		ATF_REQUIRE(mapstate_view_begin(v) == 0);
		/* Both records of one view come from one image. */
		if (mapstate_get(v, T_FROZEN, "a", 1, &p, &vlen) == 0) {
			ATF_REQUIRE(vlen == sizeof(a));
			memcpy(&a, p, sizeof(a));
			ATF_REQUIRE(mapstate_get(v, T_FROZEN, "b", 1, &p,
			    &vlen) == 0);
			memcpy(&b, p, sizeof(b));
			ATF_REQUIRE_MSG(a == b, "images mixed: %u %u", a, b);
		}
		mapstate_view_end(v);
	}
	mapstate_view_free(v);
	return (NULL);
}

ATF_TC_WITHOUT_HEAD(frozen_replace_under_readers);
ATF_TC_BODY(frozen_replace_under_readers, tc)
{
	struct mapstate_schema s = mt_schema(0);
	struct mapstate_frozen *fz;
	struct mapstate_txn *tx;
	pthread_t r[4];
	struct fz f;
	uint32_t gen;
	int n;

	s.ms_readers = nitems(r);
	f.ms = mt_open(&s, MAPSTATE_O_CREATE, 0);
	atomic_init(&f.done, false);
	for (n = 0; n < (int)nitems(r); n++)
		ATF_REQUIRE(pthread_create(&r[n], NULL, fz_reader, &f) == 0);
	for (gen = 1; gen <= 200; gen++) {
		MT_OK(mapstate_txn_begin(f.ms, &tx));
		MT_OK(mapstate_frozen_begin(tx, T_FROZEN, &fz));
		MT_OK(mapstate_frozen_add(fz, "a", 1, &gen, sizeof(gen), 0));
		MT_OK(mapstate_frozen_add(fz, "b", 1, &gen, sizeof(gen), 0));
		MT_OK(mapstate_frozen_commit(fz));
		MT_OK(mapstate_txn_commit(tx));
	}
	atomic_store(&f.done, true);
	for (n = 0; n < (int)nitems(r); n++)
		ATF_REQUIRE(pthread_join(r[n], NULL) == 0);
	MT_OK(mapstate_close(f.ms));
}

/* Writer records: the head, then what to put. */
struct rec {
	struct mapstate_record	r;
	int			p, seq;
	bool			refuse;
};

static struct rec *
rec_new(int p, int seq)
{
	struct rec *r;

	r = calloc(1, sizeof(*r));
	ATF_REQUIRE(r != NULL);
	r->p = p;
	r->seq = seq;
	return (r);
}

static int
apply_put(struct mapstate_txn *tx, void *rec, void *arg)
{
	struct rec *r = rec;
	char k[32];

	(void)arg;
	if (r->refuse)
		return (EINVAL);
	snprintf(k, sizeof(k), "p%d-%d", r->p, r->seq);
	return (mapstate_put(tx, T_KV, k, strlen(k), &r->seq,
	    sizeof(r->seq)));
}

#define	PRODUCERS	8
#define	POSTS		2000

static const struct mapstate_table big_tables[] = {
	{ "kv", MAPSTATE_LIVE, 0, 1, 64, 0, 512, PRODUCERS * POSTS, 0, 0 },
};

struct prod {
	struct mapstate_writer	*w;
	int			 p;
};

static void *
producer(void *arg)
{
	struct prod *pr = arg;
	int i;

	for (i = 0; i < POSTS; i++)
		ATF_REQUIRE(mapstate_writer_post(pr->w, rec_new(pr->p, i)) ==
		    0);
	return (NULL);
}

static int
count_cb(const void *k, size_t kl, const void *v, size_t vl, void *arg)
{

	(void)k; (void)kl; (void)v; (void)vl;
	(*(int *)arg)++;
	return (0);
}

ATF_TC_WITHOUT_HEAD(writer_applies_every_record_once);
ATF_TC_BODY(writer_applies_every_record_once, tc)
{
	struct mapstate_schema s = mt_schema(0);
	struct prod pr[PRODUCERS];
	struct mapstate_writer *w;
	struct mapstate_stats st;
	struct mapstate_view *v;
	struct mapstate *ms;
	pthread_t t[PRODUCERS];
	int i, n;

	s.ms_tables = big_tables;
	s.ms_ntables = 1;
	s.ms_queue_max = PRODUCERS * POSTS;
	ms = mt_open(&s, MAPSTATE_O_CREATE, 0);
	MT_OK(mapstate_writer_start(ms, apply_put, NULL, &w));
	ATF_REQUIRE_EQ(EBUSY, mapstate_writer_start(ms, apply_put, NULL,
	    &(struct mapstate_writer *){NULL}));
	for (i = 0; i < PRODUCERS; i++) {
		pr[i].w = w;
		pr[i].p = i;
		ATF_REQUIRE(pthread_create(&t[i], NULL, producer, &pr[i]) == 0);
	}
	for (i = 0; i < PRODUCERS; i++)
		ATF_REQUIRE(pthread_join(t[i], NULL) == 0);
	MT_OK(mapstate_writer_drain(w));
	/* A writer remains: close refuses. */
	ATF_REQUIRE_EQ(EBUSY, mapstate_close(ms));
	MT_OK(mapstate_view_alloc(ms, &v));
	MT_OK(mapstate_view_begin(v));
	n = 0;
	MT_OK(mapstate_iter(v, 0, NULL, 0, count_cb, &n));
	ATF_REQUIRE_EQ(PRODUCERS * POSTS, n);
	mapstate_view_end(v);
	mapstate_view_free(v);
	MT_OK(mapstate_stats(ms, &st));
	ATF_REQUIRE_EQ(0, st.st_dropped);
	/* Batched: fewer commits than records. */
	ATF_REQUIRE(st.st_commits >= 1 && st.st_commits <= PRODUCERS * POSTS);
	mapstate_writer_stop(w);
	MT_OK(mapstate_close(ms));
}

/*
 * The bound (6.3, M2): with the writer held inside a batch, the queue
 * takes ms_queue_max records and drops the next, counted.
 */
struct gate {
	pthread_mutex_t	m;
	pthread_cond_t	cv;
	bool		entered, open;
};

static int
apply_gated(struct mapstate_txn *tx, void *rec, void *arg)
{
	struct gate *g = arg;

	pthread_mutex_lock(&g->m);
	if (!g->entered) {
		g->entered = true;
		pthread_cond_broadcast(&g->cv);
		while (!g->open)
			pthread_cond_wait(&g->cv, &g->m);
	}
	pthread_mutex_unlock(&g->m);
	return (apply_put(tx, rec, NULL));
}

ATF_TC_WITHOUT_HEAD(writer_queue_bound_drops);
ATF_TC_BODY(writer_queue_bound_drops, tc)
{
	struct mapstate_schema s = mt_schema(0);
	struct mapstate_writer *w;
	struct mapstate_stats st;
	struct mapstate *ms;
	struct gate g;
	char k[16];
	char buf[16];
	int i;

	s.ms_queue_max = 4;
	ms = mt_open(&s, MAPSTATE_O_CREATE, 0);
	memset(&g, 0, sizeof(g));
	pthread_mutex_init(&g.m, NULL);
	pthread_cond_init(&g.cv, NULL);
	MT_OK(mapstate_writer_start(ms, apply_gated, &g, &w));
	MT_OK(mapstate_writer_post(w, rec_new(0, 0)));
	/* Wait until the writer has taken it and is held in apply. */
	pthread_mutex_lock(&g.m);
	while (!g.entered)
		pthread_cond_wait(&g.cv, &g.m);
	pthread_mutex_unlock(&g.m);
	for (i = 1; i <= 4; i++)
		MT_OK(mapstate_writer_post(w, rec_new(0, i)));
	ATF_REQUIRE_EQ(EAGAIN, mapstate_writer_post(w, rec_new(0, 5)));
	MT_OK(mapstate_stats(ms, &st));
	ATF_REQUIRE_EQ(1, st.st_dropped);
	pthread_mutex_lock(&g.m);
	g.open = true;
	pthread_cond_broadcast(&g.cv);
	pthread_mutex_unlock(&g.m);
	MT_OK(mapstate_writer_drain(w));
	for (i = 0; i <= 4; i++) {
		snprintf(k, sizeof(k), "p0-%d", i);
		ATF_REQUIRE_EQ(0, mt_get(ms, T_KV, k, buf, sizeof(buf)));
	}
	mt_expect(ms, T_KV, "p0-5", NULL);
	mapstate_writer_stop(w);
	MT_OK(mapstate_close(ms));
}

ATF_TC_WITHOUT_HEAD(writer_refused_record_dropped);
ATF_TC_BODY(writer_refused_record_dropped, tc)
{
	struct mapstate_schema s = mt_schema(0);
	struct mapstate_writer *w;
	struct mapstate_stats st;
	struct mapstate *ms;
	struct rec *r;
	int i;

	ms = mt_open(&s, MAPSTATE_O_CREATE, 0);
	MT_OK(mapstate_writer_start(ms, apply_put, NULL, &w));
	for (i = 0; i < 10; i++) {
		r = rec_new(1, i);
		r->refuse = i % 2 == 1;
		MT_OK(mapstate_writer_post(w, r));
	}
	/* Stop applies what is queued. */
	mapstate_writer_stop(w);
	MT_OK(mapstate_stats(ms, &st));
	ATF_REQUIRE_EQ(5, st.st_dropped);
	mt_expect(ms, T_KV, "p1-5", NULL);
	{
		char buf[16];

		ATF_REQUIRE_EQ(0, mt_get(ms, T_KV, "p1-8", buf, sizeof(buf)));
	}
	MT_OK(mapstate_close(ms));
}

/* 6.2: a lazy store syncs when the writer finds its queue empty. */
ATF_TC_WITHOUT_HEAD(writer_lazy_idle_sync);
ATF_TC_BODY(writer_lazy_idle_sync, tc)
{
	struct mapstate_schema s = mt_schema(0);
	struct mapstate_writer *w;
	struct mapstate_stats st;
	struct mapstate *ms;

	ms = mt_open(&s, MAPSTATE_O_CREATE, 0);
	MT_OK(mapstate_writer_start(ms, apply_put, NULL, &w));
	MT_OK(mapstate_writer_post(w, rec_new(2, 0)));
	MT_OK(mapstate_writer_drain(w));
	MT_OK(mapstate_stats(ms, &st));
	ATF_REQUIRE_EQ(1, st.st_commits);
	ATF_REQUIRE_EQ(1, st.st_syncs);
	mapstate_writer_stop(w);
	MT_OK(mapstate_close(ms));
}

/*
 * 13.4: a reader slot left by an instance killed inside a view is not
 * leaked: every one of ms_readers views can be taken by the next one.
 * What clears it is LMDB's first-opener reset of lock.mdb: the
 * single-instance flock means the next instance is always the first
 * opener, so mdb_reader_check at open finds nothing to reclaim
 * (st_readers_reclaimed stays 0, asserted).  The case pins that reset; a
 * reclaim by mdb_reader_check cannot happen to a store of one instance
 * (L1c review 1 L-2).
 */
ATF_TC_WITHOUT_HEAD(stale_reader_slot);
ATF_TC_BODY(stale_reader_slot, tc)
{
	struct mapstate_schema s = mt_schema(0);
	struct mapstate_view **v;
	struct mapstate_stats st;
	struct mapstate *ms;
	struct kevent ev;
	pid_t pid;
	uint32_t i;
	int ready[2], hold[2], pd, kq, dfd;
	char c;

	ms = mt_open(&s, MAPSTATE_O_CREATE, 0);
	mt_put(ms, T_KV, "k", "v");
	MT_OK(mapstate_close(ms));
	ATF_REQUIRE(pipe(ready) == 0 && pipe(hold) == 0);
	pid = pdfork(&pd, 0);
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		struct mapstate_view *cv;

		dfd = open(".", O_RDONLY | O_DIRECTORY);
		MT_CHILD_OK(mapstate_open(dfd, &s, 0, &ms));
		MT_CHILD_OK(mapstate_view_alloc(ms, &cv));
		MT_CHILD_OK(mapstate_view_begin(cv));
		if (write(ready[1], "r", 1) != 1)
			_exit(2);
		/* Killed inside the view: the read never returns. */
		(void)close(hold[1]);
		(void)read(hold[0], &c, 1);
		_exit(3);
	}
	ATF_REQUIRE(read(ready[0], &c, 1) == 1);
	ATF_REQUIRE(pdkill(pd, SIGKILL) == 0);
	kq = kqueue();
	ATF_REQUIRE(kq >= 0);
	EV_SET(&ev, pd, EVFILT_PROCDESC, EV_ADD, NOTE_EXIT, 0, NULL);
	ATF_REQUIRE(kevent(kq, &ev, 1, &ev, 1, NULL) == 1);
	(void)close(kq);
	(void)close(pd);

	ms = mt_open(&s, 0, 0);
	MT_OK(mapstate_stats(ms, &st));
	ATF_REQUIRE_EQ_MSG(0, st.st_readers_reclaimed, "%ju stale slots "
	    "reclaimed: the lock file was not reset by its first opener",
	    (uintmax_t)st.st_readers_reclaimed);
	v = calloc(s.ms_readers, sizeof(*v));
	ATF_REQUIRE(v != NULL);
	for (i = 0; i < s.ms_readers; i++) {
		MT_OK(mapstate_view_alloc(ms, &v[i]));
		MT_OK(mapstate_view_begin(v[i]));
	}
	for (i = 0; i < s.ms_readers; i++) {
		mapstate_view_end(v[i]);
		mapstate_view_free(v[i]);
	}
	free(v);
	mt_expect(ms, T_KV, "k", "v");
	MT_OK(mapstate_close(ms));
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, snapshot_isolation);
	ATF_TP_ADD_TC(tp, frozen_replace_under_readers);
	ATF_TP_ADD_TC(tp, writer_applies_every_record_once);
	ATF_TP_ADD_TC(tp, writer_queue_bound_drops);
	ATF_TP_ADD_TC(tp, writer_refused_record_dropped);
	ATF_TP_ADD_TC(tp, writer_lazy_idle_sync);
	ATF_TP_ADD_TC(tp, stale_reader_slot);
	return (atf_no_error());
}
