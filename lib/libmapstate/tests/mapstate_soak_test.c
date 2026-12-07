/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

/*
 * Long-run soak (mapped-state design 13.7; rev 1 13.7 mapstate_soak_test),
 * on demand: it runs with the test variable soak=yes and otherwise skips
 * with DEFERRED_SOAK_TIER (vm-provider counts it, not as a pass).
 *
 * Each cycle churns the EVICT table through its whole bound, rewrites the
 * live table, replaces the frozen image, posts the writer's queue to its
 * bound, and stalls a reader across the cycle's commits (released by the
 * cycle's end, an event).  Assertions after every cycle:
 *   - the data file stays within the schema's map size;
 *   - no reader slot leaks: once the stalled reader is gone, every one of
 *     ms_readers views can be begun;
 *   - every post the writer refused is counted as dropped;
 * and at the end the store verifies.
 *
 * The run ends at steady state, not after a guessed time: when, for
 * ms_readers + 2 cycles in a row (the image generations a store can pin,
 * 4.3), neither the data file nor the process's resident high-water mark
 * has grown.  A store that keeps growing reaches its map size and fails
 * there, so the run ends either way.  soak_cycles=N adds N cycles after
 * steady state, for a longer campaign; one longer than kyua's case
 * timeout runs the program directly:
 *	mapstate_soak_test -v soak=yes -v soak_cycles=N soak
 */

#include <sys/param.h>
#include <sys/resource.h>

#include <pthread.h>

#include "mapstate_test.h"

struct rec {
	struct mapstate_record	 r;
	uint64_t		 n;
};

static int
apply(struct mapstate_txn *tx, void *recp, void *arg)
{
	struct rec *r = recp;
	char k[24];

	(void)arg;
	snprintf(k, sizeof(k), "w%ju", (uintmax_t)(r->n %
	    mt_tables[T_KV].mt_max_entries));
	return (mapstate_put(tx, T_KV, k, strlen(k), "w", 1));
}

/* A reader that holds a view until the cycle ends. */
struct stall {
	struct mapstate		*ms;
	pthread_mutex_t		 mtx;
	pthread_cond_t		 cv;
	bool			 begun, release;
};

static void *
stall_reader(void *arg)
{
	struct stall *st = arg;
	struct mapstate_view *v;

	MT_OK(mapstate_view_alloc(st->ms, &v));
	MT_OK(mapstate_view_begin(v));
	(void)pthread_mutex_lock(&st->mtx);
	st->begun = true;
	(void)pthread_cond_broadcast(&st->cv);
	while (!st->release)
		(void)pthread_cond_wait(&st->cv, &st->mtx);
	(void)pthread_mutex_unlock(&st->mtx);
	mapstate_view_end(v);
	mapstate_view_free(v);
	return (NULL);
}

static void
cycle(struct mapstate *ms, struct mapstate_writer *w, uint64_t c,
    uint64_t *refused)
{
	struct mapstate_frozen *fz;
	struct mapstate_txn *tx;
	struct stall st;
	struct rec *r;
	pthread_t th;
	uint64_t i;
	char k[24];

	memset(&st, 0, sizeof(st));
	st.ms = ms;
	(void)pthread_mutex_init(&st.mtx, NULL);
	(void)pthread_cond_init(&st.cv, NULL);
	ATF_REQUIRE(pthread_create(&th, NULL, stall_reader, &st) == 0);
	(void)pthread_mutex_lock(&st.mtx);
	while (!st.begun)
		(void)pthread_cond_wait(&st.cv, &st.mtx);
	(void)pthread_mutex_unlock(&st.mtx);

	/* The EVICT table through its whole bound, a key per commit. */
	for (i = 0; i < mt_tables[T_EVICT].mt_max_entries; i++) {
		snprintf(k, sizeof(k), "e%ju-%ju", (uintmax_t)c, (uintmax_t)i);
		MT_OK(mapstate_txn_begin(ms, &tx));
		MT_OK(mapstate_put(tx, T_EVICT, k, strlen(k), "e", 1));
		MT_OK(mapstate_txn_commit(tx));
	}
	/* The frozen image replaced. */
	MT_OK(mapstate_txn_begin(ms, &tx));
	MT_OK(mapstate_frozen_begin(tx, T_FROZEN, &fz));
	for (i = 0; i < mt_tables[T_EVICT].mt_max_entries; i++) {
		snprintf(k, sizeof(k), "f%ju", (uintmax_t)i);
		MT_OK(mapstate_frozen_add(fz, k, strlen(k), k, strlen(k), 0));
	}
	MT_OK(mapstate_frozen_commit(fz));
	MT_OK(mapstate_txn_commit(tx));
	/* The writer's queue to its bound: what it refuses is dropped. */
	for (i = 0; i <= mt_schema(0).ms_queue_max; i++) {
		r = calloc(1, sizeof(*r));
		ATF_REQUIRE(r != NULL);
		r->n = c * (mt_schema(0).ms_queue_max + 1) + i;
		if (mapstate_writer_post(w, r) == EAGAIN)
			(*refused)++;
	}
	MT_OK(mapstate_writer_drain(w));

	(void)pthread_mutex_lock(&st.mtx);
	st.release = true;
	(void)pthread_cond_broadcast(&st.cv);
	(void)pthread_mutex_unlock(&st.mtx);
	ATF_REQUIRE(pthread_join(th, NULL) == 0);
}

/* No reader slot leaks: every one of the schema's views can be begun. */
static void
every_slot_free(struct mapstate *ms, uint32_t readers, uint64_t c)
{
	struct mapstate_view **v;
	uint32_t i;

	v = calloc(readers, sizeof(*v));
	ATF_REQUIRE(v != NULL);
	for (i = 0; i < readers; i++) {
		MT_OK(mapstate_view_alloc(ms, &v[i]));
		ATF_REQUIRE_MSG(mapstate_view_begin(v[i]) == 0, "cycle %ju: "
		    "view %u of %u: a reader slot leaked", (uintmax_t)c, i + 1,
		    readers);
	}
	for (i = 0; i < readers; i++) {
		mapstate_view_end(v[i]);
		mapstate_view_free(v[i]);
	}
	free(v);
}

ATF_TC(soak);
ATF_TC_HEAD(soak, tc)
{

	atf_tc_set_md_var(tc, "descr", "churn at the EVICT bound, frozen "
	    "replaces, writer at its bound, stalled readers, until steady "
	    "state (soak=yes)");
}

ATF_TC_BODY(soak, tc)
{
	struct mapstate_schema s = mt_schema(0);
	struct mapstate_verify_report rep;
	struct mapstate_writer *w;
	struct mapstate_stats st;
	struct mapstate *ms;
	struct rusage ru;
	uint64_t c, steady, extra, refused, last_file;
	long last_rss;

	if (strcmp(atf_tc_get_config_var_wd(tc, "soak", "no"), "yes") != 0)
		atf_tc_skip("DEFERRED_SOAK_TIER: a soak runs with the test "
		    "variable soak=yes");
	extra = strtoull(atf_tc_get_config_var_wd(tc, "soak_cycles", "0"),
	    NULL, 10);
	ms = mt_open(&s, MAPSTATE_O_CREATE, 0);
	MT_OK(mapstate_writer_start(ms, apply, NULL, &w));
	refused = 0;
	last_file = 0;
	last_rss = 0;
	steady = 0;
	for (c = 0;; c++) {
		cycle(ms, w, c, &refused);
		MT_OK(mapstate_stats(ms, &st));
		ATF_REQUIRE_MSG(st.st_file_bytes <= st.st_map_bytes,
		    "cycle %ju: the data file (%ju) passed the map size (%ju)",
		    (uintmax_t)c, (uintmax_t)st.st_file_bytes,
		    (uintmax_t)st.st_map_bytes);
		every_slot_free(ms, s.ms_readers, c);
		ATF_REQUIRE_MSG(st.st_dropped == refused, "cycle %ju: %ju "
		    "posts refused, %ju counted dropped", (uintmax_t)c,
		    (uintmax_t)refused, (uintmax_t)st.st_dropped);
		ATF_REQUIRE(getrusage(RUSAGE_SELF, &ru) == 0);
		if (st.st_file_bytes > last_file || ru.ru_maxrss > last_rss)
			steady = 0;
		else
			steady++;
		last_file = st.st_file_bytes;
		last_rss = ru.ru_maxrss;
		if (steady >= (uint64_t)s.ms_readers + 2) {
			if (extra == 0)
				break;
			extra--;
		}
	}
	printf("steady after %ju cycles: file %ju bytes, maxrss %ld KB, "
	    "%ju posts dropped\n", (uintmax_t)c + 1, (uintmax_t)last_file,
	    last_rss, (uintmax_t)refused);
	mapstate_writer_stop(w);
	ATF_REQUIRE(mapstate_verify(ms, &rep) == 0);
	MT_OK(mapstate_close(ms));
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, soak);
	return (atf_no_error());
}
