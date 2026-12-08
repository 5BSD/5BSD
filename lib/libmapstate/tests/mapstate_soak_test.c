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
 * live table, replaces the frozen image, holds the writer at its queue's
 * bound, and stalls a reader across the cycle's commits (one reader thread
 * for the run, released by the cycle's end, an event).  The writer's apply waits on a gate the cycle
 * opens only after its posts, so the writer holds at most one batch (at
 * most ms_queue_max records) and the queue at most ms_queue_max more:
 * 2 * ms_queue_max + 1 posts are refused at least once.  Assertions after
 * every cycle:
 *   - the data file stays within the schema's map size;
 *   - no reader slot leaks: once the stalled reader is gone, every one of
 *     ms_readers views can be begun;
 *   - the writer refused a post this cycle, and every refused post is
 *     counted as dropped;
 * and at the end the store verifies.
 *
 * The run ends at steady state, not after a guessed time: when, for
 * ms_readers + 2 cycles in a row (the image generations a store can pin,
 * 4.3), the data file has not grown.  A store that keeps growing reaches
 * its map size and fails there, so the run ends either way.  Over those
 * steady cycles the bytes the process has allocated (jemalloc's
 * stats.allocated, with the thread caches off, so a freed object is not
 * counted) must not grow: every cycle ends in the same quiescent state
 * (writer drained, reader gone), so any growth is a leak, down to one
 * allocation per cycle.  soak_cycles=N adds N cycles after steady state,
 * for a longer campaign, under the same rule; one longer than kyua's case
 * timeout runs the program directly:
 *	mapstate_soak_test -v soak=yes -v soak_cycles=N soak
 */

#include <sys/param.h>

#include <malloc_np.h>
#include <pthread.h>

#include "mapstate_test.h"

/*
 * Thread caches off (malloc(3)): an object freed into a cache would count
 * as allocated, and the writer's cache cannot be flushed from here.
 */
extern const char *malloc_conf;
const char *malloc_conf = "tcache:false";

/* The writer's gate: apply waits until the cycle has made its posts. */
struct gate {
	pthread_mutex_t		 mtx;
	pthread_cond_t		 cv;
	bool			 open;
};

static struct gate gate = {
	.mtx = PTHREAD_MUTEX_INITIALIZER,
	.cv = PTHREAD_COND_INITIALIZER,
	.open = true,
};

static void
gate_set(bool open)
{

	(void)pthread_mutex_lock(&gate.mtx);
	gate.open = open;
	(void)pthread_cond_broadcast(&gate.cv);
	(void)pthread_mutex_unlock(&gate.mtx);
}

/* The bytes allocated now (stats.allocated, after an epoch refresh). */
static size_t
allocated(void)
{
	uint64_t epoch = 1;
	size_t a, len;

	len = sizeof(epoch);
	ATF_REQUIRE(mallctl("epoch", &epoch, &len, &epoch, len) == 0);
	len = sizeof(a);
	ATF_REQUIRE(mallctl("stats.allocated", &a, &len, NULL, 0) == 0);
	return (a);
}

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
	(void)pthread_mutex_lock(&gate.mtx);
	while (!gate.open)
		(void)pthread_cond_wait(&gate.cv, &gate.mtx);
	(void)pthread_mutex_unlock(&gate.mtx);
	snprintf(k, sizeof(k), "w%ju", (uintmax_t)(r->n %
	    mt_tables[T_KV].mt_max_entries));
	return (mapstate_put(tx, T_KV, k, strlen(k), "w", 1));
}

/*
 * A reader that holds a view across each cycle's commits.  One thread for
 * the whole run, driven by cycle numbers (events), so that no thread is
 * created per cycle: a new thread's allocations in libthr would read as
 * growth of the allocated bytes.
 */
struct stall {
	struct mapstate		*ms;
	pthread_mutex_t		 mtx;
	pthread_cond_t		 cv;
	uint64_t		 want, begun, release, done;
	bool			 quit;
};

static struct stall stall = {
	.mtx = PTHREAD_MUTEX_INITIALIZER,
	.cv = PTHREAD_COND_INITIALIZER,
};

static void *
stall_reader(void *arg)
{
	struct stall *st = arg;
	struct mapstate_view *v;
	uint64_t c;

	(void)pthread_mutex_lock(&st->mtx);
	for (;;) {
		while (!st->quit && st->want == st->done)
			(void)pthread_cond_wait(&st->cv, &st->mtx);
		if (st->quit)
			break;
		c = st->want;
		(void)pthread_mutex_unlock(&st->mtx);
		/* Its view counts against ms_readers only within the cycle. */
		MT_OK(mapstate_view_alloc(st->ms, &v));
		MT_OK(mapstate_view_begin(v));
		(void)pthread_mutex_lock(&st->mtx);
		st->begun = c;
		(void)pthread_cond_broadcast(&st->cv);
		while (st->release != c)
			(void)pthread_cond_wait(&st->cv, &st->mtx);
		(void)pthread_mutex_unlock(&st->mtx);
		mapstate_view_end(v);
		mapstate_view_free(v);
		(void)pthread_mutex_lock(&st->mtx);
		st->done = c;
		(void)pthread_cond_broadcast(&st->cv);
	}
	(void)pthread_mutex_unlock(&st->mtx);
	return (NULL);
}

/* Set field to value and wait until the reader has acted on it. */
static void
stall_step(uint64_t *field, uint64_t value, const uint64_t *ack)
{

	(void)pthread_mutex_lock(&stall.mtx);
	*field = value;
	(void)pthread_cond_broadcast(&stall.cv);
	while (*ack != value)
		(void)pthread_cond_wait(&stall.cv, &stall.mtx);
	(void)pthread_mutex_unlock(&stall.mtx);
}

static void
cycle(struct mapstate *ms, struct mapstate_writer *w, uint64_t c,
    uint64_t *refused)
{
	struct mapstate_frozen *fz;
	struct mapstate_txn *tx;
	struct rec *r;
	uint64_t i, posts, before;
	char k[24];

	/* The reader begins its view (cycle c + 1, numbered from 1). */
	stall_step(&stall.want, c + 1, &stall.begun);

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
	/* The writer at its bound (see above): what it refuses is dropped. */
	posts = 2 * (uint64_t)mt_schema(0).ms_queue_max + 1;
	before = *refused;
	gate_set(false);
	for (i = 0; i < posts; i++) {
		r = calloc(1, sizeof(*r));
		ATF_REQUIRE(r != NULL);
		r->n = c * posts + i;
		if (mapstate_writer_post(w, r) == EAGAIN)
			(*refused)++;
	}
	gate_set(true);
	ATF_REQUIRE_MSG(*refused > before, "cycle %ju: %ju posts against a "
	    "held writer, none refused", (uintmax_t)c, (uintmax_t)posts);
	MT_OK(mapstate_writer_drain(w));

	/* The reader ends its view. */
	stall_step(&stall.release, c + 1, &stall.done);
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
	pthread_t th;
	uint64_t c, steady, extra, refused, last_file;
	size_t len, base, now;
	bool tcache;

	if (strcmp(atf_tc_get_config_var_wd(tc, "soak", "no"), "yes") != 0)
		atf_tc_skip("DEFERRED_SOAK_TIER: a soak runs with the test "
		    "variable soak=yes");
	extra = strtoull(atf_tc_get_config_var_wd(tc, "soak_cycles", "0"),
	    NULL, 10);
	len = sizeof(tcache);
	ATF_REQUIRE(mallctl("opt.tcache", &tcache, &len, NULL, 0) == 0);
	ATF_REQUIRE_MSG(!tcache, "malloc_conf did not turn the thread caches "
	    "off");
	ms = mt_open(&s, MAPSTATE_O_CREATE, 0);
	stall.ms = ms;
	ATF_REQUIRE(pthread_create(&th, NULL, stall_reader, &stall) == 0);
	MT_OK(mapstate_writer_start(ms, apply, NULL, &w));
	refused = 0;
	last_file = 0;
	steady = 0;
	base = 0;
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
		now = allocated();
		if (st.st_file_bytes > last_file) {
			steady = 0;
			base = now;	/* the window's first cycle */
		} else {
			steady++;
			ATF_REQUIRE_MSG(now <= base, "cycle %ju: %zu bytes "
			    "allocated, %zu when the file stopped growing: a "
			    "leak of %zu bytes", (uintmax_t)c, now, base,
			    now - base);
		}
		last_file = st.st_file_bytes;
		if (steady >= (uint64_t)s.ms_readers + 2) {
			if (extra == 0)
				break;
			extra--;
		}
	}
	printf("steady after %ju cycles: file %ju bytes, %zu bytes allocated, "
	    "%ju posts dropped\n", (uintmax_t)c + 1, (uintmax_t)last_file,
	    now, (uintmax_t)refused);
	(void)pthread_mutex_lock(&stall.mtx);
	stall.quit = true;
	(void)pthread_cond_broadcast(&stall.cv);
	(void)pthread_mutex_unlock(&stall.mtx);
	ATF_REQUIRE(pthread_join(th, NULL) == 0);
	mapstate_writer_stop(w);
	ATF_REQUIRE(mapstate_verify(ms, &rep) == 0);
	MT_OK(mapstate_close(ms));
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, soak);
	return (atf_no_error());
}
