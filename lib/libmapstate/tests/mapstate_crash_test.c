/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

/*
 * Crash injection at every write step (mapped-state design 13.3, rev 1
 * 13.3 mapstate_crash_test).  A child runs the scripted workload of
 * mapstate_work.h once to count the calls that change the store (C).
 * Then, for every call i in 1..C and each fault (a crash before the call,
 * EIO, ENOSPC, a write torn at a sector), a child runs from the same
 * saved store to the fault, reporting each commit that returns on a pipe.
 * The parent waits for the child's exit, reopens the store and asserts:
 *   (a) the open succeeds; from a store its service had left unclean it
 *       may instead rebuild the DERIVED store (then empty), because the
 *       child's own unclean start can reach ms_unclean_max.  From a store
 *       closed in order no fault rebuilds: the fault is the child's
 *       first unclean start, which is verified and served (6.4).
 *   (b) the store holds the state after batch k, for k the last commit
 *       that returned or the one after it;
 *   (c) mapstate_verify() passes.
 * C comes from the counting run, not a constant.  The open itself runs in
 * the child, so the faults also land inside the open ladder: its epoch
 * writes, and, from an unclean store, the verify marker's.
 *
 * A torn write keeps its first DEV_BSIZE bytes (the unit a disk writes
 * whole): a write of DEV_BSIZE bytes or less, as the epoch file's and
 * LMDB's meta writes are, is whole and then the process crashes.  A torn
 * epoch file is mapstate_ladder_test's bad_epoch_rebuilds.
 */

#include <sys/param.h>
#include <sys/event.h>
#include <sys/procdesc.h>

#include "mapstate_fi.h"
#include "mapstate_work.h"

/* The faults of 13.3: crash, fail with an errno, tear a write. */
static const struct {
	const char	*name;
	enum fi_mode	 mode;
	int		 arg;
} faults[] = {
	{ "crash", FI_CRASH, 0 },
	{ "eio", FI_FAIL, EIO },
	{ "enospc", FI_FAIL, ENOSPC },
	{ "torn", FI_TORN, DEV_BSIZE },	/* the unit a disk writes whole */
};

/* What the child reports on its pipe: a batch that returned, the count. */
struct report {
	int		r_batch;	/* 1..WL_BATCHES, or 0 for the count */
	uint64_t	r_count;
};

/* The child: open the saved store, run the batches, close. */
static void __dead2
workload(int report, enum fi_mode mode, uint64_t at, int arg)
{
	struct mapstate_schema s = mt_schema(MAPSTATE_S_DURABLE);
	struct mapstate *ms;
	struct report r;
	int dfd, k, rc;

	dfd = open(".", O_RDONLY | O_DIRECTORY);
	fi_arm(mode, at, arg);
	rc = mapstate_open(dfd, &s, mt_on_zfs() ? MAPSTATE_O_SYNC_CHECKED : 0,
	    &ms);
	if (rc != 0 && rc != MAPSTATE_REBUILD)
		_exit(1);
	memset(&r, 0, sizeof(r));
	for (k = 1; k <= WL_BATCHES; k++) {
		if (wl_batch(ms, k) != 0)
			_exit(1);
		r.r_batch = k;
		if (write(report, &r, sizeof(r)) != sizeof(r))
			_exit(2);
	}
	if (mapstate_close(ms) != 0)
		_exit(1);
	r.r_batch = 0;
	r.r_count = fi_count();
	if (write(report, &r, sizeof(r)) != sizeof(r))
		_exit(2);
	_exit(0);
}

/* Run the workload in a child; the last batch that returned. */
static int
run(enum fi_mode mode, uint64_t at, int arg, uint64_t *countp)
{
	struct kevent ev;
	struct report r;
	pid_t pid;
	int p[2], pd, kq, last, status;

	ATF_REQUIRE(pipe(p) == 0);
	pid = pdfork(&pd, 0);
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		(void)close(p[0]);
		workload(p[1], mode, at, arg);
	}
	(void)close(p[1]);
	last = 0;
	if (countp != NULL)
		*countp = 0;
	while (read(p[0], &r, sizeof(r)) == sizeof(r)) {
		if (r.r_batch > 0)
			last = r.r_batch;
		else if (countp != NULL)
			*countp = r.r_count;
	}
	(void)close(p[0]);
	/* The child's end is an event of its process descriptor. */
	kq = kqueue();
	ATF_REQUIRE(kq >= 0);
	EV_SET(&ev, pd, EVFILT_PROCDESC, EV_ADD, NOTE_EXIT, 0, NULL);
	ATF_REQUIRE(kevent(kq, &ev, 1, &ev, 1, NULL) == 1);
	status = (int)ev.data;
	(void)close(kq);
	(void)close(pd);
	ATF_REQUIRE_MSG(WIFEXITED(status), "workload child status %#x",
	    status);
	if (mode == FI_COUNT)
		ATF_REQUIRE_MSG(WEXITSTATUS(status) == 0 && last == WL_BATCHES,
		    "the counting run failed: status %#x", status);
	return (last);
}

/* Reopen after a fault and assert (a), (b) and (c). */
static void
check(const char *fault, uint64_t at, int last, bool clean)
{
	struct mapstate_schema s = mt_schema(MAPSTATE_S_DURABLE);
	struct mapstate_verify_report rep;
	struct mapstate *ms;
	int dfd, k, rc;

	dfd = mt_dirfd();
	rc = mapstate_open(dfd, &s, mt_on_zfs() ? MAPSTATE_O_SYNC_CHECKED : 0,
	    &ms);
	(void)close(dfd);
	ATF_REQUIRE_MSG(rc == 0 || rc == MAPSTATE_REBUILD,
	    "%s at call %ju: open %d (%s)", fault, (uintmax_t)at, rc,
	    mapstate_errdetail());
	ATF_REQUIRE_MSG(rc == 0 || !clean, "%s at call %ju: a store closed in "
	    "order was rebuilt after one fault (%s)", fault, (uintmax_t)at,
	    mapstate_errdetail());
	k = wl_state(ms);
	if (rc == MAPSTATE_REBUILD)
		ATF_REQUIRE_MSG(k == 0, "%s at call %ju: a rebuilt store "
		    "holds batch %d", fault, (uintmax_t)at, k);
	else
		ATF_REQUIRE_MSG(k == last || k == last + 1,
		    "%s at call %ju: the store holds batch %d, the last commit "
		    "that returned was %d", fault, (uintmax_t)at, k, last);
	ATF_REQUIRE_MSG(mapstate_verify(ms, &rep) == 0,
	    "%s at call %ju: verify, reason %d", fault, (uintmax_t)at,
	    rep.mvr_reason);
	MT_OK(mapstate_close(ms));
}

static void
every_step(const struct wl_image *im, bool clean)
{
	uint64_t c, i;
	size_t f;
	int last;

	wl_restore(im);
	(void)run(FI_COUNT, 0, 0, &c);
	ATF_REQUIRE(c > 0);
	printf("%ju calls change the store\n", (uintmax_t)c);
	for (f = 0; f < nitems(faults); f++)
		for (i = 1; i <= c; i++) {
			wl_restore(im);
			last = run(faults[f].mode, i, faults[f].arg, NULL);
			check(faults[f].name, i, last, clean);
		}
}

/* From a store closed in order: the open's epoch write, then commits. */
ATF_TC_WITHOUT_HEAD(every_step_from_clean);
ATF_TC_BODY(every_step_from_clean, tc)
{
	struct mapstate_schema s = mt_schema(MAPSTATE_S_DURABLE);
	struct wl_image im;
	struct mapstate *ms;

	ms = mt_open(&s, MAPSTATE_O_CREATE, 0);
	MT_OK(mapstate_close(ms));
	wl_save(&im);
	every_step(&im, true);
}

static void
crash_open(void *arg __unused)
{
	struct mapstate_schema s = mt_schema(MAPSTATE_S_DURABLE);
	struct mapstate *ms;
	int dfd;

	dfd = open(".", O_RDONLY | O_DIRECTORY);
	MT_CHILD_OK(mapstate_open(dfd, &s, mt_on_zfs() ?
	    MAPSTATE_O_SYNC_CHECKED : 0, &ms));
	/* No close: the service crashes. */
}

/*
 * From a store its service left unclean: the open verifies, so the
 * faults also land on the verify marker's set and clear (6.4 step 7).
 */
ATF_TC_WITHOUT_HEAD(every_step_from_unclean);
ATF_TC_BODY(every_step_from_unclean, tc)
{
	struct mapstate_schema s = mt_schema(MAPSTATE_S_DURABLE);
	struct wl_image im;
	struct mapstate *ms;

	ms = mt_open(&s, MAPSTATE_O_CREATE, 0);
	MT_OK(mapstate_close(ms));
	mt_in_child(crash_open, NULL);
	wl_save(&im);
	every_step(&im, false);
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, every_step_from_clean);
	ATF_TP_ADD_TC(tp, every_step_from_unclean);
	return (atf_no_error());
}
