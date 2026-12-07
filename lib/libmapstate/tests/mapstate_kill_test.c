/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

/*
 * Kills at commit boundaries (mapped-state design rev 1 13.3,
 * mapstate_kill_test).  A child commits batches, reporting each committed
 * batch on a pipe after mapstate_txn_commit() returns; the parent kills
 * it with pdkill(2) once it has read batch n, waits for its exit event,
 * reopens and asserts that the store holds the state after a batch k >=
 * n, and that it verifies.  n takes every value 1..B once, in an order
 * drawn from a printed seed (the test's "seed" variable, 1 by default).
 * B is twice the EVICT table's bound, so half the kills land after the
 * EVICT table is full.  No timer: the kill follows an event.
 */

#include <sys/param.h>
#include <sys/event.h>
#include <sys/procdesc.h>

#include <signal.h>

#include "mapstate_test.h"

static uint64_t
batches(void)
{

	return (2 * mt_tables[T_EVICT].mt_max_entries);
}

static void __dead2
committer(int report, int hold)
{
	struct mapstate_schema s = mt_schema(MAPSTATE_S_DURABLE);
	struct mapstate_txn *tx;
	struct mapstate *ms;
	uint64_t b;
	char key[24], val[24];
	int dfd;

	dfd = open(".", O_RDONLY | O_DIRECTORY);
	MT_CHILD_OK(mapstate_open(dfd, &s, MAPSTATE_O_CREATE |
	    (mt_on_zfs() ? MAPSTATE_O_SYNC_CHECKED : 0), &ms));
	for (b = 1; b <= batches(); b++) {
		snprintf(key, sizeof(key), "b%ju", (uintmax_t)b);
		snprintf(val, sizeof(val), "%ju", (uintmax_t)b);
		MT_CHILD_OK(mapstate_txn_begin(ms, &tx));
		MT_CHILD_OK(mapstate_put(tx, T_KV, "seq", 3, val, strlen(val)));
		MT_CHILD_OK(mapstate_put(tx, T_KV, key, strlen(key), "x", 1));
		MT_CHILD_OK(mapstate_put(tx, T_EVICT, key, strlen(key), "x",
		    1));
		MT_CHILD_OK(mapstate_txn_commit(tx));
		if (write(report, &b, sizeof(b)) != sizeof(b))
			_exit(2);
	}
	/* Wait to be killed: the hold pipe never delivers. */
	(void)read(hold, &b, sizeof(b));
	_exit(3);
}

static void
kill_after(uint64_t n)
{
	struct mapstate_schema s = mt_schema(MAPSTATE_S_DURABLE);
	struct mapstate_verify_report rep;
	struct mapstate *ms;
	struct kevent ev;
	uint64_t b, k, i;
	pid_t pid;
	char key[24], buf[24];
	int rep_p[2], hold[2], pd, kq, dfd, rc;

	ATF_REQUIRE(pipe(rep_p) == 0 && pipe(hold) == 0);
	pid = pdfork(&pd, 0);
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		(void)close(rep_p[0]);
		(void)close(hold[1]);
		committer(rep_p[1], hold[0]);
	}
	(void)close(rep_p[1]);
	(void)close(hold[0]);
	do
		ATF_REQUIRE(read(rep_p[0], &b, sizeof(b)) == sizeof(b));
	while (b < n);
	ATF_REQUIRE(pdkill(pd, SIGKILL) == 0);
	kq = kqueue();
	ATF_REQUIRE(kq >= 0);
	EV_SET(&ev, pd, EVFILT_PROCDESC, EV_ADD, NOTE_EXIT, 0, NULL);
	ATF_REQUIRE(kevent(kq, &ev, 1, &ev, 1, NULL) == 1);
	(void)close(kq);
	(void)close(pd);
	(void)close(rep_p[0]);
	(void)close(hold[1]);

	dfd = mt_dirfd();
	rc = mapstate_open(dfd, &s, mt_on_zfs() ? MAPSTATE_O_SYNC_CHECKED : 0,
	    &ms);
	(void)close(dfd);
	ATF_REQUIRE_MSG(rc == 0, "after a kill at batch %ju: open %d (%s)",
	    (uintmax_t)n, rc, mapstate_errdetail());
	ATF_REQUIRE(mt_get(ms, T_KV, "seq", buf, sizeof(buf)) == 0);
	k = strtoull(buf, NULL, 10);
	ATF_REQUIRE_MSG(k >= n, "killed after batch %ju returned, the store "
	    "holds batch %ju", (uintmax_t)n, (uintmax_t)k);
	for (i = 1; i <= batches(); i++) {
		snprintf(key, sizeof(key), "b%ju", (uintmax_t)i);
		ATF_REQUIRE_MSG((mt_get(ms, T_KV, key, buf, sizeof(buf)) == 0) ==
		    (i <= k), "batch %ju of %ju", (uintmax_t)i, (uintmax_t)k);
	}
	ATF_REQUIRE(mapstate_verify(ms, &rep) == 0);
	MT_OK(mapstate_close(ms));
	/* A fresh store for the next kill. */
	(void)unlink(MT_DATA);
	(void)unlink(MT_NAME "/lock.mdb");
	(void)rmdir(MT_NAME);
	(void)unlink(MT_EPOCH);
}

ATF_TC(kill_at_every_commit);
ATF_TC_HEAD(kill_at_every_commit, tc)
{

	atf_tc_set_md_var(tc, "descr", "pdkill after each commit boundary, "
	    "in a seeded order; the store holds every returned commit");
}

ATF_TC_BODY(kill_at_every_commit, tc)
{
	uint64_t *order, i, j, t, n;
	unsigned long seed;

	seed = strtoul(atf_tc_get_config_var_wd(tc, "seed", "1"), NULL, 10);
	printf("seed %lu (set the test variable seed to repeat)\n", seed);
	srandom((unsigned int)seed);
	n = batches();
	order = calloc(n, sizeof(*order));
	ATF_REQUIRE(order != NULL);
	for (i = 0; i < n; i++)
		order[i] = i + 1;
	for (i = n - 1; i > 0; i--) {
		j = (uint64_t)random() % (i + 1);
		t = order[i];
		order[i] = order[j];
		order[j] = t;
	}
	for (i = 0; i < n; i++)
		kill_after(order[i]);
	free(order);
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, kill_at_every_commit);
	return (atf_no_error());
}
