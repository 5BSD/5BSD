/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 */

/*
 * Scheduler pins, slice S0: where threads run.  Affinity masks, migration
 * after a mask change, placement over idle CPUs and the direction of work
 * stealing.  See sched_pins.h for the method and
 * /home/koryheard/5bsd-designs/sched-s0-pins.md for the classes.
 */

#include "sched_pins.h"

#define	SLOT_SEEN	0	/* shm[0 ..]: CPUs seen by child i (bit mask) */
#define	SLOT_LAST	32	/* shm[32 ..]: the last CPU child i saw */
#define	SLOT_STATE	64	/* shm[64 ..]: child i's progress */
#define	SLOT_COUNT	96	/* shm[96 ..]: loops child i made */

static int ready_pipe[2];
static int go_pipe[2];
static int back_pipe[2];

static void
set_mask(pid_t pid, const int *cpus, int n)
{
	cpuset_t set;
	int i;

	CPU_ZERO(&set);
	for (i = 0; i < n; i++)
		CPU_SET(cpus[i], &set);
	ATF_REQUIRE_MSG(cpuset_setaffinity(CPU_LEVEL_WHICH, CPU_WHICH_PID,
	    pid, sizeof(set), &set) == 0, "setaffinity pid %d: %s",
	    (int)pid, strerror(errno));
}

static uint64_t
mask_bits(const int *cpus, int n)
{
	uint64_t b = 0;
	int i;

	for (i = 0; i < n; i++)
		b |= 1ULL << cpus[i];
	return (b);
}

static int
popcount64(uint64_t v)
{
	int n = 0;

	for (; v != 0; v &= v - 1)
		n++;
	return (n);
}

/* ------------------------------------------------------------------------ */

/* A child that spins and records every CPU it ran on. */
static bool unpin_children;

static void
sampler_body(int idx)
{
	char c = 1;
	int cpu;

	if (unpin_children) {
		cpuset_t all;

		CPU_ZERO(&all);
		for (cpu = 0; cpu < ncpu; cpu++)
			CPU_SET(cpu, &all);
		if (cpuset_setaffinity(CPU_LEVEL_WHICH, CPU_WHICH_PID, -1,
		    sizeof(all), &all) != 0)
			_exit(74);
	}

	(void)write(ready_pipe[1], &c, 1);
	if (read(go_pipe[0], &c, 1) != 1)
		_exit(72);
	for (;;) {
		cpu = sched_getcpu();
		if (cpu >= 0 && cpu < 64) {
			atomic_fetch_or(&shm[SLOT_SEEN + idx], 1ULL << cpu);
			shm[SLOT_LAST + idx] = (uint64_t)cpu + 1;
		}
		atomic_fetch_add_explicit(&shm[SLOT_COUNT + idx], 1,
		    memory_order_relaxed);
	}
}

static void
pipes_open(void)
{

	ATF_REQUIRE_EQ(0, pipe(ready_pipe));
	ATF_REQUIRE_EQ(0, pipe(go_pipe));
	ATF_REQUIRE_EQ(0, pipe(back_pipe));
}

static void
pipes_close(void)
{

	close(ready_pipe[0]);
	close(ready_pipe[1]);
	close(go_pipe[0]);
	close(go_pipe[1]);
	close(back_pipe[0]);
	close(back_pipe[1]);
}

static void
clear_slots(void)
{
	int i;

	for (i = 0; i < 128; i++)
		shm[i] = 0;
}

/* Start n samplers (not yet released); returns after all are in. */
static void
samplers_start(int n)
{
	char c;
	int i;

	for (i = 0; i < n; i++)
		spawn(sampler_body, i);
	for (i = 0; i < n; i++)
		ATF_REQUIRE_EQ(1, read(ready_pipe[0], &c, 1));
}

static void
samplers_go(int n)
{
	int i;

	for (i = 0; i < n; i++)
		ATF_REQUIRE_EQ(1, write(go_pipe[1], "g", 1));
}

/*
 * A mask is honoured: a process pinned to one CPU is only ever seen on it,
 * a process on a two-CPU mask is only seen on those, and a child inherits
 * its parent's mask.
 */
ATF_TC(affinity_honoured);
ATF_TC_HEAD(affinity_honoured, tc)
{
	atf_tc_set_md_var(tc, "descr", "class: must-keep.  A process whose "
	    "cpuset mask is one CPU, or two, is only ever seen running on "
	    "those CPUs (millions of samples), the mask reads back as set, "
	    "and a child inherits the mask.  catches: a placement path that "
	    "ignores the mask (the seven THREAD_CAN_SCHED sites of ULE, and "
	    "any new one an instance adds).  control: the same check, "
	    "'seen is inside the mask', is applied to an unpinned "
	    "set of spinners and must find them outside the one-CPU mask, "
	    "so the check can fail.");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "300");
}
ATF_TC_BODY(affinity_honoured, tc)
{
	int one[1], two[2], all[64], i, n, seen_n;
	uint64_t seen;
	cpuset_t got;

	pins_init(3);
	pin_self(ctl_cpu);
	n = 0;
	for (i = 0; i < ncpu && i < 64; i++)
		all[n++] = i;

	/* (1) one CPU */
	clear_slots();
	pipes_open();
	kids_forget();
	one[0] = test_cpu;
	samplers_start(2);
	set_mask(kids[0].pid, one, 1);
	set_mask(kids[1].pid, one, 1);
	ATF_REQUIRE_EQ(0, cpuset_getaffinity(CPU_LEVEL_WHICH, CPU_WHICH_PID,
	    kids[0].pid, sizeof(got), &got));
	ATF_CHECK_EQ(1, CPU_COUNT(&got));
	ATF_CHECK(CPU_ISSET(test_cpu, &got));
	samplers_go(2);
	nsleep_ms(1500);
	seen = shm[SLOT_SEEN] | shm[SLOT_SEEN + 1];
	printf("affinity_honoured: one-CPU mask {%d}: seen %#jx, loops "
	    "%ju %ju\n", test_cpu, (uintmax_t)seen,
	    (uintmax_t)shm[SLOT_COUNT], (uintmax_t)shm[SLOT_COUNT + 1]);
	ATF_CHECK_MSG(seen == mask_bits(one, 1), "pinned to {%d} but seen "
	    "on mask %#jx", test_cpu, (uintmax_t)seen);
	ATF_CHECK(shm[SLOT_COUNT] > 1000 && shm[SLOT_COUNT + 1] > 1000);
	reap_all();
	pipes_close();

	/* (2) two CPUs (the test CPU and the one below it) */
	two[0] = test_cpu;
	two[1] = test_cpu - 1 == ctl_cpu ? test_cpu - 2 : test_cpu - 1;
	ATF_REQUIRE(two[1] >= 0 && two[1] != ctl_cpu);
	clear_slots();
	pipes_open();
	kids_forget();
	samplers_start(3);
	for (i = 0; i < 3; i++)
		set_mask(kids[i].pid, two, 2);
	samplers_go(3);
	nsleep_ms(1500);
	seen = shm[SLOT_SEEN] | shm[SLOT_SEEN + 1] | shm[SLOT_SEEN + 2];
	printf("affinity_honoured: two-CPU mask {%d,%d}: seen %#jx\n", two[0],
	    two[1], (uintmax_t)seen);
	ATF_CHECK_MSG((seen & ~mask_bits(two, 2)) == 0, "pinned to {%d,%d} "
	    "but seen on mask %#jx", two[0], two[1], (uintmax_t)seen);
	reap_all();
	pipes_close();

	/* (3) the control: unpinned spinners leave the one-CPU mask */
	clear_slots();
	pipes_open();
	kids_forget();
	unpin_children = true;
	seen_n = ncpu - 1;
	samplers_start(seen_n);
	samplers_go(seen_n);
	nsleep_ms(2500);
	seen = 0;
	for (i = 0; i < seen_n; i++)
		seen |= shm[SLOT_SEEN + i];
	printf("affinity_honoured: control, unpinned spinners: seen %#jx\n",
	    (uintmax_t)seen);
	ATF_CHECK_MSG((seen & ~mask_bits(one, 1)) != 0, "control: %d "
	    "unpinned spinners were only ever seen on {%d}: the check "
	    "could not fail", seen_n, test_cpu);
	reap_all();
	pipes_close();

	unpin_children = false;
	/* (4) a child inherits the mask */
	{
		cpuset_t cs;
		pid_t pid;
		int st;

		ATF_REQUIRE_EQ(0, pin_self(test_cpu));
		pid = fork();
		ATF_REQUIRE(pid >= 0);
		if (pid == 0) {
			if (cpuset_getaffinity(CPU_LEVEL_WHICH, CPU_WHICH_PID,
			    -1, sizeof(cs), &cs) != 0)
				_exit(1);
			_exit(CPU_COUNT(&cs) == 1 && CPU_ISSET(test_cpu, &cs) &&
			    sched_getcpu() == test_cpu ? 0 : 2);
		}
		ATF_REQUIRE_EQ(pid, waitpid(pid, &st, 0));
		ATF_CHECK_MSG(WIFEXITED(st) && WEXITSTATUS(st) == 0,
		    "the child did not inherit the one-CPU mask (exit %d)",
		    WIFEXITED(st) ? WEXITSTATUS(st) : -1);
		pin_self(ctl_cpu);
	}
}

/*
 * A running thread, and a sleeping one, follow a mask change: the running
 * one moves to the new CPU, and the sleeper's first run is on it.
 */
#define	SLOT_GEN	100

/*
 * The mover waits for its move with a loop that ends at the move.  If the
 * kernel never moves it the loop would run for ever, so it gives up after
 * MOVE_SPIN_LIMIT samples of sched_getcpu() (seconds of spinning: the move
 * is an IPI away) and exits, which fails the case.  After arriving it is
 * sampled STAY_SAMPLES times to see that it stays.
 */
#define	MOVE_SPIN_LIMIT	2000000000
#define	STAY_SAMPLES	200000

static void
mover_body(int idx)
{
	char c = 1;
	uint64_t gen = 0;
	int want, k;

	(void)write(ready_pipe[1], &c, 1);
	/*
	 * Phase 1: a running spinner.  It runs until the controller bumps the
	 * generation (after changing its mask), then must be seen on CPU
	 * `want' and stay there.
	 */
	for (;;) {
		while (shm[SLOT_GEN] == gen)
			;			/* running, on its CPU */
		gen = shm[SLOT_GEN];
		want = (int)shm[SLOT_STATE + idx];
		if (want < 0)
			break;
		for (k = 0; sched_getcpu() != want; k++)
			if (k > MOVE_SPIN_LIMIT)
				_exit(73);
		c = 'k';
		for (k = 0; k < STAY_SAMPLES; k++)
			if (sched_getcpu() != want) {
				c = 'X';
				break;
			}
		(void)write(back_pipe[1], &c, 1);
	}
	/* Phase 2: sleep in read(2); the first sample after wake is `want'. */
	for (;;) {
		(void)write(back_pipe[1], "s", 1);
		if (read(go_pipe[0], &c, 1) != 1)
			_exit(72);
		c = sched_getcpu() == (int)shm[SLOT_STATE + idx] ? 'k' : 'X';
		(void)write(back_pipe[1], &c, 1);
	}
}

ATF_TC(mask_change_migrates);
ATF_TC_HEAD(mask_change_migrates, tc)
{
	atf_tc_set_md_var(tc, "descr", "class: must-keep.  After "
	    "cpuset_setaffinity(2) on a running spinner the thread is "
	    "eventually seen on a CPU of the new mask and stays there; a "
	    "thread asleep in read(2) when its mask changes runs on the new "
	    "mask at its first instruction after the wake.  catches: a mask "
	    "change that is not enforced on a running thread (no IPI or "
	    "resched), or not on a queued one.  control: every hop of "
	    "either phase goes to a CPU other than the one the thread "
	    "holds (the case requires it; the mover is first put on "
	    "the test CPU), so the thread "
	    "really has to move; the wait for the move is a loop that "
	    "ends at the move, and a thread that never moves exits and "
	    "fails the case.");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "300");
}
ATF_TC_BODY(mask_change_migrates, tc)
{
	int a, b, hops[4], i, cpus[1];
	char c;

	pins_init(3);
	pin_self(ctl_cpu);
	/* Two CPUs that are neither the control CPU: test_cpu and one more. */
	a = test_cpu;
	b = (test_cpu - 1 == ctl_cpu) ? test_cpu - 2 : test_cpu - 1;
	ATF_REQUIRE(b >= 0 && b != ctl_cpu);
	clear_slots();
	pipes_open();
	kids_forget();
	spawn(mover_body, 0);
	ATF_REQUIRE_EQ(1, read(ready_pipe[0], &c, 1));
	/*
	 * The mover starts on the mask it inherited (the control CPU) and is
	 * first put on a; every hop after that goes to the other CPU, ending on
	 * a, so that every hop of the sleeper phase is a move as well.
	 */
	hops[0] = b;
	hops[1] = a;
	hops[2] = b;
	hops[3] = a;
	cpus[0] = a;
	set_mask(kids[0].pid, cpus, 1);
	for (i = 0; i < 4; i++) {
		ATF_REQUIRE_MSG(hops[i] != (i == 0 ? a : hops[i - 1]), "hop %d "
		    "is not a move", i);
		cpus[0] = hops[i];
		shm[SLOT_STATE] = (uint64_t)hops[i];
		set_mask(kids[0].pid, cpus, 1);
		atomic_fetch_add(&shm[SLOT_GEN], 1);
		ATF_REQUIRE_EQ(1, read(back_pipe[0], &c, 1));
		ATF_CHECK_MSG(c != 'X', "hop %d to CPU %d: the thread left "
		    "the CPU after reaching it", i, hops[i]);
		printf("mask_change_migrates: hop %d to CPU %d done\n", i,
		    hops[i]);
	}
	/* Phase 2: the sleeper. */
	shm[SLOT_STATE] = (uint64_t)-1;
	atomic_fetch_add(&shm[SLOT_GEN], 1);
	for (i = 0; i < 4; i++) {
		ATF_REQUIRE_EQ(1, read(back_pipe[0], &c, 1));
		ATF_REQUIRE_EQ('s', c);			/* asleep */
		/* The mask it holds is hops[i - 1] (hops[3] for i = 0). */
		ATF_REQUIRE_MSG(hops[i] != hops[(i + 3) & 3], "sleeper %d: "
		    "the new mask is the one it holds: no move", i);
		shm[SLOT_STATE] = (uint64_t)hops[i];
		cpus[0] = hops[i];
		set_mask(kids[0].pid, cpus, 1);		/* while it sleeps */
		ATF_REQUIRE_EQ(1, write(go_pipe[1], "g", 1));
		ATF_REQUIRE_EQ(1, read(back_pipe[0], &c, 1));
		ATF_CHECK_MSG(c == 'k', "sleeper %d: first run after the wake "
		    "was not on CPU %d", i, hops[i]);
		/* The reply order: next loop's "s" is read at the top. */
	}
	reap_all();
	pipes_close();
}

/*
 * Placement over idle CPUs: with idle CPUs, runnable threads spread; they
 * do not share a CPU while another is idle.  Exact placement may differ.
 */
static int
distinct_last(int n)
{
	uint64_t b = 0;
	int i;

	for (i = 0; i < n; i++)
		if (shm[SLOT_LAST + i] != 0)
			b |= 1ULL << (shm[SLOT_LAST + i] - 1);
	return (popcount64(b));
}

ATF_TC(spread_over_idle_cpus);
ATF_TC_HEAD(spread_over_idle_cpus, tc)
{
	atf_tc_set_md_var(tc, "descr", "class: direction must-keep, exact "
	    "placement may-differ.  With NCPU-1 runnable spinners and the "
	    "other CPU asleep, the spinners end on different CPUs: at "
	    "least NCPU-2 distinct CPUs after three seconds and NCPU-1 "
	    "(none sharing) after four, not queued on one.  "
	    "catches: a placement that fills one CPU's queue while others "
	    "idle, or a work-conservation loss in the idle search.  "
	    "control: the same spinners pinned to one CPU end on one CPU, "
	    "and the check must say so.");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "300");
}
ATF_TC_BODY(spread_over_idle_cpus, tc)
{
	int k, i, d1, d2, dpin;
	int one[1];

	pins_init(4);
	pin_self(ctl_cpu);
	k = ncpu - 1;
	unpin_children = true;

	clear_slots();
	pipes_open();
	kids_forget();
	samplers_start(k);
	samplers_go(k);
	nsleep_ms(3000);
	d1 = distinct_last(k);
	nsleep_ms(1000);
	d2 = distinct_last(k);
	printf("spread_over_idle_cpus: %d spinners, distinct CPUs %d then "
	    "%d\n", k, d1, d2);
	/*
	 * k spinners on ncpu CPUs with the control CPU asleep: no two share a CPU
	 * while another is idle once the balancer has had its time (the second
	 * read, four seconds in); the first read, three seconds in, may still
	 * have one pair queued.
	 */
	ATF_CHECK_MSG(d1 >= k - 1 && d2 == k, "%d spinners on %d then %d "
	    "distinct CPUs (want at least %d, then %d)", k, d1, d2, k - 1, k);
	reap_all();
	pipes_close();

	unpin_children = false;
	/* control: pinned to one CPU */
	clear_slots();
	pipes_open();
	kids_forget();
	one[0] = test_cpu;
	samplers_start(k);
	for (i = 0; i < k; i++)
		set_mask(kids[i].pid, one, 1);
	samplers_go(k);
	nsleep_ms(1500);
	dpin = distinct_last(k);
	printf("spread_over_idle_cpus: control pinned: %d distinct\n", dpin);
	ATF_CHECK_MSG(dpin == 1, "control: pinned spinners on %d CPUs", dpin);
	ATF_CHECK_MSG(dpin != k, "control: the spread check passed on a "
	    "pinned run");
	reap_all();
	pipes_close();
}

/*
 * Work stealing: spinners released on one CPU whose mask is then widened are
 * pulled to idle CPUs, so total CPU time rises from one CPU's worth towards
 * the number of spinners.  Nothing checks the queue state at the instant of
 * the widening: the spinners are released by the go writes while pinned to
 * the one CPU, so one runs and the others are made runnable on it or still
 * waking, and the mask is widened at once after the last go.  What the case
 * shows is the outcome (the pinned control stays at one CPU, the knobs-off
 * control of stealing_knobs_off_control stays there too, the widened round
 * does not), not the intermediate state.
 */
/*
 * Returns the CPU time the spinners used over the window, in CPUs, as the
 * difference of two ki_runtime readings and the wall time between the same two
 * readings.  The reading at the end of the window is not the rusage of the
 * reaped child: killing and reaping spinners one at a time takes seconds on a
 * loaded guest, and the others keep running meanwhile (runs R1 and R2 of the
 * follow-up measured a pinned 1.55 CPUs that way, against 1.03 before).
 */
#define	STEAL_WINDOW_MS	5000

static double
stealing_round(int m, bool widen, uint64_t *stallp)
{
	struct kinfo_proc k0[MAXKIDS], k1[MAXKIDS];
	int allbut[64], one[1], n, i;
	uint64_t t0, win, tot = 0;

	ATF_REQUIRE(m <= MAXKIDS - 1);
	n = 0;
	for (i = 0; i < ncpu && i < 64; i++)
		if (i != ctl_cpu)
			allbut[n++] = i;
	one[0] = test_cpu;
	clear_slots();
	pipes_open();
	kids_forget();
	probe_start();
	samplers_start(m);
	for (i = 0; i < m; i++)
		set_mask(kids[1 + i].pid, one, 1);	/* kids[0] is the probe */
	samplers_go(m);
	if (widen)
		for (i = 0; i < m; i++)
			set_mask(kids[1 + i].pid, allbut, n);
	t0 = now_ns();
	for (i = 0; i < m; i++)
		kinfo_of(kids[1 + i].pid, &k0[i]);
	nsleep_ms(STEAL_WINDOW_MS);
	for (i = 0; i < m; i++)
		kinfo_of(kids[1 + i].pid, &k1[i]);
	win = now_ns() - t0;
	*stallp = probe_stop();
	/* kids[0] is the probe: its slot is not part of the sum. */
	for (i = 0; i < m; i++)
		tot += (k1[i].ki_runtime - k0[i].ki_runtime) * 1000ULL;
	for (i = 0; i < m; i++)
		kill(kids[1 + i].pid, SIGKILL);
	for (i = 0; i < m; i++)
		reap_kid(&kids[1 + i], 0);
	pipes_close();
	return ((double)tot / (double)win);
}

/*
 * A round is usable if its CPU time lies in [lo, hi] CPUs.  The pinned round
 * is one CPU's worth of the wall time (all spinners on one CPU: the same
 * rule as window_valid() in the order program, 0.8 to 1.05; R5-R7 gave 1.00,
 * 0.99, 0.99 and 1.00); a round below the lower bound measured an empty or
 * stopped window and says nothing (it would pass every upper bound), a round
 * above 1.05 is a skewed reading.  Such a round is repeated, and if none is
 * usable in STEAL_TRIES the case is deferred (DEFERRED_GUEST_SETUP, not a
 * pass).  The knobs-off round is only required to be at least 0.6 CPUs
 * (R5-R7: 0.98, 0.99, 0.88), with no upper bound for the repeat: an upper
 * bound is the assertion of the case.
 */
#define	STEAL_TRIES		5
#define	STEAL_PINNED_LO		0.8
#define	STEAL_PINNED_HI		1.05
#define	STEAL_QUEUED_LO		0.6
#define	STEAL_WIDEN_FACTOR	1.5	/* widened > this x pinned */

static double
stealing_round_in(int m, bool widen, double lo, double hi, uint64_t *stallp)
{
	double r = 0.0;
	int t;

	for (t = 1; t <= STEAL_TRIES; t++) {
		r = stealing_round(m, widen, stallp);
		if (r >= lo && r <= hi)
			return (r);
		printf("stealing round %d unusable: %.2f CPUs (want %.2f to "
		    "%.2f), stall %ju ms, repeated\n", t, r, lo, hi,
		    (uintmax_t)(*stallp / MS));
	}
	atf_tc_skip("DEFERRED_GUEST_SETUP: no usable measurement round in %d "
	    "tries (last %.2f CPUs, wanted %.2f to %.2f): host too loaded",
	    STEAL_TRIES, r, lo, hi);
	return (r);
}

ATF_TC(stealing_pulls_to_idle);
ATF_TC_HEAD(stealing_pulls_to_idle, tc)
{
	atf_tc_set_md_var(tc, "descr", "class: direction must-keep "
	    "(work-conserving: idle CPUs take queued work), thresholds "
	    "may-differ.  NCPU-1 spinners pinned to one CPU use one CPU "
	    "(about 1.0 CPUs of CPU time over five seconds); the same "
	    "spinners with their masks widened over the other CPUs use "
	    "clearly more (at least half of NCPU-1 CPUs more).  catches: "
	    "idle CPUs that do not steal or balance, a balancer that moves "
	    "work the wrong way, a mask widening that leaves threads "
	    "queued on the CPU they were released on (the spinners are "
	    "released on one CPU and widened at once; the queue state at the "
	    "instant of the widening is not observed).  control: the first round is the pinned control, and "
	    "must stay near one CPU.");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "600");
}
ATF_TC_BODY(stealing_pulls_to_idle, tc)
{
	uint64_t s0, s1;
	double r0, r1;
	int m;

	pins_init(4);
	pin_self(ctl_cpu);
	m = ncpu - 1;
	r0 = stealing_round_in(m, false, STEAL_PINNED_LO, STEAL_PINNED_HI, &s0);
	r1 = stealing_round(m, true, &s1);
	printf("stealing_pulls_to_idle: %d spinners: pinned %.2f CPUs (stall "
	    "%ju ms), widened %.2f CPUs (stall %ju ms)\n", m, r0,
	    (uintmax_t)(s0 / MS), r1, (uintmax_t)(s1 / MS));
	/*
	 * Widened against pinned: an instance that does not steal gives the
	 * pinned value again (about 1.0: knobs-off 0.88-0.99), ULE gave 2.12 to
	 * 3.12 for three spinners; any bar between them separates the two, and
	 * 1.5 x the pinned round is the one that does not depend on the number
	 * of spinners being more than two.
	 */
	ATF_CHECK_MSG(r1 > STEAL_WIDEN_FACTOR * r0, "widened spinners used "
	    "%.2f CPUs, pinned %.2f: not above %.1f x pinned, idle CPUs did "
	    "not pull work", r1, r0, STEAL_WIDEN_FACTOR);
}

/*
 * ULE-internal control: with ULE's stealing and balancing off the widened
 * spinners stay queued on one CPU.  It shows the case above can fail, and
 * pins that these knobs are what pulls.  An instance has its own knobs.
 */
/* A steal threshold no run queue reaches: stealing in switch is off. */
#define	STEAL_THRESH_NEVER	1000

ATF_TC_WITH_CLEANUP(stealing_knobs_off_control);
ATF_TC_HEAD(stealing_knobs_off_control, tc)
{
	atf_tc_set_md_var(tc, "descr", "class: may-differ (the instance's knobs "
	    "kern.sched.<name>.steal_idle, balance, trysteal_limit, "
	    "steal_thresh: ULE's on ULE; deferred with DEFERRED_GUEST_SETUP "
	    "on an instance without them).  With stealing from idle, the periodic balancer "
	    "and stealing in switch off, widened spinners stay on the CPU "
	    "they are queued on (CPU time near one CPU).  catches: the "
	    "case above passing for a reason other than stealing.  "
	    "control: it is one.");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "600");
}
ATF_TC_BODY(stealing_knobs_off_control, tc)
{
	struct knob k1 = { 0 }, k2 = { 0 }, k3 = { 0 }, k4 = { 0 };
	char p1[96], p2[96], p3[96], p4[96];
	uint64_t s;
	double r;
	int m;

	pins_init(4);
	/* The instance's own knobs; deferred (not a pass) if it has none. */
	knob_path_require(p1, sizeof(p1), "steal_idle");
	knob_path_require(p2, sizeof(p2), "balance");
	knob_path_require(p3, sizeof(p3), "trysteal_limit");
	knob_path_require(p4, sizeof(p4), "steal_thresh");
	pin_self(ctl_cpu);
	m = ncpu - 1;
	knob_set(&k1, p1, 0);
	knob_set(&k2, p2, 0);
	knob_set(&k3, p3, 0);
	knob_set(&k4, p4, STEAL_THRESH_NEVER);
	r = stealing_round_in(m, true, STEAL_QUEUED_LO, m + 1.0, &s);
	knob_restore(&k1);
	knob_restore(&k2);
	knob_restore(&k3);
	knob_restore(&k4);
	printf("stealing_knobs_off_control: widened, stealing off: %.2f "
	    "CPUs (stall %ju ms)\n", r, (uintmax_t)(s / MS));
	ATF_CHECK_MSG(r < 1.5, "with stealing off the widened spinners "
	    "still used %.2f CPUs", r);
}
ATF_TC_CLEANUP(stealing_knobs_off_control, tc)
{

	knobs_cleanup();
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, affinity_honoured);
	ATF_TP_ADD_TC(tp, mask_change_migrates);
	ATF_TP_ADD_TC(tp, spread_over_idle_cpus);
	ATF_TP_ADD_TC(tp, stealing_pulls_to_idle);
	ATF_TP_ADD_TC(tp, stealing_knobs_off_control);
	return (atf_no_error());
}
