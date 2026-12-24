/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 */

/*
 * Scheduler pins, slice S0: who runs when.  Dispatch order among the
 * scheduling classes, nice under contention, time slicing, sched_yield,
 * idle starvation, interactivity and the POSIX realtime calls.
 *
 * Each case says in its description:
 *   class:  must-keep (a contract any scheduler instance has to meet) or
 *           may-differ (ULE's tuning: a new instance may change it, and S1
 *           states the change);
 *   catches: the regression the case is there to catch;
 *   control: how the case was shown able to fail (a configuration it must
 *           reject, run in the same case where that is possible).
 *
 * Design: /home/koryheard/5bsd-designs/sched-s0-pins.md.
 */

#include "sched_pins.h"

#include <sys/user.h>
#include <libutil.h>
#include <poll.h>
#include <pwd.h>

/* ------------------------------------------------------------------------ */
/* Dispatch order                                                           */
/* ------------------------------------------------------------------------ */

/*
 * N waiters, each in its own class, are put to sleep on their own pipe.  The
 * controller runs on the test CPU at the best realtime priority, wakes them
 * all in a chosen order (nothing can run while it holds the CPU) and then
 * sleeps; the scheduler alone decides the order in which the waiters run,
 * and each takes a sequence number on its first instruction.
 */
#define	SLOT_CTR	0
#define	SLOT_ORDER	1	/* shm[1 .. N]: waiter index + 1, by sequence */

#define	CL_RT		0	/* SCHED_RR-like realtime, prio p */
#define	CL_FIFO		1
#define	CL_TS		2	/* timeshare at nice p */
#define	CL_IDLE		3

struct waiter {
	int cls;
	int prio;
	int wake[2];		/* controller -> waiter */
};
static struct waiter W[16];
static int nwaiters;
static int ready_pipe[2];	/* waiter -> controller: "asleep" */
static int go_pipe[2];
static int done_pipe[2];	/* last waiter -> controller */

static void
waiter_body(int idx)
{
	struct waiter *w = &W[idx];
	char c = 1;
	uint64_t pos;

	pin_self(test_cpu);
	switch (w->cls) {
	case CL_RT:
		set_class(RTP_PRIO_REALTIME, w->prio);
		break;
	case CL_FIFO:
		set_class(RTP_PRIO_FIFO, w->prio);
		break;
	case CL_IDLE:
		set_class(RTP_PRIO_IDLE, w->prio);
		break;
	case CL_TS:
		set_class(RTP_PRIO_NORMAL, 0);
		if (setpriority(PRIO_PROCESS, 0, w->prio) != 0)
			_exit(71);
		break;
	}
	(void)write(ready_pipe[1], &c, 1);
	if (read(w->wake[0], &c, 1) != 1)
		_exit(72);
	pos = atomic_fetch_add(&shm[SLOT_CTR], 1);
	shm[SLOT_ORDER + pos] = (uint64_t)idx + 1;
	if (pos == (uint64_t)nwaiters - 1)
		(void)write(done_pipe[1], &c, 1);
	for (;;)
		pause();
}

/* The controller moves to the test CPU at the best realtime priority. */
static void
controller_on_test_cpu(void)
{
	struct rtprio rtp = { RTP_PRIO_REALTIME, 0 };

	ATF_REQUIRE_EQ(0, pin_self(test_cpu));
	ATF_REQUIRE_EQ(0, rtprio(RTP_SET, 0, &rtp));
}

/*
 * Wait until every waiter is asleep.  The waiters report from the test CPU
 * and the controller sits on the control CPU, so a report does not stop the
 * reporter; the state is read to be sure it has reached read(2).  There is
 * no event for "a thread has gone to sleep": the check naps ASLEEP_NAP_MS
 * between reads, and the gap it covers is the few instructions between the
 * waiter's write(2) and its read(2) (or a stop of the virtual CPU).  The wait
 * has no time limit of its own, because it has no honest one; what ends it
 * for a waiter that will never sleep is that the waiter is gone (a zombie,
 * or no process), which fails the case at once instead of at the ATF timeout.
 */
#define	ASLEEP_NAP_MS	1

static void
wait_all_asleep(void)
{
	struct kinfo_proc k;
	int i;

	for (i = 0; i < nkids; i++) {
		for (;;) {
			ATF_REQUIRE_MSG(kinfo_try(kids[i].pid, &k) &&
			    k.ki_stat != SZOMB, "waiter %d (pid %d) died "
			    "before it went to sleep", i, (int)kids[i].pid);
			if (k.ki_stat == SSLEEP &&
			    strncmp(k.ki_wmesg, "piperd", 6) == 0)
				break;
			nsleep_ms(ASLEEP_NAP_MS);
		}
	}
}

static void
controller_to_ctl_cpu(void)
{
	struct rtprio rtp = { RTP_PRIO_NORMAL, 0 };

	ATF_REQUIRE_EQ(0, pin_self(ctl_cpu));
	ATF_REQUIRE_EQ(0, rtprio(RTP_SET, 0, &rtp));
}

/*
 * Run one round.  perm[] lists the waiters in the order the controller wakes
 * them; order[] receives the order they ran in (waiter indexes).
 */
static void
dispatch_round(const int *perm, int *order)
{
	char c;
	int i;

	controller_to_ctl_cpu();
	shm[SLOT_CTR] = 0;
	for (i = 0; i < nwaiters; i++)
		ATF_REQUIRE_EQ(0, pipe(W[i].wake));
	ATF_REQUIRE_EQ(0, pipe(ready_pipe));
	ATF_REQUIRE_EQ(0, pipe(done_pipe));
	kids_forget();
	for (i = 0; i < nwaiters; i++)
		spawn(waiter_body, i);
	for (i = 0; i < nwaiters; i++)
		ATF_REQUIRE_EQ(1, read(ready_pipe[0], &c, 1));
	wait_all_asleep();
	/*
	 * Now to the test CPU at the best realtime priority: nothing can
	 * preempt the controller while it wakes the waiters, and nothing
	 * else of ours runs on this CPU until it sleeps in read(2).
	 */
	controller_on_test_cpu();
	for (i = 0; i < nwaiters; i++)
		ATF_REQUIRE_EQ(1, write(W[perm[i]].wake[1], &c, 1));
	ATF_REQUIRE_EQ(1, read(done_pipe[0], &c, 1));
	for (i = 0; i < nwaiters; i++)
		order[i] = (int)shm[SLOT_ORDER + i] - 1;
	controller_to_ctl_cpu();
	reap_all();
	for (i = 0; i < nwaiters; i++) {
		close(W[i].wake[0]);
		close(W[i].wake[1]);
	}
	close(ready_pipe[0]);
	close(ready_pipe[1]);
	close(done_pipe[0]);
	close(done_pipe[1]);
}

static void
order_str(char *buf, size_t len, const int *order)
{
	int i, n = 0;

	buf[0] = '\0';
	for (i = 0; i < nwaiters && n < (int)len; i++)
		n += snprintf(buf + n, len - n, "%s%d", i ? " " : "",
		    order[i]);
}

ATF_TC(class_dispatch_order);
ATF_TC_HEAD(class_dispatch_order, tc)
{
	atf_tc_set_md_var(tc, "descr", "class: must-keep.  Runnable threads "
	    "of different classes are dispatched by class and priority, "
	    "whatever the order they became runnable in: realtime and FIFO "
	    "by priority (lower number first), then timeshare, then idle.  "
	    "catches: a dispatcher that orders by arrival, or puts a class "
	    "below another.  control: the same waiters, all timeshare, are "
	    "dispatched by arrival, so the case sees order.");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "300");
}
ATF_TC_BODY(class_dispatch_order, tc)
{
	/* index: class, prio.  The expected order is by (class rank, prio). */
	static const struct { int cls, prio; } spec[] = {
		{ CL_IDLE, 0 },		/* 0 */
		{ CL_TS, 0 },		/* 1 */
		{ CL_RT, 15 },		/* 2 */
		{ CL_FIFO, 8 },		/* 3 */
		{ CL_RT, 3 },		/* 4 */
		{ CL_TS, 0 },		/* 5 */
	};
	/*
	 * Expected: RT 3 (4), FIFO 8 (3), RT 15 (2), then the two timeshare
	 * waiters (1, 5) in some order, then idle (0).  The two timeshare
	 * waiters are checked as a pair.
	 */
	static const int fwd[] = { 0, 1, 2, 3, 4, 5 };
	static const int rev[] = { 5, 4, 3, 2, 1, 0 };
	const int *perms[2] = { fwd, rev };
	int order[16], p, i;
	char buf[128];

	pins_init(2);
	nwaiters = sizeof(spec) / sizeof(spec[0]);
	for (p = 0; p < 2; p++) {
		for (i = 0; i < nwaiters; i++) {
			W[i].cls = spec[i].cls;
			W[i].prio = spec[i].prio;
		}
		dispatch_round(perms[p], order);
		order_str(buf, sizeof(buf), order);
		ATF_CHECK_MSG(order[0] == 4 && order[1] == 3 && order[2] == 2 &&
		    ((order[3] == 1 && order[4] == 5) ||
		    (order[3] == 5 && order[4] == 1)) && order[5] == 0,
		    "wake order %s: ran in order %s, want 4 3 2 {1 5} 0",
		    p == 0 ? "0..5" : "5..0", buf);
		printf("class_dispatch_order: wake %s ran %s\n",
		    p == 0 ? "fwd" : "rev", buf);
	}

	/* Control: the same waiters, all timeshare: arrival order decides. */
	for (p = 0; p < 2; p++) {
		for (i = 0; i < nwaiters; i++) {
			W[i].cls = CL_TS;
			W[i].prio = 0;
		}
		dispatch_round(perms[p], order);
		order_str(buf, sizeof(buf), order);
		printf("class_dispatch_order: control wake %s ran %s\n",
		    p == 0 ? "fwd" : "rev", buf);
		/*
		 * With no class to decide, the order must follow the wake
		 * order or its mirror: it must not be the class order of the
		 * main run.  This is what shows the main assertion could
		 * fail.
		 */
		ATF_CHECK_MSG(!(order[0] == 4 && order[1] == 3 &&
		    order[2] == 2 && order[5] == 0),
		    "control ran in class order %s: the case does not see "
		    "order", buf);
	}
}

ATF_TC(rt_priority_numeric_order);
ATF_TC_HEAD(rt_priority_numeric_order, tc)
{
	atf_tc_set_md_var(tc, "descr", "class: must-keep.  Among realtime "
	    "waiters the lower rtprio number runs first, over the whole "
	    "range 0..31, whatever the wake order.  catches: a priority "
	    "inversion in the mapping of rtprio to the run queue (off by "
	    "one, reversed, or two priorities sharing a queue).  control: "
	    "the waiters are woken in a shuffled order (the order listed in "
	    "the case, neither ascending nor descending), and must still "
	    "run in ascending priority order, so an arrival-ordered "
	    "dispatcher fails.");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "300");
}
ATF_TC_BODY(rt_priority_numeric_order, tc)
{
	static const int prios[] = { 31, 0, 17, 1, 30, 9, 2, 16 };
	int perm[8], order[16], i, n = 8;
	char buf[128];

	pins_init(2);
	nwaiters = n;
	for (i = 0; i < n; i++) {
		W[i].cls = (i & 1) ? CL_FIFO : CL_RT;
		W[i].prio = prios[i];
		perm[i] = i;		/* wake order: as listed */
	}
	dispatch_round(perm, order);
	order_str(buf, sizeof(buf), order);
	for (i = 1; i < n; i++)
		ATF_CHECK_MSG(prios[order[i - 1]] < prios[order[i]],
		    "ran %s: waiter %d (prio %d) before waiter %d (prio %d)",
		    buf, order[i - 1], prios[order[i - 1]], order[i],
		    prios[order[i]]);
	printf("rt_priority_numeric_order: ran %s\n", buf);
}

/* ------------------------------------------------------------------------ */
/* CPU shares under contention                                              */
/* ------------------------------------------------------------------------ */

struct share {
	uint64_t cpu[8];
	long nivcsw[8];
	char stat[8];		/* ki_stat at the end of the window */
	uint64_t wall;		/* ns between the first and the last reading */
	uint64_t total;		/* sum of cpu[], ns */
	int n;
};

/*
 * Run n spinners on the test CPU, each in its own class (see waiter_body's
 * classes), for window_ms of the controller's wall clock; return their CPU
 * times and the longest stall the probe saw.
 */
struct spinner_spec {
	int cls, prio;
};

static void
spinner_body(int idx)
{
	struct spinner_spec *s = (struct spinner_spec *)(uintptr_t)shm[400];
	char c = 1;

	pin_self(test_cpu);
	switch (s[idx].cls) {
	case CL_RT:
		set_class(RTP_PRIO_REALTIME, s[idx].prio);
		break;
	case CL_FIFO:
		set_class(RTP_PRIO_FIFO, s[idx].prio);
		break;
	case CL_IDLE:
		set_class(RTP_PRIO_IDLE, s[idx].prio);
		break;
	case CL_TS:
		if (setpriority(PRIO_PROCESS, 0, s[idx].prio) != 0)
			_exit(71);
		break;
	}
	(void)write(ready_pipe[1], &c, 1);
	/* All spinners start together: wait for the controller's go. */
	if (read(done_pipe[0], &c, 1) != 1)
		_exit(72);
	for (;;)
		atomic_fetch_add_explicit(&shm[idx], 1, memory_order_relaxed);
}

static struct spinner_spec *specs;	/* set before fork; read by kids */

/*
 * Warm-up before the measured window (0: none).  A forked spinner starts with
 * its parent's scheduling history, which is mostly sleep, so ULE rates it
 * interactive and ignores nice until its own run time has outweighed that;
 * the shares are the difference of ki_runtime over the window after it.
 */
static unsigned spin_warm_ms;

static uint64_t
run_spinners(const struct spinner_spec *sp, int n, unsigned window_ms,
    struct share *out)
{
	struct kinfo_proc k0[8], k1[8];
	uint64_t stall, tw0, tw1;
	char c = 1;
	int i, first;

	ATF_REQUIRE(n <= 8);
	if (specs == NULL) {
		specs = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
		    MAP_SHARED | MAP_ANON, -1, 0);
		ATF_REQUIRE(specs != MAP_FAILED);
	}
	memcpy(specs, sp, n * sizeof(*sp));
	shm[400] = (uint64_t)(uintptr_t)specs;
	ATF_REQUIRE_EQ(0, pipe(ready_pipe));
	ATF_REQUIRE_EQ(0, pipe(done_pipe));
	ATF_REQUIRE_EQ(0, pin_self(ctl_cpu));
	kids_forget();
	probe_start();
	first = nkids;
	for (i = 0; i < n; i++)
		spawn(spinner_body, i);
	for (i = 0; i < n; i++)
		ATF_REQUIRE_EQ(1, read(ready_pipe[0], &c, 1));
	for (i = 0; i < n; i++)
		ATF_REQUIRE_EQ(1, write(done_pipe[1], &c, 1));
	if (spin_warm_ms != 0)
		nsleep_ms(spin_warm_ms);
	/*
	 * The window is the difference of two kinfo readings (run time and
	 * involuntary switches), not the rusage of the reaped child.  Killing
	 * and reaping spinners one at a time takes seconds on a loaded guest,
	 * and the survivors keep the CPU meanwhile: the rusage of the reaped
	 * idle spinner of run T4 (0.1948 of the CPU) and the 1.9 s of CPU time
	 * beyond a 4 s window seen in run R3 are that tail, which gives the
	 * worse class the CPU once the better class is dead.
	 */
	tw0 = now_ns();
	for (i = 0; i < n; i++)
		kinfo_of(kids[first + i].pid, &k0[i]);
	nsleep_ms(window_ms);
	for (i = 0; i < n; i++)
		kinfo_of(kids[first + i].pid, &k1[i]);
	tw1 = now_ns();
	stall = probe_stop();
	/*
	 * Kill them all before reaping any: a queued FIFO spinner cannot exit
	 * while another holds the CPU.
	 */
	for (i = 0; i < n; i++)
		kill(kids[first + i].pid, SIGKILL);
	for (i = 0; i < n; i++)
		reap_kid(&kids[first + i], 0);
	out->n = n;
	out->wall = tw1 - tw0;
	out->total = 0;
	for (i = 0; i < n; i++) {
		out->stat[i] = k1[i].ki_stat;
		out->cpu[i] = (k1[i].ki_runtime - k0[i].ki_runtime) * 1000ULL;
		out->total += out->cpu[i];
		out->nivcsw[i] = k1[i].ki_rusage.ru_nivcsw -
		    k0[i].ki_rusage.ru_nivcsw;
	}
	close(ready_pipe[0]);
	close(ready_pipe[1]);
	close(done_pipe[0]);
	close(done_pipe[1]);
	return (stall);
}

static double
share_of(const struct share *s, int i)
{
	uint64_t tot = 0;
	int j;

	for (j = 0; j < s->n; j++)
		tot += s->cpu[j];
	return (tot == 0 ? 0.0 : (double)s->cpu[i] / (double)tot);

}
/*
 * A window is usable only if it measured what it claims to.  All spinners are
 * pinned to the test CPU, so their CPU times add up to at most one CPU's worth
 * of the wall time the controller spent between its first and its last
 * reading.  Derivation of the bounds: the readings are taken spinner by
 * spinner and the clocks are statclock-resolution (about 8 ms), so a window of
 * 4-5 s may legitimately read a little over 1.0 (WIN_CPU_HI); under no stall
 * the sum was 0.99-1.00 of the wall (runs R5-R7: pinned rounds 0.99, 1.00,
 * 0.99).  A sum below WIN_CPU_LO means the test CPU was not running the
 * spinners (a stopped virtual CPU, spinners that never started or died), and
 * a sum above WIN_CPU_HI means the readings were skewed by a controller stall
 * between two of them (run R6 summed 3.6 s and 6.3 s in two windows of one
 * nominal 5 s).  Such a window says nothing about the scheduler: it is
 * repeated, up to WIN_TRIES times, and if none is usable the case is deferred
 * with DEFERRED_GUEST_SETUP (not a pass), never passed on an empty or skewed
 * measurement.
 */
#define	WIN_CPU_LO	0.8
#define	WIN_CPU_HI	1.05
#define	WIN_TRIES	5

static bool
window_valid(const struct share *s)
{
	double r = s->wall == 0 ? 0.0 : (double)s->total / (double)s->wall;

	return (r >= WIN_CPU_LO && r <= WIN_CPU_HI);
}

/* run_spinners() until a window is usable; returns the stall of that window. */
static uint64_t
run_spinners_valid(const struct spinner_spec *sp, int n, unsigned window_ms,
    struct share *out)
{
	uint64_t stall;
	int t;

	for (t = 1; t <= WIN_TRIES; t++) {
		stall = run_spinners(sp, n, window_ms, out);
		if (window_valid(out))
			return (stall);
		printf("window %d unusable: %ju ms of CPU time in %ju ms of "
		    "wall time (stall %ju ms), repeated\n", t,
		    (uintmax_t)(out->total / MS), (uintmax_t)(out->wall / MS),
		    (uintmax_t)(stall / MS));
	}
	atf_tc_skip("DEFERRED_GUEST_SETUP: no usable measurement window in "
	    "%d tries (the spinners' CPU time never added up to the wall "
	    "time of one CPU: host too loaded)", WIN_TRIES);
	return (0);
}

static double
max_share(const struct share *s)
{
	double m = 0.0;
	int i;

	for (i = 0; i < s->n; i++)
		if (share_of(s, i) > m)
			m = share_of(s, i);
	return (m);
}

/*
 * Nice: the lower nice value gets the larger share of one CPU.  ULE gives
 * nice little effect between two spinners: measured on the tip runs, nice 0
 * against 19 gives the first spinner 0.47-0.54 of the CPU (nothing a test can
 * separate from equal nice), and only a wide difference (-20 against 19, 0.62
 * to 0.72) shows.  So the case asserts the direction on that one pair, as the
 * median of NICE_REPEATS usable windows, and records the rest.  That the effect is
 * small is itself ULE's tuning (the calendar queue: nice shifts the priority
 * by at most a few queue steps, and the run-time score moves it back), which
 * S2's weights will change; it is classed may-differ for the magnitude only.
 */
#define	NICE_WARM_MS		8000	/* see spin_warm_ms */
#define	NICE_WINDOW_MS		5000
#define	NICE_REPEATS		5
#define	NICE_EQUAL_TOLERANCE	0.20	/* equal nice: 0.5 +- this */

/*
 * The bar for -20 against 19, derived and not chosen.  An instance that
 * ignores nice gives the first spinner 0.5; the equal-nice windows on record
 * (0.358 0.385 0.385 0.500 0.592) have a spread of about 0.09.  ULE gives
 * 0.55-0.73 for -20 against 19 in the usable windows on record (T7-T9, R3,
 * R5-R7; mean 0.65, spread about 0.05; the one window at 0.475 had a 1.9 s
 * stall and fails the usability rule of window_valid()).  The bar is the
 * midpoint, 0.575, applied to the median of NICE_REPEATS windows: that median
 * has a spread of about 0.03 on ULE (the bar is 2.5 of them below its mean,
 * under 1 % of runs) and about 0.05 on an instance that ignores nice (the bar
 * is 1.5 above its mean, about 7 % of runs would pass it; the equal-nice
 * control and the printed 0 against 19 are the second line).  The earlier 0.55
 * was 0.5 + 0.05, with one window in nine below it.
 */
#define	NICE_IGNORED_MEAN	0.50
#define	NICE_OBSERVED_MEAN	0.65
#define	NICE_BAR	((NICE_IGNORED_MEAN + NICE_OBSERVED_MEAN) / 2)

static int
cmp_double(const void *a, const void *b)
{
	double x = *(const double *)a, y = *(const double *)b;

	return (x < y ? -1 : x > y);
}

static double
nice_round(int na, int nb, uint64_t *stallp)
{
	struct spinner_spec sp[2];
	struct share sh;
	double s;

	sp[0].cls = CL_TS;
	sp[0].prio = na;
	sp[1].cls = CL_TS;
	sp[1].prio = nb;
	spin_warm_ms = NICE_WARM_MS;
	*stallp = run_spinners_valid(sp, 2, NICE_WINDOW_MS, &sh);
	spin_warm_ms = 0;
	s = share_of(&sh, 0);
	printf("nice_share_order: nice %d vs %2d: share of the first = %.3f "
	    "(cpu %ju ms vs %ju ms, stall %ju ms)\n", na, nb, s,
	    (uintmax_t)(sh.cpu[0] / MS), (uintmax_t)(sh.cpu[1] / MS),
	    (uintmax_t)(*stallp / MS));
	return (s);
}

ATF_TC(nice_share_order);
ATF_TC_HEAD(nice_share_order, tc)
{
	atf_tc_set_md_var(tc, "descr", "class: direction must-keep, "
	    "magnitude may-differ (ULE's nice is nearly inert between two "
	    "spinners: nice 0 against 19 gives about one half).  Two "
	    "spinners on one CPU: equal nice shares the CPU about equally; "
	    "a spinner at nice -20 against one at nice 19 gets the larger "
	    "share (median of five usable windows, bar 0.575).  Nice 0 against 19 is "
	    "printed, not asserted.  catches: nice ignored or inverted.  "
	    "control: equal nice must give a share near one half, so a "
	    "scheduler that always favours the first started fails it; the "
	    "measured shares and the stall of each window are printed.");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "1800");
}
ATF_TC_BODY(nice_share_order, tc)
{
	double eq, mild, wide[NICE_REPEATS];
	uint64_t stall;
	int k;

	pins_init(2);
	eq = nice_round(0, 0, &stall);
	mild = nice_round(0, 19, &stall);
	for (k = 0; k < NICE_REPEATS; k++)
		wide[k] = nice_round(-20, 19, &stall);
	qsort(wide, NICE_REPEATS, sizeof(wide[0]), cmp_double);
	printf("nice_share_order: equal %.3f, 0 vs 19 %.3f (not asserted), "
	    "-20 vs 19 median %.3f\n", eq, mild, wide[NICE_REPEATS / 2]);
	ATF_CHECK_MSG(eq > 0.5 - NICE_EQUAL_TOLERANCE &&
	    eq < 0.5 + NICE_EQUAL_TOLERANCE, "equal nice: share of the first "
	    "spinner is %.3f, want near 0.5", eq);
	ATF_CHECK_MSG(wide[NICE_REPEATS / 2] > NICE_BAR,
	    "nice -20 against nice 19: median share %.3f is not above %.3f",
	    wide[NICE_REPEATS / 2], NICE_BAR);
}

/*
 * Time slicing: equal timeshare and SCHED_RR threads rotate, SCHED_FIFO
 * threads of one priority do not.
 */
#define	TS_WINDOW_MS		4000
/* A FIFO or a never-rotating spinner holds the CPU: at least this share. */
#define	HOLDS_CPU_MIN_SHARE	0.9

static bool
rotates(const struct share *s)
{
	int i;

	for (i = 0; i < s->n; i++) {
		if (share_of(s, i) < 0.15)
			return (false);
		if (s->nivcsw[i] < 3)
			return (false);
	}
	return (true);
}

ATF_TC(timeslice_rotation);
ATF_TC_HEAD(timeslice_rotation, tc)
{
	atf_tc_set_md_var(tc, "descr", "class: must-keep for SCHED_RR and "
	    "SCHED_FIFO (POSIX), must-keep for equal timeshare (every "
	    "runnable thread gets CPU), the slice length may-differ.  Three "
	    "equal spinners on one CPU: timeshare and SCHED_RR rotate (each "
	    "gets at least 15% of the CPU and is preempted by the clock at "
	    "least three times); SCHED_FIFO of one priority does not (the "
	    "first keeps the CPU).  catches: a scheduler without time "
	    "slicing, or a FIFO class that rotates.  control: the same "
	    "check runs on the FIFO round and must say it does not rotate.");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "600");
}
ATF_TC_BODY(timeslice_rotation, tc)
{
	struct spinner_spec sp[3];
	struct share ts, rr, ff;
	int i;

	pins_init(2);
	for (i = 0; i < 3; i++) {
		sp[i].cls = CL_TS;
		sp[i].prio = 0;
	}
	(void)run_spinners_valid(sp, 3, TS_WINDOW_MS, &ts);
	for (i = 0; i < 3; i++) {
		sp[i].cls = CL_RT;
		sp[i].prio = 20;
	}
	(void)run_spinners_valid(sp, 3, TS_WINDOW_MS, &rr);
	for (i = 0; i < 3; i++) {
		sp[i].cls = CL_FIFO;
		sp[i].prio = 20;
	}
	(void)run_spinners_valid(sp, 3, TS_WINDOW_MS, &ff);
	for (i = 0; i < 3; i++)
		printf("timeslice_rotation: spinner %d: ts %.3f (%ld ivcsw) "
		    "rr %.3f (%ld) fifo %.3f (%ld)\n", i, share_of(&ts, i),
		    ts.nivcsw[i], share_of(&rr, i), rr.nivcsw[i],
		    share_of(&ff, i), ff.nivcsw[i]);
	ATF_CHECK_MSG(rotates(&ts), "timeshare spinners do not rotate");
	ATF_CHECK_MSG(rotates(&rr), "SCHED_RR spinners do not rotate");
	ATF_CHECK_MSG(!rotates(&ff), "SCHED_FIFO spinners of one priority "
	    "rotate");
	ATF_CHECK_MSG(max_share(&ff) >= HOLDS_CPU_MIN_SHARE, "SCHED_FIFO "
	    "round: no spinner held the CPU (best share %.3f): the window "
	    "measured nothing", max_share(&ff));
}

/* A slice of this many ticks is longer than the four-second window. */
#define	MUTATION_SLICE_TICKS	4000

ATF_TC_WITH_CLEANUP(timeslice_mutation_control);
ATF_TC_HEAD(timeslice_mutation_control, tc)
{
	atf_tc_set_md_var(tc, "descr", "class: may-differ (the instance's "
	    "slice knob, kern.sched.<name>.slice: ULE's on ULE, deferred "
	    "with DEFERRED_GUEST_SETUP on an instance without it).  The mutation run of timeslice_rotation: "
	    "with the timeshare slice raised from about 94 ms to about "
	    "30 s the same three timeshare spinners no longer rotate in "
	    "four seconds, so rotates() can fail and what it measures is "
	    "the clock slicing.  catches: rotates() being true for a "
	    "reason other than the slice (for instance a stall charged "
	    "to all three).  control: this is it.");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "300");
}
ATF_TC_BODY(timeslice_mutation_control, tc)
{
	struct spinner_spec sp[3];
	struct share ts;
	struct knob k = { 0 };
	char path[96];
	int i;

	pins_init(2);
	knob_path_require(path, sizeof(path), "slice");
	knob_set(&k, path, MUTATION_SLICE_TICKS);
	for (i = 0; i < 3; i++) {
		sp[i].cls = CL_TS;
		sp[i].prio = 0;
	}
	(void)run_spinners_valid(sp, 3, TS_WINDOW_MS, &ts);
	knob_restore(&k);
	for (i = 0; i < 3; i++)
		printf("timeslice_mutation_control: spinner %d share %.3f "
		    "(%ld ivcsw)\n", i, share_of(&ts, i), ts.nivcsw[i]);
	ATF_CHECK_MSG(!rotates(&ts), "with a 30 s slice the spinners "
	    "still rotate: rotates() does not measure the slice");
	ATF_CHECK_MSG(max_share(&ts) >= HOLDS_CPU_MIN_SHARE, "with a 30 s "
	    "slice no spinner held the CPU (best share %.3f)", max_share(&ts));
}
ATF_TC_CLEANUP(timeslice_mutation_control, tc)
{

	knobs_cleanup();
}

#define	IDLE_WINDOW_MS		4000
#define	IDLE_MAX_SHARE		0.03	/* measured 0.0000-0.0026 */
#define	IDLE_CONTROL_MIN_SHARE	0.3	/* two timeshare spinners: about 0.5 */

ATF_TC(idle_class_starves);
ATF_TC_HEAD(idle_class_starves, tc)
{
	atf_tc_set_md_var(tc, "descr", "class: must-keep.  An idle-class "
	    "spinner gets (almost) no CPU while a timeshare spinner is "
	    "runnable on the same CPU: under 3% of the two spinners' CPU "
	    "time in a four second window, asserted once on a usable window "
	    "(the two spinners' CPU time adds up to about the wall time of "
	    "one CPU; an unusable window is repeated, never retried to pass) "
	    "and the idle spinner is still runnable (SRUN) at its end, so a "
	    "spinner that never ran or died cannot read as starved.  "
	    "catches: an idle class that shares the CPU, or that is "
	    "dispatched ahead of timeshare.  control: two timeshare "
	    "spinners in the same setup give the second one a share near "
	    "one half.");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "600");
}
ATF_TC_BODY(idle_class_starves, tc)
{
	struct spinner_spec sp[2];
	struct share idle, flat;
	double si, sf;
	uint64_t stall;

	pins_init(2);
	sp[0].cls = CL_TS;
	sp[0].prio = 0;
	sp[1].cls = CL_TS;
	sp[1].prio = 0;
	(void)run_spinners_valid(sp, 2, IDLE_WINDOW_MS, &flat);
	sf = share_of(&flat, 1);
	printf("idle_class_starves: control (two timeshare) share %.3f\n", sf);
	ATF_CHECK_MSG(sf > IDLE_CONTROL_MIN_SHARE, "control: the second "
	    "timeshare spinner got only %.3f: the setup does not share the "
	    "CPU", sf);
	sp[1].cls = CL_IDLE;
	stall = run_spinners_valid(sp, 2, IDLE_WINDOW_MS, &idle);
	si = share_of(&idle, 1);
	printf("idle_class_starves: idle share %.4f (cpu %ju ms of %ju ms), "
	    "idle spinner state %d (SRUN %d), stall %ju ms\n", si,
	    (uintmax_t)(idle.cpu[1] / MS), (uintmax_t)(idle.total / MS),
	    idle.stat[1], SRUN, (uintmax_t)(stall / MS));
	ATF_CHECK_MSG(idle.stat[1] == SRUN, "the idle spinner is not "
	    "runnable at the end of the window (state %d): a starved "
	    "spinner is runnable, one that died or blocked is not", idle.stat[1]);
	ATF_CHECK_MSG(si < IDLE_MAX_SHARE, "the idle spinner got %.4f of the "
	    "CPU next to a timeshare spinner (stall %ju ms)", si,
	    (uintmax_t)(stall / MS));
}


/* ------------------------------------------------------------------------ */
/* sched_yield                                                              */
/* ------------------------------------------------------------------------ */

/*
 * Two FIFO processes pinned to one CPU.  A yields in a loop until B has
 * run; B is queued behind A.  With B at the same priority, sched_yield() must
 * hand the CPU to B; with B at a worse priority it must not (POSIX: the
 * thread goes to the end of the queue of its own priority).  A bounded
 * number of yields stands for "never": it is a count, not a time.
 */
#define	SLOT_BRAN	10
#define	SLOT_AYIELDS	11
#define	YIELD_LOOPS	200000

static int yprio_a, yprio_b;
static bool a_yields;
static int a_go[2];

static void
yield_b(int arg)
{
	char c = 1;

	(void)arg;
	pin_self(test_cpu);
	set_class(RTP_PRIO_FIFO, yprio_b);
	(void)write(ready_pipe[1], &c, 1);
	if (read(done_pipe[0], &c, 1) != 1)
		_exit(72);
	shm[SLOT_BRAN] = 1;
	for (;;)
		pause();
}

static void
yield_a(int arg)
{
	char c = 1;
	int i;

	(void)arg;
	pin_self(test_cpu);
	set_class(RTP_PRIO_FIFO, yprio_a);
	(void)write(ready_pipe[1], &c, 1);
	if (read(a_go[0], &c, 1) != 1)
		_exit(72);
	/*
	 * B is made runnable from here, on this CPU, behind A; it cannot run
	 * until A yields or blocks.
	 */
	(void)write(done_pipe[1], &c, 1);
	(void)write(ready_pipe[1], &c, 1);	/* "in the loop" */
	for (i = 0; i < YIELD_LOOPS && shm[SLOT_BRAN] == 0; i++) {
		if (a_yields)
			sched_yield();
		shm[SLOT_AYIELDS] = i + 1;
	}
	(void)write(ready_pipe[1], &c, 1);	/* "loop over" */
	/* Keep the CPU, so that B cannot run before the count is read. */
	for (;;)
		shm[SLOT_AYIELDS + 1] = 0;
}

/* Returns B-ran; *ayields is the number of loops A made. */
static int
yield_round(int pa, int pb, bool yields, uint64_t *ayields)
{
	char c;
	int bran;

	yprio_a = pa;
	yprio_b = pb;
	a_yields = yields;
	shm[SLOT_BRAN] = 0;
	shm[SLOT_AYIELDS] = 0;
	ATF_REQUIRE_EQ(0, pipe(ready_pipe));
	ATF_REQUIRE_EQ(0, pipe(done_pipe));
	ATF_REQUIRE_EQ(0, pipe(a_go));
	ATF_REQUIRE_EQ(0, pin_self(ctl_cpu));
	kids_forget();
	spawn(yield_b, 0);
	ATF_REQUIRE_EQ(1, read(ready_pipe[0], &c, 1));
	spawn(yield_a, 0);
	ATF_REQUIRE_EQ(1, read(ready_pipe[0], &c, 1));
	ATF_REQUIRE_EQ(1, write(a_go[1], &c, 1));
	ATF_REQUIRE_EQ(1, read(ready_pipe[0], &c, 1));	/* A is looping */
	ATF_REQUIRE_EQ(1, read(ready_pipe[0], &c, 1));	/* A's loop is over */
	bran = (int)shm[SLOT_BRAN];
	*ayields = shm[SLOT_AYIELDS];
	reap_all();
	close(ready_pipe[0]);
	close(ready_pipe[1]);
	close(done_pipe[0]);
	close(done_pipe[1]);
	close(a_go[0]);
	close(a_go[1]);
	return (bran);
}

ATF_TC(yield_semantics);
ATF_TC_HEAD(yield_semantics, tc)
{
	atf_tc_set_md_var(tc, "descr", "class: must-keep (POSIX "
	    "sched_yield).  Two SCHED_FIFO processes on one CPU: A yields in "
	    "a loop.  Another process of the same priority runs; one of a "
	    "worse priority does not.  catches: a yield that does nothing, "
	    "or that lets a worse priority run.  control: without the yield "
	    "call, the same loop never lets the same-priority process run "
	    "(FIFO is not preempted), so the yield is what hands over.");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "300");
}
ATF_TC_BODY(yield_semantics, tc)
{
	uint64_t n;
	int r;

	pins_init(2);
	r = yield_round(10, 10, true, &n);
	printf("yield_semantics: equal priority, yielding: B ran=%d after "
	    "%ju loops\n", r, (uintmax_t)n);
	ATF_CHECK_MSG(r == 1, "yield to an equal-priority process did not "
	    "run it in %ju loops", (uintmax_t)n);
	r = yield_round(10, 10, false, &n);
	printf("yield_semantics: equal priority, no yield: B ran=%d after "
	    "%ju loops\n", r, (uintmax_t)n);
	ATF_CHECK_MSG(r == 0, "control: B ran without A yielding: FIFO was "
	    "preempted by an equal priority");
	r = yield_round(10, 20, true, &n);
	printf("yield_semantics: worse priority, yielding: B ran=%d after "
	    "%ju loops\n", r, (uintmax_t)n);
	ATF_CHECK_MSG(r == 0, "yield let a worse-priority process run");
}

/* ------------------------------------------------------------------------ */
/* Interactivity                                                            */
/* ------------------------------------------------------------------------ */

static void
sleeper_body(int idx)
{
	struct timespec req = { 0, 20 * 1000 * 1000 }, a, b;
	uint64_t over, worst = 0, sum = 0, n = 0;
	volatile int x = 0;
	int i;
	char c = 1;

	pin_self(test_cpu);
	(void)write(ready_pipe[1], &c, 1);
	if (read(done_pipe[0], &c, 1) != 1)
		_exit(72);
	for (;;) {
		for (i = 0; i < 20000; i++)
			x += i;			/* a short burst of work */
		clock_gettime(CLOCK_MONOTONIC, &a);
		nanosleep(&req, NULL);
		clock_gettime(CLOCK_MONOTONIC, &b);
		over = ((uint64_t)(b.tv_sec - a.tv_sec) * SEC +
		    (uint64_t)(b.tv_nsec - a.tv_nsec)) - 20 * MS;
		if (over > worst)
			worst = over;
		sum += over;
		n++;
		shm[idx] = worst;
		shm[idx + 1] = sum / n;
	}
}

static void
hog_body(int idx)
{
	char c = 1;

	(void)idx;
	pin_self(test_cpu);
	(void)write(ready_pipe[1], &c, 1);
	if (read(done_pipe[0], &c, 1) != 1)
		_exit(72);
	for (;;)
		;
}

ATF_TC(interactive_before_hog);
ATF_TC_HEAD(interactive_before_hog, tc)
{
	atf_tc_set_md_var(tc, "descr", "class: the ordering must-keep (a "
	    "thread that mostly sleeps is scheduled ahead of one that "
	    "spins), the scores and priority numbers may-differ.  A "
	    "bursty sleeper and a spinner share one CPU for five seconds; "
	    "the sleeper's user priority number is lower (better) than the "
	    "spinner's, it stays in the timeshare class, and it used far "
	    "less CPU.  catches: a scheduler with no interactivity credit "
	    "(the sleeper no better than the hog).  control: a second "
	    "spinner in place of the sleeper must NOT show that ordering "
	    "by more than the noise of equal spinners; the sleeper's wake "
	    "latency and both priorities are printed.");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "300");
}
ATF_TC_BODY(interactive_before_hog, tc)
{
	struct kinfo_proc ks, kh, k2;
	int s, h, h2;
	char c = 1;

	pins_init(2);
	ATF_REQUIRE_EQ(0, pipe(ready_pipe));
	ATF_REQUIRE_EQ(0, pipe(done_pipe));
	ATF_REQUIRE_EQ(0, pin_self(ctl_cpu));
	kids_forget();
	s = spawn(sleeper_body, 20);
	h = spawn(hog_body, 0);
	ATF_REQUIRE_EQ(1, read(ready_pipe[0], &c, 1));
	ATF_REQUIRE_EQ(1, read(ready_pipe[0], &c, 1));
	ATF_REQUIRE_EQ(2, write(done_pipe[1], "xx", 2));
	nsleep_ms(5000);
	kinfo_of(kids[s].pid, &ks);
	kinfo_of(kids[h].pid, &kh);
	printf("interactive_before_hog: sleeper pri_user %d level %d pctcpu "
	    "%u/%u; hog pri_user %d level %d pctcpu %u/%u; sleeper wake "
	    "latency worst %ju us avg %ju us\n", ks.ki_pri.pri_user,
	    ks.ki_pri.pri_level, (unsigned)ks.ki_pctcpu, 1u << 11,
	    kh.ki_pri.pri_user, kh.ki_pri.pri_level, (unsigned)kh.ki_pctcpu,
	    1u << 11, (uintmax_t)(shm[20] / 1000), (uintmax_t)(shm[21] / 1000));
	ATF_CHECK_EQ(PRI_TIMESHARE, ks.ki_pri.pri_class);
	ATF_CHECK_EQ(PRI_TIMESHARE, kh.ki_pri.pri_class);
	ATF_CHECK_MSG(ks.ki_pri.pri_user < kh.ki_pri.pri_user,
	    "sleeper pri_user %d is not better than the hog's %d",
	    ks.ki_pri.pri_user, kh.ki_pri.pri_user);
	ATF_CHECK_MSG(ks.ki_pctcpu < kh.ki_pctcpu,
	    "sleeper pctcpu %u is not below the hog's %u",
	    (unsigned)ks.ki_pctcpu, (unsigned)kh.ki_pctcpu);
	reap_all();
	close(ready_pipe[0]);
	close(ready_pipe[1]);
	close(done_pipe[0]);
	close(done_pipe[1]);

	/* Control: two spinners are not ordered the way sleeper and hog are. */
	ATF_REQUIRE_EQ(0, pipe(ready_pipe));
	ATF_REQUIRE_EQ(0, pipe(done_pipe));
	kids_forget();
	h = spawn(hog_body, 0);
	h2 = spawn(hog_body, 0);
	ATF_REQUIRE_EQ(1, read(ready_pipe[0], &c, 1));
	ATF_REQUIRE_EQ(1, read(ready_pipe[0], &c, 1));
	ATF_REQUIRE_EQ(2, write(done_pipe[1], "xx", 2));
	nsleep_ms(5000);
	kinfo_of(kids[h].pid, &kh);
	kinfo_of(kids[h2].pid, &k2);
	printf("interactive_before_hog: control hogs pri_user %d and %d\n",
	    kh.ki_pri.pri_user, k2.ki_pri.pri_user);
	ATF_CHECK_MSG(abs(kh.ki_pri.pri_user - k2.ki_pri.pri_user) <
	    abs(kh.ki_pri.pri_user - ks.ki_pri.pri_user) ||
	    kh.ki_pri.pri_user - ks.ki_pri.pri_user < 4,
	    "control: two spinners differ by %d, as much as sleeper and "
	    "hog (%d)", abs(kh.ki_pri.pri_user - k2.ki_pri.pri_user),
	    kh.ki_pri.pri_user - ks.ki_pri.pri_user);
	reap_all();
}

/* ------------------------------------------------------------------------ */
/* POSIX scheduling calls and rtprio                                        */
/* ------------------------------------------------------------------------ */

ATF_TC(posix_sched_calls);
ATF_TC_HEAD(posix_sched_calls, tc)
{
	atf_tc_set_md_var(tc, "descr", "class: must-keep.  "
	    "sched_setscheduler(2), sched_getscheduler, sched_setparam, "
	    "sched_get_priority_{min,max} and sched_rr_get_interval on "
	    "SCHED_FIFO, SCHED_RR and SCHED_OTHER: policy and priority round "
	    "trip, out-of-range priorities are EINVAL, an unprivileged "
	    "caller cannot become realtime (EPERM), a child inherits the "
	    "policy and priority.  catches: an instance whose class "
	    "mapping, range checks or privilege checks differ.  control: "
	    "each negative check runs next to the positive one on the same "
	    "arguments, so a check that cannot fail would show as a "
	    "success.");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(posix_sched_calls, tc)
{
	struct sched_param sp;
	struct timespec ts;
	pid_t pid;
	int st, lo, hi, qlo, qhi, olo, ohi;

	pins_init(2);
	pin_self(ctl_cpu);
	lo = sched_get_priority_min(SCHED_FIFO);
	hi = sched_get_priority_max(SCHED_FIFO);
	qlo = sched_get_priority_min(SCHED_RR);
	qhi = sched_get_priority_max(SCHED_RR);
	olo = sched_get_priority_min(SCHED_OTHER);
	ohi = sched_get_priority_max(SCHED_OTHER);
	printf("posix_sched_calls: FIFO %d..%d RR %d..%d OTHER %d..%d\n", lo,
	    hi, qlo, qhi, olo, ohi);
	ATF_CHECK(lo >= 0 && hi > lo);
	ATF_CHECK_EQ(lo, qlo);
	ATF_CHECK_EQ(hi, qhi);
	ATF_CHECK(olo == 0 && ohi > olo);

	/* FIFO and RR round trip at the ends and the middle of the range. */
	for (int pol = 0; pol < 2; pol++) {
		int policy = pol ? SCHED_RR : SCHED_FIFO;
		int pr[3] = { lo, (lo + hi) / 2, hi };

		for (int i = 0; i < 3; i++) {
			memset(&sp, 0, sizeof(sp));
			sp.sched_priority = pr[i];
			ATF_REQUIRE_MSG(sched_setscheduler(0, policy, &sp) == 0,
			    "set policy %d prio %d: %s", policy, pr[i],
			    strerror(errno));
			ATF_CHECK_EQ(policy, sched_getscheduler(0));
			memset(&sp, 0, sizeof(sp));
			ATF_CHECK_EQ(0, sched_getparam(0, &sp));
			ATF_CHECK_EQ(pr[i], sp.sched_priority);
		}
		/* A child inherits the policy and the priority. */
		pid = fork();
		ATF_REQUIRE(pid >= 0);
		if (pid == 0) {
			memset(&sp, 0, sizeof(sp));
			if (sched_getscheduler(0) != policy ||
			    sched_getparam(0, &sp) != 0 ||
			    sp.sched_priority != pr[2])
				_exit(1);
			_exit(0);
		}
		ATF_REQUIRE_EQ(pid, waitpid(pid, &st, 0));
		ATF_CHECK_MSG(WIFEXITED(st) && WEXITSTATUS(st) == 0,
		    "the child did not inherit policy %d prio %d", policy,
		    pr[2]);
		/* The same call one past the range is EINVAL. */
		sp.sched_priority = hi + 1;
		errno = 0;
		ATF_CHECK_MSG(sched_setscheduler(0, policy, &sp) == -1 &&
		    errno == EINVAL, "prio %d: want EINVAL, got errno %d",
		    hi + 1, errno);
		sp.sched_priority = lo - 1;
		errno = 0;
		ATF_CHECK_MSG(sched_setscheduler(0, policy, &sp) == -1 &&
		    errno == EINVAL, "prio %d: want EINVAL, got errno %d",
		    lo - 1, errno);
	}

	/* The round-robin interval is positive and below a second. */
	ATF_REQUIRE_EQ(0, sched_rr_get_interval(0, &ts));
	printf("posix_sched_calls: rr interval %jd.%09ld s\n",
	    (intmax_t)ts.tv_sec, ts.tv_nsec);
	ATF_CHECK(ts.tv_sec == 0 && ts.tv_nsec > 0);

	memset(&sp, 0, sizeof(sp));
	ATF_REQUIRE_EQ(0, sched_setscheduler(0, SCHED_OTHER, &sp));
	/* An unprivileged process cannot become realtime. */
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		struct passwd *pw = getpwnam("nobody");
		int r1, e1;

		if (pw == NULL || setgid(pw->pw_gid) != 0 ||
		    setuid(pw->pw_uid) != 0)
			_exit(2);
		memset(&sp, 0, sizeof(sp));
		sp.sched_priority = 5;
		errno = 0;
		r1 = sched_setscheduler(0, SCHED_FIFO, &sp);
		e1 = errno;
		/*
		 * sched_setscheduler(2) needs PRIV_SCHED_SETPOLICY for every
		 * policy: SCHED_OTHER is refused too.  Control: raising the
		 * nice value is allowed.
		 */
		sp.sched_priority = 0;
		errno = 0;
		if (sched_setscheduler(0, SCHED_OTHER, &sp) != -1 ||
		    errno != EPERM)
			_exit(5);
		if (setpriority(PRIO_PROCESS, 0, 1) != 0)
			_exit(3);
		_exit(r1 == -1 && e1 == EPERM ? 0 : 4);
	}
	ATF_REQUIRE_EQ(pid, waitpid(pid, &st, 0));
	ATF_CHECK_MSG(WIFEXITED(st) && WEXITSTATUS(st) == 0,
	    "unprivileged SCHED_FIFO: child exit %d (2 no nobody, 3 control "
	    "refused, 4 not EPERM, 5 SCHED_OTHER not EPERM)", WIFEXITED(st) ? WEXITSTATUS(st) : -1);

	/* Back to timeshare. */
	memset(&sp, 0, sizeof(sp));
	ATF_REQUIRE_EQ(0, sched_setscheduler(0, SCHED_OTHER, &sp));
	ATF_CHECK_EQ(SCHED_OTHER, sched_getscheduler(0));
}

ATF_TC(rtprio_calls);
ATF_TC_HEAD(rtprio_calls, tc)
{
	atf_tc_set_md_var(tc, "descr", "class: must-keep.  rtprio(2): the "
	    "class and priority read back; priority 31 is the worst "
	    "realtime and idle priority; 32 is EINVAL; a user cannot select "
	    "the interrupt class; the kernel's user priority number of a "
	    "realtime process is the realtime base plus its rtprio "
	    "(visible in ps(1) and procstat(1)); a child inherits.  "
	    "catches: a changed class mapping or numbering of the "
	    "priority bands, which the whole kernel and its tools rely on.  "
	    "control: kinfo is read before and after the change, so a "
	    "number that never moves would fail.");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(rtprio_calls, tc)
{
	struct kinfo_proc k0, k1;
	struct rtprio rtp;
	int type, prio;

	pins_init(2);
	pin_self(ctl_cpu);
	kinfo_of(getpid(), &k0);
	ATF_CHECK_EQ(PRI_TIMESHARE, k0.ki_pri.pri_class);
	ATF_CHECK(k0.ki_pri.pri_user >= PRI_MIN_TIMESHARE &&
	    k0.ki_pri.pri_user <= PRI_MAX_TIMESHARE);

	rtp.type = RTP_PRIO_REALTIME;
	rtp.prio = 12;
	ATF_REQUIRE_EQ(0, rtprio(RTP_SET, 0, &rtp));
	get_class(0, &type, &prio);
	ATF_CHECK_EQ(RTP_PRIO_REALTIME, type);
	ATF_CHECK_EQ(12, prio);
	kinfo_of(getpid(), &k1);
	printf("rtprio_calls: timeshare pri_user %d class %d; realtime 12: "
	    "pri_user %d class %d\n", k0.ki_pri.pri_user,
	    k0.ki_pri.pri_class, k1.ki_pri.pri_user, k1.ki_pri.pri_class);
	ATF_CHECK_EQ(PRI_REALTIME, k1.ki_pri.pri_class);
	ATF_CHECK_EQ(PRI_MIN_REALTIME + 12, k1.ki_pri.pri_user);

	rtp.type = RTP_PRIO_FIFO;
	rtp.prio = 31;
	ATF_REQUIRE_EQ(0, rtprio(RTP_SET, 0, &rtp));
	kinfo_of(getpid(), &k1);
	ATF_CHECK_EQ(PRI_FIFO, k1.ki_pri.pri_class);
	ATF_CHECK_EQ(PRI_MIN_REALTIME + 31, k1.ki_pri.pri_user);

	rtp.type = RTP_PRIO_IDLE;
	rtp.prio = 30;
	ATF_REQUIRE_EQ(0, rtprio(RTP_SET, 0, &rtp));
	kinfo_of(getpid(), &k1);
	ATF_CHECK_EQ(PRI_IDLE, k1.ki_pri.pri_class);
	ATF_CHECK_EQ(PRI_MIN_IDLE + 30, k1.ki_pri.pri_user);
	/*
	 * ULE quirk (as FreeBSD): sched_user_prio() does not publish a base
	 * priority that is not better than the lent one, which starts at
	 * PRI_MAX, so idle priority 31 (= PRI_MAX) leaves the user priority
	 * as it was.  The class and the base priority are set.
	 */
	rtp.prio = 31;
	ATF_REQUIRE_EQ(0, rtprio(RTP_SET, 0, &rtp));
	kinfo_of(getpid(), &k1);
	ATF_CHECK_EQ(PRI_IDLE, k1.ki_pri.pri_class);
	ATF_CHECK_EQ(PRI_MIN_IDLE + 30, k1.ki_pri.pri_user);
	ATF_REQUIRE_EQ(0, rtprio(RTP_LOOKUP, 0, &rtp));
	ATF_CHECK_EQ(31, (int)rtp.prio);

	rtp.type = RTP_PRIO_REALTIME;
	rtp.prio = 32;
	errno = 0;
	ATF_CHECK_MSG(rtprio(RTP_SET, 0, &rtp) == -1 && errno == EINVAL,
	    "prio 32: errno %d", errno);
	rtp.type = RTP_PRIO_ITHD;
	rtp.prio = 0;
	errno = 0;
	ATF_CHECK_MSG(rtprio(RTP_SET, 0, &rtp) == -1,
	    "a user selected the interrupt class");
	printf("rtprio_calls: setting the interrupt class: errno %d\n", errno);

	rtp.type = RTP_PRIO_NORMAL;
	rtp.prio = 0;
	ATF_REQUIRE_EQ(0, rtprio(RTP_SET, 0, &rtp));
	kinfo_of(getpid(), &k1);
	ATF_CHECK_EQ(PRI_TIMESHARE, k1.ki_pri.pri_class);
}

/* nice is inherited by a child, and setpriority/getpriority round trip. */
ATF_TC(nice_calls);
ATF_TC_HEAD(nice_calls, tc)
{
	atf_tc_set_md_var(tc, "descr", "class: must-keep.  "
	    "setpriority(2)/getpriority round trip across -20..20, kinfo "
	    "ki_nice follows, a child inherits nice, and an unprivileged "
	    "process cannot lower its nice value.  catches: an instance "
	    "that keeps its own nice or ignores the process's.  control: "
	    "the value read back is compared with the one set at three "
	    "distinct values.");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(nice_calls, tc)
{
	static const int vals[] = { 15, -5, 3 };
	struct kinfo_proc k;
	pid_t pid;
	int st, i;

	pins_init(2);
	pin_self(ctl_cpu);
	for (i = 0; i < 3; i++) {
		ATF_REQUIRE_EQ(0, setpriority(PRIO_PROCESS, 0, vals[i]));
		errno = 0;
		ATF_CHECK_EQ(vals[i], getpriority(PRIO_PROCESS, 0));
		kinfo_of(getpid(), &k);
		ATF_CHECK_EQ(vals[i], (int)k.ki_nice);
		pid = fork();
		ATF_REQUIRE(pid >= 0);
		if (pid == 0)
			_exit(getpriority(PRIO_PROCESS, 0) == vals[i] ? 0 : 1);
		ATF_REQUIRE_EQ(pid, waitpid(pid, &st, 0));
		ATF_CHECK_MSG(WIFEXITED(st) && WEXITSTATUS(st) == 0,
		    "the child did not inherit nice %d", vals[i]);
	}
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		struct passwd *pw = getpwnam("nobody");

		if (pw == NULL || setgid(pw->pw_gid) != 0 ||
		    setuid(pw->pw_uid) != 0)
			_exit(2);
		if (setpriority(PRIO_PROCESS, 0, 5) != 0)
			_exit(3);		/* raising nice is allowed */
		errno = 0;
		if (setpriority(PRIO_PROCESS, 0, -5) == 0 || errno != EACCES)
			_exit(4);
		_exit(0);
	}
	ATF_REQUIRE_EQ(pid, waitpid(pid, &st, 0));
	ATF_CHECK_MSG(WIFEXITED(st) && WEXITSTATUS(st) == 0,
	    "unprivileged nice: child exit %d (2 no nobody, 3 raise "
	    "refused, 4 lowering not EACCES)",
	    WIFEXITED(st) ? WEXITSTATUS(st) : -1);
	ATF_REQUIRE_EQ(0, setpriority(PRIO_PROCESS, 0, 0));
}

/* ------------------------------------------------------------------------ */
/* Interrupt-class work and wake-up preemption                              */
/* ------------------------------------------------------------------------ */


static volatile sig_atomic_t alarms;

static void
on_alarm(int sig)
{

	(void)sig;
	alarms++;
}

static void
spin_pinned_ts(int arg)
{
	char c = 1;

	(void)arg;
	pin_self(test_cpu);
	(void)write(ready_pipe[1], &c, 1);
	if (read(go_pipe[0], &c, 1) != 1)
		_exit(72);
	for (;;)
		;
}

static unsigned timer_interval_us;

static void
rt_timer_spinner(int idx)
{
	struct itimerval it;
	uint64_t t0;
	char c = 1;

	pin_self(test_cpu);
	set_class(RTP_PRIO_FIFO, 0);	/* the best realtime priority */
	signal(SIGALRM, on_alarm);
	memset(&it, 0, sizeof(it));
	it.it_interval.tv_usec = timer_interval_us;
	it.it_value.tv_usec = timer_interval_us;
	if (timer_interval_us != 0 && setitimer(ITIMER_REAL, &it, NULL) != 0)
		_exit(71);
	t0 = now_ns();
	while (now_ns() - t0 < 3 * SEC)
		;
	shm[idx] = (uint64_t)alarms;
	(void)write(done_pipe[1], &c, 1);
	for (;;)
		pause();
}

/*
 * The timer interval and the least number of signals that prove the clock
 * work ran.  The spinner measures three seconds; a 10 ms timer is rounded to
 * the clock tick (hz = 100 gives 20 ms, so about 150 in three seconds at
 * most, 67-144 measured), and a host that stops the virtual CPU takes some
 * away.  What the case pins is not a rate but that the timer delivers at all
 * while the FIFO-0 spinner never yields: an instance that ranks the clock
 * work below that spinner delivers none.  INTR_MIN_SIGNALS is the bar for
 * "delivers": a small fraction of the least measured count, far above the
 * broken value of zero.  There is no allowance for a stall: the stall the
 * probe sees is on the control CPU, which says nothing about the test CPU,
 * where the timer ran; it is printed for the reader only.
 */
#define	INTR_TIMER_US		10000
#define	INTR_MIN_SIGNALS	10

ATF_TC(interrupt_class_ahead_of_realtime);
ATF_TC_HEAD(interrupt_class_ahead_of_realtime, tc)
{
	atf_tc_set_md_var(tc, "descr", "class: must-keep.  Interrupt-class "
	    "work (the clock interrupt, its callout and swi threads) runs "
	    "on a CPU even though a SCHED_FIFO spinner of the best "
	    "realtime priority never yields it: a 10 ms interval timer "
	    "armed by that spinner delivers at least ten signals in three "
	    "seconds (about 70 to 150 are seen; an instance that ranks "
	    "interrupt threads below realtime user threads delivers none).  "
	    "catches: an instance that ranks interrupt threads below "
	    "realtime user threads (the band order of priority.h).  "
	    "control: the same spinner without a timer receives none, so "
	    "the count is the timer's.  The stall of the control CPU is "
	    "printed and takes no part in the bound.");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "300");
}
ATF_TC_BODY(interrupt_class_ahead_of_realtime, tc)
{
	uint64_t armed, none;
	uint64_t stall;
	char c;
	int k;

	pins_init(2);
	pin_self(ctl_cpu);
	ATF_REQUIRE_EQ(0, pipe(done_pipe));
	kids_forget();
	timer_interval_us = INTR_TIMER_US;
	probe_start();
	k = spawn(rt_timer_spinner, 40);
	ATF_REQUIRE_EQ(1, read(done_pipe[0], &c, 1));
	armed = shm[40];
	stall = probe_stop();
	reap_kid(&kids[k], SIGKILL);
	timer_interval_us = 0;
	k = spawn(rt_timer_spinner, 41);
	ATF_REQUIRE_EQ(1, read(done_pipe[0], &c, 1));
	none = shm[41];
	reap_kid(&kids[k], SIGKILL);
	printf("interrupt_class_ahead_of_realtime: %ju timer signals in "
	    "3 s with the timer, %ju without (control-CPU stall %ju ms, not "
	    "used)\n", (uintmax_t)armed, (uintmax_t)none,
	    (uintmax_t)(stall / MS));
	ATF_CHECK_MSG(armed >= INTR_MIN_SIGNALS, "only %ju timer signals "
	    "reached the realtime spinner in 3 s, want at least %d",
	    (uintmax_t)armed, INTR_MIN_SIGNALS);
	ATF_CHECK_EQ(0, (int)none);
	close(done_pipe[0]);
	close(done_pipe[1]);
}

/*
 * A sleeper's wake-up overshoot (time slept beyond the request) while a
 * timeshare spinner holds the CPU.
 */
#define	WAKES		40
#define	WAKE_REQ_MS	10		/* the sleeper asks for this */
#define	SLOT_OVER	128		/* shm[128 .. 128+WAKES) */

static int sleeper_class;	/* CL_RT, CL_TS (nice 19) or CL_IDLE */
static int sleeper_wakes;

static void
wake_sleeper(int idx)
{
	struct timespec req = { 0, WAKE_REQ_MS * 1000 * 1000 };
	uint64_t a, b;
	char c = 1;
	int i;

	(void)idx;
	pin_self(test_cpu);
	if (sleeper_class == CL_RT)
		set_class(RTP_PRIO_REALTIME, 10);
	else if (sleeper_class == CL_IDLE)
		set_class(RTP_PRIO_IDLE, 30);
	else if (setpriority(PRIO_PROCESS, 0, 19) != 0)
		_exit(71);
	(void)write(ready_pipe[1], &c, 1);
	if (read(go_pipe[0], &c, 1) != 1)
		_exit(72);
	for (i = 0; i < sleeper_wakes; i++) {
		a = now_ns();
		nanosleep(&req, NULL);
		b = now_ns();
		shm[SLOT_OVER + i] = (b - a) - WAKE_REQ_MS * MS;
	}
	(void)write(done_pipe[1], &c, 1);
	for (;;)
		pause();
}

static int
cmp_u64(const void *a, const void *b)
{
	uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;

	return (x < y ? -1 : x > y);
}

/*
 * One round: a sleeper of class cls next to a nice-0 spinner on the test CPU.
 * Returns the median overshoot in ns; *worst is the largest.  For the idle
 * class, whose wake-up cannot preempt and which the spinner starves, the wait
 * has a deadline (give_up_ms after the go, an event wait with a timeout, not
 * a poll): if the sleeper has not finished then, *finished is false and the
 * overshoot returned is the least it can have been.
 */
static uint64_t
wake_round(int cls, unsigned give_up_ms, bool *finished, bool *alive,
    uint64_t *worst, uint64_t *stallp)
{
	uint64_t v[WAKES];
	struct pollfd pfd;
	char c = 1;
	int i, s, sp, n, r;

	sleeper_class = cls;
	sleeper_wakes = cls == CL_IDLE ? 1 : WAKES;
	n = sleeper_wakes;
	ATF_REQUIRE_EQ(0, pipe(ready_pipe));
	ATF_REQUIRE_EQ(0, pipe(done_pipe));
	ATF_REQUIRE_EQ(0, pipe(go_pipe));
	pin_self(ctl_cpu);
	kids_forget();
	probe_start();
	sp = spawn(spin_pinned_ts, 0);
	s = spawn(wake_sleeper, 0);
	ATF_REQUIRE_EQ(1, read(ready_pipe[0], &c, 1));
	ATF_REQUIRE_EQ(1, read(ready_pipe[0], &c, 1));
	ATF_REQUIRE_EQ(2, write(go_pipe[1], "gg", 2));
	if (give_up_ms == 0) {
		ATF_REQUIRE_EQ(1, read(done_pipe[0], &c, 1));
		*finished = true;
	} else {
		pfd.fd = done_pipe[0];
		pfd.events = POLLIN;
		do {
			r = poll(&pfd, 1, (int)give_up_ms);
		} while (r < 0 && errno == EINTR);
		ATF_REQUIRE(r >= 0);
		*finished = r > 0;
	}
	*stallp = probe_stop();
	/* A sleeper that is gone has not finished either: tell it apart. */
	{
		struct kinfo_proc ks;

		*alive = kinfo_try(kids[s].pid, &ks) && ks.ki_stat != SZOMB;
	}
	for (i = 0; i < n; i++)
		v[i] = *finished ? shm[SLOT_OVER + i] :
		    (uint64_t)give_up_ms * MS - WAKE_REQ_MS * MS;
	/* Both die before either is reaped: a starved idle sleeper needs the CPU to exit. */
	kill(kids[s].pid, SIGKILL);
	kill(kids[sp].pid, SIGKILL);
	reap_kid(&kids[s], 0);
	reap_kid(&kids[sp], 0);
	qsort(v, n, sizeof(v[0]), cmp_u64);
	*worst = v[n - 1];
	close(ready_pipe[0]);
	close(ready_pipe[1]);
	close(done_pipe[0]);
	close(done_pipe[1]);
	close(go_pipe[0]);
	close(go_pipe[1]);
	return (v[n / 2]);
}

/*
 * The bound of the realtime median is a quarter of a slice.  An instance whose
 * woken thread waits for the spinner's slice to end overshoots by what is
 * left of that slice, spread over [0, slice) with a median of half a slice
 * (45 ms here); the median of forty such sleeps is below a quarter of a slice
 * with a probability near zero.  ULE, which preempts at the next AST, gave
 * 0.7-1.2 ms (nice-19: up to 6.9 ms), 3x below the bound (22 ms) even for the
 * slowest.  The earlier bound of a whole slice passed an instance with no
 * wake-up preemption at all.
 */
#define	RT_WAKE_BOUND_DIVISOR	4

ATF_TC(rt_wake_preempts_timeshare);
ATF_TC_HEAD(rt_wake_preempts_timeshare, tc)
{
	atf_tc_set_md_var(tc, "descr", "class: direction must-keep "
	    "(a woken thread of a better priority runs ahead of a running "
	    "timeshare thread), magnitudes may-differ.  A realtime sleeper "
	    "(rtprio 10) and a nice-0 spinner on one CPU: the median "
	    "overshoot of forty 10 ms sleeps is below a quarter of a scheduling "
	    "slice (from sched_rr_get_interval(2); the medians seen are 0.7 "
	    "to 1.2 ms against a bound of about 22 ms; a wake-up that waits "
	    "for the slice to end has a median of about half a slice), with no allowance for "
	    "a stall (a median of forty is not moved by a few).  catches: "
	    "a woken better-priority thread that waits for the spinner's "
	    "slice to end.  control: an idle-class sleeper in the same "
	    "setup, whose wake-up cannot preempt a timeshare spinner and "
	    "which the spinner starves, must overshoot by at least a slice "
	    "(it has not finished one 10 ms sleep a slice later), so the "
	    "bound can fail.  A nice-19 sleeper, which ULE rates "
	    "interactive and which preempts as the realtime one does, is "
	    "measured and printed, not asserted.");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "300");
}
ATF_TC_BODY(rt_wake_preempts_timeshare, tc)
{
	uint64_t mrt, mts, midle, wrt, wts, widle, s1, s2, s3, slice;
	bool f, alive, a1, a2;

	pins_init(2);
	slice = slice_ns();
	ATF_REQUIRE(slice > 0);
	mrt = wake_round(CL_RT, 0, &f, &a1, &wrt, &s1);
	mts = wake_round(CL_TS, 0, &f, &a2, &wts, &s2);
	/*
	 * The idle sleeper: one 10 ms sleep.  Overshoot of a slice or more
	 * is "has not finished a slice (plus the sleep) after the go".
	 */
	midle = wake_round(CL_IDLE, (unsigned)((slice + MS - 1) / MS) +
	    WAKE_REQ_MS, &f, &alive, &widle, &s3);
	printf("rt_wake_preempts_timeshare: slice %ju us; realtime sleeper "
	    "median %ju us worst %ju us (stall %ju ms); nice-19 sleeper "
	    "median %ju us worst %ju us (stall %ju ms); idle sleeper %s, "
	    "overshoot at least %ju us (stall %ju ms)\n",
	    (uintmax_t)(slice / 1000), (uintmax_t)(mrt / 1000),
	    (uintmax_t)(wrt / 1000), (uintmax_t)(s1 / MS),
	    (uintmax_t)(mts / 1000), (uintmax_t)(wts / 1000),
	    (uintmax_t)(s2 / MS), f ? "finished" : "had not finished",
	    (uintmax_t)(midle / 1000), (uintmax_t)(s3 / MS));
	ATF_CHECK_MSG(midle >= slice, "control: the idle-class sleeper "
	    "overshot by only %ju us next to a timeshare spinner, below a "
	    "slice (%ju us): the case cannot tell a preempting wake-up",
	    (uintmax_t)(midle / 1000), (uintmax_t)(slice / 1000));
	ATF_CHECK_MSG(alive, "control: the idle-class sleeper is gone (died "
	    "or a zombie): \"had not finished\" proves nothing");
	ATF_CHECK_MSG(mrt < slice / RT_WAKE_BOUND_DIVISOR, "realtime median "
	    "overshoot %ju us is not below 1/%d of a slice (%ju us)",
	    (uintmax_t)(mrt / 1000), RT_WAKE_BOUND_DIVISOR,
	    (uintmax_t)(slice / RT_WAKE_BOUND_DIVISOR / 1000));
	(void)mts;
	(void)a1;
	(void)a2;
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, class_dispatch_order);
	ATF_TP_ADD_TC(tp, rt_priority_numeric_order);
	ATF_TP_ADD_TC(tp, nice_share_order);
	ATF_TP_ADD_TC(tp, timeslice_rotation);
	ATF_TP_ADD_TC(tp, timeslice_mutation_control);
	ATF_TP_ADD_TC(tp, idle_class_starves);
	ATF_TP_ADD_TC(tp, yield_semantics);
	ATF_TP_ADD_TC(tp, interactive_before_hog);
	ATF_TP_ADD_TC(tp, posix_sched_calls);
	ATF_TP_ADD_TC(tp, rtprio_calls);
	ATF_TP_ADD_TC(tp, nice_calls);
	ATF_TP_ADD_TC(tp, interrupt_class_ahead_of_realtime);
	ATF_TP_ADD_TC(tp, rt_wake_preempts_timeshare);
	return (atf_no_error());
}
