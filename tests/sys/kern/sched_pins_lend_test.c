/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 */

/*
 * Scheduler pins, slice S0: priority lending.  A thread that waits for a
 * lock lends its priority to the holder (sched_lend_user_prio through the
 * umtx priority-inheritance protocol; sched_lend_prio for the kernel's own
 * turnstiles, which user space cannot aim at deterministically: see the
 * design note, "what is not pinned").  The case runs the classic inversion:
 *
 *   L (idle class or nice 19) holds a PTHREAD_PRIO_INHERIT mutex;
 *   M (a spinner that outranks L) runs on the same CPU;
 *   H (realtime) blocks on the mutex.
 *
 * With lending, L runs ahead of M at H's priority, releases the mutex, and H
 * gets it.  Without lending (PTHREAD_PRIO_NONE) L is starved by M and H
 * waits as long as M runs: the control.  The wait for H is a read of a pipe
 * with no deadline for the passing case; the control waits a stall-sized
 * time for an event that must NOT happen, and says how long it waited.
 */

#include "sched_pins.h"

#include <pthread.h>

#define	L_IDLE		0
#define	L_NICE19	1
#define	M_SPIN_TS	0
#define	M_SPIN_FIFO	1

static pthread_mutex_t *pm;
static int ready_pipe[2];
static int done_pipe[2];
static int go_pipe[2];
static int lcls, mcls, protocol;

#define	SLOT_LDONE	1
#define	SLOT_MRUN	2

static void
l_body(int arg)
{
	volatile uint64_t x = 0;
	uint64_t i;
	char c = 1;
	int r;

	(void)arg;
	pin_self(test_cpu);
	if (lcls == L_IDLE)
		set_class(RTP_PRIO_IDLE, 30);
	else if (setpriority(PRIO_PROCESS, 0, 19) != 0) {
		fprintf(stderr, "L: setpriority: %s\n", strerror(errno));
		_exit(71);
	}
	if ((r = pthread_mutex_lock(pm)) != 0) {
		fprintf(stderr, "L: pthread_mutex_lock: %s\n", strerror(r));
		_exit(75);
	}
	(void)write(ready_pipe[1], &c, 1);	/* the lock is held */
	if (read(go_pipe[0], &c, 1) != 1)	/* the waiter is blocked */
		_exit(72);
	/* Work that needs the CPU: a count, not a time. */
	for (i = 0; i < 30000000ULL; i++)
		x += i;
	shm[SLOT_LDONE] = 1;
	pthread_mutex_unlock(pm);
	for (;;)
		pause();
}

static void
m_body(int arg)
{
	char c = 1;

	(void)arg;
	pin_self(test_cpu);
	if (mcls == M_SPIN_FIFO)
		set_class(RTP_PRIO_FIFO, 25);
	(void)write(ready_pipe[1], &c, 1);	/* running: L has been left */
	for (;;)
		shm[SLOT_MRUN]++;
}

static void
h_body(int arg)
{
	char c = 1;

	(void)arg;
	/*
	 * Realtime first, then to the test CPU: a timeshare process pinned
	 * there would never run while the FIFO spinner holds that CPU.
	 */
	set_class(RTP_PRIO_REALTIME, 5);
	pin_self(test_cpu);
	(void)write(ready_pipe[1], &c, 1);	/* about to block on the lock */
	if (pthread_mutex_lock(pm) != 0)
		_exit(76);
	(void)write(done_pipe[1], &c, 1);	/* got the mutex */
	for (;;)
		pause();
}

/*
 * One round.  Returns 1 if H got the mutex, 0 if it did not within
 * wait_ms after being blocked (the control).  With wait_ms == 0 the wait is
 * for the event itself.
 */
static int
inversion_round(int l, int m, int proto, unsigned wait_ms, uint64_t *waited)
{
	pthread_mutexattr_t ma;
	struct timespec to;
	fd_set rs;
	struct timeval tv;
	uint64_t t0;
	char c;
	int r;

	lcls = l;
	mcls = m;
	protocol = proto;
	/*
	 * A fresh page for every round: a process-shared mutex whose holder
	 * was killed keeps its owner and queue links, and libthr (built with
	 * invariants) aborts on re-initialising it in place.  Not unmapped:
	 * a later round never reuses the address.
	 */
	pm = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANON,
	    -1, 0);
	ATF_REQUIRE(pm != MAP_FAILED);
	ATF_REQUIRE_EQ(0, pthread_mutexattr_init(&ma));
	ATF_REQUIRE_EQ(0, pthread_mutexattr_setpshared(&ma,
	    PTHREAD_PROCESS_SHARED));
	ATF_REQUIRE_EQ(0, pthread_mutexattr_setprotocol(&ma, proto));
	ATF_REQUIRE_EQ(0, pthread_mutex_init(pm, &ma));
	pthread_mutexattr_destroy(&ma);
	shm[SLOT_LDONE] = 0;
	shm[SLOT_MRUN] = 0;
	ATF_REQUIRE_EQ(0, pipe(ready_pipe));
	ATF_REQUIRE_EQ(0, pipe(go_pipe));
	ATF_REQUIRE_EQ(0, pipe(done_pipe));
	ATF_REQUIRE_EQ(0, pin_self(ctl_cpu));
	kids_forget();
	spawn(l_body, 0);
	printf("inversion_round: l=%d m=%d proto=%d: L spawned\n", l, m, proto);
	ATF_REQUIRE_EQ(1, read(ready_pipe[0], &c, 1));	/* L holds the lock */
	spawn(m_body, 0);
	printf("inversion_round: M spawned\n");
	ATF_REQUIRE_EQ(1, read(ready_pipe[0], &c, 1));	/* M runs, L waits */
	spawn(h_body, 0);
	printf("inversion_round: H spawned\n");
	ATF_REQUIRE_EQ(1, read(ready_pipe[0], &c, 1));	/* H is about to wait */
	/*
	 * H runs at a realtime priority from its start and keeps the CPU until
	 * it blocks; L, idle or nice 19, cannot run before that.  So when L is
	 * told to start its work, H is blocked on the mutex.
	 */
	ATF_REQUIRE_EQ(1, write(go_pipe[1], "g", 1));
	t0 = now_ns();
	if (wait_ms == 0) {
		ATF_REQUIRE_EQ(1, read(done_pipe[0], &c, 1));
		r = 1;
	} else {
		FD_ZERO(&rs);
		FD_SET(done_pipe[0], &rs);
		tv.tv_sec = wait_ms / 1000;
		tv.tv_usec = (wait_ms % 1000) * 1000;
		do {
			r = select(done_pipe[0] + 1, &rs, NULL, NULL, &tv);
		} while (r < 0 && errno == EINTR);
		r = r > 0;
	}
	*waited = now_ns() - t0;
	printf("inversion_round: wait over (r=%d), reaping\n", r);
	(void)to;
	reap_all();
	printf("inversion_round: reaped\n");
	close(ready_pipe[0]);
	close(ready_pipe[1]);
	close(done_pipe[0]);
	close(go_pipe[0]);
	close(go_pipe[1]);
	close(done_pipe[1]);
	return (r);
}

ATF_TC(priority_inheritance_umtx);
ATF_TC_HEAD(priority_inheritance_umtx, tc)
{
	atf_tc_set_md_var(tc, "descr", "class: must-keep.  A realtime "
	    "thread blocked on a PTHREAD_PRIO_INHERIT mutex lends its "
	    "priority to the holder, which then runs ahead of a spinner "
	    "that outranks it (holder idle class or nice 19, spinner "
	    "timeshare or FIFO prio 25 on the same CPU): the holder "
	    "finishes its work and the waiter gets the mutex.  catches: "
	    "lost or ignored lending in sched_lend_user_prio, a lent "
	    "priority that is not honoured at dispatch, a holder that is "
	    "not requeued when it is lent a better priority.  control: "
	    "the same threads with PTHREAD_PRIO_NONE: the holder is "
	    "starved and the waiter does not get the mutex for as long as "
	    "the spinner runs; the case waits a stall-sized time for the "
	    "event that must not happen and prints it.");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "600");
}
ATF_TC_BODY(priority_inheritance_umtx, tc)
{
	static const struct { int l, m; const char *name; } cfg[] = {
		{ L_IDLE, M_SPIN_TS, "idle holder vs timeshare spinner" },
		{ L_NICE19, M_SPIN_FIFO, "nice-19 holder vs FIFO spinner" },
	};
	uint64_t waited, stall;
	int i, r;

	pins_init(3);
	for (i = 0; i < 2; i++) {
		/*
		 * The control first: how long the waiter is really kept out
		 * is measured with a probe, and the wait is two seconds plus
		 * twice the longest stall of the previous round (none yet:
		 * the first control uses 2 s, and the case fails only if H
		 * gets the mutex, which an idle or starved holder cannot do).
		 */
		probe_start();
		r = inversion_round(cfg[i].l, cfg[i].m, PTHREAD_PRIO_NONE, 2000,
		    &waited);
		stall = probe_stop();
		printf("priority_inheritance_umtx: [%s] control (no "
		    "inheritance): waiter got the mutex = %d after %ju ms "
		    "(stall %ju ms)\n", cfg[i].name, r,
		    (uintmax_t)(waited / MS), (uintmax_t)(stall / MS));
		ATF_CHECK_MSG(r == 0, "[%s] control: the waiter got the "
		    "mutex without priority inheritance: the inversion is "
		    "not set up, so the case cannot fail", cfg[i].name);

		r = inversion_round(cfg[i].l, cfg[i].m, PTHREAD_PRIO_INHERIT,
		    0, &waited);
		printf("priority_inheritance_umtx: [%s] inheritance: waiter "
		    "got the mutex after %ju ms\n", cfg[i].name,
		    (uintmax_t)(waited / MS));
		ATF_CHECK_MSG(r == 1, "[%s] the waiter did not get the mutex",
		    cfg[i].name);
	}
}

/*
 * Lending shows in the priority the kernel reports: while H waits, L's
 * user priority (kinfo pri_user, td_user_pri = min(lent, base)) is H's.
 */

static void
l_wait_body(int arg)
{
	char c = 1;

	(void)arg;
	pin_self(test_cpu);
	set_class(RTP_PRIO_IDLE, 30);
	if (pthread_mutex_lock(pm) != 0)
		_exit(75);
	(void)write(ready_pipe[1], &c, 1);	/* the lock is held */
	if (read(go_pipe[0], &c, 1) != 1)	/* sleep holding it */
		_exit(72);
	pthread_mutex_unlock(pm);
	for (;;)
		pause();
}

ATF_TC(lent_priority_visible);
ATF_TC_HEAD(lent_priority_visible, tc)
{
	atf_tc_set_md_var(tc, "descr", "class: must-keep.  While a "
	    "realtime waiter (rtprio 5) is blocked on a PRIO_INHERIT "
	    "mutex, the holder's user priority (kinfo pri_user, the "
	    "thread's td_user_pri) is the waiter's, PRI_MIN_REALTIME + 5, "
	    "whatever its own class; after the unlock it is the holder's "
	    "own again.  catches: an instance that lends but does not "
	    "publish or later restore the lent priority, or lends the wrong "
	    "number.  control: the same holder before the waiter arrives, "
	    "and after the release, has its own priority (idle class, "
	    "PRI_MIN_IDLE + 30), which differs from the lent one.  The "
	    "waiter's arrival cannot be observed as an event; the case "
	    "samples the holder's priority every 5 ms until it changes, "
	    "up to 60 s, and the sampling bound is only the failure path.");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "300");
}
ATF_TC_BODY(lent_priority_visible, tc)
{
	pthread_mutexattr_t ma;
	struct kinfo_proc kl0, kl1, kl2;
	char c;
	int l, n;

	pins_init(3);
	pm = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANON,
	    -1, 0);
	ATF_REQUIRE(pm != MAP_FAILED);
	ATF_REQUIRE_EQ(0, pthread_mutexattr_init(&ma));
	ATF_REQUIRE_EQ(0, pthread_mutexattr_setpshared(&ma,
	    PTHREAD_PROCESS_SHARED));
	ATF_REQUIRE_EQ(0, pthread_mutexattr_setprotocol(&ma,
	    PTHREAD_PRIO_INHERIT));
	ATF_REQUIRE_EQ(0, pthread_mutex_init(pm, &ma));
	ATF_REQUIRE_EQ(0, pipe(ready_pipe));
	ATF_REQUIRE_EQ(0, pipe(done_pipe));
	ATF_REQUIRE_EQ(0, pipe(go_pipe));
	ATF_REQUIRE_EQ(0, pin_self(ctl_cpu));
	kids_forget();
	l = spawn(l_wait_body, 0);
	ATF_REQUIRE_EQ(1, read(ready_pipe[0], &c, 1));
	kinfo_of(kids[l].pid, &kl0);
	spawn(h_body, 0);
	ATF_REQUIRE_EQ(1, read(ready_pipe[0], &c, 1));	/* H about to wait */
	for (n = 0; n < 12000; n++) {
		kinfo_of(kids[l].pid, &kl1);
		if (kl1.ki_pri.pri_user != kl0.ki_pri.pri_user)
			break;
		nsleep_ms(5);
	}
	printf("lent_priority_visible: holder before: user %d level %d "
	    "class %d; waiting: user %d level %d (after %d samples)\n",
	    kl0.ki_pri.pri_user, kl0.ki_pri.pri_level, kl0.ki_pri.pri_class,
	    kl1.ki_pri.pri_user, kl1.ki_pri.pri_level, n);
	ATF_CHECK_EQ(PRI_IDLE, kl0.ki_pri.pri_class);
	ATF_CHECK_EQ(PRI_MIN_IDLE + 30, kl0.ki_pri.pri_user);
	ATF_CHECK_EQ(PRI_MIN_REALTIME + 5, kl1.ki_pri.pri_user);
	ATF_CHECK_EQ(PRI_IDLE, kl1.ki_pri.pri_class);
	ATF_REQUIRE_EQ(1, write(go_pipe[1], "g", 1));
	ATF_REQUIRE_EQ(1, read(done_pipe[0], &c, 1));	/* H has the mutex */
	kinfo_of(kids[l].pid, &kl2);
	printf("lent_priority_visible: holder after the unlock: user %d\n",
	    kl2.ki_pri.pri_user);
	ATF_CHECK_EQ(PRI_MIN_IDLE + 30, kl2.ki_pri.pri_user);
	reap_all();
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, priority_inheritance_umtx);
	ATF_TP_ADD_TC(tp, lent_priority_visible);
	return (atf_no_error());
}
