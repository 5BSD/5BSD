/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * Pins of the coalition core in base (kernel-identity-and-coalitions.md
 * section 5, slice C1; sys/coalition.h).  Each case names the section
 * whose rule it pins.  The two park cases need a test kernel
 * (COALITION_TEST_HOOKS) and skip elsewhere with DEFERRED_TEST_KERNEL_TIER.
 *
 * Waits end on events: process exit (waitpid, procdesc kevents), pipe EOF
 * (a close-on-exec write end closes at exec), the test hooks' blocking
 * waits, or a coalition's own replies.  No sleep orders anything.
 */

#include <sys/param.h>
#include <sys/event.h>
#include <sys/ioctl.h>
#include <sys/procdesc.h>
#include <sys/resource.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <sys/user.h>
#include <sys/wait.h>

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <atf-c.h>

#include "mac_capability_ioctl.h"
#include "mac_capability_test_helpers.h"
#include "mac_capability_coalition_proto.h"

/* Retired operation numbers (mac_capability_coalition_proto.h). */
#define	OP_RETIRED_SET_WATCHDOG		7
#define	OP_RETIRED_HEARTBEAT		8
#define	OP_RETIRED_JOIN_REHOME		14
#define	OP_RETIRED_WATCHDOG_STAT	1000

static int
co_call(int fd, const void *req, size_t reqlen, const int *fds, int nfds,
    void *reply, size_t replylen)
{
	struct mac_capability_call_args ca;

	memset(&ca, 0, sizeof(ca));
	ca.req = req;
	ca.req_len = reqlen;
	ca.req_fds = fds;
	ca.req_nfds = nfds;
	ca.reply = reply;
	ca.reply_len = replylen;
	return (ioctl(fd, MAC_CAPABILITY_CALL, &ca));
}

/* The status of a header-only operation, or -1 with errno. */
static int
co_op(int fd, uint32_t op, int passed)
{
	struct coalition_req_hdr hdr = { .op = op };
	struct coalition_reply rpl;

	if (co_call(fd, &hdr, sizeof(hdr), passed >= 0 ? &passed : NULL,
	    passed >= 0 ? 1 : 0, &rpl, sizeof(rpl)) != 0)
		return (-1);
	return (rpl.status);
}

static int
co_new(void)
{
	int fd;

	fd = mac_capability_connect("coalition");
	ATF_REQUIRE_MSG(fd >= 0, "coalition connect: %s", strerror(errno));
	return (fd);
}

static void
co_stat(int fd, struct coalition_stat_reply *sr)
{
	struct coalition_req_hdr hdr = { .op = COALITION_OP_STAT };

	memset(sr, 0, sizeof(*sr));
	ATF_REQUIRE_EQ(0, co_call(fd, &hdr, sizeof(hdr), NULL, 0, sr,
	    sizeof(*sr)));
	ATF_REQUIRE_EQ(0, sr->status);
}

static void
co_rusage(int fd, struct coalition_rusage_reply *rr)
{
	struct coalition_req_hdr hdr = { .op = COALITION_OP_RUSAGE };

	memset(rr, 0, sizeof(*rr));
	ATF_REQUIRE_EQ(0, co_call(fd, &hdr, sizeof(hdr), NULL, 0, rr,
	    sizeof(*rr)));
	ATF_REQUIRE_EQ(0, rr->status);
}

static int
co_set_signal(int fd, int sig)
{
	struct coalition_set_signal_req req = {
	    .op = COALITION_OP_SET_SIGNAL, .signal = sig };
	struct coalition_reply rpl;

	ATF_REQUIRE_EQ(0, co_call(fd, &req, sizeof(req), NULL, 0, &rpl,
	    sizeof(rpl)));
	return (rpl.status);
}

static int
co_graceful(int fd, int sig, uint32_t timeout_ms)
{
	struct coalition_graceful_req req = {
	    .op = COALITION_OP_GRACEFUL, .signal = sig,
	    .timeout_ms = timeout_ms };
	struct coalition_reply rpl;

	if (co_call(fd, &req, sizeof(req), NULL, 0, &rpl, sizeof(rpl)) != 0)
		return (-1);
	return (rpl.status);
}

static int
kinfo_of(pid_t pid, struct kinfo_proc *kp)
{
	int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_PID, pid };
	size_t len = sizeof(*kp);

	if (sysctl(mib, 4, kp, &len, NULL, 0) != 0)
		return (-1);
	return (len == sizeof(*kp) ? 0 : (errno = ESRCH, -1));
}

static int
wait_status(pid_t pid)
{
	pid_t r;
	int st;

	while ((r = waitpid(pid, &st, 0)) == -1 && errno == EINTR)
		;
	ATF_REQUIRE_MSG(r == pid, "waitpid(%d): %s", (int)pid,
	    strerror(errno));
	return (st);
}

static void
require_killed_by(pid_t pid, int sig, const char *what)
{
	int st;

	st = wait_status(pid);
	ATF_CHECK_MSG(WIFSIGNALED(st) && WTERMSIG(st) == sig,
	    "%s: status %#x, want signal %d", what, st, sig);
}

/*
 * The last close of a coalition walks its members inside close(2), so when
 * the close returns each member is dead, exiting, or has SIGKILL pending.
 * Checked before waiting, so a close that signalled nobody fails here, not
 * by the ATF timeout.
 */
static void
require_close_signalled(pid_t pid, const char *what)
{
	struct kinfo_proc kp;

	ATF_REQUIRE_EQ(0, kinfo_of(pid, &kp));
	ATF_REQUIRE_MSG(kp.ki_stat == SZOMB || (kp.ki_flag & P_WEXIT) != 0 ||
	    (kp.ki_flag2 & P2_WEXIT) != 0 ||
	    sigismember(&kp.ki_siglist, SIGKILL),
	    "%s: the coalition's close did not signal it", what);
}

/*
 * JOIN and ENLIST take only a process that has not exec'd (5.4), and the
 * test program has: the rest of the body runs in a fork child that returns
 * to ATF and writes the result; this process passes its status through.
 */
static void
continue_in_unexeced_child(void)
{
	pid_t pid;
	int st;

	pid = fork();
	ATF_REQUIRE_MSG(pid >= 0, "fork: %s", strerror(errno));
	if (pid == 0)
		return;
	st = wait_status(pid);
	if (WIFEXITED(st))
		_exit(WEXITSTATUS(st));
	atf_tc_fail("the case's pre-exec child died by signal %d",
	    WTERMSIG(st));
}

/*
 * In a fork child: close every descriptor above stderr except fd.  A member
 * must not keep the copies it inherited of the test's coalition and process
 * descriptors: a coalition ends at its last close, and the parent's close is
 * the last one only if no child holds a copy.
 */
static void
keep_only_fd(int fd)
{

	if (fd > 3)
		(void)close_range(3, fd - 1, 0);
	(void)close_range(fd + 1, ~0U, 0);
}

/*
 * A pdfork child that ignores the signals in ign (a mask of SIGHUP, SIGTERM
 * and SIGUSR1 bits as 1 << sig), keeps none of the parent's descriptors,
 * reports on ready[1] that it is set up, and then pauses until it is killed.
 */
static pid_t
member_spawn(int *pd, unsigned ign)
{
	int ready[2];
	pid_t pid;
	char b;

	ATF_REQUIRE_EQ(0, pipe(ready));
	pid = pdfork(pd, 0);
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		keep_only_fd(ready[1]);
		for (int s = 1; s < 32; s++)
			if ((ign & (1u << s)) != 0)
				signal(s, SIG_IGN);
		(void)write(ready[1], "r", 1);
		for (;;)
			pause();
	}
	close(ready[1]);
	ATF_REQUIRE_EQ(1, read(ready[0], &b, 1));
	close(ready[0]);
	return (pid);
}

static void
enlist_ok(int cfd, int pd)
{

	ATF_REQUIRE_EQ_MSG(0, co_op(cfd, COALITION_OP_ENLIST, pd),
	    "enlist: %s", strerror(errno));
}

static bool
have_test_hooks(void)
{
	size_t len = 0;

	return (sysctlbyname("debug.coalition.test_park_wait", NULL, &len,
	    NULL, 0) == 0 || errno == ENOMEM);
}

static void
park_ctl(const char *name, int v)
{

	ATF_REQUIRE_MSG(sysctlbyname(name, NULL, NULL, &v, sizeof(v)) == 0,
	    "%s=%d: %s", name, v, strerror(errno));
}

/* ---------------------------------------------------------------- 5.2 */

ATF_TC_WITHOUT_HEAD(fork_while_terminating_eagain);
ATF_TC_BODY(fork_while_terminating_eagain, tc)
{
	int cfd, pd, st;
	pid_t m;

	cfd = co_new();
	/* SIGUSR1, which the member ignores, so it outlives the walk. */
	ATF_REQUIRE_EQ(0, co_set_signal(cfd, SIGUSR1));
	m = pdfork(&pd, 0);
	ATF_REQUIRE(m >= 0);
	if (m == 0) {
		pid_t c;

		signal(SIGUSR1, SIG_IGN);
		if (co_op(cfd, COALITION_OP_JOIN, -1) != 0 ||
		    co_op(cfd, COALITION_OP_TERMINATE, -1) != 0)
			_exit(100);
		c = fork();
		if (c == 0)
			_exit(101);
		_exit(c == -1 ? errno : 102);
	}
	st = wait_status(m);
	ATF_REQUIRE_MSG(WIFEXITED(st), "member status %#x", st);
	ATF_CHECK_EQ_MSG(EAGAIN, WEXITSTATUS(st),
	    "fork in a terminating coalition answered %d", WEXITSTATUS(st));
	close(pd);
	close(cfd);
}

/*
 * A fork admitted while the coalition was ACTIVE is held between admission
 * and link (park 1) while the coalition is terminated; the link must kill
 * the child before it runs any user code.
 */
ATF_TC_WITHOUT_HEAD(terminate_during_fork_link);
ATF_TC_BODY(terminate_during_fork_link, tc)
{
	int cfd, pd, go[2], ran[2], st;
	pid_t m;
	char b;

	if (!have_test_hooks())
		atf_tc_skip("DEFERRED_TEST_KERNEL_TIER: needs "
		    "COALITION_TEST_HOOKS");
	cfd = co_new();
	ATF_REQUIRE_EQ(0, co_set_signal(cfd, SIGUSR1));
	ATF_REQUIRE_EQ(0, pipe(go));
	ATF_REQUIRE_EQ(0, pipe(ran));
	m = pdfork(&pd, 0);
	ATF_REQUIRE(m >= 0);
	if (m == 0) {
		pid_t c;

		signal(SIGUSR1, SIG_IGN);
		close(go[1]);
		close(ran[0]);
		if (co_op(cfd, COALITION_OP_JOIN, -1) != 0)
			_exit(100);
		if (read(go[0], &b, 1) != 1)
			_exit(101);
		c = fork();
		if (c == 0) {
			/* User code in the child: must never run. */
			(void)write(ran[1], "x", 1);
			_exit(0);
		}
		if (c == -1)
			_exit(102);
		st = wait_status(c);
		_exit(WIFSIGNALED(st) ? WTERMSIG(st) + 64 : 103);
	}
	close(go[0]);
	close(ran[1]);
	park_ctl("debug.coalition.test_park_link", m);
	ATF_REQUIRE_EQ(1, write(go[1], "g", 1));
	park_ctl("debug.coalition.test_park_wait", 1);
	ATF_REQUIRE_EQ(0, co_op(cfd, COALITION_OP_TERMINATE, -1));
	park_ctl("debug.coalition.test_park_release", 1);
	st = wait_status(m);
	ATF_REQUIRE_MSG(WIFEXITED(st), "member status %#x", st);
	ATF_CHECK_EQ_MSG(SIGKILL + 64, WEXITSTATUS(st),
	    "late-linked child: member reported %d", WEXITSTATUS(st));
	ATF_CHECK_EQ_MSG(0, read(ran[0], &b, 1),
	    "the late-linked child ran user code");
	close(pd);
	close(cfd);
}

/* A zombie keeps its coalition until it is reaped (5.2, SR2 addendum). */
ATF_TC_WITHOUT_HEAD(zombie_keeps_coalition_until_reap);
ATF_TC_BODY(zombie_keeps_coalition_until_reap, tc)
{
	struct coalition_stat_reply sr;
	struct coalition_rusage_reply rr;
	struct kinfo_proc kp;
	struct kevent ev;
	int cfd, pd, kq, go[2];
	pid_t m;
	char b;

	cfd = co_new();
	co_stat(cfd, &sr);
	ATF_REQUIRE_EQ(0, pipe(go));
	m = pdfork(&pd, 0);
	ATF_REQUIRE(m >= 0);
	if (m == 0) {
		close(go[1]);
		(void)read(go[0], &b, 1);
		_exit(7);
	}
	close(go[0]);
	enlist_ok(cfd, pd);
	kq = kqueue();
	ATF_REQUIRE(kq >= 0);
	EV_SET(&ev, pd, EVFILT_PROCDESC, EV_ADD, NOTE_EXIT, 0, NULL);
	ATF_REQUIRE_EQ(0, kevent(kq, &ev, 1, NULL, 0, NULL));
	close(go[1]);
	ATF_REQUIRE_EQ(1, kevent(kq, NULL, 0, &ev, 1, NULL));
	/* Exited, not reaped: still a member. */
	ATF_REQUIRE_EQ(0, kinfo_of(m, &kp));
	ATF_CHECK_EQ(SZOMB, kp.ki_stat);
	ATF_CHECK_EQ_MSG(sr.id, kp.ki_coalition,
	    "zombie's ki_coalition %ju, coalition %ju",
	    (uintmax_t)kp.ki_coalition, (uintmax_t)sr.id);
	co_stat(cfd, &sr);
	ATF_CHECK_EQ(1u, sr.process_count);
	co_rusage(cfd, &rr);
	ATF_CHECK_EQ(1u, rr.zombies);
	ATF_CHECK_EQ(0u, rr.nprocs);
	ATF_CHECK_EQ(1u, rr.tasks_exited);
	/*
	 * waitpid(2) collects the status, but the process descriptor still
	 * holds the zombie (PZOMBIEREF_PROCDESC): not reaped, still a member.
	 */
	ATF_CHECK(WIFEXITED(wait_status(m)));
	co_stat(cfd, &sr);
	ATF_CHECK_EQ(1u, sr.process_count);
	/* The descriptor's last close reaps it: the membership ends. */
	close(pd);
	co_stat(cfd, &sr);
	ATF_CHECK_EQ(0u, sr.process_count);
	co_rusage(cfd, &rr);
	ATF_CHECK_EQ(0u, rr.zombies);
	close(kq);
	close(cfd);
}

/* Burn at least min_usec of CPU time, measured on our own clock. */
static void
burn_cpu(uint64_t min_usec)
{
	struct rusage ru;
	volatile uint64_t x = 0;

	for (;;) {
		for (int i = 0; i < 100000; i++)
			x += i;
		ATF_REQUIRE_EQ(0, getrusage(RUSAGE_SELF, &ru));
		if ((uint64_t)ru.ru_utime.tv_sec * 1000000 +
		    ru.ru_utime.tv_usec + (uint64_t)ru.ru_stime.tv_sec *
		    1000000 + ru.ru_stime.tv_usec >= min_usec)
			return;
	}
}

static uint64_t
self_cpu_usec(void)
{
	struct rusage ru;

	ATF_REQUIRE_EQ(0, getrusage(RUSAGE_SELF, &ru));
	return ((uint64_t)ru.ru_utime.tv_sec * 1000000 + ru.ru_utime.tv_usec +
	    (uint64_t)ru.ru_stime.tv_sec * 1000000 + ru.ru_stime.tv_usec);
}

/* CPU use of a member that exited and was reaped stays counted (5.2). */
ATF_TC_WITHOUT_HEAD(rusage_includes_exited);
ATF_TC_BODY(rusage_includes_exited, tc)
{
	struct coalition_rusage_reply rr;
	int cfd, pd, go[2];
	pid_t m;
	char b;

	cfd = co_new();
	ATF_REQUIRE_EQ(0, pipe(go));
	m = pdfork(&pd, 0);
	ATF_REQUIRE(m >= 0);
	if (m == 0) {
		close(go[1]);
		(void)read(go[0], &b, 1);
		burn_cpu(100000);
		_exit(0);
	}
	close(go[0]);
	enlist_ok(cfd, pd);
	close(go[1]);
	ATF_CHECK(WIFEXITED(wait_status(m)));
	/* The process descriptor holds the zombie; its last close reaps it. */
	close(pd);
	co_rusage(cfd, &rr);
	ATF_CHECK_EQ(0u, rr.nprocs);
	ATF_CHECK_EQ(0u, rr.zombies);
	ATF_CHECK_EQ(1u, rr.tasks_started);
	ATF_CHECK_EQ(1u, rr.tasks_exited);
	ATF_CHECK_MSG(rr.user_usec + rr.sys_usec >= 50000,
	    "reaped member's CPU time lost: %ju us",
	    (uintmax_t)(rr.user_usec + rr.sys_usec));
	close(cfd);
}

/*
 * A member that forks and reaps a member child: the child's time is
 * counted once, at its own reap, not again inside its parent's (5.2).
 * Counting it twice would give about twice the child's time, so the bound
 * is the reported sum plus half of the child's share.  The slack is
 * derived, not guessed: each process's getrusage(2) user+system is its
 * runtime split by its own tick ratio under calcru1()'s monotonic clamp,
 * while the coalition splits the summed runtime by the summed ticks.  Per
 * process the two differ by less than one statclock period from the
 * split's tick granularity and by less than one more from the clamp's
 * carry, so for the two processes here the difference is under four
 * periods of kern.clockrate's stathz.
 */
static uint64_t
stat_slack_usec(void)
{
	struct clockinfo ci;
	size_t len = sizeof(ci);

	ATF_REQUIRE_EQ(0, sysctlbyname("kern.clockrate", &ci, &len, NULL, 0));
	ATF_REQUIRE(ci.stathz > 0);
	/* Two processes, two periods each (see above). */
	return (2 * 2 * (uint64_t)1000000 / (uint64_t)ci.stathz);
}

ATF_TC_WITHOUT_HEAD(rusage_exited_counted_once);
ATF_TC_BODY(rusage_exited_counted_once, tc)
{
	struct coalition_rusage_reply rr;
	uint64_t times[2], total, slack;
	int cfd, pd, go[2], rep[2];
	pid_t m;
	char b;

	cfd = co_new();
	ATF_REQUIRE_EQ(0, pipe(go));
	ATF_REQUIRE_EQ(0, pipe(rep));
	m = pdfork(&pd, 0);
	ATF_REQUIRE(m >= 0);
	if (m == 0) {
		uint64_t t[2];
		int p[2];
		pid_t c;

		close(go[1]);
		close(rep[0]);
		(void)read(go[0], &b, 1);
		if (pipe(p) != 0)
			_exit(100);
		c = fork();
		if (c == 0) {
			burn_cpu(200000);
			t[0] = self_cpu_usec();
			(void)write(p[1], &t[0], sizeof(t[0]));
			_exit(0);
		}
		close(p[1]);
		if (read(p[0], &t[0], sizeof(t[0])) != sizeof(t[0]))
			_exit(101);
		(void)wait_status(c);
		t[1] = self_cpu_usec();
		(void)write(rep[1], t, sizeof(t));
		_exit(0);
	}
	close(go[0]);
	close(rep[1]);
	enlist_ok(cfd, pd);
	close(go[1]);
	ATF_REQUIRE_EQ((ssize_t)sizeof(times), read(rep[0], times,
	    sizeof(times)));
	ATF_CHECK(WIFEXITED(wait_status(m)));
	co_rusage(cfd, &rr);
	ATF_CHECK_EQ(2u, rr.tasks_exited);
	total = rr.user_usec + rr.sys_usec;
	slack = stat_slack_usec();
	ATF_CHECK_MSG(total + slack >= times[0],
	    "child's time missing: total %ju us, child %ju us",
	    (uintmax_t)total, (uintmax_t)times[0]);
	ATF_CHECK_MSG(total <= times[0] + times[0] / 2 + times[1] + slack,
	    "child's time counted twice: total %ju us, child %ju, member %ju",
	    (uintmax_t)total, (uintmax_t)times[0], (uintmax_t)times[1]);
	close(rep[0]);
	close(pd);
	close(cfd);
}

/* ---------------------------------------------------------------- 5.3 */

/* GRACEFUL's escalation reaches a member that ignored its signal. */
ATF_TC(graceful_escalation_kills_sigterm_survivor);
ATF_TC_HEAD(graceful_escalation_kills_sigterm_survivor, tc)
{
	atf_tc_set_md_var(tc, "timeout", "60");
}
ATF_TC_BODY(graceful_escalation_kills_sigterm_survivor, tc)
{
	struct kinfo_proc kp;
	int cfd, pd;
	pid_t m;

	cfd = co_new();
	m = member_spawn(&pd, 1u << SIGTERM);
	enlist_ok(cfd, pd);
	/* The grace is the caller's own deadline, part of the request. */
	ATF_CHECK_EQ(0, co_graceful(cfd, SIGTERM, 100));
	/*
	 * The escalation walk signalled synchronously before GRACEFUL
	 * returned: the survivor is exiting or has SIGKILL pending.  Checked
	 * before waiting, so a walk that skipped it fails here, not by the
	 * ATF timeout.
	 */
	ATF_REQUIRE_EQ(0, kinfo_of(m, &kp));
	ATF_REQUIRE_MSG(kp.ki_stat == SZOMB || (kp.ki_flag & P_WEXIT) != 0 ||
	    sigismember(&kp.ki_siglist, SIGKILL),
	    "the escalation walk did not reach the SIGTERM survivor");
	require_killed_by(m, SIGKILL, "SIGTERM survivor");
	close(pd);
	close(cfd);
}

/* GRACEFUL ends the coalition even when every member left in the grace. */
ATF_TC_WITHOUT_HEAD(graceful_ends_coalition);
ATF_TC_BODY(graceful_ends_coalition, tc)
{
	struct coalition_stat_reply sr;
	int cfd, pd;
	pid_t m;

	continue_in_unexeced_child();
	cfd = co_new();
	m = member_spawn(&pd, 0);
	enlist_ok(cfd, pd);
	ATF_CHECK_EQ(0, co_graceful(cfd, SIGTERM, 60000));
	require_killed_by(m, SIGTERM, "graceful member");
	co_stat(cfd, &sr);
	ATF_CHECK_MSG((sr.flags & COF_TERMINATING) != 0,
	    "coalition still open after GRACEFUL (flags %#x)", sr.flags);
	ATF_CHECK_EQ_MSG(ESHUTDOWN, co_op(cfd, COALITION_OP_JOIN, -1),
	    "JOIN after GRACEFUL");
	close(pd);
	/* Not a member: closing it here is safe. */
	close(cfd);
}

struct graceful_arg {
	int	fd;
	int	status;
};

static void *
graceful_thread(void *arg)
{
	struct graceful_arg *ga = arg;

	ga->status = co_graceful(ga->fd, SIGTERM, 60000);
	return (NULL);
}

/*
 * A graceful SIGTERM walk is held (park 2) before it signals member A while
 * TERMINATE starts a SIGKILL walk: the newer walk reaches every member, the
 * older one returns, and both members die by SIGKILL (5.3, rev 1.2 B2).
 */
ATF_TC(overlapping_walks_terminate);
ATF_TC_HEAD(overlapping_walks_terminate, tc)
{
	atf_tc_set_md_var(tc, "timeout", "120");
}
ATF_TC_BODY(overlapping_walks_terminate, tc)
{
	struct graceful_arg ga;
	pthread_t t;
	int cfd, pda, pdb;
	pid_t a, b;

	if (!have_test_hooks())
		atf_tc_skip("DEFERRED_TEST_KERNEL_TIER: needs "
		    "COALITION_TEST_HOOKS");
	cfd = co_new();
	a = member_spawn(&pda, 1u << SIGTERM);
	b = member_spawn(&pdb, 1u << SIGTERM);
	enlist_ok(cfd, pda);
	enlist_ok(cfd, pdb);
	park_ctl("debug.coalition.test_park_walk", a);
	ga.fd = cfd;
	ga.status = -2;
	ATF_REQUIRE_EQ(0, pthread_create(&t, NULL, graceful_thread, &ga));
	park_ctl("debug.coalition.test_park_wait", 2);
	ATF_REQUIRE_EQ(0, co_op(cfd, COALITION_OP_TERMINATE, -1));
	require_killed_by(b, SIGKILL, "member B");
	require_killed_by(a, SIGKILL, "member A");
	park_ctl("debug.coalition.test_park_release", 2);
	ATF_REQUIRE_EQ(0, pthread_join(t, NULL));
	ATF_CHECK_MSG(ga.status == 0 || ga.status == ESHUTDOWN,
	    "graceful answered %d", ga.status);
	close(pda);
	close(pdb);
	close(cfd);
}

/* The last close terminates the processes; no release mode (SQ2). */
ATF_TC_WITHOUT_HEAD(close_always_kills);
ATF_TC_BODY(close_always_kills, tc)
{
	int cfd, pd;
	pid_t m;

	cfd = co_new();
	m = member_spawn(&pd, (1u << SIGHUP) | (1u << SIGTERM));
	enlist_ok(cfd, pd);
	close(cfd);
	require_close_signalled(m, "member at close");
	require_killed_by(m, SIGKILL, "member at close");
	close(pd);
}

/*
 * A member that closes its own coalition is signalled like the others; the
 * close completes and the signal arrives as it returns (SQ2, A5).
 */
ATF_TC_WITHOUT_HEAD(closer_member_killed_after_return);
ATF_TC_BODY(closer_member_killed_after_return, tc)
{
	int cfd, pd, after[2], go[2];
	pid_t m;
	char b;

	cfd = co_new();
	ATF_REQUIRE_EQ(0, pipe(after));
	ATF_REQUIRE_EQ(0, pipe(go));
	m = pdfork(&pd, 0);
	ATF_REQUIRE(m >= 0);
	if (m == 0) {
		close(after[0]);
		close(go[1]);
		if (co_op(cfd, COALITION_OP_JOIN, -1) != 0)
			_exit(100);
		/* EOF: the parent closed its descriptor; ours is the last. */
		if (read(go[0], &b, 1) != 0)
			_exit(101);
		close(cfd);
		(void)write(after[1], "s", 1);	/* must not run */
		_exit(0);
	}
	close(after[1]);
	close(go[0]);
	close(cfd);
	close(go[1]);
	require_killed_by(m, SIGKILL, "closing member");
	ATF_CHECK_EQ_MSG(0, read(after[0], &b, 1),
	    "the closing member ran after its close returned");
	close(after[0]);
	close(pd);
}

/*
 * Departure from Unix, recorded (5.3): a job that ignores SIGHUP in its own
 * session still dies when its login coalition is closed.
 */
ATF_TC_WITHOUT_HEAD(nohup_job_dies_at_session_close);
ATF_TC_BODY(nohup_job_dies_at_session_close, tc)
{
	int cfd, pd, ready[2];
	pid_t m;
	char b;

	cfd = co_new();
	ATF_REQUIRE_EQ(0, pipe(ready));
	m = pdfork(&pd, 0);
	ATF_REQUIRE(m >= 0);
	if (m == 0) {
		keep_only_fd(ready[1]);
		signal(SIGHUP, SIG_IGN);
		(void)setsid();
		(void)write(ready[1], "r", 1);
		for (;;)
			pause();
	}
	close(ready[1]);
	ATF_REQUIRE_EQ(1, read(ready[0], &b, 1));
	enlist_ok(cfd, pd);
	close(cfd);
	require_close_signalled(m, "nohup job");
	require_killed_by(m, SIGKILL, "nohup job");
	close(ready[0]);
	close(pd);
}

/* A process leader's exit terminates the coalition (D-C1-2). */
ATF_TC_WITHOUT_HEAD(leader_exit_terminates);
ATF_TC_BODY(leader_exit_terminates, tc)
{
	int cfd, pdl, pdm;
	pid_t l, m;

	cfd = co_new();
	l = member_spawn(&pdl, 0);
	m = member_spawn(&pdm, (1u << SIGHUP) | (1u << SIGTERM));
	enlist_ok(cfd, pdl);
	enlist_ok(cfd, pdm);
	ATF_REQUIRE_EQ(0, co_op(cfd, COALITION_OP_SET_LEADER, pdl));
	ATF_REQUIRE_EQ(0, pdkill(pdl, SIGUSR2));
	require_killed_by(l, SIGUSR2, "leader");
	require_killed_by(m, SIGKILL, "member after the leader's exit");
	close(pdl);
	close(pdm);
	close(cfd);
}

/* ---------------------------------------------------------------- 5.4 */

ATF_TC_WITHOUT_HEAD(enlist_member_ebusy);
ATF_TC_BODY(enlist_member_ebusy, tc)
{
	int a, b, pd;
	pid_t m;

	a = co_new();
	b = co_new();
	m = member_spawn(&pd, 0);
	enlist_ok(a, pd);
	ATF_CHECK_EQ(EBUSY, co_op(a, COALITION_OP_ENLIST, pd));
	ATF_CHECK_EQ(EBUSY, co_op(b, COALITION_OP_ENLIST, pd));
	close(a);
	require_close_signalled(m, "member");
	require_killed_by(m, SIGKILL, "member");
	close(b);
	close(pd);
}

/* An inherited membership is as fixed as an enlisted one: no re-home. */
ATF_TC_WITHOUT_HEAD(membership_fixed_for_life);
ATF_TC_BODY(membership_fixed_for_life, tc)
{
	struct coalition_stat_reply sa;
	struct kinfo_proc kp;
	int a, b, pd;
	pid_t c;

	continue_in_unexeced_child();
	a = co_new();
	b = co_new();
	ATF_REQUIRE_EQ(0, co_op(a, COALITION_OP_JOIN, -1));
	co_stat(a, &sa);
	c = member_spawn(&pd, 0);
	ATF_CHECK_EQ_MSG(EBUSY, co_op(b, COALITION_OP_ENLIST, pd),
	    "an inherited membership was moved");
	ATF_CHECK_EQ(EBUSY, co_op(b, COALITION_OP_JOIN, -1));
	ATF_REQUIRE_EQ(0, kinfo_of(c, &kp));
	ATF_CHECK_EQ(sa.id, kp.ki_coalition);
	ATF_REQUIRE_EQ(0, kinfo_of(getpid(), &kp));
	ATF_CHECK_EQ(sa.id, kp.ki_coalition);
	ATF_REQUIRE_EQ(0, pdkill(pd, SIGKILL));
	(void)wait_status(c);
	close(pd);
	close(b);
	/* Member of a: exit closes it. */
}

ATF_TC_WITHOUT_HEAD(enlist_after_exec_ebusy);
ATF_TC_BODY(enlist_after_exec_ebusy, tc)
{
	int cfd, pd, execd[2];
	pid_t m;
	char b;

	cfd = co_new();
	ATF_REQUIRE_EQ(0, pipe2(execd, O_CLOEXEC));
	m = pdfork(&pd, 0);
	ATF_REQUIRE(m >= 0);
	if (m == 0) {
		close(execd[0]);
		execl("/bin/sleep", "sleep", "3600", (char *)NULL);
		_exit(127);
	}
	close(execd[1]);
	/* EOF: the close-on-exec write end closed at the child's exec. */
	ATF_REQUIRE_EQ(0, read(execd[0], &b, 1));
	ATF_CHECK_EQ_MSG(EBUSY, co_op(cfd, COALITION_OP_ENLIST, pd),
	    "a process that has exec'd was enlisted");
	ATF_REQUIRE_EQ(0, pdkill(pd, SIGKILL));
	(void)wait_status(m);
	close(execd[0]);
	close(pd);
	close(cfd);
}

/* The test program itself has exec'd: its JOIN is refused. */
ATF_TC_WITHOUT_HEAD(join_after_exec_ebusy);
ATF_TC_BODY(join_after_exec_ebusy, tc)
{
	struct coalition_stat_reply sr;
	int cfd;

	cfd = co_new();
	ATF_CHECK_EQ_MSG(EBUSY, co_op(cfd, COALITION_OP_JOIN, -1),
	    "JOIN after exec");
	co_stat(cfd, &sr);
	ATF_CHECK_EQ(0u, sr.process_count);
	close(cfd);
}

ATF_TC_WITHOUT_HEAD(join_rehome_einval);
ATF_TC_BODY(join_rehome_einval, tc)
{
	struct coalition_stat_reply sa, sb;
	int a, b;

	continue_in_unexeced_child();
	a = co_new();
	b = co_new();
	ATF_REQUIRE_EQ(0, co_op(a, COALITION_OP_JOIN, -1));
	ATF_CHECK_EQ_MSG(EINVAL, co_op(b, OP_RETIRED_JOIN_REHOME, -1),
	    "retired JOIN_REHOME accepted");
	co_stat(a, &sa);
	co_stat(b, &sb);
	ATF_CHECK_EQ(1u, sa.process_count);
	ATF_CHECK_EQ(0u, sb.process_count);
	close(b);
}

ATF_TC_WITHOUT_HEAD(watchdog_ops_einval);
ATF_TC_BODY(watchdog_ops_einval, tc)
{
	static const uint32_t ops[] = { OP_RETIRED_SET_WATCHDOG,
	    OP_RETIRED_HEARTBEAT, OP_RETIRED_WATCHDOG_STAT };
	struct {
		uint32_t op;
		uint32_t timeout_ms;
	} req;
	struct coalition_reply rpl;
	int cfd;

	cfd = co_new();
	for (size_t i = 0; i < nitems(ops); i++) {
		req.op = ops[i];
		req.timeout_ms = 1000;
		memset(&rpl, 0xff, sizeof(rpl));
		ATF_REQUIRE_EQ(0, co_call(cfd, &req, sizeof(req), NULL, 0,
		    &rpl, sizeof(rpl)));
		ATF_CHECK_EQ_MSG(EINVAL, rpl.status, "op %u answered %d",
		    ops[i], rpl.status);
	}
	close(cfd);
}

/*
 * D-C1-4: the coalition holds no process descriptor, so the enlister's
 * last close of a non-PD_DAEMON member's descriptor kills it (procdesc(4)),
 * as for a process in no coalition.  The member holds a pipe's write end:
 * EOF on the read end is its death.
 */
ATF_TC_WITHOUT_HEAD(enlist_then_close_pd_kills);
ATF_TC_BODY(enlist_then_close_pd_kills, tc)
{
	int cfd, pd, life[2];
	pid_t m;
	char b;

	cfd = co_new();
	ATF_REQUIRE_EQ(0, pipe(life));
	m = pdfork(&pd, 0);
	ATF_REQUIRE(m >= 0);
	if (m == 0) {
		close(life[0]);
		for (;;)
			pause();
	}
	close(life[1]);
	enlist_ok(cfd, pd);
	close(pd);
	ATF_CHECK_EQ_MSG(0, read(life[0], &b, 1),
	    "the member outlived its descriptor's last close");
	close(life[0]);
	close(cfd);
}

/*
 * SwitchBoard's attribution root (5.3): a member-less, self-rooted
 * coalition with the default signal.  Closing it signals nobody: a process
 * outside it is neither exiting nor has a signal pending after the close
 * returns (the walk runs inside the close).
 */
ATF_TC_WITHOUT_HEAD(responsibility_root_memberless_close_kills_nobody);
ATF_TC_BODY(responsibility_root_memberless_close_kills_nobody, tc)
{
	struct coalition_set_responsible_req rr = {
	    .op = COALITION_OP_SET_RESPONSIBLE, .flags = COALITION_RESP_SELF };
	struct coalition_stat_reply sr;
	struct coalition_reply rpl;
	struct kinfo_proc kp;
	int cfd, pd;
	pid_t other;

	cfd = co_new();
	ATF_REQUIRE_EQ(0, co_call(cfd, &rr, sizeof(rr), NULL, 0, &rpl,
	    sizeof(rpl)));
	ATF_REQUIRE_EQ(0, rpl.status);
	co_stat(cfd, &sr);
	ATF_REQUIRE_EQ(sr.id, sr.responsible_id);
	ATF_REQUIRE_EQ(0u, sr.process_count);
	ATF_REQUIRE_EQ(SIGKILL, sr.signal);
	other = member_spawn(&pd, 0);
	close(cfd);
	ATF_REQUIRE_EQ(0, kinfo_of(other, &kp));
	ATF_CHECK_MSG(kp.ki_stat != SZOMB && (kp.ki_flag & P_WEXIT) == 0 &&
	    !sigismember(&kp.ki_siglist, SIGKILL),
	    "closing a member-less coalition signalled a non-member");
	ATF_CHECK_EQ(0u, kp.ki_coalition);
	ATF_REQUIRE_EQ(0, pdkill(pd, SIGUSR2));
	require_killed_by(other, SIGUSR2, "non-member");
	close(pd);
}

/* ---------------------------------------------------- DTrace pins */

struct dt {
	pid_t	pid;
	int	fd;
};

/*
 * Run dtrace(1) with the given D program plus a BEGIN clause that prints
 * READY; return once it printed READY (a blocking read of its output, no
 * poll).  The program ends itself with exit().
 */
static void
dt_start(struct dt *d, const char *program)
{
	char buf[6];
	int out[2];
	size_t got;
	ssize_t n;

	ATF_REQUIRE_EQ(0, pipe(out));
	d->pid = fork();
	ATF_REQUIRE(d->pid >= 0);
	if (d->pid == 0) {
		close(out[0]);
		if (dup2(out[1], STDOUT_FILENO) < 0)
			_exit(126);
		/*
		 * dtrace must hold no other descriptor of the test (a pipe's
		 * write end it kept would hide an EOF the test waits for).
		 */
		closefrom(STDERR_FILENO + 1);
		execl("/usr/sbin/dtrace", "dtrace", "-q", "-x",
		    "switchrate=20hz", "-n", "BEGIN { printf(\"READY\\n\"); }",
		    "-n", program, (char *)NULL);
		_exit(127);
	}
	close(out[1]);
	d->fd = out[0];
	for (got = 0; got < sizeof(buf); got += n) {
		n = read(d->fd, buf + got, sizeof(buf) - got);
		ATF_REQUIRE_MSG(n > 0, "dtrace ended before tracing");
	}
	ATF_REQUIRE_MSG(memcmp(buf, "READY\n", 6) == 0, "dtrace said %.6s",
	    buf);
}

/* Everything dtrace printed after READY, read to EOF (its own exit()). */
static char *
dt_finish(struct dt *d)
{
	char *buf;
	size_t len, cap;
	ssize_t n;
	int st;

	cap = 4096;
	len = 0;
	buf = malloc(cap);
	ATF_REQUIRE(buf != NULL);
	for (;;) {
		if (len + 1 == cap) {
			cap *= 2;
			buf = realloc(buf, cap);
			ATF_REQUIRE(buf != NULL);
		}
		n = read(d->fd, buf + len, cap - len - 1);
		ATF_REQUIRE(n >= 0);
		if (n == 0)
			break;
		len += n;
	}
	buf[len] = '\0';
	close(d->fd);
	st = wait_status(d->pid);
	ATF_REQUIRE_MSG(WIFEXITED(st) && WEXITSTATUS(st) == 0,
	    "dtrace status %#x: %s", st, buf);
	return (buf);
}

/*
 * The forker: a pdfork child that waits on go, then forks and reaps
 * COUNT children, then exits.  COUNT only has to exercise the path: one
 * acquisition of a coalition lock fails the case.
 */
#define	LOCKSTAT_FORKS	100

static pid_t
forker_spawn(int *pd, int *go)
{
	int g[2];
	pid_t f;
	char b;

	ATF_REQUIRE_EQ(0, pipe(g));
	f = pdfork(pd, 0);
	ATF_REQUIRE(f >= 0);
	if (f == 0) {
		close(g[1]);
		if (read(g[0], &b, 1) != 1)
			_exit(100);
		for (int i = 0; i < LOCKSTAT_FORKS; i++) {
			pid_t c = fork();

			if (c == 0)
				_exit(0);
			if (c < 0)
				_exit(101);
			(void)waitpid(c, NULL, 0);
		}
		_exit(0);
	}
	close(g[0]);
	*go = g[1];
	return (f);
}

/* Acquisitions of the coalition core mutex by the forker and its children. */
static unsigned long
forker_core_locks(bool member)
{
	char program[512], *out, *line;
	struct dt d;
	unsigned long n;
	int cfd, pd, go;
	pid_t f;

	cfd = co_new();
	f = forker_spawn(&pd, &go);
	if (member)
		enlist_ok(cfd, pd);
	snprintf(program, sizeof(program),
	    "lockstat:::adaptive-acquire /(pid == %d || progenyof(%d)) && "
	    "stringof(args[0]->lock_object.lo_name) == \"coalition core\"/ "
	    "{ @n = count(); } "
	    "proc:::exit /pid == %d/ { exit(0); } "
	    "END { printa(\"N %%@d\\n\", @n); }", (int)f, (int)f, (int)f);
	dt_start(&d, program);
	ATF_REQUIRE_EQ(1, write(go, "g", 1));
	close(go);
	out = dt_finish(&d);
	ATF_CHECK(WIFEXITED(wait_status(f)));
	n = 0;
	line = strstr(out, "N ");
	if (line != NULL)
		n = strtoul(line + 2, NULL, 10);
	printf("member=%d acquisitions=%lu\n%s", member, n, out);
	free(out);
	close(pd);
	close(cfd);
	return (n);
}

/*
 * 5.7 nonmember_fork_takes_no_coalition_lock: forks of a process in no
 * coalition take no coalition lock; the member run is the control that
 * shows the script sees the lock at all.
 */
ATF_TC(nonmember_fork_takes_no_coalition_lock);
ATF_TC_HEAD(nonmember_fork_takes_no_coalition_lock, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.progs", "/usr/sbin/dtrace");
	atf_tc_set_md_var(tc, "timeout", "300");
}
ATF_TC_BODY(nonmember_fork_takes_no_coalition_lock, tc)
{

	ATF_REQUIRE_MSG(forker_core_locks(true) > 0,
	    "control: no coalition lock seen for a member's forks");
	ATF_CHECK_EQ_MSG(0ul, forker_core_locks(false),
	    "a non-member's forks took the coalition lock");
}

/*
 * D-C1-2: the leader's exit terminates the coalition in the leader's own
 * context: the walk signals the member from the leader's own thread before
 * that thread's proc:::exit.  A thread-local variable carries the order
 * (per-CPU buffers do not order lines): a termination deferred to a task
 * would signal from another thread, and the exit line would read "E 0".
 */
ATF_TC(leader_exit_walks_in_leader_context);
ATF_TC_HEAD(leader_exit_walks_in_leader_context, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.progs", "/usr/sbin/dtrace");
	atf_tc_set_md_var(tc, "timeout", "120");
}
ATF_TC_BODY(leader_exit_walks_in_leader_context, tc)
{
	char program[512], *out;
	struct dt d;
	int cfd, pdl, pdm;
	pid_t l, m;

	cfd = co_new();
	l = member_spawn(&pdl, 0);
	m = member_spawn(&pdm, (1u << SIGHUP) | (1u << SIGTERM));
	enlist_ok(cfd, pdl);
	enlist_ok(cfd, pdm);
	ATF_REQUIRE_EQ(0, co_op(cfd, COALITION_OP_SET_LEADER, pdl));
	snprintf(program, sizeof(program),
	    "coalition:::walk-signal /pid == %d/ { self->w = 1; "
	    "printf(\"W %%d\\n\", arg0); } "
	    "proc:::exit /pid == %d/ { printf(\"E %%d\\n\", self->w); "
	    "exit(0); }", (int)l, (int)l);
	dt_start(&d, program);
	ATF_REQUIRE_EQ(0, pdkill(pdl, SIGUSR2));
	out = dt_finish(&d);
	printf("%s", out);
	ATF_REQUIRE_MSG(strstr(out, "E 1\n") != NULL, "the leader's thread "
	    "exited before (or without) walking its coalition: %s", out);
	{
		char want[32];

		snprintf(want, sizeof(want), "W %d\n", (int)m);
		ATF_CHECK_MSG(strstr(out, want) != NULL,
		    "the leader's walk did not signal member %d: %s", (int)m,
		    out);
	}
	free(out);
	require_killed_by(l, SIGUSR2, "leader");
	require_killed_by(m, SIGKILL, "member");
	close(pdl);
	close(pdm);
	close(cfd);
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, fork_while_terminating_eagain);
	ATF_TP_ADD_TC(tp, terminate_during_fork_link);
	ATF_TP_ADD_TC(tp, zombie_keeps_coalition_until_reap);
	ATF_TP_ADD_TC(tp, rusage_includes_exited);
	ATF_TP_ADD_TC(tp, rusage_exited_counted_once);
	ATF_TP_ADD_TC(tp, graceful_escalation_kills_sigterm_survivor);
	ATF_TP_ADD_TC(tp, graceful_ends_coalition);
	ATF_TP_ADD_TC(tp, overlapping_walks_terminate);
	ATF_TP_ADD_TC(tp, close_always_kills);
	ATF_TP_ADD_TC(tp, closer_member_killed_after_return);
	ATF_TP_ADD_TC(tp, nohup_job_dies_at_session_close);
	ATF_TP_ADD_TC(tp, leader_exit_terminates);
	ATF_TP_ADD_TC(tp, enlist_member_ebusy);
	ATF_TP_ADD_TC(tp, membership_fixed_for_life);
	ATF_TP_ADD_TC(tp, enlist_after_exec_ebusy);
	ATF_TP_ADD_TC(tp, join_after_exec_ebusy);
	ATF_TP_ADD_TC(tp, join_rehome_einval);
	ATF_TP_ADD_TC(tp, watchdog_ops_einval);
	ATF_TP_ADD_TC(tp, enlist_then_close_pd_kills);
	ATF_TP_ADD_TC(tp, responsibility_root_memberless_close_kills_nobody);
	ATF_TP_ADD_TC(tp, nonmember_fork_takes_no_coalition_lock);
	ATF_TP_ADD_TC(tp, leader_exit_walks_in_leader_context);
	return (atf_no_error());
}
