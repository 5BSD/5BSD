/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

/*
 * channel(4) cycle collector (channel-ipc-promotion.md 5.8, slice S6).
 * Ends referenced only from each other's queues are found and freed; ends
 * and listeners reachable from a descriptor are never collected.
 *
 * Every case asserts behaviour: a cycle's collection is EOF on a pipe whose
 * write end rides in it (kern.ipc.chan.inflight for the stress case); a
 * pass that must leave something alone is waited for (chan:::gc-pass then
 * gc-done) and then checked by what the kept end still does and by its
 * peer's state (a collection marks the peer CHAN_S_PEER_CLOSED).  The
 * chan:::gc-free watches are diagnostics, armed only where the probes exist,
 * so on a kernel without the collector the cycle cases fail on their EOF.
 * Every wait is on an event; no timeout but the test's own.  dtraceall
 * must be preloaded (vm-provider.sh LOADER_EXTRA='dtraceall_load="YES"').
 */

#include <sys/param.h>
#include <sys/channel.h>
#include <sys/event.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <sys/wait.h>

#include <atf-c.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "chan_watch.h"

static void
pair(int fds[2])
{
	ATF_REQUIRE_MSG(chan_pair(fds, CHAN_CLOEXEC, -1) == 0,
	    "chan_pair: %s", strerror(errno));
}

static int
send_fds(int fd, const char *s, int *fds, u_int nfds)
{
	struct chan_msg m;

	memset(&m, 0, sizeof(m));
	m.cm_data = __DECONST(char *, s);
	m.cm_len = strlen(s);
	m.cm_fds = fds;
	m.cm_nfds = nfds;
	return (chan_send(fd, &m, 0, NULL));
}

/*
 * An end's state: a collection of its peer marks it CHAN_S_PEER_CLOSED
 * (5.8 step 6), the behavioural sign of a premature collection.
 */
static uint32_t
end_state(int fd)
{
	struct chan_info ci;

	ATF_REQUIRE(chan_ctl(fd, CHAN_CTL_INFO, &ci) == 0);
	return (ci.ci_state);
}

static uint64_t
end_id(int fd)
{
	struct chan_info ci;

	ATF_REQUIRE(chan_ctl(fd, CHAN_CTL_INFO, &ci) == 0);
	return (ci.ci_end);
}

/*
 * Whether this kernel has the collector (S6): its probes exist only then.
 * The cases assert behaviour (a riding pipe's EOF, an end that still
 * works, its peer's state); dtrace only adds a diagnostic where the
 * probes exist, so on a kernel without the collector a cycle case fails on
 * its EOF, not on a missing probe.
 */
static bool
collector_present(void)
{
	return (sysctlbyname("kern.ipc.chan.inflight", NULL, NULL, NULL,
	    0) == 0);
}

/*
 * A consumer that prints FREED once chan:::gc-free has fired for each of
 * the n ids (at most 4), and prints GONE <id> for every other id freed.
 */
static void
watch_freed(struct chan_watch *w, const uint64_t *ids, int n)
{
	char script[1024], pred[256];
	int i, off;

	off = 0;
	pred[0] = '\0';
	for (i = 0; i < n; i++)
		off += snprintf(pred + off, sizeof(pred) - off, "%sarg0 == %ju",
		    i == 0 ? "" : " || ", (uintmax_t)ids[i]);
	w->out = NULL;
	if (!collector_present())
		return;
	snprintf(script, sizeof(script),
	    "BEGIN /$1 > 0/ { printf(\"READY\\n\"); }\n"
	    "chan:::gc-free /%s/ { n++; }\n"
	    "chan:::gc-free /n == %d/ { printf(\"FREED\\n\"); exit(0); }\n",
	    pred, n);
	chan_watch_dtrace(w, script);
}

static void
wait_freed(struct chan_watch *w)
{
	char line[128];

	if (w->out == NULL)
		return;
	while (fgets(line, sizeof(line), w->out) != NULL)
		if (strcmp(line, "FREED\n") == 0) {
			chan_watch_stop(w);
			return;
		}
	atf_tc_fail("dtrace exited before the ends were collected");
}

/* EOF on the read end of a pipe whose write end rides in a cycle. */
static void
wait_eof(int fd)
{
	char c;

	ATF_REQUIRE_EQ(0, read(fd, &c, 1));
}

/*
 * The P0.7 shape on the native calls: A sent over A waits in B's queue, B
 * sent over B (with a pipe's write end) in A's; both descriptors closed,
 * each end is referenced only from the other's queue.  Both are collected
 * and the pipe sees EOF.
 */
ATF_TC(gc_one_pair_two_messages);
ATF_TC_HEAD(gc_one_pair_two_messages, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(gc_one_pair_two_messages, tc)
{
	struct chan_watch w;
	uint64_t ids[2];
	int P[2], pp[2], fds[2];

	pair(P);
	ATF_REQUIRE(pipe(pp) == 0);
	ids[0] = end_id(P[0]);
	ids[1] = end_id(P[1]);
	ATF_REQUIRE(send_fds(P[0], "A", &P[0], 1) == 0);
	fds[0] = P[1];
	fds[1] = pp[1];
	ATF_REQUIRE(send_fds(P[1], "B", fds, 2) == 0);
	close(pp[1]);
	watch_freed(&w, ids, 2);
	close(P[0]);
	close(P[1]);
	wait_eof(pp[0]);
	wait_freed(&w);
	close(pp[0]);
}

/*
 * P0.7's second case (shape 1 of the cycle-leak record): B sent over A
 * waits in B's own queue; B's descriptor and then A's closed, B is
 * referenced only from its own queue.  It is collected.
 */
ATF_TC(gc_end_in_own_queue);
ATF_TC_HEAD(gc_end_in_own_queue, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(gc_end_in_own_queue, tc)
{
	struct chan_watch w;
	uint64_t id;
	int P[2], pp[2], fds[2];

	pair(P);
	ATF_REQUIRE(pipe(pp) == 0);
	id = end_id(P[1]);
	fds[0] = P[1];
	fds[1] = pp[1];
	ATF_REQUIRE(send_fds(P[0], "B", fds, 2) == 0);
	close(pp[1]);
	watch_freed(&w, &id, 1);
	close(P[1]);
	close(P[0]);
	wait_eof(pp[0]);
	wait_freed(&w);
	close(pp[0]);
}

/*
 * A cycle through two pairs: P's second end waits in Q's second end's
 * queue, Q's second end in P's; every descriptor closed.  Both carried
 * ends are collected (the first ends went at their closes).
 */
ATF_TC(gc_two_pair_cycle);
ATF_TC_HEAD(gc_two_pair_cycle, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(gc_two_pair_cycle, tc)
{
	struct chan_watch w;
	uint64_t ids[2];
	int P[2], Q[2], pp[2], fds[2];

	pair(P);
	pair(Q);
	ATF_REQUIRE(pipe(pp) == 0);
	ids[0] = end_id(P[1]);
	ids[1] = end_id(Q[1]);
	/* P[1] over Q[0]: in Q[1]'s queue. */
	fds[0] = P[1];
	fds[1] = pp[1];
	ATF_REQUIRE(send_fds(Q[0], "p", fds, 2) == 0);
	/* Q[1] over P[0]: in P[1]'s queue. */
	ATF_REQUIRE(send_fds(P[0], "q", &Q[1], 1) == 0);
	close(pp[1]);
	watch_freed(&w, ids, 2);
	close(P[1]);
	close(Q[1]);
	close(P[0]);
	close(Q[0]);
	wait_eof(pp[0]);
	wait_freed(&w);
	close(pp[0]);
}

/*
 * Reachable ends are never collected: an end held only by the queue of an
 * end a descriptor holds survives a pass (chan:::gc-done after a forced
 * pass) and is received intact, and works.
 */
static void
watch_pass(struct chan_watch *w, uint64_t id)
{
	char script[512];

	w->out = NULL;
	if (!collector_present())
		return;
	snprintf(script, sizeof(script),
	    "BEGIN /$1 > 0/ { printf(\"READY\\n\"); }\n"
	    "chan:::gc-pass { started = 1; }\n"
	    "chan:::gc-free /started && arg0 == %ju/ { printf(\"GONE\\n\"); }\n"
	    "chan:::gc-done /started/ { printf(\"DONE\\n\"); exit(0); }\n",
	    (uintmax_t)id);
	chan_watch_dtrace(w, script);
}

/*
 * Diagnostic: whether the end id was freed by the first pass that began
 * after the watch (and the wait for that pass to end, after its frees, so
 * that a check after it is not vacuous; passes run one at a time).
 */
static bool
pass_freed(struct chan_watch *w)
{
	char line[128];
	bool gone;

	if (w->out == NULL)
		return (false);
	gone = false;
	while (fgets(line, sizeof(line), w->out) != NULL) {
		if (strcmp(line, "GONE\n") == 0)
			gone = true;
		if (strcmp(line, "DONE\n") == 0) {
			chan_watch_stop(w);
			return (gone);
		}
	}
	atf_tc_fail("dtrace exited before a pass ended");
	return (true);
}

/* Something in flight and a close of a channel descriptor: a pass. */
static void
force_pass(void)
{
	int J[2];

	pair(J);
	close(J[0]);
	close(J[1]);
}

ATF_TC(gc_reachable_kept);
ATF_TC_HEAD(gc_reachable_kept, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(gc_reachable_kept, tc)
{
	struct chan_watch w;
	struct chan_msg m;
	char buf[8];
	uint64_t id;
	int P[2], E[2], got;

	pair(P);
	pair(E);
	id = end_id(E[0]);
	ATF_REQUIRE(send_fds(P[0], "e", &E[0], 1) == 0);
	close(E[0]);
	watch_pass(&w, id);
	force_pass();
	ATF_CHECK_MSG(!pass_freed(&w), "a reachable end was collected");
	ATF_CHECK_EQ_MSG((uint32_t)CHAN_S_CONNECTED, end_state(E[1]),
	    "the held end's peer was collected");
	memset(&m, 0, sizeof(m));
	m.cm_data = buf;
	m.cm_len = sizeof(buf);
	m.cm_fds = &got;
	m.cm_nfds = 1;
	ATF_REQUIRE(chan_recv(P[1], &m, 0, NULL) == 0);
	ATF_REQUIRE_EQ(1u, m.cm_nfds);
	ATF_REQUIRE(send_fds(got, "x", NULL, 0) == 0);
	memset(&m, 0, sizeof(m));
	m.cm_data = buf;
	m.cm_len = sizeof(buf);
	ATF_REQUIRE(chan_recv(E[1], &m, 0, NULL) == 0);
	ATF_CHECK(m.cm_len == 1 && buf[0] == 'x');
	close(got);
	close(E[1]);
	close(P[0]);
	close(P[1]);
}

/*
 * An end between its dequeue and its install is never collected (test
 * kernel): a receive held there (debug.chan.test_hold_recv) holds the
 * collector off; a pass another process asks for meanwhile runs after it
 * and leaves the end, which arrives intact.  The held receive keeps this
 * process's descriptor table locked (its slots are reserved), so the
 * watch and the other process are made before it, and the other process
 * is released by a write to a pipe it already has.
 */
struct receiver {
	int		fd;
	int		got;
	int		error;
	pthread_t	thr;
};

static void *
receiver_main(void *arg)
{
	struct receiver *r = arg;
	struct chan_msg m;
	char buf[8];

	memset(&m, 0, sizeof(m));
	m.cm_data = buf;
	m.cm_len = sizeof(buf);
	m.cm_fds = &r->got;
	m.cm_nfds = 1;
	r->error = chan_recv(r->fd, &m, 0, NULL) == 0 ? 0 : errno;
	return (NULL);
}

static void
hook(const char *name, int v)
{
	ATF_REQUIRE_MSG(sysctlbyname(name, NULL, NULL, &v, sizeof(v)) == 0,
	    "%s: %s", name, strerror(errno));
}

ATF_TC(gc_receive_held_not_collected);
ATF_TC_HEAD(gc_receive_held_not_collected, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(gc_receive_held_not_collected, tc)
{
	struct chan_watch w;
	struct receiver r;
	struct chan_msg m;
	char buf[8], c;
	uint64_t id;
	pid_t pid;
	int P[2], E[2], g[2], status;

	if (sysctlbyname("debug.chan.test_hold_recv", NULL, NULL, NULL,
	    0) != 0)
		atf_tc_skip("DEFERRED_TEST_KERNEL_TIER: needs the channel(4) "
		    "test hooks of a test kernel (GENERIC-TEST, options "
		    "CHAN_TEST_HOOKS)");
	pair(P);
	pair(E);
	id = end_id(E[0]);
	ATF_REQUIRE(send_fds(P[0], "e", &E[0], 1) == 0);
	close(E[0]);
	ATF_REQUIRE(pipe(g) == 0);
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		int J[2];

		close(g[1]);
		if (read(g[0], &c, 1) != 1)
			_exit(1);
		if (chan_pair(J, 0, -1) != 0)
			_exit(2);
		close(J[0]);
		close(J[1]);
		_exit(0);
	}
	close(g[0]);
	watch_pass(&w, id);
	hook("debug.chan.test_hold_recv", 1);
	r.fd = P[1];
	r.got = -1;
	ATF_REQUIRE(pthread_create(&r.thr, NULL, receiver_main, &r) == 0);
	hook("debug.chan.test_hold_wait", 1);
	/* Held between the dequeue and the install: the other asks. */
	ATF_REQUIRE_EQ(1, write(g[1], "g", 1));
	ATF_REQUIRE_EQ(pid, waitpid(pid, &status, 0));
	ATF_CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	hook("debug.chan.test_hold_release", 1);
	ATF_REQUIRE(pthread_join(r.thr, NULL) == 0);
	ATF_REQUIRE_EQ(0, r.error);
	ATF_CHECK_MSG(!pass_freed(&w), "the end being received was collected");
	ATF_CHECK_EQ_MSG((uint32_t)CHAN_S_CONNECTED, end_state(E[1]),
	    "the received end's peer was collected");
	ATF_REQUIRE(send_fds(r.got, "x", NULL, 0) == 0);
	memset(&m, 0, sizeof(m));
	m.cm_data = buf;
	m.cm_len = sizeof(buf);
	ATF_REQUIRE(chan_recv(E[1], &m, 0, NULL) == 0);
	close(g[1]);
	close(r.got);
	close(E[1]);
	close(P[0]);
	close(P[1]);
}

/*
 * The close trigger (5.8 trigger a) fires after the closed descriptor's
 * reference is dropped (closefp(), after closef()), for every path that
 * closes through it: a cycle whose last descriptor goes by close_range(2),
 * or by dup2(2) over it, is collected by that close's own pass (S6 review
 * F3: a pass that ran before the drop saw the end held and nothing asked
 * again).  Nothing else closes a channel descriptor meanwhile.
 */
static void
cycle_closed_by(int how)
{
	int P[2], pp[2], fds[2], nul;

	pair(P);
	ATF_REQUIRE(pipe(pp) == 0);
	ATF_REQUIRE(send_fds(P[0], "A", &P[0], 1) == 0);
	fds[0] = P[1];
	fds[1] = pp[1];
	ATF_REQUIRE(send_fds(P[1], "B", fds, 2) == 0);
	close(pp[1]);
	close(P[0]);
	if (how == 0)
		ATF_REQUIRE(close_range(P[1], P[1], 0) == 0);
	else {
		nul = open("/dev/null", O_RDONLY);
		ATF_REQUIRE(nul >= 0);
		ATF_REQUIRE(dup2(nul, P[1]) == P[1]);
		close(nul);
		close(P[1]);
	}
	wait_eof(pp[0]);
	close(pp[0]);
}

ATF_TC(gc_close_paths_trigger);
ATF_TC_HEAD(gc_close_paths_trigger, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(gc_close_paths_trigger, tc)
{
	cycle_closed_by(0);
	cycle_closed_by(1);
}

/*
 * A cycle completed by a process's exit, with no close(2): the exit's
 * trigger collects it (5.8 trigger c).
 */
ATF_TC(gc_cycle_by_exit);
ATF_TC_HEAD(gc_cycle_by_exit, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(gc_cycle_by_exit, tc)
{
	int pp[2], status;
	pid_t pid;

	ATF_REQUIRE(pipe(pp) == 0);
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		int P[2], fds[2];

		close(pp[0]);
		if (chan_pair(P, 0, -1) != 0)
			_exit(1);
		if (send_fds(P[0], "A", &P[0], 1) != 0)
			_exit(2);
		fds[0] = P[1];
		fds[1] = pp[1];
		if (send_fds(P[1], "B", fds, 2) != 0)
			_exit(3);
		_exit(0);
	}
	close(pp[1]);
	ATF_REQUIRE_EQ(pid, waitpid(pid, &status, 0));
	ATF_REQUIRE(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	wait_eof(pp[0]);
	close(pp[0]);
}

/*
 * 5.8 step 5a: a listener cycle.  Connect, then send the listener's
 * descriptor and the client end over the client end (both wait in the
 * pending server end's queue), close all three: the listener's file is
 * referenced only from that queue, the server end only from the listener.
 * The listener is collected, its pending connection with it.
 */
ATF_TC(gc_listener_cycle);
ATF_TC_HEAD(gc_listener_cycle, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(gc_listener_cycle, tc)
{
	struct chan_watch w;
	struct chan_info ci;
	uint64_t id;
	int L[2], c, pp[2], fds[3];

	ATF_REQUIRE(chan_listen(L, 0, 0, 1) == 0);
	ATF_REQUIRE(chan_ctl(L[0], CHAN_CTL_INFO, &ci) == 0);
	id = ci.ci_end;
	c = chan_connect(L[1], 0);
	ATF_REQUIRE(c >= 0);
	ATF_REQUIRE(pipe(pp) == 0);
	fds[0] = L[0];
	fds[1] = c;
	fds[2] = pp[1];
	ATF_REQUIRE(send_fds(c, "L", fds, 3) == 0);
	close(pp[1]);
	watch_freed(&w, &id, 1);
	close(L[1]);
	close(L[0]);
	close(c);
	wait_eof(pp[0]);
	wait_freed(&w);
	close(pp[0]);
}

/*
 * A listener carried in a reachable queue keeps its pending connection:
 * the listener and the connection's client end ride to a held end; after
 * a pass the listener is received and accepts the connection.
 */
ATF_TC(gc_listener_reachable_kept);
ATF_TC_HEAD(gc_listener_reachable_kept, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(gc_listener_reachable_kept, tc)
{
	struct chan_watch w;
	struct chan_info ci;
	struct chan_msg m;
	char buf[8];
	uint64_t id;
	int L[2], P[2], c, s, got[2], fds[2];

	ATF_REQUIRE(chan_listen(L, 0, 0, 1) == 0);
	ATF_REQUIRE(chan_ctl(L[0], CHAN_CTL_INFO, &ci) == 0);
	id = ci.ci_end;
	c = chan_connect(L[1], 0);
	ATF_REQUIRE(c >= 0);
	ATF_REQUIRE(send_fds(c, "s", NULL, 0) == 0);
	pair(P);
	fds[0] = L[0];
	fds[1] = c;
	ATF_REQUIRE(send_fds(P[0], "L", fds, 2) == 0);
	close(L[0]);
	close(c);
	watch_pass(&w, id);
	force_pass();
	ATF_CHECK_MSG(!pass_freed(&w), "a reachable listener was collected");
	memset(&m, 0, sizeof(m));
	m.cm_data = buf;
	m.cm_len = sizeof(buf);
	m.cm_fds = got;
	m.cm_nfds = 2;
	ATF_REQUIRE(chan_recv(P[1], &m, 0, NULL) == 0);
	ATF_REQUIRE_EQ(2u, m.cm_nfds);
	/* A premature collection would have ended the pending connection. */
	ATF_CHECK_EQ_MSG((uint32_t)CHAN_S_CONNECTED, end_state(got[1]),
	    "the pending connection was collected");
	ATF_REQUIRE(fcntl(got[0], F_SETFL, O_NONBLOCK) == 0);
	s = chan_accept(got[0], 0, NULL);
	ATF_REQUIRE_MSG(s >= 0, "accept: %s", strerror(errno));
	memset(&m, 0, sizeof(m));
	m.cm_data = buf;
	m.cm_len = sizeof(buf);
	ATF_REQUIRE(chan_recv(s, &m, 0, NULL) == 0);
	ATF_CHECK(m.cm_len == 1 && buf[0] == 's');
	close(s);
	close(got[0]);
	close(got[1]);
	close(L[1]);
	close(P[0]);
	close(P[1]);
}

/*
 * 10 000 cycles, made and closed one after another: every carried end is
 * collected (a pipe's write end rides in each: EOF once every cycle is
 * freed), and nothing stays in flight
 * (kern.ipc.chan.inflight).  The guest's WITNESS reports any lock order
 * reversal between chan_gc_lock and the pair mutexes on the console.
 */
#define	STRESS_CYCLES	10000

ATF_TC(gc_stress_cycles);
ATF_TC_HEAD(gc_stress_cycles, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "900");
}
ATF_TC_BODY(gc_stress_cycles, tc)
{
	struct chan_watch w;
	u_int inflight;
	size_t len;
	int E[2], K[2], P[2], pp[2], fds[2], i;

	/* One pipe's write end rides in every cycle: EOF once all are gone. */
	ATF_REQUIRE(pipe(pp) == 0);
	for (i = 0; i < STRESS_CYCLES; i++) {
		pair(P);
		ATF_REQUIRE_MSG(send_fds(P[0], "A", &P[0], 1) == 0,
		    "cycle %d: %s", i, strerror(errno));
		fds[0] = P[1];
		fds[1] = pp[1];
		ATF_REQUIRE(send_fds(P[1], "B", fds, 2) == 0);
		close(P[0]);
		close(P[1]);
	}
	close(pp[1]);
	wait_eof(pp[0]);
	close(pp[0]);
	/*
	 * The pass that freed the pipe's last reference may still be freeing
	 * the rest.  A pass asked for now runs after it: one end is put in
	 * flight (a pass runs only then) and a channel descriptor closed.
	 * Once that pass is over (chan:::gc-done, after its frees) only that
	 * one end of this case is in flight.  Nothing else in the guest
	 * carries ends.
	 */
	pair(K);
	pair(E);
	ATF_REQUIRE(send_fds(K[0], "e", &E[0], 1) == 0);
	watch_pass(&w, 0);
	close(E[0]);
	(void)pass_freed(&w);
	len = sizeof(inflight);
	ATF_REQUIRE(sysctlbyname("kern.ipc.chan.inflight", &inflight, &len,
	    NULL, 0) == 0);
	ATF_CHECK_EQ(1u, inflight);
	close(E[1]);
	close(K[0]);
	close(K[1]);
}

/*
 * 5.8b, S6 review F1: cycles that cross unix(4) and channels.  One
 * collector sees both kinds of message; before it neither unp_gc nor the
 * channel pass collected these (they time out on their EOF).
 */
static void
send_scm(int s, const int *fds, int n)
{
	union {
		struct cmsghdr	hdr;
		char		buf[CMSG_SPACE(4 * sizeof(int))];
	} c;
	struct msghdr msg;
	struct cmsghdr *cm;
	struct iovec iov;
	char b = 'u';

	ATF_REQUIRE(n > 0 && n <= 4);
	memset(&msg, 0, sizeof(msg));
	memset(&c, 0, sizeof(c));
	iov.iov_base = &b;
	iov.iov_len = 1;
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	msg.msg_control = c.buf;
	msg.msg_controllen = CMSG_SPACE(n * sizeof(int));
	cm = CMSG_FIRSTHDR(&msg);
	cm->cmsg_level = SOL_SOCKET;
	cm->cmsg_type = SCM_RIGHTS;
	cm->cmsg_len = CMSG_LEN(n * sizeof(int));
	memcpy(CMSG_DATA(cm), fds, n * sizeof(int));
	ATF_REQUIRE_MSG(sendmsg(s, &msg, 0) == 1, "sendmsg: %s",
	    strerror(errno));
}

/*
 * The review's loop: A in s1's receive buffer (with a pipe's write end),
 * s1 in A's channel queue; s0, s1, A, B closed.
 */
ATF_TC(gc_cross_unix_channel_cycle);
ATF_TC_HEAD(gc_cross_unix_channel_cycle, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(gc_cross_unix_channel_cycle, tc)
{
	int s[2], P[2], pp[2], fds[2];

	ATF_REQUIRE(socketpair(PF_UNIX, SOCK_STREAM, 0, s) == 0);
	pair(P);
	ATF_REQUIRE(pipe(pp) == 0);
	fds[0] = P[0];
	fds[1] = pp[1];
	send_scm(s[0], fds, 2);
	ATF_REQUIRE(send_fds(P[1], "s", &s[1], 1) == 0);
	close(pp[1]);
	close(s[0]);
	close(s[1]);
	close(P[0]);
	close(P[1]);
	wait_eof(pp[0]);
	close(pp[0]);
}

/*
 * The reverse crossing: a unix socket in a channel queue (with a pipe's
 * write end), the channel end that owns that queue in the socket's peer's
 * buffer.
 */
ATF_TC(gc_cross_channel_unix_cycle);
ATF_TC_HEAD(gc_cross_channel_unix_cycle, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(gc_cross_channel_unix_cycle, tc)
{
	int s[2], P[2], pp[2], fds[2];

	ATF_REQUIRE(socketpair(PF_UNIX, SOCK_DGRAM, 0, s) == 0);
	pair(P);
	ATF_REQUIRE(pipe(pp) == 0);
	/* s[0] (with the pipe) waits in P[0]'s queue. */
	fds[0] = s[0];
	fds[1] = pp[1];
	ATF_REQUIRE(send_fds(P[1], "s", fds, 2) == 0);
	/* P[0] waits in s[0]'s buffer. */
	send_scm(s[1], &P[0], 1);
	close(pp[1]);
	close(s[0]);
	close(s[1]);
	close(P[0]);
	close(P[1]);
	wait_eof(pp[0]);
	close(pp[0]);
}

/*
 * A mixed listener cycle: the channel listener rides in a unix buffer,
 * that unix socket and the connection's client end in the listener's
 * pending server end's queue.
 */
ATF_TC(gc_cross_listener_cycle);
ATF_TC_HEAD(gc_cross_listener_cycle, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(gc_cross_listener_cycle, tc)
{
	int L[2], c, s[2], pp[2], fds[3];

	ATF_REQUIRE(chan_listen(L, 0, 0, 1) == 0);
	c = chan_connect(L[1], 0);
	ATF_REQUIRE(c >= 0);
	ATF_REQUIRE(socketpair(PF_UNIX, SOCK_STREAM, 0, s) == 0);
	ATF_REQUIRE(pipe(pp) == 0);
	/* The listener (and the pipe) in s[1]'s buffer. */
	fds[0] = L[0];
	fds[1] = pp[1];
	send_scm(s[0], fds, 2);
	/* s[1] and the client end in the pending server end's queue. */
	fds[0] = s[1];
	fds[1] = c;
	ATF_REQUIRE(send_fds(c, "x", fds, 2) == 0);
	close(pp[1]);
	close(s[0]);
	close(s[1]);
	close(c);
	close(L[0]);
	close(L[1]);
	wait_eof(pp[0]);
	close(pp[0]);
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, gc_one_pair_two_messages);
	ATF_TP_ADD_TC(tp, gc_end_in_own_queue);
	ATF_TP_ADD_TC(tp, gc_two_pair_cycle);
	ATF_TP_ADD_TC(tp, gc_reachable_kept);
	ATF_TP_ADD_TC(tp, gc_receive_held_not_collected);
	ATF_TP_ADD_TC(tp, gc_cycle_by_exit);
	ATF_TP_ADD_TC(tp, gc_close_paths_trigger);
	ATF_TP_ADD_TC(tp, gc_listener_cycle);
	ATF_TP_ADD_TC(tp, gc_listener_reachable_kept);
	ATF_TP_ADD_TC(tp, gc_stress_cycles);
	ATF_TP_ADD_TC(tp, gc_cross_unix_channel_cycle);
	ATF_TP_ADD_TC(tp, gc_cross_channel_unix_cycle);
	ATF_TP_ADD_TC(tp, gc_cross_listener_cycle);
	return (atf_no_error());
}
