/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

/*
 * channel(4) cycle collector (channel-ipc-promotion.md 5.8, slice S6; 5.8b:
 * one collector, unp_gc(), for unix(4) sockets and channels).  Ends
 * referenced only from each other's queues, or from unix(4) buffers in
 * such a set, are found and freed; ends, listeners and sockets reachable
 * from a descriptor are never collected.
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
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <sys/wait.h>

#include <atf-c.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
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

/* kern.ipc.chan.inflight: ends and listeners carried in messages. */
static u_int
inflight(void)
{
	u_int v;
	size_t len;

	len = sizeof(v);
	ATF_REQUIRE(sysctlbyname("kern.ipc.chan.inflight", &v, &len, NULL,
	    0) == 0);
	return (v);
}

/* Wait until the end's peer is gone: EOF on its (empty) read filter. */
static void
wait_peer_gone(int fd)
{
	struct kevent kev;
	int kq;

	kq = kqueue();
	ATF_REQUIRE(kq >= 0);
	EV_SET(&kev, fd, EVFILT_READ, EV_ADD, 0, 0, NULL);
	ATF_REQUIRE(kevent(kq, &kev, 1, NULL, 0, NULL) == 0);
	ATF_REQUIRE_EQ(1, kevent(kq, NULL, 0, &kev, 1, NULL));
	ATF_CHECK_MSG((kev.flags & EV_EOF) != 0, "no EOF: data %jd",
	    (intmax_t)kev.data);
	close(kq);
	ATF_CHECK_EQ((uint32_t)CHAN_S_PEER_CLOSED, end_state(fd));
}

/* The pipe's write end is still open (nothing written: EAGAIN, not EOF). */
static void
check_open(int rfd)
{
	char c;

	ATF_REQUIRE(fcntl(rfd, F_SETFL, O_NONBLOCK) == 0);
	ATF_CHECK_MSG(read(rfd, &c, 1) == -1 && errno == EAGAIN,
	    "a pipe riding in a reachable queue was closed");
}

static int
recv_one(int fd)
{
	struct chan_msg m;
	char buf[8];
	int got;

	memset(&m, 0, sizeof(m));
	m.cm_data = buf;
	m.cm_len = sizeof(buf);
	m.cm_fds = &got;
	m.cm_nfds = 1;
	ATF_REQUIRE_MSG(chan_recv(fd, &m, 0, NULL) == 0, "chan_recv: %s",
	    strerror(errno));
	ATF_REQUIRE_EQ(1u, m.cm_nfds);
	return (got);
}

/* Receive the descriptors of one SCM_RIGHTS message (at most 4). */
static int
recv_scm(int s, int *fds, int max)
{
	union {
		struct cmsghdr	hdr;
		char		buf[CMSG_SPACE(4 * sizeof(int))];
	} c;
	struct msghdr msg;
	struct cmsghdr *cm;
	struct iovec iov;
	char b;
	int n;

	memset(&msg, 0, sizeof(msg));
	iov.iov_base = &b;
	iov.iov_len = 1;
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	msg.msg_control = c.buf;
	msg.msg_controllen = sizeof(c.buf);
	ATF_REQUIRE_MSG(recvmsg(s, &msg, 0) == 1, "recvmsg: %s",
	    strerror(errno));
	cm = CMSG_FIRSTHDR(&msg);
	ATF_REQUIRE(cm != NULL && cm->cmsg_type == SCM_RIGHTS);
	n = (cm->cmsg_len - CMSG_LEN(0)) / sizeof(int);
	ATF_REQUIRE(n <= max);
	memcpy(fds, CMSG_DATA(cm), n * sizeof(int));
	return (n);
}

/*
 * 5.8b step 11, review 6.1: cross-kind "must not collect" guards.  The
 * first: socket S waits in the queue of end H, which a descriptor holds
 * and which is also carried in its own queue (so it is in flight); S's
 * buffer carries end E, and a pipe rides in E's queue.  After a pass S's
 * message, E and the pipe are all intact.  A pass that did not add back
 * the other kind's references found from a reachable queue, or that
 * judged a channel end without its descriptor references, collects E.
 */
ATF_TC(gc_cross_guard_socket_in_held_end);
ATF_TC_HEAD(gc_cross_guard_socket_in_held_end, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(gc_cross_guard_socket_in_held_end, tc)
{
	struct chan_watch w;
	uint64_t id;
	int H[2], E[2], s[2], pp[2], fds[2], got, h, e, n, p;

	pair(H);
	pair(E);
	ATF_REQUIRE(socketpair(PF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0,
	    s) == 0);
	ATF_REQUIRE(pipe2(pp, O_CLOEXEC) == 0);
	id = end_id(E[0]);
	/* The pipe in E[0]'s queue; E[0] in s[1]'s buffer. */
	ATF_REQUIRE(send_fds(E[1], "p", &pp[1], 1) == 0);
	send_scm(s[0], &E[0], 1);
	/* H[0] in its own queue, and s[1] after it. */
	fds[0] = H[0];
	fds[1] = s[1];
	ATF_REQUIRE(send_fds(H[1], "h", fds, 2) == 0);
	close(pp[1]);
	close(E[0]);
	close(s[0]);
	close(s[1]);
	watch_pass(&w, id);
	force_pass();
	ATF_CHECK_MSG(!pass_freed(&w), "an end reachable through a socket "
	    "in a held end's queue was collected");
	ATF_CHECK_EQ_MSG((uint32_t)CHAN_S_CONNECTED, end_state(E[1]),
	    "the end's peer was collected");
	check_open(pp[0]);
	/* Everything is still there, in order. */
	{
		struct chan_msg m;
		char buf[8];
		int two[2];

		memset(&m, 0, sizeof(m));
		m.cm_data = buf;
		m.cm_len = sizeof(buf);
		m.cm_fds = two;
		m.cm_nfds = 2;
		ATF_REQUIRE(chan_recv(H[0], &m, 0, NULL) == 0);
		ATF_REQUIRE_EQ(2u, m.cm_nfds);
		h = two[0];
		got = two[1];
	}
	n = recv_scm(got, &e, 1);
	ATF_REQUIRE_EQ(1, n);
	p = recv_one(e);
	ATF_CHECK_EQ(1, write(p, "x", 1));
	close(p);
	close(e);
	close(got);
	close(h);
	close(pp[0]);
	close(E[1]);
	close(H[0]);
	close(H[1]);
}

/*
 * The second guard, the reverse: a held socket's buffer carries end E,
 * E's queue carries socket T, and a pipe rides in T's buffer.  After a
 * pass all are intact.
 */
ATF_TC(gc_cross_guard_end_in_held_socket);
ATF_TC_HEAD(gc_cross_guard_end_in_held_socket, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(gc_cross_guard_end_in_held_socket, tc)
{
	struct chan_watch w;
	uint64_t id;
	int s[2], t[2], E[2], pp[2], e, u, p;

	ATF_REQUIRE(socketpair(PF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0,
	    s) == 0);
	ATF_REQUIRE(socketpair(PF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0,
	    t) == 0);
	pair(E);
	ATF_REQUIRE(pipe2(pp, O_CLOEXEC) == 0);
	id = end_id(E[0]);
	/* The pipe in t[1]'s buffer; t[1] in E[0]'s queue; E[0] in s[1]'s. */
	send_scm(t[0], &pp[1], 1);
	ATF_REQUIRE(send_fds(E[1], "t", &t[1], 1) == 0);
	send_scm(s[0], &E[0], 1);
	close(pp[1]);
	close(t[0]);
	close(t[1]);
	close(E[0]);
	watch_pass(&w, id);
	force_pass();
	ATF_CHECK_MSG(!pass_freed(&w), "an end in a held socket's buffer "
	    "was collected");
	ATF_CHECK_EQ_MSG((uint32_t)CHAN_S_CONNECTED, end_state(E[1]),
	    "the end's peer was collected");
	check_open(pp[0]);
	ATF_REQUIRE_EQ(1, recv_scm(s[1], &e, 1));
	u = recv_one(e);
	ATF_REQUIRE_EQ(1, recv_scm(u, &p, 1));
	ATF_CHECK_EQ(1, write(p, "x", 1));
	close(p);
	close(u);
	close(e);
	close(pp[0]);
	close(E[1]);
	close(s[0]);
	close(s[1]);
}

/*
 * 5.8b step 11, review 6.2: a channel end through the unix(4) free paths.
 * The rights are freed, the end leaves the in-flight count, and it is
 * closed through the deferred list: its peer sees it gone.
 */
static void
unix_free_path(int how)
{
	union {
		struct cmsghdr	hdr;
		char		buf[CMSG_SPACE(sizeof(int))];
	} c;
	struct rlimit orl, rl;
	struct msghdr msg;
	struct iovec iov;
	u_int base;
	char b;
	int s[2], P[2], one, lowest;

	base = inflight();
	ATF_REQUIRE(socketpair(PF_UNIX, SOCK_STREAM, 0, s) == 0);
	pair(P);
	if (how == 1) {
		one = 0;
		send_scm(s[0], &P[0], 1);
		ATF_REQUIRE(setsockopt(s[1], SOL_SOCKET, SO_PASSRIGHTS, &one,
		    sizeof(one)) == 0);
	} else
		send_scm(s[0], &P[0], 1);
	close(P[0]);
	ATF_CHECK_EQ(base + 1, inflight());
	memset(&msg, 0, sizeof(msg));
	iov.iov_base = &b;
	iov.iov_len = 1;
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	msg.msg_control = c.buf;
	switch (how) {
	case 0:		/* no room for the rights: MSG_CTRUNC */
		msg.msg_controllen = CMSG_LEN(0);
		ATF_REQUIRE_EQ(1, recvmsg(s[1], &msg, 0));
		ATF_CHECK((msg.msg_flags & MSG_CTRUNC) != 0);
		break;
	case 1:		/* SO_PASSRIGHTS off: the rights are dropped */
		msg.msg_controllen = sizeof(c.buf);
		ATF_REQUIRE_EQ(1, recvmsg(s[1], &msg, 0));
		ATF_CHECK(CMSG_FIRSTHDR(&msg) == NULL);
		break;
	case 2:		/* no descriptor slot: EMFILE */
		msg.msg_controllen = sizeof(c.buf);
		lowest = dup(0);
		ATF_REQUIRE(lowest >= 0);
		close(lowest);
		ATF_REQUIRE(getrlimit(RLIMIT_NOFILE, &orl) == 0);
		rl = orl;
		rl.rlim_cur = lowest;
		ATF_REQUIRE(setrlimit(RLIMIT_NOFILE, &rl) == 0);
		ATF_CHECK_ERRNO(EMFILE, recvmsg(s[1], &msg, 0) == -1);
		ATF_REQUIRE(setrlimit(RLIMIT_NOFILE, &orl) == 0);
		break;
	}
	wait_peer_gone(P[1]);
	ATF_CHECK_EQ(base, inflight());
	close(P[1]);
	close(s[0]);
	close(s[1]);
}

ATF_TC(gc_unix_free_paths_channel_end);
ATF_TC_HEAD(gc_unix_free_paths_channel_end, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(gc_unix_free_paths_channel_end, tc)
{
	unix_free_path(0);
	unix_free_path(1);
	unix_free_path(2);
}

/*
 * Review 6.3: a cycle through a MSG_PEEKed datagram that carries a channel
 * end.  The peeked message stays in uxdg_peeked, counted; its scan finds
 * the end.  P[0] (with a pipe) peeked in s[1]'s buffer, s[1] in P[0]'s
 * queue; everything closed.
 */
ATF_TC(gc_cross_dgram_peek_cycle);
ATF_TC_HEAD(gc_cross_dgram_peek_cycle, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(gc_cross_dgram_peek_cycle, tc)
{
	int s[2], P[2], pp[2], fds[2];
	char b;

	ATF_REQUIRE(socketpair(PF_UNIX, SOCK_DGRAM, 0, s) == 0);
	pair(P);
	ATF_REQUIRE(pipe(pp) == 0);
	fds[0] = P[0];
	fds[1] = pp[1];
	send_scm(s[0], fds, 2);
	ATF_REQUIRE_EQ(1, recv(s[1], &b, 1, MSG_PEEK));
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
 * 5.8b D1: a received socket is closed by another thread as soon as its
 * descriptor appears, while its unp_msgcount is lowered at install.  The
 * count is lowered under the descriptor table lock, so the close cannot
 * free the socket first.  Run on an INVARIANTS and WITNESS kernel: a
 * use-after-free or a count underflow panics it.
 */
#define	RECV_CLOSE_ROUNDS	20000

struct closer {
	int			fd;
	_Atomic bool		armed;
	bool			done;
	pthread_barrier_t	bar;
	pthread_t		thr;
};

/* Each round: close the descriptor a receive is about to install. */
static void *
closer_main(void *arg)
{
	struct closer *c = arg;

	for (;;) {
		(void)pthread_barrier_wait(&c->bar);
		if (c->done)
			break;
		while (atomic_load(&c->armed))
			(void)close(c->fd);
		(void)pthread_barrier_wait(&c->bar);
	}
	return (NULL);
}

ATF_TC(gc_unix_recv_close_race);
ATF_TC_HEAD(gc_unix_recv_close_race, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "900");
}
ATF_TC_BODY(gc_unix_recv_close_race, tc)
{
	struct closer c;
	struct chan_msg m;
	char buf[8];
	u_int base;
	int P[2], s[2], got, i;

	base = inflight();
	pair(P);
	/* The lowest free slot: what each receive installs. */
	c.fd = dup(0);
	ATF_REQUIRE(c.fd >= 0);
	close(c.fd);
	c.done = false;
	atomic_init(&c.armed, false);
	ATF_REQUIRE(pthread_barrier_init(&c.bar, NULL, 2) == 0);
	ATF_REQUIRE(pthread_create(&c.thr, NULL, closer_main, &c) == 0);
	for (i = 0; i < RECV_CLOSE_ROUNDS; i++) {
		ATF_REQUIRE(socketpair(PF_UNIX, SOCK_STREAM, 0, s) == 0);
		ATF_REQUIRE(send_fds(P[0], "s", &s[0], 1) == 0);
		close(s[0]);
		close(s[1]);
		memset(&m, 0, sizeof(m));
		m.cm_data = buf;
		m.cm_len = sizeof(buf);
		m.cm_fds = &got;
		m.cm_nfds = 1;
		atomic_store(&c.armed, true);
		(void)pthread_barrier_wait(&c.bar);
		ATF_REQUIRE(chan_recv(P[1], &m, 0, NULL) == 0);
		atomic_store(&c.armed, false);
		(void)pthread_barrier_wait(&c.bar);
		(void)close(got);
	}
	c.done = true;
	(void)pthread_barrier_wait(&c.bar);
	ATF_REQUIRE(pthread_join(c.thr, NULL) == 0);
	ATF_REQUIRE(pthread_barrier_destroy(&c.bar) == 0);
	ATF_CHECK_EQ(base, inflight());
	close(P[0]);
	close(P[1]);
}

/*
 * Review 6.5, finding 1: a candidate freed by another thread during the
 * pass.  The test kernel's pass hold stops a pass between restore and
 * re-check, with candidates left; meanwhile another thread frees what
 * held them.  The pass holds every channel node in flight, so it never
 * touches freed memory, and the garbage is collected.
 *
 * 1a: listener L is carried only in its own pending server end's queue,
 * with end E, whose queue carries a pipe.  While the pass is held, the
 * client closes its end, which frees the pending server end and its queue
 * in the client's thread.
 */
static bool
gc_hold_present(void)
{
	if (sysctlbyname("debug.chan.test_gc_hold", NULL, NULL, NULL,
	    0) == 0)
		return (true);
	atf_tc_skip("DEFERRED_TEST_KERNEL_TIER: needs the channel(4) "
	    "test hooks of a test kernel (GENERIC-TEST, options "
	    "CHAN_TEST_HOOKS)");
	return (false);
}

ATF_TC(gc_concurrent_free_pending);
ATF_TC_HEAD(gc_concurrent_free_pending, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(gc_concurrent_free_pending, tc)
{
	u_int base;
	int L[2], E[2], c, pp[2], fds[2];

	gc_hold_present();
	base = inflight();
	ATF_REQUIRE(chan_listen(L, 0, 0, 1) == 0);
	c = chan_connect(L[1], 0);
	ATF_REQUIRE(c >= 0);
	pair(E);
	ATF_REQUIRE(pipe(pp) == 0);
	ATF_REQUIRE(send_fds(E[1], "p", &pp[1], 1) == 0);
	fds[0] = L[0];
	fds[1] = E[0];
	ATF_REQUIRE(send_fds(c, "L", fds, 2) == 0);
	close(pp[1]);
	close(E[0]);
	close(E[1]);
	close(L[0]);
	close(L[1]);
	hook("debug.chan.test_gc_hold", 1);
	force_pass();
	hook("debug.chan.test_gc_wait", 1);
	/* Frees the pending server end, its queue with L and E, here. */
	close(c);
	hook("debug.chan.test_gc_release", 1);
	wait_eof(pp[0]);
	close(pp[0]);
	ATF_CHECK_EQ(base, inflight());
}

/*
 * 1b: a parked call's kept reply carries end X (a pipe in its queue); the
 * call's end E is carried only in its own queue.  While the pass is held,
 * the caller exits, which frees the record and its reply.
 */
ATF_TC(gc_concurrent_free_parked);
ATF_TC_HEAD(gc_concurrent_free_parked, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(gc_concurrent_free_parked, tc)
{
	struct chan_msg m;
	char buf[64], big[64], c;
	u_int base;
	pid_t pid;
	int E[2], X[2], pp[2], g[2], st[2], status;

	gc_hold_present();
	base = inflight();
	pair(E);
	pair(X);
	ATF_REQUIRE(pipe(pp) == 0);
	ATF_REQUIRE(pipe(g) == 0);
	ATF_REQUIRE(pipe(st) == 0);
	ATF_REQUIRE(send_fds(X[1], "p", &pp[1], 1) == 0);
	close(pp[1]);
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		struct chan_msg req, rep;
		char rb[4];
		int e;

		close(g[1]);
		close(st[0]);
		close(pp[0]);
		close(E[1]);
		close(X[0]);
		close(X[1]);
		memset(&req, 0, sizeof(req));
		req.cm_data = __DECONST(char *, "q");
		req.cm_len = 1;
		memset(&rep, 0, sizeof(rep));
		rep.cm_data = rb;
		rep.cm_len = sizeof(rb);
		/* The reply is larger: EMSGSIZE, parked, the reply kept. */
		e = chan_call(E[0], &req, &rep, 0, NULL) == 0 ? 0 : errno;
		close(E[0]);
		if (write(st[1], &e, sizeof(e)) != sizeof(e))
			_exit(1);
		(void)read(g[0], &c, 1);
		_exit(0);
	}
	close(g[0]);
	close(st[1]);
	memset(&m, 0, sizeof(m));
	m.cm_data = buf;
	m.cm_len = sizeof(buf);
	ATF_REQUIRE(chan_recv(E[1], &m, 0, NULL) == 0);
	memset(big, 'z', sizeof(big));
	m.cm_data = big;
	m.cm_len = sizeof(big);
	m.cm_fds = &X[0];
	m.cm_nfds = 1;
	ATF_REQUIRE_MSG(chan_send(E[1], &m, CHAN_REPLY, NULL) == 0,
	    "reply: %s", strerror(errno));
	{
		int e;

		ATF_REQUIRE_EQ((ssize_t)sizeof(e), read(st[0], &e,
		    sizeof(e)));
		ATF_REQUIRE_EQ_MSG(EMSGSIZE, e, "call: %s", strerror(e));
	}
	/* E[0] only in its own queue; X[0] only in the kept reply. */
	ATF_REQUIRE(send_fds(E[1], "e", &E[0], 1) == 0);
	close(E[0]);
	close(E[1]);
	close(X[0]);
	close(X[1]);
	hook("debug.chan.test_gc_hold", 1);
	force_pass();
	hook("debug.chan.test_gc_wait", 1);
	/* The caller exits: its parked record and the reply go. */
	ATF_REQUIRE_EQ(1, write(g[1], "g", 1));
	ATF_REQUIRE_EQ(pid, waitpid(pid, &status, 0));
	ATF_CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	hook("debug.chan.test_gc_release", 1);
	wait_eof(pp[0]);
	close(pp[0]);
	close(g[1]);
	close(st[0]);
	ATF_CHECK_EQ(base, inflight());
}

/*
 * A channel end whose last reference is a unix(4) message, with messages
 * in its own queue, discarded unread: the socket's close disposes of its
 * buffer and closes the end without a thread (closef_nothread(), from the
 * deferred list), and the end's queue is freed.  The end's peer sees it
 * gone; a pipe riding in its queue reaches EOF.
 */
ATF_TC(gc_unix_discard_end_with_queue);
ATF_TC_HEAD(gc_unix_discard_end_with_queue, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(gc_unix_discard_end_with_queue, tc)
{
	int s[2], P[2], pp[2];

	ATF_REQUIRE(socketpair(PF_UNIX, SOCK_STREAM, 0, s) == 0);
	pair(P);
	ATF_REQUIRE(pipe(pp) == 0);
	/* The pipe in P[0]'s queue; P[0] in s[1]'s buffer. */
	ATF_REQUIRE(send_fds(P[1], "p", &pp[1], 1) == 0);
	close(pp[1]);
	send_scm(s[0], &P[0], 1);
	close(P[0]);
	/* s[1] goes unread: its buffer's rights are discarded. */
	close(s[1]);
	wait_peer_gone(P[1]);
	wait_eof(pp[0]);
	close(pp[0]);
	close(P[1]);
	close(s[0]);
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
	ATF_TP_ADD_TC(tp, gc_cross_guard_socket_in_held_end);
	ATF_TP_ADD_TC(tp, gc_cross_guard_end_in_held_socket);
	ATF_TP_ADD_TC(tp, gc_unix_free_paths_channel_end);
	ATF_TP_ADD_TC(tp, gc_cross_dgram_peek_cycle);
	ATF_TP_ADD_TC(tp, gc_unix_recv_close_race);
	ATF_TP_ADD_TC(tp, gc_concurrent_free_pending);
	ATF_TP_ADD_TC(tp, gc_concurrent_free_parked);
	ATF_TP_ADD_TC(tp, gc_unix_discard_end_with_queue);
	return (atf_no_error());
}
