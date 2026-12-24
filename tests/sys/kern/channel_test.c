/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

/*
 * channel(4), slice S1 of channel-ipc-promotion.md: the regression pins
 * R1-R15 of tests/sys/mac_capability/channel_contract_test.c on the new
 * calls, readiness, the wait and deadline rules, call records (every row
 * of the entry table of 5.4 rule 4), bounds and charges, frees,
 * listeners, Capsicum and procstat(1).
 *
 * A step that needs a thread asleep in a channel wait waits for the
 * chan:::wait-start probe (chan_watch.h); counts come from SDT probes.
 * dtraceall is preloaded by the runs (vm-provider.sh LOADER_EXTRA).
 * Nothing sleeps or retries.
 */

#include <sys/param.h>
#include <sys/capsicum.h>
#include <sys/channel.h>
#include <sys/event.h>
#include <sys/filio.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/procdesc.h>
#include <sys/resource.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/user.h>
#include <sys/wait.h>

#include <bsm/libbsm.h>

#include <dev/mac_capability/mac_capability_capprotect_proto.h>
#include <dev/mac_capability/mac_capability_ioctl.h>

#include <atf-c.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <mqueue.h>
#include <poll.h>
#include <pthread.h>
#include <pthread_np.h>
#include <setjmp.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "chan_watch.h"

/* The charge of a message (sys_channel.c, CHAN_KMSG_CHARGE). */
static u_int
max_charge(void)
{
	u_int v;
	size_t len = sizeof(v);

	ATF_REQUIRE(sysctlbyname("kern.ipc.chan.max_charge", &v, &len, NULL,
	    0) == 0);
	return (v);
}

static u_int
recvspace(void)
{
	u_int v;
	size_t len = sizeof(v);

	ATF_REQUIRE(sysctlbyname("kern.ipc.chan.recvspace", &v, &len, NULL,
	    0) == 0);
	return (v);
}

static void
pair(int fds[2])
{
	ATF_REQUIRE_MSG(chan_pair(fds, CHAN_CLOEXEC, -1) == 0,
	    "chan_pair: %s", strerror(errno));
}

/* The errno of a call that must fail, or 0. */
static int
fails(int rv)
{
	return (rv == -1 ? errno : 0);
}

static void
wait_child(pid_t pid)
{
	int status;

	ATF_REQUIRE_EQ(pid, waitpid(pid, &status, 0));
	ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "child %d: status %#x", (int)pid, status);
}

static void
msg_init(struct chan_msg *m, void *data, size_t len, int *fds, u_int nfds)
{
	memset(m, 0, sizeof(*m));
	m->cm_data = data;
	m->cm_len = len;
	m->cm_fds = fds;
	m->cm_nfds = nfds;
}

/* Send len bytes of data with nfds descriptors. */
static int
send_fds(int fd, const void *data, size_t len, int *fds, u_int nfds,
    int flags)
{
	struct chan_msg m;

	msg_init(&m, __DECONST(void *, data), len, fds, nfds);
	return (chan_send(fd, &m, flags, NULL));
}

static int
send_str(int fd, const char *s)
{
	return (send_fds(fd, s, strlen(s), NULL, 0, 0));
}

/* Receive into buf (cap bytes) and fds (fdcap); lengths in *lenp, *nfdp. */
static int
recv_fds(int fd, void *buf, size_t cap, int *fds, u_int fdcap, size_t *lenp,
    u_int *nfdp, int flags)
{
	struct chan_msg m;
	int rv;

	msg_init(&m, buf, cap, fds, fdcap);
	rv = chan_recv(fd, &m, flags, NULL);
	if (lenp != NULL)
		*lenp = m.cm_len;
	if (nfdp != NULL)
		*nfdp = m.cm_nfds;
	return (rv);
}

/* Receive a short string, which must arrive whole. */
static void
recv_str(int fd, char *buf, size_t cap)
{
	size_t len;

	ATF_REQUIRE_MSG(recv_fds(fd, buf, cap - 1, NULL, 0, &len, NULL,
	    0) == 0, "chan_recv: %s", strerror(errno));
	buf[len] = '\0';
}

static void
set_nonblock(int fd)
{
	ATF_REQUIRE(fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK) == 0);
}

/* An absolute CLOCK_MONOTONIC deadline ms milliseconds from now. */
static struct timespec
deadline_ms(long ms)
{
	struct timespec ts;

	ATF_REQUIRE(clock_gettime(CLOCK_MONOTONIC, &ts) == 0);
	ts.tv_sec += ms / 1000;
	ts.tv_nsec += (ms % 1000) * 1000000;
	if (ts.tv_nsec >= 1000000000) {
		ts.tv_sec++;
		ts.tv_nsec -= 1000000000;
	}
	return (ts);
}

static long
self_tid(void)
{
	return (pthread_getthreadid_np());
}

static void
nop_handler(int sig __unused)
{
}

static void
catch_signal(int sig, bool restart)
{
	struct sigaction sa;

	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = nop_handler;
	sa.sa_flags = restart ? SA_RESTART : 0;
	sigemptyset(&sa.sa_mask);
	ATF_REQUIRE(sigaction(sig, &sa, NULL) == 0);
}

/* The number of messages queued on fd's end (CHAN_CTL_INFO). */
static u_int
queued(int fd)
{
	struct chan_info ci;

	ATF_REQUIRE(chan_ctl(fd, CHAN_CTL_INFO, &ci) == 0);
	return (ci.ci_rcv_msgs);
}

/*
 * R1.  1000 messages arrive in the order sent, each with the descriptors
 * it carried.  The receiver is a child; the sender waits for room as the
 * bound needs.
 */
ATF_TC_WITHOUT_HEAD(r1_fifo_with_descriptors);
ATF_TC_BODY(r1_fifo_with_descriptors, tc)
{
	int P[2], pfd[2], got[2], i, v;
	u_int nfds;
	size_t len;
	pid_t pid;
	char c;

	pair(P);
	ATF_REQUIRE(pipe(pfd) == 0);
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		close(P[0]);
		for (i = 0; i < 1000; i++) {
			if (recv_fds(P[1], &v, sizeof(v), got, 2, &len, &nfds,
			    0) != 0)
				_exit(1);
			if (len != sizeof(v) || v != i)
				_exit(2);
			if (nfds != (i % 2 == 0 ? 1u : 0u))
				_exit(3);
			if (nfds == 1) {
				if (write(pfd[1], "x", 1) != 1 ||
				    read(got[0], &c, 1) != 1 || c != 'x')
					_exit(4);
				close(got[0]);
			}
		}
		_exit(0);
	}
	for (i = 0; i < 1000; i++) {
		v = i;
		ATF_REQUIRE_MSG(send_fds(P[0], &v, sizeof(v),
		    i % 2 == 0 ? &pfd[0] : NULL, i % 2 == 0 ? 1 : 0, 0) == 0,
		    "send %d: %s", i, strerror(errno));
	}
	wait_child(pid);
	close(P[0]);
	close(P[1]);
}

/*
 * R2 and R14.  Everything sent before the peer went away is read, then a
 * receive gives ECONNRESET, also one that was waiting when it closed.
 */
ATF_TC_WITHOUT_HEAD(r2_r14_peer_close);
ATF_TC_BODY(r2_r14_peer_close, tc)
{
	char buf[16];
	int P[2];

	pair(P);
	ATF_REQUIRE(send_str(P[0], "a") == 0);
	ATF_REQUIRE(send_str(P[0], "b") == 0);
	close(P[0]);
	recv_str(P[1], buf, sizeof(buf));
	ATF_CHECK_STREQ("a", buf);
	recv_str(P[1], buf, sizeof(buf));
	ATF_CHECK_STREQ("b", buf);
	ATF_CHECK_EQ(ECONNRESET, fails(recv_fds(P[1], buf, sizeof(buf), NULL,
	    0, NULL, NULL, 0)));
	ATF_CHECK_EQ(ECONNRESET, fails(recv_fds(P[1], buf, sizeof(buf), NULL,
	    0, NULL, NULL, 0)));
	/* Peer death is one errno: the send too (dev: EPIPE, P0.2). */
	ATF_CHECK_EQ(ECONNRESET, fails(send_str(P[1], "c")));
	close(P[1]);
}

struct waiter {
	int		fd;
	long		tid;
	int		error;
	pthread_t	thr;
};

static void *
recv_waiter(void *arg)
{
	struct waiter *w = arg;
	char buf[8];

	w->tid = self_tid();
	w->error = fails(recv_fds(w->fd, buf, sizeof(buf), NULL, 0, NULL,
	    NULL, 0));
	return (NULL);
}

ATF_TC_WITHOUT_HEAD(r14_waiting_recv_econnreset);
ATF_TC_BODY(r14_waiting_recv_econnreset, tc)
{
	struct chan_watch cw;
	struct waiter w;
	int P[2];

	pair(P);
	chan_watch_start(&cw);
	memset(&w, 0, sizeof(w));
	w.fd = P[1];
	w.tid = -1;
	ATF_REQUIRE(pthread_create(&w.thr, NULL, recv_waiter, &w) == 0);
	/* The tid is only known in the thread: wait for any 'r' wait. */
	{
		char line[128];
		long t;
		long long end;
		int k;

		for (;;) {
			ATF_REQUIRE(fgets(line, sizeof(line), cw.out) != NULL);
			if (sscanf(line, "W %ld %lld %d", &t, &end, &k) == 3 &&
			    k == 'r')
				break;
		}
	}
	close(P[0]);
	ATF_REQUIRE(pthread_join(w.thr, NULL) == 0);
	ATF_CHECK_EQ(ECONNRESET, w.error);
	chan_watch_stop(&cw);
	close(P[1]);
}

/*
 * R3.  A CAP_XFER_NONE descriptor is refused, a CAP_XFER_ONCE one is sent
 * once, and named twice in one message the whole message is refused with
 * nothing consumed.
 */
ATF_TC_WITHOUT_HEAD(r3_transfer_states);
ATF_TC_BODY(r3_transfer_states, tc)
{
	int P[2], pfd[2], two[2], got[2];
	u_int nfds;
	char c;

	pair(P);
	ATF_REQUIRE(pipe(pfd) == 0);
	ATF_REQUIRE(cap_xfer_limit(pfd[0], CAP_XFER_NONE) == 0);
	ATF_CHECK_EQ(ENOTCAPABLE, fails(send_fds(P[0], "n", 1, &pfd[0], 1,
	    0)));
	ATF_CHECK_EQ(0u, queued(P[1]));
	ATF_REQUIRE(cap_xfer_limit(pfd[1], CAP_XFER_ONCE) == 0);
	two[0] = two[1] = pfd[1];
	ATF_CHECK_EQ(ENOTCAPABLE, fails(send_fds(P[0], "t", 1, two, 2, 0)));
	ATF_CHECK_EQ(0u, queued(P[1]));
	/* Nothing was consumed: sent once now, then refused. */
	ATF_REQUIRE(send_fds(P[0], "o", 1, &pfd[1], 1, 0) == 0);
	ATF_CHECK_EQ(ENOTCAPABLE, fails(send_fds(P[0], "o", 1, &pfd[1], 1,
	    0)));
	ATF_REQUIRE(recv_fds(P[1], &c, 1, got, 2, NULL, &nfds, 0) == 0);
	ATF_REQUIRE_EQ(1u, nfds);
	ATF_CHECK(write(got[0], "y", 1) == 1);
	ATF_CHECK(read(pfd[0], &c, 1) == 1 && c == 'y');
	close(got[0]);
	close(P[0]);
	close(P[1]);
}

/*
 * R4.  An expectation narrows the delivered copy to the rights it names;
 * the sender keeps its own rights.
 */
ATF_TC_WITHOUT_HEAD(r4_spec_narrows_copy_only);
ATF_TC_BODY(r4_spec_narrows_copy_only, tc)
{
	struct chan_fdspec spec;
	struct chan_fdinfo info;
	struct chan_msg m;
	cap_rights_t rights;
	int P[2], pfd[2], got;
	char c;

	pair(P);
	ATF_REQUIRE(pipe(pfd) == 0);
	memset(&spec, 0, sizeof(spec));
	spec.type = CHAN_FD_TYPE_ANY;
	spec.rights = CHAN_FD_RIGHT_READ;
	msg_init(&m, __DECONST(char *, "s"), 1, &pfd[0], 1);
	m.cm_fdspec = &spec;
	ATF_REQUIRE(chan_send(P[0], &m, 0, NULL) == 0);
	msg_init(&m, &c, 1, &got, 1);
	m.cm_fdinfo = &info;
	ATF_REQUIRE(chan_recv(P[1], &m, 0, NULL) == 0);
	ATF_CHECK_EQ((uint32_t)CHAN_FD_TYPE_OTHER, info.type);
	ATF_CHECK_EQ(CHAN_FD_RIGHT_READ | CHAN_FD_RIGHTS_EXACT, info.rights);
	ATF_REQUIRE(cap_rights_get(got, &rights) == 0);
	ATF_CHECK(cap_rights_is_set(&rights, CAP_READ));
	ATF_CHECK(!cap_rights_is_set(&rights, CAP_FSTAT));
	ATF_REQUIRE(cap_rights_get(pfd[0], &rights) == 0);
	ATF_CHECK(cap_rights_is_set(&rights, CAP_FSTAT));
	/* A type expectation that the descriptor does not meet. */
	spec.type = CHAN_FD_TYPE_SOCKET;
	spec.rights = 0;
	msg_init(&m, __DECONST(char *, "s"), 1, &pfd[0], 1);
	m.cm_fdspec = &spec;
	ATF_CHECK_EQ(EFTYPE, fails(chan_send(P[0], &m, 0, NULL)));
	close(got);
	close(P[0]);
	close(P[1]);
}

/*
 * R5.  CHAN_MOVE closes the sender's descriptors only once the message is
 * accepted: a refused send leaves them open.
 */
ATF_TC_WITHOUT_HEAD(r5_move_closes_on_acceptance);
ATF_TC_BODY(r5_move_closes_on_acceptance, tc)
{
	int P[2], pfd[2];

	pair(P);
	ATF_REQUIRE(pipe(pfd) == 0);
	close(P[1]);
	ATF_CHECK_EQ(ECONNRESET, fails(send_fds(P[0], "m", 1, &pfd[0], 1,
	    CHAN_MOVE)));
	ATF_CHECK(fcntl(pfd[0], F_GETFD) != -1);
	close(P[0]);
	pair(P);
	ATF_REQUIRE(send_fds(P[0], "m", 1, &pfd[0], 1, CHAN_MOVE) == 0);
	ATF_CHECK_EQ(EBADF, fails(fcntl(pfd[0], F_GETFD)));
	close(P[0]);
	close(P[1]);
}

/*
 * R6.  A receive whose buffers are too small, for the payload or for the
 * descriptors, fails with EMSGSIZE, reports the sizes needed, and leaves
 * the message at the head of the queue.
 */
ATF_TC_WITHOUT_HEAD(r6_emsgsize_reports_sizes);
ATF_TC_BODY(r6_emsgsize_reports_sizes, tc)
{
	char buf[64];
	int P[2], pfd[2], got[2];
	size_t len;
	u_int nfds;

	pair(P);
	ATF_REQUIRE(pipe(pfd) == 0);
	ATF_REQUIRE(send_fds(P[0], "0123456789", 10, pfd, 2, 0) == 0);
	ATF_CHECK_EQ(EMSGSIZE, fails(recv_fds(P[1], buf, 4, got, 2, &len,
	    &nfds, 0)));
	ATF_CHECK_EQ(10u, len);
	ATF_CHECK_EQ(2u, nfds);
	ATF_CHECK_EQ(EMSGSIZE, fails(recv_fds(P[1], buf, sizeof(buf), got, 1,
	    &len, &nfds, 0)));
	ATF_CHECK_EQ(2u, nfds);
	ATF_CHECK_EQ(EMSGSIZE, fails(recv_fds(P[1], buf, sizeof(buf), NULL, 0,
	    &len, &nfds, 0)));
	ATF_CHECK_EQ(1u, queued(P[1]));
	ATF_REQUIRE(recv_fds(P[1], buf, sizeof(buf), got, 2, &len, &nfds,
	    0) == 0);
	ATF_CHECK_EQ(10u, len);
	ATF_CHECK_EQ(2u, nfds);
	ATF_CHECK(memcmp(buf, "0123456789", 10) == 0);
	close(got[0]);
	close(got[1]);
	close(P[0]);
	close(P[1]);
}

/*
 * A peer that answers each request it receives, in a child process:
 * events first ("ev"), then the reply carrying the request's token.
 */
static pid_t
answering_peer(int fd, int count, bool event_first)
{
	struct chan_msg m;
	char buf[64];
	pid_t pid;
	int i;

	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid != 0)
		return (pid);
	for (i = 0; i < count; i++) {
		msg_init(&m, buf, sizeof(buf), NULL, 0);
		if (chan_recv(fd, &m, 0, NULL) != 0)
			_exit(1);
		if ((m.cm_flags & CHAN_RF_REQUEST) == 0)
			_exit(2);
		if (event_first && send_str(fd, "ev") != 0)
			_exit(3);
		buf[m.cm_len] = 'R';
		m.cm_data = buf;
		m.cm_len++;
		m.cm_nfds = 0;
		m.cm_fds = NULL;
		if (chan_send(fd, &m, CHAN_REPLY, NULL) != 0)
			_exit(4);
	}
	_exit(0);
}

static void
call_init(struct chan_msg *req, struct chan_msg *rep, const char *s,
    char *buf, size_t cap)
{
	msg_init(req, __DECONST(char *, s), strlen(s), NULL, 0);
	msg_init(rep, buf, cap, NULL, 0);
}

/*
 * R7.  A call's reply goes to its caller; events stay queued for the
 * ordinary receive.  A reply is never taken for a request.
 */
ATF_TC_WITHOUT_HEAD(r7_call_reply_to_caller);
ATF_TC_BODY(r7_call_reply_to_caller, tc)
{
	struct chan_msg req, rep;
	char buf[64];
	int P[2];
	pid_t pid;

	pair(P);
	pid = answering_peer(P[1], 1, true);
	call_init(&req, &rep, "q", buf, sizeof(buf));
	ATF_REQUIRE_MSG(chan_call(P[0], &req, &rep, 0, NULL) == 0,
	    "chan_call: %s", strerror(errno));
	ATF_CHECK_EQ(2u, rep.cm_len);
	ATF_CHECK(memcmp(buf, "qR", 2) == 0);
	/* Completed: the kernel cleared CHAN_RF_REQUEST. */
	ATF_CHECK_EQ(0u, req.cm_flags & CHAN_RF_REQUEST);
	wait_child(pid);
	/* The event is still queued, and is no reply. */
	msg_init(&rep, buf, sizeof(buf), NULL, 0);
	ATF_REQUIRE(chan_recv(P[0], &rep, 0, NULL) == 0);
	ATF_CHECK_EQ(2u, rep.cm_len);
	ATF_CHECK_EQ(0u, rep.cm_flags & (CHAN_RF_REQUEST | CHAN_RF_REPLY));
	ATF_CHECK_EQ(0u, queued(P[0]));
	close(P[0]);
	close(P[1]);
}

/*
 * Threads that make one channel call each, for the cases below.
 */
struct caller {
	int		fd;
	struct chan_msg	req, rep;
	char		buf[256];
	int		flags;
	int		error;
	long		tid;
	pthread_t	thr;
	struct timespec	*deadline;
};

static void *
caller_main(void *arg)
{
	struct caller *c = arg;

	c->tid = self_tid();
	c->error = fails(chan_call(c->fd, &c->req, &c->rep, c->flags,
	    c->deadline));
	return (NULL);
}

static void
caller_start(struct caller *c, int fd, const char *s)
{
	memset(c, 0, sizeof(*c));
	c->fd = fd;
	call_init(&c->req, &c->rep, s, c->buf, sizeof(c->buf));
	c->tid = -1;
	ATF_REQUIRE(pthread_create(&c->thr, NULL, caller_main, c) == 0);
}

/* The first wait of `kind' by any thread (its tid is not known yet). */
static long
watch_any(struct chan_watch *cw, int kind)
{
	char line[128];
	long t;
	long long end;
	int k;

	while (fgets(line, sizeof(line), cw->out) != NULL)
		if (sscanf(line, "W %ld %lld %d", &t, &end, &k) == 3 &&
		    k == kind)
			return (t);
	atf_tc_fail("dtrace exited before a '%c' wait", kind);
}

/* Receive one request on fd: its token. */
static uint64_t
take_request(int fd, char *buf, size_t cap, size_t *lenp)
{
	struct chan_msg m;

	msg_init(&m, buf, cap, NULL, 0);
	ATF_REQUIRE_MSG(chan_recv(fd, &m, 0, NULL) == 0, "chan_recv: %s",
	    strerror(errno));
	ATF_REQUIRE((m.cm_flags & CHAN_RF_REQUEST) != 0);
	if (lenp != NULL)
		*lenp = m.cm_len;
	return (m.cm_token);
}

static int
reply_to(int fd, uint64_t token, const char *s)
{
	struct chan_msg m;

	msg_init(&m, __DECONST(char *, s), strlen(s), NULL, 0);
	m.cm_token = token;
	return (chan_send(fd, &m, CHAN_REPLY, NULL));
}

/*
 * Call records 1: the token and CHAN_RF_REQUEST reach the caller's struct
 * before it sleeps (rule 1), the peer sees that token, and the completed
 * call clears the flag (rule 3).
 */
ATF_TC_WITHOUT_HEAD(call_token_before_sleep);
ATF_TC_BODY(call_token_before_sleep, tc)
{
	struct chan_watch cw;
	struct caller c;
	char buf[64];
	uint64_t token;
	int P[2];

	pair(P);
	chan_watch_start(&cw);
	caller_start(&c, P[0], "q1");
	(void)watch_any(&cw, 'c');
	ATF_CHECK((c.req.cm_flags & CHAN_RF_REQUEST) != 0);
	token = take_request(P[1], buf, sizeof(buf), NULL);
	ATF_CHECK_EQ(c.req.cm_token, token);
	ATF_CHECK(token != 0);
	ATF_REQUIRE(reply_to(P[1], token, "a1") == 0);
	ATF_REQUIRE(pthread_join(c.thr, NULL) == 0);
	ATF_CHECK_EQ(0, c.error);
	ATF_CHECK_EQ(0u, c.req.cm_flags & CHAN_RF_REQUEST);
	ATF_CHECK_EQ(2u, c.rep.cm_len);
	/* The struct, reused, starts a fresh call with a new token. */
	caller_start(&c, P[0], "q2");
	ATF_CHECK(take_request(P[1], buf, sizeof(buf), NULL) > token);
	chan_watch_stop(&cw);
	close(P[1]);
	ATF_REQUIRE(pthread_join(c.thr, NULL) == 0);
	ATF_CHECK_EQ(ECONNRESET, c.error);
	ATF_CHECK_EQ(0u, c.req.cm_flags & CHAN_RF_REQUEST);
	close(P[0]);
}

/*
 * R15 and rule 4 row 3: a call interrupted by an SA_RESTART handler is
 * re-run by the kernel and resumes its wait; the peer receives exactly one
 * request (chan:::send of kind request, counted).
 */
ATF_TC_WITHOUT_HEAD(r15_restart_resumes_not_resent);
ATF_TC_BODY(r15_restart_resumes_not_resent, tc)
{
	struct chan_watch cw, cnt;
	struct caller c;
	char buf[64];
	uint64_t token;
	long tid;
	int P[2];

	pair(P);
	catch_signal(SIGUSR1, true);
	chan_watch_dtrace(&cnt,
	    "BEGIN { printf(\"READY\\n\"); }\n"
	    "chan:::send /pid == $1 && arg1 == 2/ { n++; }\n"
	    "syscall::getpgid:entry /pid == $1 && arg0 == 0x7ffffff0/ {\n"
	    "	printf(\"COUNT %d\\n\", n); exit(0); }\n");
	chan_watch_start(&cw);
	caller_start(&c, P[0], "r15");
	tid = watch_any(&cw, 'c');
	ATF_REQUIRE(pthread_kill(c.thr, SIGUSR1) == 0);
	/* The re-run waits again for the same reply. */
	chan_watch_wait(&cw, tid, 'c');
	token = take_request(P[1], buf, sizeof(buf), NULL);
	ATF_REQUIRE(reply_to(P[1], token, "ok") == 0);
	ATF_REQUIRE(pthread_join(c.thr, NULL) == 0);
	ATF_CHECK_EQ(0, c.error);
	ATF_CHECK_EQ(token, c.req.cm_token);
	ATF_CHECK_EQ(0u, queued(P[1]));
	ATF_CHECK_EQ(1, chan_watch_count(&cnt));
	chan_watch_stop(&cw);
	close(P[0]);
	close(P[1]);
}

/*
 * A thread that, once thread `tid' waits for a call's reply, signals the
 * target thread with sig.  Calls whose records must stay with their
 * thread (rule 10) are made by the test's own thread.
 */
struct killer {
	struct chan_watch *cw;
	long		tid;
	pthread_t	target;
	int		sig;
	pthread_t	thr;
};

static void *
killer_main(void *arg)
{
	struct killer *k = arg;

	if (chan_watch_next(k->cw, k->tid, 'c'))
		(void)pthread_kill(k->target, k->sig);
	return (NULL);
}

static void
killer_start(struct killer *k, struct chan_watch *cw, int sig)
{
	k->cw = cw;
	k->tid = self_tid();
	k->target = pthread_self();
	k->sig = sig;
	ATF_REQUIRE(pthread_create(&k->thr, NULL, killer_main, k) == 0);
}

/*
 * R9 and rule 3: a handler without SA_RESTART ends a call's wait with
 * EINTR and the record is parked: the flag stays, and CHAN_CALL_RESUME
 * (rule 4 row 5) gets the reply that came meanwhile; so does a re-call
 * with the flag set and no resume flag (row 3).  A receive interrupted
 * the same way consumes nothing.
 */
ATF_TC_WITHOUT_HEAD(r9_eintr_parks_and_resumes);
ATF_TC_BODY(r9_eintr_parks_and_resumes, tc)
{
	struct chan_watch cw;
	struct chan_msg req, rep;
	struct killer k;
	struct waiter w;
	char buf[64], rbuf[64];
	uint64_t token;
	int P[2];

	pair(P);
	catch_signal(SIGUSR1, false);
	chan_watch_start(&cw);
	call_init(&req, &rep, "r9", rbuf, sizeof(rbuf));
	killer_start(&k, &cw, SIGUSR1);
	ATF_CHECK_EQ(EINTR, fails(chan_call(P[0], &req, &rep, 0, NULL)));
	ATF_REQUIRE(pthread_join(k.thr, NULL) == 0);
	ATF_CHECK((req.cm_flags & CHAN_RF_REQUEST) != 0);
	token = take_request(P[1], buf, sizeof(buf), NULL);
	ATF_CHECK_EQ(token, req.cm_token);
	ATF_REQUIRE(reply_to(P[1], token, "late") == 0);
	ATF_REQUIRE_MSG(chan_call(P[0], &req, &rep, CHAN_CALL_RESUME,
	    NULL) == 0, "resume: %s", strerror(errno));
	ATF_CHECK(rep.cm_len == 4 && memcmp(rbuf, "late", 4) == 0);
	ATF_CHECK_EQ(0u, req.cm_flags & CHAN_RF_REQUEST);
	ATF_CHECK_EQ(0u, queued(P[1]));

	/* Row 3: interrupted again, re-called without CHAN_CALL_RESUME. */
	call_init(&req, &rep, "row3", rbuf, sizeof(rbuf));
	killer_start(&k, &cw, SIGUSR1);
	ATF_CHECK_EQ(EINTR, fails(chan_call(P[0], &req, &rep, 0, NULL)));
	ATF_REQUIRE(pthread_join(k.thr, NULL) == 0);
	token = take_request(P[1], buf, sizeof(buf), NULL);
	ATF_REQUIRE(reply_to(P[1], token, "r3") == 0);
	ATF_CHECK_EQ(0, fails(chan_call(P[0], &req, &rep, 0, NULL)));
	ATF_CHECK(rep.cm_len == 2 && memcmp(rbuf, "r3", 2) == 0);
	ATF_CHECK_EQ(0u, queued(P[1]));

	/* A receive interrupted consumes nothing. */
	memset(&w, 0, sizeof(w));
	w.fd = P[1];
	ATF_REQUIRE(pthread_create(&w.thr, NULL, recv_waiter, &w) == 0);
	(void)watch_any(&cw, 'r');
	ATF_REQUIRE(pthread_kill(w.thr, SIGUSR1) == 0);
	ATF_REQUIRE(pthread_join(w.thr, NULL) == 0);
	ATF_CHECK_EQ(EINTR, w.error);
	ATF_REQUIRE(send_str(P[0], "kept") == 0);
	recv_str(P[1], buf, sizeof(buf));
	ATF_CHECK_STREQ("kept", buf);
	chan_watch_stop(&cw);
	close(P[0]);
	close(P[1]);
}

/*
 * A peer thread for call_entry_table: answers the abandoned call's token
 * and then the new call's, once the test's thread waits again.
 */
struct row2_peer {
	struct chan_watch *cw;
	long		tid;
	int		fd;
	uint64_t	old, token;
	pthread_t	thr;
};

static void *
row2_peer_main(void *arg)
{
	struct row2_peer *r = arg;
	char buf[64];

	if (!chan_watch_next(r->cw, r->tid, 'c'))
		return (NULL);
	r->token = take_request(r->fd, buf, sizeof(buf), NULL);
	(void)reply_to(r->fd, r->old, "old");
	(void)reply_to(r->fd, r->token, "new");
	return (NULL);
}

/*
 * Rule 4, the other rows: a parked struct whose flag the caller cleared
 * is abandoned and a fresh call made (row 2; the old reply is discarded);
 * a flag set with no record is ECANCELED with nothing sent (row 4);
 * resume with no record (row 6) likewise; resume with the flag clear is
 * EINVAL (row 7).
 */
ATF_TC_WITHOUT_HEAD(call_entry_table);
ATF_TC_BODY(call_entry_table, tc)
{
	struct chan_watch cw, cnt;
	struct chan_msg req, rep;
	struct row2_peer r;
	struct killer k;
	char buf[64], rbuf[64];
	int P[2];

	pair(P);
	catch_signal(SIGUSR1, false);
	chan_watch_start(&cw);
	call_init(&req, &rep, "row2", rbuf, sizeof(rbuf));
	killer_start(&k, &cw, SIGUSR1);
	ATF_REQUIRE_EQ(EINTR, fails(chan_call(P[0], &req, &rep, 0, NULL)));
	ATF_REQUIRE(pthread_join(k.thr, NULL) == 0);
	memset(&r, 0, sizeof(r));
	r.old = take_request(P[1], buf, sizeof(buf), NULL);
	r.cw = &cw;
	r.tid = self_tid();
	r.fd = P[1];
	chan_watch_dtrace(&cnt,
	    "BEGIN { printf(\"READY\\n\"); }\n"
	    "chan:::reply-discard /pid == $1/ { n++; }\n"
	    "syscall::getpgid:entry /pid == $1 && arg0 == 0x7ffffff0/ {\n"
	    "	printf(\"COUNT %d\\n\", n); exit(0); }\n");
	ATF_REQUIRE(pthread_create(&r.thr, NULL, row2_peer_main, &r) == 0);
	/* Row 2: the caller clears the flag itself and reuses the struct. */
	req.cm_flags &= ~CHAN_RF_REQUEST;
	ATF_CHECK_EQ(0, fails(chan_call(P[0], &req, &rep, 0, NULL)));
	ATF_REQUIRE(pthread_join(r.thr, NULL) == 0);
	ATF_CHECK(r.token != r.old);
	ATF_CHECK(rep.cm_len == 3 && memcmp(rbuf, "new", 3) == 0);
	ATF_CHECK_EQ(1, chan_watch_count(&cnt));
	ATF_CHECK_EQ(0u, queued(P[0]));
	ATF_CHECK_EQ(0u, queued(P[1]));

	/* Row 4: the flag set by hand, no record: ECANCELED, nothing sent. */
	call_init(&req, &rep, "row4", rbuf, sizeof(rbuf));
	req.cm_flags = CHAN_RF_REQUEST;
	req.cm_token = r.token + 1000;
	ATF_CHECK_EQ(ECANCELED, fails(chan_call(P[0], &req, &rep, 0, NULL)));
	ATF_CHECK_EQ(0u, req.cm_flags & CHAN_RF_REQUEST);
	ATF_CHECK_EQ(0u, queued(P[1]));
	/* Row 6: resume, no record. */
	req.cm_flags = CHAN_RF_REQUEST;
	ATF_CHECK_EQ(ECANCELED, fails(chan_call(P[0], &req, &rep,
	    CHAN_CALL_RESUME, NULL)));
	ATF_CHECK_EQ(0u, req.cm_flags & CHAN_RF_REQUEST);
	/* Row 7: resume with the flag clear. */
	ATF_CHECK_EQ(EINVAL, fails(chan_call(P[0], &req, &rep,
	    CHAN_CALL_RESUME, NULL)));
	ATF_CHECK_EQ(0u, queued(P[1]));
	chan_watch_stop(&cw);
	close(P[0]);
	close(P[1]);
}

/*
 * Rule 5: an SA_RESTART handler that makes its own call (another struct)
 * before the interrupted call re-runs: both complete, and the peer
 * receives exactly two requests.
 */
static int nested_fd;
static struct chan_msg nested_req, nested_rep;
static char nested_buf[64];
static volatile int nested_error = -1;

static void
nested_handler(int sig __unused)
{
	call_init(&nested_req, &nested_rep, "inner", nested_buf,
	    sizeof(nested_buf));
	nested_error = fails(chan_call(nested_fd, &nested_req, &nested_rep, 0,
	    NULL));
}

ATF_TC_WITHOUT_HEAD(call_handler_nested_call);
ATF_TC_BODY(call_handler_nested_call, tc)
{
	struct chan_watch cw;
	struct sigaction sa;
	struct caller c;
	char buf[64];
	uint64_t outer, inner;
	size_t len;
	long tid;
	int P[2];

	pair(P);
	nested_fd = P[0];
	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = nested_handler;
	sa.sa_flags = SA_RESTART;
	sigemptyset(&sa.sa_mask);
	ATF_REQUIRE(sigaction(SIGUSR1, &sa, NULL) == 0);
	chan_watch_start(&cw);
	caller_start(&c, P[0], "outer");
	tid = watch_any(&cw, 'c');
	outer = take_request(P[1], buf, sizeof(buf), &len);
	ATF_CHECK_EQ(5u, len);
	ATF_REQUIRE(pthread_kill(c.thr, SIGUSR1) == 0);
	/* The handler's call waits on the same thread. */
	chan_watch_wait(&cw, tid, 'c');
	inner = take_request(P[1], buf, sizeof(buf), &len);
	ATF_CHECK_EQ(5u, len);
	ATF_CHECK(inner != outer);
	ATF_REQUIRE(reply_to(P[1], inner, "I") == 0);
	/* Then the outer call, re-run, waits again: answer it. */
	chan_watch_wait(&cw, tid, 'c');
	ATF_REQUIRE(reply_to(P[1], outer, "O") == 0);
	ATF_REQUIRE(pthread_join(c.thr, NULL) == 0);
	ATF_CHECK_EQ(0, nested_error);
	ATF_CHECK(nested_rep.cm_len == 1 && nested_buf[0] == 'I');
	ATF_CHECK_EQ(0, c.error);
	ATF_CHECK(c.rep.cm_len == 1 && c.buf[0] == 'O');
	ATF_CHECK_EQ(0u, queued(P[1]));
	chan_watch_stop(&cw);
	close(P[0]);
	close(P[1]);
}

/*
 * Count this process's frees of pairs and of call records from now until
 * chan_free_count() (chan:::pair-free, chan:::call-free): the objects of
 * this case, not the system-wide M_CHANNEL count, which every other user
 * of channels moves.
 */
static void
chan_free_watch(struct chan_watch *w)
{
	chan_watch_dtrace(w,
	    "BEGIN { printf(\"READY\\n\"); }\n"
	    "chan:::pair-free /pid == $1/ { p++; }\n"
	    "chan:::call-free /pid == $1/ { c++; }\n"
	    "syscall::getpgid:entry /pid == $1 && arg0 == 0x7ffffff0/ {\n"
	    "	printf(\"COUNT %d\\n\", p * 100000 + c); exit(0); }\n");
}

/*
 * Wait, from now, until this process has freed at least `calls' call
 * records and `pairs' pairs (chan_frees_wait()).
 */
static void
chan_frees_watch_until(struct chan_watch *w, int calls, int pairs)
{
	char script[512];

	snprintf(script, sizeof(script),
	    "BEGIN { printf(\"READY\\n\"); }\n"
	    "chan:::pair-free /pid == $1/ { p++; }\n"
	    "chan:::call-free /pid == $1/ { c++; }\n"
	    "chan:::pair-free,chan:::call-free\n"
	    "/pid == $1 && c >= %d && p >= %d/ {\n"
	    "	printf(\"FREED\\n\"); exit(0); }\n", calls, pairs);
	chan_watch_dtrace(w, script);
}

static void
chan_frees_wait(struct chan_watch *w)
{
	char line[128];

	while (fgets(line, sizeof(line), w->out) != NULL)
		if (strcmp(line, "FREED\n") == 0) {
			chan_watch_stop(w);
			return;
		}
	atf_tc_fail("dtrace exited before the frees");
}

struct chan_frees {
	long	pairs;
	long	calls;
};

static struct chan_frees
chan_free_count(struct chan_watch *w)
{
	struct chan_frees f;
	long n;

	n = chan_watch_count(w);
	ATF_REQUIRE(n >= 0);
	f.pairs = n / 100000;
	f.calls = n % 100000;
	return (f);
}

/*
 * Rule 6 and rule 10: a parked call cancelled with CHAN_CTL_CANCEL resumes
 * with ECANCELED; one whose end is closed while it is parked too, and its
 * record, reply and pair are freed (chan:::call-free, chan:::pair-free).
 */
ATF_TC_WITHOUT_HEAD(call_cancel_and_closed_end);
ATF_TC_BODY(call_cancel_and_closed_end, tc)
{
	struct chan_watch cw;
	struct chan_watch fw;
	struct chan_frees fr;
	struct chan_msg req, rep;
	struct killer k;
	char buf[64], rbuf[64];
	uint64_t token;
	int P[2];

	catch_signal(SIGUSR1, false);
	chan_watch_start(&cw);
	pair(P);
	call_init(&req, &rep, "c", rbuf, sizeof(rbuf));
	killer_start(&k, &cw, SIGUSR1);
	ATF_REQUIRE_EQ(EINTR, fails(chan_call(P[0], &req, &rep, 0, NULL)));
	ATF_REQUIRE(pthread_join(k.thr, NULL) == 0);
	token = req.cm_token;
	ATF_CHECK_EQ(ENOENT, fails(chan_ctl(P[0], CHAN_CTL_CANCEL,
	    &(uint64_t){ token + 1 })));
	ATF_REQUIRE(chan_ctl(P[0], CHAN_CTL_CANCEL, &token) == 0);
	ATF_CHECK_EQ(ECANCELED, fails(chan_call(P[0], &req, &rep,
	    CHAN_CALL_RESUME, NULL)));
	ATF_CHECK_EQ(0u, req.cm_flags & CHAN_RF_REQUEST);
	(void)take_request(P[1], buf, sizeof(buf), NULL);

	/* Parked, then its end closed: the reply that came is freed too. */
	call_init(&req, &rep, "d", rbuf, sizeof(rbuf));
	killer_start(&k, &cw, SIGUSR1);
	ATF_REQUIRE_EQ(EINTR, fails(chan_call(P[0], &req, &rep, 0, NULL)));
	ATF_REQUIRE(pthread_join(k.thr, NULL) == 0);
	token = take_request(P[1], buf, sizeof(buf), NULL);
	ATF_REQUIRE(reply_to(P[1], token, "kept") == 0);
	chan_free_watch(&fw);
	close(P[0]);
	close(P[1]);
	/* The record holds the pair until this thread's next call. */
	fr = chan_free_count(&fw);
	ATF_CHECK_EQ(0, fr.pairs);
	ATF_CHECK_EQ(0, fr.calls);
	chan_free_watch(&fw);
	ATF_CHECK_EQ(ECANCELED, fails(chan_call(-1, &req, &rep,
	    CHAN_CALL_RESUME, NULL)));
	ATF_CHECK_EQ(0u, req.cm_flags & CHAN_RF_REQUEST);
	fr = chan_free_count(&fw);
	ATF_CHECK_EQ(1, fr.pairs);
	ATF_CHECK_EQ(1, fr.calls);
	chan_watch_stop(&cw);
}

/*
 * Rule 11: two libraries' parked calls on one thread (two structs) are
 * independent: each resumes to its own reply, in any order.
 */
ATF_TC_WITHOUT_HEAD(call_two_parked_independent);
ATF_TC_BODY(call_two_parked_independent, tc)
{
	struct chan_watch cw;
	struct chan_msg reqa, repa, reqb, repb;
	struct killer k;
	char buf[64], abuf[64], bbuf[64];
	uint64_t ta, tb;
	int P[2];

	pair(P);
	catch_signal(SIGUSR1, false);
	chan_watch_start(&cw);
	call_init(&reqa, &repa, "A", abuf, sizeof(abuf));
	killer_start(&k, &cw, SIGUSR1);
	ATF_REQUIRE_EQ(EINTR, fails(chan_call(P[0], &reqa, &repa, 0, NULL)));
	ATF_REQUIRE(pthread_join(k.thr, NULL) == 0);
	call_init(&reqb, &repb, "B", bbuf, sizeof(bbuf));
	killer_start(&k, &cw, SIGUSR1);
	ATF_REQUIRE_EQ(EINTR, fails(chan_call(P[0], &reqb, &repb, 0, NULL)));
	ATF_REQUIRE(pthread_join(k.thr, NULL) == 0);
	ta = take_request(P[1], buf, sizeof(buf), NULL);
	tb = take_request(P[1], buf, sizeof(buf), NULL);
	ATF_CHECK_EQ(ta, reqa.cm_token);
	ATF_CHECK_EQ(tb, reqb.cm_token);
	ATF_REQUIRE(reply_to(P[1], tb, "bb") == 0);
	ATF_REQUIRE(reply_to(P[1], ta, "aaa") == 0);
	ATF_CHECK_EQ(0, fails(chan_call(P[0], &reqb, &repb, CHAN_CALL_RESUME,
	    NULL)));
	ATF_CHECK(repb.cm_len == 2 && memcmp(bbuf, "bb", 2) == 0);
	ATF_CHECK_EQ(0, fails(chan_call(P[0], &reqa, &repa, CHAN_CALL_RESUME,
	    NULL)));
	ATF_CHECK(repa.cm_len == 3 && memcmp(abuf, "aaa", 3) == 0);
	chan_watch_stop(&cw);
	close(P[0]);
	close(P[1]);
}

/*
 * Rule 5 and 10: a handler that leaves by siglongjmp() leaves its record
 * parked; the thread's exit frees it (chan:::call-free; the pair goes
 * once the ends are closed, chan:::pair-free), and its late reply finds no
 * record.  pthread_join() returns before the thread's kernel
 * exit, so the case waits for the frees.
 */
static sigjmp_buf jump_env;
static struct killer jump_killer;

static void
jump_handler(int sig __unused)
{
	siglongjmp(jump_env, 1);
}

struct jumper {
	int		fd;
	uint64_t	token;
	int		error;
	struct chan_watch *cw;
	pthread_t	thr;
};

static void *
jumper_main(void *arg)
{
	struct jumper *j = arg;
	static struct chan_msg req, rep;
	static char rbuf[16];

	call_init(&req, &rep, "j", rbuf, sizeof(rbuf));
	j->error = -1;
	killer_start(&jump_killer, j->cw, SIGUSR1);
	if (sigsetjmp(jump_env, 1) == 0)
		j->error = fails(chan_call(j->fd, &req, &rep, 0, NULL));
	(void)pthread_join(jump_killer.thr, NULL);
	j->token = req.cm_token;
	return (NULL);
}

ATF_TC_WITHOUT_HEAD(call_siglongjmp_thread_exit);
ATF_TC_BODY(call_siglongjmp_thread_exit, tc)
{
	struct chan_watch cw, cnt;
	struct chan_watch fw;
	struct sigaction sa;
	struct jumper j;
	char buf[64];
	uint64_t token;
	int P[2];

	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = jump_handler;
	sigemptyset(&sa.sa_mask);
	ATF_REQUIRE(sigaction(SIGUSR1, &sa, NULL) == 0);
	chan_watch_start(&cw);
	pair(P);
	chan_frees_watch_until(&fw, 1, 1);
	memset(&j, 0, sizeof(j));
	j.fd = P[0];
	j.cw = &cw;
	ATF_REQUIRE(pthread_create(&j.thr, NULL, jumper_main, &j) == 0);
	ATF_REQUIRE(pthread_join(j.thr, NULL) == 0);
	/* The call never returned: the handler jumped out of it. */
	ATF_CHECK_EQ(-1, j.error);
	token = take_request(P[1], buf, sizeof(buf), NULL);
	ATF_CHECK_EQ(j.token, token);
	chan_watch_dtrace(&cnt,
	    "BEGIN { printf(\"READY\\n\"); }\n"
	    "chan:::reply-discard /pid == $1/ { n++; }\n"
	    "syscall::getpgid:entry /pid == $1 && arg0 == 0x7ffffff0/ {\n"
	    "	printf(\"COUNT %d\\n\", n); exit(0); }\n");
	ATF_REQUIRE(reply_to(P[1], token, "late") == 0);
	ATF_CHECK_EQ(1, chan_watch_count(&cnt));
	close(P[0]);
	close(P[1]);
	/*
	 * The thread's exit frees its record and, with the closes, the pair.
	 * pthread_join() returns as the thread leaves user space, before its
	 * kernel exit (chan_thread_exit()): wait for the frees themselves.
	 */
	chan_frees_wait(&fw);
	chan_watch_stop(&cw);
}

/*
 * Rule 3: a call whose deadline passes ends with ETIMEDOUT, the flag
 * cleared and the record gone; the reply that comes later is discarded
 * (chan:::reply-discard) and never queued.
 */
ATF_TC_WITHOUT_HEAD(call_timeout_late_reply_discarded);
ATF_TC_BODY(call_timeout_late_reply_discarded, tc)
{
	struct chan_watch cnt;
	struct chan_msg req, rep;
	struct timespec past;
	char buf[64], rbuf[64];
	uint64_t token;
	int P[2];

	pair(P);
	call_init(&req, &rep, "t", rbuf, sizeof(rbuf));
	ATF_REQUIRE(clock_gettime(CLOCK_MONOTONIC, &past) == 0);
	ATF_CHECK_EQ(ETIMEDOUT, fails(chan_call(P[0], &req, &rep, 0, &past)));
	ATF_CHECK_EQ(0u, req.cm_flags & CHAN_RF_REQUEST);
	token = take_request(P[1], buf, sizeof(buf), NULL);
	chan_watch_dtrace(&cnt,
	    "BEGIN { printf(\"READY\\n\"); }\n"
	    "chan:::reply-discard /pid == $1/ { n++; }\n"
	    "syscall::getpgid:entry /pid == $1 && arg0 == 0x7ffffff0/ {\n"
	    "	printf(\"COUNT %d\\n\", n); exit(0); }\n");
	ATF_REQUIRE(reply_to(P[1], token, "late") == 0);
	ATF_CHECK_EQ(1, chan_watch_count(&cnt));
	ATF_CHECK_EQ(0u, queued(P[0]));
	/* A reply to a token nobody holds is discarded the same way. */
	ATF_REQUIRE(reply_to(P[1], token + 77, "none") == 0);
	ATF_CHECK_EQ(0u, queued(P[0]));
	close(P[0]);
	close(P[1]);
}

/*
 * Rule 7 (N4): a reply larger than the caller's buffers ends the call with
 * EMSGSIZE and the sizes; it stays in the record, and CHAN_CALL_RESUME
 * with larger buffers gets it whole, descriptors included.
 */
ATF_TC_WITHOUT_HEAD(call_oversized_reply_resume);
ATF_TC_BODY(call_oversized_reply_resume, tc)
{
	struct chan_msg req, rep, m;
	char big[200], rbuf[200], buf[64];
	int P[2], pfd[2], got[2];
	pid_t pid;
	char c;

	pair(P);
	ATF_REQUIRE(pipe(pfd) == 0);
	memset(big, 'z', sizeof(big));
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		msg_init(&m, buf, sizeof(buf), NULL, 0);
		if (chan_recv(P[1], &m, 0, NULL) != 0)
			_exit(1);
		m.cm_data = big;
		m.cm_len = sizeof(big);
		m.cm_fds = pfd;
		m.cm_nfds = 2;
		_exit(chan_send(P[1], &m, CHAN_REPLY, NULL) == 0 ? 0 : 2);
	}
	call_init(&req, &rep, "big", rbuf, 4);
	rep.cm_fds = got;
	rep.cm_nfds = 1;
	ATF_CHECK_EQ(EMSGSIZE, fails(chan_call(P[0], &req, &rep, 0, NULL)));
	ATF_CHECK_EQ(sizeof(big), rep.cm_len);
	ATF_CHECK_EQ(2u, rep.cm_nfds);
	ATF_CHECK((req.cm_flags & CHAN_RF_REQUEST) != 0);
	wait_child(pid);
	rep.cm_data = rbuf;
	rep.cm_len = sizeof(rbuf);
	rep.cm_fds = got;
	rep.cm_nfds = 2;
	ATF_REQUIRE_MSG(chan_call(P[0], &req, &rep, CHAN_CALL_RESUME,
	    NULL) == 0, "resume: %s", strerror(errno));
	ATF_CHECK(rep.cm_len == sizeof(big) &&
	    memcmp(rbuf, big, sizeof(big)) == 0);
	ATF_REQUIRE_EQ(2u, rep.cm_nfds);
	ATF_CHECK(write(got[1], "q", 1) == 1);
	ATF_CHECK(read(got[0], &c, 1) == 1 && c == 'q');
	close(got[0]);
	close(got[1]);
	close(P[0]);
	close(P[1]);
}

/*
 * Charges against RLIMIT_SBSIZE run in a child under a uid of its own, so
 * that nothing else's socket buffers count (ui_sbsize is per uid).
 */
#define	CHARGE_UID	65531

static void
child_uid(void)
{
	if (setgid(CHARGE_UID) != 0 || setuid(CHARGE_UID) != 0)
		_exit(100);
}

/* The soft limit only: the child cannot raise a lowered hard limit. */
static void
child_sbsize(rlim_t v)
{
	struct rlimit rl;

	if (getrlimit(RLIMIT_SBSIZE, &rl) != 0)
		_exit(101);
	rl.rlim_cur = v;
	if (setrlimit(RLIMIT_SBSIZE, &rl) != 0)
		_exit(102);
}

/*
 * 5.3: each end's bound is reserved against the creator's RLIMIT_SBSIZE:
 * a pair needs two bounds, ENOBUFS otherwise (as socketpair(2)).
 */
ATF_TC(bound_reserved_enobufs);
ATF_TC_HEAD(bound_reserved_enobufs, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(bound_reserved_enobufs, tc)
{
	u_int hiwat;
	pid_t pid;
	int P[2];

	hiwat = recvspace();
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		child_uid();
		child_sbsize(2 * (rlim_t)hiwat - 1);
		if (chan_pair(P, 0, -1) != -1 || errno != ENOBUFS)
			_exit(1);
		child_sbsize(2 * (rlim_t)hiwat);
		if (chan_pair(P, 0, -1) != 0)
			_exit(2);
		/* The limit is used up: a second pair is refused. */
		if (chan_pair(P, 0, -1) != -1 || errno != ENOBUFS)
			_exit(3);
		close(P[0]);
		close(P[1]);
		/* Released with the ends. */
		if (chan_pair(P, 0, -1) != 0)
			_exit(4);
		_exit(0);
	}
	wait_child(pid);
}

/*
 * N5: an async request (CHAN_ASYNC_CALL) learns its token, reserves a
 * record's size in the caller end's own bound until its reply comes, and
 * the reply arrives queued as CHAN_RF_REPLY with that token.  Once the
 * reservations fill the bound a further async request is EAGAIN; room
 * returns once a reply is received.
 */
ATF_TC_WITHOUT_HEAD(async_calls_reserve);
ATF_TC_BODY(async_calls_reserve, tc)
{
	struct chan_msg m;
	struct chan_info ci;
	char buf[64];
	uint64_t first, token;
	u_int n;
	int P[2];

	pair(P);
	set_nonblock(P[0]);
	msg_init(&m, __DECONST(char *, "a"), 1, NULL, 0);
	ATF_REQUIRE(chan_send(P[0], &m, CHAN_ASYNC_CALL, NULL) == 0);
	first = m.cm_token;
	ATF_CHECK(first != 0);
	token = take_request(P[1], buf, sizeof(buf), NULL);
	ATF_CHECK_EQ(first, token);
	ATF_REQUIRE(chan_ctl(P[0], CHAN_CTL_INFO, &ci) == 0);
	ATF_CHECK(ci.ci_rcv_bytes > 0);
	ATF_CHECK_EQ(0u, ci.ci_rcv_msgs);
	ATF_REQUIRE(reply_to(P[1], token, "r") == 0);
	msg_init(&m, buf, sizeof(buf), NULL, 0);
	ATF_REQUIRE(chan_recv(P[0], &m, 0, NULL) == 0);
	ATF_CHECK_EQ((uint32_t)(CHAN_RF_REPLY | CHAN_RF_EMPTY), m.cm_flags);
	ATF_CHECK_EQ(first, m.cm_token);
	ATF_REQUIRE(chan_ctl(P[0], CHAN_CTL_INFO, &ci) == 0);
	ATF_CHECK_EQ(0u, ci.ci_rcv_bytes);

	/* Fill the reservations; the peer takes each request at once. */
	for (n = 0;; n++) {
		ATF_REQUIRE(n < recvspace());
		msg_init(&m, __DECONST(char *, "f"), 1, NULL, 0);
		if (chan_send(P[0], &m, CHAN_ASYNC_CALL, NULL) != 0)
			break;
		token = take_request(P[1], buf, sizeof(buf), NULL);
	}
	ATF_CHECK_EQ(EAGAIN, errno);
	ATF_CHECK(n > 0);
	ATF_CHECK_EQ(0u, queued(P[1]));
	/* A reply queued does not make room; receiving it does. */
	ATF_REQUIRE(reply_to(P[1], token, "r") == 0);
	msg_init(&m, __DECONST(char *, "g"), 1, NULL, 0);
	ATF_CHECK_EQ(EAGAIN, fails(chan_send(P[0], &m, CHAN_ASYNC_CALL,
	    NULL)));
	msg_init(&m, buf, sizeof(buf), NULL, 0);
	ATF_REQUIRE(chan_recv(P[0], &m, 0, NULL) == 0);
	ATF_CHECK((m.cm_flags & CHAN_RF_REPLY) != 0);
	msg_init(&m, __DECONST(char *, "g"), 1, NULL, 0);
	ATF_CHECK_EQ(0, fails(chan_send(P[0], &m, CHAN_ASYNC_CALL, NULL)));
	/* Cancel releases a reservation too. */
	token = m.cm_token;
	ATF_REQUIRE(chan_ctl(P[0], CHAN_CTL_CANCEL, &token) == 0);
	ATF_CHECK_EQ(ENOENT, fails(chan_ctl(P[0], CHAN_CTL_CANCEL, &token)));
	close(P[0]);
	close(P[1]);
}

/*
 * Rule 8 / N5 (S3 review 1 M1): a CHAN_ASYNC_CALL request that finds the
 * caller end's own bound full fails at once with EAGAIN and sends nothing,
 * with CHAN_WAIT too, as chan_call(2) does: only that end's receives,
 * replies and cancels make the room, and the sender may be its only
 * receiver.  CHAN_WAIT waits for the peer's room only.  A past deadline
 * tells the two apart: a send that would wait fails with ETIMEDOUT.
 */
ATF_TC_WITHOUT_HEAD(async_call_never_waits_for_own_bound);
ATF_TC_BODY(async_call_never_waits_for_own_bound, tc)
{
	const struct timespec past = { 0, 0 };
	struct chan_msg m;
	char buf[64];
	uint64_t token;
	u_int n;
	int P[2];

	pair(P);
	set_nonblock(P[0]);
	/* Fill the reservations; the peer takes each request at once. */
	token = 0;
	for (n = 0;; n++) {
		ATF_REQUIRE(n < recvspace());
		msg_init(&m, __DECONST(char *, "f"), 1, NULL, 0);
		if (chan_send(P[0], &m, CHAN_ASYNC_CALL, NULL) != 0)
			break;
		token = take_request(P[1], buf, sizeof(buf), NULL);
	}
	ATF_REQUIRE_EQ(EAGAIN, errno);
	ATF_REQUIRE(n > 0);
	msg_init(&m, __DECONST(char *, "w"), 1, NULL, 0);
	ATF_CHECK_EQ_MSG(EAGAIN, fails(chan_send(P[0], &m,
	    CHAN_ASYNC_CALL | CHAN_WAIT, &past)),
	    "an async request waited for room in its own bound");
	ATF_CHECK_EQ(0u, queued(P[1]));
	/* Cancelling one record makes the room; the request goes. */
	ATF_REQUIRE(chan_ctl(P[0], CHAN_CTL_CANCEL, &token) == 0);
	msg_init(&m, __DECONST(char *, "w"), 1, NULL, 0);
	ATF_CHECK_EQ(0, fails(chan_send(P[0], &m,
	    CHAN_ASYNC_CALL | CHAN_WAIT, &past)));
	ATF_CHECK_EQ(1u, queued(P[1]));
	close(P[0]);
	close(P[1]);
}

/*
 * 5.3 (N9): only an end accepted as a bootstrap connection may name the
 * credential a pair is charged to (CHAN_IF_BOOTSTRAP; such ends come with
 * the routes of slice S4a, whose channel_inject_test pins the charge
 * itself).  An ordinary end, a listener and another file are refused with
 * EPERM; a bad descriptor with EBADF.
 */
ATF_TC_WITHOUT_HEAD(charge_fd_needs_bootstrap);
ATF_TC_BODY(charge_fd_needs_bootstrap, tc)
{
	int P[2], Q[2], L[2], pfd[2];

	pair(P);
	ATF_REQUIRE(chan_listen(L, 0, 1, 1) == 0);
	ATF_REQUIRE(pipe(pfd) == 0);
	ATF_CHECK_EQ(EPERM, fails(chan_pair(Q, 0, P[0])));
	ATF_CHECK_EQ(EPERM, fails(chan_pair(Q, 0, L[0])));
	ATF_CHECK_EQ(EPERM, fails(chan_pair(Q, 0, L[1])));
	ATF_CHECK_EQ(EPERM, fails(chan_pair(Q, 0, pfd[0])));
	ATF_CHECK_EQ(EBADF, fails(chan_pair(Q, 0, INT_MAX)));
	ATF_CHECK_EQ(EINVAL, fails(chan_pair(Q, 0x100, -1)));
	close(P[0]);
	close(P[1]);
	close(L[0]);
	close(L[1]);
}

/*
 * 5.3: the per-end bound in bytes of charge: sends fill it and then wait
 * or give EAGAIN; the queued charge stays within the bound.  An empty
 * queue always takes a message, even with its bound taken by async
 * reservations.
 */
ATF_TC_WITHOUT_HEAD(bound_and_empty_queue);
ATF_TC_BODY(bound_and_empty_queue, tc)
{
	static char big[CHAN_MAX_MSG];
	struct chan_info ci;
	struct chan_msg m;
	char buf[64];
	u_int n;
	int P[2];

	pair(P);
	set_nonblock(P[0]);
	for (n = 0;; n++) {
		ATF_REQUIRE(n <= recvspace());
		if (send_fds(P[0], big, sizeof(big), NULL, 0, 0) != 0)
			break;
	}
	ATF_CHECK_EQ(EAGAIN, errno);
	ATF_REQUIRE(chan_ctl(P[1], CHAN_CTL_INFO, &ci) == 0);
	ATF_CHECK_EQ(n, ci.ci_rcv_msgs);
	ATF_CHECK(ci.ci_rcv_bytes <= ci.ci_rcv_hiwat);
	ATF_CHECK(ci.ci_rcv_bytes + max_charge() > ci.ci_rcv_hiwat);
	ATF_REQUIRE(chan_ctl(P[0], CHAN_CTL_INFO, &ci) == 0);
	ATF_CHECK(ci.ci_peer_space < max_charge());
	close(P[0]);
	close(P[1]);

	/* Reservations fill P[0]'s bound; its empty queue still takes one. */
	pair(P);
	set_nonblock(P[0]);
	for (n = 0;; n++) {
		ATF_REQUIRE(n < recvspace());
		msg_init(&m, __DECONST(char *, "f"), 1, NULL, 0);
		if (chan_send(P[0], &m, CHAN_ASYNC_CALL, NULL) != 0)
			break;
		(void)take_request(P[1], buf, sizeof(buf), NULL);
	}
	ATF_REQUIRE(chan_ctl(P[0], CHAN_CTL_INFO, &ci) == 0);
	ATF_CHECK_EQ(0u, ci.ci_rcv_msgs);
	ATF_CHECK(ci.ci_rcv_bytes + max_charge() > ci.ci_rcv_hiwat);
	ATF_CHECK_EQ(0, fails(send_fds(P[1], big, sizeof(big), NULL, 0, 0)));
	ATF_CHECK_EQ(1u, queued(P[0]));
	close(P[0]);
	close(P[1]);
}

/*
 * 5.4: a chain of 10000 ends, each in the queue of the one before, is
 * freed from the closing thread without recursion (an INVARIANTS kernel's
 * stack would not take it): every end goes (chan:::end-free) and every
 * pair with it (chan:::pair-free).
 */
ATF_TC(free_chain_iterative);
ATF_TC_HEAD(free_chain_iterative, tc)
{
	atf_tc_set_md_var(tc, "timeout", "600");
}
ATF_TC_BODY(free_chain_iterative, tc)
{
	struct chan_watch cnt;
	int a, b0, i, next[2], cur[2];

	pair(cur);
	b0 = cur[1];
	a = cur[0];
	for (i = 0; i < 10000; i++) {
		pair(next);
		/* next's b end rides in the queue of the current b. */
		ATF_REQUIRE_MSG(send_fds(a, "c", 1, &next[1], 1, CHAN_MOVE) ==
		    0, "link %d: %s", i, strerror(errno));
		close(a);
		a = next[0];
	}
	close(a);
	/*
	 * The b ends, 10001, and their pairs; the a ends went when closed.
	 * Counted in any thread: the cycle collector (5.8) may free some of
	 * them while this close frees the chain.  Nothing else in the guest
	 * uses channels.
	 */
	chan_watch_dtrace(&cnt,
	    "BEGIN /$1 > 0/ { printf(\"READY\\n\"); }\n"
	    "chan:::end-free { n++; }\n"
	    "chan:::pair-free { p++; }\n"
	    "chan:::end-free,chan:::pair-free /n >= 10001 && p >= 10001/ {\n"
	    "	printf(\"FREED\\n\"); exit(0); }\n");
	close(b0);
	chan_frees_wait(&cnt);
}

/*
 * CHAN_CTL_SHUTDOWN kills an end for all its holders: its own calls give
 * ECONNRESET at once, a receiver waiting on the peer wakes with it, and
 * the peer reads what was sent before, then ECONNRESET; poll shows
 * POLLHUP on both.
 */
ATF_TC_WITHOUT_HEAD(shutdown_end);
ATF_TC_BODY(shutdown_end, tc)
{
	struct chan_watch cw;
	struct pollfd pfd[2];
	struct waiter w;
	char buf[16];
	int P[2], dupfd;

	pair(P);
	chan_watch_start(&cw);
	ATF_REQUIRE(send_str(P[0], "before") == 0);
	ATF_REQUIRE(send_str(P[1], "lost") == 0);
	dupfd = dup(P[0]);
	ATF_REQUIRE(dupfd >= 0);
	/* A second receive waits on P[1] after the first message. */
	recv_str(P[1], buf, sizeof(buf));
	ATF_CHECK_STREQ("before", buf);
	memset(&w, 0, sizeof(w));
	w.fd = P[1];
	ATF_REQUIRE(pthread_create(&w.thr, NULL, recv_waiter, &w) == 0);
	(void)watch_any(&cw, 'r');
	ATF_REQUIRE(chan_ctl(dupfd, CHAN_CTL_SHUTDOWN, NULL) == 0);
	ATF_REQUIRE(pthread_join(w.thr, NULL) == 0);
	ATF_CHECK_EQ(ECONNRESET, w.error);
	ATF_CHECK_EQ(ECONNRESET, fails(send_str(P[0], "x")));
	ATF_CHECK_EQ(ECONNRESET, fails(recv_fds(P[0], buf, sizeof(buf), NULL,
	    0, NULL, NULL, 0)));
	ATF_CHECK_EQ(ECONNRESET, fails(send_str(P[1], "y")));
	pfd[0].fd = P[0];
	pfd[1].fd = P[1];
	pfd[0].events = pfd[1].events = POLLIN | POLLOUT;
	ATF_REQUIRE_EQ(2, poll(pfd, 2, 0));
	ATF_CHECK((pfd[0].revents & POLLHUP) != 0);
	ATF_CHECK((pfd[1].revents & POLLHUP) != 0);
	chan_watch_stop(&cw);
	close(dupfd);
	close(P[0]);
	close(P[1]);
}

/*
 * Listeners and connectors: chan_connect(2) queues a connection the
 * listener accepts, with the connecting process in ci_peer; the backlog
 * bounds pending connections (EAGAIN on a non-blocking connector); a
 * connection whose client closes before it is accepted is removed; the
 * listener's close makes connects ECONNRESET, ends pending connections
 * and shows POLLHUP on the connector, which outlives it.
 */
ATF_TC_WITHOUT_HEAD(listener_connector_lifetimes);
ATF_TC_BODY(listener_connector_lifetimes, tc)
{
	struct chan_info ci;
	struct pollfd pfd;
	char buf[16];
	int L[2], c1, c2, s1, status, gate[2], ready[2];
	pid_t pid;

	ATF_REQUIRE(chan_listen(L, CHAN_NONBLOCK, 0x5bd, 1) == 0);
	ATF_REQUIRE(chan_ctl(L[0], CHAN_CTL_INFO, &ci) == 0);
	ATF_CHECK_EQ((uint32_t)CHAN_LISTENER, ci.ci_kind);
	ATF_CHECK_EQ((uint32_t)CHAN_S_LISTENING, ci.ci_state);
	ATF_CHECK_EQ(0x5bdu, ci.ci_cookie);
	ATF_REQUIRE(chan_ctl(L[1], CHAN_CTL_INFO, &ci) == 0);
	ATF_CHECK_EQ((uint32_t)CHAN_CONNECTOR, ci.ci_kind);
	ATF_CHECK_EQ(EAGAIN, fails(chan_accept(L[0], 0, NULL)));

	/*
	 * A child connects and sends; its pid is the accepted end's peer.  It
	 * keeps its end until told: a connection whose client closes before
	 * it is accepted is removed (below).
	 */
	ATF_REQUIRE(pipe(gate) == 0 && pipe(ready) == 0);
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		c1 = chan_connect(L[1], 0);
		if (c1 < 0 || send_str(c1, "hi") != 0 ||
		    write(ready[1], "r", 1) != 1 || read(gate[0], buf, 1) != 1)
			_exit(1);
		_exit(0);
	}
	ATF_REQUIRE_EQ(1, read(ready[0], buf, 1));
	ATF_REQUIRE(chan_ctl(L[0], CHAN_CTL_INFO, &ci) == 0);
	ATF_CHECK_EQ(1u, ci.ci_pending);
	/* The backlog of 1 is full. */
	ATF_CHECK_EQ(EAGAIN, fails(chan_connect(L[1], 0)));
	s1 = chan_accept(L[0], 0, &ci);
	ATF_REQUIRE_MSG(s1 >= 0, "accept: %s", strerror(errno));
	ATF_CHECK_EQ(pid, audit_token_to_pid(ci.ci_peer.cs_token));
	ATF_CHECK_EQ(0x5bdu, ci.ci_cookie);
	ATF_CHECK_EQ(0u, ci.ci_flags & CHAN_IF_BOOTSTRAP);
	/* What the client sent is read; once it exits, ECONNRESET. */
	recv_str(s1, buf, sizeof(buf));
	ATF_CHECK_STREQ("hi", buf);
	ATF_REQUIRE_EQ(1, write(gate[1], "g", 1));
	wait_child(pid);
	ATF_CHECK_EQ(ECONNRESET, fails(recv_fds(s1, buf, sizeof(buf), NULL, 0,
	    NULL, NULL, 0)));
	close(s1);

	/* Connected, then the client closes before the accept. */
	c1 = chan_connect(L[1], 0);
	ATF_REQUIRE(c1 >= 0);
	ATF_REQUIRE(chan_ctl(L[0], CHAN_CTL_INFO, &ci) == 0);
	ATF_CHECK_EQ(1u, ci.ci_pending);
	close(c1);
	ATF_REQUIRE(chan_ctl(L[0], CHAN_CTL_INFO, &ci) == 0);
	ATF_CHECK_EQ(0u, ci.ci_pending);
	ATF_CHECK_EQ(EAGAIN, fails(chan_accept(L[0], 0, NULL)));

	/* Pending at the listener's close: the client sees ECONNRESET. */
	c2 = chan_connect(L[1], 0);
	ATF_REQUIRE(c2 >= 0);
	close(L[0]);
	ATF_CHECK_EQ(ECONNRESET, fails(send_str(c2, "x")));
	ATF_CHECK_EQ(ECONNRESET, fails(chan_connect(L[1], 0)));
	pfd.fd = L[1];
	pfd.events = POLLOUT;
	ATF_REQUIRE_EQ(1, poll(&pfd, 1, 0));
	ATF_CHECK((pfd.revents & POLLHUP) != 0);
	ATF_REQUIRE(chan_ctl(L[1], CHAN_CTL_INFO, &ci) == 0);
	ATF_CHECK_EQ((uint32_t)CHAN_S_DEAD, ci.ci_state);
	close(c2);
	close(L[1]);
	(void)status;
}

/*
 * R11 and 5.10: every call works in capability mode, and Capsicum rights
 * gate each operation: send CAP_SEND, receive CAP_RECV, call both, info
 * CAP_FSTAT, shutdown and cancel CAP_SHUTDOWN, connect CAP_CONNECT,
 * accept CAP_ACCEPT, poll CAP_EVENT.
 */
ATF_TC_WITHOUT_HEAD(capability_mode_and_rights);
ATF_TC_BODY(capability_mode_and_rights, tc)
{
	struct chan_msg req, rep;
	struct chan_info ci;
	struct pollfd pfd;
	cap_rights_t r;
	char buf[16], rbuf[16];
	int P[2], L[2], c, s;
	uint64_t token = 1;
	pid_t pid;

	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		if (cap_enter() != 0)
			_exit(1);
		if (chan_pair(P, 0, -1) != 0 || chan_listen(L, 0, 0, 1) != 0)
			_exit(2);
		if ((c = chan_connect(L[1], 0)) < 0 ||
		    (s = chan_accept(L[0], 0, NULL)) < 0)
			_exit(3);
		if (send_str(c, "m") != 0 ||
		    recv_fds(s, buf, sizeof(buf), NULL, 0, NULL, NULL, 0) != 0)
			_exit(4);
		if (chan_ctl(P[0], CHAN_CTL_INFO, &ci) != 0)
			_exit(5);
		_exit(0);
	}
	wait_child(pid);

	pair(P);
	ATF_REQUIRE(cap_rights_limit(P[0], cap_rights_init(&r, CAP_RECV)) ==
	    0);
	ATF_CHECK_EQ(ENOTCAPABLE, fails(send_str(P[0], "x")));
	call_init(&req, &rep, "x", rbuf, sizeof(rbuf));
	ATF_CHECK_EQ(ENOTCAPABLE, fails(chan_call(P[0], &req, &rep, 0, NULL)));
	ATF_CHECK_EQ(ENOTCAPABLE, fails(chan_ctl(P[0], CHAN_CTL_INFO, &ci)));
	ATF_CHECK_EQ(ENOTCAPABLE, fails(chan_ctl(P[0], CHAN_CTL_SHUTDOWN,
	    NULL)));
	ATF_CHECK_EQ(ENOTCAPABLE, fails(chan_ctl(P[0], CHAN_CTL_CANCEL,
	    &token)));
	pfd.fd = P[0];
	pfd.events = POLLIN;
	ATF_REQUIRE_EQ(1, poll(&pfd, 1, 0));
	ATF_CHECK((pfd.revents & POLLNVAL) != 0);
	ATF_REQUIRE(cap_rights_limit(P[1], cap_rights_init(&r, CAP_SEND)) ==
	    0);
	ATF_CHECK_EQ(ENOTCAPABLE, fails(recv_fds(P[1], buf, sizeof(buf),
	    NULL, 0, NULL, NULL, 0)));
	ATF_CHECK_EQ(0, fails(send_str(P[1], "ok")));
	ATF_CHECK_EQ(0, fails(recv_fds(P[0], buf, sizeof(buf), NULL, 0, NULL,
	    NULL, 0)));
	ATF_REQUIRE(chan_listen(L, 0, 0, 1) == 0);
	ATF_REQUIRE(cap_rights_limit(L[1], cap_rights_init(&r, CAP_FSTAT)) ==
	    0);
	ATF_CHECK_EQ(ENOTCAPABLE, fails(chan_connect(L[1], 0)));
	ATF_REQUIRE(cap_rights_limit(L[0], cap_rights_init(&r, CAP_FSTAT)) ==
	    0);
	ATF_CHECK_EQ(ENOTCAPABLE, fails(chan_accept(L[0], 0, NULL)));
	close(L[0]);
	close(L[1]);
	close(P[0]);
	close(P[1]);
	/* Wrong kinds of descriptor, with every right. */
	pair(P);
	ATF_REQUIRE(chan_listen(L, 0, 0, 1) == 0);
	ATF_CHECK_EQ(EINVAL, fails(chan_accept(P[1], 0, NULL)));
	ATF_CHECK_EQ(EINVAL, fails(chan_connect(P[1], 0)));
	ATF_CHECK_EQ(EINVAL, fails(chan_connect(L[0], 0)));
	ATF_CHECK_EQ(EINVAL, fails(chan_accept(L[1], 0, NULL)));
	ATF_CHECK_EQ(EINVAL, fails(send_str(L[1], "x")));
	/* A connector has nothing to shut down (a listener has: below). */
	ATF_CHECK_EQ(EINVAL, fails(chan_ctl(L[1], CHAN_CTL_SHUTDOWN, NULL)));
	close(L[0]);
	close(L[1]);
	close(P[0]);
	close(P[1]);
}

/*
 * 5.5: poll(2), select(2) and kqueue(2) readiness: POLLIN with a message
 * queued (dev answers POLLNVAL, P0.1), POLLOUT with room for any message,
 * POLLHUP and EV_EOF with ECONNRESET in fflags after the peer's death;
 * EVFILT_READ data the queued messages, EVFILT_WRITE data the free bytes
 * of the peer's bound (S2 13.2: pinned exactly); FIONREAD is
 * the head message's length; read(2) and write(2) are refused.
 */
ATF_TC_WITHOUT_HEAD(readiness);
ATF_TC_BODY(readiness, tc)
{
	struct kevent ev[2], out[2];
	struct timespec zero = { 0, 0 };
	struct pollfd pfd;
	struct timeval tv = { 0, 0 };
	fd_set rset;
	char buf[16];
	int P[2], kq, n;

	pair(P);
	pfd.fd = P[1];
	pfd.events = POLLIN | POLLOUT;
	ATF_REQUIRE_EQ(1, poll(&pfd, 1, 0));
	ATF_CHECK_EQ(POLLOUT, pfd.revents);
	ATF_REQUIRE(send_str(P[0], "abc") == 0);
	ATF_REQUIRE_EQ(1, poll(&pfd, 1, 0));
	ATF_CHECK_EQ(POLLIN | POLLOUT, pfd.revents);
	FD_ZERO(&rset);
	FD_SET(P[1], &rset);
	ATF_CHECK_EQ(1, select(P[1] + 1, &rset, NULL, NULL, &tv));
	ATF_REQUIRE(ioctl(P[1], FIONREAD, &n) == 0);
	ATF_CHECK_EQ(3, n);
	ATF_CHECK_EQ(EOPNOTSUPP, fails(read(P[1], buf, 1)));
	ATF_CHECK_EQ(EOPNOTSUPP, fails(write(P[1], "x", 1)));

	kq = kqueue();
	ATF_REQUIRE(kq >= 0);
	EV_SET(&ev[0], P[1], EVFILT_READ, EV_ADD, 0, 0, NULL);
	EV_SET(&ev[1], P[1], EVFILT_WRITE, EV_ADD, 0, 0, NULL);
	ATF_REQUIRE_EQ(0, kevent(kq, ev, 2, NULL, 0, NULL));
	ATF_REQUIRE_EQ(2, kevent(kq, NULL, 0, out, 2, &zero));
	for (n = 0; n < 2; n++) {
		if (out[n].filter == EVFILT_READ)
			ATF_CHECK_EQ(1, out[n].data);
		else
			/* The peer's queue is empty: all of its bound. */
			ATF_CHECK_EQ((intptr_t)recvspace(), out[n].data);
		ATF_CHECK_EQ(0, out[n].flags & EV_EOF);
	}
	close(P[0]);
	ATF_REQUIRE_EQ(2, kevent(kq, NULL, 0, out, 2, &zero));
	for (n = 0; n < 2; n++) {
		ATF_CHECK((out[n].flags & EV_EOF) != 0);
		ATF_CHECK_EQ(ECONNRESET, (int)out[n].fflags);
	}
	ATF_REQUIRE_EQ(1, poll(&pfd, 1, 0));
	ATF_CHECK_EQ(POLLIN | POLLHUP, pfd.revents);
	recv_str(P[1], buf, sizeof(buf));
	ATF_REQUIRE_EQ(1, poll(&pfd, 1, 0));
	ATF_CHECK_EQ(POLLHUP, pfd.revents);
	close(kq);
	close(P[1]);
}

/*
 * 5.2 wait and deadline rules: O_NONBLOCK (fcntl) makes a receive EAGAIN,
 * and a deadline without CHAN_WAIT EINVAL; CHAN_WAIT waits on it, and a
 * past deadline is ETIMEDOUT at once; a malformed deadline is EINVAL.
 */
ATF_TC_WITHOUT_HEAD(deadline_rules);
ATF_TC_BODY(deadline_rules, tc)
{
	struct timespec past, bad;
	struct chan_msg m;
	char buf[16];
	int P[2];

	pair(P);
	ATF_REQUIRE(clock_gettime(CLOCK_MONOTONIC, &past) == 0);
	msg_init(&m, buf, sizeof(buf), NULL, 0);
	ATF_CHECK_EQ(ETIMEDOUT, fails(chan_recv(P[1], &m, 0, &past)));
	bad = past;
	bad.tv_nsec = 1000000000;
	ATF_CHECK_EQ(EINVAL, fails(chan_recv(P[1], &m, 0, &bad)));
	set_nonblock(P[1]);
	ATF_CHECK_EQ(EAGAIN, fails(chan_recv(P[1], &m, 0, NULL)));
	ATF_CHECK_EQ(EINVAL, fails(chan_recv(P[1], &m, 0, &past)));
	ATF_CHECK_EQ(ETIMEDOUT, fails(chan_recv(P[1], &m, CHAN_WAIT, &past)));
	ATF_CHECK_EQ(EINVAL, fails(chan_recv(P[1], &m, CHAN_MOVE, NULL)));
	ATF_REQUIRE(send_str(P[0], "x") == 0);
	ATF_CHECK_EQ(0, fails(chan_recv(P[1], &m, CHAN_WAIT, &past)));
	close(P[0]);
	close(P[1]);
}

/*
 * R8: an absolute deadline is kept across an SA_RESTART restart: the wait
 * after the restart ends at the same time as the one before (the sleep's
 * td_sleeptimo, read by sched:::sleep).
 */
struct r8_arg {
	int		fd;
	struct timespec	d;
	int		error;
};

static void *
r8_receiver(void *arg)
{
	struct r8_arg *a = arg;
	struct chan_msg m;
	char buf[16];

	msg_init(&m, buf, sizeof(buf), NULL, 0);
	a->error = fails(chan_recv(a->fd, &m, 0, &a->d));
	return (NULL);
}

/* The next sleep "S tid timo" line. */
static void
r8_sleep(struct chan_watch *sw, long *tidp, long long *timop)
{
	char line[128];

	for (;;) {
		ATF_REQUIRE_MSG(fgets(line, sizeof(line), sw->out) != NULL,
		    "dtrace exited before the receive slept");
		if (sscanf(line, "S %ld %lld", tidp, timop) == 2)
			return;
	}
}

ATF_TC_WITHOUT_HEAD(r8_deadline_kept_across_restart);
ATF_TC_BODY(r8_deadline_kept_across_restart, tc)
{
	struct chan_watch sw;
	struct r8_arg a;
	pthread_t thr;
	long long t1, t2;
	long tid1, tid2;
	int P[2];

	pair(P);
	catch_signal(SIGUSR1, true);
	chan_watch_dtrace(&sw,
	    "BEGIN { printf(\"READY\\n\"); }\n"
	    "sched:::sleep /pid == $1 &&\n"
	    "    stringof(curthread->td_wmesg) == \"chanrcv\"/ {\n"
	    "	printf(\"S %d %d\\n\", tid, curthread->td_sleeptimo); }\n");
	/* Far enough that only the message ends the wait. */
	a.fd = P[1];
	a.d = deadline_ms(3600 * 1000);
	a.error = -1;
	ATF_REQUIRE(pthread_create(&thr, NULL, r8_receiver, &a) == 0);
	r8_sleep(&sw, &tid1, &t1);
	ATF_REQUIRE(pthread_kill(thr, SIGUSR1) == 0);
	r8_sleep(&sw, &tid2, &t2);
	ATF_CHECK_EQ(tid1, tid2);
	ATF_CHECK(t1 != 0);
	ATF_CHECK_EQ(t1, t2);
	ATF_REQUIRE(send_str(P[0], "end") == 0);
	ATF_REQUIRE(pthread_join(thr, NULL) == 0);
	ATF_CHECK_EQ(0, a.error);
	chan_watch_stop(&sw);
	close(P[0]);
	close(P[1]);
}

/*
 * R10: every message carries the kernel's stamp of its sender, read with
 * the audit token accessors: the sending end, pid, euid, uniqueid, exec
 * generation and jail; its responsible process; a credential change of
 * the sender shows in its next message.
 */
ATF_TC(r10_stamp_names_sender);
ATF_TC_HEAD(r10_stamp_names_sender, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(r10_stamp_names_sender, tc)
{
	struct chan_stamp st;
	struct chan_info ci;
	struct chan_msg m;
	struct kinfo_proc kp;
	audit_token_t child;
	size_t len;
	char buf[16];
	int P[2], mib[4], pd, gate[2];
	pid_t pid;

	pair(P);
	ATF_REQUIRE(pipe(gate) == 0);
	pid = pdfork(&pd, 0);
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		if (send_str(P[0], "a") != 0)
			_exit(1);
		if (read(gate[0], buf, 1) != 1)
			_exit(2);
		if (setuid(65532) != 0 || send_str(P[0], "b") != 0)
			_exit(3);
		_exit(0);
	}
	ATF_REQUIRE(audit_token_get(pd, 0, 0, &child) == 0);
	msg_init(&m, buf, sizeof(buf), NULL, 0);
	m.cm_stamp = &st;
	ATF_REQUIRE(chan_recv(P[1], &m, 0, NULL) == 0);
	ATF_REQUIRE(chan_ctl(P[0], CHAN_CTL_INFO, &ci) == 0);
	ATF_CHECK_EQ(ci.ci_end, st.cs_end);
	ATF_CHECK_EQ(pid, audit_token_to_pid(st.cs_token));
	ATF_CHECK_EQ(geteuid(), audit_token_to_euid(st.cs_token));
	ATF_CHECK_EQ(audit_token_to_uniqueid(child),
	    audit_token_to_uniqueid(st.cs_token));
	ATF_CHECK_EQ(audit_token_to_execgen(child),
	    audit_token_to_execgen(st.cs_token));
	ATF_CHECK_EQ(0, audit_token_to_jid(st.cs_token));
	mib[0] = CTL_KERN;
	mib[1] = KERN_PROC;
	mib[2] = KERN_PROC_PID;
	mib[3] = pid;
	len = sizeof(kp);
	ATF_REQUIRE(sysctl(mib, 4, &kp, &len, NULL, 0) == 0);
	ATF_CHECK_EQ(kp.ki_rpid, audit_token_to_pid(st.cs_responsible));
	ATF_CHECK_EQ(kp.ki_r_uniqueid,
	    audit_token_to_uniqueid(st.cs_responsible));
	ATF_REQUIRE(write(gate[1], "g", 1) == 1);
	msg_init(&m, buf, sizeof(buf), NULL, 0);
	m.cm_stamp = &st;
	ATF_REQUIRE(chan_recv(P[1], &m, 0, NULL) == 0);
	ATF_CHECK_EQ(65532u, audit_token_to_euid(st.cs_token));
	ATF_CHECK_EQ(audit_token_to_uniqueid(child),
	    audit_token_to_uniqueid(st.cs_token));
	close(pd);
	close(P[0]);
	close(P[1]);
}

/*
 * P0.5 in its native form (5.4): a receive with no sender asleep makes no
 * wakeup() call; nor does a send with no receiver asleep.
 */
ATF_TC_WITHOUT_HEAD(no_wakeup_without_sleeper);
ATF_TC_BODY(no_wakeup_without_sleeper, tc)
{
	struct chan_watch cnt;
	char buf[16];
	int P[2], i;

	pair(P);
	chan_watch_dtrace(&cnt,
	    "BEGIN { printf(\"READY\\n\"); }\n"
	    "syscall::chan_recv:entry, syscall::chan_send:entry\n"
	    "    /pid == $1/ { self->c = 1; }\n"
	    "syscall::chan_recv:return, syscall::chan_send:return\n"
	    "    /pid == $1/ { self->c = 0; }\n"
	    "fbt:kernel:wakeup:entry /self->c/ { n++; }\n"
	    "syscall::getpgid:entry /pid == $1 && arg0 == 0x7ffffff0/ {\n"
	    "	printf(\"COUNT %d\\n\", n); exit(0); }\n");
	for (i = 0; i < 100; i++)
		ATF_REQUIRE(send_str(P[0], "w") == 0);
	for (i = 0; i < 100; i++)
		recv_str(P[1], buf, sizeof(buf));
	ATF_CHECK_EQ(0, chan_watch_count(&cnt));
	close(P[0]);
	close(P[1]);
}

/*
 * P0.5 with a deadline already past (S3 review 2 L1): such a CHAN_WAIT
 * send to a full peer, or receive on an empty queue, fails with ETIMEDOUT
 * without sleeping, and leaves no one marked asleep, so the receive or send
 * that follows makes no wakeup() call.  libchannel sends every request it
 * may not wait for this way.
 */
ATF_TC_WITHOUT_HEAD(no_wakeup_after_past_deadline);
ATF_TC_BODY(no_wakeup_after_past_deadline, tc)
{
	const struct timespec past = { 0, 0 };
	struct chan_watch cnt;
	struct chan_msg m;
	char buf[16];
	int P[2];

	pair(P);
	set_nonblock(P[0]);
	/* Fill the receiving end's queue. */
	while (send_str(P[0], "f") == 0)
		;
	ATF_REQUIRE_EQ(EAGAIN, errno);
	chan_watch_dtrace(&cnt,
	    "BEGIN { printf(\"READY\\n\"); }\n"
	    "syscall::chan_recv:entry, syscall::chan_send:entry\n"
	    "    /pid == $1/ { self->c = 1; }\n"
	    "syscall::chan_recv:return, syscall::chan_send:return\n"
	    "    /pid == $1/ { self->c = 0; }\n"
	    "fbt:kernel:wakeup:entry /self->c/ { n++; }\n"
	    "syscall::getpgid:entry /pid == $1 && arg0 == 0x7ffffff0/ {\n"
	    "	printf(\"COUNT %d\\n\", n); exit(0); }\n");
	/* A send to the full peer, then a receive that makes room. */
	msg_init(&m, __DECONST(char *, "p"), 1, NULL, 0);
	ATF_CHECK_EQ(ETIMEDOUT, fails(chan_send(P[0], &m, CHAN_WAIT, &past)));
	recv_str(P[1], buf, sizeof(buf));
	/* Empty the queue; a receive on it, then a send that fills it. */
	set_nonblock(P[1]);
	for (;;) {
		msg_init(&m, buf, sizeof(buf), NULL, 0);
		if (chan_recv(P[1], &m, 0, NULL) != 0)
			break;
	}
	ATF_REQUIRE_EQ(EAGAIN, errno);
	msg_init(&m, buf, sizeof(buf), NULL, 0);
	ATF_CHECK_EQ(ETIMEDOUT, fails(chan_recv(P[1], &m, CHAN_WAIT, &past)));
	ATF_REQUIRE(send_str(P[0], "w") == 0);
	ATF_CHECK_EQ_MSG(0, chan_watch_count(&cnt),
	    "a call that never slept left a wakeup() for its peer");
	close(P[0]);
	close(P[1]);
}

/*
 * 5.5: procstat -f shows a channel end with the "c" type letter and
 * fstat(1) as [channel].
 */
ATF_TC_WITHOUT_HEAD(procstat_files);
ATF_TC_BODY(procstat_files, tc)
{
	char cmd[128], line[512], want[32];
	bool found;
	FILE *fp;
	int P[2];

	pair(P);
	snprintf(cmd, sizeof(cmd), "procstat -f %d", (int)getpid());
	fp = popen(cmd, "r");
	ATF_REQUIRE(fp != NULL);
	snprintf(want, sizeof(want), " %d c ", P[0]);
	found = false;
	while (fgets(line, sizeof(line), fp) != NULL)
		if (strstr(line, want) != NULL)
			found = true;
	ATF_CHECK_EQ(0, pclose(fp));
	ATF_CHECK_MSG(found, "no line with \"%s\"", want);
	snprintf(cmd, sizeof(cmd), "fstat -p %d", (int)getpid());
	fp = popen(cmd, "r");
	ATF_REQUIRE(fp != NULL);
	found = false;
	while (fgets(line, sizeof(line), fp) != NULL)
		if (strstr(line, "[channel]") != NULL)
			found = true;
	ATF_CHECK_EQ(0, pclose(fp));
	ATF_CHECK(found);
	close(P[0]);
	close(P[1]);
}


/*
 * R13: a process shielded with capprotect's CP_SF_NOFDRECV refuses
 * descriptors that arrive with SCM_RIGHTS and still receives the ones that
 * arrive on a channel (chan_check_receive(): TDP2_CAPCHAN_RECV).
 */
static int
capprotect_shield(uint32_t flags)
{
	struct mac_capability_connect_args ca;
	struct mac_capability_call_args call;
	struct cp_request req;
	int ctl, fd;

	ctl = open("/dev/mac_capability", O_RDWR);
	if (ctl < 0)
		return (-1);
	memset(&ca, 0, sizeof(ca));
	strlcpy(ca.name, "capprotect", sizeof(ca.name));
	if (ioctl(ctl, MAC_CAPABILITY_CONNECT, &ca) != 0) {
		close(ctl);
		return (-1);
	}
	close(ctl);
	fd = ca.fd;
	memset(&req, 0, sizeof(req));
	req.op = CP_OP_SHIELD;
	req.flags = flags;
	memset(&call, 0, sizeof(call));
	call.req = &req;
	call.req_len = sizeof(req);
	if (ioctl(fd, MAC_CAPABILITY_CALL, &call) != 0) {
		close(fd);
		return (-1);
	}
	return (fd);
}

static int
scm_xfer(int sv[2], int fd)
{
	union {
		struct cmsghdr	align;
		char		data[CMSG_SPACE(sizeof(int))];
	} control;
	struct msghdr msg;
	struct cmsghdr *cmsg;
	struct iovec iov;
	char byte = 'u';

	memset(&msg, 0, sizeof(msg));
	memset(&control, 0, sizeof(control));
	iov.iov_base = &byte;
	iov.iov_len = 1;
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	msg.msg_control = control.data;
	msg.msg_controllen = sizeof(control.data);
	cmsg = CMSG_FIRSTHDR(&msg);
	cmsg->cmsg_level = SOL_SOCKET;
	cmsg->cmsg_type = SCM_RIGHTS;
	cmsg->cmsg_len = CMSG_LEN(sizeof(int));
	memcpy(CMSG_DATA(cmsg), &fd, sizeof(int));
	if (sendmsg(sv[0], &msg, 0) != 1)
		return (-1);
	memset(&control, 0, sizeof(control));
	msg.msg_controllen = sizeof(control.data);
	return (recvmsg(sv[1], &msg, 0) == -1 ? errno : 0);
}

ATF_TC(r13_nofdrecv_admits_channel_receipt);
ATF_TC_HEAD(r13_nofdrecv_admits_channel_receipt, tc)
{
	atf_tc_set_md_var(tc, "require.kmods",
	    "mac_capability mac_capability_capprotect");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(r13_nofdrecv_admits_channel_receipt, tc)
{
	int P[2], sv[2], pfd[2], got;
	u_int nfds;
	pid_t pid;
	char c;

	pair(P);
	ATF_REQUIRE(socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) == 0);
	ATF_REQUIRE(pipe(pfd) == 0);
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		if (capprotect_shield(CP_SF_NOFDRECV) < 0)
			_exit(1);
		if (scm_xfer(sv, pfd[0]) != EACCES)
			_exit(2);
		if (send_fds(P[0], "c", 1, &pfd[0], 1, 0) != 0 ||
		    recv_fds(P[1], &c, 1, &got, 1, NULL, &nfds, 0) != 0 ||
		    nfds != 1)
			_exit(3);
		if (write(pfd[1], "x", 1) != 1 || read(got, &c, 1) != 1 ||
		    c != 'x')
			_exit(4);
		/* SCM_RIGHTS is still refused after it. */
		_exit(scm_xfer(sv, pfd[0]) == EACCES ? 0 : 5);
	}
	wait_child(pid);
	close(P[0]);
	close(P[1]);
}


/*
 * 5.2, 5.3: chan_connect(2) waits for room on a full listener only with
 * CHAN_WAIT, whatever the connector's O_NONBLOCK; the operation flags share
 * no value with the descriptor flags, and unknown bits are EINVAL.
 */
struct connect_waiter {
	int		connector;
	int		fd;
	int		error;
	pthread_t	thr;
};

static void *
connect_waiter_main(void *arg)
{
	struct connect_waiter *c = arg;

	c->fd = chan_connect(c->connector, CHAN_WAIT);
	c->error = c->fd < 0 ? errno : 0;
	return (NULL);
}

ATF_TC_WITHOUT_HEAD(connect_waits_only_with_chan_wait);
ATF_TC_BODY(connect_waits_only_with_chan_wait, tc)
{
	struct connect_waiter c;
	struct chan_watch cw;
	int L[2], c1, s1, P[2];

	ATF_CHECK(CHAN_WAIT != CHAN_CLOEXEC && CHAN_WAIT != CHAN_CLOFORK &&
	    CHAN_WAIT != CHAN_NONBLOCK);
	ATF_CHECK_EQ(EINVAL, fails(chan_pair(P, CHAN_WAIT, -1)));
	ATF_REQUIRE(chan_listen(L, 0, 0, 1) == 0);
	ATF_CHECK_EQ(EINVAL, fails(chan_connect(L[1], CHAN_MOVE)));
	ATF_CHECK_EQ(EINVAL, fails(chan_accept(L[0], CHAN_REPLY, NULL)));
	c1 = chan_connect(L[1], 0);
	ATF_REQUIRE(c1 >= 0);
	/* Full, blocking connector, no CHAN_WAIT: EAGAIN. */
	ATF_CHECK_EQ(EAGAIN, fails(chan_connect(L[1], 0)));
	/* With CHAN_WAIT it waits until an accept makes room. */
	chan_watch_start(&cw);
	memset(&c, 0, sizeof(c));
	c.connector = L[1];
	c.fd = -1;
	ATF_REQUIRE(pthread_create(&c.thr, NULL, connect_waiter_main, &c) ==
	    0);
	(void)watch_any(&cw, 'n');
	s1 = chan_accept(L[0], 0, NULL);
	ATF_REQUIRE(s1 >= 0);
	ATF_REQUIRE(pthread_join(c.thr, NULL) == 0);
	ATF_CHECK_EQ(0, c.error);
	ATF_CHECK(c.fd >= 0);
	chan_watch_stop(&cw);
	close(c.fd);
	close(s1);
	close(c1);
	close(L[0]);
	close(L[1]);
}

/*
 * 5.2, 5.4: chan_call(2) waits for room to send as chan_send(2) does
 * (EAGAIN on a non-blocking descriptor without CHAN_WAIT, nothing sent),
 * and may always wait for its reply, so a deadline is accepted there.
 */
ATF_TC_WITHOUT_HEAD(call_room_follows_send_rule);
ATF_TC_BODY(call_room_follows_send_rule, tc)
{
	static char big[CHAN_MAX_MSG];
	struct chan_msg req, rep;
	struct timespec past;
	char rbuf[16];
	u_int before;
	int P[2];

	pair(P);
	set_nonblock(P[0]);
	while (send_fds(P[0], big, sizeof(big), NULL, 0, 0) == 0)
		;
	ATF_REQUIRE_EQ(EAGAIN, errno);
	/* Room is by charge: top the queue up to refuse a one-byte call too. */
	while (send_fds(P[0], "q", 1, NULL, 0, 0) == 0)
		;
	ATF_REQUIRE_EQ(EAGAIN, errno);
	before = queued(P[1]);
	call_init(&req, &rep, "q", rbuf, sizeof(rbuf));
	/* A past deadline: a call that were sent would time out, not hang. */
	ATF_REQUIRE(clock_gettime(CLOCK_MONOTONIC, &past) == 0);
	ATF_CHECK_EQ(EAGAIN, fails(chan_call(P[0], &req, &rep, 0, &past)));
	ATF_CHECK_EQ(0u, req.cm_flags & CHAN_RF_REQUEST);
	ATF_CHECK_EQ(before, queued(P[1]));
	/* Room again: on the same non-blocking descriptor the call is
	 * sent and its reply waited for, here up to a deadline. */
	while (queued(P[1]) > 0)
		ATF_REQUIRE(recv_fds(P[1], big, sizeof(big), NULL, 0, NULL,
		    NULL, 0) == 0);
	ATF_REQUIRE(clock_gettime(CLOCK_MONOTONIC, &past) == 0);
	ATF_CHECK_EQ(ETIMEDOUT, fails(chan_call(P[0], &req, &rep, 0, &past)));
	ATF_CHECK_EQ(1u, queued(P[1]));
	close(P[0]);
	close(P[1]);
}

/*
 * Decision audit 6a: a request whose message struct cannot take its token
 * (cm_token, and for chan_call(2) cm_flags) fails with EFAULT before
 * anything is sent, for chan_send(2) with CHAN_ASYNC_CALL as for
 * chan_call(2).  A plain send never writes the struct and is sent.
 */
ATF_TC_WITHOUT_HEAD(token_struct_unwritable_efault);
ATF_TC_BODY(token_struct_unwritable_efault, tc)
{
	struct chan_msg *ro, rep;
	struct timespec past;
	char rbuf[16];
	long pg;
	int P[2];

	pair(P);
	pg = sysconf(_SC_PAGESIZE);
	ro = mmap(NULL, pg, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE,
	    -1, 0);
	ATF_REQUIRE(ro != MAP_FAILED);
	call_init(ro, &rep, "q", rbuf, sizeof(rbuf));
	ATF_REQUIRE(mprotect(ro, pg, PROT_READ) == 0);
	ATF_CHECK_EQ(EFAULT, fails(chan_send(P[0], ro, CHAN_ASYNC_CALL,
	    NULL)));
	ATF_CHECK_EQ(0u, queued(P[1]));
	ATF_REQUIRE(clock_gettime(CLOCK_MONOTONIC, &past) == 0);
	ATF_CHECK_EQ(EFAULT, fails(chan_call(P[0], ro, &rep, 0, &past)));
	ATF_CHECK_EQ(0u, queued(P[1]));
	ATF_CHECK_EQ(0, chan_send(P[0], ro, 0, NULL));
	ATF_CHECK_EQ(1u, queued(P[1]));
	ATF_REQUIRE(munmap(ro, pg) == 0);
	close(P[0]);
	close(P[1]);
}

/*
 * Q5 (rev 1.10): an exec frees the thread's parked call records: the new
 * image can neither see nor resume them, and their late reply is discarded
 * (chan:::reply-discard).
 */
ATF_TC(call_parked_freed_at_exec);
ATF_TC_HEAD(call_parked_freed_at_exec, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(call_parked_freed_at_exec, tc)
{
	struct chan_watch cw, cnt;
	char path[PATH_MAX], buf[64];
	audit_token_t tok;
	uint64_t token;
	int P[2], out[2], in[2], status;
	pid_t pid;

	pair(P);
	ATF_REQUIRE(pipe(out) == 0 && pipe(in) == 0);
	snprintf(path, sizeof(path), "%s/audit_token_helper",
	    atf_tc_get_config_var(tc, "srcdir"));
	/* Watching before the fork: the child's wait for its reply. */
	chan_watch_dtrace(&cw,
	    "BEGIN { printf(\"READY\\n\"); }\n"
	    "chan:::wait-start /ppid == $1 && arg1 == 99/ {\n"
	    "	printf(\"W %d %d %d\\n\", tid, arg0, arg1); exit(0); }\n");
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		struct chan_msg req, rep;
		char rbuf[16];

		/* The helper reads its standard input to end of file. */
		close(in[1]);
		close(out[0]);
		catch_signal(SIGUSR1, false);
		call_init(&req, &rep, "x", rbuf, sizeof(rbuf));
		if (chan_call(P[0], &req, &rep, 0, NULL) != -1 ||
		    errno != EINTR)
			_exit(1);
		/* Parked; the end (P[0]) stays open across the exec. */
		if (dup2(in[0], STDIN_FILENO) == -1 ||
		    dup2(out[1], STDOUT_FILENO) == -1)
			_exit(2);
		execl(path, "audit_token_helper", (char *)NULL);
		_exit(3);
	}
	close(in[0]);
	close(out[1]);
	/* The child's call waits ('c', 99): interrupt it. */
	token = take_request(P[1], buf, sizeof(buf), NULL);
	ATF_REQUIRE(fgets(buf, sizeof(buf), cw.out) != NULL);
	chan_watch_stop(&cw);
	ATF_REQUIRE(kill(pid, SIGUSR1) == 0);
	/* The helper's token on its standard output: the exec is done. */
	ATF_REQUIRE_EQ((ssize_t)sizeof(tok), read(out[0], &tok, sizeof(tok)));
	chan_watch_dtrace(&cnt,
	    "BEGIN { printf(\"READY\\n\"); }\n"
	    "chan:::reply-discard /pid == $1/ { n++; }\n"
	    "syscall::getpgid:entry /pid == $1 && arg0 == 0x7ffffff0/ {\n"
	    "	printf(\"COUNT %d\\n\", n); exit(0); }\n");
	ATF_REQUIRE(reply_to(P[1], token, "late") == 0);
	ATF_CHECK_EQ(1, chan_watch_count(&cnt));
	close(in[1]);
	ATF_REQUIRE_EQ(pid, waitpid(pid, &status, 0));
	ATF_CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	close(P[0]);
	close(P[1]);
}

/*
 * Review 1 of S1 (channel-s1-review-1.md): bounds, moves, revocation,
 * receives that fail, listeners, SIGIO, receive flags.
 */

/* An end's charge (CHAN_CTL_INFO). */
static u_int
end_bytes(int fd)
{
	struct chan_info ci;

	ATF_REQUIRE(chan_ctl(fd, CHAN_CTL_INFO, &ci) == 0);
	return (ci.ci_rcv_bytes);
}

/*
 * Rule 8 (review H1): a call's record and the reply a parked call keeps
 * are charged to the caller end's own bound, as queued messages and async
 * reservations are.  A caller that starts call after call on one struct
 * (CHAN_RF_REQUEST cleared and cm_token zeroed each time, so that no
 * earlier record is found and abandoned), with a reply buffer of no
 * capacity, against a peer that answers each with a full message and
 * CHAN_MAX_FDS descriptors, parks only what its end's bound holds: its
 * charge never passes the bound, the parked calls are at most the bound
 * over one full reply, and every call past them ends with ENOBUFS (a reply
 * the bound cannot keep) or EAGAIN (no room for a record) without parking.
 */
ATF_TC(call_parked_bounded_by_end);
ATF_TC_HEAD(call_parked_bounded_by_end, tc)
{
	atf_tc_set_md_var(tc, "timeout", "300");
}
ATF_TC_BODY(call_parked_bounded_by_end, tc)
{
	static char big[CHAN_MAX_MSG], buf[CHAN_MAX_MSG];
	struct chan_msg req, rep, m;
	u_int hiwat, i, iters, parked, refused;
	int P[2], fds[CHAN_MAX_FDS], pfd[2], e, k;
	pid_t pid;

	pair(P);
	ATF_REQUIRE(pipe(pfd) == 0);
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		close(P[0]);
		for (k = 0; k < CHAN_MAX_FDS; k++)
			fds[k] = pfd[0];
		for (;;) {
			msg_init(&m, buf, sizeof(buf), NULL, 0);
			if (chan_recv(P[1], &m, 0, NULL) != 0)
				_exit(errno == ECONNRESET ? 0 : 1);
			if ((m.cm_flags & CHAN_RF_REQUEST) == 0)
				_exit(2);
			msg_init(&req, big, sizeof(big), fds, CHAN_MAX_FDS);
			req.cm_token = m.cm_token;
			if (chan_send(P[1], &req, CHAN_REPLY, NULL) != 0)
				_exit(3);
		}
	}
	close(P[1]);
	hiwat = recvspace();
	/* Enough calls to park many bounds' worth if nothing stopped them. */
	iters = 4 * (hiwat / max_charge() + 1) + 64;
	parked = refused = 0;
	for (i = 0; i < iters; i++) {
		msg_init(&req, __DECONST(char *, "q"), 1, NULL, 0);
		req.cm_flags = 0;
		req.cm_token = 0;
		msg_init(&rep, NULL, 0, NULL, 0);
		e = fails(chan_call(P[0], &req, &rep, 0, NULL));
		if (e == EMSGSIZE) {
			parked++;
			ATF_CHECK((req.cm_flags & CHAN_RF_REQUEST) != 0);
		} else if (e == ENOBUFS || e == EAGAIN) {
			refused++;
			ATF_CHECK_EQ(0u, req.cm_flags & CHAN_RF_REQUEST);
		} else
			ATF_REQUIRE_MSG(false, "call %u: %s", i, strerror(e));
		ATF_REQUIRE_MSG(end_bytes(P[0]) <= hiwat,
		    "call %u: charge %u over the bound %u", i, end_bytes(P[0]),
		    hiwat);
	}
	ATF_CHECK(parked > 0);
	ATF_CHECK_MSG(parked <= hiwat / max_charge(),
	    "%u parked full replies in a bound of %u", parked, hiwat);
	ATF_CHECK_EQ(iters - parked, refused);
	close(P[0]);
	wait_child(pid);
	close(pfd[0]);
	close(pfd[1]);
}

/*
 * Rule 8, N5: every record reserves its size in its end's bound from its
 * commit.  With the bound full of async reservations, a chan_call(2) on a
 * blocking descriptor fails at once with EAGAIN and sends nothing (only
 * its own end's receives make that room); once a reply is received it is
 * sent.
 */
ATF_TC_WITHOUT_HEAD(call_own_bound_full_eagain);
ATF_TC_BODY(call_own_bound_full_eagain, tc)
{
	struct chan_msg req, rep, m;
	struct timespec past;
	char buf[64], rbuf[16];
	uint64_t token;
	u_int n;
	int P[2];

	pair(P);
	set_nonblock(P[0]);
	for (n = 0;; n++) {
		ATF_REQUIRE(n < recvspace());
		msg_init(&m, __DECONST(char *, "f"), 1, NULL, 0);
		if (chan_send(P[0], &m, CHAN_ASYNC_CALL, NULL) != 0)
			break;
		token = take_request(P[1], buf, sizeof(buf), NULL);
	}
	ATF_REQUIRE_EQ(EAGAIN, errno);
	/* Blocking again: the call still does not wait for its own room. */
	ATF_REQUIRE(fcntl(P[0], F_SETFL, 0) == 0);
	call_init(&req, &rep, "c", rbuf, sizeof(rbuf));
	ATF_CHECK_EQ(EAGAIN, fails(chan_call(P[0], &req, &rep, 0, NULL)));
	ATF_CHECK_EQ(0u, req.cm_flags & CHAN_RF_REQUEST);
	ATF_CHECK_EQ(0u, queued(P[1]));
	/* A reply received gives a reservation's room back. */
	ATF_REQUIRE(reply_to(P[1], token, "r") == 0);
	msg_init(&m, buf, sizeof(buf), NULL, 0);
	ATF_REQUIRE(chan_recv(P[0], &m, 0, NULL) == 0);
	ATF_REQUIRE(clock_gettime(CLOCK_MONOTONIC, &past) == 0);
	ATF_CHECK_EQ(ETIMEDOUT, fails(chan_call(P[0], &req, &rep, 0, &past)));
	ATF_CHECK_EQ(1u, queued(P[1]));
	close(P[0]);
	close(P[1]);
}

/*
 * Rule 8: a reply that comes for a parked call is kept charged to the
 * caller end's bound (its charge grows by the reply's, and goes back when
 * the call is resumed); when the bound cannot take it, the reply is
 * refused, the replier does not wait, and the resumed call ends with
 * ENOBUFS, the flag cleared.
 */
ATF_TC_WITHOUT_HEAD(call_parked_reply_enobufs);
ATF_TC_BODY(call_parked_reply_enobufs, tc)
{
	static char big[CHAN_MAX_MSG];
	struct chan_watch cw;
	struct chan_msg req, rep;
	struct killer k;
	char buf[64], rbuf[64];
	uint64_t token;
	u_int before;
	int P[2];

	pair(P);
	catch_signal(SIGUSR1, false);
	chan_watch_start(&cw);
	/* Kept and charged. */
	call_init(&req, &rep, "k", rbuf, sizeof(rbuf));
	killer_start(&k, &cw, SIGUSR1);
	ATF_REQUIRE_EQ(EINTR, fails(chan_call(P[0], &req, &rep, 0, NULL)));
	ATF_REQUIRE(pthread_join(k.thr, NULL) == 0);
	token = take_request(P[1], buf, sizeof(buf), NULL);
	before = end_bytes(P[0]);
	ATF_CHECK(before > 0);	/* the record's reservation */
	ATF_REQUIRE(reply_to(P[1], token, "kept") == 0);
	ATF_CHECK(end_bytes(P[0]) > before);
	ATF_CHECK_EQ(0, fails(chan_call(P[0], &req, &rep, CHAN_CALL_RESUME,
	    NULL)));
	ATF_CHECK(rep.cm_len == 4 && memcmp(rbuf, "kept", 4) == 0);
	ATF_CHECK_EQ(0u, end_bytes(P[0]));

	/* Parked, then its end's bound filled by the peer's messages. */
	call_init(&req, &rep, "n", rbuf, sizeof(rbuf));
	killer_start(&k, &cw, SIGUSR1);
	ATF_REQUIRE_EQ(EINTR, fails(chan_call(P[0], &req, &rep, 0, NULL)));
	ATF_REQUIRE(pthread_join(k.thr, NULL) == 0);
	token = take_request(P[1], buf, sizeof(buf), NULL);
	set_nonblock(P[1]);
	while (send_fds(P[1], big, sizeof(big), NULL, 0, 0) == 0)
		;
	ATF_REQUIRE_EQ(EAGAIN, errno);
	while (send_fds(P[1], "e", 1, NULL, 0, 0) == 0)
		;
	ATF_REQUIRE_EQ(EAGAIN, errno);
	/* The replier never waits: its reply is refused, not queued. */
	ATF_REQUIRE(reply_to(P[1], token, "lost") == 0);
	ATF_CHECK_EQ(ENOBUFS, fails(chan_call(P[0], &req, &rep,
	    CHAN_CALL_RESUME, NULL)));
	ATF_CHECK_EQ(0u, req.cm_flags & CHAN_RF_REQUEST);
	chan_watch_stop(&cw);
	close(P[0]);
	close(P[1]);
}

/*
 * Review M1: CHAN_MOVE closes the sender's descriptors as close(2) does.
 * A knote on a moved descriptor goes with it: a new file at that number
 * gets a knote of its own, whose events are reported (a knote left behind
 * would take the EV_ADD and keep watching the moved file).
 */
ATF_TC_WITHOUT_HEAD(move_closes_knote);
ATF_TC_BODY(move_closes_knote, tc)
{
	struct kevent ev;
	struct timespec zero = { 0, 0 };
	int P[2], a[2], b[2], kq, num;

	pair(P);
	kq = kqueue();
	ATF_REQUIRE(kq >= 0);
	ATF_REQUIRE(pipe(a) == 0 && pipe(b) == 0);
	num = a[0];
	EV_SET(&ev, num, EVFILT_READ, EV_ADD, 0, 0, (void *)1);
	ATF_REQUIRE(kevent(kq, &ev, 1, NULL, 0, NULL) == 0);
	ATF_REQUIRE(send_fds(P[0], "m", 1, &a[0], 1, CHAN_MOVE) == 0);
	ATF_CHECK_EQ(-1, fcntl(num, F_GETFD));
	/* Another file at the moved number, watched anew. */
	ATF_REQUIRE(dup2(b[0], num) == num);
	EV_SET(&ev, num, EVFILT_READ, EV_ADD, 0, 0, (void *)2);
	ATF_REQUIRE(kevent(kq, &ev, 1, NULL, 0, NULL) == 0);
	ATF_REQUIRE_EQ(1, write(b[1], "n", 1));
	memset(&ev, 0, sizeof(ev));
	ATF_CHECK_EQ(1, kevent(kq, NULL, 0, &ev, 1, &zero));
	ATF_CHECK_EQ((uintptr_t)num, ev.ident);
	ATF_CHECK_EQ((void *)2, ev.udata);
	/* The moved pipe's events reach no knote of this process. */
	ATF_REQUIRE(kevent(kq, NULL, 0, &ev, 1, &zero) >= 0);
	ATF_REQUIRE_EQ(1, write(a[1], "o", 1));
	ATF_CHECK_EQ(1, kevent(kq, NULL, 0, &ev, 1, &zero));
	ATF_CHECK_EQ((void *)2, ev.udata);
	close(kq);
	close(P[0]);
	close(P[1]);
}

/*
 * Review M1: a moved descriptor's close releases the process's POSIX
 * locks on the file (as any close(2) of it does).
 */
ATF_TC_WITHOUT_HEAD(move_closes_lock);
ATF_TC_BODY(move_closes_lock, tc)
{
	struct flock fl;
	pid_t pid;
	int P[2], fd;

	pair(P);
	fd = open("locked", O_RDWR | O_CREAT, 0600);
	ATF_REQUIRE(fd >= 0);
	memset(&fl, 0, sizeof(fl));
	fl.l_type = F_WRLCK;
	fl.l_whence = SEEK_SET;
	ATF_REQUIRE(fcntl(fd, F_SETLK, &fl) == 0);
	ATF_REQUIRE(send_fds(P[0], "m", 1, &fd, 1, CHAN_MOVE) == 0);
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		fd = open("locked", O_RDWR);
		if (fd < 0)
			_exit(1);
		memset(&fl, 0, sizeof(fl));
		fl.l_type = F_WRLCK;
		fl.l_whence = SEEK_SET;
		if (fcntl(fd, F_GETLK, &fl) != 0)
			_exit(2);
		_exit(fl.l_type == F_UNLCK ? 0 : 3);
	}
	wait_child(pid);
	close(P[0]);
	close(P[1]);
}

/*
 * Review M1: a moved message queue descriptor's close runs the file's
 * fo_fdclose, which removes the process's notification registered through
 * it: the queue takes a new one.
 */
ATF_TC(move_closes_mqueue);
ATF_TC_HEAD(move_closes_mqueue, tc)
{
	atf_tc_set_md_var(tc, "require.kmods", "mqueuefs");
}
ATF_TC_BODY(move_closes_mqueue, tc)
{
	struct sigevent sev;
	char name[64];
	mqd_t q, q2;
	int P[2], fd;

	snprintf(name, sizeof(name), "/channel_test_%d", (int)getpid());
	q = mq_open(name, O_RDWR | O_CREAT, 0600, NULL);
	ATF_REQUIRE_MSG(q != (mqd_t)-1, "mq_open: %s", strerror(errno));
	memset(&sev, 0, sizeof(sev));
	sev.sigev_notify = SIGEV_SIGNAL;
	sev.sigev_signo = SIGUSR2;
	ATF_REQUIRE(mq_notify(q, &sev) == 0);
	pair(P);
	fd = mq_getfd_np(q);
	ATF_REQUIRE(send_fds(P[0], "m", 1, &fd, 1, CHAN_MOVE) == 0);
	q2 = mq_open(name, O_RDWR);
	ATF_REQUIRE(q2 != (mqd_t)-1);
	ATF_CHECK_EQ_MSG(0, fails(mq_notify(q2, &sev)),
	    "the moved descriptor's notification is still registered");
	(void)mq_close(q2);
	(void)mq_unlink(name);
	close(P[0]);
	close(P[1]);
}

/*
 * Review M2, 5.9 (test kernel): an end revoked while a call of its holder
 * is parked with its reply gives EPERM on the resume and delivers nothing;
 * the record and its reply go.
 */
static void
require_test_hooks(void)
{
	if (sysctlbyname("debug.chan.test_revoke", NULL, NULL, NULL, 0) != 0)
		atf_tc_skip("DEFERRED_TEST_KERNEL_TIER: needs the channel(4) "
		    "test hooks of a test kernel (GENERIC-TEST, options "
		    "CHAN_TEST_HOOKS)");
}

static void
test_revoke(int fd)
{
	ATF_REQUIRE_MSG(sysctlbyname("debug.chan.test_revoke", NULL, NULL, &fd,
	    sizeof(fd)) == 0, "debug.chan.test_revoke: %s", strerror(errno));
}

ATF_TC(revoke_parked_reply_not_delivered);
ATF_TC_HEAD(revoke_parked_reply_not_delivered, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(revoke_parked_reply_not_delivered, tc)
{
	struct chan_watch cw;
	struct chan_msg req, rep;
	struct killer k;
	char buf[64], rbuf[64];
	uint64_t token;
	int P[2];

	require_test_hooks();
	pair(P);
	catch_signal(SIGUSR1, false);
	chan_watch_start(&cw);
	call_init(&req, &rep, "r", rbuf, sizeof(rbuf));
	killer_start(&k, &cw, SIGUSR1);
	ATF_REQUIRE_EQ(EINTR, fails(chan_call(P[0], &req, &rep, 0, NULL)));
	ATF_REQUIRE(pthread_join(k.thr, NULL) == 0);
	token = take_request(P[1], buf, sizeof(buf), NULL);
	ATF_REQUIRE(reply_to(P[1], token, "secret") == 0);
	test_revoke(P[0]);
	memset(rbuf, 0, sizeof(rbuf));
	ATF_CHECK_EQ(EPERM, fails(chan_call(P[0], &req, &rep, CHAN_CALL_RESUME,
	    NULL)));
	ATF_CHECK_EQ(0u, req.cm_flags & CHAN_RF_REQUEST);
	ATF_CHECK_EQ(0, rbuf[0]);
	chan_watch_stop(&cw);
	close(P[0]);
	close(P[1]);
}

/*
 * Review M2, 5.9 (test kernel): the peer of a revoked end sees it gone.
 * Its sends and calls give ECONNRESET at once (none queues into an end
 * nobody can read), what was queued for it before stays readable and then
 * ECONNRESET, and its filters report EV_EOF with ECONNRESET; the revoked
 * end's own operations give EPERM.
 */
ATF_TC(revoke_peer_sees_gone);
ATF_TC_HEAD(revoke_peer_sees_gone, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(revoke_peer_sees_gone, tc)
{
	struct kevent ev;
	struct timespec zero = { 0, 0 };
	struct pollfd pfd;
	char buf[16];
	int P[2], kq;

	require_test_hooks();
	pair(P);
	ATF_REQUIRE(send_str(P[1], "before") == 0);
	kq = kqueue();
	ATF_REQUIRE(kq >= 0);
	EV_SET(&ev, P[0], EVFILT_WRITE, EV_ADD, 0, 0, NULL);
	ATF_REQUIRE(kevent(kq, &ev, 1, NULL, 0, NULL) == 0);
	test_revoke(P[1]);
	ATF_CHECK_EQ(ECONNRESET, fails(send_str(P[0], "x")));
	memset(&ev, 0, sizeof(ev));
	ATF_REQUIRE_EQ(1, kevent(kq, NULL, 0, &ev, 1, &zero));
	ATF_CHECK((ev.flags & EV_EOF) != 0);
	ATF_CHECK_EQ((u_int)ECONNRESET, ev.fflags);
	pfd.fd = P[0];
	pfd.events = POLLOUT;
	ATF_REQUIRE_EQ(1, poll(&pfd, 1, 0));
	ATF_CHECK((pfd.revents & POLLHUP) != 0);
	recv_str(P[0], buf, sizeof(buf));
	ATF_CHECK_STREQ("before", buf);
	ATF_CHECK_EQ(ECONNRESET, fails(recv_fds(P[0], buf, sizeof(buf), NULL,
	    0, NULL, NULL, 0)));
	ATF_CHECK_EQ(EPERM, fails(send_str(P[1], "y")));
	ATF_CHECK_EQ(EPERM, fails(recv_fds(P[1], buf, sizeof(buf), NULL, 0,
	    NULL, NULL, 0)));
	close(kq);
	close(P[0]);
	close(P[1]);
}

/*
 * S2 (channel-ipc-promotion.md 13, D-S2.2), test kernel: an end revoked
 * while a thread sleeps in chan_recv(2) on it, the end having O_ASYNC and
 * an owner.  The sleeper wakes with EPERM and the owner gets SIGIO; the
 * revoke takes the pair's mutex, then SIGIO_LOCK and the owner's proc or
 * pgrp lock, from a context that holds no other lock, and WITNESS reports
 * no lock-order reversal (the run fails on one).
 */
struct revoker {
	struct chan_watch *cw;
	long		tid;
	int		fd;
	bool		done;
	pthread_t	thr;
};

static void *
revoker_main(void *arg)
{
	struct revoker *r = arg;

	if (chan_watch_next(r->cw, r->tid, 'r')) {
		test_revoke(r->fd);
		r->done = true;
	}
	return (NULL);
}

static void
revoke_async_owner(pid_t owner)
{
	struct timespec zero = { 0, 0 };
	struct chan_watch cw;
	struct revoker r;
	sigset_t set;
	char buf[16];
	int P[2];

	require_test_hooks();
	pair(P);
	/* Ignored by default, so discarded even while blocked: catch it. */
	catch_signal(SIGIO, false);
	sigemptyset(&set);
	sigaddset(&set, SIGIO);
	ATF_REQUIRE(sigprocmask(SIG_BLOCK, &set, NULL) == 0);
	ATF_REQUIRE(fcntl(P[1], F_SETOWN, owner) == 0);
	ATF_REQUIRE(fcntl(P[1], F_SETFL, O_ASYNC) == 0);
	ATF_REQUIRE_EQ(-1, sigtimedwait(&set, NULL, &zero));
	chan_watch_start(&cw);
	memset(&r, 0, sizeof(r));
	r.cw = &cw;
	r.tid = self_tid();
	r.fd = P[1];
	ATF_REQUIRE(pthread_create(&r.thr, NULL, revoker_main, &r) == 0);
	ATF_CHECK_EQ(EPERM, fails(recv_fds(P[1], buf, sizeof(buf), NULL, 0,
	    NULL, NULL, 0)));
	chan_watch_end(&cw);
	ATF_REQUIRE(pthread_join(r.thr, NULL) == 0);
	chan_watch_stop(&cw);
	ATF_CHECK(r.done);
	ATF_CHECK_EQ(SIGIO, sigtimedwait(&set, NULL, &zero));
	ATF_CHECK_EQ(ECONNRESET, fails(send_str(P[0], "x")));
	ATF_REQUIRE(sigprocmask(SIG_UNBLOCK, &set, NULL) == 0);
	close(P[0]);
	close(P[1]);
}

ATF_TC(revoke_async_owner_process);
ATF_TC_HEAD(revoke_async_owner_process, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(revoke_async_owner_process, tc)
{
	revoke_async_owner(getpid());
}

ATF_TC(revoke_async_owner_pgrp);
ATF_TC_HEAD(revoke_async_owner_pgrp, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(revoke_async_owner_pgrp, tc)
{
	/* A process group of its own: dtrace(1), forked later, joins it. */
	if (getpgid(0) != getpid())
		ATF_REQUIRE(setpgid(0, 0) == 0);
	revoke_async_owner(-getpgid(0));
}

/*
 * Review M3, 5.2: a receive that cannot install its descriptors (EMFILE
 * at RLIMIT_NOFILE) consumes nothing: the message stays at the head of
 * the queue and a later receive gets it whole; a request so kept can
 * still be answered, and its caller gets the reply.
 */
ATF_TC_WITHOUT_HEAD(recv_emfile_keeps_message);
ATF_TC_BODY(recv_emfile_keeps_message, tc)
{
	struct chan_watch cw;
	struct rlimit rl, low;
	struct chan_msg m;
	char buf[16];
	uint64_t token;
	int P[2], pfd[2], got[2], lowest;
	u_int nfds;
	pid_t pid;

	pair(P);
	ATF_REQUIRE(pipe(pfd) == 0);
	/* Watching before the fork: the child's wait for its reply. */
	chan_watch_dtrace(&cw,
	    "BEGIN { printf(\"READY\\n\"); }\n"
	    "chan:::wait-start /ppid == $1 && arg1 == 99/ {\n"
	    "	printf(\"W %d\\n\", tid); exit(0); }\n");
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		struct chan_msg req, rep;
		char rbuf[16];

		/* A request carrying two descriptors. */
		msg_init(&req, __DECONST(char *, "q"), 1, pfd, 2);
		msg_init(&rep, rbuf, sizeof(rbuf), NULL, 0);
		if (chan_call(P[0], &req, &rep, 0, NULL) != 0)
			_exit(1);
		_exit(rep.cm_len == 1 && rbuf[0] == 'a' ? 0 : 2);
	}
	/* The child's call waits ('c', 99): its request is queued. */
	ATF_REQUIRE(fgets(buf, sizeof(buf), cw.out) != NULL);
	chan_watch_stop(&cw);
	ATF_REQUIRE(getrlimit(RLIMIT_NOFILE, &rl) == 0);
	lowest = dup(0);
	ATF_REQUIRE(lowest >= 0);
	close(lowest);
	low = rl;
	low.rlim_cur = lowest;
	ATF_REQUIRE(setrlimit(RLIMIT_NOFILE, &low) == 0);
	msg_init(&m, buf, sizeof(buf), got, 2);
	ATF_CHECK_EQ(EMFILE, fails(chan_recv(P[1], &m, 0, NULL)));
	ATF_REQUIRE(setrlimit(RLIMIT_NOFILE, &rl) == 0);
	ATF_CHECK_EQ(1u, queued(P[1]));
	ATF_CHECK_EQ(-1, fcntl(lowest, F_GETFD));
	msg_init(&m, buf, sizeof(buf), got, 2);
	ATF_REQUIRE(chan_recv(P[1], &m, 0, NULL) == 0);
	nfds = m.cm_nfds;
	token = m.cm_token;
	ATF_CHECK_EQ(2u, nfds);
	ATF_CHECK((m.cm_flags & CHAN_RF_REQUEST) != 0);
	ATF_REQUIRE(reply_to(P[1], token, "a") == 0);
	wait_child(pid);
	close(got[0]);
	close(got[1]);
	close(P[0]);
	close(P[1]);
}

/*
 * Review M3 (test kernel): a receive check that refuses a carried
 * descriptor (the place of mac_file_check_receive()) consumes nothing:
 * the message stays queued and is received once the check admits it.
 */
ATF_TC_WITH_CLEANUP(recv_refused_keeps_message);
ATF_TC_HEAD(recv_refused_keeps_message, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(recv_refused_keeps_message, tc)
{
	char buf[16];
	int P[2], pfd[2], got, on, off;
	u_int nfds;

	require_test_hooks();
	pair(P);
	ATF_REQUIRE(pipe(pfd) == 0);
	ATF_REQUIRE(send_fds(P[0], "d", 1, &pfd[0], 1, 0) == 0);
	on = 1;
	off = 0;
	ATF_REQUIRE(sysctlbyname("debug.chan.test_refuse_recv", NULL, NULL,
	    &on, sizeof(on)) == 0);
	ATF_CHECK_EQ(EACCES, fails(recv_fds(P[1], buf, sizeof(buf), &got, 1,
	    NULL, NULL, 0)));
	ATF_REQUIRE(sysctlbyname("debug.chan.test_refuse_recv", NULL, NULL,
	    &off, sizeof(off)) == 0);
	ATF_CHECK_EQ(1u, queued(P[1]));
	ATF_REQUIRE(recv_fds(P[1], buf, sizeof(buf), &got, 1, NULL, &nfds,
	    0) == 0);
	ATF_CHECK_EQ(1u, nfds);
	close(got);
	close(P[0]);
	close(P[1]);
}
ATF_TC_CLEANUP(recv_refused_keeps_message, tc)
{
	int off = 0;

	/* A failed body must not leave every receive check refusing. */
	(void)sysctlbyname("debug.chan.test_refuse_recv", NULL, NULL, &off,
	    sizeof(off));
}

/*
 * Review L2: a listener with a backlog of 0 admits one connection, as
 * listen(2) does.
 */
ATF_TC_WITHOUT_HEAD(listen_backlog_zero_admits_one);
ATF_TC_BODY(listen_backlog_zero_admits_one, tc)
{
	struct chan_info ci;
	int L[2], c1, s1;

	ATF_REQUIRE(chan_listen(L, 0, 0, 0) == 0);
	c1 = chan_connect(L[1], 0);
	ATF_REQUIRE_MSG(c1 >= 0, "connect: %s", strerror(errno));
	ATF_CHECK_EQ(EAGAIN, fails(chan_connect(L[1], 0)));
	s1 = chan_accept(L[0], 0, &ci);
	ATF_CHECK(s1 >= 0);
	close(s1);
	close(c1);
	close(L[0]);
	close(L[1]);
}

/*
 * Review L3: CHAN_CTL_SHUTDOWN on a listener, as shutdown(2) on a
 * listening socket, wakes an accept that sleeps with ECONNABORTED; a
 * connection pending before can still be accepted, later accepts give
 * ECONNABORTED and new connections ECONNRESET.
 */
struct accepter {
	int		listener;
	int		error;
	pthread_t	thr;
};

static void *
accepter_main(void *arg)
{
	struct accepter *a = arg;
	int fd;

	fd = chan_accept(a->listener, 0, NULL);
	a->error = fd < 0 ? errno : 0;
	if (fd >= 0)
		close(fd);
	return (NULL);
}

ATF_TC_WITHOUT_HEAD(listener_shutdown_wakes_accept);
ATF_TC_BODY(listener_shutdown_wakes_accept, tc)
{
	struct chan_watch cw;
	struct chan_info ci;
	struct accepter a;
	int L[2], c1, s1;

	ATF_REQUIRE(chan_listen(L, 0, 0, 2) == 0);
	chan_watch_start(&cw);
	a.listener = L[0];
	a.error = -1;
	ATF_REQUIRE(pthread_create(&a.thr, NULL, accepter_main, &a) == 0);
	(void)watch_any(&cw, 'a');
	ATF_REQUIRE(chan_ctl(L[0], CHAN_CTL_SHUTDOWN, NULL) == 0);
	ATF_REQUIRE(pthread_join(a.thr, NULL) == 0);
	ATF_CHECK_EQ(ECONNABORTED, a.error);
	chan_watch_stop(&cw);
	ATF_CHECK_EQ(ECONNRESET, fails(chan_connect(L[1], 0)));
	ATF_REQUIRE(chan_ctl(L[0], CHAN_CTL_INFO, &ci) == 0);
	ATF_CHECK_EQ((uint32_t)CHAN_S_SHUTDOWN, ci.ci_state);
	close(L[0]);
	close(L[1]);

	/* Pending before the shutdown: still accepted, then ECONNABORTED. */
	ATF_REQUIRE(chan_listen(L, 0, 0, 2) == 0);
	c1 = chan_connect(L[1], 0);
	ATF_REQUIRE(c1 >= 0);
	ATF_REQUIRE(chan_ctl(L[0], CHAN_CTL_SHUTDOWN, NULL) == 0);
	s1 = chan_accept(L[0], 0, NULL);
	ATF_CHECK(s1 >= 0);
	ATF_CHECK_EQ(ECONNABORTED, fails(chan_accept(L[0], 0, NULL)));
	close(s1);
	close(c1);
	close(L[0]);
	close(L[1]);
}

/*
 * Review L4: a cancel after CHAN_CTL_SHUTDOWN does not take its
 * reservation from an account the shutdown already zeroed.
 */
ATF_TC_WITHOUT_HEAD(shutdown_then_cancel_accounting);
ATF_TC_BODY(shutdown_then_cancel_accounting, tc)
{
	struct chan_msg m;
	uint64_t token;
	int P[2];

	pair(P);
	msg_init(&m, __DECONST(char *, "a"), 1, NULL, 0);
	ATF_REQUIRE(chan_send(P[0], &m, CHAN_ASYNC_CALL, NULL) == 0);
	token = m.cm_token;
	ATF_CHECK(end_bytes(P[0]) > 0);
	ATF_REQUIRE(chan_ctl(P[0], CHAN_CTL_SHUTDOWN, NULL) == 0);
	ATF_CHECK_EQ(0u, end_bytes(P[0]));
	ATF_REQUIRE(chan_ctl(P[0], CHAN_CTL_CANCEL, &token) == 0);
	ATF_CHECK_EQ(0u, end_bytes(P[0]));
	close(P[0]);
	close(P[1]);
}

/*
 * Review L6: O_ASYNC on an end, with an owner set (F_SETOWN), sends SIGIO
 * when a message arrives, as on a socket; a listener refuses O_ASYNC.
 */
ATF_TC_WITHOUT_HEAD(sigio_on_message);
ATF_TC_BODY(sigio_on_message, tc)
{
	struct timespec ts = { 30, 0 };
	sigset_t set;
	int P[2], L[2];

	pair(P);
	/*
	 * SIGIO is ignored by default, and an ignored signal is discarded
	 * even while blocked (kern.sig_discard_ign): catch it.
	 */
	catch_signal(SIGIO, false);
	sigemptyset(&set);
	sigaddset(&set, SIGIO);
	ATF_REQUIRE(sigprocmask(SIG_BLOCK, &set, NULL) == 0);
	ATF_REQUIRE(fcntl(P[1], F_SETOWN, getpid()) == 0);
	ATF_CHECK_EQ(getpid(), fcntl(P[1], F_GETOWN));
	ATF_REQUIRE(fcntl(P[1], F_SETFL, O_ASYNC) == 0);
	ATF_CHECK((fcntl(P[1], F_GETFL) & O_ASYNC) != 0);
	ATF_REQUIRE(send_str(P[0], "s") == 0);
	ATF_CHECK_EQ(SIGIO, sigtimedwait(&set, NULL, &ts));
	ATF_REQUIRE(chan_listen(L, 0, 0, 1) == 0);
	ATF_CHECK_EQ(-1, fcntl(L[0], F_SETFL, O_ASYNC));
	ATF_CHECK((fcntl(L[0], F_GETFL) & O_ASYNC) == 0);
	close(L[0]);
	close(L[1]);
	close(P[0]);
	close(P[1]);
}

/*
 * Review L7: CHAN_CLOEXEC (and CHAN_CLOFORK) on chan_recv(2) and
 * chan_call(2) set close-on-exec on the descriptors a message delivers, as
 * recvmsg(2)'s MSG_CMSG_CLOEXEC; without it they arrive without.
 */
ATF_TC_WITHOUT_HEAD(recv_cloexec);
ATF_TC_BODY(recv_cloexec, tc)
{
	char buf[16];
	int P[2], pfd[2], got;

	pair(P);
	ATF_REQUIRE(pipe(pfd) == 0);
	ATF_REQUIRE(send_fds(P[0], "c", 1, &pfd[0], 1, 0) == 0);
	ATF_REQUIRE(recv_fds(P[1], buf, sizeof(buf), &got, 1, NULL, NULL,
	    CHAN_CLOEXEC) == 0);
	ATF_CHECK((fcntl(got, F_GETFD) & FD_CLOEXEC) != 0);
	close(got);
	ATF_REQUIRE(send_fds(P[0], "c", 1, &pfd[0], 1, 0) == 0);
	ATF_REQUIRE(recv_fds(P[1], buf, sizeof(buf), &got, 1, NULL, NULL,
	    0) == 0);
	ATF_CHECK((fcntl(got, F_GETFD) & FD_CLOEXEC) == 0);
	close(got);
	close(P[0]);
	close(P[1]);
}

/*
 * Review L10: the reply struct of a chan_call(2) reports no receive flags
 * (cm_flags 0), whatever the caller left there.
 */
ATF_TC_WITHOUT_HEAD(call_reply_flags_zero);
ATF_TC_BODY(call_reply_flags_zero, tc)
{
	struct chan_watch cw;
	struct chan_msg req, rep;
	struct killer k;
	char buf[64], rbuf[64];
	uint64_t token;
	int P[2];

	pair(P);
	catch_signal(SIGUSR1, false);
	chan_watch_start(&cw);
	call_init(&req, &rep, "f", rbuf, sizeof(rbuf));
	killer_start(&k, &cw, SIGUSR1);
	ATF_REQUIRE_EQ(EINTR, fails(chan_call(P[0], &req, &rep, 0, NULL)));
	ATF_REQUIRE(pthread_join(k.thr, NULL) == 0);
	token = take_request(P[1], buf, sizeof(buf), NULL);
	ATF_REQUIRE(reply_to(P[1], token, "r") == 0);
	rep.cm_flags = 0xdead;
	ATF_CHECK_EQ(0, fails(chan_call(P[0], &req, &rep, CHAN_CALL_RESUME,
	    NULL)));
	ATF_CHECK_EQ(0u, rep.cm_flags);
	chan_watch_stop(&cw);
	close(P[0]);
	close(P[1]);
}

/*
 * Review L8: kern.ipc.chan.recvspace refuses a bound above a socket
 * buffer's (kern.ipc.maxsockbuf), so that no bound check can wrap.
 */
ATF_TC(recvspace_bounded_by_maxsockbuf);
ATF_TC_HEAD(recvspace_bounded_by_maxsockbuf, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(recvspace_bounded_by_maxsockbuf, tc)
{
	u_long maxsb;
	size_t len;
	u_int v;

	len = sizeof(maxsb);
	ATF_REQUIRE(sysctlbyname("kern.ipc.maxsockbuf", &maxsb, &len, NULL,
	    0) == 0);
	v = maxsb < UINT_MAX ? (u_int)maxsb + 1 : UINT_MAX;
	ATF_CHECK_EQ(EINVAL, fails(sysctlbyname("kern.ipc.chan.recvspace",
	    NULL, NULL, &v, sizeof(v))));
	v = UINT_MAX - 1;
	ATF_CHECK_EQ(EINVAL, fails(sysctlbyname("kern.ipc.chan.recvspace",
	    NULL, NULL, &v, sizeof(v))));
}

/*
 * Review I1: a descriptor without limits is described as unlimited
 * (CHAN_FD_RIGHTS_ALL); one limited to reading as exactly that.
 */
ATF_TC_WITHOUT_HEAD(fdinfo_unlimited_and_limited);
ATF_TC_BODY(fdinfo_unlimited_and_limited, tc)
{
	struct chan_fdinfo info;
	struct chan_msg m;
	cap_rights_t r;
	char buf[16];
	int P[2], pfd[2], got;

	pair(P);
	ATF_REQUIRE(pipe(pfd) == 0);
	ATF_REQUIRE(send_fds(P[0], "u", 1, &pfd[0], 1, 0) == 0);
	msg_init(&m, buf, sizeof(buf), &got, 1);
	m.cm_fdinfo = &info;
	ATF_REQUIRE(chan_recv(P[1], &m, 0, NULL) == 0);
	ATF_CHECK((info.rights & CHAN_FD_RIGHTS_ALL) != 0);
	ATF_CHECK((info.rights & CHAN_FD_RIGHTS_EXACT) == 0);
	close(got);
	cap_rights_init(&r, CAP_READ);
	ATF_REQUIRE(cap_rights_limit(pfd[0], &r) == 0);
	ATF_REQUIRE(send_fds(P[0], "l", 1, &pfd[0], 1, 0) == 0);
	msg_init(&m, buf, sizeof(buf), &got, 1);
	m.cm_fdinfo = &info;
	ATF_REQUIRE(chan_recv(P[1], &m, 0, NULL) == 0);
	ATF_CHECK_EQ(CHAN_FD_RIGHT_READ | CHAN_FD_RIGHTS_EXACT, info.rights);
	close(got);
	close(P[0]);
	close(P[1]);
}

/*
 * S2 (channel-ipc-promotion.md 13.1, review 1 M1): the mac_capability(4)
 * channel commands are answered only on the ends that
 * mac_capability_channel_create(2) makes.  Any other channel(4) end
 * answers each of them with ENOTTY, as on dev, so its holders' CAP_SEND,
 * CAP_RECV and CAP_SHUTDOWN limits and its charge stand.
 */
static const struct {
	u_long		cmd;
	const char	*name;
} shim_cmds[] = {
	{ MAC_CAPABILITY_SENDMSG, "SENDMSG" },
	{ MAC_CAPABILITY_SENDMSG_V2, "SENDMSG_V2" },
	{ MAC_CAPABILITY_RECVMSG, "RECVMSG" },
	{ MAC_CAPABILITY_RECVMSG_V2, "RECVMSG_V2" },
	{ MAC_CAPABILITY_RECVMSG_V3, "RECVMSG_V3" },
	{ MAC_CAPABILITY_RECVMSG_V4, "RECVMSG_V4" },
	{ MAC_CAPABILITY_CHANNEL_CALL, "CHANNEL_CALL" },
	{ MAC_CAPABILITY_CALL, "CALL" },
	{ MAC_CAPABILITY_GETINFO, "GETINFO" },
	{ MAC_CAPABILITY_REVOKE_SEND, "REVOKE_SEND" },
	{ MAC_CAPABILITY_REVOKE_RECV, "REVOKE_RECV" },
	{ MAC_CAPABILITY_REVOKE_CALL, "REVOKE_CALL" },
	{ MAC_CAPABILITY_REVOKE_MINT, "REVOKE_MINT" },
	{ MAC_CAPABILITY_TERMINATE, "TERMINATE" },
	{ MAC_CAPABILITY_MINT_INSTANCE, "MINT_INSTANCE" },
};

/* Every shim command on fd is ENOTTY; fd and its peer still talk. */
static void
check_no_shim(int fd, int peer, const char *what)
{
	static char arg[4096];	/* larger than any of their arguments */
	char buf[16];
	size_t i;
	int fl;

	/*
	 * Non-blocking, so that on a kernel whose shim answered here the
	 * receive commands fail at once, naming the command, instead of
	 * waiting on an empty queue until the body times out.
	 */
	fl = fcntl(fd, F_GETFL);
	ATF_REQUIRE(fl != -1);
	ATF_REQUIRE(fcntl(fd, F_SETFL, fl | O_NONBLOCK) == 0);
	for (i = 0; i < nitems(shim_cmds); i++) {
		memset(arg, 0, sizeof(arg));
		ATF_CHECK_EQ_MSG(ENOTTY, fails(ioctl(fd, shim_cmds[i].cmd,
		    arg)), "%s: %s answered %s", what, shim_cmds[i].name,
		    strerror(errno));
	}
	ATF_REQUIRE(fcntl(fd, F_SETFL, fl) == 0);
	/* Neither TERMINATE nor a REVOKE took effect. */
	ATF_REQUIRE_EQ_MSG(0, send_str(fd, "a"), "%s: send after: %s", what,
	    strerror(errno));
	recv_str(peer, buf, sizeof(buf));
	ATF_CHECK_STREQ("a", buf);
	ATF_REQUIRE_EQ(0, send_str(peer, "b"));
	recv_str(fd, buf, sizeof(buf));
	ATF_CHECK_STREQ("b", buf);
}

ATF_TC_WITHOUT_HEAD(shim_commands_enotty_on_native_ends);
ATF_TC_BODY(shim_commands_enotty_on_native_ends, tc)
{
	int L[2], P[2], c, s;

	pair(P);
	check_no_shim(P[0], P[1], "chan_pair end");
	check_no_shim(P[1], P[0], "chan_pair peer");
	ATF_REQUIRE(chan_listen(L, 0, 0x5b2, 1) == 0);
	c = chan_connect(L[1], 0);
	ATF_REQUIRE_MSG(c >= 0, "connect: %s", strerror(errno));
	s = chan_accept(L[0], 0, NULL);
	ATF_REQUIRE_MSG(s >= 0, "accept: %s", strerror(errno));
	check_no_shim(c, s, "connected end");
	check_no_shim(s, c, "accepted end");
	close(c);
	close(s);
	close(L[0]);
	close(L[1]);
	close(P[0]);
	close(P[1]);
}

/*
 * The same with Capsicum: an end limited to CAP_RECV, CAP_EVENT and
 * CAP_IOCTL (CAP_IOCTL kept for FIONREAD) can neither send nor shut the
 * pair down, by chan_send(2), chan_ctl(2) or the shim's SENDMSG and
 * TERMINATE.
 */
ATF_TC_WITHOUT_HEAD(shim_cap_ioctl_no_send_or_shutdown);
ATF_TC_BODY(shim_cap_ioctl_no_send_or_shutdown, tc)
{
	struct mac_capability_sendmsg_args sa;
	cap_rights_t rights;
	char buf[16];
	int P[2], n;

	pair(P);
	cap_rights_init(&rights, CAP_RECV, CAP_EVENT, CAP_IOCTL);
	ATF_REQUIRE(cap_rights_limit(P[0], &rights) == 0);
	memset(&sa, 0, sizeof(sa));
	sa.payload = "x";
	sa.payload_len = 1;
	ATF_CHECK_EQ(ENOTTY, fails(ioctl(P[0], MAC_CAPABILITY_SENDMSG, &sa)));
	ATF_CHECK_EQ(ENOTTY, fails(ioctl(P[0], MAC_CAPABILITY_TERMINATE)));
	ATF_CHECK_EQ(ENOTCAPABLE, fails(send_str(P[0], "x")));
	ATF_CHECK_EQ(ENOTCAPABLE, fails(chan_ctl(P[0], CHAN_CTL_SHUTDOWN,
	    NULL)));
	/*
	 * Nothing was sent (a receive that does not wait), and the pair is
	 * alive both ways.
	 */
	ATF_REQUIRE(fcntl(P[1], F_SETFL, O_NONBLOCK) == 0);
	ATF_CHECK_EQ(EAGAIN, fails(recv_fds(P[1], buf, sizeof(buf), NULL, 0,
	    NULL, NULL, 0)));
	ATF_REQUIRE_EQ(0, send_str(P[1], "y"));
	ATF_REQUIRE(ioctl(P[0], FIONREAD, &n) == 0);
	ATF_CHECK_EQ(1, n);
	recv_str(P[0], buf, sizeof(buf));
	ATF_CHECK_STREQ("y", buf);
	close(P[0]);
	close(P[1]);
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, r1_fifo_with_descriptors);
	ATF_TP_ADD_TC(tp, r2_r14_peer_close);
	ATF_TP_ADD_TC(tp, r14_waiting_recv_econnreset);
	ATF_TP_ADD_TC(tp, r3_transfer_states);
	ATF_TP_ADD_TC(tp, r4_spec_narrows_copy_only);
	ATF_TP_ADD_TC(tp, r5_move_closes_on_acceptance);
	ATF_TP_ADD_TC(tp, r6_emsgsize_reports_sizes);
	ATF_TP_ADD_TC(tp, r7_call_reply_to_caller);
	ATF_TP_ADD_TC(tp, r8_deadline_kept_across_restart);
	ATF_TP_ADD_TC(tp, r9_eintr_parks_and_resumes);
	ATF_TP_ADD_TC(tp, r10_stamp_names_sender);
	ATF_TP_ADD_TC(tp, r13_nofdrecv_admits_channel_receipt);
	ATF_TP_ADD_TC(tp, r15_restart_resumes_not_resent);
	ATF_TP_ADD_TC(tp, call_token_before_sleep);
	ATF_TP_ADD_TC(tp, call_entry_table);
	ATF_TP_ADD_TC(tp, call_handler_nested_call);
	ATF_TP_ADD_TC(tp, call_cancel_and_closed_end);
	ATF_TP_ADD_TC(tp, call_two_parked_independent);
	ATF_TP_ADD_TC(tp, call_siglongjmp_thread_exit);
	ATF_TP_ADD_TC(tp, call_timeout_late_reply_discarded);
	ATF_TP_ADD_TC(tp, call_oversized_reply_resume);
	ATF_TP_ADD_TC(tp, async_calls_reserve);
	ATF_TP_ADD_TC(tp, async_call_never_waits_for_own_bound);
	ATF_TP_ADD_TC(tp, charge_fd_needs_bootstrap);
	ATF_TP_ADD_TC(tp, bound_reserved_enobufs);
	ATF_TP_ADD_TC(tp, bound_and_empty_queue);
	ATF_TP_ADD_TC(tp, free_chain_iterative);
	ATF_TP_ADD_TC(tp, shutdown_end);
	ATF_TP_ADD_TC(tp, listener_connector_lifetimes);
	ATF_TP_ADD_TC(tp, connect_waits_only_with_chan_wait);
	ATF_TP_ADD_TC(tp, call_room_follows_send_rule);
	ATF_TP_ADD_TC(tp, token_struct_unwritable_efault);
	ATF_TP_ADD_TC(tp, call_parked_freed_at_exec);
	ATF_TP_ADD_TC(tp, capability_mode_and_rights);
	ATF_TP_ADD_TC(tp, readiness);
	ATF_TP_ADD_TC(tp, deadline_rules);
	ATF_TP_ADD_TC(tp, no_wakeup_without_sleeper);
	ATF_TP_ADD_TC(tp, no_wakeup_after_past_deadline);
	ATF_TP_ADD_TC(tp, procstat_files);
	ATF_TP_ADD_TC(tp, call_parked_bounded_by_end);
	ATF_TP_ADD_TC(tp, call_own_bound_full_eagain);
	ATF_TP_ADD_TC(tp, call_parked_reply_enobufs);
	ATF_TP_ADD_TC(tp, move_closes_knote);
	ATF_TP_ADD_TC(tp, move_closes_lock);
	ATF_TP_ADD_TC(tp, move_closes_mqueue);
	ATF_TP_ADD_TC(tp, revoke_parked_reply_not_delivered);
	ATF_TP_ADD_TC(tp, revoke_peer_sees_gone);
	ATF_TP_ADD_TC(tp, revoke_async_owner_process);
	ATF_TP_ADD_TC(tp, revoke_async_owner_pgrp);
	ATF_TP_ADD_TC(tp, recv_emfile_keeps_message);
	ATF_TP_ADD_TC(tp, recv_refused_keeps_message);
	ATF_TP_ADD_TC(tp, listen_backlog_zero_admits_one);
	ATF_TP_ADD_TC(tp, listener_shutdown_wakes_accept);
	ATF_TP_ADD_TC(tp, shutdown_then_cancel_accounting);
	ATF_TP_ADD_TC(tp, sigio_on_message);
	ATF_TP_ADD_TC(tp, recv_cloexec);
	ATF_TP_ADD_TC(tp, call_reply_flags_zero);
	ATF_TP_ADD_TC(tp, recvspace_bounded_by_maxsockbuf);
	ATF_TP_ADD_TC(tp, fdinfo_unlimited_and_limited);
	ATF_TP_ADD_TC(tp, shim_commands_enotty_on_native_ends);
	ATF_TP_ADD_TC(tp, shim_cap_ioctl_no_send_or_shutdown);
	return (atf_no_error());
}
