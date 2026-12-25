/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * The channel contract pinned before channels became a descriptor type of
 * their own (5bsd-designs/channel-ipc-promotion.md, slice S0), on the
 * channel(4) calls: chan_pair(2), chan_send(2), chan_recv(2), chan_call(2)
 * and chan_ctl(2).  The mac_capability(4) device channels the cases were
 * first written for, and the transition shim that served them on
 * channel(4) ends, are gone since S5.  The cases are of two kinds:
 *
 *   r*   regression pins: the behaviour every slice kept (R1-R15 of the
 *        design).  R6 also checks the sizes the native receive reports;
 *        R7's "other reply" is the reply to a CHAN_ASYNC_CALL request; R14
 *        and R15 are restated for the native calls (ECONNRESET; a call
 *        interrupted by an SA_RESTART handler resumes and the peer
 *        receives one request);
 *   p0_* fails-before pins whose slice removed their marker (P0.1, P0.2,
 *        P0.4).  P0.5 has no channel(4) form here: an end has no dispatch
 *        task, and tests/sys/kern/channel_test:no_wakeup_without_sleeper
 *        is its native proof.  P0.7 is retired by S6 (the pins of
 *        tests/sys/kern/channel_gc_test).
 *
 * Every pair is made non-blocking (CHAN_NONBLOCK), so a receive or send
 * that should find its message or room fails with EAGAIN rather than hang
 * when it does not; the operations that are meant to wait pass CHAN_WAIT.
 * Nothing here waits for a guessed time.  A case that must act while a
 * thread sleeps learns of the sleep from dtrace(1) (sched:::sleep, through
 * sleep_watch.h), and the case that counts kernel events reads the count
 * back through a marker system call the consumer exits on.  dtrace runs
 * only in a test guest, where dtraceall is preloaded (the plane refuses a
 * late kldload).
 */

#include <sys/param.h>
#include <sys/capsicum.h>
#include <sys/cap_process.h>
#include <sys/channel.h>
#include <sys/event.h>
#include <sys/ioctl.h>
#include <sys/jail.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/thr.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <sys/wait.h>

#include <bsm/libbsm.h>

#include <errno.h>
#include <fcntl.h>
#include <jail.h>
#include <poll.h>
#include <pthread.h>
#include <semaphore.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <atf-c.h>

#include "mac_capability_ioctl.h"
#include "mac_capability_capprotect_proto.h"
#include "mac_capability_test_helpers.h"
#include "sleep_watch.h"


/* ---------------------------------------------------------------------
 * Channel helpers
 * --------------------------------------------------------------------- */

static void
pair(int fds[2])
{

	ATF_REQUIRE_MSG(chan_pair(fds, CHAN_CLOEXEC | CHAN_NONBLOCK, -1) == 0,
	    "chan_pair: %s", strerror(errno));
}

static void
msg_init(struct chan_msg *m, const void *data, size_t len, const int *fds,
    u_int nfds)
{

	memset(m, 0, sizeof(*m));
	m->cm_data = __DECONST(void *, data);
	m->cm_len = len;
	m->cm_fds = __DECONST(int *, fds);
	m->cm_nfds = nfds;
}

/* Send len bytes with nfds descriptors; `flags` are chan_send(2)'s. */
static int
send_fds(int fd, const void *buf, size_t len, const int *fds, u_int nfds,
    int flags)
{
	struct chan_msg m;

	msg_init(&m, buf, len, fds, nfds);
	return (chan_send(fd, &m, flags, NULL));
}

static int
send_msg(int fd, const void *buf, size_t len)
{

	return (send_fds(fd, buf, len, NULL, 0, 0));
}

/*
 * Receive one message; returns 0 or -1 with errno.  *lenp is the payload
 * length, *nfdsp the number of descriptors (both also on EMSGSIZE, where
 * they are the sizes the message needs).  `flags` are chan_recv(2)'s; with
 * CHAN_WAIT the wait has no limit, without it an empty queue is EAGAIN.
 */
static int
recv_fds(int fd, void *buf, size_t len, size_t *lenp, int *fds,
    u_int maxfds, u_int *nfdsp, int flags)
{
	struct chan_msg m;
	int r;

	msg_init(&m, buf, len, fds, maxfds);
	r = chan_recv(fd, &m, flags, NULL);
	if (lenp != NULL)
		*lenp = m.cm_len;
	if (nfdsp != NULL)
		*nfdsp = m.cm_nfds;
	return (r);
}

/* A receive that does not wait: EAGAIN when nothing is queued. */
static int
recv_msg(int fd, void *buf, size_t len, size_t *lenp)
{

	return (recv_fds(fd, buf, len, lenp, NULL, 0, NULL, 0));
}

/* Receive exactly `expect` (a string) as the next message, waiting. */
static void
expect_next(int fd, const char *expect)
{
	char buf[64];
	size_t len;

	memset(buf, 0, sizeof(buf));
	ATF_REQUIRE_MSG(recv_fds(fd, buf, sizeof(buf) - 1, &len, NULL, 0, NULL,
	    CHAN_WAIT) == 0, "receive \"%s\": %s", expect, strerror(errno));
	ATF_CHECK_MSG(len == strlen(expect) && memcmp(buf, expect, len) == 0,
	    "received \"%s\", want \"%s\"", buf, expect);
}

static void
expect_empty(int fd)
{
	char buf[64];

	ATF_CHECK_ERRNO(EAGAIN, recv_msg(fd, buf, sizeof(buf), NULL) == -1);
}

/* Fill the peer's queue from fd; returns the number of messages it took. */
static int
fill(int fd)
{
	int n;

	for (n = 0; send_msg(fd, "fill", 4) == 0; n++)
		;
	ATF_REQUIRE_EQ_MSG(EAGAIN, errno, "fill: %s", strerror(errno));
	ATF_REQUIRE(n > 0);
	return (n);
}

/* Receive one request on fd; returns its token (0 on failure). */
static uint64_t
take_request(int fd, char *buf, size_t len)
{
	struct chan_msg m;

	msg_init(&m, buf, len, NULL, 0);
	if (chan_recv(fd, &m, 0, NULL) != 0 ||
	    (m.cm_flags & CHAN_RF_REQUEST) == 0)
		return (0);
	return (m.cm_token);
}

static int
reply_to(int fd, uint64_t token, const char *s)
{
	struct chan_msg m;

	msg_init(&m, s, strlen(s), NULL, 0);
	m.cm_token = token;
	return (chan_send(fd, &m, CHAN_REPLY, NULL));
}

static int
xfer_set(int fd, int state)
{

	return (cap_xfer_limit(fd, state));
}

/* Whether a descriptor is still open in this process. */
static bool
fd_open(int fd)
{

	return (fcntl(fd, F_GETFD) != -1 || errno != EBADF);
}

static ino_t
ino_of(int fd)
{
	struct stat sb;

	ATF_REQUIRE_MSG(fstat(fd, &sb) == 0, "fstat %d: %s", fd,
	    strerror(errno));
	return (sb.st_ino);
}

static void
wait_child(pid_t pid, const char *what)
{
	int status;

	ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
	ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "%s exited with status %#x", what, status);
}

/* Create a jail with a name unique to this process and attach to it. */
static int
jail_enter(const char *tag)
{
	char name[64];

	snprintf(name, sizeof(name), "chan_s0_%s_%d", tag, (int)getpid());
	return (jail_setv(JAIL_CREATE | JAIL_ATTACH, "name", name, "path", "/",
	    NULL));
}

/* ---------------------------------------------------------------------
 * Signals for the wait cases
 * --------------------------------------------------------------------- */

static atomic_int signals_taken;
static sem_t signal_handled;

static void
on_signal(int signo __unused)
{

	atomic_fetch_add(&signals_taken, 1);
	(void)sem_post(&signal_handled);	/* async-signal-safe */
}

static void
catch_sigusr1(int flags)
{
	struct sigaction sa;

	ATF_REQUIRE(sem_init(&signal_handled, 0, 0) == 0);
	atomic_store(&signals_taken, 0);
	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = on_signal;
	sa.sa_flags = flags;
	sigemptyset(&sa.sa_mask);
	ATF_REQUIRE(sigaction(SIGUSR1, &sa, NULL) == 0);
}

static void
wait_handled(void)
{

	while (sem_wait(&signal_handled) == -1 && errno == EINTR)
		;
}

/*
 * The helper thread of the wait cases: it waits for the test thread to
 * sleep in a wait of `kind`, then acts.  It never fails the case itself;
 * the test thread checks what it recorded.
 */
enum helper_act {
	ACT_SIGNAL,		/* signal it once */
	ACT_SIGNAL_RESLEEP_SEND, /* signal, wait for the restarted sleep, send */
	ACT_SIGNAL_RESLEEP_REPLY, /* signal, wait for the resumed sleep, take
				   the request on `fd` and answer it */
	ACT_CLOSE,		/* close `fd` (the peer's last descriptor) */
};

struct helper {
	struct sleep_watch *watch;
	enum helper_act	act;
	char		kind;
	pthread_t	target;
	long		target_tid;
	int		fd;		/* ACT_*_SEND, _REPLY, ACT_CLOSE */
	int64_t		timo[2];	/* the sleeps' timeouts */
	int		nsleeps;	/* sleeps seen */
	uint64_t	token;		/* ACT_SIGNAL_RESLEEP_REPLY: request's */
	bool		done;		/* acted as asked */
};

static void *
helper_run(void *arg)
{
	struct helper *h = arg;
	char buf[64];

	if (!sleep_watch_next(h->watch, h->kind, h->target_tid, &h->timo[0]))
		return (NULL);
	h->nsleeps = 1;
	switch (h->act) {
	case ACT_SIGNAL:
		pthread_kill(h->target, SIGUSR1);
		h->done = true;
		break;
	case ACT_SIGNAL_RESLEEP_SEND:
	case ACT_SIGNAL_RESLEEP_REPLY:
		pthread_kill(h->target, SIGUSR1);
		wait_handled();
		/* Only a restarted call sleeps again. */
		if (!sleep_watch_next(h->watch, h->kind, h->target_tid, &h->timo[1]))
			return (NULL);
		h->nsleeps = 2;
		if (h->act == ACT_SIGNAL_RESLEEP_SEND) {
			h->done = send_msg(h->fd, "wake", 4) == 0;
			break;
		}
		h->token = take_request(h->fd, buf, sizeof(buf));
		h->done = h->token != 0 && reply_to(h->fd, h->token,
		    "answer") == 0;
		break;
	case ACT_CLOSE:
		h->done = close(h->fd) == 0;
		break;
	}
	return (NULL);
}

static void
helper_start(struct helper *h, pthread_t *thread, struct sleep_watch *watch,
    enum helper_act act, char kind, int fd)
{

	memset(h, 0, sizeof(*h));
	h->watch = watch;
	h->act = act;
	h->kind = kind;
	h->fd = fd;
	h->target = pthread_self();
	ATF_REQUIRE(thr_self(&h->target_tid) == 0);
	ATF_REQUIRE(pthread_create(thread, NULL, helper_run, h) == 0);
}

/* ---------------------------------------------------------------------
 * Regression pins (R1-R15).
 * --------------------------------------------------------------------- */

/*
 * R1.  1000 messages arrive in the order sent, each with the descriptors it
 * was sent with.  A sender thread waits for room (CHAN_WAIT); messages
 * carry 0, 1 or 2 of four pipes in turn, and the receiver checks each
 * received descriptor names the pipe the message was sent with.
 */
#define	R1_COUNT	1000
#define	R1_PIPES	4

struct r1_sender {
	int	fd;
	int	pipes[R1_PIPES][2];
	int	error;		/* 0, or the errno of the failed send */
	int	failed_at;
};

static void *
r1_send(void *arg)
{
	struct r1_sender *s = arg;
	int fds[2], i, nfds;
	uint32_t seq;

	for (i = 0; i < R1_COUNT; i++) {
		seq = i;
		nfds = i % 3;
		fds[0] = s->pipes[i % R1_PIPES][1];
		fds[1] = s->pipes[(i + 1) % R1_PIPES][1];
		if (send_fds(s->fd, &seq, sizeof(seq), fds, nfds,
		    CHAN_WAIT) != 0) {
			s->error = errno;
			s->failed_at = i;
			/* The waiting receiver wakes with ECONNRESET. */
			(void)chan_ctl(s->fd, CHAN_CTL_SHUTDOWN, NULL);
			break;
		}
	}
	return (NULL);
}

ATF_TC_WITHOUT_HEAD(r1_fifo_with_descriptors);
ATF_TC_BODY(r1_fifo_with_descriptors, tc)
{
	struct r1_sender s;
	pthread_t thread;
	ino_t ino[R1_PIPES];
	int P[2], fds[4], i, j;
	size_t len;
	u_int nfds;
	uint32_t seq;
	bool order_ok, fds_ok;

	pair(P);
	memset(&s, 0, sizeof(s));
	s.fd = P[0];
	for (j = 0; j < R1_PIPES; j++) {
		ATF_REQUIRE(pipe(s.pipes[j]) == 0);
		ino[j] = ino_of(s.pipes[j][1]);
	}
	ATF_REQUIRE(pthread_create(&thread, NULL, r1_send, &s) == 0);
	order_ok = fds_ok = true;
	for (i = 0; i < R1_COUNT; i++) {
		if (recv_fds(P[1], &seq, sizeof(seq), &len, fds, nitems(fds),
		    &nfds, CHAN_WAIT) != 0) {
			/* A failed sender shut its end down. */
			ATF_CHECK_MSG(false, "receive %d: %s", i,
			    strerror(errno));
			break;
		}
		if (len != sizeof(seq) || seq != (uint32_t)i) {
			if (order_ok)
				ATF_CHECK_MSG(false, "message %d carries %u",
				    i, seq);
			order_ok = false;
		}
		if (nfds != (u_int)(i % 3)) {
			if (fds_ok)
				ATF_CHECK_MSG(false, "message %d carries %u "
				    "descriptors, want %d", i, nfds, i % 3);
			fds_ok = false;
		}
		for (j = 0; j < (int)nfds; j++) {
			if (fds_ok && ino_of(fds[j]) !=
			    ino[(i + j) % R1_PIPES]) {
				ATF_CHECK_MSG(false, "message %d descriptor "
				    "%d names the wrong pipe", i, j);
				fds_ok = false;
			}
			close(fds[j]);
		}
	}
	ATF_REQUIRE(pthread_join(thread, NULL) == 0);
	ATF_CHECK_MSG(s.error == 0, "send %d: %s", s.failed_at,
	    strerror(s.error));
	expect_empty(P[1]);
	close(P[0]);
	close(P[1]);
}

/*
 * R2.  Everything a process sent before its end went away is read by the
 * peer, in order, with its descriptors; only then does the peer see the
 * death (ECONNRESET).  The sender is a child that exits; its sends do not
 * wait (a full queue fails the child rather than hang it).
 */
#define	R2_COUNT	100

ATF_TC_WITHOUT_HEAD(r2_sent_before_close_readable);
ATF_TC_BODY(r2_sent_before_close_readable, tc)
{
	char buf[16];
	int P[2], pfd[2], fd, i;
	size_t len;
	u_int nfds;
	uint32_t seq;
	pid_t child;

	pair(P);
	ATF_REQUIRE(pipe(pfd) == 0);
	child = fork();
	ATF_REQUIRE(child >= 0);
	if (child == 0) {
		close(P[1]);
		for (i = 0; i < R2_COUNT; i++) {
			seq = i;
			if (send_fds(P[0], &seq, sizeof(seq), &pfd[1],
			    i % 10 == 0 ? 1 : 0, 0) != 0)
				_exit(1);
		}
		_exit(0);
	}
	close(P[0]);
	close(pfd[1]);
	/* The child's exit closed its end: everything it sent was sent. */
	wait_child(child, "sender");
	for (i = 0; i < R2_COUNT; i++) {
		fd = -1;
		ATF_REQUIRE_MSG(recv_fds(P[1], &seq, sizeof(seq), &len, &fd, 1,
		    &nfds, 0) == 0, "receive %d: %s", i, strerror(errno));
		ATF_CHECK_EQ_MSG((uint32_t)i, seq, "message %d", i);
		ATF_CHECK_EQ_MSG(i % 10 == 0 ? 1u : 0u, nfds, "message %d", i);
		if (nfds == 1)
			close(fd);
	}
	/* Drained: the peer's death, waiting or not. */
	ATF_CHECK_ERRNO(ECONNRESET, recv_msg(P[1], buf, sizeof(buf), NULL) ==
	    -1);
	ATF_CHECK_ERRNO(ECONNRESET, recv_fds(P[1], buf, sizeof(buf), NULL,
	    NULL, 0, NULL, CHAN_WAIT) == -1);
	close(P[1]);
	close(pfd[0]);
}

/*
 * R3.  Transfer states: a CAP_XFER_NONE descriptor is refused; a
 * CAP_XFER_ONCE one is sent once and then refused; one named twice in one
 * message is refused, and the refusal consumes nothing, neither its own
 * transfer nor another descriptor's in the same message.
 */
ATF_TC_WITHOUT_HEAD(r3_transfer_states);
ATF_TC_BODY(r3_transfer_states, tc)
{
	int P[2], none[2], once[2], other[2], fds[3], got[3];
	u_int nfds;
	char buf[8];

	pair(P);
	ATF_REQUIRE(pipe(none) == 0);
	ATF_REQUIRE(pipe(once) == 0);
	ATF_REQUIRE(pipe(other) == 0);
	ATF_REQUIRE(xfer_set(none[0], CAP_XFER_NONE) == 0);
	ATF_REQUIRE(xfer_set(once[0], CAP_XFER_ONCE) == 0);
	ATF_REQUIRE(xfer_set(other[0], CAP_XFER_ONCE) == 0);

	ATF_CHECK_ERRNO(ENOTCAPABLE,
	    send_fds(P[0], "none", 4, &none[0], 1, 0) == -1);

	/* Named twice, after another one-shot descriptor: all refused. */
	fds[0] = other[0];
	fds[1] = once[0];
	fds[2] = once[0];
	ATF_CHECK_ERRNO(ENOTCAPABLE,
	    send_fds(P[0], "twice", 5, fds, 3, 0) == -1);
	expect_empty(P[1]);

	/* Nothing was consumed: each still goes once, and only once. */
	ATF_CHECK_EQ_MSG(0, send_fds(P[0], "once", 4, &once[0], 1, 0),
	    "first send of the one-shot: %s", strerror(errno));
	ATF_CHECK_EQ_MSG(0, send_fds(P[0], "other", 5, &other[0], 1, 0),
	    "first send of the other one-shot: %s", strerror(errno));
	ATF_CHECK_ERRNO(ENOTCAPABLE,
	    send_fds(P[0], "again", 5, &once[0], 1, 0) == -1);
	ATF_CHECK_ERRNO(ENOTCAPABLE,
	    send_fds(P[0], "again", 5, &other[0], 1, 0) == -1);

	/* The peer has exactly the two accepted messages. */
	for (int i = 0; i < 2; i++) {
		memset(buf, 0, sizeof(buf));
		ATF_REQUIRE(recv_fds(P[1], buf, sizeof(buf) - 1, NULL, got,
		    nitems(got), &nfds, 0) == 0);
		ATF_CHECK_STREQ(i == 0 ? "once" : "other", buf);
		ATF_CHECK_EQ(1u, nfds);
		if (nfds >= 1) {
			/* What arrives cannot be passed on. */
			ATF_CHECK_ERRNO(ENOTCAPABLE,
			    xfer_set(got[0], CAP_XFER_ONCE) == -1);
			close(got[0]);
		}
	}
	expect_empty(P[1]);
	close(P[0]);
	close(P[1]);
}

/*
 * R4.  A per-descriptor expectation (cm_fdspec) narrows the delivered copy
 * only: the receiver gets read rights alone, the sender keeps its own.
 */
ATF_TC_WITHOUT_HEAD(r4_spec_narrows_copy_only);
ATF_TC_BODY(r4_spec_narrows_copy_only, tc)
{
	struct chan_fdspec spec;
	struct chan_fdinfo info;
	struct chan_msg m;
	cap_rights_t rights;
	int P[2], sv[2], got;
	char c = 0;

	pair(P);
	ATF_REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
	memset(&spec, 0, sizeof(spec));
	spec.type = CHAN_FD_TYPE_ANY;
	spec.rights = CHAN_FD_RIGHT_READ;
	msg_init(&m, "r", 1, &sv[0], 1);
	m.cm_fdspec = &spec;
	ATF_REQUIRE_MSG(chan_send(P[0], &m, 0, NULL) == 0, "chan_send: %s",
	    strerror(errno));

	got = -1;
	memset(&info, 0, sizeof(info));
	msg_init(&m, &c, 1, &got, 1);
	m.cm_fdinfo = &info;
	ATF_REQUIRE_MSG(chan_recv(P[1], &m, 0, NULL) == 0, "chan_recv: %s",
	    strerror(errno));
	ATF_REQUIRE_EQ(1u, m.cm_nfds);
	ATF_CHECK_EQ((uint32_t)CHAN_FD_TYPE_SOCKET, info.type);
	/* An expectation of any type asks for CAP_READ alone. */
	ATF_CHECK_EQ_MSG((uint32_t)(CHAN_FD_RIGHT_READ | CHAN_FD_RIGHTS_EXACT),
	    info.rights, "rights %#x", info.rights);

	/* The copy reads and cannot write. */
	ATF_REQUIRE(cap_rights_get(got, &rights) == 0);
	ATF_CHECK(cap_rights_is_set(&rights, CAP_READ));
	ATF_CHECK(!cap_rights_is_set(&rights, CAP_WRITE));
	ATF_CHECK_ERRNO(ENOTCAPABLE, write(got, "x", 1) == -1);
	ATF_REQUIRE(write(sv[1], "y", 1) == 1);
	ATF_CHECK(read(got, &c, 1) == 1 && c == 'y');

	/* The sender's descriptor is unchanged. */
	ATF_REQUIRE(cap_rights_get(sv[0], &rights) == 0);
	ATF_CHECK(cap_rights_is_set(&rights, CAP_WRITE));
	ATF_CHECK_EQ(1, write(sv[0], "z", 1));
	ATF_CHECK(read(sv[1], &c, 1) == 1 && c == 'z');
	close(got);
	close(sv[0]);
	close(sv[1]);
	close(P[0]);
	close(P[1]);
}

/*
 * R5.  CHAN_MOVE closes the sender's descriptors only once the message is
 * accepted: refused (an unmet expectation, a full queue), they stay.
 */
static int
send_move(int fd, int movefd, uint32_t type)
{
	struct chan_fdspec spec;
	struct chan_msg m;

	memset(&spec, 0, sizeof(spec));
	spec.type = type;
	msg_init(&m, "move", 4, &movefd, 1);
	m.cm_fdspec = &spec;
	return (chan_send(fd, &m, CHAN_MOVE, NULL));
}

ATF_TC_WITHOUT_HEAD(r5_move_closes_on_acceptance);
ATF_TC_BODY(r5_move_closes_on_acceptance, tc)
{
	int P[2], pfd[2], got, filled;
	u_int nfds;
	char buf[8];

	pair(P);
	ATF_REQUIRE(pipe(pfd) == 0);

	/* Refused for its expectation: still open. */
	ATF_CHECK_ERRNO(EFTYPE, send_move(P[0], pfd[1],
	    CHAN_FD_TYPE_SOCKET) == -1);
	ATF_CHECK(fd_open(pfd[1]));

	/* Refused for a full queue: still open. */
	filled = fill(P[0]);
	ATF_CHECK_ERRNO(EAGAIN, send_move(P[0], pfd[1],
	    CHAN_FD_TYPE_ANY) == -1);
	ATF_CHECK(fd_open(pfd[1]));
	for (int i = 0; i < filled; i++)
		ATF_REQUIRE(recv_msg(P[1], buf, sizeof(buf), NULL) == 0);
	expect_empty(P[1]);

	/* Accepted: closed, and the peer holds the pipe's write end. */
	ATF_CHECK_EQ_MSG(0, send_move(P[0], pfd[1], CHAN_FD_TYPE_ANY),
	    "send: %s", strerror(errno));
	ATF_CHECK(!fd_open(pfd[1]));
	got = -1;
	ATF_REQUIRE(recv_fds(P[1], buf, sizeof(buf), NULL, &got, 1, &nfds,
	    0) == 0);
	ATF_REQUIRE_EQ(1u, nfds);
	ATF_CHECK_EQ(1, write(got, "m", 1));
	ATF_CHECK(read(pfd[0], buf, 1) == 1 && buf[0] == 'm');
	close(got);
	close(pfd[0]);
	close(P[0]);
	close(P[1]);
}

/*
 * R6.  A receive whose buffers are too small, for the payload or for the
 * descriptors, fails with EMSGSIZE, reports the sizes the message needs,
 * and leaves the message, descriptors included, at the head of the queue
 * for a receive with room.  (Through the device's ioctl the sizes never
 * reached userland; chan_recv(2) reports them.)
 */
ATF_TC_WITHOUT_HEAD(r6_emsgsize_keeps_message);
ATF_TC_BODY(r6_emsgsize_keeps_message, tc)
{
	static const char big[] = "a payload of some length";
	char buf[64];
	int P[2], pfd[2], got[2];
	size_t len;
	u_int nfds;

	pair(P);
	ATF_REQUIRE(pipe(pfd) == 0);
	ATF_REQUIRE(send_fds(P[0], big, sizeof(big), pfd, 2, 0) == 0);
	ATF_REQUIRE(send_msg(P[0], "next", 4) == 0);

	/* Payload buffer too small. */
	ATF_CHECK_ERRNO(EMSGSIZE, recv_fds(P[1], buf, 4, &len, got, 2, &nfds,
	    0) == -1);
	ATF_CHECK_EQ(sizeof(big), len);
	ATF_CHECK_EQ(2u, nfds);
	/* Descriptor buffer too small, and none at all. */
	ATF_CHECK_ERRNO(EMSGSIZE, recv_fds(P[1], buf, sizeof(buf), &len, got,
	    1, &nfds, 0) == -1);
	ATF_CHECK_EQ(2u, nfds);
	ATF_CHECK_ERRNO(EMSGSIZE, recv_fds(P[1], buf, sizeof(buf), NULL, NULL,
	    0, NULL, 0) == -1);

	/* The message is still first, whole. */
	memset(buf, 0, sizeof(buf));
	ATF_REQUIRE_MSG(recv_fds(P[1], buf, sizeof(buf), &len, got, 2, &nfds,
	    0) == 0, "receive: %s", strerror(errno));
	ATF_CHECK_EQ(sizeof(big), len);
	ATF_CHECK_STREQ(big, buf);
	ATF_CHECK_EQ(2u, nfds);
	if (nfds == 2) {
		ATF_CHECK_EQ(ino_of(pfd[0]), ino_of(got[0]));
		close(got[0]);
		close(got[1]);
	}
	expect_next(P[1], "next");
	close(pfd[0]);
	close(pfd[1]);
	close(P[0]);
	close(P[1]);
}

/*
 * R7.  chan_call(2) hands the caller the reply to its request; events and
 * other replies that arrive meanwhile stay queued, in order, for
 * chan_recv(2).  The "other" reply is the one to an earlier CHAN_ASYNC_CALL
 * request of the same end, which is queued (CHAN_RF_REPLY).  The peer is a
 * child that takes both requests and answers with an event, the other
 * reply and then the call's reply.
 */
ATF_TC_WITHOUT_HEAD(r7_call_reply_to_caller);
ATF_TC_BODY(r7_call_reply_to_caller, tc)
{
	struct chan_msg req, rep, m;
	char reply[16], buf[16];
	uint64_t other;
	int P[2];
	pid_t child;

	pair(P);
	child = fork();
	ATF_REQUIRE(child >= 0);
	if (child == 0) {
		struct chan_msg r;
		uint64_t t_other, t_call;

		close(P[0]);
		msg_init(&r, buf, sizeof(buf), NULL, 0);
		if (chan_recv(P[1], &r, CHAN_WAIT, NULL) != 0 ||
		    (r.cm_flags & CHAN_RF_REQUEST) == 0 || r.cm_len != 5 ||
		    memcmp(buf, "other", 5) != 0)
			_exit(1);
		t_other = r.cm_token;
		msg_init(&r, buf, sizeof(buf), NULL, 0);
		if (chan_recv(P[1], &r, CHAN_WAIT, NULL) != 0 ||
		    (r.cm_flags & CHAN_RF_REQUEST) == 0 || r.cm_len != 7 ||
		    memcmp(buf, "request", 7) != 0)
			_exit(2);
		t_call = r.cm_token;
		if (send_msg(P[1], "event", 5) != 0 ||
		    reply_to(P[1], t_other, "other") != 0 ||
		    reply_to(P[1], t_call, "answer") != 0)
			_exit(3);
		_exit(0);
	}
	close(P[1]);
	msg_init(&m, "other", 5, NULL, 0);
	ATF_REQUIRE_MSG(chan_send(P[0], &m, CHAN_ASYNC_CALL, NULL) == 0,
	    "CHAN_ASYNC_CALL: %s", strerror(errno));
	other = m.cm_token;
	ATF_REQUIRE(other != 0);
	msg_init(&req, "request", 7, NULL, 0);
	memset(reply, 0, sizeof(reply));
	msg_init(&rep, reply, sizeof(reply), NULL, 0);
	ATF_REQUIRE_MSG(chan_call(P[0], &req, &rep, 0, NULL) == 0,
	    "chan_call: %s", strerror(errno));
	ATF_CHECK_EQ(6u, rep.cm_len);
	ATF_CHECK_STREQ("answer", reply);
	ATF_CHECK(req.cm_token != 0 && req.cm_token != other);
	wait_child(child, "peer");

	/* What came before the reply is still queued, in order. */
	memset(buf, 0, sizeof(buf));
	msg_init(&m, buf, sizeof(buf), NULL, 0);
	ATF_REQUIRE(chan_recv(P[0], &m, 0, NULL) == 0);
	ATF_CHECK_STREQ("event", buf);
	ATF_CHECK_EQ(0u, m.cm_flags & (CHAN_RF_REQUEST | CHAN_RF_REPLY));
	memset(buf, 0, sizeof(buf));
	msg_init(&m, buf, sizeof(buf), NULL, 0);
	ATF_REQUIRE(chan_recv(P[0], &m, 0, NULL) == 0);
	ATF_CHECK_STREQ("other", buf);
	ATF_CHECK((m.cm_flags & CHAN_RF_REPLY) != 0);
	ATF_CHECK_EQ(other, m.cm_token);
	/* Then the peer's death: nothing else, no second copy of the reply. */
	ATF_CHECK_ERRNO(ECONNRESET, recv_msg(P[0], buf, sizeof(buf), NULL) ==
	    -1);
	close(P[0]);
}

/*
 * R8.  A receive with an absolute deadline that a signal with SA_RESTART
 * interrupts sleeps again, after the restart, until the same deadline: both
 * sleeps carry the same absolute timeout, the one the deadline names.  The
 * deadline lies an hour ahead and is never reached; a message the helper
 * sends after the restarted sleep ends the receive.
 */
ATF_TC(r8_deadline_kept_across_restart);
ATF_TC_HEAD(r8_deadline_kept_across_restart, tc)
{
	atf_tc_set_md_var(tc, "descr", "R8: an absolute receive deadline is "
	    "kept across an SA_RESTART restart");
	atf_tc_set_md_var(tc, "require.progs", SLEEP_WATCH_PROG);
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(r8_deadline_kept_across_restart, tc)
{
	struct chan_msg m;
	struct timespec ts;
	struct helper h;
	struct sleep_watch watch;
	pthread_t thread;
	int64_t want;
	char buf[16];
	int P[2], r;

	pair(P);
	catch_sigusr1(SA_RESTART);
	sleep_watch_start(&watch, SLEEP_WATCH_ANY_LEN);
	helper_start(&h, &thread, &watch, ACT_SIGNAL_RESLEEP_SEND, 'R', P[0]);
	ATF_REQUIRE(clock_gettime(CLOCK_MONOTONIC, &ts) == 0);
	ts.tv_sec += 3600;
	want = tstosbt_sat(ts);
	memset(buf, 0, sizeof(buf));
	msg_init(&m, buf, sizeof(buf) - 1, NULL, 0);
	r = chan_recv(P[1], &m, CHAN_WAIT, &ts);
	ATF_CHECK_MSG(r == 0, "receive: %s", strerror(errno));
	sleep_watch_end(&watch);
	ATF_REQUIRE(pthread_join(thread, NULL) == 0);
	sleep_watch_stop(&watch);
	ATF_CHECK_STREQ("wake", buf);
	ATF_CHECK_EQ(1, atomic_load(&signals_taken));
	ATF_REQUIRE_EQ_MSG(2, h.nsleeps, "saw %d sleeps", h.nsleeps);
	ATF_CHECK_MSG(h.timo[0] == want, "first sleep until %jd, deadline %jd",
	    (intmax_t)h.timo[0], (intmax_t)want);
	ATF_CHECK_MSG(h.timo[1] == h.timo[0],
	    "restarted sleep until %jd, first until %jd", (intmax_t)h.timo[1],
	    (intmax_t)h.timo[0]);
	close(P[0]);
	close(P[1]);
}

/*
 * R9.  A signal whose handler has no SA_RESTART ends a channel wait with
 * EINTR and consumes nothing: a waiting receive takes no message (the next
 * one sent is received whole), and a send waiting for room sends nothing
 * and neither moves nor spends the one-shot descriptor it carries.
 */
ATF_TC(r9_eintr_consumes_nothing);
ATF_TC_HEAD(r9_eintr_consumes_nothing, tc)
{
	atf_tc_set_md_var(tc, "descr", "R9: a handler without SA_RESTART "
	    "ends a receive or send wait with EINTR, nothing consumed");
	atf_tc_set_md_var(tc, "require.progs", SLEEP_WATCH_PROG);
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(r9_eintr_consumes_nothing, tc)
{
	struct helper h;
	struct sleep_watch watch;
	pthread_t thread;
	char buf[16];
	int P[2], pfd[2], got, filled;
	u_int nfds;

	pair(P);
	ATF_REQUIRE(pipe(pfd) == 0);
	ATF_REQUIRE(xfer_set(pfd[1], CAP_XFER_ONCE) == 0);
	catch_sigusr1(0);

	/* A waiting receive. */
	sleep_watch_start(&watch, SLEEP_WATCH_ANY_LEN);
	helper_start(&h, &thread, &watch, ACT_SIGNAL, 'R', -1);
	ATF_CHECK_ERRNO(EINTR, recv_fds(P[1], buf, sizeof(buf), NULL, NULL, 0,
	    NULL, CHAN_WAIT) == -1);
	sleep_watch_end(&watch);
	ATF_REQUIRE(pthread_join(thread, NULL) == 0);
	sleep_watch_stop(&watch);
	ATF_CHECK(h.done);
	ATF_REQUIRE(send_msg(P[0], "after", 5) == 0);
	expect_next(P[1], "after");

	/* A send waiting for room, moving a one-shot descriptor. */
	filled = fill(P[0]);
	sleep_watch_start(&watch, SLEEP_WATCH_ANY_LEN);
	helper_start(&h, &thread, &watch, ACT_SIGNAL, 'S', -1);
	ATF_CHECK_ERRNO(EINTR, send_fds(P[0], "late", 4, &pfd[1], 1,
	    CHAN_WAIT | CHAN_MOVE) == -1);
	sleep_watch_end(&watch);
	ATF_REQUIRE(pthread_join(thread, NULL) == 0);
	sleep_watch_stop(&watch);
	ATF_CHECK(h.done);
	ATF_CHECK_EQ(2, atomic_load(&signals_taken));
	ATF_CHECK_MSG(fd_open(pfd[1]), "the moved descriptor was closed");
	/* Only the fillers are queued. */
	for (int i = 0; i < filled; i++)
		expect_next(P[1], "fill");
	expect_empty(P[1]);
	/* The one-shot descriptor still goes, once. */
	ATF_CHECK_EQ_MSG(0, send_fds(P[0], "late", 4, &pfd[1], 1, CHAN_MOVE),
	    "send after EINTR: %s", strerror(errno));
	got = -1;
	ATF_REQUIRE(recv_fds(P[1], buf, sizeof(buf), NULL, &got, 1, &nfds,
	    0) == 0);
	ATF_CHECK_EQ(1u, nfds);
	if (nfds == 1)
		close(got);
	close(pfd[0]);
	close(P[0]);
	close(P[1]);
}

/*
 * R10.  Every message is stamped with its sender: the audit token of
 * cs_token carries its pid, euid, unique id and jail.  The sender is a
 * child that enters a jail of its own and changes its uid before it sends;
 * it reports its unique id first, read from its own audit token.
 */
#define	R10_UID		65534

ATF_TC(r10_stamp_names_sender);
ATF_TC_HEAD(r10_stamp_names_sender, tc)
{
	atf_tc_set_md_var(tc, "descr", "R10: the stamp carries the sender's "
	    "uid, pid, unique id and jail");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(r10_stamp_names_sender, tc)
{
	struct chan_stamp st;
	struct chan_msg m;
	audit_token_t self;
	struct {
		uint64_t uniqueid;
		int32_t	jid;
	} said;
	int P[2];
	pid_t child;

	pair(P);
	child = fork();
	ATF_REQUIRE(child >= 0);
	if (child == 0) {
		close(P[1]);
		memset(&said, 0, sizeof(said));
		if (audit_token_get(-1, 0, 0, &self) != 0)
			_exit(1);
		said.uniqueid = audit_token_to_uniqueid(self);
		said.jid = jail_enter("r10");
		if (said.jid < 0)
			_exit(2);
		if (setgid(R10_UID) != 0 || setuid(R10_UID) != 0)
			_exit(3);
		_exit(send_msg(P[0], &said, sizeof(said)) == 0 ? 0 : 4);
	}
	close(P[0]);
	wait_child(child, "sender");
	memset(&said, 0, sizeof(said));
	memset(&st, 0, sizeof(st));
	msg_init(&m, &said, sizeof(said), NULL, 0);
	m.cm_stamp = &st;
	ATF_REQUIRE_MSG(chan_recv(P[1], &m, 0, NULL) == 0, "chan_recv: %s",
	    strerror(errno));
	ATF_REQUIRE_EQ(sizeof(said), m.cm_len);
	ATF_CHECK_EQ((uid_t)R10_UID, audit_token_to_euid(st.cs_token));
	ATF_CHECK(said.jid > 0);
	ATF_CHECK_EQ(said.jid, (int32_t)audit_token_to_jid(st.cs_token));
	ATF_CHECK_EQ(child, audit_token_to_pid(st.cs_token));
	ATF_CHECK(said.uniqueid != 0);
	ATF_CHECK_EQ(said.uniqueid, audit_token_to_uniqueid(st.cs_token));
	close(P[1]);
}

/*
 * R11.  A process in capability mode creates a pair and uses it.
 */
ATF_TC_WITHOUT_HEAD(r11_create_in_capability_mode);
ATF_TC_BODY(r11_create_in_capability_mode, tc)
{
	pid_t child;

	child = fork();
	ATF_REQUIRE(child >= 0);
	if (child == 0) {
		char buf[8];
		size_t len;
		int fds[2];

		if (cap_enter() != 0)
			_exit(1);
		if (chan_pair(fds, CHAN_NONBLOCK, -1) != 0)
			_exit(2);
		if (send_msg(fds[0], "cap", 3) != 0 ||
		    recv_msg(fds[1], buf, sizeof(buf), &len) != 0 ||
		    len != 3 || memcmp(buf, "cap", 3) != 0)
			_exit(3);
		_exit(0);
	}
	wait_child(child, "capability-mode child");
}

/*
 * R12.  The process slot hands its channel only to a process of the
 * prison it was installed from: GET in a jailed descendant is EPERM, while
 * the unjailed process that installed it gets a descriptor.  The slot is
 * installed in a child, so the case's own slot is untouched.  Since
 * channel S4b the route is a chan_listen(2) connector (SET takes nothing
 * else) and GET connects the process's own line through it.
 */
ATF_TC(r12_get_in_other_prison_eperm);
ATF_TC_HEAD(r12_get_in_other_prison_eperm, tc)
{
	atf_tc_set_md_var(tc, "descr", "R12: GET of the process slot from "
	    "another prison is EPERM");
	/* cap_process(2)'s provider. */
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(r12_get_in_other_prison_eperm, tc)
{
	int P[2];
	pid_t child;

	ATF_REQUIRE_MSG(chan_listen(P, 0, 0, -1) == 0, "chan_listen: %s",
	    strerror(errno));
	child = fork();
	ATF_REQUIRE(child >= 0);
	if (child == 0) {
		int fd, status;
		pid_t jailed;

		if (cap_process(MAC_CAP_PROCESS_SET, P[1], 0, NULL) != 0)
			_exit(1);
		fd = cap_process(MAC_CAP_PROCESS_GET, -1, 0, NULL);
		if (fd < 0)
			_exit(2);
		close(fd);
		jailed = fork();
		if (jailed < 0)
			_exit(3);
		if (jailed == 0) {
			if (jail_enter("r12") < 0)
				_exit(4);
			if (cap_process(MAC_CAP_PROCESS_GET, -1, 0, NULL) != -1)
				_exit(5);
			_exit(errno == EPERM ? 0 : 6);
		}
		if (waitpid(jailed, &status, 0) != jailed ||
		    !WIFEXITED(status))
			_exit(7);
		_exit(WEXITSTATUS(status) == 0 ? 0 :
		    10 + WEXITSTATUS(status));
	}
	wait_child(child, "slot holder");
	close(P[0]);
	close(P[1]);
}

/*
 * R13.  A process shielded with CP_SF_NOFDRECV refuses descriptors that
 * arrive as SCM_RIGHTS, and still receives the ones that arrive on a
 * channel it holds.
 */
static int
capprotect_shield(uint32_t flags)
{
	struct mac_capability_call_args ca;
	struct cp_request req;
	int fd;

	fd = mac_capability_connect("capprotect");
	if (fd < 0)
		return (-1);
	memset(&req, 0, sizeof(req));
	req.op = CP_OP_SHIELD;
	req.flags = flags;
	memset(&ca, 0, sizeof(ca));
	ca.req = &req;
	ca.req_len = sizeof(req);
	if (ioctl(fd, MAC_CAPABILITY_CALL, &ca) != 0) {
		close(fd);
		return (-1);
	}
	return (fd);
}

static int
scm_send(int sock, int fd)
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
	return (sendmsg(sock, &msg, 0) == 1 ? 0 : -1);
}

static int
scm_recv(int sock)
{
	union {
		struct cmsghdr	align;
		char		data[CMSG_SPACE(sizeof(int))];
	} control;
	struct msghdr msg;
	struct iovec iov;
	char byte;

	memset(&msg, 0, sizeof(msg));
	memset(&control, 0, sizeof(control));
	iov.iov_base = &byte;
	iov.iov_len = 1;
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	msg.msg_control = control.data;
	msg.msg_controllen = sizeof(control.data);
	return (recvmsg(sock, &msg, 0) == -1 ? -1 : 0);
}

ATF_TC(r13_nofdrecv_admits_channel_receipt);
ATF_TC_HEAD(r13_nofdrecv_admits_channel_receipt, tc)
{
	atf_tc_set_md_var(tc, "descr", "R13: CP_SF_NOFDRECV refuses "
	    "SCM_RIGHTS and admits a descriptor received on a channel");
	atf_tc_set_md_var(tc, "require.kmods",
	    "mac_capability mac_capability_capprotect");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(r13_nofdrecv_admits_channel_receipt, tc)
{
	int P[2], sv[2], pfd[2], got, shield;
	u_int nfds;
	char c;

	pair(P);
	ATF_REQUIRE(socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) == 0);
	ATF_REQUIRE(pipe(pfd) == 0);
	shield = capprotect_shield(CP_SF_NOFDRECV);
	ATF_REQUIRE_MSG(shield >= 0, "shield: %s", strerror(errno));

	ATF_REQUIRE(scm_send(sv[0], pfd[0]) == 0);
	ATF_CHECK_ERRNO(EACCES, scm_recv(sv[1]) == -1);

	ATF_REQUIRE(send_fds(P[0], "c", 1, &pfd[0], 1, 0) == 0);
	got = -1;
	ATF_REQUIRE_MSG(recv_fds(P[1], &c, 1, NULL, &got, 1, &nfds, 0) == 0,
	    "channel receipt: %s", strerror(errno));
	ATF_REQUIRE_EQ(1u, nfds);
	ATF_REQUIRE(write(pfd[1], "x", 1) == 1);
	ATF_CHECK(read(got, &c, 1) == 1 && c == 'x');

	/* And SCM_RIGHTS is still refused after it. */
	ATF_REQUIRE(scm_send(sv[0], pfd[0]) == 0);
	ATF_CHECK_ERRNO(EACCES, scm_recv(sv[1]) == -1);
	close(got);
	close(shield);
	close(pfd[0]);
	close(pfd[1]);
	close(sv[0]);
	close(sv[1]);
	close(P[0]);
	close(P[1]);
}

/*
 * R14.  Once the peer has closed and its messages are read, a receive
 * fails with ECONNRESET, whether it was already waiting when the peer
 * closed or comes after, waiting or not.
 */
ATF_TC(r14_recv_after_peer_close_econnreset);
ATF_TC_HEAD(r14_recv_after_peer_close_econnreset, tc)
{
	atf_tc_set_md_var(tc, "descr", "R14: a receive after the peer closed "
	    "and the queue drained fails with ECONNRESET");
	atf_tc_set_md_var(tc, "require.progs", SLEEP_WATCH_PROG);
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(r14_recv_after_peer_close_econnreset, tc)
{
	struct helper h;
	struct sleep_watch watch;
	pthread_t thread;
	char buf[16];
	int P[2];

	pair(P);
	ATF_REQUIRE(send_msg(P[0], "last", 4) == 0);
	expect_next(P[1], "last");
	sleep_watch_start(&watch, SLEEP_WATCH_ANY_LEN);
	/* The peer closes while the receive waits. */
	helper_start(&h, &thread, &watch, ACT_CLOSE, 'R', P[0]);
	ATF_CHECK_ERRNO(ECONNRESET, recv_fds(P[1], buf, sizeof(buf), NULL,
	    NULL, 0, NULL, CHAN_WAIT) == -1);
	sleep_watch_end(&watch);
	ATF_REQUIRE(pthread_join(thread, NULL) == 0);
	sleep_watch_stop(&watch);
	ATF_CHECK(h.done);
	/* And every receive after it. */
	ATF_CHECK_ERRNO(ECONNRESET, recv_fds(P[1], buf, sizeof(buf), NULL,
	    NULL, 0, NULL, CHAN_WAIT) == -1);
	ATF_CHECK_ERRNO(ECONNRESET, recv_msg(P[1], buf, sizeof(buf), NULL) ==
	    -1);
	close(P[1]);
}

/*
 * R15.  A chan_call(2) interrupted by a signal with SA_RESTART is not
 * resent: the kernel runs the call again, which resumes the wait for the
 * same request's reply, and the peer receives the request exactly once.
 * (The device's peer call ended with EINTR instead, with the request
 * also sent once.)  The helper takes the request only after the
 * resumed wait has begun, answers it, and the peer's queue is then empty.
 */
ATF_TC(r15_call_not_resent);
ATF_TC_HEAD(r15_call_not_resent, tc)
{
	atf_tc_set_md_var(tc, "descr", "R15: a call interrupted by an "
	    "SA_RESTART signal resumes and is not resent");
	atf_tc_set_md_var(tc, "require.progs", SLEEP_WATCH_PROG);
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(r15_call_not_resent, tc)
{
	struct chan_msg req, rep;
	struct helper h;
	struct sleep_watch watch;
	pthread_t thread;
	char reply[16];
	int P[2], r;

	pair(P);
	catch_sigusr1(SA_RESTART);
	sleep_watch_start(&watch, SLEEP_WATCH_ANY_LEN);
	helper_start(&h, &thread, &watch, ACT_SIGNAL_RESLEEP_REPLY, 'C', P[1]);
	msg_init(&req, "request", 7, NULL, 0);
	memset(reply, 0, sizeof(reply));
	msg_init(&rep, reply, sizeof(reply) - 1, NULL, 0);
	r = chan_call(P[0], &req, &rep, 0, NULL);
	ATF_CHECK_MSG(r == 0, "chan_call: %s", strerror(errno));
	sleep_watch_end(&watch);
	ATF_REQUIRE(pthread_join(thread, NULL) == 0);
	sleep_watch_stop(&watch);
	ATF_CHECK(h.done);
	ATF_CHECK_EQ(1, atomic_load(&signals_taken));
	ATF_CHECK_EQ_MSG(2, h.nsleeps, "saw %d call sleeps", h.nsleeps);
	ATF_CHECK_STREQ("answer", reply);
	ATF_CHECK(h.token != 0);
	ATF_CHECK_EQ(h.token, req.cm_token);
	ATF_CHECK_EQ(0u, req.cm_flags & CHAN_RF_REQUEST);
	/* The request went once: nothing else is queued for the peer. */
	expect_empty(P[1]);
	close(P[0]);
	close(P[1]);
}

/* ---------------------------------------------------------------------
 * Fails-before pins whose markers their slices removed.
 * --------------------------------------------------------------------- */

/* P0.1 (marker removed in S2): poll(2) reports a queued message. */
ATF_TC_WITHOUT_HEAD(p0_1_poll_reports_queued_message);
ATF_TC_BODY(p0_1_poll_reports_queued_message, tc)
{
	struct pollfd pfd;
	int P[2];

	pair(P);
	ATF_REQUIRE(send_msg(P[0], "queued", 6) == 0);
	pfd.fd = P[1];
	pfd.events = POLLIN;
	pfd.revents = 0;
	ATF_CHECK_EQ(1, poll(&pfd, 1, 0));
	ATF_CHECK_EQ_MSG(POLLIN, pfd.revents, "revents %#x", pfd.revents);
	close(P[0]);
	close(P[1]);
}

/* P0.2 (marker removed in S3): a send after the peer closed: ECONNRESET. */
ATF_TC_WITHOUT_HEAD(p0_2_send_after_peer_close_econnreset);
ATF_TC_BODY(p0_2_send_after_peer_close_econnreset, tc)
{
	int P[2];

	pair(P);
	ATF_REQUIRE(close(P[0]) == 0);
	ATF_CHECK_ERRNO(ECONNRESET, send_msg(P[1], "x", 1) == -1);
	close(P[1]);
}

/*
 * P0.4 (marker removed in S2).  The last close of an end whose queue
 * carries the last reference to a pipe's write end frees it before
 * close(2) returns: mac_capability(4)'s reaper is not involved (no
 * mac_capability:::reap-defer from this process) and the pipe's reader
 * sees POLLHUP at once.
 */
static const char reap_script[] =
    "BEGIN { printf(\"READY\\n\"); }\n"
    "mac_capability:::reap-defer /pid == $1/ { n++; }\n"
    "syscall::getpgid:entry /pid == $1 && arg0 == $2/ {\n"
    "	printf(\"COUNT %d\\n\", n); exit(0); }\n";

ATF_TC(p0_4_last_close_frees_in_closer);
ATF_TC_HEAD(p0_4_last_close_frees_in_closer, tc)
{
	atf_tc_set_md_var(tc, "descr", "P0.4: the last close of an end "
	    "frees the descriptors its queue carries before close returns");
	/* The provider of the reap-defer probe. */
	atf_tc_set_md_var(tc, "require.kmods", "mac_capability");
	atf_tc_set_md_var(tc, "require.progs", SLEEP_WATCH_PROG);
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(p0_4_last_close_frees_in_closer, tc)
{
	struct kevent ev;
	struct pollfd pfd;
	struct sleep_watch dt;
	char mark[32];
	int P[2], pp[2], kq;
	long n;

	pair(P);
	ATF_REQUIRE(pipe(pp) == 0);
	ATF_REQUIRE(send_fds(P[0], "carry", 5, &pp[1], 1, 0) == 0);
	ATF_REQUIRE(close(pp[1]) == 0);
	/* The message is in P[1]'s queue: one message readable. */
	kq = kqueue();
	ATF_REQUIRE(kq >= 0);
	EV_SET(&ev, P[1], EVFILT_READ, EV_ADD, 0, 0, NULL);
	ATF_REQUIRE(kevent(kq, &ev, 1, &ev, 1, NULL) == 1);
	ATF_REQUIRE(ev.data == 1);
	close(kq);

	snprintf(mark, sizeof(mark), "%d", SLEEP_WATCH_MARK);
	sleep_watch_dtrace(&dt, reap_script, mark, NULL);
	ATF_REQUIRE(close(P[1]) == 0);
	pfd.fd = pp[0];
	pfd.events = POLLIN;
	pfd.revents = 0;
	ATF_REQUIRE(poll(&pfd, 1, 0) >= 0);
	n = sleep_watch_count(&dt);
	ATF_CHECK_EQ_MSG(0, n, "reap-defer fired %ld times", n);
	ATF_CHECK_MSG((pfd.revents & POLLHUP) != 0,
	    "the pipe's write end was still open when close returned "
	    "(revents %#x)", pfd.revents);
	close(pp[0]);
	close(P[0]);
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, r1_fifo_with_descriptors);
	ATF_TP_ADD_TC(tp, r2_sent_before_close_readable);
	ATF_TP_ADD_TC(tp, r3_transfer_states);
	ATF_TP_ADD_TC(tp, r4_spec_narrows_copy_only);
	ATF_TP_ADD_TC(tp, r5_move_closes_on_acceptance);
	ATF_TP_ADD_TC(tp, r6_emsgsize_keeps_message);
	ATF_TP_ADD_TC(tp, r7_call_reply_to_caller);
	ATF_TP_ADD_TC(tp, r8_deadline_kept_across_restart);
	ATF_TP_ADD_TC(tp, r9_eintr_consumes_nothing);
	ATF_TP_ADD_TC(tp, r10_stamp_names_sender);
	ATF_TP_ADD_TC(tp, r11_create_in_capability_mode);
	ATF_TP_ADD_TC(tp, r12_get_in_other_prison_eperm);
	ATF_TP_ADD_TC(tp, r13_nofdrecv_admits_channel_receipt);
	ATF_TP_ADD_TC(tp, r14_recv_after_peer_close_econnreset);
	ATF_TP_ADD_TC(tp, r15_call_not_resent);
	ATF_TP_ADD_TC(tp, p0_1_poll_reports_queued_message);
	ATF_TP_ADD_TC(tp, p0_2_send_after_peer_close_econnreset);
	ATF_TP_ADD_TC(tp, p0_4_last_close_frees_in_closer);
	return (atf_no_error());
}
