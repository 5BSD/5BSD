/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * capsule_client_test -- SwitchBoard's Capsule-channel RPC client
 * (capsule_client.c, mac_capability_direct.c) against real channel(4)
 * ends, with a forked peer standing in for Capsule.
 *
 * A client that waited for a reply by polling never slept; on SwitchBoard's
 * non-blocking Capsule channel it spun on EAGAIN until the reply arrived.
 * These cases pin that a reply wait is one blocking system call and no
 * poll(2) (counted exactly by interposing the client's chan_call(2),
 * chan_recv(2) and poll(2) calls, below), that Capsule's death ends the wait
 * with ECONNRESET, that stale replies (with descriptors too) neither wedge
 * the channel nor answer the wrong request (the kernel discards a reply
 * that matches no call, closing its descriptors), and the existing
 * behaviour around it: a prompt reply, the release burst, and the direct
 * channel mint.
 */

#include <sys/param.h>
#include <sys/channel.h>
#include <sys/event.h>
#include <sys/ioctl.h>
#include <sys/wait.h>

#include <dev/mac_capability/mac_capability_ioctl.h>

#include <atf-c.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>

#include "switchboard.h"

/* The direct-mint code reads SwitchBoard's descriptors from here. */
struct switchboard_state sd;

/*
 * How long the stand-in Capsule takes before it replies or dies in the slow
 * cases.  This is the scenario (a slow or dying Capsule), not a wait for a
 * condition: no assertion depends on its length, only on the client having
 * to wait for something that is not there yet.
 */
#define	SLOW_PEER_MS	1000

/*
 * Stale replies the stand-in sends ahead of the real one in the many-stale
 * case: more than the 8 an earlier client dropped before giving up with
 * EPROTO, which lost the real reply that followed.
 */
#define	STALE_REPLIES	9

/*
 * Exact counts of the client's waits.  This program defines chan_call(2),
 * chan_recv(2) and poll(2), so the code under test, linked into it, calls
 * these; they count and forward to the C library's.  While counting is on,
 * every chan_call(2) and chan_recv(2) (a wait for a reply or a message) and
 * every poll(2) by this process is counted, whatever the descriptor; the
 * stand-in Capsule is a separate process.
 */
static bool counting;
static unsigned recv_calls, poll_calls;

int
chan_call(int fd, struct chan_msg *request, struct chan_msg *reply, int flags,
    const struct timespec *deadline)
{
	static int (*real_call)(int, struct chan_msg *, struct chan_msg *, int,
	    const struct timespec *);

	if (real_call == NULL)
		real_call = (int (*)(int, struct chan_msg *, struct chan_msg *,
		    int, const struct timespec *))dlsym(RTLD_NEXT, "chan_call");
	if (real_call == NULL)
		abort();
	if (counting)
		recv_calls++;
	return (real_call(fd, request, reply, flags, deadline));
}

int
chan_recv(int fd, struct chan_msg *msg, int flags,
    const struct timespec *deadline)
{
	static int (*real_recv)(int, struct chan_msg *, int,
	    const struct timespec *);

	if (real_recv == NULL)
		real_recv = (int (*)(int, struct chan_msg *, int,
		    const struct timespec *))dlsym(RTLD_NEXT, "chan_recv");
	if (real_recv == NULL)
		abort();
	if (counting)
		recv_calls++;
	return (real_recv(fd, msg, flags, deadline));
}

int
poll(struct pollfd fds[], nfds_t nfds, int timeout)
{
	static int (*real_poll)(struct pollfd *, nfds_t, int);

	if (real_poll == NULL)
		real_poll = (int (*)(struct pollfd *, nfds_t, int))dlsym(
		    RTLD_NEXT, "poll");
	if (real_poll == NULL)
		abort();
	if (counting)
		poll_calls++;
	return (real_poll(fds, nfds, timeout));
}

static void
count_start(void)
{

	recv_calls = poll_calls = 0;
	counting = true;
}

/*
 * The reply wait was a single call, which the kernel blocked until the reply
 * or the peer's death, and no readiness poll: a spinning client receives
 * (and polls) again and again.
 */
static void
count_check_one_wait(void)
{

	counting = false;
	ATF_CHECK_EQ_MSG(1, recv_calls,
	    "%u waits for one reply (a spinning wait)", recv_calls);
	ATF_CHECK_EQ_MSG(0, poll_calls,
	    "%u poll(2) calls while waiting for a reply", poll_calls);
}

/*
 * A channel pair laid out as SwitchBoard holds its Capsule channel: P[0] is
 * SwitchBoard's end, non-blocking (switchboard.c), and P[1] is Capsule's.
 */
static void
pair(int P[2])
{

	ATF_REQUIRE_MSG(chan_pair(P, 0, -1) == 0, "channel pair: %s",
	    strerror(errno));
	ATF_REQUIRE(fcntl(P[0], F_SETFL, O_NONBLOCK) == 0);
	/*
	 * The client logs dropped replies; connect the log socket now so it
	 * is not mistaken for a leaked descriptor.
	 */
	openlog("capsule_client_test", LOG_NDELAY, LOG_USER);
}

/* The stand-in's answer to the request `token` (CHAN_REPLY). */
static int
peer_reply(int fd, uint64_t token, int32_t status, int attach)
{
	struct capsule_reply rpl;
	struct chan_msg m;

	rpl.status = status;
	memset(&m, 0, sizeof(m));
	m.cm_data = &rpl;
	m.cm_len = sizeof(rpl);
	m.cm_token = token;
	if (attach >= 0) {
		m.cm_fds = &attach;
		m.cm_nfds = 1;
	}
	return (chan_send(fd, &m, CHAN_REPLY, NULL));
}

/* A message Capsule sends unasked (an event), carrying `attach`. */
static int
peer_event(int fd, int attach)
{
	struct capsule_reply rpl;
	struct chan_msg m;

	rpl.status = 0;
	memset(&m, 0, sizeof(m));
	m.cm_data = &rpl;
	m.cm_len = sizeof(rpl);
	m.cm_fds = &attach;
	m.cm_nfds = 1;
	return (chan_send(fd, &m, 0, NULL));
}

/* Blocking receive of one request on the peer end; returns its token. */
static int
peer_request(int fd, uint32_t *op, uint64_t *token)
{
	struct chan_msg m;
	char buf[4096];

	memset(&m, 0, sizeof(m));
	m.cm_data = buf;
	m.cm_len = sizeof(buf);
	if (chan_recv(fd, &m, CHAN_WAIT, NULL) != 0 ||
	    (m.cm_flags & CHAN_RF_REQUEST) == 0 || m.cm_len < sizeof(*op))
		return (-1);
	memcpy(op, buf, sizeof(*op));
	*token = m.cm_token;
	return (0);
}

static int
pipe_read_end(void)
{
	int p[2];

	if (pipe(p) != 0)
		return (-1);
	close(p[1]);
	return (p[0]);
}

enum peer_mode {
	PEER_PROMPT,		/* reply at once */
	PEER_SLOW,		/* reply after SLOW_PEER_MS */
	PEER_STALE_FIRST,	/* a reply with another token, then the reply */
	PEER_STALE_FD_FIRST,	/* the same, the stale one carrying a pipe */
	PEER_MANY_STALE_FIRST,	/* STALE_REPLIES stale replies, then the reply */
	PEER_CLOSE,		/* read the request, close without replying */
	PEER_SLOW_DIE,		/* read the request, exit after SLOW_PEER_MS */
};

/*
 * Fork a stand-in Capsule on P[1] that answers one request of type want_op
 * with status 0, then stays connected until the parent closes P[0].  The
 * parent closes its copy of P[1].
 */
static pid_t
peer_start(int P[2], enum peer_mode mode, uint32_t want_op)
{
	struct timespec slow;
	uint64_t token;
	uint32_t op;
	pid_t pid;

	pid = fork();
	ATF_REQUIRE(pid != -1);
	if (pid != 0) {
		close(P[1]);
		return (pid);
	}
	close(P[0]);
	slow.tv_sec = SLOW_PEER_MS / 1000;
	slow.tv_nsec = (SLOW_PEER_MS % 1000) * 1000000L;
	if (peer_request(P[1], &op, &token) != 0 || op != want_op)
		_exit(10);
	switch (mode) {
	case PEER_PROMPT:
		break;
	case PEER_SLOW:
		(void)nanosleep(&slow, NULL);
		break;
	case PEER_STALE_FIRST:
		if (peer_reply(P[1], token + 1000, EIO, -1) != 0)
			_exit(11);
		break;
	case PEER_MANY_STALE_FIRST:
		for (int i = 0; i < STALE_REPLIES; i++)
			if (peer_reply(P[1], token + 1000 + i, EIO, -1) != 0)
				_exit(11);
		break;
	case PEER_STALE_FD_FIRST:
		if (peer_reply(P[1], token + 1000, 0, pipe_read_end()) != 0)
			_exit(11);
		break;
	case PEER_CLOSE:
		_exit(0);
	case PEER_SLOW_DIE:
		(void)nanosleep(&slow, NULL);
		_exit(0);
	}
	if (peer_reply(P[1], token, 0, -1) != 0)
		_exit(12);
	/*
	 * Stay connected until the parent closes its end: a closed peer
	 * makes the parent's end read ready (EV_EOF).
	 */
	(void)peer_request(P[1], &op, &token);
	_exit(0);
}

/* Close SwitchBoard's end, then reap the stand-in. */
static void
peer_finish(int P[2], pid_t pid)
{
	int status;

	close(P[0]);
	ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
	ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "peer status %#x", status);
}

/*
 * Whether a message (or EOF) is queued on fd, waiting no longer than *ts
 * (NULL: until one is): the channel's EVFILT_READ as the SwitchBoard event
 * loop sees it.
 */
static int
readable(int fd, const struct timespec *ts)
{
	struct kevent kev;
	int kq, n;

	kq = kqueue();
	ATF_REQUIRE(kq >= 0);
	EV_SET(&kev, fd, EVFILT_READ, EV_ADD, 0, 0, NULL);
	n = kevent(kq, &kev, 1, &kev, 1, ts);
	ATF_REQUIRE_MSG(n >= 0, "kevent: %s", strerror(errno));
	close(kq);
	return (n);
}

static int
readable_now(int fd)
{
	static const struct timespec zero = { 0, 0 };

	return (readable(fd, &zero));
}

/* Whether fd refuses the mac_capability(4) GETINFO command. */
static bool
ioctl_getinfo_fails(int fd)
{
	struct mac_capability_info_args info;

	return (ioctl(fd, MAC_CAPABILITY_GETINFO, &info) == -1);
}

/* The lowest descriptor number free in this process. */
static int
lowest_free_fd(void)
{
	int fd;

	fd = dup(STDIN_FILENO);
	ATF_REQUIRE(fd >= 0);
	close(fd);
	return (fd);
}

static struct svc_manifest *
system_manifest(void)
{
	struct svc_manifest *m;

	m = calloc(1, sizeof(*m));
	ATF_REQUIRE(m != NULL);
	m->cap_system = 1;
	return (m);
}

#define	CHANNEL_TC_HEAD(name, text)					\
ATF_TC(name);								\
ATF_TC_HEAD(name, tc)							\
{									\
	atf_tc_set_md_var(tc, "descr", text);				\
}

CHANNEL_TC_HEAD(rpc_prompt_reply,
    "an RPC answered at once returns Capsule's status")
ATF_TC_BODY(rpc_prompt_reply, tc)
{
	int P[2];
	pid_t pid;

	pair(P);
	pid = peer_start(P, PEER_PROMPT, CAPSULE_OP_READY);
	ATF_CHECK_EQ_MSG(0, capsule_send_ready(P[0]), "%s", strerror(errno));
	ATF_CHECK_EQ(0, readable_now(P[0]));
	peer_finish(P, pid);
}

CHANNEL_TC_HEAD(rpc_slow_reply_waited,
    "an RPC whose reply is slow waits for it in one blocking receive")
ATF_TC_BODY(rpc_slow_reply_waited, tc)
{
	int P[2];
	pid_t pid;

	pair(P);
	pid = peer_start(P, PEER_SLOW, CAPSULE_OP_READY);
	count_start();
	ATF_CHECK_EQ_MSG(0, capsule_send_ready(P[0]), "%s", strerror(errno));
	count_check_one_wait();
	peer_finish(P, pid);
}

CHANNEL_TC_HEAD(rpc_stale_reply_drained,
    "a reply with another token is dropped and the matching reply taken")
ATF_TC_BODY(rpc_stale_reply_drained, tc)
{
	int P[2];
	pid_t pid;

	pair(P);
	pid = peer_start(P, PEER_STALE_FIRST, CAPSULE_OP_READY);
	ATF_CHECK_EQ_MSG(0, capsule_send_ready(P[0]), "%s", strerror(errno));
	ATF_CHECK_EQ(0, readable_now(P[0]));
	peer_finish(P, pid);
}

CHANNEL_TC_HEAD(rpc_many_stale_replies_drained,
    "an RPC drops any number of stale replies and takes the real one")
ATF_TC_BODY(rpc_many_stale_replies_drained, tc)
{
	int P[2];
	pid_t pid;

	pair(P);
	pid = peer_start(P, PEER_MANY_STALE_FIRST, CAPSULE_OP_READY);
	ATF_CHECK_EQ_MSG(0, capsule_send_ready(P[0]), "%s", strerror(errno));
	ATF_CHECK_EQ(0, readable_now(P[0]));
	peer_finish(P, pid);
}

CHANNEL_TC_HEAD(rpc_stale_fd_reply_drained,
    "a stale reply carrying a descriptor ahead of a status-only reply is "
    "dropped, its descriptor closed, and the RPC answered")
ATF_TC_BODY(rpc_stale_fd_reply_drained, tc)
{
	int P[2], before, r, saved;
	pid_t pid;

	pair(P);
	pid = peer_start(P, PEER_STALE_FD_FIRST, CAPSULE_OP_READY);
	before = lowest_free_fd();
	r = capsule_send_ready(P[0]);
	saved = errno;
	ATF_CHECK_EQ_MSG(0, r, "%s", strerror(saved));
	ATF_CHECK_EQ(0, readable_now(P[0]));
	ATF_CHECK_EQ_MSG(before, lowest_free_fd(),
	    "the stale reply's descriptor was not closed");
	peer_finish(P, pid);
}

CHANNEL_TC_HEAD(rpc_peer_closed,
    "an RPC whose peer closes without replying fails with ECONNRESET")
ATF_TC_BODY(rpc_peer_closed, tc)
{
	int P[2], r, saved;
	pid_t pid;

	pair(P);
	pid = peer_start(P, PEER_CLOSE, CAPSULE_OP_READY);
	r = capsule_send_ready(P[0]);
	saved = errno;
	ATF_CHECK_EQ(-1, r);
	if (r == -1)
		ATF_CHECK_EQ_MSG(ECONNRESET, saved, "%s", strerror(saved));
	peer_finish(P, pid);
}

CHANNEL_TC_HEAD(rpc_peer_dies_while_waiting,
    "Capsule's death while an RPC waits ends the wait with ECONNRESET; "
    "the wait is one blocking receive")
ATF_TC_BODY(rpc_peer_dies_while_waiting, tc)
{
	int P[2], r, saved;
	pid_t pid;

	pair(P);
	pid = peer_start(P, PEER_SLOW_DIE, CAPSULE_OP_READY);
	count_start();
	r = capsule_send_ready(P[0]);
	saved = errno;
	count_check_one_wait();
	ATF_CHECK_EQ(-1, r);
	if (r == -1)
		ATF_CHECK_EQ_MSG(ECONNRESET, saved, "%s", strerror(saved));
	peer_finish(P, pid);
}

CHANNEL_TC_HEAD(release_prompt_replies,
    "a manifest release sends one request per gate class and takes the "
    "reply")
ATF_TC_BODY(release_prompt_replies, tc)
{
	struct svc_manifest *m;
	int P[2];
	pid_t pid;

	m = system_manifest();
	pair(P);
	pid = peer_start(P, PEER_PROMPT, CAPSULE_OP_RELEASE_SYSTEM);
	ATF_CHECK_EQ(1, capsule_release_manifest(P[0], m));
	ATF_CHECK_EQ(0, readable_now(P[0]));
	peer_finish(P, pid);
	free(m);
}

CHANNEL_TC_HEAD(release_slow_reply_waited,
    "a manifest release waits for a slow reply in one blocking receive")
ATF_TC_BODY(release_slow_reply_waited, tc)
{
	struct svc_manifest *m;
	int P[2];
	pid_t pid;

	m = system_manifest();
	pair(P);
	pid = peer_start(P, PEER_SLOW, CAPSULE_OP_RELEASE_SYSTEM);
	count_start();
	ATF_CHECK_EQ(1, capsule_release_manifest(P[0], m));
	count_check_one_wait();
	ATF_CHECK_EQ(0, readable_now(P[0]));
	peer_finish(P, pid);
	free(m);
}

CHANNEL_TC_HEAD(release_matches_token,
    "a manifest release does not take a stale reply for its own")
ATF_TC_BODY(release_matches_token, tc)
{
	struct svc_manifest *m;
	int P[2];
	pid_t pid;

	m = system_manifest();
	pair(P);
	pid = peer_start(P, PEER_STALE_FIRST, CAPSULE_OP_RELEASE_SYSTEM);
	ATF_CHECK_EQ(1, capsule_release_manifest(P[0], m));
	ATF_CHECK_EQ_MSG(0, readable_now(P[0]),
	    "the release's own reply was left queued");
	peer_finish(P, pid);
	free(m);
}

/*
 * mac_cap_create_channel() makes a connected chan_pair(2) pair
 * (channel-ipc-promotion.md S3): no device, no factory fd, no Capsule round
 * trip, so no wait or poll at all.  Both ends are channel(4) ends of their
 * own: they talk with the native calls and refuse the mac_capability(4)
 * commands (ENOTTY), and both are close-on-exec.  Until S2 it minted from
 * the delegated channel service and waited for CHANNEL_OP_CREATE's reply.
 */
ATF_TC_WITHOUT_HEAD(create_channel_direct);
ATF_TC_BODY(create_channel_direct, tc)
{
	struct chan_msg m;
	char buf[8];
	int a, b;

	sd.capsule_channel_fd = -1;
	sd.channel_svc_fd = -1;
	a = b = -1;
	count_start();
	ATF_REQUIRE_EQ_MSG(0, mac_cap_create_channel(&a, &b), "%s",
	    strerror(errno));
	counting = false;
	ATF_CHECK_EQ_MSG(0, recv_calls, "%u waits", recv_calls);
	ATF_CHECK_EQ_MSG(0, poll_calls, "%u poll(2) calls", poll_calls);
	ATF_REQUIRE(a >= 0 && b >= 0);
	ATF_CHECK_EQ(FD_CLOEXEC, fcntl(a, F_GETFD) & FD_CLOEXEC);
	ATF_CHECK_EQ(FD_CLOEXEC, fcntl(b, F_GETFD) & FD_CLOEXEC);
	memset(&m, 0, sizeof(m));
	m.cm_data = __DECONST(void *, "ping");
	m.cm_len = 4;
	ATF_REQUIRE(chan_send(a, &m, 0, NULL) == 0);
	memset(&m, 0, sizeof(m));
	m.cm_data = buf;
	m.cm_len = sizeof(buf);
	ATF_REQUIRE(chan_recv(b, &m, 0, NULL) == 0);
	ATF_CHECK(m.cm_len == 4 && memcmp(buf, "ping", 4) == 0);
	ATF_CHECK_ERRNO(ENOTTY, ioctl_getinfo_fails(a));
	close(a);
	close(b);
}

CHANNEL_TC_HEAD(unexpected_message_dropped,
    "a message queued outside an RPC is dropped with its descriptors and "
    "the channel stops reading ready")
ATF_TC_BODY(unexpected_message_dropped, tc)
{
	int P[2], before, fd;

	pair(P);
	/* Nothing queued: nothing dropped. */
	ATF_CHECK_EQ(0, capsule_drop_unexpected(P[0]));
	before = lowest_free_fd();
	fd = pipe_read_end();
	ATF_REQUIRE(fd >= 0);
	ATF_REQUIRE(peer_event(P[1], fd) == 0);
	close(fd);
	/* The message is queued: the channel reads ready. */
	ATF_REQUIRE_EQ(1, readable(P[0], NULL));
	/* Level-triggered: the queued message keeps the channel ready. */
	ATF_CHECK_EQ(1, readable_now(P[0]));
	ATF_CHECK_EQ(1, capsule_drop_unexpected(P[0]));
	ATF_CHECK_EQ_MSG(0, readable_now(P[0]),
	    "the channel still reads ready after the message was dropped");
	ATF_CHECK_EQ_MSG(before, lowest_free_fd(),
	    "the message's descriptor was not closed");
	close(P[0]);
	close(P[1]);
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, rpc_prompt_reply);
	ATF_TP_ADD_TC(tp, rpc_slow_reply_waited);
	ATF_TP_ADD_TC(tp, rpc_stale_reply_drained);
	ATF_TP_ADD_TC(tp, rpc_many_stale_replies_drained);
	ATF_TP_ADD_TC(tp, rpc_stale_fd_reply_drained);
	ATF_TP_ADD_TC(tp, rpc_peer_closed);
	ATF_TP_ADD_TC(tp, rpc_peer_dies_while_waiting);
	ATF_TP_ADD_TC(tp, release_prompt_replies);
	ATF_TP_ADD_TC(tp, release_slow_reply_waited);
	ATF_TP_ADD_TC(tp, release_matches_token);
	ATF_TP_ADD_TC(tp, create_channel_direct);
	ATF_TP_ADD_TC(tp, unexpected_message_dropped);
	return (0);
}
