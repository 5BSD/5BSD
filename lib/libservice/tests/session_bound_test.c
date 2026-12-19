/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * A session call and the receive bound of the session's own end (channel
 * S3 review 1, M1 and L2), through libservice's public calls only, so the
 * same program runs against a libservice without the native backend.
 *
 * On a channel(4) end a request's kernel record takes room in the sending
 * end's own bound, which only that end's receives make.  A single-threaded
 * session call is the session's only receiver: its send must not sleep for
 * that room (it would never come), but receive and send again, as the
 * session's send waited for the peer's room only before channel S3.  The
 * case fills the session end's bound with the provider's events and then
 * with requests of its own that nobody answers, and watches the calling
 * thread with dtrace(1) (sleep_watch.h): a sleep for room to send fails
 * the case at once.
 *
 * The pair is a chan_pair(2) pair when this libservice drives channel(4)
 * ends, else a transition pair (mac_capability_channel_create(2)) whose
 * provider side uses the device's commands.
 */

#include <sys/types.h>
#include <sys/channel.h>
#include <sys/ioctl.h>
#include <sys/sysctl.h>
#include <sys/thr.h>
#include <sys/wait.h>

#include <dev/mac_capability/mac_capability_ioctl.h>

#include <atf-c.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <semaphore.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <channel.h>

#include "libservice.h"
#include "sleep_watch.h"

struct pin_session {
	struct service_session	*session;
	int			 provider;	/* the other end */
	int			 clientdup;	/* the session's end */
	bool			 native;
};

static void
pin_session(struct pin_session *s)
{
	int pair[2];

	memset(s, 0, sizeof(*s));
	ATF_REQUIRE_MSG(chan_pair(pair, 0, -1) == 0, "chan_pair: %s",
	    strerror(errno));
	ATF_REQUIRE((s->clientdup = dup(pair[0])) >= 0);
	s->native = service_session_create(pair[0], &s->session) == 0;
	if (!s->native) {
		(void)close(s->clientdup);
		(void)close(pair[1]);
		if (mac_capability_channel_create(pair) == -1)
			atf_tc_skip("no channel this libservice drives: %s",
			    strerror(errno));
		ATF_REQUIRE((s->clientdup = dup(pair[0])) >= 0);
		ATF_REQUIRE_EQ(0, service_session_create(pair[0],
		    &s->session));
	}
	s->provider = pair[1];
	printf("backend: %s\n", s->native ? "channel(4) end" :
	    "mac_capability(4) transition pair");
}

/* One call: request `byte`, the reply byte in *replyp; 0 or errno. */
static int
session_call(struct service_session *session, char byte, uint32_t timeout_ms,
    char *replyp)
{
	struct service_call_options options = SERVICE_CALL_OPTIONS_INITIALIZER;
	struct service_message message;
	struct service_reply reply;

	memset(&message, 0, sizeof(message));
	message.size = sizeof(message);
	message.data = &byte;
	message.length = sizeof(byte);
	memset(&reply, 0, sizeof(reply));
	reply.size = sizeof(reply);
	reply.data = replyp;
	reply.capacity = 1;
	options.timeout_ms = timeout_ms;
	return (service_session_call(session, &message, &reply, &options) ==
	    -1 ? errno : 0);
}

/* ---- the provider, a child process ------------------------------------ */

/* An event to the session; 0, or errno (EAGAIN once its queue is full). */
static int
provider_event(const struct pin_session *s)
{
	struct mac_capability_sendmsg_args send;
	struct chan_msg m;
	char byte = 'e';

	if (s->native) {
		memset(&m, 0, sizeof(m));
		m.cm_data = &byte;
		m.cm_len = sizeof(byte);
		return (chan_send(s->provider, &m, 0, NULL) == 0 ? 0 : errno);
	}
	memset(&send, 0, sizeof(send));
	send.payload = &byte;
	send.payload_len = sizeof(byte);
	return (ioctl(s->provider, MAC_CAPABILITY_SENDMSG, &send) == 0 ? 0 :
	    errno);
}

/* Wait for the next request: its byte and token; false on failure. */
static bool
provider_receive(const struct pin_session *s, char *bytep, uint64_t *tokenp)
{
	struct mac_capability_recvmsg_args recv;
	struct chan_msg m;

	if (s->native) {
		memset(&m, 0, sizeof(m));
		m.cm_data = bytep;
		m.cm_len = 1;
		if (chan_recv(s->provider, &m, CHAN_WAIT, NULL) != 0 ||
		    (m.cm_flags & CHAN_RF_REQUEST) == 0)
			return (false);
		*tokenp = m.cm_token;
		return (true);
	}
	memset(&recv, 0, sizeof(recv));
	recv.payload = bytep;
	recv.payload_len = 1;
	recv.flags = MAC_CAPABILITY_RECV_F_WAIT;
	recv._reserved[0] = MAC_CAPABILITY_RECV_WAIT_FOREVER;
	if (ioctl(s->provider, MAC_CAPABILITY_RECVMSG, &recv) != 0)
		return (false);
	*tokenp = recv.reply_token;
	return (true);
}

/* The reply, waiting for room in the session's queue. */
static bool
provider_reply(const struct pin_session *s, uint64_t token, char byte)
{
	struct mac_capability_sendmsg_args send;
	struct chan_msg m;

	if (s->native) {
		memset(&m, 0, sizeof(m));
		m.cm_data = &byte;
		m.cm_len = sizeof(byte);
		m.cm_token = token;
		return (chan_send(s->provider, &m, CHAN_REPLY | CHAN_WAIT,
		    NULL) == 0);
	}
	memset(&send, 0, sizeof(send));
	send.payload = &byte;
	send.payload_len = sizeof(byte);
	send.reply_token = token;
	send.flags = MAC_CAPABILITY_SEND_F_WAIT;
	return (ioctl(s->provider, MAC_CAPABILITY_SENDMSG, &send) == 0);
}

/*
 * Fill the session's queue with events until it takes no more, tell the
 * parent (one byte on `ready`), then answer the request 'q' with 'r';
 * other requests (the parent's own, below) are left unanswered.
 */
static pid_t
provider_start(struct pin_session *s, int *readyp)
{
	uint64_t token;
	pid_t pid;
	int p[2], error, flags;
	char byte;

	ATF_REQUIRE_EQ(0, pipe(p));
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		close(p[0]);
		flags = fcntl(s->provider, F_GETFL);
		if (flags == -1 ||
		    fcntl(s->provider, F_SETFL, flags | O_NONBLOCK) == -1)
			_exit(1);
		while ((error = provider_event(s)) == 0)
			;
		if (error != EAGAIN)
			_exit(2);
		byte = 'f';
		if (write(p[1], &byte, 1) != 1)
			_exit(3);
		for (;;) {
			if (!provider_receive(s, &byte, &token))
				_exit(4);
			if (byte == 'q')
				break;
		}
		_exit(provider_reply(s, token, 'r') ? 0 : 5);
	}
	close(p[1]);
	close(s->provider);
	s->provider = -1;
	*readyp = p[0];
	return (pid);
}

/* A record's reservation: an outstanding request's own charge. */
static unsigned
record_size(void)
{
	struct chan_info ci;
	struct chan_msg m;
	int scratch[2];
	char byte = 's';

	ATF_REQUIRE(chan_pair(scratch, CHAN_NONBLOCK, -1) == 0);
	memset(&m, 0, sizeof(m));
	m.cm_data = &byte;
	m.cm_len = sizeof(byte);
	ATF_REQUIRE(chan_send(scratch[0], &m, CHAN_ASYNC_CALL, NULL) == 0);
	ATF_REQUIRE(chan_ctl(scratch[0], CHAN_CTL_INFO, &ci) == 0);
	ATF_REQUIRE(ci.ci_rcv_bytes > 0);
	(void)close(scratch[0]);
	(void)close(scratch[1]);
	return (ci.ci_rcv_bytes);
}

/*
 * On a channel(4) end: requests of this process on the session's end that
 * nobody answers, until the end's own bound has no room for one more
 * record.  A refusal for the provider's full queue (the provider takes
 * them) waits for its room; one for the own bound ends the fill.
 */
static void
fill_own_bound(const struct pin_session *s)
{
	struct pollfd pfd;
	struct chan_info ci;
	struct chan_msg m;
	unsigned record;
	char byte = 'j';

	record = record_size();
	for (;;) {
		memset(&m, 0, sizeof(m));
		m.cm_data = &byte;
		m.cm_len = sizeof(byte);
		if (chan_send(s->clientdup, &m, CHAN_ASYNC_CALL, NULL) == 0)
			continue;
		ATF_REQUIRE_EQ_MSG(EAGAIN, errno, "own request: %s",
		    strerror(errno));
		ATF_REQUIRE(chan_ctl(s->clientdup, CHAN_CTL_INFO, &ci) == 0);
		if (ci.ci_rcv_bytes + record > ci.ci_rcv_hiwat)
			break;
		pfd.fd = s->clientdup;
		pfd.events = POLLOUT;
		pfd.revents = 0;
		ATF_REQUIRE(poll(&pfd, 1, INFTIM) == 1);
	}
	/*
	 * The provider takes them all: then the call's request finds room in
	 * its queue at once, and a sleep to send can only be for the own
	 * bound.
	 */
	pfd.fd = s->clientdup;
	pfd.events = POLLOUT;
	pfd.revents = 0;
	ATF_REQUIRE(poll(&pfd, 1, INFTIM) == 1);
}

/* ---- the calling thread ----------------------------------------------- */

struct caller {
	struct service_session	*session;
	sem_t			*progress;	/* posted when tid is set, then
						   when the call returns */
	long			 tid;
	int			 error;
	char			 reply;
};

static void *
caller_main(void *arg)
{
	struct caller *c = arg;

	(void)thr_self(&c->tid);
	(void)sem_post(c->progress);
	c->error = session_call(c->session, 'q',
	    SERVICE_CLIENT_TIMEOUT_INFINITE, &c->reply);
	(void)sem_post(c->progress);
	return (NULL);
}

struct watcher {
	struct sleep_watch	*watch;
	sem_t			*progress;
	long			 tid;
	bool			 slept;
};

static void *
watcher_main(void *arg)
{
	struct watcher *w = arg;

	w->slept = sleep_watch_next(w->watch, 'S', w->tid, NULL);
	if (w->slept)
		(void)sem_post(w->progress);
	return (NULL);
}

/*
 * M1: the provider's events fill the session's queue, the caller's own
 * unanswered requests fill what room is left for a record, then one
 * thread calls with no timeout: the call completes, and its thread never
 * sleeps for room to send.
 */
ATF_TC_WITHOUT_HEAD(single_thread_call_with_own_queue_full);
ATF_TC_BODY(single_thread_call_with_own_queue_full, tc)
{
	struct pin_session s;
	struct sleep_watch watch;
	struct caller c;
	struct watcher w;
	pthread_t caller, watcher;
	sem_t progress;
	pid_t pid;
	int ready, status;
	char byte;

	(void)tc;
	pin_session(&s);
	pid = provider_start(&s, &ready);
	ATF_REQUIRE_EQ(1, read(ready, &byte, 1));
	if (s.native)
		fill_own_bound(&s);
	ATF_REQUIRE_EQ(0, sem_init(&progress, 0, 0));
	sleep_watch_start(&watch, SLEEP_WATCH_ANY_LEN);
	memset(&c, 0, sizeof(c));
	c.session = s.session;
	c.progress = &progress;
	ATF_REQUIRE_EQ(0, pthread_create(&caller, NULL, caller_main, &c));
	ATF_REQUIRE_EQ(0, sem_wait(&progress));
	memset(&w, 0, sizeof(w));
	w.watch = &watch;
	w.progress = &progress;
	w.tid = c.tid;
	ATF_REQUIRE_EQ(0, pthread_create(&watcher, NULL, watcher_main, &w));
	/* The call returns, or its thread sleeps for room to send. */
	ATF_REQUIRE_EQ(0, sem_wait(&progress));
	if (w.slept)
		atf_tc_fail("the call slept for room to send in its own "
		    "session's bound, which only its own receive makes");
	sleep_watch_end(&watch);
	ATF_REQUIRE_EQ(0, pthread_join(watcher, NULL));
	sleep_watch_stop(&watch);
	ATF_REQUIRE_EQ(0, pthread_join(caller, NULL));
	ATF_CHECK_EQ_MSG(0, c.error, "call: %s", strerror(c.error));
	ATF_CHECK_EQ('r', c.reply);
	ATF_CHECK(!w.slept);
	ATF_REQUIRE_EQ(pid, waitpid(pid, &status, 0));
	ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "provider status %#x", status);
	close(ready);
	close(s.clientdup);
	service_session_close(s.session);
	(void)sem_destroy(&progress);
}

/*
 * L2: a call after the provider closed its end reports the peer gone with
 * ECONNRESET, on either backend (the device's EPIPE is mapped, as for the
 * receive of the same event).
 */
ATF_TC_WITHOUT_HEAD(call_after_peer_close_econnreset);
ATF_TC_BODY(call_after_peer_close_econnreset, tc)
{
	struct pin_session s;
	char reply;
	int error;

	(void)tc;
	pin_session(&s);
	ATF_REQUIRE_EQ(0, close(s.provider));
	error = session_call(s.session, 'q', SERVICE_CLIENT_TIMEOUT_INFINITE,
	    &reply);
	ATF_CHECK_EQ_MSG(ECONNRESET, error, "error %d (%s)", error,
	    strerror(error));
	close(s.clientdup);
	service_session_close(s.session);
}

/* ---- two threads: room another thread made ---------------------------- */

/*
 * A test hook outside the library: this program's definition of
 * libchannel's channel_request_send_wait(), which libservice calls through
 * its dynamic symbol, runs the real one and holds a chosen thread at a
 * chosen result until the test lets it go.  Thread R is held after its send
 * succeeded, before it receives; thread X after its send was refused with
 * EAGAIN, before it takes the session's lock.  Each hold says so with one
 * byte on hook_events and waits for one byte on its own pipe.
 */
enum hook_role { HOOK_NONE, HOOK_R, HOOK_X };

static _Thread_local enum hook_role hook_role;
static int hook_events = -1, hook_go_r = -1, hook_go_x = -1;
static bool hook_r_held, hook_x_held;

int
channel_request_send_wait(struct channel *channel, uint64_t *tokenp,
    const struct channel_outgoing *outgoing, const struct timespec *deadline)
{
	static int (*real)(struct channel *, uint64_t *,
	    const struct channel_outgoing *, const struct timespec *);
	int error, go, rv;
	char byte;

	if (real == NULL)
		real = (int (*)(struct channel *, uint64_t *,
		    const struct channel_outgoing *, const struct timespec *))
		    dlsym(RTLD_NEXT, "channel_request_send_wait");
	rv = real(channel, tokenp, outgoing, deadline);
	error = errno;
	go = -1;
	if (hook_role == HOOK_R && rv == 0 && !hook_r_held) {
		hook_r_held = true;
		byte = 'r';
		go = hook_go_r;
	} else if (hook_role == HOOK_X && rv == -1 && error == EAGAIN &&
	    !hook_x_held) {
		hook_x_held = true;
		byte = 'x';
		go = hook_go_x;
	}
	if (go != -1 && (write(hook_events, &byte, 1) != 1 ||
	    read(go, &byte, 1) != 1))
		abort();
	errno = error;
	return (rv);
}

struct hooked_caller {
	struct service_session	*session;
	enum hook_role		 role;
	long			 tid;
	int			 error;
	char			 request;
	char			 reply;
};

static void *
hooked_caller_main(void *arg)
{
	struct hooked_caller *c = arg;

	hook_role = c->role;
	(void)thr_self(&c->tid);
	c->error = session_call(c->session, c->request,
	    SERVICE_CLIENT_TIMEOUT_INFINITE, &c->reply);
	/* The call returned: a hold that never came fails the case. */
	if (write(hook_events, "d", 1) != 1)
		abort();
	return (NULL);
}

/* The next hook event, which must be `want`, not a call that returned. */
static void
expect_event(int fd, char want)
{
	char byte;

	ATF_REQUIRE(read(fd, &byte, 1) == 1);
	if (byte == 'd')
		atf_tc_fail("a call returned before it was held at '%c'", want);
	ATF_REQUIRE_EQ(want, byte);
}

/*
 * Wait for a sleep of thread `tid` whose wait message `want` says; the
 * thread's exit, or dtrace's, fails the case.
 */
static void
wait_sleep(struct sleep_watch *w, long tid, const char *wmesg, bool want)
{
	char line[128], m[64];
	long t;

	while (fgets(line, sizeof(line), w->out) != NULL) {
		if (sscanf(line, "E %ld", &t) == 1 && t == tid)
			atf_tc_fail("thread %ld exited before it slept", tid);
		if (sscanf(line, "Z %ld %63s", &t, m) != 2 || t != tid)
			continue;
		if ((strcmp(m, wmesg) == 0) == want)
			return;
	}
	atf_tc_fail("dtrace exited before thread %ld slept", tid);
}

/* Every request queued at the provider; the tokens of 'a' and 'x'. */
static void
provider_drain(int provider, uint64_t *tokenap, uint64_t *tokenxp)
{
	struct chan_msg m;
	char byte;

	for (;;) {
		memset(&m, 0, sizeof(m));
		m.cm_data = &byte;
		m.cm_len = sizeof(byte);
		if (chan_recv(provider, &m, 0, NULL) != 0)
			break;
		ATF_REQUIRE((m.cm_flags & CHAN_RF_REQUEST) != 0);
		if (byte == 'a')
			*tokenap = m.cm_token;
		else if (byte == 'x')
			*tokenxp = m.cm_token;
	}
	ATF_REQUIRE_EQ_MSG(EAGAIN, errno, "provider: %s", strerror(errno));
}

static void
provider_reply_to(int provider, uint64_t token)
{
	struct chan_msg m;
	char byte = 'r';

	memset(&m, 0, sizeof(m));
	m.cm_data = &byte;
	m.cm_len = sizeof(byte);
	m.cm_token = token;
	ATF_REQUIRE_MSG(chan_send(provider, &m, CHAN_REPLY, NULL) == 0,
	    "reply: %s", strerror(errno));
}

/*
 * S3 review 2, M1-r2: thread X's send is refused for the session end's own
 * bound; before X takes the session's lock, thread R's receive makes the
 * room (it receives an event queued there) and R goes back to receive for
 * its own reply, which the provider holds.  X must send again at once: the
 * provider answers nothing until X's request comes, so waiting for R's next
 * receive would wait for ever.  The order is made by the hook above and by
 * R's sleep in the receive (dtrace), not by time.  The case then checks,
 * once X sleeps for its reply, that X's request is at the provider.  A call
 * that returns before its hold, a thread that exits, or dtrace exiting fails
 * the case; a thread that spins without sleeping is left to ATF's timeout.
 */
ATF_TC_WITHOUT_HEAD(call_retries_after_another_thread_made_room);
ATF_TC_BODY(call_retries_after_another_thread_made_room, tc)
{
	struct pin_session s;
	struct sleep_watch watch;
	struct hooked_caller r, x;
	struct chan_info before, ci;
	struct chan_msg m;
	pthread_t rt, xt;
	uint64_t *junk, tokena, tokenx;
	unsigned record, njunk, maxjunk, i;
	int ev[2], gor[2], gox[2], flags;
	char byte;

	(void)tc;
	pin_session(&s);
	if (!s.native)
		atf_tc_skip("a mac_capability(4) instance has no own-bound "
		    "reservation");
	flags = fcntl(s.provider, F_GETFL);
	ATF_REQUIRE(flags != -1 &&
	    fcntl(s.provider, F_SETFL, flags | O_NONBLOCK) == 0);
	ATF_REQUIRE(pipe(ev) == 0 && pipe(gor) == 0 && pipe(gox) == 0);
	hook_events = ev[1];
	hook_go_r = gor[0];
	hook_go_x = gox[0];
	sleep_watch_dtrace(&watch,
	    "BEGIN { printf(\"READY\\n\"); }\n"
	    "sched:::sleep /pid == $1/ {\n"
	    "	printf(\"Z %d %s\\n\", tid, stringof(curthread->td_wmesg)); }\n"
	    "proc:::lwp-exit /pid == $1/ { printf(\"E %d\\n\", tid); }\n",
	    NULL, NULL);

	/* R's request 'a' goes; R is held before it receives. */
	memset(&r, 0, sizeof(r));
	r.session = s.session;
	r.role = HOOK_R;
	r.request = 'a';
	ATF_REQUIRE_EQ(0, pthread_create(&rt, NULL, hooked_caller_main, &r));
	expect_event(ev[0], 'r');

	/*
	 * An event for R's receive, queued at the session's end (the room R's
	 * receive makes later), then requests nobody answers.
	 */
	ATF_REQUIRE(chan_ctl(s.clientdup, CHAN_CTL_INFO, &ci) == 0);
	before = ci;
	memset(&m, 0, sizeof(m));
	byte = 'e';
	m.cm_data = &byte;
	m.cm_len = sizeof(byte);
	ATF_REQUIRE_MSG(chan_send(s.provider, &m, 0, NULL) == 0, "event: %s",
	    strerror(errno));
	ATF_REQUIRE(chan_ctl(s.clientdup, CHAN_CTL_INFO, &ci) == 0);
	ATF_REQUIRE_MSG(ci.ci_rcv_msgs == before.ci_rcv_msgs + 1 &&
	    ci.ci_rcv_bytes > before.ci_rcv_bytes,
	    "the event is not queued at the session's end");
	record = record_size();
	ATF_REQUIRE(chan_ctl(s.clientdup, CHAN_CTL_INFO, &ci) == 0);
	maxjunk = ci.ci_rcv_hiwat / record + 1;
	junk = calloc(maxjunk, sizeof(*junk));
	ATF_REQUIRE(junk != NULL);
	tokena = tokenx = 0;
	for (njunk = 0;;) {
		memset(&m, 0, sizeof(m));
		byte = 'j';
		m.cm_data = &byte;
		m.cm_len = sizeof(byte);
		if (chan_send(s.clientdup, &m, CHAN_ASYNC_CALL, NULL) == 0) {
			ATF_REQUIRE(njunk < maxjunk);
			junk[njunk++] = m.cm_token;
			continue;
		}
		ATF_REQUIRE_EQ_MSG(EAGAIN, errno, "own request: %s",
		    strerror(errno));
		ATF_REQUIRE(chan_ctl(s.clientdup, CHAN_CTL_INFO, &ci) == 0);
		if (ci.ci_rcv_bytes + record > ci.ci_rcv_hiwat)
			break;
		/* The provider's queue is full: take what it holds. */
		provider_drain(s.provider, &tokena, &tokenx);
	}
	/* X's request will find room at the provider, none of its own. */
	provider_drain(s.provider, &tokena, &tokenx);
	ATF_REQUIRE(tokena != 0);

	/* X's send is refused; X is held before it takes the lock. */
	memset(&x, 0, sizeof(x));
	x.session = s.session;
	x.role = HOOK_X;
	x.request = 'x';
	ATF_REQUIRE_EQ(0, pthread_create(&xt, NULL, hooked_caller_main, &x));
	expect_event(ev[0], 'x');
	wait_sleep(&watch, x.tid, "piperd", true);

	/* R receives the event (that is the room), then sleeps for 'a'. */
	byte = 'g';
	ATF_REQUIRE(write(gor[1], &byte, 1) == 1);
	wait_sleep(&watch, r.tid, "chanrcv", true);

	/* X goes on; its next sleep waits for its reply. */
	ATF_REQUIRE(write(gox[1], &byte, 1) == 1);
	wait_sleep(&watch, x.tid, "piperd", false);
	provider_drain(s.provider, &tokena, &tokenx);
	if (tokenx == 0)
		atf_tc_fail("X waits without having sent: the room R's receive "
		    "made after X's refusal was not used");

	/* Room for the replies; then both calls complete. */
	for (i = 0; i < njunk; i++)
		ATF_REQUIRE(chan_ctl(s.clientdup, CHAN_CTL_CANCEL, &junk[i]) ==
		    0);
	provider_reply_to(s.provider, tokenx);
	provider_reply_to(s.provider, tokena);
	ATF_REQUIRE_EQ(0, pthread_join(xt, NULL));
	ATF_REQUIRE_EQ(0, pthread_join(rt, NULL));
	ATF_CHECK_EQ_MSG(0, r.error, "R: %s", strerror(r.error));
	ATF_CHECK_EQ_MSG(0, x.error, "X: %s", strerror(x.error));
	sleep_watch_end(&watch);
	sleep_watch_stop(&watch);
	free(junk);
	close(s.provider);
	close(s.clientdup);
	service_session_close(s.session);
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, single_thread_call_with_own_queue_full);
	ATF_TP_ADD_TC(tp, call_after_peer_close_econnreset);
	ATF_TP_ADD_TC(tp, call_retries_after_another_thread_made_room);
	return (atf_no_error());
}
