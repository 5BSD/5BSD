/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * Process discovery: the kernel process slot holds the route, a channel(4)
 * connector (cap_process(2)); a lookup is one chan_call(2) on the process's
 * own line, which its first MAC_CAP_PROCESS_GET connects through the route
 * (channel-ipc-promotion.md 5.6.1, S4b).  A channel merely held at a
 * descriptor, including the retired fixed lookup descriptor 3, grants no
 * discovery.  A mock switchboard here is a listener whose connector the
 * test installs: it accepts the test's line and answers on it.
 */

#include <sys/param.h>
#include <sys/capsicum.h>
#include <sys/channel.h>
#include <sys/syscall.h>
#include <sys/thr.h>
#include <sys/wait.h>

#include <atf-c.h>
#include <errno.h>
#include <fcntl.h>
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

#include <channel.h>

#include "libservice.h"
#include "switchboard_svc_proto.h"
#include "service_bootstrap.h"
#include "service_private.h"
#include "sleep_watch.h"

static void
isolate_ambient_lookup(void)
{
	if (service_clear_ambient_lookup() == -1)
		atf_tc_skip("process discovery context unavailable");
}

ATF_TC_WITHOUT_HEAD(descriptor_cannot_grant_discovery);
ATF_TC_BODY(descriptor_cannot_grant_discovery, tc)
{
	int pair[2], saved;

	(void)tc;
	isolate_ambient_lookup();
	ATF_REQUIRE_EQ(0, chan_pair(pair, 0, -1));
	/*
	 * Recreate the retired route exactly: a live channel at descriptor 3 and
	 * the variable that named it.  Neither half may grant discovery.
	 */
	saved = fcntl(3, F_DUPFD_CLOEXEC, 10);
	ATF_REQUIRE(saved >= 0 || errno == EBADF);
	ATF_REQUIRE_EQ(3, dup2(pair[0], 3));
	ATF_REQUIRE_EQ(0, setenv("SERVICE_LOOKUP_FD", "3", 1));
	errno = 0;
	ATF_CHECK_EQ(-1, service_ambient_lookup_fd());
	ATF_CHECK_EQ(ENOENT, errno);
	ATF_REQUIRE_EQ(0, unsetenv("SERVICE_LOOKUP_FD"));
	ATF_REQUIRE_EQ(0, close(3));
	if (saved >= 0) {
		ATF_REQUIRE_EQ(3, dup2(saved, 3));
		close(saved);
	}
	close(pair[0]);
	close(pair[1]);
}

/*
 * Only a connector is a route (channel S4b): a pipe, a channel(4) end, a
 * mac_capability instance and a listener are EINVAL.
 */
ATF_TC_WITHOUT_HEAD(non_channel_install_rejected);
ATF_TC_BODY(non_channel_install_rejected, tc)
{
	int pair[2];

	(void)tc;
	isolate_ambient_lookup();
	ATF_REQUIRE_EQ(0, pipe(pair));
	ATF_CHECK_EQ(-1, service_install_ambient_lookup(pair[0]));
	ATF_CHECK_EQ(EINVAL, errno);
	close(pair[0]);
	close(pair[1]);
	ATF_REQUIRE_EQ(0, chan_pair(pair, 0, -1));
	ATF_CHECK_EQ(-1, service_install_ambient_lookup(pair[0]));
	ATF_CHECK_EQ_MSG(EINVAL, errno, "channel end: %s", strerror(errno));
	close(pair[0]);
	close(pair[1]);
	ATF_REQUIRE_EQ(0, mac_capability_channel_create(pair));
	ATF_CHECK_EQ(-1, service_install_ambient_lookup(pair[0]));
	ATF_CHECK_EQ_MSG(EINVAL, errno, "mac_capability instance: %s",
	    strerror(errno));
	close(pair[0]);
	close(pair[1]);
	ATF_REQUIRE_EQ(0, chan_listen(pair, 0, 0, -1));
	ATF_CHECK_EQ(-1, service_install_ambient_lookup(pair[0]));
	ATF_CHECK_EQ_MSG(EINVAL, errno, "listener: %s", strerror(errno));
	close(pair[0]);
	close(pair[1]);
}

ATF_TC_WITHOUT_HEAD(context_holds_reference);
ATF_TC_BODY(context_holds_reference, tc)
{
	struct mac_cap_process_info info;
	int L[2], fd;

	(void)tc;
	isolate_ambient_lookup();
	ATF_REQUIRE_EQ(0, chan_listen(L, 0, 0, -1));
	ATF_REQUIRE_EQ(0, service_install_ambient_lookup(L[1]));
	ATF_CHECK(fcntl(L[1], F_GETFD) & FD_CLOEXEC);
	close(L[1]);
	ATF_REQUIRE_EQ(0, service_process_info(&info));
	ATF_CHECK_EQ(1, info.present);
	fd = syscall(SYS_cap_process, MAC_CAP_PROCESS_GET, -1, 0, NULL);
	ATF_REQUIRE(fd >= 0);
	ATF_CHECK(fcntl(fd, F_GETFD) & FD_CLOEXEC);
	ATF_CHECK(fcntl(fd, F_GETFD) & FD_CLOFORK);
	close(fd);
	ATF_REQUIRE_EQ(0, service_clear_ambient_lookup());
	ATF_CHECK_EQ(-1, service_ambient_lookup_fd());
	ATF_CHECK_EQ(ENOENT, errno);
	close(L[0]);
}

/*
 * service_ambient_lookup_fd() is GET: the process's own line, close-on-exec
 * and close-on-fork, connected without any exchange with the service
 * manager (the retired SVC_OP_AMBIENT_HELLO probe and SVC_OP_REGISTER_LOOKUP
 * handshake are gone).  Every call gives another descriptor for the same
 * line, which waits on the route's listener; nothing is queued on it.
 */
ATF_TC_WITHOUT_HEAD(lookup_fd_is_own_line);
ATF_TC_BODY(lookup_fd_is_own_line, tc)
{
	struct chan_info a, b, srv;
	int L[2], fd1, fd2, end;

	(void)tc;
	isolate_ambient_lookup();
	ATF_REQUIRE_EQ(0, chan_listen(L, 0, 0, -1));
	ATF_REQUIRE_EQ(0, service_install_ambient_lookup(L[1]));
	close(L[1]);
	fd1 = service_ambient_lookup_fd();
	ATF_REQUIRE_MSG(fd1 >= 0, "lookup fd: %s", strerror(errno));
	fd2 = service_ambient_lookup_fd();
	ATF_REQUIRE_MSG(fd2 >= 0, "lookup fd: %s", strerror(errno));
	ATF_CHECK(fcntl(fd1, F_GETFD) & FD_CLOEXEC);
	ATF_CHECK(fcntl(fd1, F_GETFD) & FD_CLOFORK);
	ATF_REQUIRE_EQ(0, chan_ctl(fd1, CHAN_CTL_INFO, &a));
	ATF_REQUIRE_EQ(0, chan_ctl(fd2, CHAN_CTL_INFO, &b));
	ATF_CHECK_EQ(CHAN_END, a.ci_kind);
	ATF_CHECK_EQ_MSG(a.ci_end, b.ci_end, "two lines: %ju and %ju",
	    (uintmax_t)a.ci_end, (uintmax_t)b.ci_end);
	/* The line is waiting on the listener: accepting it never waits. */
	end = chan_accept(L[0], CHAN_CLOEXEC | CHAN_NONBLOCK, &srv);
	ATF_REQUIRE_MSG(end >= 0, "accept: %s", strerror(errno));
	ATF_CHECK_EQ(a.ci_peer_end, srv.ci_end);
	ATF_CHECK(srv.ci_flags & CHAN_IF_BOOTSTRAP);
	ATF_CHECK_EQ_MSG(0, srv.ci_rcv_msgs, "%u messages arrived with the "
	    "line", srv.ci_rcv_msgs);
	close(fd1);
	close(fd2);
	close(end);
	ATF_REQUIRE_EQ(0, service_clear_ambient_lookup());
	close(L[0]);
}

/*
 * Ambient lookups wait for switchboard's answer (2026-11-20).  A mock
 * switchboard, driven with raw channel calls from a thread, holds the
 * listener of this process's route: it accepts the line the lookup's GET
 * connects, receives the lookup on it and then answers, refuses, closes
 * the line (a switchboard that exits) or lets a signal reach the waiting
 * client.  The former client bound was 2 s; the late answers come after
 * LATE_MS, past it.
 */
/*
 * A regression pin derived from the removed 2 s client bound
 * (SERVICE_LOOKUP_TIMEOUT_MS): an answer later than that failed with
 * ETIMEDOUT before.  Any delay past 2 s is the same case.
 */
#define	LATE_MS	3000

enum mock_mode {
	MOCK_ANSWER,		/* a session channel, after delay_ms */
	MOCK_REFUSE,		/* status `status`, after delay_ms */
	MOCK_EXIT,		/* close the line after delay_ms */
	MOCK_SIGNAL_THEN_ANSWER, /* signal the sleeping client, then answer */
	MOCK_CANCEL,		/* cancel the sleeping client */
	MOCK_FULL_LINE,		/* drain `queued` fillers, then serve */
	MOCK_TWICE,		/* answer two lookups on one line */
};

struct mock_switchboard {
	enum mock_mode	mode;
	int		route[2];	/* the route's listener and connector */
	int		line;		/* switchboard's end of the line */
	uint64_t	client_end;	/* the client's end of the line */
	unsigned	delay_ms;
	int32_t		status;
	pthread_t	client;		/* MOCK_SIGNAL_THEN_ANSWER */
	long		client_tid;
	int		session_peer[2]; /* provider ends of answered sessions */
	int		queued;		/* MOCK_FULL_LINE: fillers queued */
	bool		send_signal;	/* MOCK_FULL_LINE: signal the sender */
	bool		restarts;	/* the signalled call restarts */
	struct sleep_watch watch;	/* the client's sleeps */
	unsigned	answered;
	pthread_t	thread;
};

/* One message, waiting for it; a request's token in *tokenp (else 0). */
static int
mock_recv(int fd, void *payload, uint32_t len, int *fdp, uint64_t *tokenp)
{
	struct chan_msg m;

	memset(&m, 0, sizeof(m));
	m.cm_data = payload;
	m.cm_len = len;
	m.cm_fds = fdp;
	m.cm_nfds = fdp != NULL ? 1 : 0;
	if (chan_recv(fd, &m, CHAN_WAIT, NULL) == -1)
		return (-1);
	if (fdp != NULL && m.cm_nfds == 0)
		*fdp = -1;
	if (tokenp != NULL)
		*tokenp = (m.cm_flags & CHAN_RF_REQUEST) != 0 ? m.cm_token : 0;
	return ((int)m.cm_len);
}

/* The reply to the request `token`. */
static int
mock_reply(int fd, const void *payload, uint32_t len, int *fdp,
    uint64_t token)
{
	struct chan_msg m;

	memset(&m, 0, sizeof(m));
	m.cm_data = __DECONST(void *, payload);
	m.cm_len = len;
	m.cm_fds = fdp;
	m.cm_nfds = fdp != NULL ? 1 : 0;
	m.cm_token = token;
	return (chan_send(fd, &m, CHAN_REPLY, NULL));
}

static void
sleep_ms(unsigned ms)
{
	struct timespec ts = { ms / 1000, (long)(ms % 1000) * 1000000 };

	while (nanosleep(&ts, &ts) == -1 && errno == EINTR)
		continue;
}

/*
 * Signals for the restart cases.  The handler posts a semaphore, so the mock
 * knows the signal was taken before it waits for the client's next sleep:
 * only a restarted call sleeps again.
 */
static atomic_int signals_taken;
static sem_t signal_handled;

static void
count_signal(int signo __unused)
{

	atomic_fetch_add(&signals_taken, 1);
	(void)sem_post(&signal_handled);	/* async-signal-safe */
}

static void
catch_sigusr1(int flags)
{
	struct sigaction sa;

	ATF_REQUIRE_EQ(0, sem_init(&signal_handled, 0, 0));
	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = count_signal;
	sa.sa_flags = flags;
	(void)sigemptyset(&sa.sa_mask);
	ATF_REQUIRE_EQ(0, sigaction(SIGUSR1, &sa, NULL));
	atomic_store(&signals_taken, 0);
}

/*
 * Signal the client once it sleeps in a wait of `kind` (sleep_watch.h:
 * 'S' room in a full line, 'C' the lookup's answer, a call); with
 * `restarts`, wait until its handler ran and the call slept again.
 */
static void
signal_sleeping_client(struct mock_switchboard *m, char kind, bool restarts)
{

	sleep_watch_wait(&m->watch, kind, m->client_tid);
	(void)pthread_kill(m->client, SIGUSR1);
	if (!restarts)
		return;
	while (sem_wait(&signal_handled) == -1 && errno == EINTR)
		;
	sleep_watch_wait(&m->watch, kind, m->client_tid);
}

/* Receive one lookup on the line and answer it as the mode says. */
static bool
mock_serve_one(struct mock_switchboard *m)
{
	struct svc_lookup_req req;
	struct svc_reply reply;
	uint64_t token;
	int identity, session[2];

	if (mock_recv(m->line, &req, sizeof(req), &identity, &token) !=
	    (int)sizeof(req) || token == 0)
		return (false);
	if (identity >= 0)
		(void)close(identity);
	if (m->mode == MOCK_SIGNAL_THEN_ANSWER) {
		signal_sleeping_client(m, 'C', m->restarts);
		/*
		 * No answer without a restart: the interrupted call ends with
		 * EINTR.  The line stays open (mock_finish() closes it), so
		 * the client cannot see its end instead.
		 */
		if (!m->restarts)
			return (false);
	}
	if (m->mode == MOCK_CANCEL) {
		sleep_watch_wait(&m->watch, 'C', m->client_tid);
		(void)pthread_cancel(m->client);
		return (false);
	}
	sleep_ms(m->delay_ms);
	memset(&reply, 0, sizeof(reply));
	switch (m->mode) {
	case MOCK_EXIT:
		/* switchboard closes the line, as when it exits. */
		(void)close(m->line);
		m->line = -1;
		return (false);
	case MOCK_REFUSE:
		reply.status = m->status;
		(void)mock_reply(m->line, &reply, sizeof(reply), NULL, token);
		break;
	default:
		if (chan_pair(session, 0, -1) == -1)
			return (false);
		(void)mock_reply(m->line, &reply, sizeof(reply), &session[0],
		    token);
		(void)close(session[0]);
		m->session_peer[m->answered] = session[1];
		break;
	}
	m->answered++;
	return (true);
}

static void *
mock_switchboard_thread(void *arg)
{
	struct mock_switchboard *m = arg;
	struct chan_info ci;
	char byte;

	/* mock_finish() shuts the listener down: an accept never hangs. */
	m->line = chan_accept(m->route[0], CHAN_CLOEXEC, &ci);
	if (m->line < 0)
		return (NULL);
	m->client_end = ci.ci_peer_end;
	if (m->mode == MOCK_FULL_LINE) {
		/* The client is waiting for room: make some, one at a time. */
		if (m->send_signal) {
			signal_sleeping_client(m, 'S', m->restarts);
			if (!m->restarts)
				return (NULL);
		} else
			sleep_watch_wait(&m->watch, 'S', m->client_tid);
		for (; m->queued > 0; m->queued--)
			if (mock_recv(m->line, &byte, sizeof(byte), NULL,
			    NULL) != 1)
				return (NULL);
	}
	if (mock_serve_one(m) && m->mode == MOCK_TWICE)
		(void)mock_serve_one(m);
	return (NULL);
}

static void
mock_prepare(struct mock_switchboard *m, enum mock_mode mode,
    unsigned delay_ms)
{

	memset(m, 0, sizeof(*m));
	m->mode = mode;
	m->delay_ms = delay_ms;
	m->line = -1;
	m->session_peer[0] = m->session_peer[1] = -1;
	m->client = pthread_self();
	ATF_REQUIRE_EQ(0, thr_self(&m->client_tid));
	isolate_ambient_lookup();
	/* Before any thread: the watch forks dtrace. */
	if (mode == MOCK_SIGNAL_THEN_ANSWER || mode == MOCK_CANCEL ||
	    mode == MOCK_FULL_LINE)
		sleep_watch_start(&m->watch, sizeof(struct svc_reply));
	ATF_REQUIRE_EQ(0, chan_listen(m->route, CHAN_CLOEXEC, 0, -1));
	ATF_REQUIRE_EQ(0, service_install_ambient_lookup(m->route[1]));
}

static void
mock_run(struct mock_switchboard *m)
{

	ATF_REQUIRE_EQ(0, pthread_create(&m->thread, NULL,
	    mock_switchboard_thread, m));
}

static void
mock_start(struct mock_switchboard *m, enum mock_mode mode, unsigned delay_ms)
{

	mock_prepare(m, mode, delay_ms);
	mock_run(m);
}

/*
 * Every wait of the mock ends: a shut-down listener refuses the accept
 * (ECONNABORTED), the end of the watch ends a wait for a sleep, and the
 * end of the client's line (SET_NONE ends it) a receive.
 */
static void
mock_finish(struct mock_switchboard *m)
{
	unsigned i;

	(void)chan_ctl(m->route[0], CHAN_CTL_SHUTDOWN, NULL);
	sleep_watch_end(&m->watch);
	ATF_REQUIRE_EQ(0, service_clear_ambient_lookup());
	ATF_REQUIRE_EQ(0, pthread_join(m->thread, NULL));
	sleep_watch_stop(&m->watch);
	if (m->line >= 0)
		(void)close(m->line);
	(void)close(m->route[0]);
	(void)close(m->route[1]);
	for (i = 0; i < nitems(m->session_peer); i++)
		if (m->session_peer[i] >= 0)
			(void)close(m->session_peer[i]);
}

/* Whether this process holds a descriptor for the channel end `id`. */
static bool
holds_end(uint64_t id)
{
	struct chan_info ci;
	int fd, top;

	top = getdtablesize();
	for (fd = 0; fd < top; fd++)
		if (chan_ctl(fd, CHAN_CTL_INFO, &ci) == 0 &&
		    ci.ci_kind == CHAN_END && ci.ci_end == id)
			return (true);
	return (false);
}

static uint64_t
now_ms(void)
{
	struct timespec ts;

	ATF_REQUIRE_EQ(0, clock_gettime(CLOCK_MONOTONIC, &ts));
	return ((uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000);
}

ATF_TC(lookup_waits_for_late_answer);
ATF_TC_HEAD(lookup_waits_for_late_answer, tc)
{
	atf_tc_set_md_var(tc, "descr", "an ambient lookup waits for an "
	    "answer that comes after the former 2 s bound");
	atf_tc_set_md_var(tc, "timeout", "60");
}
ATF_TC_BODY(lookup_waits_for_late_answer, tc)
{
	struct mock_switchboard m;
	uint64_t start;
	int fd;

	mock_start(&m, MOCK_ANSWER, LATE_MS);
	start = now_ms();
	fd = -1;
	ATF_CHECK_EQ_MSG(0, service_connect_ambient("org.test.late", &fd),
	    "lookup failed: %s", strerror(errno));
	ATF_CHECK(now_ms() - start >= LATE_MS);
	ATF_CHECK(fd >= 0);
	if (fd >= 0)
		(void)close(fd);
	mock_finish(&m);
}

ATF_TC(lookups_share_the_line);
ATF_TC_HEAD(lookups_share_the_line, tc)
{
	atf_tc_set_md_var(tc, "descr", "two lookups of one process go over "
	    "its one line: the mock accepts one line and answers both on it");
	atf_tc_set_md_var(tc, "timeout", "60");
}
ATF_TC_BODY(lookups_share_the_line, tc)
{
	struct mock_switchboard m;
	int fd;

	mock_start(&m, MOCK_TWICE, 0);
	fd = -1;
	ATF_CHECK_EQ_MSG(0, service_connect_ambient("org.test.first", &fd),
	    "first lookup: %s", strerror(errno));
	if (fd >= 0)
		(void)close(fd);
	fd = -1;
	ATF_CHECK_EQ_MSG(0, service_connect_ambient("org.test.second", &fd),
	    "second lookup: %s", strerror(errno));
	if (fd >= 0)
		(void)close(fd);
	mock_finish(&m);
	ATF_CHECK_EQ(2, m.answered);
}

ATF_TC(lookup_returns_refusal);
ATF_TC_HEAD(lookup_returns_refusal, tc)
{
	atf_tc_set_md_var(tc, "descr", "a late refusal is the lookup's error");
	atf_tc_set_md_var(tc, "timeout", "60");
}
ATF_TC_BODY(lookup_returns_refusal, tc)
{
	struct mock_switchboard m;
	int fd;

	mock_prepare(&m, MOCK_REFUSE, LATE_MS);
	m.status = ECANCELED;
	mock_run(&m);
	fd = -1;
	ATF_CHECK_EQ(-1, service_connect_ambient("org.test.refused", &fd));
	ATF_CHECK_EQ_MSG(ECANCELED, errno, "errno %d (%s)", errno,
	    strerror(errno));
	ATF_CHECK_EQ(-1, fd);
	mock_finish(&m);
}

ATF_TC(lookup_reset_when_switchboard_exits);
ATF_TC_HEAD(lookup_reset_when_switchboard_exits, tc)
{
	atf_tc_set_md_var(tc, "descr", "a lookup whose switchboard closes "
	    "the line before answering fails with ECONNRESET, and so does "
	    "every later lookup of the same image (a dead own line)");
	atf_tc_set_md_var(tc, "timeout", "60");
}
ATF_TC_BODY(lookup_reset_when_switchboard_exits, tc)
{
	struct mock_switchboard m;
	int fd;

	mock_start(&m, MOCK_EXIT, LATE_MS);
	fd = -1;
	ATF_CHECK_EQ(-1, service_connect_ambient("org.test.orphaned", &fd));
	ATF_CHECK_EQ_MSG(ECONNRESET, errno, "errno %d (%s)", errno,
	    strerror(errno));
	ATF_REQUIRE_EQ(0, pthread_join(m.thread, NULL));
	/* The line is dead until exec: GET is ECONNRESET, not a new line. */
	fd = -1;
	ATF_CHECK_EQ(-1, service_connect_ambient("org.test.orphaned", &fd));
	ATF_CHECK_EQ_MSG(ECONNRESET, errno, "second lookup: errno %d (%s)",
	    errno, strerror(errno));
	ATF_CHECK_EQ(-1, service_ambient_lookup_fd());
	ATF_CHECK_EQ_MSG(ECONNRESET, errno, "GET: errno %d (%s)", errno,
	    strerror(errno));
	/* Joined above: run mock_finish()'s steps without a second join. */
	ATF_REQUIRE_EQ(0, service_clear_ambient_lookup());
	(void)close(m.route[0]);
	(void)close(m.route[1]);
}

ATF_TC(signal_sa_restart_restarts);
ATF_TC_HEAD(signal_sa_restart_restarts, tc)
{
	atf_tc_set_md_var(tc, "require.progs", SLEEP_WATCH_PROG);
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "descr", "a signal whose handler has "
	    "SA_RESTART restarts the wait for the answer, as read(2) on a "
	    "pipe does");
	atf_tc_set_md_var(tc, "timeout", "60");
}
ATF_TC_BODY(signal_sa_restart_restarts, tc)
{
	struct mock_switchboard m;
	int fd;

	catch_sigusr1(SA_RESTART);
	mock_prepare(&m, MOCK_SIGNAL_THEN_ANSWER, 0);
	m.restarts = true;
	mock_run(&m);
	fd = -1;
	ATF_CHECK_EQ_MSG(0, service_connect_ambient("org.test.restart", &fd),
	    "lookup failed: %s", strerror(errno));
	ATF_CHECK_EQ(1, atomic_load(&signals_taken));
	if (fd >= 0)
		(void)close(fd);
	mock_finish(&m);
}

ATF_TC(signal_without_sa_restart_eintr);
ATF_TC_HEAD(signal_without_sa_restart_eintr, tc)
{
	atf_tc_set_md_var(tc, "require.progs", SLEEP_WATCH_PROG);
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "descr", "a signal whose handler lacks "
	    "SA_RESTART ends the wait with EINTR, as read(2) on a pipe does");
	atf_tc_set_md_var(tc, "timeout", "60");
}
ATF_TC_BODY(signal_without_sa_restart_eintr, tc)
{
	struct mock_switchboard m;
	int fd;

	catch_sigusr1(0);
	mock_start(&m, MOCK_SIGNAL_THEN_ANSWER, 0);
	fd = -1;
	ATF_CHECK_EQ(-1, service_connect_ambient("org.test.interrupted", &fd));
	ATF_CHECK_EQ_MSG(EINTR, errno, "errno %d (%s)", errno,
	    strerror(errno));
	ATF_CHECK_EQ(1, atomic_load(&signals_taken));
	ATF_CHECK_EQ(-1, fd);
	mock_finish(&m);
}

struct cancel_lookup {
	struct mock_switchboard	*m;
	int			 fd;
};

static void *
cancel_lookup_thread(void *arg)
{
	struct cancel_lookup *c = arg;

	c->m->client = pthread_self();
	(void)thr_self(&c->m->client_tid);
	mock_run(c->m);
	(void)service_connect_ambient("org.test.cancelled", &c->fd);
	return (NULL);
}

ATF_TC(lookup_cancellation_closes_descriptor);
ATF_TC_HEAD(lookup_cancellation_closes_descriptor, tc)
{
	atf_tc_set_md_var(tc, "require.progs", SLEEP_WATCH_PROG);
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "descr", "a thread cancelled while it waits for "
	    "the answer is cancelled (no EINTR return) and closes the "
	    "descriptor of its line that the lookup opened");
	atf_tc_set_md_var(tc, "timeout", "60");
}
ATF_TC_BODY(lookup_cancellation_closes_descriptor, tc)
{
	struct mock_switchboard m;
	struct cancel_lookup c;
	pthread_t thread;
	void *result;

	mock_prepare(&m, MOCK_CANCEL, 0);
	c.m = &m;
	c.fd = -1;
	ATF_REQUIRE_EQ(0, pthread_create(&thread, NULL, cancel_lookup_thread,
	    &c));
	ATF_REQUIRE_EQ(0, pthread_join(thread, &result));
	ATF_CHECK(result == PTHREAD_CANCELED);
	ATF_CHECK_EQ(-1, c.fd);
	ATF_REQUIRE_EQ(0, pthread_join(m.thread, NULL));
	ATF_REQUIRE_MSG(m.client_end != 0, "the mock accepted no line");
	ATF_CHECK_MSG(!holds_end(m.client_end), "the cancelled lookup left "
	    "its line's descriptor open");
	/* Joined above: run mock_finish()'s steps without a second join. */
	sleep_watch_stop(&m.watch);
	ATF_REQUIRE_EQ(0, service_clear_ambient_lookup());
	if (m.line >= 0)
		(void)close(m.line);
	(void)close(m.route[0]);
	(void)close(m.route[1]);
}

/*
 * Fill the line toward switchboard until the kernel says the peer's queue
 * is full, without sleeping: each send waits (CHAN_WAIT) with a deadline
 * that has passed, so a full queue is ETIMEDOUT at once.  The lookup's call
 * then waits for room.
 */
static void
fill_line(struct mock_switchboard *m)
{
	struct timespec past = { 0, 0 };
	struct chan_msg msg;
	char byte = 0;
	int fd;

	fd = service_ambient_lookup_fd();
	ATF_REQUIRE_MSG(fd >= 0, "own line: %s", strerror(errno));
	for (;;) {
		memset(&msg, 0, sizeof(msg));
		msg.cm_data = &byte;
		msg.cm_len = sizeof(byte);
		if (chan_send(fd, &msg, CHAN_WAIT, &past) == -1)
			break;
		m->queued++;
	}
	ATF_REQUIRE_EQ_MSG(ETIMEDOUT, errno, "filling the line: %s",
	    strerror(errno));
	ATF_REQUIRE(m->queued > 0);
	(void)close(fd);
}

ATF_TC(full_line_waited_out);
ATF_TC_HEAD(full_line_waited_out, tc)
{
	atf_tc_set_md_var(tc, "require.progs", SLEEP_WATCH_PROG);
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "descr", "a lookup that finds its line's queue "
	    "full waits for room, then completes");
	atf_tc_set_md_var(tc, "timeout", "60");
}
ATF_TC_BODY(full_line_waited_out, tc)
{
	struct mock_switchboard m;
	int fd;

	mock_prepare(&m, MOCK_FULL_LINE, 0);
	fill_line(&m);
	mock_run(&m);
	fd = -1;
	ATF_CHECK_EQ_MSG(0, service_connect_ambient("org.test.full", &fd),
	    "lookup failed: %s", strerror(errno));
	if (fd >= 0)
		(void)close(fd);
	mock_finish(&m);
}

ATF_TC(full_line_signal_sa_restart);
ATF_TC_HEAD(full_line_signal_sa_restart, tc)
{
	atf_tc_set_md_var(tc, "require.progs", SLEEP_WATCH_PROG);
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "descr", "a signal with SA_RESTART while the "
	    "lookup waits for room in a full line restarts the wait, and the "
	    "lookup completes");
	atf_tc_set_md_var(tc, "timeout", "60");
}
ATF_TC_BODY(full_line_signal_sa_restart, tc)
{
	struct mock_switchboard m;
	int fd;

	catch_sigusr1(SA_RESTART);
	mock_prepare(&m, MOCK_FULL_LINE, 0);
	m.send_signal = true;
	m.restarts = true;
	fill_line(&m);
	mock_run(&m);
	fd = -1;
	ATF_CHECK_EQ_MSG(0, service_connect_ambient("org.test.full", &fd),
	    "lookup failed: %s", strerror(errno));
	ATF_CHECK_EQ(1, atomic_load(&signals_taken));
	if (fd >= 0)
		(void)close(fd);
	mock_finish(&m);
}

ATF_TC(full_line_signal_eintr);
ATF_TC_HEAD(full_line_signal_eintr, tc)
{
	atf_tc_set_md_var(tc, "require.progs", SLEEP_WATCH_PROG);
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "descr", "a signal without SA_RESTART while the "
	    "lookup waits for room fails it with EINTR");
	atf_tc_set_md_var(tc, "timeout", "60");
}
ATF_TC_BODY(full_line_signal_eintr, tc)
{
	struct mock_switchboard m;
	int fd;

	catch_sigusr1(0);
	mock_prepare(&m, MOCK_FULL_LINE, 0);
	m.send_signal = true;
	fill_line(&m);
	mock_run(&m);
	fd = -1;
	ATF_CHECK_EQ(-1, service_connect_ambient("org.test.full", &fd));
	ATF_CHECK_EQ_MSG(EINTR, errno, "errno %d (%s)", errno,
	    strerror(errno));
	ATF_CHECK_EQ(1, atomic_load(&signals_taken));
	mock_finish(&m);
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, descriptor_cannot_grant_discovery);
	ATF_TP_ADD_TC(tp, non_channel_install_rejected);
	ATF_TP_ADD_TC(tp, context_holds_reference);
	ATF_TP_ADD_TC(tp, lookup_fd_is_own_line);
	ATF_TP_ADD_TC(tp, lookup_waits_for_late_answer);
	ATF_TP_ADD_TC(tp, lookups_share_the_line);
	ATF_TP_ADD_TC(tp, lookup_returns_refusal);
	ATF_TP_ADD_TC(tp, lookup_reset_when_switchboard_exits);
	ATF_TP_ADD_TC(tp, signal_sa_restart_restarts);
	ATF_TP_ADD_TC(tp, signal_without_sa_restart_eintr);
	ATF_TP_ADD_TC(tp, lookup_cancellation_closes_descriptor);
	ATF_TP_ADD_TC(tp, full_line_waited_out);
	ATF_TP_ADD_TC(tp, full_line_signal_sa_restart);
	ATF_TP_ADD_TC(tp, full_line_signal_eintr);
	return (atf_no_error());
}
