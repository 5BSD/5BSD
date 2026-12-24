/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * Minimal service-manager double for capsule bootstrap tests.
 */

#include <sys/param.h>
#include <sys/channel.h>
#include <sys/event.h>
#include <sys/types.h>
#include <sys/user.h>
#include <sys/wait.h>

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <unistd.h>


#include <capsule_svc_proto.h>

static volatile sig_atomic_t reload_requested;

static void
handle_reload(int signo)
{
	(void)signo;
	reload_requested = 1;
}

/* One request and its reply (chan_call(2)), as SwitchBoard's RPC does. */
static int
send_op(int channel_fd, uint32_t op)
{
	struct capsule_req_hdr req;
	struct capsule_reply reply;
	struct chan_msg rq, rp;

	memset(&req, 0, sizeof(req));
	req.op = op;
	memset(&rq, 0, sizeof(rq));
	rq.cm_data = &req;
	rq.cm_len = sizeof(req);
	memset(&rp, 0, sizeof(rp));
	rp.cm_data = &reply;
	rp.cm_len = sizeof(reply);
	if (chan_call(channel_fd, &rq, &rp, 0, NULL) == -1)
		return (-1);
	return (reply.status);
}

/*
 * capsule_svc_proto.h's opcode 4, CREATE_CHANNEL, retired in channel S7
 * (the header keeps the number unused, without a name).
 */
#define	FIXTURE_OP_CREATE_CHANNEL	4

/*
 * One request of a retired operation, with room for the two descriptors
 * CREATE_CHANNEL answered with before S7.  Writes "status=<n> fds=<n>
 * errno=<n>" to `path` (status -1 and the call's errno when chan_call(2)
 * itself failed), so the case reads what Capsule answered.
 */
static void
retired_op(int channel_fd, uint32_t op, const char *path)
{
	struct capsule_req_hdr req;
	struct capsule_reply reply;
	struct chan_msg rq, rp;
	FILE *fp;
	int fds[2], status, error;
	uint32_t i;

	memset(&req, 0, sizeof(req));
	req.op = op;
	memset(&rq, 0, sizeof(rq));
	rq.cm_data = &req;
	rq.cm_len = sizeof(req);
	memset(&reply, 0, sizeof(reply));
	memset(&rp, 0, sizeof(rp));
	rp.cm_data = &reply;
	rp.cm_len = sizeof(reply);
	rp.cm_fds = fds;
	rp.cm_nfds = nitems(fds);
	error = 0;
	if (chan_call(channel_fd, &rq, &rp, 0, NULL) == -1) {
		error = errno;
		status = -1;
		rp.cm_nfds = 0;
	} else
		status = reply.status;
	for (i = 0; i < rp.cm_nfds; i++)
		(void)close(fds[i]);
	fp = fopen(path, "w");
	if (fp == NULL)
		return;
	fprintf(fp, "status=%d fds=%u errno=%d\n", status, rp.cm_nfds, error);
	fclose(fp);
}

/* Far above any bound's room for records and replies. */
#define	FIXTURE_MAX_REQUESTS	(1u << 20)

static char rx_payload[CHAN_MAX_MSG];
static int rx_fds[CHAN_MAX_FDS];

/*
 * Wait, without a deadline, for the reply to the asynchronous request
 * `token` (sent by send_raw()), as SwitchBoard's batched release does.
 * Returns the reply's status, or -1 (errno set; ECONNRESET when the channel
 * went away).  Messages are received whole; stray descriptors are closed.
 */
static int
wait_reply(int channel_fd, uint64_t token)
{
	struct capsule_reply reply;
	struct chan_msg m;
	uint32_t i;

	for (;;) {
		memset(&m, 0, sizeof(m));
		m.cm_data = rx_payload;
		m.cm_len = sizeof(rx_payload);
		m.cm_fds = rx_fds;
		m.cm_nfds = nitems(rx_fds);
		if (chan_recv(channel_fd, &m, CHAN_WAIT, NULL) == -1) {
			if (errno == EINTR)
				continue;
			return (-1);
		}
		for (i = 0; i < m.cm_nfds; i++)
			close(rx_fds[i]);
		if ((m.cm_flags & CHAN_RF_REPLY) == 0 || m.cm_token != token ||
		    m.cm_len < sizeof(reply))
			continue;
		memcpy(&reply, rx_payload, sizeof(reply));
		return (reply.status);
	}
}

static void	write_file(const char *, const char *);

/*
 * Hand Capsule a route to this double, as a SwitchBoard that is not the
 * boot's does (channel S4b): the connector of a listener of its own, in
 * CAPSULE_OP_SET_SYSTEM_CONNECTOR.  Returns the listener, or -1.
 */
static int
hand_route(int channel_fd)
{
	struct capsule_req_hdr req;
	struct capsule_reply reply;
	struct chan_msg rq, rp;
	int fds[2], error;

	if (chan_listen(fds, CHAN_CLOEXEC, 0, 0) == -1) {
		syslog(LOG_ERR, "chan_listen: %m");
		return (-1);
	}
	memset(&req, 0, sizeof(req));
	req.op = CAPSULE_OP_SET_SYSTEM_CONNECTOR;
	memset(&rq, 0, sizeof(rq));
	rq.cm_data = &req;
	rq.cm_len = sizeof(req);
	rq.cm_fds = &fds[1];
	rq.cm_nfds = 1;
	memset(&rp, 0, sizeof(rp));
	rp.cm_data = &reply;
	rp.cm_len = sizeof(reply);
	error = chan_call(channel_fd, &rq, &rp, 0, NULL) == -1 ? errno :
	    reply.status;
	(void)close(fds[1]);
	if (error != 0) {
		syslog(LOG_ERR, "SET_SYSTEM_CONNECTOR: %s", strerror(error));
		(void)close(fds[0]);
		return (-1);
	}
	return (fds[0]);
}

/*
 * Accept one line on the route handed over (hand_route()), receive one
 * message on it, as SwitchBoard does, and keep it without answering: the
 * client's lookup, whose answer it waits for.  Writes
 * switchboard-lookup-held.out once held.  The line stays open until this
 * process dies.
 */
static int
hold_lookup(int listener)
{
	struct chan_msg m;
	int line;

	while ((line = chan_accept(listener, CHAN_CLOEXEC, NULL)) == -1) {
		if (errno != EINTR) {
			syslog(LOG_ERR, "chan_accept: %m");
			return (-1);
		}
	}
	for (;;) {
		memset(&m, 0, sizeof(m));
		m.cm_data = rx_payload;
		m.cm_len = sizeof(rx_payload);
		m.cm_fds = rx_fds;
		m.cm_nfds = nitems(rx_fds);
		if (chan_recv(line, &m, CHAN_WAIT, NULL) == 0)
			break;
		if (errno != EINTR) {
			syslog(LOG_ERR, "line chan_recv: %m");
			return (-1);
		}
	}
	/* The received descriptors stay open until this process dies. */
	syslog(LOG_INFO, "holding a lookup message with %u descriptors",
	    m.cm_nfds);
	write_file("switchboard-lookup-held.out", "held\n");
	return (0);
}

/*
 * An asynchronous request (CHAN_ASYNC_CALL): its token, for wait_reply(),
 * in *tokenp.  On a non-blocking descriptor a full queue is EAGAIN.
 */
static int
send_raw(int channel_fd, const void *payload, uint32_t len, const int *fds,
    uint32_t nfds, uint64_t *tokenp)
{
	struct chan_msg m;

	memset(&m, 0, sizeof(m));
	m.cm_data = __DECONST(void *, payload);
	m.cm_len = len;
	m.cm_fds = __DECONST(int *, fds);
	m.cm_nfds = nfds;
	if (chan_send(channel_fd, &m, CHAN_ASYNC_CALL, NULL) == -1)
		return (-1);
	*tokenp = m.cm_token;
	return (0);
}

static void
write_file(const char *path, const char *line)
{
	FILE *fp;

	fp = fopen(path, "w");
	if (fp != NULL) {
		fputs(line, fp);
		fclose(fp);
	}
}

static void
write_result(const char *line)
{

	write_file("switchboard-answers.out", line);
}

/*
 * A request Capsule cannot serve (SHAPE: short, oversized or extra
 * descriptors) must be answered, and a PING behind it too.
 */
static int
malformed_then_ping(int channel_fd, const char *shape)
{
	static char big[CHAN_MAX_MSG];
	struct capsule_req_hdr req;
	char line[128];
	uint64_t token;
	int st, ping, p[2];

	memset(&req, 0, sizeof(req));
	req.op = CAPSULE_OP_PING;
	if (strcmp(shape, "short") == 0) {
		if (send_raw(channel_fd, "x", 1, NULL, 0, &token) == -1)
			return (1);
	} else if (strcmp(shape, "oversized") == 0) {
		memcpy(big, &req, sizeof(req));
		if (send_raw(channel_fd, big, sizeof(big), NULL, 0, &token) == -1)
			return (1);
	} else {
		if (pipe(p) == -1 ||
		    send_raw(channel_fd, &req, sizeof(req), p, 2, &token) == -1)
			return (1);
		close(p[0]);
		close(p[1]);
	}
	st = wait_reply(channel_fd, token);
	if (st == -1)
		st = -errno;
	if (send_raw(channel_fd, &req, sizeof(req), NULL, 0, &token) == -1)
		return (1);
	ping = wait_reply(channel_fd, token);
	snprintf(line, sizeof(line), "%s status=%d ping=%d\n", shape, st, ping);
	write_result(line);
	return (0);
}

/*
 * Fill this end's bound with PINGs whose replies are never read
 * (CHAN_ASYNC_CALL: each reply is queued here), waiting for replies to be
 * queued on EVFILT_READ (no deadline) whenever a send finds no room.  Once
 * the bound is full Capsule cannot queue the next reply, not even
 * status-only.  It must not drop it silently: the channel ends instead
 * (Capsule closes it and kills this process).  On a Capsule that drops it,
 * the wait for that reply never ends.
 */
static int
flood(int channel_fd)
{
	struct capsule_req_hdr req;
	struct kevent kev;
	uint64_t i, token;
	int kq;

	/* A send that finds no room fails (EAGAIN) instead of waiting. */
	if (fcntl(channel_fd, F_SETFL, O_NONBLOCK) == -1)
		return (1);
	kq = kqueue();
	if (kq == -1)
		return (1);
	EV_SET(&kev, channel_fd, EVFILT_READ, EV_ADD | EV_CLEAR, 0, 0, NULL);
	if (kevent(kq, &kev, 1, NULL, 0, NULL) == -1)
		return (1);
	memset(&req, 0, sizeof(req));
	req.op = CAPSULE_OP_PING;
	write_result("flooding\n");
	/*
	 * Send as fast as the bound takes requests (EAGAIN: no room for
	 * another call record), then wait for replies to be queued before
	 * sending more.
	 */
	for (i = 1; i <= FIXTURE_MAX_REQUESTS;) {
		if (send_raw(channel_fd, &req, sizeof(req), NULL, 0,
		    &token) == 0) {
			i++;
			continue;
		}
		if (errno != EAGAIN)
			return (1);
		if (kevent(kq, NULL, 0, &kev, 1, NULL) != 1)
			return (1);
		if (kev.flags & EV_EOF)
			break;
	}
	write_result("flood: no reply was refused\n");
	return (0);
}

/*
 * Mode "channel-not-inherited" (pin capsule_manager_channel_not_inherited):
 * the manager channel belongs to the manager execution Capsule started and
 * to nothing it creates.
 *  - this execution's PING is answered (first);
 *  - a fork child has no descriptor at the channel's number: F_GETFD and a
 *    send there both fail (fork_getfd, fork_send: errno values);
 *  - this execution is still answered (after);
 *  - clearing FD_CLOEXEC on it succeeds (setfd), the lock being invisible;
 * then the answers go to switchboard-pins.out and this process executes
 * this program again ("channel-not-inherited-next", path from mock-self).
 * If the exec fails its errno goes to switchboard-exec-failed.out and the
 * process exits; either way the channel's end is what Capsule sees next.
 */
static int
channel_not_inherited(int channel_fd)
{
	char line[192], self[PATH_MAX];
	int answer[2], first, after, setfd, sv[2], status;
	pid_t pid;
	FILE *fp;

	fp = fopen("mock-self", "r");
	if (fp == NULL || fgets(self, sizeof(self), fp) == NULL)
		return (1);
	fclose(fp);
	self[strcspn(self, "\n")] = '\0';

	first = send_op(channel_fd, CAPSULE_OP_PING);
	if (pipe(sv) != 0)
		return (1);
	pid = fork();
	if (pid < 0)
		return (1);
	if (pid == 0) {
		answer[0] = fcntl(channel_fd, F_GETFD) == -1 ? errno : 0;
		answer[1] = send_op(channel_fd, CAPSULE_OP_PING) == -1 ?
		    errno : 0;
		_exit(write(sv[1], answer, sizeof(answer)) == sizeof(answer) ?
		    0 : 1);
	}
	close(sv[1]);
	if (read(sv[0], answer, sizeof(answer)) != sizeof(answer) ||
	    waitpid(pid, &status, 0) != pid)
		return (1);
	close(sv[0]);
	after = send_op(channel_fd, CAPSULE_OP_PING);
	setfd = fcntl(channel_fd, F_SETFD, 0) == -1 ? errno : 0;
	snprintf(line, sizeof(line),
	    "first=%d\nfork_getfd=%d\nfork_send=%d\nafter=%d\nsetfd=%d\n",
	    first, answer[0], answer[1], after, setfd);
	write_file("switchboard-pins.out", line);
	execl(self, self, "channel-not-inherited-next", (char *)NULL);
	snprintf(line, sizeof(line), "exec-failed=%d\n", errno);
	write_file("switchboard-exec-failed.out", line);
	return (1);
}

static const char *
read_mode(void)
{
	static char mode[64];
	FILE *fp;
	size_t len;

	fp = fopen("mock-mode", "r");
	if (fp == NULL)
		return ("ready-then-sleep");
	if (fgets(mode, sizeof(mode), fp) == NULL) {
		fclose(fp);
		return ("ready-then-sleep");
	}
	fclose(fp);
	len = strlen(mode);
	if (len > 0 && mode[len - 1] == '\n')
		mode[len - 1] = '\0';
	return (mode[0] == '\0' ? "ready-then-sleep" : mode);
}

/*
 * What this start received besides the descriptors SwitchBoard keeps: the
 * discovery route Capsule handed until channel S4b (fd 9, a channel(4) end
 * named by SWITCHBOARD_DISCOVERY_FD) and the channel factory it delegated
 * until channel S7 (fd 4, a mac_capability "channel" service instance, named
 * by SWITCHBOARD_CHANNEL_SVC_FD).  fd 4 is read with F_KINFO first thing in
 * main() (fd4_kinfo): "mac_capability" for a mac_capability instance,
 * "none" when nothing occupies it, "other" for anything else, whose kinfo
 * type and path follow on a line of their own.  Capsule closes every slot of
 * its reserved range that it does not delegate, but the descriptor numbers
 * it frees can be taken again before main() runs.
 */
static struct kinfo_file fd4_kinfo;
static int fd4_error;

static void
write_discovery(FILE *fp)
{
	struct chan_info ci;
	const char *env;

	env = getenv("SWITCHBOARD_DISCOVERY_FD");
	fprintf(fp, "discovery_env=%s\n", env != NULL ? env : "none");
	if (chan_ctl(9, CHAN_CTL_INFO, &ci) == 0 && ci.ci_kind == CHAN_END)
		fprintf(fp, "discovery_fd9=channel\n");
	else
		fprintf(fp, "discovery_fd9=none\n");
	env = getenv("SWITCHBOARD_CHANNEL_SVC_FD");
	fprintf(fp, "channel_svc_env=%s\n", env != NULL ? env : "none");
	if (fd4_error == EBADF)
		fprintf(fp, "channel_svc_fd4=none\n");
	else if (fd4_error != 0)
		fprintf(fp, "channel_svc_fd4=error %d\n", fd4_error);
	else if (fd4_kinfo.kf_type == KF_TYPE_MAC_CAPABILITY)
		fprintf(fp, "channel_svc_fd4=mac_capability\n");
	else
		fprintf(fp, "channel_svc_fd4=other\nfd4_kinfo=type %d path %s\n",
		    fd4_kinfo.kf_type, fd4_kinfo.kf_path);
}

static void
write_started(int channel_fd, const char *mode)
{
	FILE *fp;

	fp = fopen("switchboard-started.out", "w");
	if (fp != NULL) {
		fprintf(fp, "pid=%d\nchannel_fd=%d\nmode=%s\n", getpid(),
		    channel_fd, mode);
		write_discovery(fp);
		fclose(fp);
	}
}

int
main(int argc, char **argv)
{
	struct sigaction act;
	const char *fd_string, *mode;
	FILE *fp;
	int channel_fd;

	/* Before anything here can take the lowest free descriptor. */
	fd4_kinfo.kf_structsize = sizeof(fd4_kinfo);
	fd4_error = fcntl(4, F_KINFO, &fd4_kinfo) == -1 ? errno : 0;
	openlog("capd_bootstrap_fixture", LOG_PID, LOG_DAEMON);
	fd_string = getenv("CAPSULE_CHANNEL_FD");
	if (fd_string == NULL) {
		syslog(LOG_ERR, "CAPSULE_CHANNEL_FD not set");
		return (1);
	}
	channel_fd = atoi(fd_string);
	/* channel_not_inherited()'s next execution: Capsule ends it. */
	if (argc == 2 && strcmp(argv[1], "channel-not-inherited-next") == 0) {
		for (;;)
			pause();
	}
	mode = read_mode();
	if (strcmp(mode, "wait-for-reload") == 0) {
		memset(&act, 0, sizeof(act));
		act.sa_handler = handle_reload;
		sigemptyset(&act.sa_mask);
		if (sigaction(SIGHUP, &act, NULL) == -1)
			return (1);
	}
	write_started(channel_fd, mode);

	if (strcmp(mode, "crash-immediately") == 0)
		return (1);
	if (strcmp(mode, "close-channel-then-sleep") == 0) {
		close(channel_fd);
		for (;;)
			pause();
	}
	if (strcmp(mode, "ping-then-sleep") == 0) {
		if (send_op(channel_fd, CAPSULE_OP_PING) != 0) {
			syslog(LOG_ERR, "PING failed");
			return (1);
		}
		fp = fopen("switchboard-ping-ok.out", "w");
		if (fp != NULL) {
			fputs("ok\n", fp);
			fclose(fp);
		}
		for (;;)
			pause();
	}
	if (strcmp(mode, "channel-not-inherited") == 0) {
		/* Once per case: a manager Capsule restarts only waits. */
		if (access("switchboard-pins.out", F_OK) != 0 &&
		    channel_not_inherited(channel_fd) != 0)
			return (1);
		for (;;)
			pause();
	}
	if (strcmp(mode, "short-then-ping") == 0 ||
	    strcmp(mode, "oversized-then-ping") == 0 ||
	    strcmp(mode, "fds-then-ping") == 0) {
		char shape[16];

		strlcpy(shape, mode, sizeof(shape));
		shape[strcspn(shape, "-")] = '\0';
		if (malformed_then_ping(channel_fd, shape) != 0)
			return (1);
		for (;;)
			pause();
	}
	if (strcmp(mode, "hold-lookup-then-flood") == 0) {
		int listener;

		if ((listener = hand_route(channel_fd)) == -1 ||
		    hold_lookup(listener) != 0 || flood(channel_fd) != 0)
			return (1);
		for (;;)
			pause();
	}
	if (strcmp(mode, "route-then-sleep") == 0) {
		/*
		 * The listener stays open, unaccepted, until this dies.  The
		 * file is written either way, so the case's wait ends.
		 */
		if (hand_route(channel_fd) == -1) {
			write_file("switchboard-route.out", "failed\n");
			return (1);
		}
		write_file("switchboard-route.out", "handed\n");
		for (;;)
			pause();
	}
	if (strcmp(mode, "create-channel-then-sleep") == 0) {
		retired_op(channel_fd, FIXTURE_OP_CREATE_CHANNEL,
		    "switchboard-retired.out");
		for (;;)
			pause();
	}
	if (strcmp(mode, "flood") == 0) {
		if (flood(channel_fd) != 0)
			return (1);
		for (;;)
			pause();
	}
	if (strcmp(mode, "wait-for-reload") == 0) {
		if (send_op(channel_fd, CAPSULE_OP_READY) != 0)
			return (1);
		while (!reload_requested)
			pause();
		fp = fopen("switchboard-reload.out", "w");
		if (fp == NULL)
			return (1);
		fputs("reloaded\n", fp);
		fclose(fp);
		for (;;)
			pause();
	}
	if (strcmp(mode, "ready-then-sleep") == 0) {
		if (send_op(channel_fd, CAPSULE_OP_READY) != 0)
			syslog(LOG_WARNING, "READY failed");
		for (;;)
			pause();
	}
	syslog(LOG_ERR, "unknown mode: %s", mode);
	return (1);
}
