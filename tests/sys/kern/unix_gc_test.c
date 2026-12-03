/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

/*
 * unix(4) garbage collection of descriptors in flight (unp_gc(),
 * uipc_usrreq.c), pinned as it is on dev before channel-ipc-promotion.md
 * 5.8b makes it the one collector for unix sockets and channels, so that
 * the unified pass is shown not to change it.
 *
 * A collection is seen as EOF on a pipe whose write end rides in the cycle
 * (its last reference goes with the cycle's messages).  unp_gc runs when a
 * unix socket is detached while rights are in flight (maybe_schedule_gc());
 * the cases detach one (kick()) after making a cycle.  Every wait is on an
 * event; no timeout but the test's own.
 */

#include <sys/param.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <sys/un.h>
#include <sys/wait.h>

#include <atf-c.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* Send one byte with the descriptors as SCM_RIGHTS. */
static void
send_rights(int s, const int *fds, int n)
{
	union {
		struct cmsghdr	hdr;
		char		buf[CMSG_SPACE(8 * sizeof(int))];
	} c;
	struct msghdr msg;
	struct cmsghdr *cm;
	struct iovec iov;
	char b = 'r';

	ATF_REQUIRE(n > 0 && n <= 8);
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

/* Receive one message; its descriptors in fds (up to n); their count. */
static int
recv_rights(int s, int *fds, int n, int flags, int *msgflags)
{
	union {
		struct cmsghdr	hdr;
		char		buf[CMSG_SPACE(8 * sizeof(int))];
	} c;
	struct msghdr msg;
	struct cmsghdr *cm;
	struct iovec iov;
	char b;
	int got;

	memset(&msg, 0, sizeof(msg));
	iov.iov_base = &b;
	iov.iov_len = 1;
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	msg.msg_control = c.buf;
	msg.msg_controllen = n == 0 ? 0 : CMSG_SPACE(n * sizeof(int));
	ATF_REQUIRE_MSG(recvmsg(s, &msg, flags) == 1, "recvmsg: %s",
	    strerror(errno));
	if (msgflags != NULL)
		*msgflags = msg.msg_flags;
	got = 0;
	for (cm = CMSG_FIRSTHDR(&msg); cm != NULL; cm = CMSG_NXTHDR(&msg, cm))
		if (cm->cmsg_level == SOL_SOCKET &&
		    cm->cmsg_type == SCM_RIGHTS) {
			got = (cm->cmsg_len - CMSG_LEN(0)) / sizeof(int);
			memcpy(fds, CMSG_DATA(cm), got * sizeof(int));
		}
	return (got);
}

/* A unix socket detached while rights are in flight: unp_gc runs. */
static void
kick(void)
{
	int k[2];

	ATF_REQUIRE(socketpair(PF_UNIX, SOCK_STREAM, 0, k) == 0);
	close(k[0]);
	close(k[1]);
}

/* EOF on the read end of a pipe whose write end rides in a cycle. */
static void
wait_eof(int fd)
{
	char c;

	ATF_REQUIRE_EQ(0, read(fd, &c, 1));
}

/*
 * Two sockets of a pair, each sent over itself into the other's buffer (a
 * pipe's write end with the second), both closed: unp_gc frees them.
 */
static void
pair_cycle(int type)
{
	int s[2], pp[2], fds[2];

	ATF_REQUIRE(socketpair(PF_UNIX, type, 0, s) == 0);
	ATF_REQUIRE(pipe(pp) == 0);
	send_rights(s[0], &s[0], 1);
	fds[0] = s[1];
	fds[1] = pp[1];
	send_rights(s[1], fds, 2);
	close(pp[1]);
	close(s[0]);
	close(s[1]);
	kick();
	wait_eof(pp[0]);
	close(pp[0]);
}

ATF_TC_WITHOUT_HEAD(unix_stream_cycle_collected);
ATF_TC_BODY(unix_stream_cycle_collected, tc)
{
	pair_cycle(SOCK_STREAM);
}

ATF_TC_WITHOUT_HEAD(unix_seqpacket_cycle_collected);
ATF_TC_BODY(unix_seqpacket_cycle_collected, tc)
{
	pair_cycle(SOCK_SEQPACKET);
}

ATF_TC_WITHOUT_HEAD(unix_dgram_cycle_collected);
ATF_TC_BODY(unix_dgram_cycle_collected, tc)
{
	pair_cycle(SOCK_DGRAM);
}

/*
 * A socket held only by the buffer of a socket a descriptor holds survives
 * a collection and works when received.
 */
ATF_TC_WITHOUT_HEAD(unix_reachable_kept);
ATF_TC_BODY(unix_reachable_kept, tc)
{
	int p[2], x[2], got, n;
	char c;

	ATF_REQUIRE(socketpair(PF_UNIX, SOCK_STREAM, 0, p) == 0);
	ATF_REQUIRE(socketpair(PF_UNIX, SOCK_STREAM, 0, x) == 0);
	send_rights(p[0], &x[0], 1);
	close(x[0]);
	kick();
	n = recv_rights(p[1], &got, 1, 0, NULL);
	ATF_REQUIRE_EQ(1, n);
	/* A collection that had taken x[0] would have shut its receive side. */
	ATF_REQUIRE_EQ(1, write(x[1], "k", 1));
	ATF_REQUIRE_EQ(1, read(got, &c, 1));
	ATF_CHECK_EQ('k', c);
	close(got);
	close(x[1]);
	close(p[0]);
	close(p[1]);
}

/*
 * SOCK_DGRAM with MSG_PEEK: a message peeked (its rights not
 * externalized, the message moved to uxdg_peeked) is still scanned: a
 * cycle through it is collected, and a reachable one is kept.
 */
ATF_TC_WITHOUT_HEAD(unix_dgram_peeked_cycle_collected);
ATF_TC_BODY(unix_dgram_peeked_cycle_collected, tc)
{
	int s[2], pp[2], fds[2], mf;

	ATF_REQUIRE(socketpair(PF_UNIX, SOCK_DGRAM, 0, s) == 0);
	ATF_REQUIRE(pipe(pp) == 0);
	fds[0] = s[0];
	fds[1] = pp[1];
	send_rights(s[0], fds, 2);
	/* Peeked: the message waits on s[1]'s uxdg_peeked. */
	ATF_CHECK_EQ(0, recv_rights(s[1], NULL, 0, MSG_PEEK, &mf));
	send_rights(s[1], &s[1], 1);
	close(pp[1]);
	close(s[0]);
	close(s[1]);
	kick();
	wait_eof(pp[0]);
	close(pp[0]);
}

/*
 * SCM_RIGHTS truncation: a receive with no room for the rights frees them
 * (MSG_CTRUNC); a pipe's write end among them is closed, and nothing stays
 * in flight for it (net.local.inflight back where it was).
 */
static int
inflight(void)
{
	int v;
	size_t len = sizeof(v);

	ATF_REQUIRE(sysctlbyname("net.local.inflight", &v, &len, NULL,
	    0) == 0);
	return (v);
}

ATF_TC_WITHOUT_HEAD(unix_rights_truncated_freed);
ATF_TC_BODY(unix_rights_truncated_freed, tc)
{
	int s[2], pp[2], before, mf;

	ATF_REQUIRE(socketpair(PF_UNIX, SOCK_STREAM, 0, s) == 0);
	ATF_REQUIRE(pipe(pp) == 0);
	before = inflight();
	send_rights(s[0], &pp[1], 1);
	close(pp[1]);
	ATF_CHECK_EQ(before + 1, inflight());
	ATF_CHECK_EQ(0, recv_rights(s[1], NULL, 0, 0, &mf));
	ATF_CHECK((mf & MSG_CTRUNC) != 0);
	wait_eof(pp[0]);
	ATF_CHECK_EQ(before, inflight());
	close(pp[0]);
	close(s[0]);
	close(s[1]);
}

/*
 * A listening socket carried only in the buffer of its own unaccepted
 * connection: connect, send the listener (and the client, which keeps the
 * connection alive) over the client into the pending server socket, close
 * all: unp_gc scans the accept queue (unp_gc_scan) and frees them.
 */
ATF_TC_WITHOUT_HEAD(unix_listener_cycle_collected);
ATF_TC_BODY(unix_listener_cycle_collected, tc)
{
	struct sockaddr_un sun;
	int l, c, pp[2], fds[3];

	memset(&sun, 0, sizeof(sun));
	sun.sun_family = AF_UNIX;
	strlcpy(sun.sun_path, "gc.sock", sizeof(sun.sun_path));
	l = socket(PF_UNIX, SOCK_STREAM, 0);
	ATF_REQUIRE(l >= 0);
	ATF_REQUIRE(bind(l, (struct sockaddr *)&sun, SUN_LEN(&sun)) == 0);
	ATF_REQUIRE(listen(l, 1) == 0);
	c = socket(PF_UNIX, SOCK_STREAM, 0);
	ATF_REQUIRE(c >= 0);
	ATF_REQUIRE(connect(c, (struct sockaddr *)&sun, SUN_LEN(&sun)) == 0);
	ATF_REQUIRE(pipe(pp) == 0);
	fds[0] = l;
	fds[1] = c;
	fds[2] = pp[1];
	send_rights(c, fds, 3);
	close(pp[1]);
	close(l);
	close(c);
	kick();
	wait_eof(pp[0]);
	close(pp[0]);
	(void)unlink(sun.sun_path);
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, unix_stream_cycle_collected);
	ATF_TP_ADD_TC(tp, unix_seqpacket_cycle_collected);
	ATF_TP_ADD_TC(tp, unix_dgram_cycle_collected);
	ATF_TP_ADD_TC(tp, unix_reachable_kept);
	ATF_TP_ADD_TC(tp, unix_dgram_peeked_cycle_collected);
	ATF_TP_ADD_TC(tp, unix_rights_truncated_freed);
	ATF_TP_ADD_TC(tp, unix_listener_cycle_collected);
	return (atf_no_error());
}
