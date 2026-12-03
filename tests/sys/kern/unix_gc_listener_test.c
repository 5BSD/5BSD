/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

/*
 * unix(4) garbage collection of a listening socket carried only in the
 * buffer of its own unaccepted connection
 * (2026-12-03-unix-gc-listener-cycle-panic-and-leak.md; FreeBSD has the
 * same code).  Before the fix, unp_gc() scanned the accept queue with
 * only the listener locked, which an INVARIANTS kernel reports as a panic
 * ("mutex socket not owned"); and dispose skipped a dead listening
 * socket, so the cycle was never freed.  Its own program, so that a panic
 * on an unfixed kernel does not hide unix_gc_test's other cases.
 *
 * A collection is seen as EOF on a pipe whose write end rides in the
 * cycle.  Every wait is on an event; no timeout but the test's own.
 */

#include <sys/param.h>
#include <sys/socket.h>
#include <sys/un.h>

#include <atf-c.h>
#include <errno.h>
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
 * A listening socket carried only in the buffer of its own unaccepted
 * connection: connect, send the listener (and the client, which keeps the
 * connection alive) over the client into the pending server socket, close
 * all: unp_gc scans the accept queue (unp_gc_scan) and frees them, the
 * unaccepted connection's buffer with the dead listener.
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
	ATF_TP_ADD_TC(tp, unix_listener_cycle_collected);
	return (atf_no_error());
}
