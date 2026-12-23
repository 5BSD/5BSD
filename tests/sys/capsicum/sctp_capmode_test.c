/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

/*
 * In capability mode bind(2) and connect(2) are refused, and sendto(2)
 * refuses a destination with ECAPMODE.  SCTP names endpoints on routes of
 * its own, and they are refused the same way: the destination of
 * sctp_generic_sendmsg(2) and sctp_generic_sendmsg_iov(2), sctp_connectx(3)
 * (SCTP_CONNECT_X) and the addresses that sctp_bindx(3) adds
 * (SCTP_BINDX_ADD_ADDR).
 *
 * This does not make capability mode deny new SCTP endpoints on this
 * system: bindat(2) and connectat(2) fall back to the protocol's bind and
 * connect (capsicum(4) BUGS; issue
 * 2026-12-23-capmode-bindat-connectat-fallback-removes-egress-confinement),
 * which these cases do not cover.
 *
 * Each case makes the call outside capability mode first, on a socket of its
 * own, to show that it works there; then a child enters capability mode and
 * makes it again.  The child reports the call's errno as its exit status.
 */

#include <sys/param.h>
#include <sys/capsicum.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>

#include <netinet/in.h>
#include <netinet/sctp.h>
#include <arpa/inet.h>

#include <atf-c.h>
#include <errno.h>
#include <string.h>
#include <unistd.h>

static int
sctp_socket(void)
{
	int s;

	s = socket(AF_INET, SOCK_SEQPACKET, IPPROTO_SCTP);
	if (s < 0 && errno == EPROTONOSUPPORT)
		atf_tc_skip("DEFERRED_GUEST_SETUP: sctp.ko is not loaded; "
		    "set sctp_load=\"YES\" in loader.conf");
	ATF_REQUIRE_MSG(s >= 0, "SCTP socket: %s", strerror(errno));
	return (s);
}

/* A listening SCTP socket on 127.0.0.1; its address goes to *sin. */
static int
sctp_listener(struct sockaddr_in *sin)
{
	socklen_t len;
	int s;

	s = sctp_socket();
	memset(sin, 0, sizeof(*sin));
	sin->sin_len = sizeof(*sin);
	sin->sin_family = AF_INET;
	sin->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	ATF_REQUIRE(bind(s, (struct sockaddr *)sin, sizeof(*sin)) == 0);
	ATF_REQUIRE(listen(s, 1) == 0);
	len = sizeof(*sin);
	ATF_REQUIRE(getsockname(s, (struct sockaddr *)sin, &len) == 0);
	return (s);
}

enum route {
	ROUTE_SENDMSG,
	ROUTE_SENDMSG_IOV,
	ROUTE_CONNECTX,
	ROUTE_BINDX,
};

/* Make the call of the route on s with sin; return its errno, or 0. */
static int
route_call(enum route route, int s, struct sockaddr_in *sin)
{
	struct sockaddr_in local;
	struct iovec iov;
	sctp_assoc_t id;
	char byte = 'x';
	long rc;

	switch (route) {
	case ROUTE_SENDMSG:
		rc = syscall(SYS_sctp_generic_sendmsg, s, &byte, 1, sin,
		    sizeof(*sin), NULL, 0);
		break;
	case ROUTE_SENDMSG_IOV:
		iov.iov_base = &byte;
		iov.iov_len = 1;
		rc = syscall(SYS_sctp_generic_sendmsg_iov, s, &iov, 1, sin,
		    sizeof(*sin), NULL, 0);
		break;
	case ROUTE_CONNECTX:
		rc = sctp_connectx(s, (struct sockaddr *)sin, 1, &id);
		break;
	case ROUTE_BINDX:
		local = *sin;
		local.sin_port = 0;
		rc = sctp_bindx(s, (struct sockaddr *)&local, 1,
		    SCTP_BINDX_ADD_ADDR);
		break;
	default:
		return (255);
	}
	return (rc < 0 ? errno : 0);
}

static void
check_route(enum route route, const char *name)
{
	struct sockaddr_in sin;
	pid_t pid;
	int error, l, s, status;

	l = sctp_listener(&sin);

	/* Outside capability mode the call works. */
	s = sctp_socket();
	error = route_call(route, s, &sin);
	ATF_REQUIRE_MSG(error == 0, "%s outside capability mode: %s", name,
	    strerror(error));
	ATF_REQUIRE(close(s) == 0);

	s = sctp_socket();
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		if (cap_enter() != 0)
			_exit(254);
		_exit(route_call(route, s, &sin));
	}
	ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
	ATF_REQUIRE_MSG(WIFEXITED(status), "%s: child did not exit", name);
	ATF_REQUIRE_MSG(WEXITSTATUS(status) != 254, "%s: cap_enter failed",
	    name);
	ATF_CHECK_MSG(WEXITSTATUS(status) == ECAPMODE,
	    "%s in capability mode: %d, expected ECAPMODE", name,
	    WEXITSTATUS(status));
	ATF_REQUIRE(close(s) == 0);
	ATF_REQUIRE(close(l) == 0);
}

ATF_TC_WITHOUT_HEAD(generic_sendmsg);
ATF_TC_BODY(generic_sendmsg, tc)
{
	check_route(ROUTE_SENDMSG, "sctp_generic_sendmsg");
}

ATF_TC_WITHOUT_HEAD(generic_sendmsg_iov);
ATF_TC_BODY(generic_sendmsg_iov, tc)
{
	check_route(ROUTE_SENDMSG_IOV, "sctp_generic_sendmsg_iov");
}

ATF_TC_WITHOUT_HEAD(connectx);
ATF_TC_BODY(connectx, tc)
{
	check_route(ROUTE_CONNECTX, "sctp_connectx");
}

ATF_TC_WITHOUT_HEAD(bindx);
ATF_TC_BODY(bindx, tc)
{
	check_route(ROUTE_BINDX, "sctp_bindx");
}

/*
 * A send without a destination names no endpoint: it uses an association the
 * socket already has, and works in capability mode.
 */
ATF_TC_WITHOUT_HEAD(generic_sendmsg_no_destination);
ATF_TC_BODY(generic_sendmsg_no_destination, tc)
{
	struct sockaddr_in sin;
	struct sctp_sndrcvinfo sinfo;
	pid_t pid;
	int error, l, s, status;
	char byte = 'x';

	l = sctp_listener(&sin);
	s = socket(AF_INET, SOCK_STREAM, IPPROTO_SCTP);
	ATF_REQUIRE_MSG(s >= 0, "SCTP stream socket: %s", strerror(errno));
	ATF_REQUIRE_MSG(connect(s, (struct sockaddr *)&sin, sizeof(sin)) == 0,
	    "connect: %s", strerror(errno));

	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		if (cap_enter() != 0)
			_exit(254);
		memset(&sinfo, 0, sizeof(sinfo));
		error = syscall(SYS_sctp_generic_sendmsg, s, &byte, 1, NULL, 0,
		    &sinfo, 0) < 0 ? errno : 0;
		_exit(error);
	}
	ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
	ATF_REQUIRE(WIFEXITED(status));
	ATF_CHECK_MSG(WEXITSTATUS(status) == 0,
	    "send without a destination in capability mode: %d",
	    WEXITSTATUS(status));
	ATF_REQUIRE(close(s) == 0);
	ATF_REQUIRE(close(l) == 0);
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, generic_sendmsg);
	ATF_TP_ADD_TC(tp, generic_sendmsg_iov);
	ATF_TP_ADD_TC(tp, connectx);
	ATF_TP_ADD_TC(tp, bindx);
	ATF_TP_ADD_TC(tp, generic_sendmsg_no_destination);
	return (atf_no_error());
}
