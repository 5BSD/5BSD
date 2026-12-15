/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * Capsicum ioctl allowlist enforcement on mac_capability descriptors, with
 * the node service as the ordinary CALL service (the identity service these
 * cases used is retired: kernel-identity-and-coalitions.md section 4).
 */

#include <sys/param.h>
#include <sys/types.h>
#include <sys/capsicum.h>
#include <sys/ioctl.h>

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <atf-c.h>

#include "mac_capability_ioctl.h"
#include "mac_capability_test_helpers.h"
#include "mac_capability_node_proto.h"

static int
node_cred_call(int fd, struct node_cred_reply *reply)
{
	struct mac_capability_call_args ca;
	struct node_request req;

	memset(&req, 0, sizeof(req));
	req.op = NODE_OP_CRED;
	memset(&ca, 0, sizeof(ca));
	ca.req = &req;
	ca.req_len = sizeof(req);
	ca.reply = reply;
	ca.reply_len = sizeof(*reply);
	return (ioctl(fd, MAC_CAPABILITY_CALL, &ca));
}

/* ----------------------------------------------------------------
 * Capsicum ioctl allowlist enforcement tests
 * ---------------------------------------------------------------- */

ATF_TC(capsicum_default_ioctls_unrestricted);
ATF_TC_HEAD(capsicum_default_ioctls_unrestricted, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Fresh mac_capability fds initially allow all ioctl commands");
	atf_tc_set_md_var(tc, "require.kmods",
	    "mac_capability mac_capability_node");
}
ATF_TC_BODY(capsicum_default_ioctls_unrestricted, tc)
{
	int fd;

	fd = mac_capability_connect("node");
	ATF_REQUIRE(fd >= 0);

	ATF_CHECK_EQ(cap_ioctls_get(fd, NULL, 0), CAP_IOCTLS_ALL);

	close(fd);
}

ATF_TC(capsicum_send_ioctl_limit);
ATF_TC_HEAD(capsicum_send_ioctl_limit, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "SENDMSG is denied when absent from the fd ioctl allowlist");
	atf_tc_set_md_var(tc, "require.kmods",
	    "mac_capability");
}
ATF_TC_BODY(capsicum_send_ioctl_limit, tc)
{
	struct mac_capability_sendmsg_args sa;
	cap_ioctl_t cmds[] = { MAC_CAPABILITY_RECVMSG };
	int fd;
	char buf[16];

	fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE(fd >= 0);

	ATF_REQUIRE(cap_ioctls_limit(fd, cmds, nitems(cmds)) == 0);

	memset(&sa, 0, sizeof(sa));
	sa.payload = buf;
	sa.payload_len = sizeof(buf);
	ATF_CHECK_ERRNO(ENOTCAPABLE,
	    ioctl(fd, MAC_CAPABILITY_SENDMSG, &sa) == -1);

	close(fd);
}

ATF_TC(capsicum_recv_ioctl_limit);
ATF_TC_HEAD(capsicum_recv_ioctl_limit, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "RECVMSG is denied when absent from the fd ioctl allowlist");
	atf_tc_set_md_var(tc, "require.kmods",
	    "mac_capability");
}
ATF_TC_BODY(capsicum_recv_ioctl_limit, tc)
{
	struct mac_capability_recvmsg_args ra;
	cap_ioctl_t cmds[] = { MAC_CAPABILITY_SENDMSG };
	int fd;
	char buf[128];

	fd = mac_capability_connect("test_keystore");
	ATF_REQUIRE(fd >= 0);

	ATF_REQUIRE(cap_ioctls_limit(fd, cmds, nitems(cmds)) == 0);

	memset(&ra, 0, sizeof(ra));
	ra.payload = buf;
	ra.payload_len = sizeof(buf);
	ATF_CHECK_ERRNO(ENOTCAPABLE,
	    ioctl(fd, MAC_CAPABILITY_RECVMSG, &ra) == -1);

	close(fd);
}

ATF_TC(capsicum_call_ioctl_limit);
ATF_TC_HEAD(capsicum_call_ioctl_limit, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "CALL is denied when absent from the fd ioctl allowlist");
	atf_tc_set_md_var(tc, "require.kmods",
	    "mac_capability mac_capability_node");
}
ATF_TC_BODY(capsicum_call_ioctl_limit, tc)
{
	struct node_cred_reply reply;
	cap_ioctl_t cmds[] = { MAC_CAPABILITY_GETINFO };
	int fd;

	fd = mac_capability_connect("node");
	ATF_REQUIRE(fd >= 0);

	ATF_REQUIRE(cap_ioctls_limit(fd, cmds, nitems(cmds)) == 0);
	ATF_CHECK_ERRNO(ENOTCAPABLE, node_cred_call(fd, &reply) == -1);

	close(fd);
}

ATF_TC(capsicum_call_ioctl_allowed);
ATF_TC_HEAD(capsicum_call_ioctl_allowed, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "CALL succeeds when present in the fd ioctl allowlist");
	atf_tc_set_md_var(tc, "require.kmods",
	    "mac_capability mac_capability_node");
}
ATF_TC_BODY(capsicum_call_ioctl_allowed, tc)
{
	struct node_cred_reply reply;
	cap_ioctl_t cmds[] = { MAC_CAPABILITY_CALL };
	int fd;

	fd = mac_capability_connect("node");
	ATF_REQUIRE(fd >= 0);

	ATF_REQUIRE(cap_ioctls_limit(fd, cmds, nitems(cmds)) == 0);

	ATF_REQUIRE(node_cred_call(fd, &reply) == 0);
	ATF_CHECK_EQ(reply.status, NODE_STATUS_OK);
	ATF_CHECK(reply.imageid != 0);

	close(fd);
}

ATF_TC(capsicum_getinfo_ioctl_allowed);
ATF_TC_HEAD(capsicum_getinfo_ioctl_allowed, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "GETINFO works when it is the only allowed ioctl command");
	atf_tc_set_md_var(tc, "require.kmods",
	    "mac_capability mac_capability_node");
}
ATF_TC_BODY(capsicum_getinfo_ioctl_allowed, tc)
{
	struct mac_capability_info_args info;
	cap_ioctl_t cmds[] = { MAC_CAPABILITY_GETINFO };
	int fd;

	fd = mac_capability_connect("node");
	ATF_REQUIRE(fd >= 0);

	ATF_REQUIRE(cap_ioctls_limit(fd, cmds, nitems(cmds)) == 0);

	memset(&info, 0, sizeof(info));
	ATF_REQUIRE(ioctl(fd, MAC_CAPABILITY_GETINFO, &info) == 0);
	ATF_CHECK_MSG(strcmp(info.name, "node") == 0,
	    "expected 'node', got '%s'", info.name);

	close(fd);
}

ATF_TC(capsicum_revoke_ioctls_allowed);
ATF_TC_HEAD(capsicum_revoke_ioctls_allowed, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "REVOKE_SEND/RECV/CALL work when explicitly allowlisted");
	atf_tc_set_md_var(tc, "require.kmods",
	    "mac_capability mac_capability_node");
}
ATF_TC_BODY(capsicum_revoke_ioctls_allowed, tc)
{
	cap_ioctl_t cmds[] = {
		MAC_CAPABILITY_REVOKE_SEND,
		MAC_CAPABILITY_REVOKE_RECV,
		MAC_CAPABILITY_REVOKE_CALL,
	};
	int fd;

	fd = mac_capability_connect("node");
	ATF_REQUIRE(fd >= 0);

	ATF_REQUIRE(cap_ioctls_limit(fd, cmds, nitems(cmds)) == 0);

	/* Capability narrowing should always work */
	ATF_CHECK(ioctl(fd, MAC_CAPABILITY_REVOKE_SEND, NULL) == 0);
	ATF_CHECK(ioctl(fd, MAC_CAPABILITY_REVOKE_RECV, NULL) == 0);
	ATF_CHECK(ioctl(fd, MAC_CAPABILITY_REVOKE_CALL, NULL) == 0);

	close(fd);
}

/* ----------------------------------------------------------------
 * Test registration
 * ---------------------------------------------------------------- */

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, capsicum_default_ioctls_unrestricted);
	ATF_TP_ADD_TC(tp, capsicum_send_ioctl_limit);
	ATF_TP_ADD_TC(tp, capsicum_recv_ioctl_limit);
	ATF_TP_ADD_TC(tp, capsicum_call_ioctl_limit);
	ATF_TP_ADD_TC(tp, capsicum_call_ioctl_allowed);
	ATF_TP_ADD_TC(tp, capsicum_getinfo_ioctl_allowed);
	ATF_TP_ADD_TC(tp, capsicum_revoke_ioctls_allowed);

	return (atf_no_error());
}
