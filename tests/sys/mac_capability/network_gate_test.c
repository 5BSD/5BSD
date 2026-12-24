/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * Network gate functional checks.  Run only in a disposable test guest.
 * All network objects are owned by descriptors; no host interface is used.
 */
#include <sys/param.h>
#include <sys/capsicum.h>
#include <sys/ioctl.h>
#include <sys/jail.h>
#include <sys/socket.h>

#include <net/if.h>
#include <net/if_desc.h>
#include <net/vnet_desc.h>
#include <netinet/in.h>

#include <errno.h>
#include <pwd.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>

#include <atf-c.h>

#include "mac_capability_test_helpers.h"
#include "mac_capability_system_proto.h"
#include "mac_capability_capprotect_proto.h"

static int
claim(uint32_t gates)
{
	struct mac_capability_call_args call = { 0 };
	struct sys_request request = { .op = SYS_OP_CLAIM, .gates = gates };
	int fd;

	fd = mac_capability_connect("system");
	ATF_REQUIRE_MSG(fd >= 0, "connect system: %s", strerror(errno));
	call.req = &request;
	call.req_len = sizeof(request);
	ATF_REQUIRE_MSG(ioctl(fd, MAC_CAPABILITY_CALL, &call) == 0,
	    "claim 0x%x: %s", gates, strerror(errno));
	return (fd);
}

/* Resolve the account before cap_enter; retain no real/saved root identity. */
static void
become_unprivileged(void)
{
	struct passwd *pw;
	uid_t uid;
	gid_t gid;

	pw = getpwnam("nobody");
	ATF_REQUIRE(pw != NULL);
	uid = pw->pw_uid;
	gid = pw->pw_gid;
	ATF_REQUIRE(uid != 0 && gid != 0);
	ATF_REQUIRE_EQ(0, setgroups(0, NULL));
	ATF_REQUIRE_EQ(0, setresgid(gid, gid, gid));
	ATF_REQUIRE_EQ(0, setresuid(uid, uid, uid));
	ATF_REQUIRE_EQ(uid, geteuid());
	ATF_REQUIRE_EQ(0, cap_enter());
}

ATF_TC(unclaimed);
ATF_TC_HEAD(unclaimed, tc)
{
	atf_tc_set_md_var(tc, "descr", "an unprivileged image without a network claim cannot create a stack");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(unclaimed, tc)
{

	become_unprivileged();
	ATF_REQUIRE_ERRNO(EPERM, vnet_create(-1, VNR_INFO, 0) == -1);
}

ATF_TC(rights_and_revocation);
ATF_TC_HEAD(rights_and_revocation, tc)
{
	atf_tc_set_md_var(tc, "descr", "network claim mints the broker right sets and closing it revokes the grant");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(rights_and_revocation, tc)
{
	/* Together these right sets require all thirteen gate privileges. */
	static const uint64_t rights[] = {
		IFNR_INFO | IFNR_FLAGS | IFNR_MTU | IFNR_NAME | IFNR_DESTROY,
		IFNR_INFO | IFNR_ADDR | IFNR_JOIN | IFNR_DERIVE,
		IFNR_INFO | IFNR_MEMBERS | IFNR_VMOVE | IFNR_SPAWN,
	};
	struct ifnet_info info;
	struct vnet_info vi;
	size_t i;
	int gate, other, stack, interface, derived;

	gate = claim(SYS_GATE_NETWORK);
	/* Another live gate must not preserve the revoked NETWORK bit. */
	other = claim(SYS_GATE_JAIL);
	become_unprivileged();
	stack = vnet_create(-1, VNR_INFO | VNR_SOCKET | VNR_IFCREATE |
	    VNR_IFOPEN | VNR_IFMINT | VNR_IFMOVE | VNR_PF | VNR_DERIVE, 0);
	ATF_REQUIRE_MSG(stack >= 0, "vnet_create: %s", strerror(errno));
	ATF_REQUIRE_EQ(0, ioctl(stack, VNIOC_INFO, &vi));
	ATF_REQUIRE((vi.vni_flags & (VNI_F_NETONLY | VNI_F_OWNING)) ==
	    (VNI_F_NETONLY | VNI_F_OWNING));
	interface = ifnet_create_at(stack, "lo", NULL, 0,
	    IFNR_INFO | IFNR_DESTROY, IFNET_F_OWNING);
	ATF_REQUIRE_MSG(interface >= 0, "ifnet_create_at: %s", strerror(errno));
	ATF_REQUIRE_EQ(0, ioctl(interface, IFNIOC_INFO, &info));
	for (i = 0; i < nitems(rights); i++) {
		derived = ifnet_open_at(stack, NULL, info.ifni_index, rights[i], 0);
		ATF_REQUIRE_MSG(derived >= 0, "mint rights %#jx: %s",
		    (uintmax_t)rights[i], strerror(errno));
		ATF_REQUIRE_EQ(0, close(derived));
	}
	ATF_REQUIRE_EQ(0, close(interface));
	ATF_REQUIRE_EQ(0, close(stack));
	ATF_REQUIRE_EQ(0, close(gate));
	ATF_REQUIRE_ERRNO(EPERM, vnet_create(-1, VNR_INFO, 0) == -1);
	ATF_REQUIRE_EQ(0, close(other));
}

ATF_TC(privilege_scope);
ATF_TC_HEAD(privilege_scope, tc)
{
	atf_tc_set_md_var(tc, "descr", "network claim permits datagram sockets but no raw sockets or unrelated interface rights");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(privilege_scope, tc)
{
	static const uint64_t denied[] = {
		IFNR_HW, IFNR_CONFIG, IFNR_GROUP, IFNR_ND6, IFNR_LABEL,
	};
	struct ifnet_info info;
	size_t i;
	int gate, stack, interface, sock;

	gate = claim(SYS_GATE_NETWORK);
	become_unprivileged();
	stack = vnet_create(-1, VNR_INFO | VNR_SOCKET | VNR_IFCREATE |
	    VNR_IFOPEN | VNR_IFMINT, 0);
	ATF_REQUIRE_MSG(stack >= 0, "vnet_create: %s", strerror(errno));
	sock = jail_socket(stack, AF_INET, SOCK_DGRAM, IPPROTO_UDP);
	ATF_REQUIRE_MSG(sock >= 0, "datagram socket: %s", strerror(errno));
	ATF_REQUIRE_EQ(0, close(sock));
	ATF_REQUIRE_ERRNO(EPERM,
	    jail_socket(stack, AF_INET, SOCK_RAW, IPPROTO_ICMP) == -1);
	interface = ifnet_create_at(stack, "lo", NULL, 0,
	    IFNR_INFO | IFNR_DESTROY, IFNET_F_OWNING);
	ATF_REQUIRE_MSG(interface >= 0, "ifnet_create_at: %s", strerror(errno));
	ATF_REQUIRE_EQ(0, ioctl(interface, IFNIOC_INFO, &info));
	/* DRIVER is outside this API's valid mask, before privilege checks. */
	ATF_REQUIRE_ERRNO(EINVAL, ifnet_open_at(stack, NULL,
	    info.ifni_index, IFNR_INFO | IFNR_DRIVER, 0) == -1);
	for (i = 0; i < nitems(denied); i++) {
		ATF_REQUIRE_ERRNO(EPERM, ifnet_open_at(stack, NULL,
		    info.ifni_index, IFNR_INFO | denied[i], 0) == -1);
	}
	ATF_REQUIRE_EQ(0, close(interface));
	ATF_REQUIRE_EQ(0, close(stack));
	ATF_REQUIRE_EQ(0, close(gate));
}

ATF_TC(noprivs);
ATF_TC_HEAD(noprivs, tc)
{
	atf_tc_set_md_var(tc, "descr", "NOPRIVS continues to deny fresh stack creation with a network claim");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(noprivs, tc)
{
	struct mac_capability_call_args call = { 0 };
	struct cp_request request = {
		.op = CP_OP_SHIELD, .flags = CP_SF_NOPRIVS,
	};
	int gate, protection;

	gate = claim(SYS_GATE_NETWORK);
	protection = mac_capability_connect("capprotect");
	ATF_REQUIRE_MSG(protection >= 0, "connect capprotect: %s", strerror(errno));
	become_unprivileged();
	call.req = &request;
	call.req_len = sizeof(request);
	ATF_REQUIRE_EQ(0, ioctl(protection, MAC_CAPABILITY_CALL, &call));
	ATF_REQUIRE_ERRNO(EPERM, vnet_create(-1, VNR_INFO, 0) == -1);
	ATF_REQUIRE_EQ(0, close(protection));
	ATF_REQUIRE_EQ(0, close(gate));
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, unclaimed);
	ATF_TP_ADD_TC(tp, rights_and_revocation);
	ATF_TP_ADD_TC(tp, privilege_scope);
	ATF_TP_ADD_TC(tp, noprivs);
	return (atf_no_error());
}
