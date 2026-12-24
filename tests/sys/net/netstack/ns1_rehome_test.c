/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * NS1 pins of what a socket made into a network-only prison carries
 * (network-stacks-and-broker.md sections 2.1, 2.2 and 13):
 *
 *   NS1-9   jail_socket(2) through a vnet descriptor acts in the stack with
 *           the caller's own identity: the descriptor lends the stack, not
 *           the creator's privilege
 *   NS1-11  the prison's allow.* is the default set the parent allows at
 *           creation: raising a bit in the parent never reaches the stack,
 *           clearing one does, as for any child jail.  allow.raw_sockets is
 *           not in the default set, but it does not bind in a prison that
 *           owns its vnet (design 9.3, H5; FreeBSD's VIMAGE branch of
 *           prison_priv_check), so root's raw socket is still made.
 *   NS1-14  the stack has host information of its own, empty: the parent's
 *           hostname is not visible through it, and stays so when the
 *           parent's changes
 *
 * A program of its own: the netlink headers define the RTM_ names
 * <net/route.h> has, which ns1_vnet_desc_test needs.
 */

#include <sys/param.h>
#include <sys/jail.h>
#include <sys/socket.h>
#include <sys/uio.h>

#include <net/if.h>
#include <net/vnet_desc.h>
#include <netinet/in.h>
#include <netlink/netlink.h>
#include <netlink/netlink_route.h>
#include <netlink/netlink_snl.h>
#include <netlink/netlink_snl_route.h>

#define	IFD_NETLINK
#include "../ifdesc/ifdesc_test.h"

/* ------------------------------------------------------------ NS1-9 --- */

struct rh_arg {
	struct ifd_res	*r;
	int		 vfd;		/* VNR_SOCKET on the stack */
	int		 nobody;
	uint32_t	 mtu;
};

/* RTM_NEWLINK (modify) of lo0 on ss: MTU mtu.  Returns the ACK's errno. */
static int
rh_lo0_mtu(struct snl_state *ss, uint32_t mtu)
{
	struct snl_writer nw;
	struct nlmsghdr *hdr;
	struct ifinfomsg *ifi;
	struct snl_errmsg_data e;

	memset(&e, 0, sizeof(e));
	snl_init_writer(ss, &nw);
	hdr = snl_create_msg_request(&nw, NL_RTM_NEWLINK);
	ifi = snl_reserve_msg_object(&nw, struct ifinfomsg);
	if (ifi == NULL)
		return (ENOMEM);
	ifi->ifi_index = 0;
	snl_add_msg_attr_string(&nw, IFLA_IFNAME, "lo0");
	snl_add_msg_attr_u32(&nw, IFLA_MTU, mtu);
	if ((hdr = snl_finalize_msg(&nw)) == NULL)
		return (ENOMEM);
	if (!snl_send_message(ss, hdr))
		return (errno != 0 ? errno : EIO);
	if (!snl_read_reply_code(ss, hdr->nlmsg_seq, &e))
		return (e.error != 0 ? e.error : EIO);
	return (e.error);
}

/* The stack's lo0 MTU, read on a datagram socket made into it. */
static int
rh_stack_mtu(int vfd, int *mtup)
{
	int error, s;

	s = jail_socket(vfd, AF_INET, SOCK_DGRAM, 0);
	if (s == -1)
		return (errno);
	error = ifd_getmtu(s, "lo0", mtup);
	(void)close(s);
	return (error);
}

/*
 * err[0]: the netlink socket into the stack; err[1]: the ACK of the change;
 * err[2]/val[0]: the stack's lo0 MTU after it.
 */
static int
rh_change(void *arg)
{
	struct rh_arg *a = arg;
	struct ifd_res *r = a->r;
	struct snl_state ss;
	int fd;

	if (a->nobody && ifd_drop_root() != 0)
		return (121);
	/* The library's state around a socket it did not make. */
	if (!snl_init(&ss, NETLINK_ROUTE))
		return (122);
	fd = jail_socket(a->vfd, AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
	r->err[0] = fd == -1 ? errno : 0;
	if (fd == -1)
		return (0);
	if (dup2(fd, ss.fd) != ss.fd)
		return (123);
	(void)close(fd);
	r->err[1] = rh_lo0_mtu(&ss, a->mtu);
	snl_free(&ss);
	r->err[2] = rh_stack_mtu(a->vfd, &r->val[0]);
	return (0);
}

IFD_TC(ns1_9_socket_keeps_caller_identity,
    "NS1-9: a socket made through a vnet descriptor acts in the stack with "
    "the caller's own privilege");
ATF_TC_BODY(ns1_9_socket_keeps_caller_identity, tc)
{
	struct rh_arg a;
	struct ifd_res *r;
	int host, host_after, s, stack;

	s = socket(AF_INET, SOCK_DGRAM, 0);
	ATF_REQUIRE(s >= 0);
	ATF_REQUIRE_EQ(0, ifd_getmtu(s, "lo0", &host));
	a.vfd = (int)vnet_create(-1, VNR_INFO | VNR_SOCKET, 0);
	ATF_REQUIRE_MSG(a.vfd >= 0, "vnet_create: %s", strerror(errno));
	ATF_REQUIRE_EQ(0, rh_stack_mtu(a.vfd, &stack));
	a.r = r = ifd_res_new();
	a.mtu = (uint32_t)stack - 1000;

	/* nobody: the stack is reached, its privilege is not lent. */
	a.nobody = 1;
	ifd_run(0, rh_change, &a);
	ATF_CHECK_EQ_MSG(0, r->err[0], "nobody jail_socket: %s",
	    strerror(r->err[0]));
	ATF_CHECK_EQ_MSG(EPERM, r->err[1], "nobody RTM_NEWLINK ACK: %d",
	    r->err[1]);
	ATF_CHECK_EQ(0, r->err[2]);
	ATF_CHECK_EQ_MSG(stack, r->val[0], "nobody's refused change set %d",
	    r->val[0]);

	/* root: its own privilege, in the stack and only there. */
	a.nobody = 0;
	ifd_run(0, rh_change, &a);
	ATF_CHECK_EQ_MSG(0, r->err[0], "root jail_socket: %s",
	    strerror(r->err[0]));
	ATF_CHECK_EQ_MSG(0, r->err[1], "root RTM_NEWLINK ACK: %d", r->err[1]);
	ATF_CHECK_EQ(0, r->err[2]);
	ATF_CHECK_EQ_MSG((int)a.mtu, r->val[0], "root's change left %d",
	    r->val[0]);
	ATF_REQUIRE_EQ(0, ifd_getmtu(s, "lo0", &host_after));
	ATF_CHECK_EQ_MSG(host, host_after, "the host's lo0 changed: %d to %d",
	    host, host_after);
	(void)close(a.vfd);
	(void)close(s);
}

/* --------------------------------------------------- NS1-11, NS1-14 --- */

#define	RH_ITEM(k, p, l) do {						\
	iov[n++] = (struct iovec){ __DECONST(char *, (k)), strlen(k) + 1 }; \
	iov[n++] = (struct iovec){ __DECONST(char *, (p)), (l) };	\
} while (0)

/*
 * A vnet jail that may have one child, with allow.raw_sockets and the
 * hostname host.  It lives as long as the returned descriptor: jail_set(2)
 * refuses a JAIL_CREATE without persist or JAIL_ATTACH, so the jail is
 * persistent, and closing the owning descriptor removes it (the cleanup
 * removes it by name when the body stops before the close).
 */
static int
rh_parent(const char *what, const char *host, int *jidp)
{
	struct iovec iov[18];
	char errmsg[256], name[64];
	int childmax, desc, n, vnet;

	(void)snprintf(name, sizeof(name), "ns1_%s_%d", what, (int)getpid());
	childmax = 1;
	desc = -1;
	vnet = JAIL_SYS_NEW;
	n = 0;
	errmsg[0] = '\0';
	RH_ITEM("name", name, strlen(name) + 1);
	RH_ITEM("path", "/", sizeof("/"));
	RH_ITEM("persist", NULL, 0);
	RH_ITEM("vnet", &vnet, sizeof(vnet));
	RH_ITEM("children.max", &childmax, sizeof(childmax));
	RH_ITEM("allow.raw_sockets", NULL, 0);
	RH_ITEM("host.hostname", host, strlen(host) + 1);
	RH_ITEM("desc", &desc, sizeof(desc));
	RH_ITEM("errmsg", errmsg, sizeof(errmsg));
	ifd_made(name);
	*jidp = jail_set(iov, n, JAIL_CREATE | JAIL_OWN_DESC);
	ATF_REQUIRE_MSG(*jidp > 0 && desc >= 0, "jail_set %s: %s (%s)", name,
	    strerror(errno), errmsg);
	return (desc);
}

/* Set one parameter of jid; val NULL sets a boolean one. */
static void
rh_set(int jid, const char *param, const char *val)
{
	struct iovec iov[4];
	int n;

	n = 0;
	RH_ITEM("jid", &jid, sizeof(jid));
	RH_ITEM(param, val, val == NULL ? 0 : strlen(val) + 1);
	ATF_REQUIRE_EQ_MSG(jid, jail_set(iov, n, JAIL_UPDATE), "%s: %s", param,
	    strerror(errno));
}

static int
rh_getint(int jid, const char *param)
{
	struct iovec iov[4];
	int n, value;

	n = 0;
	value = -1;
	RH_ITEM("jid", &jid, sizeof(jid));
	RH_ITEM(param, &value, sizeof(value));
	ATF_REQUIRE_EQ_MSG(jid, jail_get(iov, n, 0), "%s: %s", param,
	    strerror(errno));
	return (value);
}

static void
rh_gethost(int jid, char *host, size_t len)
{
	struct iovec iov[4];
	int n;

	n = 0;
	memset(host, 'x', len);
	RH_ITEM("jid", &jid, sizeof(jid));
	RH_ITEM("host.hostname", host, len);
	ATF_REQUIRE_EQ_MSG(jid, jail_get(iov, n, 0), "host.hostname: %s",
	    strerror(errno));
}

/* A stack under the jail of desc; returns its descriptor and jid. */
static int
rh_stack(int desc, int *jidp)
{
	struct vnet_info info;
	int vfd;

	vfd = (int)vnet_create(desc, VNR_INFO | VNR_SOCKET, 0);
	ATF_REQUIRE_MSG(vfd >= 0, "vnet_create: %s", strerror(errno));
	ATF_REQUIRE_EQ(0, ioctl(vfd, VNIOC_INFO, &info));
	*jidp = info.vni_jid;
	return (vfd);
}

IFD_TC(ns1_11_allow_follows_only_reductions,
    "NS1-11: a stack's allow.* is the default set its parent allows, never "
    "raised by the parent, cleared with it");
ATF_TC_BODY(ns1_11_allow_follows_only_reductions, tc)
{
	int desc, jid, pjid, s, vfd;

	desc = rh_parent("allow", "allow.example", &pjid);
	vfd = rh_stack(desc, &jid);

	/* The parent has raw sockets; the default set does not. */
	ATF_CHECK_EQ(1, rh_getint(pjid, "allow.raw_sockets"));
	ATF_CHECK_EQ(0, rh_getint(jid, "allow.raw_sockets"));
	/*
	 * The bit is not what decides a raw socket in a stack: the re-homed
	 * credential's prison owns its vnet, and prison_priv_check_impl()
	 * grants PRIV_NETINET_RAW to such a prison before any allow bit is
	 * read.  Root's raw socket is made, as in any vnet jail.
	 */
	s = jail_socket(vfd, AF_INET, SOCK_RAW, IPPROTO_ICMP);
	ATF_CHECK_MSG(s >= 0, "raw socket: %s", strerror(errno));
	if (s >= 0)
		(void)close(s);
	s = jail_socket(vfd, AF_INET, SOCK_DGRAM, 0);
	ATF_CHECK_MSG(s >= 0, "datagram socket: %s", strerror(errno));
	(void)close(s);

	/* Setting the parent's bit again does not reach the stack. */
	rh_set(pjid, "allow.raw_sockets", NULL);
	ATF_CHECK_EQ(0, rh_getint(jid, "allow.raw_sockets"));

	/* Clearing a bit does, and it does not come back. */
	ATF_CHECK_EQ(1, rh_getint(jid, "allow.reserved_ports"));
	rh_set(pjid, "allow.noreserved_ports", NULL);
	ATF_CHECK_EQ(0, rh_getint(jid, "allow.reserved_ports"));
	rh_set(pjid, "allow.reserved_ports", NULL);
	ATF_CHECK_EQ(1, rh_getint(pjid, "allow.reserved_ports"));
	ATF_CHECK_EQ(0, rh_getint(jid, "allow.reserved_ports"));
	(void)close(vfd);
	(void)close(desc);
}

IFD_TC(ns1_14_host_information_is_its_own,
    "NS1-14: a stack's hostname is its own and empty, whatever the parent's "
    "is or becomes");
ATF_TC_BODY(ns1_14_host_information_is_its_own, tc)
{
	char host[MAXHOSTNAMELEN];
	int desc, jid, pjid, vfd;

	desc = rh_parent("host", "before.example", &pjid);
	vfd = rh_stack(desc, &jid);
	ATF_CHECK_EQ(JAIL_SYS_NEW, rh_getint(jid, "host"));
	rh_gethost(jid, host, sizeof(host));
	ATF_CHECK_STREQ("", host);
	rh_set(pjid, "host.hostname", "after.example");
	rh_gethost(pjid, host, sizeof(host));
	ATF_CHECK_STREQ("after.example", host);
	rh_gethost(jid, host, sizeof(host));
	ATF_CHECK_STREQ("", host);
	(void)close(vfd);
	(void)close(desc);
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, ns1_9_socket_keeps_caller_identity);
	ATF_TP_ADD_TC(tp, ns1_11_allow_follows_only_reductions);
	ATF_TP_ADD_TC(tp, ns1_14_host_information_is_its_own);
	return (atf_no_error());
}
