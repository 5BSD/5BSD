/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * Netlink requests of a process without privilege (capprotect
 * CP_SF_NOPRIVS, CRED_FLAG_NOPRIVS; global-privileges slice GP2, pins
 * GP2-2 to GP2-5, GP2-11 and GP2-13 to GP2-16).
 *
 * Netlink runs every request in the socket's taskqueue thread, where the
 * sender's process is not curproc, and decides privilege on the socket's
 * credential.  Before GP2 a NOPRIVS root process could therefore change
 * interfaces through netlink.  Now a socket made after NOPRIVS carries the
 * flag in its credential, and nl_sosend() captures a sender's flag so that
 * a request sent on an older socket runs under a flagged copy.  A sender
 * without the flag keeps the socket creator's authority (owner decision Q8).
 * Group broadcasts that need privilege are judged on the listener's
 * credential only (TDP2_FOREIGNCHK), and aio(4) is refused on netlink.
 *
 * The interface pins change lo0 in a vnet jail each case creates (removed
 * by the cleanup), so the guest's own interfaces are never touched.  The
 * capprotect service is connected before a child attaches to the jail; the
 * shield call is made on that descriptor inside the jail.
 */

#include <sys/param.h>
#include <sys/capsicum.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/procdesc.h>
#include <sys/sysctl.h>

#include <net/if.h>
#include <netlink/netlink.h>
#include <netlink/netlink_generic.h>
#include <netlink/netlink_route.h>
#include <netlink/netlink_snl.h>
#include <netlink/netlink_snl_generic.h>
#include <netlink/netlink_snl_route.h>

#include <aio.h>
#include <fcntl.h>

#define	IFD_NETLINK
#include "tests/sys/net/ifdesc/ifdesc_test.h"
#include "sys/rpc/clnt_nl.h"

#include "mac_capability_ioctl.h"
#include "mac_capability_capprotect_proto.h"

/* ---------------------------------------------------------- helpers --- */

/* Child-safe: a capprotect instance descriptor, or -1. */
static int
cp_connect(void)
{
	struct mac_capability_connect_args ca;
	int ctl, saved;

	ctl = open("/dev/mac_capability", O_RDWR);
	if (ctl < 0)
		return (-1);
	memset(&ca, 0, sizeof(ca));
	strlcpy(ca.name, "capprotect", sizeof(ca.name));
	if (ioctl(ctl, MAC_CAPABILITY_CONNECT, &ca) != 0) {
		saved = errno;
		close(ctl);
		errno = saved;
		return (-1);
	}
	close(ctl);
	return (ca.fd);
}

/* Child-safe: CP_OP_SHIELD with CP_SF_NOPRIVS on cpfd.  0 or the errno. */
static int
cp_noprivs(int cpfd)
{
	struct mac_capability_call_args ca;
	struct cp_request req;

	memset(&req, 0, sizeof(req));
	req.op = CP_OP_SHIELD;
	req.flags = CP_SF_NOPRIVS;
	memset(&ca, 0, sizeof(ca));
	ca.req = &req;
	ca.req_len = sizeof(req);
	return (ioctl(cpfd, MAC_CAPABILITY_CALL, &ca) == 0 ? 0 : errno);
}

struct np_arg {
	struct ifd_res	*r;
	int		 cpfd;		/* capprotect, connected in the host */
	int		 us[2];		/* root sender -> receiver */
};

/*
 * Fork a child that connects capprotect, attaches to jid (0: stays) and
 * runs fn.  Returns the child's pid.
 */
static pid_t
np_spawn(int jid, int (*fn)(void *), struct np_arg *a)
{
	pid_t pid;

	(void)fflush(NULL);
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		a->cpfd = cp_connect();
		if (a->cpfd < 0)
			_exit(110);
		if (jid != 0 && jail_attach(jid) != 0)
			_exit(111);
		_exit(fn(a));
	}
	return (pid);
}

static void
np_run(int jid, int (*fn)(void *), struct np_arg *a)
{
	int status;

	status = ifd_wait(np_spawn(jid, fn, a));
	ATF_REQUIRE_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "child: status %#x", status);
}

/* The MTU the change pins ask for: other than lo0's default (16384). */
#define	NP_MTU		IFD_MTU

/* RTM_NEWLINK (modify) of index idx on ss: MTU NP_MTU.  0 or the errno. */
static int
np_newlink_mtu(struct snl_state *ss, int idx)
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
	ifi->ifi_index = idx;
	snl_add_msg_attr_u32(&nw, IFLA_MTU, NP_MTU);
	if ((hdr = snl_finalize_msg(&nw)) == NULL)
		return (ENOMEM);
	if (!snl_send_message(ss, hdr))
		return (errno != 0 ? errno : EIO);
	if (!snl_read_reply_code(ss, hdr->nlmsg_seq, &e))
		return (e.error != 0 ? e.error : EIO);
	return (e.error);
}

/*
 * RTM_GETLINK of index idx on ss: 0 when the reply is the link (a
 * RTM_NEWLINK message), the error of an NLMSG_ERROR reply, or EIO.
 */
static int
np_getlink(struct snl_state *ss, int idx)
{
	struct snl_writer nw;
	struct nlmsghdr *hdr, *rep;
	struct ifinfomsg *ifi;
	struct snl_errmsg_data e;

	snl_init_writer(ss, &nw);
	hdr = snl_create_msg_request(&nw, NL_RTM_GETLINK);
	ifi = snl_reserve_msg_object(&nw, struct ifinfomsg);
	if (ifi == NULL)
		return (ENOMEM);
	ifi->ifi_index = idx;
	if ((hdr = snl_finalize_msg(&nw)) == NULL)
		return (ENOMEM);
	if (!snl_send_message(ss, hdr))
		return (errno != 0 ? errno : EIO);
	rep = snl_read_reply(ss, hdr->nlmsg_seq);
	if (rep == NULL)
		return (EIO);
	if (rep->nlmsg_type == NLMSG_ERROR) {
		memset(&e, 0, sizeof(e));
		if (!snl_parse_errmsg(ss, rep, &e))
			return (EIO);
		return (e.error != 0 ? e.error : EIO);
	}
	return (rep->nlmsg_type == NL_RTM_NEWLINK ? 0 : EIO);
}

/* lo0's index and MTU into val[0] and val[1]; 0 or the errno. */
static int
np_lo0(int *idx, int *mtu)
{
	int error, s;

	s = socket(AF_INET, SOCK_DGRAM, 0);
	if (s < 0)
		return (errno);
	error = ifd_getindex(s, "lo0", idx);
	if (error == 0)
		error = ifd_getmtu(s, "lo0", mtu);
	close(s);
	return (error);
}

static int
np_jail(const char *name)
{
	char full[MAXHOSTNAMELEN];

	return (ifd_jail(NULL, name, 0, full, sizeof(full)));
}

/* ------------------------------------------------------------ GP2-2 --- */

/* In the jail: NOPRIVS first, then a new route socket. */
static int
gp2_2_child(void *arg)
{
	struct np_arg *a = arg;
	struct ifd_res *r = a->r;
	struct snl_state ss;

	if ((r->err[0] = np_lo0(&r->val[0], &r->val[1])) != 0)
		return (0);
	if ((r->err[1] = cp_noprivs(a->cpfd)) != 0)
		return (0);
	if (!snl_init(&ss, NETLINK_ROUTE))
		return (errno != 0 ? errno : 120);
	r->err[2] = np_newlink_mtu(&ss, r->val[0]);
	snl_free(&ss);
	r->err[3] = np_lo0(&r->val[2], &r->val[3]);
	return (0);
}

IFD_TC(noprivs_newlink_new_socket,
    "GP2-2: a route socket made after CP_SF_NOPRIVS: RTM_NEWLINK MTU on lo0 "
    "is EPERM and the MTU is unchanged");
ATF_TC_BODY(noprivs_newlink_new_socket, tc)
{
	struct np_arg a;

	a.r = ifd_res_new();
	np_run(np_jail("np2"), gp2_2_child, &a);
	ATF_REQUIRE_EQ_MSG(0, a.r->err[0], "lo0: %s", strerror(a.r->err[0]));
	ATF_REQUIRE_MSG(a.r->val[1] != NP_MTU, "lo0 MTU is already %d", NP_MTU);
	ATF_REQUIRE_EQ_MSG(0, a.r->err[1], "CP_SF_NOPRIVS: %s",
	    strerror(a.r->err[1]));
	ATF_CHECK_EQ_MSG(EPERM, a.r->err[2],
	    "RTM_NEWLINK on a socket made after NOPRIVS: %d", a.r->err[2]);
	ATF_CHECK_EQ(0, a.r->err[3]);
	ATF_CHECK_EQ_MSG(a.r->val[1], a.r->val[3], "lo0 MTU changed to %d",
	    a.r->val[3]);
}

/* ------------------------------------------------------------ GP2-3 --- */

/* In the jail: a route socket first, then NOPRIVS. */
static int
gp2_3_child(void *arg)
{
	struct np_arg *a = arg;
	struct ifd_res *r = a->r;
	struct snl_state ss;

	if ((r->err[0] = np_lo0(&r->val[0], &r->val[1])) != 0)
		return (0);
	if (!snl_init(&ss, NETLINK_ROUTE))
		return (errno != 0 ? errno : 120);
	if ((r->err[1] = cp_noprivs(a->cpfd)) != 0)
		return (0);
	r->err[2] = np_newlink_mtu(&ss, r->val[0]);
	snl_free(&ss);
	r->err[3] = np_lo0(&r->val[2], &r->val[3]);
	return (0);
}

IFD_TC(noprivs_newlink_old_socket,
    "GP2-3: a route socket made before CP_SF_NOPRIVS: RTM_NEWLINK MTU on "
    "lo0 sent after it is EPERM and the MTU is unchanged");
ATF_TC_BODY(noprivs_newlink_old_socket, tc)
{
	struct np_arg a;

	a.r = ifd_res_new();
	np_run(np_jail("np3"), gp2_3_child, &a);
	ATF_REQUIRE_EQ_MSG(0, a.r->err[0], "lo0: %s", strerror(a.r->err[0]));
	ATF_REQUIRE_MSG(a.r->val[1] != NP_MTU, "lo0 MTU is already %d", NP_MTU);
	ATF_REQUIRE_EQ_MSG(0, a.r->err[1], "CP_SF_NOPRIVS: %s",
	    strerror(a.r->err[1]));
	ATF_CHECK_EQ_MSG(EPERM, a.r->err[2],
	    "RTM_NEWLINK on a socket made before NOPRIVS: %d", a.r->err[2]);
	ATF_CHECK_EQ(0, a.r->err[3]);
	ATF_CHECK_EQ_MSG(a.r->val[1], a.r->val[3], "lo0 MTU changed to %d",
	    a.r->val[3]);
}

/* ------------------------------------------------------------ GP2-4 --- */

/* Root in the jail: a route socket, sent to the receiver. */
static int
gp2_4_sender(void *arg)
{
	struct np_arg *a = arg;
	struct snl_state ss;

	if (!snl_init(&ss, NETLINK_ROUTE))
		return (errno != 0 ? errno : 121);
	return (ifd_send_fd(a->us[0], ss.fd) == 0 ? 0 : 122);
}

/*
 * nobody in the jail, in capability mode, without NOPRIVS: root's socket,
 * put in the place of its own with dup2(2), sets lo0's MTU.
 */
static int
gp2_4_receiver(void *arg)
{
	struct np_arg *a = arg;
	struct ifd_res *r = a->r;
	struct snl_state passed;
	int fd;

	close(a->us[0]);
	if ((r->err[0] = np_lo0(&r->val[0], &r->val[1])) != 0)
		return (0);
	if ((r->err[1] = ifd_drop_root()) != 0)
		return (0);
	if (!snl_init(&passed, NETLINK_ROUTE))
		return (123);
	if (cap_enter() != 0)
		return (124);
	fd = ifd_recv_fd(a->us[1]);
	if (fd < 0)
		return (125);
	if (dup2(fd, passed.fd) != passed.fd)
		return (126);
	close(fd);
	r->err[2] = np_newlink_mtu(&passed, r->val[0]);
	snl_free(&passed);
	return (0);
}

static int
gp2_4_readback(void *arg)
{
	struct ifd_res *r = ((struct np_arg *)arg)->r;

	r->err[3] = np_lo0(&r->val[2], &r->val[3]);
	return (0);
}

IFD_TC(delegation_kept_without_noprivs,
    "GP2-4 (Q8 kept): root's route socket passed to nobody in capability "
    "mode without NOPRIVS still sets lo0's MTU with root's privilege");
ATF_TC_BODY(delegation_kept_without_noprivs, tc)
{
	struct np_arg a;
	pid_t user;
	int jid, status;

	a.r = ifd_res_new();
	jid = np_jail("np4");
	ATF_REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, a.us) == 0);
	user = np_spawn(jid, gp2_4_receiver, &a);
	np_run(jid, gp2_4_sender, &a);
	close(a.us[0]);
	close(a.us[1]);
	status = ifd_wait(user);
	ATF_REQUIRE_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "receiver: status %#x", status);
	ATF_REQUIRE_EQ_MSG(0, a.r->err[0], "lo0: %s", strerror(a.r->err[0]));
	ATF_REQUIRE_EQ_MSG(0, a.r->err[1], "drop root: %s",
	    strerror(a.r->err[1]));
	ATF_CHECK_EQ_MSG(0, a.r->err[2], "RTM_NEWLINK on root's socket: %s",
	    strerror(a.r->err[2]));
	/* Read the MTU back from inside the jail. */
	ifd_run(jid, gp2_4_readback, &a);
	ATF_CHECK_EQ(0, a.r->err[3]);
	ATF_CHECK_EQ_MSG(NP_MTU, a.r->val[3], "lo0 MTU %d after the change",
	    a.r->val[3]);
}

/* ------------------------------------------------------------ GP2-5 --- */

static int
gp2_5_child(void *arg)
{
	struct np_arg *a = arg;
	struct ifd_res *r = a->r;
	struct snl_state ss;

	if ((r->err[0] = np_lo0(&r->val[0], &r->val[1])) != 0)
		return (0);
	if (!snl_init(&ss, NETLINK_ROUTE))
		return (errno != 0 ? errno : 120);
	if ((r->err[1] = cp_noprivs(a->cpfd)) != 0)
		return (0);
	r->err[2] = np_getlink(&ss, r->val[0]);
	snl_free(&ss);
	return (0);
}

IFD_TC(noprivs_old_socket_still_reads,
    "GP2-5: after CP_SF_NOPRIVS a route socket made before it still reads "
    "(RTM_GETLINK of lo0)");
ATF_TC_BODY(noprivs_old_socket_still_reads, tc)
{
	struct np_arg a;

	a.r = ifd_res_new();
	np_run(np_jail("np5"), gp2_5_child, &a);
	ATF_REQUIRE_EQ_MSG(0, a.r->err[0], "lo0: %s", strerror(a.r->err[0]));
	ATF_REQUIRE_EQ_MSG(0, a.r->err[1], "CP_SF_NOPRIVS: %s",
	    strerror(a.r->err[1]));
	ATF_CHECK_EQ_MSG(0, a.r->err[2], "RTM_GETLINK after NOPRIVS: %s",
	    strerror(a.r->err[2]));
}

/* ----------------------------------------------------------- GP2-11 --- */

/* A group no kernel RPC client has (clnt_nl.c answers EPROGUNAVAIL). */
#define	NP_RPC_GROUP	0x7fffff01u

/*
 * RPCNL_REPLY (PRIV_NFS_DAEMON, a global privilege) on a generic netlink
 * socket made before NOPRIVS: 0 or the reply's errno in err[slot].
 */
static int
np_rpcnl_reply(struct snl_state *ss, uint16_t family)
{
	struct snl_writer nw;
	struct nlmsghdr *hdr;
	struct snl_errmsg_data e;
	uint32_t body = 0;

	memset(&e, 0, sizeof(e));
	snl_init_writer(ss, &nw);
	hdr = snl_create_genl_msg_request(&nw, family, RPCNL_REPLY);
	snl_add_msg_attr_u32(&nw, RPCNL_REPLY_GROUP, NP_RPC_GROUP);
	snl_add_msg_attr(&nw, RPCNL_REPLY_BODY, sizeof(body), &body);
	if ((hdr = snl_finalize_msg(&nw)) == NULL)
		return (ENOMEM);
	if (!snl_send_message(ss, hdr))
		return (errno != 0 ? errno : EIO);
	if (!snl_read_reply_code(ss, hdr->nlmsg_seq, &e))
		return (e.error != 0 ? e.error : EIO);
	return (e.error);
}

/*
 * In the host's stack (a jail refuses PRIV_NFS_DAEMON without allow.nfsd):
 * the request before NOPRIVS reaches the handler, the same request after it
 * is refused at the command's privilege.
 */
static int
gp2_11_child(void *arg)
{
	struct np_arg *a = arg;
	struct ifd_res *r = a->r;
	struct snl_state ss;
	uint16_t family;

	if (!snl_init(&ss, NETLINK_GENERIC))
		return (errno != 0 ? errno : 120);
	family = snl_get_genl_family(&ss, "rpc");
	r->val[0] = family;
	if (family == 0)
		return (0);
	r->err[0] = np_rpcnl_reply(&ss, family);
	if ((r->err[1] = cp_noprivs(a->cpfd)) != 0)
		return (0);
	r->err[2] = np_rpcnl_reply(&ss, family);
	snl_free(&ss);
	return (0);
}

IFD_TC(noprivs_rpcnl_reply_refused,
    "GP2-11: RPCNL_REPLY (PRIV_NFS_DAEMON) sent after CP_SF_NOPRIVS on an "
    "older generic netlink socket is EPERM; before it, the handler answers");
ATF_TC_BODY(noprivs_rpcnl_reply_refused, tc)
{
	struct np_arg a;

	a.r = ifd_res_new();
	np_run(0, gp2_11_child, &a);
	ATF_REQUIRE_MSG(a.r->val[0] != 0,
	    "no \"rpc\" generic netlink family (kernel RPC not configured)");
	ATF_REQUIRE_EQ_MSG(EPROGUNAVAIL, a.r->err[0],
	    "RPCNL_REPLY before NOPRIVS: expected EPROGUNAVAIL, got %d",
	    a.r->err[0]);
	ATF_REQUIRE_EQ_MSG(0, a.r->err[1], "CP_SF_NOPRIVS: %s",
	    strerror(a.r->err[1]));
	ATF_CHECK_EQ_MSG(EPERM, a.r->err[2],
	    "RPCNL_REPLY after NOPRIVS: expected EPERM, got %d", a.r->err[2]);
}

/* Child-safe: wait for the process behind pd; its exit code, or 66. */
static int
np_pdwait(int pd)
{
	int status;

	if (pdwait(pd, &status, WEXITED, NULL, NULL) != 0)
		return (66);
	close(pd);
	return (WIFEXITED(status) ? WEXITSTATUS(status) : 66);
}

/* ------------------------------------------------ GP2-13 to GP2-15 --- */

/*
 * Privileged group delivery, through the NETLINK_TEST_HOOKS knobs
 * (netlink_test_hooks.c): a test generic netlink group, broadcasts needing
 * PRIV_NFS_DAEMON (as rpcnl upcalls do) and unprivileged markers.  A
 * broadcast is queued on the listeners' sockets before the sysctl write
 * returns, so a listener reads what it got with MSG_DONTWAIT afterwards;
 * "nothing" is shown by the marker arriving first.
 */
#define	NLTEST_NEXT		"debug.netlink.test_rpcnl_next"
#define	NLTEST_REGISTER		"debug.netlink.test_rpcnl_register"
#define	NLTEST_BCAST		"debug.netlink.test_rpcnl_bcast"
#define	NLTEST_UNPRIV		0x80000000u
#define	NLTEST_VERSION_PRIV	1
#define	NLTEST_VERSION_UNPRIV	2

/* Child-safe: read a u_int knob; 0 or the errno. */
static int
nltest_read(const char *oid, u_int *value)
{
	size_t len;

	len = sizeof(*value);
	return (sysctlbyname(oid, value, &len, NULL, 0) == 0 ? 0 : errno);
}

/* Child-safe: broadcast on group (a marker with unpriv); 0 or the errno. */
static int
nltest_bcast(u_int group, bool unpriv)
{
	u_int value;

	value = group | (unpriv ? NLTEST_UNPRIV : 0);
	return (sysctlbyname(NLTEST_BCAST, NULL, NULL, &value,
	    sizeof(value)) == 0 ? 0 : errno);
}

/* Skip unless the test kernel's knobs exist; register a group. */
static u_int
nltest_group(void)
{
	u_int group;
	int error;

	error = nltest_read(NLTEST_REGISTER, &group);
	if (error == ENOENT)
		atf_tc_skip("DEFERRED_TEST_KERNEL_TIER: needs %s "
		    "(NETLINK_TEST_HOOKS)", NLTEST_REGISTER);
	ATF_REQUIRE_MSG(error == 0, "%s: %s", NLTEST_REGISTER,
	    strerror(error));
	return (group);
}

/* Child-safe: a generic netlink socket subscribed to group, or -1. */
static int
nltest_listen(u_int group)
{
	int fd, g;

	fd = socket(AF_NETLINK, SOCK_RAW, NETLINK_GENERIC);
	if (fd < 0)
		return (-1);
	g = (int)group;
	if (setsockopt(fd, SOL_NETLINK, NETLINK_ADD_MEMBERSHIP, &g,
	    sizeof(g)) != 0) {
		close(fd);
		return (-1);
	}
	return (fd);
}

/*
 * Child-safe: the genlmsghdr version of the first message queued on fd
 * (NLTEST_VERSION_*), 0 when nothing is queued, -1 on another error.
 */
static int
nltest_first(int fd)
{
	char buf[256];
	struct nlmsghdr *hdr;
	struct genlmsghdr *ghdr;
	ssize_t n;

	n = recv(fd, buf, sizeof(buf), MSG_DONTWAIT);
	if (n < 0)
		return (errno == EAGAIN ? 0 : -1);
	if ((size_t)n < sizeof(*hdr) + sizeof(*ghdr))
		return (-1);
	hdr = (struct nlmsghdr *)buf;
	ghdr = (struct genlmsghdr *)(hdr + 1);
	return (ghdr->version);
}

/* GP2-13: the broadcaster is without privilege. */
static int
gp2_13_child(void *arg)
{
	struct np_arg *a = arg;
	struct ifd_res *r = a->r;

	if ((r->err[1] = cp_noprivs(a->cpfd)) != 0)
		return (0);
	r->err[2] = nltest_bcast((u_int)r->val[0], false);
	return (0);
}

IFD_TC(noprivs_broadcaster_reaches_root_listener,
    "GP2-13: a privileged group broadcast made in the thread of a NOPRIVS "
    "process reaches a root listener (the check is about the listener)");
ATF_TC_BODY(noprivs_broadcaster_reaches_root_listener, tc)
{
	struct np_arg a;
	int fd, v;

	a.r = ifd_res_new();
	a.r->val[0] = (int)nltest_group();
	fd = nltest_listen((u_int)a.r->val[0]);
	ATF_REQUIRE_MSG(fd >= 0, "listener: %s", strerror(errno));
	np_run(0, gp2_13_child, &a);
	ATF_REQUIRE_EQ_MSG(0, a.r->err[1], "CP_SF_NOPRIVS: %s",
	    strerror(a.r->err[1]));
	ATF_REQUIRE_EQ_MSG(0, a.r->err[2], "broadcast: %s",
	    strerror(a.r->err[2]));
	v = nltest_first(fd);
	close(fd);
	ATF_CHECK_MSG(v == NLTEST_VERSION_PRIV,
	    "root listener got %d (1: the broadcast, 0: nothing)", v);
}

/* GP2-14: a pre-NOPRIVS root socket and a NOPRIVS child's socket. */
static int
gp2_14_process(void *arg)
{
	struct np_arg *a = arg;
	struct ifd_res *r = a->r;
	pid_t pid;
	char byte;
	int fd, pd, sp[2];

	close(a->us[1]);
	/*
	 * us[0]: a ready byte out once both listen, then a go byte in.  The
	 * child's pair, sp, does the same with this process, so that either
	 * one's death reads as end of file and not as silence.
	 */
	if (socketpair(AF_UNIX, SOCK_STREAM, 0, sp) != 0)
		return (60);
	fd = nltest_listen((u_int)r->val[0]);	/* made before NOPRIVS */
	if (fd < 0)
		return (61);
	if ((r->err[1] = cp_noprivs(a->cpfd)) != 0)
		return (0);
	pid = pdfork(&pd, 0);
	if (pid < 0)
		return (62);
	if (pid == 0) {
		int nfd;

		close(fd);
		close(a->us[0]);
		close(sp[0]);
		nfd = nltest_listen((u_int)r->val[0]);	/* flagged */
		if (nfd < 0)
			_exit(63);
		byte = 'r';
		if (write(sp[1], &byte, 1) != 1 || read(sp[1], &byte, 1) != 1)
			_exit(64);
		r->val[2] = nltest_first(nfd);
		_exit(0);
	}
	close(sp[1]);
	if (read(sp[0], &byte, 1) != 1)
		return (65);
	if (write(a->us[0], &byte, 1) != 1 || read(a->us[0], &byte, 1) != 1)
		return (66);
	if (write(sp[0], &byte, 1) != 1)
		return (67);
	r->val[1] = nltest_first(fd);
	return (np_pdwait(pd));
}

IFD_TC(noprivs_listener_refused_old_socket_kept,
    "GP2-14: a NOPRIVS fork child's listener gets no privileged broadcast; "
    "a root socket made before NOPRIVS and held by it still does (Q-Q)");
ATF_TC_BODY(noprivs_listener_refused_old_socket_kept, tc)
{
	struct np_arg a;
	char byte;
	pid_t pid;
	int status;

	a.r = ifd_res_new();
	a.r->val[0] = (int)nltest_group();
	a.r->val[1] = a.r->val[2] = IFD_UNSET;
	ATF_REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, a.us) == 0);
	pid = np_spawn(0, gp2_14_process, &a);
	close(a.us[0]);
	/* Both listeners subscribed (or a process gone: EOF). */
	ATF_REQUIRE_MSG(read(a.us[1], &byte, 1) == 1, "listeners not ready");
	ATF_REQUIRE_EQ(0, nltest_bcast((u_int)a.r->val[0], false));
	ATF_REQUIRE_EQ(0, nltest_bcast((u_int)a.r->val[0], true));
	byte = 'g';
	ATF_REQUIRE(write(a.us[1], &byte, 1) == 1);
	status = ifd_wait(pid);
	close(a.us[1]);
	ATF_REQUIRE_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "process: status %#x", status);
	ATF_REQUIRE_EQ_MSG(0, a.r->err[1], "CP_SF_NOPRIVS: %s",
	    strerror(a.r->err[1]));
	ATF_CHECK_MSG(a.r->val[2] == NLTEST_VERSION_UNPRIV,
	    "NOPRIVS child's listener got %d first (2: only the marker)",
	    a.r->val[2]);
	ATF_CHECK_MSG(a.r->val[1] == NLTEST_VERSION_PRIV,
	    "pre-NOPRIVS root socket got %d first (1: the broadcast)",
	    a.r->val[1]);
}

/* GP2-15: a non-root socket subscribed before the group exists. */
static int
gp2_15_listener(void *arg)
{
	struct np_arg *a = arg;
	struct ifd_res *r = a->r;
	char byte;
	int fd;

	close(a->us[1]);
	if ((r->err[1] = ifd_drop_root()) != 0)
		return (0);
	fd = nltest_listen((u_int)r->val[0]);
	if (fd < 0)
		return (71);
	byte = 'r';
	if (write(a->us[0], &byte, 1) != 1 || read(a->us[0], &byte, 1) != 1)
		return (72);
	r->val[1] = nltest_first(fd);
	return (0);
}

IFD_TC(nonroot_early_subscriber_refused,
    "GP2-15: a non-root socket subscribed to a free group id gets no "
    "privileged broadcast once that id is registered");
ATF_TC_BODY(nonroot_early_subscriber_refused, tc)
{
	struct np_arg a;
	u_int next, group;
	char byte;
	pid_t pid;
	int error, status;

	error = nltest_read(NLTEST_NEXT, &next);
	if (error == ENOENT)
		atf_tc_skip("DEFERRED_TEST_KERNEL_TIER: needs %s "
		    "(NETLINK_TEST_HOOKS)", NLTEST_NEXT);
	ATF_REQUIRE_MSG(error == 0 && next != 0, "%s: %u, %s", NLTEST_NEXT,
	    next, strerror(error));
	a.r = ifd_res_new();
	a.r->val[0] = (int)next;
	a.r->val[1] = IFD_UNSET;
	ATF_REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, a.us) == 0);
	pid = np_spawn(0, gp2_15_listener, &a);
	close(a.us[0]);
	ATF_REQUIRE_MSG(read(a.us[1], &byte, 1) == 1, "listener not ready");
	group = nltest_group();
	ATF_REQUIRE_MSG(group == next,
	    "registration took group %u, not the free id %u", group, next);
	ATF_REQUIRE_EQ(0, nltest_bcast(group, false));
	ATF_REQUIRE_EQ(0, nltest_bcast(group, true));
	byte = 'g';
	ATF_REQUIRE(write(a.us[1], &byte, 1) == 1);
	status = ifd_wait(pid);
	close(a.us[1]);
	ATF_REQUIRE_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "listener: status %#x", status);
	ATF_REQUIRE_EQ_MSG(0, a.r->err[1], "drop root: %s",
	    strerror(a.r->err[1]));
	ATF_CHECK_MSG(a.r->val[1] == NLTEST_VERSION_UNPRIV,
	    "early non-root subscriber got %d first (2: only the marker)",
	    a.r->val[1]);
}

/* ----------------------------------------------------------- GP2-16 --- */

/*
 * aio_write(2) of RTM_NEWLINK (lo0's MTU) on a route socket made before
 * NOPRIVS.  If the kernel accepts it (before GP2), wait for its completion
 * and for the request's reply, so the MTU read afterwards is final.
 */
static int
gp2_16_child(void *arg)
{
	struct np_arg *a = arg;
	struct ifd_res *r = a->r;
	const struct aiocb *list[1];
	struct snl_writer nw;
	struct snl_state ss;
	struct nlmsghdr *hdr;
	struct ifinfomsg *ifi;
	struct aiocb cb;

	if ((r->err[0] = np_lo0(&r->val[0], &r->val[1])) != 0)
		return (0);
	if (!snl_init(&ss, NETLINK_ROUTE))
		return (errno != 0 ? errno : 120);
	if ((r->err[1] = cp_noprivs(a->cpfd)) != 0)
		return (0);
	snl_init_writer(&ss, &nw);
	hdr = snl_create_msg_request(&nw, NL_RTM_NEWLINK);
	ifi = snl_reserve_msg_object(&nw, struct ifinfomsg);
	if (ifi == NULL)
		return (121);
	ifi->ifi_index = r->val[0];
	snl_add_msg_attr_u32(&nw, IFLA_MTU, NP_MTU);
	if ((hdr = snl_finalize_msg(&nw)) == NULL)
		return (122);
	memset(&cb, 0, sizeof(cb));
	cb.aio_fildes = ss.fd;
	cb.aio_buf = hdr;
	cb.aio_nbytes = hdr->nlmsg_len;
	if (aio_write(&cb) != 0) {
		r->err[2] = errno;
	} else {
		r->err[2] = 0;
		list[0] = &cb;
		if (aio_suspend(list, 1, NULL) != 0 || aio_return(&cb) < 0)
			return (123);
		(void)snl_read_reply(&ss, hdr->nlmsg_seq);
	}
	snl_free(&ss);
	r->err[3] = np_lo0(&r->val[2], &r->val[3]);
	return (0);
}

IFD_TC(noprivs_aio_refused,
    "GP2-16: aio_write(2) of RTM_NEWLINK on a netlink socket made before "
    "CP_SF_NOPRIVS is refused (EOPNOTSUPP) and lo0's MTU is unchanged");
ATF_TC_BODY(noprivs_aio_refused, tc)
{
	struct np_arg a;

	a.r = ifd_res_new();
	np_run(np_jail("np16"), gp2_16_child, &a);
	ATF_REQUIRE_EQ_MSG(0, a.r->err[0], "lo0: %s", strerror(a.r->err[0]));
	ATF_REQUIRE_MSG(a.r->val[1] != NP_MTU, "lo0 MTU is already %d", NP_MTU);
	ATF_REQUIRE_EQ_MSG(0, a.r->err[1], "CP_SF_NOPRIVS: %s",
	    strerror(a.r->err[1]));
	ATF_CHECK_EQ_MSG(EOPNOTSUPP, a.r->err[2],
	    "aio_write on netlink: expected EOPNOTSUPP, got %d", a.r->err[2]);
	ATF_CHECK_EQ(0, a.r->err[3]);
	ATF_CHECK_EQ_MSG(a.r->val[1], a.r->val[3], "lo0 MTU changed to %d",
	    a.r->val[3]);
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, noprivs_newlink_new_socket);
	ATF_TP_ADD_TC(tp, noprivs_newlink_old_socket);
	ATF_TP_ADD_TC(tp, delegation_kept_without_noprivs);
	ATF_TP_ADD_TC(tp, noprivs_old_socket_still_reads);
	ATF_TP_ADD_TC(tp, noprivs_rpcnl_reply_refused);
	ATF_TP_ADD_TC(tp, noprivs_broadcaster_reaches_root_listener);
	ATF_TP_ADD_TC(tp, noprivs_listener_refused_old_socket_kept);
	ATF_TP_ADD_TC(tp, nonroot_early_subscriber_refused);
	ATF_TP_ADD_TC(tp, noprivs_aio_refused);
	return (atf_no_error());
}
