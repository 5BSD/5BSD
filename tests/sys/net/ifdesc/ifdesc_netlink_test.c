/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * Pins of network-interface-descriptors.md on the netlink route family:
 *
 *   ID0-6   RTM_NEWLINK (modify) runs with the netlink socket creator's
 *           privilege, whoever sends on it.                          kept
 *   Q8      the same in capability mode (owner decision 2026-12-17): a
 *           route socket root made and passed to a non-root process in
 *           capability mode changes an interface by index and by name and
 *           destroys it by index, while that process's own requests by
 *           name are ECAPMODE (ID3)
 *
 * A program of its own: <netlink/netlink_route.h> and <net/route.h> define
 * the same RTM_ and RTA_ names, so this one has no route-socket helper
 * (IFD_NETLINK).  The case's interfaces live in a vnet jail it creates.
 */

#include <sys/param.h>
#include <sys/capsicum.h>
#include <sys/socket.h>

#include <net/if.h>
#include <netlink/netlink.h>
#include <netlink/netlink_route.h>
#include <netlink/netlink_snl.h>
#include <netlink/netlink_snl_route.h>

#define	IFD_NETLINK
#include "ifdesc_test.h"

/* ------------------------------------------------------------ ID0-6 --- */

struct c6_arg {
	struct ifd_res	*r;
	int		 us[2];		/* root sender -> user receiver */
};

/* RTM_NEWLINK (modify) of index idx on ss: up, MTU IFD_MTU. */
static int
c6_newlink(struct snl_state *ss, int idx)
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
	ifi->ifi_flags = IFF_UP;
	ifi->ifi_change = IFF_UP;
	snl_add_msg_attr_u32(&nw, IFLA_MTU, IFD_MTU);
	if ((hdr = snl_finalize_msg(&nw)) == NULL)
		return (ENOMEM);
	if (!snl_send_message(ss, hdr))
		return (errno != 0 ? errno : EIO);
	if (!snl_read_reply_code(ss, hdr->nlmsg_seq, &e))
		return (e.error != 0 ? e.error : EIO);
	return (e.error);
}

static int
c6_create(void *arg)
{
	struct c6_arg *a = arg;
	struct ifd_res *r = a->r;
	int s;

	s = socket(AF_INET, SOCK_DGRAM, 0);
	if (s == -1)
		return (errno);
	if ((r->err[0] = ifd_epair_create(s, r->name[0], IFNAMSIZ)) != 0)
		return (0);
	r->err[1] = ifd_getindex(s, r->name[0], &r->val[0]);
	r->err[2] = ifd_getmtu(s, r->name[0], &r->val[1]);
	return (0);
}

/* Root in O: a netlink route socket, sent to the non-root process. */
static int
c6_root_sender(void *arg)
{
	struct c6_arg *a = arg;
	struct snl_state ss;

	if (!snl_init(&ss, NETLINK_ROUTE))
		return (errno != 0 ? errno : 121);
	return (ifd_send_fd(a->us[0], ss.fd) == 0 ? 0 : 122);
}

static int
c6_user(void *arg)
{
	struct c6_arg *a = arg;
	struct ifd_res *r = a->r;
	struct snl_state own, passed;
	int fd, flags, s;

	flags = 0;
	close(a->us[0]);
	if ((r->err[3] = ifd_drop_root()) != 0)
		return (0);
	s = socket(AF_INET, SOCK_DGRAM, 0);
	if (s == -1)
		return (errno);
	/* Controls: no privilege of its own, by ioctl or by netlink. */
	r->err[4] = ifd_setmtu(s, r->name[0], IFD_MTU);
	if (!snl_init(&own, NETLINK_ROUTE))
		return (122);
	r->err[5] = c6_newlink(&own, r->val[0]);
	snl_free(&own);
	r->err[6] = ifd_getmtu(s, r->name[0], &r->val[2]);

	fd = ifd_recv_fd(a->us[1]);
	if (fd < 0)
		return (123);
	if (!snl_init(&passed, NETLINK_ROUTE))
		return (124);
	if (dup2(fd, passed.fd) != passed.fd)
		return (125);
	close(fd);
	r->err[7] = c6_newlink(&passed, r->val[0]);
	snl_free(&passed);
	r->err[8] = ifd_getmtu(s, r->name[0], &r->val[3]);
	r->err[9] = ifd_getflags(s, r->name[0], &flags);
	r->val[4] = (flags & IFF_UP) != 0;
	return (0);
}

IFD_TC(id0_6_netlink_creator_privilege,
    "ID0-6 (kept): a netlink route socket created by root and passed to "
    "a non-root process: RTM_NEWLINK modify succeeds with the creator's "
    "privilege; the receiver's own socket is refused EPERM");
ATF_TC_BODY(id0_6_netlink_creator_privilege, tc)
{
	char o[MAXHOSTNAMELEN];
	struct c6_arg a;
	pid_t user;
	int ojid, status;

	ojid = ifd_jail(NULL, "c6", 0, o, sizeof(o));
	a.r = ifd_res_new();
	ifd_run(ojid, c6_create, &a);
	ATF_REQUIRE_EQ_MSG(0, a.r->err[0], "create: %s",
	    strerror(a.r->err[0]));
	ATF_REQUIRE_EQ(0, a.r->err[1]);
	ATF_REQUIRE_EQ(0, a.r->err[2]);
	ATF_REQUIRE(a.r->val[1] != IFD_MTU);

	ATF_REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, a.us) == 0);
	user = ifd_spawn(ojid, c6_user, &a);
	ifd_run(ojid, c6_root_sender, &a);
	close(a.us[0]);
	close(a.us[1]);
	status = ifd_wait(user);
	ATF_REQUIRE_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "user child: status %#x", status);
	ATF_REQUIRE_EQ_MSG(0, a.r->err[3], "drop root: %s",
	    strerror(a.r->err[3]));
	ATF_CHECK_EQ_MSG(EPERM, a.r->err[4], "SIOCSIFMTU as nobody: %d",
	    a.r->err[4]);
	ATF_CHECK_EQ_MSG(EPERM, a.r->err[5], "own netlink socket: %d",
	    a.r->err[5]);
	ATF_CHECK_EQ(0, a.r->err[6]);
	ATF_CHECK_EQ(a.r->val[1], a.r->val[2]);
	ATF_CHECK_EQ_MSG(0, a.r->err[7], "passed netlink socket: %s",
	    strerror(a.r->err[7]));
	ATF_CHECK_EQ(0, a.r->err[8]);
	ATF_CHECK_EQ(IFD_MTU, a.r->val[3]);
	ATF_CHECK_EQ(0, a.r->err[9]);
	ATF_CHECK_EQ(1, a.r->val[4]);
}

/* -------------------------------------------------------------- Q8 --- */

/* The by-name step's MTU: other than epair's default and IFD_MTU. */
#define	Q8_MTU_BYNAME	(IFD_MTU - 100)

/* RTM_NEWLINK (modify) of the interface named name on ss: MTU mtu. */
static int
q8_newlink_byname(struct snl_state *ss, const char *name, uint32_t mtu)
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
	snl_add_msg_attr_string(&nw, IFLA_IFNAME, name);
	snl_add_msg_attr_u32(&nw, IFLA_MTU, mtu);
	if ((hdr = snl_finalize_msg(&nw)) == NULL)
		return (ENOMEM);
	if (!snl_send_message(ss, hdr))
		return (errno != 0 ? errno : EIO);
	if (!snl_read_reply_code(ss, hdr->nlmsg_seq, &e))
		return (e.error != 0 ? e.error : EIO);
	return (e.error);
}

/* RTM_DELLINK of index idx on ss. */
static int
q8_dellink(struct snl_state *ss, int idx)
{
	struct snl_writer nw;
	struct nlmsghdr *hdr;
	struct ifinfomsg *ifi;
	struct snl_errmsg_data e;

	memset(&e, 0, sizeof(e));
	snl_init_writer(ss, &nw);
	hdr = snl_create_msg_request(&nw, NL_RTM_DELLINK);
	ifi = snl_reserve_msg_object(&nw, struct ifinfomsg);
	if (ifi == NULL)
		return (ENOMEM);
	ifi->ifi_index = idx;
	if ((hdr = snl_finalize_msg(&nw)) == NULL)
		return (ENOMEM);
	if (!snl_send_message(ss, hdr))
		return (errno != 0 ? errno : EIO);
	if (!snl_read_reply_code(ss, hdr->nlmsg_seq, &e))
		return (e.error != 0 ? e.error : EIO);
	return (e.error);
}

/*
 * Non-root in O, then in capability mode: its own route socket and its
 * own requests by name are refused; root's route socket, received over
 * the unix socket, changes the epair by index and by name and destroys it
 * by index, with root's privilege.  The snl state is made before
 * cap_enter (an unprivileged route socket of its own) and root's socket is
 * put in its place with dup2, which capability mode allows.
 */
static int
q8_user(void *arg)
{
	struct c6_arg *a = arg;
	struct ifd_res *r = a->r;
	struct snl_state passed;
	int fd, flags, s;

	flags = 0;
	close(a->us[0]);
	if ((r->err[3] = ifd_drop_root()) != 0)
		return (0);
	s = socket(AF_INET, SOCK_DGRAM, 0);
	if (s == -1)
		return (errno);
	if (!snl_init(&passed, NETLINK_ROUTE))
		return (122);
	if (cap_enter() != 0)
		return (errno);
	fd = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
	r->err[4] = fd == -1 ? errno : 0;
	if (fd != -1)
		close(fd);
	r->err[5] = ifd_setmtu(s, r->name[0], IFD_MTU);
	r->err[6] = ifd_destroy(s, r->name[0]);

	fd = ifd_recv_fd(a->us[1]);
	if (fd < 0)
		return (123);
	if (dup2(fd, passed.fd) != passed.fd)
		return (124);
	close(fd);
	r->err[7] = c6_newlink(&passed, r->val[0]);
	r->err[8] = ifd_getmtu(s, r->name[0], &r->val[3]);
	r->err[9] = ifd_getflags(s, r->name[0], &flags);
	r->val[4] = (flags & IFF_UP) != 0;
	r->err[12] = q8_newlink_byname(&passed, r->name[0], Q8_MTU_BYNAME);
	r->err[13] = ifd_getmtu(s, r->name[0], &r->val[5]);
	r->err[10] = q8_dellink(&passed, r->val[0]);
	r->err[11] = ifd_getflags(s, r->name[0], NULL);
	snl_free(&passed);
	return (0);
}

IFD_TC(q8_netlink_delegation_capmode,
    "Q8: a netlink route socket made by root and passed to a non-root "
    "process in capability mode changes an interface (RTM_NEWLINK) by "
    "index and by name and destroys it (RTM_DELLINK) by index with root's "
    "privilege; the process's own requests by name are ECAPMODE");
ATF_TC_BODY(q8_netlink_delegation_capmode, tc)
{
	char o[MAXHOSTNAMELEN];
	struct c6_arg a;
	pid_t user;
	int ojid, status;

	ojid = ifd_jail(NULL, "q8", 0, o, sizeof(o));
	a.r = ifd_res_new();
	ifd_run(ojid, c6_create, &a);
	ATF_REQUIRE_EQ_MSG(0, a.r->err[0], "create: %s",
	    strerror(a.r->err[0]));
	ATF_REQUIRE_EQ(0, a.r->err[1]);
	ATF_REQUIRE_EQ(0, a.r->err[2]);
	ATF_REQUIRE(a.r->val[1] != IFD_MTU);

	ATF_REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, a.us) == 0);
	user = ifd_spawn(ojid, q8_user, &a);
	ifd_run(ojid, c6_root_sender, &a);
	close(a.us[0]);
	close(a.us[1]);
	status = ifd_wait(user);
	ATF_REQUIRE_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "user child: status %#x", status);
	ATF_REQUIRE_EQ_MSG(0, a.r->err[3], "drop root: %s",
	    strerror(a.r->err[3]));
	/* The receiver's own: no new route socket, nothing by name (ID3). */
	ATF_CHECK_EQ_MSG(ECAPMODE, a.r->err[4], "own netlink socket: %d",
	    a.r->err[4]);
	ATF_CHECK_EQ_MSG(ECAPMODE, a.r->err[5], "SIOCSIFMTU by name: %d",
	    a.r->err[5]);
	ATF_CHECK_EQ_MSG(ECAPMODE, a.r->err[6], "SIOCIFDESTROY by name: %d",
	    a.r->err[6]);
	/* Root's socket: the creator's privilege, by index. */
	ATF_CHECK_EQ_MSG(0, a.r->err[7], "RTM_NEWLINK on root's socket: %s",
	    strerror(a.r->err[7]));
	ATF_CHECK_EQ(0, a.r->err[8]);
	ATF_CHECK_EQ(IFD_MTU, a.r->val[3]);
	ATF_CHECK_EQ(0, a.r->err[9]);
	ATF_CHECK_EQ(1, a.r->val[4]);
	ATF_CHECK_EQ_MSG(0, a.r->err[12],
	    "RTM_NEWLINK by name on root's socket: %s", strerror(a.r->err[12]));
	ATF_CHECK_EQ(0, a.r->err[13]);
	ATF_CHECK_EQ(Q8_MTU_BYNAME, a.r->val[5]);
	ATF_CHECK_EQ_MSG(0, a.r->err[10], "RTM_DELLINK on root's socket: %s",
	    strerror(a.r->err[10]));
	ATF_CHECK_EQ_MSG(ENXIO, a.r->err[11], "after RTM_DELLINK: %d",
	    a.r->err[11]);
}

static int
capmode_netlink_child(void *arg)
{
	struct ifd_res *r = arg;
	struct snl_state ss;
	int fd, s;

	s = socket(AF_INET, SOCK_DGRAM, 0);
	if (s < 0)
		return (errno);
	r->err[0] = ifd_epair_create(s, r->name[0], sizeof(r->name[0]));
	if (r->err[0] != 0)
		return (0);
	r->err[1] = ifd_getindex(s, r->name[0], &r->val[0]);
	if (!snl_init(&ss, NETLINK_ROUTE)) {
		r->err[2] = errno != 0 ? errno : EIO;
		return (0);
	}
	r->err[2] = 0;
	r->err[3] = IFD_ERR(cap_enter());
	if (r->err[3] != 0)
		return (0);
	fd = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
	r->err[4] = fd < 0 ? errno : 0;
	if (fd >= 0)
		close(fd);
	r->err[5] = c6_newlink(&ss, r->val[0]);
	r->err[6] = ifd_getmtu(s, r->name[0], &r->val[1]);
	snl_free(&ss);
	close(s);
	return (0);
}

IFD_TC(capmode_netlink_socket,
    "Capability mode refuses a new netlink socket but a pre-opened one works");
ATF_TC_BODY(capmode_netlink_socket, tc)
{
	struct ifd_res *r;
	char name[MAXHOSTNAMELEN];
	int jid;

	jid = ifd_jail(NULL, "nlcap", 0, name, sizeof(name));
	r = ifd_res_new();
	ifd_run(jid, capmode_netlink_child, r);
	for (int i = 0; i <= 3; i++)
		ATF_REQUIRE_EQ_MSG(0, r->err[i], "setup %d: %s", i,
		    strerror(r->err[i]));
	ATF_CHECK_EQ(ECAPMODE, r->err[4]);
	ATF_CHECK_EQ_MSG(0, r->err[5], "pre-opened netlink: %s",
	    strerror(r->err[5]));
	ATF_CHECK_EQ(0, r->err[6]);
	ATF_CHECK_EQ(IFD_MTU, r->val[1]);
}

struct jsnl_arg {
	struct ifd_res *r;
	int jfd;
};

static int
jsnl_actor(void *arg)
{
	struct jsnl_arg *a = arg;
	struct ifd_res *r = a->r;
	struct snl_state ss;
	socklen_t len;
	int fd, fib;

	if (!snl_init(&ss, NETLINK_ROUTE)) {
		r->err[3] = errno != 0 ? errno : EIO;
		return (0);
	}
	r->err[3] = 0;
	r->err[4] = IFD_ERR(cap_enter());
	if (r->err[4] != 0)
		return (0);
	fd = jail_socket(a->jfd, AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
	r->err[5] = fd < 0 ? errno : 0;
	if (fd < 0)
		return (0);
	fib = -1;
	len = sizeof(fib);
	r->err[6] = IFD_ERR(getsockopt(fd, SOL_SOCKET, SO_FIB, &fib, &len));
	r->val[2] = fib;
	if (dup2(fd, ss.fd) != ss.fd) {
		r->err[7] = errno;
		close(fd);
		return (0);
	}
	close(fd);
	r->err[7] = 0;
	r->err[8] = c6_newlink(&ss, r->val[0]);
	snl_free(&ss);
	return (0);
}

static int
jsnl_read_mtu(void *arg)
{
	struct jsnl_arg *a = arg;
	int s;

	s = socket(AF_INET, SOCK_DGRAM, 0);
	if (s < 0)
		return (errno);
	a->r->err[9] = ifd_getmtu(s, a->r->name[0], &a->r->val[3]);
	close(s);
	return (0);
}

IFD_TC(jail_socket_netlink,
    "A capability-mode jail socket configures only the target VNET");
ATF_TC_BODY(jail_socket_netlink, tc)
{
	struct c6_arg create;
	struct jsnl_arg a;
	struct iovec iov[4];
	char name[MAXHOSTNAMELEN], host_ifname[IFNAMSIZ];
	int jid;

	jid = ifd_jail(NULL, "jsnl", 0, name, sizeof(name));
	a.r = ifd_res_new();
	create.r = a.r;
	ifd_run(jid, c6_create, &create);
	ATF_REQUIRE_EQ(0, a.r->err[0]);
	ATF_REQUIRE_EQ(0, a.r->err[1]);
	ATF_REQUIRE_EQ(0, a.r->err[2]);
	ATF_REQUIRE(a.r->val[1] != IFD_MTU);
	ATF_CHECK(if_indextoname(a.r->val[0], host_ifname) == NULL);
	a.jfd = -1;
	iov[0] = (struct iovec){ __DECONST(char *, "name"), sizeof("name") };
	iov[1] = (struct iovec){ name, strlen(name) + 1 };
	iov[2] = (struct iovec){ __DECONST(char *, "desc"), sizeof("desc") };
	iov[3] = (struct iovec){ &a.jfd, sizeof(a.jfd) };
	ATF_REQUIRE(jail_get(iov, nitems(iov), JAIL_GET_DESC) >= 0);
	ATF_REQUIRE(a.jfd >= 0);
	ifd_run(0, jsnl_actor, &a);
	for (int i = 3; i <= 8; i++)
		ATF_REQUIRE_EQ_MSG(0, a.r->err[i], "step %d: %s", i,
		    strerror(a.r->err[i]));
	ATF_CHECK_EQ(0, a.r->val[2]);
	ifd_run(jid, jsnl_read_mtu, &a);
	ATF_CHECK_EQ(0, a.r->err[9]);
	ATF_CHECK_EQ(IFD_MTU, a.r->val[3]);
	close(a.jfd);
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, id0_6_netlink_creator_privilege);
	ATF_TP_ADD_TC(tp, q8_netlink_delegation_capmode);
	ATF_TP_ADD_TC(tp, capmode_netlink_socket);
	ATF_TP_ADD_TC(tp, jail_socket_netlink);
	return (atf_no_error());
}
