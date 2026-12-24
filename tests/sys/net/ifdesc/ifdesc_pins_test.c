/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * ID0 pins of network-interface-descriptors.md (section 6.1): how
 * interfaces named by string behave, pinned on dev before the descriptor
 * slices.  Each case says which later slice keeps or flips it:
 *
 *   ID0-1   capability mode creating, changing, moving and destroying by
 *           name, each step on its own: ECAPMODE for root and non-root
 *           since ID3 (dev before ID3: root succeeded, non-root EPERM);
 *           non-root outside capability mode: EPERM.     flipped by ID3
 *   ID0-3   a vmove keeps index and name, flushes addresses.     kept
 *   ID0-4   destroying an epair half in a jail destroys the other.  kept
 *   ID0-5   a name ioctl on a destroyed interface is ENXIO.         kept
 *   (ID0-6, netlink, is ifdesc_netlink_test.c: netlink_route.h and
 *   net/route.h cannot share a compilation unit.)
 *   ID0-8   a jailed name ioctl after the host reclaims: ENXIO.     kept
 *   ID0-9   dhclient's capability-mode reads.                kept by ID3
 *   ID0-11  SIOCSIFVNET to a sibling jail: ENXIO.                   kept
 *
 * ID0-2 and ID0-10 need a guest dtrace(1): ifdesc_dtrace_test.c.  ID0-7 is
 * RV0-2 of vnet-and-fib-descriptors.md (tests/sys/net/vnetdesc/).
 *
 * The "host" of a case is a vnet jail O it creates; the jails it moves
 * interfaces into are O's children.  Nothing outside O's stack is touched.
 */

#include <sys/param.h>
#include <sys/capsicum.h>
#include <sys/socket.h>

#include <net/if.h>
#include <net/if_dl.h>
#include <net/if_media.h>
#include <net/route.h>
#include <netinet/in.h>
#include <netinet/in_var.h>

#include <arpa/inet.h>
#include <fcntl.h>
#include <ifaddrs.h>

#include "ifdesc_test.h"

/* ------------------------------------------------------------ ID0-1 --- */

struct c1_arg {
	struct ifd_res	*r;
	int		 jid;		/* O's child J, the vmove target */
};

/* The number of interfaces in the caller's stack, or -1. */
static int
c1_count_ifs(void)
{
	struct if_nameindex *ni, *p;
	int n;

	ni = if_nameindex();
	if (ni == NULL)
		return (-1);
	for (n = 0, p = ni; p->if_index != 0; p++)
		n++;
	if_freenameindex(ni);
	return (n);
}

/*
 * Root in O, one UDP socket.  An epair E is created before cap_enter, so
 * each capability-mode operation below acts on an interface that exists
 * whatever the others answer: create a new epair, change E's MTU, move
 * E's b half into J, destroy E.  Since ID3 each is ECAPMODE and leaves E
 * as it was.  err[0] proves capability mode is in force: open(2) of a
 * path is ECAPMODE.  val[2] counts O's interfaces before cap_enter.
 */
static int
c1_root(void *arg)
{
	struct c1_arg *a = arg;
	struct ifd_res *r = a->r;
	u_int mode;
	int s;

	s = socket(AF_INET, SOCK_DGRAM, 0);
	if (s == -1)
		return (errno);
	r->err[9] = ifd_epair_create(s, r->name[3], IFNAMSIZ);
	if (r->err[9] != 0)
		return (0);
	ifd_peer_name(r->name[3], r->name[4], IFNAMSIZ);
	r->err[10] = ifd_getmtu(s, r->name[3], &r->val[3]);
	r->val[2] = c1_count_ifs();
	if (cap_enter() != 0)
		return (errno);
	r->val[0] = cap_getmode(&mode) == 0 ? (int)mode : -1;
	r->err[0] = IFD_ERR(open("/", O_RDONLY));
	r->err[1] = ifd_epair_create(s, r->name[0], IFNAMSIZ);
	r->err[2] = ifd_setmtu(s, r->name[3], IFD_MTU);
	r->err[3] = ifd_getmtu(s, r->name[3], &r->val[1]);
	r->err[4] = ifd_vmove(s, SIOCSIFVNET, r->name[4], a->jid, r->name[2],
	    IFNAMSIZ);
	r->err[5] = ifd_getflags(s, r->name[4], NULL);
	r->err[6] = ifd_destroy(s, r->name[3]);
	r->err[7] = ifd_getflags(s, r->name[3], NULL);
	return (0);
}

/* In O, after c1_root: its interface count (val[4]). */
static int
c1_count(void *arg)
{
	struct ifd_res *r = arg;

	r->val[4] = c1_count_ifs();
	return (0);
}

/*
 * In O: an epair U made as root, then, as nobody, the same four name
 * operations outside capability mode (create, MTU) and in it (all four),
 * on a socket nobody made: the refusals are the caller's own, not a
 * socket creator's privilege (unlike a netlink socket's, ID0-6).
 */
static int
c1_user(void *arg)
{
	struct c1_arg *a = arg;
	struct ifd_res *r = a->r;
	int error, s, u;

	s = socket(AF_INET, SOCK_DGRAM, 0);
	if (s == -1)
		return (errno);
	r->err[9] = ifd_epair_create(s, r->name[5], IFNAMSIZ);
	if (r->err[9] != 0)
		return (0);
	ifd_peer_name(r->name[5], r->name[6], IFNAMSIZ);
	(void)close(s);
	if ((error = ifd_drop_root()) != 0)
		return (error);
	u = socket(AF_INET, SOCK_DGRAM, 0);
	if (u == -1)
		return (errno);
	r->err[0] = ifd_epair_create(u, r->name[0], IFNAMSIZ);
	r->err[6] = ifd_setmtu(u, r->name[5], IFD_MTU);
	if (cap_enter() != 0)
		return (errno);
	r->err[1] = IFD_ERR(open("/", O_RDONLY));
	r->err[2] = ifd_epair_create(u, r->name[1], IFNAMSIZ);
	r->err[3] = ifd_setmtu(u, r->name[5], IFD_MTU);
	r->err[4] = ifd_vmove(u, SIOCSIFVNET, r->name[6], a->jid, NULL, 0);
	r->err[5] = ifd_destroy(u, r->name[5]);
	r->err[7] = ifd_getflags(u, r->name[5], NULL);
	r->err[8] = ifd_getflags(u, r->name[6], NULL);
	return (0);
}

IFD_TC(id0_1_capmode_name_changes,
    "ID0-1 (flipped by ID3): in capability mode, creating an epair and "
    "changing, moving and destroying another by name on a UDP socket are "
    "ECAPMODE for root and non-root; outside it non-root gets EPERM");
ATF_TC_BODY(id0_1_capmode_name_changes, tc)
{
	char o[MAXHOSTNAMELEN], j[MAXHOSTNAMELEN];
	struct c1_arg a;
	int ojid;

	ojid = ifd_jail(NULL, "c1", 1, o, sizeof(o));
	a.jid = ifd_jail(o, "j", 0, j, sizeof(j));
	a.r = ifd_res_new();

	ifd_run(ojid, c1_root, &a);
	ATF_REQUIRE_EQ_MSG(0, a.r->err[9], "epair before cap_enter: %s",
	    strerror(a.r->err[9]));
	ATF_REQUIRE_EQ(0, a.r->err[10]);
	ATF_REQUIRE(a.r->val[3] != IFD_MTU);
	ATF_REQUIRE_MSG(a.r->val[2] > 0, "interface count %d", a.r->val[2]);
	ATF_REQUIRE_EQ_MSG(1, a.r->val[0], "cap_getmode %d", a.r->val[0]);
	ATF_REQUIRE_EQ_MSG(ECAPMODE, a.r->err[0],
	    "open in capability mode: %d", a.r->err[0]);
	/* ID3: each of the four is ECAPMODE, independently. */
	ATF_CHECK_EQ_MSG(ECAPMODE, a.r->err[1], "SIOCIFCREATE2: %d",
	    a.r->err[1]);
	ATF_CHECK_EQ_MSG(ECAPMODE, a.r->err[2], "SIOCSIFMTU: %d",
	    a.r->err[2]);
	ATF_CHECK_EQ_MSG(ECAPMODE, a.r->err[4], "SIOCSIFVNET: %d",
	    a.r->err[4]);
	ATF_CHECK_EQ_MSG(ECAPMODE, a.r->err[6], "SIOCIFDESTROY: %d",
	    a.r->err[6]);
	/* Nothing changed: the MTU read (allowed) shows E's own ... */
	ATF_CHECK_EQ(0, a.r->err[3]);
	ATF_CHECK_EQ(a.r->val[3], a.r->val[1]);
	/* ... E's b half is still in O and E itself still exists ... */
	ATF_CHECK_EQ_MSG(0, a.r->err[5], "b half after the move: %d",
	    a.r->err[5]);
	ATF_CHECK_EQ_MSG(0, a.r->err[7], "E after the destroy: %d",
	    a.r->err[7]);
	/* ... and no interface was created. */
	ifd_run(ojid, c1_count, a.r);
	ATF_CHECK_EQ_MSG(a.r->val[2], a.r->val[4],
	    "interfaces in O: %d before, %d after", a.r->val[2], a.r->val[4]);

	/*
	 * Non-root: EPERM from priv_check outside capability mode (kept);
	 * in capability mode ECAPMODE, which ID3 checks before the
	 * privilege.
	 */
	ifd_res_reset(a.r);
	ifd_run(ojid, c1_user, &a);
	ATF_REQUIRE_EQ_MSG(0, a.r->err[9], "epair as root: %s",
	    strerror(a.r->err[9]));
	ATF_CHECK_EQ_MSG(EPERM, a.r->err[0], "create, not capmode: %d",
	    a.r->err[0]);
	ATF_CHECK_EQ_MSG(EPERM, a.r->err[6], "MTU, not capmode: %d",
	    a.r->err[6]);
	ATF_REQUIRE_EQ(ECAPMODE, a.r->err[1]);
	ATF_CHECK_EQ_MSG(ECAPMODE, a.r->err[2], "create, capmode: %d",
	    a.r->err[2]);
	ATF_CHECK_EQ_MSG(ECAPMODE, a.r->err[3], "MTU, capmode: %d",
	    a.r->err[3]);
	ATF_CHECK_EQ_MSG(ECAPMODE, a.r->err[4], "vmove, capmode: %d",
	    a.r->err[4]);
	ATF_CHECK_EQ_MSG(ECAPMODE, a.r->err[5], "destroy, capmode: %d",
	    a.r->err[5]);
	/* Control: the refused operations left U and its b half in O. */
	ATF_CHECK_EQ(0, a.r->err[7]);
	ATF_CHECK_EQ(0, a.r->err[8]);
}

/* ------------------------------------------------------------ ID0-3 --- */

struct c3_arg {
	struct ifd_res	*r;
	int		 jid;
	int		 ojid;
};

static int
c3_has_inet(const char *name, int *linkp)
{
	struct ifaddrs *ifa, *ifap;
	int n;

	if (getifaddrs(&ifap) != 0)
		return (-1);
	n = 0;
	*linkp = 0;
	for (ifa = ifap; ifa != NULL; ifa = ifa->ifa_next) {
		if (strcmp(ifa->ifa_name, name) != 0 || ifa->ifa_addr == NULL)
			continue;
		if (ifa->ifa_addr->sa_family == AF_INET)
			n++;
		if (ifa->ifa_addr->sa_family == AF_LINK)
			(*linkp)++;
	}
	freeifaddrs(ifap);
	return (n);
}

static int
c3_getaddr(int s, const char *name)
{
	struct ifreq ifr;

	ifd_ifreq(&ifr, name);
	ifr.ifr_addr.sa_family = AF_INET;
	return (IFD_ERR(ioctl(s, SIOCGIFADDR, &ifr)));
}

/* In O: an epair, an inet address on its a half, then move a into J. */
static int
c3_o(void *arg)
{
	struct c3_arg *a = arg;
	struct ifd_res *r = a->r;
	struct in_aliasreq ifra;
	struct sockaddr_in *sin;
	int s;

	s = socket(AF_INET, SOCK_DGRAM, 0);
	if (s == -1)
		return (errno);
	if ((r->err[0] = ifd_epair_create(s, r->name[0], IFNAMSIZ)) != 0)
		return (0);
	memset(&ifra, 0, sizeof(ifra));
	strlcpy(ifra.ifra_name, r->name[0], sizeof(ifra.ifra_name));
	sin = &ifra.ifra_addr;
	sin->sin_len = sizeof(*sin);
	sin->sin_family = AF_INET;
	/* TEST-NET-1 (RFC 5737), never routed. */
	inet_pton(AF_INET, "192.0.2.1", &sin->sin_addr);
	sin = &ifra.ifra_mask;
	sin->sin_len = sizeof(*sin);
	sin->sin_family = AF_INET;
	inet_pton(AF_INET, "255.255.255.0", &sin->sin_addr);
	r->err[1] = IFD_ERR(ioctl(s, SIOCAIFADDR, &ifra));
	r->err[2] = c3_getaddr(s, r->name[0]);
	r->val[0] = c3_has_inet(r->name[0], &r->val[1]);
	r->err[3] = ifd_getindex(s, r->name[0], &r->val[2]);
	r->err[4] = ifd_vmove(s, SIOCSIFVNET, r->name[0], a->jid, r->name[1],
	    IFNAMSIZ);
	r->err[5] = ifd_getflags(s, r->name[0], NULL);
	return (0);
}

/* In J: the moved interface by its old name. */
static int
c3_j(void *arg)
{
	struct c3_arg *a = arg;
	struct ifd_res *r = a->r;
	int s;

	s = socket(AF_INET, SOCK_DGRAM, 0);
	if (s == -1)
		return (errno);
	r->err[6] = ifd_getindex(s, r->name[0], &r->val[3]);
	r->err[7] = c3_getaddr(s, r->name[0]);
	r->val[4] = c3_has_inet(r->name[0], &r->val[5]);
	return (0);
}

/* In O: reclaim it from J. */
static int
c3_reclaim(void *arg)
{
	struct c3_arg *a = arg;
	struct ifd_res *r = a->r;
	int s;

	s = socket(AF_INET, SOCK_DGRAM, 0);
	if (s == -1)
		return (errno);
	r->err[8] = ifd_vmove(s, SIOCSIFRVNET, r->name[0], a->jid, r->name[2],
	    IFNAMSIZ);
	r->err[9] = ifd_getindex(s, r->name[0], &r->val[6]);
	r->val[7] = c3_has_inet(r->name[0], &r->val[8]);
	return (0);
}

IFD_TC(id0_3_vmove_keeps_index_name,
    "ID0-3 (kept): SIOCSIFVNET and SIOCSIFRVNET keep the interface's "
    "index and name and flush its inet addresses");
ATF_TC_BODY(id0_3_vmove_keeps_index_name, tc)
{
	char o[MAXHOSTNAMELEN], j[MAXHOSTNAMELEN];
	struct c3_arg a;

	a.ojid = ifd_jail(NULL, "c3", 1, o, sizeof(o));
	a.jid = ifd_jail(o, "j", 0, j, sizeof(j));
	a.r = ifd_res_new();

	ifd_run(a.ojid, c3_o, &a);
	ATF_REQUIRE_EQ_MSG(0, a.r->err[0], "create: %s",
	    strerror(a.r->err[0]));
	/* Controls: the address is there and visible before the move. */
	ATF_REQUIRE_EQ_MSG(0, a.r->err[1], "SIOCAIFADDR: %s",
	    strerror(a.r->err[1]));
	ATF_REQUIRE_EQ(0, a.r->err[2]);
	ATF_REQUIRE_EQ(1, a.r->val[0]);
	ATF_REQUIRE_EQ(1, a.r->val[1]);
	ATF_REQUIRE_EQ(0, a.r->err[3]);
	ATF_REQUIRE(a.r->val[2] > 0);
	ATF_REQUIRE_EQ_MSG(0, a.r->err[4], "SIOCSIFVNET: %s",
	    strerror(a.r->err[4]));
	ATF_CHECK_STREQ(a.r->name[0], a.r->name[1]);
	ATF_CHECK_EQ(ENXIO, a.r->err[5]);

	ifd_run(a.jid, c3_j, &a);
	ATF_CHECK_EQ_MSG(0, a.r->err[6], "index in J: %s",
	    strerror(a.r->err[6]));
	ATF_CHECK_EQ_MSG(a.r->val[2], a.r->val[3], "index %d in O, %d in J",
	    a.r->val[2], a.r->val[3]);
	/* No inet address arrived with it. */
	ATF_CHECK_EQ_MSG(EADDRNOTAVAIL, a.r->err[7], "SIOCGIFADDR in J: %d",
	    a.r->err[7]);
	ATF_CHECK_EQ(0, a.r->val[4]);
	ATF_CHECK_EQ(1, a.r->val[5]);

	ifd_run(a.ojid, c3_reclaim, &a);
	ATF_CHECK_EQ_MSG(0, a.r->err[8], "SIOCSIFRVNET: %s",
	    strerror(a.r->err[8]));
	ATF_CHECK_STREQ(a.r->name[0], a.r->name[2]);
	ATF_CHECK_EQ(0, a.r->err[9]);
	ATF_CHECK_EQ(a.r->val[2], a.r->val[6]);
	ATF_CHECK_EQ(0, a.r->val[7]);
	ATF_CHECK_EQ(1, a.r->val[8]);
}

/* ------------------------------------------------------------ ID0-4 --- */

struct c4_arg {
	struct ifd_res	*r;
	int		 jid;
};

static int
c4_o(void *arg)
{
	struct c4_arg *a = arg;
	struct ifd_res *r = a->r;
	int s;

	s = socket(AF_INET, SOCK_DGRAM, 0);
	if (s == -1)
		return (errno);
	if ((r->err[0] = ifd_epair_create(s, r->name[0], IFNAMSIZ)) != 0)
		return (0);
	ifd_peer_name(r->name[0], r->name[1], IFNAMSIZ);
	r->err[1] = ifd_vmove(s, SIOCSIFVNET, r->name[1], a->jid, NULL, 0);
	r->err[2] = ifd_getflags(s, r->name[0], NULL);
	return (0);
}

static int
c4_j(void *arg)
{
	struct ifd_res *r = arg;
	int s;

	s = socket(AF_INET, SOCK_DGRAM, 0);
	if (s == -1)
		return (errno);
	r->err[3] = ifd_getflags(s, r->name[1], NULL);
	r->err[4] = ifd_destroy(s, r->name[1]);
	r->err[5] = ifd_getflags(s, r->name[1], NULL);
	return (0);
}

static int
c4_o_after(void *arg)
{
	struct ifd_res *r = arg;
	int s;

	s = socket(AF_INET, SOCK_DGRAM, 0);
	if (s == -1)
		return (errno);
	r->err[6] = ifd_getflags(s, r->name[0], NULL);
	return (0);
}

IFD_TC(id0_4_epair_half_destroyed_in_jail,
    "ID0-4 (kept): SIOCIFDESTROY of an epair half loaned to a vnet jail, "
    "issued in the jail, destroys the half left in the host stack");
ATF_TC_BODY(id0_4_epair_half_destroyed_in_jail, tc)
{
	char o[MAXHOSTNAMELEN], j[MAXHOSTNAMELEN];
	struct c4_arg a;
	int ojid, rs;

	ojid = ifd_jail(NULL, "c4", 1, o, sizeof(o));
	a.jid = ifd_jail(o, "j", 0, j, sizeof(j));
	a.r = ifd_res_new();
	rs = ifd_jail_socket(ojid, PF_ROUTE, SOCK_RAW, AF_UNSPEC);

	ifd_run(ojid, c4_o, &a);
	ATF_REQUIRE_EQ_MSG(0, a.r->err[0], "create: %s",
	    strerror(a.r->err[0]));
	ATF_REQUIRE_EQ_MSG(0, a.r->err[1], "SIOCSIFVNET: %s",
	    strerror(a.r->err[1]));
	ATF_REQUIRE_EQ(0, a.r->err[2]);

	ifd_run(a.jid, c4_j, a.r);
	ATF_REQUIRE_EQ(0, a.r->err[3]);
	ATF_REQUIRE_EQ_MSG(0, a.r->err[4], "SIOCIFDESTROY in J: %s",
	    strerror(a.r->err[4]));
	ATF_CHECK_EQ(ENXIO, a.r->err[5]);
	/* O's half departs from O's stack ... */
	ifd_rts_announce(rs, a.r->name[0], IFAN_DEPARTURE, NULL);
	/* ... and is gone by name there. */
	ifd_run(ojid, c4_o_after, a.r);
	ATF_CHECK_EQ(ENXIO, a.r->err[6]);
	close(rs);
}

/* ------------------------------------------------------------ ID0-5 --- */

static int
c5_o(void *arg)
{
	struct ifd_res *r = arg;
	int idx, mtu, s;

	s = socket(AF_INET, SOCK_DGRAM, 0);
	if (s == -1)
		return (errno);
	if ((r->err[0] = ifd_epair_create(s, r->name[0], IFNAMSIZ)) != 0)
		return (0);
	r->err[1] = ifd_getflags(s, r->name[0], NULL);
	r->err[2] = ifd_getindex(s, r->name[0], &idx);
	r->err[3] = ifd_destroy(s, r->name[0]);
	r->err[4] = ifd_getflags(s, r->name[0], NULL);
	r->err[5] = ifd_getindex(s, r->name[0], &idx);
	r->err[6] = ifd_getmtu(s, r->name[0], &mtu);
	r->err[7] = ifd_setmtu(s, r->name[0], IFD_MTU);
	r->err[8] = ifd_destroy(s, r->name[0]);
	r->val[0] = (int)if_nametoindex(r->name[0]);
	return (0);
}

IFD_TC(id0_5_name_ioctl_destroyed,
    "ID0-5 (kept): a name ioctl on a destroyed interface is ENXIO");
ATF_TC_BODY(id0_5_name_ioctl_destroyed, tc)
{
	char o[MAXHOSTNAMELEN];
	struct ifd_res *r;
	int ojid;

	ojid = ifd_jail(NULL, "c5", 0, o, sizeof(o));
	r = ifd_res_new();
	ifd_run(ojid, c5_o, r);
	ATF_REQUIRE_EQ_MSG(0, r->err[0], "create: %s", strerror(r->err[0]));
	/* Controls: the name works while the interface exists. */
	ATF_REQUIRE_EQ(0, r->err[1]);
	ATF_REQUIRE_EQ(0, r->err[2]);
	ATF_REQUIRE_EQ_MSG(0, r->err[3], "destroy: %s", strerror(r->err[3]));
	ATF_CHECK_EQ(ENXIO, r->err[4]);
	ATF_CHECK_EQ(ENXIO, r->err[5]);
	ATF_CHECK_EQ(ENXIO, r->err[6]);
	ATF_CHECK_EQ(ENXIO, r->err[7]);
	ATF_CHECK_EQ(ENXIO, r->err[8]);
	ATF_CHECK_EQ(0, r->val[0]);
}

/* ------------------------------------------------------------ ID0-8 --- */

struct c8_arg {
	struct ifd_res	*r;
	int		 jid;
	int		 ready[2];	/* J process -> parent */
	int		 go[2];		/* parent -> J process */
};

static int
c8_o(void *arg)
{
	struct c8_arg *a = arg;
	struct ifd_res *r = a->r;
	int s;

	s = socket(AF_INET, SOCK_DGRAM, 0);
	if (s == -1)
		return (errno);
	if ((r->err[0] = ifd_epair_create(s, r->name[0], IFNAMSIZ)) != 0)
		return (0);
	r->err[1] = ifd_vmove(s, SIOCSIFVNET, r->name[0], a->jid, NULL, 0);
	return (0);
}

/*
 * A process in J with a socket made while the interface is in J: a name
 * ioctl works; after the host reclaims the interface, the same socket's
 * name ioctl is ENXIO.
 */
static int
c8_jproc(void *arg)
{
	struct c8_arg *a = arg;
	struct ifd_res *r = a->r;
	char c;
	int s;

	close(a->ready[0]);
	close(a->go[1]);
	s = socket(AF_INET, SOCK_DGRAM, 0);
	if (s == -1)
		return (errno);
	r->err[2] = ifd_getflags(s, r->name[0], NULL);
	if (write(a->ready[1], "r", 1) != 1)
		return (121);
	if (read(a->go[0], &c, 1) != 1)
		return (122);
	r->err[4] = ifd_getflags(s, r->name[0], NULL);
	r->err[5] = ifd_setmtu(s, r->name[0], IFD_MTU);
	r->err[6] = ifd_getindex(s, r->name[0], &r->val[0]);
	return (0);
}

static int
c8_reclaim(void *arg)
{
	struct c8_arg *a = arg;
	int s;

	s = socket(AF_INET, SOCK_DGRAM, 0);
	if (s == -1)
		return (errno);
	a->r->err[3] = ifd_vmove(s, SIOCSIFRVNET, a->r->name[0], a->jid, NULL,
	    0);
	a->r->err[7] = ifd_getflags(s, a->r->name[0], NULL);
	return (0);
}

IFD_TC(id0_8_reclaimed_name_ioctl,
    "ID0-8 (kept; H1's model): an interface loaned to a vnet jail and "
    "reclaimed by the host: a jailed process's name ioctl on it is ENXIO");
ATF_TC_BODY(id0_8_reclaimed_name_ioctl, tc)
{
	char o[MAXHOSTNAMELEN], j[MAXHOSTNAMELEN];
	struct c8_arg a;
	pid_t jp;
	int ojid, status;
	char c;

	ojid = ifd_jail(NULL, "c8", 1, o, sizeof(o));
	a.jid = ifd_jail(o, "j", 0, j, sizeof(j));
	a.r = ifd_res_new();
	ifd_run(ojid, c8_o, &a);
	ATF_REQUIRE_EQ_MSG(0, a.r->err[0], "create: %s",
	    strerror(a.r->err[0]));
	ATF_REQUIRE_EQ_MSG(0, a.r->err[1], "SIOCSIFVNET: %s",
	    strerror(a.r->err[1]));

	ATF_REQUIRE(pipe(a.ready) == 0);
	ATF_REQUIRE(pipe(a.go) == 0);
	jp = ifd_spawn(a.jid, c8_jproc, &a);
	close(a.ready[1]);
	close(a.go[0]);
	ATF_REQUIRE_EQ_MSG(1, read(a.ready[0], &c, 1),
	    "J process ended before its first ioctl");
	ATF_REQUIRE_EQ_MSG(0, a.r->err[2], "name ioctl in J before: %s",
	    strerror(a.r->err[2]));

	ifd_run(ojid, c8_reclaim, &a);
	ATF_REQUIRE_EQ_MSG(0, a.r->err[3], "SIOCSIFRVNET: %s",
	    strerror(a.r->err[3]));
	/* Control: the interface lives on, in O. */
	ATF_REQUIRE_EQ(0, a.r->err[7]);

	ATF_REQUIRE_EQ(1, write(a.go[1], "g", 1));
	status = ifd_wait(jp);
	ATF_REQUIRE_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "J process: status %#x", status);
	ATF_CHECK_EQ(ENXIO, a.r->err[4]);
	ATF_CHECK_EQ(ENXIO, a.r->err[5]);
	ATF_CHECK_EQ(ENXIO, a.r->err[6]);
}

/* ------------------------------------------------------------ ID0-9 --- */

static int
c9_create(void *arg)
{
	struct ifd_res *r = arg;
	int s;

	s = socket(AF_INET, SOCK_DGRAM, 0);
	if (s == -1)
		return (errno);
	r->err[0] = ifd_epair_create(s, r->name[0], IFNAMSIZ);
	return (0);
}

/*
 * dhclient's sandboxed side (sbin/dhclient: bpf.c if_register_receive,
 * dispatch.c interface_status, interface_link_status, interface_set_mtu_*):
 * a socket limited to SIOCGIFFLAGS and SIOCGIFMEDIA, capability mode, and
 * SIOCGIFMTU on an unlimited socket.
 */
static int
c9_reads(void *arg)
{
	static const unsigned long cmds[] = { SIOCGIFFLAGS, SIOCGIFMEDIA };
	struct ifd_res *r = arg;
	struct ifmediareq ifmr;
	u_int mode;
	int ls, s;

	ls = socket(AF_INET, SOCK_DGRAM, 0);
	s = socket(AF_INET, SOCK_DGRAM, 0);
	if (ls == -1 || s == -1)
		return (errno);
	if (cap_ioctls_limit(ls, cmds, nitems(cmds)) != 0)
		return (errno);
	if (cap_enter() != 0)
		return (errno);
	r->val[0] = cap_getmode(&mode) == 0 ? (int)mode : -1;
	r->err[1] = IFD_ERR(open("/", O_RDONLY));
	r->err[2] = ifd_getflags(ls, r->name[0], NULL);
	memset(&ifmr, 0, sizeof(ifmr));
	strlcpy(ifmr.ifm_name, r->name[0], sizeof(ifmr.ifm_name));
	r->err[3] = IFD_ERR(ioctl(ls, SIOCGIFMEDIA, &ifmr));
	r->val[1] = ifmr.ifm_status;
	r->err[4] = ifd_getmtu(s, r->name[0], &r->val[2]);
	/* Control: the limit is in force on ls. */
	r->err[5] = ifd_getmtu(ls, r->name[0], &r->val[3]);
	return (0);
}

IFD_TC(id0_9_capmode_reads,
    "ID0-9 (kept by ID3): in capability mode, on UDP sockets, "
    "SIOCGIFFLAGS, SIOCGIFMEDIA (an epair driver read) and SIOCGIFMTU "
    "succeed: dhclient's three");
ATF_TC_BODY(id0_9_capmode_reads, tc)
{
	char o[MAXHOSTNAMELEN];
	struct ifd_res *r;
	int ojid;

	ojid = ifd_jail(NULL, "c9", 0, o, sizeof(o));
	r = ifd_res_new();
	ifd_run(ojid, c9_create, r);
	ATF_REQUIRE_EQ_MSG(0, r->err[0], "create: %s", strerror(r->err[0]));
	ifd_run(ojid, c9_reads, r);
	ATF_REQUIRE_EQ(1, r->val[0]);
	ATF_REQUIRE_EQ(ECAPMODE, r->err[1]);
	ATF_CHECK_EQ_MSG(0, r->err[2], "SIOCGIFFLAGS: %s",
	    strerror(r->err[2]));
	ATF_CHECK_EQ_MSG(0, r->err[3], "SIOCGIFMEDIA: %s",
	    strerror(r->err[3]));
	ATF_CHECK_MSG((r->val[1] & IFM_AVALID) != 0,
	    "ifm_status %#x has no IFM_AVALID", r->val[1]);
	ATF_CHECK_EQ_MSG(0, r->err[4], "SIOCGIFMTU: %s",
	    strerror(r->err[4]));
	ATF_CHECK(r->val[2] > 0);
	ATF_CHECK_EQ_MSG(ENOTCAPABLE, r->err[5],
	    "SIOCGIFMTU on the limited socket: %d", r->err[5]);
}

/* ----------------------------------------------------------- ID0-11 --- */

struct c11_arg {
	struct ifd_res	*r;
	int		 ajid, bjid, cjid;
};

/* In A: an interface of A's own, moved to sibling B, then to child C. */
static int
c11_a(void *arg)
{
	struct c11_arg *a = arg;
	struct ifd_res *r = a->r;
	int s;

	s = socket(AF_INET, SOCK_DGRAM, 0);
	if (s == -1)
		return (errno);
	if ((r->err[0] = ifd_epair_create(s, r->name[0], IFNAMSIZ)) != 0)
		return (0);
	r->err[1] = ifd_vmove(s, SIOCSIFVNET, r->name[0], a->bjid, NULL, 0);
	r->err[2] = ifd_getflags(s, r->name[0], NULL);
	r->err[3] = ifd_vmove(s, SIOCSIFVNET, r->name[0], a->cjid, NULL, 0);
	r->err[4] = ifd_getflags(s, r->name[0], NULL);
	return (0);
}

/* In O: B is O's child, so O can move into it. */
static int
c11_o(void *arg)
{
	struct c11_arg *a = arg;
	struct ifd_res *r = a->r;
	int s;

	s = socket(AF_INET, SOCK_DGRAM, 0);
	if (s == -1)
		return (errno);
	if ((r->err[5] = ifd_epair_create(s, r->name[1], IFNAMSIZ)) != 0)
		return (0);
	r->err[6] = ifd_vmove(s, SIOCSIFVNET, r->name[1], a->bjid, NULL, 0);
	return (0);
}

IFD_TC(id0_11_vnet_to_sibling,
    "ID0-11 (kept): SIOCSIFVNET from vnet jail A to its sibling B is "
    "ENXIO (prison_find_child does not find B); A's own child and O's "
    "move into B succeed");
ATF_TC_BODY(id0_11_vnet_to_sibling, tc)
{
	char o[MAXHOSTNAMELEN], an[MAXHOSTNAMELEN], bn[MAXHOSTNAMELEN];
	char cn[MAXHOSTNAMELEN];
	struct c11_arg a;
	int ojid;

	ojid = ifd_jail(NULL, "c11", 2, o, sizeof(o));
	a.ajid = ifd_jail(o, "a", 1, an, sizeof(an));
	a.bjid = ifd_jail(o, "b", 0, bn, sizeof(bn));
	a.cjid = ifd_jail(an, "c", 0, cn, sizeof(cn));
	a.r = ifd_res_new();

	ifd_run(a.ajid, c11_a, &a);
	ATF_REQUIRE_EQ_MSG(0, a.r->err[0], "create in A: %s",
	    strerror(a.r->err[0]));
	ATF_CHECK_EQ_MSG(ENXIO, a.r->err[1], "SIOCSIFVNET to sibling: %d",
	    a.r->err[1]);
	/* The ENXIO is the jail's, not the interface's: it is still in A. */
	ATF_CHECK_EQ(0, a.r->err[2]);
	/* Control: privilege suffices for a jail A can see. */
	ATF_CHECK_EQ_MSG(0, a.r->err[3], "SIOCSIFVNET to A's child: %s",
	    strerror(a.r->err[3]));
	ATF_CHECK_EQ(ENXIO, a.r->err[4]);

	ifd_run(ojid, c11_o, &a);
	ATF_REQUIRE_EQ(0, a.r->err[5]);
	ATF_CHECK_EQ_MSG(0, a.r->err[6], "SIOCSIFVNET from O to B: %s",
	    strerror(a.r->err[6]));
}

/* A socket's VNET may differ from the caller's when passed from a jail. */
struct foreign_move_arg {
	struct ifd_res *r;
	int foreign, jid;
};

static int
foreign_move_loan(void *arg)
{
	struct foreign_move_arg *a = arg;
	struct ifd_res *r = a->r;
	int s;

	s = socket(AF_INET, SOCK_DGRAM, 0);
	if (s == -1)
		return (errno);
	r->err[0] = ifd_epair_create(s, r->name[0], IFNAMSIZ);
	if (r->err[0] == 0) {
		ifd_peer_name(r->name[0], r->name[1], IFNAMSIZ);
		r->err[1] = ifd_vmove(a->foreign, SIOCSIFVNET, r->name[1],
		    a->jid, NULL, 0);
		r->err[2] = ifd_getflags(s, r->name[1], NULL);
	}
	close(s);
	return (0);
}

static int
foreign_move_in_child(void *arg)
{
	struct foreign_move_arg *a = arg;
	int s;

	s = socket(AF_INET, SOCK_DGRAM, 0);
	if (s == -1)
		return (errno);
	a->r->err[3] = ifd_getflags(s, a->r->name[1], NULL);
	close(s);
	return (0);
}

static int
foreign_move_reclaim(void *arg)
{
	struct foreign_move_arg *a = arg;
	int s;

	s = socket(AF_INET, SOCK_DGRAM, 0);
	if (s == -1)
		return (errno);
	a->r->err[4] = ifd_vmove(a->foreign, SIOCSIFRVNET,
	    a->r->name[1], a->jid, NULL, 0);
	a->r->err[5] = ifd_getflags(s, a->r->name[1], NULL);
	close(s);
	return (0);
}

IFD_TC(foreign_socket_vnet_move,
    "loan and reclaim use the caller's VNET even on a child VNET socket");
ATF_TC_BODY(foreign_socket_vnet_move, tc)
{
	char o[MAXHOSTNAMELEN], j[MAXHOSTNAMELEN];
	struct foreign_move_arg a;
	int ojid;

	ojid = ifd_jail(NULL, "foreign", 1, o, sizeof(o));
	a.jid = ifd_jail(o, "j", 0, j, sizeof(j));
	a.r = ifd_res_new();
	a.foreign = ifd_jail_socket(a.jid, AF_INET, SOCK_DGRAM, 0);
	ifd_run(ojid, foreign_move_loan, &a);
	ATF_REQUIRE_EQ_MSG(0, a.r->err[0], "create epair: %d", a.r->err[0]);
	ATF_REQUIRE_EQ_MSG(0, a.r->err[1], "loan: %d", a.r->err[1]);
	ATF_CHECK_EQ(ENXIO, a.r->err[2]);
	ifd_run(a.jid, foreign_move_in_child, &a);
	ATF_CHECK_EQ(0, a.r->err[3]);
	ifd_run(ojid, foreign_move_reclaim, &a);
	ATF_REQUIRE_EQ_MSG(0, a.r->err[4], "reclaim: %d", a.r->err[4]);
	ATF_CHECK_EQ(0, a.r->err[5]);
	ifd_run(a.jid, foreign_move_in_child, &a);
	ATF_CHECK_EQ(ENXIO, a.r->err[3]);
	close(a.foreign);
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, foreign_socket_vnet_move);
	ATF_TP_ADD_TC(tp, id0_1_capmode_name_changes);
	ATF_TP_ADD_TC(tp, id0_3_vmove_keeps_index_name);
	ATF_TP_ADD_TC(tp, id0_4_epair_half_destroyed_in_jail);
	ATF_TP_ADD_TC(tp, id0_5_name_ioctl_destroyed);
	ATF_TP_ADD_TC(tp, id0_8_reclaimed_name_ioctl);
	ATF_TP_ADD_TC(tp, id0_9_capmode_reads);
	ATF_TP_ADD_TC(tp, id0_11_vnet_to_sibling);
	return (atf_no_error());
}
