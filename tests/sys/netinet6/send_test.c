/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

/*
 * SeND (send(4)): what a sendto(2) on the SeND socket does with the
 * interface and the direction it names.
 *
 * Each case runs in its own vnet jail (allow.raw_sockets): a SeND socket
 * takes the neighbour discovery input of its vnet while it is open.
 */

#include <sys/param.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/ip6.h>
#include <netinet/icmp6.h>
#include <arpa/inet.h>

/* <netinet6/send.h> declares a kernel hook with these types. */
struct ifnet;
struct mbuf;
#include <netinet6/send.h>

#include <errno.h>
#include <string.h>
#include <unistd.h>

#include <atf-c.h>

/* An interface index that no vnet jail of a test has. */
#define	SEND_NO_IFINDEX	0xffff

static int
send_socket(void)
{
	int s;

	s = socket(PF_INET6, SOCK_RAW, IPPROTO_SEND);
	ATF_REQUIRE_MSG(s >= 0, "socket(IPPROTO_SEND): %s", strerror(errno));
	return (s);
}

/* Bring lo0 of the jail up, so that a packet sent out of it is taken. */
static u_int
lo0_up(void)
{
	struct ifreq ifr;
	u_int idx;
	int s;

	idx = if_nametoindex("lo0");
	ATF_REQUIRE_MSG(idx != 0, "if_nametoindex(lo0): %s", strerror(errno));
	s = socket(AF_INET6, SOCK_DGRAM, 0);
	ATF_REQUIRE_MSG(s >= 0, "socket: %s", strerror(errno));
	memset(&ifr, 0, sizeof(ifr));
	strlcpy(ifr.ifr_name, "lo0", sizeof(ifr.ifr_name));
	ATF_REQUIRE_MSG(ioctl(s, SIOCGIFFLAGS, &ifr) == 0,
	    "SIOCGIFFLAGS: %s", strerror(errno));
	ifr.ifr_flags |= IFF_UP;
	ATF_REQUIRE_MSG(ioctl(s, SIOCSIFFLAGS, &ifr) == 0,
	    "SIOCSIFFLAGS: %s", strerror(errno));
	close(s);
	return (idx);
}

/*
 * Send an IPv6 packet from ::1 to dst that carries an ICMPv6 header of the
 * given type (or no next header when type is -1), with the given direction
 * and interface index.  Returns 0 or the errno of sendto(2).
 */
static int
send_packet_to(int s, int direction, u_int ifidx, int type,
    const struct in6_addr *dst)
{
	struct {
		struct ip6_hdr		ip6;
		struct icmp6_hdr	icmp6;
	} __packed pkt;
	struct sockaddr_send ss;
	size_t len;

	memset(&pkt, 0, sizeof(pkt));
	pkt.ip6.ip6_vfc = IPV6_VERSION;
	pkt.ip6.ip6_hlim = 255;
	pkt.ip6.ip6_src = in6addr_loopback;
	pkt.ip6.ip6_dst = *dst;
	if (type < 0) {
		pkt.ip6.ip6_nxt = IPPROTO_NONE;
		pkt.ip6.ip6_plen = 0;
		len = sizeof(pkt.ip6);
	} else {
		pkt.ip6.ip6_nxt = IPPROTO_ICMPV6;
		pkt.ip6.ip6_plen = htons(sizeof(pkt.icmp6));
		pkt.icmp6.icmp6_type = type;
		len = sizeof(pkt);
	}

	memset(&ss, 0, sizeof(ss));
	ss.send_len = sizeof(ss);
	ss.send_family = AF_INET6;
	ss.send_direction = direction;
	ss.send_ifidx = ifidx;
	if (sendto(s, &pkt, len, 0, (struct sockaddr *)&ss, sizeof(ss)) < 0)
		return (errno);
	return (0);
}

/* The same, to ::1. */
static int
send_packet(int s, int direction, u_int ifidx, int type)
{

	return (send_packet_to(s, direction, ifidx, type, &in6addr_loopback));
}

#define	SEND_TC_HEAD(name, descr)					\
ATF_TC(name);								\
ATF_TC_HEAD(name, tc)							\
{									\
	atf_tc_set_md_var(tc, "descr", descr);				\
	atf_tc_set_md_var(tc, "require.user", "root");			\
	atf_tc_set_md_var(tc, "require.kmods", "send");			\
}

/*
 * The interface lookup and the output routine run in the network epoch.
 * Before, sendto(2) looked the interface up outside it: an INVARIANTS kernel
 * panicked in ifnet_byindex() (NET_EPOCH_ASSERT), another kernel could use
 * an interface being freed.
 */
SEND_TC_HEAD(send_out, "SND_OUT on lo0 sends the packet")
ATF_TC_BODY(send_out, tc)
{
	u_int idx;
	int s;

	idx = lo0_up();
	s = send_socket();
	ATF_CHECK_EQ_MSG(send_packet(s, SND_OUT, idx, -1), 0,
	    "SND_OUT on lo0 failed");
	close(s);
}

/*
 * SND_OUT of a unicast packet on an Ethernet interface: ether_output()
 * resolves the destination with nd6_resolve(), which asserts the network
 * epoch.  The send must run in the epoch as a whole, not only its interface
 * lookup: lo0 (send_out) asserts nothing on output.  The destination has no
 * neighbour entry, so the packet waits for resolution (0) or the output
 * fails (ENOENT, send(4)); neither is a panic.
 */
SEND_TC_HEAD(send_out_ether, "SND_OUT of a unicast packet on an epair runs nd6_resolve() in the epoch")
ATF_TC_BODY(send_out_ether, tc)
{
	struct in6_addr dst;
	struct ifreq ifr;
	u_int idx;
	int rc, s, sd;

	sd = socket(AF_INET6, SOCK_DGRAM, 0);
	ATF_REQUIRE_MSG(sd >= 0, "socket: %s", strerror(errno));
	memset(&ifr, 0, sizeof(ifr));
	strlcpy(ifr.ifr_name, "epair", sizeof(ifr.ifr_name));
	ATF_REQUIRE_MSG(ioctl(sd, SIOCIFCREATE2, &ifr) == 0,
	    "SIOCIFCREATE2 epair: %s", strerror(errno));
	ATF_REQUIRE_MSG(ioctl(sd, SIOCGIFFLAGS, &ifr) == 0,
	    "SIOCGIFFLAGS %s: %s", ifr.ifr_name, strerror(errno));
	ifr.ifr_flags |= IFF_UP;
	ATF_REQUIRE_MSG(ioctl(sd, SIOCSIFFLAGS, &ifr) == 0,
	    "SIOCSIFFLAGS %s: %s", ifr.ifr_name, strerror(errno));
	idx = if_nametoindex(ifr.ifr_name);
	ATF_REQUIRE_MSG(idx != 0, "if_nametoindex(%s): %s", ifr.ifr_name,
	    strerror(errno));
	ATF_REQUIRE(inet_pton(AF_INET6, "2001:db8::1", &dst) == 1);

	s = send_socket();
	rc = send_packet_to(s, SND_OUT, idx, -1, &dst);
	ATF_CHECK_MSG(rc == 0 || rc == ENOENT,
	    "SND_OUT on %s: %d, expected 0 or ENOENT", ifr.ifr_name, rc);
	close(s);
	/* The jail's vnet goes with the case and takes the pair with it. */
	(void)ioctl(sd, SIOCIFDESTROY, &ifr);
	close(sd);
}

/*
 * SND_IN hands the packet to the ICMPv6 input routine of its type; a type
 * that is not neighbour discovery is ENOSYS.  The input routine runs in the
 * network epoch, which sendto(2) now enters for the whole send.
 */
SEND_TC_HEAD(send_in_not_nd, "SND_IN of an ICMPv6 type other than ND is ENOSYS")
ATF_TC_BODY(send_in_not_nd, tc)
{
	u_int idx;
	int s;

	idx = lo0_up();
	s = send_socket();
	ATF_CHECK_EQ_MSG(send_packet(s, SND_IN, idx, ICMP6_ECHO_REQUEST),
	    ENOSYS, "SND_IN of an echo request was not ENOSYS");
	close(s);
}

/* An index without an interface is ENETUNREACH, and leaves the epoch. */
SEND_TC_HEAD(send_no_interface, "An unknown interface index is ENETUNREACH")
ATF_TC_BODY(send_no_interface, tc)
{
	int s;

	s = send_socket();
	ATF_CHECK_EQ_MSG(send_packet(s, SND_OUT, SEND_NO_IFINDEX, -1),
	    ENETUNREACH, "unknown interface index was not ENETUNREACH");
	/* The socket still works: nothing was left held. */
	ATF_CHECK_EQ_MSG(send_packet(s, SND_OUT, lo0_up(), -1), 0,
	    "SND_OUT on lo0 failed after ENETUNREACH");
	close(s);
}

/*
 * A direction that is neither SND_IN nor SND_OUT is EINVAL.  Before, it
 * reached the panic() at the end of send_output() on every kernel.
 */
SEND_TC_HEAD(send_bad_direction, "A direction other than SND_IN/SND_OUT is EINVAL")
ATF_TC_BODY(send_bad_direction, tc)
{
	u_int idx;
	int s;

	idx = lo0_up();
	s = send_socket();
	ATF_CHECK_EQ_MSG(send_packet(s, SND_IN + 1, idx, -1), EINVAL,
	    "direction 2 was not EINVAL");
	ATF_CHECK_EQ_MSG(send_packet(s, -1, idx, -1), EINVAL,
	    "direction -1 was not EINVAL");
	close(s);
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, send_out);
	ATF_TP_ADD_TC(tp, send_out_ether);
	ATF_TP_ADD_TC(tp, send_in_not_nd);
	ATF_TP_ADD_TC(tp, send_no_interface);
	ATF_TP_ADD_TC(tp, send_bad_direction);

	return (atf_no_error());
}
