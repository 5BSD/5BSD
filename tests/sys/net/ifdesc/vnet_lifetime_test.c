/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * Baseline for VNET descriptor work: a socket exported from a child VNET
 * keeps its dying jail and loaned interface alive until the socket closes.
 * Interfaces and jails are confined to the test's parent VNET.
 */
#include <sys/event.h>
#include <sys/poll.h>
#include <sys/time.h>

#include <arpa/inet.h>

#include "ifdesc_test.h"

struct lifetime_args {
	struct ifd_res *r;
	int child_jid;
};

static int
create_owned_child(const char *parent, char *name, size_t size, int *jdp)
{
	struct iovec iov[12];
	int childmax, jid, n, vnet;

	ATF_REQUIRE((size_t)snprintf(name, size, "%s.child", parent) < size);
	ifd_made(name);
	vnet = JAIL_SYS_NEW;
	childmax = 0;
	*jdp = -1;
	n = 0;
#define ITEM(p, l) do { iov[n].iov_base = __DECONST(void *, (p)); \
    iov[n++].iov_len = (l); } while (0)
	ITEM("name", sizeof("name"));
	ITEM(name, strlen(name) + 1);
	ITEM("path", sizeof("path"));
	ITEM("/", sizeof("/"));
	ITEM("persist", sizeof("persist"));
	ITEM(NULL, 0);
	ITEM("vnet", sizeof("vnet"));
	ITEM(&vnet, sizeof(vnet));
	ITEM("children.max", sizeof("children.max"));
	ITEM(&childmax, sizeof(childmax));
	ITEM("desc", sizeof("desc"));
	ITEM(jdp, sizeof(*jdp));
#undef ITEM
	jid = jail_set(iov, n, JAIL_CREATE | JAIL_OWN_DESC);
	ATF_REQUIRE_MSG(jid > 0 && *jdp >= 0, "owned jail: %s", strerror(errno));
	return (jid);
}

static int
get_jaildesc(const char *name)
{
	struct iovec iov[4];
	int fd;

	fd = -1;
	iov[0].iov_base = __DECONST(char *, "name");
	iov[0].iov_len = sizeof("name");
	iov[1].iov_base = __DECONST(char *, name);
	iov[1].iov_len = strlen(name) + 1;
	iov[2].iov_base = __DECONST(char *, "desc");
	iov[2].iov_len = sizeof("desc");
	iov[3].iov_base = &fd;
	iov[3].iov_len = sizeof(fd);
	ATF_REQUIRE_MSG(jail_get(iov, nitems(iov), JAIL_GET_DESC) >= 0,
	    "jail_get descriptor: %s", strerror(errno));
	ATF_REQUIRE(fd >= 0);
	return (fd);
}

static int
loan_peer(void *arg)
{
	struct lifetime_args *a = arg;
	struct ifd_res *r = a->r;
	int s;

	s = socket(AF_INET, SOCK_DGRAM, 0);
	if (s < 0)
		return (errno);
	r->err[0] = ifd_epair_create(s, r->name[0], sizeof(r->name[0]));
	if (r->err[0] == 0) {
		ifd_peer_name(r->name[0], r->name[1], sizeof(r->name[1]));
		r->val[0] = if_nametoindex(r->name[1]);
		r->err[1] = ifd_vmove(s, SIOCSIFVNET, r->name[1],
		    a->child_jid, NULL, 0);
	}
	close(s);
	return (0);
}

static int
parent_lookup(void *arg)
{
	struct lifetime_args *a = arg;

	a->r->val[1] = if_nametoindex(a->r->name[1]);
	return (0);
}

/* Configure a private loopback address only in the test's child VNET. */
static int
child_loopback(void *arg)
{
	struct lifetime_args *a = arg;
	struct ifaliasreq ifra;
	struct ifreq ifr;
	struct sockaddr_in *sin;
	int s;

	s = socket(AF_INET, SOCK_DGRAM, 0);
	if (s < 0)
		return (errno);
	memset(&ifra, 0, sizeof(ifra));
	strlcpy(ifra.ifra_name, "lo0", sizeof(ifra.ifra_name));
	sin = (struct sockaddr_in *)&ifra.ifra_addr;
	sin->sin_len = sizeof(*sin);
	sin->sin_family = AF_INET;
	if (inet_pton(AF_INET, "192.0.2.252", &sin->sin_addr) != 1)
		return (EINVAL);
	sin = (struct sockaddr_in *)&ifra.ifra_mask;
	sin->sin_len = sizeof(*sin);
	sin->sin_family = AF_INET;
	sin->sin_addr.s_addr = INADDR_BROADCAST;
	a->r->err[2] = IFD_ERR(ioctl(s, SIOCAIFADDR, &ifra));
	ifd_ifreq(&ifr, "lo0");
	if (ioctl(s, SIOCGIFFLAGS, &ifr) == 0) {
		ifr.ifr_flags |= IFF_UP;
		a->r->err[3] = IFD_ERR(ioctl(s, SIOCSIFFLAGS, &ifr));
	} else
		a->r->err[3] = errno;
	close(s);
	return (0);
}

IFD_TC(socket_holds_dying_vnet,
    "A socket holds a removed child VNET and its loaned peer until close");
ATF_TC_BODY(socket_holds_dying_vnet, tc)
{
	struct lifetime_args a;
	struct kevent ev;
	struct iovec dying[2];
	struct pollfd pfd;
	struct sockaddr_in addr;
	char parent[MAXHOSTNAMELEN], child[MAXHOSTNAMELEN];
	char sent, received;
	socklen_t addrlen;
	int ojid, owner, observer, kq, rs, child_socket, index;

	ojid = ifd_jail(NULL, "vnetlife", 1, parent, sizeof(parent));
	a.child_jid = create_owned_child(parent, child, sizeof(child), &owner);
	a.r = ifd_res_new();
	ifd_run(ojid, loan_peer, &a);
	ATF_REQUIRE_EQ_MSG(0, a.r->err[0], "epair: %s", strerror(a.r->err[0]));
	ATF_REQUIRE(a.r->val[0] > 0);
	ATF_REQUIRE_EQ_MSG(0, a.r->err[1], "move: %s", strerror(a.r->err[1]));
	ifd_run(a.child_jid, child_loopback, &a);
	ATF_REQUIRE_EQ_MSG(0, a.r->err[2], "loopback address: %s",
	    strerror(a.r->err[2]));
	ATF_REQUIRE_EQ_MSG(0, a.r->err[3], "loopback up: %s",
	    strerror(a.r->err[3]));

	/* The route socket is opened after the loan, before any return. */
	rs = ifd_jail_socket(ojid, PF_ROUTE, SOCK_RAW, AF_UNSPEC);
	child_socket = ifd_jail_socket(a.child_jid, AF_INET, SOCK_DGRAM, 0);
	memset(&addr, 0, sizeof(addr));
	addr.sin_len = sizeof(addr);
	addr.sin_family = AF_INET;
	ATF_REQUIRE_EQ(1, inet_pton(AF_INET, "192.0.2.252", &addr.sin_addr));
	ATF_REQUIRE_EQ_MSG(0, bind(child_socket, (struct sockaddr *)&addr,
	    sizeof(addr)), "bind child loopback: %s", strerror(errno));
	observer = get_jaildesc(child);
	kq = kqueue();
	ATF_REQUIRE(kq >= 0);
	EV_SET(&ev, observer, EVFILT_JAILDESC, EV_ADD | EV_CLEAR,
	    NOTE_JAIL_REMOVE, 0, NULL);
	ATF_REQUIRE_EQ(0, kevent(kq, &ev, 1, NULL, 0, NULL));
	ATF_REQUIRE_EQ(0, close(owner));
	ATF_REQUIRE_EQ(1, kevent(kq, NULL, 0, &ev, 1, NULL));
	ATF_REQUIRE((ev.fflags & NOTE_JAIL_REMOVE) != 0);
	close(kq);
	close(observer);

	/* Removal happened, yet the socket keeps the peer in the child. */
	dying[0].iov_base = __DECONST(char *, "name");
	dying[0].iov_len = sizeof("name");
	dying[1].iov_base = child;
	dying[1].iov_len = sizeof(child);
	ATF_CHECK_EQ(a.child_jid, jail_get(dying, nitems(dying), JAIL_DYING));
	addrlen = sizeof(addr);
	ATF_REQUIRE_EQ(0, getsockname(child_socket, (struct sockaddr *)&addr,
	    &addrlen));
	sent = 'v';
	ATF_REQUIRE_EQ(1, sendto(child_socket, &sent, 1, 0,
	    (struct sockaddr *)&addr, addrlen));
	pfd.fd = child_socket;
	pfd.events = POLLIN;
	pfd.revents = 0;
	ATF_REQUIRE_EQ_MSG(1, poll(&pfd, 1, 20000),
	    "child VNET did not deliver the loopback datagram");
	ATF_REQUIRE((pfd.revents & POLLIN) != 0);
	ATF_REQUIRE_EQ(1, recv(child_socket, &received, 1, 0));
	ATF_CHECK_EQ(sent, received);
	ifd_run(ojid, parent_lookup, &a);
	ATF_CHECK_EQ_MSG(0, a.r->val[1], "peer returned before socket close");
	ATF_REQUIRE_EQ(0, close(child_socket));
	ifd_rts_announce(rs, a.r->name[1], IFAN_ARRIVAL, &index);
	ATF_CHECK_EQ(a.r->val[0], index);
	close(rs);
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, socket_holds_dying_vnet);
	return (atf_no_error());
}
