/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * NS0 baseline pins from network-stacks-and-broker.md (section 13): the
 * name-addressed behaviour of dev that the network-stack slices keep.  The
 * Makefile lists each pin as kept or flipped.  Each case creates its own
 * disposable jail(s); no guest interface or host network state is changed.
 * NS0-9 is pinned by sys/netpfil/integration/delegated_pf; NS0-10 to NS0-12
 * are in ns0_bridge_test.
 */

#include <sys/param.h>
#include <sys/jail.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/sockio.h>
#include <sys/uio.h>
#include <sys/wait.h>

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <jail.h>
#include <net/ethernet.h>
#include <net/if.h>
#include <net/if_bridgevar.h>
#include <net/if_lagg.h>
#include <net/if_vlan_var.h>
#include <netinet/in.h>
#include <netlink/netlink.h>
#include <netlink/netlink_route.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <atf-c.h>

#define	NS0_NAMES	"ns0_jails"
/* TEST-NET-3 (RFC 5737): never routed outside a case's own stack. */
#define	NS0_ROUTE_DST	"203.0.113.9"
#define	IFD_UNSET	(-1)

struct ifd_res {
	int	 err[16];
	int	 val[16];
	char	 name[8][IFNAMSIZ];
};

static void
ifd_made(const char *name)
{
	FILE *f;

	f = fopen(NS0_NAMES, "a");
	ATF_REQUIRE(f != NULL);
	fprintf(f, "%s\n", name);
	ATF_REQUIRE_EQ(0, fclose(f));
}

static void
ifd_cleanup(void)
{
	char names[32][MAXHOSTNAMELEN];
	FILE *f;
	int jid, n;

	f = fopen(NS0_NAMES, "r");
	if (f == NULL)
		return;
	for (n = 0; n < (int)nitems(names) &&
	    fgets(names[n], sizeof(names[n]), f) != NULL; n++)
		names[n][strcspn(names[n], "\n")] = '\0';
	(void)fclose(f);
	while (n-- > 0) {
		jid = jail_getid(names[n]);
		if (jid > 0)
			(void)jail_remove(jid);
	}
	(void)unlink(NS0_NAMES);
}

#define	IFD_TC(name, descr)						\
	ATF_TC_WITH_CLEANUP(name);					\
	ATF_TC_HEAD(name, tc)						\
	{								\
		atf_tc_set_md_var(tc, "descr", descr);			\
		atf_tc_set_md_var(tc, "require.user", "root");		\
	}								\
	ATF_TC_CLEANUP(name, tc)						\
	{								\
		ifd_cleanup();						\
	}

static struct ifd_res *
ifd_res_new(void)
{
	struct ifd_res *r;
	size_t i;

	r = mmap(NULL, sizeof(*r), PROT_READ | PROT_WRITE,
	    MAP_SHARED | MAP_ANON, -1, 0);
	ATF_REQUIRE(r != MAP_FAILED);
	memset(r, 0, sizeof(*r));
	for (i = 0; i < nitems(r->err); i++)
		r->err[i] = IFD_UNSET;
	return (r);
}

static int
ifd_jail(const char *parent, const char *suffix, int childmax, char *full,
	size_t fulllen)
{
	struct iovec iov[12];
	char errmsg[256];
	int jid, n, vnet;

	if (parent != NULL)
		ATF_REQUIRE((size_t)snprintf(full, fulllen, "%s.%s", parent,
		    suffix) < fulllen);
	else
		ATF_REQUIRE((size_t)snprintf(full, fulllen, "ns0_%s_%d", suffix,
		    (int)getpid()) < fulllen);
	vnet = JAIL_SYS_NEW;
	n = 0;
#define	JIOV(s, l)	do { iov[n].iov_base = __DECONST(char *, (s)); \
			    iov[n++].iov_len = (l); } while (0)
	JIOV("path", sizeof("path"));
	JIOV("/", sizeof("/"));
	JIOV("name", sizeof("name"));
	JIOV(full, strlen(full) + 1);
	JIOV("persist", sizeof("persist"));
	JIOV(NULL, 0);
	JIOV("vnet", sizeof("vnet"));
	JIOV(&vnet, sizeof(vnet));
	JIOV("children.max", sizeof("children.max"));
	JIOV(&childmax, sizeof(childmax));
	errmsg[0] = '\0';
	JIOV("errmsg", sizeof("errmsg"));
	JIOV(errmsg, sizeof(errmsg));
#undef JIOV
	ifd_made(full);
	jid = jail_set(iov, n, JAIL_CREATE);
	ATF_REQUIRE_MSG(jid > 0, "jail_set %s: %s (%s)", full,
	    strerror(errno), errmsg);
	return (jid);
}

static pid_t
ifd_spawn(int jid, int (*fn)(void *), void *arg)
{
	pid_t pid;

	(void)fflush(NULL);
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		if (jid != 0 && jail_attach(jid) != 0)
			_exit(120);
		_exit(fn(arg));
	}
	return (pid);
}

static void
ifd_run(int jid, int (*fn)(void *), void *arg)
{
	int status;
	pid_t pid;

	pid = ifd_spawn(jid, fn, arg);
	ATF_REQUIRE_EQ(pid, waitpid(pid, &status, 0));
	ATF_REQUIRE_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "child in jail %d: status %#x", jid, status);
}

static void
ifd_ifreq(struct ifreq *ifr, const char *name)
{
	memset(ifr, 0, sizeof(*ifr));
	strlcpy(ifr->ifr_name, name, sizeof(ifr->ifr_name));
}

static int
ifd_epair_create(int s, char *a, size_t alen)
{
	struct ifreq ifr;

	ifd_ifreq(&ifr, "epair");
	if (ioctl(s, SIOCIFCREATE2, &ifr) == -1)
		return (errno);
	strlcpy(a, ifr.ifr_name, alen);
	return (0);
}

static int
ifd_vmove(int s, u_long cmd, const char *name, int jid, char *out,
	size_t outlen)
{
	struct ifreq ifr;

	ifd_ifreq(&ifr, name);
	ifr.ifr_jid = jid;
	if (ioctl(s, cmd, &ifr) == -1)
		return (errno);
	if (out != NULL)
		strlcpy(out, ifr.ifr_name, outlen);
	return (0);
}

static int
ifd_setmtu(int s, const char *name, int mtu)
{
	struct ifreq ifr;

	ifd_ifreq(&ifr, name);
	ifr.ifr_mtu = mtu;
	return (ioctl(s, SIOCSIFMTU, &ifr) == -1 ? errno : 0);
}

static int
ifd_getmtu(int s, const char *name, int *mtup)
{
	struct ifreq ifr;

	ifd_ifreq(&ifr, name);
	if (ioctl(s, SIOCGIFMTU, &ifr) == -1)
		return (errno);
	*mtup = ifr.ifr_mtu;
	return (0);
}

static int
ifd_getflags(int s, const char *name, int *flagsp)
{
	struct ifreq ifr;

	ifd_ifreq(&ifr, name);
	if (ioctl(s, SIOCGIFFLAGS, &ifr) == -1)
		return (errno);
	if (flagsp != NULL)
		*flagsp = ifr.ifr_flags;
	return (0);
}

static int
ns0_shared_jail(const char *parent, const char *suffix, char *full,
    size_t fulllen)
{
	struct iovec iov[8];
	char errmsg[256];
	int jid, n;

	ATF_REQUIRE((size_t)snprintf(full, fulllen, "%s.%s", parent, suffix) <
	    fulllen);
	n = 0;
#define	JIOV(s, l)	do { iov[n].iov_base = __DECONST(char *, (s)); \
			    iov[n++].iov_len = (l); } while (0)
	JIOV("path", sizeof("path"));
	JIOV("/", sizeof("/"));
	JIOV("name", sizeof("name"));
	JIOV(full, strlen(full) + 1);
	JIOV("persist", sizeof("persist"));
	JIOV(NULL, 0);
	errmsg[0] = '\0';
	JIOV("errmsg", sizeof("errmsg"));
	JIOV(errmsg, sizeof(errmsg));
#undef JIOV
	ifd_made(full);
	jid = jail_set(iov, n, JAIL_CREATE);
	ATF_REQUIRE_MSG(jid > 0, "jail_set %s: %s (%s)", full,
	    strerror(errno), errmsg);
	return (jid);
}

static int
ns0_vnet_jail(const char *name, char *full,
    size_t fulllen)
{
	struct iovec iov[10];
	char errmsg[256];
	int jid, n, vnet;

	ATF_REQUIRE((size_t)snprintf(full, fulllen, "ns0_%s_%d", name,
	    (int)getpid()) < fulllen);
	vnet = JAIL_SYS_NEW;
	n = 0;
#define	JIOV(s, l)	do { iov[n].iov_base = __DECONST(char *, (s)); \
			    iov[n++].iov_len = (l); } while (0)
	JIOV("path", sizeof("path"));
	JIOV("/", sizeof("/"));
	JIOV("name", sizeof("name"));
	JIOV(full, strlen(full) + 1);
	JIOV("persist", sizeof("persist"));
	JIOV(NULL, 0);
	JIOV("vnet", sizeof("vnet"));
	JIOV(&vnet, sizeof(vnet));
	errmsg[0] = '\0';
	JIOV("errmsg", sizeof("errmsg"));
	JIOV(errmsg, sizeof(errmsg));
#undef JIOV
	ifd_made(full);
	jid = jail_set(iov, n, JAIL_CREATE);
	ATF_REQUIRE_MSG(jid > 0, "jail_set %s: %s (%s)", full,
	    strerror(errno), errmsg);
	return (jid);
}

static int
ns0_addr_jail(const char *parent, const char *name, const char *address,
	char *full, size_t fulllen)
{
	struct in_addr addr;
	struct iovec iov[10];
	char errmsg[256];
	int jid, n;

	ATF_REQUIRE((size_t)snprintf(full, fulllen, "%s.%s", parent, name) <
	    fulllen);
	ATF_REQUIRE_EQ(1, inet_pton(AF_INET, address, &addr));
	n = 0;
#define JIOV(s, l) do { iov[n].iov_base = __DECONST(char *, (s)); \
			iov[n++].iov_len = (l); } while (0)
	JIOV("path", sizeof("path"));
	JIOV("/", sizeof("/"));
	JIOV("name", sizeof("name"));
	JIOV(full, strlen(full) + 1);
	JIOV("persist", sizeof("persist"));
	JIOV(NULL, 0);
	JIOV("ip4.addr", sizeof("ip4.addr"));
	JIOV(&addr, sizeof(addr));
	errmsg[0] = '\0';
	JIOV("errmsg", sizeof("errmsg"));
	JIOV(errmsg, sizeof(errmsg));
#undef JIOV
	ifd_made(full);
	jid = jail_set(iov, n, JAIL_CREATE);
	ATF_REQUIRE_MSG(jid > 0, "jail_set %s: %s (%s)", full,
	    strerror(errno), errmsg);
	return (jid);
}

static int
ns0_open_pf(void *arg)
{
	struct ifd_res *r;
	int fd;

	r = arg;
	fd = open("/dev/pf", O_RDONLY);
	r->err[0] = fd == -1 ? errno : 0;
	if (fd != -1)
		(void)close(fd);
	return (0);
}

struct ns0_move_arg {
	struct ifd_res *r;
	int jid;
	int outsider;
};

struct ns0_route_msg {
	struct nlmsghdr hdr;
	struct rtmsg route;
	struct nlattr dst_attr;
	struct in_addr dst;
};

static int
ns0_route_change(int fd, uint16_t type)
{
	struct ns0_route_msg msg;
	struct nlmsghdr *reply_hdr;
	struct nlmsgerr *reply_error;
	union { uint64_t align; unsigned char bytes[512]; } reply_buf;
	int one;
	ssize_t nread;

	memset(&msg, 0, sizeof(msg));
	msg.hdr.nlmsg_len = sizeof(msg);
	msg.hdr.nlmsg_type = type;
	msg.hdr.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
	msg.route.rtm_family = AF_INET;
	msg.route.rtm_table = RT_TABLE_MAIN;
	msg.route.rtm_dst_len = 32;
	msg.dst_attr.nla_type = RTA_DST;
	msg.dst_attr.nla_len = sizeof(msg.dst_attr) + sizeof(msg.dst);
	ATF_REQUIRE_EQ(1, inet_pton(AF_INET, NS0_ROUTE_DST, &msg.dst));
	one = 1;
	if (setsockopt(fd, SOL_NETLINK, NETLINK_EXT_ACK, &one, sizeof(one)) == -1)
		return (errno);
	if (setsockopt(fd, SOL_NETLINK, NETLINK_CAP_ACK, &one, sizeof(one)) == -1)
		return (errno);
	nread = send(fd, &msg, sizeof(msg), 0);
	if (nread == -1)
		return (errno);
	if (nread != (ssize_t)sizeof(msg))
		return (EIO);
	/* NLMSG_ERROR is the ACK for both successful and denied mutations. */
	nread = recv(fd, reply_buf.bytes, sizeof(reply_buf.bytes), 0);
	if (nread == -1)
		return (errno);
	if (nread < (ssize_t)(sizeof(*reply_hdr) + sizeof(*reply_error)))
		return (EIO);
	reply_hdr = (struct nlmsghdr *)reply_buf.bytes;
	if (reply_hdr->nlmsg_type != NLMSG_ERROR)
		return (EPROTO);
	reply_error = NLMSG_DATA(reply_hdr);
	if (reply_error->error != 0 &&
	    (reply_hdr->nlmsg_flags & NLM_F_ACK_TLVS) != 0) {
		struct nlattr nla;
		size_t off;

		off = NLMSG_HDRLEN + sizeof(*reply_error);
		if ((reply_hdr->nlmsg_flags & NLM_F_CAPPED) == 0)
			off += NLMSG_ALIGN(msg.hdr.nlmsg_len - NLMSG_HDRLEN);
		while (off + NLA_HDRLEN <= (size_t)nread) {
			memcpy(&nla, reply_buf.bytes + off, sizeof(nla));
			if (nla.nla_len < NLA_HDRLEN ||
			    off + NLA_ALIGN(nla.nla_len) > (size_t)nread)
				break;
			if ((nla.nla_type & NLA_TYPE_MASK) == NLMSGERR_ATTR_MSG)
				fprintf(stderr, "netlink route error: %s\n",
				    (char *)(reply_buf.bytes + off + NLA_HDRLEN));
			off += NLA_ALIGN(nla.nla_len);
		}
	}
	return (reply_error->error);
}

struct ns0_route_arg {
	struct ifd_res *r;
	int jfd;
	int nobody;
};

/*
 * In the caller's jail: give lo0 127.0.0.1 and add a host route to
 * NS0_ROUTE_DST through it.  The fresh stack has no default route, so the
 * route is found only while it exists.
 */
static int
ns0_route_add_in_jail(void *arg)
{
	struct ifd_res *r;

	r = arg;
	r->err[0] = system("ifconfig lo0 inet 127.0.0.1/8 up && "
	    "route -q add -host " NS0_ROUTE_DST " 127.0.0.1");
	return (0);
}

/* In the caller's jail: val[0] = 1 if the host route is present. */
static int
ns0_route_present(void *arg)
{
	struct ifd_res *r;

	r = arg;
	r->val[0] = system("route -n get " NS0_ROUTE_DST
	    " >/dev/null 2>&1") == 0;
	return (0);
}

/*
 * From the host, as root or nobody: err[1] is jail_socket(2)'s result and
 * err[2] the ACK of RTM_DELROUTE sent through the new socket.
 */
static int
ns0_jail_socket_route(void *arg)
{
	struct ns0_route_arg *a;
	int fd;

	a = arg;
	a->r->err[1] = a->r->err[2] = IFD_UNSET;
	if (a->nobody && (setgroups(0, NULL) == -1 || setgid(65534) == -1 ||
	    setuid(65534) == -1))
		return (1);
	fd = jail_socket(a->jfd, AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
	a->r->err[1] = fd == -1 ? errno : 0;
	if (fd == -1)
		return (0);
	a->r->err[2] = ns0_route_change(fd, RTM_DELROUTE);
	(void)close(fd);
	return (0);
}

/*
 * The route is added inside the jail's stack, then deleted through a
 * jail_socket(2) netlink socket: nobody's delete is refused by the route
 * privilege check and leaves the route; root's delete removes it from the
 * jail's stack.  The host stack never had the route.
 */
IFD_TC(ns0_4_jail_socket_route_privilege,
	"NS0-4: jail_socket route changes act in the jail's stack and keep the caller's privilege check");
ATF_TC_BODY(ns0_4_jail_socket_route_privilege, tc)
{
	struct ns0_route_arg a;
	struct ifd_res *r;
	struct iovec iov[4];
	char name[MAXHOSTNAMELEN];
	int jid;

	jid = ns0_vnet_jail("route", name, sizeof(name));
	a.jfd = -1;
	iov[0] = (struct iovec){ __DECONST(char *, "name"), sizeof("name") };
	iov[1] = (struct iovec){ name, strlen(name) + 1 };
	iov[2] = (struct iovec){ __DECONST(char *, "desc"), sizeof("desc") };
	iov[3] = (struct iovec){ &a.jfd, sizeof(a.jfd) };
	ATF_REQUIRE(jail_get(iov, nitems(iov), JAIL_GET_DESC) >= 0);
	ATF_REQUIRE(a.jfd >= 0);
	r = ifd_res_new();
	a.r = r;
	ifd_run(jid, ns0_route_add_in_jail, r);
	ATF_REQUIRE_EQ_MSG(0, r->err[0], "add the route in the jail: status %#x",
	    r->err[0]);
	ifd_run(jid, ns0_route_present, r);
	ATF_REQUIRE_EQ_MSG(1, r->val[0], "route missing after its add");

	a.nobody = 1;
	ifd_run(0, ns0_jail_socket_route, &a);
	ATF_CHECK_EQ_MSG(0, r->err[1], "nobody jail_socket: %s",
	    strerror(r->err[1]));
	ATF_CHECK_EQ_MSG(EPERM, r->err[2], "nobody RTM_DELROUTE ACK: %s (%d)",
	    strerror(r->err[2]), r->err[2]);
	ifd_run(jid, ns0_route_present, r);
	ATF_CHECK_EQ_MSG(1, r->val[0], "nobody's refused delete removed the route");

	a.nobody = 0;
	ifd_run(0, ns0_jail_socket_route, &a);
	ATF_CHECK_EQ_MSG(0, r->err[1], "root jail_socket: %s",
	    strerror(r->err[1]));
	ATF_CHECK_EQ_MSG(0, r->err[2], "root RTM_DELROUTE ACK: %s (%d)",
	    strerror(r->err[2]), r->err[2]);
	ifd_run(jid, ns0_route_present, r);
	ATF_CHECK_EQ_MSG(0, r->val[0], "root's delete left the route");
	(void)close(a.jfd);
}

static int
ns0_move_to_child(void *arg)
{
	struct ns0_move_arg *a;
	int s;

	a = arg;
	s = socket(AF_INET, SOCK_DGRAM, 0);
	if (s == -1) {
		a->r->err[0] = errno;
		return (0);
	}
	a->r->err[0] = ifd_epair_create(s, a->r->name[0],
	    sizeof(a->r->name[0]));
	if (a->r->err[0] != 0)
		goto out;
	/* A jail outside the caller's subtree is not found by its jid. */
	a->r->err[3] = ifd_vmove(s, SIOCSIFVNET, a->r->name[0],
	    a->outsider, NULL, 0);
	a->r->err[4] = ifd_getflags(s, a->r->name[0], NULL);
	a->r->err[1] = ifd_vmove(s, SIOCSIFVNET, a->r->name[0], a->jid,
	    NULL, 0);
out:
	(void)close(s);
	return (0);
}

static int
ns0_find_moved_interface(void *arg)
{
	struct ifd_res *r;
	int s;

	r = arg;
	s = socket(AF_INET, SOCK_DGRAM, 0);
	if (s == -1) {
		r->err[2] = errno;
		return (0);
	}
	r->err[2] = ifd_getflags(s, r->name[0], NULL);
	(void)close(s);
	return (0);
}

IFD_TC(ns0_1_nonvnet_jail_cannot_open_pf,
    "NS0-1: root in a non-vnet jail cannot open /dev/pf");
ATF_TC_BODY(ns0_1_nonvnet_jail_cannot_open_pf, tc)
{
	char parent[MAXHOSTNAMELEN], child[MAXHOSTNAMELEN];
	struct ifd_res *r;
	int jid, ojid;

	if (access("/dev/pf", F_OK) != 0)
		atf_tc_skip("pf is not in this kernel");
	ojid = ifd_jail(NULL, "ns0_1", 1, parent, sizeof(parent));
	jid = ns0_shared_jail(parent, "shared", child, sizeof(child));
	r = ifd_res_new();
	/* Control: the vnet parent owns its stack and opens pf. */
	ifd_run(ojid, ns0_open_pf, r);
	ATF_REQUIRE_EQ_MSG(0, r->err[0], "open /dev/pf in the vnet parent: %s",
	    strerror(r->err[0]));
	ifd_run(jid, ns0_open_pf, r);
	ATF_CHECK_MSG(r->err[0] == EPERM,
	    "open /dev/pf: got %s (%d), expected EPERM",
	    r->err[0] == 0 ? "success" : strerror(r->err[0]), r->err[0]);
}

IFD_TC(ns0_2_jailed_vmove_uses_visible_child_jid,
    "NS0-2: SIOCSIFVNET in a jail resolves the jid in its own prison");
ATF_TC_BODY(ns0_2_jailed_vmove_uses_visible_child_jid, tc)
{
	char outsider[MAXHOSTNAMELEN], owner[MAXHOSTNAMELEN];
	char target[MAXHOSTNAMELEN];
	struct ns0_move_arg a;
	struct ifd_res *r;
	int jid, ownerjid;

	ownerjid = ifd_jail(NULL, "ns0_2_owner", 1, owner, sizeof(owner));
	jid = ifd_jail(owner, "target", 0, target, sizeof(target));
	r = ifd_res_new();
	a.r = r;
	a.jid = jid;
	a.outsider = ifd_jail(NULL, "ns0_2_outsider", 0, outsider,
	    sizeof(outsider));
	ifd_run(ownerjid, ns0_move_to_child, &a);
	ATF_REQUIRE_EQ_MSG(0, r->err[0], "create epair: %s",
	    strerror(r->err[0]));
	ATF_CHECK_EQ_MSG(ENXIO, r->err[3], "SIOCSIFVNET to a jail outside "
	    "the subtree: %s (%d)", strerror(r->err[3]), r->err[3]);
	ATF_CHECK_EQ_MSG(0, r->err[4], "interface left the owner's stack: %s",
	    strerror(r->err[4]));
	ATF_REQUIRE_EQ_MSG(0, r->err[1], "SIOCSIFVNET to visible child: %s",
	    strerror(r->err[1]));
	ifd_run(jid, ns0_find_moved_interface, r);
	ATF_CHECK_EQ_MSG(0, r->err[2], "moved interface not in target jail: %s",
	    strerror(r->err[2]));
}

struct ns0_bind_arg {
	struct ifd_res *r;
	int slot;
	const char *address;
};

static int
ns0_bind(void *arg)
{
	struct ns0_bind_arg *a;
	struct sockaddr_in sin;
	int s;

	a = arg;
	s = socket(AF_INET, SOCK_DGRAM, 0);
	if (s == -1) {
		a->r->err[a->slot] = errno;
		return (0);
	}
	memset(&sin, 0, sizeof(sin));
	sin.sin_len = sizeof(sin);
	sin.sin_family = AF_INET;
	if (inet_pton(AF_INET, a->address, &sin.sin_addr) != 1)
		return (1);
	a->r->err[a->slot] = bind(s, (struct sockaddr *)&sin,
	    sizeof(sin)) == -1 ? errno : 0;
	(void)close(s);
	return (0);
}

/* In the vnet parent: 192.0.2.1/32 and 192.0.2.2/32 on an up lo0. */
static int
ns0_local_addresses(void *arg)
{
	struct ifd_res *r;

	r = arg;
	r->err[0] = system("ifconfig lo0 inet 192.0.2.1/32 alias up && "
	    "ifconfig lo0 inet 192.0.2.2/32 alias");
	return (0);
}

static int
ns0_tap_double_open(void *arg)
{
	struct ifd_res *r;
	char path[PATH_MAX];
	int s, first, second;

	r = arg;
	s = socket(AF_INET, SOCK_DGRAM, 0);
	if (s == -1) {
		r->err[0] = errno;
		return (0);
	}
	{
		struct ifreq ifr;

		ifd_ifreq(&ifr, "tap");
		r->err[0] = ioctl(s, SIOCIFCREATE2, &ifr) == -1 ? errno : 0;
		if (r->err[0] == 0)
			strlcpy(r->name[1], ifr.ifr_name, sizeof(r->name[1]));
	}
	(void)close(s);
	if (r->err[0] != 0)
		return (0);
	(void)snprintf(path, sizeof(path), "/dev/%s", r->name[1]);
	first = open(path, O_RDWR);
	r->err[2] = first == -1 ? errno : 0;
	if (first == -1)
		return (0);
	second = open(path, O_RDWR);
	r->err[3] = second == -1 ? errno : 0;
	if (second != -1)
		(void)close(second);
	(void)close(first);
	return (0);
}

static int
ns0_lagg_add_delete(void *arg)
{
	struct ifd_res *r;
	struct ifreq ifr;
	struct lagg_reqport rp;
	int s;

	r = arg;
	s = socket(AF_INET, SOCK_DGRAM, 0);
	if (s == -1) {
		r->err[0] = errno;
		return (0);
	}
	ifd_ifreq(&ifr, "lagg");
	r->err[0] = ioctl(s, SIOCIFCREATE2, &ifr) == -1 ? errno : 0;
	if (r->err[0] != 0)
		goto out;
	strlcpy(r->name[0], ifr.ifr_name, sizeof(r->name[0]));
	r->err[1] = ifd_epair_create(s, r->name[1], sizeof(r->name[1]));
	if (r->err[1] != 0)
		goto out;
	memset(&rp, 0, sizeof(rp));
	strlcpy(rp.rp_ifname, r->name[0], sizeof(rp.rp_ifname));
	strlcpy(rp.rp_portname, r->name[1], sizeof(rp.rp_portname));
	r->err[2] = ioctl(s, SIOCSLAGGPORT, &rp) == -1 ? errno : 0;
	if (r->err[2] == 0)
		r->err[3] = ioctl(s, SIOCSLAGGDELPORT, &rp) == -1 ? errno : 0;
out:
	(void)close(s);
	return (0);
}

static int
ns0_bridge_add(int s, const char *bridge, const char *member)
{
	struct ifbreq req;
	struct ifdrv drv;

	memset(&req, 0, sizeof(req));
	strlcpy(req.ifbr_ifsname, member, sizeof(req.ifbr_ifsname));
	memset(&drv, 0, sizeof(drv));
	strlcpy(drv.ifd_name, bridge, sizeof(drv.ifd_name));
	drv.ifd_cmd = BRDGADD;
	drv.ifd_len = sizeof(req);
	drv.ifd_data = (caddr_t)&req;
	return (ioctl(s, SIOCSDRVSPEC, &drv) == -1 ? errno : 0);
}

static int
ns0_bridge_membership(void *arg)
{
	struct ifd_res *r;
	struct ifreq ifr;
	int s;

	r = arg;
	s = socket(AF_INET, SOCK_DGRAM, 0);
	if (s == -1) {
		r->err[0] = errno;
		return (0);
	}
	ifd_ifreq(&ifr, "bridge");
	r->err[0] = ioctl(s, SIOCIFCREATE2, &ifr) == -1 ? errno : 0;
	if (r->err[0] != 0)
		goto out;
	strlcpy(r->name[0], ifr.ifr_name, sizeof(r->name[0]));
	ifd_ifreq(&ifr, "bridge");
	r->err[1] = ioctl(s, SIOCIFCREATE2, &ifr) == -1 ? errno : 0;
	if (r->err[1] != 0)
		goto out;
	strlcpy(r->name[1], ifr.ifr_name, sizeof(r->name[1]));
	r->err[2] = ifd_epair_create(s, r->name[2], sizeof(r->name[2]));
	if (r->err[2] != 0)
		goto out;
	r->err[3] = ifd_epair_create(s, r->name[3], sizeof(r->name[3]));
	if (r->err[3] != 0)
		goto out;
	r->err[4] = ifd_setmtu(s, r->name[2], 1400);
	if (r->err[4] != 0)
		goto out;
	r->err[5] = ns0_bridge_add(s, r->name[0], "lo0");
	r->err[6] = ns0_bridge_add(s, r->name[0], r->name[2]);
	r->err[7] = ns0_bridge_add(s, r->name[1], r->name[2]);
	r->err[8] = ns0_bridge_add(s, r->name[0], r->name[3]);
	r->err[9] = ifd_getmtu(s, r->name[3], &r->val[0]);
out:
	(void)close(s);
	return (0);
}

struct ns0_vlan_arg {
	struct ifd_res *r;
	int target;
};

static int
ns0_create_move_vlan(void *arg)
{
	struct ns0_vlan_arg *a;
	struct ifreq ifr;
	struct vlanreq vlr;
	int s;

	a = arg;
	s = socket(AF_INET, SOCK_DGRAM, 0);
	if (s == -1) {
		a->r->err[0] = errno;
		return (0);
	}
	a->r->err[0] = ifd_epair_create(s, a->r->name[0],
	    sizeof(a->r->name[0]));
	if (a->r->err[0] != 0)
		goto out;
	ifd_ifreq(&ifr, "vlan");
	a->r->err[1] = ioctl(s, SIOCIFCREATE2, &ifr) == -1 ? errno : 0;
	if (a->r->err[1] != 0)
		goto out;
	strlcpy(a->r->name[1], ifr.ifr_name, sizeof(a->r->name[1]));
	memset(&vlr, 0, sizeof(vlr));
	strlcpy(vlr.vlr_parent, a->r->name[0], sizeof(vlr.vlr_parent));
	vlr.vlr_tag = 42;
	ifd_ifreq(&ifr, a->r->name[1]);
	ifr.ifr_data = (caddr_t)&vlr;
	a->r->err[2] = ioctl(s, SIOCSETVLAN, &ifr) == -1 ? errno : 0;
	if (a->r->err[2] == 0)
		a->r->err[3] = ifd_vmove(s, SIOCSIFVNET, a->r->name[1],
		    a->target, NULL, 0);
out:
	(void)close(s);
	return (0);
}

static int
ns0_change_moved_vlan(void *arg)
{
	struct ifd_res *r;
	struct ifreq ifr;
	struct vlanreq vlr;
	int s;

	r = arg;
	s = socket(AF_INET, SOCK_DGRAM, 0);
	if (s == -1) {
		r->err[4] = errno;
		return (0);
	}
	memset(&vlr, 0, sizeof(vlr));
	strlcpy(vlr.vlr_parent, r->name[0], sizeof(vlr.vlr_parent));
	vlr.vlr_tag = 43;
	ifd_ifreq(&ifr, r->name[1]);
	ifr.ifr_data = (caddr_t)&vlr;
	r->err[4] = ioctl(s, SIOCSETVLAN, &ifr) == -1 ? errno : 0;
	(void)close(s);
	return (0);
}

/*
 * Both addresses are local to the stack the child shares with its vnet
 * parent, so only the child's IPv4 restriction can refuse the bind.
 */
IFD_TC(ns0_3_jail_address_refuses_foreign_bind,
    "NS0-3: a jail's IPv4 address restriction rejects a bind to another local address");
ATF_TC_BODY(ns0_3_jail_address_refuses_foreign_bind, tc)
{
	char child[MAXHOSTNAMELEN], parent[MAXHOSTNAMELEN];
	struct ns0_bind_arg a;
	struct ifd_res *r;
	int jid, pjid;

	pjid = ifd_jail(NULL, "ns0_3", 1, parent, sizeof(parent));
	r = ifd_res_new();
	ifd_run(pjid, ns0_local_addresses, r);
	ATF_REQUIRE_EQ_MSG(0, r->err[0], "add the addresses: status %#x",
	    r->err[0]);
	jid = ns0_addr_jail(parent, "bind", "192.0.2.1", child, sizeof(child));
	a.r = r;
	a.address = "192.0.2.2";
	a.slot = 1;
	ifd_run(jid, ns0_bind, &a);
	ATF_CHECK_MSG(r->err[1] == EADDRNOTAVAIL,
	    "child bind 192.0.2.2: got %s (%d), expected EADDRNOTAVAIL",
	    r->err[1] == 0 ? "success" : strerror(r->err[1]), r->err[1]);
	/* Controls: the child's own address, and the parent's bind. */
	a.address = "192.0.2.1";
	a.slot = 2;
	ifd_run(jid, ns0_bind, &a);
	ATF_CHECK_EQ_MSG(0, r->err[2], "child bind 192.0.2.1: %s",
	    strerror(r->err[2]));
	a.address = "192.0.2.2";
	a.slot = 3;
	ifd_run(pjid, ns0_bind, &a);
	ATF_CHECK_EQ_MSG(0, r->err[3], "parent bind 192.0.2.2: %s",
	    strerror(r->err[3]));
}

IFD_TC(ns0_8_tap_rejects_second_open,
    "NS0-8: opening an already-open /dev/tapN returns EBUSY");
ATF_TC_BODY(ns0_8_tap_rejects_second_open, tc)
{
	char name[MAXHOSTNAMELEN];
	struct ifd_res *r;
	int jid;

	jid = ifd_jail(NULL, "ns0_8", 0, name, sizeof(name));
	r = ifd_res_new();
	ifd_run(jid, ns0_tap_double_open, r);
	ATF_REQUIRE_EQ_MSG(0, r->err[0], "create tap: %s",
	    strerror(r->err[0]));
	ATF_REQUIRE_EQ_MSG(0, r->err[2], "first open /dev/%s: %s", r->name[1],
	    strerror(r->err[2]));
	ATF_CHECK_MSG(r->err[3] == EBUSY,
	    "second open /dev/%s: got %s (%d), expected EBUSY", r->name[1],
	    r->err[3] == 0 ? "success" : strerror(r->err[3]), r->err[3]);
}

/* lagg is not in GENERIC; GENERIC-TEST compiles it in for this pin. */
ATF_TC_WITH_CLEANUP(ns0_7_lagg_port_add_delete);
ATF_TC_HEAD(ns0_7_lagg_port_add_delete, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "NS0-7: SIOCSLAGGPORT adds and SIOCSLAGGDELPORT removes a port");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.kmods", "if_lagg");
}
ATF_TC_CLEANUP(ns0_7_lagg_port_add_delete, tc)
{
	ifd_cleanup();
}
ATF_TC_BODY(ns0_7_lagg_port_add_delete, tc)
{
	char name[MAXHOSTNAMELEN];
	struct ifd_res *r;
	int jid;

	jid = ifd_jail(NULL, "ns0_7", 0, name, sizeof(name));
	r = ifd_res_new();
	ifd_run(jid, ns0_lagg_add_delete, r);
	ATF_REQUIRE_EQ_MSG(0, r->err[0], "create lagg: %s",
	    strerror(r->err[0]));
	ATF_REQUIRE_EQ_MSG(0, r->err[1], "create epair: %s",
	    strerror(r->err[1]));
	ATF_REQUIRE_EQ_MSG(0, r->err[2], "SIOCSLAGGPORT: %s",
	    strerror(r->err[2]));
	ATF_CHECK_MSG(r->err[3] == 0, "SIOCSLAGGDELPORT: %s",
	    strerror(r->err[3]));
}

IFD_TC(ns0_5_bridge_member_checks,
    "NS0-5: bridge rejects loopback and duplicate members and aligns MTUs");
ATF_TC_BODY(ns0_5_bridge_member_checks, tc)
{
	char name[MAXHOSTNAMELEN];
	struct ifd_res *r;
	int jid;

	jid = ifd_jail(NULL, "ns0_5", 0, name, sizeof(name));
	r = ifd_res_new();
	ifd_run(jid, ns0_bridge_membership, r);
	for (int i = 0; i <= 4; i++)
		ATF_REQUIRE_EQ_MSG(0, r->err[i], "setup step %d: %s", i,
		    strerror(r->err[i]));
	ATF_CHECK_EQ_MSG(EINVAL, r->err[5], "bridge add loopback: %s",
	    strerror(r->err[5]));
	ATF_CHECK_EQ_MSG(0, r->err[6], "first bridge add: %s",
	    strerror(r->err[6]));
	ATF_CHECK_EQ_MSG(EBUSY, r->err[7], "duplicate bridge add: %s",
	    strerror(r->err[7]));
	ATF_CHECK_EQ_MSG(0, r->err[8], "second bridge member add: %s",
	    strerror(r->err[8]));
	ATF_CHECK_EQ_MSG(0, r->err[9], "get second member MTU: %s",
	    strerror(r->err[9]));
	ATF_CHECK_EQ(1400, r->val[0]);
}

IFD_TC(ns0_6_moved_vlan_cannot_be_reconfigured,
    "NS0-6: SIOCSETVLAN on a moved VLAN returns EPERM");
ATF_TC_BODY(ns0_6_moved_vlan_cannot_be_reconfigured, tc)
{
	char owner[MAXHOSTNAMELEN], target[MAXHOSTNAMELEN];
	struct ifd_res *r;
	struct ns0_vlan_arg a;
	int jid, ownerjid;

	ownerjid = ifd_jail(NULL, "ns0_6_owner", 1, owner, sizeof(owner));
	jid = ifd_jail(owner, "target", 0, target, sizeof(target));
	r = ifd_res_new();
	a.r = r;
	a.target = jid;
	ifd_run(ownerjid, ns0_create_move_vlan, &a);
	for (int i = 0; i <= 3; i++)
		ATF_REQUIRE_EQ_MSG(0, r->err[i], "create/configure/move step %d: %s",
		    i, strerror(r->err[i]));
	ifd_run(jid, ns0_change_moved_vlan, r);
	ATF_CHECK_EQ_MSG(EPERM, r->err[4], "SIOCSETVLAN in target jail: %s",
	    strerror(r->err[4]));
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, ns0_1_nonvnet_jail_cannot_open_pf);
	ATF_TP_ADD_TC(tp, ns0_2_jailed_vmove_uses_visible_child_jid);
	ATF_TP_ADD_TC(tp, ns0_3_jail_address_refuses_foreign_bind);
	ATF_TP_ADD_TC(tp, ns0_4_jail_socket_route_privilege);
	ATF_TP_ADD_TC(tp, ns0_8_tap_rejects_second_open);
	ATF_TP_ADD_TC(tp, ns0_7_lagg_port_add_delete);
	ATF_TP_ADD_TC(tp, ns0_5_bridge_member_checks);
	ATF_TP_ADD_TC(tp, ns0_6_moved_vlan_cannot_be_reconfigured);
	return (atf_no_error());
}
