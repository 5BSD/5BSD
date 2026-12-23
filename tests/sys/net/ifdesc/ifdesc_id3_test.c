/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * Slice ID3 of network-interface-descriptors.md (section 3, pin ID-10 of
 * section 6.2): in capability mode ifioctl answers only the reads on its
 * allowlist; every other interface request is ECAPMODE, before the
 * interface lookup and the privilege check.
 *
 *   id3_refused_requests   every change, create, destroy and move, and
 *                          the driver-private and unknown requests, are
 *                          ECAPMODE for root and non-root in capability
 *                          mode, and are not outside it; the refused
 *                          changes leave an existing interface as it was
 *   id3_allowed_reads      every allowlisted read answers in capability
 *                          mode what it answers outside it
 *   id3_addrsel_policy     the IPv6 address selection policy changes
 *                          ('u' group, in6_control()) are ECAPMODE for
 *                          root and non-root in capability mode and leave
 *                          the table as it was
 *   id3_capfail_trace      KTR_CAPFAIL records a refused request made
 *                          outside capability mode, and not an allowed one
 *
 * ID0-1 (ifdesc_pins_test) flips create, MTU, move and destroy; ID0-9
 * keeps dhclient's reads.  A netlink route socket passed into capability
 * mode keeps its creator's privilege (Q8): ifdesc_netlink_test.  Held
 * interface descriptors keep working in capability mode: ifdesc_id1_test
 * (ID-3), and ifnet_open(2) and ifnet_create(2) are ECAPMODE there (ID1,
 * ID2).
 *
 * As in the ID0 pins (ifdesc_test.h), each case makes its own vnet jail O
 * and touches only interfaces it creates there; the refused sweep names an
 * interface that does not exist, so a request that is not refused fails
 * on the lookup and changes nothing.
 */

#include <sys/param.h>
#include <sys/capsicum.h>
#include <sys/ktrace.h>
#include <sys/socket.h>
#include <sys/syscall.h>

#include <net/ethernet.h>
#include <net/if.h>
#include <net/if_media.h>
#include <net/route.h>
#include <net80211/ieee80211_ioctl.h>
#include <netinet/in.h>
#include <netinet/in_var.h>
#include <netinet6/in6_var.h>
#include <netinet6/nd6.h>

#include <arpa/inet.h>
#include <fcntl.h>

#include "ifdesc_test.h"

#include "ifdesc_log.h"

/* A request ifioctl does not know: the driver's, so refused. */
#define	SIOC_UNKNOWN	_IOWR('i', 249, struct ifreq)

/* A name no interface has. */
#define	NONAME		"ifdnone0"

/* Big enough for any request structure (IOCPARM_MAX). */
static char zbuf[8192] __aligned(16);

static int
id3_setup(void)
{
	char o[MAXHOSTNAMELEN];

	log_init();
	return (ifd_jail(NULL, "o", 0, o, sizeof(o)));
}

static int
raw(int s, u_long cmd, const char *name)
{

	memset(zbuf, 0, sizeof(zbuf));
	strlcpy(zbuf, name, IFNAMSIZ);
	return (IFD_ERR(ioctl(s, cmd, zbuf)));
}

/* --------------------------------------------------- refused requests --- */

static const struct rcmd {
	u_long		cmd;
	const char	*name;
	int		af;
} refused[] = {
#define	R4(c)	{ c, #c, AF_INET }
#define	R6(c)	{ c, #c, AF_INET6 }
	/* Global: create, destroy, move. */
	R4(SIOCIFCREATE),
	R4(SIOCIFCREATE2),
	R4(SIOCIFDESTROY),
	R4(SIOCSIFVNET),
	R4(SIOCSIFRVNET),
	R4(SIOCSIFFIB),
	R4(SIOCSIFRDOMAIN),
	/* Changes ifhwioctl answers. */
	R4(SIOCSIFFLAGS),
	R4(SIOCSIFMTU),
	R4(SIOCSIFNAME),
	R4(SIOCSIFDESCR),
	R4(SIOCSIFMETRIC),
	R4(SIOCSIFCAP),
	R4(SIOCSIFCAPNV),
	R4(SIOCADDMULTI),
	R4(SIOCDELMULTI),
	R4(SIOCAIFGROUP),
	R4(SIOCDIFGROUP),
	R4(SIOCSIFMEDIA),
	R4(SIOCSIFPHYADDR),
	R4(SIOCDIFPHYADDR),
	R4(SIOCSIFPHYS),
	R4(SIOCSIFLLADDR),
	R4(SIOCSIFMAC),
	/* Driver-private, set and get, and a request nobody knows. */
	R4(SIOCSIFGENERIC),
	R4(SIOCGIFGENERIC),
	R4(SIOCSDRVSPEC),
	R4(SIOCGDRVSPEC),
	R4(SIOCG80211),
	R4(SIOC_UNKNOWN),
	/* inet. */
	R4(SIOCAIFADDR),
	R4(SIOCDIFADDR),
	R4(SIOCSIFADDR),
	R4(SIOCSIFBRDADDR),
	R4(SIOCSIFNETMASK),
	R4(SIOCSIFDSTADDR),
	/* inet6, the stack-wide reads among them. */
	R6(SIOCAIFADDR_IN6),
	R6(SIOCDIFADDR_IN6),
	R6(SIOCSIFPHYADDR_IN6),
	R6(SIOCSIFINFO_IN6),
	R6(SIOCSIFINFO_FLAGS),
	R6(SIOCSSCOPE6),
	R6(SIOCSDEFIFACE_IN6),
	R6(SIOCSNDFLUSH_IN6),
	R6(SIOCSPFXFLUSH_IN6),
	R6(SIOCSRTRFLUSH_IN6),
	R6(SIOCGIFPREFIX_IN6),
#undef R4
#undef R6
};

struct rsweep {
	int	pre[nitems(refused)];
	int	post[nitems(refused)];
};

/*
 * Every refused request on NONAME, from sockets made before cap_enter:
 * once outside capability mode (pre), once in it (post).
 */
static int
refused_sweep(struct rsweep *w)
{
	size_t i;
	int s4, s6;

	s4 = socket(AF_INET, SOCK_DGRAM, 0);
	s6 = socket(AF_INET6, SOCK_DGRAM, 0);
	if (s4 == -1 || s6 == -1)
		return (100);
	for (i = 0; i < nitems(refused); i++)
		w->pre[i] = raw(refused[i].af == AF_INET6 ? s6 : s4,
		    refused[i].cmd, NONAME);
	if (cap_enter() != 0)
		return (101);
	for (i = 0; i < nitems(refused); i++)
		w->post[i] = raw(refused[i].af == AF_INET6 ? s6 : s4,
		    refused[i].cmd, NONAME);
	return (0);
}

static void
refused_check(const struct rsweep *w, const char *who)
{
	size_t i;

	for (i = 0; i < nitems(refused); i++) {
		/* Outside capability mode: the lookup or the privilege. */
		T(w->pre[i] != 0 && w->pre[i] != ECAPMODE,
		    "%s %s on %s, not capmode: %d", who, refused[i].name,
		    NONAME, w->pre[i]);
		T(w->post[i] == ECAPMODE, "%s %s on %s, capmode: %d", who,
		    refused[i].name, NONAME, w->post[i]);
	}
}

static int
c_refused_root(void *arg __unused)
{
	struct rsweep w;
	int error;

	if ((error = refused_sweep(&w)) != 0)
		return (error);
	refused_check(&w, "root");
	return (0);
}

static int
c_refused_user(void *arg __unused)
{
	struct rsweep w;
	int error;

	if ((error = ifd_drop_root()) != 0)
		return (error);
	if ((error = refused_sweep(&w)) != 0)
		return (error);
	refused_check(&w, "nobody");
	return (0);
}

#define	ID3_GROUP	"ifdgrp3"
#define	ID3_RENAME	"ifdren3"

/*
 * Root, an epair E made before cap_enter: in capability mode its changes
 * and its driver's private reads are ECAPMODE, and the allowed reads show
 * it unchanged.
 */
static int
c_refused_existing(void *arg __unused)
{
	static const u_long drvreads[] = {
		SIOCGIFGENERIC, SIOCGDRVSPEC, SIOCG80211
	};
	struct in_aliasreq ifra;
	struct ifgroupreq ifgr;
	struct ifreq ifr;
	char e[IFNAMSIZ], descr[16];
	size_t i;
	int err, flags, index, index2, s;

	s = socket(AF_INET, SOCK_DGRAM, 0);
	if (s == -1 || ifd_epair_create(s, e, sizeof(e)) != 0)
		return (100);
	if (ifd_getflags(s, e, &flags) != 0 || (flags & IFF_UP) != 0)
		return (101);
	if (ifd_getindex(s, e, &index) != 0)
		return (102);
	/* The driver answers its private reads outside capability mode. */
	for (i = 0; i < nitems(drvreads); i++) {
		err = raw(s, drvreads[i], e);
		T(err != ECAPMODE, "driver read %#lx on %s, not capmode: %d",
		    drvreads[i], e, err);
	}
	if (cap_enter() != 0)
		return (103);

	T_RET(ECAPMODE, ifd_setmtu(s, e, IFD_MTU));
	ifd_ifreq(&ifr, e);
	ifr.ifr_flags = (flags | IFF_UP) & 0xffff;
	ifr.ifr_flagshigh = (flags | IFF_UP) >> 16;
	T_ERR(ECAPMODE, ioctl(s, SIOCSIFFLAGS, &ifr));
	T_RET(ECAPMODE, ifd_rename(s, e, ID3_RENAME));
	memset(&ifra, 0, sizeof(ifra));
	strlcpy(ifra.ifra_name, e, sizeof(ifra.ifra_name));
	ifra.ifra_addr.sin_len = sizeof(ifra.ifra_addr);
	ifra.ifra_addr.sin_family = AF_INET;
	inet_pton(AF_INET, "192.0.2.7", &ifra.ifra_addr.sin_addr);
	ifra.ifra_mask.sin_len = sizeof(ifra.ifra_mask);
	ifra.ifra_mask.sin_family = AF_INET;
	ifra.ifra_mask.sin_addr.s_addr = htonl(0xffffff00);
	T_ERR(ECAPMODE, ioctl(s, SIOCAIFADDR, &ifra));
	ifd_ifreq(&ifr, e);
	strlcpy(descr, "id3", sizeof(descr));
	ifr.ifr_buffer.buffer = descr;
	ifr.ifr_buffer.length = strlen(descr) + 1;
	T_ERR(ECAPMODE, ioctl(s, SIOCSIFDESCR, &ifr));
	memset(&ifgr, 0, sizeof(ifgr));
	strlcpy(ifgr.ifgr_name, e, sizeof(ifgr.ifgr_name));
	strlcpy(ifgr.ifgr_group, ID3_GROUP, sizeof(ifgr.ifgr_group));
	T_ERR(ECAPMODE, ioctl(s, SIOCAIFGROUP, &ifgr));
	for (i = 0; i < nitems(drvreads); i++)
		T_RET(ECAPMODE, raw(s, drvreads[i], e));

	/* E as it was, by the allowed reads. */
	T_RET(0, ifd_getflags(s, e, &flags));
	T((flags & IFF_UP) == 0, "%s flags %#x after a refused up", e, flags);
	T_RET(0, ifd_getindex(s, e, &index2));
	T(index2 == index, "%s index %d, was %d", e, index2, index);
	T_RET(ENXIO, ifd_getindex(s, ID3_RENAME, &index2));
	ifd_ifreq(&ifr, e);
	ifr.ifr_addr.sa_family = AF_INET;
	T_ERR(EADDRNOTAVAIL, ioctl(s, SIOCGIFADDR, &ifr));
	ifd_ifreq(&ifr, e);
	ifr.ifr_buffer.buffer = descr;
	ifr.ifr_buffer.length = sizeof(descr);
	T_ERR(ENOMSG, ioctl(s, SIOCGIFDESCR, &ifr));
	memset(&ifgr, 0, sizeof(ifgr));
	strlcpy(ifgr.ifgr_name, ID3_GROUP, sizeof(ifgr.ifgr_name));
	T_ERR(ENOENT, ioctl(s, SIOCGIFGMEMB, &ifgr));
	return (0);
}

IFD_TC(id3_refused_requests,
    "ID-10: in capability mode every interface change, create, destroy and "
    "move, and every driver-private or unknown request, is ECAPMODE for "
    "root and non-root before the lookup and the privilege check; an "
    "existing interface is left unchanged");
ATF_TC_BODY(id3_refused_requests, tc)
{
	int ojid;

	ojid = id3_setup();
	t_sub(ojid, c_refused_root, NULL);
	t_sub(ojid, c_refused_user, NULL);
	t_sub(ojid, c_refused_existing, NULL);
	log_report();
}

/* ------------------------------------------------------ allowed reads --- */

#define	ID3_ADDR4	"192.0.2.1"
#define	ID3_ADDR6	"2001:db8:3::1"

static const struct acmd {
	u_long		cmd;
	const char	*name;
	int		af;
	bool		must0;	/* succeeds on an epair with both addresses */
} allowed[] = {
#define	A4(c, z)	{ c, #c, AF_INET, z }
#define	A6(c, z)	{ c, #c, AF_INET6, z }
	A4(SIOCGIFCONF, true),
	A4(SIOCIFGCLONERS, true),
	A4(SIOCGIFGMEMB, true),
	A4(SIOCGIFINDEX, true),
	A4(SIOCGIFFLAGS, true),
	A4(SIOCGIFCAP, true),
	A4(SIOCGIFCAPNV, false),
	A4(SIOCGIFDATA, true),
	A4(SIOCGIFMETRIC, true),
	A4(SIOCGIFMTU, true),
	A4(SIOCGIFPHYS, false),
	A4(SIOCGIFDESCR, false),
	A4(SIOCGIFFIB, false),
	A4(SIOCGIFRDOMAIN, false),
	A4(SIOCGHWADDR, false),
	A4(SIOCGIFGROUP, true),
	A4(SIOCGIFMAC, false),
	A4(SIOCGIFSTATUS, false),
	A4(SIOCGIFPSRCADDR, false),
	A4(SIOCGIFPDSTADDR, false),
	A4(SIOCGIFMEDIA, true),
	A4(SIOCGIFXMEDIA, false),
	A4(SIOCGIFRSSKEY, false),
	A4(SIOCGIFRSSHASH, false),
	A4(SIOCGIFDOWNREASON, false),
	A4(SIOCGIFADDR, true),
	A4(SIOCGIFBRDADDR, false),
	A4(SIOCGIFDSTADDR, false),
	A4(SIOCGIFNETMASK, true),
	A4(SIOCGIFALIAS, true),
	A6(SIOCGIFADDR_IN6, true),
	A6(SIOCGIFDSTADDR_IN6, false),
	A6(SIOCGIFNETMASK_IN6, false),
	A6(SIOCGIFAFLAG_IN6, false),
	A6(SIOCGIFALIFETIME_IN6, false),
	A6(SIOCGIFSTAT_IN6, false),
	A6(SIOCGIFSTAT_ICMP6, false),
	A6(SIOCGIFPSRCADDR_IN6, false),
	A6(SIOCGIFPDSTADDR_IN6, false),
	A6(SIOCGIFINFO_IN6, true),
	A6(SIOCGNBRINFO_IN6, false),
	A6(SIOCGSCOPE6, false),
	A6(SIOCGSCOPE6DEF, false),
	A6(SIOCGDEFIFACE_IN6, false),
#undef A4
#undef A6
};

static void
sin_set(struct sockaddr_in *sin, const char *addr)
{

	memset(sin, 0, sizeof(*sin));
	sin->sin_len = sizeof(*sin);
	sin->sin_family = AF_INET;
	inet_pton(AF_INET, addr, &sin->sin_addr);
}

static void
sin6_set(struct sockaddr_in6 *sin6, const char *addr)
{

	memset(sin6, 0, sizeof(*sin6));
	sin6->sin6_len = sizeof(*sin6);
	sin6->sin6_family = AF_INET6;
	inet_pton(AF_INET6, addr, &sin6->sin6_addr);
}

/*
 * One allowlisted read about E, its buffers set up as a program would.
 * Returns the errno; *valp a value that does not change between two reads
 * (0 where the request has none).
 */
static int
read_one(int s4, int s6, const struct acmd *a, const char *e, long *valp)
{
	static char listbuf[4096], desc[64], nvbuf[1024];
	static struct if_data ifdata;
	union {
		struct ifreq		ifr;
		struct ifconf		ifc;
		struct if_clonereq	ifcr;
		struct ifgroupreq	ifgr;
		struct ifaliasreq	ifra;
		struct in6_ifreq	ifr6;
		struct in6_ndifreq	ndif;
		char			raw[sizeof(zbuf)];
	} *u = (void *)zbuf;
	struct sockaddr_in sin;
	int err;

	memset(zbuf, 0, sizeof(zbuf));
	strlcpy(zbuf, e, IFNAMSIZ);
	*valp = 0;
	switch (a->cmd) {
	case SIOCGIFCONF:
		memset(zbuf, 0, sizeof(zbuf));
		u->ifc.ifc_len = sizeof(listbuf);
		u->ifc.ifc_buf = listbuf;
		break;
	case SIOCIFGCLONERS:
		memset(zbuf, 0, sizeof(zbuf));
		break;
	case SIOCGIFGMEMB:
		/* epair's cloner puts its interfaces in the "epair" group. */
		memset(zbuf, 0, sizeof(zbuf));
		strlcpy(u->ifgr.ifgr_name, "epair", sizeof(u->ifgr.ifgr_name));
		break;
	case SIOCGIFDATA:
		u->ifr.ifr_data = (caddr_t)&ifdata;
		break;
	case SIOCGIFDESCR:
		u->ifr.ifr_buffer.buffer = desc;
		u->ifr.ifr_buffer.length = sizeof(desc);
		break;
	case SIOCGIFCAPNV:
		u->ifr.ifr_cap_nv.buffer = nvbuf;
		u->ifr.ifr_cap_nv.buf_length = sizeof(nvbuf);
		break;
	case SIOCGIFADDR:
	case SIOCGIFBRDADDR:
	case SIOCGIFDSTADDR:
	case SIOCGIFNETMASK:
		u->ifr.ifr_addr.sa_family = AF_INET;
		break;
	case SIOCGIFALIAS:
		sin_set(&sin, ID3_ADDR4);
		memcpy(&u->ifra.ifra_addr, &sin, sizeof(sin));
		break;
	case SIOCGIFADDR_IN6:
	case SIOCGIFDSTADDR_IN6:
	case SIOCGIFNETMASK_IN6:
	case SIOCGIFAFLAG_IN6:
	case SIOCGIFALIFETIME_IN6:
		sin6_set(&u->ifr6.ifr_addr, ID3_ADDR6);
		break;
	}
	err = IFD_ERR(ioctl(a->af == AF_INET6 ? s6 : s4, a->cmd, zbuf));
	if (err != 0)
		return (err);
	switch (a->cmd) {
	case SIOCGIFCONF:
		*valp = u->ifc.ifc_len;
		break;
	case SIOCIFGCLONERS:
		*valp = u->ifcr.ifcr_total;
		break;
	case SIOCGIFGMEMB:
	case SIOCGIFGROUP:
		*valp = u->ifgr.ifgr_len;
		break;
	case SIOCGIFINDEX:
		*valp = u->ifr.ifr_index;
		break;
	case SIOCGIFFLAGS:
		*valp = (u->ifr.ifr_flags & 0xffff) |
		    (u->ifr.ifr_flagshigh << 16);
		break;
	case SIOCGIFMETRIC:
		*valp = u->ifr.ifr_metric;
		break;
	case SIOCGIFMTU:
		*valp = u->ifr.ifr_mtu;
		break;
	case SIOCGIFADDR:
	case SIOCGIFNETMASK:
		memcpy(&sin, &u->ifr.ifr_addr, sizeof(sin));
		*valp = sin.sin_addr.s_addr;
		break;
	case SIOCGDEFIFACE_IN6:
		*valp = u->ndif.ifindex;
		break;
	}
	return (0);
}

struct asweep {
	int	pre[nitems(allowed)], post[nitems(allowed)];
	long	preval[nitems(allowed)], postval[nitems(allowed)];
};

static int
c_allowed(void *arg __unused)
{
	struct in6_aliasreq ifra6;
	struct in_aliasreq ifra;
	struct asweep w;
	char e[IFNAMSIZ];
	size_t i;
	int s4, s6;

	s4 = socket(AF_INET, SOCK_DGRAM, 0);
	s6 = socket(AF_INET6, SOCK_DGRAM, 0);
	if (s4 == -1 || s6 == -1 || ifd_epair_create(s4, e, sizeof(e)) != 0)
		return (100);
	memset(&ifra, 0, sizeof(ifra));
	strlcpy(ifra.ifra_name, e, sizeof(ifra.ifra_name));
	sin_set(&ifra.ifra_addr, ID3_ADDR4);
	sin_set(&ifra.ifra_mask, "255.255.255.0");
	if (ioctl(s4, SIOCAIFADDR, &ifra) != 0)
		return (101);
	memset(&ifra6, 0, sizeof(ifra6));
	strlcpy(ifra6.ifra_name, e, sizeof(ifra6.ifra_name));
	sin6_set(&ifra6.ifra_addr, ID3_ADDR6);
	sin6_set(&ifra6.ifra_prefixmask, "ffff:ffff:ffff:ffff::");
	ifra6.ifra_lifetime.ia6t_vltime = ND6_INFINITE_LIFETIME;
	ifra6.ifra_lifetime.ia6t_pltime = ND6_INFINITE_LIFETIME;
	if (ioctl(s6, SIOCAIFADDR_IN6, &ifra6) != 0)
		return (102);

	for (i = 0; i < nitems(allowed); i++)
		w.pre[i] = read_one(s4, s6, &allowed[i], e, &w.preval[i]);
	if (cap_enter() != 0)
		return (103);
	for (i = 0; i < nitems(allowed); i++)
		w.post[i] = read_one(s4, s6, &allowed[i], e, &w.postval[i]);

	for (i = 0; i < nitems(allowed); i++) {
		T(w.post[i] != ECAPMODE, "%s, capmode: ECAPMODE",
		    allowed[i].name);
		T(w.post[i] == w.pre[i], "%s: %d in capmode, %d outside",
		    allowed[i].name, w.post[i], w.pre[i]);
		T(!allowed[i].must0 || w.pre[i] == 0, "%s outside capmode: %d",
		    allowed[i].name, w.pre[i]);
		T(w.postval[i] == w.preval[i], "%s: value %ld in capmode, "
		    "%ld outside", allowed[i].name, w.postval[i],
		    w.preval[i]);
	}
	return (0);
}

IFD_TC(id3_allowed_reads,
    "ID-10: every read on the capability-mode allowlist answers in "
    "capability mode what it answers outside it");
ATF_TC_BODY(id3_allowed_reads, tc)
{
	int ojid;

	ojid = id3_setup();
	t_sub(ojid, c_allowed, NULL);
	log_report();
}

/* --------------------------------------------------- address selection --- */

/*
 * SIOCAADDRCTL_POLICY and SIOCDADDRCTL_POLICY change the vnet's RFC 6724
 * policy table.  They are 'u' group requests, which soo_ioctl() hands to
 * in6_control() and never to ifioctl(), so ID3's allowlist does not cover
 * them; in6_control() refuses them in capability mode itself.
 */
#define	ID3_POL_A	"2001:db8:a3::"
#define	ID3_POL_B	"2001:db8:b3::"

static void
pol_ent(struct in6_addrpolicy *p, const char *prefix, bool contiguous)
{

	memset(p, 0, sizeof(*p));
	p->addr.sin6_family = p->addrmask.sin6_family = AF_INET6;
	p->addr.sin6_len = p->addrmask.sin6_len = sizeof(p->addr);
	(void)inet_pton(AF_INET6, prefix, &p->addr.sin6_addr);
	/* A /48, or a mask with a hole, which in6_src_ioctl() refuses. */
	(void)inet_pton(AF_INET6, contiguous ? "ffff:ffff:ffff::" :
	    "ffff:00ff:ffff::", &p->addrmask.sin6_addr);
	p->preced = 7;
	p->label = 33;
}

/*
 * Root: A is added outside capability mode; in capability mode adding B
 * and deleting A are ECAPMODE.
 */
static int
c_addrsel_root(void *arg __unused)
{
	struct in6_addrpolicy a, b;
	int s6;

	pol_ent(&a, ID3_POL_A, true);
	pol_ent(&b, ID3_POL_B, true);
	s6 = socket(AF_INET6, SOCK_DGRAM, 0);
	if (s6 == -1)
		return (100);
	T_ERR(0, ioctl(s6, SIOCAADDRCTL_POLICY, &a));
	if (cap_enter() != 0)
		return (101);
	T_ERR(ECAPMODE, ioctl(s6, SIOCAADDRCTL_POLICY, &b));
	T_ERR(ECAPMODE, ioctl(s6, SIOCDADDRCTL_POLICY, &a));
	return (0);
}

/* Root, outside capability mode: B was never added, A is still there. */
static int
c_addrsel_after(void *arg __unused)
{
	struct in6_addrpolicy a, b;
	int s6;

	pol_ent(&a, ID3_POL_A, true);
	pol_ent(&b, ID3_POL_B, true);
	s6 = socket(AF_INET6, SOCK_DGRAM, 0);
	if (s6 == -1)
		return (100);
	T_ERR(ESRCH, ioctl(s6, SIOCDADDRCTL_POLICY, &b));
	T_ERR(0, ioctl(s6, SIOCDADDRCTL_POLICY, &a));
	return (0);
}

/* Non-root: EPERM outside capability mode, ECAPMODE (first) in it. */
static int
c_addrsel_user(void *arg __unused)
{
	struct in6_addrpolicy b;
	int error, s6;

	if ((error = ifd_drop_root()) != 0)
		return (error);
	pol_ent(&b, ID3_POL_B, true);
	s6 = socket(AF_INET6, SOCK_DGRAM, 0);
	if (s6 == -1)
		return (100);
	T_ERR(EPERM, ioctl(s6, SIOCAADDRCTL_POLICY, &b));
	if (cap_enter() != 0)
		return (101);
	T_ERR(ECAPMODE, ioctl(s6, SIOCAADDRCTL_POLICY, &b));
	T_ERR(ECAPMODE, ioctl(s6, SIOCDADDRCTL_POLICY, &b));
	return (0);
}

IFD_TC(id3_addrsel_policy,
    "In capability mode SIOCAADDRCTL_POLICY and SIOCDADDRCTL_POLICY are "
    "ECAPMODE for root and non-root, before the privilege check, and "
    "leave the policy table as it was");
ATF_TC_BODY(id3_addrsel_policy, tc)
{
	int ojid;

	ojid = id3_setup();
	t_sub(ojid, c_addrsel_root, NULL);
	t_sub(ojid, c_addrsel_after, NULL);
	t_sub(ojid, c_addrsel_user, NULL);
	log_report();
}

/* ------------------------------------------------------- capfail trace --- */

struct ctrace {
	int	ready[2];	/* traced child -> parent: set up, trace me */
	int	go[2];		/* parent -> traced child: tracing is on */
};

/*
 * The traced child, outside capability mode: a refused interface request
 * and an allowed one, each on NONAME (ENXIO, nothing changes), and a
 * refused address selection change whose mask has a hole (EINVAL, nothing
 * changes).  Tracing starts only after it has written "ready", so the
 * steps before (jail_attach, which capability mode refuses, and its own
 * setup) are never recorded.
 */
static int
c_traced(void *arg)
{
	struct in6_addrpolicy bad;
	struct ctrace *c = arg;
	char b;
	int s, s6;

	close(c->ready[0]);
	close(c->go[1]);
	pol_ent(&bad, ID3_POL_B, false);
	s = socket(AF_INET, SOCK_DGRAM, 0);
	s6 = socket(AF_INET6, SOCK_DGRAM, 0);
	if (s == -1 || s6 == -1)
		return (100);
	if (write(c->ready[1], "r", 1) != 1)
		return (104);
	if (read(c->go[0], &b, 1) != 1)
		return (101);
	if (raw(s, SIOCSIFMTU, NONAME) != ENXIO)
		return (102);
	if (raw(s, SIOCGIFMTU, NONAME) != ENXIO)
		return (103);
	if (IFD_ERR(ioctl(s6, SIOCAADDRCTL_POLICY, &bad)) != EINVAL)
		return (105);
	return (0);
}

IFD_TC(id3_capfail_trace,
    "ID3: with KTR_CAPFAIL tracing, a request capability mode refuses is "
    "recorded outside capability mode as a refused ioctl; an allowed "
    "read is not");
ATF_TC_BODY(id3_capfail_trace, tc)
{
	struct ktr_header h;
	struct ktr_cap_fail cf;
	struct ctrace c;
	char b, path[MAXPATHLEN];
	ssize_t n;
	pid_t pid;
	int fd, nioctl, nother, ocode, ojid, otype, status;

	ojid = id3_setup();
	ATF_REQUIRE(getcwd(path, sizeof(path)) != NULL);
	ATF_REQUIRE(strlcat(path, "/ktrace.out", sizeof(path)) <
	    sizeof(path));
	fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0600);
	ATF_REQUIRE(fd >= 0);
	ATF_REQUIRE(pipe(c.ready) == 0);
	ATF_REQUIRE(pipe(c.go) == 0);
	pid = ifd_spawn(ojid, c_traced, &c);
	close(c.ready[1]);
	close(c.go[0]);
	/* The child is set up (or has exited, EOF) before tracing starts. */
	ATF_REQUIRE_EQ_MSG(1, read(c.ready[0], &b, 1),
	    "traced child not ready");
	close(c.ready[0]);
	ATF_REQUIRE_MSG(ktrace(path, KTROP_SET, KTRFAC_CAPFAIL, pid) == 0,
	    "ktrace: %s", strerror(errno));
	ATF_REQUIRE(write(c.go[1], "g", 1) == 1);
	close(c.go[1]);
	/* The child's records are written by the time it has exited. */
	status = ifd_wait(pid);
	ATF_REQUIRE_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "traced child: status %#x", status);

	nioctl = nother = 0;
	ocode = otype = -1;
	for (;;) {
		n = read(fd, &h, sizeof(h));
		if (n == 0)
			break;
		ATF_REQUIRE_EQ_MSG((ssize_t)sizeof(h), n, "header: %zd", n);
		ATF_REQUIRE(h.ktr_len >= 0 && h.ktr_len <= (int)sizeof(zbuf));
		ATF_REQUIRE_EQ(h.ktr_len, read(fd, zbuf, h.ktr_len));
		if ((h.ktr_type & ~KTR_TYPE) != KTR_CAPFAIL ||
		    h.ktr_pid != pid)
			continue;
		ATF_REQUIRE((size_t)h.ktr_len >= sizeof(cf));
		memcpy(&cf, zbuf, sizeof(cf));
		if (cf.cap_type == CAPFAIL_SYSCALL && cf.cap_code == SYS_ioctl) {
			nioctl++;
		} else {
			nother++;
			otype = cf.cap_type;
			ocode = cf.cap_code;
		}
	}
	close(fd);
	/* SIOCSIFMTU and SIOCAADDRCTL_POLICY. */
	ATF_CHECK_EQ_MSG(2, nioctl, "%d refused-ioctl records", nioctl);
	/* The last other record's type and code (system call number). */
	ATF_CHECK_EQ_MSG(0, nother, "%d other capability records (type %d, "
	    "code %d)", nother, otype, ocode);
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, id3_refused_requests);
	ATF_TP_ADD_TC(tp, id3_allowed_reads);
	ATF_TP_ADD_TC(tp, id3_addrsel_policy);
	ATF_TP_ADD_TC(tp, id3_capfail_trace);
	return (atf_no_error());
}
