/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * Slice ID2 of network-interface-descriptors.md (section 6.2): creating
 * interfaces by descriptor (ifnet_create(2)), owning descriptors, the
 * pair peer (ifnet_derive(2) with IFNET_DERIVE_PEER), and moving and
 * destroying by descriptor (IFNIOC_VMOVE, IFNIOC_VRECLAIM, IFNIOC_DESTROY).
 *
 *   ID-5    an owning descriptor's last close (and its creator's death)
 *           destroys both halves; the peer; EOPNOTSUPP without a peer
 *           method; errno order and capability mode for ifnet_create
 *   ID-6    an owning interface moved into a jail is destroyed there, not
 *           reclaimed first
 *   ID-7    the owning close of an interface destroyed already is clean
 *   ID-8b   (ID2 part) the derived-descriptor rule for peer descriptors
 *   ID-13   a moved interface is ENXIO for every right, IFNIOC_DESTROY
 *           included; IFNIOC_VRECLAIM brings it back
 *   ID-14   a reclaim racing the removal of the jail the interface is in
 *   ID-15   the authority of a move: descendant, own stack, alive, and a
 *           jail descriptor minted with PRIV_NET_SETIFVNET
 *   P-PEER  (test kernel) a pair destroyed while a peer derive is parked
 *           between its lookup and its install
 *   P-PAIR  (test kernel) an epair's published b half while its a half is
 *           not yet linked: its destroy is refused (EBUSY)
 *   ID-11 (WITNESS clean) is the guest run's verdict.
 *
 * As in the ID0 and ID1 pins, every case makes its own vnet jail O (and
 * O's children) and touches only interfaces it creates there.  The steps
 * run in children and record each failed check on a shared page
 * (ifdesc_log.h).  Ordering is by events: child exits, pipe bytes,
 * route-socket messages, a jail descriptor's NOTE_JAIL_REMOVE, and the test
 * kernel's park wait, which also ends when the parked process exits.
 */

#include <sys/param.h>
#include <sys/capsicum.h>
#include <sys/event.h>
#include <sys/socket.h>
#include <sys/sysctl.h>

/* ifnet.2 order: <net/if_desc.h> needs nothing from <net/if.h>. */
#include <net/if_desc.h>

#include <net/if.h>
#include <net/route.h>
#include <netinet/in.h>
#include <netinet6/in6_var.h>

#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>

#include "ifdesc_test.h"
#include "ifdesc_log.h"

/* ------------------------------------------------------------ helpers --- */

/* Big enough for any request structure (IOCPARM_MAX). */
static char zbuf[8192];

static int
d_raw(int fd, u_long cmd)
{

	memset(zbuf, 0, sizeof(zbuf));
	return (IFD_ERR(ioctl(fd, cmd, zbuf)));
}

/*
 * IFNIOC_INFO, with IFNI_F_MARKED cleared: a kernel with IFDESC_TEST_HOOKS
 * reports it for every descriptor whose mint marked its credential (a
 * privileged mint without IFNR_DRIVER, ifnet.2), so it depends on the
 * caller, not on the descriptor's state these cases check.
 * ifdesc_cp1_test pins it; IFNI_F_OWNING and IFNI_F_LOANED stay exact here.
 */
static int
d_info(int fd, struct ifnet_info *ii)
{
	int error;

	memset(ii, 0, sizeof(*ii));
	error = IFD_ERR(ioctl(fd, IFNIOC_INFO, ii));
	ii->ifni_flags &= ~IFNI_F_MARKED;
	return (error);
}

static int
d_getmtu(int fd, int *mtup)
{
	struct ifreq ifr;

	memset(&ifr, 0, sizeof(ifr));
	if (ioctl(fd, SIOCGIFMTU, &ifr) == -1)
		return (errno);
	*mtup = ifr.ifr_mtu;
	return (0);
}

static int
d_setmtu(int fd, int mtu)
{
	struct ifreq ifr;

	memset(&ifr, 0, sizeof(ifr));
	ifr.ifr_mtu = mtu;
	return (IFD_ERR(ioctl(fd, SIOCSIFMTU, &ifr)));
}

static int
d_vmove(int fd, u_long cmd, int jfd)
{

	return (IFD_ERR(ioctl(fd, cmd, &jfd)));
}

static int
d_destroy(int fd)
{

	return (IFD_ERR(ioctl(fd, IFNIOC_DESTROY)));
}

/* The name the descriptor reports, or "" (then a check has failed). */
static void
d_name(int fd, char *name, size_t len)
{
	struct ifnet_info ii;

	name[0] = '\0';
	if (d_info(fd, &ii) == 0)
		strlcpy(name, ii.ifni_name, len);
}

/* An epair created by descriptor; its a half's name in a, b's in b. */
static int
create_epair(uint64_t rights, int flags, char *a, char *b)
{
	int fd;

	a[0] = b[0] = '\0';
	fd = ifnet_create("epair", NULL, 0, rights, flags);
	T(fd >= 0, "ifnet_create(epair): %s", strerror(errno));
	if (fd >= 0) {
		d_name(fd, a, IFNAMSIZ);
		ifd_peer_name(a, b, IFNAMSIZ);
	}
	return (fd);
}

/* POLLHUP on fd now (the interface is destroyed): 1, 0, or -1. */
static int
hup_now(int fd)
{
	struct pollfd pfd;

	pfd.fd = fd;
	pfd.events = POLLIN;
	pfd.revents = 0;
	if (poll(&pfd, 1, 0) == -1)
		return (-1);
	return ((pfd.revents & POLLHUP) != 0);
}

static int
xfer_state(int fd)
{
	int st;

	return (cap_xfer_get(fd, &st) == 0 ? st : -1);
}

/* A jail descriptor for jid (JAIL_GET_DESC), minted by the caller. */
static int
jdesc_get(int jid)
{
	struct iovec iov[4];
	int fd;

	fd = -1;
	iov[0].iov_base = __DECONST(char *, "jid");
	iov[0].iov_len = sizeof("jid");
	iov[1].iov_base = &jid;
	iov[1].iov_len = sizeof(jid);
	iov[2].iov_base = __DECONST(char *, "desc");
	iov[2].iov_len = sizeof("desc");
	iov[3].iov_base = &fd;
	iov[3].iov_len = sizeof(fd);
	if (jail_get(iov, nitems(iov), JAIL_GET_DESC) == -1)
		return (-1);
	return (fd);
}

/*
 * A persistent child jail of parent at "/" that shares its parent's
 * network stack (no vnet), for the EINVAL of a move into it.
 */
static int
plain_jail(const char *parent, const char *name)
{
	struct iovec iov[8];
	char full[MAXHOSTNAMELEN], errmsg[256];
	int jid, n;

	ATF_REQUIRE((size_t)snprintf(full, sizeof(full), "%s.%s", parent,
	    name) < sizeof(full));
	n = 0;
#define	JIOV(s, l) do {							\
	ATF_REQUIRE(n < (int)nitems(iov));				\
	iov[n].iov_base = __DECONST(char *, (s));			\
	iov[n++].iov_len = (l);						\
} while (0)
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

/* A vnet child of parent with an owning jail descriptor in *jdp. */
static int
owned_jail(const char *parent, const char *name, int *jdp)
{
	struct iovec iov[16];
	char full[MAXHOSTNAMELEN], errmsg[256];
	int childmax, jid, n, vnet;

	ATF_REQUIRE((size_t)snprintf(full, sizeof(full), "%s.%s", parent,
	    name) < sizeof(full));
	vnet = JAIL_SYS_NEW;
	childmax = 0;
	*jdp = -1;
	n = 0;
#define	JIOV(s, l) do {							\
	ATF_REQUIRE(n < (int)nitems(iov));				\
	iov[n].iov_base = __DECONST(char *, (s));			\
	iov[n++].iov_len = (l);						\
} while (0)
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
	JIOV("desc", sizeof("desc"));
	JIOV(jdp, sizeof(*jdp));
	errmsg[0] = '\0';
	JIOV("errmsg", sizeof("errmsg"));
	JIOV(errmsg, sizeof(errmsg));
#undef JIOV
	ifd_made(full);
	jid = jail_set(iov, n, JAIL_CREATE | JAIL_OWN_DESC);
	ATF_REQUIRE_MSG(jid > 0 && *jdp >= 0, "jail_set %s: %s (%s)", full,
	    strerror(errno), errmsg);
	return (jid);
}

/*
 * Read the route socket rs until an RTM_IFANNOUNCE IFAN_DEPARTURE of
 * name; 1 if an IFAN_ARRIVAL of other arrived before it, else 0.  A
 * blocking read: the departure or the ATF timeout ends it.
 */
static int
rts_arrival_before_departure(int rs, const char *name, const char *other)
{
	union {
		struct rt_msghdr	rtm;
		struct if_announcemsghdr ifan;
		char			buf[2048];
	} m;
	ssize_t n;
	int arrived;

	arrived = 0;
	for (;;) {
		n = recv(rs, &m, sizeof(m), 0);
		if (n <= 0) {
			t_fail(__LINE__, "route socket: %s",
			    n == 0 ? "closed" : strerror(errno));
			return (arrived);
		}
		if ((size_t)n < sizeof(m.ifan) ||
		    m.rtm.rtm_type != RTM_IFANNOUNCE)
			continue;
		if (m.ifan.ifan_what == IFAN_ARRIVAL &&
		    strncmp(m.ifan.ifan_name, other, IFNAMSIZ) == 0)
			arrived = 1;
		if (m.ifan.ifan_what == IFAN_DEPARTURE &&
		    strncmp(m.ifan.ifan_name, name, IFNAMSIZ) == 0)
			return (arrived);
	}
}

/* --------------------------------------------- test-kernel park points --- */

#define	PARK_CREATE	"debug.ifdesc.test_park_create"
#define	PARK_PEER	"debug.ifdesc.test_park_peer"
#define	PARK_WAIT	"debug.ifdesc.test_park_wait"
#define	PARK_RELEASE	"debug.ifdesc.test_park_release"

static void
require_hooks(void)
{
	size_t len;

	len = 0;
	if (sysctlbyname(PARK_WAIT, NULL, &len, NULL, 0) != 0)
		atf_tc_skip("DEFERRED_TEST_KERNEL_TIER: needs the park points "
		    "of the test kernel (GENERIC-TEST, %s)", PARK_WAIT);
}

static int
knob_write(const char *knob, int v)
{

	return (sysctlbyname(knob, NULL, NULL, &v, sizeof(v)) == 0 ? 0 :
	    errno);
}

/* Release a park the case may have left (cleanup; no ATF calls). */
static void
park_cleanup(void)
{

	(void)knob_write(PARK_RELEASE, 1);
}

#define	ID2_TC(name, d)							\
	ATF_TC_WITH_CLEANUP(name);					\
	ATF_TC_HEAD(name, tc)						\
	{								\
		atf_tc_set_md_var(tc, "descr", d);			\
		atf_tc_set_md_var(tc, "require.user", "root");		\
	}								\
	ATF_TC_CLEANUP(name, tc)					\
	{								\
		park_cleanup();						\
		ifd_cleanup();						\
	}

struct id2_arg {
	int	ojid;		/* O */
	int	jjid;		/* J, O's vnet child (0: none) */
	int	jd;		/* a jail descriptor for J (-1: none) */
	int	us;		/* a unix socket, or a pipe end */
	char	o[MAXHOSTNAMELEN];
};

static void
id2_setup(struct id2_arg *a, bool child)
{
	char j[MAXHOSTNAMELEN];

	log_init();
	a->ojid = ifd_jail(NULL, "o", 8, a->o, sizeof(a->o));
	a->jjid = child ? ifd_jail(a->o, "j", 0, j, sizeof(j)) : 0;
	a->jd = -1;
	a->us = -1;
}

/* ------------------------------------------------------------- ID-5 --- */

static int
c5_nobody(void *arg __unused)
{

	T_RET(0, ifd_drop_root());
	/* The arguments first, then the creation privilege, then the cloner. */
	T_ERR(EINVAL, ifnet_create("epair", NULL, 0, IFNR_INFO, 0x80));
	T_ERR(EPERM, ifnet_create("epair", NULL, 0, IFNR_INFO, 0));
	T_ERR(EPERM, ifnet_create("nosuchclone", NULL, 0, IFNR_INFO, 0));
	return (0);
}

static int
c5_capmode(void *arg __unused)
{

	T_ERR(0, cap_enter());
	T_ERR(ECAPMODE, ifnet_create("epair", NULL, 0, IFNR_INFO,
	    IFNET_F_OWNING));
	return (0);
}

/* A non-root holder in capability mode destroys by descriptor. */
static int
c5_destroy_holder(void *arg)
{
	int fd = *(int *)arg;

	T_RET(0, ifd_drop_root());
	T_ERR(0, cap_enter());
	T_RET(0, d_destroy(fd));
	return (0);
}

static int
c5_body(void *arg __unused)
{
	struct ifnet_info ii;
	char a[IFNAMSIZ], b[IFNAMSIZ];
	int dd, d, fd, s, x;

	s = socket(AF_INET, SOCK_DGRAM, 0);
	if (s == -1)
		return (100);

	/* Errno order (ID-9): arguments, the name's copyin, the cloner. */
	x = 0;
	T_ERR(EINVAL, ifnet_create("epair", NULL, 0, IFNR_INFO, 0x80));
	T_ERR(EINVAL, ifnet_create("epair", NULL, 0, IFNR_INFO,
	    IFNET_DERIVE_PEER));
	T_ERR(EINVAL, ifnet_create("epair", NULL, 0, 1ULL << 40, 0));
	T_ERR(EINVAL, ifnet_create("epair", NULL, 4, IFNR_INFO, 0));
	T_ERR(EINVAL, ifnet_create("epair", &x, 0, IFNR_INFO, 0));
	T_ERR(EINVAL, ifnet_create((const char *)1, NULL, 0, IFNR_INFO,
	    0x80));
	T_ERR(EFAULT, ifnet_create((const char *)1, NULL, 0, IFNR_INFO, 0));
	T_ERR(EINVAL, ifnet_create("nosuchclone", NULL, 0, IFNR_INFO, 0));
	/* A cloner's name, never an interface name with its unit. */
	T_ERR(EINVAL, ifnet_create("epair0", NULL, 0, IFNR_INFO, 0));
	t_sub(0, c5_nobody, NULL);
	t_sub(0, c5_capmode, NULL);

	/* Owning: the last close destroys both halves. */
	fd = create_epair(IFNR_ALL, IFNET_F_OWNING, a, b);
	T_RET(0, d_info(fd, &ii));
	T(ii.ifni_flags == IFNI_F_OWNING, "owning flags %#x", ii.ifni_flags);
	T(ii.ifni_rights == IFNR_ALL, "rights %#jx",
	    (uintmax_t)ii.ifni_rights);
	T_RET(0, ifd_getflags(s, a, NULL));
	T_RET(0, ifd_getflags(s, b, NULL));
	T_ERR(0, close(fd));
	T_RET(ENXIO, ifd_getflags(s, a, NULL));
	T_RET(ENXIO, ifd_getflags(s, b, NULL));

	/* Not owning: the interface stays. */
	fd = create_epair(IFNR_INFO, 0, a, b);
	T_RET(0, d_info(fd, &ii));
	T(ii.ifni_flags == 0, "plain flags %#x", ii.ifni_flags);
	T_ERR(0, close(fd));
	T_RET(0, ifd_getflags(s, a, NULL));
	T_RET(0, ifd_destroy(s, a));

	/* A derived descriptor never owns; the file's last close counts. */
	fd = create_epair(IFNR_ALL, IFNET_F_OWNING, a, b);
	d = ifnet_derive(fd, IFNR_INFO, 0);
	T(d >= 0, "derive: %s", strerror(errno));
	T_RET(0, d_info(d, &ii));
	T(ii.ifni_flags == 0, "derived flags %#x", ii.ifni_flags);
	T_ERR(0, close(d));
	T_RET(0, ifd_getflags(s, a, NULL));
	dd = dup(fd);
	T_ERR(0, close(fd));
	T_RET(0, ifd_getflags(s, a, NULL));
	T_ERR(0, close(dd));
	T_RET(ENXIO, ifd_getflags(s, a, NULL));
	T_RET(ENXIO, ifd_getflags(s, b, NULL));

	/* Another cloner: lo, by its cloner name only. */
	fd = ifnet_create("lo", NULL, 0, IFNR_INFO, IFNET_F_OWNING);
	T(fd >= 0, "ifnet_create(lo): %s", strerror(errno));
	d_name(fd, a, sizeof(a));
	T(strncmp(a, "lo", 2) == 0 && strcmp(a, "lo0") != 0, "lo name %s", a);
	T_RET(0, ifd_getflags(s, a, NULL));
	T_ERR(0, close(fd));
	T_RET(ENXIO, ifd_getflags(s, a, NULL));

	/*
	 * IFNIOC_DESTROY: holding IFNR_DESTROY is enough (a non-root holder
	 * in capability mode); then the descriptor hangs up and a second
	 * destroy is ENXIO.  Without the right: ENOTCAPABLE.
	 */
	fd = create_epair(IFNR_INFO | IFNR_DESTROY | IFNR_DERIVE, 0, a, b);
	d = ifnet_derive(fd, IFNR_INFO, 0);
	T_RET(ENOTCAPABLE, d_destroy(d));
	close(d);
	t_sub(0, c5_destroy_holder, &fd);
	T_RET(ENXIO, ifd_getflags(s, a, NULL));
	T_RET(ENXIO, ifd_getflags(s, b, NULL));
	T(hup_now(fd) == 1, "no POLLHUP after IFNIOC_DESTROY");
	T_RET(ENXIO, d_destroy(fd));
	T_ERR(0, close(fd));
	close(s);
	return (0);
}

ID2_TC(id2_create_owning,
    "ID-5: ifnet_create's errno order and capability mode; an owning "
    "descriptor's last close destroys the pair, a plain one does not");
ATF_TC_BODY(id2_create_owning, tc)
{
	struct id2_arg a;

	id2_setup(&a, false);
	ifd_run(a.ojid, c5_body, &a);
	log_report();
}

/* The creator: an owning epair, its name on the page, then wait. */
static int
c5c_creator(void *arg)
{
	struct id2_arg *a = arg;
	char c, b[IFNAMSIZ];
	int fd;

	fd = create_epair(IFNR_INFO, IFNET_F_OWNING, L->name[0], b);
	if (fd < 0)
		return (0);
	c = 'c';
	if (write(a->us, &c, 1) != 1)
		return (101);
	/* Until killed: a read of a pipe nobody writes to. */
	(void)read(a->us, &c, 1);
	return (0);
}

static int
c5c_body(void *arg)
{
	struct id2_arg *a = arg, ca;
	char c, b[IFNAMSIZ];
	int p[2], s, status;
	pid_t pid;

	s = socket(AF_INET, SOCK_DGRAM, 0);
	if (s == -1 || socketpair(AF_UNIX, SOCK_STREAM, 0, p) != 0)
		return (100);
	ca = *a;
	ca.us = p[1];
	(void)fflush(NULL);
	pid = fork();
	if (pid == -1)
		return (101);
	if (pid == 0)
		_exit(c5c_creator(&ca));
	close(p[1]);
	T(read(p[0], &c, 1) == 1, "the creator made no interface");
	ifd_peer_name(L->name[0], b, sizeof(b));
	T_RET(0, ifd_getflags(s, L->name[0], NULL));
	T_ERR(0, kill(pid, SIGKILL));
	T(waitpid(pid, &status, 0) == pid && WIFSIGNALED(status),
	    "creator status %#x", status);
	/* Its exit closed the owning descriptor: the pair is gone. */
	T_RET(ENXIO, ifd_getflags(s, L->name[0], NULL));
	T_RET(ENXIO, ifd_getflags(s, b, NULL));
	close(p[0]);
	close(s);
	return (0);
}

ID2_TC(id2_creator_killed,
    "ID-5: the owning descriptor of a killed creator destroys the pair");
ATF_TC_BODY(id2_creator_killed, tc)
{
	struct id2_arg a;

	id2_setup(&a, false);
	ifd_run(a.ojid, c5c_body, &a);
	log_report();
}

/* ---------------------------------------------------- ID-5, ID-8b peer --- */

struct c5p_arg {
	int	fd;
	char	b[IFNAMSIZ];
};

/* In J as nobody: the peer of O's root-minted descriptor works in O. */
static int
c5p_other(void *arg)
{
	struct c5p_arg *c = arg;
	struct ifnet_info ii;
	int q, s, mtu;

	T_RET(0, ifd_drop_root());
	s = socket(AF_INET, SOCK_DGRAM, 0);
	T_RET(ENXIO, ifd_getmtu(s, c->b, &mtu));
	q = ifnet_derive(c->fd, IFNR_INFO | IFNR_MTU, IFNET_DERIVE_PEER);
	T(q >= 0, "peer in J as nobody: %s", strerror(errno));
	if (q < 0)
		return (0);
	T_RET(0, d_info(q, &ii));
	T(strcmp(ii.ifni_name, c->b) == 0, "peer name %s", ii.ifni_name);
	T_RET(0, d_setmtu(q, 1280));
	return (0);
}

static int
c5p_capmode(void *arg)
{
	struct c5p_arg *c = arg;
	struct ifnet_info ii;
	int q;

	T_ERR(0, cap_enter());
	q = ifnet_derive(c->fd, IFNR_INFO, IFNET_DERIVE_PEER);
	T(q >= 0, "peer in capability mode: %s", strerror(errno));
	T_RET(0, d_info(q, &ii));
	T(strcmp(ii.ifni_name, c->b) == 0, "peer name %s", ii.ifni_name);
	return (0);
}

static int
c5p_body(void *arg)
{
	struct id2_arg *ia = arg;
	struct c5p_arg c;
	struct ifnet_info ii;
	char a[IFNAMSIZ];
	int d, fd, l, mtu, p, pp, s, src, st;

	s = socket(AF_INET, SOCK_DGRAM, 0);
	if (s == -1)
		return (100);
	fd = create_epair(IFNR_ALL, IFNET_F_OWNING, a, c.b);
	c.fd = fd;

	/* The b half, not owning, with the rights asked for. */
	p = ifnet_derive(fd, IFNR_INFO | IFNR_MTU | IFNR_DERIVE,
	    IFNET_DERIVE_PEER);
	T(p >= 0, "peer: %s", strerror(errno));
	T_RET(0, d_info(p, &ii));
	T(strcmp(ii.ifni_name, c.b) == 0, "peer name %s, b is %s",
	    ii.ifni_name, c.b);
	T(ii.ifni_flags == 0, "peer flags %#x", ii.ifni_flags);
	T(ii.ifni_rights == (IFNR_INFO | IFNR_MTU | IFNR_DERIVE),
	    "peer rights %#jx", (uintmax_t)ii.ifni_rights);
	T_RET(0, d_setmtu(p, 1300));
	T_RET(0, ifd_getmtu(s, c.b, &mtu));
	T(mtu == 1300, "b's MTU by name %d", mtu);
	/* And back: the peer's peer is the a half. */
	pp = ifnet_derive(p, IFNR_INFO, IFNET_DERIVE_PEER);
	T(pp >= 0, "peer of the peer: %s", strerror(errno));
	d_name(pp, ii.ifni_name, sizeof(ii.ifni_name));
	T(strcmp(ii.ifni_name, a) == 0, "peer of the peer %s", ii.ifni_name);
	close(pp);
	/* Narrowing only; IFNR_DERIVE needed. */
	T_ERR(ENOTCAPABLE, ifnet_derive(p, IFNR_INFO | IFNR_FLAGS,
	    IFNET_DERIVE_PEER));
	d = ifnet_derive(fd, IFNR_INFO, 0);
	T_ERR(ENOTCAPABLE, ifnet_derive(d, IFNR_INFO, IFNET_DERIVE_PEER));
	close(d);
	close(p);

	/* A cloner without a peer method. */
	l = ifnet_create("lo", NULL, 0, IFNR_INFO | IFNR_DERIVE,
	    IFNET_F_OWNING);
	T(l >= 0, "ifnet_create(lo): %s", strerror(errno));
	T_ERR(EOPNOTSUPP, ifnet_derive(l, IFNR_INFO, IFNET_DERIVE_PEER));
	close(l);

	/* ID-8b: the peer is no looser than the entry named. */
	src = ifnet_derive(fd, IFNR_INFO | IFNR_DERIVE, 0);
	T_ERR(0, cap_xfer_limit(src, CAP_XFER_NONE));
	T_ERR(0, cap_cloexec_limit(src, CAP_CLOEXEC_LOCKED));
	T_ERR(0, cap_clofork_limit(src, CAP_CLOFORK_LOCKED));
	p = ifnet_derive(src, IFNR_INFO, IFNET_DERIVE_PEER);
	T(p >= 0, "peer of a limited entry: %s", strerror(errno));
	T(xfer_state(p) == CAP_XFER_NONE, "peer transfer state %d",
	    xfer_state(p));
	T(cap_cloexec_get(p, &st) == 0 && st == CAP_CLOEXEC_LOCKED,
	    "peer close-on-exec state %d", st);
	T(cap_clofork_get(p, &st) == 0 && st == CAP_CLOFORK_LOCKED,
	    "peer close-on-fork state %d", st);
	close(p);
	close(src);

	/* A non-root holder in another jail: the minter's stack. */
	t_sub(ia->jjid, c5p_other, &c);
	T_RET(0, ifd_getmtu(s, c.b, &mtu));
	T(mtu == 1280, "b's MTU by name in O %d", mtu);
	t_sub(0, c5p_capmode, &c);

	/* The b half loaned to J: its peer descriptor waits for it. */
	T_RET(0, ifd_vmove(s, SIOCSIFVNET, c.b, ia->jjid, NULL, 0));
	p = ifnet_derive(fd, IFNR_INFO | IFNR_MTU, IFNET_DERIVE_PEER);
	T(p >= 0, "peer while loaned: %s", strerror(errno));
	T_RET(ENXIO, d_getmtu(p, &mtu));
	T_RET(0, ifd_vmove(s, SIOCSIFRVNET, c.b, ia->jjid, NULL, 0));
	T_RET(0, d_getmtu(p, &mtu));

	/* Destroyed: no peer (ENXIO), and the peer descriptor hangs up. */
	T_RET(0, ifd_destroy(s, a));
	T_ERR(ENXIO, ifnet_derive(fd, IFNR_INFO, IFNET_DERIVE_PEER));
	T(hup_now(p) == 1, "the peer descriptor did not hang up");
	close(p);
	T_ERR(0, close(fd));
	close(s);
	return (0);
}

ID2_TC(id2_peer,
    "ID-5, ID-8b: IFNET_DERIVE_PEER gives the other half, never owning, "
    "no looser than its source entry, in the minter's stack");
ATF_TC_BODY(id2_peer, tc)
{
	struct id2_arg a;

	id2_setup(&a, true);
	ifd_run(a.ojid, c5p_body, &a);
	log_report();
}

/* ------------------------------------------- P-PEER (test kernel) --- */

/*
 * In O: an owning epair, then, once the host armed the park, the peer
 * derive, which parks with the b half referenced.  The host destroys the
 * pair meanwhile; released, the derive installs a hung-up descriptor.
 */
static int
cpp_child(void *arg)
{
	struct id2_arg *a = arg;
	struct ifnet_info ii;
	char c, b[IFNAMSIZ];
	int fd, q, mtu;

	fd = create_epair(IFNR_ALL, IFNET_F_OWNING, L->name[0], b);
	c = 'r';
	if (fd < 0 || write(a->us, &c, 1) != 1 || read(a->us, &c, 1) != 1)
		return (101);
	q = ifnet_derive(fd, IFNR_INFO | IFNR_MTU, IFNET_DERIVE_PEER);
	T(q >= 0, "parked peer derive: %s", strerror(errno));
	if (q >= 0) {
		T_RET(ENXIO, d_info(q, &ii));
		T_RET(ENXIO, d_getmtu(q, &mtu));
		T(hup_now(q) == 1, "the parked peer did not hang up");
		T_ERR(0, close(q));
	}
	/* Owning, of an interface destroyed by name: a clean close. */
	T_ERR(0, close(fd));
	return (0);
}

/* In O, while the derive is parked: destroy the pair by name. */
static int
cpp_destroy(void *arg __unused)
{
	int s;

	s = socket(AF_INET, SOCK_DGRAM, 0);
	if (s == -1)
		return (100);
	T_RET(0, ifd_destroy(s, L->name[0]));
	T_RET(ENXIO, ifd_getflags(s, L->name[0], NULL));
	T_RET(ENXIO, ifd_getflags(s, L->name[1], NULL));
	close(s);
	return (0);
}

ID2_TC(id2_peer_parked,
    "P-PEER: a pair destroyed while a peer derive is parked between its "
    "lookup and its install: the install hangs up, nothing is freed early");
ATF_TC_BODY(id2_peer_parked, tc)
{
	struct id2_arg a;
	char c, b[IFNAMSIZ];
	int sp[2], status;
	pid_t pid;

	require_hooks();
	id2_setup(&a, false);
	ATF_REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, sp) == 0);
	a.us = sp[1];
	pid = ifd_spawn(a.ojid, cpp_child, &a);
	close(sp[1]);
	ATF_REQUIRE_MSG(read(sp[0], &c, 1) == 1, "no epair from the child");
	ATF_REQUIRE_EQ(0, knob_write(PARK_PEER, pid));
	c = 'g';
	ATF_REQUIRE(write(sp[0], &c, 1) == 1);
	/* ESRCH: the child exited without parking. */
	ATF_REQUIRE_EQ_MSG(0, knob_write(PARK_WAIT, 1), "park wait: %s",
	    strerror(errno));
	ifd_peer_name(L->name[0], b, sizeof(b));
	strlcpy(L->name[1], b, IFNAMSIZ);
	ifd_run(a.ojid, cpp_destroy, NULL);
	ATF_REQUIRE_EQ(0, knob_write(PARK_RELEASE, 1));
	status = ifd_wait(pid);
	ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "child status %#x", status);
	close(sp[0]);
	log_report();
}

/* ------------------------------------------- P-PAIR (test kernel) --- */

/*
 * The first epair of O's own stack is unit 0 (the cloner allocates the
 * lowest free unit; nothing else in O makes one before this).
 */
#define	PAIR_A	"epair0a"
#define	PAIR_B	"epair0b"

/*
 * In O: once the host armed the park, an owning ifnet_create of an epair,
 * which parks after the driver made both halves, with the b half on the
 * cloner's list and the a half not yet.  Released, it completes.
 */
static int
cpair_child(void *arg)
{
	struct id2_arg *a = arg;
	struct ifnet_info ii;
	char c;
	int fd, s;

	if (read(a->us, &c, 1) != 1)
		return (101);
	s = socket(AF_INET, SOCK_DGRAM, 0);
	fd = ifnet_create("epair", NULL, 0, IFNR_ALL, IFNET_F_OWNING);
	T(fd >= 0, "parked ifnet_create: %s", strerror(errno));
	if (fd < 0)
		return (0);
	T_RET(0, d_info(fd, &ii));
	T(strcmp(ii.ifni_name, PAIR_A) == 0, "created %s", ii.ifni_name);
	T(ii.ifni_flags == IFNI_F_OWNING, "flags %#x", ii.ifni_flags);
	/* The pair is whole and works; the owning close destroys it. */
	T_RET(0, ifd_getflags(s, PAIR_A, NULL));
	T_RET(0, ifd_getflags(s, PAIR_B, NULL));
	T_RET(0, d_setmtu(fd, 1280));
	T_ERR(0, close(fd));
	T_RET(ENXIO, ifd_getflags(s, PAIR_A, NULL));
	T_RET(ENXIO, ifd_getflags(s, PAIR_B, NULL));
	return (0);
}

/* In O, while the creation is parked. */
static int
cpair_destroy(void *arg __unused)
{
	int s;

	s = socket(AF_INET, SOCK_DGRAM, 0);
	if (s == -1)
		return (100);
	/* Both halves are attached and visible by name. */
	T_RET(0, ifd_getflags(s, PAIR_A, NULL));
	T_RET(0, ifd_getflags(s, PAIR_B, NULL));
	/* The b half is linked, its a half not: refused, not torn down. */
	T_RET(EBUSY, ifd_destroy(s, PAIR_B));
	/* The a half is not on the cloner's list yet (as on FreeBSD). */
	T_RET(ENXIO, ifd_destroy(s, PAIR_A));
	T_RET(0, ifd_getflags(s, PAIR_A, NULL));
	T_RET(0, ifd_getflags(s, PAIR_B, NULL));
	close(s);
	return (0);
}

ID2_TC(id2_pair_published,
    "P-PAIR: while an epair's creation has linked only its b half, a "
    "destroy of the b half is refused (EBUSY) and the creation completes");
ATF_TC_BODY(id2_pair_published, tc)
{
	struct id2_arg a;
	char c;
	int p[2], status;
	pid_t pid;

	require_hooks();
	id2_setup(&a, false);
	ATF_REQUIRE(pipe(p) == 0);
	a.us = p[0];
	pid = ifd_spawn(a.ojid, cpair_child, &a);
	close(p[0]);
	ATF_REQUIRE_EQ(0, knob_write(PARK_CREATE, pid));
	c = 'g';
	ATF_REQUIRE(write(p[1], &c, 1) == 1);
	/* ESRCH: the child exited without parking. */
	ATF_REQUIRE_EQ_MSG(0, knob_write(PARK_WAIT, 1), "park wait: %s",
	    strerror(errno));
	ifd_run(a.ojid, cpair_destroy, NULL);
	ATF_REQUIRE_EQ(0, knob_write(PARK_RELEASE, 1));
	status = ifd_wait(pid);
	ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "child status %#x", status);
	close(p[1]);
	log_report();
}

/* -------------------------------------------------------- ID-13, ID-6 --- */

/* In J: an epair of J's own stack, so its names clash with O's. */
static int
c13_j_epair(void *arg __unused)
{
	int s;

	s = socket(AF_INET, SOCK_DGRAM, 0);
	if (s == -1 || ifd_epair_create(s, L->name[2], IFNAMSIZ) != 0)
		return (100);
	return (0);
}

static int
c13_j_destroy(void *arg __unused)
{
	int s;

	s = socket(AF_INET, SOCK_DGRAM, 0);
	if (s == -1)
		return (100);
	T_RET(0, ifd_destroy(s, L->name[2]));
	return (0);
}

/* In J: the error of SIOCGIFFLAGS by name of L->name[3]. */
static int
c13_j_flags(void *arg __unused)
{
	int s;

	s = socket(AF_INET, SOCK_DGRAM, 0);
	if (s == -1)
		return (100);
	L->val = ifd_getflags(s, L->name[3], NULL);
	return (0);
}

static const struct {
	u_long		cmd;
	const char	*name;
} away[] = {
	{ SIOCGIFFLAGS, "SIOCGIFFLAGS" },
	{ IFNIOC_INFO, "IFNIOC_INFO" },
	{ SIOCGIFADDR_IN6, "SIOCGIFADDR_IN6" },
	{ SIOCSIFFLAGS, "SIOCSIFFLAGS" },
	{ SIOCSIFMTU, "SIOCSIFMTU" },
	{ SIOCAIFADDR, "SIOCAIFADDR" },
	{ SIOCSIFDESCR, "SIOCSIFDESCR" },
	{ SIOCAIFGROUP, "SIOCAIFGROUP" },
	{ SIOCSIFLLADDR, "SIOCSIFLLADDR" },
	{ SIOCSIFNAME, "SIOCSIFNAME" },
	{ IFNIOC_DESTROY, "IFNIOC_DESTROY" },
};

static int
c13_body(void *arg)
{
	struct id2_arg *ia = arg;
	char a[IFNAMSIZ], b[IFNAMSIZ];
	size_t n;
	int err, fd, mtu, o, rsj, rso, s;

	s = socket(AF_INET, SOCK_DGRAM, 0);
	if (s == -1)
		return (100);
	fd = create_epair(IFNR_ALL, 0, a, b);
	strlcpy(L->name[3], a, IFNAMSIZ);

	/* A name taken in J: EEXIST, as SIOCSIFVNET (J's own epair0a). */
	t_sub(ia->jjid, c13_j_epair, NULL);
	T(strcmp(L->name[2], a) == 0, "J's epair %s, O's %s", L->name[2], a);
	T_RET(EEXIST, d_vmove(fd, IFNIOC_VMOVE, ia->jd));
	t_sub(ia->jjid, c13_j_destroy, NULL);

	/* Into J: ENXIO for every request, IFNIOC_DESTROY included. */
	T_RET(0, d_vmove(fd, IFNIOC_VMOVE, ia->jd));
	T_RET(ENXIO, ifd_getflags(s, a, NULL));
	for (n = 0; n < nitems(away); n++) {
		err = d_raw(fd, away[n].cmd);
		T(err == ENXIO, "%s while in J: %d (%s)", away[n].name, err,
		    strerror(err));
	}
	T_RET(ENXIO, d_vmove(fd, IFNIOC_VMOVE, ia->jd));
	/* The interface survived IFNIOC_DESTROY: it is in J. */
	L->val = -1;
	t_sub(ia->jjid, c13_j_flags, NULL);
	T(L->val == 0, "in J by name: %d", L->val);

	/* Reclaimed: it works again, and a second reclaim is ENXIO. */
	T_RET(0, d_vmove(fd, IFNIOC_VRECLAIM, ia->jd));
	T_RET(0, d_getmtu(fd, &mtu));
	T_RET(0, ifd_getflags(s, a, NULL));
	T_RET(ENXIO, d_vmove(fd, IFNIOC_VRECLAIM, ia->jd));

	/* IFNIOC_DESTROY in the minter's stack. */
	T_RET(0, d_destroy(fd));
	T_RET(ENXIO, ifd_getflags(s, a, NULL));
	T_RET(ENXIO, ifd_getflags(s, b, NULL));
	T(hup_now(fd) == 1, "no POLLHUP after IFNIOC_DESTROY");
	T_ERR(0, close(fd));

	/*
	 * ID-6: an owning descriptor's interface moved into J is destroyed
	 * there by the close.  O's route socket, open from before the move,
	 * shows the move's departure of the a half and then the destroy's
	 * departure of the b half, with no arrival of the a half between
	 * them (a reclaim first would announce one).
	 */
	o = create_epair(IFNR_ALL, IFNET_F_OWNING, a, b);
	strlcpy(L->name[3], a, IFNAMSIZ);
	rso = socket(PF_ROUTE, SOCK_RAW, AF_UNSPEC);
	T(rso != -1, "route socket: %s", strerror(errno));
	T_RET(0, d_vmove(o, IFNIOC_VMOVE, ia->jd));
	rsj = ifd_jail_socket(ia->jjid, PF_ROUTE, SOCK_RAW, AF_UNSPEC);
	T_ERR(0, close(o));
	/*
	 * The close destroys before it returns: the state first, so a
	 * close that destroyed nothing fails here instead of waiting for a
	 * departure that never comes; then the announcements it queued.
	 */
	L->val = -1;
	t_sub(ia->jjid, c13_j_flags, NULL);
	T(L->val == ENXIO, "in J by name after the close: %d", L->val);
	err = ifd_getflags(s, b, NULL);
	T(err == ENXIO, "b in O by name after the close: %d", err);
	T_RET(ENXIO, ifd_getflags(s, a, NULL));
	if (L->val == ENXIO && err == ENXIO) {
		T(rts_arrival_before_departure(rso, b, a) == 0,
		    "the a half came back to O before the destroy");
		ifd_rts_announce(rsj, a, IFAN_DEPARTURE, NULL);
	}
	close(rsj);
	close(rso);
	close(s);
	return (0);
}

ID2_TC(id2_move_and_destroy,
    "ID-13, ID-6: a moved interface is ENXIO for every request until "
    "IFNIOC_VRECLAIM; an owning close destroys it where it is");
ATF_TC_BODY(id2_move_and_destroy, tc)
{
	struct id2_arg a;

	id2_setup(&a, true);
	a.jd = jdesc_get(a.jjid);
	ATF_REQUIRE_MSG(a.jd >= 0, "jail descriptor: %s", strerror(errno));
	ifd_run(a.ojid, c13_body, &a);
	log_report();
}

/*
 * ID-13, the sx-held re-check (test kernel): an IFNIOC_DESTROY parked past
 * its step 4, the interface moved into J by name meanwhile.  Released, the
 * destroy re-checks the stack under ifnet_detach_sxlock: ENXIO, and the
 * interface lives on in J.  (Without the park, step 4 alone answers ENXIO
 * for an interface already in J, so only this order shows the re-check.)
 */
#define	PARK_DESTROY	"debug.ifdesc.test_park_destroy"

static int
c13r_child(void *arg)
{
	struct id2_arg *a = arg;
	char ch, b[IFNAMSIZ];
	int fd;

	fd = create_epair(IFNR_ALL, 0, L->name[3], b);
	ch = 'r';
	if (fd < 0 || write(a->us, &ch, 1) != 1 || read(a->us, &ch, 1) != 1)
		return (101);
	L->val = d_destroy(fd);
	close(fd);
	return (0);
}

/* In O, while the destroy is parked: move the a half into J by name. */
static int
c13r_move(void *arg)
{
	struct id2_arg *a = arg;
	int s;

	s = socket(AF_INET, SOCK_DGRAM, 0);
	if (s == -1)
		return (100);
	T_RET(0, ifd_vmove(s, SIOCSIFVNET, L->name[3], a->jjid, NULL, 0));
	close(s);
	return (0);
}

ID2_TC(id2_destroy_rechecks_stack,
    "ID-13: an IFNIOC_DESTROY parked past its stack check, the interface "
    "moved into a jail meanwhile, answers ENXIO and the interface stays");
ATF_TC_BODY(id2_destroy_rechecks_stack, tc)
{
	struct id2_arg a;
	char c;
	int sp[2], status;
	pid_t pid;

	require_hooks();
	id2_setup(&a, true);
	ATF_REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, sp) == 0);
	a.us = sp[1];
	pid = ifd_spawn(a.ojid, c13r_child, &a);
	close(sp[1]);
	ATF_REQUIRE_MSG(read(sp[0], &c, 1) == 1, "no epair from the child");
	ATF_REQUIRE_EQ(0, knob_write(PARK_DESTROY, pid));
	c = 'g';
	ATF_REQUIRE(write(sp[0], &c, 1) == 1);
	ATF_REQUIRE_EQ_MSG(0, knob_write(PARK_WAIT, 1), "park wait: %s",
	    strerror(errno));
	ifd_run(a.ojid, c13r_move, &a);
	ATF_REQUIRE_EQ(0, knob_write(PARK_RELEASE, 1));
	status = ifd_wait(pid);
	ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "child status %#x", status);
	ATF_CHECK_EQ_MSG(ENXIO, L->val, "destroy of an interface moved away "
	    "while parked: %d", L->val);
	L->val = -1;
	ifd_run(a.jjid, c13_j_flags, NULL);
	ATF_CHECK_EQ_MSG(0, L->val, "the moved interface in J by name: %d",
	    L->val);
	close(sp[0]);
	log_report();
}

/* ------------------------------------------------------------- ID-7 --- */

static int
c7_body(void *arg __unused)
{
	char a[IFNAMSIZ], b[IFNAMSIZ];
	int fd, s;

	s = socket(AF_INET, SOCK_DGRAM, 0);
	if (s == -1)
		return (100);
	/* Destroyed by name first. */
	fd = create_epair(IFNR_INFO, IFNET_F_OWNING, a, b);
	T_RET(0, ifd_destroy(s, a));
	T(hup_now(fd) == 1, "no POLLHUP after the destroy by name");
	T_ERR(0, close(fd));
	/* Its peer destroyed by name first. */
	fd = create_epair(IFNR_INFO, IFNET_F_OWNING, a, b);
	T_RET(0, ifd_destroy(s, b));
	T_RET(ENXIO, ifd_getflags(s, a, NULL));
	T_ERR(0, close(fd));
	/* Destroyed through the descriptor itself, which stays owning. */
	fd = create_epair(IFNR_INFO | IFNR_DESTROY, IFNET_F_OWNING, a, b);
	T_RET(0, d_destroy(fd));
	T_ERR(0, close(fd));
	T_RET(ENXIO, ifd_getflags(s, a, NULL));
	close(s);
	return (0);
}

ID2_TC(id2_owning_destroyed_first,
    "ID-7: the owning close of an interface already destroyed is clean");
ATF_TC_BODY(id2_owning_destroyed_first, tc)
{
	struct id2_arg a;

	id2_setup(&a, false);
	ifd_run(a.ojid, c7_body, &a);
	log_report();
}

/* ------------------------------------------------------------ ID-15 --- */

struct c15_arg {
	int	a;		/* A itself */
	int	aa;		/* AA, A's vnet child */
	int	aa_nobody;	/* AA, minted by nobody */
	int	aa_lim;		/* AA, without CAP_JAIL_IFMOVE */
	int	aa_dying;	/* AA2, A's removed vnet child */
	int	b;		/* B, A's sibling */
	int	k;		/* K, A's child without its own stack */
};

/* In the host as nobody: a jail descriptor for jid, sent on us. */
static int
c15_nobody_jd(void *arg)
{
	int *q = arg, jd;

	if (ifd_drop_root() != 0)
		return (100);
	jd = jdesc_get(q[1]);
	if (jd < 0)
		return (101);
	return (ifd_send_fd(q[0], jd) == 0 ? 0 : 102);
}

/* In A: an epair and an A-minted descriptor for it, sent on *arg. */
static int
c15_mint_send(void *arg)
{
	char a[IFNAMSIZ], b[IFNAMSIZ];
	int fd;

	fd = create_epair(IFNR_ALL, 0, a, b);
	if (fd < 0)
		return (100);
	strlcpy(L->name[0], a, IFNAMSIZ);
	return (ifd_send_fd(*(int *)arg, fd) == 0 ? 0 : 101);
}

static int
c15_body(void *arg)
{
	struct c15_arg *c = arg;
	char a[IFNAMSIZ], b[IFNAMSIZ];
	int bad, fd, mtu, nr, s;

	s = socket(AF_INET, SOCK_DGRAM, 0);
	if (s == -1)
		return (100);
	fd = create_epair(IFNR_ALL, 0, a, b);

	/* Errno order: the right, then the jail descriptor's own errors. */
	bad = -1;
	nr = ifnet_derive(fd, IFNR_INFO | IFNR_DESTROY, 0);
	T_RET(ENOTCAPABLE, d_vmove(nr, IFNIOC_VMOVE, bad));
	T_RET(ENOTCAPABLE, d_vmove(nr, IFNIOC_VRECLAIM, c->aa));
	close(nr);
	T_RET(EBADF, d_vmove(fd, IFNIOC_VMOVE, bad));
	T_RET(EINVAL, d_vmove(fd, IFNIOC_VMOVE, s));
	T_RET(ENOTCAPABLE, d_vmove(fd, IFNIOC_VMOVE, c->aa_lim));
	/* The jail descriptor's minter lacks PRIV_NET_SETIFVNET. */
	T_RET(EPERM, d_vmove(fd, IFNIOC_VMOVE, c->aa_nobody));
	/* Not a strict descendant of the minter's jail A. */
	T_RET(EPERM, d_vmove(fd, IFNIOC_VMOVE, c->b));
	T_RET(EPERM, d_vmove(fd, IFNIOC_VMOVE, c->a));
	T_RET(EPERM, d_vmove(fd, IFNIOC_VRECLAIM, c->b));
	/* No stack of its own; not alive. */
	T_RET(EINVAL, d_vmove(fd, IFNIOC_VMOVE, c->k));
	T_RET(ENOENT, d_vmove(fd, IFNIOC_VMOVE, c->aa_dying));
	/* Nothing moved. */
	T_RET(0, d_getmtu(fd, &mtu));
	T_RET(0, ifd_getflags(s, a, NULL));

	/* The control: A's own vnet child, and back. */
	T_RET(0, d_vmove(fd, IFNIOC_VMOVE, c->aa));
	T_RET(ENXIO, ifd_getflags(s, a, NULL));
	T_RET(0, d_vmove(fd, IFNIOC_VRECLAIM, c->aa));
	T_RET(0, ifd_getflags(s, a, NULL));
	T_RET(0, d_destroy(fd));
	close(fd);
	close(s);
	return (0);
}

ID2_TC(id2_move_authority,
    "ID-15: IFNIOC_VMOVE and IFNIOC_VRECLAIM need a strict descendant with "
    "its own stack, alive, named by a jail descriptor of a privileged "
    "minter");
ATF_TC_BODY(id2_move_authority, tc)
{
	struct id2_arg ia;
	struct c15_arg c;
	cap_rights_t r;
	char an[MAXHOSTNAMELEN], n[MAXHOSTNAMELEN];
	int aajid, ajid, dyingjid, q[2], sp[2];

	id2_setup(&ia, false);
	ajid = ifd_jail(ia.o, "a", 4, an, sizeof(an));
	aajid = ifd_jail(an, "aa", 0, n, sizeof(n));
	dyingjid = ifd_jail(an, "aa2", 0, n, sizeof(n));
	c.a = jdesc_get(ajid);
	c.aa = jdesc_get(aajid);
	c.aa_dying = jdesc_get(dyingjid);
	c.b = jdesc_get(ifd_jail(ia.o, "b", 0, n, sizeof(n)));
	c.k = jdesc_get(plain_jail(an, "k"));
	ATF_REQUIRE(c.a >= 0 && c.aa >= 0 && c.b >= 0 && c.k >= 0 &&
	    c.aa_dying >= 0);
	/* AA2 removed: its descriptor keeps the dying jail. */
	ATF_REQUIRE_EQ_MSG(0, jail_remove(dyingjid), "remove AA2: %s",
	    strerror(errno));
	c.aa_lim = dup(c.aa);
	cap_rights_init(&r, CAP_JAIL_ATTACH, CAP_JAIL_REMOVE, CAP_JAIL_SET);
	ATF_REQUIRE(c.aa_lim >= 0 && cap_rights_limit(c.aa_lim, &r) == 0);
	ATF_REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, sp) == 0);
	q[0] = sp[1];
	q[1] = aajid;
	ifd_run(0, c15_nobody_jd, q);
	c.aa_nobody = ifd_recv_fd(sp[0]);
	ATF_REQUIRE_MSG(c.aa_nobody >= 0, "no jail descriptor from nobody");
	close(sp[0]);
	close(sp[1]);
	ifd_run(ajid, c15_body, &c);

	/*
	 * The descendant rule is the minter's, not the holder's: the host
	 * holds an A-minted descriptor, and B, a descendant of the host but
	 * not of A, is EPERM; A's own child AA is not.
	 */
	ATF_REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, sp) == 0);
	ifd_run(ajid, c15_mint_send, &sp[1]);
	q[0] = ifd_recv_fd(sp[0]);
	ATF_REQUIRE_MSG(q[0] >= 0, "no descriptor from A");
	ATF_CHECK_EQ_MSG(EPERM, d_vmove(q[0], IFNIOC_VMOVE, c.b),
	    "a host holder moved an A-minted interface into A's sibling");
	ATF_CHECK_EQ(0, d_vmove(q[0], IFNIOC_VMOVE, c.aa));
	ATF_CHECK_EQ(0, d_vmove(q[0], IFNIOC_VRECLAIM, c.aa));
	ATF_CHECK_EQ(0, d_destroy(q[0]));
	close(q[0]);
	close(sp[0]);
	close(sp[1]);
	log_report();
}

/* ------------------------------------------------------------ ID-14 --- */

#define	PARK_VRECLAIM	"debug.ifdesc.test_park_vreclaim"

/* jail_get of jid with flags: 0 found, else the errno. */
static int
jail_lookup(int jid, int flags)
{
	struct iovec iov[2];

	iov[0].iov_base = __DECONST(char *, "jid");
	iov[0].iov_len = sizeof("jid");
	iov[1].iov_base = &jid;
	iov[1].iov_len = sizeof(jid);
	return (jail_get(iov, 2, flags) == -1 ? errno : 0);
}

struct c14_arg {
	int	jjid;		/* J */
	int	owner;		/* J's owning jail descriptor */
	int	obs;		/* J's descriptor watched for NOTE_JAIL_REMOVE */
	int	worker;		/* J's descriptor the reclaim names */
	int	go[2];		/* host -> reclaiming thread */
	int	cl[2];		/* host -> child: close the worker */
	int	rep[2];		/* child -> host */
	int	fd;		/* the interface descriptor (child) */
	int	closed;		/* the child closed the worker (atomic) */
};

/* The reclaiming thread: parks in IFNIOC_VRECLAIM holding J. */
static void *
c14a_reclaim(void *arg)
{
	struct c14_arg *c = arg;
	char g;

	if (read(c->go[0], &g, 1) != 1) {
		t_fail(__LINE__, "no go for the reclaim");
		return (NULL);
	}
	L->val = d_vmove(c->fd, IFNIOC_VRECLAIM, c->worker);
	/*
	 * Parked, the reclaim returns only after the host's release, which
	 * comes after the worker's close.  Back before it, it never parked:
	 * exit, so the host's park wait ends (ESRCH) instead of hanging.
	 */
	if (!__atomic_load_n(&c->closed, __ATOMIC_SEQ_CST))
		_exit(104);
	return (NULL);
}

/*
 * In O: an interface moved into J; one thread reclaims it (parked by the
 * host with J held), the main thread closes the last J descriptor of the
 * process when the host asks, so the parked reclaim's reference is J's
 * only one while J is removed.
 */
static int
c14a_child(void *arg)
{
	struct c14_arg *c = arg;
	pthread_t t;
	char a[IFNAMSIZ], b[IFNAMSIZ], ch;
	int err, rs, s;

	close(c->owner);
	close(c->obs);
	s = socket(AF_INET, SOCK_DGRAM, 0);
	if (s == -1)
		return (100);
	c->fd = create_epair(IFNR_ALL, 0, a, b);
	strlcpy(L->name[0], a, IFNAMSIZ);
	T_RET(0, d_vmove(c->fd, IFNIOC_VMOVE, c->worker));
	/* Opened after the move: the next arrival of a is the reclaim's. */
	rs = socket(PF_ROUTE, SOCK_RAW, AF_UNSPEC);
	if (rs == -1 || pthread_create(&t, NULL, c14a_reclaim, c) != 0)
		return (101);
	ch = 'm';
	if (write(c->rep[1], &ch, 1) != 1 || read(c->cl[0], &ch, 1) != 1)
		return (102);
	T_ERR(0, close(c->worker));
	__atomic_store_n(&c->closed, 1, __ATOMIC_SEQ_CST);
	ch = 'w';
	if (write(c->rep[1], &ch, 1) != 1)
		return (103);
	(void)pthread_join(t, NULL);
	/* J was removed while the reclaim held it: the reclaim still won. */
	T(L->val == 0, "reclaim parked across J's removal: %d", L->val);
	err = ifd_getflags(s, a, NULL);
	T(err == 0, "a by name in O after the reclaim: %d", err);
	if (L->val == 0 && err == 0)
		ifd_rts_announce(rs, a, IFAN_ARRIVAL, NULL);
	T_RET(0, d_destroy(c->fd));
	close(rs);
	close(s);
	return (0);
}

/* In O, while the reclaim is parked: a is still in J, not in O. */
static int
c14a_in_j(void *arg __unused)
{
	int s;

	s = socket(AF_INET, SOCK_DGRAM, 0);
	if (s == -1)
		return (100);
	T_RET(ENXIO, ifd_getflags(s, L->name[0], NULL));
	close(s);
	return (0);
}

ID2_TC(id2_reclaim_holds_removed_jail,
    "ID-14 (a): an IFNIOC_VRECLAIM parked with its jail held across the "
    "jail's removal completes, and the interface comes home");
ATF_TC_BODY(id2_reclaim_holds_removed_jail, tc)
{
	struct id2_arg a;
	struct c14_arg c;
	struct kevent ev;
	char ch;
	int kq, status;
	pid_t pid;

	require_hooks();
	id2_setup(&a, false);
	c.jjid = owned_jail(a.o, "j", &c.owner);
	c.obs = jdesc_get(c.jjid);
	c.worker = jdesc_get(c.jjid);
	c.closed = 0;
	ATF_REQUIRE(c.obs >= 0 && c.worker >= 0);
	ATF_REQUIRE(pipe(c.go) == 0 && pipe(c.cl) == 0 && pipe(c.rep) == 0);
	kq = kqueue();
	ATF_REQUIRE(kq >= 0);
	EV_SET(&ev, c.obs, EVFILT_JAILDESC, EV_ADD | EV_CLEAR,
	    NOTE_JAIL_REMOVE, 0, NULL);
	ATF_REQUIRE_EQ(0, kevent(kq, &ev, 1, NULL, 0, NULL));
	pid = ifd_spawn(a.ojid, c14a_child, &c);
	/* The child holds the worker; the host keeps the owner and obs. */
	close(c.worker);
	close(c.go[0]);
	close(c.cl[0]);
	close(c.rep[1]);
	ATF_REQUIRE_MSG(read(c.rep[0], &ch, 1) == 1, "the child did not move "
	    "the interface");
	ATF_REQUIRE_EQ(0, knob_write(PARK_VRECLAIM, pid));
	ch = 'g';
	ATF_REQUIRE(write(c.go[1], &ch, 1) == 1);
	ATF_REQUIRE_EQ_MSG(0, knob_write(PARK_WAIT, 1), "park wait: %s",
	    strerror(errno));
	/* The parked reclaim becomes the last holder of J. */
	ch = 'c';
	ATF_REQUIRE(write(c.cl[1], &ch, 1) == 1);
	ATF_REQUIRE_MSG(read(c.rep[0], &ch, 1) == 1, "the child did not close "
	    "its J descriptor");
	ATF_REQUIRE_EQ(0, close(c.owner));
	ATF_REQUIRE_EQ(1, kevent(kq, NULL, 0, &ev, 1, NULL));
	ATF_REQUIRE((ev.fflags & NOTE_JAIL_REMOVE) != 0);
	close(c.obs);
	close(kq);
	/* While parked: J is removed but held (dying), a still in it. */
	ATF_CHECK_EQ_MSG(ENOENT, jail_lookup(c.jjid, 0), "J still alive");
	ATF_CHECK_EQ_MSG(0, jail_lookup(c.jjid, JAIL_DYING),
	    "J not held by the parked reclaim");
	ifd_run(a.ojid, c14a_in_j, NULL);
	ATF_REQUIRE_EQ(0, knob_write(PARK_RELEASE, 1));
	status = ifd_wait(pid);
	ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "child status %#x", status);
	close(c.go[1]);
	close(c.cl[1]);
	close(c.rep[0]);
	log_report();
}

/*
 * In O: J removed first (NOTE_JAIL_REMOVE), then the reclaim: ENOENT.  The
 * removal detaches J's jail descriptors (jaildesc_prison_cleanup), so
 * nothing holds J then: J goes and its stack returns the interface
 * asynchronously, after or before the reclaim.  The one ordered check is
 * the arrival, on a route socket opened before the removal; then the
 * descriptor works and J is gone.  Residual: on a kernel that leaked J's
 * prison no event ends that wait (a stack's destruction announces nothing
 * else), so such a regression fails at the ATF timeout, not with a
 * message.
 */
static int
c14b_body(void *arg)
{
	struct c14_arg *c = arg;
	struct kevent ev;
	char a[IFNAMSIZ], b[IFNAMSIZ];
	int fd, kq, mtu, rs, s;

	s = socket(AF_INET, SOCK_DGRAM, 0);
	if (s == -1)
		return (100);
	fd = create_epair(IFNR_ALL, 0, a, b);
	T_RET(0, d_vmove(fd, IFNIOC_VMOVE, c->worker));
	rs = socket(PF_ROUTE, SOCK_RAW, AF_UNSPEC);
	kq = kqueue();
	if (rs == -1 || kq == -1)
		return (101);
	EV_SET(&ev, c->obs, EVFILT_JAILDESC, EV_ADD | EV_CLEAR,
	    NOTE_JAIL_REMOVE, 0, NULL);
	T_ERR(0, kevent(kq, &ev, 1, NULL, 0, NULL));
	T_ERR(0, close(c->owner));
	T(kevent(kq, NULL, 0, &ev, 1, NULL) == 1 &&
	    (ev.fflags & NOTE_JAIL_REMOVE) != 0, "no NOTE_JAIL_REMOVE");
	T_RET(ENOENT, d_vmove(fd, IFNIOC_VRECLAIM, c->worker));
	close(kq);
	close(c->obs);
	close(c->worker);
	ifd_rts_announce(rs, a, IFAN_ARRIVAL, NULL);
	T_RET(0, d_getmtu(fd, &mtu));
	T_RET(0, ifd_getflags(s, a, NULL));
	T_RET(ENOENT, jail_lookup(c->jjid, JAIL_DYING));
	T_RET(0, d_destroy(fd));
	close(fd);
	close(rs);
	close(s);
	return (0);
}

ID2_TC(id2_reclaim_after_removal,
    "ID-14 (b): IFNIOC_VRECLAIM from a removed jail is ENOENT; the "
    "removed jail's stack returns the interface");
ATF_TC_BODY(id2_reclaim_after_removal, tc)
{
	struct id2_arg a;
	struct c14_arg c;
	pid_t pid;
	int status;

	id2_setup(&a, false);
	c.jjid = owned_jail(a.o, "j", &c.owner);
	c.obs = jdesc_get(c.jjid);
	c.worker = jdesc_get(c.jjid);
	ATF_REQUIRE(c.obs >= 0 && c.worker >= 0);
	pid = ifd_spawn(a.ojid, c14b_body, &c);
	/* Only the child in O may hold J's descriptors now. */
	close(c.owner);
	close(c.obs);
	close(c.worker);
	status = ifd_wait(pid);
	ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "child status %#x", status);
	log_report();
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, id2_create_owning);
	ATF_TP_ADD_TC(tp, id2_creator_killed);
	ATF_TP_ADD_TC(tp, id2_peer);
	ATF_TP_ADD_TC(tp, id2_peer_parked);
	ATF_TP_ADD_TC(tp, id2_pair_published);
	ATF_TP_ADD_TC(tp, id2_move_and_destroy);
	ATF_TP_ADD_TC(tp, id2_destroy_rechecks_stack);
	ATF_TP_ADD_TC(tp, id2_owning_destroyed_first);
	ATF_TP_ADD_TC(tp, id2_move_authority);
	ATF_TP_ADD_TC(tp, id2_reclaim_holds_removed_jail);
	ATF_TP_ADD_TC(tp, id2_reclaim_after_removal);
	return (atf_no_error());
}
