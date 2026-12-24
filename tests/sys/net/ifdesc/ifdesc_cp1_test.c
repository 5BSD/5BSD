/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * What a process without privilege (a capprotect NOPRIVS shield) may do
 * through network descriptors (network-stacks-and-broker.md 13, slice CP1).
 *
 * The rule under test: a check by such a process succeeds only if
 *   C1  the privilege is one the rights of the request were minted under,
 *       and a network-object privilege;
 *   C2  the credential checked is the descriptor's own, inside a request on
 *       that descriptor;
 *   C3  that credential is a descriptor-mint credential.
 *
 *   cp1_mint_and_use        a holder uses its descriptors; its own mints
 *                           need privilege, or give none
 *   cp1_sockets_keep_rule   no socket gives a reserved port back
 *   cp1_privileges_bound    G1: rights bound the privileges, per descriptor
 *   cp1_driver_unmarked     G2: an IFNR_DRIVER mint gives nothing
 *   cp1_captured            G3, G3b: a credential a driver keeps is exempt
 *                           only inside a request on its own descriptor
 *   cp1_fork_child_mint     G4: a fork child's mint gives nothing
 *   cp1_jail_bound          G5: a jail's stack may be given all of them
 *   cp1_fork_child_use      G6: a fork child is held to the same rule
 *   cp1_vnet_desc           a stack descriptor's rights stay usable; its
 *                           mints still need privilege
 *
 * The ifdtest interface (options IFDESC_TEST_HOOKS) checks the privilege a
 * request names, so every answer is the errno of one request.  Each step of
 * a holder runs in a child that applies the shield to itself; its parent,
 * with privilege, runs the same requests as the control and waits for the
 * child without a time bound.
 */

#include <sys/param.h>
#include <sys/priv.h>
#include <sys/socket.h>
#include <sys/sysctl.h>

/* Before <net/if.h>, as the manual's synopsis has it. */
#include <net/if_desc.h>
#include <net/vnet_desc.h>

#include <net/if.h>
#include <netinet/in.h>

#include <fcntl.h>

#include "ifdesc_test.h"
#include "ifdesc_log.h"

#include "mac_capability_ioctl.h"
#include "mac_capability_capprotect_proto.h"

#define	CAPTURED_OID	"debug.ifdtest.captured_check"
#define	BOUND_OID	"debug.capprotect.descmint_bound_check"
#define	DESCMINT_OID	"debug.ifdesc.test_fd_descmint"
#define	TTL_OID		"net.inet.ip.ttl"	/* one per network stack */

/* Reserved TCP ports, one per probe (below ipport_reservedhigh, 1023). */
#define	PORT_JAIL	81
#define	PORT_OLD	82
#define	PORT_NEW	83

static void
need_test_kernel(void)
{
	static const char *const oids[] = {
		CAPTURED_OID, BOUND_OID, DESCMINT_OID
	};
	size_t i, len;

	for (i = 0; i < nitems(oids); i++) {
		len = 0;
		if (sysctlbyname(oids[i], NULL, &len, NULL, 0) != 0 &&
		    errno == ENOENT)
			atf_tc_skip("DEFERRED_TEST_KERNEL_TIER: needs %s",
			    oids[i]);
	}
}

/*
 * Child-safe helpers: 0 or the errno.
 */

/* Shield the calling process with NOPRIVS. */
static int
noprivs(void)
{
	struct mac_capability_connect_args co;
	struct mac_capability_call_args ca;
	struct cp_request req;
	int ctl, error;

	ctl = open("/dev/mac_capability", O_RDWR | O_CLOEXEC);
	if (ctl < 0)
		return (errno);
	memset(&co, 0, sizeof(co));
	strlcpy(co.name, "capprotect", sizeof(co.name));
	error = IFD_ERR(ioctl(ctl, MAC_CAPABILITY_CONNECT, &co));
	close(ctl);
	if (error != 0)
		return (error);
	memset(&req, 0, sizeof(req));
	req.op = CP_OP_SHIELD;
	req.flags = CP_SF_NOPRIVS;
	memset(&ca, 0, sizeof(ca));
	ca.req = &req;
	ca.req_len = sizeof(req);
	error = IFD_ERR(ioctl(co.fd, MAC_CAPABILITY_CALL, &ca));
	close(co.fd);
	return (error);
}

/* A request of IFNR_HW: ifdtest checks what (a privilege and flags). */
static int
hw_check(int fd, int what)
{
	struct ifreq ifr;

	memset(&ifr, 0, sizeof(ifr));
	ifr.ifr_media = what;
	return (IFD_ERR(ioctl(fd, SIOCSIFMEDIA, &ifr)));
}

/* A request of IFNR_DRIVER: ifdtest checks priv. */
static int
driver_check(int fd, int priv)
{
	struct ifdrv ifd;

	memset(&ifd, 0, sizeof(ifd));
	ifd.ifd_cmd = priv;
	return (IFD_ERR(ioctl(fd, SIOCSDRVSPEC, &ifd)));
}

static int
set_mtu(int fd, int mtu)
{
	struct ifreq ifr;

	memset(&ifr, 0, sizeof(ifr));
	ifr.ifr_mtu = mtu;
	return (IFD_ERR(ioctl(fd, SIOCSIFMTU, &ifr)));
}

static int
set_up(int fd)
{
	struct ifreq ifr;

	memset(&ifr, 0, sizeof(ifr));
	ifr.ifr_flags = IFF_UP;
	return (IFD_ERR(ioctl(fd, SIOCSIFFLAGS, &ifr)));
}

/* The int value of a sysctl; a failed read is recorded and reads as -1. */
static int
read_int(const char *oid)
{
	size_t len;
	int v;

	len = sizeof(v);
	if (sysctlbyname(oid, &v, &len, NULL, 0) != 0) {
		t_fail(__LINE__, "read %s: %s", oid, strerror(errno));
		return (-1);
	}
	return (v);
}

/* Whether an interface descriptor's credential is a mint's (test kernels). */
static bool
marked(int fd)
{
	struct ifnet_info ii;

	if (ioctl(fd, IFNIOC_INFO, &ii) != 0) {
		t_fail(__LINE__, "IFNIOC_INFO: %s", strerror(errno));
		return (false);
	}
	return ((ii.ifni_flags & IFNI_F_MARKED) != 0);
}

/* Bind s, or a new TCP socket if s < 0, to a port of the loopback. */
static int
bind_port(int s, int port, in_addr_t addr)
{
	struct sockaddr_in sin;
	int error, fd;

	fd = s < 0 ? socket(AF_INET, SOCK_STREAM, 0) : s;
	if (fd < 0)
		return (errno);
	memset(&sin, 0, sizeof(sin));
	sin.sin_len = sizeof(sin);
	sin.sin_family = AF_INET;
	sin.sin_port = htons(port);
	sin.sin_addr.s_addr = htonl(addr);
	error = IFD_ERR(bind(fd, (struct sockaddr *)&sin, sizeof(sin)));
	if (s < 0)
		close(fd);
	return (error);
}

/*
 * Parent: an ifdtest interface that its descriptor owns, so it goes with
 * the last holder, whatever the case's outcome.  In the host's stack:
 * ifdtest keeps a credential only there, and the minter needs PRIV_DRIVER,
 * which a jail does not have.
 */
static int
ifdtest_create(uint64_t rights, char *name)
{
	struct ifnet_info ii;
	int fd;

	fd = ifnet_create("ifdtest", NULL, 0, rights | IFNR_INFO,
	    IFNET_F_OWNING);
	ATF_REQUIRE_MSG(fd >= 0, "ifnet_create(ifdtest): %s", strerror(errno));
	ATF_REQUIRE_MSG(ioctl(fd, IFNIOC_INFO, &ii) == 0, "IFNIOC_INFO: %s",
	    strerror(errno));
	strlcpy(name, ii.ifni_name, IFNAMSIZ);
	return (fd);
}

/* Parent: another descriptor of the interface, by name. */
static int
ifdtest_open(const char *name, uint64_t rights)
{
	int fd;

	fd = ifnet_open(name, 0, rights | IFNR_INFO, 0);
	ATF_REQUIRE_MSG(fd >= 0, "ifnet_open(%s): %s", name, strerror(errno));
	return (fd);
}

/* Parent: a descriptor of the jail called name. */
static int
jail_desc(const char *name)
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
	    "jail_get: %s", strerror(errno));
	ATF_REQUIRE(fd >= 0);
	return (fd);
}

struct cp1_args {
	char	name[IFNAMSIZ];
	int	fd[4];
	int	us;		/* where a child sends descriptors */
};

/*
 * cp1_mint_and_use.  fd[0]: minted by the parent, IFNR_MTU | IFNR_VMOVE |
 * IFNR_DERIVE; fd[1]: the descriptor of a vnet jail below the host.
 */
static int
mint_and_use_holder(void *arg)
{
	struct cp1_args *a = arg;
	int fd, own;

	own = ifnet_open(a->name, 0, IFNR_MTU | IFNR_INFO, 0);
	T(own >= 0, "ifnet_open with privilege: %s", strerror(errno));
	T(marked(own), "a mint with privilege is not marked");
	T_RET(0, noprivs());

	/* What it holds stays usable, whoever minted it. */
	T_RET(0, set_mtu(a->fd[0], 1400));
	T_RET(0, set_mtu(own, 1300));

	/* Narrowing its own descriptor needs no privilege, before or after. */
	fd = ifnet_derive(a->fd[0], IFNR_MTU | IFNR_INFO, 0);
	T(fd >= 0, "ifnet_derive: %s", strerror(errno));
	T_RET(0, set_mtu(fd, 1200));
	close(fd);

	/* A right that needs privilege to mint is refused ... */
	T_ERR(EPERM, ifnet_open(a->name, 0, IFNR_MTU, 0));
	T_ERR(EPERM, ifnet_create("ifdtest", NULL, 0, IFNR_INFO, 0));
	/* ... and a mint that needed none stays unmarked. */
	fd = ifnet_open(a->name, 0, IFNR_INFO, 0);
	T(fd >= 0, "ifnet_open(IFNR_INFO): %s", strerror(errno));
	T(!marked(fd), "a mint without privilege is marked");
	close(fd);

	/*
	 * A move also checks the credential of the jail's descriptor, which
	 * is no interface descriptor's mint: refused, nothing moved.
	 */
	T_ERR(EPERM, ioctl(a->fd[0], IFNIOC_VMOVE, &a->fd[1]));
	T_RET(0, set_mtu(a->fd[0], 1250));

	/* The name path is refused as before. */
	fd = socket(AF_INET, SOCK_DGRAM, 0);
	T(fd >= 0, "socket: %s", strerror(errno));
	{
		struct ifreq ifr;

		ifd_ifreq(&ifr, a->name);
		ifr.ifr_mtu = 1100;
		T_ERR(EPERM, ioctl(fd, SIOCSIFMTU, &ifr));
	}
	close(fd);
	return (0);
}

IFD_TC(cp1_mint_and_use,
    "NOPRIVS: held interface descriptors work, mints need privilege");
ATF_TC_BODY(cp1_mint_and_use, tc)
{
	struct cp1_args a;
	char jname[MAXHOSTNAMELEN];

	need_test_kernel();
	log_init();
	a.fd[0] = ifdtest_create(IFNR_MTU | IFNR_VMOVE | IFNR_DERIVE, a.name);
	(void)ifd_jail(NULL, "m", 0, jname, sizeof(jname));
	a.fd[1] = jail_desc(jname);
	T(marked(a.fd[0]), "a mint with privilege is not marked");
	t_sub(0, mint_and_use_holder, &a);
	/* The controls. */
	T_RET(0, set_mtu(a.fd[0], 1500));
	T_ERR(0, ioctl(a.fd[0], IFNIOC_VMOVE, &a.fd[1]));
	T_ERR(0, ioctl(a.fd[0], IFNIOC_VRECLAIM, &a.fd[1]));
	log_report();
}

/*
 * cp1_sockets_keep_rule.  fd[0]: jail_socket(2)'s; fd[1]: a socket the
 * parent created.  Both credentials differ from the holder's own.
 */
static int
sockets_holder(void *arg)
{
	struct cp1_args *a = arg;

	T_RET(0, noprivs());
	T_RET(EACCES, bind_port(a->fd[0], PORT_JAIL, INADDR_ANY));
	T_RET(EACCES, bind_port(a->fd[1], PORT_OLD, INADDR_LOOPBACK));
	T_RET(EACCES, bind_port(-1, PORT_NEW, INADDR_LOOPBACK));
	/* A port that is not reserved, on the same socket. */
	T_RET(0, bind_port(a->fd[1], 0, INADDR_LOOPBACK));
	return (0);
}

IFD_TC(cp1_sockets_keep_rule,
    "NOPRIVS: no socket of another credential binds a reserved port");
ATF_TC_BODY(cp1_sockets_keep_rule, tc)
{
	struct cp1_args a;
	char jname[MAXHOSTNAMELEN];
	int jd, s;

	need_test_kernel();
	log_init();
	(void)ifd_jail(NULL, "s", 0, jname, sizeof(jname));
	jd = jail_desc(jname);
	a.fd[0] = jail_socket(jd, AF_INET, SOCK_STREAM, 0);
	ATF_REQUIRE_MSG(a.fd[0] >= 0, "jail_socket: %s", strerror(errno));
	a.fd[1] = socket(AF_INET, SOCK_STREAM, 0);
	ATF_REQUIRE_MSG(a.fd[1] >= 0, "socket: %s", strerror(errno));
	t_sub(0, sockets_holder, &a);

	/* The control: with privilege, the same ports are free to bind. */
	T_RET(0, bind_port(a.fd[0], PORT_JAIL, INADDR_ANY));
	s = socket(AF_INET, SOCK_STREAM, 0);
	ATF_REQUIRE_MSG(s >= 0, "socket: %s", strerror(errno));
	T_RET(0, bind_port(s, PORT_OLD, INADDR_LOOPBACK));
	T_RET(0, bind_port(-1, PORT_NEW, INADDR_LOOPBACK));
	log_report();
}

/*
 * cp1_privileges_bound (G1).  fd[0]: IFNR_HW | IFNR_FLAGS | IFNR_MTU;
 * fd[1]: derived from it, with its credential, IFNR_HW | IFNR_FLAGS.
 */
static int
bound_holder(void *arg)
{
	struct cp1_args *a = arg;

	T_RET(0, noprivs());
	/* Never a privilege that is not about a network object. */
	T_RET(EPERM, hw_check(a->fd[0], IFDTEST_PRIV(PRIV_DRIVER)));
	T_RET(EPERM, hw_check(a->fd[0], IFDTEST_PRIV(PRIV_FIRMWARE_LOAD)));
	/* Those of the descriptor's rights, and of this descriptor's only. */
	T_RET(0, hw_check(a->fd[0], IFDTEST_PRIV(PRIV_NET_SETIFMTU)));
	T_RET(EPERM, hw_check(a->fd[1], IFDTEST_PRIV(PRIV_NET_SETIFMTU)));
	T_RET(0, hw_check(a->fd[1], IFDTEST_PRIV(PRIV_NET_HWIOCTL)));
	return (0);
}

IFD_TC(cp1_privileges_bound,
    "NOPRIVS: a request has the privileges of its descriptor's rights");
ATF_TC_BODY(cp1_privileges_bound, tc)
{
	struct cp1_args a;

	need_test_kernel();
	log_init();
	a.fd[0] = ifdtest_create(IFNR_HW | IFNR_FLAGS | IFNR_MTU |
	    IFNR_DERIVE, a.name);
	a.fd[1] = ifnet_derive(a.fd[0], IFNR_HW | IFNR_FLAGS, 0);
	ATF_REQUIRE_MSG(a.fd[1] >= 0, "ifnet_derive: %s", strerror(errno));
	t_sub(0, bound_holder, &a);

	/* The control: a holder with privilege has them all. */
	T_RET(0, hw_check(a.fd[0], IFDTEST_PRIV(PRIV_DRIVER)));
	T_RET(0, hw_check(a.fd[0], IFDTEST_PRIV(PRIV_FIRMWARE_LOAD)));
	T_RET(0, hw_check(a.fd[1], IFDTEST_PRIV(PRIV_NET_SETIFMTU)));
	log_report();
}

/*
 * cp1_driver_unmarked (G2).  fd[0]: IFNR_HW | IFNR_DRIVER.
 */
static int
driver_holder(void *arg)
{
	struct cp1_args *a = arg;

	T_RET(0, noprivs());
	T_RET(EPERM, driver_check(a->fd[0], PRIV_NET_HWIOCTL));
	T_RET(EPERM, driver_check(a->fd[0], PRIV_DRIVER));
	T_RET(EPERM, hw_check(a->fd[0], IFDTEST_PRIV(PRIV_NET_HWIOCTL)));
	return (0);
}

IFD_TC(cp1_driver_unmarked,
    "NOPRIVS: a descriptor with driver requests gives no privilege");
ATF_TC_BODY(cp1_driver_unmarked, tc)
{
	struct cp1_args a;

	need_test_kernel();
	log_init();
	a.fd[0] = ifdtest_create(IFNR_HW | IFNR_DRIVER, a.name);
	T(!marked(a.fd[0]), "a mint with IFNR_DRIVER is marked");
	t_sub(0, driver_holder, &a);
	T_RET(0, driver_check(a.fd[0], PRIV_NET_HWIOCTL));
	T_RET(0, driver_check(a.fd[0], PRIV_DRIVER));
	T_RET(0, hw_check(a.fd[0], IFDTEST_PRIV(PRIV_NET_HWIOCTL)));
	log_report();
}

/*
 * cp1_captured (G3, G3b).  fd[0]: IFNR_HW | IFNR_FLAGS | IFNR_MTU; fd[1]:
 * another mint for the same interface, IFNR_HW.  Coming up through fd[0],
 * the driver keeps fd[0]'s credential.
 */
static int
captured_holder(void *arg)
{
	struct cp1_args *a = arg;
	const int hw = IFDTEST_F_CAPTURED | IFDTEST_PRIV(PRIV_NET_HWIOCTL);

	T_RET(0, noprivs());
	T_RET(0, set_up(a->fd[0]));
	/* Outside any request (G3). */
	T_CHECK_ERRNO(read_int(CAPTURED_OID), EPERM, CAPTURED_OID);
	/*
	 * Inside a request on another descriptor that allows this privilege
	 * on its own credential (G3b), and inside one on its own.
	 */
	T_RET(0, hw_check(a->fd[1], IFDTEST_PRIV(PRIV_NET_HWIOCTL)));
	T_RET(EPERM, hw_check(a->fd[1], hw));
	T_RET(0, hw_check(a->fd[0], hw));
	/* Outside again: a request leaves nothing behind. */
	T_CHECK_ERRNO(read_int(CAPTURED_OID), EPERM, CAPTURED_OID);
	return (0);
}

IFD_TC(cp1_captured,
    "NOPRIVS: a credential a driver keeps gives nothing elsewhere");
ATF_TC_BODY(cp1_captured, tc)
{
	struct cp1_args a;
	const int hw = IFDTEST_F_CAPTURED | IFDTEST_PRIV(PRIV_NET_HWIOCTL);

	need_test_kernel();
	log_init();
	a.fd[0] = ifdtest_create(IFNR_HW | IFNR_FLAGS | IFNR_MTU, a.name);
	a.fd[1] = ifdtest_open(a.name, IFNR_HW);
	T_RET(ENXIO, hw_check(a.fd[0], hw));
	t_sub(0, captured_holder, &a);
	T_CHECK_ERRNO(read_int(CAPTURED_OID), 0, CAPTURED_OID);
	T_RET(0, hw_check(a.fd[1], hw));
	log_report();
}

/*
 * cp1_fork_child_mint (G4), cp1_fork_child_use (G6): the child of a fork
 * has the parent's credential and no shield of its own.
 */
static int
fork_child_mint(void *arg)
{
	struct cp1_args *a = arg;
	int fd;

	fd = ifnet_open(a->name, 0, IFNR_INFO, 0);
	T(fd >= 0, "ifnet_open(IFNR_INFO): %s", strerror(errno));
	T(!marked(fd), "a mint by a fork child of a holder is marked");
	close(fd);
	T_ERR(EPERM, ifnet_open(a->name, 0, IFNR_MTU, 0));
	return (0);
}

static int
fork_child_mint_holder(void *arg)
{

	T_RET(0, noprivs());
	t_sub(0, fork_child_mint, arg);
	return (0);
}

IFD_TC(cp1_fork_child_mint,
    "NOPRIVS: a mint by a fork child gives no privilege");
ATF_TC_BODY(cp1_fork_child_mint, tc)
{
	struct cp1_args a;
	int fd;

	need_test_kernel();
	log_init();
	a.fd[0] = ifdtest_create(0, a.name);
	t_sub(0, fork_child_mint_holder, &a);
	/* The control: the same mint with privilege is marked. */
	fd = ifdtest_open(a.name, 0);
	T(marked(fd), "a mint with privilege is not marked");
	log_report();
}

/* fd[0]: IFNR_HW; fd[1]: IFNR_HW | IFNR_DRIVER, not marked. */
static int
fork_child_use(void *arg)
{
	struct cp1_args *a = arg;

	T_RET(EPERM, driver_check(a->fd[1], PRIV_DRIVER));
	T_RET(EPERM, driver_check(a->fd[1], PRIV_NET_HWIOCTL));
	T_RET(EPERM, hw_check(a->fd[0], IFDTEST_PRIV(PRIV_DRIVER)));
	T_RET(EPERM, hw_check(a->fd[0], IFDTEST_PRIV(PRIV_NET_SETIFMTU)));
	T_RET(0, hw_check(a->fd[0], IFDTEST_PRIV(PRIV_NET_HWIOCTL)));
	return (0);
}

static int
fork_child_use_holder(void *arg)
{

	T_RET(0, noprivs());
	/* The same answers for the shielded process and its child. */
	(void)fork_child_use(arg);
	t_sub(0, fork_child_use, arg);
	return (0);
}

IFD_TC(cp1_fork_child_use,
    "NOPRIVS: a fork child has its parent's use of a descriptor");
ATF_TC_BODY(cp1_fork_child_use, tc)
{
	struct cp1_args a;

	need_test_kernel();
	log_init();
	a.fd[0] = ifdtest_create(IFNR_HW, a.name);
	a.fd[1] = ifdtest_open(a.name, IFNR_HW | IFNR_DRIVER);
	T(marked(a.fd[0]), "a mint with privilege is not marked");
	T(!marked(a.fd[1]), "a mint with IFNR_DRIVER is marked");
	t_sub(0, fork_child_use_holder, &a);
	T_RET(0, driver_check(a.fd[1], PRIV_DRIVER));
	log_report();
}

/*
 * cp1_jail_bound (G5): every privilege a request may be given is one that a
 * jail with a network stack of its own has, so a jail's descriptor never
 * gives more than its jail.
 */
static int
jail_bound(void *arg __unused)
{

	T_CHECK_ERRNO(read_int(BOUND_OID), 0, BOUND_OID);
	return (0);
}

IFD_TC(cp1_jail_bound,
    "Every privilege a descriptor request may give, a vnet jail has");
ATF_TC_BODY(cp1_jail_bound, tc)
{
	char jname[MAXHOSTNAMELEN];
	int jid;

	need_test_kernel();
	log_init();
	jid = ifd_jail(NULL, "b", 0, jname, sizeof(jname));
	t_sub(jid, jail_bound, NULL);
	log_report();
}

/*
 * cp1_vnet_desc.  fd[0]: VNR_INFO | VNR_SYSCTL | VNR_DERIVE.
 */
static int
stack_sysctl(int fd, int *oldp, const int *newp)
{
	struct vnet_sysctl req;
	size_t miblen;

	memset(&req, 0, sizeof(req));
	miblen = nitems(req.vs_name);
	if (sysctlnametomib(TTL_OID, req.vs_name, &miblen) != 0)
		return (errno);
	req.vs_namelen = (uint32_t)miblen;
	req.vs_old = oldp;
	req.vs_oldlen = oldp != NULL ? sizeof(*oldp) : 0;
	req.vs_new = newp;
	req.vs_newlen = newp != NULL ? sizeof(*newp) : 0;
	return (IFD_ERR(ioctl(fd, VNIOC_SYSCTL, &req)));
}

static int
vnet_holder(void *arg)
{
	struct cp1_args *a = arg;
	int fd, ttl, v;

	T_RET(0, noprivs());
	/* The right was checked when it was minted. */
	T_RET(0, stack_sysctl(a->fd[0], &ttl, NULL));
	v = ttl - 1;
	T_RET(0, stack_sysctl(a->fd[0], NULL, &v));
	v = 0;
	T_RET(0, stack_sysctl(a->fd[0], &v, NULL));
	T(v == ttl - 1, "ttl %d, expected %d", v, ttl - 1);
	/* The same name in the holder's own stack. */
	T_ERR(EPERM, sysctlbyname(TTL_OID, NULL, NULL, &ttl, sizeof(ttl)));

	/* vnet_open(2) is a mint, from a descriptor too. */
	T_ERR(EPERM, vnet_open(a->fd[0], VNR_SYSCTL, 0));
	fd = vnet_open(a->fd[0], VNR_INFO, 0);
	T(fd >= 0, "vnet_open(VNR_INFO): %s", strerror(errno));
	T_ERR(0, ifd_send_fd(a->us, fd));
	close(fd);
	return (0);
}

/* Parent: whether any descriptor's credential is a mint's. */
static bool
fd_marked(int fd)
{
	struct ifdesc_test_descmint out;
	size_t len;

	len = sizeof(out);
	ATF_REQUIRE_MSG(sysctlbyname(DESCMINT_OID, &out, &len, &fd,
	    sizeof(fd)) == 0, "%s: %s", DESCMINT_OID, strerror(errno));
	return (out.itd_marked != 0);
}

IFD_TC(cp1_vnet_desc,
    "NOPRIVS: a held stack descriptor works, mints need privilege");
ATF_TC_BODY(cp1_vnet_desc, tc)
{
	struct cp1_args a;
	char jname[MAXHOSTNAMELEN];
	int fd, sp[2];

	need_test_kernel();
	log_init();
	(void)ifd_jail(NULL, "v", 0, jname, sizeof(jname));
	a.fd[0] = vnet_open(jail_desc(jname),
	    VNR_INFO | VNR_SYSCTL | VNR_DERIVE, 0);
	ATF_REQUIRE_MSG(a.fd[0] >= 0, "vnet_open: %s", strerror(errno));
	T(fd_marked(a.fd[0]), "a mint with privilege is not marked");
	ATF_REQUIRE_EQ(0, socketpair(AF_UNIX, SOCK_STREAM, 0, sp));
	a.us = sp[1];
	t_sub(0, vnet_holder, &a);
	/* A child that sent nothing is an end of file here, not a wait. */
	close(sp[1]);
	fd = ifd_recv_fd(sp[0]);
	ATF_CHECK_MSG(fd >= 0, "the holder sent no descriptor");
	if (fd >= 0)
		T(!fd_marked(fd), "a mint without privilege is marked");
	fd = vnet_open(a.fd[0], VNR_SYSCTL, 0);
	T(fd >= 0, "vnet_open with privilege: %s", strerror(errno));
	log_report();
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, cp1_mint_and_use);
	ATF_TP_ADD_TC(tp, cp1_sockets_keep_rule);
	ATF_TP_ADD_TC(tp, cp1_privileges_bound);
	ATF_TP_ADD_TC(tp, cp1_driver_unmarked);
	ATF_TP_ADD_TC(tp, cp1_captured);
	ATF_TP_ADD_TC(tp, cp1_fork_child_mint);
	ATF_TP_ADD_TC(tp, cp1_jail_bound);
	ATF_TP_ADD_TC(tp, cp1_fork_child_use);
	ATF_TP_ADD_TC(tp, cp1_vnet_desc);
	return (atf_no_error());
}
