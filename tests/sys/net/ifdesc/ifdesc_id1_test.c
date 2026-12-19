/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * Slice ID1 of network-interface-descriptors.md (section 6.2): interface
 * descriptors (ifnet_open(2), ifnet_derive(2), the request table, the
 * stack rule, IFNIOC_INFO and IFNIOC_LIMIT, the derived-descriptor rule).
 *
 *   ID-1    ifnet_open by name and index; every table row enforced
 *   ID-2    rename followed; hang-up on destroy, none on a move
 *   ID-3    privilege at mint, not at use; a vnet jail's root mints
 *   ID-4    the name field; IFNR_DRIVER in capability mode and in a jail
 *   ID-8    IFNIOC_LIMIT and ifnet_derive only narrow
 *   ID-8b   the derived-descriptor rule; the minter's credential carries
 *   ID-9    errno order
 *   ID-12   a jail-minted descriptor: ENXIO while away, works when back
 *   ID-16   stack-wide requests ENOTTY; addresses for a non-root holder
 *   ID-14b  a jail-minted descriptor keeps its removed jail and loaned
 *           interface until its last close
 *   M1      the minter's credential on every route (gif IPv4 and IPv6 reads)
 *   ID-11 (WITNESS clean) is the guest run's verdict.
 *
 * As in the ID0 pins (ifdesc_test.h), every case makes its own vnet jail O
 * (and O's children) and touches only interfaces it creates there, except
 * the IFNR_DRIVER steps, which need the host's root (a jail never holds
 * PRIV_DRIVER): they use an epair the case creates in the host and
 * destroys, by name, in its body and again in its cleanup.
 *
 * The steps run in children; they record each failed check on a shared
 * page, which the parent turns into ATF failures.  Ordering is by events
 * (child exits, descriptors over unix sockets, poll and kevent waits on
 * the descriptor itself).
 */

#include <sys/param.h>
#include <sys/capsicum.h>
#include <sys/event.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/user.h>

/* ifnet.2 order: <net/if_desc.h> needs nothing from <net/if.h> (M4). */
#include <net/if_desc.h>

#include <net/if.h>
#include <net/if_dl.h>
#include <net/if_media.h>
#include <net/route.h>
#include <netinet/in.h>
#include <netinet/in_var.h>
#include <netinet6/in6_var.h>
#include <netinet6/nd6.h>

#include <arpa/inet.h>
#include <fcntl.h>
#include <libutil.h>
#include <poll.h>
#include <stdarg.h>

#include "ifdesc_test.h"

/* ------------------------------------------------------------ the log --- */

#define	LOG_N	64

struct id1_log {
	int	nfail;
	char	msg[LOG_N][200];
	char	name[4][IFNAMSIZ];
	int	val;		/* a value a sub-child reports */
};

static struct id1_log *L;

static void
log_init(void)
{

	L = mmap(NULL, sizeof(*L), PROT_READ | PROT_WRITE,
	    MAP_SHARED | MAP_ANON, -1, 0);
	ATF_REQUIRE(L != MAP_FAILED);
	memset(L, 0, sizeof(*L));
}

static void __printflike(2, 3)
t_fail(int line, const char *fmt, ...)
{
	va_list ap;
	int i;

	i = __atomic_fetch_add(&L->nfail, 1, __ATOMIC_SEQ_CST);
	if (i >= LOG_N)
		return;
	snprintf(L->msg[i], sizeof(L->msg[i]), "line %d: ", line);
	va_start(ap, fmt);
	vsnprintf(L->msg[i] + strlen(L->msg[i]),
	    sizeof(L->msg[i]) - strlen(L->msg[i]), fmt, ap);
	va_end(ap);
}

#define	T(cond, ...) do {						\
	if (!(cond))							\
		t_fail(__LINE__, __VA_ARGS__);				\
} while (0)

/* Check an errno (0: success) against the expected one. */
#define	T_CHECK_ERRNO(got, expect, call) do {				\
	int _g = (got), _x = (expect);					\
	char _gs[64], _xs[64];						\
									\
	if (_g != _x) {							\
		strerror_r(_g, _gs, sizeof(_gs));			\
		strerror_r(_x, _xs, sizeof(_xs));			\
		t_fail(__LINE__, "%s: %d (%s), expected %d (%s)",	\
		    call, _g, _gs, _x, _xs);				\
	}								\
} while (0)

/* A system call: -1 and errno on failure.  expect: an errno, 0 success. */
#define	T_ERR(expect, call)	T_CHECK_ERRNO(IFD_ERR(call), expect, #call)

/* A helper that returns the errno itself (0: success). */
#define	T_RET(expect, call)	T_CHECK_ERRNO((call), expect, #call)

/* Parent: report the children's failures. */
static void
log_report(void)
{
	int i, n;

	n = MIN(L->nfail, LOG_N);
	for (i = 0; i < n; i++)
		ATF_CHECK_MSG(false, "%s", L->msg[i]);
	ATF_CHECK_EQ_MSG(0, L->nfail, "%d failed checks", L->nfail);
}

/* Run fn in a child of the calling process and wait for it. */
static void
t_sub(int jid, int (*fn)(void *), void *arg)
{
	int status;
	pid_t pid;

	(void)fflush(NULL);
	pid = fork();
	if (pid == -1) {
		t_fail(__LINE__, "fork: %s", strerror(errno));
		return;
	}
	if (pid == 0) {
		if (jid != 0 && jail_attach(jid) != 0)
			_exit(120);
		_exit(fn(arg));
	}
	if (waitpid(pid, &status, 0) != pid)
		t_fail(__LINE__, "waitpid: %s", strerror(errno));
	else if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
		t_fail(__LINE__, "sub-child status %#x", status);
}

/* --------------------------------------------------- descriptor helpers --- */

/* Big enough for any request structure (IOCPARM_MAX). */
static char zbuf[8192];

static int
d_raw(int fd, u_long cmd)
{

	memset(zbuf, 0, sizeof(zbuf));
	return (IFD_ERR(ioctl(fd, cmd, zbuf)));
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
d_setflags(int fd, int flags)
{
	struct ifreq ifr;

	memset(&ifr, 0, sizeof(ifr));
	ifr.ifr_flags = flags & 0xffff;
	ifr.ifr_flagshigh = flags >> 16;
	return (IFD_ERR(ioctl(fd, SIOCSIFFLAGS, &ifr)));
}

static int
d_info(int fd, struct ifnet_info *ii)
{

	memset(ii, 0, sizeof(*ii));
	return (IFD_ERR(ioctl(fd, IFNIOC_INFO, ii)));
}

static int
d_limit(int fd, uint64_t rights)
{

	return (IFD_ERR(ioctl(fd, IFNIOC_LIMIT, &rights)));
}

/* SIOCAIFADDR of a.b.c.d/24 on fd (a descriptor: empty name) or by name. */
static int
inet_add(int fd, const char *name, const char *addr)
{
	struct in_aliasreq ifra;

	memset(&ifra, 0, sizeof(ifra));
	if (name != NULL)
		strlcpy(ifra.ifra_name, name, sizeof(ifra.ifra_name));
	ifra.ifra_addr.sin_len = sizeof(ifra.ifra_addr);
	ifra.ifra_addr.sin_family = AF_INET;
	inet_pton(AF_INET, addr, &ifra.ifra_addr.sin_addr);
	ifra.ifra_mask.sin_len = sizeof(ifra.ifra_mask);
	ifra.ifra_mask.sin_family = AF_INET;
	ifra.ifra_mask.sin_addr.s_addr = htonl(0xffffff00);
	return (IFD_ERR(ioctl(fd, SIOCAIFADDR, &ifra)));
}

static int
inet_get(int s, const char *name, char *out, size_t outlen)
{
	struct ifreq ifr;

	memset(&ifr, 0, sizeof(ifr));
	if (name != NULL)
		strlcpy(ifr.ifr_name, name, sizeof(ifr.ifr_name));
	ifr.ifr_addr.sa_family = AF_INET;
	if (ioctl(s, SIOCGIFADDR, &ifr) == -1)
		return (errno);
	inet_ntop(AF_INET, &((struct sockaddr_in *)&ifr.ifr_addr)->sin_addr,
	    out, outlen);
	return (0);
}

/* An unused interface request: the driver answers it (epair: EINVAL). */
#define	SIOC_UNKNOWN	_IOWR('i', 249, struct ifreq)

/* The host epair of the IFNR_DRIVER steps, destroyed by the cleanup too. */
#define	IFD_HOSTIFS	"ifdhostifs"

static void
host_made(const char *name)
{
	FILE *f;

	f = fopen(IFD_HOSTIFS, "a");
	if (f != NULL) {
		fprintf(f, "%s\n", name);
		fclose(f);
	}
}

static void
host_cleanup(void)
{
	char name[IFNAMSIZ + 2];
	FILE *f;
	int s;

	f = fopen(IFD_HOSTIFS, "r");
	if (f == NULL)
		return;
	s = socket(AF_INET, SOCK_DGRAM, 0);
	while (fgets(name, sizeof(name), f) != NULL) {
		name[strcspn(name, "\n")] = '\0';
		if (s != -1 && if_nametoindex(name) != 0)
			(void)ifd_destroy(s, name);
	}
	if (s != -1)
		close(s);
	fclose(f);
	(void)unlink(IFD_HOSTIFS);
}

#define	ID1_TC(name, d)							\
	ATF_TC_WITH_CLEANUP(name);					\
	ATF_TC_HEAD(name, tc)						\
	{								\
		atf_tc_set_md_var(tc, "descr", d);			\
		atf_tc_set_md_var(tc, "require.user", "root");		\
	}								\
	ATF_TC_CLEANUP(name, tc)					\
	{								\
		ifd_cleanup();						\
		host_cleanup();						\
	}

struct id1_arg {
	int	ojid;		/* O */
	int	jjid;		/* J, O's child (0: none) */
};

static void
id1_setup(struct id1_arg *a, bool child)
{
	char o[MAXHOSTNAMELEN], j[MAXHOSTNAMELEN];

	log_init();
	a->ojid = ifd_jail(NULL, "o", 4, o, sizeof(o));
	a->jjid = child ? ifd_jail(o, "j", 0, j, sizeof(j)) : 0;
}

/*
 * Whether a forked child still has descriptor fd: 1 yes, 0 no (EBADF),
 * -1 the probe failed.
 */
static int
fork_sees(int fd)
{
	int status;
	pid_t pid;

	pid = fork();
	if (pid == -1)
		return (-1);
	if (pid == 0)
		_exit(fcntl(fd, F_GETFD) != -1 ? 1 : errno == EBADF ? 0 : 2);
	if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status) ||
	    WEXITSTATUS(status) > 1)
		return (-1);
	return (WEXITSTATUS(status));
}

/* ------------------------------------------------------------- ID-1 --- */

static const struct row {
	u_long		cmd;
	uint64_t	right;
	const char	*name;
} rows[] = {
#define	R(c, r)	{ c, r, #c }
	R(SIOCGIFINDEX, IFNR_INFO), R(SIOCGIFFLAGS, IFNR_INFO),
	R(SIOCGIFCAP, IFNR_INFO), R(SIOCGIFCAPNV, IFNR_INFO),
	R(SIOCGIFDATA, IFNR_INFO), R(SIOCGIFMETRIC, IFNR_INFO),
	R(SIOCGIFMTU, IFNR_INFO), R(SIOCGIFPHYS, IFNR_INFO),
	R(SIOCGIFDESCR, IFNR_INFO), R(SIOCGIFFIB, IFNR_INFO),
	R(SIOCGIFRDOMAIN, IFNR_INFO), R(SIOCGHWADDR, IFNR_INFO),
	R(SIOCGIFGROUP, IFNR_INFO), R(SIOCGIFMAC, IFNR_INFO),
	R(SIOCGIFSTATUS, IFNR_INFO), R(SIOCGIFPSRCADDR, IFNR_INFO),
	R(SIOCGIFPDSTADDR, IFNR_INFO), R(SIOCGIFMEDIA, IFNR_INFO),
	R(SIOCGIFXMEDIA, IFNR_INFO), R(SIOCGIFRSSKEY, IFNR_INFO),
	R(SIOCGIFRSSHASH, IFNR_INFO), R(SIOCGIFDOWNREASON, IFNR_INFO),
	R(SIOCGIFADDR, IFNR_INFO), R(SIOCGIFBRDADDR, IFNR_INFO),
	R(SIOCGIFDSTADDR, IFNR_INFO), R(SIOCGIFNETMASK, IFNR_INFO),
	R(SIOCGIFALIAS, IFNR_INFO),
	R(SIOCGIFADDR_IN6, IFNR_INFO), R(SIOCGIFDSTADDR_IN6, IFNR_INFO),
	R(SIOCGIFNETMASK_IN6, IFNR_INFO), R(SIOCGIFAFLAG_IN6, IFNR_INFO),
	R(SIOCGIFALIFETIME_IN6, IFNR_INFO), R(SIOCGIFSTAT_IN6, IFNR_INFO),
	R(SIOCGIFSTAT_ICMP6, IFNR_INFO), R(SIOCGIFPSRCADDR_IN6, IFNR_INFO),
	R(SIOCGIFPDSTADDR_IN6, IFNR_INFO), R(SIOCGIFINFO_IN6, IFNR_INFO),
	R(SIOCGNBRINFO_IN6, IFNR_INFO), R(SIOCGSCOPE6, IFNR_INFO),
	R(SIOCGSCOPE6DEF, IFNR_INFO), R(IFNIOC_INFO, IFNR_INFO),
	R(SIOCSIFFLAGS, IFNR_FLAGS),
	R(SIOCSIFMTU, IFNR_MTU),
	R(SIOCAIFADDR, IFNR_ADDR), R(SIOCDIFADDR, IFNR_ADDR),
	R(SIOCSIFADDR, IFNR_ADDR), R(SIOCSIFBRDADDR, IFNR_ADDR),
	R(SIOCSIFNETMASK, IFNR_ADDR), R(SIOCSIFDSTADDR, IFNR_ADDR),
	R(SIOCAIFADDR_IN6, IFNR_ADDR), R(SIOCDIFADDR_IN6, IFNR_ADDR),
	R(SIOCSIFADDR_IN6, IFNR_ADDR),
	R(SIOCSIFINFO_FLAGS, IFNR_ND6), R(SIOCSIFINFO_IN6, IFNR_ND6),
	R(SIOCSSCOPE6, IFNR_CONFIG), R(SIOCSIFDESCR, IFNR_CONFIG),
	R(SIOCSIFMETRIC, IFNR_CONFIG), R(SIOCSIFCAP, IFNR_CONFIG),
	R(SIOCSIFCAPNV, IFNR_CONFIG), R(SIOCADDMULTI, IFNR_CONFIG),
	R(SIOCDELMULTI, IFNR_CONFIG),
	R(SIOCAIFGROUP, IFNR_GROUP), R(SIOCDIFGROUP, IFNR_GROUP),
	R(SIOCSIFMEDIA, IFNR_HW), R(SIOCSIFPHYADDR, IFNR_HW),
	R(SIOCDIFPHYADDR, IFNR_HW), R(SIOCSIFPHYADDR_IN6, IFNR_HW),
	R(SIOCSIFPHYS, IFNR_HW), R(SIOCSIFLLADDR, IFNR_HW),
	R(SIOCSIFNAME, IFNR_NAME),
	R(SIOCSIFMAC, IFNR_LABEL),
	R(SIOCSIFGENERIC, IFNR_DRIVER), R(SIOCGIFGENERIC, IFNR_DRIVER),
#undef R
};

static const uint64_t one_rights[] = {
	IFNR_INFO, IFNR_FLAGS, IFNR_MTU, IFNR_ADDR, IFNR_ND6, IFNR_CONFIG,
	IFNR_GROUP, IFNR_HW, IFNR_NAME, IFNR_LABEL, IFNR_DRIVER,
};

static int
c1_body(void *arg __unused)
{
	struct ifnet_info ii;
	struct ifreq ifr;
	struct stat sb;
	char a[IFNAMSIZ], got[64];
	int fd, fd2, fdx[nitems(one_rights)], err, flags, i, idx, k, mtu, s;
	size_t n;

	s = socket(AF_INET, SOCK_DGRAM, 0);
	if (s == -1 || ifd_epair_create(s, a, sizeof(a)) != 0)
		return (100);
	strlcpy(L->name[0], a, IFNAMSIZ);
	if (ifd_getindex(s, a, &idx) != 0)
		return (101);

	/* By name and by index. */
	fd = ifnet_open(a, 0, IFNR_ALL, 0);
	T(fd >= 0, "ifnet_open(%s): %s", a, strerror(errno));
	if (fd < 0)
		return (0);
	fd2 = ifnet_open(NULL, idx, IFNR_INFO, 0);
	T(fd2 >= 0, "ifnet_open(index %d): %s", idx, strerror(errno));
	T_RET(0, d_info(fd2, &ii));
	T(strcmp(ii.ifni_name, a) == 0 && (int)ii.ifni_index == idx &&
	    ii.ifni_rights == IFNR_INFO && ii.ifni_flags == 0,
	    "IFNIOC_INFO: %s %u %#jx %#x", ii.ifni_name, ii.ifni_index,
	    (uintmax_t)ii.ifni_rights, ii.ifni_flags);
	T_ERR(0, fstat(fd2, &sb));
	T((int)sb.st_ino == idx, "st_ino %ju, index %d", (uintmax_t)sb.st_ino,
	    idx);
	close(fd2);

	/* Argument errors. */
	T_ERR(EINVAL, ifnet_open(NULL, 0, IFNR_INFO, 0));
	T_ERR(EINVAL, ifnet_open(a, idx, IFNR_INFO, 0));
	T_ERR(EINVAL, ifnet_open(a, 0, 1ULL << 40, 0));
	T_ERR(EINVAL, ifnet_open(a, 0, IFNR_INFO, 0x80));
	T_ERR(ENXIO, ifnet_open("ifdnone0", 0, IFNR_INFO, 0));
	T_ERR(ENXIO, ifnet_open(NULL, 65000, IFNR_INFO, 0));
	T_ERR(ENAMETOOLONG, ifnet_open("ifdxxxxxxxxxxxxxx", 0, IFNR_INFO, 0));

	/*
	 * Every row: absent right ENOTCAPABLE; present right reaches the
	 * handler (any answer but ENOTCAPABLE and ENOTTY).  The zeroed
	 * requests only touch the case's own epair.
	 */
	for (k = 0; k < (int)nitems(one_rights); k++) {
		fdx[k] = ifnet_open(a, 0, IFNR_ALL & ~one_rights[k], 0);
		T(fdx[k] >= 0, "ifnet_open without %#jx: %s",
		    (uintmax_t)one_rights[k], strerror(errno));
	}
	for (n = 0; n < nitems(rows); n++) {
		for (k = 0; k < (int)nitems(one_rights); k++)
			if (one_rights[k] == rows[n].right)
				break;
		if (k < (int)nitems(one_rights) && fdx[k] >= 0) {
			err = d_raw(fdx[k], rows[n].cmd);
			T(err == ENOTCAPABLE, "%s without its right: %d (%s)",
			    rows[n].name, err, strerror(err));
		}
		if (rows[n].right == IFNR_DRIVER)
			continue;	/* minted only by the host: ID-4/ID-16 */
		err = d_raw(fd, rows[n].cmd);
		T(err != ENOTCAPABLE && err != ENOTTY,
		    "%s with its right: %d (%s)", rows[n].name, err,
		    strerror(err));
	}
	for (k = 0; k < (int)nitems(one_rights); k++)
		if (fdx[k] >= 0)
			close(fdx[k]);

	/* The present rights act on the interface (read back by name). */
	T_RET(0, d_setmtu(fd, IFD_MTU));
	T_RET(0, ifd_getmtu(s, a, &mtu));
	T(mtu == IFD_MTU, "MTU by name %d", mtu);
	T_RET(0, d_setflags(fd, IFF_UP));
	T_RET(0, ifd_getflags(s, a, &flags));
	T((flags & IFF_UP) != 0, "flags by name %#x", flags);
	T_RET(0, inet_add(fd, NULL, "192.0.2.1"));
	T_RET(0, inet_get(s, a, got, sizeof(got)));
	T(strcmp(got, "192.0.2.1") == 0, "address by name %s", got);
	T_RET(0, inet_get(fd, NULL, got, sizeof(got)));
	T(strcmp(got, "192.0.2.1") == 0, "address by descriptor %s", got);
	memset(&ifr, 0, sizeof(ifr));
	ifr.ifr_buffer.buffer = __DECONST(char *, "ifd-id1");
	ifr.ifr_buffer.length = sizeof("ifd-id1");
	T_ERR(0, ioctl(fd, SIOCSIFDESCR, &ifr));
	ifd_ifreq(&ifr, a);
	memset(got, 0, sizeof(got));
	ifr.ifr_buffer.buffer = got;
	ifr.ifr_buffer.length = sizeof(got);
	T_ERR(0, ioctl(s, SIOCGIFDESCR, &ifr));
	T(strcmp(got, "ifd-id1") == 0, "description by name %s", got);
	{
		struct ifgroupreq ifgr;
		struct ifg_req groups[8];

		memset(&ifgr, 0, sizeof(ifgr));
		strlcpy(ifgr.ifgr_group, "ifdgrp", sizeof(ifgr.ifgr_group));
		T_ERR(0, ioctl(fd, SIOCAIFGROUP, &ifgr));
		memset(&ifgr, 0, sizeof(ifgr));
		strlcpy(ifgr.ifgr_name, a, sizeof(ifgr.ifgr_name));
		ifgr.ifgr_len = sizeof(groups);
		ifgr.ifgr_groups = groups;
		memset(groups, 0, sizeof(groups));
		T_ERR(0, ioctl(s, SIOCGIFGROUP, &ifgr));
		for (i = 0; i < (int)(ifgr.ifgr_len / sizeof(groups[0])); i++)
			if (strcmp(groups[i].ifgrq_group, "ifdgrp") == 0)
				break;
		T(i < (int)(ifgr.ifgr_len / sizeof(groups[0])),
		    "group not on the interface");
	}

	/* IFNET_F_CLOEXEC and IFNET_F_CLOFORK, on both calls (L2). */
	{
		int d, fl;

		d = ifnet_open(a, 0, IFNR_INFO | IFNR_DERIVE, IFNET_F_CLOEXEC);
		fl = fcntl(d, F_GETFD);
		T(fl == FD_CLOEXEC, "ifnet_open CLOEXEC: F_GETFD %#x", fl);
		close(d);
		d = ifnet_open(a, 0, IFNR_INFO | IFNR_DERIVE, IFNET_F_CLOFORK);
		fl = fcntl(d, F_GETFD);
		T(fl == FD_CLOFORK, "ifnet_open CLOFORK: F_GETFD %#x", fl);
		T(fork_sees(d) == 0, "a CLOFORK descriptor survived fork");
		close(d);
		d = ifnet_derive(fd, IFNR_INFO, IFNET_F_CLOEXEC);
		fl = fcntl(d, F_GETFD);
		T(fl == FD_CLOEXEC, "ifnet_derive CLOEXEC: F_GETFD %#x", fl);
		close(d);
		d = ifnet_derive(fd, IFNR_INFO, IFNET_F_CLOFORK);
		fl = fcntl(d, F_GETFD);
		T(fl == FD_CLOFORK, "ifnet_derive CLOFORK: F_GETFD %#x", fl);
		T(fork_sees(d) == 0, "a derived CLOFORK descriptor survived "
		    "fork");
		close(d);
		d = ifnet_derive(fd, IFNR_INFO, 0);
		T(fcntl(d, F_GETFD) == 0 && fork_sees(d) == 1,
		    "a plain derived descriptor: F_GETFD %#x",
		    fcntl(d, F_GETFD));
		close(d);
	}
	close(fd);
	return (0);
}

ID1_TC(id1_open_and_table,
    "ID-1: ifnet_open by name and index; every request-table row needs "
    "its right and works with it");
ATF_TC_BODY(id1_open_and_table, tc)
{
	struct id1_arg a;

	id1_setup(&a, false);
	ifd_run(a.ojid, c1_body, &a);
	log_report();
}

/* ------------------------------------------------------------- ID-2 --- */

static int
c2_body(void *arg)
{
	struct id1_arg *a = arg;
	struct ifnet_info ii;
	struct kevent kev[2], out[2];
	struct kinfo_file *kif, *kf;
	struct pollfd pfd[2];
	struct timespec zero = { 0, 0 };
	char ea[IFNAMSIZ], eb[IFNAMSIZ], nn[IFNAMSIZ];
	int cnt, dd, fa, fb, i, kq, kq2, mtu, s;

	s = socket(AF_INET, SOCK_DGRAM, 0);
	if (s == -1 || ifd_epair_create(s, ea, sizeof(ea)) != 0)
		return (100);
	ifd_peer_name(ea, eb, sizeof(eb));
	fa = ifnet_open(ea, 0, IFNR_INFO | IFNR_MTU | IFNR_DERIVE, 0);
	fb = ifnet_open(eb, 0, IFNR_INFO, 0);
	if (fa < 0 || fb < 0)
		return (101);
	kq = kqueue();
	EV_SET(&kev[0], fa, EVFILT_READ, EV_ADD, 0, 0, NULL);
	EV_SET(&kev[1], fb, EVFILT_READ, EV_ADD, 0, 0, NULL);
	T_ERR(0, kevent(kq, kev, 2, NULL, 0, NULL));

	/* A rename: the descriptor follows. */
	snprintf(nn, sizeof(nn), "ifd1r%d", (int)getpid() % 100000);
	T_RET(0, ifd_rename(s, ea, nn));
	T_RET(0, d_info(fa, &ii));
	T(strcmp(ii.ifni_name, nn) == 0, "renamed: info name %s", ii.ifni_name);
	T_RET(0, d_getmtu(fa, &mtu));

	/* kinfo: type, current name, index, the minter's jail. */
	kif = kinfo_getfile(getpid(), &cnt);
	T(kif != NULL, "kinfo_getfile: %s", strerror(errno));
	for (i = 0, kf = NULL; kif != NULL && i < cnt; i++)
		if (kif[i].kf_fd == fa)
			kf = &kif[i];
	T(kf != NULL && kf->kf_type == KF_TYPE_IFNET &&
	    strcmp(kf->kf_path, nn) == 0 &&
	    kf->kf_un.kf_ifnet.kf_ifnet_index == ii.ifni_index &&
	    kf->kf_un.kf_ifnet.kf_ifnet_jid == a->ojid &&
	    kf->kf_un.kf_ifnet.kf_ifnet_rights ==
	    (IFNR_INFO | IFNR_MTU | IFNR_DERIVE) &&
	    kf->kf_un.kf_ifnet.kf_ifnet_flags == 0,
	    "kinfo of the descriptor: %s", kf == NULL ? "missing" : kf->kf_path);
	free(kif);

	/* A move is not a hang-up; the moved half is ENXIO here. */
	T_RET(0, ifd_vmove(s, SIOCSIFVNET, eb, a->jjid, NULL, 0));
	pfd[0].fd = fa;
	pfd[0].events = POLLIN;
	pfd[1].fd = fb;
	pfd[1].events = POLLIN;
	T(poll(pfd, 2, 0) == 0, "poll after a move: %#x %#x", pfd[0].revents,
	    pfd[1].revents);
	T(kevent(kq, NULL, 0, out, 2, &zero) == 0, "kevent after a move");
	T_RET(ENXIO, d_getmtu(fb, &mtu));

	/*
	 * Destroy (both halves, b in J): hang-up on both, ENXIO for good.
	 * The departure handlers run before SIOCIFDESTROY returns, so the
	 * hang-up is already there: zero timeouts are exact (L3).
	 */
	T_RET(0, ifd_destroy(s, nn));
	T(poll(pfd, 2, 0) == 2 && (pfd[0].revents & POLLHUP) != 0 &&
	    (pfd[1].revents & POLLHUP) != 0, "poll after destroy: %#x %#x",
	    pfd[0].revents, pfd[1].revents);
	cnt = kevent(kq, NULL, 0, out, 2, &zero);
	T(cnt == 2, "kevent after destroy: %d", cnt);
	for (i = 0; i < cnt; i++)
		T((out[i].flags & EV_EOF) != 0, "kevent flags %#x",
		    out[i].flags);
	T_RET(ENXIO, d_getmtu(fa, &mtu));
	T_RET(ENXIO, d_info(fa, &ii));

	/*
	 * A descriptor linked after the destroy (derived from fa, which
	 * still holds the interface) is hung up at once: the link side of
	 * the hang-up (M2).
	 */
	dd = ifnet_derive(fa, IFNR_INFO, 0);
	T(dd >= 0, "derive after destroy: %s", strerror(errno));
	if (dd >= 0) {
		pfd[0].fd = dd;
		pfd[0].revents = 0;
		T(poll(pfd, 1, 0) == 1 && (pfd[0].revents & POLLHUP) != 0,
		    "poll of the derived descriptor: %#x", pfd[0].revents);
		/*
		 * A kqueue of its own: kq still holds fa's and fb's knotes,
		 * which, like a pipe's at EOF, stay active (no EV_CLEAR) and
		 * would come first.
		 */
		kq2 = kqueue();
		EV_SET(&kev[0], dd, EVFILT_READ, EV_ADD, 0, 0, NULL);
		cnt = kevent(kq2, kev, 1, out, 1, &zero);
		T(cnt == 1 && out[0].ident == (uintptr_t)dd &&
		    (out[0].flags & EV_EOF) != 0,
		    "knote on the derived descriptor: %d ident %ju flags %#x",
		    cnt, cnt == 1 ? (uintmax_t)out[0].ident : 0,
		    cnt == 1 ? out[0].flags : 0);
		close(kq2);
		kif = kinfo_getfile(getpid(), &cnt);
		for (i = 0, kf = NULL; kif != NULL && i < cnt; i++)
			if (kif[i].kf_fd == dd)
				kf = &kif[i];
		T(kf != NULL &&
		    kf->kf_un.kf_ifnet.kf_ifnet_flags == KF_IFNET_HUP,
		    "kinfo of the derived descriptor: no hang-up flag");
		free(kif);
		close(dd);
	}
	/* Only EVFILT_READ is a descriptor filter. */
	EV_SET(&kev[0], fa, EVFILT_WRITE, EV_ADD, 0, 0, NULL);
	T(kevent(kq, kev, 1, NULL, 0, NULL) == -1 && errno == EINVAL,
	    "EVFILT_WRITE: %s", strerror(errno));
	/* O_NONBLOCK is accepted (FIONBIO), O_ASYNC is not (L5). */
	T_ERR(0, fcntl(fa, F_SETFL, O_NONBLOCK));
	T_ERR(0, fcntl(fa, F_SETFL, 0));
	T_ERR(ENOTTY, fcntl(fa, F_SETFL, O_ASYNC));
	T_RET(0, d_limit(fa, IFNR_INFO));
	kif = kinfo_getfile(getpid(), &cnt);
	for (i = 0, kf = NULL; kif != NULL && i < cnt; i++)
		if (kif[i].kf_fd == fa)
			kf = &kif[i];
	T(kf != NULL &&
	    kf->kf_un.kf_ifnet.kf_ifnet_flags == KF_IFNET_HUP,
	    "kinfo after destroy: no hang-up flag");
	free(kif);
	close(fa);
	close(fb);
	close(kq);
	return (0);
}

ID1_TC(id1_rename_hangup,
    "ID-2: the descriptor follows a rename; POLLHUP and EV_EOF on destroy, "
    "none on a move; ENXIO after destroy; kinfo");
ATF_TC_BODY(id1_rename_hangup, tc)
{
	struct id1_arg a;

	id1_setup(&a, true);
	ifd_run(a.ojid, c2_body, &a);
	log_report();
}

/* ------------------------------------------------------------- ID-3 --- */

struct c3_arg {
	int	fd;
	char	name[IFNAMSIZ];
};

static int
c3_user(void *arg)
{
	struct c3_arg *c = arg;
	int error, fd, s;

	s = socket(AF_INET, SOCK_DGRAM, 0);
	if (s == -1)
		return (100);
	if ((error = ifd_drop_root()) != 0)
		return (101);
	/* Held, not minted: the minter's privilege acts. */
	T_RET(0, d_setmtu(c->fd, IFD_MTU));
	T_RET(EPERM, ifd_setmtu(s, c->name, 1300));
	/* A non-root mint: only the rights that need no privilege. */
	T_ERR(EPERM, ifnet_open(c->name, 0, IFNR_INFO | IFNR_FLAGS, 0));
	T_ERR(EPERM, ifnet_open(c->name, 0, IFNR_DERIVE | IFNR_MTU, 0));
	fd = ifnet_open(c->name, 0, IFNR_INFO | IFNR_DERIVE, 0);
	T(fd >= 0, "non-root IFNR_INFO mint: %s", strerror(errno));
	if (fd >= 0) {
		T_RET(ENOTCAPABLE, d_setmtu(fd, 1300));
		close(fd);
	}
	/* Capability mode: the held rights still work; minting does not. */
	if (cap_enter() != 0)
		return (102);
	T_RET(0, d_setflags(c->fd, IFF_UP));
	T_RET(0, d_setmtu(c->fd, 1300));
	T_ERR(ECAPMODE, ifnet_open(c->name, 0, IFNR_INFO, 0));
	return (0);
}

static int
c3_body(void *arg __unused)
{
	struct c3_arg c;
	int flags, mtu, s;

	s = socket(AF_INET, SOCK_DGRAM, 0);
	if (s == -1 || ifd_epair_create(s, c.name, sizeof(c.name)) != 0)
		return (100);
	/* Root of the vnet jail O mints for its own interface. */
	c.fd = ifnet_open(c.name, 0, IFNR_INFO | IFNR_FLAGS | IFNR_MTU, 0);
	T(c.fd >= 0, "jail root mint: %s", strerror(errno));
	if (c.fd < 0)
		return (0);
	t_sub(0, c3_user, &c);
	T_RET(0, ifd_getmtu(s, c.name, &mtu));
	T(mtu == 1300, "MTU by name %d", mtu);
	T_RET(0, ifd_getflags(s, c.name, &flags));
	T((flags & IFF_UP) != 0, "flags by name %#x", flags);
	return (0);
}

ID1_TC(id1_mint_privilege,
    "ID-3: privilege is checked at mint; a non-root and capability-mode "
    "holder uses root's rights; a non-root mint gets IFNR_INFO only");
ATF_TC_BODY(id1_mint_privilege, tc)
{
	struct id1_arg a;

	id1_setup(&a, false);
	ifd_run(a.ojid, c3_body, &a);
	log_report();
}

/* ------------------------------------------------------------- ID-4 --- */

static const struct namecmd {
	u_long		cmd;
	const char	*name;
} namecmds[] = {
#define	N(c)	{ c, #c }
	N(SIOCGIFMTU),		/* struct ifreq */
	N(SIOCSIFMTU),
	N(SIOCAIFADDR),		/* struct in_aliasreq */
	N(SIOCGIFMEDIA),	/* struct ifmediareq */
	N(SIOCGIFGROUP),	/* struct ifgroupreq */
	N(SIOCAIFGROUP),
	N(SIOCGIFSTATUS),	/* struct ifstat */
	N(SIOCGIFADDR_IN6),	/* struct in6_ifreq */
	N(SIOCAIFADDR_IN6),	/* struct in6_aliasreq */
	N(SIOCGIFINFO_IN6),	/* struct in6_ndireq */
	N(SIOCGNBRINFO_IN6),	/* struct in6_nbrinfo */
#undef N
};

static int
c4_jail(void *arg __unused)
{
	char a[IFNAMSIZ];
	size_t n;
	int err, fd, s;

	s = socket(AF_INET, SOCK_DGRAM, 0);
	if (s == -1 || ifd_epair_create(s, a, sizeof(a)) != 0)
		return (100);
	fd = ifnet_open(a, 0, IFNR_ALL, 0);
	if (fd < 0)
		return (101);
	for (n = 0; n < nitems(namecmds); n++) {
		/* The descriptor's own name is refused like any other. */
		memset(zbuf, 0, sizeof(zbuf));
		strlcpy(zbuf, a, IFNAMSIZ);
		err = IFD_ERR(ioctl(fd, namecmds[n].cmd, zbuf));
		T(err == EINVAL, "%s naming %s: %d", namecmds[n].name, a, err);
		/* So is any non-zero byte of the field. */
		memset(zbuf, 0, sizeof(zbuf));
		zbuf[IFNAMSIZ - 1] = 1;
		err = IFD_ERR(ioctl(fd, namecmds[n].cmd, zbuf));
		T(err == EINVAL, "%s, byte 15 set: %d", namecmds[n].name, err);
	}
	/* A jail's root never holds PRIV_DRIVER. */
	T_ERR(EPERM, ifnet_open(a, 0, IFNR_DRIVER, 0));
	T_ERR(EPERM, ifnet_open(a, 0, IFNR_INFO | IFNR_DRIVER, 0));
	close(fd);
	return (0);
}

struct c4h_arg {
	int	fd;
};

static int
c4_capmode(void *arg)
{
	struct c4h_arg *c = arg;
	int mtu;

	if (cap_enter() != 0)
		return (100);
	T_RET(ECAPMODE, d_raw(c->fd, SIOCGIFGENERIC));
	T_RET(ECAPMODE, d_raw(c->fd, SIOCSIFGENERIC));
	T_RET(ECAPMODE, d_raw(c->fd, SIOC_UNKNOWN));
	T_RET(0, d_getmtu(c->fd, &mtu));
	return (0);
}

static int
c4_host(void *arg __unused)
{
	struct c4h_arg c;
	char a[IFNAMSIZ];
	int err, s;

	s = socket(AF_INET, SOCK_DGRAM, 0);
	if (s == -1 || ifd_epair_create(s, a, sizeof(a)) != 0)
		return (100);
	host_made(a);
	c.fd = ifnet_open(a, 0, IFNR_INFO | IFNR_DRIVER, 0);
	T(c.fd >= 0, "host IFNR_DRIVER mint: %s", strerror(errno));
	if (c.fd >= 0) {
		/* Driver requests reach epair (ether_ioctl: EINVAL). */
		err = d_raw(c.fd, SIOCGIFGENERIC);
		T(err != ENOTCAPABLE && err != ENOTTY && err != ECAPMODE,
		    "SIOCGIFGENERIC with IFNR_DRIVER: %d", err);
		err = d_raw(c.fd, SIOC_UNKNOWN);
		T(err == EINVAL, "an unknown request with IFNR_DRIVER: %d",
		    err);
		t_sub(0, c4_capmode, &c);
		close(c.fd);
	}
	T_RET(0, ifd_destroy(s, a));
	return (0);
}

ID1_TC(id1_name_field_driver,
    "ID-4: a non-empty name field is EINVAL in every request structure; "
    "IFNR_DRIVER is ECAPMODE in capability mode and EPERM for a jail root");
ATF_TC_BODY(id1_name_field_driver, tc)
{
	struct id1_arg a;

	id1_setup(&a, false);
	ifd_run(a.ojid, c4_jail, &a);
	t_sub(0, c4_host, &a);
	log_report();
}

/* ------------------------------------------------------------- ID-8 --- */

static int
c8_capmode(void *arg)
{
	int *fdp = arg, d, mtu;

	if (cap_enter() != 0)
		return (100);
	d = ifnet_derive(*fdp, IFNR_INFO, 0);
	T(d >= 0, "derive in capability mode: %s", strerror(errno));
	if (d >= 0)
		T_RET(0, d_getmtu(d, &mtu));
	return (0);
}

static int
c8_body(void *arg __unused)
{
	struct ifnet_info ii;
	char a[IFNAMSIZ];
	int d1, dup1, fd, mtu, s;

	s = socket(AF_INET, SOCK_DGRAM, 0);
	if (s == -1 || ifd_epair_create(s, a, sizeof(a)) != 0)
		return (100);
	fd = ifnet_open(a, 0, IFNR_INFO | IFNR_MTU | IFNR_FLAGS |
	    IFNR_DERIVE, 0);
	if (fd < 0)
		return (101);

	d1 = ifnet_derive(fd, IFNR_INFO | IFNR_MTU, 0);
	T(d1 >= 0, "derive: %s", strerror(errno));
	if (d1 < 0)
		return (0);
	T_RET(0, d_info(d1, &ii));
	T(ii.ifni_rights == (IFNR_INFO | IFNR_MTU), "derived rights %#jx",
	    (uintmax_t)ii.ifni_rights);
	T_RET(0, d_setmtu(d1, IFD_MTU));
	T_RET(ENOTCAPABLE, d_setflags(d1, IFF_UP));

	/* Only narrower; IFNR_DERIVE needed; flags; type. */
	T_ERR(ENOTCAPABLE, ifnet_derive(fd, IFNR_ADDR, 0));
	T_ERR(ENOTCAPABLE, ifnet_derive(fd, IFNR_INFO | IFNR_ADDR, 0));
	T_ERR(ENOTCAPABLE, ifnet_derive(d1, IFNR_INFO, 0));
	T_ERR(EINVAL, ifnet_derive(fd, IFNR_INFO, 0x4000));
	T_ERR(EOPNOTSUPP, ifnet_derive(fd, IFNR_INFO, IFNET_DERIVE_PEER));
	T_ERR(EINVAL, ifnet_derive(s, IFNR_INFO, 0));
	T_ERR(EBADF, ifnet_derive(-1, IFNR_INFO, 0));

	t_sub(0, c8_capmode, &fd);

	/* IFNIOC_LIMIT narrows the open file, not a derived one. */
	dup1 = dup(fd);
	T_RET(0, d_limit(fd, IFNR_INFO | IFNR_DERIVE));
	T_RET(ENOTCAPABLE, d_setmtu(dup1, 1300));
	T_RET(0, d_setmtu(d1, 1300));
	T_RET(ENOTCAPABLE, d_limit(fd, IFNR_INFO | IFNR_MTU));
	T_ERR(ENOTCAPABLE, ifnet_derive(fd, IFNR_MTU, 0));
	T_RET(0, d_limit(fd, 0));
	T_RET(ENOTCAPABLE, d_getmtu(fd, &mtu));
	T_RET(ENOTCAPABLE, d_info(fd, &ii));
	T_ERR(ENOTCAPABLE, ifnet_derive(fd, 0, 0));
	T_RET(0, ifd_getmtu(s, a, &mtu));
	T(mtu == 1300, "MTU by name %d", mtu);
	return (0);
}

ID1_TC(id1_limit_derive,
    "ID-8: IFNIOC_LIMIT and ifnet_derive only narrow; derive needs "
    "IFNR_DERIVE and works in capability mode");
ATF_TC_BODY(id1_limit_derive, tc)
{
	struct id1_arg a;

	id1_setup(&a, false);
	ifd_run(a.ojid, c8_body, &a);
	log_report();
}

/* ------------------------------------------------------------ ID-8b --- */

#define	B_RIGHTS	(IFNR_INFO | IFNR_MTU | IFNR_DERIVE)

static int
xfer_state(int fd)
{
	int st;

	return (cap_xfer_get(fd, &st) == 0 ? st : -1);
}

struct c8b_arg {
	int	fd;
	int	jjid;
	char	name[IFNAMSIZ];
};

/* In J as nobody: derive from O's root-minted descriptor and use it. */
static int
c8b_other(void *arg)
{
	struct c8b_arg *c = arg;
	struct ifnet_info ii;
	int d, mtu, s;

	if (ifd_drop_root() != 0)
		return (100);
	s = socket(AF_INET, SOCK_DGRAM, 0);
	T_RET(ENXIO, ifd_getmtu(s, c->name, &mtu));
	d = ifnet_derive(c->fd, IFNR_INFO | IFNR_MTU, 0);
	T(d >= 0, "derive in J as nobody: %s", strerror(errno));
	if (d < 0)
		return (0);
	T_RET(0, d_info(d, &ii));
	T(strcmp(ii.ifni_name, c->name) == 0, "derived names %s",
	    ii.ifni_name);
	T_RET(0, d_setmtu(d, 1280));
	return (0);
}

static int
c8b_body(void *arg)
{
	struct id1_arg *ia = arg;
	struct c8b_arg c;
	cap_rights_t r, got;
	cap_ioctl_t ioc[4];
	ssize_t n;
	int d, dd, mtu, rcv, s, sp[2], src, st;

	s = socket(AF_INET, SOCK_DGRAM, 0);
	if (s == -1 || ifd_epair_create(s, c.name, sizeof(c.name)) != 0)
		return (100);
	if (socketpair(AF_UNIX, SOCK_STREAM, 0, sp) != 0)
		return (101);

	/* Never-send gives never-send; send-once gives send-once. */
	src = ifnet_open(c.name, 0, B_RIGHTS, 0);
	T_ERR(0, cap_xfer_limit(src, CAP_XFER_NONE));
	d = ifnet_derive(src, IFNR_INFO, 0);
	T(xfer_state(d) == CAP_XFER_NONE, "never-send source: %d",
	    xfer_state(d));
	T(ifd_send_fd(sp[0], d) != 0, "a never-send derived descriptor "
	    "was sent");
	close(d);
	close(src);
	src = ifnet_open(c.name, 0, B_RIGHTS, 0);
	T_ERR(0, cap_xfer_limit(src, CAP_XFER_ONCE));
	d = ifnet_derive(src, IFNR_INFO, 0);
	T(xfer_state(d) == CAP_XFER_ONCE, "send-once source: %d",
	    xfer_state(d));
	close(d);
	close(src);

	/* Close-on-exec and close-on-fork locks. */
	src = ifnet_open(c.name, 0, B_RIGHTS, 0);
	T_ERR(0, cap_cloexec_limit(src, CAP_CLOEXEC_LOCKED));
	T_ERR(0, cap_clofork_limit(src, CAP_CLOFORK_LOCKED));
	d = ifnet_derive(src, IFNR_INFO, 0);
	T(cap_cloexec_get(d, &st) == 0 && st == CAP_CLOEXEC_LOCKED,
	    "close-on-exec state %d", st);
	T(cap_clofork_get(d, &st) == 0 && st == CAP_CLOFORK_LOCKED,
	    "close-on-fork state %d", st);
	close(d);
	close(src);

	/* Capsicum rights and the ioctl limit. */
	src = ifnet_open(c.name, 0, B_RIGHTS, 0);
	cap_rights_init(&r, CAP_IOCTL, CAP_FSTAT);
	T_ERR(0, cap_rights_limit(src, &r));
	ioc[0] = SIOCGIFMTU;
	ioc[1] = IFNIOC_INFO;
	T_ERR(0, cap_ioctls_limit(src, ioc, 2));
	d = ifnet_derive(src, IFNR_INFO | IFNR_MTU, 0);
	T(d >= 0, "derive from a limited source: %s", strerror(errno));
	T(cap_rights_get(d, &got) == 0 && cap_rights_contains(&r, &got) &&
	    cap_rights_contains(&got, &r), "derived Capsicum rights differ");
	n = cap_ioctls_get(d, ioc, nitems(ioc));
	T(n == 2, "derived ioctl limit: %zd", n);
	T_RET(ENOTCAPABLE, d_setmtu(d, 1300));
	T_RET(0, d_getmtu(d, &mtu));
	close(d);
	close(src);

	/* The transfer ceiling: what a received derived descriptor holds. */
	src = ifnet_open(c.name, 0, B_RIGHTS, 0);
	cap_rights_init(&r, CAP_IOCTL, CAP_FSTAT);
	T_ERR(0, cap_xfer_rights_limit(src, &r));
	d = ifnet_derive(src, IFNR_INFO, 0);
	T_ERR(0, ifd_send_fd(sp[0], d));
	rcv = ifd_recv_fd(sp[1]);
	T(rcv >= 0, "no descriptor received");
	T(rcv >= 0 && cap_rights_get(rcv, &got) == 0 &&
	    cap_rights_contains(&r, &got) && cap_rights_contains(&got, &r),
	    "received rights are not the source's ceiling");
	close(rcv);
	close(d);
	close(src);

	/* States come from the entry named, not from another of the file. */
	src = ifnet_open(c.name, 0, B_RIGHTS, 0);
	dd = dup(src);
	T_ERR(0, cap_xfer_limit(src, CAP_XFER_NONE));
	d = ifnet_derive(dd, IFNR_INFO, 0);
	T(xfer_state(d) == CAP_XFER_UNLIMITED, "derived from the dup: %d",
	    xfer_state(d));
	close(d);
	d = ifnet_derive(src, IFNR_INFO, 0);
	T(xfer_state(d) == CAP_XFER_NONE, "derived from the limited entry: %d",
	    xfer_state(d));
	close(d);
	close(dd);
	close(src);

	/* Another jail's non-root holder: the minter's stack and credential. */
	c.fd = ifnet_open(c.name, 0, B_RIGHTS, 0);
	c.jjid = ia->jjid;
	t_sub(ia->jjid, c8b_other, &c);
	T_RET(0, ifd_getmtu(s, c.name, &mtu));
	T(mtu == 1280, "MTU by name in O %d", mtu);
	close(c.fd);
	return (0);
}

ID1_TC(id1_derived_rule,
    "ID-8b: a derived descriptor is no looser than the entry named and "
    "keeps the minter's stack and credential");
ATF_TC_BODY(id1_derived_rule, tc)
{
	struct id1_arg a;

	id1_setup(&a, true);
	ifd_run(a.ojid, c8b_body, &a);
	log_report();
}

/* ------------------------------------------------------------- ID-9 --- */

static int
named_setmtu(int fd, const char *name, int mtu)
{
	struct ifreq ifr;

	ifd_ifreq(&ifr, name);
	ifr.ifr_mtu = mtu;
	return (IFD_ERR(ioctl(fd, SIOCSIFMTU, &ifr)));
}

static int
c9_body(void *arg)
{
	struct id1_arg *a = arg;
	struct ifreq ifr;
	cap_ioctl_t ioc[1];
	char ea[IFNAMSIZ], eb[IFNAMSIZ];
	int fd, fl, fi, s;

	s = socket(AF_INET, SOCK_DGRAM, 0);
	if (s == -1 || ifd_epair_create(s, ea, sizeof(ea)) != 0)
		return (100);
	ifd_peer_name(ea, eb, sizeof(eb));
	fd = ifnet_open(eb, 0, IFNR_ALL, 0);
	fl = ifnet_open(eb, 0, IFNR_ALL, 0);
	fi = ifnet_open(eb, 0, IFNR_INFO, 0);
	if (fd < 0 || fl < 0 || fi < 0)
		return (101);

	/* 1 before 2: a request outside cap_ioctls_limit is ENOTCAPABLE. */
	ioc[0] = SIOCGIFMTU;
	T_ERR(0, cap_ioctls_limit(fl, ioc, 1));
	T_RET(ENOTCAPABLE, d_raw(fl, SIOC_UNKNOWN));
	T_RET(ENOTTY, d_raw(fd, SIOC_UNKNOWN));
	/* 2 before 3: a stack-wide request naming an interface: ENOTTY. */
	ifd_ifreq(&ifr, eb);
	T_ERR(ENOTTY, ioctl(fd, SIOCIFDESTROY, &ifr));
	/* 2 before 3: a missing right with a name: ENOTCAPABLE. */
	T_RET(ENOTCAPABLE, named_setmtu(fi, eb, IFD_MTU));
	/* 3 before 4: away, with a name: EINVAL. */
	T_RET(0, ifd_vmove(s, SIOCSIFVNET, eb, a->jjid, NULL, 0));
	T_RET(EINVAL, named_setmtu(fd, eb, IFD_MTU));
	/* 4 before 5: away, a request the handler refuses: ENXIO. */
	T_RET(ENXIO, named_setmtu(fd, "", 0));
	/* Back: the handler's own errno. */
	T_RET(0, ifd_vmove(s, SIOCSIFRVNET, eb, a->jjid, NULL, 0));
	T_RET(EINVAL, named_setmtu(fd, "", 0));
	T_RET(0, named_setmtu(fd, "", IFD_MTU));
	return (0);
}

ID1_TC(id1_errno_order,
    "ID-9: errno order Capsicum, table and right, name field, stack, "
    "handler");
ATF_TC_BODY(id1_errno_order, tc)
{
	struct id1_arg a;

	id1_setup(&a, true);
	ifd_run(a.ojid, c9_body, &a);
	log_report();
}

/* ------------------------------------------------------------ ID-12 --- */

struct c12_arg {
	int	us;
	int	mtu;
	char	name[IFNAMSIZ];
};

/* In J: mint for the loaned half and send the descriptor to O. */
static int
c12_mint(void *arg)
{
	struct c12_arg *c = arg;
	int fd;

	fd = ifnet_open(c->name, 0, IFNR_ALL, 0);
	T(fd >= 0, "mint in J: %s", strerror(errno));
	if (fd < 0)
		return (0);
	T_ERR(0, ifd_send_fd(c->us, fd));
	return (0);
}

/* In J: the MTU by name. */
static int
c12_read(void *arg)
{
	struct c12_arg *c = arg;
	int s;

	s = socket(AF_INET, SOCK_DGRAM, 0);
	T_RET(0, ifd_getmtu(s, c->name, &L->val));
	return (0);
}

static const struct row away[] = {
	{ SIOCGIFFLAGS, IFNR_INFO, "SIOCGIFFLAGS" },
	{ IFNIOC_INFO, IFNR_INFO, "IFNIOC_INFO" },
	{ SIOCGIFADDR_IN6, IFNR_INFO, "SIOCGIFADDR_IN6" },
	{ SIOCSIFFLAGS, IFNR_FLAGS, "SIOCSIFFLAGS" },
	{ SIOCSIFMTU, IFNR_MTU, "SIOCSIFMTU" },
	{ SIOCAIFADDR, IFNR_ADDR, "SIOCAIFADDR" },
	{ SIOCSIFINFO_FLAGS, IFNR_ND6, "SIOCSIFINFO_FLAGS" },
	{ SIOCSIFDESCR, IFNR_CONFIG, "SIOCSIFDESCR" },
	{ SIOCAIFGROUP, IFNR_GROUP, "SIOCAIFGROUP" },
	{ SIOCSIFLLADDR, IFNR_HW, "SIOCSIFLLADDR" },
	{ SIOCSIFNAME, IFNR_NAME, "SIOCSIFNAME" },
	{ SIOCSIFMAC, IFNR_LABEL, "SIOCSIFMAC" },
};

static int
c12_body(void *arg)
{
	struct id1_arg *a = arg;
	struct c12_arg c;
	char ea[IFNAMSIZ];
	size_t n;
	int err, fd, mtu, s, sp[2];

	s = socket(AF_INET, SOCK_DGRAM, 0);
	if (s == -1 || ifd_epair_create(s, ea, sizeof(ea)) != 0)
		return (100);
	ifd_peer_name(ea, c.name, sizeof(c.name));
	if (ifd_vmove(s, SIOCSIFVNET, c.name, a->jjid, NULL, 0) != 0 ||
	    socketpair(AF_UNIX, SOCK_STREAM, 0, sp) != 0)
		return (101);
	c.us = sp[0];
	t_sub(a->jjid, c12_mint, &c);
	/*
	 * The sub-child has exited; with this end closed the receive sees
	 * EOF at once if J sent nothing, instead of blocking.
	 */
	close(sp[0]);
	fd = ifd_recv_fd(sp[1]);
	close(sp[1]);
	T(fd >= 0, "no descriptor from J");
	if (fd < 0)
		return (0);
	/* Held in O, minted in J: it works in J's stack. */
	T_RET(0, d_getmtu(fd, &mtu));
	T_RET(ENXIO, ifd_getmtu(s, c.name, &mtu));
	/* The half is in J on loan from O: IFNI_F_LOANED (L2). */
	{
		struct ifnet_info ii;

		T_RET(0, d_info(fd, &ii));
		T(ii.ifni_flags == IFNI_F_LOANED, "loaned half: flags %#x",
		    ii.ifni_flags);
	}

	/* O reclaims the half: ENXIO for every right. */
	T_RET(0, ifd_vmove(s, SIOCSIFRVNET, c.name, a->jjid, NULL, 0));
	for (n = 0; n < nitems(away); n++) {
		err = d_raw(fd, away[n].cmd);
		T(err == ENXIO, "%s while away: %d (%s)", away[n].name, err,
		    strerror(err));
	}
	T_RET(0, ifd_setmtu(s, c.name, 1300));

	/* Loaned back: it works again. */
	T_RET(0, ifd_vmove(s, SIOCSIFVNET, c.name, a->jjid, NULL, 0));
	T_RET(0, d_getmtu(fd, &mtu));
	T(mtu == 1300, "MTU through the descriptor %d", mtu);
	T_RET(0, d_setmtu(fd, 1280));
	L->val = 0;
	t_sub(a->jjid, c12_read, &c);
	T(L->val == 1280, "MTU by name in J %d", L->val);
	close(fd);
	return (0);
}

ID1_TC(id1_stack_rule,
    "ID-12: a jail-minted descriptor is ENXIO for every right while its "
    "interface is reclaimed, and works again when it is loaned back");
ATF_TC_BODY(id1_stack_rule, tc)
{
	struct id1_arg a;

	id1_setup(&a, true);
	ifd_run(a.ojid, c12_body, &a);
	log_report();
}

/* ------------------------------------------------------------ ID-16 --- */

static const struct namecmd globals[] = {
#define	N(c)	{ c, #c }
	N(SIOCGIFCONF), N(SIOCIFGCLONERS), N(SIOCGIFGMEMB), N(SIOCIFCREATE),
	N(SIOCIFCREATE2), N(SIOCIFDESTROY), N(SIOCSIFVNET), N(SIOCSIFRVNET),
	N(SIOCSIFFIB), N(SIOCSIFRDOMAIN), N(SIOCAADDRCTL_POLICY),
	N(SIOCDADDRCTL_POLICY), N(SIOCSDEFIFACE_IN6), N(SIOCGDEFIFACE_IN6),
	N(SIOCSNDFLUSH_IN6), N(SIOCSPFXFLUSH_IN6), N(SIOCSRTRFLUSH_IN6),
#undef N
};

static int
c16_host(void *arg __unused)
{
	char a[IFNAMSIZ];
	size_t n;
	int err, fd, s;

	s = socket(AF_INET, SOCK_DGRAM, 0);
	if (s == -1 || ifd_epair_create(s, a, sizeof(a)) != 0)
		return (100);
	host_made(a);
	fd = ifnet_open(a, 0, IFNR_ALL | IFNR_DRIVER, 0);
	T(fd >= 0, "host mint: %s", strerror(errno));
	for (n = 0; fd >= 0 && n < nitems(globals); n++) {
		err = d_raw(fd, globals[n].cmd);
		T(err == ENOTTY, "%s with IFNR_ALL|IFNR_DRIVER: %d (%s)",
		    globals[n].name, err, strerror(err));
	}
	if (fd >= 0)
		close(fd);
	T(if_nametoindex(a) != 0, "the stack-wide requests touched %s", a);
	T_RET(0, ifd_destroy(s, a));
	return (0);
}

struct c16_arg {
	int	fd;
};

static int
c16_user(void *arg)
{
	struct c16_arg *c = arg;
	struct in6_aliasreq ifra6;
	int s;

	s = socket(AF_INET, SOCK_DGRAM, 0);
	if (ifd_drop_root() != 0)
		return (100);
	T_RET(EPERM, inet_add(s, L->name[0], "198.51.100.2"));
	T_RET(0, inet_add(c->fd, NULL, "198.51.100.1"));
	memset(&ifra6, 0, sizeof(ifra6));
	ifra6.ifra_addr.sin6_len = sizeof(ifra6.ifra_addr);
	ifra6.ifra_addr.sin6_family = AF_INET6;
	inet_pton(AF_INET6, "2001:db8::1", &ifra6.ifra_addr.sin6_addr);
	ifra6.ifra_prefixmask.sin6_len = sizeof(ifra6.ifra_prefixmask);
	ifra6.ifra_prefixmask.sin6_family = AF_INET6;
	memset(&ifra6.ifra_prefixmask.sin6_addr, 0xff, 8);
	ifra6.ifra_lifetime.ia6t_vltime = ND6_INFINITE_LIFETIME;
	ifra6.ifra_lifetime.ia6t_pltime = ND6_INFINITE_LIFETIME;
	T_ERR(0, ioctl(c->fd, SIOCAIFADDR_IN6, &ifra6));
	return (0);
}

static int
c16_jail(void *arg __unused)
{
	union {
		struct rt_msghdr	rtm;
		struct if_msghdr	ifm;
		char			buf[2048];
	} m;
	struct in_addr marker;
	struct c16_arg c;
	char a[IFNAMSIZ], got[64];
	ssize_t n;
	int fd, flags, idx, rs, s, up_seen;

	/*
	 * A route socket opened before the epair, read up to the epair's
	 * own link-up announcement (queued at creation), so the only later
	 * RTM_IFINFO for it carrying IFF_UP can be the descriptor's if_up.
	 */
	rs = socket(PF_ROUTE, SOCK_RAW, 0);
	s = socket(AF_INET, SOCK_DGRAM, 0);
	if (rs == -1 || s == -1 || ifd_epair_create(s, a, sizeof(a)) != 0)
		return (100);
	strlcpy(L->name[0], a, IFNAMSIZ);
	if (ifd_getindex(s, a, &idx) != 0)
		return (103);
	for (;;) {
		n = recv(rs, &m, sizeof(m), 0);
		if (n <= 0)
			return (104);
		if (m.rtm.rtm_type == RTM_IFINFO && m.ifm.ifm_index == idx &&
		    m.ifm.ifm_data.ifi_link_state == LINK_STATE_UP)
			break;
	}
	fd = ifnet_open(a, 0, IFNR_ALL, 0);
	if (fd < 0)
		return (101);
	/* An unknown request without IFNR_DRIVER does not exist. */
	T_RET(ENOTTY, d_raw(fd, SIOC_UNKNOWN));
	close(fd);

	/* Addresses for a non-root holder, through the minter's credential. */
	T_RET(0, ifd_getflags(s, a, &flags));
	T((flags & IFF_UP) == 0, "epair up before the address: %#x", flags);
	c.fd = ifnet_open(a, 0, IFNR_INFO | IFNR_ADDR, 0);
	if (c.fd < 0)
		return (102);
	t_sub(0, c16_user, &c);
	T_RET(0, inet_get(s, a, got, sizeof(got)));
	T(strcmp(got, "198.51.100.1") == 0, "address by name %s", got);
	/* The address brought the interface up, as by name. */
	T_RET(0, ifd_getflags(s, a, &flags));
	T((flags & IFF_UP) != 0, "flags after the address %#x", flags);

	/*
	 * ...and completed if_up, as ifioctl does: RTM_IFINFO with IFF_UP
	 * before the marker address added by name afterwards (L1).
	 */
	T_RET(0, inet_add(s, a, "203.0.113.9"));
	inet_pton(AF_INET, "203.0.113.9", &marker);
	for (up_seen = 0;;) {
		n = recv(rs, &m, sizeof(m), 0);
		if (n <= 0) {
			t_fail(__LINE__, "route socket: %s", strerror(errno));
			break;
		}
		if (m.rtm.rtm_type == RTM_IFINFO && m.ifm.ifm_index == idx &&
		    (m.ifm.ifm_flags & IFF_UP) != 0)
			up_seen = 1;
		if (m.rtm.rtm_type == RTM_NEWADDR &&
		    memmem(m.buf, (size_t)n, &marker, sizeof(marker)) != NULL)
			break;
	}
	T(up_seen, "no RTM_IFINFO with IFF_UP after the descriptor address");
	close(c.fd);
	close(rs);
	return (0);
}

ID1_TC(id1_global_and_addr,
    "ID-16: stack-wide requests are ENOTTY even with IFNR_DRIVER; unknown "
    "requests ENOTTY without it; addresses work for a non-root holder");
ATF_TC_BODY(id1_global_and_addr, tc)
{
	struct id1_arg a;

	id1_setup(&a, false);
	t_sub(0, c16_host, &a);
	ifd_run(a.ojid, c16_jail, &a);
	log_report();
}

/* ------------------------------------------------------- M1 (2.4 step 5) --- */

/*
 * A jail sharing O's network stack (no vnet), with its own ip4.addr and
 * ip6.addr, under O.  The full name is returned in full.
 */
static int
m1_shared_jail(const char *parent, char *full, size_t fulllen)
{
	struct iovec iov[16];
	struct in_addr a4;
	struct in6_addr a6;
	char errmsg[256];
	int jid, n;

	ATF_REQUIRE((size_t)snprintf(full, fulllen, "%s.k", parent) < fulllen);
	inet_pton(AF_INET, "192.0.2.99", &a4);
	inet_pton(AF_INET6, "2001:db8::99", &a6);
	n = 0;
#define	JIOV(s, l) do {							\
	iov[n].iov_base = __DECONST(char *, (s));			\
	iov[n++].iov_len = (l);						\
} while (0)
	JIOV("path", sizeof("path"));
	JIOV("/", sizeof("/"));
	JIOV("name", sizeof("name"));
	JIOV(full, strlen(full) + 1);
	JIOV("persist", sizeof("persist"));
	JIOV(NULL, 0);
	JIOV("ip4.addr", sizeof("ip4.addr"));
	JIOV(&a4, sizeof(a4));
	JIOV("ip6.addr", sizeof("ip6.addr"));
	JIOV(&a6, sizeof(a6));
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

struct m1_arg {
	int	kjid;		/* K: shares O's stack, other addresses */
	int	fd4, fd6;	/* O-minted IFNR_INFO descriptors */
	char	g4[IFNAMSIZ], g6[IFNAMSIZ];
};

/* Tunnel endpoint reads: by descriptor, then by name with K's own socket. */
static int
m1_read(int s, int fd, const char *name, u_long cmd, char *out, size_t len)
{
	struct in6_ifreq ifr6;

	memset(&ifr6, 0, sizeof(ifr6));
	if (fd == -1)
		strlcpy(ifr6.ifr_name, name, sizeof(ifr6.ifr_name));
	if (ioctl(fd != -1 ? fd : s, cmd, &ifr6) == -1)
		return (errno);
	if (ifr6.ifr_addr.sin6_family == AF_INET6)
		inet_ntop(AF_INET6, &ifr6.ifr_addr.sin6_addr, out, len);
	else
		inet_ntop(AF_INET, &((struct sockaddr_in *)
		    &ifr6.ifr_addr)->sin_addr, out, len);
	return (0);
}

static int
m1_holder(void *arg)
{
	struct m1_arg *c = arg;
	char got[INET6_ADDRSTRLEN];
	int s;

	s = socket(AF_INET, SOCK_DGRAM, 0);
	/* K's own credential: neither endpoint is one of K's addresses. */
	T_RET(EADDRNOTAVAIL, m1_read(s, -1, c->g4, SIOCGIFPSRCADDR, got,
	    sizeof(got)));
	T_RET(EADDRNOTAVAIL, m1_read(s, -1, c->g6, SIOCGIFPSRCADDR_IN6, got,
	    sizeof(got)));
	/* The minter's credential, in both families. */
	got[0] = '\0';
	T_RET(0, m1_read(s, c->fd4, NULL, SIOCGIFPSRCADDR, got, sizeof(got)));
	T(strcmp(got, "192.0.2.10") == 0, "IPv4 source by descriptor %s",
	    got);
	got[0] = '\0';
	T_RET(0, m1_read(s, c->fd6, NULL, SIOCGIFPSRCADDR_IN6, got,
	    sizeof(got)));
	T(strcmp(got, "2001:db8::10") == 0, "IPv6 source by descriptor %s",
	    got);
	got[0] = '\0';
	T_RET(0, m1_read(s, c->fd6, NULL, SIOCGIFPDSTADDR_IN6, got,
	    sizeof(got)));
	T(strcmp(got, "2001:db8::20") == 0, "IPv6 destination by "
	    "descriptor %s", got);
	return (0);
}

static int
m1_body(void *arg)
{
	struct m1_arg *c = arg;
	struct in_aliasreq ifra;
	struct in6_aliasreq ifra6;
	struct ifreq ifr;
	int s;

	s = socket(AF_INET, SOCK_DGRAM, 0);
	ifd_ifreq(&ifr, "gif");
	if (s == -1 || ioctl(s, SIOCIFCREATE2, &ifr) == -1)
		return (100);
	strlcpy(c->g4, ifr.ifr_name, sizeof(c->g4));
	ifd_ifreq(&ifr, "gif");
	if (ioctl(s, SIOCIFCREATE2, &ifr) == -1)
		return (101);
	strlcpy(c->g6, ifr.ifr_name, sizeof(c->g6));

	memset(&ifra, 0, sizeof(ifra));
	strlcpy(ifra.ifra_name, c->g4, sizeof(ifra.ifra_name));
	ifra.ifra_addr.sin_len = ifra.ifra_dstaddr.sin_len =
	    sizeof(struct sockaddr_in);
	ifra.ifra_addr.sin_family = ifra.ifra_dstaddr.sin_family = AF_INET;
	inet_pton(AF_INET, "192.0.2.10", &ifra.ifra_addr.sin_addr);
	inet_pton(AF_INET, "192.0.2.20", &ifra.ifra_dstaddr.sin_addr);
	if (ioctl(s, SIOCSIFPHYADDR, &ifra) == -1)
		return (102);
	memset(&ifra6, 0, sizeof(ifra6));
	strlcpy(ifra6.ifra_name, c->g6, sizeof(ifra6.ifra_name));
	ifra6.ifra_addr.sin6_len = ifra6.ifra_dstaddr.sin6_len =
	    sizeof(struct sockaddr_in6);
	ifra6.ifra_addr.sin6_family = ifra6.ifra_dstaddr.sin6_family =
	    AF_INET6;
	inet_pton(AF_INET6, "2001:db8::10", &ifra6.ifra_addr.sin6_addr);
	inet_pton(AF_INET6, "2001:db8::20", &ifra6.ifra_dstaddr.sin6_addr);
	if (ioctl(s, SIOCSIFPHYADDR_IN6, &ifra6) == -1)
		return (103);

	c->fd4 = ifnet_open(c->g4, 0, IFNR_INFO, 0);
	c->fd6 = ifnet_open(c->g6, 0, IFNR_INFO, 0);
	T(c->fd4 >= 0 && c->fd6 >= 0, "mint in O: %s", strerror(errno));
	if (c->fd4 >= 0 && c->fd6 >= 0)
		t_sub(c->kjid, m1_holder, c);
	return (0);
}

ID1_TC(id1_minter_cred_every_route,
    "M1: requests answer with the minter's credential whatever their "
    "route; a gif's IPv4 and IPv6 tunnel reads from a jail without those "
    "addresses answer alike");
ATF_TC_BODY(id1_minter_cred_every_route, tc)
{
	struct m1_arg c;
	char o[MAXHOSTNAMELEN], k[MAXHOSTNAMELEN];
	int ojid;

	log_init();
	ojid = ifd_jail(NULL, "o", 4, o, sizeof(o));
	memset(&c, 0, sizeof(c));
	c.kjid = m1_shared_jail(o, k, sizeof(k));
	ifd_run(ojid, m1_body, &c);
	log_report();
}

/* ------------------------------------------------------------ ID-14b --- */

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
	int	us;
	char	name[IFNAMSIZ];
};

static int
c14_mint(void *arg)
{
	struct c14_arg *c = arg;
	int fd;

	fd = ifnet_open(c->name, 0, IFNR_INFO, 0);
	T(fd >= 0, "mint in J: %s", strerror(errno));
	if (fd < 0)
		return (0);
	T_ERR(0, ifd_send_fd(c->us, fd));
	return (0);
}

/*
 * ID-14b: a descriptor minted in vnet jail J and held in O keeps J's
 * prison, and so its stack and the interface loaned into it, after J is
 * removed; its last close lets J go and the interface come home.
 * The prison leaves the jail list before its vnet is destroyed
 * (prison_deref), so once the arrival is seen J is already gone.
 */
static int
c14_body(void *arg)
{
	struct id1_arg *a = arg;
	struct c14_arg c;
	char ea[IFNAMSIZ];
	int fd, idx, idx2, mtu, rs, s, sp[2];

	s = socket(AF_INET, SOCK_DGRAM, 0);
	if (s == -1 || ifd_epair_create(s, ea, sizeof(ea)) != 0)
		return (100);
	ifd_peer_name(ea, c.name, sizeof(c.name));
	if (ifd_getindex(s, c.name, &idx) != 0 ||
	    ifd_vmove(s, SIOCSIFVNET, c.name, a->jjid, NULL, 0) != 0 ||
	    socketpair(AF_UNIX, SOCK_STREAM, 0, sp) != 0)
		return (101);
	c.us = sp[0];
	t_sub(a->jjid, c14_mint, &c);
	/* As in c12_body: EOF at once if J sent nothing. */
	close(sp[0]);
	fd = ifd_recv_fd(sp[1]);
	close(sp[1]);
	T(fd >= 0, "no descriptor from J");
	if (fd < 0)
		return (0);

	/*
	 * The route socket is opened after the last loan (6.3) and before
	 * jail_remove: on a kernel where the descriptor does not keep J's
	 * prison the half comes home at jail_remove, and the arrival wait
	 * below then finds that announcement instead of blocking.
	 */
	rs = socket(PF_ROUTE, SOCK_RAW, 0);
	if (rs == -1)
		return (102);

	/* J removed: dying, its stack alive with the loaned half in it. */
	T_ERR(0, jail_remove(a->jjid));
	T_RET(ENOENT, jail_lookup(a->jjid, 0));
	T_RET(0, jail_lookup(a->jjid, JAIL_DYING));
	T_RET(0, d_getmtu(fd, &mtu));
	T_RET(ENXIO, ifd_getflags(s, c.name, NULL));

	/* The last close: the half comes home. */
	close(fd);
	ifd_rts_announce(rs, c.name, IFAN_ARRIVAL, &idx2);
	T(idx2 == idx, "arrival index %d, was %d", idx2, idx);
	T_RET(0, ifd_getindex(s, c.name, &idx2));
	T(idx2 == idx, "index by name %d, was %d", idx2, idx);
	T_RET(ENOENT, jail_lookup(a->jjid, JAIL_DYING));
	close(rs);
	return (0);
}

ID1_TC(id1_lifetime,
    "ID-14b: a jail-minted descriptor keeps its removed jail dying with "
    "the loaned interface; its last close brings the interface home");
ATF_TC_BODY(id1_lifetime, tc)
{
	struct id1_arg a;

	id1_setup(&a, true);
	ifd_run(a.ojid, c14_body, &a);
	log_report();
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, id1_open_and_table);
	ATF_TP_ADD_TC(tp, id1_rename_hangup);
	ATF_TP_ADD_TC(tp, id1_mint_privilege);
	ATF_TP_ADD_TC(tp, id1_name_field_driver);
	ATF_TP_ADD_TC(tp, id1_limit_derive);
	ATF_TP_ADD_TC(tp, id1_derived_rule);
	ATF_TP_ADD_TC(tp, id1_errno_order);
	ATF_TP_ADD_TC(tp, id1_stack_rule);
	ATF_TP_ADD_TC(tp, id1_global_and_addr);
	ATF_TP_ADD_TC(tp, id1_minter_cred_every_route);
	ATF_TP_ADD_TC(tp, id1_lifetime);
	return (atf_no_error());
}
