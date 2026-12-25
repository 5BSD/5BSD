/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * NS1 pins (network-stacks-and-broker.md section 13): network-only prisons
 * and the vnet descriptor.  NS1-6 (re-home into a sibling stack) and NS1-12
 * (VNR_IFCREATE_BASIC refusing tap) need the target-stack mints and are NS2
 * pins.
 */

#include <sys/param.h>
#include <sys/capsicum.h>
#include <sys/event.h>
#include <sys/ioctl.h>
#include <sys/jail.h>
#include <sys/ktrace.h>
#include <sys/poll.h>
#include <sys/socket.h>
#include <sys/sockio.h>
#include <sys/sysctl.h>
#include <sys/types.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <sys/user.h>
#include <sys/wait.h>

#include <net/if.h>
#include <net/route.h>
#include <net/vnet_desc.h>
#include <net/if_desc.h>

#include <errno.h>
#include <fcntl.h>
#include <jail.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <atf-c.h>

/*
 * What the cleanups of the cases that make a persistent jail or a host
 * interface remove after a failed check.  Everything else a case makes goes
 * with its descriptors.
 */
#define	NS1_JAILS	"ns1jails"	/* jails, by name */
#define	NS1_IF		"ns1if"		/* the host interface, if there is one */

static void
ns1_record(const char *file, const char *name)
{
	FILE *f;

	f = fopen(file, "a");
	ATF_REQUIRE_MSG(f != NULL, "%s: %s", file, strerror(errno));
	fprintf(f, "%s\n", name);
	ATF_REQUIRE_EQ(0, fclose(f));
}

/* No ATF calls: this runs in the cleanup. */
static void
ns1_cleanup(void)
{
	struct ifreq ifr;
	char name[MAXHOSTNAMELEN];
	FILE *f;
	int jid, s;

	f = fopen(NS1_JAILS, "r");
	if (f != NULL) {
		while (fgets(name, sizeof(name), f) != NULL) {
			name[strcspn(name, "\n")] = '\0';
			jid = jail_getid(name);
			if (jid > 0)
				(void)jail_remove(jid);
		}
		fclose(f);
	}
	f = fopen(NS1_IF, "r");
	if (f != NULL) {
		s = socket(AF_INET, SOCK_DGRAM, 0);
		while (s >= 0 && fgets(name, sizeof(name), f) != NULL) {
			name[strcspn(name, "\n")] = '\0';
			memset(&ifr, 0, sizeof(ifr));
			strlcpy(ifr.ifr_name, name, sizeof(ifr.ifr_name));
			(void)ioctl(s, SIOCIFDESTROY, &ifr);
		}
		if (s >= 0)
			close(s);
		fclose(f);
	}
}

#define	NS1_TC_CLEANUP(name)						\
	ATF_TC_CLEANUP(name, tc)					\
	{								\
									\
		ns1_cleanup();						\
	}

/* Create an epair in the caller's stack; return its two names. */
static void
ns1_epair(char *a, char *b)
{
	struct ifreq ifr;
	int s;

	s = socket(AF_INET, SOCK_DGRAM, 0);
	ATF_REQUIRE(s >= 0);
	memset(&ifr, 0, sizeof(ifr));
	strlcpy(ifr.ifr_name, "epair", sizeof(ifr.ifr_name));
	ATF_REQUIRE_MSG(ioctl(s, SIOCIFCREATE2, &ifr) == 0,
	    "create epair: %s", strerror(errno));
	strlcpy(a, ifr.ifr_name, IFNAMSIZ);
	strlcpy(b, ifr.ifr_name, IFNAMSIZ);
	b[strlen(b) - 1] = 'b';
	ns1_record(NS1_IF, a);
	ATF_REQUIRE_EQ(0, close(s));
}

/* SIOCSIFVNET of a host interface into jail jid; returns an errno. */
static int
ns1_loan(const char *name, int jid)
{
	struct ifreq ifr;
	int error, s;

	s = socket(AF_INET, SOCK_DGRAM, 0);
	ATF_REQUIRE(s >= 0);
	memset(&ifr, 0, sizeof(ifr));
	strlcpy(ifr.ifr_name, name, sizeof(ifr.ifr_name));
	ifr.ifr_jid = jid;
	error = ioctl(s, SIOCSIFVNET, &ifr) == 0 ? 0 : errno;
	ATF_REQUIRE_EQ(0, close(s));
	return (error);
}

static void
ns1_destroy(const char *name)
{
	struct ifreq ifr;
	int s;

	s = socket(AF_INET, SOCK_DGRAM, 0);
	ATF_REQUIRE(s >= 0);
	memset(&ifr, 0, sizeof(ifr));
	strlcpy(ifr.ifr_name, name, sizeof(ifr.ifr_name));
	ATF_REQUIRE_MSG(ioctl(s, SIOCIFDESTROY, &ifr) == 0,
	    "destroy %s: %s", name, strerror(errno));
	/* Its name may be another's from here on. */
	ATF_REQUIRE_EQ(0, unlink(NS1_IF));
	ATF_REQUIRE_EQ(0, close(s));
}

/* Whether the host stack has an interface of this name; returns an errno. */
static int
ns1_host_has(const char *name)
{
	struct ifreq ifr;
	int error, s;

	s = socket(AF_INET, SOCK_DGRAM, 0);
	ATF_REQUIRE(s >= 0);
	memset(&ifr, 0, sizeof(ifr));
	strlcpy(ifr.ifr_name, name, sizeof(ifr.ifr_name));
	error = ioctl(s, SIOCGIFFLAGS, &ifr) == 0 ? 0 : errno;
	ATF_REQUIRE_EQ(0, close(s));
	return (error);
}

/*
 * Read routing messages until the interface name arrives in this stack.
 * vnet_destroy() returns loaned interfaces after prison_deref() has taken
 * the prison off the jail list, so the arrival also means the stack's
 * prison is gone.  A leaked prison returns nothing; that failure ends at
 * the case's timeout, as no event marks it.
 */
static void
ns1_wait_arrival(int rs, const char *name)
{
	union {
		struct rt_msghdr rtm;
		struct if_announcemsghdr ifan;
		char buf[2048];
	} m;
	ssize_t n;

	for (;;) {
		n = read(rs, &m, sizeof(m));
		ATF_REQUIRE_MSG(n > 0, "routing socket read: %s",
		    strerror(errno));
		if ((size_t)n < sizeof(m.ifan) ||
		    m.rtm.rtm_type != RTM_IFANNOUNCE ||
		    m.ifan.ifan_what != IFAN_ARRIVAL)
			continue;
		if (strcmp(m.ifan.ifan_name, name) == 0)
			return;
	}
}

static void
ns1_vnet_kinfo(int fd, int jid, uint32_t flags)
{
	struct kinfo_file info;
	int mib[4], found, recordlen;
	char *buf;
	size_t len, offset;

	mib[0] = CTL_KERN;
	mib[1] = KERN_PROC;
	mib[2] = KERN_PROC_FILEDESC;
	mib[3] = getpid();
	ATF_REQUIRE_EQ(0, sysctl(mib, nitems(mib), NULL, &len, NULL, 0));
	len += len / 3;
	buf = malloc(len);
	ATF_REQUIRE(buf != NULL);
	ATF_REQUIRE_EQ(0, sysctl(mib, nitems(mib), buf, &len, NULL, 0));
	found = 0;
	for (offset = 0; offset < len; offset += (size_t)recordlen) {
		ATF_REQUIRE(len - offset >= sizeof(recordlen));
		memcpy(&recordlen, buf + offset, sizeof(recordlen));
		ATF_REQUIRE(recordlen > 0 && (size_t)recordlen <= len - offset);
		ATF_REQUIRE((size_t)recordlen <= sizeof(info));
		memset(&info, 0, sizeof(info));
		memcpy(&info, buf + offset, (size_t)recordlen);
		if (info.kf_fd != fd)
			continue;
		ATF_REQUIRE_EQ(KF_TYPE_VNET, info.kf_type);
		ATF_REQUIRE_EQ(jid, info.kf_un.kf_vnet.kf_vnet_jid);
		ATF_REQUIRE_EQ(flags, info.kf_un.kf_vnet.kf_vnet_flags);
		found++;
	}
	free(buf);
	ATF_REQUIRE_EQ(1, found);
}

static void
ns1_vnet_sysctl(int fd, int writeonlyfd)
{
	struct vnet_sysctl req;
	char hostname[MAXHOSTNAMELEN], original[MAXHOSTNAMELEN];
	char probe[] = "vnet-desc-denied";
	int mib[VNET_SYSCTL_NAME_MAX], parent, parent_after, stack, value, error;
	size_t hostlen, miblen, len;

	len = sizeof(parent);
	ATF_REQUIRE_EQ(0, sysctlbyname("net.link.bridge.pfil_member", &parent,
	    &len, NULL, 0));
	ATF_REQUIRE_EQ(sizeof(parent), len);
	miblen = nitems(mib);
	ATF_REQUIRE_EQ(0, sysctlnametomib("net.link.bridge.pfil_member", mib,
	    &miblen));
	ATF_REQUIRE(miblen <= VNET_SYSCTL_NAME_MAX);

	memset(&req, 0, sizeof(req));
	memcpy(req.vs_name, mib, miblen * sizeof(mib[0]));
	req.vs_namelen = (uint32_t)miblen;
	req.vs_old = &stack;
	req.vs_oldlen = sizeof(stack);
	ATF_REQUIRE_EQ(0, ioctl(fd, VNIOC_SYSCTL, &req));
	ATF_REQUIRE_EQ(sizeof(stack), req.vs_oldlen);

	value = parent == 0 ? 1 : 0;
	req.vs_old = NULL;
	req.vs_oldlen = 0;
	req.vs_new = &value;
	req.vs_newlen = sizeof(value);
	ATF_REQUIRE_EQ(0, ioctl(fd, VNIOC_SYSCTL, &req));

	req.vs_old = &stack;
	req.vs_oldlen = sizeof(stack);
	req.vs_new = NULL;
	req.vs_newlen = 0;
	ATF_REQUIRE_EQ(0, ioctl(fd, VNIOC_SYSCTL, &req));
	ATF_REQUIRE_EQ(value, stack);
	len = sizeof(parent_after);
	ATF_REQUIRE_EQ(0, sysctlbyname("net.link.bridge.pfil_member", &parent_after,
	    &len, NULL, 0));
	ATF_REQUIRE_EQ(parent, parent_after);
	ATF_REQUIRE(parent != value);
	ATF_REQUIRE_EQ(0, sysctlbyname("net.link.bridge.pfil_member", &stack,
	    &len, NULL, 0));
	ATF_REQUIRE_EQ(parent, stack);
	req.vs_old = &stack;
	req.vs_oldlen = sizeof(stack);
	ATF_REQUIRE_EQ(-1, ioctl(writeonlyfd, VNIOC_SYSCTL, &req));
	ATF_REQUIRE_EQ(ENOTCAPABLE, errno);

	/* A writable non-VNET OID must be refused before its handler runs. */
	hostlen = sizeof(hostname);
	ATF_REQUIRE_EQ(0, sysctlbyname("kern.hostname", hostname, &hostlen,
	    NULL, 0));
	strlcpy(original, hostname, sizeof(original));
	miblen = nitems(mib);
	ATF_REQUIRE_EQ(0, sysctlnametomib("kern.hostname", mib, &miblen));
	memset(&req, 0, sizeof(req));
	memcpy(req.vs_name, mib, miblen * sizeof(mib[0]));
	req.vs_namelen = (uint32_t)miblen;
	req.vs_new = probe;
	req.vs_newlen = sizeof(probe);
	error = ioctl(fd, VNIOC_SYSCTL, &req);
	if (error == 0)
		ATF_REQUIRE_EQ(0, sysctlbyname("kern.hostname", NULL, NULL,
		    hostname, hostlen));
	ATF_REQUIRE_EQ(-1, error);
	ATF_REQUIRE_EQ(EPERM, errno);
	hostlen = sizeof(hostname);
	ATF_REQUIRE_EQ(0, sysctlbyname("kern.hostname", hostname, &hostlen,
	    NULL, 0));
	ATF_REQUIRE_STREQ(original, hostname);
}

ATF_TC_WITH_CLEANUP(create_info_and_narrow_rights);
ATF_TC_HEAD(create_info_and_narrow_rights, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "create an owning VNET descriptor and narrow its rights");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_WITH_CLEANUP(vnet_open_jail_capsicum_right);
ATF_TC_HEAD(vnet_open_jail_capsicum_right, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "a new jail descriptor permits vnet_open until CAP_JAIL_VNET is removed");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(vnet_open_jail_capsicum_right, tc)
{
	struct iovec iov[10];
	struct vnet_info info;
	cap_rights_t caprights;
	char name[64];
	int childfd, childmax, jid, limited, vfd, vnet, xferstate;
	int persist;

	ATF_REQUIRE_EQ(0, geteuid());
	(void)snprintf(name, sizeof(name), "ns1_open_parent_%d", getpid());
	childmax = 0;
	childfd = -1;
	persist = 1;
	vnet = JAIL_SYS_NEW;
	iov[0] = (struct iovec){ __DECONST(char *, JAIL_PARAM_NAME),
	    sizeof(JAIL_PARAM_NAME) };
	iov[1] = (struct iovec){ name, strlen(name) + 1 };
	iov[2] = (struct iovec){ __DECONST(char *, JAIL_PARAM_PATH),
	    sizeof(JAIL_PARAM_PATH) };
	iov[3] = (struct iovec){ __DECONST(char *, "/"), sizeof("/") };
	iov[4] = (struct iovec){ __DECONST(char *, JAIL_PARAM_PERSIST),
	    sizeof(JAIL_PARAM_PERSIST) };
	iov[5] = (struct iovec){ &persist, sizeof(persist) };
	iov[6] = (struct iovec){ __DECONST(char *, JAIL_PARAM_VNET),
	    sizeof(JAIL_PARAM_VNET) };
	iov[7] = (struct iovec){ &vnet, sizeof(vnet) };
	iov[8] = (struct iovec){ __DECONST(char *, JAIL_PARAM_CHILDREN_MAX),
	    sizeof(JAIL_PARAM_CHILDREN_MAX) };
	iov[9] = (struct iovec){ &childmax, sizeof(childmax) };
	ns1_record(NS1_JAILS, name);
	jid = jail_set(iov, nitems(iov), JAIL_CREATE);
	ATF_REQUIRE_MSG(jid > 0, "parent jail creation: %s", strerror(errno));
	iov[0] = (struct iovec){ __DECONST(char *, JAIL_PARAM_JID),
	    sizeof(JAIL_PARAM_JID) };
	iov[1] = (struct iovec){ &jid, sizeof(jid) };
	iov[2] = (struct iovec){ __DECONST(char *, JAIL_PARAM_DESC),
	    sizeof(JAIL_PARAM_DESC) };
	iov[3] = (struct iovec){ &childfd, sizeof(childfd) };
	ATF_REQUIRE_MSG(jail_get(iov, 4, JAIL_GET_DESC) == jid && childfd >= 0,
	    "parent jail descriptor: %s", strerror(errno));
	ATF_REQUIRE_EQ(0, cap_rights_get(childfd, &caprights));
	ATF_REQUIRE(cap_rights_is_set(&caprights, CAP_JAIL_VNET));
	limited = dup(childfd);
	ATF_REQUIRE_MSG(limited >= 0, "dup jail descriptor: %s",
	    strerror(errno));
	cap_rights_clear(&caprights, CAP_JAIL_VNET);
	ATF_REQUIRE_EQ(0, cap_rights_limit(limited, &caprights));
	ATF_REQUIRE_EQ(-1, vnet_open(limited, VNR_INFO, 0));
	ATF_REQUIRE_EQ(ENOTCAPABLE, errno);
	ATF_REQUIRE_EQ(0, close(limited));
	vfd = (int)vnet_open(childfd, VNR_INFO, 0);
	ATF_REQUIRE_MSG(vfd >= 0, "full jail vnet_open: %s",
	    strerror(errno));
	ATF_REQUIRE_EQ(0, ioctl(vfd, VNIOC_INFO, &info));
	ATF_REQUIRE_EQ(jid, info.vni_jid);
	ATF_REQUIRE_EQ(0, info.vni_flags & (VNI_F_OWNING | VNI_F_NETONLY));
	ns1_vnet_kinfo(vfd, jid, 0);
	ATF_REQUIRE_EQ(0, close(vfd));
	cap_rights_init(&caprights, CAP_IOCTL);
	ATF_REQUIRE_EQ(0, cap_xfer_rights_limit(childfd, &caprights));
	vfd = (int)vnet_open(childfd, VNR_INFO, 0);
	ATF_REQUIRE_MSG(vfd >= 0, "open from ceiling-limited jail: %s",
	    strerror(errno));
	ATF_REQUIRE_EQ(0, cap_xfer_get(vfd, &xferstate));
	ATF_REQUIRE_EQ(CAP_XFER_NONE, xferstate);
	ATF_REQUIRE_EQ(0, close(vfd));
	ATF_REQUIRE_EQ(0, close(childfd));
	ATF_REQUIRE_EQ(0, jail_remove(jid));
}
NS1_TC_CLEANUP(vnet_open_jail_capsicum_right)

ATF_TC_BODY(create_info_and_narrow_rights, tc)
{
	struct iovec iov[4];
	struct iovec update[4];
	struct iovec netonly_iov[4];
	struct vnet_info info;
	uint64_t rights;
	struct kevent change, event;
	struct pollfd pfd;
	struct timespec timeout;
	char renamed[64];
	char loaned[IFNAMSIZ], peer[IFNAMSIZ];
	int dfd, fd, jidfd, jid, kq, netonly, rs, sockfd, update_jid, wfd;

	ATF_REQUIRE_EQ(0, geteuid());
	ATF_REQUIRE_EQ(-1, vnet_create(-2,
	    VNR_ALL | (UINT64_C(1) << 63), 0));
	ATF_REQUIRE_EQ(EINVAL, errno);
	ATF_REQUIRE_EQ(-1, vnet_create(-2, VNR_INFO,
	    VNET_F_CLOEXEC | 0x80000000));
	ATF_REQUIRE_EQ(EINVAL, errno);
	ATF_REQUIRE_EQ(-1, vnet_create(-2, VNR_INFO, 0));
	ATF_REQUIRE_EQ(EBADF, errno);
	ATF_REQUIRE_EQ(-1, vnet_open(-2, VNR_INFO, 0));
	ATF_REQUIRE_EQ(EBADF, errno);
	fd = (int)vnet_create(-1,
	    VNR_INFO | VNR_DERIVE | VNR_SOCKET | VNR_SYSCTL, VNET_F_CLOEXEC);
	ATF_REQUIRE_MSG(fd >= 0, "vnet_create: %s", strerror(errno));
	ATF_REQUIRE((fcntl(fd, F_GETFD) & FD_CLOEXEC) != 0);
	ATF_REQUIRE_MSG(ioctl(fd, VNIOC_INFO, &info) == 0,
	    "VNIOC_INFO: %s (%d)", strerror(errno), errno);
	ATF_REQUIRE((info.vni_flags & (VNI_F_NETONLY | VNI_F_OWNING)) ==
	    (VNI_F_NETONLY | VNI_F_OWNING));
	ATF_REQUIRE(info.vni_jid > 0);
	jid = info.vni_jid;
	ns1_vnet_kinfo(fd, jid, KF_VNET_NETONLY | KF_VNET_OWNING);
	netonly = 0;
	netonly_iov[0] = (struct iovec){ __DECONST(char *, JAIL_PARAM_JID),
	    sizeof(JAIL_PARAM_JID) };
	netonly_iov[1] = (struct iovec){ &jid, sizeof(jid) };
	netonly_iov[2] = (struct iovec){ __DECONST(char *, JAIL_PARAM_NETONLY),
	    sizeof(JAIL_PARAM_NETONLY) };
	netonly_iov[3] = (struct iovec){ &netonly, sizeof(netonly) };
	ATF_REQUIRE_EQ(jid, jail_get(netonly_iov, nitems(netonly_iov), 0));
	ATF_REQUIRE_EQ(1, netonly);
	ATF_REQUIRE_EQ(VNR_INFO | VNR_DERIVE | VNR_SOCKET | VNR_SYSCTL,
	    info.vni_rights);
	wfd = (int)vnet_open(fd, VNR_SYSCTL, 0);
	ATF_REQUIRE_MSG(wfd >= 0, "vnet_open write-only: %s", strerror(errno));
	ns1_vnet_sysctl(fd, wfd);
	ATF_REQUIRE_EQ(0, close(wfd));
	dfd = (int)vnet_open(fd, VNR_INFO, 0);
	ATF_REQUIRE_MSG(dfd >= 0, "vnet_open: %s", strerror(errno));
	ATF_REQUIRE_MSG(ioctl(dfd, VNIOC_INFO, &info) == 0,
	    "derived VNIOC_INFO: %s (%d)", strerror(errno), errno);
	ATF_REQUIRE_EQ(0, info.vni_flags & VNI_F_OWNING);
	ATF_REQUIRE_EQ(jid, info.vni_jid);
	ATF_REQUIRE_EQ(-1, jail_socket(dfd, AF_INET,
	    SOCK_DGRAM, 0));
	ATF_REQUIRE_EQ(ENOTCAPABLE, errno);

	jidfd = -1;
	iov[0] = (struct iovec){ __DECONST(char *, JAIL_PARAM_JID),
	    sizeof(JAIL_PARAM_JID) };
	iov[1] = (struct iovec){ &jid, sizeof(jid) };
	iov[2] = (struct iovec){ __DECONST(char *, JAIL_PARAM_DESC),
	    sizeof(JAIL_PARAM_DESC) };
	iov[3] = (struct iovec){ &jidfd, sizeof(jidfd) };
	ATF_REQUIRE_MSG(jail_get(iov, nitems(iov), JAIL_GET_DESC) >= 0,
	    "jail_get descriptor: %s", strerror(errno));
	ATF_REQUIRE(jidfd >= 0);
	ATF_REQUIRE_EQ(-1, jail_attach(jid));
	ATF_REQUIRE_EQ(EINVAL, errno);
	update_jid = jid;
	strlcpy(renamed, "ns1_must_not_rename", sizeof(renamed));
	update[0] = (struct iovec){ __DECONST(char *, JAIL_PARAM_JID),
	    sizeof(JAIL_PARAM_JID) };
	update[1] = (struct iovec){ &update_jid, sizeof(update_jid) };
	update[2] = (struct iovec){ __DECONST(char *, JAIL_PARAM_NAME),
	    sizeof(JAIL_PARAM_NAME) };
	update[3] = (struct iovec){ renamed, strlen(renamed) + 1 };
	ATF_REQUIRE_EQ(-1, jail_set(update, nitems(update), JAIL_UPDATE));
	ATF_REQUIRE_EQ(EPERM, errno);
	ATF_REQUIRE_EQ(-1, vnet_create(jidfd, VNR_INFO, 0));
	ATF_REQUIRE_EQ(EINVAL, errno);
	ATF_REQUIRE_EQ(-1, jail_remove(jid));
	ATF_REQUIRE_EQ(EPERM, errno);
	ATF_REQUIRE_EQ(0, close(jidfd));
	/* NS1-1: a loaned interface stays in the stack until the stack goes. */
	ns1_epair(loaned, peer);
	ATF_REQUIRE_EQ(0, ns1_loan(loaned, jid));
	ATF_REQUIRE_EQ(ENXIO, ns1_host_has(loaned));
	sockfd = jail_socket(fd, AF_INET, SOCK_DGRAM, 0);
	ATF_REQUIRE_MSG(sockfd >= 0, "jail_socket with vnet descriptor: %s",
	    strerror(errno));

	rights = VNR_INFO;
	ATF_REQUIRE_EQ(0, ioctl(fd, VNIOC_LIMIT, &rights));
	rights = VNR_INFO | VNR_DERIVE | VNR_SOCKET | VNR_SYSCTL;
	ATF_REQUIRE_EQ(-1, ioctl(fd, VNIOC_LIMIT, &rights));
	ATF_REQUIRE_EQ(EPERM, errno);
	ATF_REQUIRE_EQ(0, ioctl(fd, VNIOC_INFO, &info));
	ATF_REQUIRE_EQ(VNR_INFO, info.vni_rights);

	ATF_REQUIRE_EQ(0, close(fd));
	ATF_REQUIRE_EQ(0, ioctl(dfd, VNIOC_INFO, &info));
	ATF_REQUIRE((info.vni_flags & VNI_F_DYING) != 0);
	pfd = (struct pollfd){ .fd = dfd, .events = POLLIN };
	ATF_REQUIRE_EQ(1, poll(&pfd, 1, 0));
	ATF_REQUIRE((pfd.revents & POLLHUP) != 0);
	kq = kqueue();
	ATF_REQUIRE(kq >= 0);
	EV_SET(&change, dfd, EVFILT_READ, EV_ADD | EV_CLEAR, 0, 0, NULL);
	timeout = (struct timespec){ 0, 0 };
	ATF_REQUIRE_EQ(1, kevent(kq, &change, 1, &event, 1, &timeout));
	ATF_REQUIRE((event.flags & EV_EOF) != 0);
	ATF_REQUIRE_EQ(0, close(kq));
	ATF_REQUIRE_EQ(0, close(dfd));
	{
		struct sockaddr_storage ss;
		socklen_t sslen;

		sslen = sizeof(ss);
		ATF_REQUIRE_EQ(0, getsockname(sockfd, (struct sockaddr *)&ss,
		    &sslen));
	}
	ATF_REQUIRE_EQ(jid, jail_get(netonly_iov, nitems(netonly_iov),
	    JAIL_DYING));
	ATF_REQUIRE_EQ(1, netonly);
	/* Dying while a socket lives: the loaned interface is still there. */
	ATF_REQUIRE_EQ(ENXIO, ns1_host_has(loaned));
	rs = socket(PF_ROUTE, SOCK_RAW, AF_UNSPEC);
	ATF_REQUIRE_MSG(rs >= 0, "routing socket: %s", strerror(errno));
	ATF_REQUIRE_EQ(0, close(sockfd));
	ns1_wait_arrival(rs, loaned);
	ATF_REQUIRE_EQ(0, close(rs));
	ATF_REQUIRE_EQ(-1, jail_get(netonly_iov, nitems(netonly_iov),
	    JAIL_DYING));
	ATF_REQUIRE_EQ(ENOENT, errno);
	ns1_destroy(loaned);
}
NS1_TC_CLEANUP(create_info_and_narrow_rights)

ATF_TC(create_under_descendant_jaildesc);
ATF_TC_HEAD(create_under_descendant_jaildesc, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "create a network-only prison beneath a jail descriptor parent");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(create_under_descendant_jaildesc, tc)
{
	struct iovec iov[14];
	struct vnet_info info;
	struct vnet_sysctl req;
	cap_rights_t ceiling;
	int xferstate;
	char name[64];
	unsigned int old_reserved, new_reserved, check_reserved;
	size_t miblen;
	int childmax, childfd, fd, jid, mib[VNET_SYSCTL_NAME_MAX], n, persist;
	int securelevel, vnet;
	int name_len;

	(void)tc;
	ATF_REQUIRE_EQ(0, geteuid());
	name_len = snprintf(name, sizeof(name), "ns1_parent_%d", getpid());
	ATF_REQUIRE(name_len >= 0 && name_len < (int)sizeof(name));
	childmax = 1;
	persist = 1;
	securelevel = 1;
	vnet = JAIL_SYS_NEW;
	childfd = -1;
	n = 0;
#define ITEM(k, p, l) do { \
	iov[n++] = (struct iovec){ __DECONST(char *, (k)), sizeof(k) }; \
	iov[n++] = (struct iovec){ __DECONST(char *, (p)), (l) }; \
} while (0)
	ITEM("name", name, strlen(name) + 1);
	ITEM("path", "/", sizeof("/"));
	ITEM("persist", &persist, sizeof(persist));
	ITEM("vnet", &vnet, sizeof(vnet));
	ITEM("children.max", &childmax, sizeof(childmax));
	ITEM("securelevel", &securelevel, sizeof(securelevel));
	ITEM("desc", &childfd, sizeof(childfd));
#undef ITEM
	jid = jail_set(iov, n, JAIL_CREATE | JAIL_OWN_DESC);
	ATF_REQUIRE_MSG(jid > 0 && childfd >= 0,
	    "create parent jail descriptor: %s", strerror(errno));
	cap_rights_init(&ceiling, CAP_IOCTL);
	ATF_REQUIRE_EQ(0, cap_xfer_rights_limit(childfd, &ceiling));
	fd = (int)vnet_create(childfd,
	    VNR_INFO | VNR_SYSCTL, 0);
	ATF_REQUIRE_MSG(fd >= 0, "vnet_create under descriptor parent: %s",
	    strerror(errno));
	ATF_REQUIRE_EQ(0, cap_xfer_get(fd, &xferstate));
	ATF_REQUIRE_EQ(CAP_XFER_NONE, xferstate);
	ATF_REQUIRE_EQ(0, ioctl(fd, VNIOC_INFO, &info));
	ATF_REQUIRE((info.vni_flags & (VNI_F_NETONLY | VNI_F_OWNING)) ==
	    (VNI_F_NETONLY | VNI_F_OWNING));
	ATF_REQUIRE(info.vni_jid != jid);

	/* A secure VNET OID obeys the target prison's securelevel. */
	miblen = nitems(mib);
	ATF_REQUIRE_EQ(0, sysctlnametomib("net.inet.ip.portrange.reservedhigh",
	    mib, &miblen));
	ATF_REQUIRE(miblen <= VNET_SYSCTL_NAME_MAX);
	memset(&req, 0, sizeof(req));
	memcpy(req.vs_name, mib, miblen * sizeof(mib[0]));
	req.vs_namelen = (uint32_t)miblen;
	req.vs_old = &old_reserved;
	req.vs_oldlen = sizeof(old_reserved);
	ATF_REQUIRE_EQ(0, ioctl(fd, VNIOC_SYSCTL, &req));
	ATF_REQUIRE_EQ(sizeof(old_reserved), req.vs_oldlen);
	new_reserved = old_reserved == 0 ? 1 : 0;
	req.vs_old = NULL;
	req.vs_oldlen = 0;
	req.vs_new = &new_reserved;
	req.vs_newlen = sizeof(new_reserved);
	ATF_REQUIRE_EQ(-1, ioctl(fd, VNIOC_SYSCTL, &req));
	ATF_REQUIRE_EQ(EPERM, errno);
	req.vs_old = &check_reserved;
	req.vs_oldlen = sizeof(check_reserved);
	req.vs_new = NULL;
	req.vs_newlen = 0;
	ATF_REQUIRE_EQ(0, ioctl(fd, VNIOC_SYSCTL, &req));
	ATF_REQUIRE_EQ(sizeof(check_reserved), req.vs_oldlen);
	ATF_REQUIRE_EQ(old_reserved, check_reserved);

	ATF_REQUIRE_EQ(0, close(fd));
	ATF_REQUIRE_EQ(0, close(childfd));
}

ATF_TC(parent_removal_hangs_up_descriptors);
ATF_TC_HEAD(parent_removal_hangs_up_descriptors, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "parent removal hangs up VNET descriptors before their owning close");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(parent_removal_hangs_up_descriptors, tc)
{
	struct iovec iov[12];
	struct vnet_info info;
	struct kevent change[2], event[2];
	struct pollfd pfd[2];
	struct timespec timeout;
	char name[64];
	int childmax, parentfd, jid, fd, derived, kq, n, persist, vnet;
	unsigned int seen;

	(void)snprintf(name, sizeof(name), "ns1_remove_%d", getpid());
	childmax = 1;
	persist = 1;
	vnet = JAIL_SYS_NEW;
	parentfd = -1;
	n = 0;
#define ITEM(k, p, l) do { \
	iov[n++] = (struct iovec){ __DECONST(char *, (k)), sizeof(k) }; \
	iov[n++] = (struct iovec){ __DECONST(char *, (p)), (l) }; \
} while (0)
	ITEM("name", name, strlen(name) + 1);
	ITEM("path", "/", sizeof("/"));
	ITEM("persist", &persist, sizeof(persist));
	ITEM("vnet", &vnet, sizeof(vnet));
	ITEM("children.max", &childmax, sizeof(childmax));
	ITEM("desc", &parentfd, sizeof(parentfd));
#undef ITEM
	/* The owning jail descriptor also removes the fixture on failure. */
	jid = jail_set(iov, n, JAIL_CREATE | JAIL_OWN_DESC);
	ATF_REQUIRE_MSG(jid > 0 && parentfd >= 0,
	    "create parent: %s", strerror(errno));
	fd = (int)vnet_create(parentfd,
	    VNR_INFO | VNR_DERIVE, 0);
	ATF_REQUIRE_MSG(fd >= 0, "create child stack: %s", strerror(errno));
	derived = (int)vnet_open(fd, VNR_INFO, 0);
	ATF_REQUIRE_MSG(derived >= 0, "derive stack descriptor: %s",
	    strerror(errno));
	pfd[0] = (struct pollfd){ .fd = fd, .events = POLLIN };
	pfd[1] = (struct pollfd){ .fd = derived, .events = POLLIN };
	ATF_REQUIRE_EQ(0, poll(pfd, nitems(pfd), 0));
	kq = kqueue();
	ATF_REQUIRE(kq >= 0);
	EV_SET(&change[0], fd, EVFILT_READ, EV_ADD | EV_CLEAR, 0, 0, NULL);
	EV_SET(&change[1], derived, EVFILT_READ, EV_ADD | EV_CLEAR, 0, 0, NULL);
	timeout = (struct timespec){ 0, 0 };
	ATF_REQUIRE_EQ(0, kevent(kq, change, nitems(change), event,
	    nitems(event), &timeout));

	ATF_REQUIRE_EQ(0, jail_remove(jid));
	ATF_REQUIRE_EQ(2, poll(pfd, nitems(pfd), 0));
	for (n = 0; n < (int)nitems(pfd); n++) {
		ATF_REQUIRE_EQ(POLLHUP, pfd[n].revents);
		ATF_REQUIRE_EQ(0, ioctl(pfd[n].fd, VNIOC_INFO, &info));
		ATF_REQUIRE((info.vni_flags & VNI_F_DYING) != 0);
	}
	ATF_REQUIRE_EQ(2, kevent(kq, NULL, 0, event, nitems(event), &timeout));
	seen = 0;
	for (n = 0; n < (int)nitems(event); n++) {
		ATF_REQUIRE_EQ(EVFILT_READ, event[n].filter);
		ATF_REQUIRE((event[n].flags & EV_EOF) != 0);
		ATF_REQUIRE((event[n].flags & EV_ERROR) == 0);
		if (event[n].ident == (uintptr_t)fd)
			seen |= 1;
		else if (event[n].ident == (uintptr_t)derived)
			seen |= 2;
		else
			atf_tc_fail("unexpected descriptor in hang-up event");
	}
	ATF_REQUIRE_EQ(3, seen);
	ATF_REQUIRE_EQ(-1, vnet_open(fd, VNR_INFO, 0));
	ATF_REQUIRE_EQ(ENOENT, errno);
	ATF_REQUIRE_EQ(0, close(kq));
	/* The parent already removed the stack; this must not remove it twice. */
	ATF_REQUIRE_EQ(0, close(fd));
	ATF_REQUIRE_EQ(0, close(derived));
	ATF_REQUIRE_EQ(0, close(parentfd));
}

ATF_TC(derived_descriptor_properties);
ATF_TC_HEAD(derived_descriptor_properties, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "VNET derivation preserves the named entry's rights and close/transfer states");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(derived_descriptor_properties, tc)
{
	cap_rights_t wanted, got;
	cap_ioctl_t cmd;
	struct vnet_info info;
	int fd, loose, derived, state;

	fd = (int)vnet_create(-1, VNR_INFO | VNR_DERIVE, 0);
	ATF_REQUIRE_MSG(fd >= 0, "create source: %s", strerror(errno));
	loose = dup(fd);
	ATF_REQUIRE(loose >= 0);
	cap_rights_init(&wanted, CAP_IOCTL, CAP_FSTAT);
	ATF_REQUIRE_EQ(0, cap_rights_limit(fd, &wanted));
	cmd = VNIOC_INFO;
	ATF_REQUIRE_EQ(0, cap_ioctls_limit(fd, &cmd, 1));
	ATF_REQUIRE_EQ(0, cap_xfer_limit(fd, CAP_XFER_NONE));
	ATF_REQUIRE_EQ(0, cap_cloexec_limit(fd, CAP_CLOEXEC_LOCKED));
	ATF_REQUIRE_EQ(0, cap_clofork_limit(fd, CAP_CLOFORK_LOCKED));
	derived = (int)vnet_open(fd, VNR_INFO, 0);
	ATF_REQUIRE_MSG(derived >= 0, "derive limited descriptor: %s",
	    strerror(errno));
	ATF_REQUIRE_EQ(0, cap_rights_get(derived, &got));
	ATF_REQUIRE(cap_rights_contains(&wanted, &got));
	ATF_REQUIRE(cap_rights_contains(&got, &wanted));
	cmd = 0;
	ATF_REQUIRE_EQ(1, cap_ioctls_get(derived, &cmd, 1));
	ATF_REQUIRE_EQ(VNIOC_INFO, cmd);
	ATF_REQUIRE_EQ(0, cap_xfer_get(derived, &state));
	ATF_REQUIRE_EQ(CAP_XFER_NONE, state);
	ATF_REQUIRE_EQ(0, cap_cloexec_get(derived, &state));
	ATF_REQUIRE_EQ(CAP_CLOEXEC_LOCKED, state);
	ATF_REQUIRE_EQ(0, cap_clofork_get(derived, &state));
	ATF_REQUIRE_EQ(CAP_CLOFORK_LOCKED, state);
	ATF_REQUIRE_EQ(0, ioctl(derived, VNIOC_INFO, &info));
	ATF_REQUIRE_EQ(0, info.vni_flags & VNI_F_OWNING);
	ATF_REQUIRE_EQ(0, close(derived));
	ATF_REQUIRE_EQ(0, close(loose));
	ATF_REQUIRE_EQ(0, close(fd));
}


#define	NS1_DESCMINT	"debug.ifdesc.test_fd_descmint"

static void
ns1_descmint(int fd, int marked, int copy_marked, const char *what)
{
	struct ifdesc_test_descmint out;
	size_t len;

	len = sizeof(out);
	ATF_REQUIRE_MSG(sysctlbyname(NS1_DESCMINT, &out, &len, &fd,
	    sizeof(fd)) == 0, "%s: %s: %s", what, NS1_DESCMINT,
	    strerror(errno));
	ATF_REQUIRE_EQ(sizeof(out), len);
	ATF_CHECK_EQ_MSG(marked, out.itd_marked, "%s: marked %d", what,
	    out.itd_marked);
	ATF_CHECK_EQ_MSG(copy_marked, out.itd_copy_marked,
	    "%s: copy marked %d", what, out.itd_copy_marked);
}

ATF_TC(descmint_marks);
ATF_TC_HEAD(descmint_marks, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "NS1-16: mint credentials are marked; jail_socket sockets, IFNR_DRIVER mints and copies are not");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(descmint_marks, tc)
{
	size_t len;
	int derived, drv, ifd, ifderived, plain, sockfd, vfd;

	len = 0;
	if (sysctlbyname(NS1_DESCMINT, NULL, &len, NULL, 0) != 0 &&
	    errno == ENOENT)
		atf_tc_skip("DEFERRED_TEST_KERNEL_TIER: needs %s of the test "
		    "kernel (GENERIC-TEST)", NS1_DESCMINT);
	vfd = (int)vnet_create(-1, VNR_INFO | VNR_SOCKET | VNR_DERIVE, 0);
	ATF_REQUIRE_MSG(vfd >= 0, "vnet_create: %s", strerror(errno));
	ns1_descmint(vfd, 1, 0, "vnet_create");
	derived = (int)vnet_open(vfd, VNR_INFO, 0);
	ATF_REQUIRE_MSG(derived >= 0, "vnet_open: %s", strerror(errno));
	ns1_descmint(derived, 1, 0, "vnet_open");
	sockfd = jail_socket(vfd, AF_INET, SOCK_DGRAM, 0);
	ATF_REQUIRE_MSG(sockfd >= 0, "jail_socket: %s", strerror(errno));
	ns1_descmint(sockfd, 0, 0, "jail_socket");
	ifd = ifnet_open("lo0", 0, IFNR_INFO | IFNR_DERIVE, 0);
	ATF_REQUIRE_MSG(ifd >= 0, "ifnet_open: %s", strerror(errno));
	ns1_descmint(ifd, 1, 0, "ifnet_open");
	/* ifnet_derive(2) keeps the source file's credential, as before. */
	ifderived = ifnet_derive(ifd, IFNR_INFO, 0);
	ATF_REQUIRE_MSG(ifderived >= 0, "ifnet_derive: %s", strerror(errno));
	ns1_descmint(ifderived, 1, 0, "ifnet_derive");
	/* 2.2 rule 6: a mint with IFNR_DRIVER is never marked. */
	drv = ifnet_open("lo0", 0, IFNR_INFO | IFNR_DRIVER, 0);
	ATF_REQUIRE_MSG(drv >= 0, "ifnet_open IFNR_DRIVER: %s", strerror(errno));
	ns1_descmint(drv, 0, 0, "ifnet_open IFNR_DRIVER");
	ATF_REQUIRE_EQ(0, close(drv));
	plain = socket(AF_INET, SOCK_DGRAM, 0);
	ATF_REQUIRE(plain >= 0);
	ns1_descmint(plain, 0, 0, "socket");
	ATF_REQUIRE_EQ(0, close(plain));
	ATF_REQUIRE_EQ(0, close(ifderived));
	ATF_REQUIRE_EQ(0, close(ifd));
	ATF_REQUIRE_EQ(0, close(sockfd));
	ATF_REQUIRE_EQ(0, close(derived));
	ATF_REQUIRE_EQ(0, close(vfd));
}

/* Create a persistent vnet jail; returns its jid. */
static int
ns1_vnet_jail(const char *tag)
{
	struct iovec iov[6];
	char name[64];
	int jid, vnet;

	(void)snprintf(name, sizeof(name), "ns1_%s_%d", tag, getpid());
	vnet = JAIL_SYS_NEW;
	iov[0] = (struct iovec){ __DECONST(char *, "name"), sizeof("name") };
	iov[1] = (struct iovec){ name, strlen(name) + 1 };
	iov[2] = (struct iovec){ __DECONST(char *, "vnet"), sizeof("vnet") };
	iov[3] = (struct iovec){ &vnet, sizeof(vnet) };
	iov[4] = (struct iovec){ __DECONST(char *, "persist"),
	    sizeof("persist") };
	iov[5] = (struct iovec){ NULL, 0 };
	ns1_record(NS1_JAILS, name);
	jid = jail_set(iov, nitems(iov), JAIL_CREATE);
	ATF_REQUIRE_MSG(jid > 0, "jail_set %s: %s", name, strerror(errno));
	return (jid);
}

ATF_TC_WITH_CLEANUP(vnet_open_outside_subtree);
ATF_TC_HEAD(vnet_open_outside_subtree, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "vnet_open refuses a stack outside the caller's jail subtree, by either descriptor type");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(vnet_open_outside_subtree, tc)
{
	struct iovec iov[4];
	pid_t pid;
	int caller, hostfd, other, otherfd, stack, status;

	stack = (int)vnet_create(-1, VNR_INFO | VNR_DERIVE, 0);
	ATF_REQUIRE_MSG(stack >= 0, "vnet_create: %s", strerror(errno));
	caller = ns1_vnet_jail("caller");
	other = ns1_vnet_jail("other");
	otherfd = -1;
	iov[0] = (struct iovec){ __DECONST(char *, "jid"), sizeof("jid") };
	iov[1] = (struct iovec){ &other, sizeof(other) };
	iov[2] = (struct iovec){ __DECONST(char *, "desc"), sizeof("desc") };
	iov[3] = (struct iovec){ &otherfd, sizeof(otherfd) };
	ATF_REQUIRE_MSG(jail_get(iov, nitems(iov), JAIL_GET_DESC) == other &&
	    otherfd >= 0, "jail_get: %s", strerror(errno));

	/* The same two opens succeed from the parent of both. */
	hostfd = (int)vnet_open(stack, VNR_INFO, 0);
	ATF_REQUIRE_MSG(hostfd >= 0, "open the stack: %s", strerror(errno));
	ATF_REQUIRE_EQ(0, close(hostfd));
	hostfd = (int)vnet_open(otherfd, VNR_INFO, 0);
	ATF_REQUIRE_MSG(hostfd >= 0, "open the jail: %s", strerror(errno));
	ATF_REQUIRE_EQ(0, close(hostfd));

	(void)fflush(NULL);
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		if (jail_attach(caller) != 0)
			_exit(2);
		if (vnet_open(stack, VNR_INFO, 0) != -1 || errno != EPERM)
			_exit(3);
		if (vnet_open(otherfd, VNR_INFO, 0) != -1 || errno != EPERM)
			_exit(4);
		_exit(0);
	}
	ATF_REQUIRE_EQ(pid, waitpid(pid, &status, 0));
	ATF_CHECK_EQ(0, jail_remove(caller));
	ATF_CHECK_EQ(0, jail_remove(other));
	ATF_REQUIRE_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "jailed caller: status %#x (exit 2 attach, 3 sibling stack not EPERM, 4 sibling jail not EPERM)",
	    status);
	ATF_REQUIRE_EQ(0, close(otherfd));
	ATF_REQUIRE_EQ(0, close(stack));
}
NS1_TC_CLEANUP(vnet_open_outside_subtree)

/* A descriptor of jail jid. */
static int
ns1_jail_desc(int jid)
{
	struct iovec iov[4];
	int fd;

	fd = -1;
	iov[0] = (struct iovec){ __DECONST(char *, "jid"), sizeof("jid") };
	iov[1] = (struct iovec){ &jid, sizeof(jid) };
	iov[2] = (struct iovec){ __DECONST(char *, "desc"), sizeof("desc") };
	iov[3] = (struct iovec){ &fd, sizeof(fd) };
	ATF_REQUIRE_MSG(jail_get(iov, nitems(iov), JAIL_GET_DESC) == jid &&
	    fd >= 0, "jail_get %d: %s", jid, strerror(errno));
	return (fd);
}

ATF_TC(vnet_open_right_of_the_type);
ATF_TC_HEAD(vnet_open_right_of_the_type, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "vnet_open requires CAP_IOCTL of a VNET descriptor and never judges it as a jail descriptor");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(vnet_open_right_of_the_type, tc)
{
	cap_rights_t rights;
	int derived, fd, limited;

	fd = (int)vnet_create(-1, VNR_INFO | VNR_DERIVE, 0);
	ATF_REQUIRE_MSG(fd >= 0, "vnet_create: %s", strerror(errno));
	/* The jail descriptor's right does not stand in for CAP_IOCTL. */
	limited = dup(fd);
	ATF_REQUIRE(limited >= 0);
	cap_rights_init(&rights, CAP_JAIL_VNET);
	ATF_REQUIRE_EQ(0, cap_rights_limit(limited, &rights));
	ATF_REQUIRE_EQ(-1, vnet_open(limited, VNR_INFO, 0));
	ATF_CHECK_EQ_MSG(ENOTCAPABLE, errno, "without CAP_IOCTL: %s",
	    strerror(errno));
	ATF_REQUIRE_EQ(0, close(limited));
	/* CAP_IOCTL alone is enough. */
	limited = dup(fd);
	ATF_REQUIRE(limited >= 0);
	cap_rights_init(&rights, CAP_IOCTL);
	ATF_REQUIRE_EQ(0, cap_rights_limit(limited, &rights));
	derived = (int)vnet_open(limited, VNR_INFO, 0);
	ATF_REQUIRE_MSG(derived >= 0, "with CAP_IOCTL: %s", strerror(errno));
	ATF_REQUIRE_EQ(0, close(derived));
	ATF_REQUIRE_EQ(0, close(limited));
	ATF_REQUIRE_EQ(0, close(fd));
}

/*
 * A jail descriptor that carries only the right vnet_open(2) needs of it
 * must open without a capability-failure record.  The same process first
 * opens one that lacks the right, so the trace has exactly one record: none
 * would mean the trace did not work.
 */
ATF_TC_WITH_CLEANUP(vnet_open_no_false_capfail);
ATF_TC_HEAD(vnet_open_no_false_capfail, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "vnet_open of a jail descriptor with only CAP_JAIL_VNET leaves no capability-failure trace record");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(vnet_open_no_false_capfail, tc)
{
	struct ktr_header h;
	struct ktr_cap_fail cf;
	cap_rights_t rights;
	char b, buf[8192], path[MAXPATHLEN];
	ssize_t n;
	pid_t pid;
	int fd, go[2], good, jid, nfail, none, ready[2], status;

	ATF_REQUIRE(getcwd(path, sizeof(path)) != NULL);
	ATF_REQUIRE(strlcat(path, "/ktrace.out", sizeof(path)) < sizeof(path));
	fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0600);
	ATF_REQUIRE(fd >= 0);
	jid = ns1_vnet_jail("capfail");
	good = ns1_jail_desc(jid);
	none = dup(good);
	ATF_REQUIRE(none >= 0);
	cap_rights_init(&rights, CAP_JAIL_VNET);
	ATF_REQUIRE_EQ(0, cap_rights_limit(good, &rights));
	cap_rights_init(&rights);
	ATF_REQUIRE_EQ(0, cap_rights_limit(none, &rights));
	ATF_REQUIRE_EQ(0, pipe(ready));
	ATF_REQUIRE_EQ(0, pipe(go));
	(void)fflush(NULL);
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		close(ready[0]);
		close(go[1]);
		if (write(ready[1], "r", 1) != 1 || read(go[0], &b, 1) != 1)
			_exit(2);
		if (vnet_open(none, VNR_INFO, 0) != -1 ||
		    errno != ENOTCAPABLE)
			_exit(3);
		if (vnet_open(good, VNR_INFO, 0) == -1)
			_exit(4);
		_exit(0);
	}
	close(ready[1]);
	close(go[0]);
	ATF_REQUIRE_EQ_MSG(1, read(ready[0], &b, 1), "the child is not ready");
	ATF_REQUIRE_MSG(ktrace(path, KTROP_SET, KTRFAC_CAPFAIL, pid) == 0,
	    "ktrace: %s", strerror(errno));
	ATF_REQUIRE_EQ(1, write(go[1], "g", 1));
	/* The child's records are written by the time it has exited. */
	ATF_REQUIRE_EQ(pid, waitpid(pid, &status, 0));
	ATF_REQUIRE_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "child: status %#x (exit 3 refusal, 4 open)", status);

	nfail = 0;
	while ((n = read(fd, &h, sizeof(h))) != 0) {
		ATF_REQUIRE_EQ_MSG((ssize_t)sizeof(h), n, "header: %zd", n);
		ATF_REQUIRE(h.ktr_len >= 0 && h.ktr_len <= (int)sizeof(buf));
		ATF_REQUIRE_EQ(h.ktr_len, read(fd, buf, h.ktr_len));
		if ((h.ktr_type & ~KTR_TYPE) != KTR_CAPFAIL ||
		    h.ktr_pid != pid)
			continue;
		ATF_REQUIRE((size_t)h.ktr_len >= sizeof(cf));
		memcpy(&cf, buf, sizeof(cf));
		if (cf.cap_type == CAPFAIL_NOTCAPABLE)
			nfail++;
	}
	ATF_CHECK_EQ_MSG(1, nfail, "%d records; the refused open leaves one, "
	    "the good open none", nfail);
	ATF_REQUIRE_EQ(0, close(fd));
	ATF_REQUIRE_EQ(0, close(good));
	ATF_REQUIRE_EQ(0, close(none));
	ATF_REQUIRE_EQ(0, jail_remove(jid));
}
NS1_TC_CLEANUP(vnet_open_no_false_capfail)

ATF_TC(sysctl_size_probe);
ATF_TC_HEAD(sysctl_size_probe, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "VNIOC_SYSCTL: asking for a size needs VNR_INFO and returns it; a short buffer returns nothing");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(sysctl_size_probe, tc)
{
	struct vnet_sysctl probe, req;
	size_t miblen;
	int fd, mib[VNET_SYSCTL_NAME_MAX], value, wfd;
	char small;

	fd = (int)vnet_create(-1, VNR_INFO | VNR_SYSCTL | VNR_DERIVE, 0);
	ATF_REQUIRE_MSG(fd >= 0, "vnet_create: %s", strerror(errno));
	wfd = (int)vnet_open(fd, VNR_SYSCTL, 0);
	ATF_REQUIRE_MSG(wfd >= 0, "write-only descriptor: %s",
	    strerror(errno));
	miblen = nitems(mib);
	ATF_REQUIRE_EQ(0, sysctlnametomib("net.link.bridge.pfil_member", mib,
	    &miblen));
	memset(&probe, 0, sizeof(probe));
	memcpy(probe.vs_name, mib, miblen * sizeof(mib[0]));
	probe.vs_namelen = (uint32_t)miblen;

	/* Neither buffer: a size request, refused without VNR_INFO. */
	req = probe;
	ATF_REQUIRE_EQ_MSG(-1, ioctl(wfd, VNIOC_SYSCTL, &req),
	    "a size read without VNR_INFO");
	ATF_REQUIRE_EQ_MSG(ENOTCAPABLE, errno, "without VNR_INFO: %s",
	    strerror(errno));
	req = probe;
	ATF_REQUIRE_MSG(ioctl(fd, VNIOC_SYSCTL, &req) == 0,
	    "size request: %s", strerror(errno));
	ATF_REQUIRE_EQ(sizeof(value), req.vs_oldlen);

	/* The write-only descriptor can still write. */
	req = probe;
	value = 0;
	req.vs_new = &value;
	req.vs_newlen = sizeof(value);
	ATF_REQUIRE_MSG(ioctl(wfd, VNIOC_SYSCTL, &req) == 0,
	    "write without VNR_INFO: %s", strerror(errno));

	/* A failed request returns nothing, the size included. */
	req = probe;
	req.vs_old = &small;
	req.vs_oldlen = sizeof(small);
	ATF_REQUIRE_EQ(-1, ioctl(fd, VNIOC_SYSCTL, &req));
	ATF_REQUIRE_EQ_MSG(ENOMEM, errno, "short buffer: %s",
	    strerror(errno));
	ATF_REQUIRE_EQ(sizeof(small), req.vs_oldlen);
	ATF_REQUIRE_EQ(0, close(wfd));
	ATF_REQUIRE_EQ(0, close(fd));
}

ATF_TC(sysctl_refuses_global_oids);
ATF_TC_HEAD(sysctl_refuses_global_oids, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "NS1-7: a VNR_SYSCTL holder cannot read or write an OID that is not per-stack");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(sysctl_refuses_global_oids, tc)
{
	/*
	 * A writable OID outside every stack whose handler is a standard
	 * value handler.  The handler allowlist admits it, so CTLFLAG_VNET is
	 * the only rule that refuses it (kern.hostname has its own handler and
	 * is refused by the allowlist as well).
	 */
	static const char oid[] = "kern.sugid_coredump";
	struct vnet_sysctl req;
	size_t len, miblen;
	int after, before, fd, mib[VNET_SYSCTL_NAME_MAX], readerr, value;
	int writeerr;

	len = sizeof(before);
	ATF_REQUIRE_EQ(0, sysctlbyname(oid, &before, &len, NULL, 0));
	miblen = nitems(mib);
	ATF_REQUIRE_EQ(0, sysctlnametomib(oid, mib, &miblen));
	fd = (int)vnet_create(-1, VNR_INFO | VNR_SYSCTL, 0);
	ATF_REQUIRE_MSG(fd >= 0, "vnet_create: %s", strerror(errno));

	memset(&req, 0, sizeof(req));
	memcpy(req.vs_name, mib, miblen * sizeof(mib[0]));
	req.vs_namelen = (uint32_t)miblen;
	req.vs_old = &value;
	req.vs_oldlen = sizeof(value);
	readerr = ioctl(fd, VNIOC_SYSCTL, &req) == 0 ? 0 : errno;

	value = before == 0 ? 1 : 0;
	req.vs_old = NULL;
	req.vs_oldlen = 0;
	req.vs_new = &value;
	req.vs_newlen = sizeof(value);
	writeerr = ioctl(fd, VNIOC_SYSCTL, &req) == 0 ? 0 : errno;

	/* Read, and put back, the global value before any check can fail. */
	len = sizeof(after);
	ATF_REQUIRE_EQ(0, sysctlbyname(oid, &after, &len, NULL, 0));
	if (after != before)
		(void)sysctlbyname(oid, NULL, NULL, &before, sizeof(before));
	ATF_CHECK_EQ(EPERM, readerr);
	ATF_CHECK_EQ(EPERM, writeerr);
	ATF_CHECK_EQ_MSG(before, after, "the refused write reached %s", oid);
	ATF_REQUIRE_EQ(0, close(fd));
}

ATF_TC(sysctl_from_capmode_nobody);
ATF_TC_HEAD(sysctl_from_capmode_nobody, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "NS1-7: a capability-mode nobody holder of VNR_SYSCTL writes a VNET OID of the stack only");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(sysctl_from_capmode_nobody, tc)
{
	struct vnet_sysctl req;
	size_t len, miblen;
	pid_t pid;
	int fd, host, host_after, mib[VNET_SYSCTL_NAME_MAX], stack, status;
	int value;

	len = sizeof(host);
	ATF_REQUIRE_EQ(0, sysctlbyname("net.link.bridge.pfil_member", &host,
	    &len, NULL, 0));
	miblen = nitems(mib);
	ATF_REQUIRE_EQ(0, sysctlnametomib("net.link.bridge.pfil_member", mib,
	    &miblen));
	fd = (int)vnet_create(-1, VNR_INFO | VNR_SYSCTL, 0);
	ATF_REQUIRE_MSG(fd >= 0, "vnet_create: %s", strerror(errno));
	value = host == 0 ? 1 : 0;
	(void)fflush(NULL);
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		if (setgroups(0, NULL) != 0 || setgid(65534) != 0 ||
		    setuid(65534) != 0 || cap_enter() != 0)
			_exit(2);
		memset(&req, 0, sizeof(req));
		memcpy(req.vs_name, mib, miblen * sizeof(mib[0]));
		req.vs_namelen = (uint32_t)miblen;
		req.vs_new = &value;
		req.vs_newlen = sizeof(value);
		if (ioctl(fd, VNIOC_SYSCTL, &req) != 0)
			_exit(3);
		req.vs_new = NULL;
		req.vs_newlen = 0;
		req.vs_old = &stack;
		req.vs_oldlen = sizeof(stack);
		if (ioctl(fd, VNIOC_SYSCTL, &req) != 0 || stack != value)
			_exit(4);
		_exit(0);
	}
	ATF_REQUIRE_EQ(pid, waitpid(pid, &status, 0));
	ATF_REQUIRE_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "capability-mode nobody child: status %#x", status);
	len = sizeof(host_after);
	ATF_REQUIRE_EQ(0, sysctlbyname("net.link.bridge.pfil_member",
	    &host_after, &len, NULL, 0));
	ATF_REQUIRE_EQ(host, host_after);
	ATF_REQUIRE_EQ(0, close(fd));
}

/* Write v to net.link.bridge.pfil_member through fd; returns an errno. */
static int
ns1_write_pfil_member(int fd, int v)
{
	struct vnet_sysctl req;
	size_t miblen;
	int mib[VNET_SYSCTL_NAME_MAX];

	miblen = nitems(mib);
	if (sysctlnametomib("net.link.bridge.pfil_member", mib, &miblen) != 0)
		return (errno);
	memset(&req, 0, sizeof(req));
	memcpy(req.vs_name, mib, miblen * sizeof(mib[0]));
	req.vs_namelen = (uint32_t)miblen;
	req.vs_new = &v;
	req.vs_newlen = sizeof(v);
	return (ioctl(fd, VNIOC_SYSCTL, &req) == 0 ? 0 : errno);
}

ATF_TC(sysctl_from_capmode_minter);
ATF_TC_HEAD(sysctl_from_capmode_minter, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "NS1-7b: a VNR_SYSCTL descriptor minted in capability mode writes a VNET OID of its stack");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(sysctl_from_capmode_minter, tc)
{
	pid_t pid;
	int fd, status;

	(void)fflush(NULL);
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		/* The minter, like the fabric worker, is in capability mode. */
		if (cap_enter() != 0)
			_exit(2);
		fd = (int)vnet_create(-1, VNR_INFO | VNR_SYSCTL, 0);
		if (fd < 0)
			_exit(3);
		_exit(ns1_write_pfil_member(fd, 1) == 0 ? 0 : 4);
	}
	ATF_REQUIRE_EQ(pid, waitpid(pid, &status, 0));
	ATF_REQUIRE_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "capability-mode minter: exit %d (2 cap_enter, 3 vnet_create, 4 write)",
	    WIFEXITED(status) ? WEXITSTATUS(status) : -1);
}

ATF_TC_WITH_CLEANUP(bpf_stats_refused);
ATF_TC_HEAD(bpf_stats_refused, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "NS1-7c: net.bpf.stats (a custom handler) is refused through a vnet descriptor, read and write");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(bpf_stats_refused, tc)
{
	struct vnet_sysctl req;
	char buf[4096];
	size_t miblen;
	pid_t pid;
	int fd, jid, mib[VNET_SYSCTL_NAME_MAX], status, zero;

	miblen = nitems(mib);
	if (sysctlnametomib("net.bpf.stats", mib, &miblen) != 0)
		atf_tc_skip("no net.bpf.stats in this kernel");
	fd = (int)vnet_create(-1, VNR_INFO | VNR_SYSCTL, 0);
	ATF_REQUIRE_MSG(fd >= 0, "vnet_create: %s", strerror(errno));
	/*
	 * The holder is the root of another vnet jail J, which would pass
	 * the handler's own PRIV_NET_BPF check.  No process can run in a
	 * network-only stack before NS6, so the stack has no bpf reader; the
	 * refusal is decided before the handler either way.
	 */
	jid = ns1_vnet_jail("bpf");
	(void)fflush(NULL);
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		if (jail_attach(jid) != 0)
			_exit(2);
		memset(&req, 0, sizeof(req));
		memcpy(req.vs_name, mib, miblen * sizeof(mib[0]));
		req.vs_namelen = (uint32_t)miblen;
		req.vs_old = buf;
		req.vs_oldlen = sizeof(buf);
		if (ioctl(fd, VNIOC_SYSCTL, &req) == 0 || errno != EPERM)
			_exit(3);
		zero = 0;
		req.vs_old = NULL;
		req.vs_oldlen = 0;
		req.vs_new = &zero;
		req.vs_newlen = sizeof(zero);
		if (ioctl(fd, VNIOC_SYSCTL, &req) == 0 || errno != EPERM)
			_exit(4);
		_exit(0);
	}
	ATF_REQUIRE_EQ(pid, waitpid(pid, &status, 0));
	ATF_REQUIRE_EQ(0, jail_remove(jid));
	ATF_REQUIRE_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "jailed holder: exit %d (2 attach, 3 read not EPERM, 4 write not EPERM)",
	    WIFEXITED(status) ? WEXITSTATUS(status) : -1);
	ATF_REQUIRE_EQ(0, close(fd));
}
NS1_TC_CLEANUP(bpf_stats_refused)

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, create_info_and_narrow_rights);
	ATF_TP_ADD_TC(tp, vnet_open_jail_capsicum_right);
	ATF_TP_ADD_TC(tp, create_under_descendant_jaildesc);
	ATF_TP_ADD_TC(tp, parent_removal_hangs_up_descriptors);
	ATF_TP_ADD_TC(tp, derived_descriptor_properties);
	ATF_TP_ADD_TC(tp, descmint_marks);
	ATF_TP_ADD_TC(tp, vnet_open_outside_subtree);
	ATF_TP_ADD_TC(tp, vnet_open_right_of_the_type);
	ATF_TP_ADD_TC(tp, vnet_open_no_false_capfail);
	ATF_TP_ADD_TC(tp, sysctl_size_probe);
	ATF_TP_ADD_TC(tp, sysctl_refuses_global_oids);
	ATF_TP_ADD_TC(tp, sysctl_from_capmode_nobody);
	ATF_TP_ADD_TC(tp, sysctl_from_capmode_minter);
	ATF_TP_ADD_TC(tp, bpf_stats_refused);
	return (atf_no_error());
}
