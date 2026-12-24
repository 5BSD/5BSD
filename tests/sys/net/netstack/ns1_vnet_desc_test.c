/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * NS1 public VNET descriptor ABI pins.
 */

#include <sys/param.h>
#include <sys/capsicum.h>
#include <sys/event.h>
#include <sys/ioctl.h>
#include <sys/jail.h>
#include <sys/poll.h>
#include <sys/socket.h>
#include <sys/sockio.h>
#include <sys/syscall.h>
#include <sys/sysctl.h>
#include <sys/types.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <sys/user.h>
#include <sys/wait.h>

#include <net/if.h>
#include <net/if_tap.h>
#include <net/vnet_desc.h>
#include <net/if_desc.h>

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <atf-c.h>

/* The host SDK may predate the source tree's syscall table. */
#ifndef SYS_vnet_create
#define SYS_vnet_create 1041
#endif
#ifndef SYS_vnet_open
#define SYS_vnet_open 1042
#endif
#ifndef SYS_ifnet_create_at
#define SYS_ifnet_create_at 1043
#endif
#ifndef SYS_ifnet_open_at
#define SYS_ifnet_open_at 1044
#endif
#ifndef SYS_ifnet_derive_at
#define SYS_ifnet_derive_at 1045
#endif
#ifndef SYS_ifnet_create_child
#define SYS_ifnet_create_child 1046
#endif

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

ATF_TC(create_info_and_narrow_rights);
ATF_TC_HEAD(create_info_and_narrow_rights, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "create an owning VNET descriptor and narrow its rights");
	atf_tc_set_md_var(tc, "require.user", "root");
}

ATF_TC(create_interface_in_target_stack);
ATF_TC_HEAD(create_interface_in_target_stack, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "create an interface using authority and credentials from a VNET descriptor");
	atf_tc_set_md_var(tc, "require.user", "root");
}

ATF_TC(vlan_membership_by_descriptor);
ATF_TC_HEAD(vlan_membership_by_descriptor, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "set and clear a VLAN parent using interface descriptors");
	atf_tc_set_md_var(tc, "require.user", "root");
}

ATF_TC(vnet_open_jail_capsicum_right);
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

ATF_TC(vnet_descriptor_move_and_reclaim);
ATF_TC_HEAD(vnet_descriptor_move_and_reclaim, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "move an owned interface between sibling network-only stacks and reclaim it");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(vnet_descriptor_move_and_reclaim, tc)
{
	struct ifnet_info ii;
	struct vnet_info qi, si;
	cap_rights_t ceiling;
	uint64_t qrights, srights;
	int derived, limited, moving, qfd, sfd, state;

	qrights = VNR_INFO | VNR_IFCREATE | VNR_IFMINT | VNR_DERIVE;
	qfd = (int)vnet_create(-1, qrights, 0);
	ATF_REQUIRE_MSG(qfd >= 0, "quarantine vnet_create: %s",
	    strerror(errno));
	moving = (int)ifnet_create_at(qfd, "tap", NULL, 0,
	    IFNR_INFO | IFNR_VMOVE | IFNR_DERIVE | IFNR_DESTROY,
	    IFNET_F_OWNING);
	ATF_REQUIRE_MSG(moving >= 0, "ifnet_create_at tap: %s",
	    strerror(errno));
	srights = VNR_INFO | VNR_IFMOVE | VNR_IFMINT | VNR_DERIVE;
	sfd = (int)vnet_create(-1, srights, 0);
	ATF_REQUIRE_MSG(sfd >= 0, "service vnet_create: %s", strerror(errno));
	ATF_REQUIRE_EQ(0, ioctl(qfd, VNIOC_INFO, &qi));
	ATF_REQUIRE_EQ(0, ioctl(sfd, VNIOC_INFO, &si));
	ATF_REQUIRE((qi.vni_flags & VNI_F_NETONLY) != 0);
	ATF_REQUIRE((si.vni_flags & VNI_F_NETONLY) != 0);
	ATF_REQUIRE(qi.vni_jid != si.vni_jid);
	limited = (int)vnet_open(sfd, VNR_INFO, 0);
	ATF_REQUIRE_MSG(limited >= 0, "vnet_open without IFMOVE: %s",
	    strerror(errno));
	ATF_REQUIRE_EQ(-1, ioctl(moving, IFNIOC_VMOVE, &limited));
	ATF_REQUIRE_EQ(ENOTCAPABLE, errno);
	ATF_REQUIRE_EQ(0, close(limited));
	ATF_REQUIRE_EQ(0, ioctl(moving, IFNIOC_VMOVE, &sfd));
	ATF_REQUIRE_EQ(-1, ioctl(moving, IFNIOC_INFO, &ii));
	ATF_REQUIRE_EQ(ENXIO, errno);
	derived = (int)ifnet_derive_at(moving, sfd, IFNR_INFO, 0);
	ATF_REQUIRE_MSG(derived >= 0, "ifnet_derive_at after move: %s",
	    strerror(errno));
	ATF_REQUIRE_EQ(0, ioctl(derived, IFNIOC_INFO, &ii));
	ATF_REQUIRE_EQ(0, cap_xfer_get(derived, &state));
	ATF_REQUIRE_EQ(CAP_XFER_UNLIMITED, state);
	ATF_REQUIRE_EQ(0, close(derived));
	cap_rights_init(&ceiling, CAP_IOCTL);
	ATF_REQUIRE_EQ(0, cap_xfer_rights_limit(sfd, &ceiling));
	derived = (int)ifnet_derive_at(moving, sfd, IFNR_INFO, 0);
	ATF_REQUIRE_MSG(derived >= 0, "derive with VNET ceiling: %s",
	    strerror(errno));
	ATF_REQUIRE_EQ(0, cap_xfer_get(derived, &state));
	ATF_REQUIRE_EQ(CAP_XFER_NONE, state);
	ATF_REQUIRE_EQ(0, ioctl(derived, IFNIOC_INFO, &ii));
	ATF_REQUIRE_EQ(0, ioctl(moving, IFNIOC_VRECLAIM, &sfd));
	ATF_REQUIRE_EQ(0, ioctl(moving, IFNIOC_INFO, &ii));
	ATF_REQUIRE_EQ(-1, ioctl(derived, IFNIOC_INFO, &ii));
	ATF_REQUIRE_EQ(ENXIO, errno);
	ATF_REQUIRE_EQ(0, close(derived));
	ATF_REQUIRE_EQ(0, close(moving));
	ATF_REQUIRE_EQ(0, close(sfd));
	ATF_REQUIRE_EQ(0, close(qfd));
}
ATF_TC_BODY(create_interface_in_target_stack, tc)
{
	struct ifnet_info ii;
	struct ifnet_vlan_child vlan;
	struct ifnet_vlan_range range;
	cap_rights_t ceiling;
	uint64_t vrights;
	int child, fd, ifd, opened, parentfd, restricted, state;

	ATF_REQUIRE_EQ(0, geteuid());
	vrights = VNR_INFO | VNR_IFCREATE_BASIC | VNR_IFOPEN | VNR_IFMINT |
	    VNR_DERIVE;
	fd = (int)vnet_create(-1, vrights, VNET_F_CLOEXEC);
	ATF_REQUIRE_MSG(fd >= 0, "vnet_create: %s", strerror(errno));
	ATF_REQUIRE_EQ(-1, ifnet_create_at(fd, "tap", NULL, 0,
	    IFNR_INFO, 0));
	ATF_REQUIRE_EQ(ENOTCAPABLE, errno);
	cap_rights_init(&ceiling, CAP_IOCTL);
	ATF_REQUIRE_EQ(0, cap_xfer_rights_limit(fd, &ceiling));
	ifd = (int)ifnet_create_at(fd, "lo", NULL, 0,
	    IFNR_INFO | IFNR_DESTROY | IFNR_DERIVE,
	    IFNET_F_OWNING | IFNET_F_CLOEXEC);
	ATF_REQUIRE_MSG(ifd >= 0, "ifnet_create_at: %s", strerror(errno));
	ATF_REQUIRE((fcntl(ifd, F_GETFD) & FD_CLOEXEC) != 0);
	ATF_REQUIRE_EQ(0, cap_xfer_get(ifd, &state));
	ATF_REQUIRE_EQ(CAP_XFER_NONE, state);
	ATF_REQUIRE_MSG(ioctl(ifd, IFNIOC_INFO, &ii) == 0,
	    "IFNIOC_INFO: %s", strerror(errno));
	ATF_REQUIRE(strncmp(ii.ifni_name, "lo", 2) == 0);
	ATF_REQUIRE((ii.ifni_flags & IFNI_F_OWNING) != 0);
	opened = (int)ifnet_open_at(fd, NULL, ii.ifni_index,
	    IFNR_INFO, IFNET_F_CLOEXEC);
	ATF_REQUIRE_MSG(opened >= 0, "ifnet_open_at: %s", strerror(errno));
	ATF_REQUIRE((fcntl(opened, F_GETFD) & FD_CLOEXEC) != 0);
	ATF_REQUIRE_EQ(0, cap_xfer_get(opened, &state));
	ATF_REQUIRE_EQ(CAP_XFER_NONE, state);
	ATF_REQUIRE_MSG(ioctl(opened, IFNIOC_INFO, &ii) == 0,
	    "opened IFNIOC_INFO: %s", strerror(errno));
	ATF_REQUIRE(strncmp(ii.ifni_name, "lo", 2) == 0);
	restricted = (int)vnet_open(fd, VNR_INFO, 0);
	ATF_REQUIRE_MSG(restricted >= 0, "vnet_open restricted: %s",
	    strerror(errno));
	ATF_REQUIRE_EQ(-1, ifnet_open_at(restricted, NULL,
	    ii.ifni_index, IFNR_INFO, 0));
	ATF_REQUIRE_EQ(ENOTCAPABLE, errno);
	ATF_REQUIRE_EQ(0, close(restricted));
	ATF_REQUIRE_EQ(0, close(opened));
	parentfd = (int)ifnet_create_at(fd, "epair", NULL, 0,
	    IFNR_INFO | IFNR_SPAWN | IFNR_DERIVE | IFNR_DESTROY,
	    IFNET_F_OWNING);
	ATF_REQUIRE_MSG(parentfd >= 0, "ifnet_create_at epair parent: %s",
	    strerror(errno));
	ATF_REQUIRE_EQ(0, cap_cloexec_limit(parentfd, CAP_CLOEXEC_LOCKED));
	ATF_REQUIRE_EQ(0, cap_clofork_limit(parentfd, CAP_CLOFORK_LOCKED));
	vlan.ivc_tag = 37;
	vlan.ivc_proto = 0;
	child = (int)ifnet_create_child(parentfd, "vlan", &vlan,
	    sizeof(vlan), IFNR_INFO | IFNR_DERIVE | IFNR_DESTROY, 0);
	ATF_REQUIRE_MSG(child >= 0, "ifnet_create_child vlan: %s",
	    strerror(errno));
	ATF_REQUIRE_MSG(ioctl(child, IFNIOC_INFO, &ii) == 0,
	    "child IFNIOC_INFO: %s", strerror(errno));
	ATF_REQUIRE((ii.ifni_flags & IFNI_F_OWNING) != 0);
	ATF_REQUIRE_EQ(0, cap_xfer_get(child, &state));
	ATF_REQUIRE_EQ(CAP_XFER_NONE, state);
	ATF_REQUIRE_EQ(0, cap_cloexec_get(child, &state));
	ATF_REQUIRE_EQ(CAP_CLOEXEC_LOCKED, state);
	ATF_REQUIRE_EQ(0, cap_clofork_get(child, &state));
	ATF_REQUIRE_EQ(CAP_CLOFORK_LOCKED, state);
	ATF_REQUIRE_EQ(0, close(child));
	range = (struct ifnet_vlan_range){ .ivr_lo = 100, .ivr_hi = 200 };
	ATF_REQUIRE_EQ(0, ioctl(parentfd, IFNIOC_LIMIT_VLAN, &range));
	vlan.ivc_tag = 37;
	ATF_REQUIRE_EQ(-1, ifnet_create_child(parentfd, "vlan",
	    &vlan, sizeof(vlan), IFNR_INFO | IFNR_DERIVE, 0));
	ATF_REQUIRE_EQ(EPERM, errno);
	range = (struct ifnet_vlan_range){ .ivr_lo = 1, .ivr_hi = 4094 };
	ATF_REQUIRE_EQ(-1, ioctl(parentfd, IFNIOC_LIMIT_VLAN, &range));
	ATF_REQUIRE_EQ(EPERM, errno);
	vlan.ivc_tag = 100;
	child = (int)ifnet_create_child(parentfd, "vlan", &vlan,
	    sizeof(vlan), IFNR_INFO | IFNR_DERIVE | IFNR_DESTROY, 0);
	ATF_REQUIRE_MSG(child >= 0, "ifnet_create_child limited vlan: %s",
	    strerror(errno));
	ATF_REQUIRE_EQ(0, close(child));
	ATF_REQUIRE_EQ(0, close(parentfd));
	opened = (int)ifnet_derive_at(ifd, fd, IFNR_INFO,
	    IFNET_F_CLOEXEC);
	ATF_REQUIRE_MSG(opened >= 0, "ifnet_derive_at: %s", strerror(errno));
	ATF_REQUIRE((fcntl(opened, F_GETFD) & FD_CLOEXEC) != 0);
	ATF_REQUIRE_MSG(ioctl(opened, IFNIOC_INFO, &ii) == 0,
	    "derived IFNIOC_INFO: %s", strerror(errno));
	ATF_REQUIRE_EQ(0, ii.ifni_flags & IFNI_F_OWNING);
	ATF_REQUIRE_EQ(0, close(opened));
	ATF_REQUIRE_EQ(0, close(ifd));
	ATF_REQUIRE_EQ(0, close(fd));
}

ATF_TC_BODY(vlan_membership_by_descriptor, tc)
{
	struct ifnet_member_req req;
	struct ifnet_vlan_range range;
	uint64_t vrights;
	int limited, parent, vfd, vlan;

	ATF_REQUIRE_EQ(0, geteuid());
	vrights = VNR_INFO | VNR_IFCREATE | VNR_IFMINT | VNR_DERIVE;
	vfd = (int)vnet_create(-1, vrights, 0);
	ATF_REQUIRE_MSG(vfd >= 0, "vnet_create: %s", strerror(errno));
	parent = (int)ifnet_create_at(vfd, "tap", NULL, 0,
	    IFNR_INFO | IFNR_JOIN | IFNR_DERIVE | IFNR_DESTROY,
	    IFNET_F_OWNING);
	ATF_REQUIRE_MSG(parent >= 0, "ifnet_create_at tap: %s",
	    strerror(errno));
	vlan = (int)ifnet_create_at(vfd, "vlan", NULL, 0,
	    IFNR_INFO | IFNR_MEMBERS | IFNR_DESTROY, IFNET_F_OWNING);
	ATF_REQUIRE_MSG(vlan >= 0, "ifnet_create_at vlan: %s",
	    strerror(errno));
	limited = (int)ifnet_derive_at(parent, vfd, IFNR_INFO, 0);
	ATF_REQUIRE_MSG(limited >= 0, "ifnet_derive_at limited parent: %s",
	    strerror(errno));
	memset(&req, 0, sizeof(req));
	req.imr_fd = limited;
	req.imr_tag = 42;
	ATF_REQUIRE_EQ(-1, ioctl(vlan, IFNIOC_VLAN_SET, &req));
	ATF_REQUIRE_EQ(ENOTCAPABLE, errno);
	ATF_REQUIRE_EQ(0, ioctl(vlan, IFNIOC_VLAN_CLEAR));
	req.imr_fd = parent;
	range = (struct ifnet_vlan_range){ .ivr_lo = 100, .ivr_hi = 200 };
	ATF_REQUIRE_EQ(0, ioctl(parent, IFNIOC_LIMIT_VLAN, &range));
	ATF_REQUIRE_EQ(-1, ioctl(vlan, IFNIOC_VLAN_SET, &req));
	ATF_REQUIRE_EQ(EPERM, errno);
	req.imr_tag = 100;
	ATF_REQUIRE_MSG(ioctl(vlan, IFNIOC_VLAN_SET, &req) == 0,
	    "IFNIOC_VLAN_SET: %s", strerror(errno));
	ATF_REQUIRE_EQ(0, ioctl(vlan, IFNIOC_VLAN_CLEAR));
	ATF_REQUIRE_EQ(0, close(limited));
	ATF_REQUIRE_EQ(0, close(vlan));
	ATF_REQUIRE_EQ(0, close(parent));
	ATF_REQUIRE_EQ(0, close(vfd));
}

ATF_TC_WITHOUT_HEAD(lagg_membership_by_descriptor);
ATF_TC_BODY(lagg_membership_by_descriptor, tc)
{
	struct ifnet_member_req req;
	int denied, lagg, member, vfd;

	ATF_REQUIRE_EQ(0, geteuid());
	vfd = (int)vnet_create(-1,
	    VNR_INFO | VNR_IFCREATE | VNR_IFMINT, 0);
	ATF_REQUIRE_MSG(vfd >= 0, "vnet_create: %s", strerror(errno));
	lagg = (int)ifnet_create_at(vfd, "lagg", NULL, 0,
	    IFNR_INFO | IFNR_MEMBERS | IFNR_DESTROY, IFNET_F_OWNING);
	ATF_REQUIRE_MSG(lagg >= 0, "ifnet_create_at lagg: %s",
	    strerror(errno));
	member = (int)ifnet_create_at(vfd, "tap", NULL, 0,
	    IFNR_INFO | IFNR_JOIN | IFNR_DERIVE | IFNR_DESTROY,
	    IFNET_F_OWNING);
	ATF_REQUIRE_MSG(member >= 0, "ifnet_create_at tap: %s",
	    strerror(errno));
	denied = (int)ifnet_derive_at(member, vfd, IFNR_INFO, 0);
	ATF_REQUIRE_MSG(denied >= 0, "ifnet_derive_at: %s", strerror(errno));
	memset(&req, 0, sizeof(req));
	req.imr_fd = denied;
	ATF_REQUIRE_EQ(-1, ioctl(lagg, IFNIOC_LAGG_ADD, &req));
	ATF_REQUIRE_EQ(ENOTCAPABLE, errno);
	req.imr_fd = member;
	ATF_REQUIRE_MSG(ioctl(lagg, IFNIOC_LAGG_ADD, &req) == 0,
	    "IFNIOC_LAGG_ADD: %s", strerror(errno));
	ATF_REQUIRE_EQ(-1, ioctl(lagg, IFNIOC_LAGG_ADD, &req));
	ATF_REQUIRE_EQ(EBUSY, errno);
	ATF_REQUIRE_MSG(ioctl(lagg, IFNIOC_LAGG_DEL, &req) == 0,
	    "IFNIOC_LAGG_DEL: %s", strerror(errno));
	ATF_REQUIRE_EQ(-1, ioctl(lagg, IFNIOC_LAGG_DEL, &req));
	ATF_REQUIRE_EQ(ENOENT, errno);
	ATF_REQUIRE_EQ(0, close(denied));
	ATF_REQUIRE_EQ(0, close(member));
	ATF_REQUIRE_EQ(0, close(lagg));
	ATF_REQUIRE_EQ(0, close(vfd));
}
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
	int dfd, fd, jidfd, jid, kq, netonly, sockfd, update_jid, wfd;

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
	ATF_REQUIRE_EQ(-1, syscall(SYS_jail_socket, dfd, AF_INET,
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
	sockfd = syscall(SYS_jail_socket, fd, AF_INET, SOCK_DGRAM, 0);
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
	ATF_REQUIRE_EQ(0, close(sockfd));
	{
		struct timespec delay;
		int attempts;

		delay = (struct timespec){ .tv_sec = 0, .tv_nsec = 10000000 };
		for (attempts = 0; attempts < 500; attempts++) {
			if (jail_get(netonly_iov, nitems(netonly_iov),
			    JAIL_DYING) == -1 && errno == ENOENT)
				break;
			(void)nanosleep(&delay, NULL);
		}
		ATF_REQUIRE_MSG(attempts < 500,
		    "jail %d remained visible after its last VNET socket closed",
		    jid);
	}
}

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

ATF_TC(tap_nopathopen);
ATF_TC_HEAD(tap_nopathopen, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "descriptor-created tun/tap devices refuse root path opens from creation");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(tap_nopathopen, tc)
{
	static const char *const cloners[] = { "tun", "tap", "vmnet" };
	struct ifnet_info info;
	char path[128];
	int fd, data, flags;
	size_t i;

	for (i = 0; i < nitems(cloners); i++) {
		for (flags = 0; flags <= 1; flags++) {
			fd = ifnet_create(cloners[i], NULL, 0, IFNR_INFO,
			    IFNET_F_OWNING | (flags ? IFNET_F_NOPATHOPEN : 0));
			ATF_REQUIRE_MSG(fd >= 0, "%s create: %s",
			    cloners[i], strerror(errno));
			ATF_REQUIRE_EQ(0, ioctl(fd, IFNIOC_INFO, &info));
			ATF_REQUIRE(snprintf(path, sizeof(path), "/dev/%s",
			    info.ifni_name) < (int)sizeof(path));
			if (flags) {
				ATF_REQUIRE_ERRNO(EPERM, open(path, O_RDWR) == -1);
			} else {
				data = open(path, O_RDWR);
				ATF_REQUIRE_MSG(data >= 0, "%s open: %s",
				    path, strerror(errno));
				ATF_REQUIRE_EQ(0, close(data));
			}
			ATF_REQUIRE_EQ(0, close(fd));
		}
	}
	ATF_REQUIRE_ERRNO(EOPNOTSUPP, ifnet_create("bridge", NULL, 0,
	    IFNR_INFO, IFNET_F_OWNING | IFNET_F_NOPATHOPEN) == -1);
}

ATF_TC(data_derive_gates);
ATF_TC_HEAD(data_derive_gates, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "data derive requires its right, zero rights and a supported interface");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(data_derive_gates, tc)
{
	cap_rights_t caps;
	uint64_t rights;
	int fd, limited;

	ATF_REQUIRE((IFNR_ALL & IFNR_DATA) != 0);
	/* No IFNR_DERIVE: DATA alone authorizes this kind of derivation. */
	fd = ifnet_create("bridge", NULL, 0, IFNR_INFO | IFNR_DATA,
	    IFNET_F_OWNING);
	ATF_REQUIRE_MSG(fd >= 0, "create: %s", strerror(errno));
	ATF_REQUIRE_ERRNO(EINVAL,
	    ifnet_derive(fd, IFNR_INFO, IFNET_DERIVE_DATA) == -1);
	ATF_REQUIRE_ERRNO(EINVAL, ifnet_derive(fd, 0,
	    IFNET_DERIVE_DATA | IFNET_DERIVE_PEER) == -1);
	ATF_REQUIRE_ERRNO(EOPNOTSUPP,
	    ifnet_derive(fd, 0, IFNET_DERIVE_DATA) == -1);
	limited = dup(fd);
	ATF_REQUIRE(limited >= 0);
	cap_rights_init(&caps, CAP_FSTAT);
	ATF_REQUIRE_EQ(0, cap_rights_limit(limited, &caps));
	ATF_REQUIRE_ERRNO(ENOTCAPABLE,
	    ifnet_derive(limited, 0, IFNET_DERIVE_DATA) == -1);
	ATF_REQUIRE_EQ(0, close(limited));
	rights = IFNR_INFO;
	ATF_REQUIRE_EQ(0, ioctl(fd, IFNIOC_LIMIT, &rights));
	ATF_REQUIRE_ERRNO(ENOTCAPABLE,
	    ifnet_derive(fd, 0, IFNET_DERIVE_DATA) == -1);
	ATF_REQUIRE_EQ(0, close(fd));
}

ATF_TC(tap_data_idle_destroy);
ATF_TC_HEAD(tap_data_idle_destroy, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "owning close destroys a tap despite an idle data descriptor");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "30");
}
ATF_TC_BODY(tap_data_idle_destroy, tc)
{
	struct timespec zero = { 0, 0 };
	struct kevent change, event;
	struct pollfd pfd;
	struct ifreq ifr;
	int control, data, kq, nonblock;
	char byte;

	control = ifnet_create("tap", NULL, 0, IFNR_DATA,
	    IFNET_F_OWNING | IFNET_F_NOPATHOPEN);
	ATF_REQUIRE_MSG(control >= 0, "create: %s", strerror(errno));
	data = ifnet_derive(control, 0, IFNET_DERIVE_DATA);
	ATF_REQUIRE_MSG(data >= 0, "data derive: %s", strerror(errno));
	ATF_REQUIRE_ERRNO(EBUSY,
	    ifnet_derive(control, 0, IFNET_DERIVE_DATA) == -1);
	memset(&ifr, 0, sizeof(ifr));
	ATF_REQUIRE_EQ(0, ioctl(data, TAPGIFNAME, &ifr));
	ATF_REQUIRE(ifr.ifr_name[0] != '\0');
	ATF_REQUIRE_ERRNO(ENOTTY, ioctl(data, SIOCSIFFLAGS, &ifr) == -1);
	ATF_REQUIRE_EQ(0, ioctl(data, VMIO_SIOCSIFFLAGS, IFF_UP));
	nonblock = 1;
	ATF_REQUIRE_EQ(0, ioctl(data, FIONBIO, &nonblock));
	kq = kqueue();
	ATF_REQUIRE(kq >= 0);
	EV_SET(&change, data, EVFILT_READ, EV_ADD, 0, 0, NULL);
	ATF_REQUIRE_EQ(0, kevent(kq, &change, 1, NULL, 0, NULL));
	/* This must finish before data is closed. */
	ATF_REQUIRE_EQ(0, close(control));
	ATF_REQUIRE_EQ(0, read(data, &byte, 1));
	byte = 0;
	ATF_REQUIRE_ERRNO(ENXIO, write(data, &byte, 1) == -1);
	pfd.fd = data;
	pfd.events = POLLIN | POLLOUT;
	ATF_REQUIRE_EQ(1, poll(&pfd, 1, 0));
	ATF_REQUIRE((pfd.revents & POLLHUP) != 0);
	ATF_REQUIRE_EQ(1, kevent(kq, NULL, 0, &event, 1, &zero));
	ATF_REQUIRE_EQ(EVFILT_READ, event.filter);
	ATF_REQUIRE((event.flags & EV_EOF) != 0);
	/* A fresh registration after driver teardown also reports EOF. */
	EV_SET(&change, data, EVFILT_WRITE, EV_ADD, 0, 0, NULL);
	ATF_REQUIRE_EQ(1, kevent(kq, &change, 1, &event, 1, &zero));
	ATF_REQUIRE_EQ(EVFILT_WRITE, event.filter);
	ATF_REQUIRE((event.flags & EV_EOF) != 0);
	ATF_REQUIRE_EQ(0, close(kq));
	ATF_REQUIRE_EQ(0, close(data));
}

/* Observe the actual kernel sleep; an elapsed delay is not readiness. */
static int
ns1_wait_tun_reader(pid_t pid)
{
	struct kinfo_proc kp;
	struct timespec start, now, pause = { 0, 1000000 };
	int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_PID, pid };
	size_t len;

	if (clock_gettime(CLOCK_MONOTONIC, &start) != 0)
		return (0);
	for (;;) {
		memset(&kp, 0, sizeof(kp));
		len = sizeof(kp);
		if (sysctl(mib, nitems(mib), &kp, &len, NULL, 0) != 0 ||
		    len != sizeof(kp))
			return (0);
		if (strcmp(kp.ki_wmesg, "tunread") == 0)
			return (1);
		if (clock_gettime(CLOCK_MONOTONIC, &now) != 0 ||
		    now.tv_sec - start.tv_sec >= 5)
			return (0);
		(void)nanosleep(&pause, NULL);
	}
}

ATF_TC(tap_data_blocked_reader);
ATF_TC_HEAD(tap_data_blocked_reader, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "destroy wakes a confirmed blocking tap reader and drains its busy hold");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "30");
}
ATF_TC_BODY(tap_data_blocked_reader, tc)
{
	struct pollfd pfd;
	pid_t child;
	int control, data, status, nonblock;
	char byte;
	ssize_t n;

	control = ifnet_create("tap", NULL, 0, IFNR_DATA | IFNR_DESTROY,
	    IFNET_F_OWNING | IFNET_F_NOPATHOPEN);
	ATF_REQUIRE_MSG(control >= 0, "create: %s", strerror(errno));
	data = ifnet_derive(control, 0, IFNET_DERIVE_DATA);
	ATF_REQUIRE_MSG(data >= 0, "data derive: %s", strerror(errno));
	nonblock = 0;
	ATF_REQUIRE_EQ(0, ioctl(data, FIONBIO, &nonblock));
	child = fork();
	ATF_REQUIRE(child >= 0);
	if (child == 0) {
		/* Parent keeps ownership; the child holds data access only. */
		if (close(control) != 0)
			_exit(2);
		alarm(12);
		n = read(data, &byte, 1);
		_exit(n == 0 ? 0 : 3);
	}
	if (!ns1_wait_tun_reader(child)) {
		(void)kill(child, SIGKILL);
		(void)waitpid(child, &status, 0);
		(void)close(data);
		(void)close(control);
		atf_tc_fail("child never observed asleep in tunread");
	}
	/* No signal or packet releases the reader: destroy must do it. */
	ATF_REQUIRE_EQ(0, ioctl(control, IFNIOC_DESTROY));
	ATF_REQUIRE_EQ(child, waitpid(child, &status, 0));
	ATF_REQUIRE_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "reader did not return EOF on destroy: wait status %#x", status);
	ATF_REQUIRE_EQ(0, read(data, &byte, 1));
	byte = 0;
	ATF_REQUIRE_ERRNO(ENXIO, write(data, &byte, 1) == -1);
	pfd.fd = data;
	pfd.events = POLLIN;
	ATF_REQUIRE_EQ(1, poll(&pfd, 1, 0));
	ATF_REQUIRE((pfd.revents & POLLHUP) != 0);
	ATF_REQUIRE_EQ(0, close(data));
	ATF_REQUIRE_EQ(0, close(control));
}

ATF_TC(tap_data_move);
ATF_TC_HEAD(tap_data_move, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "an open tap data descriptor follows its interface across VNET moves");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "30");
}
ATF_TC_BODY(tap_data_move, tc)
{
	struct ifreq ifr;
	struct pollfd pfd;
	int home, target, control, rebound, data, nonblock;
	char byte;

	home = (int)vnet_create(-1, VNR_ALL, 0);
	ATF_REQUIRE_MSG(home >= 0, "home: %s", strerror(errno));
	target = (int)vnet_create(-1, VNR_ALL, 0);
	ATF_REQUIRE_MSG(target >= 0, "target: %s", strerror(errno));
	control = (int)ifnet_create_at(home, "tap", NULL, 0,
	    IFNR_DATA | IFNR_DERIVE | IFNR_VMOVE,
	    IFNET_F_OWNING | IFNET_F_NOPATHOPEN);
	ATF_REQUIRE_MSG(control >= 0, "create: %s", strerror(errno));
	data = ifnet_derive(control, 0, IFNET_DERIVE_DATA);
	ATF_REQUIRE_MSG(data >= 0, "derive in home: %s", strerror(errno));
	ATF_REQUIRE_EQ(0, ioctl(control, IFNIOC_VMOVE, &target));
	ATF_REQUIRE_ERRNO(ENXIO,
	    ifnet_derive(control, 0, IFNET_DERIVE_DATA) == -1);
	memset(&ifr, 0, sizeof(ifr));
	ATF_REQUIRE_EQ(0, ioctl(data, TAPGIFNAME, &ifr));
	ATF_REQUIRE(ifr.ifr_name[0] != '\0');
	nonblock = 1;
	ATF_REQUIRE_EQ(0, ioctl(data, FIONBIO, &nonblock));
	ATF_REQUIRE_ERRNO(EWOULDBLOCK, read(data, &byte, 1) == -1);
	pfd.fd = data;
	pfd.events = POLLOUT;
	ATF_REQUIRE_EQ(1, poll(&pfd, 1, 0));
	ATF_REQUIRE((pfd.revents & POLLOUT) != 0);
	ATF_REQUIRE_EQ(0, pfd.revents & (POLLHUP | POLLERR | POLLNVAL));
	rebound = (int)ifnet_derive_at(control, target,
	    IFNR_DATA, 0);
	ATF_REQUIRE_MSG(rebound >= 0, "rebind control: %s", strerror(errno));
	ATF_REQUIRE_ERRNO(EBUSY,
	    ifnet_derive(rebound, 0, IFNET_DERIVE_DATA) == -1);
	ATF_REQUIRE_EQ(0, close(data));
	data = ifnet_derive(rebound, 0, IFNET_DERIVE_DATA);
	ATF_REQUIRE_MSG(data >= 0, "derive in target: %s", strerror(errno));
	ATF_REQUIRE_EQ(0, ioctl(data, TAPGIFNAME, &ifr));
	ATF_REQUIRE_EQ(0, close(rebound));
	/* Owning close destroys it wherever it now resides. */
	ATF_REQUIRE_EQ(0, close(control));
	ATF_REQUIRE_EQ(0, read(data, &byte, 1));
	ATF_REQUIRE_EQ(0, close(data));
	ATF_REQUIRE_EQ(0, close(target));
	ATF_REQUIRE_EQ(0, close(home));
}

/* Exercise the transfer ceiling through a real, local SCM_RIGHTS transfer. */
static int
ns1_transfer_fd(int fd)
{
	union {
		struct cmsghdr align;
		char bytes[CMSG_SPACE(sizeof(int))];
	} control;
	struct msghdr msg;
	struct cmsghdr *cm;
	struct iovec iov;
	int sockets[2], received;
	char byte = 'x';

	ATF_REQUIRE_EQ(0, socketpair(AF_UNIX, SOCK_DGRAM, 0, sockets));
	memset(&msg, 0, sizeof(msg));
	memset(&control, 0, sizeof(control));
	iov.iov_base = &byte;
	iov.iov_len = 1;
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	msg.msg_control = control.bytes;
	msg.msg_controllen = sizeof(control.bytes);
	cm = CMSG_FIRSTHDR(&msg);
	cm->cmsg_level = SOL_SOCKET;
	cm->cmsg_type = SCM_RIGHTS;
	cm->cmsg_len = CMSG_LEN(sizeof(fd));
	memcpy(CMSG_DATA(cm), &fd, sizeof(fd));
	ATF_REQUIRE_EQ(1, sendmsg(sockets[0], &msg, 0));
	memset(&control, 0, sizeof(control));
	msg.msg_controllen = sizeof(control.bytes);
	ATF_REQUIRE_EQ(1, recvmsg(sockets[1], &msg, 0));
	ATF_REQUIRE_EQ(0, msg.msg_flags & (MSG_CTRUNC | MSG_TRUNC));
	cm = CMSG_FIRSTHDR(&msg);
	ATF_REQUIRE(cm != NULL);
	ATF_REQUIRE_EQ(SOL_SOCKET, cm->cmsg_level);
	ATF_REQUIRE_EQ(SCM_RIGHTS, cm->cmsg_type);
	ATF_REQUIRE_EQ(CMSG_LEN(sizeof(received)), cm->cmsg_len);
	ATF_REQUIRE(CMSG_NXTHDR(&msg, cm) == NULL);
	memcpy(&received, CMSG_DATA(cm), sizeof(received));
	ATF_REQUIRE(received >= 0);
	ATF_REQUIRE_EQ(0, close(sockets[0]));
	ATF_REQUIRE_EQ(0, close(sockets[1]));
	return (received);
}

ATF_TC(tap_data_inherited_restrictions);
ATF_TC_HEAD(tap_data_inherited_restrictions, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "tap data derivation preserves current limits and future transfer ceilings");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "30");
}
ATF_TC_BODY(tap_data_inherited_restrictions, tc)
{
	cap_rights_t wanted, got, ceiling;
	cap_ioctl_t allowed[2] = { TAPGIFNAME, FIONBIO }, gotcmd[2];
	cap_ioctl_t transfer_cmd = TAPGIFNAME;
	struct ifreq ifr;
	int control, data, received, state, nonblock;
	char byte = 0;

	control = ifnet_create("tap", NULL, 0, IFNR_DATA,
	    IFNET_F_OWNING | IFNET_F_NOPATHOPEN);
	ATF_REQUIRE_MSG(control >= 0, "create: %s", strerror(errno));
	cap_rights_init(&wanted, CAP_IOCTL, CAP_READ, CAP_EVENT, CAP_FSTAT);
	ATF_REQUIRE_EQ(0, cap_rights_limit(control, &wanted));
	ATF_REQUIRE_EQ(0, cap_ioctls_limit(control, allowed, nitems(allowed)));
	cap_rights_init(&ceiling, CAP_IOCTL, CAP_FSTAT);
	ATF_REQUIRE_EQ(0, cap_xfer_rights_limit(control, &ceiling));
	ATF_REQUIRE_EQ(0, cap_xfer_ioctls_limit(control, &transfer_cmd, 1));
	ATF_REQUIRE_EQ(0, cap_cloexec_limit(control, CAP_CLOEXEC_LOCKED));
	ATF_REQUIRE_EQ(0, cap_clofork_limit(control, CAP_CLOFORK_LOCKED));
	data = ifnet_derive(control, 0, IFNET_DERIVE_DATA);
	ATF_REQUIRE_MSG(data >= 0, "derive: %s", strerror(errno));
	ATF_REQUIRE_EQ(0, cap_rights_get(data, &got));
	ATF_REQUIRE(cap_rights_contains(&wanted, &got));
	ATF_REQUIRE(cap_rights_contains(&got, &wanted));
	ATF_REQUIRE_EQ(2, cap_ioctls_get(data, gotcmd, nitems(gotcmd)));
	ATF_REQUIRE((gotcmd[0] == TAPGIFNAME && gotcmd[1] == FIONBIO) ||
	    (gotcmd[1] == TAPGIFNAME && gotcmd[0] == FIONBIO));
	ATF_REQUIRE_EQ(0, cap_xfer_get(data, &state));
	ATF_REQUIRE_EQ(CAP_XFER_UNLIMITED, state);
	ATF_REQUIRE_EQ(0, cap_cloexec_get(data, &state));
	ATF_REQUIRE_EQ(CAP_CLOEXEC_LOCKED, state);
	ATF_REQUIRE_EQ(0, cap_clofork_get(data, &state));
	ATF_REQUIRE_EQ(CAP_CLOFORK_LOCKED, state);
	nonblock = 1;
	ATF_REQUIRE_EQ(0, ioctl(data, FIONBIO, &nonblock));
	ATF_REQUIRE_ERRNO(EWOULDBLOCK, read(data, &byte, 1) == -1);
	ATF_REQUIRE_ERRNO(ENOTCAPABLE, write(data, &byte, 1) == -1);
	ATF_REQUIRE_ERRNO(ENOTCAPABLE,
	    ioctl(data, VMIO_SIOCSIFFLAGS, IFF_UP) == -1);

	received = ns1_transfer_fd(data);
	ATF_REQUIRE_EQ(0, cap_rights_get(received, &got));
	ATF_REQUIRE(cap_rights_contains(&ceiling, &got));
	ATF_REQUIRE(cap_rights_contains(&got, &ceiling));
	ATF_REQUIRE_EQ(1, cap_ioctls_get(received, gotcmd, nitems(gotcmd)));
	ATF_REQUIRE_EQ(TAPGIFNAME, gotcmd[0]);
	memset(&ifr, 0, sizeof(ifr));
	ATF_REQUIRE_EQ(0, ioctl(received, TAPGIFNAME, &ifr));
	ATF_REQUIRE_ERRNO(ENOTCAPABLE, read(received, &byte, 1) == -1);
	ATF_REQUIRE_ERRNO(ENOTCAPABLE,
	    ioctl(received, FIONBIO, &nonblock) == -1);
	/* A transfer narrows the receiver, not the sender's current entry. */
	ATF_REQUIRE_ERRNO(EWOULDBLOCK, read(data, &byte, 1) == -1);
	ATF_REQUIRE_EQ(0, close(received));
	ATF_REQUIRE_EQ(0, close(data));
	ATF_REQUIRE_EQ(0, close(control));
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, tap_data_inherited_restrictions);
	ATF_TP_ADD_TC(tp, tap_data_move);
	ATF_TP_ADD_TC(tp, tap_data_blocked_reader);
	ATF_TP_ADD_TC(tp, tap_data_idle_destroy);
	ATF_TP_ADD_TC(tp, data_derive_gates);
	ATF_TP_ADD_TC(tp, tap_nopathopen);
	ATF_TP_ADD_TC(tp, lagg_membership_by_descriptor);
	ATF_TP_ADD_TC(tp, create_info_and_narrow_rights);
	ATF_TP_ADD_TC(tp, create_interface_in_target_stack);
	ATF_TP_ADD_TC(tp, vlan_membership_by_descriptor);
	ATF_TP_ADD_TC(tp, vnet_descriptor_move_and_reclaim);
	ATF_TP_ADD_TC(tp, vnet_open_jail_capsicum_right);
	ATF_TP_ADD_TC(tp, create_under_descendant_jaildesc);
	ATF_TP_ADD_TC(tp, parent_removal_hangs_up_descriptors);
	ATF_TP_ADD_TC(tp, derived_descriptor_properties);
	return (atf_no_error());
}
