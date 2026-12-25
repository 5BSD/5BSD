/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * Helper for ns1_probes_test: one network-stack operation per run, so a
 * guest dtrace(1) -c can watch exactly that operation.  Prints the errno
 * (0 for success) and exits 0 unless the setup itself failed.
 *
 *   ns1_helper ifcreate		ifnet_create(2) of an owning epair
 *   ns1_helper ifcreate-nobody	the same as uid/gid nobody
 *   ns1_helper sysctl-hostname	VNIOC_SYSCTL write of kern.hostname
 *   ns1_helper sysctl-pfil		VNIOC_SYSCTL write of
 *					net.link.bridge.pfil_member
 *   ns1_helper vnet-info		vnet_create(2) with VNR_INFO
 *   ns1_helper vnet-ifcreate		vnet_create(2) with VNR_IFCREATE
 *   ns1_helper vnet-ifcreate-basic	vnet_create(2) with VNR_IFCREATE_BASIC
 *   ns1_helper vnet-open-ifcreate	vnet_open(2) of such a descriptor, for
 *					VNR_IFCREATE
 */

#include <sys/param.h>
#include <sys/ioctl.h>
#include <sys/sysctl.h>

#include <net/if.h>
#include <net/if_desc.h>
#include <net/vnet_desc.h>

#include <err.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static int
vn_write(const char *oid, const void *val, size_t len)
{
	struct vnet_sysctl req;
	size_t miblen;
	int fd, mib[VNET_SYSCTL_NAME_MAX];

	fd = vnet_create(-1, VNR_INFO | VNR_SYSCTL, 0);
	if (fd < 0)
		err(2, "vnet_create");
	miblen = nitems(mib);
	if (sysctlnametomib(oid, mib, &miblen) != 0)
		err(2, "sysctlnametomib %s", oid);
	memset(&req, 0, sizeof(req));
	memcpy(req.vs_name, mib, miblen * sizeof(mib[0]));
	req.vs_namelen = (uint32_t)miblen;
	req.vs_new = val;
	req.vs_newlen = len;
	return (ioctl(fd, VNIOC_SYSCTL, &req) == 0 ? 0 : errno);
}

/* vnet_create(2) with rights, and vnet_open(2) of the result if asked. */
static int
vn_open(uint64_t rights, int reopen)
{
	int error, fd, nfd;

	fd = vnet_create(-1, VNR_INFO | VNR_DERIVE | rights, 0);
	if (fd < 0)
		return (errno);
	error = 0;
	if (reopen) {
		nfd = vnet_open(fd, rights, 0);
		error = nfd < 0 ? errno : 0;
		if (nfd >= 0)
			(void)close(nfd);
	}
	(void)close(fd);
	return (error);
}

int
main(int argc, char **argv)
{
	int error, fd, one;

	if (argc != 2)
		errx(2, "usage: ns1_helper operation");
	if (strcmp(argv[1], "ifcreate") == 0 ||
	    strcmp(argv[1], "ifcreate-nobody") == 0) {
		if (argv[1][8] != '\0' && (setgroups(0, NULL) != 0 ||
		    setgid(65534) != 0 || setuid(65534) != 0))
			err(2, "become nobody");
		fd = ifnet_create("epair", NULL, 0, IFNR_INFO, IFNET_F_OWNING);
		error = fd < 0 ? errno : 0;
		if (fd >= 0)
			(void)close(fd);
	} else if (strcmp(argv[1], "sysctl-hostname") == 0)
		error = vn_write("kern.hostname", "ns1-probe", sizeof("ns1-probe"));
	else if (strcmp(argv[1], "sysctl-pfil") == 0) {
		one = 1;
		error = vn_write("net.link.bridge.pfil_member", &one, sizeof(one));
	} else if (strcmp(argv[1], "vnet-info") == 0)
		error = vn_open(0, 0);
	else if (strcmp(argv[1], "vnet-ifcreate") == 0)
		error = vn_open(VNR_IFCREATE, 0);
	else if (strcmp(argv[1], "vnet-ifcreate-basic") == 0)
		error = vn_open(VNR_IFCREATE_BASIC, 0);
	else if (strcmp(argv[1], "vnet-open-ifcreate") == 0)
		error = vn_open(VNR_IFCREATE, 1);
	else
		errx(2, "unknown operation %s", argv[1]);
	printf("errno %d\n", error);
	return (0);
}
