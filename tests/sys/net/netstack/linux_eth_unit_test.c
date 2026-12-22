/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * Regression case for linux_ifnet_vnet_uninit()'s destructor order
 * (5bsd-issues 2026-12-22-linux-eth-unr-freed-before-lagg-departure.md).
 * With linux_common.ko registered after a compiled-in lagg, removing a vnet
 * jail that holds a lagg freed the per-VNET Linux unit allocator before the
 * lagg departed, and the departure's free_unr() faulted.  Deterministic on
 * GENERIC-TEST (lagg compiled in) with linux64.ko preloaded.
 */

#include <sys/param.h>
#include <sys/ioctl.h>
#include <sys/jail.h>
#include <sys/socket.h>
#include <sys/sockio.h>
#include <sys/uio.h>
#include <sys/wait.h>

#include <net/if.h>

#include <errno.h>
#include <jail.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <atf-c.h>

#define	LEU_NAME_FILE	"linux_eth_unit_jail"

ATF_TC_WITH_CLEANUP(lagg_departs_before_allocator);
ATF_TC_HEAD(lagg_departs_before_allocator, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "removing a vnet jail with a lagg keeps the Linux unit allocator until the lagg departs");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.kmods", "linux_common if_lagg");
}
ATF_TC_BODY(lagg_departs_before_allocator, tc)
{
	struct iovec iov[6];
	struct ifreq ifr;
	char name[MAXHOSTNAMELEN];
	FILE *f;
	pid_t pid;
	int jid, s, status, vnet;

	ATF_REQUIRE((size_t)snprintf(name, sizeof(name), "leu_%d",
	    (int)getpid()) < sizeof(name));
	f = fopen(LEU_NAME_FILE, "w");
	ATF_REQUIRE(f != NULL);
	fprintf(f, "%s\n", name);
	ATF_REQUIRE_EQ(0, fclose(f));
	vnet = JAIL_SYS_NEW;
	iov[0] = (struct iovec){ __DECONST(char *, "name"), sizeof("name") };
	iov[1] = (struct iovec){ name, strlen(name) + 1 };
	iov[2] = (struct iovec){ __DECONST(char *, "vnet"), sizeof("vnet") };
	iov[3] = (struct iovec){ &vnet, sizeof(vnet) };
	iov[4] = (struct iovec){ __DECONST(char *, "persist"),
	    sizeof("persist") };
	iov[5] = (struct iovec){ NULL, 0 };
	jid = jail_set(iov, nitems(iov), JAIL_CREATE);
	ATF_REQUIRE_MSG(jid > 0, "jail_set: %s", strerror(errno));

	(void)fflush(NULL);
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		if (jail_attach(jid) != 0)
			_exit(2);
		s = socket(AF_INET, SOCK_DGRAM, 0);
		if (s == -1)
			_exit(3);
		memset(&ifr, 0, sizeof(ifr));
		strlcpy(ifr.ifr_name, "lagg", sizeof(ifr.ifr_name));
		_exit(ioctl(s, SIOCIFCREATE2, &ifr) == 0 ? 0 : 4);
	}
	ATF_REQUIRE_EQ(pid, waitpid(pid, &status, 0));
	ATF_REQUIRE_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "create a lagg in the jail: status %#x", status);
	/*
	 * Nothing else references the prison, so jail_remove(2) destroys its
	 * vnet, and runs the lagg's departure, in this thread.
	 */
	ATF_REQUIRE_MSG(jail_remove(jid) == 0, "jail_remove: %s",
	    strerror(errno));
	(void)unlink(LEU_NAME_FILE);
}
ATF_TC_CLEANUP(lagg_departs_before_allocator, tc)
{
	char name[MAXHOSTNAMELEN];
	FILE *f;
	int jid;

	f = fopen(LEU_NAME_FILE, "r");
	if (f == NULL)
		return;
	if (fgets(name, sizeof(name), f) != NULL) {
		name[strcspn(name, "\n")] = '\0';
		jid = jail_getid(name);
		if (jid > 0)
			(void)jail_remove(jid);
	}
	(void)fclose(f);
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, lagg_departs_before_allocator);
	return (atf_no_error());
}
