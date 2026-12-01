/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * Helper for authority_coredump_test: crashes on purpose so that the test
 * can see whether the kernel wrote a core.
 *
 * Usage: authcore_helper <dir> <mode>
 *   Changes to <dir> (where a core lands with kern.corefile "%N.core"),
 *   writes "<issetugid()> <excluded> <negative>" to <dir>/sugid, where
 *   <excluded> is 1 when the process runs base-excluded (P2_CAP_EXCLUDED,
 *   the Core role) and <negative> is 1 when its ki_flag2 is negative
 *   (0x80000000, the sign bit, which no P2_* flag uses), then:
 *     plain   aborts;
 *     quit    sends itself SIGQUIT, as ^\ on its terminal would;
 *     setuid  changes its user ID to 65534 (a real id change), then aborts;
 *     shield  shields itself with CP_SF_CORE (capprotect), then aborts.
 * Exit status 2 reports a failed setup step; a crash is the expected end.
 */

#include <sys/param.h>
#include <sys/ioctl.h>
#include <sys/proc.h>
#include <sys/resource.h>
#include <sys/sysctl.h>
#include <sys/user.h>

#include <err.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "mac_capability_ioctl.h"
#include "mac_capability_capprotect_proto.h"

static void
shield_core(void)
{
	struct mac_capability_connect_args connect_args;
	struct mac_capability_call_args call;
	struct cp_request req;
	int ctl;

	if ((ctl = open("/dev/mac_capability", O_RDWR)) == -1)
		err(2, "/dev/mac_capability");
	memset(&connect_args, 0, sizeof(connect_args));
	strlcpy(connect_args.name, "capprotect", sizeof(connect_args.name));
	if (ioctl(ctl, MAC_CAPABILITY_CONNECT, &connect_args) != 0)
		err(2, "connect capprotect");
	memset(&req, 0, sizeof(req));
	req.op = CP_OP_SHIELD;
	req.flags = CP_SF_CORE;
	memset(&call, 0, sizeof(call));
	call.req = &req;
	call.req_len = sizeof(req);
	if (ioctl(connect_args.fd, MAC_CAPABILITY_CALL, &call) != 0)
		err(2, "CP_OP_SHIELD CP_SF_CORE");
	/* The shield lasts while its descriptor is open: keep it. */
	(void)close(ctl);
}

static int
flag2(void)
{
	struct kinfo_proc kp;
	size_t len = sizeof(kp);
	int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid() };

	if (sysctl(mib, nitems(mib), &kp, &len, NULL, 0) != 0 || len == 0)
		err(2, "kern.proc.pid");
	return (kp.ki_flag2);
}

int
main(int argc, char *argv[])
{
	struct rlimit rl = { RLIM_INFINITY, RLIM_INFINITY };
	FILE *f;
	int f2;

	if (argc != 3)
		errx(2, "usage: authcore_helper dir plain|quit|setuid|shield");
	if (chdir(argv[1]) == -1)
		err(2, "chdir %s", argv[1]);
	if (setrlimit(RLIMIT_CORE, &rl) == -1)
		err(2, "setrlimit");
	if ((f = fopen("sugid", "w")) == NULL)
		err(2, "sugid");
	f2 = flag2();
	fprintf(f, "%d %d %d\n", issetugid(),
	    ((unsigned)f2 & P2_CAP_EXCLUDED) != 0, f2 < 0);
	if (fclose(f) != 0)
		err(2, "sugid");
	if (strcmp(argv[2], "setuid") == 0) {
		if (setuid(65534) == -1)
			err(2, "setuid");
	} else if (strcmp(argv[2], "shield") == 0)
		shield_core();
	else if (strcmp(argv[2], "quit") == 0) {
		sigset_t set;

		/*
		 * As from a terminal: the default action, unblocked, whatever
		 * the test's runner left ignored or blocked.
		 */
		if (signal(SIGQUIT, SIG_DFL) == SIG_ERR ||
		    sigemptyset(&set) != 0 || sigaddset(&set, SIGQUIT) != 0 ||
		    sigprocmask(SIG_UNBLOCK, &set, NULL) != 0)
			err(2, "SIGQUIT default");
		(void)raise(SIGQUIT);
		errx(2, "SIGQUIT did not end the process");
	} else if (strcmp(argv[2], "plain") != 0)
		errx(2, "unknown mode %s", argv[2]);
	abort();
}
