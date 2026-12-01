/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * Helper for authority_coredump_test: crashes on purpose so that the test
 * can see whether the kernel wrote a core.
 *
 * Usage: authcore_helper <dir> <mode> [<self>]
 *   Changes to <dir> (where a core lands with kern.corefile "%N.core"),
 *   writes "<issetugid()> <excluded> <negative>" to <dir>/sugid, where
 *   <excluded> is 1 when the process runs base-excluded (P2_CAP_EXCLUDED,
 *   the Core role) and <negative> is 1 when its ki_flag2 is negative
 *   (0x80000000, the sign bit, which no P2_* flag uses), appends "key value"
 *   lines to <dir>/report, then ends on SIGABRT, after:
 *     plain          nothing (no opt-in);
 *     optin          PROC_GRANTCORE_CTL_ENABLE, the status before and after;
 *     optin-setuid   the opt-in, then a change of user ID to 65534 (a real
 *                    id change), and the status after it;
 *     optin-shield   the opt-in, then a CP_SF_CORE capprotect shield;
 *     optin-notrace  the opt-in, then PROC_TRACE_CTL_DISABLE;
 *     optin-fork     the opt-in, then a fork child that reports its status
 *                    and aborts; the parent reports how the child ended;
 *     optin-exec     the opt-in, then an exec of <self> in mode "status";
 *     status         the status (after that exec);
 *     optin-refused  an opt-in that may fail: its errno and the status.
 *     wait           drops its grant (auth_clear(2), as SwitchBoard does,
 *                    so that root may debug it while it stays set-id) and
 *                    writes a byte to fd 4; then waits for a byte on fd 3,
 *                    opts in and writes a byte to fd 4; then waits for a
 *                    second byte on fd 3 and reports the status, so the
 *                    test can act on its opt-in at each step.
 *   quit sends itself SIGQUIT instead, as ^\ on its terminal would.
 * Exit status 2 reports a failed setup step; a crash is the expected end.
 */

#include <sys/param.h>
#include <sys/cap_authority.h>
#include <sys/ioctl.h>
#include <sys/proc.h>
#include <sys/procctl.h>
#include <sys/resource.h>
#include <sys/sysctl.h>
#include <sys/user.h>
#include <sys/wait.h>

#include <err.h>
#include <errno.h>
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

/*
 * The report file, opened once in main() before any mode runs, so that a
 * mode that gives up its user ID (optin-setuid) can still report.
 */
static int report_fd = -1;

/* Append "key value" to the report file. */
static void
report(const char *key, int value)
{

	if (dprintf(report_fd, "%s %d\n", key, value) < 0)
		err(2, "report");
}

/* PROC_GRANTCORE_CTL on this process: 0 or the errno. */
static int
grantcore(int state)
{

	return (procctl(P_PID, 0, PROC_GRANTCORE_CTL, &state) == -1 ?
	    errno : 0);
}

/* PROC_GRANTCORE_STATUS of this process, or -errno. */
static int
grantcore_status(void)
{
	int state;

	return (procctl(P_PID, 0, PROC_GRANTCORE_STATUS, &state) == -1 ?
	    -errno : state);
}

/* Opt in, which the mode needs to succeed. */
static void
optin(void)
{
	int error;

	error = grantcore(PROC_GRANTCORE_CTL_ENABLE);
	report("optin", error);
	if (error != 0)
		errc(2, error, "PROC_GRANTCORE_CTL_ENABLE");
}

int
main(int argc, char *argv[])
{
	struct rlimit rl = { RLIM_INFINITY, RLIM_INFINITY };
	const char *mode;
	FILE *f;
	pid_t pid;
	int f2, state, status;

	if (argc < 3 || (strcmp(argv[2], "optin-exec") == 0) != (argc == 4) ||
	    argc > 4)
		errx(2, "usage: authcore_helper dir mode [self]");
	mode = argv[2];
	if (chdir(argv[1]) == -1)
		err(2, "chdir %s", argv[1]);
	report_fd = open("report", O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC,
	    0644);
	if (report_fd == -1)
		err(2, "report");
	if (setrlimit(RLIMIT_CORE, &rl) == -1)
		err(2, "setrlimit");
	if ((f = fopen("sugid", "w")) == NULL)
		err(2, "sugid");
	f2 = flag2();
	fprintf(f, "%d %d %d\n", issetugid(),
	    ((unsigned)f2 & P2_CAP_EXCLUDED) != 0, f2 < 0);
	if (fclose(f) != 0)
		err(2, "sugid");
	if (strcmp(mode, "plain") == 0) {
		/* Nothing: crash without opting in. */
	} else if (strcmp(mode, "optin") == 0) {
		report("before", grantcore_status());
		optin();
		report("after", grantcore_status());
	} else if (strcmp(mode, "optin-setuid") == 0) {
		optin();
		if (setuid(65534) == -1)
			err(2, "setuid");
		report("after", grantcore_status());
	} else if (strcmp(mode, "optin-shield") == 0) {
		optin();
		shield_core();
	} else if (strcmp(mode, "optin-notrace") == 0) {
		optin();
		state = PROC_TRACE_CTL_DISABLE;
		if (procctl(P_PID, 0, PROC_TRACE_CTL, &state) == -1)
			err(2, "PROC_TRACE_CTL_DISABLE");
	} else if (strcmp(mode, "optin-fork") == 0) {
		optin();
		pid = fork();
		if (pid == -1)
			err(2, "fork");
		if (pid == 0) {
			report("child", grantcore_status());
			abort();
		}
		if (waitpid(pid, &status, 0) != pid)
			err(2, "waitpid");
		report("child_signal", WIFSIGNALED(status) ?
		    WTERMSIG(status) : 0);
		report("child_core", WCOREDUMP(status) ? 1 : 0);
	} else if (strcmp(mode, "optin-exec") == 0) {
		optin();
		execl(argv[3], "authcore_helper", argv[1], "status",
		    (char *)NULL);
		err(2, "exec %s", argv[3]);
	} else if (strcmp(mode, "status") == 0) {
		report("after_exec", grantcore_status());
	} else if (strcmp(mode, "wait") == 0) {
		char c = 0;

		/*
		 * A grant holder may be debugged only from inside its own
		 * authority (cap_authority_debug_check()), which would refuse
		 * the test's procctl with EPERM before the opt-in rule is
		 * reached.  Dropping the grant keeps P_SUGID and the
		 * grant-only set-id state.
		 */
		if (auth_clear() != 0)
			err(2, "auth_clear");
		if (write(4, &c, 1) != 1)
			err(2, "fd 4");
		/* fd 3: the test's commands; fd 4: our acknowledgement. */
		if (read(3, &c, 1) != 1)
			errx(2, "fd 3: no first byte");
		optin();
		if (write(4, &c, 1) != 1)
			err(2, "fd 4");
		if (read(3, &c, 1) != 1)
			errx(2, "fd 3: no second byte");
		report("final", grantcore_status());
	} else if (strcmp(mode, "optin-refused") == 0) {
		report("optin", grantcore(PROC_GRANTCORE_CTL_ENABLE));
		report("after", grantcore_status());
	} else if (strcmp(mode, "quit") == 0) {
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
	} else
		errx(2, "unknown mode %s", mode);
	abort();
}
