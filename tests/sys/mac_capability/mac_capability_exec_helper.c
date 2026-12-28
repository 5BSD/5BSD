/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * Exec helper for mac_capability tests.  Being exec'd rotates the process
 * image id, which is the whole point — callers fork+exec this binary
 * so the child runs under a different image id.
 *
 * Modes:
 *   <fd>        Check that fd was closed by FD_CLOEXEC.
 *               Returns 0 if EBADF (closed), 1 if still open.
 *   kldnext     Try kldnext(0).  Returns 0 if denied (EPERM),
 *               1 if allowed.
 *   auth_kldnext <tokenfd> <readyfd> <gofd>
 *               Authorize on tokenfd, notify readyfd, wait for gofd,
 *               close tokenfd, then try kldnext(0).
 *               Returns 0 if denied (revoked), 1 if allowed.
 *   claim_hold <gate_hex> <readyfd> <gofd>
 *               Connect to "system" and claim <gate_hex> under this
 *               (new, exec-assigned) image id, notify readyfd, then block on gofd
 *               so the claim stays live for the parent's test.  Used to
 *               plant a second owner's claim ahead of the parent's in the
 *               claim list (SYS_OP_CLAIM inserts at the head).
 *               Returns 3 on connect/claim failure, 0 once released.
 *   kenv_set     Try kenv(KENV_SET) under this image id with no claim/auth.
 *               Returns 1 if allowed, 0 if denied (EPERM).
 *   sysctl_named <name>
 *               Read the named integer sysctl then write it back to its own
 *               value, under this (foreign) image id.  Returns 5 if resolution/
 *               read failed (name lookup wrongly gated), 1 if the write was
 *               allowed, 0 if the write was denied.  Used to probe per-OID
 *               SYSCTL isolation.
 *   call_unknown <n>
 *               Connect to "system" (an instance bound to no launch grant)
 *               and make n MAC_CAPABILITY_CALLs of an operation the
 *               service does not know.  Returns 0 when each failed with
 *               EOPNOTSUPP, 3 on connect failure, 4 otherwise.  Used to
 *               fire the call and call-done probes (mac_capability_dtrace).
 */

#include <sys/types.h>
#include <sys/sysctl.h>
#include <sys/user.h>
#include <sys/capsicum.h>
#include <sys/ioctl.h>
#include <sys/kenv.h>
#include <sys/linker.h>
#include <sys/sysctl.h>

#include <errno.h>
#include <fcntl.h>
#include <kenv.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "mac_capability_ioctl.h"
#include "mac_capability_system_proto.h"

/* A short, reversible kenv variable used only to probe the KENV gate. */
#define	KENV_PROBE_NAME	"mac_cap_gate_probe"

static int
sys_connect(void)
{
	struct mac_capability_connect_args ca;
	int ctl;

	/*
	 * Plain open (this helper is a PROG, not an ATF test, so it cannot use
	 * the atf-based mac_capability_open() from the test helper header).
	 */
	ctl = open("/dev/mac_capability", O_RDWR);
	if (ctl < 0)
		return (-1);
	memset(&ca, 0, sizeof(ca));
	strlcpy(ca.name, "system", sizeof(ca.name));
	if (ioctl(ctl, MAC_CAPABILITY_CONNECT, &ca) != 0) {
		close(ctl);
		return (-1);
	}
	close(ctl);
	return (ca.fd);
}

static int
sys_call_claim(int fd, uint32_t gates)
{
	struct mac_capability_call_args ca;
	struct sys_request req;

	memset(&req, 0, sizeof(req));
	req.op = SYS_OP_CLAIM;
	req.gates = gates;

	memset(&ca, 0, sizeof(ca));
	ca.req = &req;
	ca.req_len = sizeof(req);
	ca.reply_len = 0;

	return (ioctl(fd, MAC_CAPABILITY_CALL, &ca));
}

static int
try_kenv_set(void)
{
	char value[] = "1";

	if (kenv(KENV_SET, KENV_PROBE_NAME, value, (int)sizeof(value)) == 0)
		return (1);	/* allowed */
	return (0);		/* denied (EPERM) or other failure */
}

static int
sys_call_authorize(int token_fd)
{
	struct mac_capability_call_args ca;
	struct sys_request req;

	memset(&req, 0, sizeof(req));
	req.op = SYS_OP_AUTHORIZE;

	memset(&ca, 0, sizeof(ca));
	ca.req = &req;
	ca.req_len = sizeof(req);
	ca.reply_len = 0;

	return (ioctl(token_fd, MAC_CAPABILITY_CALL, &ca));
}

/*
 * The image id of process pid (kinfo_proc ki_imageid, the audit token's,
 * audit_token(3)), or 0 when it cannot be read.  The capability stamps,
 * claims and gates compare this value.
 */
static inline uint64_t
imageid_of(pid_t pid)
{
	struct kinfo_proc kp;
	size_t len = sizeof(kp);
	int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_PID, (int)pid };

	if (sysctl(mib, nitems(mib), &kp, &len, NULL, 0) != 0 ||
	    len != sizeof(kp))
		return (0);
	return (kp.ki_imageid);
}

/*
 * A benign, reversible sysctl write used only to probe the SYSCTL gate:
 * kern.maxfiles is read and then written back to its own current value, so a
 * gate-allowed write mutates nothing.  __sysctl(2) is SYF_CAPENABLED, so it
 * reaches the mac_capability sysctl hook even inside capability mode (unlike
 * kenv(2), which is not capability-enabled and returns ECAPMODE before any MAC
 * hook runs).  The hook only gates writes (newptr != NULL), never reads.
 */
#define	SYSCTL_PROBE_NAME	"kern.maxfiles"

static int
sysctl_read_int(int *val)
{
	size_t sz = sizeof(*val);

	return (sysctlbyname(SYSCTL_PROBE_NAME, val, &sz, NULL, 0));
}

static int
sysctl_write_same(int val)
{

	/* 0 = gate allowed the write, -1 = denied (EPERM) or other error. */
	return (sysctlbyname(SYSCTL_PROBE_NAME, NULL, NULL, &val, sizeof(val)));
}

int
main(int argc, char **argv)
{
	char buf;

	if (argc == 5 && strcmp(argv[1], "auth_kldnext") == 0) {
		int token_fd, readyfd, gofd;

		token_fd = (int)strtol(argv[2], NULL, 10);
		readyfd = (int)strtol(argv[3], NULL, 10);
		gofd = (int)strtol(argv[4], NULL, 10);

		if (sys_call_authorize(token_fd) != 0)
			return (3);
		if (write(readyfd, "r", 1) != 1)
			return (4);
		if (read(gofd, &buf, 1) != 1)
			return (5);
		(void)close(token_fd);
		if (kldnext(0) < 0 && errno == EPERM)
			return (0);
		return (1);
	}

	if (argc == 5 && strcmp(argv[1], "claim_hold") == 0) {
		int svc, readyfd, gofd;
		uint32_t gates;

		gates = (uint32_t)strtoul(argv[2], NULL, 0);
		readyfd = (int)strtol(argv[3], NULL, 10);
		gofd = (int)strtol(argv[4], NULL, 10);

		svc = sys_connect();
		if (svc < 0)
			return (3);
		if (sys_call_claim(svc, gates) != 0)
			return (3);
		if (write(readyfd, "r", 1) != 1)
			return (4);
		if (read(gofd, &buf, 1) != 1)
			return (5);
		return (0);
	}

	if (argc == 3 && strcmp(argv[1], "self_imageid") == 0) {
		int writefd;
		uint64_t imageid;

		writefd = (int)strtol(argv[2], NULL, 10);
		if ((imageid = imageid_of(getpid())) == 0)
			return (3);
		if (write(writefd, &imageid, sizeof(imageid)) !=
		    (ssize_t)sizeof(imageid))
			return (4);
		return (0);
	}

	if (argc == 3 && strcmp(argv[1], "call_unknown") == 0) {
		struct mac_capability_call_args ca;
		struct sys_request req;
		int i, n, svc;

		n = (int)strtol(argv[2], NULL, 10);
		if ((svc = sys_connect()) < 0)
			return (3);
		for (i = 0; i < n; i++) {
			memset(&req, 0, sizeof(req));
			req.op = UINT32_MAX;
			memset(&ca, 0, sizeof(ca));
			ca.req = &req;
			ca.req_len = sizeof(req);
			if (ioctl(svc, MAC_CAPABILITY_CALL, &ca) != -1 ||
			    errno != EOPNOTSUPP)
				return (4);
		}
		return (0);
	}

	if (argc == 3 && strcmp(argv[1], "sysctl_named") == 0) {
		int val;
		size_t sz = sizeof(val);

		/*
		 * Per-OID isolation probe under a fresh (foreign) image id.  Read
		 * the named integer OID (also exercises name resolution, which
		 * must never be gated) then write it back to its own value.
		 * Exit 5 if resolution/read failed (a bug: name lookup gated),
		 * 1 if the write was allowed, 0 if the write was denied.
		 */
		if (sysctlbyname(argv[2], &val, &sz, NULL, 0) != 0)
			return (5);
		return (sysctlbyname(argv[2], NULL, NULL, &val,
		    sizeof(val)) == 0 ? 1 : 0);
	}

	if (argc != 2)
		return (2);

	if (strcmp(argv[1], "sysctl_probe") == 0) {
		int val;

		/*
		 * Foreign image probe of the SYSCTL gate (NOT capmode: a capmode
		 * sysctl write is separately blocked by capsicum unless the OID is
		 * CTLFLAG_CAPWR, which would confound the gate result).  First a
		 * read BY NAME — sysctlbyname(3) resolves the name via the
		 * CTL_SYSCTL NAME2OID magic node, which must NOT be gated (exit 5
		 * would mean name resolution broke under the claim).  Then a
		 * write-back of the OID's own value: a real, gate-worthy write.
		 */
		if (sysctl_read_int(&val) != 0)
			return (5);	/* name resolution / read was gated (bug) */
		/* 1 = write allowed, 0 = write denied (gate works). */
		return (sysctl_write_same(val) == 0 ? 1 : 0);
	}

	if (strcmp(argv[1], "kenv_set") == 0)
		return (try_kenv_set());

	if (strcmp(argv[1], "kldnext") == 0) {
		if (kldnext(0) < 0 && errno == EPERM)
			return (0);	/* denied — gate works */
		return (1);		/* allowed */
	}

	/* Default: FD_CLOEXEC check */
	{
		int fd;

		fd = (int)strtol(argv[1], NULL, 10);
		if (fcntl(fd, F_GETFD) == -1 && errno == EBADF)
			return (0);
	}
	return (1);
}
