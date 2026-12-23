/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * mac_do(4) grants no credential change that the mac_capability node
 * service applies (NODE_OP_SET_CRED), on another process or on the caller
 * (owner decision 2026-12-23; locking audit items 11c and 24).  mac_do
 * judges a program changing its own credentials through setcred(2); the
 * node path does not arm it.
 */

#include <sys/param.h>
#include <sys/ioctl.h>
#include <sys/procdesc.h>
#include <sys/sysctl.h>
#include <sys/wait.h>

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <atf-c.h>

#include "mac_capability_ioctl.h"
#include "mac_capability_node_proto.h"

/* The mac_do(4) knobs the case changes, saved by the body, restored by the cleanup. */
static const char *const mac_do_knobs[] = {
	"security.mac.do.enabled",
	"security.mac.do.exec_paths",
	"security.mac.do.rules",
};

static int
node_connect(void)
{
	struct mac_capability_connect_args ca;
	int ctl, saved;

	ctl = open("/dev/mac_capability", O_RDWR | O_CLOEXEC);
	if (ctl < 0)
		return (-1);
	memset(&ca, 0, sizeof(ca));
	strlcpy(ca.name, "node", sizeof(ca.name));
	if (ioctl(ctl, MAC_CAPABILITY_CONNECT, &ca) != 0) {
		saved = errno;
		close(ctl);
		errno = saved;
		return (-1);
	}
	close(ctl);
	return (ca.fd);
}

static int
node_call(int fd, const void *req, size_t reqlen, const int *req_fds,
    int nfds, void *reply, size_t replylen)
{
	struct mac_capability_call_args ca;

	memset(&ca, 0, sizeof(ca));
	ca.req = req;
	ca.req_len = reqlen;
	ca.req_fds = req_fds;
	ca.req_nfds = nfds;
	ca.reply = reply;
	ca.reply_len = replylen;
	return (ioctl(fd, MAC_CAPABILITY_CALL, &ca));
}

/* SET_CRED uid, ruid and svuid 0; pd < 0 targets the caller. */
static int
set_cred_root(int fd, int pd, struct node_cred_reply *reply)
{
	struct node_cred_set sreq;

	memset(&sreq, 0, sizeof(sreq));
	sreq.op = NODE_OP_SET_CRED;
	sreq.flags = NODE_CREDF_UID | NODE_CREDF_RUID | NODE_CREDF_SVUID;
	sreq.uid = sreq.ruid = sreq.svuid = 0;
	return (node_call(fd, &sreq, sizeof(sreq), pd < 0 ? NULL : &pd,
	    pd < 0 ? 0 : 1, reply, sizeof(*reply)));
}

static void
knob_save(const char *name)
{
	char *buf;
	size_t len;
	FILE *f;

	len = 0;
	ATF_REQUIRE_MSG(sysctlbyname(name, NULL, &len, NULL, 0) == 0,
	    "sysctl %s: %s", name, strerror(errno));
	buf = malloc(len + 1);
	ATF_REQUIRE(buf != NULL);
	ATF_REQUIRE_MSG(sysctlbyname(name, buf, &len, NULL, 0) == 0,
	    "sysctl %s: %s", name, strerror(errno));
	f = fopen(name, "w");
	ATF_REQUIRE_MSG(f != NULL, "save %s: %s", name, strerror(errno));
	ATF_REQUIRE(fwrite(buf, 1, len, f) == len);
	ATF_REQUIRE(fclose(f) == 0);
	free(buf);
}

static void
knob_set_str(const char *name, const char *value)
{
	ATF_REQUIRE_MSG(sysctlbyname(name, NULL, NULL, value,
	    strlen(value)) == 0, "set %s: %s", name, strerror(errno));
}

/*
 * Child exit codes.  Each row runs in its own child, so a red that grants
 * both shows both in one run.
 */
#define	RC_OK		0
#define	RC_SETID	2
#define	RC_PDFORK	3
#define	RC_CALL		4	/* the SET_CRED call itself failed */
#define	RC_GRANTED	5	/* the change was granted */
#define	RC_STATUS	6	/* neither OK nor EPERM */
#define	RC_QUERY	7
#define	RC_CHANGED	8	/* the target's uid changed anyway */

/* Row "other": another process, the caller's pdfork child. */
static int
row_other(int fd)
{
	struct node_cred_reply reply;
	struct node_request greq;
	pid_t gpid;
	int gstatus, pd, rc;

	if (setgid(65534) != 0 || setuid(65534) != 0)
		return (RC_SETID);
	gpid = pdfork(&pd, 0);
	if (gpid < 0)
		return (RC_PDFORK);
	if (gpid == 0) {
		for (;;)
			pause();
	}
	if (set_cred_root(fd, pd, &reply) != 0)
		rc = RC_CALL;
	else if (reply.status == NODE_STATUS_OK)
		rc = RC_GRANTED;
	else if (reply.status != NODE_STATUS_EPERM)
		rc = RC_STATUS;
	else
		rc = RC_OK;
	if (rc == RC_OK) {
		memset(&greq, 0, sizeof(greq));
		greq.op = NODE_OP_CRED;
		if (node_call(fd, &greq, sizeof(greq), &pd, 1, &reply,
		    sizeof(reply)) != 0 || reply.status != NODE_STATUS_OK)
			rc = RC_QUERY;
		else if (reply.uid != 65534 || reply.ruid != 65534)
			rc = RC_CHANGED;
	}
	pdkill(pd, SIGKILL);
	(void)waitpid(gpid, &gstatus, 0);
	return (rc);
}

/* Row "self": the caller itself (no process descriptor). */
static int
row_self(int fd)
{
	struct node_cred_reply reply;

	if (setgid(65534) != 0 || setuid(65534) != 0)
		return (RC_SETID);
	if (set_cred_root(fd, -1, &reply) != 0)
		return (RC_CALL);
	if (reply.status == NODE_STATUS_OK)
		return (RC_GRANTED);
	if (reply.status != NODE_STATUS_EPERM)
		return (RC_STATUS);
	if (getuid() != 65534 || geteuid() != 65534)
		return (RC_CHANGED);
	return (RC_OK);
}

/* Run one row in a child; its exit code, or -1 if it did not exit. */
static int
run_row(int (*row)(int), int fd)
{
	pid_t pid;
	int status;

	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0)
		_exit(row(fd));
	ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
	return (WIFEXITED(status) ? WEXITSTATUS(status) : -1);
}

static const char *
rc_text(int rc)
{
	switch (rc) {
	case RC_OK:		return ("refused");
	case RC_SETID:		return ("setgid/setuid failed");
	case RC_PDFORK:		return ("pdfork failed");
	case RC_CALL:		return ("the call failed");
	case RC_GRANTED:	return ("mac_do granted the change");
	case RC_STATUS:		return ("status neither OK nor EPERM");
	case RC_QUERY:		return ("the credential query failed");
	case RC_CHANGED:	return ("the credential changed");
	default:		return ("the child did not exit");
	}
}

ATF_TC_WITH_CLEANUP(node_set_cred_not_granted);
ATF_TC_HEAD(node_set_cred_not_granted, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "NODE_OP_SET_CRED by an unprivileged caller running a program "
	    "mac_do(4) applies to, with a rule that would grant it, is EPERM "
	    "on another process and on the caller");
	atf_tc_set_md_var(tc, "require.kmods",
	    "mac_capability mac_capability_node mac_do");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(node_set_cred_not_granted, tc)
{
	char path[PATH_MAX];
	int mib[4];
	size_t len;
	int fd, i, one, other, self;

	/* mac_do applies to this program, and the rule grants uid 65534 anything. */
	mib[0] = CTL_KERN;
	mib[1] = KERN_PROC;
	mib[2] = KERN_PROC_PATHNAME;
	mib[3] = -1;
	len = sizeof(path);
	ATF_REQUIRE_MSG(sysctl(mib, 4, path, &len, NULL, 0) == 0,
	    "KERN_PROC_PATHNAME: %s", strerror(errno));
	for (i = 0; i < (int)nitems(mac_do_knobs); i++)
		knob_save(mac_do_knobs[i]);
	knob_set_str("security.mac.do.exec_paths", path);
	knob_set_str("security.mac.do.rules", "uid=65534>uid=*,gid=*,+gid=*");
	one = 1;
	ATF_REQUIRE_MSG(sysctlbyname("security.mac.do.enabled", NULL, NULL,
	    &one, sizeof(one)) == 0, "enable mac_do: %s", strerror(errno));

	fd = node_connect();
	ATF_REQUIRE_MSG(fd >= 0, "connect to node: %s", strerror(errno));
	other = run_row(row_other, fd);
	self = run_row(row_self, fd);
	close(fd);
	if (other != RC_OK || self != RC_OK)
		atf_tc_fail("another process: %s; the caller: %s",
		    rc_text(other), rc_text(self));
}
ATF_TC_CLEANUP(node_set_cred_not_granted, tc)
{
	char buf[4096];
	size_t n;
	FILE *f;
	int i, v;

	for (i = 0; i < (int)nitems(mac_do_knobs); i++) {
		f = fopen(mac_do_knobs[i], "r");
		if (f == NULL)
			continue;
		n = fread(buf, 1, sizeof(buf) - 1, f);
		(void)fclose(f);
		if (strcmp(mac_do_knobs[i], "security.mac.do.enabled") == 0) {
			if (n == sizeof(v)) {
				memcpy(&v, buf, sizeof(v));
				(void)sysctlbyname(mac_do_knobs[i], NULL, NULL,
				    &v, sizeof(v));
			}
			continue;
		}
		/* The saved text carries its terminating NUL. */
		buf[n] = '\0';
		(void)sysctlbyname(mac_do_knobs[i], NULL, NULL, buf,
		    strlen(buf));
	}
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, node_set_cred_not_granted);
	return (atf_no_error());
}
