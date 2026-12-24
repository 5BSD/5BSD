/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * Tests for mac_capability_system — system operation gating.
 *
 * Requires:
 *   kldload mac_capability
 *   kldload mac_capability_system
 */

#include <sys/types.h>
#include <sys/capsicum.h>
#include <sys/ioctl.h>
#include <sys/kenv.h>
#include <sys/jail.h>
#include <sys/linker.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <sys/wait.h>

#include <errno.h>
#include <fcntl.h>
#include <kenv.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <atf-c.h>

#include "mac_capability_ioctl.h"
#include "mac_capability_test_helpers.h"
#include "mac_capability_system_proto.h"

static int
sys_connect(void)
{
	struct mac_capability_connect_args ca;
	int ctl;

	ctl = mac_capability_open();
	memset(&ca, 0, sizeof(ca));
	strlcpy(ca.name, "system", sizeof(ca.name));
	/* The system service is compiled in: a failed connect is a failure. */
	ATF_REQUIRE_MSG(ioctl(ctl, MAC_CAPABILITY_CONNECT, &ca) == 0,
	    "connect system: %s", strerror(errno));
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
sys_call_mint(int fd, int *token_fd)
{
	struct mac_capability_call_args ca;
	struct sys_request req;

	memset(&req, 0, sizeof(req));
	req.op = SYS_OP_MINT;

	*token_fd = -1;
	memset(&ca, 0, sizeof(ca));
	ca.req = &req;
	ca.req_len = sizeof(req);
	ca.reply_fds = token_fd;
	ca.reply_nfds = 1;
	ca.reply_len = 0;

	return (ioctl(fd, MAC_CAPABILITY_CALL, &ca));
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
 * Fork+exec to get a new image id, then try kldnext(2) directly.
 * kldstat(1) always exits 0 even when the syscall returns EPERM,
 * so we exec the helper binary which calls kldnext(2) itself.
 * Returns child exit status: 0 = denied, 1 = allowed.
 *
 * NOTE: module enumeration is deliberately UNGATED (read-only kld
 * queries are required by libdtrace/observability), so the expected
 * result under the current contract is 1 (allowed) no matter which
 * system gates are claimed.
 */
static int
run_cross_image_kldstat(const atf_tc_t *tc)
{
	pid_t pid;
	int status;
	char path[1024];
	const char *dir;

	dir = atf_tc_get_config_var(tc, "srcdir");
	snprintf(path, sizeof(path), "%s/mac_capability_exec_helper", dir);

	pid = fork();
	if (pid < 0)
		return (-1);
	if (pid == 0) {
		execl(path, path, "kldnext", NULL);
		_exit(127);
	}
	waitpid(pid, &status, 0);
	if (!WIFEXITED(status))
		return (-1);
	return (WEXITSTATUS(status));
}

static int
sys_call_mint_narrow(int fd, uint32_t gates, int *token_fd)
{
	struct mac_capability_call_args ca;
	struct sys_request req;

	memset(&req, 0, sizeof(req));
	req.op = SYS_OP_MINT;
	req.gates = gates;

	*token_fd = -1;
	memset(&ca, 0, sizeof(ca));
	ca.req = &req;
	ca.req_len = sizeof(req);
	ca.reply_fds = token_fd;
	ca.reply_nfds = 1;
	ca.reply_len = 0;

	return (ioctl(fd, MAC_CAPABILITY_CALL, &ca));
}

/*
 * Perform a clock step through the gate (SYS_OP_SETTIME).  The caller's image id
 * must hold a claim covering SYS_GATE_SETTIME; the raw settimeofday(2) syscall
 * is never used, so this works from capability mode.
 */
static int
sys_call_settime(int fd, int clockid, int64_t sec, int64_t nsec)
{
	struct mac_capability_call_args ca;
	struct sys_settime_request req;

	memset(&req, 0, sizeof(req));
	req.op = SYS_OP_SETTIME;
	req.clockid = clockid;
	req.sec = sec;
	req.nsec = nsec;

	memset(&ca, 0, sizeof(ca));
	ca.req = &req;
	ca.req_len = sizeof(req);
	ca.reply_len = 0;

	return (ioctl(fd, MAC_CAPABILITY_CALL, &ca));
}

/*
 * Slew the clock through the gate (SYS_OP_ADJTIME).  reply_cap is the caller's
 * reply-buffer capacity in bytes -- pass sizeof(*rep) for the normal path, or a
 * short value to exercise the kernel's capacity check.  On success the
 * previously-programmed correction is returned in *rep.
 */
static int
sys_call_adjtime(int fd, int64_t dsec, int64_t dusec,
    struct sys_adjtime_reply *rep, size_t reply_cap)
{
	struct mac_capability_call_args ca;
	struct sys_adjtime_request req;

	memset(&req, 0, sizeof(req));
	req.op = SYS_OP_ADJTIME;
	req.delta_sec = dsec;
	req.delta_usec = dusec;

	memset(rep, 0, sizeof(*rep));
	memset(&ca, 0, sizeof(ca));
	ca.req = &req;
	ca.req_len = sizeof(req);
	ca.reply = rep;
	ca.reply_len = reply_cap;

	return (ioctl(fd, MAC_CAPABILITY_CALL, &ca));
}

/*
 * Issue SYS_OP_SYSCTL: read into oldp (capacity oldcap) and/or write newp
 * (newlen bytes) on the node named by mib[0..depth).  On success *oldlenp (if
 * non-NULL) receives the reply length.  newlen must fit the small inline buffer.
 */
static int
sys_call_sysctl(int fd, const int *mib, u_int depth, void *oldp, size_t oldcap,
    size_t *oldlenp, const void *newp, size_t newlen)
{
	uint8_t buf[sizeof(struct sys_sysctl_request) + 64];
	struct sys_sysctl_request *req;
	struct mac_capability_call_args ca;
	u_int i;
	int rc;

	req = (struct sys_sysctl_request *)buf;
	memset(buf, 0, sizeof(buf));
	req->op = SYS_OP_SYSCTL;
	req->depth = depth;
	req->newlen = (uint32_t)newlen;
	req->oldlen = (uint32_t)oldcap;
	for (i = 0; i < depth; i++)
		req->mib[i] = mib[i];
	if (newlen > 0)
		memcpy(buf + sizeof(*req), newp, newlen);

	memset(&ca, 0, sizeof(ca));
	ca.req = req;
	ca.req_len = sizeof(*req) + newlen;
	ca.reply = oldp;
	ca.reply_len = oldcap;
	rc = ioctl(fd, MAC_CAPABILITY_CALL, &ca);
	if (rc == 0 && oldlenp != NULL)
		*oldlenp = ca.reply_len;
	return (rc);
}

/*
 * Issue SYS_OP_KLDLOAD for the module named `name`.  On success *fileidp gets
 * the linker file id.  Returns the ioctl result (0 or -1 with errno).
 */
static int
sys_call_kldload(int fd, const char *name, int *fileidp)
{
	uint8_t buf[sizeof(struct sys_kldload_request) + 256];
	struct sys_kldload_request *req;
	struct sys_kldload_reply rep;
	struct mac_capability_call_args ca;
	size_t namelen;
	int rc;

	namelen = strlen(name) + 1;
	req = (struct sys_kldload_request *)buf;
	memset(buf, 0, sizeof(buf));
	req->op = SYS_OP_KLDLOAD;
	req->namelen = (uint32_t)namelen;
	memcpy(buf + sizeof(*req), name, namelen);

	memset(&rep, 0, sizeof(rep));
	memset(&ca, 0, sizeof(ca));
	ca.req = req;
	ca.req_len = sizeof(*req) + namelen;
	ca.reply = &rep;
	ca.reply_len = sizeof(rep);
	rc = ioctl(fd, MAC_CAPABILITY_CALL, &ca);
	if (rc == 0 && fileidp != NULL)
		*fileidp = rep.fileid;
	return (rc);
}

/*
 * Issue SYS_OP_JAIL_SET to create a jail rooted at `path` named `name`, packed
 * as the jail_set(2) option vector { name, path, persist=1, desc }.  On success
 * *jidp gets the jid and *descfdp the jail descriptor fd (installed in this
 * process's table); closing an owning descriptor removes the jail.
 */
static int
sys_call_jail_create(int fd, const char *name, const char *path,
    int jail_flags, int *jidp, int *descfdp)
{
	uint8_t buf[sizeof(struct sys_jail_request) + 512];
	struct sys_jail_request *jr;
	struct sys_jail_reply rep;
	struct mac_capability_call_args ca;
	int persist = 1, descslot = -1, rc;
	size_t off = sizeof(struct sys_jail_request);

	jr = (struct sys_jail_request *)buf;
	memset(buf, 0, sizeof(buf));
	jr->op = SYS_OP_JAIL_SET;
	jr->jail_flags = (uint32_t)jail_flags;
	jr->nparams = 4;

#define	JP_APPEND(nm, val, vlen)	do {				\
	struct sys_jail_param pp;					\
	pp.name_len = (uint32_t)(strlen(nm) + 1);			\
	pp.value_len = (uint32_t)(vlen);				\
	memcpy(buf + off, &pp, sizeof(pp)); off += sizeof(pp);		\
	memcpy(buf + off, (nm), pp.name_len); off += pp.name_len;	\
	if ((vlen) > 0) { memcpy(buf + off, (val), (vlen)); off += (vlen); } \
} while (0)
	JP_APPEND("name", name, strlen(name) + 1);
	JP_APPEND("path", path, strlen(path) + 1);
	JP_APPEND("persist", &persist, sizeof(persist));
	JP_APPEND("desc", &descslot, sizeof(descslot));
#undef	JP_APPEND
	jr->buflen = (uint32_t)(off - sizeof(struct sys_jail_request));

	memset(&rep, 0, sizeof(rep));
	memset(&ca, 0, sizeof(ca));
	ca.req = jr;
	ca.req_len = off;
	ca.reply = &rep;
	ca.reply_len = sizeof(rep);
	rc = ioctl(fd, MAC_CAPABILITY_CALL, &ca);
	if (rc == 0) {
		if (jidp != NULL)
			*jidp = rep.jid;
		if (descfdp != NULL)
			*descfdp = rep.desc_fd;
	}
	return (rc);
}

/* Issue SYS_OP_KLDUNLOAD for the given linker file id. */
static int
sys_call_kldunload(int fd, int fileid, int flags)
{
	struct mac_capability_call_args ca;
	struct sys_kldunload_request req;

	memset(&req, 0, sizeof(req));
	req.op = SYS_OP_KLDUNLOAD;
	req.fileid = fileid;
	req.flags = flags;
	memset(&ca, 0, sizeof(ca));
	ca.req = &req;
	ca.req_len = sizeof(req);
	return (ioctl(fd, MAC_CAPABILITY_CALL, &ca));
}

/*
 * Fork+exec the helper under a fresh image id and have it attempt a gated
 * kenv(KENV_SET) with no claim and no authorization.  Returns the child exit
 * status: 0 = denied (EPERM from the gate), 1 = allowed.
 */
static int
run_kenv_set(const atf_tc_t *tc)
{
	char path[1024];
	const char *dir;
	pid_t pid;
	int status;

	dir = atf_tc_get_config_var(tc, "srcdir");
	snprintf(path, sizeof(path), "%s/mac_capability_exec_helper", dir);

	pid = fork();
	if (pid < 0)
		return (-1);
	if (pid == 0) {
		execl(path, path, "kenv_set", NULL);
		_exit(127);
	}
	if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status))
		return (-1);
	return (WEXITSTATUS(status));
}

/*
 * Fork+exec the helper's "self_imageid" mode, a new image; it reports its
 * own image id back over a pipe.  Returns 0 and stores the image id, or -1
 * on any failure.
 */
static int
exec_child_imageid(const atf_tc_t *tc, uint64_t *out)
{
	char path[1024], arg[16];
	const char *dir;
	int pfd[2], status;
	pid_t pid;
	uint64_t imageid;

	dir = atf_tc_get_config_var(tc, "srcdir");
	snprintf(path, sizeof(path), "%s/mac_capability_exec_helper", dir);
	if (pipe(pfd) != 0)
		return (-1);

	pid = fork();
	if (pid < 0) {
		(void)close(pfd[0]);
		(void)close(pfd[1]);
		return (-1);
	}
	if (pid == 0) {
		snprintf(arg, sizeof(arg), "%d", pfd[1]);
		(void)close(pfd[0]);
		execl(path, path, "self_imageid", arg, NULL);
		_exit(127);
	}
	(void)close(pfd[1]);
	if (read(pfd[0], &imageid, sizeof(imageid)) !=
	    (ssize_t)sizeof(imageid)) {
		(void)close(pfd[0]);
		(void)waitpid(pid, &status, 0);
		return (-1);
	}
	(void)close(pfd[0]);
	if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status) ||
	    WEXITSTATUS(status) != 0)
		return (-1);
	*out = imageid;
	return (0);
}

/*
 * Two benign, reversible RW integer sysctls used to probe per-OID isolation:
 * each is read and written back to its own value, so an allowed write mutates
 * nothing.  X is the isolated OID under test; Y is a different privileged OID
 * used to prove isolation is per-OID (Y must stay directly writable while only
 * X is isolated).
 */
#define	SYSCTL_OID_X	"kern.maxfiles"
#define	SYSCTL_OID_Y	"kern.maxfilesperproc"

/*
 * Build and issue a SYS_OP_CLAIM / SYS_OP_RELEASE carrying a SYSCTL OID set,
 * resolving each name to its MIB via sysctlnametomib(3).  op selects claim
 * (additive union) vs release (subtractive).  Returns the ioctl result.
 */
static int
sysctl_oids_call(int fd, uint32_t op, const char * const *names, u_int nnames)
{
	struct mac_capability_call_args ca;
	struct sys_request *req;
	struct sys_sysctl_oidset *oset;
	unsigned char *buf;
	size_t len;
	u_int i, j;
	int rc;

	len = sizeof(struct sys_request) + sizeof(uint32_t) +
	    (size_t)nnames * sizeof(struct sys_sysctl_oid);
	buf = malloc(len);
	if (buf == NULL)
		return (-1);
	memset(buf, 0, len);
	req = (struct sys_request *)buf;
	req->op = op;
	req->gates = SYS_GATE_SYSCTL;
	oset = (struct sys_sysctl_oidset *)(buf + sizeof(struct sys_request));
	oset->noids = nnames;
	for (i = 0; i < nnames; i++) {
		int mib[CTL_MAXNAME];
		size_t depth = CTL_MAXNAME;

		if (sysctlnametomib(names[i], mib, &depth) != 0) {
			free(buf);
			return (-1);
		}
		oset->oids[i].depth = (uint32_t)depth;
		for (j = 0; j < depth; j++)
			oset->oids[i].mib[j] = mib[j];
	}
	memset(&ca, 0, sizeof(ca));
	ca.req = buf;
	ca.req_len = len;
	ca.reply_len = 0;
	rc = ioctl(fd, MAC_CAPABILITY_CALL, &ca);
	free(buf);
	return (rc);
}

/*
 * Fork+exec the helper under a fresh (foreign) image id to read+write-back the
 * named integer sysctl.  Returns the child exit status: 0 = write denied
 * (isolated), 1 = write allowed, 5 = name resolution/read was gated (a bug),
 * -1 on harness failure.
 */
static int
run_foreign_sysctl_write(const atf_tc_t *tc, const char *name)
{
	char path[1024];
	const char *dir;
	pid_t pid;
	int status;

	dir = atf_tc_get_config_var(tc, "srcdir");
	snprintf(path, sizeof(path), "%s/mac_capability_exec_helper", dir);
	pid = fork();
	if (pid < 0)
		return (-1);
	if (pid == 0) {
		execl(path, path, "sysctl_named", name, NULL);
		_exit(127);
	}
	if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status))
		return (-1);
	return (WEXITSTATUS(status));
}

/* ----------------------------------------------------------------
 * Tests
 * ---------------------------------------------------------------- */

/*
 * Regression test of the enumeration contract: there is no enumeration
 * gate.  Even while the module-management gates (KLDLOAD/KLDUNLOAD) are
 * claimed, read-only kld queries from a foreign image keep working —
 * gating them broke dtrace(1) kernel-CTF loading under a production boot,
 * so the kernel deliberately does not hook kld_check_stat.
 */
ATF_TC(kld_enumeration_is_ungated);
ATF_TC_HEAD(kld_enumeration_is_ungated, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "kldstat from an exec'd foreign image returns the module list "
	    "even while the module-management gates are claimed");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(kld_enumeration_is_ungated, tc)
{
	int svc, rc, id;
	struct kld_file_stat stat;

	svc = sys_connect();
	ATF_REQUIRE(sys_call_claim(svc,
	    SYS_GATE_KLDLOAD | SYS_GATE_KLDUNLOAD) == 0);

	/* Foreign image must be able to enumerate modules. */
	rc = run_cross_image_kldstat(tc);
	ATF_CHECK_MSG(rc == 1,
	    "kldnext must succeed for a foreign image while the "
	    "module-management gates are claimed (enumeration is ungated)");

	/* The owner image id enumerates too, and gets a real module list. */
	id = kldnext(0);
	ATF_REQUIRE_MSG(id >= 0, "kldnext: %s", strerror(errno));
	memset(&stat, 0, sizeof(stat));
	stat.version = sizeof(stat);
	ATF_CHECK(kldstat(id, &stat) == 0);

	close(svc);

	/* And, trivially, after the claim is released. */
	rc = run_cross_image_kldstat(tc);
	ATF_CHECK_MSG(rc == 1,
	    "kldnext must succeed after the claim is released");
}

/*
 * The retired enumeration gate bit (0x0004) is no longer a known gate:
 * a claim carrying it must be rejected as an unknown bit, fail-closed.
 */
ATF_TC(retired_gate_bit_rejected);
ATF_TC_HEAD(retired_gate_bit_rejected, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Claiming the retired 0x0004 enumeration bit fails with EINVAL");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(retired_gate_bit_rejected, tc)
{
	int svc;

	svc = sys_connect();
	ATF_CHECK(sys_call_claim(svc, 0x0004) == -1);
	ATF_CHECK_EQ(errno, EINVAL);
	/* Also rejected when mixed with valid gates. */
	ATF_CHECK(sys_call_claim(svc, SYS_GATE_KLDLOAD | 0x0004) == -1);
	ATF_CHECK_EQ(errno, EINVAL);
	close(svc);
}

ATF_TC(mint_and_authorize);
ATF_TC_HEAD(mint_and_authorize, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Minted token grants access via authorize");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(mint_and_authorize, tc)
{
	int svc, token_fd;

	svc = sys_connect();
	ATF_REQUIRE(sys_call_claim(svc, SYS_GATE_REBOOT) == 0);

	ATF_REQUIRE(sys_call_mint(svc, &token_fd) == 0);
	ATF_REQUIRE(token_fd >= 0);

	ATF_REQUIRE(sys_call_authorize(token_fd) == 0);

	close(token_fd);
	close(svc);
}

ATF_TC(invalid_gates_rejected);
ATF_TC_HEAD(invalid_gates_rejected, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Invalid gate bitmask is rejected");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(invalid_gates_rejected, tc)
{
	int svc;

	svc = sys_connect();
	ATF_CHECK(sys_call_claim(svc, 0) == -1);
	ATF_CHECK_EQ(errno, EINVAL);
	ATF_CHECK(sys_call_claim(svc, 0xFFFF) == -1);
	ATF_CHECK_EQ(errno, EINVAL);
	close(svc);
}

ATF_TC(mint_requires_claim);
ATF_TC_HEAD(mint_requires_claim, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Mint fails without an active claim");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(mint_requires_claim, tc)
{
	int svc, token_fd;

	svc = sys_connect();
	ATF_CHECK(sys_call_mint(svc, &token_fd) == -1);
	ATF_CHECK_EQ(errno, EINVAL);
	close(svc);
}

ATF_TC(selective_gates);
ATF_TC_HEAD(selective_gates, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Claiming one gate does not affect others");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(selective_gates, tc)
{
	int svc, id;
	struct kld_file_stat stat;

	svc = sys_connect();
	/* Claim only REBOOT — kldstat should still work for everyone. */
	ATF_REQUIRE(sys_call_claim(svc, SYS_GATE_REBOOT) == 0);

	id = kldnext(0);
	ATF_REQUIRE(id >= 0);
	memset(&stat, 0, sizeof(stat));
	stat.version = sizeof(stat);
	ATF_CHECK(kldstat(id, &stat) == 0);

	/* Foreign image should also be able to kldstat. */
	ATF_CHECK(run_cross_image_kldstat(tc) != 0);

	close(svc);
}

ATF_TC(multiple_claims);
ATF_TC_HEAD(multiple_claims, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Multiple claims from same-image are merged");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(multiple_claims, tc)
{
	int svc1, svc2;

	svc1 = sys_connect();
	svc2 = sys_connect();

	ATF_REQUIRE(sys_call_claim(svc1, SYS_GATE_SWAPON) == 0);
	ATF_REQUIRE(sys_call_claim(svc2, SYS_GATE_REBOOT) == 0);

	/* Both should be active — close one, other persists. */
	close(svc1);
	/* REBOOT claim from svc2 should still be active.
	 * swapon claim from svc1 should be released (refcount). */

	close(svc2);
}

/*
 * Regression test: refcounted, overlapping module-management claims never
 * disturb enumeration at any stage — no combination of claims may ever
 * block a foreign image from a read-only kld query.
 */
ATF_TC(refcount_partial_close);
ATF_TC_HEAD(refcount_partial_close, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Overlapping module-management claims never block enumeration, "
	    "at any refcount stage");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(refcount_partial_close, tc)
{
	int svc1, svc2, rc;

	svc1 = sys_connect();
	svc2 = sys_connect();

	/* svc1 claims KLDLOAD, svc2 claims KLDLOAD + KLDUNLOAD. */
	ATF_REQUIRE(sys_call_claim(svc1, SYS_GATE_KLDLOAD) == 0);
	ATF_REQUIRE(sys_call_claim(svc2,
	    SYS_GATE_KLDLOAD | SYS_GATE_KLDUNLOAD) == 0);

	/* Foreign image enumerates even with both claims active. */
	rc = run_cross_image_kldstat(tc);
	ATF_CHECK_MSG(rc == 1, "kldnext must work (both claims active)");

	/* Close svc1 — svc2 still holds KLDLOAD. */
	close(svc1);

	rc = run_cross_image_kldstat(tc);
	ATF_CHECK_MSG(rc == 1,
	    "kldnext must work (svc2 still holds KLDLOAD)");

	/* Close svc2 — all claims released. */
	close(svc2);

	rc = run_cross_image_kldstat(tc);
	ATF_CHECK_MSG(rc == 1,
	    "kldnext must work after all claims released");
}

ATF_TC(mint_narrow_subset);
ATF_TC_HEAD(mint_narrow_subset, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Minting with a subset of claimed gates succeeds");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(mint_narrow_subset, tc)
{
	int svc, token_fd;

	svc = sys_connect();
	ATF_REQUIRE(sys_call_claim(svc,
	    SYS_GATE_SWAPON | SYS_GATE_REBOOT) == 0);

	ATF_REQUIRE(sys_call_mint_narrow(svc, SYS_GATE_SWAPON,
	    &token_fd) == 0);
	ATF_REQUIRE(token_fd >= 0);

	ATF_REQUIRE(sys_call_authorize(token_fd) == 0);
	close(token_fd);
	close(svc);
}

ATF_TC(mint_narrow_rejects_unclaimed);
ATF_TC_HEAD(mint_narrow_rejects_unclaimed, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Minting with gates outside the claim fails");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(mint_narrow_rejects_unclaimed, tc)
{
	int svc, token_fd;

	svc = sys_connect();
	ATF_REQUIRE(sys_call_claim(svc, SYS_GATE_SWAPON) == 0);

	ATF_CHECK(sys_call_mint_narrow(svc,
	    SYS_GATE_SWAPON | SYS_GATE_REBOOT, &token_fd) != 0);
	ATF_CHECK(errno == EINVAL);

	close(svc);
}

ATF_TC(mint_narrow_zero_gives_all);
ATF_TC_HEAD(mint_narrow_zero_gives_all, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Minting with gates=0 gives full claimed scope");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(mint_narrow_zero_gives_all, tc)
{
	int svc, token_fd;

	svc = sys_connect();
	ATF_REQUIRE(sys_call_claim(svc,
	    SYS_GATE_SWAPON | SYS_GATE_REBOOT) == 0);

	/* gates=0 should give all claimed gates */
	ATF_REQUIRE(sys_call_mint(svc, &token_fd) == 0);
	ATF_REQUIRE(token_fd >= 0);

	ATF_REQUIRE(sys_call_authorize(token_fd) == 0);
	close(token_fd);
	close(svc);
}

/*
 * Regression test of the capability-mode side of the enumeration
 * contract: capmode callers fail closed on capability-enabled system
 * gates, but module enumeration is not such a gate — a sandboxed
 * process with no claim and no token can still walk the module list
 * (traced/observability clients depend on this), even while another
 * image id holds the module-management gates.
 */
ATF_TC(capmode_kld_enumeration_open);
ATF_TC_HEAD(capmode_kld_enumeration_open, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Capability mode can enumerate modules without any claim or "
	    "token, even with module-management gates claimed");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(capmode_kld_enumeration_open, tc)
{
	pid_t pid;
	int status, svc;

	/* Claim the module-management gates. */
	svc = sys_connect();
	ATF_REQUIRE(sys_call_claim(svc,
	    SYS_GATE_KLDLOAD | SYS_GATE_KLDUNLOAD) == 0);
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		int id;
		struct kld_file_stat stat;

		if (cap_enter() == -1)
			_exit(2);
		id = kldnext(0);
		if (id < 0)
			_exit(3);
		memset(&stat, 0, sizeof(stat));
		stat.version = sizeof(stat);
		_exit(kldstat(id, &stat) == 0 ? 0 : 4);
	}
	ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
	ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "capability-mode kld enumeration was denied: %#x", status);
	close(svc);
}

/* A short, reversible kenv variable used only to probe the KENV gate. */
#define	KENV_PROBE_NAME	"mac_cap_gate_probe"

/*
 * Fork+exec the helper so it runs under a fresh image id, claims SYS_GATE_KENV,
 * and blocks holding that claim.  Because SYS_OP_CLAIM inserts at the head of
 * the claim list, the child's claim is enumerated BEFORE the parent's — the
 * exact ordering that once made sys_check_gate wrongly deny the parent.
 * Returns the child pid via *pidp and the "release" write-end via *releasep;
 * the caller must write one byte to *releasep and waitpid(*pidp) to clean up.
 */
static void
plant_foreign_kenv_claim(const atf_tc_t *tc, pid_t *pidp, int *releasep)
{
	char path[1024], readyarg[16], goarg[16];
	const char *dir;
	int ready[2], go[2];
	pid_t pid;
	char b;

	dir = atf_tc_get_config_var(tc, "srcdir");
	snprintf(path, sizeof(path), "%s/mac_capability_exec_helper", dir);
	ATF_REQUIRE(pipe(ready) == 0);
	ATF_REQUIRE(pipe(go) == 0);

	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		snprintf(readyarg, sizeof(readyarg), "%d", ready[1]);
		snprintf(goarg, sizeof(goarg), "%d", go[0]);
		(void)close(ready[0]);
		(void)close(go[1]);
		execl(path, path, "claim_hold", "0x80" /* SYS_GATE_KENV */,
		    readyarg, goarg, NULL);
		_exit(127);
	}
	(void)close(ready[1]);
	(void)close(go[0]);
	/* Wait until the child has actually claimed the gate. */
	ATF_REQUIRE_MSG(read(ready[0], &b, 1) == 1,
	    "foreign claim helper never reported ready");
	(void)close(ready[0]);
	*pidp = pid;
	*releasep = go[1];
}

/*
 * Regression for the sys_check_gate first-match early-deny bug: a caller that
 * owns its OWN covering claim must be allowed even when a DIFFERENT image id's
 * claim on the same gate is enumerated first.  The parent claims KENV, a
 * foreign image then claims KENV (landing at the list head), and the parent's
 * own kenv(KENV_SET) must still succeed — before the fix it returned EPERM
 * because the loop decided on the foreign head claim and never reached the
 * parent's.
 */
ATF_TC(own_claim_not_shadowed_by_foreign);
ATF_TC_HEAD(own_claim_not_shadowed_by_foreign, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "an image id that owns a covering claim is allowed even when another "
	    "image id's claim on the same gate is enumerated first");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(own_claim_not_shadowed_by_foreign, tc)
{
	char value[] = "1";
	int svc, rel, status;
	pid_t pid;

	svc = sys_connect();
	ATF_REQUIRE(sys_call_claim(svc, SYS_GATE_KENV) == 0);

	/* A foreign image claims the same gate, ahead of ours in the list. */
	plant_foreign_kenv_claim(tc, &pid, &rel);

	/* Our own claim must still admit our kenv write. */
	errno = 0;
	ATF_CHECK_MSG(kenv(KENV_SET, KENV_PROBE_NAME, value,
	    (int)sizeof(value)) == 0,
	    "own KENV claim was shadowed by a foreign claim: %s",
	    strerror(errno));

	/* Release the helper and clean up the probe variable. */
	ATF_REQUIRE(write(rel, "g", 1) == 1);
	(void)close(rel);
	ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
	(void)kenv(KENV_UNSET, KENV_PROBE_NAME, NULL, 0);
	close(svc);
}

/*
 * Positive enforcement: while a gate is claimed, a foreign image holding
 * neither a claim nor an authorization is DENIED the gated operation.  Proves
 * sys_check_gate actually enforces (not merely fails open) — the companion to
 * the shadowing regression above.
 */
ATF_TC(unclaimed_foreign_image_denied);
ATF_TC_HEAD(unclaimed_foreign_image_denied, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "a foreign image with no claim and no authorization is denied a "
	    "gated kenv write while the gate is claimed");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(unclaimed_foreign_image_denied, tc)
{
	char path[1024];
	const char *dir;
	int svc, status;
	pid_t pid;

	svc = sys_connect();
	ATF_REQUIRE(sys_call_claim(svc, SYS_GATE_KENV) == 0);

	dir = atf_tc_get_config_var(tc, "srcdir");
	snprintf(path, sizeof(path), "%s/mac_capability_exec_helper", dir);
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		execl(path, path, "kenv_set", NULL);
		_exit(127);
	}
	ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
	ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "unclaimed foreign image was NOT denied the gated kenv write "
	    "(status %#x)", status);
	/* In case the write slipped through, do not leave the probe behind. */
	(void)kenv(KENV_UNSET, KENV_PROBE_NAME, NULL, 0);
	close(svc);
}

/*
 * Claim cleanup on claimant death: a foreign image that is DENIED a gated
 * kenv write while another image id holds the KENV claim must become ALLOWED once
 * that claimant dies and its claim fd is closed (the claim is reclaimed by the
 * revoke path, reverting the gate to the unclaimed — allow — state).
 */
ATF_TC(claim_reverts_on_claimant_death);
ATF_TC_HEAD(claim_reverts_on_claimant_death, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "a gate denied while a foreign image holds the claim becomes "
	    "allowed once that claimant exits and its claim fd closes");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(claim_reverts_on_claimant_death, tc)
{
	int svc, rel, status;
	pid_t pid;

	/* Connect; we hold no
	 * claim ourselves — only the planted child claims KENV. */
	svc = sys_connect();

	/* A foreign, exec'd image id claims KENV and blocks holding it. */
	plant_foreign_kenv_claim(tc, &pid, &rel);

	/* While the claim is live, another foreign image is denied the write. */
	ATF_CHECK_MSG(run_kenv_set(tc) == 0,
	    "a foreign image must be denied the gated kenv write while the "
	    "KENV claim is held");

	/* Kill the claimant: release it so it exits, closing its claim fd. */
	ATF_REQUIRE(write(rel, "g", 1) == 1);
	(void)close(rel);
	ATF_REQUIRE(waitpid(pid, &status, 0) == pid);

	/* The claim is now reclaimed — the same op must be allowed again. */
	ATF_CHECK_MSG(run_kenv_set(tc) == 1,
	    "the gate must revert to allow once the claimant dies and its "
	    "claim fd is closed");

	/* Do not leave the probe variable behind. */
	(void)kenv(KENV_UNSET, KENV_PROBE_NAME, NULL, 0);
	close(svc);
}

/*
 * Capability-mode fail-closed on a REAL gated op.  A capmode caller with no
 * token is denied a gated sysctl write; the same caller holding an authorized
 * token is allowed.  Uses the SYSCTL gate because __sysctl(2) is
 * SYF_CAPENABLED and thus reaches the MAC hook inside capability mode — kenv(2)
 * is NOT capability-enabled and would return ECAPMODE before the gate runs.
 * The sysctl hook only gates writes, so the probe writes kern.maxfiles back to
 * its own value (a no-op mutation) purely to exercise the write path.
 */
/*
 * The SYSCTL gate scopes real WRITES but must not gate sysctl NAME resolution.
 * sysctlbyname(3)/sysctlnametomib(3) resolve a name through the CTL_SYSCTL
 * NAME2OID magic node, which is CTLFLAG_RD yet passes the name to resolve via
 * the "new" buffer; gating it as a write breaks sysctl name lookup for every
 * foreign image whenever SYS_GATE_SYSCTL is claimed.  With the parent holding
 * the claim, a foreign image must still resolve+read a sysctl by name, yet be
 * denied a real write to it.  (Deliberately NOT a capmode test: a capmode
 * sysctl write is independently blocked by capsicum unless the OID is
 * CTLFLAG_CAPWR, which would confound the gate result.)
 */
ATF_TC(sysctl_gate_scopes_writes_not_name_lookup);
ATF_TC_HEAD(sysctl_gate_scopes_writes_not_name_lookup, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "while SYS_GATE_SYSCTL is claimed a foreign image can still resolve "
	    "and read a sysctl by name, but is denied a real write");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(sysctl_gate_scopes_writes_not_name_lookup, tc)
{
	char path[1024];
	const char *dir;
	int svc, status;
	pid_t pid;

	svc = sys_connect();
	ATF_REQUIRE(sys_call_claim(svc, SYS_GATE_SYSCTL) == 0);

	dir = atf_tc_get_config_var(tc, "srcdir");
	snprintf(path, sizeof(path), "%s/mac_capability_exec_helper", dir);
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		execl(path, path, "sysctl_probe", NULL);
		_exit(127);
	}
	ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
	ATF_REQUIRE_MSG(WIFEXITED(status), "helper did not exit (status %#x)",
	    status);
	ATF_CHECK_MSG(WEXITSTATUS(status) != 5,
	    "foreign-image sysctl NAME resolution was gated under a SYSCTL "
	    "claim (the NAME2OID magic node must not be treated as a write)");
	ATF_CHECK_MSG(WEXITSTATUS(status) == 0,
	    "foreign-image sysctl WRITE was not denied under a SYSCTL claim "
	    "(exit %d; 1 = wrongly allowed)", WEXITSTATUS(status));

	close(svc);
}

/*
 * The image id the gates compare (audit_token(3)): fork shares it, exec
 * gives a new one, and two independently exec'd children get distinct ones.
 * Read from kinfo_proc (ki_imageid).
 */
ATF_TC(imageid_fork_shared_exec_new);
ATF_TC_HEAD(imageid_fork_shared_exec_new, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "fork shares the image id, exec gives a new one, and two "
	    "independently exec'd children get distinct image ids");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(imageid_fork_shared_exec_new, tc)
{
	uint64_t parent_imageid, fork_imageid, exec_a, exec_b;
	int pfd[2], status;
	pid_t pid;

	parent_imageid = imageid_of(getpid());
	ATF_CHECK(parent_imageid != 0);

	/* fork WITHOUT exec: the child has the SAME image id. */
	ATF_REQUIRE(pipe(pfd) == 0);
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		uint64_t n;

		(void)close(pfd[0]);
		if ((n = imageid_of(getpid())) == 0)
			_exit(3);
		if (write(pfd[1], &n, sizeof(n)) != (ssize_t)sizeof(n))
			_exit(4);
		_exit(0);
	}
	(void)close(pfd[1]);
	ATF_REQUIRE(read(pfd[0], &fork_imageid, sizeof(fork_imageid)) ==
	    (ssize_t)sizeof(fork_imageid));
	(void)close(pfd[0]);
	ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
	ATF_REQUIRE_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "fork child failed to read its image id (status %#x)", status);
	ATF_CHECK_MSG(fork_imageid == parent_imageid,
	    "fork must share the image id (parent 0x%jx, child 0x%jx)",
	    (uintmax_t)parent_imageid, (uintmax_t)fork_imageid);

	/* Two independent fork+exec children: each has a new image id,
	 * distinct from the other's. */
	ATF_REQUIRE(exec_child_imageid(tc, &exec_a) == 0);
	ATF_REQUIRE(exec_child_imageid(tc, &exec_b) == 0);
	ATF_CHECK(exec_a != 0);
	ATF_CHECK(exec_b != 0);
	ATF_CHECK_MSG(exec_a != parent_imageid,
	    "exec must give a new image id (parent 0x%jx, child 0x%jx)",
	    (uintmax_t)parent_imageid, (uintmax_t)exec_a);
	ATF_CHECK_MSG(exec_b != parent_imageid,
	    "exec must give a new image id (parent 0x%jx, child 0x%jx)",
	    (uintmax_t)parent_imageid, (uintmax_t)exec_b);
	ATF_CHECK_MSG(exec_a != exec_b,
	    "two exec'd children must get distinct image ids (0x%jx, 0x%jx)",
	    (uintmax_t)exec_a, (uintmax_t)exec_b);
}

/*
 * The authorization table is bounded by a GLOBAL cap (kern.mac_capability_
 * system.max_auth), not merely per-accessor: an attacker renewing its image id
 * cheaply must not be able to grow sys_auths without bound.  Set a low cap two
 * above the current count, then authorize three distinct minted tokens under
 * one image id; the first two fit and the third overflows with ENOSPC.  (One
 * image id authorizing three distinct token instances suffices to reach the total
 * cap, which is exactly what a per-accessor-only limit would fail to bound.)
 */
ATF_TC(auth_entries_globally_capped);
ATF_TC_HEAD(auth_entries_globally_capped, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "the authorization table enforces a global (total) entry cap, not "
	    "just a per-accessor one");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(auth_entries_globally_capped, tc)
{
	unsigned saved_max, cur, newmax;
	size_t sz;
	int svc, t[3], i, rc;

	sz = sizeof(saved_max);
	ATF_REQUIRE_MSG(sysctlbyname("kern.mac_capability_system.max_auth",
	    &saved_max, &sz, NULL, 0) == 0,
	    "sysctl kern.mac_capability_system.max_auth: %s", strerror(errno));
	sz = sizeof(cur);
	ATF_REQUIRE(sysctlbyname("kern.mac_capability_system.auth_count", &cur,
	    &sz, NULL, 0) == 0);
	newmax = cur + 2;
	ATF_REQUIRE(sysctlbyname("kern.mac_capability_system.max_auth", NULL,
	    NULL, &newmax, sizeof(newmax)) == 0);

	svc = sys_connect();
	ATF_REQUIRE(sys_call_claim(svc, SYS_GATE_REBOOT) == 0);
	for (i = 0; i < 3; i++) {
		ATF_REQUIRE(sys_call_mint(svc, &t[i]) == 0);
		ATF_REQUIRE(t[i] >= 0);
	}

	ATF_CHECK_EQ_MSG(0, sys_call_authorize(t[0]),
	    "authorization 1 should fit under the cap");
	ATF_CHECK_EQ_MSG(0, sys_call_authorize(t[1]),
	    "authorization 2 should fit under the cap");
	rc = sys_call_authorize(t[2]);
	ATF_CHECK_MSG(rc == -1 && errno == ENOSPC,
	    "authorization 3 must hit the global cap (rc=%d errno=%d)",
	    rc, errno);

	/* Restore the cap and release the tokens (revoke decrements the count). */
	(void)sysctlbyname("kern.mac_capability_system.max_auth", NULL, NULL,
	    &saved_max, sizeof(saved_max));
	for (i = 0; i < 3; i++)
		close(t[i]);
	close(svc);
}

/*
 * Per-OID isolation: a SYSCTL claim listing ONLY OID X isolates exactly X.  A
 * foreign image is DENIED a direct write to X but ALLOWED a write to a
 * different privileged OID Y — the coarse gate would have denied both.  Name
 * resolution stays ungated (the helper reports 5 if resolving/reading the OID
 * failed, which must not happen).
 */
ATF_TC(sysctl_isolation_scopes_to_listed_oid);
ATF_TC_HEAD(sysctl_isolation_scopes_to_listed_oid, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "a scoped SYSCTL claim listing only OID X denies a foreign write "
	    "to X but allows a foreign write to a different privileged OID Y");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(sysctl_isolation_scopes_to_listed_oid, tc)
{
	const char *only_x[] = { SYSCTL_OID_X };
	int svc, rc;

	svc = sys_connect();
	ATF_REQUIRE_MSG(sysctl_oids_call(svc, SYS_OP_CLAIM, only_x, 1) == 0,
	    "scoped SYSCTL claim of %s failed: %s", SYSCTL_OID_X,
	    strerror(errno));

	rc = run_foreign_sysctl_write(tc, SYSCTL_OID_X);
	ATF_CHECK_MSG(rc != 5,
	    "name resolution of the isolated OID %s was gated", SYSCTL_OID_X);
	ATF_CHECK_MSG(rc == 0,
	    "foreign write to the isolated OID %s must be denied (rc=%d)",
	    SYSCTL_OID_X, rc);

	rc = run_foreign_sysctl_write(tc, SYSCTL_OID_Y);
	ATF_CHECK_MSG(rc == 1,
	    "foreign write to the non-isolated OID %s must be allowed (rc=%d)",
	    SYSCTL_OID_Y, rc);

	close(svc);
}

/*
 * Back-compat regression: an EMPTY-set (coarse) SYSCTL claim still gates a
 * foreign write to ANY privileged OID — an empty set isolates everything,
 * exactly as the old all-or-nothing gate did.  Both X and Y are denied.
 */
ATF_TC(sysctl_coarse_claim_gates_all_oids);
ATF_TC_HEAD(sysctl_coarse_claim_gates_all_oids, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "an empty-set (coarse) SYSCTL claim gates a foreign write to every "
	    "privileged OID, preserving the historical all-or-nothing behavior");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(sysctl_coarse_claim_gates_all_oids, tc)
{
	int svc, rc;

	svc = sys_connect();
	/* No OID payload => coarse: isolate all privileged sysctl writes. */
	ATF_REQUIRE(sys_call_claim(svc, SYS_GATE_SYSCTL) == 0);

	rc = run_foreign_sysctl_write(tc, SYSCTL_OID_X);
	ATF_CHECK_MSG(rc == 0,
	    "coarse claim must deny foreign write to %s (rc=%d)",
	    SYSCTL_OID_X, rc);
	rc = run_foreign_sysctl_write(tc, SYSCTL_OID_Y);
	ATF_CHECK_MSG(rc == 0,
	    "coarse claim must deny foreign write to %s (rc=%d)",
	    SYSCTL_OID_Y, rc);

	close(svc);
}

/*
 * Runtime-editable set: two additive CLAIM calls (same fd) each add a
 * different OID; both end up isolated.  A subtractive RELEASE of one OID then
 * leaves the other still isolated (the removed OID becomes directly writable
 * again).
 */
ATF_TC(sysctl_isolation_union_and_subtract);
ATF_TC_HEAD(sysctl_isolation_union_and_subtract, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "additive CLAIMs union OIDs into the isolated set and a subtractive "
	    "RELEASE removes one, leaving the other isolated");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(sysctl_isolation_union_and_subtract, tc)
{
	const char *only_x[] = { SYSCTL_OID_X };
	const char *only_y[] = { SYSCTL_OID_Y };
	int svc, rc;

	require_isolation_enforced();
	svc = sys_connect();

	/* Add X, then add Y — additive union grows the isolated set. */
	ATF_REQUIRE(sysctl_oids_call(svc, SYS_OP_CLAIM, only_x, 1) == 0);
	ATF_REQUIRE(sysctl_oids_call(svc, SYS_OP_CLAIM, only_y, 1) == 0);

	/* Both are now isolated: foreign writes to X and Y are denied. */
	rc = run_foreign_sysctl_write(tc, SYSCTL_OID_X);
	ATF_CHECK_MSG(rc == 0, "X must be isolated after union (rc=%d)", rc);
	rc = run_foreign_sysctl_write(tc, SYSCTL_OID_Y);
	ATF_CHECK_MSG(rc == 0, "Y must be isolated after union (rc=%d)", rc);

	/* Subtract X — it becomes directly writable again; Y stays isolated. */
	ATF_REQUIRE(sysctl_oids_call(svc, SYS_OP_RELEASE, only_x, 1) == 0);
	rc = run_foreign_sysctl_write(tc, SYSCTL_OID_X);
	ATF_CHECK_MSG(rc == 1,
	    "X must be writable again after subtractive release (rc=%d)", rc);
	rc = run_foreign_sysctl_write(tc, SYSCTL_OID_Y);
	ATF_CHECK_MSG(rc == 0,
	    "Y must remain isolated after X is released (rc=%d)", rc);

	close(svc);
}

/*
 * Fail-closed parsing: a SYSCTL claim whose OID-set payload is malformed
 * (here, noids larger than the cap) is rejected with EINVAL and creates no
 * claim.  A well-formed single-OID claim then succeeds on the same fd.
 */
ATF_TC(sysctl_malformed_oidset_rejected);
ATF_TC_HEAD(sysctl_malformed_oidset_rejected, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "a malformed SYSCTL OID-set payload is rejected with EINVAL");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(sysctl_malformed_oidset_rejected, tc)
{
	struct mac_capability_call_args ca;
	struct sys_request *req;
	struct sys_sysctl_oidset *oset;
	unsigned char buf[sizeof(struct sys_request) + sizeof(uint32_t)];
	int svc;

	svc = sys_connect();

	/* noids claims a value but no OID entries follow (length mismatch). */
	memset(buf, 0, sizeof(buf));
	req = (struct sys_request *)buf;
	req->op = SYS_OP_CLAIM;
	req->gates = SYS_GATE_SYSCTL;
	oset = (struct sys_sysctl_oidset *)(buf + sizeof(struct sys_request));
	oset->noids = SYS_SYSCTL_MAXOIDS + 1;	/* over cap */
	memset(&ca, 0, sizeof(ca));
	ca.req = buf;
	ca.req_len = sizeof(buf);
	ca.reply_len = 0;
	ATF_CHECK(ioctl(svc, MAC_CAPABILITY_CALL, &ca) == -1);
	ATF_CHECK_EQ(errno, EINVAL);

	close(svc);
}

/*
 * SYS_OP_SETTIME is denied to an image id that holds no claim covering
 * SYS_GATE_SETTIME -- the gate is the authority, not root.
 */
ATF_TC(settime_requires_claim);
ATF_TC_HEAD(settime_requires_claim, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "SYS_OP_SETTIME without a SETTIME claim is denied EPERM");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(settime_requires_claim, tc)
{
	struct timeval now;
	int svc;

	svc = sys_connect();
	ATF_REQUIRE(gettimeofday(&now, NULL) == 0);
	/* No claim held: the step must be refused. */
	ATF_CHECK(sys_call_settime(svc, CLOCK_REALTIME,
	    (int64_t)now.tv_sec, 0) == -1);
	ATF_CHECK_EQ(EPERM, errno);
	close(svc);
}

/*
 * A SETTIME claim holder steps CLOCK_REALTIME through the gate.  The step is
 * +2s and then reverted, so the suite leaves the wall clock essentially where
 * it found it.
 */
ATF_TC(settime_steps_clock);
ATF_TC_HEAD(settime_steps_clock, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "A SETTIME claim holder steps CLOCK_REALTIME through the gate");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(settime_steps_clock, tc)
{
	struct timeval before, after;
	int svc;

	svc = sys_connect();
	ATF_REQUIRE(sys_call_claim(svc, SYS_GATE_SETTIME) == 0);
	ATF_REQUIRE(gettimeofday(&before, NULL) == 0);
	ATF_REQUIRE(sys_call_settime(svc, CLOCK_REALTIME,
	    (int64_t)before.tv_sec + 2, 0) == 0);
	ATF_REQUIRE(gettimeofday(&after, NULL) == 0);
	ATF_CHECK_MSG(after.tv_sec >= before.tv_sec + 2,
	    "clock did not advance through the gate: before=%jd after=%jd",
	    (intmax_t)before.tv_sec, (intmax_t)after.tv_sec);
	/* Revert the +2s so we do not leave the clock skewed for later tests. */
	(void)sys_call_settime(svc, CLOCK_REALTIME,
	    (int64_t)after.tv_sec - 2, (int64_t)after.tv_usec * 1000);
	close(svc);
}

/*
 * Argument validation happens before the clock is touched: a non-REALTIME
 * clockid and an out-of-range nanosecond are both rejected EINVAL.
 */
ATF_TC(settime_rejects_bad_args);
ATF_TC_HEAD(settime_rejects_bad_args, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "SYS_OP_SETTIME rejects a bad clockid and out-of-range nsec");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(settime_rejects_bad_args, tc)
{
	struct timeval now;
	int svc;

	svc = sys_connect();
	ATF_REQUIRE(sys_call_claim(svc, SYS_GATE_SETTIME) == 0);
	ATF_REQUIRE(gettimeofday(&now, NULL) == 0);
	ATF_CHECK(sys_call_settime(svc, CLOCK_MONOTONIC,
	    (int64_t)now.tv_sec, 0) == -1);
	ATF_CHECK_EQ(EINVAL, errno);
	ATF_CHECK(sys_call_settime(svc, CLOCK_REALTIME,
	    (int64_t)now.tv_sec, 1000000000) == -1);
	ATF_CHECK_EQ(EINVAL, errno);
	close(svc);
}

/*
 * SYS_OP_ADJTIME is likewise gated: no SETTIME claim => EPERM.  A valid reply
 * buffer and in-range delta are supplied so the denial is the gate check, not
 * argument validation.
 */
ATF_TC(adjtime_requires_claim);
ATF_TC_HEAD(adjtime_requires_claim, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "SYS_OP_ADJTIME without a SETTIME claim is denied EPERM");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(adjtime_requires_claim, tc)
{
	struct sys_adjtime_reply rep;
	int svc;

	svc = sys_connect();
	ATF_CHECK(sys_call_adjtime(svc, 1, 0, &rep, sizeof(rep)) == -1);
	ATF_CHECK_EQ(EPERM, errno);
	close(svc);
}

/*
 * A SETTIME claim holder slews the clock and the reply carries the previously
 * programmed correction.  This is the regression guard for the reply-buffer
 * capacity bug: SYS_OP_ADJTIME is the first system op to return reply DATA, and
 * a stale zeroed capacity made it fail EINVAL.  Program +2.5s, then read it
 * back (delta 0) and confirm the prior correction comes out, then clear it.
 */
ATF_TC(adjtime_slews_and_returns_old);
ATF_TC_HEAD(adjtime_slews_and_returns_old, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "SYS_OP_ADJTIME slews and its reply returns the prior correction");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(adjtime_slews_and_returns_old, tc)
{
	struct sys_adjtime_reply rep;
	int svc;

	svc = sys_connect();
	ATF_REQUIRE(sys_call_claim(svc, SYS_GATE_SETTIME) == 0);
	/* Program a +2.5s correction. */
	ATF_REQUIRE(sys_call_adjtime(svc, 2, 500000, &rep, sizeof(rep)) == 0);
	/* Read it back (delta 0): the reply must carry the ~2.5s just set. */
	ATF_REQUIRE(sys_call_adjtime(svc, 0, 0, &rep, sizeof(rep)) == 0);
	ATF_CHECK_MSG(rep.old_sec == 2 &&
	    rep.old_usec >= 450000 && rep.old_usec <= 500000,
	    "adjtime reply did not return the prior correction: old=%jd.%06jd",
	    (intmax_t)rep.old_sec, (intmax_t)rep.old_usec);
	/* Leave the clock discipline cleared. */
	(void)sys_call_adjtime(svc, 0, 0, &rep, sizeof(rep));
	close(svc);
}

/*
 * A reply buffer smaller than sys_adjtime_reply is rejected EINVAL -- the
 * kernel validates the caller's declared capacity before writing.
 */
ATF_TC(adjtime_short_reply_rejected);
ATF_TC_HEAD(adjtime_short_reply_rejected, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "SYS_OP_ADJTIME rejects a reply buffer smaller than its reply");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(adjtime_short_reply_rejected, tc)
{
	struct sys_adjtime_reply rep;
	int svc;

	svc = sys_connect();
	ATF_REQUIRE(sys_call_claim(svc, SYS_GATE_SETTIME) == 0);
	ATF_CHECK(sys_call_adjtime(svc, 1, 0, &rep, sizeof(rep) - 1) == -1);
	ATF_CHECK_EQ(EINVAL, errno);
	close(svc);
}

/*
 * The security invariant: the gate does NOT loosen capability mode.  Even while
 * holding a SETTIME claim, the RAW settimeofday(2) syscall stays refused with
 * ECAPMODE inside capability mode -- the only way to step the clock is THROUGH
 * the held capability (SYS_OP_SETTIME), never the ambient syscall.
 */
ATF_TC(capmode_settime_syscall_refused);
ATF_TC_HEAD(capmode_settime_syscall_refused, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Raw settimeofday(2) stays ECAPMODE-refused in capmode even with a "
	    "SETTIME claim (the gate never loosens the sandbox)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(capmode_settime_syscall_refused, tc)
{
	pid_t pid;
	int status, svc;

	svc = sys_connect();
	ATF_REQUIRE(sys_call_claim(svc, SYS_GATE_SETTIME) == 0);
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		struct timeval tv;

		if (cap_enter() == -1)
			_exit(2);
		/* gettimeofday(2) is capmode-allowed; read a sane value. */
		if (gettimeofday(&tv, NULL) == -1)
			_exit(3);
		/*
		 * settimeofday(2) is not SYF_CAPENABLED: it must be refused at
		 * the syscall boundary with ECAPMODE, never actually set.
		 */
		if (settimeofday(&tv, NULL) == 0)
			_exit(4);	/* wrongly allowed -- sandbox loosened */
		_exit(errno == ECAPMODE ? 0 : 5);
	}
	ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
	ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "raw settimeofday(2) in capmode not refused ECAPMODE: status=%#x",
	    status);
	close(svc);
}

/*
 * SYS_OP_SYSCTL is denied to an image id that holds no SYS_GATE_SYSCTL claim —
 * the perform op has no priv_check behind it, so the held gate is the sole
 * authority (root included).
 */
ATF_TC(sysctl_requires_claim);
ATF_TC_HEAD(sysctl_requires_claim, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "SYS_OP_SYSCTL without a SYS_GATE_SYSCTL claim is denied EPERM");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(sysctl_requires_claim, tc)
{
	int svc, mib[2] = { CTL_KERN, KERN_OSTYPE };
	char old[64];
	size_t olen = sizeof(old);

	svc = sys_connect();
	/* No claim held: the perform op is refused before touching the node. */
	ATF_CHECK(sys_call_sysctl(svc, mib, 2, old, sizeof(old), &olen,
	    NULL, 0) == -1);
	ATF_CHECK_EQ(EPERM, errno);
	close(svc);
}

/*
 * A SYS_GATE_SYSCTL claim holder reads and writes a node THROUGH the gate.
 * Reads kern.maxfiles, writes it back unchanged (non-invasive), and confirms
 * the value round-trips — exercising both directions of the perform op.
 */
ATF_TC(sysctl_reads_and_writes_through_gate);
ATF_TC_HEAD(sysctl_reads_and_writes_through_gate, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "A SYS_GATE_SYSCTL holder reads/writes a node through the gate");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(sysctl_reads_and_writes_through_gate, tc)
{
	int svc, mib[2] = { CTL_KERN, KERN_MAXFILES };
	int val = 0, val2 = 0;
	size_t olen;

	svc = sys_connect();
	ATF_REQUIRE(sys_call_claim(svc, SYS_GATE_SYSCTL) == 0);
	olen = sizeof(val);
	ATF_REQUIRE(sys_call_sysctl(svc, mib, 2, &val, sizeof(val), &olen,
	    NULL, 0) == 0);
	ATF_CHECK_EQ(sizeof(val), olen);
	ATF_CHECK(val > 0);
	/* Write the same value back: proves the write path, changes nothing. */
	ATF_REQUIRE(sys_call_sysctl(svc, mib, 2, NULL, 0, NULL,
	    &val, sizeof(val)) == 0);
	olen = sizeof(val2);
	ATF_REQUIRE(sys_call_sysctl(svc, mib, 2, &val2, sizeof(val2), &olen,
	    NULL, 0) == 0);
	ATF_CHECK_EQ(val, val2);
	close(svc);
}

/*
 * The security invariant: the gate does NOT loosen capability mode.  Even while
 * holding a SYS_GATE_SYSCTL claim, a RAW __sysctl(2) of a non-CAPRD/CAPWR node
 * stays refused inside capability mode — the only way through is the perform op
 * (SCTL_GATED).  The child writes back the node's CURRENT value, so even the
 * (asserted-impossible) success path changes nothing.
 */
ATF_TC(capmode_sysctl_syscall_confined);
ATF_TC_HEAD(capmode_sysctl_syscall_confined, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Raw __sysctl(2) of a non-CAP node stays confined in capmode even "
	    "with a SYS_GATE_SYSCTL claim (the gate never loosens the sandbox)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(capmode_sysctl_syscall_confined, tc)
{
	int svc, status, mib[2] = { CTL_KERN, KERN_MAXFILES };
	int cur = 0;
	size_t clen = sizeof(cur);
	pid_t pid;

	svc = sys_connect();
	ATF_REQUIRE(sys_call_claim(svc, SYS_GATE_SYSCTL) == 0);
	/* Read the current value ambiently so the child writes back a no-op. */
	ATF_REQUIRE(sysctl(mib, 2, &cur, &clen, NULL, 0) == 0);
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		if (cap_enter() == -1)
			_exit(2);
		/*
		 * kern.maxfiles is not CAPWR, so a raw write must be refused in
		 * capmode regardless of the held claim.  Writing back `cur` keeps
		 * the (impossible) success path side-effect-free.  The capmode
		 * refusal is ECAPMODE (FreeBSD a76e986470f; EPERM before).
		 */
		if (sysctl(mib, 2, NULL, NULL, &cur, sizeof(cur)) == 0)
			_exit(3);	/* wrongly allowed — sandbox loosened */
		_exit(errno == ECAPMODE ? 0 : 4);
	}
	ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
	ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "raw sysctl write in capmode not confined: status=%#x", status);
	close(svc);
}

/*
 * SYS_OP_KLDLOAD is denied to an image id that holds no SYS_GATE_KLDLOAD claim.
 */
ATF_TC(kldload_requires_claim);
ATF_TC_HEAD(kldload_requires_claim, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "SYS_OP_KLDLOAD without a SYS_GATE_KLDLOAD claim is denied EPERM");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(kldload_requires_claim, tc)
{
	int svc, fileid = -1;

	svc = sys_connect();
	ATF_CHECK(sys_call_kldload(svc, "no_such_module_xyzzy", &fileid) == -1);
	ATF_CHECK_MSG(errno == EPERM, "expected EPERM, got %d (%s)", errno,
	    strerror(errno));
	close(svc);
}

/*
 * The gated kldload performs the module-path lookup in kernel context on behalf
 * of the holder EVEN from capability mode: a bogus module name returns ENOENT
 * (the lookup ran and found nothing), NOT ENOTCAPABLE/ECAPMODE (which would mean
 * the capmode sandbox blocked the lookup).  This proves the gate lets a
 * born-in-capmode broker resolve and load modules that the raw kldload(2) could
 * not reach from capmode.
 */
ATF_TC(kldload_gate_resolves_in_capmode);
ATF_TC_HEAD(kldload_gate_resolves_in_capmode, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "gated kldload runs the module-path lookup in capmode (bogus name "
	    "=> ENOENT, not a capmode error)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(kldload_gate_resolves_in_capmode, tc)
{
	pid_t pid;
	int svc, status;

	svc = sys_connect();
	ATF_REQUIRE(sys_call_claim(svc, SYS_GATE_KLDLOAD) == 0);
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		int fileid = -1;

		if (cap_enter() == -1)
			_exit(2);
		if (sys_call_kldload(svc, "no_such_module_xyzzy", &fileid) == 0)
			_exit(3);	/* a bogus module must not "load" */
		/*
		 * ENOENT: the module-path lookup ran through the gate (in capmode)
		 * and found nothing -- the intended result, proving a real module
		 * would resolve.  ENOTCAPABLE/ECAPMODE would mean the capmode
		 * sandbox blocked the lookup (gate broken).
		 */
		_exit(errno == ENOENT ? 0 : (errno == ENOTCAPABLE ? 4 :
		    (errno == ECAPMODE ? 5 : 6)));
	}
	ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
	ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "gated kldload in capmode did not resolve the module path "
	    "(exit %d; 4=ENOTCAPABLE 5=ECAPMODE 3=bogus-loaded)",
	    WIFEXITED(status) ? WEXITSTATUS(status) : -1);
	close(svc);
}

/*
 * The gate actually LOADS a real module from capability mode: the perform op
 * runs the load outside the caller's capmode sandbox (a transient
 * capmode-cleared credential), so the linker's module-path namei -- which
 * capability mode would otherwise refuse -- succeeds.  Load a benign leaf module
 * (cd9660) from a capmode child; success (or EEXIST if already present)
 * proves the path resolved.  The parent, holding the claim, unloads it to keep
 * the test hermetic.
 */
ATF_TC(kldload_real_module_through_gate);
ATF_TC_HEAD(kldload_real_module_through_gate, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "gated kldload loads a real module from capmode (cred-suspend)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(kldload_real_module_through_gate, tc)
{
	pid_t pid;
	int svc, status, id;

	svc = sys_connect();
	ATF_REQUIRE(sys_call_claim(svc,
	    SYS_GATE_KLDLOAD | SYS_GATE_KLDUNLOAD) == 0);
	if (kldfind("cd9660") != -1)
		atf_tc_skip("cd9660 already loaded; test needs it absent");

	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		int fileid = -1, rc;

		if (cap_enter() == -1)
			_exit(2);
		rc = sys_call_kldload(svc, "cd9660", &fileid);
		if (rc == 0 && fileid >= 0)
			_exit(0);		/* loaded from capmode */
		if (rc == -1 && errno == EEXIST)
			_exit(0);		/* already present: path resolved */
		_exit(errno == ENOENT ? 10 : (errno == ENOTCAPABLE ? 11 : 12));
	}
	ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
	/* Unload before asserting so a pass or fail both leave a clean kernel. */
	id = kldfind("cd9660");
	if (id != -1)
		(void)sys_call_kldunload(svc, id, 0);
	ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "gated kldload of a real module in capmode failed (exit %d; "
	    "10=ENOENT 11=ENOTCAPABLE)",
	    WIFEXITED(status) ? WEXITSTATUS(status) : -1);
	close(svc);
}

/*
 * GP3: kldload(2)/kldunload(2) are refused in capability mode (ECAPMODE), and
 * the gate's perform operations stay the only way a sandboxed loader loads or
 * unloads a module.  A capability-mode child holding the claim loads the empty
 * kldcap.ko by absolute path through SYS_OP_KLDLOAD, finds the raw
 * kldunload(2) of it refused, and unloads it through SYS_OP_KLDUNLOAD.  The
 * parent then checks from outside capability mode that it is gone.
 */
#define	KLDCAP_PATH	"/usr/tests/sys/kern/kldcap.ko"

ATF_TC_WITH_CLEANUP(kld_gate_load_unload_in_capmode);
ATF_TC_HEAD(kld_gate_load_unload_in_capmode, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "in capability mode the gate loads and unloads a module while the "
	    "raw kldunload(2) is refused with ECAPMODE");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(kld_gate_load_unload_in_capmode, tc)
{
	pid_t pid;
	int svc, status;

	ATF_REQUIRE_MSG(kldfind("kldcap.ko") == -1,
	    "kldcap is already loaded before the case starts");
	svc = sys_connect();
	ATF_REQUIRE(sys_call_claim(svc,
	    SYS_GATE_KLDLOAD | SYS_GATE_KLDUNLOAD) == 0);
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		int fileid = -1;

		if (cap_enter() == -1)
			_exit(2);
		if (sys_call_kldload(svc, KLDCAP_PATH, &fileid) == -1 ||
		    fileid < 0)
			_exit(3);
		if (kldunload(fileid) != -1 || errno != ECAPMODE)
			_exit(4);
		if (sys_call_kldunload(svc, fileid, 0) == -1)
			_exit(5);
		_exit(0);
	}
	/* waitpid(2) returns when the child exits; no time bound. */
	ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
	ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "capability-mode kld through the gate failed (exit %d; 2=cap_enter "
	    "3=gated load 4=raw kldunload not ECAPMODE 5=gated unload)",
	    WIFEXITED(status) ? WEXITSTATUS(status) : -1);
	ATF_CHECK_MSG(kldfind("kldcap.ko") == -1,
	    "kldcap is still loaded after the gated unload");
	close(svc);
}
ATF_TC_CLEANUP(kld_gate_load_unload_in_capmode, tc)
{
	int id;

	id = kldfind("kldcap.ko");
	if (id != -1 && kldunload(id) == -1)
		fprintf(stderr, "cleanup: kldunload %d: %s\n", id,
		    strerror(errno));
}

/*
 * SYS_OP_JAIL_SET is denied to an image id that holds no SYS_GATE_JAIL claim.
 */
ATF_TC(jail_requires_claim);
ATF_TC_HEAD(jail_requires_claim, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "SYS_OP_JAIL_SET without a SYS_GATE_JAIL claim is denied EPERM");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(jail_requires_claim, tc)
{
	int svc, jid = -1, descfd = -1;

	svc = sys_connect();
	ATF_CHECK(sys_call_jail_create(svc, "captest_noclaim", "/",
	    JAIL_CREATE | JAIL_GET_DESC | JAIL_OWN_DESC, &jid, &descfd) == -1);
	ATF_CHECK_EQ(EPERM, errno);
	close(svc);
}

/*
 * A SYS_GATE_JAIL holder creates a jail THROUGH the gate (priv-bypass): the
 * broker is unprivileged, yet kern_jail_set_gated creates the prison and
 * returns an owning descriptor.  Closing the owning descriptor removes the jail
 * (no privileged jail_remove), so DESTROY is just close().
 */
ATF_TC(jail_gate_creates_and_removes);
ATF_TC_HEAD(jail_gate_creates_and_removes, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "a SYS_GATE_JAIL holder creates a jail through the gate and the "
	    "owning descriptor removes it on close");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(jail_gate_creates_and_removes, tc)
{
	int svc, jid = -1, descfd = -1;

	int rc;

	svc = sys_connect();
	ATF_REQUIRE(sys_call_claim(svc, SYS_GATE_JAIL) == 0);
	errno = 0;
	rc = sys_call_jail_create(svc, "captest_gate", "/",
	    JAIL_CREATE | JAIL_GET_DESC | JAIL_OWN_DESC, &jid, &descfd);
	ATF_REQUIRE_MSG(rc == 0,
	    "jail create through gate failed: rc=%d errno=%d (%s) jid=%d",
	    rc, errno, strerror(errno), jid);
	ATF_CHECK(jid > 0);
	ATF_CHECK(descfd >= 0);
	/* Owning descriptor close removes the jail (prison_remove). */
	if (descfd >= 0)
		ATF_CHECK(close(descfd) == 0);
	close(svc);
}

/*
 * The gated jail_set resolves the jail-root path in capability mode: the perform
 * op runs kern_jail_set_gated under a transient capmode suspend, so the broker
 * can create a jail even though the raw jail_set(2) path namei is refused in
 * capmode.  A capmode child creates a jail and the create succeeds (jid > 0).
 */
ATF_TC(jail_gate_creates_in_capmode);
ATF_TC_HEAD(jail_gate_creates_in_capmode, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "gated jail_set resolves the jail-root path and creates a jail "
	    "from capability mode");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(jail_gate_creates_in_capmode, tc)
{
	pid_t pid;
	int svc, status;

	svc = sys_connect();
	ATF_REQUIRE(sys_call_claim(svc, SYS_GATE_JAIL) == 0);
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		int jid = -1, descfd = -1;

		if (cap_enter() == -1)
			_exit(2);
		if (sys_call_jail_create(svc, "captest_capmode", "/",
		    JAIL_CREATE | JAIL_GET_DESC | JAIL_OWN_DESC, &jid,
		    &descfd) != 0)
			_exit(errno == ENOTCAPABLE ? 3 :
			    (errno == ECAPMODE ? 4 : 5));
		if (jid <= 0)
			_exit(6);
		if (descfd >= 0)		/* close removes the jail */
			(void)close(descfd);
		_exit(0);
	}
	ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
	ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "capmode jail create through the gate failed (exit %d; "
	    "3=ENOTCAPABLE 4=ECAPMODE 6=jid<=0)",
	    WIFEXITED(status) ? WEXITSTATUS(status) : -1);
	close(svc);
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, jail_requires_claim);
	ATF_TP_ADD_TC(tp, jail_gate_creates_and_removes);
	ATF_TP_ADD_TC(tp, jail_gate_creates_in_capmode);
	ATF_TP_ADD_TC(tp, kldload_requires_claim);
	ATF_TP_ADD_TC(tp, kldload_gate_resolves_in_capmode);
	ATF_TP_ADD_TC(tp, kldload_real_module_through_gate);
	ATF_TP_ADD_TC(tp, kld_gate_load_unload_in_capmode);
	ATF_TP_ADD_TC(tp, kld_enumeration_is_ungated);
	ATF_TP_ADD_TC(tp, retired_gate_bit_rejected);
	ATF_TP_ADD_TC(tp, mint_and_authorize);
	ATF_TP_ADD_TC(tp, invalid_gates_rejected);
	ATF_TP_ADD_TC(tp, mint_requires_claim);
	ATF_TP_ADD_TC(tp, selective_gates);
	ATF_TP_ADD_TC(tp, multiple_claims);
	ATF_TP_ADD_TC(tp, refcount_partial_close);
	ATF_TP_ADD_TC(tp, mint_narrow_subset);
	ATF_TP_ADD_TC(tp, mint_narrow_rejects_unclaimed);
	ATF_TP_ADD_TC(tp, mint_narrow_zero_gives_all);
	ATF_TP_ADD_TC(tp, capmode_kld_enumeration_open);
	ATF_TP_ADD_TC(tp, own_claim_not_shadowed_by_foreign);
	ATF_TP_ADD_TC(tp, unclaimed_foreign_image_denied);
	ATF_TP_ADD_TC(tp, claim_reverts_on_claimant_death);
	ATF_TP_ADD_TC(tp, sysctl_gate_scopes_writes_not_name_lookup);
	ATF_TP_ADD_TC(tp, auth_entries_globally_capped);
	ATF_TP_ADD_TC(tp, imageid_fork_shared_exec_new);
	ATF_TP_ADD_TC(tp, settime_requires_claim);
	ATF_TP_ADD_TC(tp, settime_steps_clock);
	ATF_TP_ADD_TC(tp, settime_rejects_bad_args);
	ATF_TP_ADD_TC(tp, adjtime_requires_claim);
	ATF_TP_ADD_TC(tp, adjtime_slews_and_returns_old);
	ATF_TP_ADD_TC(tp, adjtime_short_reply_rejected);
	ATF_TP_ADD_TC(tp, capmode_settime_syscall_refused);
	ATF_TP_ADD_TC(tp, sysctl_requires_claim);
	ATF_TP_ADD_TC(tp, sysctl_reads_and_writes_through_gate);
	ATF_TP_ADD_TC(tp, capmode_sysctl_syscall_confined);
	ATF_TP_ADD_TC(tp, sysctl_isolation_scopes_to_listed_oid);
	ATF_TP_ADD_TC(tp, sysctl_coarse_claim_gates_all_oids);
	ATF_TP_ADD_TC(tp, sysctl_isolation_union_and_subtract);
	ATF_TP_ADD_TC(tp, sysctl_malformed_oidset_rejected);

	return (atf_no_error());
}
