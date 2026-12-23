/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * capprotect CP_SF_NOPRIVS as a credential property (global-privileges
 * slice GP2, pins GP2-1, GP2-7 to GP2-10, GP2-12, GP2-17 and GP2-18; the
 * netlink pins GP2-2 to GP2-5, GP2-11 and GP2-13 to GP2-16 are
 * tests/sys/netlink/test_rtnl_noprivs).
 *
 * Before GP2 the restriction was keyed to the shielded process's pid only:
 * a child it forked had no shield and every privilege of its user, so a
 * NOPRIVS process without NOFORK shed the restriction by forking.  It is
 * now also CRED_FLAG_NOPRIVS in the process credential, which children,
 * new images and credential changes inherit.
 *
 * The privilege probe is bind(2) of a reserved TCP port on the loopback
 * address: in_pcbbind_setup() checks PRIV_NETINET_RESERVEDPORT on the
 * binding thread's credential before looking at the port's use, and
 * answers EACCES.
 *
 * Every step runs in a pdfork(2)ed child that writes its results to a
 * shared page; the parent waits with pdwait(2) (no time bound) and makes
 * every check.  Threads are ordered with pipes.
 */

#include <sys/param.h>
#include <sys/event.h>
#include <sys/ioctl.h>
#include <sys/jail.h>
#include <sys/mman.h>
#include <sys/procdesc.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <sys/uio.h>
#include <sys/user.h>
#include <sys/wait.h>

#include <netinet/in.h>

#include <bsm/audit.h>

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <atf-c.h>

#include "mac_capability_ioctl.h"
#include "mac_capability_capprotect_proto.h"
#include "mac_capability_system_proto.h"

/* Reserved ports for the bind probes (below ipport_reservedhigh, 1023). */
#define	PORT_A		80
#define	PORT_B		81

/* A slot a child never reached; never reads as success or as EACCES. */
#define	UNSET		(-1)

struct page {
	int	err[16];
	int	val[16];
};

static struct page *
page_new(void)
{
	struct page *pg;
	size_t i;

	pg = mmap(NULL, sizeof(*pg), PROT_READ | PROT_WRITE,
	    MAP_SHARED | MAP_ANON, -1, 0);
	ATF_REQUIRE(pg != MAP_FAILED);
	for (i = 0; i < nitems(pg->err); i++)
		pg->err[i] = pg->val[i] = UNSET;
	return (pg);
}

/* Child-safe (no ATF calls): connect to a mac_capability service. */
static int
svc_connect(const char *name)
{
	struct mac_capability_connect_args ca;
	int ctl, saved;

	ctl = open("/dev/mac_capability", O_RDWR);
	if (ctl < 0)
		return (-1);
	memset(&ca, 0, sizeof(ca));
	strlcpy(ca.name, name, sizeof(ca.name));
	if (ioctl(ctl, MAC_CAPABILITY_CONNECT, &ca) != 0) {
		saved = errno;
		close(ctl);
		errno = saved;
		return (-1);
	}
	close(ctl);
	return (ca.fd);
}

/*
 * Child-safe: CP_OP_SHIELD (pdfd < 0) or CP_OP_PROTECT of pdfd's process
 * with flags.  0 or the errno.
 */
static int
cp_apply(int pdfd, uint32_t flags)
{
	struct mac_capability_call_args ca;
	struct cp_request req;
	int fd, rc, saved;

	fd = svc_connect("capprotect");
	if (fd < 0)
		return (errno);
	memset(&req, 0, sizeof(req));
	req.op = pdfd < 0 ? CP_OP_SHIELD : CP_OP_PROTECT;
	req.flags = flags;
	memset(&ca, 0, sizeof(ca));
	ca.req = &req;
	ca.req_len = sizeof(req);
	if (pdfd >= 0) {
		ca.req_fds = &pdfd;
		ca.req_nfds = 1;
	}
	rc = ioctl(fd, MAC_CAPABILITY_CALL, &ca);
	saved = errno;
	close(fd);
	return (rc == 0 ? 0 : saved);
}

/* Child-safe: bind a TCP socket to 127.0.0.1:port and close it.  0/errno. */
static int
bind_reserved(int port)
{
	struct sockaddr_in sin;
	int error, s;

	s = socket(AF_INET, SOCK_STREAM, 0);
	if (s < 0)
		return (errno);
	memset(&sin, 0, sizeof(sin));
	sin.sin_len = sizeof(sin);
	sin.sin_family = AF_INET;
	sin.sin_port = htons(port);
	sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	error = bind(s, (struct sockaddr *)&sin, sizeof(sin)) == 0 ? 0 : errno;
	close(s);
	return (error);
}

/* Child-safe: the kinfo credential flags of pid, or -1. */
static int
kinfo_cr_flags(pid_t pid)
{
	struct kinfo_proc kp;
	size_t len;
	int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_PID, pid };

	len = sizeof(kp);
	if (sysctl(mib, nitems(mib), &kp, &len, NULL, 0) != 0 ||
	    len != sizeof(kp))
		return (-1);
	return ((int)kp.ki_cr_flags);
}

/* Child-safe: wait for the process behind pd; its exit code, or -1. */
static int
pd_wait(int pd)
{
	int status;

	if (pdwait(pd, &status, WEXITED, NULL, NULL) != 0)
		return (-1);
	close(pd);
	return (WIFEXITED(status) ? WEXITSTATUS(status) : -1);
}

static void
parent_wait(int pd)
{
	int rc;

	rc = pd_wait(pd);
	ATF_REQUIRE_MSG(rc == 0, "child: exit %d", rc);
}

/* ------------------------------------------------------------ GP2-1 --- */

/* The grandchild: a credential change (crcopy), then the probe. */
static int
gp2_1_grandchild(struct page *pg)
{

	pg->err[4] = setuid(getuid()) == 0 ? 0 : errno;
	pg->err[5] = bind_reserved(PORT_A);
	return (0);
}

static int
gp2_1_child(struct page *pg)
{
	pid_t pid;
	int pd;

	pg->err[2] = bind_reserved(PORT_A);
	pg->val[0] = kinfo_cr_flags(getpid());
	pid = pdfork(&pd, 0);
	if (pid < 0)
		return (11);
	if (pid == 0)
		_exit(gp2_1_grandchild(pg));
	return (pd_wait(pd) == 0 ? 0 : 12);
}

/* The NOPRIVS process (without NOFORK) and its own probe. */
static int
gp2_1_shielded(struct page *pg)
{
	pid_t pid;
	int pd;

	pg->err[0] = cp_apply(-1, CP_SF_NOPRIVS);
	if (pg->err[0] != 0)
		return (0);
	pg->err[1] = bind_reserved(PORT_A);
	pid = pdfork(&pd, 0);
	if (pid < 0)
		return (13);
	if (pid == 0)
		_exit(gp2_1_child(pg));
	return (pd_wait(pd) == 0 ? 0 : 14);
}

ATF_TC(noprivs_inherited_by_fork);
ATF_TC_HEAD(noprivs_inherited_by_fork, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "GP2-1: a NOPRIVS process without NOFORK pdforks; the child and a "
	    "grandchild after setuid(2) are refused a reserved port, and the "
	    "child's kinfo shows KI_CRF_NOPRIVS");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(noprivs_inherited_by_fork, tc)
{
	struct page *pg;
	pid_t pid;
	int pd;

	pg = page_new();
	pid = pdfork(&pd, 0);
	ATF_REQUIRE_MSG(pid >= 0, "pdfork: %s", strerror(errno));
	if (pid == 0)
		_exit(gp2_1_shielded(pg));
	parent_wait(pd);
	ATF_REQUIRE_MSG(pg->err[0] == 0, "CP_SF_NOPRIVS shield: %s",
	    strerror(pg->err[0]));
	ATF_CHECK_MSG(pg->err[1] == EACCES,
	    "shielded process bind :%d: expected EACCES, got %d", PORT_A,
	    pg->err[1]);
	ATF_CHECK_MSG(pg->err[2] == EACCES,
	    "child bind :%d: expected EACCES, got %d", PORT_A, pg->err[2]);
	ATF_CHECK_MSG(pg->val[0] != UNSET && (pg->val[0] & KI_CRF_NOPRIVS) != 0,
	    "child kinfo ki_cr_flags %#x lacks KI_CRF_NOPRIVS", pg->val[0]);
	ATF_CHECK_MSG(pg->err[4] == 0, "grandchild setuid: %s",
	    strerror(pg->err[4]));
	ATF_CHECK_MSG(pg->err[5] == EACCES,
	    "grandchild bind :%d after setuid: expected EACCES, got %d", PORT_A,
	    pg->err[5]);
}

/* ------------------------------------------------------------ GP2-7 --- */

struct gp2_7_thread {
	struct page	*pg;
	int		 go;	/* read end: the parent's release byte */
};

static void *
gp2_7_second_thread(void *arg)
{
	struct gp2_7_thread *t = arg;
	char byte;

	/* Blocked in read(2) while the process is protected. */
	if (read(t->go, &byte, 1) != 1)
		return (NULL);
	t->pg->err[2] = bind_reserved(PORT_B);
	return (NULL);
}

/*
 * The target: a second thread blocked on the release pipe; after the
 * release both threads probe, then a child forked after the protection
 * probes.
 */
static int
gp2_7_target(struct page *pg, int ready, int go)
{
	struct gp2_7_thread t;
	pthread_t thr;
	pid_t pid;
	char byte;
	int pd;

	t.pg = pg;
	t.go = go;
	if (pthread_create(&thr, NULL, gp2_7_second_thread, &t) != 0)
		return (21);
	byte = 'r';
	if (write(ready, &byte, 1) != 1)
		return (22);
	/* The main thread waits for the same release (a second byte). */
	if (read(go, &byte, 1) != 1)
		return (23);
	pg->err[1] = bind_reserved(PORT_A);
	if (pthread_join(thr, NULL) != 0)
		return (24);
	pg->val[0] = kinfo_cr_flags(getpid());
	pid = pdfork(&pd, 0);
	if (pid < 0)
		return (25);
	if (pid == 0)
		_exit(bind_reserved(PORT_A) == EACCES ? 0 : 26);
	pg->err[3] = pd_wait(pd);
	return (0);
}

ATF_TC(noprivs_protect_other_process);
ATF_TC_HEAD(noprivs_protect_other_process, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "GP2-7: CP_OP_PROTECT with CP_SF_NOPRIVS of another process: both "
	    "of its threads and a child it forks afterwards are refused a "
	    "reserved port, and its kinfo shows KI_CRF_NOPRIVS");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(noprivs_protect_other_process, tc)
{
	struct page *pg;
	pid_t pid;
	char byte;
	int go[2], pd, ready[2];

	pg = page_new();
	ATF_REQUIRE(pipe(ready) == 0);
	ATF_REQUIRE(pipe(go) == 0);
	pid = pdfork(&pd, 0);
	ATF_REQUIRE_MSG(pid >= 0, "pdfork: %s", strerror(errno));
	if (pid == 0) {
		close(ready[0]);
		close(go[1]);
		_exit(gp2_7_target(pg, ready[1], go[0]));
	}
	close(ready[1]);
	close(go[0]);
	/* The target's second thread exists (or the target is gone: EOF). */
	ATF_REQUIRE_MSG(read(ready[0], &byte, 1) == 1,
	    "target exited before it was ready");
	pg->err[0] = cp_apply(pd, CP_SF_NOPRIVS);
	/* Release both threads, also after a failed protect: no hang. */
	byte = 'g';
	ATF_REQUIRE(write(go[1], &byte, 1) == 1);
	ATF_REQUIRE(write(go[1], &byte, 1) == 1);
	close(go[1]);
	close(ready[0]);
	parent_wait(pd);
	ATF_REQUIRE_MSG(pg->err[0] == 0, "CP_OP_PROTECT: %s",
	    strerror(pg->err[0]));
	ATF_CHECK_MSG(pg->err[1] == EACCES,
	    "main thread bind :%d: expected EACCES, got %d", PORT_A,
	    pg->err[1]);
	ATF_CHECK_MSG(pg->err[2] == EACCES,
	    "second thread bind :%d: expected EACCES, got %d", PORT_B,
	    pg->err[2]);
	ATF_CHECK_MSG(pg->val[0] != UNSET && (pg->val[0] & KI_CRF_NOPRIVS) != 0,
	    "target kinfo ki_cr_flags %#x lacks KI_CRF_NOPRIVS", pg->val[0]);
	ATF_CHECK_MSG(pg->err[3] == 0,
	    "target's later child was not refused the reserved port (exit %d)",
	    pg->err[3]);
}

/* ------------------------------------------------------------ GP2-8 --- */

#define	GATE_CHECK_OID	"debug.mac_capability.test_gate_check"

/* Child-safe: the reboot gate's decision for this process.  0/errno. */
static int
gate_check_reboot(void)
{
	u_int gate = SYS_GATE_REBOOT;

	return (sysctlbyname(GATE_CHECK_OID, NULL, NULL, &gate,
	    sizeof(gate)) == 0 ? 0 : errno);
}

static int
gp2_8_child(struct page *pg)
{

	pg->err[1] = gate_check_reboot();
	pg->err[2] = cp_apply(-1, CP_SF_NOPRIVS);
	if (pg->err[2] != 0)
		return (0);
	pg->err[3] = gate_check_reboot();
	return (0);
}

ATF_TC(noprivs_owns_no_gate_claim);
ATF_TC_HEAD(noprivs_owns_no_gate_claim, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "GP2-8: a child forked from a SYS_GATE_REBOOT claim owner passes "
	    "the gate's hook until it applies CP_SF_NOPRIVS, then is refused; "
	    "the owner still passes");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(noprivs_owns_no_gate_claim, tc)
{
	struct mac_capability_call_args ca;
	struct sys_request req;
	struct page *pg;
	size_t len;
	pid_t pid;
	int pd, svc;

	len = 0;
	if (sysctlbyname(GATE_CHECK_OID, NULL, &len, NULL, 0) != 0 &&
	    errno == ENOENT)
		atf_tc_skip("DEFERRED_TEST_KERNEL_TIER: needs %s "
		    "(MAC_CAPABILITY_TEST_PERMISSIVE)", GATE_CHECK_OID);
	pg = page_new();
	svc = svc_connect("system");
	ATF_REQUIRE_MSG(svc >= 0, "connect system: %s", strerror(errno));
	memset(&req, 0, sizeof(req));
	req.op = SYS_OP_CLAIM;
	req.gates = SYS_GATE_REBOOT;
	memset(&ca, 0, sizeof(ca));
	ca.req = &req;
	ca.req_len = sizeof(req);
	ATF_REQUIRE_MSG(ioctl(svc, MAC_CAPABILITY_CALL, &ca) == 0,
	    "claim SYS_GATE_REBOOT: %s", strerror(errno));
	pg->err[0] = gate_check_reboot();
	pid = pdfork(&pd, 0);
	ATF_REQUIRE_MSG(pid >= 0, "pdfork: %s", strerror(errno));
	if (pid == 0)
		_exit(gp2_8_child(pg));
	parent_wait(pd);
	pg->err[4] = gate_check_reboot();
	/* Closing the instance releases the claim. */
	close(svc);
	ATF_CHECK_MSG(pg->err[0] == 0, "claim owner refused: %s",
	    strerror(pg->err[0]));
	ATF_CHECK_MSG(pg->err[1] == 0, "forked child refused before NOPRIVS: %s",
	    strerror(pg->err[1]));
	ATF_REQUIRE_MSG(pg->err[2] == 0, "CP_SF_NOPRIVS shield: %s",
	    strerror(pg->err[2]));
	ATF_CHECK_MSG(pg->err[3] == EPERM,
	    "NOPRIVS child: expected EPERM from the reboot gate, got %d",
	    pg->err[3]);
	ATF_CHECK_MSG(pg->err[4] == 0, "claim owner refused after: %s",
	    strerror(pg->err[4]));
}

/* ------------------------------------------------------------ GP2-9 --- */

/*
 * A persistent jail at "/" and an owning descriptor for it; closing the
 * descriptor's last reference (every process holding it exits) removes it.
 */
static int
own_jail(const char *name)
{
	struct iovec iov[8];
	int desc, jid, n;

	desc = -1;
	n = 0;
	iov[n].iov_base = __DECONST(void *, "name");
	iov[n++].iov_len = sizeof("name");
	iov[n].iov_base = __DECONST(void *, name);
	iov[n++].iov_len = strlen(name) + 1;
	iov[n].iov_base = __DECONST(void *, "path");
	iov[n++].iov_len = sizeof("path");
	iov[n].iov_base = __DECONST(void *, "/");
	iov[n++].iov_len = sizeof("/");
	iov[n].iov_base = __DECONST(void *, "persist");
	iov[n++].iov_len = sizeof("persist");
	iov[n].iov_base = NULL;
	iov[n++].iov_len = 0;
	iov[n].iov_base = __DECONST(void *, "desc");
	iov[n++].iov_len = sizeof("desc");
	iov[n].iov_base = &desc;
	iov[n++].iov_len = sizeof(desc);
	jid = jail_set(iov, n, JAIL_CREATE | JAIL_OWN_DESC);
	ATF_REQUIRE_MSG(jid > 0, "jail_set %s: %s", name, strerror(errno));
	ATF_REQUIRE(desc >= 0);
	return (desc);
}

static int
gp2_9_shielded(struct page *pg, int jd)
{
	pid_t pid;
	int pd;

	pg->err[0] = cp_apply(-1, CP_SF_NOPRIVS);
	if (pg->err[0] != 0)
		return (0);
	pg->err[1] = jail_attach_jd(jd) == 0 ? 0 : errno;
	pid = pdfork(&pd, 0);
	if (pid < 0)
		return (31);
	if (pid == 0) {
		pg->err[2] = jail_attach_jd(jd) == 0 ? 0 : errno;
		_exit(0);
	}
	return (pd_wait(pd) == 0 ? 0 : 32);
}

ATF_TC(noprivs_child_foreign_credential);
ATF_TC_HEAD(noprivs_child_foreign_credential, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "GP2-9: a fork child of a NOPRIVS process holding a jail descriptor "
	    "minted by root before NOPRIVS is refused jail_attach_jd(2), whose "
	    "privilege check is made on the minter's credential");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(noprivs_child_foreign_credential, tc)
{
	char name[64];
	struct page *pg;
	pid_t pid;
	int jd, pd;

	snprintf(name, sizeof(name), "cpnp9_%d", (int)getpid());
	jd = own_jail(name);
	pg = page_new();
	pid = pdfork(&pd, 0);
	ATF_REQUIRE_MSG(pid >= 0, "pdfork: %s", strerror(errno));
	if (pid == 0)
		_exit(gp2_9_shielded(pg, jd));
	parent_wait(pd);
	close(jd);
	ATF_REQUIRE_MSG(pg->err[0] == 0, "CP_SF_NOPRIVS shield: %s",
	    strerror(pg->err[0]));
	ATF_CHECK_MSG(pg->err[1] == EPERM,
	    "shielded process jail_attach_jd: expected EPERM, got %d",
	    pg->err[1]);
	ATF_CHECK_MSG(pg->err[2] == EPERM,
	    "fork child jail_attach_jd: expected EPERM, got %d", pg->err[2]);
}

/* ----------------------------------------------------------- GP2-10 --- */

/* An unprivileged uid; it needs no password entry. */
#define	GP2_10_UID	1001

static int
gp2_10_child(const atf_tc_t *tc, int out)
{
	struct mac_capability_call_args ca;
	struct cp_request req;
	char path[MAXPATHLEN];
	int cpfd;

	snprintf(path, sizeof(path), "%s/capprotect_noprivs_ids",
	    atf_tc_get_config_var(tc, "srcdir"));
	/* Connect as root; the call on the instance checks no uid. */
	cpfd = svc_connect("capprotect");
	if (cpfd < 0)
		return (41);
	if (setgroups(0, NULL) != 0 || setgid(GP2_10_UID) != 0 ||
	    setuid(GP2_10_UID) != 0)
		return (42);
	memset(&req, 0, sizeof(req));
	req.op = CP_OP_SHIELD;
	req.flags = CP_SF_NOPRIVS;
	memset(&ca, 0, sizeof(ca));
	ca.req = &req;
	ca.req_len = sizeof(req);
	if (ioctl(cpfd, MAC_CAPABILITY_CALL, &ca) != 0)
		return (43);
	close(cpfd);
	if (dup2(out, STDOUT_FILENO) != STDOUT_FILENO)
		return (44);
	execl(path, path, (char *)NULL);
	return (45);
}

ATF_TC(noprivs_exec_ignores_setuid);
ATF_TC_HEAD(noprivs_exec_ignores_setuid, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "GP2-10: a NOPRIVS uid-1001 process execs a set-user-ID-root "
	    "program, which runs with real, effective and saved uid 1001");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(noprivs_exec_ignores_setuid, tc)
{
	char buf[64];
	unsigned r, e, s;
	ssize_t len, n;
	pid_t pid;
	int fds[2], pd, rc;

	ATF_REQUIRE(pipe(fds) == 0);
	pid = pdfork(&pd, 0);
	ATF_REQUIRE_MSG(pid >= 0, "pdfork: %s", strerror(errno));
	if (pid == 0) {
		close(fds[0]);
		_exit(gp2_10_child(tc, fds[1]));
	}
	close(fds[1]);
	/* The helper's output, up to EOF (its exit closes the pipe). */
	len = 0;
	while ((n = read(fds[0], buf + len, sizeof(buf) - 1 - len)) > 0)
		len += n;
	close(fds[0]);
	buf[len] = '\0';
	rc = pd_wait(pd);
	ATF_REQUIRE_MSG(rc == 0, "child: exit %d (41-45: a setup step)", rc);
	ATF_REQUIRE_MSG(sscanf(buf, "%u %u %u", &r, &e, &s) == 3,
	    "helper printed '%s'", buf);
	ATF_CHECK_MSG(r == GP2_10_UID && e == GP2_10_UID && s == GP2_10_UID,
	    "set-uid helper ran as ruid %u euid %u svuid %u", r, e, s);
}

/* ----------------------------------------------------------- GP2-12 --- */

#define	ACTIVE_SHIELDS_OID	"debug.capprotect.active_shields"

/* Child-safe: the shield count, or -1. */
static int
active_shields(void)
{
	size_t len;
	int n;

	len = sizeof(n);
	if (sysctlbyname(ACTIVE_SHIELDS_OID, &n, &len, NULL, 0) != 0)
		return (-1);
	return (n);
}

/*
 * The child of the NOPRIVS parent: watch the parent's exit (registered
 * before the parent is released), release it, wait for its exit, then
 * check that no shield is left and probe.
 */
static int
gp2_12_child(struct page *pg, pid_t parent, int release)
{
	struct kevent ev;
	char byte;
	int kq;

	kq = kqueue();
	if (kq < 0)
		return (51);
	EV_SET(&ev, parent, EVFILT_PROC, EV_ADD, NOTE_EXIT, 0, NULL);
	if (kevent(kq, &ev, 1, NULL, 0, NULL) != 0)
		return (52);
	byte = 'x';
	if (write(release, &byte, 1) != 1)
		return (53);
	close(release);
	if (kevent(kq, NULL, 0, &ev, 1, NULL) != 1 ||
	    (ev.fflags & NOTE_EXIT) == 0)
		return (54);
	pg->val[0] = active_shields();
	pg->err[1] = bind_reserved(PORT_A);
	return (0);
}

static int
gp2_12_parent(struct page *pg, int done)
{
	pid_t pid, self;
	char byte;
	int release[2];

	pg->err[0] = cp_apply(-1, CP_SF_NOPRIVS);
	if (pg->err[0] != 0)
		return (0);
	if (pipe(release) != 0)
		return (55);
	self = getpid();
	pid = fork();
	if (pid < 0)
		return (56);
	if (pid == 0) {
		close(release[0]);
		pg->err[2] = gp2_12_child(pg, self, release[1]);
		/* done's write end closes at this exit: the test's EOF. */
		_exit(0);
	}
	close(release[1]);
	close(done);
	/* Exit once the child's watch is registered. */
	if (read(release[0], &byte, 1) != 1)
		return (57);
	return (0);
}

ATF_TC(noprivs_child_without_any_shield);
ATF_TC_HEAD(noprivs_child_without_any_shield, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "GP2-12: with no shield left in the system (the NOPRIVS parent "
	    "exited), its child is still refused a reserved port");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(noprivs_child_without_any_shield, tc)
{
	struct page *pg;
	char byte;
	pid_t pid;
	int done[2], n, pd;

	n = active_shields();
	if (n < 0)
		atf_tc_skip("DEFERRED_TEST_KERNEL_TIER: needs %s "
		    "(CAPPROTECT_TEST_ALLOW_TRACED)", ACTIVE_SHIELDS_OID);
	if (n != 0)
		atf_tc_skip("DEFERRED_PLANEOFF_TIER: %d shields exist; the "
		    "no-shield fast path needs a plane-off guest", n);
	pg = page_new();
	ATF_REQUIRE(pipe(done) == 0);
	pid = pdfork(&pd, 0);
	ATF_REQUIRE_MSG(pid >= 0, "pdfork: %s", strerror(errno));
	if (pid == 0) {
		close(done[0]);
		_exit(gp2_12_parent(pg, done[1]));
	}
	close(done[1]);
	parent_wait(pd);
	/* EOF once the grandchild has exited (it holds the last write end). */
	ATF_REQUIRE(read(done[0], &byte, 1) == 0);
	close(done[0]);
	ATF_REQUIRE_MSG(pg->err[0] == 0, "CP_SF_NOPRIVS shield: %s",
	    strerror(pg->err[0]));
	ATF_REQUIRE_MSG(pg->err[2] == 0, "child: setup step %d", pg->err[2]);
	ATF_CHECK_MSG(pg->val[0] == 0,
	    "%d shields exist after the parent's exit", pg->val[0]);
	ATF_CHECK_MSG(pg->err[1] == EACCES,
	    "child bind :%d with no shield left: expected EACCES, got %d",
	    PORT_A, pg->err[1]);
}

/* ------------------------------------------------- GP2-17, GP2-18 --- */

/*
 * CP_OP_PROTECT with CP_SF_NOPRIVS of a process inside execve(2).  The exec
 * chose its credential before the shield came, and replaces the process's
 * with it at its end; a shield that did not wait would be answered with
 * success and lost there.  The test kernel's exec park
 * (debug.capprotect.exec_park) stops the target's exec in between, and
 * tells when a CP_OP_PROTECT waits for it.  Its sleep fails with ENOENT
 * when the park is turned off, which the protecting thread does as soon as
 * its call returns: a kernel that does not wait fails the case and cannot
 * hang it.
 */
#define	EXEC_PARK_OID	"debug.capprotect.exec_park"

/* Write the exec park's knob: 0 or the errno. */
static int
exec_park(int value)
{

	return (sysctlbyname(EXEC_PARK_OID, NULL, NULL, &value,
	    sizeof(value)) == 0 ? 0 : errno);
}

struct protect_thread {
	int	pd;		/* the target */
	int	error;		/* the CP_OP_PROTECT's answer */
	int	off_error;
};

static void *
protect_during_exec(void *arg)
{
	struct protect_thread *pt = arg;

	pt->error = cp_apply(pt->pd, CP_SF_NOPRIVS);
	pt->off_error = exec_park(0);
	return (NULL);
}

static void
protect_signal(int sig __unused)
{
}

/* The target: wait for the word, then exec the set-user-ID program. */
static int
exec_target(const atf_tc_t *tc, int in, int out)
{
	char path[MAXPATHLEN];
	char byte;

	snprintf(path, sizeof(path), "%s/capprotect_noprivs_ids",
	    atf_tc_get_config_var(tc, "srcdir"));
	if (setgroups(0, NULL) != 0 || setgid(GP2_10_UID) != 0 ||
	    setuid(GP2_10_UID) != 0)
		return (61);
	if (dup2(in, STDIN_FILENO) != STDIN_FILENO ||
	    dup2(out, STDOUT_FILENO) != STDOUT_FILENO)
		return (62);
	if (read(STDIN_FILENO, &byte, 1) != 1)
		return (63);
	execl(path, path, "hold", (char *)NULL);
	return (64);
}

static void
protect_exec_case(const atf_tc_t *tc, bool interrupt)
{
	struct protect_thread pt;
	struct sigaction sa;
	pthread_t thr;
	char buf[64];
	unsigned r, e, s;
	ssize_t len, n;
	size_t vlen;
	pid_t pid;
	int error, flags, in[2], out[2], pd, value;

	vlen = sizeof(value);
	if (sysctlbyname(EXEC_PARK_OID, &value, &vlen, NULL, 0) != 0)
		atf_tc_skip("DEFERRED_TEST_KERNEL_TIER: needs %s "
		    "(CAPPROTECT_TEST_ALLOW_TRACED)", EXEC_PARK_OID);
	if (interrupt) {
		/* SA_RESTART: the call reports EINTR all the same. */
		memset(&sa, 0, sizeof(sa));
		sa.sa_handler = protect_signal;
		sa.sa_flags = SA_RESTART;
		ATF_REQUIRE(sigaction(SIGUSR1, &sa, NULL) == 0);
	}
	ATF_REQUIRE(pipe2(in, O_CLOEXEC) == 0);
	ATF_REQUIRE(pipe2(out, O_CLOEXEC) == 0);
	pid = pdfork(&pd, 0);
	ATF_REQUIRE_MSG(pid >= 0, "pdfork: %s", strerror(errno));
	if (pid == 0) {
		close(in[1]);
		close(out[0]);
		_exit(exec_target(tc, in[0], out[1]));
	}
	close(in[0]);
	close(out[1]);

	error = exec_park(pid);
	ATF_REQUIRE_MSG(error == 0, "arm the park: %s", strerror(error));
	ATF_REQUIRE(write(in[1], "x", 1) == 1);
	error = exec_park(-1);
	ATF_REQUIRE_MSG(error == 0, "wait for the parked exec: %s",
	    strerror(error));

	memset(&pt, 0, sizeof(pt));
	pt.pd = pd;
	ATF_REQUIRE_EQ(0, pthread_create(&thr, NULL, protect_during_exec,
	    &pt));
	error = exec_park(-2);
	if (error == 0) {
		if (interrupt)
			ATF_REQUIRE_EQ(0, pthread_kill(thr, SIGUSR1));
		else
			ATF_REQUIRE_EQ(0, exec_park(0));
	}
	ATF_REQUIRE_EQ(0, pthread_join(thr, NULL));
	ATF_REQUIRE_EQ(0, pt.off_error);
	ATF_CHECK_MSG(error == 0, "CP_OP_PROTECT answered %d without waiting "
	    "for the target's exec (%s)", pt.error, strerror(error));

	/* The new image's line: its exec has ended. */
	len = 0;
	while (len < (ssize_t)sizeof(buf) - 1 &&
	    (n = read(out[0], buf + len, 1)) == 1)
		if (buf[len++] == '\n')
			break;
	buf[len] = '\0';
	/*
	 * Its ids are not checked: a set-user-ID exec that began before the
	 * shield keeps what it gained, as one that ended before it does.
	 */
	ATF_REQUIRE_MSG(sscanf(buf, "%u %u %u", &r, &e, &s) == 3,
	    "the image printed '%s'", buf);
	flags = kinfo_cr_flags(pid);
	ATF_REQUIRE_MSG(flags != -1, "kern.proc.pid: %s", strerror(errno));
	if (interrupt) {
		ATF_CHECK_MSG(pt.error == EINTR, "interrupted CP_OP_PROTECT: "
		    "expected EINTR, got %d", pt.error);
		ATF_CHECK_MSG((flags & KI_CRF_NOPRIVS) == 0, "an interrupted "
		    "CP_OP_PROTECT marked the target (%#x)", flags);
	} else {
		ATF_CHECK_MSG(pt.error == 0, "CP_OP_PROTECT: %s",
		    strerror(pt.error));
		ATF_CHECK_MSG((flags & KI_CRF_NOPRIVS) != 0, "the target's "
		    "exec dropped CP_SF_NOPRIVS (%#x)", flags);
	}
	close(in[1]);
	close(out[0]);
	parent_wait(pd);
}

ATF_TC(noprivs_protect_during_exec);
ATF_TC_HEAD(noprivs_protect_during_exec, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "GP2-17: CP_OP_PROTECT with NOPRIVS of a process inside execve(2) "
	    "waits for the exec, and the new image is restricted");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(noprivs_protect_during_exec, tc)
{

	protect_exec_case(tc, false);
}

ATF_TC(noprivs_protect_during_exec_signal);
ATF_TC_HEAD(noprivs_protect_during_exec_signal, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "GP2-18: a signal ends CP_OP_PROTECT's wait for the target's exec "
	    "with EINTR, and the target is not restricted");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(noprivs_protect_during_exec_signal, tc)
{

	protect_exec_case(tc, true);
}

/*
 * auditon(A_SETPMASK) of a process inside execve(2) has the same shape: it
 * replaces the process's credential, which the exec works from without a
 * reference and replaces at its end.  A set-user-ID exec builds its new
 * credential from the old one, so a mask set in between was lost (and the old
 * credential freed under the exec).  The call now waits for the exec, through
 * the same execve_block_sig() as CP_OP_PROTECT, so the exec park tells when it
 * waits.
 */
#define	SETPMASK_SUCCESS	0x00012345u
#define	SETPMASK_FAILURE	0x00006789u

struct setpmask_thread {
	pid_t	pid;
	int	error;		/* auditon(A_SETPMASK)'s errno, or 0 */
	int	off_error;
};

static void *
setpmask_during_exec(void *arg)
{
	struct setpmask_thread *st = arg;
	struct auditpinfo api;

	memset(&api, 0, sizeof(api));
	api.ap_pid = st->pid;
	api.ap_mask.am_success = SETPMASK_SUCCESS;
	api.ap_mask.am_failure = SETPMASK_FAILURE;
	st->error = auditon(A_SETPMASK, &api, sizeof(api)) == 0 ? 0 : errno;
	st->off_error = exec_park(0);
	return (NULL);
}

static void
setpmask_exec_case(const atf_tc_t *tc, bool interrupt)
{
	struct setpmask_thread st;
	struct auditpinfo api;
	struct sigaction sa;
	pthread_t thr;
	char buf[64];
	ssize_t len, n;
	size_t vlen;
	pid_t pid;
	int error, in[2], out[2], pd, value;
	bool masked;

	vlen = sizeof(value);
	if (sysctlbyname(EXEC_PARK_OID, &value, &vlen, NULL, 0) != 0)
		atf_tc_skip("DEFERRED_TEST_KERNEL_TIER: needs %s "
		    "(CAPPROTECT_TEST_ALLOW_TRACED)", EXEC_PARK_OID);
	if (interrupt) {
		/* No SA_RESTART: the wait ends with EINTR. */
		memset(&sa, 0, sizeof(sa));
		sa.sa_handler = protect_signal;
		ATF_REQUIRE(sigaction(SIGUSR1, &sa, NULL) == 0);
	}
	ATF_REQUIRE(pipe2(in, O_CLOEXEC) == 0);
	ATF_REQUIRE(pipe2(out, O_CLOEXEC) == 0);
	pid = pdfork(&pd, 0);
	ATF_REQUIRE_MSG(pid >= 0, "pdfork: %s", strerror(errno));
	if (pid == 0) {
		close(in[1]);
		close(out[0]);
		_exit(exec_target(tc, in[0], out[1]));
	}
	close(in[0]);
	close(out[1]);

	error = exec_park(pid);
	ATF_REQUIRE_MSG(error == 0, "arm the park: %s", strerror(error));
	ATF_REQUIRE(write(in[1], "x", 1) == 1);
	error = exec_park(-1);
	ATF_REQUIRE_MSG(error == 0, "wait for the parked exec: %s",
	    strerror(error));

	memset(&st, 0, sizeof(st));
	st.pid = pid;
	ATF_REQUIRE_EQ(0, pthread_create(&thr, NULL, setpmask_during_exec,
	    &st));
	error = exec_park(-2);
	if (error == 0) {
		if (interrupt)
			ATF_REQUIRE_EQ(0, pthread_kill(thr, SIGUSR1));
		else
			ATF_REQUIRE_EQ(0, exec_park(0));
	}
	ATF_REQUIRE_EQ(0, pthread_join(thr, NULL));
	ATF_REQUIRE_EQ(0, st.off_error);
	ATF_CHECK_MSG(error == 0, "A_SETPMASK answered %d without waiting "
	    "for the target's exec (%s)", st.error, strerror(error));

	/* The new image's line: its exec has ended. */
	len = 0;
	while (len < (ssize_t)sizeof(buf) - 1 &&
	    (n = read(out[0], buf + len, 1)) == 1)
		if (buf[len++] == '\n')
			break;
	buf[len] = '\0';
	ATF_REQUIRE_MSG(len > 0, "the image printed nothing");

	memset(&api, 0, sizeof(api));
	api.ap_pid = pid;
	ATF_REQUIRE_MSG(auditon(A_GETPINFO, &api, sizeof(api)) == 0,
	    "A_GETPINFO: %s", strerror(errno));
	masked = api.ap_mask.am_success == SETPMASK_SUCCESS &&
	    api.ap_mask.am_failure == SETPMASK_FAILURE;
	if (interrupt) {
		ATF_CHECK_MSG(st.error == EINTR, "interrupted A_SETPMASK: "
		    "expected EINTR, got %d", st.error);
		ATF_CHECK_MSG(!masked, "an interrupted A_SETPMASK set the mask");
	} else {
		ATF_CHECK_MSG(st.error == 0, "A_SETPMASK: %s",
		    strerror(st.error));
		ATF_CHECK_MSG(masked, "the target's exec dropped the mask "
		    "(%#x/%#x)", api.ap_mask.am_success,
		    api.ap_mask.am_failure);
	}
	close(in[1]);
	close(out[0]);
	parent_wait(pd);
}

ATF_TC(auditon_setpmask_during_exec);
ATF_TC_HEAD(auditon_setpmask_during_exec, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "auditon(A_SETPMASK) of a process inside a set-user-ID execve(2) "
	    "waits for the exec, and the new image keeps the mask");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(auditon_setpmask_during_exec, tc)
{

	setpmask_exec_case(tc, false);
}

ATF_TC(auditon_setpmask_during_exec_signal);
ATF_TC_HEAD(auditon_setpmask_during_exec_signal, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "a signal ends auditon(A_SETPMASK)'s wait for the target's exec "
	    "with EINTR, and the mask is not set");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(auditon_setpmask_during_exec_signal, tc)
{

	setpmask_exec_case(tc, true);
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, noprivs_inherited_by_fork);
	ATF_TP_ADD_TC(tp, noprivs_protect_other_process);
	ATF_TP_ADD_TC(tp, noprivs_owns_no_gate_claim);
	ATF_TP_ADD_TC(tp, noprivs_child_foreign_credential);
	ATF_TP_ADD_TC(tp, noprivs_exec_ignores_setuid);
	ATF_TP_ADD_TC(tp, noprivs_child_without_any_shield);
	ATF_TP_ADD_TC(tp, noprivs_protect_during_exec);
	ATF_TP_ADD_TC(tp, noprivs_protect_during_exec_signal);
	ATF_TP_ADD_TC(tp, auditon_setpmask_during_exec);
	ATF_TP_ADD_TC(tp, auditon_setpmask_during_exec_signal);
	return (atf_no_error());
}
