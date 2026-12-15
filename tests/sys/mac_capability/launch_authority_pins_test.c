/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * Launch authority pins (launch-authority-reshape.md rev 1.2, sections 1
 * and 3).  LA0 pinned on dev what the authority objects did; LA1 replaced
 * cap_process(2) ops 10-15, 17-21 and 23-26 by the auth_*(2) system calls,
 * the issuer and grant descriptor types, and the one-step immutable mint,
 * and deleted the lease and the invocation check.  Each row is marked with
 * what LA1 did to it, or with the later slice that owns it:
 *
 *   kept by LA1                the property survives the reshape unchanged
 *   rewritten by LA1           the mint shape or an answer changed in LA1
 *                              (section 1.2, or the stated change 1.7)
 *   new in LA1                 an auth_*(2) answer LA0 had no op for
 *   deleted by LA2             image-less grants go with the wire identity
 *   rewritten by LA2 (stamp)   identity on the wire becomes the audit token
 *   rewritten by LA3 (binding) bindings become channel properties
 *
 * LA0's lease cases (lease_deadline_revokes, lease_last_close_revokes) are
 * deleted with the lease (section 1.5): it had no shipped creator.
 *
 * The cases need a test issuer (auth_issuer(2) off PID 1): the stack tier,
 * GENERIC-TEST booted with kern.mac_capability.test_issuer=1 (vm-provider.sh
 * STACK_TIER=1 KERNEL_TIER=test PLANE_OFF=1).  Elsewhere they skip as
 * DEFERRED_STACK_TIER; on the stack tier itself an issuer that cannot be
 * created is a failure.  The SwitchBoard-level pins of the same design
 * rows (a unit's lookups, the end it is handed) are
 * usr.sbin/switchboard/tests/launch_authority_stack_test and
 * subset_stack_test; the Core role's effect is cap_exclusion_test.  The
 * other kernel consumer of the grant, the pinned-image predicate
 * cap_authority_runs_pinned_image() read by the mac_ntpd clock delegation
 * (mac_capability_system.c sys_clock_delegated()), is pinned with the
 * mac_ntpd tests, not here (design section 6.3).
 *
 * A grant descriptor crosses one fork (CAP_CLOFORK_ONCE): every case mints
 * the grant a child installs right before forking that child, and forks
 * nothing in between.  Waits are on events only: a child's exit, a pipe's
 * end of file, a message on a channel (MAC_CAPABILITY_RECV_F_WAIT).  The
 * images the grants pin are copies of launch_authority_helper in the work
 * directory, which must not be on a nosuid mount: exec selects no
 * authority there (kept behaviour, design section 6.6), so the pins check
 * the mount first.
 */

#include <sys/param.h>
#include <sys/cap_authority.h>
#include <sys/capsicum.h>
#include <sys/channel.h>
#include <sys/event.h>
#include <sys/filio.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/procctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <sys/procdesc.h>

#include <atf-c.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <libutil.h>
#include <limits.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "channel.h"
#include "mac_capability_ioctl.h"
#include "mac_capability_system_proto.h"
#include "launch_authority.h"

extern char **environ;

#define	HELPER		"launch_authority_helper"
#define	PINNED_IMAGE	"pinned-image"
#define	OTHER_IMAGE	"other-image"

#define	ERRNO_OF(rv)	((rv) == -1 ? errno : 0)

/*
 * A pinned answer.  The message names the row, so a run of these pins on a
 * later kernel lists every changed answer.  Each errno gets its own text
 * (strerror(3) returns one static buffer).
 */
#define	ROW(what, got, want) do {					\
	int got_ = (int)(got), want_ = (int)(want);			\
	char gots_[NL_TEXTMAX], wants_[NL_TEXTMAX];			\
									\
	(void)strlcpy(gots_, "-", sizeof(gots_));			\
	(void)strlcpy(wants_, "-", sizeof(wants_));			\
	if (got_ > 0)							\
		(void)strerror_r(got_, gots_, sizeof(gots_));		\
	if (want_ > 0)							\
		(void)strerror_r(want_, wants_, sizeof(wants_));	\
	ATF_CHECK_EQ_MSG(want_, got_, "%s: got %d (%s), pinned %d (%s)",	\
	    (what), got_, gots_, want_, wants_);			\
} while (0)

/* The CAP_AUTH_BIND* operations stay on cap_process(2) until LA3. */
static int
bind_op(int cmd, int issuer, void *data)
{

	return (syscall(SYS_cap_process, cmd, issuer, 0, data));
}

/*
 * The issuer a case may use.  Off the stack tier a DEFERRED_STACK_TIER
 * skip; on it (kyua config stack_tier=1, as the capd harness reads it) an
 * issuer that cannot be created fails the case.
 */
static int
require_issuer(const atf_tc_t *tc)
{
	size_t len;
	int enabled, fd;
	bool stack_tier;

	stack_tier = strcmp(atf_tc_get_config_var_wd(tc, "stack_tier", "0"),
	    "1") == 0;
	len = sizeof(enabled);
	if (sysctlbyname("kern.mac_capability.test_issuer", &enabled, &len,
	    NULL, 0) != 0 || enabled != 1) {
		if (stack_tier)
			atf_tc_fail("the stack tier has no test issuer switch "
			    "(kern.mac_capability.test_issuer=1)");
		atf_tc_skip("DEFERRED_STACK_TIER: no test issuer: needs "
		    "GENERIC-TEST with kern.mac_capability.test_issuer=1, boot "
		    "not anchored (vm-provider.sh STACK_TIER=1 KERNEL_TIER=test "
		    "PLANE_OFF=1)");
	}
	fd = auth_issuer(0);
	if (fd == -1) {
		if (stack_tier)
			atf_tc_fail("the stack tier has no test issuer: "
			    "auth_issuer: %s", strerror(errno));
		atf_tc_skip("DEFERRED_STACK_TIER: no test issuer: "
		    "auth_issuer: %s (boot anchored?)", strerror(errno));
	}
	return (fd);
}

/* A spec of mode and role pinning image (none when image < 0). */
static struct launch_grant_spec
spec_of(uint32_t mode, uint32_t role, int image)
{
	struct launch_grant_spec spec;

	memset(&spec, 0, sizeof(spec));
	spec.version = LAUNCH_GRANT_VERSION;
	spec.mode = mode;
	spec.role = role;
	if (image >= 0) {
		spec.nimages = 1;
		spec.image_fds[0] = image;
	}
	return (spec);
}

/* auth_grant(2): 0 or its errno; the descriptor in *fd (-1 on error). */
static int
mint(int issuer, const struct launch_grant_spec *spec, int *fd)
{

	*fd = auth_grant(issuer, spec);
	return (ERRNO_OF(*fd));
}

/* auth_grant(2) of spec, which must succeed. */
static int
mint_ok(int issuer, const struct launch_grant_spec *spec)
{
	int fd;

	fd = auth_grant(issuer, spec);
	ATF_REQUIRE_MSG(fd >= 0, "auth_grant: %s", strerror(errno));
	return (fd);
}

/* A single-use grant pinning the image open on image, no role. */
static int
pinned_grant(int issuer, int image)
{
	struct launch_grant_spec spec = spec_of(LG_SINGLE_USE, 0, image);

	return (mint_ok(issuer, &spec));
}

/* A single-use grant that pins no image (deleted by LA2). */
static int
imageless_grant(int issuer)
{
	struct launch_grant_spec spec = spec_of(LG_SINGLE_USE, 0, -1);

	return (mint_ok(issuer, &spec));
}

/* The refusal of spec, with no descriptor left behind. */
static int
mint_refused(int issuer, const struct launch_grant_spec *spec)
{
	int error, fd;

	error = mint(issuer, spec, &fd);
	if (fd >= 0)
		(void)close(fd);
	return (error);
}

static struct launch_grant_info
grant_info(int grant)
{
	struct launch_grant_info info;

	memset(&info, 0, sizeof(info));
	ATF_REQUIRE_MSG(auth_grant_info(grant, &info) == 0,
	    "auth_grant_info: %s", strerror(errno));
	return (info);
}

/* auth_self(2) into info (zeroed when there is no grant): 0 or errno. */
static int
self_info(struct launch_grant_info *info)
{

	memset(info, 0, sizeof(*info));
	return (ERRNO_OF(auth_self(info)));
}

/*
 * A copy of the helper at ./name, mode 0755; its path in path.  The work
 * directory's mount must not be nosuid: exec_image_vnode.c selects no
 * authority for an image on such a mount, and the pins would fail with no
 * hint.
 */
static void
copy_image(const atf_tc_t *tc, const char *name, char *path, size_t len)
{
	struct statfs sfs;
	char src[MAXPATHLEN], buf[65536];
	ssize_t n;
	int in, out;

	ATF_REQUIRE_MSG(statfs(".", &sfs) == 0, "statfs: %s", strerror(errno));
	ATF_REQUIRE_MSG((sfs.f_flags & MNT_NOSUID) == 0,
	    "the work directory is on a nosuid mount (%s on %s): exec selects "
	    "no authority for an image there; run from a mount without "
	    "nosuid", sfs.f_fstypename, sfs.f_mntonname);
	snprintf(src, sizeof(src), "%s/%s", atf_tc_get_config_var(tc,
	    "srcdir"), HELPER);
	in = open(src, O_RDONLY);
	ATF_REQUIRE_MSG(in >= 0, "%s: %s", src, strerror(errno));
	out = open(name, O_WRONLY | O_CREAT | O_EXCL, 0755);
	ATF_REQUIRE_MSG(out >= 0, "%s: %s", name, strerror(errno));
	while ((n = read(in, buf, sizeof(buf))) > 0)
		ATF_REQUIRE(write(out, buf, n) == n);
	ATF_REQUIRE(n == 0);
	ATF_REQUIRE(close(in) == 0 && close(out) == 0);
	ATF_REQUIRE(getcwd(path, len) != NULL);
	ATF_REQUIRE(strlcat(path, "/", len) < len);
	ATF_REQUIRE(strlcat(path, name, len) < len);
}

static int
open_image(const char *path)
{
	int fd;

	fd = open(path, O_RDONLY);
	ATF_REQUIRE_MSG(fd >= 0, "%s: %s", path, strerror(errno));
	return (fd);
}

/* GETINFO: the endpoint's binding check comes before anything. */
static int
probe(int fd)
{
	struct mac_capability_info_args info;

	memset(&info, 0, sizeof(info));
	return (ERRNO_OF(ioctl(fd, MAC_CAPABILITY_GETINFO, &info)));
}

/* One byte on a channel end, carrying the descriptors in fds. */
static int
send_fds(int fd, const int *fds, unsigned nfds)
{
	struct mac_capability_sendmsg_args sa;
	char byte = 'a';

	memset(&sa, 0, sizeof(sa));
	sa.payload = &byte;
	sa.payload_len = 1;
	sa.fds = fds;
	sa.nfds = nfds;
	return (ERRNO_OF(ioctl(fd, MAC_CAPABILITY_SENDMSG, &sa)));
}

static int
send_byte(int fd)
{

	return (send_fds(fd, NULL, 0));
}

/* Receive one message with its stamps, waiting for it. */
static int
recv_v3(int fd, struct mac_capability_recvmsg_v3_args *rx, void *buf,
    size_t len)
{

	memset(rx, 0, sizeof(*rx));
	rx->message.payload = buf;
	rx->message.payload_len = len;
	rx->message.flags = MAC_CAPABILITY_RECV_F_WAIT;
	rx->message._reserved[0] = MAC_CAPABILITY_RECV_WAIT_FOREVER;
	return (ERRNO_OF(ioctl(fd, MAC_CAPABILITY_RECVMSG_V3, rx)));
}

static void
channel_pair(int pair[2])
{

	ATF_REQUIRE_MSG(mac_capability_channel_create(pair) == 0,
	    "channel pair: %s", strerror(errno));
}

static void
read_all(int fd, void *buf, size_t len)
{
	char *p = buf;
	ssize_t n;

	while (len > 0) {
		n = read(fd, p, len);
		ATF_REQUIRE_MSG(n > 0, "read: %s", n == 0 ? "end of file" :
		    strerror(errno));
		p += n;
		len -= (size_t)n;
	}
}

static void
write_all(int fd, const void *buf, size_t len)
{
	const char *p = buf;
	ssize_t n;

	while (len > 0) {
		n = write(fd, p, len);
		ATF_REQUIRE_MSG(n > 0, "write: %s", strerror(errno));
		p += n;
		len -= (size_t)n;
	}
}

static void
read_report(int fd, struct la_report *r)
{

	read_all(fd, r, sizeof(*r));
}

static void
wait_exit(pid_t pid, int want)
{
	int status;

	ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
	ATF_REQUIRE_MSG(WIFEXITED(status), "pid %d status %#x", (int)pid,
	    status);
	ATF_REQUIRE_EQ_MSG(want, WEXITSTATUS(status), "pid %d exited %d",
	    (int)pid, WEXITSTATUS(status));
}

static char *
fdstr(int fd)
{
	static char bufs[8][16];
	static unsigned next;
	char *s = bufs[next++ % nitems(bufs)];

	snprintf(s, sizeof(bufs[0]), "%d", fd);
	return (s);
}

/* Run fn in a child; its exit status is fn's return. */
static pid_t
spawn(int (*fn)(void *), void *arg)
{
	pid_t pid;

	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0)
		_exit(fn(arg));
	return (pid);
}

/* fn(arg) in a fork child: its int answer, written back over a pipe. */
static int
in_child(int (*fn)(int), int arg)
{
	pid_t pid;
	int p[2], v;

	ATF_REQUIRE(pipe(p) == 0);
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		v = fn(arg);
		_exit(write(p[1], &v, sizeof(v)) == (ssize_t)sizeof(v) ? 0 :
		    LA_HELPER_BROKEN);
	}
	read_all(p[0], &v, sizeof(v));
	wait_exit(pid, 0);
	(void)close(p[0]);
	(void)close(p[1]);
	return (v);
}

/*
 * Send fd to a fresh child over a UNIX socket; the child's answer, or the
 * sender's sendmsg(2) errno plus 1000 when the descriptor could not be
 * sent (the child then answers nothing).
 */
static int
sibling_with_fd(int fd, int (*fn)(int))
{
	char cbuf[CMSG_SPACE(sizeof(int))], byte = 'x';
	struct cmsghdr *cmsg;
	struct msghdr msg;
	struct iovec iov;
	pid_t pid;
	int error, got, sp[2], v;

	ATF_REQUIRE(socketpair(PF_UNIX, SOCK_STREAM, 0, sp) == 0);
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		(void)close(sp[0]);
		memset(&msg, 0, sizeof(msg));
		memset(cbuf, 0, sizeof(cbuf));
		iov.iov_base = &byte;
		iov.iov_len = 1;
		msg.msg_iov = &iov;
		msg.msg_iovlen = 1;
		msg.msg_control = cbuf;
		msg.msg_controllen = sizeof(cbuf);
		if (recvmsg(sp[1], &msg, 0) != 1)
			_exit(0);	/* the sender gave up */
		cmsg = CMSG_FIRSTHDR(&msg);
		if (cmsg == NULL || cmsg->cmsg_type != SCM_RIGHTS)
			_exit(LA_HELPER_BROKEN);
		memcpy(&got, CMSG_DATA(cmsg), sizeof(got));
		v = fn(got);
		_exit(write(sp[1], &v, sizeof(v)) == (ssize_t)sizeof(v) ? 0 :
		    LA_HELPER_BROKEN);
	}
	(void)close(sp[1]);
	memset(&msg, 0, sizeof(msg));
	memset(cbuf, 0, sizeof(cbuf));
	iov.iov_base = &byte;
	iov.iov_len = 1;
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	msg.msg_control = cbuf;
	msg.msg_controllen = sizeof(cbuf);
	cmsg = CMSG_FIRSTHDR(&msg);
	cmsg->cmsg_level = SOL_SOCKET;
	cmsg->cmsg_type = SCM_RIGHTS;
	cmsg->cmsg_len = CMSG_LEN(sizeof(int));
	memcpy(CMSG_DATA(cmsg), &fd, sizeof(int));
	error = ERRNO_OF(sendmsg(sp[0], &msg, 0));
	if (error != 0) {
		(void)close(sp[0]);	/* the child's recvmsg sees the end */
		wait_exit(pid, 0);
		return (1000 + error);
	}
	read_all(sp[0], &v, sizeof(v));
	wait_exit(pid, 0);
	(void)close(sp[0]);
	return (v);
}

static int
sibling_probe(int fd)
{

	return (sibling_with_fd(fd, probe));
}

/* auth_install(2) here; its errno, with 1000 added when valid after. */
static int
install_here(int fd)
{
	struct launch_grant_info info;
	int error;

	error = ERRNO_OF(auth_install(fd));
	if (self_info(&info) != 0 && error == 0)
		return (LA_HELPER_BROKEN);
	return (error + (info.valid ? 1000 : 0));
}

/* fcntl(F_GETFD) here: 0 when the descriptor is open, else errno. */
static int
fd_open_here(int fd)
{

	return (fcntl(fd, F_GETFD) == -1 ? errno : 0);
}

/* fd_open_here(fd) in a fork child of a fork child. */
static int
fd_open_in_grandchild(int fd)
{

	return (in_child(fd_open_here, fd));
}

/*
 * A child that installs the grant, reports once, and with first set
 * executes it as "bound" (announce, gate, chan passed on; next after).
 * With pregate >= 0 the child waits for one byte on it before it installs,
 * so that the test can act in between without forking another child
 * first.  With pdeathsig the child sets SIGUSR1 as its parent death signal
 * before the exec.  Without first, the child exits after its report.
 */
struct exec_arg {
	int		 token;
	int		 report;
	int		 pregate;	/* -1 for none */
	int		 announce;	/* -1 for none */
	int		 gate;		/* -1 for none */
	int		 chan;		/* a channel end to probe, or -1 */
	const char	*first;		/* image to execute, or NULL */
	const char	*next;		/* image it executes next, or "-" */
	bool		 pdeathsig;
};

static int
install_then_exec(void *varg)
{
	struct exec_arg *a = varg;
	struct la_report r;
	char byte;
	int sig;

	if (a->pregate >= 0 && read(a->pregate, &byte, 1) != 1)
		return (LA_HELPER_BROKEN);
	memset(&r, 0, sizeof(r));
	r.install = ERRNO_OF(auth_install(a->token));
	r.self = self_info(&r.info);
	r.pid = getpid();
	r.issetugid = issetugid();
	r.probe = a->chan >= 0 ? probe(a->chan) : LA_NA;
	r.child_probe = r.cleared_probe = r.send = r.dq_open = LA_NA;
	r.pdeathsig = LA_NA;
	if (write(a->report, &r, sizeof(r)) != (ssize_t)sizeof(r))
		return (LA_HELPER_BROKEN);
	if (a->first == NULL)
		return (0);
	if (fcntl(a->report, F_SETFD, 0) != 0 ||
	    (a->chan >= 0 && fcntl(a->chan, F_SETFD, 0) != 0) ||
	    (a->announce >= 0 && fcntl(a->announce, F_SETFD, 0) != 0) ||
	    (a->gate >= 0 && fcntl(a->gate, F_SETFD, 0) != 0))
		return (LA_HELPER_BROKEN);
	if (a->pdeathsig) {
		sig = SIGUSR1;
		if (procctl(P_PID, 0, PROC_PDEATHSIG_CTL, &sig) == -1)
			return (LA_HELPER_BROKEN);
	}
	execl(a->first, HELPER, "bound", fdstr(a->report), fdstr(a->announce),
	    fdstr(a->gate), fdstr(a->chan), a->next, (char *)NULL);
	return (LA_HELPER_BROKEN);
}

static void
exec_arg_init(struct exec_arg *a, int token, int report)
{

	memset(a, 0, sizeof(*a));
	a->token = token;
	a->report = report;
	a->pregate = a->announce = a->gate = a->chan = -1;
	a->first = NULL;
	a->next = "-";
}

/* The kinfo_file type of this process's descriptor fd, or -1. */
static int
kinfo_type(int fd)
{
	struct kinfo_file *files;
	int n, type;

	files = kinfo_getfile(getpid(), &n);
	ATF_REQUIRE_MSG(files != NULL, "kinfo_getfile: %s", strerror(errno));
	type = -1;
	for (int i = 0; i < n; i++)
		if (files[i].kf_fd == fd)
			type = files[i].kf_type;
	free(files);
	return (type);
}

/* ----------------------------------------------------------------
 * 1. Mint
 * ---------------------------------------------------------------- */

/*
 * LA0 pin mint_constrain_once, rewritten by LA1 (section 1.2): the
 * three-step mint (ISSUE, CONSTRAIN, REGISTER_APP) on a mutable object is
 * one auth_grant(2) of an immutable grant, with the same outcomes kept: one
 * image per role, no registration of a role grant, roles combine.  There is
 * no operation that changes a grant, so LA0's "second constrain is
 * EALREADY" has no counterpart; a second mint is another grant.  New in
 * LA1: auth_grant_info(2) reports the mode and the role (TOKEN_INFO showed
 * neither).
 */
ATF_TC(mint_one_step);
ATF_TC_HEAD(mint_one_step, tc)
{
	atf_tc_set_md_var(tc, "descr", "auth_grant mints a single-use grant "
	    "with a role on one image and reports it; a second mint is a new "
	    "grant; a role needs exactly one image; a registered grant needs "
	    "one image and no role, is refused a second time for the same "
	    "image (EEXIST) and cannot be installed (EINVAL)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(mint_one_step, tc)
{
	struct launch_grant_spec spec;
	struct launch_grant_info info, info2;
	char pinned[MAXPATHLEN], other[MAXPATHLEN];
	int image, image2, issuer, g, g2, reg;

	issuer = require_issuer(tc);
	copy_image(tc, PINNED_IMAGE, pinned, sizeof(pinned));
	copy_image(tc, OTHER_IMAGE, other, sizeof(other));
	image = open_image(pinned);
	image2 = open_image(other);

	spec = spec_of(LG_SINGLE_USE, CAP_AUTH_ROLE_DQ_SUPERVISOR, image);
	ROW("mint a role grant on one image", mint(issuer, &spec, &g), 0);
	info = grant_info(g);
	ATF_CHECK(info.issuer != 0 && info.identity != 0);
	ATF_CHECK_EQ(LG_SINGLE_USE, info.mode);
	ATF_CHECK_EQ(CAP_AUTH_ROLE_DQ_SUPERVISOR, info.role);
	ATF_CHECK_EQ(1, info.nimages);
	ATF_CHECK_EQ(0, info.nlibdirs);
	ATF_CHECK_EQ(1, info.valid);
	ATF_CHECK_EQ(0, info.revoked);
	ATF_CHECK_EQ(0, info.installed);
	ATF_CHECK_EQ(1, info.references);
	ATF_CHECK_EQ(0, info.generation);	/* a grant has no generation */

	ROW("mint the same spec again", mint(issuer, &spec, &g2), 0);
	info2 = grant_info(g2);
	ATF_CHECK_EQ(info.issuer, info2.issuer);
	ATF_CHECK_MSG(info.identity != info2.identity,
	    "a second mint is another grant");
	(void)close(g2);

	spec = spec_of(LG_SINGLE_USE, CAP_AUTH_ROLE_DQ_SUPERVISOR |
	    CAP_AUTH_ROLE_DQ_EXECATTACH, image);
	ROW("roles combine", mint(issuer, &spec, &g2), 0);
	ATF_CHECK_EQ(CAP_AUTH_ROLE_DQ_SUPERVISOR | CAP_AUTH_ROLE_DQ_EXECATTACH,
	    grant_info(g2).role);
	(void)close(g2);

	spec = spec_of(LG_SINGLE_USE, CAP_AUTH_ROLE_CORE, -1);
	ROW("a role with no image", mint_refused(issuer, &spec), EINVAL);
	spec = spec_of(LG_SINGLE_USE, CAP_AUTH_ROLE_CORE, image);
	spec.nimages = 2;
	spec.image_fds[1] = image2;
	ROW("a role with two images", mint_refused(issuer, &spec), EINVAL);
	spec.role = 0;
	ROW("two images, no role", mint(issuer, &spec, &g2), 0);
	ATF_CHECK_EQ(2, grant_info(g2).nimages);
	(void)close(g2);

	spec = spec_of(LG_REGISTERED, CAP_AUTH_ROLE_SYSTEM, image);
	ROW("register a role grant", mint_refused(issuer, &spec), EINVAL);
	spec = spec_of(LG_REGISTERED, 0, -1);
	ROW("register no image", mint_refused(issuer, &spec), EINVAL);
	spec = spec_of(LG_REGISTERED, 0, image);
	spec.nimages = 2;
	spec.image_fds[1] = image2;
	ROW("register two images", mint_refused(issuer, &spec), EINVAL);

	spec = spec_of(LG_REGISTERED, 0, image);
	ROW("register a plain grant", mint(issuer, &spec, &reg), 0);
	info = grant_info(reg);
	ATF_CHECK_EQ(LG_REGISTERED, info.mode);
	ATF_CHECK_EQ(0, info.installed);
	ATF_CHECK_EQ_MSG(2, info.references, "the descriptor and the "
	    "application table");
	ROW("register the image again", mint_refused(issuer, &spec), EEXIST);
	ROW("install a registered grant", ERRNO_OF(auth_install(reg)), EINVAL);
	ROW("revoke it", ERRNO_OF(auth_revoke(issuer, reg)), 0);
	info = grant_info(reg);
	ATF_CHECK_EQ(1, info.revoked);
	ATF_CHECK_EQ(0, info.valid);
	ATF_CHECK_EQ_MSG(1, info.references, "revoked: out of the table");
	ROW("register the image after the revoke", mint(issuer, &spec, &g2),
	    0);
	(void)close(g2);

	(void)close(reg);
	(void)close(g);
	(void)close(image2);
	(void)close(image);
	(void)close(issuer);
}

/*
 * New in LA1: auth_grant(2) refusals.  The shape of the request is
 * refused (EINVAL) before any descriptor in it is examined; then the
 * issuer, the images and the library directories, in that order.
 */
ATF_TC(mint_refusals);
ATF_TC_HEAD(mint_refusals, tc)
{
	atf_tc_set_md_var(tc, "descr", "auth_grant refuses a bad spec shape "
	    "with EINVAL before looking at descriptors, then a bad issuer "
	    "(EBADF, EINVAL, ENOTCAPABLE), image (EBADF, EINVAL, ENOTCAPABLE, "
	    "ETXTBSY) or library directory (EBADF, EINVAL, ENOTCAPABLE), and "
	    "a bad pointer with EFAULT");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(mint_refusals, tc)
{
	static const uint32_t bad_roles[] = { CAP_AUTH_FLAG_RETIRED_FIXED_UID,
	    0x4, 0x8, 0x10, 0x80, 0x800, 0x80000000 };
	struct launch_grant_spec spec;
	cap_rights_t rights;
	char other[MAXPATHLEN], pinned[MAXPATHLEN];
	int devnull, dir, g, image, issuer, limited, oimage, writer;

	issuer = require_issuer(tc);
	copy_image(tc, PINNED_IMAGE, pinned, sizeof(pinned));
	image = open_image(pinned);
	devnull = open("/dev/null", O_RDONLY);
	dir = open("/lib", O_RDONLY | O_DIRECTORY);
	ATF_REQUIRE(devnull >= 0 && dir >= 0);

	/* Shape, with a bad issuer: the shape is checked first. */
	spec = spec_of(LG_SINGLE_USE, 0, image);
	spec.version = 0;
	ROW("version 0", mint_refused(-1, &spec), EINVAL);
	spec.version = LAUNCH_GRANT_VERSION + 1;
	ROW("a later version", mint_refused(-1, &spec), EINVAL);
	spec = spec_of(0, 0, image);
	ROW("no mode", mint_refused(-1, &spec), EINVAL);
	spec = spec_of(LG_SINGLE_USE | LG_REGISTERED, 0, image);
	ROW("two modes", mint_refused(-1, &spec), EINVAL);
	spec = spec_of(0x4, 0, image);
	ROW("an unknown mode", mint_refused(-1, &spec), EINVAL);
	spec = spec_of(LG_SINGLE_USE, 0, image);
	spec.nimages = LAUNCH_GRANT_IMAGES_MAX + 1;
	ROW("too many images", mint_refused(-1, &spec), EINVAL);
	spec = spec_of(LG_SINGLE_USE, 0, image);
	spec.nlibdirs = LAUNCH_GRANT_LIBDIRS_MAX + 1;
	ROW("too many library directories", mint_refused(-1, &spec), EINVAL);
	spec = spec_of(LG_SINGLE_USE, 0, -1);
	spec.nlibdirs = 1;
	spec.libdir_fds[0] = dir;
	ROW("library directories without an image", mint_refused(issuer, &spec),
	    EINVAL);
	for (size_t i = 0; i < nitems(bad_roles); i++) {
		spec = spec_of(LG_SINGLE_USE, bad_roles[i], image);
		ROW("a role bit this kernel does not accept",
		    mint_refused(-1, &spec), EINVAL);
	}
	ROW("the spec at a bad address", ERRNO_OF(auth_grant(issuer,
	    (const struct launch_grant_spec *)(uintptr_t)1)), EFAULT);

	/* The issuer. */
	spec = spec_of(LG_SINGLE_USE, 0, image);
	ROW("issuer -1", mint_refused(-1, &spec), EBADF);
	ROW("/dev/null as the issuer", mint_refused(devnull, &spec), EINVAL);
	g = pinned_grant(issuer, image);
	ROW("a grant as the issuer", mint_refused(g, &spec), EINVAL);
	(void)close(g);
	limited = dup(issuer);
	ATF_REQUIRE(limited >= 0);
	ATF_REQUIRE(cap_rights_limit(limited, cap_rights_init(&rights,
	    CAP_FSTAT)) == 0);
	ROW("an issuer without CAP_WRITE", mint_refused(limited, &spec),
	    ENOTCAPABLE);
	(void)close(limited);

	/* The images. */
	spec.image_fds[0] = -1;
	ROW("image -1", mint_refused(issuer, &spec), EBADF);
	spec.image_fds[0] = dir;
	ROW("a directory as the image", mint_refused(issuer, &spec), EINVAL);
	spec.image_fds[0] = devnull;
	ROW("a device as the image", mint_refused(issuer, &spec), EINVAL);
	limited = dup(image);
	ATF_REQUIRE(limited >= 0);
	ATF_REQUIRE(cap_rights_limit(limited, cap_rights_init(&rights,
	    CAP_READ)) == 0);
	spec.image_fds[0] = limited;
	ROW("an image without CAP_FEXECVE", mint_refused(issuer, &spec),
	    ENOTCAPABLE);
	(void)close(limited);
	/*
	 * On an image no grant has pinned yet: the grant closed above releases
	 * its text reference on the taskqueue (authority_free()), so the first
	 * image may still be pinned for a moment.
	 */
	copy_image(tc, OTHER_IMAGE, other, sizeof(other));
	oimage = open_image(other);
	writer = open(other, O_RDWR);
	ATF_REQUIRE(writer >= 0);
	spec.image_fds[0] = writer;
	ROW("an image open for writing", mint_refused(issuer, &spec), EBADF);
	spec.image_fds[0] = oimage;
	ROW("an image someone has open for writing", mint_refused(issuer,
	    &spec), ETXTBSY);
	(void)close(writer);
	ROW("the image once nobody writes it", mint(issuer, &spec, &g), 0);
	(void)close(g);

	/* The library directories. */
	spec.nlibdirs = 1;
	spec.libdir_fds[0] = -1;
	ROW("library directory -1", mint_refused(issuer, &spec), EBADF);
	spec.libdir_fds[0] = image;
	ROW("a file as a library directory", mint_refused(issuer, &spec),
	    EINVAL);
	limited = dup(dir);
	ATF_REQUIRE(limited >= 0);
	ATF_REQUIRE(cap_rights_limit(limited, cap_rights_init(&rights,
	    CAP_FSTAT)) == 0);
	spec.libdir_fds[0] = limited;
	ROW("a directory without CAP_LOOKUP", mint_refused(issuer, &spec),
	    ENOTCAPABLE);
	(void)close(limited);
	spec.libdir_fds[0] = dir;
	ROW("a directory", mint(issuer, &spec, &g), 0);
	ATF_CHECK_EQ(1, grant_info(g).nlibdirs);
	(void)close(g);

	(void)close(dir);
	(void)close(devnull);
	(void)close(oimage);
	(void)close(image);
	(void)close(issuer);
}

/*
 * New in LA1: the issuer and grant descriptors.  auth_issuer(2) takes no
 * flags.  Both have their own kinfo_file types.  The stated change 1.7
 * (rewritten by LA1): a grant is close-on-exec, locked; crosses one fork,
 * then is close-on-fork, locked; and is never transferable.  Its states
 * can be tightened, never loosened.  LA0 install_once pinned the bearer
 * behaviour this replaces.
 */
ATF_TC(grant_descriptor);
ATF_TC_HEAD(grant_descriptor, tc)
{
	atf_tc_set_md_var(tc, "descr", "auth_issuer with flags is EINVAL; the "
	    "issuer and the grant are KF_TYPE_AUTHISSUER and "
	    "KF_TYPE_LAUNCHGRANT; a grant reaches the first fork child only "
	    "and not that child's children, is closed at exec, cannot be sent "
	    "over a UNIX socket or a channel (ENOTCAPABLE), and its propagation "
	    "states cannot be loosened (ENOTCAPABLE)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(grant_descriptor, tc)
{
	struct la_report r;
	char pinned[MAXPATHLEN];
	int g, image, issuer, p[2], pair[2];
	pid_t pid;

	issuer = require_issuer(tc);
	ROW("auth_issuer with a flag", ERRNO_OF(auth_issuer(1)), EINVAL);
	copy_image(tc, PINNED_IMAGE, pinned, sizeof(pinned));
	image = open_image(pinned);
	ATF_REQUIRE(pipe(p) == 0);
	channel_pair(pair);

	g = pinned_grant(issuer, image);
	ATF_CHECK_EQ(KF_TYPE_AUTHISSUER, kinfo_type(issuer));
	ATF_CHECK_EQ(KF_TYPE_LAUNCHGRANT, kinfo_type(g));
	ATF_CHECK_MSG((fcntl(g, F_GETFD) & FD_CLOEXEC) != 0,
	    "a fresh grant is not close-on-exec");
	ROW("loosen close-on-exec", ERRNO_OF(cap_cloexec_limit(g,
	    CAP_CLOEXEC_ONCE)), ENOTCAPABLE);
	ROW("loosen close-on-fork", ERRNO_OF(cap_clofork_limit(g,
	    CAP_CLOFORK_UNLOCKED)), ENOTCAPABLE);
	ROW("allow transfer", ERRNO_OF(cap_xfer_limit(g, CAP_XFER_ONCE)),
	    ENOTCAPABLE);
	ROW("keep close-on-exec locked", ERRNO_OF(cap_cloexec_limit(g,
	    CAP_CLOEXEC_LOCKED)), 0);

	/* Transfers, before any fork. */
	ROW("send the grant over a UNIX socket", sibling_with_fd(g,
	    fd_open_here), 1000 + ENOTCAPABLE);
	ROW("send the grant on a channel", send_fds(pair[0], &g, 1),
	    ENOTCAPABLE);
	(void)close(g);

	/* Fork: the first child has it, not its child; the next has not. */
	g = pinned_grant(issuer, image);
	ROW("the first fork child has the grant", in_child(fd_open_here, g), 0);
	ROW("the second fork child has not", in_child(fd_open_here, g), EBADF);
	ROW("the grant is still here", fd_open_here(g), 0);
	(void)close(g);
	g = pinned_grant(issuer, image);
	ROW("the first child's own fork child has not",
	    in_child(fd_open_in_grandchild, g), EBADF);
	(void)close(g);
	g = pinned_grant(issuer, image);
	ROW("tighten close-on-fork", ERRNO_OF(cap_clofork_limit(g,
	    CAP_CLOFORK_LOCKED)), 0);
	ROW("locked: no fork child has it", in_child(fd_open_here, g), EBADF);
	(void)close(g);

	/* pddupfd(2) from the fork child that holds it: never transferable. */
	g = pinned_grant(issuer, image);
	{
		char byte;
		int gate[2], pd;

		ATF_REQUIRE(pipe(gate) == 0);
		pid = pdfork(&pd, 0);
		ATF_REQUIRE(pid >= 0);
		if (pid == 0) {
			(void)close(gate[1]);
			_exit(read(gate[0], &byte, 1) == 1 && fd_open_here(g) == 0 ?
			    0 : LA_HELPER_BROKEN);
		}
		(void)close(gate[0]);
		ROW("pddupfd the grant out of the child that holds it",
		    ERRNO_OF(pddupfd(pd, g, 0)), ENOTCAPABLE);
		write_all(gate[1], "g", 1);
		wait_exit(pid, 0);
		(void)close(gate[1]);
		(void)close(pd);
	}
	(void)close(g);

	/* The retired cap_process(2) authority op codes: EINVAL, never reused. */
	for (int o = 10; o <= 26; o++) {
		char what[64];

		if (o == CAP_AUTH_BIND || o == CAP_AUTH_BIND_INVOCATION)
			continue;
		snprintf(what, sizeof(what), "retired cap_process op %d", o);
		ROW(what, ERRNO_OF(syscall(SYS_cap_process, o, -1, 0, NULL)),
		    EINVAL);
		ROW(what, ERRNO_OF(syscall(SYS_cap_process, o, issuer, 0, &r)),
		    EINVAL);
	}

	/* Exec: closed, whatever FD_CLOEXEC says. */
	g = pinned_grant(issuer, image);
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		if (fcntl(g, F_SETFD, 0) != 0 || fcntl(p[1], F_SETFD, 0) != 0)
			_exit(LA_HELPER_BROKEN);
		execl(pinned, HELPER, "install", fdstr(p[1]), fdstr(g),
		    (char *)NULL);
		_exit(LA_HELPER_BROKEN);
	}
	read_report(p[0], &r);
	wait_exit(pid, 0);
	ROW("rewritten by LA1 (1.7): install after exec, FD_CLOEXEC cleared",
	    r.install, EBADF);
	ROW("the exec'd image holds no grant", r.self, ENOENT);
	ROW("kept by LA1: an exec without a grant is not set-id", r.issetugid,
	    0);
	ATF_CHECK_EQ(0, grant_info(g).installed);
	(void)close(g);

	(void)close(pair[0]);
	(void)close(pair[1]);
	(void)close(p[0]);
	(void)close(p[1]);
	(void)close(image);
	(void)close(issuer);
}

/* ----------------------------------------------------------------
 * 2. Install once
 * ---------------------------------------------------------------- */

/*
 * LA0 pin: kept by LA1 for the one-install rule and its errno (EALREADY,
 * rev 1.2) and for the non-grant refusals.  Rewritten by LA1 (1.7): a
 * second process can no longer be handed the grant at all (it crosses one
 * fork), the propagation limits are no longer a reason to refuse the
 * install (the kernel sets the grant's own states), and install needs
 * CAP_WRITE (section 1.7; LA0 required CAP_READ), so a grant limited to
 * CAP_FSTAT is still refused with ENOTCAPABLE.  LA0's "install with data"
 * row has no counterpart: auth_install(2) takes no data argument.
 */
ATF_TC(install_once);
ATF_TC_HEAD(install_once, tc)
{
	atf_tc_set_md_var(tc, "descr", "auth_install of a grant succeeds once, "
	    "in the first fork child, pending; every later install is "
	    "EALREADY and the second fork child has no descriptor (EBADF); a "
	    "descriptor that is not a grant is EINVAL/EBADF; a grant without "
	    "CAP_WRITE is ENOTCAPABLE and stays uninstalled; a grant whose "
	    "fork propagation was locked installs here");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(install_once, tc)
{
	struct exec_arg a;
	struct la_report r;
	struct launch_grant_info tok, self;
	cap_rights_t rights;
	char pinned[MAXPATHLEN];
	int devnull, image, issuer, p[2], token;
	pid_t pid;

	issuer = require_issuer(tc);
	copy_image(tc, PINNED_IMAGE, pinned, sizeof(pinned));
	image = open_image(pinned);
	ATF_REQUIRE(pipe(p) == 0);
	token = pinned_grant(issuer, image);
	tok = grant_info(token);

	/* The first install, in a child: pending until the pinned exec. */
	exec_arg_init(&a, token, p[1]);
	pid = spawn(install_then_exec, &a);
	read_report(p[0], &r);
	wait_exit(pid, 0);
	ROW("first install", r.install, 0);
	ROW("auth_self in the installer", r.self, 0);
	ATF_CHECK_EQ(0, r.info.valid);
	ATF_CHECK_EQ(tok.identity, r.info.identity);
	ATF_CHECK_EQ(tok.issuer, r.info.issuer);
	ATF_CHECK_EQ(LG_SINGLE_USE, r.info.mode);
	ATF_CHECK_EQ(1, r.info.installed);
	ATF_CHECK_EQ(1, grant_info(token).installed);

	/* The second, in another child, and in this process. */
	pid = spawn(install_then_exec, &a);
	read_report(p[0], &r);
	wait_exit(pid, 0);
	ROW("rewritten by LA1 (1.7): second fork child has no descriptor",
	    r.install, EBADF);
	ROW("it holds no grant", r.self, ENOENT);
	ROW("second install, this process", ERRNO_OF(auth_install(token)),
	    EALREADY);
	ROW("this process holds no grant", self_info(&self), ENOENT);

	/* Not a grant. */
	devnull = open("/dev/null", O_RDWR);
	ATF_REQUIRE(devnull >= 0);
	ROW("install the issuer", ERRNO_OF(auth_install(issuer)), EINVAL);
	ROW("install /dev/null", ERRNO_OF(auth_install(devnull)), EINVAL);
	ROW("install -1", ERRNO_OF(auth_install(-1)), EBADF);
	(void)close(devnull);
	(void)close(token);

	/* Attenuated: rights refused, a locked fork state is not. */
	token = pinned_grant(issuer, image);
	ROW("limit to CAP_FSTAT", ERRNO_OF(cap_rights_limit(token,
	    cap_rights_init(&rights, CAP_FSTAT))), 0);
	ROW("install a grant without CAP_WRITE", ERRNO_OF(auth_install(token)),
	    ENOTCAPABLE);
	ATF_CHECK_EQ(0, grant_info(token).installed);
	(void)close(token);
	token = pinned_grant(issuer, image);
	ROW("lock close-on-fork", ERRNO_OF(cap_clofork_limit(token,
	    CAP_CLOFORK_LOCKED)), 0);
	ROW("rewritten by LA1 (1.7): a locked grant installs here",
	    install_here(token), 0);
	ATF_CHECK_EQ(1, grant_info(token).installed);
	ROW("and only once", ERRNO_OF(auth_install(token)), EALREADY);
	ROW("auth_clear", ERRNO_OF(auth_clear()), 0);
	(void)close(token);

	(void)close(image);
	(void)close(p[0]);
	(void)close(p[1]);
	(void)close(issuer);
}

/* ----------------------------------------------------------------
 * 3. Exec pin
 * ---------------------------------------------------------------- */

/*
 * LA0 pin: kept by LA1 (rev 1.2 section 6.1): with a grant pinned to one
 * image installed, the holder is pending until it executes that image,
 * which is a set-id exec (issetugid 1); valid on it; the exec of another
 * image succeeds and leaves the grant named and invalid (valid 0, same
 * identity, generation + 1), an ordinary exec (issetugid 0).  The parent
 * death signal is kept across both execs: kern_exec.c clears it only when
 * the credential changes, which an authority-only set-id exec does not
 * (design section 6.1).
 */
ATF_TC(exec_pin);
ATF_TC_HEAD(exec_pin, tc)
{
	atf_tc_set_md_var(tc, "descr", "with a grant pinned to one image "
	    "installed, the holder is pending until it executes that image "
	    "(a set-id exec, issetugid 1), valid on it; executing another "
	    "image, from the pinned one or directly, succeeds as an ordinary "
	    "exec and leaves the grant named and invalid; the parent death "
	    "signal survives both execs");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(exec_pin, tc)
{
	struct exec_arg a;
	struct la_report pre, pinned_r, other_r;
	struct launch_grant_info tok;
	char pinned[MAXPATHLEN], other[MAXPATHLEN];
	int image, issuer, p[2], token;
	pid_t pid;

	issuer = require_issuer(tc);
	copy_image(tc, PINNED_IMAGE, pinned, sizeof(pinned));
	copy_image(tc, OTHER_IMAGE, other, sizeof(other));
	image = open_image(pinned);
	ATF_REQUIRE(pipe(p) == 0);

	/* Pinned image, then another image from it. */
	token = pinned_grant(issuer, image);
	tok = grant_info(token);
	exec_arg_init(&a, token, p[1]);
	a.first = pinned;
	a.next = other;
	a.pdeathsig = true;
	pid = spawn(install_then_exec, &a);
	read_report(p[0], &pre);
	read_report(p[0], &pinned_r);
	read_report(p[0], &other_r);
	wait_exit(pid, 0);

	ROW("install a pinned grant", pre.install, 0);
	ATF_CHECK_EQ_MSG(0, pre.info.valid, "pending before the exec");
	ATF_CHECK_EQ(tok.identity, pre.info.identity);
	ATF_CHECK_EQ(1, pre.info.installed);
	ROW("the installing process is not set-id", pre.issetugid, 0);

	ATF_CHECK_EQ_MSG(1, pinned_r.info.valid, "valid on the pinned image");
	ATF_CHECK_EQ(tok.identity, pinned_r.info.identity);
	ATF_CHECK_EQ(tok.issuer, pinned_r.info.issuer);
	ATF_CHECK_EQ_MSG(pre.info.generation, pinned_r.info.generation,
	    "the exec of the pinned image keeps the generation");
	ATF_CHECK_EQ(pre.pid, pinned_r.pid);
	ROW("exec of the pinned image", pinned_r.exec_errno, 0);
	ROW("the pinned image is set-id (issetugid)", pinned_r.issetugid, 1);
	ROW("the pinned image keeps the parent death signal",
	    pinned_r.pdeathsig, SIGUSR1);

	ROW("exec of another image from the pinned one", other_r.exec_errno,
	    0);
	ATF_CHECK_EQ_MSG(0, other_r.info.valid,
	    "the other image runs with the grant invalid");
	ATF_CHECK_EQ_MSG(tok.identity, other_r.info.identity,
	    "the grant stays named");
	ATF_CHECK_EQ(pinned_r.info.generation + 1, other_r.info.generation);
	ATF_CHECK_EQ(pre.pid, other_r.pid);
	ROW("the other image is not set-id", other_r.issetugid, 0);
	ROW("the other image keeps the parent death signal",
	    other_r.pdeathsig, SIGUSR1);
	ATF_CHECK_EQ(1, grant_info(token).installed);
	(void)close(token);

	/* Another image directly from the pending state. */
	token = pinned_grant(issuer, image);
	tok = grant_info(token);
	exec_arg_init(&a, token, p[1]);
	a.first = other;
	pid = spawn(install_then_exec, &a);
	read_report(p[0], &pre);
	read_report(p[0], &other_r);
	wait_exit(pid, 0);
	ROW("install the second grant", pre.install, 0);
	ATF_CHECK_EQ(0, pre.info.valid);
	ROW("exec of another image while pending", other_r.exec_errno, 0);
	ATF_CHECK_EQ(0, other_r.info.valid);
	ATF_CHECK_EQ(tok.identity, other_r.info.identity);
	ATF_CHECK_EQ(pre.info.generation + 1, other_r.info.generation);
	ROW("another image from pending is not set-id", other_r.issetugid, 0);
	ATF_CHECK_EQ(1, grant_info(token).installed);

	(void)close(token);
	(void)close(image);
	(void)close(p[0]);
	(void)close(p[1]);
	(void)close(issuer);
}

/*
 * LA0 pin: deleted by LA2 (rev 1.2 section 6.2), kept by LA1 (nimages
 * 0..8).  An image-less grant is valid at install and stays valid across
 * the exec of any image, generation unchanged, with no set-id exec.  Its
 * one shipped user is SwitchBoard's rc bootstrap grant
 * (svc_authority_issue_boot(), authority.c; execute.c for the want_console
 * units): the /etc/rc tree executes many images and needs a wire identity
 * that survives them.  It lives until the identity moves to the audit
 * token.
 */
ATF_TC(unconstrained_grant_survives_exec);
ATF_TC_HEAD(unconstrained_grant_survives_exec, tc)
{
	atf_tc_set_md_var(tc, "descr", "a grant with no image is valid at "
	    "install and stays valid, generation unchanged, across two execs "
	    "of any images, neither of them set-id");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(unconstrained_grant_survives_exec, tc)
{
	struct exec_arg a;
	struct la_report pre, first, second;
	struct launch_grant_info tok;
	char pinned[MAXPATHLEN], other[MAXPATHLEN];
	int issuer, p[2], token;
	pid_t pid;

	issuer = require_issuer(tc);
	copy_image(tc, PINNED_IMAGE, pinned, sizeof(pinned));
	copy_image(tc, OTHER_IMAGE, other, sizeof(other));
	ATF_REQUIRE(pipe(p) == 0);
	token = imageless_grant(issuer);
	tok = grant_info(token);
	ATF_CHECK_EQ(0, tok.nimages);
	exec_arg_init(&a, token, p[1]);
	a.first = pinned;
	a.next = other;
	pid = spawn(install_then_exec, &a);
	read_report(p[0], &pre);
	read_report(p[0], &first);
	read_report(p[0], &second);
	wait_exit(pid, 0);

	ROW("install an image-less grant", pre.install, 0);
	ATF_CHECK_EQ_MSG(1, pre.info.valid, "valid at once");
	ATF_CHECK_EQ(tok.identity, pre.info.identity);
	ROW("first exec", first.exec_errno, 0);
	ATF_CHECK_EQ(1, first.info.valid);
	ATF_CHECK_EQ(tok.identity, first.info.identity);
	ATF_CHECK_EQ(pre.info.generation, first.info.generation);
	ROW("first exec is not set-id", first.issetugid, 0);
	ROW("second exec", second.exec_errno, 0);
	ATF_CHECK_EQ(1, second.info.valid);
	ATF_CHECK_EQ(tok.identity, second.info.identity);
	ATF_CHECK_EQ(pre.info.generation, second.info.generation);
	ROW("second exec is not set-id", second.issetugid, 0);
	ATF_CHECK_EQ(pre.pid, second.pid);

	(void)close(token);
	(void)close(p[0]);
	(void)close(p[1]);
	(void)close(issuer);
}

/* ----------------------------------------------------------------
 * 4. Role effect
 * ---------------------------------------------------------------- */

/*
 * LA0 pin: kept by LA1.  CAP_AUTH_ROLE_DQ_SUPERVISOR alone grants nothing a
 * holder can reach here: the dq(4) exec guard consults it only together
 * with CAP_AUTH_ROLE_DQ_EXECATTACH (exec attach tokens, dq_execguard_test)
 * and to mark a supervisor image's exec to the guard, and the dq open is
 * PRIV_DRIVER only.  What is pinned is that the role
 * grant installs and runs its pinned image valid exactly as a plain one
 * does, and that the one dq operation a holder can reach, opening /dev/dq,
 * answers the same with and without the role.  Rewritten by LA1 (section
 * 1.2): auth_self(2) shows the role, where CAP_AUTH_INFO had no field for
 * it.  The Core role's observable effect (base exclusion of the pinned
 * image) is pinned on this tier by cap_exclusion_test x4_core_exec_sets
 * and x5_x7_other_image_clears.
 */
ATF_TC(role_dq_supervisor_carried);
ATF_TC_HEAD(role_dq_supervisor_carried, tc)
{
	atf_tc_set_md_var(tc, "descr", "a DQ_SUPERVISOR role grant installs and "
	    "runs its pinned image valid like a plain grant; auth_self shows "
	    "the role; opening /dev/dq answers the same with and without the "
	    "role (no kernel interface consults it)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(role_dq_supervisor_carried, tc)
{
	struct launch_grant_spec spec;
	struct exec_arg a;
	struct la_report pre, with_role, without;
	struct launch_grant_info tok;
	char pinned[MAXPATHLEN];
	int image, issuer, p[2], token;
	pid_t pid;

	issuer = require_issuer(tc);
	copy_image(tc, PINNED_IMAGE, pinned, sizeof(pinned));
	image = open_image(pinned);
	ATF_REQUIRE(pipe(p) == 0);

	spec = spec_of(LG_SINGLE_USE, CAP_AUTH_ROLE_DQ_SUPERVISOR, image);
	token = mint_ok(issuer, &spec);
	tok = grant_info(token);
	exec_arg_init(&a, token, p[1]);
	a.first = pinned;
	pid = spawn(install_then_exec, &a);
	read_report(p[0], &pre);
	read_report(p[0], &with_role);
	wait_exit(pid, 0);
	ROW("install the role grant", pre.install, 0);
	ATF_CHECK_EQ(0, pre.info.valid);
	ATF_CHECK_EQ(1, with_role.info.valid);
	ATF_CHECK_EQ(tok.identity, with_role.info.identity);
	ROW("rewritten by LA1: auth_self shows the role", with_role.info.role,
	    CAP_AUTH_ROLE_DQ_SUPERVISOR);
	ROW("the role image is set-id like a plain one", with_role.issetugid,
	    1);
	(void)close(token);

	token = pinned_grant(issuer, image);
	exec_arg_init(&a, token, p[1]);
	a.first = pinned;
	pid = spawn(install_then_exec, &a);
	read_report(p[0], &pre);
	read_report(p[0], &without);
	wait_exit(pid, 0);
	ATF_CHECK_EQ(1, without.info.valid);
	ATF_CHECK_EQ(0, without.info.role);

	/* The role makes no difference to dq. */
	ATF_CHECK_EQ(with_role.info.mode, without.info.mode);
	ATF_CHECK_EQ(with_role.info.valid, without.info.valid);
	ATF_CHECK_EQ(with_role.issetugid, without.issetugid);
	ATF_CHECK_EQ_MSG(without.dq_open, with_role.dq_open,
	    "open(/dev/dq): %d with the role, %d without", with_role.dq_open,
	    without.dq_open);
	ROW("open /dev/dq as root with the role", with_role.dq_open, 0);

	(void)close(token);
	(void)close(image);
	(void)close(p[0]);
	(void)close(p[1]);
	(void)close(issuer);
}

/* ----------------------------------------------------------------
 * 5. Revoke
 * ---------------------------------------------------------------- */

/*
 * LA0 pin: kept by LA1 (auth_revoke).  The holder is the pinned image,
 * valid (its announcement carries a valid stamp); the test revokes while
 * it waits, and the image reports what it sees.  New in LA1: the
 * descriptor refusals of auth_revoke(2).
 */
ATF_TC(revoke);
ATF_TC_HEAD(revoke, tc)
{
	atf_tc_set_md_var(tc, "descr", "after auth_revoke the holder's auth_self "
	    "reports valid 0 and revoked 1 with the identity kept, "
	    "auth_grant_info reports revoked, a later install is EPERM; "
	    "another issuer cannot revoke it (EPERM); an uninstalled revoked "
	    "grant never installs; bad descriptors are EBADF, EINVAL, "
	    "ENOTCAPABLE");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(revoke, tc)
{
	struct exec_arg a;
	struct la_report pre, r;
	struct mac_capability_recvmsg_v3_args rx;
	struct launch_grant_info tok;
	cap_rights_t rights;
	char pinned[MAXPATHLEN], byte;
	int announce[2], gate[2], image, issuer, limited, other, p[2], token;
	pid_t pid;

	issuer = require_issuer(tc);
	other = auth_issuer(0);
	ATF_REQUIRE_MSG(other >= 0, "second issuer: %s", strerror(errno));
	copy_image(tc, PINNED_IMAGE, pinned, sizeof(pinned));
	image = open_image(pinned);
	channel_pair(announce);
	ATF_REQUIRE(pipe(p) == 0 && pipe(gate) == 0);

	token = pinned_grant(issuer, image);
	tok = grant_info(token);
	exec_arg_init(&a, token, p[1]);
	a.first = pinned;
	a.announce = announce[0];
	a.gate = gate[0];
	pid = spawn(install_then_exec, &a);
	read_report(p[0], &pre);
	ROW("install", pre.install, 0);
	ATF_REQUIRE_EQ(0, recv_v3(announce[1], &rx, &byte, sizeof(byte)));
	ATF_CHECK_EQ_MSG(1, rx.authority.valid, "the holder is valid before");
	ATF_CHECK_EQ(tok.identity, rx.authority.identity);

	ROW("revoke through another issuer", ERRNO_OF(auth_revoke(other,
	    token)), EPERM);
	ATF_CHECK_EQ(0, grant_info(token).revoked);
	ROW("revoke with -1 as the issuer", ERRNO_OF(auth_revoke(-1, token)),
	    EBADF);
	ROW("revoke -1", ERRNO_OF(auth_revoke(issuer, -1)), EBADF);
	ROW("revoke with a grant as the issuer", ERRNO_OF(auth_revoke(token,
	    token)), EINVAL);
	ROW("revoke the issuer", ERRNO_OF(auth_revoke(issuer, issuer)),
	    EINVAL);
	limited = dup(issuer);
	ATF_REQUIRE(limited >= 0);
	ATF_REQUIRE(cap_rights_limit(limited, cap_rights_init(&rights,
	    CAP_FSTAT)) == 0);
	ROW("revoke through an issuer without CAP_WRITE", ERRNO_OF(
	    auth_revoke(limited, token)), ENOTCAPABLE);
	(void)close(limited);
	ATF_CHECK_EQ(0, grant_info(token).revoked);
	ROW("revoke", ERRNO_OF(auth_revoke(issuer, token)), 0);
	ATF_CHECK_EQ(1, grant_info(token).revoked);
	ATF_CHECK_EQ(0, grant_info(token).valid);
	ROW("revoke again", ERRNO_OF(auth_revoke(issuer, token)), 0);

	write_all(gate[1], "g", 1);
	read_report(p[0], &r);
	wait_exit(pid, 0);
	ATF_CHECK_EQ_MSG(0, r.info.valid, "the holder is invalid after revoke");
	ATF_CHECK_EQ(1, r.info.revoked);
	ATF_CHECK_EQ_MSG(tok.identity, r.info.identity, "the identity is kept");
	ATF_CHECK_EQ(1, r.info.installed);

	/* A later install of the revoked grant, installed or not. */
	ROW("install a revoked, installed grant", ERRNO_OF(auth_install(token)),
	    EPERM);
	(void)close(token);
	token = pinned_grant(issuer, image);
	ROW("revoke an uninstalled grant", ERRNO_OF(auth_revoke(issuer, token)),
	    0);
	ROW("install a revoked, uninstalled grant", ERRNO_OF(
	    auth_install(token)), EPERM);
	ATF_CHECK_EQ(0, grant_info(token).installed);
	ATF_CHECK_EQ(1, grant_info(token).revoked);

	(void)close(token);
	(void)close(other);
	(void)close(image);
	(void)close(announce[0]);
	(void)close(announce[1]);
	(void)close(p[0]);
	(void)close(p[1]);
	(void)close(gate[0]);
	(void)close(gate[1]);
	(void)close(issuer);
}

/* ----------------------------------------------------------------
 * 6. Library directories
 * ---------------------------------------------------------------- */

/*
 * LA0 pin: rewritten by LA1 (rev 1.2 section 6.4: the directories stay per
 * grant and become part of the one-step mint; the semantics do not
 * change).  auth_libdir(2) gives the holder of a valid grant a fresh
 * close-on-exec descriptor for each directory with the rights the issuer
 * held, as rtld reads them.  The mint's refusals of library directories
 * are in mint_refusals; LA0's "set before CONSTRAIN", "set again" and
 * "GET_LIBDIR with data" rows have no counterpart in a one-step mint
 * without a data argument.
 */
ATF_TC(libdirs_per_grant);
ATF_TC_HEAD(libdirs_per_grant, tc)
{
	atf_tc_set_md_var(tc, "descr", "a grant minted with a library "
	    "directory reports it; auth_libdir is ENOENT without a valid grant "
	    "(none, pending) and past the count, EINVAL at the maximum index, "
	    "and in the pinned image returns a close-on-exec descriptor of the "
	    "directory with the issuer's rights");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(libdirs_per_grant, tc)
{
	struct launch_grant_spec spec;
	struct la_libdir_report lr;
	struct stat st;
	cap_rights_t rights;
	char pinned[MAXPATHLEN];
	int directory, image, issuer, p[2], token, v;
	pid_t pid;

	issuer = require_issuer(tc);
	copy_image(tc, PINNED_IMAGE, pinned, sizeof(pinned));
	image = open_image(pinned);
	directory = open("/lib", O_RDONLY | O_DIRECTORY);
	ATF_REQUIRE(directory >= 0);
	ATF_REQUIRE(fstat(directory, &st) == 0);
	ATF_REQUIRE(cap_rights_limit(directory, cap_rights_init(&rights,
	    CAP_LOOKUP, CAP_READ, CAP_FSTAT)) == 0);
	ATF_REQUIRE(pipe(p) == 0);

	ROW("auth_libdir without a grant", ERRNO_OF(auth_libdir(0)), ENOENT);
	ROW("auth_libdir at the maximum index, without a grant",
	    ERRNO_OF(auth_libdir(LAUNCH_GRANT_LIBDIRS_MAX)), EINVAL);
	spec = spec_of(LG_SINGLE_USE, 0, image);
	spec.nlibdirs = 1;
	spec.libdir_fds[0] = directory;
	token = mint_ok(issuer, &spec);
	ATF_CHECK_EQ(1, grant_info(token).nlibdirs);
	(void)close(directory);

	/* The pending holder has no valid grant to read them through. */
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		if (auth_install(token) != 0)
			_exit(LA_HELPER_BROKEN);
		v = ERRNO_OF(auth_libdir(0));
		if (write(p[1], &v, sizeof(v)) != (ssize_t)sizeof(v))
			_exit(LA_HELPER_BROKEN);
		if (fcntl(p[1], F_SETFD, 0) != 0)
			_exit(LA_HELPER_BROKEN);
		execl(pinned, HELPER, "libdir", fdstr(p[1]), (char *)NULL);
		_exit(LA_HELPER_BROKEN);
	}
	read_all(p[0], &v, sizeof(v));
	ROW("auth_libdir while pending", v, ENOENT);
	read_all(p[0], &lr, sizeof(lr));
	wait_exit(pid, 0);
	ATF_CHECK_EQ(1, lr.info.valid);
	ATF_CHECK_EQ(1, lr.info.nlibdirs);
	ROW("auth_libdir 0 in the pinned image", lr.get0, 0);
	ATF_CHECK_EQ_MSG(1, lr.cloexec, "the descriptor is close-on-exec");
	ATF_CHECK_EQ_MSG(1, lr.is_dir, "the descriptor is a directory");
	ATF_CHECK_EQ(st.st_dev, lr.dev);
	ATF_CHECK_EQ(st.st_ino, lr.ino);
	ATF_CHECK_MSG(cap_rights_contains(&rights, &lr.rights) &&
	    cap_rights_contains(&lr.rights, &rights),
	    "the descriptor's rights are not the issuer's");
	ROW("auth_libdir 1, past the count", lr.get1, ENOENT);
	ROW("auth_libdir at the maximum index", lr.get3, EINVAL);

	(void)close(token);
	(void)close(image);
	(void)close(p[0]);
	(void)close(p[1]);
	(void)close(issuer);
}

/* ----------------------------------------------------------------
 * 7. auth_self, auth_grant_info, auth_clear
 * ---------------------------------------------------------------- */

/* In a child: install fd, then auth_self at a bad address. */
static int
self_efault(int fd)
{

	if (auth_install(fd) != 0)
		return (LA_HELPER_BROKEN);
	return (ERRNO_OF(auth_self((struct launch_grant_info *)(uintptr_t)1)));
}

/* In a child: install fd, auth_clear, then auth_self. */
static int
clear_then_self(int fd)
{
	struct launch_grant_info info;

	if (auth_install(fd) != 0 || self_info(&info) != 0)
		return (LA_HELPER_BROKEN);
	if (auth_clear() != 0)
		return (LA_HELPER_BROKEN);
	return (self_info(&info));
}

/*
 * New in LA1.  LA0's CAP_AUTH_INFO answered with zeros for a process
 * without a grant; auth_self(2) answers ENOENT.  auth_clear(2) never
 * fails.
 */
ATF_TC(self_info_clear);
ATF_TC_HEAD(self_info_clear, tc)
{
	atf_tc_set_md_var(tc, "descr", "auth_self is ENOENT without a grant and "
	    "EFAULT for a bad address with one; auth_grant_info is EBADF, "
	    "EINVAL, ENOTCAPABLE (no CAP_FSTAT) or EFAULT for bad arguments; "
	    "auth_clear succeeds with or without a grant and leaves none");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(self_info_clear, tc)
{
	struct launch_grant_info info;
	cap_rights_t rights;
	char pinned[MAXPATHLEN];
	int devnull, image, issuer, limited, token;

	issuer = require_issuer(tc);
	copy_image(tc, PINNED_IMAGE, pinned, sizeof(pinned));
	image = open_image(pinned);
	devnull = open("/dev/null", O_RDONLY);
	ATF_REQUIRE(devnull >= 0);

	ROW("auth_self without a grant", self_info(&info), ENOENT);
	ROW("auth_clear without a grant", ERRNO_OF(auth_clear()), 0);
	ROW("still none", self_info(&info), ENOENT);

	token = pinned_grant(issuer, image);
	ROW("auth_self at a bad address", in_child(self_efault, token),
	    EFAULT);
	(void)close(token);
	token = pinned_grant(issuer, image);
	ROW("auth_clear leaves no grant", in_child(clear_then_self, token),
	    ENOENT);

	ROW("auth_grant_info of -1", ERRNO_OF(auth_grant_info(-1, &info)),
	    EBADF);
	ROW("auth_grant_info of the issuer", ERRNO_OF(auth_grant_info(issuer,
	    &info)), EINVAL);
	ROW("auth_grant_info of /dev/null", ERRNO_OF(auth_grant_info(devnull,
	    &info)), EINVAL);
	ROW("auth_grant_info at a bad address", ERRNO_OF(auth_grant_info(token,
	    (struct launch_grant_info *)(uintptr_t)1)), EFAULT);
	limited = dup(token);
	ATF_REQUIRE(limited >= 0);
	ATF_REQUIRE(cap_rights_limit(limited, cap_rights_init(&rights,
	    CAP_WRITE)) == 0);
	ROW("auth_grant_info without CAP_FSTAT", ERRNO_OF(auth_grant_info(
	    limited, &info)), ENOTCAPABLE);
	(void)close(limited);

	(void)close(token);
	(void)close(devnull);
	(void)close(image);
	(void)close(issuer);
}
/* ----------------------------------------------------------------
 * 7b. Registered images and the clock delegation
 * ---------------------------------------------------------------- */

/*
 * A child that holds no grant executes path as "bound" (no channel, no
 * announcement) and reports once; its report in *r.
 */
static void
exec_unattributed(const char *path, int report_fd, int report_rd,
    struct la_report *r)
{
	pid_t pid;

	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		if (auth_clear() != 0 || fcntl(report_fd, F_SETFD, 0) != 0)
			_exit(LA_HELPER_BROKEN);
		execl(path, HELPER, "bound", fdstr(report_fd), "-1", "-1",
		    "-1", "-", (char *)NULL);
		_exit(LA_HELPER_BROKEN);
	}
	read_report(report_rd, r);
	wait_exit(pid, 0);
}

/*
 * New in LA1 (review round 1, M2): LG_REGISTERED moved into the mint, so
 * exec attribution of a registered image is pinned here, on the stack tier
 * (the PID-1 anchor fixture pins it too, in its own run).  A process with
 * no grant that executes the registered image runs with that grant valid,
 * through a set-id exec; another image is not attributed; after
 * auth_revoke(2) the image is not attributed either.
 */
ATF_TC(registered_exec_attributed);
ATF_TC_HEAD(registered_exec_attributed, tc)
{
	atf_tc_set_md_var(tc, "descr", "an exec of a registered image by a "
	    "process with no grant is attributed the registered grant (valid, "
	    "set-id, the minted identity); another image is not; after "
	    "auth_revoke the image is no longer attributed");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(registered_exec_attributed, tc)
{
	struct launch_grant_spec spec;
	struct launch_grant_info tok;
	struct la_report r;
	char pinned[MAXPATHLEN], other[MAXPATHLEN];
	int image, issuer, p[2], reg;

	issuer = require_issuer(tc);
	copy_image(tc, PINNED_IMAGE, pinned, sizeof(pinned));
	copy_image(tc, OTHER_IMAGE, other, sizeof(other));
	image = open_image(pinned);
	ATF_REQUIRE(pipe(p) == 0);
	spec = spec_of(LG_REGISTERED, 0, image);
	reg = mint_ok(issuer, &spec);
	tok = grant_info(reg);

	exec_unattributed(pinned, p[1], p[0], &r);
	ROW("auth_self in the registered image", r.self, 0);
	ATF_CHECK_EQ(LG_REGISTERED, r.info.mode);
	ATF_CHECK_EQ_MSG(1, r.info.valid, "the registered grant is valid");
	ATF_CHECK_EQ(tok.identity, r.info.identity);
	ATF_CHECK_EQ(tok.issuer, r.info.issuer);
	ROW("the attributed exec is set-id", r.issetugid, 1);

	exec_unattributed(other, p[1], p[0], &r);
	ROW("another image is not attributed", r.self, ENOENT);
	ROW("and is not set-id", r.issetugid, 0);

	ROW("revoke the registration", ERRNO_OF(auth_revoke(issuer, reg)), 0);
	exec_unattributed(pinned, p[1], p[0], &r);
	ROW("the image after the revoke", r.self, ENOENT);
	ROW("is not set-id", r.issetugid, 0);

	(void)close(reg);
	(void)close(image);
	(void)close(p[0]);
	(void)close(p[1]);
	(void)close(issuer);
}

/* A zero-length adjtime(2) slew: needs PRIV_ADJTIME, changes nothing. */
static int
null_adjtime(void)
{
	struct timeval delta = { 0, 0 };

	return (adjtime(&delta, NULL) == -1 ? errno : 0);
}

/* Connect to the system service and claim the clock gate. */
static int
claim_clock(void)
{
	struct mac_capability_connect_args ca;
	struct mac_capability_call_args call;
	struct sys_request req;
	int ctl;

	ctl = open("/dev/mac_capability", O_RDWR);
	ATF_REQUIRE_MSG(ctl >= 0, "open /dev/mac_capability: %s",
	    strerror(errno));
	memset(&ca, 0, sizeof(ca));
	strlcpy(ca.name, "system", sizeof(ca.name));
	ATF_REQUIRE_MSG(ioctl(ctl, MAC_CAPABILITY_CONNECT, &ca) == 0,
	    "connect system: %s", strerror(errno));
	(void)close(ctl);
	memset(&req, 0, sizeof(req));
	req.op = SYS_OP_CLAIM;
	req.gates = SYS_GATE_SETTIME;
	memset(&call, 0, sizeof(call));
	call.req = &req;
	call.req_len = sizeof(req);
	ATF_REQUIRE_MSG(ioctl(ca.fd, MAC_CAPABILITY_CALL, &call) == 0,
	    "claim SYS_GATE_SETTIME: %s", strerror(errno));
	return (ca.fd);
}

/*
 * A child that installs grant (when >= 0), becomes uid, and executes the
 * image open on image_fd (fexecve: no path search under the new uid) as
 * "clock".  Its first answer is read here; the second follows one byte on
 * the gate.
 */
static pid_t
clock_child(int grant, uid_t uid, int image_fd, int report, int gate)
{
	char *const argv[] = { __DECONST(char *, HELPER),
	    __DECONST(char *, "clock"), fdstr(report), fdstr(gate), NULL };
	pid_t pid;

	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid != 0)
		return (pid);
	if ((grant >= 0 && auth_install(grant) != 0) ||
	    setgid(uid) != 0 || setuid(uid) != 0 ||
	    fcntl(report, F_SETFD, 0) != 0 || fcntl(gate, F_SETFD, 0) != 0)
		_exit(LA_HELPER_BROKEN);
	fexecve(image_fd, argv, environ);
	_exit(LA_HELPER_BROKEN);
}

/*
 * New in LA1 (review round 1, S5; design section 6.3): the other kernel
 * consumer of the grant, cap_authority_runs_pinned_image(), read by the
 * mac_ntpd clock delegation.  While the clock gate is claimed, the
 * delegated uid may slew only from an image pinned in its valid grant:
 * granted, then revoked while the image runs; and refused with no grant
 * and in an image the grant does not pin.  The case takes the gate itself:
 * it expects the stack tier, where no plane holds it, and defers when the
 * gate is already claimed (a live plane).  Needs mac_ntpd(4) preloaded
 * (late kldload is refused) and enabled: DEFERRED_GUEST_SETUP otherwise.
 */
ATF_TC(clock_delegation);
ATF_TC_HEAD(clock_delegation, tc)
{
	atf_tc_set_md_var(tc, "descr", "with the clock gate claimed, root "
	    "outside the claim's program cannot slew and the "
	    "mac_ntpd uid slews from the image its valid grant pins, not "
	    "after auth_revoke, not without a grant and not from another "
	    "image");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(clock_delegation, tc)
{
	char pinned[MAXPATHLEN], other[MAXPATHLEN];
	size_t len;
	int claim, enabled, gate[2], grant, image, issuer, oimage, p[2], uid, v;
	pid_t pid;

	issuer = require_issuer(tc);
	len = sizeof(uid);
	if (sysctlbyname("security.mac.ntpd.uid", &uid, &len, NULL, 0) != 0 ||
	    uid <= 0)
		atf_tc_skip("DEFERRED_GUEST_SETUP: mac_ntpd(4) is not loaded "
		    "with a delegate uid (preload mac_ntpd_load=\"YES\")");
	len = sizeof(enabled);
	if (sysctlbyname("security.mac.ntpd.enabled", &enabled, &len, NULL,
	    0) != 0 || enabled == 0)
		atf_tc_skip("DEFERRED_GUEST_SETUP: mac_ntpd(4) is disabled "
		    "(security.mac.ntpd.enabled=0): it delegates no uid");
	if (null_adjtime() != 0)
		atf_tc_skip("DEFERRED_STACK_TIER: the clock gate is already "
		    "claimed (a live plane): this case claims it itself");
	copy_image(tc, PINNED_IMAGE, pinned, sizeof(pinned));
	copy_image(tc, OTHER_IMAGE, other, sizeof(other));
	image = open_image(pinned);
	oimage = open_image(other);
	ATF_REQUIRE(pipe(p) == 0 && pipe(gate) == 0);
	claim = claim_clock();
	/*
	 * The claim's owner is this process (its image id; a fork child shares
	 * it, an exec rotates it): it passes, as BSDTime does.  Root in a
	 * program that does not own the claim is isolated.
	 */
	ROW("the claim's owner, the gate claimed", null_adjtime(), 0);
	pid = clock_child(-1, 0, image, p[1], gate[0]);
	read_all(p[0], &v, sizeof(v));
	ROW("root in another program, the gate claimed", v, EPERM);
	write_all(gate[1], "g", 1);
	read_all(p[0], &v, sizeof(v));
	wait_exit(pid, 0);

	/* Granted, then revoked while the pinned image runs. */
	grant = pinned_grant(issuer, image);
	pid = clock_child(grant, uid, image, p[1], gate[0]);
	read_all(p[0], &v, sizeof(v));
	ROW("the delegate slews from its pinned image", v, 0);
	ATF_REQUIRE(auth_revoke(issuer, grant) == 0);
	write_all(gate[1], "g", 1);
	read_all(p[0], &v, sizeof(v));
	wait_exit(pid, 0);
	ROW("and not once the grant is revoked", v, EPERM);
	(void)close(grant);

	/* No grant; and a grant that pins another image. */
	pid = clock_child(-1, uid, image, p[1], gate[0]);
	read_all(p[0], &v, sizeof(v));
	ROW("the delegate uid without a grant", v, EPERM);
	write_all(gate[1], "g", 1);
	read_all(p[0], &v, sizeof(v));
	wait_exit(pid, 0);
	grant = pinned_grant(issuer, image);
	pid = clock_child(grant, uid, oimage, p[1], gate[0]);
	read_all(p[0], &v, sizeof(v));
	ROW("the delegate in an image its grant does not pin", v, EPERM);
	write_all(gate[1], "g", 1);
	read_all(p[0], &v, sizeof(v));
	wait_exit(pid, 0);
	(void)close(grant);

	(void)close(claim);
	(void)close(oimage);
	(void)close(image);
	(void)close(p[0]);
	(void)close(p[1]);
	(void)close(gate[0]);
	(void)close(gate[1]);
	(void)close(issuer);
}

/* ----------------------------------------------------------------
 * 8. Bound channel ends (cap_process(2) CAP_AUTH_BIND*, until LA3)
 * ---------------------------------------------------------------- */

/*
 * LA0 pin: rewritten by LA3 (binding).  Today CAP_AUTH_BIND ties a channel
 * end to a grant (naming.c:570, every non-sendable lookup end): any process
 * that holds the grant valid may use it, a process without it may not,
 * whatever the descriptor's travels.  LA3's chan_bind_coalition keeps the
 * reach ("the unit and its tree") without the grant as the key.  The
 * holder is the pinned image of a constrained grant.
 */
ATF_TC(bind_to_grant);
ATF_TC_HEAD(bind_to_grant, tc)
{
	atf_tc_set_md_var(tc, "descr", "an end bound to a grant (CAP_AUTH_BIND) "
	    "is EPERM in a process without the grant (the issuer's, a "
	    "sibling it was sent to, a fork child that cleared it, a pending "
	    "holder) and 0 for the holder and its fork child; a second BIND "
	    "is EALREADY; an unbound end works anywhere");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(bind_to_grant, tc)
{
	struct cap_authority_bind bind;
	struct exec_arg a;
	struct la_report pre, r;
	char pinned[MAXPATHLEN];
	int image, issuer, other, p[2], pair[2], plain[2], pregate[2], token;
	pid_t pid;

	issuer = require_issuer(tc);
	other = auth_issuer(0);
	ATF_REQUIRE(other >= 0);
	copy_image(tc, PINNED_IMAGE, pinned, sizeof(pinned));
	image = open_image(pinned);
	token = pinned_grant(issuer, image);
	channel_pair(pair);
	channel_pair(plain);
	ATF_REQUIRE(pipe(p) == 0 && pipe(pregate) == 0);

	memset(&bind, 0, sizeof(bind));
	bind.token_fd = token;
	bind.capability_fd = pair[0];
	ROW("bind through another issuer", ERRNO_OF(bind_op(CAP_AUTH_BIND, other,
	    &bind)), EPERM);
	ROW("bind", ERRNO_OF(bind_op(CAP_AUTH_BIND, issuer, &bind)), 0);
	ROW("bind again", ERRNO_OF(bind_op(CAP_AUTH_BIND, issuer, &bind)),
	    EALREADY);
	ATF_CHECK_EQ(2, grant_info(token).references);

	/*
	 * The holder (the pinned image) is forked first, the only child the
	 * grant crosses into, and waits before it installs; the siblings
	 * forked meanwhile have no descriptor of it.
	 */
	exec_arg_init(&a, token, p[1]);
	a.pregate = pregate[0];
	a.chan = pair[0];
	a.first = pinned;
	pid = spawn(install_then_exec, &a);

	/* Nobody holds the grant yet: not this process, not a sibling. */
	ROW("the issuer's process probes the bound end", probe(pair[0]),
	    EPERM);
	ROW("the issuer's process sends on it", send_byte(pair[0]), EPERM);
	ROW("a process without the grant, sent the end", sibling_probe(pair[0]),
	    EPERM);
	ROW("the unbound peer end", probe(pair[1]), 0);
	ROW("an unbound end anywhere", sibling_probe(plain[0]), 0);

	/* The holder and its tree. */
	write_all(pregate[1], "i", 1);
	read_report(p[0], &pre);
	read_report(p[0], &r);
	wait_exit(pid, 0);
	ROW("install in the holder", pre.install, 0);
	ROW("the pending holder probes the bound end", pre.probe, EPERM);
	ATF_CHECK_EQ(1, r.info.valid);
	ROW("the holder probes the bound end", r.probe, 0);
	ROW("the holder's fork child", r.child_probe, 0);
	ROW("the fork child after auth_clear", r.cleared_probe, EPERM);
	ROW("the holder sends on it", r.send, 0);

	/* After the holder's exit the grant is still consumed: nobody else. */
	ROW("the issuer's process, holder gone", probe(pair[0]), EPERM);
	ROW("a sibling, holder gone", sibling_probe(pair[0]), EPERM);

	(void)close(pair[0]);
	(void)close(pair[1]);
	(void)close(plain[0]);
	(void)close(plain[1]);
	(void)close(token);
	(void)close(image);
	(void)close(other);
	(void)close(p[0]);
	(void)close(p[1]);
	(void)close(pregate[0]);
	(void)close(pregate[1]);
	(void)close(issuer);
}

/*
 * S2 (channel-ipc-promotion.md 13, D-S2.1; review 1 M3): the binding holds
 * on the native calls too.  In a process without the grant, an end bound
 * to it refuses chan_send(2), chan_recv(2), chan_call(2), chan_ctl(2) and
 * its other commands (FIONBIO from fcntl(F_SETFL), FIOSETOWN from
 * fcntl(F_SETOWN), FIONREAD) with EPERM; poll, kevent, fstat and close
 * stay unchecked.  The same for an end that chan_pair(2) made and the
 * transition pair's end.  The unbound peer answers everything.
 */
static void
native_rows(int end, int peer, const char *what)
{
	struct chan_msg m, rep;
	struct chan_info ci;
	struct kevent kev;
	struct pollfd pfd;
	struct stat st;
	const struct timespec zero = { 0, 0 };
	char buf[16], row[128];
	int kq, n;

#define	NROW(desc, got, want) do {					\
	snprintf(row, sizeof(row), "%s: %s", what, (desc));		\
	ROW(row, (got), (want));					\
} while (0)
	/* Something for the bound end to receive, from the unbound peer. */
	memset(&m, 0, sizeof(m));
	m.cm_data = __DECONST(char *, "p");
	m.cm_len = 1;
	NROW("the unbound peer sends", ERRNO_OF(chan_send(peer, &m, 0, NULL)),
	    0);
	NROW("chan_send", ERRNO_OF(chan_send(end, &m, 0, NULL)), EPERM);
	memset(&m, 0, sizeof(m));
	m.cm_data = buf;
	m.cm_len = sizeof(buf);
	NROW("chan_recv", ERRNO_OF(chan_recv(end, &m, 0, NULL)), EPERM);
	memset(&m, 0, sizeof(m));
	m.cm_data = __DECONST(char *, "c");
	m.cm_len = 1;
	memset(&rep, 0, sizeof(rep));
	rep.cm_data = buf;
	rep.cm_len = sizeof(buf);
	/* A call waits for its reply whatever O_NONBLOCK: a past deadline. */
	NROW("chan_call", ERRNO_OF(chan_call(end, &m, &rep, 0, &zero)), EPERM);
	NROW("chan_ctl INFO", ERRNO_OF(chan_ctl(end, CHAN_CTL_INFO, &ci)),
	    EPERM);
	NROW("chan_ctl SHUTDOWN", ERRNO_OF(chan_ctl(end, CHAN_CTL_SHUTDOWN,
	    NULL)), EPERM);
	/* Clearing O_NONBLOCK (set before the bind) is a FIONBIO. */
	NROW("fcntl F_SETFL ~O_NONBLOCK", ERRNO_OF(fcntl(end, F_SETFL, 0)),
	    EPERM);
	NROW("fcntl F_SETOWN", ERRNO_OF(fcntl(end, F_SETOWN, getpid())),
	    EPERM);
	NROW("FIONREAD", ERRNO_OF(ioctl(end, FIONREAD, &n)), EPERM);
	pfd.fd = end;
	pfd.events = POLLIN;
	pfd.revents = 0;
	n = poll(&pfd, 1, 0);
	NROW("poll", n == 1 ? 0 : ERRNO_OF(n), 0);
	kq = kqueue();
	ATF_REQUIRE(kq >= 0);
	EV_SET(&kev, end, EVFILT_READ, EV_ADD, 0, 0, NULL);
	NROW("kevent EVFILT_READ", ERRNO_OF(kevent(kq, &kev, 1, NULL, 0,
	    NULL)), 0);
	(void)close(kq);
	NROW("fstat", ERRNO_OF(fstat(end, &st)), 0);
	/* The unbound peer: every command still answers. */
	NROW("the unbound peer, chan_ctl INFO", ERRNO_OF(chan_ctl(peer,
	    CHAN_CTL_INFO, &ci)), 0);
	NROW("the unbound peer, FIONREAD", ERRNO_OF(ioctl(peer, FIONREAD, &n)),
	    0);
	NROW("close", ERRNO_OF(close(end)), 0);
	(void)close(peer);
#undef NROW
}

ATF_TC(bind_native_calls);
ATF_TC_HEAD(bind_native_calls, tc)
{
	atf_tc_set_md_var(tc, "descr", "in a process without the grant a "
	    "bound end refuses chan_send, chan_recv, chan_call, chan_ctl, "
	    "FIONBIO, FIOSETOWN and FIONREAD with EPERM; poll, kevent, fstat "
	    "and close are unchecked; for chan_pair(2) and transition ends");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(bind_native_calls, tc)
{
	struct cap_authority_bind bind;
	char pinned[MAXPATHLEN];
	int image, issuer, native[2], shim[2], token;

	issuer = require_issuer(tc);
	copy_image(tc, PINNED_IMAGE, pinned, sizeof(pinned));
	image = open_image(pinned);
	token = pinned_grant(issuer, image);
	ATF_REQUIRE_MSG(chan_pair(native, CHAN_CLOEXEC, -1) == 0,
	    "chan_pair: %s", strerror(errno));
	channel_pair(shim);
	/*
	 * Receives and calls that do not wait, set before the bind (the
	 * flag is the end's): a kernel that lets a call through returns at
	 * once instead of waiting for a message or a reply.
	 */
	ATF_REQUIRE(fcntl(native[0], F_SETFL, O_NONBLOCK) == 0);
	ATF_REQUIRE(fcntl(shim[0], F_SETFL, O_NONBLOCK) == 0);

	memset(&bind, 0, sizeof(bind));
	bind.token_fd = token;
	bind.capability_fd = native[0];
	ROW("bind a chan_pair(2) end", ERRNO_OF(bind_op(CAP_AUTH_BIND, issuer,
	    &bind)), 0);
	bind.capability_fd = shim[0];
	ROW("bind a transition end", ERRNO_OF(bind_op(CAP_AUTH_BIND, issuer,
	    &bind)), 0);
	native_rows(native[0], native[1], "chan_pair(2) end");
	native_rows(shim[0], shim[1], "transition end");

	(void)close(token);
	(void)close(image);
	(void)close(issuer);
}

/*
 * LA0 pin: rewritten by LA3 (binding).  The grant binding across exec: the
 * pinned image keeps the end (the grant is valid there), another image
 * loses it (EPERM), and a pending holder (installed, not yet exec'd) is
 * refused too.  LA3's coalition binding must keep the first two answers.
 */
ATF_TC(bind_to_grant_across_exec);
ATF_TC_HEAD(bind_to_grant_across_exec, tc)
{
	atf_tc_set_md_var(tc, "descr", "a grant-bound end is EPERM while the "
	    "installed grant is pending, 0 in the pinned image and its fork "
	    "child, EPERM once that process executes another image");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(bind_to_grant_across_exec, tc)
{
	struct cap_authority_bind bind;
	struct exec_arg a;
	struct la_report pre, pinned_r, other_r;
	char pinned[MAXPATHLEN], other[MAXPATHLEN];
	int image, issuer, p[2], pair[2], token;
	pid_t pid;

	issuer = require_issuer(tc);
	copy_image(tc, PINNED_IMAGE, pinned, sizeof(pinned));
	copy_image(tc, OTHER_IMAGE, other, sizeof(other));
	image = open_image(pinned);
	token = pinned_grant(issuer, image);
	channel_pair(pair);
	ATF_REQUIRE(pipe(p) == 0);
	memset(&bind, 0, sizeof(bind));
	bind.token_fd = token;
	bind.capability_fd = pair[0];
	ROW("bind", ERRNO_OF(bind_op(CAP_AUTH_BIND, issuer, &bind)), 0);

	exec_arg_init(&a, token, p[1]);
	a.chan = pair[0];
	a.first = pinned;
	a.next = other;
	pid = spawn(install_then_exec, &a);
	read_report(p[0], &pre);
	read_report(p[0], &pinned_r);
	read_report(p[0], &other_r);
	wait_exit(pid, 0);

	ROW("install", pre.install, 0);
	ROW("pending holder probes the bound end", pre.probe, EPERM);
	ATF_CHECK_EQ(1, pinned_r.info.valid);
	ROW("the pinned image probes it", pinned_r.probe, 0);
	ROW("the pinned image's fork child", pinned_r.child_probe, 0);
	ROW("the pinned image sends on it", pinned_r.send, 0);
	ATF_CHECK_EQ(0, other_r.info.valid);
	ROW("the other image probes it", other_r.probe, EPERM);
	ROW("the other image's fork child", other_r.child_probe, EPERM);
	ROW("the other image sends on it", other_r.send, EPERM);
	ROW("exec of the other image", other_r.exec_errno, 0);

	(void)close(pair[0]);
	(void)close(pair[1]);
	(void)close(token);
	(void)close(image);
	(void)close(p[0]);
	(void)close(p[1]);
	(void)close(issuer);
}

/*
 * LA0 pin: rewritten by LA3 (binding).  CAP_AUTH_BIND_INVOCATION
 * (naming.c:363, the control channel) names one observed invocation: the
 * holder, not its fork child, and not its next execution even of the same
 * pinned image, whose stamp carries a new image id.  LA3's chan_bind_process
 * keeps these three answers.
 */
ATF_TC(bind_to_invocation);
ATF_TC_HEAD(bind_to_invocation, tc)
{
	atf_tc_set_md_var(tc, "descr", "an end bound to the invocation the "
	    "kernel stamped on a message is 0 for that process only: its fork "
	    "child is EPERM and so is its next execution of the same pinned "
	    "image (a new image id); a zero identity or image id is EINVAL");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(bind_to_invocation, tc)
{
	struct cap_authority_bind_invocation inv;
	struct mac_capability_recvmsg_v3_args rx, rx2;
	struct exec_arg a;
	struct la_report pre, first, again;
	char pinned[MAXPATHLEN];
	char byte;
	int announce[2], gate[2], image, issuer, p[2], pair[2], token;
	pid_t pid;

	issuer = require_issuer(tc);
	copy_image(tc, PINNED_IMAGE, pinned, sizeof(pinned));
	image = open_image(pinned);
	token = pinned_grant(issuer, image);
	channel_pair(pair);
	channel_pair(announce);
	ATF_REQUIRE(pipe(p) == 0 && pipe(gate) == 0);

	/* The pinned image announces itself, waits, then re-executes. */
	exec_arg_init(&a, token, p[1]);
	a.first = pinned;
	a.next = pinned;
	a.announce = announce[0];
	a.gate = gate[0];
	a.chan = pair[0];
	pid = spawn(install_then_exec, &a);
	read_report(p[0], &pre);
	ROW("install", pre.install, 0);

	/* What the kernel stamped on the pinned image's message. */
	ATF_REQUIRE_EQ_MSG(0, recv_v3(announce[1], &rx, &byte, sizeof(byte)),
	    "receive the announcement: %s", strerror(errno));
	ATF_CHECK_EQ(pid, rx.process.pid);
	ATF_CHECK_EQ(1, rx.authority.valid);
	ATF_REQUIRE(rx.process.uniqueid != 0 && rx.message.trailer.imageid != 0);

	memset(&inv, 0, sizeof(inv));
	inv.token_fd = token;
	inv.capability_fd = pair[0];
	inv.process_uniqueid = rx.process.uniqueid;
	ROW("bind with a zero image id", ERRNO_OF(bind_op(CAP_AUTH_BIND_INVOCATION,
	    issuer, &inv)), EINVAL);
	inv.process_uniqueid = 0;
	inv.process_imageid = rx.message.trailer.imageid;
	ROW("bind with a zero identity", ERRNO_OF(bind_op(CAP_AUTH_BIND_INVOCATION,
	    issuer, &inv)), EINVAL);
	inv.process_uniqueid = rx.process.uniqueid;
	ROW("bind to the invocation", ERRNO_OF(bind_op(CAP_AUTH_BIND_INVOCATION,
	    issuer, &inv)), 0);
	ROW("bind again", ERRNO_OF(bind_op(CAP_AUTH_BIND_INVOCATION, issuer, &inv)),
	    EALREADY);
	ROW("the issuer's process probes it", probe(pair[0]), EPERM);

	write_all(gate[1], "g", 1);
	read_report(p[0], &first);
	ATF_CHECK_EQ(1, first.info.valid);
	ROW("the bound invocation probes it", first.probe, 0);
	ROW("the bound invocation sends on it", first.send, 0);
	ROW("its fork child", first.child_probe, EPERM);

	/* The next execution of the same image announces with a new image id. */
	ATF_REQUIRE_EQ(0, recv_v3(announce[1], &rx2, &byte, sizeof(byte)));
	ATF_CHECK_EQ(pid, rx2.process.pid);
	ATF_CHECK_EQ(1, rx2.authority.valid);
	ATF_CHECK_EQ(rx.process.uniqueid, rx2.process.uniqueid);
	ATF_CHECK_MSG(rx2.message.trailer.imageid != rx.message.trailer.imageid,
	    "the image id did not change across exec");
	write_all(gate[1], "g", 1);
	read_report(p[0], &again);
	wait_exit(pid, 0);
	ROW("re-exec of the pinned image", again.exec_errno, 0);
	ATF_CHECK_EQ_MSG(1, again.info.valid,
	    "the grant is valid again on the same pinned image");
	ROW("the next execution probes it", again.probe, EPERM);
	ROW("the next execution sends on it", again.send, EPERM);
	ATF_CHECK_EQ(first.pid, again.pid);

	(void)close(pair[0]);
	(void)close(pair[1]);
	(void)close(announce[0]);
	(void)close(announce[1]);
	(void)close(token);
	(void)close(image);
	(void)close(p[0]);
	(void)close(p[1]);
	(void)close(gate[0]);
	(void)close(gate[1]);
	(void)close(issuer);
}

/* ----------------------------------------------------------------
 * 9. Stamp (until LA2)
 * ---------------------------------------------------------------- */

/* An anonymous sender: no grant; one message on chan, then a report. */
struct anon_arg {
	int	chan;
	int	report;
};

static int
anonymous_sender(void *varg)
{
	struct anon_arg *a = varg;
	struct la_report r;

	memset(&r, 0, sizeof(r));
	r.self = self_info(&r.info);
	r.pid = getpid();
	r.send = send_byte(a->chan);
	r.install = r.probe = r.child_probe = r.cleared_probe = r.dq_open =
	    LA_NA;
	return (write(a->report, &r, sizeof(r)) == (ssize_t)sizeof(r) ? 0 :
	    LA_HELPER_BROKEN);
}

/*
 * LA0 pin: rewritten by LA2 (stamp).  Today a received message's
 * cap_authority_stamp (MAC_CAPABILITY_RECVMSG_V3; libchannel
 * channel_message_authority) names the sender's issuer and grant identity
 * while its grant is valid, and is all zero for an anonymous sender and
 * for a holder whose grant was revoked; the message itself is delivered in
 * every case (an unbound end).  LA2 deletes the stamp and keys SwitchBoard
 * on the audit token, which the trailer carries already: these rows say
 * what the stamp distinguished, so LA2 can show the token distinguishes
 * the same senders.  The holder is the pinned image of a constrained
 * grant; the revoked holder is its next execution after the revoke.
 */
ATF_TC(stamp_names_grant_holder);
ATF_TC_HEAD(stamp_names_grant_holder, tc)
{
	atf_tc_set_md_var(tc, "descr", "a message from a grant holder carries a "
	    "valid stamp with the holder's issuer, identity, kind and uid and "
	    "the holder's generation; an anonymous sender's stamp is all "
	    "zero; a revoked holder's is too; all three are delivered");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(stamp_names_grant_holder, tc)
{
	struct mac_capability_recvmsg_v3_args rx;
	struct launch_grant_info tok;
	struct exec_arg a;
	struct anon_arg an;
	struct la_report pre, r;
	char pinned[MAXPATHLEN], byte;
	int gate[2], image, issuer, p[2], pair[2], token;
	pid_t pid;

	issuer = require_issuer(tc);
	copy_image(tc, PINNED_IMAGE, pinned, sizeof(pinned));
	image = open_image(pinned);
	channel_pair(pair);
	ATF_REQUIRE(pipe(p) == 0 && pipe(gate) == 0);

	/* A grant holder: the pinned image announces on the pair. */
	token = pinned_grant(issuer, image);
	tok = grant_info(token);
	exec_arg_init(&a, token, p[1]);
	a.first = pinned;
	a.next = pinned;
	a.announce = pair[0];
	a.gate = gate[0];
	pid = spawn(install_then_exec, &a);
	read_report(p[0], &pre);
	ROW("install", pre.install, 0);
	ATF_REQUIRE_EQ(0, recv_v3(pair[1], &rx, &byte, sizeof(byte)));
	ATF_CHECK_EQ(pid, rx.process.pid);
	ATF_CHECK_EQ_MSG(1, rx.authority.valid, "a holder's stamp is valid");
	ATF_CHECK_EQ(tok.issuer, rx.authority.issuer);
	ATF_CHECK_EQ(tok.identity, rx.authority.identity);
	ATF_CHECK_EQ(CAP_AUTH_MANAGED, rx.authority.kind);
	ATF_CHECK_EQ(0, rx.authority.uid);
	ATF_CHECK(rx.authority.generation != 0);
	ATF_CHECK_EQ(0, rx.authority.reserved);
	ATF_CHECK(rx.process.uniqueid != 0);
	ATF_CHECK(rx.message.trailer.imageid != 0);

	/*
	 * Revoke while the holder waits; its report shows the revoke, and
	 * its next execution (the same pinned image) announces again with
	 * the grant revoked.
	 */
	ATF_REQUIRE(auth_revoke(issuer, token) == 0);
	write_all(gate[1], "g", 1);
	read_report(p[0], &r);
	ATF_CHECK_EQ_MSG(rx.authority.generation, r.info.generation,
	    "the stamp's generation is the holder's");
	ATF_CHECK_EQ(0, r.info.valid);
	ATF_CHECK_EQ(1, r.info.revoked);
	ATF_REQUIRE_EQ(0, recv_v3(pair[1], &rx, &byte, sizeof(byte)));
	ATF_CHECK_EQ(pid, rx.process.pid);
	ATF_CHECK_EQ_MSG(0, rx.authority.valid, "a revoked holder's stamp is "
	    "not valid");
	ATF_CHECK_EQ(0, rx.authority.issuer);
	ATF_CHECK_EQ(0, rx.authority.identity);
	ATF_CHECK_EQ(0, rx.authority.generation);
	ATF_CHECK_MSG(rx.process.uniqueid != 0, "the process stamp is there");
	write_all(gate[1], "g", 1);
	read_report(p[0], &r);
	wait_exit(pid, 0);
	ROW("the revoked holder's re-exec", r.exec_errno, 0);
	ATF_CHECK_EQ(0, r.info.valid);
	ATF_CHECK_EQ(1, r.info.revoked);
	(void)close(token);

	/* An anonymous sender. */
	an.chan = pair[0];
	an.report = p[1];
	pid = spawn(anonymous_sender, &an);
	read_report(p[0], &r);
	wait_exit(pid, 0);
	ROW("the anonymous send", r.send, 0);
	ROW("the anonymous sender holds no grant", r.self, ENOENT);
	ATF_CHECK_EQ(0, r.info.valid);
	ATF_REQUIRE_EQ(0, recv_v3(pair[1], &rx, &byte, sizeof(byte)));
	ATF_CHECK_EQ(pid, rx.process.pid);
	ATF_CHECK_EQ_MSG(0, rx.authority.valid, "an anonymous stamp is not "
	    "valid");
	ATF_CHECK_EQ(0, rx.authority.issuer);
	ATF_CHECK_EQ(0, rx.authority.identity);
	ATF_CHECK_EQ(0, rx.authority.generation);
	ATF_CHECK_EQ(0, rx.authority.kind);
	ATF_CHECK_EQ(0, rx.authority.uid);
	ATF_CHECK_MSG(rx.process.uniqueid != 0, "the process stamp is there");

	(void)close(image);
	(void)close(pair[0]);
	(void)close(pair[1]);
	(void)close(p[0]);
	(void)close(p[1]);
	(void)close(gate[0]);
	(void)close(gate[1]);
	(void)close(issuer);
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, mint_one_step);
	ATF_TP_ADD_TC(tp, mint_refusals);
	ATF_TP_ADD_TC(tp, grant_descriptor);
	ATF_TP_ADD_TC(tp, install_once);
	ATF_TP_ADD_TC(tp, exec_pin);
	ATF_TP_ADD_TC(tp, unconstrained_grant_survives_exec);
	ATF_TP_ADD_TC(tp, role_dq_supervisor_carried);
	ATF_TP_ADD_TC(tp, revoke);
	ATF_TP_ADD_TC(tp, libdirs_per_grant);
	ATF_TP_ADD_TC(tp, self_info_clear);
	ATF_TP_ADD_TC(tp, registered_exec_attributed);
	ATF_TP_ADD_TC(tp, clock_delegation);
	ATF_TP_ADD_TC(tp, bind_to_grant);
	ATF_TP_ADD_TC(tp, bind_to_grant_across_exec);
	ATF_TP_ADD_TC(tp, bind_native_calls);
	ATF_TP_ADD_TC(tp, bind_to_invocation);
	ATF_TP_ADD_TC(tp, stamp_names_grant_holder);
	return (atf_no_error());
}
