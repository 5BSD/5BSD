/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

/*
 * The responsible process (kernel-identity-and-coalitions.md 3.1, slice
 * R1).  Every process has one: itself ("self", PID 1 and a process that
 * disclaimed) or the process an audit token names.  A fork child of a self
 * process is attributed to that parent, a fork child of any other process
 * copies its parent's attribution, and the attribution is kept across exec
 * and credential changes.  responsibility_set(2) changes it for a process
 * that has not executed since its fork: the caller itself (pd -1) or a
 * process descriptor's process.  A NULL token disclaims (self); the
 * caller's own token is always accepted; any other token needs
 * CAP_AUTH_ROLE_RESPONSIBILITY in the caller's valid launch grant and a
 * process that matches it, if only as a zombie.  kinfo_proc reports the
 * responsible process's pid (ki_rpid), uniqueid and exec generation.
 *
 * The cases call the interface through syscall(2) at its reserved number
 * (responsibility_pins.h), so on a tree that only reserves it they fail
 * with ENOSYS (SIGSYS is ignored for that).  The role cases need a test
 * issuer: the stack tier (GENERIC-TEST, kern.mac_capability.test_issuer=1,
 * plane off), DEFERRED_STACK_TIER elsewhere.  Test issuers are global, so
 * the program runs alone.  The exec held while P_INEXEC is set is pinned
 * by dq_exec_test:responsibility_in_exec_ebusy, which has the means to
 * hold an exec there.
 */

#include <sys/param.h>
#include <sys/cap_authority.h>
#include <sys/capsicum.h>
#include <sys/event.h>
#include <sys/mount.h>
#include <sys/procdesc.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/user.h>
#include <sys/wait.h>

#include <atf-c.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "responsibility_pins.h"

#define	TOKEN_HELPER	"audit_token_helper"
#define	ROLE_HELPER	"responsibility_helper"
/* The copy of the role helper a grant pins (in the work directory). */
#define	PINNED_IMAGE	"pinned_responsibility_helper"
#define	HELPER_BROKEN	2

extern char **environ;

static void
pins_init(void)
{
	/* On a tree without the call, nosys() would kill us. */
	ATF_REQUIRE(signal(SIGSYS, SIG_IGN) != SIG_ERR);
}

/* The errno of a call that must fail, or 0 if it succeeded. */
static int
fails(int rv)
{
	return (rv == -1 ? errno : 0);
}

static void
tok_get(int pd, pid_t pid, int flags, audit_token_t *tok)
{
	memset(tok, 0xa5, sizeof(*tok));
	ATF_REQUIRE_EQ_MSG(0, pin_audit_token_get(pd, pid, flags, tok),
	    "audit_token_get(%d, %d, %#x): %s", pd, (int)pid, flags,
	    strerror(errno));
}

static void
kinfo_get(pid_t pid, struct kinfo_proc *kp)
{
	size_t len;
	int mib[4];

	mib[0] = CTL_KERN;
	mib[1] = KERN_PROC;
	mib[2] = KERN_PROC_PID;
	mib[3] = pid;
	len = sizeof(*kp);
	ATF_REQUIRE_EQ_MSG(0, sysctl(mib, nitems(mib), kp, &len, NULL, 0),
	    "kern.proc.pid.%d: %s", (int)pid, strerror(errno));
	ATF_REQUIRE_EQ(sizeof(*kp), len);
}

static void
read_all(int fd, void *buf, size_t len)
{
	ssize_t n;

	while (len > 0) {
		n = read(fd, buf, len);
		if (n == -1 && errno == EINTR)
			continue;
		ATF_REQUIRE_MSG(n > 0, "read: %s", n == 0 ? "end of file" :
		    strerror(errno));
		buf = (char *)buf + n;
		len -= n;
	}
}

static void
write_all(int fd, const void *buf, size_t len)
{
	if (write(fd, buf, len) != (ssize_t)len)
		_exit(HELPER_BROKEN);
}

/*
 * The process's responsible process, as kinfo_proc reports it, must be the
 * one tok names: its pid, uniqueid and (when execgen is set) exec
 * generation.
 */
static void
check_responsible(const char *what, pid_t pid, const audit_token_t *tok,
    bool execgen)
{
	struct kinfo_proc kp;

	kinfo_get(pid, &kp);
	ATF_CHECK_EQ_MSG(audit_token_to_pid(*tok), kp.ki_rpid,
	    "%s: responsible pid %d, expected %d", what, (int)kp.ki_rpid,
	    (int)audit_token_to_pid(*tok));
	ATF_CHECK_EQ_MSG(audit_token_to_uniqueid(*tok), KP_R_UNIQUEID(&kp),
	    "%s: responsible uniqueid %ju, expected %ju", what,
	    (uintmax_t)KP_R_UNIQUEID(&kp),
	    (uintmax_t)audit_token_to_uniqueid(*tok));
	if (execgen)
		ATF_CHECK_EQ_MSG(audit_token_to_execgen(*tok),
		    KP_R_EXECGEN(&kp), "%s: responsible execgen %ju, "
		    "expected %ju", what, (uintmax_t)KP_R_EXECGEN(&kp),
		    (uintmax_t)audit_token_to_execgen(*tok));
}

/*
 * A pdfork child that first does `act' (writing its int result to the
 * report pipe), then waits for end of file on its gate.  With exec_after,
 * at the gate's first byte it executes audit_token_helper instead, which
 * writes its token to the report pipe and waits for end of file on the
 * gate.  The parent keeps the gate's write end and the report's read end.
 */
enum act { ACT_NONE, ACT_DISCLAIM, ACT_DISCLAIM_FORK };

struct kid {
	pid_t	pid;
	int	pd;
	int	gate;		/* write end */
	int	report;		/* read end */
};

static void
kid_start(const atf_tc_t *tc, struct kid *k, enum act act, bool exec_after)
{
	char path[PATH_MAX];
	int g[2], h[2], r[2], v;
	pid_t b;
	char c;

	snprintf(path, sizeof(path), "%s/%s",
	    atf_tc_get_config_var(tc, "srcdir"), TOKEN_HELPER);
	ATF_REQUIRE(pipe(g) == 0 && pipe(r) == 0);
	k->pid = pdfork(&k->pd, 0);
	ATF_REQUIRE(k->pid != -1);
	if (k->pid == 0) {
		(void)close(g[1]);
		(void)close(r[0]);
		switch (act) {
		case ACT_NONE:
			break;
		case ACT_DISCLAIM:
			v = fails(pin_responsibility_set(-1, NULL, 0));
			write_all(r[1], &v, sizeof(v));
			break;
		case ACT_DISCLAIM_FORK:
			v = fails(pin_responsibility_set(-1, NULL, 0));
			write_all(r[1], &v, sizeof(v));
			/*
			 * A fork child of the self process, which lives as
			 * long as its parent (or the image it executes) holds
			 * the write end of its own pipe: it must not read the
			 * gate, whose byte is its parent's.
			 */
			if (pipe(h) != 0)
				_exit(HELPER_BROKEN);
			b = fork();
			if (b == -1)
				_exit(HELPER_BROKEN);
			if (b == 0) {
				(void)close(h[1]);
				while (read(h[0], &c, 1) > 0)
					;
				_exit(0);
			}
			(void)close(h[0]);
			v = b;
			write_all(r[1], &v, sizeof(v));
			break;
		}
		if (exec_after) {
			if (read(g[0], &c, 1) != 1)
				_exit(HELPER_BROKEN);
			if (dup2(g[0], STDIN_FILENO) == -1 ||
			    dup2(r[1], STDOUT_FILENO) == -1)
				_exit(HELPER_BROKEN);
			execl(path, TOKEN_HELPER, (char *)NULL);
			_exit(HELPER_BROKEN);
		}
		while (read(g[0], &c, 1) > 0)
			;
		_exit(0);
	}
	ATF_REQUIRE(close(g[0]) == 0 && close(r[1]) == 0);
	k->gate = g[1];
	k->report = r[0];
}

/* Let an exec_after kid execute; its token as read after the exec. */
static void
kid_exec(struct kid *k, audit_token_t *after)
{
	ATF_REQUIRE_EQ(1, write(k->gate, "x", 1));
	read_all(k->report, after, sizeof(*after));
}

static void
kid_stop(struct kid *k)
{
	int status;

	ATF_REQUIRE(close(k->gate) == 0);
	ATF_REQUIRE_EQ(k->pid, waitpid(k->pid, &status, 0));
	ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "child %d: status %#x", (int)k->pid, status);
	(void)close(k->report);
	(void)close(k->pd);
}

ATF_TC(inherit_fork);
ATF_TC_HEAD(inherit_fork, tc)
{
	atf_tc_set_md_var(tc, "descr", "A fork child of a process that is "
	    "not self-responsible copies its parent's responsible process");
}
ATF_TC_BODY(inherit_fork, tc)
{
	struct kinfo_proc me, kp;
	struct kid k;

	pins_init();
	kid_start(tc, &k, ACT_NONE, false);
	kinfo_get(getpid(), &me);
	kinfo_get(k.pid, &kp);
	/* Every process has a responsible process. */
	ATF_CHECK_MSG(me.ki_rpid > 0, "responsible pid %d", (int)me.ki_rpid);
	ATF_CHECK(KP_R_UNIQUEID(&me) != 0);
	ATF_CHECK(KP_R_EXECGEN(&me) != 0);
	/*
	 * This program was executed, so it is not self-responsible (only
	 * PID 1 and a process that disclaimed before its first exec are):
	 * its child has the same responsible process.
	 */
	ATF_CHECK(me.ki_rpid != getpid());
	ATF_CHECK_EQ(me.ki_rpid, kp.ki_rpid);
	ATF_CHECK_EQ(KP_R_UNIQUEID(&me), KP_R_UNIQUEID(&kp));
	ATF_CHECK_EQ(KP_R_EXECGEN(&me), KP_R_EXECGEN(&kp));
	kid_stop(&k);
}

ATF_TC(ki_rpid_is_process);
ATF_TC_HEAD(ki_rpid_is_process, tc)
{
	atf_tc_set_md_var(tc, "descr", "kinfo_proc's ki_rpid is the pid of "
	    "the responsible process, whose uniqueid ki_r_uniqueid gives, "
	    "whether or not it is in a coalition");
}
ATF_TC_BODY(ki_rpid_is_process, tc)
{
	struct kinfo_proc kp;
	audit_token_t tok;
	size_t len;
	int maxproc, steps;
	pid_t pid;

	/*
	 * Walk the responsible processes from this one until a
	 * self-responsible one, one that is gone, or kern.maxproc steps (a
	 * holder of the role could attribute two processes to each other):
	 * each step names a process whose uniqueid is the one reported.
	 */
	len = sizeof(maxproc);
	ATF_REQUIRE(sysctlbyname("kern.maxproc", &maxproc, &len, NULL,
	    0) == 0);
	pid = getpid();
	for (steps = 0; steps < maxproc; steps++) {
		kinfo_get(pid, &kp);
		ATF_REQUIRE_MSG(kp.ki_rpid > 0, "process %d: responsible pid "
		    "%d (a coalition leader's pid, or 0, before R1)",
		    (int)pid, (int)kp.ki_rpid);
		ATF_REQUIRE(KP_R_UNIQUEID(&kp) != 0);
		if (kp.ki_rpid == pid) {
			ATF_CHECK_EQ(KP_UNIQUEID(&kp), KP_R_UNIQUEID(&kp));
			ATF_CHECK_EQ(KP_EXECGEN(&kp), KP_R_EXECGEN(&kp));
			break;
		}
		if (pin_audit_token_get(-1, kp.ki_rpid, AUDIT_TOKEN_MAY_EXIT,
		    &tok) != 0) {
			/* Gone and reaped: the attribution names no process. */
			ATF_REQUIRE_EQ(ESRCH, errno);
			break;
		}
		if (audit_token_to_uniqueid(tok) != KP_R_UNIQUEID(&kp))
			/* Gone, and its pid reused. */
			break;
		pid = kp.ki_rpid;
	}
}

ATF_TC(self_parent_gives_parent_token);
ATF_TC_HEAD(self_parent_gives_parent_token, tc)
{
	atf_tc_set_md_var(tc, "descr", "A self-responsible process reports "
	    "its current token; its fork child is attributed to it, with the "
	    "token it had at the fork, which the parent's exec does not change");
}
ATF_TC_BODY(self_parent_gives_parent_token, tc)
{
	audit_token_t a, after;
	struct kid k;
	int v;
	pid_t b;

	pins_init();
	kid_start(tc, &k, ACT_DISCLAIM_FORK, true);
	read_all(k.report, &v, sizeof(v));
	ATF_REQUIRE_EQ_MSG(0, v, "disclaim: %s", strerror(v));
	read_all(k.report, &v, sizeof(v));
	b = v;
	tok_get(k.pd, 0, 0, &a);
	check_responsible("the self-responsible process", k.pid, &a, true);
	check_responsible("its fork child", b, &a, true);

	/* The self process executes: it reports its new token, the child
	 * keeps the token of the fork. */
	kid_exec(&k, &after);
	ATF_REQUIRE(audit_token_to_execgen(after) !=
	    audit_token_to_execgen(a));
	check_responsible("the self-responsible process after exec", k.pid,
	    &after, true);
	check_responsible("its fork child after the parent's exec", b, &a,
	    true);
	kid_stop(&k);
}

ATF_TC(launcher_sets_pre_exec);
ATF_TC_HEAD(launcher_sets_pre_exec, tc)
{
	atf_tc_set_md_var(tc, "descr", "A launcher attributes its pdfork "
	    "child to itself before the child executes; the attribution is "
	    "kept across the child's exec");
}
ATF_TC_BODY(launcher_sets_pre_exec, tc)
{
	audit_token_t me, after;
	struct kid k;

	pins_init();
	tok_get(-1, 0, 0, &me);
	kid_start(tc, &k, ACT_NONE, true);
	ATF_REQUIRE_EQ_MSG(0, fails(pin_responsibility_set(k.pd, &me, 0)),
	    "responsibility_set(child, own token): %s", strerror(errno));
	check_responsible("the launched child", k.pid, &me, true);
	/* A second attribution before the exec is allowed too. */
	ATF_CHECK_EQ(0, fails(pin_responsibility_set(k.pd, &me, 0)));
	kid_exec(&k, &after);
	check_responsible("the launched child after its exec", k.pid, &me,
	    true);
	kid_stop(&k);
}

ATF_TC(after_exec_ebusy);
ATF_TC_HEAD(after_exec_ebusy, tc)
{
	atf_tc_set_md_var(tc, "descr", "A process that has executed since "
	    "its fork cannot be attributed (EBUSY), by itself or a launcher");
}
ATF_TC_BODY(after_exec_ebusy, tc)
{
	struct kinfo_proc before, kp;
	audit_token_t me, after;
	struct kid k;

	pins_init();
	tok_get(-1, 0, 0, &me);
	kid_start(tc, &k, ACT_NONE, true);
	kid_exec(&k, &after);
	kinfo_get(k.pid, &before);
	ATF_CHECK_EQ(EBUSY, fails(pin_responsibility_set(k.pd, NULL, 0)));
	ATF_CHECK_EQ(EBUSY, fails(pin_responsibility_set(k.pd, &me, 0)));
	kinfo_get(k.pid, &kp);
	ATF_CHECK_EQ(before.ki_rpid, kp.ki_rpid);
	ATF_CHECK_EQ(KP_R_UNIQUEID(&before), KP_R_UNIQUEID(&kp));
	/* This program was executed too. */
	ATF_CHECK_EQ(EBUSY, fails(pin_responsibility_set(-1, NULL, 0)));
	ATF_CHECK_EQ(EBUSY, fails(pin_responsibility_set(-1, &me, 0)));
	kid_stop(&k);
}

ATF_TC(disclaim_self);
ATF_TC_HEAD(disclaim_self, tc)
{
	atf_tc_set_md_var(tc, "descr", "A NULL token disclaims: a process "
	    "before its first exec becomes responsible for itself, by its own "
	    "call or its launcher's");
}
ATF_TC_BODY(disclaim_self, tc)
{
	audit_token_t tok;
	struct kid k;
	int v;

	pins_init();
	kid_start(tc, &k, ACT_DISCLAIM, false);
	read_all(k.report, &v, sizeof(v));
	ATF_CHECK_EQ_MSG(0, v, "disclaim by the process: %s", strerror(v));
	tok_get(k.pd, 0, 0, &tok);
	check_responsible("disclaimed by itself", k.pid, &tok, true);
	kid_stop(&k);

	kid_start(tc, &k, ACT_NONE, false);
	ATF_CHECK_EQ(0, fails(pin_responsibility_set(k.pd, NULL, 0)));
	tok_get(k.pd, 0, 0, &tok);
	check_responsible("disclaimed by its launcher", k.pid, &tok, true);
	kid_stop(&k);
}

ATF_TC(bad_arguments);
ATF_TC_HEAD(bad_arguments, tc)
{
	atf_tc_set_md_var(tc, "descr", "responsibility_set(2) refuses "
	    "unknown flags, a bad descriptor, a descriptor without CAP_PDKILL "
	    "and a bad token address, changing nothing");
}
ATF_TC_BODY(bad_arguments, tc)
{
	struct kinfo_proc before, kp;
	cap_rights_t rights;
	audit_token_t me;
	struct kid k;
	int limited, p[2];

	pins_init();
	tok_get(-1, 0, 0, &me);
	kid_start(tc, &k, ACT_NONE, false);
	kinfo_get(k.pid, &before);
	ATF_CHECK_EQ(EINVAL, fails(pin_responsibility_set(k.pd, NULL, 1)));
	ATF_CHECK_EQ(EINVAL, fails(pin_responsibility_set(k.pd, &me,
	    0x80000000)));
	ATF_CHECK_EQ(EBADF, fails(pin_responsibility_set(-2, NULL, 0)));
	ATF_CHECK_EQ(EBADF, fails(pin_responsibility_set(INT_MAX, NULL, 0)));
	ATF_REQUIRE(pipe(p) == 0);
	ATF_CHECK_EQ(EBADF, fails(pin_responsibility_set(p[0], NULL, 0)));
	limited = dup(k.pd);
	ATF_REQUIRE(limited >= 0);
	ATF_REQUIRE(cap_rights_limit(limited,
	    cap_rights_init(&rights, CAP_PDGETPID)) == 0);
	ATF_CHECK_EQ(ENOTCAPABLE, fails(pin_responsibility_set(limited, NULL,
	    0)));
	ATF_CHECK_EQ(EFAULT, fails(pin_responsibility_set(k.pd,
	    (const audit_token_t *)(uintptr_t)1, 0)));
	kinfo_get(k.pid, &kp);
	ATF_CHECK_EQ(before.ki_rpid, kp.ki_rpid);
	ATF_CHECK_EQ(KP_R_UNIQUEID(&before), KP_R_UNIQUEID(&kp));
	(void)close(limited);
	(void)close(p[0]);
	(void)close(p[1]);
	kid_stop(&k);
}

ATF_TC(third_party_needs_role);
ATF_TC_HEAD(third_party_needs_role, tc)
{
	atf_tc_set_md_var(tc, "descr", "Attributing a process to a third "
	    "process needs CAP_AUTH_ROLE_RESPONSIBILITY: EPERM without it, "
	    "whether or not the token names a process");
}
ATF_TC_BODY(third_party_needs_role, tc)
{
	struct kinfo_proc before, kp;
	audit_token_t other, gone;
	struct kid k, o;
	int status;
	pid_t g;

	pins_init();
	kid_start(tc, &o, ACT_NONE, false);
	tok_get(o.pd, 0, 0, &other);
	g = fork();
	ATF_REQUIRE(g != -1);
	if (g == 0)
		_exit(0);
	ATF_REQUIRE_EQ(0, pin_audit_token_get(-1, g, AUDIT_TOKEN_MAY_EXIT,
	    &gone) == 0 ? 0 : errno);
	ATF_REQUIRE_EQ(g, waitpid(g, &status, 0));

	kid_start(tc, &k, ACT_NONE, false);
	kinfo_get(k.pid, &before);
	ATF_CHECK_EQ(EPERM, fails(pin_responsibility_set(k.pd, &other, 0)));
	/* No role: refused before the token is looked up. */
	ATF_CHECK_EQ(EPERM, fails(pin_responsibility_set(k.pd, &gone, 0)));
	/* The child's own token is a third party to the caller. */
	tok_get(k.pd, 0, 0, &other);
	ATF_CHECK_EQ(EPERM, fails(pin_responsibility_set(k.pd, &other, 0)));
	kinfo_get(k.pid, &kp);
	ATF_CHECK_EQ(before.ki_rpid, kp.ki_rpid);
	ATF_CHECK_EQ(KP_R_UNIQUEID(&before), KP_R_UNIQUEID(&kp));
	kid_stop(&k);
	kid_stop(&o);
}

/*
 * The role cases: a test issuer's grant with CAP_AUTH_ROLE_RESPONSIBILITY
 * pinning a copy of responsibility_helper, installed in a child that
 * executes the copy with the tokens given; the reports come back here.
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

/*
 * Copy the role helper into the work directory: the exec of a pinned
 * image selects its grant only off a nosuid mount.  The helper is static,
 * as such an exec is set-id and its loader would take the grant's library
 * directories, of which these grants have none.
 */
static void
copy_image(const atf_tc_t *tc, char *path, size_t len)
{
	struct statfs sfs;
	char src[MAXPATHLEN], buf[65536];
	ssize_t n;
	int in, out;

	ATF_REQUIRE_MSG(statfs(".", &sfs) == 0, "statfs: %s", strerror(errno));
	ATF_REQUIRE_MSG((sfs.f_flags & MNT_NOSUID) == 0,
	    "the work directory is on a nosuid mount (%s on %s)",
	    sfs.f_fstypename, sfs.f_mntonname);
	snprintf(src, sizeof(src), "%s/%s", atf_tc_get_config_var(tc,
	    "srcdir"), ROLE_HELPER);
	in = open(src, O_RDONLY);
	ATF_REQUIRE_MSG(in >= 0, "%s: %s", src, strerror(errno));
	/* A case may mint several grants: each pins a fresh copy. */
	ATF_REQUIRE(unlink(PINNED_IMAGE) == 0 || errno == ENOENT);
	out = open(PINNED_IMAGE, O_WRONLY | O_CREAT | O_EXCL, 0755);
	ATF_REQUIRE_MSG(out >= 0, "%s: %s", PINNED_IMAGE, strerror(errno));
	while ((n = read(in, buf, sizeof(buf))) > 0)
		ATF_REQUIRE(write(out, buf, n) == n);
	ATF_REQUIRE(n == 0);
	ATF_REQUIRE(close(in) == 0 && close(out) == 0);
	ATF_REQUIRE(getcwd(path, len) != NULL);
	ATF_REQUIRE(strlcat(path, "/", len) < len);
	ATF_REQUIRE(strlcat(path, PINNED_IMAGE, len) < len);
}

static void
hex_token(const audit_token_t *tok, char *buf, size_t len)
{
	size_t i;

	ATF_REQUIRE(len > 16 * nitems(tok->__at_w));
	for (i = 0; i < nitems(tok->__at_w); i++)
		snprintf(buf + 16 * i, len - 16 * i, "%016jx",
		    (uintmax_t)tok->__at_w[i]);
}

/*
 * Run the role helper under a fresh role grant with the n tokens; its
 * reports in r.  With role false the grant carries no role; with capmode
 * the helper calls from capability mode ("capset").
 */
static void
role_helper_mode(const atf_tc_t *tc, bool role, bool capmode,
    const audit_token_t *toks, struct resp_report *r, int n)
{
	struct launch_grant_spec spec;
	char pinned[MAXPATHLEN], hex[4][16 * 8 + 1];
	char *argv[2 + 4 + 1];
	int grant, i, image, issuer, out[2], status;
	pid_t pid;

	ATF_REQUIRE(n <= (int)nitems(hex));
	issuer = require_issuer(tc);
	copy_image(tc, pinned, sizeof(pinned));
	image = open(pinned, O_RDONLY);
	ATF_REQUIRE_MSG(image >= 0, "%s: %s", pinned, strerror(errno));
	memset(&spec, 0, sizeof(spec));
	spec.version = LAUNCH_GRANT_VERSION;
	spec.mode = LG_SINGLE_USE;
	spec.role = role ? CAP_AUTH_ROLE_RESPONSIBILITY : 0;
	spec.nimages = 1;
	spec.image_fds[0] = image;
	grant = auth_grant(issuer, &spec);
	ATF_REQUIRE_MSG(grant >= 0, "auth_grant(role %#x): %s", spec.role,
	    strerror(errno));
	argv[0] = __DECONST(char *, ROLE_HELPER);
	argv[1] = __DECONST(char *, capmode ? "capset" : "set");
	for (i = 0; i < n; i++) {
		hex_token(&toks[i], hex[i], sizeof(hex[i]));
		argv[2 + i] = hex[i];
	}
	argv[2 + n] = NULL;
	ATF_REQUIRE(pipe(out) == 0);
	pid = fork();
	ATF_REQUIRE(pid != -1);
	if (pid == 0) {
		if (auth_install(grant) != 0 ||
		    dup2(out[1], STDOUT_FILENO) == -1)
			_exit(HELPER_BROKEN);
		execve(pinned, argv, environ);
		_exit(HELPER_BROKEN);
	}
	ATF_REQUIRE(close(out[1]) == 0);
	for (i = 0; i < n; i++)
		read_all(out[0], &r[i], sizeof(r[i]));
	ATF_REQUIRE_EQ(pid, waitpid(pid, &status, 0));
	ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "role helper: status %#x", status);
	(void)close(out[0]);
	(void)close(grant);
	(void)close(image);
	(void)close(issuer);
}

static void
role_helper(const atf_tc_t *tc, bool role, const audit_token_t *toks,
    struct resp_report *r, int n)
{

	role_helper_mode(tc, role, false, toks, r, n);
}

ATF_TC(third_party_with_role);
ATF_TC_HEAD(third_party_with_role, tc)
{
	atf_tc_set_md_var(tc, "descr", "With CAP_AUTH_ROLE_RESPONSIBILITY in "
	    "its valid grant a launcher attributes its child to a live third "
	    "process; the same grant without the role is refused (EPERM)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(third_party_with_role, tc)
{
	struct resp_report r;
	audit_token_t other;
	struct kid o;

	pins_init();
	kid_start(tc, &o, ACT_NONE, false);
	tok_get(o.pd, 0, 0, &other);
	role_helper(tc, false, &other, &r, 1);
	ATF_CHECK_EQ_MSG(EPERM, r.error, "without the role: %s",
	    strerror(r.error));
	ATF_CHECK(r.rpid != o.pid);
	role_helper(tc, true, &other, &r, 1);
	ATF_CHECK_EQ_MSG(0, r.error, "with the role: %s", strerror(r.error));
	ATF_CHECK_EQ(o.pid, r.rpid);
	ATF_CHECK_EQ(audit_token_to_uniqueid(other), r.r_uniqueid);
	ATF_CHECK_EQ(audit_token_to_execgen(other), r.r_execgen);
	kid_stop(&o);
}

ATF_TC(capmode_third_party_esrch);
ATF_TC_HEAD(capmode_third_party_esrch, tc)
{
	atf_tc_set_md_var(tc, "descr", "With the role but in capability mode, "
	    "a token naming a live process that is not the caller's "
	    "descendant is refused with ESRCH, as audit_token_check(2) refuses "
	    "it: a sandbox cannot probe the process table");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(capmode_third_party_esrch, tc)
{
	struct resp_report r;
	audit_token_t other;
	struct kid o;

	pins_init();
	kid_start(tc, &o, ACT_NONE, false);
	tok_get(o.pd, 0, 0, &other);
	role_helper_mode(tc, true, true, &other, &r, 1);
	ATF_CHECK_EQ_MSG(ESRCH, r.error, "capability mode: %s",
	    strerror(r.error));
	/* The same token outside capability mode is accepted. */
	role_helper(tc, true, &other, &r, 1);
	ATF_CHECK_EQ_MSG(0, r.error, "outside capability mode: %s",
	    strerror(r.error));
	ATF_CHECK_EQ(o.pid, r.rpid);
	kid_stop(&o);
}

ATF_TC(gone_requester_esrch);
ATF_TC_HEAD(gone_requester_esrch, tc)
{
	atf_tc_set_md_var(tc, "descr", "With the role, a token whose process "
	    "is gone (reaped) or that names no process is refused with ESRCH "
	    "and changes nothing");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(gone_requester_esrch, tc)
{
	struct resp_report r[2];
	audit_token_t toks[2];
	int status;
	pid_t g;

	pins_init();
	g = fork();
	ATF_REQUIRE(g != -1);
	if (g == 0)
		_exit(0);
	ATF_REQUIRE_EQ(0, pin_audit_token_get(-1, g, AUDIT_TOKEN_MAY_EXIT,
	    &toks[0]) == 0 ? 0 : errno);
	ATF_REQUIRE_EQ(g, waitpid(g, &status, 0));
	/* A live pid with a uniqueid that is not its own. */
	tok_get(-1, 0, 0, &toks[1]);
	toks[1].__at_w[0] ^= 1;
	role_helper(tc, true, toks, r, 2);
	ATF_CHECK_EQ_MSG(ESRCH, r[0].error, "reaped: %s", strerror(r[0].error));
	ATF_CHECK(r[0].rpid != g);
	ATF_CHECK_EQ_MSG(ESRCH, r[1].error, "forged: %s", strerror(r[1].error));
	ATF_CHECK(r[1].rpid != getpid());
}

ATF_TC(zombie_requester_ok);
ATF_TC_HEAD(zombie_requester_ok, tc)
{
	atf_tc_set_md_var(tc, "descr", "With the role, a token whose process "
	    "has exited but is not yet reaped still names it: the attribution "
	    "is made");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(zombie_requester_ok, tc)
{
	struct kevent ev;
	struct resp_report r;
	audit_token_t tok;
	int kq, status;
	pid_t z;

	pins_init();
	kq = kqueue();
	ATF_REQUIRE(kq >= 0);
	z = fork();
	ATF_REQUIRE(z != -1);
	if (z == 0) {
		pause();
		_exit(0);
	}
	tok_get(-1, z, 0, &tok);
	EV_SET(&ev, z, EVFILT_PROC, EV_ADD, NOTE_EXIT, 0, NULL);
	ATF_REQUIRE_EQ(0, kevent(kq, &ev, 1, NULL, 0, NULL));
	ATF_REQUIRE_EQ(0, kill(z, SIGKILL));
	/* NOTE_EXIT: the process has exited; nobody has waited for it. */
	ATF_REQUIRE_EQ(1, kevent(kq, NULL, 0, &ev, 1, NULL));
	role_helper(tc, true, &tok, &r, 1);
	ATF_CHECK_EQ_MSG(0, r.error, "zombie: %s", strerror(r.error));
	ATF_CHECK_EQ(z, r.rpid);
	ATF_CHECK_EQ(audit_token_to_uniqueid(tok), r.r_uniqueid);
	ATF_REQUIRE_EQ(z, waitpid(z, &status, 0));
	(void)close(kq);
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, inherit_fork);
	ATF_TP_ADD_TC(tp, ki_rpid_is_process);
	ATF_TP_ADD_TC(tp, self_parent_gives_parent_token);
	ATF_TP_ADD_TC(tp, launcher_sets_pre_exec);
	ATF_TP_ADD_TC(tp, after_exec_ebusy);
	ATF_TP_ADD_TC(tp, disclaim_self);
	ATF_TP_ADD_TC(tp, bad_arguments);
	ATF_TP_ADD_TC(tp, third_party_needs_role);
	ATF_TP_ADD_TC(tp, third_party_with_role);
	ATF_TP_ADD_TC(tp, capmode_third_party_esrch);
	ATF_TP_ADD_TC(tp, gone_requester_esrch);
	ATF_TP_ADD_TC(tp, zombie_requester_ok);
	return (atf_no_error());
}
