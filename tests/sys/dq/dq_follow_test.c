/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * FK1 (dq-supervision-follows-responsibility.md rev 2.3.2, 8.2):
 * supervision follows responsibility.  responsibility_set(2) naming, for a
 * process T that has not executed, a responsible process R attached to a
 * queue makes T follow-pending on R's binding; T's next exec attaches it
 * at the commit and posts DQ_OP_FOLLOW, or fails before the point of no
 * return.  Each case names its row (F-1 to F-25).  F-18 (WITNESS clean
 * over the program) is the guest run's verdict; F-24 is not runnable, as
 * P14 (no policy in this tree gives an exec a MAC transition).
 *
 * T is a fork child that has not executed and obeys commands
 * (dq_follow_t.h).  "Self" cases have an attached child P attribute T to
 * itself, holding T's process descriptor (inherited: T is the test's
 * child, not P's); they run on every tier.  Third-party cases need a role
 * launcher (a launch grant with CAP_AUTH_ROLE_RESPONSIBILITY, the helper's
 * rlaunch), so a test issuer: the stack tier (GENERIC-TEST,
 * kern.mac_capability.test_issuer=1, plane off), DEFERRED_STACK_TIER
 * elsewhere.  The race cases park the kernel (debug.dq.follow_park,
 * options DQ_FAULT_INJECTION): DEFERRED_KNOB_TIER on a kernel without it.
 *
 * Every negative pin carries a positive control (+) and a reached marker
 * (m) in the same case.  The follow gauge and the parks are host-wide: the
 * program runs alone.
 */

#include <sys/param.h>
#include <sys/cap_authority.h>
#include <sys/event.h>
#include <sys/jail.h>
#include <sys/mount.h>
#include <sys/procctl.h>
#include <sys/procdesc.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/uio.h>
#include <sys/user.h>
#include <sys/wait.h>

#include <atf-c.h>
#include <errno.h>
#include <fcntl.h>
#include <jail.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "dqt.h"
#include "dqt_tree.h"
#include "responsibility_pins.h"
#include "dq_follow_t.h"
#include "dq_libdir_pins.h"


#define	HELPER		"dq_follow_helper"
#define	IMAGE		"./image"
#define	PINNED		"pinned_follow_helper"
#define	NOBODY		65534
/*
 * The park waits' bound: the case's own ATF timeout (300 s), the only one;
 * a park comes as an event (the set or the exec reaching its point), and
 * a loaded TCG guest may take long to get there.
 */
#define	FK_PARK_WAIT_MS	(300 * 1000)

/* An errno result against the one wanted, both named in the message. */
#define	FK_CHECK_ERRNO(want, got, what) do {				\
	int _fk_got = (got);						\
									\
	ATF_CHECK_EQ_MSG((want), _fk_got, "%s: errno %d, want %d",	\
	    (what), _fk_got, (want));					\
} while (0)

extern char **environ;

/*
 * Common
 */

static int
fk_probe(const char *tag)
{
	struct stat sb;
	char p[64];

	(void)snprintf(p, sizeof(p), "dqt-probe-%s", tag);
	return (stat(p, &sb) == -1 ? errno : 0);
}

static void
fk_image(const atf_tc_t *tc)
{

	dqt_copy_helper(tc, HELPER, "image");
}

/* A kern.dq.follow counter, or UINT64_MAX when the kernel has none. */
static uint64_t
fk_counter(const char *leaf)
{
	char name[96];
	uint64_t v;
	size_t len;

	(void)snprintf(name, sizeof(name), "kern.dq.follow.%s", leaf);
	len = sizeof(v);
	if (sysctlbyname(name, &v, &len, NULL, 0) != 0 || len != sizeof(v))
		return (UINT64_MAX);
	return (v);
}

/* kern.dq.follow.pending, or UINT_MAX when the kernel has none. */
static u_int
fk_pending(void)
{
	u_int v;

	return (dqt_sysctl_get_uint("kern.dq.follow.pending", &v) ? v :
	    UINT_MAX);
}

static int
fk_status(pid_t pid, struct procctl_dq_status *ds)
{

	memset(ds, 0xa5, sizeof(*ds));
	return (procctl(P_PID, pid, PROC_DQ_STATUS, ds) == 0 ? 0 : errno);
}

static void
fk_kinfo(pid_t pid, struct kinfo_proc *kp)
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
fk_check_exit(int status, int want, const char *what)
{
	char buf[32];

	ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == want,
	    "%s: %s, want exit %d", what, dqt_status_str(status, buf,
	    sizeof(buf)), want);
}

/*
 * The process T (dq_follow_t.h): its command pipe, its report pipe and
 * what it reported so far.  T is the test's pdfork child (fkt_start), or
 * the role launcher's (pd -1; the launcher waits for it).
 */
struct fkt {
	pid_t	pid;
	int	pd;
	int	cmd;		/* write end */
	int	out;		/* read end */
	char	buf[8192];
	size_t	len, pos;
};

static void
fkt_init(struct fkt *t, int cmd, int out)
{

	ATF_REQUIRE(signal(SIGPIPE, SIG_IGN) != SIG_ERR);
	t->pid = -1;
	t->pd = -1;
	t->cmd = cmd;
	t->out = out;
	t->len = t->pos = 0;
	t->buf[0] = '\0';
}

static void
fkt_start(struct fkt *t)
{
	int cmd[2], out[2];
	pid_t pid;
	int pd;

	ATF_REQUIRE_EQ(0, pipe(cmd));
	ATF_REQUIRE_EQ(0, pipe(out));
	pid = pdfork(&pd, 0);
	ATF_REQUIRE_MSG(pid != -1, "pdfork: %s", strerror(errno));
	if (pid == 0) {
		(void)close(cmd[1]);
		(void)close(out[0]);
		fkt_loop(cmd[0], out[1]);
	}
	(void)close(cmd[0]);
	(void)close(out[1]);
	fkt_init(t, cmd[1], out[0]);
	t->pid = pid;
	t->pd = pd;
}

/* Send T a command; argv is NULL-terminated, NULL for none. */
static void
fkt_send(struct fkt *t, char op, int n, const char *const *argv)
{
	struct fkt_cmd c;
	ssize_t w;
	int i;

	memset(&c, 0, sizeof(c));
	c.op = op;
	c.n = n;
	for (i = 0; argv != NULL && argv[i] != NULL; i++) {
		ATF_REQUIRE(i < FKT_ARGS);
		ATF_REQUIRE(strlcpy(c.argv[i], argv[i], FKT_ARGLEN) <
		    FKT_ARGLEN);
	}
	/*
	 * A quit that follows an exec meets a pipe nobody reads once the
	 * image has ended: that is not an error (SIGPIPE is ignored).
	 */
	w = write(t->cmd, &c, sizeof(c));
	if (w == -1 && errno == EPIPE && op == 'q')
		return;
	ATF_REQUIRE_EQ_MSG((ssize_t)sizeof(c), w, "a command to T: %s",
	    strerror(errno));
}

/*
 * T tries argv (at most three words); on a failure it reports "exec=" and
 * waits for the next command.
 */
static void
fkt_exec_try(struct fkt *t, const char *a0, const char *a1, const char *a2)
{
	const char *argv[4];

	argv[0] = a0;
	argv[1] = a1;
	argv[2] = a1 == NULL ? NULL : a2;
	argv[3] = NULL;
	fkt_send(t, 'e', 0, argv);
}

/*
 * T executes argv, which must work: the quit behind it is read only when
 * the exec failed, so T then reports and ends instead of waiting.
 */
static void
fkt_exec(struct fkt *t, const char *a0, const char *a1, const char *a2)
{

	fkt_exec_try(t, a0, a1, a2);
	fkt_send(t, 'q', 0, NULL);
}

/*
 * Wait until needle appears in T's output after t->pos (at a line start
 * when line is true) and return its offset.  T's output ending first is a
 * failure: every writer of the pipe is T, its images and its children.
 */
/*
 * T's output on one line, for a failure reason: ATF refuses a reason with
 * a newline in it (the case is then "broken", its reason lost).
 */
static const char *
fkt_flat(struct fkt *t)
{
	static char flat[sizeof(t->buf)];
	size_t i;

	for (i = 0; i < t->len && i < sizeof(flat) - 1; i++)
		flat[i] = t->buf[i] == '\n' ? '|' : t->buf[i];
	flat[i] = '\0';
	return (flat);
}

static size_t
fkt_wait(struct fkt *t, const char *needle, bool line)
{
	char *p, *s;
	ssize_t n;

	for (;;) {
		t->buf[t->len] = '\0';
		for (s = t->buf + t->pos; (p = strstr(s, needle)) != NULL;
		    s = p + 1) {
			if (!line || p == t->buf || p[-1] == '\n')
				return ((size_t)(p - t->buf));
		}
		ATF_REQUIRE_MSG(t->len < sizeof(t->buf) - 1, "T's output "
		    "overflows: %s", fkt_flat(t));
		n = read(t->out, t->buf + t->len, sizeof(t->buf) - 1 - t->len);
		ATF_REQUIRE_MSG(n > 0, "T's output ended before \"%s\": \"%s\"",
		    needle, fkt_flat(t));
		t->len += (size_t)n;
	}
}

/* The next whole line that starts with prefix, copied to line. */
static void
fkt_line(struct fkt *t, const char *prefix, char *line, size_t len)
{
	size_t at, nl;

	at = fkt_wait(t, prefix, true);
	t->pos = at;
	nl = fkt_wait(t, "\n", false);
	ATF_REQUIRE(nl - at < len);
	memcpy(line, t->buf + at, nl - at);
	line[nl - at] = '\0';
	t->pos = nl + 1;
}

/* The value of the next report "name=<int>" (any base). */
static int
fkt_report(struct fkt *t, const char *name)
{
	char line[256], prefix[32];
	int v;

	(void)snprintf(prefix, sizeof(prefix), "%s=", name);
	fkt_line(t, prefix, line, sizeof(line));
	ATF_REQUIRE_MSG(sscanf(line + strlen(prefix), "%i", &v) == 1,
	    "T's report \"%s\"", line);
	return (v);
}

/* T's wait status, after its quit or its image's exit. */
static int
fkt_end(struct fkt *t)
{
	int status;

	ATF_REQUIRE(t->pd != -1);
	ATF_REQUIRE_MSG(pdwait(t->pd, &status, WEXITED, NULL, NULL) == 0,
	    "pdwait: %s", strerror(errno));
	(void)close(t->pd);
	(void)close(t->cmd);
	(void)close(t->out);
	t->pd = t->cmd = t->out = -1;
	return (status);
}

/*
 * P: a child attached to c (before it runs) that attributes T to itself
 * (responsibility_set(2) with its own token, T's descriptor inherited),
 * then probes tag (the positive control: its own lookup is posted).
 */
struct fk_self {
	int		 tpd;
	const char	*tag;
	uid_t		 uid;	/* (uid_t)-1, or set after the attach */
};
struct fk_self_res {
	int	set;
	int	probe;
	int	setuid;
};

static void
fk_self_body(void *arg, void *result)
{
	struct fk_self *a = arg;
	struct fk_self_res *r = result;
	audit_token_t own;

	if (a->uid != (uid_t)-1)
		r->setuid = setgid(a->uid) == 0 && setuid(a->uid) == 0 ? 0 :
		    errno;
	if (pin_audit_token_get(-1, 0, 0, &own) != 0)
		r->set = -1;
	else
		r->set = pin_responsibility_set(a->tpd, &own, 0) == 0 ? 0 :
		    errno;
	r->probe = a->tag != NULL ? fk_probe(a->tag) : 0;
}

static int
fk_self_follow_uid(struct dqt_ctl *c, int tpd, const char *tag, uid_t uid,
    pid_t *ppid)
{
	struct dqt_achild ch;
	struct fk_self a;
	struct fk_self_res r;

	a.tpd = tpd;
	a.tag = tag;
	a.uid = uid;
	memset(&r, 0, sizeof(r));
	dqt_attach_spawn(c, &ch, fk_self_body, &a);
	if (ppid != NULL)
		*ppid = ch.pid;
	dqt_attach_collect(&ch, &r, sizeof(r));
	ATF_REQUIRE_EQ_MSG(0, r.setuid, "P's setuid: %s", strerror(r.setuid));
	if (tag != NULL)
		ATF_CHECK_EQ_MSG(ENOENT, r.probe, "P's probe: %s",
		    strerror(r.probe));
	return (r.set);
}

static int
fk_self_follow(struct dqt_ctl *c, int tpd, const char *tag, pid_t *ppid)
{

	return (fk_self_follow_uid(c, tpd, tag, (uid_t)-1, ppid));
}

static void
fk_check_posted(struct dqt_ctl *c, const char *match, uint32_t op, pid_t pid,
    const char *what)
{
	struct dqt_resolve_seen rs;
	int i;

	i = dqt_find_resolve(c, match, op, 0);
	ATF_CHECK_MSG(i != -1, "%s: no RESOLVE naming %s (op %u)", what, match,
	    op);
	if (i == -1)
		return;
	dqt_resolve_at(c, i, &rs);
	ATF_CHECK_EQ_MSG(pid, rs.pid, "%s: posted by pid %d, not %d", what,
	    (int)rs.pid, (int)pid);
	ATF_CHECK_MSG((rs.caller_flags & DQ_CALLER_F_ATTACHED) != 0,
	    "%s: caller flags %#x lack ATTACHED", what, rs.caller_flags);
}

static void
fk_check_not_posted(struct dqt_ctl *c, const char *match, const char *what)
{
	int n;

	dqt_lock(c);
	n = c->nrs;
	dqt_unlock(c);
	ATF_REQUIRE_MSG(n < DQT_MAX_RESOLVES, "%d RESOLVEs recorded: the "
	    "harness may have dropped some", n);
	ATF_CHECK_EQ_MSG(0, dqt_count_resolve(c, match, 0),
	    "%s: a RESOLVE names %s", what, match);
}

/* The follow records of pid: how many, and a copy of the last. */
static int
fk_follows(struct dqt_ctl *c, pid_t pid, struct dqt_follow_seen *f)
{
	int i, n;

	n = 0;
	dqt_lock(c);
	for (i = 0; i < c->nfl; i++) {
		if (c->fl[i].pid != pid)
			continue;
		if (f != NULL)
			*f = c->fl[i];
		n++;
	}
	dqt_unlock(c);
	return (n);
}

/*
 * The one FOLLOW of pid, set by setter, with flags; no RESOLVE of pid
 * recorded before it (it precedes the new image's first lookup).
 */
static void
fk_check_follow(struct dqt_ctl *c, pid_t pid, pid_t setter, uint32_t flags,
    const char *what)
{
	struct dqt_follow_seen f;
	int i, n;

	dqt_fence(c);
	n = fk_follows(c, pid, &f);
	ATF_CHECK_EQ_MSG(1, n, "%s: %d FOLLOW records for pid %d", what, n,
	    (int)pid);
	if (n != 1)
		return;
	ATF_CHECK_EQ_MSG((uint32_t)DQ_FOLLOW_VERSION, f.version,
	    "%s: version %u", what, f.version);
	ATF_CHECK_EQ_MSG(flags, f.flags, "%s: flags %#x, want %#x", what,
	    f.flags, flags);
	ATF_CHECK_EQ_MSG(setter, f.setter_pid, "%s: setter %d, want %d",
	    what, f.setter_pid, (int)setter);
	ATF_CHECK_EQ_MSG(pid, f.caller_pid, "%s: posted by %d", what,
	    f.caller_pid);
	ATF_CHECK_EQ_MSG(0ul, (u_long)f.id, "%s: de_id %ju", what,
	    (uintmax_t)f.id);
	dqt_lock(c);
	for (i = 0; i < f.nrs; i++)
		ATF_CHECK_MSG(c->rs[i].pid != pid, "%s: RESOLVE %d (\"%s\") of "
		    "pid %d precedes its FOLLOW", what, i, c->rs[i].path,
		    (int)pid);
	dqt_unlock(c);
}

/*
 * Launch grants (stack tier), as dq_follow_pins_test: a test issuer, and a
 * copy of the helper (static) on a mount that is not nosuid.
 */
static int
fk_require_issuer(const atf_tc_t *tc)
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
		    "not anchored (vm-provider.sh STACK_TIER=1 "
		    "KERNEL_TIER=test PLANE_OFF=1)");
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

static void
fk_pinned_image(const atf_tc_t *tc, char *path, size_t len)
{
	struct statfs sfs;

	ATF_REQUIRE_MSG(statfs(".", &sfs) == 0, "statfs: %s", strerror(errno));
	ATF_REQUIRE_MSG((sfs.f_flags & MNT_NOSUID) == 0,
	    "the work directory is on a nosuid mount (%s on %s)",
	    sfs.f_fstypename, sfs.f_mntonname);
	ATF_REQUIRE(unlink(PINNED) == 0 || errno == ENOENT);
	dqt_copy_helper(tc, HELPER, PINNED);
	ATF_REQUIRE(getcwd(path, len) != NULL);
	ATF_REQUIRE(strlcat(path, "/", len) < len);
	ATF_REQUIRE(strlcat(path, PINNED, len) < len);
}

static int
fk_grant(int issuer, int image, uint32_t role)
{
	struct launch_grant_spec spec;

	memset(&spec, 0, sizeof(spec));
	spec.version = LAUNCH_GRANT_VERSION;
	spec.mode = LG_SINGLE_USE;
	spec.role = role;
	spec.nimages = 1;
	spec.image_fds[0] = image;
	return (auth_grant(issuer, &spec));
}

static void
fk_tok_get(int pd, audit_token_t *tok)
{

	memset(tok, 0xa5, sizeof(*tok));
	ATF_REQUIRE_EQ_MSG(0, pin_audit_token_get(pd, 0, 0, tok),
	    "audit_token_get(%d): %s", pd, strerror(errno));
}

/*
 * The role launcher: the pinned helper with a CAP_AUTH_ROLE_RESPONSIBILITY
 * grant runs "rlaunch": it forks T (whose pipes go to t), then attributes
 * T to each token in turn (NULL: a disclaim), reporting each "set=" on T's
 * report pipe, then waits for T.
 */
struct fk_launcher {
	pid_t		lpid;
	char		cmdfd[16];	/* T's command descriptor, by number */
	int		issuer, grant, image;	/* open while it runs: the
						   launcher's authority is
						   valid only while its issuer
						   lives (fk_launch_end) */
	struct fkt	t;
};

static void
fk_rlaunch(const atf_tc_t *tc, struct fk_launcher *l,
    const audit_token_t *const *toks, int ntok)
{
	char pinned[MAXPATHLEN], cmdfd[16], outfd[16];
	char hex[4][16 * 8 + 1];
	char *argv[4 + 4 + 1];
	int cmd[2], out[2], grant, i, image, issuer;
	size_t w;

	ATF_REQUIRE(ntok <= 4);
	issuer = fk_require_issuer(tc);
	fk_pinned_image(tc, pinned, sizeof(pinned));
	image = open(pinned, O_RDONLY);
	ATF_REQUIRE_MSG(image >= 0, "%s: %s", pinned, strerror(errno));
	grant = fk_grant(issuer, image, CAP_AUTH_ROLE_RESPONSIBILITY);
	ATF_REQUIRE_MSG(grant >= 0, "auth_grant(RESPONSIBILITY): %s",
	    strerror(errno));
	ATF_REQUIRE_EQ(0, pipe(cmd));
	ATF_REQUIRE_EQ(0, pipe(out));
	(void)snprintf(cmdfd, sizeof(cmdfd), "%d", cmd[0]);
	(void)snprintf(outfd, sizeof(outfd), "%d", out[1]);
	argv[0] = __DECONST(char *, PINNED);
	argv[1] = __DECONST(char *, "rlaunch");
	argv[2] = cmdfd;
	argv[3] = outfd;
	for (i = 0; i < ntok; i++) {
		if (toks[i] == NULL) {
			(void)strlcpy(hex[i], "-", sizeof(hex[i]));
		} else {
			for (w = 0; w < nitems(toks[i]->__at_w); w++)
				(void)snprintf(hex[i] + 16 * w,
				    sizeof(hex[i]) - 16 * w, "%016jx",
				    (uintmax_t)toks[i]->__at_w[w]);
		}
		argv[4 + i] = hex[i];
	}
	argv[4 + ntok] = NULL;
	l->lpid = fork();
	ATF_REQUIRE(l->lpid != -1);
	if (l->lpid == 0) {
		(void)close(cmd[1]);
		(void)close(out[0]);
		if (auth_install(grant) != 0)
			_exit(2);
		execve(pinned, argv, environ);
		_exit(3);
	}
	(void)close(cmd[0]);
	(void)close(out[1]);
	l->issuer = issuer;
	l->grant = grant;
	l->image = image;
	(void)strlcpy(l->cmdfd, cmdfd, sizeof(l->cmdfd));
	fkt_init(&l->t, cmd[1], out[0]);
	l->t.pid = fkt_report(&l->t, "tpid");
}

/* The n-th "set=" the launcher reported (in order): its errno and rpid. */
static int
fk_launch_set(struct fk_launcher *l, pid_t *rpidp)
{
	char line[128];
	int set, rpid;

	fkt_line(&l->t, "set=", line, sizeof(line));
	ATF_REQUIRE_MSG(sscanf(line, "set=%d rpid=%d", &set, &rpid) == 2,
	    "launcher reported \"%s\"", line);
	if (rpidp != NULL)
		*rpidp = rpid;
	return (set);
}

/* T's wait status, as the launcher saw it; the launcher's own exit. */
static int
fk_launch_end(struct fk_launcher *l)
{
	int lstatus, tstatus;

	tstatus = fkt_report(&l->t, "tstatus");
	ATF_REQUIRE_EQ(l->lpid, waitpid(l->lpid, &lstatus, 0));
	fk_check_exit(lstatus, 0, "the role launcher");
	(void)close(l->t.cmd);
	(void)close(l->t.out);
	(void)close(l->grant);
	(void)close(l->image);
	(void)close(l->issuer);
	return (tstatus);
}

/* An attached R that waits for a byte on its pipe, probes tag, exits. */
struct fk_r {
	pid_t	pid;
	int	pd;
	int	go;
};

static void
fk_r_start(struct dqt_ctl *c, struct fk_r *r, const char *tag)
{
	int go[2];
	char b;

	ATF_REQUIRE_EQ(0, pipe(go));
	r->pid = pdfork(&r->pd, 0);
	ATF_REQUIRE(r->pid != -1);
	if (r->pid == 0) {
		(void)close(go[1]);
		if (read(go[0], &b, 1) != 1)
			_exit(DQT_EXIT_NOGO);
		_exit(fk_probe(tag));
	}
	(void)close(go[0]);
	r->go = go[1];
	ATF_REQUIRE_MSG(dq_attach(c->q, r->pd) == 0, "DQ_IOC_ATTACH of R: %s",
	    strerror(errno));
}

static int
fk_r_end(struct fk_r *r)
{
	int status;

	if (r->go != -1) {
		ATF_REQUIRE_EQ(1, write(r->go, "g", 1));
		(void)close(r->go);
		r->go = -1;
	}
	ATF_REQUIRE_EQ(0, pdwait(r->pd, &status, WEXITED, NULL, NULL));
	(void)close(r->pd);
	return (status);
}

/*
 * F-1b, F-1 (order): self follow
 */

ATF_TC(f01b_self_follow_attaches);
ATF_TC_HEAD(f01b_self_follow_attaches, tc)
{
	atf_tc_set_md_var(tc, "descr", "F-1b (inverts P7): an attached P "
	    "attributes a foreign pre-exec T of its uid to itself: 0, T is "
	    "follow-pending (PROC_DQ_STATUS); T's exec attaches it: one FOLLOW "
	    "(setter P, flags 0) before the new image's first RESOLVE (the "
	    "run-time linker's), and T's lookups are posted, attached");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(f01b_self_follow_attaches, tc)
{
	struct procctl_dq_status ds;
	struct kinfo_proc kp;
	struct dqt_ctl c;
	struct fkt t;
	uint64_t committed;
	u_int pending;
	pid_t p;

	ATF_REQUIRE(signal(SIGSYS, SIG_IGN) != SIG_ERR);
	dqt_init(&c);
	pending = fk_pending();
	committed = fk_counter("committed");
	fkt_start(&t);
	ATF_REQUIRE_EQ_MSG(0, fk_self_follow(&c, t.pd, "f1b-p", &p),
	    "responsibility_set: %s", strerror(errno));
	fk_kinfo(t.pid, &kp);
	ATF_CHECK_EQ_MSG(p, kp.ki_rpid, "T's responsible pid %d, not P %d",
	    (int)kp.ki_rpid, (int)p);
	ATF_CHECK_EQ(0, fk_status(t.pid, &ds));
	ATF_CHECK_EQ_MSG((uint32_t)PROC_DQ_FOLLOW, ds.flags, "T's status "
	    "%#x", ds.flags);
	ATF_CHECK_MSG(ds.qgid != 0, "T's queue id 0");
	ATF_CHECK_EQ(pending + 1, fk_pending());
	/* A dynamic image: the run-time linker's lookup is its first. */
	fkt_exec(&t, "/bin/test", "-e", "dqt-probe-f1b-t");
	/* (m): test(1) ran its stat (1: the file does not exist). */
	fk_check_exit(fkt_end(&t), 1, "T's test -e");
	fk_check_follow(&c, t.pid, p, 0, "T's FOLLOW");
	fk_check_posted(&c, "dqt-probe-f1b-t", 0, t.pid, "T's stat");
	fk_check_posted(&c, "ld-elf.so", DQ_ROP_EXEC_INTERP, t.pid,
	    "T's run-time linker");
	/* (+) P's own lookup. */
	fk_check_posted(&c, "dqt-probe-f1b-p", DQ_ROP_STAT, p, "P's stat");
	ATF_CHECK_EQ(committed + 1, fk_counter("committed"));
	ATF_CHECK_EQ(pending, fk_pending());
	dqt_fini(&c);
}

/* F-2: setcred(2) after the exec is refused (attached). */
ATF_TC(f02_setcred_after_exec);
ATF_TC_HEAD(f02_setcred_after_exec, tc)
{
	atf_tc_set_md_var(tc, "descr", "F-2: a followed image's setcred(2) is "
	    "EPERM (it is attached); (+) the same image run by an unfollowed "
	    "process: 0");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(f02_setcred_after_exec, tc)
{
	struct dqt_ctl c;
	struct fkt t, u;

	ATF_REQUIRE(signal(SIGSYS, SIG_IGN) != SIG_ERR);
	fk_image(tc);
	dqt_init(&c);
	fkt_start(&t);
	fkt_start(&u);
	ATF_REQUIRE_EQ(0, fk_self_follow(&c, t.pd, NULL, NULL));
	fkt_exec(&t, IMAGE, "setcred", NULL);
	ATF_CHECK_EQ(EPERM, fkt_report(&t, "setcred"));
	fk_check_exit(fkt_end(&t), 0, "T");
	ATF_CHECK_EQ(1, fk_follows(&c, t.pid, NULL));
	/* (+), (m) */
	fkt_exec(&u, IMAGE, "setcred", NULL);
	ATF_CHECK_EQ(0, fkt_report(&u, "setcred"));
	fk_check_exit(fkt_end(&u), 0, "U");
	dqt_fini(&c);
}

/* F-3: a set-id image under follow runs without the id change. */
ATF_TC(f03_setid_suppressed);
ATF_TC_HEAD(f03_setid_suppressed, tc)
{
	atf_tc_set_md_var(tc, "descr", "F-3: a followed exec of a set-uid "
	    "image (owner 65534) keeps its ids (euid 0, no privilege change); "
	    "(+) an unfollowed exec of the same image gets euid 65534");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(f03_setid_suppressed, tc)
{
	struct statfs sfs;
	struct dqt_ctl c;
	struct fkt t, u;

	ATF_REQUIRE(signal(SIGSYS, SIG_IGN) != SIG_ERR);
	ATF_REQUIRE(statfs(".", &sfs) == 0);
	ATF_REQUIRE_MSG((sfs.f_flags & MNT_NOSUID) == 0, "the work directory "
	    "is nosuid");
	fk_image(tc);
	ATF_REQUIRE_EQ(0, chown("image", NOBODY, NOBODY));
	ATF_REQUIRE_EQ(0, chmod("image", 04755));
	dqt_init(&c);
	fkt_start(&t);
	fkt_start(&u);
	ATF_REQUIRE_EQ(0, fk_self_follow(&c, t.pd, NULL, NULL));
	fkt_exec(&t, IMAGE, "ids", NULL);
	ATF_CHECK_EQ(0, fkt_report(&t, "euid"));
	fk_check_exit(fkt_end(&t), 0, "T");
	ATF_CHECK_EQ(1, fk_follows(&c, t.pid, NULL));
	fkt_exec(&u, IMAGE, "ids", NULL);
	ATF_CHECK_EQ(NOBODY, fkt_report(&u, "euid"));
	fk_check_exit(fkt_end(&u), 0, "U");
	dqt_fini(&c);
}

/*
 * F-5: the queue closes between the set and the exec: EACCES, the old
 * image goes on, and the follow stays (a second exec: EACCES again).
 */
ATF_TC(f05_queue_closed_sticky);
ATF_TC_HEAD(f05_queue_closed_sticky, tc)
{
	atf_tc_set_md_var(tc, "descr", "F-5: with the follow's queue closed "
	    "before T's exec, the exec fails EACCES and T goes on running its "
	    "old image (m); it stays follow-pending: a second exec fails "
	    "EACCES too; (+) before the close, P's lookup was posted");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(f05_queue_closed_sticky, tc)
{
	struct procctl_dq_status ds;
	struct dqt_ctl c;
	struct fkt t;
	uint64_t dead;

	ATF_REQUIRE(signal(SIGSYS, SIG_IGN) != SIG_ERR);
	fk_image(tc);
	dqt_init(&c);
	fkt_start(&t);
	ATF_REQUIRE_EQ(0, fk_self_follow(&c, t.pd, "f5-p", NULL));
	dead = fk_counter("refused_dead");
	dqt_fini(&c);
	fkt_exec_try(&t, IMAGE, "open", "dqt-probe-f5-t");
	ATF_CHECK_EQ(EACCES, fkt_report(&t, "exec"));
	ATF_CHECK_EQ(0, fk_status(t.pid, &ds));
	ATF_CHECK_EQ_MSG((uint32_t)PROC_DQ_FOLLOW, ds.flags, "status %#x",
	    ds.flags);
	fkt_exec_try(&t, IMAGE, "open", "dqt-probe-f5-t");
	ATF_CHECK_EQ(EACCES, fkt_report(&t, "exec"));
	ATF_CHECK_EQ(dead + 2, fk_counter("refused_dead"));
	fkt_send(&t, 'q', 0, NULL);
	fk_check_exit(fkt_end(&t), 0, "T");
}

/*
 * F-5b (6.4, the XK1-merge checklist item 10): fexecve(2) of a
 * follow-pending process whose queue closed is EACCES at do_execve's
 * descriptor branch, after fexecve's own errors (EBADF for descriptor -1),
 * counted once in refused_dead; the follow stays.
 */
ATF_TC(f05b_fexecve_queue_closed);
ATF_TC_HEAD(f05b_fexecve_queue_closed, tc)
{
	atf_tc_set_md_var(tc, "descr", "F-5b (6.4): with the follow's queue "
	    "closed, T's fexecve(-1) is EBADF (its own error first) and "
	    "fexecve of the image EACCES (refused_dead +1); T goes on (m) and "
	    "stays follow-pending");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(f05b_fexecve_queue_closed, tc)
{
	static const char *const badfd[] = { "-", "open", "dqt-probe-f5b-t",
	    NULL };
	static const char *const img[] = { IMAGE, "open", "dqt-probe-f5b-t",
	    NULL };
	struct procctl_dq_status ds;
	struct dqt_ctl c;
	struct fkt t;
	uint64_t dead;

	ATF_REQUIRE(signal(SIGSYS, SIG_IGN) != SIG_ERR);
	fk_image(tc);
	dqt_init(&c);
	fkt_start(&t);
	ATF_REQUIRE_EQ(0, fk_self_follow(&c, t.pd, "f5b-p", NULL));
	dqt_fini(&c);
	dead = fk_counter("refused_dead");
	fkt_send(&t, 'x', 0, badfd);
	ATF_CHECK_EQ(EBADF, fkt_report(&t, "fexec"));
	ATF_CHECK_EQ(dead, fk_counter("refused_dead"));
	fkt_send(&t, 'x', 0, img);
	ATF_CHECK_EQ(EACCES, fkt_report(&t, "fexec"));
	ATF_CHECK_EQ(dead + 1, fk_counter("refused_dead"));
	ATF_CHECK_EQ(0, fk_status(t.pid, &ds));
	ATF_CHECK_EQ_MSG((uint32_t)PROC_DQ_FOLLOW, ds.flags, "status %#x",
	    ds.flags);
	fkt_send(&t, 'q', 0, NULL);
	fk_check_exit(fkt_end(&t), 0, "T");
}

/*
 * F-6, F-6b, F-6c (Q9): a controller whose queue was opened on the host and
 * whose owner then entered a jail (F-6: a jail with its own root; F-6c: a
 * jail whose path is "/", so its root is the host's) is refused at the
 * commit, before anything is posted.  A controller that only chrooted
 * (F-6b) is not jailed: T follows it.
 */
struct f6_res {
	int	open, attach, confine;
	int	follows, t_events, r_events;
	int	serve;
};
struct f6_counts {
	int	q;
	pid_t	t, r;
	int	follows, t_events, r_events;
};

static void
f6_handle(const struct dq_event *ev, void *arg)
{
	struct f6_counts *k = arg;

	if (ev->de_op == DQ_OP_FOLLOW)
		k->follows++;
	if (ev->de_caller.dc_pid == k->t)
		k->t_events++;
	if (ev->de_caller.dc_pid == k->r)
		k->r_events++;
	if (ev->de_op == DQ_OP_RESOLVE && ev->de_id != 0)
		(void)dq_reply_resolve_pass(k->q, ev->de_id);
}

/*
 * C: the controller.  Opens its queue, attaches R (its child, on the
 * host), confines itself (jid > 0: jail_attach; else chroot(dir)), lets R
 * attribute T to itself, then serves until T exits and reports.
 */
static void __dead2
f6_controller(int jid, const char *dir, int tpd, pid_t t, int rep, int rs)
{
	struct f6_counts k;
	struct f6_res r;
	audit_token_t own;
	int go[2], rpd, rres;
	char b;

	memset(&r, 0, sizeof(r));
	memset(&k, 0, sizeof(k));
	k.t = t;
	k.q = dq_open();
	r.open = k.q == -1 ? errno : 0;
	if (k.q == -1 || pipe(go) != 0)
		goto out;
	k.r = pdfork(&rpd, 0);
	if (k.r == 0) {
		/* R: attached to C's queue, on the host; follows T to it. */
		(void)close(go[1]);
		if (read(go[0], &b, 1) != 1)
			_exit(DQT_EXIT_NOGO);
		if (pin_audit_token_get(-1, 0, 0, &own) != 0)
			_exit(120);
		rres = pin_responsibility_set(tpd, &own, 0) == 0 ? 0 : errno;
		/* The test drives T once R's set is done. */
		if (write(rs, &rres, sizeof(rres)) != sizeof(rres))
			_exit(122);
		(void)fk_probe("f6-r");
		_exit(rres);
	}
	(void)close(go[0]);
	(void)close(rs);
	r.attach = dq_attach(k.q, rpd) == 0 ? 0 : errno;
	if (jid > 0 && dir != NULL) {
		/*
		 * F-6d: a directory held open, so jail_attach fails in
		 * pwd_chroot_chdir (chroot_refuse_vdir_fds: any open
		 * directory, whatever kern.chroot_allow_open_directories
		 * says), after the OSD call, and is undone (e_revert_osd);
		 * C stays in prison0.
		 */
		if (open(dir, O_RDONLY | O_DIRECTORY) == -1)
			r.confine = -1;
		else
			r.confine = jail_attach(jid) == 0 ? 0 : errno;
	} else if (jid > 0)
		r.confine = jail_attach(jid) == 0 ? 0 : errno;
	else
		r.confine = chroot(dir) == 0 ? 0 : errno;
	if (r.attach != 0 ||
	    (r.confine != 0 && !(jid > 0 && dir != NULL && r.confine > 0)))
		goto out;
	(void)write(go[1], "g", 1);
	r.serve = dqt_serve_until(k.q, tpd, NULL, f6_handle, &k, INFTIM);
	r.follows = k.follows;
	r.t_events = k.t_events;
	r.r_events = k.r_events;
	(void)pdwait(rpd, &rres, WEXITED, NULL, NULL);
out:
	_exit(write(rep, &r, sizeof(r)) == sizeof(r) ? 0 : 121);
}

/*
 * Run C confined by jail jid (> 0) or chroot(dir), or (both) by a
 * jail_attach that the open directory dir makes fail, and T's exec of the
 * image's open; *line gets T's first report.
 */
static void
f6_run(int jid, const char *dir, struct f6_res *r, char *line, size_t len)
{
	struct fkt t;
	pid_t cpid;
	int rep[2], rs[2], rset, status;

	fkt_start(&t);
	ATF_REQUIRE_EQ(0, pipe(rep));
	ATF_REQUIRE_EQ(0, pipe(rs));
	cpid = fork();
	ATF_REQUIRE(cpid != -1);
	if (cpid == 0) {
		(void)close(rep[0]);
		(void)close(rs[0]);
		f6_controller(jid, dir, t.pd, t.pid, rep[1], rs[1]);
	}
	(void)close(rep[1]);
	(void)close(rs[1]);
	ATF_REQUIRE_EQ_MSG(sizeof(rset), dqt_read_full(rs[0], &rset,
	    sizeof(rset)), "R did not report its set");
	(void)close(rs[0]);
	ATF_REQUIRE_EQ_MSG(0, rset, "R's responsibility_set: %s",
	    strerror(rset));
	fkt_exec_try(&t, IMAGE, "open", "dqt-probe-f6-t");
	fkt_line(&t, "", line, len);
	fkt_send(&t, 'q', 0, NULL);
	fk_check_exit(fkt_end(&t), 0, "T");
	memset(r, 0, sizeof(*r));
	ATF_REQUIRE_EQ(sizeof(*r), dqt_read_full(rep[0], r, sizeof(*r)));
	ATF_REQUIRE_EQ(cpid, waitpid(cpid, &status, 0));
	fk_check_exit(status, 0, "the controller");
	(void)close(rep[0]);
	ATF_REQUIRE_EQ(0, r->open);
	ATF_REQUIRE_EQ(0, r->attach);
	ATF_REQUIRE_EQ_MSG(jid > 0 && dir != NULL ? EPERM : 0, r->confine,
	    "the controller's jail_attach or chroot: %s",
	    r->confine == -1 ? "no directory" : strerror(r->confine));
	ATF_CHECK_EQ(0, r->serve);
	ATF_CHECK_MSG(r->r_events > 0, "(+) R's lookup did not reach the "
	    "controller");
}

/* T is refused before anything reaches the jailed controller. */
static void
f6_check_refused(const struct f6_res *r, const char *line, uint64_t refused)
{

	ATF_CHECK_MSG(strcmp(line, "exec=1") == 0, "T reported \"%s\", want "
	    "exec=1 (EPERM)", line);
	ATF_CHECK_EQ_MSG(0, r->follows, "%d FOLLOW records", r->follows);
	ATF_CHECK_EQ_MSG(0, r->t_events, "%d events of T", r->t_events);
	ATF_CHECK_EQ(refused + 1, fk_counter("refused_attach"));
}

static int
f6_jail(const char *name, const char *path)
{
	int jid;

	jid = jail_setv(JAIL_CREATE, "path", path, "name", name, "persist",
	    NULL, NULL);
	ATF_REQUIRE_MSG(jid > 0, "jail_set %s: %s", name, jail_errmsg);
	return (jid);
}

static void
f6_jail_remove(const char *name)
{
	int jid;

	jid = jail_getid(name);
	if (jid > 0)
		(void)jail_remove(jid);
}

static void
f6_subdir(char *path, size_t len, const char *name)
{

	ATF_REQUIRE(mkdir(name, 0755) == 0 || errno == EEXIST);
	ATF_REQUIRE(getcwd(path, len) != NULL);
	ATF_REQUIRE(strlcat(path, "/", len) < len);
	ATF_REQUIRE(strlcat(path, name, len) < len);
}

ATF_TC_WITH_CLEANUP(f06_jailed_controller);
ATF_TC_HEAD(f06_jailed_controller, tc)
{
	atf_tc_set_md_var(tc, "descr", "F-6 (Q9): a controller that opened "
	    "its queue on the host and then entered a jail with a root of its "
	    "own: T, attributed to its attached R, fails its exec EPERM "
	    "before anything is posted (no FOLLOW, no event of T, "
	    "refused_attach +1); (m) T reported; (+) R's own lookup reached "
	    "the controller");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(f06_jailed_controller, tc)
{
	char line[64], path[MAXPATHLEN];
	struct f6_res r;
	uint64_t refused;

	ATF_REQUIRE(signal(SIGSYS, SIG_IGN) != SIG_ERR);
	fk_image(tc);
	f6_subdir(path, sizeof(path), "f6-jail");
	refused = fk_counter("refused_attach");
	f6_run(f6_jail("dqfk_f6", path), NULL, &r, line, sizeof(line));
	f6_check_refused(&r, line, refused);
}
ATF_TC_CLEANUP(f06_jailed_controller, tc)
{

	f6_jail_remove("dqfk_f6");
}

ATF_TC(f06b_chrooted_controller);
ATF_TC_HEAD(f06b_chrooted_controller, tc)
{
	atf_tc_set_md_var(tc, "descr", "F-6b (Q9, review 1 M1): a controller "
	    "that opened its queue on the host and then chrooted is not "
	    "jailed: T, attributed to its attached R, follows it (one "
	    "FOLLOW; T's open reaches the controller, m), refused_attach "
	    "unchanged");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(f06b_chrooted_controller, tc)
{
	char line[64], path[MAXPATHLEN];
	struct f6_res r;
	uint64_t refused;

	ATF_REQUIRE(signal(SIGSYS, SIG_IGN) != SIG_ERR);
	fk_image(tc);
	f6_subdir(path, sizeof(path), "f6-chroot");
	refused = fk_counter("refused_attach");
	f6_run(0, path, &r, line, sizeof(line));
	ATF_CHECK_MSG(strcmp(line, "open=2") == 0, "T reported \"%s\", want "
	    "open=2 (its image ran: ENOENT)", line);
	ATF_CHECK_EQ_MSG(1, r.follows, "%d FOLLOW records", r.follows);
	ATF_CHECK_MSG(r.t_events > 0, "no event of T reached the chrooted "
	    "controller");
	ATF_CHECK_EQ(refused, fk_counter("refused_attach"));
}

ATF_TC_WITH_CLEANUP(f06c_jail_path_root);
ATF_TC_HEAD(f06c_jail_path_root, tc)
{
	atf_tc_set_md_var(tc, "descr", "F-6c (Q9, review 1 M1): a controller "
	    "that entered a jail whose path is \"/\" (its root is the host's) "
	    "is jailed: T's exec fails EPERM before anything is posted "
	    "(refused_attach +1); (m) T reported; (+) R's lookup reached the "
	    "controller");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(f06c_jail_path_root, tc)
{
	char line[64];
	struct f6_res r;
	uint64_t refused;

	ATF_REQUIRE(signal(SIGSYS, SIG_IGN) != SIG_ERR);
	fk_image(tc);
	refused = fk_counter("refused_attach");
	f6_run(f6_jail("dqfk_f6c", "/"), NULL, &r, line, sizeof(line));
	f6_check_refused(&r, line, refused);
}
ATF_TC_CLEANUP(f06c_jail_path_root, tc)
{

	f6_jail_remove("dqfk_f6c");
}

/*
 * F-6d (review 2 L-2): the revert path of jail_attach(2).  C holds a
 * directory open, so its jail_attach fails (EPERM) in pwd_chroot_chdir,
 * which refuses any open directory, after the PR_METHOD_ATTACH call, and
 * kern_jail.c calls the method again with the old prison.  C is still in
 * prison0, so T follows it.  A method that missed the revert would leave
 * C's queue marked jailed and refuse T (exec=1).
 */

ATF_TC_WITH_CLEANUP(f06d_jail_attach_reverted);
ATF_TC_HEAD(f06d_jail_attach_reverted, tc)
{
	atf_tc_set_md_var(tc, "descr", "F-6d (review 2 L-2): a controller "
	    "whose jail_attach is undone after the OSD call (an open "
	    "directory: EPERM from pwd_chroot_chdir) stays "
	    "unjailed: T, attributed to its attached R, follows it (one "
	    "FOLLOW, its open reaches the controller), refused_attach "
	    "unchanged");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(f06d_jail_attach_reverted, tc)
{
	char line[64], path[MAXPATHLEN];
	struct f6_res r;
	uint64_t refused;

	ATF_REQUIRE(signal(SIGSYS, SIG_IGN) != SIG_ERR);
	fk_image(tc);
	f6_subdir(path, sizeof(path), "f6d-dir");
	refused = fk_counter("refused_attach");
	f6_run(f6_jail("dqfk_f6d", "/"), path, &r, line, sizeof(line));
	ATF_CHECK_MSG(strcmp(line, "open=2") == 0, "T reported \"%s\", want "
	    "open=2 (followed; its image ran: ENOENT)", line);
	ATF_CHECK_EQ_MSG(1, r.follows, "%d FOLLOW records", r.follows);
	ATF_CHECK_MSG(r.t_events > 0, "no event of T reached the controller");
	ATF_CHECK_EQ(refused, fk_counter("refused_attach"));
}
ATF_TC_CLEANUP(f06d_jail_attach_reverted, tc)
{

	f6_jail_remove("dqfk_f6d");
}

/*
 * F-7: sticky.  T follows Q (P on Q); a disclaim, an unsupervised R and
 * another binding are EBUSY; the same binding is 0; T ends up on Q.
 */
ATF_TC(f07_sticky_reattribution);
ATF_TC_HEAD(f07_sticky_reattribution, tc)
{
	atf_tc_set_md_var(tc, "descr", "F-7 (Q4): a follow-pending T: a "
	    "disclaim, an attribution to an unsupervised process and to a "
	    "process of another queue are EBUSY; to the same binding again, by "
	    "a second process P' of that queue, 0; T's exec attaches it to the "
	    "first queue (m: its open is posted there, not on the other), and "
	    "its FOLLOW names the setter that created the follow, P, not P' "
	    "(review 1 L2)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(f07_sticky_reattribution, tc)
{
	struct dqt_ctl c, c2;
	audit_token_t own;
	struct fkt t;
	pid_t p, p1, p2;

	ATF_REQUIRE(signal(SIGSYS, SIG_IGN) != SIG_ERR);
	fk_image(tc);
	dqt_init(&c);
	dqt_init(&c2);
	fkt_start(&t);
	ATF_REQUIRE_EQ(0, fk_self_follow(&c, t.pd, NULL, &p));
	/* Disclaim (the test holds T's descriptor). */
	ATF_CHECK_EQ(-1, pin_responsibility_set(t.pd, NULL, 0));
	ATF_CHECK_EQ(EBUSY, errno);
	/* An unsupervised R: the test itself. */
	ATF_REQUIRE_EQ(0, pin_audit_token_get(-1, 0, 0, &own));
	ATF_CHECK_EQ(-1, pin_responsibility_set(t.pd, &own, 0));
	ATF_CHECK_EQ(EBUSY, errno);
	/* Another binding; (+) its P's lookup is posted there. */
	ATF_CHECK_EQ(EBUSY, fk_self_follow(&c2, t.pd, "f7-p2", &p2));
	fk_check_posted(&c2, "dqt-probe-f7-p2", DQ_ROP_STAT, p2, "P2's stat");
	/*
	 * The same binding, by another process P' of the queue: 0, and the
	 * setter stays P (P' was not checked against T: no follow created).
	 */
	ATF_CHECK_EQ(0, fk_self_follow(&c, t.pd, NULL, &p1));
	ATF_CHECK(p1 != p);
	fkt_exec(&t, IMAGE, "open", "dqt-probe-f7-t");
	ATF_CHECK_EQ(ENOENT, fkt_report(&t, "open"));
	fk_check_exit(fkt_end(&t), 0, "T");
	fk_check_follow(&c, t.pid, p, 0, "T's FOLLOW");
	fk_check_posted(&c, "dqt-probe-f7-t", 0, t.pid, "T's open");
	fk_check_not_posted(&c2, "dqt-probe-f7-t", "T's open on the other "
	    "queue");
	dqt_fini(&c2);
	dqt_fini(&c);
}

/* F-8: an attached T keeps its binding whatever it is attributed to. */
ATF_TC(f08_attached_target_stays);
ATF_TC_HEAD(f08_attached_target_stays, tc)
{
	atf_tc_set_md_var(tc, "descr", "F-8: T attached to Q2 is attributed "
	    "to P attached to Q: 0, T's responsible pid is P; T stays on Q2: "
	    "its exec's lookups are posted on Q2 (m), none on Q, no FOLLOW; "
	    "(+) P's lookup is posted on Q");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(f08_attached_target_stays, tc)
{
	struct kinfo_proc kp;
	struct dqt_ctl c, c2;
	struct fkt t;
	pid_t p;

	ATF_REQUIRE(signal(SIGSYS, SIG_IGN) != SIG_ERR);
	fk_image(tc);
	dqt_init(&c);
	dqt_init(&c2);
	fkt_start(&t);
	ATF_REQUIRE_MSG(dq_attach(c2.q, t.pd) == 0, "attach T to Q2: %s",
	    strerror(errno));
	ATF_CHECK_EQ(0, fk_self_follow(&c, t.pd, "f8-p", &p));
	fk_kinfo(t.pid, &kp);
	ATF_CHECK_EQ(p, kp.ki_rpid);
	fkt_exec(&t, IMAGE, "open", "dqt-probe-f8-t");
	ATF_CHECK_EQ(ENOENT, fkt_report(&t, "open"));
	fk_check_exit(fkt_end(&t), 0, "T");
	fk_check_posted(&c2, "dqt-probe-f8-t", 0, t.pid, "T's open on Q2");
	fk_check_not_posted(&c, "dqt-probe-f8-t", "T's open on Q");
	dqt_fence(&c);
	ATF_CHECK_EQ(0, fk_follows(&c, t.pid, NULL));
	fk_check_posted(&c, "dqt-probe-f8-p", DQ_ROP_STAT, p, "P's stat");
	dqt_fini(&c2);
	dqt_fini(&c);
}

/* F-9: the fork child of a follow-pending T follows too (INHERITED). */
ATF_TC(f09_fork_child_inherits);
ATF_TC_HEAD(f09_fork_child_inherits, tc)
{
	atf_tc_set_md_var(tc, "descr", "F-9: a follow-pending T forks C before "
	    "its exec; C's exec attaches it (FOLLOW with INHERITED, setter P; "
	    "its open posted, m); T's own exec too (FOLLOW without "
	    "INHERITED)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(f09_fork_child_inherits, tc)
{
	const char *argv[] = { IMAGE, "open", "dqt-probe-f9-c", NULL };
	struct dqt_ctl c;
	struct fkt t;
	pid_t child, p;

	ATF_REQUIRE(signal(SIGSYS, SIG_IGN) != SIG_ERR);
	fk_image(tc);
	dqt_init(&c);
	fkt_start(&t);
	ATF_REQUIRE_EQ(0, fk_self_follow(&c, t.pd, NULL, &p));
	fkt_send(&t, 'f', 0, argv);
	child = fkt_report(&t, "child");
	ATF_REQUIRE_MSG(child > 0, "fork: %s", strerror(-child));
	ATF_CHECK_EQ(ENOENT, fkt_report(&t, "open"));
	fkt_exec(&t, IMAGE, "open", "dqt-probe-f9-t");
	ATF_CHECK_EQ(ENOENT, fkt_report(&t, "open"));
	fk_check_exit(fkt_end(&t), 0, "T");
	fk_check_follow(&c, child, p, DQ_FOLLOW_F_INHERITED, "C's FOLLOW");
	fk_check_follow(&c, t.pid, p, 0, "T's FOLLOW");
	fk_check_posted(&c, "dqt-probe-f9-c", 0, child, "C's open");
	fk_check_posted(&c, "dqt-probe-f9-t", 0, t.pid, "T's open");
	dqt_fini(&c);
}

/*
 * F-11: DQ_IOC_ATTACH of a follow-pending T: another queue EBUSY; its own
 * binding's queue attaches it and takes the follow over.
 */
ATF_TC(f11_attach_of_pending);
ATF_TC_HEAD(f11_attach_of_pending, tc)
{
	atf_tc_set_md_var(tc, "descr", "F-11 (R-D9): DQ_IOC_ATTACH of a "
	    "follow-pending T by another queue is EBUSY; by its binding's own "
	    "queue 0, T is then attached (status ATTACHED, the follow gauge "
	    "back), and its exec posts no FOLLOW; its open is posted (m)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(f11_attach_of_pending, tc)
{
	struct procctl_dq_status ds;
	struct dqt_ctl c, c2;
	struct fkt t;
	u_int pending;

	ATF_REQUIRE(signal(SIGSYS, SIG_IGN) != SIG_ERR);
	fk_image(tc);
	dqt_init(&c);
	dqt_init(&c2);
	pending = fk_pending();
	fkt_start(&t);
	ATF_REQUIRE_EQ(0, fk_self_follow(&c, t.pd, NULL, NULL));
	ATF_CHECK_EQ(-1, dq_attach(c2.q, t.pd));
	ATF_CHECK_EQ(EBUSY, errno);
	ATF_CHECK_EQ_MSG(0, dq_attach(c.q, t.pd), "attach by its own queue: "
	    "%s", strerror(errno));
	ATF_CHECK_EQ(0, fk_status(t.pid, &ds));
	ATF_CHECK_EQ_MSG((uint32_t)PROC_DQ_ATTACHED, ds.flags, "status %#x",
	    ds.flags);
	ATF_CHECK_EQ(pending, fk_pending());
	fkt_exec(&t, IMAGE, "open", "dqt-probe-f11-t");
	ATF_CHECK_EQ(ENOENT, fkt_report(&t, "open"));
	fk_check_exit(fkt_end(&t), 0, "T");
	fk_check_posted(&c, "dqt-probe-f11-t", 0, t.pid, "T's open");
	dqt_fence(&c);
	ATF_CHECK_EQ(0, fk_follows(&c, t.pid, NULL));
	dqt_fini(&c2);
	dqt_fini(&c);
}

/*
 * F-12: Part A entry of a follow-pending T: into a jail bound to another
 * queue EPERM; into one bound to its own binding it attaches.
 */
static int
fk_jail_bound(const char *name, int q)
{
	struct iovec iov[8];
	int jd, jid, bjid;

	jid = jail_setv(JAIL_CREATE, "path", "/", "name", name, "persist",
	    NULL, NULL);
	ATF_REQUIRE_MSG(jid > 0, "jail_set %s: %s", name, jail_errmsg);
	jd = -1;
	iov[0].iov_base = __DECONST(char *, "jid");
	iov[0].iov_len = sizeof("jid");
	iov[1].iov_base = &jid;
	iov[1].iov_len = sizeof(jid);
	iov[2].iov_base = __DECONST(char *, "desc");
	iov[2].iov_len = sizeof("desc");
	iov[3].iov_base = &jd;
	iov[3].iov_len = sizeof(jd);
	ATF_REQUIRE_EQ_MSG(jid, jail_get(iov, 4, JAIL_GET_DESC),
	    "jail_get desc: %s", strerror(errno));
	ATF_REQUIRE_EQ_MSG(0, dq_jail_bind(q, jd, -1, 0, &bjid, NULL),
	    "DQ_IOC_JAIL_BIND %s: %s", name, strerror(errno));
	ATF_REQUIRE_EQ(jid, bjid);
	(void)close(jd);
	return (jid);
}

ATF_TC_WITH_CLEANUP(f12_jail_entry_of_pending);
ATF_TC_HEAD(f12_jail_entry_of_pending, tc)
{
	atf_tc_set_md_var(tc, "descr", "F-12 (R-D9): a follow-pending T's "
	    "jail_attach into a jail bound to another queue is EPERM "
	    "(kern.dq.jail.refused_follow +1), and T is still follow-pending; "
	    "into a jail bound to its own binding 0, T is attached (status "
	    "ATTACHED, the follow gauge back)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(f12_jail_entry_of_pending, tc)
{
	struct procctl_dq_status ds;
	struct dqt_ctl c, c2;
	struct fkt t;
	uint64_t refused;
	u_int pending;
	int jid, jid2;
	size_t len;

	ATF_REQUIRE(signal(SIGSYS, SIG_IGN) != SIG_ERR);
	dqt_init(&c);
	dqt_init(&c2);
	jid = fk_jail_bound("dqfk_f12", c.q);
	jid2 = fk_jail_bound("dqfk_f12b", c2.q);
	pending = fk_pending();
	fkt_start(&t);
	ATF_REQUIRE_EQ(0, fk_self_follow(&c, t.pd, NULL, NULL));
	len = sizeof(refused);
	if (sysctlbyname("kern.dq.jail.refused_follow", &refused, &len, NULL,
	    0) != 0)
		refused = UINT64_MAX;
	fkt_send(&t, 'j', jid2, NULL);
	ATF_CHECK_EQ(EPERM, fkt_report(&t, "jail"));
	{
		uint64_t after;

		len = sizeof(after);
		ATF_CHECK(sysctlbyname("kern.dq.jail.refused_follow", &after,
		    &len, NULL, 0) == 0 && after == refused + 1);
	}
	ATF_CHECK_EQ(0, fk_status(t.pid, &ds));
	ATF_CHECK_EQ_MSG((uint32_t)PROC_DQ_FOLLOW, ds.flags, "status %#x",
	    ds.flags);
	fkt_send(&t, 'j', jid, NULL);
	ATF_CHECK_EQ(0, fkt_report(&t, "jail"));
	ATF_CHECK_EQ(0, fk_status(t.pid, &ds));
	ATF_CHECK_EQ_MSG((uint32_t)PROC_DQ_ATTACHED, ds.flags, "status %#x",
	    ds.flags);
	ATF_CHECK_EQ(pending, fk_pending());
	fkt_send(&t, 'q', 0, NULL);
	fk_check_exit(fkt_end(&t), 0, "T");
	dqt_fini(&c2);
	dqt_fini(&c);
}
ATF_TC_CLEANUP(f12_jail_entry_of_pending, tc)
{
	int jid;

	if ((jid = jail_getid("dqfk_f12")) > 0)
		(void)jail_remove(jid);
	if ((jid = jail_getid("dqfk_f12b")) > 0)
		(void)jail_remove(jid);
}

/*
 * F-13: a full queue at the commit: T is attached and the FOLLOW is
 * dropped (a de_seq gap, kern.dq.follow.dropped +1).
 */
ATF_TC(f13_full_queue_drops_record);
ATF_TC_HEAD(f13_full_queue_drops_record, tc)
{
	atf_tc_set_md_var(tc, "descr", "F-13 (Q16): with the queue full (depth "
	    "1, a held RESOLVE in it), T's commit attaches it and drops the "
	    "FOLLOW (dropped +1, a de_seq gap); its image's lookups, posted "
	    "once room is made, are T's, attached (m: its open)");
	atf_tc_set_md_var(tc, "require.user", "root");
}

static void
f13_k(void *arg __unused, void *result)
{
	int *r = result;

	*r = fk_probe("f13-k");
}

ATF_TC_BODY(f13_full_queue_drops_record, tc)
{
	struct dqt_sleepwatch w;
	struct dqt_achild k;
	struct pollfd pfd;
	struct dqt_ctl c;
	struct fkt t;
	uint64_t dropped;
	unsigned gaps;
	int kr;

	ATF_REQUIRE(signal(SIGSYS, SIG_IGN) != SIG_ERR);
	fk_image(tc);
	dqt_init(&c);
	fkt_start(&t);
	ATF_REQUIRE_EQ(0, fk_self_follow(&c, t.pd, NULL, NULL));
	dropped = fk_counter("dropped");
	dqt_fence(&c);
	dqt_lock(&c);
	gaps = c.gaps;
	dqt_unlock(&c);
	/*
	 * The event that T's commit is done: its new image's first lookup
	 * (libc's start-up reads its malloc options before main) waits for
	 * room in the full queue, "dqfull".  Up before anything waits.
	 */
	ATF_REQUIRE_EQ_MSG(0, dqt_sleepwatch_start(&w, "dqfull"),
	    "dtrace on sched:::sleep (dtraceall preloaded?)");
	dqt_pause(&c);
	ATF_REQUIRE_EQ(0, dq_set_queue_depth(c.q, 1));
	/* K's lookup fills the queue, which becomes readable. */
	dqt_attach_spawn(&c, &k, f13_k, NULL);
	pfd.fd = c.q;
	pfd.events = POLLIN;
	pfd.revents = 0;
	ATF_REQUIRE_EQ_MSG(1, poll(&pfd, 1, INFTIM), "poll: %s",
	    strerror(errno));
	/* T's commit drops the FOLLOW; its image then waits for room. */
	fkt_exec(&t, IMAGE, "open", "dqt-probe-f13-t");
	ATF_REQUIRE_MSG(dqt_sleepwatch_next(&w, t.pid), "T's image never "
	    "waited for room in the full queue");
	ATF_CHECK_EQ(dropped + 1, fk_counter("dropped"));
	dqt_resume(&c);
	dqt_sleepwatch_stop(&w);
	kr = -1;
	dqt_attach_collect(&k, &kr, sizeof(kr));
	ATF_CHECK_EQ_MSG(ENOENT, kr, "K's stat: %d", kr);
	/* (m): T's image ran, attached. */
	ATF_CHECK_EQ(ENOENT, fkt_report(&t, "open"));
	fk_check_exit(fkt_end(&t), 0, "T");
	dqt_fence(&c);
	ATF_CHECK_EQ(0, fk_follows(&c, t.pid, NULL));
	dqt_lock(&c);
	ATF_CHECK_MSG(c.gaps > gaps, "no de_seq gap (%u)", c.gaps);
	dqt_unlock(&c);
	fk_check_posted(&c, "dqt-probe-f13-t", 0, t.pid, "T's open");
	dqt_fini(&c);
}

/* F-14: an exec that fails before the commit leaves the follow pending. */
ATF_TC(f14_enoent_then_exec);
ATF_TC_HEAD(f14_enoent_then_exec, tc)
{
	atf_tc_set_md_var(tc, "descr", "F-14: T's first exec fails ENOENT "
	    "(still follow-pending), the second attaches it (FOLLOW, m: its "
	    "open posted)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(f14_enoent_then_exec, tc)
{
	struct procctl_dq_status ds;
	struct dqt_ctl c;
	struct fkt t;
	pid_t p;

	ATF_REQUIRE(signal(SIGSYS, SIG_IGN) != SIG_ERR);
	fk_image(tc);
	dqt_init(&c);
	fkt_start(&t);
	ATF_REQUIRE_EQ(0, fk_self_follow(&c, t.pd, NULL, &p));
	fkt_exec_try(&t, "./no-such-image", NULL, NULL);
	ATF_CHECK_EQ(ENOENT, fkt_report(&t, "exec"));
	ATF_CHECK_EQ(0, fk_status(t.pid, &ds));
	ATF_CHECK_EQ_MSG((uint32_t)PROC_DQ_FOLLOW, ds.flags, "status %#x",
	    ds.flags);
	fkt_exec(&t, IMAGE, "open", "dqt-probe-f14-t");
	ATF_CHECK_EQ(ENOENT, fkt_report(&t, "open"));
	fk_check_exit(fkt_end(&t), 0, "T");
	fk_check_follow(&c, t.pid, p, 0, "T's FOLLOW");
	fk_check_posted(&c, "dqt-probe-f14-t", 0, t.pid, "T's open");
	dqt_fini(&c);
}

/* F-15: T exits before any exec: the follow gauge is back. */
ATF_TC(f15_exit_releases);
ATF_TC_HEAD(f15_exit_releases, tc)
{
	atf_tc_set_md_var(tc, "descr", "F-15: kern.dq.follow.pending counts a "
	    "follow-pending T (+1) and is back at its baseline once T exits "
	    "without executing (m: T's exit status)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(f15_exit_releases, tc)
{
	struct dqt_ctl c;
	struct fkt t;
	u_int pending;

	ATF_REQUIRE(signal(SIGSYS, SIG_IGN) != SIG_ERR);
	dqt_init(&c);
	pending = fk_pending();
	ATF_REQUIRE_MSG(pending != UINT_MAX, "no kern.dq.follow.pending");
	fkt_start(&t);
	ATF_REQUIRE_EQ(0, fk_self_follow(&c, t.pd, NULL, NULL));
	ATF_CHECK_EQ(pending + 1, fk_pending());
	fkt_send(&t, 'q', 0, NULL);
	fk_check_exit(fkt_end(&t), 0, "T");
	ATF_CHECK_EQ(pending, fk_pending());
	dqt_fini(&c);
}

/* F-16: PROC_DQ_STATUS. */
struct f16_res {
	int	err;
};

static void
f16_unpriv(void *arg, void *result)
{
	struct procctl_dq_status ds;
	struct f16_res *r = result;
	pid_t *t = arg;

	if (setgid(NOBODY) != 0 || setuid(NOBODY) != 0) {
		r->err = -1;
		return;
	}
	r->err = procctl(P_PID, *t, PROC_DQ_STATUS, &ds) == 0 ? 0 : errno;
}

ATF_TC(f16_dq_status);
ATF_TC_HEAD(f16_dq_status, tc)
{
	atf_tc_set_md_var(tc, "descr", "F-16 (Q10): PROC_DQ_STATUS: 0 and "
	    "queue id 0 for an unattached process, ATTACHED or FOLLOW with the "
	    "queue's id (one id per queue), EINVAL for P_PGID; an unprivileged "
	    "caller that may not debug the target: EPERM; (+) on itself: 0");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(f16_dq_status, tc)
{
	struct procctl_dq_status ds, ds2;
	struct dqt_ctl c, c2;
	struct fkt t, a, b;
	struct f16_res r;

	ATF_REQUIRE(signal(SIGSYS, SIG_IGN) != SIG_ERR);
	dqt_init(&c);
	dqt_init(&c2);
	fkt_start(&t);
	fkt_start(&a);
	fkt_start(&b);
	ATF_CHECK_EQ(0, fk_status(t.pid, &ds));
	ATF_CHECK_EQ(0u, ds.flags);
	ATF_CHECK_EQ(0u, ds.pad);
	ATF_CHECK_EQ(0ul, (u_long)ds.qgid);
	ATF_CHECK_EQ(0, fk_status(0, &ds));
	ATF_CHECK_EQ(0u, ds.flags);
	ATF_REQUIRE_EQ(0, fk_self_follow(&c, t.pd, NULL, NULL));
	ATF_REQUIRE_EQ(0, dq_attach(c.q, a.pd));
	ATF_REQUIRE_EQ(0, dq_attach(c2.q, b.pd));
	ATF_CHECK_EQ(0, fk_status(t.pid, &ds));
	ATF_CHECK_EQ((uint32_t)PROC_DQ_FOLLOW, ds.flags);
	ATF_CHECK_EQ(0, fk_status(a.pid, &ds2));
	ATF_CHECK_EQ((uint32_t)PROC_DQ_ATTACHED, ds2.flags);
	ATF_CHECK_MSG(ds.qgid != 0 && ds.qgid == ds2.qgid, "queue ids %ju, "
	    "%ju", (uintmax_t)ds.qgid, (uintmax_t)ds2.qgid);
	ATF_CHECK_EQ(0, fk_status(b.pid, &ds2));
	ATF_CHECK_EQ((uint32_t)PROC_DQ_ATTACHED, ds2.flags);
	ATF_CHECK_MSG(ds2.qgid != 0 && ds2.qgid != ds.qgid, "queue ids %ju, "
	    "%ju", (uintmax_t)ds.qgid, (uintmax_t)ds2.qgid);
	ATF_CHECK_EQ(-1, procctl(P_PGID, getpgrp(), PROC_DQ_STATUS, &ds));
	ATF_CHECK_EQ(EINVAL, errno);
	memset(&r, 0, sizeof(r));
	dqt_run_child(f16_unpriv, &t.pid, &r, sizeof(r));
	ATF_CHECK_EQ_MSG(EPERM, r.err, "unprivileged: %s", strerror(r.err));
	fkt_send(&t, 'q', 0, NULL);
	fkt_send(&a, 'q', 0, NULL);
	fkt_send(&b, 'q', 0, NULL);
	fk_check_exit(fkt_end(&t), 0, "T");
	fk_check_exit(fkt_end(&a), 0, "A");
	fk_check_exit(fkt_end(&b), 0, "B");
	dqt_fini(&c2);
	dqt_fini(&c);
}

/*
 * F-17: R attached with a served root; T holds an open real directory
 * (not close-on-exec): T is attached with no served directories and
 * REQ_SERVED (flags 0: the open directory does not refuse).
 */
struct f17_arg {
	int	tpd;
};

static void
f17_r(void *arg, void *out)
{
	struct f17_arg *a = arg;
	audit_token_t own;
	int *set = out;

	if (pin_audit_token_get(-1, 0, 0, &own) != 0) {
		*set = -1;
		return;
	}
	*set = pin_responsibility_set(a->tpd, &own, 0) == 0 ? 0 : errno;
}

ATF_TC(f17_served_requester);
ATF_TC_HEAD(f17_served_requester, tc)
{
	atf_tc_set_md_var(tc, "descr", "F-17 (Q2): R attached with a served "
	    "root attributes T, which holds an open real directory (not "
	    "close-on-exec): T's exec attaches it (FOLLOW with REQ_SERVED), "
	    "the open directory does not refuse, and T keeps its real "
	    "directories (m: the image's open of a real file works)");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "180");
}
ATF_TC_BODY(f17_served_requester, tc)
{
	struct dqt_tree s;
	struct f17_arg a;
	struct fkt t;
	int fd, set, status;

	ATF_REQUIRE(signal(SIGSYS, SIG_IGN) != SIG_ERR);
	fk_image(tc);
	fd = open("f17-real", O_CREAT | O_WRONLY, 0644);
	ATF_REQUIRE(fd >= 0);
	(void)close(fd);
	dqt_tree_make("t");
	/* Names outside the tree from a real start pass (T's real cwd). */
	dqt_tree_start(&s, "t", DQ_TREE_F_ROOT | DQ_TREE_F_OUTSIDE_PASS);
	fkt_start(&t);
	a.tpd = t.pd;
	set = -2;
	status = dqt_tree_child(&s, s.sroot, -1, f17_r, &a, &set,
	    sizeof(set));
	fk_check_exit(status, 0, "R");
	ATF_REQUIRE_EQ_MSG(0, set, "responsibility_set: %s", strerror(set));
	fkt_send(&t, 'd', 0, NULL);
	ATF_REQUIRE_MSG(fkt_report(&t, "dir") >= 0, "T's open of \".\"");
	fkt_exec(&t, IMAGE, "open", "f17-real");
	ATF_CHECK_EQ(0, fkt_report(&t, "open"));
	fk_check_exit(fkt_end(&t), 0, "T");
	ATF_CHECK_EQ_MSG(1, dqt_tree_follows(&s, t.pid,
	    DQ_FOLLOW_F_REQ_SERVED), "no FOLLOW with REQ_SERVED for T");
	dqt_tree_stop(&s);
}

/*
 * F-19 (M1): an unprivileged attached P cannot make a process of another
 * uid follow it.
 */
ATF_TC(f19_unprivileged_self_follow);
ATF_TC_HEAD(f19_unprivileged_self_follow, tc)
{
	atf_tc_set_md_var(tc, "descr", "F-19 (M1): an attached P running as "
	    "uid 65534 holding root's pre-exec T: the self attribution is "
	    "EPERM (refused_debug +1) and T executes unattached (m: its open "
	    "ran, not posted); (+) a T of P's uid follows (its open posted)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
/*
 * U: a pre-exec process of uid 65534 that never changed credentials (no
 * P_SUGID, which p_candebug() would refuse to an unprivileged caller): the
 * child of an image executed as 65534 (the helper's tspawn), its process
 * descriptor sent here.
 */
static void
fk_spawn_nobody(struct fkt *u, pid_t *np)
{
	char cmdfd[16], outfd[16], sockfd[16];
	int cmd[2], out[2], sv[2];
	pid_t n;

	ATF_REQUIRE_EQ(0, pipe(cmd));
	ATF_REQUIRE_EQ(0, pipe(out));
	ATF_REQUIRE_EQ(0, socketpair(AF_UNIX, SOCK_STREAM, 0, sv));
	(void)snprintf(cmdfd, sizeof(cmdfd), "%d", cmd[0]);
	(void)snprintf(outfd, sizeof(outfd), "%d", out[1]);
	(void)snprintf(sockfd, sizeof(sockfd), "%d", sv[1]);
	n = fork();
	ATF_REQUIRE(n != -1);
	if (n == 0) {
		(void)close(cmd[1]);
		(void)close(out[0]);
		(void)close(sv[0]);
		if (setgid(NOBODY) != 0 || setuid(NOBODY) != 0)
			_exit(2);
		execl(IMAGE, "image", "tspawn", cmdfd, outfd, sockfd,
		    (char *)NULL);
		_exit(3);
	}
	(void)close(cmd[0]);
	(void)close(out[1]);
	(void)close(sv[1]);
	fkt_init(u, cmd[1], out[0]);
	u->pd = dqt_recv_fd(sv[0]);
	ATF_REQUIRE_MSG(u->pd >= 0, "U's descriptor: %s", strerror(errno));
	(void)close(sv[0]);
	ATF_REQUIRE_EQ(0, pdgetpid(u->pd, &u->pid));
	*np = n;
}

ATF_TC_BODY(f19_unprivileged_self_follow, tc)
{
	struct dqt_ctl c;
	struct fkt t, u;
	uint64_t refused;
	pid_t n, p;
	int status;

	ATF_REQUIRE(signal(SIGSYS, SIG_IGN) != SIG_ERR);
	fk_image(tc);
	ATF_REQUIRE_EQ(0, chmod(".", 0755));
	dqt_init(&c);
	fkt_start(&t);
	fk_spawn_nobody(&u, &n);
	refused = fk_counter("refused_debug");
	ATF_CHECK_EQ(EPERM, fk_self_follow_uid(&c, t.pd, NULL, NOBODY, &p));
	ATF_CHECK_EQ(refused + 1, fk_counter("refused_debug"));
	fkt_exec(&t, IMAGE, "open", "dqt-probe-f19-t");
	ATF_CHECK_EQ(ENOENT, fkt_report(&t, "open"));
	fk_check_exit(fkt_end(&t), 0, "T");
	fk_check_not_posted(&c, "dqt-probe-f19-t", "root's T");
	/* (+) */
	ATF_CHECK_EQ(0, fk_self_follow_uid(&c, u.pd, NULL, NOBODY, &p));
	fkt_exec(&u, IMAGE, "open", "dqt-probe-f19-u");
	ATF_CHECK_EQ(ENOENT, fkt_report(&u, "open"));
	fk_check_exit(fkt_report(&u, "tstatus"), 0, "U");
	ATF_REQUIRE_EQ(n, waitpid(n, &status, 0));
	fk_check_exit(status, 0, "U's spawner");
	(void)close(u.pd);
	(void)close(u.cmd);
	(void)close(u.out);
	fk_check_follow(&c, u.pid, p, 0, "U's FOLLOW");
	fk_check_posted(&c, "dqt-probe-f19-u", 0, u.pid, "U's open");
	dqt_fini(&c);
}

/* F-25: holes in T's descriptor table do not refuse the attach (H2). */
ATF_TC(f25_table_holes);
ATF_TC_HEAD(f25_table_holes, tc)
{
	atf_tc_set_md_var(tc, "descr", "F-25 (H2): T with descriptors 0-2 "
	    "closed and 7 open is attached at its exec (FOLLOW; m: the image's "
	    "stat is posted, its exit status)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(f25_table_holes, tc)
{
	struct dqt_ctl c;
	struct fkt t;
	pid_t p;

	ATF_REQUIRE(signal(SIGSYS, SIG_IGN) != SIG_ERR);
	fk_image(tc);
	dqt_init(&c);
	fkt_start(&t);
	ATF_REQUIRE_EQ(0, fk_self_follow(&c, t.pd, NULL, &p));
	fkt_send(&t, 'h', 0, NULL);
	ATF_REQUIRE_EQ(0, fkt_report(&t, "holes"));
	fkt_exec(&t, IMAGE, "stat", "dqt-probe-f25-t");
	fk_check_exit(fkt_end(&t), ENOENT, "T");
	fk_check_follow(&c, t.pid, p, 0, "T's FOLLOW");
	fk_check_posted(&c, "dqt-probe-f25-t", DQ_ROP_STAT, t.pid, "T's stat");
	dqt_fini(&c);
}

/*
 * Third-party cases (stack tier): the role launcher.
 */

/* F-1: a role launcher's follow; T's own setcred(2) before its exec. */
ATF_TC(f01_role_follow_setcred);
ATF_TC_HEAD(f01_role_follow_setcred, tc)
{
	atf_tc_set_md_var(tc, "descr", "F-1 (inverts P6): a role launcher "
	    "attributes its pre-exec T to an attached R: 0; T's setcred(2) "
	    "before its exec works (not attached yet); T's exec attaches it: "
	    "one FOLLOW (setter the launcher, euid 65534) before its RESOLVE, "
	    "and its open is posted (m); (+) R's lookup is posted");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(f01_role_follow_setcred, tc)
{
	const audit_token_t *toks[1];
	struct dqt_follow_seen f;
	struct fk_launcher l;
	struct dqt_ctl c;
	audit_token_t tok;
	struct fk_r r;
	pid_t rpid;

	ATF_REQUIRE(signal(SIGSYS, SIG_IGN) != SIG_ERR);
	(void)close(fk_require_issuer(tc));
	fk_image(tc);
	ATF_REQUIRE_EQ(0, chmod(".", 0755));
	dqt_init(&c);
	fk_r_start(&c, &r, "f1-r");
	fk_tok_get(r.pd, &tok);
	toks[0] = &tok;
	fk_rlaunch(tc, &l, toks, 1);
	FK_CHECK_ERRNO(0, fk_launch_set(&l, &rpid), "the launcher's set");
	ATF_CHECK_EQ(r.pid, rpid);
	fkt_send(&l.t, 's', NOBODY, NULL);
	ATF_CHECK_EQ(0, fkt_report(&l.t, "setcred"));
	fkt_exec(&l.t, IMAGE, "open", "dqt-probe-f1-t");
	ATF_CHECK_EQ(ENOENT, fkt_report(&l.t, "open"));
	fk_check_exit(fk_launch_end(&l), 0, "T");
	fk_check_follow(&c, l.t.pid, l.lpid, 0, "T's FOLLOW");
	if (fk_follows(&c, l.t.pid, &f) == 1)
		ATF_CHECK_EQ_MSG((uint32_t)NOBODY, f.euid, "FOLLOW's euid %u",
		    f.euid);
	fk_check_posted(&c, "dqt-probe-f1-t", 0, l.t.pid, "T's open");
	fk_check_exit(fk_r_end(&r), ENOENT, "R");
	fk_check_posted(&c, "dqt-probe-f1-r", DQ_ROP_STAT, r.pid, "R's stat");
	dqt_fini(&c);
}

/* F-4: an image a Core grant pins runs, under follow, not Core. */
ATF_TC(f04_core_image_not_core);
ATF_TC_HEAD(f04_core_image_not_core, tc)
{
	atf_tc_set_md_var(tc, "descr", "F-4: a follow-pending T installs a "
	    "Core launch grant for an image (0: not attached yet) and executes "
	    "it: the image runs attached (no_new_privs), not excluded and "
	    "without authority; (+) an unfollowed process with a plain grant "
	    "for the image runs it with a valid authority (on dev the Core "
	    "exec itself is the control: valid, P2_CAP_EXCLUDED)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(f04_core_image_not_core, tc)
{
	char pinned[MAXPATHLEN], line[128];
	struct dqt_ctl c;
	struct fkt t, u;
	unsigned flag2, valid;
	int gt, gu, image, issuer, nnp;

	ATF_REQUIRE(signal(SIGSYS, SIG_IGN) != SIG_ERR);
	issuer = fk_require_issuer(tc);
	fk_pinned_image(tc, pinned, sizeof(pinned));
	image = open(pinned, O_RDONLY);
	ATF_REQUIRE_MSG(image >= 0, "%s: %s", pinned, strerror(errno));
	/*
	 * A grant passes one fork only (CAP_CLOFORK_ONCE): each process gets
	 * its own, minted just before its fork.
	 */
	gt = fk_grant(issuer, image, CAP_AUTH_ROLE_CORE);
	ATF_REQUIRE_MSG(gt >= 0, "auth_grant(CORE): %s", strerror(errno));
	dqt_init(&c);
	fkt_start(&t);
	ATF_REQUIRE_EQ(0, fk_self_follow(&c, t.pd, NULL, NULL));
	gu = fk_grant(issuer, image, 0);
	ATF_REQUIRE_MSG(gu >= 0, "auth_grant: %s", strerror(errno));
	fkt_start(&u);
	fkt_send(&t, 'g', gt, NULL);
	FK_CHECK_ERRNO(0, fkt_report(&t, "install"), "auth_install");
	fkt_exec(&t, pinned, "report", NULL);
	fkt_line(&t, "flag2=", line, sizeof(line));
	ATF_REQUIRE_MSG(sscanf(line, "flag2=%x valid=%u nnp=%d", &flag2,
	    &valid, &nnp) == 3, "T reported \"%s\"", line);
	ATF_CHECK_MSG((flag2 & P2_CAP_EXCLUDED) == 0, "T's image is "
	    "excluded: flag2 %#x", flag2);
	ATF_CHECK_EQ_MSG(0u, valid, "T's image holds a valid authority");
	ATF_CHECK_EQ_MSG(1, nnp, "T's image is not attached");
	fk_check_exit(fkt_end(&t), 0, "T");
	ATF_CHECK_EQ(1, fk_follows(&c, t.pid, NULL));
	/* (+), (m) */
	fkt_send(&u, 'g', gu, NULL);
	FK_CHECK_ERRNO(0, fkt_report(&u, "install"), "auth_install");
	fkt_exec(&u, pinned, "report", NULL);
	fkt_line(&u, "flag2=", line, sizeof(line));
	ATF_REQUIRE_MSG(sscanf(line, "flag2=%x valid=%u nnp=%d", &flag2,
	    &valid, &nnp) == 3, "U reported \"%s\"", line);
	ATF_CHECK_EQ_MSG(1u, valid, "U's image holds no valid authority");
	fk_check_exit(fkt_end(&u), 0, "U");
	(void)close(gt);
	(void)close(gu);
	(void)close(image);
	(void)close(issuer);
	dqt_fini(&c);
}

/* Wait until the process a descriptor names has exited (not reaped). */
static void
fk_wait_exit_note(int pd)
{
	struct kevent ev;
	int kq;

	kq = kqueue();
	ATF_REQUIRE(kq != -1);
	EV_SET(&ev, pd, EVFILT_PROCDESC, EV_ADD, NOTE_EXIT, 0, NULL);
	ATF_REQUIRE_EQ(0, kevent(kq, &ev, 1, NULL, 0, NULL));
	ATF_REQUIRE_EQ(1, kevent(kq, NULL, 0, &ev, 1, NULL));
	(void)close(kq);
}

/* F-10: an exited attached requester is ESRCH, an unattached zombie 0. */
ATF_TC(f10_exited_requester);
ATF_TC_HEAD(f10_exited_requester, tc)
{
	atf_tc_set_md_var(tc, "descr", "F-10 (R-D10): a role launcher "
	    "attributes T to an attached R that has exited (not reaped): "
	    "ESRCH; then to an unattached process that has exited: 0 (its "
	    "responsible pid), and T is not follow-pending; (+) R's lookup was "
	    "posted before it exited");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(f10_exited_requester, tc)
{
	const audit_token_t *toks[2];
	struct fk_launcher l;
	struct dqt_ctl c;
	audit_token_t rtok, ztok;
	struct fk_r r;
	pid_t rpid, z;
	int status, zgo[2], zpd;

	ATF_REQUIRE(signal(SIGSYS, SIG_IGN) != SIG_ERR);
	(void)close(fk_require_issuer(tc));
	dqt_init(&c);
	fk_r_start(&c, &r, "f10-r");
	fk_tok_get(r.pd, &rtok);
	ATF_REQUIRE_EQ(1, write(r.go, "g", 1));
	(void)close(r.go);
	r.go = -1;
	fk_wait_exit_note(r.pd);
	fk_check_posted(&c, "dqt-probe-f10-r", DQ_ROP_STAT, r.pid, "R's stat");
	ATF_REQUIRE_EQ(0, pipe(zgo));
	z = pdfork(&zpd, 0);
	ATF_REQUIRE(z != -1);
	if (z == 0) {
		char b;

		/* Exits once the test has its token. */
		(void)close(zgo[1]);
		_exit(read(zgo[0], &b, 1) == 1 ? 0 : DQT_EXIT_NOGO);
	}
	(void)close(zgo[0]);
	fk_tok_get(zpd, &ztok);
	ATF_REQUIRE_EQ(1, write(zgo[1], "g", 1));
	(void)close(zgo[1]);
	fk_wait_exit_note(zpd);
	toks[0] = &rtok;
	toks[1] = &ztok;
	fk_rlaunch(tc, &l, toks, 2);
	FK_CHECK_ERRNO(ESRCH, fk_launch_set(&l, NULL), "the launcher's set");
	FK_CHECK_ERRNO(0, fk_launch_set(&l, &rpid), "the launcher's set");
	ATF_CHECK_EQ(z, rpid);
	fkt_send(&l.t, 'q', 0, NULL);
	fk_check_exit(fk_launch_end(&l), 0, "T");
	ATF_REQUIRE_EQ(0, pdwait(zpd, &status, WEXITED, NULL, NULL));
	(void)close(zpd);
	fk_check_exit(fk_r_end(&r), ENOENT, "R");
	dqt_fini(&c);
}

/*
 * Races (stack tier, a test kernel): debug.dq.follow_park.
 */

/* F-20 (RR1): the set parked in its unlocked window; T executes. */
ATF_TC_WITH_CLEANUP(f20_park_set_vs_exec);
ATF_TC_HEAD(f20_park_set_vs_exec, tc)
{
	atf_tc_set_md_var(tc, "descr", "F-20 (RR1): a role launcher's set "
	    "parked at point 1 (T unlocked); T executes meanwhile (m: its "
	    "image's open ran, not posted); released, the set is EBUSY and T "
	    "never followed (no FOLLOW); (+) R's lookup is posted");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(f20_park_set_vs_exec, tc)
{
	const audit_token_t *toks[1];
	struct fk_launcher l;
	struct dqt_ctl c;
	audit_token_t tok;
	struct fk_r r;

	ATF_REQUIRE(signal(SIGSYS, SIG_IGN) != SIG_ERR);
	(void)close(fk_require_issuer(tc));
	fk_image(tc);
	dqt_init(&c);
	fk_r_start(&c, &r, "f20-r");
	fk_tok_get(r.pd, &tok);
	toks[0] = &tok;
	dqt_hook_arm(DQT_HOOK_FOLLOW, 1);
	fk_rlaunch(tc, &l, toks, 1);
	ATF_REQUIRE_MSG(dqt_hook_wait(DQT_HOOK_FOLLOW, 1, FK_PARK_WAIT_MS),
	    "the set did not park");
	/*
	 * T executes an image that stays alive until told (a T that ended
	 * would make the set ESRCH, which comes before EBUSY).
	 */
	{
		const char *argv[] = { IMAGE, "await", l.cmdfd,
		    "dqt-probe-f20-t", NULL };

		fkt_send(&l.t, 'e', 0, argv);
	}
	ATF_CHECK_EQ(ENOENT, fkt_report(&l.t, "open"));
	dqt_hook_release(DQT_HOOK_FOLLOW);
	FK_CHECK_ERRNO(EBUSY, fk_launch_set(&l, NULL), "the launcher's set");
	/* The image's byte: T's image ends. */
	fkt_send(&l.t, 'q', 0, NULL);
	fk_check_exit(fk_launch_end(&l), 0, "T");
	fk_check_not_posted(&c, "dqt-probe-f20-t", "T's open");
	dqt_fence(&c);
	ATF_CHECK_EQ(0, fk_follows(&c, l.t.pid, NULL));
	fk_check_exit(fk_r_end(&r), ENOENT, "R");
	fk_check_posted(&c, "dqt-probe-f20-r", DQ_ROP_STAT, r.pid, "R's stat");
	dqt_fini(&c);
}
ATF_TC_CLEANUP(f20_park_set_vs_exec, tc)
{

	dqt_hooks_cleanup();
}

/* F-21 (RR2): the set parked before R's lookup; R exits attached. */
ATF_TC_WITH_CLEANUP(f21_park_set_vs_requester_exit);
ATF_TC_HEAD(f21_park_set_vs_requester_exit, tc)
{
	atf_tc_set_md_var(tc, "descr", "F-21 (RR2): a role launcher's set "
	    "parked at point 2, before R's lookup; R (attached) exits; "
	    "released, the set is ESRCH; T's exec runs unattached (m: its "
	    "open ran, not posted); (+) R's lookup was posted");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(f21_park_set_vs_requester_exit, tc)
{
	const audit_token_t *toks[1];
	struct fk_launcher l;
	struct dqt_ctl c;
	audit_token_t tok;
	struct fk_r r;

	ATF_REQUIRE(signal(SIGSYS, SIG_IGN) != SIG_ERR);
	(void)close(fk_require_issuer(tc));
	fk_image(tc);
	dqt_init(&c);
	fk_r_start(&c, &r, "f21-r");
	fk_tok_get(r.pd, &tok);
	toks[0] = &tok;
	dqt_hook_arm(DQT_HOOK_FOLLOW, 2);
	fk_rlaunch(tc, &l, toks, 1);
	ATF_REQUIRE_MSG(dqt_hook_wait(DQT_HOOK_FOLLOW, 1, FK_PARK_WAIT_MS),
	    "the set did not park");
	ATF_REQUIRE_EQ(1, write(r.go, "g", 1));
	(void)close(r.go);
	r.go = -1;
	fk_wait_exit_note(r.pd);
	dqt_hook_release(DQT_HOOK_FOLLOW);
	FK_CHECK_ERRNO(ESRCH, fk_launch_set(&l, NULL), "the launcher's set");
	fkt_exec(&l.t, IMAGE, "open", "dqt-probe-f21-t");
	ATF_CHECK_EQ(ENOENT, fkt_report(&l.t, "open"));
	fk_check_exit(fk_launch_end(&l), 0, "T");
	fk_check_not_posted(&c, "dqt-probe-f21-t", "T's open");
	fk_check_exit(fk_r_end(&r), ENOENT, "R");
	fk_check_posted(&c, "dqt-probe-f21-r", DQ_ROP_STAT, r.pid, "R's stat");
	dqt_fini(&c);
}
ATF_TC_CLEANUP(f21_park_set_vs_requester_exit, tc)
{

	dqt_hooks_cleanup();
}

/*
 * F-22 (RR6, reworded after review 1 L5): the set parked at point 1; T
 * forks C, which executes.  Park 1 lets the whole fork finish before the
 * set takes T's lock, so this pins that a set is not retroactive to a child
 * forked before it.  It does not interleave the set with do_fork's copy
 * section: both run under T's PROC_LOCK, which orders them.
 */
ATF_TC_WITH_CLEANUP(f22_park_set_vs_fork);
ATF_TC_HEAD(f22_park_set_vs_fork, tc)
{
	atf_tc_set_md_var(tc, "descr", "F-22 (RR6): a role launcher's set "
	    "parked at point 1; T forks C, which executes unattached (m: its "
	    "open ran, not posted, no FOLLOW, its responsible process is not "
	    "R): a set is not retroactive to a child forked before it; "
	    "released, the set is 0 and T's own exec attaches it (FOLLOW, its "
	    "open posted)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(f22_park_set_vs_fork, tc)
{
	const char *argv[] = { IMAGE, "open", "dqt-probe-f22-c", NULL };
	const audit_token_t *toks[1];
	struct kinfo_proc kp;
	struct fk_launcher l;
	struct dqt_ctl c;
	audit_token_t tok;
	struct fk_r r;
	pid_t child, rpid;

	ATF_REQUIRE(signal(SIGSYS, SIG_IGN) != SIG_ERR);
	(void)close(fk_require_issuer(tc));
	fk_image(tc);
	dqt_init(&c);
	fk_r_start(&c, &r, "f22-r");
	fk_tok_get(r.pd, &tok);
	toks[0] = &tok;
	dqt_hook_arm(DQT_HOOK_FOLLOW, 1);
	fk_rlaunch(tc, &l, toks, 1);
	ATF_REQUIRE_MSG(dqt_hook_wait(DQT_HOOK_FOLLOW, 1, FK_PARK_WAIT_MS),
	    "the set did not park");
	fkt_send(&l.t, 'f', 0, argv);
	child = fkt_report(&l.t, "child");
	ATF_REQUIRE_MSG(child > 0, "T's fork: %s", strerror(-child));
	ATF_CHECK_EQ(ENOENT, fkt_report(&l.t, "open"));
	fk_kinfo(child, &kp);
	ATF_CHECK_MSG(kp.ki_rpid != r.pid, "C's responsible pid is R's (%d)",
	    (int)r.pid);
	dqt_hook_release(DQT_HOOK_FOLLOW);
	FK_CHECK_ERRNO(0, fk_launch_set(&l, &rpid), "the launcher's set");
	ATF_CHECK_EQ(r.pid, rpid);
	fkt_exec(&l.t, IMAGE, "open", "dqt-probe-f22-t");
	ATF_CHECK_EQ(ENOENT, fkt_report(&l.t, "open"));
	fk_check_exit(fk_launch_end(&l), 0, "T");
	fk_check_not_posted(&c, "dqt-probe-f22-c", "C's open");
	dqt_fence(&c);
	ATF_CHECK_EQ(0, fk_follows(&c, child, NULL));
	fk_check_follow(&c, l.t.pid, l.lpid, 0, "T's FOLLOW");
	fk_check_posted(&c, "dqt-probe-f22-t", 0, l.t.pid, "T's open");
	fk_check_exit(fk_r_end(&r), ENOENT, "R");
	dqt_fini(&c);
}
ATF_TC_CLEANUP(f22_park_set_vs_fork, tc)
{

	dqt_hooks_cleanup();
}

/*
 * F-23 (RR7): the commit parked after its closing test; the queue closes:
 * EACCES, or attached to the dead queue (its next lookup EIO); never
 * unattached.  A test kernel (knob tier or stack tier).
 */
ATF_TC_WITH_CLEANUP(f23_park_commit_vs_close);
ATF_TC_HEAD(f23_park_commit_vs_close, tc)
{
	atf_tc_set_md_var(tc, "descr", "F-23 (RR7): T's commit parked at "
	    "point 3 (after the closing test); the queue closes; released, T's "
	    "exec fails EACCES or its image runs attached to the dead queue "
	    "(its open EIO), never unattached (m: T's report)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(f23_park_commit_vs_close, tc)
{
	char line[64];
	struct dqt_ctl c;
	struct fkt t;
	uint64_t attach, dead;

	ATF_REQUIRE(signal(SIGSYS, SIG_IGN) != SIG_ERR);
	fk_image(tc);
	dqt_hook_arm(DQT_HOOK_FOLLOW, 0);
	dqt_init(&c);
	fkt_start(&t);
	ATF_REQUIRE_EQ(0, fk_self_follow(&c, t.pd, NULL, NULL));
	dqt_hook_arm(DQT_HOOK_FOLLOW, 3);
	fkt_exec(&t, IMAGE, "open", "dqt-probe-f23-t");
	ATF_REQUIRE_MSG(dqt_hook_wait(DQT_HOOK_FOLLOW, 1, FK_PARK_WAIT_MS),
	    "the commit did not park");
	dead = fk_counter("refused_dead");
	attach = fk_counter("refused_attach");
	dqt_fini(&c);
	dqt_hook_release(DQT_HOOK_FOLLOW);
	fkt_line(&t, "", line, sizeof(line));
	ATF_CHECK_MSG(strcmp(line, "exec=13") == 0 ||
	    strcmp(line, "open=5") == 0, "T reported \"%s\": want exec=13 "
	    "(EACCES) or open=5 (EIO)", line);
	/*
	 * L-3 of review 2: one state, one counter.  The attach does not test
	 * the queue's state, so the usual outcome is open=5 (attached to the
	 * dead queue); the line says which one this run saw.
	 */
	printf("F-23 outcome: %s\n", line);
	if (strcmp(line, "exec=13") == 0) {
		ATF_CHECK_EQ(dead + 1, fk_counter("refused_dead"));
		ATF_CHECK_EQ(attach, fk_counter("refused_attach"));
	}
	fk_check_exit(fkt_end(&t), 0, "T");
}
ATF_TC_CLEANUP(f23_park_commit_vs_close, tc)
{

	dqt_hooks_cleanup();
}

/*
 * D336 keeps the library directories (fix/attach-keeps-libdirs): a program
 * whose exec a follow commits holds no authority but its grant's library
 * directories, only while it has P2_NO_NEW_PRIVS and runs an image the
 * grant pins, and only until one of their ends.
 */

#define	LD_PATH		"./" LD_IMAGE
#define	LD_OTHER	"libdir_other"
#define	LD_OTHER_PATH	"./" LD_OTHER
#define	LD_JAIL		"fk_libdir_jail"

/* T and its gate: the attached image of the cases below. */
struct fk_ld {
	struct fkt	t;
	struct ld_gate	gate;
	int		grant;		/* the test's copy, or -1 */
};

/*
 * The image's next line into rep, with its P2_NO_NEW_PRIVS (kinfo, while
 * it waits on the gate).  A failed exec ("capexec=" from T, "exec=" from
 * T or the image) or the end of T's output first fails the case.
 */
static void
fk_ld_report(struct fk_ld *l, struct ld_report *rep)
{
	struct fkt *t = &l->t;
	char *nl, *s;
	ssize_t n;

	for (;;) {
		t->buf[t->len] = '\0';
		s = strstr(t->buf + t->pos, "reached=");
		if (s != NULL && strchr(s, '\n') != NULL)
			break;
		ATF_REQUIRE_MSG(strstr(t->buf + t->pos, "exec=") == NULL,
		    "the exec failed: %s", fkt_flat(t));
		ATF_REQUIRE_MSG(t->len < sizeof(t->buf) - 1, "T's output "
		    "overflows: %s", fkt_flat(t));
		n = read(t->out, t->buf + t->len, sizeof(t->buf) - 1 - t->len);
		ATF_REQUIRE_MSG(n >= 0, "T's output: %s", strerror(errno));
		ATF_REQUIRE_MSG(n > 0, "T's output ended before the image's "
		    "line (the image never reached main): %s", fkt_flat(t));
		t->len += (size_t)n;
	}
	ld_parse(s, rep);
	nl = strchr(s, '\n');
	t->pos = (size_t)(nl - t->buf) + 1;
	rep->nnp = ld_nnp(t->pid);
}

/*
 * T (its standard input the gate) follows P when follow is true, installs
 * a fresh grant that pins image pinned (role RESPONSIBILITY, /lib and
 * /usr/lib), then executes: in capability mode, fexecve(2) of exec_fd when
 * it is not -1, else execv(2) of exec_path; rep is the image's line.  The
 * follow comes first: P's self attribution needs p_candebug() of T, which
 * T's installed grant refuses to any process that does not hold it
 * (cap_authority_debug_check()); SwitchBoard attributes its own children
 * as a third party, which makes no such check.
 */
static void
fk_ld_start(struct dqt_ctl *c, struct fk_ld *l, int issuer, int pinned,
    bool follow, int exec_fd, const char *exec_path, struct ld_report *rep)
{
	const char *argv[] = { LD_IMAGE, NULL };
	int set;

	l->grant = ld_grant(issuer, pinned, CAP_AUTH_ROLE_RESPONSIBILITY);
	/* The first fork child receives the grant (CAP_CLOFORK_ONCE). */
	ld_gate_open(&l->gate);
	fkt_start(&l->t);
	ld_gate_restore(&l->gate);
	if (follow) {
		set = fk_self_follow(c, l->t.pd, NULL, NULL);
		ATF_REQUIRE_EQ_MSG(0, set, "P's responsibility_set: %d", set);
	}
	fkt_send(&l->t, 'g', l->grant, NULL);
	ATF_REQUIRE_EQ_MSG(0, fkt_report(&l->t, "install"),
	    "T's auth_install");
	if (exec_fd != -1)
		fkt_send(&l->t, 'c', exec_fd, argv);
	else
		fkt_exec_try(&l->t, exec_path, NULL, NULL);
	/* Read by T only if the exec failed: it then reports and quits. */
	fkt_send(&l->t, 'q', 0, NULL);
	fk_ld_report(l, rep);
}

/* The image's next "name=" answer to a command. */
static int
fk_ld_ask(struct fk_ld *l, char cmd, const char *name)
{

	ld_cmd(&l->gate, cmd);
	return (fkt_report(&l->t, name));
}

/* Let the image go; it exits 0. */
static void
fk_ld_end(struct dqt_ctl *c, struct fk_ld *l, bool follow)
{
	char status[64];
	int st;

	ld_gate_release(&l->gate);
	st = fkt_end(&l->t);
	ATF_CHECK_MSG(WIFEXITED(st) && WEXITSTATUS(st) == 0, "the image: %s",
	    dqt_status_str(st, status, sizeof(status)));
	if (follow)
		ATF_CHECK_EQ(1, fk_follows(c, l->t.pid, NULL));
	if (l->grant != -1)
		ATF_REQUIRE_EQ(0, close(l->grant));
	l->grant = -1;
}

ATF_TC(capmode_libdirs_follow);
ATF_TC_HEAD(capmode_libdirs_follow, tc)
{
	atf_tc_set_md_var(tc, "descr", "D336 (fix/attach-keeps-libdirs): a "
	    "pre-exec T follows an attached P, then installs a launch grant "
	    "(library directories /lib and /usr/lib, role RESPONSIBILITY) and "
	    "executes the image it pins, dynamically linked, in capability "
	    "mode: the follow commits and the image reaches main; "
	    "auth_libdir(0) answers; the grant reads invalid, P2_NO_NEW_PRIVS "
	    "is set and a third-party responsibility_set(2) is EPERM.  (+) The "
	    "same run without the follow: the grant is valid, no "
	    "P2_NO_NEW_PRIVS, the role works");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(capmode_libdirs_follow, tc)
{
	struct ld_report rep;
	struct dqt_ctl c;
	struct fk_ld l;
	uint64_t committed;
	int image, issuer;

	ATF_REQUIRE(signal(SIGSYS, SIG_IGN) != SIG_ERR);
	issuer = ld_require_issuer(tc);
	image = ld_image(tc);
	dqt_init(&c);
	committed = fk_counter("committed");
	fk_ld_start(&c, &l, issuer, image, true, image, NULL, &rep);
	ld_check_attached(&rep, "running", "follow");
	fk_ld_end(&c, &l, true);
	ATF_CHECK_EQ(committed + 1, fk_counter("committed"));
	/* (+) */
	fk_ld_start(&c, &l, issuer, image, false, image, NULL, &rep);
	ld_check_unattached(&rep, "running", "unfollowed");
	fk_ld_end(&c, &l, false);
	dqt_fini(&c);
	ATF_REQUIRE_EQ(0, close(image));
	ATF_REQUIRE_EQ(0, close(issuer));
}

ATF_TC(capmode_libdirs_unpinned);
ATF_TC_HEAD(capmode_libdirs_unpinned, tc)
{
	atf_tc_set_md_var(tc, "descr", "D336, review 1 M1 and L1: a followed "
	    "T whose grant pins another image executes a copy of the image in "
	    "capability mode with LD_LIBRARY_PATH_FDS naming /lib and "
	    "/usr/lib: the image reaches main through the variable, and "
	    "auth_libdir(0) is ENOENT (the grant's directories serve only "
	    "an image it pins); the grant reads invalid, P2_NO_NEW_PRIVS is "
	    "set, the role is gone");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(capmode_libdirs_unpinned, tc)
{
	struct ld_report rep;
	struct dqt_ctl c;
	struct fk_ld l;
	char fds[32];
	int image, issuer, lib, other, usrlib;

	ATF_REQUIRE(signal(SIGSYS, SIG_IGN) != SIG_ERR);
	issuer = ld_require_issuer(tc);
	image = ld_image(tc);
	dqt_copy_helper(tc, LD_HELPER, LD_OTHER);
	other = open(LD_OTHER, O_RDONLY);
	ATF_REQUIRE_MSG(other >= 0, "%s: %s", LD_OTHER, strerror(errno));
	/* Inherited by T, then by the image: the caller's own directories. */
	lib = open("/lib", O_RDONLY | O_DIRECTORY);
	usrlib = open("/usr/lib", O_RDONLY | O_DIRECTORY);
	ATF_REQUIRE(lib >= 0 && usrlib >= 0);
	(void)snprintf(fds, sizeof(fds), "%d:%d", lib, usrlib);
	ATF_REQUIRE_EQ(0, setenv("LD_LIBRARY_PATH_FDS", fds, 1));
	dqt_init(&c);
	fk_ld_start(&c, &l, issuer, image, true, other, NULL, &rep);
	ATF_REQUIRE_EQ(0, unsetenv("LD_LIBRARY_PATH_FDS"));
	ATF_REQUIRE_MSG(rep.reached == 1, "the unpinned image never reached "
	    "main through LD_LIBRARY_PATH_FDS");
	ATF_CHECK_EQ_MSG(ENOENT, rep.libdir, "auth_libdir(0) of an image the "
	    "grant does not pin: errno %d, want ENOENT", rep.libdir);
	ATF_CHECK_EQ_MSG(0u, rep.valid, "the grant reads valid");
	ATF_CHECK_EQ_MSG(1, rep.nnp, "no P2_NO_NEW_PRIVS");
	ATF_CHECK_EQ_MSG(EPERM, rep.respset, "a third-party "
	    "responsibility_set: errno %d, want EPERM", rep.respset);
	fk_ld_end(&c, &l, true);
	dqt_fini(&c);
	ATF_REQUIRE_EQ(0, close(lib));
	ATF_REQUIRE_EQ(0, close(usrlib));
	ATF_REQUIRE_EQ(0, close(other));
	ATF_REQUIRE_EQ(0, close(image));
	ATF_REQUIRE_EQ(0, close(issuer));
}

/*
 * The lifetime cases run the image outside capability mode (it finds its
 * libraries on the standard path) so that it can make the calls that end
 * the directories itself; auth_libdir(2) answers the same either way.
 */
static void
fk_ld_lifetime_start(const atf_tc_t *tc, struct dqt_ctl *c, struct fk_ld *l,
    int *issuerp, int *imagep)
{
	struct ld_report rep;

	ATF_REQUIRE(signal(SIGSYS, SIG_IGN) != SIG_ERR);
	*issuerp = ld_require_issuer(tc);
	*imagep = ld_image(tc);
	dqt_init(c);
	fk_ld_start(c, l, *issuerp, *imagep, true, -1, LD_PATH, &rep);
	ATF_REQUIRE_EQ_MSG(1, rep.nnp, "the followed image has no "
	    "P2_NO_NEW_PRIVS");
	ATF_REQUIRE_EQ_MSG(0, rep.libdir, "auth_libdir(0) of the attached "
	    "image: errno %d", rep.libdir);
}

ATF_TC(libdirs_kept_fork_and_pinned_exec);
ATF_TC_HEAD(libdirs_kept_fork_and_pinned_exec, tc)
{
	atf_tc_set_md_var(tc, "descr", "D336, review 1 M1 and M2: the kept "
	    "library directories answer for a fork child of the attached "
	    "image and after its exec of the image the grant pins, and stop "
	    "after its exec of a copy the grant does not pin (ENOENT)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(libdirs_kept_fork_and_pinned_exec, tc)
{
	struct ld_report rep;
	struct dqt_ctl c;
	struct fk_ld l;
	int image, issuer;

	dqt_copy_helper(tc, LD_HELPER, LD_OTHER);
	fk_ld_lifetime_start(tc, &c, &l, &issuer, &image);
	ATF_CHECK_EQ_MSG(0, fk_ld_ask(&l, 'f', "fork"), "a fork child's "
	    "auth_libdir(0)");
	ld_cmd_path(&l.gate, 'x', LD_PATH);
	fk_ld_report(&l, &rep);
	ATF_CHECK_EQ_MSG(0, rep.libdir, "auth_libdir(0) after an exec of the "
	    "pinned image: errno %d", rep.libdir);
	ld_cmd_path(&l.gate, 'x', LD_OTHER_PATH);
	fk_ld_report(&l, &rep);
	ATF_CHECK_EQ_MSG(ENOENT, rep.libdir, "auth_libdir(0) after an exec "
	    "of an image the grant does not pin: errno %d, want ENOENT",
	    rep.libdir);
	fk_ld_end(&c, &l, true);
	dqt_fini(&c);
	ATF_REQUIRE_EQ(0, close(image));
	ATF_REQUIRE_EQ(0, close(issuer));
}

ATF_TC(libdirs_end_grant_revoke);
ATF_TC_HEAD(libdirs_end_grant_revoke, tc)
{
	atf_tc_set_md_var(tc, "descr", "D336, review 1 M2: auth_revoke(2) of "
	    "the grant ends the attached image's library directories (ENOENT)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(libdirs_end_grant_revoke, tc)
{
	struct dqt_ctl c;
	struct fk_ld l;
	int image, issuer;

	fk_ld_lifetime_start(tc, &c, &l, &issuer, &image);
	ATF_REQUIRE_EQ_MSG(0, auth_revoke(issuer, l.grant), "auth_revoke: %s",
	    strerror(errno));
	ATF_CHECK_EQ(ENOENT, fk_ld_ask(&l, 'a', "ask"));
	fk_ld_end(&c, &l, true);
	dqt_fini(&c);
	ATF_REQUIRE_EQ(0, close(image));
	ATF_REQUIRE_EQ(0, close(issuer));
}

ATF_TC(libdirs_end_issuer_revoke);
ATF_TC_HEAD(libdirs_end_issuer_revoke, tc)
{
	atf_tc_set_md_var(tc, "descr", "D336, review 1 M2: closing the "
	    "issuer's last descriptor (which revokes every grant it minted) "
	    "ends the attached image's library directories (ENOENT)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(libdirs_end_issuer_revoke, tc)
{
	struct dqt_ctl c;
	struct fk_ld l;
	int image, issuer;

	fk_ld_lifetime_start(tc, &c, &l, &issuer, &image);
	/* Close-on-fork: nobody else holds it (ld_require_issuer()). */
	ATF_REQUIRE_EQ(0, close(issuer));
	ATF_CHECK_EQ(ENOENT, fk_ld_ask(&l, 'a', "ask"));
	fk_ld_end(&c, &l, true);
	dqt_fini(&c);
	ATF_REQUIRE_EQ(0, close(image));
}

ATF_TC(libdirs_end_clear);
ATF_TC_HEAD(libdirs_end_clear, tc)
{
	atf_tc_set_md_var(tc, "descr", "D336, review 1 M2: the attached "
	    "image's auth_clear(2) ends its library directories (ENOENT)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(libdirs_end_clear, tc)
{
	struct dqt_ctl c;
	struct fk_ld l;
	int image, issuer;

	fk_ld_lifetime_start(tc, &c, &l, &issuer, &image);
	ATF_REQUIRE_EQ(0, fk_ld_ask(&l, 'c', "clear"));
	ATF_CHECK_EQ(ENOENT, fk_ld_ask(&l, 'a', "ask"));
	fk_ld_end(&c, &l, true);
	dqt_fini(&c);
	ATF_REQUIRE_EQ(0, close(image));
	ATF_REQUIRE_EQ(0, close(issuer));
}

static void
fk_ld_jail_remove(void)
{
	int jid;

	jid = jail_getid(LD_JAIL);
	if (jid > 0)
		(void)jail_remove(jid);
}

ATF_TC_WITH_CLEANUP(libdirs_end_prison);
ATF_TC_HEAD(libdirs_end_prison, tc)
{
	atf_tc_set_md_var(tc, "descr", "D336, review 1 M2: the attached "
	    "image's jail_attach(2) into a jail bound to its own queue (the "
	    "only jail an attached process may enter) ends its library "
	    "directories (ENOENT)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(libdirs_end_prison, tc)
{
	struct dq_jail_bind b;
	struct iovec iov[10];
	struct dqt_ctl c;
	struct fk_ld l;
	char errmsg[256];
	int image, issuer, jd, jid;

	fk_ld_lifetime_start(tc, &c, &l, &issuer, &image);
	jd = -1;
	errmsg[0] = '\0';
	iov[0].iov_base = __DECONST(char *, "path");
	iov[0].iov_len = sizeof("path");
	iov[1].iov_base = __DECONST(char *, "/");
	iov[1].iov_len = sizeof("/");
	iov[2].iov_base = __DECONST(char *, "name");
	iov[2].iov_len = sizeof("name");
	iov[3].iov_base = __DECONST(char *, LD_JAIL);
	iov[3].iov_len = sizeof(LD_JAIL);
	iov[4].iov_base = __DECONST(char *, "persist");
	iov[4].iov_len = sizeof("persist");
	iov[5].iov_base = NULL;
	iov[5].iov_len = 0;
	iov[6].iov_base = __DECONST(char *, "desc");
	iov[6].iov_len = sizeof("desc");
	iov[7].iov_base = &jd;
	iov[7].iov_len = sizeof(jd);
	iov[8].iov_base = __DECONST(char *, "errmsg");
	iov[8].iov_len = sizeof("errmsg");
	iov[9].iov_base = errmsg;
	iov[9].iov_len = sizeof(errmsg);
	jid = jail_set(iov, nitems(iov), JAIL_CREATE | JAIL_GET_DESC);
	ATF_REQUIRE_MSG(jid > 0, "jail_set: %s (%s)", strerror(errno),
	    errmsg);
	memset(&b, 0, sizeof(b));
	b.djb_version = DQ_API_VERSION;
	b.djb_jailfd = jd;
	b.djb_rootfd = -1;
	ATF_REQUIRE_MSG(ioctl(c.q, DQ_IOC_JAIL_BIND, &b) == 0,
	    "DQ_IOC_JAIL_BIND: %s", strerror(errno));
	ld_cmd_int(&l.gate, 'j', jid);
	ATF_REQUIRE_EQ_MSG(0, fkt_report(&l.t, "jail"), "the attached "
	    "image's jail_attach");
	ATF_CHECK_EQ(ENOENT, fk_ld_ask(&l, 'a', "ask"));
	fk_ld_end(&c, &l, true);
	ATF_REQUIRE_EQ(0, jail_remove(jid));
	ATF_REQUIRE_EQ(0, close(jd));
	dqt_fini(&c);
	ATF_REQUIRE_EQ(0, close(image));
	ATF_REQUIRE_EQ(0, close(issuer));
}
ATF_TC_CLEANUP(libdirs_end_prison, tc)
{

	fk_ld_jail_remove();
}

#define	LD_FORK_PARK	"debug.mac_capability.test_issuer_fork_park"

static int
fk_ld_fork_park(int value)
{

	return (sysctlbyname(LD_FORK_PARK, NULL, NULL, &value,
	    sizeof(value)) == 0 ? 0 : errno);
}

ATF_TC(libdirs_fork_race_unattached);
ATF_TC_HEAD(libdirs_fork_race_unattached, tc)
{
	atf_tc_set_md_var(tc, "descr", "D336, review 1 H1: a fork whose "
	    "parent is attached (DQ_IOC_ATTACH) while the fork is parked after "
	    "the child's flags and tables are copied makes a child that is not "
	    "attached and has no P2_NO_NEW_PRIVS but inherits the stripped "
	    "grant's state: its auth_libdir(0) is ENOENT, so a set-id image it "
	    "executes would not search the grant's directories.  (+) The "
	    "attached parent's auth_libdir(0) answers (GENERIC-TEST knob "
	    LD_FORK_PARK ")");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(libdirs_fork_race_unattached, tc)
{
	struct ld_gate gate;
	struct fkt h;
	char line[128];
	size_t len;
	pid_t x;
	int cpid, dq, grant, image, issuer, nnp, out[2], race, state, status;

	len = sizeof(state);
	if (sysctlbyname(LD_FORK_PARK, &state, &len, NULL, 0) != 0)
		atf_tc_skip("DEFERRED_KNOB_TIER: no %s (GENERIC-TEST, options "
		    "MAC_CAPABILITY_TEST_PERMISSIVE)", LD_FORK_PARK);
	ATF_REQUIRE_EQ_MSG(0, state, "%s is in use", LD_FORK_PARK);
	issuer = ld_require_issuer(tc);
	image = ld_image(tc);
	grant = ld_grant(issuer, image, 0);
	ATF_REQUIRE_EQ(0, pipe(out));
	/*
	 * H: the first fork child receives the grant (CAP_CLOFORK_ONCE),
	 * installs it and executes the image it pins, unattached: a valid
	 * grant, so H may attach its own child C (cap_authority_debug_check).
	 */
	ld_gate_open(&gate);
	x = fork();
	ATF_REQUIRE(x != -1);
	if (x == 0) {
		(void)close(out[0]);
		if (dup2(out[1], STDOUT_FILENO) == -1 ||
		    auth_install(grant) != 0)
			_exit(124);
		execl(LD_PATH, LD_IMAGE, "race", (char *)NULL);
		_exit(126);
	}
	ld_gate_restore(&gate);
	ATF_REQUIRE_EQ(0, close(out[1]));
	fkt_init(&h, -1, out[0]);
	cpid = fkt_report(&h, "cpid");
	ATF_REQUIRE_EQ_MSG(0, fk_ld_fork_park(cpid), "arm %s: %s",
	    LD_FORK_PARK, strerror(errno));
	ld_cmd(&gate, 'g');
	/* Until C's fork is parked (the case's own timeout bounds it). */
	ATF_REQUIRE_EQ_MSG(0, fk_ld_fork_park(-1), "wait at %s",
	    LD_FORK_PARK);
	ld_cmd(&gate, 'q');
	ATF_REQUIRE_EQ_MSG(0, fkt_report(&h, "attach"), "H's DQ_IOC_ATTACH of "
	    "its child C");
	ATF_REQUIRE_EQ(0, fk_ld_fork_park(0));
	fkt_line(&h, "race=", line, sizeof(line));
	ATF_REQUIRE_MSG(sscanf(line, "race=%d nnp=%d dq=%i", &race, &nnp,
	    &dq) == 3, "the child's line \"%s\"", line);
	/* The window: the child is neither attached nor P2_NO_NEW_PRIVS. */
	ATF_REQUIRE_EQ_MSG(0, nnp, "the raced child has P2_NO_NEW_PRIVS");
	ATF_REQUIRE_EQ_MSG(0, dq, "the raced child is attached (%#x)", dq);
	ATF_CHECK_EQ_MSG(ENOENT, race, "the unattached raced child's "
	    "auth_libdir(0): errno %d, want ENOENT", race);
	ATF_CHECK_EQ_MSG(0, fkt_report(&h, "cattached"), "the attached C's "
	    "auth_libdir(0)");
	ld_gate_release(&gate);
	ATF_REQUIRE_EQ(x, waitpid(x, &status, 0));
	fk_check_exit(status, 0, "H");
	ATF_REQUIRE_EQ(0, close(out[0]));
	ATF_REQUIRE_EQ(0, close(grant));
	ATF_REQUIRE_EQ(0, close(image));
	ATF_REQUIRE_EQ(0, close(issuer));
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, f01b_self_follow_attaches);
	ATF_TP_ADD_TC(tp, f02_setcred_after_exec);
	ATF_TP_ADD_TC(tp, f03_setid_suppressed);
	ATF_TP_ADD_TC(tp, f05_queue_closed_sticky);
	ATF_TP_ADD_TC(tp, f05b_fexecve_queue_closed);
	ATF_TP_ADD_TC(tp, f06_jailed_controller);
	ATF_TP_ADD_TC(tp, f06b_chrooted_controller);
	ATF_TP_ADD_TC(tp, f06c_jail_path_root);
	ATF_TP_ADD_TC(tp, f06d_jail_attach_reverted);
	ATF_TP_ADD_TC(tp, f07_sticky_reattribution);
	ATF_TP_ADD_TC(tp, f08_attached_target_stays);
	ATF_TP_ADD_TC(tp, f09_fork_child_inherits);
	ATF_TP_ADD_TC(tp, f11_attach_of_pending);
	ATF_TP_ADD_TC(tp, f12_jail_entry_of_pending);
	ATF_TP_ADD_TC(tp, f13_full_queue_drops_record);
	ATF_TP_ADD_TC(tp, f14_enoent_then_exec);
	ATF_TP_ADD_TC(tp, f15_exit_releases);
	ATF_TP_ADD_TC(tp, f16_dq_status);
	ATF_TP_ADD_TC(tp, f17_served_requester);
	ATF_TP_ADD_TC(tp, f19_unprivileged_self_follow);
	ATF_TP_ADD_TC(tp, f25_table_holes);
	ATF_TP_ADD_TC(tp, f01_role_follow_setcred);
	ATF_TP_ADD_TC(tp, f04_core_image_not_core);
	ATF_TP_ADD_TC(tp, f10_exited_requester);
	ATF_TP_ADD_TC(tp, f20_park_set_vs_exec);
	ATF_TP_ADD_TC(tp, f21_park_set_vs_requester_exit);
	ATF_TP_ADD_TC(tp, f22_park_set_vs_fork);
	ATF_TP_ADD_TC(tp, f23_park_commit_vs_close);
	ATF_TP_ADD_TC(tp, capmode_libdirs_follow);
	ATF_TP_ADD_TC(tp, capmode_libdirs_unpinned);
	ATF_TP_ADD_TC(tp, libdirs_kept_fork_and_pinned_exec);
	ATF_TP_ADD_TC(tp, libdirs_end_grant_revoke);
	ATF_TP_ADD_TC(tp, libdirs_end_issuer_revoke);
	ATF_TP_ADD_TC(tp, libdirs_end_clear);
	ATF_TP_ADD_TC(tp, libdirs_end_prison);
	ATF_TP_ADD_TC(tp, libdirs_fork_race_unattached);
	return (atf_no_error());
}
