/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * FS0 (dq-supervision-follows-responsibility.md rev 2.3.1, 8.1): pins of
 * today's behaviour, which the slices FK1, XK1, FK2, XK2 and FK3 keep or
 * invert.  Each case names its row (P1-P18) and what the row's later slice
 * does to it.  P10 is tests/sys/kern/responsibility_test as it stands,
 * P12 and P13 are switchboard_svc_test's fs0_* cases (stack tier), and
 * P19-P21 landed with GX0 (dq_owner_test, dq_execguard_test).  FK1
 * inverted P6, P7 and P9 (each case cites what dev showed); its own rows
 * are dq_follow_test.
 *
 * P14 is not pinned: it needs an exec that makes a MAC transition, and no
 * policy in this tree gives one.  mac_grantbylabel's
 * mpo_vnode_execve_will_transition always returns 0 (it only copies a #!
 * script's label to the process), and mac_test's does too; mac_mls and
 * mac_biba, which had real transitions, are retired.  The design's
 * section 13 foresaw this; kern_exec.c's EACCES for an attached
 * process's transition stays unexercised.
 *
 * Every negative pin carries, in the same case, a positive control (a
 * lookup or exec of the same kind that is posted) and a reached marker
 * (the subject reports after its call): a case without both fails.
 *
 * Tiers.  The cases that bind an exec guard need a test kernel with test
 * access (KERNEL_TIER=test, debug.dq.unverified_open=1) and skip elsewhere
 * with DEFERRED_KNOB_TIER.  The cases that need a launch grant (a role
 * launcher, a Core-pinned image) need a test issuer: GENERIC-TEST booted
 * with kern.mac_capability.test_issuer=1 and the plane off (vm-provider.sh
 * STACK_TIER=1 KERNEL_TIER=test PLANE_OFF=1, with the test access above
 * in LOADER_EXTRA), and skip elsewhere with DEFERRED_STACK_TIER.  The rest
 * runs on every tier.  An exec guard is one per host: the program runs
 * alone.
 */

#include <sys/param.h>
#include <sys/cap_authority.h>
#include <sys/event.h>
#include <sys/ioctl.h>
#include <sys/jail.h>
#include <sys/mount.h>
#include <sys/procctl.h>
#include <sys/procdesc.h>
#include <sys/ptrace.h>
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
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "dqt.h"
#include "responsibility_pins.h"

#define	HELPER		"dq_follow_helper"
#define	LINUX_HELPER	"dq_follow_linux"
/* The copy of the helper a launch grant pins (in the work directory). */
#define	PINNED		"pinned_follow_helper"
#define	EG_HOLDS	"security.execguard.holds"
#define	EG_RESERVED	"security.execguard.reserved"
#define	EG_PHASES	"security.execguard.phases_active"
#define	EG_DEADLINE	"security.execguard.deadline_ms"
#define	EG_HOLD_MAX	"security.execguard.hold_max"
#define	EG_HOLD_UID	"security.execguard.hold_max_uid"
#define	EG_HOLD_PRISON	"security.execguard.hold_max_prison"
#define	EG_HOLD_HOST	"security.execguard.hold_max_host"
/*
 * security.execguard.deadline_ms's range: the bounds execguard_sysctl_deadline
 * accepts (kern_execpolicy.c; its description says 100..30000).
 */
#define	EG_DEADLINE_MIN_MS	100
#define	EG_DEADLINE_MAX_MS	30000

#define	LINUX_ENOENT	2

extern char **environ;

/*
 * Common
 */

/* A stat(2) of a path naming the tag: posts STAT when attached. */
static int
fs_probe(const char *tag)
{
	struct stat sb;
	char p[64];

	(void)snprintf(p, sizeof(p), "dqt-probe-%s", tag);
	return (stat(p, &sb) == -1 ? errno : 0);
}

/* The helper as name in the work directory. */
static void
fs_image(const atf_tc_t *tc, const char *name)
{

	dqt_copy_helper(tc, HELPER, name);
}

/*
 * The first RESOLVE whose path names match and whose op is op (0: any)
 * must have been posted by pid, attached.
 */
static void
fs_check_posted(struct dqt_ctl *c, const char *match, uint32_t op, pid_t pid,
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

/*
 * A negative check is vacuous if the harness dropped events: it records at
 * most DQT_MAX_RESOLVES RESOLVEs and drops the rest silently.
 */
static void
fs_require_all_recorded(struct dqt_ctl *c)
{
	int n;

	dqt_lock(c);
	n = c->nrs;
	dqt_unlock(c);
	ATF_REQUIRE_MSG(n < DQT_MAX_RESOLVES, "%d RESOLVEs recorded: the "
	    "harness may have dropped some", n);
}

static void
fs_check_not_posted(struct dqt_ctl *c, const char *match, const char *what)
{

	fs_require_all_recorded(c);
	ATF_CHECK_EQ_MSG(0, dqt_count_resolve(c, match, 0),
	    "%s: a RESOLVE names %s", what, match);
}

/*
 * The execs pid posted, by pid and op, whatever their path (an fexecve
 * names none): exactly n, the i-th naming want[i], in that order; and no
 * EXEC_DECIDE at all on the queue.
 */
static void
fs_check_execs_of(struct dqt_ctl *c, pid_t pid, const char *const *want,
    int n, const char *what)
{
	int got, i;

	fs_require_all_recorded(c);
	got = 0;
	dqt_lock(c);
	for (i = 0; i < c->nrs; i++) {
		if (c->rs[i].pid != pid || c->rs[i].op != DQ_ROP_EXEC)
			continue;
		if (got < n)
			ATF_CHECK_MSG(strstr(c->rs[i].path, want[got]) != NULL,
			    "%s: exec %d of pid %d names \"%s\", not %s", what,
			    got, (int)pid, c->rs[i].path, want[got]);
		got++;
	}
	ATF_CHECK_EQ_MSG(0u, c->events[DQ_OP_EXEC_DECIDE], "%s: %u "
	    "EXEC_DECIDE records", what, c->events[DQ_OP_EXEC_DECIDE]);
	dqt_unlock(c);
	ATF_CHECK_EQ_MSG(n, got, "%s: pid %d posted %d EXEC lookups, not %d",
	    what, (int)pid, got, n);
}

/* The rest of what fd delivers, up to len - 1 bytes, NUL-terminated. */
static void
fs_read_text(int fd, char *buf, size_t len)
{
	size_t got;

	got = dqt_read_full(fd, buf, len - 1);
	buf[got] = '\0';
}

static void
fs_tok_get(int pd, audit_token_t *tok)
{

	memset(tok, 0xa5, sizeof(*tok));
	ATF_REQUIRE_EQ_MSG(0, pin_audit_token_get(pd, 0, 0, tok),
	    "audit_token_get(%d): %s", pd, strerror(errno));
}

static void
fs_kinfo(pid_t pid, struct kinfo_proc *kp)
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

/*
 * A kid: a pdfork child that runs pre(arg) and reports that it did (so
 * pre runs before the attach), waits for the go byte, then runs body(arg),
 * which ends the process (it exits 120 if body returns).  The test attaches
 * it between the two.
 */
typedef void (*fs_fn)(void *arg);

struct fs_kid {
	pid_t	pid;
	int	pd;
	int	go;		/* write end */
};

static void
fs_kid_start(struct fs_kid *k, fs_fn pre, fs_fn body, void *arg)
{
	int go[2], ready[2];
	char b;

	ATF_REQUIRE_EQ(0, pipe(go));
	ATF_REQUIRE_EQ(0, pipe(ready));
	k->pid = pdfork(&k->pd, 0);
	ATF_REQUIRE_MSG(k->pid != -1, "pdfork: %s", strerror(errno));
	if (k->pid == 0) {
		(void)close(go[1]);
		(void)close(ready[0]);
		if (pre != NULL)
			pre(arg);
		if (write(ready[1], "r", 1) != 1)
			_exit(DQT_EXIT_NOGO);
		(void)close(ready[1]);
		if (read(go[0], &b, 1) != 1)
			_exit(DQT_EXIT_NOGO);
		(void)close(go[0]);
		body(arg);
		_exit(120);
	}
	(void)close(go[0]);
	(void)close(ready[1]);
	ATF_REQUIRE_EQ_MSG(1, read(ready[0], &b, 1), "the kid did not get "
	    "ready");
	(void)close(ready[0]);
	k->go = go[1];
}

static void
fs_kid_attach(struct dqt_ctl *c, struct fs_kid *k)
{

	ATF_REQUIRE_MSG(dq_attach(c->q, k->pd) == 0, "DQ_IOC_ATTACH: %s",
	    strerror(errno));
}

static void
fs_kid_go(struct fs_kid *k)
{

	ATF_REQUIRE_EQ(1, write(k->go, "g", 1));
	(void)close(k->go);
	k->go = -1;
}

/* Start, attach and release a kid. */
static void
fs_kid_run(struct dqt_ctl *c, struct fs_kid *k, fs_fn pre, fs_fn body,
    void *arg)
{

	fs_kid_start(k, pre, body, arg);
	fs_kid_attach(c, k);
	fs_kid_go(k);
}

static int
fs_kid_wait(struct fs_kid *k)
{
	int status;

	ATF_REQUIRE_MSG(pdwait(k->pd, &status, WEXITED, NULL, NULL) == 0,
	    "pdwait: %s", strerror(errno));
	(void)close(k->pd);
	k->pd = -1;
	return (status);
}

static void
fs_check_exit(int status, int want, const char *what)
{
	char buf[32];

	ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == want,
	    "%s: %s, want exit %d", what, dqt_status_str(status, buf,
	    sizeof(buf)), want);
}

/*
 * P1: the attachment and the child-creation paths the inheritance tests
 * leave out (design 1.2, G2).
 */

#define	P1_N	4
static const char *const p1_tag[P1_N] = {
	"p1-spawn", "p1-shared", "p1-nowait", "p1-pdrfork",
};

struct p1_res {
	pid_t	pid[P1_N];
	int	probe[P1_N];
	int	spawn_error;
};

static void
p1_child(void *arg __unused, void *result)
{
	struct p1_res *r = result;
	char path[64];
	char *argv[4];
	int p[2], pd, status, v;
	pid_t pid;

	/* posix_spawn(3): RFSPAWN, the spawned image does the lookup. */
	(void)snprintf(path, sizeof(path), "dqt-probe-%s", p1_tag[0]);
	argv[0] = __DECONST(char *, "image");
	argv[1] = __DECONST(char *, "stat");
	argv[2] = path;
	argv[3] = NULL;
	r->spawn_error = posix_spawn(&pid, "./image", NULL, NULL, argv,
	    environ);
	if (r->spawn_error == 0) {
		r->pid[0] = pid;
		r->probe[0] = waitpid(pid, &status, 0) == pid &&
		    WIFEXITED(status) ? WEXITSTATUS(status) : -1;
	}

	/* rfork(RFPROC): the child shares the table and the pwddesc. */
	pid = rfork(RFPROC);
	if (pid == 0)
		_exit(fs_probe(p1_tag[1]));
	r->pid[1] = pid;
	r->probe[1] = pid > 0 && waitpid(pid, &status, 0) == pid &&
	    WIFEXITED(status) ? WEXITSTATUS(status) : -1;

	/*
	 * rfork(RFPROC | RFFDG | RFNOWAIT): dissociated from this process,
	 * so it reports over a pipe instead of a wait status.
	 */
	if (pipe(p) != 0)
		_exit(121);
	pid = rfork(RFPROC | RFFDG | RFNOWAIT);
	if (pid == 0) {
		v = fs_probe(p1_tag[2]);
		_exit(write(p[1], &v, sizeof(v)) == sizeof(v) ? 0 : 1);
	}
	(void)close(p[1]);
	r->pid[2] = pid;
	r->probe[2] = -1;
	if (pid > 0 && dqt_read_full(p[0], &v, sizeof(v)) == sizeof(v))
		r->probe[2] = v;
	(void)close(p[0]);

	/* pdrfork(2). */
	pid = pdrfork(&pd, 0, RFPROC | RFPROCDESC | RFFDG);
	if (pid == 0)
		_exit(fs_probe(p1_tag[3]));
	r->pid[3] = pid;
	r->probe[3] = pid > 0 && pdwait(pd, &status, WEXITED, NULL,
	    NULL) == 0 && WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

ATF_TC(p1_attached_children);
ATF_TC_HEAD(p1_attached_children, tc)
{
	atf_tc_set_md_var(tc, "descr", "FS0 P1 (FK1: same): the children an "
	    "attached process makes with posix_spawn(3), rfork(RFPROC) "
	    "(shared table and pwddesc), rfork(RFPROC|RFFDG|RFNOWAIT) and "
	    "pdrfork(2) are attached: each one's lookup posts RESOLVE with "
	    "DQ_CALLER_F_ATTACHED and its own pid");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(p1_attached_children, tc)
{
	struct dqt_ctl c;
	struct p1_res r;
	char tag[64];
	int k;

	fs_image(tc, "image");
	dqt_init(&c);
	memset(&r, 0, sizeof(r));
	dqt_attach_run(&c, p1_child, NULL, &r, sizeof(r));
	ATF_CHECK_EQ_MSG(0, r.spawn_error, "posix_spawn: %s",
	    strerror(r.spawn_error));
	for (k = 0; k < P1_N; k++) {
		ATF_CHECK_MSG(r.pid[k] > 0, "%s: pid %d", p1_tag[k],
		    (int)r.pid[k]);
		ATF_CHECK_EQ_MSG(ENOENT, r.probe[k], "%s: probe %d", p1_tag[k],
		    r.probe[k]);
		(void)snprintf(tag, sizeof(tag), "dqt-probe-%s", p1_tag[k]);
		fs_check_posted(&c, tag, DQ_ROP_STAT, r.pid[k], p1_tag[k]);
	}
	dqt_fini(&c);
}

/*
 * The Linux program (amd64): three words in, LX_NRES longs out.
 */

#define	LX_NRES		12

struct lx_run {
	int	in;		/* write end: its standard input */
	int	out;		/* read end: its standard output */
};

/* In a kid: run the Linux program with the pipes as stdin and stdout. */
static void
lx_exec(int in, int out)
{
	char *const argv[] = { __DECONST(char *, LINUX_HELPER), NULL };
	char *const envp[] = { NULL };

	if (dup2(in, STDIN_FILENO) != STDIN_FILENO ||
	    dup2(out, STDOUT_FILENO) != STDOUT_FILENO)
		_exit(126);
	execve("./" LINUX_HELPER, argv, envp);
	_exit(127);
}

/* Send the words; collect the answers (false: none came, as for a run
   whose image replaced the program). */
static bool
lx_talk(int in, int out, long mode, long a, long b, long *lr)
{
	long words[3] = { mode, a, b };

	ATF_REQUIRE_EQ((ssize_t)sizeof(words), write(in, words,
	    sizeof(words)));
	(void)close(in);
	return (dqt_read_full(out, lr, LX_NRES * sizeof(*lr)) ==
	    LX_NRES * sizeof(*lr));
}

/* P2 */
struct p2_arg {
	int	ip[2], op[2];
};

static void
p2_body(void *arg)
{
	struct p2_arg *a = arg;

	(void)close(a->ip[1]);
	(void)close(a->op[0]);
	lx_exec(a->ip[0], a->op[1]);
}

ATF_TC(p2_linux_children);
ATF_TC_HEAD(p2_linux_children, tc)
{
	atf_tc_set_md_var(tc, "descr", "FS0 P2 (FK1: same): an attached Linux "
	    "process's clone(CLONE_VFORK|CLONE_VM) and clone(CLONE_FS) "
	    "children are attached, and a CLONE_FS child stays attached "
	    "after its unshare(CLONE_FS): each lookup posts RESOLVE with "
	    "DQ_CALLER_F_ATTACHED and the child's pid");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.arch", "amd64");
}
ATF_TC_BODY(p2_linux_children, tc)
{
	struct dqt_ctl c;
	struct fs_kid k;
	struct p2_arg a;
	long lr[LX_NRES];

	/* Built with the tests (Makefile); missing, the row fails. */
	dqt_copy_helper(tc, LINUX_HELPER, LINUX_HELPER);
	dqt_init(&c);
	ATF_REQUIRE_EQ(0, pipe(a.ip));
	ATF_REQUIRE_EQ(0, pipe(a.op));
	fs_kid_run(&c, &k, NULL, p2_body, &a);
	(void)close(a.ip[0]);
	(void)close(a.op[1]);
	memset(lr, 0x55, sizeof(lr));
	ATF_REQUIRE_MSG(lx_talk(a.ip[1], a.op[0], 0, 0, 0, lr),
	    "no answers from " LINUX_HELPER);
	(void)close(a.op[0]);
	fs_check_exit(fs_kid_wait(&k), 0, LINUX_HELPER);
	ATF_CHECK_MSG(lr[0] > 0, "clone(CLONE_VFORK|CLONE_VM): %ld", lr[0]);
	ATF_CHECK_EQ_MSG(-LINUX_ENOENT, lr[1], "the vfork child's stat: %ld",
	    lr[1]);
	ATF_CHECK_MSG(lr[2] > 0, "clone(CLONE_FS): %ld", lr[2]);
	ATF_CHECK_EQ_MSG(-LINUX_ENOENT, lr[3], "the CLONE_FS child's stat: "
	    "%ld", lr[3]);
	ATF_CHECK_EQ_MSG(0, lr[4], "the CLONE_FS child's unshare(CLONE_FS): "
	    "%ld", lr[4]);
	ATF_CHECK_EQ_MSG(-LINUX_ENOENT, lr[5], "the stat after the unshare: "
	    "%ld", lr[5]);
	fs_check_posted(&c, "dqt-probe-lvfork", 0, (pid_t)lr[0],
	    "CLONE_VFORK|CLONE_VM child");
	fs_check_posted(&c, "dqt-probe-lfs", 0, (pid_t)lr[2],
	    "CLONE_FS child");
	fs_check_posted(&c, "dqt-probe-lunshare", 0, (pid_t)lr[2],
	    "CLONE_FS child after unshare(CLONE_FS)");
	dqt_fini(&c);
}

/*
 * P4, P4L: fexecve(2) of a real descriptor (G1).  The fexecve'd image
 * ("chain") writes "c" to the marker and then executes path_image by path
 * ("mark"), which writes "m": the path exec by the same process is the
 * positive control.
 */

struct p4_arg {
	int	 mark[2];
	int	 sock[2];	/* (b): the descriptor arrives here */
	int	 fd;		/* (a): opened before the attach */
	const char *fx;		/* the fexecve'd image */
	const char *path;	/* the path-exec'd image */
};

static void
p4_pre_open(void *arg)
{
	struct p4_arg *a = arg;

	a->fd = open(a->fx, O_RDONLY);
	if (a->fd == -1)
		_exit(122);
}

static void
p4_body(void *arg)
{
	struct p4_arg *a = arg;
	char mfd[16], *argv[5];

	(void)close(a->mark[0]);
	if (a->fd == -1) {
		/* (b): from the test, by SCM_RIGHTS, after the attach. */
		(void)close(a->sock[0]);
		a->fd = dqt_recv_fd(a->sock[1]);
		if (a->fd == -1)
			_exit(123);
	}
	(void)snprintf(mfd, sizeof(mfd), "%d", a->mark[1]);
	argv[0] = __DECONST(char *, a->fx);
	argv[1] = __DECONST(char *, "chain");
	argv[2] = mfd;
	argv[3] = __DECONST(char *, a->path);
	argv[4] = NULL;
	fexecve(a->fd, argv, environ);
	_exit(124);
}

static void
p4_run(const atf_tc_t *tc, bool scm, const char *fx, const char *path)
{
	struct dqt_ctl c;
	struct fs_kid k;
	struct p4_arg a;
	const char *want[1];
	char marks[8], what[64];
	int fd;

	fs_image(tc, fx + 2);
	fs_image(tc, path + 2);
	dqt_init(&c);
	ATF_REQUIRE_EQ(0, pipe(a.mark));
	ATF_REQUIRE_EQ(0, socketpair(AF_UNIX, SOCK_STREAM, 0, a.sock));
	a.fd = -1;
	a.fx = fx;
	a.path = path;
	fs_kid_run(&c, &k, scm ? NULL : p4_pre_open, p4_body, &a);
	(void)close(a.mark[1]);
	(void)close(a.sock[1]);
	if (scm) {
		fd = open(fx, O_RDONLY);
		ATF_REQUIRE_MSG(fd != -1, "%s: %s", fx, strerror(errno));
		ATF_REQUIRE_EQ_MSG(0, dqt_send_fd(a.sock[0], fd),
		    "SCM_RIGHTS: %s", strerror(errno));
		(void)close(fd);
	}
	(void)close(a.sock[0]);
	/* (m): the fexecve'd image ran ("c"), then the path exec ("m"). */
	fs_read_text(a.mark[0], marks, sizeof(marks));
	(void)close(a.mark[0]);
	(void)snprintf(what, sizeof(what), "fexecve of a %s descriptor",
	    scm ? "SCM_RIGHTS" : "pre-ATTACH");
	fs_check_exit(fs_kid_wait(&k), 0, what);
	ATF_CHECK_MSG(strcmp(marks, "cm") == 0, "%s: markers \"%s\", not "
	    "\"cm\"", what, marks);
	/*
	 * G1: nothing is posted for the fexecve'd image: the kid's only EXEC
	 * lookup is (+) its path exec after it, by the same pid.
	 */
	want[0] = path + 2;
	fs_check_execs_of(&c, k.pid, want, 1, what);
	fs_check_not_posted(&c, fx + 2, what);
	fs_check_posted(&c, path + 2, DQ_ROP_EXEC, k.pid, "the path exec");
	dqt_fini(&c);
}

ATF_TC(p4_fexecve_unposted);
ATF_TC_HEAD(p4_fexecve_unposted, tc)
{
	atf_tc_set_md_var(tc, "descr", "FS0 P4 (G1; XK1: same with the flag "
	    "off): an attached process's fexecve(2) of (a) a descriptor "
	    "opened before the attach and (b) one received by SCM_RIGHTS "
	    "succeeds and posts no event; the path exec the new image then "
	    "makes is posted DQ_ROP_EXEC as the same pid");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(p4_fexecve_unposted, tc)
{

	p4_run(tc, false, "./fxa_image", "./pa_image");
	p4_run(tc, true, "./fxb_image", "./pb_image");
}

/* P4L: the image on descriptor 20, the marker on 21 (dq_follow_linux). */
#define	P4L_IMAGE_FD	20
#define	P4L_MARK_FD	21

struct p4l_arg {
	int	ip[2], op[2], mark[2];
};

static void
p4l_pre(void *arg)
{
	struct p4l_arg *a = arg;
	int fd;

	fd = open("fxl_image", O_RDONLY);
	if (fd == -1 || dup2(fd, P4L_IMAGE_FD) != P4L_IMAGE_FD ||
	    dup2(a->mark[1], P4L_MARK_FD) != P4L_MARK_FD)
		_exit(122);
}

static void
p4l_body(void *arg)
{
	struct p4l_arg *a = arg;

	(void)close(a->ip[1]);
	(void)close(a->op[0]);
	(void)close(a->mark[0]);
	lx_exec(a->ip[0], a->op[1]);
}

static const char *const p4l_want[2] = { LINUX_HELPER, "path_image" };

ATF_TC(p4l_linux_execveat_unposted);
ATF_TC_HEAD(p4l_linux_execveat_unposted, tc)
{
	atf_tc_set_md_var(tc, "descr", "FS0 P4L (G1, Linux; XK1: same with "
	    "the flag off): an attached Linux process's execveat(fd, \"\", "
	    "..., AT_EMPTY_PATH) of a descriptor opened before the attach "
	    "succeeds and posts no event; the path exec the new image then "
	    "makes is posted DQ_ROP_EXEC as the same pid");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.arch", "amd64");
}
ATF_TC_BODY(p4l_linux_execveat_unposted, tc)
{
	struct dqt_ctl c;
	struct fs_kid k;
	struct p4l_arg a;
	long lr[LX_NRES];
	char marks[8];

	dqt_copy_helper(tc, LINUX_HELPER, LINUX_HELPER);
	fs_image(tc, "fxl_image");
	/* dq_follow_linux's argument for the chain. */
	fs_image(tc, "path_image");
	dqt_init(&c);
	ATF_REQUIRE_EQ(0, pipe(a.ip));
	ATF_REQUIRE_EQ(0, pipe(a.op));
	ATF_REQUIRE_EQ(0, pipe(a.mark));
	ATF_REQUIRE(a.ip[1] < P4L_IMAGE_FD && a.mark[1] < P4L_IMAGE_FD);
	fs_kid_run(&c, &k, p4l_pre, p4l_body, &a);
	(void)close(a.ip[0]);
	(void)close(a.op[1]);
	(void)close(a.mark[1]);
	memset(lr, 0x55, sizeof(lr));
	/* Answers come only if execveat failed. */
	ATF_CHECK_MSG(!lx_talk(a.ip[1], a.op[0], 1, P4L_IMAGE_FD, 0, lr),
	    "execveat(AT_EMPTY_PATH) failed: %ld", lr[0]);
	(void)close(a.op[0]);
	fs_read_text(a.mark[0], marks, sizeof(marks));
	(void)close(a.mark[0]);
	fs_check_exit(fs_kid_wait(&k), 0, "execveat(AT_EMPTY_PATH)");
	ATF_CHECK_MSG(strcmp(marks, "cm") == 0, "markers \"%s\", not \"cm\"",
	    marks);
	/*
	 * The kid's EXEC lookups: the Linux program's, then (+) the path
	 * exec after execveat; none for execveat itself.
	 */
	fs_check_execs_of(&c, k.pid, p4l_want, 2, "execveat(AT_EMPTY_PATH)");
	fs_check_not_posted(&c, "fxl_image", "execveat(AT_EMPTY_PATH)");
	fs_check_posted(&c, "path_image", DQ_ROP_EXEC, k.pid,
	    "the path exec");
	/* The Linux program itself was executed by path: posted. */
	fs_check_posted(&c, LINUX_HELPER, DQ_ROP_EXEC, k.pid,
	    "the Linux program's exec");
	dqt_fini(&c);
}

/*
 * P5: an attached #! exec (G3).  /bin/sh is dynamic: after the point of
 * no return its run-time linker is looked up as EXEC_INTERP.
 */

#define	P5_SCRIPT	"p5_script"
#define	P5_RTLD		"ld-elf.so.1"

static void
p5_body(void *arg __unused)
{

	execl("./" P5_SCRIPT, P5_SCRIPT, (char *)NULL);
	_exit(125);
}

static void
p5_script(void)
{
	int fd;
	static const char text[] = "#!/bin/sh\nexit 3\n";

	fd = open(P5_SCRIPT, O_WRONLY | O_CREAT | O_TRUNC, 0755);
	ATF_REQUIRE(fd != -1);
	ATF_REQUIRE_EQ((ssize_t)sizeof(text) - 1, write(fd, text,
	    sizeof(text) - 1));
	ATF_REQUIRE_EQ(0, close(fd));
}

ATF_TC(p5_script_event_order);
ATF_TC_HEAD(p5_script_event_order, tc)
{
	atf_tc_set_md_var(tc, "descr", "FS0 P5 (G3; XK1: same with the flag "
	    "off): an attached #! exec posts EXEC for the script, then "
	    "EXEC_INTERP for /bin/sh, then (after the point of no return) "
	    "EXEC_INTERP for the run-time linker; a DENY of that last lookup "
	    "kills the new image with SIGABRT");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(p5_script_event_order, tc)
{
	struct dqt_ctl c;
	struct dqt_resolve_seen rs[3];
	struct fs_kid k;
	char buf[32];
	int i[3], n, status;

	p5_script();
	/* PASS: the script runs to its own exit status. */
	dqt_init(&c);
	fs_kid_run(&c, &k, NULL, p5_body, NULL);
	fs_check_exit(fs_kid_wait(&k), 3, "the script");
	i[0] = dqt_find_resolve(&c, P5_SCRIPT, DQ_ROP_EXEC, 0);
	i[1] = dqt_find_resolve(&c, "/bin/sh", DQ_ROP_EXEC_INTERP, 0);
	i[2] = dqt_find_resolve(&c, P5_RTLD, DQ_ROP_EXEC_INTERP, 0);
	ATF_REQUIRE_MSG(i[0] != -1 && i[1] != -1 && i[2] != -1,
	    "events: script %d, /bin/sh %d, run-time linker %d", i[0], i[1],
	    i[2]);
	ATF_CHECK_MSG(i[0] < i[1] && i[1] < i[2], "order: script %d, "
	    "/bin/sh %d, run-time linker %d", i[0], i[1], i[2]);
	for (n = 0; n < 3; n++) {
		dqt_resolve_at(&c, i[n], &rs[n]);
		ATF_CHECK_EQ(k.pid, rs[n].pid);
		ATF_CHECK((rs[n].caller_flags & DQ_CALLER_F_ATTACHED) != 0);
	}
	ATF_CHECK_EQ(DQ_RCLASS_USER, rs[0].cls);
	dqt_fini(&c);

	/* DENY of the run-time linker's lookup: the new image dies. */
	dqt_init(&c);
	dqt_resolve_fail(&c, P5_RTLD, EACCES);
	fs_kid_run(&c, &k, NULL, p5_body, NULL);
	status = fs_kid_wait(&k);
	ATF_CHECK_MSG(WIFSIGNALED(status) && WTERMSIG(status) == SIGABRT,
	    "after the DENY: %s, want SIGABRT", dqt_status_str(status, buf,
	    sizeof(buf)));
	ATF_CHECK_MSG(dqt_find_resolve(&c, "/bin/sh", DQ_ROP_EXEC_INTERP, 0) !=
	    -1, "no EXEC_INTERP for /bin/sh before the DENY");
	ATF_CHECK_MSG(dqt_find_resolve(&c, P5_RTLD, DQ_ROP_EXEC_INTERP, 0) !=
	    -1, "the run-time linker's lookup was not posted");
	dqt_fini(&c);
}

/*
 * Launch grants (stack tier): a test issuer, and a copy of the helper
 * (static) on a mount that is not nosuid for a grant to pin.
 */

static int
fs_require_issuer(const atf_tc_t *tc)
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
fs_pinned_image(const atf_tc_t *tc, char *path, size_t len)
{
	struct statfs sfs;

	ATF_REQUIRE_MSG(statfs(".", &sfs) == 0, "statfs: %s", strerror(errno));
	ATF_REQUIRE_MSG((sfs.f_flags & MNT_NOSUID) == 0,
	    "the work directory is on a nosuid mount (%s on %s)",
	    sfs.f_fstypename, sfs.f_mntonname);
	ATF_REQUIRE(unlink(PINNED) == 0 || errno == ENOENT);
	fs_image(tc, PINNED);
	ATF_REQUIRE(getcwd(path, len) != NULL);
	ATF_REQUIRE(strlcat(path, "/", len) < len);
	ATF_REQUIRE(strlcat(path, PINNED, len) < len);
}

static int
fs_grant(int issuer, int image, uint32_t role)
{
	struct launch_grant_spec spec;
	int grant;

	memset(&spec, 0, sizeof(spec));
	spec.version = LAUNCH_GRANT_VERSION;
	spec.mode = LG_SINGLE_USE;
	spec.role = role;
	spec.nimages = 1;
	spec.image_fds[0] = image;
	grant = auth_grant(issuer, &spec);
	return (grant);
}

/* What the role launcher (dq_follow_helper launch) printed. */
struct launch_out {
	int	set;		/* responsibility_set(2)'s errno */
	int	tpid, rpid;	/* T, and T's responsible pid after the set */
	int	open;		/* T's open(2) errno: the reached marker */
	int	tstatus;
	int	status;		/* the launcher's */
	char	text[512];
};

/*
 * Run the pinned helper as a role launcher (CAP_AUTH_ROLE_RESPONSIBILITY)
 * that attributes its child T to the process tok names; T then opens
 * path.
 */
static void
fs_launch(const atf_tc_t *tc, const audit_token_t *tok, const char *path,
    struct launch_out *o)
{
	char pinned[MAXPATHLEN], hex[16 * 8 + 1];
	char *argv[6];
	const char *s;
	int grant, image, issuer, out[2];
	size_t i;
	pid_t pid;

	issuer = fs_require_issuer(tc);
	fs_pinned_image(tc, pinned, sizeof(pinned));
	image = open(pinned, O_RDONLY);
	ATF_REQUIRE_MSG(image >= 0, "%s: %s", pinned, strerror(errno));
	grant = fs_grant(issuer, image, CAP_AUTH_ROLE_RESPONSIBILITY);
	ATF_REQUIRE_MSG(grant >= 0, "auth_grant(RESPONSIBILITY): %s",
	    strerror(errno));
	for (i = 0; i < nitems(tok->__at_w); i++)
		(void)snprintf(hex + 16 * i, sizeof(hex) - 16 * i, "%016jx",
		    (uintmax_t)tok->__at_w[i]);
	argv[0] = __DECONST(char *, PINNED);
	argv[1] = __DECONST(char *, "launch");
	argv[2] = hex;
	argv[3] = __DECONST(char *, path);
	argv[4] = pinned;
	argv[5] = NULL;
	ATF_REQUIRE_EQ(0, pipe(out));
	pid = fork();
	ATF_REQUIRE(pid != -1);
	if (pid == 0) {
		if (auth_install(grant) != 0 ||
		    dup2(out[1], STDOUT_FILENO) == -1)
			_exit(2);
		execve(pinned, argv, environ);
		_exit(2);
	}
	ATF_REQUIRE_EQ(0, close(out[1]));
	memset(o, 0, sizeof(*o));
	fs_read_text(out[0], o->text, sizeof(o->text));
	(void)close(out[0]);
	ATF_REQUIRE_EQ(pid, waitpid(pid, &o->status, 0));
	(void)close(grant);
	(void)close(image);
	(void)close(issuer);
	fs_check_exit(o->status, 0, "the role launcher");
	ATF_REQUIRE_MSG(sscanf(o->text, "set=%d tpid=%d rpid=%d", &o->set,
	    &o->tpid, &o->rpid) == 3, "launcher output: %s", o->text);
	s = strstr(o->text, "open=");
	ATF_REQUIRE_MSG(s != NULL && sscanf(s, "open=%d", &o->open) == 1,
	    "no reached marker from T: %s", o->text);
	s = strstr(o->text, "tstatus=");
	ATF_REQUIRE_MSG(s != NULL && sscanf(s, "tstatus=%x", &o->tstatus) ==
	    1, "no status of T: %s", o->text);
}

/* A kid that waits for a byte on wait[0], then probes tag and exits. */
struct waiter_arg {
	int		 wait[2];
	const char	*tag;
};

static void
waiter_body(void *arg)
{
	struct waiter_arg *a = arg;
	char b;

	(void)close(a->wait[1]);
	if (read(a->wait[0], &b, 1) != 1)
		_exit(121);
	_exit(fs_probe(a->tag));
}

ATF_TC(p6_role_launcher_followed);
ATF_TC_HEAD(p6_role_launcher_followed, tc)
{
	atf_tc_set_md_var(tc, "descr", "FS0 P6, inverted by FK1 (F-1; "
	    "dq-supervision-follows-responsibility.md 8.1): a role launcher "
	    "attributes its pre-exec child T to an attached R "
	    "(responsibility_set(2): 0, T's responsible pid is R); T then "
	    "executes and opens a file, and that open is posted, attached, by "
	    "T (T follows R's supervisor); R's own lookup is too");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(p6_role_launcher_followed, tc)
{
	int issuer;
	struct dqt_ctl c;
	struct launch_out o;
	struct waiter_arg w;
	audit_token_t tok;
	struct fs_kid r;
	char buf[32];

	/* SIGSYS: a kernel without the identity calls fails, not dies. */
	ATF_REQUIRE(signal(SIGSYS, SIG_IGN) != SIG_ERR);
	issuer = fs_require_issuer(tc);
	(void)close(issuer);
	dqt_init(&c);
	ATF_REQUIRE_EQ(0, pipe(w.wait));
	w.tag = "p6-r";
	fs_kid_run(&c, &r, NULL, waiter_body, &w);
	(void)close(w.wait[0]);
	fs_tok_get(r.pd, &tok);
	fs_launch(tc, &tok, "dqt-probe-p6-t", &o);
	ATF_CHECK_EQ_MSG(0, o.set, "responsibility_set: %s",
	    strerror(o.set));
	ATF_CHECK_EQ_MSG(r.pid, o.rpid, "T's responsible pid %d, not R %d",
	    o.rpid, (int)r.pid);
	/* (m): T's open ran (ENOENT: the file does not exist). */
	ATF_CHECK_EQ_MSG(ENOENT, o.open, "T's open: %s", strerror(o.open));
	ATF_CHECK_MSG(WIFEXITED(o.tstatus) && WEXITSTATUS(o.tstatus) == 0,
	    "T: %s", dqt_status_str(o.tstatus, buf, sizeof(buf)));
	/* FK1 (F-1): was "not posted" on dev (FS0). */
	fs_check_posted(&c, "dqt-probe-p6-t", 0, o.tpid, "T's open");
	/* (+): R's own lookup. */
	ATF_REQUIRE_EQ(1, write(w.wait[1], "r", 1));
	fs_check_exit(fs_kid_wait(&r), ENOENT, "R");
	fs_check_posted(&c, "dqt-probe-p6-r", DQ_ROP_STAT, r.pid, "R's stat");
	(void)close(w.wait[1]);
	dqt_fini(&c);
}

/*
 * P7: an attached P attributes a foreign pre-exec T of the same uid to
 * itself, holding T's process descriptor (SCM_RIGHTS).
 */

struct p7_arg {
	int	sock[2];
	int	res[2];
};

struct p7_res {
	int	set;
	int	probe;
};

static void
p7_body(void *arg)
{
	struct p7_arg *a = arg;
	struct p7_res r;
	audit_token_t own;
	int pd;

	(void)close(a->sock[0]);
	(void)close(a->res[0]);
	pd = dqt_recv_fd(a->sock[1]);
	if (pd == -1)
		_exit(121);
	if (pin_audit_token_get(-1, 0, 0, &own) != 0)
		_exit(122);
	r.set = pin_responsibility_set(pd, &own, 0) == 0 ? 0 : errno;
	r.probe = fs_probe("p7-p");
	_exit(write(a->res[1], &r, sizeof(r)) == sizeof(r) ? 0 : 123);
}

/* T: waits for a byte on go, then executes ./image open path. */
static pid_t
fs_waiting_exec(int *pdp, int go[2], int out, const char *path)
{
	pid_t pid;
	char b;

	pid = pdfork(pdp, 0);
	ATF_REQUIRE(pid != -1);
	if (pid == 0) {
		(void)close(go[1]);
		if (read(go[0], &b, 1) != 1)
			_exit(121);
		if (dup2(out, STDOUT_FILENO) == -1)
			_exit(122);
		execl("./image", "image", "open", path, (char *)NULL);
		_exit(123);
	}
	return (pid);
}

ATF_TC(p7_self_attribution_followed);
ATF_TC_HEAD(p7_self_attribution_followed, tc)
{
	atf_tc_set_md_var(tc, "descr", "FS0 P7, inverted by FK1 (F-1b; "
	    "dq-supervision-follows-responsibility.md 8.1): an attached P "
	    "holding the process descriptor of a foreign pre-exec T of the "
	    "same uid (SCM_RIGHTS) attributes T to itself: 0, T's responsible "
	    "pid is P; T then executes and opens a file, and that open is "
	    "posted, attached, by T; P's own lookup is too");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(p7_self_attribution_followed, tc)
{
	struct dqt_ctl c;
	struct kinfo_proc kp;
	struct fs_kid p;
	struct p7_arg a;
	struct p7_res r;
	char text[64];
	int go[2], out[2], tpd, open_errno;
	pid_t t;

	ATF_REQUIRE(signal(SIGSYS, SIG_IGN) != SIG_ERR);
	fs_image(tc, "image");
	dqt_init(&c);
	ATF_REQUIRE_EQ(0, pipe(go));
	ATF_REQUIRE_EQ(0, pipe(out));
	t = fs_waiting_exec(&tpd, go, out[1], "dqt-probe-p7-t");
	(void)close(go[0]);
	(void)close(out[1]);
	ATF_REQUIRE_EQ(0, socketpair(AF_UNIX, SOCK_STREAM, 0, a.sock));
	ATF_REQUIRE_EQ(0, pipe(a.res));
	fs_kid_run(&c, &p, NULL, p7_body, &a);
	(void)close(a.sock[1]);
	(void)close(a.res[1]);
	ATF_REQUIRE_EQ_MSG(0, dqt_send_fd(a.sock[0], tpd), "SCM_RIGHTS: %s",
	    strerror(errno));
	ATF_REQUIRE_EQ(sizeof(r), dqt_read_full(a.res[0], &r, sizeof(r)));
	fs_check_exit(fs_kid_wait(&p), 0, "P");
	ATF_CHECK_EQ_MSG(0, r.set, "responsibility_set: %s", strerror(r.set));
	fs_kinfo(t, &kp);
	ATF_CHECK_EQ_MSG(p.pid, kp.ki_rpid, "T's responsible pid %d, not P "
	    "%d", (int)kp.ki_rpid, (int)p.pid);
	/* T executes; (m) its open ran. */
	ATF_REQUIRE_EQ(1, write(go[1], "g", 1));
	fs_read_text(out[0], text, sizeof(text));
	ATF_REQUIRE_MSG(sscanf(text, "open=%d", &open_errno) == 1,
	    "T reported \"%s\"", text);
	ATF_CHECK_EQ(ENOENT, open_errno);
	{
		int status;

		ATF_REQUIRE_EQ(0, pdwait(tpd, &status, WEXITED, NULL, NULL));
		fs_check_exit(status, 0, "T");
	}
	/* FK1 (F-1b): was "not posted" on dev (FS0). */
	fs_check_posted(&c, "dqt-probe-p7-t", 0, t, "T's open");
	/* (+): P's own lookup. */
	ATF_CHECK_EQ(ENOENT, r.probe);
	fs_check_posted(&c, "dqt-probe-p7-p", DQ_ROP_STAT, p.pid, "P's stat");
	(void)close(tpd);
	(void)close(go[1]);
	(void)close(out[0]);
	(void)close(a.sock[0]);
	(void)close(a.res[0]);
	dqt_fini(&c);
}

/* P8 */
struct p8_res {
	int	set;
	int	probe;
	pid_t	rpid;
};

static void
p8_child(void *arg __unused, void *result)
{
	struct p8_res *r = result;
	struct kinfo_proc kp;
	size_t len;
	int mib[4];

	r->set = pin_responsibility_set(-1, NULL, 0) == 0 ? 0 : errno;
	mib[0] = CTL_KERN;
	mib[1] = KERN_PROC;
	mib[2] = KERN_PROC_PID;
	mib[3] = getpid();
	len = sizeof(kp);
	r->rpid = sysctl(mib, nitems(mib), &kp, &len, NULL, 0) == 0 ?
	    kp.ki_rpid : -1;
	r->probe = fs_probe("p8");
}

ATF_TC(p8_disclaim_stays_attached);
ATF_TC_HEAD(p8_disclaim_stays_attached, tc)
{
	atf_tc_set_md_var(tc, "descr", "FS0 P8 (FK1: same): an attached "
	    "pre-exec child disclaims itself (responsibility_set(2) with a "
	    "NULL token): 0, it is its own responsible process, and it is "
	    "still attached (its lookup is posted)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(p8_disclaim_stays_attached, tc)
{
	struct dqt_ctl c;
	struct dqt_achild ch;
	struct p8_res r;

	ATF_REQUIRE(signal(SIGSYS, SIG_IGN) != SIG_ERR);
	dqt_init(&c);
	memset(&r, 0, sizeof(r));
	dqt_attach_spawn(&c, &ch, p8_child, NULL);
	dqt_attach_collect(&ch, &r, sizeof(r));
	ATF_CHECK_EQ_MSG(0, r.set, "disclaim: %s", strerror(r.set));
	ATF_CHECK_EQ_MSG(ch.pid, r.rpid, "responsible pid %d after the "
	    "disclaim, not itself (%d)", (int)r.rpid, (int)ch.pid);
	ATF_CHECK_EQ(ENOENT, r.probe);
	fs_check_posted(&c, "dqt-probe-p8", DQ_ROP_STAT, ch.pid,
	    "the lookup after the disclaim");
	dqt_fini(&c);
}

/* P9 */
static void
exit_body(void *arg)
{

	_exit(fs_probe(arg));
}

ATF_TC(p9_zombie_attached_requester_esrch);
ATF_TC_HEAD(p9_zombie_attached_requester_esrch, tc)
{
	atf_tc_set_md_var(tc, "descr", "FS0 P9, inverted by FK1 (R-D10, F-10; "
	    "dq-supervision-follows-responsibility.md 8.1): a role launcher "
	    "attributes its pre-exec child to an attached R that has exited "
	    "and is not yet reaped: ESRCH, the child's responsible process is "
	    "not R, and its open (m) is not posted");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(p9_zombie_attached_requester_esrch, tc)
{
	int issuer;
	struct dqt_ctl c;
	struct launch_out o;
	struct kevent ev;
	audit_token_t tok;
	struct fs_kid r;
	int kq;

	ATF_REQUIRE(signal(SIGSYS, SIG_IGN) != SIG_ERR);
	issuer = fs_require_issuer(tc);
	(void)close(issuer);
	dqt_init(&c);
	fs_kid_start(&r, NULL, exit_body, __DECONST(char *, "p9-r"));
	fs_kid_attach(&c, &r);
	fs_tok_get(r.pd, &tok);
	kq = kqueue();
	ATF_REQUIRE(kq != -1);
	EV_SET(&ev, r.pd, EVFILT_PROCDESC, EV_ADD, NOTE_EXIT, 0, NULL);
	ATF_REQUIRE_EQ(0, kevent(kq, &ev, 1, NULL, 0, NULL));
	fs_kid_go(&r);
	/* NOTE_EXIT: R has exited; its descriptor keeps it unreaped. */
	ATF_REQUIRE_EQ(1, kevent(kq, NULL, 0, &ev, 1, NULL));
	(void)close(kq);
	/* (+): R was attached when it exited. */
	fs_check_posted(&c, "dqt-probe-p9-r", DQ_ROP_STAT, r.pid, "R's stat");
	fs_launch(tc, &tok, "dqt-probe-p9-t", &o);
	/* FK1 (R-D10): was 0 and rpid R on dev (FS0). */
	ATF_CHECK_EQ_MSG(ESRCH, o.set, "responsibility_set to a zombie "
	    "attached R: %s", strerror(o.set));
	ATF_CHECK_MSG(r.pid != o.rpid, "T's responsible pid is R (%d)",
	    (int)r.pid);
	ATF_CHECK_EQ(ENOENT, o.open);
	fs_check_not_posted(&c, "dqt-probe-p9-t", "T's open");
	fs_check_exit(fs_kid_wait(&r), ENOENT, "R");
	dqt_fini(&c);
}

/*
 * P15, inverted by FK3 (dq-supervision-follows-responsibility.md 8.1 P15,
 * 4.4 R-D14, Q17): on dev an attached P took control of an unattached
 * process of the same uid (G8: PT_ATTACH 0, and T executed the path the
 * debugger wrote into its memory).  FK3 refuses every ptrace request of an
 * attached P against a process off its binding (EPERM), so T gets no path
 * and executes nothing.
 */

static char p15_path[64];
static char p15_mark[16];

struct p15_arg {
	pid_t	t;
	int	res[2];
};

struct p15_res {
	int	attach, stopped, io, detach;
	int	probe;
};

static void
p15_body(void *arg)
{
	static const char path[] = "./p15_image";
	struct ptrace_io_desc piod;
	struct p15_arg *a = arg;
	struct p15_res r;
	int status;

	(void)close(a->res[0]);
	memset(&r, 0, sizeof(r));
	r.attach = ptrace(PT_ATTACH, a->t, NULL, 0) == 0 ? 0 : errno;
	r.stopped = r.attach == 0 && waitpid(a->t, &status, 0) == a->t &&
	    WIFSTOPPED(status);
	piod.piod_op = PIOD_WRITE_D;
	piod.piod_offs = p15_path;
	piod.piod_addr = __DECONST(char *, path);
	piod.piod_len = sizeof(path);
	r.io = ptrace(PT_IO, a->t, (caddr_t)&piod, 0) == 0 &&
	    piod.piod_len == sizeof(path) ? 0 : errno;
	r.detach = ptrace(PT_DETACH, a->t, (caddr_t)1, 0) == 0 ? 0 : errno;
	r.probe = fs_probe("p15-p");
	_exit(write(a->res[1], &r, sizeof(r)) == sizeof(r) ? 0 : 121);
}

ATF_TC(p15_ptrace_unattached);
ATF_TC_HEAD(p15_ptrace_unattached, tc)
{
	atf_tc_set_md_var(tc, "descr", "FS0 P15, inverted by FK3 (G8, Q17): "
	    "an attached P's PT_ATTACH, PT_IO write and PT_DETACH against an "
	    "unattached process T of the same uid are EPERM; T, given no "
	    "path, executes nothing (exit 122, no marker); P's own lookup is "
	    "posted");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(p15_ptrace_unattached, tc)
{
	struct dqt_ctl c;
	struct fs_kid p;
	struct p15_arg a;
	struct p15_res r;
	char marks[8];
	ssize_t n;
	int go[2], mark[2], status, tpd;
	char b;

	fs_image(tc, "p15_image");
	dqt_init(&c);
	ATF_REQUIRE_EQ(0, pipe(go));
	ATF_REQUIRE_EQ(0, pipe(mark));
	(void)snprintf(p15_mark, sizeof(p15_mark), "%d", mark[1]);
	memset(p15_path, 0, sizeof(p15_path));
	a.t = pdfork(&tpd, 0);
	ATF_REQUIRE(a.t != -1);
	if (a.t == 0) {
		(void)close(go[1]);
		(void)close(mark[0]);
		/*
		 * A non-transparent PT_ATTACH that lands just before the read
		 * sleeps makes it fail with EINTR (FreeBSD behaviour, recorded
		 * 2026-11-19-ptrace-attach-before-sleep-eintr.md): retry it.
		 */
		while ((n = read(go[0], &b, 1)) == -1 && errno == EINTR)
			;
		if (n != 1)
			_exit(121);
		/* Only what the debugger wrote: nothing, unless it did. */
		if (p15_path[0] == '\0')
			_exit(122);
		execl(p15_path, "p15_image", "mark", p15_mark, (char *)NULL);
		_exit(123);
	}
	(void)close(go[0]);
	(void)close(mark[1]);
	ATF_REQUIRE_EQ(0, pipe(a.res));
	fs_kid_run(&c, &p, NULL, p15_body, &a);
	(void)close(a.res[1]);
	ATF_REQUIRE_EQ(sizeof(r), dqt_read_full(a.res[0], &r, sizeof(r)));
	(void)close(a.res[0]);
	fs_check_exit(fs_kid_wait(&p), 0, "P");
	ATF_CHECK_EQ_MSG(EPERM, r.attach, "PT_ATTACH: %s", strerror(r.attach));
	ATF_CHECK_MSG(!r.stopped, "T stopped for the debugger");
	ATF_CHECK_EQ_MSG(EPERM, r.io, "PT_IO write: %s", strerror(r.io));
	ATF_CHECK_EQ_MSG(EPERM, r.detach, "PT_DETACH: %s",
	    strerror(r.detach));
	/* (m): T ran on, given no path: it executed nothing. */
	ATF_REQUIRE_EQ(1, write(go[1], "g", 1));
	fs_read_text(mark[0], marks, sizeof(marks));
	ATF_REQUIRE_EQ(0, pdwait(tpd, &status, WEXITED, NULL, NULL));
	fs_check_exit(status, 122, "T");
	ATF_CHECK_MSG(marks[0] == '\0', "T's marker \"%s\"", marks);
	fs_check_not_posted(&c, "p15_image", "T's exec");
	/* (+): P's own lookup. */
	ATF_CHECK_EQ(ENOENT, r.probe);
	fs_check_posted(&c, "dqt-probe-p15-p", DQ_ROP_STAT, p.pid,
	    "P's stat");
	(void)close(tpd);
	(void)close(go[1]);
	(void)close(mark[0]);
	dqt_fini(&c);
}

/*
 * P16, inverted by XK1 (dq-supervision-follows-responsibility.md 8.1 P16,
 * 8.2 X-1): on dev the sysctl did not exist (ENOENT); XK1 adds it, and
 * with no queue deciding execs its supervisor bit (1 << 2) is clear.
 */
ATF_TC(p16_no_phases_active);
ATF_TC_HEAD(p16_no_phases_active, tc)
{
	atf_tc_set_md_var(tc, "descr", "FS0 P16 (inverted by XK1): "
	    "security.execguard.phases_active exists beside "
	    "security.execguard.holds, and with no queue deciding execs it "
	    "has no supervisor phase bit");
}
ATF_TC_BODY(p16_no_phases_active, tc)
{
	size_t len;
	u_int v;

	len = sizeof(v);
	ATF_REQUIRE_MSG(sysctlbyname(EG_PHASES, &v, &len, NULL, 0) == 0,
	    "%s: %s", EG_PHASES, strerror(errno));
	ATF_CHECK_EQ_MSG(0u, v & (1u << 2), "phases_active %#x", v);
	len = 0;
	ATF_CHECK_MSG(sysctlbyname(EG_HOLDS, NULL, &len, NULL, 0) == 0,
	    "%s: %s", EG_HOLDS, strerror(errno));
}

/*
 * P18: inspection of an unattached process of the same uid by an attached
 * P, and of an invisible one.  P and T are in jail J; X is a host process,
 * which J does not see.
 */

#define	P18_JAIL	"dqfs0_p18"

/*
 * jail_attach(2) makes the jail's root (here /) the working directory: the
 * processes in J go back to the work directory by its path, which is the
 * same in J.
 */
static char p18_dir[PATH_MAX];

struct p18_arg {
	int	jid;
	pid_t	t, x;
	int	res[2];
};

struct p18_one {
	int	filedesc, kcmp, pdopen, kqueue;
	int	procstat_status, fstat_status;
	bool	procstat_pid, fstat_pid;
};

struct p18_res {
	struct p18_one	one[2];
	long		lr[LX_NRES];
	int		linux_status;
	pid_t		linux_pid;
	bool		linux_answered;
};

static int
p18_sysctl(int what, pid_t pid)
{
	size_t len;
	int mib[4];

	mib[0] = CTL_KERN;
	mib[1] = KERN_PROC;
	mib[2] = what;
	mib[3] = pid;
	len = 0;
	return (sysctl(mib, nitems(mib), NULL, &len, NULL, 0) == 0 ? 0 :
	    errno);
}

/*
 * Run cmd with arguments; its status, and whether a line of its output
 * names pid in its own column: " <pid> " inside a line (fstat), or
 * "<pid> " at a line's start (procstat right-aligns the PID in five
 * columns, so a five-digit pid has no space before it).
 */
static int
p18_cmd(const char *cmd, const char *flag, pid_t pid, bool *found)
{
	char buf[16384], spid[16], want[32];
	int out[2], status;
	size_t got;
	pid_t c;

	(void)snprintf(spid, sizeof(spid), "%d", (int)pid);
	if (pipe(out) != 0)
		_exit(130);
	c = fork();
	if (c == -1)
		_exit(131);
	if (c == 0) {
		(void)close(out[0]);
		if (dup2(out[1], STDOUT_FILENO) == -1)
			_exit(127);
		execl(cmd, cmd, flag, spid, (char *)NULL);
		_exit(127);
	}
	(void)close(out[1]);
	got = dqt_read_full(out[0], buf, sizeof(buf) - 1);
	buf[got] = '\0';
	(void)close(out[0]);
	if (waitpid(c, &status, 0) != c)
		_exit(132);
	(void)snprintf(want, sizeof(want), " %d ", (int)pid);
	*found = strstr(buf, want) != NULL;
	(void)snprintf(want, sizeof(want), "\n%d ", (int)pid);
	*found = *found || strstr(buf, want) != NULL ||
	    strncmp(buf, want + 1, strlen(want + 1)) == 0;
	/* For the case's report. */
	printf("%s %s %d:\n%s\n", cmd, flag, (int)pid, buf);
	fflush(stdout);
	return (status);
}

static void
p18_pre(void *arg)
{
	struct p18_arg *a = arg;

	if (jail_attach(a->jid) != 0 || chdir(p18_dir) != 0)
		_exit(122);
}

static void
p18_body(void *arg)
{
	struct p18_arg *a = arg;
	struct p18_one *o;
	struct p18_res r;
	int ip[2], op[2], i, fd;
	pid_t pid, l;
	long words[3];

	(void)close(a->res[0]);
	memset(&r, 0, sizeof(r));
	for (i = 0; i < 2; i++) {
		pid = i == 0 ? a->t : a->x;
		o = &r.one[i];
		o->filedesc = p18_sysctl(KERN_PROC_FILEDESC, pid);
		o->kcmp = kcmp(getpid(), pid, KCMP_FILES, 0, 0) == -1 ? errno :
		    0;
		/* PD_DAEMON: closing it must not kill the process. */
		fd = pdopenpid(pid, PD_DAEMON);
		o->pdopen = fd == -1 ? errno : 0;
		if (fd != -1)
			(void)close(fd);
		o->kqueue = p18_sysctl(KERN_PROC_KQUEUE, pid);
		/* A row of the process's descriptors names its pid. */
		o->procstat_status = p18_cmd("/usr/bin/procstat", "-f", pid,
		    &o->procstat_pid);
		o->fstat_status = p18_cmd("/usr/bin/fstat", "-p", pid,
		    &o->fstat_pid);
	}
	/* The Linux reader, in a child (attached and in J as well). */
	if (pipe(ip) != 0 || pipe(op) != 0)
		_exit(123);
	l = fork();
	if (l == -1)
		_exit(124);
	r.linux_pid = l;
	if (l == 0) {
		(void)close(ip[1]);
		(void)close(op[0]);
		lx_exec(ip[0], op[1]);
	}
	(void)close(ip[0]);
	(void)close(op[1]);
	words[0] = 2;
	words[1] = a->t;
	words[2] = a->x;
	if (write(ip[1], words, sizeof(words)) != sizeof(words))
		_exit(125);
	(void)close(ip[1]);
	r.linux_answered = dqt_read_full(op[0], r.lr, sizeof(r.lr)) ==
	    sizeof(r.lr);
	(void)close(op[0]);
	if (waitpid(l, &r.linux_status, 0) != l)
		_exit(126);
	_exit(write(a->res[1], &r, sizeof(r)) == sizeof(r) ? 0 : 127);
}

/* A process that holds name open and waits for end of file on go. */
static pid_t
p18_holder(int *pdp, int go[2], int jid, const char *name)
{
	pid_t pid;
	int fd, kq;
	char b;

	pid = pdfork(pdp, 0);
	ATF_REQUIRE(pid != -1);
	if (pid == 0) {
		/* Only the gate: the other holder's gate must see its EOF. */
		if (dup2(go[0], 3) != 3)
			_exit(120);
		closefrom(4);
		if (jid > 0 && (jail_attach(jid) != 0 || chdir(p18_dir) != 0))
			_exit(121);
		fd = open(name, O_RDWR | O_CREAT, 0644);
		kq = kqueue();
		if (fd == -1 || kq == -1)
			_exit(122);
		while (read(3, &b, 1) > 0)
			;
		_exit(0);
	}
	return (pid);
}

static bool
p18_mount_linprocfs(const char *dir)
{
	struct iovec iov[4];

	if (mkdir(dir, 0755) != 0)
		return (false);
	iov[0].iov_base = __DECONST(char *, "fstype");
	iov[0].iov_len = sizeof("fstype");
	iov[1].iov_base = __DECONST(char *, "linprocfs");
	iov[1].iov_len = sizeof("linprocfs");
	iov[2].iov_base = __DECONST(char *, "fspath");
	iov[2].iov_len = sizeof("fspath");
	iov[3].iov_base = __DECONST(char *, dir);
	iov[3].iov_len = strlen(dir) + 1;
	return (nmount(iov, nitems(iov), 0) == 0);
}

ATF_TC_WITH_CLEANUP(p18_inspection_visible);
ATF_TC_HEAD(p18_inspection_visible, tc)
{
	atf_tc_set_md_var(tc, "descr", "FS0 P18 (FK3: same): an attached P "
	    "inspects an unattached process T of the same uid: "
	    "kern.proc.filedesc, kcmp(2), pdopenpid(2), kern.proc.kqueue, "
	    "procstat -f and fstat -p succeed, and an attached Linux program "
	    "reads linprocfs environ, lists fd/ and fdinfo/, and reads the "
	    "exe, cwd and root links; the same against a process P cannot "
	    "see (outside its jail) is ESRCH, and ENOENT in linprocfs");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.arch", "amd64");
}
ATF_TC_BODY(p18_inspection_visible, tc)
{
	static const char *const node[6] = {
		"environ", "fd/", "fdinfo/", "exe", "cwd", "root",
	};
	struct dqt_ctl c;
	struct fs_kid p;
	struct p18_arg a;
	struct p18_res r;
	struct p18_one *o;
	int gt[2], gx[2], i, pdt, pdx, status;
	char buf[32];

	dqt_copy_helper(tc, LINUX_HELPER, LINUX_HELPER);
	ATF_REQUIRE_MSG(p18_mount_linprocfs("lp"), "linprocfs on lp: %s",
	    strerror(errno));
	ATF_REQUIRE(getcwd(p18_dir, sizeof(p18_dir)) != NULL);
	a.jid = jail_setv(JAIL_CREATE, "name", P18_JAIL, "path", "/",
	    "persist", NULL, NULL);
	ATF_REQUIRE_MSG(a.jid > 0, "jail_setv: %s", jail_errmsg);
	ATF_REQUIRE_EQ(0, pipe(gt));
	ATF_REQUIRE_EQ(0, pipe(gx));
	a.t = p18_holder(&pdt, gt, a.jid, "p18-held-t");
	a.x = p18_holder(&pdx, gx, 0, "p18-held-x");
	(void)close(gt[0]);
	(void)close(gx[0]);
	dqt_init(&c);
	ATF_REQUIRE_EQ(0, pipe(a.res));
	fs_kid_run(&c, &p, p18_pre, p18_body, &a);
	(void)close(a.res[1]);
	memset(&r, 0, sizeof(r));
	ATF_REQUIRE_EQ(sizeof(r), dqt_read_full(a.res[0], &r, sizeof(r)));
	(void)close(a.res[0]);
	fs_check_exit(fs_kid_wait(&p), 0, "P");
	/* T: visible, same uid. */
	o = &r.one[0];
	ATF_CHECK_EQ_MSG(0, o->filedesc, "kern.proc.filedesc: %s",
	    strerror(o->filedesc));
	ATF_CHECK_EQ_MSG(0, o->kcmp, "kcmp: %s", strerror(o->kcmp));
	ATF_CHECK_EQ_MSG(0, o->pdopen, "pdopenpid: %s", strerror(o->pdopen));
	ATF_CHECK_EQ_MSG(0, o->kqueue, "kern.proc.kqueue: %s",
	    strerror(o->kqueue));
	fs_check_exit(o->procstat_status, 0, "procstat -f T");
	ATF_CHECK_MSG(o->procstat_pid, "procstat -f lists nothing of T");
	fs_check_exit(o->fstat_status, 0, "fstat -p T");
	ATF_CHECK_MSG(o->fstat_pid, "fstat -p lists nothing of T");
	/* (+) X: not visible to P. */
	o = &r.one[1];
	ATF_CHECK_EQ_MSG(ESRCH, o->filedesc, "kern.proc.filedesc of X: %s",
	    strerror(o->filedesc));
	ATF_CHECK_EQ_MSG(ESRCH, o->kcmp, "kcmp of X: %s", strerror(o->kcmp));
	ATF_CHECK_EQ_MSG(ESRCH, o->pdopen, "pdopenpid of X: %s",
	    strerror(o->pdopen));
	ATF_CHECK_EQ_MSG(ESRCH, o->kqueue, "kern.proc.kqueue of X: %s",
	    strerror(o->kqueue));
	ATF_CHECK_MSG(!o->procstat_pid, "procstat -f lists X");
	ATF_CHECK_MSG(!o->fstat_pid, "fstat -p lists X");
	/* The Linux reader. */
	ATF_CHECK_MSG(WIFEXITED(r.linux_status) &&
	    WEXITSTATUS(r.linux_status) == 0, LINUX_HELPER ": %s",
	    dqt_status_str(r.linux_status, buf, sizeof(buf)));
	ATF_REQUIRE_MSG(r.linux_answered, "no answers from " LINUX_HELPER);
	for (i = 0; i < 6; i++) {
		ATF_CHECK_MSG(r.lr[i] > 0, "lp/T/%s: %ld", node[i], r.lr[i]);
		ATF_CHECK_EQ_MSG(-LINUX_ENOENT, r.lr[6 + i], "lp/X/%s: %ld",
		    node[i], r.lr[6 + i]);
	}
	/* P was attached: its exec of the Linux program was posted. */
	fs_check_posted(&c, LINUX_HELPER, DQ_ROP_EXEC, r.linux_pid,
	    "the Linux reader's exec");
	(void)close(gt[1]);
	(void)close(gx[1]);
	ATF_REQUIRE_EQ(0, pdwait(pdt, &status, WEXITED, NULL, NULL));
	ATF_REQUIRE_EQ(0, pdwait(pdx, &status, WEXITED, NULL, NULL));
	(void)close(pdt);
	(void)close(pdx);
	dqt_fini(&c);
	(void)jail_remove(a.jid);
	ATF_CHECK_EQ_MSG(0, unmount("lp", 0), "unmount lp: %s",
	    strerror(errno));
}
ATF_TC_CLEANUP(p18_inspection_visible, tc)
{
	int jid;

	jid = jail_getid(P18_JAIL);
	if (jid > 0)
		(void)jail_remove(jid);
	(void)unmount("lp", MNT_FORCE);
}

/*
 * The exec guard cases (knob tier).  The test process is the guard: a
 * thread reads its queue and answers every exec PASS except the one it is
 * told to leave unanswered.  The execs a case owns run in grandchildren
 * (the guard's own children are exempt, row 5), and the attached ones in
 * the children of a Broker process with its own queue (so not the guard's
 * children either).
 */

static void
fs_require_knob_tier(void)
{
	size_t len;
	int v;

	len = sizeof(v);
	if (sysctlbyname("debug.dq.unverified_open", &v, &len, NULL, 0) != 0) {
		if (errno == ENOENT)
			atf_tc_skip("DEFERRED_KNOB_TIER: binding an exec guard "
			    "as root needs options DQ_TEST_OPEN (GENERIC-TEST, "
			    "KERNEL_TIER=test) with "
			    "debug.dq.unverified_open=1");
		atf_tc_fail("debug.dq.unverified_open: %s", strerror(errno));
	}
	if (v != 1)
		atf_tc_fail("test kernel without test access: set "
		    "debug.dq.unverified_open=\"1\" in loader.conf");
}

static int
fs_sysctl_int(const char *name)
{
	size_t len;
	int v;

	len = sizeof(v);
	ATF_REQUIRE_MSG(sysctlbyname(name, &v, &len, NULL, 0) == 0,
	    "%s: %s", name, strerror(errno));
	ATF_REQUIRE_EQ(sizeof(v), len);
	return (v);
}

static void
fs_sysctl_set(const char *name, int v)
{

	ATF_REQUIRE_MSG(sysctlbyname(name, NULL, NULL, &v, sizeof(v)) == 0,
	    "%s=%d: %s", name, v, strerror(errno));
}

static uint64_t
fs_exec_counter(const char *name)
{
	char buf[64];
	uint64_t v;
	size_t len;

	(void)snprintf(buf, sizeof(buf), "kern.dq.exec.%s", name);
	len = sizeof(v);
	ATF_REQUIRE_MSG(sysctlbyname(buf, &v, &len, NULL, 0) == 0, "%s: %s",
	    buf, strerror(errno));
	return (v);
}

struct fg_seen {
	pid_t		 pid;
	uint32_t	 flags;
};

struct fs_guard {
	int		 q;
	int		 stop[2];
	pthread_t	 thr;
	pthread_mutex_t	 mtx;
	pthread_cond_t	 cv;
	bool		 running;
	/* Under mtx. */
	pid_t		 hold;		/* its exec is left unanswered */
	bool		 held;
	uint64_t	 held_id;
	/* Every EXEC_DECIDE read, so a negative check sees them all. */
	struct fg_seen	*seen;
	unsigned	 nseen, maxseen;
	int		 error;
};

static int
fg_answer(int q, uint64_t id, uint32_t verdict)
{
	struct dq_exec_answer a;
	struct dq_reply r;

	memset(&a, 0, sizeof(a));
	a.dxa_verdict = verdict;
	a.dxa_rootfd = a.dxa_cwdfd = a.dxa_bootfd = a.dxa_tokenfd = -1;
	memset(&r, 0, sizeof(r));
	r.dr_version = DQ_API_VERSION;
	r.dr_id = id;
	r.dr_len = sizeof(a);
	r.dr_data = &a;
	return (ioctl(q, DQ_IOC_REPLY, &r) == 0 ? 0 : errno);
}

/* Keep an event's pid and flags; g->mtx is held. */
static void
fg_record(struct fs_guard *g, const struct dq_exec_event *xe)
{
	struct fg_seen *ns;
	unsigned max;

	if (g->nseen == g->maxseen) {
		max = MAX(64, 2 * g->maxseen);
		ns = reallocarray(g->seen, max, sizeof(*ns));
		if (ns == NULL) {
			g->error = ENOMEM;
			return;
		}
		g->seen = ns;
		g->maxseen = max;
	}
	g->seen[g->nseen].pid = xe->dxe_pid;
	g->seen[g->nseen].flags = xe->dxe_flags;
	g->nseen++;
}

static void *
fg_main(void *arg)
{
	struct fs_guard *g = arg;
	struct dq_exec_event xe;
	const struct dq_event *e;
	struct pollfd pfd[2];
	const void *body;
	size_t bodylen;
	ssize_t n;
	char *buf;
	bool answer;

	buf = malloc(1024 * 1024);
	if (buf == NULL) {
		pthread_mutex_lock(&g->mtx);
		g->error = ENOMEM;
		pthread_cond_broadcast(&g->cv);
		pthread_mutex_unlock(&g->mtx);
		return (NULL);
	}
	for (;;) {
		pfd[0].fd = g->q;
		pfd[0].events = POLLIN;
		pfd[1].fd = g->stop[0];
		pfd[1].events = POLLIN;
		if (poll(pfd, 2, INFTIM) == -1) {
			if (errno == EINTR)
				continue;
			break;
		}
		if (pfd[1].revents != 0)
			break;
		n = read(g->q, buf, 1024 * 1024);
		if (n == -1) {
			if (errno == EINTR || errno == EAGAIN)
				continue;
			pthread_mutex_lock(&g->mtx);
			g->error = errno;
			pthread_cond_broadcast(&g->cv);
			pthread_mutex_unlock(&g->mtx);
			break;
		}
		for (e = dq_event_first(buf, (size_t)n); e != NULL;
		    e = dq_event_next(buf, (size_t)n, e)) {
			if (e->de_op != DQ_OP_EXEC_DECIDE)
				continue;
			body = dq_event_body(e, &bodylen);
			memset(&xe, 0, sizeof(xe));
			memcpy(&xe, body, MIN(bodylen, sizeof(xe)));
			pthread_mutex_lock(&g->mtx);
			fg_record(g, &xe);
			answer = true;
			if (g->hold != 0 && xe.dxe_pid == g->hold &&
			    !g->held) {
				g->held = true;
				g->held_id = e->de_id;
				answer = false;
			}
			pthread_cond_broadcast(&g->cv);
			pthread_mutex_unlock(&g->mtx);
			if (answer)
				(void)fg_answer(g->q, e->de_id, DQ_EXEC_PASS);
		}
	}
	free(buf);
	return (NULL);
}

/* Bind a queue as the guard, live (armed) at once, and start the reader. */
static void
fg_start(struct fs_guard *g)
{
	struct dq_execguard_bind b;

	memset(g, 0, sizeof(*g));
	g->q = dqt_open_queue();
	memset(&b, 0, sizeof(b));
	b.dgb_version = DQ_API_VERSION;
	ATF_REQUIRE_MSG(ioctl(g->q, DQ_IOC_EXECGUARD_BIND, &b) == 0,
	    "EXECGUARD_BIND: %s", strerror(errno));
	ATF_REQUIRE_EQ(0, pipe2(g->stop, O_CLOEXEC));
	ATF_REQUIRE_EQ(0, pthread_mutex_init(&g->mtx, NULL));
	ATF_REQUIRE_EQ(0, pthread_cond_init(&g->cv, NULL));
	ATF_REQUIRE_EQ(0, pthread_create(&g->thr, NULL, fg_main, g));
	g->running = true;
}

static void
fg_stop(struct fs_guard *g)
{

	if (!g->running)
		return;
	ATF_REQUIRE_EQ(1, write(g->stop[1], "x", 1));
	ATF_REQUIRE_EQ(0, pthread_join(g->thr, NULL));
	g->running = false;
	(void)close(g->stop[0]);
	(void)close(g->stop[1]);
	(void)close(g->q);
	g->q = -1;
	free(g->seen);
	g->seen = NULL;
	g->nseen = g->maxseen = 0;
}

static void
fg_hold(struct fs_guard *g, pid_t pid)
{

	pthread_mutex_lock(&g->mtx);
	g->hold = pid;
	g->held = false;
	pthread_mutex_unlock(&g->mtx);
}

/*
 * Wait until the guard holds the exec it was told to; no timeout of its
 * own (the case's kyua timeout is the hang detector).
 */
static uint64_t
fg_wait_held(struct fs_guard *g)
{
	uint64_t id;
	int error;

	pthread_mutex_lock(&g->mtx);
	while (!g->held && g->error == 0)
		pthread_cond_wait(&g->cv, &g->mtx);
	id = g->held_id;
	error = g->error;
	pthread_mutex_unlock(&g->mtx);
	ATF_REQUIRE_EQ_MSG(0, error, "guard reader: %s", strerror(error));
	return (id);
}

/* Did the guard see an exec of pid?  It keeps every event. */
static bool
fg_saw(struct fs_guard *g, pid_t pid, uint32_t *flags)
{
	unsigned i;
	bool found;
	int error;

	found = false;
	pthread_mutex_lock(&g->mtx);
	for (i = 0; i < g->nseen; i++) {
		if (g->seen[i].pid == pid) {
			found = true;
			if (flags != NULL)
				*flags = g->seen[i].flags;
		}
	}
	error = g->error;
	pthread_mutex_unlock(&g->mtx);
	ATF_REQUIRE_EQ_MSG(0, error, "guard reader: %s", strerror(error));
	return (found);
}

/*
 * Unattached targets: grandchildren of the test, reaped through it.  The
 * target executes ./image mark 1 (its standard output is out) at the go
 * byte; a failed exec reports its errno over err.
 */
struct fs_target {
	pid_t	pid;
	int	go;		/* write end */
	int	err;		/* read end: the exec's errno, or EOF */
	int	out;		/* read end: the image's standard output */
};

static void
ft_start(struct fs_target *t)
{
	char *argv[] = { __DECONST(char *, "image"), __DECONST(char *, "mark"),
	    __DECONST(char *, "1"), NULL };
	int go[2], err[2], out[2], pidp[2], e;
	pid_t mid, pid;
	char c;

	if (procctl(P_PID, getpid(), PROC_REAP_ACQUIRE, NULL) != 0 &&
	    errno != EBUSY)
		atf_tc_fail("PROC_REAP_ACQUIRE: %s", strerror(errno));
	ATF_REQUIRE_EQ(0, pipe(go));
	ATF_REQUIRE_EQ(0, pipe2(err, O_CLOEXEC));
	ATF_REQUIRE_EQ(0, pipe(out));
	ATF_REQUIRE_EQ(0, pipe(pidp));
	mid = fork();
	ATF_REQUIRE(mid != -1);
	if (mid == 0) {
		pid = fork();
		if (pid == -1)
			_exit(125);
		if (pid != 0) {
			(void)write(pidp[1], &pid, sizeof(pid));
			_exit(0);
		}
		(void)close(go[1]);
		(void)close(err[0]);
		(void)close(out[0]);
		(void)close(pidp[0]);
		(void)close(pidp[1]);
		if (dup2(out[1], STDOUT_FILENO) == -1)
			_exit(125);
		if (read(go[0], &c, 1) != 1)
			_exit(125);
		execve("./image", argv, environ);
		e = errno;
		(void)write(err[1], &e, sizeof(e));
		_exit(126);
	}
	(void)close(go[0]);
	(void)close(err[1]);
	(void)close(out[1]);
	(void)close(pidp[1]);
	ATF_REQUIRE_EQ(sizeof(t->pid), dqt_read_full(pidp[0], &t->pid,
	    sizeof(t->pid)));
	(void)close(pidp[0]);
	ATF_REQUIRE_EQ(mid, waitpid(mid, NULL, 0));
	t->go = go[1];
	t->err = err[0];
	t->out = out[0];
}

static void
ft_go(struct fs_target *t)
{

	ATF_REQUIRE_EQ(1, write(t->go, "g", 1));
	(void)close(t->go);
	t->go = -1;
}

/* The exec's errno (0: the image ran and printed its marker). */
static int
ft_finish(struct fs_target *t)
{
	char out[8];
	int e, status;
	ssize_t n;

	e = 0;
	n = read(t->err, &e, sizeof(e));
	ATF_REQUIRE(n == 0 || n == sizeof(e));
	(void)close(t->err);
	fs_read_text(t->out, out, sizeof(out));
	(void)close(t->out);
	ATF_REQUIRE_EQ(t->pid, waitpid(t->pid, &status, 0));
	if (e == 0) {
		fs_check_exit(status, 0, "target");
		ATF_CHECK_MSG(strcmp(out, "m") == 0, "target marker \"%s\"",
		    out);
	}
	return (e);
}

/*
 * A Broker B: a child of the test with its own queue, which attaches its
 * own pdfork child A before A executes ./image mark <fd> at the go byte,
 * and answers A's lookups PASS.  With hold, it keeps A's EXEC lookup until
 * a byte on rel, after writing "h" on note: A is then inside its exec,
 * past admission.  B reports A's pid, then A's wait status.
 */
struct fs_broker {
	pid_t	pid;
	pid_t	a;
	int	go;		/* write end */
	int	rel;		/* write end */
	int	note;		/* read end */
	int	rep;		/* read end */
	int	mark;		/* read end: A's marker */
};

static void
fb_serve(int q, int pd, int rel, int note, bool hold)
{
	const struct dq_resolve_body *rb;
	const struct dq_event *ev;
	const char *path, *path2;
	struct pollfd pfd[3];
	uint64_t held;
	ssize_t got;
	char *buf, b;
	bool hup;

	buf = malloc(256 * 1024);
	if (buf == NULL)
		_exit(110);
	held = 0;
	for (hup = false; !hup;) {
		pfd[0].fd = q;
		pfd[0].events = POLLIN;
		pfd[1].fd = pd;
		pfd[1].events = POLLHUP;
		pfd[2].fd = held != 0 ? rel : -1;
		pfd[2].events = POLLIN;
		if (poll(pfd, 3, INFTIM) == -1) {
			if (errno == EINTR)
				continue;
			_exit(111);
		}
		hup = (pfd[1].revents & POLLHUP) != 0;
		if (pfd[2].revents != 0 && held != 0) {
			if (read(rel, &b, 1) != 1 ||
			    dq_reply_resolve_pass(q, held) != 0)
				_exit(112);
			held = 0;
			hold = false;
		}
		if (pfd[0].revents == 0)
			continue;
		if (dq_read_events(q, buf, 256 * 1024, &got) != 0) {
			if (errno == EINTR || errno == EAGAIN)
				continue;
			_exit(113);
		}
		for (ev = dq_event_first(buf, (size_t)got); ev != NULL;
		    ev = dq_event_next(buf, (size_t)got, ev)) {
			if (ev->de_op != DQ_OP_RESOLVE)
				continue;
			if (hold && held == 0 && dq_event_resolve(ev, &rb,
			    &path, &path2, NULL, NULL) == 0 &&
			    rb->drs_op == DQ_ROP_EXEC) {
				held = ev->de_id;
				if (write(note, "h", 1) != 1)
					_exit(114);
				continue;
			}
			(void)dq_reply_resolve_pass(q, ev->de_id);
		}
	}
	free(buf);
}

static void
fb_start(struct fs_broker *b, bool hold)
{
	int go[2], rel[2], note[2], rep[2], mark[2], bq, pd, status;
	char mfd[16], c;
	pid_t a;

	ATF_REQUIRE_EQ(0, pipe(go));
	ATF_REQUIRE_EQ(0, pipe(rel));
	ATF_REQUIRE_EQ(0, pipe(note));
	ATF_REQUIRE_EQ(0, pipe(rep));
	ATF_REQUIRE_EQ(0, pipe(mark));
	(void)snprintf(mfd, sizeof(mfd), "%d", mark[1]);
	b->pid = fork();
	ATF_REQUIRE(b->pid != -1);
	if (b->pid == 0) {
		(void)close(go[1]);
		(void)close(rel[1]);
		(void)close(note[0]);
		(void)close(rep[0]);
		(void)close(mark[0]);
		bq = dq_open();
		if (bq == -1)
			_exit(100);
		a = pdfork(&pd, 0);
		if (a == -1)
			_exit(101);
		if (a == 0) {
			if (read(go[0], &c, 1) != 1)
				_exit(102);
			execl("./image", "image", "mark", mfd, (char *)NULL);
			_exit(103);
		}
		(void)close(go[0]);
		(void)close(mark[1]);
		if (dq_attach(bq, pd) != 0)
			_exit(104);
		if (write(rep[1], &a, sizeof(a)) != sizeof(a))
			_exit(105);
		fb_serve(bq, pd, rel[0], note[1], hold);
		if (pdwait(pd, &status, WEXITED, NULL, NULL) != 0)
			_exit(106);
		_exit(write(rep[1], &status, sizeof(status)) ==
		    sizeof(status) ? 0 : 107);
	}
	(void)close(go[0]);
	(void)close(rel[0]);
	(void)close(note[1]);
	(void)close(rep[1]);
	(void)close(mark[1]);
	b->go = go[1];
	b->rel = rel[1];
	b->note = note[0];
	b->rep = rep[0];
	b->mark = mark[0];
	ATF_REQUIRE_EQ_MSG(sizeof(b->a), dqt_read_full(b->rep, &b->a,
	    sizeof(b->a)), "the Broker did not attach its child");
}

static void
fb_go(struct fs_broker *b)
{

	ATF_REQUIRE_EQ(1, write(b->go, "g", 1));
	(void)close(b->go);
	b->go = -1;
}

/* A's wait status; B's exit must be clean, and A's marker "m". */
static void
fb_finish(struct fs_broker *b)
{
	char marks[8];
	int astatus, bstatus;

	ATF_REQUIRE_EQ(sizeof(astatus), dqt_read_full(b->rep, &astatus,
	    sizeof(astatus)));
	fs_read_text(b->mark, marks, sizeof(marks));
	ATF_REQUIRE_EQ(b->pid, waitpid(b->pid, &bstatus, 0));
	fs_check_exit(bstatus, 0, "the Broker");
	fs_check_exit(astatus, 0, "the attached exec");
	ATF_CHECK_MSG(strcmp(marks, "m") == 0, "the attached exec's marker "
	    "\"%s\"", marks);
	(void)close(b->rep);
	(void)close(b->mark);
	(void)close(b->note);
	(void)close(b->rel);
}

/* The hold caps and the deadline, saved; restored in the cleanups. */
static void
fs_caps_save(void)
{

	dqt_sysctl_save(EG_HOLD_UID);
	dqt_sysctl_save(EG_HOLD_PRISON);
	dqt_sysctl_save(EG_HOLD_HOST);
	dqt_sysctl_save(EG_HOLD_MAX);
	dqt_sysctl_save(EG_DEADLINE);
}

/* hold_max first: it clamps the bucket caps. */
static void
fs_caps_restore(void)
{

	(void)dqt_sysctl_restore(EG_HOLD_MAX);
	(void)dqt_sysctl_restore(EG_HOLD_UID);
	(void)dqt_sysctl_restore(EG_HOLD_PRISON);
	(void)dqt_sysctl_restore(EG_HOLD_HOST);
	(void)dqt_sysctl_restore(EG_DEADLINE);
}

/*
 * P3: an attached exec of a Core-pinned image.  E, an excluded process
 * with its own queue (test switch), mints a single-use Core grant pinned
 * to the image and makes K, excluded as E's child; K does not install the
 * grant (an attached process cannot hold an authority, and the attach of a
 * process holding a valid one is refused by cap_authority_debug_check()).
 * E attaches K (an excluded parent may attach its pre-exec child) and lets
 * K execute the image.  Then E's unattached children: S executes the same
 * image without a grant (the positive control: posted, CORE_LAUNCHER), and
 * C installs a second Core grant for it and executes it (the image is
 * Core: C stays excluded with a valid authority).
 */

struct p3_rep {
	int	error;		/* E's own step that failed, or 0 */
	int	attach;		/* DQ_IOC_ATTACH of K */
	unsigned kflag2;	/* K's p_flag2 before the attach */
	pid_t	k, s, c;
	int	kstatus, sstatus, cstatus;
};

/* A dqt_event_fn: every RESOLVE answered PASS (arg: the queue). */
static void
fs_pass_resolves(const struct dq_event *e, void *arg)
{

	if (e->de_op == DQ_OP_RESOLVE)
		(void)dq_reply_resolve_pass(*(int *)arg, e->de_id);
}

static void
p3_main(int issuer, int image, const char *pinned, int rep, int kout,
    int cout)
{
	struct kinfo_proc kp;
	struct p3_rep r;
	size_t len;
	int bq, cpd, grant, kpd, one, spd, kgo[2], mib[4];
	char *argv[3];
	char c;

	memset(&r, 0, sizeof(r));
	argv[0] = __DECONST(char *, PINNED);
	argv[1] = __DECONST(char *, "report");
	argv[2] = NULL;
	one = 1;
	if (sysctlbyname("debug.mac_capability.test_issuer_exclude_self",
	    NULL, NULL, &one, sizeof(one)) != 0) {
		r.error = 1;
		goto out;
	}
	bq = dq_open();
	grant = fs_grant(issuer, image, CAP_AUTH_ROLE_CORE);
	if (bq == -1 || grant == -1 || pipe(kgo) != 0) {
		r.error = 2;
		goto out;
	}
	/* K: excluded, the grant left uninstalled. */
	r.k = pdfork(&kpd, 0);
	if (r.k == -1) {
		r.error = 3;
		goto out;
	}
	if (r.k == 0) {
		if (read(kgo[0], &c, 1) != 1)
			_exit(112);
		if (dup2(kout, STDOUT_FILENO) == -1)
			_exit(113);
		execv(pinned, argv);
		_exit(114);
	}
	(void)close(grant);
	mib[0] = CTL_KERN;
	mib[1] = KERN_PROC;
	mib[2] = KERN_PROC_PID;
	mib[3] = r.k;
	len = sizeof(kp);
	if (sysctl(mib, nitems(mib), &kp, &len, NULL, 0) != 0) {
		r.error = 5;
		goto out;
	}
	r.kflag2 = (unsigned)kp.ki_flag2;
	r.attach = dq_attach(bq, kpd) == 0 ? 0 : errno;
	if (write(kgo[1], "g", 1) != 1) {
		r.error = 6;
		goto out;
	}
	/* K's lookups, answered PASS until it exits. */
	if (dqt_serve_until(bq, kpd, NULL, fs_pass_resolves, &bq,
	    INFTIM) != 0 ||
	    pdwait(kpd, &r.kstatus, WEXITED, NULL, NULL) != 0) {
		r.error = 7;
		goto out;
	}
	/* (+) S: E's unattached, excluded child, no grant. */
	r.s = pdfork(&spd, 0);
	if (r.s == -1) {
		r.error = 8;
		goto out;
	}
	if (r.s == 0) {
		execv(pinned, argv);
		_exit(115);
	}
	if (pdwait(spd, &r.sstatus, WEXITED, NULL, NULL) != 0) {
		r.error = 9;
		goto out;
	}
	/* C: the image is Core for a process holding its grant. */
	grant = fs_grant(issuer, image, CAP_AUTH_ROLE_CORE);
	if (grant == -1) {
		r.error = 10;
		goto out;
	}
	r.c = pdfork(&cpd, 0);
	if (r.c == -1) {
		r.error = 11;
		goto out;
	}
	if (r.c == 0) {
		if (auth_install(grant) != 0 ||
		    dup2(cout, STDOUT_FILENO) == -1)
			_exit(116);
		execv(pinned, argv);
		_exit(117);
	}
	(void)close(grant);
	if (pdwait(cpd, &r.cstatus, WEXITED, NULL, NULL) != 0)
		r.error = 12;
out:
	_exit(write(rep, &r, sizeof(r)) == sizeof(r) ? 0 : 120);
}

static void
p3_report(const char *text, const char *who, unsigned *flag2, unsigned *valid,
    int *nnp)
{

	ATF_REQUIRE_MSG(sscanf(text, "flag2=%x valid=%u nnp=%d", flag2, valid,
	    nnp) == 3, "%s reported \"%s\"", who, text);
}

ATF_TC(p3_attached_core_image_not_posted);
ATF_TC_HEAD(p3_attached_core_image_not_posted, tc)
{
	atf_tc_set_md_var(tc, "descr", "FS0 P3 (XK1: same with the flag "
	    "off): under a bound, armed guard, an attached process's exec of "
	    "an image a Core grant pins runs attached, not excluded and "
	    "without authority; the guard counts it (attached +1) and gets no "
	    "EXEC_DECIDE; its unattached sibling's exec of the same image is "
	    "posted (CORE_LAUNCHER); a process holding the grant executes the "
	    "image as Core (excluded, valid authority)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(p3_attached_core_image_not_posted, tc)
{
	char pinned[MAXPATHLEN], ktext[256], ctext[256], buf[32];
	struct fs_guard g;
	struct p3_rep r;
	unsigned flag2, valid;
	uint64_t attached;
	uint32_t sflags;
	int issuer, image, kout[2], cout[2], nnp, rep[2], status;
	pid_t e;

	fs_require_knob_tier();
	issuer = fs_require_issuer(tc);
	fs_pinned_image(tc, pinned, sizeof(pinned));
	image = open(pinned, O_RDONLY);
	ATF_REQUIRE_MSG(image >= 0, "%s: %s", pinned, strerror(errno));
	ATF_REQUIRE_EQ(0, pipe(rep));
	ATF_REQUIRE_EQ(0, pipe(kout));
	ATF_REQUIRE_EQ(0, pipe(cout));
	fg_start(&g);
	attached = fs_exec_counter("attached");
	e = fork();
	ATF_REQUIRE(e != -1);
	if (e == 0) {
		(void)close(rep[0]);
		(void)close(kout[0]);
		(void)close(cout[0]);
		p3_main(issuer, image, pinned, rep[1], kout[1], cout[1]);
	}
	(void)close(rep[1]);
	(void)close(kout[1]);
	(void)close(cout[1]);
	memset(&r, 0, sizeof(r));
	ATF_REQUIRE_EQ(sizeof(r), dqt_read_full(rep[0], &r, sizeof(r)));
	fs_read_text(kout[0], ktext, sizeof(ktext));
	fs_read_text(cout[0], ctext, sizeof(ctext));
	ATF_REQUIRE_EQ(e, waitpid(e, &status, 0));
	fs_check_exit(status, 0, "E");
	ATF_REQUIRE_EQ_MSG(0, r.error, "E's step %d failed", r.error);
	/* The setup: K excluded before the attach. */
	ATF_CHECK_MSG((r.kflag2 & P2_CAP_EXCLUDED) != 0, "K was not excluded "
	    "before the attach: flag2 %#x", r.kflag2);
	ATF_REQUIRE_EQ_MSG(0, r.attach, "DQ_IOC_ATTACH of K: %s",
	    strerror(r.attach));
	/* K ran, attached, not excluded, without authority. */
	fs_check_exit(r.kstatus, 0, "K");
	p3_report(ktext, "K", &flag2, &valid, &nnp);
	ATF_CHECK_MSG((flag2 & P2_CAP_EXCLUDED) == 0, "K's image is "
	    "excluded: flag2 %#x", flag2);
	ATF_CHECK_EQ_MSG(0u, valid, "K's image holds a valid authority");
	ATF_CHECK_EQ_MSG(1, nnp, "K's image is not attached (no_new_privs)");
	/* The guard: counted, not posted. */
	/* Exact: the program runs alone, and only K's exec was attached. */
	ATF_CHECK_EQ(attached + 1, fs_exec_counter("attached"));
	ATF_CHECK_MSG(!fg_saw(&g, r.k, NULL), "K's exec was posted to the "
	    "guard");
	/* (+) S's exec was posted (and answered PASS); (m) it ran. */
	ATF_CHECK_MSG(WIFEXITED(r.sstatus) && WEXITSTATUS(r.sstatus) == 0,
	    "S: %s", dqt_status_str(r.sstatus, buf, sizeof(buf)));
	sflags = 0;
	ATF_CHECK_MSG(fg_saw(&g, r.s, &sflags), "S's exec was not posted");
	ATF_CHECK_MSG((sflags & DQ_EXEC_F_CORE_LAUNCHER) != 0, "S's event "
	    "flags %#x lack CORE_LAUNCHER", sflags);
	/* The image is Core: C, holding a grant for it, stays excluded. */
	fs_check_exit(r.cstatus, 0, "C");
	p3_report(ctext, "C", &flag2, &valid, &nnp);
	ATF_CHECK_MSG((flag2 & P2_CAP_EXCLUDED) != 0, "C's Core exec is not "
	    "excluded: flag2 %#x", flag2);
	ATF_CHECK_EQ_MSG(1u, valid, "C's Core exec holds no valid authority");
	fg_stop(&g);
	(void)close(rep[0]);
	(void)close(kout[0]);
	(void)close(cout[0]);
	(void)close(image);
	(void)close(issuer);
}

ATF_TC_WITH_CLEANUP(p11_attached_exec_not_admitted);
ATF_TC_HEAD(p11_attached_exec_not_admitted, tc)
{
	atf_tc_set_md_var(tc, "descr", "FS0 P11 (XK1: same with the flag "
	    "off): with an armed guard and the hold caps at 1, taken by a "
	    "held exec, an attached exec is not admitted, posted or capped: "
	    "it runs; an unattached exec in the same state is capped "
	    "(EACCES at admission's deadline)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(p11_attached_exec_not_admitted, tc)
{
	struct fs_target u1, u2;
	struct fs_broker b;
	struct fs_guard g;
	uint64_t id;

	fs_require_knob_tier();
	fs_image(tc, "image");
	fb_start(&b, false);
	ft_start(&u1);
	ft_start(&u2);
	fg_start(&g);
	fs_caps_save();
	/*
	 * The cap is host-wide: while u1 holds the only room every
	 * unattached exec on the guest is refused (EACCES after the 100 ms
	 * deadline below).
	 */
	fs_sysctl_set(EG_HOLD_MAX, 1);
	/* u1 holds the only room for the longest deadline. */
	fs_sysctl_set(EG_DEADLINE, EG_DEADLINE_MAX_MS);
	fg_hold(&g, u1.pid);
	ft_go(&u1);
	id = fg_wait_held(&g);
	/* Execs admitted from now on wait for room only briefly. */
	fs_sysctl_set(EG_DEADLINE, EG_DEADLINE_MIN_MS);
	/* The attached exec runs: (m) its marker and exit status. */
	fb_go(&b);
	fb_finish(&b);
	ATF_CHECK_MSG(!fg_saw(&g, b.a, NULL), "the attached exec was posted");
	/* (+) the unattached exec is capped. */
	ft_go(&u2);
	ATF_CHECK_EQ_MSG(EACCES, ft_finish(&u2), "the unattached exec with "
	    "the caps full");
	ATF_CHECK_EQ(0, fg_answer(g.q, id, DQ_EXEC_PASS));
	ATF_CHECK_EQ_MSG(0, ft_finish(&u1), "the held exec, passed");
	fs_caps_restore();
	fg_stop(&g);
}
ATF_TC_CLEANUP(p11_attached_exec_not_admitted, tc)
{

	fs_caps_restore();
}

static uint64_t
fs_sysctl_u64(const char *name)
{
	uint64_t v;
	size_t len;

	len = sizeof(v);
	ATF_REQUIRE_MSG(sysctlbyname(name, &v, &len, NULL, 0) == 0,
	    "%s: %s", name, strerror(errno));
	ATF_REQUIRE_EQ(sizeof(v), len);
	return (v);
}

/*
 * P17, re-run by XK1 (8.1 P17): security.execguard.reserved, the counter
 * XK1 adds at the reservation (with execguard:::admit-reserve, which
 * dq_dtrace_test counts for this case), moves once for the held exec and
 * not for the attached one, read in-process as holds is.
 */
ATF_TC_WITH_CLEANUP(p17_holds_reserved_for_held_only);
ATF_TC_HEAD(p17_holds_reserved_for_held_only, tc)
{
	atf_tc_set_md_var(tc, "descr", "FS0 P17 (re-run by XK1 with "
	    "security.execguard.reserved): with an armed guard that leaves an "
	    "unattached exec unanswered, security.execguard.holds reads 1 "
	    "while that exec waits and reserved has moved once, and an "
	    "attached exec held inside its exec (its Broker withholds its "
	    "EXEC lookup) adds to neither; after the deadline the unanswered "
	    "exec runs (fail-open) and holds is back to 0; both execs "
	    "returned");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(p17_holds_reserved_for_held_only, tc)
{
	struct fs_target u;
	struct fs_broker b;
	struct fs_guard g;
	uint64_t r0, r1;
	int h0, h1, h2;
	char c;

	fs_require_knob_tier();
	fs_image(tc, "image");
	/* The helpers exist before the guard is armed. */
	fb_start(&b, true);
	ft_start(&u);
	dqt_sysctl_save_set_int(EG_DEADLINE, EG_DEADLINE_MAX_MS);
	fg_start(&g);
	/*
	 * holds counts every held exec on the host: an exec of the guest's own
	 * admitted at the instant of a read would make it one higher (the
	 * program runs alone, so a rare intermittent, not a pass).
	 */
	h0 = fs_sysctl_int(EG_HOLDS);
	ATF_CHECK_EQ_MSG(0, h0, "holds %d before any exec", h0);
	r0 = fs_sysctl_u64(EG_RESERVED);
	fg_hold(&g, u.pid);
	ft_go(&u);
	(void)fg_wait_held(&g);
	h1 = fs_sysctl_int(EG_HOLDS);
	ATF_CHECK_EQ_MSG(h0 + 1, h1, "holds %d while the unattached exec "
	    "waits for its decision", h1);
	/*
	 * Host-wide: with an armed guard any unattached exec on the guest
	 * reserves, so at least this one; dq_dtrace_test's
	 * admit_reserve_guard counts this program's reservations exactly.
	 */
	r1 = fs_sysctl_u64(EG_RESERVED);
	ATF_CHECK_MSG(r1 >= r0 + 1, "reserved moved by %ju for the held exec",
	    (uintmax_t)(r1 - r0));
	/* The attached exec, inside execve(2) at its EXEC lookup. */
	fb_go(&b);
	ATF_REQUIRE_EQ(1, read(b.note, &c, 1));
	h2 = fs_sysctl_int(EG_HOLDS);
	ATF_CHECK_EQ_MSG(h1, h2, "holds %d with the attached exec held too "
	    "(was %d)", h2, h1);
	ATF_REQUIRE_EQ(1, write(b.rel, "r", 1));
	fb_finish(&b);
	ATF_CHECK_MSG(!fg_saw(&g, b.a, NULL), "the attached exec was posted");
	/* (m) the unanswered exec runs at the deadline. */
	ATF_CHECK_EQ_MSG(0, ft_finish(&u), "the unanswered exec");
	ATF_CHECK_EQ_MSG(0, fs_sysctl_int(EG_HOLDS), "holds after the "
	    "deadline");
	fg_stop(&g);
	(void)dqt_sysctl_restore(EG_DEADLINE);
}
ATF_TC_CLEANUP(p17_holds_reserved_for_held_only, tc)
{

	(void)dqt_sysctl_restore(EG_DEADLINE);
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, p1_attached_children);
	ATF_TP_ADD_TC(tp, p2_linux_children);
	ATF_TP_ADD_TC(tp, p3_attached_core_image_not_posted);
	ATF_TP_ADD_TC(tp, p4_fexecve_unposted);
	ATF_TP_ADD_TC(tp, p4l_linux_execveat_unposted);
	ATF_TP_ADD_TC(tp, p5_script_event_order);
	ATF_TP_ADD_TC(tp, p6_role_launcher_followed);
	ATF_TP_ADD_TC(tp, p7_self_attribution_followed);
	ATF_TP_ADD_TC(tp, p8_disclaim_stays_attached);
	ATF_TP_ADD_TC(tp, p9_zombie_attached_requester_esrch);
	ATF_TP_ADD_TC(tp, p11_attached_exec_not_admitted);
	ATF_TP_ADD_TC(tp, p15_ptrace_unattached);
	ATF_TP_ADD_TC(tp, p16_no_phases_active);
	ATF_TP_ADD_TC(tp, p17_holds_reserved_for_held_only);
	ATF_TP_ADD_TC(tp, p18_inspection_visible);
	return (atf_no_error());
}
