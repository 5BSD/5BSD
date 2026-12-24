/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * service_requester_supervised(3) (dq-supervision-follows-responsibility.md
 * G-5, pin SB-17): the answer for an attached, an unattached, an exited and a
 * re-executed process, for a caller that may not read the status, in
 * capability mode and for NULL; and the target is alive after every call
 * (the function opens no process descriptor, so nothing closes one that
 * kills it).  Needs dq(4) and, on a test kernel, debug.dq.unverified_open=1.
 */

#include <sys/types.h>
#include <sys/capsicum.h>
#include <sys/event.h>
#include <sys/procctl.h>
#include <sys/procdesc.h>
#include <sys/sysctl.h>
#include <sys/wait.h>

#include <bsm/audit.h>
#include <bsm/libbsm.h>
#include <atf-c.h>
#include <errno.h>
#include <fcntl.h>
#include <pwd.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <libdq.h>
#include <libservice.h>

/* A child that waits on a pipe, then exits or execs as told. */
struct child {
	pid_t	pid;
	int	pd;		/* PD_DAEMON: closing it kills nothing */
	int	go;		/* write end: 'x' exit, 'e' exec */
};

static void
child_start(struct child *c)
{
	char b;
	int p[2];

	ATF_REQUIRE_EQ(0, pipe2(p, O_CLOEXEC));
	c->pid = pdfork(&c->pd, PD_DAEMON | PD_CLOEXEC);
	ATF_REQUIRE_MSG(c->pid != -1, "pdfork: %s", strerror(errno));
	if (c->pid == 0) {
		/*
		 * Only its own pipe: an earlier child's write end inherited
		 * here would keep that child from ever reading EOF.
		 */
		if (dup2(p[0], STDIN_FILENO) == -1)
			_exit(126);
		closefrom(STDERR_FILENO + 1);
		if (read(STDIN_FILENO, &b, 1) != 1)
			_exit(0);
		if (b == 'e') {
			/* A new image that waits for its standard input. */
			execl("/bin/cat", "cat", (char *)NULL);
			_exit(127);
		}
		_exit(0);
	}
	(void)close(p[0]);
	c->go = p[1];
}

static void
child_token(const struct child *c, audit_token_t *t)
{

	ATF_REQUIRE_MSG(audit_token_get(c->pd, 0, 0, t) == 0,
	    "audit_token_get: %s", strerror(errno));
}

/* The child is still there (kill(2) with signal 0), and not a zombie. */
static void
child_alive(const struct child *c)
{
	audit_token_t t;

	ATF_REQUIRE_EQ_MSG(0, kill(c->pid, 0), "child %d: %s", (int)c->pid,
	    strerror(errno));
	ATF_REQUIRE_EQ_MSG(0, audit_token_get(c->pd, 0, 0, &t),
	    "child %d exited", (int)c->pid);
}

/* Tell the child to do b and wait for the event filter/fflags names. */
static void
child_do(struct child *c, char b, u_int fflags)
{
	struct kevent kev;
	int kq;

	kq = kqueue();
	ATF_REQUIRE(kq != -1);
	EV_SET(&kev, c->pid, EVFILT_PROC, EV_ADD | EV_ONESHOT, fflags, 0,
	    NULL);
	ATF_REQUIRE_EQ_MSG(0, kevent(kq, &kev, 1, NULL, 0, NULL), "kevent: %s",
	    strerror(errno));
	ATF_REQUIRE_EQ(1, write(c->go, &b, 1));
	ATF_REQUIRE_EQ(1, kevent(kq, NULL, 0, &kev, 1, NULL));
	ATF_REQUIRE((kev.fflags & fflags) != 0);
	(void)close(kq);
}

static void
child_end(struct child *c)
{
	int status;

	(void)close(c->go);	/* EOF ends a waiting child or cat */
	(void)pdwait(c->pd, &status, WEXITED, NULL, NULL);
	(void)close(c->pd);
}

static int
open_queue(void)
{
	size_t len;
	int q, v;

	len = sizeof(v);
	if (sysctlbyname("debug.dq.unverified_open", &v, &len, NULL, 0) == 0 &&
	    v != 1)
		atf_tc_fail("test kernel without test access to dq(4): set "
		    "debug.dq.unverified_open=\"1\" (it reads %d)", v);
	q = dq_open();
	ATF_REQUIRE_MSG(q != -1, "%s: %s", DQ_DEVICE, strerror(errno));
	return (q);
}

ATF_TC(attached_and_unattached);
ATF_TC_HEAD(attached_and_unattached, tc)
{
	atf_tc_set_md_var(tc, "descr", "SB-17: an attached child answers 1 "
	    "with its queue's id, an unattached one 0; both stay alive");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(attached_and_unattached, tc)
{
	struct dq_stats2 st;
	struct child a, u;
	audit_token_t t;
	uint64_t qgid;
	int q;

	q = open_queue();
	ATF_REQUIRE_EQ(0, dq_get_stats2(q, &st));
	ATF_REQUIRE(st.ds2_queue_id != 0);
	child_start(&a);
	ATF_REQUIRE_MSG(dq_attach(q, a.pd) == 0, "DQ_IOC_ATTACH: %s",
	    strerror(errno));
	child_token(&a, &t);
	qgid = 0;
	ATF_CHECK_EQ(1, service_requester_supervised(&t, &qgid));
	ATF_CHECK_EQ(st.ds2_queue_id, qgid);
	/* NULL qgidp is allowed. */
	ATF_CHECK_EQ(1, service_requester_supervised(&t, NULL));
	child_alive(&a);

	child_start(&u);
	child_token(&u, &t);
	qgid = 1;
	ATF_CHECK_EQ(0, service_requester_supervised(&t, &qgid));
	ATF_CHECK_EQ(0, qgid);
	child_alive(&u);

	child_end(&a);
	child_end(&u);
	(void)close(q);
}

ATF_TC(exited_and_execed);
ATF_TC_HEAD(exited_and_execed, tc)
{
	atf_tc_set_md_var(tc, "descr", "SB-17: a token of a child that exited "
	    "(not yet reaped) or exec'd since is ESRCH");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(exited_and_execed, tc)
{
	struct child x, e;
	audit_token_t t;
	uint64_t qgid;

	child_start(&x);
	child_token(&x, &t);
	child_do(&x, 'x', NOTE_EXIT);
	errno = 0;
	ATF_CHECK_EQ(-1, service_requester_supervised(&t, &qgid));
	ATF_CHECK_EQ(ESRCH, errno);
	child_end(&x);

	child_start(&e);
	child_token(&e, &t);
	child_do(&e, 'e', NOTE_EXEC);
	errno = 0;
	ATF_CHECK_EQ(-1, service_requester_supervised(&t, &qgid));
	ATF_CHECK_EQ(ESRCH, errno);
	/* (+) the new image's own token answers. */
	child_token(&e, &t);
	ATF_CHECK_EQ(0, service_requester_supervised(&t, &qgid));
	child_alive(&e);
	child_end(&e);
}

/* Run fn in a child of ours and return its result line's two numbers. */
static void
in_child(void (*fn)(const audit_token_t *, int), const audit_token_t *t,
    int *rcp, int *errp)
{
	char buf[64];
	pid_t pid;
	ssize_t n;
	int p[2], status;

	ATF_REQUIRE_EQ(0, pipe2(p, O_CLOEXEC));
	pid = fork();
	ATF_REQUIRE(pid != -1);
	if (pid == 0) {
		(void)close(p[0]);
		fn(t, p[1]);
		_exit(0);
	}
	(void)close(p[1]);
	n = read(p[0], buf, sizeof(buf) - 1);
	(void)close(p[0]);
	ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
	ATF_REQUIRE_MSG(n > 0, "the calling child wrote no result");
	buf[n] = '\0';
	ATF_REQUIRE_EQ(2, sscanf(buf, "%d %d", rcp, errp));
}

static void
call_as_nobody(const audit_token_t *t, int out)
{
	struct passwd *pw;
	uint64_t qgid;
	int rc;

	pw = getpwnam("nobody");
	if (pw == NULL || setgid(pw->pw_gid) != 0 || setuid(pw->pw_uid) != 0) {
		dprintf(out, "%d %d\n", -2, errno);
		return;
	}
	errno = 0;
	rc = service_requester_supervised(t, &qgid);
	dprintf(out, "%d %d\n", rc, errno);
}

static void
call_in_capmode(const audit_token_t *t, int out)
{
	uint64_t qgid;
	int rc;

	if (cap_enter() != 0) {
		dprintf(out, "%d %d\n", -2, errno);
		return;
	}
	errno = 0;
	rc = service_requester_supervised(t, &qgid);
	dprintf(out, "%d %d\n", rc, errno);
}

ATF_TC(caller_rights);
ATF_TC_HEAD(caller_rights, tc)
{
	atf_tc_set_md_var(tc, "descr", "SB-17: a non-root caller against "
	    "root's process is EPERM (visible) or ESRCH (invisible); a caller "
	    "in capability mode is ECAPMODE; NULL is EINVAL; the target lives");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(caller_rights, tc)
{
	struct child c;
	audit_token_t t;
	size_t len;
	int err, rc, see;

	child_start(&c);
	child_token(&c, &t);

	in_child(call_as_nobody, &t, &rc, &err);
	ATF_REQUIRE_MSG(rc != -2, "cannot become nobody: %s", strerror(err));
	len = sizeof(see);
	ATF_REQUIRE_EQ(0, sysctlbyname("security.bsd.see_other_uids", &see,
	    &len, NULL, 0));
	ATF_CHECK_EQ(-1, rc);
	ATF_CHECK_EQ_MSG(see != 0 ? EPERM : ESRCH, err, "errno %d", err);
	child_alive(&c);

	in_child(call_in_capmode, &t, &rc, &err);
	ATF_REQUIRE_MSG(rc != -2, "cap_enter: %s", strerror(err));
	ATF_CHECK_EQ(-1, rc);
	ATF_CHECK_EQ(ECAPMODE, err);
	child_alive(&c);

	errno = 0;
	ATF_CHECK_EQ(-1, service_requester_supervised(NULL, NULL));
	ATF_CHECK_EQ(EINVAL, errno);
	child_alive(&c);
	child_end(&c);
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, attached_and_unattached);
	ATF_TP_ADD_TC(tp, exited_and_execed);
	ATF_TP_ADD_TC(tp, caller_rights);
	return (atf_no_error());
}
