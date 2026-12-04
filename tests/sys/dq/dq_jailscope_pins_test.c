/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * dq(4) jail supervision, slice S0 (dq-jail-scope-and-capmode.md rev 3.1,
 * sections 7 S0 and 12.1): what dev does at jail entry, for attached
 * processes, for jailed controllers, for failed jail creation and for
 * dying child jails.  Each case pins today's behaviour as the design
 * states it from source; Part A keeps every row for jails that are not
 * bound and not supervised (JS2 reruns them), except S0-J10, which JS1
 * turned into the presence of the dq.supervised parameter.
 *
 * Every jail here has path "/", so entering one changes no name a case
 * opens.  S0-J11 and S0-J13 count kernel functions with DTrace (fbt;
 * the guest preloads dtraceall) around dq_jailscope_helper.
 */

#include <sys/param.h>
#include <sys/event.h>
#include <sys/jail.h>
#include <sys/procctl.h>
#include <sys/procdesc.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/ucred.h>
#include <sys/uio.h>
#include <sys/wait.h>

#include <atf-c.h>
#include <errno.h>
#include <fcntl.h>
#include <jail.h>
#include <login_cap.h>
#include <pwd.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <libdq.h>

#include "dqt.h"

#define	JS_HELPER	"dq_jailscope_helper"
#define	JS_NAMES	"jsnames"	/* jails a case made, for cleanup */

#define	JS_TC_HEAD(name, d)						\
	ATF_TC_HEAD(name, tc)						\
	{								\
		atf_tc_set_md_var(tc, "descr", d);			\
		atf_tc_set_md_var(tc, "require.user", "root");		\
		atf_tc_set_md_var(tc, "timeout", "120");		\
	}
#define	JS_TC(name, d)							\
	ATF_TC_WITH_CLEANUP(name);					\
	JS_TC_HEAD(name, d)						\
	ATF_TC_CLEANUP(name, tc)					\
	{								\
		js_cleanup();						\
	}

/* ------------------------------------------------------------ helpers --- */

/* Remember a jail name for the cleanup (one line each). */
static void
js_made(const char *name)
{
	FILE *f;

	f = fopen(JS_NAMES, "a");
	ATF_REQUIRE(f != NULL);
	fprintf(f, "%s\n", name);
	fclose(f);
}

/* Remove what js_made recorded, last first; no ATF calls (cleanup). */
static void
js_cleanup(void)
{
	char names[32][MAXHOSTNAMELEN];
	FILE *f;
	int jid, n;

	f = fopen(JS_NAMES, "r");
	if (f == NULL)
		return;
	for (n = 0; n < 32 && fgets(names[n], sizeof(names[n]), f) != NULL;
	    n++)
		names[n][strcspn(names[n], "\n")] = '\0';
	fclose(f);
	while (n-- > 0) {
		jid = jail_getid(names[n]);
		if (jid > 0)
			(void)jail_remove(jid);
	}
	(void)unlink(JS_NAMES);
}

/* An integer jail parameter. */
struct js_int {
	const char	*name;
	int		 value;
};

/*
 * jail_set(JAIL_CREATE | dflags) of a persistent jail at "/", named name
 * (hierarchical names create a child); dflags JAIL_GET_DESC or
 * JAIL_OWN_DESC returns a descriptor in *descp.  extra: integer
 * parameters ended by a NULL name, or NULL.  Returns the jid.
 */
static int
js_create(const char *name, int dflags, int *descp, const struct js_int *extra)
{
	struct iovec iov[32];
	char errmsg[256];
	int desc, i, jid, n;

	n = 0;
#define	JIOV(s, l) do {							\
	iov[n].iov_base = __DECONST(char *, (s));			\
	iov[n++].iov_len = (l);						\
} while (0)
	JIOV("path", sizeof("path"));
	JIOV("/", sizeof("/"));
	JIOV("name", sizeof("name"));
	JIOV(name, strlen(name) + 1);
	JIOV("persist", sizeof("persist"));
	JIOV(NULL, 0);
	desc = -1;
	if (dflags != 0) {
		JIOV("desc", sizeof("desc"));
		JIOV(&desc, sizeof(desc));
	}
	for (i = 0; extra != NULL && extra[i].name != NULL; i++) {
		JIOV(extra[i].name, strlen(extra[i].name) + 1);
		JIOV(&extra[i].value, sizeof(extra[i].value));
	}
	errmsg[0] = '\0';
	JIOV("errmsg", sizeof("errmsg"));
	JIOV(errmsg, sizeof(errmsg));
#undef JIOV
	jid = jail_set(iov, n, JAIL_CREATE | dflags);
	ATF_REQUIRE_MSG(jid > 0, "jail_set %s: %s (%s)", name, strerror(errno),
	    errmsg);
	js_made(name);
	if (descp != NULL) {
		ATF_REQUIRE(desc >= 0);
		*descp = desc;
	}
	return (jid);
}

/* jail_set(JAIL_UPDATE | JAIL_ATTACH) of jid: the "jail -m ... command" route. */
static int
js_update_attach(int jid)
{
	struct iovec iov[2];

	iov[0].iov_base = __DECONST(char *, "jid");
	iov[0].iov_len = sizeof("jid");
	iov[1].iov_base = &jid;
	iov[1].iov_len = sizeof(jid);
	return (jail_set(iov, 2, JAIL_UPDATE | JAIL_ATTACH));
}

/* An integer parameter of jid (JAIL_DYING: a dying jail too). */
static int
js_getint(int jid, const char *param, int flags, int *valuep)
{
	struct iovec iov[4];

	iov[0].iov_base = __DECONST(char *, "jid");
	iov[0].iov_len = sizeof("jid");
	iov[1].iov_base = &jid;
	iov[1].iov_len = sizeof(jid);
	iov[2].iov_base = __DECONST(char *, param);
	iov[2].iov_len = strlen(param) + 1;
	iov[3].iov_base = valuep;
	iov[3].iov_len = sizeof(*valuep);
	return (jail_get(iov, 4, flags));
}

/* Recorded RESOLVE events of pid. */
static int
resolves_of(struct dqt_ctl *c, pid_t pid)
{
	int i, n;

	n = 0;
	dqt_lock(c);
	for (i = 0; i < c->nrs; i++)
		if (c->rs[i].pid == pid)
			n++;
	dqt_unlock(c);
	return (n);
}

static int
nnp_status(void)
{
	int v;

	if (procctl(P_PID, getpid(), PROC_NO_NEW_PRIVS_STATUS, &v) != 0)
		return (-1);
	return (v);
}

/*
 * A process the test drives over two pipes: it runs step(arg, n, res) for
 * each byte n the test sends and answers with res; byte 0 ends it.
 */
struct js_proc {
	pid_t		 pid;
	int		 pd;
	int		 to;	/* test -> process */
	int		 from;	/* process -> test */
};
typedef int (*js_step_fn)(void *arg, int n);

static void
js_proc_start(struct js_proc *jp, js_step_fn step, void *arg)
{
	int a[2], b[2], res;
	char n;

	ATF_REQUIRE_EQ(0, pipe(a));
	ATF_REQUIRE_EQ(0, pipe(b));
	jp->pid = pdfork(&jp->pd, 0);
	ATF_REQUIRE_MSG(jp->pid != -1, "pdfork: %s", strerror(errno));
	if (jp->pid == 0) {
		(void)close(a[1]);
		(void)close(b[0]);
		while (read(a[0], &n, 1) == 1 && n != 0) {
			res = step(arg, n);
			if (write(b[1], &res, sizeof(res)) != sizeof(res))
				_exit(3);
		}
		_exit(0);
	}
	(void)close(a[0]);
	(void)close(b[1]);
	jp->to = a[1];
	jp->from = b[0];
}

/* Run step n in the process; returns its result. */
static int
js_proc_step(struct js_proc *jp, int n)
{
	char b;
	int res;

	b = (char)n;
	ATF_REQUIRE_EQ(1, write(jp->to, &b, 1));
	ATF_REQUIRE_EQ_MSG(sizeof(res), dqt_read_full(jp->from, &res,
	    sizeof(res)), "process %d answered no step %d", jp->pid, n);
	return (res);
}

static int
js_proc_end(struct js_proc *jp)
{
	char b;
	int status;

	b = 0;
	(void)write(jp->to, &b, 1);
	ATF_REQUIRE_EQ(0, pdwait(jp->pd, &status, WEXITED, NULL, NULL));
	(void)close(jp->pd);
	(void)close(jp->to);
	(void)close(jp->from);
	return (status);
}

/* Errno of a call returning -1 on failure, 0 on success. */
#define	JS_ERR(call)	((call) == -1 ? errno : 0)

/* Path of the helper beside the tests. */
static void
js_helper(const atf_tc_t *tc, char *path, size_t len)
{

	snprintf(path, len, "%s/%s", atf_tc_get_config_var(tc, "srcdir"),
	    JS_HELPER);
	ATF_REQUIRE_MSG(access(path, X_OK) == 0, "%s: %s", path,
	    strerror(errno));
}

/* DTrace present with the fbt provider (the guests preload dtraceall). */
static void
js_require_fbt(void)
{

	if (system("dtrace -l -n 'fbt:kernel:osd_call:entry' "
	    ">/dev/null 2>&1") != 0)
		atf_tc_fail("DTrace fbt is not available: the guest must "
		    "preload dtraceall (loader dtraceall_load=\"YES\")");
}

/* Write a D script into the work directory. */
static void
js_script(const char *path, const char *text)
{
	FILE *f;

	f = fopen(path, "w");
	ATF_REQUIRE_MSG(f != NULL, "%s: %s", path, strerror(errno));
	ATF_REQUIRE(fputs(text, f) >= 0);
	ATF_REQUIRE_EQ(0, fclose(f));
}

/* Run cmd, return its whole output in buf (NUL-terminated). */
static void
js_run(const char *cmd, char *buf, size_t len)
{
	FILE *f;
	size_t n;
	int status;

	f = popen(cmd, "r");
	ATF_REQUIRE_MSG(f != NULL, "popen: %s", strerror(errno));
	n = fread(buf, 1, len - 1, f);
	buf[n] = '\0';
	status = pclose(f);
	ATF_REQUIRE_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "%s: status %#x, output:\n%s", cmd, status, buf);
}

/* ---------------------------------------------------------------- S0 --- */

/*
 * S0-J1: an attached process never enters a jail, by any route
 * (kern_jail.c do_jail_attach's I5 test; dq_resolve_test
 * i5_no_new_privileges has jail_attach only).
 */
struct j1_arg {
	int	jid, jd;
};
struct j1_res {
	int	attach, attach_jd, update_attach;
};

static void
child_j1(void *arg, void *result)
{
	struct j1_arg *a = arg;
	struct j1_res *r = result;

	r->attach = JS_ERR(jail_attach(a->jid));
	r->attach_jd = JS_ERR(jail_attach_jd(a->jd));
	r->update_attach = JS_ERR(js_update_attach(a->jid));
}

JS_TC(s0_j1_attached_entry_eperm, "S0-J1: an attached child's "
    "jail_attach, jail_attach_jd and jail_set(JAIL_UPDATE | JAIL_ATTACH) "
    "are each EPERM")
ATF_TC_BODY(s0_j1_attached_entry_eperm, tc)
{
	struct dqt_ctl c;
	struct j1_arg a;
	struct j1_res r;

	dqt_require_plane();
	a.jid = js_create("dqjs_j1", JAIL_GET_DESC, &a.jd, NULL);
	dqt_init(&c);
	memset(&r, 0, sizeof(r));
	dqt_attach_run(&c, child_j1, &a, &r, sizeof(r));
	ATF_CHECK_EQ(EPERM, r.attach);
	ATF_CHECK_EQ(EPERM, r.attach_jd);
	ATF_CHECK_EQ(EPERM, r.update_attach);
	dqt_fini(&c);
}

/*
 * S0-J2: an attached process P is in jail J (it entered, then was
 * attached); an unattached root process entering J with jail_attach_jd
 * is not attached: its open posts nothing and succeeds.  The gap Part A
 * closes for bound jails.
 */
struct j2_arg {
	int	jid;
};

static int
step_in_jail(void *arg, int n)
{
	struct j2_arg *a = arg;
	int fd, s;

	switch (n) {
	case 1:		/* enter */
		return (JS_ERR(jail_attach(a->jid)));
	case 2:		/* a lookup */
		fd = open("/etc/hosts", O_RDONLY);
		if (fd == -1)
			return (errno);
		(void)close(fd);
		return (0);
	case 3:		/* a socket */
		s = socket(PF_UNIX, SOCK_STREAM, 0);
		if (s == -1)
			return (errno);
		(void)close(s);
		return (0);
	case 4:		/* fork; the child opens */
	{
		pid_t pid;
		int status;

		pid = fork();
		if (pid == -1)
			return (-errno);
		if (pid == 0) {
			fd = open("/etc/hosts", O_RDONLY);
			_exit(fd == -1 ? 1 : 0);
		}
		if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status) ||
		    WEXITSTATUS(status) != 0)
			return (-1);
		return (pid);
	}
	case 5:
		return (getpid());
	case 6:
		return (nnp_status());
	}
	return (-1);
}

struct jd_arg {
	int	jd;
};
struct jd_res {
	pid_t	pid;
	int	enter, open, nnp;
};

static void
child_enter_jd_open(void *arg, void *result)
{
	struct jd_arg *a = arg;
	struct jd_res *r = result;
	int fd;

	r->pid = getpid();
	r->enter = JS_ERR(jail_attach_jd(a->jd));
	fd = open("/etc/hosts", O_RDONLY);
	r->open = fd == -1 ? errno : 0;
	if (fd != -1)
		(void)close(fd);
	r->nnp = nnp_status();
}

/* Start P: it enters a->jid and is attached to c's queue there. */
static void
attached_in_jail(struct dqt_ctl *c, struct js_proc *p, struct j2_arg *a)
{

	js_proc_start(p, step_in_jail, a);
	ATF_REQUIRE_EQ(0, js_proc_step(p, 1));
	ATF_REQUIRE_EQ_MSG(0, dq_attach(c->q, p->pd), "DQ_IOC_ATTACH of a "
	    "jailed process: %s", strerror(errno));
}

JS_TC(s0_j2_entrant_not_attached, "S0-J2: with an attached process in "
    "jail J, an unattached root process entering J by jail_attach_jd is "
    "not attached: its open posts no RESOLVE and succeeds")
ATF_TC_BODY(s0_j2_entrant_not_attached, tc)
{
	struct dqt_ctl c;
	struct js_proc p;
	struct j2_arg a;
	struct jd_arg b;
	struct jd_res r;

	dqt_require_plane();
	a.jid = js_create("dqjs_j2", JAIL_GET_DESC, &b.jd, NULL);
	dqt_init(&c);
	attached_in_jail(&c, &p, &a);
	ATF_CHECK_EQ(0, js_proc_step(&p, 2));
	ATF_CHECK_MSG(resolves_of(&c, p.pid) > 0, "the attached process in "
	    "J posted no RESOLVE");
	memset(&r, 0, sizeof(r));
	dqt_run_child(child_enter_jd_open, &b, &r, sizeof(r));
	ATF_CHECK_EQ(0, r.enter);
	ATF_CHECK_EQ(0, r.open);
	ATF_CHECK_EQ(PROC_NO_NEW_PRIVS_DISABLE, r.nnp);
	ATF_CHECK_EQ_MSG(0, resolves_of(&c, r.pid), "the entrant's open "
	    "was posted");
	dqt_require_exit0(js_proc_end(&p), "P");
	dqt_fini(&c);
}

/*
 * S0-J3: jail entry refuses an open directory (EPERM,
 * chroot_refuse_vdir_fds) and keeps a regular file, which still reads.
 */
struct j3_arg {
	int	jid;
	bool	dir;
};
struct j3_res {
	int	enter;
	ssize_t	got;
};

static void
child_j3(void *arg, void *result)
{
	struct j3_arg *a = arg;
	struct j3_res *r = result;
	char buf[16];
	int fd;

	fd = open(a->dir ? "/etc" : "/etc/hosts", O_RDONLY);
	if (fd == -1) {
		r->enter = -1;
		return;
	}
	r->enter = JS_ERR(jail_attach(a->jid));
	r->got = pread(fd, buf, sizeof(buf), 0);
}

JS_TC(s0_j3_entry_open_directory, "S0-J3: jail_attach with an open "
    "directory is EPERM; with only a regular file open it succeeds and "
    "the file still reads")
ATF_TC_BODY(s0_j3_entry_open_directory, tc)
{
	struct j3_arg a;
	struct j3_res r;

	a.jid = js_create("dqjs_j3", 0, NULL, NULL);
	a.dir = true;
	memset(&r, 0, sizeof(r));
	dqt_run_child(child_j3, &a, &r, sizeof(r));
	ATF_CHECK_EQ(EPERM, r.enter);
	a.dir = false;
	memset(&r, 0, sizeof(r));
	dqt_run_child(child_j3, &a, &r, sizeof(r));
	ATF_CHECK_EQ(0, r.enter);
	ATF_CHECK(r.got > 0);
}

/*
 * S0-J4: jail_attach_jd tests no ancestry: root in jail A, holding a
 * descriptor of its sibling B obtained on the host, enters B.
 */
struct j4_arg {
	int	jida, jdb, jidb;
};
struct j4_res {
	int	enter_a, enter_b, jid;
};

static void
child_j4(void *arg, void *result)
{
	struct j4_arg *a = arg;
	struct j4_res *r = result;
	size_t len;

	r->enter_a = JS_ERR(jail_attach(a->jida));
	r->enter_b = JS_ERR(jail_attach_jd(a->jdb));
	len = sizeof(r->jid);
	if (sysctlbyname("security.jail.jailed", &r->jid, &len, NULL, 0) != 0)
		r->jid = -1;
}

JS_TC(s0_j4_attach_jd_sideways, "S0-J4: root in jail A enters sibling B "
    "with a descriptor of B obtained on the host (no ancestry test)")
ATF_TC_BODY(s0_j4_attach_jd_sideways, tc)
{
	struct j4_arg a;
	struct j4_res r;

	a.jida = js_create("dqjs_j4a", 0, NULL, NULL);
	a.jidb = js_create("dqjs_j4b", JAIL_GET_DESC, &a.jdb, NULL);
	memset(&r, 0, sizeof(r));
	dqt_run_child(child_j4, &a, &r, sizeof(r));
	ATF_CHECK_EQ(0, r.enter_a);
	ATF_CHECK_EQ(0, r.enter_b);
	ATF_CHECK_EQ(1, r.jid);
}

/*
 * S0-J5: a queue owner that entered jail P after opening its queue (a
 * jailed controller) still operates the queue; attaching a host process
 * is ESRCH (dq.4, jailed controllers).
 */
struct j5_arg {
	int	jid;
};
struct j5_res {
	int	open, enter, stats, attach;
};

static void
child_j5(void *arg, void *result)
{
	struct j5_arg *a = arg;
	struct j5_res *r = result;
	struct dq_stats st;
	pid_t pid;
	int pd, q;

	q = dq_open();
	r->open = q == -1 ? errno : 0;
	if (q == -1)
		return;
	pid = pdfork(&pd, 0);
	if (pid == -1) {
		r->attach = -1;
		return;
	}
	if (pid == 0) {
		/* A host process: waits to be killed by the close of pd. */
		for (;;)
			pause();
	}
	r->enter = JS_ERR(jail_attach(a->jid));
	r->stats = JS_ERR(dq_get_stats(q, &st));
	r->attach = JS_ERR(dq_attach(q, pd));
	(void)close(pd);
	(void)close(q);
}

JS_TC(s0_j5_jailed_controller, "S0-J5: a queue owner that entered a jail "
    "after opening its queue operates it; DQ_IOC_ATTACH of a host process "
    "is ESRCH")
ATF_TC_BODY(s0_j5_jailed_controller, tc)
{
	struct j5_arg a;
	struct j5_res r;

	dqt_require_plane();
	a.jid = js_create("dqjs_j5", 0, NULL, NULL);
	memset(&r, 0, sizeof(r));
	dqt_run_child(child_j5, &a, &r, sizeof(r));
	ATF_REQUIRE_EQ(0, r.open);
	ATF_CHECK_EQ(0, r.enter);
	ATF_CHECK_EQ(0, r.stats);
	ATF_CHECK_EQ(ESRCH, r.attach);
}

/*
 * S0-J6: jailed root cannot open /dev/dq: PRIV_DRIVER is not a jail
 * privilege.  The jail's path is "/", so the host's devfs (with dq) is
 * what it sees.
 */
struct j6_res {
	int	enter, open;
};

static void
child_j6(void *arg, void *result)
{
	struct j5_arg *a = arg;
	struct j6_res *r = result;
	int q;

	r->enter = JS_ERR(jail_attach(a->jid));
	q = open("/dev/dq", O_RDWR);
	r->open = q == -1 ? errno : 0;
	if (q != -1)
		(void)close(q);
}

JS_TC(s0_j6_jailed_open_refused, "S0-J6: jailed root's open of /dev/dq "
    "is EPERM")
ATF_TC_BODY(s0_j6_jailed_open_refused, tc)
{
	struct j5_arg a;
	struct j6_res r;

	dqt_require_plane();
	a.jid = js_create("dqjs_j6", 0, NULL, NULL);
	memset(&r, 0, sizeof(r));
	dqt_run_child(child_j6, &a, &r, sizeof(r));
	ATF_CHECK_EQ(0, r.enter);
	ATF_CHECK_EQ(EPERM, r.open);
}

/*
 * S0-J7: an attached process in jail J whose controller closed its queue
 * is not killed: lookups EIO, socket EACCES.  A later entry into J
 * succeeds and is unattached.
 */
JS_TC(s0_j7_controller_death, "S0-J7: the controller of an attached "
    "process in J closes its queue: the process lives, lookups are EIO, "
    "socket(2) EACCES; a later jail_attach into J succeeds unattached")
ATF_TC_BODY(s0_j7_controller_death, tc)
{
	struct dqt_ctl c;
	struct js_proc p;
	struct j2_arg a;
	struct jd_arg b;
	struct jd_res r;

	dqt_require_plane();
	a.jid = js_create("dqjs_j7", JAIL_GET_DESC, &b.jd, NULL);
	dqt_init(&c);
	attached_in_jail(&c, &p, &a);
	ATF_CHECK_EQ(0, js_proc_step(&p, 2));
	dqt_close_queue(&c);
	ATF_CHECK_EQ(EIO, js_proc_step(&p, 2));
	ATF_CHECK_EQ(EACCES, js_proc_step(&p, 3));
	ATF_CHECK_EQ(p.pid, js_proc_step(&p, 5));
	memset(&r, 0, sizeof(r));
	dqt_run_child(child_enter_jd_open, &b, &r, sizeof(r));
	ATF_CHECK_EQ(0, r.enter);
	ATF_CHECK_EQ(0, r.open);
	ATF_CHECK_EQ(PROC_NO_NEW_PRIVS_DISABLE, r.nnp);
	dqt_require_exit0(js_proc_end(&p), "P");
	dqt_fini(&c);
}

/*
 * S0-J8: an attached process in J forks; the child's lookup is posted
 * (the record is inherited with the pwddesc).
 */
JS_TC(s0_j8_fork_inherits, "S0-J8: the fork of an attached process in a "
    "jail is attached: its open is posted")
ATF_TC_BODY(s0_j8_fork_inherits, tc)
{
	struct dqt_ctl c;
	struct js_proc p;
	struct j2_arg a;
	pid_t kid;

	dqt_require_plane();
	a.jid = js_create("dqjs_j8", 0, NULL, NULL);
	dqt_init(&c);
	attached_in_jail(&c, &p, &a);
	kid = js_proc_step(&p, 4);
	ATF_REQUIRE_MSG(kid > 0, "fork step: %d", kid);
	ATF_CHECK_MSG(resolves_of(&c, kid) > 0, "the forked child %d posted "
	    "no RESOLVE", kid);
	dqt_require_exit0(js_proc_end(&p), "P");
	dqt_fini(&c);
}

/*
 * S0-J9: jail_set(JAIL_CREATE | JAIL_ATTACH) by an attached process is
 * EPERM, and the new non-persistent jail does not remain.
 */
#define	J9_JAIL	"dqjs_j9"
struct j9_res {
	int	err;
};

static void
child_j9(void *arg __unused, void *result)
{
	struct j9_res *r = result;

	r->err = JS_ERR(jail_setv(JAIL_CREATE | JAIL_ATTACH, "path", "/",
	    "name", J9_JAIL, NULL));
}

JS_TC(s0_j9_create_attach_eperm, "S0-J9: jail_set(JAIL_CREATE | "
    "JAIL_ATTACH) by an attached process is EPERM and leaves no jail")
ATF_TC_BODY(s0_j9_create_attach_eperm, tc)
{
	struct dqt_ctl c;
	struct j9_res r;

	dqt_require_plane();
	js_made(J9_JAIL);
	dqt_init(&c);
	memset(&r, 0, sizeof(r));
	dqt_attach_run(&c, child_j9, NULL, &r, sizeof(r));
	ATF_CHECK_EQ(EPERM, r.err);
	ATF_CHECK_EQ(-1, jail_getid(J9_JAIL));
	dqt_fini(&c);
}

/*
 * S0-J10: dev had no dq jail parameter (jail_set with dq.supervised was
 * EINVAL, "unknown parameter", and security.jail.param.dq did not exist).
 * JS1 adds it: the creation succeeds and the parameter is listed under
 * security.jail.param.dq (dq_jail_test JT1 reads it back).
 */
JS_TC(s0_j10_dq_parameter, "S0-J10 (changed by JS1): dq.supervised is a "
    "jail parameter, listed under security.jail.param.dq")
ATF_TC_BODY(s0_j10_dq_parameter, tc)
{
	struct iovec iov[10];
	char errmsg[256];
	size_t len;
	int one, rv;

	one = 1;
	errmsg[0] = '\0';
	iov[0].iov_base = __DECONST(char *, "path");
	iov[0].iov_len = sizeof("path");
	iov[1].iov_base = __DECONST(char *, "/");
	iov[1].iov_len = sizeof("/");
	iov[2].iov_base = __DECONST(char *, "name");
	iov[2].iov_len = sizeof("name");
	iov[3].iov_base = __DECONST(char *, "dqjs_j10");
	iov[3].iov_len = sizeof("dqjs_j10");
	iov[4].iov_base = __DECONST(char *, "dq.supervised");
	iov[4].iov_len = sizeof("dq.supervised");
	iov[5].iov_base = &one;
	iov[5].iov_len = sizeof(one);
	iov[6].iov_base = __DECONST(char *, "errmsg");
	iov[6].iov_len = sizeof("errmsg");
	iov[7].iov_base = errmsg;
	iov[7].iov_len = sizeof(errmsg);
	/* persist: without it the creation fails earlier, for that. */
	iov[8].iov_base = __DECONST(char *, "persist");
	iov[8].iov_len = sizeof("persist");
	iov[9].iov_base = NULL;
	iov[9].iov_len = 0;
	js_made("dqjs_j10");
	rv = jail_set(iov, 10, JAIL_CREATE);
	ATF_CHECK_MSG(rv > 0, "jail_set: %s (%s)", strerror(errno), errmsg);
	len = 0;
	ATF_CHECK_EQ(0, sysctlbyname("security.jail.param.dq.supervised",
	    NULL, &len, NULL, 0));
}

/*
 * S0-J11 (review 1 H1): a jail whose creation fails in a module's
 * PR_METHOD_SET (jailmeta: a "meta" value without its NUL, EINVAL) ran
 * PR_METHOD_CREATE and is freed (osd_jail_exit).  On dev it never reached
 * PR_METHOD_REMOVE (prison_deref dropped PD_KILL for a prison that is not
 * alive, which also leaked a persistent one, S0-J15); since the prison_deref
 * fix it is killed like any jail and reaches PR_METHOD_REMOVE once.  The
 * OSD destructor stays the one release point every prison reaches.
 */
JS_TC(s0_j11_failed_create_reaches_remove, "S0-J11 (changed by the "
    "prison_deref fix): a jail creation that fails in PR_METHOD_SET ran "
    "PR_METHOD_CREATE, then PR_METHOD_REMOVE once, and its prison is freed")
ATF_TC_BODY(s0_j11_failed_create_reaches_remove, tc)
{
	char cmd[1024], helper[PATH_MAX], out[4096];
	int creates, removes, exits, err;

	js_require_fbt();
	js_helper(tc, helper, sizeof(helper));
	js_made("dqjs_j11");
	/* OSD_JAIL 1; PR_METHOD_CREATE 0, PR_METHOD_REMOVE 5 (sys/jail.h). */
	js_script("j11.d",
	    "fbt:kernel:osd_call:entry /pid == $target && arg0 == 1 && "
	    "arg1 == 0/ { c++; }\n"
	    "fbt:kernel:osd_call:entry /pid == $target && arg0 == 1 && "
	    "arg1 == 5/ { r++; }\n"
	    "fbt:kernel:osd_exit:entry /pid == $target && arg0 == 1/ { e++; }\n"
	    "END { printf(\"COUNTS %d %d %d\\n\", c, r, e); }\n");
	snprintf(cmd, sizeof(cmd), "dtrace -q -s j11.d -c '%s badcreate "
	    "dqjs_j11' 2>&1", helper);
	js_run(cmd, out, sizeof(out));
	ATF_REQUIRE_MSG(sscanf(strstr(out, "ERRNO ") != NULL ?
	    strstr(out, "ERRNO ") : "", "ERRNO %d", &err) == 1, "no helper "
	    "result:\n%s", out);
	ATF_CHECK_EQ_MSG(EINVAL, err, "the failing SET:\n%s", out);
	ATF_REQUIRE_MSG(strstr(out, "COUNTS ") != NULL &&
	    sscanf(strstr(out, "COUNTS "), "COUNTS %d %d %d", &creates,
	    &removes, &exits) == 3, "no counts:\n%s", out);
	ATF_CHECK_EQ_MSG(1, creates, "PR_METHOD_CREATE calls:\n%s", out);
	ATF_CHECK_EQ_MSG(1, removes, "PR_METHOD_REMOVE calls:\n%s", out);
	ATF_CHECK_EQ_MSG(1, exits, "osd_jail_exit calls:\n%s", out);
	ATF_CHECK_EQ(-1, jail_getid("dqjs_j11"));
}

/*
 * S0-J12 (review 1 H2): a removed child jail kept by a reference is dying
 * and still a child of its parent (children.cur counts it).  The holder is
 * an unreaped process that exited in the child: its credential keeps the
 * prison.  A jail descriptor would not: removal detaches the descriptors
 * (jaildesc_prison_cleanup), so only processes and credentials keep a
 * dying jail.
 */
JS_TC(s0_j12_dying_child_listed, "S0-J12: a removed child jail kept by "
    "an unreaped process's credential is dying and still counted in the "
    "parent's children.cur")
ATF_TC_BODY(s0_j12_dying_child_listed, tc)
{
	struct js_int max[] = { { "children.max", 1 }, { NULL, 0 } };
	struct kevent kev;
	int cjid, cur, dying, kq, pd, pjid;
	pid_t pid;

	pjid = js_create("dqjs_j12", 0, NULL, max);
	cjid = js_create("dqjs_j12.c", 0, NULL, NULL);
	ATF_REQUIRE_EQ(pjid, js_getint(pjid, "children.cur", 0, &cur));
	ATF_CHECK_EQ(1, cur);
	/* A process enters the child and exits; it stays unreaped. */
	kq = kqueue();
	ATF_REQUIRE(kq >= 0);
	pid = pdfork(&pd, 0);
	ATF_REQUIRE(pid != -1);
	if (pid == 0)
		_exit(jail_attach(cjid) == 0 ? 0 : 1);
	EV_SET(&kev, pd, EVFILT_PROCDESC, EV_ADD, NOTE_EXIT, 0, NULL);
	ATF_REQUIRE_EQ(0, kevent(kq, &kev, 1, NULL, 0, NULL));
	ATF_REQUIRE_EQ(1, kevent(kq, NULL, 0, &kev, 1, NULL));
	ATF_REQUIRE_MSG(WIFEXITED((int)kev.data) &&
	    WEXITSTATUS((int)kev.data) == 0, "the holder did not enter the "
	    "child: %#x", (int)kev.data);
	ATF_REQUIRE_EQ(0, jail_remove(cjid));
	ATF_CHECK_EQ(cjid, js_getint(cjid, "dying", JAIL_DYING, &dying));
	ATF_CHECK_EQ(1, dying);
	ATF_CHECK_EQ(pjid, js_getint(pjid, "children.cur", 0, &cur));
	ATF_CHECK_EQ_MSG(1, cur, "the dying child left its parent's list");
	/* Reaping drops the last reference (freed from a task, not waited). */
	ATF_REQUIRE_EQ(0, close(pd));
	(void)close(kq);
}

/*
 * S0-J13 (review 1 M4): the last process of a persistent jail posts
 * NOTE_EXIT (procdesc_exit) before it releases its jail user reference
 * (prison_proc_free): in the exiting thread, procdesc_exit runs first.
 * So NOTE_EXIT is not "the jail became empty".
 */
JS_TC(s0_j13_note_exit_before_uref, "S0-J13: an exiting jailed process "
    "posts NOTE_EXIT before it releases its jail user reference")
ATF_TC_BODY(s0_j13_note_exit_before_uref, tc)
{
	char cmd[1024], helper[PATH_MAX], out[4096], script[1024];
	int jid;

	js_require_fbt();
	js_helper(tc, helper, sizeof(helper));
	jid = js_create("dqjs_j13", 0, NULL, NULL);
	snprintf(script, sizeof(script),
	    "fbt:kernel:procdesc_exit:entry /progenyof($target) && "
	    "pid != $target/ { self->ne = 1; }\n"
	    "fbt:kernel:prison_proc_free:entry /progenyof($target) && "
	    "pid != $target && args[0]->pr_id == %d/ {\n"
	    "\tprintf(\"ORDER %%s\\n\", self->ne ? \"NOTE_EXIT_FIRST\" : "
	    "\"UREF_FIRST\");\n\tself->ne = 0;\n}\n", jid);
	js_script("j13.d", script);
	snprintf(cmd, sizeof(cmd), "dtrace -q -s j13.d -c '%s exitinjail %d' "
	    "2>&1", helper, jid);
	js_run(cmd, out, sizeof(out));
	ATF_CHECK_MSG(strstr(out, "NOTE_EXIT ") != NULL, "the helper saw no "
	    "NOTE_EXIT:\n%s", out);
	ATF_CHECK_MSG(strstr(out, "ORDER NOTE_EXIT_FIRST") != NULL, "order:\n"
	    "%s", out);
	ATF_CHECK_MSG(strstr(out, "UREF_FIRST") == NULL, "order:\n%s", out);
}

/*
 * S0-J14 (review 1 M6): the two mechanisms that suppress privilege for
 * an attached process: P2_NO_NEW_PRIVS (procctl reports it; a set-uid
 * image runs with unchanged ids, kern_exec.c) and the "attached"
 * predicate that refuses setcred(2) (kern_prot.c).  setusercontext(3)
 * without LOGIN_SETMAC works.
 */
struct j14_res {
	char	idout[32];
	int	nnp, setcred, usercontext;
};

/* Run ./js-id -u and capture its output. */
static void
js_run_id(char *out, size_t outlen)
{
	int p[2], status;
	ssize_t n;
	pid_t pid;

	out[0] = '\0';
	if (pipe(p) != 0)
		return;
	pid = fork();
	if (pid == -1)
		return;
	if (pid == 0) {
		(void)dup2(p[1], STDOUT_FILENO);
		execl("./js-id", "js-id", "-u", (char *)NULL);
		_exit(126);
	}
	(void)close(p[1]);
	n = read(p[0], out, outlen - 1);
	out[n > 0 ? n : 0] = '\0';
	(void)close(p[0]);
	if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status) ||
	    WEXITSTATUS(status) != 0)
		out[0] = '\0';
}

static void
child_j14(void *arg __unused, void *result)
{
	struct j14_res *r = result;
	struct setcred wc;
	struct passwd *pw;

	js_run_id(r->idout, sizeof(r->idout));
	r->nnp = nnp_status();
	memset(&wc, 0, sizeof(wc));
	r->setcred = JS_ERR(setcred(0, &wc, sizeof(wc)));
	pw = getpwnam("root");
	r->usercontext = pw == NULL ? -1 : JS_ERR(setusercontext(NULL, pw,
	    0, LOGIN_SETGROUP | LOGIN_SETUSER | LOGIN_SETUMASK |
	    LOGIN_SETPRIORITY | LOGIN_SETRESOURCES));
}

static void
js_setid_copy(void)
{
	char buf[8192];
	ssize_t n;
	int in, out;

	in = open("/usr/bin/id", O_RDONLY);
	ATF_REQUIRE(in != -1);
	out = open("js-id", O_CREAT | O_TRUNC | O_WRONLY, 0755);
	ATF_REQUIRE(out != -1);
	while ((n = read(in, buf, sizeof(buf))) > 0)
		ATF_REQUIRE_EQ(n, write(out, buf, (size_t)n));
	(void)close(in);
	(void)close(out);
	ATF_REQUIRE_EQ(0, chown("js-id", 65534, 65534));
	ATF_REQUIRE_EQ(0, chmod("js-id", 04755));
}

JS_TC(s0_j14_privilege_mechanisms, "S0-J14: attached: PROC_NO_NEW_PRIVS "
    "enabled, a set-uid image runs with unchanged ids, setcred(2) is EPERM, "
    "setusercontext(3) without LOGIN_SETMAC works")
ATF_TC_BODY(s0_j14_privilege_mechanisms, tc)
{
	struct dqt_ctl c;
	struct j14_res o, r;

	dqt_require_plane();
	js_setid_copy();
	memset(&o, 0, sizeof(o));
	dqt_run_child(child_j14, NULL, &o, sizeof(o));
	ATF_REQUIRE_STREQ_MSG("65534\n", o.idout, "the work directory "
	    "ignores set-id bits: the exec row cannot be taken");
	ATF_CHECK_EQ(PROC_NO_NEW_PRIVS_DISABLE, o.nnp);
	dqt_init(&c);
	memset(&r, 0, sizeof(r));
	dqt_attach_run(&c, child_j14, NULL, &r, sizeof(r));
	ATF_CHECK_STREQ("0\n", r.idout);
	ATF_CHECK_EQ(PROC_NO_NEW_PRIVS_ENABLE, r.nnp);
	ATF_CHECK_EQ(EPERM, r.setcred);
	ATF_CHECK_EQ(0, r.usercontext);
	dqt_fini(&c);
}

/*
 * S0-J15 (review 3, found by the JS2 guest run): a persistent child jail
 * whose creation fails in a module's PR_METHOD_CREATE or PR_METHOD_SET.
 * kern_jail_set took the persist user reference and hold before the OSD
 * calls and relies on PD_KILL to drop them, but prison_deref ignores
 * PD_KILL for a prison that is not alive, and a jail being created is not
 * yet alive.  On dev the prison leaks, never alive and never freed: its
 * parent counts it in children.cur, and an INVARIANTS kernel panics
 * ("Found invalid prison") at the next lookup of its name, which is why
 * this case looks nothing up by that name.  The fix commit makes it pass.
 */
JS_TC(s0_j15_failed_persist_create, "S0-J15: a persistent child jail whose "
    "creation fails in PR_METHOD_SET is freed: its parent's children.cur "
    "goes back to 0 (fails on dev: the prison leaks)")
ATF_TC_BODY(s0_j15_failed_persist_create, tc)
{
	struct js_int max[] = { { "children.max", 2 }, { NULL, 0 } };
	struct iovec iov[8];
	char meta[3] = { 'a', 'b', 'c' };	/* no NUL: EINVAL in SET */
	int cur, pjid, rv;

	pjid = js_create("dqjs_j15", 0, NULL, max);
	iov[0].iov_base = __DECONST(char *, "path");
	iov[0].iov_len = sizeof("path");
	iov[1].iov_base = __DECONST(char *, "/");
	iov[1].iov_len = sizeof("/");
	iov[2].iov_base = __DECONST(char *, "name");
	iov[2].iov_len = sizeof("name");
	iov[3].iov_base = __DECONST(char *, "dqjs_j15.f");
	iov[3].iov_len = sizeof("dqjs_j15.f");
	iov[4].iov_base = __DECONST(char *, "persist");
	iov[4].iov_len = sizeof("persist");
	iov[5].iov_base = NULL;
	iov[5].iov_len = 0;
	iov[6].iov_base = __DECONST(char *, "meta");
	iov[6].iov_len = sizeof("meta");
	iov[7].iov_base = meta;
	iov[7].iov_len = sizeof(meta);
	rv = jail_set(iov, 8, JAIL_CREATE);
	ATF_REQUIRE_EQ(-1, rv);
	ATF_REQUIRE_EQ(EINVAL, errno);
	ATF_REQUIRE_EQ(pjid, js_getint(pjid, "children.cur", 0, &cur));
	ATF_CHECK_EQ_MSG(0, cur, "the failed persistent child is still "
	    "counted: a leaked prison");
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, s0_j1_attached_entry_eperm);
	ATF_TP_ADD_TC(tp, s0_j2_entrant_not_attached);
	ATF_TP_ADD_TC(tp, s0_j3_entry_open_directory);
	ATF_TP_ADD_TC(tp, s0_j4_attach_jd_sideways);
	ATF_TP_ADD_TC(tp, s0_j5_jailed_controller);
	ATF_TP_ADD_TC(tp, s0_j6_jailed_open_refused);
	ATF_TP_ADD_TC(tp, s0_j7_controller_death);
	ATF_TP_ADD_TC(tp, s0_j8_fork_inherits);
	ATF_TP_ADD_TC(tp, s0_j9_create_attach_eperm);
	ATF_TP_ADD_TC(tp, s0_j10_dq_parameter);
	ATF_TP_ADD_TC(tp, s0_j11_failed_create_reaches_remove);
	ATF_TP_ADD_TC(tp, s0_j12_dying_child_listed);
	ATF_TP_ADD_TC(tp, s0_j13_note_exit_before_uref);
	ATF_TP_ADD_TC(tp, s0_j14_privilege_mechanisms);
	ATF_TP_ADD_TC(tp, s0_j15_failed_persist_create);
	return (atf_no_error());
}
