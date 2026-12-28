/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * dq(4) served jails (dq-jail-scope-and-capmode.md rev 3.1 Part A): the
 * jail record and dq.supervised (JS1, JT1-JT6); the bind, entry, I5j,
 * controller death, take-over and the empty-jail wait (JS2: JT-B, JT-E,
 * JT-D, JT-W, JT-L); the jail records (JS3: JT-R).
 *
 * Every jail here has path "/", so entering one changes no name a case
 * opens.  The counter cases count dqres SDT probes with DTrace (the guest
 * preloads dtraceall).
 */

#include <sys/param.h>
#include <sys/capsicum.h>
#include <sys/ioctl.h>
#include <sys/jail.h>
#include <sys/procctl.h>
#include <sys/procdesc.h>
#include <sys/rdom.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/ucred.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/wait.h>

#include <net/vnet_desc.h>

#include <atf-c.h>
#include <errno.h>
#include <fcntl.h>
#include <jail.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <libdq.h>

#include "dqt.h"
#include "dqt_tree.h"

#define	JT_NAMES	"jtnames"	/* jails a case made, for cleanup */

#define	JT_TC_HEAD(name, d)						\
	ATF_TC_HEAD(name, tc)						\
	{								\
		atf_tc_set_md_var(tc, "descr", d);			\
		atf_tc_set_md_var(tc, "require.user", "root");		\
		atf_tc_set_md_var(tc, "timeout", "120");		\
	}
#define	JT_TC(name, d)							\
	ATF_TC_WITH_CLEANUP(name);					\
	JT_TC_HEAD(name, d)						\
	ATF_TC_CLEANUP(name, tc)					\
	{								\
		jt_cleanup();						\
	}

/* Errno of a call returning -1 on failure. */
#define	JT_ERR(call)	((call) == -1 ? errno : 0)

/* ------------------------------------------------------------ helpers --- */

static void
jt_made(const char *name)
{
	FILE *f;

	f = fopen(JT_NAMES, "a");
	ATF_REQUIRE(f != NULL);
	fprintf(f, "%s\n", name);
	fclose(f);
}

/* Remove what jt_made recorded, last first; no ATF calls (cleanup). */
static void
jt_cleanup(void)
{
	char names[64][MAXHOSTNAMELEN];
	FILE *f;
	int jid, n;

	f = fopen(JT_NAMES, "r");
	if (f == NULL)
		return;
	for (n = 0; n < 64 && fgets(names[n], sizeof(names[n]), f) != NULL;
	    n++)
		names[n][strcspn(names[n], "\n")] = '\0';
	fclose(f);
	while (n-- > 0) {
		jid = jail_getid(names[n]);
		if (jid > 0)
			(void)jail_remove(jid);
	}
	(void)unlink(JT_NAMES);
}

/* An integer jail parameter. */
struct jt_int {
	const char	*name;
	int		 value;
};

/*
 * jail_set(flags) of a jail at "/" named name (hierarchical names create
 * a child), persistent unless flags has JAIL_ATTACH; JAIL_GET_DESC or
 * JAIL_OWN_DESC return a descriptor in *descp.  extra: integer parameters
 * ended by a NULL name, or NULL.  Returns jail_set's result with errno and
 * the kernel's message in errmsg (may be NULL).
 */
static int
jt_set(const char *name, int flags, int *descp, const struct jt_int *extra,
    char *errmsg, size_t errlen)
{
	struct iovec iov[32];
	char ebuf[256];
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
	if ((flags & JAIL_ATTACH) == 0) {
		JIOV("persist", sizeof("persist"));
		JIOV(NULL, 0);
	}
	desc = -1;
	if ((flags & (JAIL_GET_DESC | JAIL_OWN_DESC)) != 0) {
		JIOV("desc", sizeof("desc"));
		JIOV(&desc, sizeof(desc));
	}
	for (i = 0; extra != NULL && extra[i].name != NULL; i++) {
		JIOV(extra[i].name, strlen(extra[i].name) + 1);
		JIOV(&extra[i].value, sizeof(extra[i].value));
	}
	if (errmsg == NULL) {
		errmsg = ebuf;
		errlen = sizeof(ebuf);
	}
	errmsg[0] = '\0';
	JIOV("errmsg", sizeof("errmsg"));
	JIOV(errmsg, errlen);
#undef JIOV
	jt_made(name);
	jid = jail_set(iov, n, flags);
	if (jid > 0 && descp != NULL)
		*descp = desc;
	return (jid);
}

/* A persistent jail that must be created. */
static int
jt_create(const char *name, int dflags, int *descp, const struct jt_int *extra)
{
	char errmsg[256];
	int jid;

	jid = jt_set(name, JAIL_CREATE | dflags, descp, extra, errmsg,
	    sizeof(errmsg));
	ATF_REQUIRE_MSG(jid > 0, "jail_set %s: %s (%s)", name, strerror(errno),
	    errmsg);
	return (jid);
}

/* A jail descriptor of an existing jail (JAIL_GET_DESC). */
static int
jt_getdesc(int jid)
{
	struct iovec iov[4];
	int desc;

	desc = -1;
	iov[0].iov_base = __DECONST(char *, "jid");
	iov[0].iov_len = sizeof("jid");
	iov[1].iov_base = &jid;
	iov[1].iov_len = sizeof(jid);
	iov[2].iov_base = __DECONST(char *, "desc");
	iov[2].iov_len = sizeof("desc");
	iov[3].iov_base = &desc;
	iov[3].iov_len = sizeof(desc);
	ATF_REQUIRE_EQ_MSG(jid, jail_get(iov, 4, JAIL_GET_DESC),
	    "jail_get desc %d: %s", jid, strerror(errno));
	ATF_REQUIRE(desc >= 0);
	return (desc);
}

/* An integer parameter of jid (JAIL_DYING: a dying jail too). */
static int
jt_getint(int jid, const char *param, int flags, int *valuep)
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

static int
jt_param(int jid, const char *param)
{
	int v;

	ATF_REQUIRE_EQ_MSG(jid, jt_getint(jid, param, 0, &v), "jail_get %d "
	    "%s: %s", jid, param, strerror(errno));
	return (v);
}

/* jail_set(JAIL_UPDATE | JAIL_ATTACH) of jid. */
static int
jt_update_attach(int jid)
{
	struct iovec iov[2];

	iov[0].iov_base = __DECONST(char *, "jid");
	iov[0].iov_len = sizeof("jid");
	iov[1].iov_base = &jid;
	iov[1].iov_len = sizeof(jid);
	return (jail_set(iov, 2, JAIL_UPDATE | JAIL_ATTACH));
}

/* jail_set(JAIL_UPDATE) of one integer parameter. */
static int
jt_update_int(int jid, const char *param, int value)
{
	struct iovec iov[4];

	iov[0].iov_base = __DECONST(char *, "jid");
	iov[0].iov_len = sizeof("jid");
	iov[1].iov_base = &jid;
	iov[1].iov_len = sizeof(jid);
	iov[2].iov_base = __DECONST(char *, param);
	iov[2].iov_len = strlen(param) + 1;
	iov[3].iov_base = &value;
	iov[3].iov_len = sizeof(value);
	return (jail_set(iov, 4, JAIL_UPDATE));
}

/* A kern.dq.jail gauge (u_int). */
static u_int
jt_gauge(const char *name)
{
	char full[128];
	u_int v;
	size_t len;

	snprintf(full, sizeof(full), "kern.dq.jail.%s", name);
	len = sizeof(v);
	ATF_REQUIRE_MSG(sysctlbyname(full, &v, &len, NULL, 0) == 0, "%s: %s",
	    full, strerror(errno));
	return (v);
}

static uint64_t
jt_counter(const char *name)
{
	char full[128];
	uint64_t v;
	size_t len;

	snprintf(full, sizeof(full), "kern.dq.jail.%s", name);
	len = sizeof(v);
	ATF_REQUIRE_MSG(sysctlbyname(full, &v, &len, NULL, 0) == 0, "%s: %s",
	    full, strerror(errno));
	return (v);
}

/* Run cmd, return its whole output in buf and its exit status. */
static int
jt_run(const char *cmd, char *buf, size_t len)
{
	FILE *f;
	size_t n;
	int status;

	f = popen(cmd, "r");
	ATF_REQUIRE_MSG(f != NULL, "popen: %s", strerror(errno));
	n = fread(buf, 1, len - 1, f);
	buf[n] = '\0';
	status = pclose(f);
	return (status);
}

static void
jt_require_fbt_sdt(void)
{

	if (system("dtrace -l -n 'dqres:::jail-enter' >/dev/null 2>&1") != 0)
		atf_tc_fail("DTrace dqres:::jail-enter is not available: the "
		    "guest must preload dtraceall (loader dtraceall_load=\"YES\")");
}

/* ---------------------------------------------------------------- JS1 --- */

/*
 * The three entry routes, from an unattached root child: each returns
 * its errno.
 */
struct entry_arg {
	int	jid, jd;
	int	route;	/* 0: all three in turn; 1, 2, 3: that one only */
};
struct entry_res {
	int	attach, attach_jd, update_attach;
};

static void
child_entries(void *arg, void *result)
{
	struct entry_arg *a = arg;
	struct entry_res *r = result;

	if (a->route == 0 || a->route == 1)
		r->attach = JT_ERR(jail_attach(a->jid));
	if (a->route == 0 || a->route == 2)
		r->attach_jd = JT_ERR(jail_attach_jd(a->jd));
	if (a->route == 0 || a->route == 3)
		r->update_attach = JT_ERR(jt_update_attach(a->jid));
}

/* Each route from a fresh unattached child; the three errnos. */
static void
entries_each(int jid, int jd, struct entry_res *r)
{
	struct entry_arg a;
	struct entry_res one;

	a.jid = jid;
	a.jd = jd;
	memset(r, 0, sizeof(*r));
	for (a.route = 1; a.route <= 3; a.route++) {
		memset(&one, 0, sizeof(one));
		dqt_run_child(child_entries, &a, &one, sizeof(one));
		r->attach |= one.attach;
		r->attach_jd |= one.attach_jd;
		r->update_attach |= one.update_attach;
	}
}

/* JT1: created supervised, listed by jls -n, dq.state 1. */
JT_TC(jt1_supervised_created, "JT1: dq.supervised=1 is accepted at "
    "creation, listed by jls -n, and dq.state is 1; an ordinary jail "
    "reads 0 and 0")
ATF_TC_BODY(jt1_supervised_created, tc)
{
	struct jt_int sup[] = { { "dq.supervised", 1 }, { NULL, 0 } };
	char cmd[256], out[4096];
	int jid, plain;

	jid = jt_create("dqjt_1", 0, NULL, sup);
	plain = jt_create("dqjt_1p", 0, NULL, NULL);
	ATF_CHECK_EQ(1, jt_param(jid, "dq.supervised"));
	ATF_CHECK_EQ(1, jt_param(jid, "dq.state"));
	ATF_CHECK_EQ(0, jt_param(plain, "dq.supervised"));
	ATF_CHECK_EQ(0, jt_param(plain, "dq.state"));
	snprintf(cmd, sizeof(cmd), "jls -n -j %d dq.supervised dq.state", jid);
	ATF_CHECK_EQ(0, jt_run(cmd, out, sizeof(out)));
	ATF_CHECK_MSG(strstr(out, "dq.supervised=1") != NULL &&
	    strstr(out, "dq.state=1") != NULL, "jls -n: '%s'", out);
}

/* JT2: the parameter never changes. */
JT_TC(jt2_supervised_fixed, "JT2: dq.supervised cannot change after "
    "creation (EINVAL); repeating its value is accepted; dq.state is "
    "read-only (EINVAL)")
ATF_TC_BODY(jt2_supervised_fixed, tc)
{
	struct jt_int sup[] = { { "dq.supervised", 1 }, { NULL, 0 } };
	struct jt_int bad[] = { { "dq.supervised", 2 }, { NULL, 0 } };
	struct jt_int state[] = { { "dq.state", 2 }, { NULL, 0 } };
	int jid, plain;

	jid = jt_create("dqjt_2", 0, NULL, sup);
	plain = jt_create("dqjt_2p", 0, NULL, NULL);
	ATF_CHECK_EQ(-1, jt_update_int(jid, "dq.supervised", 0));
	ATF_CHECK_EQ(EINVAL, errno);
	ATF_CHECK_EQ(-1, jt_update_int(plain, "dq.supervised", 1));
	ATF_CHECK_EQ(EINVAL, errno);
	ATF_CHECK_EQ(jid, jt_update_int(jid, "dq.supervised", 1));
	ATF_CHECK_EQ(plain, jt_update_int(plain, "dq.supervised", 0));
	ATF_CHECK_EQ(1, jt_param(jid, "dq.supervised"));
	ATF_CHECK_EQ(0, jt_param(plain, "dq.supervised"));
	ATF_CHECK_EQ(-1, jt_set("dqjt_2b", JAIL_CREATE, NULL, bad, NULL, 0));
	ATF_CHECK_EQ(EINVAL, errno);
	ATF_CHECK_EQ(-1, jt_set("dqjt_2s", JAIL_CREATE, NULL, state, NULL, 0));
	ATF_CHECK_EQ(EINVAL, errno);
	ATF_CHECK_EQ(-1, jt_update_int(jid, "dq.state", 2));
	ATF_CHECK_EQ(EINVAL, errno);
}

/* JT3: every entry route is EPERM; jail -c ... command= fails. */
JT_TC(jt3_supervised_closed, "JT3: jail_attach, jail_attach_jd and "
    "jail_set(JAIL_UPDATE | JAIL_ATTACH) into a supervised jail are EPERM; "
    "jail -c with command= fails and leaves no jail")
ATF_TC_BODY(jt3_supervised_closed, tc)
{
	struct jt_int sup[] = { { "dq.supervised", 1 }, { NULL, 0 } };
	struct entry_res r;
	char out[4096];
	int jd, jid, status;

	jid = jt_create("dqjt_3", JAIL_GET_DESC, &jd, sup);
	entries_each(jid, jd, &r);
	ATF_CHECK_EQ(EPERM, r.attach);
	ATF_CHECK_EQ(EPERM, r.attach_jd);
	ATF_CHECK_EQ(EPERM, r.update_attach);
	/* JAIL_CREATE | JAIL_ATTACH of a new supervised jail (JS-D9). */
	ATF_CHECK_EQ(-1, jt_set("dqjt_3c", JAIL_CREATE | JAIL_ATTACH, NULL,
	    sup, NULL, 0));
	ATF_CHECK_EQ(EPERM, errno);
	ATF_CHECK_EQ(-1, jail_getid("dqjt_3c"));
	jt_made("dqjt_3j");
	status = jt_run("jail -c name=dqjt_3j path=/ dq.supervised=1 "
	    "command=/usr/bin/true 2>&1", out, sizeof(out));
	ATF_CHECK_MSG(status != 0, "jail -c ... command= succeeded: %s", out);
	ATF_CHECK_EQ(-1, jail_getid("dqjt_3j"));
}

/* JT4: children of a supervised jail are supervised. */
JT_TC(jt4_supervised_children, "JT4: a jail created beneath a supervised "
    "jail is supervised; an explicit dq.supervised=0 there is EPERM")
ATF_TC_BODY(jt4_supervised_children, tc)
{
	struct jt_int sup[] = { { "dq.supervised", 1 },
	    { "children.max", 2 }, { NULL, 0 } };
	struct jt_int zero[] = { { "dq.supervised", 0 }, { NULL, 0 } };
	int child;

	(void)jt_create("dqjt_4", 0, NULL, sup);
	child = jt_create("dqjt_4.c", 0, NULL, NULL);
	ATF_CHECK_EQ(1, jt_param(child, "dq.supervised"));
	ATF_CHECK_EQ(1, jt_param(child, "dq.state"));
	ATF_CHECK_EQ(-1, jt_set("dqjt_4.z", JAIL_CREATE, NULL, zero, NULL,
	    0));
	ATF_CHECK_EQ(EPERM, errno);
	ATF_CHECK_EQ(-1, jail_getid("dqjt_4.z"));
}

/* JT5: an ordinary jail is entered as on dev. */
JT_TC(jt5_unsupervised_unchanged, "JT5: an unsupervised jail is entered "
    "by every route as on dev (S0 pins rerun in dq_jailscope_pins_test)")
ATF_TC_BODY(jt5_unsupervised_unchanged, tc)
{
	struct entry_res r;
	char out[4096], cmd[256];
	int jd, jid;

	jid = jt_create("dqjt_5", JAIL_GET_DESC, &jd, NULL);
	entries_each(jid, jd, &r);
	ATF_CHECK_EQ(0, r.attach);
	ATF_CHECK_EQ(0, r.attach_jd);
	ATF_CHECK_EQ(0, r.update_attach);
	snprintf(cmd, sizeof(cmd), "jexec %d /usr/bin/true 2>&1", jid);
	ATF_CHECK_EQ(0, jt_run(cmd, out, sizeof(out)));
}

/* JT6: the refusal counter equals the probe count. */
JT_TC(jt6_counter_equals_probes, "JT6: kern.dq.jail.refused_closed counts "
    "exactly the dqres:::jail-enter refusals of a supervised jail")
ATF_TC_BODY(jt6_counter_equals_probes, tc)
{
	struct jt_int sup[] = { { "dq.supervised", 1 }, { NULL, 0 } };
	char cmd[512], out[4096];
	FILE *f;
	uint64_t before, after;
	int jid, n;

	jt_require_fbt_sdt();
	jid = jt_create("dqjt_6", 0, NULL, sup);
	before = jt_counter("refused_closed");
	/* dtrace -c splits its command at blanks: a script, not sh -c. */
	f = fopen("jt6.sh", "w");
	ATF_REQUIRE(f != NULL);
	fprintf(f, "for i in 1 2 3 4 5; do jexec %d /usr/bin/true; done\n"
	    "exit 0\n", jid);
	ATF_REQUIRE_EQ(0, fclose(f));
	snprintf(cmd, sizeof(cmd), "dtrace -q -n 'dqres:::jail-enter "
	    "/arg1 == %d && arg2 == 1/ { n++; }' -n 'END { printf(\"PROBES "
	    "%%d\\n\", n); }' -c 'sh jt6.sh' 2>&1", jid);
	ATF_REQUIRE_EQ_MSG(0, jt_run(cmd, out, sizeof(out)), "%s", out);
	after = jt_counter("refused_closed");
	ATF_REQUIRE_MSG(strstr(out, "PROBES ") != NULL &&
	    sscanf(strstr(out, "PROBES "), "PROBES %d", &n) == 1, "%s", out);
	ATF_CHECK_EQ_MSG(5, n, "%s", out);
	ATF_CHECK_EQ(5, after - before);
}

/* ---------------------------------------------------------------- JS2 --- */

/* DQ_IOC_JAIL_BIND; returns 0 or the errno. */
static int
jt_bind(int q, int jd, int rootfd, uint32_t flags, int *jidp,
    uint64_t *serialp)
{
	struct dq_jail_bind b;

	memset(&b, 0, sizeof(b));
	b.djb_version = DQ_API_VERSION;
	b.djb_flags = flags;
	b.djb_jailfd = jd;
	b.djb_rootfd = rootfd;
	if (ioctl(q, DQ_IOC_JAIL_BIND, &b) == -1)
		return (errno);
	if (jidp != NULL)
		*jidp = b.djb_jid;
	if (serialp != NULL)
		*serialp = b.djb_serial;
	return (0);
}

/* Recorded RESOLVE events of pid. */
static int
jt_resolves_of(struct dqt_ctl *c, pid_t pid)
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
jt_nnp(void)
{
	int v;

	if (procctl(P_PID, getpid(), PROC_NO_NEW_PRIVS_STATUS, &v) != 0)
		return (-1);
	return (v);
}

/* Copy /usr/bin/id to ./jt-id, set-user-id to 65534. */
static void
jt_setid_copy(void)
{
	char buf[8192];
	ssize_t n;
	int in, out;

	in = open("/usr/bin/id", O_RDONLY);
	ATF_REQUIRE(in != -1);
	out = open("jt-id", O_CREAT | O_TRUNC | O_WRONLY, 0755);
	ATF_REQUIRE(out != -1);
	while ((n = read(in, buf, sizeof(buf))) > 0)
		ATF_REQUIRE_EQ(n, write(out, buf, (size_t)n));
	(void)close(in);
	(void)close(out);
	ATF_REQUIRE_EQ(0, chown("jt-id", 65534, 65534));
	ATF_REQUIRE_EQ(0, chmod("jt-id", 04755));
}

/* Run path -u, capture its output ("" on any failure). */
static void
jt_run_id(const char *path, char *out, size_t outlen)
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
		execl(path, "jt-id", "-u", (char *)NULL);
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

/*
 * An entrant: an unattached child that enters jid (or jd with jail_attach_jd
 * when jid is 0) and reports what it sees afterwards.
 */
struct ent_arg {
	int	jid, jd;
	int	closefd;	/* -1, or a descriptor to close first */
	int	closefd2;	/* -1, or another */
	char	idpath[PATH_MAX];	/* the set-uid copy, absolute */
	bool	dir;		/* hold an open directory */
	bool	setid;		/* run ./jt-id */
	bool	dq;		/* open a queue first (E5) */
	char	probe[64];	/* a path to open after entering */
};
struct ent_res {
	pid_t	pid;
	int	enter, open, nnp, setcred;
	char	idout[32];
	char	cwd[64];
};

static void
child_enter(void *arg, void *result)
{
	struct ent_arg *a = arg;
	struct ent_res *r = result;
	struct setcred wc;
	int fd, q;

	r->pid = getpid();
	if (a->closefd != -1)
		(void)close(a->closefd);
	if (a->closefd2 != -1)
		(void)close(a->closefd2);
	fd = a->dir ? open("/etc", O_RDONLY | O_DIRECTORY) : -1;
	q = a->dq ? open("/dev/dq", O_RDWR) : -1;
	r->enter = a->jid != 0 ? JT_ERR(jail_attach(a->jid)) :
	    JT_ERR(jail_attach_jd(a->jd));
	if (fd != -1)
		(void)close(fd);
	if (q != -1)
		(void)close(q);
	if (r->enter != 0)
		return;
	if (a->probe[0] != '\0') {
		fd = open(a->probe, O_RDONLY);
		r->open = fd == -1 ? errno : 0;
		if (fd != -1)
			(void)close(fd);
	}
	r->nnp = jt_nnp();
	if (getcwd(r->cwd, sizeof(r->cwd)) == NULL)
		r->cwd[0] = '\0';
	if (a->setid)
		jt_run_id(a->idpath, r->idout, sizeof(r->idout));
	memset(&wc, 0, sizeof(wc));
	r->setcred = JT_ERR(setcred(0, &wc, sizeof(wc)));
}

static void
ent_init(struct ent_arg *a, int jid)
{

	memset(a, 0, sizeof(*a));
	a->jid = jid;
	a->closefd = -1;
	a->closefd2 = -1;
	ATF_REQUIRE(getcwd(a->idpath, sizeof(a->idpath) - 8) != NULL);
	strlcat(a->idpath, "/jt-id", sizeof(a->idpath));
	strlcpy(a->probe, "/etc/hosts", sizeof(a->probe));
}

/* A controller with its PASS reader, bound to a new jail at "/". */
struct bound {
	struct dqt_ctl	 c;
	int		 jid, jd;
	uint64_t	 serial;
};

static void
bound_init(struct bound *b, const char *name, uint32_t flags,
    const struct jt_int *extra)
{
	int jid;

	b->jid = jt_create(name, JAIL_GET_DESC, &b->jd, extra);
	dqt_init(&b->c);
	ATF_REQUIRE_EQ_MSG(0, jt_bind(b->c.q, b->jd, -1, flags, &jid,
	    &b->serial), "DQ_IOC_JAIL_BIND %s: %s", name, strerror(errno));
	ATF_REQUIRE_EQ(b->jid, jid);
}

/* JT-B1..B10: each bind check with its errno, in order. */
static void
child_unpriv_desc(void *arg, void *result __unused)
{
	int *socks = arg;
	int jd;

	if (setgid(65534) != 0 || setuid(65534) != 0)
		_exit(4);
	jd = jt_getdesc(socks[1]);
	if (dqt_send_fd(socks[0], jd) != 0)
		_exit(5);
}

struct b2_res {
	int	open, bind;
};
struct b2_arg {
	int	jd;
};

static void
child_attached_bind(void *arg, void *result)
{
	struct b2_arg *a = arg;
	struct b2_res *r = result;
	int q;

	q = open("/dev/dq", O_RDWR);
	r->open = q == -1 ? errno : 0;
	if (q == -1)
		return;
	r->bind = jt_bind(q, a->jd, -1, 0, NULL, NULL);
	(void)close(q);
}

JT_TC(jtb_bind_checks, "JT-B1..B10: DQ_IOC_JAIL_BIND's checks, each with "
    "its errno, in the documented order")
ATF_TC_BODY(jtb_bind_checks, tc)
{
	struct jt_int max[] = { { "children.max", 1 }, { NULL, 0 } };
	struct dq_jail_bind b;
	struct dqt_ctl c;
	struct b2_arg a2;
	struct b2_res r2;
	cap_rights_t rights;
	int b8, b8c, cjd, dead, deadjd, fd, jd, jdl, jid, socks[2], status, ujd;
	pid_t pid;

	dqt_require_plane();
	jid = jt_create("dqjt_b", JAIL_GET_DESC, &jd, max);
	dqt_init(&c);

	/* B1 */
	memset(&b, 0, sizeof(b));
	b.djb_version = DQ_API_VERSION + 1;
	b.djb_jailfd = jd;
	b.djb_rootfd = -1;
	ATF_CHECK_EQ(-1, ioctl(c.q, DQ_IOC_JAIL_BIND, &b));
	ATF_CHECK_EQ(EINVAL, errno);
	ATF_CHECK_EQ(EINVAL, jt_bind(c.q, jd, -1, 0x1, NULL, NULL));
	ATF_CHECK_EQ(EINVAL, jt_bind(c.q, jd, -1, 0x4, NULL, NULL));
	memset(&b, 0, sizeof(b));
	b.djb_version = DQ_API_VERSION;
	b.djb_jailfd = jd;
	b.djb_rootfd = -1;
	b.djb_pad0 = 1;
	ATF_CHECK_EQ(-1, ioctl(c.q, DQ_IOC_JAIL_BIND, &b));
	ATF_CHECK_EQ(EINVAL, errno);
	b.djb_pad0 = 0;
	b.djb_serial = 1;
	ATF_CHECK_EQ(-1, ioctl(c.q, DQ_IOC_JAIL_BIND, &b));
	ATF_CHECK_EQ(EINVAL, errno);
	/* B1 before B4: a bad flag with a closed descriptor. */
	ATF_CHECK_EQ(EINVAL, jt_bind(c.q, 9999, -1, 0x1, NULL, NULL));

	/* B2: an attached caller (it opened a queue of its own). */
	a2.jd = jd;
	memset(&r2, 0, sizeof(r2));
	dqt_attach_run(&c, child_attached_bind, &a2, &r2, sizeof(r2));
	ATF_CHECK_EQ(0, r2.open);
	ATF_CHECK_EQ(EPERM, r2.bind);

	/* B3: the root descriptor (before the jail descriptor's). */
	fd = open("/etc/hosts", O_RDONLY);
	ATF_REQUIRE(fd >= 0);
	ATF_CHECK_EQ(EBADF, jt_bind(c.q, 9999, 9998, 0, NULL, NULL));
	ATF_CHECK_EQ(EINVAL, jt_bind(c.q, jd, fd, 0, NULL, NULL));

	/* B4 */
	ATF_CHECK_EQ(EBADF, jt_bind(c.q, 9999, -1, 0, NULL, NULL));
	ATF_CHECK_EQ(EINVAL, jt_bind(c.q, fd, -1, 0, NULL, NULL));
	jdl = dup(jd);
	ATF_REQUIRE(jdl >= 0);
	cap_rights_init(&rights, CAP_JAIL_ATTACH);
	ATF_REQUIRE_EQ(0, cap_rights_limit(jdl, &rights));
	ATF_CHECK_EQ(ENOTCAPABLE, jt_bind(c.q, jdl, -1, 0, NULL, NULL));

	/* B5: a descriptor obtained by an unprivileged process. */
	ATF_REQUIRE_EQ(0, socketpair(PF_UNIX, SOCK_STREAM, 0, socks));
	pid = fork();
	ATF_REQUIRE(pid != -1);
	if (pid == 0) {
		int sa[2] = { socks[0], jid };

		child_unpriv_desc(sa, NULL);
		_exit(0);
	}
	ujd = dqt_recv_fd(socks[1]);
	ATF_REQUIRE_EQ(pid, waitpid(pid, &status, 0));
	ATF_REQUIRE_MSG(ujd >= 0, "no descriptor from the unprivileged child "
	    "(status %#x)", status);
	ATF_CHECK_EQ(EPERM, jt_bind(c.q, ujd, -1, 0, NULL, NULL));

	/*
	 * B4's dead-jail arm (ENOENT from jaildesc_find): jail_remove detaches
	 * the jail's descriptors (jaildesc_prison_cleanup), so the bind never
	 * reaches B6, which only a race can reach (design 10, not verified).
	 */
	dead = jt_create("dqjt_bdead", JAIL_GET_DESC, &deadjd, NULL);
	ATF_REQUIRE_EQ(0, jail_remove(dead));
	ATF_CHECK_EQ(ENOENT, jt_bind(c.q, deadjd, -1, 0, NULL, NULL));

	/* The bind (the child jail is empty), then B8 around it. */
	(void)jt_create("dqjt_b.c", JAIL_GET_DESC, &cjd, NULL);
	ATF_CHECK_EQ(0, jt_bind(c.q, jd, -1, 0, NULL, NULL));
	ATF_CHECK_EQ(2, jt_param(jid, "dq.state"));
	/* A live binding on the jail, even by its own queue. */
	ATF_CHECK_EQ(EBUSY, jt_bind(c.q, jd, -1, 0, NULL, NULL));
	/* Any binding on an ancestor. */
	ATF_CHECK_EQ(EBUSY, jt_bind(c.q, cjd, -1, 0, NULL, NULL));
	/* A live binding on a descendant. */
	(void)jt_create("dqjt_b8", JAIL_GET_DESC, &b8, max);
	(void)jt_create("dqjt_b8.c", JAIL_GET_DESC, &b8c, NULL);
	ATF_CHECK_EQ(0, jt_bind(c.q, b8c, -1, 0, NULL, NULL));
	ATF_CHECK_EQ(EBUSY, jt_bind(c.q, b8, -1, 0, NULL, NULL));
	(void)close(fd);
	dqt_fini(&c);
}

/* B7 and JT-B13: a jailed controller binds its jail's children only. */
struct b13_arg {
	int	pjid, pjd, cjd, sjd;
};
struct b13_res {
	int	open, enter, own, sibling, child;
};

static void
child_jailed_controller(void *arg, void *result)
{
	struct b13_arg *a = arg;
	struct b13_res *r = result;
	int q;

	q = open("/dev/dq", O_RDWR);
	r->open = q == -1 ? errno : 0;
	if (q == -1)
		return;
	r->enter = JT_ERR(jail_attach(a->pjid));
	r->own = jt_bind(q, a->pjd, -1, 0, NULL, NULL);
	r->sibling = jt_bind(q, a->sjd, -1, 0, NULL, NULL);
	r->child = jt_bind(q, a->cjd, -1, 0, NULL, NULL);
	(void)close(q);
}

JT_TC(jtb13_jailed_controller, "JT-B13, B7: a controller that entered "
    "jail P after opening its queue binds P's child; P itself and a "
    "sibling are EPERM")
ATF_TC_BODY(jtb13_jailed_controller, tc)
{
	struct jt_int max[] = { { "children.max", 1 }, { NULL, 0 } };
	struct b13_arg a;
	struct b13_res r;

	dqt_require_plane();
	a.pjid = jt_create("dqjt_b13", JAIL_GET_DESC, &a.pjd, max);
	(void)jt_create("dqjt_b13.c", JAIL_GET_DESC, &a.cjd, NULL);
	(void)jt_create("dqjt_b13s", JAIL_GET_DESC, &a.sjd, NULL);
	memset(&r, 0, sizeof(r));
	dqt_run_child(child_jailed_controller, &a, &r, sizeof(r));
	ATF_REQUIRE_EQ(0, r.open);
	ATF_REQUIRE_EQ(0, r.enter);
	ATF_CHECK_EQ(EPERM, r.own);
	ATF_CHECK_EQ(EPERM, r.sibling);
	ATF_CHECK_EQ(0, r.child);
}

/* JT-B12: a controller that gave up root binds with its owning descriptor. */
struct b12_res {
	int	create, drop, bind, state;
};

static void
child_unpriv_controller(void *arg __unused, void *result)
{
	struct b12_res *r = result;
	int jd, jid, q;

	q = open("/dev/dq", O_RDWR);
	if (q == -1) {
		r->create = errno;
		return;
	}
	jid = jt_set("dqjt_b12", JAIL_CREATE | JAIL_OWN_DESC, &jd, NULL,
	    NULL, 0);
	r->create = jid > 0 ? 0 : errno;
	if (jid <= 0)
		return;
	r->drop = JT_ERR(setgid(65534) == 0 ? setuid(65534) : -1);
	r->bind = jt_bind(q, jd, -1, 0, NULL, NULL);
	r->state = jt_param(jid, "dq.state");
	(void)close(q);
}

JT_TC(jtb12_unprivileged_controller, "JT-B12: a controller that gave up "
    "root after opening its queue and creating the jail with "
    "JAIL_OWN_DESC binds it with the owning descriptor")
ATF_TC_BODY(jtb12_unprivileged_controller, tc)
{
	struct b12_res r;

	dqt_require_plane();
	memset(&r, 0, sizeof(r));
	dqt_run_child(child_unpriv_controller, NULL, &r, sizeof(r));
	ATF_REQUIRE_EQ(0, r.create);
	ATF_REQUIRE_EQ(0, r.drop);
	ATF_CHECK_EQ(0, r.bind);
	ATF_CHECK_EQ(2, r.state);
}

/* JT-B9: an occupied subtree is EBUSY; the bind of an empty one works. */
struct hold_arg {
	int	jid;
	pid_t	pid;		/* set by jt_holder */
	int	go[2];		/* the test closes go[1] to end the holder */
	int	ready[2];
};

/* A process that enters jid and waits for go to close. */
static pid_t
jt_holder(struct hold_arg *h, int *pdp)
{
	pid_t pid;
	char b;

	ATF_REQUIRE_EQ(0, pipe(h->go));
	ATF_REQUIRE_EQ(0, pipe(h->ready));
	pid = pdfork(pdp, 0);
	ATF_REQUIRE(pid != -1);
	if (pid == 0) {
		(void)close(h->go[1]);
		(void)close(h->ready[0]);
		b = jail_attach(h->jid) == 0 ? 'y' : 'n';
		(void)write(h->ready[1], &b, 1);
		(void)read(h->go[0], &b, 1);
		_exit(0);
	}
	(void)close(h->go[0]);
	(void)close(h->ready[1]);
	ATF_REQUIRE_EQ(1, read(h->ready[0], &b, 1));
	ATF_REQUIRE_EQ_MSG('y', b, "the holder could not enter %d", h->jid);
	h->pid = pid;
	return (pid);
}

/*
 * End the holder and reap it.  A pdfork(2) child keeps two zombie
 * references, pdwait(2)'s and the parent's waitpid(2)'s, and is freed only
 * when both are collected.  Until then its credential holds the jail: a
 * jail_remove(2) would leave the jail dying, with its record, until the
 * test program exits.
 */
static void
jt_holder_end(struct hold_arg *h, int pd)
{
	int status;

	(void)close(h->go[1]);
	(void)close(h->ready[0]);
	ATF_REQUIRE_EQ(0, pdwait(pd, &status, WEXITED, NULL, NULL));
	(void)close(pd);
	ATF_REQUIRE_EQ_MSG(h->pid, waitpid(h->pid, &status, 0),
	    "waitpid of holder %d: %s", (int)h->pid, strerror(errno));
}

JT_TC(jtb9_busy, "JT-B9, B10: a process in the jail or a jail beneath it "
    "is EBUSY; a served root over a jail with children is EBUSY")
ATF_TC_BODY(jtb9_busy, tc)
{
	struct jt_int max[] = { { "children.max", 1 }, { NULL, 0 } };
	struct hold_arg h;
	struct dqt_ctl c;
	struct dqt_tree s;
	int cjid, jd, pd;

	dqt_require_plane();
	(void)jt_create("dqjt_b9", JAIL_GET_DESC, &jd, max);
	cjid = jt_create("dqjt_b9.c", 0, NULL, NULL);
	dqt_init(&c);
	h.jid = cjid;
	(void)jt_holder(&h, &pd);
	ATF_CHECK_EQ(EBUSY, jt_bind(c.q, jd, -1, 0, NULL, NULL));
	jt_holder_end(&h, pd);
	dqt_fini(&c);
	/* B10: a served root, and the jail has a child. */
	dqt_tree_make("tree");
	dqt_tree_start(&s, "tree", 0);
	ATF_CHECK_EQ(EBUSY, jt_bind(s.q, jd, s.sroot, 0, NULL, NULL));
	dqt_tree_stop(&s);
}

/*
 * JT-E1: an entrant of a bound jail (jexec's route) is attached: its
 * lookups post, P2_NO_NEW_PRIVS is set, a set-uid image runs with the
 * unchanged uid, setcred(2) is EPERM.
 */
JT_TC(jte1_entry_attaches, "JT-E1: an unattached root process entering a "
    "bound jail is attached: lookups posted, PROC_NO_NEW_PRIVS enabled, "
    "set-uid runs unchanged, setcred(2) EPERM")
ATF_TC_BODY(jte1_entry_attaches, tc)
{
	struct bound b;
	struct ent_arg a;
	struct ent_res r;
	char oracle[32];
	uint64_t entered;

	dqt_require_plane();
	jt_setid_copy();
	jt_run_id("./jt-id", oracle, sizeof(oracle));
	ATF_REQUIRE_STREQ_MSG("65534\n", oracle, "the work directory ignores "
	    "set-id bits: the exec row cannot be taken");
	bound_init(&b, "dqjt_e1", 0, NULL);
	ATF_CHECK_EQ(2, jt_param(b.jid, "dq.state"));
	entered = jt_counter("entered");
	ent_init(&a, b.jid);
	a.setid = true;
	memset(&r, 0, sizeof(r));
	dqt_run_child(child_enter, &a, &r, sizeof(r));
	ATF_REQUIRE_EQ(0, r.enter);
	ATF_CHECK_EQ(0, r.open);
	ATF_CHECK_MSG(jt_resolves_of(&b.c, r.pid) > 0, "the entrant posted "
	    "no RESOLVE");
	ATF_CHECK_EQ(PROC_NO_NEW_PRIVS_ENABLE, r.nnp);
	ATF_CHECK_STREQ("0\n", r.idout);
	ATF_CHECK_EQ(EPERM, r.setcred);
	ATF_CHECK_EQ(entered + 1, jt_counter("entered"));
	dqt_fini(&b.c);
}

/*
 * JT-E13 (12.4): with DQ_JAIL_F_SETID, the entrant has no
 * P2_NO_NEW_PRIVS, a set-uid image changes its uid, setcred(2) is not
 * refused by the attachment.
 */
JT_TC(jte13_setid_jail, "JT-E13: an entrant of a DQ_JAIL_F_SETID jail is "
    "attached without PROC_NO_NEW_PRIVS: set-uid changes the uid and "
    "setcred(2) is allowed")
ATF_TC_BODY(jte13_setid_jail, tc)
{
	struct bound b;
	struct ent_arg a;
	struct ent_res r;

	dqt_require_plane();
	jt_setid_copy();
	bound_init(&b, "dqjt_e13", DQ_JAIL_F_SETID, NULL);
	ent_init(&a, b.jid);
	a.setid = true;
	memset(&r, 0, sizeof(r));
	dqt_run_child(child_enter, &a, &r, sizeof(r));
	ATF_REQUIRE_EQ(0, r.enter);
	ATF_CHECK_MSG(jt_resolves_of(&b.c, r.pid) > 0, "the entrant posted "
	    "no RESOLVE");
	ATF_CHECK_EQ(PROC_NO_NEW_PRIVS_DISABLE, r.nnp);
	ATF_CHECK_STREQ("65534\n", r.idout);
	ATF_CHECK_EQ(0, r.setcred);
	dqt_fini(&b.c);
}

/* JT-E2..E7: each refusal is EPERM, with its counter. */
static void
child_rfork_enter(void *arg, void *result)
{
	struct ent_arg *a = arg;
	struct ent_res *r = result;
	pid_t pid;
	int status;

	/* A process sharing this one's descriptor table (E6). */
	pid = rfork(RFPROC);
	if (pid == 0)
		_exit(jail_attach(a->jid) == 0 ? 0 : errno);
	r->enter = -1;
	if (pid != -1 && waitpid(pid, &status, 0) == pid && WIFEXITED(status))
		r->enter = WEXITSTATUS(status);
}

JT_TC(jte2_refusals, "JT-E2, E3, E5-E7: entry refused with EPERM for a "
    "dead binding (E2), another queue (E3), a queue owner (E5), a shared "
    "table (E6), an open directory (E7); each counted (E4: jte4, jte11)")
ATF_TC_BODY(jte2_refusals, tc)
{
	struct bound b;
	struct dqt_ctl c2;
	struct ent_arg a;
	struct ent_res r;
	uint64_t before;

	dqt_require_plane();
	bound_init(&b, "dqjt_e2", 0, NULL);
	ent_init(&a, b.jid);

	/* E3: attached to another queue. */
	dqt_init(&c2);
	before = jt_counter("refused_other");
	memset(&r, 0, sizeof(r));
	dqt_attach_run(&c2, child_enter, &a, &r, sizeof(r));
	ATF_CHECK_EQ(EPERM, r.enter);
	ATF_CHECK_EQ(before + 1, jt_counter("refused_other"));
	dqt_fini(&c2);

	/* E5: the entrant owns a queue. */
	before = jt_counter("refused_owner");
	a.dq = true;
	memset(&r, 0, sizeof(r));
	dqt_run_child(child_enter, &a, &r, sizeof(r));
	ATF_CHECK_EQ(EPERM, r.enter);
	ATF_CHECK_EQ(before + 1, jt_counter("refused_owner"));
	a.dq = false;

	/* E6: a shared descriptor table. */
	before = jt_counter("refused_shared");
	memset(&r, 0, sizeof(r));
	dqt_run_child(child_rfork_enter, &a, &r, sizeof(r));
	ATF_CHECK_EQ(EPERM, r.enter);
	ATF_CHECK_EQ(before + 1, jt_counter("refused_shared"));

	/* E7: an open directory (chroot's rule, unchanged). */
	a.dir = true;
	memset(&r, 0, sizeof(r));
	dqt_run_child(child_enter, &a, &r, sizeof(r));
	ATF_CHECK_EQ(EPERM, r.enter);
	a.dir = false;

	/* E2: the controller died. */
	dqt_close_queue(&b.c);
	ATF_CHECK_EQ(3, jt_param(b.jid, "dq.state"));
	before = jt_counter("refused_dead");
	memset(&r, 0, sizeof(r));
	dqt_run_child(child_enter, &a, &r, sizeof(r));
	ATF_CHECK_EQ(EPERM, r.enter);
	ATF_CHECK_EQ(before + 1, jt_counter("refused_dead"));
	dqt_fini(&b.c);
}

/*
 * JT-E11 (I5j, 3.8): an attached process moves into a strict descendant
 * bound to its own queue and stays attached; sideways, into an unbound
 * jail, or into another queue's jail it is EPERM.
 */
JT_TC(jte11_movers, "JT-E11: I5j: an attached process moves down into a "
    "jail bound to its queue (record kept, ENTER posted); sideways and "
    "upward (jail_attach_jd) are E4, an unbound jail I5, another queue's "
    "jail E3")
ATF_TC_BODY(jte11_movers, tc)
{
	struct jt_int max[] = { { "children.max", 1 }, { NULL, 0 } };
	struct bound b;
	struct ent_arg a;
	struct ent_res r;
	uint64_t before;
	int bjid, bjd, ujid;

	dqt_require_plane();
	bound_init(&b, "dqjt_e11", 0, max);
	/* A second jail bound to the same queue, a sibling of the first. */
	bjid = jt_create("dqjt_e11b", JAIL_GET_DESC, &bjd, NULL);
	ATF_REQUIRE_EQ(0, jt_bind(b.c.q, bjd, -1, 0, NULL, NULL));
	ujid = jt_create("dqjt_e11u", 0, NULL, NULL);

	/* Attached to Q on the host, into J bound to Q: moves, attached. */
	ent_init(&a, b.jid);
	memset(&r, 0, sizeof(r));
	dqt_attach_run(&b.c, child_enter, &a, &r, sizeof(r));
	ATF_CHECK_EQ(0, r.enter);
	ATF_CHECK_EQ(0, r.open);
	ATF_CHECK_EQ(PROC_NO_NEW_PRIVS_ENABLE, r.nnp);

	/* Into an unbound jail: today's I5. */
	ent_init(&a, ujid);
	memset(&r, 0, sizeof(r));
	dqt_attach_run(&b.c, child_enter, &a, &r, sizeof(r));
	ATF_CHECK_EQ(EPERM, r.enter);

	/* In J (entered, attached), sideways into B with jail_attach_jd. */
	{
		struct sideways_res { int in, side; } sr;
		pid_t pid;
		int p[2], status;

		ATF_REQUIRE_EQ(0, pipe(p));
		before = jt_counter("refused_move");
		pid = fork();
		ATF_REQUIRE(pid != -1);
		if (pid == 0) {
			sr.in = JT_ERR(jail_attach(b.jid));
			sr.side = JT_ERR(jail_attach_jd(bjd));
			(void)write(p[1], &sr, sizeof(sr));
			_exit(0);
		}
		(void)close(p[1]);
		ATF_REQUIRE_EQ(sizeof(sr), dqt_read_full(p[0], &sr,
		    sizeof(sr)));
		(void)close(p[0]);
		ATF_REQUIRE_EQ(pid, waitpid(pid, &status, 0));
		ATF_CHECK_EQ(0, sr.in);
		ATF_CHECK_EQ(EPERM, sr.side);
		ATF_CHECK_EQ(before + 1, jt_counter("refused_move"));
	}
	(void)bjid;
	dqt_fini(&b.c);
}

/*
 * JT-E14 (I5 against a racing ATTACH, issue
 * 2026-11-23-jail-attach-dq-binding-credential-race.md): a jail_attach
 * parked between the switch to the jail's directories and the jail's
 * credential (the test kernel's debug.rdom.attach_before_commit_pause)
 * is EBUSY to DQ_IOC_ATTACH, so it enters the unbound jail unattached;
 * an ATTACH once the entry is complete succeeds.  The park point exists
 * with options RDOM_FAULT_INJECTION (GENERIC-TEST) only.
 */
#define	E14_PAUSE	"debug.rdom.attach_before_commit_pause"

static int
e14_set(const char *name, u_int v)
{

	return (sysctlbyname(name, NULL, NULL, &v, sizeof(v)));
}

/* Disarm the park point and let anything parked there go (cleanup). */
static void
e14_unpark(void)
{

	(void)e14_set(E14_PAUSE, 0);
	(void)e14_set(E14_PAUSE "_release", 1);
}

/* The parked-count wait, in a thread: its end is written to w->done. */
struct e14_wait {
	int	done[2];
	int	error;
};

static void *
e14_waiter(void *arg)
{
	struct e14_wait *w = arg;
	struct {
		uint64_t count;
		uint32_t ms;	/* 0: the event alone ends the wait */
		uint32_t pad;
	} wa = { 1, 0, 0 };

	w->error = sysctlbyname(E14_PAUSE "_wait", NULL, NULL, &wa,
	    sizeof(wa)) == 0 ? 0 : errno;
	(void)write(w->done[1], "w", 1);
	return (NULL);
}

struct e14_res {
	int	enter;		/* jail_attach */
	int	nnp_entered;	/* attached (P2_NO_NEW_PRIVS) after entry */
	int	nnp_attached;	/* after the second ATTACH */
};

ATF_TC_WITH_CLEANUP(jte14_attach_during_entry);
JT_TC_HEAD(jte14_attach_during_entry, "JT-E14: DQ_IOC_ATTACH of a process "
    "inside jail_attach, after its directories moved and before its "
    "credential, is EBUSY; it enters unattached, and an ATTACH after the "
    "entry succeeds")
ATF_TC_CLEANUP(jte14_attach_during_entry, tc)
{

	e14_unpark();
	jt_cleanup();
}
ATF_TC_BODY(jte14_attach_during_entry, tc)
{
	struct pollfd pfd[2];
	struct dqt_ctl c;
	struct e14_wait w;
	struct e14_res r;
	pthread_t t;
	pid_t pid;
	size_t len;
	u_int v;
	int a1, a2, go[2], jid, next[2], pd, res[2], status;
	char b;

	dqt_require_plane();
	len = sizeof(v);
	if (sysctlbyname(E14_PAUSE, &v, &len, NULL, 0) != 0) {
		if (errno == ENOENT)
			atf_tc_skip("DEFERRED_TEST_KERNEL_TIER: no %s (options "
			    "RDOM_FAULT_INJECTION, GENERIC-TEST): run with "
			    "KERNEL_TIER=test", E14_PAUSE);
		atf_tc_fail("%s: %s", E14_PAUSE, strerror(errno));
	}
	jid = jt_create("dqjt_e14", 0, NULL, NULL);
	dqt_init(&c);
	ATF_REQUIRE_EQ(0, pipe(go));
	ATF_REQUIRE_EQ(0, pipe(next));
	ATF_REQUIRE_EQ(0, pipe(res));
	memset(&r, 0, sizeof(r));
	pid = pdfork(&pd, 0);
	ATF_REQUIRE_MSG(pid != -1, "pdfork: %s", strerror(errno));
	if (pid == 0) {
		(void)close(go[1]);
		(void)close(next[1]);
		(void)close(res[0]);
		if (read(go[0], &b, 1) != 1)
			_exit(DQT_EXIT_NOGO);
		r.enter = JT_ERR(jail_attach(jid));
		r.nnp_entered = jt_nnp();
		if (write(res[1], &r, sizeof(r)) != sizeof(r))
			_exit(1);
		if (read(next[0], &b, 1) != 1)
			_exit(DQT_EXIT_NOGO);
		r.nnp_attached = jt_nnp();
		_exit(write(res[1], &r.nnp_attached, sizeof(int)) ==
		    sizeof(int) ? 0 : 1);
	}
	(void)close(go[0]);
	(void)close(next[0]);
	(void)close(res[1]);

	/*
	 * Park the child's entry, and wait for it in a thread: the child's
	 * result (or EOF) instead means it did not reach the park point, and
	 * fails the case rather than leaving the wait for kyua's timeout.
	 */
	ATF_REQUIRE_EQ(0, e14_set(E14_PAUSE, 1));
	ATF_REQUIRE_EQ(0, pipe(w.done));
	w.error = 0;
	ATF_REQUIRE_EQ(0, pthread_create(&t, NULL, e14_waiter, &w));
	ATF_REQUIRE_EQ(1, write(go[1], "g", 1));
	pfd[0].fd = w.done[0];
	pfd[0].events = POLLIN;
	pfd[1].fd = res[0];
	pfd[1].events = POLLIN;
	ATF_REQUIRE(poll(pfd, 2, INFTIM) > 0);
	ATF_REQUIRE_MSG(pfd[0].revents != 0, "the entry did not park");
	ATF_REQUIRE_EQ(0, pthread_join(t, NULL));
	ATF_REQUIRE_EQ_MSG(0, w.error, "%s_wait: %s", E14_PAUSE,
	    strerror(w.error));

	/* Between the halves of the entry. */
	a1 = JT_ERR(dq_attach(c.q, pd));
	ATF_REQUIRE_EQ(0, e14_set(E14_PAUSE "_release", 1));
	ATF_REQUIRE_EQ(sizeof(r), dqt_read_full(res[0], &r, sizeof(r)));
	/* After it. */
	a2 = JT_ERR(dq_attach(c.q, pd));
	ATF_REQUIRE_EQ(1, write(next[1], "n", 1));
	ATF_REQUIRE_EQ(sizeof(int), dqt_read_full(res[0], &r.nnp_attached,
	    sizeof(int)));
	ATF_REQUIRE_MSG(pdwait(pd, &status, WEXITED, NULL, NULL) == 0,
	    "pdwait: %s", strerror(errno));
	ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "child status %#x", status);

	ATF_CHECK_EQ_MSG(EBUSY, a1, "ATTACH inside jail_attach: %s",
	    strerror(a1));
	ATF_CHECK_EQ_MSG(0, r.enter, "jail_attach: %s", strerror(r.enter));
	ATF_CHECK_EQ_MSG(PROC_NO_NEW_PRIVS_DISABLE, r.nnp_entered,
	    "attached after the entry: no-new-privs %d", r.nnp_entered);
	ATF_CHECK_EQ_MSG(0, a2, "ATTACH after the entry: %s", strerror(a2));
	ATF_CHECK_EQ_MSG(PROC_NO_NEW_PRIVS_ENABLE, r.nnp_attached,
	    "after the second ATTACH: no-new-privs %d", r.nnp_attached);
	(void)close(w.done[0]);
	(void)close(w.done[1]);
	dqt_fini(&c);
}

/* JT-E8: every thread of a multi-threaded entrant is attached. */
struct e8_arg {
	int	go[2];
	int	done;
};

static void *
e8_thread(void *arg)
{
	struct e8_arg *e = arg;
	char b;
	int fd;

	if (read(e->go[0], &b, 1) != 1)
		return (NULL);
	fd = open("/etc/jt_e8_thread_probe", O_RDONLY);
	e->done = fd == -1 ? errno : 0;
	if (fd != -1)
		(void)close(fd);
	return (NULL);
}

static void
child_threaded_enter(void *arg, void *result)
{
	struct ent_arg *a = arg;
	struct ent_res *r = result;
	struct e8_arg e;
	pthread_t t;

	r->pid = getpid();
	e.done = -1;
	if (pipe(e.go) != 0 || pthread_create(&t, NULL, e8_thread, &e) != 0) {
		r->enter = -1;
		return;
	}
	r->enter = JT_ERR(jail_attach(a->jid));
	(void)write(e.go[1], "g", 1);
	(void)pthread_join(t, NULL);
	r->open = e.done;
}

JT_TC(jte8_threads, "JT-E8: a multi-threaded entrant is admitted and its "
    "other thread's lookups are posted afterwards")
ATF_TC_BODY(jte8_threads, tc)
{
	struct bound b;
	struct ent_arg a;
	struct ent_res r;

	dqt_require_plane();
	bound_init(&b, "dqjt_e8", 0, NULL);
	ent_init(&a, b.jid);
	memset(&r, 0, sizeof(r));
	dqt_run_child(child_threaded_enter, &a, &r, sizeof(r));
	ATF_REQUIRE_EQ(0, r.enter);
	ATF_CHECK_EQ(ENOENT, r.open);
	ATF_CHECK_MSG(dqt_find_resolve(&b.c, "jt_e8_thread_probe", 0, 0) >= 0,
	    "the other thread's lookup was not posted");
	dqt_fini(&b.c);
}

/* JT-E9: an entrant keeps its non-directory descriptors, which work. */
struct e9_res {
	int	enter, file, sock, pipe, proc;
};

static void
child_keeps(void *arg, void *result)
{
	struct ent_arg *a = arg;
	struct e9_res *r = result;
	char buf[8];
	int f, pd, pp[2], sv[2], status;
	pid_t pid;

	f = open("/etc/hosts", O_RDONLY);
	if (f == -1 || socketpair(PF_UNIX, SOCK_STREAM, 0, sv) != 0 ||
	    pipe(pp) != 0) {
		r->enter = -1;
		return;
	}
	pid = pdfork(&pd, 0);
	if (pid == 0)
		_exit(7);
	r->enter = JT_ERR(jail_attach(a->jid));
	r->file = pread(f, buf, sizeof(buf), 0) > 0 ? 0 : errno;
	r->sock = write(sv[0], "x", 1) == 1 && read(sv[1], buf, 1) == 1 ?
	    0 : errno;
	r->pipe = write(pp[1], "x", 1) == 1 && read(pp[0], buf, 1) == 1 ?
	    0 : errno;
	r->proc = pid > 0 && pdwait(pd, &status, WEXITED, NULL, NULL) == 0 &&
	    WIFEXITED(status) && WEXITSTATUS(status) == 7 ? 0 : -1;
}

JT_TC(jte9_descriptors_kept, "JT-E9: an entrant keeps a regular file, a "
    "socket, a pipe and a process descriptor, and they work")
ATF_TC_BODY(jte9_descriptors_kept, tc)
{
	struct bound b;
	struct ent_arg a;
	struct e9_res r;

	dqt_require_plane();
	bound_init(&b, "dqjt_e9", 0, NULL);
	ent_init(&a, b.jid);
	memset(&r, 0, sizeof(r));
	dqt_run_child(child_keeps, &a, &r, sizeof(r));
	ATF_CHECK_EQ(0, r.enter);
	ATF_CHECK_EQ(0, r.file);
	ATF_CHECK_EQ(0, r.sock);
	ATF_CHECK_EQ(0, r.pipe);
	ATF_CHECK_EQ(0, r.proc);
	dqt_fini(&b.c);
}

/* Close every directory descriptor, real or served (fstat says S_IFDIR). */
static void
jt_close_dirs(void)
{
	struct stat sb;
	int fd, max;

	max = getdtablesize();
	for (fd = 3; fd < max; fd++)
		if (fstat(fd, &sb) == 0 && S_ISDIR(sb.st_mode))
			(void)close(fd);
}

/*
 * JT-E10: a binding with a served root: the entrant's cwd is "/" of the
 * served tree, lookups start there, chdir into a served subdirectory.
 */
struct e10_res {
	int	enter, chdir;
	char	cwd[64], a[16];
};

static void
child_served_enter(void *arg, void *result)
{
	struct ent_arg *a = arg;
	struct e10_res *r = result;
	ssize_t n;
	int fd;

	/*
	 * Entry refuses any open directory, real or served (E7): the served
	 * tree keeps descriptors of the backing directories, and this child
	 * inherited them with the controller's served root.
	 */
	jt_close_dirs();
	r->enter = JT_ERR(jail_attach(a->jid));
	if (r->enter != 0)
		return;
	if (getcwd(r->cwd, sizeof(r->cwd)) == NULL)
		snprintf(r->cwd, sizeof(r->cwd), "error %d", errno);
	fd = open("a", O_RDONLY);
	if (fd != -1) {
		n = read(fd, r->a, sizeof(r->a) - 1);
		r->a[n > 0 ? n : 0] = '\0';
		(void)close(fd);
	}
	r->chdir = JT_ERR(chdir("d"));
}

JT_TC(jte10_served_root, "JT-E10: an entrant of a binding with a served "
    "root starts at it: getcwd is /, lookups are served, chdir into a "
    "served subdirectory works")
ATF_TC_BODY(jte10_served_root, tc)
{
	struct dqt_tree s;
	struct ent_arg a;
	struct e10_res r;
	int jd, jid;

	dqt_require_plane();
	dqt_tree_make("tree");
	dqt_tree_start(&s, "tree", 0);
	jid = jt_create("dqjt_e10", JAIL_GET_DESC, &jd, NULL);
	ATF_REQUIRE_EQ(0, jt_bind(s.q, jd, s.sroot, 0, NULL, NULL));
	ent_init(&a, jid);
	memset(&r, 0, sizeof(r));
	dqt_run_child(child_served_enter, &a, &r, sizeof(r));
	ATF_REQUIRE_EQ(0, r.enter);
	ATF_CHECK_STREQ("/", r.cwd);
	ATF_CHECK_STREQ("tree\n", r.a);
	ATF_CHECK_EQ(0, r.chdir);
	/* A mover into a served-root binding is E4 (3.8). */
	dqt_tree_stop(&s);
}

/*
 * JT-E4 (I5j, 3.8): an attached mover is refused (E4) when its record has
 * a served root, and when the target binding has a served root.
 */
struct e4_arg {
	int	jid;
};

static void
tree_child_enter(void *arg, void *out)
{
	struct e4_arg *a = arg;
	int *err = out;

	*err = JT_ERR(jail_attach(a->jid));
}

JT_TC(jte4_served_movers, "JT-E4: an attached process is refused (E4) "
    "entering a jail bound to its queue when its record has a served root, "
    "and when the binding has a served root")
ATF_TC_BODY(jte4_served_movers, tc)
{
	struct dqt_tree s;
	struct e4_arg a;
	uint64_t before;
	int err, jd, jid, rjd, rjid, status;

	dqt_require_plane();
	dqt_tree_make("tree");
	dqt_tree_start(&s, "tree", 0);
	jid = jt_create("dqjt_e4", JAIL_GET_DESC, &jd, NULL);
	ATF_REQUIRE_EQ(0, jt_bind(s.q, jd, -1, 0, NULL, NULL));
	rjid = jt_create("dqjt_e4r", JAIL_GET_DESC, &rjd, NULL);
	ATF_REQUIRE_EQ(0, jt_bind(s.q, rjd, s.sroot, 0, NULL, NULL));
	before = jt_counter("refused_move");

	/* The mover's record has a served root and cwd. */
	a.jid = jid;
	err = -1;
	status = dqt_tree_child(&s, s.sroot, -1, tree_child_enter, &a, &err,
	    sizeof(err));
	dqt_require_exit0(status, "served-root mover");
	ATF_CHECK_EQ(EPERM, err);

	/* No served start of its own, into the served-root binding. */
	a.jid = rjid;
	err = -1;
	status = dqt_tree_child(&s, -1, -1, tree_child_enter, &a, &err,
	    sizeof(err));
	dqt_require_exit0(status, "mover into a served root");
	ATF_CHECK_EQ(EPERM, err);
	ATF_CHECK_EQ(before + 2, jt_counter("refused_move"));
	dqt_tree_stop(&s);
}

/* JT-E12: forks inside a bound jail are all attached. */
#define	E12_FORKS	100

static void
child_forker(void *arg, void *result)
{
	struct ent_arg *a = arg;
	struct ent_res *r = result;
	char path[64];
	pid_t pid;
	int fd, i, status;

	r->enter = JT_ERR(jail_attach(a->jid));
	if (r->enter != 0)
		return;
	for (i = 0; i < E12_FORKS; i++) {
		pid = fork();
		if (pid == 0) {
			snprintf(path, sizeof(path), "/etc/jt_e12_%d", i);
			fd = open(path, O_RDONLY);
			_exit(fd == -1 && errno == ENOENT ? 0 : 1);
		}
		if (pid == -1 || waitpid(pid, &status, 0) != pid ||
		    !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
			r->open = i + 1;
			return;
		}
	}
}

JT_TC(jte12_forks_attached, "JT-E12: every fork of an entrant inside a "
    "bound jail is attached (each child's lookup posted)")
ATF_TC_BODY(jte12_forks_attached, tc)
{
	struct bound b;
	struct ent_arg a;
	struct ent_res r;

	dqt_require_plane();
	bound_init(&b, "dqjt_e12", 0, NULL);
	ent_init(&a, b.jid);
	memset(&r, 0, sizeof(r));
	dqt_run_child(child_forker, &a, &r, sizeof(r));
	ATF_REQUIRE_EQ(0, r.enter);
	ATF_CHECK_EQ(0, r.open);
	ATF_CHECK_EQ(E12_FORKS, dqt_count_resolve(&b.c, "jt_e12_", 0));
	dqt_fini(&b.c);
}

/*
 * JT-D1, JT-D2: controller death kills nothing; entry and child creation
 * are EPERM; once empty, another controller takes the jail over; before,
 * EBUSY.
 */
JT_TC(jtd_death_takeover, "JT-D1, D2: the controller's death kills no "
    "process in its jail (lookups EIO); entry and child jails are EPERM; "
    "a second controller binds only once the jail is empty")
ATF_TC_BODY(jtd_death_takeover, tc)
{
	u_int records;
	struct jt_int max[] = { { "children.max", 1 }, { NULL, 0 } };
	struct bound b;
	struct dqt_ctl c2;
	struct hold_arg h;
	struct ent_arg a;
	struct ent_res r;
	int pd, rc;
	pid_t pid;

	dqt_require_plane();
	records = jt_gauge("records");
	bound_init(&b, "dqjt_d", 0, max);
	h.jid = b.jid;
	pid = jt_holder(&h, &pd);
	ATF_CHECK_MSG(jt_resolves_of(&b.c, pid) >= 0, "holder");
	dqt_close_queue(&b.c);
	ATF_CHECK_EQ(3, jt_param(b.jid, "dq.state"));
	/* Entry EPERM. */
	ent_init(&a, b.jid);
	memset(&r, 0, sizeof(r));
	dqt_run_child(child_enter, &a, &r, sizeof(r));
	ATF_CHECK_EQ(EPERM, r.enter);
	/* A child jail EPERM. */
	rc = jt_set("dqjt_d.c", JAIL_CREATE, NULL, NULL, NULL, 0);
	ATF_CHECK_EQ(-1, rc);
	ATF_CHECK_EQ(EPERM, errno);
	/* Take-over while the holder lives: EBUSY. */
	dqt_init(&c2);
	ATF_CHECK_EQ(EBUSY, jt_bind(c2.q, b.jd, -1, 0, NULL, NULL));
	/* The holder was not killed: it ends when told. */
	jt_holder_end(&h, pd);
	ATF_CHECK_EQ(0, jt_bind(c2.q, b.jd, -1, 0, NULL, NULL));
	ATF_CHECK_EQ(2, jt_param(b.jid, "dq.state"));
	memset(&r, 0, sizeof(r));
	dqt_run_child(child_enter, &a, &r, sizeof(r));
	ATF_CHECK_EQ(0, r.enter);
	ATF_CHECK_MSG(jt_resolves_of(&c2, r.pid) > 0, "the entrant after "
	    "the take-over posted nothing to the new controller");
	dqt_fini(&c2);
	dqt_fini(&b.c);
	/* jail_remove works on an orphaned jail; its records go with it. */
	ATF_REQUIRE_EQ(0, close(b.jd));
	ATF_CHECK_EQ(0, jail_remove(b.jid));
	ATF_CHECK_MSG(jt_gauge("records") <= records, "jail records leaked: "
	    "%u, baseline %u", jt_gauge("records"), records);
}

/*
 * JT-W1..W7 (12.3): DQ_JAIL_F_WAIT binds as soon as the subtree is empty,
 * woken by every user-reference release, never polling.
 */
struct waiter {
	pthread_t	 thr;
	int		 q, jd, error, jid;
	uint32_t	 flags;
};

static void *
waiter_main(void *arg)
{
	struct waiter *w = arg;

	w->error = jt_bind(w->q, w->jd, -1, DQ_JAIL_F_WAIT | w->flags,
	    &w->jid, NULL);
	return (NULL);
}

/* Start a waiting bind; return once it sleeps on "dqjwait". */
static void
waiter_start(struct waiter *w, struct dqt_sleepwatch *sw, int q, int jd)
{

	w->q = q;
	w->jd = jd;
	w->error = -1;
	ATF_REQUIRE_EQ(0, pthread_create(&w->thr, NULL, waiter_main, w));
	ATF_REQUIRE_MSG(dqt_sleepwatch_next(sw, getpid()), "the bind never "
	    "slept on dqjwait");
}

static u_int
jt_waiters(void)
{
	u_int v;
	size_t len;

	len = sizeof(v);
	ATF_REQUIRE_EQ(0, sysctlbyname("kern.dq.jail.waiters", &v, &len, NULL,
	    0));
	return (v);
}

static void
sigusr1(int sig __unused)
{
}

JT_TC(jtw_wait, "JT-W1..W5, W7: a waiting bind completes when the last "
    "process of the jail, or of a persistent or non-persistent child, "
    "leaves or is removed; ENOENT when the jail dies; EINTR on a signal; "
    "the waiter count returns to 0")
ATF_TC_BODY(jtw_wait, tc)
{
	struct jt_int max[] = { { "children.max", 2 }, { NULL, 0 } };
	struct dqt_sleepwatch sw;
	struct dqt_ctl c;
	struct hold_arg h;
	struct waiter w;
	struct sigaction sa;
	int cjid, djd, djid, jd, jid, pd;

	dqt_require_plane();
	jid = jt_create("dqjt_w", JAIL_GET_DESC, &jd, max);
	cjid = jt_create("dqjt_w.c", 0, NULL, NULL);
	dqt_init(&c);
	ATF_REQUIRE_EQ(0, dqt_sleepwatch_start(&sw, "dqjwait"));

	/* W1: the last process of a persistent child exits. */
	h.jid = cjid;
	(void)jt_holder(&h, &pd);
	memset(&w, 0, sizeof(w));
	waiter_start(&w, &sw, c.q, jd);
	ATF_CHECK_EQ(1, jt_waiters());
	jt_holder_end(&h, pd);
	ATF_REQUIRE_EQ(0, pthread_join(w.thr, NULL));
	ATF_CHECK_EQ(0, w.error);
	ATF_CHECK_EQ(jid, w.jid);
	ATF_CHECK_EQ(0, jt_waiters());
	dqt_fini(&c);

	/* W4: the jail itself dies during the wait: ENOENT. */
	djid = jt_create("dqjt_wd", JAIL_GET_DESC, &djd, NULL);
	h.jid = djid;
	(void)jt_holder(&h, &pd);
	dqt_init(&c);
	dqt_sleepwatch_drain(&sw);
	memset(&w, 0, sizeof(w));
	waiter_start(&w, &sw, c.q, djd);
	ATF_REQUIRE_EQ(0, jail_remove(djid));
	ATF_REQUIRE_EQ(0, pthread_join(w.thr, NULL));
	ATF_CHECK_EQ(ENOENT, w.error);
	/* The removal killed the holder; pdwait reports its SIGKILL. */
	jt_holder_end(&h, pd);
	ATF_CHECK_EQ(0, jt_waiters());

	/* W5: a signal without SA_RESTART: EINTR. */
	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = sigusr1;
	ATF_REQUIRE_EQ(0, sigaction(SIGUSR1, &sa, NULL));
	djid = jt_create("dqjt_ws", JAIL_GET_DESC, &djd, NULL);
	h.jid = djid;
	(void)jt_holder(&h, &pd);
	dqt_sleepwatch_drain(&sw);
	memset(&w, 0, sizeof(w));
	waiter_start(&w, &sw, c.q, djd);
	ATF_REQUIRE_EQ(0, pthread_kill(w.thr, SIGUSR1));
	ATF_REQUIRE_EQ(0, pthread_join(w.thr, NULL));
	ATF_CHECK_EQ(EINTR, w.error);
	ATF_CHECK_EQ(0, jt_waiters());

	/* W5 with SA_RESTART: the wait goes on, and binds once empty. */
	sa.sa_flags = SA_RESTART;
	ATF_REQUIRE_EQ(0, sigaction(SIGUSR1, &sa, NULL));
	dqt_sleepwatch_drain(&sw);
	memset(&w, 0, sizeof(w));
	waiter_start(&w, &sw, c.q, djd);
	ATF_REQUIRE_EQ(0, pthread_kill(w.thr, SIGUSR1));
	ATF_REQUIRE_MSG(dqt_sleepwatch_next(&sw, getpid()), "the restarted "
	    "bind did not sleep again");
	jt_holder_end(&h, pd);
	ATF_REQUIRE_EQ(0, pthread_join(w.thr, NULL));
	ATF_CHECK_EQ(0, w.error);
	ATF_CHECK_EQ(0, jt_waiters());
	dqt_sleepwatch_stop(&sw);
	dqt_fini(&c);
}

/* W2, W3: a non-persistent child's last process; jail_remove of a child. */
static void
child_np_jail(void *arg, void *result)
{
	struct hold_arg *h = arg;
	int *res = result;
	char b;

	/* Only the test keeps the write end of go: its close is the signal. */
	(void)close(h->go[1]);
	(void)close(h->ready[0]);
	*res = JT_ERR(jail_setv(JAIL_CREATE | JAIL_ATTACH, "path", "/",
	    "name", "dqjt_w2.np", NULL));
	b = *res == 0 ? 'y' : 'n';
	(void)write(h->ready[1], &b, 1);
	(void)read(h->go[0], &b, 1);
}

JT_TC(jtw2_child_releases, "JT-W2, W3: a waiting bind completes when the "
    "last process of a non-persistent child exits (prison_complete), and "
    "when a child jail with a process is removed")
ATF_TC_BODY(jtw2_child_releases, tc)
{
	struct jt_int max[] = { { "children.max", 2 }, { NULL, 0 } };
	struct dqt_sleepwatch sw;
	struct dqt_child ch;
	struct dqt_ctl c;
	struct hold_arg h;
	struct waiter w;
	char b;
	int cjid, jd, pd, res;

	dqt_require_plane();
	(void)jt_create("dqjt_w2", JAIL_GET_DESC, &jd, max);
	jt_made("dqjt_w2.np");
	dqt_init(&c);
	ATF_REQUIRE_EQ(0, dqt_sleepwatch_start(&sw, "dqjwait"));

	/* W2: a non-persistent child created by its only process. */
	ATF_REQUIRE_EQ(0, pipe(h.go));
	ATF_REQUIRE_EQ(0, pipe(h.ready));
	dqt_spawn(&ch, child_np_jail, &h);
	ATF_REQUIRE_EQ(1, read(h.ready[0], &b, 1));
	ATF_REQUIRE_EQ('y', b);
	memset(&w, 0, sizeof(w));
	waiter_start(&w, &sw, c.q, jd);
	(void)close(h.go[1]);
	dqt_collect(&ch, &res, sizeof(res));
	ATF_REQUIRE_EQ(0, pthread_join(w.thr, NULL));
	ATF_CHECK_EQ(0, w.error);
	dqt_fini(&c);

	/* W3: a persistent child with a process is removed. */
	(void)jt_create("dqjt_w3", JAIL_GET_DESC, &jd, max);
	cjid = jt_create("dqjt_w3.c", 0, NULL, NULL);
	h.jid = cjid;
	(void)jt_holder(&h, &pd);
	dqt_init(&c);
	dqt_sleepwatch_drain(&sw);
	memset(&w, 0, sizeof(w));
	waiter_start(&w, &sw, c.q, jd);
	ATF_REQUIRE_EQ(0, jail_remove(cjid));
	ATF_REQUIRE_EQ(0, pthread_join(w.thr, NULL));
	ATF_CHECK_EQ(0, w.error);
	/* The removal killed the holder; pdwait reports its SIGKILL. */
	jt_holder_end(&h, pd);
	dqt_sleepwatch_stop(&sw);
	dqt_fini(&c);
}

/*
 * JT-W6 (12.3; review 1 M2): a waiter on a busy unsupervised jail, with
 * processes entering and exiting it, is woken by each release in the
 * jail's subtree exactly once and by nothing else, and binds exactly once
 * the jail is empty.  The claim is a count, not a time: W6_ROUNDS holders
 * enter and leave, each leaving releases one user reference of the jail
 * (its entry releases one of the host, which must not wake the bind).  The
 * same churn runs first without a waiter: the case prints both times and
 * the release and wakeup counts, so a slowdown the waiter causes shows
 * as a difference between the halves.
 */
#define	W6_ROUNDS	50

static int64_t
w6_churn(int jid)
{
	int64_t t0;
	int i;

	t0 = dqt_now_ms();
	for (i = 0; i < W6_ROUNDS; i++) {
		struct hold_arg h2;
		int pd2;

		h2.jid = jid;
		(void)jt_holder(&h2, &pd2);
		jt_holder_end(&h2, pd2);
	}
	return (dqt_now_ms() - t0);
}

JT_TC(jtw6_churn, "JT-W6: a waiting bind over a jail with entries and "
    "exits churning is woken once per release in the jail and by nothing "
    "else, and binds only once the jail is empty")
ATF_TC_BODY(jtw6_churn, tc)
{
	struct dqt_sleepwatch sw;
	struct dqt_ctl c;
	struct hold_arg h;
	struct waiter w;
	uint64_t r0, r1, w0, w1;
	int64_t ta, tb;
	int jd, jid, pd;

	dqt_require_plane();
	jid = jt_create("dqjt_w6", JAIL_GET_DESC, &jd, NULL);
	dqt_init(&c);
	ATF_REQUIRE_EQ(0, dqt_sleepwatch_start(&sw, "dqjwait"));
	h.jid = jid;
	(void)jt_holder(&h, &pd);
	ta = w6_churn(jid);
	memset(&w, 0, sizeof(w));
	waiter_start(&w, &sw, c.q, jd);
	r0 = jt_counter("wait_releases");
	w0 = jt_counter("wait_wakeups");
	tb = w6_churn(jid);
	/* The first holder is still inside: not bound yet. */
	ATF_CHECK_EQ(-1, w.error);
	ATF_CHECK_EQ(0, jt_param(jid, "dq.state"));
	jt_holder_end(&h, pd);
	ATF_REQUIRE_EQ(0, pthread_join(w.thr, NULL));
	ATF_CHECK_EQ(0, w.error);
	ATF_CHECK_EQ(2, jt_param(jid, "dq.state"));
	r1 = jt_counter("wait_releases");
	w1 = jt_counter("wait_wakeups");
	printf("W6 rounds %d: churn without a waiter %jd ms, with one %jd ms; "
	    "releases seen %ju, wakeups %ju\n", W6_ROUNDS, (intmax_t)ta,
	    (intmax_t)tb, (uintmax_t)(r1 - r0), (uintmax_t)(w1 - w0));
	/* Each holder's exit, then the first holder's: no more, no fewer. */
	ATF_CHECK_EQ_MSG(W6_ROUNDS + 1, w1 - w0, "wakeups %ju for %d releases "
	    "in the jail", (uintmax_t)(w1 - w0), W6_ROUNDS + 1);
	/* The holders' host releases were seen and did not wake it. */
	ATF_CHECK_MSG(r1 - r0 >= 2 * W6_ROUNDS + 1, "releases seen %ju",
	    (uintmax_t)(r1 - r0));
	dqt_sleepwatch_stop(&sw);
	dqt_fini(&c);
}

/*
 * JT-L1 (scaled): binds, entries, creations and removals in parallel;
 * WITNESS reports nothing (the guest's verdict) and no jail is stuck
 * dying afterwards.
 */
#define	L1_ROUNDS	100

JT_TC(jtl1_parallel, "JT-L1: binds, entries, child creations and "
    "removals in parallel (scaled): every bind is 0 or EBUSY, at least one "
    "succeeds, entrants after a bind are attached, and the jail records "
    "return to their baseline")
ATF_TC_BODY(jtl1_parallel, tc)
{
	struct jt_int max[] = { { "children.max", 4 }, { NULL, 0 } };
	struct dqt_ctl c;
	struct ent_arg a;
	struct ent_res r[4];
	struct dqt_child kids[4];
	char name[64];
	u_int records;
	int bound, err, i, jd, jid, k;

	dqt_require_plane();
	records = jt_gauge("records");
	bound = 0;
	for (i = 0; i < L1_ROUNDS; i++) {
		snprintf(name, sizeof(name), "dqjt_l1_%d", i);
		jid = jt_create(name, JAIL_GET_DESC, &jd, max);
		dqt_init(&c);
		ent_init(&a, jid);
		/* Entrants before the bind race it; those after follow it. */
		for (k = 0; k < 2; k++)
			dqt_spawn(&kids[k], child_enter, &a);
		err = jt_bind(c.q, jd, -1, 0, NULL, NULL);
		ATF_CHECK_MSG(err == 0 || err == EBUSY, "round %d: bind %d", i,
		    err);
		for (k = 2; k < 4; k++)
			dqt_spawn(&kids[k], child_enter, &a);
		memset(r, 0, sizeof(r));
		for (k = 0; k < 4; k++)
			dqt_collect(&kids[k], &r[k], sizeof(r[k]));
		if (err == 0) {
			bound++;
			for (k = 2; k < 4; k++) {
				ATF_CHECK_EQ(0, r[k].enter);
				ATF_CHECK_MSG(jt_resolves_of(&c, r[k].pid) > 0,
				    "round %d: an entrant after the bind is "
				    "not attached", i);
			}
		}
		snprintf(name, sizeof(name), "dqjt_l1_%d.c", i);
		ATF_CHECK(jt_set(name, JAIL_CREATE, NULL, NULL, NULL, 0) > 0);
		/* The descriptor first, so the removal frees the jails. */
		ATF_REQUIRE_EQ(0, close(jd));
		ATF_CHECK_EQ(0, jail_remove(jid));
		dqt_fini(&c);
	}
	ATF_CHECK_MSG(bound > 0, "no bind succeeded in %d rounds", L1_ROUNDS);
	/*
	 * No record outlives its jail.  At most the baseline: an earlier
	 * case's jail may be freed (from a task) meanwhile.
	 */
	ATF_CHECK_MSG(jt_gauge("records") <= records, "jail records leaked: "
	    "%u, baseline %u", jt_gauge("records"), records);
}

/* ---------------------------------------------------------------- JS3 --- */

/* The index of the first jail record of kind with serial (0: any) or -1. */
static int
jt_jrec(struct dqt_ctl *c, uint32_t kind, uint64_t serial, int jid)
{
	int i, found;

	found = -1;
	dqt_lock(c);
	for (i = 0; i < c->njs; i++) {
		if (c->js[i].kind == kind &&
		    (serial == 0 || c->js[i].serial == serial) &&
		    (jid == 0 || c->js[i].jid == jid)) {
			found = i;
			break;
		}
	}
	dqt_unlock(c);
	return (found);
}

static int
jt_jrec_count(struct dqt_ctl *c, uint32_t kind, uint64_t serial)
{
	int i, n;

	n = 0;
	dqt_lock(c);
	for (i = 0; i < c->njs; i++)
		if (c->js[i].kind == kind && c->js[i].serial == serial)
			n++;
	dqt_unlock(c);
	return (n);
}

static struct dqt_jail_seen
jt_jrec_at(struct dqt_ctl *c, int i)
{
	struct dqt_jail_seen js;

	dqt_lock(c);
	ATF_REQUIRE(i >= 0 && i < c->njs);
	js = c->js[i];
	dqt_unlock(c);
	return (js);
}

/* The rs[] index of pid's first RESOLVE, or -1. */
static int
jt_first_resolve(struct dqt_ctl *c, pid_t pid)
{
	int i, found;

	found = -1;
	dqt_lock(c);
	for (i = 0; i < c->nrs; i++) {
		if (c->rs[i].pid == pid) {
			found = i;
			break;
		}
	}
	dqt_unlock(c);
	return (found);
}

/* Wait for a record of kind and serial (the reader announces each batch). */
static bool
jt_jrec_cond(struct dqt_ctl *c, uintptr_t kind, uintptr_t serial)
    __requires_exclusive(c->mtx)
{
	int i;

	for (i = 0; i < c->njs; i++)
		if (c->js[i].kind == kind && c->js[i].serial == serial)
			return (true);
	return (false);
}

/* The same by jid (0: any). */
static bool
jt_jrec_cond_jid(struct dqt_ctl *c, uintptr_t kind, uintptr_t jid)
    __requires_exclusive(c->mtx)
{
	int i;

	for (i = 0; i < c->njs; i++)
		if (c->js[i].kind == kind &&
		    (jid == 0 || c->js[i].jid == (int32_t)jid))
			return (true);
	return (false);
}

/* At least n records of kind. */
static bool
jt_jrec_cond_n(struct dqt_ctl *c, uintptr_t kind, uintptr_t n)
    __requires_exclusive(c->mtx)
{
	uintptr_t k;
	int i;

	k = 0;
	for (i = 0; i < c->njs; i++)
		if (c->js[i].kind == kind)
			k++;
	return (k >= n);
}

/*
 * Wait for a record (the reader thread records it after the kernel posted
 * it): by serial, or by jid when serial is 0.
 */
static void
jt_jrec_wait(struct dqt_ctl *c, uint32_t kind, uint64_t serial, int jid)
{

	ATF_REQUIRE_MSG(serial != 0 ?
	    dqt_wait_cond(c, jt_jrec_cond, kind, (uintptr_t)serial,
	    DQT_WAIT_MS) :
	    dqt_wait_cond(c, jt_jrec_cond_jid, kind, (uintptr_t)jid,
	    DQT_WAIT_MS), "no record of kind %u serial %ju jid %d", kind,
	    (uintmax_t)serial, jid);
}

/* A creation failing in PR_METHOD_SET (jailmeta), after every CREATE. */
static void
child_badcreate(void *arg, void *result)
{
	const char *name = arg;
	int *err = result;
	struct iovec iov[6];
	char meta[3] = { 'a', 'b', 'c' };

	iov[0].iov_base = __DECONST(char *, "path");
	iov[0].iov_len = sizeof("path");
	iov[1].iov_base = __DECONST(char *, "/");
	iov[1].iov_len = sizeof("/");
	iov[2].iov_base = __DECONST(char *, "name");
	iov[2].iov_len = sizeof("name");
	iov[3].iov_base = __DECONST(char *, name);
	iov[3].iov_len = strlen(name) + 1;
	iov[4].iov_base = __DECONST(char *, "meta");
	iov[4].iov_len = sizeof("meta");
	iov[5].iov_base = meta;
	iov[5].iov_len = sizeof(meta);
	*err = JT_ERR(jail_set(iov, 6, JAIL_CREATE | JAIL_ATTACH));
}

/*
 * JT-R1, R2, R3: CHILD precedes every event from the child jail, ENTER
 * precedes the entrant's first RESOLVE, every CHILD gets exactly one GONE;
 * records pair by serial.
 */
JT_TC(jtr_records, "JT-R1..R3: CHILD before any event of the new jail, "
    "ENTER (with the entrant's pid and token) before its first RESOLVE, "
    "one GONE per CHILD at jail_remove, all with one serial")
ATF_TC_BODY(jtr_records, tc)
{
	struct jt_int max[] = { { "children.max", 2 }, { NULL, 0 } };
	struct dqt_jail_seen child, enter, gone;
	struct bound b;
	struct ent_arg a;
	struct ent_res r;
	int ci, cjid, ei, gi, ri;

	dqt_require_plane();
	bound_init(&b, "dqjt_r", 0, max);
	ATF_CHECK(b.serial != 0);
	cjid = jt_create("dqjt_r.c", 0, NULL, NULL);
	ATF_CHECK_EQ(2, jt_param(cjid, "dq.state"));
	jt_jrec_wait(&b.c, DQ_JAIL_CHILD, 0, cjid);
	ci = jt_jrec(&b.c, DQ_JAIL_CHILD, 0, cjid);
	ATF_REQUIRE_MSG(ci >= 0, "no CHILD for %d", cjid);
	child = jt_jrec_at(&b.c, ci);
	ATF_CHECK_EQ(b.jid, child.parent);
	ATF_CHECK_STREQ("dqjt_r.c", child.name);
	ATF_CHECK(child.serial != 0 && child.serial != b.serial);

	ent_init(&a, cjid);
	memset(&r, 0, sizeof(r));
	dqt_run_child(child_enter, &a, &r, sizeof(r));
	ATF_REQUIRE_EQ(0, r.enter);
	ei = jt_jrec(&b.c, DQ_JAIL_ENTER, child.serial, cjid);
	ATF_REQUIRE_MSG(ei > ci, "ENTER %d after CHILD %d", ei, ci);
	enter = jt_jrec_at(&b.c, ei);
	ATF_CHECK_EQ(r.pid, enter.pid);
	ATF_CHECK(enter.token0 != 0);
	ATF_CHECK_EQ(0, enter.caller_jid);	/* it came from the host */
	ri = jt_first_resolve(&b.c, r.pid);
	ATF_REQUIRE(ri >= 0);
	ATF_CHECK_MSG(enter.nrs <= ri, "the entrant's RESOLVE %d came before "
	    "its ENTER (%d)", ri, enter.nrs);
	ATF_CHECK(child.nrs <= ri);

	/* The bound jail's own entrant: ENTER with the bind's serial. */
	ent_init(&a, b.jid);
	memset(&r, 0, sizeof(r));
	dqt_run_child(child_enter, &a, &r, sizeof(r));
	ATF_REQUIRE_EQ(0, r.enter);
	ATF_CHECK(jt_jrec(&b.c, DQ_JAIL_ENTER, b.serial, b.jid) >= 0);

	ATF_REQUIRE_EQ(0, jail_remove(cjid));
	jt_jrec_wait(&b.c, DQ_JAIL_GONE, child.serial, 0);
	gi = jt_jrec(&b.c, DQ_JAIL_GONE, child.serial, 0);
	ATF_REQUIRE_MSG(gi > ei, "GONE %d", gi);
	gone = jt_jrec_at(&b.c, gi);
	ATF_CHECK_EQ(cjid, gone.jid);
	ATF_CHECK_STREQ("dqjt_r.c", gone.name);
	ATF_CHECK_EQ(1, jt_jrec_count(&b.c, DQ_JAIL_GONE, child.serial));
	ATF_CHECK_EQ(1, jt_jrec_count(&b.c, DQ_JAIL_CHILD, child.serial));
	dqt_fini(&b.c);
}

/*
 * JT-R3 (failed creation), JT-R6: a creation that fails after its CHILD
 * gets its GONE from the record's destructor; a creation right after it
 * (which may reuse the jid) gets a CHILD of its own serial; GONE carries
 * the failed jail's name.
 */
JT_TC(jtr6_failed_creation, "JT-R3, R6: a child jail creation failing in "
    "PR_METHOD_SET after its CHILD gets exactly one GONE (from its "
    "PR_METHOD_REMOVE) with its name; the next creation's CHILD has "
    "another serial")
ATF_TC_BODY(jtr6_failed_creation, tc)
{
	u_int records;
	struct jt_int max[] = { { "children.max", 2 }, { NULL, 0 } };
	struct dqt_jail_seen f, g, gone;
	struct bound b;
	int err, fi, gi, gjid, goi;

	dqt_require_plane();
	records = jt_gauge("records");
	bound_init(&b, "dqjt_r6", 0, max);
	jt_made("dqjt_r6.f");
	err = 0;
	dqt_run_child(child_badcreate, __DECONST(char *, "dqjt_r6.f"), &err,
	    sizeof(err));
	ATF_CHECK_EQ(EINVAL, err);
	ATF_CHECK_EQ(-1, jail_getid("dqjt_r6.f"));
	jt_jrec_wait(&b.c, DQ_JAIL_CHILD, 0, 0);
	fi = jt_jrec(&b.c, DQ_JAIL_CHILD, 0, 0);
	ATF_REQUIRE_MSG(fi >= 0, "no CHILD for the failed creation");
	f = jt_jrec_at(&b.c, fi);
	ATF_CHECK_STREQ("dqjt_r6.f", f.name);
	gjid = jt_create("dqjt_r6.g", 0, NULL, NULL);
	/* Its CHILD is the second (its jid may be the failed one's). */
	ATF_REQUIRE(dqt_wait_cond(&b.c, jt_jrec_cond_n, DQ_JAIL_CHILD, 2,
	    DQT_WAIT_MS));
	for (gi = fi + 1; jt_jrec_at(&b.c, gi).kind != DQ_JAIL_CHILD; gi++)
		;
	g = jt_jrec_at(&b.c, gi);
	ATF_CHECK_EQ(gjid, g.jid);
	ATF_CHECK_STREQ("dqjt_r6.g", g.name);
	ATF_CHECK(g.serial != f.serial);
	ATF_REQUIRE_MSG(dqt_wait_cond(&b.c, jt_jrec_cond, DQ_JAIL_GONE,
	    (uintptr_t)f.serial, DQT_WAIT_MS), "no GONE for the failed "
	    "creation");
	goi = jt_jrec(&b.c, DQ_JAIL_GONE, f.serial, 0);
	gone = jt_jrec_at(&b.c, goi);
	ATF_CHECK_STREQ("dqjt_r6.f", gone.name);
	ATF_CHECK_EQ(f.jid, gone.jid);
	ATF_CHECK_EQ(1, jt_jrec_count(&b.c, DQ_JAIL_GONE, f.serial));
	ATF_CHECK_EQ(0, jt_jrec_count(&b.c, DQ_JAIL_GONE, g.serial));
	/* The failed jail's record went with it; the others go now. */
	ATF_CHECK_EQ(0, jail_remove(gjid));
	ATF_REQUIRE_EQ(0, close(b.jd));
	ATF_CHECK_EQ(0, jail_remove(b.jid));
	ATF_CHECK_MSG(jt_gauge("records") <= records, "jail records leaked: "
	    "%u, baseline %u", jt_gauge("records"), records);
	dqt_fini(&b.c);
}

/* JT-R4: a full queue fails the creation of a child jail with EAGAIN. */
JT_TC(jtr4_full_queue, "JT-R4: with the queue full, creating a jail "
    "beneath a bound jail fails with EAGAIN, leaves no jail, and is followed "
    "by no GONE")
ATF_TC_BODY(jtr4_full_queue, tc)
{
	struct jt_int max[] = { { "children.max", 2 }, { NULL, 0 } };
	struct bound b;
	uint64_t before;
	int rc;

	dqt_require_plane();
	bound_init(&b, "dqjt_r4", 0, max);
	dqt_pause(&b.c);
	ATF_REQUIRE_EQ(0, dq_set_queue_depth(b.c.q, 1));
	(void)jt_create("dqjt_r4.a", 0, NULL, NULL);
	before = jt_counter("child_refused");
	rc = jt_set("dqjt_r4.b", JAIL_CREATE, NULL, NULL, NULL, 0);
	ATF_CHECK_EQ(-1, rc);
	ATF_CHECK_EQ(EAGAIN, errno);
	ATF_CHECK_EQ(-1, jail_getid("dqjt_r4.b"));
	ATF_CHECK_EQ(before + 1, jt_counter("child_refused"));
	dqt_resume(&b.c);
	/* Not announced, the refused jail gets no GONE (review 1 M3). */
	dqt_fence(&b.c);
	ATF_CHECK_EQ(-1, jt_jrec(&b.c, DQ_JAIL_GONE, 0, 0));
	dqt_fini(&b.c);
}

/*
 * JT-R8 (rdom(4), E0a): a creation bound to a resource domain that dq refuses
 * with EAGAIN leaves nothing bound, and the domain's counts return.  The bind
 * is made after dq's CREATE and PR_METHOD_SET, so the refused jail never took
 * the domain.  This case cannot tell that order from a bind made earlier and
 * released on the failure path: both end with the same counts.  It pins that
 * nothing leaks on the dq EAGAIN path; the order is by construction in
 * kern_jail_set_common().
 */
JT_TC(jtr8_rdom_full_queue, "JT-R8: a jail creation bound to a resource "
    "domain and refused by a full queue (EAGAIN) leaves the domain's prison "
    "count unchanged; removing the jail that was made returns it to zero")
ATF_TC_BODY(jtr8_rdom_full_queue, tc)
{
	struct rdom_root rr;
	struct rdom_open ro;
	struct rdom_info ri;
	struct rdom_retire rt;
	struct jt_int extra[2];
	struct jt_int max[] = { { "children.max", 3 }, { NULL, 0 } };
	struct bound b;
	int rc, ctl, jid;

	dqt_require_plane();
	ctl = open("/dev/rdom", O_RDWR | O_CLOEXEC);
	ATF_REQUIRE_MSG(ctl >= 0, "open /dev/rdom: %s", strerror(errno));
	memset(&rr, 0, sizeof(rr));
	rr.version = RDOM_VERSION;
	rr.size = sizeof(rr);
	ATF_REQUIRE_EQ(0, ioctl(ctl, RDOM_ROOT, &rr));
	memset(&ro, 0, sizeof(ro));
	ro.version = RDOM_VERSION;
	ro.size = sizeof(ro);
	ro.parent_fd = rr.fd;
	ro.flags = RDOM_CREATE;
	ro.key_len = 5;
	memcpy(ro.key, "jtr8d", 5);
	memcpy(ro.boot, rr.boot, sizeof(ro.boot));
	ATF_REQUIRE_EQ(0, ioctl(ctl, RDOM_OPEN, &ro));
	/*
	 * The children carry only the descriptor: a child's children.max must
	 * stay below its parent's (EPERM otherwise), and the parent has max.
	 */
	extra[0].name = "rdom_fd";
	extra[0].value = ro.fd;
	extra[1].name = NULL;
	extra[1].value = 0;

	bound_init(&b, "dqjt_r8", 0, max);
	dqt_pause(&b.c);
	ATF_REQUIRE_EQ(0, dq_set_queue_depth(b.c.q, 1));
	jid = jt_create("dqjt_r8.a", 0, NULL, extra);
	rc = jt_set("dqjt_r8.b", JAIL_CREATE, NULL, extra, NULL, 0);
	ATF_CHECK_EQ(-1, rc);
	ATF_CHECK_EQ(EAGAIN, errno);
	ATF_CHECK_EQ(-1, jail_getid("dqjt_r8.b"));
	memset(&ri, 0, sizeof(ri));
	ri.version = RDOM_VERSION;
	ri.size = sizeof(ri);
	ri.fd = ro.fd;
	ATF_REQUIRE_EQ(0, ioctl(ctl, RDOM_INFO, &ri));
	ATF_CHECK_EQ(1, ri.state.prisons);
	dqt_resume(&b.c);
	dqt_fence(&b.c);
	ATF_CHECK_EQ(0, jail_remove(jid));
	/* The state is an output and must be zero on entry. */
	memset(&ri.state, 0, sizeof(ri.state));
	ATF_REQUIRE_EQ(0, ioctl(ctl, RDOM_INFO, &ri));
	ATF_CHECK_EQ(0, ri.state.prisons);
	ATF_REQUIRE_EQ(0, close(b.jd));
	ATF_CHECK_EQ(0, jail_remove(b.jid));
	dqt_fini(&b.c);
	memset(&rt, 0, sizeof(rt));
	rt.version = RDOM_VERSION;
	rt.size = sizeof(rt);
	rt.fd = ro.fd;
	memcpy(rt.boot, rr.boot, sizeof(rt.boot));
	rt.id = ro.id;
	ATF_CHECK_EQ(0, ioctl(ctl, RDOM_RETIRE, &rt));
}

/* JT-R5: names as a jailed controller sees them. */
struct r5_arg {
	int	pjid, cjd;
};
struct r5_res {
	int	open, enter, bind, create, read;
	char	name[64];
	char	bindname[64];
};

static void
child_jailed_names(void *arg, void *result)
{
	struct r5_arg *a = arg;
	struct r5_res *r = result;
	struct dq_jail_record jr;
	const struct dq_event *ev;
	const char *name;
	char buf[4096];
	ssize_t got;
	int q;

	q = open("/dev/dq", O_RDWR);
	r->open = q == -1 ? errno : 0;
	if (q == -1)
		return;
	r->enter = JT_ERR(jail_attach(a->pjid));
	r->bind = jt_bind(q, a->cjd, -1, 0, NULL, NULL);
	r->create = JT_ERR(jail_setv(JAIL_CREATE, "path", "/", "name",
	    "c.g", "persist", NULL, NULL));
	r->read = dq_read_events(q, buf, sizeof(buf), &got);
	if (r->read != 0)
		r->read = errno;
	for (ev = dq_event_first(buf, (size_t)got); r->read == 0 && ev != NULL;
	    ev = dq_event_next(buf, (size_t)got, ev)) {
		if (ev->de_op != DQ_OP_JAIL)
			continue;
		if (dq_event_jail(ev, &jr, &name) == 0 &&
		    jr.djr_kind == DQ_JAIL_CHILD)
			strlcpy(r->name, name, sizeof(r->name));
	}
	(void)close(q);
}

JT_TC(jtr5_jailed_names, "JT-R5: a jailed controller's records name jails "
    "as its jail sees them")
ATF_TC_BODY(jtr5_jailed_names, tc)
{
	struct jt_int pmax[] = { { "children.max", 2 }, { NULL, 0 } };
	struct jt_int cmax[] = { { "children.max", 1 }, { NULL, 0 } };
	struct r5_arg a;
	struct r5_res r;

	dqt_require_plane();
	a.pjid = jt_create("dqjt_r5", 0, NULL, pmax);
	(void)jt_create("dqjt_r5.c", JAIL_GET_DESC, &a.cjd, cmax);
	jt_made("dqjt_r5.c.g");
	memset(&r, 0, sizeof(r));
	dqt_run_child(child_jailed_names, &a, &r, sizeof(r));
	ATF_REQUIRE_EQ(0, r.open);
	ATF_REQUIRE_EQ(0, r.enter);
	ATF_REQUIRE_EQ(0, r.bind);
	ATF_REQUIRE_EQ(0, r.create);
	ATF_REQUIRE_EQ(0, r.read);
	ATF_CHECK_STREQ("c.g", r.name);
}

/* ---------------------------------------------------------------- JS4 --- */

/*
 * The jail.conf two-phase start (12.2): exec.created runs dqjailctl
 * bind-wait, which hands the jail to the supervisor over a socket and
 * waits for its bind; exec.start then runs attached.  The supervisor here
 * is a thread of the test: dq_jail_bind with DQ_JAIL_F_WAIT on the
 * descriptor it receives, then the answer.
 */
#define	J4_SOCK		"dqjail.sock"

struct dqjail_msg {
	uint32_t	dm_version;
	int32_t		dm_jid;
	char		dm_name[MAXHOSTNAMELEN];
};
struct dqjail_reply {
	uint32_t	dr_version;
	int32_t		dr_errno;
};

struct j4_sup {
	pthread_t	thr;
	int		q, s;
	int		error, jid;
	uint64_t	serial;
	char		name[MAXHOSTNAMELEN];
};

static void *
j4_supervisor(void *arg)
{
	struct j4_sup *sv = arg;
	struct dqjail_msg m;
	struct dqjail_reply r;
	struct msghdr msg;
	struct cmsghdr *cmsg;
	struct iovec iov;
	char cbuf[CMSG_SPACE(sizeof(int))];
	int c, jd;

	sv->error = -1;
	c = accept(sv->s, NULL, NULL);
	if (c == -1)
		return (NULL);
	memset(&msg, 0, sizeof(msg));
	iov.iov_base = &m;
	iov.iov_len = sizeof(m);
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	msg.msg_control = cbuf;
	msg.msg_controllen = sizeof(cbuf);
	if (recvmsg(c, &msg, MSG_WAITALL) != (ssize_t)sizeof(m) ||
	    (cmsg = CMSG_FIRSTHDR(&msg)) == NULL ||
	    cmsg->cmsg_type != SCM_RIGHTS) {
		(void)close(c);
		return (NULL);
	}
	memcpy(&jd, CMSG_DATA(cmsg), sizeof(jd));
	strlcpy(sv->name, m.dm_name, sizeof(sv->name));
	sv->error = dq_jail_bind(sv->q, jd, -1, DQ_JAIL_F_WAIT, &sv->jid,
	    &sv->serial) == 0 ? 0 : errno;
	(void)close(jd);
	r.dr_version = 1;
	r.dr_errno = sv->error;
	(void)send(c, &r, sizeof(r), 0);
	(void)close(c);
	return (NULL);
}

static int
j4_listen(void)
{
	struct sockaddr_un sun;
	int s;

	memset(&sun, 0, sizeof(sun));
	sun.sun_family = AF_UNIX;
	strlcpy(sun.sun_path, J4_SOCK, sizeof(sun.sun_path));
	sun.sun_len = SUN_LEN(&sun);
	s = socket(PF_UNIX, SOCK_STREAM, 0);
	ATF_REQUIRE(s >= 0);
	(void)unlink(J4_SOCK);
	ATF_REQUIRE_EQ(0, bind(s, (struct sockaddr *)&sun, sun.sun_len));
	ATF_REQUIRE_EQ(0, listen(s, 1));
	return (s);
}

/* jail.conf for name: persist, supervised, the two phases. */
static void
j4_conf(const char *name, const char *sock, const char *start)
{
	char cwd[PATH_MAX];
	FILE *f;

	ATF_REQUIRE(getcwd(cwd, sizeof(cwd)) != NULL);
	f = fopen("jail.conf", "w");
	ATF_REQUIRE(f != NULL);
	fprintf(f, "%s {\n\tpath = /;\n\tpersist;\n\tdq.supervised = 1;\n"
	    "\texec.created = \"/usr/sbin/dqjailctl bind-wait -s %s/%s %s\";\n"
	    "\texec.start = \"%s\";\n}\n", name, cwd, sock, name, start);
	ATF_REQUIRE_EQ(0, fclose(f));
}

JT_TC(jtj4_jail_conf_start, "JS4 (12.2): jail -c of a dq.supervised jail "
    "whose exec.created is dqjailctl bind-wait: the supervisor binds it "
    "from the descriptor it is handed, then exec.start runs attached; "
    "with no supervisor, jail(8) removes the jail")
ATF_TC_BODY(jtj4_jail_conf_start, tc)
{
	struct j4_sup sv;
	struct dqt_ctl c;
	char out[4096];
	int jid, status;

	dqt_require_plane();
	dqt_init(&c);
	memset(&sv, 0, sizeof(sv));
	sv.q = c.q;
	sv.s = j4_listen();
	ATF_REQUIRE_EQ(0, pthread_create(&sv.thr, NULL, j4_supervisor, &sv));
	jt_made("dqjt_j4");
	j4_conf("dqjt_j4", J4_SOCK,
	    "/bin/sh -c 'test -e /etc/jt_j4_start_probe || exit 0'");
	status = jt_run("jail -f jail.conf -c dqjt_j4 2>&1", out, sizeof(out));
	ATF_REQUIRE_EQ(0, pthread_join(sv.thr, NULL));
	ATF_CHECK_EQ(0, sv.error);
	ATF_CHECK_STREQ("dqjt_j4", sv.name);
	jid = jail_getid("dqjt_j4");
	ATF_REQUIRE_MSG(jid > 0, "the jail is gone (jail(8): %s)", out);
	ATF_CHECK_EQ(jid, sv.jid);
	ATF_CHECK_EQ(2, jt_param(jid, "dq.state"));
	/* exec.start's lookup was posted: it ran attached. */
	ATF_CHECK_MSG(dqt_find_resolve(&c, "jt_j4_start_probe", 0, 0) >= 0,
	    "exec.start was not attached (jail(8) %#x: %s)", status, out);
	ATF_CHECK_EQ(0, jail_remove(jid));
	(void)close(sv.s);
	dqt_fini(&c);

	/* No supervisor: exec.created fails, the jail does not remain. */
	jt_made("dqjt_j4n");
	j4_conf("dqjt_j4n", "nosuchsock", "/usr/bin/true");
	status = jt_run("jail -f jail.conf -c dqjt_j4n 2>&1", out,
	    sizeof(out));
	ATF_CHECK_MSG(status != 0, "jail -c succeeded: %s", out);
	ATF_CHECK_EQ(-1, jail_getid("dqjt_j4n"));
}

/*
 * JT-R7 (review 1 M3): the bind announces the jails already beneath the
 * bound jail with CHILD records, parents first, before it returns; each
 * gets its GONE when it dies.
 */
JT_TC(jtr7_bind_announces, "JT-R7: DQ_IOC_JAIL_BIND posts a CHILD for each "
    "jail already beneath the bound jail, before it returns; that jail's "
    "GONE carries the same serial")
ATF_TC_BODY(jtr7_bind_announces, tc)
{
	struct jt_int max[] = { { "children.max", 2 }, { NULL, 0 } };
	struct jt_int cmax[] = { { "children.max", 1 }, { NULL, 0 } };
	struct dqt_jail_seen cs, gs, gone;
	struct dqt_ctl c;
	uint64_t serial;
	int ci, cjid, gi, gjid, jd, jid;

	dqt_require_plane();
	jid = jt_create("dqjt_r7", JAIL_GET_DESC, &jd, max);
	cjid = jt_create("dqjt_r7.c", 0, NULL, cmax);
	gjid = jt_create("dqjt_r7.c.g", 0, NULL, NULL);
	dqt_init(&c);
	ATF_REQUIRE_EQ(0, jt_bind(c.q, jd, -1, 0, NULL, &serial));
	jt_jrec_wait(&c, DQ_JAIL_CHILD, 0, gjid);
	ci = jt_jrec(&c, DQ_JAIL_CHILD, 0, cjid);
	gi = jt_jrec(&c, DQ_JAIL_CHILD, 0, gjid);
	ATF_REQUIRE(ci >= 0 && gi >= 0);
	ATF_CHECK_MSG(ci < gi, "the parent's CHILD (%d) after its child's (%d)",
	    ci, gi);
	cs = jt_jrec_at(&c, ci);
	gs = jt_jrec_at(&c, gi);
	ATF_CHECK_EQ(jid, cs.parent);
	ATF_CHECK_EQ(cjid, gs.parent);
	ATF_CHECK_STREQ("dqjt_r7.c", cs.name);
	ATF_CHECK_STREQ("dqjt_r7.c.g", gs.name);
	ATF_CHECK(cs.serial != serial && gs.serial != serial &&
	    cs.serial != gs.serial);
	ATF_REQUIRE_EQ(0, jail_remove(gjid));
	jt_jrec_wait(&c, DQ_JAIL_GONE, gs.serial, 0);
	gone = jt_jrec_at(&c, jt_jrec(&c, DQ_JAIL_GONE, gs.serial, 0));
	ATF_CHECK_EQ(gjid, gone.jid);
	ATF_CHECK_EQ(1, jt_jrec_count(&c, DQ_JAIL_GONE, gs.serial));
	dqt_fini(&c);
}

/*
 * JT-E11b (I5j, 3.8): the rows jte11 lacks.  A mover attached to Q into a
 * jail bound to Q' is E3; a process in a child jail moving up into its
 * parent (both bound to Q) is E4.  The mover from the host keeps its
 * record (its lookups still post) and is announced by ENTER.
 */
struct e11b_res {
	pid_t	pid;
	int	in, up;
};

static void
child_up(void *arg, void *result)
{
	int *ids = arg;		/* [0] child jid, [1] parent jail descriptor */
	struct e11b_res *r = result;

	r->pid = getpid();
	r->in = JT_ERR(jail_attach(ids[0]));
	r->up = JT_ERR(jail_attach_jd(ids[1]));
}

JT_TC(jte11b_movers_more, "JT-E11b: I5j: a mover into another queue's "
    "jail is E3, a move up into the parent jail is E4; a mover from the "
    "host keeps its record and gets an ENTER")
ATF_TC_BODY(jte11b_movers_more, tc)
{
	struct jt_int max[] = { { "children.max", 1 }, { NULL, 0 } };
	struct bound b;
	struct dqt_ctl c2;
	struct ent_arg a;
	struct ent_res r;
	struct e11b_res u;
	uint64_t before;
	int cjid, ids[2], qjd, qjid;

	dqt_require_plane();
	bound_init(&b, "dqjt_e11m", 0, max);
	cjid = jt_create("dqjt_e11m.c", 0, NULL, NULL);
	dqt_init(&c2);
	qjid = jt_create("dqjt_e11q", JAIL_GET_DESC, &qjd, NULL);
	ATF_REQUIRE_EQ(0, jt_bind(c2.q, qjd, -1, 0, NULL, NULL));

	/* Attached to Q, into Q2's jail: E3. */
	before = jt_counter("refused_other");
	ent_init(&a, qjid);
	memset(&r, 0, sizeof(r));
	dqt_attach_run(&b.c, child_enter, &a, &r, sizeof(r));
	ATF_CHECK_EQ(EPERM, r.enter);
	ATF_CHECK_EQ(before + 1, jt_counter("refused_other"));

	/* From the host into J: kept, attached, announced by ENTER. */
	ent_init(&a, b.jid);
	memset(&r, 0, sizeof(r));
	dqt_attach_run(&b.c, child_enter, &a, &r, sizeof(r));
	ATF_CHECK_EQ(0, r.enter);
	ATF_CHECK_EQ(0, r.open);
	ATF_CHECK_MSG(jt_resolves_of(&b.c, r.pid) > 0, "the mover's lookups "
	    "were not posted after the move");
	jt_jrec_wait(&b.c, DQ_JAIL_ENTER, b.serial, b.jid);
	ATF_CHECK_EQ(r.pid, jt_jrec_at(&b.c, jt_jrec(&b.c, DQ_JAIL_ENTER,
	    b.serial, b.jid)).pid);

	/* In the child jail (an entrant there), up into its parent: E4. */
	before = jt_counter("refused_move");
	ids[0] = cjid;
	ids[1] = b.jd;
	memset(&u, 0, sizeof(u));
	dqt_run_child(child_up, ids, &u, sizeof(u));
	ATF_CHECK_EQ(0, u.in);
	ATF_CHECK_EQ(EPERM, u.up);
	ATF_CHECK_EQ(before + 1, jt_counter("refused_move"));
	dqt_fini(&c2);
	dqt_fini(&b.c);
}

struct jt_socket_result {
	pid_t pid;
	int error;
};

struct jt_socket_attach_args {
	int jd;
	int queue;
};

static void
child_jail_socket(void *arg, void *result)
{
	struct jt_socket_result *r = result;
	int fd, jfd;

	jfd = *(int *)arg;
	r->pid = getpid();
	fd = jail_socket(jfd, AF_INET, SOCK_DGRAM, 0);
	r->error = fd < 0 ? errno : 0;
	if (fd >= 0)
		close(fd);
}

/* A prospective attachment cannot retain the controller's queue fd. */
static void
child_jail_socket_attach(void *arg, void *result)
{
	struct jt_socket_attach_args *a = arg;

	close(a->queue);
	child_jail_socket(&a->jd, result);
}

JT_TC(jail_socket_binding,
    "jail_socket obeys dq jail binding and consults an attached caller")
ATF_TC_BODY(jail_socket_binding, tc)
{
	struct jt_int vnet[] = { { "vnet", JAIL_SYS_NEW }, { NULL, 0 } };
	struct jt_socket_result r;
	struct dqt_resolve_seen seen;
	struct bound b;
	int i, matches, n, other, other_jid, s, vfd;

	dqt_require_plane();
	bound_init(&b, "dqjt_socket_bound", 0, vnet);
	other_jid = jt_create("dqjt_socket_unbound", JAIL_GET_DESC, &other, vnet);
	ATF_REQUIRE(other_jid > 0);
	/* The queue-owning controller cannot take a jail socket. */
	s = jail_socket(b.jd, AF_INET, SOCK_DGRAM, 0);
	ATF_CHECK_EQ(-1, s);
	ATF_CHECK_EQ(EPERM, errno);
	if (s >= 0)
		close(s);
	/* A non-owner outside the binding cannot use its jail. */
	memset(&r, 0, sizeof(r));
	dqt_run_child(child_jail_socket, &b.jd, &r, sizeof(r));
	ATF_CHECK_EQ(EPERM, r.error);
	/* An attached caller cannot use an unbound jail. */
	memset(&r, 0, sizeof(r));
	dqt_attach_run(&b.c, child_jail_socket, &other, &r, sizeof(r));
	ATF_CHECK_EQ(EPERM, r.error);
	/*
	 * NS1-10: nor an unbound stack through a vnet descriptor, which needs
	 * no privilege of the caller; one outside every binding can.
	 */
	vfd = (int)vnet_create(-1, VNR_INFO | VNR_SOCKET, 0);
	ATF_REQUIRE_MSG(vfd >= 0, "vnet_create: %s", strerror(errno));
	memset(&r, 0, sizeof(r));
	dqt_run_child(child_jail_socket, &vfd, &r, sizeof(r));
	ATF_CHECK_EQ_MSG(0, r.error, "unattached: %s", strerror(r.error));
	memset(&r, 0, sizeof(r));
	dqt_attach_run(&b.c, child_jail_socket, &vfd, &r, sizeof(r));
	ATF_CHECK_EQ(EPERM, r.error);
	close(vfd);
	/* The same binding is allowed and sees a socket consultation. */
	memset(&r, 0, sizeof(r));
	dqt_attach_run(&b.c, child_jail_socket, &b.jd, &r, sizeof(r));
	ATF_REQUIRE_EQ_MSG(0, r.error, "jail_socket: %s", strerror(r.error));
	matches = 0;
	dqt_lock(&b.c);
	n = b.c.nrs;
	dqt_unlock(&b.c);
	for (i = 0; i < n; i++) {
		dqt_resolve_at(&b.c, i, &seen);
		if (seen.pid == r.pid && seen.op == DQ_ROP_SOCKET &&
		    seen.syscall == SYS_jail_socket) {
			matches++;
			ATF_CHECK_EQ(AF_INET, seen.domain);
			ATF_CHECK_EQ(SOCK_DGRAM, seen.type);
		}
	}
	ATF_CHECK_EQ(1, matches);
	close(other);
	close(b.jd);
	dqt_fini(&b.c);
}

ATF_TC_WITH_CLEANUP(jail_socket_bind_race);
JT_TC_HEAD(jail_socket_bind_race,
    "jail_socket reservation orders socket creation against jail binding")
ATF_TC_CLEANUP(jail_socket_bind_race, tc)
{
	/* Release parked kernel threads even when the test fails. */
	dqt_hooks_cleanup();
	jt_cleanup();
}
ATF_TC_BODY(jail_socket_bind_race, tc)
{
	struct jt_int vnet[] = { { "vnet", JAIL_SYS_NEW }, { NULL, 0 } };
	struct jt_socket_result r;
	struct jt_socket_attach_args a;
	struct dqt_child ch;
	struct dqt_ctl c;
	int jd, jid, pd, point;

	dqt_require_plane();
	dqt_require_fault_knob(DQT_HOOK_JAIL_SOCKET);
	(void)jt_create("dqjt_sockrace1", JAIL_GET_DESC, &jd, vnet);
	dqt_init(&c);
	dqt_hook_arm(DQT_HOOK_JAIL_SOCKET, 1);
	dqt_spawn(&ch, child_jail_socket, &jd);
	ATF_REQUIRE(dqt_hook_wait(DQT_HOOK_JAIL_SOCKET, 1, 20000));
	ATF_REQUIRE_EQ(0, jt_bind(c.q, jd, -1, 0, &jid, NULL));
	dqt_hook_release(DQT_HOOK_JAIL_SOCKET);
	memset(&r, 0, sizeof(r));
	dqt_collect(&ch, &r, sizeof(r));
	ATF_CHECK_EQ(EPERM, r.error);
	close(jd);
	dqt_fini(&c);

	(void)jt_create("dqjt_sockrace2", JAIL_GET_DESC, &jd, vnet);
	dqt_init(&c);
	dqt_hook_arm(DQT_HOOK_JAIL_SOCKET, 2);
	dqt_spawn(&ch, child_jail_socket, &jd);
	ATF_REQUIRE(dqt_hook_wait(DQT_HOOK_JAIL_SOCKET, 1, 20000));
	ATF_CHECK_EQ(EBUSY, jt_bind(c.q, jd, -1, 0, &jid, NULL));
	dqt_hook_release(DQT_HOOK_JAIL_SOCKET);
	memset(&r, 0, sizeof(r));
	dqt_collect(&ch, &r, sizeof(r));
	ATF_REQUIRE_EQ(0, r.error);
	ATF_CHECK_EQ(0, jt_bind(c.q, jd, -1, 0, &jid, NULL));
	close(jd);
	dqt_fini(&c);

	/* A reserved creation precedes forced removal; its VNET stays pinned. */
	jid = jt_create("dqjt_sockrace3", JAIL_GET_DESC, &jd, vnet);
	dqt_hook_arm(DQT_HOOK_JAIL_SOCKET, 2);
	dqt_spawn(&ch, child_jail_socket, &jd);
	ATF_REQUIRE(dqt_hook_wait(DQT_HOOK_JAIL_SOCKET, 1, 20000));
	ATF_REQUIRE_EQ(0, jail_remove(jid));
	dqt_hook_release(DQT_HOOK_JAIL_SOCKET);
	memset(&r, 0, sizeof(r));
	dqt_collect(&ch, &r, sizeof(r));
	ATF_CHECK_EQ(0, r.error);
	close(jd);

	/* Attachment before the final check refuses an unbound target; after
	 * reservation it is ordered after the already-admitted creation. */
	for (point = 1; point <= 2; point++) {
		jid = jt_create(point == 1 ? "dqjt_sockattach1" :
		    "dqjt_sockattach2", JAIL_GET_DESC, &jd, vnet);
		ATF_REQUIRE(jid > 0);
		dqt_init(&c);
		a.jd = jd;
		a.queue = c.q;
		dqt_hook_arm(DQT_HOOK_JAIL_SOCKET, point);
		dqt_spawn(&ch, child_jail_socket_attach, &a);
		ATF_REQUIRE(dqt_hook_wait(DQT_HOOK_JAIL_SOCKET, 1, 20000));
		pd = pdopenpid(ch.pid, PD_DAEMON);
		ATF_REQUIRE_MSG(pd >= 0, "pdopenpid: %s", strerror(errno));
		ATF_REQUIRE_MSG(dq_attach(c.q, pd) == 0, "attach: %s",
		    strerror(errno));
		close(pd);
		dqt_hook_release(DQT_HOOK_JAIL_SOCKET);
		memset(&r, 0, sizeof(r));
		dqt_collect(&ch, &r, sizeof(r));
		ATF_CHECK_EQ(point == 1 ? EPERM : 0, r.error);
		close(jd);
		dqt_fini(&c);
	}
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, jt1_supervised_created);
	ATF_TP_ADD_TC(tp, jt2_supervised_fixed);
	ATF_TP_ADD_TC(tp, jt3_supervised_closed);
	ATF_TP_ADD_TC(tp, jt4_supervised_children);
	ATF_TP_ADD_TC(tp, jt5_unsupervised_unchanged);
	ATF_TP_ADD_TC(tp, jt6_counter_equals_probes);
	ATF_TP_ADD_TC(tp, jtb_bind_checks);
	ATF_TP_ADD_TC(tp, jtb9_busy);
	ATF_TP_ADD_TC(tp, jtb12_unprivileged_controller);
	ATF_TP_ADD_TC(tp, jtb13_jailed_controller);
	ATF_TP_ADD_TC(tp, jte1_entry_attaches);
	ATF_TP_ADD_TC(tp, jte2_refusals);
	ATF_TP_ADD_TC(tp, jte8_threads);
	ATF_TP_ADD_TC(tp, jte9_descriptors_kept);
	ATF_TP_ADD_TC(tp, jte10_served_root);
	ATF_TP_ADD_TC(tp, jte11_movers);
	ATF_TP_ADD_TC(tp, jte14_attach_during_entry);
	ATF_TP_ADD_TC(tp, jte11b_movers_more);
	ATF_TP_ADD_TC(tp, jte4_served_movers);
	ATF_TP_ADD_TC(tp, jte12_forks_attached);
	ATF_TP_ADD_TC(tp, jte13_setid_jail);
	ATF_TP_ADD_TC(tp, jtd_death_takeover);
	ATF_TP_ADD_TC(tp, jtw_wait);
	ATF_TP_ADD_TC(tp, jtw2_child_releases);
	ATF_TP_ADD_TC(tp, jtw6_churn);
	ATF_TP_ADD_TC(tp, jtl1_parallel);
	ATF_TP_ADD_TC(tp, jtr_records);
	ATF_TP_ADD_TC(tp, jtr6_failed_creation);
	ATF_TP_ADD_TC(tp, jtr4_full_queue);
	ATF_TP_ADD_TC(tp, jtr8_rdom_full_queue);
	ATF_TP_ADD_TC(tp, jtr5_jailed_names);
	ATF_TP_ADD_TC(tp, jtr7_bind_announces);
	ATF_TP_ADD_TC(tp, jtj4_jail_conf_start);
	ATF_TP_ADD_TC(tp, jail_socket_binding);
	ATF_TP_ADD_TC(tp, jail_socket_bind_race);
	return (atf_no_error());
}
