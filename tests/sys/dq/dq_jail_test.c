/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * dq(4) served jails (dq-jail-scope-and-capmode.md rev 3.1 Part A): the
 * jail record and dq.supervised (JS1, JT1-JT6).
 *
 * Every jail here has path "/", so entering one changes no name a case
 * opens.  The counter cases count dqres SDT probes with DTrace (the guest
 * preloads dtraceall).
 */

#include <sys/param.h>
#include <sys/jail.h>
#include <sys/procctl.h>
#include <sys/sysctl.h>
#include <sys/uio.h>
#include <sys/wait.h>

#include <atf-c.h>
#include <errno.h>
#include <fcntl.h>
#include <jail.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <libdq.h>

#include "dqt.h"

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
static int __unused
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

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, jt1_supervised_created);
	ATF_TP_ADD_TC(tp, jt2_supervised_fixed);
	ATF_TP_ADD_TC(tp, jt3_supervised_closed);
	ATF_TP_ADD_TC(tp, jt4_supervised_children);
	ATF_TP_ADD_TC(tp, jt5_unsupervised_unchanged);
	ATF_TP_ADD_TC(tp, jt6_counter_equals_probes);
	return (atf_no_error());
}
