/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * The core file of an attached process (C18, unix-illusion rev 8 9.1,
 * D202, DQ_ROP_COREDUMP).  Before C18 an attached process dumped no core
 * (D153).  Its core file's expanded name is now consulted inside the
 * vnode dumper's open, a kernel-origin lookup (class 3): PASS from a real
 * start writes it there, REAL (an absolute path) writes it where the
 * controller says, an errno or the kernel deadline writes none.  The
 * checks before it are unchanged: RLIMIT_CORE 0 and a set-id process
 * (kern.sugid_coredump 0) post no event.  SIGKILL ends a held consult.
 *
 * The supervisor is the test's own thread; the requester an attached
 * child that calls abort(3).  kern.corefile is set to a name in the work
 * directory and restored by each case's cleanup.
 */

#include <sys/param.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/wait.h>

#include <atf-c.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "dqt.h"
#include "dqt_tree.h"

#define	CORE_SAVE	"dq_core.saved"
#define	KDEADLINE	"kern.dq.kernel_deadline_ms"
#define	NOBODY		65534

/* Save kern.corefile and kern.sugid_coredump (the cleanup restores them). */
static void
core_setup(void)
{
	char corefile[MAXPATHLEN];
	size_t len;
	int v, sugid;
	FILE *f;

	len = sizeof(v);
	if (sysctlbyname("kern.coredump", &v, &len, NULL, 0) == 0 && v == 0)
		atf_tc_skip("kern.coredump is 0");
	len = sizeof(v);
	if (sysctlbyname("kern.compress_user_cores", &v, &len, NULL, 0) ==
	    0 && v != 0)
		atf_tc_skip("kern.compress_user_cores is set");
	len = sizeof(corefile);
	ATF_REQUIRE(sysctlbyname("kern.corefile", corefile, &len, NULL,
	    0) == 0);
	len = sizeof(sugid);
	ATF_REQUIRE(sysctlbyname("kern.sugid_coredump", &sugid, &len, NULL,
	    0) == 0);
	f = fopen(CORE_SAVE, "w");
	ATF_REQUIRE(f != NULL);
	fprintf(f, "%d\n%s\n", sugid, corefile);
	ATF_REQUIRE(fclose(f) == 0);
	v = 0;
	ATF_REQUIRE(sysctlbyname("kern.sugid_coredump", NULL, NULL, &v,
	    sizeof(v)) == 0);
}

static void
core_restore(void)
{
	char corefile[MAXPATHLEN];
	int sugid;
	FILE *f;

	f = fopen(CORE_SAVE, "r");
	if (f == NULL)
		return;
	if (fscanf(f, "%d\n", &sugid) == 1 &&
	    fgets(corefile, sizeof(corefile), f) != NULL) {
		corefile[strcspn(corefile, "\n")] = '\0';
		(void)sysctlbyname("kern.corefile", NULL, NULL, corefile,
		    strlen(corefile) + 1);
		(void)sysctlbyname("kern.sugid_coredump", NULL, NULL, &sugid,
		    sizeof(sugid));
	}
	fclose(f);
}

static void
set_corefile(const char *pattern)
{

	ATF_REQUIRE_MSG(sysctlbyname("kern.corefile", NULL, NULL, pattern,
	    strlen(pattern) + 1) == 0, "kern.corefile: %s", strerror(errno));
}

/* What the requester does before it aborts. */
#define	C_RLIMIT0	0x1	/* RLIMIT_CORE 0 */
#define	C_SUGID		0x2	/* setuid(nobody): P_SUGID */

struct cres {
	int	err;
};

static void
p_abort(void *arg, void *result)
{
	struct cres *r = result;
	struct rlimit rl;
	int how;

	how = *(int *)arg;
	rl.rlim_cur = rl.rlim_max = (how & C_RLIMIT0) != 0 ? 0 : RLIM_INFINITY;
	r->err = DQT_ERRNO_OF(setrlimit(RLIMIT_CORE, &rl));
	if ((how & C_SUGID) != 0 && setuid(NOBODY) != 0)
		r->err = errno;
	(void)signal(SIGABRT, SIG_DFL);
	abort();
}

/* The supervisor: how each COREDUMP event is answered. */
#define	A_PASS		1
#define	A_REAL		2
#define	A_ERRNO		3
#define	A_HOLD		4	/* never answered */
#define	A_RELATIVE	5	/* a relative REAL, refused, then PASS */
#define	A_REAL_MAP	6	/* REAL: the name with "/c." made "/r." (%I) */

struct sv {
	struct dqt_ctl	 c;
	int		 answer;
	const char	*real;
	int		 ncore;		/* COREDUMP events */
	int		 relative_err;	/* errno of the refused relative REAL */
	uint64_t	 held;		/* the held event's id */
	uint32_t	 accept;
	uint32_t	 errset;
	char		 path[PATH_MAX];
	int		 pd;		/* the requester, for A_HOLD's kill */
	bool		 killed;
};

static void
sv_event(const struct dq_event *ev, void *arg)
{
	struct sv *x = arg;
	const struct dq_resolve_body *rb;
	const char *path;

	if (ev->de_op != DQ_OP_RESOLVE) {
		if (ev->de_id != 0)
			(void)dq_reply(x->c.q, ev->de_id, EIO, NULL, 0);
		return;
	}
	if (dq_event_resolve(ev, &rb, &path, NULL, NULL, NULL) != 0) {
		(void)dq_reply_resolve_errno(x->c.q, ev->de_id, EIO);
		return;
	}
	if (rb->drs_op != DQ_ROP_COREDUMP) {
		(void)dq_reply_resolve_pass(x->c.q, ev->de_id);
		return;
	}
	x->ncore++;
	x->accept = rb->drs_accept;
	x->errset = rb->drs_errset;
	strlcpy(x->path, path, sizeof(x->path));
	switch (x->answer) {
	case A_PASS:
		(void)dq_reply_resolve_pass(x->c.q, ev->de_id);
		break;
	case A_REAL:
		ATF_CHECK_EQ_MSG(0, dq_reply_resolve_real(x->c.q, ev->de_id,
		    x->real), "REAL %s: %s", x->real, strerror(errno));
		break;
	case A_REAL_MAP: {
		char mapped[PATH_MAX], *c;

		strlcpy(mapped, path, sizeof(mapped));
		c = strstr(mapped, "/c.");
		if (c != NULL)
			c[1] = 'r';
		ATF_CHECK_EQ_MSG(0, dq_reply_resolve_real(x->c.q, ev->de_id,
		    mapped), "REAL %s: %s", mapped, strerror(errno));
		break;
	}
	case A_ERRNO:
		(void)dq_reply_resolve_errno(x->c.q, ev->de_id, EACCES);
		break;
	case A_RELATIVE:
		x->relative_err = dq_reply_resolve_real(x->c.q, ev->de_id,
		    "relative/core") == 0 ? 0 : errno;
		(void)dq_reply_resolve_pass(x->c.q, ev->de_id);
		break;
	case A_HOLD:
		x->held = ev->de_id;
		/* SIGKILL ends the dumping thread's wait (dq_wait_abandon). */
		if (!x->killed && pdkill(x->pd, SIGKILL) == 0)
			x->killed = true;
		break;
	}
}

/* Run the requester to its end; its wait status. */
static int
sv_run(struct sv *x, int how)
{
	struct dqt_achild ch;
	struct cres r;
	int error;

	dqt_attach_spawn(&x->c, &ch, p_abort, &how);
	x->pd = ch.pd;
	error = dqt_serve_until(x->c.q, ch.pd, NULL, sv_event, x, 60000);
	ATF_REQUIRE_EQ_MSG(0, error, "serving the queue: %s", strerror(error));
	return (dqt_attach_wait(&ch, &r, sizeof(r)));
}

static void
sv_init(struct sv *x, int answer)
{

	dqt_require_plane();
	memset(x, 0, sizeof(*x));
	dqt_init_manual(&x->c);
	x->answer = answer;
	x->pd = -1;
	core_setup();
	ATF_REQUIRE(mkdir("cores", 0777) == 0);
}

/* kern.corefile: <work>/cores/<name> */
static void
corefile_in(const char *name, char *out, size_t len)
{
	char cwd[PATH_MAX];

	ATF_REQUIRE(getcwd(cwd, sizeof(cwd)) != NULL);
	snprintf(out, len, "%s/cores/%s", cwd, name);
	set_corefile(out);
}

#define	CORE_TC(name)							\
	ATF_TC_WITH_CLEANUP(name);					\
	ATF_TC_HEAD(name, tc)						\
	{								\
		atf_tc_set_md_var(tc, "require.user", "root");		\
		atf_tc_set_md_var(tc, "timeout", "120");		\
	}								\
	ATF_TC_CLEANUP(name, tc)					\
	{								\
		core_restore();						\
		(void)dqt_sysctl_restore(KDEADLINE);			\
		(void)dqt_sysctl_restore("debug.ncores");		\
	}

/*
 * core_pass: the name is posted (class 3, errset DQ_ES_COREDUMP, PASS
 * and REAL accepted from a real start) and a PASS writes the core there.
 */
CORE_TC(core_pass);
ATF_TC_BODY(core_pass, tc)
{
	struct sv x;
	struct stat st;
	char name[PATH_MAX];
	int status;

	sv_init(&x, A_PASS);
	corefile_in("pass.core", name, sizeof(name));
	status = sv_run(&x, 0);
	ATF_CHECK_MSG(WIFSIGNALED(status) && WCOREDUMP(status), "status %#x",
	    status);
	ATF_CHECK_EQ(1, x.ncore);
	ATF_CHECK_STREQ(name, x.path);
	ATF_CHECK_EQ(DQ_ES_COREDUMP, x.errset);
	ATF_CHECK_EQ(DQ_RACCEPT(DQ_RESOLVE_PASS) |
	    DQ_RACCEPT(DQ_RESOLVE_REAL), x.accept);
	ATF_CHECK_MSG(stat(name, &st) == 0 && st.st_size > 0, "%s: %s", name,
	    strerror(errno));
	dqt_fini(&x.c);
}

/* core_real: REAL writes the core at the controller's path, not the name. */
CORE_TC(core_real);
ATF_TC_BODY(core_real, tc)
{
	struct sv x;
	struct stat st;
	char name[PATH_MAX], real[PATH_MAX], cwd[PATH_MAX];
	int status;

	sv_init(&x, A_REAL);
	corefile_in("asked.core", name, sizeof(name));
	ATF_REQUIRE(getcwd(cwd, sizeof(cwd)) != NULL);
	snprintf(real, sizeof(real), "%s/cores/chosen.core", cwd);
	x.real = real;
	status = sv_run(&x, 0);
	ATF_CHECK_MSG(WIFSIGNALED(status) && WCOREDUMP(status), "status %#x",
	    status);
	ATF_CHECK_EQ(1, x.ncore);
	ATF_CHECK_MSG(stat(real, &st) == 0 && st.st_size > 0, "%s: %s", real,
	    strerror(errno));
	ATF_CHECK_ERRNO(ENOENT, stat(name, &st) == -1);
	dqt_fini(&x.c);
}

/* core_errno: an errno answer writes no core. */
CORE_TC(core_errno);
ATF_TC_BODY(core_errno, tc)
{
	struct sv x;
	struct stat st;
	char name[PATH_MAX];
	int status;

	sv_init(&x, A_ERRNO);
	corefile_in("refused.core", name, sizeof(name));
	status = sv_run(&x, 0);
	ATF_CHECK_MSG(WIFSIGNALED(status) && WTERMSIG(status) == SIGABRT &&
	    !WCOREDUMP(status), "status %#x", status);
	ATF_CHECK_EQ(1, x.ncore);
	ATF_CHECK_ERRNO(ENOENT, stat(name, &st) == -1);
	dqt_fini(&x.c);
}

/*
 * core_deadline: an event never answered ends at kern.dq.kernel_deadline_ms
 * (set to 500 ms here) and writes no core.
 */
CORE_TC(core_deadline);
ATF_TC_BODY(core_deadline, tc)
{
	struct sv x;
	struct stat st;
	char name[PATH_MAX];
	int status;

	sv_init(&x, A_HOLD);
	x.killed = true;	/* hold without killing: the deadline ends it */
	dqt_sysctl_save_set_int(KDEADLINE, 500);
	corefile_in("late.core", name, sizeof(name));
	status = sv_run(&x, 0);
	(void)dqt_sysctl_restore(KDEADLINE);
	ATF_CHECK_MSG(WIFSIGNALED(status) && WTERMSIG(status) == SIGABRT &&
	    !WCOREDUMP(status), "status %#x", status);
	ATF_CHECK_EQ(1, x.ncore);
	ATF_CHECK_ERRNO(ENOENT, stat(name, &st) == -1);
	/* The event ended with its deadline: nothing to answer. */
	ATF_CHECK_ERRNO(ESRCH, dq_reply_resolve_pass(x.c.q, x.held) == -1);
	dqt_fini(&x.c);
}

/* core_rlimit_zero: RLIMIT_CORE 0 is decided first: no event, no core. */
CORE_TC(core_rlimit_zero);
ATF_TC_BODY(core_rlimit_zero, tc)
{
	struct sv x;
	struct stat st;
	char name[PATH_MAX];
	int status;

	sv_init(&x, A_PASS);
	corefile_in("nolimit.core", name, sizeof(name));
	status = sv_run(&x, C_RLIMIT0);
	ATF_CHECK_MSG(WIFSIGNALED(status) && !WCOREDUMP(status), "status %#x",
	    status);
	ATF_CHECK_EQ(0, x.ncore);
	ATF_CHECK_ERRNO(ENOENT, stat(name, &st) == -1);
	dqt_fini(&x.c);
}

/*
 * core_sugid: a process that changed its uid (P_SUGID) dumps nothing
 * with kern.sugid_coredump 0, decided before the consult: no event.
 */
CORE_TC(core_sugid);
ATF_TC_BODY(core_sugid, tc)
{
	struct sv x;
	struct stat st;
	char name[PATH_MAX];
	int status;

	sv_init(&x, A_PASS);
	corefile_in("sugid.core", name, sizeof(name));
	status = sv_run(&x, C_SUGID);
	ATF_CHECK_MSG(WIFSIGNALED(status) && !WCOREDUMP(status), "status %#x",
	    status);
	ATF_CHECK_EQ(0, x.ncore);
	ATF_CHECK_ERRNO(ENOENT, stat(name, &st) == -1);
	dqt_fini(&x.c);
}

/*
 * core_hostile_relative_real: a relative REAL is refused (EINVAL, the
 * event stays in flight); the PASS that follows writes the core.
 */
CORE_TC(core_hostile_relative_real);
ATF_TC_BODY(core_hostile_relative_real, tc)
{
	struct sv x;
	struct stat st;
	char name[PATH_MAX];
	int status;

	sv_init(&x, A_RELATIVE);
	corefile_in("relative.core", name, sizeof(name));
	status = sv_run(&x, 0);
	ATF_CHECK_EQ(EINVAL, x.relative_err);
	ATF_CHECK_MSG(WIFSIGNALED(status) && WCOREDUMP(status), "status %#x",
	    status);
	ATF_CHECK_MSG(stat(name, &st) == 0, "%s: %s", name, strerror(errno));
	dqt_fini(&x.c);
}

/*
 * core_kill_during_consult: SIGKILL sent while the consult is held ends
 * the dump at once (the deadline is 60 s): killed, no core, and the event
 * is gone.
 */
CORE_TC(core_kill_during_consult);
ATF_TC_BODY(core_kill_during_consult, tc)
{
	struct sv x;
	struct stat st;
	char name[PATH_MAX];
	int status;

	sv_init(&x, A_HOLD);
	dqt_sysctl_save_set_int(KDEADLINE, 60000);
	corefile_in("killed.core", name, sizeof(name));
	status = sv_run(&x, 0);
	(void)dqt_sysctl_restore(KDEADLINE);
	ATF_CHECK(x.killed);
	ATF_CHECK_MSG(WIFSIGNALED(status) && !WCOREDUMP(status), "status %#x",
	    status);
	ATF_CHECK_EQ(1, x.ncore);
	ATF_CHECK_ERRNO(ENOENT, stat(name, &st) == -1);
	ATF_CHECK_ERRNO(ESRCH, dq_reply_resolve_pass(x.c.q, x.held) == -1);
	dqt_fini(&x.c);
}

/*
 * core_served_root: a process whose root and cwd are served dumps to a
 * relative name: the consult starts at its served cwd and dq_serve_tree
 * answers REAL of the backing name, so the core lands in the backing tree
 * as chroot(8) would put it.  Before C18 no core.
 */
static void
c_abort(void *arg __unused, void *out __unused)
{
	struct rlimit rl;

	rl.rlim_cur = rl.rlim_max = RLIM_INFINITY;
	(void)setrlimit(RLIMIT_CORE, &rl);
	(void)signal(SIGABRT, SIG_DFL);
	abort();
}

CORE_TC(core_served_root);
ATF_TC_BODY(core_served_root, tc)
{
	struct dqt_tree s;
	struct stat st;
	char p[PATH_MAX];
	int status, out;

	core_setup();
	set_corefile("tree.core");
	dqt_tree_make("t");
	ATF_REQUIRE(chmod("t", 0777) == 0);
	dqt_tree_start(&s, "t", DQ_TREE_F_ROOT | DQ_TREE_F_WRITE);
	status = dqt_tree_child(&s, s.sroot, s.sroot, c_abort, NULL, &out,
	    sizeof(out));
	ATF_CHECK_MSG(WIFSIGNALED(status) && WCOREDUMP(status), "status %#x",
	    status);
	snprintf(p, sizeof(p), "%s/tree.core", s.backing);
	ATF_CHECK_MSG(stat(p, &st) == 0 && st.st_size > 0, "%s: %s", p,
	    strerror(errno));
	dqt_tree_stop(&s);
}

/* A file with text and an mtime, as root. */
static void
core_file(const char *path, const char *text, time_t mtime)
{
	struct timeval tv[2];
	int fd;

	fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
	ATF_REQUIRE_MSG(fd != -1, "%s: %s", path, strerror(errno));
	ATF_REQUIRE_EQ((ssize_t)strlen(text), write(fd, text, strlen(text)));
	ATF_REQUIRE_EQ(0, close(fd));
	tv[0].tv_sec = tv[1].tv_sec = mtime;
	tv[0].tv_usec = tv[1].tv_usec = 0;
	ATF_REQUIRE_EQ(0, utimes(path, tv));
}

/* Whether path now holds an ELF core (its first bytes). */
static bool
core_is_elf(const char *path)
{
	char b[4];
	int fd;
	bool elf;

	fd = open(path, O_RDONLY);
	if (fd == -1)
		return (false);
	elf = read(fd, b, sizeof(b)) == 4 && memcmp(b, "\177ELF", 4) == 0;
	(void)close(fd);
	return (elf);
}

/*
 * core_index_real (C18 review 1 L5): with %I every index name is
 * consulted, and REAL answers each with its own file.  debug.ncores is 2;
 * the controller maps cores/c.N.core to cores/r.N.core, both of which
 * exist, r.0 the older.  The core goes over r.0 (upstream's oldest-file
 * rule, applied to the files the answers named); r.1 and the asked names
 * are untouched.  The devctl note and audit record naming r.0 (L2) are
 * not observed here.
 */
CORE_TC(core_index_real);
ATF_TC_BODY(core_index_real, tc)
{
	struct sv x;
	struct stat st;
	char name[PATH_MAX], cwd[PATH_MAX], r0[PATH_MAX], r1[PATH_MAX];
	char buf[8];
	int fd, status;
	ssize_t n;

	sv_init(&x, A_REAL_MAP);
	dqt_sysctl_save_set_int("debug.ncores", 2);
	ATF_REQUIRE(getcwd(cwd, sizeof(cwd)) != NULL);
	snprintf(r0, sizeof(r0), "%s/cores/r.0.core", cwd);
	snprintf(r1, sizeof(r1), "%s/cores/r.1.core", cwd);
	core_file(r0, "R0", 1000000000);
	core_file(r1, "R1", 2000000000);
	corefile_in("c.%I.core", name, sizeof(name));
	status = sv_run(&x, 0);
	(void)dqt_sysctl_restore("debug.ncores");
	ATF_CHECK_MSG(WIFSIGNALED(status) && WCOREDUMP(status), "status %#x",
	    status);
	ATF_CHECK_EQ_MSG(2, x.ncore, "%d COREDUMP events for two %%I names",
	    x.ncore);
	ATF_CHECK_MSG(core_is_elf(r0), "%s holds no core", r0);
	fd = open(r1, O_RDONLY);
	ATF_REQUIRE(fd != -1);
	n = read(fd, buf, sizeof(buf) - 1);
	(void)close(fd);
	ATF_REQUIRE(n >= 0);
	buf[n] = '\0';
	ATF_CHECK_STREQ("R1", buf);
	snprintf(name, sizeof(name), "%s/cores/c.0.core", cwd);
	ATF_CHECK_ERRNO(ENOENT, stat(name, &st) == -1);
	snprintf(name, sizeof(name), "%s/cores/c.1.core", cwd);
	ATF_CHECK_ERRNO(ENOENT, stat(name, &st) == -1);
	dqt_fini(&x.c);
}

/*
 * core_real_existing_* (C18 review 1 L1, L5): a REAL answer naming an
 * existing file keeps upstream's checks on it after the rewrite: a
 * single-linked file the process owns is overwritten with the core
 * (_own); a file with two links (_linked) or owned by another user
 * (_other) gets no core and is untouched (EFAULT inside the dumper).
 */
#define	EX_OWN		0
#define	EX_LINKED	1
#define	EX_OTHER	2

static void
core_real_existing(int how)
{
	struct sv x;
	char name[PATH_MAX], cwd[PATH_MAX], real[PATH_MAX], link2[PATH_MAX];
	char buf[16];
	int fd, status;
	ssize_t n;

	sv_init(&x, A_REAL);
	ATF_REQUIRE(getcwd(cwd, sizeof(cwd)) != NULL);
	snprintf(real, sizeof(real), "%s/cores/existing.core", cwd);
	core_file(real, "EXISTING", 1000000000);
	if (how == EX_LINKED) {
		snprintf(link2, sizeof(link2), "%s/cores/existing.link", cwd);
		ATF_REQUIRE_EQ(0, link(real, link2));
	}
	if (how == EX_OTHER)
		ATF_REQUIRE_EQ(0, chown(real, NOBODY, NOBODY));
	x.real = real;
	corefile_in("asked.core", name, sizeof(name));
	status = sv_run(&x, 0);
	ATF_CHECK_EQ_MSG(1, x.ncore, "%d COREDUMP events", x.ncore);
	if (how == EX_OWN) {
		ATF_CHECK_MSG(WIFSIGNALED(status) && WCOREDUMP(status),
		    "status %#x", status);
		ATF_CHECK_MSG(core_is_elf(real), "%s holds no core", real);
	} else {
		ATF_CHECK_MSG(WIFSIGNALED(status) && !WCOREDUMP(status),
		    "status %#x", status);
		fd = open(real, O_RDONLY);
		ATF_REQUIRE(fd != -1);
		n = read(fd, buf, sizeof(buf) - 1);
		(void)close(fd);
		ATF_REQUIRE(n >= 0);
		buf[n] = '\0';
		ATF_CHECK_STREQ_MSG("EXISTING", buf, "%s was written", real);
	}
	dqt_fini(&x.c);
}

CORE_TC(core_real_existing_own);
ATF_TC_BODY(core_real_existing_own, tc)
{

	core_real_existing(EX_OWN);
}

CORE_TC(core_real_existing_linked);
ATF_TC_BODY(core_real_existing_linked, tc)
{

	core_real_existing(EX_LINKED);
}

CORE_TC(core_real_existing_other);
ATF_TC_BODY(core_real_existing_other, tc)
{

	core_real_existing(EX_OTHER);
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, core_pass);
	ATF_TP_ADD_TC(tp, core_real);
	ATF_TP_ADD_TC(tp, core_errno);
	ATF_TP_ADD_TC(tp, core_deadline);
	ATF_TP_ADD_TC(tp, core_rlimit_zero);
	ATF_TP_ADD_TC(tp, core_sugid);
	ATF_TP_ADD_TC(tp, core_hostile_relative_real);
	ATF_TP_ADD_TC(tp, core_kill_during_consult);
	ATF_TP_ADD_TC(tp, core_served_root);
	ATF_TP_ADD_TC(tp, core_index_real);
	ATF_TP_ADD_TC(tp, core_real_existing_own);
	ATF_TP_ADD_TC(tp, core_real_existing_linked);
	ATF_TP_ADD_TC(tp, core_real_existing_other);
	return (atf_no_error());
}
