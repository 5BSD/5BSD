/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * A guard killed during execs and started again (mapped-state-library.md
 * rev 1 15.3, G1): the guard core (guard.c, policy.c, store.c) runs in a
 * child of the test with its store in the work directory; another child
 * runs restart_execs execs (1000 by default, the test variable
 * "restart_execs") of the image, which the configuration declares
 * required for a Broker that never registers, so the guard denies each
 * (EACCES).  After a tenth of them the guard is killed with SIGKILL and a
 * new one started:
 *  - every exec completes or is denied, none fails otherwise and none
 *    hangs (a held exec ends by the kernel's deadline, rows 11-12 of
 *    capability-broker-rules.md 8.6; the test sets no timer of its own);
 *  - the new guard opens the store after an unclean stop without a rebuild
 *    and compiles nothing (EG_STORE_KEPT), and its first decisions are
 *    answered from the store (its lookup count).
 *
 * Binding a guard as root needs a test kernel with test access; elsewhere
 * the case skips with DEFERRED_KNOB_TIER.  It is the knob tier, not the
 * stack tier, because the guard has no SwitchBoard unit yet (BX-7b).
 */

#include <sys/param.h>
#include <sys/event.h>
#include <sys/procctl.h>
#include <sys/procdesc.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/wait.h>

#include <atf-c.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "guard.h"

#define	LABEL		"org.example.broker"

extern char **environ;

static void
require_knob_tier(void)
{
	size_t len;
	int v;

	len = sizeof(v);
	if (sysctlbyname("debug.dq.unverified_open", &v, &len, NULL, 0) != 0)
		atf_tc_skip("DEFERRED_KNOB_TIER: binding a guard as root needs "
		    "options DQ_TEST_OPEN (GENERIC-TEST, KERNEL_TIER=test)");
	if (v != 1)
		atf_tc_fail("test kernel without test access: set "
		    "debug.dq.unverified_open=\"1\"");
}

static void
write_file(const char *path, const char *text, mode_t mode)
{
	int fd;

	fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
	ATF_REQUIRE_MSG(fd != -1, "%s: %s", path, strerror(errno));
	ATF_REQUIRE_EQ((ssize_t)strlen(text), write(fd, text, strlen(text)));
	ATF_REQUIRE_EQ(0, fchown(fd, 0, 0));
	ATF_REQUIRE_EQ(0, fchmod(fd, mode));
	ATF_REQUIRE_EQ(0, close(fd));
}

static void
copy_image(const atf_tc_t *tc)
{
	char buf[8192], src[PATH_MAX];
	ssize_t n;
	int in, out;

	snprintf(src, sizeof(src), "%s/eg_image",
	    atf_tc_get_config_var(tc, "srcdir"));
	in = open(src, O_RDONLY);
	ATF_REQUIRE_MSG(in != -1, "%s: %s", src, strerror(errno));
	out = open("eg_image", O_WRONLY | O_CREAT | O_TRUNC, 0755);
	ATF_REQUIRE(out != -1);
	while ((n = read(in, buf, sizeof(buf))) > 0)
		ATF_REQUIRE_EQ(n, write(out, buf, (size_t)n));
	ATF_REQUIRE_EQ(0, n);
	ATF_REQUIRE_EQ(0, fchmod(out, 0755));
	(void)close(in);
	(void)close(out);
}

/*
 * The image as a grandchild (the guard's own children are exempt; this
 * process is not the guard's): its exec errno, 0 when it ran; -1 when the
 * run itself failed.  No ATF calls: it runs in the exec child too.
 */
static int
exec_once(void)
{
	char *argv[] = { __DECONST(char *, "./eg_image"), NULL };
	int err[2], e, status;
	pid_t mid, pid;
	ssize_t n;

	if (pipe2(err, O_CLOEXEC) != 0)
		return (-1);
	mid = fork();
	if (mid == -1)
		return (-1);
	if (mid == 0) {
		pid = fork();
		if (pid != 0)
			_exit(pid == -1 ? 125 : 0);
		(void)close(err[0]);
		if (freopen("/dev/null", "w", stdout) == NULL)
			_exit(125);
		execve(argv[0], argv, environ);
		e = errno;
		(void)write(err[1], &e, sizeof(e));
		_exit(126);
	}
	(void)close(err[1]);
	if (waitpid(mid, &status, 0) != mid)
		return (-1);
	e = 0;
	n = read(err[0], &e, sizeof(e));
	(void)close(err[0]);
	if (n != 0 && n != sizeof(e))
		return (-1);
	/* The grandchild, reparented to this reaper. */
	if (wait(&status) == -1)
		return (-1);
	return (e);
}

/* What a guard child reports first: its store's state at start. */
struct start_report {
	int	error;		/* errno of a failed step, or 0 */
	int	what;		/* EG_STORE_* of eg_store_sync_config */
	int	rebuilt;	/* the open rebuilt the store */
};

/*
 * The guard child: the configuration, the store in "store", the guard;
 * then one report, and on each 'l' from cmd its store's lookup count; it
 * stops cleanly at the end of cmd (or is killed).
 */
static void
guard_child(int report, int cmd)
{
	uint8_t m[EG_STORE_MANIFEST_LEN];
	struct start_report r;
	struct eg_config *cfg;
	struct eg_store *st;
	struct eg_guard *g;
	uint64_t n;
	char err[256], c;
	int dfd, nworkers;

	memset(&r, 0, sizeof(r));
	if ((r.error = eg_config_load("execguard.ucl", "base", "local", &cfg,
	    err, sizeof(err))) != 0 ||
	    (r.error = eg_guard_workers(cfg, &nworkers)) != 0)
		goto report;
	dfd = open("store", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (dfd == -1) {
		r.error = errno;
		goto report;
	}
	r.error = eg_store_open(dfd, (uint32_t)nworkers + 1, 0, &st);
	(void)close(dfd);
	if (r.error != 0)
		goto report;
	r.rebuilt = eg_store_rebuilt(st);
	eg_store_manifest(cfg, NULL, m);
	if ((r.error = eg_store_sync_config(st, cfg, m, &r.what)) != 0)
		goto report;
	r.error = eg_guard_start_store(cfg, st, &g);
report:
	if (write(report, &r, sizeof(r)) != sizeof(r) || r.error != 0)
		_exit(1);
	while (read(cmd, &c, 1) == 1) {
		n = eg_store_lookups(eg_guard_store(g));
		if (write(report, &n, sizeof(n)) != sizeof(n))
			_exit(1);
	}
	_exit(eg_guard_stop(g) != 0 ? 2 : 0);
}

struct guard {
	pid_t	pid;
	int	pd;
	int	report;
	int	cmd;
};

static void
guard_spawn(struct guard *gd, struct start_report *r)
{
	int rp[2], cp[2];

	ATF_REQUIRE(pipe(rp) == 0 && pipe(cp) == 0);
	gd->pid = pdfork(&gd->pd, 0);
	ATF_REQUIRE(gd->pid != -1);
	if (gd->pid == 0) {
		(void)close(rp[0]);
		(void)close(cp[1]);
		guard_child(rp[1], cp[0]);
	}
	(void)close(rp[1]);
	(void)close(cp[0]);
	gd->report = rp[0];
	gd->cmd = cp[1];
	ATF_REQUIRE_EQ_MSG((ssize_t)sizeof(*r), read(gd->report, r,
	    sizeof(*r)), "the guard child ended before its report");
	ATF_REQUIRE_EQ_MSG(0, r->error, "guard child: %s",
	    strerror(r->error));
}

static uint64_t
guard_lookups(struct guard *gd)
{
	uint64_t n;

	ATF_REQUIRE_EQ(1, write(gd->cmd, "l", 1));
	ATF_REQUIRE_EQ((ssize_t)sizeof(n), read(gd->report, &n, sizeof(n)));
	return (n);
}

/* The process ended (EVFILT_PROCDESC); its wait status. */
static int
pd_wait(int pd)
{
	struct kevent ev;
	int kq;

	kq = kqueue();
	ATF_REQUIRE(kq != -1);
	EV_SET(&ev, pd, EVFILT_PROCDESC, EV_ADD, NOTE_EXIT, 0, NULL);
	ATF_REQUIRE_EQ(1, kevent(kq, &ev, 1, &ev, 1, NULL));
	(void)close(kq);
	return ((int)ev.data);
}

ATF_TC(kill_during_execs);
ATF_TC_HEAD(kill_during_execs, tc)
{
	atf_tc_set_md_var(tc, "descr", "a guard killed with SIGKILL during "
	    "execs: every exec completes or is denied, none hangs; the "
	    "restarted guard keeps the stored tables (no compile, no "
	    "rebuild) and answers from the store");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(kill_during_execs, tc)
{
	char decl[PATH_MAX + 128], dir[PATH_MAX], c;
	struct start_report r;
	struct guard gd;
	unsigned long execs, i, ok, denied;
	pid_t ex;
	int prog[2], status, e;

	require_knob_tier();
	execs = strtoul(atf_tc_get_config_var_wd(tc, "restart_execs", "1000"),
	    NULL, 10);
	ATF_REQUIRE(execs >= 10);
	ATF_REQUIRE(realpath(".", dir) != NULL);
	ATF_REQUIRE_EQ(0, chmod(".", 0755));
	copy_image(tc);
	(void)mkdir("base", 0755);
	(void)mkdir("local", 0755);
	(void)mkdir("store", 0700);
	write_file("execguard.ucl", "consult = \"never\";\n"
	    "brokers { \"" LABEL "\" { priority = 1; } }\n", 0644);
	snprintf(decl, sizeof(decl), "program \"%s/eg_image\" { broker = "
	    "\"required\"; broker_label = \"" LABEL "\"; }\n", dir);
	write_file("base/req.ucl", decl, 0644);
	if (procctl(P_PID, getpid(), PROC_REAP_ACQUIRE, NULL) != 0)
		ATF_REQUIRE_EQ(EBUSY, errno);

	/* The first guard compiles its store. */
	guard_spawn(&gd, &r);
	ATF_CHECK_EQ(EG_STORE_COMPILED, r.what & EG_STORE_COMPILED);

	/* The execs: one byte each, '0' ran, 'A' denied, 'X' anything else. */
	ATF_REQUIRE_EQ(0, pipe(prog));
	ex = fork();
	ATF_REQUIRE(ex != -1);
	if (ex == 0) {
		(void)close(prog[0]);
		(void)close(gd.report);
		(void)close(gd.cmd);
		(void)close(gd.pd);
		if (procctl(P_PID, getpid(), PROC_REAP_ACQUIRE, NULL) != 0)
			_exit(2);
		for (i = 0; i < execs; i++) {
			e = exec_once();
			c = e == 0 ? '0' : e == EACCES ? 'A' : 'X';
			if (write(prog[1], &c, 1) != 1 || c == 'X')
				_exit(1);
		}
		_exit(0);
	}
	(void)close(prog[1]);
	ok = denied = 0;
	for (i = 0; i < execs; i++) {
		ATF_REQUIRE_EQ_MSG(1, read(prog[0], &c, 1), "the exec child "
		    "ended after %lu execs", i);
		ATF_REQUIRE_MSG(c != 'X', "exec %lu failed otherwise than "
		    "denied", i);
		if (c == '0')
			ok++;
		else
			denied++;
		if (i + 1 == execs / 10) {
			/* Killed during the execs, then started again. */
			ATF_REQUIRE_EQ(0, pdkill(gd.pd, SIGKILL));
			status = pd_wait(gd.pd);
			ATF_REQUIRE(WIFSIGNALED(status) &&
			    WTERMSIG(status) == SIGKILL);
			(void)close(gd.pd);
			(void)close(gd.report);
			(void)close(gd.cmd);
			guard_spawn(&gd, &r);
			ATF_CHECK_MSG(!r.rebuilt, "the store was rebuilt after "
			    "one unclean stop");
			ATF_CHECK_EQ_MSG(EG_STORE_KEPT, r.what, "the restarted "
			    "guard compiled (what %#x)", r.what);
		}
	}
	ATF_REQUIRE_EQ(ex, waitpid(ex, &status, 0));
	ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "exec child: status %#x", status);
	printf("%lu execs: %lu ran, %lu denied\n", execs, ok, denied);
	/* The restarted guard denied what it decided, from the store. */
	ATF_CHECK_EQ(EACCES, exec_once());
	ATF_CHECK_MSG(guard_lookups(&gd) >= 1, "the restarted guard decided "
	    "nothing from its store");
	(void)close(gd.cmd);
	status = pd_wait(gd.pd);
	ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "restarted guard: status %#x", status);
	(void)close(gd.pd);
	(void)close(gd.report);
	(void)close(prog[0]);
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, kill_during_execs);
	return (atf_no_error());
}
