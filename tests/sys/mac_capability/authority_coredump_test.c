/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * The core of a process that is set-id only because its exec installed a
 * software authority, with every id unchanged (p_cap_authsetid).  Such a
 * process stays under kern.sugid_coredump, as real setuid and setgid
 * programs do, unless it opts in to its own core with procctl(2)
 * PROC_GRANTCORE_CTL, which SwitchBoard does as the service manager.  The
 * opt-in is the process's own: no other process may enable it, a process
 * whose ids changed may not, fork does not pass it on, exec and any id
 * change clear it, and PROC_TRACE_CTL_DISABLE and a capprotect CP_SF_CORE
 * shield still refuse the core.  kern.authority_coredump (a root Core-role
 * exemption without an opt-in) is gone.
 *
 * Core-role cases hand the role on as PID 1's chain does: the child marks
 * itself excluded with the test kernel's
 * debug.mac_capability.test_issuer_exclude_self, then execs the image its
 * Core-role grant pins.  The authority comes from a test issuer, so these
 * cases run on the stack tier (GENERIC-TEST booted with
 * kern.mac_capability.test_issuer=1) and skip elsewhere with
 * DEFERRED_STACK_TIER.  Each case sets kern.sugid_coredump to 0 and puts
 * it back in its cleanup.  A core is seen in the wait status (WCOREDUMP)
 * and as the file kern.corefile "%N.core" names in the helper's directory.
 *
 * authsetid_flag2_sign_bit_free pins where the set-id state lives: not in
 * p_flag2's sign bit (0x80000000), which ki_flag2, an int, would show as a
 * negative number (5bsd-issues 2026-11-28-p2-authsetid-takes-last-p-flag2-bit).
 */

#include <sys/param.h>
#include <sys/cap_authority.h>
#include <sys/proc.h>
#include <sys/procctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysctl.h>
#include <sys/wait.h>

#include <atf-c.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define	HELPER		"authcore_helper"
#define	HELPER_CORE	HELPER ".core"
#define	SAVED		"authcore.saved"
#define	NOBODY		65534

static int
sysctl_get(const char *name)
{
	int v;
	size_t len = sizeof(v);

	if (sysctlbyname(name, &v, &len, NULL, 0) != 0)
		return (-1);
	return (v);
}

/*
 * Save kern.sugid_coredump for the cleanup, then set it to 0.  The cleanup
 * runs in a new process, so the value goes through a file in the work
 * directory.
 */
static void
set_switches(void)
{
	FILE *f;
	char corefile[MAXPATHLEN];
	size_t len = sizeof(corefile);
	int zero = 0;

	ATF_REQUIRE_EQ_MSG(1, sysctl_get("kern.coredump"),
	    "kern.coredump must be 1");
	ATF_REQUIRE(sysctlbyname("kern.corefile", corefile, &len, NULL, 0) == 0);
	ATF_REQUIRE_STREQ_MSG("%N.core", corefile,
	    "kern.corefile must be the default %%N.core");
	f = fopen(SAVED, "w");
	ATF_REQUIRE(f != NULL);
	fprintf(f, "%d\n", sysctl_get("kern.sugid_coredump"));
	ATF_REQUIRE(fclose(f) == 0);
	ATF_REQUIRE_MSG(sysctlbyname("kern.sugid_coredump", NULL, NULL, &zero,
	    sizeof(zero)) == 0, "kern.sugid_coredump=0: %s", strerror(errno));
}

static void
restore_switches(void)
{
	FILE *f;
	int sugid;

	if ((f = fopen(SAVED, "r")) == NULL)
		return;
	if (fscanf(f, "%d", &sugid) == 1 && sugid >= 0)
		(void)sysctlbyname("kern.sugid_coredump", NULL, NULL, &sugid,
		    sizeof(sugid));
	fclose(f);
}

static int
require_issuer(void)
{
	int fd;

	if (sysctl_get("kern.mac_capability.test_issuer") != 1 ||
	    (fd = auth_issuer(0)) < 0)
		atf_tc_skip("DEFERRED_STACK_TIER: no test issuer: needs "
		    "GENERIC-TEST with kern.mac_capability.test_issuer=1, boot "
		    "not anchored (vm-provider.sh STACK_TIER=1)");
	return (fd);
}

/*
 * A launch grant (auth_grant(2)) pinned to the image open on image, with
 * the roles in flags (CAP_AUTH_ROLE_CORE for SwitchBoard's role, or 0) and
 * mode LG_SINGLE_USE or LG_REGISTERED.  A single-use grant reaches only
 * the next fork child (CAP_CLOFORK_ONCE): run_helper()'s, minted right
 * before it.
 */
static int
grant(int issuer, int image, uint32_t flags, uint32_t mode)
{
	struct launch_grant_spec spec;
	int token;

	memset(&spec, 0, sizeof(spec));
	spec.version = LAUNCH_GRANT_VERSION;
	spec.mode = mode;
	spec.role = flags;
	spec.nimages = 1;
	spec.image_fds[0] = image;
	token = auth_grant(issuer, &spec);
	ATF_REQUIRE_MSG(token >= 0, "auth_grant: %s", strerror(errno));
	return (token);
}

/*
 * A directory every user can enter and write, for the helper's core.  On a
 * disk file system: an image an authority pins (auth_grant(2)) must
 * support text pinning, which tmpfs does not (EOPNOTSUPP).
 */
static void
make_dir(char *dir, size_t len)
{

	strlcpy(dir, "/var/tmp/authcore.XXXXXX", len);
	ATF_REQUIRE(mkdtemp(dir) != NULL);
	ATF_REQUIRE(chmod(dir, 01777) == 0);
}

/* What the helper reported before it crashed. */
struct helper_state {
	int	sugid;		/* issetugid() */
	int	excluded;	/* 1: it ran base-excluded (the Core role) */
	int	negative;	/* 1: its ki_flag2 was negative */
};

/* How the child sets itself up before its exec of the helper. */
#define	RUN_EXCLUDE	0x01	/* mark itself excluded (PID 1's chain) */
#define	RUN_NOBODY	0x02	/* become user 65534 */
#define	RUN_PIPES	0x04	/* wait mode: helper_cmd on fd 3, helper_ack
				   on fd 4 */

/* The helper's ends of the wait mode's pipes (RUN_PIPES). */
static int helper_cmd = -1, helper_ack = -1;

/*
 * Start the helper at path in dir with mode (and self for optin-exec, the
 * image that exec runs).  With token >= 0 the child installs it first, so
 * its exec is authority-bearing.  Returns its pid.
 */
static pid_t
start_helper(int token, int how, const char *path, const char *dir,
    const char *mode, const char *self)
{
	pid_t pid;
	int cmd, ack, one = 1;

	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		if (token >= 0 && auth_install(token) != 0)
			_exit(3);
		if ((how & RUN_PIPES) != 0) {
			/* Above 4 first, so neither dup2() closes the other. */
			if ((cmd = fcntl(helper_cmd, F_DUPFD, 5)) == -1 ||
			    (ack = fcntl(helper_ack, F_DUPFD, 5)) == -1 ||
			    dup2(cmd, 3) == -1 || dup2(ack, 4) == -1)
				_exit(7);
		}
		if ((how & RUN_EXCLUDE) != 0 && sysctlbyname(
		    "debug.mac_capability.test_issuer_exclude_self", NULL,
		    NULL, &one, sizeof(one)) != 0)
			_exit(6);
		if ((how & RUN_NOBODY) != 0 && setuid(NOBODY) != 0)
			_exit(4);
		if (self != NULL)
			execl(path, HELPER, dir, mode, self, (char *)NULL);
		else
			execl(path, HELPER, dir, mode, (char *)NULL);
		_exit(5);
	}
	return (pid);
}

/*
 * Wait for the helper started by start_helper(); it must end on signal
 * sig.  Returns the wait status and the helper's report.
 */
static int
finish_helper(pid_t pid, const char *path, const char *dir, const char *mode,
    int sig, struct helper_state *st)
{
	char file[MAXPATHLEN];
	FILE *f;
	int status;

	ATF_REQUIRE_EQ(waitpid(pid, &status, 0), pid);
	printf("%s %s: status %#x\n", path, mode, status);
	ATF_REQUIRE_MSG(WIFSIGNALED(status) && WTERMSIG(status) == sig,
	    "the helper did not end on signal %d: status %#x", sig, status);
	snprintf(file, sizeof(file), "%s/sugid", dir);
	f = fopen(file, "r");
	ATF_REQUIRE_MSG(f != NULL, "%s: %s", file, strerror(errno));
	ATF_REQUIRE(fscanf(f, "%d %d %d", &st->sugid, &st->excluded,
	    &st->negative) == 3);
	fclose(f);
	return (status);
}

/* start_helper() and finish_helper() in one. */
static int
run_helper(int token, int how, const char *path, const char *dir,
    const char *mode, int sig, struct helper_state *st)
{

	return (finish_helper(start_helper(token, how, path, dir, mode, NULL),
	    path, dir, mode, sig, st));
}

/* The value the helper reported for key in dir/report. */
static int
report_get(const char *dir, const char *key)
{
	char file[MAXPATHLEN], k[32];
	FILE *f;
	int v, found = 0, value = 0;

	snprintf(file, sizeof(file), "%s/report", dir);
	f = fopen(file, "r");
	ATF_REQUIRE_MSG(f != NULL, "%s: %s", file, strerror(errno));
	while (fscanf(f, "%31s %d", k, &v) == 2)
		if (strcmp(k, key) == 0) {
			value = v;
			found = 1;
		}
	fclose(f);
	ATF_REQUIRE_MSG(found, "the helper did not report %s", key);
	printf("report %s %d\n", key, value);
	return (value);
}

static void
helper_path(const atf_tc_t *tc, char *buf, size_t len)
{

	snprintf(buf, len, "%s/%s", atf_tc_get_config_var(tc, "srcdir"),
	    HELPER);
}

/*
 * The exec ran set-id, base-excluded or not as asked; check the core both
 * ways.  A core that is wanted is owned by uid.
 */
static void
check_core(int status, const struct helper_state *st, int excluded,
    const char *dir, bool want, uid_t uid)
{
	char core[MAXPATHLEN];
	struct stat sb;
	bool file;

	ATF_REQUIRE_EQ_MSG(1, st->sugid,
	    "the exec was not set-id (issetugid %d): nothing was tested",
	    st->sugid);
	ATF_REQUIRE_EQ_MSG(excluded, st->excluded,
	    "the helper ran %sexcluded: nothing was tested",
	    st->excluded ? "" : "not ");
	snprintf(core, sizeof(core), "%s/%s", dir, HELPER_CORE);
	file = stat(core, &sb) == 0;
	if (!want) {
		ATF_CHECK_MSG(!WCOREDUMP(status), "a core was dumped");
		ATF_CHECK_MSG(!file, "%s exists (owner uid %d)", core,
		    file ? (int)sb.st_uid : -1);
		return;
	}
	ATF_CHECK_MSG(WCOREDUMP(status), "no core was dumped");
	ATF_REQUIRE_MSG(file, "%s: %s", core, strerror(errno));
	ATF_CHECK_EQ_MSG(0600, sb.st_mode & ALLPERMS, "core mode %o",
	    sb.st_mode & ALLPERMS);
	ATF_CHECK_EQ_MSG(uid, sb.st_uid, "core owned by uid %d", sb.st_uid);
}

/*
 * The authority-bearing exec of the helper by root in mode, with
 * kern.sugid_coredump=0: with the Core role (core_role) the child runs
 * excluded.  dir receives the helper's directory.
 */
static void
authority_case(const atf_tc_t *tc, bool core_role, const char *mode,
    bool want, char *dir, size_t dirlen)
{
	struct helper_state st;
	char path[MAXPATHLEN];
	int image, issuer, status, token;

	issuer = require_issuer();
	set_switches();
	helper_path(tc, path, sizeof(path));
	image = open(path, O_RDONLY);
	ATF_REQUIRE(image >= 0);
	make_dir(dir, dirlen);
	token = grant(issuer, image, core_role ? CAP_AUTH_ROLE_CORE : 0,
	    LG_SINGLE_USE);
	status = run_helper(token, core_role ? RUN_EXCLUDE : 0, path, dir, mode,
	    SIGABRT, &st);
	check_core(status, &st, core_role ? 1 : 0, dir, want, 0);
	close(token);
	close(image);
	close(issuer);
}

/* Copy the helper to dir/bin/HELPER (same name, so its core is HELPER_CORE). */
static void
copy_helper(const atf_tc_t *tc, const char *dir, char *copy, size_t len,
    mode_t mode)
{
	char path[MAXPATHLEN], buf[8192];
	int in, out;
	ssize_t n;

	helper_path(tc, path, sizeof(path));
	snprintf(copy, len, "%s/bin", dir);
	ATF_REQUIRE(mkdir(copy, 0755) == 0);
	snprintf(copy, len, "%s/bin/%s", dir, HELPER);
	in = open(path, O_RDONLY);
	ATF_REQUIRE(in >= 0);
	out = open(copy, O_WRONLY | O_CREAT | O_EXCL, 0700);
	ATF_REQUIRE(out >= 0);
	while ((n = read(in, buf, sizeof(buf))) > 0)
		ATF_REQUIRE(write(out, buf, n) == n);
	ATF_REQUIRE(n == 0);
	close(in);
	close(out);
	ATF_REQUIRE(chown(copy, 0, 0) == 0);
	ATF_REQUIRE(chmod(copy, mode) == 0);
}

#define	COREDUMP_CASE(name, descr)					\
ATF_TC_WITH_CLEANUP(name);						\
ATF_TC_HEAD(name, tc)							\
{									\
	atf_tc_set_md_var(tc, "descr", descr);				\
	atf_tc_set_md_var(tc, "require.user", "root");			\
}									\
ATF_TC_CLEANUP(name, tc)						\
{									\
	restore_switches();						\
}

/*
 * The opt-in replaced kern.authority_coredump, which let every root
 * Core-role process dump core unasked: before the change this case leaves
 * a core.
 */
COREDUMP_CASE(core_role_no_optin_no_core,
    "kern.sugid_coredump=0: a root Core-role authority-only set-id process "
    "that does not opt in leaves no core")
ATF_TC_BODY(core_role_no_optin_no_core, tc)
{
	char dir[MAXPATHLEN];

	authority_case(tc, true, "plain", false, dir, sizeof(dir));
}

COREDUMP_CASE(core_role_optin_core,
    "kern.sugid_coredump=0: a root Core-role authority-only set-id process "
    "that opts in (PROC_GRANTCORE_CTL) leaves a core, mode 0600, owned by "
    "root; PROC_GRANTCORE_STATUS reports the opt-in")
ATF_TC_BODY(core_role_optin_core, tc)
{
	char dir[MAXPATHLEN];

	authority_case(tc, true, "optin", true, dir, sizeof(dir));
	ATF_CHECK_EQ(PROC_GRANTCORE_CTL_DISABLE, report_get(dir, "before"));
	ATF_CHECK_EQ(PROC_GRANTCORE_CTL_ENABLE, report_get(dir, "after"));
}

COREDUMP_CASE(authority_without_core_role_no_core,
    "kern.sugid_coredump=0: a root authority-only set-id process without "
    "the Core role that does not opt in leaves no core")
ATF_TC_BODY(authority_without_core_role_no_core, tc)
{
	char dir[MAXPATHLEN];

	authority_case(tc, false, "plain", false, dir, sizeof(dir));
}

COREDUMP_CASE(authority_without_core_role_optin_core,
    "kern.sugid_coredump=0: the opt-in needs no Core role: a root "
    "authority-only set-id process without it that opts in leaves a core")
ATF_TC_BODY(authority_without_core_role_optin_core, tc)
{
	char dir[MAXPATHLEN];

	authority_case(tc, false, "optin", true, dir, sizeof(dir));
}

COREDUMP_CASE(optin_then_setuid_no_core,
    "an opted-in authority process that changes its user ID afterwards "
    "loses the opt-in and leaves no core")
ATF_TC_BODY(optin_then_setuid_no_core, tc)
{
	char dir[MAXPATHLEN];

	authority_case(tc, true, "optin-setuid", false, dir, sizeof(dir));
	ATF_CHECK_EQ(PROC_GRANTCORE_CTL_DISABLE, report_get(dir, "after"));
}

COREDUMP_CASE(optin_shield_core_no_core,
    "CP_SF_CORE still refuses the core of an opted-in authority process")
ATF_TC_BODY(optin_shield_core_no_core, tc)
{
	char dir[MAXPATHLEN];

	authority_case(tc, true, "optin-shield", false, dir, sizeof(dir));
}

COREDUMP_CASE(optin_trace_disabled_no_core,
    "PROC_TRACE_CTL_DISABLE still refuses the core of an opted-in "
    "authority process")
ATF_TC_BODY(optin_trace_disabled_no_core, tc)
{
	char dir[MAXPATHLEN];

	authority_case(tc, true, "optin-notrace", false, dir, sizeof(dir));
}

/*
 * A fork child of the opted-in process (running its code, holding its
 * memory) starts without the opt-in and leaves no core; the parent then
 * leaves its own.
 */
COREDUMP_CASE(optin_fork_child_no_core,
    "a fork child of an opted-in authority process starts without the "
    "opt-in and leaves no core")
ATF_TC_BODY(optin_fork_child_no_core, tc)
{
	char dir[MAXPATHLEN];

	authority_case(tc, true, "optin-fork", true, dir, sizeof(dir));
	ATF_CHECK_EQ(PROC_GRANTCORE_CTL_DISABLE, report_get(dir, "child"));
	ATF_CHECK_EQ(SIGABRT, report_get(dir, "child_signal"));
	ATF_CHECK_EQ_MSG(0, report_get(dir, "child_core"),
	    "the fork child dumped core");
}

/*
 * Exec clears the opt-in on both of its branches (kern_exec.c).  Here the
 * opted-in process executes its pinned image again: the installed authority
 * is selected again, so the exec is set-id (issetugid 1, the setsugid()
 * clear), and the new image, which does not opt in, leaves no core.
 */
COREDUMP_CASE(optin_cleared_by_setid_exec,
    "an authority-bearing exec clears the opt-in: the new image is set-id, "
    "reports it disabled and leaves no core")
ATF_TC_BODY(optin_cleared_by_setid_exec, tc)
{
	struct helper_state st;
	char path[MAXPATHLEN], dir[MAXPATHLEN];
	int image, issuer, status, token;

	issuer = require_issuer();
	set_switches();
	helper_path(tc, path, sizeof(path));
	image = open(path, O_RDONLY);
	ATF_REQUIRE(image >= 0);
	make_dir(dir, sizeof(dir));
	token = grant(issuer, image, CAP_AUTH_ROLE_CORE, LG_SINGLE_USE);
	status = finish_helper(start_helper(token, RUN_EXCLUDE, path, dir,
	    "optin-exec", path), path, dir, "optin-exec", SIGABRT, &st);
	ATF_CHECK_EQ(0, report_get(dir, "optin"));
	ATF_CHECK_EQ(PROC_GRANTCORE_CTL_DISABLE, report_get(dir, "after_exec"));
	ATF_CHECK_EQ_MSG(1, st.sugid,
	    "the second exec was not set-id: it did not take the setsugid() "
	    "branch this case pins");
	ATF_CHECK_MSG(!WCOREDUMP(status), "the new image dumped core");
	close(token);
	close(image);
	close(issuer);
}

/*
 * The other branch: the opted-in process executes an image its authority
 * does not pin (a copy of the helper), so the exec is not set-id
 * (issetugid 0, the plain-exec clear) and the new image reports the opt-in
 * disabled.
 */
COREDUMP_CASE(optin_cleared_by_plain_exec,
    "a plain exec clears the opt-in: the new image is not set-id and "
    "reports it disabled")
ATF_TC_BODY(optin_cleared_by_plain_exec, tc)
{
	struct helper_state st;
	char copy[MAXPATHLEN], path[MAXPATHLEN], dir[MAXPATHLEN];
	int image, issuer, token;

	issuer = require_issuer();
	set_switches();
	helper_path(tc, path, sizeof(path));
	image = open(path, O_RDONLY);
	ATF_REQUIRE(image >= 0);
	make_dir(dir, sizeof(dir));
	copy_helper(tc, dir, copy, sizeof(copy), 0755);
	token = grant(issuer, image, 0, LG_SINGLE_USE);
	(void)finish_helper(start_helper(token, 0, path, dir, "optin-exec",
	    copy), path, dir, "optin-exec", SIGABRT, &st);
	ATF_CHECK_EQ(0, report_get(dir, "optin"));
	ATF_CHECK_EQ(PROC_GRANTCORE_CTL_DISABLE, report_get(dir, "after_exec"));
	ATF_CHECK_EQ_MSG(0, st.sugid,
	    "the second exec was set-id: it did not take the plain-exec "
	    "branch this case pins");
	close(token);
	close(image);
	close(issuer);
}

/*
 * The authority-only set-id state is not a p_flag2 bit: a process that has
 * it (the opt-in succeeds only with it, and the core follows) reads a
 * non-negative ki_flag2.  Before the move it was P2_AUTHSETID, 0x80000000,
 * and ki_flag2 read negative.
 */
COREDUMP_CASE(authsetid_flag2_sign_bit_free,
    "a root Core-role authority-only set-id process has a non-negative "
    "ki_flag2, and its opt-in still gives a core")
ATF_TC_BODY(authsetid_flag2_sign_bit_free, tc)
{
	struct helper_state st;
	char path[MAXPATHLEN], dir[MAXPATHLEN];
	int image, issuer, status, token;

	issuer = require_issuer();
	set_switches();
	helper_path(tc, path, sizeof(path));
	image = open(path, O_RDONLY);
	ATF_REQUIRE(image >= 0);
	make_dir(dir, sizeof(dir));
	token = grant(issuer, image, CAP_AUTH_ROLE_CORE, LG_SINGLE_USE);
	status = run_helper(token, RUN_EXCLUDE, path, dir, "optin", SIGABRT,
	    &st);
	ATF_CHECK_EQ_MSG(0, st.negative,
	    "ki_flag2 is negative: the authority-only set-id state takes "
	    "p_flag2's sign bit (P2_AUTHSETID 0x80000000)");
	check_core(status, &st, 1, dir, true, 0);
	close(token);
	close(image);
	close(issuer);
}

/*
 * The review's scenario (capsule-pid1 review 1, M1): any user who runs a
 * registered application gets its authority, and so a set-id exec with no
 * id changed.  With RLIMIT_CORE unlimited and ^\ (SIGQUIT) the process
 * must leave no core unless it opts in: it would be the user's, mode
 * 0600, and hold what the authority let the program read.
 */
COREDUMP_CASE(registered_app_unprivileged_no_core,
    "kern.sugid_coredump=0: a registered application run by user 65534 "
    "that does not opt in leaves no core on SIGQUIT")
ATF_TC_BODY(registered_app_unprivileged_no_core, tc)
{
	struct helper_state st;
	char copy[MAXPATHLEN], dir[MAXPATHLEN];
	int image, issuer, status, token;

	issuer = require_issuer();
	set_switches();
	make_dir(dir, sizeof(dir));
	/* A private copy: the catalogue pins its image, and only this case's. */
	copy_helper(tc, dir, copy, sizeof(copy), 0755);
	image = open(copy, O_RDONLY);
	ATF_REQUIRE(image >= 0);
	token = grant(issuer, image, 0, LG_REGISTERED);
	/* The child installs nothing: the exec selects the registration. */
	status = run_helper(-1, RUN_NOBODY, copy, dir, "quit", SIGQUIT, &st);
	check_core(status, &st, 0, dir, false, NOBODY);
	close(token);
	close(image);
	close(issuer);
}

/*
 * The opt-in is the program's own decision, Core role or not: a registered
 * application run by user 65534 that opts in leaves a core owned by that
 * user, mode 0600, holding what its authority let it read (procctl(2)).
 */
COREDUMP_CASE(registered_app_unprivileged_optin_core,
    "kern.sugid_coredump=0: a registered application run by user 65534 "
    "that opts in leaves a core, mode 0600, owned by that user")
ATF_TC_BODY(registered_app_unprivileged_optin_core, tc)
{
	struct helper_state st;
	char copy[MAXPATHLEN], dir[MAXPATHLEN];
	int image, issuer, status, token;

	issuer = require_issuer();
	set_switches();
	make_dir(dir, sizeof(dir));
	copy_helper(tc, dir, copy, sizeof(copy), 0755);
	image = open(copy, O_RDONLY);
	ATF_REQUIRE(image >= 0);
	token = grant(issuer, image, 0, LG_REGISTERED);
	status = run_helper(-1, RUN_NOBODY, copy, dir, "optin", SIGABRT, &st);
	ATF_CHECK_EQ(0, report_get(dir, "optin"));
	check_core(status, &st, 0, dir, true, NOBODY);
	close(token);
	close(image);
	close(issuer);
}

COREDUMP_CASE(setuid_program_no_core,
    "kern.sugid_coredump=0: a real setuid program run by another user "
    "still leaves no core")
ATF_TC_BODY(setuid_program_no_core, tc)
{
	struct helper_state st;
	char copy[MAXPATHLEN], dir[MAXPATHLEN];
	int status;

	set_switches();
	make_dir(dir, sizeof(dir));
	copy_helper(tc, dir, copy, sizeof(copy), 04755);
	status = run_helper(-1, RUN_NOBODY, copy, dir, "plain", SIGABRT, &st);
	check_core(status, &st, 0, dir, false, 0);
}

COREDUMP_CASE(setuid_program_optin_eperm,
    "a real setuid program (its ids changed) cannot opt in: "
    "PROC_GRANTCORE_CTL_ENABLE fails with EPERM and it leaves no core")
ATF_TC_BODY(setuid_program_optin_eperm, tc)
{
	struct helper_state st;
	char copy[MAXPATHLEN], dir[MAXPATHLEN];
	int status;

	set_switches();
	make_dir(dir, sizeof(dir));
	copy_helper(tc, dir, copy, sizeof(copy), 04755);
	status = run_helper(-1, RUN_NOBODY, copy, dir, "optin-refused",
	    SIGABRT, &st);
	ATF_CHECK_EQ_MSG(EPERM, report_get(dir, "optin"),
	    "PROC_GRANTCORE_CTL_ENABLE did not fail with EPERM");
	ATF_CHECK_EQ(PROC_GRANTCORE_CTL_DISABLE, report_get(dir, "after"));
	check_core(status, &st, 0, dir, false, 0);
}

/*
 * Only the process itself may opt in, even when it may (it is set-id only
 * by its authority) and the caller may debug it; anyone who may debug it
 * may opt it out.  The target is an authority-only set-id helper that has
 * dropped its grant (as SwitchBoard does): a grant holder may be debugged
 * only from inside its authority (cap_authority_debug_check()), which
 * would refuse every request here with EPERM before the opt-in rule.  A
 * disable that succeeds first shows that root may debug it, so the
 * enable's EPERM comes from the self-only rule.
 */
COREDUMP_CASE(optin_other_process,
    "another process may not enable a grant-only set-id process's opt-in "
    "(EPERM) but a debugger may disable it; the disabled process leaves "
    "no core")
ATF_TC_BODY(optin_other_process, tc)
{
	struct helper_state st;
	char path[MAXPATHLEN], dir[MAXPATHLEN], c = 'x';
	int cmd[2], ack[2], image, issuer, state, status, token;
	pid_t pid;

	issuer = require_issuer();
	set_switches();
	helper_path(tc, path, sizeof(path));
	image = open(path, O_RDONLY);
	ATF_REQUIRE(image >= 0);
	make_dir(dir, sizeof(dir));
	ATF_REQUIRE(pipe2(cmd, O_CLOEXEC) == 0);
	ATF_REQUIRE(pipe2(ack, O_CLOEXEC) == 0);
	helper_cmd = cmd[0];
	helper_ack = ack[1];
	token = grant(issuer, image, 0, LG_SINGLE_USE);
	pid = start_helper(token, RUN_PIPES, path, dir, "wait", NULL);
	close(cmd[0]);
	close(ack[1]);

	/* The helper has dropped its grant and is still set-id. */
	ATF_REQUIRE_MSG(read(ack[0], &c, 1) == 1,
	    "the helper did not get ready (see its report)");
	state = PROC_GRANTCORE_CTL_DISABLE;
	ATF_REQUIRE_MSG(procctl(P_PID, pid, PROC_GRANTCORE_CTL, &state) == 0,
	    "root cannot debug the helper: %s; nothing would be tested",
	    strerror(errno));
	/* Not the target: the self-only rule refuses the enable. */
	state = PROC_GRANTCORE_CTL_ENABLE;
	ATF_CHECK_ERRNO(EPERM,
	    procctl(P_PID, pid, PROC_GRANTCORE_CTL, &state) == -1);
	ATF_CHECK(procctl(P_PID, pid, PROC_GRANTCORE_STATUS, &state) == 0);
	ATF_CHECK_EQ(PROC_GRANTCORE_CTL_DISABLE, state);

	/* The helper opts itself in; a debugger opts it out again. */
	ATF_REQUIRE(write(cmd[1], &c, 1) == 1);
	ATF_REQUIRE_MSG(read(ack[0], &c, 1) == 1,
	    "the helper did not opt in (see its report)");
	ATF_CHECK(procctl(P_PID, pid, PROC_GRANTCORE_STATUS, &state) == 0);
	ATF_CHECK_EQ(PROC_GRANTCORE_CTL_ENABLE, state);
	state = PROC_GRANTCORE_CTL_DISABLE;
	ATF_CHECK_MSG(procctl(P_PID, pid, PROC_GRANTCORE_CTL, &state) == 0,
	    "disable another process: %s", strerror(errno));
	ATF_CHECK(procctl(P_PID, pid, PROC_GRANTCORE_STATUS, &state) == 0);
	ATF_CHECK_EQ(PROC_GRANTCORE_CTL_DISABLE, state);
	ATF_REQUIRE(write(cmd[1], &c, 1) == 1);
	close(cmd[1]);
	close(ack[0]);

	status = finish_helper(pid, path, dir, "wait", SIGABRT, &st);
	ATF_CHECK_EQ(0, report_get(dir, "optin"));
	ATF_CHECK_EQ(PROC_GRANTCORE_CTL_DISABLE, report_get(dir, "final"));
	check_core(status, &st, 0, dir, false, 0);
	close(token);
	close(image);
	close(issuer);
}

/* A process that is not set-id has nothing to opt in to. */
ATF_TC_WITHOUT_HEAD(optin_not_setid_eperm);
ATF_TC_BODY(optin_not_setid_eperm, tc)
{
	int state;

	state = PROC_GRANTCORE_CTL_ENABLE;
	ATF_CHECK_ERRNO(EPERM,
	    procctl(P_PID, 0, PROC_GRANTCORE_CTL, &state) == -1);
	ATF_CHECK(procctl(P_PID, 0, PROC_GRANTCORE_STATUS, &state) == 0);
	ATF_CHECK_EQ(PROC_GRANTCORE_CTL_DISABLE, state);
	state = 0;
	ATF_CHECK_ERRNO(EINVAL,
	    procctl(P_PID, 0, PROC_GRANTCORE_CTL, &state) == -1);
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, core_role_no_optin_no_core);
	ATF_TP_ADD_TC(tp, core_role_optin_core);
	ATF_TP_ADD_TC(tp, authority_without_core_role_no_core);
	ATF_TP_ADD_TC(tp, authority_without_core_role_optin_core);
	ATF_TP_ADD_TC(tp, optin_then_setuid_no_core);
	ATF_TP_ADD_TC(tp, optin_shield_core_no_core);
	ATF_TP_ADD_TC(tp, optin_trace_disabled_no_core);
	ATF_TP_ADD_TC(tp, optin_fork_child_no_core);
	ATF_TP_ADD_TC(tp, optin_cleared_by_setid_exec);
	ATF_TP_ADD_TC(tp, optin_cleared_by_plain_exec);
	ATF_TP_ADD_TC(tp, authsetid_flag2_sign_bit_free);
	ATF_TP_ADD_TC(tp, registered_app_unprivileged_no_core);
	ATF_TP_ADD_TC(tp, registered_app_unprivileged_optin_core);
	ATF_TP_ADD_TC(tp, setuid_program_no_core);
	ATF_TP_ADD_TC(tp, setuid_program_optin_eperm);
	ATF_TP_ADD_TC(tp, optin_other_process);
	ATF_TP_ADD_TC(tp, optin_not_setid_eperm);
	return (atf_no_error());
}
