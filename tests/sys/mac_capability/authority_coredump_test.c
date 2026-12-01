/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * kern.authority_coredump: a process that is set-id only because its exec
 * installed a software authority, with every id unchanged (p_cap_authsetid),
 * may dump core when the switch is on only if it runs with the verified
 * Core role (base-excluded, P2_CAP_EXCLUDED, as SwitchBoard does) as root.
 * Every other authority-only set-id process, a registered application run
 * by an unprivileged user above all, stays with kern.sugid_coredump as real
 * setuid and setgid programs do; a real id change after the authority exec,
 * and a capprotect CP_SF_CORE shield, still refuse the core.
 *
 * The Core role is handed on, never acquired (cap_exclusion): the child
 * marks itself excluded with the test kernel's
 * debug.mac_capability.test_issuer_exclude_self, standing in for PID 1's
 * fork chain, then execs the image its Core-role token pins.
 *
 * The authority comes from a test issuer, so these cases run on the stack
 * tier (GENERIC-TEST booted with kern.mac_capability.test_issuer=1) and skip
 * elsewhere with DEFERRED_STACK_TIER.  authority_switch_off_no_core also
 * runs on a kernel without the switch, the behaviour before it.  Each case
 * sets kern.sugid_coredump and kern.authority_coredump and puts them back
 * in its cleanup.  A core is seen in the wait status (WCOREDUMP) and as the
 * file kern.corefile "%N.core" names in the helper's directory.
 *
 * authsetid_flag2_sign_bit_free pins where that state lives: not in
 * p_flag2's sign bit (0x80000000), which ki_flag2, an int, would show as a
 * negative number (5bsd-issues 2026-11-28-p2-authsetid-takes-last-p-flag2-bit).
 */

#include <sys/param.h>
#include <sys/cap_authority.h>
#include <sys/proc.h>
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

static void
sysctl_set(const char *name, int v)
{

	ATF_REQUIRE_MSG(sysctlbyname(name, NULL, NULL, &v, sizeof(v)) == 0,
	    "set %s=%d: %s", name, v, strerror(errno));
}

/*
 * Save both switches for the cleanup, then set them.  The cleanup runs in
 * a new process, so the values go through a file in the work directory.
 */
static void
set_switches(int sugid, int authority)
{
	FILE *f;
	char corefile[MAXPATHLEN];
	size_t len = sizeof(corefile);

	ATF_REQUIRE_EQ_MSG(1, sysctl_get("kern.coredump"),
	    "kern.coredump must be 1");
	ATF_REQUIRE(sysctlbyname("kern.corefile", corefile, &len, NULL, 0) == 0);
	ATF_REQUIRE_STREQ_MSG("%N.core", corefile,
	    "kern.corefile must be the default %%N.core");
	/* Without the switch (a kernel before it) only "off" can be asked. */
	ATF_REQUIRE_MSG(authority == 0 ||
	    sysctl_get("kern.authority_coredump") >= 0,
	    "kern.authority_coredump: %s", strerror(errno));
	f = fopen(SAVED, "w");
	ATF_REQUIRE(f != NULL);
	fprintf(f, "%d %d\n", sysctl_get("kern.sugid_coredump"),
	    sysctl_get("kern.authority_coredump"));
	ATF_REQUIRE(fclose(f) == 0);
	sysctl_set("kern.sugid_coredump", sugid);
	if (sysctl_get("kern.authority_coredump") >= 0)
		sysctl_set("kern.authority_coredump", authority);
}

static void
restore_switches(void)
{
	FILE *f;
	int sugid, authority;

	if ((f = fopen(SAVED, "r")) == NULL)
		return;
	if (fscanf(f, "%d %d", &sugid, &authority) == 2) {
		(void)sysctlbyname("kern.sugid_coredump", NULL, NULL, &sugid,
		    sizeof(sugid));
		if (authority >= 0)
			(void)sysctlbyname("kern.authority_coredump", NULL,
			    NULL, &authority, sizeof(authority));
	}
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

/*
 * Run the helper at path in dir with mode; the helper must end on signal
 * sig.  With token >= 0 the child installs it first, so its exec is
 * authority-bearing.  Returns the wait status and the helper's report.
 */
static int
run_helper(int token, int how, const char *path, const char *dir,
    const char *mode, int sig, struct helper_state *st)
{
	char file[MAXPATHLEN];
	FILE *f;
	pid_t pid;
	int one = 1, status;

	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		if (token >= 0 && auth_install(token) != 0)
			_exit(3);
		if ((how & RUN_EXCLUDE) != 0 && sysctlbyname(
		    "debug.mac_capability.test_issuer_exclude_self", NULL,
		    NULL, &one, sizeof(one)) != 0)
			_exit(6);
		if ((how & RUN_NOBODY) != 0 && setuid(NOBODY) != 0)
			_exit(4);
		execl(path, HELPER, dir, mode, (char *)NULL);
		_exit(5);
	}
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
 * The authority-bearing exec of the helper by root, with the switches set:
 * with the Core role (core_role) the child runs excluded.
 */
static void
authority_case(const atf_tc_t *tc, int authority, bool core_role,
    const char *mode, bool want)
{
	struct helper_state st;
	char path[MAXPATHLEN], dir[MAXPATHLEN];
	int image, issuer, status, token;

	issuer = require_issuer();
	set_switches(0, authority);
	helper_path(tc, path, sizeof(path));
	image = open(path, O_RDONLY);
	ATF_REQUIRE(image >= 0);
	make_dir(dir, sizeof(dir));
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

COREDUMP_CASE(authority_switch_off_no_core,
    "kern.authority_coredump=0, kern.sugid_coredump=0: a root Core-role "
    "authority-only set-id process leaves no core, as before the switch")
ATF_TC_BODY(authority_switch_off_no_core, tc)
{

	authority_case(tc, 0, true, "plain", false);
}

COREDUMP_CASE(authority_switch_on_core,
    "kern.authority_coredump=1, kern.sugid_coredump=0: a root Core-role "
    "authority-only set-id process leaves a core, mode 0600, owned by root")
ATF_TC_BODY(authority_switch_on_core, tc)
{

	authority_case(tc, 1, true, "plain", true);
}

COREDUMP_CASE(authority_without_core_role_no_core,
    "kern.authority_coredump=1, kern.sugid_coredump=0: a root "
    "authority-only set-id process without the Core role leaves no core")
ATF_TC_BODY(authority_without_core_role_no_core, tc)
{

	authority_case(tc, 1, false, "plain", false);
}

COREDUMP_CASE(authority_then_setuid_no_core,
    "kern.authority_coredump=1: a Core-role authority process that changes "
    "its user ID afterwards leaves no core")
ATF_TC_BODY(authority_then_setuid_no_core, tc)
{

	authority_case(tc, 1, true, "setuid", false);
}

COREDUMP_CASE(authority_shield_core_no_core,
    "kern.authority_coredump=1: CP_SF_CORE still refuses the core of a "
    "Core-role authority-only set-id process")
ATF_TC_BODY(authority_shield_core_no_core, tc)
{

	authority_case(tc, 1, true, "shield", false);
}

/*
 * The authority-only set-id state is not a p_flag2 bit: a process that has
 * it (a root Core-role authority exec, which still dumps core with the
 * switch on, so the state is there) reads a non-negative ki_flag2.  Before
 * the move it was P2_AUTHSETID, 0x80000000, and ki_flag2 read negative.
 */
COREDUMP_CASE(authsetid_flag2_sign_bit_free,
    "kern.authority_coredump=1: a root Core-role authority-only set-id "
    "process has a non-negative ki_flag2 and still leaves a core")
ATF_TC_BODY(authsetid_flag2_sign_bit_free, tc)
{
	struct helper_state st;
	char path[MAXPATHLEN], dir[MAXPATHLEN];
	int image, issuer, status, token;

	issuer = require_issuer();
	set_switches(0, 1);
	helper_path(tc, path, sizeof(path));
	image = open(path, O_RDONLY);
	ATF_REQUIRE(image >= 0);
	make_dir(dir, sizeof(dir));
	token = grant(issuer, image, CAP_AUTH_ROLE_CORE, LG_SINGLE_USE);
	status = run_helper(token, RUN_EXCLUDE, path, dir, "plain", SIGABRT,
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
 * must leave no core: it would be the user's, mode 0600, and hold what the
 * authority let the program read.
 */
COREDUMP_CASE(registered_app_unprivileged_no_core,
    "kern.authority_coredump=1, kern.sugid_coredump=0: a registered "
    "application run by user 65534 leaves no core on SIGQUIT")
ATF_TC_BODY(registered_app_unprivileged_no_core, tc)
{
	struct helper_state st;
	char copy[MAXPATHLEN], dir[MAXPATHLEN];
	int image, issuer, status, token;

	issuer = require_issuer();
	set_switches(0, 1);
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

COREDUMP_CASE(setuid_program_no_core,
    "kern.authority_coredump=1, kern.sugid_coredump=0: a real setuid "
    "program run by another user still leaves no core")
ATF_TC_BODY(setuid_program_no_core, tc)
{
	struct helper_state st;
	char copy[MAXPATHLEN], dir[MAXPATHLEN];
	int status;

	/* No issuer needed, but the switch exists only with this change. */
	set_switches(0, 1);
	make_dir(dir, sizeof(dir));
	copy_helper(tc, dir, copy, sizeof(copy), 04755);
	status = run_helper(-1, RUN_NOBODY, copy, dir, "plain", SIGABRT, &st);
	check_core(status, &st, 0, dir, false, 0);
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, authority_switch_off_no_core);
	ATF_TP_ADD_TC(tp, authority_switch_on_core);
	ATF_TP_ADD_TC(tp, authority_without_core_role_no_core);
	ATF_TP_ADD_TC(tp, authority_then_setuid_no_core);
	ATF_TP_ADD_TC(tp, authority_shield_core_no_core);
	ATF_TP_ADD_TC(tp, authsetid_flag2_sign_bit_free);
	ATF_TP_ADD_TC(tp, registered_app_unprivileged_no_core);
	ATF_TP_ADD_TC(tp, setuid_program_no_core);
	return (atf_no_error());
}
