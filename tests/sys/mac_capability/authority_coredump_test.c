/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * kern.authority_coredump: a process that is set-id only because its exec
 * installed a software authority, with every id unchanged (P2_AUTHSETID),
 * may dump core when the switch is on.  Real setuid and setgid programs stay
 * with kern.sugid_coredump; a real id change after the authority exec, and a
 * capprotect CP_SF_CORE shield, still refuse the core.
 *
 * The authority comes from a test issuer, so these cases run on the stack
 * tier (GENERIC-TEST booted with kern.mac_capability.test_issuer=1) and skip
 * elsewhere with DEFERRED_STACK_TIER.  authority_switch_off_no_core also
 * runs on a kernel without the switch, the behaviour before it.  Each case
 * sets kern.sugid_coredump and kern.authority_coredump and puts them back
 * in its cleanup.  A core is seen in the wait status (WCOREDUMP) and as the
 * file kern.corefile "%N.core" names in the helper's directory.
 */

#include <sys/param.h>
#include <sys/cap_authority.h>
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
op(int cmd, int fd, void *data)
{

	return (syscall(SYS_cap_process, cmd, fd, 0, data));
}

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
	    (fd = op(CAP_AUTH_ISSUER_CREATE, -1, NULL)) < 0)
		atf_tc_skip("DEFERRED_STACK_TIER: no test issuer: needs "
		    "GENERIC-TEST with kern.mac_capability.test_issuer=1, boot "
		    "not anchored (vm-provider.sh STACK_TIER=1)");
	return (fd);
}

/* A managed token constrained to the image open on fd. */
static int
constrained_token(int issuer, int image)
{
	struct cap_authority_spec spec = {
		.version = CAP_AUTH_VERSION, .kind = CAP_AUTH_MANAGED,
	};
	struct cap_authority_constraint c;
	int token;

	token = op(CAP_AUTH_ISSUE, issuer, &spec);
	ATF_REQUIRE_MSG(token >= 0, "issue: %s", strerror(errno));
	memset(&c, 0, sizeof(c));
	c.token_fd = token;
	c.nexec = 1;
	c.executable_fds[0] = image;
	ATF_REQUIRE_MSG(op(CAP_AUTH_CONSTRAIN, issuer, &c) == 0,
	    "constrain: %s", strerror(errno));
	return (token);
}

/* A directory every user can enter and write, for the helper's core. */
static void
make_dir(char *dir, size_t len)
{

	strlcpy(dir, "/tmp/authcore.XXXXXX", len);
	ATF_REQUIRE(mkdtemp(dir) != NULL);
	ATF_REQUIRE(chmod(dir, 01777) == 0);
}

/*
 * Run the helper at path in dir with mode.  With token >= 0 the child
 * installs it first, so its exec is authority-bearing; with as_nobody the
 * child becomes user 65534 first.  Returns the wait status; *sugid is what
 * the helper read from issetugid().
 */
static int
run_helper(int token, bool as_nobody, const char *path, const char *dir,
    const char *mode, int *sugid)
{
	char file[MAXPATHLEN];
	FILE *f;
	pid_t pid;
	int status;

	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		if (token >= 0 && op(CAP_AUTH_INSTALL, token, NULL) != 0)
			_exit(3);
		if (as_nobody && setuid(NOBODY) != 0)
			_exit(4);
		execl(path, HELPER, dir, mode, (char *)NULL);
		_exit(5);
	}
	ATF_REQUIRE_EQ(waitpid(pid, &status, 0), pid);
	printf("%s %s: status %#x\n", path, mode, status);
	ATF_REQUIRE_MSG(WIFSIGNALED(status) && WTERMSIG(status) == SIGABRT,
	    "the helper did not abort: status %#x", status);
	snprintf(file, sizeof(file), "%s/sugid", dir);
	f = fopen(file, "r");
	ATF_REQUIRE_MSG(f != NULL, "%s: %s", file, strerror(errno));
	ATF_REQUIRE(fscanf(f, "%d", sugid) == 1);
	fclose(f);
	return (status);
}

static void
helper_path(const atf_tc_t *tc, char *buf, size_t len)
{

	snprintf(buf, len, "%s/%s", atf_tc_get_config_var(tc, "srcdir"),
	    HELPER);
}

/* The authority exec ran set-id; check the core both ways. */
static void
check_core(int status, int sugid, const char *dir, bool want)
{
	char core[MAXPATHLEN];
	struct stat st;
	bool file;

	ATF_REQUIRE_EQ_MSG(1, sugid,
	    "the exec was not set-id (issetugid %d): nothing was tested", sugid);
	snprintf(core, sizeof(core), "%s/%s", dir, HELPER_CORE);
	file = stat(core, &st) == 0;
	if (!want) {
		ATF_CHECK_MSG(!WCOREDUMP(status), "a core was dumped");
		ATF_CHECK_MSG(!file, "%s exists", core);
		return;
	}
	ATF_CHECK_MSG(WCOREDUMP(status), "no core was dumped");
	ATF_REQUIRE_MSG(file, "%s: %s", core, strerror(errno));
	ATF_CHECK_EQ_MSG(0600, st.st_mode & ALLPERMS, "core mode %o",
	    st.st_mode & ALLPERMS);
	ATF_CHECK_EQ_MSG(0, st.st_uid, "core owned by uid %d", st.st_uid);
}

/* The authority-bearing exec of the helper, with the switches set. */
static void
authority_case(const atf_tc_t *tc, int authority, const char *mode,
    bool want)
{
	char path[MAXPATHLEN], dir[MAXPATHLEN];
	int image, issuer, status, sugid, token;

	issuer = require_issuer();
	set_switches(0, authority);
	helper_path(tc, path, sizeof(path));
	image = open(path, O_RDONLY);
	ATF_REQUIRE(image >= 0);
	token = constrained_token(issuer, image);
	make_dir(dir, sizeof(dir));
	status = run_helper(token, false, path, dir, mode, &sugid);
	check_core(status, sugid, dir, want);
	close(token);
	close(image);
	close(issuer);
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
    "kern.authority_coredump=0, kern.sugid_coredump=0: an authority-only "
    "set-id process leaves no core, as before the switch existed")
ATF_TC_BODY(authority_switch_off_no_core, tc)
{

	authority_case(tc, 0, "plain", false);
}

COREDUMP_CASE(authority_switch_on_core,
    "kern.authority_coredump=1, kern.sugid_coredump=0: an authority-only "
    "set-id process leaves a core, mode 0600, owned by root")
ATF_TC_BODY(authority_switch_on_core, tc)
{

	authority_case(tc, 1, "plain", true);
}

COREDUMP_CASE(authority_then_setuid_no_core,
    "kern.authority_coredump=1: an authority process that changes its user "
    "ID afterwards leaves no core")
ATF_TC_BODY(authority_then_setuid_no_core, tc)
{

	authority_case(tc, 1, "setuid", false);
}

COREDUMP_CASE(authority_shield_core_no_core,
    "kern.authority_coredump=1: CP_SF_CORE still refuses the core of an "
    "authority-only set-id process")
ATF_TC_BODY(authority_shield_core_no_core, tc)
{

	authority_case(tc, 1, "shield", false);
}

COREDUMP_CASE(setuid_program_no_core,
    "kern.authority_coredump=1, kern.sugid_coredump=0: a real setuid "
    "program run by another user still leaves no core")
ATF_TC_BODY(setuid_program_no_core, tc)
{
	char path[MAXPATHLEN], copy[MAXPATHLEN], dir[MAXPATHLEN];
	int in, out, status, sugid;
	ssize_t n;
	char buf[8192];

	/* No issuer needed, but the switch exists only with this change. */
	set_switches(0, 1);
	helper_path(tc, path, sizeof(path));
	make_dir(dir, sizeof(dir));
	/* Same name, so a core would be the one check_core() looks for. */
	snprintf(copy, sizeof(copy), "%s/bin", dir);
	ATF_REQUIRE(mkdir(copy, 0755) == 0);
	snprintf(copy, sizeof(copy), "%s/bin/%s", dir, HELPER);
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
	ATF_REQUIRE(chmod(copy, 04755) == 0);
	status = run_helper(-1, true, copy, dir, "plain", &sugid);
	check_core(status, sugid, dir, false);
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, authority_switch_off_no_core);
	ATF_TP_ADD_TC(tp, authority_switch_on_core);
	ATF_TP_ADD_TC(tp, authority_then_setuid_no_core);
	ATF_TP_ADD_TC(tp, authority_shield_core_no_core);
	ATF_TP_ADD_TC(tp, setuid_program_no_core);
	return (atf_no_error());
}
