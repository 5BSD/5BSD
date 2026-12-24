/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * $ORIGIN from AT_EXECPATH (unix-illusion rev 8 4, origin_dlopen; the base
 * oracle of dq_exec_test:origin_dlopen).  origin_helper needs
 * libdqorigin.so.0 from $ORIGIN/../lib.  Exec'd by an absolute name, a
 * relative one, a symbolic link to it and a name through a symbolically
 * linked directory, it starts, and the library, its own image and
 * AT_EXECPATH made canonical are the installed files.
 */

#include <sys/param.h>
#include <sys/wait.h>

#include <atf-c.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

struct orun {
	char	out[4096];
	int	status;
};

/* path run with its cwd at cwd (NULL: unchanged); stdout comes back. */
static void
orun(const char *cwd, const char *path, struct orun *r)
{
	char *argv[2];
	int p[2];
	ssize_t n;
	size_t len;
	pid_t pid;

	memset(r, 0, sizeof(*r));
	ATF_REQUIRE(pipe(p) == 0);
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		close(p[0]);
		dup2(p[1], STDOUT_FILENO);
		dup2(p[1], STDERR_FILENO);
		if (cwd != NULL && chdir(cwd) != 0)
			_exit(126);
		argv[0] = __DECONST(char *, path);
		argv[1] = NULL;
		execv(path, argv);
		_exit(127);
	}
	close(p[1]);
	len = 0;
	while (len < sizeof(r->out) - 1 &&
	    (n = read(p[0], r->out + len, sizeof(r->out) - 1 - len)) > 0)
		len += n;
	r->out[len] = '\0';
	close(p[0]);
	ATF_REQUIRE(waitpid(pid, &r->status, 0) == pid);
}

static void
check_run(const char *cwd, const char *path, const char *dir)
{
	struct orun r;
	char want[PATH_MAX + 32], rdir[PATH_MAX];

	ATF_REQUIRE(realpath(dir, rdir) != NULL);
	orun(cwd, path, &r);
	ATF_CHECK_MSG(WIFEXITED(r.status) && WEXITSTATUS(r.status) == 0,
	    "%s: status %#x", path, r.status);
	snprintf(want, sizeof(want), "libreal=%s/lib/libdqorigin.so.0\n",
	    rdir);
	ATF_CHECK_MSG(strstr(r.out, want) != NULL, "%s: no %s", path, want);
	snprintf(want, sizeof(want), "mainreal=%s/bin/origin_helper\n", rdir);
	ATF_CHECK_MSG(strstr(r.out, want) != NULL, "%s: no %s", path, want);
	snprintf(want, sizeof(want), "execreal=%s/bin/origin_helper\n", rdir);
	ATF_CHECK_MSG(strstr(r.out, want) != NULL, "%s: no %s", path, want);
}

ATF_TC_WITHOUT_HEAD(origin_from_execpath);
ATF_TC_BODY(origin_from_execpath, tc)
{
	char dir[PATH_MAX], helper[PATH_MAX], bin[PATH_MAX];

	snprintf(dir, sizeof(dir), "%s/origin",
	    atf_tc_get_config_var(tc, "srcdir"));
	snprintf(helper, sizeof(helper), "%s/bin/origin_helper", dir);
	snprintf(bin, sizeof(bin), "%s/bin", dir);
	ATF_REQUIRE_MSG(access(helper, X_OK) == 0, "%s: %s", helper,
	    strerror(errno));
	check_run(NULL, helper, dir);
	check_run(dir, "./bin/origin_helper", dir);
	check_run(bin, "../bin/origin_helper", dir);
	ATF_REQUIRE(symlink(helper, "lnk") == 0);
	check_run(NULL, "./lnk", dir);
	ATF_REQUIRE(symlink(bin, "bindir") == 0);
	check_run(NULL, "bindir/origin_helper", dir);
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, origin_from_execpath);
	return (atf_no_error());
}
