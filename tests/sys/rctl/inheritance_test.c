/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * Disposable jail fixtures; these tests require root and enabled RACCT.
 */

#include <sys/param.h>
#include <sys/types.h>
#include <sys/jail.h>
#include <sys/rctl.h>
#include <sys/sysctl.h>
#include <sys/wait.h>
#include <atf-c.h>
#include <errno.h>
#include <jail.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static char name[80], rule[160];
struct worker { pid_t pid; int command, reply; };

static void
transfer(int fd, void *p, size_t n, int output)
{
	ssize_t r;

	while (n != 0) {
		r = output ? write(fd, p, n) : read(fd, p, n);
		if (r < 0 && errno == EINTR)
			continue;
		if (r <= 0)
			_exit(99);
		p = (char *)p + r;
		n -= r;
	}
}

static void
setup(void)
{
	FILE *f;
	int enabled = 0;
	size_t len = sizeof(enabled);

	if (sysctlbyname("kern.racct.enable", &enabled, &len, NULL, 0) < 0 ||
	    !enabled)
		atf_tc_skip("RACCT disabled");
	snprintf(name, sizeof(name), "rctl_atf_%d", getpid());
	f = fopen("jail-name", "w");
	ATF_REQUIRE(f != NULL);
	fprintf(f, "%s", name);
	ATF_REQUIRE_EQ(fclose(f), 0);
	ATF_REQUIRE_MSG(jail_setv(JAIL_CREATE, "name", name, "path", "/",
	    "persist", NULL, "children.max", "4", NULL) >= 0, "%s", jail_errmsg);
	snprintf(rule, sizeof(rule), "jail:%s:maxproc:deny=2/jail", name);
}

static int
child_jail(const char *suffix)
{
	char child[100];
	int jid;

	snprintf(child, sizeof(child), "%s.%s", name, suffix);
	jid = jail_setv(JAIL_CREATE, "name", child, "path", "/", "persist",
	    NULL, "children.max", "0", NULL);
	ATF_REQUIRE_MSG(jid >= 0, "%s", jail_errmsg);
	return (jid);
}

static struct worker
worker(int jid)
{
	struct worker w;
	int in[2], out[2], result, status;
	char cmd;
	pid_t pid;

	ATF_REQUIRE_EQ(pipe(in), 0);
	ATF_REQUIRE_EQ(pipe(out), 0);
	w.pid = fork();
	ATF_REQUIRE(w.pid >= 0);
	if (w.pid == 0) {
		close(in[1]); close(out[0]);
		/* Bound orphan lifetime if the ATF supervisor terminates. */
		alarm(60);
		result = jail_attach(jid) == 0 ? 0 : errno;
		transfer(out[1], &result, sizeof(result), 1);
		while (read(in[0], &cmd, 1) == 1) {
			if (cmd == 'q')
				_exit(0);
			result = 0;
			if (cmd == 'u')
				result = setuid(65534) == 0 ? 0 : errno;
			else if (cmd == 'f' || cmd == 'F') {
				pid = fork();
				if (pid < 0)
					result = errno;
				else if (pid == 0) {
					if (cmd == 'F') {
						alarm(60);
						result = 0;
						transfer(out[1], &result, sizeof(result), 1);
						pid = getpid();
						transfer(out[1], &pid, sizeof(pid), 1);
						transfer(in[0], &cmd, 1, 0);
						if (cmd != 'q')
							_exit(98);
					}
					_exit(0);
				}
				else {
					pid_t waited;

					do {
						waited = waitpid(pid, &status, 0);
					} while (waited < 0 && errno == EINTR);
					if (waited != pid || !WIFEXITED(status) ||
					    WEXITSTATUS(status) != 0)
						result = EIO;
				}
			}
			transfer(out[1], &result, sizeof(result), 1);
		}
		_exit(0);
	}
	close(in[0]); close(out[1]);
	w.command = in[1]; w.reply = out[0];
	transfer(w.reply, &result, sizeof(result), 0);
	ATF_REQUIRE_EQ(result, 0);
	return (w);
}

static int
command(struct worker w, char c)
{
	int result;

	transfer(w.command, &c, 1, 1);
	transfer(w.reply, &result, sizeof(result), 0);
	return (result);
}

static void
check_rule(struct worker w, int expected)
{
	char filter[80], output[65536], *p;
	int count = 0;

	snprintf(filter, sizeof(filter), "process:%d", w.pid);
	ATF_REQUIRE_EQ(rctl_get_limits(filter, strlen(filter) + 1,
	    output, sizeof(output)), 0);
	for (p = strtok(output, ","); p != NULL; p = strtok(NULL, ","))
		if (strncmp(p, rule, strlen(rule) - strlen("/jail")) == 0 &&
		    p[strlen(rule) - strlen("/jail")] == '\0')
			count++;
	ATF_REQUIRE_EQ(count, expected);
}

/* Inspect the actual fork child while its parent waits for its exit. */
static void
check_fork_rule(struct worker w)
{
	struct worker child = w;
	char cmd = 'F';
	int result;

	transfer(w.command, &cmd, 1, 1);
	transfer(w.reply, &result, sizeof(result), 0);
	ATF_REQUIRE_EQ(result, 0);
	transfer(w.reply, &child.pid, sizeof(child.pid), 0);
	ATF_REQUIRE(child.pid > 0 && child.pid != w.pid);
	check_rule(child, 1);
	cmd = 'q';
	transfer(w.command, &cmd, 1, 1);
	transfer(w.reply, &result, sizeof(result), 0);
	ATF_REQUIRE_EQ(result, 0);
}

static void
stop(struct worker w)
{
	int status;
	char cmd = 'q';

	transfer(w.command, &cmd, 1, 1);
	ATF_REQUIRE_EQ(waitpid(w.pid, &status, 0), w.pid);
	ATF_REQUIRE(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	close(w.command); close(w.reply);
}

static void
cleanup(void)
{
	FILE *f;
	char filter[120];
	int jid;

	f = fopen("jail-name", "r");
	if (f == NULL)
		return;
	ATF_REQUIRE(fgets(name, sizeof(name), f) != NULL);
	fclose(f);
	snprintf(filter, sizeof(filter), "jail:%s", name);
	ATF_REQUIRE(rctl_remove_rule(filter, strlen(filter) + 1, NULL, 0) == 0 ||
	    errno == ESRCH);
	jid = jail_getid(name);
	if (jid >= 0)
		ATF_REQUIRE_EQ(jail_remove(jid), 0);
}

ATF_TC_WITH_CLEANUP(before_attach);
ATF_TC_HEAD(before_attach, tc) { atf_tc_set_md_var(tc, "require.user", "root"); }
ATF_TC_BODY(before_attach, tc)
{
	struct worker w;
	setup();
	ATF_REQUIRE_EQ(rctl_add_rule(rule, strlen(rule) + 1, NULL, 0), 0);
	w = worker(child_jail("a"));
	check_rule(w, 1);
	ATF_REQUIRE_EQ(command(w, 'u'), 0);
	check_rule(w, 1);
	/* A fork succeeds below the aggregate limit, then returns its charge. */
	check_fork_rule(w);
	check_rule(w, 1);
	stop(w);
}
ATF_TC_CLEANUP(before_attach, tc) { cleanup(); }

ATF_TC_WITH_CLEANUP(after_attach);
ATF_TC_HEAD(after_attach, tc) { atf_tc_set_md_var(tc, "require.user", "root"); }
ATF_TC_BODY(after_attach, tc)
{
	struct worker w;
	setup();
	w = worker(child_jail("a"));
	check_rule(w, 0);
	ATF_REQUIRE_EQ(rctl_add_rule(rule, strlen(rule) + 1, NULL, 0), 0);
	check_rule(w, 1);
	ATF_REQUIRE_EQ(command(w, 'u'), 0);
	check_rule(w, 1);
	stop(w);
}
ATF_TC_CLEANUP(after_attach, tc) { cleanup(); }

ATF_TC_WITH_CLEANUP(sibling_aggregate);
ATF_TC_HEAD(sibling_aggregate, tc) { atf_tc_set_md_var(tc, "require.user", "root"); }
ATF_TC_BODY(sibling_aggregate, tc)
{
	struct worker a, b;
	setup();
	ATF_REQUIRE_EQ(rctl_add_rule(rule, strlen(rule) + 1, NULL, 0), 0);
	a = worker(child_jail("a"));
	b = worker(child_jail("b"));
	check_rule(a, 1); check_rule(b, 1);
	ATF_REQUIRE_EQ(command(a, 'f'), EAGAIN);
	stop(b);
	ATF_REQUIRE_EQ(command(a, 'f'), 0);
	stop(a);
}
ATF_TC_CLEANUP(sibling_aggregate, tc) { cleanup(); }
ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, before_attach);
	ATF_TP_ADD_TC(tp, after_attach);
	ATF_TP_ADD_TC(tp, sibling_aggregate);
	return (atf_no_error());
}
