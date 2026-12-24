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
#include <sys/procctl.h>
#include <sys/sysctl.h>
#include <sys/wait.h>
#include <sys/user.h>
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

/* Register in each new child; fork deliberately clears this setting. */
static int
protect_parent(pid_t parent)
{
	int signum = SIGKILL;

	if (procctl(P_PID, 0, PROC_PDEATHSIG_CTL, &signum) < 0)
		return (errno);
	/* Parent could have exited before registration became effective. */
	if (getppid() != parent)
		return (ESRCH);
	return (0);
}

static int
check_parent_protection(pid_t parent)
{
	int signum = 0;

	if (procctl(P_PID, 0, PROC_PDEATHSIG_STATUS, &signum) < 0)
		return (errno);
	if (signum != SIGKILL || getppid() != parent)
		return (ESRCH);
	return (0);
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
	pid_t pid, owner, parent = getpid();

	ATF_REQUIRE_EQ(pipe(in), 0);
	ATF_REQUIRE_EQ(pipe(out), 0);
	w.pid = fork();
	ATF_REQUIRE(w.pid >= 0);
	if (w.pid == 0) {
		close(in[1]); close(out[0]);
		result = protect_parent(parent);
		if (result == 0)
			result = jail_attach(jid) == 0 ? 0 : errno;
		if (result == 0)
			result = check_parent_protection(parent);
		transfer(out[1], &result, sizeof(result), 1);
		while (read(in[0], &cmd, 1) == 1) {
			if (cmd == 'q')
				_exit(0);
			result = 0;
			if (cmd == 'u') {
				result = setuid(65534) == 0 ? 0 : errno;
				if (result == 0)
					result = check_parent_protection(parent);
			}
			else if (cmd == 'a') {
				transfer(in[0], &jid, sizeof(jid), 0);
				result = jail_attach(jid) == 0 ? 0 : errno;
				if (result == 0)
					result = check_parent_protection(parent);
			} else if (cmd == 'r') {
				/* Start gate: parent releases this credential operation. */
				transfer(out[1], &result, sizeof(result), 1);
				transfer(in[0], &cmd, 1, 0);
				result = cmd == 'g' && setuid(0) == 0 ? 0 : EINVAL;
				if (result == 0)
					result = check_parent_protection(parent);
			} else if (cmd == 'f' || cmd == 'F') {
				owner = getpid();
				pid = fork();
				if (pid < 0)
					result = errno;
				else if (pid == 0) {
					result = protect_parent(owner);
					if (cmd == 'F') {
						transfer(out[1], &result, sizeof(result), 1);
						if (result != 0)
							_exit(97);
						pid = getpid();
						transfer(out[1], &pid, sizeof(pid), 1);
						transfer(in[0], &cmd, 1, 0);
						if (cmd != 'q')
							_exit(98);
					}
					_exit(result == 0 ? 0 : 97);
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
check_exact_rule(struct worker w, const char *canonical, int expected)
{
	char filter[80], output[65536], raw[65536], *p;
	int count = 0;

	snprintf(filter, sizeof(filter), "process:%d", w.pid);
	ATF_REQUIRE_EQ(rctl_get_limits(filter, strlen(filter) + 1,
	    output, sizeof(output)), 0);
	strlcpy(raw, output, sizeof(raw));
	for (p = strtok(output, ","); p != NULL; p = strtok(NULL, ","))
		if (strcmp(p, canonical) == 0)
			count++;
	ATF_REQUIRE_MSG(count == expected,
	    "PID %d expected rule [%s] count %d, actual %d; raw limits [%s]",
	    w.pid, canonical, expected, count, raw);
}

static void
check_rule(struct worker w, int expected)
{
	char canonical[sizeof(rule)];

	strlcpy(canonical, rule, sizeof(canonical));
	canonical[strlen(canonical) - strlen("/jail")] = '\0';
	check_exact_rule(w, canonical, expected);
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
	const char *suffixes[] = { "", ".left", ".right" };
	int jid, error, failures = 0;
	size_t i;

	f = fopen("jail-name", "r");
	if (f == NULL) {
		if (errno != ENOENT)
			atf_tc_fail("opening owned jail name: %s", strerror(errno));
		return;
	}
	if (fgets(name, sizeof(name), f) == NULL) {
		fclose(f);
		atf_tc_fail("reading owned jail name; cannot safely identify cleanup target");
	}
	if (fclose(f) != 0) {
		fprintf(stderr, "closing owned jail name: %s\n", strerror(errno));
		failures++;
	}
	for (i = 0; i < nitems(suffixes); i++) {
		snprintf(filter, sizeof(filter), "jail:%s%s", name, suffixes[i]);
		if (rctl_remove_rule(filter, strlen(filter) + 1, NULL, 0) < 0 &&
		    errno != ESRCH) {
			error = errno;
			fprintf(stderr, "removing %s rules: %s\n", filter, strerror(error));
			failures++;
		}
	}
	jid = jail_getid(name);
	if (jid >= 0) {
		if (jail_remove(jid) < 0) {
			fprintf(stderr, "removing jail %s: %s\n", name, strerror(errno));
			failures++;
		}
	} else if (errno != ENOENT) {
		fprintf(stderr, "finding jail %s: %s\n", name, strerror(errno));
		failures++;
	}
	ATF_REQUIRE_MSG(failures == 0, "%d owned cleanup operations failed", failures);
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

ATF_TC_WITH_CLEANUP(descendant_attach);
ATF_TC_HEAD(descendant_attach, tc) { atf_tc_set_md_var(tc, "require.user", "root"); }
ATF_TC_BODY(descendant_attach, tc)
{
	struct worker w;
	int branch, leaf, result;
	char jidtext[32], cmd = 'a';

	setup();
	branch = child_jail("a");
	snprintf(jidtext, sizeof(jidtext), "%d", branch);
	ATF_REQUIRE(jail_setv(JAIL_UPDATE, "jid", jidtext,
	    "children.max", "1", NULL) >= 0);
	leaf = child_jail("a.leaf");
	ATF_REQUIRE_EQ(rctl_add_rule(rule, strlen(rule) + 1, NULL, 0), 0);
	w = worker(branch);
	check_rule(w, 1);
	transfer(w.command, &cmd, 1, 1);
	transfer(w.command, &leaf, sizeof(leaf), 1);
	transfer(w.reply, &result, sizeof(result), 0);
	ATF_REQUIRE_EQ(result, 0);
	{
		struct kinfo_proc info;
		int mib[] = { CTL_KERN, KERN_PROC, KERN_PROC_PID, w.pid };
		size_t length = sizeof(info);

		ATF_REQUIRE_EQ(sysctl(mib, nitems(mib), &info, &length, NULL, 0), 0);
		ATF_REQUIRE_EQ(length, sizeof(info));
		ATF_REQUIRE_EQ(info.ki_jid, leaf);
	}
	check_rule(w, 1);
	ATF_REQUIRE_EQ(command(w, 'u'), 0);
	check_rule(w, 1);
	check_fork_rule(w);
	stop(w);
}
ATF_TC_CLEANUP(descendant_attach, tc) { cleanup(); }

ATF_TC_WITH_CLEANUP(mixed_scope);
ATF_TC_HEAD(mixed_scope, tc) { atf_tc_set_md_var(tc, "require.user", "root"); }
ATF_TC_BODY(mixed_scope, tc)
{
	struct worker a, b;
	char perprocess[180], perjail[180];
	int leaf;

	setup();
	snprintf(perprocess, sizeof(perprocess), "jail:%s:maxproc:deny=2/process", name);
	ATF_REQUIRE_EQ(rctl_add_rule(perprocess, strlen(perprocess) + 1, NULL, 0), 0);
	leaf = child_jail("a");
	a = worker(leaf); b = worker(leaf);
	check_exact_rule(a, perprocess, 1);
	/* Parent usage is two; /process must not use the ancestor denominator. */
	ATF_REQUIRE_EQ(command(a, 'f'), 0);
	ATF_REQUIRE_EQ(rctl_remove_rule(perprocess, strlen(perprocess) + 1, NULL, 0), 0);
	check_exact_rule(a, perprocess, 0);
	snprintf(perjail, sizeof(perjail), "process:%d:maxproc:deny=2/jail", a.pid);
	ATF_REQUIRE_EQ(rctl_add_rule(perjail, strlen(perjail) + 1, NULL, 0), 0);
	check_exact_rule(a, perjail, 1);
	/* Process subject still groups its current jail, not the subject union. */
	ATF_REQUIRE_EQ(command(a, 'f'), EAGAIN);
	stop(b);
	ATF_REQUIRE_EQ(command(a, 'f'), 0);
	ATF_REQUIRE_EQ(rctl_remove_rule(perjail, strlen(perjail) + 1, NULL, 0), 0);
	stop(a);
}
ATF_TC_CLEANUP(mixed_scope, tc) { cleanup(); }

/* Rename from the actual parent jail; a host-relative leaf changes scope. */
static void
rename_child(int parent_jid, int child_jid, const char *leaf)
{
	pid_t owner = getpid(), pid, waited;
	char jidtext[32];
	int error, status;

	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		error = protect_parent(owner);
		if (error == 0 && jail_attach(parent_jid) < 0)
			error = errno;
		if (error == 0)
			error = check_parent_protection(owner);
		snprintf(jidtext, sizeof(jidtext), "%d", child_jid);
		if (error == 0 && jail_setv(JAIL_UPDATE, "jid", jidtext,
		    "name", leaf, NULL) < 0) {
			error = errno;
			fprintf(stderr, "rename child %d to %s: %s\n",
			    child_jid, leaf, jail_errmsg);
		}
		if (error != 0)
			fprintf(stderr, "rename helper error: %s\n", strerror(error));
		_exit(error == 0 ? 0 : 1);
	}
	do {
		waited = waitpid(pid, &status, 0);
	} while (waited < 0 && errno == EINTR);
	ATF_REQUIRE_EQ(waited, pid);
	ATF_REQUIRE_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "rename helper status %#x", status);
}

ATF_TC_WITH_CLEANUP(rename_rule_rebuild);
ATF_TC_HEAD(rename_rule_rebuild, tc) { atf_tc_set_md_var(tc, "require.user", "root"); }
ATF_TC_BODY(rename_rule_rebuild, tc)
{
	struct worker w;
	char left[180], right[180], target[100], cmd;
	const char *wanted, *unwanted;
	int jid, parent_jid, result, round;

	setup();
	jid = child_jail("left");
	parent_jid = jail_getid(name);
	ATF_REQUIRE(parent_jid > 0);
	snprintf(left, sizeof(left), "jail:%s.left:maxproc:deny=3", name);
	snprintf(right, sizeof(right), "jail:%s.right:maxproc:deny=3", name);
	ATF_REQUIRE_EQ(rctl_add_rule(rule, strlen(rule) + 1, NULL, 0), 0);
	w = worker(jid);
	for (round = 0; round < 32; round++) {
		wanted = round % 2 == 0 ? right : left;
		unwanted = round % 2 == 0 ? left : right;
		/* Both operations start after a real child-ready message. */
		cmd = 'r'; transfer(w.command, &cmd, 1, 1);
		transfer(w.reply, &result, sizeof(result), 0);
		ATF_REQUIRE_EQ(result, 0);
		cmd = 'g'; transfer(w.command, &cmd, 1, 1);
		ATF_REQUIRE_EQ(rctl_add_rule(wanted, strlen(wanted) + 1, NULL, 0), 0);
		snprintf(target, sizeof(target), "%s.%s", name,
		    round % 2 == 0 ? "right" : "left");
		rename_child(parent_jid, jid, round % 2 == 0 ? "right" : "left");
		ATF_REQUIRE_EQ(jail_getid(target), jid);
		ATF_REQUIRE(rctl_remove_rule(unwanted, strlen(unwanted) + 1,
		    NULL, 0) == 0 || errno == ESRCH);
		transfer(w.reply, &result, sizeof(result), 0);
		ATF_REQUIRE_EQ(result, 0);
		check_rule(w, 1);
		check_exact_rule(w, wanted, 1);
		check_exact_rule(w, unwanted, 0);
	}
	stop(w);
}
ATF_TC_CLEANUP(rename_rule_rebuild, tc) { cleanup(); }

/* Query only rules belonging to this test's named subject. */
static void
check_subject_rule(const char *filter, const char *canonical, int expected)
{
	char output[65536], raw[65536], *p;
	int count = 0;

	ATF_REQUIRE_MSG(rctl_get_rules(filter, strlen(filter) + 1,
	    output, sizeof(output)) == 0, "query %s: %s", filter, strerror(errno));
	strlcpy(raw, output, sizeof(raw));
	for (p = strtok(output, ","); p != NULL; p = strtok(NULL, ","))
		if (strcmp(p, canonical) == 0)
			count++;
	ATF_REQUIRE_MSG(count == expected,
	    "subject %s expected [%s] count %d, actual %d; raw [%s]",
	    filter, canonical, expected, count, raw);
}

static void
check_owned_rules_empty(void)
{
	char filter[120], output[65536];

	snprintf(filter, sizeof(filter), "jail:%s", name);
	ATF_REQUIRE_EQ(rctl_get_rules(filter, strlen(filter) + 1,
	    output, sizeof(output)), 0);
	ATF_REQUIRE_MSG(output[0] == '\0', "owned rules remain: [%s]", output);
}

static struct worker
hold_fork(struct worker w)
{
	struct worker child = w;
	char cmd = 'F';
	int result;

	transfer(w.command, &cmd, 1, 1);
	transfer(w.reply, &result, sizeof(result), 0);
	ATF_REQUIRE_EQ(result, 0);
	transfer(w.reply, &child.pid, sizeof(child.pid), 0);
	ATF_REQUIRE(child.pid > 0 && child.pid != w.pid);
	return (child);
}

static void
release_fork(struct worker w)
{
	char cmd = 'q';
	int result;

	transfer(w.command, &cmd, 1, 1);
	transfer(w.reply, &result, sizeof(result), 0);
	ATF_REQUIRE_EQ(result, 0);
}

ATF_TC_WITH_CLEANUP(pcpu_fraction_roundtrip);
ATF_TC_HEAD(pcpu_fraction_roundtrip, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(pcpu_fraction_roundtrip, tc)
{
	char input[180], canonical[180], filter[120], bad[180];
	const char *invalid[] = { "1.0000001", "1.", ".5",
	    "9223372036854.775808" };
	size_t i;

	setup();
	snprintf(filter, sizeof(filter), "jail:%s:pcpu:deny", name);
	snprintf(input, sizeof(input), "jail:%s:pcpu:deny=25.125/jail", name);
	snprintf(canonical, sizeof(canonical), "jail:%s:pcpu:deny=25.125000", name);
	ATF_REQUIRE_EQ(rctl_add_rule(input, strlen(input) + 1, NULL, 0), 0);
	check_subject_rule(filter, canonical, 1);
	/* Failed parsing must preserve the installed rule. */
	for (i = 0; i < nitems(invalid); i++) {
		snprintf(bad, sizeof(bad), "jail:%s:pcpu:deny=%s/jail", name,
		    invalid[i]);
		ATF_REQUIRE(rctl_add_rule(bad, strlen(bad) + 1, NULL, 0) < 0);
		ATF_REQUIRE(errno == EINVAL || errno == ERANGE);
		check_subject_rule(filter, canonical, 1);
	}
	/* Canonical amount roundtrip; omitted /per remains a wildcard. */
	ATF_REQUIRE_EQ(rctl_remove_rule(canonical, strlen(canonical) + 1,
	    NULL, 0), 0);
	check_subject_rule(filter, canonical, 0);
	/* Preserve legacy integer formatting on the same subject. */
	snprintf(input, sizeof(input), "jail:%s:pcpu:deny=25/jail", name);
	snprintf(canonical, sizeof(canonical), "jail:%s:pcpu:deny=25", name);
	ATF_REQUIRE_EQ(rctl_add_rule(input, strlen(input) + 1, NULL, 0), 0);
	check_subject_rule(filter, canonical, 1);
	ATF_REQUIRE_EQ(rctl_remove_rule(canonical, strlen(canonical) + 1,
	    NULL, 0), 0);
	check_subject_rule(filter, canonical, 0);
	check_owned_rules_empty();
}
ATF_TC_CLEANUP(pcpu_fraction_roundtrip, tc) { cleanup(); }

ATF_TC_WITH_CLEANUP(pcpu_inherited_update);
ATF_TC_HEAD(pcpu_inherited_update, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(pcpu_inherited_update, tc)
{
	struct worker a, b, child;
	char old[180], replacement[180], filter[120];
	char old_filter[190], new_filter[190];

	setup();
	snprintf(filter, sizeof(filter), "jail:%s:pcpu:deny", name);
	snprintf(old, sizeof(old), "jail:%s:pcpu:deny=75.125000", name);
	snprintf(replacement, sizeof(replacement), "jail:%s:pcpu:deny=50.250000", name);
	snprintf(old_filter, sizeof(old_filter), "%s/jail", old);
	snprintf(new_filter, sizeof(new_filter), "%s/jail", replacement);
	ATF_REQUIRE_EQ(rctl_add_rule(old, strlen(old) + 1, NULL, 0), 0);
	a = worker(child_jail("left"));
	b = worker(child_jail("right"));
	child = hold_fork(a);
	check_exact_rule(a, old, 1);
	check_exact_rule(b, old, 1);
	check_exact_rule(child, old, 1);
	ATF_REQUIRE_EQ(rctl_add_rule(replacement, strlen(replacement) + 1,
	    NULL, 0), 0);
	check_subject_rule(filter, old, 0);
	check_subject_rule(filter, replacement, 1);
	check_exact_rule(a, old, 0); check_exact_rule(a, replacement, 1);
	check_exact_rule(b, old, 0); check_exact_rule(b, replacement, 1);
	check_exact_rule(child, old, 0); check_exact_rule(child, replacement, 1);
	/* Removing the previous amount must not remove the replacement. */
	ATF_REQUIRE(rctl_remove_rule(old_filter, strlen(old_filter) + 1, NULL, 0) < 0);
	ATF_REQUIRE_EQ(errno, ESRCH);
	check_subject_rule(filter, replacement, 1);
	check_exact_rule(a, replacement, 1);
	check_exact_rule(child, replacement, 1);
	ATF_REQUIRE_EQ(rctl_remove_rule(new_filter, strlen(new_filter) + 1,
	    NULL, 0), 0);
	check_subject_rule(filter, replacement, 0);
	check_exact_rule(a, replacement, 0);
	check_exact_rule(b, replacement, 0);
	check_exact_rule(child, replacement, 0);
	release_fork(a);
	/* A later fork must not resurrect the removed rule. */
	child = hold_fork(a);
	check_exact_rule(child, old, 0);
	check_exact_rule(child, replacement, 0);
	release_fork(a);
	stop(a); stop(b);
	check_owned_rules_empty();
}
ATF_TC_CLEANUP(pcpu_inherited_update, tc) { cleanup(); }

ATF_TC_WITH_CLEANUP(pcpu_update_per_scope);
ATF_TC_HEAD(pcpu_update_per_scope, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(pcpu_update_per_scope, tc)
{
	struct worker w;
	char aggregate[180], individual[180], replacement[180];
	char old_filter[190], new_filter[190], subject[120];

	setup();
	snprintf(aggregate, sizeof(aggregate), "jail:%s:pcpu:deny=75.125000", name);
	snprintf(individual, sizeof(individual), "jail:%s:pcpu:deny=75.125000/process", name);
	snprintf(replacement, sizeof(replacement), "jail:%s:pcpu:deny=50.250000", name);
	snprintf(old_filter, sizeof(old_filter), "%s/jail", aggregate);
	snprintf(new_filter, sizeof(new_filter), "%s/jail", replacement);
	snprintf(subject, sizeof(subject), "jail:%s:pcpu:deny", name);
	ATF_REQUIRE_EQ(rctl_add_rule(aggregate, strlen(aggregate) + 1, NULL, 0), 0);
	ATF_REQUIRE_EQ(rctl_add_rule(individual, strlen(individual) + 1, NULL, 0), 0);
	w = worker(child_jail("left"));
	check_exact_rule(w, aggregate, 1); check_exact_rule(w, individual, 1);
	ATF_REQUIRE_EQ(rctl_add_rule(replacement, strlen(replacement) + 1, NULL, 0), 0);
	check_exact_rule(w, aggregate, 0); check_exact_rule(w, replacement, 1);
	check_exact_rule(w, individual, 1);
	check_subject_rule(subject, aggregate, 0);
	check_subject_rule(subject, replacement, 1);
	check_subject_rule(subject, individual, 1);
	/* Same old amount still exists, but only for /process. */
	ATF_REQUIRE(rctl_remove_rule(old_filter, strlen(old_filter) + 1,
	    NULL, 0) < 0);
	ATF_REQUIRE_EQ(errno, ESRCH);
	check_exact_rule(w, replacement, 1);
	check_exact_rule(w, individual, 1);
	check_subject_rule(subject, individual, 1);
	ATF_REQUIRE_EQ(rctl_remove_rule(new_filter, strlen(new_filter) + 1,
	    NULL, 0), 0);
	check_subject_rule(subject, replacement, 0);
	check_subject_rule(subject, individual, 1);
	check_exact_rule(w, replacement, 0); check_exact_rule(w, individual, 1);
	ATF_REQUIRE_EQ(rctl_remove_rule(individual, strlen(individual) + 1, NULL, 0), 0);
	check_exact_rule(w, individual, 0);
	stop(w);
	check_owned_rules_empty();
}
ATF_TC_CLEANUP(pcpu_update_per_scope, tc) { cleanup(); }

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, before_attach);
	ATF_TP_ADD_TC(tp, after_attach);
	ATF_TP_ADD_TC(tp, sibling_aggregate);
	ATF_TP_ADD_TC(tp, descendant_attach);
	ATF_TP_ADD_TC(tp, mixed_scope);
	ATF_TP_ADD_TC(tp, rename_rule_rebuild);
	ATF_TP_ADD_TC(tp, pcpu_fraction_roundtrip);
	ATF_TP_ADD_TC(tp, pcpu_inherited_update);
	ATF_TP_ADD_TC(tp, pcpu_update_per_scope);
	return (atf_no_error());
}
