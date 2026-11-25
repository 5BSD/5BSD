/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * bsdexecguard(8)'s core (exec-guard-start-plan.md slice BX-7a): the test
 * process is the guard, built from guard.c and policy.c; Brokers are the
 * example exec_broker, registered over real capability channels with the
 * label the test gives (SwitchBoard's role); the execs are real ones of a
 * grandchild of the test (the guard's own children are exempt), collected
 * through the reaper.  Rows of capability-broker-rules.md 8.6 are named.
 *
 * Binding the guard and minting tokens as root need a test kernel with test
 * access; elsewhere the cases skip with DEFERRED_KNOB_TIER.  The channels
 * need the capability plane's device, which the knob tier has.
 */

#include <sys/param.h>
#include <sys/procctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/uio.h>
#include <sys/wait.h>

#include <atf-c.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <channel.h>
#include <libdq.h>

#include "guard.h"

#define	LABEL		"org.example.broker"
#define	MARKER		"egref-marker"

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

/* The work directory's global name (what the guard matches paths on). */
static void
workdir(char *buf)
{

	ATF_REQUIRE(realpath(".", buf) != NULL);
	ATF_REQUIRE_EQ(0, chmod(".", 0755));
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

/* The configuration in execguard.ucl, drop-ins in base/ and local/. */
static void
guard_start(const char *config, struct eg_config **cfgp,
    struct eg_guard **gp)
{
	char err[512];
	int error;

	(void)mkdir("base", 0755);
	(void)mkdir("local", 0755);
	write_file("execguard.ucl", config, 0644);
	err[0] = '\0';
	error = eg_config_load("execguard.ucl", "base", "local", cfgp, err,
	    sizeof(err));
	ATF_REQUIRE_MSG(error == 0, "configuration: %s (%s)", err,
	    strerror(error));
	error = eg_guard_start(*cfgp, gp);
	ATF_REQUIRE_MSG(error == 0, "guard start: %s", strerror(error));
	ATF_REQUIRE(eg_guard_epoch(*gp) != 0);
}

static void
guard_stop(struct eg_config *cfg, struct eg_guard *g)
{

	eg_guard_stop(g);
	eg_config_free(cfg);
}

/* Read one line of fd (blocking; the peer's exit ends it). */
static void
read_line(int fd, char *buf, size_t len)
{
	size_t n;
	ssize_t r;

	for (n = 0; n + 1 < len; n++) {
		r = read(fd, &buf[n], 1);
		ATF_REQUIRE_MSG(r == 1, "read a line: %s",
		    r == 0 ? "end of file" : strerror(errno));
		if (buf[n] == '\n')
			break;
	}
	buf[n] = '\0';
}

struct broker {
	pid_t	pid;
	int	in;		/* its standard input (commands) */
	int	out;		/* its standard output (reports) */
	char	line[128];	/* its first report */
};

/* Send fd over sock with one byte of data (SCM_RIGHTS). */
static void
send_fd(int sock, int fd)
{
	union {
		struct cmsghdr hdr;
		char buf[CMSG_SPACE(sizeof(int))];
	} cmsg;
	struct msghdr msg;
	struct cmsghdr *c;
	struct iovec iov;
	char byte = 't';

	memset(&msg, 0, sizeof(msg));
	memset(&cmsg, 0, sizeof(cmsg));
	iov.iov_base = &byte;
	iov.iov_len = 1;
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	msg.msg_control = cmsg.buf;
	msg.msg_controllen = sizeof(cmsg.buf);
	c = CMSG_FIRSTHDR(&msg);
	c->cmsg_level = SOL_SOCKET;
	c->cmsg_type = SCM_RIGHTS;
	c->cmsg_len = CMSG_LEN(sizeof(int));
	memcpy(CMSG_DATA(c), &fd, sizeof(fd));
	ATF_REQUIRE_EQ_MSG(1, sendmsg(sock, &msg, 0), "sendmsg: %s",
	    strerror(errno));
}

/*
 * exec_broker over a fresh channel whose other end the guard serves as
 * label's session.  tokenfd: a token (or other descriptor) sent to -t, or -1.
 */
static void
broker_start(const atf_tc_t *tc, struct eg_guard *g, const char *label,
    int tokenfd, struct broker *b)
{
	char path[PATH_MAX];
	char *argv[8];
	int ends[2], in[2], out[2], sv[2], argc;

	snprintf(path, sizeof(path), "%s/exec_broker",
	    atf_tc_get_config_var(tc, "srcdir"));
	ATF_REQUIRE_MSG(mac_capability_channel_create(ends) == 0,
	    "a capability channel: %s", strerror(errno));
	ATF_REQUIRE_EQ(0, eg_guard_serve_session(g, ends[0], label));
	ATF_REQUIRE_EQ(0, pipe(in));
	ATF_REQUIRE_EQ(0, pipe(out));
	/* A token closes at exec: pass it to the Broker over a socket. */
	sv[0] = sv[1] = -1;
	if (tokenfd != -1)
		ATF_REQUIRE_EQ(0, socketpair(PF_LOCAL, SOCK_STREAM, 0, sv));
	b->pid = fork();
	ATF_REQUIRE(b->pid != -1);
	if (b->pid == 0) {
		if (dup2(in[0], STDIN_FILENO) == -1 ||
		    dup2(out[1], STDOUT_FILENO) == -1 ||
		    dup2(ends[1], 3) == -1 ||
		    (tokenfd != -1 && dup2(sv[1], 4) == -1))
			_exit(125);
		closefrom(tokenfd != -1 ? 5 : 4);
		argc = 0;
		argv[argc++] = __DECONST(char *, "exec_broker");
		argv[argc++] = __DECONST(char *, "-s3");
		argv[argc++] = __DECONST(char *, "-m" MARKER);
		if (tokenfd != -1)
			argv[argc++] = __DECONST(char *, "-t4");
		argv[argc] = NULL;
		execve(path, argv, environ);
		_exit(126);
	}
	(void)close(ends[1]);
	(void)close(in[0]);
	(void)close(out[1]);
	if (tokenfd != -1) {
		(void)close(sv[1]);
		send_fd(sv[0], tokenfd);
		(void)close(sv[0]);
	}
	b->in = in[1];
	b->out = out[0];
	read_line(b->out, b->line, sizeof(b->line));
}

static void
broker_cmd(struct broker *b, char cmd, char *line, size_t len)
{

	ATF_REQUIRE_EQ(1, write(b->in, &cmd, 1));
	read_line(b->out, line, len);
}

static void
broker_stop(struct broker *b)
{
	int status;

	(void)close(b->in);
	ATF_REQUIRE_EQ(b->pid, waitpid(b->pid, &status, 0));
	ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "exec_broker: status %#x", status);
	(void)close(b->out);
}

static uint64_t
broker_marked(struct broker *b)
{
	char line[64];
	uintmax_t n;

	broker_cmd(b, 'c', line, sizeof(line));
	ATF_REQUIRE_EQ_MSG(1, sscanf(line, "marked %ju", &n), "%s", line);
	return ((uint64_t)n);
}

/* The image into the work directory, where the rules name it. */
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
 * Run ./eg_image as a grandchild, so that the guard decides it, and return
 * its exec errno (0: it ran) and output.
 */
static int
run_image(const atf_tc_t *tc, char *out, size_t outlen)
{
	char *argv[] = { __DECONST(char *, "eg_image"),
	    __DECONST(char *, MARKER), NULL };
	int err[2], o[2], e, status;
	pid_t mid, pid;
	ssize_t n;
	size_t got;

	if (access("eg_image", X_OK) != 0)
		copy_image(tc);
	if (procctl(P_PID, getpid(), PROC_REAP_ACQUIRE, NULL) != 0)
		ATF_REQUIRE_EQ(EBUSY, errno);
	ATF_REQUIRE_EQ(0, pipe2(err, O_CLOEXEC));
	ATF_REQUIRE_EQ(0, pipe(o));
	mid = fork();
	ATF_REQUIRE(mid != -1);
	if (mid == 0) {
		pid = fork();
		if (pid != 0)
			_exit(pid == -1 ? 125 : 0);
		(void)close(err[0]);
		(void)close(o[0]);
		if (dup2(o[1], STDOUT_FILENO) == -1)
			_exit(125);
		execve("./eg_image", argv, environ);
		e = errno;
		(void)write(err[1], &e, sizeof(e));
		_exit(126);
	}
	(void)close(err[1]);
	(void)close(o[1]);
	ATF_REQUIRE_EQ(mid, waitpid(mid, &status, 0));
	e = 0;
	n = read(err[0], &e, sizeof(e));
	ATF_REQUIRE(n == 0 || n == sizeof(e));
	(void)close(err[0]);
	got = 0;
	while (got + 1 < outlen && (n = read(o[0], out + got,
	    outlen - 1 - got)) > 0)
		got += (size_t)n;
	out[got] = '\0';
	(void)close(o[0]);
	/* The grandchild, reparented to this reaper. */
	ATF_REQUIRE(wait(&status) != -1);
	return (e);
}

static void
check_ran(int e, const char *out, const char *line)
{

	ATF_REQUIRE_MSG(e == 0, "exec: %s", strerror(e));
	ATF_CHECK_MSG(strstr(out, line) != NULL, "output \"%s\", not \"%s\"",
	    out, line);
}

/* brokers { LABEL priority 7 }, assign the work directory to it. */
static void
assign_config(char *buf, size_t len, const char *dir, const char *extra)
{

	snprintf(buf, len, "consult = \"never\";\n"
	    "brokers { \"" LABEL "\" { priority = 7; } }\n"
	    "assign [ { path_prefix = \"%s/\"; broker = \"" LABEL "\"; } ]\n"
	    "%s", dir, extra);
}

ATF_TC(register_and_attach);
ATF_TC_HEAD(register_and_attach, tc)
{
	atf_tc_set_md_var(tc, "descr", "O1, O10: a listed Broker registers "
	    "its token and gets its configured priority; an exec an assign "
	    "rule names it for is attached to it without an offer");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(register_and_attach, tc)
{
	char cfgtext[2048], dir[PATH_MAX], out[256];
	struct eg_config *cfg;
	struct eg_guard *g;
	struct broker b;
	uintmax_t id;
	int prio;

	require_knob_tier();
	workdir(dir);
	assign_config(cfgtext, sizeof(cfgtext), dir, "");
	guard_start(cfgtext, &cfg, &g);
	broker_start(tc, g, LABEL, -1, &b);
	ATF_REQUIRE_EQ_MSG(2, sscanf(b.line, "registered %ju %d", &id, &prio),
	    "%s", b.line);
	ATF_CHECK_EQ(7, prio);
	ATF_CHECK(id != 0);
	check_ran(run_image(tc, out, sizeof(out)), out, "nnp=1");
	ATF_CHECK(broker_marked(&b) >= 1);
	broker_stop(&b);
	guard_stop(cfg, g);
	ATF_CHECK_EQ(0, sysctlbyname("kern.dq.execguard.bound", &prio,
	    &(size_t){ sizeof(prio) }, NULL, 0));
	ATF_CHECK_EQ(0, prio);
}

ATF_TC(unlisted_broker);
ATF_TC_HEAD(unlisted_broker, tc)
{
	atf_tc_set_md_var(tc, "descr", "O3: a Broker the configuration does "
	    "not list is refused (EPERM) and the execs pass");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(unlisted_broker, tc)
{
	char cfgtext[2048], dir[PATH_MAX], out[256], want[64];
	struct eg_config *cfg;
	struct eg_guard *g;
	struct broker b;

	require_knob_tier();
	workdir(dir);
	assign_config(cfgtext, sizeof(cfgtext), dir, "");
	guard_start(cfgtext, &cfg, &g);
	broker_start(tc, g, "org.example.other", -1, &b);
	snprintf(want, sizeof(want), "register-failed %d", EPERM);
	ATF_CHECK_STREQ(want, b.line);
	check_ran(run_image(tc, out, sizeof(out)), out, "nnp=0");
	broker_stop(&b);
	guard_stop(cfg, g);
}

ATF_TC(foreign_token);
ATF_TC_HEAD(foreign_token, tc)
{
	atf_tc_set_md_var(tc, "descr", "O2: a Broker presenting a token "
	    "another image minted is refused (EPERM); a descriptor that is "
	    "not a token is refused (EINVAL)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(foreign_token, tc)
{
	char cfgtext[2048], dir[PATH_MAX], want[64];
	struct eg_config *cfg;
	struct eg_guard *g;
	struct broker b;
	int p[2], q, token;

	require_knob_tier();
	workdir(dir);
	assign_config(cfgtext, sizeof(cfgtext), dir, "");
	guard_start(cfgtext, &cfg, &g);
	/* Minted here, by the test's image; the Broker execs another. */
	q = dq_open();
	ATF_REQUIRE(q != -1);
	ATF_REQUIRE_EQ(0, dq_exec_attach_token(q, &token, NULL, NULL));
	broker_start(tc, g, LABEL, token, &b);
	snprintf(want, sizeof(want), "register-failed %d", EPERM);
	ATF_CHECK_STREQ(want, b.line);
	broker_stop(&b);
	ATF_REQUIRE_EQ(0, pipe(p));
	broker_start(tc, g, LABEL, p[0], &b);
	snprintf(want, sizeof(want), "register-failed %d", EINVAL);
	ATF_CHECK_STREQ(want, b.line);
	broker_stop(&b);
	guard_stop(cfg, g);
}

ATF_TC(default_pass);
ATF_TC_HEAD(default_pass, tc)
{
	atf_tc_set_md_var(tc, "descr", "An exec no rule names a Broker for "
	    "passes unattached, with a Broker registered");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(default_pass, tc)
{
	char out[256];
	struct eg_config *cfg;
	struct eg_guard *g;
	struct broker b;

	require_knob_tier();
	guard_start("consult = \"never\";\n"
	    "brokers { \"" LABEL "\" { priority = 1; } }\n"
	    "assign [ { path_prefix = \"/nonexistent/\"; broker = \"" LABEL
	    "\"; } ]\n", &cfg, &g);
	broker_start(tc, g, LABEL, -1, &b);
	ATF_REQUIRE_MSG(strncmp(b.line, "registered", 10) == 0, "%s", b.line);
	check_ran(run_image(tc, out, sizeof(out)), out, "nnp=0");
	ATF_CHECK_EQ(0, broker_marked(&b));
	broker_stop(&b);
	guard_stop(cfg, g);
}

ATF_TC(policy_never_required);
ATF_TC_HEAD(policy_never_required, tc)
{
	atf_tc_set_md_var(tc, "descr", "policy.d: a base never passes the "
	    "program though a rule assigns it; required sends it to its "
	    "broker_label without a rule, and denies it (EACCES) when that "
	    "Broker is not registered");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(policy_never_required, tc)
{
	char cfgtext[2048], dir[PATH_MAX], decl[PATH_MAX + 128], out[256];
	struct eg_config *cfg;
	struct eg_guard *g;
	struct broker b;

	require_knob_tier();
	workdir(dir);
	(void)mkdir("base", 0755);
	snprintf(decl, sizeof(decl), "program \"%s/eg_image\" { "
	    "broker = \"never\"; }\n", dir);
	write_file("base/never.ucl", decl, 0644);
	assign_config(cfgtext, sizeof(cfgtext), dir, "");
	guard_start(cfgtext, &cfg, &g);
	broker_start(tc, g, LABEL, -1, &b);
	ATF_REQUIRE_MSG(strncmp(b.line, "registered", 10) == 0, "%s", b.line);
	check_ran(run_image(tc, out, sizeof(out)), out, "nnp=0");
	broker_stop(&b);
	guard_stop(cfg, g);

	snprintf(decl, sizeof(decl), "program \"%s/eg_image\" { "
	    "broker = \"required\"; broker_label = \"" LABEL "\"; }\n", dir);
	write_file("base/never.ucl", decl, 0644);
	guard_start("consult = \"never\";\n"
	    "brokers { \"" LABEL "\" { priority = 1; } }\n", &cfg, &g);
	ATF_CHECK_EQ(EACCES, run_image(tc, out, sizeof(out)));
	broker_start(tc, g, LABEL, -1, &b);
	ATF_REQUIRE_MSG(strncmp(b.line, "registered", 10) == 0, "%s", b.line);
	check_ran(run_image(tc, out, sizeof(out)), out, "nnp=1");
	broker_stop(&b);
	guard_stop(cfg, g);
}

ATF_TC(policy_local_never);
ATF_TC_HEAD(policy_local_never, tc)
{
	atf_tc_set_md_var(tc, "descr", "policy.d: a local never counts only "
	    "when allow_never lists its drop-in; a drop-in others may write is "
	    "ignored");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(policy_local_never, tc)
{
	char cfgtext[2048], dir[PATH_MAX], decl[PATH_MAX + 128], out[256];
	struct eg_config *cfg;
	struct eg_guard *g;
	struct broker b;

	require_knob_tier();
	workdir(dir);
	(void)mkdir("local", 0755);
	(void)mkdir("base", 0755);
	snprintf(decl, sizeof(decl), "program \"%s/eg_image\" { "
	    "broker = \"never\"; }\n", dir);
	write_file("local/pkg.ucl", decl, 0644);
	/* Without allow_never: the rule assigns it. */
	assign_config(cfgtext, sizeof(cfgtext), dir, "");
	guard_start(cfgtext, &cfg, &g);
	broker_start(tc, g, LABEL, -1, &b);
	check_ran(run_image(tc, out, sizeof(out)), out, "nnp=1");
	broker_stop(&b);
	guard_stop(cfg, g);
	/* Listed again by the administrator: never counts. */
	assign_config(cfgtext, sizeof(cfgtext), dir,
	    "allow_never [ \"pkg\" ]\n");
	guard_start(cfgtext, &cfg, &g);
	broker_start(tc, g, LABEL, -1, &b);
	check_ran(run_image(tc, out, sizeof(out)), out, "nnp=0");
	broker_stop(&b);
	guard_stop(cfg, g);
	/* A base drop-in its group may write is not read. */
	ATF_REQUIRE_EQ(0, unlink("local/pkg.ucl"));
	write_file("base/writable.ucl", decl, 0664);
	assign_config(cfgtext, sizeof(cfgtext), dir, "");
	guard_start(cfgtext, &cfg, &g);
	broker_start(tc, g, LABEL, -1, &b);
	check_ran(run_image(tc, out, sizeof(out)), out, "nnp=1");
	broker_stop(&b);
	guard_stop(cfg, g);
}

ATF_TC(deregister_and_exit);
ATF_TC_HEAD(deregister_and_exit, tc)
{
	atf_tc_set_md_var(tc, "descr", "O9, 4.11: after Deregister, and after "
	    "the Broker's exit, the execs it was assigned pass");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(deregister_and_exit, tc)
{
	char cfgtext[2048], dir[PATH_MAX], line[64], out[256];
	struct eg_config *cfg;
	struct eg_guard *g;
	struct broker b;

	require_knob_tier();
	workdir(dir);
	assign_config(cfgtext, sizeof(cfgtext), dir, "");
	guard_start(cfgtext, &cfg, &g);
	broker_start(tc, g, LABEL, -1, &b);
	check_ran(run_image(tc, out, sizeof(out)), out, "nnp=1");
	broker_cmd(&b, 'd', line, sizeof(line));
	ATF_CHECK_STREQ("deregistered 0", line);
	check_ran(run_image(tc, out, sizeof(out)), out, "nnp=0");
	broker_stop(&b);

	broker_start(tc, g, LABEL, -1, &b);
	check_ran(run_image(tc, out, sizeof(out)), out, "nnp=1");
	broker_stop(&b);
	/* Its queue died with it: whatever the guard still holds is dead. */
	check_ran(run_image(tc, out, sizeof(out)), out, "nnp=0");
	guard_stop(cfg, g);
}

ATF_TC_WITHOUT_HEAD(config_errors);
ATF_TC_BODY(config_errors, tc)
{
	static const char *const bad[] = {
		"consult = \"priority\";\n",
		"unknown = 1;\n",
		"no_taker = \"maybe\";\n",
		"execguard_workers = 0;\n",
		"brokers { \"a\" { priority = \"x\"; } }\n",
		"brokers { \"a\" { priority = 1; other = 2; } }\n",
		"assign [ { path_prefix = \"relative/\"; broker = \"a\"; } ]\n",
		"assign [ { uid = 1; } ]\n",
		"allow_never [ 1 ]\n",
	};
	struct eg_config *cfg;
	char err[256];
	unsigned i;
	int fd;

	(void)mkdir("base", 0755);
	(void)mkdir("local", 0755);
	for (i = 0; i < nitems(bad); i++) {
		fd = open("c.ucl", O_WRONLY | O_CREAT | O_TRUNC, 0644);
		ATF_REQUIRE(fd != -1);
		ATF_REQUIRE_EQ((ssize_t)strlen(bad[i]), write(fd, bad[i],
		    strlen(bad[i])));
		(void)close(fd);
		err[0] = '\0';
		ATF_CHECK_MSG(eg_config_load("c.ucl", "base", "local", &cfg,
		    err, sizeof(err)) == EINVAL, "accepted: %s", bad[i]);
		ATF_CHECK_MSG(err[0] != '\0', "no message for: %s", bad[i]);
	}
	fd = open("c.ucl", O_WRONLY | O_CREAT | O_TRUNC, 0644);
	ATF_REQUIRE(fd != -1);
	(void)close(fd);
	ATF_REQUIRE_EQ(0, eg_config_load("c.ucl", "base", "local", &cfg, err,
	    sizeof(err)));
	ATF_CHECK_EQ(0, cfg->nbrokers);
	eg_config_free(cfg);
}

ATF_TC(empty_files);
ATF_TC_HEAD(empty_files, tc)
{
	atf_tc_set_md_var(tc, "descr", "An empty configuration file and an "
	    "empty policy.d drop-in are empty objects, not errors");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(empty_files, tc)
{
	struct eg_config *cfg;
	char err[256];

	(void)mkdir("base", 0755);
	(void)mkdir("local", 0755);
	write_file("c.ucl", "", 0644);
	write_file("base/empty.ucl", "", 0644);
	err[0] = '\0';
	ATF_REQUIRE_EQ_MSG(0, eg_config_load("c.ucl", "base", "local", &cfg,
	    err, sizeof(err)), "%s", err);
	ATF_CHECK_EQ(0, cfg->nbrokers);
	ATF_CHECK_EQ(0, cfg->nprograms);
	eg_config_free(cfg);
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, register_and_attach);
	ATF_TP_ADD_TC(tp, unlisted_broker);
	ATF_TP_ADD_TC(tp, foreign_token);
	ATF_TP_ADD_TC(tp, default_pass);
	ATF_TP_ADD_TC(tp, policy_never_required);
	ATF_TP_ADD_TC(tp, policy_local_never);
	ATF_TP_ADD_TC(tp, deregister_and_exit);
	ATF_TP_ADD_TC(tp, config_errors);
	ATF_TP_ADD_TC(tp, empty_files);
	return (atf_no_error());
}
