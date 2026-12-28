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
#include <sys/channel.h>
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

/* The guard took the configuration and frees it. */
static void
guard_stop(struct eg_config *cfg __unused, struct eg_guard *g)
{

	eg_guard_stop(g);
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
	ATF_REQUIRE_MSG(chan_pair(ends, 0, -1) == 0,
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
 * Run prog ("./eg_image", or a script) as a grandchild, so that the guard
 * decides it, and return its exec errno (0: it ran) and output.
 */
static int
run_prog(const atf_tc_t *tc, const char *prog, char *out, size_t outlen)
{
	char *argv[] = { __DECONST(char *, prog),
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
		execve(prog, argv, environ);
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

static int
run_image(const atf_tc_t *tc, char *out, size_t outlen)
{

	return (run_prog(tc, "./eg_image", out, outlen));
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
	atf_tc_set_md_var(tc, "descr", "O3: a session whose label the "
	    "configuration does not list is refused (EPERM) before it gets a "
	    "thread, its descriptor closed, and the execs pass");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(unlisted_broker, tc)
{
	char cfgtext[2048], dir[PATH_MAX], out[256], c;
	struct eg_config *cfg;
	struct eg_guard *g;
	ssize_t n;
	int ends[2];

	require_knob_tier();
	workdir(dir);
	assign_config(cfgtext, sizeof(cfgtext), dir, "");
	guard_start(cfgtext, &cfg, &g);
	ATF_REQUIRE_MSG(chan_pair(ends, 0, -1) == 0,
	    "a capability channel: %s", strerror(errno));
	ATF_CHECK_EQ(EPERM, eg_guard_serve_session(g, ends[0],
	    "org.example.other"));
	ATF_CHECK_EQ(0, eg_guard_sessions(g));
	/* The guard's end is closed: the peer reads no message. */
	n = read(ends[1], &c, 1);
	ATF_CHECK_MSG(n <= 0, "read %zd", n);
	(void)close(ends[1]);
	check_ran(run_image(tc, out, sizeof(out)), out, "nnp=0");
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
	ATF_CHECK_EQ(0, eg_guard_registrations(g));
	(void)close(p[0]);
	(void)close(p[1]);
	(void)close(token);
	(void)close(q);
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

/*
 * confine pin CF0-18 (confine-and-learning-mode.md H5): a #! script
 * declared broker = "required" for a listed, registered Broker runs, and is
 * not attached: the guard passes every DQ_EXEC_F_SCRIPT exec unattached
 * ("Never attachable" in guard.c), so the exec guard does not route an
 * installer script to a profile today (mode E is deferred).
 */
ATF_TC(cf0_script_required_passes);
ATF_TC_HEAD(cf0_script_required_passes, tc)
{
	atf_tc_set_md_var(tc, "descr", "CF0-18: a #! script declared "
	    "required for a registered Broker runs, not attached");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(cf0_script_required_passes, tc)
{
	char dir[PATH_MAX], decl[2 * PATH_MAX + 256], script[PATH_MAX + 8];
	char out[256];
	struct eg_config *cfg;
	struct eg_guard *g;
	struct broker b;

	require_knob_tier();
	workdir(dir);
	copy_image(tc);
	snprintf(script, sizeof(script), "#!%s/eg_image\n", dir);
	write_file("cf0s.sh", script, 0755);
	(void)mkdir("base", 0755);
	/*
	 * The control (review 1, C4): eg_image2, a second copy of the image
	 * declared the same way in the same drop-in, is attached to the
	 * Broker, so the declarations were read and matched by path.  It is
	 * not the script's interpreter (eg_image), which stays undeclared
	 * (review 2, D2): this case pins script routing, not interpreters.
	 */
	ATF_REQUIRE_EQ(0, rename("eg_image", "eg_image2"));
	copy_image(tc);
	snprintf(decl, sizeof(decl), "program \"%s/cf0s.sh\" { "
	    "broker = \"required\"; broker_label = \"" LABEL "\"; }\n"
	    "program \"%s/eg_image2\" { "
	    "broker = \"required\"; broker_label = \"" LABEL "\"; }\n", dir,
	    dir);
	write_file("base/cf0.ucl", decl, 0644);
	guard_start("consult = \"never\";\n"
	    "brokers { \"" LABEL "\" { priority = 1; } }\n", &cfg, &g);
	broker_start(tc, g, LABEL, -1, &b);
	ATF_REQUIRE_MSG(strncmp(b.line, "registered", 10) == 0, "%s", b.line);
	check_ran(run_prog(tc, "./cf0s.sh", out, sizeof(out)), out, "nnp=0");
	ATF_CHECK_EQ(0, broker_marked(&b));
	check_ran(run_prog(tc, "./eg_image2", out, sizeof(out)), out,
	    "nnp=1");
	ATF_CHECK(broker_marked(&b) >= 1);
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
	ATF_CHECK_EQ(1, eg_guard_registrations(g));
	check_ran(run_image(tc, out, sizeof(out)), out, "nnp=1");
	broker_cmd(&b, 'd', line, sizeof(line));
	ATF_CHECK_STREQ("deregistered 0", line);
	/* Deregister answers once the registration is gone. */
	ATF_CHECK_EQ(0, eg_guard_registrations(g));
	check_ran(run_image(tc, out, sizeof(out)), out, "nnp=0");
	broker_stop(&b);

	broker_start(tc, g, LABEL, -1, &b);
	ATF_CHECK_EQ(1, eg_guard_registrations(g));
	check_ran(run_image(tc, out, sizeof(out)), out, "nnp=1");
	broker_stop(&b);
	/* The session's end drops the registration (waited for, no timer). */
	eg_guard_wait_registrations(g, 0);
	ATF_CHECK_EQ(0, eg_guard_sessions(g));
	check_ran(run_image(tc, out, sizeof(out)), out, "nnp=0");
	guard_stop(cfg, g);
}

ATF_TC(config_errors);
ATF_TC_HEAD(config_errors, tc)
{
	atf_tc_set_md_var(tc, "descr", "execguard.ucl: bad values, unknown "
	    "keys, a key given twice that may be given once, labels not under "
	    "brokers and a jail given by number are EINVAL with a message; an "
	    "empty file is an empty configuration");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(config_errors, tc)
{
	static const char *const bad[] = {
		"consult = \"never\"; consult = \"never\";\n",
		"no_taker = \"pass\"; no_taker = \"deny\";\n",
		"execguard_workers = 1; execguard_workers = 2;\n",
		"brokers { \"a\" { priority = 1; priority = 2; } }\n",
		"brokers { \"a\" { priority = 1; } }\n"
		    "brokers { \"a\" { priority = 2; } }\n",
		"assign [ { path_prefix = \"/x/\"; broker = \"a\"; } ]\n",
		"brokers { \"a\" { priority = 1; } }\n"
		    "assign [ { jail = 3; broker = \"a\"; } ]\n",
		"brokers { \"a\" { priority = 1; } }\n"
		    "assign [ { broker = \"a\"; broker = \"a\"; } ]\n",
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

	(void)mkdir("base", 0755);
	(void)mkdir("local", 0755);
	for (i = 0; i < nitems(bad); i++) {
		write_file("c.ucl", bad[i], 0644);
		err[0] = '\0';
		ATF_CHECK_MSG(eg_config_load("c.ucl", "base", "local", &cfg,
		    err, sizeof(err)) == EINVAL, "accepted: %s", bad[i]);
		ATF_CHECK_MSG(err[0] != '\0', "no message for: %s", bad[i]);
	}
	write_file("c.ucl", "", 0644);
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

ATF_TC(config_values_add_up);
ATF_TC_HEAD(config_values_add_up, tc)
{
	atf_tc_set_md_var(tc, "descr", "execguard.ucl: brokers, assign, "
	    "allow_never and code_runners given more than once add up, in "
	    "order, scalars and lists alike");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(config_values_add_up, tc)
{
	struct eg_config *cfg;
	char err[256];

	(void)mkdir("base", 0755);
	(void)mkdir("local", 0755);
	write_file("c.ucl",
	    "brokers { \"a\" { priority = 1; } }\n"
	    "brokers { \"b\" { priority = 2; } }\n"
	    "assign [ { path_prefix = \"/x/\"; broker = \"a\"; } ]\n"
	    "assign [ { path_prefix = \"/y/\"; broker = \"b\"; } ]\n"
	    "allow_never = \"one\";\n"
	    "allow_never = \"two\";\n"
	    "allow_never [ \"three\", \"four\" ]\n"
	    "code_runners = \"/opt/bin/tcl\";\n"
	    "code_runners [ \"/opt/bin/scheme\" ]\n", 0644);
	err[0] = '\0';
	ATF_REQUIRE_EQ_MSG(0, eg_config_load("c.ucl", "base", "local", &cfg,
	    err, sizeof(err)), "%s", err);
	ATF_CHECK_EQ(2, cfg->nbrokers);
	ATF_REQUIRE_EQ(2, cfg->nassigns);
	ATF_CHECK_STREQ("/x/", cfg->assigns[0].path_prefix);
	ATF_CHECK_STREQ("b", cfg->assigns[1].label);
	ATF_REQUIRE_EQ(4, cfg->nallow_never);
	ATF_CHECK_STREQ("one", cfg->allow_never[0]);
	ATF_CHECK_STREQ("four", cfg->allow_never[3]);
	ATF_CHECK_EQ(2, cfg->ncode_runners);
	ATF_CHECK(eg_code_runner(cfg, "/opt/bin/scheme"));
	eg_config_free(cfg);
}

/* A regular file to declare, by its global name. */
static void
make_file(const char *name, char *path, size_t len)
{
	char dir[PATH_MAX];

	write_file(name, "x", 0755);
	ATF_REQUIRE(realpath(".", dir) != NULL);
	snprintf(path, len, "%s/%s", dir, name);
}

static const struct eg_program *
lookup(const struct eg_config *cfg, const char *path)
{

	return (eg_config_program(cfg, NULL, path));
}

ATF_TC(dropin_rules);
ATF_TC_HEAD(dropin_rules, tc)
{
	atf_tc_set_md_var(tc, "descr", "policy.d: a drop-in may declare "
	    "several programs; a local drop-in may only add or make optional "
	    "required (never downgrade a base required, never make a code "
	    "runner required); a malformed local drop-in is skipped, a "
	    "malformed base one fails the load");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(dropin_rules, tc)
{
	char f1[PATH_MAX], f2[PATH_MAX], f3[PATH_MAX], f4[PATH_MAX];
	char decl[4 * PATH_MAX + 512], err[256];
	const struct eg_program *p;
	struct eg_config *cfg;

	(void)mkdir("base", 0755);
	(void)mkdir("local", 0755);
	make_file("f1", f1, sizeof(f1));
	make_file("f2", f2, sizeof(f2));
	make_file("f3", f3, sizeof(f3));
	make_file("f4", f4, sizeof(f4));
	write_file("c.ucl", "brokers { \"L\" { priority = 1; } }\n", 0644);
	snprintf(decl, sizeof(decl),
	    "program \"%s\" { broker = \"required\"; broker_label = \"L\"; }\n"
	    "program \"%s\" { broker = \"optional\"; }\n", f1, f3);
	write_file("base/sys.ucl", decl, 0644);
	snprintf(decl, sizeof(decl),
	    "program \"%s\" { broker = \"optional\"; }\n"
	    "program \"%s\" { broker = \"required\"; }\n"
	    "program \"%s\" { broker = \"required\"; }\n"
	    "program \"/bin/sh\" { broker = \"required\"; }\n", f1, f2, f3);
	write_file("local/pkg.ucl", decl, 0644);
	write_file("local/bad.ucl", "program { \n", 0644);
	snprintf(decl, sizeof(decl), "program \"%s\" { broker = "
	    "\"sometimes\"; }\n", f4);
	write_file("local/worse.ucl", decl, 0644);
	err[0] = '\0';
	ATF_REQUIRE_EQ_MSG(0, eg_config_load("c.ucl", "base", "local", &cfg,
	    err, sizeof(err)), "%s", err);
	p = lookup(cfg, f1);
	ATF_REQUIRE(p != NULL);
	ATF_CHECK_EQ(EG_POLICY_REQUIRED, p->policy);
	ATF_CHECK(!p->local);
	p = lookup(cfg, f2);
	ATF_REQUIRE(p != NULL);
	ATF_CHECK_EQ(EG_POLICY_REQUIRED, p->policy);
	p = lookup(cfg, f3);
	ATF_REQUIRE(p != NULL);
	ATF_CHECK_EQ(EG_POLICY_REQUIRED, p->policy);
	ATF_CHECK(p->local);
	ATF_CHECK(lookup(cfg, "/bin/sh") == NULL);
	ATF_CHECK(lookup(cfg, f4) == NULL);
	eg_config_free(cfg);
	/* The same malformed drop-in in the base directory fails the load. */
	ATF_REQUIRE_EQ(0, rename("local/bad.ucl", "base/bad.ucl"));
	err[0] = '\0';
	ATF_CHECK_EQ(EINVAL, eg_config_load("c.ucl", "base", "local", &cfg,
	    err, sizeof(err)));
	ATF_CHECK(err[0] != '\0');
}

ATF_TC(program_identity);
ATF_TC_HEAD(program_identity, tc)
{
	atf_tc_set_md_var(tc, "descr", "policy.d: a program is its file: a "
	    "hard link and a symbolic link to a declared program find its "
	    "declaration, and a program replaced since the load is still "
	    "found by its path");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(program_identity, tc)
{
	char f1[PATH_MAX], decl[PATH_MAX + 128], err[256];
	const struct eg_program *p;
	struct eg_config *cfg;
	struct eg_ident id;
	struct stat sb;

	(void)mkdir("base", 0755);
	(void)mkdir("local", 0755);
	make_file("f1", f1, sizeof(f1));
	ATF_REQUIRE_EQ(0, link("f1", "hard"));
	ATF_REQUIRE_EQ(0, symlink("f1", "soft"));
	write_file("c.ucl", "", 0644);
	snprintf(decl, sizeof(decl), "program \"%s\" { broker = "
	    "\"never\"; }\n", f1);
	write_file("base/sys.ucl", decl, 0644);
	err[0] = '\0';
	ATF_REQUIRE_EQ_MSG(0, eg_config_load("c.ucl", "base", "local", &cfg,
	    err, sizeof(err)), "%s", err);
	ATF_REQUIRE_EQ(0, stat("hard", &sb));
	memset(&id, 0, sizeof(id));
	id.valid = true;
	id.dev = (uint64_t)sb.st_dev;
	id.ino = (uint64_t)sb.st_ino;
	id.gen = (uint64_t)sb.st_gen;
	p = eg_config_program(cfg, &id, "/not/the/declared/path");
	ATF_REQUIRE_MSG(p != NULL, "a hard link is not its file");
	ATF_CHECK_EQ(EG_POLICY_NEVER, p->policy);
	ATF_REQUIRE_EQ(0, stat("soft", &sb));
	id.dev = (uint64_t)sb.st_dev;
	id.ino = (uint64_t)sb.st_ino;
	id.gen = (uint64_t)sb.st_gen;
	ATF_CHECK(eg_config_program(cfg, &id, "") != NULL);
	/* Replaced (a new file at the path): found by the path. */
	ATF_REQUIRE_EQ(0, unlink("f1"));
	write_file("f1", "y", 0755);
	ATF_REQUIRE_EQ(0, stat("f1", &sb));
	id.dev = (uint64_t)sb.st_dev;
	id.ino = (uint64_t)sb.st_ino;
	id.gen = (uint64_t)sb.st_gen;
	ATF_CHECK(eg_config_program(cfg, &id, f1) != NULL);
	eg_config_free(cfg);
}

ATF_TC_WITHOUT_HEAD(path_prefix_components);
ATF_TC_BODY(path_prefix_components, tc)
{

	ATF_CHECK(eg_path_under("/a/b", "/a/b"));
	ATF_CHECK(eg_path_under("/a/b", "/a/b/c"));
	ATF_CHECK(!eg_path_under("/a/b", "/a/bc"));
	ATF_CHECK(eg_path_under("/a/b/", "/a/b/c"));
	ATF_CHECK(!eg_path_under("/a/b/", "/a/b"));
	ATF_CHECK(!eg_path_under("/a/b", ""));
}

ATF_TC(config_permissions);
ATF_TC_HEAD(config_permissions, tc)
{
	atf_tc_set_md_var(tc, "descr", "execguard.ucl must be a regular file "
	    "root owns and only root may write (EPERM otherwise, not followed "
	    "through a symbolic link); policy.d drop-ins and directories "
	    "others may write are not read");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(config_permissions, tc)
{
	char f1[PATH_MAX], decl[PATH_MAX + 128], err[256];
	struct eg_config *cfg;

	(void)mkdir("base", 0755);
	(void)mkdir("local", 0755);
	write_file("c.ucl", "", 0664);
	ATF_CHECK_EQ(EPERM, eg_config_load("c.ucl", "base", "local", &cfg,
	    err, sizeof(err)));
	write_file("c.ucl", "", 0644);
	ATF_REQUIRE_EQ(0, chown("c.ucl", 1001, 0));
	ATF_CHECK_EQ(EPERM, eg_config_load("c.ucl", "base", "local", &cfg,
	    err, sizeof(err)));
	write_file("c.ucl", "", 0644);
	ATF_REQUIRE_EQ(0, symlink("c.ucl", "link.ucl"));
	ATF_CHECK(eg_config_load("link.ucl", "base", "local", &cfg, err,
	    sizeof(err)) != 0);
	/* A local directory its group may write: its declarations are not. */
	make_file("f1", f1, sizeof(f1));
	snprintf(decl, sizeof(decl), "program \"%s\" { broker = "
	    "\"required\"; }\n", f1);
	write_file("local/pkg.ucl", decl, 0644);
	ATF_REQUIRE_EQ(0, chmod("local", 0775));
	ATF_REQUIRE_EQ(0, eg_config_load("c.ucl", "base", "local", &cfg, err,
	    sizeof(err)));
	ATF_CHECK(eg_config_program(cfg, NULL, f1) == NULL);
	eg_config_free(cfg);
}

ATF_TC(reload_ends_unlisted);
ATF_TC_HEAD(reload_ends_unlisted, tc)
{
	atf_tc_set_md_var(tc, "descr", "SIGHUP's reload: a registration "
	    "whose label the new configuration does not list ends with its "
	    "session; the execs pass");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(reload_ends_unlisted, tc)
{
	char cfgtext[2048], dir[PATH_MAX], out[256], err[256];
	struct eg_config *cfg, *cfg2;
	struct eg_guard *g;
	struct broker b;

	require_knob_tier();
	workdir(dir);
	assign_config(cfgtext, sizeof(cfgtext), dir, "");
	guard_start(cfgtext, &cfg, &g);
	broker_start(tc, g, LABEL, -1, &b);
	ATF_REQUIRE_MSG(strncmp(b.line, "registered", 10) == 0, "%s", b.line);
	check_ran(run_image(tc, out, sizeof(out)), out, "nnp=1");
	write_file("execguard.ucl", "consult = \"never\";\n", 0644);
	err[0] = '\0';
	ATF_REQUIRE_EQ_MSG(0, eg_config_load("execguard.ucl", "base", "local",
	    &cfg2, err, sizeof(err)), "%s", err);
	eg_guard_reload(g, cfg2);
	eg_guard_wait_registrations(g, 0);
	check_ran(run_image(tc, out, sizeof(out)), out, "nnp=0");
	broker_stop(&b);
	guard_stop(cfg2, g);
}

/* A configuration text loaded as the guard's (guard_start's files). */
static struct eg_config *
load_config(const char *text)
{
	struct eg_config *cfg;
	char err[512];

	(void)mkdir("base", 0755);
	(void)mkdir("local", 0755);
	write_file("execguard.ucl", text, 0644);
	err[0] = '\0';
	ATF_REQUIRE_EQ_MSG(0, eg_config_load("execguard.ucl", "base", "local",
	    &cfg, err, sizeof(err)), "configuration: %s", err);
	return (cfg);
}

/* A store compiled from cfg: anonymous, or in the directory "store". */
static struct eg_store *
compiled_store(const struct eg_config *cfg, bool anon)
{
	uint8_t m[EG_STORE_MANIFEST_LEN];
	struct eg_store *st;
	int dfd, error, n, what;

	ATF_REQUIRE_EQ(0, eg_guard_workers(cfg, &n));
	if (anon)
		error = eg_store_open_anon((uint32_t)n + 1, &st);
	else {
		(void)mkdir("store", 0700);
		dfd = open("store", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
		ATF_REQUIRE(dfd != -1);
		error = eg_store_open(dfd, (uint32_t)n + 1, 0, &st);
		(void)close(dfd);
	}
	ATF_REQUIRE_MSG(error == 0, "store: %s", strerror(error));
	eg_store_manifest(cfg, NULL, m);
	ATF_REQUIRE_EQ(0, eg_store_sync_config(st, cfg, m, &what));
	return (st);
}

ATF_TC(store_decides_assign);
ATF_TC_HEAD(store_decides_assign, tc)
{
	atf_tc_set_md_var(tc, "descr", "G1: a decision takes the assign "
	    "rules from the compiled store, not the parsed configuration: a "
	    "store with a rule for the work directory attaches the exec to "
	    "the Broker though the parsed form has no rule");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(store_decides_assign, tc)
{
	char cfgtext[2048], dir[PATH_MAX], out[256];
	struct eg_config *cfg, *parsed;
	struct eg_store *st;
	struct eg_guard *g;
	struct broker b;

	require_knob_tier();
	workdir(dir);
	assign_config(cfgtext, sizeof(cfgtext), dir, "");
	cfg = load_config(cfgtext);
	st = compiled_store(cfg, true);
	eg_config_free(cfg);
	/* The guard's parsed form lists the Broker and assigns nothing. */
	parsed = load_config("consult = \"never\";\n"
	    "brokers { \"" LABEL "\" { priority = 7; } }\n");
	ATF_REQUIRE_EQ(0, eg_guard_start_store(parsed, st, &g));
	broker_start(tc, g, LABEL, -1, &b);
	ATF_REQUIRE_MSG(strncmp(b.line, "registered", 10) == 0, "%s", b.line);
	check_ran(run_image(tc, out, sizeof(out)), out, "nnp=1");
	ATF_CHECK_MSG(eg_store_lookups(st) >= 1, "the store answered no "
	    "decision");
	broker_stop(&b);
	ATF_CHECK_EQ(0, eg_guard_stop(g));
}

ATF_TC(ready_switch);
ATF_TC_HEAD(ready_switch, tc)
{
	atf_tc_set_md_var(tc, "descr", "7.5 L7: a guard started memory only "
	    "switches to a claim store (eg_guard_swap_store): the next exec "
	    "is decided from it, attached as before, and a reload compiles "
	    "into it");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(ready_switch, tc)
{
	char cfgtext[2048], dir[PATH_MAX], out[256];
	struct eg_config *cfg, *cfg2;
	struct eg_store *anon, *claim;
	struct eg_guard *g;
	struct broker b;
	uint64_t gen;
	int what;

	require_knob_tier();
	workdir(dir);
	assign_config(cfgtext, sizeof(cfgtext), dir, "");
	cfg = load_config(cfgtext);
	anon = compiled_store(cfg, true);
	ATF_REQUIRE_EQ(0, eg_guard_start_store(cfg, anon, &g));
	broker_start(tc, g, LABEL, -1, &b);
	ATF_REQUIRE_MSG(strncmp(b.line, "registered", 10) == 0, "%s", b.line);
	check_ran(run_image(tc, out, sizeof(out)), out, "nnp=1");
	ATF_CHECK(eg_store_lookups(anon) >= 1);
	/* The claim: a store of its own directory, compiled by the switch. */
	(void)mkdir("store", 0700);
	{
		int dfd, n;

		ATF_REQUIRE_EQ(0, eg_guard_workers(cfg, &n));
		dfd = open("store", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
		ATF_REQUIRE(dfd != -1);
		ATF_REQUIRE_EQ(0, eg_store_open(dfd, (uint32_t)n + 1, 0,
		    &claim));
		(void)close(dfd);
	}
	ATF_REQUIRE_EQ(0, eg_guard_swap_store(g, claim, &what));
	ATF_CHECK_EQ(EG_STORE_COMPILED, what & EG_STORE_COMPILED);
	ATF_CHECK(eg_guard_store(g) == claim);
	check_ran(run_image(tc, out, sizeof(out)), out, "nnp=1");
	ATF_CHECK_MSG(eg_store_lookups(claim) >= 1, "no decision read the "
	    "store switched to");
	/* A reload compiles into the store decisions read now. */
	cfg2 = load_config("consult = \"never\";\n"
	    "brokers { \"" LABEL "\" { priority = 7; } }\n");
	eg_guard_reload(g, cfg2);
	ATF_REQUIRE_EQ(0, eg_store_generations(claim, &gen, NULL));
	ATF_CHECK_EQ_MSG(2, gen, "policy_gen %ju after the reload",
	    (uintmax_t)gen);
	check_ran(run_image(tc, out, sizeof(out)), out, "nnp=0");
	broker_stop(&b);
	ATF_CHECK_EQ(0, eg_guard_stop(g));
}

/*
 * A configuration over the store's bound of assign rules (store.c,
 * EG_STORE_ASSIGNS_MAX, 1024): 1025 rules for jails that do not exist, so
 * no rule names the Broker for the work directory.
 */
static char *
over_bound_config(void)
{
	char *buf;
	size_t len, off;
	int i, n;

	n = 1025;
	len = 256 + (size_t)n * 64;
	buf = malloc(len);
	ATF_REQUIRE(buf != NULL);
	off = (size_t)snprintf(buf, len, "consult = \"never\";\n"
	    "brokers { \"" LABEL "\" { priority = 7; } }\nassign [\n");
	for (i = 0; i < n; i++)
		off += (size_t)snprintf(buf + off, len - off,
		    "{ jail = \"egnone%d\"; broker = \"" LABEL "\"; },\n", i);
	snprintf(buf + off, len - off, "]\n");
	return (buf);
}

ATF_TC(store_failed_fallback);
ATF_TC_HEAD(store_failed_fallback, tc)
{
	atf_tc_set_md_var(tc, "descr", "G1: a reload whose compile fails "
	    "(over the store's bound of assign rules) makes decisions follow "
	    "the new parsed configuration, never the stale store; a later "
	    "reload within the bound makes the store answer again");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "600");
}
ATF_TC_BODY(store_failed_fallback, tc)
{
	char cfgtext[2048], dir[PATH_MAX], out[256], *big;
	struct eg_config *cfg;
	struct eg_store *st;
	struct eg_guard *g;
	struct broker b;
	uint64_t before;

	require_knob_tier();
	workdir(dir);
	assign_config(cfgtext, sizeof(cfgtext), dir, "");
	cfg = load_config(cfgtext);
	st = compiled_store(cfg, true);
	ATF_REQUIRE_EQ(0, eg_guard_start_store(cfg, st, &g));
	broker_start(tc, g, LABEL, -1, &b);
	ATF_REQUIRE_MSG(strncmp(b.line, "registered", 10) == 0, "%s", b.line);
	/* The store's rule attaches the exec. */
	check_ran(run_image(tc, out, sizeof(out)), out, "nnp=1");
	/* Over the bound: the compile fails, the new parsed form decides. */
	big = over_bound_config();
	eg_guard_reload(g, load_config(big));
	free(big);
	check_ran(run_image(tc, out, sizeof(out)), out, "nnp=0");
	/* Within the bound again: compiled, and the store answers. */
	before = eg_store_lookups(st);
	eg_guard_reload(g, load_config(cfgtext));
	check_ran(run_image(tc, out, sizeof(out)), out, "nnp=1");
	ATF_CHECK_MSG(eg_store_lookups(st) > before, "the store answered no "
	    "decision after a good compile");
	broker_stop(&b);
	ATF_CHECK_EQ(0, eg_guard_stop(g));
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, register_and_attach);
	ATF_TP_ADD_TC(tp, unlisted_broker);
	ATF_TP_ADD_TC(tp, foreign_token);
	ATF_TP_ADD_TC(tp, default_pass);
	ATF_TP_ADD_TC(tp, policy_never_required);
	ATF_TP_ADD_TC(tp, cf0_script_required_passes);
	ATF_TP_ADD_TC(tp, policy_local_never);
	ATF_TP_ADD_TC(tp, deregister_and_exit);
	ATF_TP_ADD_TC(tp, config_errors);
	ATF_TP_ADD_TC(tp, empty_files);
	ATF_TP_ADD_TC(tp, config_values_add_up);
	ATF_TP_ADD_TC(tp, dropin_rules);
	ATF_TP_ADD_TC(tp, program_identity);
	ATF_TP_ADD_TC(tp, path_prefix_components);
	ATF_TP_ADD_TC(tp, config_permissions);
	ATF_TP_ADD_TC(tp, reload_ends_unlisted);
	ATF_TP_ADD_TC(tp, store_decides_assign);
	ATF_TP_ADD_TC(tp, ready_switch);
	ATF_TP_ADD_TC(tp, store_failed_fallback);
	return (atf_no_error());
}
