/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

/*
 * The PID 1 fixture of channel_inject_test (channel-ipc-promotion.md,
 * slice S4a, 5.6.3): the system route's bind needs an issuer PID 1
 * created, and only PID 1 can create one.  Booted as init in a guest of
 * its own (vm-provider.sh PLANE_OFF=1 INIT_PATH=<this program>), before
 * anything else runs, it plays the boot of the design with stand-ins:
 *
 *   - before PID 1 creates an issuer, no default route (ENOENT);
 *   - a line made before any bind, with a request queued on it;
 *   - a first binder (a live PID 1 issuer) that is answered by that line,
 *     refused EBUSY for a second bind and EPERM for a non-issuer, and a
 *     test issuer the anchor revoked (on a test kernel booted with
 *     kern.mac_capability.test_issuer=1);
 *   - a line made after the bind, answered;
 *   - the binder's orderly exit: lines to it and new lines give
 *     ECONNRESET;
 *   - a rebind by a second process with a fresh issuer, which a new
 *     program's line reaches while the old line stays dead.
 *
 * Every step records its errno in the kernel environment (kenv(2), the
 * only store that needs no writable file system this early) under
 * chan_inject.<step>; channel_inject_test:pid1_system_route compares
 * them.  Then it execs /sbin/init with its own arguments, and the boot
 * goes on as usual.  The stand-ins accept only lines they know are
 * pending (no accept waits), and a stand-in that fails exits, which ends
 * every wait on it: a regression fails its steps and the boot goes on.
 * The other waits are pipe reads, receives and waitpid on processes that
 * end; nothing polls or times out.
 */

#include <sys/param.h>
#include <sys/cap_authority.h>
#include <sys/cap_process.h>
#include <sys/channel.h>
#include <sys/kenv.h>
#include <sys/sysctl.h>
#include <sys/wait.h>

#include <bsm/libbsm.h>

#include <errno.h>
#include <kenv.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "channel_inject.h"

#define	ERRNO_OF(x)	((x) == -1 ? errno : 0)

enum {
#define	CI_ENUM(name, want)	S_##name,
	CI_STEPS(CI_ENUM)
#undef CI_ENUM
	S_COUNT
};
static const char *const step_name[] = {
#define	CI_NAME(name, want)	#name,
	CI_STEPS(CI_NAME)
#undef CI_NAME
};
static int result[S_COUNT];

static void
record(int step, int value)
{
	char name[KENV_MNAMELEN], val[16];

	result[step] = value;
	snprintf(name, sizeof(name), CI_KENV_PREFIX "%s", step_name[step]);
	snprintf(val, sizeof(val), "%d", value);
	(void)kenv(KENV_SET, name, val, strlen(val) + 1);
}

/* One int over a pipe; -1 if the other side is gone. */
static void
put(int fd, int v)
{
	(void)write(fd, &v, sizeof(v));
}

static int
get(int fd)
{
	int v;

	if (read(fd, &v, sizeof(v)) != sizeof(v))
		return (-1);
	return (v);
}

/* kern.ipc.chan.sysroute_armed, or -1. */
static int
armed(void)
{
	int v;
	size_t len = sizeof(v);

	if (sysctlbyname("kern.ipc.chan.sysroute_armed", &v, &len, NULL,
	    0) == -1)
		return (-1);
	return (v);
}

static int
line(void)
{
	return (cap_process(MAC_CAP_PROCESS_GET, -1, 0, NULL));
}

/* A request with payload "text"; 0 when the answer is "text-ok". */
static int
call(int fd, const char *text)
{
	struct chan_msg req, rep;
	char buf[64], want[64];

	memset(&req, 0, sizeof(req));
	memset(&rep, 0, sizeof(rep));
	req.cm_data = __DECONST(char *, text);
	req.cm_len = strlen(text);
	rep.cm_data = buf;
	rep.cm_len = sizeof(buf);
	if (chan_call(fd, &req, &rep, 0, NULL) == -1)
		return (errno);
	snprintf(want, sizeof(want), "%s-ok", text);
	return (rep.cm_len == strlen(want) && memcmp(buf, want,
	    rep.cm_len) == 0 ? 0 : EBADMSG);
}

/* Answer one request on fd with its payload and "-ok". */
static int
answer(int fd)
{
	struct chan_msg m;
	char buf[64];
	size_t n;

	memset(&m, 0, sizeof(m));
	m.cm_data = buf;
	m.cm_len = sizeof(buf) - 4;
	if (chan_recv(fd, &m, 0, NULL) == -1)
		return (errno);
	if ((m.cm_flags & CHAN_RF_REQUEST) == 0)
		return (EBADMSG);
	n = m.cm_len;
	memcpy(buf + n, "-ok", 3);
	m.cm_len = n + 3;
	m.cm_fds = NULL;
	m.cm_nfds = 0;
	m.cm_fdinfo = NULL;
	m.cm_stamp = NULL;
	return (ERRNO_OF(chan_send(fd, &m, CHAN_REPLY, NULL)));
}

/*
 * The early client: a line before any bind and an asynchronous request on
 * it, reported; then the reply.  Later, on command, its line after its
 * binder exited (GET and a call), and after the rebind (GET).
 */
static void
early_client(int res, int cmd)
{
	struct chan_msg m;
	char buf[64];
	int err, fd;

	fd = line();
	put(res, ERRNO_OF(fd));
	if (fd == -1)
		_exit(1);
	memset(&m, 0, sizeof(m));
	m.cm_data = __DECONST(char *, "early");
	m.cm_len = 5;
	put(res, ERRNO_OF(chan_send(fd, &m, CHAN_ASYNC_CALL, NULL)));
	memset(&m, 0, sizeof(m));
	m.cm_data = buf;
	m.cm_len = sizeof(buf);
	err = ERRNO_OF(chan_recv(fd, &m, 0, NULL));
	if (err == 0 && ((m.cm_flags & CHAN_RF_REPLY) == 0 ||
	    m.cm_len != 8 || memcmp(buf, "early-ok", 8) != 0))
		err = EBADMSG;
	put(res, err);
	(void)get(cmd);			/* the binder has exited */
	err = line();
	put(res, ERRNO_OF(err));
	if (err >= 0)
		close(err);
	put(res, call(fd, "dead"));
	(void)get(cmd);			/* the rebind is done */
	err = line();
	put(res, ERRNO_OF(err));
	_exit(0);
}

/*
 * Accept the line the caller knows is pending, without waiting: a line
 * that is not there is a failure, reported by the binder's exit (which
 * closes its listener and so ends every line still pending on it).
 */
static int
take_pending(int lfd, struct chan_info *ci)
{
	struct chan_info li;

	if (chan_ctl(lfd, CHAN_CTL_INFO, &li) == -1)
		return (-1);
	if (li.ci_pending == 0) {
		errno = ENOENT;
		return (-1);
	}
	return (chan_accept(lfd, 0, ci));
}

/*
 * A binder: bind a listener with issuer, answer each line it is told is
 * pending (a count on cmd), then, told to stop, close everything and
 * exit.  The first binder also tries a non-issuer and a second listener,
 * and checks the early line.  Any failure exits at once: its listener's
 * and lines' closes end every wait on them.
 */
static void
binder(int issuer, int res, int cmd, bool first, pid_t early)
{
	struct chan_info ci;
	int L[2], M[2], p[2], fd, n, i;

	if (chan_listen(L, CHAN_CLOEXEC | CHAN_NONBLOCK, 7, 4) == -1)
		_exit(1);
	if (first) {
		(void)pipe(p);
		put(res, ERRNO_OF(chan_ctl(L[0], CHAN_CTL_BIND_SYSTEM,
		    &p[0])));
	}
	n = ERRNO_OF(chan_ctl(L[0], CHAN_CTL_BIND_SYSTEM, &issuer));
	put(res, n);
	if (n != 0)
		_exit(1);
	if (first) {
		(void)chan_listen(M, CHAN_CLOEXEC, 8, 4);
		put(res, ERRNO_OF(chan_ctl(M[0], CHAN_CTL_BIND_SYSTEM,
		    &issuer)));
		/* The bind moved the early line: pending now. */
		fd = take_pending(L[0], &ci);
		put(res, ERRNO_OF(fd));
		if (fd == -1)
			_exit(1);
		put(res, (ci.ci_flags & CHAN_IF_BOOTSTRAP) != 0 ? 0 : EINVAL);
		put(res, audit_token_to_pid(ci.ci_peer.cs_token) == early ?
		    0 : ESRCH);
		if (answer(fd) != 0)
			_exit(1);
	}
	/* Lines to answer: each is pending when its count comes. */
	n = get(cmd);
	for (i = 0; i < n; i++) {
		fd = take_pending(L[0], &ci);
		if (fd == -1 || answer(fd) != 0)
			_exit(1);
	}
	/*
	 * 2: with a line pending on it, shut the bound listener down and
	 * bind a new one with the same issuer; the rebind must drop the
	 * line from the old listener.  1: stop.
	 */
	if (get(cmd) == 2) {
		if (chan_ctl(L[0], CHAN_CTL_SHUTDOWN, NULL) == -1 ||
		    chan_listen(M, CHAN_CLOEXEC | CHAN_NONBLOCK, 10, 4) == -1)
			_exit(1);
		put(res, ERRNO_OF(chan_ctl(M[0], CHAN_CTL_BIND_SYSTEM,
		    &issuer)));
		if (chan_ctl(L[0], CHAN_CTL_INFO, &ci) == -1)
			_exit(1);
		put(res, ci.ci_pending == 0 ? 0 : 1000 + (int)ci.ci_pending);
		(void)get(cmd);		/* stop */
	}
	_exit(0);
}

/* A new program's line and a call on it. */
static void
client(int res, const char *text, bool docall)
{
	int fd;

	fd = line();
	put(res, ERRNO_OF(fd));
	if (fd >= 0 && docall)
		put(res, call(fd, text));
	_exit(0);
}

static pid_t
spawn(int *res, int *cmd)
{
	int r[2], c[2];
	pid_t pid;

	if (pipe(r) == -1 || pipe(c) == -1)
		return (-1);
	pid = fork();
	if (pid == 0) {
		close(r[0]);
		close(c[1]);
		*res = r[1];
		*cmd = c[0];
		return (0);
	}
	close(r[1]);
	close(c[0]);
	*res = r[0];
	*cmd = c[1];
	return (pid);
}

static int
reap(pid_t pid)
{
	int status;

	if (pid <= 0 || waitpid(pid, &status, 0) != pid)
		return (-1);
	return (WIFEXITED(status) ? WEXITSTATUS(status) : 128);
}

static void
run(void)
{
	pid_t pa, pb, pt, pc;
	int ares, acmd, bres, bcmd, tres, tcmd, cres, ccmd;
	int i1, i2, ti, v, L[2];
	u_int queued;
	size_t len;

	for (v = 0; v < S_COUNT; v++)
		result[v] = -1;
	record(S_pid1_get, ERRNO_OF(line()));

	/* No issuer of PID 1's yet: a process with nothing installed has
	   no default route. */
	pc = spawn(&cres, &ccmd);
	if (pc == 0)
		client(cres, "unarmed", false);
	record(S_unarmed_get, get(cres));
	(void)reap(pc);
	close(cres);
	close(ccmd);

	/* A test issuer, before PID 1's own anchors the boot. */
	pt = spawn(&tres, &tcmd);
	if (pt == 0) {
		ti = auth_issuer(0);
		put(tres, ti >= 0 ? 0 : -2);
		(void)get(tcmd);
		if (ti < 0)
			_exit(0);
		if (chan_listen(L, CHAN_CLOEXEC, 9, 1) == -1)
			_exit(1);
		put(tres, ERRNO_OF(chan_ctl(L[0], CHAN_CTL_BIND_SYSTEM, &ti)));
		_exit(0);
	}
	v = get(tres);
	record(S_armed_test_issuer, armed());

	i1 = auth_issuer(0);
	record(S_issuer1, ERRNO_OF(i1));
	record(S_armed_issuer1, armed());
	i2 = auth_issuer(0);
	record(S_issuer2, ERRNO_OF(i2));
	put(tcmd, 1);
	record(S_bind_test_issuer, v == 0 ? get(tres) : -2);
	(void)reap(pt);
	if (i1 < 0 || i2 < 0)
		return;

	/* The early line. */
	pa = spawn(&ares, &acmd);
	if (pa == 0) {
		close(i1);
		close(i2);
		early_client(ares, acmd);
	}
	record(S_early_get, get(ares));
	record(S_early_request, get(ares));
	len = sizeof(queued);
	if (sysctlbyname("kern.ipc.chan.sysroute_queued", &queued, &len,
	    NULL, 0) == -1)
		record(S_early_queued, errno);
	else
		record(S_early_queued, queued == 1 ? 0 : 1000 + queued);

	/* The first binder holds the only reference to i1 once forked. */
	pb = spawn(&bres, &bcmd);
	if (pb == 0) {
		close(i2);
		binder(i1, bres, bcmd, true, pa);
	}
	close(i1);
	record(S_bind_not_issuer, get(bres));
	record(S_bind1, get(bres));
	if (result[S_bind1] != 0) {
		/* Nothing will answer the early line: end it here. */
		(void)kill(pa, SIGKILL);
		(void)reap(pa);
		(void)reap(pb);
		close(i2);
		return;
	}
	record(S_bind_busy, get(bres));
	record(S_early_accepted, get(bres));
	record(S_early_bootstrap, get(bres));
	record(S_early_peer, get(bres));
	if (result[S_early_accepted] != 0) {
		/* The early line is not on the binder's listener. */
		(void)kill(pa, SIGKILL);
		(void)reap(pa);
		(void)reap(pb);
		close(i2);
		return;
	}
	record(S_early_reply, get(ares));

	/* A line made after the bind: pending once its GET returned. */
	pc = spawn(&cres, &ccmd);
	if (pc == 0) {
		close(i2);
		client(cres, "late", true);
	}
	record(S_late_get, get(cres));
	put(bcmd, 1);
	record(S_late_call, get(cres));
	(void)reap(pc);
	close(cres);
	close(ccmd);

	/* The orderly exit. */
	put(bcmd, 1);
	record(S_binder_exit, reap(pb));
	put(acmd, 1);
	record(S_dead_get, get(ares));
	record(S_dead_call, get(ares));
	pc = spawn(&cres, &ccmd);
	if (pc == 0) {
		close(i2);
		client(cres, "unbound", false);
	}
	record(S_unbound_get, get(cres));
	(void)reap(pc);
	close(cres);
	close(ccmd);

	/* The rebind, with the fresh issuer. */
	pb = spawn(&bres, &bcmd);
	if (pb == 0)
		binder(i2, bres, bcmd, false, 0);
	close(i2);
	record(S_rebind, get(bres));
	if (result[S_rebind] != 0) {
		(void)kill(pa, SIGKILL);
		(void)reap(pa);
		(void)reap(pb);
		return;
	}
	pc = spawn(&cres, &ccmd);
	if (pc == 0)
		client(cres, "rebind", true);
	record(S_rebind_get, get(cres));
	put(bcmd, 1);
	record(S_rebind_call, get(cres));
	(void)reap(pc);
	put(acmd, 1);
	record(S_old_line_get, get(ares));
	(void)reap(pa);
	close(cres);
	close(ccmd);

	/* A line pending on the bound listener when it is shut down. */
	pc = spawn(&cres, &ccmd);
	if (pc == 0)
		client(cres, "shut", true);
	record(S_shut_line_get, get(cres));
	put(bcmd, 2);
	record(S_shut_rebind, get(bres));
	record(S_shut_old_pending, get(bres));
	/*
	 * Stop the binder before the client's answer: its exit closes both
	 * listeners, which ends the client's call even if the rebind did not
	 * drop the line (shut_old_pending, recorded already, shows that), so
	 * no regression can hold the boot here.
	 */
	put(bcmd, 1);
	record(S_rebinder_exit, reap(pb));
	record(S_shut_line_call, get(cres));
	(void)reap(pc);
}

int
main(int argc __unused, char *argv[])
{
	static char init[] = "/sbin/init";

	if (getpid() != 1) {
		fprintf(stderr, "channel_inject_init: runs only as PID 1\n");
		return (2);
	}
	/* A stand-in that exits early must not take PID 1 with it. */
	(void)signal(SIGPIPE, SIG_IGN);
	/* A fixture that dies before "done" leaves this: the case fails. */
	(void)kenv(KENV_SET, CI_KENV_STARTED, __DECONST(char *, "1"), 2);
	run();
	(void)signal(SIGPIPE, SIG_DFL);
	(void)kenv(KENV_SET, CI_KENV_DONE, __DECONST(char *, "1"), 2);
	argv[0] = init;
	execv(init, argv);
	/* Nothing to hand PID 1 to: the boot stops here, visibly. */
	return (1);
}
