/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

/*
 * Per-program lines and the system route, slice S4a of
 * channel-ipc-promotion.md (5.3, 5.6.1, 5.6.3).
 *
 * A process's route (cap_process(2)) is a connector it installed (SET),
 * the explicit "no route" (SET_NONE), or nothing: then, in prison0 and not
 * for PID 1, the kernel's system route.  GET returns the process's own
 * line, connected on first use.  The stand-in server is the test itself:
 * a listener whose connector each case installs.  The system route's bind
 * needs an issuer PID 1 created, so its cases run in a boot of their own
 * whose PID 1 is channel_inject_init (pid1_system_route reads what it
 * recorded).
 *
 * Every wait is a blocking accept, receive, read, kevent or waitpid, or a
 * test-kernel hold (debug.chan.test_hold_line*); nothing sleeps or polls.
 */

#include <sys/param.h>
#include <sys/cap_authority.h>
#include <sys/cap_process.h>
#include <sys/capsicum.h>
#include <sys/channel.h>
#include <sys/event.h>
#include <sys/jail.h>
#include <sys/kenv.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <sys/uio.h>
#include <sys/user.h>
#include <sys/wait.h>

#include <bsm/libbsm.h>

#include <atf-c.h>
#include <errno.h>
#include <fcntl.h>
#include <jail.h>
#include <kenv.h>
#include <limits.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "channel_inject.h"

#define	ERRNO_OF(x)	((x) == -1 ? errno : 0)
/* A uid nothing else in the guest runs as: its RLIMIT_SBSIZE use is ours. */
#define	UID_ALT		60123

static u_int
recvspace(void)
{
	u_int v;
	size_t len = sizeof(v);

	ATF_REQUIRE(sysctlbyname("kern.ipc.chan.recvspace", &v, &len, NULL,
	    0) == 0);
	return (v);
}

static bool
sysroute_armed(void)
{
	int v;
	size_t len = sizeof(v);

	ATF_REQUIRE(sysctlbyname("kern.ipc.chan.sysroute_armed", &v, &len,
	    NULL, 0) == 0);
	return (v != 0);
}

/* PID 1 is Capsule (the capability plane is on). */
static bool
pid1_is_capsule(void)
{
	struct kinfo_proc kp;
	size_t len = sizeof(kp);
	int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_PID, 1 };

	ATF_REQUIRE(sysctl(mib, nitems(mib), &kp, &len, NULL, 0) == 0);
	return (strcmp(kp.ki_comm, "capsule") == 0);
}

/*
 * The PID 1 fixture's boot leaves the system route bound to a listener
 * that exited: its default-route cases do not describe this boot.
 */
static void
not_fixture_boot(void)
{
	char val[8];

	if (kenv(KENV_GET, CI_KENV_STARTED, val, sizeof(val)) != -1)
		atf_tc_skip("the PID 1 fixture's boot: run "
		    "channel_inject_test:pid1_system_route alone there");
}

static uint64_t
sysroute_bound(void)
{
	uint64_t v;
	size_t len = sizeof(v);

	ATF_REQUIRE(sysctlbyname("kern.ipc.chan.sysroute_bound", &v, &len,
	    NULL, 0) == 0);
	return (v);
}

static int
get_line(void)
{
	return (cap_process(MAC_CAP_PROCESS_GET, -1, 0, NULL));
}

static int
route(int op, int fd)
{
	return (cap_process(op, fd, getuid(), NULL));
}

/* The stand-in server: a listener whose connector a client installs. */
static void
server(int L[2])
{
	/* Neither close-on-exec nor close-on-fork: children install it. */
	ATF_REQUIRE_MSG(chan_listen(L, CHAN_NONBLOCK, 0x5a, 4) == 0,
	    "chan_listen: %s", strerror(errno));
}

static void
info(int fd, struct chan_info *ci)
{
	memset(ci, 0, sizeof(*ci));
	ATF_REQUIRE_MSG(chan_ctl(fd, CHAN_CTL_INFO, ci) == 0,
	    "CHAN_CTL_INFO: %s", strerror(errno));
}

static uint64_t
end_id(int fd)
{
	struct chan_info ci;

	info(fd, &ci);
	return (ci.ci_end);
}

static u_int
pending(int lfd)
{
	struct chan_info ci;

	info(lfd, &ci);
	return (ci.ci_pending);
}

/* Accept the next line, which is already pending. */
static int
take(int lfd, struct chan_info *ci)
{
	int fd;

	fd = chan_accept(lfd, 0, ci);
	ATF_REQUIRE_MSG(fd >= 0, "chan_accept: %s", strerror(errno));
	return (fd);
}

static pid_t
peer_pid(const struct chan_info *ci)
{
	return (audit_token_to_pid(ci->ci_peer.cs_token));
}

/*
 * fd's peer is gone now: the closes these cases check are synchronous, so
 * nothing is waited for.  CHAN_CTL_INFO says so, and a kevent that does
 * not wait reports EV_EOF.
 */
static void
check_peer_gone(int fd)
{
	struct timespec zero = { 0, 0 };
	struct chan_info ci;
	struct kevent ev;
	int kq, n;

	info(fd, &ci);
	ATF_CHECK_EQ_MSG(CHAN_S_PEER_CLOSED, ci.ci_state, "state %u",
	    ci.ci_state);
	ATF_REQUIRE((kq = kqueue()) >= 0);
	EV_SET(&ev, fd, EVFILT_READ, EV_ADD, 0, 0, NULL);
	ATF_REQUIRE(kevent(kq, &ev, 1, NULL, 0, NULL) == 0);
	n = kevent(kq, NULL, 0, &ev, 1, &zero);
	ATF_CHECK_MSG(n == 1 && (ev.flags & EV_EOF) != 0, "no EV_EOF");
	close(kq);
}

/* Receive one message on fd, blocking; returns its stamp. */
static void
recv_stamp(int fd, struct chan_stamp *st, char *buf, size_t len)
{
	struct chan_msg m;

	memset(&m, 0, sizeof(m));
	m.cm_data = buf;
	m.cm_len = len;
	m.cm_stamp = st;
	ATF_REQUIRE_MSG(chan_recv(fd, &m, CHAN_WAIT, NULL) == 0,
	    "chan_recv: %s", strerror(errno));
}

static int
send_text(int fd, const char *text)
{
	struct chan_msg m;

	memset(&m, 0, sizeof(m));
	m.cm_data = __DECONST(char *, text);
	m.cm_len = strlen(text);
	return (chan_send(fd, &m, 0, NULL));
}

static void
helper_path(const atf_tc_t *tc, char *buf, size_t len)
{
	snprintf(buf, len, "%s/channel_inject_helper",
	    atf_tc_get_config_var(tc, "srcdir"));
	ATF_REQUIRE_MSG(access(buf, X_OK) == 0, "%s: %s", buf,
	    strerror(errno));
}

/* Ints between a test and its children over a pipe. */
static void
put(int fd, int v)
{
	ATF_REQUIRE(write(fd, &v, sizeof(v)) == sizeof(v));
}

static int
get(int fd)
{
	int v;

	ATF_REQUIRE_MSG(read(fd, &v, sizeof(v)) == sizeof(v),
	    "the child ended early");
	return (v);
}

/* In a child: report and never return into ATF. */
static void
cput(int fd, int v)
{
	if (write(fd, &v, sizeof(v)) != sizeof(v))
		_exit(1);
}

static int
cget(int fd)
{
	int v;

	if (read(fd, &v, sizeof(v)) != sizeof(v))
		_exit(1);
	return (v);
}

/*
 * fork(2) for a case: the parent closes its copies of the child's pipe
 * ends (res[1], cmd[0]), so a child that dies early ends the parent's
 * read at once instead of leaving it waiting.
 */
static pid_t
cfork(int *res, int *cmd)
{
	pid_t pid;

	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid > 0) {
		if (res != NULL) {
			close(res[1]);
			res[1] = -1;
		}
		if (cmd != NULL) {
			close(cmd[0]);
			cmd[0] = -1;
		}
	}
	return (pid);
}

static void
reap(pid_t pid)
{
	int status;

	ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
	ATF_REQUIRE_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "child status %#x", status);
}

/*
 * 5.3 (N9, moved from S1): a pair made with charge_fd = an accepted line
 * (CHAN_IF_BOOTSTRAP) is charged to the client's credential and the
 * RLIMIT_SBSIZE it had when it connected, not to the server's.  The client
 * runs as a uid of its own with room for three ends: its line takes two,
 * so a pair charged to it fails with ENOBUFS while the root server's own
 * pair succeeds; with room for four, the charged pair succeeds.
 */
ATF_TC(charge_fd_charges_client);
ATF_TC_HEAD(charge_fd_charges_client, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(charge_fd_charges_client, tc)
{
	struct chan_info ci;
	struct rlimit rl;
	u_int hiwat, ends;
	int L[2], P[2], Q[2], res[2], cmd[2], S;
	pid_t pid;

	hiwat = recvspace();
	server(L);
	for (ends = 3; ends <= 4; ends++) {
		ATF_REQUIRE(pipe(res) == 0 && pipe(cmd) == 0);
		pid = cfork(res, cmd);
		if (pid == 0) {
			rl.rlim_cur = rl.rlim_max = (rlim_t)ends * hiwat;
			if (setrlimit(RLIMIT_SBSIZE, &rl) == -1 ||
			    setgid(UID_ALT) == -1 || setuid(UID_ALT) == -1 ||
			    route(MAC_CAP_PROCESS_SET, L[1]) == -1)
				_exit(2);
			cput(res[1], ERRNO_OF(get_line()));
			(void)cget(cmd[0]);
			_exit(0);
		}
		ATF_REQUIRE_EQ(0, get(res[0]));
		S = take(L[0], &ci);
		ATF_CHECK((ci.ci_flags & CHAN_IF_BOOTSTRAP) != 0);
		ATF_CHECK_EQ(pid, peer_pid(&ci));
		if (ends == 3) {
			ATF_CHECK_EQ(ENOBUFS, ERRNO_OF(chan_pair(P, 0, S)));
			/* The server's own credential has room. */
			ATF_REQUIRE_EQ(0, ERRNO_OF(chan_pair(Q, 0, -1)));
			close(Q[0]);
			close(Q[1]);
		} else {
			ATF_REQUIRE_EQ(0, ERRNO_OF(chan_pair(P, 0, S)));
			/* Its ends are the client's: a fifth does not fit. */
			ATF_CHECK_EQ(ENOBUFS, ERRNO_OF(chan_pair(Q, 0, S)));
			close(P[0]);
			close(P[1]);
		}
		put(cmd[1], 1);
		reap(pid);
		close(S);
		close(res[0]);
		close(res[1]);
		close(cmd[0]);
		close(cmd[1]);
	}
}

/*
 * The first GET connects once; later GETs return the same end.  The
 * descriptor is close-on-exec and close-on-fork, both locked, and cannot
 * be transferred (5.6.1), by a channel or by a unix(4) socket.
 */
ATF_TC_WITHOUT_HEAD(get_connects_once);
ATF_TC_BODY(get_connects_once, tc)
{
	struct chan_info ci;
	struct msghdr mh;
	struct cmsghdr *cm;
	struct iovec iov;
	union {
		struct cmsghdr hdr;
		char buf[CMSG_SPACE(sizeof(int))];
	} cbuf;
	struct chan_msg m;
	int L[2], P[2], U[2], a, b, s, state;
	char c = 'x';

	server(L);
	ATF_REQUIRE_EQ(0, ERRNO_OF(route(MAC_CAP_PROCESS_SET, L[1])));
	ATF_REQUIRE((a = get_line()) >= 0);
	ATF_REQUIRE((b = get_line()) >= 0);
	ATF_CHECK(a != b);
	ATF_CHECK_EQ(end_id(a), end_id(b));
	ATF_CHECK_EQ(1, pending(L[0]));
	s = take(L[0], &ci);
	ATF_CHECK((ci.ci_flags & CHAN_IF_BOOTSTRAP) != 0);
	ATF_CHECK_EQ(getpid(), peer_pid(&ci));
	ATF_CHECK_EQ(EAGAIN, ERRNO_OF(chan_accept(L[0], 0, NULL)));

	ATF_CHECK_EQ(FD_CLOEXEC | FD_CLOFORK, fcntl(a, F_GETFD) &
	    (FD_CLOEXEC | FD_CLOFORK));
	ATF_REQUIRE(cap_xfer_get(a, &state) == 0);
	ATF_CHECK_EQ(CAP_XFER_NONE, state);
	ATF_REQUIRE(cap_cloexec_get(a, &state) == 0);
	ATF_CHECK_EQ(CAP_CLOEXEC_LOCKED, state);
	ATF_REQUIRE(cap_clofork_get(a, &state) == 0);
	ATF_CHECK_EQ(CAP_CLOFORK_LOCKED, state);

	ATF_REQUIRE(chan_pair(P, 0, -1) == 0);
	memset(&m, 0, sizeof(m));
	m.cm_data = &c;
	m.cm_len = 1;
	m.cm_fds = &a;
	m.cm_nfds = 1;
	ATF_CHECK_EQ(ENOTCAPABLE, ERRNO_OF(chan_send(P[0], &m, 0, NULL)));

	ATF_REQUIRE(socketpair(PF_LOCAL, SOCK_STREAM, 0, U) == 0);
	memset(&mh, 0, sizeof(mh));
	iov.iov_base = &c;
	iov.iov_len = 1;
	mh.msg_iov = &iov;
	mh.msg_iovlen = 1;
	mh.msg_control = cbuf.buf;
	mh.msg_controllen = sizeof(cbuf.buf);
	cm = CMSG_FIRSTHDR(&mh);
	cm->cmsg_level = SOL_SOCKET;
	cm->cmsg_type = SCM_RIGHTS;
	cm->cmsg_len = CMSG_LEN(sizeof(int));
	memcpy(CMSG_DATA(cm), &a, sizeof(int));
	ATF_CHECK_EQ(ENOTCAPABLE, ERRNO_OF(sendmsg(U[0], &mh, 0)));
	close(s);
}

/*
 * A line the server closed is dead: GET gives ECONNRESET, every time,
 * until the image execs or exits.  A forked child and an exec'd image each
 * connect afresh through the same route.
 */
ATF_TC(dead_line_until_exec);
ATF_TC_HEAD(dead_line_until_exec, tc)
{
}
ATF_TC_BODY(dead_line_until_exec, tc)
{
	struct chan_info ci;
	char helper[PATH_MAX];
	int L[2], res[2], cmd[2], out[2], in[2], s, t, u, err;
	uintmax_t helper_end;
	uint64_t first;
	pid_t pid, child;
	FILE *f;

	helper_path(tc, helper, sizeof(helper));
	server(L);
	ATF_REQUIRE(pipe(res) == 0 && pipe(cmd) == 0 && pipe(out) == 0 &&
	    pipe(in) == 0);
	pid = cfork(res, NULL);
	if (pid == 0) {
		int fd2, cres[2], ccmd[2];

		if (route(MAC_CAP_PROCESS_SET, L[1]) == -1 ||
		    get_line() == -1)
			_exit(2);
		cput(res[1], 0);
		(void)cget(cmd[0]);	/* the server closed the line */
		cput(res[1], ERRNO_OF(get_line()));
		cput(res[1], ERRNO_OF(get_line()));
		if (pipe(cres) == -1 || pipe(ccmd) == -1)
			_exit(2);
		child = fork();
		if (child == 0) {
			fd2 = get_line();
			cput(cres[1], fd2 >= 0 ? 0 : errno);
			(void)cget(ccmd[0]);
			_exit(0);
		}
		cput(res[1], child);
		cput(res[1], cget(cres[0]));
		(void)cget(cmd[0]);	/* the child's line was accepted */
		cput(ccmd[1], 0);
		(void)waitpid(child, NULL, 0);
		if (dup2(out[1], STDOUT_FILENO) == -1 ||
		    dup2(in[0], STDIN_FILENO) == -1)
			_exit(2);
		close(in[1]);
		execl(helper, "channel_inject_helper", "getwait", (char *)NULL);
		_exit(127);
	}
	ATF_REQUIRE_EQ(0, get(res[0]));
	s = take(L[0], &ci);
	first = ci.ci_peer_end;
	close(s);
	put(cmd[1], 1);
	ATF_CHECK_EQ(ECONNRESET, get(res[0]));
	ATF_CHECK_EQ(ECONNRESET, get(res[0]));
	child = get(res[0]);
	ATF_CHECK_EQ(0, get(res[0]));
	t = take(L[0], &ci);
	ATF_CHECK_EQ(child, peer_pid(&ci));
	ATF_CHECK(ci.ci_peer_end != first);
	put(cmd[1], 1);
	close(out[1]);
	close(in[0]);
	f = fdopen(out[0], "r");
	ATF_REQUIRE(f != NULL);
	ATF_REQUIRE_EQ(2, fscanf(f, "%d %ju", &err, &helper_end));
	ATF_CHECK_EQ_MSG(0, err, "the exec'd image's GET: %s", strerror(err));
	u = take(L[0], &ci);
	close(in[1]);		/* the helper may exit now */
	ATF_CHECK_EQ(pid, peer_pid(&ci));
	ATF_CHECK_EQ(helper_end, ci.ci_peer_end);
	ATF_CHECK(ci.ci_peer_end != first);
	reap(pid);
	close(t);
	close(u);
}

/*
 * A forked child has no line of its own until its first GET, which
 * connects anew: the server sees the child's pid in ci_peer.
 */
ATF_TC_WITHOUT_HEAD(fork_child_own_line);
ATF_TC_BODY(fork_child_own_line, tc)
{
	struct chan_info ci;
	int L[2], res[2], cmd[2], a, s, t;
	pid_t pid;

	server(L);
	ATF_REQUIRE_EQ(0, ERRNO_OF(route(MAC_CAP_PROCESS_SET, L[1])));
	ATF_REQUIRE((a = get_line()) >= 0);
	s = take(L[0], &ci);
	ATF_CHECK_EQ(getpid(), peer_pid(&ci));
	ATF_REQUIRE(pipe(res) == 0 && pipe(cmd) == 0);
	pid = cfork(res, cmd);
	if (pid == 0) {
		int fd;

		/* The parent's descriptor did not survive the fork. */
		cput(res[1], fcntl(a, F_GETFD) == -1 ? errno : 0);
		fd = get_line();
		cput(res[1], fd >= 0 ? 0 : errno);
		(void)cget(cmd[0]);
		_exit(0);
	}
	ATF_CHECK_EQ(EBADF, get(res[0]));
	ATF_CHECK_EQ(0, get(res[0]));
	t = take(L[0], &ci);
	ATF_CHECK_EQ(pid, peer_pid(&ci));
	ATF_CHECK(ci.ci_peer_end != end_id(a));
	put(cmd[1], 1);
	reap(pid);
	close(s);
	close(t);
}

/*
 * rfork(2) without RFFDG shares the descriptor table, so the child can
 * send on its parent's line; the stamp of each message names the sender,
 * the child (5.6.1 "Identity").
 */
ATF_TC_WITHOUT_HEAD(rfork_shared_table_stamp);
ATF_TC_BODY(rfork_shared_table_stamp, tc)
{
	struct chan_info ci;
	struct chan_stamp st;
	char buf[16];
	int L[2], a, s;
	pid_t pid;

	server(L);
	ATF_REQUIRE_EQ(0, ERRNO_OF(route(MAC_CAP_PROCESS_SET, L[1])));
	ATF_REQUIRE((a = get_line()) >= 0);
	s = take(L[0], &ci);
	ATF_CHECK_EQ(getpid(), peer_pid(&ci));
	pid = rfork(RFPROC);
	ATF_REQUIRE(pid >= 0);
	if (pid == 0)
		_exit(send_text(a, "child") == 0 ? 0 : 1);
	reap(pid);
	recv_stamp(s, &st, buf, sizeof(buf));
	ATF_CHECK_EQ(pid, audit_token_to_pid(st.cs_token));
	ATF_CHECK_EQ(end_id(a), st.cs_end);
	ATF_REQUIRE_EQ(0, send_text(a, "parent"));
	recv_stamp(s, &st, buf, sizeof(buf));
	ATF_CHECK_EQ(getpid(), audit_token_to_pid(st.cs_token));
	close(s);
}

/*
 * exec closes the line at its point of no return: the server sees EOF
 * while the new image still runs (5.6.1, owner Q3).
 */
ATF_TC(exec_closes_line);
ATF_TC_HEAD(exec_closes_line, tc)
{
}
ATF_TC_BODY(exec_closes_line, tc)
{
	struct chan_info ci;
	char helper[PATH_MAX], up[4];
	int L[2], in[2], out[2], res[2], cmd[2], s;
	pid_t pid;

	helper_path(tc, helper, sizeof(helper));
	server(L);
	ATF_REQUIRE(pipe(in) == 0 && pipe(out) == 0);
	ATF_REQUIRE(pipe(res) == 0 && pipe(cmd) == 0);
	pid = cfork(res, cmd);
	if (pid == 0) {
		if (route(MAC_CAP_PROCESS_SET, L[1]) == -1 ||
		    get_line() == -1 || dup2(in[0], STDIN_FILENO) == -1 ||
		    dup2(out[1], STDOUT_FILENO) == -1)
			_exit(2);
		close(in[1]);
		/* Accepted before the exec: a pending line would just go. */
		cput(res[1], 0);
		(void)cget(cmd[0]);
		execl(helper, "channel_inject_helper", "wait", (char *)NULL);
		_exit(127);
	}
	close(in[0]);
	close(out[1]);
	ATF_REQUIRE_EQ(0, get(res[0]));
	s = take(L[0], &ci);
	ATF_CHECK_EQ(pid, peer_pid(&ci));
	put(cmd[1], 1);
	/* "up": the new image runs and holds its standard input open. */
	ATF_REQUIRE(read(out[0], up, 3) == 3);
	ATF_CHECK_EQ(0, waitpid(pid, NULL, WNOHANG));
	check_peer_gone(s);
	close(in[1]);
	reap(pid);
	close(s);
}

/*
 * A credential change keeps the line; the next message's stamp shows the
 * new uid (5.6.1, owner Q3).
 */
ATF_TC(setuid_keeps_line);
ATF_TC_HEAD(setuid_keeps_line, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(setuid_keeps_line, tc)
{
	struct chan_info ci;
	struct chan_stamp st;
	char buf[16];
	int L[2], res[2], cmd[2], s;
	pid_t pid;

	server(L);
	ATF_REQUIRE(pipe(res) == 0 && pipe(cmd) == 0);
	pid = cfork(res, cmd);
	if (pid == 0) {
		int a, b;
		struct chan_info c1, c2;

		if (route(MAC_CAP_PROCESS_SET, L[1]) == -1 ||
		    (a = get_line()) == -1 || send_text(a, "root") == -1 ||
		    setuid(UID_ALT) == -1 || send_text(a, "alt") == -1 ||
		    (b = get_line()) == -1 ||
		    chan_ctl(a, CHAN_CTL_INFO, &c1) == -1 ||
		    chan_ctl(b, CHAN_CTL_INFO, &c2) == -1)
			_exit(2);
		cput(res[1], c1.ci_end == c2.ci_end ? 0 : 1);
		/* Its exit would take the unaccepted line with it. */
		(void)cget(cmd[0]);
		_exit(0);
	}
	ATF_CHECK_EQ(0, get(res[0]));
	s = take(L[0], &ci);
	put(cmd[1], 1);
	reap(pid);
	recv_stamp(s, &st, buf, sizeof(buf));
	ATF_CHECK_EQ(0, audit_token_to_euid(st.cs_token));
	recv_stamp(s, &st, buf, sizeof(buf));
	ATF_CHECK_EQ(UID_ALT, audit_token_to_euid(st.cs_token));
	ATF_CHECK_EQ(pid, audit_token_to_pid(st.cs_token));
	close(s);
}

/* exit closes the line: the server sees EOF. */
ATF_TC_WITHOUT_HEAD(exit_gives_eof);
ATF_TC_BODY(exit_gives_eof, tc)
{
	struct chan_info ci;
	int L[2], res[2], cmd[2], s;
	pid_t pid;

	server(L);
	ATF_REQUIRE(pipe(res) == 0 && pipe(cmd) == 0);
	pid = cfork(res, cmd);
	if (pid == 0) {
		if (route(MAC_CAP_PROCESS_SET, L[1]) == -1 ||
		    get_line() == -1)
			_exit(2);
		cput(res[1], 0);
		(void)cget(cmd[0]);
		_exit(0);
	}
	ATF_REQUIRE_EQ(0, get(res[0]));
	s = take(L[0], &ci);
	ATF_CHECK_EQ(pid, peer_pid(&ci));
	put(cmd[1], 1);
	reap(pid);
	/* The exit closed the line before the process became a zombie. */
	check_peer_gone(s);
	close(s);
}

/* A failing first connect is returned, and the slot stays usable. */
ATF_TC_WITHOUT_HEAD(first_connect_enobufs);
ATF_TC_BODY(first_connect_enobufs, tc)
{
	struct rlimit old, rl;
	u_int hiwat;
	int L[2], a, s;

	hiwat = recvspace();
	server(L);
	ATF_REQUIRE_EQ(0, ERRNO_OF(route(MAC_CAP_PROCESS_SET, L[1])));
	ATF_REQUIRE(getrlimit(RLIMIT_SBSIZE, &old) == 0);
	rl = old;
	rl.rlim_cur = hiwat;	/* one end, not two */
	ATF_REQUIRE(setrlimit(RLIMIT_SBSIZE, &rl) == 0);
	ATF_CHECK_EQ(ENOBUFS, ERRNO_OF(get_line()));
	ATF_CHECK_EQ(ENOBUFS, ERRNO_OF(get_line()));
	ATF_CHECK_EQ(0, pending(L[0]));
	ATF_REQUIRE(setrlimit(RLIMIT_SBSIZE, &old) == 0);
	ATF_REQUIRE((a = get_line()) >= 0);
	ATF_CHECK_EQ(1, pending(L[0]));
	s = chan_accept(L[0], 0, NULL);
	ATF_CHECK(s >= 0);
	close(s);
}

/* Test-kernel hold of the line connect (CHAN_TEST_HOOKS). */
static bool
line_hold_available(void)
{
	return (sysctlbyname("debug.chan.test_hold_line", NULL, NULL, NULL,
	    0) == 0 || errno != ENOENT);
}

static void
sysctl_write(const char *name, u_int v)
{
	ATF_REQUIRE_MSG(sysctlbyname(name, NULL, NULL, &v, sizeof(v)) == 0,
	    "%s: %s", name, strerror(errno));
}

static u_int
line_waiters(void)
{
	u_int v;
	size_t len = sizeof(v);

	ATF_REQUIRE(sysctlbyname("debug.chan.test_line_waiters", &v, &len,
	    NULL, 0) == 0);
	return (v);
}

/*
 * The case's threads each report on one pipe when they are done: a GET
 * returning, or a test-kernel wait (the hold, the waiter count) ending.
 * The main thread reads the first report, so a regression that ends a
 * GET early (instead of holding or waiting) fails the case at once
 * rather than leaving the main thread asleep in a sysctl.
 */
static int done_pipe[2];

struct getter {
	pthread_t	thr;
	int		fd, err;
	char		tag;
};

static void *
getter_run(void *arg)
{
	struct getter *g = arg;

	g->fd = get_line();
	g->err = g->fd >= 0 ? 0 : errno;
	(void)write(done_pipe[1], &g->tag, 1);
	return (NULL);
}

struct waiter {
	pthread_t	thr;
	const char	*name;
	u_int		value;
	int		err;
	char		tag;
};

static void *
waiter_run(void *arg)
{
	struct waiter *w = arg;

	w->err = sysctlbyname(w->name, NULL, NULL, &w->value,
	    sizeof(w->value)) == 0 ? 0 : errno;
	(void)write(done_pipe[1], &w->tag, 1);
	return (NULL);
}

/* Start a wait of name for value; the next report must be its end. */
static void
expect_wait(const char *name, u_int value, char tag)
{
	struct waiter w = { .name = name, .value = value, .tag = tag };
	char got;

	ATF_REQUIRE(pthread_create(&w.thr, NULL, waiter_run, &w) == 0);
	ATF_REQUIRE(read(done_pipe[0], &got, 1) == 1);
	ATF_REQUIRE_MSG(got == tag, "'%c' ended before %s did", got, name);
	ATF_REQUIRE(pthread_join(w.thr, NULL) == 0);
	ATF_REQUIRE_EQ_MSG(0, w.err, "%s: %s", name, strerror(w.err));
}

/* Collect the two getters' reports. */
static void
join_getters(struct getter *a, struct getter *b)
{
	char got;

	ATF_REQUIRE(read(done_pipe[0], &got, 1) == 1);
	ATF_REQUIRE(read(done_pipe[0], &got, 1) == 1);
	ATF_REQUIRE(pthread_join(a->thr, NULL) == 0);
	ATF_REQUIRE(pthread_join(b->thr, NULL) == 0);
}

/*
 * Two threads' first GET make one connection (5.6.1): the second waits
 * for the first's connect (held on the test kernel) and gets the same
 * end.  If that connect fails, each waiter makes its own single attempt.
 */
ATF_TC(two_threads_one_connection);
ATF_TC_HEAD(two_threads_one_connection, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(two_threads_one_connection, tc)
{
	struct getter a = { .tag = 'a' }, b = { .tag = 'b' };
	u_int base;
	int L[2], M[2], s;

	if (!line_hold_available())
		atf_tc_skip("DEFERRED_TEST_KERNEL_TIER: the line connect hold "
		    "is a test-kernel hook (options CHAN_TEST_HOOKS)");
	ATF_REQUIRE(pipe(done_pipe) == 0);
	server(L);
	ATF_REQUIRE_EQ(0, ERRNO_OF(route(MAC_CAP_PROCESS_SET, L[1])));

	/* Success: one connection, both threads get its end. */
	sysctl_write("debug.chan.test_hold_line", 1);
	ATF_REQUIRE(pthread_create(&a.thr, NULL, getter_run, &a) == 0);
	expect_wait("debug.chan.test_hold_line_wait", 1, 'h');
	base = line_waiters();
	ATF_REQUIRE(pthread_create(&b.thr, NULL, getter_run, &b) == 0);
	expect_wait("debug.chan.test_line_waiters", base + 1, 'w');
	sysctl_write("debug.chan.test_hold_line_release", 1);
	join_getters(&a, &b);
	ATF_REQUIRE_EQ(0, a.err);
	ATF_REQUIRE_EQ(0, b.err);
	ATF_CHECK_EQ(end_id(a.fd), end_id(b.fd));
	ATF_CHECK_EQ(1, pending(L[0]));
	s = chan_accept(L[0], 0, NULL);
	ATF_REQUIRE(s >= 0);
	ATF_CHECK_EQ(EAGAIN, ERRNO_OF(chan_accept(L[0], 0, NULL)));
	close(s);
	close(a.fd);
	close(b.fd);

	/*
	 * A failed connect: the held connect finds its listener shut down
	 * (ECONNRESET), and the waiter, woken to an empty slot, makes its
	 * own attempt, which fails the same way.  A route change first
	 * ends the line made above.
	 */
	ATF_REQUIRE_EQ(0, ERRNO_OF(route(MAC_CAP_PROCESS_SET, L[1])));
	sysctl_write("debug.chan.test_hold_line", 1);
	ATF_REQUIRE(pthread_create(&a.thr, NULL, getter_run, &a) == 0);
	expect_wait("debug.chan.test_hold_line_wait", 1, 'h');
	base = line_waiters();
	ATF_REQUIRE(pthread_create(&b.thr, NULL, getter_run, &b) == 0);
	expect_wait("debug.chan.test_line_waiters", base + 1, 'w');
	ATF_REQUIRE(chan_ctl(L[0], CHAN_CTL_SHUTDOWN, NULL) == 0);
	sysctl_write("debug.chan.test_hold_line_release", 1);
	join_getters(&a, &b);
	ATF_CHECK_EQ(ECONNRESET, a.err);
	ATF_CHECK_EQ(ECONNRESET, b.err);
	ATF_CHECK_EQ(0, pending(L[0]));
	/* The slot stays usable: a new route's first GET connects. */
	server(M);
	ATF_REQUIRE_EQ(0, ERRNO_OF(route(MAC_CAP_PROCESS_SET, M[1])));
	ATF_REQUIRE(get_line() >= 0);
	ATF_CHECK_EQ(1, pending(M[0]));
}

/*
 * A GET that found its line and races another thread's route change (the
 * change ends the line, chan_line_close()) is made again on the new route,
 * as a route change during a connect is (S4b evidence; fix 2fefdb0581d):
 * before the fix it answered ECONNRESET, the error of a line its server
 * ended, which lasts until exec.  The test kernel's live line hold stops
 * the GET between finding the line and checking it, so the route change
 * lands in that window every time.
 */
ATF_TC(get_racing_route_change);
ATF_TC_HEAD(get_racing_route_change, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(get_racing_route_change, tc)
{
	struct getter a = { .tag = 'a' };
	int L[2], M[2], fd;
	char got;

	if (sysctlbyname("debug.chan.test_hold_live", NULL, NULL, NULL,
	    0) == -1 && errno == ENOENT)
		atf_tc_skip("DEFERRED_TEST_KERNEL_TIER: the live line hold is "
		    "a test-kernel hook (options CHAN_TEST_HOOKS)");
	ATF_REQUIRE(pipe(done_pipe) == 0);
	server(L);
	server(M);
	ATF_REQUIRE_EQ(0, ERRNO_OF(route(MAC_CAP_PROCESS_SET, L[1])));
	ATF_REQUIRE((fd = get_line()) >= 0);
	close(fd);
	ATF_REQUIRE_EQ(1, pending(L[0]));

	/* The next GET finds that line and is held before its check. */
	sysctl_write("debug.chan.test_hold_live", 1);
	ATF_REQUIRE(pthread_create(&a.thr, NULL, getter_run, &a) == 0);
	expect_wait("debug.chan.test_hold_live_wait", 1, 'h');
	/* Another thread's route change ends it meanwhile. */
	ATF_REQUIRE_EQ(0, ERRNO_OF(route(MAC_CAP_PROCESS_SET, M[1])));
	ATF_CHECK_EQ(0, pending(L[0]));
	sysctl_write("debug.chan.test_hold_live_release", 1);
	ATF_REQUIRE(read(done_pipe[0], &got, 1) == 1 && got == 'a');
	ATF_REQUIRE(pthread_join(a.thr, NULL) == 0);
	ATF_REQUIRE_EQ_MSG(0, a.err, "the racing GET failed: %s (want a line "
	    "on the new route)", strerror(a.err));
	ATF_CHECK_EQ_MSG(1, pending(M[0]), "the racing GET's line is not on "
	    "the new route");
	close(a.fd);
}

static void
jail_in(void)
{
	char name[32];

	snprintf(name, sizeof(name), "chaninject%d", getpid());
	if (jail_setv(JAIL_CREATE | JAIL_ATTACH, "name", name, "path", "/",
	    NULL) == -1)
		_exit(3);
}

/*
 * A route installed in prison0 gives EPERM in a jail (5.6.1, "as today");
 * a jailed process with nothing installed has no route: ENOENT.
 */
ATF_TC(jail_routes);
ATF_TC_HEAD(jail_routes, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(jail_routes, tc)
{
	int L[2], res[2];
	pid_t pid;

	server(L);
	ATF_REQUIRE(pipe(res) == 0);
	pid = cfork(res, NULL);
	if (pid == 0) {
		if (route(MAC_CAP_PROCESS_SET, L[1]) == -1)
			_exit(2);
		jail_in();
		cput(res[1], ERRNO_OF(get_line()));
		_exit(0);
	}
	ATF_CHECK_EQ(EPERM, get(res[0]));
	reap(pid);
	ATF_CHECK_EQ(0, pending(L[0]));
	close(res[0]);
	ATF_REQUIRE(pipe(res) == 0);
	pid = cfork(res, NULL);
	if (pid == 0) {
		if (route(MAC_CAP_PROCESS_CLEAR, -1) == -1)
			_exit(2);
		jail_in();
		cput(res[1], ERRNO_OF(get_line()));
		_exit(0);
	}
	ATF_CHECK_EQ(ENOENT, get(res[0]));
	reap(pid);
}

/*
 * SET_NONE is the explicit "no route": GET gives ENOENT, INFO reports no
 * route, a fork child inherits it and an exec'd image keeps it; CLEAR
 * restores the default, the system route.
 */
ATF_TC(set_none);
ATF_TC_HEAD(set_none, tc)
{
}
ATF_TC_BODY(set_none, tc)
{
	struct mac_cap_process_info pi;
	struct chan_info ci;
	char helper[PATH_MAX];
	int L[2], res[2], out[2], err, a;
	uint64_t first;
	uintmax_t end;
	pid_t pid;
	FILE *f;

	not_fixture_boot();
	helper_path(tc, helper, sizeof(helper));
	server(L);
	ATF_REQUIRE_EQ(0, ERRNO_OF(route(MAC_CAP_PROCESS_SET, L[1])));
	ATF_REQUIRE((a = get_line()) >= 0);
	first = end_id(a);
	ATF_CHECK_EQ(1, pending(L[0]));
	ATF_REQUIRE_EQ(0, ERRNO_OF(route(MAC_CAP_PROCESS_SET_NONE, -1)));
	ATF_CHECK_EQ(ENOENT, ERRNO_OF(get_line()));
	/* The route change ended the line: dropped, and dead for its holders. */
	ATF_CHECK_EQ(0, pending(L[0]));
	ATF_CHECK_EQ(ECONNRESET, ERRNO_OF(send_text(a, "x")));
	close(a);
	ATF_REQUIRE(cap_process(MAC_CAP_PROCESS_INFO, -1, 0, &pi) == 0);
	ATF_CHECK_EQ(0, pi.present);

	ATF_REQUIRE(pipe(res) == 0 && pipe(out) == 0);
	pid = cfork(res, NULL);
	if (pid == 0) {
		cput(res[1], ERRNO_OF(get_line()));
		if (dup2(out[1], STDOUT_FILENO) == -1)
			_exit(2);
		execl(helper, "channel_inject_helper", "get", (char *)NULL);
		_exit(127);
	}
	ATF_CHECK_EQ(ENOENT, get(res[0]));
	close(out[1]);
	f = fdopen(out[0], "r");
	ATF_REQUIRE(f != NULL);
	ATF_REQUIRE_EQ(2, fscanf(f, "%d %ju", &err, &end));
	ATF_CHECK_EQ_MSG(ENOENT, err, "exec'd image: %s", strerror(err));
	reap(pid);
	ATF_CHECK_EQ(0, pending(L[0]));

	/*
	 * CLEAR: the default route again.  On a boot whose PID 1 created an
	 * issuer it is the system route (unbound here: the line waits on
	 * it); otherwise there is none (default_route).
	 */
	ATF_REQUIRE_EQ(0, ERRNO_OF(route(MAC_CAP_PROCESS_CLEAR, -1)));
	if (!sysroute_armed()) {
		ATF_CHECK_EQ(ENOENT, ERRNO_OF(get_line()));
		return;
	}
	ATF_REQUIRE_MSG((a = get_line()) >= 0, "GET after CLEAR: %s",
	    strerror(errno));
	info(a, &ci);
	ATF_CHECK_EQ(CHAN_S_CONNECTED, ci.ci_state);
	ATF_CHECK(ci.ci_end != first);
}

/*
 * The default route of a prison0 process with nothing installed (design
 * 15): none until PID 1 creates an issuer (stock init, a test-local
 * SwitchBoard: GET is ENOENT, as on dev), the system route once it has
 * (Capsule's boots, the PID 1 fixture's).  Before a bind, a line on it
 * waits on the rendezvous: connected, with no listener's cookie, and
 * taken off by its client's exit (the fixture checks the queue itself).
 * Each tier shows one of the two; the fixture shows the change.
 */
ATF_TC_WITHOUT_HEAD(default_route);
ATF_TC_BODY(default_route, tc)
{
	struct chan_info ci;
	int a;

	not_fixture_boot();
	/*
	 * Only PID 1 arms the route, and of the PID 1 programs only Capsule
	 * (here) creates an issuer, before it starts SwitchBoard: under
	 * Capsule it must be armed, under any other PID 1 (stock init on the
	 * plane-off and stack tiers) unarmed.
	 */
	if (!pid1_is_capsule())
		ATF_CHECK_MSG(!sysroute_armed(), "the system route is armed "
		    "though PID 1 is not Capsule");
	else
		ATF_CHECK_MSG(sysroute_armed(), "the system route is not armed "
		    "though PID 1 is Capsule");
	ATF_REQUIRE_EQ(0, ERRNO_OF(route(MAC_CAP_PROCESS_CLEAR, -1)));
	if (!sysroute_armed()) {
		printf("no issuer of PID 1's in this boot: no default route\n");
		ATF_CHECK_EQ(ENOENT, ERRNO_OF(get_line()));
		return;
	}
	printf("PID 1 created an issuer: the system route is the default\n");
	ATF_REQUIRE_MSG((a = get_line()) >= 0, "GET: %s", strerror(errno));
	info(a, &ci);
	ATF_CHECK_EQ(CHAN_S_CONNECTED, ci.ci_state);
	if (sysroute_bound() == 0)
		ATF_CHECK_EQ(0, ci.ci_cookie);
}

/*
 * A route change ends the line (5.6.1): the server sees it closed, a
 * pending server end is dropped, old descriptors give ECONNRESET.  So a
 * CLEAR/GET or SET/GET loop leaves at most one line outside the backlog.
 */
ATF_TC_WITHOUT_HEAD(route_change_ends_line);
ATF_TC_BODY(route_change_ends_line, tc)
{
	struct chan_info ci;
	int L[2], fd[4], s, i;

	server(L);
	ATF_REQUIRE_EQ(0, ERRNO_OF(route(MAC_CAP_PROCESS_SET, L[1])));
	ATF_REQUIRE((fd[0] = get_line()) >= 0);
	s = take(L[0], &ci);
	/* An accepted line: its server sees the end at once. */
	ATF_REQUIRE_EQ(0, ERRNO_OF(route(MAC_CAP_PROCESS_SET, L[1])));
	check_peer_gone(s);
	ATF_CHECK_EQ(ECONNRESET, ERRNO_OF(send_text(fd[0], "x")));
	close(s);
	/* Unaccepted lines: each change drops the previous one. */
	for (i = 1; i < 4; i++) {
		ATF_REQUIRE((fd[i] = get_line()) >= 0);
		ATF_CHECK_EQ(1, pending(L[0]));
		ATF_REQUIRE_EQ(0, ERRNO_OF(route(MAC_CAP_PROCESS_SET, L[1])));
		ATF_CHECK_EQ(0, pending(L[0]));
		ATF_CHECK_EQ(ECONNRESET, ERRNO_OF(send_text(fd[i], "x")));
	}
	for (i = 0; i < 4; i++)
		close(fd[i]);
}

/*
 * A line waits outside its listener's backlog (5.3): with a backlog of
 * one, a pending line and one connection fit, a second connection is
 * EAGAIN.
 */
ATF_TC_WITHOUT_HEAD(backlog_exempts_line);
ATF_TC_BODY(backlog_exempts_line, tc)
{
	int L[2], c;

	ATF_REQUIRE(chan_listen(L, CHAN_NONBLOCK, 0x5b, 1) == 0);
	ATF_REQUIRE_EQ(0, ERRNO_OF(route(MAC_CAP_PROCESS_SET, L[1])));
	ATF_REQUIRE(get_line() >= 0);
	ATF_CHECK_EQ(1, pending(L[0]));
	c = chan_connect(L[1], 0);
	ATF_CHECK_MSG(c >= 0, "the first connection: %s", strerror(errno));
	ATF_CHECK_EQ(2, pending(L[0]));
	ATF_CHECK_EQ(EAGAIN, ERRNO_OF(chan_connect(L[1], 0)));
	ATF_CHECK_EQ(2, pending(L[0]));
}

/*
 * CHAN_CTL_BIND_SYSTEM refusals that need no issuer of PID 1's: a
 * descriptor that is not an issuer (EPERM), no descriptor (EBADF), and
 * a channel descriptor that is not a listener (EINVAL).
 */
ATF_TC_WITHOUT_HEAD(bind_refusals);
ATF_TC_BODY(bind_refusals, tc)
{
	int L[2], P[2], p[2], bad = -1;
	uint64_t bound;

	/* The boot's SwitchBoard may hold it (plane on, channel S4b). */
	bound = sysroute_bound();
	server(L);
	ATF_REQUIRE(chan_pair(P, 0, -1) == 0);
	ATF_REQUIRE(pipe(p) == 0);
	ATF_CHECK_EQ(EPERM, ERRNO_OF(chan_ctl(L[0], CHAN_CTL_BIND_SYSTEM,
	    &p[0])));
	ATF_CHECK_EQ(EPERM, ERRNO_OF(chan_ctl(L[0], CHAN_CTL_BIND_SYSTEM,
	    &P[0])));
	ATF_CHECK_EQ(EBADF, ERRNO_OF(chan_ctl(L[0], CHAN_CTL_BIND_SYSTEM,
	    &bad)));
	ATF_CHECK_EQ(EINVAL, ERRNO_OF(chan_ctl(L[1], CHAN_CTL_BIND_SYSTEM,
	    &p[0])));
	ATF_CHECK_EQ(EINVAL, ERRNO_OF(chan_ctl(P[0], CHAN_CTL_BIND_SYSTEM,
	    &p[0])));
	/* No refused bind changed who holds the route. */
	ATF_CHECK_EQ(bound, sysroute_bound());
}

/*
 * A test issuer (options MAC_CAPABILITY_TEST_PERMISSIVE, created off
 * PID 1) never binds the system route: EPERM.
 */
ATF_TC(bind_refuses_test_issuer);
ATF_TC_HEAD(bind_refuses_test_issuer, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(bind_refuses_test_issuer, tc)
{
	int L[2], ti;

	ti = auth_issuer(0);
	if (ti == -1)
		atf_tc_skip("DEFERRED_STACK_TIER: no test issuer here (%s)",
		    strerror(errno));
	server(L);
	ATF_CHECK_EQ(EPERM, ERRNO_OF(chan_ctl(L[0], CHAN_CTL_BIND_SYSTEM,
	    &ti)));
	ATF_CHECK_EQ(0, sysroute_bound());
	close(ti);
}

/*
 * The system route's bind, the binder's exit and the rebind (5.6.3),
 * played by the PID 1 fixture channel_inject_init at boot; see there.
 */
ATF_TC_WITHOUT_HEAD(pid1_system_route);
ATF_TC_BODY(pid1_system_route, tc)
{
	static const struct {
		const char	*name;
		int		 want;
	} steps[] = {
#define	CI_ROW(name, want)	{ #name, want },
		CI_STEPS(CI_ROW)
#undef CI_ROW
	};
	char name[KENV_MNAMELEN], val[32];
	u_int i, ti;
	size_t len;
	int got, want;

	if (kenv(KENV_GET, CI_KENV_STARTED, val, sizeof(val)) == -1)
		atf_tc_skip("DEFERRED_CHAN_PID1_BOOT: run with PLANE_OFF=1 "
		    "INIT_PATH=/usr/tests/sys/kern/channel_inject_init");
	/* Every record is required: a missing one fails, never skips. */
	ATF_REQUIRE_MSG(kenv(KENV_GET, CI_KENV_DONE, val, sizeof(val)) != -1,
	    "the PID 1 fixture started and did not finish");
	len = sizeof(ti);
	if (sysctlbyname("kern.mac_capability.test_issuer", &ti, &len, NULL,
	    0) == -1)
		ti = 0;
	for (i = 0; i < nitems(steps); i++) {
		snprintf(name, sizeof(name), CI_KENV_PREFIX "%s",
		    steps[i].name);
		if (kenv(KENV_GET, name, val, sizeof(val)) == -1) {
			ATF_CHECK_MSG(false, "%s: not recorded", steps[i].name);
			continue;
		}
		got = atoi(val);
		want = steps[i].want;
		/* The revoked test issuer exists only with test issuers on. */
		if (strcmp(steps[i].name, "bind_test_issuer") == 0 && ti != 1)
			want = -2;
		printf("%s: %d (want %d)\n", steps[i].name, got, want);
		ATF_CHECK_EQ_MSG(want, got, "%s: %d, want %d", steps[i].name,
		    got, want);
	}
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, charge_fd_charges_client);
	ATF_TP_ADD_TC(tp, get_connects_once);
	ATF_TP_ADD_TC(tp, dead_line_until_exec);
	ATF_TP_ADD_TC(tp, fork_child_own_line);
	ATF_TP_ADD_TC(tp, rfork_shared_table_stamp);
	ATF_TP_ADD_TC(tp, exec_closes_line);
	ATF_TP_ADD_TC(tp, setuid_keeps_line);
	ATF_TP_ADD_TC(tp, exit_gives_eof);
	ATF_TP_ADD_TC(tp, first_connect_enobufs);
	ATF_TP_ADD_TC(tp, two_threads_one_connection);
	ATF_TP_ADD_TC(tp, get_racing_route_change);
	ATF_TP_ADD_TC(tp, jail_routes);
	ATF_TP_ADD_TC(tp, set_none);
	ATF_TP_ADD_TC(tp, default_route);
	ATF_TP_ADD_TC(tp, route_change_ends_line);
	ATF_TP_ADD_TC(tp, backlog_exempts_line);
	ATF_TP_ADD_TC(tp, bind_refusals);
	ATF_TP_ADD_TC(tp, bind_refuses_test_issuer);
	ATF_TP_ADD_TC(tp, pid1_system_route);
	return (atf_no_error());
}
