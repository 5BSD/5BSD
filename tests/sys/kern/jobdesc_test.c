/* SPDX-License-Identifier: BSD-2-Clause */
#include <sys/types.h>
#include <sys/capsicum.h>
#include <sys/event.h>
#include <sys/ioctl.h>
#include <sys/poll.h>
#include <sys/procdesc.h>
#include <sys/socket.h>
#include <sys/wait.h>

#include <atf-c.h>
#include <errno.h>
#include <fcntl.h>
#include <libutil.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <termios.h>
#include <unistd.h>

#include "mac_capability_ioctl.h"
#include "mac_capability_coalition_proto.h"

/* Keep each process before exec until the parent has finished with it. */
static pid_t
member(int *pd)
{
	pid_t pid;

	pid = pdfork(pd, PD_CLOEXEC);
	if (pid == 0) {
		/* Avoid pinning sibling zombies through inherited procdescs. */
		closefrom(3);
		alarm(15);
		for (;;)
			pause();
	}
	ATF_REQUIRE_MSG(pid > 0, "pdfork: %s", strerror(errno));
	return (pid);
}

static void
reap(int job, int pd, pid_t pid)
{
	int status;

	ATF_REQUIRE_EQ(pid, pgdwait(job, &status, WEXITED, NULL, NULL));
	ATF_REQUIRE(WIFSIGNALED(status));
	ATF_REQUIRE_EQ(SIGKILL, WTERMSIG(status));
	close(pd);
}

ATF_TC_WITHOUT_HEAD(group);
ATF_TC_BODY(group, tc)
{
	int a, b, pg, view, sd, status;
	pid_t leader, child;

	leader = member(&a);
	child = member(&b);
	pg = pgdcreate(a, 0);
	ATF_REQUIRE_MSG(pg >= 0, "pgdcreate: %s", strerror(errno));
	ATF_CHECK_EQ(leader, pgdgetid(pg));
	ATF_CHECK(fcntl(pg, F_GETFD) & FD_CLOEXEC);
	ATF_CHECK_ERRNO(EALREADY, pgdcreate(a, 0) == -1);
	ATF_REQUIRE_EQ(0, pdsetpgid(b, pg));
	view = pdgetpgrp(b);
	ATF_REQUIRE_EQ(leader, pgdgetid(view));
	sd = pdgetsid(b);
	ATF_CHECK_EQ(getsid(0), sdgetid(sd));
	ATF_CHECK_ERRNO(EINVAL, pgdgetid(sd) == -1);
	ATF_CHECK_ERRNO(ENOTCAPABLE, pgdkill(view, 0) == -1);
	ATF_CHECK_ERRNO(ENOTCAPABLE, pdsetpgid(b, view) == -1);
	ATF_CHECK_ERRNO(ENOTCAPABLE, sdwait(sd, NULL, WEXITED, NULL, NULL) == -1);
	ATF_CHECK_EQ(0, pgdwait(pg, NULL, WNOHANG | WEXITED, NULL, NULL));
	ATF_REQUIRE_EQ(0, pdkill(a, SIGKILL));
	reap(pg, a, leader);
	ATF_REQUIRE_EQ(0, pgdkill(pg, SIGSTOP));
	ATF_REQUIRE_EQ(child, pgdwait(pg, &status, WSTOPPED, NULL, NULL));
	ATF_CHECK(WIFSTOPPED(status));
	ATF_REQUIRE_EQ(0, pgdkill(pg, SIGCONT));
	ATF_REQUIRE_EQ(child, pgdwait(pg, &status, WCONTINUED, NULL, NULL));
	ATF_CHECK(WIFCONTINUED(status));
	ATF_REQUIRE_EQ(0, pgdkill(pg, SIGKILL));
	reap(pg, b, child);
	ATF_CHECK_EQ(leader, pgdgetid(view));
	ATF_CHECK_ERRNO(ESRCH, pgdkill(pg, 0) == -1);
	ATF_CHECK_ERRNO(ECHILD, pgdwait(pg, NULL, WEXITED, NULL, NULL) == -1);
	close(pg);
	close(view);
	close(sd);
}

ATF_TC_WITHOUT_HEAD(reuse);
ATF_TC_BODY(reuse, tc)
{
	int a, b, first, second, other;
	pid_t id;

	id = member(&a);
	(void)member(&b);
	first = pgdcreate(a, 0);
	other = pgdcreate(b, 0);
	ATF_REQUIRE(first >= 0 && other >= 0);
	/* Recreate a group under the same leader without waiting for PID wrap. */
	ATF_REQUIRE_EQ(0, pdsetpgid(a, other));
	second = pgdcreate(a, 0);
	ATF_REQUIRE_EQ(id, pgdgetid(second));
	ATF_CHECK_EQ(id, pgdgetid(first));
	ATF_CHECK_ERRNO(ESRCH, pgdkill(first, 0) == -1);
	ATF_CHECK_ERRNO(ESRCH, pdsetpgid(b, first) == -1);
	ATF_CHECK_ERRNO(ECHILD, pgdwait(first, NULL, WEXITED | WNOHANG,
	    NULL, NULL) == -1);
	ATF_CHECK_EQ(0, pgdkill(second, 0));
	close(first);
	close(second);
	close(other);
	ATF_CHECK_EQ(0, pdkill(a, 0));
	ATF_CHECK_EQ(0, pdkill(b, 0));
	close(a);
	close(b);
}

ATF_TC_WITHOUT_HEAD(capmode);
ATF_TC_BODY(capmode, tc)
{
	cap_rights_t rights;
	int a, b, pg, limited, sd;
	pid_t pid;

	ATF_REQUIRE_EQ(0, cap_enter());
	sd = sdcreate(0);
	ATF_REQUIRE_MSG(sd >= 0, "sdcreate: %s", strerror(errno));
	ATF_CHECK_EQ(getpid(), sdgetid(sd));
	ATF_CHECK_ERRNO(EINVAL, pgdwait(sd, NULL, WEXITED, NULL, NULL) == -1);
	pid = member(&a);
	(void)member(&b);
	pg = pgdcreate(a, 0);
	ATF_REQUIRE_MSG(pg >= 0, "pgdcreate: %s", strerror(errno));
	limited = dup(a);
	ATF_REQUIRE_EQ(0, cap_rights_limit(limited,
	    cap_rights_init(&rights, CAP_PDGETPID)));
	ATF_CHECK_ERRNO(ENOTCAPABLE, pgdcreate(limited, 0) == -1);
	ATF_CHECK_ERRNO(ENOTCAPABLE, pdsetpgid(limited, pg) == -1);
	close(limited);
	limited = dup(pg);
	ATF_REQUIRE_EQ(0, cap_rights_limit(limited,
	    cap_rights_init(&rights, CAP_PDKILL)));
	ATF_CHECK_ERRNO(ENOTCAPABLE, pgdgetid(limited) == -1);
	ATF_CHECK_ERRNO(ENOTCAPABLE, pdsetpgid(b, limited) == -1);
	ATF_CHECK_ERRNO(ENOTCAPABLE, pgdwait(limited, NULL, WEXITED,
	    NULL, NULL) == -1);
	ATF_REQUIRE_EQ(0, pdsetpgid(b, pg));
	ATF_REQUIRE_EQ(0, pgdkill(limited, 0));
	ATF_REQUIRE_EQ(0, pdkill(a, SIGKILL));
	ATF_REQUIRE_EQ(pid, sdwait(sd, NULL, WEXITED, NULL, NULL));
	close(a);
	close(b);
	close(limited);
	close(pg);
	close(sd);
}

ATF_TC_WITHOUT_HEAD(terminal);
ATF_TC_BODY(terminal, tc)
{
	int master, tty, sd, old, pg, a, fg, view, ts, limited;
	unsigned long allowed = TIOCGPGRPD;
	pid_t id;

	ATF_REQUIRE_EQ(0, openpty(&master, &tty, NULL, NULL, NULL));
	signal(SIGTTOU, SIG_IGN);
	signal(SIGHUP, SIG_IGN);
	ATF_REQUIRE_EQ(0, cap_enter());
	sd = sdcreate(0);
	ATF_REQUIRE(sd >= 0);
	ATF_REQUIRE_EQ(0, tcsetsidd(tty, sd));
	old = tcgetpgrpd(tty);
	ATF_REQUIRE_EQ(getpid(), pgdgetid(old));
	ts = tcgetsidd(tty);
	ATF_REQUIRE_EQ(getpid(), sdgetid(ts));
	id = member(&a);
	pg = pgdcreate(a, 0);
	ATF_REQUIRE(pg >= 0);
	view = pdgetpgrp(a);
	ATF_CHECK_ERRNO(ENOTCAPABLE, tcsetpgrpd(tty, view) == -1);
	limited = dup(tty);
	ATF_REQUIRE_EQ(0, cap_ioctls_limit(limited, &allowed, 1));
	ATF_CHECK_ERRNO(ENOTCAPABLE, tcsetpgrpd(limited, pg) == -1);
	ATF_REQUIRE_EQ(0, tcsetpgrpd(tty, pg));
	fg = tcgetpgrpd(limited);
	ATF_REQUIRE_EQ(id, pgdgetid(fg));
	ATF_CHECK_ERRNO(ENOTCAPABLE, pgdkill(fg, 0) == -1);
	ATF_REQUIRE_EQ(0, tcsetpgrpd(tty, old));
	ATF_CHECK_EQ(getpid(), tcgetpgrp(tty));
	ATF_REQUIRE_EQ(0, pgdkill(pg, SIGKILL));
	reap(pg, a, id);
	close(fg);
	close(limited);
	close(view);
	close(pg);
	close(ts);
	close(old);
	close(sd);
	close(tty);
	close(master);
}

static int
passfd(int sock, int fd)
{
	union {
		struct cmsghdr align;
		char buf[CMSG_SPACE(sizeof(int))];
	} control = { 0 };
	char byte = 0;
	struct iovec iov = { &byte, 1 };
	struct msghdr msg = { .msg_iov = &iov, .msg_iovlen = 1,
	    .msg_control = control.buf, .msg_controllen = sizeof(control) };
	struct cmsghdr *c;

	if (fd >= 0) {
		c = CMSG_FIRSTHDR(&msg);
		c->cmsg_level = SOL_SOCKET;
		c->cmsg_type = SCM_RIGHTS;
		c->cmsg_len = CMSG_LEN(sizeof(fd));
		memcpy(CMSG_DATA(c), &fd, sizeof(fd));
		return (sendmsg(sock, &msg, 0));
	}
	ATF_REQUIRE_EQ(1, recvmsg(sock, &msg, 0));
	c = CMSG_FIRSTHDR(&msg);
	ATF_REQUIRE(c != NULL && c->cmsg_type == SCM_RIGHTS &&
	    c->cmsg_len == CMSG_LEN(sizeof(fd)));
	memcpy(&fd, CMSG_DATA(c), sizeof(fd));
	return (fd);
}

static void
killed(pid_t pid)
{
	int status;

	ATF_REQUIRE_EQ(pid, waitpid(pid, &status, 0));
	ATF_REQUIRE(WIFSIGNALED(status));
	ATF_REQUIRE_EQ(SIGKILL, WTERMSIG(status));
}

ATF_TC_WITHOUT_HEAD(owner);
ATF_TC_BODY(owner, tc)
{
	struct kevent ev;
	struct timespec timeout = { 1, 0 };
	struct pollfd pfd;
	int a, pg, copy, view, kq, pair[2], received;
	pid_t pid;

	pid = member(&a);
	ATF_REQUIRE_ERRNO(EINVAL, pgdcreate(a, -1) == -1);
	pg = pgdcreate(a, JOBDESC_OWN);
	ATF_REQUIRE(pg >= 0);
	copy = dup(pg);
	ATF_REQUIRE(copy >= 0);
	view = pdgetpgrp(a);
	ATF_REQUIRE_EQ(0, socketpair(AF_UNIX, SOCK_STREAM, 0, pair));
	ATF_REQUIRE_EQ(1, passfd(pair[0], view));
	received = passfd(pair[1], -1);
	ATF_CHECK_EQ(pid, pgdgetid(received));
	ATF_CHECK_ERRNO(ENOTCAPABLE, pgdkill(received, SIGKILL) == -1);
	kq = kqueue();
	EV_SET(&ev, view, EVFILT_PROCDESC, EV_ADD, NOTE_EXIT, 0, NULL);
	ATF_REQUIRE_EQ(0, kevent(kq, &ev, 1, NULL, 0, NULL));
	pfd = (struct pollfd){ .fd = view, .events = POLLIN };
	close(pg);
	ATF_CHECK_EQ(0, poll(&pfd, 1, 0));
	ATF_CHECK_EQ(0, pgdkill(copy, 0));
	close(copy);
	killed(pid);
	/* The procdesc holds an independent zombie reference after waitpid. */
	close(a);
	ATF_REQUIRE_EQ(1, kevent(kq, NULL, 0, &ev, 1, &timeout));
	ATF_CHECK(ev.flags & EV_EOF);
	ATF_CHECK(ev.fflags & NOTE_EXIT);
	ATF_REQUIRE_EQ(1, poll(&pfd, 1, 0));
	ATF_CHECK(pfd.revents & POLLHUP);
	EV_SET(&ev, received, EVFILT_PROCDESC, EV_ADD, NOTE_EXIT, 0, NULL);
	ATF_REQUIRE_EQ(1, kevent(kq, &ev, 1, &ev, 1, &timeout));
	ATF_CHECK(ev.fflags & NOTE_EXIT);
	close(kq);
	close(view);
	close(received);
	close(pair[0]);
	close(pair[1]);
}

ATF_TC_WITHOUT_HEAD(session_owner);
ATF_TC_BODY(session_owner, tc)
{
	int pair[2], sd;
	pid_t pid;

	ATF_REQUIRE_EQ(0, socketpair(AF_UNIX, SOCK_STREAM, 0, pair));
	pid = fork();
	if (pid == 0) {
		close(pair[0]);
		alarm(15);
		sd = sdcreate(JOBDESC_OWN);
		if (sd < 0 || passfd(pair[1], sd) != 1)
			_exit(1);
		close(sd);
		for (;;)
			pause();
	}
	ATF_REQUIRE(pid > 0);
	close(pair[1]);
	sd = passfd(pair[0], -1);
	ATF_REQUIRE_EQ(pid, sdgetid(sd));
	close(sd);
	killed(pid);
	close(pair[0]);
}

static int
coalition_call(int co, int op, int memberfd)
{
	struct coalition_req_hdr hdr = { .op = op };
	struct coalition_reply reply = { 0 };
	struct mac_capability_call_args call = {
		.req = &hdr, .req_len = sizeof(hdr),
		.req_fds = &memberfd, .req_nfds = 1,
		.reply = &reply, .reply_len = sizeof(reply)
	};

	ATF_REQUIRE_EQ(0, ioctl(co, MAC_CAPABILITY_CALL, &call));
	return (reply.status);
}

ATF_TC_WITHOUT_HEAD(coalition);
ATF_TC_BODY(coalition, tc)
{
	struct mac_capability_connect_args args = { .name = "coalition" };
	struct coalition_event_msg msg;
	struct mac_capability_recvmsg_args recvargs;
	struct kevent ev;
	struct timespec timeout = { 2, 0 };
	cap_rights_t rights;
	int kq, limited, i;
	int ctl, a, b, pg, other, view, co;
	pid_t first, second;

	ctl = open("/dev/mac_capability", O_RDWR);
	if (ctl < 0 && errno == ENOENT)
		atf_tc_skip("mac_capability unavailable");
	ATF_REQUIRE_EQ(0, ioctl(ctl, MAC_CAPABILITY_CONNECT, &args));
	co = args.fd;
	close(ctl);
	first = member(&a);
	second = member(&b);
	pg = pgdcreate(a, JOBDESC_OWN);
	other = pgdcreate(b, 0);
	view = pdgetpgrp(a);
	ATF_REQUIRE_EQ(ENOTCAPABLE, coalition_call(co, COALITION_OP_ENLIST, view));
	limited = dup(pg);
	ATF_REQUIRE_EQ(0, cap_rights_limit(limited,
	    cap_rights_init(&rights, CAP_PDKILL)));
	ATF_CHECK_EQ(ENOTCAPABLE, coalition_call(co, COALITION_OP_ENLIST,
	    limited));
	ATF_REQUIRE_EQ(0, coalition_call(co, COALITION_OP_ENLIST, pg));
	ATF_REQUIRE_EQ(0, coalition_call(co, COALITION_OP_ENLIST, other));
	ATF_REQUIRE_EQ(EINVAL, coalition_call(co, COALITION_OP_SET_LEADER, other));
	ATF_REQUIRE_EQ(0, coalition_call(co, COALITION_OP_SET_LEADER, pg));
	ATF_CHECK_EQ(ENOTCAPABLE, coalition_call(co, COALITION_OP_SET_LEADER,
	    limited));
	close(limited);
	kq = kqueue();
	EV_SET(&ev, co, EVFILT_READ, EV_ADD, 0, 0, NULL);
	ATF_REQUIRE_EQ(0, kevent(kq, &ev, 1, NULL, 0, NULL));
	close(pg);
	killed(first);
	killed(second);
	for (i = 0; i < 16; i++) {
		ATF_REQUIRE_EQ(1, kevent(kq, NULL, 0, &ev, 1, &timeout));
		memset(&recvargs, 0, sizeof(recvargs));
		recvargs.payload = &msg;
		recvargs.payload_len = sizeof(msg);
		ATF_REQUIRE_EQ(0, ioctl(co, MAC_CAPABILITY_RECVMSG, &recvargs));
		if (msg.flags & COALITION_NOTE_LEADER_DIED)
			break;
	}
	ATF_CHECK(i < 16);
	close(kq);
	close(view);
	close(other);
	close(co);
	close(a);
	close(b);
}

ATF_TC_WITHOUT_HEAD(event_limits);
ATF_TC_BODY(event_limits, tc)
{
	struct timespec zero = { 0, 0 };
	struct kevent ev;
	cap_rights_t rights;
	int kq, a, b, pg, other, view, limited, fresh, i;
	pid_t id;

	kq = kqueue();
	ATF_REQUIRE(kq >= 0);
	id = member(&a);
	(void)member(&b);
	pg = pgdcreate(a, JOBDESC_OWN);
	other = pgdcreate(b, 0);
	ATF_REQUIRE(pg >= 0 && other >= 0);
	view = pdgetpgrp(a);
	limited = dup(view);
	ATF_REQUIRE_EQ(0, cap_rights_limit(limited,
	    cap_rights_init(&rights, CAP_PDGETPID)));
	EV_SET(&ev, limited, EVFILT_PROCDESC, EV_ADD, NOTE_EXIT, 0, NULL);
	ATF_CHECK_ERRNO(ENOTCAPABLE, kevent(kq, &ev, 1, NULL, 0, NULL) == -1);
	EV_SET(&ev, view, EVFILT_PROCDESC, EV_ADD, NOTE_FORK, 0, NULL);
	ATF_CHECK_ERRNO(EINVAL, kevent(kq, &ev, 1, NULL, 0, NULL) == -1);
	ATF_REQUIRE_EQ(0, cap_enter());
	for (i = 0; i < 64; i++) {
		EV_SET(&ev, view, EVFILT_PROCDESC, EV_ADD, NOTE_EXIT, 0, NULL);
		ATF_REQUIRE_EQ(0, kevent(kq, &ev, 1, NULL, 0, NULL));
		EV_SET(&ev, view, EVFILT_PROCDESC, EV_DELETE, 0, 0, NULL);
		ATF_REQUIRE_EQ(0, kevent(kq, &ev, 1, NULL, 0, NULL));
	}
	EV_SET(&ev, view, EVFILT_PROCDESC, EV_ADD, NOTE_EXIT, 0, &rights);
	ATF_REQUIRE_EQ(0, kevent(kq, &ev, 1, NULL, 0, NULL));
	ATF_REQUIRE_EQ(0, pdsetpgid(a, other));
	fresh = pgdcreate(a, 0);
	ATF_REQUIRE_EQ(id, pgdgetid(fresh));
	close(pg);
	ATF_REQUIRE_EQ(1, kevent(kq, NULL, 0, &ev, 1, &zero));
	ATF_CHECK_EQ((uintptr_t)view, ev.ident);
	ATF_CHECK(ev.udata == &rights);
	ATF_CHECK_EQ(NOTE_EXIT, ev.fflags);
	ATF_CHECK_EQ(0, ev.data);
	ATF_CHECK(ev.flags & EV_EOF);
	ATF_CHECK_EQ(0, kevent(kq, NULL, 0, &ev, 1, &zero));
	ATF_CHECK_EQ(0, pgdkill(fresh, 0));
	ATF_CHECK_ERRNO(EINVAL, pgdkill(fresh, -1) == -1);
	ATF_REQUIRE_EQ(0, pgdkill(fresh, SIGKILL));
	reap(fresh, a, id);
	close(b);
	close(fresh);
	close(other);
	close(view);
	close(limited);
	close(kq);
}

ATF_TC_WITHOUT_HEAD(session_event);
ATF_TC_BODY(session_event, tc)
{
	struct timespec timeout = { 2, 0 };
	struct kevent ev;
	int kq, pd, pair[2], sd, view;
	pid_t pid;

	ATF_REQUIRE_EQ(0, socketpair(AF_UNIX, SOCK_STREAM, 0, pair));
	pid = pdfork(&pd, 0);
	if (pid == 0) {
		alarm(15);
		close(pair[0]);
		sd = sdcreate(JOBDESC_OWN);
		if (sd < 0 || passfd(pair[1], sd) != 1)
			_exit(1);
		close(sd);
		for (;;)
			pause();
	}
	ATF_REQUIRE(pid > 0);
	close(pair[1]);
	sd = passfd(pair[0], -1);
	view = pdgetsid(pd);
	ATF_REQUIRE_EQ(pid, sdgetid(view));
	kq = kqueue();
	EV_SET(&ev, view, EVFILT_PROCDESC, EV_ADD, NOTE_EXIT, 0, NULL);
	ATF_REQUIRE_EQ(0, kevent(kq, &ev, 1, NULL, 0, NULL));
	close(sd);
	killed(pid);
	close(pd);
	ATF_REQUIRE_EQ(1, kevent(kq, NULL, 0, &ev, 1, &timeout));
	ATF_CHECK_EQ(NOTE_EXIT, ev.fflags);
	ATF_CHECK(ev.flags & EV_EOF);
	ATF_CHECK_EQ(pid, sdgetid(view));
	close(kq);
	close(view);
	close(pair[0]);
}

/* Race registration against group destruction on another CPU. */
ATF_TC_WITHOUT_HEAD(event_race);
ATF_TC_BODY(event_race, tc)
{
	struct timespec timeout = { 2, 0 }, zero = { 0, 0 };
	struct kevent ev;
	int a, b, other, pg, view, kq, i, status;
	pid_t id, watcher;

	id = member(&a);
	(void)member(&b);
	other = pgdcreate(b, 0);
	ATF_REQUIRE(other >= 0);
	for (i = 0; i < 32; i++) {
		pg = pgdcreate(a, JOBDESC_OWN);
		ATF_REQUIRE_EQ(id, pgdgetid(pg));
		view = pdgetpgrp(a);
		ATF_REQUIRE(view >= 0);
		watcher = fork();
		if (watcher == 0) {
			kq = kqueue();
			EV_SET(&ev, view, EVFILT_PROCDESC, EV_ADD,
			    NOTE_EXIT, 0, NULL);
			if (kevent(kq, &ev, 1, NULL, 0, NULL) != 0 ||
			    kevent(kq, NULL, 0, &ev, 1, &timeout) != 1 ||
			    ev.ident != (uintptr_t)view || ev.fflags != NOTE_EXIT ||
			    (ev.flags & EV_EOF) == 0 ||
			    kevent(kq, NULL, 0, &ev, 1, &zero) != 0)
				_exit(1);
			_exit(0);
		}
		ATF_REQUIRE(watcher > 0);
		ATF_REQUIRE_EQ(0, pdsetpgid(a, other));
		close(view);
		close(pg);
		ATF_REQUIRE_EQ(watcher, waitpid(watcher, &status, 0));
		ATF_REQUIRE_EQ(0, status);
	}
	ATF_CHECK_EQ(0, pdkill(a, 0));
	close(other);
	close(a);
	close(b);
}

ATF_TC_WITHOUT_HEAD(replace_leader);
ATF_TC_BODY(replace_leader, tc)
{
	struct mac_capability_connect_args args = { .name = "coalition" };
	int ctl, co, a, b, c, first, second, passive, i;
	pid_t old, current, peer;

	ctl = open("/dev/mac_capability", O_RDWR);
	if (ctl < 0 && errno == ENOENT)
		atf_tc_skip("mac_capability unavailable");
	old = member(&a);
	current = member(&b);
	peer = member(&c);
	ATF_REQUIRE_EQ(0, ioctl(ctl, MAC_CAPABILITY_CONNECT, &args));
	co = args.fd;
	close(ctl);
	first = pgdcreate(a, JOBDESC_OWN);
	second = pgdcreate(b, JOBDESC_OWN);
	passive = pgdcreate(c, 0);
	ATF_REQUIRE_EQ(0, coalition_call(co, COALITION_OP_ENLIST, first));
	ATF_REQUIRE_EQ(0, coalition_call(co, COALITION_OP_ENLIST, second));
	ATF_REQUIRE_EQ(0, coalition_call(co, COALITION_OP_ENLIST, passive));
	close(passive);
	for (i = 0; i < 32; i++) {
		ATF_REQUIRE_EQ(0, coalition_call(co, COALITION_OP_SET_LEADER,
		    first));
		ATF_REQUIRE_EQ(0, coalition_call(co, COALITION_OP_SET_LEADER,
		    second));
	}
	close(first);
	killed(old);
	close(a);
	ATF_REQUIRE_EQ(0, pgdkill(second, 0));
	ATF_REQUIRE_EQ(0, pdkill(c, 0));
	/* Destroy the current leader's group while its owner stays open. */
	ATF_REQUIRE_EQ(0, pdkill(b, SIGKILL));
	killed(current);
	close(b);
	killed(peer);
	close(c);
	close(second);
	close(co);
}

ATF_TC_WITHOUT_HEAD(graceful);
ATF_TC_BODY(graceful, tc)
{
	struct mac_capability_connect_args args;
	struct coalition_graceful_req req = {
		.op = COALITION_OP_GRACEFUL, .timeout_ms = 100
	};
	struct coalition_reply reply;
	struct mac_capability_call_args call = {
		.req = &req, .req_len = sizeof(req),
		.reply = &reply, .reply_len = sizeof(reply)
	};
	int ctl, pd, job, pair[2], status, i;
	pid_t pid;

	ctl = open("/dev/mac_capability", O_RDWR);
	if (ctl < 0 && errno == ENOENT)
		atf_tc_skip("mac_capability unavailable");
	for (i = 0; i < 2; i++) {
		if (i == 0) {
			pid = member(&pd);
			job = pgdcreate(pd, 0);
			req.signal = SIGTERM;
		} else {
			ATF_REQUIRE_EQ(0, socketpair(AF_UNIX, SOCK_STREAM, 0,
			    pair));
			pid = pdfork(&pd, 0);
			if (pid == 0) {
				close(pair[0]);
				alarm(15);
				job = sdcreate(0);
				if (job < 0 || passfd(pair[1], job) != 1)
					_exit(1);
				close(job);
				for (;;)
					pause();
			}
			ATF_REQUIRE(pid > 0);
			close(pair[1]);
			job = passfd(pair[0], -1);
			close(pair[0]);
			req.signal = SIGSTOP;
		}
		ATF_REQUIRE(job >= 0);
		memset(&args, 0, sizeof(args));
		strlcpy(args.name, "coalition", sizeof(args.name));
		ATF_REQUIRE_EQ(0, ioctl(ctl, MAC_CAPABILITY_CONNECT, &args));
		ATF_REQUIRE_EQ(0, coalition_call(args.fd, COALITION_OP_ENLIST,
		    job));
		close(job);
		ATF_REQUIRE_EQ(0, ioctl(args.fd, MAC_CAPABILITY_CALL, &call));
		ATF_REQUIRE_EQ(0, reply.status);
		ATF_REQUIRE_EQ(pid, waitpid(pid, &status, 0));
		ATF_REQUIRE(WIFSIGNALED(status));
		ATF_CHECK_EQ(i == 0 ? SIGTERM : SIGKILL, WTERMSIG(status));
		close(pd);
		close(args.fd);
	}
	close(ctl);
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, group);
	ATF_TP_ADD_TC(tp, reuse);
	ATF_TP_ADD_TC(tp, capmode);
	ATF_TP_ADD_TC(tp, terminal);
	ATF_TP_ADD_TC(tp, owner);
	ATF_TP_ADD_TC(tp, session_owner);
	ATF_TP_ADD_TC(tp, coalition);
	ATF_TP_ADD_TC(tp, event_limits);
	ATF_TP_ADD_TC(tp, session_event);
	ATF_TP_ADD_TC(tp, event_race);
	ATF_TP_ADD_TC(tp, replace_leader);
	ATF_TP_ADD_TC(tp, graceful);
	return (atf_no_error());
}
