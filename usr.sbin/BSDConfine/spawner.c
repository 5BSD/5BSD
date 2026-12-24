/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * The spawner (confine-and-learning-mode.md 4, M13, TA1).  main() forks it
 * before libfidl, libchannel or any thread starts, so no controller inherits
 * a library lock another thread held at fork.  It is single-threaded and does
 * one thing: it reads fixed-size requests on a socketpair and pdforks one
 * controller per request, passes the controller's process descriptor back to
 * the daemon and closes its own copy.  It ends when the daemon's end closes.
 *
 * Also here: the framing of the daemon's control socket with each
 * controller.
 */

#include <sys/param.h>
#include <sys/procdesc.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <sys/uio.h>
#include <sys/user.h>

#include <errno.h>
#include <signal.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <unistd.h>

#include "bsdconfine.h"

/* Read exactly len bytes (EOF is EPIPE). */
static int
cf_read_full(int s, void *buf, size_t len)
{
	ssize_t n;
	char *p = buf;

	while (len > 0) {
		n = read(s, p, len);
		if (n == 0)
			return (EPIPE);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			return (errno);
		}
		p += n;
		len -= (size_t)n;
	}
	return (0);
}

static int
cf_write_full(int s, const void *buf, size_t len)
{
	const char *p = buf;
	ssize_t n;

	while (len > 0) {
		n = write(s, p, len);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			return (errno);
		}
		p += n;
		len -= (size_t)n;
	}
	return (0);
}

/*
 * Send len bytes and up to nfds descriptors in one message; a stream
 * socket keeps the descriptors with the first byte.
 */
static int
cf_sendfds(int s, const void *buf, size_t len, const int *fds, int nfds)
{
	char cbuf[CMSG_SPACE(sizeof(int) * CF_SFD_COUNT)];
	struct cmsghdr *cm;
	struct msghdr msg;
	struct iovec iov;
	ssize_t n;

	memset(&msg, 0, sizeof(msg));
	iov.iov_base = __DECONST(void *, buf);
	iov.iov_len = len;
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	if (nfds > 0) {
		memset(cbuf, 0, sizeof(cbuf));
		msg.msg_control = cbuf;
		msg.msg_controllen = CMSG_SPACE(sizeof(int) * nfds);
		cm = CMSG_FIRSTHDR(&msg);
		cm->cmsg_level = SOL_SOCKET;
		cm->cmsg_type = SCM_RIGHTS;
		cm->cmsg_len = CMSG_LEN(sizeof(int) * nfds);
		memcpy(CMSG_DATA(cm), fds, sizeof(int) * nfds);
	}
	do
		n = sendmsg(s, &msg, MSG_NOSIGNAL);
	while (n < 0 && errno == EINTR);
	if (n < 0)
		return (errno);
	if ((size_t)n < len)
		return (cf_write_full(s, (const char *)buf + n,
		    len - (size_t)n));
	return (0);
}

/*
 * Receive len bytes; descriptors that came with them land in fds (unused
 * slots -1).  More descriptors than expected is EBADMSG, and every one
 * received is closed.
 */
static int
cf_recvfds(int s, void *buf, size_t len, int *fds, int nfds)
{
	char cbuf[CMSG_SPACE(sizeof(int) * CF_SFD_COUNT)];
	struct cmsghdr *cm;
	struct msghdr msg;
	struct iovec iov;
	ssize_t n;
	int i, got, in;
	bool extra;

	extra = false;
	for (i = 0; i < nfds; i++)
		fds[i] = -1;
	memset(&msg, 0, sizeof(msg));
	iov.iov_base = buf;
	iov.iov_len = len;
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	msg.msg_control = cbuf;
	msg.msg_controllen = sizeof(cbuf);
	do
		n = recvmsg(s, &msg, MSG_CMSG_CLOEXEC | MSG_WAITALL);
	while (n < 0 && errno == EINTR);
	if (n < 0)
		return (errno);
	if (n == 0)
		return (EPIPE);
	for (cm = CMSG_FIRSTHDR(&msg); cm != NULL;
	    cm = CMSG_NXTHDR(&msg, cm)) {
		if (cm->cmsg_level != SOL_SOCKET ||
		    cm->cmsg_type != SCM_RIGHTS)
			continue;
		got = (int)((cm->cmsg_len - CMSG_LEN(0)) / sizeof(int));
		for (i = 0; i < got; i++) {
			memcpy(&in, CMSG_DATA(cm) + i * sizeof(int),
			    sizeof(int));
			if (i < nfds && fds[i] == -1)
				fds[i] = in;
			else {
				(void)close(in);
				extra = true;
			}
		}
	}
	if (extra || (msg.msg_flags & MSG_CTRUNC) != 0) {
		for (i = 0; i < nfds; i++)
			if (fds[i] >= 0) {
				(void)close(fds[i]);
				fds[i] = -1;
			}
		return (EBADMSG);
	}
	if ((size_t)n < len)
		return (cf_read_full(s, (char *)buf + n, len - (size_t)n));
	return (0);
}

int
cf_ctl_send(int s, uint32_t type, const void *buf, size_t len, int fd)
{
	struct cf_ctl_hdr h;
	int error;

	if (len > CF_CTL_MAX)
		return (EMSGSIZE);
	h.ch_type = type;
	h.ch_len = (uint32_t)len;
	error = cf_sendfds(s, &h, sizeof(h), &fd, fd >= 0 ? 1 : 0);
	if (error == 0 && len > 0)
		error = cf_write_full(s, buf, len);
	return (error);
}

/* *bufp is malloc'd (NULL for an empty payload); *fdp -1 if none came. */
int
cf_ctl_recv(int s, uint32_t *typep, void **bufp, size_t *lenp, int *fdp)
{
	struct cf_ctl_hdr h;
	void *buf;
	int error, fd;

	*bufp = NULL;
	*lenp = 0;
	error = cf_recvfds(s, &h, sizeof(h), &fd, 1);
	if (error != 0)
		return (error);
	if (h.ch_len > CF_CTL_MAX) {
		if (fd >= 0)
			(void)close(fd);
		return (EMSGSIZE);
	}
	buf = NULL;
	if (h.ch_len > 0) {
		if ((buf = malloc(h.ch_len + 1)) == NULL) {
			error = ENOMEM;
		} else {
			error = cf_read_full(s, buf, h.ch_len);
			((char *)buf)[h.ch_len] = '\0';
		}
		if (error != 0) {
			free(buf);
			if (fd >= 0)
				(void)close(fd);
			return (error);
		}
	}
	*typep = h.ch_type;
	*bufp = buf;
	*lenp = h.ch_len;
	if (fdp != NULL)
		*fdp = fd;
	else if (fd >= 0)
		(void)close(fd);
	return (0);
}

/*
 * TA1: a process about to fork runs on its main thread, alone (the spawner
 * before each controller, the controller before each of its children:
 * M13, 5.2.3).
 */
void
cf_assert_single_threaded(pid_t self)
{
	struct kinfo_proc kp;
	size_t len;
	int mib[4];

	mib[0] = CTL_KERN;
	mib[1] = KERN_PROC;
	mib[2] = KERN_PROC_PID;
	mib[3] = self;
	len = sizeof(kp);
	if (sysctl(mib, nitems(mib), &kp, &len, NULL, 0) != 0 ||
	    len != sizeof(kp) || kp.ki_pid != self || kp.ki_numthreads != 1) {
		syslog(LOG_CRIT, "fork from a multithreaded process (%d threads)",
		    len == sizeof(kp) ? kp.ki_numthreads : -1);
		abort();
	}
}

static void __dead2
cf_spawner_loop(int s)
{
	struct cf_spawn_req req;
	struct cf_spawn_reply rep;
	int fds[CF_SFD_COUNT], pd, i, error;
	pid_t self, pid;

	self = getpid();
	setproctitle("spawner");
	for (;;) {
		error = cf_recvfds(s, &req, sizeof(req), fds, CF_SFD_COUNT);
		if (error == EPIPE)
			_exit(0);	/* the daemon is gone */
		memset(&rep, 0, sizeof(rep));
		pd = -1;
		if (error != 0)
			rep.sp_error = error;
		else if (req.sr_len != sizeof(req) ||
		    (req.sr_kind == CF_SPAWN_SESSION &&
		    (fds[CF_SFD_CTL] < 0 || fds[CF_SFD_CALLER] < 0)) ||
		    (req.sr_kind == CF_SPAWN_REJECT && fds[0] >= 0) ||
		    (req.sr_kind != CF_SPAWN_SESSION &&
		    req.sr_kind != CF_SPAWN_REJECT))
			rep.sp_error = EINVAL;
		else {
			cf_assert_single_threaded(self);
			/* No PD_DAEMON: a daemon exit kills it (H2). */
			pid = pdfork(&pd, PD_CLOEXEC);
			if (pid == 0) {
				(void)close(s);
				if (req.sr_kind == CF_SPAWN_REJECT)
					cf_reject_main(&req);
				cf_session_main(&req, fds);
			}
			if (pid < 0)
				rep.sp_error = errno;
		}
		if (error == 0)
			for (i = 0; i < CF_SFD_COUNT; i++)
				if (fds[i] >= 0)
					(void)close(fds[i]);
		error = cf_sendfds(s, &rep, sizeof(rep), &pd, pd >= 0 ? 1 : 0);
		if (pd >= 0)
			(void)close(pd);	/* the daemon holds it now */
		if (error != 0)
			_exit(0);
	}
}

int
cf_spawner_start(int *sockp)
{
	int sv[2];
	pid_t pid;

	if (socketpair(PF_LOCAL, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) != 0)
		return (errno);
	pid = fork();
	if (pid < 0) {
		(void)close(sv[0]);
		(void)close(sv[1]);
		return (errno);
	}
	if (pid == 0) {
		(void)close(sv[0]);
		cf_spawner_loop(sv[1]);
	}
	(void)close(sv[1]);
	*sockp = sv[0];
	return (0);
}

int
cf_spawn(int sock, const struct cf_spawn_req *req, const int *fds, int nfds,
    int *pdp)
{
	struct cf_spawn_reply rep;
	int error, pd;

	*pdp = -1;
	error = cf_sendfds(sock, req, sizeof(*req), fds, nfds);
	if (error != 0)
		return (error);
	error = cf_recvfds(sock, &rep, sizeof(rep), &pd, 1);
	if (error != 0)
		return (error);
	if (rep.sp_error != 0 || pd < 0) {
		if (pd >= 0)
			(void)close(pd);
		return (rep.sp_error != 0 ? rep.sp_error : EPROTO);
	}
	*pdp = pd;
	return (0);
}
