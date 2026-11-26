/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * exec_broker: an example Capability Broker for the exec guard.  It opens
 * its own dq(4) queue, mints an exec attach token, registers it with the
 * guard (libexecguard(3)) and then answers every lookup of the processes
 * the guard attaches to it with PASS, as dqpass does.
 *
 * usage: exec_broker [-s session_fd] [-t token_socket] [-m marker]
 *
 * -s registers over a session the caller made (the tests do), else over
 * system.ExecGuard.Broker; -t receives one descriptor over token_socket
 * (SCM_RIGHTS) and registers it instead of minting a token, to show the
 * guard refusing a token another image minted (a token never survives
 * exec(2), so descriptor passing is the only way one reaches another
 * image); -m counts the lookups whose path contains marker.  It reports
 * on standard output, one line each: "registered ID PRIORITY" or
 * "register-failed ERRNO"; and it reads one-byte commands on standard
 * input: 'c' prints "marked N", 'd' deregisters and prints "deregistered
 * ERRNO"; end of input ends it.
 */

#include <sys/param.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <sys/uio.h>

#include <err.h>
#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <execguard.h>
#include <libdq.h>

/* The one descriptor the caller sends over sock. */
static int
recv_token(int sock)
{
	union {
		struct cmsghdr hdr;
		char buf[CMSG_SPACE(sizeof(int))];
	} cmsg;
	struct msghdr msg;
	struct cmsghdr *c;
	struct iovec iov;
	char byte;
	int fd;

	memset(&msg, 0, sizeof(msg));
	iov.iov_base = &byte;
	iov.iov_len = 1;
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	msg.msg_control = cmsg.buf;
	msg.msg_controllen = sizeof(cmsg.buf);
	if (recvmsg(sock, &msg, MSG_CMSG_CLOEXEC) != 1)
		err(1, "receiving the token");
	c = CMSG_FIRSTHDR(&msg);
	if (c == NULL || c->cmsg_level != SOL_SOCKET ||
	    c->cmsg_type != SCM_RIGHTS ||
	    c->cmsg_len != CMSG_LEN(sizeof(int)))
		errx(1, "no descriptor with the token message");
	memcpy(&fd, CMSG_DATA(c), sizeof(fd));
	return (fd);
}

/*
 * The largest record the queue posts: a WRITE of kern.dq.max_io bytes (as
 * libdq's dq_dispatch(3) sizes its buffer).
 */
static size_t
bufsize(void)
{
	u_int max_io;
	size_t len;

	len = sizeof(max_io);
	if (sysctlbyname("kern.dq.max_io", &max_io, &len, NULL, 0) != 0)
		err(1, "kern.dq.max_io");
	return (sizeof(struct dq_event) + sizeof(struct dq_write_body) +
	    roundup2((size_t)max_io, 8));
}

int
main(int argc, char **argv)
{
	struct execguard_registration *reg;
	struct execguard_reg_info info;
	const struct dq_event *ev;
	struct pollfd pfd[2];
	const char *marker, *path;
	uint64_t marked;
	ssize_t got;
	size_t buflen;
	char *buf, cmd;
	int ch, q, session, token, error;

	session = token = -1;
	marker = NULL;
	while ((ch = getopt(argc, argv, "m:s:t:")) != -1) {
		switch (ch) {
		case 'm':
			marker = optarg;
			break;
		case 's':
			session = atoi(optarg);
			break;
		case 't':
			token = recv_token(atoi(optarg));
			break;
		default:
			fprintf(stderr, "usage: exec_broker [-s session_fd] "
			    "[-t token_socket] [-m marker]\n");
			return (2);
		}
	}
	setvbuf(stdout, NULL, _IOLBF, 0);
	q = dq_open();
	if (q == -1)
		err(1, "dq_open");
	if (token == -1 && dq_exec_attach_token(q, &token, NULL, NULL) != 0)
		err(1, "minting an exec attach token");
	error = session != -1 ?
	    execguard_broker_register_session(session, token, 0, 0, &reg,
	    &info) : execguard_broker_register(token, 0, 0, &reg, &info);
	if (error != 0) {
		printf("register-failed %d\n", errno);
		reg = NULL;
	} else
		printf("registered %ju %d\n", (uintmax_t)info.registration_id,
		    info.priority);
	buflen = bufsize();
	buf = malloc(buflen);
	if (buf == NULL)
		err(1, "malloc");
	marked = 0;
	for (;;) {
		pfd[0].fd = q;
		pfd[0].events = POLLIN;
		pfd[1].fd = STDIN_FILENO;
		pfd[1].events = POLLIN;
		if (poll(pfd, 2, INFTIM) == -1) {
			if (errno == EINTR)
				continue;
			err(1, "poll");
		}
		if (pfd[1].revents != 0) {
			if (read(STDIN_FILENO, &cmd, 1) != 1)
				break;
			if (cmd == 'c')
				printf("marked %ju\n", (uintmax_t)marked);
			else if (cmd == 'd') {
				error = reg == NULL ? ENOENT :
				    execguard_broker_deregister(reg) == 0 ? 0 :
				    errno;
				reg = NULL;
				printf("deregistered %d\n", error);
			}
			continue;
		}
		if (dq_read_events(q, buf, buflen, &got) != 0) {
			if (errno == EINTR || errno == EAGAIN)
				continue;
			err(1, "reading the queue");
		}
		for (ev = dq_event_first(buf, (size_t)got); ev != NULL;
		    ev = dq_event_next(buf, (size_t)got, ev)) {
			if (ev->de_op != DQ_OP_RESOLVE) {
				/*
				 * Anything else that waits for an answer (an
				 * id) gets EIO at once, as dqpass(8) does,
				 * instead of waiting for its deadline.
				 */
				if (ev->de_id != 0)
					(void)dq_reply(q, ev->de_id, EIO, NULL,
					    0);
				continue;
			}
			if (marker != NULL && dq_event_resolve(ev, NULL, &path,
			    NULL, NULL, NULL) == 0 && strstr(path, marker) !=
			    NULL)
				marked++;
			(void)dq_reply_resolve_pass(q, ev->de_id);
		}
	}
	execguard_registration_close(reg);
	return (0);
}
