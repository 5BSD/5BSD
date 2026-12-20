/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * fsb_supervisor: the dq(4) controller of the FSB pins
 * (dq-supervision-follows-responsibility.md F-6, G-6, H-1).
 *
 *   fsb_supervisor [-p pid] ... [-t socket] [-k fifo]
 *
 * Opens a queue and prints "fsb: qgid <id>".  -p attaches the running
 * process pid (pdopenpid(2) with PD_DAEMON, then DQ_IOC_ATTACH) and prints
 * "fsb: attach pid <n> error <errno>" (0 on success); it is repeatable.  -t
 * mints an exec attach token on the queue (DQ_IOC_EXEC_ATTACH_TOKEN, root on
 * a test kernel), sends it with SCM_RIGHTS to the unix socket <socket> and
 * prints "fsb: token sent".  -k reads one byte from <fifo> in the event loop;
 * when it arrives the queue is closed and "fsb: queue closed" printed.
 *
 * Every RESOLVE is answered PASS and printed "fsb: pid <n> op <op> path
 * <path>"; every FOLLOW is printed "fsb: follow pid <n> setter <uniqueid>";
 * any other record that wants an answer is answered EIO.  Output is line
 * buffered on the standard output.  The program runs until a signal ends it.
 * Process descriptors are opened with PD_DAEMON only, so closing one kills
 * nothing.
 */

#include <sys/param.h>
#include <sys/event.h>
#include <sys/ioctl.h>
#include <sys/procdesc.h>
#include <sys/socket.h>
#include <sys/un.h>

#include <bsm/audit.h>
#include <bsm/libbsm.h>
#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <libdq.h>

#define	BUFSIZE		(256 * 1024)

static void
send_token(int q, const char *path)
{
	struct dq_attach_token t;
	struct sockaddr_un sun;
	struct msghdr msg;
	struct cmsghdr *cm;
	struct iovec iov;
	char cbuf[CMSG_SPACE(sizeof(int))], b;
	int s;

	memset(&t, 0, sizeof(t));
	t.dat_version = DQ_API_VERSION;
	t.dat_fd = -1;
	if (ioctl(q, DQ_IOC_EXEC_ATTACH_TOKEN, &t) != 0)
		err(2, "DQ_IOC_EXEC_ATTACH_TOKEN");
	s = socket(PF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (s == -1)
		err(2, "socket");
	memset(&sun, 0, sizeof(sun));
	sun.sun_family = AF_UNIX;
	if (strlcpy(sun.sun_path, path, sizeof(sun.sun_path)) >=
	    sizeof(sun.sun_path))
		errx(2, "%s: path too long", path);
	if (connect(s, (struct sockaddr *)&sun, SUN_LEN(&sun)) == -1)
		err(2, "connect %s", path);
	b = 't';
	iov.iov_base = &b;
	iov.iov_len = 1;
	memset(&msg, 0, sizeof(msg));
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	msg.msg_control = cbuf;
	msg.msg_controllen = sizeof(cbuf);
	cm = CMSG_FIRSTHDR(&msg);
	cm->cmsg_level = SOL_SOCKET;
	cm->cmsg_type = SCM_RIGHTS;
	cm->cmsg_len = CMSG_LEN(sizeof(int));
	memcpy(CMSG_DATA(cm), &t.dat_fd, sizeof(int));
	if (sendmsg(s, &msg, 0) != 1)
		err(2, "sendmsg");
	(void)close(s);
	(void)close(t.dat_fd);
	printf("fsb: token sent\n");
}

static void
handle(int q, const struct dq_event *ev)
{
	const struct dq_resolve_body *rb;
	struct dq_follow_record fr;
	const char *path, *path2;
	audit_token_t setter;

	switch (ev->de_op) {
	case DQ_OP_RESOLVE:
		if (dq_event_resolve(ev, &rb, &path, &path2, NULL, NULL) != 0) {
			printf("fsb: pid %d op ? path ?\n",
			    ev->de_caller.dc_pid);
			(void)dq_reply_resolve_pass(q, ev->de_id);
			return;
		}
		printf("fsb: pid %d op %u path %s\n", ev->de_caller.dc_pid,
		    rb->drs_op, path);
		/* A late reply (the requester gave up) is ESRCH. */
		(void)dq_reply_resolve_pass(q, ev->de_id);
		return;
	case DQ_OP_FOLLOW:
		if (dq_event_follow(ev, &fr) != 0) {
			printf("fsb: follow malformed\n");
			return;
		}
		_Static_assert(sizeof(setter) == sizeof(fr.dfr_setter),
		    "audit token size");
		memcpy(&setter, fr.dfr_setter, sizeof(setter));
		printf("fsb: follow pid %d setter %ju\n", fr.dfr_pid,
		    (uintmax_t)audit_token_to_uniqueid(setter));
		return;
	default:
		if (ev->de_id != 0)
			(void)dq_reply(q, ev->de_id, EIO, NULL, 0);
		return;
	}
}

static void
usage(void)
{

	fprintf(stderr,
	    "usage: fsb_supervisor [-p pid] ... [-t socket] [-k fifo]\n");
	exit(2);
}

int
main(int argc, char **argv)
{
	struct dq_stats2 st;
	struct kevent kev[2];
	const struct dq_event *ev;
	const char *fifo, *sock;
	pid_t pids[16];
	ssize_t got;
	char *buf, b;
	int ch, i, kq, n, npids, pd, q, kfd;

	fifo = sock = NULL;
	npids = 0;
	while ((ch = getopt(argc, argv, "k:p:t:")) != -1) {
		switch (ch) {
		case 'k':
			fifo = optarg;
			break;
		case 'p':
			if (npids == (int)nitems(pids))
				errx(2, "too many -p");
			pids[npids++] = (pid_t)strtol(optarg, NULL, 10);
			break;
		case 't':
			sock = optarg;
			break;
		default:
			usage();
		}
	}
	if (optind != argc)
		usage();
	setvbuf(stdout, NULL, _IOLBF, 0);
	buf = malloc(BUFSIZE);
	if (buf == NULL)
		err(2, "malloc");
	q = dq_open();
	if (q == -1)
		err(2, "dq_open (%s)", DQ_DEVICE);
	if (fcntl(q, F_SETFL, O_NONBLOCK) == -1)
		err(2, "F_SETFL");
	if (dq_get_stats2(q, &st) == -1)
		err(2, "DQ_IOC_GET_STATS2");
	printf("fsb: qgid %ju\n", (uintmax_t)st.ds2_queue_id);
	for (i = 0; i < npids; i++) {
		pd = pdopenpid(pids[i], PD_DAEMON | PD_CLOEXEC);
		if (pd == -1) {
			printf("fsb: attach pid %d error %d\n", (int)pids[i],
			    errno);
			continue;
		}
		printf("fsb: attach pid %d error %d\n", (int)pids[i],
		    dq_attach(q, pd) == 0 ? 0 : errno);
		(void)close(pd);
	}
	if (sock != NULL)
		send_token(q, sock);
	kfd = -1;
	if (fifo != NULL) {
		/* O_RDWR: the open does not wait for a writer. */
		kfd = open(fifo, O_RDWR | O_CLOEXEC);
		if (kfd == -1)
			err(2, "%s", fifo);
	}
	kq = kqueue();
	if (kq == -1)
		err(2, "kqueue");
	n = 0;
	EV_SET(&kev[n++], q, EVFILT_READ, EV_ADD, 0, 0, NULL);
	if (kfd != -1)
		EV_SET(&kev[n++], kfd, EVFILT_READ, EV_ADD | EV_ONESHOT, 0, 0,
		    NULL);
	if (kevent(kq, kev, n, NULL, 0, NULL) == -1)
		err(2, "kevent");
	for (;;) {
		n = kevent(kq, NULL, 0, kev, 1, NULL);
		if (n == -1) {
			if (errno == EINTR)
				continue;
			err(2, "kevent wait");
		}
		if (n == 0)
			continue;
		if ((int)kev[0].ident == kfd) {
			if (read(kfd, &b, 1) != 1)
				err(2, "%s", fifo);
			(void)close(q);
			q = -1;
			printf("fsb: queue closed\n");
			continue;
		}
		if (q == -1)
			continue;
		if (dq_read_events(q, buf, BUFSIZE, &got) != 0) {
			if (errno == EAGAIN || errno == EINTR)
				continue;
			err(2, "read queue");
		}
		for (ev = dq_event_first(buf, (size_t)got); ev != NULL;
		    ev = dq_event_next(buf, (size_t)got, ev))
			handle(q, ev);
	}
}
