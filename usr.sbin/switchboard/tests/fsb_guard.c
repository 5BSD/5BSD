/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * fsb_guard: the exec guard of the FSB pins
 * (dq-supervision-follows-responsibility.md H-1, G-7).
 *
 *   fsb_guard -s socket -i image -n count
 *
 * Binds the exec guard (DQ_IOC_EXECGUARD_BIND with DQ_EXECGUARD_F_PREPARE,
 * root on a test kernel), which holds no exec until it is armed; listens on
 * the unix socket <socket> and prints "guard: listening"; receives one
 * descriptor with SCM_RIGHTS, an exec attach token (fsb_supervisor -t), and
 * prints "guard: token received"; then arms (DQ_IOC_EXECGUARD_ARM), prints
 * "guard: armed" and answers.  An exec of the file <image> names (the same
 * file: its fsid and file id, as stat(2) reports them when the guard starts)
 * is answered ATTACH with the token, and "guard: attach pid <n>" printed,
 * until <count> such answers were given; every other exec is answered PASS
 * at once (while a guard is bound the harness's own commands are held too).
 * A signal ends it, and the binding with it; a dead guard fails open, so a
 * case that uses it requires its "guard: attach pid <n>" line.
 */

#include <sys/param.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>

#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <libdq.h>

#define	BUFSIZE		(1024 * 1024)

static int
recv_token(int s)
{
	struct msghdr msg;
	struct cmsghdr *cm;
	struct iovec iov;
	char cbuf[CMSG_SPACE(sizeof(int))], b;
	int fd;

	iov.iov_base = &b;
	iov.iov_len = 1;
	memset(&msg, 0, sizeof(msg));
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	msg.msg_control = cbuf;
	msg.msg_controllen = sizeof(cbuf);
	if (recvmsg(s, &msg, MSG_CMSG_CLOEXEC) != 1)
		err(2, "recvmsg");
	cm = CMSG_FIRSTHDR(&msg);
	if (cm == NULL || cm->cmsg_level != SOL_SOCKET ||
	    cm->cmsg_type != SCM_RIGHTS ||
	    cm->cmsg_len != CMSG_LEN(sizeof(int)))
		errx(2, "no descriptor received");
	memcpy(&fd, CMSG_DATA(cm), sizeof(fd));
	return (fd);
}

static int
answer(int q, uint64_t id, uint32_t verdict, int tokenfd)
{
	struct dq_exec_answer a;
	struct dq_reply r;

	memset(&a, 0, sizeof(a));
	a.dxa_verdict = verdict;
	a.dxa_rootfd = a.dxa_cwdfd = a.dxa_bootfd = -1;
	a.dxa_tokenfd = verdict == DQ_EXEC_ATTACH ? tokenfd : -1;
	memset(&r, 0, sizeof(r));
	r.dr_version = DQ_API_VERSION;
	r.dr_id = id;
	r.dr_len = sizeof(a);
	r.dr_data = &a;
	return (ioctl(q, DQ_IOC_REPLY, &r) == 0 ? 0 : errno);
}

static void
usage(void)
{

	fprintf(stderr, "usage: fsb_guard -s socket -i image -n count\n");
	exit(2);
}

int
main(int argc, char **argv)
{
	struct dq_execguard_bind gb;
	struct sockaddr_un sun;
	const struct dq_exec_event *xe;
	const struct dq_event *ev;
	struct pollfd pfd;
	struct stat sb;
	const char *image, *sock;
	const void *body;
	size_t bodylen;
	ssize_t got;
	char *buf;
	long count, given;
	int c, ch, error, ls, q, tokenfd;

	image = sock = NULL;
	count = -1;
	while ((ch = getopt(argc, argv, "i:n:s:")) != -1) {
		switch (ch) {
		case 'i':
			image = optarg;
			break;
		case 'n':
			count = strtol(optarg, NULL, 10);
			break;
		case 's':
			sock = optarg;
			break;
		default:
			usage();
		}
	}
	if (optind != argc || image == NULL || sock == NULL || count < 0)
		usage();
	setvbuf(stdout, NULL, _IOLBF, 0);
	if (stat(image, &sb) == -1)
		err(2, "%s", image);
	buf = malloc(BUFSIZE);
	if (buf == NULL)
		err(2, "malloc");

	q = dq_open();
	if (q == -1)
		err(2, "dq_open (%s)", DQ_DEVICE);
	memset(&gb, 0, sizeof(gb));
	gb.dgb_version = DQ_API_VERSION;
	gb.dgb_flags = DQ_EXECGUARD_F_PREPARE;
	if (ioctl(q, DQ_IOC_EXECGUARD_BIND, &gb) != 0)
		err(2, "DQ_IOC_EXECGUARD_BIND");

	ls = socket(PF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (ls == -1)
		err(2, "socket");
	memset(&sun, 0, sizeof(sun));
	sun.sun_family = AF_UNIX;
	if (strlcpy(sun.sun_path, sock, sizeof(sun.sun_path)) >=
	    sizeof(sun.sun_path))
		errx(2, "%s: path too long", sock);
	if (bind(ls, (struct sockaddr *)&sun, SUN_LEN(&sun)) == -1 ||
	    listen(ls, 1) == -1)
		err(2, "listen %s", sock);
	printf("guard: listening\n");
	c = accept4(ls, NULL, NULL, SOCK_CLOEXEC);
	if (c == -1)
		err(2, "accept");
	tokenfd = recv_token(c);
	(void)close(c);
	(void)close(ls);
	printf("guard: token received\n");
	if (ioctl(q, DQ_IOC_EXECGUARD_ARM) != 0)
		err(2, "DQ_IOC_EXECGUARD_ARM");
	printf("guard: armed\n");

	given = 0;
	for (;;) {
		pfd.fd = q;
		pfd.events = POLLIN;
		pfd.revents = 0;
		if (poll(&pfd, 1, INFTIM) == -1) {
			if (errno == EINTR)
				continue;
			err(2, "poll");
		}
		got = read(q, buf, BUFSIZE);
		if (got == -1) {
			if (errno == EINTR || errno == EAGAIN)
				continue;
			err(2, "read guard queue");
		}
		for (ev = dq_event_first(buf, (size_t)got); ev != NULL;
		    ev = dq_event_next(buf, (size_t)got, ev)) {
			if (ev->de_op != DQ_OP_EXEC_DECIDE)
				continue;
			body = dq_event_body(ev, &bodylen);
			xe = bodylen >= sizeof(*xe) ? body : NULL;
			if (xe != NULL && given < count &&
			    xe->dxe_image.def_fsid == (uint64_t)sb.st_dev &&
			    xe->dxe_image.def_fileid == (uint64_t)sb.st_ino) {
				error = answer(q, ev->de_id, DQ_EXEC_ATTACH,
				    tokenfd);
				if (error == 0) {
					given++;
					printf("guard: attach pid %d\n",
					    xe->dxe_pid);
					continue;
				}
				printf("guard: attach pid %d refused %d\n",
				    xe->dxe_pid, error);
			}
			(void)answer(q, ev->de_id, DQ_EXEC_PASS, -1);
		}
	}
}
