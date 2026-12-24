/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * Issue single /dev/pf ioctls for the seam tests (securelevel.sh,
 * quotas.sh) and print the result as "<ioctl>=<ok|errno name>".  pfctl(8)
 * wraps rule loads in a DIOCXBEGIN transaction, so the ether-rule check of
 * DIOCADDETHRULE (pf_ether.c) is only reachable with a direct ioctl.
 *
 *   pfiochelper addstate COUNT NET
 *	Add up to COUNT UDP states with DIOCADDSTATE (as pfsync would),
 *	10.NET.x.y:1000 -> 10.NET.x.y:2000 on lo0, without traffic or rules.
 *	Prints "DIOCADDSTATE=<ok|errno name> added=N": the first error stops.
 */

#include <sys/types.h>
#include <sys/endian.h>
#include <sys/ioctl.h>
#include <sys/jail.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <net/if.h>
#include <netinet/in.h>
#include <net/pfvar.h>

#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static const char *
errname(int e)
{
	switch (e) {
	case 0:		return ("ok");
	case EPERM:	return ("EPERM");
	case EACCES:	return ("EACCES");
	case EBUSY:	return ("EBUSY");
	case EINVAL:	return ("EINVAL");
	case ENOENT:	return ("ENOENT");
	case ENOMEM:	return ("ENOMEM");
	default:	return (strerror(e));
	}
}

static void
usage(void)
{
	fprintf(stderr, "usage: pfiochelper [-j jid | -J jid] ethadd|getstatus|start|setlimit|watch\n"
	    "       pfiochelper addstate count net\n");
	exit(2);
}

/* Open in the target jail, then transfer the unbound descriptor to the host. */
static int
open_in_jail(int jid)
{
	union {
		struct cmsghdr align;
		char bytes[CMSG_SPACE(sizeof(int))];
	} control;
	struct cmsghdr *cmsg;
	struct msghdr msg;
	struct iovec iov;
	pid_t pid;
	char byte = 'x';
	int fd, pair[2], status;

	if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == -1)
		err(1, "socketpair");
	pid = fork();
	if (pid == -1)
		err(1, "fork");
	memset(&msg, 0, sizeof(msg));
	memset(&control, 0, sizeof(control));
	iov.iov_base = &byte;
	iov.iov_len = 1;
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	msg.msg_control = control.bytes;
	msg.msg_controllen = sizeof(control.bytes);
	if (pid == 0) {
		close(pair[0]);
		if (jail_attach(jid) == -1) {
			warn("jail_attach");
			_exit(1);
		}
		if ((fd = open("/dev/pf", O_RDWR)) == -1) {
			warn("jail /dev/pf");
			_exit(1);
		}
		cmsg = CMSG_FIRSTHDR(&msg);
		cmsg->cmsg_level = SOL_SOCKET;
		cmsg->cmsg_type = SCM_RIGHTS;
		cmsg->cmsg_len = CMSG_LEN(sizeof(fd));
		memcpy(CMSG_DATA(cmsg), &fd, sizeof(fd));
		_exit(sendmsg(pair[1], &msg, 0) == 1 ? 0 : 1);
	}
	close(pair[1]);
	if (recvmsg(pair[0], &msg, 0) != 1)
		errx(1, "did not receive jail PF descriptor");
	cmsg = CMSG_FIRSTHDR(&msg);
	if (cmsg == NULL || cmsg->cmsg_level != SOL_SOCKET ||
	    cmsg->cmsg_type != SCM_RIGHTS || cmsg->cmsg_len != CMSG_LEN(sizeof(fd)))
		errx(1, "invalid jail PF descriptor message");
	memcpy(&fd, CMSG_DATA(cmsg), sizeof(fd));
	close(pair[0]);
	if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status) ||
	    WEXITSTATUS(status) != 0)
		errx(1, "jail PF opener failed");
	return (fd);
}

/* DIOCADDSTATE count UDP states in 10.net.0.0/16; the first error stops. */
static void
addstates(int dev, long count, long net)
{
	struct pfioc_state ps;
	struct pfsync_state *sp = &ps.state;
	long i;
	int e = 0;

	for (i = 0; i < count; i++) {
		memset(&ps, 0, sizeof(ps));
		sp->id = htobe64(((uint64_t)net << 32) | (uint64_t)(i + 1));
		strlcpy(sp->ifname, "lo0", sizeof(sp->ifname));
		sp->af = AF_INET;
		sp->proto = IPPROTO_UDP;
		sp->direction = PF_IN;
		sp->timeout = PFTM_UDP_MULTIPLE;
		sp->creatorid = htonl(0x5bfd);
		sp->rule = htonl(-1);
		sp->anchor = htonl(-1);
		sp->nat_rule = htonl(-1);
		sp->rtableid[0] = sp->rtableid[1] = (int32_t)htonl((uint32_t)-1);
		sp->key[0].af = sp->key[1].af = AF_INET;
		sp->key[0].addr[0].v4.s_addr = htonl(0x0a000000 |
		    ((net & 0xff) << 16) | (i & 0xffff));
		sp->key[0].addr[1] = sp->key[0].addr[0];
		sp->key[0].port[0] = htons(1000);
		sp->key[0].port[1] = htons(2000);
		sp->key[1] = sp->key[0];
		if (ioctl(dev, DIOCADDSTATE, &ps) == -1) {
			e = errno;
			break;
		}
	}
	printf("DIOCADDSTATE=%s added=%ld\n", errname(e), i);
}

int
main(int argc, char **argv)
{
	struct pfioc_eth_rule er;
	struct pfioc_limit limit;
	struct pf_status st;
	int dev, e, jid;
	bool open_jail;

	open_jail = argc >= 4 && strcmp(argv[1], "-J") == 0;
	if (argc >= 4 && (strcmp(argv[1], "-j") == 0 || open_jail)) {
		jid = (int)strtol(argv[2], NULL, 10);
		argc -= 2;
		argv += 2;
	} else
		jid = 0;

	if (argc != 2 && !(argc == 4 && strcmp(argv[1], "addstate") == 0))
		usage();
	dev = open_jail ? open_in_jail(jid) : open("/dev/pf", O_RDWR);
	if (dev == -1)
		err(1, "/dev/pf");
	if (jid != 0 && !open_jail && ioctl(dev, DIOCBINDJAIL, &jid) == -1)
		err(1, "DIOCBINDJAIL");
	if (strcmp(argv[1], "addstate") == 0) {
		addstates(dev, strtol(argv[2], NULL, 10),
		    strtol(argv[3], NULL, 10));
	} else if (strcmp(argv[1], "ethadd") == 0) {
		/*
		 * A zeroed request: below securelevel 2 the ticket check
		 * refuses it (EBUSY/EINVAL); at securelevel 2 the
		 * securelevel check refuses it first (EPERM).
		 */
		memset(&er, 0, sizeof(er));
		e = ioctl(dev, DIOCADDETHRULE, &er) == -1 ? errno : 0;
		printf("DIOCADDETHRULE=%s\n", errname(e));
	} else if (strcmp(argv[1], "getstatus") == 0) {
		memset(&st, 0, sizeof(st));
		e = ioctl(dev, DIOCGETSTATUS, &st) == -1 ? errno : 0;
		printf("DIOCGETSTATUS=%s running=%d\n", errname(e),
		    e == 0 ? st.running : -1);
	} else if (strcmp(argv[1], "start") == 0) {
		e = ioctl(dev, DIOCSTART) == -1 ? errno : 0;
		printf("DIOCSTART=%s\n", errname(e));
	} else if (strcmp(argv[1], "setlimit") == 0) {
		memset(&limit, 0, sizeof(limit));
		limit.index = PF_LIMIT_STATES;
		if (ioctl(dev, DIOCGETLIMIT, &limit) == -1)
			err(1, "DIOCGETLIMIT");
		e = ioctl(dev, DIOCSETLIMIT, &limit) == -1 ? errno : 0;
		printf("DIOCSETLIMIT=%s\n", errname(e));
	} else if (strcmp(argv[1], "watch") == 0) {
		/* Keep this same bound, used descriptor across a level change. */
		memset(&st, 0, sizeof(st));
		if (ioctl(dev, DIOCGETSTATUS, &st) == -1)
			err(1, "DIOCGETSTATUS");
		puts("READY");
		fflush(stdout);
		if (getchar() == EOF)
			err(1, "watch input");
		e = ioctl(dev, DIOCSTART) == -1 ? errno : 0;
		printf("DIOCSTART=%s\n", errname(e));
	} else
		usage();
	close(dev);
	return (0);
}
