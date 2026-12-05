/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * dqjailctl: the jail(8) side of a served jail's two-phase start (dq(4)
 * "Served jails").
 *
 *   dqjailctl bind-wait [-s socket] jail
 *
 * Run from jail.conf's exec.created, after jail(8) created a jail with
 * dq.supervised=1 and persist and before exec.start: take a descriptor of
 * the jail (jail_get(2) JAIL_GET_DESC), hand it to the supervisor over the
 * AF_UNIX stream socket (default /var/run/dqjail.sock) with the jail's id
 * and name, and wait for the supervisor's answer, which it sends only after
 * its DQ_IOC_JAIL_BIND returned.  Exit 0 once the jail is bound; otherwise
 * report the supervisor's errno (or why it could not be asked) and exit
 * non-zero, and jail(8) removes the jail.
 *
 * The exchange (struct dqjail_msg, struct dqjail_reply below): one message
 * carrying the descriptor (SCM_RIGHTS) and one 8-byte reply.
 */

#include <sys/param.h>
#include <sys/jail.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <sys/un.h>

#include <err.h>
#include <errno.h>
#include <jail.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sysexits.h>
#include <unistd.h>

#define	DQJAIL_SOCKET	"/var/run/dqjail.sock"
#define	DQJAIL_VERSION	1

/* What the supervisor receives, with the jail descriptor. */
struct dqjail_msg {
	uint32_t	dm_version;		/* DQJAIL_VERSION */
	int32_t		dm_jid;
	char		dm_name[MAXHOSTNAMELEN];
};
/* Its answer: 0 once bound, else the bind's errno. */
struct dqjail_reply {
	uint32_t	dr_version;		/* DQJAIL_VERSION */
	int32_t		dr_errno;
};

static void
usage(void)
{

	fprintf(stderr, "usage: dqjailctl bind-wait [-s socket] jail\n");
	exit(EX_USAGE);
}

/* A descriptor of the jail named (or numbered) jail. */
static int
jail_desc(const char *jail, int *jidp)
{
	struct iovec iov[4];
	int desc, jid;

	jid = jail_getid(jail);
	if (jid < 0)
		errx(EX_NOINPUT, "%s", jail_errmsg);
	desc = -1;
	iov[0].iov_base = __DECONST(char *, "jid");
	iov[0].iov_len = sizeof("jid");
	iov[1].iov_base = &jid;
	iov[1].iov_len = sizeof(jid);
	iov[2].iov_base = __DECONST(char *, "desc");
	iov[2].iov_len = sizeof("desc");
	iov[3].iov_base = &desc;
	iov[3].iov_len = sizeof(desc);
	if (jail_get(iov, 4, JAIL_GET_DESC) != jid || desc < 0)
		err(EX_OSERR, "jail_get %s", jail);
	*jidp = jid;
	return (desc);
}

static int
bind_wait(const char *path, const char *jail)
{
	struct sockaddr_un sun;
	struct dqjail_msg m;
	struct dqjail_reply r;
	struct msghdr msg;
	struct cmsghdr *cmsg;
	struct iovec iov;
	char cbuf[CMSG_SPACE(sizeof(int))];
	uid_t euid;
	gid_t egid;
	ssize_t n;
	int desc, jid, s;

	desc = jail_desc(jail, &jid);
	memset(&m, 0, sizeof(m));
	m.dm_version = DQJAIL_VERSION;
	m.dm_jid = jid;
	strlcpy(m.dm_name, jail, sizeof(m.dm_name));

	memset(&sun, 0, sizeof(sun));
	sun.sun_family = AF_UNIX;
	if (strlcpy(sun.sun_path, path, sizeof(sun.sun_path)) >=
	    sizeof(sun.sun_path))
		errx(EX_USAGE, "%s: socket path too long", path);
	sun.sun_len = SUN_LEN(&sun);
	s = socket(PF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (s == -1)
		err(EX_OSERR, "socket");
	if (connect(s, (struct sockaddr *)&sun, sun.sun_len) != 0)
		err(EX_UNAVAILABLE, "no supervisor at %s", path);
	/* The descriptor carries root's CAP_JAIL_SET: only to root. */
	if (getpeereid(s, &euid, &egid) != 0)
		err(EX_OSERR, "getpeereid %s", path);
	if (euid != 0)
		errx(EX_NOPERM, "%s: the supervisor is not root (uid %u)",
		    path, (u_int)euid);

	memset(&msg, 0, sizeof(msg));
	memset(cbuf, 0, sizeof(cbuf));
	iov.iov_base = &m;
	iov.iov_len = sizeof(m);
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	msg.msg_control = cbuf;
	msg.msg_controllen = sizeof(cbuf);
	cmsg = CMSG_FIRSTHDR(&msg);
	cmsg->cmsg_level = SOL_SOCKET;
	cmsg->cmsg_type = SCM_RIGHTS;
	cmsg->cmsg_len = CMSG_LEN(sizeof(int));
	memcpy(CMSG_DATA(cmsg), &desc, sizeof(int));
	if (sendmsg(s, &msg, 0) != (ssize_t)sizeof(m))
		err(EX_IOERR, "send to %s", path);
	(void)close(desc);

	/* The answer comes once the bind returned: a read, not a poll. */
	n = recv(s, &r, sizeof(r), MSG_WAITALL);
	if (n == -1)
		err(EX_IOERR, "receive from %s", path);
	if (n != (ssize_t)sizeof(r) || r.dr_version != DQJAIL_VERSION)
		errx(EX_PROTOCOL, "%s: no answer from the supervisor", path);
	(void)close(s);
	if (r.dr_errno != 0) {
		errno = r.dr_errno;
		err(EX_UNAVAILABLE, "%s: the supervisor did not bind it", jail);
	}
	return (0);
}

int
main(int argc, char **argv)
{
	const char *path;
	int ch;

	if (argc < 2 || strcmp(argv[1], "bind-wait") != 0)
		usage();
	argc--;
	argv++;
	path = DQJAIL_SOCKET;
	while ((ch = getopt(argc, argv, "s:")) != -1) {
		switch (ch) {
		case 's':
			path = optarg;
			break;
		default:
			usage();
		}
	}
	argc -= optind;
	argv += optind;
	if (argc != 1)
		usage();
	return (bind_wait(path, argv[0]));
}
