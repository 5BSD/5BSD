/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * dqjail: supervise a jail with a DescriptorQueue (dq(4) "Served jails").
 *
 *   dqjail -c name command [argument ...]
 *   dqjail -s socket
 *
 * -c: create a persistent jail "name" at "/" with an owning descriptor
 * (JAIL_CREATE | JAIL_OWN_DESC), bind the queue to it (DQ_IOC_JAIL_BIND),
 * pdfork a child that enters it with jail_attach_jd(2) and execs command,
 * answer every lookup of the jail's processes with PASS, print the jail
 * records (DQ_OP_JAIL), and exit with the command's status; closing the
 * owning descriptor removes the jail.
 *
 * -s: serve the jail.conf two-phase start (dqjailctl(8) bind-wait): listen
 * on the AF_UNIX socket, bind each jail whose descriptor arrives (waiting,
 * DQ_JAIL_F_WAIT, for it to be empty), answer the bind's errno, and serve
 * every bound jail with PASS until killed.
 *
 * Build with -ldq -ljail; see dq(4), libdq(3), dqjailctl(8).
 */

#include <sys/param.h>
#include <sys/jail.h>
#include <sys/procdesc.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/wait.h>

#include <err.h>
#include <errno.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <libdq.h>

#define	BUFSIZE		(64 * 1024)
#define	DQJAIL_VERSION	1

/* dqjailctl(8)'s message and answer. */
struct dqjail_msg {
	uint32_t	dm_version;
	int32_t		dm_jid;
	char		dm_name[MAXHOSTNAMELEN];
};
struct dqjail_reply {
	uint32_t	dr_version;
	int32_t		dr_errno;
};

static const char *const kinds[] = {
	[DQ_JAIL_CHILD] = "child", [DQ_JAIL_ENTER] = "enter",
	[DQ_JAIL_GONE] = "gone",
};

/* Answer what one read(2) returned: PASS every RESOLVE, print records. */
static void
serve(int q, const char *buf, size_t len)
{
	const struct dq_event *ev;
	struct dq_jail_record jr;
	const char *name;

	for (ev = dq_event_first(buf, len); ev != NULL;
	    ev = dq_event_next(buf, len, ev)) {
		if (ev->de_op == DQ_OP_RESOLVE) {
			if (dq_reply_resolve_pass(q, ev->de_id) != 0)
				warn("reply");
		} else if (ev->de_op == DQ_OP_JAIL &&
		    dq_event_jail(ev, &jr, &name) == 0 &&
		    jr.djr_kind < nitems(kinds) && kinds[jr.djr_kind] != NULL) {
			printf("jail %s: jid %d name %s serial %ju pid %d\n",
			    kinds[jr.djr_kind], jr.djr_jid, name,
			    (uintmax_t)jr.djr_serial, jr.djr_pid);
		} else if (ev->de_id != 0) {
			/* An event this example does not serve. */
			(void)dq_reply(q, ev->de_id, EIO, NULL, 0);
		}
	}
}

static int
own_jail(const char *name, int *jidp)
{
	struct iovec iov[8];
	int desc;

	desc = -1;
	iov[0].iov_base = __DECONST(char *, "path");
	iov[0].iov_len = sizeof("path");
	iov[1].iov_base = __DECONST(char *, "/");
	iov[1].iov_len = sizeof("/");
	iov[2].iov_base = __DECONST(char *, "name");
	iov[2].iov_len = sizeof("name");
	iov[3].iov_base = __DECONST(char *, name);
	iov[3].iov_len = strlen(name) + 1;
	iov[4].iov_base = __DECONST(char *, "persist");
	iov[4].iov_len = sizeof("persist");
	iov[5].iov_base = NULL;
	iov[5].iov_len = 0;
	iov[6].iov_base = __DECONST(char *, "desc");
	iov[6].iov_len = sizeof("desc");
	iov[7].iov_base = &desc;
	iov[7].iov_len = sizeof(desc);
	*jidp = jail_set(iov, 8, JAIL_CREATE | JAIL_OWN_DESC);
	if (*jidp < 0)
		err(1, "jail_set %s", name);
	return (desc);
}

static int
run_command(const char *name, char **argv)
{
	struct pollfd pfd[2];
	char *buf;
	ssize_t got;
	pid_t pid;
	int jd, jid, pd, q, status;

	q = dq_open();
	if (q == -1)
		err(1, "dq_open");
	jd = own_jail(name, &jid);
	if (dq_jail_bind(q, jd, -1, 0, NULL, NULL) != 0)
		err(1, "DQ_IOC_JAIL_BIND %s", name);
	pid = pdfork(&pd, 0);
	if (pid == -1)
		err(1, "pdfork");
	if (pid == 0) {
		/* The queue is close-on-fork: the child holds none. */
		if (jail_attach_jd(jd) != 0)
			err(126, "jail_attach_jd");
		(void)close(jd);
		execvp(argv[0], argv);
		err(127, "%s", argv[0]);
	}
	buf = malloc(BUFSIZE);
	if (buf == NULL)
		err(1, "malloc");
	pfd[0].fd = q;
	pfd[0].events = POLLIN;
	pfd[1].fd = pd;
	pfd[1].events = POLLHUP;
	for (;;) {
		if (poll(pfd, 2, INFTIM) == -1) {
			if (errno == EINTR)
				continue;
			err(1, "poll");
		}
		if ((pfd[0].revents & POLLIN) != 0) {
			if (dq_read_events(q, buf, BUFSIZE, &got) != 0)
				err(1, "read");
			serve(q, buf, (size_t)got);
		}
		if ((pfd[1].revents & POLLHUP) != 0)
			break;
	}
	if (pdwait(pd, &status, WEXITED, NULL, NULL) != 0)
		err(1, "pdwait");
	/* The owning descriptor's close removes the jail. */
	(void)close(jd);
	return (WIFEXITED(status) ? WEXITSTATUS(status) :
	    128 + WTERMSIG(status));
}

/* One dqjailctl(8) bind-wait request on the connection c. */
static void
bind_request(int q, int c)
{
	struct dqjail_msg m;
	struct dqjail_reply r;
	struct msghdr msg;
	struct cmsghdr *cmsg;
	struct iovec iov;
	char cbuf[CMSG_SPACE(sizeof(int))];
	int jd, jid;

	memset(&msg, 0, sizeof(msg));
	iov.iov_base = &m;
	iov.iov_len = sizeof(m);
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	msg.msg_control = cbuf;
	msg.msg_controllen = sizeof(cbuf);
	r.dr_version = DQJAIL_VERSION;
	if (recvmsg(c, &msg, MSG_WAITALL) != (ssize_t)sizeof(m) ||
	    m.dm_version != DQJAIL_VERSION ||
	    (cmsg = CMSG_FIRSTHDR(&msg)) == NULL ||
	    cmsg->cmsg_type != SCM_RIGHTS ||
	    cmsg->cmsg_len != CMSG_LEN(sizeof(int))) {
		r.dr_errno = EINVAL;
		(void)send(c, &r, sizeof(r), 0);
		return;
	}
	memcpy(&jd, CMSG_DATA(cmsg), sizeof(jd));
	m.dm_name[sizeof(m.dm_name) - 1] = '\0';
	/* An empty jail is bound at once; one still emptying, when it is. */
	r.dr_errno = dq_jail_bind(q, jd, -1, DQ_JAIL_F_WAIT, &jid, NULL) == 0 ?
	    0 : errno;
	(void)close(jd);
	if (r.dr_errno == 0)
		printf("bound %s (jid %d)\n", m.dm_name, jid);
	(void)send(c, &r, sizeof(r), 0);
}

static int
serve_socket(const char *path)
{
	struct sockaddr_un sun;
	struct pollfd pfd[2];
	char *buf;
	ssize_t got;
	int c, q, s;

	q = dq_open();
	if (q == -1)
		err(1, "dq_open");
	memset(&sun, 0, sizeof(sun));
	sun.sun_family = AF_UNIX;
	if (strlcpy(sun.sun_path, path, sizeof(sun.sun_path)) >=
	    sizeof(sun.sun_path))
		errx(1, "%s: socket path too long", path);
	sun.sun_len = SUN_LEN(&sun);
	s = socket(PF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (s == -1)
		err(1, "socket");
	(void)unlink(path);
	if (bind(s, (struct sockaddr *)&sun, sun.sun_len) != 0 ||
	    listen(s, 8) != 0)
		err(1, "%s", path);
	buf = malloc(BUFSIZE);
	if (buf == NULL)
		err(1, "malloc");
	pfd[0].fd = q;
	pfd[0].events = POLLIN;
	pfd[1].fd = s;
	pfd[1].events = POLLIN;
	for (;;) {
		if (poll(pfd, 2, INFTIM) == -1) {
			if (errno == EINTR)
				continue;
			err(1, "poll");
		}
		if ((pfd[0].revents & POLLIN) != 0) {
			if (dq_read_events(q, buf, BUFSIZE, &got) != 0)
				err(1, "read");
			serve(q, buf, (size_t)got);
		}
		if ((pfd[1].revents & POLLIN) != 0) {
			/*
			 * The bind waits (DQ_JAIL_F_WAIT) in this loop, so a
			 * jail still emptying holds up the serving: a real
			 * supervisor binds from another thread.
			 */
			c = accept(s, NULL, NULL);
			if (c != -1) {
				uid_t euid;
				gid_t egid;

				/* Only root's dqjailctl(8). */
				if (getpeereid(c, &euid, &egid) == 0 &&
				    euid == 0)
					bind_request(q, c);
				(void)close(c);
			}
		}
	}
}

static void __dead2
usage(void)
{

	fprintf(stderr, "usage: dqjail -c name command [argument ...]\n"
	    "       dqjail -s socket\n");
	exit(64);
}

int
main(int argc, char **argv)
{

	setvbuf(stdout, NULL, _IOLBF, 0);
	if (argc >= 4 && strcmp(argv[1], "-c") == 0)
		return (run_command(argv[2], argv + 3));
	if (argc == 3 && strcmp(argv[1], "-s") == 0)
		return (serve_socket(argv[2]));
	usage();
}
