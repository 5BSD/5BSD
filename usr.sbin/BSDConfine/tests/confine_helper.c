/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * confine_test's helper.  Modes:
 *
 *  nnp CMD...      set no-new-privs (PROC_NO_NEW_PRIVS_CTL), exec CMD
 *  jailed          open a connection to BSDConfine, enter a new jail at
 *                  "/", then ask for a session; print the errno (CF0-20)
 *  capmode         open a connection to BSDConfine, enter capability mode,
 *                  then ask for a session through it; print the errno
 *  forged          ask for a session with an origin token another process
 *                  exported; print how the session ended and why
 *  origin          in a session: the discovery state, service_open
 *                  (system.Log) and the origin's process ID (CF0-12)
 *  shm NAME        shm_open(NAME, O_RDWR) and mq_open(NAME): the errnos
 *                  (CF0-13)
 *  pty CMD...      run CMD on a new pty whose master this helper drives:
 *                  copy the master to stdout; every line of stdin is
 *                  written to the master, where "^C" is the interrupt key;
 *                  print "EXIT n" at the end
 *  ctlpid SID      the controller of session SID (its process title)
 *  waitgone PATH   return once nothing is mounted at PATH (EVFILT_FS)
 */

#include <sys/param.h>
#include <sys/capsicum.h>
#include <sys/cap_process.h>
#include <sys/event.h>
#include <sys/ioctl.h>
#include <sys/jail.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/procctl.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <sys/uio.h>
#include <sys/user.h>
#include <sys/wait.h>

#include <bsm/audit.h>
#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <fidl/bsd.confine.v1/c/bsd.h>
#include <fidl/bsd/runtime_c.h>
#include <libutil.h>
#include <mqueue.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <termios.h>
#include <unistd.h>

#include <libservice.h>

#include "confine_proto.h"

static struct fidl_bsd_connection *conn;

struct call {
	bool		done;
	int		error;
	uint32_t	status;
	char		sid[CONFINE_SID_LEN + 1];
	uint32_t	how;
	char		reason[1025];
};

static void
wait_done(struct call *c)
{

	while (!c->done && fidl_bsd_connection_poll(conn, -1) == 0)
		continue;
	if (!c->done)
		c->error = EPIPE;
}

static void
open_cb(void *ctx, int error, struct bsd_confine_v1_Started *v)
{
	struct call *c = ctx;

	c->done = true;
	c->error = error;
	if (error != 0 || v == NULL)
		return;
	c->status = v->error;
	snprintf(c->reason, sizeof(c->reason), "%.*s", (int)v->reason_size,
	    v->reason);
	snprintf(c->sid, sizeof(c->sid), "%.*s", (int)v->sid_size, v->sid);
	if (v->pty >= 0)
		close(fidl_bsd_take_fd(&v->pty));
}

static void
wait_cb(void *ctx, int error, struct bsd_confine_v1_Confine_Wait_Result *v)
{
	struct call *c = ctx;

	c->done = true;
	c->error = error;
	if (error != 0 || v == NULL)
		return;
	if (v->tag == bsd_confine_v1_Confine_Wait_Result_err_tag)
		c->status = v->value.err;
	else {
		c->how = v->value.response.how;
		snprintf(c->reason, sizeof(c->reason), "%.*s",
		    (int)v->value.response.reason_size,
		    v->value.response.reason);
	}
}

static void
connect_daemon(void)
{
	int fd, error;

	if (service_open(CONFINE_SERVICE, &fd) != 0)
		err(1, "service_open");
	if ((error = fidl_bsd_connection_create(fd, FIDL_BSD_CLIENT,
	    &conn)) != 0)
		errc(1, error, "connection");
	fidl_bsd_connection_preserve_sent_inheritance(conn);
}

/* Open a session running /usr/bin/true; the Open's errno, or 0. */
static int
ask(int origin, struct call *c)
{
	struct bsd_confine_v1_OpenRequest o;
	audit_token_t tok;
	uint32_t txid;
	int error;

	memset(&o, 0, sizeof(o));
	memset(c, 0, sizeof(*c));
	if (audit_token_get(-1, 0, 0, &tok) != 0)
		return (errno);
	{
		static char a0[] = "/usr/bin/true";

		o.argv = calloc(1, sizeof(*o.argv));
		o.argv[0].data = a0;
		o.argv[0].data_size = strlen(a0);
		o.argv_size = 1;
	}
	o.cwd = "/";
	o.cwd_size = 1;
	o.profile = "";
	memcpy(o.token, &tok, sizeof(o.token));
	o.origin = origin;
	o.fd0 = 0;
	o.fd1 = 1;
	o.fd2 = 2;
	error = bsd_confine_v1_Confine_Open(conn, &o, open_cb, c, &txid);
	if (error == 0)
		wait_done(c);
	free(o.argv);
	if (error == 0)
		error = c->error != 0 ? c->error : (int)c->status;
	return (error);
}

static int
capmode(void)
{
	struct call c;
	int origin;
	int v;

	origin = cap_process(MAC_CAP_PROCESS_ORIGIN_EXPORT, -1, 0, NULL);
	if (origin < 0)
		err(1, "ORIGIN_EXPORT");
	connect_daemon();
	if (cap_enter() != 0)
		err(1, "cap_enter");
	v = ask(origin, &c);
	printf("open errno=%d reason=%s\n", v, c.reason);
	return (0);
}

static int
forged(void)
{
	struct bsd_confine_v1_ConfineWaitRequest w;
	char cbuf[CMSG_SPACE(sizeof(int))], b;
	struct cmsghdr *cm;
	struct msghdr msg;
	struct iovec iov;
	struct call c;
	uint32_t txid;
	int sv[2], origin, st, error;
	pid_t pid;

	/* Another process the caller holds exports its origin. */
	if (socketpair(PF_LOCAL, SOCK_STREAM, 0, sv) != 0)
		err(1, "socketpair");
	if ((pid = fork()) == 0) {
		close(sv[0]);
		origin = cap_process(MAC_CAP_PROCESS_ORIGIN_EXPORT, -1, 0,
		    NULL);
		if (origin < 0)
			_exit(1);
		memset(&msg, 0, sizeof(msg));
		b = 'o';
		iov.iov_base = &b;
		iov.iov_len = 1;
		msg.msg_iov = &iov;
		msg.msg_iovlen = 1;
		msg.msg_control = cbuf;
		msg.msg_controllen = sizeof(cbuf);
		cm = CMSG_FIRSTHDR(&msg);
		cm->cmsg_level = SOL_SOCKET;
		cm->cmsg_type = SCM_RIGHTS;
		cm->cmsg_len = CMSG_LEN(sizeof(int));
		memcpy(CMSG_DATA(cm), &origin, sizeof(int));
		if (sendmsg(sv[1], &msg, 0) != 1)
			_exit(1);
		/* Stay until the parent is done: its pid is not reused. */
		(void)read(sv[1], &b, 1);
		_exit(0);
	}
	memset(&msg, 0, sizeof(msg));
	iov.iov_base = &b;
	iov.iov_len = 1;
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	msg.msg_control = cbuf;
	msg.msg_controllen = sizeof(cbuf);
	if (recvmsg(sv[0], &msg, 0) != 1 || (cm = CMSG_FIRSTHDR(&msg)) ==
	    NULL)
		errx(1, "no origin from the child");
	memcpy(&origin, CMSG_DATA(cm), sizeof(int));
	connect_daemon();
	error = ask(origin, &c);
	printf("open errno=%d\n", error);
	if (error == 0) {
		struct call wc;

		memset(&wc, 0, sizeof(wc));
		w.sid = c.sid;
		w.sid_size = strlen(c.sid);
		if (bsd_confine_v1_Confine_Wait(conn, &w, wait_cb, &wc,
		    &txid) == 0)
			wait_done(&wc);
		printf("how=%u reason=%s\n", wc.how, wc.reason);
	}
	close(sv[0]);
	(void)waitpid(pid, &st, 0);
	return (0);
}

static int
origin(void)
{
	struct mac_cap_process_info info;
	int fd, rv, e;

	if (cap_process(MAC_CAP_PROCESS_INFO, -1, 0, &info) != 0)
		printf("info errno=%d\n", errno);
	else {
		printf("present=%u\n", info.present);
		printf("responsible_pid=%d\n", info.responsible_pid);
	}
	fflush(stdout);
	fd = -1;
	rv = service_open("system.Log", &fd);
	e = rv == -1 ? errno : 0;
	printf("service_open=%d errno=%d\n", rv, e);
	return (0);
}

static int
shm(const char *name)
{
	mqd_t mq;
	int fd;

	fd = shm_open(name, O_RDWR, 0);
	printf("shm_open errno=%d\n", fd < 0 ? errno : 0);
	mq = mq_open(name, O_RDWR);
	printf("mq_open errno=%d\n", mq == (mqd_t)-1 ? errno : 0);
	return (0);
}

static int
jailed(void)
{
	struct iovec iov[4];
	struct call c;
	char name[64];
	int origin, v;

	/* The connection and the origin first: discovery from a jail is
	   not what this case is about. */
	origin = cap_process(MAC_CAP_PROCESS_ORIGIN_EXPORT, -1, 0, NULL);
	if (origin < 0)
		err(1, "ORIGIN_EXPORT");
	connect_daemon();
	snprintf(name, sizeof(name), "cftest_%d", (int)getpid());
	iov[0].iov_base = __DECONST(char *, "path");
	iov[0].iov_len = sizeof("path");
	iov[1].iov_base = __DECONST(char *, "/");
	iov[1].iov_len = 2;
	iov[2].iov_base = __DECONST(char *, "name");
	iov[2].iov_len = sizeof("name");
	iov[3].iov_base = name;
	iov[3].iov_len = strlen(name) + 1;
	if (jail_set(iov, 4, JAIL_CREATE | JAIL_ATTACH) < 0)
		err(1, "jail_set");
	v = ask(origin, &c);
	printf("open errno=%d reason=%s\n", v, c.reason);
	return (0);
}

/*
 * Drive CMD on a pty: the master's output to stdout; stdin's lines to the
 * master ("^C" lines are the interrupt key; "WINSZ r c" sets the size
 * first).  The child is the session leader with the slave as its
 * controlling terminal and 0, 1, 2.
 */
static int
pty(char **argv)
{
	struct kevent ev[2], got;
	struct winsize ws;
	char buf[4096], line[4096], *nl;
	size_t have, len;
	ssize_t n;
	pid_t pid;
	int master, kq, st;

	memset(&ws, 0, sizeof(ws));
	ws.ws_row = 33;
	ws.ws_col = 101;
	pid = forkpty(&master, NULL, NULL, &ws);
	if (pid < 0)
		err(1, "forkpty");
	if (pid == 0) {
		execvp(argv[0], argv);
		_exit(127);
	}
	kq = kqueue();
	EV_SET(&ev[0], master, EVFILT_READ, EV_ADD, 0, 0, NULL);
	EV_SET(&ev[1], STDIN_FILENO, EVFILT_READ, EV_ADD, 0, 0, NULL);
	(void)kevent(kq, ev, 2, NULL, 0, NULL);
	have = 0;
	setvbuf(stdout, NULL, _IONBF, 0);
	for (;;) {
		if (kevent(kq, NULL, 0, &got, 1, NULL) != 1)
			continue;
		if ((int)got.ident == master) {
			n = read(master, buf, sizeof(buf));
			if (n <= 0)
				break;
			fwrite(buf, 1, (size_t)n, stdout);
			continue;
		}
		/* Every complete line read so far, not only the first. */
		n = read(STDIN_FILENO, line + have, sizeof(line) - 1 - have);
		if (n <= 0) {
			EV_SET(&ev[1], STDIN_FILENO, EVFILT_READ, EV_DELETE,
			    0, 0, NULL);
			(void)kevent(kq, &ev[1], 1, NULL, 0, NULL);
			continue;
		}
		have += (size_t)n;
		while ((nl = memchr(line, '\n', have)) != NULL) {
			len = (size_t)(nl - line) + 1;
			if (len == 3 && memcmp(line, "^C\n", 3) == 0)
				(void)write(master, "\003", 1);
			else
				(void)write(master, line, len);
			memmove(line, line + len, have - len);
			have -= len;
		}
	}
	(void)waitpid(pid, &st, 0);
	printf("\nEXIT %d\n", WIFEXITED(st) ? WEXITSTATUS(st) :
	    128 + WTERMSIG(st));
	return (0);
}

/*
 * Wait until nothing is mounted at path: EVFILT_FS reports every unmount
 * (the controller drops a mirror on its own EVFILT_FS event).
 */
static int
waitgone(const char *path)
{
	struct statfs *m;
	struct kevent kev;
	int kq, i, n;

	kq = kqueue();
	EV_SET(&kev, 0, EVFILT_FS, EV_ADD | EV_CLEAR, 0, 0, NULL);
	if (kq < 0 || kevent(kq, &kev, 1, NULL, 0, NULL) != 0)
		err(1, "EVFILT_FS");
	for (;;) {
		n = getmntinfo(&m, MNT_NOWAIT);
		for (i = 0; i < n; i++)
			if (strcmp(m[i].f_mntonname, path) == 0)
				break;
		if (i == n)
			return (0);
		(void)kevent(kq, NULL, 0, &kev, 1, NULL);
	}
}

/* The controller of a session: the process titled "session SID". */
static int
ctlpid(const char *sid)
{
	struct kinfo_proc *kp;
	char want[64], args[256];
	size_t len, alen;
	int mib[4], i, n;

	snprintf(want, sizeof(want), "session %s", sid);
	mib[0] = CTL_KERN;
	mib[1] = KERN_PROC;
	mib[2] = KERN_PROC_PROC;
	if (sysctl(mib, 3, NULL, &len, NULL, 0) != 0 ||
	    (kp = malloc(len * 2)) == NULL)
		err(1, "kern.proc");
	len *= 2;
	if (sysctl(mib, 3, kp, &len, NULL, 0) != 0)
		err(1, "kern.proc");
	n = (int)(len / sizeof(*kp));
	for (i = 0; i < n; i++) {
		mib[2] = KERN_PROC_ARGS;
		mib[3] = kp[i].ki_pid;
		alen = sizeof(args) - 1;
		if (sysctl(mib, 4, args, &alen, NULL, 0) != 0)
			continue;
		args[alen] = '\0';
		if (strstr(args, want) != NULL) {
			printf("%d\n", kp[i].ki_pid);
			return (0);
		}
	}
	return (1);
}

int
main(int argc, char **argv)
{
	int v;

	setvbuf(stdout, NULL, _IOLBF, 0);
	if (argc >= 3 && strcmp(argv[1], "nnp") == 0) {
		v = PROC_NO_NEW_PRIVS_ENABLE;
		if (procctl(P_PID, 0, PROC_NO_NEW_PRIVS_CTL, &v) != 0)
			err(1, "PROC_NO_NEW_PRIVS_CTL");
		execvp(argv[2], argv + 2);
		err(127, "%s", argv[2]);
	}
	if (argc == 2 && strcmp(argv[1], "jailed") == 0)
		return (jailed());
	if (argc == 2 && strcmp(argv[1], "capmode") == 0)
		return (capmode());
	if (argc == 2 && strcmp(argv[1], "forged") == 0)
		return (forged());
	if (argc == 2 && strcmp(argv[1], "origin") == 0)
		return (origin());
	if (argc == 3 && strcmp(argv[1], "shm") == 0)
		return (shm(argv[2]));
	if (argc >= 3 && strcmp(argv[1], "pty") == 0)
		return (pty(argv + 2));
	if (argc == 3 && strcmp(argv[1], "waitgone") == 0)
		return (waitgone(argv[2]));
	if (argc == 3 && strcmp(argv[1], "ctlpid") == 0)
		return (ctlpid(argv[2]));
	fprintf(stderr, "usage: confine_helper mode ...\n");
	return (2);
}
