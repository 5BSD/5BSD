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
 *  origin          in a session: the discovery state, service_open
 *                  (system.Log) and the responsible process's ID (CF0-12)
 *  shm NAME        shm_open(NAME, O_RDWR) and mq_open(NAME): the errnos
 *                  (CF0-13)
 *  pty CMD...      run CMD on a new pty whose master this helper drives:
 *                  copy the master to stdout; every line of stdin is
 *                  written to the master, where "^C" is the interrupt key;
 *                  print "EXIT n" at the end
 *  ctlpid SID      the controller of session SID (its process title)
 *  waitgone PATH   return once nothing is mounted at PATH (EVFILT_FS)
 *  notsender       ask for a session with a live child's audit token: the
 *                  errno and the reason (review 1, H1)
 *  suidrace EXE    as a non-root user: send an Open whose token names this
 *                  process's next exec (the exec generation after a
 *                  probe's), then exec EXE (a set-user-ID copy of this
 *                  helper) as "suidwait" (review 1, H1)
 *  hold            send an Open the daemon is held on (its configuration
 *                  is a FIFO); print "held", then its answer
 *  suidwait        print "execd pid=P euid=U", wait for stdin's end
 *  waitlog FILE OFF N S...
 *                  return once FILE has, past byte OFF, N lines each
 *                  containing one of the S; print them (EVFILT_VNODE)
 *  wait SID        Wait: the errno, or how, status and reason
 *  signal SID SIG  Signal: the errno
 *  deeptree DIR N  make a chain of N directories under DIR, by descriptor
 *  reviewopen SID PATH
 *                  ReviewOpen, then read, write and fchmod the descriptor
 *                  (CF2c review 1, L9)
 *
 * Slice CF2b (each prints "ok" or strerror(errno) of the one call, so a
 * case matches the errno's text):
 *  revoke PATH     revoke(2) (TB5, TB7)
 *  bind PATH       bind a new unix stream socket at PATH (TA9)
 *  connect PATH    connect a new unix stream socket to PATH (5.5.2)
 *  listen PATH     bind and listen at PATH, print "listening", then
 *                  accept until stdin ends (a host socket)
 *  dsend PATH TEXT connect a new unix datagram socket to PATH and send
 *                  TEXT (a syslog line to /var/run/log): one result for
 *                  both calls
 *  stat PATH       lstat(2) (TB7)
 *  fchmodro PATH   open(PATH, O_RDONLY), then fchmod(fd, 0600)
 *  flockhold PATH  open(PATH, O_RDONLY), flock(LOCK_EX), print "locked",
 *                  wait for stdin's end
 *  flocktry PATH   open(PATH, O_RDONLY), flock(LOCK_EX | LOCK_NB)
 *  holdnull        open /dev/null, print "held", wait for stdin's end,
 *                  then read and write it: "read=N write=ok" or the errno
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
#include <sys/procdesc.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/user.h>
#include <sys/wait.h>

#include <bsm/audit.h>
#include <bsm/libbsm.h>
#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <fidl/bsd.confine.v1/c/bsd.h>
#include <fidl/bsd/runtime_c.h>
#include <libutil.h>
#include <mqueue.h>
#include <paths.h>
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
	int32_t		wstatus;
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
		c->wstatus = v->value.response.status;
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

/*
 * Send an Open for a session running /usr/bin/true with token tok; with
 * wait, wait for its answer (the Open's errno, or 0).
 */
static int
ask_tok2(const audit_token_t *tok, struct call *c, bool wait)
{
	struct bsd_confine_v1_OpenRequest o;
	uint32_t txid;
	int error;

	memset(&o, 0, sizeof(o));
	memset(c, 0, sizeof(*c));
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
	o.base = "";	/* not a confine shell */
	memcpy(o.token, tok, sizeof(o.token));
	o.fd0 = 0;
	o.fd1 = 1;
	o.fd2 = 2;
	error = bsd_confine_v1_Confine_Open(conn, &o, open_cb, c, &txid);
	if (error == 0 && wait)
		wait_done(c);
	free(o.argv);
	if (error == 0 && wait)
		error = c->error != 0 ? c->error : (int)c->status;
	return (error);
}

static int
ask_tok(const audit_token_t *tok, struct call *c)
{

	return (ask_tok2(tok, c, true));
}

/* Open a session running /usr/bin/true; the Open's errno, or 0. */
static int
ask(struct call *c)
{
	audit_token_t tok;

	if (audit_token_get(-1, 0, 0, &tok) != 0)
		return (errno);
	return (ask_tok(&tok, c));
}

/*
 * A child that lives until its pipe closes (after exec'ing exe, if any),
 * and its token (after that exec: NOTE_EXEC, registered before the child
 * may exec).
 */
static pid_t
live_child(int *pd, int *hold, audit_token_t *tok, const char *exe)
{
	struct kevent kev;
	int p[2], go[2], kq;
	pid_t pid;
	char b;

	if (pipe(p) != 0 || pipe(go) != 0 || (kq = kqueue()) < 0)
		err(1, "pipe");
	pid = pdfork(pd, PD_CLOEXEC);
	if (pid < 0)
		err(1, "pdfork");
	if (pid == 0) {
		close(p[1]);
		close(go[1]);
		if (read(go[0], &b, 1) != 1 || dup2(p[0], STDIN_FILENO) < 0)
			_exit(1);
		if (exe != NULL) {
			execl(exe, exe, (char *)NULL);
			_exit(127);
		}
		while (read(STDIN_FILENO, &b, 1) > 0)
			continue;
		_exit(0);
	}
	close(p[0]);
	close(go[0]);
	*hold = p[1];
	EV_SET(&kev, pid, EVFILT_PROC, EV_ADD, NOTE_EXEC, 0, NULL);
	if (exe != NULL && kevent(kq, &kev, 1, NULL, 0, NULL) != 0)
		err(1, "NOTE_EXEC");
	if (write(go[1], "g", 1) != 1)
		err(1, "go");
	close(go[1]);
	if (exe != NULL && kevent(kq, NULL, 0, &kev, 1, NULL) != 1)
		err(1, "NOTE_EXEC");
	if (audit_token_get(*pd, 0, 0, tok) != 0)
		err(1, "audit_token_get");
	close(kq);
	return (pid);
}

/* Another live process's token: refused as not the sender's. */
static int
notsender(void)
{
	audit_token_t tok;
	struct call c;
	int pd, hold, v;

	connect_daemon();
	(void)live_child(&pd, &hold, &tok, NULL);
	v = ask_tok(&tok, &c);
	printf("open errno=%d reason=%s\n", v, c.reason);
	close(hold);
	return (0);
}

/*
 * H1's attack: an Open whose token names this process's next exec, a
 * set-user-ID image, read by the daemon after that exec.  The exec
 * generation is one global sequence, new at every fork and exec, so a
 * probe's tells the next one when nothing else forks or execs between.
 * The connection is close-on-exec and close-on-fork, locked (libservice),
 * so the daemon meets its end at its first reply after the exec: only the
 * first Open read after the exec is decided, which is why there is one.
 * The test holds the daemon (hold) until "execd".
 */
static int
suidrace(const char *exe)
{
	audit_token_t self, probe, t;
	struct call c;
	int pd, hold;

	connect_daemon();
	if (audit_token_get(-1, 0, 0, &self) != 0)
		err(1, "audit_token_get");
	(void)live_child(&pd, &hold, &probe, "/bin/cat");
	close(hold);
	close(pd);
	t = self;
	/* The exec generation word: the next exec's. */
	t.__at_w[1] = audit_token_to_execgen(probe) + 1;
	if (ask_tok2(&t, &c, false) != 0)
		err(1, "Open");
	if (fidl_bsd_connection_wants_write(conn))
		errx(1, "the channel did not take the Open");
	/* Nothing printed here: the reader would fork before the exec. */
	execl(exe, exe, "suidwait", (char *)NULL);
	err(127, "%s", exe);
}

/*
 * Hold the daemon: an Open of a session running /usr/bin/true, which the
 * daemon reads its configuration for (a FIFO the test opens for writing
 * when it lets go); print "held" once sent and the answer when it comes.
 */
static int
holdopen(void)
{
	struct call c;
	int v;

	connect_daemon();
	{
		audit_token_t tok;

		if (audit_token_get(-1, 0, 0, &tok) != 0)
			err(1, "audit_token_get");
		if (ask_tok2(&tok, &c, false) != 0)
			err(1, "Open");
	}
	printf("held\n");
	fflush(stdout);
	wait_done(&c);
	v = c.error != 0 ? c.error : (int)c.status;
	printf("answer errno=%d reason=%s\n", v, c.reason);
	return (0);
}

static int
suidwait(void)
{
	char b;

	printf("execd pid=%d euid=%d\n", (int)getpid(), (int)geteuid());
	while (read(STDIN_FILENO, &b, 1) > 0)
		continue;
	return (0);
}

/* Return once file has, past off, n lines containing one of the s. */
static int
waitlog(const char *file, off_t off, int n, char **s)
{
	struct kevent kev;
	char *buf;
	size_t len;
	FILE *f;
	int kq, fd, i, hits;

	fd = open(file, O_RDONLY | O_CLOEXEC);
	kq = kqueue();
	if (fd < 0 || kq < 0)
		err(1, "%s", file);
	EV_SET(&kev, fd, EVFILT_VNODE, EV_ADD | EV_CLEAR, NOTE_WRITE |
	    NOTE_EXTEND, 0, NULL);
	if (kevent(kq, &kev, 1, NULL, 0, NULL) != 0)
		err(1, "EVFILT_VNODE");
	for (;;) {
		if ((f = fopen(file, "r")) == NULL || fseeko(f, off, SEEK_SET) != 0)
			err(1, "%s", file);
		buf = NULL;
		len = 0;
		hits = 0;
		while (getline(&buf, &len, f) > 0)
			for (i = 0; s[i] != NULL; i++)
				if (strstr(buf, s[i]) != NULL) {
					hits++;
					break;
				}
		if (hits >= n) {
			/* Print them: read again to the same point. */
			rewind(f);
			(void)fseeko(f, off, SEEK_SET);
			while (hits > 0 && getline(&buf, &len, f) > 0)
				for (i = 0; s[i] != NULL; i++)
					if (strstr(buf, s[i]) != NULL) {
						printf("%s", buf);
						hits--;
						break;
					}
			return (0);
		}
		free(buf);
		fclose(f);
		(void)kevent(kq, NULL, 0, &kev, 1, NULL);
	}
}

static void
signal_cb(void *ctx, int error,
    struct bsd_confine_v1_Confine_Signal_Result *v)
{
	struct call *c = ctx;

	c->done = true;
	c->error = error;
	if (error == 0 && v != NULL &&
	    v->tag == bsd_confine_v1_Confine_Signal_Result_err_tag)
		c->status = v->value.err;
}

/* Wait or Signal on SID, as whoever runs this. */
static int
rpc(const char *verb, const char *sid, const char *sig)
{
	struct bsd_confine_v1_ConfineWaitRequest w;
	struct bsd_confine_v1_ConfineSignalRequest s;
	struct call c;
	uint32_t txid;
	int error;

	connect_daemon();
	memset(&c, 0, sizeof(c));
	if (strcmp(verb, "wait") == 0) {
		w.sid = sid;
		w.sid_size = strlen(sid);
		error = bsd_confine_v1_Confine_Wait(conn, &w, wait_cb, &c,
		    &txid);
	} else {
		s.sid = sid;
		s.sid_size = strlen(sid);
		s.signo = atoi(sig);
		error = bsd_confine_v1_Confine_Signal(conn, &s, signal_cb, &c,
		    &txid);
	}
	if (error == 0)
		wait_done(&c);
	if (error == 0)
		error = c.error != 0 ? c.error : (int)c.status;
	if (error != 0 || strcmp(verb, "wait") != 0)
		printf("%s errno=%d\n", verb, error);
	else
		printf("how=%u status=%d reason=%s\n", c.how, c.wstatus,
		    c.reason);
	return (0);
}

static int
capmode(void)
{
	struct call c;
	int v;

	connect_daemon();
	if (cap_enter() != 0)
		err(1, "cap_enter");
	v = ask(&c);
	printf("open errno=%d reason=%s\n", v, c.reason);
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
	/*
	 * The process's own line (MAC_CAP_PROCESS_GET): since channel S4b a
	 * process in prison0 with no route installed uses the system route,
	 * which INFO does not report as present, so the line, not present,
	 * shows whether this process has discovery.
	 */
	fd = cap_process(MAC_CAP_PROCESS_GET, -1, 0, NULL);
	if (fd >= 0) {
		printf("line=ok\n");
		close(fd);
	} else
		printf("line errno=%d\n", errno);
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
	int v;

	/* The connection first: discovery from a jail is not what this case
	   is about. */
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
	v = ask(&c);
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
	printf("CHILD %d\n", (int)pid);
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
	{
		struct termios t;

		/* The terminal's mode as the command left it. */
		if (tcgetattr(master, &t) == 0)
			printf("ICANON %d\n", (t.c_lflag & ICANON) != 0);
		else
			printf("ICANON errno=%d\n", errno);
	}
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
	EV_SET(&kev, 0, EVFILT_FS, EV_ADD | EV_CLEAR, VQ_UNMOUNT, 0, NULL);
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

/* A chain of n directories "d" under dir (deeper than any path). */
static int
deeptree(const char *dir, int n)
{
	int fd, nfd, i;

	if ((fd = open(dir, O_RDONLY | O_DIRECTORY)) < 0)
		err(1, "%s", dir);
	for (i = 0; i < n; i++) {
		if (mkdirat(fd, "d", 0755) != 0 ||
		    (nfd = openat(fd, "d", O_RDONLY | O_DIRECTORY)) < 0)
			err(1, "level %d", i);
		close(fd);
		fd = nfd;
	}
	if ((nfd = openat(fd, "f", O_WRONLY | O_CREAT, 0644)) < 0)
		err(1, "the leaf file");
	close(nfd);
	close(fd);
	return (0);
}

/* The controller of a session: the process titled "session SID". */
static int
ctlpid(const char *sid)
{
	struct kinfo_proc *kp;
	char want[64], args[256], *p;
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
		/* The controller, not its helpers ("session SID: actor"). */
		if ((p = strstr(args, want)) != NULL &&
		    p[strlen(want)] != ':') {
			printf("%d\n", kp[i].ki_pid);
			return (0);
		}
	}
	return (1);
}

/* CF2b: one call, its result as text. */
static int
result(int r)
{

	printf("%s\n", r == 0 ? "ok" : strerror(errno));
	return (0);
}

static int
unix_sock(const char *path, struct sockaddr_un *sun)
{

	memset(sun, 0, sizeof(*sun));
	sun->sun_family = AF_UNIX;
	if (strlcpy(sun->sun_path, path, sizeof(sun->sun_path)) >=
	    sizeof(sun->sun_path))
		errx(2, "%s: too long", path);
	sun->sun_len = (uint8_t)SUN_LEN(sun);
	return (socket(AF_UNIX, SOCK_STREAM, 0));
}

/* Wait for stdin's end: the case's event, never a timer. */
static void
stdin_end(void)
{
	char c;

	while (read(STDIN_FILENO, &c, 1) > 0)
		continue;
}

static int
cf2b(const char *mode, const char *path)
{
	struct sockaddr_un sun;
	struct stat st;
	char c;
	ssize_t n;
	int s, fd;

	if (strcmp(mode, "revoke") == 0)
		return (result(revoke(path)));
	if (strcmp(mode, "stat") == 0)
		return (result(lstat(path, &st)));
	if (strcmp(mode, "bind") == 0 || strcmp(mode, "connect") == 0 ||
	    strcmp(mode, "listen") == 0) {
		if ((s = unix_sock(path, &sun)) < 0)
			err(1, "socket");
		if (strcmp(mode, "connect") == 0)
			return (result(connect(s, (struct sockaddr *)&sun,
			    sun.sun_len)));
		if (strcmp(mode, "bind") == 0)
			return (result(bind(s, (struct sockaddr *)&sun,
			    sun.sun_len)));
		/* The backlog takes a connect that should never come. */
		if (bind(s, (struct sockaddr *)&sun, sun.sun_len) != 0 ||
		    listen(s, -1) != 0)
			err(1, "%s", path);
		printf("listening\n");
		stdin_end();
		(void)unlink(path);
		return (0);
	}
	if (strcmp(mode, "holdnull") == 0) {
		if ((fd = open(_PATH_DEVNULL, O_RDWR)) < 0)
			err(1, "%s", _PATH_DEVNULL);
		printf("held\n");
		stdin_end();
		if ((n = read(fd, &c, 1)) < 0)
			return (result(-1));
		if (write(fd, "x", 1) != 1)
			return (result(-1));
		printf("read=%zd write=ok\n", n);
		return (0);
	}
	if ((fd = open(path, O_RDONLY)) < 0)
		return (result(-1));
	if (strcmp(mode, "fchmodro") == 0)
		return (result(fchmod(fd, 0600)));
	if (strcmp(mode, "flocktry") == 0)
		return (result(flock(fd, LOCK_EX | LOCK_NB)));
	if (strcmp(mode, "flockhold") == 0) {
		if (flock(fd, LOCK_EX) != 0)
			return (result(-1));
		printf("locked\n");
		stdin_end();
		return (0);
	}
	return (2);
}

/*
 * CF2c review 1, L9: ReviewOpen of PATH in SID, then a read, a write and an
 * fchmod on the descriptor; prints "read=<first line> write=<e>
 * fchmod=<e>", each <e> "ok" or the errno's name for the two expected
 * refusals (ENOTCAPABLE, EBADF), else its number.
 */
static int reviewopen_fd = -1;
static uint32_t reviewopen_status;

static void
reviewopen_cb(void *ctx, int error,
    struct bsd_confine_v1_Confine_ReviewOpen_Result *v)
{
	struct call *c = ctx;

	c->done = true;
	c->error = error;
	if (error != 0 || v == NULL)
		return;
	if (v->tag == bsd_confine_v1_Confine_ReviewOpen_Result_err_tag)
		reviewopen_status = v->value.err;
	else
		reviewopen_fd = fidl_bsd_take_fd(&v->value.response.file);
}

static const char *
errname(int ok, int e)
{
	static char buf[16];

	if (ok)
		return ("ok");
	if (e == ENOTCAPABLE)
		return ("ENOTCAPABLE");
	if (e == EBADF)
		return ("EBADF");
	snprintf(buf, sizeof(buf), "%d", e);
	return (buf);
}

static int
reviewopen(const char *sid, const char *path)
{
	struct bsd_confine_v1_ConfineReviewOpenRequest q;
	struct call c;
	char buf[256], *nl;
	const char *w, *m;
	uint32_t txid;
	ssize_t n;
	int error;

	connect_daemon();
	memset(&c, 0, sizeof(c));
	q.sid = sid;
	q.sid_size = strlen(sid);
	q.path = path;
	q.path_size = strlen(path);
	error = bsd_confine_v1_Confine_ReviewOpen(conn, &q, reviewopen_cb, &c,
	    &txid);
	if (error == 0)
		wait_done(&c);
	if (error == 0)
		error = c.error != 0 ? c.error : (int)reviewopen_status;
	if (error != 0)
		errc(1, error, "ReviewOpen %s", path);
	n = read(reviewopen_fd, buf, sizeof(buf) - 1);
	buf[n > 0 ? n : 0] = '\0';
	if ((nl = strchr(buf, '\n')) != NULL)
		*nl = '\0';
	w = errname(write(reviewopen_fd, "x", 1) == 1, errno);
	w = strdup(w);
	m = errname(fchmod(reviewopen_fd, 0777) == 0, errno);
	printf("read=%s write=%s fchmod=%s\n", buf, w, m);
	return (0);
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
	if (argc == 4 && strcmp(argv[1], "deeptree") == 0)
		return (deeptree(argv[2], atoi(argv[3])));
	if (argc == 2 && strcmp(argv[1], "notsender") == 0)
		return (notsender());
	if (argc == 3 && strcmp(argv[1], "suidrace") == 0)
		return (suidrace(argv[2]));
	if (argc == 2 && strcmp(argv[1], "hold") == 0)
		return (holdopen());
	if (argc == 2 && strcmp(argv[1], "suidwait") == 0)
		return (suidwait());
	if (argc >= 6 && strcmp(argv[1], "waitlog") == 0)
		return (waitlog(argv[2], (off_t)strtoll(argv[3], NULL, 10),
		    atoi(argv[4]), argv + 5));
	if (argc == 4 && strcmp(argv[1], "reviewopen") == 0)
		return (reviewopen(argv[2], argv[3]));
	if (argc == 3 && strcmp(argv[1], "wait") == 0)
		return (rpc("wait", argv[2], NULL));
	if (argc == 4 && strcmp(argv[1], "signal") == 0)
		return (rpc("signal", argv[2], argv[3]));
	if (argc == 4 && strcmp(argv[1], "dsend") == 0) {
		struct sockaddr_un sun;
		int s;

		memset(&sun, 0, sizeof(sun));
		sun.sun_family = AF_UNIX;
		if (strlcpy(sun.sun_path, argv[2], sizeof(sun.sun_path)) >=
		    sizeof(sun.sun_path))
			errx(2, "%s: too long", argv[2]);
		sun.sun_len = (uint8_t)SUN_LEN(&sun);
		if ((s = socket(AF_UNIX, SOCK_DGRAM, 0)) < 0)
			err(1, "socket");
		return (result(connect(s, (struct sockaddr *)&sun,
		    sun.sun_len) != 0 || send(s, argv[3], strlen(argv[3]), 0) !=
		    (ssize_t)strlen(argv[3]) ? -1 : 0));
	}
	if ((argc == 3 && (strcmp(argv[1], "revoke") == 0 ||
	    strcmp(argv[1], "bind") == 0 || strcmp(argv[1], "connect") == 0 ||
	    strcmp(argv[1], "listen") == 0 || strcmp(argv[1], "stat") == 0 ||
	    strcmp(argv[1], "fchmodro") == 0 ||
	    strcmp(argv[1], "flockhold") == 0 ||
	    strcmp(argv[1], "flocktry") == 0)) ||
	    (argc == 2 && strcmp(argv[1], "holdnull") == 0))
		return (cf2b(argv[1], argc == 3 ? argv[2] : NULL));
	fprintf(stderr, "usage: confine_helper mode ...\n");
	return (2);
}
