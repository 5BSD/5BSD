/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * confine(1): run an installer, and everything it starts, in a session
 * (confine-and-learning-mode.md rev 3.3, 5.1).  This is the client of
 * BSDConfine(8) over org.5bsd.Confine; it holds no privilege and sets no
 * id.  Its verbs: run, list, stop and reject (CF2a), review and shell
 * (CF2c, review.c).
 *
 * run sends the caller's descriptors 0, 1 and 2 and its audit token, to
 * which the daemon attributes the session (responsibility_set(2)).  When
 * one of the descriptors is a terminal the session gets a pty; confine
 * relays it:
 *
 *  - stdin a terminal: the terminal is put in raw mode and every byte goes
 *    to the session, ^C and ^\ included.  On every second ^C (or ^\) the
 *    user is asked "stop the session? [y/N]" (rev 3.2, R6-1: no output
 *    resets the count, since the pty's ECHOCTL echoes ^C as output);
 *  - stdin not a terminal: lines typed at /dev/tty go to the session (so
 *    `curl | confine -- sh` installers still read prompts from /dev/tty),
 *    the terminal stays in its own mode, and SIGINT and SIGQUIT that reach
 *    confine are forwarded to the session's foreground process group and
 *    counted toward the same prompt.
 *
 * Every wait is an event on one kqueue; nothing is polled or timed.
 */

#include <sys/param.h>
#include <sys/event.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/wait.h>

#include <bsm/audit.h>
#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <fidl/bsd.confine.v1/c/bsd.h>
#include <fidl/bsd/runtime_c.h>
#include <getopt.h>
#include <limits.h>
#include <paths.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sysexits.h>
#include <termios.h>
#include <unistd.h>
#include <vis.h>

#include <libservice.h>

#include "confine_proto.h"
#include "confine_cli.h"

extern char **environ;

struct fidl_bsd_connection *cf_conn;

struct call {
	bool		 done;
	int		 error;		/* transport */
	uint32_t	 status;	/* the daemon's errno */
	/* Open */
	char		 sid[CONFINE_SID_LEN + 1];
	int		 pty;
	/* Wait */
	uint32_t	 how;
	int32_t		 exitstatus;
	char		 reason[1025];
	/* The hidden names the session looked up (D6), "class\tpath". */
	char		*hidden[CONFINE_HIDDEN_MAX];
	size_t		 nhidden;
	uint32_t	 hidden_more;
};

static void __dead2
usage(void)
{

	fprintf(stderr,
	    "usage: confine [run] [-q] [--wait-all] [--net=none] "
	    "[--expose path]... --\n"
	    "               command [arg ...]\n"
	    "       confine list\n"
	    "       confine review [--json] [--all] [--diff [path ...]] "
	    "session\n"
	    "       confine shell session\n"
	    "       confine stop session\n"
	    "       confine reject session\n");
	exit(EX_USAGE);
}

static void
cf_wait_done(struct call *c)
{

	while (!c->done) {
		int error = fidl_bsd_connection_poll(cf_conn, -1);

		if (error != 0) {
			c->error = error;
			return;
		}
	}
}

int
cf_wait_flag(const bool *done)
{
	int error;

	while (!*done)
		if ((error = fidl_bsd_connection_poll(cf_conn, -1)) != 0)
			return (error);
	return (0);
}

static void
cf_info_cb(void *ctx, int error, struct bsd_confine_v1_ProtocolInfo *pi)
{
	struct call *c = ctx;

	c->done = true;
	c->error = error;
	if (error == 0 && (pi == NULL ||
	    pi->wire_version != CONFINE_WIRE_VERSION))
		c->error = EPROTONOSUPPORT;
}

void
cf_connect(void)
{
	struct fidl_bsd_empty empty = { 0 };
	struct call c;
	uint32_t txid;
	int fd, error;

	if (service_open(CONFINE_SERVICE, &fd) != 0)
		err(CONFINE_EXIT_FAILURE, "%s (is BSDConfine installed?)",
		    CONFINE_SERVICE);
	if ((error = fidl_bsd_connection_create(fd, FIDL_BSD_CLIENT,
	    &cf_conn)) != 0)
		errc(CONFINE_EXIT_FAILURE, error, "connection");
	/*
	 * Our descriptors 0-2 travel with their own inheritance state: the
	 * session's first process must inherit them across the controller's
	 * fork and its own exec.
	 */
	fidl_bsd_connection_preserve_sent_inheritance(cf_conn);
	memset(&c, 0, sizeof(c));
	error = bsd_confine_v1_Confine_GetProtocolInfo(cf_conn, &empty,
	    cf_info_cb, &c, &txid);
	if (error == 0)
		cf_wait_done(&c);
	if (error != 0 || c.error != 0)
		errc(CONFINE_EXIT_FAILURE, error != 0 ? error : c.error,
		    "%s", CONFINE_SERVICE);
}

/* A result union's errno (or EPROTO for an answer that is neither). */
#define	CF_RESULT(c, error, res, name, ok) do {			\
	(c)->done = true;						\
	(c)->error = (error);						\
	if ((error) != 0)						\
		break;							\
	if ((res) == NULL)						\
		(c)->error = EPROTO;					\
	else if ((res)->tag ==					\
	    bsd_confine_v1_Confine_##name##_Result_err_tag)		\
		(c)->status = (res)->value.err;			\
	else if ((res)->tag ==					\
	    bsd_confine_v1_Confine_##name##_Result_response_tag) {	\
		ok;							\
	} else								\
		(c)->error = EPROTO;					\
} while (0)

static void
cf_open_cb(void *ctx, int error, struct bsd_confine_v1_Started *v)
{
	struct call *c = ctx;

	c->done = true;
	c->error = error;
	if (error != 0)
		return;
	if (v == NULL) {
		c->error = EPROTO;
		return;
	}
	c->status = v->error;
	snprintf(c->reason, sizeof(c->reason), "%.*s", (int)v->reason_size,
	    v->reason);
	snprintf(c->sid, sizeof(c->sid), "%.*s", (int)v->sid_size, v->sid);
	c->pty = fidl_bsd_take_fd(&v->pty);
}

static void
cf_wait_cb(void *ctx, int error,
    struct bsd_confine_v1_Confine_Wait_Result *v)
{
	struct call *c = ctx;

	CF_RESULT(c, error, v, Wait, {
		size_t i;

		c->how = v->value.response.how;
		c->exitstatus = v->value.response.status;
		snprintf(c->reason, sizeof(c->reason), "%.*s",
		    (int)v->value.response.reason_size,
		    v->value.response.reason);
		c->nhidden = 0;
		for (i = 0; i < v->value.response.hidden_size &&
		    c->nhidden < CONFINE_HIDDEN_MAX; i++)
			if (asprintf(&c->hidden[c->nhidden], "%.*s\t%.*s",
			    (int)v->value.response.hidden[i].kind_size,
			    v->value.response.hidden[i].kind,
			    (int)v->value.response.hidden[i].path_size,
			    v->value.response.hidden[i].path) >= 0)
				c->nhidden++;
		c->hidden_more = v->value.response.hidden_more;
	});
}

/*
 * The end-of-session hint (5.1, D6): each hidden name the session looked
 * up, with the --expose option that would lift it.  Names are vis(3)
 * encoded.
 */
static void
cf_hidden_hint(const struct call *w)
{
	char *tab, enc[4 * PATH_MAX + 1];
	size_t i;

	if (w->nhidden == 0 && w->hidden_more == 0)
		return;
	fprintf(stderr, "confine: the session looked up hidden names; to "
	    "show one, run again with:\n");
	for (i = 0; i < w->nhidden; i++) {
		if ((tab = strchr(w->hidden[i], '\t')) == NULL)
			continue;
		*tab = '\0';
		strnvis(enc, sizeof(enc), tab + 1, VIS_CSTYLE | VIS_TAB |
		    VIS_NL | VIS_SHELL);
		fprintf(stderr, "confine:   --expose %s (%s)\n", enc,
		    w->hidden[i]);
		*tab = '\t';
	}
	if (w->hidden_more > 0)
		fprintf(stderr, "confine:   and %u more\n", w->hidden_more);
}

static void
cf_signal_cb(void *ctx, int error,
    struct bsd_confine_v1_Confine_Signal_Result *v)
{
	struct call *c = ctx;

	CF_RESULT(c, error, v, Signal, {});
}

static void
cf_stop_cb(void *ctx, int error, struct bsd_confine_v1_Confine_Stop_Result *v)
{
	struct call *c = ctx;

	CF_RESULT(c, error, v, Stop, {});
}

static void
cf_reject_cb(void *ctx, int error,
    struct bsd_confine_v1_Confine_Reject_Result *v)
{
	struct call *c = ctx;

	CF_RESULT(c, error, v, Reject, {});
}

static const char *const cf_states[] = { "running", "ended", "aborted" };

static void
cf_list_cb(void *ctx, int error, struct bsd_confine_v1_Confine_List_Result *v)
{
	struct call *c = ctx;
	size_t i;

	CF_RESULT(c, error, v, List, {
		for (i = 0; i < v->value.response.sessions_size; i++) {
			const struct bsd_confine_v1_SessionInfo *s =
			    &v->value.response.sessions[i];

			printf("%.*s %u %s %.*s\n", (int)s->sid_size, s->sid,
			    s->uid, s->state < nitems(cf_states) ?
			    cf_states[s->state] : "?", (int)s->command_size,
			    s->command);
		}
	});
}

static int
cf_simple(const char *verb, const char *sid)
{
	struct bsd_confine_v1_ConfineStopRequest stop;
	struct bsd_confine_v1_ConfineRejectRequest rej;
	struct call c;
	uint32_t txid;
	int error;

	memset(&c, 0, sizeof(c));
	if (strcmp(verb, "stop") == 0) {
		stop.sid = sid;
		stop.sid_size = strlen(sid);
		error = bsd_confine_v1_Confine_Stop(cf_conn, &stop, cf_stop_cb,
		    &c, &txid);
	} else {
		rej.sid = sid;
		rej.sid_size = strlen(sid);
		error = bsd_confine_v1_Confine_Reject(cf_conn, &rej,
		    cf_reject_cb, &c, &txid);
	}
	if (error == 0)
		cf_wait_done(&c);
	if (error == 0)
		error = c.error != 0 ? c.error : (int)c.status;
	if (error != 0)
		errc(1, error, "%s %s", verb, sid);
	return (0);
}

/*
 * The relay (run with a pty).
 */
/* The relay's read size; also what it keeps for a pty that takes no more. */
#define	CF_RELAY_BUF	8192

struct relay {
	const char	*sid;
	int		 kq;
	int		 master;	/* the session pty */
	int		 in;		/* the keyboard: 0, /dev/tty, or -1 */
	int		 out;		/* where the session's terminal shows */
	int		 tty;		/* the user's terminal, for the prompt */
	bool		 raw;		/* stdin is the terminal, in raw mode */
	struct termios	 saved;
	int		 intr;		/* ^C and ^\ seen (or forwarded) */
	bool		 asking;	/* the next answer is the prompt's */
	bool		 stopped;
	bool		 askonly;	/* rl.in watched for the answer only */
	struct call	 wait;
	struct call	 sig;
	struct call	 stop;		/* the prompt's Stop */
	/* Typed bytes the session pty has no room for yet (review 1, L4). */
	char		 pend[CF_RELAY_BUF];
	size_t		 npend;
};

static struct relay rl;

static void
cf_restore(void)
{

	if (rl.raw)
		(void)tcsetattr(STDIN_FILENO, TCSAFLUSH, &rl.saved);
	rl.raw = false;
}

static void
cf_write_all(int fd, const char *buf, size_t len)
{
	ssize_t n;

	while (len > 0) {
		n = write(fd, buf, len);
		if (n <= 0) {
			if (n < 0 && errno == EINTR)
				continue;
			return;
		}
		buf += n;
		len -= (size_t)n;
	}
}

static void
cf_ask(void)
{
	static const char q[] = "\r\nconfine: stop the session? [y/N]\r\n";

	if (rl.tty < 0)
		return;		/* no terminal to ask on */
	cf_write_all(rl.tty, q, sizeof(q) - 1);
	rl.asking = true;
	if (rl.in < 0) {
		struct kevent kev;

		rl.in = rl.tty;
		rl.askonly = true;
		EV_SET(&kev, rl.in, EVFILT_READ, EV_ADD, 0, 0, NULL);
		(void)kevent(rl.kq, &kev, 1, NULL, 0, NULL);
	}
}

static void
cf_answer(char c)
{

	rl.asking = false;
	cf_write_all(rl.tty, "\r\n", 2);
	if (rl.askonly) {
		struct kevent kev;

		EV_SET(&kev, rl.in, EVFILT_READ, EV_DELETE, 0, 0, NULL);
		(void)kevent(rl.kq, &kev, 1, NULL, 0, NULL);
		rl.in = -1;
		rl.askonly = false;
	}
	if (c != 'y' && c != 'Y')
		return;
	memset(&rl.stop, 0, sizeof(rl.stop));
	{
		struct bsd_confine_v1_ConfineStopRequest a;
		uint32_t txid;

		a.sid = rl.sid;
		a.sid_size = strlen(rl.sid);
		if (bsd_confine_v1_Confine_Stop(cf_conn, &a, cf_stop_cb, &rl.stop,
		    &txid) == 0)
			rl.stopped = true;
	}
}

static void	cf_watch(int fd, short filter, u_short flags);

/*
 * Typed bytes for the session: written now as far as the pty takes them,
 * the rest kept and written when the master is writable again, so the
 * relay never blocks and the stop prompt can always come (R6-1).
 */
static void
cf_master_put(const char *buf, size_t len, bool intr)
{
	struct termios t;
	ssize_t n;

	if (rl.master < 0 || len == 0)
		return;
	/*
	 * An interrupt key the session's terminal turns into a signal flushes
	 * the input before it, as a tty does (unless NOFLSH): what waits for
	 * room is dropped and the key goes now (review 2, L5).
	 */
	if (intr && tcgetattr(rl.master, &t) == 0 &&
	    (t.c_lflag & ISIG) != 0 && (t.c_lflag & NOFLSH) == 0 &&
	    (cc_t)buf[len - 1] != _POSIX_VDISABLE &&	/* review 4, L7 */
	    ((cc_t)buf[len - 1] == t.c_cc[VINTR] ||
	    (cc_t)buf[len - 1] == t.c_cc[VQUIT])) {
		/*
		 * The session's own interrupt or quit key (review 3, L6):
		 * what waits is dropped, the bytes before the key go as far
		 * as the pty takes them, and the key is never behind them.
		 */
		rl.npend = 0;
		if (len > 1 && write(rl.master, buf, len - 1) < 0 &&
		    errno != EAGAIN && errno != EINTR)
			return;
		buf += len - 1;
		len = 1;
	}
	if (rl.npend == 0) {
		n = write(rl.master, buf, len);
		if (n < 0 && errno != EAGAIN && errno != EINTR)
			return;	/* the pty is gone: so is the session */
		if (n > 0) {
			buf += n;
			len -= (size_t)n;
		}
		if (len == 0)
			return;
	}
	/*
	 * Kept for when the pty has room, up to one read's worth; beyond
	 * that the input is dropped, as a full tty input queue drops it.
	 */
	if (len > CF_RELAY_BUF - rl.npend)
		len = CF_RELAY_BUF - rl.npend;
	memcpy(rl.pend + rl.npend, buf, len);
	rl.npend += len;
	cf_watch(rl.master, EVFILT_WRITE, EV_ADD | EV_ENABLE);
}

static void
cf_master_flush(void)
{
	ssize_t n;

	n = write(rl.master, rl.pend, rl.npend);
	if (n > 0) {
		memmove(rl.pend, rl.pend + n, rl.npend - (size_t)n);
		rl.npend -= (size_t)n;
	}
	if (rl.npend == 0 || (n < 0 && errno != EAGAIN && errno != EINTR)) {
		rl.npend = 0;
		cf_watch(rl.master, EVFILT_WRITE, EV_DISABLE);
	}
}

/* An interrupt: count it, every second one asks (R6-1). */
static void
cf_interrupt(void)
{

	if (++rl.intr % 2 == 0)
		cf_ask();
}

static void
cf_forward(int signo)
{
	struct bsd_confine_v1_ConfineSignalRequest a;
	uint32_t txid;

	memset(&rl.sig, 0, sizeof(rl.sig));
	a.sid = rl.sid;
	a.sid_size = strlen(rl.sid);
	a.signo = signo;
	(void)bsd_confine_v1_Confine_Signal(cf_conn, &a, cf_signal_cb, &rl.sig,
	    &txid);
	cf_interrupt();
}

static void
cf_watch(int fd, short filter, u_short flags)
{
	struct kevent kev;

	EV_SET(&kev, fd, filter, flags, 0, 0, NULL);
	(void)kevent(rl.kq, &kev, 1, NULL, 0, NULL);
}

static void
cf_relay(int master, const char *sid)
{
	struct bsd_confine_v1_ConfineWaitRequest wa;
	struct kevent kev;
	struct winsize ws;
	struct termios raw;
	char buf[CF_RELAY_BUF];
	uint32_t txid;
	ssize_t n, i, j;
	int cfd, error;
	bool writing, intr;

	memset(&rl, 0, sizeof(rl));
	rl.sid = sid;
	rl.master = master;
	if (master >= 0 && fcntl(master, F_SETFL, O_NONBLOCK) != 0)
		err(CONFINE_EXIT_FAILURE, "the session pty");
	rl.in = rl.out = rl.tty = -1;
	if ((rl.kq = kqueue()) < 0)
		err(CONFINE_EXIT_FAILURE, "kqueue");
	/*
	 * A hangup or a termination of confine (its terminal gone, a
	 * logout): the terminal's modes are restored and confine exits, which
	 * closes its connection; the daemon then hangs the session up
	 * (review 1, M1).
	 */
	(void)signal(SIGHUP, SIG_IGN);
	(void)signal(SIGTERM, SIG_IGN);
	cf_watch(SIGHUP, EVFILT_SIGNAL, EV_ADD);
	cf_watch(SIGTERM, EVFILT_SIGNAL, EV_ADD);
	/* (Before the terminal goes raw: review 2, L5.) */
	if (master >= 0 && isatty(STDIN_FILENO)) {
		rl.in = rl.tty = STDIN_FILENO;
		if (tcgetattr(STDIN_FILENO, &rl.saved) == 0) {
			raw = rl.saved;
			cfmakeraw(&raw);
			if (tcsetattr(STDIN_FILENO, TCSAFLUSH, &raw) == 0) {
				rl.raw = true;
				atexit(cf_restore);
			}
		}
	} else if ((rl.tty = open(_PATH_TTY, O_RDWR | O_CLOEXEC)) >= 0 &&
	    master >= 0) {
		/* Lines typed at the terminal go to the session. */
		rl.in = rl.tty;
	}
	rl.out = isatty(STDOUT_FILENO) ? STDOUT_FILENO :
	    isatty(STDERR_FILENO) ? STDERR_FILENO : rl.tty;
	if (!rl.raw) {
		/* Forward, count, never die of them. */
		(void)signal(SIGINT, SIG_IGN);
		(void)signal(SIGQUIT, SIG_IGN);
		cf_watch(SIGINT, EVFILT_SIGNAL, EV_ADD);
		cf_watch(SIGQUIT, EVFILT_SIGNAL, EV_ADD);
	}
	(void)signal(SIGWINCH, SIG_IGN);
	cf_watch(SIGWINCH, EVFILT_SIGNAL, EV_ADD);
	if (rl.master >= 0)
		cf_watch(rl.master, EVFILT_READ, EV_ADD);
	if (rl.in >= 0)
		cf_watch(rl.in, EVFILT_READ, EV_ADD);
	cfd = fidl_bsd_connection_fd(cf_conn);
	cf_watch(cfd, EVFILT_READ, EV_ADD);
	cf_watch(cfd, EVFILT_WRITE, EV_ADD | EV_DISABLE);
	writing = false;

	wa.sid = sid;
	wa.sid_size = strlen(sid);
	if ((error = bsd_confine_v1_Confine_Wait(cf_conn, &wa, cf_wait_cb,
	    &rl.wait, &txid)) != 0)
		errc(CONFINE_EXIT_FAILURE, error, "wait");
	while (!rl.wait.done || rl.master >= 0) {
		if (fidl_bsd_connection_wants_write(cf_conn) != writing) {
			writing = !writing;
			cf_watch(cfd, EVFILT_WRITE, writing ? EV_ENABLE :
			    EV_DISABLE);
		}
		if (kevent(rl.kq, NULL, 0, &kev, 1, NULL) != 1)
			continue;
		if ((int)kev.ident == cfd && kev.filter != EVFILT_SIGNAL) {
			if (fidl_bsd_connection_dispatch(cf_conn) != 0 ||
			    fidl_bsd_connection_error(cf_conn) != 0) {
				if (!rl.wait.done) {
					rl.wait.done = true;
					rl.wait.error = EPIPE;
				}
				break;
			}
			/* The session ended: drain what the pty still has. */
			if (rl.wait.done && rl.master >= 0)
				cf_watch(cfd, EVFILT_READ, EV_DELETE);
			continue;
		}
		if (kev.filter == EVFILT_SIGNAL) {
			if (kev.ident == SIGHUP || kev.ident == SIGTERM) {
				cf_restore();
				exit(128 + (int)kev.ident);
			}
			if (kev.ident == SIGWINCH) {
				if (rl.tty >= 0 &&
				    ioctl(rl.tty, TIOCGWINSZ, &ws) == 0)
					(void)ioctl(rl.master, TIOCSWINSZ,
					    &ws);
			} else if (!rl.stopped) {
				/* data: how many arrived since the last event. */
				for (i = 0; i < (ssize_t)MAX(kev.data, 1); i++)
					cf_forward((int)kev.ident);
			}
			continue;
		}
		if ((int)kev.ident == rl.master && kev.filter == EVFILT_WRITE) {
			cf_master_flush();
			continue;
		}
		if ((int)kev.ident == rl.master) {
			n = read(rl.master, buf, sizeof(buf));
			if (n < 0 && (errno == EAGAIN || errno == EINTR))
				continue;
			if (n <= 0) {
				/* Every slave closed (EIO) or EOF. */
				cf_watch(rl.master, EVFILT_READ, EV_DELETE);
				(void)close(rl.master);
				rl.master = -1;
				continue;
			}
			if (rl.out >= 0)
				cf_write_all(rl.out, buf, (size_t)n);
			continue;
		}
		/* The keyboard. */
		n = read(rl.in, buf, sizeof(buf));
		if (n <= 0) {
			cf_watch(rl.in, EVFILT_READ, EV_DELETE);
			rl.in = -1;
			continue;
		}
		/*
		 * Byte by byte: an interrupt that asks makes the next byte
		 * the answer (in cooked mode, the line's first byte).
		 */
		for (i = 0; i < n; i = j) {
			if (rl.asking) {
				cf_answer(buf[i]);
				j = rl.raw ? i + 1 : n;	/* or the line */
				continue;
			}
			/* Up to and including the next interrupt key. */
			for (j = i; j < n; j++)
				if (rl.raw &&
				    (cc_t)buf[j] != _POSIX_VDISABLE &&
				    ((cc_t)buf[j] == rl.saved.c_cc[VINTR] ||
				    (cc_t)buf[j] == rl.saved.c_cc[VQUIT]))
					break;
			intr = j < n;
			if (intr)
				j++;
			if (rl.master >= 0)
				cf_master_put(buf + i, (size_t)(j - i), intr);
			if (intr)
				cf_interrupt();
		}
	}
	cf_restore();
}

/* Wait for the end without a pty: only signals and the reply. */
static void
cf_wait_plain(const char *sid)
{

	cf_relay(-1, sid);
}

static int
cf_exit_status(const struct call *w)
{

	if (w->error != 0) {
		warnc(w->error, "the session");
		return (CONFINE_EXIT_FAILURE);
	}
	if (w->status != 0) {
		warnc((int)w->status, "the session");
		return (CONFINE_EXIT_FAILURE);
	}
	cf_hidden_hint(w);
	switch (w->how) {
	case CONFINE_ENDED_EXITED:
		if (WIFEXITED(w->exitstatus))
			return (WEXITSTATUS(w->exitstatus));
		if (WIFSIGNALED(w->exitstatus))
			return (128 + WTERMSIG(w->exitstatus));
		return (CONFINE_EXIT_FAILURE);
	case CONFINE_ENDED_FAILED:
		warnx("%s", w->reason[0] != '\0' ? w->reason :
		    "the session failed before exec");
		return (CONFINE_EXIT_FAILURE);
	default:
		warnx("the session was aborted%s%s", w->reason[0] != '\0' ?
		    ": " : "", w->reason);
		return (CONFINE_EXIT_FAILURE);
	}
}

int
cf_run(int argc, char **argv, uint32_t flags, bool quiet, char **expose,
    size_t nexpose, const char *base)
{
	struct bsd_confine_v1_OpenRequest o;
	struct stat st;
	audit_token_t tok;
	char cwd[PATH_MAX];
	struct call c;
	uint32_t txid;
	size_t envc, i;
	int error, fd;

	/* TA7: a directory among 0, 1 and 2 is refused. */
	for (fd = 0; fd < 3; fd++) {
		if (fstat(fd, &st) != 0)
			errx(CONFINE_EXIT_FAILURE, "descriptor %d is not open",
			    fd);
		if (S_ISDIR(st.st_mode))
			errx(CONFINE_EXIT_FAILURE, "descriptor %d is a "
			    "directory", fd);
	}
	if (getcwd(cwd, sizeof(cwd)) == NULL)
		strlcpy(cwd, "/", sizeof(cwd));
	if (audit_token_get(-1, 0, 0, &tok) != 0)
		err(CONFINE_EXIT_FAILURE, "audit_token_get");
	cf_connect();

	memset(&o, 0, sizeof(o));
	o.argv = calloc((size_t)argc, sizeof(*o.argv));
	for (envc = 0; environ[envc] != NULL; envc++)
		;
	o.env = calloc(MAX(envc, 1), sizeof(*o.env));
	if (o.argv == NULL || o.env == NULL)
		err(CONFINE_EXIT_FAILURE, "malloc");
	for (i = 0; i < (size_t)argc; i++) {
		o.argv[i].data = argv[i];
		o.argv[i].data_size = strlen(argv[i]);
	}
	o.argv_size = (size_t)argc;
	for (i = 0; i < envc; i++) {
		o.env[i].data = environ[i];
		o.env[i].data_size = strlen(environ[i]);
	}
	o.env_size = envc;
	o.cwd = cwd;
	o.cwd_size = strlen(cwd);
	o.flags = flags;
	o.net = CONFINE_NET_NONE;
	o.profile = "";
	if (nexpose > 0 && (o.expose = calloc(nexpose,
	    sizeof(*o.expose))) == NULL)
		err(CONFINE_EXIT_FAILURE, "malloc");
	for (i = 0; i < nexpose; i++) {
		o.expose[i].data = expose[i];
		o.expose[i].data_size = strlen(expose[i]);
	}
	o.expose_size = nexpose;
	o.base = base != NULL ? base : "";
	o.base_size = strlen(o.base);
	memcpy(o.token, &tok, sizeof(o.token));
	o.fd0 = STDIN_FILENO;
	o.fd1 = STDOUT_FILENO;
	o.fd2 = STDERR_FILENO;
	memset(&c, 0, sizeof(c));
	c.pty = -1;
	error = bsd_confine_v1_Confine_Open(cf_conn, &o, cf_open_cb, &c, &txid);
	if (error == 0)
		cf_wait_done(&c);
	free(o.argv);
	free(o.env);
	free(o.expose);
	if (error == 0)
		error = c.error != 0 ? c.error : (int)c.status;
	if (error != 0 && c.reason[0] != '\0')
		errx(CONFINE_EXIT_FAILURE, "%s", c.reason);
	if (error != 0)
		errc(CONFINE_EXIT_FAILURE, error, "the session");
	if (!quiet)
		fprintf(stderr, "confine: session %s\n", c.sid);
	if (c.pty >= 0)
		cf_relay(c.pty, c.sid);
	else
		cf_wait_plain(c.sid);
	return (cf_exit_status(&rl.wait));
}

int
main(int argc, char **argv)
{
	static const struct option longopts[] = {
		{ "wait-all",	no_argument,		NULL,	'W' },
		{ "net",	required_argument,	NULL,	'N' },
		{ "expose",	required_argument,	NULL,	'E' },
		{ NULL,		0,			NULL,	0 }
	};
	struct fidl_bsd_empty empty = { 0 };
	struct call c;
	char *expose[CONFINE_EXPOSE_MAX], real[PATH_MAX];
	size_t nexpose;
	uint32_t flags, txid;
	bool quiet;
	int ch, error;

	if (argc > 1 && (strcmp(argv[1], "list") == 0 ||
	    strcmp(argv[1], "stop") == 0 || strcmp(argv[1], "reject") == 0)) {
		if (strcmp(argv[1], "list") == 0) {
			if (argc != 2)
				usage();
			cf_connect();
			memset(&c, 0, sizeof(c));
			error = bsd_confine_v1_Confine_List(cf_conn, &empty,
			    cf_list_cb, &c, &txid);
			if (error == 0)
				cf_wait_done(&c);
			if (error == 0)
				error = c.error != 0 ? c.error :
				    (int)c.status;
			if (error != 0)
				errc(1, error, "list");
			return (0);
		}
		if (argc != 3)
			usage();
		cf_connect();
		return (cf_simple(argv[1], argv[2]));
	}
	if (argc > 1 && strcmp(argv[1], "review") == 0)
		return (cf_review_main(argc - 1, argv + 1));
	if (argc > 1 && strcmp(argv[1], "shell") == 0)
		return (cf_shell_main(argc - 1, argv + 1));
	if (argc > 1 && strcmp(argv[1], "run") == 0) {
		argc--;
		argv++;
	}
	flags = 0;
	quiet = false;
	nexpose = 0;
	while ((ch = getopt_long(argc, argv, "+q", longopts, NULL)) != -1) {
		switch (ch) {
		case 'q':
			quiet = true;
			break;
		case 'W':
			flags |= CONFINE_OPEN_F_WAIT_ALL;
			break;
		case 'N':
			if (strcmp(optarg, "none") != 0)
				errx(EX_USAGE, "--net=%s: only \"none\" in "
				    "this version", optarg);
			break;
		case 'E':
			/*
			 * The view resolves links, so the path is resolved
			 * here as the host shows it; one that does not
			 * exist is taken as written (absolute only).
			 */
			if (nexpose == CONFINE_EXPOSE_MAX)
				errx(EX_USAGE, "more than %d --expose paths",
				    CONFINE_EXPOSE_MAX);
			if (realpath(optarg, real) == NULL) {
				if (optarg[0] != '/')
					errx(EX_USAGE, "--expose %s: %s",
					    optarg, strerror(errno));
				strlcpy(real, optarg, sizeof(real));
			}
			if ((expose[nexpose++] = strdup(real)) == NULL)
				err(EX_OSERR, "strdup");
			break;
		default:
			usage();
		}
	}
	argc -= optind;
	argv += optind;
	if (argc == 0)
		usage();
	return (cf_run(argc, argv, flags, quiet, expose, nexpose, NULL));
}
