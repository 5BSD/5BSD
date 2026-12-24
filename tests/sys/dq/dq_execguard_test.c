/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * The exec guard (capability-broker-rules.md rev 3.1, exec-guard-start-plan
 * slices BX-1a, BX-3 and BX-4a): the exec hold's caps and deadline, the
 * guard binding and its legitimacy, exec attach tokens, and the decision
 * of a held exec (PASS, DENY, ATTACH), with the failure rows a silent or
 * dead guard takes.
 *
 * Each case names the slice whose change it shows; on a kernel before that
 * slice it fails (the ioctls answer ENOTTY, the sysctls do not exist).
 *
 * Tiers.  Binding a guard and minting a token need, on a production
 * kernel, a Core process with the CAP_AUTH_ROLE_EXECGUARD role and a
 * Broker with CAP_AUTH_ROLE_DQ_SUPERVISOR | CAP_AUTH_ROLE_DQ_EXECATTACH;
 * only SwitchBoard gives those (BX-7b).  A test kernel (options
 * DQ_TEST_OPEN) booted with debug.dq.unverified_open=1 lets root do both,
 * which is the knob tier (KERNEL_TIER=test); the cases that need it skip
 * elsewhere with DEFERRED_KNOB_TIER.  The *_by_tier cases run on both and
 * check the answer of each.
 *
 * The test process is the scripted guard: a thread reads its queue and
 * answers every exec it was not told about with PASS, so an exec elsewhere
 * in the guest is never held for long.  An exec the test owns is started
 * as a grandchild (the guard's own children are exempt, row 5), which
 * waits for a word on a pipe before it calls execve(2), so the guard
 * knows its pid first; the test process is a reaper and collects it.  A
 * Broker is a child process that opens its own queue, mints a token,
 * sends it to the test over a socket and answers the RESOLVE events of the
 * processes attached to it with PASS, counting those that name a marker.
 */

#include <sys/param.h>
#include <sys/event.h>
#include <sys/jail.h>
#include <sys/procctl.h>
#include <sys/procdesc.h>
#include <sys/ptrace.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <sys/wait.h>

#include <atf-c.h>
#include <errno.h>
#include <fcntl.h>
#include <jail.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "dqt.h"
#include "dq_libdir_pins.h"

/*
 * security.execguard.deadline_ms's ceiling (its description: 100..30000):
 * a case that holds an exec while it watches something else sets it, so a
 * loaded guest's slowness does not run the hold out.
 */
#define	EG_DEADLINE_MAX_MS	30000

#define	HELPER		"dq_execpin_helper"
#define	PIN_USER	1001
#define	MARKER		"dqeg-marker"

extern char **environ;

struct dqt_sleepwatch;
static void	eg_sleeps_start(struct dqt_sleepwatch *w, const char *wmesg);
static pid_t	eg_sleeps_read(struct dqt_sleepwatch *w);

/*
 * Tiers
 */

/* 1: a test kernel with test access (the knob tier); 0: the main tier. */
static int
eg_knob_tier(void)
{
	size_t len;
	int v;

	len = sizeof(v);
	if (sysctlbyname("debug.dq.unverified_open", &v, &len, NULL, 0) != 0) {
		if (errno == ENOENT)
			return (0);
		atf_tc_fail("debug.dq.unverified_open: %s", strerror(errno));
	}
	if (v != 1)
		atf_tc_fail("test kernel without test access: set "
		    "debug.dq.unverified_open=\"1\" in loader.conf");
	return (1);
}

static void
eg_require_knob_tier(void)
{

	if (!eg_knob_tier())
		atf_tc_skip("DEFERRED_KNOB_TIER: binding a guard or minting a "
		    "token as root needs options DQ_TEST_OPEN (GENERIC-TEST, "
		    "KERNEL_TIER=test) with debug.dq.unverified_open=1");
}

/*
 * Sysctls
 */

static uint64_t
eg_sysctl_u64(const char *name)
{
	uint64_t v;
	size_t len;

	len = sizeof(v);
	ATF_REQUIRE_MSG(sysctlbyname(name, &v, &len, NULL, 0) == 0,
	    "%s: %s", name, strerror(errno));
	ATF_REQUIRE_EQ_MSG(sizeof(v), len, "%s: %zu bytes", name, len);
	return (v);
}

static int
eg_sysctl_int(const char *name)
{
	size_t len;
	int v;

	len = sizeof(v);
	ATF_REQUIRE_MSG(sysctlbyname(name, &v, &len, NULL, 0) == 0,
	    "%s: %s", name, strerror(errno));
	ATF_REQUIRE_EQ_MSG(sizeof(v), len, "%s: %zu bytes", name, len);
	return (v);
}

/* Set an int sysctl; the errno, or 0. */
static int
eg_sysctl_set(const char *name, int v)
{

	return (sysctlbyname(name, NULL, NULL, &v, sizeof(v)) == 0 ? 0 :
	    errno);
}

/*
 * A counter of the guard's decisions (kern.dq.exec.<name>).  They count
 * every exec, the guest's own included, while a case's guard is bound: a
 * case checks an exact delta only of a counter that nothing but its own
 * guard's answers move (attach_commit, commit_refused, guardchild: only
 * this guard answers ATTACH, parks a commit or has children), and a lower
 * bound of the others (timeout, failopen, intr, the holds now), which any
 * other exec posted to the guard may move too (review 2 S6).
 */
static uint64_t
eg_counter(const char *name)
{
	char buf[64];

	snprintf(buf, sizeof(buf), "kern.dq.exec.%s", name);
	return (eg_sysctl_u64(buf));
}

/*
 * The hold's knobs back to their defaults, in the cleanup of a case that
 * changed them: a case that fails half-way does not restore its own, and
 * the next case would run with them.
 */
static void
eg_caps_reset(void)
{
	size_t len;
	int max, v;

	len = sizeof(max);
	if (sysctlbyname("security.execguard.hold_max", &max, &len, NULL,
	    0) != 0)
		return;
	v = MIN(MAX(2, max / 4), max);
	(void)sysctlbyname("security.execguard.hold_max_uid", NULL, NULL, &v,
	    sizeof(v));
	(void)sysctlbyname("security.execguard.hold_max_prison", NULL, NULL,
	    &v, sizeof(v));
	v = MIN(MAX(max / 2, v + 1), max);
	(void)sysctlbyname("security.execguard.hold_max_host", NULL, NULL,
	    &v, sizeof(v));
	v = 3000;
	(void)sysctlbyname("security.execguard.deadline_ms", NULL, NULL, &v,
	    sizeof(v));
}

/*
 * Raw ioctls, so the cases build against the header alone.
 */

static int
eg_bind(int q, uint32_t flags)
{
	struct dq_execguard_bind b;

	memset(&b, 0, sizeof(b));
	b.dgb_version = DQ_API_VERSION;
	b.dgb_flags = flags;
	return (ioctl(q, DQ_IOC_EXECGUARD_BIND, &b) == 0 ? 0 : errno);
}

static int
eg_arm(int q)
{

	return (ioctl(q, DQ_IOC_EXECGUARD_ARM) == 0 ? 0 : errno);
}

static int
eg_mint(int q, int *fdp, uint64_t *idp, uint64_t *ownerp)
{
	struct dq_attach_token t;

	memset(&t, 0, sizeof(t));
	t.dat_version = DQ_API_VERSION;
	t.dat_fd = -1;
	if (ioctl(q, DQ_IOC_EXEC_ATTACH_TOKEN, &t) != 0)
		return (errno);
	*fdp = t.dat_fd;
	if (idp != NULL)
		*idp = t.dat_token_id;
	if (ownerp != NULL)
		*ownerp = t.dat_owner_token;
	return (0);
}

static int
eg_token_info(int q, int fd, struct dq_attach_token_info *ti)
{

	memset(ti, 0, sizeof(*ti));
	ti->dti_fd = fd;
	return (ioctl(q, DQ_IOC_EXEC_TOKEN_INFO, ti) == 0 ? 0 : errno);
}

static int
eg_exec_fd(int q, uint64_t event, uint32_t which, int tokenfd, int *fdp)
{
	struct dq_exec_fd xf;

	memset(&xf, 0, sizeof(xf));
	xf.dxf_event = event;
	xf.dxf_which = which;
	xf.dxf_tokenfd = tokenfd;
	xf.dxf_fd = -1;
	if (ioctl(q, DQ_IOC_EXEC_FD, &xf) != 0)
		return (errno);
	*fdp = xf.dxf_fd;
	return (0);
}

static int
eg_offer_check(int q, uint64_t event, int tokenfd, uint32_t *resultp)
{
	struct dq_exec_offer_check oc;

	memset(&oc, 0, sizeof(oc));
	oc.doc_event = event;
	oc.doc_tokenfd = tokenfd;
	if (ioctl(q, DQ_IOC_EXEC_OFFER_CHECK, &oc) != 0)
		return (errno);
	*resultp = oc.doc_result;
	return (0);
}

static void
eg_answer_init(struct dq_exec_answer *a, uint32_t verdict)
{

	memset(a, 0, sizeof(*a));
	a->dxa_verdict = verdict;
	a->dxa_rootfd = a->dxa_cwdfd = a->dxa_bootfd = -1;
	a->dxa_tokenfd = -1;
}

/* REPLY with any length (the validation cases); the errno, or 0. */
static int
eg_reply_raw(int q, uint64_t id, int error, const void *data, size_t len)
{
	struct dq_reply r;

	memset(&r, 0, sizeof(r));
	r.dr_version = DQ_API_VERSION;
	r.dr_id = id;
	r.dr_errno = error;
	r.dr_len = (uint32_t)len;
	r.dr_data = data;
	return (ioctl(q, DQ_IOC_REPLY, &r) == 0 ? 0 : errno);
}

/*
 * The scripted guard
 */

/* An EXEC_DECIDE as the guard read it: header, body and strings. */
struct eg_ev {
	uint64_t		id;
	struct dq_caller	caller;
	struct dq_exec_event	ev;
	char			strings[4096];
	size_t			slen;
};

enum eg_mode {
	EG_HOLD,		/* keep the target's event for the case */
	EG_PASS,		/* answer it PASS at once */
};

/* The guard's record of every exec it saw, by pid (the latest wins). */
#define	EG_RING		64
struct eg_seen {
	pid_t		 pid;
	uint64_t	 parent_owner_token;
	uint32_t	 flags;
};

struct eg_guard {
	int		 q;
	int		 stop[2];
	int		 kq;		/* NOTE_EXIT of the target */
	pthread_t	 thr;
	pthread_mutex_t	 mtx;
	pthread_cond_t	 cv;
	bool		 running;
	/* Under mtx. */
	pid_t		 target;	/* the pid whose events the case owns */
	bool		 target_parent;	/* or whose children's */
	enum eg_mode	 mode;
	struct eg_ev	 held;		/* the target's last event */
	unsigned	 target_events;
	unsigned	 events;	/* every EXEC_DECIDE read */
	unsigned	 passed_others;
	struct dq_exec_result result;	/* the target's last EXEC_RESULT */
	unsigned	 target_results;
	struct eg_seen	 seen[EG_RING];
	unsigned	 nseen;
	bool		 target_exited;	/* after its posts were read */
	int		 target_status;	/* its wait status, then */
	int		 thread_error;	/* the reader's own failure */
};

static void
eg_record(const struct dq_event *e, struct eg_ev *out)
{
	const void *body;
	size_t bodylen;

	memset(out, 0, sizeof(*out));
	out->id = e->de_id;
	out->caller = e->de_caller;
	body = dq_event_body(e, &bodylen);
	if (bodylen >= sizeof(out->ev))
		memcpy(&out->ev, body, sizeof(out->ev));
	if (bodylen > sizeof(out->ev)) {
		out->slen = MIN(bodylen - sizeof(out->ev),
		    sizeof(out->strings));
		memcpy(out->strings, (const char *)body + sizeof(out->ev),
		    out->slen);
	}
}

static int
eg_reply_answer(int q, uint64_t id, const struct dq_exec_answer *a)
{

	return (eg_reply_raw(q, id, 0, a, sizeof(*a)));
}

static void *
eg_guard_main(void *arg)
{
	struct eg_guard *g = arg;
	struct dq_exec_answer pass;
	const struct dq_event *e;
	struct pollfd pfd[3];
	struct kevent kev;
	struct timespec zero;
	struct eg_ev rec;
	const void *body;
	size_t bodylen, bufsize;
	ssize_t n;
	char *buf;
	bool answer, mine;

	bufsize = 1024 * 1024;
	buf = malloc(bufsize);
	eg_answer_init(&pass, DQ_EXEC_PASS);
	for (;;) {
		pfd[0].fd = g->q;
		pfd[0].events = POLLIN;
		pfd[1].fd = g->stop[0];
		pfd[1].events = POLLIN;
		pfd[2].fd = g->kq;
		pfd[2].events = POLLIN;
		if (poll(pfd, 3, INFTIM) == -1) {
			if (errno == EINTR)
				continue;
			pthread_mutex_lock(&g->mtx);
			g->thread_error = errno;
			pthread_mutex_unlock(&g->mtx);
			break;
		}
		if (pfd[1].revents != 0)
			break;
		if (pfd[0].revents == 0 && pfd[2].revents != 0) {
			/*
			 * The target exited, and the queue had nothing to
			 * read: everything it posted (before its exit) has
			 * been read.
			 */
			zero.tv_sec = zero.tv_nsec = 0;
			if (kevent(g->kq, NULL, 0, &kev, 1, &zero) == 1) {
				pthread_mutex_lock(&g->mtx);
				if ((pid_t)kev.ident == g->target) {
					g->target_exited = true;
					g->target_status = (int)kev.data;
				}
				pthread_cond_broadcast(&g->cv);
				pthread_mutex_unlock(&g->mtx);
			}
			continue;
		}
		if (pfd[0].revents == 0)
			continue;
		n = read(g->q, buf, bufsize);
		if (n == -1) {
			if (errno == EINTR || errno == EAGAIN)
				continue;
			pthread_mutex_lock(&g->mtx);
			g->thread_error = errno;
			pthread_cond_broadcast(&g->cv);
			pthread_mutex_unlock(&g->mtx);
			break;
		}
		for (e = dq_event_first(buf, (size_t)n); e != NULL;
		    e = dq_event_next(buf, (size_t)n, e)) {
			if (e->de_op == DQ_OP_EXEC_RESULT) {
				body = dq_event_body(e, &bodylen);
				pthread_mutex_lock(&g->mtx);
				if (bodylen >= sizeof(g->result) &&
				    ((const struct dq_exec_result *)body)->
				    dxr_event == g->held.id &&
				    g->target_events != 0) {
					memcpy(&g->result, body,
					    sizeof(g->result));
					g->target_results++;
					pthread_cond_broadcast(&g->cv);
				}
				pthread_mutex_unlock(&g->mtx);
				continue;
			}
			if (e->de_op != DQ_OP_EXEC_DECIDE)
				continue;
			eg_record(e, &rec);
			pthread_mutex_lock(&g->mtx);
			g->events++;
			g->seen[g->nseen % EG_RING].pid = rec.ev.dxe_pid;
			g->seen[g->nseen % EG_RING].parent_owner_token =
			    rec.ev.dxe_parent_owner_token;
			g->seen[g->nseen % EG_RING].flags = rec.ev.dxe_flags;
			g->nseen++;
			mine = g->target != 0 && (g->target_parent ?
			    rec.ev.dxe_ppid == g->target :
			    rec.ev.dxe_pid == g->target);
			if (mine) {
				g->held = rec;
				g->target_events++;
			} else
				g->passed_others++;
			answer = !mine || g->mode == EG_PASS;
			pthread_cond_broadcast(&g->cv);
			pthread_mutex_unlock(&g->mtx);
			if (answer)
				(void)eg_reply_answer(g->q, rec.id, &pass);
		}
	}
	free(buf);
	return (NULL);
}

/* Open a queue, bind it with flags and start the reader fn(arg). */
static void
eg_guard_start_fn(struct eg_guard *g, uint32_t flags, void *(*fn)(void *),
    void *arg)
{
	int error;

	memset(g, 0, sizeof(*g));
	g->q = dqt_open_queue();
	error = eg_bind(g->q, flags);
	ATF_REQUIRE_EQ_MSG(0, error, "EXECGUARD_BIND: %s", strerror(error));
	ATF_REQUIRE_EQ(0, pipe2(g->stop, O_CLOEXEC));
	g->kq = kqueue();
	ATF_REQUIRE(g->kq != -1);
	ATF_REQUIRE_EQ(0, pthread_mutex_init(&g->mtx, NULL));
	ATF_REQUIRE_EQ(0, pthread_cond_init(&g->cv, NULL));
	g->mode = EG_HOLD;
	ATF_REQUIRE_EQ(0, pthread_create(&g->thr, NULL, fn, arg));
	g->running = true;
}

static void
eg_guard_start(struct eg_guard *g, uint32_t flags)
{

	eg_guard_start_fn(g, flags, eg_guard_main, g);
}

static void
eg_guard_stop(struct eg_guard *g)
{

	if (!g->running)
		return;
	ATF_REQUIRE_EQ(1, write(g->stop[1], "x", 1));
	ATF_REQUIRE_EQ(0, pthread_join(g->thr, NULL));
	g->running = false;
	(void)close(g->stop[0]);
	(void)close(g->stop[1]);
	(void)close(g->kq);
	(void)close(g->q);
	g->q = -1;
}

/*
 * The case's target: its events are recorded, and held in EG_HOLD.  Its
 * exit is watched (NOTE_EXIT), so a wait for something it would post ends
 * when it can no longer post it.
 */
static void
eg_guard_target_how(struct eg_guard *g, pid_t pid, enum eg_mode mode,
    bool parent)
{
	struct kevent kev;
	bool gone;

	EV_SET(&kev, pid, EVFILT_PROC, EV_ADD | EV_ONESHOT, NOTE_EXIT, 0,
	    NULL);
	gone = false;
	if (kevent(g->kq, &kev, 1, NULL, 0, NULL) != 0) {
		/* A zombie is found by nothing. */
		ATF_REQUIRE_EQ_MSG(ESRCH, errno, "NOTE_EXIT: %s",
		    strerror(errno));
		gone = true;
	}
	pthread_mutex_lock(&g->mtx);
	g->target = pid;
	g->target_parent = parent;
	g->mode = mode;
	g->target_events = 0;
	g->target_results = 0;
	g->target_exited = gone;
	memset(&g->held, 0, sizeof(g->held));
	memset(&g->result, 0, sizeof(g->result));
	pthread_mutex_unlock(&g->mtx);
}

static void
eg_guard_target(struct eg_guard *g, pid_t pid, enum eg_mode mode)
{

	eg_guard_target_how(g, pid, mode, false);
}

/* The execs of pid's children are the target's (pid's exit ends waits). */
static void
eg_guard_target_children(struct eg_guard *g, pid_t pid, enum eg_mode mode)
{

	eg_guard_target_how(g, pid, mode, true);
}

/*
 * The waits below have no timeout of their own: each ends on what it waits
 * for, the target's exit or the reader's failure, and the case's kyua
 * timeout is the hang detector.
 */

/* Wait until the target posted n events. */
static void
eg_guard_wait_event(struct eg_guard *g, unsigned n, struct eg_ev *out)
{
	unsigned got;
	int error, status;
	char buf[32];

	pthread_mutex_lock(&g->mtx);
	while (g->target_events < n && !g->target_exited &&
	    g->thread_error == 0)
		pthread_cond_wait(&g->cv, &g->mtx);
	if (out != NULL)
		*out = g->held;
	got = g->target_events;
	status = g->target_status;
	error = g->thread_error;
	pthread_mutex_unlock(&g->mtx);
	ATF_REQUIRE_EQ_MSG(0, error, "guard reader: %s", strerror(error));
	ATF_REQUIRE_MSG(got >= n, "the target posted %u of %u execs and "
	    "exited: %s", got, n, dqt_status_str(status, buf, sizeof(buf)));
}

/* Wait until the guard saw an exec of pid; its record. */
static void
eg_guard_wait_pid(struct eg_guard *g, pid_t pid, struct eg_seen *out)
{
	unsigned i, first;
	bool found;

	pthread_mutex_lock(&g->mtx);
	found = false;
	for (;;) {
		first = g->nseen > EG_RING ? g->nseen - EG_RING : 0;
		for (i = first; i < g->nseen && !found; i++) {
			if (g->seen[i % EG_RING].pid == pid) {
				*out = g->seen[i % EG_RING];
				found = true;
			}
		}
		if (found || g->thread_error != 0)
			break;
		pthread_cond_wait(&g->cv, &g->mtx);
	}
	pthread_mutex_unlock(&g->mtx);
	ATF_REQUIRE_MSG(found, "the guard never saw an exec of pid %d",
	    (int)pid);
}

/* The target's EXEC_RESULT: posted before the target can exit. */
static void
eg_guard_wait_result(struct eg_guard *g, struct dq_exec_result *out)
{
	bool got;

	pthread_mutex_lock(&g->mtx);
	while (g->target_results == 0 && !g->target_exited &&
	    g->thread_error == 0)
		pthread_cond_wait(&g->cv, &g->mtx);
	got = g->target_results != 0;
	*out = g->result;
	pthread_mutex_unlock(&g->mtx);
	ATF_REQUIRE_MSG(got, "no EXEC_RESULT for the target's exec");
}

/* The n-th NUL-terminated string of an event's strings. */
static const char *
eg_ev_string(const struct eg_ev *r, int idx)
{
	const char *s, *end;
	int i;

	s = r->strings;
	end = r->strings + r->slen;
	for (i = 0; i < idx && s < end; i++)
		s += strnlen(s, (size_t)(end - s)) + 1;
	return (s < end ? s : "");
}

/*
 * Targets: grandchildren of the test, collected through the reaper.
 */

typedef void (*eg_pre_fn)(void *arg);

struct eg_target {
	pid_t	pid;
	int	go;		/* write end: a byte starts the exec */
	int	err;		/* read end: the exec's errno, or EOF */
	int	out;		/* read end: the image's stdout */
};

struct eg_run {
	int	exec_errno;
	int	status;
	char	out[512];
};

static void
eg_reaper(void)
{

	if (procctl(P_PID, getpid(), PROC_REAP_ACQUIRE, NULL) != 0 &&
	    errno != EBUSY)
		atf_tc_fail("PROC_REAP_ACQUIRE: %s", strerror(errno));
}

/*
 * grant, when not -1, is installed by the middle process before it forks
 * the target (auth_install(2)), which inherits it pending: the grant
 * descriptor reaches only the first fork child (CAP_CLOFORK_ONCE).
 */
static void
eg_target_start_how(struct eg_target *t, const char *path, int fd, int grant,
    char *const argv[], eg_pre_fn pre, void *arg)
{
	int go[2], err[2], out[2], pidp[2], e;
	pid_t mid, pid;
	char c;

	eg_reaper();
	ATF_REQUIRE_EQ(0, pipe(go));
	ATF_REQUIRE_EQ(0, pipe2(err, O_CLOEXEC));
	ATF_REQUIRE_EQ(0, pipe(out));
	ATF_REQUIRE_EQ(0, pipe(pidp));
	mid = fork();
	ATF_REQUIRE(mid != -1);
	if (mid == 0) {
		if (grant != -1 && auth_install(grant) != 0)
			_exit(125);
		pid = fork();
		if (pid == -1)
			_exit(125);
		if (pid != 0) {
			(void)write(pidp[1], &pid, sizeof(pid));
			_exit(0);
		}
		(void)close(go[1]);
		(void)close(err[0]);
		(void)close(out[0]);
		(void)close(pidp[0]);
		(void)close(pidp[1]);
		if (dup2(out[1], STDOUT_FILENO) == -1)
			_exit(125);
		if (read(go[0], &c, 1) != 1)
			_exit(125);
		(void)close(go[0]);
		if (pre != NULL)
			pre(arg);
		if (fd != -1)
			fexecve(fd, argv, environ);
		else
			execve(path, argv, environ);
		e = errno;
		(void)write(err[1], &e, sizeof(e));
		_exit(126);
	}
	(void)close(go[0]);
	(void)close(err[1]);
	(void)close(out[1]);
	(void)close(pidp[1]);
	ATF_REQUIRE_EQ((ssize_t)sizeof(t->pid),
	    dqt_read_full(pidp[0], &t->pid, sizeof(t->pid)));
	(void)close(pidp[0]);
	ATF_REQUIRE_EQ(mid, waitpid(mid, NULL, 0));
	t->go = go[1];
	t->err = err[0];
	t->out = out[0];
}

static void
eg_target_start(struct eg_target *t, const char *path, char *const argv[],
    eg_pre_fn pre, void *arg)
{

	eg_target_start_how(t, path, -1, -1, argv, pre, arg);
}

/* As eg_target_start, the target running fexecve(2) of fd. */
static void
eg_target_start_fd(struct eg_target *t, int fd, char *const argv[],
    eg_pre_fn pre, void *arg)
{

	eg_target_start_how(t, NULL, fd, -1, argv, pre, arg);
}

static void
eg_target_go(struct eg_target *t)
{

	ATF_REQUIRE_EQ(1, write(t->go, "g", 1));
	(void)close(t->go);
	t->go = -1;
}

static void
eg_target_finish(struct eg_target *t, struct eg_run *r)
{
	ssize_t n;

	memset(r, 0, sizeof(*r));
	n = read(t->err, &r->exec_errno, sizeof(r->exec_errno));
	ATF_REQUIRE(n == 0 || n == sizeof(r->exec_errno));
	(void)close(t->err);
	(void)dqt_read_full(t->out, r->out, sizeof(r->out) - 1);
	(void)close(t->out);
	ATF_REQUIRE_EQ(t->pid, waitpid(t->pid, &r->status, 0));
}

static void
eg_check_ran(const struct eg_run *r, const char *line)
{
	char buf[32];

	ATF_REQUIRE_MSG(r->exec_errno == 0, "exec: %s",
	    strerror(r->exec_errno));
	ATF_CHECK_MSG(WIFEXITED(r->status) && WEXITSTATUS(r->status) == 0,
	    "status: %s", dqt_status_str(r->status, buf, sizeof(buf)));
	ATF_CHECK_MSG(strstr(r->out, line) != NULL, "output \"%s\", not "
	    "\"%s\"", r->out, line);
}

/* The helper as ./image in the work directory, 0755 root. */
static void
eg_image(const atf_tc_t *tc)
{

	dqt_copy_helper(tc, HELPER, "image");
	ATF_REQUIRE_EQ(0, chmod(".", 0755));
}

static char *eg_argv[] = { __DECONST(char *, "image"),
    __DECONST(char *, MARKER), NULL };

/* Start ./image as a held target of g, and wait for its event. */
static void
eg_held_target(struct eg_guard *g, struct eg_target *t, eg_pre_fn pre,
    void *arg, struct eg_ev *ev)
{

	eg_target_start(t, "./image", eg_argv, pre, arg);
	eg_guard_target(g, t->pid, EG_HOLD);
	eg_target_go(t);
	eg_guard_wait_event(g, 1, ev);
}

/*
 * Brokers
 */

struct eg_broker {
	pid_t		pid;
	int		sock;		/* commands; EOF ends the Broker */
	int		tokenfd;	/* in the test */
	uint64_t	token_id;
	uint64_t	owner_token;
};

struct eg_broker_hello {
	int		error;
	uint64_t	token_id;
	uint64_t	owner_token;
};

static void
eg_send_fd(int sock, int fd, const void *data, size_t len)
{
	char cbuf[CMSG_SPACE(sizeof(int))];
	struct cmsghdr *cm;
	struct msghdr mh;
	struct iovec iov;

	memset(&mh, 0, sizeof(mh));
	memset(cbuf, 0, sizeof(cbuf));
	iov.iov_base = __DECONST(void *, data);
	iov.iov_len = len;
	mh.msg_iov = &iov;
	mh.msg_iovlen = 1;
	if (fd != -1) {
		mh.msg_control = cbuf;
		mh.msg_controllen = sizeof(cbuf);
		cm = CMSG_FIRSTHDR(&mh);
		cm->cmsg_level = SOL_SOCKET;
		cm->cmsg_type = SCM_RIGHTS;
		cm->cmsg_len = CMSG_LEN(sizeof(int));
		memcpy(CMSG_DATA(cm), &fd, sizeof(int));
	}
	if (sendmsg(sock, &mh, 0) != (ssize_t)len)
		_exit(120);
}

/* -1 when no descriptor came. */
static int
eg_recv_fd(int sock, void *data, size_t len)
{
	char cbuf[CMSG_SPACE(sizeof(int))];
	struct cmsghdr *cm;
	struct msghdr mh;
	struct iovec iov;
	int fd;

	memset(&mh, 0, sizeof(mh));
	iov.iov_base = data;
	iov.iov_len = len;
	mh.msg_iov = &iov;
	mh.msg_iovlen = 1;
	mh.msg_control = cbuf;
	mh.msg_controllen = sizeof(cbuf);
	ATF_REQUIRE_EQ((ssize_t)len, recvmsg(sock, &mh, MSG_WAITALL));
	fd = -1;
	cm = CMSG_FIRSTHDR(&mh);
	if (cm != NULL && cm->cmsg_type == SCM_RIGHTS)
		memcpy(&fd, CMSG_DATA(cm), sizeof(int));
	return (fd);
}

/*
 * A descriptor handed to a Broker ('x'): the path the test names, as the
 * Broker would try to open it itself, then the descriptor.
 */
struct eg_probe_req {
	char		path[PATH_MAX];
};

struct eg_probe_res {
	int		got_fd;		/* a descriptor came with the request */
	int		read_errno;	/* pread(2) of its first bytes */
	ssize_t		nread;
	char		magic[4];
	int		open_errno;	/* open(2) of the path, by the Broker */
};

/* In the Broker: the 'x' request, answered on sock. */
static void
eg_broker_probe(int sock)
{
	char cbuf[CMSG_SPACE(sizeof(int))];
	struct eg_probe_req req;
	struct eg_probe_res res;
	struct cmsghdr *cm;
	struct msghdr mh;
	struct iovec iov;
	int fd, pfd;

	memset(&mh, 0, sizeof(mh));
	memset(&res, 0, sizeof(res));
	iov.iov_base = &req;
	iov.iov_len = sizeof(req);
	mh.msg_iov = &iov;
	mh.msg_iovlen = 1;
	mh.msg_control = cbuf;
	mh.msg_controllen = sizeof(cbuf);
	if (recvmsg(sock, &mh, MSG_WAITALL) != (ssize_t)sizeof(req))
		_exit(122);
	req.path[sizeof(req.path) - 1] = '\0';
	fd = -1;
	cm = CMSG_FIRSTHDR(&mh);
	if (cm != NULL && cm->cmsg_type == SCM_RIGHTS)
		memcpy(&fd, CMSG_DATA(cm), sizeof(int));
	res.got_fd = fd != -1;
	if (fd != -1) {
		res.nread = pread(fd, res.magic, sizeof(res.magic), 0);
		res.read_errno = res.nread == -1 ? errno : 0;
		(void)close(fd);
	}
	pfd = open(req.path, O_RDONLY);
	res.open_errno = pfd == -1 ? errno : 0;
	if (pfd != -1)
		(void)close(pfd);
	(void)write(sock, &res, sizeof(res));
}

/*
 * The Broker's loop: RESOLVE answered PASS, those naming MARKER counted;
 * a command byte 'c' asks for the count, 's' forks a child that execs
 * ./image (E34c) and answers its pid, 'h' makes it keep the next
 * interpreter lookup (DQ_ROP_EXEC_INTERP) unanswered and write 'i' once
 * it has one, 'r' answers that one, 'j' and a jail id makes it enter that
 * jail and answers the errno, 'x' takes a descriptor (eg_broker_probe);
 * EOF ends it.
 */
static void
eg_broker_main(int sock)
{
	struct eg_broker_hello hello;
	const struct dq_event *e;
	struct pollfd pfd[2];
	const char *path;
	char *buf, cmd;
	const struct dq_resolve_body *rb;
	uint64_t marked, kept;
	ssize_t n;
	pid_t pid;
	int jerr, jid, q, tokenfd;
	bool keep;

	q = dq_open();
	memset(&hello, 0, sizeof(hello));
	tokenfd = -1;
	if (q == -1)
		hello.error = errno;
	else
		hello.error = eg_mint(q, &tokenfd, &hello.token_id,
		    &hello.owner_token);
	eg_send_fd(sock, hello.error == 0 ? tokenfd : -1, &hello,
	    sizeof(hello));
	if (hello.error != 0)
		_exit(0);
	buf = malloc(1024 * 1024);
	marked = kept = 0;
	keep = false;
	for (;;) {
		pfd[0].fd = q;
		pfd[0].events = POLLIN;
		pfd[1].fd = sock;
		pfd[1].events = POLLIN;
		if (poll(pfd, 2, INFTIM) == -1) {
			if (errno == EINTR)
				continue;
			_exit(121);
		}
		if (pfd[1].revents != 0) {
			if (read(sock, &cmd, 1) != 1)
				_exit(0);
			if (cmd == 'c') {
				(void)write(sock, &marked, sizeof(marked));
			} else if (cmd == 's') {
				pid = fork();
				if (pid == 0) {
					execve("./image", eg_argv, environ);
					_exit(126);
				}
				(void)write(sock, &pid, sizeof(pid));
			} else if (cmd == 'h') {
				keep = true;
			} else if (cmd == 'r' && kept != 0) {
				(void)dq_reply_resolve_pass(q, kept);
				kept = 0;
			} else if (cmd == 'j') {
				if (dqt_read_full(sock, &jid, sizeof(jid)) !=
				    (ssize_t)sizeof(jid))
					_exit(122);
				jerr = jail_attach(jid) == 0 ? 0 : errno;
				(void)write(sock, &jerr, sizeof(jerr));
			} else if (cmd == 'x') {
				eg_broker_probe(sock);
			}
			continue;
		}
		if (pfd[0].revents == 0)
			continue;
		n = read(q, buf, 1024 * 1024);
		if (n == -1)
			continue;
		for (e = dq_event_first(buf, (size_t)n); e != NULL;
		    e = dq_event_next(buf, (size_t)n, e)) {
			if (e->de_op != DQ_OP_RESOLVE)
				continue;
			rb = NULL;
			if (dq_event_resolve(e, &rb, &path, NULL, NULL,
			    NULL) == 0 && path != NULL &&
			    strstr(path, MARKER) != NULL)
				marked++;
			if (keep && rb != NULL &&
			    rb->drs_op == DQ_ROP_EXEC_INTERP) {
				keep = false;
				kept = e->de_id;
				(void)write(sock, "i", 1);
				continue;
			}
			(void)dq_reply_resolve_pass(q, e->de_id);
		}
	}
}

static void
eg_broker_start(struct eg_broker *b)
{
	struct eg_broker_hello hello;
	int sv[2];

	memset(b, 0, sizeof(*b));
	ATF_REQUIRE_EQ(0, socketpair(PF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0,
	    sv));
	b->pid = fork();
	ATF_REQUIRE(b->pid != -1);
	if (b->pid == 0) {
		(void)close(sv[0]);
		eg_broker_main(sv[1]);
		_exit(0);
	}
	(void)close(sv[1]);
	/*
	 * Close-on-fork in the test: a target forked later would hold the
	 * command socket open until its (held) exec ends, and the Broker
	 * would not see the end of input that eg_broker_stop() gives.
	 */
	ATF_REQUIRE_EQ(0, fcntl(sv[0], F_SETFD, FD_CLOEXEC | FD_CLOFORK));
	b->sock = sv[0];
	b->tokenfd = eg_recv_fd(b->sock, &hello, sizeof(hello));
	ATF_REQUIRE_EQ_MSG(0, hello.error, "Broker: open or mint: %s",
	    strerror(hello.error));
	ATF_REQUIRE(b->tokenfd != -1);
	b->token_id = hello.token_id;
	b->owner_token = hello.owner_token;
}

static uint64_t
eg_broker_marked(struct eg_broker *b)
{
	uint64_t n;

	ATF_REQUIRE_EQ(1, write(b->sock, "c", 1));
	ATF_REQUIRE_EQ((ssize_t)sizeof(n), dqt_read_full(b->sock, &n,
	    sizeof(n)));
	return (n);
}

/* The Broker enters jail jid ('j'); its errno. */
static int
eg_broker_jail(struct eg_broker *b, int jid)
{
	int error;

	ATF_REQUIRE_EQ(1, write(b->sock, "j", 1));
	ATF_REQUIRE_EQ((ssize_t)sizeof(jid), write(b->sock, &jid,
	    sizeof(jid)));
	ATF_REQUIRE_EQ((ssize_t)sizeof(error), dqt_read_full(b->sock, &error,
	    sizeof(error)));
	return (error);
}

/*
 * Hand the Broker fd ('x', fd -1 for none); it reads the descriptor and
 * tries to open path itself.
 */
static void
eg_broker_probe_fd(struct eg_broker *b, int fd, const char *path,
    struct eg_probe_res *res)
{
	struct eg_probe_req req;

	memset(&req, 0, sizeof(req));
	ATF_REQUIRE(strlcpy(req.path, path, sizeof(req.path)) <
	    sizeof(req.path));
	ATF_REQUIRE_EQ(1, write(b->sock, "x", 1));
	eg_send_fd(b->sock, fd, &req, sizeof(req));
	ATF_REQUIRE_EQ((ssize_t)sizeof(*res), dqt_read_full(b->sock, res,
	    sizeof(*res)));
}

/* The Broker is gone, and with it its queue and its tokens' life. */
static void
eg_broker_stop(struct eg_broker *b)
{
	int status;

	if (b->pid == 0)
		return;
	(void)close(b->sock);
	ATF_REQUIRE_EQ(b->pid, waitpid(b->pid, &status, 0));
	dqt_require_exit0(status, "Broker");
	b->pid = 0;
}

/* ATTACH naming tokenfd, with flags. */
static int
eg_attach(struct eg_guard *g, uint64_t id, int tokenfd, uint32_t flags)
{
	struct dq_exec_answer a;

	eg_answer_init(&a, DQ_EXEC_ATTACH);
	a.dxa_tokenfd = tokenfd;
	a.dxa_flags = flags;
	return (eg_reply_answer(g->q, id, &a));
}

static int
eg_pass(struct eg_guard *g, uint64_t id)
{
	struct dq_exec_answer a;

	eg_answer_init(&a, DQ_EXEC_PASS);
	return (eg_reply_answer(g->q, id, &a));
}

/*
 * BX-1a: the exec hold's caps and deadline
 */

ATF_TC_WITH_CLEANUP(hold_caps_sysctls);
ATF_TC_HEAD(hold_caps_sysctls, tc)
{
	atf_tc_set_md_var(tc, "descr", "BX-1a: security.execguard.hold_max, "
	    "hold_max_uid, hold_max_prison, holds and deadline_ms: defaults "
	    "and ranges (fails before BX-1a: the names do not exist)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(hold_caps_sysctls, tc)
{
	int max, max_uid, max_prison, max_host, deadline;

	max = eg_sysctl_int("security.execguard.hold_max");
	max_uid = eg_sysctl_int("security.execguard.hold_max_uid");
	max_prison = eg_sysctl_int("security.execguard.hold_max_prison");
	max_host = eg_sysctl_int("security.execguard.hold_max_host");
	deadline = eg_sysctl_int("security.execguard.deadline_ms");
	ATF_CHECK(max >= 1);
	ATF_CHECK_EQ_MSG(MIN(MAX(2, max / 4), max), max_uid,
	    "hold_max %d, uid %d", max, max_uid);
	ATF_CHECK_EQ_MSG(MIN(MAX(2, max / 4), max), max_prison,
	    "hold_max %d, prison %d", max, max_prison);
	/* The host's: half, and more than a uid's (owner, 2026-11-29). */
	ATF_CHECK_EQ_MSG(MIN(MAX(max / 2, MIN(MAX(2, max / 4), max) + 1), max),
	    max_host, "hold_max %d, host %d", max, max_host);
	ATF_CHECK_EQ(3000, deadline);
	ATF_CHECK_EQ(0, eg_sysctl_int("security.execguard.holds"));

	ATF_CHECK_EQ(EINVAL, eg_sysctl_set("security.execguard.deadline_ms",
	    99));
	ATF_CHECK_EQ(EINVAL, eg_sysctl_set("security.execguard.deadline_ms",
	    EG_DEADLINE_MAX_MS + 1));
	ATF_CHECK_EQ(0, eg_sysctl_set("security.execguard.deadline_ms", 100));
	ATF_CHECK_EQ(100, eg_sysctl_int("security.execguard.deadline_ms"));
	ATF_CHECK_EQ(0, eg_sysctl_set("security.execguard.deadline_ms",
	    deadline));
	ATF_CHECK_EQ(EINVAL, eg_sysctl_set(
	    "security.execguard.hold_max_prison", 0));
	ATF_CHECK_EQ(EINVAL, eg_sysctl_set(
	    "security.execguard.hold_max_prison", max + 1));
	ATF_CHECK_EQ(0, eg_sysctl_set("security.execguard.hold_max_prison",
	    max_prison));
	ATF_CHECK_EQ(EINVAL, eg_sysctl_set(
	    "security.execguard.hold_max_host", 0));
	ATF_CHECK_EQ(EINVAL, eg_sysctl_set(
	    "security.execguard.hold_max_host", max + 1));
	ATF_CHECK_EQ(0, eg_sysctl_set("security.execguard.hold_max_host",
	    max_host));
	ATF_CHECK_EQ(EINVAL, eg_sysctl_set("security.execguard.hold_max", 0));
	ATF_CHECK_EQ(EINVAL, eg_sysctl_set("security.execguard.hold_max",
	    max + 1));
	ATF_CHECK_EQ(EINVAL, eg_sysctl_set("security.execguard.hold_max_uid",
	    0));
	ATF_CHECK_EQ(EINVAL, eg_sysctl_set("security.execguard.hold_max_uid",
	    max + 1));
	ATF_CHECK_EQ(0, eg_sysctl_set("security.execguard.hold_max_uid",
	    max_uid));
	ATF_CHECK_EQ(EPERM, sysctlbyname("security.execguard.holds", NULL,
	    NULL, &max, sizeof(max)) == 0 ? 0 : errno);
}
ATF_TC_CLEANUP(hold_caps_sysctls, tc)
{

	eg_caps_reset();
}

/*
 * BX-3: the binding
 */

ATF_TC(bind_root_by_tier);
ATF_TC_HEAD(bind_root_by_tier, tc)
{
	atf_tc_set_md_var(tc, "descr", "BX-3 K1/K3: root that is not Core "
	    "cannot bind the guard queue (EPERM); on a test kernel with test "
	    "access it can, and kern.dq.execguard.{bound,pid} say so");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(bind_root_by_tier, tc)
{
	int error, q;

	q = dqt_open_queue();
	error = eg_bind(q, 0);
	if (!eg_knob_tier()) {
		ATF_CHECK_EQ_MSG(EPERM, error, "bind: %s", strerror(error));
		ATF_CHECK_EQ(0, eg_sysctl_int("kern.dq.execguard.bound"));
		(void)close(q);
		return;
	}
	ATF_REQUIRE_EQ_MSG(0, error, "bind: %s", strerror(error));
	ATF_CHECK_EQ(1, eg_sysctl_int("kern.dq.execguard.bound"));
	ATF_CHECK_EQ(getpid(), eg_sysctl_int("kern.dq.execguard.pid"));
	(void)close(q);
	/* The queue's death ends the binding at once (the die section). */
	ATF_CHECK_EQ(0, eg_sysctl_int("kern.dq.execguard.bound"));
	ATF_CHECK_EQ(0, eg_sysctl_int("kern.dq.execguard.pid"));
}

ATF_TC(bind_unprivileged);
ATF_TC_HEAD(bind_unprivileged, tc)
{
	atf_tc_set_md_var(tc, "descr", "BX-3: a queue owner that gave up "
	    "root cannot bind it, on any kernel (EPERM)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(bind_unprivileged, tc)
{
	int error, q;

	q = dqt_open_queue();
	ATF_REQUIRE_EQ(0, setgid(PIN_USER));
	ATF_REQUIRE_EQ(0, setuid(PIN_USER));
	error = eg_bind(q, 0);
	ATF_CHECK_EQ_MSG(EPERM, error, "bind: %s", strerror(error));
}

ATF_TC(bind_twice);
ATF_TC_HEAD(bind_twice, tc)
{
	atf_tc_set_md_var(tc, "descr", "BX-3 K4: one guard at a time: a "
	    "second queue, of the same or another process, is EBUSY");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(bind_twice, tc)
{
	int error, q1, q2, status;
	pid_t pid;

	eg_require_knob_tier();
	q1 = dqt_open_queue();
	q2 = dqt_open_queue();
	ATF_REQUIRE_EQ(0, eg_bind(q1, 0));
	error = eg_bind(q2, 0);
	ATF_CHECK_EQ_MSG(EBUSY, error, "same process: %s", strerror(error));
	error = eg_bind(q1, 0);
	ATF_CHECK_EQ_MSG(EBUSY, error, "the bound queue again: %s",
	    strerror(error));
	pid = fork();
	ATF_REQUIRE(pid != -1);
	if (pid == 0) {
		int q;

		q = dq_open();
		_exit(q == -1 ? 2 : eg_bind(q, 0) == EBUSY ? 0 : 1);
	}
	ATF_REQUIRE_EQ(pid, waitpid(pid, &status, 0));
	dqt_require_exit0(status, "another process binds: EBUSY");
}

ATF_TC(bind_invalid);
ATF_TC_HEAD(bind_invalid, tc)
{
	atf_tc_set_md_var(tc, "descr", "BX-3 K5: EXECGUARD_BIND refuses a "
	    "jail (the reserved hook), unknown flags, another version and a "
	    "non-zero pad with EINVAL");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(bind_invalid, tc)
{
	struct dq_execguard_bind b;
	int q;

	eg_require_knob_tier();
	q = dqt_open_queue();
	memset(&b, 0, sizeof(b));
	b.dgb_version = DQ_API_VERSION;
	b.dgb_jid = 1;
	ATF_CHECK_ERRNO(EINVAL, ioctl(q, DQ_IOC_EXECGUARD_BIND, &b) == -1);
	b.dgb_jid = 0;
	b.dgb_flags = 0x2;
	ATF_CHECK_ERRNO(EINVAL, ioctl(q, DQ_IOC_EXECGUARD_BIND, &b) == -1);
	b.dgb_flags = 0;
	b.dgb_version = DQ_API_VERSION + 1;
	ATF_CHECK_ERRNO(EINVAL, ioctl(q, DQ_IOC_EXECGUARD_BIND, &b) == -1);
	b.dgb_version = DQ_API_VERSION;
	b.dgb_pad0 = 1;
	ATF_CHECK_ERRNO(EINVAL, ioctl(q, DQ_IOC_EXECGUARD_BIND, &b) == -1);
	ATF_CHECK_EQ(0, eg_sysctl_int("kern.dq.execguard.bound"));
}

ATF_TC(guard_ioctls_need_guard);
ATF_TC_HEAD(guard_ioctls_need_guard, tc)
{
	atf_tc_set_md_var(tc, "descr", "BX-3 K7/T9: ARM, WATCH, TOKEN_INFO, "
	    "EXEC_FD and OFFER_CHECK on a queue that is not the guard's are "
	    "EPERM, with and without a bound guard");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(guard_ioctls_need_guard, tc)
{
	struct dq_attach_token_info ti;
	struct dq_execguard_watch w;
	struct eg_broker b;
	uint32_t result;
	int fd, guard, i, q;

	eg_require_knob_tier();
	eg_broker_start(&b);
	q = dqt_open_queue();
	memset(&w, 0, sizeof(w));
	w.dgw_version = DQ_API_VERSION;
	for (i = 0; i < 2; i++) {
		guard = -1;
		if (i == 1) {
			guard = dqt_open_queue();
			ATF_REQUIRE_EQ(0, eg_bind(guard, 0));
		}
		ATF_CHECK_EQ(EPERM, eg_arm(q));
		ATF_CHECK_ERRNO(EPERM, ioctl(q, DQ_IOC_EXECGUARD_WATCH,
		    &w) == -1);
		ATF_CHECK_EQ(EPERM, eg_token_info(q, b.tokenfd, &ti));
		ATF_CHECK_EQ(EPERM, eg_exec_fd(q, 1, DQ_EXEC_FD_IMAGE, -1,
		    &fd));
		ATF_CHECK_EQ(EPERM, eg_offer_check(q, 1, b.tokenfd, &result));
		if (guard != -1)
			(void)close(guard);
	}
	eg_broker_stop(&b);
}

ATF_TC(rebind_after_exit);
ATF_TC_HEAD(rebind_after_exit, tc)
{
	atf_tc_set_md_var(tc, "descr", "BX-3 K8: when the guard process "
	    "exits its binding is gone by the time its parent reaps it; a "
	    "new guard binds at once");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(rebind_after_exit, tc)
{
	int error, q, status;
	pid_t pid;

	eg_require_knob_tier();
	pid = fork();
	ATF_REQUIRE(pid != -1);
	if (pid == 0) {
		q = dq_open();
		_exit(q == -1 ? 2 : eg_bind(q, 0) == 0 ? 0 : 1);
	}
	ATF_REQUIRE_EQ(pid, waitpid(pid, &status, 0));
	dqt_require_exit0(status, "the first guard binds");
	q = dqt_open_queue();
	error = eg_bind(q, 0);
	ATF_CHECK_EQ_MSG(0, error, "rebind: %s", strerror(error));
}

/* rfork(RFPROC) without RFFDG: a child that shares the table, idle. */
static pid_t
eg_sharer(int *gop)
{
	int go[2];
	pid_t pid;
	char c;

	ATF_REQUIRE_EQ(0, pipe(go));
	pid = rfork(RFPROC);
	ATF_REQUIRE(pid != -1);
	if (pid == 0) {
		(void)read(go[0], &c, 1);
		_exit(0);
	}
	*gop = go[1];
	return (pid);
}

ATF_TC(bind_shared_table);
ATF_TC_HEAD(bind_shared_table, tc)
{
	atf_tc_set_md_var(tc, "descr", "BX-3 K10: a guard whose descriptor "
	    "table is shared (rfork without RFFDG) cannot bind (EBUSY); once "
	    "the sharer is gone it can");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(bind_shared_table, tc)
{
	int error, go, q, status;
	pid_t pid;

	eg_require_knob_tier();
	q = dqt_open_queue();
	pid = eg_sharer(&go);
	error = eg_bind(q, 0);
	ATF_CHECK_EQ_MSG(EBUSY, error, "shared table: %s", strerror(error));
	(void)close(go);
	ATF_REQUIRE_EQ(pid, waitpid(pid, &status, 0));
	error = eg_bind(q, 0);
	ATF_CHECK_EQ_MSG(0, error, "unshared: %s", strerror(error));
}

ATF_TC(prepare_arm);
ATF_TC_HEAD(prepare_arm, tc)
{
	atf_tc_set_md_var(tc, "descr", "BX-3 K12, BX-4a D7: a guard bound "
	    "with PREPARE is not consulted (an exec runs, noguard +1) until "
	    "ARM; a second ARM is EALREADY; WATCH and TOKEN_INFO work while "
	    "prepared");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(prepare_arm, tc)
{
	struct dq_attach_token_info ti;
	struct dq_execguard_watch w;
	struct eg_broker b;
	struct eg_guard g;
	struct eg_target t;
	struct eg_run r;
	struct eg_ev ev;
	uint64_t noguard, posted;

	eg_require_knob_tier();
	eg_image(tc);
	eg_broker_start(&b);
	eg_guard_start(&g, DQ_EXECGUARD_F_PREPARE);
	memset(&w, 0, sizeof(w));
	w.dgw_version = DQ_API_VERSION;
	ATF_CHECK_MSG(ioctl(g.q, DQ_IOC_EXECGUARD_WATCH, &w) == 0, "WATCH: %s",
	    strerror(errno));
	ATF_CHECK_EQ(0, eg_token_info(g.q, b.tokenfd, &ti));
	ATF_CHECK_EQ(DQ_TOKEN_LIVE, ti.dti_state);

	noguard = eg_counter("noguard");
	posted = eg_counter("posted");
	eg_target_start(&t, "./image", eg_argv, NULL, NULL);
	eg_guard_target(&g, t.pid, EG_HOLD);
	eg_target_go(&t);
	eg_target_finish(&t, &r);
	eg_check_ran(&r, "nnp=0");
	ATF_CHECK(eg_counter("noguard") > noguard);
	pthread_mutex_lock(&g.mtx);
	ATF_CHECK_EQ(0, g.target_events);
	pthread_mutex_unlock(&g.mtx);

	ATF_REQUIRE_EQ(0, eg_arm(g.q));
	ATF_CHECK_EQ(EALREADY, eg_arm(g.q));
	eg_held_target(&g, &t, NULL, NULL, &ev);
	ATF_CHECK(eg_counter("posted") > posted);
	ATF_CHECK_EQ(0, eg_pass(&g, ev.id));
	eg_target_finish(&t, &r);
	eg_check_ran(&r, "nnp=0");
	eg_guard_stop(&g);
	eg_broker_stop(&b);
}

ATF_TC(watch_validation);
ATF_TC_HEAD(watch_validation, tc)
{
	atf_tc_set_md_var(tc, "descr", "BX-3: EXECGUARD_WATCH refuses more "
	    "than 16 entries, unknown flags and another version (EINVAL) and "
	    "a jail that does not exist (ESRCH); an empty list watches "
	    "every prison");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(watch_validation, tc)
{
	struct dq_execguard_watch w;
	int q;

	eg_require_knob_tier();
	q = dqt_open_queue();
	ATF_REQUIRE_EQ(0, eg_bind(q, DQ_EXECGUARD_F_PREPARE));
	memset(&w, 0, sizeof(w));
	w.dgw_version = DQ_API_VERSION;
	ATF_CHECK_MSG(ioctl(q, DQ_IOC_EXECGUARD_WATCH, &w) == 0, "WATCH: %s",
	    strerror(errno));
	w.dgw_count = DQ_EXECGUARD_WATCH_MAX + 1;
	ATF_CHECK_ERRNO(EINVAL, ioctl(q, DQ_IOC_EXECGUARD_WATCH, &w) == -1);
	w.dgw_count = 1;
	w.dgw_jid[0] = 0;
	w.dgw_flags[0] = 0x2;
	ATF_CHECK_ERRNO(EINVAL, ioctl(q, DQ_IOC_EXECGUARD_WATCH, &w) == -1);
	w.dgw_flags[0] = DQ_WATCH_SUBJAILS;
	ATF_CHECK_MSG(ioctl(q, DQ_IOC_EXECGUARD_WATCH, &w) == 0, "WATCH: %s",
	    strerror(errno));
	w.dgw_jid[0] = 999999;
	ATF_CHECK_ERRNO(ESRCH, ioctl(q, DQ_IOC_EXECGUARD_WATCH, &w) == -1);
	w.dgw_jid[0] = 0;
	w.dgw_version = DQ_API_VERSION + 1;
	ATF_CHECK_ERRNO(EINVAL, ioctl(q, DQ_IOC_EXECGUARD_WATCH, &w) == -1);
}

/*
 * BX-3: exec attach tokens
 */

ATF_TC(mint_root_by_tier);
ATF_TC_HEAD(mint_root_by_tier, tc)
{
	atf_tc_set_md_var(tc, "descr", "BX-3 T1/T2: root without the "
	    "Broker roles cannot mint an exec attach token (EPERM); on a test "
	    "kernel with test access it can: a close-on-exec descriptor, a "
	    "token id and the queue's owner token");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(mint_root_by_tier, tc)
{
	uint64_t id, owner;
	int error, fd, q;

	q = dqt_open_queue();
	error = eg_mint(q, &fd, &id, &owner);
	if (!eg_knob_tier()) {
		ATF_CHECK_EQ_MSG(EPERM, error, "mint: %s", strerror(error));
		return;
	}
	ATF_REQUIRE_EQ_MSG(0, error, "mint: %s", strerror(error));
	ATF_CHECK(fd >= 0);
	ATF_CHECK(id != 0);
	ATF_CHECK(owner != 0);
	ATF_CHECK_EQ(FD_CLOEXEC, fcntl(fd, F_GETFD) & FD_CLOEXEC);
	/* Several tokens are the same right. */
	ATF_CHECK_EQ(0, eg_mint(q, &fd, &id, &owner));
}

ATF_TC(mint_invalid);
ATF_TC_HEAD(mint_invalid, tc)
{
	atf_tc_set_md_var(tc, "descr", "BX-3 T3: no token is minted on the "
	    "guard queue, or with flags or another version (EINVAL)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(mint_invalid, tc)
{
	struct dq_attach_token t;
	int fd, q;

	eg_require_knob_tier();
	q = dqt_open_queue();
	memset(&t, 0, sizeof(t));
	t.dat_version = DQ_API_VERSION;
	t.dat_flags = 1;
	ATF_CHECK_ERRNO(EINVAL, ioctl(q, DQ_IOC_EXEC_ATTACH_TOKEN, &t) == -1);
	t.dat_flags = 0;
	t.dat_version = DQ_API_VERSION + 1;
	ATF_CHECK_ERRNO(EINVAL, ioctl(q, DQ_IOC_EXEC_ATTACH_TOKEN, &t) == -1);
	ATF_REQUIRE_EQ(0, eg_bind(q, 0));
	ATF_CHECK_EQ(EINVAL, eg_mint(q, &fd, NULL, NULL));
}

ATF_TC(token_info);
ATF_TC_HEAD(token_info, tc)
{
	atf_tc_set_md_var(tc, "descr", "BX-3 T4: TOKEN_INFO reports a "
	    "token LIVE with its owner, and DEAD once the Broker's queue has "
	    "died; a descriptor that is not a token is EBADF");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(token_info, tc)
{
	struct dq_attach_token_info ti;
	struct eg_broker b;
	int p[2], q;
	pid_t bpid;

	eg_require_knob_tier();
	eg_broker_start(&b);
	q = dqt_open_queue();
	ATF_REQUIRE_EQ(0, eg_bind(q, DQ_EXECGUARD_F_PREPARE));
	ATF_REQUIRE_EQ(0, eg_token_info(q, b.tokenfd, &ti));
	ATF_CHECK_EQ(DQ_TOKEN_LIVE, ti.dti_state);
	ATF_CHECK_EQ(b.pid, ti.dti_owner_pid);
	ATF_CHECK_EQ(0, ti.dti_owner_jid);
	ATF_CHECK_EQ(b.token_id, ti.dti_token_id);
	ATF_CHECK_EQ(b.owner_token, ti.dti_owner_token);
	bpid = b.pid;
	eg_broker_stop(&b);
	ATF_REQUIRE_EQ(0, eg_token_info(q, b.tokenfd, &ti));
	ATF_CHECK_EQ(DQ_TOKEN_DEAD, ti.dti_state);
	ATF_CHECK_EQ(bpid, ti.dti_owner_pid);
	ATF_REQUIRE_EQ(0, pipe(p));
	ATF_CHECK_EQ(EBADF, eg_token_info(q, p[0], &ti));
	ATF_CHECK_EQ(EBADF, eg_token_info(q, -1, &ti));
}

/*
 * BX-4a: decisions
 */

ATF_TC(decide_pass);
ATF_TC_HEAD(decide_pass, tc)
{
	atf_tc_set_md_var(tc, "descr", "BX-4a: a held exec is posted with "
	    "the process and the image (pid, ids, argv, the image's identity, "
	    "the deadline), PASS runs it unattached, and EXEC_RESULT reports "
	    "it");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(decide_pass, tc)
{
	struct dq_exec_result res;
	struct timespec now;
	struct eg_guard g;
	struct eg_target t;
	struct eg_run r;
	struct eg_ev ev;
	struct stat sb;
	uint64_t now_ns, deadline_ms;

	eg_require_knob_tier();
	eg_image(tc);
	ATF_REQUIRE_EQ(0, stat("image", &sb));
	eg_guard_start(&g, 0);
	eg_held_target(&g, &t, NULL, NULL, &ev);
	ATF_REQUIRE_EQ(0, clock_gettime(CLOCK_MONOTONIC, &now));
	now_ns = (uint64_t)now.tv_sec * 1000000000 + (uint64_t)now.tv_nsec;
	deadline_ms = (uint64_t)eg_sysctl_int("security.execguard.deadline_ms");

	ATF_CHECK_EQ(DQ_EXEC_EVENT_VERSION, ev.ev.dxe_version);
	ATF_CHECK_EQ(t.pid, ev.ev.dxe_pid);
	ATF_CHECK_EQ(t.pid, ev.caller.dc_pid);
	ATF_CHECK_EQ(getuid(), ev.ev.dxe_ruid);
	ATF_CHECK_EQ(DQ_EXEC_ABI_NATIVE, ev.ev.dxe_abi);
	ATF_CHECK_EQ((uint64_t)sb.st_ino, ev.ev.dxe_image.def_fileid);
	ATF_CHECK_EQ((uint64_t)sb.st_size, ev.ev.dxe_image.def_size);
	ATF_CHECK_EQ(sb.st_mode, ev.ev.dxe_image.def_mode);
	ATF_CHECK_EQ(2, ev.ev.dxe_argc);
	ATF_CHECK_EQ(0, ev.ev.dxe_flags & (DQ_EXEC_F_SCRIPT |
	    DQ_EXEC_F_SETID | DQ_EXEC_F_QUEUE_OWNER | DQ_EXEC_F_TRANSITION));
	ATF_CHECK(ev.ev.dxe_deadline_ns > now_ns);
	ATF_CHECK(ev.ev.dxe_deadline_ns <= now_ns + deadline_ms * 1000000);
	ATF_CHECK_STREQ("./image", eg_ev_string(&ev, 0));
	ATF_CHECK_EQ(strlen("./image"), ev.ev.dxe_named_len);

	ATF_CHECK_EQ(0, eg_pass(&g, ev.id));
	eg_target_finish(&t, &r);
	eg_check_ran(&r, "nnp=0");
	eg_guard_wait_result(&g, &res);
	ATF_CHECK_EQ(ev.id, res.dxr_event);
	ATF_CHECK_EQ(0, res.dxr_errno);
	ATF_CHECK_EQ(0, res.dxr_flags & DQ_EXEC_R_ATTACHED);
	eg_guard_stop(&g);
}

ATF_TC(decide_deny);
ATF_TC_HEAD(decide_deny, tc)
{
	atf_tc_set_md_var(tc, "descr", "BX-4a: DENY fails the exec with "
	    "EACCES or EPERM; any other errno (ENOEXEC) is refused at the "
	    "REPLY (EINVAL) and the event stays pending");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(decide_deny, tc)
{
	static const int errs[] = { EACCES, EPERM };
	struct dq_exec_answer a;
	struct eg_guard g;
	struct eg_target t;
	struct eg_run r;
	struct eg_ev ev;
	unsigned i;

	eg_require_knob_tier();
	eg_image(tc);
	eg_guard_start(&g, 0);
	for (i = 0; i < nitems(errs); i++) {
		eg_held_target(&g, &t, NULL, NULL, &ev);
		eg_answer_init(&a, DQ_EXEC_DENY);
		a.dxa_errno = ENOEXEC;
		ATF_CHECK_EQ(EINVAL, eg_reply_answer(g.q, ev.id, &a));
		a.dxa_errno = errs[i];
		ATF_CHECK_EQ(0, eg_reply_answer(g.q, ev.id, &a));
		eg_target_finish(&t, &r);
		ATF_CHECK_EQ_MSG(errs[i], r.exec_errno, "exec: %s",
		    strerror(r.exec_errno));
	}
	eg_guard_stop(&g);
}

ATF_TC(reply_validation);
ATF_TC_HEAD(reply_validation, tc)
{
	atf_tc_set_md_var(tc, "descr", "BX-4a (4.8.1): malformed answers "
	    "are refused at the REPLY and leave the event pending: a valid "
	    "PASS afterwards runs the exec");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(reply_validation, tc)
{
	struct dq_exec_answer a;
	struct eg_guard g;
	struct eg_target t;
	struct eg_run r;
	struct eg_ev ev;
	int p[2];

	eg_require_knob_tier();
	eg_image(tc);
	ATF_REQUIRE_EQ(0, pipe(p));
	eg_guard_start(&g, 0);
	eg_held_target(&g, &t, NULL, NULL, &ev);

	eg_answer_init(&a, DQ_EXEC_PASS);
	ATF_CHECK_EQ(EINVAL, eg_reply_raw(g.q, ev.id, 0, &a, sizeof(a) - 8));
	ATF_CHECK_EQ(EINVAL, eg_reply_raw(g.q, ev.id, EACCES, NULL, 0));
	a.dxa_verdict = 0;
	ATF_CHECK_EQ(EINVAL, eg_reply_answer(g.q, ev.id, &a));
	a.dxa_verdict = 4;
	ATF_CHECK_EQ(EINVAL, eg_reply_answer(g.q, ev.id, &a));
	eg_answer_init(&a, DQ_EXEC_PASS);
	a.dxa_flags = 0x2;
	ATF_CHECK_EQ(EINVAL, eg_reply_answer(g.q, ev.id, &a));
	/* No verdict cache yet: a MUTE would be a promise not kept. */
	a.dxa_flags = DQ_EXEC_A_MUTE;
	ATF_CHECK_EQ(EINVAL, eg_reply_answer(g.q, ev.id, &a));
	eg_answer_init(&a, DQ_EXEC_PASS);
	a.dxa_spare = 1;
	ATF_CHECK_EQ(EINVAL, eg_reply_answer(g.q, ev.id, &a));
	eg_answer_init(&a, DQ_EXEC_PASS);
	a.dxa_pad0 = 1;
	ATF_CHECK_EQ(EINVAL, eg_reply_answer(g.q, ev.id, &a));
	eg_answer_init(&a, DQ_EXEC_PASS);
	a.dxa_bootfd = 0;
	ATF_CHECK_EQ(EINVAL, eg_reply_answer(g.q, ev.id, &a));
	eg_answer_init(&a, DQ_EXEC_PASS);
	a.dxa_errno = EACCES;
	ATF_CHECK_EQ(EINVAL, eg_reply_answer(g.q, ev.id, &a));
	eg_answer_init(&a, DQ_EXEC_PASS);
	a.dxa_tokenfd = p[0];
	ATF_CHECK_EQ(EINVAL, eg_reply_answer(g.q, ev.id, &a));
	eg_answer_init(&a, DQ_EXEC_DENY);
	a.dxa_errno = EACCES;
	a.dxa_rootfd = p[0];
	ATF_CHECK_EQ(EINVAL, eg_reply_answer(g.q, ev.id, &a));
	/* ATTACH without a token, or naming a pipe. */
	ATF_CHECK_EQ(EBADF, eg_attach(&g, ev.id, -1, 0));
	ATF_CHECK_EQ(EBADF, eg_attach(&g, ev.id, p[0], 0));

	ATF_CHECK_EQ(0, eg_pass(&g, ev.id));
	ATF_CHECK_EQ(ESRCH, eg_pass(&g, ev.id));
	eg_target_finish(&t, &r);
	eg_check_ran(&r, "nnp=0");
	eg_guard_stop(&g);
}

ATF_TC(decide_attach);
ATF_TC_HEAD(decide_attach, tc)
{
	atf_tc_set_md_var(tc, "descr", "BX-4a E2 (P1/P2 flip): ATTACH with "
	    "a Broker's token attaches the exec at its commit: the image runs "
	    "with PROC_NO_NEW_PRIVS, its lookups reach the Broker, and "
	    "EXEC_RESULT says ATTACHED with the token's id");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(decide_attach, tc)
{
	struct dq_exec_result res;
	struct eg_broker b;
	struct eg_guard g;
	struct eg_target t;
	struct eg_run r;
	struct eg_ev ev;
	uint64_t attached;
	int error;

	eg_require_knob_tier();
	eg_image(tc);
	eg_broker_start(&b);
	eg_guard_start(&g, 0);
	attached = eg_counter("attach_commit");
	eg_held_target(&g, &t, NULL, NULL, &ev);
	error = eg_attach(&g, ev.id, b.tokenfd, 0);
	ATF_REQUIRE_EQ_MSG(0, error, "ATTACH: %s", strerror(error));
	eg_target_finish(&t, &r);
	eg_check_ran(&r, "nnp=1");
	ATF_CHECK(eg_broker_marked(&b) >= 1);
	eg_guard_wait_result(&g, &res);
	ATF_CHECK_EQ(0, res.dxr_errno);
	ATF_CHECK_EQ(DQ_EXEC_R_ATTACHED, res.dxr_flags & DQ_EXEC_R_ATTACHED);
	ATF_CHECK_EQ(b.token_id, res.dxr_token_id);
	ATF_CHECK_EQ(attached + 1, eg_counter("attach_commit"));
	eg_guard_stop(&g);
	eg_broker_stop(&b);
}

/*
 * D336 keeps the library directories (fix/attach-keeps-libdirs): a
 * capability-mode program whose exec the guard attaches runs, and holds no
 * authority but its grant's library directories.
 */

static void
pre_cap_enter(void *arg __unused)
{

	if (cap_enter() != 0)
		_exit(124);
}

static char *ld_argv[] = { __DECONST(char *, LD_IMAGE), NULL };

/* Run the image under a fresh grant; ATTACH it with tokenfd, or PASS. */
static void
eg_libdir_run(struct eg_guard *g, int issuer, int image,
    int tokenfd, struct ld_report *rep, char *status, size_t len)
{
	struct ld_gate gate;
	struct eg_target t;
	struct eg_run r;
	struct eg_ev ev;
	char line[512];
	int error, grant;

	grant = ld_grant(issuer, image, CAP_AUTH_ROLE_RESPONSIBILITY);
	ld_gate_open(&gate);
	eg_target_start_how(&t, NULL, image, grant, ld_argv, pre_cap_enter,
	    NULL);
	ld_gate_restore(&gate);
	ATF_REQUIRE_EQ(0, close(grant));
	eg_guard_target(g, t.pid, EG_HOLD);
	eg_target_go(&t);
	eg_guard_wait_event(g, 1, &ev);
	error = tokenfd != -1 ? eg_attach(g, ev.id, tokenfd, 0) :
	    eg_pass(g, ev.id);
	ATF_REQUIRE_EQ_MSG(0, error, "%s: %s", tokenfd != -1 ? "ATTACH" :
	    "PASS", strerror(error));
	/* The image's line, then its flags while it waits on the gate. */
	ld_read_report(t.out, line, sizeof(line));
	ld_parse(line, rep);
	if (rep->reached)
		rep->nnp = ld_nnp(t.pid);
	ld_gate_release(&gate);
	eg_target_finish(&t, &r);
	ATF_REQUIRE_MSG(r.exec_errno == 0, "exec: %s", strerror(r.exec_errno));
	(void)dqt_status_str(r.status, status, len);
	if (rep->reached)
		ATF_CHECK_MSG(WIFEXITED(r.status) && WEXITSTATUS(r.status) == 0,
		    "the image: %s", status);
}

ATF_TC(decide_attach_capmode_libdirs);
ATF_TC_HEAD(decide_attach_capmode_libdirs, tc)
{
	atf_tc_set_md_var(tc, "descr", "D336 (fix/attach-keeps-libdirs): a "
	    "dynamically linked image executed in capability mode under a "
	    "launch grant (library directories /lib and /usr/lib, role "
	    "RESPONSIBILITY), its exec ATTACHed by the guard, reaches main: "
	    "auth_libdir(0) answers; the grant reads invalid, "
	    "P2_NO_NEW_PRIVS is set and a third-party responsibility_set(2) is "
	    "EPERM.  (+) The same run answered PASS: the grant is valid, no "
	    "P2_NO_NEW_PRIVS, the role works");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(decide_attach_capmode_libdirs, tc)
{
	struct ld_report rep;
	struct eg_broker b;
	struct eg_guard g;
	char status[64];
	uint64_t attached;
	int image, issuer;

	eg_require_knob_tier();
	issuer = ld_require_issuer(tc);
	image = ld_image(tc);
	eg_broker_start(&b);
	eg_guard_start(&g, 0);
	attached = eg_counter("attach_commit");
	eg_libdir_run(&g, issuer, image, b.tokenfd, &rep, status,
	    sizeof(status));
	ld_check_attached(&rep, status, "ATTACH");
	ATF_CHECK_EQ(attached + 1, eg_counter("attach_commit"));
	/* (+) */
	eg_libdir_run(&g, issuer, image, -1, &rep, status, sizeof(status));
	ld_check_unattached(&rep, status, "PASS");
	eg_guard_stop(&g);
	eg_broker_stop(&b);
	ATF_REQUIRE_EQ(0, close(image));
	ATF_REQUIRE_EQ(0, close(issuer));
}

static void
pre_open_dir(void *arg)
{
	int fd, flags;

	flags = *(int *)arg;
	fd = open(".", O_DIRECTORY | O_RDONLY | flags);
	if (fd == -1)
		_exit(124);
}

ATF_TC(decide_attach_nodirs);
ATF_TC_HEAD(decide_attach_nodirs, tc)
{
	atf_tc_set_md_var(tc, "descr", "BX-4a F1: ATTACH with NODIRS (0x8, "
	    "its own bit) refuses a process holding an open directory at the "
	    "commit (the exec fails EPERM, unattached); a close-on-exec one "
	    "does not count");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(decide_attach_nodirs, tc)
{
	struct eg_broker b;
	struct eg_guard g;
	struct eg_target t;
	struct eg_run r;
	struct eg_ev ev;
	int flags;

	eg_require_knob_tier();
	eg_image(tc);
	eg_broker_start(&b);
	eg_guard_start(&g, 0);
	flags = 0;
	eg_held_target(&g, &t, pre_open_dir, &flags, &ev);
	ATF_REQUIRE_EQ(0, eg_attach(&g, ev.id, b.tokenfd, DQ_EXEC_A_NODIRS));
	eg_target_finish(&t, &r);
	ATF_CHECK_EQ_MSG(EPERM, r.exec_errno, "exec: %s",
	    strerror(r.exec_errno));
	flags = O_CLOEXEC;
	eg_held_target(&g, &t, pre_open_dir, &flags, &ev);
	ATF_REQUIRE_EQ(0, eg_attach(&g, ev.id, b.tokenfd, DQ_EXEC_A_NODIRS));
	eg_target_finish(&t, &r);
	eg_check_ran(&r, "nnp=1");
	eg_guard_stop(&g);
	eg_broker_stop(&b);
}

ATF_TC(decide_attach_dead_token);
ATF_TC_HEAD(decide_attach_dead_token, tc)
{
	atf_tc_set_md_var(tc, "descr", "BX-4a T5: ATTACH with the token of "
	    "a Broker that is gone is ESRCH at the REPLY; the event stays "
	    "pending and PASS runs it");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(decide_attach_dead_token, tc)
{
	struct eg_broker b;
	struct eg_guard g;
	struct eg_target t;
	struct eg_run r;
	struct eg_ev ev;
	uint32_t result;

	eg_require_knob_tier();
	eg_image(tc);
	eg_broker_start(&b);
	eg_guard_start(&g, 0);
	eg_held_target(&g, &t, NULL, NULL, &ev);
	eg_broker_stop(&b);
	ATF_CHECK_EQ(0, eg_offer_check(g.q, ev.id, b.tokenfd, &result));
	ATF_CHECK_EQ(ESRCH, result);
	ATF_CHECK_EQ(ESRCH, eg_attach(&g, ev.id, b.tokenfd, 0));
	ATF_CHECK_EQ(0, eg_pass(&g, ev.id));
	eg_target_finish(&t, &r);
	eg_check_ran(&r, "nnp=0");
	eg_guard_stop(&g);
}

static void
pre_open_queue(void *arg __unused)
{

	if (dq_open() == -1)
		_exit(124);
}

ATF_TC(decide_queue_owner);
ATF_TC_HEAD(decide_queue_owner, tc)
{
	atf_tc_set_md_var(tc, "descr", "BX-4a E49: the exec of a queue owner "
	    "is flagged QUEUE_OWNER; OFFER_CHECK and ATTACH say EINVAL; PASS "
	    "runs it");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(decide_queue_owner, tc)
{
	struct eg_broker b;
	struct eg_guard g;
	struct eg_target t;
	struct eg_run r;
	struct eg_ev ev;
	uint32_t result;

	eg_require_knob_tier();
	eg_image(tc);
	eg_broker_start(&b);
	eg_guard_start(&g, 0);
	eg_held_target(&g, &t, pre_open_queue, NULL, &ev);
	ATF_CHECK(ev.ev.dxe_flags & DQ_EXEC_F_QUEUE_OWNER);
	ATF_CHECK_EQ(0, eg_offer_check(g.q, ev.id, b.tokenfd, &result));
	ATF_CHECK_EQ(EINVAL, result);
	ATF_CHECK_EQ(EINVAL, eg_attach(&g, ev.id, b.tokenfd, 0));
	ATF_CHECK_EQ(0, eg_pass(&g, ev.id));
	eg_target_finish(&t, &r);
	eg_check_ran(&r, "nnp=0");
	eg_guard_stop(&g);
	eg_broker_stop(&b);
}

ATF_TC(offer_check);
ATF_TC_HEAD(offer_check, tc)
{
	atf_tc_set_md_var(tc, "descr", "BX-4a (4.8.6): OFFER_CHECK answers "
	    "0 for a live root Broker's token; the ioctl itself fails only "
	    "for an unknown event (ENOENT) or a descriptor that is not a "
	    "token (EBADF)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(offer_check, tc)
{
	struct eg_broker b;
	struct eg_guard g;
	struct eg_target t;
	struct eg_run r;
	struct eg_ev ev;
	uint32_t result;
	int p[2];

	eg_require_knob_tier();
	eg_image(tc);
	ATF_REQUIRE_EQ(0, pipe(p));
	eg_broker_start(&b);
	eg_guard_start(&g, 0);
	eg_held_target(&g, &t, NULL, NULL, &ev);
	result = 12345;
	ATF_CHECK_EQ(0, eg_offer_check(g.q, ev.id, b.tokenfd, &result));
	ATF_CHECK_EQ(0, result);
	ATF_CHECK_EQ(EBADF, eg_offer_check(g.q, ev.id, p[0], &result));
	ATF_CHECK_EQ(ENOENT, eg_offer_check(g.q, ev.id + 1000000, b.tokenfd,
	    &result));
	ATF_CHECK_EQ(0, eg_pass(&g, ev.id));
	ATF_CHECK_EQ(ENOENT, eg_offer_check(g.q, ev.id, b.tokenfd, &result));
	eg_target_finish(&t, &r);
	eg_check_ran(&r, "nnp=0");
	eg_guard_stop(&g);
	eg_broker_stop(&b);
}

ATF_TC(exec_fd);
ATF_TC_HEAD(exec_fd, tc)
{
	atf_tc_set_md_var(tc, "descr", "BX-4a (4.7.3): EXEC_FD gives the "
	    "guard a read-only, close-on-exec descriptor of a pending event's "
	    "image; NAMED of an ELF exec, a bad selector, SEND_ONCE without "
	    "a token, and an event no longer pending are refused");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(exec_fd, tc)
{
	struct eg_broker b;
	struct eg_guard g;
	struct eg_target t;
	struct eg_run r;
	struct eg_ev ev;
	struct stat sb, isb;
	char magic[4];
	int fd, fd2;

	eg_require_knob_tier();
	eg_image(tc);
	ATF_REQUIRE_EQ(0, stat("image", &isb));
	eg_broker_start(&b);
	eg_guard_start(&g, 0);
	eg_held_target(&g, &t, NULL, NULL, &ev);
	ATF_REQUIRE_EQ(0, eg_exec_fd(g.q, ev.id, DQ_EXEC_FD_IMAGE, -1, &fd));
	ATF_REQUIRE_EQ(0, fstat(fd, &sb));
	ATF_CHECK_EQ(isb.st_ino, sb.st_ino);
	ATF_CHECK_EQ(isb.st_dev, sb.st_dev);
	ATF_CHECK_EQ(4, pread(fd, magic, 4, 0));
	ATF_CHECK(memcmp(magic, "\177ELF", 4) == 0);
	ATF_CHECK_ERRNO(EBADF, write(fd, "x", 1) == -1);
	ATF_CHECK_EQ(FD_CLOEXEC, fcntl(fd, F_GETFD) & FD_CLOEXEC);
	ATF_CHECK_EQ(ENOENT, eg_exec_fd(g.q, ev.id, DQ_EXEC_FD_NAMED, -1,
	    &fd2));
	ATF_CHECK_EQ(EINVAL, eg_exec_fd(g.q, ev.id, 7, -1, &fd2));
	ATF_CHECK_EQ(EINVAL, eg_exec_fd(g.q, ev.id, DQ_EXEC_FD_IMAGE |
	    DQ_EXEC_FD_F_SEND_ONCE, -1, &fd2));
	ATF_CHECK_EQ(0, eg_exec_fd(g.q, ev.id, DQ_EXEC_FD_IMAGE |
	    DQ_EXEC_FD_F_SEND_ONCE, b.tokenfd, &fd2));
	ATF_CHECK_EQ(0, eg_pass(&g, ev.id));
	ATF_CHECK_EQ(ENOENT, eg_exec_fd(g.q, ev.id, DQ_EXEC_FD_IMAGE, -1,
	    &fd2));
	/* The descriptor outlives the event. */
	ATF_CHECK_EQ(4, pread(fd, magic, 4, 0));
	eg_target_finish(&t, &r);
	eg_check_ran(&r, "nnp=0");
	eg_guard_stop(&g);
	eg_broker_stop(&b);
}

ATF_TC(exec_fd_script);
ATF_TC_HEAD(exec_fd_script, tc)
{
	atf_tc_set_md_var(tc, "descr", "BX-4a: a #! script is one event "
	    "flagged SCRIPT, the interpreter as the image and the script as "
	    "the named file (EXEC_FD NAMED reads it); ATTACH on it is EINVAL");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(exec_fd_script, tc)
{
	char *argv[] = { __DECONST(char *, "script"), NULL };
	struct eg_broker b;
	struct eg_guard g;
	struct eg_target t;
	struct eg_run r;
	struct eg_ev ev;
	struct stat ssb, isb;
	char head[2];
	int fd, sfd;

	eg_require_knob_tier();
	sfd = open("script", O_WRONLY | O_CREAT | O_TRUNC, 0755);
	ATF_REQUIRE(sfd != -1);
	ATF_REQUIRE(dprintf(sfd, "#!/bin/sh\necho script-ran\n") > 0);
	ATF_REQUIRE_EQ(0, close(sfd));
	ATF_REQUIRE_EQ(0, chmod(".", 0755));
	ATF_REQUIRE_EQ(0, stat("script", &ssb));
	ATF_REQUIRE_EQ(0, stat("/bin/sh", &isb));
	eg_broker_start(&b);
	eg_guard_start(&g, 0);
	eg_target_start(&t, "./script", argv, NULL, NULL);
	eg_guard_target(&g, t.pid, EG_HOLD);
	eg_target_go(&t);
	eg_guard_wait_event(&g, 1, &ev);
	ATF_CHECK(ev.ev.dxe_flags & DQ_EXEC_F_SCRIPT);
	ATF_CHECK_EQ((uint64_t)isb.st_ino, ev.ev.dxe_image.def_fileid);
	ATF_CHECK_EQ((uint64_t)ssb.st_ino, ev.ev.dxe_named.def_fileid);
	ATF_REQUIRE_EQ(0, eg_exec_fd(g.q, ev.id, DQ_EXEC_FD_NAMED, -1, &fd));
	ATF_CHECK_EQ(2, pread(fd, head, 2, 0));
	ATF_CHECK(memcmp(head, "#!", 2) == 0);
	ATF_CHECK_EQ(EINVAL, eg_attach(&g, ev.id, b.tokenfd, 0));
	ATF_CHECK_EQ(0, eg_pass(&g, ev.id));
	eg_target_finish(&t, &r);
	eg_check_ran(&r, "script-ran");
	eg_guard_stop(&g);
	eg_broker_stop(&b);
}

/*
 * A jailed Broker (dq-supervision-follows-responsibility.md 6.2, pin P20;
 * issue 2026-12-05-execguard-exec-fd-hands-jailed-broker-out-of-root-file).
 * A test-root Broker cannot mint inside a jail (PRIV_DRIVER), so it opens
 * its queue and mints on the host and then enters jail J, rooted at
 * ./jroot; the token's queue owner is then a jailed process.  Targets in
 * J run fexecve(2) of a descriptor opened before they entered it, so the
 * image may lie outside J's root.
 * Changed in GX0 (G-1): the outside file is refused, EPERM, and the
 * Broker receives nothing.
 */
#define	EG_BJAIL	"dqeg_broker"

struct eg_jail_fd {
	int	jid;
};

static void
pre_jail_only(void *arg)
{
	struct eg_jail_fd *j = arg;

	if (jail_attach(j->jid) != 0)
		_exit(124);
}

/*
 * Hold the target's fexecve of fd in jail jid, ask EXEC_FD with SEND_ONCE
 * for b's token and hand what came to b, which also tries to open path;
 * then DENY the exec.  The EXEC_FD errno.
 */
static int
eg_jailed_exec_fd(struct eg_guard *g, struct eg_broker *b, int jid, int fd,
    const char *path, struct eg_probe_res *res)
{
	struct dq_exec_answer a;
	struct eg_jail_fd j;
	struct eg_target t;
	struct eg_run r;
	struct eg_ev ev;
	int error, xfd;

	j.jid = jid;
	eg_target_start_fd(&t, fd, eg_argv, pre_jail_only, &j);
	eg_guard_target(g, t.pid, EG_HOLD);
	eg_target_go(&t);
	eg_guard_wait_event(g, 1, &ev);
	ATF_CHECK_EQ(jid, ev.ev.dxe_jid);
	xfd = -1;
	error = eg_exec_fd(g->q, ev.id, DQ_EXEC_FD_IMAGE |
	    DQ_EXEC_FD_F_SEND_ONCE, b->tokenfd, &xfd);
	eg_broker_probe_fd(b, error == 0 ? xfd : -1, path, res);
	if (xfd != -1)
		(void)close(xfd);
	eg_answer_init(&a, DQ_EXEC_DENY);
	a.dxa_errno = EACCES;
	ATF_CHECK_EQ(0, eg_reply_answer(g->q, ev.id, &a));
	/* (m) the target's fexecve returned, with the guard's errno. */
	eg_target_finish(&t, &r);
	ATF_CHECK_EQ_MSG(EACCES, r.exec_errno, "the target's fexecve: %s",
	    strerror(r.exec_errno));
	return (error);
}

static void
eg_check_probe(const char *row, const struct eg_probe_res *res,
    int open_errno)
{

	ATF_CHECK_MSG(res->got_fd, "%s: the Broker received no descriptor",
	    row);
	ATF_CHECK_EQ_MSG(4, res->nread, "%s: the Broker's pread: %s", row,
	    strerror(res->read_errno));
	ATF_CHECK_MSG(memcmp(res->magic, "\177ELF", 4) == 0,
	    "%s: the Broker read no ELF header", row);
	ATF_CHECK_EQ_MSG(open_errno, res->open_errno,
	    "%s: the Broker's open of the file by name: %s", row,
	    strerror(res->open_errno));
}

ATF_TC_WITH_CLEANUP(exec_fd_jailed_broker);
ATF_TC_HEAD(exec_fd_jailed_broker, tc)
{
	atf_tc_set_md_var(tc, "descr", "G-1 (P20 before GX0): a Broker "
	    "whose queue owner is in jail J; a process in J runs "
	    "fexecve(2) of a host file outside J's root; EXEC_FD with "
	    "SEND_ONCE for that Broker's token is EPERM and the Broker gets "
	    "nothing.  Controls: a file inside J's root for the jailed "
	    "Broker, and the outside file for a Broker on the host, give a "
	    "readable descriptor; a failed walk (debug.dq.fullpath_fail) "
	    "refuses the inside file too, and a host Broker is not walked");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(exec_fd_jailed_broker, tc)
{
	struct eg_broker bh, bj;
	struct eg_probe_res res;
	struct eg_guard g;
	char jroot[PATH_MAX], outside[PATH_MAX], wd[PATH_MAX];
	int error, ifd, jid, ofd;

	eg_require_knob_tier();
	dqt_require_fault_knob("debug.dq.fullpath_fail");
	eg_image(tc);
	ATF_REQUIRE_EQ(0, mkdir("jroot", 0755));
	dqt_copy_helper(tc, HELPER, "jroot/image");
	ATF_REQUIRE(realpath(".", wd) != NULL);
	ATF_REQUIRE((size_t)snprintf(jroot, sizeof(jroot), "%s/jroot", wd) <
	    sizeof(jroot));
	ATF_REQUIRE((size_t)snprintf(outside, sizeof(outside), "%s/image",
	    wd) < sizeof(outside));
	ofd = open("image", O_RDONLY);
	ATF_REQUIRE(ofd != -1);
	ifd = open("jroot/image", O_RDONLY);
	ATF_REQUIRE(ifd != -1);
	jid = jail_setv(JAIL_CREATE, "name", EG_BJAIL, "path", jroot,
	    "persist", NULL, NULL);
	ATF_REQUIRE_MSG(jid > 0, "jail_setv: %s", jail_errmsg);
	eg_broker_start(&bj);
	eg_broker_start(&bh);
	ATF_REQUIRE_EQ_MSG(0, eg_broker_jail(&bj, jid), "the Broker's "
	    "jail_attach");
	eg_guard_start(&g, 0);

	/* The outside file, for the jailed Broker: refused, nothing sent. */
	error = eg_jailed_exec_fd(&g, &bj, jid, ofd, outside, &res);
	ATF_CHECK_EQ_MSG(EPERM, error, "jailed Broker, outside file: "
	    "EXEC_FD %s", strerror(error));
	ATF_CHECK_MSG(!res.got_fd, "jailed Broker, outside file: the "
	    "Broker received a descriptor");
	ATF_CHECK_EQ_MSG(ENOENT, res.open_errno, "jailed Broker, outside "
	    "file: the Broker's open by name: %s", strerror(res.open_errno));

	/* (+) a file inside J's root, which the Broker can open itself. */
	error = eg_jailed_exec_fd(&g, &bj, jid, ifd, "/image", &res);
	ATF_CHECK_EQ_MSG(0, error, "jailed Broker, inside file: EXEC_FD %s",
	    strerror(error));
	eg_check_probe("jailed Broker, inside file", &res, 0);

	/* (+) the outside file, for a Broker on the host. */
	error = eg_jailed_exec_fd(&g, &bh, jid, ofd, outside, &res);
	ATF_CHECK_EQ_MSG(0, error, "host Broker, outside file: EXEC_FD %s",
	    strerror(error));
	eg_check_probe("host Broker, outside file", &res, 0);

	/*
	 * A walk that fails (debug.dq.fullpath_fail: as a name the cache
	 * does not hold) refuses the inside file too: the rule fails closed.
	 * A Broker on the host is not walked, so the knob is left unused.
	 */
	ATF_REQUIRE_EQ(0, eg_sysctl_set("debug.dq.fullpath_fail", 1));
	error = eg_jailed_exec_fd(&g, &bj, jid, ifd, "/image", &res);
	ATF_CHECK_EQ_MSG(EPERM, error, "jailed Broker, inside file, failed "
	    "walk: EXEC_FD %s", strerror(error));
	ATF_CHECK_MSG(!res.got_fd, "jailed Broker, failed walk: the Broker "
	    "received a descriptor");
	ATF_CHECK_EQ(0, eg_sysctl_int("debug.dq.fullpath_fail"));
	ATF_REQUIRE_EQ(0, eg_sysctl_set("debug.dq.fullpath_fail", 1));
	error = eg_jailed_exec_fd(&g, &bh, jid, ofd, outside, &res);
	ATF_CHECK_EQ_MSG(0, error, "host Broker, knob set: EXEC_FD %s",
	    strerror(error));
	eg_check_probe("host Broker, knob set", &res, 0);
	ATF_CHECK_EQ_MSG(1, eg_sysctl_int("debug.dq.fullpath_fail"),
	    "the host Broker's request walked");
	ATF_REQUIRE_EQ(0, eg_sysctl_set("debug.dq.fullpath_fail", 0));

	eg_guard_stop(&g);
	eg_broker_stop(&bh);
	eg_broker_stop(&bj);
	(void)close(ifd);
	(void)close(ofd);
	(void)jail_remove(jid);
}
ATF_TC_CLEANUP(exec_fd_jailed_broker, tc)
{
	int jid;

	(void)eg_sysctl_set("debug.dq.fullpath_fail", 0);
	jid = jail_getid(EG_BJAIL);
	if (jid > 0)
		(void)jail_remove(jid);
}

/*
 * BIND by a jailed caller (dq-supervision-follows-responsibility.md X-D8
 * L-5, pin P21).  /dev/dq cannot be opened in a jail, so the owner opens
 * its queue on the host and then enters the jail.
 * Changed in GX0 (G-2): BIND's first permission check refuses a jailed
 * caller.  The errno is the one the test-root rule gave before (a jail
 * has no PRIV_DRIVER), so on a test kernel the change is not visible
 * here; it matters for a Core guard that enters a jail, which no test
 * can make until SwitchBoard grants the EXECGUARD role.
 */
#define	EG_GJAIL	"dqeg_guard"

struct eg_jailed_bind {
	int	mint_host;	/* MINT on the host, before the jail */
	int	mint_jailed;	/* MINT in the jail */
	int	bind_jailed;	/* BIND in the jail */
	int	attach;		/* jail_attach */
};

ATF_TC_WITH_CLEANUP(bind_jailed);
ATF_TC_HEAD(bind_jailed, tc)
{
	atf_tc_set_md_var(tc, "descr", "G-2 (P21 before GX0): a test-root "
	    "queue owner that opened its queue on the host and entered a "
	    "jail cannot bind the guard queue (EPERM, BIND's jail test).  "
	    "MINT, which has the same test-root rule and no jail test, is "
	    "allowed on the host and EPERM in the jail");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(bind_jailed, tc)
{
	struct eg_jailed_bind res;
	int fd, jid, p[2], q, status;
	pid_t pid;

	eg_require_knob_tier();
	jid = jail_setv(JAIL_CREATE, "name", EG_GJAIL, "path", "/",
	    "persist", NULL, NULL);
	ATF_REQUIRE_MSG(jid > 0, "jail_setv: %s", jail_errmsg);
	ATF_REQUIRE_EQ(0, pipe(p));
	pid = fork();
	ATF_REQUIRE(pid != -1);
	if (pid == 0) {
		memset(&res, 0, sizeof(res));
		q = dq_open();
		if (q == -1)
			_exit(2);
		res.mint_host = eg_mint(q, &fd, NULL, NULL);
		res.attach = jail_attach(jid) == 0 ? 0 : errno;
		res.mint_jailed = eg_mint(q, &fd, NULL, NULL);
		res.bind_jailed = eg_bind(q, 0);
		(void)write(p[1], &res, sizeof(res));
		_exit(0);
	}
	(void)close(p[1]);
	ATF_REQUIRE_EQ((ssize_t)sizeof(res), dqt_read_full(p[0], &res,
	    sizeof(res)));
	(void)close(p[0]);
	ATF_REQUIRE_EQ(pid, waitpid(pid, &status, 0));
	dqt_require_exit0(status, "the jailed owner");
	ATF_REQUIRE_EQ_MSG(0, res.attach, "jail_attach: %s",
	    strerror(res.attach));
	ATF_CHECK_EQ_MSG(0, res.mint_host, "MINT on the host: %s",
	    strerror(res.mint_host));
	ATF_CHECK_EQ_MSG(EPERM, res.mint_jailed, "MINT in the jail: %s",
	    strerror(res.mint_jailed));
	ATF_CHECK_EQ_MSG(EPERM, res.bind_jailed, "BIND in the jail: %s",
	    strerror(res.bind_jailed));
	ATF_CHECK_EQ(0, eg_sysctl_int("kern.dq.execguard.bound"));
	(void)jail_remove(jid);
}
ATF_TC_CLEANUP(bind_jailed, tc)
{
	int jid;

	jid = jail_getid(EG_GJAIL);
	if (jid > 0)
		(void)jail_remove(jid);
}

/*
 * A guard that enters a jail after BIND (GX0 review 1 M1): BIND refuses a
 * jailed caller, so the jail_attach(2) of a bound or prepared guard is
 * the other way into the state L-5 rules out.
 * Changed by the review fix: the guard's jail_attach is EPERM.
 */
struct eg_guard_jail {
	int	attach;		/* jail_attach while bound */
	int	jailed;		/* security.jail.jailed afterwards */
	int	bound;		/* kern.dq.execguard.bound afterwards */
	int	pid;		/* kern.dq.execguard.pid afterwards */
	int	attach_after;	/* jail_attach once the queue is closed */
};

static void
eg_guard_jail_child(int jid, uint32_t flags, int out)
{
	struct eg_guard_jail res;
	size_t len;
	int q;

	memset(&res, 0, sizeof(res));
	q = dq_open();
	if (q == -1 || eg_bind(q, flags) != 0)
		_exit(2);
	res.attach = jail_attach(jid) == 0 ? 0 : errno;
	len = sizeof(res.jailed);
	(void)sysctlbyname("security.jail.jailed", &res.jailed, &len, NULL,
	    0);
	len = sizeof(res.bound);
	(void)sysctlbyname("kern.dq.execguard.bound", &res.bound, &len, NULL,
	    0);
	len = sizeof(res.pid);
	(void)sysctlbyname("kern.dq.execguard.pid", &res.pid, &len, NULL, 0);
	(void)close(q);
	res.attach_after = res.jailed ? 0 :
	    (jail_attach(jid) == 0 ? 0 : errno);
	(void)write(out, &res, sizeof(res));
	_exit(0);
}

static void
eg_guard_jail_run(int jid, uint32_t flags, struct eg_guard_jail *res,
    pid_t *pidp)
{
	int p[2], status;
	pid_t pid;

	ATF_REQUIRE_EQ(0, pipe(p));
	pid = fork();
	ATF_REQUIRE(pid != -1);
	if (pid == 0) {
		(void)close(p[0]);
		eg_guard_jail_child(jid, flags, p[1]);
	}
	(void)close(p[1]);
	ATF_REQUIRE_EQ((ssize_t)sizeof(*res), dqt_read_full(p[0], res,
	    sizeof(*res)));
	(void)close(p[0]);
	ATF_REQUIRE_EQ(pid, waitpid(pid, &status, 0));
	dqt_require_exit0(status, "the guard");
	*pidp = pid;
}

#define	EG_AJAIL	"dqeg_guard_attach"

ATF_TC_WITH_CLEANUP(bound_guard_jail_attach);
ATF_TC_HEAD(bound_guard_jail_attach, tc)
{
	atf_tc_set_md_var(tc, "descr", "a test-root guard bound in prison0 "
	    "(armed, and prepared) calls jail_attach(2): EPERM, it stays in "
	    "prison0 and bound; once its queue is closed the same "
	    "jail_attach succeeds (GX0 review 1 M1; before the fix it "
	    "entered the jail and stayed the bound guard)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(bound_guard_jail_attach, tc)
{
	struct eg_guard_jail res;
	const uint32_t flags[2] = { 0, DQ_EXECGUARD_F_PREPARE };
	const char *what[2] = { "armed", "prepared" };
	pid_t pid;
	int i, jid;

	eg_require_knob_tier();
	jid = jail_setv(JAIL_CREATE, "name", EG_AJAIL, "path", "/",
	    "persist", NULL, NULL);
	ATF_REQUIRE_MSG(jid > 0, "jail_setv: %s", jail_errmsg);
	for (i = 0; i < 2; i++) {
		eg_guard_jail_run(jid, flags[i], &res, &pid);
		ATF_CHECK_EQ_MSG(EPERM, res.attach, "%s: jail_attach: %s",
		    what[i], strerror(res.attach));
		ATF_CHECK_EQ_MSG(0, res.jailed, "%s: jailed %d", what[i],
		    res.jailed);
		ATF_CHECK_EQ_MSG(1, res.bound, "%s: bound %d", what[i],
		    res.bound);
		ATF_CHECK_EQ_MSG(pid, res.pid, "%s: guard pid %d", what[i],
		    res.pid);
		/* (+) the refusal ends with the binding. */
		ATF_CHECK_EQ_MSG(0, res.attach_after, "%s: jail_attach after "
		    "the queue closed: %s", what[i],
		    strerror(res.attach_after));
		ATF_CHECK_EQ(0, eg_sysctl_int("kern.dq.execguard.bound"));
	}
	(void)jail_remove(jid);
}
ATF_TC_CLEANUP(bound_guard_jail_attach, tc)
{
	int jid;

	jid = jail_getid(EG_AJAIL);
	if (jid > 0)
		(void)jail_remove(jid);
}

ATF_TC_WITH_CLEANUP(silent_guard_fails_open);
ATF_TC_HEAD(silent_guard_fails_open, tc)
{
	atf_tc_set_md_var(tc, "descr", "BX-4a (4.8.5): a guard that never "
	    "answers holds an exec until security.execguard.deadline_ms, then "
	    "it runs (timeout and failopen +1); the guard's late PASS is "
	    "ESRCH");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(silent_guard_fails_open, tc)
{
	struct eg_guard g;
	struct eg_target t;
	struct eg_run r;
	struct eg_ev ev;
	uint64_t failopen, timeout;
	int64_t start;
	int deadline;

	eg_require_knob_tier();
	eg_image(tc);
	deadline = eg_sysctl_int("security.execguard.deadline_ms");
	ATF_REQUIRE_EQ(0, eg_sysctl_set("security.execguard.deadline_ms",
	    1000));
	failopen = eg_counter("failopen");
	timeout = eg_counter("timeout");
	eg_guard_start(&g, 0);
	start = dqt_now_ms();
	eg_held_target(&g, &t, NULL, NULL, &ev);
	eg_target_finish(&t, &r);
	ATF_CHECK(dqt_now_ms() - start >= 1000);
	ATF_CHECK_EQ(0, eg_sysctl_set("security.execguard.deadline_ms",
	    deadline));
	eg_check_ran(&r, "nnp=0");
	ATF_CHECK(eg_counter("timeout") >= timeout + 1);
	ATF_CHECK(eg_counter("failopen") >= failopen + 1);
	ATF_CHECK_EQ(ESRCH, eg_pass(&g, ev.id));
	eg_guard_stop(&g);
}
ATF_TC_CLEANUP(silent_guard_fails_open, tc)
{

	eg_caps_reset();
}

ATF_TC(guard_death_releases);
ATF_TC_HEAD(guard_death_releases, tc)
{
	atf_tc_set_md_var(tc, "descr", "BX-4a D1: when the guard dies with "
	    "an exec held, the exec runs at once (dead +1, failopen +1) and "
	    "the binding is gone");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(guard_death_releases, tc)
{
	struct eg_target t;
	struct eg_run r;
	uint64_t dead, holds;
	int sv[2], status;
	pid_t guard;
	char c;

	eg_require_knob_tier();
	eg_image(tc);
	eg_target_start(&t, "./image", eg_argv, NULL, NULL);
	ATF_REQUIRE_EQ(0, socketpair(PF_UNIX, SOCK_STREAM, 0, sv));
	/*
	 * A guard process that answers nothing: it reports the target's
	 * event when it reads it, and other execs wait for it.
	 */
	guard = fork();
	ATF_REQUIRE(guard != -1);
	if (guard == 0) {
		const struct dq_event *e;
		const void *body;
		size_t bodylen;
		ssize_t n;
		char *buf;
		int q;

		q = dq_open();
		c = q != -1 && eg_bind(q, 0) == 0 ? 'b' : 'x';
		(void)write(sv[1], &c, 1);
		buf = malloc(1024 * 1024);
		while (buf != NULL && (n = read(q, buf, 1024 * 1024)) > 0) {
			for (e = dq_event_first(buf, (size_t)n); e != NULL;
			    e = dq_event_next(buf, (size_t)n, e)) {
				if (e->de_op != DQ_OP_EXEC_DECIDE)
					continue;
				body = dq_event_body(e, &bodylen);
				if (bodylen >= sizeof(struct dq_exec_event) &&
				    ((const struct dq_exec_event *)body)->
				    dxe_pid == t.pid)
					(void)write(sv[1], "h", 1);
			}
		}
		for (;;)
			pause();
	}
	ATF_REQUIRE_EQ(1, read(sv[0], &c, 1));
	ATF_REQUIRE_EQ('b', c);
	dead = eg_counter("dead");
	holds = (uint64_t)eg_sysctl_int("security.execguard.holds");
	eg_target_go(&t);
	ATF_REQUIRE_EQ_MSG(1, read(sv[0], &c, 1), "the exec was not held");
	ATF_REQUIRE_EQ('h', c);
	ATF_CHECK((uint64_t)eg_sysctl_int("security.execguard.holds") >=
	    holds + 1);
	ATF_REQUIRE_EQ(0, kill(guard, SIGKILL));
	ATF_REQUIRE_EQ(guard, waitpid(guard, &status, 0));
	eg_target_finish(&t, &r);
	eg_check_ran(&r, "nnp=0");
	/* Any other exec held for the dead guard counts too. */
	ATF_CHECK(eg_counter("dead") >= dead + 1);
	ATF_CHECK_EQ(0, eg_sysctl_int("kern.dq.execguard.bound"));
	ATF_CHECK_EQ(holds,
	    (uint64_t)eg_sysctl_int("security.execguard.holds"));
}

ATF_TC(guard_child_exempt);
ATF_TC_HEAD(guard_child_exempt, tc)
{
	atf_tc_set_md_var(tc, "descr", "BX-4a E34/E34b: the first exec of "
	    "the guard's own child is not held (guardchild +1); the exec that "
	    "image performs next is");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(guard_child_exempt, tc)
{
	char cmd[64];
	char *argv[] = { __DECONST(char *, "sh"), __DECONST(char *, "-c"),
	    cmd, NULL };
	struct eg_guard g;
	struct eg_ev ev;
	uint64_t guardchild;
	int go[2], status;
	pid_t pid;
	char c;

	eg_require_knob_tier();
	eg_image(tc);
	eg_guard_start(&g, 0);
	guardchild = eg_counter("guardchild");
	ATF_REQUIRE_EQ(0, pipe(go));
	pid = fork();
	ATF_REQUIRE(pid != -1);
	if (pid == 0) {
		/* sh itself is the guard's child; it execs ./image in place. */
		if (read(go[0], &c, 1) != 1)
			_exit(125);
		snprintf(cmd, sizeof(cmd), "exec ./image %s", MARKER);
		execve("/bin/sh", argv, environ);
		_exit(126);
	}
	eg_guard_target(&g, pid, EG_PASS);
	ATF_REQUIRE_EQ(1, write(go[1], "g", 1));
	ATF_REQUIRE_EQ(pid, waitpid(pid, &status, 0));
	dqt_require_exit0(status, "sh -c exec ./image");
	ATF_CHECK_EQ(guardchild + 1, eg_counter("guardchild"));
	pthread_mutex_lock(&g.mtx);
	ev = g.held;
	ATF_CHECK_EQ(1, g.target_events);
	pthread_mutex_unlock(&g.mtx);
	ATF_CHECK_STREQ("./image", eg_ev_string(&ev, 0));
	ATF_CHECK_EQ(0, ev.ev.dxe_parent_owner_token);
	eg_guard_stop(&g);
}

ATF_TC(broker_child_parent_token);
ATF_TC_HEAD(broker_child_parent_token, tc)
{
	atf_tc_set_md_var(tc, "descr", "BX-4a E34c: a Broker's child is "
	    "posted with the Broker's owner token as dxe_parent_owner_token");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(broker_child_parent_token, tc)
{
	struct eg_broker b;
	struct eg_guard g;
	struct eg_seen seen;
	pid_t pid;

	eg_require_knob_tier();
	eg_image(tc);
	eg_broker_start(&b);
	eg_guard_start(&g, 0);
	ATF_REQUIRE_EQ(1, write(b.sock, "s", 1));
	ATF_REQUIRE_EQ((ssize_t)sizeof(pid), dqt_read_full(b.sock, &pid,
	    sizeof(pid)));
	/* Not a target: the guard answered it PASS and kept its record. */
	eg_guard_wait_pid(&g, pid, &seen);
	ATF_CHECK_EQ(b.owner_token, seen.parent_owner_token);
	ATF_CHECK(b.owner_token != 0);
	eg_guard_stop(&g);
	eg_broker_stop(&b);
}

/* A dqt_event_fn: every RESOLVE answered PASS (arg: the queue). */
static void
eg_pass_resolves(const struct dq_event *e, void *arg)
{

	if (e->de_op == DQ_OP_RESOLVE)
		(void)dq_reply_resolve_pass(*(int *)arg, e->de_id);
}

ATF_TC(attached_not_posted);
ATF_TC_HEAD(attached_not_posted, tc)
{
	atf_tc_set_md_var(tc, "descr", "BX-4a row 4: the exec of a process "
	    "already attached (DQ_IOC_ATTACH before exec) is not posted to "
	    "the guard (attached +1): its Broker decides it");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(attached_not_posted, tc)
{
	struct eg_guard g;
	struct eg_seen seen;
	uint64_t attached;
	unsigned i, n;
	char c;
	int bq, go[2], pd, pp[2], status;
	pid_t kid, pid;


	eg_require_knob_tier();
	eg_image(tc);
	eg_guard_start(&g, 0);
	attached = eg_counter("attached");
	ATF_REQUIRE_EQ(0, pipe(go));
	ATF_REQUIRE_EQ(0, pipe(pp));
	/* A Broker process that attaches its own child before the exec. */
	pid = fork();
	ATF_REQUIRE(pid != -1);
	if (pid == 0) {
		pid_t child;

		bq = dq_open();
		if (bq == -1)
			_exit(2);
		child = pdfork(&pd, 0);
		if (child == -1)
			_exit(3);
		if (child == 0) {
			if (read(go[0], &c, 1) != 1)
				_exit(4);
			execve("./image", eg_argv, environ);
			_exit(5);
		}
		if (dq_attach(bq, pd) != 0)
			_exit(6);
		(void)write(pp[1], &child, sizeof(child));
		(void)write(go[1], "g", 1);
		/* Its lookups, answered PASS until it exits. */
		_exit(dqt_serve_until(bq, pd, NULL, eg_pass_resolves, &bq,
		    INFTIM) == 0 ? 0 : 7);
	}
	ATF_REQUIRE_EQ((ssize_t)sizeof(kid), dqt_read_full(pp[0], &kid,
	    sizeof(kid)));
	ATF_REQUIRE_EQ(pid, waitpid(pid, &status, 0));
	dqt_require_exit0(status, "attach, then exec");
	ATF_CHECK(eg_counter("attached") >= attached + 1);
	/*
	 * The child's exec has ended (its Broker served it to its exit): had
	 * it been posted, the guard would have recorded it first.
	 */
	pthread_mutex_lock(&g.mtx);
	n = MIN(g.nseen, EG_RING);
	for (i = 0; i < n; i++) {
		seen = g.seen[i];
		ATF_CHECK_MSG(seen.pid != kid, "the attached exec was posted");
	}
	pthread_mutex_unlock(&g.mtx);
	eg_guard_stop(&g);
}

ATF_TC(exec_held_attach_ebusy);
ATF_TC_HEAD(exec_held_attach_ebusy, tc)
{
	atf_tc_set_md_var(tc, "descr", "BX-4a (review follow-up 2): a "
	    "process whose exec is held (P_INEXEC) cannot be attached with "
	    "DQ_IOC_ATTACH (EBUSY) by its parent's queue; after PASS it runs "
	    "unattached");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(exec_held_attach_ebusy, tc)
{
	struct eg_guard g;
	struct eg_ev ev;
	int go[2], sv[2], status;
	pid_t parent, child;
	char c;

	eg_require_knob_tier();
	eg_image(tc);
	eg_guard_start(&g, 0);
	ATF_REQUIRE_EQ(0, socketpair(PF_UNIX, SOCK_STREAM, 0, sv));
	ATF_REQUIRE_EQ(0, pipe(go));
	/*
	 * The parent (not the guard's child, so its own child is posted)
	 * pdforks the target and tries to attach it once the test says the
	 * exec is held.  The target waits on its own pipe: on sv the parent
	 * would race it for the byte.
	 */
	parent = fork();
	ATF_REQUIRE(parent != -1);
	if (parent == 0) {
		int bq, pd, e;
		pid_t kid;

		bq = dq_open();
		kid = pdfork(&pd, 0);
		if (kid == 0) {
			if (read(go[0], &c, 1) != 1)
				_exit(4);
			execve("./image", eg_argv, environ);
			_exit(5);
		}
		(void)write(sv[1], &kid, sizeof(kid));
		if (read(sv[1], &c, 1) != 1)		/* held */
			_exit(6);
		e = dq_attach(bq, pd) == 0 ? 0 : errno;
		(void)write(sv[1], &e, sizeof(e));
		(void)waitpid(kid, &status, 0);
		_exit(WIFEXITED(status) ? WEXITSTATUS(status) : 9);
	}
	ATF_REQUIRE_EQ((ssize_t)sizeof(child), dqt_read_full(sv[0], &child,
	    sizeof(child)));
	eg_guard_target(&g, child, EG_HOLD);
	ATF_REQUIRE_EQ(1, write(go[1], "g", 1));
	eg_guard_wait_event(&g, 1, &ev);
	ATF_REQUIRE_EQ(1, write(sv[0], "h", 1));
	{
		int e;

		ATF_REQUIRE_EQ((ssize_t)sizeof(e), dqt_read_full(sv[0], &e,
		    sizeof(e)));
		ATF_CHECK_EQ_MSG(EBUSY, e, "attach during the hold: %s",
		    strerror(e));
	}
	ATF_CHECK_EQ(0, eg_pass(&g, ev.id));
	ATF_REQUIRE_EQ(parent, waitpid(parent, &status, 0));
	dqt_require_exit0(status, "the held exec ran");
	eg_guard_stop(&g);
}

static void
pre_user(void *arg __unused)
{
	gid_t gid = PIN_USER;

	if (setgroups(1, &gid) != 0 || setgid(PIN_USER) != 0 ||
	    setuid(PIN_USER) != 0)
		_exit(124);
}

ATF_TC(decide_setuid_attached);
ATF_TC_HEAD(decide_setuid_attached, tc)
{
	atf_tc_set_md_var(tc, "descr", "BX-4a (P5 flip): uid 1001 execs a "
	    "set-uid-root image: the event says SETID; attached at the "
	    "commit, the image runs without the privilege (euid 1001)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(decide_setuid_attached, tc)
{
	struct eg_broker b;
	struct eg_guard g;
	struct eg_target t;
	struct eg_run r;
	struct eg_ev ev;

	eg_require_knob_tier();
	eg_image(tc);
	ATF_REQUIRE_EQ(0, chmod("image", 04755));
	eg_broker_start(&b);
	eg_guard_start(&g, 0);
	eg_held_target(&g, &t, pre_user, NULL, &ev);
	ATF_CHECK(ev.ev.dxe_flags & DQ_EXEC_F_SETID);
	ATF_CHECK_EQ(PIN_USER, ev.ev.dxe_euid);
	ATF_REQUIRE_EQ(0, eg_attach(&g, ev.id, b.tokenfd, 0));
	eg_target_finish(&t, &r);
	eg_check_ran(&r, "uid=1001 euid=1001 nnp=1");
	eg_guard_stop(&g);
	eg_broker_stop(&b);
}

static void
eg_sigusr1(int sig __unused)
{
}

ATF_TC(hold_signal_eintr);
ATF_TC_HEAD(hold_signal_eintr, tc)
{
	atf_tc_set_md_var(tc, "descr", "BX-4a (4.8.5): a caught signal "
	    "ends the wait for the guard: execve(2) fails EINTR (intr +1) and "
	    "the guard's late answer is ESRCH");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(hold_signal_eintr, tc)
{
	struct sigaction sa;
	struct eg_guard g;
	struct eg_target t;
	struct eg_run r;
	struct eg_ev ev;
	uint64_t intr;

	eg_require_knob_tier();
	eg_image(tc);
	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = eg_sigusr1;
	ATF_REQUIRE_EQ(0, sigaction(SIGUSR1, &sa, NULL));
	intr = eg_counter("intr");
	eg_guard_start(&g, 0);
	eg_held_target(&g, &t, NULL, NULL, &ev);
	ATF_REQUIRE_EQ(0, kill(t.pid, SIGUSR1));
	eg_target_finish(&t, &r);
	ATF_CHECK_EQ_MSG(EINTR, r.exec_errno, "exec: %s",
	    strerror(r.exec_errno));
	ATF_CHECK(eg_counter("intr") >= intr + 1);
	ATF_CHECK_EQ(ESRCH, eg_pass(&g, ev.id));
	eg_guard_stop(&g);
}

ATF_TC_WITH_CLEANUP(admission_uid_cap);
ATF_TC_HEAD(admission_uid_cap, tc)
{
	atf_tc_set_md_var(tc, "descr", "BX-1a/BX-4a E52: with "
	    "security.execguard.hold_max_uid 1, a second exec of the same "
	    "uid waits in admission while the first is held, and is posted "
	    "once the first is answered (no EACCES)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(admission_uid_cap, tc)
{
	struct dqt_sleepwatch w;
	struct eg_guard g;
	struct eg_target t1, t2;
	struct eg_run r;
	struct eg_ev ev;
	int max_uid;

	eg_require_knob_tier();
	eg_image(tc);
	max_uid = eg_sysctl_int("security.execguard.hold_max_uid");
	ATF_REQUIRE_EQ(0, eg_sysctl_set("security.execguard.hold_max_uid",
	    1));
	/* The first exec stays held while the second waits: the longest. */
	ATF_REQUIRE_EQ(0, eg_sysctl_set("security.execguard.deadline_ms",
	    EG_DEADLINE_MAX_MS));
	eg_sleeps_start(&w, "exadmit");
	eg_guard_start(&g, 0);
	eg_held_target(&g, &t1, pre_user, NULL, &ev);
	eg_target_start(&t2, "./image", eg_argv, pre_user, NULL);
	eg_target_go(&t2);
	/* t2.err ends (EOF or an errno) once the exec stops waiting. */
	ATF_CHECK_MSG(dqt_sleepwatch_next_before(&w, t2.pid, t2.err),
	    "the second exec is not waiting in admission");
	dqt_sleepwatch_stop(&w);
	eg_guard_target(&g, t2.pid, EG_PASS);
	ATF_CHECK_EQ(0, eg_pass(&g, ev.id));
	eg_target_finish(&t1, &r);
	eg_check_ran(&r, "nnp=0");
	eg_target_finish(&t2, &r);
	eg_check_ran(&r, "nnp=0");
	ATF_CHECK_EQ(0, eg_sysctl_set("security.execguard.hold_max_uid",
	    max_uid));
	ATF_CHECK_EQ(0, eg_sysctl_set("security.execguard.deadline_ms",
	    3000));
	eg_guard_stop(&g);
}
ATF_TC_CLEANUP(admission_uid_cap, tc)
{

	eg_caps_reset();
}

/*
 * Review round 1: admission reserves, the jail buckets, the watch list,
 * signals and debuggers during a hold, the vfork parent, and the commit's
 * refusal.
 */

/* Nothing to read on fd now. */
static bool
eg_pipe_empty(int fd)
{
	struct pollfd pfd;

	pfd.fd = fd;
	pfd.events = POLLIN;
	pfd.revents = 0;
	return (poll(&pfd, 1, 0) == 0);
}

/* A sysctl's old value, restored at the end of the case. */
struct eg_saved {
	const char	*name;
	int		 value;
};

static void
eg_save_set(struct eg_saved *sv, const char *name, int value)
{

	sv->name = name;
	sv->value = eg_sysctl_int(name);
	ATF_REQUIRE_EQ_MSG(0, eg_sysctl_set(name, value), "%s=%d", name,
	    value);
}

static void
eg_restore(struct eg_saved *sv)
{

	ATF_CHECK_EQ(0, eg_sysctl_set(sv->name, sv->value));
}

/*
 * E52 (K1): the room is reserved at admission.  With hold_max_uid 4, eight
 * execs of one user started at once: four are posted, the other four wait
 * in admission, and every one runs once the guard answers; none fails
 * with EACCES.  Before the fix admission let all eight through and the
 * fifth to eighth failed at the post.
 */
#define	EG_PAR		8
#define	EG_PAR_CAP	4

struct eg_par {
	struct eg_guard	*g;
	pid_t		 pids[EG_PAR];
	uint64_t	 held[EG_PAR];
	unsigned	 nheld;
	unsigned	 outstanding;
	unsigned	 max_outstanding;
	bool		 release;
	int		 notify;	/* write end: a byte per change */
};

static int
eg_par_index(const struct eg_par *x, pid_t pid)
{
	int i;

	for (i = 0; i < EG_PAR; i++)
		if (x->pids[i] == pid)
			return (i);
	return (-1);
}

/* The case's own guard reader: it holds the targets until released. */
static void *
eg_par_main(void *arg)
{
	struct eg_par *x = arg;
	struct eg_guard *g = x->g;
	struct dq_exec_answer pass;
	const struct dq_event *e;
	struct pollfd pfd[2];
	struct eg_ev rec;
	ssize_t n;
	char *buf;
	int idx;

	buf = malloc(1024 * 1024);
	eg_answer_init(&pass, DQ_EXEC_PASS);
	while (buf != NULL) {
		pfd[0].fd = g->q;
		pfd[0].events = POLLIN;
		pfd[1].fd = g->stop[0];
		pfd[1].events = POLLIN;
		if (poll(pfd, 2, INFTIM) == -1)
			continue;
		if (pfd[1].revents != 0)
			break;
		n = read(g->q, buf, 1024 * 1024);
		if (n <= 0)
			continue;
		for (e = dq_event_first(buf, (size_t)n); e != NULL;
		    e = dq_event_next(buf, (size_t)n, e)) {
			if (e->de_op != DQ_OP_EXEC_DECIDE)
				continue;
			eg_record(e, &rec);
			pthread_mutex_lock(&g->mtx);
			idx = eg_par_index(x, rec.ev.dxe_pid);
			if (idx < 0 || x->release) {
				pthread_mutex_unlock(&g->mtx);
				(void)eg_reply_answer(g->q, rec.id, &pass);
				continue;
			}
			x->held[x->nheld++] = rec.id;
			x->outstanding++;
			x->max_outstanding = MAX(x->max_outstanding,
			    x->outstanding);
			pthread_mutex_unlock(&g->mtx);
			(void)write(x->notify, "h", 1);
		}
	}
	free(buf);
	return (NULL);
}

static void
eg_par_release(struct eg_par *x)
{
	struct dq_exec_answer pass;
	unsigned i, n;
	uint64_t ids[EG_PAR];

	eg_answer_init(&pass, DQ_EXEC_PASS);
	pthread_mutex_lock(&x->g->mtx);
	x->release = true;
	n = x->nheld;
	memcpy(ids, x->held, sizeof(ids));
	x->outstanding = 0;
	pthread_mutex_unlock(&x->g->mtx);
	for (i = 0; i < n; i++)
		ATF_CHECK_EQ(0, eg_reply_answer(x->g->q, ids[i], &pass));
}

/* A sleep watch, or the case fails (dtraceall must be preloaded). */
static void
eg_sleeps_start(struct dqt_sleepwatch *w, const char *wmesg)
{

	ATF_REQUIRE_EQ_MSG(0, dqt_sleepwatch_start(w, wmesg),
	    "dtrace on sched:::sleep (dtraceall preloaded?)");
}

/* The next sleeper's pid; the case fails if dtrace has exited. */
static pid_t
eg_sleeps_read(struct dqt_sleepwatch *w)
{
	pid_t pid;

	ATF_REQUIRE_MSG(dqt_sleepwatch_any(w, &pid), "dtrace exited");
	return (pid);
}

ATF_TC_WITH_CLEANUP(admission_reserves);
ATF_TC_HEAD(admission_reserves, tc)
{
	atf_tc_set_md_var(tc, "descr", "E52 (review K1): with "
	    "security.execguard.hold_max_uid 4, eight execs of one user at "
	    "once: four are held, four wait in admission, all eight run once "
	    "answered, and none fails with EACCES");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(admission_reserves, tc)
{
	struct eg_target t[EG_PAR];
	struct eg_saved cap, deadline, pcap;
	struct dqt_sleepwatch sl;
	struct eg_guard g;
	struct eg_par x;
	struct eg_run r;
	struct pollfd pfd[EG_PAR + 2];
	bool asleep[EG_PAR];
	unsigned held, slept;
	int i, notify[2], idx, e;
	pid_t pid;
	char c;

	eg_require_knob_tier();
	eg_image(tc);
	eg_save_set(&cap, "security.execguard.hold_max_uid", EG_PAR_CAP);
	/*
	 * The host's bucket's default depends on the guest's exec-args
	 * entries (review 2 S4): set it, room for the four that are held.
	 */
	eg_save_set(&pcap, "security.execguard.hold_max_host", EG_PAR_CAP);
	/* Four stay held until the other four sleep: the longest. */
	eg_save_set(&deadline, "security.execguard.deadline_ms",
	    EG_DEADLINE_MAX_MS);
	memset(&x, 0, sizeof(x));
	x.g = &g;
	for (i = 0; i < EG_PAR; i++) {
		eg_target_start(&t[i], "./image", eg_argv, pre_user, NULL);
		x.pids[i] = t[i].pid;
		asleep[i] = false;
	}
	ATF_REQUIRE_EQ(0, pipe2(notify, O_CLOEXEC));
	x.notify = notify[1];
	/* The case's own reader in place of the general one. */
	eg_guard_start_fn(&g, 0, eg_par_main, &x);
	eg_sleeps_start(&sl, "exadmit");
	for (i = 0; i < EG_PAR; i++)
		eg_target_go(&t[i]);
	/*
	 * Until four are held and four others sleep in admission; an exec
	 * that fails instead writes its errno on its pipe.
	 */
	held = slept = 0;
	while (held < EG_PAR_CAP || slept < EG_PAR - EG_PAR_CAP) {
		pfd[0].fd = notify[0];
		pfd[1].fd = sl.fd;
		for (i = 0; i < EG_PAR; i++)
			pfd[i + 2].fd = t[i].err;
		for (i = 0; i < EG_PAR + 2; i++) {
			pfd[i].events = POLLIN;
			pfd[i].revents = 0;
		}
		ATF_REQUIRE(poll(pfd, EG_PAR + 2, INFTIM) > 0);
		for (i = 0; i < EG_PAR; i++) {
			if (pfd[i + 2].revents == 0)
				continue;
			e = 0;
			ATF_REQUIRE_EQ_MSG(sizeof(e), read(t[i].err, &e,
			    sizeof(e)), "target %d ended while waiting", i);
			atf_tc_fail("exec %d failed: %s", i, strerror(e));
		}
		if (pfd[0].revents != 0) {
			ATF_REQUIRE_EQ(1, read(notify[0], &c, 1));
			held++;
		}
		if (pfd[1].revents != 0) {
			pid = eg_sleeps_read(&sl);
			idx = eg_par_index(&x, pid);
			if (idx >= 0 && !asleep[idx]) {
				asleep[idx] = true;
				slept++;
			}
		}
	}
	dqt_sleepwatch_stop(&sl);
	pthread_mutex_lock(&g.mtx);
	ATF_CHECK_EQ_MSG(EG_PAR_CAP, x.max_outstanding,
	    "%u held at once", x.max_outstanding);
	pthread_mutex_unlock(&g.mtx);
	eg_par_release(&x);
	for (i = 0; i < EG_PAR; i++) {
		eg_target_finish(&t[i], &r);
		eg_check_ran(&r, "nnp=0");
	}
	eg_guard_stop(&g);
	(void)close(notify[0]);
	(void)close(notify[1]);
	eg_restore(&deadline);
	eg_restore(&pcap);
	eg_restore(&cap);
}
ATF_TC_CLEANUP(admission_reserves, tc)
{

	eg_caps_reset();
}

/*
 * Targets in a jail: the pre-exec hook enters it, and returns to the work
 * directory, since jail_attach(2) changes to the jail's root.
 */
struct eg_jailed {
	int	jid;
	char	dir[PATH_MAX];
};

static void
pre_jail_attach(void *arg)
{
	struct eg_jailed *j = arg;

	if (jail_attach(j->jid) != 0)
		_exit(124);
	if (chdir(j->dir) != 0)
		_exit(123);
}

#define	EG_JAIL		"dqeg_buckets"

ATF_TC_WITH_CLEANUP(admission_jail_buckets);
ATF_TC_HEAD(admission_jail_buckets, tc)
{
	atf_tc_set_md_var(tc, "descr", "review K2 (4.8.4 P1): a jailed root "
	    "does not count against the host's root (hold_max_uid 1 with a "
	    "host exec held: a jailed exec is still posted); with "
	    "hold_max_prison 1 a second exec of the jail waits in admission "
	    "while a host exec is posted");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(admission_jail_buckets, tc)
{
	struct eg_target ta, tb, tc_, td, te;
	struct eg_saved cap, deadline;
	struct dqt_sleepwatch sl;
	struct eg_ev eva, evb, evc, evd, eve;
	struct eg_guard g;
	struct eg_run r;
	struct eg_jailed j;
	int jid;

	eg_require_knob_tier();
	eg_image(tc);
	jid = jail_setv(JAIL_CREATE, "name", EG_JAIL, "path", "/",
	    "persist", NULL, NULL);
	ATF_REQUIRE_MSG(jid > 0, "jail_setv: %s", jail_errmsg);
	j.jid = jid;
	ATF_REQUIRE(realpath(".", j.dir) != NULL);
	eg_guard_start(&g, 0);

	/* The host's root fills its uid bucket; the jail's root does not. */
	eg_save_set(&cap, "security.execguard.hold_max_uid", 1);
	eg_held_target(&g, &ta, NULL, NULL, &eva);
	eg_held_target(&g, &tb, pre_jail_attach, &j, &evb);
	ATF_CHECK_EQ(0, eg_pass(&g, evb.id));
	ATF_CHECK_EQ(0, eg_pass(&g, eva.id));
	eg_target_finish(&ta, &r);
	eg_check_ran(&r, "nnp=0");
	eg_target_finish(&tb, &r);
	eg_check_ran(&r, "nnp=0");
	eg_restore(&cap);

	/* The jail fills its bucket; the host's is its own. */
	eg_save_set(&cap, "security.execguard.hold_max_prison", 1);
	eg_save_set(&deadline, "security.execguard.deadline_ms",
	    EG_DEADLINE_MAX_MS);
	eg_sleeps_start(&sl, "exadmit");
	eg_held_target(&g, &tc_, pre_jail_attach, &j, &evc);
	eg_target_start(&td, "./image", eg_argv, pre_jail_attach, &j);
	eg_target_go(&td);
	while (eg_sleeps_read(&sl) != td.pid)
		continue;
	dqt_sleepwatch_stop(&sl);
	eg_held_target(&g, &te, NULL, NULL, &eve);
	ATF_CHECK_EQ(0, eg_pass(&g, eve.id));
	eg_target_finish(&te, &r);
	eg_check_ran(&r, "nnp=0");
	/* Room in the jail: the waiting exec is posted. */
	eg_guard_target(&g, td.pid, EG_HOLD);
	ATF_CHECK_EQ(0, eg_pass(&g, evc.id));
	eg_guard_wait_event(&g, 1, &evd);
	ATF_CHECK_EQ(0, eg_pass(&g, evd.id));
	eg_target_finish(&tc_, &r);
	eg_check_ran(&r, "nnp=0");
	eg_target_finish(&td, &r);
	eg_check_ran(&r, "nnp=0");
	eg_restore(&deadline);
	eg_restore(&cap);
	eg_guard_stop(&g);
	(void)jail_remove(jid);
}
ATF_TC_CLEANUP(admission_jail_buckets, tc)
{
	int jid;

	eg_caps_reset();
	jid = jail_getid(EG_JAIL);
	if (jid > 0)
		(void)jail_remove(jid);
}

#define	EG_WJAIL	"dqeg_watch"

ATF_TC_WITH_CLEANUP(watch_removed_jail);
ATF_TC_HEAD(watch_removed_jail, tc)
{
	atf_tc_set_md_var(tc, "descr", "BX-3: a watch list whose only jail "
	    "is removed watches nothing, not every prison: a host exec runs "
	    "unposted (unwatched +1)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(watch_removed_jail, tc)
{
	struct dq_execguard_watch w;
	struct eg_guard g;
	struct eg_target t;
	struct eg_run r;
	uint64_t unwatched;
	int jid;

	eg_require_knob_tier();
	eg_image(tc);
	jid = jail_setv(JAIL_CREATE, "name", EG_WJAIL, "path", "/",
	    "persist", NULL, NULL);
	ATF_REQUIRE_MSG(jid > 0, "jail_setv: %s", jail_errmsg);
	eg_guard_start(&g, 0);
	memset(&w, 0, sizeof(w));
	w.dgw_version = DQ_API_VERSION;
	w.dgw_count = 1;
	w.dgw_jid[0] = jid;
	ATF_REQUIRE_MSG(ioctl(g.q, DQ_IOC_EXECGUARD_WATCH, &w) == 0,
	    "WATCH: %s", strerror(errno));
	ATF_REQUIRE_EQ(0, jail_remove(jid));
	unwatched = eg_counter("unwatched");
	eg_target_start(&t, "./image", eg_argv, NULL, NULL);
	eg_guard_target(&g, t.pid, EG_HOLD);
	eg_target_go(&t);
	eg_target_finish(&t, &r);
	eg_check_ran(&r, "nnp=0");
	pthread_mutex_lock(&g.mtx);
	ATF_CHECK_EQ_MSG(0, g.target_events, "the exec was posted");
	pthread_mutex_unlock(&g.mtx);
	ATF_CHECK(eg_counter("unwatched") >= unwatched + 1);
	eg_guard_stop(&g);
}
ATF_TC_CLEANUP(watch_removed_jail, tc)
{
	int jid;

	jid = jail_getid(EG_WJAIL);
	if (jid > 0)
		(void)jail_remove(jid);
}

/* The exec'ing thread has siblings, asleep, when it calls execve(2). */
static void *
eg_sibling(void *arg __unused)
{

	for (;;)
		pause();
	return (NULL);
}

/*
 * Many siblings: when the hold's ERESTART resumes them, each may take
 * the pending SIGKILL first and enter exit1() while the exec thread
 * restarts execve(2), the ordering that lost the signal.
 */
#define	EG_SIBLINGS	16

static void
pre_threads(void *arg __unused)
{
	pthread_t thr;
	int i;

	for (i = 0; i < EG_SIBLINGS; i++)
		if (pthread_create(&thr, NULL, eg_sibling, NULL) != 0)
			_exit(124);
}

#define	EG_SIGKILL_ITERATIONS	100

ATF_TC_WITH_CLEANUP(hold_sigkill_threaded);
ATF_TC_HEAD(hold_sigkill_threaded, tc)
{
	atf_tc_set_md_var(tc, "descr", "review K4: SIGKILL of a held exec "
	    "whose process has other threads (suspended by the exec) ends the "
	    "hold at once (intr +1, no timeout) and the process dies by it, "
	    "every time of " __XSTRING(EG_SIGKILL_ITERATIONS) " (before the "
	    "fix a resumed sibling could take the signal into exit1() and "
	    "lose it to the restarted exec's single-threading: the exec ran)");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "900");
}
ATF_TC_BODY(hold_sigkill_threaded, tc)
{
	struct eg_saved deadline;
	struct eg_guard g;
	struct eg_target t;
	struct eg_run r;
	struct eg_ev ev;
	uint64_t intr, timeout;
	char buf[32];
	int i;

	eg_require_knob_tier();
	eg_image(tc);
	/*
	 * The kill must come before the deadline; a lost kill (the hold runs
	 * out, the image runs) still shows within the iteration.
	 */
	eg_save_set(&deadline, "security.execguard.deadline_ms",
	    EG_DEADLINE_MAX_MS);
	eg_guard_start(&g, 0);
	for (i = 1; i <= EG_SIGKILL_ITERATIONS; i++) {
		intr = eg_counter("intr");
		timeout = eg_counter("timeout");
		eg_held_target(&g, &t, pre_threads, NULL, &ev);
		ATF_REQUIRE_EQ(0, kill(t.pid, SIGKILL));
		eg_target_finish(&t, &r);
		ATF_REQUIRE_MSG(WIFSIGNALED(r.status) &&
		    WTERMSIG(r.status) == SIGKILL, "iteration %d: %s (timeout "
		    "+%ju)", i, dqt_status_str(r.status, buf, sizeof(buf)),
		    (uintmax_t)(eg_counter("timeout") - timeout));
		ATF_REQUIRE_EQ_MSG(intr + 1, eg_counter("intr"),
		    "iteration %d: intr", i);
		ATF_REQUIRE_EQ_MSG(timeout, eg_counter("timeout"),
		    "iteration %d: timeout", i);
		ATF_REQUIRE_EQ_MSG(ESRCH, eg_pass(&g, ev.id),
		    "iteration %d: the late PASS", i);
	}
	eg_guard_stop(&g);
	eg_restore(&deadline);
}
ATF_TC_CLEANUP(hold_sigkill_threaded, tc)
{

	eg_caps_reset();
}

ATF_TC(hold_stop_cont);
ATF_TC_HEAD(hold_stop_cont, tc)
{
	atf_tc_set_md_var(tc, "descr", "review K4: SIGSTOP stops a held exec "
	    "in its wait and SIGCONT resumes it; the hold goes on (no intr) "
	    "and PASS runs the image");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(hold_stop_cont, tc)
{
	struct eg_guard g;
	struct eg_target t;
	struct eg_run r;
	struct eg_ev ev;
	uint64_t intr;
	int status;

	eg_require_knob_tier();
	eg_image(tc);
	intr = eg_counter("intr");
	eg_guard_start(&g, 0);
	eg_held_target(&g, &t, NULL, NULL, &ev);
	ATF_REQUIRE_EQ(0, kill(t.pid, SIGSTOP));
	ATF_REQUIRE_EQ(t.pid, waitpid(t.pid, &status, WUNTRACED));
	ATF_CHECK(WIFSTOPPED(status) && WSTOPSIG(status) == SIGSTOP);
	ATF_REQUIRE_EQ(0, kill(t.pid, SIGCONT));
	ATF_REQUIRE_EQ(t.pid, waitpid(t.pid, &status, WCONTINUED));
	ATF_CHECK(WIFCONTINUED(status));
	ATF_CHECK_EQ(0, eg_pass(&g, ev.id));
	eg_target_finish(&t, &r);
	eg_check_ran(&r, "nnp=0");
	ATF_CHECK_EQ(intr, eg_counter("intr"));
	eg_guard_stop(&g);
}

ATF_TC(hold_ptrace_ebusy);
ATF_TC_HEAD(hold_ptrace_ebusy, tc)
{
	atf_tc_set_md_var(tc, "descr", "review K4: PT_ATTACH to a process "
	    "whose exec is held fails with EBUSY; the exec then runs");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(hold_ptrace_ebusy, tc)
{
	struct eg_guard g;
	struct eg_target t;
	struct eg_run r;
	struct eg_ev ev;

	eg_require_knob_tier();
	eg_image(tc);
	eg_guard_start(&g, 0);
	eg_held_target(&g, &t, NULL, NULL, &ev);
	errno = 0;
	ATF_CHECK_EQ(-1, ptrace(PT_ATTACH, t.pid, NULL, 0));
	ATF_CHECK_EQ(EBUSY, errno);
	ATF_CHECK_EQ(0, eg_pass(&g, ev.id));
	eg_target_finish(&t, &r);
	eg_check_ran(&r, "nnp=0");
	eg_guard_stop(&g);
}

ATF_TC(hold_signal_restart);
ATF_TC_HEAD(hold_signal_restart, tc)
{
	atf_tc_set_md_var(tc, "descr", "review K3: a signal caught with "
	    "SA_RESTART during the hold restarts execve(2): the exec is "
	    "posted again and runs when that one is answered (intr +1)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(hold_signal_restart, tc)
{
	struct sigaction sa;
	struct eg_guard g;
	struct eg_target t;
	struct eg_run r;
	struct eg_ev ev, ev2;
	uint64_t intr;

	eg_require_knob_tier();
	eg_image(tc);
	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = eg_sigusr1;
	sa.sa_flags = SA_RESTART;
	ATF_REQUIRE_EQ(0, sigaction(SIGUSR1, &sa, NULL));
	intr = eg_counter("intr");
	eg_guard_start(&g, 0);
	eg_held_target(&g, &t, NULL, NULL, &ev);
	ATF_REQUIRE_EQ(0, kill(t.pid, SIGUSR1));
	eg_guard_wait_event(&g, 2, &ev2);
	ATF_CHECK(ev2.id != ev.id);
	ATF_CHECK_EQ(ESRCH, eg_pass(&g, ev.id));
	ATF_CHECK_EQ(0, eg_pass(&g, ev2.id));
	eg_target_finish(&t, &r);
	eg_check_ran(&r, "nnp=0");
	ATF_CHECK(eg_counter("intr") >= intr + 1);
	eg_guard_stop(&g);
}

/* The vfork parent: it reports when vfork returns, then reaps the child. */
struct eg_vfork {
	int	resumed;	/* write end: "r" once vfork returned */
};

static void
pre_vfork(void *arg)
{
	struct eg_vfork *v = arg;
	int status;
	pid_t pid;

	pid = vfork();
	if (pid == -1)
		_exit(125);
	if (pid == 0) {
		execve("./image", eg_argv, environ);
		_exit(127);
	}
	(void)write(v->resumed, "r", 1);
	if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status))
		_exit(126);
	_exit(WEXITSTATUS(status));
}

/*
 * After the hold is seen: the parent must sleep in its vfork wait twice
 * more (it sleeps again every second while it waits), the second sleep
 * well after the hold began, and must not have written; a parent released
 * early writes instead.  Sleeps reported before the hold are drained.
 */
static void
eg_vfork_waits(struct dqt_sleepwatch *w, pid_t parent, int resumed)
{
	struct pollfd pfd[2];
	int sleeps;

	dqt_sleepwatch_drain(w);
	for (sleeps = 0; sleeps < 2;) {
		pfd[0].fd = w->fd;
		pfd[0].events = POLLIN;
		pfd[1].fd = resumed;
		pfd[1].events = POLLIN;
		ATF_REQUIRE(poll(pfd, 2, INFTIM) > 0);
		ATF_REQUIRE_MSG(pfd[1].revents == 0, "the vfork parent was "
		    "released while its child's exec was held");
		if (eg_sleeps_read(w) == parent)
			sleeps++;
	}
	ATF_CHECK(eg_pipe_empty(resumed));
}

static void
eg_vfork_case(const atf_tc_t *tc, bool deny)
{
	struct dq_exec_answer a;
	struct dqt_sleepwatch sl;
	struct eg_saved deadline;
	struct eg_vfork v;
	struct eg_guard g;
	struct eg_target t;
	struct eg_run r;
	struct eg_ev ev;
	int resumed[2];
	char buf[32];

	eg_require_knob_tier();
	eg_image(tc);
	/* The hold lasts while the parent sleeps twice: the longest. */
	eg_save_set(&deadline, "security.execguard.deadline_ms",
	    EG_DEADLINE_MAX_MS);
	ATF_REQUIRE_EQ(0, pipe(resumed));
	v.resumed = resumed[1];
	eg_guard_start(&g, 0);
	eg_target_start(&t, "./image", eg_argv, pre_vfork, &v);
	(void)close(resumed[1]);
	eg_guard_target_children(&g, t.pid, EG_HOLD);
	eg_sleeps_start(&sl, "ppwait");
	eg_target_go(&t);
	eg_guard_wait_event(&g, 1, &ev);
	eg_vfork_waits(&sl, t.pid, resumed[0]);
	dqt_sleepwatch_stop(&sl);
	if (deny) {
		eg_answer_init(&a, DQ_EXEC_DENY);
		a.dxa_errno = EACCES;
		ATF_CHECK_EQ(0, eg_reply_answer(g.q, ev.id, &a));
	} else
		ATF_CHECK_EQ(0, eg_pass(&g, ev.id));
	ATF_REQUIRE_EQ(1, read(resumed[0], buf, 1));
	eg_target_finish(&t, &r);
	if (deny)
		ATF_CHECK_MSG(WIFEXITED(r.status) &&
		    WEXITSTATUS(r.status) == 127, "denied child: %s",
		    dqt_status_str(r.status, buf, sizeof(buf)));
	else {
		ATF_CHECK_MSG(WIFEXITED(r.status) &&
		    WEXITSTATUS(r.status) == 0, "child: %s",
		    dqt_status_str(r.status, buf, sizeof(buf)));
		ATF_CHECK_MSG(strstr(r.out, "nnp=0") != NULL, "output \"%s\"",
		    r.out);
	}
	(void)close(resumed[0]);
	eg_guard_stop(&g);
	eg_restore(&deadline);
}

ATF_TC_WITH_CLEANUP(hold_vfork_parent);
ATF_TC_HEAD(hold_vfork_parent, tc)
{
	atf_tc_set_md_var(tc, "descr", "review K4: a vfork parent stays in "
	    "its vfork wait while its child's exec is held, and returns once "
	    "PASS ran the image");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(hold_vfork_parent, tc)
{

	eg_vfork_case(tc, false);
}
ATF_TC_CLEANUP(hold_vfork_parent, tc)
{

	eg_caps_reset();
}

ATF_TC_WITH_CLEANUP(hold_vfork_parent_deny);
ATF_TC_HEAD(hold_vfork_parent_deny, tc)
{
	atf_tc_set_md_var(tc, "descr", "review K4: a vfork parent stays in "
	    "its vfork wait while its child's exec is held, and returns once "
	    "DENY failed the exec and the child exited");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(hold_vfork_parent_deny, tc)
{

	eg_vfork_case(tc, true);
}
ATF_TC_CLEANUP(hold_vfork_parent_deny, tc)
{

	eg_caps_reset();
}

/*
 * Review K6: the commit's refusal leaves the process unchanged.  The
 * exec'ing process shares its descriptor table with its parent (rfork
 * without RFFDG).  The ATTACH (NODIRS) is accepted at REPLY; while the
 * commit is parked (debug.dq.hold_exec_commit), the parent opens a
 * directory in the shared table; the commit then refuses (EPERM).  The
 * child, back from its failed exec, opens a file, and the parent finds it
 * in its own table: the table is still the shared one.
 */
struct eg_shared {
	int	cmd;		/* read end: 'o' opens a directory */
	int	ack;		/* write end: the directory's number */
	int	rep[2];		/* the child's errno and descriptor */
};

static void
pre_shared(void *arg)
{
	struct eg_shared *x = arg;
	int dfd, rep[2], shared, status;
	pid_t pid;
	char c;

	pid = rfork(RFPROC);
	if (pid == -1)
		_exit(125);
	if (pid == 0) {
		execve("./image", eg_argv, environ);
		rep[0] = errno;
		rep[1] = open("/dev/null", O_RDONLY);
		(void)write(x->rep[1], rep, sizeof(rep));
		_exit(0);
	}
	if (read(x->cmd, &c, 1) != 1)
		_exit(125);
	dfd = open(".", O_RDONLY | O_DIRECTORY);
	(void)write(x->ack, &dfd, sizeof(dfd));
	if (read(x->rep[0], rep, sizeof(rep)) != sizeof(rep))
		_exit(125);
	shared = rep[1] >= 0 && fcntl(rep[1], F_GETFD) != -1;
	printf("exec=%d shared=%d\n", rep[0], shared ? 1 : 0);
	fflush(stdout);
	if (waitpid(pid, &status, 0) != pid)
		_exit(126);
	_exit(0);
}

ATF_TC(commit_refused_unchanged);
ATF_TC_HEAD(commit_refused_unchanged, tc)
{
	atf_tc_set_md_var(tc, "descr", "review K6: an ATTACH refused at the "
	    "commit (EPERM: a directory opened in the shared table meanwhile) "
	    "fails the exec and leaves the descriptor table shared "
	    "(commit_refused +1)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(commit_refused_unchanged, tc)
{
	struct eg_shared x;
	struct eg_broker b;
	struct eg_guard g;
	struct eg_target t;
	struct eg_run r;
	struct eg_ev ev;
	uint64_t refused;
	int cmd[2], ack[2], dfd, e, shared;
	u_int one;

	eg_require_knob_tier();
	eg_image(tc);
	ATF_REQUIRE_EQ(0, pipe(cmd));
	ATF_REQUIRE_EQ(0, pipe(ack));
	ATF_REQUIRE_EQ(0, pipe(x.rep));
	x.cmd = cmd[0];
	x.ack = ack[1];
	refused = eg_counter("commit_refused");
	eg_broker_start(&b);
	eg_guard_start(&g, 0);
	eg_target_start(&t, "./image", eg_argv, pre_shared, &x);
	(void)close(cmd[0]);
	(void)close(ack[1]);
	(void)close(x.rep[0]);
	(void)close(x.rep[1]);
	eg_guard_target_children(&g, t.pid, EG_HOLD);
	eg_target_go(&t);
	eg_guard_wait_event(&g, 1, &ev);
	one = 1;
	ATF_REQUIRE_MSG(sysctlbyname("debug.dq.hold_exec_commit", NULL, NULL,
	    &one, sizeof(one)) == 0, "debug.dq.hold_exec_commit: %s",
	    strerror(errno));
	ATF_CHECK_EQ(0, eg_attach(&g, ev.id, b.tokenfd, DQ_EXEC_A_NODIRS));
	ATF_REQUIRE_MSG(sysctlbyname("debug.dq.exec_commit_wait", NULL, NULL,
	    &one, sizeof(one)) == 0, "debug.dq.exec_commit_wait: %s",
	    strerror(errno));
	ATF_REQUIRE_EQ(1, write(cmd[1], "o", 1));
	ATF_REQUIRE_EQ((ssize_t)sizeof(dfd), dqt_read_full(ack[0], &dfd,
	    sizeof(dfd)));
	ATF_CHECK(dfd >= 0);
	ATF_REQUIRE(sysctlbyname("debug.dq.exec_commit_release", NULL, NULL,
	    &one, sizeof(one)) == 0);
	eg_target_finish(&t, &r);
	ATF_REQUIRE_MSG(sscanf(r.out, "exec=%d shared=%d", &e, &shared) == 2,
	    "output \"%s\"", r.out);
	ATF_CHECK_EQ_MSG(EPERM, e, "exec: %s", strerror(e));
	ATF_CHECK_MSG(shared == 1, "the refused exec unshared the table");
	ATF_CHECK_EQ(refused + 1, eg_counter("commit_refused"));
	(void)close(cmd[1]);
	(void)close(ack[0]);
	eg_broker_stop(&b);
	eg_guard_stop(&g);
}

ATF_TC(attach_linux_clone_fs);
ATF_TC_HEAD(attach_linux_clone_fs, tc)
{
	atf_tc_set_md_var(tc, "descr", "review K6: a Linux process that "
	    "shares its working directory state (clone CLONE_FS) is attached "
	    "at its exec, with a pwddesc of its own, and the image runs "
	    "attached (nnp=1)");
	atf_tc_set_md_var(tc, "require.user", "root");
	/* The program is amd64 Linux: the one permitted kind of skip. */
	atf_tc_set_md_var(tc, "require.arch", "amd64");
}
ATF_TC_BODY(attach_linux_clone_fs, tc)
{
	char *argv[] = { __DECONST(char *, "dq_execguard_linux"), NULL };
	struct dq_exec_result res;
	struct eg_broker b;
	struct eg_guard g;
	struct eg_target t;
	struct eg_run r;
	struct eg_ev ev;

	eg_require_knob_tier();
	eg_image(tc);
	dqt_copy_helper(tc, "dq_execguard_linux", "dq_execguard_linux");
	eg_broker_start(&b);
	eg_guard_start(&g, 0);
	/* The Linux program's own exec runs (PASS); its child is held. */
	eg_target_start(&t, "./dq_execguard_linux", argv, NULL, NULL);
	eg_guard_target_children(&g, t.pid, EG_HOLD);
	eg_target_go(&t);
	eg_guard_wait_event(&g, 1, &ev);
	ATF_CHECK_EQ(0, eg_attach(&g, ev.id, b.tokenfd, 0));
	eg_guard_wait_result(&g, &res);
	ATF_CHECK_EQ_MSG(0, res.dxr_errno, "exec: %s",
	    strerror(res.dxr_errno));
	ATF_CHECK((res.dxr_flags & DQ_EXEC_R_ATTACHED) != 0);
	eg_target_finish(&t, &r);
	eg_check_ran(&r, "nnp=1");
	eg_broker_stop(&b);
	eg_guard_stop(&g);
}

/*
 * Admission and the take against the decision rows (review 2 M1, M2).
 * The caps are made full with security.execguard.hold_max 1, which also
 * clamps the bucket caps: they are saved first, hold_max restored
 * first, and the cleanup does the same for a case that stopped half-way.
 */
#define	EG_HOLD_MAX	"security.execguard.hold_max"
#define	EG_HOLD_UID	"security.execguard.hold_max_uid"
#define	EG_HOLD_PRISON	"security.execguard.hold_max_prison"
#define	EG_HOLD_HOST	"security.execguard.hold_max_host"
#define	EG_DEADLINE	"security.execguard.deadline_ms"

static void
eg_caps_full(void)
{

	dqt_sysctl_save(EG_HOLD_UID);
	dqt_sysctl_save(EG_HOLD_PRISON);
	dqt_sysctl_save(EG_HOLD_HOST);
	dqt_sysctl_save_set_int(EG_HOLD_MAX, 1);
	/* The held exec stays held while the other is watched: the longest. */
	dqt_sysctl_save_set_int(EG_DEADLINE, EG_DEADLINE_MAX_MS);
}

/* The caps and the deadline, saved for the cleanup (restored as above). */
static void
eg_caps_save(void)
{

	dqt_sysctl_save(EG_HOLD_UID);
	dqt_sysctl_save(EG_HOLD_PRISON);
	dqt_sysctl_save(EG_HOLD_HOST);
	dqt_sysctl_save(EG_HOLD_MAX);
	dqt_sysctl_save(EG_DEADLINE);
}

static void
eg_caps_full_restore(void)
{

	(void)dqt_sysctl_restore(EG_HOLD_MAX);
	(void)dqt_sysctl_restore(EG_HOLD_UID);
	(void)dqt_sysctl_restore(EG_HOLD_PRISON);
	(void)dqt_sysctl_restore(EG_HOLD_HOST);
	(void)dqt_sysctl_restore(EG_DEADLINE);
}

/*
 * The excluded launcher's child: a process that is excluded when it calls
 * execve(2) and execs an image without a Core authority, as a SwitchBoard
 * unit does (DQ_EXEC_F_CORE_LAUNCHER).  The test switch marks the target
 * itself excluded, standing in for the launcher it would inherit it from.
 * The cases using it run on the knob tier with the test switch on
 * (kern.mac_capability.test_issuer=1 in LOADER_EXTRA), not on the stack
 * tier: the kernel path is the same (review 3 nit).
 */
static void
pre_exclude_self(void *arg __unused)
{
	int one = 1;

	if (sysctlbyname("debug.mac_capability.test_issuer_exclude_self", NULL,
	    NULL, &one, sizeof(one)) != 0)
		_exit(122);
}

static void
eg_require_exclude_self(void)
{
	size_t len;
	int v;

	len = sizeof(v);
	if (sysctlbyname("kern.mac_capability.test_issuer", &v, &len, NULL,
	    0) != 0 || v != 1)
		atf_tc_skip("DEFERRED_STACK_TIER: an excluded launcher's "
		    "child needs the test switch of test issuers: GENERIC-TEST "
		    "with kern.mac_capability.test_issuer=1 (vm-provider.sh "
		    "STACK_TIER=1, or LOADER_EXTRA on the knob tier)");
}

#define	EG_UJAIL	"dqeg_unwatched"

ATF_TC_WITH_CLEANUP(admission_unwatched_full);
ATF_TC_HEAD(admission_unwatched_full, tc)
{
	atf_tc_set_md_var(tc, "descr", "review 2 M1 (row 6): with the caps "
	    "full, an exec in a jail the guard does not watch runs at once "
	    "(unwatched +1); it does not wait for room and fail with EACCES");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(admission_unwatched_full, tc)
{
	struct dq_execguard_watch w;
	struct eg_target ta, tb;
	struct eg_guard g;
	struct eg_jailed j;
	struct eg_run r;
	struct eg_ev eva;
	uint64_t unwatched;
	int jid;

	eg_require_knob_tier();
	eg_image(tc);
	jid = jail_setv(JAIL_CREATE, "name", EG_UJAIL, "path", "/",
	    "persist", NULL, NULL);
	ATF_REQUIRE_MSG(jid > 0, "jail_setv: %s", jail_errmsg);
	j.jid = jid;
	ATF_REQUIRE(realpath(".", j.dir) != NULL);
	eg_guard_start(&g, 0);
	/* The guard watches the host only. */
	memset(&w, 0, sizeof(w));
	w.dgw_version = DQ_API_VERSION;
	w.dgw_count = 1;
	w.dgw_jid[0] = 0;
	ATF_REQUIRE_MSG(ioctl(g.q, DQ_IOC_EXECGUARD_WATCH, &w) == 0,
	    "WATCH: %s", strerror(errno));
	eg_caps_full();
	/* A held host exec takes the only room. */
	eg_held_target(&g, &ta, NULL, NULL, &eva);
	unwatched = eg_counter("unwatched");
	eg_target_start(&tb, "./image", eg_argv, pre_jail_attach, &j);
	eg_target_go(&tb);
	eg_target_finish(&tb, &r);
	eg_check_ran(&r, "nnp=0");
	ATF_CHECK(eg_counter("unwatched") >= unwatched + 1);
	ATF_CHECK_EQ(0, eg_pass(&g, eva.id));
	eg_target_finish(&ta, &r);
	eg_check_ran(&r, "nnp=0");
	eg_caps_full_restore();
	eg_guard_stop(&g);
	(void)jail_remove(jid);
}
ATF_TC_CLEANUP(admission_unwatched_full, tc)
{
	int jid;

	eg_caps_full_restore();
	jid = jail_getid(EG_UJAIL);
	if (jid > 0)
		(void)jail_remove(jid);
}

ATF_TC_WITH_CLEANUP(core_launcher_waits_for_room);
ATF_TC_HEAD(core_launcher_waits_for_room, tc)
{
	atf_tc_set_md_var(tc, "descr", "review 2 M1 (row 13): with root's "
	    "bucket full and room under the global cap, the non-Core exec of "
	    "an excluded process (CORE_LAUNCHER), "
	    "which admission lets through, waits for room at the post "
	    "(exadmit) within its deadline, and is posted once there is room; "
	    "it is not refused at once");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(core_launcher_waits_for_room, tc)
{
	struct dqt_sleepwatch sl;
	struct eg_target ta, tb;
	struct eg_guard g;
	struct eg_run r;
	struct eg_ev eva, evb;

	eg_require_knob_tier();
	eg_require_exclude_self();
	eg_image(tc);
	eg_guard_start(&g, 0);
	/*
	 * Room under the global cap, none in root's bucket: the take counts
	 * against the global cap at once and waits for the bucket (with the
	 * global cap full it would be EACCES at once, review 3 M1).
	 */
	eg_caps_save();
	ATF_REQUIRE_EQ(0, eg_sysctl_set(EG_DEADLINE, EG_DEADLINE_MAX_MS));
	ATF_REQUIRE_EQ(0, eg_sysctl_set(EG_HOLD_MAX, 2));
	ATF_REQUIRE_EQ(0, eg_sysctl_set(EG_HOLD_UID, 1));
	eg_held_target(&g, &ta, NULL, NULL, &eva);
	eg_sleeps_start(&sl, "exadmit");
	eg_target_start(&tb, "./image", eg_argv, pre_exclude_self, NULL);
	eg_guard_target(&g, tb.pid, EG_HOLD);
	eg_target_go(&tb);
	/* tb.err ends (EOF or an errno) once the exec stops waiting. */
	ATF_CHECK_MSG(dqt_sleepwatch_next_before(&sl, tb.pid, tb.err),
	    "the excluded process's exec did not wait for room");
	dqt_sleepwatch_stop(&sl);
	/* Room: the waiting exec is posted, flagged as a Core launch. */
	ATF_CHECK_EQ(0, eg_pass(&g, eva.id));
	eg_guard_wait_event(&g, 1, &evb);
	ATF_CHECK_MSG((evb.ev.dxe_flags & DQ_EXEC_F_CORE_LAUNCHER) != 0,
	    "flags %#x", evb.ev.dxe_flags);
	ATF_CHECK_EQ(0, eg_pass(&g, evb.id));
	eg_target_finish(&ta, &r);
	eg_check_ran(&r, "nnp=0");
	eg_target_finish(&tb, &r);
	/* An exec without a Core authority leaves the process excluded no more. */
	eg_check_ran(&r, "excl=0");
	eg_caps_full_restore();
	eg_guard_stop(&g);
}
ATF_TC_CLEANUP(core_launcher_waits_for_room, tc)
{

	eg_caps_full_restore();
}

ATF_TC(core_launcher_attach);
ATF_TC_HEAD(core_launcher_attach, tc)
{
	atf_tc_set_md_var(tc, "descr", "review 2 M2: the guard attaches the "
	    "non-Core exec of an excluded process (a SwitchBoard unit's): the "
	    "event is flagged CORE_LAUNCHER, the image runs attached "
	    "(no_new_privs) and not excluded; an INVARIANTS kernel asserted "
	    "the process was not excluded");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(core_launcher_attach, tc)
{
	struct eg_broker b;
	struct eg_guard g;
	struct eg_target t;
	struct eg_run r;
	struct eg_ev ev;
	uint64_t attached;
	int error;

	eg_require_knob_tier();
	eg_require_exclude_self();
	eg_image(tc);
	eg_broker_start(&b);
	eg_guard_start(&g, 0);
	attached = eg_counter("attach_commit");
	eg_held_target(&g, &t, pre_exclude_self, NULL, &ev);
	ATF_CHECK_MSG((ev.ev.dxe_flags & DQ_EXEC_F_CORE_LAUNCHER) != 0,
	    "flags %#x", ev.ev.dxe_flags);
	error = eg_attach(&g, ev.id, b.tokenfd, 0);
	ATF_REQUIRE_EQ_MSG(0, error, "ATTACH: %s", strerror(error));
	eg_target_finish(&t, &r);
	eg_check_ran(&r, "nnp=1");
	eg_check_ran(&r, "excl=0");
	ATF_CHECK(eg_broker_marked(&b) >= 1);
	ATF_CHECK_EQ(attached + 1, eg_counter("attach_commit"));
	eg_guard_stop(&g);
	eg_broker_stop(&b);
}

/*
 * The host's bucket and one host user (owner decision 2026-11-29, review 2
 * S3): with the boot's defaults, one real uid at its cap leaves room in
 * the host's bucket, so another host uid's exec is held at once, not made
 * to wait.  The uid's execs are root's; the other's run as PIN_USER.
 */
ATF_TC_WITH_CLEANUP(host_bucket_outlasts_uid);
ATF_TC_HEAD(host_bucket_outlasts_uid, tc)
{
	atf_tc_set_md_var(tc, "descr", "review 2 S3 (owner decision): "
	    "security.execguard.hold_max_host defaults to more than "
	    "hold_max_uid, so with root's held execs at the uid cap another "
	    "host uid's exec is still held (posted) at once");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(host_bucket_outlasts_uid, tc)
{
	struct eg_target *t, tu;
	struct eg_guard g;
	struct eg_run r;
	struct eg_ev *ev, evu;
	int i, max, max_uid, max_host;

	eg_require_knob_tier();
	eg_image(tc);
	max = eg_sysctl_int(EG_HOLD_MAX);
	max_uid = eg_sysctl_int(EG_HOLD_UID);
	max_host = eg_sysctl_int(EG_HOLD_HOST);
	ATF_REQUIRE_MSG(max_host > max_uid && max_uid < max,
	    "hold_max %d, uid %d, host %d: the defaults leave no room",
	    max, max_uid, max_host);
	/* The holds outlast the case's own steps: the longest. */
	dqt_sysctl_save_set_int(EG_DEADLINE, EG_DEADLINE_MAX_MS);
	t = calloc(max_uid, sizeof(*t));
	ev = calloc(max_uid, sizeof(*ev));
	ATF_REQUIRE(t != NULL && ev != NULL);
	eg_guard_start(&g, 0);
	for (i = 0; i < max_uid; i++)
		eg_held_target(&g, &t[i], NULL, NULL, &ev[i]);
	ATF_CHECK(eg_sysctl_int("security.execguard.holds") >= max_uid);
	/* Root is at its cap; uid PIN_USER is held at once. */
	eg_held_target(&g, &tu, pre_user, NULL, &evu);
	ATF_CHECK_EQ(0, eg_pass(&g, evu.id));
	eg_target_finish(&tu, &r);
	eg_check_ran(&r, "nnp=0");
	for (i = 0; i < max_uid; i++) {
		ATF_CHECK_EQ(0, eg_pass(&g, ev[i].id));
		eg_target_finish(&t[i], &r);
		eg_check_ran(&r, "nnp=0");
	}
	(void)dqt_sysctl_restore(EG_DEADLINE);
	eg_guard_stop(&g);
	free(t);
	free(ev);
}
ATF_TC_CLEANUP(host_bucket_outlasts_uid, tc)
{

	(void)dqt_sysctl_restore(EG_DEADLINE);
}

/*
 * Review 3 of dq/exec-guard-2: the exec-args pool (M1) and the errno order
 * (M2).
 */

/*
 * A guard process that answers nothing, watching the host only: every
 * exec it is posted stays held until it dies.  It writes each held exec's
 * pid to sock.  Returns its pid; kill it to let the held execs go.
 */
static pid_t
eg_silent_guard(int *sockp)
{
	struct dq_execguard_watch w;
	const struct dq_event *e;
	const void *body;
	size_t bodylen;
	ssize_t n;
	char *buf, c;
	int sv[2], q;
	pid_t guard, pid;

	ATF_REQUIRE_EQ(0, socketpair(PF_UNIX, SOCK_STREAM, 0, sv));
	guard = fork();
	ATF_REQUIRE(guard != -1);
	if (guard == 0) {
		(void)close(sv[0]);
		q = dq_open();
		memset(&w, 0, sizeof(w));
		w.dgw_version = DQ_API_VERSION;
		w.dgw_count = 1;
		w.dgw_jid[0] = 0;
		c = q != -1 && eg_bind(q, 0) == 0 &&
		    ioctl(q, DQ_IOC_EXECGUARD_WATCH, &w) == 0 ? 'b' : 'x';
		(void)write(sv[1], &c, 1);
		buf = malloc(1024 * 1024);
		while (buf != NULL && (n = read(q, buf, 1024 * 1024)) > 0) {
			for (e = dq_event_first(buf, (size_t)n); e != NULL;
			    e = dq_event_next(buf, (size_t)n, e)) {
				if (e->de_op != DQ_OP_EXEC_DECIDE)
					continue;
				body = dq_event_body(e, &bodylen);
				if (bodylen < sizeof(struct dq_exec_event))
					continue;
				pid = ((const struct dq_exec_event *)body)->
				    dxe_pid;
				(void)write(sv[1], &pid, sizeof(pid));
			}
		}
		for (;;)
			pause();
	}
	(void)close(sv[1]);
	ATF_REQUIRE_EQ(1, read(sv[0], &c, 1));
	ATF_REQUIRE_EQ_MSG('b', c, "the silent guard did not bind and watch");
	*sockp = sv[0];
	return (guard);
}

/* The next held pid the silent guard reports. */
static pid_t
eg_silent_next(int sock)
{
	pid_t pid;

	ATF_REQUIRE_EQ((ssize_t)sizeof(pid), dqt_read_full(sock, &pid,
	    sizeof(pid)));
	return (pid);
}

/* Whether an end (EOF or an errno) is already readable on fd. */
static bool
eg_ended(int fd)
{
	struct pollfd pfd;

	pfd.fd = fd;
	pfd.events = POLLIN;
	ATF_REQUIRE(poll(&pfd, 1, 0) >= 0);
	return (pfd.revents != 0);
}

#define	EG_PJAIL	"dqeg_pool"

/*
 * Against a kernel without review 3's M1, whether the pool is empty when
 * the unheld exec allocates its buffer depends on how far the other execs
 * have got by then, so the case catches the old behaviour only most of the
 * time; with the fix those execs end at once, so there is no steady state
 * to wait for first (review 4 nit).
 */
ATF_TC_WITH_CLEANUP(pool_kept_for_unheld);
ATF_TC_HEAD(pool_kept_for_unheld, tc)
{
	atf_tc_set_md_var(tc, "descr", "review 3 M1: with hold_max 2 and "
	    "hold_max_uid 1, as many excluded processes' non-Core execs as "
	    "the exec-args pool has entries take no more than hold_max "
	    "buffers (one held, one waiting in the take, the rest EACCES at "
	    "once), so an unheld exec (an unwatched jail's) still finds a "
	    "buffer while the take still waits");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(pool_kept_for_unheld, tc)
{
	struct dqt_sleepwatch sl;
	struct eg_target t0, t1, *tn, tp;
	struct eg_jailed j;
	struct eg_run r;
	int i, max, entries, sock, jid, status;
	pid_t guard;

	eg_require_knob_tier();
	eg_require_exclude_self();
	eg_image(tc);
	/* hold_max defaults to its limit, half the pool. */
	max = eg_sysctl_int(EG_HOLD_MAX);
	ATF_REQUIRE_EQ_MSG(EINVAL, eg_sysctl_set(EG_HOLD_MAX, max + 1),
	    "hold_max %d is not at its limit (exec_map_entries / 2)", max);
	entries = 2 * max;
	jid = jail_setv(JAIL_CREATE, "name", EG_PJAIL, "path", "/",
	    "persist", NULL, NULL);
	ATF_REQUIRE_MSG(jid > 0, "jail_setv: %s", jail_errmsg);
	j.jid = jid;
	ATF_REQUIRE(realpath(".", j.dir) != NULL);
	eg_caps_save();
	ATF_REQUIRE_EQ(0, eg_sysctl_set(EG_DEADLINE, EG_DEADLINE_MAX_MS));
	ATF_REQUIRE_EQ(0, eg_sysctl_set(EG_HOLD_MAX, 2));
	ATF_REQUIRE_EQ(0, eg_sysctl_set(EG_HOLD_UID, 1));
	/*
	 * The sleep watch's dtrace(1) is an exec too: started before the
	 * guard that answers nothing, or it would be held and take room.
	 */
	eg_sleeps_start(&sl, "exadmit");
	guard = eg_silent_guard(&sock);

	/* One held: the uid's bucket full, one global unit. */
	eg_target_start(&t0, "./image", eg_argv, pre_exclude_self, NULL);
	eg_target_go(&t0);
	ATF_REQUIRE_EQ(t0.pid, eg_silent_next(sock));
	/* One waiting in the take for the uid's bucket: the other unit. */
	eg_target_start(&t1, "./image", eg_argv, pre_exclude_self, NULL);
	eg_target_go(&t1);
	ATF_REQUIRE_MSG(dqt_sleepwatch_next_before(&sl, t1.pid, t1.err),
	    "the take did not wait");
	dqt_sleepwatch_stop(&sl);
	/* As many more as the pool has buffers: the global cap is full. */
	tn = calloc(entries, sizeof(*tn));
	ATF_REQUIRE(tn != NULL);
	for (i = 0; i < entries; i++) {
		eg_target_start(&tn[i], "./image", eg_argv, pre_exclude_self,
		    NULL);
		eg_target_go(&tn[i]);
	}
	/* An unheld exec finds a buffer while the take still waits. */
	eg_target_start(&tp, "./image", eg_argv, pre_jail_attach, &j);
	eg_target_go(&tp);
	eg_target_finish(&tp, &r);
	eg_check_ran(&r, "nnp=0");
	ATF_CHECK_MSG(!eg_ended(t1.err), "the unheld exec found a buffer "
	    "only once the take's wait had ended");
	for (i = 0; i < entries; i++) {
		eg_target_finish(&tn[i], &r);
		ATF_CHECK_EQ_MSG(EACCES, r.exec_errno, "exec %d: %s", i,
		    strerror(r.exec_errno));
	}
	/* The guard goes: the held exec runs, the waiter gets its room. */
	ATF_REQUIRE_EQ(0, kill(guard, SIGKILL));
	ATF_REQUIRE_EQ(guard, waitpid(guard, &status, 0));
	eg_target_finish(&t0, &r);
	eg_check_ran(&r, "nnp=0");
	eg_target_finish(&t1, &r);
	eg_check_ran(&r, "nnp=0");
	free(tn);
	(void)close(sock);
	eg_caps_full_restore();
	(void)jail_remove(jid);
}
ATF_TC_CLEANUP(pool_kept_for_unheld, tc)
{
	int jid;

	eg_caps_full_restore();
	jid = jail_getid(EG_PJAIL);
	if (jid > 0)
		(void)jail_remove(jid);
}

ATF_TC_WITH_CLEANUP(attached_interp_keeps_room);
ATF_TC_HEAD(attached_interp_keeps_room, tc)
{
	atf_tc_set_md_var(tc, "descr", "review 3 M1: an attached exec keeps "
	    "its room while its Broker has not answered its interpreter "
	    "lookup (security.execguard.holds stays at 1 or more), and gives "
	    "it back when the exec ends");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(attached_interp_keeps_room, tc)
{
	struct eg_broker b;
	struct eg_guard g;
	struct eg_target t;
	struct eg_run r;
	struct eg_ev ev;
	int error;
	char c;

	eg_require_knob_tier();
	eg_image(tc);
	dqt_sysctl_save_set_int(EG_DEADLINE, EG_DEADLINE_MAX_MS);
	eg_broker_start(&b);
	eg_guard_start(&g, 0);
	ATF_REQUIRE_EQ(1, write(b.sock, "h", 1));
	eg_held_target(&g, &t, NULL, NULL, &ev);
	error = eg_attach(&g, ev.id, b.tokenfd, 0);
	ATF_REQUIRE_EQ_MSG(0, error, "ATTACH: %s", strerror(error));
	ATF_REQUIRE_EQ(1, read(b.sock, &c, 1));
	ATF_REQUIRE_EQ('i', c);
	/* Decided and attached, its interpreter lookup unanswered. */
	ATF_CHECK_MSG(eg_sysctl_int("security.execguard.holds") >= 1,
	    "the attached exec gave its room back before it ended");
	ATF_REQUIRE_EQ(1, write(b.sock, "r", 1));
	eg_target_finish(&t, &r);
	eg_check_ran(&r, "nnp=1");
	eg_guard_stop(&g);
	eg_broker_stop(&b);
	(void)dqt_sysctl_restore(EG_DEADLINE);
}
ATF_TC_CLEANUP(attached_interp_keeps_room, tc)
{

	(void)dqt_sysctl_restore(EG_DEADLINE);
}

/*
 * The errno order (M2): what a target reports from its own call, made in
 * its pre function with the caps full; it exits with the errno, or with
 * 127 or 126 for execvp(3), as sh(1) does.
 */
enum eg_probe { EG_P_MISSING, EG_P_NOTDIR, EG_P_E2BIG, EG_P_EXECVP };
/* security.execguard.deadline_ms's floor (its description: 100..30000). */
#define	EG_PROBE_DEADLINE_MS	100

/*
 * The probe's call and how long it took, on standard output ("waited=N"
 * ms): every probe must have waited for room until admission's deadline
 * and then gone on, or it never went through admission at all.
 */
static void
probe_exit(const struct timespec *t0, int status)
{
	struct timespec t1;
	int e;

	e = errno;
	(void)clock_gettime(CLOCK_MONOTONIC, &t1);
	printf("waited=%jd\n", (intmax_t)((t1.tv_sec - t0->tv_sec) * 1000 +
	    (t1.tv_nsec - t0->tv_nsec) / 1000000));
	fflush(stdout);
	errno = e;
	_exit(status);
}

static void
pre_probe(void *arg)
{
	char *argv[3] = { __DECONST(char *, "x"), NULL, NULL };
	enum eg_probe *what = arg;
	struct timespec t0;
	size_t len;
	int max;

	(void)clock_gettime(CLOCK_MONOTONIC, &t0);
	switch (*what) {
	case EG_P_MISSING:
		(void)execve("./dqeg_missing", argv, environ);
		probe_exit(&t0, errno);
	case EG_P_NOTDIR:
		(void)execve("./image/x", argv, environ);
		probe_exit(&t0, errno);
	case EG_P_E2BIG:
		len = sizeof(max);
		if (sysctlbyname("kern.argmax", &max, &len, NULL, 0) != 0)
			_exit(120);
		argv[1] = malloc((size_t)max + 1);
		if (argv[1] == NULL)
			_exit(120);
		memset(argv[1], 'a', (size_t)max);
		argv[1][max] = '\0';
		(void)execve("./image", argv, environ);
		probe_exit(&t0, errno);
	case EG_P_EXECVP:
		(void)execvp("dqeg_no_such_command", argv);
		probe_exit(&t0, errno == ENOENT ? 127 : 126);
	}
	_exit(121);
}

/*
 * The probe's exit status; it must have waited at least waited_ms (the
 * admission deadline it ran out) before its call returned.
 */
static int
eg_probe_status(enum eg_probe what, int waited_ms)
{
	struct eg_target t;
	struct eg_run r;
	const char *w;
	long ms;

	eg_target_start(&t, "./image", eg_argv, pre_probe, &what);
	eg_target_go(&t);
	eg_target_finish(&t, &r);
	ATF_REQUIRE_MSG(WIFEXITED(r.status), "probe %d: status %#x", what,
	    r.status);
	w = strstr(r.out, "waited=");
	ATF_REQUIRE_MSG(w != NULL && sscanf(w, "waited=%ld", &ms) == 1,
	    "probe %d: no time reported: %s", what, r.out);
	ATF_CHECK_MSG(ms >= waited_ms, "probe %d returned after %ld ms, "
	    "before admission's deadline (%d ms): it did not wait for room",
	    what, ms, waited_ms);
	return (WEXITSTATUS(r.status));
}

ATF_TC_WITH_CLEANUP(errno_order_full_caps);
ATF_TC_HEAD(errno_order_full_caps, tc)
{
	atf_tc_set_md_var(tc, "descr", "review 3 M2: with the caps full, an "
	    "exec fails with its own error first (ENOENT, ENOTDIR, E2BIG; "
	    "execvp(3) of an unknown command 127, not 126) once admission's "
	    "deadline has passed, and a held exec is still EACCES");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(errno_order_full_caps, tc)
{
	struct eg_target ta, tb;
	struct eg_guard g;
	struct eg_run r;
	struct eg_ev eva;

	eg_require_knob_tier();
	eg_image(tc);
	eg_guard_start(&g, 0);
	/* ta holds the only room, for the longest deadline. */
	eg_caps_full();
	eg_held_target(&g, &ta, NULL, NULL, &eva);
	/*
	 * The probes' admissions run out quickly; each waits for room until
	 * then (it is not exempt: the host is watched), and fails with its
	 * own errno after (review 4 S3).  A kernel without review 3's M2
	 * gives EACCES.
	 */
	ATF_REQUIRE_EQ(0, eg_sysctl_set(EG_DEADLINE, EG_PROBE_DEADLINE_MS));
	ATF_CHECK_EQ(ENOENT, eg_probe_status(EG_P_MISSING,
	    EG_PROBE_DEADLINE_MS));
	ATF_CHECK_EQ(ENOTDIR, eg_probe_status(EG_P_NOTDIR,
	    EG_PROBE_DEADLINE_MS));
	ATF_CHECK_EQ(E2BIG, eg_probe_status(EG_P_E2BIG,
	    EG_PROBE_DEADLINE_MS));
	ATF_CHECK_EQ(127, eg_probe_status(EG_P_EXECVP,
	    EG_PROBE_DEADLINE_MS));
	/* An exec that would be held is refused at the take. */
	eg_target_start(&tb, "./image", eg_argv, NULL, NULL);
	eg_target_go(&tb);
	eg_target_finish(&tb, &r);
	ATF_CHECK_EQ_MSG(EACCES, r.exec_errno, "held exec: %s",
	    strerror(r.exec_errno));
	ATF_CHECK_EQ(0, eg_pass(&g, eva.id));
	eg_target_finish(&ta, &r);
	eg_check_ran(&r, "nnp=0");
	eg_caps_full_restore();
	eg_guard_stop(&g);
}
ATF_TC_CLEANUP(errno_order_full_caps, tc)
{

	eg_caps_full_restore();
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, hold_caps_sysctls);
	ATF_TP_ADD_TC(tp, admission_reserves);
	ATF_TP_ADD_TC(tp, admission_jail_buckets);
	ATF_TP_ADD_TC(tp, watch_removed_jail);
	ATF_TP_ADD_TC(tp, hold_sigkill_threaded);
	ATF_TP_ADD_TC(tp, hold_stop_cont);
	ATF_TP_ADD_TC(tp, hold_ptrace_ebusy);
	ATF_TP_ADD_TC(tp, hold_signal_restart);
	ATF_TP_ADD_TC(tp, hold_vfork_parent);
	ATF_TP_ADD_TC(tp, hold_vfork_parent_deny);
	ATF_TP_ADD_TC(tp, commit_refused_unchanged);
	ATF_TP_ADD_TC(tp, attach_linux_clone_fs);
	ATF_TP_ADD_TC(tp, bind_root_by_tier);
	ATF_TP_ADD_TC(tp, bind_unprivileged);
	ATF_TP_ADD_TC(tp, bind_twice);
	ATF_TP_ADD_TC(tp, bind_invalid);
	ATF_TP_ADD_TC(tp, guard_ioctls_need_guard);
	ATF_TP_ADD_TC(tp, rebind_after_exit);
	ATF_TP_ADD_TC(tp, bind_shared_table);
	ATF_TP_ADD_TC(tp, prepare_arm);
	ATF_TP_ADD_TC(tp, watch_validation);
	ATF_TP_ADD_TC(tp, mint_root_by_tier);
	ATF_TP_ADD_TC(tp, mint_invalid);
	ATF_TP_ADD_TC(tp, token_info);
	ATF_TP_ADD_TC(tp, decide_pass);
	ATF_TP_ADD_TC(tp, decide_deny);
	ATF_TP_ADD_TC(tp, reply_validation);
	ATF_TP_ADD_TC(tp, decide_attach);
	ATF_TP_ADD_TC(tp, decide_attach_capmode_libdirs);
	ATF_TP_ADD_TC(tp, decide_attach_nodirs);
	ATF_TP_ADD_TC(tp, decide_attach_dead_token);
	ATF_TP_ADD_TC(tp, decide_queue_owner);
	ATF_TP_ADD_TC(tp, offer_check);
	ATF_TP_ADD_TC(tp, exec_fd);
	ATF_TP_ADD_TC(tp, exec_fd_script);
	ATF_TP_ADD_TC(tp, exec_fd_jailed_broker);
	ATF_TP_ADD_TC(tp, bind_jailed);
	ATF_TP_ADD_TC(tp, bound_guard_jail_attach);
	ATF_TP_ADD_TC(tp, silent_guard_fails_open);
	ATF_TP_ADD_TC(tp, guard_death_releases);
	ATF_TP_ADD_TC(tp, guard_child_exempt);
	ATF_TP_ADD_TC(tp, broker_child_parent_token);
	ATF_TP_ADD_TC(tp, attached_not_posted);
	ATF_TP_ADD_TC(tp, exec_held_attach_ebusy);
	ATF_TP_ADD_TC(tp, decide_setuid_attached);
	ATF_TP_ADD_TC(tp, hold_signal_eintr);
	ATF_TP_ADD_TC(tp, admission_uid_cap);
	ATF_TP_ADD_TC(tp, admission_unwatched_full);
	ATF_TP_ADD_TC(tp, core_launcher_waits_for_room);
	ATF_TP_ADD_TC(tp, core_launcher_attach);
	ATF_TP_ADD_TC(tp, host_bucket_outlasts_uid);
	ATF_TP_ADD_TC(tp, pool_kept_for_unheld);
	ATF_TP_ADD_TC(tp, attached_interp_keeps_room);
	ATF_TP_ADD_TC(tp, errno_order_full_caps);
	return (atf_no_error());
}
