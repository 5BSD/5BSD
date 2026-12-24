/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * XK1 (dq-supervision-follows-responsibility.md rev 2.3.2, Part X and
 * 8.2): a queue with DQ_QF_EXECDECIDE decides the execs of the processes
 * attached to it.  Each case names its row (X-1 .. X-22).
 *
 * X-11 (a launched, follow-pending process's exec: EXEC_DECIDE < FOLLOW <
 * EXEC_RESULT(FOLLOWED)) came with FK1's merge, the second of FK1 and XK1,
 * with the follow forms of X-10/X-14 and RR7.  Not here: X-18 is
 * dq_owner_test's (GX0, G-4); X-6's binmisc form is
 * not built (the #! form is).
 *
 * Every negative pin carries a positive control and a reached marker in
 * the same case, as FS0's do.
 *
 * Tiers.  Cases that bind an exec guard need GENERIC-TEST with
 * debug.dq.unverified_open=1 (DEFERRED_KNOB_TIER elsewhere); cases that
 * park at a fault-injection point need the debug.dq knobs of options
 * DQ_FAULT_INJECTION (GENERIC-TEST).  The rest runs on every tier.  The
 * program changes the exec hold's global state (the phase, the caps, the
 * deadline): it runs alone.
 */

#include <sys/param.h>
#include <sys/ioctl.h>
#include <sys/jail.h>
#include <sys/procctl.h>
#include <sys/procdesc.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/uio.h>
#include <sys/user.h>
#include <sys/wait.h>

#include <atf-c.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "dqt.h"
#include "responsibility_pins.h"

#define	HELPER		"dq_follow_helper"
#define	LINUX_HELPER	"dq_follow_linux"
#define	EG_HOLDS	"security.execguard.holds"
#define	EG_RESERVED	"security.execguard.reserved"
#define	EG_PHASES	"security.execguard.phases_active"
#define	EG_DEADLINE	"security.execguard.deadline_ms"
#define	EG_HOLD_MAX	"security.execguard.hold_max"
#define	EG_HOLD_UID	"security.execguard.hold_max_uid"
#define	EG_HOLD_PRISON	"security.execguard.hold_max_prison"
#define	EG_HOLD_HOST	"security.execguard.hold_max_host"
/* security.execguard.deadline_ms's bounds (kern_execpolicy.c). */
#define	EG_DEADLINE_MIN_MS	100
#define	EG_DEADLINE_MAX_MS	30000
/* security.execguard.phases_active: 1 << EXEC_HOLD_PHASE_*. */
#define	PH_GUARD	(1u << 1)
#define	PH_BROKER	(1u << 2)

#define	K_EXECDECIDE_SET	"debug.dq.execdecide_set_pause"
#define	K_OWNER_PWD		"debug.dq.owner_pwd_pause"
#define	K_QUEUE_DIE		"debug.dq.queue_die"
#define	K_FULLPATH_FAIL		"debug.dq.fullpath_fail"
#define	K_EXEC_HOLD		"debug.dq.exec_hold_pause"
#define	K_OWNER_PWD_REFS	"debug.dq.owner_pwd_refs"

#define	SV_STR		256

extern char **environ;

/*
 * Common
 */

static u_int
sysctl_uint(const char *name)
{
	size_t len;
	u_int v;

	len = sizeof(v);
	ATF_REQUIRE_MSG(sysctlbyname(name, &v, &len, NULL, 0) == 0,
	    "%s: %s", name, strerror(errno));
	ATF_REQUIRE_EQ(sizeof(v), len);
	return (v);
}

static uint64_t
sysctl_u64(const char *name)
{
	uint64_t v;
	size_t len;

	len = sizeof(v);
	ATF_REQUIRE_MSG(sysctlbyname(name, &v, &len, NULL, 0) == 0,
	    "%s: %s", name, strerror(errno));
	ATF_REQUIRE_EQ(sizeof(v), len);
	return (v);
}

static void
sysctl_set_int(const char *name, int v)
{

	ATF_REQUIRE_MSG(sysctlbyname(name, NULL, NULL, &v, sizeof(v)) == 0,
	    "%s=%d: %s", name, v, strerror(errno));
}

static uint64_t
xd_counter(const char *name)
{
	char buf[64];

	(void)snprintf(buf, sizeof(buf), "kern.dq.execdecide.%s", name);
	return (sysctl_u64(buf));
}

/* DQ_IOC_QUEUE_FLAGS; 0 or the errno. */
static int
qflags(int q, uint32_t set, uint32_t clear, uint32_t *oldp)
{
	struct dq_queue_flags qf;

	memset(&qf, 0, sizeof(qf));
	qf.dqf_set = set;
	qf.dqf_clear = clear;
	if (ioctl(q, DQ_IOC_QUEUE_FLAGS, &qf) == -1)
		return (errno);
	if (oldp != NULL)
		*oldp = qf.dqf_old;
	return (0);
}

static void
require_knob_tier(void)
{
	size_t len;
	int v;

	len = sizeof(v);
	if (sysctlbyname("debug.dq.unverified_open", &v, &len, NULL, 0) != 0) {
		if (errno == ENOENT)
			atf_tc_skip("DEFERRED_KNOB_TIER: binding an exec guard "
			    "as root needs options DQ_TEST_OPEN (GENERIC-TEST, "
			    "KERNEL_TIER=test) with "
			    "debug.dq.unverified_open=1");
		atf_tc_fail("debug.dq.unverified_open: %s", strerror(errno));
	}
	if (v != 1)
		atf_tc_skip("DEFERRED_KNOB_TIER: debug.dq.unverified_open is "
		    "%d", v);
}

static void
read_text(int fd, char *buf, size_t len)
{
	size_t got;

	got = dqt_read_full(fd, buf, len - 1);
	buf[got] = '\0';
}

static void
check_exit(int status, int want, const char *what)
{
	char buf[32];

	ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == want,
	    "%s: %s, want exit %d", what, dqt_status_str(status, buf,
	    sizeof(buf)), want);
}

/* The helper as name in the work directory. */
static void
image(const atf_tc_t *tc, const char *name)
{

	dqt_copy_helper(tc, HELPER, name);
}

/*
 * The supervisor: a queue owned by this process and a reader thread that
 * records RESOLVE, EXEC_DECIDE and EXEC_RESULT in delivery order, answers
 * every RESOLVE PASS, and every EXEC_DECIDE PASS (or DENY sv_deny), or
 * leaves it held with sv_hold for the case to answer.
 */
struct sv_rec {
	uint32_t	 op;		/* DQ_OP_* */
	uint32_t	 rop;		/* RESOLVE: DQ_ROP_* */
	pid_t		 pid;		/* the caller */
	uint32_t	 cflags;	/* DQ_CALLER_F_* */
	uint64_t	 id;
	/* EXEC_DECIDE */
	uint32_t	 xflags, abi, argc;
	uint32_t	 ruid, euid;
	int32_t		 jid, dpid;
	char		 path[SV_STR];	/* RESOLVE: the path; EXEC_DECIDE:
					   image_global */
	char		 named[SV_STR], named_g[SV_STR];
	char		 cwd_g[SV_STR], root_g[SV_STR];
	char		 jail[SV_STR], interp[SV_STR];
	char		 arg1[SV_STR];	/* argv[1] */
	bool		 env_ok;	/* the environment came */
	/* FOLLOW */
	pid_t		 setter;
	uint32_t	 fflags;
	/* EXEC_RESULT */
	uint64_t	 revent;
	int32_t		 rerrno;
	uint32_t	 rflags;
};

struct sv {
	int		 q;
	int		 stop[2];
	pthread_t	 thr;
	pthread_mutex_t	 mtx;
	pthread_cond_t	 cv;
	bool		 running;
	/* Under mtx. */
	bool		 hold;
	int		 deny;
	struct sv_rec	*r;
	int		 n, max;
	unsigned	 reply_failures;
	int		 error;
};

static void
sv_str(char *dst, const char **p, uint32_t len, const char *end)
{
	size_t n;

	dst[0] = '\0';
	if (*p + len + 1 > end)
		return;
	n = MIN((size_t)len, SV_STR - 1);
	memcpy(dst, *p, n);
	dst[n] = '\0';
	*p += len + 1;
}

/* An EXEC_DECIDE body into r. */
static void
sv_parse_exec(struct sv_rec *r, const void *body, size_t len)
{
	struct dq_exec_event xe;
	const char *p, *end;
	char scratch[SV_STR];

	if (len < sizeof(xe))
		return;
	memcpy(&xe, body, sizeof(xe));
	r->xflags = xe.dxe_flags;
	r->abi = xe.dxe_abi;
	r->argc = xe.dxe_argc;
	r->ruid = xe.dxe_ruid;
	r->euid = xe.dxe_euid;
	r->jid = xe.dxe_jid;
	r->dpid = xe.dxe_pid;
	p = (const char *)body + sizeof(xe);
	end = (const char *)body + len;
	sv_str(r->named, &p, xe.dxe_named_len, end);
	sv_str(scratch, &p, xe.dxe_exec_len, end);
	sv_str(r->path, &p, xe.dxe_image_global_len, end);
	sv_str(r->named_g, &p, xe.dxe_named_global_len, end);
	sv_str(r->cwd_g, &p, xe.dxe_cwd_global_len, end);
	sv_str(r->root_g, &p, xe.dxe_root_global_len, end);
	sv_str(r->jail, &p, xe.dxe_jailname_len, end);
	sv_str(r->interp, &p, xe.dxe_interp_len, end);
	if (xe.dxe_argv_len > 0 && p + xe.dxe_argv_len <= end) {
		/* argv[0], then argv[1]. */
		size_t l0 = strnlen(p, xe.dxe_argv_len) + 1;

		if (l0 < xe.dxe_argv_len)
			(void)strlcpy(r->arg1, p + l0, MIN(sizeof(r->arg1),
			    xe.dxe_argv_len - l0 + 1));
		p += xe.dxe_argv_len;
	}
	r->env_ok = xe.dxe_env_len > 0 && p + xe.dxe_env_len <= end;
}

static int
sv_answer_raw(int q, uint64_t id, const struct dq_exec_answer *a)
{
	struct dq_reply r;

	memset(&r, 0, sizeof(r));
	r.dr_version = DQ_API_VERSION;
	r.dr_id = id;
	r.dr_len = sizeof(*a);
	r.dr_data = __DECONST(void *, a);
	return (ioctl(q, DQ_IOC_REPLY, &r) == 0 ? 0 : errno);
}

static void
sv_answer_init(struct dq_exec_answer *a, uint32_t verdict, int error)
{

	memset(a, 0, sizeof(*a));
	a->dxa_verdict = verdict;
	a->dxa_errno = error;
	a->dxa_rootfd = a->dxa_cwdfd = a->dxa_bootfd = a->dxa_tokenfd = -1;
}

/* PASS (error 0) or DENY (error): 0 or DQ_IOC_REPLY's errno. */
static int
sv_answer(int q, uint64_t id, int error)
{
	struct dq_exec_answer a;

	sv_answer_init(&a, error == 0 ? DQ_EXEC_PASS : DQ_EXEC_DENY, error);
	return (sv_answer_raw(q, id, &a));
}

static void
sv_fail(struct sv *s, int error)
{

	pthread_mutex_lock(&s->mtx);
	s->error = error;
	pthread_cond_broadcast(&s->cv);
	pthread_mutex_unlock(&s->mtx);
}

static void *
sv_main(void *arg)
{
	struct sv *s = arg;
	const struct dq_resolve_body *rb;
	const struct dq_exec_result *xr;
	const struct dq_follow_record *fr;
	const struct dq_event *e;
	const char *path, *path2;
	struct pollfd pfd[2];
	struct sv_rec *r, *nr;
	const void *body;
	size_t bodylen;
	ssize_t n;
	char *buf;
	int deny, max;
	bool answer;

	buf = malloc(1024 * 1024);
	if (buf == NULL) {
		sv_fail(s, ENOMEM);
		return (NULL);
	}
	for (;;) {
		pfd[0].fd = s->q;
		pfd[0].events = POLLIN;
		pfd[1].fd = s->stop[0];
		pfd[1].events = POLLIN;
		if (poll(pfd, 2, INFTIM) == -1) {
			if (errno == EINTR)
				continue;
			sv_fail(s, errno);
			break;
		}
		if (pfd[1].revents != 0)
			break;
		n = read(s->q, buf, 1024 * 1024);
		if (n == -1) {
			if (errno == EINTR || errno == EAGAIN)
				continue;
			sv_fail(s, errno);
			break;
		}
		for (e = dq_event_first(buf, (size_t)n); e != NULL;
		    e = dq_event_next(buf, (size_t)n, e)) {
			if (e->de_op != DQ_OP_RESOLVE &&
			    e->de_op != DQ_OP_EXEC_DECIDE &&
			    e->de_op != DQ_OP_EXEC_RESULT &&
			    e->de_op != DQ_OP_FOLLOW)
				continue;
			pthread_mutex_lock(&s->mtx);
			if (s->n == s->max) {
				max = MAX(64, 2 * s->max);
				nr = reallocarray(s->r, max, sizeof(*nr));
				if (nr == NULL) {
					s->error = ENOMEM;
					pthread_mutex_unlock(&s->mtx);
					continue;
				}
				s->r = nr;
				s->max = max;
			}
			r = &s->r[s->n];
			memset(r, 0, sizeof(*r));
			r->op = e->de_op;
			r->pid = e->de_caller.dc_pid;
			r->cflags = e->de_caller.dc_flags;
			r->id = e->de_id;
			body = dq_event_body(e, &bodylen);
			answer = false;
			deny = 0;
			switch (e->de_op) {
			case DQ_OP_RESOLVE:
				if (dq_event_resolve(e, &rb, &path, &path2,
				    NULL, NULL) == 0) {
					r->rop = rb->drs_op;
					(void)strlcpy(r->path, path,
					    sizeof(r->path));
				}
				break;
			case DQ_OP_EXEC_DECIDE:
				sv_parse_exec(r, body, bodylen);
				answer = !s->hold;
				deny = s->deny;
				break;
			case DQ_OP_FOLLOW:
				if (bodylen >= sizeof(*fr)) {
					fr = body;
					r->setter = fr->dfr_setter_pid;
					r->fflags = fr->dfr_flags;
				}
				break;
			case DQ_OP_EXEC_RESULT:
				if (bodylen >= sizeof(*xr)) {
					xr = body;
					r->revent = xr->dxr_event;
					r->rerrno = xr->dxr_errno;
					r->rflags = xr->dxr_flags;
				}
				break;
			}
			s->n++;
			pthread_cond_broadcast(&s->cv);
			pthread_mutex_unlock(&s->mtx);
			if (e->de_op == DQ_OP_RESOLVE) {
				if (dq_reply_resolve_pass(s->q, e->de_id) != 0)
					goto failed;
			} else if (answer && sv_answer(s->q, e->de_id,
			    deny) != 0)
				goto failed;
			continue;
failed:
			pthread_mutex_lock(&s->mtx);
			s->reply_failures++;
			pthread_mutex_unlock(&s->mtx);
		}
	}
	free(buf);
	return (NULL);
}

static void
sv_init(struct sv *s, bool execdecide)
{

	memset(s, 0, sizeof(*s));
	s->q = dqt_open_queue();
	if (execdecide)
		ATF_REQUIRE_EQ_MSG(0, qflags(s->q, DQ_QF_EXECDECIDE, 0, NULL),
		    "DQ_QF_EXECDECIDE: %s", strerror(errno));
	ATF_REQUIRE_EQ(0, pipe2(s->stop, O_CLOEXEC));
	ATF_REQUIRE_EQ(0, pthread_mutex_init(&s->mtx, NULL));
	ATF_REQUIRE_EQ(0, pthread_cond_init(&s->cv, NULL));
	ATF_REQUIRE_EQ(0, pthread_create(&s->thr, NULL, sv_main, s));
	s->running = true;
}

static void
sv_stop(struct sv *s)
{

	if (!s->running)
		return;
	ATF_REQUIRE_EQ(1, write(s->stop[1], "x", 1));
	ATF_REQUIRE_EQ(0, pthread_join(s->thr, NULL));
	s->running = false;
	(void)close(s->stop[0]);
	(void)close(s->stop[1]);
}

/* Everything: the reader, then the queue (it dies), then the records. */
static void
sv_fini(struct sv *s)
{

	sv_stop(s);
	if (s->q != -1)
		(void)close(s->q);
	s->q = -1;
	ATF_CHECK_EQ_MSG(0, s->error, "supervisor reader: %s",
	    strerror(s->error));
	free(s->r);
	s->r = NULL;
}

static void
sv_hold(struct sv *s, bool hold, int deny)
{

	pthread_mutex_lock(&s->mtx);
	s->hold = hold;
	s->deny = deny;
	pthread_mutex_unlock(&s->mtx);
}

/* Index of the first record of op (and rop for RESOLVE) by pid at or after
   from whose path contains match (NULL: any), or -1. */
static int
sv_find(struct sv *s, uint32_t op, uint32_t rop, pid_t pid, const char *match,
    int from)
{
	int i, found;

	found = -1;
	pthread_mutex_lock(&s->mtx);
	for (i = from; i < s->n && found == -1; i++) {
		if (s->r[i].op != op || (pid != 0 && s->r[i].pid != pid))
			continue;
		if (op == DQ_OP_RESOLVE && s->r[i].rop != rop)
			continue;
		if (match != NULL && strstr(s->r[i].path, match) == NULL)
			continue;
		found = i;
	}
	pthread_mutex_unlock(&s->mtx);
	return (found);
}

static int
sv_count(struct sv *s, uint32_t op, pid_t pid)
{
	int i, n;

	n = 0;
	pthread_mutex_lock(&s->mtx);
	for (i = 0; i < s->n; i++)
		if (s->r[i].op == op && (pid == 0 || s->r[i].pid == pid))
			n++;
	pthread_mutex_unlock(&s->mtx);
	return (n);
}

static void
sv_rec(struct sv *s, int i, struct sv_rec *out)
{

	pthread_mutex_lock(&s->mtx);
	*out = s->r[i];
	pthread_mutex_unlock(&s->mtx);
}

/*
 * Wait for the k-th (1-based) EXEC_DECIDE of pid (0: anyone) and return
 * its record.  No timeout of its own: the case's kyua timeout is the hang
 * detector.
 */
static void
sv_wait_decide(struct sv *s, pid_t pid, int k, struct sv_rec *out)
{
	int got, i;

	pthread_mutex_lock(&s->mtx);
	for (;;) {
		ATF_REQUIRE_EQ_MSG(0, s->error, "supervisor reader: %s",
		    strerror(s->error));
		got = 0;
		for (i = 0; i < s->n; i++) {
			if (s->r[i].op != DQ_OP_EXEC_DECIDE ||
			    (pid != 0 && s->r[i].pid != pid))
				continue;
			if (++got == k) {
				*out = s->r[i];
				pthread_mutex_unlock(&s->mtx);
				return;
			}
		}
		pthread_cond_wait(&s->cv, &s->mtx);
	}
}

/* Wait for the EXEC_RESULT of event id. */
static void
sv_wait_result(struct sv *s, uint64_t id, struct sv_rec *out)
{
	int i;

	pthread_mutex_lock(&s->mtx);
	for (;;) {
		for (i = 0; i < s->n; i++) {
			if (s->r[i].op == DQ_OP_EXEC_RESULT &&
			    s->r[i].revent == id) {
				*out = s->r[i];
				pthread_mutex_unlock(&s->mtx);
				return;
			}
		}
		pthread_cond_wait(&s->cv, &s->mtx);
	}
}

/*
 * A kid: a pdfork child of the case that runs pre(arg) (before the
 * attach), reports, waits for the go byte, then runs body(arg, out), out
 * being the write end of a pipe the case reads to its end (the exec'd
 * image writes "m" to it; a failed exec "E<errno>").
 */
typedef void (*kid_fn)(void *arg, int out);

struct kid {
	pid_t	pid;
	int	pd;
	int	go;		/* write end */
	int	out;		/* read end */
};

static void
kid_start(struct kid *k, kid_fn pre, kid_fn body, void *arg)
{
	int go[2], ready[2], out[2];
	char b;

	ATF_REQUIRE_EQ(0, pipe(go));
	ATF_REQUIRE_EQ(0, pipe(ready));
	ATF_REQUIRE_EQ(0, pipe(out));
	k->pid = pdfork(&k->pd, 0);
	ATF_REQUIRE_MSG(k->pid != -1, "pdfork: %s", strerror(errno));
	if (k->pid == 0) {
		(void)close(go[1]);
		(void)close(ready[0]);
		(void)close(out[0]);
		if (pre != NULL)
			pre(arg, out[1]);
		if (write(ready[1], "r", 1) != 1)
			_exit(DQT_EXIT_NOGO);
		(void)close(ready[1]);
		if (read(go[0], &b, 1) != 1)
			_exit(DQT_EXIT_NOGO);
		(void)close(go[0]);
		body(arg, out[1]);
		_exit(0);
	}
	(void)close(go[0]);
	(void)close(ready[1]);
	(void)close(out[1]);
	ATF_REQUIRE_EQ_MSG(1, read(ready[0], &b, 1), "the kid did not get "
	    "ready");
	(void)close(ready[0]);
	k->go = go[1];
	k->out = out[0];
}

static void
kid_attach(int q, struct kid *k)
{

	ATF_REQUIRE_MSG(dq_attach(q, k->pd) == 0, "DQ_IOC_ATTACH: %s",
	    strerror(errno));
}

static void
kid_go(struct kid *k)
{

	ATF_REQUIRE_EQ(1, write(k->go, "g", 1));
	(void)close(k->go);
	k->go = -1;
}

static void
kid_run(int q, struct kid *k, kid_fn pre, kid_fn body, void *arg)
{

	kid_start(k, pre, body, arg);
	kid_attach(q, k);
	kid_go(k);
}

/* Everything the kid and its images wrote, and its wait status. */
static int
kid_finish(struct kid *k, char *text, size_t len)
{
	int status;

	read_text(k->out, text, len);
	(void)close(k->out);
	k->out = -1;
	ATF_REQUIRE_MSG(pdwait(k->pd, &status, WEXITED, NULL, NULL) == 0,
	    "pdwait: %s", strerror(errno));
	(void)close(k->pd);
	k->pd = -1;
	return (status);
}

/* A failed exec reports its errno; a body that ends reports "x". */
static void
say_errno(int out, int error)
{
	char buf[16];
	int n;

	n = snprintf(buf, sizeof(buf), "E%d", error);
	(void)write(out, buf, (size_t)n);
}

/* What a kid's body does, in order, for each of up to KS_MAX steps. */
#define	KS_MAX		4
#define	KS_EXEC		1	/* execve(path, {path, "mark", out}) */
#define	KS_FEXEC	2	/* fexecve(fd, ...) of the step's descriptor */
#define	KS_FEXEC_RECV	3	/* the same, of one received on sock */
#define	KS_VFORK	4	/* vfork; the child KS_EXECs; the parent "P" */
#define	KS_FORKS	5	/* n children each KS_EXEC path, in turn */
#define	KS_EXEC_OPEN	6	/* execve(path, {path, "open", probe}), the
				   image's stdout the out pipe: "open=<errno>" */
struct kid_arg {
	int		 n;
	int		 kind[KS_MAX];
	const char	*path[KS_MAX];
	int		 fd[KS_MAX];	/* KS_FEXEC: opened in pre */
	int		 sock;		/* KS_FEXEC_RECV */
	int		 forks;		/* KS_FORKS */
	int		 sig;		/* install a handler for it ... */
	bool		 restart;	/* ... with SA_RESTART */
};

static void
kid_handler(int sig __unused)
{
}

static void
kid_pre(void *arg, int out __unused)
{
	struct kid_arg *a = arg;
	int i;

	for (i = 0; i < a->n; i++) {
		if (a->kind[i] != KS_FEXEC)
			continue;
		a->fd[i] = open(a->path[i], O_RDONLY);
		if (a->fd[i] == -1)
			_exit(122);
	}
}

static void
kid_exec_path(const char *path, int out)
{
	char mfd[16];

	(void)snprintf(mfd, sizeof(mfd), "%d", out);
	execl(path, path, "mark", mfd, (char *)NULL);
}

static void
kid_body(void *arg, int out)
{
	struct kid_arg *a = arg;
	struct sigaction sa;
	char mfd[16], *argv[4];
	int fd, i, j, status;
	pid_t pid;

	if (a->sig != 0) {
		memset(&sa, 0, sizeof(sa));
		sa.sa_handler = kid_handler;
		sa.sa_flags = a->restart ? SA_RESTART : 0;
		if (sigaction(a->sig, &sa, NULL) != 0)
			_exit(123);
	}
	(void)snprintf(mfd, sizeof(mfd), "%d", out);
	argv[0] = __DECONST(char *, "image");
	argv[1] = __DECONST(char *, "mark");
	argv[2] = mfd;
	argv[3] = NULL;
	for (i = 0; i < a->n; i++) {
		switch (a->kind[i]) {
		case KS_EXEC:
			kid_exec_path(a->path[i], out);
			break;
		case KS_EXEC_OPEN:
			if (dup2(out, STDOUT_FILENO) == -1)
				_exit(129);
			execl(a->path[i], a->path[i], "open", "dqx-probe-open",
			    (char *)NULL);
			break;
		case KS_FEXEC:
			fexecve(a->fd[i], argv, environ);
			break;
		case KS_FEXEC_RECV:
			fd = dqt_recv_fd(a->sock);
			if (fd == -1)
				_exit(124);
			fexecve(fd, argv, environ);
			(void)close(fd);
			break;
		case KS_VFORK:
			pid = vfork();
			if (pid == 0) {
				kid_exec_path(a->path[i], out);
				_exit(125);
			}
			(void)write(out, "P", 1);
			if (pid == -1 || waitpid(pid, &status, 0) != pid)
				_exit(126);
			continue;
		case KS_FORKS:
			for (j = 0; j < a->forks; j++) {
				pid = fork();
				if (pid == 0) {
					kid_exec_path(a->path[i], out);
					_exit(127);
				}
				if (pid == -1 ||
				    waitpid(pid, &status, 0) != pid ||
				    !WIFEXITED(status) ||
				    WEXITSTATUS(status) != 0)
					_exit(128);
			}
			continue;
		}
		say_errno(out, errno);
	}
}

static void
kid_arg_init(struct kid_arg *a)
{

	memset(a, 0, sizeof(*a));
	a->sock = -1;
}

static void
kid_arg_step(struct kid_arg *a, int kind, const char *path)
{

	ATF_REQUIRE(a->n < KS_MAX);
	a->kind[a->n] = kind;
	a->path[a->n] = path;
	a->fd[a->n] = -1;
	a->n++;
}

/* An unattached child of the case: execs ./image, which marks; its result. */
static void
unattached_exec(char *text, size_t len)
{
	int out[2], status;
	pid_t pid;

	ATF_REQUIRE_EQ(0, pipe(out));
	pid = fork();
	ATF_REQUIRE(pid != -1);
	if (pid == 0) {
		(void)close(out[0]);
		kid_exec_path("./image", out[1]);
		say_errno(out[1], errno);
		_exit(0);
	}
	(void)close(out[1]);
	read_text(out[0], text, len);
	(void)close(out[0]);
	ATF_REQUIRE_EQ(pid, waitpid(pid, &status, 0));
	check_exit(status, 0, "the unattached exec");
}

/* The first bytes of an image descriptor: an ELF file, readable. */
static bool
is_elf(int fd)
{
	char m[4];

	return (pread(fd, m, sizeof(m), 0) == sizeof(m) &&
	    memcmp(m, "\177ELF", 4) == 0);
}

/* DQ_IOC_EXEC_FD; the descriptor or -1 with errno. */
static int
exec_fd(int q, uint64_t event, uint32_t which)
{
	struct dq_exec_fd xf;

	memset(&xf, 0, sizeof(xf));
	xf.dxf_event = event;
	xf.dxf_which = which;
	xf.dxf_tokenfd = -1;
	xf.dxf_fd = -1;
	if (ioctl(q, DQ_IOC_EXEC_FD, &xf) == -1)
		return (-1);
	return (xf.dxf_fd);
}

static void
caps_save(void)
{

	dqt_sysctl_save(EG_HOLD_UID);
	dqt_sysctl_save(EG_HOLD_PRISON);
	dqt_sysctl_save(EG_HOLD_HOST);
	dqt_sysctl_save(EG_HOLD_MAX);
	dqt_sysctl_save(EG_DEADLINE);
}

/* hold_max first: it clamps the bucket caps. */
static void
caps_restore(void)
{

	(void)dqt_sysctl_restore(EG_HOLD_MAX);
	(void)dqt_sysctl_restore(EG_HOLD_UID);
	(void)dqt_sysctl_restore(EG_HOLD_PRISON);
	(void)dqt_sysctl_restore(EG_HOLD_HOST);
	(void)dqt_sysctl_restore(EG_DEADLINE);
}

/*
 * X-1
 */

ATF_TC(x1_flag_off);
ATF_TC_HEAD(x1_flag_off, tc)
{
	atf_tc_set_md_var(tc, "descr", "X-1: without DQ_QF_EXECDECIDE an "
	    "attached exec posts its EXEC lookup and no EXEC_DECIDE, and "
	    "security.execguard.phases_active has no supervisor bit; with "
	    "the flag set the bit is on, and off again after the clear "
	    "(dq_follow_pins_test's P3, P4, P4L, P5 and P11 run unchanged)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(x1_flag_off, tc)
{
	struct kid_arg a;
	struct kid k;
	struct sv s;
	char text[32];
	uint32_t old;

	image(tc, "image");
	ATF_REQUIRE_EQ_MSG(0u, sysctl_uint(EG_PHASES) & PH_BROKER,
	    "phases_active %#x before any flag", sysctl_uint(EG_PHASES));
	sv_init(&s, false);
	kid_arg_init(&a);
	kid_arg_step(&a, KS_EXEC, "./image");
	kid_run(s.q, &k, NULL, kid_body, &a);
	check_exit(kid_finish(&k, text, sizeof(text)), 0, "the kid");
	ATF_CHECK_MSG(strcmp(text, "m") == 0, "markers \"%s\"", text);
	ATF_CHECK_MSG(sv_find(&s, DQ_OP_RESOLVE, DQ_ROP_EXEC, k.pid,
	    "image", 0) != -1, "(+) the EXEC lookup was not posted");
	ATF_CHECK_EQ_MSG(0, sv_count(&s, DQ_OP_EXEC_DECIDE, 0),
	    "an EXEC_DECIDE with the flag off");
	ATF_CHECK_EQ(0u, sysctl_uint(EG_PHASES) & PH_BROKER);
	/* The bit follows the flag. */
	ATF_REQUIRE_EQ(0, qflags(s.q, DQ_QF_EXECDECIDE, 0, &old));
	ATF_CHECK_EQ(0u, old & DQ_QF_EXECDECIDE);
	ATF_CHECK_EQ(PH_BROKER, sysctl_uint(EG_PHASES) & PH_BROKER);
	ATF_REQUIRE_EQ(0, qflags(s.q, 0, DQ_QF_EXECDECIDE, &old));
	ATF_CHECK_EQ((uint32_t)DQ_QF_EXECDECIDE, old & DQ_QF_EXECDECIDE);
	ATF_CHECK_EQ(0u, sysctl_uint(EG_PHASES) & PH_BROKER);
	sv_fini(&s);
}

/*
 * X-2
 */

ATF_TC(x2_path_exec_decided);
ATF_TC_HEAD(x2_path_exec_decided, tc)
{
	atf_tc_set_md_var(tc, "descr", "X-2: with DQ_QF_EXECDECIDE an attached "
	    "path exec posts RESOLVE(EXEC), then EXEC_DECIDE (SUPERVISED, "
	    "caller ATTACHED, the image's name, argv, environment, "
	    "credentials); PASS runs it; EXEC_RESULT reports 0");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(x2_path_exec_decided, tc)
{
	struct sv_rec d, res;
	struct kid_arg a;
	struct kid k;
	struct sv s;
	char text[32];
	int i, j;

	image(tc, "image");
	sv_init(&s, true);
	kid_arg_init(&a);
	kid_arg_step(&a, KS_EXEC, "./image");
	kid_run(s.q, &k, NULL, kid_body, &a);
	check_exit(kid_finish(&k, text, sizeof(text)), 0, "the kid");
	ATF_CHECK_MSG(strcmp(text, "m") == 0, "(m) markers \"%s\"", text);
	i = sv_find(&s, DQ_OP_RESOLVE, DQ_ROP_EXEC, k.pid, "image", 0);
	j = sv_find(&s, DQ_OP_EXEC_DECIDE, 0, k.pid, NULL, 0);
	ATF_REQUIRE_MSG(i != -1 && j != -1, "RESOLVE(EXEC) %d, EXEC_DECIDE %d",
	    i, j);
	ATF_CHECK_MSG(i < j, "EXEC_DECIDE (%d) before RESOLVE(EXEC) (%d)", j,
	    i);
	sv_rec(&s, j, &d);
	ATF_CHECK_MSG((d.xflags & DQ_EXEC_F_SUPERVISED) != 0, "flags %#x",
	    d.xflags);
	ATF_CHECK_MSG((d.xflags & DQ_EXEC_F_FEXECVE) == 0, "flags %#x",
	    d.xflags);
	ATF_CHECK_MSG((d.cflags & DQ_CALLER_F_ATTACHED) != 0, "caller flags "
	    "%#x", d.cflags);
	ATF_CHECK_EQ(k.pid, d.dpid);
	ATF_CHECK_MSG(strstr(d.path, "/image") != NULL, "image \"%s\"",
	    d.path);
	ATF_CHECK_STREQ("./image", d.named);
	ATF_CHECK_STREQ("mark", d.arg1);
	ATF_CHECK_EQ(3u, d.argc);
	ATF_CHECK(d.env_ok);
	ATF_CHECK_EQ(getuid(), d.ruid);
	ATF_CHECK_EQ(geteuid(), d.euid);
	ATF_CHECK_EQ((uint32_t)DQ_EXEC_ABI_NATIVE, d.abi);
	sv_wait_result(&s, d.id, &res);
	ATF_CHECK_EQ(0, res.rerrno);
	ATF_CHECK_EQ(0u, res.rflags);
	sv_fini(&s);
}

/*
 * X-3, X-4
 */

/* A kid that execs ./image under a holding supervisor; its decision. */
static void
held_kid(struct sv *s, struct kid *k, struct kid_arg *a, struct sv_rec *d)
{

	sv_hold(s, true, 0);
	kid_arg_init(a);
	kid_arg_step(a, KS_EXEC, "./image");
	kid_run(s->q, k, NULL, kid_body, a);
	sv_wait_decide(s, k->pid, 1, d);
}

ATF_TC(x3_deny_errnos);
ATF_TC_HEAD(x3_deny_errnos, tc)
{
	atf_tc_set_md_var(tc, "descr", "X-3: DENY EACCES and DENY EPERM fail "
	    "the exec with that errno and the old image continues; DENY ENOENT "
	    "is refused (DQ_IOC_REPLY EINVAL) and the event stays pending: a "
	    "later PASS runs the exec");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(x3_deny_errnos, tc)
{
	static const int deny[2] = { EACCES, EPERM };
	struct sv_rec d, res;
	struct kid_arg a;
	struct kid k;
	struct sv s;
	char text[32], want[16];
	uint64_t denied;
	int i;

	image(tc, "image");
	sv_init(&s, true);
	for (i = 0; i < 2; i++) {
		denied = xd_counter("denied");
		held_kid(&s, &k, &a, &d);
		ATF_CHECK_EQ(0, sv_answer(s.q, d.id, deny[i]));
		check_exit(kid_finish(&k, text, sizeof(text)), 0, "the kid");
		(void)snprintf(want, sizeof(want), "E%d", deny[i]);
		ATF_CHECK_MSG(strcmp(text, want) == 0, "DENY %d: \"%s\"",
		    deny[i], text);
		ATF_CHECK_EQ(denied + 1, xd_counter("denied"));
		sv_wait_result(&s, d.id, &res);
		ATF_CHECK_EQ(deny[i], res.rerrno);
	}
	held_kid(&s, &k, &a, &d);
	ATF_CHECK_EQ_MSG(EINVAL, sv_answer(s.q, d.id, ENOENT),
	    "DENY ENOENT accepted");
	/* (+) still pending: PASS runs it. */
	ATF_CHECK_EQ(0, sv_answer(s.q, d.id, 0));
	check_exit(kid_finish(&k, text, sizeof(text)), 0, "the kid");
	ATF_CHECK_MSG(strcmp(text, "m") == 0, "after DENY ENOENT and PASS: "
	    "\"%s\"", text);
	sv_fini(&s);
}

ATF_TC(x4_invalid_answers);
ATF_TC_HEAD(x4_invalid_answers, tc)
{
	atf_tc_set_md_var(tc, "descr", "X-4: a supervised hold refuses (EINVAL, "
	    "the event still pending) ATTACH, any other verdict, MUTE, "
	    "NODIRS, any descriptor other than -1, a PASS errno, a ttl, "
	    "padding; a later PASS works");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(x4_invalid_answers, tc)
{
	struct dq_exec_answer an;
	struct sv_rec d;
	struct kid_arg a;
	struct kid k;
	struct sv s;
	char text[32];
	uint64_t refused;
	int i;

	image(tc, "image");
	sv_init(&s, true);
	held_kid(&s, &k, &a, &d);
	refused = xd_counter("reply_refused");
	for (i = 0; i < 11; i++) {
		sv_answer_init(&an, DQ_EXEC_PASS, 0);
		switch (i) {
		case 0: an.dxa_verdict = DQ_EXEC_ATTACH; break;
		case 1: an.dxa_verdict = DQ_EXEC_DENY + 1; break;
		case 2: an.dxa_flags = DQ_EXEC_A_MUTE; break;
		case 3: an.dxa_flags = DQ_EXEC_A_NODIRS; break;
		case 4: an.dxa_rootfd = 0; break;
		case 5: an.dxa_cwdfd = 0; break;
		case 6: an.dxa_tokenfd = 0; break;
		case 7: an.dxa_bootfd = 0; break;
		case 8: an.dxa_errno = EACCES; break;
		case 9: an.dxa_ttl_s = 1; break;
		case 10: an.dxa_spare = 1; break;
		}
		ATF_CHECK_EQ_MSG(EINVAL, sv_answer_raw(s.q, d.id, &an),
		    "answer %d accepted", i);
	}
	/* L5: each refused answer is counted. */
	ATF_CHECK_EQ(refused + 11, xd_counter("reply_refused"));
	ATF_CHECK_EQ(0, sv_answer(s.q, d.id, 0));
	check_exit(kid_finish(&k, text, sizeof(text)), 0, "the kid");
	ATF_CHECK_MSG(strcmp(text, "m") == 0, "after the PASS: \"%s\"", text);
	sv_fini(&s);
}

/*
 * X-5, X-13 (Linux)
 */

ATF_TC(x5_fexecve_decided);
ATF_TC_HEAD(x5_fexecve_decided, tc)
{
	atf_tc_set_md_var(tc, "descr", "X-5: an attached fexecve(2) of a "
	    "descriptor opened before the attach is decided (FEXECVE, "
	    "NAMED_FD), and DQ_IOC_EXEC_FD gives the host owner a readable "
	    "descriptor of the image; the PASS runs it");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(x5_fexecve_decided, tc)
{
	struct sv_rec d;
	struct kid_arg a;
	struct kid k;
	struct sv s;
	char text[32];
	int fd;

	image(tc, "fx_image");
	sv_init(&s, true);
	sv_hold(&s, true, 0);
	kid_arg_init(&a);
	kid_arg_step(&a, KS_FEXEC, "./fx_image");
	kid_run(s.q, &k, kid_pre, kid_body, &a);
	sv_wait_decide(&s, k.pid, 1, &d);
	ATF_CHECK_MSG((d.xflags & (DQ_EXEC_F_FEXECVE | DQ_EXEC_F_NAMED_FD |
	    DQ_EXEC_F_SUPERVISED)) == (DQ_EXEC_F_FEXECVE |
	    DQ_EXEC_F_NAMED_FD | DQ_EXEC_F_SUPERVISED), "flags %#x", d.xflags);
	ATF_CHECK_MSG(strstr(d.path, "/fx_image") != NULL, "image \"%s\"",
	    d.path);
	fd = exec_fd(s.q, d.id, DQ_EXEC_FD_IMAGE);
	ATF_CHECK_MSG(fd != -1, "EXEC_FD: %s", strerror(errno));
	if (fd != -1) {
		ATF_CHECK_MSG(is_elf(fd), "the descriptor does not read the "
		    "image");
		ATF_CHECK_EQ(FD_CLOEXEC, fcntl(fd, F_GETFD) & FD_CLOEXEC);
		(void)close(fd);
	}
	/* No named file for a plain image. */
	ATF_CHECK_ERRNO(ENOENT, exec_fd(s.q, d.id, DQ_EXEC_FD_NAMED) == -1);
	ATF_CHECK_EQ(0, sv_answer(s.q, d.id, 0));
	check_exit(kid_finish(&k, text, sizeof(text)), 0, "the kid");
	ATF_CHECK_MSG(strcmp(text, "m") == 0, "(m) \"%s\"", text);
	sv_fini(&s);
}

/* The Linux program: three words in, LX_NRES longs out (P4L's). */
#define	LX_NRES		12
#define	LX_IMAGE_FD	20
#define	LX_MARK_FD	21

struct lx_arg {
	int	ip[2], op[2], mark[2];
};

static void
lx_pre(void *arg, int out __unused)
{
	struct lx_arg *a = arg;
	int fd;

	fd = open("fx_image", O_RDONLY);
	if (fd == -1 || dup2(fd, LX_IMAGE_FD) != LX_IMAGE_FD ||
	    dup2(a->mark[1], LX_MARK_FD) != LX_MARK_FD)
		_exit(122);
}

static void
lx_body(void *arg, int out __unused)
{
	struct lx_arg *a = arg;
	char *const argv[] = { __DECONST(char *, LINUX_HELPER), NULL };
	char *const envp[] = { NULL };

	(void)close(a->ip[1]);
	(void)close(a->op[0]);
	(void)close(a->mark[0]);
	if (dup2(a->ip[0], STDIN_FILENO) != STDIN_FILENO ||
	    dup2(a->op[1], STDOUT_FILENO) != STDOUT_FILENO)
		_exit(126);
	execve("./" LINUX_HELPER, argv, envp);
	_exit(127);
}

ATF_TC(x5_x13_linux_execveat);
ATF_TC_HEAD(x5_x13_linux_execveat, tc)
{
	atf_tc_set_md_var(tc, "descr", "X-5 (Linux AT_EMPTY_PATH), X-13 "
	    "(Linux): an attached Linux program is decided (ABI LINUX), its "
	    "execveat(fd, \"\", ..., AT_EMPTY_PATH) is decided (FEXECVE, "
	    "NAMED_FD), and so is the path exec the new image makes");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.arch", "amd64");
}
ATF_TC_BODY(x5_x13_linux_execveat, tc)
{
	struct sv_rec d[3];
	struct lx_arg a;
	struct kid k;
	struct sv s;
	long words[3] = { 1, LX_IMAGE_FD, 0 }, lr[LX_NRES];
	char marks[8], text[8];
	int i;

	dqt_copy_helper(tc, LINUX_HELPER, LINUX_HELPER);
	image(tc, "fx_image");
	image(tc, "path_image");
	sv_init(&s, true);
	ATF_REQUIRE_EQ(0, pipe(a.ip));
	ATF_REQUIRE_EQ(0, pipe(a.op));
	ATF_REQUIRE_EQ(0, pipe(a.mark));
	kid_run(s.q, &k, lx_pre, lx_body, &a);
	(void)close(a.ip[0]);
	(void)close(a.op[1]);
	(void)close(a.mark[1]);
	ATF_REQUIRE_EQ((ssize_t)sizeof(words), write(a.ip[1], words,
	    sizeof(words)));
	(void)close(a.ip[1]);
	/* Answers come only if execveat failed. */
	ATF_CHECK_MSG(dqt_read_full(a.op[0], lr, sizeof(lr)) == 0,
	    "execveat(AT_EMPTY_PATH) failed: %ld", lr[0]);
	(void)close(a.op[0]);
	read_text(a.mark[0], marks, sizeof(marks));
	(void)close(a.mark[0]);
	check_exit(kid_finish(&k, text, sizeof(text)), 0, "the kid");
	ATF_CHECK_MSG(strcmp(marks, "cm") == 0, "(m) markers \"%s\"", marks);
	for (i = 0; i < 3; i++)
		sv_wait_decide(&s, k.pid, i + 1, &d[i]);
	ATF_CHECK_EQ_MSG((uint32_t)DQ_EXEC_ABI_LINUX, d[0].abi,
	    "the Linux program's exec: ABI %u", d[0].abi);
	ATF_CHECK_MSG(strstr(d[0].path, LINUX_HELPER) != NULL, "\"%s\"",
	    d[0].path);
	ATF_CHECK_MSG((d[1].xflags & (DQ_EXEC_F_FEXECVE | DQ_EXEC_F_NAMED_FD))
	    == (DQ_EXEC_F_FEXECVE | DQ_EXEC_F_NAMED_FD), "execveat: flags %#x",
	    d[1].xflags);
	ATF_CHECK_MSG(strstr(d[1].path, "fx_image") != NULL, "\"%s\"",
	    d[1].path);
	ATF_CHECK_MSG(strstr(d[2].path, "path_image") != NULL, "\"%s\"",
	    d[2].path);
	ATF_CHECK_EQ(3, sv_count(&s, DQ_OP_EXEC_DECIDE, k.pid));
	sv_fini(&s);
}

/*
 * X-5b, X-19, X-21 (jailed or chrooted owner): an owner process O, a
 * child of the case, opens its queue on the host, sets the flag, then
 * confines itself (jail) and forks K, or forks K and attaches it before it
 * confines itself (chroot, or a jail entered after the attach, K then
 * being on the host or in a jail of its own).  K runs its steps; O
 * answers each of K's EXEC_DECIDE after trying DQ_IOC_EXEC_FD (DENY
 * EACCES, so K goes on), telling the case first when the case renames the
 * file out of O's root before that.  O reports what it saw.
 *
 * OW_JAIL_PARKED (X-5d): O stays on the host while K's exec is parked at
 * debug.dq.exec_hold_pause point 5, after its record was built and before
 * its post; the case then tells O ("p") to enter its jail, and lets K go
 * once O says it is in ("j").  O keeps serving while it waits, so K's own
 * lookups are answered.
 */

#define	OW_JAIL		1
#define	OW_CHROOT	2
#define	OW_JAIL_LATE	3
#define	OW_JAIL_PARKED	4
#define	OW_MAX		3	/* decisions recorded */

struct ow_seen {
	uint32_t	xflags;
	uint32_t	cflags;
	int		fd_error;	/* 0: EXEC_FD gave a readable image */
	int		jid;		/* dxe_jid */
	int		cjid;		/* the header's dc_jid */
	char		image[SV_STR];
	char		root[SV_STR];
	char		jail[SV_STR];
};

struct ow_rep {
	int		error;		/* O's own failing step, or 0 */
	int		n;
	struct ow_seen	seen[OW_MAX];
	int		ojid;		/* O's jail, or 0 */
	int		kjid;		/* K's own jail (kjname), or 0 */
	int		kstatus;
	char		ktext[32];
};

struct ow_arg {
	int		 mode;
	const char	*root;		/* the jail's or the chroot's */
	const char	*jname;
	const char	*kjname;	/* K's own jail, at "/" of the root K
					   is in (OW_JAIL: beneath O's),
					   before the attach (NULL:
					   K stays where it is) */
	struct kid_arg	 ka;
	int		 rename_at;	/* the decision before whose EXEC_FD
					   the case renames (-1: none) */
	int		 note;		/* write end: "r" ready, "h" held,
					   "j" jailed (OW_JAIL_PARKED) */
	int		 ack;		/* read end */
	int		 rep;		/* write end */
};

/*
 * Create a jail at root named name and enter it: its jid, or -1.  children:
 * the jail may hold one child jail (a K jailed beneath it).
 */
static int
ow_jail(const char *root, const char *name, bool children)
{
	struct iovec iov[6];
	int one = 1;

	iov[0].iov_base = __DECONST(char *, "path");
	iov[0].iov_len = sizeof("path");
	iov[1].iov_base = __DECONST(char *, root);
	iov[1].iov_len = strlen(root) + 1;
	iov[2].iov_base = __DECONST(char *, "name");
	iov[2].iov_len = sizeof("name");
	iov[3].iov_base = __DECONST(char *, name);
	iov[3].iov_len = strlen(name) + 1;
	iov[4].iov_base = __DECONST(char *, "children.max");
	iov[4].iov_len = sizeof("children.max");
	iov[5].iov_base = &one;
	iov[5].iov_len = sizeof(one);
	return (jail_set(iov, children ? 6 : 4, JAIL_CREATE | JAIL_ATTACH));
}

static void
ow_serve(struct ow_arg *a, int q, int kpd, struct ow_rep *r)
{
	const struct dq_event *e;
	struct pollfd pfd[3];
	struct sv_rec rec;
	const void *body;
	size_t bodylen;
	ssize_t n;
	char *buf, c;
	int fd;
	bool hup, park;

	buf = malloc(1024 * 1024);
	if (buf == NULL)
		_exit(110);
	park = a->mode == OW_JAIL_PARKED;
	for (hup = false; !hup;) {
		pfd[0].fd = q;
		pfd[0].events = POLLIN;
		pfd[1].fd = kpd;
		pfd[1].events = POLLHUP;
		pfd[2].fd = park ? a->ack : -1;
		pfd[2].events = POLLIN;
		if (poll(pfd, 3, INFTIM) == -1) {
			if (errno == EINTR)
				continue;
			_exit(111);
		}
		hup = (pfd[1].revents & POLLHUP) != 0;
		/*
		 * X-5d: K is parked after its record was built; enter the
		 * jail now, then let the case release K.  EOF (the case
		 * failed) ends O.
		 */
		if (park && (pfd[2].revents & (POLLIN | POLLHUP)) != 0) {
			if (read(a->ack, &c, 1) != 1 || c != 'p')
				_exit(115);
			r->ojid = ow_jail(a->root, a->jname, false);
			if (r->ojid <= 0 || write(a->note, "j", 1) != 1)
				_exit(116);
			park = false;
		}
		if ((pfd[0].revents & POLLIN) == 0)
			continue;
		n = read(q, buf, 1024 * 1024);
		if (n == -1) {
			if (errno == EINTR || errno == EAGAIN)
				continue;
			_exit(112);
		}
		for (e = dq_event_first(buf, (size_t)n); e != NULL;
		    e = dq_event_next(buf, (size_t)n, e)) {
			if (e->de_op == DQ_OP_RESOLVE) {
				(void)dq_reply_resolve_pass(q, e->de_id);
				continue;
			}
			if (e->de_op != DQ_OP_EXEC_DECIDE || r->n == OW_MAX)
				continue;
			body = dq_event_body(e, &bodylen);
			memset(&rec, 0, sizeof(rec));
			sv_parse_exec(&rec, body, bodylen);
			r->seen[r->n].xflags = rec.xflags;
			r->seen[r->n].cflags = e->de_caller.dc_flags;
			(void)strlcpy(r->seen[r->n].image, rec.path, SV_STR);
			(void)strlcpy(r->seen[r->n].root, rec.root_g, SV_STR);
			(void)strlcpy(r->seen[r->n].jail, rec.jail, SV_STR);
			r->seen[r->n].jid = rec.jid;
			r->seen[r->n].cjid = (int)e->de_caller.dc_jid;
			if (r->n == a->rename_at) {
				if (write(a->note, "h", 1) != 1 ||
				    read(a->ack, &c, 1) != 1)
					_exit(113);
			}
			fd = exec_fd(q, e->de_id, DQ_EXEC_FD_IMAGE);
			if (fd == -1)
				r->seen[r->n].fd_error = errno;
			else {
				r->seen[r->n].fd_error = is_elf(fd) ? 0 :
				    EBADMSG;
				(void)close(fd);
			}
			r->n++;
			if (sv_answer(q, e->de_id, EACCES) != 0)
				_exit(114);
		}
	}
	free(buf);
}

static void
ow_main(struct ow_arg *a)
{
	struct ow_rep r;
	struct kid k;
	int go[2], kj[2], out[2], jid, q, status;
	char b;

	memset(&r, 0, sizeof(r));
	q = dq_open();
	if (q == -1 || qflags(q, DQ_QF_EXECDECIDE, 0, NULL) != 0) {
		r.error = 1;
		goto out;
	}
	if (a->mode == OW_JAIL && (r.ojid = ow_jail(a->root, a->jname,
	    a->kjname != NULL)) <= 0) {
		r.error = 2;
		goto out;
	}
	if (pipe(go) != 0 || pipe(out) != 0 || pipe(kj) != 0) {
		r.error = 3;
		goto out;
	}
	k.pid = pdfork(&k.pd, 0);
	if (k.pid == -1) {
		r.error = 4;
		goto out;
	}
	if (k.pid == 0) {
		(void)close(go[1]);
		(void)close(out[0]);
		(void)close(kj[0]);
		/* O's pipes to the case are O's: their EOF reports O's end. */
		(void)close(a->note);
		(void)close(a->ack);
		(void)close(a->rep);
		/* K's own jail, entered before O attaches it. */
		jid = a->kjname != NULL ? ow_jail("/", a->kjname, false) : 0;
		if (write(kj[1], &jid, sizeof(jid)) != sizeof(jid) || jid < 0)
			_exit(DQT_EXIT_NOGO);
		(void)close(kj[1]);
		kid_pre(&a->ka, out[1]);
		if (read(go[0], &b, 1) != 1)
			_exit(DQT_EXIT_NOGO);
		kid_body(&a->ka, out[1]);
		_exit(0);
	}
	(void)close(go[0]);
	(void)close(out[1]);
	(void)close(kj[1]);
	if (dqt_read_full(kj[0], &r.kjid, sizeof(r.kjid)) != sizeof(r.kjid) ||
	    r.kjid < 0) {
		r.error = 9;
		goto out;
	}
	(void)close(kj[0]);
	if (dq_attach(q, k.pd) != 0) {
		r.error = 5;
		goto out;
	}
	if (a->mode == OW_CHROOT && (chroot(a->root) != 0 || chdir("/") != 0)) {
		r.error = 6;
		goto out;
	}
	if (a->mode == OW_JAIL_LATE &&
	    (r.ojid = ow_jail(a->root, a->jname, false)) <= 0) {
		r.error = 10;
		goto out;
	}
	/* Ready: the case may arm a knob now. */
	if (write(a->note, "r", 1) != 1 || read(a->ack, &b, 1) != 1 ||
	    write(go[1], "g", 1) != 1) {
		r.error = 7;
		goto out;
	}
	ow_serve(a, q, k.pd, &r);
	read_text(out[0], r.ktext, sizeof(r.ktext));
	if (pdwait(k.pd, &status, WEXITED, NULL, NULL) != 0) {
		r.error = 8;
		goto out;
	}
	r.kstatus = status;
out:
	_exit(write(a->rep, &r, sizeof(r)) == sizeof(r) ? 0 : 120);
}

/* Run O; on "h" rename from to to (if from), then let it go on. */
static void
ow_run(struct ow_arg *a, const char *knob, int knobval, const char *from,
    const char *to, struct ow_rep *r)
{
	int note[2], ack[2], rep[2], status;
	pid_t pid;
	char c;

	ATF_REQUIRE_EQ(0, pipe(note));
	ATF_REQUIRE_EQ(0, pipe(ack));
	ATF_REQUIRE_EQ(0, pipe(rep));
	a->note = note[1];
	a->ack = ack[0];
	a->rep = rep[1];
	pid = fork();
	ATF_REQUIRE(pid != -1);
	if (pid == 0) {
		(void)close(note[0]);
		(void)close(ack[1]);
		(void)close(rep[0]);
		ow_main(a);
	}
	(void)close(note[1]);
	(void)close(ack[0]);
	(void)close(rep[1]);
	if (read(note[0], &c, 1) == 1) {
		ATF_REQUIRE_EQ('r', c);
		if (knob != NULL)
			sysctl_set_int(knob, knobval);
		ATF_REQUIRE_EQ(1, write(ack[1], "a", 1));
		if (a->mode == OW_JAIL_PARKED) {
			ATF_REQUIRE_MSG(dqt_hook_wait(K_EXEC_HOLD, 1,
			    DQT_WAIT_MS), "K's exec did not reach point 5");
			ATF_REQUIRE_EQ(1, write(ack[1], "p", 1));
			ATF_REQUIRE_EQ_MSG(1, read(note[0], &c, 1),
			    "the owner ended before entering its jail");
			ATF_REQUIRE_EQ('j', c);
			dqt_hook_release(K_EXEC_HOLD);
		}
		if (a->rename_at != -1 && read(note[0], &c, 1) == 1) {
			ATF_REQUIRE_EQ('h', c);
			ATF_REQUIRE_MSG(rename(from, to) == 0, "rename %s: %s",
			    from, strerror(errno));
			ATF_REQUIRE_EQ(1, write(ack[1], "a", 1));
		}
	}
	memset(r, 0, sizeof(*r));
	ATF_REQUIRE_EQ(sizeof(*r), dqt_read_full(rep[0], r, sizeof(*r)));
	ATF_REQUIRE_EQ(pid, waitpid(pid, &status, 0));
	check_exit(status, 0, "the owner");
	ATF_REQUIRE_EQ_MSG(0, r->error, "the owner's step %d failed",
	    r->error);
	(void)close(note[0]);
	(void)close(ack[1]);
	(void)close(rep[0]);
}

/* The work directory's absolute path of name. */
static void
wd_path(const char *name, char *buf, size_t len)
{

	ATF_REQUIRE(getcwd(buf, len) != NULL);
	ATF_REQUIRE(strlcat(buf, "/", len) < len);
	ATF_REQUIRE(strlcat(buf, name, len) < len);
}

ATF_TC(x5b_jailed_owner_reach);
ATF_TC_HEAD(x5b_jailed_owner_reach, tc)
{
	atf_tc_set_md_var(tc, "descr", "X-5b: an owner that opened its queue "
	    "on the host and entered jail P supervises a process in P.  Its "
	    "fexecve of (a) a host file outside P's root, received by "
	    "SCM_RIGHTS, is posted with NAME_UNKNOWN and an empty image name, "
	    "and EXEC_FD is EPERM; (b) a file inside the root is named "
	    "relative to it, its jail is named as P sees itself (\"0\", R-16), "
	    "and EXEC_FD reads it; (c) the same, renamed out of the root "
	    "after the post, is EPERM at EXEC_FD");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(x5b_jailed_owner_reach, tc)
{
	char root[PATH_MAX], from[PATH_MAX], to[PATH_MAX];
	struct ow_arg a;
	struct ow_rep r;
	int fd, sock[2];

	image(tc, "outside_image");
	ATF_REQUIRE_EQ(0, mkdir("p_root", 0755));
	image(tc, "p_root/in_image");
	image(tc, "p_root/c_image");
	wd_path("p_root", root, sizeof(root));
	wd_path("p_root/c_image", from, sizeof(from));
	wd_path("c_outside", to, sizeof(to));
	ATF_REQUIRE_EQ(0, socketpair(AF_UNIX, SOCK_STREAM, 0, sock));
	memset(&a, 0, sizeof(a));
	a.mode = OW_JAIL;
	a.root = root;
	a.jname = "xk1x5b";
	kid_arg_init(&a.ka);
	kid_arg_step(&a.ka, KS_FEXEC_RECV, NULL);
	kid_arg_step(&a.ka, KS_FEXEC, "/in_image");
	kid_arg_step(&a.ka, KS_FEXEC, "/c_image");
	a.ka.sock = sock[1];
	a.rename_at = 2;
	/* The host file, sent before K runs; K receives it at its step. */
	fd = open("outside_image", O_RDONLY);
	ATF_REQUIRE(fd != -1);
	ATF_REQUIRE_EQ(0, dqt_send_fd(sock[0], fd));
	(void)close(fd);
	ow_run(&a, NULL, 0, from, to, &r);
	ATF_REQUIRE_EQ_MSG(3, r.n, "%d decisions posted (+)", r.n);
	/* (a) */
	ATF_CHECK_MSG((r.seen[0].xflags & DQ_EXEC_F_NAME_UNKNOWN) != 0,
	    "(a) flags %#x", r.seen[0].xflags);
	ATF_CHECK_STREQ_MSG("", r.seen[0].image, "(a) a host name reached "
	    "the jailed owner");
	ATF_CHECK_EQ_MSG(EPERM, r.seen[0].fd_error, "(a) EXEC_FD: %s",
	    strerror(r.seen[0].fd_error));
	/* (b) */
	ATF_CHECK_MSG((r.seen[1].xflags & DQ_EXEC_F_NAME_UNKNOWN) == 0,
	    "(b) flags %#x", r.seen[1].xflags);
	ATF_CHECK_STREQ("/in_image", r.seen[1].image);
	ATF_CHECK_STREQ("/", r.seen[1].root);
	ATF_CHECK_EQ_MSG(0, r.seen[1].fd_error, "(b) EXEC_FD: %s",
	    strerror(r.seen[1].fd_error));
	/*
	 * R-16: the jail is named as the owner's current jail sees it (its
	 * jail_attach moved the queue's owner prison), not relative to the
	 * host it opened the queue on: K is in O's own jail, "0".  Before
	 * the fix it was the host-relative "xk1x5b".
	 */
	ATF_CHECK_STREQ("0", r.seen[1].jail);
	/* L6: the id goes with the name, P's own id as ps(1) shows it. */
	ATF_CHECK_EQ_MSG(r.ojid, r.seen[1].jid, "(b) dxe_jid %d, P is %d",
	    r.seen[1].jid, r.ojid);
	ATF_CHECK_EQ_MSG(r.ojid, r.seen[1].cjid, "(b) dc_jid %d, P is %d",
	    r.seen[1].cjid, r.ojid);
	/* (c) */
	ATF_CHECK_STREQ("/c_image", r.seen[2].image);
	ATF_CHECK_EQ_MSG(EPERM, r.seen[2].fd_error, "(c) EXEC_FD after the "
	    "rename: %s", strerror(r.seen[2].fd_error));
	/* (m) every fexecve returned the DENY. */
	check_exit(r.kstatus, 0, "K");
	ATF_CHECK_MSG(strcmp(r.ktext, "E13E13E13") == 0, "K: \"%s\"",
	    r.ktext);
	(void)close(sock[0]);
	(void)close(sock[1]);
}

/*
 * X-5c (closeout review 1 L6): a process outside the owner's jail.  O
 * attaches K on the host while K is in a jail A of its own (at "/"), then
 * enters a jail P beside A.  K's exec is posted with no jail name, as P
 * cannot see A, and dxe_jid 0, not A's id: the id goes with the name.
 * Before the fix dxe_jid was A's id.  The event header's dc_jid is 0 too
 * (owner decision 2026-12-17); before that change it was A's raw id.
 */
ATF_TC(x5c_jailed_owner_outside_jid);
ATF_TC_HEAD(x5c_jailed_owner_outside_jid, tc)
{
	atf_tc_set_md_var(tc, "descr", "X-5c (L6): an owner that attached a "
	    "process in jail A, then entered jail P beside it, gets the "
	    "process's exec with an empty jail name, dxe_jid 0 and a header "
	    "dc_jid 0");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(x5c_jailed_owner_outside_jid, tc)
{
	char root[PATH_MAX], img[PATH_MAX];
	struct ow_arg a;
	struct ow_rep r;

	image(tc, "image");
	ATF_REQUIRE_EQ(0, mkdir("p_root", 0755));
	wd_path("p_root", root, sizeof(root));
	wd_path("image", img, sizeof(img));
	memset(&a, 0, sizeof(a));
	a.mode = OW_JAIL_LATE;
	a.root = root;
	a.jname = "xk1x5cp";
	a.kjname = "xk1x5ca";
	kid_arg_init(&a.ka);
	kid_arg_step(&a.ka, KS_EXEC, img);
	a.rename_at = -1;
	ow_run(&a, NULL, 0, NULL, NULL, &r);
	ATF_REQUIRE_EQ_MSG(1, r.n, "%d decisions posted", r.n);
	ATF_REQUIRE_MSG(r.kjid > 0 && r.ojid > 0 && r.kjid != r.ojid,
	    "jails: K's %d, O's %d", r.kjid, r.ojid);
	ATF_CHECK_STREQ_MSG("", r.seen[0].jail, "A named in P: \"%s\"",
	    r.seen[0].jail);
	ATF_CHECK_EQ_MSG(0, r.seen[0].jid, "dxe_jid %d (A is %d) for a jail "
	    "P cannot see", r.seen[0].jid, r.kjid);
	ATF_CHECK_EQ_MSG(0, r.seen[0].cjid, "dc_jid %d (A is %d) for a jail "
	    "P cannot see", r.seen[0].cjid, r.kjid);
	/* Outside O's root too: no name, no descriptor. */
	ATF_CHECK_MSG((r.seen[0].xflags & DQ_EXEC_F_NAME_UNKNOWN) != 0,
	    "flags %#x", r.seen[0].xflags);
	ATF_CHECK_STREQ("", r.seen[0].image);
	check_exit(r.kstatus, 0, "K");
	ATF_CHECK_MSG(strcmp(r.ktext, "E13") == 0, "K: \"%s\"", r.ktext);
}

/*
 * X-5d (followups review 1 L1): the owner's jail_attach between the build
 * of an exec record and its post.  O attaches K (in a jail A of its own,
 * at "/") on the host; K's exec is parked after its body named A from the
 * host (debug.dq.exec_hold_pause point 5); O then enters a jail P beside
 * A; K goes on.  The record is named against the jail its body used, the
 * host: A's name and id in the body, and A's id in the header.  Before the
 * fix the header was named at the post against P, which cannot see A: 0.
 */
ATF_TC_WITH_CLEANUP(x5d_owner_attach_between_build_and_post);
ATF_TC_HEAD(x5d_owner_attach_between_build_and_post, tc)
{
	atf_tc_set_md_var(tc, "descr", "X-5d (L1): an owner that enters a "
	    "jail between an exec record's build and its post gets a record "
	    "whose header dc_jid and body dxe_jid are named against the same "
	    "jail (debug.dq.exec_hold_pause point 5)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(x5d_owner_attach_between_build_and_post, tc)
{
	char root[PATH_MAX], img[PATH_MAX];
	struct ow_arg a;
	struct ow_rep r;
	u_int point;

	dqt_require_fault_knob(K_EXEC_HOLD);
	/* A test kernel whose knob takes points 1-4 only predates point 5. */
	point = 5;
	if (sysctlbyname(K_EXEC_HOLD, NULL, NULL, &point, sizeof(point)) != 0)
		atf_tc_fail("the test kernel predates %s point 5 (rebuild "
		    "GENERIC-TEST): %s", K_EXEC_HOLD, strerror(errno));
	point = 0;
	ATF_REQUIRE(sysctlbyname(K_EXEC_HOLD, NULL, NULL, &point,
	    sizeof(point)) == 0);
	image(tc, "image");
	ATF_REQUIRE_EQ(0, mkdir("p_root", 0755));
	wd_path("p_root", root, sizeof(root));
	wd_path("image", img, sizeof(img));
	memset(&a, 0, sizeof(a));
	a.mode = OW_JAIL_PARKED;
	a.root = root;
	a.jname = "xk1x5dp";
	a.kjname = "xk1x5da";
	kid_arg_init(&a.ka);
	kid_arg_step(&a.ka, KS_EXEC, img);
	a.rename_at = -1;
	ow_run(&a, K_EXEC_HOLD, 5, NULL, NULL, &r);
	ATF_REQUIRE_EQ_MSG(1, r.n, "%d decisions posted", r.n);
	ATF_REQUIRE_MSG(r.kjid > 0 && r.ojid > 0 && r.kjid != r.ojid,
	    "jails: K's %d, O's %d", r.kjid, r.ojid);
	ATF_CHECK_STREQ_MSG("xk1x5da", r.seen[0].jail, "A named from the "
	    "host: \"%s\"", r.seen[0].jail);
	ATF_CHECK_EQ_MSG(r.kjid, r.seen[0].jid, "dxe_jid %d, A is %d",
	    r.seen[0].jid, r.kjid);
	ATF_CHECK_EQ_MSG(r.kjid, r.seen[0].cjid, "dc_jid %d named after the "
	    "owner's jail_attach, dxe_jid %d", r.seen[0].cjid, r.seen[0].jid);
	check_exit(r.kstatus, 0, "K");
	ATF_CHECK_MSG(strcmp(r.ktext, "E13") == 0, "K: \"%s\"", r.ktext);
}
ATF_TC_CLEANUP(x5d_owner_attach_between_build_and_post, tc)
{

	dqt_hooks_cleanup();
}

/*
 * X-5e (followups review 1 L2): a process in a jail C beneath the owner's
 * jail P keeps its own id in the header and the body, with C's name as P
 * sees it (prison_ischild).  X-5b covers P itself.
 */
ATF_TC(x5e_nested_jail_caller);
ATF_TC_HEAD(x5e_nested_jail_caller, tc)
{
	atf_tc_set_md_var(tc, "descr", "X-5e (L2): an owner in jail P gets "
	    "the exec of a process in a jail C beneath P with C's own id in "
	    "dc_jid and dxe_jid and C's name as P sees it");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(x5e_nested_jail_caller, tc)
{
	char root[PATH_MAX];
	struct ow_arg a;
	struct ow_rep r;

	ATF_REQUIRE_EQ(0, mkdir("p_root", 0755));
	image(tc, "p_root/in_image");
	wd_path("p_root", root, sizeof(root));
	memset(&a, 0, sizeof(a));
	a.mode = OW_JAIL;
	a.root = root;
	a.jname = "xk1x5ep";
	a.kjname = "xk1x5ec";
	kid_arg_init(&a.ka);
	kid_arg_step(&a.ka, KS_EXEC, "/in_image");
	a.rename_at = -1;
	ow_run(&a, NULL, 0, NULL, NULL, &r);
	ATF_REQUIRE_EQ_MSG(1, r.n, "%d decisions posted", r.n);
	ATF_REQUIRE_MSG(r.kjid > 0 && r.ojid > 0 && r.kjid != r.ojid,
	    "jails: K's %d, O's %d", r.kjid, r.ojid);
	ATF_CHECK_STREQ_MSG("xk1x5ec", r.seen[0].jail, "C named in P: "
	    "\"%s\"", r.seen[0].jail);
	ATF_CHECK_EQ_MSG(r.kjid, r.seen[0].jid, "dxe_jid %d, C is %d",
	    r.seen[0].jid, r.kjid);
	ATF_CHECK_EQ_MSG(r.kjid, r.seen[0].cjid, "dc_jid %d, C is %d",
	    r.seen[0].cjid, r.kjid);
	check_exit(r.kstatus, 0, "K");
	ATF_CHECK_MSG(strcmp(r.ktext, "E13") == 0, "K: \"%s\"", r.ktext);
}

/*
 * X-5f (followups review 1 L2): a process on the host, attached before the
 * owner entered jail P, is outside P: no jail name, dxe_jid 0 and a header
 * dc_jid 0.  The host's id is 0 under any rule, so this pins the agreement,
 * not a difference from dev.
 */
ATF_TC(x5f_host_caller_jailed_owner);
ATF_TC_HEAD(x5f_host_caller_jailed_owner, tc)
{
	atf_tc_set_md_var(tc, "descr", "X-5f (L2): an owner that attached a "
	    "host process and then entered jail P gets its exec with an empty "
	    "jail name, dxe_jid 0 and a header dc_jid 0");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(x5f_host_caller_jailed_owner, tc)
{
	char root[PATH_MAX], img[PATH_MAX];
	struct ow_arg a;
	struct ow_rep r;

	image(tc, "image");
	ATF_REQUIRE_EQ(0, mkdir("p_root", 0755));
	wd_path("p_root", root, sizeof(root));
	wd_path("image", img, sizeof(img));
	memset(&a, 0, sizeof(a));
	a.mode = OW_JAIL_LATE;
	a.root = root;
	a.jname = "xk1x5fp";
	kid_arg_init(&a.ka);
	kid_arg_step(&a.ka, KS_EXEC, img);
	a.rename_at = -1;
	ow_run(&a, NULL, 0, NULL, NULL, &r);
	ATF_REQUIRE_EQ_MSG(1, r.n, "%d decisions posted", r.n);
	ATF_REQUIRE_MSG(r.kjid == 0 && r.ojid > 0, "jails: K's %d, O's %d",
	    r.kjid, r.ojid);
	ATF_CHECK_STREQ_MSG("", r.seen[0].jail, "the host named in P: \"%s\"",
	    r.seen[0].jail);
	ATF_CHECK_EQ_MSG(0, r.seen[0].jid, "dxe_jid %d", r.seen[0].jid);
	ATF_CHECK_EQ_MSG(0, r.seen[0].cjid, "dc_jid %d", r.seen[0].cjid);
	check_exit(r.kstatus, 0, "K");
	ATF_CHECK_MSG(strcmp(r.ktext, "E13") == 0, "K: \"%s\"", r.ktext);
}

ATF_TC(x19_owner_chroot);
ATF_TC_HEAD(x19_owner_chroot, tc)
{
	atf_tc_set_md_var(tc, "descr", "X-19: the owner chroots into a subtree "
	    "after the attach: an image inside it is named relative to the new "
	    "root and EXEC_FD reads it; one outside is NAME_UNKNOWN and "
	    "EXEC_FD is EPERM");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(x19_owner_chroot, tc)
{
	char root[PATH_MAX], in[PATH_MAX], out[PATH_MAX];
	struct ow_arg a;
	struct ow_rep r;

	ATF_REQUIRE_EQ(0, mkdir("c_root", 0755));
	image(tc, "c_root/in_image");
	image(tc, "out_image");
	wd_path("c_root", root, sizeof(root));
	wd_path("c_root/in_image", in, sizeof(in));
	wd_path("out_image", out, sizeof(out));
	memset(&a, 0, sizeof(a));
	a.mode = OW_CHROOT;
	a.root = root;
	kid_arg_init(&a.ka);
	kid_arg_step(&a.ka, KS_EXEC, in);
	kid_arg_step(&a.ka, KS_EXEC, out);
	a.rename_at = -1;
	ow_run(&a, NULL, 0, NULL, NULL, &r);
	ATF_REQUIRE_EQ_MSG(2, r.n, "%d decisions posted (+)", r.n);
	ATF_CHECK_STREQ("/in_image", r.seen[0].image);
	ATF_CHECK_EQ_MSG(0, r.seen[0].fd_error, "inside: EXEC_FD %s",
	    strerror(r.seen[0].fd_error));
	ATF_CHECK_MSG((r.seen[1].xflags & DQ_EXEC_F_NAME_UNKNOWN) != 0,
	    "outside: flags %#x", r.seen[1].xflags);
	ATF_CHECK_STREQ("", r.seen[1].image);
	ATF_CHECK_EQ_MSG(EPERM, r.seen[1].fd_error, "outside: EXEC_FD %s",
	    strerror(r.seen[1].fd_error));
	check_exit(r.kstatus, 0, "K");
	ATF_CHECK_MSG(strcmp(r.ktext, "E13E13") == 0, "(m) K: \"%s\"",
	    r.ktext);
}

ATF_TC_WITH_CLEANUP(x21_fullpath_fail);
ATF_TC_HEAD(x21_fullpath_fail, tc)
{
	atf_tc_set_md_var(tc, "descr", "X-21: when the image's walk fails "
	    "(debug.dq.fullpath_fail), the event carries NAME_UNKNOWN and a "
	    "host owner's EXEC_FD still reads the image (it is not walked); "
	    "(+) a jailed owner's EXEC_FD of a file inside its root is then "
	    "EPERM");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(x21_fullpath_fail, tc)
{
	char root[PATH_MAX];
	struct ow_arg a;
	struct ow_rep r;
	struct sv_rec d;
	struct kid_arg ka;
	struct kid k;
	struct sv s;
	char text[32];
	int fd;

	dqt_require_fault_knob(K_FULLPATH_FAIL);
	dqt_sysctl_save(K_FULLPATH_FAIL);
	image(tc, "fx_image");
	/* Host owner. */
	sv_init(&s, true);
	sv_hold(&s, true, 0);
	kid_arg_init(&ka);
	kid_arg_step(&ka, KS_FEXEC, "./fx_image");
	kid_start(&k, kid_pre, kid_body, &ka);
	kid_attach(s.q, &k);
	sysctl_set_int(K_FULLPATH_FAIL, 1);
	kid_go(&k);
	sv_wait_decide(&s, k.pid, 1, &d);
	ATF_CHECK_MSG((d.xflags & DQ_EXEC_F_NAME_UNKNOWN) != 0, "flags %#x",
	    d.xflags);
	ATF_CHECK_STREQ("", d.path);
	fd = exec_fd(s.q, d.id, DQ_EXEC_FD_IMAGE);
	ATF_CHECK_MSG(fd != -1, "host owner: EXEC_FD %s", strerror(errno));
	if (fd != -1) {
		ATF_CHECK(is_elf(fd));
		(void)close(fd);
	}
	ATF_CHECK_EQ(0, sv_answer(s.q, d.id, 0));
	check_exit(kid_finish(&k, text, sizeof(text)), 0, "the kid");
	ATF_CHECK_MSG(strcmp(text, "m") == 0, "(m) \"%s\"", text);
	sv_fini(&s);

	/* (+) Jailed owner, a file inside its root. */
	ATF_REQUIRE_EQ(0, mkdir("p_root", 0755));
	image(tc, "p_root/in_image");
	wd_path("p_root", root, sizeof(root));
	memset(&a, 0, sizeof(a));
	a.mode = OW_JAIL;
	a.root = root;
	a.jname = "xk1x21";
	kid_arg_init(&a.ka);
	kid_arg_step(&a.ka, KS_FEXEC, "/in_image");
	a.rename_at = -1;
	ow_run(&a, K_FULLPATH_FAIL, 1, NULL, NULL, &r);
	ATF_REQUIRE_EQ(1, r.n);
	ATF_CHECK_MSG((r.seen[0].xflags & DQ_EXEC_F_NAME_UNKNOWN) != 0,
	    "jailed: flags %#x", r.seen[0].xflags);
	ATF_CHECK_EQ_MSG(EPERM, r.seen[0].fd_error, "jailed: EXEC_FD %s",
	    strerror(r.seen[0].fd_error));
	check_exit(r.kstatus, 0, "K");
	ATF_CHECK_MSG(strcmp(r.ktext, "E13") == 0, "(m) K: \"%s\"", r.ktext);
	(void)dqt_sysctl_restore(K_FULLPATH_FAIL);
}
ATF_TC_CLEANUP(x21_fullpath_fail, tc)
{

	(void)dqt_sysctl_restore(K_FULLPATH_FAIL);
}

/*
 * X-6
 */

#define	X6_SCRIPT	"x6_script"

ATF_TC(x6_script_one_decision);
ATF_TC_HEAD(x6_script_one_decision, tc)
{
	atf_tc_set_md_var(tc, "descr", "X-6: an attached #! exec is decided "
	    "once (SCRIPT, the script as the named file, /bin/sh as the "
	    "image, its PT_INTERP), after RESOLVE(EXEC) of the script and "
	    "RESOLVE(EXEC_INTERP) of /bin/sh, before the run-time linker's "
	    "lookup (past the point of no return), which precedes "
	    "EXEC_RESULT (posted when do_execve ends)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(x6_script_one_decision, tc)
{
	static const char text[] = "#!/bin/sh\nexit 3\n";
	struct sv_rec d;
	struct kid_arg a;
	struct kid k;
	struct sv s;
	char buf[32];
	int fd, i[5], n;

	fd = open(X6_SCRIPT, O_WRONLY | O_CREAT | O_TRUNC, 0755);
	ATF_REQUIRE(fd != -1);
	ATF_REQUIRE_EQ((ssize_t)sizeof(text) - 1, write(fd, text,
	    sizeof(text) - 1));
	ATF_REQUIRE_EQ(0, close(fd));
	sv_init(&s, true);
	kid_arg_init(&a);
	kid_arg_step(&a, KS_EXEC, "./" X6_SCRIPT);
	kid_run(s.q, &k, NULL, kid_body, &a);
	check_exit(kid_finish(&k, buf, sizeof(buf)), 3, "(m) the script");
	ATF_CHECK_EQ(1, sv_count(&s, DQ_OP_EXEC_DECIDE, k.pid));
	i[0] = sv_find(&s, DQ_OP_RESOLVE, DQ_ROP_EXEC, k.pid, X6_SCRIPT, 0);
	i[1] = sv_find(&s, DQ_OP_RESOLVE, DQ_ROP_EXEC_INTERP, k.pid,
	    "/bin/sh", 0);
	i[2] = sv_find(&s, DQ_OP_EXEC_DECIDE, 0, k.pid, NULL, 0);
	i[3] = sv_find(&s, DQ_OP_RESOLVE, DQ_ROP_EXEC_INTERP, k.pid,
	    "ld-elf.so.1", 0);
	i[4] = sv_find(&s, DQ_OP_EXEC_RESULT, 0, 0, NULL, 0);
	for (n = 0; n < 5; n++)
		ATF_REQUIRE_MSG(i[n] != -1, "event %d missing", n);
	for (n = 0; n < 4; n++)
		ATF_CHECK_MSG(i[n] < i[n + 1], "order: %d %d %d %d %d", i[0],
		    i[1], i[2], i[3], i[4]);
	sv_rec(&s, i[2], &d);
	ATF_CHECK_MSG((d.xflags & DQ_EXEC_F_SCRIPT) != 0, "flags %#x",
	    d.xflags);
	ATF_CHECK_STREQ("./" X6_SCRIPT, d.named);
	ATF_CHECK_MSG(strstr(d.named_g, X6_SCRIPT) != NULL, "named \"%s\"",
	    d.named_g);
	ATF_CHECK_STREQ("/bin/sh", d.path);
	ATF_CHECK_MSG(strstr(d.interp, "ld-elf.so.1") != NULL, "interp "
	    "\"%s\"", d.interp);
	sv_fini(&s);
}

/*
 * X-7
 */

ATF_TC_WITH_CLEANUP(x7_deadline_and_signals);
ATF_TC_HEAD(x7_deadline_and_signals, tc)
{
	atf_tc_set_md_var(tc, "descr", "X-7: an unanswered decision fails the "
	    "exec with EIO at the deadline (timeout +1); a caught signal "
	    "restarts the exec under SA_RESTART (posted again, then PASS "
	    "runs it) and is EINTR without; SIGKILL ends the wait");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(x7_deadline_and_signals, tc)
{
	struct sv_rec d;
	struct kid_arg a;
	struct kid k;
	struct sv s;
	char text[32], buf[32];
	uint64_t dead, posted, timeouts;
	int status;

	image(tc, "image");
	caps_save();
	sv_init(&s, true);
	/*
	 * No answer.  The case waits for the kid, not for the decision's
	 * record: a decision the reader has not read by the deadline is
	 * withdrawn unread, so waiting for its record could wait for ever
	 * on a loaded guest.  posted +1 and timeout +1 (counted by the
	 * cause since L5) show it was posted and ended at the deadline.
	 */
	sysctl_set_int(EG_DEADLINE, 500);
	posted = xd_counter("posted");
	timeouts = xd_counter("timeout");
	dead = xd_counter("dead");
	sv_hold(&s, true, 0);
	kid_arg_init(&a);
	kid_arg_step(&a, KS_EXEC, "./image");
	kid_run(s.q, &k, NULL, kid_body, &a);
	check_exit(kid_finish(&k, text, sizeof(text)), 0, "the kid");
	ATF_CHECK_MSG(strcmp(text, "E5") == 0, "unanswered: \"%s\"", text);
	ATF_CHECK_EQ(posted + 1, xd_counter("posted"));
	ATF_CHECK_EQ(timeouts + 1, xd_counter("timeout"));
	ATF_CHECK_EQ_MSG(dead, xd_counter("dead"), "a deadline counted dead");
	/* A caught signal, SA_RESTART: posted again. */
	sysctl_set_int(EG_DEADLINE, EG_DEADLINE_MAX_MS);
	sv_hold(&s, true, 0);
	kid_arg_init(&a);
	kid_arg_step(&a, KS_EXEC, "./image");
	a.sig = SIGUSR1;
	a.restart = true;
	kid_run(s.q, &k, NULL, kid_body, &a);
	sv_wait_decide(&s, k.pid, 1, &d);
	ATF_REQUIRE_EQ(0, kill(k.pid, SIGUSR1));
	sv_wait_decide(&s, k.pid, 2, &d);
	ATF_CHECK_EQ(0, sv_answer(s.q, d.id, 0));
	check_exit(kid_finish(&k, text, sizeof(text)), 0, "the kid");
	ATF_CHECK_MSG(strcmp(text, "m") == 0, "SA_RESTART: \"%s\"", text);
	/* Without SA_RESTART: EINTR. */
	kid_arg_init(&a);
	kid_arg_step(&a, KS_EXEC, "./image");
	a.sig = SIGUSR1;
	kid_run(s.q, &k, NULL, kid_body, &a);
	sv_wait_decide(&s, k.pid, 1, &d);
	ATF_REQUIRE_EQ(0, kill(k.pid, SIGUSR1));
	check_exit(kid_finish(&k, text, sizeof(text)), 0, "the kid");
	ATF_CHECK_MSG(strcmp(text, "E4") == 0, "no SA_RESTART: \"%s\"", text);
	ATF_CHECK_EQ(1, sv_count(&s, DQ_OP_EXEC_DECIDE, k.pid));
	/* SIGKILL. */
	kid_arg_init(&a);
	kid_arg_step(&a, KS_EXEC, "./image");
	kid_run(s.q, &k, NULL, kid_body, &a);
	sv_wait_decide(&s, k.pid, 1, &d);
	ATF_REQUIRE_EQ(0, kill(k.pid, SIGKILL));
	status = kid_finish(&k, text, sizeof(text));
	ATF_CHECK_MSG(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL,
	    "SIGKILL: %s", dqt_status_str(status, buf, sizeof(buf)));
	ATF_CHECK_EQ_MSG(0, strlen(text), "SIGKILL: \"%s\"", text);
	sv_fini(&s);
	caps_restore();
}
ATF_TC_CLEANUP(x7_deadline_and_signals, tc)
{

	caps_restore();
}

/*
 * X-8
 */

ATF_TC_WITH_CLEANUP(x8_full_queue_and_uid_cap);
ATF_TC_HEAD(x8_full_queue_and_uid_cap, tc)
{
	atf_tc_set_md_var(tc, "descr", "X-8: with the queue full (depth 1, an "
	    "unread decision) a second supervised exec waits for room and "
	    "fails EIO at its deadline; with hold_max_uid 1 taken by a held "
	    "supervised exec, the next one of the same uid is EACCES at the "
	    "caps (+ the held one, passed, runs)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(x8_full_queue_and_uid_cap, tc)
{
	struct kid_arg a1, a2;
	struct kid k1, k2;
	struct sv_rec d;
	struct sv s;
	uint64_t capped;
	uint32_t depth;
	char t1[32], t2[32];
	int q;

	image(tc, "image");
	caps_save();
	/* A full queue, nobody reading it. */
	q = dqt_open_queue();
	ATF_REQUIRE_EQ(0, qflags(q, DQ_QF_EXECDECIDE, 0, NULL));
	depth = 1;
	ATF_REQUIRE_EQ(0, ioctl(q, DQ_IOC_SET_QUEUE_DEPTH, &depth));
	sysctl_set_int(EG_DEADLINE, 1000);
	kid_arg_init(&a1);
	kid_arg_step(&a1, KS_FEXEC, "./image");
	kid_run(q, &k1, kid_pre, kid_body, &a1);
	kid_arg_init(&a2);
	kid_arg_step(&a2, KS_FEXEC, "./image");
	kid_run(q, &k2, kid_pre, kid_body, &a2);
	check_exit(kid_finish(&k1, t1, sizeof(t1)), 0, "the first kid");
	check_exit(kid_finish(&k2, t2, sizeof(t2)), 0, "the second kid");
	ATF_CHECK_MSG(strcmp(t1, "E5") == 0 && strcmp(t2, "E5") == 0,
	    "full queue: \"%s\" \"%s\"", t1, t2);
	(void)close(q);

	/* hold_max_uid 1. */
	sv_init(&s, true);
	sysctl_set_int(EG_HOLD_UID, 1);
	sysctl_set_int(EG_DEADLINE, EG_DEADLINE_MAX_MS);
	held_kid(&s, &k1, &a1, &d);
	sysctl_set_int(EG_DEADLINE, EG_DEADLINE_MIN_MS);
	capped = xd_counter("capped");
	kid_arg_init(&a2);
	kid_arg_step(&a2, KS_EXEC, "./image");
	kid_run(s.q, &k2, NULL, kid_body, &a2);
	check_exit(kid_finish(&k2, t2, sizeof(t2)), 0, "the capped kid");
	ATF_CHECK_MSG(strcmp(t2, "E13") == 0, "capped: \"%s\"", t2);
	ATF_CHECK_EQ(capped + 1, xd_counter("capped"));
	ATF_CHECK_EQ(0, sv_answer(s.q, d.id, 0));
	check_exit(kid_finish(&k1, t1, sizeof(t1)), 0, "the held kid");
	ATF_CHECK_MSG(strcmp(t1, "m") == 0, "(+) held, passed: \"%s\"", t1);
	sv_fini(&s);
	caps_restore();
}
ATF_TC_CLEANUP(x8_full_queue_and_uid_cap, tc)
{

	caps_restore();
}

/*
 * X-9
 */

ATF_TC(x9_dead_queue);
ATF_TC_HEAD(x9_dead_queue, tc)
{
	atf_tc_set_md_var(tc, "descr", "X-9: a queue closed with a decision "
	    "pending fails the exec EIO (dead +1) and leaves the phase off");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(x9_dead_queue, tc)
{
	struct sv_rec d;
	struct kid_arg a;
	struct kid k;
	struct sv s;
	char text[32];
	uint64_t dead, timeouts;

	image(tc, "image");
	sv_init(&s, true);
	dead = xd_counter("dead");
	timeouts = xd_counter("timeout");
	held_kid(&s, &k, &a, &d);
	sv_fini(&s);
	check_exit(kid_finish(&k, text, sizeof(text)), 0, "the kid");
	ATF_CHECK_MSG(strcmp(text, "E5") == 0, "pending at the death: \"%s\"",
	    text);
	ATF_CHECK_EQ(dead + 1, xd_counter("dead"));
	ATF_CHECK_EQ_MSG(timeouts, xd_counter("timeout"), "a death counted "
	    "as a timeout");
	ATF_CHECK_EQ(0u, sysctl_uint(EG_PHASES) & PH_BROKER);
}

/*
 * X-9d (XK1 review 1 L5): what ended the wait decides the count, not the
 * clock when the exec'ing thread gets to count it.  The kid's decision is
 * pending; its queue dies well before the deadline; the kid, woken with
 * EIO, is parked (debug.dq.exec_hold_pause point 3) until the deadline has
 * passed, then let go.  It is dead +1, timeout +0.  The kernel took the
 * deadline from the exec's start, after t0 and before the post the
 * supervisor saw at t1, so the deadline is before t1 + D: the case sleeps
 * to that point, on the clock the kernel's deadline uses (CLOCK_UPTIME).
 */
ATF_TC_WITH_CLEANUP(x9d_death_counted_late);
ATF_TC_HEAD(x9d_death_counted_late, tc)
{
	atf_tc_set_md_var(tc, "descr", "X-9d (L5): a decision whose queue "
	    "dies before the deadline is counted dead, not timeout, though "
	    "the exec'ing thread counts it after the deadline "
	    "(debug.dq.exec_hold_pause point 3)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(x9d_death_counted_late, tc)
{
	struct timespec t0, t1, until;
	struct sv_rec d;
	struct kid_arg a;
	struct kid k;
	struct sv s;
	char text[32];
	uint64_t dead, timeouts;

	dqt_require_fault_knob(K_EXEC_HOLD);
	image(tc, "image");
	caps_save();
	sysctl_set_int(EG_DEADLINE, EG_DEADLINE_MAX_MS);
	sv_init(&s, true);
	dqt_hook_arm(K_EXEC_HOLD, 3);
	dead = xd_counter("dead");
	timeouts = xd_counter("timeout");
	ATF_REQUIRE_EQ(0, clock_gettime(CLOCK_UPTIME, &t0));
	held_kid(&s, &k, &a, &d);
	sv_fini(&s);
	ATF_REQUIRE_EQ(0, clock_gettime(CLOCK_UPTIME, &t1));
	/* The precondition: the death came before any deadline could. */
	ATF_REQUIRE_MSG(t1.tv_sec - t0.tv_sec < EG_DEADLINE_MAX_MS / 1000,
	    "the post and the death took %jd s", (intmax_t)(t1.tv_sec -
	    t0.tv_sec));
	ATF_REQUIRE_MSG(dqt_hook_wait(K_EXEC_HOLD, 1, DQT_WAIT_MS),
	    "the kid did not reach point 3");
	until = t1;
	until.tv_sec += EG_DEADLINE_MAX_MS / 1000 + 1;
	ATF_REQUIRE_EQ(0, clock_nanosleep(CLOCK_UPTIME, TIMER_ABSTIME, &until,
	    NULL));
	dqt_hook_release(K_EXEC_HOLD);
	check_exit(kid_finish(&k, text, sizeof(text)), 0, "the kid");
	ATF_CHECK_MSG(strcmp(text, "E5") == 0, "pending at the death: \"%s\"",
	    text);
	ATF_CHECK_EQ_MSG(dead + 1, xd_counter("dead"), "dead +%ju",
	    (uintmax_t)(xd_counter("dead") - dead));
	ATF_CHECK_EQ_MSG(timeouts, xd_counter("timeout"), "a death counted "
	    "as a timeout");
	caps_restore();
}
ATF_TC_CLEANUP(x9d_death_counted_late, tc)
{

	dqt_hooks_cleanup();
	caps_restore();
}

/* An attached kid of a queue that dies before the kid's go; its text. */
static void
dead_binding_kid(const atf_tc_t *tc, int kind, char *text, size_t len)
{
	struct kid_arg a;
	struct kid k;
	struct sv s;

	(void)tc;
	sv_init(&s, false);
	kid_arg_init(&a);
	kid_arg_step(&a, kind, "./image");
	kid_start(&k, kid_pre, kid_body, &a);
	kid_attach(s.q, &k);
	sv_fini(&s);
	kid_go(&k);
	check_exit(kid_finish(&k, text, len), 0, "the kid");
}

/*
 * X-9f (6.4, review 1 M2): the flag-independent change to an existing
 * path, run on dev's kernel too.  dev: the fexecve runs ("m").
 */
ATF_TC(x9f_fexecve_dead_binding_flag_off);
ATF_TC_HEAD(x9f_fexecve_dead_binding_flag_off, tc)
{
	atf_tc_set_md_var(tc, "descr", "X-9f (6.4): without DQ_QF_EXECDECIDE, "
	    "an attached process's fexecve after its queue died fails EIO "
	    "(dev: it runs); (+) its path exec fails EIO at the EXEC lookup, "
	    "on dev too");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(x9f_fexecve_dead_binding_flag_off, tc)
{
	char text[32];

	image(tc, "image");
	dead_binding_kid(tc, KS_FEXEC, text, sizeof(text));
	ATF_CHECK_MSG(strcmp(text, "E5") == 0, "fexecve on a dead binding: "
	    "\"%s\"", text);
	dead_binding_kid(tc, KS_EXEC, text, sizeof(text));
	ATF_CHECK_MSG(strcmp(text, "E5") == 0, "(+) path exec on a dead "
	    "binding: \"%s\"", text);
}

/*
 * X-9b (review 1 M1): the queue dies after the exec passed its binding
 * checks (the descriptor branch's, or its EXEC lookup's PASS) and before
 * the hold point, and it was the only queue with DQ_QF_EXECDECIDE, so
 * the phase is off.  The exec must still fail EIO, not run undecided.
 */
static void
x9b_one(const atf_tc_t *tc, int kind)
{
	struct kid_arg a;
	struct kid k;
	struct sv s;
	char text[32];

	ATF_REQUIRE_EQ_MSG(0u, sysctl_uint(EG_PHASES) & PH_BROKER,
	    "another queue decides execs");
	sv_init(&s, true);
	kid_arg_init(&a);
	kid_arg_step(&a, kind, "./image");
	kid_start(&k, kid_pre, kid_body, &a);
	kid_attach(s.q, &k);
	dqt_hook_arm(K_EXEC_HOLD, 1);
	kid_go(&k);
	ATF_REQUIRE_MSG(dqt_hook_wait(K_EXEC_HOLD, 1, DQT_WAIT_MS),
	    "the exec did not reach its hold point");
	/* The queue dies: the bit and the phase go. */
	sv_fini(&s);
	ATF_CHECK_EQ(0u, sysctl_uint(EG_PHASES) & PH_BROKER);
	dqt_hook_release(K_EXEC_HOLD);
	check_exit(kid_finish(&k, text, sizeof(text)), 0, "the kid");
	ATF_CHECK_MSG(strcmp(text, "E5") == 0, "%s past its binding check, "
	    "queue dead before the hold point: \"%s\" (\"m\": it ran "
	    "undecided)", kind == KS_FEXEC ? "fexecve" : "path exec", text);
	(void)tc;
}

/*
 * X-9c (review 2 R2-M1): the queue dies after the exec's binding check at
 * the hold point and before the phases are read (debug.dq.exec_hold_pause
 * point 2).  Alone, it turns the phase off; beside another flagged queue,
 * the phase stays on and only its bit is gone.  Either way the exec must
 * fail EIO, not run undecided.
 */
static void
x9c_one(int kind, bool other)
{
	struct kid_arg a;
	struct kid k;
	struct sv s, o;
	char text[32];

	ATF_REQUIRE_EQ_MSG(0u, sysctl_uint(EG_PHASES) & PH_BROKER,
	    "another queue decides execs");
	if (other)
		sv_init(&o, true);
	sv_init(&s, true);
	kid_arg_init(&a);
	kid_arg_step(&a, kind, "./image");
	kid_start(&k, kid_pre, kid_body, &a);
	kid_attach(s.q, &k);
	dqt_hook_arm(K_EXEC_HOLD, 2);
	kid_go(&k);
	ATF_REQUIRE_MSG(dqt_hook_wait(K_EXEC_HOLD, 1, DQT_WAIT_MS),
	    "the exec did not reach the phase reads");
	sv_fini(&s);
	ATF_CHECK_EQ(other ? PH_BROKER : 0u, sysctl_uint(EG_PHASES) &
	    PH_BROKER);
	dqt_hook_release(K_EXEC_HOLD);
	check_exit(kid_finish(&k, text, sizeof(text)), 0, "the kid");
	ATF_CHECK_MSG(strcmp(text, "E5") == 0, "%s, queue dead after the "
	    "binding check (%s): \"%s\" (\"m\": it ran undecided)",
	    kind == KS_FEXEC ? "fexecve" : "path exec", other ?
	    "another queue keeps the phase on" : "the phase goes off", text);
	if (other)
		sv_fini(&o);
}

ATF_TC_WITH_CLEANUP(x9c_death_after_binding_check);
ATF_TC_HEAD(x9c_death_after_binding_check, tc)
{
	atf_tc_set_md_var(tc, "descr", "X-9c (review 2 R2-M1): an attached "
	    "exec whose deciding queue dies between the hold point's "
	    "binding check and the phase reads (debug.dq.exec_hold_pause "
	    "point 2) fails EIO, whether the phase goes off (fexecve, path "
	    "exec) or stays on for another queue (fexecve)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(x9c_death_after_binding_check, tc)
{

	dqt_require_fault_knob(K_EXEC_HOLD);
	image(tc, "image");
	x9c_one(KS_FEXEC, false);
	x9c_one(KS_EXEC, false);
	x9c_one(KS_FEXEC, true);
}
ATF_TC_CLEANUP(x9c_death_after_binding_check, tc)
{

	dqt_hooks_cleanup();
}

ATF_TC_WITH_CLEANUP(x9b_death_before_hold_point);
ATF_TC_HEAD(x9b_death_before_hold_point, tc)
{
	atf_tc_set_md_var(tc, "descr", "X-9b (review 1 M1): an attached "
	    "exec (fexecve; a path exec after its EXEC lookup's PASS) whose "
	    "only deciding queue dies before its hold point "
	    "(debug.dq.exec_hold_pause) fails EIO instead of running "
	    "undecided");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(x9b_death_before_hold_point, tc)
{

	dqt_require_fault_knob(K_EXEC_HOLD);
	image(tc, "image");
	x9b_one(tc, KS_FEXEC);
	x9b_one(tc, KS_EXEC);
}
ATF_TC_CLEANUP(x9b_death_before_hold_point, tc)
{

	dqt_hooks_cleanup();
}

/*
 * X-10, X-14, X-15: with an exec guard (knob tier)
 */

struct gd {
	int		 q;
	int		 stop[2];
	pthread_t	 thr;
	pthread_mutex_t	 mtx;
	pthread_cond_t	 cv;
	bool		 running;
	pid_t		 hold;		/* its exec is left unanswered */
	bool		 held;
	uint64_t	 held_id;
	pid_t		 seen[256];
	unsigned	 nseen;
	int		 error;
};

static void *
gd_main(void *arg)
{
	struct gd *g = arg;
	struct dq_exec_event xe;
	const struct dq_event *e;
	struct pollfd pfd[2];
	const void *body;
	size_t bodylen;
	ssize_t n;
	char *buf;
	bool answer;

	buf = malloc(1024 * 1024);
	if (buf == NULL)
		return (NULL);
	for (;;) {
		pfd[0].fd = g->q;
		pfd[0].events = POLLIN;
		pfd[1].fd = g->stop[0];
		pfd[1].events = POLLIN;
		if (poll(pfd, 2, INFTIM) == -1) {
			if (errno == EINTR)
				continue;
			break;
		}
		if (pfd[1].revents != 0)
			break;
		n = read(g->q, buf, 1024 * 1024);
		if (n == -1) {
			if (errno == EINTR || errno == EAGAIN)
				continue;
			pthread_mutex_lock(&g->mtx);
			g->error = errno;
			pthread_cond_broadcast(&g->cv);
			pthread_mutex_unlock(&g->mtx);
			break;
		}
		for (e = dq_event_first(buf, (size_t)n); e != NULL;
		    e = dq_event_next(buf, (size_t)n, e)) {
			if (e->de_op != DQ_OP_EXEC_DECIDE)
				continue;
			body = dq_event_body(e, &bodylen);
			memset(&xe, 0, sizeof(xe));
			memcpy(&xe, body, MIN(bodylen, sizeof(xe)));
			pthread_mutex_lock(&g->mtx);
			if (g->nseen < nitems(g->seen))
				g->seen[g->nseen++] = xe.dxe_pid;
			answer = true;
			if (g->hold != 0 && xe.dxe_pid == g->hold &&
			    !g->held) {
				g->held = true;
				g->held_id = e->de_id;
				answer = false;
			}
			pthread_cond_broadcast(&g->cv);
			pthread_mutex_unlock(&g->mtx);
			if (answer)
				(void)sv_answer(g->q, e->de_id, 0);
		}
	}
	free(buf);
	return (NULL);
}

static void
gd_start(struct gd *g)
{
	struct dq_execguard_bind b;

	memset(g, 0, sizeof(*g));
	g->q = dqt_open_queue();
	memset(&b, 0, sizeof(b));
	b.dgb_version = DQ_API_VERSION;
	ATF_REQUIRE_MSG(ioctl(g->q, DQ_IOC_EXECGUARD_BIND, &b) == 0,
	    "EXECGUARD_BIND: %s", strerror(errno));
	ATF_REQUIRE_EQ(0, pipe2(g->stop, O_CLOEXEC));
	ATF_REQUIRE_EQ(0, pthread_mutex_init(&g->mtx, NULL));
	ATF_REQUIRE_EQ(0, pthread_cond_init(&g->cv, NULL));
	ATF_REQUIRE_EQ(0, pthread_create(&g->thr, NULL, gd_main, g));
	g->running = true;
}

static void
gd_stop(struct gd *g)
{

	if (!g->running)
		return;
	ATF_REQUIRE_EQ(1, write(g->stop[1], "x", 1));
	ATF_REQUIRE_EQ(0, pthread_join(g->thr, NULL));
	g->running = false;
	(void)close(g->stop[0]);
	(void)close(g->stop[1]);
	(void)close(g->q);
	g->q = -1;
}

static bool
gd_saw(struct gd *g, pid_t pid)
{
	unsigned i;
	bool found;

	found = false;
	pthread_mutex_lock(&g->mtx);
	for (i = 0; i < g->nseen; i++)
		found |= g->seen[i] == pid;
	ATF_REQUIRE_EQ_MSG(0, g->error, "guard reader: %s",
	    strerror(g->error));
	pthread_mutex_unlock(&g->mtx);
	return (found);
}

/* The guard leaves pid's exec unanswered (gd_held waits for it). */
static void
gd_hold(struct gd *g, pid_t pid)
{

	pthread_mutex_lock(&g->mtx);
	g->hold = pid;
	g->held = false;
	pthread_mutex_unlock(&g->mtx);
}

static uint64_t
gd_held(struct gd *g)
{
	uint64_t id;

	pthread_mutex_lock(&g->mtx);
	while (!g->held && g->error == 0)
		pthread_cond_wait(&g->cv, &g->mtx);
	id = g->held_id;
	ATF_REQUIRE_EQ_MSG(0, g->error, "guard reader: %s",
	    strerror(g->error));
	pthread_mutex_unlock(&g->mtx);
	return (id);
}

/*
 * An unattached grandchild of the case (reaped through it) that execs
 * ./image at the go byte; its pid, its go pipe and its output.
 */
struct ut {
	pid_t	pid;
	int	go, out;
};

static void
ut_start(struct ut *t)
{
	int go[2], out[2], pidp[2];
	pid_t mid, pid;
	char c;

	if (procctl(P_PID, getpid(), PROC_REAP_ACQUIRE, NULL) != 0 &&
	    errno != EBUSY)
		atf_tc_fail("PROC_REAP_ACQUIRE: %s", strerror(errno));
	ATF_REQUIRE_EQ(0, pipe(go));
	ATF_REQUIRE_EQ(0, pipe(out));
	ATF_REQUIRE_EQ(0, pipe(pidp));
	mid = fork();
	ATF_REQUIRE(mid != -1);
	if (mid == 0) {
		pid = fork();
		if (pid == -1)
			_exit(125);
		if (pid != 0) {
			(void)write(pidp[1], &pid, sizeof(pid));
			_exit(0);
		}
		(void)close(go[1]);
		(void)close(out[0]);
		(void)close(pidp[0]);
		(void)close(pidp[1]);
		if (read(go[0], &c, 1) != 1)
			_exit(125);
		kid_exec_path("./image", out[1]);
		say_errno(out[1], errno);
		_exit(0);
	}
	(void)close(go[0]);
	(void)close(out[1]);
	(void)close(pidp[1]);
	ATF_REQUIRE_EQ(sizeof(t->pid), dqt_read_full(pidp[0], &t->pid,
	    sizeof(t->pid)));
	(void)close(pidp[0]);
	ATF_REQUIRE_EQ(mid, waitpid(mid, NULL, 0));
	t->go = go[1];
	t->out = out[0];
}

static void
ut_go(struct ut *t)
{

	ATF_REQUIRE_EQ(1, write(t->go, "g", 1));
	(void)close(t->go);
	t->go = -1;
}

static void
ut_finish(struct ut *t, char *text, size_t len)
{
	int status;

	read_text(t->out, text, len);
	(void)close(t->out);
	ATF_REQUIRE_EQ(t->pid, waitpid(t->pid, &status, 0));
}

/*
 * X-9c (d) (review 3 R3-L1): the third way an exec observes its
 * supervisor's death.  With an armed guard exec_hold_nactive stays above 0
 * when the only flagged queue dies, so the exec enters the phase loop and
 * finds the broker slot's active flag false; it must still see CLOSING at
 * the dead-binding check and fail EIO.  Knob tier (a guard and point 2).
 */
ATF_TC_WITH_CLEANUP(x9c_d_death_guard_armed);
ATF_TC_HEAD(x9c_d_death_guard_armed, tc)
{
	atf_tc_set_md_var(tc, "descr", "X-9c (d) (review 3 R3-L1): with an "
	    "armed guard keeping exec_hold_nactive above 0, an attached "
	    "fexecve whose only deciding queue dies between the hold point's "
	    "entry and the phase reads (debug.dq.exec_hold_pause point 2) "
	    "finds the supervisor slot inactive and fails EIO");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(x9c_d_death_guard_armed, tc)
{
	struct kid_arg a;
	struct kid k;
	struct gd g;
	struct sv s;
	char text[32];

	require_knob_tier();
	dqt_require_fault_knob(K_EXEC_HOLD);
	image(tc, "image");
	ATF_REQUIRE_EQ_MSG(0u, sysctl_uint(EG_PHASES) & PH_BROKER,
	    "another queue decides execs");
	gd_start(&g);
	sv_init(&s, true);
	kid_arg_init(&a);
	kid_arg_step(&a, KS_FEXEC, "./image");
	kid_start(&k, kid_pre, kid_body, &a);
	kid_attach(s.q, &k);
	dqt_hook_arm(K_EXEC_HOLD, 2);
	kid_go(&k);
	ATF_REQUIRE_MSG(dqt_hook_wait(K_EXEC_HOLD, 1, DQT_WAIT_MS),
	    "the exec did not reach the phase reads");
	sv_fini(&s);
	/* The guard keeps the hold on; the supervisor's slot is off. */
	ATF_CHECK_EQ(PH_GUARD, sysctl_uint(EG_PHASES) & (PH_GUARD |
	    PH_BROKER));
	dqt_hook_release(K_EXEC_HOLD);
	check_exit(kid_finish(&k, text, sizeof(text)), 0, "the kid");
	ATF_CHECK_MSG(strcmp(text, "E5") == 0, "fexecve, queue dead after the "
	    "binding check, guard armed: \"%s\" (\"m\": it ran undecided)",
	    text);
	ATF_CHECK_MSG(!gd_saw(&g, k.pid), "the guard decided an attached "
	    "exec");
	gd_stop(&g);
}
ATF_TC_CLEANUP(x9c_d_death_guard_armed, tc)
{

	dqt_hooks_cleanup();
}

/*
 * X-9e (closeout review 1 L4): X-9d for the guard.  An unattached exec's
 * decision is pending at the guard; the guard dies well before the
 * deadline; the exec, woken with EIO, is parked (debug.dq.exec_hold_pause
 * point 4) until the deadline has passed, then let go.  It runs (the guard
 * fails open) and is counted "guard gone" (kern.dq.exec.dead +1), not
 * timeout.  The deadline arithmetic is X-9d's.  Point 4 parks the first
 * guard decision that ends without an answer: the case checks that it is
 * its own exec there.
 */
#define	GX_COUNTER(name)	sysctl_u64("kern.dq.exec." name)

ATF_TC_WITH_CLEANUP(x9e_guard_death_counted_late);
ATF_TC_HEAD(x9e_guard_death_counted_late, tc)
{
	atf_tc_set_md_var(tc, "descr", "X-9e (L4): a guard decision whose "
	    "guard dies before the deadline is counted dead (guard gone), not "
	    "timeout, though the exec'ing thread counts it after the deadline "
	    "(debug.dq.exec_hold_pause point 4); the exec runs");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(x9e_guard_death_counted_late, tc)
{
	struct timespec t0, t1, until;
	struct ut u;
	struct gd g;
	char text[32];
	uint64_t dead, timeouts;

	require_knob_tier();
	dqt_require_fault_knob(K_EXEC_HOLD);
	image(tc, "image");
	caps_save();
	ATF_REQUIRE_EQ_MSG(0u, sysctl_uint(EG_PHASES) & PH_GUARD,
	    "another guard is bound");
	sysctl_set_int(EG_DEADLINE, EG_DEADLINE_MAX_MS);
	ut_start(&u);
	gd_start(&g);
	gd_hold(&g, u.pid);
	dqt_hook_arm(K_EXEC_HOLD, 4);
	dead = GX_COUNTER("dead");
	timeouts = GX_COUNTER("timeout");
	ATF_REQUIRE_EQ(0, clock_gettime(CLOCK_UPTIME, &t0));
	ut_go(&u);
	(void)gd_held(&g);
	/* The last close: the guard queue dies, its decision fails EIO. */
	gd_stop(&g);
	ATF_REQUIRE_EQ(0, clock_gettime(CLOCK_UPTIME, &t1));
	ATF_REQUIRE_MSG(t1.tv_sec - t0.tv_sec < EG_DEADLINE_MAX_MS / 1000,
	    "the post and the death took %jd s", (intmax_t)(t1.tv_sec -
	    t0.tv_sec));
	ATF_REQUIRE_MSG(dqt_hook_wait(K_EXEC_HOLD, 1, DQT_WAIT_MS),
	    "the exec did not reach point 4");
	ATF_REQUIRE_MSG(dqt_wait_wmesg(u.pid, "dqfieh", DQT_WAIT_MS),
	    "another exec took point 4");
	until = t1;
	until.tv_sec += EG_DEADLINE_MAX_MS / 1000 + 1;
	ATF_REQUIRE_EQ(0, clock_nanosleep(CLOCK_UPTIME, TIMER_ABSTIME, &until,
	    NULL));
	dqt_hook_release(K_EXEC_HOLD);
	ut_finish(&u, text, sizeof(text));
	ATF_CHECK_MSG(strcmp(text, "m") == 0, "guard gone, fail open: \"%s\"",
	    text);
	ATF_CHECK_EQ_MSG(dead + 1, GX_COUNTER("dead"), "dead +%ju",
	    (uintmax_t)(GX_COUNTER("dead") - dead));
	ATF_CHECK_EQ_MSG(timeouts, GX_COUNTER("timeout"), "a guard's death "
	    "counted as a timeout");
	caps_restore();
}
ATF_TC_CLEANUP(x9e_guard_death_counted_late, tc)
{

	dqt_hooks_cleanup();
	caps_restore();
}

ATF_TC_WITH_CLEANUP(x10_x14_two_phases);
ATF_TC_HEAD(x10_x14_two_phases, tc)
{
	atf_tc_set_md_var(tc, "descr", "X-10, X-14: with an armed guard and a "
	    "queue with DQ_QF_EXECDECIDE both active, an unattached exec is "
	    "reserved for and decided by the guard only, an attached exec of "
	    "the flagged queue by its supervisor only; with the caps full, an "
	    "attached exec of an unflagged queue reserves nothing and runs");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(x10_x14_two_phases, tc)
{
	struct ut u1, u2;
	struct kid_arg a;
	struct kid k;
	struct gd g;
	struct sv s, s0;
	char text[32];
	uint64_t id, r0;

	require_knob_tier();
	image(tc, "image");
	caps_save();
	ut_start(&u1);
	ut_start(&u2);
	sv_init(&s, true);
	sv_init(&s0, false);
	gd_start(&g);
	ATF_CHECK_EQ(PH_GUARD | PH_BROKER, sysctl_uint(EG_PHASES) &
	    (PH_GUARD | PH_BROKER));
	/* An unattached exec: the guard's only, reserved once. */
	r0 = sysctl_u64(EG_RESERVED);
	ut_go(&u1);
	ut_finish(&u1, text, sizeof(text));
	ATF_CHECK_MSG(strcmp(text, "m") == 0, "(m) unattached: \"%s\"", text);
	ATF_CHECK_MSG(gd_saw(&g, u1.pid), "the guard did not decide the "
	    "unattached exec");
	ATF_CHECK_EQ(0, sv_count(&s, DQ_OP_EXEC_DECIDE, u1.pid));
	/*
	 * With an armed guard every unattached exec on the guest reserves
	 * (a daemon's on the stack tier, say), so the host-wide counter
	 * moved by at least this exec's one; who decided each exec is the
	 * exact check.
	 */
	ATF_CHECK(sysctl_u64(EG_RESERVED) >= r0 + 1);
	/* An attached exec of the flagged queue: its supervisor's only. */
	r0 = sysctl_u64(EG_RESERVED);
	kid_arg_init(&a);
	kid_arg_step(&a, KS_EXEC, "./image");
	kid_run(s.q, &k, NULL, kid_body, &a);
	check_exit(kid_finish(&k, text, sizeof(text)), 0, "the kid");
	ATF_CHECK_MSG(strcmp(text, "m") == 0, "(m) attached: \"%s\"", text);
	ATF_CHECK_EQ(1, sv_count(&s, DQ_OP_EXEC_DECIDE, k.pid));
	ATF_CHECK_MSG(!gd_saw(&g, k.pid), "the guard decided the attached "
	    "exec");
	ATF_CHECK(sysctl_u64(EG_RESERVED) >= r0 + 1);
	/* The caps full: u2 holds the only room. */
	sysctl_set_int(EG_HOLD_MAX, 1);
	sysctl_set_int(EG_DEADLINE, EG_DEADLINE_MAX_MS);
	gd_hold(&g, u2.pid);
	ut_go(&u2);
	id = gd_held(&g);
	sysctl_set_int(EG_DEADLINE, EG_DEADLINE_MIN_MS);
	r0 = sysctl_u64(EG_RESERVED);
	kid_arg_init(&a);
	kid_arg_step(&a, KS_EXEC, "./image");
	kid_run(s0.q, &k, NULL, kid_body, &a);
	check_exit(kid_finish(&k, text, sizeof(text)), 0, "the kid");
	ATF_CHECK_MSG(strcmp(text, "m") == 0, "unflagged, caps full: \"%s\"",
	    text);
	ATF_CHECK_EQ(r0, sysctl_u64(EG_RESERVED));
	ATF_CHECK_MSG(!gd_saw(&g, k.pid), "the guard decided an attached "
	    "exec");
	ATF_CHECK_EQ(0, sv_answer(g.q, id, 0));
	ut_finish(&u2, text, sizeof(text));
	ATF_CHECK_MSG(strcmp(text, "m") == 0, "(+) the held exec: \"%s\"",
	    text);
	caps_restore();
	gd_stop(&g);
	sv_fini(&s0);
	sv_fini(&s);
}
ATF_TC_CLEANUP(x10_x14_two_phases, tc)
{

	caps_restore();
}

ATF_TC(x15_guard_queue_refuses);
ATF_TC_HEAD(x15_guard_queue_refuses, tc)
{
	atf_tc_set_md_var(tc, "descr", "X-15: a queue with DQ_QF_EXECDECIDE "
	    "may not be bound as the exec guard's (EBUSY; + bound once "
	    "cleared), and the guard queue may not set it (EINVAL)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(x15_guard_queue_refuses, tc)
{
	struct dq_execguard_bind b;
	uint32_t old;
	int q;

	require_knob_tier();
	ATF_REQUIRE_EQ_MSG(0u, sysctl_uint("kern.dq.execguard.bound"),
	    "a guard is bound already");
	q = dqt_open_queue();
	ATF_REQUIRE_EQ(0, qflags(q, DQ_QF_EXECDECIDE, 0, NULL));
	memset(&b, 0, sizeof(b));
	b.dgb_version = DQ_API_VERSION;
	ATF_CHECK_ERRNO(EBUSY, ioctl(q, DQ_IOC_EXECGUARD_BIND, &b) == -1);
	ATF_CHECK_EQ(0u, sysctl_uint("kern.dq.execguard.bound"));
	ATF_REQUIRE_EQ(0, qflags(q, 0, DQ_QF_EXECDECIDE, NULL));
	ATF_REQUIRE_MSG(ioctl(q, DQ_IOC_EXECGUARD_BIND, &b) == 0,
	    "(+) EXECGUARD_BIND: %s", strerror(errno));
	ATF_CHECK_EQ(EINVAL, qflags(q, DQ_QF_EXECDECIDE, 0, NULL));
	ATF_CHECK_EQ(0, qflags(q, 0, 0, &old));
	ATF_CHECK_EQ(0u, old & DQ_QF_EXECDECIDE);
	ATF_CHECK_EQ(0u, sysctl_uint(EG_PHASES) & PH_BROKER);
	(void)close(q);
}

/*
 * X-12
 */

ATF_TC(x12_jail_entrant);
ATF_TC_HEAD(x12_jail_entrant, tc)
{
	atf_tc_set_md_var(tc, "descr", "X-12: a process that enters a jail "
	    "bound to a queue with DQ_QF_EXECDECIDE has its execs decided by "
	    "that queue (ATTACHED, the jail named as the owner sees it)");
	atf_tc_set_md_var(tc, "require.user", "root");
}

static void
x12_body(void *arg, int out)
{
	int *jid = arg;

	if (jail_attach(*jid) != 0) {
		say_errno(out, errno);
		_exit(0);
	}
	kid_exec_path("/tmp/xk1_x12_image", out);
	say_errno(out, errno);
}

ATF_TC_BODY(x12_jail_entrant, tc)
{
	struct dq_jail_bind jb;
	struct iovec iov[8];
	struct sv_rec d;
	struct kid k;
	struct sv s;
	char text[32];
	int jd, jid;

	dqt_copy_helper(tc, HELPER, "/tmp/xk1_x12_image");
	sv_init(&s, true);
	jd = -1;
	iov[0].iov_base = __DECONST(char *, "path");
	iov[0].iov_len = sizeof("path");
	iov[1].iov_base = __DECONST(char *, "/");
	iov[1].iov_len = sizeof("/");
	iov[2].iov_base = __DECONST(char *, "name");
	iov[2].iov_len = sizeof("name");
	iov[3].iov_base = __DECONST(char *, "xk1x12");
	iov[3].iov_len = sizeof("xk1x12");
	iov[4].iov_base = __DECONST(char *, "persist");
	iov[4].iov_len = sizeof("persist");
	iov[5].iov_base = NULL;
	iov[5].iov_len = 0;
	iov[6].iov_base = __DECONST(char *, "desc");
	iov[6].iov_len = sizeof("desc");
	iov[7].iov_base = &jd;
	iov[7].iov_len = sizeof(jd);
	jid = jail_set(iov, 8, JAIL_CREATE | JAIL_GET_DESC);
	ATF_REQUIRE_MSG(jid > 0, "jail_set: %s", strerror(errno));
	memset(&jb, 0, sizeof(jb));
	jb.djb_version = DQ_API_VERSION;
	jb.djb_jailfd = jd;
	jb.djb_rootfd = -1;
	ATF_REQUIRE_MSG(ioctl(s.q, DQ_IOC_JAIL_BIND, &jb) == 0,
	    "DQ_IOC_JAIL_BIND: %s", strerror(errno));
	/* Unattached until it enters the jail. */
	kid_start(&k, NULL, x12_body, &jid);
	kid_go(&k);
	check_exit(kid_finish(&k, text, sizeof(text)), 0, "the entrant");
	ATF_CHECK_MSG(strcmp(text, "m") == 0, "(m) \"%s\"", text);
	ATF_REQUIRE_EQ(1, sv_count(&s, DQ_OP_EXEC_DECIDE, k.pid));
	sv_wait_decide(&s, k.pid, 1, &d);
	ATF_CHECK_MSG((d.cflags & DQ_CALLER_F_ATTACHED) != 0, "caller flags "
	    "%#x", d.cflags);
	ATF_CHECK_EQ(jid, d.jid);
	ATF_CHECK_STREQ("xk1x12", d.jail);
	(void)jail_remove(jid);
	(void)close(jd);
	(void)unlink("/tmp/xk1_x12_image");
	sv_fini(&s);
}

/*
 * X-13 (vfork)
 */

ATF_TC(x13_vfork);
ATF_TC_HEAD(x13_vfork, tc)
{
	atf_tc_set_md_var(tc, "descr", "X-13: an attached vfork child's exec "
	    "is decided while its parent waits: the parent writes nothing "
	    "until the decision is answered");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(x13_vfork, tc)
{
	struct sv_rec d;
	struct kid_arg a;
	struct pollfd pfd;
	struct kid k;
	struct sv s;
	char text[32];

	image(tc, "image");
	sv_init(&s, true);
	sv_hold(&s, true, 0);
	kid_arg_init(&a);
	kid_arg_step(&a, KS_VFORK, "./image");
	kid_run(s.q, &k, NULL, kid_body, &a);
	sv_wait_decide(&s, 0, 1, &d);
	ATF_CHECK_MSG(d.pid != k.pid, "decided as the parent");
	/* The parent is in P_PPWAIT: nothing written yet. */
	pfd.fd = k.out;
	pfd.events = POLLIN;
	ATF_CHECK_EQ_MSG(0, poll(&pfd, 1, 0), "the vfork parent ran during "
	    "its child's decision");
	ATF_CHECK_EQ(0, sv_answer(s.q, d.id, 0));
	check_exit(kid_finish(&k, text, sizeof(text)), 0, "the kid");
	ATF_CHECK_MSG(strchr(text, 'P') != NULL && strchr(text, 'm') != NULL,
	    "(m) \"%s\"", text);
	sv_fini(&s);
}

/*
 * X-16, X-16b, X-22: the flag's references
 */

struct flip {
	int		 q;
	int		 n;		/* iterations, or 0 until stop */
	volatile bool	*stop;
	int		 error;
	uint32_t	 how;		/* 1: set then clear; 2: set; 3: clear */
};

static void *
flip_main(void *arg)
{
	struct flip *f = arg;
	int i;

	for (i = 0; f->n == 0 ? !*f->stop : i < f->n; i++) {
		if (f->how != 3 &&
		    (f->error = qflags(f->q, DQ_QF_EXECDECIDE, 0, NULL)) != 0)
			break;
		if (f->how != 2 &&
		    (f->error = qflags(f->q, 0, DQ_QF_EXECDECIDE, NULL)) != 0)
			break;
	}
	return (NULL);
}

#define	X16_EXECS	40

ATF_TC(x16_flag_churn_across_queues);
ATF_TC_HEAD(x16_flag_churn_across_queues, tc)
{
	atf_tc_set_md_var(tc, "descr", "X-16: while two queues set and clear "
	    "DQ_QF_EXECDECIDE in a tight loop, every exec of a third flagged "
	    "queue's program is decided (posted equals the exec count); "
	    "afterwards the phase is off");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(x16_flag_churn_across_queues, tc)
{
	struct flip f[2];
	pthread_t t[2];
	volatile bool stop;
	struct kid_arg a;
	struct kid k;
	struct sv s;
	char text[X16_EXECS + 8];
	uint64_t posted;
	int i;

	image(tc, "image");
	stop = false;
	for (i = 0; i < 2; i++) {
		f[i].q = dqt_open_queue();
		f[i].n = 0;
		f[i].stop = &stop;
		f[i].error = 0;
		f[i].how = 1;
		ATF_REQUIRE_EQ(0, pthread_create(&t[i], NULL, flip_main,
		    &f[i]));
	}
	sv_init(&s, true);
	posted = xd_counter("posted");
	kid_arg_init(&a);
	kid_arg_step(&a, KS_FORKS, "./image");
	a.forks = X16_EXECS;
	kid_run(s.q, &k, NULL, kid_body, &a);
	check_exit(kid_finish(&k, text, sizeof(text)), 0, "the kid");
	stop = true;
	for (i = 0; i < 2; i++) {
		ATF_REQUIRE_EQ(0, pthread_join(t[i], NULL));
		ATF_CHECK_EQ_MSG(0, f[i].error, "flipper %d: %s", i,
		    strerror(f[i].error));
		(void)close(f[i].q);
	}
	ATF_CHECK_EQ_MSG((size_t)X16_EXECS, strlen(text), "(m) \"%s\"", text);
	ATF_CHECK_EQ(X16_EXECS, sv_count(&s, DQ_OP_EXEC_DECIDE, 0));
	ATF_CHECK_EQ(posted + X16_EXECS, xd_counter("posted"));
	sv_fini(&s);
	ATF_CHECK_EQ(0u, sysctl_uint(EG_PHASES) & PH_BROKER);
}

struct setter {
	int		 q;
	uint32_t	 set, clear;
	int		 error;
};

static void *
setter_main(void *arg)
{
	struct setter *st = arg;

	st->error = qflags(st->q, st->set, st->clear, NULL);
	return (NULL);
}

#define	X16B_ITERS	2000

ATF_TC_WITH_CLEANUP(x16b_same_queue_threads);
ATF_TC_HEAD(x16b_same_queue_threads, tc)
{
	atf_tc_set_md_var(tc, "descr", "X-16b: two owner threads of one queue "
	    "set and clear DQ_QF_EXECDECIDE concurrently; after a final set "
	    "the phase is on and an exec is decided, after a final clear it "
	    "is off (no reference leaked); and the interleaving set's "
	    "reference, a clear's section, the set's section (parked at "
	    "debug.dq.execdecide_set_pause) ends with the bit set");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(x16b_same_queue_threads, tc)
{
	struct setter st;
	struct flip f[2];
	pthread_t t[2];
	struct kid_arg a;
	struct kid k;
	struct sv s;
	char text[32];
	uint32_t old;
	int i;

	dqt_require_fault_knob(K_EXECDECIDE_SET);
	image(tc, "image");
	sv_init(&s, false);
	/* Concurrent churn on one queue. */
	for (i = 0; i < 2; i++) {
		f[i].q = s.q;
		f[i].n = X16B_ITERS;
		f[i].stop = NULL;
		f[i].error = 0;
		f[i].how = 1;
		ATF_REQUIRE_EQ(0, pthread_create(&t[i], NULL, flip_main,
		    &f[i]));
	}
	for (i = 0; i < 2; i++) {
		ATF_REQUIRE_EQ(0, pthread_join(t[i], NULL));
		ATF_CHECK_EQ(0, f[i].error);
	}
	ATF_CHECK_EQ(0u, sysctl_uint(EG_PHASES) & PH_BROKER);
	ATF_REQUIRE_EQ(0, qflags(s.q, DQ_QF_EXECDECIDE, 0, NULL));
	ATF_CHECK_EQ(PH_BROKER, sysctl_uint(EG_PHASES) & PH_BROKER);
	kid_arg_init(&a);
	kid_arg_step(&a, KS_EXEC, "./image");
	kid_run(s.q, &k, NULL, kid_body, &a);
	check_exit(kid_finish(&k, text, sizeof(text)), 0, "the kid");
	ATF_CHECK_MSG(strcmp(text, "m") == 0, "(m) \"%s\"", text);
	ATF_CHECK_EQ(1, sv_count(&s, DQ_OP_EXEC_DECIDE, k.pid));
	ATF_REQUIRE_EQ(0, qflags(s.q, 0, DQ_QF_EXECDECIDE, NULL));
	ATF_CHECK_EQ(0u, sysctl_uint(EG_PHASES) & PH_BROKER);

	/* A: reference; B: clear section; A: set section. */
	dqt_hook_arm(K_EXECDECIDE_SET, 1);
	st.q = s.q;
	st.set = DQ_QF_EXECDECIDE;
	st.clear = 0;
	st.error = -1;
	ATF_REQUIRE_EQ(0, pthread_create(&t[0], NULL, setter_main, &st));
	ATF_REQUIRE_MSG(dqt_hook_wait(K_EXECDECIDE_SET, 1, DQT_WAIT_MS),
	    "the set did not park");
	ATF_CHECK_EQ(PH_BROKER, sysctl_uint(EG_PHASES) & PH_BROKER);
	ATF_CHECK_EQ(0, qflags(s.q, 0, DQ_QF_EXECDECIDE, &old));
	ATF_CHECK_EQ(0u, old & DQ_QF_EXECDECIDE);
	dqt_hook_release(K_EXECDECIDE_SET);
	ATF_REQUIRE_EQ(0, pthread_join(t[0], NULL));
	ATF_CHECK_EQ(0, st.error);
	ATF_CHECK_EQ(PH_BROKER, sysctl_uint(EG_PHASES) & PH_BROKER);
	kid_arg_init(&a);
	kid_arg_step(&a, KS_EXEC, "./image");
	kid_run(s.q, &k, NULL, kid_body, &a);
	check_exit(kid_finish(&k, text, sizeof(text)), 0, "the kid");
	ATF_CHECK_EQ(1, sv_count(&s, DQ_OP_EXEC_DECIDE, k.pid));
	ATF_REQUIRE_EQ(0, qflags(s.q, 0, DQ_QF_EXECDECIDE, &old));
	ATF_CHECK_EQ((uint32_t)DQ_QF_EXECDECIDE, old & DQ_QF_EXECDECIDE);
	ATF_CHECK_EQ(0u, sysctl_uint(EG_PHASES) & PH_BROKER);
	sv_fini(&s);
}
ATF_TC_CLEANUP(x16b_same_queue_threads, tc)
{

	dqt_hooks_cleanup();
}

ATF_TC_WITH_CLEANUP(x22_set_racing_die);
ATF_TC_HEAD(x22_set_racing_die, tc)
{
	atf_tc_set_md_var(tc, "descr", "X-22: a set of DQ_QF_EXECDECIDE parked "
	    "between its reference and its section while the queue dies "
	    "(debug.dq.queue_die) returns ENXIO and leaves the phase off");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(x22_set_racing_die, tc)
{
	struct dq_stats2 st2;
	struct setter st;
	pthread_t t;
	uint64_t id;
	int q;

	dqt_require_fault_knob(K_EXECDECIDE_SET);
	dqt_require_fault_knob(K_QUEUE_DIE);
	q = dqt_open_queue();
	memset(&st2, 0, sizeof(st2));
	st2.ds2_size = sizeof(st2);
	ATF_REQUIRE_EQ(0, ioctl(q, DQ_IOC_GET_STATS2, &st2));
	id = st2.ds2_queue_id;
	dqt_hook_arm(K_EXECDECIDE_SET, 1);
	st.q = q;
	st.set = DQ_QF_EXECDECIDE;
	st.clear = 0;
	st.error = -1;
	ATF_REQUIRE_EQ(0, pthread_create(&t, NULL, setter_main, &st));
	ATF_REQUIRE_MSG(dqt_hook_wait(K_EXECDECIDE_SET, 1, DQT_WAIT_MS),
	    "the set did not park");
	ATF_REQUIRE_MSG(sysctlbyname(K_QUEUE_DIE, NULL, NULL, &id,
	    sizeof(id)) == 0, "%s: %s", K_QUEUE_DIE, strerror(errno));
	dqt_hook_release(K_EXECDECIDE_SET);
	ATF_REQUIRE_EQ(0, pthread_join(t, NULL));
	ATF_CHECK_EQ_MSG(ENXIO, st.error, "the set: %s", strerror(st.error));
	ATF_CHECK_EQ(0u, sysctl_uint(EG_PHASES) & PH_BROKER);
	/* (+) the queue is dead for its owner too. */
	ATF_CHECK_EQ(ENXIO, qflags(q, 0, 0, NULL));
	(void)close(q);
}
ATF_TC_CLEANUP(x22_set_racing_die, tc)
{

	dqt_hooks_cleanup();
}

/*
 * X-17
 */

ATF_TC(x17_reserved_only_for_wanted);
ATF_TC_HEAD(x17_reserved_only_for_wanted, tc)
{
	atf_tc_set_md_var(tc, "descr", "X-17: with only a flagged queue (no "
	    "guard), an unattached exec reserves nothing "
	    "(security.execguard.reserved +0) and an attached exec of the "
	    "flagged queue reserves once (+1); both ran (dq_dtrace_test "
	    "counts execguard:::admit-reserve for this case)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(x17_reserved_only_for_wanted, tc)
{
	struct kid_arg a;
	struct kid k;
	struct sv s;
	char text[32];
	uint64_t r0;

	image(tc, "image");
	ATF_REQUIRE_EQ_MSG(0u, sysctl_uint(EG_PHASES) & PH_GUARD,
	    "an exec guard is bound");
	sv_init(&s, true);
	r0 = sysctl_u64(EG_RESERVED);
	unattached_exec(text, sizeof(text));
	ATF_CHECK_MSG(strcmp(text, "m") == 0, "(m) unattached: \"%s\"", text);
	ATF_CHECK_EQ_MSG(r0, sysctl_u64(EG_RESERVED), "the unattached exec "
	    "reserved");
	kid_arg_init(&a);
	kid_arg_step(&a, KS_EXEC, "./image");
	kid_run(s.q, &k, NULL, kid_body, &a);
	check_exit(kid_finish(&k, text, sizeof(text)), 0, "the kid");
	ATF_CHECK_MSG(strcmp(text, "m") == 0, "(m) attached: \"%s\"", text);
	ATF_CHECK_EQ_MSG(r0 + 1, sysctl_u64(EG_RESERVED), "(+) the attached "
	    "exec");
	ATF_CHECK_EQ(1, sv_count(&s, DQ_OP_EXEC_DECIDE, k.pid));
	sv_fini(&s);
}

/*
 * X-20
 */

ATF_TC_WITH_CLEANUP(x20_owner_exit_parked);
ATF_TC_HEAD(x20_owner_exit_parked, tc)
{
	atf_tc_set_md_var(tc, "descr", "X-20: a decision parked between its "
	    "reference to the owner's pwddesc and PWDDESC_XLOCK "
	    "(debug.dq.owner_pwd_pause) while the owner exits completes: the "
	    "exec fails EIO, nothing panics, and the references dq holds on "
	    "owners' pwddescs (debug.dq.owner_pwd_refs) return to their "
	    "baseline (review 1 L3)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(x20_owner_exit_parked, tc)
{
	struct kid_arg a;
	int go[2], die[2], out[2], rep[2], ready[2], q, kpd, status;
	char text[32], b;
	uint64_t refs;
	pid_t o, kp;

	dqt_require_fault_knob(K_OWNER_PWD);
	dqt_require_fault_knob(K_OWNER_PWD_REFS);
	/* Exclusive program: no other queue opens or dies meanwhile. */
	refs = dqt_counter(K_OWNER_PWD_REFS);
	image(tc, "image");
	ATF_REQUIRE_EQ(0, pipe(go));
	ATF_REQUIRE_EQ(0, pipe(die));
	ATF_REQUIRE_EQ(0, pipe(out));
	ATF_REQUIRE_EQ(0, pipe(rep));
	ATF_REQUIRE_EQ(0, pipe(ready));
	kid_arg_init(&a);
	kid_arg_step(&a, KS_FEXEC, "./image");
	o = fork();
	ATF_REQUIRE(o != -1);
	if (o == 0) {
		/* O: owner of the queue; K: its attached child. */
		(void)close(die[1]);
		(void)close(rep[0]);
		(void)close(out[0]);
		q = dq_open();
		if (q == -1 || qflags(q, DQ_QF_EXECDECIDE, 0, NULL) != 0)
			_exit(100);
		kp = pdfork(&kpd, PD_DAEMON);
		if (kp == -1)
			_exit(101);
		if (kp == 0) {
			(void)close(go[1]);
			/*
			 * The image is opened before the attach: once
			 * attached, the open would be posted to a queue
			 * nobody reads.
			 */
			kid_pre(&a, out[1]);
			if (write(ready[1], "r", 1) != 1 ||
			    read(go[0], &b, 1) != 1)
				_exit(DQT_EXIT_NOGO);
			kid_body(&a, out[1]);
			_exit(0);
		}
		if (read(ready[0], &b, 1) != 1 || dq_attach(q, kpd) != 0)
			_exit(102);
		if (write(rep[1], &kp, sizeof(kp)) != sizeof(kp))
			_exit(103);
		/* Exit at the case's word: the queue dies here. */
		(void)read(die[0], &b, 1);
		_exit(0);
	}
	(void)close(go[0]);
	(void)close(die[0]);
	(void)close(rep[1]);
	(void)close(out[1]);
	ATF_REQUIRE_EQ(sizeof(kp), dqt_read_full(rep[0], &kp, sizeof(kp)));
	dqt_hook_arm(K_OWNER_PWD, 1);
	ATF_REQUIRE_EQ(1, write(go[1], "g", 1));
	if (!dqt_hook_wait(K_OWNER_PWD, 1, DQT_WAIT_MS)) {
		/* Diagnose: what did K's exec do instead? */
		dqt_hooks_cleanup();
		ATF_REQUIRE_EQ(1, write(die[1], "d", 1));
		ATF_REQUIRE_EQ(o, waitpid(o, &status, 0));
		(void)close(go[1]);
		read_text(out[0], text, sizeof(text));
		atf_tc_fail("the decision did not park; K wrote \"%s\", the "
		    "owner %#x", text, status);
	}
	ATF_REQUIRE_EQ(1, write(die[1], "d", 1));
	ATF_REQUIRE_EQ(o, waitpid(o, &status, 0));
	check_exit(status, 0, "the owner");
	/* The die dropped the queue's; K's parked one is still held. */
	ATF_CHECK_EQ(refs + 1, dqt_counter(K_OWNER_PWD_REFS));
	dqt_hook_release(K_OWNER_PWD);
	/* K is an orphan now: its exec's outcome comes through out. */
	read_text(out[0], text, sizeof(text));
	ATF_CHECK_MSG(strcmp(text, "E5") == 0, "after the owner's exit: "
	    "\"%s\"", text);
	(void)close(out[0]);
	/* K's reference went before its exec failed: back to baseline. */
	ATF_CHECK_EQ_MSG(refs, dqt_counter(K_OWNER_PWD_REFS), "%jd "
	    "references left", (intmax_t)(dqt_counter(K_OWNER_PWD_REFS) -
	    refs));
	(void)close(go[1]);
	(void)close(die[1]);
	(void)close(rep[0]);
}
ATF_TC_CLEANUP(x20_owner_exit_parked, tc)
{

	dqt_hooks_cleanup();
}

/*
 * X-11 and the follow forms of X-10/X-14 and RR7 (the XK1-merge checklist
 * of reviews/fk1-follow-review-1.md, items 9 and 11): a launched process T,
 * follow-pending on a supervisor's binding (FK1).
 */

/* The kernel's park bound for the follow knob, as dq_follow_test's. */
#define	XF_PARK_WAIT_MS	(300 * 1000)

/* R: attributes the process of descriptor *arg to itself; "E<errno>". */
static void
xf_attr_body(void *arg, int out)
{
	audit_token_t own;
	int error;

	if (pin_audit_token_get(-1, 0, 0, &own) != 0)
		error = errno;
	else
		error = pin_responsibility_set(*(int *)arg, &own, 0) == 0 ? 0 :
		    errno;
	say_errno(out, error);
}

/*
 * T, a kid of the case that has not executed (body(arg) at its go byte),
 * made follow-pending on q's binding by R, a kid attached to q that
 * inherits T's process descriptor.  Returns R's pid (FOLLOW's setter).
 */
static pid_t
xf_launch(int q, struct kid *t, kid_fn body, void *arg)
{
	struct kid r;
	char text[32];

	kid_start(t, kid_pre, body, arg);
	kid_run(q, &r, NULL, xf_attr_body, &t->pd);
	check_exit(kid_finish(&r, text, sizeof(text)), 0, "R");
	ATF_REQUIRE_MSG(strcmp(text, "E0") == 0, "R's responsibility_set: "
	    "\"%s\"", text);
	return (r.pid);
}

static uint32_t
xf_status(pid_t pid)
{
	struct procctl_dq_status ds;

	memset(&ds, 0, sizeof(ds));
	ATF_REQUIRE_MSG(procctl(P_PID, pid, PROC_DQ_STATUS, &ds) == 0,
	    "PROC_DQ_STATUS: %s", strerror(errno));
	return (ds.flags);
}

/* The index of the record of op naming event id (EXEC_RESULT: dxr_event). */
static int
sv_index(struct sv *s, uint32_t op, uint64_t id)
{
	int i, found;

	found = -1;
	pthread_mutex_lock(&s->mtx);
	for (i = 0; i < s->n && found == -1; i++) {
		if (s->r[i].op == op && (op == DQ_OP_EXEC_RESULT ?
		    s->r[i].revent : s->r[i].id) == id)
			found = i;
	}
	pthread_mutex_unlock(&s->mtx);
	return (found);
}

ATF_TC(x11_launch_decided);
ATF_TC_HEAD(x11_launch_decided, tc)
{
	atf_tc_set_md_var(tc, "descr", "X-11: a launched (follow-pending) "
	    "T's exec on a queue with DQ_QF_EXECDECIDE is decided there "
	    "(SUPERVISED); a DENY fails it with its errno, EXEC_RESULT has no "
	    "FOLLOWED and T stays follow-pending (no FOLLOW); then a PASS: "
	    "EXEC_DECIDE < FOLLOW (setter R) < EXEC_RESULT(0, FOLLOWED), and "
	    "the image ran (m)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(x11_launch_decided, tc)
{
	struct sv_rec d1, d2, res;
	struct kid_arg a;
	struct kid t;
	struct sv s;
	char text[32];
	int i_d, i_f, i_r;
	pid_t r;

	image(tc, "image");
	sv_init(&s, true);
	sv_hold(&s, true, 0);
	kid_arg_init(&a);
	kid_arg_step(&a, KS_EXEC, "./image");
	kid_arg_step(&a, KS_EXEC, "./image");
	r = xf_launch(s.q, &t, kid_body, &a);
	ATF_REQUIRE_EQ((uint32_t)PROC_DQ_FOLLOW, xf_status(t.pid));
	kid_go(&t);
	/* DENY: the exec fails EPERM; the follow stays. */
	sv_wait_decide(&s, t.pid, 1, &d1);
	ATF_CHECK_MSG((d1.xflags & DQ_EXEC_F_SUPERVISED) != 0, "flags %#x",
	    d1.xflags);
	ATF_REQUIRE_EQ(0, sv_answer(s.q, d1.id, EPERM));
	sv_wait_result(&s, d1.id, &res);
	ATF_CHECK_EQ(EPERM, res.rerrno);
	ATF_CHECK_EQ(0u, res.rflags & DQ_EXEC_R_FOLLOWED);
	/*
	 * T's second exec is posted here, SUPERVISED: it is still
	 * follow-pending (an unattached T's exec is not this queue's).  Its
	 * status cannot be read now: procctl(2) refuses a process in exec
	 * (EBUSY, p_candebug).
	 */
	sv_wait_decide(&s, t.pid, 2, &d2);
	ATF_CHECK_MSG((d2.xflags & DQ_EXEC_F_SUPERVISED) != 0, "flags %#x",
	    d2.xflags);
	ATF_CHECK_EQ(0, sv_count(&s, DQ_OP_FOLLOW, t.pid));
	/* PASS: attached at the commit. */
	ATF_REQUIRE_EQ(0, sv_answer(s.q, d2.id, 0));
	sv_wait_result(&s, d2.id, &res);
	check_exit(kid_finish(&t, text, sizeof(text)), 0, "T");
	ATF_CHECK_MSG(strcmp(text, "E1m") == 0, "(m) T: \"%s\", want E1m",
	    text);
	ATF_CHECK_EQ(0, res.rerrno);
	ATF_CHECK_MSG((res.rflags & DQ_EXEC_R_FOLLOWED) != 0, "EXEC_RESULT "
	    "flags %#x", res.rflags);
	i_d = sv_index(&s, DQ_OP_EXEC_DECIDE, d2.id);
	i_f = sv_find(&s, DQ_OP_FOLLOW, 0, t.pid, NULL, 0);
	i_r = sv_index(&s, DQ_OP_EXEC_RESULT, d2.id);
	ATF_CHECK_EQ(1, sv_count(&s, DQ_OP_FOLLOW, t.pid));
	ATF_CHECK_MSG(i_d != -1 && i_f != -1 && i_r != -1 && i_d < i_f &&
	    i_f < i_r, "order: EXEC_DECIDE %d, FOLLOW %d, EXEC_RESULT %d",
	    i_d, i_f, i_r);
	if (i_f != -1) {
		sv_rec(&s, i_f, &res);
		ATF_CHECK_EQ_MSG(r, res.setter, "FOLLOW's setter %d, want R %d",
		    (int)res.setter, (int)r);
	}
	sv_fini(&s);
}

ATF_TC_WITH_CLEANUP(x11b_commit_parked_queue_dies);
ATF_TC_HEAD(x11b_commit_parked_queue_dies, tc)
{
	atf_tc_set_md_var(tc, "descr", "X-11b (RR7, flag on): a launched T's "
	    "exec decided PASS, its follow commit parked at point 3 (after "
	    "the closing test), the queue dies (debug.dq.queue_die): T's exec "
	    "fails EACCES or its image runs attached to the dead queue (its "
	    "open EIO), never unattached; no FOLLOW or EXEC_RESULT was "
	    "delivered before the die");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(x11b_commit_parked_queue_dies, tc)
{
	struct dq_stats2 st2;
	struct sv_rec d;
	struct kid_arg a;
	struct kid t;
	struct sv s;
	char text[32];
	uint64_t id;

	dqt_require_fault_knob(DQT_HOOK_FOLLOW);
	dqt_require_fault_knob(K_QUEUE_DIE);
	image(tc, "image");
	sv_init(&s, true);
	memset(&st2, 0, sizeof(st2));
	st2.ds2_size = sizeof(st2);
	ATF_REQUIRE_EQ(0, ioctl(s.q, DQ_IOC_GET_STATS2, &st2));
	id = st2.ds2_queue_id;
	kid_arg_init(&a);
	kid_arg_step(&a, KS_EXEC_OPEN, "./image");
	(void)xf_launch(s.q, &t, kid_body, &a);
	dqt_hook_arm(DQT_HOOK_FOLLOW, 3);
	kid_go(&t);
	ATF_REQUIRE_MSG(dqt_hook_wait(DQT_HOOK_FOLLOW, 1, XF_PARK_WAIT_MS),
	    "the commit did not park");
	/* Decided before the commit; nothing after it yet. */
	sv_wait_decide(&s, t.pid, 1, &d);
	ATF_CHECK_EQ(0, sv_count(&s, DQ_OP_FOLLOW, t.pid));
	ATF_CHECK_EQ(0, sv_count(&s, DQ_OP_EXEC_RESULT, t.pid));
	/* The reader stops before the die: a dead queue reads nothing. */
	sv_stop(&s);
	ATF_REQUIRE_MSG(sysctlbyname(K_QUEUE_DIE, NULL, NULL, &id,
	    sizeof(id)) == 0, "%s: %s", K_QUEUE_DIE, strerror(errno));
	dqt_hook_release(DQT_HOOK_FOLLOW);
	check_exit(kid_finish(&t, text, sizeof(text)), 0, "T");
	ATF_CHECK_MSG(strcmp(text, "E13") == 0 ||
	    strcmp(text, "open=5\n") == 0, "T: \"%s\", want E13 (EACCES) or "
	    "open=5 (EIO)", text);
	sv_fini(&s);
}
ATF_TC_CLEANUP(x11b_commit_parked_queue_dies, tc)
{

	dqt_hooks_cleanup();
}

ATF_TC_WITH_CLEANUP(x10f_x14f_launch_two_phases);
ATF_TC_HEAD(x10f_x14f_launch_two_phases, tc)
{
	atf_tc_set_md_var(tc, "descr", "X-10, X-14 for launched processes "
	    "(T5): with an armed guard and a flagged queue both active, a "
	    "follow-pending exec on the flagged queue is decided by its "
	    "supervisor only and follows it; with the caps full, a "
	    "follow-pending exec on an unflagged queue reserves nothing, is "
	    "not decided by the guard, runs and follows (FOLLOW on that "
	    "queue)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(x10f_x14f_launch_two_phases, tc)
{
	struct kid_arg a;
	struct kid t;
	struct gd g;
	struct sv s, s0;
	struct ut u;
	char text[32];
	uint64_t id, r0;

	require_knob_tier();
	image(tc, "image");
	caps_save();
	ut_start(&u);
	sv_init(&s, true);
	sv_init(&s0, false);
	gd_start(&g);
	ATF_CHECK_EQ(PH_GUARD | PH_BROKER, sysctl_uint(EG_PHASES) &
	    (PH_GUARD | PH_BROKER));
	/* A launch on the flagged queue: its supervisor's only. */
	kid_arg_init(&a);
	kid_arg_step(&a, KS_EXEC, "./image");
	(void)xf_launch(s.q, &t, kid_body, &a);
	r0 = sysctl_u64(EG_RESERVED);
	kid_go(&t);
	check_exit(kid_finish(&t, text, sizeof(text)), 0, "T");
	ATF_CHECK_MSG(strcmp(text, "m") == 0, "(m) launched: \"%s\"", text);
	ATF_CHECK_EQ(1, sv_count(&s, DQ_OP_EXEC_DECIDE, t.pid));
	ATF_CHECK_EQ(1, sv_count(&s, DQ_OP_FOLLOW, t.pid));
	ATF_CHECK_MSG(!gd_saw(&g, t.pid), "the guard decided the launched "
	    "exec");
	ATF_CHECK(sysctl_u64(EG_RESERVED) >= r0 + 1);
	/* The caps full: u holds the only room. */
	sysctl_set_int(EG_HOLD_MAX, 1);
	sysctl_set_int(EG_DEADLINE, EG_DEADLINE_MAX_MS);
	gd_hold(&g, u.pid);
	ut_go(&u);
	id = gd_held(&g);
	sysctl_set_int(EG_DEADLINE, EG_DEADLINE_MIN_MS);
	kid_arg_init(&a);
	kid_arg_step(&a, KS_EXEC, "./image");
	(void)xf_launch(s0.q, &t, kid_body, &a);
	r0 = sysctl_u64(EG_RESERVED);
	kid_go(&t);
	check_exit(kid_finish(&t, text, sizeof(text)), 0, "T");
	ATF_CHECK_MSG(strcmp(text, "m") == 0, "unflagged, caps full: \"%s\"",
	    text);
	ATF_CHECK_EQ(r0, sysctl_u64(EG_RESERVED));
	ATF_CHECK_MSG(!gd_saw(&g, t.pid), "the guard decided a launched "
	    "exec");
	ATF_CHECK_EQ(0, sv_count(&s0, DQ_OP_EXEC_DECIDE, t.pid));
	ATF_CHECK_EQ(1, sv_count(&s0, DQ_OP_FOLLOW, t.pid));
	ATF_CHECK_EQ(0, sv_answer(g.q, id, 0));
	ut_finish(&u, text, sizeof(text));
	ATF_CHECK_MSG(strcmp(text, "m") == 0, "(+) the held exec: \"%s\"",
	    text);
	caps_restore();
	gd_stop(&g);
	sv_fini(&s0);
	sv_fini(&s);
}
ATF_TC_CLEANUP(x10f_x14f_launch_two_phases, tc)
{

	caps_restore();
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, x1_flag_off);
	ATF_TP_ADD_TC(tp, x2_path_exec_decided);
	ATF_TP_ADD_TC(tp, x3_deny_errnos);
	ATF_TP_ADD_TC(tp, x4_invalid_answers);
	ATF_TP_ADD_TC(tp, x5_fexecve_decided);
	ATF_TP_ADD_TC(tp, x5_x13_linux_execveat);
	ATF_TP_ADD_TC(tp, x5b_jailed_owner_reach);
	ATF_TP_ADD_TC(tp, x5c_jailed_owner_outside_jid);
	ATF_TP_ADD_TC(tp, x5d_owner_attach_between_build_and_post);
	ATF_TP_ADD_TC(tp, x5e_nested_jail_caller);
	ATF_TP_ADD_TC(tp, x5f_host_caller_jailed_owner);
	ATF_TP_ADD_TC(tp, x6_script_one_decision);
	ATF_TP_ADD_TC(tp, x7_deadline_and_signals);
	ATF_TP_ADD_TC(tp, x8_full_queue_and_uid_cap);
	ATF_TP_ADD_TC(tp, x9_dead_queue);
	ATF_TP_ADD_TC(tp, x9d_death_counted_late);
	ATF_TP_ADD_TC(tp, x9b_death_before_hold_point);
	ATF_TP_ADD_TC(tp, x9c_death_after_binding_check);
	ATF_TP_ADD_TC(tp, x9c_d_death_guard_armed);
	ATF_TP_ADD_TC(tp, x9e_guard_death_counted_late);
	ATF_TP_ADD_TC(tp, x9f_fexecve_dead_binding_flag_off);
	ATF_TP_ADD_TC(tp, x10_x14_two_phases);
	ATF_TP_ADD_TC(tp, x10f_x14f_launch_two_phases);
	ATF_TP_ADD_TC(tp, x11_launch_decided);
	ATF_TP_ADD_TC(tp, x11b_commit_parked_queue_dies);
	ATF_TP_ADD_TC(tp, x12_jail_entrant);
	ATF_TP_ADD_TC(tp, x13_vfork);
	ATF_TP_ADD_TC(tp, x15_guard_queue_refuses);
	ATF_TP_ADD_TC(tp, x16_flag_churn_across_queues);
	ATF_TP_ADD_TC(tp, x16b_same_queue_threads);
	ATF_TP_ADD_TC(tp, x17_reserved_only_for_wanted);
	ATF_TP_ADD_TC(tp, x19_owner_chroot);
	ATF_TP_ADD_TC(tp, x20_owner_exit_parked);
	ATF_TP_ADD_TC(tp, x21_fullpath_fail);
	ATF_TP_ADD_TC(tp, x22_set_racing_die);
	return (atf_no_error());
}
