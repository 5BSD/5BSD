/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * bsdexecguard(8)'s core: the exec guard queue, the worker pool that
 * decides execs, and the Brokers' registrations (capability-broker-rules.md
 * 4.11, exec-guard-start-plan.md slice BX-7a).
 *
 * The guard binds its dq(4) queue prepared and arms it once the workers
 * can read.  Workers, execguard_workers of them up to
 * security.execguard.hold_max (that many by default: as many as execs may
 * be held at once), read the queue and answer every DQ_OP_EXEC_DECIDE.  A
 * worker that cannot go on (the queue fails) ends the guard: a guard with
 * fewer workers than it was started with is not the one configured.
 *
 * Brokers register over system.ExecGuard.Broker.  A session is served only
 * when its label (SwitchBoard's client label) is under brokers, on a thread
 * of its own dispatching bsd.execguard.v1 apart from the workers, so a
 * FIDL fault never stalls a decision.  A label has one session: a new one
 * ends the old.  So the sessions are bounded by the configured Brokers.  A
 * session thread cleans up after itself when its peer goes away.
 *
 * The decision, with consult = "never" (the only mode of this version): an
 * exec the kernel says cannot be attached passes; otherwise the program's
 * declaration decides first (never: pass; required: its Broker, by
 * broker_label, or deny), then the assign rules, top to bottom; an
 * assigned Broker gets the exec only when it is registered, its jail
 * contains the exec's, the exec is not its own helper and OFFER_CHECK
 * finds the attach allowed; else no_taker (pass, or deny), and a required
 * program is denied.  An event the guard cannot read is denied (fail
 * closed).  Nothing is muted: the verdict cache is not in the kernel yet.
 * A decision holds the configuration (a read lock, so SIGHUP's reload
 * waits for it) and takes the registrations' lock only to find and
 * reference its Broker; the jail lookup and the ioctls run without it.
 * The program's declaration is read from the compiled store (store.c) with
 * the worker's own view, ended before the decision goes on; a reload
 * compiles the new configuration into it under the write lock.
 *
 * Registration (normative rules of 4.11): the token is checked with
 * TOKEN_INFO before it is kept; it must have been minted by the very
 * process image that sends Register (the kernel stamps every channel
 * message with its sender's image id, the token records its owner's at the
 * mint; audit_token(3)).  One registration per label: a second replaces the first.
 * A registration ends with its session.
 */

#include <sys/param.h>
#include <sys/ioctl.h>
#include <sys/jail.h>
#include <sys/sysctl.h>

#include <errno.h>
#include <fcntl.h>
#include <fidl/bsd.execguard.v1/c/bsd.h>
#include <fidl/bsd/runtime_c.h>
#include <jail.h>
#include <poll.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>

#include <channel.h>
#include <execguard.h>
#include <libdq.h>

#include "guard.h"

struct eg_session;

struct eg_reg {
	TAILQ_ENTRY(eg_reg)	 link;
	char			 label[EG_LABEL_MAX];
	int			 tokenfd;
	uint64_t		 id;
	uint64_t		 owner_token;
	int			 owner_jid;
	int32_t			 priority;
	struct eg_session	*session;
	u_int			 refs;		/* the list's, and decisions' */
};

struct eg_session {
	LIST_ENTRY(eg_session)	 link;
	struct eg_guard		*g;
	struct fidl_bsd_connection *conn;
	pthread_t		 thr;
	char			 label[EG_LABEL_MAX];
	int			 end[2];	/* a byte ends the session */
	bool			 negotiated;
};

struct eg_guard {
	struct eg_config	*cfg;		/* cfg_lock */
	pthread_rwlock_t	 cfg_lock;
	int			 q;
	uint64_t		 epoch;
	int			 stop[2];
	int			 ended[2];	/* a byte per ended session */
	pthread_mutex_t		 mtx;
	pthread_cond_t		 cv;		/* sessions and registrations */
	TAILQ_HEAD(, eg_reg)	 regs;
	size_t			 nregs;
	LIST_HEAD(, eg_session)	 sessions;
	size_t			 nsessions;
	uint64_t		 next_regid;
	int			 nworkers;
	pthread_t		*workers;
	/*
	 * The compiled policy (store.c), or NULL: the parsed form decides.
	 * Recompiled under cfg_lock held for writing, so a decision (read
	 * lock) never sees programs of one configuration with the assign
	 * rules of another.  Each worker has its own view.
	 */
	struct eg_store		*store;
	struct eg_store_view	**views;
	int			 nviews;
};

/* What a worker hands eg_decide: the guard and its own store view. */
struct eg_worker_arg {
	struct eg_guard		*g;
	struct eg_store_view	*view;
};

/*
 * Logging that a flood cannot turn into a storm: a site logs at most once
 * a second and then says how many it held back.
 */
struct eg_ratelimit {
	pthread_mutex_t	mtx;
	time_t		last;
	unsigned long	held;
};
#define	EG_RATELIMIT_INIT	{ PTHREAD_MUTEX_INITIALIZER, 0, 0 }

static void eg_log_limited(struct eg_ratelimit *, int, const char *, ...)
    __printflike(3, 4);

static void
eg_log_limited(struct eg_ratelimit *rl, int prio, const char *fmt, ...)
{
	struct timespec now;
	unsigned long held;
	char msg[256];
	va_list ap;
	bool log;

	(void)clock_gettime(CLOCK_MONOTONIC_FAST, &now);
	pthread_mutex_lock(&rl->mtx);
	log = rl->last == 0 || now.tv_sec != rl->last;
	held = 0;
	if (log) {
		held = rl->held;
		rl->held = 0;
		rl->last = now.tv_sec;
	} else
		rl->held++;
	pthread_mutex_unlock(&rl->mtx);
	if (!log)
		return;
	va_start(ap, fmt);
	(void)vsnprintf(msg, sizeof(msg), fmt, ap);
	va_end(ap);
	if (held != 0)
		syslog(prio, "%s (%lu more not logged)", msg, held);
	else
		syslog(prio, "%s", msg);
}

static void eg_fatal(const char *, ...) __printflike(1, 2) __dead2;

/* The guard cannot go on as configured: log, and end with a core. */
static void
eg_fatal(const char *fmt, ...)
{
	char msg[256];
	va_list ap;

	va_start(ap, fmt);
	(void)vsnprintf(msg, sizeof(msg), fmt, ap);
	va_end(ap);
	syslog(LOG_CRIT, "%s: aborting", msg);
	abort();
}

static const char *
eg_strerror(int error, char *buf, size_t len)
{

	if (strerror_r(error, buf, len) != 0)
		(void)snprintf(buf, len, "error %d", error);
	return (buf);
}

uint64_t
eg_guard_epoch(const struct eg_guard *g)
{

	return (g->epoch);
}

/*
 * Registrations
 */

static struct eg_reg *
eg_reg_find(struct eg_guard *g, const char *label)
{
	struct eg_reg *r;

	TAILQ_FOREACH(r, &g->regs, link)
		if (strcmp(r->label, label) == 0)
			return (r);
	return (NULL);
}

/* g->mtx held. */
static void
eg_reg_rele_locked(struct eg_reg *r)
{

	if (--r->refs != 0)
		return;
	(void)close(r->tokenfd);
	free(r);
}

static void
eg_reg_rele(struct eg_guard *g, struct eg_reg *r)
{

	pthread_mutex_lock(&g->mtx);
	eg_reg_rele_locked(r);
	pthread_mutex_unlock(&g->mtx);
}

/* g->mtx held: off the list; a decision using it keeps it until done. */
static void
eg_reg_drop_locked(struct eg_guard *g, struct eg_reg *r)
{

	TAILQ_REMOVE(&g->regs, r, link);
	g->nregs--;
	r->session = NULL;
	pthread_cond_broadcast(&g->cv);
	eg_reg_rele_locked(r);
}

size_t
eg_guard_registrations(struct eg_guard *g)
{
	size_t n;

	pthread_mutex_lock(&g->mtx);
	n = g->nregs;
	pthread_mutex_unlock(&g->mtx);
	return (n);
}

void
eg_guard_wait_registrations(struct eg_guard *g, size_t n)
{

	pthread_mutex_lock(&g->mtx);
	while (g->nregs != n)
		pthread_cond_wait(&g->cv, &g->mtx);
	pthread_mutex_unlock(&g->mtx);
}

/*
 * Is this Register sent by the image that minted the token?  The kernel
 * stamps the message's sender with its image id, the token its owner's at
 * the mint (dti_owner_imageid), both the audit token's (audit_token(3)).
 * A kernel credential's image id, 0, matches nothing.
 */
static bool
eg_owner_matches(struct fidl_bsd_request *request,
    const struct dq_attach_token_info *ti)
{
	const struct channel_message *msg;
	const struct channel_sender *snd;

	msg = fidl_bsd_request_native(request);
	snd = msg != NULL ? channel_message_sender(msg) : NULL;
	return (snd != NULL && snd->imageid != 0 &&
	    snd->imageid == ti->dti_owner_imageid);
}

static void
eg_session_info(void *arg, struct fidl_bsd_connection *conn,
    struct fidl_bsd_request *request, struct fidl_bsd_empty *empty __unused)
{
	struct eg_session *s = arg;
	struct bsd_execguard_v1_ProtocolInfo info = { EXECGUARD_WIRE_VERSION };

	if (bsd_execguard_v1_Broker_GetProtocolInfo_reply(conn, request,
	    &info) == 0)
		s->negotiated = true;
}

/* g->mtx and the configuration held. */
static int
eg_register_locked(struct eg_session *s, int tokenfd,
    const struct dq_attach_token_info *ti, const struct eg_broker_conf *bc,
    struct bsd_execguard_v1_RegisterResponse *resp)
{
	struct eg_guard *g = s->g;
	struct eg_reg *r, *old;

	r = calloc(1, sizeof(*r));
	if (r == NULL)
		return (ENOMEM);
	strlcpy(r->label, s->label, sizeof(r->label));
	r->tokenfd = tokenfd;
	r->id = ++g->next_regid;
	r->owner_token = ti->dti_owner_token;
	r->owner_jid = ti->dti_owner_jid;
	r->priority = bc->priority;
	r->session = s;
	r->refs = 1;
	/* One registration per label: this one replaces any other. */
	old = eg_reg_find(g, s->label);
	if (old != NULL)
		eg_reg_drop_locked(g, old);
	TAILQ_INSERT_TAIL(&g->regs, r, link);
	g->nregs++;
	pthread_cond_broadcast(&g->cv);
	resp->registration_id = r->id;
	resp->guard_epoch = g->epoch;
	resp->priority = r->priority;
	resp->offer_ms = 0;		/* no offers with consult = "never" */
	return (0);
}

static void
eg_session_register(void *arg, struct fidl_bsd_connection *conn,
    struct fidl_bsd_request *request,
    struct bsd_execguard_v1_RegisterRequest *value)
{
	static struct eg_ratelimit rl = EG_RATELIMIT_INIT;
	struct bsd_execguard_v1_Broker_Register_Result result;
	struct eg_session *s = arg;
	struct eg_guard *g = s->g;
	const struct eg_broker_conf *bc;
	struct dq_attach_token_info ti;
	char ebuf[64];
	int error, tokenfd;

	tokenfd = fidl_bsd_take_fd(&value->token);
	if (!s->negotiated) {
		if (tokenfd >= 0)
			(void)close(tokenfd);
		fidl_bsd_connection_close(conn, EPROTO);
		return;
	}
	memset(&result, 0, sizeof(result));
	error = 0;
	if ((value->flags & ~EXECGUARD_REG_VALID) != 0 || tokenfd < 0)
		error = EINVAL;
	else if (dq_exec_token_info(g->q, tokenfd, &ti) != 0)
		error = errno == EBADF ? EINVAL : errno;
	else if (ti.dti_state != DQ_TOKEN_LIVE)
		error = ESRCH;
	else if (!eg_owner_matches(request, &ti))
		error = EPERM;
	if (error == 0) {
		pthread_rwlock_rdlock(&g->cfg_lock);
		bc = eg_config_broker(g->cfg, s->label);
		if (bc == NULL)
			error = EPERM;
		else {
			pthread_mutex_lock(&g->mtx);
			error = eg_register_locked(s, tokenfd, &ti, bc,
			    &result.value.response);
			pthread_mutex_unlock(&g->mtx);
		}
		pthread_rwlock_unlock(&g->cfg_lock);
	}
	if (error != 0) {
		eg_log_limited(&rl, LOG_NOTICE, "broker %s: register refused: "
		    "%s", s->label, eg_strerror(error, ebuf, sizeof(ebuf)));
		if (tokenfd >= 0)
			(void)close(tokenfd);
		result.tag = bsd_execguard_v1_Broker_Register_Result_err_tag;
		result.value.err = (uint32_t)error;
	} else
		result.tag =
		    bsd_execguard_v1_Broker_Register_Result_response_tag;
	(void)bsd_execguard_v1_Broker_Register_reply(conn, request, &result);
}

static void
eg_session_deregister(void *arg, struct fidl_bsd_connection *conn,
    struct fidl_bsd_request *request, struct fidl_bsd_empty *empty __unused)
{
	struct bsd_execguard_v1_Broker_Deregister_Result result;
	struct eg_session *s = arg;
	struct eg_guard *g = s->g;
	struct eg_reg *r;

	memset(&result, 0, sizeof(result));
	pthread_mutex_lock(&g->mtx);
	r = eg_reg_find(g, s->label);
	if (r != NULL && r->session == s) {
		eg_reg_drop_locked(g, r);
		result.tag =
		    bsd_execguard_v1_Broker_Deregister_Result_response_tag;
	} else {
		result.tag = bsd_execguard_v1_Broker_Deregister_Result_err_tag;
		result.value.err = ENOENT;
	}
	pthread_mutex_unlock(&g->mtx);
	(void)bsd_execguard_v1_Broker_Deregister_reply(conn, request, &result);
}

/* g->mtx held: make a session end (its thread cleans up). */
static void
eg_session_end_locked(struct eg_session *s)
{

	(void)write(s->end[1], "e", 1);
}

/*
 * One session's dispatch, apart from the workers.  It ends when the peer
 * goes, the guard stops or a newer session of its label replaces it, and
 * then cleans up after itself.
 */
static void *
eg_session_main(void *arg)
{
	static const struct bsd_execguard_v1_Broker_server handlers = {
		.GetProtocolInfo = eg_session_info,
		.Register = eg_session_register,
		.Deregister = eg_session_deregister,
	};
	struct eg_session *s = arg;
	struct eg_guard *g = s->g;
	struct pollfd pfd[3];
	struct eg_reg *r;

	if (bsd_execguard_v1_Broker_bind(s->conn, &handlers, s) == 0) {
		for (;;) {
			pfd[0].fd = fidl_bsd_connection_fd(s->conn);
			pfd[0].events = POLLIN |
			    (fidl_bsd_connection_wants_write(s->conn) ?
			    POLLOUT : 0);
			pfd[1].fd = g->stop[0];
			pfd[1].events = POLLIN;
			pfd[2].fd = s->end[0];
			pfd[2].events = POLLIN;
			if (poll(pfd, 3, INFTIM) == -1) {
				if (errno == EINTR)
					continue;
				break;
			}
			if (pfd[1].revents != 0 || pfd[2].revents != 0)
				break;
			if (fidl_bsd_connection_dispatch(s->conn) != 0 ||
			    fidl_bsd_connection_error(s->conn) != 0)
				break;
		}
	}
	fidl_bsd_connection_destroy(s->conn);
	pthread_mutex_lock(&g->mtx);
	r = eg_reg_find(g, s->label);
	if (r != NULL && r->session == s)
		eg_reg_drop_locked(g, r);
	LIST_REMOVE(s, link);
	(void)close(s->end[0]);
	(void)close(s->end[1]);
	/*
	 * For the accept loop's back-off: descriptors are free again.  Last,
	 * under the lock: eg_guard_stop() frees g once nsessions is 0.
	 */
	(void)write(g->ended[1], "e", 1);
	g->nsessions--;
	pthread_cond_broadcast(&g->cv);
	pthread_mutex_unlock(&g->mtx);
	free(s);
	return (NULL);
}

int
eg_guard_serve_session(struct eg_guard *g, int session_fd, const char *label)
{
	static struct eg_ratelimit rl = EG_RATELIMIT_INIT;
	struct eg_session *s, *old;
	pthread_attr_t attr;
	bool listed;
	int error;

	/* A label the configuration does not list gets no thread. */
	pthread_rwlock_rdlock(&g->cfg_lock);
	listed = eg_config_broker(g->cfg, label) != NULL;
	pthread_rwlock_unlock(&g->cfg_lock);
	if (!listed) {
		eg_log_limited(&rl, LOG_NOTICE, "a session of %s, which is not "
		    "under brokers: refused", label);
		(void)close(session_fd);
		return (EPERM);
	}
	s = calloc(1, sizeof(*s));
	if (s == NULL) {
		(void)close(session_fd);
		return (ENOMEM);
	}
	s->g = g;
	strlcpy(s->label, label, sizeof(s->label));
	if (pipe2(s->end, O_CLOEXEC) != 0) {
		error = errno;
		(void)close(session_fd);
		free(s);
		return (error);
	}
	error = fidl_bsd_connection_create(session_fd, FIDL_BSD_SERVER,
	    &s->conn);
	if (error != 0) {
		(void)close(session_fd);
		goto fail;
	}
	pthread_attr_init(&attr);
	pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
	pthread_mutex_lock(&g->mtx);
	/* One session per label: the newer one serves. */
	LIST_FOREACH(old, &g->sessions, link)
		if (strcmp(old->label, label) == 0)
			eg_session_end_locked(old);
	error = pthread_create(&s->thr, &attr, eg_session_main, s);
	if (error == 0) {
		LIST_INSERT_HEAD(&g->sessions, s, link);
		g->nsessions++;
	}
	pthread_mutex_unlock(&g->mtx);
	pthread_attr_destroy(&attr);
	if (error == 0)
		return (0);
	fidl_bsd_connection_destroy(s->conn);
fail:
	(void)close(s->end[0]);
	(void)close(s->end[1]);
	free(s);
	return (error);
}

/*
 * Decisions
 */

/* Is jid owner_jid, or a jail below it?  The host's Brokers take any. */
static bool
eg_jail_within(int jid, int owner_jid)
{
	char parent[16], jidbuf[16];

	if (owner_jid == 0)
		return (true);
	/* Up the chain of parents, which ends at the host (0). */
	while (jid != 0) {
		if (jid == owner_jid)
			return (true);
		snprintf(jidbuf, sizeof(jidbuf), "%d", jid);
		if (jail_getv(0, "jid", jidbuf, "parent", parent, NULL) == -1)
			return (false);
		jid = (int)strtol(parent, NULL, 10);
	}
	return (false);
}

/*
 * The program the exec runs, as declared: the file the exec named for a
 * script, else the image.
 */
static void
eg_program_file(const struct dq_exec_event *de,
    const struct dq_exec_strings *st, struct eg_ident *id, const char **pathp)
{
	const struct dq_exec_file *f;

	if ((de->dxe_flags & (DQ_EXEC_F_SCRIPT | DQ_EXEC_F_BINMISC)) != 0) {
		f = &de->dxe_named;
		*pathp = st->named_global;
	} else {
		f = &de->dxe_image;
		*pathp = st->image_global;
	}
	id->valid = true;
	id->dev = f->def_fsid;
	id->ino = f->def_fileid;
	id->gen = f->def_gen;
}

/* The registered Broker labelled label, referenced, or NULL. */
static struct eg_reg *
eg_reg_get(struct eg_guard *g, const char *label)
{
	struct eg_reg *r;

	pthread_mutex_lock(&g->mtx);
	r = eg_reg_find(g, label);
	if (r != NULL)
		r->refs++;
	pthread_mutex_unlock(&g->mtx);
	return (r);
}

/* May r take this exec?  Offer rules 1, 6 and 2 (4.11). */
static bool
eg_takes(struct eg_guard *g, struct eg_reg *r, uint64_t id,
    const struct dq_exec_event *de)
{
	uint32_t result;

	return (eg_jail_within(de->dxe_jid, r->owner_jid) &&
	    de->dxe_parent_owner_token != r->owner_token &&
	    dq_exec_offer_check(g->q, id, r->tokenfd, &result) == 0 &&
	    result == 0);
}

static void
eg_reply(struct eg_guard *g, uint64_t id, const struct dq_exec_answer *ans)
{
	static struct eg_ratelimit rl = EG_RATELIMIT_INIT;
	char ebuf[64];

	/* ESRCH: the exec stopped waiting (deadline, signal): not an error. */
	if (dq_reply_exec(g->q, id, ans) != 0 && errno != ESRCH)
		eg_log_limited(&rl, LOG_ERR, "reply to exec %ju: %s",
		    (uintmax_t)id, eg_strerror(errno, ebuf, sizeof(ebuf)));
}

/*
 * The declaration for the exec's program: from the store when the guard
 * has one, else (or when the store fails: logged, the parsed form is the
 * same configuration) from the parsed form.  *declp is filled; false when
 * nothing declares the program.
 */
static bool
eg_program_lookup(struct eg_guard *g, struct eg_store_view *view,
    const struct eg_ident *file, const char *path, struct eg_store_prog *declp)
{
	static struct eg_ratelimit rl_store = EG_RATELIMIT_INIT;
	const struct eg_program *prog;
	char ebuf[64];
	int error;

	if (g->store != NULL && view != NULL) {
		error = eg_store_program(view, file, path, declp);
		if (error == 0)
			return (true);
		if (error == ENOENT)
			return (false);
		eg_log_limited(&rl_store, LOG_ERR, "store lookup: %s: deciding "
		    "from the parsed configuration", eg_strerror(error, ebuf,
		    sizeof(ebuf)));
	}
	prog = eg_config_program(g->cfg, file, path);
	if (prog == NULL)
		return (false);
	declp->policy = prog->policy;
	declp->index = (uint64_t)(prog - g->cfg->programs);
	memcpy(declp->label, prog->label, sizeof(declp->label));
	return (true);
}

/* The configuration read-locked. */
static void
eg_decide_locked(struct eg_guard *g, struct eg_store_view *view,
    const struct dq_event *ev)
{
	static struct eg_ratelimit rl_bad = EG_RATELIMIT_INIT;
	static struct eg_ratelimit rl_deny = EG_RATELIMIT_INIT;
	const struct eg_config *cfg = g->cfg;
	const struct dq_exec_event *de;
	struct eg_store_prog decl;
	const struct eg_store_prog *prog;
	const struct eg_assign *a;
	struct dq_exec_strings st;
	struct dq_exec_answer ans;
	struct eg_ident file;
	struct eg_reg *r;
	const char *label, *path, *why;
	char ebuf[64];
	bool required;
	size_t i;

	if (dq_event_exec(ev, &de, &st) != 0) {
		/* Fail closed: an exec the guard cannot read is not passed. */
		eg_log_limited(&rl_bad, LOG_ERR, "exec %ju: unreadable event "
		    "(%s): denied", (uintmax_t)ev->de_id,
		    eg_strerror(errno, ebuf, sizeof(ebuf)));
		dq_exec_answer_init(&ans, DQ_EXEC_DENY);
		ans.dxa_errno = EACCES;
		eg_reply(g, ev->de_id, &ans);
		return;
	}
	dq_exec_answer_init(&ans, DQ_EXEC_PASS);
	/*
	 * Never attachable: the kernel refuses the ATTACH (dq(4), "Exec
	 * guard": a MAC transition, a queue owner, a supervisor image, the
	 * interpreter of a #! script or of a binmisc image).
	 */
	if ((de->dxe_flags & (DQ_EXEC_F_TRANSITION | DQ_EXEC_F_QUEUE_OWNER |
	    DQ_EXEC_F_SUPERVISOR_IMAGE | DQ_EXEC_F_SCRIPT |
	    DQ_EXEC_F_BINMISC)) != 0) {
		eg_reply(g, ev->de_id, &ans);
		return;
	}
	eg_program_file(de, &st, &file, &path);
	prog = eg_program_lookup(g, view, &file, path, &decl) ? &decl : NULL;
	required = prog != NULL && prog->policy == EG_POLICY_REQUIRED;
	label = NULL;
	if (prog != NULL && prog->policy == EG_POLICY_NEVER) {
		eg_reply(g, ev->de_id, &ans);
		return;
	}
	if (required)
		label = prog->label[0] != '\0' ? prog->label : NULL;
	for (i = 0; label == NULL && !required && i < cfg->nassigns; i++) {
		a = &cfg->assigns[i];
		if ((a->jail == NULL || strcmp(a->jail, st.jailname) == 0) &&
		    (a->uid == -1 || (uint32_t)a->uid == de->dxe_ruid) &&
		    (a->path_prefix == NULL ||
		    eg_path_under(a->path_prefix, path)))
			label = a->label;
	}
	why = "no broker named";
	if (label != NULL) {
		why = "no taker";
		r = eg_reg_get(g, label);
		if (r != NULL) {
			if (eg_takes(g, r, ev->de_id, de)) {
				dq_exec_answer_init(&ans, DQ_EXEC_ATTACH);
				ans.dxa_tokenfd = r->tokenfd;
				if (dq_reply_exec(g->q, ev->de_id, &ans) == 0) {
					eg_reg_rele(g, r);
					return;
				}
				why = eg_strerror(errno, ebuf, sizeof(ebuf));
			}
			eg_reg_rele(g, r);
		}
	}
	/* No Broker took it. */
	if (required || (label != NULL && cfg->no_taker_deny)) {
		dq_exec_answer_init(&ans, DQ_EXEC_DENY);
		ans.dxa_errno = EACCES;
		eg_log_limited(&rl_deny, LOG_NOTICE, "%s pid %d: %s: %s: "
		    "denied", path[0] != '\0' ? path : st.named, de->dxe_pid,
		    required ? "required" : "assigned", why);
	} else
		dq_exec_answer_init(&ans, DQ_EXEC_PASS);
	eg_reply(g, ev->de_id, &ans);
}

static void
eg_decide(struct eg_guard *g, struct eg_store_view *view,
    const struct dq_event *ev)
{

	pthread_rwlock_rdlock(&g->cfg_lock);
	eg_decide_locked(g, view, ev);
	pthread_rwlock_unlock(&g->cfg_lock);
}

/*
 * The largest record the guard queue can hold: an EXEC_DECIDE whose
 * strings take their maximum and whose arguments take what kern.dq.max_io
 * leaves (dq(4) EXEC decisions), read again when a record does not fit.
 */
static size_t
eg_bufsize(void)
{
	size_t len, body;
	u_int max_io;
	char ebuf[64];

	len = sizeof(max_io);
	if (sysctlbyname("kern.dq.max_io", &max_io, &len, NULL, 0) != 0)
		eg_fatal("kern.dq.max_io: %s", eg_strerror(errno, ebuf,
		    sizeof(ebuf)));
	body = MAX((size_t)max_io,
	    sizeof(struct dq_exec_event) + 8 * DQ_PATH_MAX);
	return (sizeof(struct dq_event) + roundup2(body, 8));
}

static void *
eg_worker(void *arg)
{
	struct eg_worker_arg *wa = arg;
	struct eg_guard *g = wa->g;
	struct eg_store_view *view = wa->view;
	const struct dq_event *ev;
	struct pollfd pfd[2];
	size_t bufsize;
	ssize_t got;
	char *buf, *nbuf, ebuf[64];

	bufsize = eg_bufsize();
	buf = malloc(bufsize);
	if (buf == NULL)
		eg_fatal("worker: %s", eg_strerror(errno, ebuf, sizeof(ebuf)));
	for (;;) {
		pfd[0].fd = g->q;
		pfd[0].events = POLLIN;
		pfd[1].fd = g->stop[0];
		pfd[1].events = POLLIN;
		if (poll(pfd, 2, INFTIM) == -1) {
			if (errno == EINTR)
				continue;
			eg_fatal("worker: poll: %s", eg_strerror(errno, ebuf,
			    sizeof(ebuf)));
		}
		if (pfd[1].revents != 0)
			break;
		/* Several workers share the queue: another may have read it. */
		if (dq_read_events(g->q, buf, bufsize, &got) != 0) {
			if (errno == EAGAIN || errno == EINTR)
				continue;
			if (errno == ENOBUFS) {
				/* kern.dq.max_io was raised: grow. */
				bufsize = eg_bufsize();
				nbuf = realloc(buf, bufsize);
				if (nbuf == NULL)
					eg_fatal("worker: %s", eg_strerror(
					    errno, ebuf, sizeof(ebuf)));
				buf = nbuf;
				continue;
			}
			eg_fatal("worker: read: %s", eg_strerror(errno, ebuf,
			    sizeof(ebuf)));
		}
		for (ev = dq_event_first(buf, (size_t)got); ev != NULL;
		    ev = dq_event_next(buf, (size_t)got, ev))
			if (ev->de_op == DQ_OP_EXEC_DECIDE)
				eg_decide(g, view, ev);
	}
	free(buf);
	free(wa);
	return (NULL);
}

/*
 * Bind prepared, start the workers, arm.  The configuration is the
 * guard's from here on.
 */
static void
eg_views_free(struct eg_guard *g)
{
	int i;

	for (i = 0; i < g->nviews; i++)
		eg_store_view_free(g->views[i]);
	free(g->views);
	g->views = NULL;
	g->nviews = 0;
}

int
eg_guard_workers(const struct eg_config *cfg, int *np)
{
	size_t len;
	u_int hold_max;

	len = sizeof(hold_max);
	if (sysctlbyname("security.execguard.hold_max", &hold_max, &len, NULL,
	    0) != 0)
		return (errno);
	/* More workers than execs that can be held would only wait. */
	*np = cfg->workers != 0 && (u_int)cfg->workers < hold_max ?
	    cfg->workers : (int)hold_max;
	return (0);
}

int
eg_guard_start(struct eg_config *cfg, struct eg_guard **gp)
{

	return (eg_guard_start_store(cfg, NULL, gp));
}

int
eg_guard_start_store(struct eg_config *cfg, struct eg_store *st,
    struct eg_guard **gp)
{
	struct eg_worker_arg *wa;
	struct eg_guard *g;
	int error, flags, i;

	*gp = NULL;
	g = calloc(1, sizeof(*g));
	if (g == NULL)
		return (ENOMEM);
	g->stop[0] = g->stop[1] = g->ended[0] = g->ended[1] = -1;
	TAILQ_INIT(&g->regs);
	LIST_INIT(&g->sessions);
	arc4random_buf(&g->epoch, sizeof(g->epoch));
	error = eg_guard_workers(cfg, &g->nworkers);
	if (error != 0) {
		free(g);
		return (error);
	}
	if (cfg->workers != 0 && cfg->workers > g->nworkers)
		syslog(LOG_NOTICE, "execguard_workers %d: %d used "
		    "(security.execguard.hold_max)", cfg->workers,
		    g->nworkers);
	/* One view per worker, made before any worker runs. */
	g->store = st;
	if (st != NULL) {
		g->views = calloc((size_t)g->nworkers, sizeof(*g->views));
		if (g->views == NULL) {
			free(g);
			return (ENOMEM);
		}
		for (i = 0; i < g->nworkers; i++) {
			error = eg_store_view_alloc(st, &g->views[i]);
			if (error != 0) {
				eg_views_free(g);
				free(g);
				return (error);
			}
			g->nviews = i + 1;
		}
	}
	g->q = dq_open();
	if (g->q == -1) {
		error = errno;
		eg_views_free(g);
		free(g);
		return (error);
	}
	if (dq_execguard_bind(g->q, DQ_EXECGUARD_F_PREPARE) != 0 ||
	    pipe2(g->stop, O_CLOEXEC) != 0 ||
	    pipe2(g->ended, O_CLOEXEC | O_NONBLOCK) != 0) {
		error = errno;
		goto fail;
	}
	/* Workers read without blocking: poll(2) wakes all of them. */
	flags = fcntl(g->q, F_GETFL);
	if (flags == -1 || fcntl(g->q, F_SETFL, flags | O_NONBLOCK) == -1) {
		error = errno;
		goto fail;
	}
	pthread_mutex_init(&g->mtx, NULL);
	pthread_cond_init(&g->cv, NULL);
	pthread_rwlock_init(&g->cfg_lock, NULL);
	g->cfg = cfg;
	g->workers = calloc((size_t)g->nworkers, sizeof(*g->workers));
	if (g->workers == NULL) {
		error = ENOMEM;
		goto fail_locks;
	}
	for (i = 0; i < g->nworkers; i++) {
		wa = malloc(sizeof(*wa));
		if (wa == NULL)
			error = ENOMEM;
		else {
			wa->g = g;
			wa->view = g->views != NULL ? g->views[i] : NULL;
			error = pthread_create(&g->workers[i], NULL, eg_worker,
			    wa);
			if (error != 0)
				free(wa);
		}
		if (error != 0) {
			g->nworkers = i;
			g->cfg = NULL;
			eg_guard_stop(g);
			return (error);
		}
	}
	if (dq_execguard_arm(g->q) != 0) {
		error = errno;
		g->cfg = NULL;
		eg_guard_stop(g);
		return (error);
	}
	*gp = g;
	return (0);
fail_locks:
	pthread_rwlock_destroy(&g->cfg_lock);
	pthread_cond_destroy(&g->cv);
	pthread_mutex_destroy(&g->mtx);
fail:
	if (g->stop[0] != -1) {
		(void)close(g->stop[0]);
		(void)close(g->stop[1]);
	}
	if (g->ended[0] != -1) {
		(void)close(g->ended[0]);
		(void)close(g->ended[1]);
	}
	free(g->workers);
	(void)close(g->q);
	eg_views_free(g);
	free(g);
	return (error);
}

/*
 * A new configuration (SIGHUP).  Decisions in progress finish with the old
 * one.  Registrations whose label is no longer under brokers end, with
 * their sessions; the others take their new priority.
 */
void
eg_guard_reload(struct eg_guard *g, struct eg_config *cfg)
{
	const struct eg_broker_conf *bc;
	struct eg_config *old;
	struct eg_session *s;
	struct eg_reg *r, *rtmp;
	uint8_t manifest[EG_STORE_MANIFEST_LEN];
	char ebuf[64];
	int error, what;

	if (g->store != NULL)
		eg_store_manifest(cfg, NULL, manifest);
	pthread_rwlock_wrlock(&g->cfg_lock);
	/*
	 * Compiled under the write lock: no decision sees the new programs
	 * with the old assign rules.  A store that cannot take the new
	 * configuration is dropped; the parsed form decides from then on.
	 */
	if (g->store != NULL) {
		error = eg_store_sync_config(g->store, cfg, manifest, &what);
		if (error != 0) {
			syslog(LOG_ERR, "reload: store: %s: deciding from the "
			    "parsed configuration", eg_strerror(error, ebuf,
			    sizeof(ebuf)));
			g->store = NULL;
		} else if ((what & EG_STORE_COMPILED) != 0)
			syslog(LOG_INFO, "reload: policy compiled into the "
			    "store%s", (what & EG_STORE_BE_CHANGED) != 0 ?
			    " (boot environment changed)" : "");
	}
	old = g->cfg;
	g->cfg = cfg;
	pthread_mutex_lock(&g->mtx);
	TAILQ_FOREACH_SAFE(r, &g->regs, link, rtmp) {
		bc = eg_config_broker(cfg, r->label);
		if (bc == NULL)
			eg_reg_drop_locked(g, r);
		else
			r->priority = bc->priority;
	}
	LIST_FOREACH(s, &g->sessions, link)
		if (eg_config_broker(cfg, s->label) == NULL)
			eg_session_end_locked(s);
	pthread_mutex_unlock(&g->mtx);
	pthread_rwlock_unlock(&g->cfg_lock);
	eg_config_free(old);
	syslog(LOG_INFO, "configuration reloaded");
}

/* For the accept loop: readable once a session has ended since. */
int
eg_guard_ended_fd(struct eg_guard *g)
{

	return (g->ended[0]);
}

size_t
eg_guard_sessions(struct eg_guard *g)
{
	size_t n;

	pthread_mutex_lock(&g->mtx);
	n = g->nsessions;
	pthread_mutex_unlock(&g->mtx);
	return (n);
}

/* Stop the workers and the sessions; closing the queue ends the binding. */
void
eg_guard_stop(struct eg_guard *g)
{
	struct eg_reg *r;
	int i;

	(void)write(g->stop[1], "s", 1);
	for (i = 0; i < g->nworkers; i++)
		(void)pthread_join(g->workers[i], NULL);
	pthread_mutex_lock(&g->mtx);
	while (g->nsessions != 0)
		pthread_cond_wait(&g->cv, &g->mtx);
	while ((r = TAILQ_FIRST(&g->regs)) != NULL)
		eg_reg_drop_locked(g, r);
	pthread_mutex_unlock(&g->mtx);
	(void)close(g->q);
	(void)close(g->stop[0]);
	(void)close(g->stop[1]);
	(void)close(g->ended[0]);
	(void)close(g->ended[1]);
	pthread_rwlock_destroy(&g->cfg_lock);
	pthread_cond_destroy(&g->cv);
	pthread_mutex_destroy(&g->mtx);
	eg_config_free(g->cfg);
	free(g->workers);
	/* The store is the caller's (eg_guard_start_store). */
	eg_views_free(g);
	free(g);
}
