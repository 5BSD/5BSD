/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * bsdexecguard(8)'s core: the exec guard queue, the worker pool that
 * decides execs, and the Brokers' registrations (capability-broker-rules.md
 * 4.11, exec-guard-start-plan.md slice BX-7a).
 *
 * The guard binds its dq(4) queue prepared, loads nothing it has not
 * loaded already (the configuration is read before), and arms.  Workers,
 * execguard_workers of them (security.execguard.hold_max by default, so
 * no decision waits behind another), read the queue and answer every
 * DQ_OP_EXEC_DECIDE.  Brokers register over system.ExecGuard.Broker, one
 * thread per session dispatching bsd.execguard.v1 apart from the workers,
 * so a FIDL fault never stalls a decision.
 *
 * The decision, with consult = "never" (the only mode of this version):
 * an exec the kernel says cannot be attached passes; otherwise the
 * program's declaration decides first (never: pass; required: its Broker,
 * by broker_label, or deny), then the assign rules, top to bottom; an
 * assigned Broker gets the exec only when it is registered, its jail
 * contains the exec's, the exec is not its own helper and OFFER_CHECK
 * finds the attach allowed; else no_taker (pass, or deny), and a required
 * program is denied.  Nothing is muted: the verdict cache is not in the
 * kernel yet.
 *
 * Registration (normative rules of 4.11): the token is checked with
 * TOKEN_INFO before it is kept; it must have been minted by the very
 * process image that sends Register (the kernel stamps every channel
 * message with its sender's identity nonce, the token records its owner's
 * at the mint); and the session's label must be listed under brokers.
 * One registration per label: a second replaces the first.  A registration
 * ends with its session.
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
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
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
};

struct eg_session {
	LIST_ENTRY(eg_session)	 link;
	struct eg_guard		*g;
	struct fidl_bsd_connection *conn;
	pthread_t		 thr;
	char			 label[EG_LABEL_MAX];
	bool			 negotiated;
	bool			 done;		/* the thread ended (mtx) */
};

struct eg_guard {
	struct eg_config	*cfg;
	int			 q;
	uint64_t		 epoch;
	int			 stop[2];
	pthread_mutex_t		 mtx;
	TAILQ_HEAD(, eg_reg)	 regs;
	LIST_HEAD(, eg_session)	 sessions;
	uint64_t		 next_regid;
	int			 nworkers;
	pthread_t		*workers;
};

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

static const struct eg_broker_conf *
eg_broker_conf(const struct eg_config *cfg, const char *label)
{
	size_t i;

	for (i = 0; i < cfg->nbrokers; i++)
		if (strcmp(cfg->brokers[i].label, label) == 0)
			return (&cfg->brokers[i]);
	return (NULL);
}

/* g->mtx held. */
static void
eg_reg_drop(struct eg_guard *g, struct eg_reg *r)
{

	TAILQ_REMOVE(&g->regs, r, link);
	if (r->session != NULL)
		r->session = NULL;
	(void)close(r->tokenfd);
	free(r);
}

/*
 * Is this Register sent by the image that minted the token?  The kernel
 * stamps the message's sender with its per-exec identity nonce, the token
 * its owner's at the mint (dti_owner_nonce).  The kernel audit token will
 * replace the nonce (owner decision 2026-11-25): this is the one place
 * that compares them.
 */
static bool
eg_owner_matches(struct fidl_bsd_request *request,
    const struct dq_attach_token_info *ti)
{
	const struct channel_message *msg;
	const struct channel_sender *snd;

	msg = fidl_bsd_request_native(request);
	snd = msg != NULL ? channel_message_sender(msg) : NULL;
	return (snd != NULL && snd->nonce != 0 && ti->dti_owner_nonce != 0 &&
	    snd->nonce == ti->dti_owner_nonce);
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
	/* One registration per label: this one replaces any other. */
	old = eg_reg_find(g, s->label);
	if (old != NULL)
		eg_reg_drop(g, old);
	TAILQ_INSERT_TAIL(&g->regs, r, link);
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
	struct bsd_execguard_v1_Broker_Register_Result result;
	struct eg_session *s = arg;
	struct eg_guard *g = s->g;
	const struct eg_broker_conf *bc;
	struct dq_attach_token_info ti;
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
	else if ((bc = eg_broker_conf(g->cfg, s->label)) == NULL)
		error = EPERM;
	if (error == 0) {
		pthread_mutex_lock(&g->mtx);
		error = eg_register_locked(s, tokenfd, &ti, bc,
		    &result.value.response);
		pthread_mutex_unlock(&g->mtx);
	}
	if (error != 0) {
		syslog(LOG_NOTICE, "broker %s: register refused: %s", s->label,
		    strerror(error));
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
		eg_reg_drop(g, r);
		result.tag =
		    bsd_execguard_v1_Broker_Deregister_Result_response_tag;
	} else {
		result.tag = bsd_execguard_v1_Broker_Deregister_Result_err_tag;
		result.value.err = ENOENT;
	}
	pthread_mutex_unlock(&g->mtx);
	(void)bsd_execguard_v1_Broker_Deregister_reply(conn, request, &result);
}

/* One session's dispatch, apart from the workers; it ends with the session. */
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
	struct pollfd pfd[2];
	struct eg_reg *r;

	if (bsd_execguard_v1_Broker_bind(s->conn, &handlers, s) == 0) {
		for (;;) {
			pfd[0].fd = fidl_bsd_connection_fd(s->conn);
			pfd[0].events = POLLIN |
			    (fidl_bsd_connection_wants_write(s->conn) ?
			    POLLOUT : 0);
			pfd[1].fd = g->stop[0];
			pfd[1].events = POLLIN;
			if (poll(pfd, 2, INFTIM) == -1) {
				if (errno == EINTR)
					continue;
				break;
			}
			if (pfd[1].revents != 0)
				break;
			if (fidl_bsd_connection_dispatch(s->conn) != 0 ||
			    fidl_bsd_connection_error(s->conn) != 0)
				break;
		}
	}
	pthread_mutex_lock(&g->mtx);
	r = eg_reg_find(g, s->label);
	if (r != NULL && r->session == s)
		eg_reg_drop(g, r);
	s->done = true;
	pthread_mutex_unlock(&g->mtx);
	return (NULL);
}

int
eg_guard_serve_session(struct eg_guard *g, int session_fd, const char *label)
{
	struct eg_session *s;
	int error;

	struct eg_session *next;

	/* Sessions that ended are joined here, as new ones arrive. */
	pthread_mutex_lock(&g->mtx);
	for (s = LIST_FIRST(&g->sessions); s != NULL; s = next) {
		next = LIST_NEXT(s, link);
		if (!s->done)
			continue;
		LIST_REMOVE(s, link);
		pthread_mutex_unlock(&g->mtx);
		(void)pthread_join(s->thr, NULL);
		fidl_bsd_connection_destroy(s->conn);
		free(s);
		pthread_mutex_lock(&g->mtx);
		next = LIST_FIRST(&g->sessions);
	}
	pthread_mutex_unlock(&g->mtx);
	s = calloc(1, sizeof(*s));
	if (s == NULL) {
		(void)close(session_fd);
		return (ENOMEM);
	}
	s->g = g;
	strlcpy(s->label, label, sizeof(s->label));
	error = fidl_bsd_connection_create(session_fd, FIDL_BSD_SERVER,
	    &s->conn);
	if (error != 0) {
		(void)close(session_fd);
		free(s);
		return (error);
	}
	pthread_mutex_lock(&g->mtx);
	LIST_INSERT_HEAD(&g->sessions, s, link);
	pthread_mutex_unlock(&g->mtx);
	error = pthread_create(&s->thr, NULL, eg_session_main, s);
	if (error != 0) {
		pthread_mutex_lock(&g->mtx);
		LIST_REMOVE(s, link);
		pthread_mutex_unlock(&g->mtx);
		fidl_bsd_connection_destroy(s->conn);
		free(s);
	}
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

static bool
eg_prefix(const char *prefix, const char *path)
{

	return (path[0] != '\0' && strncmp(path, prefix, strlen(prefix)) == 0);
}

/*
 * The program the exec runs, as declared: the file the exec named for a
 * script, else the image, by its global name.
 */
static const char *
eg_program_path(const struct dq_exec_event *de, const struct dq_exec_strings *st)
{

	if ((de->dxe_flags & (DQ_EXEC_F_SCRIPT | DQ_EXEC_F_BINMISC)) != 0)
		return (st->named_global);
	return (st->image_global);
}

/* g->mtx held: the registered Broker that may take this exec, or NULL. */
static struct eg_reg *
eg_taker_locked(struct eg_guard *g, uint64_t id,
    const struct dq_exec_event *de, const char *label)
{
	struct eg_reg *r;
	uint32_t result;

	r = eg_reg_find(g, label);
	if (r == NULL)
		return (NULL);
	/* Offer rules 1, 6 and 2 (4.11), applied to the guard's own choice. */
	if (!eg_jail_within(de->dxe_jid, r->owner_jid) ||
	    de->dxe_parent_owner_token == r->owner_token ||
	    dq_exec_offer_check(g->q, id, r->tokenfd, &result) != 0 ||
	    result != 0)
		return (NULL);
	return (r);
}

static void
eg_decide(struct eg_guard *g, const struct dq_event *ev)
{
	const struct dq_exec_event *de;
	const struct eg_program *prog;
	const struct eg_assign *a;
	struct dq_exec_strings st;
	struct dq_exec_answer ans;
	struct eg_reg *r;
	const char *label, *path, *why;
	bool required;
	size_t i;

	dq_exec_answer_init(&ans, DQ_EXEC_PASS);
	if (dq_event_exec(ev, &de, &st) != 0) {
		syslog(LOG_ERR, "a malformed exec event: passed");
		(void)dq_reply_exec(g->q, ev->de_id, &ans);
		return;
	}
	/* Never attachable: the kernel would refuse the ATTACH. */
	if ((de->dxe_flags & (DQ_EXEC_F_TRANSITION | DQ_EXEC_F_QUEUE_OWNER |
	    DQ_EXEC_F_SUPERVISOR_IMAGE)) != 0) {
		(void)dq_reply_exec(g->q, ev->de_id, &ans);
		return;
	}
	path = eg_program_path(de, &st);
	prog = path[0] != '\0' ? eg_config_program(g->cfg, path) : NULL;
	required = prog != NULL && prog->policy == EG_POLICY_REQUIRED;
	label = NULL;
	if (prog != NULL && prog->policy == EG_POLICY_NEVER) {
		(void)dq_reply_exec(g->q, ev->de_id, &ans);
		return;
	}
	if (required)
		label = prog->label[0] != '\0' ? prog->label : NULL;
	for (i = 0; label == NULL && !required && i < g->cfg->nassigns; i++) {
		a = &g->cfg->assigns[i];
		if ((a->jid == -1 || a->jid == de->dxe_jid) &&
		    (a->uid == -1 || (uint32_t)a->uid == de->dxe_ruid) &&
		    (a->path_prefix == NULL || eg_prefix(a->path_prefix, path)))
			label = a->label;
	}
	why = NULL;
	if (label != NULL) {
		pthread_mutex_lock(&g->mtx);
		r = eg_taker_locked(g, ev->de_id, de, label);
		if (r != NULL) {
			dq_exec_answer_init(&ans, DQ_EXEC_ATTACH);
			ans.dxa_tokenfd = r->tokenfd;
			if (dq_reply_exec(g->q, ev->de_id, &ans) == 0) {
				pthread_mutex_unlock(&g->mtx);
				return;
			}
			why = strerror(errno);
		} else
			why = "no taker";
		pthread_mutex_unlock(&g->mtx);
	}
	/* No Broker took it. */
	if (required || (label != NULL && g->cfg->no_taker_deny)) {
		dq_exec_answer_init(&ans, DQ_EXEC_DENY);
		ans.dxa_errno = EACCES;
		syslog(LOG_NOTICE, "%s pid %d: %s: denied",
		    path[0] != '\0' ? path : st.named, de->dxe_pid,
		    required ? "required, no broker" : why);
	} else
		dq_exec_answer_init(&ans, DQ_EXEC_PASS);
	(void)dq_reply_exec(g->q, ev->de_id, &ans);
}

static void *
eg_worker(void *arg)
{
	struct eg_guard *g = arg;
	const struct dq_event *ev;
	struct pollfd pfd[2];
	size_t bufsize;
	ssize_t got;
	char *buf;

	bufsize = 1024 * 1024;
	buf = malloc(bufsize);
	if (buf == NULL) {
		syslog(LOG_ERR, "worker: %m");
		return (NULL);
	}
	for (;;) {
		pfd[0].fd = g->q;
		pfd[0].events = POLLIN;
		pfd[1].fd = g->stop[0];
		pfd[1].events = POLLIN;
		if (poll(pfd, 2, INFTIM) == -1) {
			if (errno == EINTR)
				continue;
			syslog(LOG_ERR, "worker: poll: %m");
			break;
		}
		if (pfd[1].revents != 0)
			break;
		/* Several workers share the queue: another may have read it. */
		if (dq_read_events(g->q, buf, bufsize, &got) != 0) {
			if (errno == EAGAIN || errno == EINTR)
				continue;
			syslog(LOG_ERR, "worker: read: %m");
			break;
		}
		for (ev = dq_event_first(buf, (size_t)got); ev != NULL;
		    ev = dq_event_next(buf, (size_t)got, ev))
			if (ev->de_op == DQ_OP_EXEC_DECIDE)
				eg_decide(g, ev);
	}
	free(buf);
	return (NULL);
}

/*
 * Bind prepared, arm, start the workers.  The configuration is the
 * guard's from here on.
 */
int
eg_guard_start(struct eg_config *cfg, struct eg_guard **gp)
{
	struct eg_guard *g;
	size_t len;
	u_int hold_max;
	int error, flags, i;

	*gp = NULL;
	g = calloc(1, sizeof(*g));
	if (g == NULL)
		return (ENOMEM);
	g->cfg = cfg;
	g->stop[0] = g->stop[1] = -1;
	TAILQ_INIT(&g->regs);
	LIST_INIT(&g->sessions);
	arc4random_buf(&g->epoch, sizeof(g->epoch));
	g->q = dq_open();
	if (g->q == -1) {
		error = errno;
		free(g);
		return (error);
	}
	if (dq_execguard_bind(g->q, DQ_EXECGUARD_F_PREPARE) != 0 ||
	    pipe2(g->stop, O_CLOEXEC) != 0) {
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
	g->nworkers = cfg->workers;
	if (g->nworkers == 0) {
		len = sizeof(hold_max);
		if (sysctlbyname("security.execguard.hold_max", &hold_max,
		    &len, NULL, 0) != 0) {
			error = errno;
			goto fail;
		}
		g->nworkers = (int)hold_max;
	}
	g->workers = calloc((size_t)g->nworkers, sizeof(*g->workers));
	if (g->workers == NULL) {
		error = ENOMEM;
		goto fail;
	}
	if (dq_execguard_arm(g->q) != 0) {
		error = errno;
		goto fail;
	}
	for (i = 0; i < g->nworkers; i++) {
		error = pthread_create(&g->workers[i], NULL, eg_worker, g);
		if (error != 0) {
			g->nworkers = i;
			eg_guard_stop(g);
			return (error);
		}
	}
	*gp = g;
	return (0);
fail:
	if (g->stop[0] != -1) {
		(void)close(g->stop[0]);
		(void)close(g->stop[1]);
	}
	free(g->workers);
	(void)close(g->q);
	free(g);
	return (error);
}

/* Stop the workers and the sessions; closing the queue ends the binding. */
void
eg_guard_stop(struct eg_guard *g)
{
	struct eg_session *s;
	struct eg_reg *r;
	int i;

	(void)write(g->stop[1], "s", 1);
	for (i = 0; i < g->nworkers; i++)
		(void)pthread_join(g->workers[i], NULL);
	while ((s = LIST_FIRST(&g->sessions)) != NULL) {
		LIST_REMOVE(s, link);
		(void)pthread_join(s->thr, NULL);
		fidl_bsd_connection_destroy(s->conn);
		free(s);
	}
	while ((r = TAILQ_FIRST(&g->regs)) != NULL)
		eg_reg_drop(g, r);
	(void)close(g->q);
	(void)close(g->stop[0]);
	(void)close(g->stop[1]);
	pthread_mutex_destroy(&g->mtx);
	free(g->workers);
	free(g);
}
