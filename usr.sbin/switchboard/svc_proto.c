/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

#include <sys/capsicum.h>
#include <sys/event.h>
#include <sys/ioctl.h>
#include <sys/procdesc.h>

#include <dev/mac_capability/mac_capability_ioctl.h>

#include <bsm/libbsm.h>
#include <channel.h>
#include <libcapbundle.h>
#include <errno.h>
#include <string.h>
#include <syslog.h>
#include <unistd.h>

#include "switchboard.h"
#include "authority.h"
#include "fd_budget.h"
#include "switchboard_audit.h"
#include "switchboard_probes.h"
#include "switchboard_svc_proto.h"

/*
 * Deliver a control reply, optionally attaching descriptors.  cap_xfer is true
 * for every delivery except a sendable session endpoint: each attached fd is
 * limited to CAP_XFER_ONCE so the single delivery send consumes it to
 * CAP_XFER_NONE at the receiver (non-forwardable).  A sendable session is left
 * at the transfer state naming_lookup() chose (CAP_XFER_UNLIMITED), so the
 * consumer may re-send it.
 */
static int
svc_channel_reply_ex(struct svc_runtime *svc, struct channel_message *request,
    uint32_t op, int status, int *fds, size_t nfds, bool cap_xfer)
{
	struct svc_reply reply;
	size_t i;

	reply.status = status;
	for (i = 0; cap_xfer && i < nfds; i++) {
		if (cap_xfer_limit(fds[i], CAP_XFER_ONCE) == -1) {
			reply.status = errno;
			fds = NULL;
			nfds = 0;
			break;
		}
	}
	if (channel_send_reply(request,
	    &(struct channel_outgoing){
		.size = sizeof(struct channel_outgoing),
		.data = &reply,
		.length = sizeof(reply),
		.fds = fds,
		.nfds = nfds
	    }) == -1) {
		int error;

		error = errno;
		syslog(LOG_WARNING, "service %s: channel reply: %m",
		    svc->manifest.label);
		SWITCHBOARD_PROBE_ERROR("svc_proto", "channel reply failed");
		/*
		 * A control reply that cannot be queued is not recoverable:
		 * the peer is waiting on this exact token.  Revoke the control
		 * channel so every waiter observes peer death instead of
		 * hanging behind a silently lost acknowledgement.
		 */
		naming_remove_owner(svc);
		svc_channel_close(svc);
		errno = error;
		return (-1);
	}
	SWITCHBOARD_PROBE_IPC_REPLY(svc->manifest.label, op, reply.status);
	svc_channel_sync_events(svc, switchboard_kq);
	return (0);
}

static int
svc_channel_reply(struct svc_runtime *svc, struct channel_message *request,
    uint32_t op, int status, int *fds, size_t nfds)
{

	return (svc_channel_reply_ex(svc, request, op, status, fds, nfds, true));
}

void
svc_channel_sync_events(struct svc_runtime *svc, int kq)
{
	struct kevent change;
	int wants;

	if (svc == NULL || svc->control_channel == NULL ||
	    svc->channel_fd < 0)
		return;
	wants = channel_wants_write(svc->control_channel);
	if (wants == -1)
		return;
	EV_SET(&change, svc->channel_fd, EVFILT_WRITE,
	    EV_ADD | (wants ? EV_ENABLE : EV_DISABLE), 0, 0, svc);
	if (kevent(kq, &change, 1, NULL, 0, NULL) == -1)
		syslog(LOG_WARNING, "service %s: update channel write event: %m",
		    svc->manifest.label);
}

int
svc_channel_send_event(struct svc_runtime *svc, const void *data,
    size_t length,
    const int *fds, size_t nfds, int kq)
{

	if (svc == NULL || svc->control_channel == NULL) {
		errno = ECONNRESET;
		return (-1);
	}
	if (channel_send_event(svc->control_channel,
	    &(struct channel_outgoing){
		.size = sizeof(struct channel_outgoing),
		.data = data,
		.length = length,
		.fds = fds,
		.nfds = nfds
	    }) == -1) {
		int error;

		error = errno;
		if (channel_error(svc->control_channel) == -1) {
			naming_remove_owner(svc);
			svc_channel_close(svc);
		}
		errno = error;
		return (-1);
	}
	svc_channel_sync_events(svc, kq);
	return (0);
}

static void
handle_ready(struct svc_runtime *svc, struct channel_message *request)
{
	int error;

	error = 0;
	if (svc->state == SVC_STATE_STARTING ||
	    svc->state == SVC_STATE_RUNNING) {
		if (svc->protocol_ready)
			error = EALREADY;
		else if (!on_demand_all_names_claimed(svc))
			error = EPROTO;
		/*
		 * Backstop of the re-key at the latch (G-3): a helper slot
		 * still keyed 0 whose READY came stamped looks once more for an
		 * attachment.  Not supervised is the normal answer and changes
		 * nothing; a role-carrying helper found attached is refused
		 * (EPERM from the latch, which stopped it: H-2).
		 */
		else if (svc->manifest.is_helper && svc->dq_gid == 0 &&
		    !svc->launch_supervised &&
		    svc_launch_token_supervised(svc) == EPERM)
			error = EACCES;
		else {
			svc->protocol_ready = true;
			/*
			 * An ambient-authority provider never enters capability mode, so
			 * the NOTE_CAPMODE boundary that normally moves the unit
			 * to RUNNING (supervisor.c) will never fire.  For such a
			 * unit its own SVC_OP_READY IS the readiness boundary:
			 * promote it to RUNNING here.  Its authority is the held
			 * system capability, not the sandbox, so no kernel-
			 * observed capability-mode entry is expected.
			 */
			if (svc->state == SVC_STATE_STARTING &&
			    svc->manifest.ambient) {
				svc->state = SVC_STATE_RUNNING;
				/*
				 * An ambient provider never crosses the
				 * NOTE_CAPMODE boundary that arms the watchdog
				 * for sandboxed units, so its SVC_OP_READY is
				 * where the liveness clock starts (no-op unless
				 * a watchdog is declared).
				 */
				arm_watchdog_timer(svc, switchboard_kq);
			}
			syslog(LOG_INFO,
			    "service %s: application reported ready%s",
			    svc->manifest.label,
			    svc->state == SVC_STATE_RUNNING ?
			    (svc->manifest.ambient ?
			    " (ambient, no sandbox)" : " after sandbox entry") :
			    "");
			if (svc->state == SVC_STATE_RUNNING)
				on_demand_check_ready(svc, switchboard_kq);
		}
	} else
		error = EBUSY;
	if (error != 0)
		syslog(LOG_WARNING,
		    "service %s: readiness rejected: %s",
		    svc->manifest.label, strerror(error));
	(void)svc_channel_reply(svc, request, SVC_OP_READY, error, NULL, 0);
}

static void
handle_quiesce_result(struct svc_runtime *svc,
    struct channel_message *request)
{
	const struct svc_quiesce_result_req *req;
	int error;

	error = 0;
	if (channel_message_length(request) != sizeof(*req))
		error = EINVAL;
	else {
		req = channel_message_data(request);
		if (req->status < 0)
			error = EINVAL;
		else if (svc->state != SVC_STATE_STOPPING ||
		    !svc->quiesce_pending)
			error = EBUSY;
	}
	(void)svc_channel_reply(svc, request, SVC_OP_QUIESCE_RESULT, error,
	    NULL, 0);
	if (error == 0)
		svc_quiesce_complete(svc, req->status, switchboard_kq);
}

static void
handle_idle(struct svc_runtime *svc, struct channel_message *request)
{
	const struct svc_idle_req *req;
	int error;

	error = 0;
	if (channel_message_length(request) != sizeof(*req))
		error = EINVAL;
	else if (svc->state != SVC_STATE_RUNNING || !svc->protocol_ready)
		error = EBUSY;
	else {
		req = channel_message_data(request);
		if (req->seconds > SVC_IDLE_MAX_SECONDS)
			error = EINVAL;
		else {
			svc->idle_timeout_sec = req->seconds;
			if (req->seconds > 0)
				arm_idle_timer(svc, switchboard_kq);
			else
				cancel_idle_timer(svc, switchboard_kq);
		}
	}
	(void)svc_channel_reply(svc, request, SVC_OP_IDLE, error, NULL, 0);
}

static void
handle_heartbeat(struct svc_runtime *svc, struct channel_message *request)
{
	const struct svc_heartbeat_req *req;
	int error;

	error = 0;
	if (channel_message_length(request) != sizeof(*req))
		error = EINVAL;
	else if (svc->state != SVC_STATE_RUNNING)
		error = EBUSY;
	else {
		req = channel_message_data(request);
		(void)req;
		/*
		 * Re-arm the liveness watchdog (a no-op when the manifest
		 * declares none — a stray heartbeat is accepted and ignored so
		 * a provider need not know whether an operator enabled one).
		 */
		SWITCHBOARD_PROBE_WATCHDOG_HEARTBEAT(svc->manifest.label);
		arm_watchdog_timer(svc, switchboard_kq);
	}
	(void)svc_channel_reply(svc, request, SVC_OP_HEARTBEAT, error, NULL, 0);
}

static void
handle_worker_channel(struct svc_runtime *svc,
    struct channel_message *request)
{
	int endpoints[2], error;

	endpoints[0] = endpoints[1] = -1;
	error = 0;
	/* Two endpoints and their two in-flight reply attachments. */
	if (switchboard_fd_budget_check(4, "private worker channel") == -1)
		error = errno;
	else if (mac_cap_create_channel(&endpoints[0], &endpoints[1]) == -1)
		error = errno != 0 ? errno : EIO;
	SWITCHBOARD_PROBE_WORKER_CHANNEL(svc->manifest.label, error);
	switchboard_audit(AUE_SWITCHBOARD_COMPONENT, getuid(), error,
	    "private worker channel svc=%s", svc->manifest.label);
	(void)svc_channel_reply(svc, request, SVC_OP_WORKER_CHANNEL, error,
	    error == 0 ? endpoints : NULL, error == 0 ? nitems(endpoints) : 0);
	if (endpoints[0] >= 0)
		close(endpoints[0]);
	if (endpoints[1] >= 0)
		close(endpoints[1]);
}

static void
handle_name_claim(struct svc_runtime *svc, struct channel_message *request)
{
	const struct svc_name_claim_req *req;
	int error;

	if (channel_message_length(request) != sizeof(*req)) {
		(void)svc_channel_reply(svc, request, SVC_OP_NAME_CLAIM,
		    EINVAL, NULL, 0);
		return;
	}
	req = channel_message_data(request);
	if ((req->flags & ~SVC_NAME_CLAIM_SENDABLE) != 0 ||
	    strnlen(req->name, sizeof(req->name)) >= sizeof(req->name)) {
		(void)svc_channel_reply(svc, request, SVC_OP_NAME_CLAIM,
		    EINVAL, NULL, 0);
		return;
	}
	error = on_demand_name_claim(svc, req->name, req->flags);
	SWITCHBOARD_PROBE_ENDPOINT_CLAIM(svc->manifest.label, req->name, error);
	switchboard_audit(AUE_SWITCHBOARD_ONDEMAND, getuid(), error,
	    "endpoint claim svc=%s name=%s", svc->manifest.label, req->name);
	if (svc_channel_reply(svc, request, SVC_OP_NAME_CLAIM, error,
	    NULL, 0) == 0 && error == 0 &&
	    svc->state == SVC_STATE_RUNNING && svc->protocol_ready)
		on_demand_check_ready(svc, switchboard_kq);
}

static void
handle_name_result(struct svc_runtime *svc, struct channel_message *request)
{
	const struct svc_name_result_req *req;
	int error;

	if (channel_message_length(request) != sizeof(*req)) {
		(void)svc_channel_reply(svc, request, SVC_OP_NAME_RESULT,
		    EINVAL, NULL, 0);
		return;
	}
	req = channel_message_data(request);
	if ((req->flags & ~SVC_NAME_RESULT_IDENTITY_V2) != 0 ||
	    req->reserved != 0 || req->status < 0 ||
	    req->status > ELAST) {
		(void)svc_channel_reply(svc, request, SVC_OP_NAME_RESULT,
		    EINVAL, NULL, 0);
		return;
	}
	if (strnlen(req->name, sizeof(req->name)) >= sizeof(req->name)) {
		(void)svc_channel_reply(svc, request, SVC_OP_NAME_RESULT,
		    ENAMETOOLONG, NULL, 0);
		return;
	}
	if (!on_demand_name_activating(svc, req->name)) {
		(void)svc_channel_reply(svc, request, SVC_OP_NAME_RESULT,
		    EPROTO, NULL, 0);
		return;
	}
	if (req->status == 0) {
		error = naming_register_identity(req->name, svc,
		    on_demand_name_sendable(svc, req->name),
		    (req->flags & SVC_NAME_RESULT_IDENTITY_V2) != 0);
		if (error == 0) {
			/*
			 * Queue the publication acknowledgement before releasing
			 * client sessions.  Channel FIFO ordering then guarantees
			 * the provider observes NAME_RESULT completion before any
			 * NEW_CLIENT event for the newly active endpoint.
			 */
			if (svc_channel_reply(svc, request,
			    SVC_OP_NAME_RESULT, 0, NULL, 0) == 0) {
				on_demand_name_ready(svc, req->name,
				    switchboard_kq);
				return;
			}
			(void)naming_unregister(req->name, svc);
			on_demand_name_failed(svc, req->name, ECONNRESET,
			    switchboard_kq);
			return;
		} else
			on_demand_name_failed(svc, req->name, error,
			    switchboard_kq);
	} else {
		/*
		 * Acknowledge the provider before reporting failure to
		 * unrelated requester channels.  The provider channel order
		 * remains independent from each requester's reply stream.
		 */
		error = svc_channel_reply(svc, request, SVC_OP_NAME_RESULT,
		    0, NULL, 0);
		if (error == -1)
			return;
		(void)naming_unregister(req->name, svc);
		on_demand_name_failed(svc, req->name, req->status,
		    switchboard_kq);
		return;
	}
	(void)svc_channel_reply(svc, request, SVC_OP_NAME_RESULT, error,
	    NULL, 0);
}

static void
handle_name_withdraw(struct svc_runtime *svc,
    struct channel_message *request)
{
	const struct svc_name_withdraw_req *req;
	int error;

	if (channel_message_length(request) != sizeof(*req)) {
		(void)svc_channel_reply(svc, request, SVC_OP_NAME_WITHDRAW,
		    EINVAL, NULL, 0);
		return;
	}
	req = channel_message_data(request);
	if (req->flags != 0) {
		(void)svc_channel_reply(svc, request, SVC_OP_NAME_WITHDRAW,
		    EINVAL, NULL, 0);
		return;
	}
	if (strnlen(req->name, sizeof(req->name)) >= sizeof(req->name)) {
		(void)svc_channel_reply(svc, request, SVC_OP_NAME_WITHDRAW,
		    ENAMETOOLONG, NULL, 0);
		return;
	}
	error = on_demand_name_withdraw(svc, req->name, switchboard_kq);
	SWITCHBOARD_PROBE_ENDPOINT_WITHDRAW(svc->manifest.label, req->name,
	    error);
	switchboard_audit(AUE_SWITCHBOARD_ONDEMAND, getuid(), error,
	    "endpoint withdraw svc=%s name=%s", svc->manifest.label,
	    req->name);
	if (error == 0)
		syslog(LOG_INFO, "service %s: endpoint %s withdrawn",
		    svc->manifest.label, req->name);
	(void)svc_channel_reply(svc, request, SVC_OP_NAME_WITHDRAW, error,
	    NULL, 0);
}

/* Returns true when on-demand state retained the request. */
static bool
handle_lookup(struct svc_runtime *svc, struct channel_message *request,
    const struct svc_domain *actual)
{
	const struct svc_lookup_req *req;
	bool sendable;
	int client_fd, error;

	if (channel_message_length(request) != sizeof(*req)) {
		(void)svc_channel_reply(svc, request, SVC_OP_LOOKUP, EINVAL,
		    NULL, 0);
		return (false);
	}
	req = channel_message_data(request);
	if (req->flags != 0) {
		(void)svc_channel_reply(svc, request, SVC_OP_LOOKUP, EINVAL,
		    NULL, 0);
		return (false);
	}
	if (strnlen(req->name, sizeof(req->name)) >= sizeof(req->name)) {
		(void)svc_channel_reply(svc, request, SVC_OP_LOOKUP,
		    ENAMETOOLONG, NULL, 0);
		return (false);
	}
	/*
	 * The reserved "helper." namespace is private to a bundle: it is
	 * reachable only through SVC_OP_HELPER_OPEN, never global lookup.
	 */
	if (strncmp(req->name, "helper.", 7) == 0) {
		(void)svc_channel_reply(svc, request, SVC_OP_LOOKUP, EACCES,
		    NULL, 0);
		return (false);
	}
	sendable = false;
	client_fd = naming_lookup_observed(req->name, svc, actual,
	    request, &error, &sendable);
	if (client_fd < 0) {
		if (error == ENOENT) {
			error = on_demand_launch(req->name, svc, actual, 0,
			    request, switchboard_kq);
			if (error == 0)
				return (true);
		}
		error = svc_lookup_status(error);
		(void)svc_channel_reply(svc, request, SVC_OP_LOOKUP, error,
		    NULL, 0);
		return (false);
	}
	(void)svc_channel_reply_ex(svc, request, SVC_OP_LOOKUP, 0,
	    &client_fd, 1, !sendable);
	close(client_fd);
	return (false);
}

/*
 * SVC_OP_HELPER_OPEN — launch and connect a private helper declared in the
 * caller's own bundle.  The helper is reached through the on-demand provider
 * machinery under a synthetic bundle-local name "helper.<bundle-id>.<unit>"
 * that global lookup rejects, so it is invisible outside its bundle.  Returns
 * true when on-demand state retained the request (reply comes later).
 *
 * The helper instance is keyed by the sender's supervision
 * (dq-supervision-follows-responsibility.md F-3.2, F-3.3): the id of the
 * dq(4) queue the sender is attached to or follows, else 0, so a supervised
 * requester never reaches an unsupervised instance and the reverse.  A sender
 * whose status cannot be read (gone) is refused ESRCH.  A request admitted by
 * the launch token (by_token) is resolved with the unit's kind and uid and
 * none of its attributes (G-2); a stamped one as before, with the unit's
 * domain for the lookup and the stamp's for the launch.
 */
static bool
handle_helper_open(struct svc_runtime *svc, struct channel_message *request,
    const struct svc_domain *actual, bool by_token, const audit_token_t *tok)
{
	const struct svc_helper_req *req;
	char synthetic[SWITCHBOARD_NAME_MAX + 1];
	struct svc_domain unattested;
	const struct svc_domain *lookup_domain, *launch_domain;
	const char *slash;
	uint64_t key;
	bool sendable;
	int client_fd, error;
	size_t blen;

	if (channel_message_length(request) != sizeof(*req)) {
		(void)svc_channel_reply(svc, request, SVC_OP_HELPER_OPEN, EINVAL,
		    NULL, 0);
		return (false);
	}
	req = channel_message_data(request);
	if (req->flags != 0 ||
	    strnlen(req->name, sizeof(req->name)) >= sizeof(req->name) ||
	    req->name[0] == '\0' || strchr(req->name, '/') != NULL ||
	    strchr(req->name, '.') != NULL || strchr(req->name, ':') != NULL) {
		(void)svc_channel_reply(svc, request, SVC_OP_HELPER_OPEN, EINVAL,
		    NULL, 0);
		return (false);
	}
	/* The caller's bundle id is the part of its label before '/'. */
	slash = strchr(svc->manifest.label, '/');
	if (slash == NULL) {
		(void)svc_channel_reply(svc, request, SVC_OP_HELPER_OPEN, EINVAL,
		    NULL, 0);
		return (false);
	}
	blen = (size_t)(slash - svc->manifest.label);
	if (snprintf(synthetic, sizeof(synthetic), "helper.%.*s.%s",
	    (int)blen, svc->manifest.label, req->name) >= (int)sizeof(synthetic)) {
		(void)svc_channel_reply(svc, request, SVC_OP_HELPER_OPEN,
		    ENAMETOOLONG, NULL, 0);
		return (false);
	}
	switch (svc_requester_dq_status(audit_token_to_pid(*tok),
	    audit_token_to_uniqueid(*tok), &key)) {
	case 1:
		break;
	case 0:
		key = 0;
		break;
	default:
		/* The sender is gone: nobody else is answered (F-3.2). */
		(void)svc_channel_reply(svc, request, SVC_OP_HELPER_OPEN,
		    ESRCH, NULL, 0);
		return (false);
	}
	if (by_token) {
		svc_domain_unattested(svc, tok, &unattested);
		lookup_domain = launch_domain = &unattested;
	} else {
		lookup_domain = &svc->domain;
		launch_domain = actual;
	}
	client_fd = naming_lookup_keyed(synthetic, svc, lookup_domain,
	    channel_message_sender(request), key, &error, &sendable);
	if (client_fd < 0) {
		if (error == ENOENT) {
			error = on_demand_launch(synthetic, svc, launch_domain,
			    key, request, switchboard_kq);
			if (error == 0)
				return (true);
		}
		error = svc_lookup_status(error);
		(void)svc_channel_reply(svc, request, SVC_OP_HELPER_OPEN, error,
		    NULL, 0);
		return (false);
	}
	(void)svc_channel_reply_ex(svc, request, SVC_OP_HELPER_OPEN, 0,
	    &client_fd, 1, !sendable);
	close(client_fd);
	return (false);
}

static void
svc_request(struct channel *channel, struct channel_message *request,
    void *context)
{
	struct svc_runtime *svc, *sender;
	struct svc_domain domain;
	audit_token_t tok;
	const uint32_t *opp;
	uint32_t op;
	bool by_token, retained;
	int error;

	(void)channel;
	svc = context;
	retained = false;
	if (channel_message_length(request) < sizeof(op)) {
		(void)svc_channel_reply(svc, request, 0, EINVAL, NULL, 0);
		goto out;
	}
	opp = channel_message_data(request);
	memcpy(&op, opp, sizeof(op));
	if (channel_message_fd_count(request) != 0 &&
	    !(op == SVC_OP_LOOKUP && channel_message_fd_count(request) == 1)) {
		(void)svc_channel_reply(svc, request, op, EINVAL, NULL, 0);
		goto out;
	}
	/*
	 * Owning the unit's control endpoint still identifies nobody; the
	 * kernel's stamp does (dq-supervision-follows-responsibility.md F-1.4,
	 * G-1).  A request on it is the unit's own in one of two forms, and in
	 * both its sender's audit token names this launch's process, in the
	 * jail it was launched in, running the launch image (the first
	 * post-exec execgen seen, never the pre-exec one):
	 *   (1) an authority stamp that resolves to this unit's current
	 *       launch;
	 *   (2) no authority stamp, from that process while it is attached
	 *       to, or follows, a dq(4) queue: the unit acting without
	 *       software authority, served with none of its grants (G-2).
	 * Anything else is EACCES.
	 */
	by_token = false;
	if (svc_authority_resolve(request, &domain, &sender) == -1 ||
	    channel_message_audit_token(request, &tok) == -1 ||
	    svc_launch_token_image(svc, &tok) != 0) {
		(void)svc_channel_reply(svc, request, op, EACCES, NULL, 0);
		goto out;
	}
	if (sender != svc) {
		error = sender != NULL ? EACCES :
		    svc_launch_token_supervised(svc);
		SWITCHBOARD_PROBE_UNIT_TOKEN(svc->manifest.label, op, error);
		if (error != 0) {
			(void)svc_channel_reply(svc, request, op, EACCES,
			    NULL, 0);
			goto out;
		}
		by_token = true;
		/* G-2: a LOOKUP is answered as the unit's own line answers it. */
		svc_domain_anonymous(&tok, &domain);
	}
	SWITCHBOARD_PROBE_IPC_RECV(svc->manifest.label, op);
	switch (op) {
	case SVC_OP_READY:
		if (channel_message_length(request) != sizeof(struct svc_ready_req))
			(void)svc_channel_reply(svc, request, op, EINVAL,
			    NULL, 0);
		else
			handle_ready(svc, request);
		break;
	case SVC_OP_NAME_RESULT:
		handle_name_result(svc, request);
		break;
	case SVC_OP_NAME_WITHDRAW:
		handle_name_withdraw(svc, request);
		break;
	case SVC_OP_NAME_CLAIM:
		handle_name_claim(svc, request);
		break;
	case SVC_OP_QUIESCE_RESULT:
		handle_quiesce_result(svc, request);
		break;
	case SVC_OP_IDLE:
		handle_idle(svc, request);
		break;
	case SVC_OP_HEARTBEAT:
		handle_heartbeat(svc, request);
		break;
	case SVC_OP_LOOKUP:
		retained = handle_lookup(svc, request, &domain);
		break;
	case SVC_OP_HELPER_OPEN:
		retained = handle_helper_open(svc, request, &domain, by_token,
		    &tok);
		break;
	case SVC_OP_WORKER_CHANNEL:
		if (channel_message_length(request) != sizeof(struct svc_req_hdr))
			(void)svc_channel_reply(svc, request, op, EINVAL,
			    NULL, 0);
		else
			handle_worker_channel(svc, request);
		break;
	case SVC_OP_ISSUE_AUTHORITY:
		/* Retired login-principal issuance; authority belongs to applications. */
		(void)svc_channel_reply(svc, request, op, ENOTSUP, NULL, 0);
		break;
	case SVC_OP_MINT_DOMAIN:
		(void)svc_channel_reply(svc, request, op, ENOTSUP, NULL, 0);
		break;
	default:
		syslog(LOG_WARNING, "service %s: unknown channel op %u",
		    svc->manifest.label, op);
		(void)svc_channel_reply(svc, request, op, ENOTSUP, NULL, 0);
		break;
	}
out:
	if (!retained)
		channel_message_free(request);
}

int
svc_channel_attach(struct svc_runtime *svc, int fd)
{
	struct channel_options options =
	    CHANNEL_OPTIONS_INITIALIZER(CHANNEL_ROLE_PROVIDER);

	if (svc == NULL || fd < 0) {
		errno = EINVAL;
		return (-1);
	}
	options.max_pending_requests = 64;
	options.max_queued_messages = 256;
	options.max_queued_bytes = 1024 * 1024;
	options.max_queued_fds = 256;
	if (channel_create(fd, &options, &svc->control_channel) == -1) {
		int error;

		error = errno;
		close(fd);
		errno = error;
		return (-1);
	}
	svc->channel_fd = channel_fd(svc->control_channel);
	if (channel_set_request_handler(svc->control_channel, svc_request,
	    svc) == -1) {
		channel_destroy(svc->control_channel);
		svc->control_channel = NULL;
		svc->channel_fd = -1;
		return (-1);
	}
	return (0);
}

void
svc_channel_close(struct svc_runtime *svc)
{

	if (svc == NULL)
		return;
	svc_authority_revoke_unit(svc);
	if (svc->control_channel != NULL)
		channel_destroy(svc->control_channel);
	else if (svc->channel_fd >= 0)
		close(svc->channel_fd);
	svc->control_channel = NULL;
	svc->channel_fd = -1;
	/* The launch token goes with the channel it was recorded for (G-1). */
	svc_launch_token_clear(svc);
}

void
supervisor_handle_channel(struct kevent *event)
{
	struct mac_capability_recvmsg_args receive;
	struct svc_runtime *svc;
	char buffer[64];

	svc = event->udata;
	if (svc->cleanup.pending && (int)event->ident == svc->cleanup.fd) {
		supervisor_cleanup_event(svc);
		return;
	}
	if ((int)event->ident == svc->coalition_fd) {
		memset(&receive, 0, sizeof(receive));
		receive.payload = buffer;
		receive.payload_len = sizeof(buffer);
		(void)ioctl(svc->coalition_fd, MAC_CAPABILITY_RECVMSG,
		    &receive);
		return;
	}
	if (svc->control_channel == NULL)
		return;
	if (event->flags & EV_EOF) {
		/* The peer hung up; errno is stale here and must not leak
		 * into the diagnostic. */
		errno = ECONNRESET;
		goto dead;
	}
	if (event->filter == EVFILT_WRITE) {
		if (channel_flush(svc->control_channel) == -1)
			goto dead;
	} else if (event->filter == EVFILT_READ) {
		if (channel_dispatch(svc->control_channel) == -1)
			goto dead;
	}
	svc_channel_sync_events(svc, switchboard_kq);
	return;
dead:
	syslog(LOG_INFO, "service %s: channel closed: %s",
	    svc->manifest.label, strerror(errno != 0 ? errno : ECONNRESET));
	naming_remove_owner(svc);
	svc_channel_close(svc);
}
