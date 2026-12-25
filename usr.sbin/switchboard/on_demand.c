/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * On-demand service launch for switchboard.
 *
 * When a service lookup arrives for a reserved name without a published
 * endpoint, launch its bundle if necessary, wait for the provider to check in
 * and activate that exact name, then broker a direct connection.
 *
 * Multiple concurrent lookups for the same service are coalesced:
 * only one launch occurs, all waiters are drained when ready.
 * Each waiter gets its own unique channel (never shared).
 */

#include <sys/types.h>
#include <sys/capsicum.h>
#include <sys/event.h>
#include <sys/ioctl.h>
#include <sys/param.h>

#include <dev/mac_capability/mac_capability_ioctl.h>

#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>

#include <libcapbundle.h>
#include <channel.h>
#include <service_runtime.h>

#include "switchboard.h"
#include "authority.h"
#include "switchboard_audit.h"
#include "switchboard_probes.h"
#include "switchboard_svc_proto.h"

#define	ON_DEMAND_TIMER_BIT	((uintptr_t)1 << (sizeof(uintptr_t) * 8 - 2))
#define	ON_DEMAND_MAX_PENDING	64

static uintptr_t od_timer_next = ON_DEMAND_TIMER_BIT | 1;

struct pending_lookup {
	struct pending_lookup	*next;
	char			 name[CAPBUNDLE_NAME_MAX + 1];
	char			 provider_label[SWITCHBOARD_LABEL_MAX];
	uid_t provider_owner_uid;
	uid_t requester_owner_uid;
	pid_t			 provider_pid;
	uint64_t		 provider_launch_id;
	uint64_t		 provider_dq_gid;	/* its instance key then */
	char			 requester_label[SWITCHBOARD_LABEL_MAX];
	pid_t			 requester_pid;
	uint64_t		 requester_launch_id;
	/*
	 * The requester unit's instance key (F-3.3): a supervised helper opens
	 * helpers too, and its label alone names only its key-0 instance.
	 */
	uint64_t		 requester_dq_gid;
	/*
	 * The domain the request was admitted with, for a requester admitted
	 * by its launch token (G-1, G-2): such a request carries no authority
	 * stamp to resolve again when the reply is brokered.
	 */
	struct svc_domain	 requester_domain;
	/*
	 * An ambient requester (a login-session lookup channel, §21) has no
	 * svc_runtime: ambient_lc identifies it and ambient_domain carries its
	 * scope by value.  NULL ambient_lc means a service-to-service requester
	 * tracked by requester_label/pid/launch_id above.
	 */
	struct svc_lookup_channel *ambient_lc;
	struct svc_domain	 ambient_domain;
	struct channel_message	*request;
	uintptr_t		 timeout_ident;
	/*
	 * Nonzero while the waiter's provider has exited and a restart may
	 * serve it (on_demand_provider_exited()): the waiter is unpinned
	 * from the dead launch (provider_pid and provider_launch_id 0) and
	 * this is the errno it is answered with if no restart comes
	 * (on_demand_restart_check()).  Its activation bound runs on.
	 */
	int			 restart_error;
};

static struct pending_lookup *pending_list;
static unsigned npending;

static bool
pending_provider_matches(const struct pending_lookup *pending,
    const struct svc_runtime *provider)
{

	if (pending == NULL || provider == NULL)
		return (false);
	/*
	 * A launched provider is named by its launch id alone (unique,
	 * svc_launch_sequence), so a helper re-keyed after its launch
	 * (dq-supervision-follows-responsibility.md G-3) keeps the waiters
	 * that caused it.
	 */
	if (pending->provider_pid > 0)
		return (pending->provider_launch_id != 0 &&
		    pending->provider_launch_id == provider->launch_id);
	/*
	 * A waiter registered while the provider's own launch was still
	 * deferred has no launch generation to pin; the label and the
	 * instance key identify whichever launch eventually satisfies it.
	 */
	return (pending->provider_owner_uid == provider->owner_uid &&
	    pending->provider_dq_gid == provider->dq_gid &&
	    strcmp(pending->provider_label, provider->manifest.label) == 0);
}

static struct svc_runtime *
pending_requester(const struct pending_lookup *pending)
{
	struct svc_runtime *requester;

	/* By its launch: a re-keyed requester keeps its replies (L4). */
	requester = svc_by_launch_id(pending->requester_launch_id);
	if (requester == NULL || requester->pid != pending->requester_pid ||
	    requester->launch_id != pending->requester_launch_id ||
	    requester->channel_fd < 0)
		return (NULL);
	return (requester);
}

/*
 * Resolve the unit whose deferred launch a request==NULL pending entry
 * represents.  The unit was never launched, so only the label identifies
 * it; a slot that moved on to another state no longer wants the launch.
 */
static struct svc_runtime *
pending_launch_waiter(const struct pending_lookup *pending)
{
	struct svc_runtime *waiter;

	waiter = svc_by_label_keyed(pending->requester_label,
	    pending->requester_owner_uid, pending->requester_dq_gid);
	if (waiter == NULL || waiter->state != SVC_STATE_STOPPED)
		return (NULL);
	return (waiter);
}

static bool
pending_for_provider_name(const struct svc_runtime *provider, const char *name)
{
	struct pending_lookup *p;

	for (p = pending_list; p != NULL; p = p->next) {
		if (strcmp(p->name, name) == 0 &&
		    pending_provider_matches(p, provider))
			return (true);
	}
	return (false);
}

static uintptr_t
next_timeout_ident(void)
{
	struct pending_lookup *p;
	uintptr_t ident;
	unsigned attempt;
	bool collision;

	/*
	 * Keep every identifier in the dedicated on-demand range and avoid
	 * reusing an identifier that is still present in the pending list.
	 * With at most ON_DEMAND_MAX_PENDING live timers, one more candidate
	 * than that is sufficient to find a free identifier.
	 */
	for (attempt = 0; attempt <= ON_DEMAND_MAX_PENDING; attempt++) {
		ident = od_timer_next;
		od_timer_next = ON_DEMAND_TIMER_BIT |
		    ((od_timer_next + 1) & (ON_DEMAND_TIMER_BIT - 1));
		if (od_timer_next == ON_DEMAND_TIMER_BIT)
			od_timer_next++;
		collision = false;
		for (p = pending_list; p != NULL; p = p->next) {
			if (p->timeout_ident == ident) {
				collision = true;
				break;
			}
		}
		if (!collision)
			return (ident);
	}
	errno = EAGAIN;
	return (0);
}

static int
arm_timeout(int kq, struct pending_lookup *pending)
{
	struct kevent kev;

	if (pending == NULL) {
		errno = EINVAL;
		return (-1);
	}
	pending->timeout_ident = next_timeout_ident();
	if (pending->timeout_ident == 0)
		return (-1);
	EV_SET(&kev, pending->timeout_ident, EVFILT_TIMER,
	    EV_ADD | EV_ONESHOT, NOTE_MSECONDS, SERVICE_ACTIVATION_TIMEOUT_MS,
	    pending);
	return (kevent(kq, &kev, 1, NULL, 0, NULL));
}

static int
provided_name_index(const struct svc_runtime *svc, const char *name)
{
	unsigned i;

	for (i = 0; i < svc->manifest.nprovides; i++)
		if (strcmp(svc->manifest.provides[i], name) == 0)
			return ((int)i);
	return (-1);
}

int
on_demand_name_claim(struct svc_runtime *svc, const char *name, uint32_t flags)
{
	int index;

	if (svc == NULL || name == NULL ||
	    (flags & ~SVC_NAME_CLAIM_SENDABLE) != 0)
		return (EINVAL);
	index = provided_name_index(svc, name);
	if (index < 0)
		return (EACCES);
	if (svc->name_state[index] != SVC_NAME_UNCLAIMED)
		return (EALREADY);
	svc->name_state[index] = SVC_NAME_INACTIVE;
	svc->name_claim_flags[index] = flags;
	return (0);
}

/*
 * The provider's declared transfer policy for a claimed name (see
 * name_claim_flags): true if delivered sessions may be forwarded.  Read when the
 * name activates and its naming entry is registered.
 */
bool
on_demand_name_sendable(const struct svc_runtime *svc, const char *name)
{
	int index;

	if (svc == NULL || name == NULL)
		return (false);
	index = provided_name_index(svc, name);
	return (index >= 0 &&
	    (svc->name_claim_flags[index] & SVC_NAME_CLAIM_SENDABLE) != 0);
}

bool
on_demand_all_names_claimed(const struct svc_runtime *svc)
{
	unsigned i;

	if (svc == NULL)
		return (false);
	for (i = 0; i < svc->manifest.nprovides; i++)
		if (svc->name_state[i] == SVC_NAME_UNCLAIMED)
			return (false);
	return (true);
}

int
on_demand_name_withdraw(struct svc_runtime *svc, const char *name, int kq)
{
	int error, index;

	if (svc == NULL || name == NULL)
		return (EINVAL);
	index = provided_name_index(svc, name);
	if (index < 0)
		return (EACCES);
	switch (svc->name_state[index]) {
	case SVC_NAME_UNCLAIMED:
		return (ENOENT);
	case SVC_NAME_ACTIVATING:
		/*
		 * Withdrawal is authoritative cancellation.  The activation
		 * event may already be queued on the provider channel; changing
		 * the state first makes any late NAME_RESULT stale, while
		 * failing retained requests gives every caller a terminal result
		 * instead of leaving an orphaned claim.
		 */
		on_demand_name_failed(svc, name, ECANCELED, kq);
		break;
	case SVC_NAME_READY:
		error = naming_unregister(name, svc);
		if (error != 0)
			return (error);
		break;
	case SVC_NAME_INACTIVE:
		break;
	default:
		return (EPROTO);
	}
	svc->name_state[index] = SVC_NAME_UNCLAIMED;
	return (0);
}

/*
 * Find an active service that provides 'name'.
 *
 * Searches sd.services[] directly by provides name, catching both
 * on-demand launches with pending lookups AND boot/reload services
 * that are already STARTING but have no pending lookup yet.
 *
 * Only instances with the instance key dq_gid are considered
 * (dq-supervision-follows-responsibility.md F-3.3): a supervised requester's
 * helper never serves an unsupervised one, nor the reverse.  Key 0 has one
 * instance per label, and the first match is taken as before; with several
 * instances of one nonzero key (G-3's existing-key rule) the most recently
 * launched is chosen.
 */
static struct svc_runtime *
find_launching_service(const char *name, uid_t owner_uid, uint64_t dq_gid)
{
	struct svc_runtime *best, *svc;
	unsigned i, j;
	bool match;

	best = NULL;
	for (i = 0; i < sd.nservices; i++) {
		svc = sd.services[i];
		if (svc->owner_uid != owner_uid || svc->dq_gid != dq_gid)
			continue;
		if (svc->state != SVC_STATE_STARTING &&
		    svc->state != SVC_STATE_RUNNING)
			continue;
		/* By provides name, or by label. */
		match = strcmp(svc->manifest.label, name) == 0;
		for (j = 0; !match && j < svc->manifest.nprovides; j++)
			match = strcmp(svc->manifest.provides[j], name) == 0;
		if (!match)
			continue;
		if (dq_gid == 0)
			return (svc);
		if (best == NULL || svc->launch_id > best->launch_id)
			best = svc;
	}
	return (best);
}

/*
 * A runtime whose restart circuit breaker has opened (it is disabled) stays in
 * the registry so an operator can inspect or explicitly start it.  It must
 * not, however, be treated like an ordinary idle-stopped provider: otherwise
 * every lookup immediately relaunches it and the advertised max_failures
 * limit is illusory.
 */
static bool
on_demand_circuit_open(const struct svc_runtime *svc)
{

	return (svc->disabled);
}

/*
 * Detect circular on-demand dependencies.
 *
 * Returns true if launching 'name' on behalf of 'requester' would
 * create a deadlock.  This happens when there is already a pending
 * lookup waiting on a name that the requester provides — meaning
 * the requester can't become ready until that lookup completes, but
 * that lookup is waiting for the requester.
 */
/*
 * Launch constraint (manifest `launch { responsible = [...] }`): refuse an
 * activation whose responsible party the unit does not allow, before any
 * process state changes.  Audited and traced like an attribute refusal.
 * Both callers answer a failed activation with ENOENT, so the wire cannot
 * tell a refusal from an unregistered name.
 */
static bool
od_launch_constraint_ok(struct svc_runtime *target, const char *name)
{
	char buf[64];
	const char *who;

	if (svc_responsible_allowed_scoped(&target->manifest, target->owner_uid,
	    &target->responsible))
		return (true);
	who = svc_responsibility_name(&target->responsible, buf, sizeof(buf));
	syslog(LOG_NOTICE, "on_demand: refusing '%s': %s does not allow %s to "
	    "cause it", name, target->manifest.label, who);
	switchboard_audit(AUE_SWITCHBOARD_ONDEMAND, getuid(), EACCES,
	    "launch constraint refused svc=%s name=%s responsible=%s",
	    target->manifest.label, name, who);
	SWITCHBOARD_PROBE_ON_DEMAND_DENY(name, target->manifest.label, who);
	svc_responsibility_clear(target);
	return (false);
}

static bool
would_deadlock(const char *name, struct svc_runtime *requester,
    uid_t provider_owner_uid)
{
	struct pending_lookup *p;
	unsigned i;

	if (requester == NULL)
		return (false);

	/*
	 * Check: is anyone waiting on a name the requester provides?
	 * If so, and the requester is still STARTING, completing that
	 * wait requires the requester to become ready first — but the
	 * requester is blocked on us.  Deadlock.
	 */
	if (requester->state != SVC_STATE_STARTING)
		return (false);

	for (p = pending_list; p != NULL; p = p->next) {
		struct svc_runtime *waiter;
		unsigned j;

		/* Is this pending lookup waiting on a name requester provides? */
		for (i = 0; i < requester->manifest.nprovides; i++) {
			if (strcmp(p->name, requester->manifest.provides[i]) != 0 ||
			    !pending_provider_matches(p, requester))
				continue;
			/*
			 * The waiter is blocked on the requester.  That alone is
			 * not a deadlock: the requester becomes ready once its own
			 * dependency 'name' resolves, and the waiter's lookup then
			 * completes.  It is a cycle only if 'name' is itself
			 * provided by that blocked waiter — requester needs 'name'
			 * (= the waiter) which cannot become ready because it is
			 * waiting on the requester.  A starting provider that pulls
			 * in an unrelated on-demand service (e.g. the audit broker)
			 * is not circular.
			 */
			waiter = svc_by_label_keyed(p->requester_label,
			    p->requester_owner_uid, p->requester_dq_gid);
			if (waiter == NULL || waiter->owner_uid != provider_owner_uid)
				continue;
			for (j = 0; j < waiter->manifest.nprovides; j++) {
				if (strcmp(waiter->manifest.provides[j],
				    name) != 0)
					continue;
				syslog(LOG_WARNING,
				    "on_demand: circular dependency detected: "
				    "'%s' needs '%s' which needs '%s'",
				    requester->manifest.label, name,
				    p->name);
				return (true);
			}
		}
	}
	return (false);
}

/*
 * Whether a send failure leaves the provider's waiters for its exit to judge:
 * the send closed the provider's channel (svc_channel_send_event()).  No
 * liveness test is made.  A dying process closes its descriptors
 * (fdescfree()) before its process descriptor reports the exit
 * (procdesc_exit()), and kill(2) finds the zombie the descriptor keeps, so
 * neither tells a provider in that window from a live one.  A live process
 * whose channel closed leaves its waiters to their activation bound.
 */
static bool
provider_channel_gone(const struct svc_runtime *provider)
{

	return (provider->channel_fd < 0);
}

/*
 * Broker a resolved lookup to a waiting requester.
 *
 * Resolves pl->name on behalf of the pending's requester and sends the reply
 * on the requester's *current* channel — never a cached fd, which may have
 * been recycled once the requester exited.  Two requester kinds are served:
 * a service-to-service requester (a live svc_runtime), and an ambient login-
 * session lookup channel (§21) that owns no svc_runtime.  A service requester
 * that exited has nobody to answer, so nothing is sent; an ambient channel
 * whose owning unit is gone is answered ECONNRESET.  Domain scope is the requester's own: a service
 * uses its channel's domain, an ambient requester the domain captured at
 * launch — so activation never widens a caller's authority.
 *
 * provider is the unit whose name became ready; the requester is connected to
 * an instance of its key (F-3.3).
 *
 * Returns OD_BROKER_DELIVERED if a client fd was delivered, OD_BROKER_ANSWERED
 * if the request was answered otherwise (or had nobody to answer), and
 * OD_BROKER_PROVIDER_GONE if the provider's channel closed under the lookup
 * (it died between its READY and the notify): then nothing was answered, the
 * caller keeps pl and its request, and the provider's exit decides whether a
 * restart may serve it (on_demand_provider_exited()).
 */
#define	OD_BROKER_DELIVERED	0
#define	OD_BROKER_ANSWERED	1
#define	OD_BROKER_PROVIDER_GONE	2

static int
on_demand_broker(struct pending_lookup *pl, struct svc_runtime *provider,
    int kq)
{
	struct channel_message *request = pl->request;
	struct svc_runtime *req_svc = NULL;
	const struct svc_domain *domain;
	struct svc_domain actual;
	bool ambient, looked_up, sendable;
	int client_fd, error;
	int32_t status;

	ambient = (pl->ambient_lc != NULL);
	if (ambient) {
		/*
		 * A pending lookup's line is still listed (a closed one
		 * dropped its lookups: on_demand_lookup_channel_gone()), so
		 * "not live" means the line is marked to be closed, while its
		 * program may still wait, with no timeout: answer as
		 * lookup_channel_request() does.
		 */
		if (!lookup_channel_is_live(pl->ambient_lc)) {
			lookup_channel_answer(pl->ambient_lc, request,
			    ECONNRESET, NULL, 0);
			channel_message_free(request);
			lookup_channel_sync_events(pl->ambient_lc, kq);
			return (OD_BROKER_ANSWERED);
		}
		/* A line names no unit: the stamp decides (below). */
		req_svc = NULL;
		domain = &pl->ambient_domain;
	} else {
		req_svc = pending_requester(pl);
		if (req_svc == NULL || req_svc->channel_fd < 0) {
			channel_message_free(request);
			return (OD_BROKER_ANSWERED);
		}
		domain = &req_svc->domain;
	}

	looked_up = true;
	if (!ambient && channel_message_authority(request) == NULL) {
		/*
		 * A unit admitted by its launch token (G-1): no authority
		 * stamp to resolve again.  It is answered with the domain it
		 * was admitted with (G-2), as its own requester.
		 */
		domain = &pl->requester_domain;
		client_fd = naming_lookup_observed_keyed(pl->name, req_svc,
		    domain, request, provider->dq_gid, &error, &sendable);
	} else if (svc_authority_resolve(request, &actual, &req_svc) == -1) {
		error = EACCES;
		client_fd = -1;
		looked_up = false;
	} else {
		domain = &actual;
		client_fd = naming_lookup_observed_keyed(pl->name, req_svc,
		    domain, request, provider->dq_gid, &error, &sendable);
	}
	/*
	 * The provider died between its READY and this notify: the failed
	 * send closed its channel and withdrew its names (or an earlier
	 * waiter's did), so the lookup failed for a reason the provider's
	 * exit has not been judged on yet.  Keep the request unanswered
	 * (provider_channel_gone()).
	 */
	if (client_fd < 0 && looked_up && provider_channel_gone(provider))
		return (OD_BROKER_PROVIDER_GONE);
	if (client_fd >= 0) {
		status = 0;
		/*
		 * A sendable session is delivered at the CAP_XFER_UNLIMITED
		 * state naming_lookup() left it (the consumer may re-send it);
		 * every other session is attenuated to CAP_XFER_ONCE so the
		 * single delivery send consumes it to CAP_XFER_NONE.
		 */
		if (!sendable && cap_xfer_limit(client_fd, CAP_XFER_ONCE) == -1)
			status = errno;
		if (ambient) {
			/* An ambient client waits with no timeout (domain.c). */
			lookup_channel_answer(pl->ambient_lc, request, status,
			    status == 0 ? &client_fd : NULL, status == 0 ? 1 : 0);
		} else if (status == 0) {
			if (channel_send_reply(request,
			    &(struct channel_outgoing){
				.size = sizeof(struct channel_outgoing),
				.data = &status,
				.length = sizeof(status),
				.fds = &client_fd,
				.nfds = 1
			    }) == -1)
				syslog(LOG_WARNING,
				    "on_demand: lookup reply with endpoint "
				    "failed: %m");
		} else if (channel_send_reply(request,
		    &(struct channel_outgoing)
		    CHANNEL_OUTGOING_INITIALIZER(&status,
		    sizeof(status))) == -1) {
			syslog(LOG_WARNING,
			    "on_demand: lookup status reply failed: %m");
		}
		close(client_fd);
		channel_message_free(request);
		if (ambient)
			lookup_channel_sync_events(pl->ambient_lc, kq);
		else
			svc_channel_sync_events(req_svc, kq);
		return (status == 0 ? OD_BROKER_DELIVERED :
		    OD_BROKER_ANSWERED);
	}
	/* Out-of-scope (EACCES) looks like unregistered (ENOENT) on the wire. */
	status = (error == EACCES) ? ENOENT : error;
	if (ambient)
		lookup_channel_answer(pl->ambient_lc, request, status, NULL, 0);
	else
		(void)channel_send_reply(request, &(struct channel_outgoing)
		    CHANNEL_OUTGOING_INITIALIZER(&status, sizeof(status)));
	channel_message_free(request);
	if (ambient)
		lookup_channel_sync_events(pl->ambient_lc, kq);
	else
		svc_channel_sync_events(req_svc, kq);
	return (OD_BROKER_ANSWERED);
}

/*
 * Send a status-only reply to a pending's requester (service or ambient),
 * flushing the appropriate channel.  Reply-only: the caller still owns and
 * frees pl->request.  A service requester that has gone away is skipped; an
 * ambient lookup is always answered (ECONNRESET when its channel's owning
 * unit is gone), since its client waits with no timeout.
 */
static void
pending_reply_status(struct pending_lookup *pl, int32_t status, int kq)
{

	if (pl->request == NULL)
		return;
	if (pl->ambient_lc != NULL) {
		/* Listed but not live: answered too (on_demand_broker()). */
		if (!lookup_channel_is_live(pl->ambient_lc))
			status = ECONNRESET;
		lookup_channel_answer(pl->ambient_lc, pl->request, status, NULL,
		    0);
		lookup_channel_sync_events(pl->ambient_lc, kq);
	} else {
		struct svc_runtime *req = pending_requester(pl);

		if (req == NULL)
			return;
		(void)channel_send_reply(pl->request, &(struct channel_outgoing)
		    CHANNEL_OUTGOING_INITIALIZER(&status, sizeof(status)));
		svc_channel_sync_events(req, kq);
	}
}

static int
send_activation(struct svc_runtime *provider, const char *name)
{
	struct svc_activate_name_msg message;

	if (provider == NULL || provider->channel_fd < 0) {
		errno = ECONNRESET;
		return (-1);
	}
	memset(&message, 0, sizeof(message));
	message.op = SVC_OP_ACTIVATE_NAME;
	strlcpy(message.name, name, sizeof(message.name));
	return (svc_channel_send_event(provider, &message, sizeof(message),
	    NULL, 0, switchboard_kq));
}

/*
 * Launch a service on demand.
 *
 * Called from svc_proto.c when naming_lookup() returns ENOENT but the
 * provides registry has a match.
 *
 * Returns 0 if launch initiated (reply deferred), otherwise the refusal: an
 * errno value (ENOENT for a name the registry lacks, EACCES for one outside
 * the requester's reach, EDEADLK for a circular activation, ...).
 */
/*
 * Launch a unit.  Every capability service a unit depends on is now reached
 * lazily at runtime (service_connect), so there is no pre-exec provider to
 * await; the launch proceeds immediately.
 */
int
svc_launch_or_await(struct svc_runtime *svc, int kq)
{
	svc_reclaim_mark_dirty();	/* a launch changes the running set */

	if (svc_exec(svc, kq) == -1)
		return (-1);
	/*
	 * A unit that died is relaunched by a backoff timer
	 * (schedule_restart()), but a lookup, an activation or a reload may
	 * start it first.  That launch is the restart the timer was waiting
	 * for: drop the timer, or it fires at a unit that is already up.
	 */
	svc_cancel_restart(svc, kq);
	return (0);
}

/*
 * dq_gid is the instance key (dq-supervision-follows-responsibility.md
 * F-3.3): the id of the queue the requester is attached to or follows, from a
 * HELPER_OPEN only, else 0.  It keys only a private helper (a "helper." name):
 * every other unit stays the one instance of its label (R-D11).
 */
static int
od_launch(const char *name, struct svc_runtime *requester,
    struct svc_lookup_channel *ambient_lc, const struct svc_domain *ambient_domain,
    uint64_t dq_gid, struct channel_message *request, int kq)
{
	char iname[SVC_INSTANCE_NAME_MAX];
	unsigned bundle_idx, service_idx;
	struct capbundle *b;
	struct capbundle_service *asvc;
	struct svc_runtime *target;
	struct pending_lookup *pl;
	struct kevent kev;
	int error;

	/* Use the same principal as immediate naming. Internal deferred launches
	 * use the registry owner; wire requests use freshly resolved authority. */
	const struct channel_sender *scope_sender = request != NULL ?
	    channel_message_sender(request) : NULL;
	uid_t lookup_uid = request != NULL ?
	    svc_authority_personal_uid(ambient_domain, scope_sender) :
	    (requester != NULL ? requester->owner_uid : (uid_t)-1);
	if (bundle_registry_lookup_for_uid(name, lookup_uid, &bundle_idx,
	    &service_idx) == -1)
		return (ENOENT);
	/* Only a private helper has instances per key. */
	if (strncmp(name, "helper.", 7) != 0)
		dq_gid = 0;

	/*
	 * IPC attributes (docs/book/src/plane/attributes.md): a requester that could
	 * not reach the endpoint once it is up must not be able to start its
	 * provider either.  Check the registry's requires against the requester's
	 * set -- a unit's own, or the set captured on the ambient session channel
	 * -- before any process state changes.  A miss is audited and returns
	 * EACCES, which every caller answers as ENOENT, so the wire cannot tell
	 * it from an unregistered name (S5, U4).
	 */
	{
		const struct svc_anoint_set *set;
		if (ambient_domain != NULL)
			set = &ambient_domain->anoint;
		else if (requester != NULL)
			set = &requester->domain.anoint;
		else
			set = NULL;
		if (od_anoint_precheck(name, set, requester != NULL ?
		    requester->manifest.label : SVC_SESSION_LABEL,
		    lookup_uid) == -1)
			return (EACCES);
	}

	/* Circular dependency detection. */
	if (would_deadlock(name, requester,
	    bundle_registry_owner_uid(bundle_idx)))
		return (EDEADLK);

	/*
	 * Reserve the bounded waiter and its timer before changing process
	 * state.  A timer-registration failure must be terminal for this
	 * lookup; otherwise the retained reply token could wait forever.
	 */
	if (npending >= ON_DEMAND_MAX_PENDING) {
		syslog(LOG_WARNING,
		    "on_demand: too many pending lookups");
		return (EAGAIN);
	}
	pl = calloc(1, sizeof(*pl));
	if (pl == NULL) {
		syslog(LOG_ERR, "on_demand: calloc pending: %m");
		return (ENOMEM);
	}
	pl->requester_owner_uid = requester != NULL ? requester->owner_uid : (uid_t)-1;
	pl->provider_owner_uid = bundle_registry_owner_uid(bundle_idx);
	strlcpy(pl->name, name, sizeof(pl->name));
	if (requester != NULL) {
		strlcpy(pl->requester_label, requester->manifest.label,
		    sizeof(pl->requester_label));
		pl->requester_pid = requester->pid;
		pl->requester_launch_id = requester->launch_id;
		pl->requester_dq_gid = requester->dq_gid;
		if (ambient_domain != NULL)
			pl->requester_domain = *ambient_domain;
	} else if (ambient_lc != NULL) {
		strlcpy(pl->requester_label, "ambient",
		    sizeof(pl->requester_label));
		pl->requester_pid = -1;
	} else {
		strlcpy(pl->requester_label, "unknown",
		    sizeof(pl->requester_label));
		pl->requester_pid = -1;
	}
	if (ambient_lc != NULL) {
		pl->ambient_lc = ambient_lc;
		pl->ambient_domain = *ambient_domain;
	}
	pl->request = request;
	if (arm_timeout(kq, pl) == -1) {
		error = errno;
		syslog(LOG_WARNING, "on_demand: kevent timer: %m");
		goto fail_waiter;
	}

	/* Check if this service is already running or being launched. */
	target = find_launching_service(name, bundle_registry_owner_uid(bundle_idx),
	    dq_gid);
	if (target == NULL) {
		/* Need to actually launch. */
		b = bundle_registry_get(bundle_idx);
		asvc = b != NULL ? capbundle_service(b, service_idx) : NULL;
		if (asvc == NULL) {
			error = ENOENT;
			goto fail_timer;
		}

		/*
		 * A boot-activated unit may already own a runtime slot that
		 * has not launched yet (or is between states).  Appending a
		 * second runtime under the same label would race the boot
		 * launch with this activation and leave one instance losing
		 * its name claims.  Launch through the existing slot instead.
		 */
		target = svc_by_label_keyed(capbundle_svc_label(asvc),
		    bundle_registry_owner_uid(bundle_idx), dq_gid);
		if (target != NULL) {
			if (target->state == SVC_STATE_STOPPED) {
				if (on_demand_circuit_open(target)) {
					syslog(LOG_NOTICE,
					    "on_demand: refusing '%s': provider '%s' "
					    "is disabled after %u failures", name,
					    target->manifest.label,
					    target->restart_count);
					error = ECANCELED;
					goto fail_timer;
				}
				svc_responsibility_decide(target, requester,
				    ambient_domain);
				svc_responsibility_requester(target, request);
				if (!od_launch_constraint_ok(target, name)) {
					error = EACCES;
					goto fail_timer;
				}
				if (svc_launch_or_await(target, kq) == -1) {
					error = errno;
					syslog(LOG_ERR,
				    "on_demand: failed to launch '%s': %m", name);
					goto fail_timer;
				}
				syslog(LOG_INFO,
				    "on_demand: launching existing unit '%s' "
				    "(requested by '%s')",
				    svc_instance_name(target, iname,
				    sizeof(iname)), pl->requester_label);
			} else {
				SWITCHBOARD_PROBE_ON_DEMAND_COALESCE(name);
			}
			goto have_target;
		}

		target = svc_unit_alloc();
		if (target == NULL) {
			error = errno;
			syslog(LOG_ERR, "on_demand: cannot launch '%s': %m",
			    name);
			goto fail_timer;
		}
		target->bundle_idx = bundle_idx;
		target->bundle_svc_idx = service_idx;
		target->dq_gid = dq_gid;

		/* Fill manifest from bundle (includes all capabilities). */
		if (capbundle_svc_fill_manifest(asvc,
		    &target->manifest) == -1) {
			syslog(LOG_ERR,
			    "on_demand: invalid bundle service '%s'",
			    capbundle_svc_label(asvc));
			free(target);
			error = EINVAL;
			goto fail_timer;
		}
		/*
		 * Same bundle-derived policy the boot loader applies: owner
		 * uid (so a per-user agent is attributed to its owner's
		 * session and managed by its owner) and the agent confinement
		 * that clamps its manifest.  Without this an on-demand agent
		 * ran un-clamped and rooted itself.
		 */
		svc_slot_apply_bundle_policy(target, bundle_idx);
		target->lookup_activated = true;

		/*
		 * A role-carrying helper for a supervised requester (F-3.4,
		 * L8) would run followed, without the roles or attributes it
		 * declared (D336).  Refused before any process state changes;
		 * the requester, a unit of the helper's own bundle, is told
		 * EPERM, unmasked.
		 */
		if (dq_gid != 0 && svc_helper_role_carrying(target)) {
			syslog(LOG_NOTICE, "on_demand: refusing '%s': "
			    "role-carrying helper '%s' for a supervised "
			    "requester (queue %ju)", name,
			    target->manifest.label, (uintmax_t)dq_gid);
			switchboard_audit(AUE_SWITCHBOARD_ONDEMAND, getuid(),
			    EPERM, "role-carrying helper refused svc=%s "
			    "name=%s queue=%ju", target->manifest.label, name,
			    (uintmax_t)dq_gid);
			free(target);
			error = EPERM;
			goto fail_timer;
		}

		/* Attribution. */
		if (requester != NULL)
			strlcpy(target->launched_by, requester->manifest.label,
			    sizeof(target->launched_by));
		else if (ambient_lc != NULL)
			strlcpy(target->launched_by, "session",
			    sizeof(target->launched_by));
		else
			strlcpy(target->launched_by, "unknown",
			    sizeof(target->launched_by));
		clock_gettime(CLOCK_MONOTONIC, &target->launch_time);
		svc_responsibility_decide(target, requester, ambient_domain);
		svc_responsibility_requester(target, request);
		if (!od_launch_constraint_ok(target, name)) {
			/*
			 * Drop the unpublished unit.  The constraint check
			 * already released any parent descriptor it held, so
			 * this leaks nothing.
			 */
			free(target);
			error = EACCES;
			goto fail_timer;
		}

		svc_unit_publish(target);

		/* Launch the service. */
		if (svc_launch_or_await(target, kq) == -1) {
			error = errno;
			syslog(LOG_ERR,
				    "on_demand: failed to launch '%s': %m", name);
			svc_remove(target);
			goto fail_timer;
		}

		(void)svc_instance_name(target, iname, sizeof(iname));
		syslog(LOG_INFO,
		    "on_demand: launching '%s' (requested by '%s')",
		    iname, target->launched_by);
		SWITCHBOARD_PROBE_ON_DEMAND_LAUNCH(name, target->launched_by);
		switchboard_audit(AUE_SWITCHBOARD_ONDEMAND, getuid(), 0,
		    "on-demand launch svc=%s requested_by=%s",
		    iname, target->launched_by);
	} else {
		SWITCHBOARD_PROBE_ON_DEMAND_COALESCE(name);
	}

have_target:
	strlcpy(pl->provider_label, target->manifest.label,
	    sizeof(pl->provider_label));
	pl->provider_dq_gid = target->dq_gid;
	if (target->cleanup.pending && target->cleanup.error != 0) {
		/*
		 * Its cleanup already failed or ran out its deadline: the
		 * unit stays down until an operator starts it, and its
		 * restart check has run.  Answer as that check would.
		 */
		error = ECONNRESET;
		goto fail_timer;
	}
	if (target->cleanup.pending && !target->cleanup.was_stopping) {
		/*
		 * The unit's process exited (not a requested stop) and its
		 * coalition is being cleaned up; pid and launch id still
		 * name the dead launch.  Wait for the next launch under the
		 * same rules as the waiters that exit left
		 * (on_demand_provider_exited()): the decision after the
		 * cleanup serves or answers this one too.  An idle or
		 * operator stop's cleanup keeps the waiter pinned, as before.
		 */
		pl->provider_pid = 0;
		pl->provider_launch_id = 0;
		pl->restart_error = ECONNRESET;
	} else {
		pl->provider_pid = target->pid;
		pl->provider_launch_id = target->launch_id;
	}
	pl->next = pending_list;
	pending_list = pl;
	npending++;
	if (target->state == SVC_STATE_RUNNING && target->protocol_ready)
		on_demand_check_ready(target, kq);

	return (0);

fail_timer:
	EV_SET(&kev, pl->timeout_ident, EVFILT_TIMER,
	    EV_DELETE, 0, 0, NULL);
	(void)kevent(kq, &kev, 1, NULL, 0, NULL);
fail_waiter:
	free(pl);
	/* A refusal is never answered as success, even with errno unset. */
	return (error != 0 ? error : EIO);
}

/*
 * Activate an on-demand name for a service-to-service requester.  Returns 0 if
 * the launch was initiated (reply deferred, request retained), otherwise the
 * refusal as an errno value (od_launch()).  requester and domain are what
 * svc_request() admitted the request as: the unit, and the domain of its
 * authority stamp or of its launch token
 * (dq-supervision-follows-responsibility.md G-1, G-2).  The stamp is not
 * resolved again here: a unit admitted by its launch token has none.  dq_gid
 * is the requester's instance key (F-3.3), nonzero from a HELPER_OPEN only.
 */
int
on_demand_launch(const char *name, struct svc_runtime *requester,
    const struct svc_domain *domain, uint64_t dq_gid,
    struct channel_message *request, int kq)
{

	return (od_launch(name, requester, NULL,
	    request != NULL ? domain : NULL, dq_gid, request, kq));
}

/*
 * Activate an on-demand name for an ambient (login-session lookup channel)
 * requester (§21). The reply is delivered over `lc`, using software authority
 * resolved from the requesting message.  Returns 0 if the launch was
 * initiated (request retained), otherwise the refusal as on_demand_launch().
 */
int
on_demand_launch_ambient(const char *name, struct svc_lookup_channel *lc,
    struct channel_message *request, int kq)
{

	struct svc_runtime *sender;
	struct svc_domain actual;

	if (svc_authority_resolve(request, &actual, &sender) == -1)
		return (EACCES);
	return (od_launch(name, sender, lc, &actual, 0, request, kq));
}

/*
 * Request activation of each pending name once the process itself is ready.
 */
void
on_demand_check_ready(struct svc_runtime *svc, int kq)
{
	struct pending_lookup *pl;
	unsigned i;
	bool pending;

	if (svc->state != SVC_STATE_RUNNING || !svc->protocol_ready)
		return;
	for (i = 0; i < svc->manifest.nprovides; i++) {
		pending = false;
		for (pl = pending_list; pl != NULL; pl = pl->next) {
			if (strcmp(pl->name, svc->manifest.provides[i]) != 0)
				continue;
			if (!pending_provider_matches(pl, svc))
				continue;
			pending = true;
		}
		if (!pending || svc->name_state[i] != SVC_NAME_INACTIVE)
			continue;
		if (send_activation(svc, svc->manifest.provides[i]) == -1) {
			int error = errno != 0 ? errno : EIO;

			/*
			 * The provider died between its READY and this
			 * activation (the failed send closed its channel):
			 * its waiters stay pinned, the name INACTIVE, and its
			 * exit fails them or keeps them for the restart, as
			 * in on_demand_name_ready().  A live channel that
			 * refused the send fails them now.
			 */
			if (provider_channel_gone(svc)) {
				syslog(LOG_WARNING, "on_demand: provider '%s' "
				    "went away before the activation of '%s'; "
				    "its waiters follow its exit",
				    svc->manifest.label,
				    svc->manifest.provides[i]);
				continue;
			}
			on_demand_name_failed(svc, svc->manifest.provides[i],
			    error, kq);
			continue;
		}
		svc->name_state[i] = SVC_NAME_ACTIVATING;
		SWITCHBOARD_PROBE_ENDPOINT_ACTIVATE(svc->manifest.label,
		    svc->manifest.provides[i]);
		switchboard_audit(AUE_SWITCHBOARD_ONDEMAND, getuid(), 0,
		    "endpoint activation requested svc=%s name=%s",
		    svc->manifest.label, svc->manifest.provides[i]);
		syslog(LOG_INFO,
		    "on_demand: activation of endpoint '%s' requested from "
		    "provider '%s'", svc->manifest.provides[i],
		    svc->manifest.label);
	}
}

bool
on_demand_name_activating(struct svc_runtime *svc, const char *name)
{
	int index;

	index = provided_name_index(svc, name);
	return (index >= 0 &&
	    svc->name_state[index] == SVC_NAME_ACTIVATING);
}

void
on_demand_name_ready(struct svc_runtime *svc, const char *name, int kq)
{
	struct pending_lookup **pp, *pl, *ready;
	struct kevent kev;
	unsigned nwaiters;
	int index;

	index = provided_name_index(svc, name);
	if (index < 0)
		return;
	svc->name_state[index] = SVC_NAME_READY;
	/*
	 * Take the waiters off pending_list first, then serve them: a
	 * deferred launch or a broker can reach code that walks or edits
	 * pending_list (a failed launch removes its unit, whose restart check
	 * answers kept waiters), which must not meet this walk's pointer.
	 */
	ready = NULL;
	pp = &pending_list;
	while ((pl = *pp) != NULL) {
		if (strcmp(pl->name, name) != 0 ||
		    !pending_provider_matches(pl, svc)) {
			pp = &pl->next;
			continue;
		}
		*pp = pl->next;
		npending--;
		pl->next = ready;
		ready = pl;
	}
	nwaiters = 0;
	while ((pl = ready) != NULL) {
		ready = pl->next;
		if (pl->request == NULL) {
			struct svc_runtime *waiter;

			/* Deferred launch: the provider this unit's
			 * peer dependencies need is now ready. */
			waiter = pending_launch_waiter(pl);
			if (waiter != NULL) {
				syslog(LOG_INFO,
				    "on_demand: provider '%s' ready; launching "
				    "deferred unit '%s'", name,
				    waiter->manifest.label);
				if (svc_launch_or_await(waiter, kq) == -1)
					syslog(LOG_ERR,
					    "on_demand: deferred launch of "
					    "'%s' failed: %m",
					    waiter->manifest.label);
			}
		} else if (on_demand_broker(pl, svc, kq) ==
		    OD_BROKER_PROVIDER_GONE) {
			/*
			 * Still pinned to this launch, still timed: its exit
			 * fails the waiter or keeps it for the restart
			 * (on_demand_provider_exited()).
			 */
			syslog(LOG_WARNING, "on_demand: provider '%s' went "
			    "away before endpoint '%s' reached its waiter; "
			    "the waiter follows its exit", svc->manifest.label,
			    name);
			pl->next = pending_list;
			pending_list = pl;
			npending++;
			continue;
		}
		EV_SET(&kev, pl->timeout_ident, EVFILT_TIMER,
		    EV_DELETE, 0, 0, NULL);
		(void)kevent(kq, &kev, 1, NULL, 0, NULL);
		free(pl);
		nwaiters++;
	}
	if (nwaiters != 0)
		SWITCHBOARD_PROBE_ON_DEMAND_READY(name, nwaiters);
	if (nwaiters != 0) {
		syslog(LOG_INFO,
		    "on_demand: activation of endpoint '%s' by provider '%s' "
		    "ready; releasing %u waiter%s", name,
		    svc->manifest.label, nwaiters, nwaiters == 1 ? "" : "s");
		switchboard_audit(AUE_SWITCHBOARD_ONDEMAND, getuid(), 0,
		    "endpoint activation ready svc=%s name=%s waiters=%u",
		    svc->manifest.label, name, nwaiters);
	}
}

void
on_demand_name_failed(struct svc_runtime *svc, const char *name, int error,
    int kq)
{
	struct pending_lookup **pp, *pl;
	struct kevent kev;
	unsigned failed;
	int index;
	int32_t status;

	index = provided_name_index(svc, name);
	if (index >= 0)
		svc->name_state[index] = SVC_NAME_INACTIVE;
	if (error <= 0)
		error = EIO;
	status = error;
	failed = 0;
	pp = &pending_list;
	while ((pl = *pp) != NULL) {
		if (strcmp(pl->name, name) != 0 ||
		    !pending_provider_matches(pl, svc)) {
			pp = &pl->next;
			continue;
		}
		pending_reply_status(pl, status, kq);
		channel_message_free(pl->request);
		EV_SET(&kev, pl->timeout_ident, EVFILT_TIMER,
		    EV_DELETE, 0, 0, NULL);
		(void)kevent(kq, &kev, 1, NULL, 0, NULL);
		*pp = pl->next;
		free(pl);
		npending--;
		failed++;
	}
	if (failed != 0) {
		syslog(LOG_WARNING,
		    "on_demand: activation of endpoint '%s' by provider '%s' "
		    "failed: %s; failing %u waiter%s", name,
		    svc->manifest.label, strerror(error), failed,
		    failed == 1 ? "" : "s");
		SWITCHBOARD_PROBE_ON_DEMAND_FAIL(name, error, failed);
		switchboard_audit(AUE_SWITCHBOARD_ONDEMAND, getuid(), error,
		    "endpoint activation failed svc=%s name=%s waiters=%u",
		    svc->manifest.label, name, failed);
	}
}

/*
 * Fail lookups immediately when their provider exits before publication.
 * Waiting for each independent timeout would hide the crash from clients and
 * retain reply tokens after the failed runtime is already gone.
 */
void
on_demand_provider_failed(struct svc_runtime *svc, int error, int kq)
{
	struct pending_lookup **pp, *pl;
	struct kevent kev;
	unsigned failed;
	int32_t status;

	if (error <= 0)
		error = ECONNRESET;
	status = error;
	failed = 0;
	pp = &pending_list;
	while (*pp != NULL) {
		pl = *pp;
		if (!pending_provider_matches(pl, svc)) {
			pp = &pl->next;
			continue;
		}

		/* Logged before the reply, so a reader of the log sees it first. */
		syslog(LOG_WARNING,
		    "on_demand: provider '%s' failed before endpoint '%s' "
		    "became ready", svc->manifest.label, pl->name);
		pending_reply_status(pl, status, kq);
		channel_message_free(pl->request);
		EV_SET(&kev, pl->timeout_ident, EVFILT_TIMER,
		    EV_DELETE, 0, 0, NULL);
		(void)kevent(kq, &kev, 1, NULL, 0, NULL);
		*pp = pl->next;
		free(pl);
		npending--;
		failed++;
	}
	if (failed != 0) {
		SWITCHBOARD_PROBE_ON_DEMAND_FAIL(svc->manifest.label, error,
		    failed);
		switchboard_audit(AUE_SWITCHBOARD_ONDEMAND, getuid(), error,
		    "on-demand provider failed svc=%s waiters=%u",
		    svc->manifest.label, failed);
	}
}

/*
 * The provider's process exited before its waiters were served.  When its
 * restart policy may relaunch it (restartable, judged by the caller from the
 * exit status), the waiters wait for that restart within their activation
 * bound (owner decision 2026-12-23, as lookups wait for SwitchBoard's answer):
 * each is unpinned from the dead launch, so the next launch of the same unit
 * (label, owner and instance key) activates and serves it.  The restart
 * decision itself comes after the coalition's cleanup; when it brings no
 * restart, on_demand_restart_check() answers the waiters with error.
 * Otherwise they fail now, as on_demand_provider_failed() does.
 */
void
on_demand_provider_exited(struct svc_runtime *svc, int error,
    bool restartable, int kq)
{
	struct pending_lookup *pl;
	unsigned parked;

	if (!restartable) {
		on_demand_provider_failed(svc, error, kq);
		return;
	}
	if (error <= 0)
		error = ECONNRESET;
	parked = 0;
	for (pl = pending_list; pl != NULL; pl = pl->next) {
		if (!pending_provider_matches(pl, svc))
			continue;
		pl->provider_pid = 0;
		pl->provider_launch_id = 0;
		pl->restart_error = error;
		parked++;
	}
	if (parked != 0) {
		syslog(LOG_INFO, "on_demand: provider '%s' exited before "
		    "serving %u waiter%s; they wait for its restart",
		    svc->manifest.label, parked, parked == 1 ? "" : "s");
		SWITCHBOARD_PROBE_ON_DEMAND_PARK(svc->manifest.label, parked);
		/* Status 0: nothing failed, the waiters wait. */
		switchboard_audit(AUE_SWITCHBOARD_ONDEMAND, getuid(), 0,
		    "on-demand provider exited svc=%s waiters=%u awaiting "
		    "restart", svc->manifest.label, parked);
	}
}

/*
 * The unit (label, owner_uid, dq_gid) left its exit handling with no restart
 * coming: answer every waiter on_demand_provider_exited() kept for it with
 * the error its exit carried.
 */
static void
on_demand_restart_abandoned(const char *label, uid_t owner_uid,
    uint64_t dq_gid, int kq)
{
	struct pending_lookup **pp, *pl;
	struct kevent kev;
	unsigned failed;
	int error;

	error = 0;
	failed = 0;
	pp = &pending_list;
	while ((pl = *pp) != NULL) {
		if (pl->restart_error == 0 || pl->provider_launch_id != 0 ||
		    pl->provider_owner_uid != owner_uid ||
		    pl->provider_dq_gid != dq_gid ||
		    strcmp(pl->provider_label, label) != 0) {
			pp = &pl->next;
			continue;
		}
		error = pl->restart_error;
		/* Logged before the reply, so a reader of the log sees it first. */
		syslog(LOG_WARNING, "on_demand: provider '%s' is not "
		    "restarted; failing the waiter for '%s'", label, pl->name);
		pending_reply_status(pl, error, kq);
		channel_message_free(pl->request);
		EV_SET(&kev, pl->timeout_ident, EVFILT_TIMER,
		    EV_DELETE, 0, 0, NULL);
		(void)kevent(kq, &kev, 1, NULL, 0, NULL);
		*pp = pl->next;
		free(pl);
		npending--;
		failed++;
	}
	if (failed != 0) {
		SWITCHBOARD_PROBE_ON_DEMAND_FAIL(label, error, failed);
		switchboard_audit(AUE_SWITCHBOARD_ONDEMAND, getuid(), error,
		    "on-demand provider not restarted svc=%s waiters=%u",
		    label, failed);
	}
}

/*
 * Answer the waiters kept for a restart of the unit (label, owner_uid,
 * dq_gid) when none is coming: the unit is gone or disabled, SwitchBoard is
 * shutting down, or the unit is stopped with no restart timer, launch,
 * postponed restart or cleanup still deciding (a cleanup that failed or ran
 * out its deadline decides nothing).  Called wherever a unit's restart may
 * end: after its exit policy, at an exec failure that disables it, at its
 * removal, when its restart timer meets the shutdown, and when its cleanup
 * fails or runs out its deadline.  The identity is passed by value because
 * the unit may already be freed.
 */
void
on_demand_restart_check(const char *label, uid_t owner_uid, uint64_t dq_gid,
    int kq)
{
	struct svc_runtime *svc;

	svc = svc_by_label_keyed(label, owner_uid, dq_gid);
	if (svc != NULL && !svc->disabled && !sd.shutting_down &&
	    (svc->state == SVC_STATE_STARTING ||
	    svc->state == SVC_STATE_RUNNING || svc->restart_pending ||
	    svc->launch != NULL ||
	    ((svc->cleanup.pending || svc->cleanup.restart) &&
	    svc->cleanup.error == 0)))
		return;
	on_demand_restart_abandoned(label, owner_uid, dq_gid, kq);
}

/*
 * A reply token belongs to one control-channel instance, not to a persistent
 * service label.  Drop its outstanding requests when that exact process
 * exits so a restarted process can never consume a stale reply.
 */
void
on_demand_requester_gone(struct svc_runtime *svc, int kq)
{
	struct pending_lookup **pp, *pl;
	struct kevent kev;
	unsigned canceled;

	canceled = 0;
	pp = &pending_list;
	while (*pp != NULL) {
		pl = *pp;
		if (pl->requester_pid != svc->pid ||
		    pl->requester_launch_id != svc->launch_id ||
		    strcmp(pl->requester_label, svc->manifest.label) != 0 ||
		    pl->requester_owner_uid != svc->owner_uid) {
			pp = &pl->next;
			continue;
		}
		/*
		 * An ambient lookup's reply goes to its own lookup channel,
		 * which may outlive the unit it was resolved to (a descendant
		 * that inherited the route).  Its client waits with no
		 * timeout, so answer it.
		 */
		if (pl->ambient_lc != NULL) {
			lookup_channel_answer(pl->ambient_lc, pl->request,
			    ECONNRESET, NULL, 0);
			lookup_channel_sync_events(pl->ambient_lc, kq);
		}
		EV_SET(&kev, pl->timeout_ident, EVFILT_TIMER,
		    EV_DELETE, 0, 0, NULL);
		(void)kevent(kq, &kev, 1, NULL, 0, NULL);
		channel_message_free(pl->request);
		*pp = pl->next;
		free(pl);
		npending--;
		canceled++;
	}
	if (canceled != 0) {
		syslog(LOG_INFO,
		    "on_demand: canceled %u pending lookup%s for exited "
		    "requester '%s' (pid %jd, launch %ju)",
		    canceled, canceled == 1 ? "" : "s", svc->manifest.label,
		    (intmax_t)svc->pid, (uintmax_t)svc->launch_id);
		SWITCHBOARD_PROBE_ON_DEMAND_CANCEL(svc->manifest.label,
		    svc->pid, svc->launch_id, canceled);
		switchboard_audit(AUE_SWITCHBOARD_ONDEMAND, getuid(), ECANCELED,
		    "on-demand requester gone svc=%s pid=%jd launch=%ju "
		    "waiters=%u", svc->manifest.label, (intmax_t)svc->pid,
		    (uintmax_t)svc->launch_id, canceled);
	}
}

/*
 * Drop every pending lookup parked on an ambient lookup channel that is being
 * torn down (its login session ended).  The retained request tokens reference
 * that channel, so they must be released before the channel is destroyed; the
 * channel is going away, so there is nobody to reply to — just free and remove.
 * Called from domain.c lookup_channel_close() before the channel is freed.
 */
void
on_demand_lookup_channel_gone(struct svc_lookup_channel *lc, int kq)
{
	struct pending_lookup **pp, *pl;
	struct kevent kev;
	unsigned canceled;

	canceled = 0;
	pp = &pending_list;
	while (*pp != NULL) {
		pl = *pp;
		if (pl->ambient_lc != lc) {
			pp = &pl->next;
			continue;
		}
		EV_SET(&kev, pl->timeout_ident, EVFILT_TIMER,
		    EV_DELETE, 0, 0, NULL);
		(void)kevent(kq, &kev, 1, NULL, 0, NULL);
		channel_message_free(pl->request);
		*pp = pl->next;
		free(pl);
		npending--;
		canceled++;
	}
	if (canceled != 0)
		syslog(LOG_INFO,
		    "on_demand: canceled %u pending lookup%s for closed ambient "
		    "channel", canceled, canceled == 1 ? "" : "s");
}

/*
 * Handle on-demand timeout.
 * Reply ETIMEDOUT to all waiters for the timed-out service.
 */
void
on_demand_timeout(uintptr_t ident, int kq)
{
	struct pending_lookup **pp, *pl;
	char expired_name[CAPBUNDLE_NAME_MAX + 1];
	char expired_provider[SWITCHBOARD_LABEL_MAX];
	uid_t expired_owner_uid;
	pid_t expired_pid;
	uint64_t expired_launch_id;

	pp = &pending_list;
	while (*pp != NULL) {
		pl = *pp;
		if (pl->timeout_ident != ident) {
			pp = &(*pp)->next;
			continue;
		}

		syslog(LOG_WARNING,
		    "on_demand: timeout waiting for '%s' (requested by '%s')",
		    pl->name, pl->requester_label);
		SWITCHBOARD_PROBE_ON_DEMAND_TIMEOUT(pl->name);
		strlcpy(expired_name, pl->name, sizeof(expired_name));
		strlcpy(expired_provider, pl->provider_label,
		    sizeof(expired_provider));
		expired_owner_uid = pl->provider_owner_uid;
		expired_pid = pl->provider_pid;
		expired_launch_id = pl->provider_launch_id;

		/* Send ETIMEDOUT reply.  Re-resolve the requester by
		 * label — the original channel_fd may be stale if the
		 * requester was restarted since the lookup.  Deferred
		 * launches carry no request; the unit simply stays
		 * stopped and a later demand may retry it. */
		if (pl->request != NULL) {
			pending_reply_status(pl, ETIMEDOUT, kq);
			channel_message_free(pl->request);
		}

		/* Remove from list. */
		*pp = pl->next;
		free(pl);
		npending--;
		{
			struct svc_runtime *target;

			/* By its launch: a label may name several (G-3, H-4). */
			target = svc_by_launch_id(expired_launch_id);
			if (target != NULL && target->lookup_activated &&
			    target->owner_uid == expired_owner_uid &&
			    strcmp(target->manifest.label,
			    expired_provider) == 0 &&
			    target->state == SVC_STATE_STARTING &&
			    target->pid == expired_pid &&
			    target->launch_id == expired_launch_id &&
			    !pending_for_provider_name(target, expired_name)) {
				syslog(LOG_WARNING,
				    "on_demand: stopping unready '%s'",
				    target->manifest.label);
				target->remove_pending = true;
				svc_graceful_stop(target, kq);
			}
		}
		return;  /* timer is per-entry, so just one match */
	}
}

/*
 * Check if a kevent is an on-demand timer.
 */
bool
on_demand_is_timer(uintptr_t ident)
{

	return ((ident & ON_DEMAND_TIMER_BIT) != 0);
}

/*
 * Tear down on-demand state: reply ESHUTDOWN to all pending waiters
 * and cancel their timers.
 */
void
on_demand_teardown(int kq)
{
	struct pending_lookup *pl, *next;
	struct kevent kev;

	for (pl = pending_list; pl != NULL; pl = next) {
		next = pl->next;

		/* Send error reply.  Re-resolve the requester by label and use
		 * only its current channel fd; if it is gone there is nobody to
		 * answer, so do not write to a possibly-recycled fd. */
		{
			struct svc_runtime *req;

			req = pending_requester(pl);
			if (req != NULL) {
				int32_t status = ESHUTDOWN;

				(void)channel_send_reply(pl->request,
				    &(struct channel_outgoing)
				    CHANNEL_OUTGOING_INITIALIZER(&status,
				    sizeof(status)));
				svc_channel_sync_events(req, kq);
			}
			channel_message_free(pl->request);
		}

		/* Cancel timeout timer. */
		EV_SET(&kev, pl->timeout_ident, EVFILT_TIMER,
		    EV_DELETE, 0, 0, NULL);
		(void)kevent(kq, &kev, 1, NULL, 0, NULL);

		free(pl);
	}
	pending_list = NULL;
	npending = 0;
}

/* Cleanup is demand for a registered provider, without creating a client session. */
int
svc_activate_cleanup_provider(const char *label, int kq)
{
	struct svc_runtime *svc = svc_by_label(label);
	if (sd.shutting_down)
		return (errno = ESHUTDOWN, -1);
	for (unsigned bi = 0; bi < bundle_registry_count(); bi++) {
		struct capbundle *b = bundle_registry_get(bi);
		if (b == NULL || bundle_registry_owner_uid(bi) != (uid_t)-1)
			continue;
		for (unsigned si = 0; si < capbundle_nservices(b); si++) {
			struct capbundle_service *asvc = capbundle_service(b, si);
			if (asvc == NULL || strcmp(capbundle_svc_label(asvc), label) != 0)
				continue;
			/* Search the current active registry even for a retained runtime
			 * slot: a disabled provider must not be revived by cleanup. */
			if (svc != NULL) {
				if (svc->state != SVC_STATE_STOPPED || svc->remove_pending ||
				    on_demand_circuit_open(svc))
					return (0);
				svc->bundle_idx = bi;
				svc->bundle_svc_idx = si;
				return (svc_launch_or_await(svc, kq));
			}
			if ((svc = svc_unit_alloc()) == NULL)
				return (-1);
			if (capbundle_svc_fill_manifest(asvc,
			    &svc->manifest) == -1) {
				free(svc);
				return (errno = EINVAL, -1);
			}
			svc->bundle_idx = bi;
			svc->bundle_svc_idx = si;
			svc_slot_apply_bundle_policy(svc, bi);
			strlcpy(svc->launched_by, "cleanup", sizeof(svc->launched_by));
			svc_unit_publish(svc);
			return (svc_launch_or_await(svc, kq));
		}
	}
	return (errno = ENOENT, -1);
}

/*
 * The token path's first success for this launch
 * (dq-supervision-follows-responsibility.md G-3, H-2): the launched process
 * of svc is attached to, or follows, queue qgid, and its messages carry no
 * authority stamp.  A private helper still keyed 0 (attached at its exec's
 * commit by the exec guard, after its launch gate) is re-keyed to qgid before
 * the message is handled, so its names register under the final key and a
 * key-0 request never reaches it again; the key-0 waiters that caused its
 * launch stay matched by launch id.  A role-carrying helper is refused
 * instead (EPERM, nothing latched): every waiter of this launch is answered
 * EPERM and the slot is stopped.  Every other unit keeps its key: a shared
 * unit attached at its commit stays the one instance (R-D11).  0 to latch.
 */
int
svc_launch_token_latch(struct svc_runtime *svc, uint64_t qgid)
{

	if (!svc->manifest.is_helper || svc->dq_gid != 0)
		return (0);
	if (svc_helper_role_carrying(svc)) {
		syslog(LOG_ERR, "service %s: role-carrying helper attached at "
		    "its commit; stopped", svc->manifest.label);
		on_demand_provider_failed(svc, EPERM, switchboard_kq);
		svc_graceful_stop(svc, switchboard_kq);
		return (EPERM);
	}
	svc_rekey(svc, qgid);
	return (0);
}
