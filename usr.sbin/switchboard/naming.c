/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * Reverse-domain-name service registry.
 *
 * Services register names (e.g., "org.5bsd.sshd") via their channel
 * to switchboard.  Clients look up names and receive a channel
 * endpoint to the named service.  switchboard brokers the connection
 * by minting a new channel from its delegated channel service and pushing
 * one end to each
 * party.
 *
 * The registry is a simple hash table keyed by name.  Entries are
 * auto-removed when the owning service exits.
 */

#include <sys/types.h>
#include <sys/capsicum.h>

#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <unistd.h>

#include <channel.h>
#include <libservice.h>

#include "switchboard.h"
#include "scope_identity.h"
#include "authority.h"
#include "switchboard_ctl.h"
#include "fd_budget.h"
#include "switchboard_probes.h"
#include "switchboard_svc_proto.h"

/* The requester identity a login session carries (no policy file). */
#define	NAMING_SESSION_LABEL	SVC_SESSION_LABEL

#define	NAMING_HASH_SIZE	64
#define	NAMING_MAX_PER_SERVICE	32

struct naming_entry {
	struct naming_entry	*next;
	char			 name[SWITCHBOARD_NAME_MAX + 1];
	struct svc_runtime	*owner;		/* owning service */
	bool			 identity_v2;	/* extended NEW_CLIENT negotiated */
	bool			 sendable;	/* provider allows session forwarding */
	enum svc_domain_kind	 domain;	/* SYSTEM (default) or CONTROL */
};

static struct naming_entry *naming_hash[NAMING_HASH_SIZE];
static unsigned naming_total;

static unsigned
name_hash(const char *name)
{

	return (switchboard_hash_djb2(name) % NAMING_HASH_SIZE);
}

/*
 * Validate reverse-domain name format.
 * Must have at least one dot, only alphanumerics/dots/hyphens/underscores,
 * no leading/trailing dots, no consecutive dots.
 */
static bool
name_valid(const char *name)
{
	size_t len;
	bool has_dot;
	const char *p;

	len = strlen(name);
	if (len == 0 || len > SWITCHBOARD_NAME_MAX)
		return (false);
	if (name[0] == '.' || name[len - 1] == '.')
		return (false);

	has_dot = false;
	for (p = name; *p != '\0'; p++) {
		if (*p == '.') {
			if (p > name && *(p - 1) == '.')
				return (false);	/* consecutive dots */
			has_dot = true;
		} else if (!((*p >= 'a' && *p <= 'z') ||
		    (*p >= 'A' && *p <= 'Z') ||
		    (*p >= '0' && *p <= '9') ||
		    *p == '-' || *p == '_')) {
			return (false);
		}
	}
	return (has_dot);
}

/*
 * The entry for name in owner_uid's namespace whose owner has the instance
 * key dq_gid (dq-supervision-follows-responsibility.md F-3.3): entries read
 * the key from their owner, so a helper re-keyed after it registered moves
 * with its names.  Key 0 has one entry per name; several owners of one
 * helper name under one nonzero key (G-3's existing-key rule) give the
 * owner launched most recently.
 */
static struct naming_entry *
naming_find_keyed(const char *name, uid_t owner_uid, uint64_t dq_gid)
{
	struct naming_entry *best, *e;
	unsigned h;

	best = NULL;
	h = name_hash(name);
	for (e = naming_hash[h]; e != NULL; e = e->next) {
		if (strcmp(e->name, name) != 0 ||
		    e->owner->owner_uid != owner_uid ||
		    e->owner->dq_gid != dq_gid)
			continue;
		if (dq_gid == 0)
			return (e);
		if (best == NULL || e->owner->launch_id > best->owner->launch_id)
			best = e;
	}
	return (best);
}

/* The first entry for name in owner_uid's namespace, of any instance key. */
static struct naming_entry *
naming_find_any_key(const char *name, uid_t owner_uid)
{
	struct naming_entry *e;

	for (e = naming_hash[name_hash(name)]; e != NULL; e = e->next)
		if (strcmp(e->name, name) == 0 &&
		    e->owner->owner_uid == owner_uid)
			return (e);
	return (NULL);
}

static struct naming_entry *
naming_find_scoped(const char *name, uid_t owner_uid)
{

	return (naming_find_keyed(name, owner_uid, 0));
}

static struct naming_entry *
naming_find(const char *name)
{
	return (naming_find_scoped(name, (uid_t)-1));
}

static struct naming_entry *
naming_find_for_uid_keyed(const char *name, uid_t sender_uid, uint64_t dq_gid)
{
	struct naming_entry *e = naming_find_keyed(name, (uid_t)-1, dq_gid);
	return (e != NULL || sender_uid == (uid_t)-1 ? e :
	    naming_find_keyed(name, sender_uid, dq_gid));
}

/*
 * Report whether a name is currently registered, without creating a
 * session.  Used to decide launch deferral for lazy peer consumers.
 */
bool
naming_exists(const char *name)
{

	return (name != NULL && naming_find(name) != NULL);
}

/*
 * Count names owned by a service.
 */
static unsigned
naming_count_owner(struct svc_runtime *owner)
{
	struct naming_entry *e;
	unsigned i, count;

	count = 0;
	for (i = 0; i < NAMING_HASH_SIZE; i++) {
		for (e = naming_hash[i]; e != NULL; e = e->next) {
			if (e->owner == owner)
				count++;
		}
	}
	return (count);
}

int
naming_register(const char *name, struct svc_runtime *owner, bool sendable)
{

	return (naming_register_identity(name, owner, sendable, false));
}

int
naming_register_identity(const char *name, struct svc_runtime *owner,
    bool sendable, bool identity_v2)
{
	struct naming_entry *e;
	unsigned h;

	if (!name_valid(name)) {
		syslog(LOG_WARNING, "naming: invalid name '%s' from '%s'",
		    name, owner->manifest.label);
		SWITCHBOARD_PROBE_NAMING_DENY(name, EINVAL);
		return (EINVAL);
	}

	/*
	 * Authorization is exact: runtime identity never implies a public
	 * endpoint.  Every exposed name must appear in provides[].
	 */
	{
		unsigned j;
		bool found;

		found = false;
		for (j = 0; j < owner->manifest.nprovides; j++) {
			if (strcmp(owner->manifest.provides[j], name) == 0) {
				found = true;
				break;
			}
		}
		if (!found) {
			syslog(LOG_WARNING,
			    "naming: '%s' denied: not in provides[] "
			    "for '%s'", name, owner->manifest.label);
			SWITCHBOARD_PROBE_NAMING_DENY(name, EACCES);
			return (EACCES);
		}
	}

	/*
	 * Per-service limit prevents resource exhaustion.
	 */
	if (naming_count_owner(owner) >= NAMING_MAX_PER_SERVICE) {
		syslog(LOG_WARNING,
		    "naming: '%s' hit registration limit (%d)",
		    owner->manifest.label, NAMING_MAX_PER_SERVICE);
		return (ENOSPC);
	}

	/* Already this owner's. */
	h = name_hash(name);
	for (e = naming_hash[h]; e != NULL; e = e->next)
		if (e->owner == owner && strcmp(e->name, name) == 0) {
			e->identity_v2 = identity_v2;
			return (0);
		}
	/* The instance key is the owner's (F-3.3). */
	e = naming_find_keyed(name, owner->owner_uid, owner->dq_gid);
	/*
	 * Two instances of one private helper under one queue key and owner
	 * (G-3's existing-key rule: a helper re-keyed at its latch to a key
	 * that already had an instance) both serve the name: both are
	 * supervised by that queue.  Every other name has one owner per key.
	 */
	if (e != NULL && owner->dq_gid != 0 &&
	    strncmp(name, "helper.", 7) == 0)
		e = NULL;
	/*
	 * Never publish a personal shadow of a global runtime name: a global
	 * entry of that name under any key refuses it, as before keys.
	 */
	if (e == NULL && owner->owner_uid != (uid_t)-1)
		e = naming_find_any_key(name, (uid_t)-1);
	if (e != NULL) {
		syslog(LOG_WARNING,
		    "naming: '%s' already registered (requested by '%s')",
		    name, owner->manifest.label);
		return (EEXIST);
	}

	e = calloc(1, sizeof(*e));
	if (e == NULL) {
		SWITCHBOARD_PROBE_ERROR("naming", "register alloc failed");
		return (ENOMEM);
	}

	strlcpy(e->name, name, sizeof(e->name));
	e->owner = owner;
	e->sendable = sendable;
	e->identity_v2 = identity_v2;
	/*
	 * A name in the reserved ".Control" namespace registers in the CONTROL
	 * domain: it is invisible to SYSTEM/USER lookups and resolvable only by
	 * a held CONTROL channel.  Everything else is a SYSTEM name.
	 */
	e->domain = name_is_control(name) ? SVC_DOMAIN_CONTROL : SVC_DOMAIN_SYSTEM;

	h = name_hash(name);
	e->next = naming_hash[h];
	naming_hash[h] = e;

	naming_total++;
	syslog(LOG_INFO, "naming: '%s' registered by '%s'",
	    name, owner->manifest.label);
	SWITCHBOARD_PROBE_NAMING_REGISTER(name, owner->manifest.label);
	SWITCHBOARD_PROBE_NAMING_COUNT(naming_total);
	return (0);
}

int
naming_unregister(const char *name, struct svc_runtime *owner)
{
	struct naming_entry **pp, *e;
	unsigned h;

	h = name_hash(name);
	/*
	 * The owner's own entry; another instance of the same key may own
	 * the same helper name (G-3), and other keys' entries are others'.
	 */
	for (pp = &naming_hash[h]; (e = *pp) != NULL; pp = &e->next)
		if (e->owner == owner && strcmp(e->name, name) == 0)
			break;
	if (e == NULL) {
		e = naming_find_keyed(name, owner->owner_uid, owner->dq_gid);
		if (e == NULL)
			return (ENOENT);
		syslog(LOG_WARNING, "naming: '%s' unregister denied: "
		    "owned by '%s', requested by '%s'", name,
		    e->owner->manifest.label, owner->manifest.label);
		return (EPERM);
	}
	*pp = e->next;
	free(e);
	naming_total--;
	syslog(LOG_INFO, "naming: '%s' unregistered", name);
	SWITCHBOARD_PROBE_NAMING_UNREGISTER(name);
	SWITCHBOARD_PROBE_NAMING_COUNT(naming_total);
	return (0);
}

/*
 * Remove all names owned by a service.
 * Called when a service exits.
 */
void
naming_remove_owner(struct svc_runtime *owner)
{
	struct naming_entry **pp, *e;
	unsigned i;

	for (i = 0; i < NAMING_HASH_SIZE; i++) {
		pp = &naming_hash[i];
		while ((e = *pp) != NULL) {
			if (e->owner == owner) {
				syslog(LOG_INFO,
				    "naming: '%s' auto-unregistered "
				    "(owner '%s' exited)",
				    e->name, owner->manifest.label);
				*pp = e->next;
				free(e);
				naming_total--;
			} else {
				pp = &e->next;
			}
		}
	}
	SWITCHBOARD_PROBE_NAMING_COUNT(naming_total);
}

/*
 * Look up a name and broker a connection.
 *
 * Creates a new channel through switchboard's delegated channel factory, pushes
 * one end to the provider
 * service (SVC_OP_NEW_CLIENT notification), and returns the other
 * end to the caller.
 *
 * Returns the client's fd on success, -1 on failure (sets *errp).
 *
 * domain scopes the requesting channel (§22): SVC_DOMAIN_SYSTEM resolves every
 * registered name, while a narrowed domain resolves only names in its scope.
 * The scope check runs FIRST, before the registry is consulted, so a name that
 * is out of scope is reported as ENOENT indistinguishably from a name that was
 * never registered — the requester learns nothing about names it may not see.
 * requester is the owning unit for a unit control channel and NULL for a
 * minted domain channel that has no backing process; the self-connection guard
 * applies only when there is a requester.  Per-name authorization in the
 * provider is unchanged: domain scoping narrows discovery, it never grants
 * access.
 */
/* Control admission uses software authority, independently of launch style.
 * Read-only inventory needs an attributed caller; mutations also need the
 * management attribute and the corresponding held right. */
static int
naming_lookup_self_control(const char *name, struct svc_runtime *requester,
    const struct svc_domain *domain, const struct channel_sender *sender,
    bool capsule_relay, int *errp)
{
	int provider_end, client_end;
	uint64_t rights;
	bool management_eligible;

	(void)sender;
	(void)requester;
	if (domain == NULL || domain->authority_identity == 0) {
		/* Route possession alone is not software authority. */
		*errp = EACCES;
		return (-1);
	}
	management_eligible = svc_anoint_holds(&domain->anoint,
	    SVC_ANOINT_SWITCHBOARD_ADMIN);
	rights = management_eligible ? SVC_RIGHTS_ALL :
	    (SVC_RIGHTS_ALL & ~SVC_RIGHTS_ADMIN);
	SWITCHBOARD_PROBE_ANOINT_ALLOW(name, NAMING_SESSION_LABEL,
	    management_eligible ? 1U : 0U);
	if (switchboard_fd_budget_check(2, "capability control connection") == -1) {
		*errp = errno;
		return (-1);
	}
	if (mac_cap_create_channel(&provider_end, &client_end) != 0) {
		*errp = errno != 0 ? errno : EIO;
		return (-1);
	}
	/* Control channel is non-forwardable: single delivery, no re-send. */
	if (cap_xfer_limit(client_end, CAP_XFER_ONCE) == -1) {
		close(provider_end);
		close(client_end);
		*errp = ENOTCAPABLE;
		return (-1);
	}
	if (svc_authority_bind_invocation(domain, client_end) == -1) {
		*errp = errno;
		close(provider_end);
		close(client_end);
		return (-1);
	}
	if (sctl_adopt_channel(provider_end, rights, domain->uid,
	    capsule_relay) == -1) {
		/* adopt() took ownership of provider_end (closed on failure). */
		close(client_end);
		*errp = errno != 0 ? errno : EIO;
		return (-1);
	}
	return (client_end);
}

static int
naming_lookup_impl(const char *name, struct svc_runtime *requester,
    const struct svc_domain *domain, const struct channel_sender *sender,
    const struct channel_message *request, uint64_t dq_gid, int *errp, bool *sendablep)
{
	audit_token_t token;
	struct naming_entry *e;
	struct svc_runtime *provider;
	struct svc_new_client_msg notify;
	const char (*requires)[SWITCHBOARD_LABEL_MAX];
	char registry_requires[SWITCHBOARD_MAX_REQUIRES][SWITCHBOARD_LABEL_MAX];
	unsigned nrequires;
	int provider_end, client_end;
	uid_t sender_uid = svc_authority_personal_uid(domain, sender);
	/*
	 * root-load.ucl names the endpoints that act (BSDExtension RootLoad) for
	 * the same senders; they are admitted the same way.
	 * root-query.ucl: a read-only endpoint resolves for a UID 0 sender that
	 * holds no software authority and is not a switchboard unit (a root
	 * login shell, a cron job).  This adds only visibility of the listed
	 * names; the session gets no administrative rights (below) and the
	 * provider serves the name read-only.
	 */
	bool root_load = requester == NULL &&
	    svc_authority_root_load(domain, sender, name);
	bool root_query = root_load || (requester == NULL &&
	    svc_authority_root_query(domain, sender, name));

	if (sendablep != NULL)
		*sendablep = false;

	if (!svc_authority_permits(domain, name)) {
		*errp = EACCES;
		return (-1);
	}

	/*
	 * switchboard self-serves two spine control names with no provider process:
	 * its own control plane (P3, handled in-process) and the system lifecycle
	 * plane (P4b, relayed to capsule). Each channel is bound to the requesting
	 * invocation. Protected mode requires independent session rights in addition
	 * to the software attribute; development mode retains software admission.
	 */
	if (strcmp(name, SWITCHBOARD_CONTROL_NAME) == 0)
		return (naming_lookup_self_control(name, requester, domain,
		    sender, false, errp));
	if (strcmp(name, SWITCHBOARD_LIFECYCLE_NAME) == 0)
		return (naming_lookup_self_control(name, requester, domain,
		    sender, true, errp));

	/* Only the instances of the requester's key (F-3.3). */
	e = naming_find_for_uid_keyed(name, sender_uid, dq_gid);
	/* A name becomes visible only after its independent activation succeeds. */
	if (e == NULL || !e->owner->protocol_ready ||
	    e->owner->state != SVC_STATE_RUNNING) {
		/*
		 * Not registered.  Decide whether this channel may on-demand the
		 * name (ENOENT, on-demand-eligible) or is out of scope (EACCES,
		 * fail fast -- the caller maps EACCES to ENOENT on the wire, so a
		 * client still cannot tell out-of-scope from unregistered).
		 *
		 * The control plane and the service plane never cross: a control
		 * name may be on-demanded only by a CONTROL channel, and a CONTROL
		 * channel may on-demand only control names.  Crossing that line is
		 * out of scope and must NOT trigger a launch -- otherwise a plain
		 * SYSTEM channel could force-launch a control provider it can
		 * never reach (an existence/side-effect leak).  Within the service
		 * plane, USER visibility (manifest visible) still gates
		 * on-demand as before.
		 */
		{
			bool ctrl_name = name_is_control(name);
			bool ctrl_chan = (domain != NULL &&
			    domain->kind == SVC_DOMAIN_CONTROL);

			if (ctrl_name != ctrl_chan)
				*errp = EACCES;		/* cross-plane */
			else if (ctrl_name)
				*errp = ENOENT;		/* control<->control */
			else
				*errp = root_query ||
				    svc_domain_resolves_scoped(domain, name, sender_uid) ?
				    ENOENT : EACCES;	/* service plane */
		}
		return (-1);
	}

	/*
	 * Registered: enforce the channel's domain against the NAME's registered
	 * domain.  This is the structural separation between the SYSTEM/USER
	 * service plane and the CONTROL admin plane -- a control name resolves
	 * only through a CONTROL channel, and a CONTROL channel resolves only
	 * control names.  An out-of-scope hit returns EACCES internally (the
	 * caller maps it to ENOENT on the wire and does NOT on-demand it): the
	 * name exists but this channel may never reach it.
	 */
	if (!(root_query && e->owner->owner_uid == (uid_t)-1 &&
	    e->domain != SVC_DOMAIN_CONTROL) &&
	    !(e->owner->owner_uid == (uid_t)-1 ?
	    svc_domain_permits(domain, e->domain, name) :
	    svc_domain_permits_scoped(domain, e->domain, name, sender_uid))) {
		*errp = EACCES;
		return (-1);
	}

	/*
	 * Software attributes (docs/book/src/plane/attributes.md): the endpoint's
	 * requirements must be covered by the actual sender's approved software
	 * context, resolved from kernel-stamped request metadata. The inherited
	 * route supplies no grants. A miss is EACCES internally (masked to ENOENT
	 * on the wire, without on-demand activation) and is audited with the
	 * missing attributes. An open endpoint has no attribute requirements.
	 */
	/*
	 * The bundle registry is the on-disk policy and is refreshed by reload,
	 * so it is consulted FIRST; the running provider's manifest copy is only
	 * the fallback for a name the registry does not know (e.g. a dynamic
	 * claim).  The reverse order let a stale runtime copy keep an endpoint
	 * open after its policy file gained a requirement (VM-found).
	 */
	if (svc_anoint_endpoint_requires_scoped(name, sender_uid, registry_requires,
	    &nrequires) == 0) {
		requires = (const char (*)[SWITCHBOARD_LABEL_MAX])
		    registry_requires;
	} else if (svc_anoint_unit_requires(&e->owner->manifest, name,
	    &requires, &nrequires) != 0) {
		nrequires = 0;
	}
	if (nrequires > 0 && !svc_anoint_covers(domain != NULL ?
	    &domain->anoint : NULL, requires, nrequires)) {
		char missing[SWITCHBOARD_MAX_REQUIRES * SWITCHBOARD_LABEL_MAX];

		(void)svc_anoint_missing(domain != NULL ? &domain->anoint : NULL,
		    requires, nrequires, missing, sizeof(missing));
		svc_anoint_deny(name, requester != NULL ?
		    requester->manifest.label : svc_authority_label(domain),
		    sender != NULL ? (uid_t)sender->uid : getuid(), missing);
		*errp = EACCES;
		return (-1);
	}
	if (nrequires > 0)
		SWITCHBOARD_PROBE_ANOINT_ALLOW(name, (requester != NULL ?
		    requester->manifest.label : svc_authority_label(domain)), nrequires);

	provider = e->owner;

	/* Don't let a service connect to itself (unit channels only). */
	if (requester != NULL && provider == requester) {
		*errp = ELOOP;
		return (-1);
	}

	/* Two endpoints plus one queued attachment on each direct channel. */
	if (switchboard_fd_budget_check(4, "global service connection") == -1) {
		*errp = errno;
		SWITCHBOARD_PROBE_NAMING_DENY(name, *errp);
		return (-1);
	}

	/* Create a channel for the connection. */
	if (mac_cap_create_channel(&provider_end, &client_end) != 0) {
		syslog(LOG_WARNING,
		    "naming: lookup '%s': failed to create channel", name);
		SWITCHBOARD_PROBE_ERROR("naming", "lookup channel creation failed");
		*errp = errno != 0 ? errno : EIO;
		return (-1);
	}
	/*
	 * The provider endpoint stays transfer-unlimited: it is the provider's
	 * own end, and a provider that hands each session to a worker attenuates
	 * it to CAP_XFER_ONCE itself right before the SCM_RIGHTS forward (so the
	 * worker lands at CAP_XFER_NONE) — multi-hop delegation is built from
	 * explicit per-hop attenuation, not a kernel-baked budget.
	 *
	 * The client endpoint's transfer policy is the provider's own contract,
	 * declared when it exposed this name.  By default it is limited to
	 * CAP_XFER_ONCE, which the single delivery send to the consumer consumes
	 * to CAP_XFER_NONE: the consumer cannot delegate it further.  If the
	 * provider marked the name sendable, the client endpoint is left
	 * CAP_XFER_UNLIMITED so the consumer may re-send it (attenuating per hop
	 * as it chooses); it can only ever tighten from there.
	 */
	if (!e->sendable &&
	    cap_xfer_limit(client_end, CAP_XFER_ONCE) == -1) {
		close(provider_end);
		close(client_end);
		*errp = ENOTCAPABLE;
		return (-1);
	}

	/* Bind non-forwardable and administrative endpoints to software authority. */
	if (domain != NULL && domain->authority_identity != 0 &&
	    (!e->sendable || domain->anoint.admin_rights) &&
	    svc_authority_bind(domain, client_end) == -1) {
		*errp = errno;
		close(provider_end);
		close(client_end);
		return (-1);
	}


	/* Check provider is still alive before sending. */
	if (provider->channel_fd < 0) {
		syslog(LOG_WARNING,
		    "naming: lookup '%s': provider '%s' channel closed",
		    name, provider->manifest.label);
		close(provider_end);
		close(client_end);
		*errp = ECONNRESET;
		return (-1);
	}

	/* Push the provider's end to the owning service. */
	memset(&notify, 0, sizeof(notify));
	notify.op = SVC_OP_NEW_CLIENT;
	strlcpy(notify.service_name, name, sizeof(notify.service_name));
	strlcpy(notify.client_label,
	    requester != NULL ? requester->manifest.label :
	    svc_authority_label(domain), sizeof(notify.client_label));
	/*
	 * Identity of the running instance: its image id (audit_token(3))
	 * and the sender ABI, both from the stamp on the lookup request.
	 * The label above is the persistent identity; the image id tells one
	 * incarnation from the next (U10).  ABI is information for the provider
	 * and never gates reach.  Both are 0 when no stamp is available.
	 */
	notify.client_imageid = sender != NULL ? sender->imageid : 0;
	notify.client_abi = sender != NULL ? sender->abi : SVC_CLIENT_ABI_UNKNOWN;
	if (request != NULL && channel_message_audit_token(request, &token) == 0 &&
	    svc_launch_client_identity(requester, &token, notify.client_imageid,
	    &notify.client_uniqueid, &notify.client_execgen, &notify.client_prison))
		notify.flags |= SVC_NEW_CLIENT_F_LAUNCH_MAIN;
	if (svc_lifecycle_client(requester, provider, &notify, sender_uid) == -1) {
		*errp = errno;
		close(provider_end);
		close(client_end);
		return (-1);
	}

	/* Retired authentication rights are never issued to service clients. */
	notify.rights = SVC_RIGHTS_ALL &
	    ~(SERVICE_RIGHTS_ADMIN | SERVICE_RIGHTS_AUTHENTICATE);
	/* Preserve the ordinary administrative endpoint grant. */
	if (domain != NULL && domain->anoint.admin_rights)
		notify.rights |= SERVICE_RIGHTS_ADMIN;
	if (root_query) {
		notify.rights &= ~SERVICE_RIGHTS_ADMIN;
		syslog(LOG_INFO, "naming: '%s' resolved for a UID 0 session "
		    "(%s)", name, root_load ? "root-load.ucl" :
		    "root-query.ucl, read-only");
	}

	/* Older providers require the original length and reserved bytes. */
	if (!e->identity_v2) {
		notify.flags = 0;
		notify.client_prison = 0;
	}
	if (svc_channel_send_event(provider,
	    &notify, e->identity_v2 ? sizeof(notify) : SVC_NEW_CLIENT_V1_SIZE,
	    &provider_end, 1, switchboard_kq) == -1) {
		syslog(LOG_WARNING,
		    "naming: lookup '%s': failed to notify provider '%s': %m",
		    name, provider->manifest.label);
		close(provider_end);
		close(client_end);
		*errp = EIO;
		return (-1);
	}

	close(provider_end);	/* kernel copied it into the message */

	syslog(LOG_DEBUG, "naming: '%s' connected '%s' to '%s'",
	    name, notify.client_label, provider->manifest.label);
	SWITCHBOARD_PROBE_NAMING_LOOKUP(name, notify.client_label);
	/*
	 * Count at the one common broker point.  Both immediately published
	 * and on-demand names pass through here, and the count belongs to the
	 * provider that received the new-session endpoint, not the requester.
	 */
	provider->connection_count++;

	/*
	 * New client demand means the provider is no longer idle; drop any
	 * pending idle-shutdown timer.  The provider re-arms it via SVC_OP_IDLE
	 * once it next goes idle.
	 */
	cancel_idle_timer(provider, switchboard_kq);

	if (sendablep != NULL)
		*sendablep = e->sendable;
	*errp = 0;
	return (client_end);
}

int
naming_lookup(const char *name, struct svc_runtime *requester,
    const struct svc_domain *domain, const struct channel_sender *sender,
    int *errp, bool *sendablep)
{
	return (naming_lookup_impl(name, requester, domain, sender, NULL, 0, errp,
	    sendablep));
}

/*
 * As naming_lookup(), connecting to an instance with the instance key dq_gid
 * (dq-supervision-follows-responsibility.md F-3.3): nonzero only for a
 * private helper opened by a supervised requester.
 */
int
naming_lookup_keyed(const char *name, struct svc_runtime *requester,
    const struct svc_domain *domain, const struct channel_sender *sender,
    uint64_t dq_gid, int *errp, bool *sendablep)
{
	return (naming_lookup_impl(name, requester, domain, sender, NULL, dq_gid,
	    errp, sendablep));
}

int
naming_lookup_observed(const char *name, struct svc_runtime *requester,
    const struct svc_domain *domain, const struct channel_message *request,
    int *errp, bool *sendablep)
{
	return (naming_lookup_impl(name, requester, domain,
	    channel_message_sender(request), request, 0, errp, sendablep));
}

int
naming_lookup_observed_keyed(const char *name, struct svc_runtime *requester,
    const struct svc_domain *domain, const struct channel_message *request,
    uint64_t dq_gid, int *errp, bool *sendablep)
{
	return (naming_lookup_impl(name, requester, domain,
	    channel_message_sender(request), request, dq_gid, errp, sendablep));
}
