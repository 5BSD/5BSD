/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * Discovery routes and naming policy.
 *
 * Requests are authorized using the kernel-stamped sender's issued authority.
 * Route possession and legacy route metadata confer no user or administrative
 * grants. Session coalitions belong to issued authority records; routes do not
 * own session lifetime. The old channel-minting wire operation is denied.
 */

#include <sys/types.h>
#include <sys/param.h>
#include <sys/capsicum.h>
#include <sys/channel.h>
#include <sys/event.h>
#include <sys/ioctl.h>

#include <dev/mac_capability/mac_capability_ioctl.h>

#include <channel.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <pwd.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <unistd.h>

#include <libcapbundle.h>

#include "switchboard.h"
#include "authority.h"
#include "fd_budget.h"
#include "switchboard_probes.h"
#include "switchboard_svc_proto.h"
#include <dev/mac_capability/mac_capability_coalition_proto.h>
#include "register_lookup_gate.h"

/*
 * Whether a name's provider opts into USER-domain visibility.
 *
 * The set of system names a user session may resolve is no longer a list baked
 * into switchboard: it is a per-provider manifest policy.  A unit declares
 * `visible = ["user"]` to expose its provides names to narrowed
 * USER-domain lookup channels; every other name stays SYSTEM-only and a user
 * session never discovers it (reported as ENOENT, indistinguishable from an
 * unregistered name).
 *
 * The decision is read from the bundle registry, which indexes every provides
 * name to its unit manifest whether or not the provider is currently running —
 * so this answers correctly on both the resolve path (provider up) and the
 * on-demand path (provider still stopped).  An unknown name is not
 * user-resolvable.
 */
static bool
svc_name_user_resolvable(const char *name)
{
	unsigned bi, si;
	struct capbundle *b;
	const struct capbundle_service *s;

	if (name == NULL || bundle_registry_lookup(name, &bi, &si) != 0)
		return (false);
	b = bundle_registry_get(bi);
	if (b == NULL)
		return (false);
	s = capbundle_service(b, si);
	return (capbundle_svc_user_resolvable(s));
}

/* SwitchBoard-held discovery endpoints, including private registered routes. */
struct svc_lookup_channel {
	struct svc_lookup_channel	*next;
	/* A launch identity, never a pointer into the reloadable runtime array. */
	char owner_label[SWITCHBOARD_LABEL_MAX];
	uint64_t owner_launch_id;
	uid_t owner_uid;
	struct channel			*channel;
	int				 fd;	/* channel_fd(), registered on kq */
	struct svc_domain		 domain; /* Legacy metadata, not sender authority. */
	/*
	 * A client's private channel (SVC_OP_REGISTER_LOOKUP), as opposed to a
	 * shared route (Capsule's boot channel, a minted session channel).
	 * Clients wait on it for the answer with no timeout, so a reply that
	 * cannot be delivered closes it (`failed`): the client then sees the
	 * peer close (ECONNRESET) instead of waiting forever.
	 */
	bool				 registered;
	bool				 failed;
};

static struct svc_lookup_channel *lookup_channels;
/* Some registered channel is marked failed: domain_reap_failed() closes it. */
static bool lookup_channels_failed;

static void lookup_channel_request(struct channel *channel,
    struct channel_message *request, void *context);
static struct svc_lookup_channel *lookup_channel_adopt(int switchboard_end,
    enum svc_domain_kind kind, uid_t uid, const struct svc_anoint_set *set,
    int kq);

/*
 * Decide whether a domain may resolve a name.  Checked before the registry is
 * consulted, so an out-of-scope name is reported exactly as an unregistered
 * one.  A NULL or SYSTEM domain resolves everything (the default authority);
 * a USER domain resolves only names whose provider opted into user visibility
 * (user-scoped services do not yet exist).  Domains only narrow, so this only
 * ever removes names.
 */
bool
svc_domain_resolves(const struct svc_domain *domain, const char *name)
{

	if (domain == NULL || domain->kind == SVC_DOMAIN_SYSTEM)
		return (true);
	/*
	 * SVC_DOMAIN_USER: names whose provider opts into user visibility, plus
	 * every gated endpoint (non-empty requires): the provider gated it, so it
	 * said who may reach it, and the attribute match in naming_lookup() /
	 * the on-demand pre-check decides -- regardless of visible.  This is
	 * what lets approved software reach its required endpoint while a caller
	 * without the required software attributes still sees ENOENT.
	 */
	if (svc_name_user_resolvable(name))
		return (true);
	if (svc_anoint_name_gated(name)) {
		SWITCHBOARD_PROBE_ANOINT_VISIBILITY(name, domain->uid);
		return (true);
	}
	return (false);
}

/* Caller UID must come from kernel-stamped message credentials, not the
 * inherited discovery channel's legacy domain.uid metadata. */
bool
svc_domain_resolves_scoped(const struct svc_domain *domain, const char *name,
    uid_t sender_uid)
{
	unsigned bi, si;
	if (bundle_registry_lookup(name, &bi, &si) == 0)
		return (svc_domain_resolves(domain, name));
	if (name_is_control(name) ||
	    (domain != NULL && domain->kind == SVC_DOMAIN_CONTROL))
		return (false);
	if (sender_uid != (uid_t)-1 &&
	    bundle_registry_lookup_scoped(name, sender_uid, &bi, &si) == 0)
		return (true);
	/* Preserve GLOBAL unknown-name behavior. An unrelated personal name
	 * still cannot be selected by lookup_for_uid or naming_find_for_uid. */
	return (svc_domain_resolves(domain, name));
}

/*
 * A control name is one whose final dot-component is "Control"
 * (service.Control, storage.Control, lifecycle.Control).  Like the reserved
 * "helper." prefix, this namespace is structural: a control name is registered
 * in SVC_DOMAIN_CONTROL and is invisible to SYSTEM/USER lookups, and a CONTROL
 * channel resolves nothing else.  This keeps the admin control plane a set of
 * ordinary capability names reachable only by a held CONTROL channel — no
 * getpeereid, no socket path.
 */
bool
name_is_control(const char *name)
{
	const char *dot;

	if (name == NULL)
		return (false);
	/*
	 * The "helper." namespace is already reserved (bundle-private helpers);
	 * a helper unit named "Control" must not be reinterpreted as a control
	 * name.  The two reserved namespaces are disjoint.
	 */
	if (strncmp(name, "helper.", 7) == 0)
		return (false);
	dot = strrchr(name, '.');
	return (dot != NULL && strcmp(dot + 1, "Control") == 0);
}

/*
 * Whether a channel of domain `chan` may resolve a *registered* name whose own
 * registered domain is `name_domain`.  This is the structural separation: a
 * control name resolves ONLY through a CONTROL channel; a CONTROL channel
 * resolves ONLY control names; SYSTEM/USER behave as before for non-control
 * names (SYSTEM resolves all, USER by per-provider manifest visibility).
 */
bool
svc_domain_permits(const struct svc_domain *chan,
    enum svc_domain_kind name_domain, const char *name)
{

	if (name_domain == SVC_DOMAIN_CONTROL)
		return (chan != NULL && chan->kind == SVC_DOMAIN_CONTROL);
	/* Non-control (SYSTEM) name. */
	if (chan != NULL && chan->kind == SVC_DOMAIN_CONTROL)
		return (false);
	return (svc_domain_resolves(chan, name));
}

bool
svc_domain_permits_scoped(const struct svc_domain *chan,
    enum svc_domain_kind name_domain, const char *name, uid_t sender_uid)
{
	if (name_domain == SVC_DOMAIN_CONTROL)
		return (chan != NULL && chan->kind == SVC_DOMAIN_CONTROL);
	if (chan != NULL && chan->kind == SVC_DOMAIN_CONTROL)
		return (false);
	return (svc_domain_resolves_scoped(chan, name, sender_uid));
}

/*
 * Mark a descriptor ambient (§21.1): it survives every fork
 * (CAP_CLOFORK_UNLOCKED), survives exec (close-on-exec cleared), and — being a
 * mac_capability channel endpoint — remains usable in capability mode.  A
 * session leader can then inherit it exactly the way it inherits standard I/O.
 * Returns 0 on success, -1 with errno set on failure.
 */
int
svc_fd_make_ambient(int fd)
{

	if (cap_clofork_limit(fd, CAP_CLOFORK_UNLOCKED) == -1)
		return (-1);
	if (fcntl(fd, F_SETFD, 0) == -1)
		return (-1);
	return (0);
}

static struct svc_lookup_channel *
lookup_channel_find(uintptr_t ident)
{
	struct svc_lookup_channel *lc;

	for (lc = lookup_channels; lc != NULL; lc = lc->next) {
		if ((uintptr_t)lc->fd == ident)
			return (lc);
	}
	return (NULL);
}

static void
lookup_channel_close(struct svc_lookup_channel *lc)
{
	struct svc_lookup_channel **pp;

	/*
	 * Drop any on-demand lookups still parked on this channel before the
	 * channel (and the retained request tokens that reference it) go away,
	 * or the deferred reply would touch freed channel state.
	 */
	on_demand_lookup_channel_gone(lc, switchboard_kq);
	for (pp = &lookup_channels; *pp != NULL; pp = &(*pp)->next) {
		if (*pp == lc) {
			*pp = lc->next;
			break;
		}
	}
	if (lc->channel != NULL)
		channel_destroy(lc->channel);
	else if (lc->fd >= 0)
		close(lc->fd);
	free(lc);
}

/* Resolve the exact service generation; stopped/replaced units never rebind. */
struct svc_runtime *
lookup_channel_requester(const struct svc_lookup_channel *lc)
{
	unsigned i;

	if (lc == NULL || lc->owner_label[0] == '\0')
		return (NULL);
	for (i = 0; i < sd.nservices; i++) {
		struct svc_runtime *svc = sd.services[i];
		if (svc->owner_uid == lc->owner_uid &&
		    svc->launch_id == lc->owner_launch_id &&
		    strcmp(svc->manifest.label, lc->owner_label) == 0)
			return (svc);
	}
	return (NULL);
}

void
domain_unit_channels_close(const struct svc_runtime *svc __unused)
{
	/* Discovery is inherited independently of the launching unit's lifetime.
	 * Revocation removes its managed authority, not descendants' routes. */
}

/*
 * Whether `lc` is still a live, registered lookup channel.  on_demand uses this
 * to confirm an ambient requester survived the async activation gap before
 * replying over its channel.
 */
bool
lookup_channel_is_live(const struct svc_lookup_channel *lc)
{
	const struct svc_lookup_channel *p;

	for (p = lookup_channels; p != NULL; p = p->next) {
		if (p == lc)
			return ((p->owner_label[0] == '\0' ||
			    lookup_channel_requester(p) != NULL));
	}
	return (false);
}

void
lookup_channel_sync_events(struct svc_lookup_channel *lc, int kq)
{
	struct kevent change;
	int wants;

	if (lc->channel == NULL || lc->fd < 0)
		return;
	wants = channel_wants_write(lc->channel);
	if (wants == -1)
		return;
	EV_SET(&change, lc->fd, EVFILT_WRITE,
	    EV_ADD | (wants ? EV_ENABLE : EV_DISABLE), 0, 0, lc);
	if (kevent(kq, &change, 1, NULL, 0, NULL) == -1)
		syslog(LOG_WARNING, "domain: update channel write event: %m");
}

/*
 * Answer a lookup on lookup channel `lc`.  The client waits for this answer
 * with no timeout, so it must not be lost: a reply carrying a descriptor that
 * cannot be sent is replaced by a status-only reply with the send's errno, and
 * a status reply that cannot be sent marks a client's private channel failed,
 * to be closed by domain_reap_failed() once the current event is handled (it
 * may be dispatching on that very channel), so the client sees ECONNRESET.  A
 * shared route is never closed for one lost answer; that is logged at LOG_ERR.
 */
void
lookup_channel_answer(struct svc_lookup_channel *lc,
    struct channel_message *request, int32_t status, int *fds, size_t nfds)
{
	struct svc_reply reply;
	int error;

	reply.status = status;
	if (channel_send_reply(request,
	    &(struct channel_outgoing){
		.size = sizeof(struct channel_outgoing),
		.data = &reply,
		.length = sizeof(reply),
		.fds = fds,
		.nfds = nfds
	    }) == 0)
		return;
	error = errno;
	if (nfds != 0) {
		syslog(LOG_WARNING, "domain: lookup reply with endpoint: %s; "
		    "answering %s", strerror(error), strerror(error));
		reply.status = error;
		if (channel_send_reply(request,
		    &(struct channel_outgoing)
		    CHANNEL_OUTGOING_INITIALIZER(&reply, sizeof(reply))) == 0)
			return;
		error = errno;
	}
	if (lc != NULL && lc->registered) {
		syslog(LOG_WARNING, "domain: lookup reply: %s; closing the "
		    "client's lookup channel", strerror(error));
		lc->failed = true;
		lookup_channels_failed = true;
	} else
		syslog(LOG_ERR, "domain: lookup reply on a shared lookup "
		    "channel: %s", strerror(error));
}

/* Close the private lookup channels whose answer could not be sent. */
void
domain_reap_failed(void)
{
	struct svc_lookup_channel *lc, *next;

	if (!lookup_channels_failed)
		return;
	lookup_channels_failed = false;
	for (lc = lookup_channels; lc != NULL; lc = next) {
		next = lc->next;
		if (lc->failed)
			lookup_channel_close(lc);
	}
}

static void
lookup_channel_reply_ex(struct svc_lookup_channel *lc,
    struct channel_message *request, int status, int *fds, size_t nfds,
    bool cap_xfer)
{
	size_t i;

	for (i = 0; cap_xfer && i < nfds; i++) {
		if (cap_xfer_limit(fds[i], CAP_XFER_ONCE) == -1) {
			status = errno;
			fds = NULL;
			nfds = 0;
			break;
		}
	}
	lookup_channel_answer(lc, request, status, fds, nfds);
}

static void
lookup_channel_reply(struct svc_lookup_channel *lc,
    struct channel_message *request, int status, int *fds, size_t nfds)
{

	lookup_channel_reply_ex(lc, request, status, fds, nfds, true);
}

/*
 * Whether a descriptor is an open channel end: a channel(4) end (chan_ctl(2)
 * CHAN_CTL_INFO says CHAN_END), or a mac_capability instance (GETINFO).  A
 * cheap gate used before adopting a client-supplied endpoint as a private
 * lookup channel: a non-channel fd (a pipe, a socket, a regular file, a
 * channel listener or connector) fails both and is rejected.  It does not —
 * and need not — prove the fd is one end of a pair the caller made: adoption
 * grants no authority beyond the arriving channel's own domain, so a
 * self-connected or unrelated channel would only ever serve the caller its
 * own scope.
 */
static bool
fd_is_channel_end(int fd)
{
	struct mac_capability_info_args info;
	struct chan_info ci;

	if (fd < 0)
		return (false);
	if (chan_ctl(fd, CHAN_CTL_INFO, &ci) == 0)
		return (ci.ci_kind == CHAN_END);
	memset(&info, 0, sizeof(info));
	return (ioctl(fd, MAC_CAPABILITY_GETINFO, &info) == 0);
}

/*
 * Answer a refused registration on the client's endpoint, which it reads:
 * an event, never waiting (a full queue is EAGAIN and the answer is
 * dropped; closing the endpoint still ends the client's wait).
 */
static void
lookup_channel_register_refuse(int fd, int error)
{
	struct svc_register_lookup_ack ack;
	struct mac_capability_sendmsg_args send;
	struct chan_info ci;
	struct chan_msg m;
	int flags;

	ack.op = SVC_OP_REGISTER_LOOKUP;
	ack.status = error;
	ack.magic = 0;
	if (chan_ctl(fd, CHAN_CTL_INFO, &ci) == 0) {
		/* The endpoint is the client's to discard: never sleep on it. */
		flags = fcntl(fd, F_GETFL);
		if (flags == -1 || ((flags & O_NONBLOCK) == 0 &&
		    fcntl(fd, F_SETFL, flags | O_NONBLOCK) == -1))
			return;
		memset(&m, 0, sizeof(m));
		m.cm_data = &ack;
		m.cm_len = sizeof(ack);
		(void)chan_send(fd, &m, 0, NULL);
		return;
	}
	memset(&send, 0, sizeof(send));
	send.payload = &ack;
	send.payload_len = sizeof(ack);
	(void)ioctl(fd, MAC_CAPABILITY_SENDMSG, &send);
}

/*
 * Handle SVC_OP_REGISTER_LOOKUP arriving on the lookup channel `lc`
 * (docs/book/src/plane/discovery-and-lookup.md, P2).  The request carries
 * exactly one descriptor: an endpoint of a channel pair the client created for
 * itself.  switchboard adopts it as a private per-client lookup channel scoped to
 * `lc`'s domain — the domain of the channel the request ARRIVED on, never a
 * wire value — so the client gets its current discovery scope privately, never
 * a wider one.  On success switchboard pushes an ACK on the ADOPTED (private)
 * channel; nothing is ever replied on the arriving shared channel, so the
 * client never receives on the shared queue and cannot hit the reply-discard
 * race.  A rejected request (malformed, over the descriptor budget) gets an
 * ACK carrying the errno when its descriptor is a channel, and the fd is
 * closed without adoption: the client, which closed its own copy once the
 * request was sent, sees that errno, or its private channel's peer close
 * (ECONNRESET).
 *
 * Does NOT free `request` (the caller's out: path does) but consumes every
 * attached descriptor.
 */
static void
lookup_channel_register(struct svc_lookup_channel *lc,
    struct channel_message *request)
{
	const struct svc_register_lookup_req *req;
	struct svc_lookup_channel *adopted;
	struct svc_register_lookup_ack ack;
	enum svc_domain_kind adopt_kind;
	size_t nfds, i;
	uint32_t flags;
	int fd, extra, error;

	nfds = channel_message_fd_count(request);
	flags = 0;
	if (channel_message_length(request) == sizeof(*req)) {
		req = channel_message_data(request);
		flags = req->flags;
	}

	/*
	 * Take the (expected single) descriptor first so every rejection path
	 * closes it, and drain any extras a malformed request over-attached so
	 * none leak.  The shape check below rejects any count other than one.
	 */
	fd = nfds >= 1 ? channel_message_take_fd(request, 0) : -1;
	for (i = 1; i < nfds; i++) {
		extra = channel_message_take_fd(request, i);
		if (extra >= 0)
			(void)close(extra);
	}

	error = svc_register_lookup_check(channel_message_length(request), nfds,
	    fd_is_channel_end(fd), flags, lc->domain.kind,
	    &adopt_kind);
	if (error != 0)
		goto reject;

	/* Two endpoints of accounting: the adopted fd and the channel's dup. */
	if (switchboard_fd_budget_check(2, "registered lookup channel") == -1) {
		error = errno != 0 ? errno : ENFILE;
		goto reject;
	}

	adopted = lookup_channel_adopt(fd, adopt_kind, lc->domain.uid,
	    &lc->domain.anoint, switchboard_kq);
	if (adopted == NULL) {
		/* adopt closed/owns fd on both success and failure. */
		syslog(LOG_WARNING,
		    "domain: adopt registered lookup channel: %m");
		return;
	}

	strlcpy(adopted->owner_label, lc->owner_label,
	    sizeof(adopted->owner_label));
	adopted->owner_launch_id = lc->owner_launch_id;
	adopted->owner_uid = lc->owner_uid;
	adopted->registered = true;
	ack.op = SVC_OP_REGISTER_LOOKUP;
	ack.status = 0;
	ack.magic = SVC_REGISTER_LOOKUP_MAGIC;
	if (channel_send_event(adopted->channel,
	    &(struct channel_outgoing){
		.size = sizeof(struct channel_outgoing),
		.data = &ack,
		.length = sizeof(ack),
		.fds = NULL,
		.nfds = 0
	    }) == -1) {
		/* The client waits for the ack: close, so it sees ECONNRESET. */
		syslog(LOG_WARNING, "domain: register-lookup ack: %m; closing "
		    "the client's lookup channel");
		lookup_channel_close(adopted);
		return;
	}
	lookup_channel_sync_events(adopted, switchboard_kq);
	syslog(LOG_INFO, "domain: adopted private %s lookup channel",
	    adopt_kind == SVC_DOMAIN_SYSTEM ? "system" :
	    adopt_kind == SVC_DOMAIN_CONTROL ? "control" : "user");
	return;

reject:
	/*
	 * The client waits for the ACK: tell it why, when the descriptor is a
	 * channel it can read.  The send never blocks (a full queue is EAGAIN);
	 * if it fails, closing the endpoint still ends the wait (ECONNRESET).
	 */
	if (fd >= 0 && fd_is_channel_end(fd))
		lookup_channel_register_refuse(fd, error);
	if (fd >= 0)
		(void)close(fd);
	syslog(LOG_NOTICE, "domain: reject register-lookup: %s",
	    strerror(error));
}

/*
 * Request handler for a minted user-domain channel.  It serves only
 * SVC_OP_LOOKUP, scoped to the channel's domain; every other operation is
 * refused.  There is no backing unit, so the lookup carries a NULL requester.
 */
static void
lookup_channel_request(struct channel *channel,
    struct channel_message *request, void *context)
{
	struct svc_lookup_channel *lc;
	struct svc_runtime *sender;
	struct svc_domain authority;
	const struct svc_lookup_req *req;
	const uint32_t *opp;
	const char *kindstr;
	uint32_t op;
	bool sendable;
	int client_fd, error;

	(void)channel;
	lc = context;
	if (!lookup_channel_is_live(lc)) {
		lookup_channel_reply(lc, request, ECONNRESET, NULL, 0);
		goto out;
	}
	kindstr = lc->domain.kind == SVC_DOMAIN_SYSTEM ? "system" :
	    lc->domain.kind == SVC_DOMAIN_CONTROL ? "control" : "user";
	if (channel_message_length(request) < sizeof(op)) {
		lookup_channel_reply(lc, request, EINVAL, NULL, 0);
		goto out;
	}
	opp = channel_message_data(request);
	memcpy(&op, opp, sizeof(op));
	if (op == SVC_OP_REGISTER_LOOKUP) {
		/*
		 * The only op that carries a descriptor.  It adopts that
		 * descriptor as a private per-client lookup channel and ACKs on
		 * the ADOPTED channel — never here on the arriving (shared)
		 * channel, which is exactly what keeps the client off the shared
		 * receive queue (the reply-discard race).  Consumes the attached
		 * fd; out: frees the request message.
		 */
		lookup_channel_register(lc, request);
		goto out;
	}
	/* Lookup may attach one restricted self process descriptor. */
	if (channel_message_fd_count(request) != 0 &&
	    !(op == SVC_OP_LOOKUP && channel_message_fd_count(request) == 1)) {
		lookup_channel_reply(lc, request, EINVAL, NULL, 0);
		goto out;
	}
	if (op == SVC_OP_MINT_DOMAIN) {
		/* Retired login-authority operation; software identity controls access. */
		lookup_channel_reply(lc, request, EPERM, NULL, 0);
		goto out;
	}
	if (svc_authority_resolve(request, &authority, &sender) == -1) {
		lookup_channel_reply(lc, request, EACCES, NULL, 0);
		goto out;
	}
	if (op == SVC_OP_AMBIENT_HELLO) {
		/*
		 * Behavioral handshake (§11a D1): confirm to a probing inheritor
		 * that this really is a switchboard ambient LOOKUP channel.  Only a
		 * lookup channel answers with the magic ack; a unit control
		 * channel's dispatcher (svc_proto.c) has no case for this op and
		 * returns ENOTSUP from its default, which is exactly how the
		 * probe tells the two fd-3 channels apart.  Served on BOTH SYSTEM
		 * and USER lookup channels — either is a valid ambient carrier.
		 */
		struct svc_ambient_hello_reply hello;

		if (channel_message_length(request) !=
		    sizeof(struct svc_ambient_hello_req)) {
			lookup_channel_reply(lc, request, EINVAL, NULL, 0);
			goto out;
		}
		hello.status = 0;
		hello.magic = SVC_AMBIENT_HELLO_MAGIC;
		if (channel_send_reply(request,
		    &(struct channel_outgoing){
			.size = sizeof(struct channel_outgoing),
			.data = &hello,
			.length = sizeof(hello),
			.fds = NULL,
			.nfds = 0
		    }) == -1)
			lookup_channel_answer(lc, request, errno, NULL, 0);
		goto out;
	}
	if (op != SVC_OP_LOOKUP) {
		/* Any other op on a lookup channel is unsupported. */
		lookup_channel_reply(lc, request, ENOTSUP, NULL, 0);
		goto out;
	}
	if (channel_message_length(request) != sizeof(*req)) {
		lookup_channel_reply(lc, request, EINVAL, NULL, 0);
		goto out;
	}
	req = channel_message_data(request);
	if (req->flags != 0) {
		lookup_channel_reply(lc, request, EINVAL, NULL, 0);
		goto out;
	}
	if (strnlen(req->name, sizeof(req->name)) >= sizeof(req->name)) {
		lookup_channel_reply(lc, request, ENAMETOOLONG, NULL, 0);
		goto out;
	}
	/*
	 * The reserved "helper." namespace is private to a bundle and reachable
	 * only through SVC_OP_HELPER_OPEN, never global lookup.  handle_lookup()
	 * enforces this on the per-provider channel; the ambient lookup channel
	 * (which resolves everything on a SYSTEM domain) must enforce it too, or
	 * a SYSTEM-domain holder could reach another bundle's private helper.
	 */
	if (strncmp(req->name, "helper.", 7) == 0) {
		lookup_channel_reply(lc, request, EACCES, NULL, 0);
		goto out;
	}
	client_fd = naming_lookup_observed(req->name, sender, &authority,
	    request, &error, &sendable);
	if (client_fd < 0) {
		/*
		 * A miss on an on-demand name activates its provider, exactly as
		 * a service-to-service lookup does (svc_proto.c handle_lookup).
		 * on_demand_launch_ambient() takes ownership of `request` and
		 * replies over this lookup channel once the provider checks in;
		 * return without freeing so the reply token survives.  Domain
		 * scope is carried by value so activation stays scoped to this
		 * channel's authority.
		 */
		if (error == ENOENT) {
			error = on_demand_launch_ambient(req->name, lc,
			    request, switchboard_kq);
			if (error == 0)
				return;
		}
		/*
		 * EACCES means out-of-scope for this channel's domain: fail fast
		 * (no on-demand) and report ENOENT so the client cannot tell an
		 * out-of-scope name from an unregistered one.  The probe records
		 * the TRUE error (EACCES) the wire masks, so tracing can see the
		 * out-of-scope refusal the client is deliberately not told about.
		 */
		SWITCHBOARD_PROBE_DOMAIN_LOOKUP_DENY(req->name, kindstr, error);
		lookup_channel_reply(lc, request, svc_lookup_status(error),
		    NULL, 0);
		goto out;
	}
	SWITCHBOARD_PROBE_DOMAIN_LOOKUP(req->name, kindstr, authority.uid);
	lookup_channel_reply_ex(lc, request, 0, &client_fd, 1, !sendable);
	close(client_fd);
out:
	channel_message_free(request);
	lookup_channel_sync_events(lc, switchboard_kq);
}

/*
 * Mint a fresh lookup channel bound to (kind, uid).  switchboard keeps one end
 * (dispatched here, scoped to the channel's domain) and returns the other in
 * *out_fd as an ambient descriptor:
 *
 *   - CAP_CLOFORK_UNLOCKED: survives every fork;
 *   - FD_CLOEXEC cleared: survives exec;
 *   - usable in capability mode (it is a mac_capability channel endpoint).
 *
 * These properties let the boot/login path install it as a session leader's
 * inherited lookup channel so every descendant shares the same domain.  A
 * SYSTEM channel resolves every registered name (the channel switchboard installs
 * before running /etc/rc); a USER channel resolves only user-visible names.
 * Returns 0 on success, -1 with errno set on failure.
 */
/*
 * Event handler of a lookup channel.  On a channel(4) route a client sends
 * SVC_OP_REGISTER_LOOKUP as an event: as a request it would leave the
 * kernel a call record on the shared end that nothing ever answers (the
 * ACK goes to the adopted channel).  Every other event is discarded with
 * its descriptors.
 */
static void
lookup_channel_event(struct channel *channel, struct channel_message *event,
    void *context)
{
	struct svc_lookup_channel *lc;
	uint32_t op;

	(void)channel;
	lc = context;
	if (lookup_channel_is_live(lc) &&
	    channel_message_length(event) >= sizeof(op)) {
		memcpy(&op, channel_message_data(event), sizeof(op));
		if (op == SVC_OP_REGISTER_LOOKUP)
			lookup_channel_register(lc, event);
	}
	channel_message_free(event);
}

/*
 * Adopt a switchboard-held channel endpoint as a lookup channel scoped to
 * (kind, uid): wrap it, dispatch its requests through lookup_channel_request(),
 * register it for read readiness on the event loop, and link it into the
 * lookup_channels list.  This is the shared core of BOTH the mint path
 * (domain_mint_channel(), which creates the pair itself) and the
 * adopt-received-fd path (lookup_channel_register(), which is handed a
 * client-made endpoint over SVC_OP_REGISTER_LOOKUP).
 *
 * Takes ownership of switchboard_end: on success it is owned by the returned lc
 * (channel_create() holds its own duplicate); on failure it is closed and NULL
 * is returned with errno set.  The caller owns fd-budget accounting and (mint
 * path) the peer endpoint.
 */
static struct svc_lookup_channel *
lookup_channel_adopt(int switchboard_end, enum svc_domain_kind kind, uid_t uid,
    const struct svc_anoint_set *set, int kq)
{
	struct channel_options options =
	    CHANNEL_OPTIONS_INITIALIZER(CHANNEL_ROLE_PROVIDER);
	struct svc_lookup_channel *lc;
	struct kevent change;
	int error;

	lc = calloc(1, sizeof(*lc));
	if (lc == NULL) {
		error = errno;
		(void)close(switchboard_end);
		errno = error;
		return (NULL);
	}
	lc->fd = -1;
	lc->domain.kind = kind;
	lc->domain.uid = uid;
	/*
	 * Retain legacy route metadata for structural compatibility. Request
	 * authority is resolved independently from kernel-stamped sender state;
	 * this stored set is not evidence of the caller's software attributes.
	 */
	if (set != NULL)
		lc->domain.anoint = *set;

	options.max_pending_requests = 64;
	options.max_queued_messages = 256;
	options.max_queued_bytes = 1024 * 1024;
	options.max_queued_fds = 256;
	if (channel_create(switchboard_end, &options, &lc->channel) == -1) {
		error = errno;
		(void)close(switchboard_end);
		free(lc);
		errno = error;
		return (NULL);
	}
	/* channel_create() consumed switchboard_end (owns its own duplicate). */
	lc->fd = channel_fd(lc->channel);
	if (channel_set_request_handler(lc->channel, lookup_channel_request,
	    lc) == -1 ||
	    channel_set_event_handler(lc->channel, lookup_channel_event, lc) ==
	    -1) {
		error = errno;
		channel_destroy(lc->channel);
		free(lc);
		errno = error;
		return (NULL);
	}

	EV_SET(&change, lc->fd, EVFILT_READ, EV_ADD, 0, 0, lc);
	if (kevent(kq, &change, 1, NULL, 0, NULL) == -1) {
		error = errno;
		channel_destroy(lc->channel);
		free(lc);
		errno = error;
		return (NULL);
	}

	lc->next = lookup_channels;
	lookup_channels = lc;
	return (lc);
}

/* Lookup-only discovery for a unit and its ordinary fork/exec descendants. */
int
domain_mint_unit_channel(struct svc_runtime *svc, uid_t uid, int *out_fd,
    int kq)
{
	struct svc_lookup_channel *lc;
	int provider, client, error;

	*out_fd = -1;
	if (switchboard_fd_budget_check(4, "unit discovery channel") == -1)
		return (-1);
	if (mac_cap_create_channel(&provider, &client) != 0)
		return (-1);
	lc = lookup_channel_adopt(provider, svc->domain.kind, uid,
	    &svc->domain.anoint, kq);
	if (lc == NULL) {
		error = errno;
		close(client);
		return (errno = error, -1);
	}
	/* Routing has no unit identity; each sender is resolved independently. */
	if (svc_fd_make_ambient(client) == -1) {
		error = errno;
		lookup_channel_close(lc);
		close(client);
		return (errno = error, -1);
	}
	*out_fd = client;
	return (0);
}

static int
domain_mint_channel(enum svc_domain_kind kind, uid_t uid,
    const struct svc_anoint_set *set, int *out_fd, int kq)
{
	struct svc_lookup_channel *lc;
	int switchboard_end, client_end, error;

	*out_fd = -1;
	/* Two endpoints plus one queued attachment on each. */
	if (switchboard_fd_budget_check(4, "user-domain lookup channel") == -1)
		return (-1);

	if (mac_cap_create_channel(&switchboard_end, &client_end) != 0) {
		error = errno != 0 ? errno : EIO;
		errno = error;
		return (-1);
	}

	lc = lookup_channel_adopt(switchboard_end, kind, uid, set, kq);
	if (lc == NULL) {
		error = errno;
		/* adopt consumed/closed switchboard_end; close the peer. */
		(void)close(client_end);
		errno = error;
		return (-1);
	}
	/* The set this session channel will carry, as decided by the minter. */
	SWITCHBOARD_PROBE_ANOINT_SET(SVC_SESSION_LABEL,
	    (set != NULL ? set->n : 0U), (int)(set != NULL && set->all),
	    (int)(set != NULL && set->admin_rights));

	/*
	 * Make the caller's endpoint ambient: survive every fork, survive exec,
	 * remain usable in capability mode.  mac_cap_create_channel returns both
	 * ends close-on-exec; relax the caller's end while keeping switchboard's own
	 * end confined.
	 */
	if (svc_fd_make_ambient(client_end) == -1) {
		error = errno;
		lookup_channel_close(lc);
		(void)close(client_end);
		errno = error;
		return (-1);
	}

	if (kind == SVC_DOMAIN_USER)
		syslog(LOG_INFO,
		    "domain: minted user-domain lookup channel for uid %u",
		    (unsigned)uid);
	else
		syslog(LOG_INFO, "domain: minted system-domain lookup channel");
	*out_fd = client_end;
	return (0);
}

/*
 * Create a USER-domain route for an owner. The UID is routing metadata and
 * does not authenticate a user or confer software authority.
 */
int
domain_mint_user_channel(uid_t uid, int *out_fd, int kq)
{
	struct svc_anoint_set none;

	/* A plain user mint holds no attributes and carries no admin rights. */
	memset(&none, 0, sizeof(none));
	return (domain_mint_channel(SVC_DOMAIN_USER, uid, &none, out_fd,
	    kq));
}

/* Create the inherited boot discovery route, without user authority. */
int
domain_mint_system_channel(int *out_fd, int kq)
{
	struct svc_anoint_set all;

	memset(&all, 0, sizeof(all));
	/* The boot route grants no authority, including to UID zero. */
	return (domain_mint_channel(SVC_DOMAIN_SYSTEM, 0, &all, out_fd,
	    kq));
}

/*
 * The SYSTEM route Capsule keeps for the whole boot: its server end outlives
 * any one SwitchBoard, so every process slot naming it reaches whichever
 * instance runs.  Takes ownership of server_fd.
 */
int
domain_adopt_system_channel(int server_fd, int kq)
{
	struct svc_anoint_set all;

	memset(&all, 0, sizeof(all));
	/* The boot route grants no authority, including to UID zero. */
	if (lookup_channel_adopt(server_fd, SVC_DOMAIN_SYSTEM, 0, &all,
	    kq) == NULL)
		return (-1);
	syslog(LOG_INFO, "domain: serving Capsule's system-domain lookup channel");
	return (0);
}

/* Internal scoped route constructor; service requests cannot mint sessions. */
int
domain_mint_session_channel(enum svc_domain_kind kind, uid_t uid,
    const struct svc_anoint_set *set, int *out_fd, int kq)
{

	return (domain_mint_channel(kind,
	    uid, set, out_fd, kq));
}


bool
domain_channel_owns_event(uintptr_t ident)
{

	return (lookup_channel_find(ident) != NULL);
}

void
domain_channel_event(struct kevent *kev, int kq)
{
	struct svc_lookup_channel *lc;

	lc = lookup_channel_find(kev->ident);
	if (lc == NULL)
		return;
	if (kev->flags & EV_EOF) {
		errno = ECONNRESET;
		goto dead;
	}
	if (kev->filter == EVFILT_WRITE) {
		if (channel_flush(lc->channel) == -1)
			goto dead;
	} else if (kev->filter == EVFILT_READ) {
		if (channel_dispatch(lc->channel) == -1)
			goto dead;
	}
	lookup_channel_sync_events(lc, kq);
	return;
dead:
	syslog(LOG_INFO, "domain: user-domain channel (uid %u) closed: %s",
	    (unsigned)lc->domain.uid, strerror(errno != 0 ? errno : ECONNRESET));
	lookup_channel_close(lc);
}

void
domain_channel_teardown(void)
{

	while (lookup_channels != NULL)
		lookup_channel_close(lookup_channels);
}
