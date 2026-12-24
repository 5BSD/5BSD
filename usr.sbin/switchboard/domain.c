/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * Discovery: programs' lines, the listeners that make them, and naming
 * scope (channel-ipc-promotion.md 5.6).
 *
 * Requests are authorized using the kernel-stamped sender's issued authority.
 * A line's scope and legacy route metadata confer no user or administrative
 * grants. Session coalitions belong to issued authority records; routes do not
 * own session lifetime. The old channel-minting wire operation is denied.
 */

#include <sys/types.h>
#include <sys/param.h>
#include <sys/cap_process.h>
#include <sys/capsicum.h>
#include <sys/channel.h>
#include <sys/event.h>
#include <sys/queue.h>
#include <sys/syscall.h>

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
#include <libservice_session.h>

#include "switchboard.h"
#include "authority.h"
#include "fd_budget.h"
#include "switchboard_probes.h"
#include "switchboard_svc_proto.h"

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
 * Lines and the listeners that make them (channel-ipc-promotion.md 5.6.2).
 *
 * A program's lookups reach SwitchBoard on the program's own line, which the
 * kernel connects through the program's route at its first cap_process(2) GET
 * (5.6.1): through the system route to the system listener, which the boot's
 * SwitchBoard binds (CHAN_CTL_BIND_SYSTEM) before it starts any unit, or
 * through a unit route, the connector of a listener SwitchBoard keeps for
 * that unit.  SwitchBoard accepts each line (chan_accept(2)) and serves it
 * on its own: kevent udata points at the line, end of file frees that line
 * alone, a dispatch error closes that line alone, and a line is closed for a
 * protocol violation by the program (an event: programs only call) or when a
 * reply cannot be delivered.  Requests are answered with CHAN_REPLY; nothing
 * unsolicited is sent on a line.  A line's scope is the listener's domain
 * when it was accepted; each request is authorised from its kernel stamp
 * (svc_authority_resolve()), never from the line.
 *
 * Descriptor budget: at the budget (switchboard_fd_budget_check(), which
 * keeps the emergency reserve, counting every descriptor SwitchBoard holds)
 * or at EMFILE/ENFILE, SwitchBoard stops accepting (EV_DISABLE on every
 * listener) and starts again after the first event that finds room
 * (domain_accept_retry()); the waiting lines stay on their listeners, one
 * per process at most (5.6.1).  Only route lines are served: an end
 * without CHAN_IF_BOOTSTRAP is refused.
 *
 * kevent udata carries a tag bit (as sctl.c does) so that the event loop
 * routes a line's or a listener's event without a search.
 */
#define	DOMAIN_LINE_TAG		((uintptr_t)1 << 62)
#define	DOMAIN_LISTENER_TAG	((uintptr_t)1 << 61)
#define	DOMAIN_UNTAG(u)		((uintptr_t)(u) & \
				    ~(DOMAIN_LINE_TAG | DOMAIN_LISTENER_TAG))

/*
 * Descriptors one accept needs beyond the emergency reserve: the accepted
 * end, and the duplicate channel_create() makes before it closes the end.
 */
#define	DOMAIN_ACCEPT_FDS	2
/* A new listener: its two descriptors and one duplicate of the connector. */
#define	DOMAIN_LISTEN_FDS	3

/* A program's line, served on its own. */
struct svc_lookup_channel {
	LIST_ENTRY(svc_lookup_channel) link;
	struct channel			*channel;
	int				 fd;	/* channel_fd(), on the kqueue */
	/* The listener's scope when this line was accepted. */
	struct svc_domain		 domain;
	/* A reply could not be sent, or a protocol violation: close it. */
	bool				 failed;
};

/* The system listener, or a unit route's. */
struct domain_listener {
	LIST_ENTRY(domain_listener)	 link;
	int				 fd;
	/*
	 * A unit route's connector, or an unbound system listener's, kept to
	 * hand out; -1 for the bound system listener (the kernel's route).
	 */
	int				 connector;
	struct svc_domain		 domain;
	/* The unit whose route this is (svc->route), or NULL. */
	struct svc_runtime		*owner;
	bool				 system;
	/* Accepting failed for a reason no close mends: left disabled. */
	bool				 broken;
};

static LIST_HEAD(, svc_lookup_channel) lookup_channels =
    LIST_HEAD_INITIALIZER(lookup_channels);
static LIST_HEAD(, domain_listener) domain_listeners =
    LIST_HEAD_INITIALIZER(domain_listeners);
static struct domain_listener *domain_system;
static bool domain_system_bound;
/* Some line is marked failed: domain_reap_failed() closes it. */
static bool lookup_channels_failed;
/*
 * Accepting is paused (every listener disabled), and why: the process's own
 * descriptors (the budget, EMFILE), or the system's file table (ENFILE).
 */
static bool domain_accept_paused;
static bool domain_pause_systemwide;
static struct domain_stats domain_stats;

static void lookup_channel_close(struct svc_lookup_channel *lc);

void
domain_get_stats(struct domain_stats *stats)
{

	*stats = domain_stats;
}

static void
domain_listener_arm(struct domain_listener *dl, bool enable, int kq)
{
	struct kevent change;

	EV_SET(&change, dl->fd, EVFILT_READ,
	    EV_ADD | (enable ? EV_ENABLE : EV_DISABLE), 0, 0,
	    (void *)((uintptr_t)dl | DOMAIN_LISTENER_TAG));
	if (kevent(kq, &change, 1, NULL, 0, NULL) == -1)
		syslog(LOG_ERR, "domain: %s the route listener: %m",
		    enable ? "enable" : "disable");
}

/* At the budget: stop accepting on every listener until a line closes. */
static void
domain_accept_pause(bool systemwide, int kq)
{
	struct domain_listener *dl;

	if (domain_accept_paused)
		return;
	domain_accept_paused = true;
	domain_pause_systemwide = systemwide;
	domain_stats.pauses++;
	LIST_FOREACH(dl, &domain_listeners, link)
		domain_listener_arm(dl, false, kq);
	/*
	 * Each close re-enables accepting, so a saturated budget pauses
	 * again at the next waiting line: say it once, count the rest
	 * (domain_stats, the accept-pause probe).
	 */
	if (domain_stats.pauses == 1)
		syslog(LOG_WARNING, "domain: %s with %u lines; new lines wait "
		    "on their listeners until there is room",
		    systemwide ? "the system's file table is full" :
		    "descriptor budget reached", domain_stats.lines);
	SWITCHBOARD_PROBE_ACCEPT_PAUSE(domain_stats.lines);
}

static void
domain_accept_resume(int kq)
{
	struct domain_listener *dl;

	if (!domain_accept_paused)
		return;
	domain_accept_paused = false;
	LIST_FOREACH(dl, &domain_listeners, link)
		if (!dl->broken)
			domain_listener_arm(dl, true, kq);
}

/*
 * Make a listener of scope `domain`, on the kqueue.  With keep_connector
 * its connector is kept, close-on-fork and close-on-exec, for
 * domain_*_connector() to duplicate; otherwise it is closed.
 */
static struct domain_listener *
domain_listener_new(const struct svc_domain *domain, bool keep_connector,
    int kq)
{
	struct domain_listener *dl;
	int error, fds[2];

	if (switchboard_fd_budget_check(DOMAIN_LISTEN_FDS,
	    "route listener") == -1)
		return (NULL);
	dl = calloc(1, sizeof(*dl));
	if (dl == NULL)
		return (NULL);
	/*
	 * A backlog of 0: route lines are exempt from it (5.6.1), and only
	 * they are expected; a chan_connect(2) on a leaked connector gets one
	 * waiting connection, as listen(2) with 0.
	 */
	if (chan_listen(fds, CHAN_CLOEXEC | CHAN_CLOFORK | CHAN_NONBLOCK, 0,
	    0) == -1) {
		error = errno;
		free(dl);
		return (errno = error, NULL);
	}
	/* The listener never leaves this process. */
	if (cap_xfer_limit(fds[0], CAP_XFER_NONE) == -1 ||
	    cap_clofork_limit(fds[0], CAP_CLOFORK_LOCKED) == -1 ||
	    cap_cloexec_limit(fds[0], CAP_CLOEXEC_LOCKED) == -1) {
		error = errno;
		(void)close(fds[0]);
		(void)close(fds[1]);
		free(dl);
		return (errno = error, NULL);
	}
	dl->fd = fds[0];
	if (keep_connector)
		dl->connector = fds[1];
	else {
		(void)close(fds[1]);
		dl->connector = -1;
	}
	dl->domain = *domain;
	LIST_INSERT_HEAD(&domain_listeners, dl, link);
	domain_listener_arm(dl, !domain_accept_paused, kq);
	return (dl);
}

static void
domain_listener_close(struct domain_listener *dl)
{

	LIST_REMOVE(dl, link);
	if (dl->owner != NULL)
		dl->owner->route = NULL;
	if (dl == domain_system) {
		domain_system = NULL;
		domain_system_bound = false;
	}
	/* Its waiting lines end with it; their programs see ECONNRESET. */
	(void)close(dl->fd);
	if (dl->connector >= 0)
		(void)close(dl->connector);
	free(dl);
}

/*
 * A duplicate of a kept connector for a child to install (cap_process(2)
 * SET): close-on-exec, inherited by a fork.  -1 with ENOENT when there is
 * none.
 */
static int
domain_connector_dup(const struct domain_listener *dl)
{

	if (dl == NULL || dl->connector < 0)
		return (errno = ENOENT, -1);
	return (fcntl(dl->connector, F_DUPFD_CLOEXEC, 0));
}

/*
 * The system listener.  The boot's SwitchBoard (bind) binds it to the
 * kernel's system route with the issuer PID 1 handed it, before it starts
 * any unit: from then on every process in the host with nothing installed
 * reaches it, the lines made before the bind included (5.6.3).  Any other
 * SwitchBoard cannot bind (only an issuer PID 1 created can), so it keeps
 * the connector, which domain_system_connector() hands out: its Capsule
 * passes it to a root control client (CTL_OP_LOOKUP), and the commands it
 * runs install it.  Scope: SYSTEM, with no user and no attributes (the
 * route grants no authority, including to UID zero).
 */
int
domain_system_listen(int issuer_fd, bool bind, int kq)
{
	struct svc_domain domain;
	struct domain_listener *dl;
	int error;

	if (domain_system != NULL)
		return (errno = EEXIST, -1);
	memset(&domain, 0, sizeof(domain));
	domain.kind = SVC_DOMAIN_SYSTEM;
	dl = domain_listener_new(&domain, !bind, kq);
	if (dl == NULL)
		return (-1);
	dl->system = true;
	if (bind && chan_ctl(dl->fd, CHAN_CTL_BIND_SYSTEM, &issuer_fd) == -1) {
		error = errno;
		SWITCHBOARD_PROBE_SYSTEM_BIND(error);
		domain_listener_close(dl);
		return (errno = error, -1);
	}
	domain_system = dl;
	domain_system_bound = bind;
	if (bind) {
		SWITCHBOARD_PROBE_SYSTEM_BIND(0);
		syslog(LOG_INFO, "domain: system route bound");
	} else
		syslog(LOG_INFO, "domain: system listener (not the boot's "
		    "service manager: no system route)");
	return (0);
}

bool
domain_system_is_bound(void)
{

	return (domain_system_bound);
}

int
domain_system_connector(void)
{

	return (domain_connector_dup(domain_system));
}

/*
 * In a child, before exec: the route of a command SwitchBoard runs.  Bound:
 * the default, which is the system route (CLEAR).  Not bound: the system
 * listener's connector, `connector` from domain_system_connector() in the
 * parent.  None: no route (SET_NONE).  A system call or two only, so safe
 * after fork.
 */
int
domain_child_route(int connector)
{

	if (domain_system_bound)
		return (syscall(SYS_cap_process, MAC_CAP_PROCESS_CLEAR, -1, 0,
		    NULL));
	if (connector >= 0)
		return (service_install_ambient_lookup(connector));
	return (service_clear_ambient_lookup());
}

/*
 * The route of a unit: a listener of the unit's scope, made at its first
 * launch and kept until the unit is removed (domain_unit_route_close()), so
 * that its descendants keep their route across its restarts, as before.
 * Each launch refreshes the scope (the manifest may have been reloaded) and
 * gets a duplicate of the connector in *connectorp for the child to install.
 */
int
domain_unit_route(struct svc_runtime *svc, uid_t uid, int *connectorp, int kq)
{
	struct svc_domain domain;

	*connectorp = -1;
	memset(&domain, 0, sizeof(domain));
	domain.kind = svc->domain.kind;
	domain.uid = uid;
	domain.anoint = svc->domain.anoint;
	if (svc->route == NULL) {
		svc->route = domain_listener_new(&domain, true, kq);
		if (svc->route == NULL)
			return (-1);
		svc->route->owner = svc;
	} else
		svc->route->domain = domain;
	*connectorp = domain_connector_dup(svc->route);
	return (*connectorp >= 0 ? 0 : -1);
}

void
domain_unit_route_close(struct svc_runtime *svc)
{

	if (svc->route != NULL)
		domain_listener_close(svc->route);
}

/* Whether `lc` is a line still served.  on_demand.c asks before it answers. */
bool
lookup_channel_is_live(const struct svc_lookup_channel *lc)
{

	return (lc != NULL && !lc->failed);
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
	    EV_ADD | (wants ? EV_ENABLE : EV_DISABLE), 0, 0,
	    (void *)((uintptr_t)lc | DOMAIN_LINE_TAG));
	if (kevent(kq, &change, 1, NULL, 0, NULL) == -1)
		syslog(LOG_WARNING, "domain: update line write event: %m");
}

/* Mark a line to be closed once the event being handled is done. */
static void
lookup_channel_fail(struct svc_lookup_channel *lc)
{

	lc->failed = true;
	lookup_channels_failed = true;
}

/*
 * Answer a lookup on line `lc`.  The program waits for this answer with no
 * timeout (chan_call(2)), so it must not be lost: a reply carrying a
 * descriptor that cannot be sent is replaced by a status-only reply with the
 * send's errno, and a status reply that cannot be sent marks the line failed,
 * to be closed by domain_reap_failed() once the current event is handled (it
 * may be dispatching on that very line), so the program sees ECONNRESET.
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
	syslog(LOG_WARNING, "domain: lookup reply: %s; closing the line",
	    strerror(error));
	if (lc != NULL)
		lookup_channel_fail(lc);
}

/* Close the lines marked failed. */
void
domain_reap_failed(void)
{
	struct svc_lookup_channel *lc, *next;

	if (!lookup_channels_failed)
		return;
	lookup_channels_failed = false;
	LIST_FOREACH_SAFE(lc, &lookup_channels, link, next)
		if (lc->failed)
			lookup_channel_close(lc);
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
 * A request on a line.  It serves SVC_OP_LOOKUP, scoped to the line's
 * domain and authorised from the request's kernel stamp; the retired
 * operations (SVC_OP_MINT_DOMAIN: EPERM; SVC_OP_AMBIENT_HELLO and
 * SVC_OP_REGISTER_LOOKUP, which the shared routes needed: ENOTSUP) and
 * every other operation are refused with a reply.
 */
static void
lookup_channel_request(struct channel *channel,
    struct channel_message *request, void *context)
{
	struct svc_lookup_channel *lc;
	struct svc_runtime *sender;
	struct svc_domain authority;
	const struct svc_lookup_req *req;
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
	memcpy(&op, channel_message_data(request), sizeof(op));
	if (op == SVC_OP_REGISTER_LOOKUP || op == SVC_OP_AMBIENT_HELLO) {
		/* Retired with the shared routes (channel S4b). */
		lookup_channel_reply(lc, request, ENOTSUP, NULL, 0);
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
	if (op != SVC_OP_LOOKUP) {
		/* Any other op on a line is unsupported. */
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
	 * enforces this on the per-provider channel; a line (which resolves
	 * everything on a SYSTEM domain) must enforce it too, or a SYSTEM-domain
	 * holder could reach another bundle's private helper.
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
		 * replies over this line once the provider checks in; return
		 * without freeing so the reply token survives.  Domain scope is
		 * carried by value so activation stays scoped to this line's
		 * authority.
		 */
		if (error == ENOENT) {
			error = on_demand_launch_ambient(req->name, lc,
			    request, switchboard_kq);
			if (error == 0)
				return;
		}
		/*
		 * EACCES means out-of-scope for this line's domain: fail fast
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
 * An event on a line.  A program only calls SwitchBoard, so an event (a
 * message that wants no reply) is a protocol violation: the line is closed,
 * and the program's later lookups fail with ECONNRESET until it execs.
 */
static void
lookup_channel_event(struct channel *channel, struct channel_message *event,
    void *context)
{
	struct svc_lookup_channel *lc;

	(void)channel;
	lc = context;
	channel_message_free(event);
	if (lc->failed)
		return;
	syslog(LOG_NOTICE, "domain: closing a line: its program sent an "
	    "event, not a request");
	lookup_channel_fail(lc);
}

/*
 * Serve an accepted end as a line of scope `domain`: wrap it, dispatch its
 * requests through lookup_channel_request(), register it for read readiness
 * on the event loop and list it.  Takes ownership of `end`: on success it is
 * owned by the returned line (channel_create() keeps its own duplicate); on
 * failure it is closed and NULL is returned with errno set.  The channel
 * library's default bounds apply.
 */
static struct svc_lookup_channel *
domain_line_adopt(int end, const struct svc_domain *domain, int kq)
{
	struct channel_options options =
	    CHANNEL_OPTIONS_INITIALIZER(CHANNEL_ROLE_PROVIDER);
	struct svc_lookup_channel *lc;
	struct kevent change;
	int error;

	lc = calloc(1, sizeof(*lc));
	if (lc == NULL) {
		error = errno;
		(void)close(end);
		return (errno = error, NULL);
	}
	lc->fd = -1;
	lc->domain = *domain;
	if (channel_create(end, &options, &lc->channel) == -1) {
		error = errno;
		(void)close(end);
		free(lc);
		return (errno = error, NULL);
	}
	lc->fd = channel_fd(lc->channel);
	/*
	 * channel_create()'s duplicate is only close-on-exec: no child
	 * SwitchBoard forks may hold a program's line, even until its exec.
	 */
	if (fcntl(lc->fd, F_SETFD, FD_CLOEXEC | FD_CLOFORK) == -1) {
		error = errno;
		channel_destroy(lc->channel);
		free(lc);
		return (errno = error, NULL);
	}
	EV_SET(&change, lc->fd, EVFILT_READ, EV_ADD, 0, 0,
	    (void *)((uintptr_t)lc | DOMAIN_LINE_TAG));
	if (channel_set_request_handler(lc->channel, lookup_channel_request,
	    lc) == -1 ||
	    channel_set_event_handler(lc->channel, lookup_channel_event, lc) ==
	    -1 ||
	    kevent(kq, &change, 1, NULL, 0, NULL) == -1) {
		error = errno;
		channel_destroy(lc->channel);
		free(lc);
		return (errno = error, NULL);
	}
	LIST_INSERT_HEAD(&lookup_channels, lc, link);
	domain_stats.lines++;
	return (lc);
}

static void
lookup_channel_close(struct svc_lookup_channel *lc)
{

	/*
	 * Drop any on-demand lookups still parked on this line before the
	 * line (and the retained request tokens that reference it) go away,
	 * or the deferred reply would touch freed state.
	 */
	on_demand_lookup_channel_gone(lc, switchboard_kq);
	LIST_REMOVE(lc, link);
	channel_destroy(lc->channel);
	free(lc);
	domain_stats.lines--;
	SWITCHBOARD_PROBE_LINE_CLOSE(domain_stats.lines);
	/* A descriptor is free again. */
	domain_accept_retry(switchboard_kq);
}

/*
 * While accepting is paused: resume it once the budget has room for an
 * accept again.  Called after every event SwitchBoard handles
 * (switchboard_dispatch_event()) and at every line close, so the event
 * that freed a descriptor (a line's close, a unit's exit, a session's
 * close, a timer) is what re-arms accepting; nothing polls.  The room is
 * proved quietly (switchboard_fd_budget_available()): a refusal is the
 * expected answer while the budget stays full.  That proof duplicates
 * descriptors, which takes slots but allocates no file, so it cannot see a
 * full system file table: after an ENFILE pause the retry also allocates
 * one real file (a kqueue(2), closed at once), or the level-triggered
 * listener would fail with ENFILE again at once and spin.  The residual: a
 * pause for ENFILE (the system's file table, which another process may
 * fill) on a SwitchBoard that then handles no event lasts until its next
 * event, at the latest its one-second authority timer.
 */
void
domain_accept_retry(int kq)
{
	int probe;

	if (!domain_accept_paused ||
	    switchboard_fd_budget_available(DOMAIN_ACCEPT_FDS, "line") == -1)
		return;
	if (domain_pause_systemwide) {
		if ((probe = kqueue()) == -1)
			return;
		(void)close(probe);
	}
	domain_accept_resume(kq);
}

/*
 * A listener has a line waiting.  Accept one per event: the event stays
 * pending (level-triggered) while more wait, so other events interleave.
 */
static void
domain_listener_event(struct domain_listener *dl, int kq)
{
	struct chan_info ci;
	int end;

	if (switchboard_fd_budget_check(DOMAIN_ACCEPT_FDS, "line") == -1) {
		domain_accept_pause(false, kq);
		return;
	}
	end = chan_accept(dl->fd, CHAN_CLOEXEC | CHAN_CLOFORK | CHAN_NONBLOCK,
	    &ci);
	if (end == -1) {
		switch (errno) {
		case EAGAIN:
		case EINTR:
			/* Gone before the accept (the program closed it). */
			return;
		case EMFILE:
		case ENFILE:
			domain_accept_pause(errno == ENFILE, kq);
			return;
		default:
			/*
			 * Not a passing condition (the listener shut down,
			 * ECONNABORTED, or lost its rights): the event would
			 * fire again at once, so stop listening on it.  Its
			 * waiting lines stay until the listener is closed.
			 */
			if (dl->system) {
				/*
				 * Every program's lookup would wait on it for
				 * good: as for a failed bind, this
				 * SwitchBoard cannot serve the system, and
				 * says so by exiting (capsule(8) then reboots
				 * or enters single-user).
				 */
				syslog(LOG_CRIT, "domain: accept a line on the "
				    "system listener: %m; exiting");
				exit(1);
			}
			syslog(LOG_ERR, "domain: accept a line: %m; no longer "
			    "accepting on this unit route listener");
			dl->broken = true;
			domain_listener_arm(dl, false, kq);
			return;
		}
	}
	if ((ci.ci_flags & CHAN_IF_BOOTSTRAP) == 0) {
		/*
		 * A plain chan_connect(2) by a holder of the connector, not a
		 * route line (5.6.1): it would be served outside the bound of
		 * one line per process, so it is refused.
		 */
		syslog(LOG_NOTICE, "domain: refused a connection that is not a "
		    "route line");
		(void)close(end);
		return;
	}
	if (domain_line_adopt(end, &dl->domain, kq) == NULL) {
		/* The program sees its line end (ECONNRESET until it execs). */
		syslog(LOG_WARNING, "domain: serve a line: %m");
		return;
	}
	domain_stats.accepted++;
	SWITCHBOARD_PROBE_LINE_ACCEPT(ci.ci_end, (int)dl->system);
}

bool
domain_channel_owns_event(const struct kevent *kev)
{

	return (((uintptr_t)kev->udata &
	    (DOMAIN_LINE_TAG | DOMAIN_LISTENER_TAG)) != 0);
}

void
domain_channel_event(struct kevent *kev, int kq)
{
	struct svc_lookup_channel *lc;

	if (((uintptr_t)kev->udata & DOMAIN_LISTENER_TAG) != 0) {
		domain_listener_event(
		    (struct domain_listener *)DOMAIN_UNTAG(kev->udata), kq);
		return;
	}
	lc = (struct svc_lookup_channel *)DOMAIN_UNTAG(kev->udata);
	if (lc->failed)
		return;		/* domain_reap_failed() closes it next */
	if ((kev->flags & EV_EOF) != 0) {
		/*
		 * The line ended: the program closed it (exec, exit, a route
		 * change).  What it left queued has nobody to answer.
		 */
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
	if (errno != ECONNRESET)
		syslog(LOG_NOTICE, "domain: line closed: %m");
	lookup_channel_close(lc);
}

void
domain_channel_teardown(void)
{
	struct domain_listener *dl;

	while (!LIST_EMPTY(&lookup_channels))
		lookup_channel_close(LIST_FIRST(&lookup_channels));
	/* A unit's route pointer is cleared with its listener. */
	while ((dl = LIST_FIRST(&domain_listeners)) != NULL)
		domain_listener_close(dl);
	domain_accept_paused = false;
}
