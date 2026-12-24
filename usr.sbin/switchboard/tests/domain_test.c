/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * Lookup-domain scoping (§22), and programs' lines and the route listeners
 * that make them (channel-ipc-promotion.md 5.6.2, S4b).
 *
 * The pure-logic cases (allow-list scoping and the ENOENT
 * indistinguishability that hides an out-of-scope name) run anywhere.  The
 * line cases serve channel(4) ends with domain.c as SwitchBoard does, the
 * test playing its event loop; the route cases need cap_process(2) and run as
 * root in a guest (the stack tier).
 *
 * The implementation is included directly so the domain scope decision and the
 * line registry can be driven without a live switchboard.
 * Function/data sections let the linker discard the unrelated broker paths.
 */

#include <sys/types.h>
#include <sys/channel.h>
#include <sys/event.h>
#include <sys/procdesc.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/wait.h>

#include <bsm/libbsm.h>

#include <dev/mac_capability/mac_capability_channel_proto.h>
#include <dev/mac_capability/mac_capability_ioctl.h>

#include <atf-c.h>

#include "retired_protocol.h"
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <channel.h>

#include "libservice.h"
#include "service_bootstrap.h"

#include "../anoint.c"
/*
 * Stand-ins for a full system file table (review 2 R2-M1): while
 * test_enfile is set, domain.c's chan_accept(2) and kqueue(2) fail with
 * ENFILE, as both would with kern.maxfiles reached; its accepts are
 * counted, and a second accept while the table is still "full" is the spin
 * the pin catches (test_spun).  Only domain.c's calls are redirected.
 */
static bool test_enfile, test_spun;
static unsigned test_accepts;
static int test_chan_accept(int, int, struct chan_info *);
static int test_kqueue(void);
#define	chan_accept	test_chan_accept
#define	kqueue		test_kqueue
#include "../domain.c"
#undef	kqueue
#undef	chan_accept

static int
test_chan_accept(int listener, int flags, struct chan_info *ci)
{

	test_accepts++;
	if (test_enfile) {
		if (test_accepts > 1)
			test_spun = true;
		errno = ENFILE;
		return (-1);
	}
	return (chan_accept(listener, flags, ci));
}

static int
test_kqueue(void)
{

	if (test_enfile) {
		errno = ENFILE;
		return (-1);
	}
	return (kqueue());
}
/* The real descriptor budget: the back-off case runs into it. */
#include "../fd_budget.c"
/* Real registry: an unknown stamped identity must fail closed. */
#include "../authority.c"
#include "../naming.c"

/* These tests exercise name visibility; lifecycle identity has its own suite. */
int
svc_lifecycle_client(struct svc_runtime *svc __unused,
    struct svc_runtime *provider __unused,
    struct svc_new_client_msg *msg __unused, uid_t sender_uid __unused)
{
	return (0);
}

struct switchboard_state sd;
int switchboard_kq = -1;

static void
require_process_context(void)
{
	struct mac_cap_process_info info;
	if (service_process_info(&info) == -1) {
		if (errno == ENOSYS)
			atf_tc_skip("kernel has no process-held discovery API; run in the VM");
		atf_tc_fail("process context: %s", strerror(errno));
	}
}


/* The test registry contains one system bundle at index zero. */
bool
bundle_registry_is_system(unsigned idx)
{
	return (idx == 0);
}

struct svc_runtime *
svc_by_label(const char *label)
{
	for (unsigned i = 0; i < sd.nservices; i++)
		if (strcmp(sd.services[i]->manifest.label, label) == 0)
			return (sd.services[i]);
	return (NULL);
}


/*
 * A system-only provider name (no USER visibility) and the two names the base
 * system marks visible = ["user"].  The fixture stubs below model the
 * bundle-registry visibility that svc_name_user_resolvable() consults.
 */
#define	SYSTEM_ONLY_NAME	"system.Filesystem"
#define	ALLOW_LOG_NAME		"system.Log"
#define	ALLOW_NOTIFY_NAME	"system.Notify"

/*
 * Leaf switchboard symbols owned by other translation units.  The scope-decision
 * and mint paths under test reach these only on branches that do not run in the
 * unit environment (an out-of-scope or unregistered lookup returns before the
 * broker touches them), but the references must resolve at link time.
 */
/*
 * The capability control adoption (sctl.c) is not linked into this unit; the
 * SWITCHBOARD_CONTROL_NAME self-serve path is exercised by the VM integration test,
 * not here.  Take ownership of the provider fd (close it) and report success.
 */
int
sctl_adopt_channel(int provider_fd, uint64_t rights, uid_t uid,
    bool capsule_relay)
{

	(void)rights;
	(void)uid;
	(void)capsule_relay;
	if (provider_fd >= 0)
		(void)close(provider_fd);
	return (0);
}


/*
 * On-demand activation lives in on_demand.c (not linked here).  The unit tests
 * exercise only the direct resolve/miss paths, where a miss returns ENOENT
 * without activating, so the stub simply reports "no on-demand launch".
 */
int
on_demand_launch_ambient(const char *name, struct svc_lookup_channel *lc,
    struct channel_message *request, int kq)
{

	(void)name;
	(void)lc;
	(void)request;
	(void)kq;
	return (ENOENT);
}

void
on_demand_lookup_channel_gone(struct svc_lookup_channel *lc, int kq)
{

	(void)lc;
	(void)kq;
}

int
svc_channel_send_event(struct svc_runtime *svc, const void *data, size_t length,
    const int *fds, size_t nfds, int kq)
{

	(void)svc;
	(void)data;
	(void)length;
	(void)fds;
	(void)nfds;
	(void)kq;
	return (0);
}

void
cancel_idle_timer(struct svc_runtime *svc, int kq)
{

	(void)svc;
	(void)kq;
}

/*
 * Bundle-registry / manifest fixture for svc_name_user_resolvable() (domain.c).
 * USER-domain resolution now consults each provider's manifest visibility
 * (visible = ["user"]) rather than a list baked into switchboard; model that
 * here without a live bundle registry.  system.Log and system.Notify are the
 * base system's user-visible names; every other name is SYSTEM-only.  The
 * lookup->get->service->user_resolvable call chain is synchronous and
 * single-threaded, so a static carries the decision across it.
 */
static bool fixture_user_resolvable;

int
bundle_registry_lookup(const char *name, unsigned *bundle_idx,
    unsigned *service_idx)
{

	fixture_user_resolvable = (strcmp(name, ALLOW_LOG_NAME) == 0 ||
	    strcmp(name, ALLOW_NOTIFY_NAME) == 0);
	*bundle_idx = 0;
	*service_idx = 0;
	return (0);	/* all names are "known"; visibility decides the outcome */
}

struct capbundle *
bundle_registry_get(unsigned idx)
{
	static int token;

	(void)idx;
	return ((struct capbundle *)&token);
}

struct capbundle_service *
capbundle_service(const struct capbundle *b, unsigned i)
{
	static int token;

	(void)b;
	(void)i;
	return ((struct capbundle_service *)&token);
}

bool
capbundle_svc_user_resolvable(const struct capbundle_service *s)
{

	(void)s;
	return (fixture_user_resolvable);
}

/*
 * IPC anointments: this suite models only OPEN endpoints (no requires), so
 * the anointment layer is inert here and every name's visibility is decided
 * by visible exactly as before.  anoint_test.c owns the gated cases.
 */
int
capbundle_svc_provides_index(const struct capbundle_service *s,
    const char *name)
{

	(void)s;
	(void)name;
	return (-1);
}

unsigned
capbundle_svc_nrequires(const struct capbundle_service *s,
    unsigned provides_idx)
{

	(void)s;
	(void)provides_idx;
	return (0);
}

const char *
capbundle_svc_requires(const struct capbundle_service *s,
    unsigned provides_idx, unsigned j)
{

	(void)s;
	(void)provides_idx;
	(void)j;
	return (NULL);
}

/*
 * mac_cap_create_channel (below) is stubbed to make a genuine channel pair,
 * so naming.c can hand a public name's session over a line (line_scope).
 * Coalition helpers report ENODEV: no case attributes a session.
 */
int
mac_cap_create_coalition(void)
{

	errno = ENODEV;
	return (-1);
}

int
mac_cap_coalition_set_signal(int coalition_fd, int sig)
{

	(void)coalition_fd;
	(void)sig;
	errno = ENODEV;
	return (-1);
}

int
mac_cap_coalition_set_responsible(int coalition_fd, int parent_fd,
    uint32_t flags)
{

	(void)coalition_fd;
	(void)parent_fd;
	(void)flags;
	errno = ENODEV;
	return (-1);
}

int
mac_cap_coalition_stat(int coalition_fd, struct coalition_stat_reply *sr)
{

	(void)coalition_fd;
	(void)sr;
	errno = ENODEV;
	return (-1);
}

int
mac_cap_create_channel(int *our_end, int *child_end)
{
	int pair[2];

	if (mac_capability_channel_create(pair) == -1)
		return (-1);
	*our_end = pair[0];
	*child_end = pair[1];
	return (0);
}

static void
provider_register(struct svc_runtime *svc, const char *name)
{

	memset(svc, 0, sizeof(*svc));
	svc->owner_uid = (uid_t)-1;
	strlcpy(svc->manifest.label, "org.5bsd.test.provider",
	    sizeof(svc->manifest.label));
	strlcpy(svc->manifest.provides[0], name,
	    sizeof(svc->manifest.provides[0]));
	svc->manifest.nprovides = 1;
	svc->protocol_ready = true;
	svc->state = SVC_STATE_RUNNING;
	ATF_REQUIRE_EQ(0, naming_register(name, svc, false));
	ATF_REQUIRE(naming_exists(name));
}

/* ------------------------------------------------------------------ */
/* Pure-logic cases (run anywhere).                                    */
/* ------------------------------------------------------------------ */

ATF_TC_WITHOUT_HEAD(scope_system_resolves_all);
ATF_TC_BODY(scope_system_resolves_all, tc)
{
	struct svc_domain system = { .kind = SVC_DOMAIN_SYSTEM, .uid = 0 };

	/* SYSTEM (and a NULL domain) resolves every name, allow-listed or not. */
	ATF_CHECK(svc_domain_resolves(&system, SYSTEM_ONLY_NAME));
	ATF_CHECK(svc_domain_resolves(&system, ALLOW_LOG_NAME));
	ATF_CHECK(svc_domain_resolves(&system, "org.5bsd.Identity"));
	ATF_CHECK(svc_domain_resolves(NULL, SYSTEM_ONLY_NAME));
}

ATF_TC_WITHOUT_HEAD(scope_user_allow_list);
ATF_TC_BODY(scope_user_allow_list, tc)
{
	struct svc_domain user = { .kind = SVC_DOMAIN_USER, .uid = 1001 };

	/* USER resolves only the explicit system allow-list. */
	ATF_CHECK(svc_domain_resolves(&user, ALLOW_LOG_NAME));
	ATF_CHECK(svc_domain_resolves(&user, ALLOW_NOTIFY_NAME));
	/* Privileged system-only providers are invisible. */
	ATF_CHECK(!svc_domain_resolves(&user, SYSTEM_ONLY_NAME));
	ATF_CHECK(!svc_domain_resolves(&user, "org.5bsd.Identity"));
	ATF_CHECK(!svc_domain_resolves(&user, "org.5bsd.KernelModule"));
	/* No user-scoped services exist yet, so an unknown user name is denied. */
	ATF_CHECK(!svc_domain_resolves(&user, "org.5bsd.user.Thing"));
}



ATF_TC_WITHOUT_HEAD(control_domain_separation);
ATF_TC_BODY(control_domain_separation, tc)
{
	struct svc_domain system = { .kind = SVC_DOMAIN_SYSTEM, .uid = 0 };
	struct svc_domain user = { .kind = SVC_DOMAIN_USER, .uid = 1001 };
	struct svc_domain control = { .kind = SVC_DOMAIN_CONTROL, .uid = 0 };

	/* Names are classified control by the reserved ".Control" namespace. */
	ATF_CHECK(name_is_control("service.Control"));
	ATF_CHECK(name_is_control("lifecycle.Control"));
	ATF_CHECK(name_is_control("storage.Control"));
	ATF_CHECK(!name_is_control("system.Network"));
	ATF_CHECK(!name_is_control("org.5bsd.ControlPanel")); /* not a component */
	ATF_CHECK(!name_is_control("Control"));		      /* no dot */
	/* The reserved helper. namespace is never a control name. */
	ATF_CHECK(!name_is_control("helper.org.5bsd.Net.Control"));

	/* WORKS: a control name resolves through a CONTROL channel. */
	ATF_CHECK(svc_domain_permits(&control, SVC_DOMAIN_CONTROL,
	    "service.Control"));

	/* DOESN'T: SYSTEM/USER/NULL channels cannot see a control name. */
	ATF_CHECK(!svc_domain_permits(&system, SVC_DOMAIN_CONTROL,
	    "service.Control"));
	ATF_CHECK(!svc_domain_permits(&user, SVC_DOMAIN_CONTROL,
	    "service.Control"));
	ATF_CHECK(!svc_domain_permits(NULL, SVC_DOMAIN_CONTROL,
	    "lifecycle.Control"));

	/* DOESN'T: a CONTROL channel resolves nothing but control names. */
	ATF_CHECK(!svc_domain_permits(&control, SVC_DOMAIN_SYSTEM,
	    SYSTEM_ONLY_NAME));
	ATF_CHECK(!svc_domain_permits(&control, SVC_DOMAIN_SYSTEM,
	    ALLOW_LOG_NAME));

	/* SYSTEM/USER behave exactly as before for non-control names. */
	ATF_CHECK(svc_domain_permits(&system, SVC_DOMAIN_SYSTEM,
	    SYSTEM_ONLY_NAME));
	ATF_CHECK(svc_domain_permits(&user, SVC_DOMAIN_SYSTEM, ALLOW_LOG_NAME));
	ATF_CHECK(!svc_domain_permits(&user, SVC_DOMAIN_SYSTEM,
	    SYSTEM_ONLY_NAME));


}

ATF_TC_WITHOUT_HEAD(control_ondemand_gating);
ATF_TC_BODY(control_ondemand_gating, tc)
{
	struct svc_domain system = { .kind = SVC_DOMAIN_SYSTEM, .uid = 0 };
	struct svc_domain control = { .kind = SVC_DOMAIN_CONTROL, .uid = 0 };
	int error, rv;

	/*
	 * The control and service planes never cross for on-demand, either.
	 * These names are unregistered, so naming_lookup() takes the not-found
	 * branch and decides ENOENT (on-demand-eligible) vs EACCES (out of
	 * scope, no launch).
	 */

	/* A SYSTEM channel must NOT be able to force-launch a control name. */
	error = 0;
	rv = naming_lookup("service.Control", NULL, &system, NULL, &error,
	    NULL);
	ATF_CHECK_EQ(-1, rv);
	ATF_CHECK_EQ(EACCES, error);

	/* A CONTROL channel MAY on-demand its own control name. */
	error = 0;
	rv = naming_lookup("service.Control", NULL, &control, NULL, &error,
	    NULL);
	ATF_CHECK_EQ(-1, rv);
	ATF_CHECK_EQ(ENOENT, error);

	/* A CONTROL channel must NOT on-demand a non-control name. */
	error = 0;
	rv = naming_lookup(SYSTEM_ONLY_NAME, NULL, &control, NULL, &error,
	    NULL);
	ATF_CHECK_EQ(-1, rv);
	ATF_CHECK_EQ(EACCES, error);
}

ATF_TC_WITHOUT_HEAD(default_requester_is_system);
ATF_TC_BODY(default_requester_is_system, tc)
{
	struct svc_runtime requester;
	int error, rv;

	/*
	 * A zero-initialized (unmarked) requester defaults to SVC_DOMAIN_SYSTEM,
	 * so a lookup of an unregistered name returns ENOENT exactly as before —
	 * the domain layer does not change the default path.
	 */
	memset(&requester, 0, sizeof(requester));
	ATF_CHECK_EQ(SVC_DOMAIN_SYSTEM, requester.domain.kind);
	error = 0;
	rv = naming_lookup("org.5bsd.Nonexistent", &requester,
	    &requester.domain, NULL, &error, NULL);
	ATF_CHECK_EQ(-1, rv);
	ATF_CHECK_EQ(ENOENT, error);
}

ATF_TC_WITHOUT_HEAD(user_scope_hides_registered_name);
ATF_TC_BODY(user_scope_hides_registered_name, tc)
{
	struct svc_runtime provider;
	struct svc_domain user = { .kind = SVC_DOMAIN_USER, .uid = 1001 };
	int error, rv;

	/*
	 * A system-only name that is out of a USER domain's scope never mints a
	 * channel, whether it is registered or not.  naming_lookup() signals the
	 * out-of-scope case with EACCES *internally* so the caller fails fast
	 * (no on-demand launch the requester could never reach); the caller then
	 * maps EACCES to ENOENT on the wire, so the requester still cannot tell
	 * an out-of-scope name from an unregistered one (verified in the channel
	 * cases below).
	 */
	provider_register(&provider, SYSTEM_ONLY_NAME);

	error = 0;
	rv = naming_lookup(SYSTEM_ONLY_NAME, NULL, &user, NULL, &error, NULL);
	ATF_CHECK_EQ(-1, rv);
	ATF_CHECK_EQ(EACCES, error);		/* registered, but out of scope */

	error = 0;
	rv = naming_lookup("org.5bsd.NeverRegistered", NULL, &user, NULL,
	    &error, NULL);
	ATF_CHECK_EQ(-1, rv);
	ATF_CHECK_EQ(EACCES, error);		/* unregistered + out of scope */

	naming_remove_owner(&provider);
}

/* Skip cleanly if the ungated channel-create syscall (P1) is not loaded. */
static void
require_channel_create_syscall(const atf_tc_t *tc)
{
	int probe[2];

	(void)tc;
	if (mac_capability_channel_create(probe) == -1) {
		if (errno == ENOSYS)
			atf_tc_skip("mac_capability_channel_create syscall "
			    "unavailable (P1 module not loaded)");
		return;		/* a transient failure — let the test proceed */
	}
	(void)close(probe[0]);
	(void)close(probe[1]);
}

/* ------------------------------------------------------------------ */
/* Lines and route listeners (channel-ipc-promotion.md 5.6.2, S4b).    */
/* ------------------------------------------------------------------ */

/*
 * The test plays SwitchBoard's event loop on its own kqueue: every line and
 * listener domain.c registers carries its udata tag, and the test's own
 * events (a client end, a pipe from a child) carry none.
 *
 * In-process cases (the client is a chan_pair(2) peer in this process) need
 * no wait at all: everything that can happen is triggered by this thread,
 * so domain_pump_idle() handles events until none is pending and the case
 * then checks the client end with non-blocking calls.
 *
 * Cases with client processes wait on events only: a child's report on a
 * pipe, end of file on that pipe, or a child's exit (procdesc).  A child
 * blocked in chan_call(2) waits for the answer the test's loop sends; were a
 * regression to drop that answer without closing the line, nothing could
 * end the wait and ATF's timeout is the backstop (no finite event exists).
 */
#define	UNREGISTERED_NAME	"org.5bsd.test.Unregistered"

static void
domain_budget_init(void)
{

	ATF_REQUIRE_MSG(switchboard_fd_budget_init() == 0,
	    "switchboard_fd_budget_init: %s", strerror(errno));
}

static int
domain_kq(void)
{
	int kq;

	kq = kqueue();
	ATF_REQUIRE(kq >= 0);
	switchboard_kq = kq;
	return (kq);
}

/* Hand one event to domain.c as switchboard_dispatch_event() does. */
static void
domain_handle(struct kevent *ev, int kq)
{

	ATF_REQUIRE_MSG(domain_channel_owns_event(ev),
	    "an untagged event (ident %ju filter %d) reached domain.c",
	    (uintmax_t)ev->ident, ev->filter);
	domain_channel_event(ev, kq);
	domain_reap_failed();
}

/* In-process: handle every pending event until none is left. */
static void
domain_pump_idle(int kq)
{
	const struct timespec now = { 0, 0 };
	struct kevent ev;
	int n;

	for (;;) {
		n = kevent(kq, NULL, 0, &ev, 1, &now);
		if (n == -1 && errno == EINTR)
			continue;
		ATF_REQUIRE_MSG(n >= 0, "kevent: %s", strerror(errno));
		if (n == 0)
			return;
		domain_handle(&ev, kq);
	}
}

/*
 * With client processes: handle domain.c's events until an event of the
 * test's own arrives, and return it.
 */
static void
domain_pump_until_own(int kq, struct kevent *own)
{
	int n;

	for (;;) {
		n = kevent(kq, NULL, 0, own, 1, NULL);
		if (n == -1 && errno == EINTR)
			continue;
		ATF_REQUIRE_MSG(n == 1, "kevent: %s", strerror(errno));
		if (!domain_channel_owns_event(own))
			return;
		domain_channel_event(own, kq);
		domain_reap_failed();
	}
}

static void
own_unwatch(int kq, int fd, short filter)
{
	struct kevent change;

	EV_SET(&change, fd, filter, EV_DELETE, 0, 0, NULL);
	ATF_REQUIRE_MSG(kevent(kq, &change, 1, NULL, 0, NULL) == 0,
	    "kevent delete %d: %s", fd, strerror(errno));
}

static void
own_watch(int kq, int fd, short filter, u_int fflags)
{
	struct kevent change;

	EV_SET(&change, fd, filter, EV_ADD, fflags, 0, NULL);
	ATF_REQUIRE_MSG(kevent(kq, &change, 1, NULL, 0, NULL) == 0,
	    "kevent add %d: %s", fd, strerror(errno));
}

static unsigned
domain_lines(void)
{
	struct domain_stats st;

	domain_get_stats(&st);
	return (st.lines);
}

static bool
line_listed(const struct svc_lookup_channel *want)
{
	struct svc_lookup_channel *lc;

	LIST_FOREACH(lc, &lookup_channels, link)
		if (lc == want)
			return (true);
	return (false);
}

/* A line of scope (kind, uid) on a chan_pair(2) end; *clientp the peer. */
static struct svc_lookup_channel *
line_pair(int kq, enum svc_domain_kind kind, uid_t uid, int *clientp)
{
	struct svc_lookup_channel *lc;
	struct svc_domain domain;
	int pair[2];

	ATF_REQUIRE_MSG(chan_pair(pair, CHAN_CLOEXEC | CHAN_CLOFORK, -1) == 0,
	    "chan_pair: %s", strerror(errno));
	/* The client end: non-blocking, so a missing answer is EAGAIN. */
	ATF_REQUIRE(fcntl(pair[0], F_SETFL, O_NONBLOCK) == 0);
	memset(&domain, 0, sizeof(domain));
	domain.kind = kind;
	domain.uid = uid;
	lc = domain_line_adopt(pair[1], &domain, kq);
	ATF_REQUIRE_MSG(lc != NULL, "domain_line_adopt: %s", strerror(errno));
	*clientp = pair[0];
	return (lc);
}

/* Send a request on an in-process client end (an asynchronous call). */
static uint64_t
client_request(int client, const void *data, size_t len)
{
	struct chan_msg m;

	memset(&m, 0, sizeof(m));
	m.cm_data = __DECONST(void *, data);
	m.cm_len = len;
	ATF_REQUIRE_MSG(chan_send(client, &m, CHAN_ASYNC_CALL, NULL) == 0,
	    "request send: %s", strerror(errno));
	return (m.cm_token);
}

/*
 * The reply to `token` on an in-process client end, after the test's loop
 * went idle: 0 and *status, or the receive's errno (EAGAIN: no answer).
 */
static int
client_reply(int client, uint64_t token, int32_t *status, int *fdp)
{
	struct svc_reply reply;
	struct chan_msg m;
	int fd;

	fd = -1;
	memset(&m, 0, sizeof(m));
	memset(&reply, 0, sizeof(reply));
	m.cm_data = &reply;
	m.cm_len = sizeof(reply);
	m.cm_fds = &fd;
	m.cm_nfds = 1;
	if (chan_recv(client, &m, 0, NULL) == -1)
		return (errno);
	ATF_REQUIRE_MSG((m.cm_flags & CHAN_RF_REPLY) != 0 &&
	    m.cm_token == token, "not the reply: flags %#x token %ju",
	    m.cm_flags, (uintmax_t)m.cm_token);
	ATF_REQUIRE_EQ_MSG(sizeof(reply), m.cm_len, "reply of %zu bytes",
	    m.cm_len);
	*status = reply.status;
	if (fdp != NULL)
		*fdp = m.cm_nfds == 1 ? fd : -1;
	else if (m.cm_nfds == 1)
		(void)close(fd);
	return (0);
}

/* One in-process exchange: send, run the loop to idle, read the answer. */
static int
client_call(int kq, int client, const void *data, size_t len,
    int32_t *status)
{
	uint64_t token;

	token = client_request(client, data, len);
	domain_pump_idle(kq);
	return (client_reply(client, token, status, NULL));
}

static int
client_lookup(int kq, int client, const char *name, int32_t *status)
{
	struct svc_lookup_req req;

	memset(&req, 0, sizeof(req));
	req.op = SVC_OP_LOOKUP;
	strlcpy(req.name, name, sizeof(req.name));
	return (client_call(kq, client, &req, sizeof(req), status));
}

/*
 * A lookup on a line descriptor from a client process (blocking
 * chan_call(2)): 0 and *status, or the call's errno.
 */
static int
line_lookup(int fd, const char *name, int32_t *status)
{
	struct svc_lookup_req req;
	struct svc_reply reply;
	struct chan_msg rq, rp;
	int rfd;

	memset(&req, 0, sizeof(req));
	req.op = SVC_OP_LOOKUP;
	strlcpy(req.name, name, sizeof(req.name));
	memset(&rq, 0, sizeof(rq));
	rq.cm_data = &req;
	rq.cm_len = sizeof(req);
	memset(&rp, 0, sizeof(rp));
	memset(&reply, 0, sizeof(reply));
	rfd = -1;
	rp.cm_data = &reply;
	rp.cm_len = sizeof(reply);
	rp.cm_fds = &rfd;
	rp.cm_nfds = 1;
	if (chan_call(fd, &rq, &rp, 0, NULL) == -1)
		return (errno);
	if (rp.cm_nfds == 1 && rfd >= 0)
		(void)close(rfd);
	if (rp.cm_len != sizeof(reply))
		return (EBADMSG);
	*status = reply.status;
	return (0);
}

/* A test unit whose route domain_unit_route() makes. */
static void
test_unit(struct svc_runtime *svc, const char *label, enum svc_domain_kind kind)
{

	memset(svc, 0, sizeof(*svc));
	strlcpy(svc->manifest.label, label, sizeof(svc->manifest.label));
	svc->owner_uid = (uid_t)-1;
	svc->domain.kind = kind;
}

/*
 * What a client process reports on the test's pipe: one record (smaller
 * than PIPE_BUF, so writes by several children never interleave).
 */
#define	REP_CONNECTED	'C'	/* GET returned its line */
#define	REP_ANSWERED	'A'	/* the lookup was answered */
struct client_report {
	pid_t		pid;
	int		kind;
	int		get_error;	/* GET: 0 or errno */
	int		call_error;	/* chan_call: 0 or errno */
	int32_t		status;		/* the answer's status */
	uint64_t	end;		/* the client end's id (CHAN_CTL_INFO) */
};

static void
report(int fd, const struct client_report *r)
{

	if (write(fd, r, sizeof(*r)) != (ssize_t)sizeof(*r))
		_exit(70);
}

/*
 * A client process's work: install `connector` as its route (unless -1:
 * keep the inherited one), take its line, report it, look up
 * UNREGISTERED_NAME and report the answer.  With wait_release it then reads
 * `release`: each byte asks for one more lookup on the same line, reported
 * the same way, and end of file (the test closed it, or exited) ends it.
 */
static void
client_work(int connector, int out, int release, bool wait_release)
{
	struct client_report r;
	struct chan_info ci;
	ssize_t n;
	char byte;
	int fd;

	memset(&r, 0, sizeof(r));
	r.pid = getpid();
	if (connector >= 0 && service_install_ambient_lookup(connector) == -1)
		_exit(71);
	fd = service_ambient_lookup_fd();
	r.get_error = fd == -1 ? errno : 0;
	if (fd >= 0 && chan_ctl(fd, CHAN_CTL_INFO, &ci) == 0)
		r.end = ci.ci_end;
	r.kind = REP_CONNECTED;
	report(out, &r);
	for (;;) {
		r.call_error = fd >= 0 ?
		    line_lookup(fd, UNREGISTERED_NAME, &r.status) : EBADF;
		r.kind = REP_ANSWERED;
		report(out, &r);
		if (!wait_release)
			return;
		while ((n = read(release, &byte, 1)) == -1 && errno == EINTR)
			;
		if (n != 1)
			return;
	}
}

static void __dead2
client_main(int connector, int out, int release, bool wait_release)
{

	client_work(connector, out, release, wait_release);
	_exit(0);
}

/* Read one report from the test's pipe; fails at end of file. */
static void
read_report(int fd, struct client_report *r)
{
	ssize_t n;

	n = read(fd, r, sizeof(*r));
	ATF_REQUIRE_MSG(n == (ssize_t)sizeof(*r), "a client exited without "
	    "its report (read %zd: %s)", n, n == -1 ? strerror(errno) : "eof");
}

/*
 * Run the loop until `want` answered reports have arrived; connected
 * reports are counted in *connectedp when not NULL.  Answered reports are
 * stored in order.
 */
static void
pump_reports(int kq, int out, struct client_report *answered, int want,
    int *connectedp)
{
	struct client_report r;
	struct kevent own;
	int got;

	got = 0;
	while (got < want) {
		domain_pump_until_own(kq, &own);
		ATF_REQUIRE_MSG((int)own.ident == out && own.filter ==
		    EVFILT_READ, "unexpected event ident %ju filter %d",
		    (uintmax_t)own.ident, own.filter);
		read_report(out, &r);
		if (r.kind == REP_CONNECTED) {
			if (connectedp != NULL)
				(*connectedp)++;
			continue;
		}
		answered[got++] = r;
	}
}

static void
check_answered(const struct client_report *r)
{

	ATF_CHECK_EQ_MSG(0, r->get_error, "pid %d: GET: %s", (int)r->pid,
	    strerror(r->get_error));
	ATF_CHECK_EQ_MSG(0, r->call_error, "pid %d: lookup call: %s",
	    (int)r->pid, strerror(r->call_error));
	ATF_CHECK_EQ_MSG(ENOENT, r->status, "pid %d: answer status %d",
	    (int)r->pid, (int)r->status);
}

/* The line whose peer is the client end `end`, or NULL. */
static struct svc_lookup_channel *
line_of_client(uint64_t end, struct chan_info *cip)
{
	struct svc_lookup_channel *lc;

	LIST_FOREACH(lc, &lookup_channels, link) {
		if (chan_ctl(lc->fd, CHAN_CTL_INFO, cip) == 0 &&
		    cip->ci_peer_end == end)
			return (lc);
	}
	return (NULL);
}

/*
 * P0.6 of the channel promotion (channel-ipc-promotion.md S0; marker removed
 * in S4b): a parent and the child it forks each get their own line to
 * SwitchBoard.  The route is a unit route SwitchBoard's own code makes
 * (domain_unit_route()); a client process installs its connector (SET),
 * forks, and both take their line (GET) and look a name up.  Both are
 * answered, the two lines are different SwitchBoard-side lines, and each
 * line's peer is the process that connected it (ci_peer).  On dev the slot
 * held one shared route, so both lookups arrived on one descriptor.
 */
ATF_TC(lookup_lines_per_process);
ATF_TC_HEAD(lookup_lines_per_process, tc)
{
	atf_tc_set_md_var(tc, "descr", "P0.6: a parent's and its forked "
	    "child's lookups arrive on different SwitchBoard-side lines");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(lookup_lines_per_process, tc)
{
	struct client_report rep[2];
	struct svc_lookup_channel *lc[2];
	struct svc_runtime unit;
	struct chan_info ci;
	int connector, kq, out[2], release[2], status, i;
	pid_t parent, child;

	require_process_context();
	kq = domain_kq();
	domain_budget_init();
	test_unit(&unit, "test.Lines/unit", SVC_DOMAIN_SYSTEM);
	ATF_REQUIRE_MSG(domain_unit_route(&unit, 0, &connector, kq) == 0,
	    "domain_unit_route: %s", strerror(errno));
	ATF_REQUIRE(pipe2(out, O_CLOEXEC) == 0);
	ATF_REQUIRE(pipe2(release, O_CLOEXEC) == 0);
	own_watch(kq, out[0], EVFILT_READ, 0);

	parent = fork();
	ATF_REQUIRE(parent >= 0);
	if (parent == 0) {
		(void)close(out[0]);
		(void)close(release[1]);
		if (service_install_ambient_lookup(connector) == -1)
			_exit(71);
		child = fork();
		if (child == -1)
			_exit(72);
		if (child == 0)
			client_main(-1, out[1], release[0], true);
		client_work(-1, out[1], release[0], true);
		_exit(waitpid(child, &status, 0) == child &&
		    WIFEXITED(status) && WEXITSTATUS(status) == 0 ? 0 : 74);
	}
	(void)close(out[1]);
	(void)close(release[0]);
	(void)close(connector);

	pump_reports(kq, out[0], rep, 2, NULL);
	for (i = 0; i < 2; i++) {
		check_answered(&rep[i]);
		lc[i] = line_of_client(rep[i].end, &ci);
		ATF_REQUIRE_MSG(lc[i] != NULL, "no line serves pid %d's end %ju",
		    (int)rep[i].pid, (uintmax_t)rep[i].end);
		ATF_CHECK_EQ_MSG(rep[i].pid, audit_token_to_pid(
		    ci.ci_peer.cs_token), "pid %d's line names pid %d",
		    (int)rep[i].pid, (int)audit_token_to_pid(
		    ci.ci_peer.cs_token));
		ATF_CHECK_MSG((ci.ci_flags & CHAN_IF_BOOTSTRAP) != 0,
		    "pid %d's line is not a route line", (int)rep[i].pid);
	}
	ATF_CHECK_MSG(rep[0].pid != rep[1].pid, "one process reported twice");
	ATF_CHECK_MSG(lc[0] != lc[1], "both lookups arrived on SwitchBoard-side "
	    "line fd %d", lc[0]->fd);
	ATF_CHECK_EQ(2, domain_lines());

	(void)close(release[1]);
	ATF_REQUIRE(waitpid(parent, &status, 0) == parent);
	ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "client processes: status %#x", status);
	domain_channel_teardown();
	ATF_CHECK(unit.route == NULL);
	close(kq);
}

/*
 * A program's exit ends exactly its own line: of two client processes, the
 * one that exits has its line freed when the end of file is handled, and
 * the other's line is still listed and still answers a lookup.
 */
ATF_TC(line_eof_frees_one);
ATF_TC_HEAD(line_eof_frees_one, tc)
{
	atf_tc_set_md_var(tc, "descr", "a client's exit frees exactly its "
	    "line; the other client's line keeps answering");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(line_eof_frees_one, tc)
{
	struct client_report rep[2], again;
	struct svc_lookup_channel *lc[2];
	struct svc_runtime unit;
	struct chan_info ci;
	struct kevent own;
	const struct timespec now = { 0, 0 };
	int connector, kq, out[2], rel[2][2], pd[2], status, i, j, n;
	pid_t pid[2];

	require_process_context();
	kq = domain_kq();
	domain_budget_init();
	test_unit(&unit, "test.Lines/eof", SVC_DOMAIN_SYSTEM);
	ATF_REQUIRE(domain_unit_route(&unit, 0, &connector, kq) == 0);
	ATF_REQUIRE(pipe2(out, O_CLOEXEC) == 0);
	own_watch(kq, out[0], EVFILT_READ, 0);
	for (i = 0; i < 2; i++) {
		ATF_REQUIRE(pipe2(rel[i], O_CLOEXEC) == 0);
		pid[i] = pdfork(&pd[i], PD_CLOEXEC);
		ATF_REQUIRE(pid[i] >= 0);
		if (pid[i] == 0) {
			(void)close(out[0]);
			(void)close(rel[i][1]);
			/*
			 * An earlier child's release end too: held here, it
			 * would keep that child from seeing end of file.
			 */
			for (j = 0; j < i; j++)
				(void)close(rel[j][1]);
			client_main(connector, out[1], rel[i][0], true);
		}
		(void)close(rel[i][0]);
	}
	(void)close(out[1]);
	(void)close(connector);

	/* lc[i] is child i's line. */
	pump_reports(kq, out[0], rep, 2, NULL);
	for (i = 0; i < 2; i++) {
		j = rep[0].pid == pid[i] ? 0 : 1;
		ATF_REQUIRE_EQ_MSG(pid[i], rep[j].pid, "child %d sent no answer "
		    "report", i);
		check_answered(&rep[j]);
		lc[i] = line_of_client(rep[j].end, &ci);
		ATF_REQUIRE_MSG(lc[i] != NULL, "no line serves child %d", i);
	}
	ATF_REQUIRE_EQ(2, domain_lines());

	/*
	 * End child 0.  Its descriptors are closed before its exit is
	 * reported, so once the procdesc reports it, the end of file of its
	 * line is pending on the kqueue: handle what is pending, no more.
	 */
	own_watch(kq, pd[0], EVFILT_PROCDESC, NOTE_EXIT);
	(void)close(rel[0][1]);
	domain_pump_until_own(kq, &own);
	ATF_REQUIRE_MSG(own.filter == EVFILT_PROCDESC && (int)own.ident ==
	    pd[0], "unexpected event ident %ju filter %d",
	    (uintmax_t)own.ident, own.filter);
	for (;;) {
		n = kevent(kq, NULL, 0, &own, 1, &now);
		ATF_REQUIRE(n >= 0);
		if (n == 0)
			break;
		if (domain_channel_owns_event(&own))
			domain_handle(&own, kq);
	}
	ATF_CHECK_EQ_MSG(1, domain_lines(), "%u lines after one client's "
	    "exit", domain_lines());
	ATF_CHECK_MSG(!line_listed(lc[0]), "the exited client's line is "
	    "still listed");
	ATF_REQUIRE_MSG(line_listed(lc[1]), "the other client's line was "
	    "freed too");

	/* Child 1 looks up again on its line, and is answered. */
	ATF_REQUIRE(write(rel[1][1], "g", 1) == 1);
	pump_reports(kq, out[0], &again, 1, NULL);
	ATF_CHECK_EQ(pid[1], again.pid);
	check_answered(&again);
	ATF_CHECK(line_listed(lc[1]));

	(void)close(rel[1][1]);
	for (i = 0; i < 2; i++) {
		ATF_REQUIRE(waitpid(pid[i], &status, 0) == pid[i]);
		ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
		    "client %d: status %#x", i, status);
	}
	domain_channel_teardown();
	close(kq);
}

/*
 * A line is closed only for its own fault, and only it: a protocol
 * violation (an event: programs only call) closes that line at once, and a
 * line whose SwitchBoard-side end can no longer be read (shut down, as a
 * failing dispatch leaves it) is closed when its event is handled; a third
 * line keeps answering throughout.
 */
ATF_TC(dispatch_error_isolated);
ATF_TC_HEAD(dispatch_error_isolated, tc)
{
	atf_tc_set_md_var(tc, "descr", "a protocol violation or a failing "
	    "dispatch on one line closes that line only; the others are "
	    "served");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(dispatch_error_isolated, tc)
{
	struct svc_lookup_channel *bad, *dead, *good;
	struct svc_lookup_req req;
	struct chan_msg m;
	int32_t status;
	int cbad, cdead, cgood, kq, error;

	kq = domain_kq();
	domain_budget_init();
	bad = line_pair(kq, SVC_DOMAIN_SYSTEM, 0, &cbad);
	dead = line_pair(kq, SVC_DOMAIN_SYSTEM, 0, &cdead);
	good = line_pair(kq, SVC_DOMAIN_SYSTEM, 0, &cgood);
	ATF_REQUIRE_EQ(3, domain_lines());

	/* An event, not a request, on `bad`. */
	memset(&req, 0, sizeof(req));
	req.op = SVC_OP_LOOKUP;
	strlcpy(req.name, UNREGISTERED_NAME, sizeof(req.name));
	memset(&m, 0, sizeof(m));
	m.cm_data = &req;
	m.cm_len = sizeof(req);
	ATF_REQUIRE_MSG(chan_send(cbad, &m, 0, NULL) == 0, "event send: %s",
	    strerror(errno));
	/* `dead`'s own end fails: its next dispatch cannot read it. */
	(void)client_request(cdead, &req, sizeof(req));
	ATF_REQUIRE_MSG(chan_ctl(dead->fd, CHAN_CTL_SHUTDOWN, NULL) == 0,
	    "shut down the line's end: %s", strerror(errno));
	domain_pump_idle(kq);

	ATF_CHECK_MSG(!line_listed(bad), "the line that sent an event is "
	    "still served");
	ATF_CHECK_MSG(!line_listed(dead), "the line whose end failed is "
	    "still served");
	ATF_REQUIRE_MSG(line_listed(good), "the innocent line was closed");
	ATF_CHECK_EQ(1, domain_lines());
	/* The violator's program sees its line end. */
	memset(&m, 0, sizeof(m));
	m.cm_data = &req;
	m.cm_len = sizeof(req);
	ATF_CHECK_EQ_MSG(-1, chan_recv(cbad, &m, 0, NULL), "a message came "
	    "back on the closed line");
	ATF_CHECK_EQ_MSG(ECONNRESET, errno, "receive on the closed line: %s",
	    strerror(errno));

	error = client_lookup(kq, cgood, UNREGISTERED_NAME, &status);
	ATF_CHECK_EQ_MSG(0, error, "lookup on the innocent line: %s",
	    strerror(error));
	ATF_CHECK_EQ(ENOENT, status);

	close(cbad);
	close(cdead);
	close(cgood);
	domain_channel_teardown();
	close(kq);
}

/*
 * The operations of the shared routes are retired in place: on a line,
 * SVC_OP_REGISTER_LOOKUP and SVC_OP_AMBIENT_HELLO are answered ENOTSUP, an
 * unknown operation ENOTSUP, and the line goes on answering lookups.
 */
ATF_TC(retired_ops_enotsup);
ATF_TC_HEAD(retired_ops_enotsup, tc)
{
	atf_tc_set_md_var(tc, "descr", "REGISTER_LOOKUP, AMBIENT_HELLO and an "
	    "unknown operation on a line answer ENOTSUP; the line keeps "
	    "serving lookups");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(retired_ops_enotsup, tc)
{
	static const uint32_t ops[] = {
		SVC_OP_REGISTER_LOOKUP, SVC_OP_AMBIENT_HELLO, 0xdeadbeefU
	};
	uint32_t msg[2];
	int32_t status;
	int client, kq, error;
	unsigned i;

	kq = domain_kq();
	domain_budget_init();
	(void)line_pair(kq, SVC_DOMAIN_SYSTEM, 0, &client);
	for (i = 0; i < nitems(ops); i++) {
		msg[0] = ops[i];
		msg[1] = 0;
		status = -1;
		error = client_call(kq, client, msg, sizeof(msg), &status);
		ATF_CHECK_EQ_MSG(0, error, "op %u: no answer: %s", ops[i],
		    strerror(error));
		ATF_CHECK_EQ_MSG(ENOTSUP, status, "op %u answered %d", ops[i],
		    (int)status);
	}
	ATF_CHECK_EQ(1, domain_lines());
	error = client_lookup(kq, client, UNREGISTERED_NAME, &status);
	ATF_CHECK_EQ_MSG(0, error, "lookup after the refusals: %s",
	    strerror(error));
	ATF_CHECK_EQ(ENOENT, status);
	close(client);
	domain_channel_teardown();
	close(kq);
}

/*
 * The retired login mint (SVC_OP_MINT_DOMAIN) is refused EPERM on a line of
 * any scope, whatever domain it asks for, and nothing is minted.
 */
ATF_TC(mint_on_line_retired);
ATF_TC_HEAD(mint_on_line_retired, tc)
{
	atf_tc_set_md_var(tc, "descr", "SVC_OP_MINT_DOMAIN on a SYSTEM or "
	    "USER line is refused with EPERM and mints nothing");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(mint_on_line_retired, tc)
{
	struct svc_mint_domain_req req;
	int32_t status;
	int client[2], kq, error, i;
	uint64_t token;
	int fd;

	kq = domain_kq();
	domain_budget_init();
	(void)line_pair(kq, SVC_DOMAIN_SYSTEM, 0, &client[0]);
	(void)line_pair(kq, SVC_DOMAIN_USER, 1001, &client[1]);
	for (i = 0; i < 2; i++) {
		memset(&req, 0, sizeof(req));
		req.op = SVC_OP_MINT_DOMAIN;
		req.domain = i == 0 ? SVC_MINT_DOMAIN_SYSTEM :
		    SVC_MINT_DOMAIN_USER;
		req.uid = 7777;
		token = client_request(client[i], &req, sizeof(req));
		domain_pump_idle(kq);
		fd = -1;
		error = client_reply(client[i], token, &status, &fd);
		ATF_CHECK_EQ_MSG(0, error, "line %d: no answer: %s", i,
		    strerror(error));
		ATF_CHECK_EQ_MSG(EPERM, status, "line %d answered %d", i,
		    (int)status);
		ATF_CHECK_EQ_MSG(-1, fd, "line %d: the refusal carried a "
		    "descriptor", i);
		if (fd >= 0)
			close(fd);
	}
	ATF_CHECK_EQ(2, domain_lines());
	close(client[0]);
	close(client[1]);
	domain_channel_teardown();
	close(kq);
}

/*
 * A line keeps the scope of the listener that accepted it: a USER line hides
 * a registered system-only name (ENOENT, exactly as an unregistered one),
 * and a SYSTEM line gives the anonymous test process no system authority
 * either (ENOENT) while a user-visible name resolves through it.
 */
ATF_TC(line_scope);
ATF_TC_HEAD(line_scope, tc)
{
	atf_tc_set_md_var(tc, "descr", "a USER line hides a system-only name "
	    "(ENOENT); a SYSTEM line resolves a public name and grants an "
	    "anonymous caller no system-only name");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(line_scope, tc)
{
	struct svc_runtime provider, public_provider;
	int32_t status;
	int user, sys, kq, error, fd;
	uint64_t token;

	require_channel_create_syscall(tc);
	kq = domain_kq();
	domain_budget_init();
	provider_register(&provider, SYSTEM_ONLY_NAME);
	provider_register(&public_provider, ALLOW_LOG_NAME);
	(void)line_pair(kq, SVC_DOMAIN_USER, 4321, &user);
	(void)line_pair(kq, SVC_DOMAIN_SYSTEM, 0, &sys);

	error = client_lookup(kq, user, SYSTEM_ONLY_NAME, &status);
	ATF_CHECK_EQ_MSG(0, error, "USER line: %s", strerror(error));
	ATF_CHECK_EQ_MSG(ENOENT, status, "USER line answered %d for a "
	    "system-only name", (int)status);
	error = client_lookup(kq, sys, SYSTEM_ONLY_NAME, &status);
	ATF_CHECK_EQ_MSG(0, error, "SYSTEM line: %s", strerror(error));
	ATF_CHECK_EQ_MSG(ENOENT, status, "SYSTEM line answered %d for a "
	    "system-only name to an anonymous caller", (int)status);

	{
		struct svc_lookup_req req;

		memset(&req, 0, sizeof(req));
		req.op = SVC_OP_LOOKUP;
		strlcpy(req.name, ALLOW_LOG_NAME, sizeof(req.name));
		token = client_request(sys, &req, sizeof(req));
		domain_pump_idle(kq);
		fd = -1;
		error = client_reply(sys, token, &status, &fd);
		ATF_CHECK_EQ_MSG(0, error, "public lookup: %s", strerror(error));
		ATF_CHECK_EQ_MSG(0, status, "public lookup answered %d",
		    (int)status);
		ATF_CHECK_MSG(fd >= 0, "public lookup carried no session");
		if (fd >= 0)
			close(fd);
	}

	naming_remove_owner(&provider);
	naming_remove_owner(&public_provider);
	close(user);
	close(sys);
	domain_channel_teardown();
	close(kq);
}

/*
 * The descriptor budget (5.6.2): with room for only a few lines, the lines
 * of further clients wait on the listener, accepting stops (EV_DISABLE),
 * and each line's close lets the next one in; every lookup is answered.
 * The unbound system listener's connector is the route (a SwitchBoard that
 * is not the boot's).
 */
#define	BACKOFF_FIT	2	/* lines that fit beyond the reserve */
#define	BACKOFF_CLIENTS	5

/* Free descriptor slots below `limit`. */
static int
free_slots_below(int limit)
{
	int fd, n;

	n = 0;
	for (fd = 0; fd < limit; fd++)
		if (fcntl(fd, F_GETFD) == -1 && errno == EBADF)
			n++;
	return (n);
}

/* One report; an answered one is stored at rep[*gotp]. */
static void
read_answered(int out, struct client_report *rep, int *gotp)
{
	struct client_report r;

	read_report(out, &r);
	if (r.kind != REP_CONNECTED) {
		ATF_REQUIRE_MSG(*gotp < BACKOFF_CLIENTS, "more answers than "
		    "clients");
		rep[(*gotp)++] = r;
	}
}

ATF_TC(budget_backoff);
ATF_TC_HEAD(budget_backoff, tc)
{
	atf_tc_set_md_var(tc, "descr", "at the descriptor budget accepting "
	    "stops and resumes as lines close; every client's lookup is "
	    "answered");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(budget_backoff, tc)
{
	struct client_report rep[BACKOFF_CLIENTS], answered[BACKOFF_FIT];
	struct domain_stats st;
	struct rlimit saved, low;
	const struct timespec now = { 0, 0 };
	struct kevent ev;
	int connector, kq, out[2], release[2], status, i, connected, limit, n;
	int got, reaped;
	uint64_t before;
	pid_t pid[BACKOFF_CLIENTS];

	require_process_context();
	kq = domain_kq();
	domain_budget_init();
	ATF_REQUIRE_MSG(domain_system_listen(-1, false, kq) == 0,
	    "domain_system_listen: %s", strerror(errno));
	ATF_CHECK(!domain_system_is_bound());
	connector = domain_system_connector();
	ATF_REQUIRE_MSG(connector >= 0, "domain_system_connector: %s",
	    strerror(errno));
	ATF_REQUIRE(pipe2(out, O_CLOEXEC) == 0);
	ATF_REQUIRE(pipe2(release, O_CLOEXEC) == 0);
	own_watch(kq, out[0], EVFILT_READ, 0);

	ATF_REQUIRE(getrlimit(RLIMIT_NOFILE, &saved) == 0);
	for (i = 0; i < BACKOFF_CLIENTS; i++) {
		pid[i] = fork();
		ATF_REQUIRE(pid[i] >= 0);
		if (pid[i] == 0) {
			(void)close(out[0]);
			(void)close(release[1]);
			client_main(connector, out[1], release[0], true);
		}
	}
	(void)close(out[1]);
	(void)close(release[0]);
	(void)close(connector);

	/*
	 * Room for BACKOFF_FIT lines: an accept needs DOMAIN_ACCEPT_FDS free
	 * slots beyond the reserve and keeps one, so the limit leaves
	 * BACKOFF_FIT + DOMAIN_ACCEPT_FDS - 1 free slots.
	 */
	limit = 0;
	for (n = 0; n < (int)saved.rlim_cur && limit == 0; n++)
		if (free_slots_below(n) == BACKOFF_FIT + DOMAIN_ACCEPT_FDS - 1)
			limit = n;
	ATF_REQUIRE_MSG(limit > 0, "no descriptor limit leaves %d free slots",
	    BACKOFF_FIT + DOMAIN_ACCEPT_FDS - 1);
	low = saved;
	low.rlim_cur = (rlim_t)limit;
	ATF_REQUIRE(setrlimit(RLIMIT_NOFILE, &low) == 0);

	/*
	 * Every client connects; BACKOFF_FIT lines are accepted and answered,
	 * and the clients hold them.  Then everything pending is handled: the
	 * listener has lines waiting and no room, so accepting stops.
	 */
	connected = 0;
	pump_reports(kq, out[0], answered, BACKOFF_FIT, &connected);
	while (connected < BACKOFF_CLIENTS) {
		struct client_report r;

		domain_pump_until_own(kq, &ev);
		read_report(out[0], &r);
		ATF_REQUIRE_MSG(r.kind == REP_CONNECTED, "pid %d was answered "
		    "beyond the budget", (int)r.pid);
		connected++;
	}
	for (;;) {
		n = kevent(kq, NULL, 0, &ev, 1, &now);
		ATF_REQUIRE(n >= 0);
		if (n == 0)
			break;
		ATF_REQUIRE_MSG(domain_channel_owns_event(&ev), "a report "
		    "arrived while every line beyond the budget waits");
		domain_handle(&ev, kq);
	}
	domain_get_stats(&st);
	ATF_CHECK_EQ_MSG(BACKOFF_FIT, st.lines, "%u lines at the budget",
	    st.lines);
	ATF_CHECK_MSG(st.pauses >= 1, "accepting never stopped at the budget");

	/*
	 * The answered clients let go.  Each one, once answered, exits;
	 * its exit closes its line before it is reported, so after waitpid
	 * its end of file is pending, and handling what is pending (no more:
	 * a zero timeout) closes the line, resumes accepting, accepts a
	 * waiting line and answers the lookup already queued on it, all
	 * synchronously.  A lost resume therefore fails here at once
	 * instead of leaving the case asleep.  A client reports its answer
	 * before it exits, so the next pid to wait for is known by then
	 * (read_report() fails at end of file if every client is gone).
	 */
	(void)close(release[1]);
	memcpy(rep, answered, sizeof(answered));
	got = BACKOFF_FIT;
	for (reaped = 0; reaped < BACKOFF_CLIENTS; reaped++) {
		while (reaped >= got)
			read_answered(out[0], rep, &got);
		ATF_REQUIRE(waitpid(rep[reaped].pid, &status, 0) ==
		    rep[reaped].pid);
		ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
		    "client %d: status %#x", (int)rep[reaped].pid, status);
		domain_get_stats(&st);
		before = st.accepted;
		for (;;) {
			n = kevent(kq, NULL, 0, &ev, 1, &now);
			ATF_REQUIRE(n >= 0);
			if (n == 0)
				break;
			if (domain_channel_owns_event(&ev))
				domain_handle(&ev, kq);
			else if (ev.data > 0)
				read_answered(out[0], rep, &got);
			else {
				/*
				 * The report pipe at end of file with nothing
				 * left (every client has exited and every
				 * report was read): stop watching it, or it
				 * would fire again at once.
				 */
				ATF_REQUIRE((ev.flags & EV_EOF) != 0);
				own_unwatch(kq, out[0], EVFILT_READ);
			}
		}
		domain_get_stats(&st);
		ATF_REQUIRE_MSG(before == BACKOFF_CLIENTS ||
		    st.accepted > before, "accepting did not resume when a "
		    "line closed (%ju accepted, %u lines)",
		    (uintmax_t)st.accepted, st.lines);
	}
	for (i = 0; i < BACKOFF_CLIENTS; i++)
		check_answered(&rep[i]);
	domain_get_stats(&st);
	ATF_CHECK_EQ_MSG(BACKOFF_CLIENTS, (int)st.accepted, "%ju lines "
	    "accepted", (uintmax_t)st.accepted);

	ATF_REQUIRE(setrlimit(RLIMIT_NOFILE, &saved) == 0);
	domain_channel_teardown();
	close(kq);
}

/*
 * Review 1 M2: the budget counts every descriptor SwitchBoard holds, not
 * only lines, so it can be reached with no line at all; then no line close
 * will ever come to resume accepting.  SwitchBoard asks after every event
 * it handles whether room is back (switchboard_dispatch_event() calls
 * domain_accept_retry()); the case plays that loop.  A descriptor that is
 * not a line ("hog") fills the budget, one client's line waits, accepting
 * stops with zero lines; then the hog is closed and an event of the test's
 * own is handled, followed by the retry, and handling what is pending (a
 * zero timeout) accepts the line and answers its lookup at once.  Without
 * the retry nothing is accepted and the case fails, it does not wait.
 */
ATF_TC(budget_resume_without_lines);
ATF_TC_HEAD(budget_resume_without_lines, tc)
{
	atf_tc_set_md_var(tc, "descr", "accepting stopped at the budget with "
	    "no line resumes after the next event once a descriptor is "
	    "free");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(budget_resume_without_lines, tc)
{
	struct client_report r;
	struct domain_stats st;
	struct rlimit saved, low;
	const struct timespec now = { 0, 0 };
	struct kevent ev;
	int connector, kq, out[2], release[2], kick[2], hog, status, limit, n;
	char byte;
	pid_t pid;

	require_process_context();
	kq = domain_kq();
	domain_budget_init();
	ATF_REQUIRE_MSG(domain_system_listen(-1, false, kq) == 0,
	    "domain_system_listen: %s", strerror(errno));
	connector = domain_system_connector();
	ATF_REQUIRE(connector >= 0);
	ATF_REQUIRE(pipe2(out, O_CLOEXEC) == 0);
	ATF_REQUIRE(pipe2(release, O_CLOEXEC) == 0);
	ATF_REQUIRE(pipe2(kick, O_CLOEXEC) == 0);
	own_watch(kq, out[0], EVFILT_READ, 0);
	own_watch(kq, kick[0], EVFILT_READ, 0);
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		(void)close(out[0]);
		(void)close(release[1]);
		client_main(connector, out[1], release[0], true);
	}
	(void)close(out[1]);
	(void)close(release[0]);
	(void)close(connector);

	/* Exactly an accept's room, then the hog takes one slot of it. */
	ATF_REQUIRE(getrlimit(RLIMIT_NOFILE, &saved) == 0);
	limit = 0;
	for (n = 0; n < (int)saved.rlim_cur && limit == 0; n++)
		if (free_slots_below(n) == DOMAIN_ACCEPT_FDS)
			limit = n;
	ATF_REQUIRE_MSG(limit > 0, "no descriptor limit leaves %d free slots",
	    DOMAIN_ACCEPT_FDS);
	low = saved;
	low.rlim_cur = (rlim_t)limit;
	ATF_REQUIRE(setrlimit(RLIMIT_NOFILE, &low) == 0);
	hog = open("/dev/null", O_RDONLY | O_CLOEXEC);
	ATF_REQUIRE(hog >= 0);

	/* The client's line waits; accepting stops with no line. */
	domain_pump_until_own(kq, &ev);
	ATF_REQUIRE_MSG((int)ev.ident == out[0], "unexpected event ident %ju",
	    (uintmax_t)ev.ident);
	read_report(out[0], &r);
	ATF_REQUIRE_MSG(r.kind == REP_CONNECTED, "the client was answered "
	    "beyond the budget");
	for (;;) {
		n = kevent(kq, NULL, 0, &ev, 1, &now);
		ATF_REQUIRE(n >= 0);
		if (n == 0)
			break;
		ATF_REQUIRE_MSG(domain_channel_owns_event(&ev), "a report "
		    "arrived while the line waits");
		domain_handle(&ev, kq);
	}
	domain_get_stats(&st);
	ATF_REQUIRE_EQ_MSG(0u, st.lines, "%u lines at the budget", st.lines);
	ATF_REQUIRE_MSG(st.pauses >= 1, "accepting never stopped");

	/* A descriptor is freed; the next event, then the retry. */
	(void)close(hog);
	ATF_REQUIRE(write(kick[1], "k", 1) == 1);
	domain_pump_until_own(kq, &ev);
	ATF_REQUIRE_MSG((int)ev.ident == kick[0], "unexpected event ident "
	    "%ju", (uintmax_t)ev.ident);
	ATF_REQUIRE(read(kick[0], &byte, 1) == 1);
	domain_accept_retry(kq);
	for (;;) {
		n = kevent(kq, NULL, 0, &ev, 1, &now);
		ATF_REQUIRE(n >= 0);
		if (n == 0)
			break;
		if (domain_channel_owns_event(&ev))
			domain_handle(&ev, kq);
		else
			break;	/* the client's answer report: read below */
	}
	domain_get_stats(&st);
	ATF_REQUIRE_EQ_MSG(1u, (unsigned)st.accepted, "accepting did not "
	    "resume after a descriptor was freed (%ju accepted)",
	    (uintmax_t)st.accepted);
	read_report(out[0], &r);
	check_answered(&r);

	ATF_REQUIRE(setrlimit(RLIMIT_NOFILE, &saved) == 0);
	(void)close(release[1]);
	ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
	ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "client: status %#x", status);
	domain_channel_teardown();
	close(kq);
}

/*
 * Review 2 R2-M1: an accept that fails with ENFILE pauses accepting, and the
 * retry after each event (switchboard_dispatch_event() -> domain_accept_retry(),
 * played here) must not resume it while the system's file table stays full:
 * the descriptor budget's proof cannot see that table (a duplicate takes a
 * slot, not a file), so a resume would make the level-triggered listener
 * fail again at once, for ever.  The stand-ins above make chan_accept(2) and
 * kqueue(2) answer ENFILE; a second accept while they do is the spin, and
 * fails the case at that accept instead of looping.  Once the table has
 * room, the next event's retry resumes and the waiting line is answered.
 */
static void
enfile_drain(int kq)
{
	const struct timespec now = { 0, 0 };
	struct kevent ev;
	int n;

	for (;;) {
		n = kevent(kq, NULL, 0, &ev, 1, &now);
		ATF_REQUIRE(n >= 0);
		if (n == 0 || !domain_channel_owns_event(&ev))
			return;
		domain_handle(&ev, kq);
		domain_accept_retry(kq);
		ATF_REQUIRE_MSG(!test_spun, "accepted again while the system's "
		    "file table is full: the ENFILE pause resumed");
	}
}

ATF_TC(enfile_pause_no_spin);
ATF_TC_HEAD(enfile_pause_no_spin, tc)
{
	atf_tc_set_md_var(tc, "descr", "an accept that fails ENFILE pauses "
	    "accepting until a later event finds a file can be made; no "
	    "re-accept in between");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(enfile_pause_no_spin, tc)
{
	struct client_report r;
	struct domain_stats st;
	struct kevent ev;
	int connector, kq, out[2], release[2], kick[2], status;
	char byte;
	pid_t pid;

	require_process_context();
	kq = domain_kq();
	domain_budget_init();
	ATF_REQUIRE_MSG(domain_system_listen(-1, false, kq) == 0,
	    "domain_system_listen: %s", strerror(errno));
	connector = domain_system_connector();
	ATF_REQUIRE(connector >= 0);
	ATF_REQUIRE(pipe2(out, O_CLOEXEC) == 0);
	ATF_REQUIRE(pipe2(release, O_CLOEXEC) == 0);
	ATF_REQUIRE(pipe2(kick, O_CLOEXEC) == 0);
	own_watch(kq, out[0], EVFILT_READ, 0);
	own_watch(kq, kick[0], EVFILT_READ, 0);
	test_enfile = true;
	test_spun = false;
	test_accepts = 0;
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		(void)close(out[0]);
		(void)close(release[1]);
		client_main(connector, out[1], release[0], true);
	}
	(void)close(out[1]);
	(void)close(release[0]);
	(void)close(connector);

	/* The client's line waits: one accept, ENFILE, paused. */
	read_report(out[0], &r);
	ATF_REQUIRE_MSG(r.kind == REP_CONNECTED, "the client was answered "
	    "while accepting failed");
	enfile_drain(kq);
	domain_get_stats(&st);
	ATF_REQUIRE_EQ_MSG(1u, test_accepts, "%u accepts with the file "
	    "table full", test_accepts);
	ATF_REQUIRE_MSG(st.pauses >= 1, "accepting never stopped");
	ATF_REQUIRE_EQ(0u, st.lines);

	/* An event of the test's own: still full, still paused. */
	ATF_REQUIRE(write(kick[1], "k", 1) == 1);
	domain_pump_until_own(kq, &ev);
	ATF_REQUIRE((int)ev.ident == kick[0]);
	ATF_REQUIRE(read(kick[0], &byte, 1) == 1);
	domain_accept_retry(kq);
	enfile_drain(kq);
	ATF_REQUIRE_EQ_MSG(1u, test_accepts, "re-accepted after an event "
	    "while the file table is full");

	/* Room again: the next event's retry resumes; the line is served. */
	test_enfile = false;
	ATF_REQUIRE(write(kick[1], "k", 1) == 1);
	domain_pump_until_own(kq, &ev);
	ATF_REQUIRE((int)ev.ident == kick[0]);
	ATF_REQUIRE(read(kick[0], &byte, 1) == 1);
	domain_accept_retry(kq);
	enfile_drain(kq);
	domain_get_stats(&st);
	ATF_REQUIRE_EQ_MSG(1u, (unsigned)st.accepted, "the waiting line was "
	    "not accepted once the file table had room (%ju accepted)",
	    (uintmax_t)st.accepted);
	read_report(out[0], &r);
	check_answered(&r);

	(void)close(release[1]);
	ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
	ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "client: status %#x", status);
	domain_channel_teardown();
	close(kq);
}

/*
 * A unit's route is made at its first launch and kept across launches (one
 * listener, svc->route, whose scope each launch refreshes); removing the
 * unit closes it, and so does the teardown, which clears svc->route.
 */
ATF_TC(unit_route_kept_across_launches);
ATF_TC_HEAD(unit_route_kept_across_launches, tc)
{
	atf_tc_set_md_var(tc, "descr", "domain_unit_route reuses one listener "
	    "per unit and refreshes its scope; closing or the teardown "
	    "clears svc->route");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(unit_route_kept_across_launches, tc)
{
	struct svc_runtime unit;
	struct domain_listener *dl;
	struct chan_info ci;
	int c1, c2, kq;

	kq = domain_kq();
	domain_budget_init();
	test_unit(&unit, "test.Route/unit", SVC_DOMAIN_SYSTEM);
	ATF_REQUIRE(domain_unit_route(&unit, 976, &c1, kq) == 0);
	dl = unit.route;
	ATF_REQUIRE_MSG(dl != NULL, "no route listener after a launch");
	ATF_CHECK(dl->owner == &unit);
	ATF_CHECK_EQ(SVC_DOMAIN_SYSTEM, dl->domain.kind);
	ATF_CHECK_EQ(976, dl->domain.uid);
	ATF_REQUIRE(chan_ctl(c1, CHAN_CTL_INFO, &ci) == 0);
	ATF_CHECK_EQ_MSG(CHAN_CONNECTOR, ci.ci_kind, "the launch got kind %u",
	    ci.ci_kind);

	/* A second launch, the manifest reloaded meanwhile. */
	unit.domain.kind = SVC_DOMAIN_USER;
	unit.domain.anoint.n = 1;
	strlcpy(unit.domain.anoint.names[0], "test.grant",
	    sizeof(unit.domain.anoint.names[0]));
	ATF_REQUIRE(domain_unit_route(&unit, 1002, &c2, kq) == 0);
	ATF_CHECK_MSG(unit.route == dl, "a second launch made another "
	    "listener");
	ATF_CHECK_EQ(SVC_DOMAIN_USER, dl->domain.kind);
	ATF_CHECK_EQ(1002, dl->domain.uid);
	ATF_CHECK_EQ(1, dl->domain.anoint.n);
	ATF_CHECK(c1 != c2);

	/* Removal closes it: its connectors reach no one. */
	domain_unit_route_close(&unit);
	ATF_CHECK(unit.route == NULL);
	ATF_CHECK_EQ_MSG(-1, chan_connect(c1, 0), "a closed route still "
	    "connects");
	ATF_CHECK_EQ_MSG(ECONNRESET, errno, "connect on a closed route: %s",
	    strerror(errno));
	close(c1);
	close(c2);

	/* The teardown clears the pointer through the listener's owner. */
	ATF_REQUIRE(domain_unit_route(&unit, 976, &c1, kq) == 0);
	ATF_REQUIRE(unit.route != NULL);
	domain_channel_teardown();
	ATF_CHECK(unit.route == NULL);
	close(c1);
	close(kq);
}

/*
 * A client waits for its lookup's answer with no timeout, so domain.c must
 * never lose one (lookup_channel_answer()): an answer whose descriptor
 * cannot be sent falls back to a status-only reply with the send's errno,
 * and a line on which no reply can be sent is closed, so its program sees
 * ECONNRESET.
 */
static int answer_case_bad_fd = -1;

/* Answer with an endpoint the kernel will not transfer. */
static void
answer_with_untransferable(struct channel *channel,
    struct channel_message *request, void *context)
{

	(void)channel;
	lookup_channel_answer(context, request, 0, &answer_case_bad_fd, 1);
	channel_message_free(request);
}

/* Shut SwitchBoard's end down first: no reply can be sent. */
static void
answer_after_shutdown(struct channel *channel,
    struct channel_message *request, void *context)
{

	ATF_REQUIRE(chan_ctl(channel_fd(channel), CHAN_CTL_SHUTDOWN, NULL) ==
	    0);
	lookup_channel_answer(context, request, 0, NULL, 0);
	channel_message_free(request);
}

ATF_TC(answer_falls_back_to_status);
ATF_TC_HEAD(answer_falls_back_to_status, tc)
{
	atf_tc_set_md_var(tc, "descr", "a lookup answer whose endpoint cannot "
	    "be sent is replaced by a status-only reply with the send's errno");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(answer_falls_back_to_status, tc)
{
	struct svc_lookup_channel *lc;
	int32_t status;
	int client, kq, error, pipefd[2];

	kq = domain_kq();
	domain_budget_init();
	lc = line_pair(kq, SVC_DOMAIN_SYSTEM, 0, &client);
	ATF_REQUIRE_EQ(0, channel_set_request_handler(lc->channel,
	    answer_with_untransferable, lc));
	/* A descriptor that may not be transferred: the send fails. */
	ATF_REQUIRE_EQ(0, pipe(pipefd));
	ATF_REQUIRE_EQ(0, cap_xfer_limit(pipefd[0], CAP_XFER_NONE));
	answer_case_bad_fd = pipefd[0];

	error = client_lookup(kq, client, ALLOW_LOG_NAME, &status);
	ATF_REQUIRE_EQ_MSG(0, error, "no answer: %s", strerror(error));
	ATF_CHECK_EQ_MSG(ENOTCAPABLE, status, "status %d", (int)status);
	/* The line stays: only an unsendable status closes it. */
	ATF_CHECK(line_listed(lc));

	close(pipefd[0]);
	close(pipefd[1]);
	close(client);
	domain_channel_teardown();
	close(kq);
}

ATF_TC(answer_unsendable_closes_line);
ATF_TC_HEAD(answer_unsendable_closes_line, tc)
{
	atf_tc_set_md_var(tc, "descr", "when no reply can be sent on a line, "
	    "domain.c closes it and the waiting client gets ECONNRESET");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(answer_unsendable_closes_line, tc)
{
	struct svc_lookup_channel *lc;
	int32_t status;
	int client, kq, error;

	kq = domain_kq();
	domain_budget_init();
	lc = line_pair(kq, SVC_DOMAIN_SYSTEM, 0, &client);
	ATF_REQUIRE_EQ(0, channel_set_request_handler(lc->channel,
	    answer_after_shutdown, lc));
	error = client_lookup(kq, client, ALLOW_LOG_NAME, &status);
	ATF_CHECK_EQ_MSG(0, domain_lines(), "the line is still served after "
	    "its answer failed");
	ATF_CHECK_EQ_MSG(ECONNRESET, error, "client receive: %s",
	    strerror(error));
	close(client);
	domain_channel_teardown();
	close(kq);
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, scope_system_resolves_all);
	ATF_TP_ADD_TC(tp, scope_user_allow_list);
	ATF_TP_ADD_TC(tp, control_domain_separation);
	ATF_TP_ADD_TC(tp, control_ondemand_gating);
	ATF_TP_ADD_TC(tp, default_requester_is_system);
	ATF_TP_ADD_TC(tp, user_scope_hides_registered_name);

	ATF_TP_ADD_TC(tp, lookup_lines_per_process);
	ATF_TP_ADD_TC(tp, line_eof_frees_one);
	ATF_TP_ADD_TC(tp, dispatch_error_isolated);
	ATF_TP_ADD_TC(tp, retired_ops_enotsup);
	ATF_TP_ADD_TC(tp, mint_on_line_retired);
	ATF_TP_ADD_TC(tp, line_scope);
	ATF_TP_ADD_TC(tp, budget_backoff);
	ATF_TP_ADD_TC(tp, budget_resume_without_lines);
	ATF_TP_ADD_TC(tp, enfile_pause_no_spin);
	ATF_TP_ADD_TC(tp, unit_route_kept_across_launches);
	ATF_TP_ADD_TC(tp, answer_falls_back_to_status);
	ATF_TP_ADD_TC(tp, answer_unsendable_closes_line);
	return (atf_no_error());
}

/* These legacy fixtures model global providers only. */
int
bundle_registry_lookup_scoped(const char *name, uid_t owner,
    unsigned *bi, unsigned *si)
{
 return owner == (uid_t)-1 ? bundle_registry_lookup(name, bi, si) : -1;
}
int
bundle_registry_lookup_for_uid(const char *name, uid_t owner,
    unsigned *bi, unsigned *si)
{
 (void)owner; return bundle_registry_lookup(name, bi, si);
}
struct svc_runtime *
svc_by_label_scoped(const char *name, uid_t owner)
{
 struct svc_runtime *svc=svc_by_label(name);
 return svc != NULL && svc->owner_uid == owner ? svc : NULL;
}
/* The record owner by launch id (FSB G-4): the fixture units, by label. */
struct svc_runtime *
svc_by_launch_id(uint64_t launch_id)
{
 unsigned i;

 if (launch_id == 0)
  return (NULL);
 for (i = 0; i < sd.nservices; i++)
  if (sd.services[i] != NULL && sd.services[i]->launch_id == launch_id)
   return (sd.services[i]);
 return (NULL);
}

/* These naming-policy cases supply no kernel audit token; no launch-main bit. */
bool
svc_launch_client_identity(struct svc_runtime *svc __unused,
    const audit_token_t *token __unused, uint64_t imageid __unused,
    uint64_t *uniqueid, uint64_t *execgen, int32_t *prison)
{
	*uniqueid = *execgen = 0;
	*prison = 0;
	return (false);
}
