/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * libservice — client library for services managed by switchboard(8).
 *
 * Provides a clean API for services to communicate with switchboard
 * over their inherited pair fd.  Services link against libservice
 * without exposing the common mac_capability transport ioctls.
 *
 * Applications normally use a typed service library.  Global providers use a
 * service_provider; local/global discovery policy remains inside the typed
 * library rather than becoming an application choice.
 */

#ifndef _LIBSERVICE_H_
#define	_LIBSERVICE_H_

#include <sys/types.h>

#include <bsm/audit.h>	/* audit_token_t */
#include <limits.h>	/* PATH_MAX for struct service_namespace_info */
#include <stdbool.h>
#include <stdint.h>

/* Supervisor-owned location of the selected unit's immutable bundle files. */
#define	SERVICE_UNIT_DIR_ENV	"CAPABILITY_UNIT_DIR"

/*
 * Descriptor for the unit's bundle Config/ directory, delivered by switchboard so
 * a capability-mode program can openat(2) its config files without a path
 * lookup (which cap_enter(2) forbids).  service_config_open(3) uses it.
 */
#define	SERVICE_CONFIG_FD_ENV	"CAPABILITY_CONFIG_FD"
#define	SERVICE_DIR_FDS_ENV	"CAPABILITY_DIR_FDS"

/*
 * Public process-protection flags used by service_provider_protect() and
 * service_worker_protect().  Keep kernel protocol details behind libservice
 * so service programs do not need mac_capability headers.
 */
#define	SERVICE_PROTECT_PTRACE		0x0001
#define	SERVICE_PROTECT_SIGNAL		0x0002
#define	SERVICE_PROTECT_VISIBLE		0x0004
#define	SERVICE_PROTECT_WAIT		0x0008
#define	SERVICE_PROTECT_SIGKILL		0x0010
#define	SERVICE_PROTECT_SIGCONT		0x0020
#define	SERVICE_PROTECT_SCHED		0x0040
#define	SERVICE_PROTECT_CORE		0x0080
#define	SERVICE_PROTECT_KTRACE		0x0100
#define	SERVICE_PROTECT_NOPRIVS		0x0200
#define	SERVICE_PROTECT_NOFORK		0x0400
#define	SERVICE_PROTECT_NOIPC		0x0800
#define	SERVICE_PROTECT_NOFDRECV	0x1000
#define	SERVICE_PROTECT_NOEXEC		0x2000
#define	SERVICE_PROTECT_NOSOCK		0x4000

#define	SERVICE_PROTECT_EXTERNAL	(SERVICE_PROTECT_PTRACE | \
	 SERVICE_PROTECT_SIGNAL | SERVICE_PROTECT_VISIBLE | \
	 SERVICE_PROTECT_WAIT | SERVICE_PROTECT_SIGKILL | \
	 SERVICE_PROTECT_SIGCONT | SERVICE_PROTECT_SCHED | \
	 SERVICE_PROTECT_CORE | SERVICE_PROTECT_KTRACE)
#define	SERVICE_PROTECT_RESTRICT	(SERVICE_PROTECT_NOPRIVS | \
	 SERVICE_PROTECT_NOFORK | SERVICE_PROTECT_NOIPC | \
	 SERVICE_PROTECT_NOFDRECV | SERVICE_PROTECT_NOEXEC | \
	 SERVICE_PROTECT_NOSOCK)
#define	SERVICE_PROTECT_ALL		(SERVICE_PROTECT_EXTERNAL | \
	 SERVICE_PROTECT_RESTRICT)

struct service_listener;
struct service_session;
struct service_context;
struct service_provider;
typedef int (*service_activation_handler)(const char *name, void *context);

/*
 * A capability's rights (docs/book/src/plane/management-policy.md). A service-defined
 * bitmask of the operations the holder of a granted session may perform; bit
 * meanings are per-service (Capsicum-shaped).  Attenuation is monotone: a child
 * capability may only clear bits, never set them.  SERVICE_RIGHTS_ALL is the
 * unattenuated grant a lookup that carries no explicit rights receives, so a
 * service that ignores rights sees every bit set.
 */
typedef uint64_t service_rights_t;
#define	SERVICE_RIGHTS_NONE	((service_rights_t)0)
#define	SERVICE_RIGHTS_ALL	(~(service_rights_t)0)
/*
 * The one cross-service well-known right: administrative access, which bypasses
 * a service's per-object policy (the capability replacement for the old
 * "root may do anything" bypass). Development mode can derive this from
 * approved software attributes. BIP does not issue this provider bypass:
 * software eligibility and broker management roles are not provider operation
 * authorization. Per-service rights use the low bits; this reserves the top.
 */
#define	SERVICE_RIGHTS_ADMIN	((service_rights_t)1 << 63)
/* Retired authentication protocol bit; never issued in software grants. */
#define	SERVICE_RIGHTS_AUTHENTICATE	((service_rights_t)1 << 62)

/* A held capability permits an operation iff it holds every needed right. */
static __inline bool
service_rights_allow(service_rights_t held, service_rights_t needed)
{
	return ((held & needed) == needed);
}

/* Attenuate: keep only the intersection; the result can never exceed `held`. */
static __inline service_rights_t
service_rights_attenuate(service_rights_t held, service_rights_t keep)
{
	return (held & keep);
}

/*
 * Revocation epoch (docs/capability-authority-model.md §11.3).  A service keeps
 * a generation per object; a capability records the epoch it was minted at, and
 * bumping the object's epoch invalidates every capability of the prior epoch at
 * once.  Selective revocation is composed on top with a caretaker.
 */
typedef uint64_t service_epoch_t;

/* A capability minted at `minted` is live iff the object is still at that epoch. */
static __inline bool
service_epoch_live(service_epoch_t minted, service_epoch_t current)
{
	return (minted == current);
}

/*
 * Client / sender ABI as stamped by the kernel on the channel message that
 * carried the request (mac_capability_cred_trailer.abi).  Values mirror
 * SV_ABI_* from <sys/sysent.h>.  UNKNOWN is reported for kernel-originated
 * messages and by a kernel that predates the stamp.  Information for the
 * provider only: ABI never gates reach; endpoint attributes govern admission
 * (docs/book/src/plane/attributes.md).
 */
#define	SERVICE_GROUPS_MAX		4	/* group containers per bundle (Bundle.ucl groups) */
#define	SERVICE_CLIENT_ABI_UNKNOWN	0
#define	SERVICE_CLIENT_ABI_LINUX	3
#define	SERVICE_CLIENT_ABI_NATIVE	9

#define SERVICE_IDENTITY_V1_SIZE 760u
#define SERVICE_IDENTITY_F_LAUNCH_MAIN 0x01u

struct service_identity {
	size_t	size;
	char	service_name[256];		/* the object this session names */
	char	client_label[64];		/* persistent identity (bundle label) */
	char	resource_owner[64];
	uint8_t installation[16];
	service_rights_t rights;		/* rights granted to this session */
	uint64_t client_imageid;		/* running instance: its image id
					 * (audit_token(3)), 0 if unknown */
	uint8_t	client_abi;			/* SERVICE_CLIENT_ABI_* */
	uint8_t	flags;			/* SERVICE_IDENTITY_F_* */
	uint8_t	reserved8[2];
	int32_t client_prison;		/* lookup sender prison */
	char	container[64];			/* installed bundle for per-bundle
						 * container storage; "" if none
						 * (docs/book/src/plane/containers-and-storage.md) */
	uint64_t storage_client_id; /* broker-observed invocation/provider association */
	/*
	 * Group containers the client's bundle declares membership in
	 * (Bundle.ucl `groups`); "" slots are empty.  `size` must be exactly
	 * sizeof(struct service_identity), or SERVICE_IDENTITY_V1_SIZE for the
	 * legacy prefix (new metadata is omitted and old reserved bytes zeroed).
	 */
	char	groups[SERVICE_GROUPS_MAX][64];
	uint64_t client_uniqueid; /* lookup sender, not a coalition identity */
	uint64_t client_execgen;
};
_Static_assert(__builtin_offsetof(struct service_identity, client_uniqueid) ==
    SERVICE_IDENTITY_V1_SIZE, "legacy identity prefix");
_Static_assert(sizeof(struct service_identity) == 776,
    "service_identity size is part of the accept() contract");

/*
 * Metadata stamped or carried by a mac_capability channel message.  Attached
 * descriptors are returned separately in attachment-slot order.
 */
struct service_message_metadata {
	size_t		size;
	size_t		payload_length;
	uint64_t	sender_badge;
	uint64_t	sender_imageid;	/* audit_token(3) image id */
	uint32_t	sender_uid;
	uint32_t	sender_gid;
	int32_t		sender_prison;
	uint8_t		sender_abi;	/* SERVICE_CLIENT_ABI_* */
	uint8_t		reserved8[3];
	uint32_t	reserved[2];
};
_Static_assert(sizeof(struct service_message_metadata) == 56,
    "service_message_metadata size is part of the call contract");

__BEGIN_DECLS

/*
 * Acquire the process-wide switchboard context.  Initialization is idempotent,
 * thread-safe, and shared by every typed service library in the process.
 * The first terminal bootstrap error is returned consistently to all callers.
 * Releasing the last logical reference does not invalidate active sessions or
 * listeners.
 */
int	service_acquire(struct service_context **);
void	service_release(struct service_context *);
int	service_authorize_capabilities(struct service_context *);
int	service_enter_capability_mode(struct service_context *);
/*
 * Perform a delegated privileged clock operation through the held "system" gate
 * token (SYS_GATE_SETTIME), in kernel context — the born-in-capmode replacement
 * for settimeofday(2)/adjtime(2), which capability mode refuses at the syscall
 * boundary.  Requires the unit to declare capabilities.system = ["settime"] and
 * to have called service_authorize_capabilities(3).
 *
 * service_system_token_dup() returns a caller-owned CLOEXEC dup of the system
 * token (ENOTCAPABLE if none is held); a privilege-separated provider dups it
 * before forking so an unprivileged per-client worker — whose authority drop
 * closes the tracked token — can still perform this one scoped operation, then
 * passes that fd to the calls below.  service_system_settime() steps
 * CLOCK_REALTIME to the absolute time; service_system_adjtime() slews by delta
 * and returns the prior adjustment in olddelta (either pointer may be NULL).
 */
int	service_system_token_dup(int *fdp);
int	service_system_settime(int token_fd, const struct timespec *ts);
int	service_system_adjtime(int token_fd, const struct timeval *delta,
	    struct timeval *olddelta);
/*
 * Perform a sysctl read/write through a held "system" token covering
 * SYS_GATE_SYSCTL.  Shape mirrors sysctl(3): mib/miblen name the node, oldp/
 * oldlenp receive the old value (NULL for a write), newp/newlen supply the new
 * value (NULL/0 for a read); *oldlenp is updated to the bytes returned.  Lets a
 * born-in-capmode broker touch a node the raw __sysctl(2) would refuse under
 * capability-mode CAPRD/CAPWR confinement.
 */
int	service_system_sysctl(int token_fd, const int *mib, unsigned int miblen,
	    void *oldp, size_t *oldlenp, const void *newp, size_t newlen);
/*
 * Load/unload a kernel module through a held "system" token covering
 * SYS_GATE_KLDLOAD / SYS_GATE_KLDUNLOAD, so a born-in-capmode extension broker
 * needs neither PRIV_KLD_LOAD nor PRIV_KLD_UNLOAD.  kldload resolves `name` as
 * kldload(2) does and returns the linker file id in *fileidp (may be NULL);
 * kldunload takes that id and LINKER_UNLOAD_* flags (0 = normal).
 */
int	service_system_kldload(int token_fd, const char *name, int *fileidp);
int	service_system_kldunload(int token_fd, int fileid, int flags);
/*
 * Create a jail through a held "system" token covering SYS_GATE_JAIL.  iov/niov
 * is the jail_set(2) option vector (name/value pairs; niov even); flags is the
 * JAIL_* bitmask.  *jidp gets the jid; *descfdp gets the jail descriptor fd
 * (installed in this process) when a "desc" param is present, else -1.  Lets a
 * born-in-capmode namespace broker create jails without PRIV_JAIL_SET.
 */
struct iovec;
int	service_system_jail_set(int token_fd, const struct iovec *iov,
	    unsigned int niov, int flags, int *jidp, int *descfdp);
/*
 * jail_get variant (reuse/list/describe an existing jail).  Same shape, but the
 * value iovecs are output slots: on success each iov[2i+1].iov_len is updated to
 * the actual length the kernel wrote (as jailparam_get(3) updates jp_valuelen),
 * so a caller can decode array/string values without a size-probing round trip.
 */
int	service_system_jail_get(int token_fd, struct iovec *iov,
	    unsigned int niov, int flags, int *jidp, int *descfdp);
/*
 * Finalize an ambient-authority provider that cannot enter capability mode (its
 * authority is a held system capability, not the capsicum sandbox — e.g. the
 * kldload broker).  Alternative to service_enter_capability_mode; every other
 * provider must sandbox.  service_ready() then succeeds without capability mode.
 */
int	service_enter_ambient(struct service_context *);
int	service_ready(struct service_context *);
/*
 * Request that switchboard stop this provider after `seconds` of no new client
 * demand; a subsequent lookup relaunches it on demand.  Call again after
 * handling a client to re-arm, or with 0 to cancel.
 */
int	service_idle_shutdown(struct service_context *, unsigned seconds);

/*
 * Liveness heartbeat.  A provider whose manifest declares a `watchdog { interval
 * = N }` must call this at least every N seconds while running; each call resets
 * switchboard's watchdog timer, and a missed interval restarts the wedged
 * provider.  Cheap and safe to call when no watchdog is declared (a no-op on the
 * switchboard side).  Returns 0 on success, -1/errno otherwise.
 */
int	service_heartbeat(struct service_context *);


/*
 * A provider owns global-name exposure and makes the capability-mode security
 * transition explicit.  service_provider_ready() never enters capability
 * mode; callers must seal the process first.
 */
int	service_provider_create(struct service_provider **);
void	service_provider_destroy(struct service_provider *);
int	service_provider_authorize_capabilities(struct service_provider *);
int	service_provider_worker_channel(struct service_provider *,
	    int *provider_fd, int *worker_fd);
int	service_provider_protect(struct service_provider *, uint32_t flags);
int	service_provider_expose(struct service_provider *, const char *name,
	    struct service_listener **);
/*
 * Like service_provider_expose(), but declares that sessions delivered for
 * this name may be forwarded: the consumer receives a transfer-unlimited
 * endpoint it can re-send (attenuating per hop) instead of the default
 * non-transferable one.  This is the provider's own protocol contract.
 */
int	service_provider_expose_sendable(struct service_provider *,
	    const char *name, struct service_listener **);
int	service_provider_expose_lazy(struct service_provider *, const char *name,
	    service_activation_handler, void *, struct service_listener **);
int	service_provider_enter_capability_mode(struct service_provider *);
/* Ambient-authority alternative to enter_capability_mode (see above). */
int	service_provider_enter_ambient(struct service_provider *);
int	service_provider_ready(struct service_provider *);
/* Provider-object wrapper for service_heartbeat() (see above). */
int	service_provider_heartbeat(struct service_provider *);

/*
 * Open one of the unit's bundle Config/ files read-only, returning its
 * descriptor in *fdp.  Prefers the switchboard-delivered Config directory
 * descriptor (SERVICE_CONFIG_FD_ENV) via openat(2) -- capability-mode safe and
 * usable after cap_enter(2) -- and falls back to <CAPABILITY_UNIT_DIR>/Config/
 * by path for a launch that delivered no directory descriptor.  O_NOFOLLOW, no directory escape.
 */
int	service_config_open(const char *name, int *fdp);

/*
 * Return the descriptor for a switchboard-delivered resource directory declared in
 * the unit's manifest (directories = [...]).  `path` is the absolute directory
 * the manifest declared (e.g. "/dev"); *fdp receives its inherited, ambient
 * read-only directory descriptor, advertised in SERVICE_DIR_FDS_ENV.  A
 * born-in-capmode daemon uses it as the openat(2) base for the nodes it needs,
 * never naming a global path.  Returns -1 / ENOENT when the path was not
 * delivered.  The descriptor is borrowed (do not close); the daemon may
 * cap_rights_limit(2) a dup of nodes it opens beneath it.
 */
int	service_resource_dir(const char *path, int *fdp);

int	service_provider_quiescing(struct service_provider *);
/* EBUSY declines only an idle quiesce and resumes client admission. */
int	service_provider_quiesce_complete(struct service_provider *, int status);

/*
 * Monitor the supervising switchboard connection.  The borrowed event fd becomes
 * readable once the connection is permanently lost.  status returns zero
 * while the dispatcher is healthy and otherwise returns -1 with the terminal
 * transport error in errno.  It never consumes the event indication.
 */
int	service_supervisor_fd(struct service_context *);
int	service_supervisor_status(struct service_context *);

/*
 * Return the immutable switchboard manifest label for this process.
 * The returned pointer remains owned by libservice.
 */
const char *service_label(struct service_context *);

/*
 * Whether context is this process's own service context; -1 with EINVAL
 * otherwise.  For client libraries that take a service_context.
 */
int	service_context_check(struct service_context *);

/*
 * Open an owned, type-checked descriptor declared by the manifest.  Named
 * capability services use their interface name as the type.  Mount-only
 * storage uses type "directory"; advanced storage uses "zfshandle".  Unlike
 * access tokens, these descriptors are not activated.  The caller must close
 * the returned close-on-exec descriptor.
 */
int	service_capability_open(struct service_context *, const char *name,
	    const char *type, int *fd);


/*
 * Return the manager-owned socket-activation listener (Phase 4) delivered under
 * the given logical name, or -1 with errno ENOENT if the process has none by
 * that name (EINVAL for a malformed name).  switchboard binds, listen(2)s, and
 * holds the socket, so it survives this provider's restarts with its backlog
 * intact; the returned descriptor is owned by libservice for the life of the
 * process — accept(2)/recv on it, but do not close it.
 */
int	service_activation_socket(const char *name);

/*
 * Activate every isolation token delivered in the bootstrap descriptor.
 * switchboard only delivers tokens; policy activation is deliberately an
 * explicit service decision.  The function consumes the token descriptors.
 * Because kernel authorization is a descriptor lease, the library retains
 * private close-on-exec references until process exit.
 */
int	service_worker_protect(uint32_t flags);

/*
 * True while this process holds the capprotect descriptor that
 * service_worker_protect() (and so service_worker_enter_capability_mode())
 * needs: a provider that will confine forked workers can check it at start
 * rather than fail every later request.
 */
bool	service_worker_protect_available(void);

/*
 * Drop every descriptor authority retained internally by libservice.
 * A freshly forked component worker calls this after
 * service_worker_protect() and before cap_enter().  Application-owned
 * session, ring, and bearer descriptors are not affected.
 * This does not clear attached kernel software authority or change UNIX
 * credentials. It is not a complete privilege drop for running untrusted code.
 */
void	service_worker_drop_inherited_authority(void);

/*
 * Channel/descriptor hardening: apply the capability-plane triple
 * (cap_xfer_limit, cap_clofork_limit, cap_cloexec_limit) that every daemon
 * reinvented as harden_{factory,worker,transfer}_*.  Default (flags 0) is the
 * "held for good" channel: XFER_NONE + CLOFORK_LOCKED.  cloexec is always
 * locked.  Returns 0, or -1 with errno.
 *   SERVICE_HARDEN_XFER_ONCE     -- descriptor will be delegated exactly once
 *   SERVICE_HARDEN_CLOFORK_ONCE  -- descriptor survives exactly one more fork
 */
#define	SERVICE_HARDEN_XFER_ONCE	0x1u
#define	SERVICE_HARDEN_CLOFORK_ONCE	0x2u
int	service_harden_fd(int fd, unsigned flags);

/*
 * Enter capability mode in a freshly forked worker: the standard sequence
 * service_worker_protect(protect_flags) -> service_worker_drop_inherited_
 * authority() -> capmode preflight (tz/NLS/errno warm) -> cap_enter().  The
 * worker-side mirror of service_provider_enter_capability_mode(3) that six
 * daemons hand-rolled (and which skipped the preflight).  No-op cap_enter if
 * the process is already in capability mode.  Returns 0, or -1 with errno.
 */
int	service_worker_enter_capability_mode(uint32_t protect_flags);

/*
 * True if the process is already in capability mode (cap_getmode(2) != 0).
 * The one guard a daemon needs before deciding to init Casper: a born-in-
 * capability-mode daemon cannot fork a Casper zygote (that must happen before
 * cap_enter(2)), so it must take its capmode-native path instead.  Treats a
 * cap_getmode failure as "in capmode" (fail-safe: skip the pre-capmode work).
 */
bool	service_in_capability_mode(void);

/*
 * Set a stable ps(1) title from the unit switchboard launched this daemon as
 * (CAPABILITY_UNIT_DIR basename, minus a trailing ".unit").  The kernel
 * already names a born-in-capability-mode process after its program (the
 * bundle program is fexecve(2)d directly), so this only tidies the argument
 * string; the command name, pgrep(1) and audit identity come from the kernel.
 * Falls back to getprogname().  A daemon wanting a bespoke title calls
 * setproctitle(3) directly instead of this.
 */
void	service_set_proctitle(void);

/*
 * Every exposed global name has an independent listener and accept queue.
 * service_listener_close() consumes the listener and withdraws that name.
 */
int	service_listener_close(struct service_listener *listener);
int	service_listener_fd(const struct service_listener *listener);
int	service_listener_accept(struct service_listener *,
	    struct service_identity *, int *session_fd);

/*
 * Connect to a global service.  The returned session descriptor is owned by
 * the caller.  switchboard supplies authenticated provider and client
 * identities when it creates the direct channel.
 */
int	service_connect(struct service_context *, const char *name,
	    int *session_fd);
int	service_helper_open(struct service_context *, const char *name,
	    int *session_fd);


/*
 * Client-side connect.  service_connect_ambient() resolves a name over the
 * §21 lookup context held in kernel process state,
 * for a program run from a shell that has no switchboard bootstrap context.
 * service_open() is the context-agnostic front door: it uses the bootstrap
 * dispatch channel when switchboard launched the caller, and falls back to the
 * ambient channel otherwise -- consumer client_open() paths call it so they
 * work both as a switchboard-launched service and as a standalone CLI.
 */
int	service_connect_ambient(const char *name, int *session_fd);
int	service_open(const char *name, int *session_fd);

/*
 * Whether the process a request's audit token names exactly (uniqueid and
 * execgen) is supervised by a dq(4) queue: attached to one, or following one
 * from its next exec (dq-supervision-follows-responsibility.md G-5).  1
 * supervised (*qgidp, if not NULL, the queue's id), 0 not (*qgidp 0), -1
 * with errno: EINVAL token is NULL; ECAPMODE the caller is in capability
 * mode; ESRCH no visible process matches the token (gone, exec'd since, or
 * invisible to the caller); EPERM visible but its status is not readable by
 * the caller (procctl(2) PROC_DQ_STATUS).  Treat -1 as supervised unless
 * errno is ESRCH.  The token comes from the request's stamp
 * (channel_message_audit_token(3)).
 */
int	service_requester_supervised(const audit_token_t *token,
	    uint64_t *qgidp);

#define	SERVICE_CLIENT_TIMEOUT_INFINITE	UINT32_MAX

struct service_message {
	size_t		size;
	const void	*data;
	size_t		length;
	const int	*fds;
	size_t		nfds;
};

struct service_reply {
	size_t		size;
	void		*data;
	size_t		capacity;
	size_t		length;
	int		*fds;
	size_t		fd_capacity;
	size_t		nfds;
	struct service_message_metadata metadata;
};

struct service_call_options {
	size_t		size;
	uint32_t	timeout_ms;
	uint32_t	flags;
	uint64_t	reserved[2];
};

#define	SERVICE_CALL_OPTIONS_INITIALIZER {			\
	.size = sizeof(struct service_call_options),		\
	.timeout_ms = SERVICE_CLIENT_TIMEOUT_INFINITE,		\
	.flags = 0,						\
	.reserved = { 0, 0 }					\
}

/* Consumes fd on success; failure leaves fd owned by the caller. */
int	service_session_create(int fd, struct service_session **session);
int	service_session_fail(struct service_session *session, int error);
void	service_session_close(struct service_session *session);
/* True once a session has failed terminally (provider gone, protocol error). */
bool	service_session_is_dead(const struct service_session *session);
int	service_session_call(struct service_session *,
	    const struct service_message *, struct service_reply *,
	    const struct service_call_options *);
int	service_session_receive_event(struct service_session *,
	    struct service_reply *, const struct service_call_options *);

__END_DECLS

#endif /* !_LIBSERVICE_H_ */
