/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * switchboard — service manager daemon internals.
 */

#ifndef SWITCHBOARD_H
#define SWITCHBOARD_H

#include <sys/types.h>
#include <sys/event.h>
#include <sys/socket.h>
#include <netinet/in.h>

#include <bsm/audit.h>

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "switchboard_manifest.h"
#include "capsule_svc_proto.h"
#include "switchboard_svc_proto.h"

struct channel;
struct channel_message;
struct channel_sender;
struct mac_capability_recvmsg_args;

/*
 * Unit kind.  switchboard manages a heterogeneous graph of units; the kind
 * selects the launch method, the readiness contract, and the default
 * restart policy.  NATIVE == 0 so a calloc'd svc_runtime defaults to the
 * current capability-service behavior and every existing code path is
 * unchanged until a unit is explicitly given another kind.
 *
 * The unit's stable identity is (installation scope, manifest.label). Runtime
 * state is keyed by GLOBAL or PERSONAL(owner_uid), then label, so a unit may migrate between kinds (an rc service rewritten as
 * a .cap bundle: RC -> NATIVE) without changing its identity or disturbing
 * consumers.  Units carry no startup ordering; they launch in parallel and
 * satisfy inter-service needs on demand via IPC activation.  bundle_idx is
 * merely origin and is only meaningful for bundle-sourced units.
 *
 * SVC_KIND_RC provides rc(8) compatibility — switchboard can run existing
 * rc.d services via service(8) so the base boots and migrates one service
 * at a time.  (This is unrelated to daemon version compatibility, which we
 * do not support: switchboard and capsule are always built and run together.)
 */
enum svc_kind {
	SVC_KIND_NATIVE = 0,	/* .cap bundle: cap mode + minted tokens */
	SVC_KIND_RC,		/* rc.d service via service(8); unconfined */
	SVC_KIND_ONESHOT,	/* runs once to completion; no restart */
	SVC_KIND_TARGET,	/* synthetic sync point; no process */
	SVC_KIND_TIMER,		/* schedule that activates another unit */
};

/* Service runtime state */
#define	SVC_STATE_STOPPED		0
#define	SVC_STATE_STARTING		1	/* pdfork'd, awaiting readiness */
#define	SVC_STATE_RUNNING		2	/* ready (see svc_kind readiness) */
#define	SVC_STATE_STOPPING		3	/* graceful shutdown in progress */
#define	SVC_STATE_DONE			4	/* oneshot completed successfully */

#define	SVC_NAME_UNCLAIMED		0
#define	SVC_NAME_INACTIVE		1
#define	SVC_NAME_ACTIVATING		2
#define	SVC_NAME_READY			3

/*
 * Lookup domain — a scope over the naming layer (§22).  A domain does not add
 * a namespace; it narrows *which* registered names a lookup channel may
 * resolve, layered on top of the existing per-name authorization.  Domains
 * only ever NARROW: SYSTEM (the default, value 0) resolves every registered
 * name, while USER resolves only an explicit allow-list of system names (plus
 * future user-scoped services).  A minted user-domain channel can therefore
 * never see more than the system channel that minted it, only less.
 *
 * uid is meaningful only for SVC_DOMAIN_USER; a SYSTEM domain ignores it.
 * Because SVC_DOMAIN_SYSTEM == 0, a calloc'd svc_runtime (and any zero-filled
 * requester state) defaults to the system domain and every existing lookup
 * path keeps its current behavior.
 */
enum svc_domain_kind {
	SVC_DOMAIN_SYSTEM = 0,	/* root scope: all registered SYSTEM names */
	SVC_DOMAIN_USER,	/* per-uid scope: allow-list + user services */
	SVC_DOMAIN_CONTROL,	/* admin scope: resolves ONLY control names,
				 * and control names resolve ONLY here */
};

/*
 * Software attributes (docs/book/src/plane/attributes.md). The requester set
 * is resolved from approved software policy using the kernel sender stamp;
 * a login identity or inherited route does not supply grants. The internal
 * anoint names are retained for existing protocol and probe compatibility.
 * Endpoint admission and administrative operation rights are separate checks.
 * Wildcards are not accepted in software manifests. Boot authority has its
 * own explicit endpoint allowlist and bounded lifetime.
 *
 * Attribute bounds are shared with the manifest representation.
 */
#define	SVC_ANOINT_SWITCHBOARD_ADMIN	"system.switchboard.admin"
/* Historical fallback label for requests without a registered identity. */
#define	SVC_SESSION_LABEL		"org.5bsd.user-session"

struct svc_anoint_set {
	char		names[SVC_ANOINT_MAX][SVC_ANOINT_NAME_MAX];
	unsigned	n;		/* valid entries in names[] */
	bool		all;		/* internal match-all representation */
	bool		admin_rights;	/* grants carry SVC_RIGHTS_ADMIN */
};
_Static_assert(SVC_ANOINT_MAX == SWITCHBOARD_MAX_ANOINTMENTS,
    "wire and manifest anointment counts must agree");
_Static_assert(SVC_ANOINT_NAME_MAX == SWITCHBOARD_LABEL_MAX,
    "wire and manifest anointment name bounds must agree");

struct svc_domain {
	enum svc_domain_kind	kind;
	uid_t			uid;	/* meaningful only for SVC_DOMAIN_USER */
	struct svc_anoint_set	anoint;	/* what this holder may reach */
	/* Registry identity; never accepted from a request payload. */
	uint64_t authority_issuer;
	uint64_t authority_identity;
	/* Per-request kernel stamps; never stored as a principal or a role. */
	uint64_t request_uniqueid;	/* the request's sender (audit_token(3)) */
	uint64_t request_imageid;
};

/*
 * Runtime state for a launched service.
 *
 * Wraps svc_manifest with process state, fds, and restart tracking.
 * The pd_fd, channel_fd, and coalition_fd are registered on the main
 * kqueue with 'this' as udata for event dispatch.
 */
struct svc_launch;	/* opaque async-launch context, defined in execute.c */
struct domain_listener;	/* a route's listener, defined in domain.c */

/*
 * Responsible parent — the coalition on whose behalf a unit exists
 * (docs/book/src/capability/coalitions-and-accounting.md, "Responsibility").
 * Decided when a launch is requested (svc_responsibility_decide) and recorded
 * on the unit's kernel coalition at every launch (svc_responsibility_apply),
 * so a restart keeps its attribution.  parent_fd is an OWNED dup of the
 * parent's coalition fd, held until the slot is removed; -1 for roots.
 */
enum svc_responsible_kind {
	SVC_RESP_UNSET = 0,
	SVC_RESP_SELF,		/* a shared provider: answers for itself */
	SVC_RESP_SWITCHBOARD,	/* boot, operator, or adopted: the system */
	SVC_RESP_UNIT,		/* the unit that requested it (helper, owner) */
	SVC_RESP_SESSION,	/* a login session (per-user unit) */
};
/*
 * The responsible PROCESS (responsibility_set(2); kernel-identity-and-
 * coalitions.md 3.4, dq-supervision-follows-responsibility.md R-D11),
 * decided with the coalition edge and set on every launch of the unit
 * after pdfork(2), before the child executes (svc_responsibility_attribute):
 * switchboard itself, nobody (the child is responsible for itself), or the
 * process that requested a private helper, named by the audit token of the
 * request's sender.
 */
enum svc_proc_responsible {
	SVC_PRESP_SWITCHBOARD = 0,	/* boot, operator, rc, adoption */
	SVC_PRESP_SELF,			/* shared providers, per-user agents */
	SVC_PRESP_REQUESTER,		/* a private helper: its requester */
};
struct svc_responsible {
	enum svc_responsible_kind kind;
	char		label[SWITCHBOARD_LABEL_MAX];	/* UNIT: parent label */
	uid_t		uid;				/* SESSION: session uid */
	uid_t owner_uid; /* UNIT: installation namespace. */
	uint64_t	parent_id;			/* parent coalition id */
	int		parent_fd;			/* owned dup, or -1 */
	enum svc_proc_responsible proc;
	/*
	 * REQUESTER: the request's sender as stamped (pid, uniqueid), its
	 * audit token when switchboard could read it while the sender still
	 * held that pid, and whether it was last seen attached to or
	 * following a dq(4) queue (read at the request and again at every
	 * launch while it lives; a state never read counts as supervised): a
	 * supervised requester is never replaced by switchboard (R-D10, Q5).
	 * requester_launches: launches attributed for this request; only the
	 * first may fall back to switchboard (a restart may not).
	 */
	pid_t		requester_pid;
	uint64_t	requester_uniqueid;
	audit_token_t	requester_token;
	bool		have_requester_token;
	bool		requester_supervised;
	unsigned	requester_launches;
	/* The last launch's requester was gone: attributed to switchboard. */
	bool		requester_gone;
};

/*
 * Room for an instance name, a label or "label@q<gid>" (F-3.3), and for a
 * helper's run container name, which adds "#<sequence>": two 20-digit
 * numbers and their three marks.
 */
#define	SVC_INSTANCE_NAME_MAX	(SWITCHBOARD_LABEL_MAX + 48)

struct svc_runtime {
	/* UNIX services close bootstrap FDs; the manager retains their shield. */
	int protection_lease;
	bool have_protection_lease;
	struct svc_manifest	manifest;
	enum svc_kind	kind;		/* launch method + readiness contract */

	/*
	 * Lookup domain for SVC_OP_LOOKUP arriving on this unit's control
	 * channel.  Zero-initialized to SVC_DOMAIN_SYSTEM: switchboard-launched
	 * system units resolve every registered name, exactly as before.
	 */
	struct svc_domain	domain;
	/*
	 * The unit's route: the listener whose connector its processes have
	 * installed (domain.c), made at its first launch, closed when the unit
	 * is removed.  NULL until then.
	 */
	struct domain_listener	*route;

	/*
	 * Owning principal for a USER-class (per-user agent) unit: the uid whose
	 * agent directory (/Capabilities/Users/<uid>/Agents) it was loaded from.
	 * That uid -- and only that uid, plus an operator -- may manage it
	 * (svc_management_check_op).  (uid_t)-1 for SYSTEM/CORE units, whose
	 * management is not keyed on a uid.
	 */
	uid_t		owner_uid;

	/* Process state */
	int		state;		/* SVC_STATE_* */
	pid_t		pid;
	uint8_t		installation[16];	/* per-unit resource-ownership id */
	char		resource_owner[64];	/* flat owner key ("cap.<hex>") */
	uint64_t	launch_id;	/* unique for each exec attempt */
	/*
	 * The launch token (dq-supervision-follows-responsibility.md G-1),
	 * read from switchboard's own process descriptor of the child while
	 * it waits at the launch gate (svc_launch_token_record()): its
	 * uniqueid, its execgen before the exec (never admitted) and the jail
	 * it was launched in.  launch_execgen is the launch image's execgen,
	 * latched by the first message admitted on either path; 0 until then.
	 * launch_supervised is set once, when the token path first finds the
	 * launched process attached to, or following, a dq(4) queue.  All are
	 * cleared with the control channel (svc_channel_close()), so a stopped
	 * or removed unit admits nobody until its next launch.
	 */
	uint64_t	launch_uniqueid;
	uint64_t	launch_execgen_fork;
	uint64_t	launch_execgen;
	int		launch_jid;
	bool		launch_supervised;
	/*
	 * The instance key (F-3, G-3): 0, or the id of the dq(4) queue that
	 * supervises this instance of a private helper.  Only is_helper units
	 * are ever keyed; every other unit stays the one instance of its
	 * label (R-D11).  Not touched by svc_channel_close(): a keyed slot is
	 * removed when its process ends (F-3.7).
	 */
	uint64_t	dq_gid;
	/*
	 * The name the unit's run container was created under (the instance
	 * name; a private helper's also carries a sequence number, so its
	 * instances never collide), or "": the container is removed by this
	 * name, never by the key at removal time (FSB review 1 H1).
	 */
	char		run_container[SVC_INSTANCE_NAME_MAX];
	/*
	 * The token path refused this launch (a role-carrying helper found
	 * attached, H-2): later messages are refused without another status
	 * read or log line.  Cleared with the launch token.
	 */
	bool		launch_refused;
	int		pd_fd;		/* process descriptor (parent holds) */
	int		channel_fd;	/* Capsule's end of channel */
	struct channel	*control_channel; /* owns channel_fd */
	int		coalition_fd;	/* coalition service instance */
	struct {
		int fd, exit_status, error;
		bool pending, was_stopping, child_pending, coalition_complete;
		bool restart;	/* a restart waits for this cleanup */
		time_t uptime_sec;
		uintptr_t timer_ident;
	} cleanup;
	struct svc_launch *launch;	/* non-NULL while a launch is in progress */
	bool		protocol_ready;	/* SVC_OP_READY advisory received */
	bool		lookup_activated; /* launched to satisfy a named lookup */
	bool		want_console;	/* stdio on /dev/console (rc bootstrap) */
	uint8_t		name_state[SWITCHBOARD_MAX_PROVIDES];
	/*
	 * Per-provides protocol flags negotiated at claim time, not manifest
	 * policy. SENDABLE permits forwarding; otherwise channels are attenuated
	 * to CAP_XFER_NONE.
	 */
	uint32_t	name_claim_flags[SWITCHBOARD_MAX_PROVIDES];

	/* Restart tracking */
	unsigned	restart_count;
	/*
	 * Too many failures (manifest max_failures): nothing starts the unit
	 * again until an operator does (svc_exec() refuses with ECANCELED).
	 */
	bool		disabled;
	bool		restart_pending;	/* timer scheduled */
	uintptr_t	timer_ident;		/* unique kevent ident */
	bool		stop_kill_pending;	/* SIGKILL timer scheduled */
	bool		quiesce_pending;	/* awaiting SVC_OP_QUIESCE_RESULT */
	uintptr_t	stop_timer_ident;
	bool		remove_pending;		/* remove after NOTE_EXIT */
	bool		reload_pending;		/* swap manifest after NOTE_EXIT */
	bool		rc_checking;		/* RC unit running "service ... onestatus" */
	bool		rc_stopping;		/* RC unit running "service <label> onestop" */
	bool		rc_service_grant;	/* RC start under its service-authority.ucl grant */
	bool		rc_enable_probe;	/* RC unit running "service <label> enabled" */
	struct svc_manifest pending_manifest;
	struct timespec	last_start;

	/* Provider-driven idle shutdown (SVC_OP_IDLE) */
	unsigned	idle_timeout_sec;	/* 0 = idle shutdown not requested */
	uintptr_t	idle_timer_ident;	/* 0 = no idle timer armed */
	bool		idle_stop_pending;	/* idle timer fired; keep slot for relaunch */

	/*
	 * Liveness watchdog (manifest watchdog{interval}, SVC_OP_HEARTBEAT).
	 * Armed by switchboard when the unit reaches RUNNING; each heartbeat
	 * re-arms it; expiry means the provider wedged, so switchboard kills the
	 * process and its normal death-driven restart policy relaunches it.
	 */
	uintptr_t	watchdog_timer_ident;	/* 0 = no watchdog timer armed */

	/*
	 * Activation sources (Phase 5).  These outlive the unit's own
	 * start/stop cycles: the timer keeps firing and the vnode watch keeps
	 * reporting while the activated unit is stopped, each fire creating
	 * fresh demand.  activation_timer_ident carries the ACTIVATION_TIMER_BIT
	 * tag and is matched per-unit; activation_path_fd is the watched vnode
	 * descriptor (its value is the EVFILT_VNODE ident).
	 */
	uintptr_t	activation_timer_ident;	/* 0 = no periodic timer armed */
	int		activation_path_fd;	/* -1 = no path watch open */
	int		activation_queue_fd;	/* -1 = no queue-dir watch open */
	uintptr_t	activation_mount_ident;	/* 0 = no EVFILT_FS mount watch */
	/*
	 * Manager-owned socket activation listeners (Phase 4).  switchboard binds
	 * and holds each listening socket declared by the unit; the first inbound
	 * connection creates demand.  These outlive the unit's start/stop cycles
	 * and, crucially, are NOT closed on provider stop/restart (only on unit
	 * removal via activation_source_teardown), so a queued connection is never
	 * dropped across a restart.  Each entry is -1 when unarmed; entry i
	 * corresponds to manifest.activation_sockets[i].
	 */
	int		activation_listen_fds[SWITCHBOARD_MAX_ACTIVATION_SOCKETS];
	unsigned	nactivation_listen;
	/*
	 * The sources are disabled (EV_DISABLE) while their demand cannot
	 * launch the unit: it is already up, or a launch was refused.  A
	 * level-triggered listener would otherwise fire on every pass of the
	 * event loop.  They are enabled again when the unit stops
	 * (activation_source_resume()).
	 */
	bool		activation_suspended;

	/* Attribution */
	char		launched_by[SWITCHBOARD_LABEL_MAX]; /* who triggered launch */
	struct svc_responsible responsible;	/* responsible parent */
	uint64_t	coalition_id;		/* kernel id of the live coalition */
	struct timespec	launch_time;
	unsigned	connection_count;	/* client connections brokered via lookup (cumulative) */

	/* Bundle origin */
	unsigned	bundle_idx;		/* index in bundle registry */
	unsigned	bundle_svc_idx;		/* service index within bundle */
};

/*
 * Daemon state.  The install folders: libdq's DQ_STANDING_SB_SYSTEM and
 * DQ_STANDING_SB_APPS (dq_standing_add_defaults(3)) name the same two, so
 * that a supervised program cannot load units by writing a bundle into
 * them; change both together.
 */
#define	SWITCHBOARD_BUNDLE_DIR_SYSTEM_DEFAULT	"/Capabilities/System"
#define	SWITCHBOARD_BUNDLE_DIR_USER_DEFAULT		"/Capabilities/Apps"

/*
 * Operator disable list: bundle identities (one per line, '#' comments) that
 * switchboard skips at scan time even though their bundles are installed.  This
 * is the persistent enablement toggle behind switchboardctl enable/disable and the
 * installer's capability-selection step.  It lives under /Capabilities with the
 * bundle registry it governs, not in a UNIX state directory.
 */
#define	SWITCHBOARD_DISABLED_PATH			"/Capabilities/Config/switchboard/disabled"

extern const char *switchboard_bundle_dir_system;
extern const char *switchboard_bundle_dir_user;
/*
 * Per-user agent roots live under this directory as <uid>/Agents; switchboard
 * scans each user's own Agents directory (owner-checked) and confines the units
 * it finds to that uid (management=user, domain=user).
 */
#define	SWITCHBOARD_USERS_DIR_DEFAULT	"/Capabilities/Users"
extern const char *switchboard_users_dir;
/* Run/ (ephemeral per boot): sockets and the running-bundle markers under
 * Run/live.  Env-overridable (SWITCHBOARD_RUN_DIR) like the bundle roots so a
 * fixture switchboard never touches the host's real /Capabilities/Run. */
#define	SWITCHBOARD_RUN_DIR_DEFAULT	"/Capabilities/Run"
extern const char *switchboard_run_dir;

struct switchboard_state {
	int		capsule_channel_fd;	/* channel to capsule (fd 3) */
	int		channel_svc_fd;		/* channel service instance (fd 4) */
	int		coalition_svc_fd;	/* coalition service instance (fd 5) */
	int		capprotect_fd;		/* capprotect service instance (fd 6) */
	int		authority_issuer_fd; /* Kernel issuer; never delegated to units. */
	/* Capsule says this boot already converged: do not replay /etc/rc. */
	bool		boot_complete;
	/* Capsule says /etc/rc runs without autoboot (after single-user). */
	bool		rc_fastboot;
	/* Capsule could not create the next start's issuer (errno), or 0. */
	int		next_issuer_error;
	/*
	 * The system's own attribution root: a member-less coalition that
	 * stands for switchboard itself.  Boot-launched and operator-started
	 * units are responsible to it, so every chain that does not end in a
	 * session or a self-rooted provider ends here.  -1 when unavailable
	 * (such units then root themselves).
	 */
	int		root_coalition_fd;
	uint64_t	root_coalition_id;
	bool		running;
	bool		shutting_down;

	/*
	 * Units.  Each unit is its own allocation and never moves: kevent
	 * udata, naming entries and channel contexts keep its address for the
	 * unit's whole life.  services[] (SWITCHBOARD_MAX_SERVICES entries) is
	 * only the index; svc_remove() takes a unit out of it and frees it.
	 */
	struct svc_runtime	**services;
	unsigned		 nservices;
};

extern struct switchboard_state sd;
extern int switchboard_kq;

/* switchboard.c: test configuration in the environment (see there). */
const char *switchboard_test_getenv(const char *name);
/* switchboard.c: Capsule as PID 1 started this SwitchBoard. */
bool	switchboard_is_boot_manager(void);

/* switchboard.c — dispatch one ready switchboard_kq event (main loop + rc bootstrap). */
void	switchboard_dispatch_event(struct kevent *kev);

/* sctl.c — capability control plane (system.switchboard / system.lifecycle) */
void	sctl_teardown(void);
void	sctl_conn_event(struct kevent *kev);
bool	sctl_is_conn_event(struct kevent *kev);
/*
 * Adopt a freshly minted provider endpoint as an in-process capability control
 * connection (P3): switchboard services SWITCHBOARD_CONTROL_NAME itself, gating
 * privileged ops on SVC_RIGHTS_ADMIN present in rights rather than a peer euid.
 * Takes ownership of provider_fd (closes it on failure).
 */
int	sctl_adopt_channel(int provider_fd, uint64_t rights, uid_t uid,
	    bool capsule_relay);

/* mac_capability_direct.c — direct mac_capability operations using delegated fd */
int	mac_cap_create_channel(int *our_end, int *child_end);
int	mac_cap_create_coalition(void);
int	mac_cap_coalition_enlist(int coalition_fd, int member_fd);
int	mac_cap_coalition_set_leader(int coalition_fd, int leader_fd);
int	mac_cap_coalition_graceful(int coalition_fd, int sig, unsigned timeout_ms);
int	mac_cap_coalition_terminate(int coalition_fd);
int	mac_cap_mint_capprotect(void);
int	mac_cap_protect(int capprotect_fd, int pd_fd, uint32_t flags);
struct coalition_stat_reply;
int	mac_cap_coalition_set_responsible(int coalition_fd, int parent_fd,
	    uint32_t flags);
int	mac_cap_coalition_set_signal(int coalition_fd, int sig);
int	mac_cap_coalition_stat(int coalition_fd, struct coalition_stat_reply *sr);

/* responsibility.c — responsible-parent attribution of launched units */
struct svc_lookup_channel;
void	svc_responsibility_decide(struct svc_runtime *unit,
	    const struct svc_runtime *requester,
	    const struct svc_domain *session);
void	svc_responsibility_clear(struct svc_runtime *svc);
void	svc_responsibility_apply(struct svc_runtime *svc, int coalition_fd);
struct channel_message;
void	svc_responsibility_requester(struct svc_runtime *unit,
	    const struct channel_message *request);
int	svc_responsibility_attribute(struct svc_runtime *svc, int pd_fd);
int	svc_responsibility_verify(struct svc_runtime *svc, pid_t pid);
int	svc_requester_dq_status(pid_t pid, uint64_t uniqueid, uint64_t *qgidp);
const char *svc_responsibility_process_name(const struct svc_responsible *r,
	    char *buf, size_t len);
int	svc_responsibility_root_init(void);
const char *svc_responsibility_name(const struct svc_responsible *r,
	    char *buf, size_t len);
bool svc_responsible_allowed_scoped(const struct svc_manifest *, uid_t,
    const struct svc_responsible *);
bool	svc_responsible_allowed(const struct svc_manifest *m,
	    const struct svc_responsible *r);
const char *svc_boot_id(char *buf, size_t len);
/* Session attribution is owned by issued authority, not discovery routes. */

/* capsule_client.c — channel protocol client to capsule */
int	capsule_drop_unexpected(int channel_fd);
int	capsule_mint_system(int channel_fd, uint32_t gates);
int	capsule_mint_system_scoped(int channel_fd, uint32_t gates,
	    const void *oid_payload, size_t payload_len);
int	capsule_create_coalition(int channel_fd);
int	capsule_send_ready(int channel_fd);
int	capsule_set_ambient_lookup(int channel_fd, int lookup_fd);
/*
 * Relay a system lifecycle op (a CTL_OP_* lifecycle opcode) to capsule
 * (docs/book/src/plane/capsule.md, P4b).  Returns the Capsule's status
 * (0 = accepted), or -1 on a channel/transport failure.
 */
int	capsule_lifecycle(int channel_fd, uint32_t lifecycle_op);
/* Relay a Capsule configuration reload to capsule (P4b).  0 = ok, -1 = error. */
int	capsule_reload(int channel_fd);
int	capsule_boot_storage(int channel_fd, const char *recipient);
int	capsule_boot_crypto(int channel_fd, const char *recipient);
int	capsule_release_manifest(int channel_fd, const struct svc_manifest *m);


/* execute.c — service fork/exec */
int	svc_exec(struct svc_runtime *svc, int kq);
int	svc_exec_rc_stop(struct svc_runtime *svc, int kq);
int	svc_exec_rc_start(struct svc_runtime *svc, int kq);
int	svc_exec_rc_grant_start(struct svc_runtime *svc, int kq);
int	svc_launch_or_await(struct svc_runtime *svc, int kq);

/* supervisor.c — service lifecycle orchestration */
void	supervisor_handle_procdesc(struct kevent *kev);
void	supervisor_handle_timer(struct kevent *kev);
void	supervisor_stop(int kq);
bool	supervisor_is_stopped(void);
void	supervisor_teardown_state(void);
void	svc_graceful_stop(struct svc_runtime *svc, int kq);
void	svc_cancel_restart(struct svc_runtime *svc, int kq);
void	arm_idle_timer(struct svc_runtime *svc, int kq);
void	cancel_idle_timer(struct svc_runtime *svc, int kq);
void	arm_watchdog_timer(struct svc_runtime *svc, int kq);
void	cancel_watchdog_timer(struct svc_runtime *svc, int kq);
void	svc_quiesce_complete(struct svc_runtime *, int status, int kq);
void	supervisor_cleanup_event(struct svc_runtime *svc);
void	supervisor_cleanup_failed_launch(struct svc_runtime *svc);
void	supervisor_disarm_timers(struct svc_runtime *svc, int kq);
void	supervisor_exec_failed(struct svc_runtime *svc, int kq);
bool	supervisor_cleanup_acknowledge(struct svc_runtime *svc);
void	schedule_restart(struct svc_runtime *svc, int kq);

/* svc_proto.c — service channel protocol dispatch */
void	supervisor_handle_channel(struct kevent *kev);
/*
 * Native-launch machinery (execute.c).  svc_exec mints synchronously and forks
 * straight through; svc_launch_cancel aborts an in-progress launch context.
 */
void	svc_launch_cancel(struct svc_runtime *svc, int kq);
int	svc_channel_attach(struct svc_runtime *, int);
void	svc_channel_close(struct svc_runtime *);
void	svc_channel_sync_events(struct svc_runtime *, int);
int	svc_channel_send_event(struct svc_runtime *, const void *, size_t,
	    const int *, size_t, int);

/* reload.c — hot reload logic */
int	supervisor_reload(int kq, char *summary, size_t sumlen);
struct svc_runtime *svc_by_label(const char *label);
struct svc_runtime *svc_by_label_scoped(const char *, uid_t);
struct svc_runtime *svc_by_label_keyed(const char *, uid_t, uint64_t);
struct svc_runtime *svc_by_launch_id(uint64_t);
void	svc_remove(struct svc_runtime *svc);
struct svc_new_client_msg;
/*
 * Resource-ownership identity. Ownership includes the installation namespace; these
 * derive the per-unit id and flat owner key switchboard stamps on a launched
 * unit (svc->installation / svc->resource_owner) and on each client connection
 * (msg->generation / msg->resource_owner).  There is no store and no gate --
 * cleanup is structural, by the per-provider reconcile over /Capabilities/Data
 * (docs/book/src/plane/containers-and-storage.md).
 */
int svc_lifecycle_identity(struct svc_runtime *);
int svc_lifecycle_client(struct svc_runtime *, struct svc_runtime *,
    struct svc_new_client_msg *, uid_t);

/* reclaim_publish.c — publish the running-bundle markers under /Capabilities/Run
 * for the container-model reconcile.  The installed set (System/, Apps/) is the
 * primary live set; these markers add the units that are still running so a
 * provider never reaps a bundle whose unit has not yet been unloaded. */
int svc_reclaim_live_prepare(void);
void svc_reclaim_publish_live(void);
void svc_reclaim_publish_groups(void);
void svc_reclaim_mark_dirty(void);
void svc_reclaim_publish_if_dirty(void);

/* registry_watch.c — watch the install roots (System/, Apps/) and reload on a
 * settled change, so pkg install/remove/upgrade loads and unloads units without
 * an explicit `switchboardctl reload` (docs/book/src/plane/containers-and-storage.md). */
void registry_watch_arm(int kq);
bool registry_watch_owns(int fd);
void registry_watch_event(const struct kevent *kev, int kq);
bool registry_watch_is_timer(uintptr_t ident);
void registry_watch_timer_fire(int kq);
bool registry_watch_pending(void);
void registry_watch_fini(void);

/* bundle_registry.c — .cap bundle scanning and provides lookup */
struct capbundle;
struct capbundle_service;
int	bundle_registry_init(void);
int bundle_registry_lookup_scoped(const char *, uid_t, unsigned *, unsigned *);
int bundle_registry_lookup_for_uid(const char *, uid_t, unsigned *, unsigned *);
int	bundle_registry_lookup(const char *name, unsigned *bundle_idx,
	    unsigned *service_idx);
struct capbundle *bundle_registry_get(unsigned idx);
bool	bundle_registry_is_system(unsigned idx);
uid_t	bundle_registry_owner_uid(unsigned idx);
/* startup.c — bundle-derived slot policy (owner uid, agent confinement, band) */
void	svc_slot_apply_bundle_policy(struct svc_runtime *svc, unsigned bundle_idx);
unsigned bundle_registry_count(void);
unsigned bundle_registry_quarantined(void);
void	bundle_registry_teardown(void);

/* startup.c — tier-based parallel service launch */
int	startup_launch_system(int kq);
int	startup_system_route(int kq);

/* activation.c — timer and path activation sources (Phase 5) */
int	activation_register_all(int kq);
void	activation_source_arm(struct svc_runtime *svc, int kq);
void	activation_source_teardown(struct svc_runtime *svc, int kq);
void	activation_source_resume(struct svc_runtime *svc, int kq);
bool	activation_timer_owns(uintptr_t ident);
void	activation_timer_fire(uintptr_t ident, int kq);
void	activation_path_event(struct kevent *kev, int kq);
void	activation_mount_event(struct kevent *kev, int kq);
void	svc_run_container_remove(const char *label, uid_t owner);
void	svc_run_container_release(struct svc_runtime *svc);
void	svc_rekey(struct svc_runtime *svc, uint64_t dq_gid);
bool	activation_socket_owns(int fd);
void	activation_socket_event(struct kevent *kev, int kq);

/*
 * A switchboard-held lookup channel (defined in domain.c).  on_demand.c only ever
 * holds it as an opaque handle for an ambient (login-session) requester.
 */
struct svc_lookup_channel;

/* on_demand.c — on-demand service launch for user bundles */
int	svc_activate_cleanup_provider(const char *, int);
int	on_demand_launch(const char *name, struct svc_runtime *requester,
	    const struct svc_domain *domain, uint64_t dq_gid,
	    struct channel_message *request, int kq);
int	on_demand_launch_ambient(const char *name,
	    struct svc_lookup_channel *lc, struct channel_message *request, int kq);
void	on_demand_lookup_channel_gone(struct svc_lookup_channel *lc, int kq);
void	on_demand_check_ready(struct svc_runtime *svc, int kq);
bool	on_demand_name_activating(struct svc_runtime *, const char *);
int	on_demand_name_claim(struct svc_runtime *, const char *, uint32_t flags);
bool	on_demand_name_sendable(const struct svc_runtime *, const char *);
bool	on_demand_all_names_claimed(const struct svc_runtime *);
int	on_demand_name_withdraw(struct svc_runtime *, const char *, int);
void	on_demand_name_ready(struct svc_runtime *, const char *, int);
void	on_demand_name_failed(struct svc_runtime *, const char *, int, int);
void	on_demand_provider_failed(struct svc_runtime *svc, int error, int kq);
void	on_demand_requester_gone(struct svc_runtime *svc, int kq);
void	on_demand_timeout(uintptr_t ident, int kq);
bool	on_demand_is_timer(uintptr_t ident);
void	on_demand_teardown(int kq);

/* naming.c — reverse-domain-name service registry */
bool	naming_exists(const char *name);
int	naming_register(const char *name, struct svc_runtime *owner,
	    bool sendable);
int	naming_register_identity(const char *name, struct svc_runtime *owner,
	    bool sendable, bool identity_v2);
int	naming_unregister(const char *name, struct svc_runtime *owner);
void	naming_remove_owner(struct svc_runtime *owner);
int	naming_lookup(const char *name, struct svc_runtime *requester,
	    const struct svc_domain *domain, const struct channel_sender *sender,
	    int *errp, bool *sendablep);
int	naming_lookup_keyed(const char *name, struct svc_runtime *requester,
	    const struct svc_domain *domain, const struct channel_sender *sender,
	    uint64_t dq_gid, int *errp, bool *sendablep);

int naming_lookup_observed(const char *, struct svc_runtime *,
    const struct svc_domain *, const struct channel_message *, int *, bool *);
int	naming_lookup_observed_keyed(const char *, struct svc_runtime *,
	    const struct svc_domain *, const struct channel_message *, uint64_t,
	    int *, bool *);

/* anoint.c — IPC attribute sets and the endpoint match */
void	svc_anoint_set_from_manifest(struct svc_anoint_set *set,
	    const struct svc_manifest *m);
bool	svc_anoint_holds(const struct svc_anoint_set *set, const char *name);
bool	svc_anoint_covers(const struct svc_anoint_set *set,
	    const char (*requires)[SWITCHBOARD_LABEL_MAX], unsigned nrequires);
int	svc_anoint_unit_requires(const struct svc_manifest *m, const char *name,
	    const char (**requires)[SWITCHBOARD_LABEL_MAX], unsigned *nrequires);
int	svc_anoint_endpoint_requires(const char *name,
	    char (*requires)[SWITCHBOARD_LABEL_MAX], unsigned *nrequires);
bool	svc_anoint_name_gated(const char *name);
size_t	svc_anoint_missing(const struct svc_anoint_set *set,
	    const char (*requires)[SWITCHBOARD_LABEL_MAX], unsigned nrequires,
	    char *buf, size_t buflen);
void	svc_anoint_deny(const char *name, const char *label, uid_t uid,
	    const char *missing);
int	od_anoint_precheck(const char *name, const struct svc_anoint_set *set,
	    const char *label, uid_t uid);

/*
 * domain.c — programs' lines, the system and unit route listeners, and
 * lookup-domain scoping (channel-ipc-promotion.md 5.6).
 */
struct domain_stats {
	unsigned	lines;		/* lines served now */
	uint64_t	accepted;	/* lines accepted */
	uint64_t	pauses;		/* times accepting stopped at the budget */
};
void	domain_get_stats(struct domain_stats *);
int	domain_system_listen(int issuer_fd, bool bind, int kq);
bool	domain_system_is_bound(void);
int	domain_system_connector(void);
int	domain_child_route(int connector);
int	domain_unit_route(struct svc_runtime *, uid_t, int *, int);
void	domain_unit_route_close(struct svc_runtime *);
void	domain_accept_retry(int kq);
bool	lookup_channel_is_live(const struct svc_lookup_channel *lc);
void	lookup_channel_sync_events(struct svc_lookup_channel *lc, int kq);
void	lookup_channel_answer(struct svc_lookup_channel *lc,
	    struct channel_message *request, int32_t status, int *fds,
	    size_t nfds);
void	domain_reap_failed(void);
bool svc_domain_resolves_scoped(const struct svc_domain *, const char *, uid_t);
bool svc_domain_permits_scoped(const struct svc_domain *, enum svc_domain_kind,
    const char *, uid_t);
int svc_anoint_endpoint_requires_scoped(const char *, uid_t,
    char (*)[SWITCHBOARD_LABEL_MAX], unsigned *);
bool	svc_domain_resolves(const struct svc_domain *domain, const char *name);
bool	name_is_control(const char *name);
bool	svc_domain_permits(const struct svc_domain *chan,
	    enum svc_domain_kind name_domain, const char *name);
bool	domain_channel_owns_event(const struct kevent *kev);
void	domain_channel_event(struct kevent *kev, int kq);
void	domain_channel_teardown(void);

/*
 * DJB2 hash function, shared between naming.c and bundle_registry.c.
 */
static inline unsigned
switchboard_hash_djb2(const char *s)
{
	unsigned long h;

	h = 5381;
	while (*s != '\0')
		h = h * 33 + (unsigned char)*s++;
	return ((unsigned)h);
}

/*
 * unit_token.c — the launch token: a supervised unit's own process, acting
 * without software authority, is identified on its unit channel by the
 * kernel audit token of the message (dq-supervision-follows-responsibility.md
 * G-1, F-1.4).  The image check and the supervision check are separate so
 * that both paths share the image check.  svc_dq_status_read() and
 * svc_launch_token_latch() are defined elsewhere in switchboard
 * (responsibility.c, on_demand.c); a unit test of unit_token.c supplies its
 * own.
 */
int	svc_launch_token_record(struct svc_runtime *svc, int pd_fd);
int	svc_launch_token_image(struct svc_runtime *svc, const audit_token_t *t);
/* Populate lookup sender identity; true only for the recorded launch image. */
bool svc_launch_client_identity(struct svc_runtime *, const audit_token_t *,
    uint64_t imageid, uint64_t *uniqueid, uint64_t *execgen, int32_t *prison);
int	svc_launch_token_supervised(struct svc_runtime *svc);
void	svc_domain_unattested(const struct svc_runtime *svc,
	    const audit_token_t *t, struct svc_domain *out);
void	svc_domain_anonymous(const audit_token_t *t, struct svc_domain *out);
int	svc_dq_status_read(pid_t pid, uint32_t *flagsp, uint64_t *qgidp);
int	svc_launch_token_latch(struct svc_runtime *svc, uint64_t qgid);
bool	svc_helper_role_carrying(const struct svc_runtime *svc);

/* Forget the launch token: nobody is admitted until the next launch. */
static inline void
svc_launch_token_clear(struct svc_runtime *svc)
{

	svc->launch_uniqueid = 0;
	svc->launch_execgen_fork = 0;
	svc->launch_execgen = 0;
	svc->launch_jid = 0;
	svc->launch_supervised = false;
	svc->launch_refused = false;
}

/*
 * The name of a unit instance in logs, sctl output, audit records and its
 * run container: its label, or "label@q<gid>" for a keyed helper instance
 * (F-3.3).
 */
static inline const char *
svc_instance_name(const struct svc_runtime *svc, char *buf, size_t len)
{

	if (svc->dq_gid == 0)
		(void)strlcpy(buf, svc->manifest.label, len);
	else
		(void)snprintf(buf, len, "%s@q%ju", svc->manifest.label,
		    (uintmax_t)svc->dq_gid);
	return (buf);
}

/*
 * Initialize the fd fields of an svc_runtime to -1.
 * Used in startup.c, on_demand.c, and reload.c to avoid
 * repeating the same 4-line pattern.
 */
static inline void
svc_runtime_init_fds(struct svc_runtime *svc)
{

	svc->pd_fd = -1;
	svc->channel_fd = -1;
	svc->control_channel = NULL;
	svc->coalition_fd = -1;
	svc->cleanup.fd = -1;
	svc->responsible.parent_fd = -1;
	svc->activation_path_fd = -1;
	svc->activation_queue_fd = -1;
	svc->activation_mount_ident = 0;
	for (unsigned aidx = 0; aidx < SWITCHBOARD_MAX_ACTIVATION_SOCKETS; aidx++)
		svc->activation_listen_fds[aidx] = -1;
	svc->nactivation_listen = 0;
	svc->protocol_ready = false;
	svc_launch_token_clear(svc);
	memset(svc->name_state, SVC_NAME_UNCLAIMED,
	    sizeof(svc->name_state));
}

/*
 * Allocate a stopped unit that is not yet in sd.services[]: ENOMEM when the
 * index was never allocated or the allocation fails, ENOSPC when the index is
 * full.  The caller fills it and then either publishes it with
 * svc_unit_publish(), which cannot fail, or frees it.
 */
static inline struct svc_runtime *
svc_unit_alloc(void)
{
	struct svc_runtime *svc;

	if (sd.services == NULL) {
		errno = ENOMEM;
		return (NULL);
	}
	if (sd.nservices >= SWITCHBOARD_MAX_SERVICES) {
		errno = ENOSPC;
		return (NULL);
	}
	svc = calloc(1, sizeof(*svc));
	if (svc == NULL)
		return (NULL);
	svc_runtime_init_fds(svc);
	svc->state = SVC_STATE_STOPPED;
	return (svc);
}

static inline void
svc_unit_publish(struct svc_runtime *svc)
{

	sd.services[sd.nservices++] = svc;
}

/*
 * The status a failed lookup answers.  A name outside the requester's reach
 * (EACCES) is answered as unregistered (ENOENT), so the wire cannot tell
 * the two apart; every other refusal (EAGAIN: too many activations pending,
 * ENOSPC/ENOMEM: no room for the unit, ECANCELED: the provider is disabled,
 * EDEADLK, ...) reaches the client as itself.
 */
static inline int
svc_lookup_status(int error)
{

	return (error == EACCES ? ENOENT : error);
}

/*
 * A cleanup that cannot complete: its coalition reported failure (or could
 * not be watched) and nothing observes it any longer.  The unit stays down
 * until an operator starts it (supervisor_cleanup_acknowledge()).
 */
static inline bool
svc_cleanup_failed(const struct svc_runtime *svc)
{

	return (svc->cleanup.pending && svc->cleanup.error != 0 &&
	    svc->cleanup.fd < 0 && !svc->cleanup.coalition_complete);
}

/*
 * Formatting helpers for human-readable names.
 * Used by manifest.c and supervisor.c.
 */
static inline const char *
restart_policy_name(int policy)
{

	switch (policy) {
	case SVC_RESTART_ALWAYS:
		return ("always");
	case SVC_RESTART_ON_FAILURE:
		return ("on-failure");
	case SVC_RESTART_ON_CRASH:
		return ("on-crash");
	default:
		return ("never");
	}
}

#endif /* SWITCHBOARD_H */
