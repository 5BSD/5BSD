/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * mac_capability_coalition — capability-based resource group management.
 *
 * A mac_capability service that groups capabilities (mac_capability instances), processes,
 * jails, sockets, and other fd-based resources.  Operations may be issued
 * synchronously with MAC_CAPABILITY_CALL or asynchronously with MAC_CAPABILITY_SENDMSG.
 * Async replies and state-change events are emitted as MAC_CAPABILITY_RECVMSG
 * messages.  kqueue EVFILT_READ/EVFILT_WRITE report RECVMSG/SENDMSG
 * readiness.  Terminating the coalition revokes all members:
 *
 *   - mac_capability members: mac_capability_instance_revoke()
 *   - processes: kern_psignal(SIGKILL)
 *   - jails: prison_remove()
 *   - sockets: soshutdown(SHUT_RDWR)
 *
 * Userspace API (via MAC_CAPABILITY_CALL or MAC_CAPABILITY_SENDMSG on coalition fd):
 *   COALITION_OP_ENLIST      — attach member fd
 *   COALITION_OP_JOIN        — self-join calling process
 *   COALITION_OP_ENLIST_SET  — attach multiple member fds
 *   COALITION_OP_TERMINATE   — kill all members
 *   COALITION_OP_STAT        — query coalition state
 *   COALITION_OP_SET_SIGNAL  — set termination signal
 *   COALITION_OP_GRACEFUL    — signal → grace → SIGKILL
 *   COALITION_OP_SET_DEADLINE — auto-terminate after timeout
 *   COALITION_OP_SET_WATCHDOG — dead-man switch
 *   COALITION_OP_HEARTBEAT   — re-arm watchdog (absolute deadline)
 *   COALITION_OP_WATCHDOG_STAT — watchdog arm count, arm time, deadline,
 *                              scheduled callout time, last expiry
 *   COALITION_OP_SET_LEADER  — designate leader (death triggers term)
 *   COALITION_OP_RUSAGE      — aggregate resource usage
 *   COALITION_OP_SET_RESPONSIBLE — record the responsible parent (set once)
 *
 * Identity: every coalition carries a permanent 64-bit id (co_id) and an
 * optional, immutable "responsible parent" edge (co_responsible): the
 * coalition on whose behalf this one exists.  The edge is attribution only —
 * it never affects membership, signals, nesting, or lifetime — and it pins
 * the parent structure (not its members) so a chain can always be walked
 * back from a live process to the session or system that caused it.
 *
 * Lock order:
 *   coalition_proc_hash_lock (rwlock, global)
 *     → co_sx (sx lock, per-coalition)
 *       → child co_sx (parent before child for nested coalitions)
 */

#include <sys/param.h>
#include <sys/unistd.h>
#include <sys/systm.h>
#include <sys/kernel.h>
#include <sys/module.h>
#include <sys/osd.h>
#include <sys/proc.h>
#include <sys/lock.h>
#include <sys/sx.h>
#include <sys/mutex.h>
#include <sys/rwlock.h>
#include <sys/malloc.h>
#include <sys/queue.h>
#include <sys/refcount.h>
#include <sys/file.h>
#include <sys/filedesc.h>
#include <sys/stat.h>
#include <sys/capsicum.h>
#include <sys/procdesc.h>
#include <sys/jail.h>
#include <sys/jaildesc.h>
#include <sys/limits.h>
#include <sys/priv.h>
#include <sys/signalvar.h>
#include <sys/sysctl.h>
#include <sys/eventhandler.h>
#include <sys/hash.h>
#include <sys/syslog.h>
#include <sys/socketvar.h>
#include <sys/sdt.h>
#include <sys/taskqueue.h>
#include <sys/ucred.h>

#include <machine/atomic.h>
#include <vm/uma.h>
#include <sys/resourcevar.h>
#include <sys/user.h>

#include <security/mac/mac_framework.h>

#include "mac_capability.h"
#include "mac_capability_internal.h"
#include "mac_capability_label.h"
#include "mac_capability_coalition_proto.h"

/* ----------------------------------------------------------------
 * DTrace SDT probes
 * ---------------------------------------------------------------- */
SDT_PROVIDER_DEFINE(mac_capability_coalition);
SDT_PROBE_DEFINE3(mac_capability_coalition, , , cleanup__status,
    "void *", "uint32_t", "int");
SDT_PROBE_DEFINE2(mac_capability_coalition, , , waiter__create,
    "void *", "void *");
SDT_PROBE_DEFINE2(mac_capability_coalition, , , waiter__revoke,
    "void *", "void *");
SDT_PROBE_DEFINE3(mac_capability_coalition, , , waiter__notify,
    "void *", "void *", "uint32_t");
SDT_PROBE_DEFINE1(mac_capability_coalition, , , create, "uint64_t");
SDT_PROBE_DEFINE2(mac_capability_coalition, , , enlist, "int", "int");
SDT_PROBE_DEFINE2(mac_capability_coalition, , , join, "pid_t", "int");
SDT_PROBE_DEFINE2(mac_capability_coalition, , , terminate, "u_int", "int");
SDT_PROBE_DEFINE1(mac_capability_coalition, , , close, "u_int");
SDT_PROBE_DEFINE1(mac_capability_coalition, , , member__exit, "pid_t");
SDT_PROBE_DEFINE1(mac_capability_coalition, , , leader__exit, "pid_t");
SDT_PROBE_DEFINE2(mac_capability_coalition, , , fork__inherit, "pid_t", "pid_t");
SDT_PROBE_DEFINE3(mac_capability_coalition, , , call__done,
    "uint32_t", "int", "sbintime_t");
SDT_PROBE_DEFINE3(mac_capability_coalition, , , deny,
    "const char *", "int", "pid_t");
SDT_PROBE_DEFINE2(mac_capability_coalition, , , signal__set,
    "int", "int");
SDT_PROBE_DEFINE4(mac_capability_coalition, , , deadline__set,
    "uint32_t", "int", "uint32_t", "int");
SDT_PROBE_DEFINE2(mac_capability_coalition, , , watchdog__set,
    "uint32_t", "int");
SDT_PROBE_DEFINE1(mac_capability_coalition, , , heartbeat,
    "uint32_t");
SDT_PROBE_DEFINE2(mac_capability_coalition, , , deadline__expire,
    "const char *", "int");
SDT_PROBE_DEFINE1(mac_capability_coalition, , , watchdog__expire,
    "int");
SDT_PROBE_DEFINE3(mac_capability_coalition, , , graceful,
    "int", "uint32_t", "int");
SDT_PROBE_DEFINE3(mac_capability_coalition, , , responsible__set,
    "uint64_t", "uint64_t", "int");

MALLOC_DEFINE(M_COALITION, "mac_capability_coalition",
    "mac_capability coalition structures");

/* ----------------------------------------------------------------
 * Data structures
 * ---------------------------------------------------------------- */

/* Detached from public membership once cleanup starts. */
struct coalition_dependency {
	struct coalition *cd_parent;
	struct coalition *cd_child;
	struct mac_capability_callback_state *cd_callback;
	struct task cd_task;
	/*
	 * Watching for completion: on cd_child's co_dependents (under the
	 * child's co_sx), or through cd_watch on cd_callback.
	 */
	LIST_ENTRY(coalition_dependency) cd_child_link;
	struct mac_capability_cs_watch cd_watch;
	bool cd_watching;
};

static void coalition_dependency_task(void *, int);

struct coalition_member {
	TAILQ_ENTRY(coalition_member)	cm_link;
	LIST_ENTRY(coalition_member)	cm_hash;	/* process hash */
	struct file		*cm_fp;		/* held reference (NULL for JOIN) */
	struct coalition	*cm_coalition;
	void			*cm_data;	/* proc ptr for process members */
	struct coalition	*cm_nested_co;	/* ref'd child coalition (nested only) */
	struct coalition_dependency *cm_dependency; /* co_sx */
	int			cm_dtype;
	char			cm_svc_name[MAC_CAPABILITY_MAXNAME]; /* mac_capability service name */
};

struct coalition_waiter {
	LIST_ENTRY(coalition_waiter) cw_link;
	struct coalition *cw_co;
	struct mac_capability_instance *cw_instance;
	bool cw_notified;
};

struct coalition {
	struct sx		co_sx;
	TAILQ_HEAD(, coalition_member) co_members;
	LIST_HEAD(, coalition_waiter) co_waiters;
	/* Parents' dependencies waiting for this coalition's cleanup (co_sx). */
	LIST_HEAD(, coalition_dependency) co_dependents;
	u_int			co_flags;
	u_int			co_manual_grace_count;
	u_int			co_live;	/* wait channel: a member left or termination began */
	int			co_signal;
	bool			co_cleanup_released; /* Detached unconfirmed processes. */
	int			co_termination_error; /* First cleanup error, co_sx. */
	u_int			co_pending_jails; /* Retained jail cleanup, co_sx. */
	u_int			co_pending_caps; /* Capability callbacks, co_sx. */
	u_int			co_pending_nested; /* Recursive cleanup, co_sx. */
	u_int			co_pending_external; /* Work outside co_sx. */
	volatile u_int		co_pending_forks; /* Hash lookup to publication. */
	u_int			co_nesting_depth;
	volatile u_int		co_member_count;
	u_int			co_refcount;
	/* Deadline */
	struct callout		co_deadline_callout;
	struct task		co_deadline_task;
	int			co_deadline_signal;
	uint32_t		co_deadline_grace_ms;
	/* Watchdog */
	struct callout		co_watchdog_callout;
	struct task		co_watchdog_task;
	uint32_t		co_watchdog_timeout_ms;
	uint64_t		co_watchdog_seq;	/* arms so far */
	sbintime_t		co_watchdog_armed;	/* uptime of the last arm */
	sbintime_t		co_watchdog_deadline;	/* armed + timeout */
	uint64_t		co_watchdog_fired_seq;	/* arm that fired last */
	sbintime_t		co_watchdog_fired;	/* when its expiry ran */
	/* Leader */
	struct coalition_member	*co_leader;
	pid_t			co_leader_pid;
	/*
	 * Mac_capability leader monitor: a death watch on the leader instance
	 * enqueues co_leader_task when it is closed or revoked;
	 * co_leader_watch_ci is the watched instance (a member: see
	 * coalition_leader_watch_locked()).
	 */
	struct mac_capability_death_watch co_leader_watch;	/* co_sx */
	struct mac_capability_instance *co_leader_watch_ci;	/* co_sx */
	/* A stopped monitor's task is still running (co_sx). */
	bool			co_leader_stopping;
	/* co_leader_task was enqueued and has not yet taken co_sx (atomic). */
	u_int			co_leader_task_queued;
	struct task		co_leader_task;
	/* Back-reference for timer tasks */
	struct mac_capability_instance	*co_instance;
	/* Identity (I) — immutable after creation */
	uint64_t		co_id;
	/*
	 * Responsible parent (set once under coalition_nest_lock + co_sx;
	 * immutable afterwards, so readers need no lock once non-NULL).
	 * Holds a reference on the parent released only in coalition_free().
	 * NULL with COF_RESPONSIBLE set means "responsible for itself".
	 */
	struct coalition	*co_responsible;
	uint64_t		co_responsible_id;
};

/* ----------------------------------------------------------------
 * Globals
 * ---------------------------------------------------------------- */

static struct mac_capability_service *coalition_svc;
static struct mac_capability_service *coalition_wait_svc;
static void coalition_notify_cleanup_locked(struct coalition *);

static uma_zone_t coalition_zone;
static uma_zone_t coalition_member_zone;

static volatile u_int coalition_count;
static volatile u_int coalition_total_members;

/*
 * Global nested-operation lock.  Serializes:
 *   - Nested coalition enlistment (cycle check + insert)
 *   - coalition_revoke clearing ci_priv
 *
 * This prevents two races:
 *   1. ABBA deadlock: A←B and B←A both take parent co_sx then
 *      try to slock the other → deadlock.  The nest lock serializes
 *      all nested enlists so only one runs at a time.
 *   2. ci_priv TOCTOU: revoke clears ci_priv and frees the
 *      coalition while enlist reads it.  Both sides hold nest_lock,
 *      so the read and clear are mutually exclusive.
 */
static struct sx coalition_nest_lock;

/* Process hash for exit handler lookup */
#define	COALITION_PROC_HASH_SIZE	256
static LIST_HEAD(, coalition_member)
    coalition_proc_hash[COALITION_PROC_HASH_SIZE];
static struct rwlock coalition_proc_hash_lock;

static inline u_int
coalition_proc_hash_idx(struct proc *p)
{
	uintptr_t key = (uintptr_t)p;

	return (hash32_buf(&key, sizeof(key), 0) &
	    (COALITION_PROC_HASH_SIZE - 1));
}

/* Jail OSD for fork inheritance */
static u_int coalition_jail_osd_slot;

struct coalition_jail_osd {
	struct coalition	*cjo_coalition;
	struct coalition_member	*cjo_member;
	struct file		*cjo_fp;
	struct task		cjo_cleanup_task;
	struct prison		*cjo_prison; /* Ordinary hold, never a user hold. */
	bool			cjo_cleanup_queued;
	/* On coalition_jail_waiting while users of the jail tree remain. */
	LIST_ENTRY(coalition_jail_osd) cjo_wait_link;
	bool			cjo_waiting;	/* coalition_jail_wait_mtx */
};

/*
 * Jail cleanups waiting for the user references of a dead jail tree to
 * drain.  prison_uref_release (sys/jail.h) re-runs each one's task.  The
 * mutex is taken from that event, possibly under a process lock: never
 * take a process lock, or sleep, while holding it.
 */
static LIST_HEAD(, coalition_jail_osd) coalition_jail_waiting =
    LIST_HEAD_INITIALIZER(coalition_jail_waiting);
static struct mtx coalition_jail_wait_mtx;
MTX_SYSINIT(coalition_jail_wait, &coalition_jail_wait_mtx,
    "coalition jail wait", MTX_DEF);
static eventhandler_tag coalition_uref_tag;

static eventhandler_tag coalition_fork_tag;
static eventhandler_tag coalition_exit_tag;
static eventhandler_tag coalition_resources_tag;

/*
 * Sysctl tunables — soft limits, best-effort enforcement.
 * Concurrent connect/enlist/fork can overshoot by the number
 * of racing threads.  This is acceptable for resource control;
 * hard enforcement would require a global lock on every admission.
 */
static u_int coalition_max = 1024;
static u_int coalition_max_members = 8192;

SYSCTL_NODE(_kern, OID_AUTO, mac_capability_coalition,
    CTLFLAG_RW | CTLFLAG_MPSAFE, 0, "mac_capability coalition");
SYSCTL_UINT(_kern_mac_capability_coalition, OID_AUTO, count, CTLFLAG_RD,
    __DEVOLATILE(u_int *, &coalition_count), 0,
    "Number of active coalitions");
SYSCTL_UINT(_kern_mac_capability_coalition, OID_AUTO, max, CTLFLAG_RW,
    &coalition_max, 0,
    "Maximum coalitions (0 = unlimited)");
SYSCTL_UINT(_kern_mac_capability_coalition, OID_AUTO, max_members, CTLFLAG_RW,
    &coalition_max_members, 0,
    "Maximum total members (0 = unlimited)");
SYSCTL_UINT(_kern_mac_capability_coalition, OID_AUTO, members, CTLFLAG_RD,
    __DEVOLATILE(u_int *, &coalition_total_members), 0,
    "Total members across all coalitions");

/* Forward declarations */
static void	coalition_terminate_members_locked(struct coalition *co,
		    struct thread *td, bool skip_self, int sig_override);
static void	coalition_collect_external_members_locked(
		    struct coalition *co, struct file ***jail_fpsp,
		    int *jail_countp,
		    struct mac_capability_instance ***mac_capability_cisp,
		    int *mac_capability_countp);
static void	coalition_terminate_external_members(struct coalition *co, struct thread *td,
		    struct file **jail_fps, int jail_count,
		    struct mac_capability_instance **mac_capability_cis,
		    int mac_capability_count);
static int	coalition_terminate(struct coalition *co);
static void	coalition_deadline_callout_fn(void *arg);
static void	coalition_deadline_task_fn(void *context, int pending);
static void	coalition_watchdog_callout_fn(void *arg);
static void	coalition_watchdog_task_fn(void *context, int pending);
static void	coalition_leader_watch_locked(struct coalition *co);
static void	coalition_leader_task_fn(void *context, int pending);
static void	coalition_jail_cleanup_task_fn(void *context, int pending);


/* ----------------------------------------------------------------
 * Coalition lifecycle
 * ---------------------------------------------------------------- */

static void
coalition_ref(struct coalition *co)
{

	refcount_acquire(&co->co_refcount);
}

static void	coalition_rel(struct coalition *co);

static void
coalition_free(struct coalition *co)
{

	KASSERT(LIST_EMPTY(&co->co_waiters), ("coalition_free: waiters remain"));
	KASSERT(TAILQ_EMPTY(&co->co_members),
	    ("coalition_free: members not empty"));
	KASSERT(co->co_pending_jails == 0,
	    ("coalition_free: pending jail cleanup"));
	KASSERT(co->co_pending_nested == 0 && co->co_pending_external == 0 &&
	    co->co_pending_caps == 0,
	    ("coalition_free: pending external cleanup"));
	KASSERT(atomic_load_acq_int(&co->co_pending_forks) == 0,
	    ("coalition_free: pending fork publication"));
	KASSERT(co->co_refcount == 0,
	    ("coalition_free: refcount %u", co->co_refcount));
	sx_destroy(&co->co_sx);
	/*
	 * Drop the responsible-parent pin last.  Chains are acyclic (enforced
	 * at set time), so the recursion this may cause is bounded by the
	 * chain length limit.
	 */
	if (co->co_responsible != NULL) {
		struct coalition *parent = co->co_responsible;

		co->co_responsible = NULL;
		uma_zfree(coalition_zone, co);
		atomic_subtract_int(&coalition_count, 1);
		coalition_rel(parent);
		return;
	}
	uma_zfree(coalition_zone, co);
	atomic_subtract_int(&coalition_count, 1);
}

static void
coalition_rel(struct coalition *co)
{

	if (refcount_release(&co->co_refcount))
		coalition_free(co);
}

static struct coalition *
coalition_alloc(void)
{
	struct coalition *co;

	co = uma_zalloc(coalition_zone, M_WAITOK | M_ZERO);
	sx_init_flags(&co->co_sx, "mac_capability_coalition", SX_DUPOK);
	TAILQ_INIT(&co->co_members);
	LIST_INIT(&co->co_waiters);
	LIST_INIT(&co->co_dependents);
	co->co_signal = SIGKILL;
	co->co_nesting_depth = 0;
	refcount_init(&co->co_refcount, 1);
	callout_init(&co->co_deadline_callout, 1);
	TASK_INIT(&co->co_deadline_task, 0, coalition_deadline_task_fn, co);
	callout_init(&co->co_watchdog_callout, 1);
	TASK_INIT(&co->co_watchdog_task, 0, coalition_watchdog_task_fn, co);
	TASK_INIT(&co->co_leader_task, 0, coalition_leader_task_fn, co);
	atomic_add_int(&coalition_count, 1);
	return (co);
}

static void
coalition_update_grace_flag_locked(struct coalition *co)
{

	sx_assert(&co->co_sx, SA_XLOCKED);

	if ((co->co_flags & COF_TERMINATING) != 0) {
		co->co_flags &= ~COF_GRACE_ACTIVE;
		return;
	}

	if (co->co_manual_grace_count != 0 ||
	    (co->co_flags & COF_DEADLINE_GRACE) != 0)
		co->co_flags |= COF_GRACE_ACTIVE;
	else
		co->co_flags &= ~COF_GRACE_ACTIVE;
}

static int
coalition_timeout_ticks(uint32_t timeout_ms)
{
	uint32_t ticks_ms;

	if (timeout_ms == 0)
		return (0);

	ticks_ms = MSEC_2_TICKS(timeout_ms);
	if (ticks_ms > INT_MAX)
		return (INT_MAX);
	return ((int)ticks_ms);
}

static int
coalition_validate_member_rights(int dtype, const struct filecaps *fcaps)
{

	if (fcaps == NULL)
		return (0);

	switch (dtype) {
	case DTYPE_PROCDESC:
		return (cap_check(&fcaps->fc_rights, &cap_pdkill_rights));
	case DTYPE_JAILDESC:
		return (cap_check(&fcaps->fc_rights, &cap_jail_remove_rights));
	case DTYPE_SOCKET:
		return (cap_check(&fcaps->fc_rights, &cap_shutdown_rights));
	case DTYPE_SHM:
		return (cap_check(&fcaps->fc_rights, &cap_ftruncate_rights));
	default:
		return (0);
	}
}

static void
coalition_notify_event(struct coalition *co, uint32_t flags)
{
	struct coalition_event_msg ev;
	int error;

	if (co != NULL)
		coalition_notify_cleanup_locked(co);
	if (co == NULL || co->co_instance == NULL || flags == 0)
		return;
	sx_assert(&co->co_sx, SA_XLOCKED);

	ev.flags = flags;
	error = mac_capability_notify(co->co_instance, &ev, sizeof(ev), NULL, NULL, 0);
	if (error != 0 && error != EAGAIN && error != ENOBUFS &&
	    error != ECONNRESET)
		log(LOG_NOTICE,
		    "mac_capability_coalition: event delivery failed: %d\n", error);
}

/* ----------------------------------------------------------------
 * Nested coalition detection
 * ---------------------------------------------------------------- */

static bool
coalition_is_nested(struct file *fp)
{
	struct mac_capability_instance *ci;

	if (fp == NULL || fp->f_type != DTYPE_MAC_CAPABILITY)
		return (false);
	ci = fp->f_data;
	if (ci == NULL || ci->ci_service == NULL)
		return (false);
	return (ci->ci_service == coalition_svc);
}

/* ----------------------------------------------------------------
 * Jail OSD
 * ---------------------------------------------------------------- */

static int
coalition_jail_set_atomic(struct prison *pr, struct coalition *co,
    struct file *fp)
{
	struct coalition_jail_osd *cjo, *existing;
	void **rsv;

	if (coalition_jail_osd_slot == 0)
		return (ENXIO);

	cjo = malloc(sizeof(*cjo), M_COALITION, M_WAITOK);
	cjo->cjo_coalition = co;
	cjo->cjo_member = NULL;
	cjo->cjo_cleanup_queued = false;
	if (!fhold(fp)) {
		free(cjo, M_COALITION);
		return (EBADF);
	}
	cjo->cjo_fp = fp;
	TASK_INIT(&cjo->cjo_cleanup_task, 0, coalition_jail_cleanup_task_fn, cjo);
	cjo->cjo_waiting = false;
	rsv = osd_reserve(coalition_jail_osd_slot);

	prison_lock(pr);
	if (!prison_isalive(pr)) {
		prison_unlock(pr);
		osd_free_reserved(rsv);
		fdrop(cjo->cjo_fp, NULL);
		free(cjo, M_COALITION);
		return (ENOENT);
	}
	existing = osd_jail_get(pr, coalition_jail_osd_slot);
	if (existing != NULL) {
		prison_unlock(pr);
		osd_free_reserved(rsv);
		fdrop(cjo->cjo_fp, NULL);
		free(cjo, M_COALITION);
		return (EBUSY);
	}
	/* Keep the cleanup dependency after logical OSD/member removal. */
	prison_hold(pr);
	cjo->cjo_prison = pr;
	sx_assert(&co->co_sx, SA_XLOCKED);
	co->co_pending_jails++;
	osd_jail_set_reserved(pr, coalition_jail_osd_slot, rsv, cjo);
	prison_unlock(pr);
	return (0);
}

static void
coalition_jail_set_member(struct prison *pr, struct coalition_member *cm)
{
	struct coalition_jail_osd *cjo;

	if (coalition_jail_osd_slot == 0)
		return;
	prison_lock(pr);
	cjo = osd_jail_get(pr, coalition_jail_osd_slot);
	if (cjo != NULL)
		cjo->cjo_member = cm;
	prison_unlock(pr);
}

/* allprison_lock stabilizes child links and their parent-reference pairing. */
static bool
coalition_prison_has_users_locked(struct prison *pr)
{
	struct prison *child;
	u_int children = 0;
	bool pending;

	sx_assert(&allprison_lock, SA_LOCKED);
	FOREACH_PRISON_CHILD(pr, child)
		children++;
	prison_lock(pr);
	/*
	 * Each extant child prison contributes one parent user reference until
	 * its allocation is destroyed.  That reference is not a process: an
	 * unreaped zombie's credential can retain the child allocation after
	 * all its resources and user references have gone.  Examine each child
	 * separately rather than waiting for those hierarchy references.
	 * Any mismatch remains pending, including attach/fork reservations and
	 * the deferred last-process release.  Alive prisons are never complete.
	 */
	pending = prison_isalive(pr) ||
	    refcount_load(&pr->pr_uref) != children;
	prison_unlock(pr);
	return (pending);
}

static bool
coalition_jail_has_users(struct prison *pr)
{
	struct prison *child;
	bool descend, pending;

	sx_slock(&allprison_lock);
	pending = coalition_prison_has_users_locked(pr);
	if (!pending) {
		FOREACH_PRISON_DESCENDANT(pr, child, descend) {
			if (coalition_prison_has_users_locked(child)) {
				pending = true;
				break;
			}
		}
	}
	sx_sunlock(&allprison_lock);
	return (pending);
}

static void
coalition_jail_cleanup_task_fn(void *context, int pending __unused)
{
	struct coalition_jail_osd *cjo = context;
	struct coalition *co;
	struct coalition_member *cm;
	bool removed;
	bool was_leader;

	if (cjo == NULL)
		return;

	co = cjo->cjo_coalition;
	cm = NULL;
	removed = false;
	was_leader = false;

	if (co != NULL) {
		sx_xlock(&co->co_sx);
		TAILQ_FOREACH(cm, &co->co_members, cm_link) {
			if (cm->cm_dtype == DTYPE_JAILDESC &&
			    cm->cm_fp == cjo->cjo_fp)
				break;
		}
		if (cm != NULL) {
			TAILQ_REMOVE(&co->co_members, cm, cm_link);
			cm->cm_link.tqe_prev = NULL;
			if ((co->co_flags & COF_HAS_LEADER) &&
			    co->co_leader == cm) {
				was_leader = true;
				co->co_leader = NULL;
				co->co_flags &= ~COF_HAS_LEADER;
			}
			atomic_subtract_int(&co->co_member_count, 1);
			atomic_subtract_int(&coalition_total_members, 1);
			coalition_notify_event(co, COALITION_NOTE_MEMBER_REMOVED);
			removed = true;
		}
		sx_xunlock(&co->co_sx);
	}

	if (was_leader) {
		SDT_PROBE1(mac_capability_coalition, , , leader__exit, 0);
		coalition_terminate(co);
	}

	if (removed) {
		if (cm->cm_fp != NULL)
			fdrop(cm->cm_fp, NULL);
		if (cm->cm_data != NULL) {
			struct prison *pr = cm->cm_data;

			cm->cm_data = NULL;
			prison_free(pr);
		}
		uma_zfree(coalition_member_zone, cm);
		coalition_rel(co);
	}

	if (cjo->cjo_fp != NULL) {
		fdrop(cjo->cjo_fp, NULL);
		cjo->cjo_fp = NULL;
	}
	/*
	 * Removal precedes process exit.  Preserve the prison identity and
	 * coalition until user references drain, including deferred last-user
	 * release.  Do not hold a user reference ourselves or block taskqueue
	 * workers waiting for processes.  Check descendants while excluding
	 * hierarchy-only references; this is not a public wait API.
	 */
	/*
	 * Join the waiting list before checking, so a user reference dropped
	 * between the check and the return re-runs this task
	 * (coalition_jail_uref_released()).
	 */
	mtx_lock(&coalition_jail_wait_mtx);
	if (!cjo->cjo_waiting) {
		LIST_INSERT_HEAD(&coalition_jail_waiting, cjo, cjo_wait_link);
		cjo->cjo_waiting = true;
	}
	mtx_unlock(&coalition_jail_wait_mtx);
	if (coalition_jail_has_users(cjo->cjo_prison))
		return;
	mtx_lock(&coalition_jail_wait_mtx);
	LIST_REMOVE(cjo, cjo_wait_link);
	cjo->cjo_waiting = false;
	mtx_unlock(&coalition_jail_wait_mtx);
	/* Off the list: drop a run an event queued before the removal. */
	(void)taskqueue_cancel(taskqueue_thread, &cjo->cjo_cleanup_task, NULL);
	prison_free(cjo->cjo_prison);
	sx_xlock(&co->co_sx);
	KASSERT(co->co_pending_jails != 0, ("jail cleanup underflow"));
	co->co_pending_jails--;
	coalition_notify_cleanup_locked(co);
	sx_xunlock(&co->co_sx);
	coalition_rel(co);
	free(cjo, M_COALITION);
}

/*
 * prison_uref_release: a user reference of a dead prison was dropped.  Re-run
 * every waiting jail cleanup; each checks its own tree.  May run under a
 * process lock (sys/jail.h): only the wait mutex and enqueues.
 */
static void
coalition_jail_uref_released(void *arg __unused, struct prison *pr __unused)
{
	struct coalition_jail_osd *cjo;

	mtx_lock(&coalition_jail_wait_mtx);
	LIST_FOREACH(cjo, &coalition_jail_waiting, cjo_wait_link)
		taskqueue_enqueue(taskqueue_thread, &cjo->cjo_cleanup_task);
	mtx_unlock(&coalition_jail_wait_mtx);
}

static void
coalition_jail_osd_dtor(void *value)
{
	struct coalition_jail_osd *cjo = value;

	if (cjo == NULL)
		return;
	/*
	 * The removal callback may run while enlist still holds co_sx and has
	 * not published the member.  Always defer: the task waits for that
	 * publication and never drops file/prison references under pr_mtx.
	 */
	if (!cjo->cjo_cleanup_queued) {
		cjo->cjo_cleanup_queued = true;
		taskqueue_enqueue(taskqueue_thread, &cjo->cjo_cleanup_task);
	}
}

static int
coalition_jail_remove(void *obj, void *data __unused)
{
	struct prison *pr = obj;

	/* Break the membership/prison reference cycle at logical removal. */
	prison_lock(pr);
	osd_jail_del(pr, coalition_jail_osd_slot);
	prison_unlock(pr);
	return (0);
}

static const osd_method_t coalition_jail_methods[PR_MAXMETHOD] = {
	[PR_METHOD_REMOVE] = coalition_jail_remove,
};

/* ----------------------------------------------------------------
 * Jail termination
 * ---------------------------------------------------------------- */

static int
coalition_jail_terminate(struct file *fp)
{
	struct jaildesc *jd;
	struct prison *pr;

	KASSERT(fp != NULL && fp->f_data != NULL,
	    ("coalition_jail_terminate: bad fp"));

	jd = fp->f_data;
	JAILDESC_LOCK(jd);
	pr = jd->jd_prison;
	if (pr == NULL || !prison_isvalid(pr)) {
		JAILDESC_UNLOCK(jd);
		return (ENOENT);
	}
	prison_hold(pr);
	JAILDESC_UNLOCK(jd);

	sx_xlock(&allprison_lock);
	mtx_lock(&pr->pr_mtx);
	if (prison_isalive(pr)) {
		/*
		 * prison_remove() releases pr_mtx and allprison_lock and
		 * consumes the reference acquired by prison_hold() above.
		 */
		prison_remove(pr);
	} else {
		mtx_unlock(&pr->pr_mtx);
		sx_xunlock(&allprison_lock);
		prison_free(pr);
	}
	return (0);
}

/* ----------------------------------------------------------------
 * Member limit checks
 * ---------------------------------------------------------------- */

static int
coalition_check_limits(void)
{
	u_int max, cur;

	max = coalition_max_members;
	if (max != 0) {
		cur = atomic_load_acq_int(&coalition_total_members);
		if (cur >= max)
			return (ENOMEM);
	}
	return (0);
}

/* ----------------------------------------------------------------
 * Process hash
 * ---------------------------------------------------------------- */

static void
coalition_proc_hash_insert(struct coalition_member *cm, struct proc *p)
{
	u_int idx;

	rw_assert(&coalition_proc_hash_lock, RA_WLOCKED);
	idx = coalition_proc_hash_idx(p);
	LIST_INSERT_HEAD(&coalition_proc_hash[idx], cm, cm_hash);
}

static struct coalition_member *
coalition_proc_hash_lookup(struct proc *p)
{
	struct coalition_member *cm;
	u_int idx;

	rw_assert(&coalition_proc_hash_lock, RA_LOCKED);
	idx = coalition_proc_hash_idx(p);
	LIST_FOREACH(cm, &coalition_proc_hash[idx], cm_hash) {
		if (cm->cm_data == p)
			return (cm);
	}
	return (NULL);
}

/* ----------------------------------------------------------------
 * Enlistment
 * ---------------------------------------------------------------- */

/*
 * Check whether 'target' appears anywhere in 'child's nested
 * coalition tree.  depth_limit bounds recursion so a malformed
 * existing graph cannot recurse indefinitely.
 *
 * Lock ordering: caller must NOT hold target->co_sx.
 * We acquire child->co_sx as reader, then recurse into
 * grandchildren (always child-before-grandchild order).
 */
static int
coalition_check_cycle(struct coalition *child, struct coalition *target,
    int depth_limit)
{
	struct coalition_member *cm;
	int error = 0;

	if (depth_limit <= 0)
		return (ELOOP);

	sx_slock(&child->co_sx);
	TAILQ_FOREACH(cm, &child->co_members, cm_link) {
		struct coalition *grandchild;

		grandchild = cm->cm_nested_co;
		if (grandchild == NULL)
			continue;

		if (grandchild == target) {
			error = ELOOP;
			break;
		}

		error = coalition_check_cycle(grandchild, target,
		    depth_limit - 1);
		if (error != 0)
			break;
	}
	sx_sunlock(&child->co_sx);
	return (error);
}

static int
coalition_validate_redepth_locked(struct coalition *co, u_int depth)
{
	struct coalition_member *cm;
	int error;

	sx_assert(&co->co_sx, SA_XLOCKED);

	if (depth >= COALITION_MAX_NESTING)
		return (ELOOP);

	TAILQ_FOREACH(cm, &co->co_members, cm_link) {
		struct coalition *child;

		child = cm->cm_nested_co;
		if (child == NULL)
			continue;

		sx_xlock(&child->co_sx);
		error = coalition_validate_redepth_locked(child, depth + 1);
		sx_xunlock(&child->co_sx);
		if (error != 0)
			return (error);
	}

	return (0);
}

static void
coalition_apply_redepth_locked(struct coalition *co, u_int depth)
{
	struct coalition_member *cm;

	sx_assert(&co->co_sx, SA_XLOCKED);
	KASSERT(depth < COALITION_MAX_NESTING,
	    ("coalition depth overflow: %u", depth));

	co->co_nesting_depth = depth;
	TAILQ_FOREACH(cm, &co->co_members, cm_link) {
		struct coalition *child;

		child = cm->cm_nested_co;
		if (child == NULL)
			continue;

		sx_xlock(&child->co_sx);
		coalition_apply_redepth_locked(child, depth + 1);
		sx_xunlock(&child->co_sx);
	}
}

/*
 * Return true if 'fp' is already enlisted in coalition 'co'.
 * Caller must hold co_sx.
 */
static bool
coalition_has_member(struct coalition *co, struct file *fp)
{
	struct coalition_member *cm;

	sx_assert(&co->co_sx, SA_LOCKED);
	TAILQ_FOREACH(cm, &co->co_members, cm_link) {
		if (cm->cm_fp == fp)
			return (true);
	}
	return (false);
}

/* Consume the prepared member/file reference only on successful enlist. */
static int
coalition_enlist_process(struct coalition *co, struct file *fp,
    struct coalition_member *prepared)
{
	struct procdesc *pd = fp->f_data;
	struct proc *p;
	struct coalition_member *member;
	struct coalition *old, *first, *second;
	int error = 0;
	bool moved = false, inserted = false;

	/* Pin the proc through admission; exit waits before its event hooks. */
	sx_slock(&proctree_lock);
	p = pd->pd_proc;
	if (p == NULL) {
		sx_sunlock(&proctree_lock);
		return (ESRCH);
	}
	PROC_LOCK(p);
	if ((p->p_flag & P_WEXIT) != 0) {
		PROC_UNLOCK(p);
		sx_sunlock(&proctree_lock);
		return (ESRCH);
	}
	_PHOLD(p);
	PROC_UNLOCK(p);
	sx_sunlock(&proctree_lock);

	rw_rlock(&coalition_proc_hash_lock);
	member = coalition_proc_hash_lookup(p);
	old = member != NULL ? member->cm_coalition : NULL;
	if (old != NULL)
		coalition_ref(old);
	rw_runlock(&coalition_proc_hash_lock);

	first = old != NULL && (uintptr_t)old < (uintptr_t)co ? old : co;
	second = old == NULL || old == co ? NULL : (first == old ? co : old);
	sx_xlock(&first->co_sx);
	if (second != NULL)
		sx_xlock(&second->co_sx);
	rw_wlock(&coalition_proc_hash_lock);
	member = coalition_proc_hash_lookup(p);
	if ((member == NULL) != (old == NULL) ||
	    (member != NULL && member->cm_coalition != old))
		error = EAGAIN;
	else if (member != NULL && member->cm_fp != NULL)
		error = EBUSY;
	else if ((co->co_flags | (old != NULL ? old->co_flags : 0)) &
	    (COF_CLOSING | COF_TERMINATING | COF_GRACE_ACTIVE))
		error = ESHUTDOWN;
	else if (member != NULL) {
		/* Both coalitions are locked: failure cannot detach the old member. */
		member->cm_fp = fp;
		if (old != co) {
			TAILQ_REMOVE(&old->co_members, member, cm_link);
			if ((old->co_flags & COF_HAS_LEADER) && old->co_leader == member) {
				old->co_leader = NULL;
				old->co_flags &= ~COF_HAS_LEADER;
			}
			coalition_ref(co);
			member->cm_coalition = co;
			TAILQ_INSERT_TAIL(&co->co_members, member, cm_link);
			atomic_subtract_int(&old->co_member_count, 1);
			atomic_add_int(&co->co_member_count, 1);
			moved = true;
		}
	} else {
		prepared->cm_data = p;
		prepared->cm_fp = fp;
		prepared->cm_coalition = co;
		coalition_proc_hash_insert(prepared, p);
		TAILQ_INSERT_TAIL(&co->co_members, prepared, cm_link);
		atomic_add_int(&co->co_member_count, 1);
		atomic_add_int(&coalition_total_members, 1);
		coalition_ref(co);
		inserted = true;
	}
	rw_wunlock(&coalition_proc_hash_lock);
	if (moved)
		coalition_notify_event(old, COALITION_NOTE_MEMBER_REMOVED);
	if (moved || inserted)
		coalition_notify_event(co, COALITION_NOTE_MEMBER_ADDED);
	if (second != NULL)
		sx_xunlock(&second->co_sx);
	sx_xunlock(&first->co_sx);
	if (moved)
		coalition_rel(old); /* Transferred membership reference. */
	if (old != NULL)
		coalition_rel(old); /* Lookup reference. */
	PRELE(p);
	if (error == 0 && !inserted)
		uma_zfree(coalition_member_zone, prepared);
	return (error);
}

/*
 * Attach fp to co.  td is the thread doing the work (a service taskqueue
 * thread for an asynchronous request); cred is the credential of the process
 * that asked, or NULL when the request names none.
 */
static int
coalition_enlist(struct coalition *co, struct thread *td, struct ucred *cred,
    struct file *fp, const struct filecaps *fcaps)
{
	struct coalition_member *cm;
	int dtype, error;
	bool is_nested;

	dtype = fp->f_type;
	/*
	 * A native channel(4) end or listener would be a file no collector
	 * counts (channel 5.8b step 9).
	 */
	if (dtype == DTYPE_CHANNEL) {
		SDT_PROBE3(mac_capability_coalition, , , deny,
		    (uintptr_t)"enlist-channel", EOPNOTSUPP,
		    curthread->td_proc->p_pid);
		return (EOPNOTSUPP);
	}
	/* Observation must not create cleanup/reference cycles. */
	if (dtype == DTYPE_MAC_CAPABILITY && fp->f_data != NULL &&
	    ((struct mac_capability_instance *)fp->f_data)->ci_service ==
	    coalition_wait_svc)
		return (EOPNOTSUPP);
	is_nested = coalition_is_nested(fp);

	error = coalition_validate_member_rights(dtype, fcaps);
	if (error != 0)
		return (error);

	/*
	 * For nested coalitions, defer the cycle check until after
	 * we hold co_sx (in the generic path below).  This makes
	 * the check-and-insert atomic, preventing concurrent
	 * opposite enlists (A←B and B←A) from both passing.
	 */

	error = coalition_check_limits();
	if (error != 0) {
		SDT_PROBE3(mac_capability_coalition, , , deny, (uintptr_t)"enlist-limit",
		    ENOMEM, curthread->td_proc->p_pid);
		return (error);
	}

	if (!fhold(fp))
		return (EBADF);

	cm = uma_zalloc(coalition_member_zone, M_WAITOK | M_ZERO);
	cm->cm_dtype = dtype;
	cm->cm_svc_name[0] = '\0';

	/*
	 * For mac_capability members, record the service name (type).
	 */
	if (dtype == DTYPE_MAC_CAPABILITY) {
		struct mac_capability_instance *ci = fp->f_data;

		if (ci != NULL && ci->ci_service != NULL)
			strlcpy(cm->cm_svc_name, ci->ci_service->csvc_name,
			    sizeof(cm->cm_svc_name));
	}

	if (dtype == DTYPE_PROCDESC) {
		error = coalition_enlist_process(co, fp, cm);
		if (error != 0) {
			uma_zfree(coalition_member_zone, cm);
			fdrop(fp, td);
		} else
			SDT_PROBE2(mac_capability_coalition, , , enlist, dtype, 0);
		return (error);
	} else if (dtype == DTYPE_JAILDESC) {
		struct jaildesc *jd = fp->f_data;
		struct prison *pr;

		JAILDESC_LOCK(jd);
		pr = jd->jd_prison;
		if (pr == NULL || !prison_isvalid(pr)) {
			JAILDESC_UNLOCK(jd);
			uma_zfree(coalition_member_zone, cm);
			fdrop(fp, td);
			SDT_PROBE3(mac_capability_coalition, , , deny,
			    "enlist-invalid-jail", ENOENT,
			    td->td_proc->p_pid);
			return (ENOENT);
		}
		/*
		 * Terminating the coalition would remove a network-only
		 * prison under the users of its stack; only the owning
		 * descriptor of vnet_create(2) may do that.
		 */
		if ((pr->pr_flags & PR_NETONLY) != 0) {
			JAILDESC_UNLOCK(jd);
			uma_zfree(coalition_member_zone, cm);
			fdrop(fp, td);
			SDT_PROBE3(mac_capability_coalition, , , deny,
			    "enlist-netonly-jail", EPERM,
			    td->td_proc->p_pid);
			return (EPERM);
		}
		prison_hold(pr);
		JAILDESC_UNLOCK(jd);

		/*
		 * Terminating the coalition removes this jail with no further
		 * check, so membership is granted only where jail_remove_jd(2)
		 * would remove it: the descriptor's credential holds
		 * PRIV_JAIL_REMOVE (a JAIL_GET_DESC descriptor needs no
		 * privilege to obtain) and MAC lets the enlisting process
		 * remove the jail.  A request that names no process is refused.
		 */
		if (cred == NULL)
			error = EPERM;
		else
			error = priv_check_cred(fp->f_cred, PRIV_JAIL_REMOVE);
#ifdef MAC
		if (error == 0)
			error = mac_prison_check_remove(cred, pr);
#endif
		if (error != 0) {
			prison_free(pr);
			uma_zfree(coalition_member_zone, cm);
			fdrop(fp, td);
			SDT_PROBE3(mac_capability_coalition, , , deny,
			    "enlist-jail-priv", error,
			    td->td_proc->p_pid);
			return (error);
		}

		cm->cm_data = pr;

		sx_xlock(&co->co_sx);
		if (co->co_flags & (COF_TERMINATING | COF_GRACE_ACTIVE)) {
			sx_xunlock(&co->co_sx);
			prison_free(pr);
			uma_zfree(coalition_member_zone, cm);
			fdrop(fp, td);
			SDT_PROBE3(mac_capability_coalition, , , deny,
			    "enlist-shutdown", ESHUTDOWN,
			    td->td_proc->p_pid);
			return (ESHUTDOWN);
		}

			/*
			 * Take the OSD-owned coalition reference before
			 * publishing the OSD entry so the destructor always
			 * drops a live reference.
			 */
			coalition_ref(co);
			error = coalition_jail_set_atomic(pr, co, fp);
			if (error != 0) {
				coalition_rel(co);
				sx_xunlock(&co->co_sx);
			prison_free(pr);
			uma_zfree(coalition_member_zone, cm);
			fdrop(fp, td);
			return (error);
		}

	} else if (is_nested) {
		/*
		 * Nested coalition enlistment.
		 *
		 * Take the global nest_lock to serialize against:
		 *   - Concurrent opposite enlists (prevents ABBA deadlock
		 *     on per-coalition locks)
		 *   - Concurrent co_revoke clearing ci_priv (prevents
		 *     use-after-free on child coalition)
		 *
		 * Under nest_lock: read ci_priv, ref the child, run
		 * cycle check.  Then take co_sx for the actual insert.
		 */
		struct mac_capability_instance *ci;
		struct coalition *nested_co;

		sx_xlock(&coalition_nest_lock);

		ci = fp->f_data;
		nested_co = mac_capability_instance_get_priv(ci);
		if (nested_co == NULL) {
			sx_xunlock(&coalition_nest_lock);
			uma_zfree(coalition_member_zone, cm);
			fdrop(fp, td);
			return (EBADF);
		}
		coalition_ref(nested_co);

		if (nested_co == co) {
			coalition_rel(nested_co);
			sx_xunlock(&coalition_nest_lock);
			uma_zfree(coalition_member_zone, cm);
			fdrop(fp, td);
			return (EINVAL);
		}

		error = coalition_check_cycle(nested_co, co,
		    COALITION_MAX_NESTING);
		if (error != 0) {
			coalition_rel(nested_co);
			sx_xunlock(&coalition_nest_lock);
			uma_zfree(coalition_member_zone, cm);
			fdrop(fp, td);
			SDT_PROBE3(mac_capability_coalition, , , deny,
			    "enlist-cycle", error, td->td_proc->p_pid);
			return (error);
		}

		/* Cycle check passed — now take co_sx for insertion */
		sx_xlock(&co->co_sx);
		if (co->co_flags & (COF_TERMINATING | COF_GRACE_ACTIVE)) {
			sx_xunlock(&co->co_sx);
			coalition_rel(nested_co);
			sx_xunlock(&coalition_nest_lock);
			uma_zfree(coalition_member_zone, cm);
			fdrop(fp, td);
			SDT_PROBE3(mac_capability_coalition, , , deny,
			    "enlist-shutdown", ESHUTDOWN,
			    td->td_proc->p_pid);
			return (ESHUTDOWN);
		}

		if (coalition_has_member(co, fp)) {
			sx_xunlock(&co->co_sx);
			coalition_rel(nested_co);
			sx_xunlock(&coalition_nest_lock);
			uma_zfree(coalition_member_zone, cm);
			fdrop(fp, td);
			SDT_PROBE3(mac_capability_coalition, , , deny,
			    "enlist-busy", EBUSY,
			    td->td_proc->p_pid);
			return (EBUSY);
		}

		sx_xlock(&nested_co->co_sx);
		if (nested_co->co_nesting_depth != 0) {
			sx_xunlock(&nested_co->co_sx);
			sx_xunlock(&co->co_sx);
			coalition_rel(nested_co);
			sx_xunlock(&coalition_nest_lock);
			uma_zfree(coalition_member_zone, cm);
			fdrop(fp, td);
			SDT_PROBE3(mac_capability_coalition, , , deny,
			    "enlist-busy", EBUSY,
			    td->td_proc->p_pid);
			return (EBUSY);
		}

		error = coalition_validate_redepth_locked(nested_co,
		    co->co_nesting_depth + 1);
		if (error != 0) {
			sx_xunlock(&nested_co->co_sx);
			sx_xunlock(&co->co_sx);
			coalition_rel(nested_co);
			sx_xunlock(&coalition_nest_lock);
			uma_zfree(coalition_member_zone, cm);
			fdrop(fp, td);
			return (error);
		}

		coalition_apply_redepth_locked(nested_co,
		    co->co_nesting_depth + 1);
		sx_xunlock(&nested_co->co_sx);

		cm->cm_nested_co = nested_co;
		/* ref transferred to cm_nested_co */
		sx_xunlock(&coalition_nest_lock);
	} else {
		/* Generic: mac_capability (non-nested), socket, shm, etc. */
		sx_xlock(&co->co_sx);
		if (co->co_flags & (COF_TERMINATING | COF_GRACE_ACTIVE)) {
			sx_xunlock(&co->co_sx);
			uma_zfree(coalition_member_zone, cm);
			fdrop(fp, td);
			SDT_PROBE3(mac_capability_coalition, , , deny,
			    "enlist-shutdown", ESHUTDOWN,
			    td->td_proc->p_pid);
			return (ESHUTDOWN);
		}

		if (coalition_has_member(co, fp)) {
			sx_xunlock(&co->co_sx);
			uma_zfree(coalition_member_zone, cm);
			fdrop(fp, td);
			SDT_PROBE3(mac_capability_coalition, , , deny,
			    "enlist-busy", EBUSY,
			    td->td_proc->p_pid);
			return (EBUSY);
		}
	}

	/* Detached completion references must not pin capability instances. */
	if (dtype == DTYPE_MAC_CAPABILITY) {
		struct coalition_dependency *cd;

		cd = malloc(sizeof(*cd), M_COALITION, M_WAITOK | M_ZERO);
		cd->cd_parent = co;
		coalition_ref(co);
		if (cm->cm_nested_co != NULL) {
			cd->cd_child = cm->cm_nested_co;
			coalition_ref(cd->cd_child);
			co->co_pending_nested++;
		} else {
			cd->cd_callback = mac_capability_callback_state_get(fp->f_data);
			co->co_pending_caps++;
		}
		TASK_INIT(&cd->cd_task, 0, coalition_dependency_task, cd);
		cm->cm_dependency = cd;
	}

	/* Common member setup */
	cm->cm_fp = fp;
	cm->cm_coalition = co;
	TAILQ_INSERT_TAIL(&co->co_members, cm, cm_link);

	if (dtype == DTYPE_JAILDESC) {
		struct prison *pr = cm->cm_data;

		/*
		 * cm_data owns the prison_hold() taken during enlist and must
		 * keep that reference until member teardown.
		 */
		coalition_jail_set_member(pr, cm);
	}

	atomic_add_int(&co->co_member_count, 1);
	atomic_add_int(&coalition_total_members, 1);
	coalition_ref(co);
	coalition_notify_event(co, COALITION_NOTE_MEMBER_ADDED);
	sx_xunlock(&co->co_sx);

	SDT_PROBE2(mac_capability_coalition, , , enlist, dtype, 0);
	return (0);
}

/* ----------------------------------------------------------------
 * Self-join (process joins coalition without procdesc)
 * ---------------------------------------------------------------- */

static int
coalition_join(struct coalition *co, struct thread *td)
{
	struct coalition_member *cm;
	struct proc *p;
	int error;

	error = coalition_check_limits();
	if (error != 0) {
		SDT_PROBE3(mac_capability_coalition, , , deny, (uintptr_t)"join-limit",
		    ENOMEM, td->td_proc->p_pid);
		return (error);
	}

	p = td->td_proc;
	cm = uma_zalloc(coalition_member_zone, M_WAITOK | M_ZERO);

	/*
	 * Lock order: co_sx → hash_lock.
	 */
	sx_xlock(&co->co_sx);
	if (co->co_flags & (COF_TERMINATING | COF_GRACE_ACTIVE)) {
		sx_xunlock(&co->co_sx);
		uma_zfree(coalition_member_zone, cm);
		SDT_PROBE3(mac_capability_coalition, , , deny,
		    "join-shutdown", ESHUTDOWN, p->p_pid);
		return (ESHUTDOWN);
	}

	rw_wlock(&coalition_proc_hash_lock);
	if (coalition_proc_hash_lookup(p) != NULL) {
		rw_wunlock(&coalition_proc_hash_lock);
		sx_xunlock(&co->co_sx);
		uma_zfree(coalition_member_zone, cm);
		SDT_PROBE3(mac_capability_coalition, , , deny,
		    "join-busy", EBUSY, p->p_pid);
		return (EBUSY);
	}

	cm->cm_data = p;
	cm->cm_fp = NULL;
	cm->cm_coalition = co;
	cm->cm_dtype = DTYPE_PROCDESC;

	coalition_proc_hash_insert(cm, p);
	rw_wunlock(&coalition_proc_hash_lock);
	TAILQ_INSERT_TAIL(&co->co_members, cm, cm_link);

	atomic_add_int(&co->co_member_count, 1);
	atomic_add_int(&coalition_total_members, 1);
	coalition_ref(co);
	coalition_notify_event(co, COALITION_NOTE_MEMBER_ADDED);

	sx_xunlock(&co->co_sx);

	SDT_PROBE2(mac_capability_coalition, , , join, p->p_pid, 0);
	return (0);
}

/*
 * A session handoff holds a capability to its new coalition. Move an inherited
 * membership atomically; failure must not leave the process outside its old
 * resource group. Explicit procdesc enlistment remains pinned.
 */
static int
coalition_join_rehome(struct coalition *co, struct thread *td)
{
	struct coalition_member *cm;
	struct coalition *old, *first, *second;
	struct proc *p = td->td_proc;
	int error = 0;
	bool moved = false;

	rw_rlock(&coalition_proc_hash_lock);
	cm = coalition_proc_hash_lookup(p);
	if (cm == NULL) {
		rw_runlock(&coalition_proc_hash_lock);
		return (coalition_join(co, td));
	}
	old = cm->cm_coalition;
	if (old == co) {
		rw_runlock(&coalition_proc_hash_lock);
		return (0);
	}
	if (cm->cm_fp != NULL) {
		rw_runlock(&coalition_proc_hash_lock);
		return (EBUSY);
	}
	coalition_ref(old);
	rw_runlock(&coalition_proc_hash_lock);

	/* Coalition locks permit duplicates; order distinct objects by address. */
	first = (uintptr_t)old < (uintptr_t)co ? old : co;
	second = first == old ? co : old;
	sx_xlock(&first->co_sx);
	sx_xlock(&second->co_sx);
	rw_wlock(&coalition_proc_hash_lock);
	cm = coalition_proc_hash_lookup(p);
	if (cm == NULL || cm->cm_coalition != old)
		error = EAGAIN;
	else if (cm->cm_fp != NULL)
		error = EBUSY;
	else if ((old->co_flags | co->co_flags) &
	    (COF_CLOSING | COF_TERMINATING | COF_GRACE_ACTIVE))
		error = ESHUTDOWN;
	else {
		TAILQ_REMOVE(&old->co_members, cm, cm_link);
		if ((old->co_flags & COF_HAS_LEADER) != 0 && old->co_leader == cm) {
			old->co_leader = NULL;
			old->co_flags &= ~COF_HAS_LEADER;
		}
		coalition_ref(co);
		cm->cm_coalition = co;
		TAILQ_INSERT_TAIL(&co->co_members, cm, cm_link);
		atomic_subtract_int(&old->co_member_count, 1);
		atomic_add_int(&co->co_member_count, 1);
		moved = true;
	}
	rw_wunlock(&coalition_proc_hash_lock);
	if (moved) {
		coalition_notify_event(old, COALITION_NOTE_MEMBER_REMOVED);
		coalition_notify_event(co, COALITION_NOTE_MEMBER_ADDED);
	}
	sx_xunlock(&second->co_sx);
	sx_xunlock(&first->co_sx);
	if (moved)
		coalition_rel(old); /* Transferred the membership reference. */
	coalition_rel(old); /* Lookup reference. */
	return (error);
}

/* ----------------------------------------------------------------
 * Termination
 * ---------------------------------------------------------------- */

static void
coalition_signal_processes_locked(struct coalition *co, int sig)
{
	struct coalition_member *cm;

	sx_assert(&co->co_sx, SA_XLOCKED);

	if (sig == 0)
		return;
	TAILQ_FOREACH(cm, &co->co_members, cm_link) {
		struct proc *p;

		if (cm->cm_dtype != DTYPE_PROCDESC)
			continue;

		if (cm->cm_fp != NULL) {
			struct procdesc *pd = cm->cm_fp->f_data;

			sx_slock(&proctree_lock);
			p = pd->pd_proc;
			if (p != NULL) {
				PROC_LOCK(p);
				sx_sunlock(&proctree_lock);
				kern_psignal(p, sig);
				PROC_UNLOCK(p);
			} else {
				sx_sunlock(&proctree_lock);
			}
		} else if (cm->cm_data != NULL) {
			p = (struct proc *)atomic_load_acq_ptr(
			    (uintptr_t *)&cm->cm_data);
			if (p != NULL) {
				PROC_LOCK(p);
				kern_psignal(p, sig);
				PROC_UNLOCK(p);
			}
		}
	}
}

static u_int
coalition_count_process_members_locked(struct coalition *co)
{
	struct coalition_member *cm;
	u_int count;

	sx_assert(&co->co_sx, SA_XLOCKED);

	count = 0;
	TAILQ_FOREACH(cm, &co->co_members, cm_link) {
		if (cm->cm_dtype == DTYPE_PROCDESC)
			count++;
	}
	return (count);
}

static void
coalition_cleanup_status_locked(struct coalition *co,
    struct coalition_cleanup_reply *reply)
{

	sx_assert(&co->co_sx, SA_XLOCKED);
	memset(reply, 0, sizeof(*reply));
	reply->cleanup_error = co->co_termination_error;
	reply->flags = co->co_cleanup_released ? COALITION_CLEANUP_F_RELEASED : 0;
	reply->processes = coalition_count_process_members_locked(co);
	reply->forks = atomic_load_acq_int(&co->co_pending_forks);
	reply->jails = co->co_pending_jails;
	reply->nested = co->co_pending_nested;
	reply->capabilities = co->co_pending_caps;
	reply->external = co->co_pending_external;
	if (!(co->co_flags & (COF_TERMINATING | COF_CLOSING)))
		reply->phase = COALITION_CLEANUP_ACTIVE;
	else if (reply->processes != 0 || reply->forks != 0 ||
	    reply->jails != 0 || reply->nested != 0 ||
	    reply->capabilities != 0 || reply->external != 0)
		reply->phase = COALITION_CLEANUP_DRAINING;
	else if (reply->cleanup_error != 0)
		reply->phase = COALITION_CLEANUP_FAILED;
	else if (reply->flags & COALITION_CLEANUP_F_RELEASED)
		reply->phase = COALITION_CLEANUP_RELEASED;
	else
		reply->phase = COALITION_CLEANUP_COMPLETE;
	SDT_PROBE3(mac_capability_coalition, , , cleanup__status, co,
	    reply->phase, reply->cleanup_error);
}

/* co_sx stabilizes waiter instances against their revoke callback. */
static void
coalition_notify_cleanup_locked(struct coalition *co)
{
	struct coalition_cleanup_reply state;
	struct coalition_waiter *cw;
	struct coalition_dependency *cd;

	sx_assert(&co->co_sx, SA_XLOCKED);
	/* A parent waiting on our cleanup re-checks it in its dependency task. */
	LIST_FOREACH(cd, &co->co_dependents, cd_child_link)
		taskqueue_enqueue(taskqueue_thread, &cd->cd_task);
	if (LIST_EMPTY(&co->co_waiters))
		return;
	coalition_cleanup_status_locked(co, &state);
	if (state.phase == COALITION_CLEANUP_ACTIVE ||
	    state.phase == COALITION_CLEANUP_DRAINING)
		return;
	LIST_FOREACH(cw, &co->co_waiters, cw_link) {
		if (!cw->cw_notified && mac_capability_notify(cw->cw_instance,
		    &state, sizeof(state), NULL, NULL, 0) == 0) {
			cw->cw_notified = true;
			SDT_PROBE3(mac_capability_coalition, , , waiter__notify,
			    co, cw->cw_instance, state.phase);
		}
	}
}

static int
coalition_wait_connect(struct ucred *cred __unused, void *arg __unused,
    uint64_t *badge __unused)
{
	return (EACCES);
}

static int
coalition_wait_call(struct mac_capability_instance *s,
    const void *req, size_t reqlen, struct file **fds __unused,
    struct filecaps *fcaps __unused, int nfds, void *reply, size_t *replylenp,
    struct file **reply_fds __unused, int *reply_nfdsp, void *arg __unused)
{
	struct coalition_waiter *cw = mac_capability_instance_get_priv(s);
	const struct coalition_req_hdr *hdr = req;

	*reply_nfdsp = 0;
	if (cw == NULL)
		return (EBADF);
	if (reqlen != sizeof(*hdr) || nfds != 0)
		return (EINVAL);
	if (hdr->op != COALITION_OP_CLEANUP_STATUS)
		return (EOPNOTSUPP);
	if (*replylenp < sizeof(struct coalition_cleanup_reply)) {
		*replylenp = sizeof(struct coalition_cleanup_reply);
		return (EMSGSIZE);
	}
	sx_xlock(&cw->cw_co->co_sx);
	coalition_cleanup_status_locked(cw->cw_co, reply);
	sx_xunlock(&cw->cw_co->co_sx);
	*replylenp = sizeof(struct coalition_cleanup_reply);
	return (0);
}

static void
coalition_wait_revoke(struct mac_capability_instance *s,
    uint64_t badge __unused, enum mac_capability_revoke_reason reason __unused,
    void *arg __unused)
{
	struct coalition_waiter *cw = mac_capability_instance_get_priv(s);
	struct coalition *co;

	if (cw == NULL)
		return;
	co = cw->cw_co;
	sx_xlock(&co->co_sx);
	SDT_PROBE2(mac_capability_coalition, , , waiter__revoke, co, s);
	LIST_REMOVE(cw, cw_link);
	sx_xunlock(&co->co_sx);
	mac_capability_instance_set_priv(s, NULL);
	free(cw, M_COALITION);
	coalition_rel(co);
}

static const struct mac_capability_ops coalition_wait_ops = {
	.co_connect = coalition_wait_connect,
	.co_call = coalition_wait_call,
	.co_revoke = coalition_wait_revoke,
};

static int
coalition_wait_create(struct coalition *co, struct file **fpp)
{
	struct coalition_waiter *cw;
	struct file *fp;
	int error;

	cw = malloc(sizeof(*cw), M_COALITION, M_WAITOK | M_ZERO);
	error = mac_capability_mint_fp(coalition_wait_svc, 0, &fp);
	if (error != 0) {
		free(cw, M_COALITION);
		return (error);
	}
	cw->cw_co = co;
	cw->cw_instance = fp->f_data;
	coalition_ref(co);
	mac_capability_instance_set_priv(cw->cw_instance, cw);
	sx_xlock(&co->co_sx);
	LIST_INSERT_HEAD(&co->co_waiters, cw, cw_link);
	SDT_PROBE2(mac_capability_coalition, , , waiter__create, co,
	    cw->cw_instance);
	coalition_notify_cleanup_locked(co);
	sx_xunlock(&co->co_sx);
	*fpp = fp;
	return (0);
}

static u_int
coalition_count_live_procs_locked(struct coalition *co)
{
	struct coalition_member *cm;
	u_int count = 0;

	sx_assert(&co->co_sx, SA_XLOCKED);

	TAILQ_FOREACH(cm, &co->co_members, cm_link) {
		struct proc *p;

		if (cm->cm_dtype != DTYPE_PROCDESC)
			continue;

		if (cm->cm_fp != NULL) {
			struct procdesc *pd = cm->cm_fp->f_data;

			sx_slock(&proctree_lock);
			p = pd->pd_proc;
			if (p != NULL) {
				PROC_LOCK(p);
				if ((p->p_flag & P_WEXIT) == 0)
					count++;
				PROC_UNLOCK(p);
			}
			sx_sunlock(&proctree_lock);
		} else if (cm->cm_data != NULL) {
			p = (struct proc *)atomic_load_acq_ptr(
			    (uintptr_t *)&cm->cm_data);
			if (p != NULL) {
				PROC_LOCK(p);
				if ((p->p_flag & P_WEXIT) == 0)
					count++;
				PROC_UNLOCK(p);
			}
		}
	}
	return (count);
}

/* Transfer ownership to the task before membership can be removed. */
static void
coalition_start_dependencies_locked(struct coalition *co)
{
	struct coalition_member *cm;
	struct coalition_dependency *cd;

	sx_assert(&co->co_sx, SA_XLOCKED);
	TAILQ_FOREACH(cm, &co->co_members, cm_link) {
		cd = cm->cm_dependency;
		if (cd == NULL)
			continue;
		cm->cm_dependency = NULL;
		taskqueue_enqueue(taskqueue_thread, &cd->cd_task);
	}
}

static void
coalition_collect_external_members_locked(struct coalition *co,
    struct file ***jail_fpsp, int *jail_countp,
    struct mac_capability_instance ***mac_capability_cisp, int *mac_capability_countp)
{
	struct coalition_member *cm;
	struct file **jail_fps;
	struct mac_capability_instance **mac_capability_cis;
	int jail_count, mac_capability_count, i;

	sx_assert(&co->co_sx, SA_XLOCKED);

	co->co_pending_external++;
	coalition_start_dependencies_locked(co);

	jail_count = 0;
	mac_capability_count = 0;
	TAILQ_FOREACH(cm, &co->co_members, cm_link) {
		if (cm->cm_dtype == DTYPE_JAILDESC && cm->cm_fp != NULL)
			jail_count++;
		else if (cm->cm_dtype == DTYPE_MAC_CAPABILITY && cm->cm_fp != NULL)
			mac_capability_count++;
	}

	jail_fps = NULL;
	if (jail_count > 0) {
		jail_fps = malloc(jail_count * sizeof(struct file *),
		    M_COALITION, M_WAITOK);
		i = 0;
		TAILQ_FOREACH(cm, &co->co_members, cm_link) {
			if (cm->cm_dtype == DTYPE_JAILDESC &&
			    cm->cm_fp != NULL && i < jail_count) {
				if (fhold(cm->cm_fp))
					jail_fps[i++] = cm->cm_fp;
			}
		}
		jail_count = i;
	}

	mac_capability_cis = NULL;
	if (mac_capability_count > 0) {
		mac_capability_cis = malloc(
		    mac_capability_count * sizeof(struct mac_capability_instance *),
		    M_COALITION, M_WAITOK);
		i = 0;
		TAILQ_FOREACH(cm, &co->co_members, cm_link) {
			if (cm->cm_dtype == DTYPE_MAC_CAPABILITY &&
			    cm->cm_fp != NULL && i < mac_capability_count) {
				struct mac_capability_instance *ci;

				ci = cm->cm_fp->f_data;
				if (ci != NULL) {
					mac_capability_instance_hold(ci);
					mac_capability_cis[i++] = ci;
				}
			}
		}
		mac_capability_count = i;
	}

	*jail_fpsp = jail_fps;
	*jail_countp = jail_count;
	*mac_capability_cisp = mac_capability_cis;
	*mac_capability_countp = mac_capability_count;
}

/* Cleanup remains best-effort, but the first failure is never success. */
static void
coalition_record_error_locked(struct coalition *co, int error)
{

	sx_assert(&co->co_sx, SA_XLOCKED);
	if (error != 0 && co->co_termination_error == 0)
		co->co_termination_error = error;
}

static int
coalition_termination_error(struct coalition *co)
{
	int error;

	sx_slock(&co->co_sx);
	error = co->co_termination_error;
	sx_sunlock(&co->co_sx);
	return (error);
}

static void
coalition_record_error(struct coalition *co, int error)
{

	if (error == 0)
		return;
	sx_xlock(&co->co_sx);
	coalition_record_error_locked(co, error);
	sx_xunlock(&co->co_sx);
}

/* Never hold parent and child locks together or wait on a worker thread. */
static void
coalition_dependency_task(void *arg, int pending __unused)
{
	struct coalition_dependency *cd = arg;
	struct coalition *child = cd->cd_child;
	struct coalition *parent = cd->cd_parent;
	struct coalition_cleanup_reply state;
	bool done, released = false;
	int error;

	/*
	 * Not done: watch for the event that can make it done, and return.
	 * The child's cleanup transitions enqueue this task
	 * (coalition_notify_cleanup_locked()); a capability member's callback
	 * completion does through cd_watch.  Each watch is registered under
	 * the same lock (or atomically with the same check) as the test, so a
	 * transition in between is not missed.
	 */
	if (child != NULL) {
		sx_xlock(&child->co_sx);
		coalition_cleanup_status_locked(child, &state);
		done = state.phase != COALITION_CLEANUP_ACTIVE &&
		    state.phase != COALITION_CLEANUP_DRAINING;
		error = state.cleanup_error;
		released = (state.flags & COALITION_CLEANUP_F_RELEASED) != 0;
		if (!done && !cd->cd_watching) {
			LIST_INSERT_HEAD(&child->co_dependents, cd,
			    cd_child_link);
			cd->cd_watching = true;
		} else if (done && cd->cd_watching) {
			LIST_REMOVE(cd, cd_child_link);
			cd->cd_watching = false;
		}
		sx_xunlock(&child->co_sx);
	} else {
		/*
		 * The first run only arms the watch, which enqueues this task
		 * exactly once: at once if the callback has already returned,
		 * otherwise from mac_capability_revoke_done_locked().  So the
		 * second run is the completion, and nothing enqueues it again.
		 */
		if (!cd->cd_watching) {
			cd->cd_watching = true;
			mac_capability_callback_state_watch(cd->cd_callback,
			    &cd->cd_watch, &cd->cd_task);
			return;
		}
		KASSERT(mac_capability_callback_state_done(cd->cd_callback),
		    ("capability dependency woken before its callback returned"));
		done = true;
		error = 0;
	}
	if (!done)
		return;
	/*
	 * Off the child's list now, so nothing enqueues this task again; drop
	 * a run a cleanup transition queued before the removal.
	 */
	(void)taskqueue_cancel(taskqueue_thread, &cd->cd_task, NULL);
	sx_xlock(&parent->co_sx);
	coalition_record_error_locked(parent, error);
	parent->co_cleanup_released |= released;
	if (child != NULL) {
		KASSERT(parent->co_pending_nested != 0, ("nested cleanup underflow"));
		parent->co_pending_nested--;
	} else {
		KASSERT(parent->co_pending_caps != 0, ("capability cleanup underflow"));
		parent->co_pending_caps--;
	}
	coalition_notify_cleanup_locked(parent);
	sx_xunlock(&parent->co_sx);
	if (child != NULL)
		coalition_rel(child);
	else
		mac_capability_callback_state_rele(cd->cd_callback);
	coalition_rel(parent);
	free(cd, M_COALITION);
}

static void
coalition_terminate_external_members(struct coalition *co, struct thread *td, struct file **jail_fps,
    int jail_count, struct mac_capability_instance **mac_capability_cis, int mac_capability_count)
{
	struct coalition *nested;
	int error, i;

	for (i = 0; i < mac_capability_count; i++) {
		/* Pin nested state across revoke, which clears instance private data. */
		nested = NULL;
		sx_xlock(&coalition_nest_lock);
		if (mac_capability_cis[i]->ci_service == coalition_svc) {
			nested = mac_capability_instance_get_priv(mac_capability_cis[i]);
			if (nested != NULL)
				coalition_ref(nested);
		}
		sx_xunlock(&coalition_nest_lock);
		/* Revocation may defer co_revoke while other holders remain. */
		if (nested != NULL) {
			error = coalition_terminate(nested);
			if (error != ESHUTDOWN)
				coalition_record_error(co, error);
		}
		mac_capability_instance_revoke(mac_capability_cis[i]);
		if (nested != NULL) {
			coalition_record_error(co, coalition_termination_error(nested));
			coalition_rel(nested);
		}
		mac_capability_instance_rele(mac_capability_cis[i]);
	}
	if (mac_capability_cis != NULL)
		free(mac_capability_cis, M_COALITION);

	for (i = 0; i < jail_count; i++) {
		error = coalition_jail_terminate(jail_fps[i]);
		if (error != ENOENT)
			coalition_record_error(co, error);
		fdrop(jail_fps[i], td);
	}
	if (jail_fps != NULL)
		free(jail_fps, M_COALITION);
	sx_xlock(&co->co_sx);
	KASSERT(co->co_pending_external != 0, ("external cleanup underflow"));
	co->co_pending_external--;
	coalition_notify_cleanup_locked(co);
	sx_xunlock(&co->co_sx);
}

/*
 * Must be called with co_sx held.
 * sig_override: if nonzero, use this signal instead of co_signal.
 * Used by graceful/deadline escalation to force SIGKILL.
 */
static void
coalition_terminate_members_locked(struct coalition *co, struct thread *td,
    bool skip_self, int sig_override)
{
	struct coalition_member *cm;
	struct proc *self;

	sx_assert(&co->co_sx, SA_XLOCKED);

	if (co->co_flags & COF_TERMINATING)
		return;
	co->co_flags |= COF_TERMINATING;
	coalition_notify_event(co, COALITION_NOTE_TERMINATING);
	wakeup(&co->co_live);

	/* Clean up leader tracking */
	co->co_leader = NULL;
	co->co_flags &= ~COF_HAS_LEADER;
	co->co_manual_grace_count = 0;
	coalition_update_grace_flag_locked(co);

	self = (skip_self && td != NULL) ? td->td_proc : NULL;

	TAILQ_FOREACH(cm, &co->co_members, cm_link) {
		/*
		 * Skip mac_capability and jail members — both must be
		 * terminated outside the lock to avoid deadlock.
		 * mac_capability: co_revoke can re-enter coalition_close_internal.
		 * jails: OSD destructor needs co_sx.
		 */
		if (cm->cm_dtype == DTYPE_MAC_CAPABILITY)
			continue;
		if (cm->cm_dtype == DTYPE_JAILDESC)
			continue;

		/* Process members — use override or configured signal */
		if (cm->cm_dtype == DTYPE_PROCDESC) {
			struct proc *p;
			int sig = (sig_override != 0) ?
			    sig_override : co->co_signal;

			if (cm->cm_fp != NULL) {
				struct procdesc *pd = cm->cm_fp->f_data;

				sx_slock(&proctree_lock);
				p = pd->pd_proc;
				if (p != NULL) {
					PROC_LOCK(p);
					sx_sunlock(&proctree_lock);
					if (!(skip_self && p == self) && sig != 0)
						kern_psignal(p, sig);
					PROC_UNLOCK(p);
				} else {
					sx_sunlock(&proctree_lock);
				}
			} else if (cm->cm_data != NULL) {
				p = (struct proc *)atomic_load_acq_ptr(
				    (uintptr_t *)&cm->cm_data);
				if (skip_self && p == self)
					continue;
				if (p != NULL && sig != 0) {
					PROC_LOCK(p);
					kern_psignal(p, sig);
					PROC_UNLOCK(p);
				}
			}
			continue;
		}

		/* Sockets */
		if (cm->cm_dtype == DTYPE_SOCKET && cm->cm_fp != NULL) {
			struct socket *so = cm->cm_fp->f_data;

			int error = soshutdown(so, SHUT_RDWR);

			if (error != ENOTCONN)
				coalition_record_error_locked(co, error);
			continue;
		}

		/*
		 * SHM: truncate to zero, as ftruncate(2) on the enlisting
		 * descriptor would, so only if that descriptor was opened
		 * for writing.  shm_truncate() leaves the FWRITE test to its
		 * callers (kern_ftruncate()); a read-only member is left as
		 * it is.
		 */
		if (cm->cm_dtype == DTYPE_SHM && cm->cm_fp != NULL) {
			if ((cm->cm_fp->f_flag & FWRITE) != 0)
				coalition_record_error_locked(co,
				    fo_truncate(cm->cm_fp, 0, td->td_ucred,
				    td));
			continue;
		}
	}
}

static int
coalition_terminate(struct coalition *co)
{
	struct thread *td = curthread;
	struct file **jail_fps;
	struct mac_capability_instance **mac_capability_cis;
	int jail_count, mac_capability_count;

	sx_xlock(&co->co_sx);

	if (co->co_flags & COF_TERMINATING) {
		int error = co->co_termination_error;

		sx_xunlock(&co->co_sx);
		return (error != 0 ? error : ESHUTDOWN);
	}

	coalition_collect_external_members_locked(co, &jail_fps,
	    &jail_count, &mac_capability_cis, &mac_capability_count);

	/* Terminate processes, sockets, shm under lock */
	coalition_terminate_members_locked(co, td, false, 0);
	sx_xunlock(&co->co_sx);

	coalition_terminate_external_members(co, td, jail_fps, jail_count,
	    mac_capability_cis, mac_capability_count);

	SDT_PROBE2(mac_capability_coalition, , , terminate,
	    atomic_load_acq_int(&co->co_member_count), 0);
	return (coalition_termination_error(co));
}

static int
coalition_terminate_graceful(struct coalition *co, int sig, u_int timeout_ms)
{
	struct file **jail_fps;
	struct mac_capability_instance **mac_capability_cis;
	bool had_process_members;
	bool force_kill;
	int serror, jail_count, mac_capability_count;

	sbintime_t deadline;

	if (sig <= 0 || sig >= NSIG)
		return (EINVAL);
	if (timeout_ms > 60000)
		timeout_ms = 60000;

	sx_xlock(&co->co_sx);
	if (co->co_flags & COF_TERMINATING) {
		int error = co->co_termination_error;

		sx_xunlock(&co->co_sx);
		return (error != 0 ? error : ESHUTDOWN);
	}

	/* Freeze membership during grace period */
	co->co_manual_grace_count++;
	coalition_update_grace_flag_locked(co);
	had_process_members = (coalition_count_process_members_locked(co) != 0);

	coalition_signal_processes_locked(co, sig);
	SDT_PROBE3(mac_capability_coalition, , , graceful,
	    sig, timeout_ms, 0);

	/*
	 * Wait for the last live process member, or termination, until the
	 * caller's deadline: one absolute timer.  coalition_process_exit() and
	 * termination wake co_live with co_sx held, and sx_sleep drops co_sx
	 * atomically, so a member that exits between the count and the sleep
	 * is not missed.
	 */
	deadline = sbinuptime() + SBT_1MS * timeout_ms;
	for (;;) {
		if (coalition_count_live_procs_locked(co) == 0)
			break;
		serror = _sleep(&co->co_live, &co->co_sx.lock_object, 0,
		    "co_grace", deadline, 0, C_ABSOLUTE);
		/* Termination that began during the sleep wins over the deadline. */
		if (co->co_flags & COF_TERMINATING) {
			if (co->co_manual_grace_count > 0)
				co->co_manual_grace_count--;
			coalition_update_grace_flag_locked(co);
			sx_xunlock(&co->co_sx);
			return (coalition_termination_error(co));
		}
		if (serror == EWOULDBLOCK)
			break;
	}

	force_kill = (coalition_count_live_procs_locked(co) != 0);
	if (co->co_manual_grace_count > 0)
		co->co_manual_grace_count--;
	coalition_update_grace_flag_locked(co);

	if (force_kill || !had_process_members) {
		/*
		 * If processes are still alive after grace, escalate to
		 * SIGKILL.  If there were never any process members, degrade
		 * graceful termination into an immediate full termination for
		 * the remaining member types.
		 */
		coalition_collect_external_members_locked(co, &jail_fps,
		    &jail_count, &mac_capability_cis, &mac_capability_count);
		coalition_terminate_members_locked(co, curthread, false,
		    force_kill ? SIGKILL : 0);
		sx_xunlock(&co->co_sx);
		coalition_terminate_external_members(co, curthread, jail_fps,
		    jail_count, mac_capability_cis, mac_capability_count);
	} else {
		/*
		 * All processes exited during grace period —
		 * coalition stays alive for reuse.
		 */
		sx_xunlock(&co->co_sx);
	}
	return (coalition_termination_error(co));
}

static bool
coalition_deadline_disarm_locked(struct coalition *co)
{
	u_int pending;
	int error;

	sx_assert(&co->co_sx, SA_XLOCKED);

	if (!(co->co_flags & COF_DEADLINE_ACTIVE))
		return (false);

	co->co_flags &= ~(COF_DEADLINE_ACTIVE | COF_DEADLINE_GRACE);
	coalition_update_grace_flag_locked(co);

	if (callout_stop(&co->co_deadline_callout))
		coalition_rel(co);

	pending = 0;
	error = taskqueue_cancel(taskqueue_thread, &co->co_deadline_task,
	    &pending);
	if (pending != 0)
		coalition_rel(co);
	return (error == EBUSY);
}

static bool
coalition_watchdog_disarm_locked(struct coalition *co)
{
	u_int pending;
	int error;

	sx_assert(&co->co_sx, SA_XLOCKED);

	if (!(co->co_flags & COF_WATCHDOG_ACTIVE))
		return (false);

	co->co_flags &= ~COF_WATCHDOG_ACTIVE;

	if (callout_stop(&co->co_watchdog_callout))
		coalition_rel(co);

	pending = 0;
	error = taskqueue_cancel(taskqueue_thread, &co->co_watchdog_task,
	    &pending);
	if (pending != 0)
		coalition_rel(co);
	return (error == EBUSY);
}

/* ----------------------------------------------------------------
 * Deadline timer
 * ---------------------------------------------------------------- */

static void
coalition_deadline_task_fn(void *context, int pending __unused)
{
	struct coalition *co = context;
	struct file **jail_fps = NULL;
	struct mac_capability_instance **mac_capability_cis = NULL;
	struct thread *td = curthread;
	int jail_count = 0, mac_capability_count = 0;
	int sig_override;

	sx_xlock(&co->co_sx);

	/*
	 * close_internal is draining us: do NOT re-arm and do NOT drop the ref.
	 * Leave COF_DEADLINE_ACTIVE and the timer ref in place so close's single
	 * flag-check release balances the arm.  (Without COF_CLOSING we fall
	 * through to the early-return below, which drops the ref -- no leak.)
	 */
	if ((co->co_flags & COF_CLOSING) &&
	    (co->co_flags & COF_DEADLINE_ACTIVE)) {
		sx_xunlock(&co->co_sx);
		return;
	}

	if ((co->co_flags & COF_TERMINATING) ||
	    !(co->co_flags & COF_DEADLINE_ACTIVE)) {
		sx_xunlock(&co->co_sx);
		coalition_rel(co);
		return;
	}

	if (co->co_flags & COF_DEADLINE_GRACE) {
		/* Grace expired — escalate to SIGKILL */
		co->co_flags &= ~(COF_DEADLINE_ACTIVE | COF_DEADLINE_GRACE);
		SDT_PROBE2(mac_capability_coalition, , , deadline__expire,
		    (uintptr_t)"grace-escalate", SIGKILL);
		coalition_notify_event(co, COALITION_NOTE_DEADLINE_FIRED);
		coalition_collect_external_members_locked(co, &jail_fps,
		    &jail_count, &mac_capability_cis, &mac_capability_count);
		coalition_terminate_members_locked(co, td, false, SIGKILL);
		sx_xunlock(&co->co_sx);
		coalition_terminate_external_members(co, td, jail_fps, jail_count,
		    mac_capability_cis, mac_capability_count);
		coalition_rel(co);
		return;
	} else if (co->co_deadline_signal != 0 &&
	    co->co_deadline_grace_ms > 0) {
		coalition_signal_processes_locked(co, co->co_deadline_signal);
		coalition_notify_event(co,
		    COALITION_NOTE_DEADLINE_FIRED |
		    COALITION_NOTE_GRACE_STARTED);
		co->co_flags |= COF_DEADLINE_GRACE;
		SDT_PROBE2(mac_capability_coalition, , , deadline__expire,
		    (uintptr_t)"grace-start", co->co_deadline_signal);
		coalition_update_grace_flag_locked(co);
		coalition_ref(co);
		callout_reset(&co->co_deadline_callout,
		    coalition_timeout_ticks(co->co_deadline_grace_ms),
		    coalition_deadline_callout_fn, co);
	} else {
		co->co_flags &= ~COF_DEADLINE_ACTIVE;
		SDT_PROBE2(mac_capability_coalition, , , deadline__expire,
		    (uintptr_t)"immediate", co->co_deadline_signal != 0 ? co->co_deadline_signal : SIGKILL);
		coalition_notify_event(co, COALITION_NOTE_DEADLINE_FIRED);
		coalition_collect_external_members_locked(co, &jail_fps,
		    &jail_count, &mac_capability_cis, &mac_capability_count);
		sig_override = (co->co_deadline_signal != 0) ?
		    co->co_deadline_signal : SIGKILL;
		coalition_terminate_members_locked(co, td, false, sig_override);
		sx_xunlock(&co->co_sx);
		coalition_terminate_external_members(co, td, jail_fps, jail_count,
		    mac_capability_cis, mac_capability_count);
		coalition_rel(co);
		return;
	}

	sx_xunlock(&co->co_sx);
	coalition_rel(co);
}

static void
coalition_deadline_callout_fn(void *arg)
{
	struct coalition *co = arg;

	taskqueue_enqueue(taskqueue_thread, &co->co_deadline_task);
}

/* ----------------------------------------------------------------
 * Watchdog timer
 * ---------------------------------------------------------------- */

static void
coalition_watchdog_task_fn(void *context, int pending __unused)
{
	struct coalition *co = context;
	struct file **jail_fps = NULL;
	struct mac_capability_instance **mac_capability_cis = NULL;
	int jail_count = 0, mac_capability_count = 0;

	sx_xlock(&co->co_sx);

	if ((co->co_flags & COF_TERMINATING) ||
	    !(co->co_flags & COF_WATCHDOG_ACTIVE)) {
		sx_xunlock(&co->co_sx);
		coalition_rel(co);
		return;
	}

	co->co_flags &= ~COF_WATCHDOG_ACTIVE;
	co->co_watchdog_fired_seq = co->co_watchdog_seq;
	co->co_watchdog_fired = sbinuptime();
	SDT_PROBE1(mac_capability_coalition, , , watchdog__expire, SIGKILL);
	coalition_notify_event(co, COALITION_NOTE_WATCHDOG_FIRED);
	coalition_collect_external_members_locked(co, &jail_fps,
	    &jail_count, &mac_capability_cis, &mac_capability_count);
	coalition_terminate_members_locked(co, curthread, false, SIGKILL);
	sx_xunlock(&co->co_sx);
	coalition_terminate_external_members(co, curthread, jail_fps, jail_count,
	    mac_capability_cis, mac_capability_count);
	coalition_rel(co);
}

static void
coalition_watchdog_callout_fn(void *arg)
{
	struct coalition *co = arg;

	taskqueue_enqueue(taskqueue_thread, &co->co_watchdog_task);
}

/*
 * Arm the watchdog for co_watchdog_timeout_ms from now, at an absolute
 * uptime, so the deadline reported by WATCHDOG_STAT is exactly the time the
 * callout was set for.  The caller holds co_sx exclusively and has set
 * COF_WATCHDOG_ACTIVE; the callout takes a coalition reference.
 */
static void
coalition_watchdog_arm_locked(struct coalition *co)
{

	sx_assert(&co->co_sx, SA_XLOCKED);
	co->co_watchdog_seq++;
	co->co_watchdog_armed = sbinuptime();
	co->co_watchdog_deadline = co->co_watchdog_armed +
	    co->co_watchdog_timeout_ms * SBT_1MS;
	coalition_ref(co);
	callout_reset_sbt(&co->co_watchdog_callout, co->co_watchdog_deadline,
	    0, coalition_watchdog_callout_fn, co, C_ABSOLUTE);
}

/* ----------------------------------------------------------------
 * Mac_capability leader monitor
 * ---------------------------------------------------------------- */

/* Death watch on the leader instance: runs with its ci_mtx held. */
static void
coalition_leader_died(void *arg)
{
	struct coalition *co = arg;

	atomic_store_rel_int(&co->co_leader_task_queued, 1);
	taskqueue_enqueue(taskqueue_thread, &co->co_leader_task);
}

/*
 * Arm the death watch on the current mac_capability leader.  If the
 * instance is already dead, enqueue the task, which will see it.
 *
 * The watched instance stays allocated while the watch is armed without a
 * reference of our own: it is a mac_capability member, whose file the
 * member entry holds until coalition_close_internal() drops it, and close
 * disarms the watch first; every other way the leader changes stops the
 * monitor (disarming) first.
 */
static void
coalition_leader_watch_locked(struct coalition *co)
{
	struct mac_capability_instance *ci;

	sx_assert(&co->co_sx, SA_XLOCKED);
	KASSERT(co->co_leader_watch_ci == NULL, ("leader watch armed twice"));
	KASSERT(!(co->co_flags & COF_CLOSING), ("leader watch armed in close"));
	ci = co->co_leader != NULL && co->co_leader->cm_fp != NULL ?
	    co->co_leader->cm_fp->f_data : NULL;
	co->co_leader_watch.dw_fn = coalition_leader_died;
	co->co_leader_watch.dw_arg = co;
	if (ci != NULL &&
	    mac_capability_instance_watch_death(ci, &co->co_leader_watch)) {
		co->co_leader_watch_ci = ci;
		return;
	}
	atomic_store_rel_int(&co->co_leader_task_queued, 1);
	taskqueue_enqueue(taskqueue_thread, &co->co_leader_task);
}

/* Disarm the watch.  Returns true if it was still armed (had not fired). */
static bool
coalition_leader_unwatch_locked(struct coalition *co)
{
	struct mac_capability_instance *ci;

	sx_assert(&co->co_sx, SA_XLOCKED);
	ci = co->co_leader_watch_ci;
	co->co_leader_watch_ci = NULL;
	return (ci != NULL &&
	    mac_capability_instance_unwatch_death(ci, &co->co_leader_watch));
}

/*
 * Taskqueue handler, enqueued by the death watch on the mac_capability
 * leader instance (or when the watch could not be armed because the
 * instance was already dead).  If the leader is dead, terminate the
 * coalition; otherwise (a watch on a leader since replaced) watch again.
 */
static void
coalition_leader_task_fn(void *context, int pending __unused)
{
	struct coalition *co = context;
	struct coalition_member *leader;
	struct mac_capability_instance *ci;
	bool dead = false;
	bool disarmed __diagused;

	sx_xlock(&co->co_sx);
	atomic_store_rel_int(&co->co_leader_task_queued, 0);
	/*
	 * The monitor was stopped while this run was starting: the watch, if
	 * armed, belongs to a newer monitor.  Release the stopped monitor's
	 * reference and let a waiting start proceed.
	 */
	if (co->co_leader_stopping) {
		co->co_leader_stopping = false;
		wakeup(&co->co_leader_stopping);
		sx_xunlock(&co->co_sx);
		coalition_rel(co);	/* the stopped monitor's ref */
		return;
	}
	/* The watch fired, or was never armed. */
	disarmed = coalition_leader_unwatch_locked(co);
	KASSERT(!disarmed, ("leader task ran with its watch armed"));

	/*
	 * close_internal is draining us: keep COF_LEADER_MONITOR and the monitor
	 * ref in place (do not re-arm, do not drop) so close's flag-check release
	 * is the single finalizer -- same rule as the deadline task.
	 */
	if ((co->co_flags & COF_CLOSING) &&
	    (co->co_flags & COF_LEADER_MONITOR)) {
		sx_xunlock(&co->co_sx);
		return;
	}

	/* Bail if terminating or monitor was stopped */
	if ((co->co_flags & COF_TERMINATING) ||
	    !(co->co_flags & COF_LEADER_MONITOR)) {
		co->co_flags &= ~COF_LEADER_MONITOR;
		sx_xunlock(&co->co_sx);
		coalition_rel(co);	/* monitor's ref */
		return;
	}

	leader = co->co_leader;
	if (leader == NULL || leader->cm_dtype != DTYPE_MAC_CAPABILITY ||
	    leader->cm_fp == NULL) {
		co->co_flags &= ~COF_LEADER_MONITOR;
		sx_xunlock(&co->co_sx);
		coalition_rel(co);
		return;
	}

	ci = leader->cm_fp->f_data;
	if (ci != NULL) {
		mtx_lock(&ci->ci_mtx);
		if (ci->ci_flags & (MAC_CAPABILITY_SF_CLOSED | MAC_CAPABILITY_SF_REVOKED))
			dead = true;
		mtx_unlock(&ci->ci_mtx);
	}

	if (dead) {
		co->co_leader = NULL;
		co->co_flags &= ~(COF_HAS_LEADER | COF_LEADER_MONITOR);
		coalition_notify_event(co, COALITION_NOTE_LEADER_DIED);
		sx_xunlock(&co->co_sx);

		SDT_PROBE1(mac_capability_coalition, , , leader__exit, 0);
		coalition_terminate(co);
		coalition_rel(co);	/* monitor's ref */
	} else {
		/* A watch on a leader since replaced fired: watch the current one. */
		coalition_leader_watch_locked(co);
		sx_xunlock(&co->co_sx);
	}
}

/*
 * Start or restart the mac_capability leader monitor.
 * Exactly one coalition reference is held while the monitor
 * is active (tracked by COF_LEADER_MONITOR flag): it belongs to the armed
 * death watch, or to the leader task once the watch has fired.
 * Caller must hold co_sx.
 */
static void
coalition_leader_monitor_start_locked(struct coalition *co)
{

	sx_assert(&co->co_sx, SA_XLOCKED);
	/*
	 * A stopped monitor's running task must finish first (it owns a ref).
	 * The sleep drops co_sx.  Termination meanwhile is still handled:
	 * it clears co_leader, so the watch below finds no leader, queues the
	 * task and the task bails.  The coalition cannot start closing here:
	 * the caller is an operation in flight, which keeps the control file
	 * open, and co_revoke waits for in-flight operations, so it is not
	 * COF_CLOSING after the sleep either (watch_locked asserts that).
	 */
	while (co->co_leader_stopping)
		sx_sleep(&co->co_leader_stopping, &co->co_sx, 0, "coleadr", 0);
	if (!(co->co_flags & COF_LEADER_MONITOR)) {
		co->co_flags |= COF_LEADER_MONITOR;
		coalition_ref(co);
	}
	coalition_leader_watch_locked(co);
}

/*
 * Stop the monitor.  Clears the flag; the running task will
 * see the flag clear and release the ref.  If the watch is still armed,
 * or the task merely queued, disarm or cancel it and release the ref here.
 * Returns true when the task is running: the caller must drain it before
 * it starts a new monitor.  Caller must hold co_sx.
 */
static bool
coalition_leader_monitor_stop_locked(struct coalition *co)
{
	u_int pending;
	int error;

	sx_assert(&co->co_sx, SA_XLOCKED);
	if (!(co->co_flags & COF_LEADER_MONITOR))
		return (false);
	co->co_flags &= ~COF_LEADER_MONITOR;
	if (coalition_leader_unwatch_locked(co))
		coalition_rel(co);
	pending = 0;
	error = taskqueue_cancel(taskqueue_thread, &co->co_leader_task,
	    &pending);
	if (pending != 0) {
		atomic_store_rel_int(&co->co_leader_task_queued, 0);
		coalition_rel(co);
	}
	/*
	 * A run that is executing but has not yet taken co_sx owns the
	 * monitor reference (the watch fired): it must release it and not
	 * touch a newer monitor's watch.  A run already past co_sx owns
	 * nothing (it re-armed, and the unwatch above handled that).
	 */
	if (error == EBUSY &&
	    atomic_load_acq_int(&co->co_leader_task_queued) != 0)
		co->co_leader_stopping = true;
	return (error == EBUSY);
}

/* ----------------------------------------------------------------
 * Process exit / fork eventhandlers
 * ---------------------------------------------------------------- */

/* Preserve prompt leader-death termination while retaining exit membership. */
static void
coalition_process_exit(void *arg __unused, struct proc *p)
{
	struct coalition_member *cm;
	struct coalition *co;
	bool was_leader = false;

	rw_rlock(&coalition_proc_hash_lock);
	cm = coalition_proc_hash_lookup(p);
	if (cm == NULL) {
		rw_runlock(&coalition_proc_hash_lock);
		return;
	}
	co = cm->cm_coalition;
	coalition_ref(co);
	rw_runlock(&coalition_proc_hash_lock);
	/* Re-find under co_sx; close may have freed the hash entry. */
	sx_xlock(&co->co_sx);
	/* p has P_WEXIT set: a graceful wait counts one live member fewer. */
	wakeup(&co->co_live);
	TAILQ_FOREACH(cm, &co->co_members, cm_link) {
		if (cm->cm_data == p) {
			if ((co->co_flags & COF_HAS_LEADER) && co->co_leader == cm) {
				was_leader = true;
				co->co_leader = NULL;
				co->co_flags &= ~COF_HAS_LEADER;
			}
			break;
		}
	}
	sx_xunlock(&co->co_sx);
	if (was_leader) {
		SDT_PROBE1(mac_capability_coalition, , , leader__exit, p->p_pid);
		(void)coalition_terminate(co);
	}
	coalition_rel(co);
}

static void
coalition_process_exit_resources(void *arg __unused, struct proc *p)
{
	struct coalition_member *cm;
	struct coalition *co;
	bool was_leader = false;

	rw_wlock(&coalition_proc_hash_lock);
	cm = coalition_proc_hash_lookup(p);
	if (cm == NULL) {
		rw_wunlock(&coalition_proc_hash_lock);
		return;
	}

	SDT_PROBE1(mac_capability_coalition, , , member__exit, p->p_pid);

	co = cm->cm_coalition;
	coalition_ref(co);
	LIST_REMOVE(cm, cm_hash);
	cm->cm_hash.le_prev = NULL;
	rw_wunlock(&coalition_proc_hash_lock);

	/*
	 * Re-find the member on the coalition's TAILQ under co_sx.
	 *
	 * We cannot dereference cm after dropping hash_lock because
	 * coalition_close_internal() may have already removed it from
	 * the TAILQ, freed it, and moved on — making cm a dangling
	 * pointer.  Instead, search by proc pointer (p is still alive
	 * as the exiting process, and each proc can only be in one
	 * coalition).
	 */
	cm = NULL;

	sx_xlock(&co->co_sx);
	TAILQ_FOREACH(cm, &co->co_members, cm_link) {
		if (cm->cm_data == p)
			break;
	}
	if (cm != NULL) {
		TAILQ_REMOVE(&co->co_members, cm, cm_link);
		cm->cm_link.tqe_prev = NULL;

		if ((co->co_flags & COF_HAS_LEADER) &&
		    co->co_leader == cm) {
			was_leader = true;
			co->co_leader = NULL;
			co->co_flags &= ~COF_HAS_LEADER;
		}

		atomic_subtract_int(&co->co_member_count, 1);
		atomic_subtract_int(&coalition_total_members, 1);
		coalition_notify_event(co, COALITION_NOTE_MEMBER_REMOVED);
	}
	sx_xunlock(&co->co_sx);

	if (was_leader) {
		SDT_PROBE1(mac_capability_coalition, , , leader__exit, p->p_pid);
		coalition_terminate(co);
	}

	if (cm != NULL) {
		if (cm->cm_fp != NULL)
			fdrop(cm->cm_fp, curthread);
		uma_zfree(coalition_member_zone, cm);
		coalition_rel(co);	/* member's ref */
	}
	coalition_rel(co);	/* our local ref */
}

static void
coalition_process_fork(void *arg __unused, struct proc *parent,
    struct proc *child, int flags)
{
	struct coalition_member *pcm, *ccm;
	struct coalition *co;
	bool rejected;

	/*
	 * Every child of a member inherits membership, pdfork(2) children
	 * included: a unit's helpers must carry the unit's identity or the
	 * attribution chain (kinfo, audit, OES) breaks at the first helper.
	 * The launcher pattern still works: a process descriptor holder may
	 * re-home an INHERITED membership by enlisting the procdesc elsewhere
	 * (coalition_enlist), so a factory that hands a worker to a consumer's
	 * coalition just enlists it there.  Only an explicit procdesc enlist is
	 * pinned (EBUSY on a second enlist).
	 */
	rw_rlock(&coalition_proc_hash_lock);
	pcm = coalition_proc_hash_lookup(parent);
	if (pcm == NULL) {
		rw_runlock(&coalition_proc_hash_lock);
		return;
	}
	co = pcm->cm_coalition;
	coalition_ref(co);
	/*
	 * Reserve cleanup accounting before dropping the membership hash lock.
	 * Another thread may rehome the parent while allocation sleeps below;
	 * an empty member list must not hide this already-created child.
	 * Readers hold co_sx, so a move removing the last member cannot pass
	 * the reservation: it must also acquire the hash lock exclusively.
	 */
	atomic_add_int(&co->co_pending_forks, 1);
	rw_runlock(&coalition_proc_hash_lock);

	ccm = uma_zalloc(coalition_member_zone, M_WAITOK | M_ZERO);

	/*
	 * Lock order: co_sx → hash_lock.
	 */
	sx_xlock(&co->co_sx);

	/*
	 * The child already owns inherited resources.  Even when admission is
	 * rejected, retain its membership until the resource-exit hook runs.
	 * The member limit is soft: cleanup accounting must not disappear when
	 * the limit is reached.  No rejected child can execute user code.
	 */
	rejected = (co->co_flags &
	    (COF_CLOSING | COF_TERMINATING | COF_GRACE_ACTIVE)) != 0;
	if (!rejected && coalition_check_limits() != 0) {
		SDT_PROBE3(mac_capability_coalition, , , deny, (uintptr_t)"fork-limit",
		    ENOMEM, child->p_pid);
		log(LOG_WARNING,
		    "mac_capability_coalition: fork child killed by member limit\n");
		rejected = true;
	}

	ccm->cm_data = child;
	ccm->cm_fp = NULL;
	ccm->cm_coalition = co;
	ccm->cm_dtype = DTYPE_PROCDESC;

	rw_wlock(&coalition_proc_hash_lock);
	coalition_proc_hash_insert(ccm, child);
	rw_wunlock(&coalition_proc_hash_lock);
	TAILQ_INSERT_TAIL(&co->co_members, ccm, cm_link);

	atomic_add_int(&co->co_member_count, 1);
	atomic_add_int(&coalition_total_members, 1);
	coalition_ref(co);
	/* Transfer the reservation to published membership under co_sx. */
	KASSERT(atomic_load_acq_int(&co->co_pending_forks) != 0,
	    ("fork publication underflow"));
	atomic_subtract_int(&co->co_pending_forks, 1);
	coalition_notify_event(co, COALITION_NOTE_MEMBER_ADDED);

	sx_xunlock(&co->co_sx);

	SDT_PROBE2(mac_capability_coalition, , , fork__inherit,
	    parent->p_pid, child->p_pid);
	coalition_rel(co);
	if (!rejected)
		return;

	/*
	 * process_fork runs after fork can no longer fail, before child execution.
	 * Never return a live child outside its parent's containment.  Mark
	 * it for the fork-return kill check as well as queuing SIGKILL.
	 */
	PROC_LOCK(child);
	proc_wkilled(child);
	kern_psignal(child, SIGKILL);
	PROC_UNLOCK(child);
}

/* ----------------------------------------------------------------
 * Close / cleanup (co_revoke)
 * ---------------------------------------------------------------- */

static void
coalition_close_internal(struct coalition *co, struct thread *td)
{
	struct coalition_member *cm, *cm_temp;
	struct coalition_member *cleanup_list, **cleanup_tailp;
	struct coalition_member *jail_list, **jail_tailp;

	if (co == NULL)
		return;

	SDT_PROBE1(mac_capability_coalition, , , close,
	    atomic_load_acq_int(&co->co_member_count));

	/*
	 * Announce the close under co_sx BEFORE draining.  callout_drain stops the
	 * CALLOUT from re-firing, but the drained TASK may legally callout_reset()
	 * and reschedule it (the deadline grace-start and leader-alive paths do
	 * exactly that), leaving a callout armed on `co` after the drain returns --
	 * a use-after-free once close drops the last ref.  COF_TERMINATING is not
	 * usable as the stop flag: it is a one-shot re-entrancy guard consumed by
	 * coalition_terminate_members_locked() below, and pre-setting it would skip
	 * member termination.  So publish COF_CLOSING here; the re-arming task fns
	 * observe it under co_sx and bail WITHOUT re-arming and WITHOUT dropping the
	 * timer ref (leaving it for close's single flag-check release), so no
	 * callout survives the drains.  co_sx serializes us against a task that
	 * re-armed just before this store -- its callout is then killed by the
	 * callout_drain below.
	 */
	sx_xlock(&co->co_sx);
	co->co_pending_external++;
	coalition_start_dependencies_locked(co);
	co->co_flags |= COF_CLOSING;
	/*
	 * Disarm the leader death watch: nothing re-arms it once CLOSING is
	 * set.  If it was armed, its reference is the monitor reference that
	 * close releases below; a watch that already fired left the task
	 * queued, which the drain below waits for.
	 */
	(void)coalition_leader_unwatch_locked(co);
	sx_xunlock(&co->co_sx);

	/*
	 * Drain pending callouts/tasks before acquiring locks to
	 * avoid deadlock.  callout_drain blocks until any running
	 * handler completes; with COF_CLOSING set above, no task re-arms.
	 */
	callout_drain(&co->co_deadline_callout);
	taskqueue_drain(taskqueue_thread, &co->co_deadline_task);
	callout_drain(&co->co_watchdog_callout);
	taskqueue_drain(taskqueue_thread, &co->co_watchdog_task);
	taskqueue_drain(taskqueue_thread, &co->co_leader_task);

	/*
	 * Take co_sx alone first to release timer refs and
	 * terminate members (which takes proctree_lock internally).
	 * This avoids holding hash_lock across proctree_lock.
	 */
	sx_xlock(&co->co_sx);

	/*
	 * Release refs held by active timers.  The drains above
	 * ensure nothing is running, so we can safely check flags
	 * and release refs under the lock.
	 */
	if (co->co_flags & COF_DEADLINE_ACTIVE) {
		co->co_flags &= ~(COF_DEADLINE_ACTIVE | COF_DEADLINE_GRACE);
		coalition_rel(co);
	}
	if (co->co_flags & COF_WATCHDOG_ACTIVE) {
		co->co_flags &= ~COF_WATCHDOG_ACTIVE;
		coalition_rel(co);
	}
	if (co->co_flags & COF_LEADER_MONITOR) {
		co->co_flags &= ~COF_LEADER_MONITOR;
		coalition_rel(co);
	}

	coalition_terminate_members_locked(co, td, true, co->co_signal);
	sx_xunlock(&co->co_sx);

	/*
	 * Re-acquire co_sx to collect members.
	 * Admission is frozen; in-flight forks still register rejected children
	 * so resource-exit accounting includes their inherited resources.
	 */
	sx_xlock(&co->co_sx);

	/*
	 * Collect members into cleanup/jail lists.
	 * Mark every member as removed (tqe_prev = NULL) so the
	 * exit handler won't double-remove/double-free.
	 * Remove procdesc members from hash (acquire/release
	 * hash_lock per-member to avoid lock order issues).
	 */
	cleanup_list = NULL;
	cleanup_tailp = &cleanup_list;
	jail_list = NULL;
	jail_tailp = &jail_list;

	TAILQ_FOREACH_SAFE(cm, &co->co_members, cm_link, cm_temp) {
		/*
		 * Signalling is asynchronous.  Retain signalled processes and
		 * their coalition references until process_exit_resources, even
		 * though the control instance has been revoked.  Release mode
		 * and close's caller exclusion still detach without killing.
		 */
		if (cm->cm_dtype == DTYPE_PROCDESC && co->co_signal != 0 &&
		    (td == NULL || cm->cm_data != td->td_proc))
			continue;
		if (cm->cm_dtype == DTYPE_PROCDESC)
			co->co_cleanup_released = true;
		TAILQ_REMOVE(&co->co_members, cm, cm_link);
		cm->cm_link.tqe_prev = NULL;	/* sentinel for exit handler */

		if (cm->cm_dtype == DTYPE_PROCDESC) {
			rw_wlock(&coalition_proc_hash_lock);
			if (cm->cm_hash.le_prev != NULL)
				LIST_REMOVE(cm, cm_hash);
			rw_wunlock(&coalition_proc_hash_lock);
		}

		if (cm->cm_dtype == DTYPE_JAILDESC) {
			*jail_tailp = cm;
			jail_tailp = (struct coalition_member **)
			    &cm->cm_link.tqe_next;
			continue;
		}

		*cleanup_tailp = cm;
		cleanup_tailp = (struct coalition_member **)
		    &cm->cm_link.tqe_next;
	}
	*cleanup_tailp = NULL;
	*jail_tailp = NULL;

	sx_xunlock(&co->co_sx);

	/* Clean up non-jail members (no locks held) */
	for (cm = cleanup_list; cm != NULL; ) {
		struct coalition_member *next =
		    (struct coalition_member *)cm->cm_link.tqe_next;

		atomic_subtract_int(&co->co_member_count, 1);
		atomic_subtract_int(&coalition_total_members, 1);

		/*
		 * Revoke mac_capability members before dropping our file reference so
		 * coalition close preserves terminate semantics and nested
		 * coalition members tear themselves down before the last close.
		 */
		if (cm->cm_dtype == DTYPE_MAC_CAPABILITY && cm->cm_fp != NULL) {
			struct mac_capability_instance *ci = cm->cm_fp->f_data;

			if (cm->cm_nested_co != NULL) {
				int error = coalition_terminate(cm->cm_nested_co);

				if (error != ESHUTDOWN)
					coalition_record_error(co, error);
			}
			if (ci != NULL)
				mac_capability_instance_revoke(ci);
		}

		/* Preserve nested cleanup errors before releasing its state. */
		if (cm->cm_nested_co != NULL) {
			coalition_record_error(co,
			    coalition_termination_error(cm->cm_nested_co));
			coalition_rel(cm->cm_nested_co);
		}

		if (cm->cm_fp != NULL)
			fdrop(cm->cm_fp, td);

		uma_zfree(coalition_member_zone, cm);
		coalition_rel(co);
		cm = next;
	}

	/* Clean up jail members (no locks held) */
	for (cm = jail_list; cm != NULL; ) {
		struct coalition_member *next =
		    (struct coalition_member *)cm->cm_link.tqe_next;
		struct jaildesc *jd;
		struct prison *pr;
		struct coalition_jail_osd *cjo;

		if (cm->cm_fp != NULL && cm->cm_fp->f_data != NULL) {
			jd = cm->cm_fp->f_data;
			JAILDESC_LOCK(jd);
			pr = jd->jd_prison;
			if (pr != NULL && prison_isvalid(pr)) {
				prison_hold(pr);
				JAILDESC_UNLOCK(jd);
				prison_lock(pr);
				cjo = osd_jail_get(pr,
				    coalition_jail_osd_slot);
				if (cjo != NULL)
					cjo->cjo_member = NULL;
				prison_unlock(pr);
				prison_free(pr);
			} else {
				JAILDESC_UNLOCK(jd);
			}
		}

			if (cm->cm_fp != NULL) {
				int error = coalition_jail_terminate(cm->cm_fp);

				if (error != ENOENT)
					coalition_record_error(co, error);
			}

			if (cm->cm_data != NULL) {
				pr = cm->cm_data;
				cm->cm_data = NULL;
				prison_free(pr);
			}

			atomic_subtract_int(&co->co_member_count, 1);
			atomic_subtract_int(&coalition_total_members, 1);

		if (cm->cm_fp != NULL)
			fdrop(cm->cm_fp, td);

		uma_zfree(coalition_member_zone, cm);
		coalition_rel(co);
		cm = next;
	}

	sx_xlock(&co->co_sx);
	KASSERT(co->co_pending_external != 0, ("close cleanup underflow"));
	co->co_pending_external--;
	coalition_notify_cleanup_locked(co);
	sx_xunlock(&co->co_sx);

	coalition_rel(co);
}

/* ----------------------------------------------------------------
 * Identity and responsible parent
 * ---------------------------------------------------------------- */

#define	COALITION_RESP_CHAIN_MAX	64

/*
 * Leader pid of the coalition this one is responsible to.  Unlocked read of
 * a plain int on a pinned structure: the parent may be terminated, in which
 * case COF_HAS_LEADER is clear and 0 is returned.
 */
static pid_t
coalition_responsible_leader_pid(struct coalition *co)
{
	struct coalition *parent;

	if ((co->co_flags & COF_RESPONSIBLE) == 0)
		return (0);
	parent = co->co_responsible != NULL ? co->co_responsible : co;
	if ((atomic_load_int(&parent->co_flags) & COF_HAS_LEADER) == 0)
		return (0);
	return (parent->co_leader_pid);
}

/*
 * Coalition of a process, referenced.  ESRCH if it belongs to none.
 */
static int
coalition_of_proc_ref(struct proc *p, struct coalition **cop)
{
	struct coalition_member *cm;

	rw_rlock(&coalition_proc_hash_lock);
	cm = coalition_proc_hash_lookup(p);
	if (cm == NULL) {
		rw_runlock(&coalition_proc_hash_lock);
		return (ESRCH);
	}
	*cop = cm->cm_coalition;
	coalition_ref(*cop);
	rw_runlock(&coalition_proc_hash_lock);
	return (0);
}

/*
 * Resolve the attached fd of SET_RESPONSIBLE to a referenced coalition:
 * a coalition instance fd names that coalition; a process descriptor names
 * the coalition its process is a member of.  Caller holds
 * coalition_nest_lock, which pins instance -> coalition.
 */
static int
coalition_resolve_responsible_fd(struct file *fp, struct coalition **cop)
{
	struct mac_capability_instance *ci;
	struct coalition *target;
	struct procdesc *pd;
	struct proc *p;
	int error;

	sx_assert(&coalition_nest_lock, SA_XLOCKED);

	if (coalition_is_nested(fp)) {
		ci = fp->f_data;
		target = mac_capability_instance_get_priv(ci);
		if (target == NULL)
			return (EBADF);
		coalition_ref(target);
		*cop = target;
		return (0);
	}
	if (fp->f_type == DTYPE_PROCDESC) {
		pd = fp->f_data;
		sx_slock(&proctree_lock);
		p = pd->pd_proc;
		if (p == NULL) {
			sx_sunlock(&proctree_lock);
			return (ESRCH);
		}
		error = coalition_of_proc_ref(p, cop);
		sx_sunlock(&proctree_lock);
		return (error);
	}
	return (EBADF);
}

/*
 * Make 'target' the responsible parent of 'co'.  Set once (EALREADY).
 * 'target == co' records a self-root.  Cycles are refused (ELOOP) by
 * walking the immutable edges from target upward; the walk is bounded so
 * a hostile chain cannot spin the kernel.  On success the edge holds its
 * own reference on target (nothing when self).
 */
static int
coalition_set_responsible_locked(struct coalition *co,
    struct coalition *target)
{
	struct coalition *t;
	int depth, error;

	sx_assert(&coalition_nest_lock, SA_XLOCKED);

	for (t = target, depth = 0; t != NULL; t = t->co_responsible) {
		if (t == co && t != target)
			return (ELOOP);
		if (++depth > COALITION_RESP_CHAIN_MAX)
			return (ELOOP);
	}

	sx_xlock(&co->co_sx);
	if ((co->co_flags & COF_RESPONSIBLE) != 0)
		error = EALREADY;
	else {
		if (target != co) {
			coalition_ref(target);
			co->co_responsible = target;
		}
		co->co_responsible_id = target->co_id;
		co->co_flags |= COF_RESPONSIBLE;
		error = 0;
	}
	sx_xunlock(&co->co_sx);
	return (error);
}

/*
 * Provider for mac_capability_proc_coalition(): identity of the coalition a
 * process belongs to.  May run with the process lock held, so only the
 * hash rwlock (non-sleepable) is taken.
 */
static bool
coalition_proc_info(struct proc *p, struct mac_capability_proc_coalition *out)
{
	struct coalition_member *cm;
	struct coalition *co;

	rw_rlock(&coalition_proc_hash_lock);
	cm = coalition_proc_hash_lookup(p);
	if (cm == NULL) {
		rw_runlock(&coalition_proc_hash_lock);
		return (false);
	}
	co = cm->cm_coalition;
	out->id = co->co_id;
	out->responsible_id = co->co_responsible_id;
	out->leader_pid = (atomic_load_int(&co->co_flags) & COF_HAS_LEADER) != 0 ?
	    co->co_leader_pid : 0;
	out->responsible_leader_pid = coalition_responsible_leader_pid(co);
	rw_runlock(&coalition_proc_hash_lock);
	return (true);
}

/* ----------------------------------------------------------------
 * mac_capability service callbacks
 * ---------------------------------------------------------------- */

static volatile uint64_t coalition_next_badge = 1;
static volatile uint64_t coalition_next_id = 1;	/* 0 is never issued */

static int
coalition_connect(struct ucred *cred __unused, void *arg __unused,
    uint64_t *badge_out)
{
	u_int max, cur;

	max = coalition_max;
	if (max != 0) {
		cur = atomic_load_acq_int(&coalition_count);
		if (cur >= max)
			return (ENOMEM);
	}

	return (MAC_CAPABILITY_CONNECT_BADGE(coalition_next_badge, badge_out));
}

static int
coalition_init(struct mac_capability_instance *s, void *arg __unused)
{
	struct coalition *co;

	co = coalition_alloc();
	co->co_instance = s;
	co->co_id = atomic_fetchadd_64(&coalition_next_id, 1);
	mac_capability_instance_set_priv(s, co);

	SDT_PROBE1(mac_capability_coalition, , , create,
	    mac_capability_instance_get_badge(s));
	return (0);
}

/*
 * Run one coalition operation.  cred is the credential of the process that
 * made the request: the caller's own for MAC_CAPABILITY_CALL, the sender's
 * (stamped on the message) for MAC_CAPABILITY_SENDMSG, whose handler runs in
 * a service taskqueue thread.  It may be NULL for a message that carries none.
 */
static int
coalition_call_cred(struct mac_capability_instance *s, struct ucred *cred,
    const void *req, size_t reqlen,
    struct file **fds, struct filecaps *fcaps, int nfds,
    void *reply, size_t *replylenp,
    struct file **reply_fds, int *reply_nfdsp)
{
	struct coalition *co;
	const struct coalition_req_hdr *hdr;
	struct coalition_reply *rpl;
	sbintime_t start __unused;
	uint32_t op __unused;
	int error;
	size_t reply_avail;

	start = getsbinuptime();
	op = 0;
	error = 0;
	co = mac_capability_instance_get_priv(s);
	if (co == NULL) {
		error = EBADF;
		goto out;
	}

	if (reqlen < sizeof(struct coalition_req_hdr)) {
		error = EINVAL;
		goto out;
	}
	hdr = req;
	op = hdr->op;

	/* All replies are at least coalition_reply sized */
	if (*replylenp < sizeof(struct coalition_reply)) {
		error = EMSGSIZE;
		goto out;
	}

	reply_avail = *replylenp;
	rpl = reply;
	rpl->status = 0;
	*replylenp = sizeof(struct coalition_reply);

	switch (hdr->op) {
	case COALITION_OP_ENLIST:
		if (nfds < 1) {
			rpl->status = EINVAL;
			break;
		}
		rpl->status = coalition_enlist(co, curthread, cred, fds[0],
		    fcaps != NULL ? &fcaps[0] : NULL);
		break;

	case COALITION_OP_ENLIST_SET:
	{
		struct coalition_enlist_set_reply *esr;
		int i;

		if (reply_avail < sizeof(*esr)) {
			*replylenp = sizeof(*esr);
			error = EMSGSIZE;
			goto out;
		}
		esr = reply;
		esr->status = 0;
		esr->enlisted = 0;
		*replylenp = sizeof(*esr);

		for (i = 0; i < nfds; i++) {
			esr->status = coalition_enlist(co, curthread, cred,
			    fds[i], fcaps != NULL ? &fcaps[i] : NULL);
			if (esr->status != 0)
				break;
			esr->enlisted++;
		}
		break;
	}

	case COALITION_OP_JOIN_REHOME:
		rpl->status = reqlen == sizeof(*hdr) && nfds == 0 ?
		    coalition_join_rehome(co, curthread) : EINVAL;
		break;

	case COALITION_OP_JOIN:
		rpl->status = coalition_join(co, curthread);
		break;

	case COALITION_OP_TERMINATE:
		rpl->status = coalition_terminate(co);
		break;

	case COALITION_OP_CLEANUP_WATCH:
		if (reqlen != sizeof(*hdr) || nfds != 0) {
			rpl->status = EINVAL;
			break;
		}
		if (reply_fds == NULL || reply_nfdsp == NULL) {
			rpl->status = EOPNOTSUPP;
			break;
		}
		if (*reply_nfdsp < 1) {
			rpl->status = EMSGSIZE;
			break;
		}
		*reply_nfdsp = 0;
		rpl->status = coalition_wait_create(co, &reply_fds[0]);
		if (rpl->status == 0)
			*reply_nfdsp = 1;
		break;

	case COALITION_OP_WATCHDOG_STAT:
	{
		struct coalition_watchdog_stat_reply *wsr;

		if (reqlen != sizeof(*hdr) || nfds != 0) {
			rpl->status = EINVAL;
			break;
		}
		if (reply_avail < sizeof(*wsr)) {
			*replylenp = sizeof(*wsr);
			error = EMSGSIZE;
			goto out;
		}
		wsr = reply;
		memset(wsr, 0, sizeof(*wsr));
		sx_slock(&co->co_sx);
		wsr->flags = co->co_flags;
		wsr->timeout_ms = co->co_watchdog_timeout_ms;
		wsr->seq = co->co_watchdog_seq;
		wsr->armed_sbt = co->co_watchdog_armed;
		wsr->deadline_sbt = co->co_watchdog_deadline;
		wsr->callout_sbt = co->co_watchdog_callout.c_time;
		wsr->fired_seq = co->co_watchdog_fired_seq;
		wsr->fired_sbt = co->co_watchdog_fired;
		sx_sunlock(&co->co_sx);
		*replylenp = sizeof(*wsr);
		break;
	}

	case COALITION_OP_CLEANUP_STATUS:
		if (reqlen != sizeof(*hdr) || nfds != 0) {
			rpl->status = EINVAL;
			break;
		}
		if (reply_avail < sizeof(struct coalition_cleanup_reply)) {
			*replylenp = sizeof(struct coalition_cleanup_reply);
			error = EMSGSIZE;
			goto out;
		}
		sx_xlock(&co->co_sx);
		coalition_cleanup_status_locked(co, reply);
		sx_xunlock(&co->co_sx);
		*replylenp = sizeof(struct coalition_cleanup_reply);
		break;

	case COALITION_OP_STAT:
	{
		struct coalition_stat_reply *sr;
		struct coalition_member *cm;
		bool full;

		/*
		 * Callers built before the identity extension offer only the
		 * original layout; serve them that.  Anything shorter is an
		 * error, as before.
		 */
		if (reply_avail < COALITION_STAT_REPLY_V1_LEN) {
			*replylenp = sizeof(*sr);
			error = EMSGSIZE;
			goto out;
		}
		full = reply_avail >= sizeof(*sr);
		sr = reply;
		*replylenp = full ? sizeof(*sr) : COALITION_STAT_REPLY_V1_LEN;

		sx_slock(&co->co_sx);
		if (full) {
			sr->id = co->co_id;
			sr->responsible_id = co->co_responsible_id;
			sr->leader_pid = (co->co_flags & COF_HAS_LEADER) != 0 ?
			    co->co_leader_pid : 0;
			sr->responsible_leader_pid =
			    coalition_responsible_leader_pid(co);
		}
		sr->status = 0;
		sr->member_count = co->co_member_count;
		sr->flags = co->co_flags;
		sr->signal = co->co_signal;
		sr->nesting_depth = co->co_nesting_depth;
		sr->nested_count = 0;
		sr->mac_capability_count = 0;
		sr->process_count = 0;
		sr->jail_count = 0;
		sr->other_count = 0;

		TAILQ_FOREACH(cm, &co->co_members, cm_link) {
			if (cm->cm_dtype == DTYPE_PROCDESC)
				sr->process_count++;
			else if (cm->cm_dtype == DTYPE_JAILDESC)
				sr->jail_count++;
			else if (cm->cm_nested_co != NULL)
				sr->nested_count++;
			else if (cm->cm_dtype == DTYPE_MAC_CAPABILITY)
				sr->mac_capability_count++;
			else
				sr->other_count++;
		}
		sx_sunlock(&co->co_sx);
		break;
	}

	case COALITION_OP_SET_SIGNAL:
	{
		const struct coalition_set_signal_req *ssr;

		if (reqlen < sizeof(*ssr)) {
			rpl->status = EINVAL;
			break;
		}
		ssr = req;
		/*
		 * Signal 0 means "release": when the coalition ends, process
		 * members are dropped from it but not signalled.  Attribution
		 * coalitions (login sessions) use this so ending the session
		 * record never kills a detached process that outlived it.
		 */
		if (ssr->signal < 0 || ssr->signal >= NSIG) {
			rpl->status = EINVAL;
			break;
		}
		sx_xlock(&co->co_sx);
		if (co->co_flags & COF_TERMINATING) {
			sx_xunlock(&co->co_sx);
			rpl->status = ESHUTDOWN;
			break;
		}
		co->co_signal = ssr->signal;
		SDT_PROBE2(mac_capability_coalition, , , signal__set,
		    ssr->signal, 0);
		sx_xunlock(&co->co_sx);
		rpl->status = 0;
		break;
	}

	case COALITION_OP_GRACEFUL:
	{
		const struct coalition_graceful_req *gr;

		if (reqlen < sizeof(*gr)) {
			rpl->status = EINVAL;
			break;
		}
		gr = req;
		rpl->status = coalition_terminate_graceful(co,
		    gr->signal, gr->timeout_ms);
		break;
	}

	case COALITION_OP_SET_DEADLINE:
	{
		const struct coalition_set_deadline_req *dr;
		bool need_drain = false;

		if (reqlen < sizeof(*dr)) {
			rpl->status = EINVAL;
			break;
		}
		dr = req;
		if (dr->timeout_ms != 0 && dr->signal != 0 &&
		    (dr->signal < 0 || dr->signal >= NSIG)) {
			rpl->status = EINVAL;
			break;
		}

		sx_xlock(&co->co_sx);
		if (co->co_flags & COF_TERMINATING) {
			sx_xunlock(&co->co_sx);
			rpl->status = ESHUTDOWN;
			break;
		}

		/* Cancel existing deadline */
		if (co->co_flags & COF_DEADLINE_ACTIVE)
			need_drain = coalition_deadline_disarm_locked(co);
		if (need_drain) {
			sx_xunlock(&co->co_sx);
			taskqueue_drain(taskqueue_thread,
			    &co->co_deadline_task);
			sx_xlock(&co->co_sx);
			if (co->co_flags & COF_TERMINATING) {
				sx_xunlock(&co->co_sx);
				rpl->status = ESHUTDOWN;
				break;
			}
		}

			if (dr->timeout_ms == 0) {
				sx_xunlock(&co->co_sx);
				rpl->status = 0;
				break;
			}

			co->co_deadline_signal = dr->signal;
			co->co_deadline_grace_ms = dr->grace_ms;
			co->co_flags |= COF_DEADLINE_ACTIVE;
			co->co_flags &= ~COF_DEADLINE_GRACE;
			coalition_ref(co);
		callout_reset(&co->co_deadline_callout,
		    coalition_timeout_ticks(dr->timeout_ms),
		    coalition_deadline_callout_fn, co);
		SDT_PROBE4(mac_capability_coalition, , , deadline__set,
		    dr->timeout_ms, dr->signal, dr->grace_ms, 0);
		sx_xunlock(&co->co_sx);
		rpl->status = 0;
		break;
	}

	case COALITION_OP_SET_WATCHDOG:
	{
		const struct coalition_set_watchdog_req *wr;
		bool need_drain = false;

		if (reqlen < sizeof(*wr)) {
			rpl->status = EINVAL;
			break;
		}
		wr = req;

		sx_xlock(&co->co_sx);
		if (co->co_flags & COF_TERMINATING) {
			sx_xunlock(&co->co_sx);
			rpl->status = ESHUTDOWN;
			break;
		}

		if (co->co_flags & COF_WATCHDOG_ACTIVE)
			need_drain = coalition_watchdog_disarm_locked(co);
		if (need_drain) {
			sx_xunlock(&co->co_sx);
			taskqueue_drain(taskqueue_thread,
			    &co->co_watchdog_task);
			sx_xlock(&co->co_sx);
			if (co->co_flags & COF_TERMINATING) {
				sx_xunlock(&co->co_sx);
				rpl->status = ESHUTDOWN;
				break;
			}
		}

		if (wr->timeout_ms == 0) {
			sx_xunlock(&co->co_sx);
			rpl->status = 0;
			break;
		}

		co->co_watchdog_timeout_ms = wr->timeout_ms;
		co->co_flags |= COF_WATCHDOG_ACTIVE;
		coalition_watchdog_arm_locked(co);
		SDT_PROBE2(mac_capability_coalition, , , watchdog__set,
		    wr->timeout_ms, 0);
		sx_xunlock(&co->co_sx);
		rpl->status = 0;
		break;
	}

	case COALITION_OP_HEARTBEAT:
	{
		bool need_drain = false;

		sx_xlock(&co->co_sx);
		if (co->co_flags & COF_TERMINATING) {
			sx_xunlock(&co->co_sx);
			rpl->status = ESHUTDOWN;
			break;
		}
		if (!(co->co_flags & COF_WATCHDOG_ACTIVE)) {
			sx_xunlock(&co->co_sx);
			rpl->status = EINVAL;
			break;
		}
		need_drain = coalition_watchdog_disarm_locked(co);
		if (need_drain) {
			sx_xunlock(&co->co_sx);
			taskqueue_drain(taskqueue_thread,
			    &co->co_watchdog_task);
			sx_xlock(&co->co_sx);
			if (co->co_flags & COF_TERMINATING) {
				sx_xunlock(&co->co_sx);
				rpl->status = ESHUTDOWN;
				break;
			}
		}
		co->co_flags |= COF_WATCHDOG_ACTIVE;
		coalition_watchdog_arm_locked(co);
		SDT_PROBE1(mac_capability_coalition, , , heartbeat,
		    co->co_watchdog_timeout_ms);
		sx_xunlock(&co->co_sx);
		rpl->status = 0;
			break;
	}

	case COALITION_OP_SET_LEADER:
	{
		struct coalition_member *cm;
		bool had_mac_capability_leader = false;
		bool need_drain = false;
		bool new_mac_capability_leader = false;

		sx_xlock(&co->co_sx);
		if (co->co_flags & COF_TERMINATING) {
			sx_xunlock(&co->co_sx);
			rpl->status = ESHUTDOWN;
			break;
		}

		/* Check if old leader has a monitor */
		if ((co->co_flags & COF_HAS_LEADER) &&
		    co->co_leader != NULL &&
		    co->co_leader->cm_dtype == DTYPE_MAC_CAPABILITY)
			had_mac_capability_leader = true;

		/* Clear leader if no fd passed */
		if (nfds == 0) {
			if (had_mac_capability_leader)
				need_drain =
				    coalition_leader_monitor_stop_locked(co);
			co->co_leader = NULL;
			co->co_leader_pid = 0;
			co->co_flags &= ~COF_HAS_LEADER;
			sx_xunlock(&co->co_sx);
			/* A later SET_LEADER must not race the stopped task. */
			if (need_drain)
				taskqueue_drain(taskqueue_thread,
				    &co->co_leader_task);
			rpl->status = 0;
			break;
		}

		/* Find the fd in member list */
		TAILQ_FOREACH(cm, &co->co_members, cm_link) {
			if (cm->cm_fp == fds[0])
				break;
		}
		if (cm == NULL) {
			/* Old monitor untouched on failure */
			sx_xunlock(&co->co_sx);
			rpl->status = ESRCH;
			break;
		}

		/* Extract leader tracking info */
		if (cm->cm_dtype == DTYPE_PROCDESC) {
			struct procdesc *pd;
			struct proc *p;

			pd = cm->cm_fp->f_data;
			sx_slock(&proctree_lock);
			p = pd->pd_proc;
			if (p == NULL) {
				sx_sunlock(&proctree_lock);
				sx_xunlock(&co->co_sx);
				rpl->status = ESRCH;
				break;
			}
			PROC_LOCK(p);
			if ((p->p_flag & P_WEXIT) != 0) {
				PROC_UNLOCK(p);
				sx_sunlock(&proctree_lock);
				sx_xunlock(&co->co_sx);
				rpl->status = ESRCH;
				break;
			}
			co->co_leader_pid = p->p_pid;
			PROC_UNLOCK(p);
			sx_sunlock(&proctree_lock);
		} else if (cm->cm_dtype == DTYPE_JAILDESC) {
			co->co_leader_pid = 0;
		} else if (cm->cm_dtype == DTYPE_MAC_CAPABILITY) {
			co->co_leader_pid = 0;
			new_mac_capability_leader = true;
		} else {
			sx_xunlock(&co->co_sx);
			rpl->status = EINVAL;
			break;
		}

		/* Validation passed — stop old monitor, set new leader */
		if (had_mac_capability_leader)
			need_drain = coalition_leader_monitor_stop_locked(co);
		/*
		 * Drain a running monitor task whatever the new leader is: a
		 * later SET_LEADER may start a monitor it would otherwise race.
		 */
		if (need_drain) {
			sx_xunlock(&co->co_sx);
			taskqueue_drain(taskqueue_thread,
			    &co->co_leader_task);
			sx_xlock(&co->co_sx);
			if (co->co_flags & COF_TERMINATING) {
				sx_xunlock(&co->co_sx);
				rpl->status = ESHUTDOWN;
				break;
			}
			/*
			 * The validated member may have been removed while
			 * we waited for the old monitor task to finish.
			 */
			if (cm->cm_coalition != co || cm->cm_link.tqe_prev == NULL) {
				sx_xunlock(&co->co_sx);
				rpl->status = ESRCH;
				break;
			}
		}

		co->co_leader = cm;
		co->co_flags |= COF_HAS_LEADER;

		if (new_mac_capability_leader)
			coalition_leader_monitor_start_locked(co);

		sx_xunlock(&co->co_sx);
		rpl->status = 0;
		break;
	}

	case COALITION_OP_SET_RESPONSIBLE:
	{
		const struct coalition_set_responsible_req *rr;
		struct coalition *target;
		uint32_t flags;

		if (reqlen < sizeof(*rr)) {
			rpl->status = EINVAL;
			break;
		}
		rr = req;
		flags = rr->flags;
		if (nfds > 1 || (nfds == 0 &&
		    (flags & ~(COALITION_RESP_SELF | COALITION_RESP_CALLER)) != 0)) {
			rpl->status = EINVAL;
			break;
		}
		if (nfds == 0 && (flags == 0 ||
		    (flags & (COALITION_RESP_SELF | COALITION_RESP_CALLER)) ==
		    (COALITION_RESP_SELF | COALITION_RESP_CALLER))) {
			rpl->status = EINVAL;
			break;
		}

		/*
		 * coalition_nest_lock serialises every responsible-edge
		 * mutation and pins the target's instance -> coalition link
		 * (same idiom as nested enlist), so the cycle walk below sees
		 * a stable graph.  Lock order: nest_lock -> hash_lock, and
		 * nest_lock -> co_sx, both already established.
		 */
		sx_xlock(&coalition_nest_lock);
		if (nfds == 1)
			rpl->status = coalition_resolve_responsible_fd(fds[0],
			    &target);
		else if ((flags & COALITION_RESP_CALLER) != 0)
			rpl->status = coalition_of_proc_ref(curproc, &target);
		else {
			target = co;
			coalition_ref(target);
			rpl->status = 0;
		}
		if (rpl->status != 0) {
			sx_xunlock(&coalition_nest_lock);
			SDT_PROBE3(mac_capability_coalition, , , responsible__set,
			    co->co_id, 0, rpl->status);
			break;
		}
		rpl->status = coalition_set_responsible_locked(co, target);
		sx_xunlock(&coalition_nest_lock);
		SDT_PROBE3(mac_capability_coalition, , , responsible__set,
		    co->co_id, target->co_id, rpl->status);
		/* The edge, when made, took its own reference. */
		coalition_rel(target);
		break;
	}

	case COALITION_OP_RUSAGE:
	{
		struct coalition_rusage_reply *rr;
		struct coalition_member *cm;
		struct proc *p;
		struct kinfo_proc kp;

		if (reply_avail < sizeof(*rr)) {
			*replylenp = sizeof(*rr);
			return (EMSGSIZE);
		}
		rr = reply;
		*replylenp = sizeof(*rr);
		memset(rr, 0, sizeof(*rr));

		sx_slock(&co->co_sx);
		TAILQ_FOREACH(cm, &co->co_members, cm_link) {
			if (cm->cm_dtype != DTYPE_PROCDESC)
				continue;

			p = NULL;
			if (cm->cm_fp != NULL) {
				struct procdesc *pd = cm->cm_fp->f_data;

				if (pd != NULL) {
					sx_slock(&proctree_lock);
					p = pd->pd_proc;
					if (p != NULL)
						PROC_LOCK(p);
					if (p == NULL) {
						sx_sunlock(&proctree_lock);
					}
				}
			} else if (cm->cm_data != NULL) {
				sx_slock(&proctree_lock);
				p = (struct proc *)atomic_load_acq_ptr(
				    (uintptr_t *)&cm->cm_data);
				if (p != NULL)
					PROC_LOCK(p);
				if (p == NULL)
					sx_sunlock(&proctree_lock);
			}
			if (p == NULL)
				continue;

			if (p->p_state == PRS_ZOMBIE ||
			    (p->p_flag & P_WEXIT)) {
				PROC_UNLOCK(p);
				sx_sunlock(&proctree_lock);
				continue;
			}
			fill_kinfo_proc(p, &kp);
			PROC_UNLOCK(p);
			sx_sunlock(&proctree_lock);

			rr->nprocs++;
			rr->nthreads += kp.ki_numthreads;
			rr->rss_bytes +=
			    (uint64_t)kp.ki_rssize * PAGE_SIZE;
			rr->vsz_bytes += kp.ki_size;
			rr->user_usec +=
			    (uint64_t)kp.ki_rusage.ru_utime.tv_sec *
			    1000000 + kp.ki_rusage.ru_utime.tv_usec;
			rr->sys_usec +=
			    (uint64_t)kp.ki_rusage.ru_stime.tv_sec *
			    1000000 + kp.ki_rusage.ru_stime.tv_usec;
			rr->inblock += kp.ki_rusage.ru_inblock;
			rr->oublock += kp.ki_rusage.ru_oublock;
			rr->majflt += kp.ki_rusage.ru_majflt;
			rr->minflt += kp.ki_rusage.ru_minflt;
		}
		sx_sunlock(&co->co_sx);
		break;
	}

	default:
		rpl->status = EINVAL;
		break;
	}

out:
	SDT_PROBE3(mac_capability_coalition, , , call__done, op, error,
	    getsbinuptime() - start);
	return (error);
}

/* MAC_CAPABILITY_CALL: the requesting process is the one running this. */
static int
coalition_call(struct mac_capability_instance *s,
    const void *req, size_t reqlen,
    struct file **fds, struct filecaps *fcaps, int nfds,
    void *reply, size_t *replylenp,
    struct file **reply_fds, int *reply_nfdsp,
    void *arg __unused)
{

	return (coalition_call_cred(s, curthread->td_ucred, req, reqlen, fds,
	    fcaps, nfds, reply, replylenp, reply_fds, reply_nfdsp));
}

static int
coalition_handler(struct mac_capability_instance *s, const struct mac_capability_msg *msg,
    void *arg __unused)
{
	union {
		struct coalition_reply cr;
		struct coalition_enlist_set_reply cesr;
		struct coalition_stat_reply csr;
		struct coalition_rusage_reply crr;
		struct coalition_cleanup_reply ccr;
	} reply;
	const struct coalition_req_hdr *hdr;
	const void *req;
	size_t reqlen, replylen;
	int error;

	req = mac_capability_msg_data(msg);
	reqlen = mac_capability_msg_datalen(msg);
	memset(&reply, 0, sizeof(reply));
	replylen = sizeof(reply);

	if (reqlen < sizeof(*hdr)) {
		reply.cr.status = EINVAL;
		replylen = sizeof(reply.cr);
		goto out;
	}

	hdr = req;
	if (hdr->op == COALITION_OP_JOIN || hdr->op == COALITION_OP_JOIN_REHOME) {
		reply.cr.status = EOPNOTSUPP;
		replylen = sizeof(reply.cr);
		goto out;
	}

	error = coalition_call_cred(s, mac_capability_msg_cred(msg), req,
	    reqlen, mac_capability_msg_fds(msg), mac_capability_msg_fcaps(msg),
	    mac_capability_msg_nfds(msg), &reply, &replylen, NULL, NULL);
	if (error != 0) {
		memset(&reply, 0, sizeof(reply.cr));
		reply.cr.status = error;
		replylen = sizeof(reply.cr);
	}

out:
	return (mac_capability_reply(s, mac_capability_msg_token(msg), &reply, replylen,
	    NULL, NULL, 0));
}

static void
coalition_revoke(struct mac_capability_instance *s, uint64_t badge __unused,
    enum mac_capability_revoke_reason reason __unused, void *arg __unused)
{
	struct coalition *co;

	/*
	 * Clear priv under nest_lock so that concurrent nested
	 * enlist reads of ci_priv are serialized against us.
	 * A nested enlist that reads ci_priv before our clear
	 * will see a valid pointer and ref the coalition before
	 * we free it.  One that reads after will see NULL.
	 */
	sx_xlock(&coalition_nest_lock);
	co = mac_capability_instance_get_priv(s);
	if (co == NULL) {
		sx_xunlock(&coalition_nest_lock);
		return;
	}
	sx_xlock(&co->co_sx);
	coalition_notify_event(co, COALITION_NOTE_TERMINATED);
	co->co_instance = NULL;
	sx_xunlock(&co->co_sx);
	mac_capability_instance_set_priv(s, NULL);
	sx_xunlock(&coalition_nest_lock);

	coalition_close_internal(co, curthread);
}

/* ----------------------------------------------------------------
 * Module init / fini
 * ---------------------------------------------------------------- */

static const struct mac_capability_ops coalition_ops = {
	.co_connect	= coalition_connect,
	.co_init	= coalition_init,
	.co_handler	= coalition_handler,
	.co_call	= coalition_call,
	.co_revoke	= coalition_revoke,
};

static int
coalition_mod_init(void)
{
	struct mac_capability_service_params p;
	int error, i;

	coalition_zone = uma_zcreate("mac_capability_coalition",
	    sizeof(struct coalition), NULL, NULL, NULL, NULL,
	    UMA_ALIGN_PTR, 0);
	coalition_member_zone = uma_zcreate("mac_capability_co_member",
	    sizeof(struct coalition_member), NULL, NULL, NULL, NULL,
	    UMA_ALIGN_PTR, 0);

	rw_init(&coalition_proc_hash_lock, "coalition_proc_hash");
	sx_init(&coalition_nest_lock, "coalition_nest");
	for (i = 0; i < COALITION_PROC_HASH_SIZE; i++)
		LIST_INIT(&coalition_proc_hash[i]);

	coalition_jail_osd_slot = osd_jail_register(
	    coalition_jail_osd_dtor, coalition_jail_methods);
	if (coalition_jail_osd_slot == 0) {
		error = ENOMEM;
		goto fail_osd;
	}

	coalition_uref_tag = EVENTHANDLER_REGISTER(prison_uref_release,
	    coalition_jail_uref_released, NULL, EVENTHANDLER_PRI_ANY);
	if (coalition_uref_tag == NULL) {
		error = ENOMEM;
		goto fail_uref;
	}

	coalition_fork_tag = EVENTHANDLER_REGISTER(process_fork,
	    coalition_process_fork, NULL, EVENTHANDLER_PRI_ANY);
	if (coalition_fork_tag == NULL) {
		error = ENOMEM;
		goto fail_fork;
	}

	coalition_exit_tag = EVENTHANDLER_REGISTER(process_exit,
	    coalition_process_exit, NULL, EVENTHANDLER_PRI_ANY);
	if (coalition_exit_tag == NULL) {
		error = ENOMEM;
		goto fail_exit;
	}

	coalition_resources_tag = EVENTHANDLER_REGISTER(process_exit_resources,
	    coalition_process_exit_resources, NULL, EVENTHANDLER_PRI_ANY);
	if (coalition_resources_tag == NULL) {
		error = ENOMEM;
		goto fail_resources;
	}

	memset(&p, 0, sizeof(p));
	p.name = "coalition_wait";
	p.ops = &coalition_wait_ops;
	p.flags = MAC_CAPABILITY_SVC_NOTIFY;
	error = mac_capability_service_create(&p, &coalition_wait_svc);
	if (error != 0)
		goto fail_svc;

	memset(&p, 0, sizeof(p));
	p.name = "coalition";
	p.ops = &coalition_ops;
	p.flags = MAC_CAPABILITY_SVC_NOTIFY | MAC_CAPABILITY_SVC_MINTABLE |
	    MAC_CAPABILITY_SVC_REFATTACH;

	error = mac_capability_service_create(&p, &coalition_svc);
	if (error != 0) {
		mac_capability_service_destroy(coalition_wait_svc);
		goto fail_svc;
	}

	mac_capability_proc_coalition_hook_set(coalition_proc_info);
	log(LOG_INFO, "mac_capability_coalition: loaded\n");
	return (0);

fail_svc:
	EVENTHANDLER_DEREGISTER(process_exit_resources, coalition_resources_tag);
fail_resources:
	EVENTHANDLER_DEREGISTER(process_exit, coalition_exit_tag);
fail_exit:
	EVENTHANDLER_DEREGISTER(process_fork, coalition_fork_tag);
fail_fork:
	EVENTHANDLER_DEREGISTER(prison_uref_release, coalition_uref_tag);
fail_uref:
	osd_jail_deregister(coalition_jail_osd_slot);
fail_osd:
	sx_destroy(&coalition_nest_lock);
	rw_destroy(&coalition_proc_hash_lock);
	uma_zdestroy(coalition_member_zone);
	uma_zdestroy(coalition_zone);
	return (error);
}

static int
coalition_modevent(module_t mod __unused, int type, void *arg __unused)
{

	switch (type) {
	case MOD_LOAD:
		return (coalition_mod_init());

	case MOD_UNLOAD:
		if (atomic_load_acq_int(&coalition_count) != 0) {
			log(LOG_WARNING,
			    "mac_capability_coalition: cannot unload, "
			    "%u active coalitions\n",
			    atomic_load_acq_int(&coalition_count));
			return (EBUSY);
		}

		mac_capability_proc_coalition_hook_set(NULL);
		mac_capability_service_destroy(coalition_svc);
		mac_capability_service_destroy(coalition_wait_svc);
		EVENTHANDLER_DEREGISTER(process_exit_resources, coalition_resources_tag);
		EVENTHANDLER_DEREGISTER(process_exit, coalition_exit_tag);
		EVENTHANDLER_DEREGISTER(process_fork, coalition_fork_tag);
		EVENTHANDLER_DEREGISTER(prison_uref_release, coalition_uref_tag);
		osd_jail_deregister(coalition_jail_osd_slot);
		sx_destroy(&coalition_nest_lock);
		rw_destroy(&coalition_proc_hash_lock);
		uma_zdestroy(coalition_member_zone);
		uma_zdestroy(coalition_zone);

		log(LOG_INFO, "mac_capability_coalition: unloaded\n");
		return (0);

	default:
		return (EOPNOTSUPP);
	}
}

static moduledata_t mac_capability_coalition_mod = {
	"mac_capability_coalition",
	coalition_modevent,
	NULL,
};

DECLARE_MODULE(mac_capability_coalition, mac_capability_coalition_mod,
    SI_SUB_PSEUDO, SI_ORDER_ANY);
MODULE_VERSION(mac_capability_coalition, 1);
MODULE_DEPEND(mac_capability_coalition, mac_capability, 1, 1, 1);
