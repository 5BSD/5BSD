/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 * All rights reserved.
 *
 * Open Endpoint Security (OES) - Kernel Internal Header
 */

#ifndef _SECURITY_OES_INTERNAL_H_
#define _SECURITY_OES_INTERNAL_H_

#ifdef _KERNEL

#include <sys/param.h>
#include <sys/kernel.h>
#include <sys/counter.h>
#include <sys/epoch.h>
#include <sys/lock.h>
#include <sys/mutex.h>
#include <sys/rmlock.h>
#include <sys/sx.h>
#include <sys/queue.h>
#include <sys/taskqueue.h>
#include <sys/selinfo.h>
#include <sys/proc.h>
#include <sys/file.h>
#include <sys/jail.h>
#include <sys/sysctl.h>
#include <sys/vnode.h>

#include <security/oes/oes.h>

/*
 * Forward declarations
 */
struct oes_client;
struct oes_pending;
struct oes_auth_group;
struct oes_cache_entry;
struct uidinfo;

/* Event indexes (event & 0x0fff) per class: bits in a subscription bitmap. */
#define	OES_EVENT_INDEX_COUNT	128

/*
 * Global state
 */
struct oes_softc {
	struct mtx		sc_mtx;		/* Protects client list */
	LIST_HEAD(, oes_client)	sc_clients;	/* All active clients */
	uint32_t		sc_nclients;	/* Number of clients */
	uint64_t		sc_next_msg_id;	/* Next message ID */
	uint64_t		sc_next_client_id; /* Next client ID */
	struct cdev		*sc_cdev;	/* Character device */
	bool			sc_active;	/* Module is active */
	uint64_t		sc_nosleep_drops; /* NOSLEEP notifies dropped */
	uint64_t		sc_alloc_failures; /* Allocation failures */

	/*
	 * Deferred NOSLEEP notify delivery.  NOSLEEP MAC hooks run with VFS
	 * locks held and cannot take the blocking client locks, so events are
	 * handed to sc_defer_task, which delivers them later with normal locks
	 * (no trylock drops).  sc_defer_mtx is a spin lock so it is safe to
	 * take from the NOSLEEP context.
	 */
	struct mtx		sc_defer_mtx;	/* SPIN: guards sc_defer */
	TAILQ_HEAD(, oes_pending) sc_defer;	/* Deferred NOSLEEP events */
	uint32_t		sc_defer_count;	/* Deferred queue depth */
	/*
	 * Byte bound (oes_mac.c, oes_defer_admits()).  sc_defer_bytes is the
	 * memory the queued entries hold (their charges); it is reserved by
	 * compare-and-set against sc_defer_max_bytes and the producer's
	 * uidinfo ui_oesdefer share, and returned by the delivery task.
	 * sc_defer_max_bytes is security.oes.defer_max_bytes; the default and
	 * floor are derived once (oes_dev.c) and kept for writes of 0.
	 */
	u_long			sc_defer_bytes;
	u_long			sc_defer_max_bytes;
	u_long			sc_defer_max_default;
	u_long			sc_defer_floor;
	u_long			sc_defer_entry_max; /* A maximum-size charge */
	u_long			sc_defer_entry_min; /* A minimum-size charge */
	/*
	 * Events no client was sent (OES_EVENT_NOTIFY_LOST el_unsent): refused
	 * at the deferred bound, or not allocated.  By class (0 AUTH,
	 * 1 NOTIFY) and event index, then their total, advanced after the
	 * per-type count (release).  Clients credit themselves from these
	 * (oes_client_lost_fold()).  sc_lost_kick is 1 while the delivery
	 * task is enqueued to wake them; it wakes them once per new total
	 * it sees (sc_lost_announced, the task's alone).
	 */
	uint64_t		sc_lost[2][OES_EVENT_INDEX_COUNT];
	uint64_t		sc_lost_total;
	uint64_t		sc_lost_announced;
	u_int			sc_lost_kick;
	/*
	 * Delivery generation (the reader sets' drop rule,
	 * oes_client_join()): events queued so far, numbered in queue
	 * order (advanced under sc_defer_mtx), and events whose delivery
	 * has completed (advanced by the task alone).  The queue is FIFO
	 * with one consumer, so sc_defer_done >= n means the first n
	 * events queued have been delivered.  Atomic 64-bit words: read
	 * without the lock.
	 */
	uint64_t		sc_defer_queued;
	uint64_t		sc_defer_done;
	struct task		sc_defer_task;	/* Deferred delivery task */
	struct taskqueue	*sc_defer_tq;	/* Dedicated delivery thread */

	/*
	 * Jail scope.  sc_jail_clients lists the clients whose jail scope has
	 * not ended.  The list, and each listed client's ec_jail_pr and
	 * ec_jail_flags, are written with sc_mtx, the client's ec_mtx and
	 * sc_jail_lock (write) all held, and may be read under any one of
	 * them.  sc_jail_lock is read in MAC hooks that cannot sleep and may
	 * hold a process lock: nothing may be locked inside it.
	 */
	struct rmlock		sc_jail_lock;
	LIST_HEAD(, oes_client)	sc_jail_clients;
	u_int			sc_njail;	/* Clients on sc_jail_clients */
	u_int			sc_nwide;	/* Open clients, not jail-scoped */
	u_int			sc_jail_ending;	/* Clients with EC_JAIL_ENDING */
	u_int			sc_jail_setters; /* Clients with ec_jail_setter_pr */
	counter_u64_t		sc_jail_filtered; /* Dropped before allocation */
	counter_u64_t		sc_jail_filtered_auth; /* AUTH events of those */

	/* Base exclusion (cap_process(2) BASE EXCLUSION). */
	counter_u64_t		sc_excluded_skipped;	/* No event: excluded subject */
	counter_u64_t		sc_excluded_invalidations; /* Cache drop, no event */
	counter_u64_t		sc_exec_fail_open;	/* Launcher exec events */

	/*
	 * Idle gating (oes_mac.c).  sc_gate_sx serializes the per-event
	 * subscriber counts and oes_gate_reconcile(), which recomputes from
	 * those counts and the strict settings which hooks anyone needs; it
	 * is taken with no other OES lock held, and the gate never takes the
	 * global OES lock, which the delivery task holds for each event.
	 */
	struct sx		sc_gate_sx;
	counter_u64_t		sc_gate_passes;	/* Hook entries past a gate */
	uint64_t		sc_gate_reconciles; /* sc_gate_sx */
};

extern struct oes_softc oes_softc;

/*
 * Base exclusion: is p excluded from OES (P2_CAP_EXCLUDED; Capsule,
 * SwitchBoard, Core units)?  One load; p_flag2 of the acting process
 * changes only at its own exec, a trace start or an attach of a pre-exec
 * child, so a stale read costs at most one event more or fewer at the
 * moment of the change.
 */
static __inline bool
oes_proc_excluded(struct proc *p)
{

	return (__predict_false(p != NULL &&
	    (atomic_load_int(&p->p_flag2) & P2_CAP_EXCLUDED) != 0));
}
#define	oes_subject_excluded()	oes_proc_excluded(curthread->td_proc)

#define OES_LOCK()		mtx_lock(&oes_softc.sc_mtx)
#define OES_UNLOCK()		mtx_unlock(&oes_softc.sc_mtx)
#define OES_LOCK_ASSERT()	mtx_assert(&oes_softc.sc_mtx, MA_OWNED)

struct oes_mute_path_entry;
LIST_HEAD(oes_mute_path_list, oes_mute_path_entry);

/*
 * Forward declarations for UID/GID mute lists
 */
struct oes_mute_uid_entry;
struct oes_mute_gid_entry;
LIST_HEAD(oes_mute_uid_list, oes_mute_uid_entry);
LIST_HEAD(oes_mute_gid_list, oes_mute_gid_entry);

/*
 * Process mute hash table
 */
#define OES_MUTE_PROC_BUCKETS	64

struct oes_mute_entry;
LIST_HEAD(oes_mute_bucket, oes_mute_entry);

/*
 * Decision cache entry
 */
#define OES_CACHE_BUCKETS	64

struct oes_cache_entry {
	LIST_ENTRY(oes_cache_entry) ece_link;
	TAILQ_ENTRY(oes_cache_entry) ece_lru;
	oes_cache_key_t	ece_key;
	oes_auth_result_t ece_result;
	struct timespec	ece_expires;
};

LIST_HEAD(oes_cache_bucket, oes_cache_entry);
TAILQ_HEAD(oes_cache_lru, oes_cache_entry);

/*
 * The processes that act as a client: its readers (oes(4), "A client's own
 * processes"; oes-no-self-events.md).  An event whose subject is a reader
 * is never delivered to that client.  A process joins at open (the opener),
 * at read, write (an AUTH response), poll, kevent registration and
 * OES_IOC_JOIN; it is keyed by (pid, uniqueid, imageid), so pid reuse cannot
 * alias and membership ends at exec.
 *
 * Bound: every entry is a process that did a consuming operation on this
 * client's open file through a descriptor of it, in the image it ran then.
 * An entry whose process has exited or exec'd (dead) is kept until the
 * events queued for deferred delivery before it was seen dead have been
 * delivered, so that they are still matched against it (review D1), and
 * is dropped by the first join after that (or_drop_after; no join waits
 * for delivery).  So ors_count is at most the number of distinct processes
 * that consumed the file since their last exec, plus the dead entries
 * seen by the last join whose events were still queued then; every join
 * adds at most one entry.  There is no fixed capacity: each join replaces
 * the array by one sized for the kept entries plus the caller (M_WAITOK on
 * the reader path, never in dispatch); a join happens once per process and
 * image.
 *
 * Published with atomic_store_rel_ptr() under ec_readers_lock and read with
 * atomic_load_acq_ptr() inside global_epoch_preempt; a replaced array is freed
 * by epoch_call().
 */
struct oes_reader {
	pid_t			or_pid;
	bool			or_answer;	/* can answer AUTH: FWRITE and
						   CAP_WRITE on its descriptor */
	uint64_t		or_uniqueid;
	uint64_t		or_imageid;
	/*
	 * 0 while the process is live.  Once a join sees it dead: the
	 * sc_defer_queued value then.  The entry is dropped when
	 * sc_defer_done reaches it.
	 */
	uint64_t		or_drop_after;
};
struct oes_readers {
	struct epoch_context	ors_ctx;
	u_int			ors_count;	/* entries, sorted by pid */
	struct oes_reader	ors_r[];
};

/*
 * Per-client state (one per open())
 *
 * Each open() creates a new client with independent subscriptions,
 * event queue, and configuration.
 */
struct oes_client {
	LIST_ENTRY(oes_client)	ec_link;	/* Link in global list */
	struct mtx		ec_mtx;		/* Protects this client */
	uint64_t		ec_id;		/* Unique client ID */
	struct oes_readers	*ec_readers;	/* Epoch-published; see above */
	struct sx		ec_readers_lock; /* Joins only; before pfind's
						    pid hash sx and PROC_LOCK */
	pid_t			ec_owner_pid;	/* Owner pid (open()) */
	uint64_t		ec_owner_uniqueid;	/* Owner's p_uniqueid */
	uint64_t		ec_scope_marker;	/* Inherited descendants marker */
	uint32_t		ec_scope;	/* OES_SCOPE_* visibility */
	LIST_ENTRY(oes_client)	ec_jail_link;	/* sc_jail_clients */
	struct prison		*ec_jail_pr;	/* Held; NULL if none or dead */
	uint32_t		ec_jail_flags;	/* NOCHILDREN, INBOUND, DEAD */
	uint32_t		ec_jail_state;	/* EC_JAIL_*; sc_mtx */
	int			ec_jail_jid;	/* As the setter named the jail */
	struct prison		*ec_jail_setter_pr; /* Held; NULL: host, or removed */
	char			ec_jail_name[MAXHOSTNAMELEN]; /* Likewise */
	uint32_t		ec_mode;	/* OES_MODE_* */
	uint32_t		ec_default_deadline_ms; /* Default AUTH deadline */
	uint32_t		ec_deadline_miss_mode; /* OES_DEADLINE_MISS_* */
	uint32_t		ec_deadline_min_ms[128]; /* Per-AUTH-event floor */
	uint32_t		ec_deadline_max_ms[128]; /* Per-AUTH-event cap; 0=default */
	uint64_t		ec_subscriptions[4]; /* [0,1]=AUTH (128b), [2,3]=NOTIFY (128b) */
	uint32_t		ec_flags;	/* EC_FLAG_* */
	/*
	 * What this client contributes to the idle gate's counts (oes_mac.c):
	 * the subscriptions and cache use last accounted.  sc_gate_sx.
	 */
	uint64_t		ec_gate_subs[4];
	u_int			ec_gate_cache;	/* 1: cache use published (sc_gate_sx) */
	uint32_t		ec_mute_invert;	/* OES_MUTE_INVERT_* */

	/* Event queue */
	TAILQ_HEAD(, oes_pending) ec_pending;	/* Pending events */
	TAILQ_HEAD(, oes_pending) ec_delivered;	/* Delivered AUTH events */
	uint32_t		ec_queue_count;	/* Current queue depth */
	uint32_t		ec_queue_max;	/* Max queue size */
	uint32_t		ec_queue_bytes;	/* Current queued bytes */
	uint32_t		ec_queue_highwater; /* Peak queue depth */
	uint64_t		ec_global_seq_num; /* Includes attempted deliveries */
	uint64_t		ec_event_seq[2][128]; /* AUTH/NOTIFY by event index */
	struct selinfo		ec_selinfo;	/* For poll/select/kqueue */

	/* Process muting (hash table by pid) */
	struct oes_mute_bucket ec_muted[OES_MUTE_PROC_BUCKETS];
	struct oes_mute_path_list ec_muted_paths;	/* Muted paths */
	struct oes_mute_path_list ec_muted_targets;	/* Muted target paths */
	uint32_t		ec_muted_proc_count;	/* Muted process count */
	uint32_t		ec_muted_path_count;	/* Muted path count */
	uint32_t		ec_muted_target_count;	/* Muted target count */

	/* Decision cache */
	struct oes_cache_bucket ec_cache[OES_CACHE_BUCKETS];
	struct oes_cache_lru	ec_cache_lru;
	uint32_t		ec_cache_entries;
	uint32_t		ec_cache_max;

	/* UID/GID muting */
	struct oes_mute_uid_list ec_muted_uids;
	struct oes_mute_gid_list ec_muted_gids;
	uint32_t		ec_muted_uid_count;
	uint32_t		ec_muted_gid_count;

	/* Statistics */
	uint64_t		ec_events_received;
	uint64_t		ec_events_dropped;
	/*
	 * Events lost and not yet reported (OES_EVENT_NOTIFY_LOST, read
	 * first): at this client's queue, and never sent to any client, as
	 * credited from sc_lost against the snapshots below.  ec_mtx.
	 */
	uint64_t		ec_lost_queue;
	uint64_t		ec_lost_unsent;
	uint64_t		ec_lost_seen_total;
	uint64_t		ec_lost_seen[2][OES_EVENT_INDEX_COUNT];
	uint64_t		ec_auth_timeouts;
	uint64_t		ec_auth_allowed;
	uint64_t		ec_auth_denied;
	uint64_t		ec_cache_hits;
	uint64_t		ec_cache_misses;
	uint64_t		ec_cache_evictions;
	uint64_t		ec_cache_expired;
};

/* Client flags */
#define EC_FLAG_CLOSING		0x0001	/* Client is closing */
/*	0x0002		   was EC_FLAG_MUTED_SELF (self-mute); free */
#define EC_FLAG_MODE_SET	0x0004	/* Mode has been explicitly set */
#define EC_FLAG_SCOPE_SETTING	0x0008	/* Scope credential update in flight */
#define EC_FLAG_CACHE_USED	0x0010	/* Has added a cache entry; never cleared */

/*
 * Jail scope teardown (ec_jail_state).  The jail's remove method only marks
 * the scope ENDING; the deferred delivery task turns that into FINISHING,
 * delivers every event that was queued for it until then, and only then
 * ends the scope.  See oes_defer_task_fn().
 */
#define EC_JAIL_ENDING		0x0001	/* Jail removed, not yet claimed */
#define EC_JAIL_FINISHING	0x0002	/* Claimed by the delivery task */

/* Mute inversion flags */
#define EC_MUTE_INVERT_PROCESS	0x0001	/* Process mute inversion */
#define EC_MUTE_INVERT_PATH	0x0002	/* Path mute inversion */
#define EC_MUTE_INVERT_TARGET	0x0004	/* Target path mute inversion */

#define EC_LOCK(ec)		mtx_lock(&(ec)->ec_mtx)
#define EC_UNLOCK(ec)		mtx_unlock(&(ec)->ec_mtx)
#define EC_LOCK_ASSERT(ec)	mtx_assert(&(ec)->ec_mtx, MA_OWNED)

/*
 * String table builder for variable-length message construction.
 *
 * Strings are appended after sizeof(oes_message_t) in the same
 * allocation as oes_pending.  Offsets are relative to the start
 * of oes_message_t.
 */
struct oes_strtab {
	uint32_t	st_off;		/* Next write offset (from msg start) */
	uint32_t	st_max;		/* Max message size */
};

/* Nested scope markers inherited through credential labels. */
#define OES_SCOPE_MARKERS_MAX	64

/*
 * Pending event (in client queue)
 *
 * Variable-size: the allocation extends past ep_msg to hold the
 * string table.  ep_msg.em_size records the total message size.
 * ep_msg MUST be the last field.
 */
struct oes_pending {
	TAILQ_ENTRY(oes_pending) ep_link;	/* Link in client queue */
	uint32_t		ep_flags;	/* EP_FLAG_* */
	int			ep_refcount;	/* Reference count */
	uint64_t		ep_client_id;	/* AUTH client ID */
	uint32_t		ep_deadline_miss_mode; /* OES_DEADLINE_MISS_* */

	/* For AUTH events: response handling */
	struct mtx		ep_mtx;		/* Protects response state */
	struct cv		ep_cv;		/* Wait for response */
	bool			ep_responded;	/* Response received */
	oes_auth_result_t	ep_result;	/* Response value */
	uint32_t		ep_allowed_flags; /* Flags-based: allowed flags */
	uint32_t		ep_denied_flags;  /* Flags-based: denied flags */
	bool			ep_has_flag_response; /* Explicit flags mask supplied */
	struct timespec		ep_deadline;	/* Absolute deadline */
	struct oes_auth_group	*ep_group;	/* AUTH arbitration group */
	uint64_t		ep_scope_markers[OES_SCOPE_MARKERS_MAX];
	uint8_t			ep_scope_count;	/* Valid inherited markers */

	/*
	 * Jail of the subject thread and, for NOTIFY events aimed at another
	 * process, of that process, as they were when the event was
	 * generated.  Recorded only while a jail-scoped client exists and
	 * only on the event built by the generating thread, never on
	 * per-client clones.  Each is a held reference unless it is prison0,
	 * which cannot go away.
	 */
	struct prison		*ep_subject_pr;
	struct prison		*ep_target_pr;

	/*
	 * While on sc_defer: the producer's uidinfo (held) and the bytes
	 * charged to it and to sc_defer_bytes; returned on dequeue.
	 */
	struct uidinfo		*ep_defer_uip;
	u_long			ep_defer_charge;

	/* Variable-length message - MUST be last */
	oes_message_t		ep_msg;
};

/*
 * Pending event flags.  Once an event is queued, EXPIRED is set under ep_mtx
 * and DELIVERED changes under the client's ec_mtx, so both use atomic(9).
 */
#define EP_FLAG_AUTH		0x0001	/* This is an AUTH event */
#define EP_FLAG_DELIVERED	0x0002	/* Delivered to userspace */
#define EP_FLAG_EXPIRED		0x0004	/* Deadline expired */
#define EP_FLAG_SIGNAL_RESERVE	0x0008	/* Allocated from signal capture zone */
#define EP_FLAG_FAIL_OPEN	0x0010	/* Strict knobs and fail-closed deadlines
					   do not deny this event (an exec by
					   an excluded launcher) */

/*
 * Muted process entry
 *
 * If all em_events[] are 0, all events are muted.
 * Otherwise, only events with bits set in em_events are muted.
 * Layout: [0,1]=AUTH (128 bits), [2,3]=NOTIFY (128 bits)
 */
struct oes_mute_entry {
	LIST_ENTRY(oes_mute_entry) em_link;
	pid_t			em_pid;		/* Muted PID */
	uint64_t		em_uniqueid;	/* p_uniqueid (never reused) */
	uint64_t		em_events[4];	/* [0,1]=AUTH, [2,3]=NOTIFY */
};

/*
 * Muted path entry
 *
 * If all emp_events[] are 0, all events are muted.
 * Otherwise, only events with bits set in emp_events are muted.
 * Layout: [0,1]=AUTH (128 bits), [2,3]=NOTIFY (128 bits)
 */
struct oes_mute_path_entry {
	LIST_ENTRY(oes_mute_path_entry) emp_link;
	char			emp_path[MAXPATHLEN];
	size_t			emp_len;
	uint32_t		emp_type;	/* OES_MUTE_PATH_* */
	uint64_t		emp_events[4];	/* [0,1]=AUTH, [2,3]=NOTIFY */
	/* Token for matching when path resolution fails */
	uint64_t		emp_ino;	/* Inode number */
	uint64_t		emp_dev;	/* Device number */
	bool			emp_has_token;	/* Token is valid */
};

/*
 * Muted UID entry (dynamically allocated)
 */
struct oes_mute_uid_entry {
	LIST_ENTRY(oes_mute_uid_entry) emu_link;
	uid_t			emu_uid;
};

/*
 * Muted GID entry (dynamically allocated)
 */
struct oes_mute_gid_entry {
	LIST_ENTRY(oes_mute_gid_entry) emg_link;
	gid_t			emg_gid;
};

/*
 * Process mute hash helper
 */
static __inline uint32_t
oes_mute_proc_bucket(pid_t pid)
{

	return ((uint32_t)pid & (OES_MUTE_PROC_BUCKETS - 1));
}

/*
 * Jail scope membership.  Prisons are compared by address, never by jid or
 * name: the scope holds a reference on its prison and the event holds one
 * on each of its own, so neither can be mistaken for a later jail and the
 * parent chain walked by prison_ischild() stays in place.
 */
static __inline bool
oes_jail_scope_contains(struct prison *scope, uint32_t flags,
    struct prison *pr)
{

	if (pr == scope)
		return (true);
	if ((flags & OES_JAIL_SCOPE_NOCHILDREN) != 0)
		return (false);
	return (prison_ischild(scope, pr));
}

static __inline bool
oes_jail_scope_match(struct prison *scope, uint32_t flags,
    struct prison *subject, struct prison *target)
{

	if (scope == NULL)
		return (false);
	if (subject != NULL && oes_jail_scope_contains(scope, flags, subject))
		return (true);
	return ((flags & OES_JAIL_SCOPE_INBOUND) != 0 && target != NULL &&
	    oes_jail_scope_contains(scope, flags, target));
}

/*
 * Subscription bitmap helpers
 *
 * AUTH events use ec_subscriptions[0,1], NOTIFY uses ec_subscriptions[2,3]
 * Each category has 128 bits (2 x 64-bit words).
 */
static __inline bool
oes_client_subscribed(struct oes_client *ec, oes_event_type_t event)
{
	int base = OES_EVENT_IS_NOTIFY(event) ? 2 : 0;
	int bit = event & 0x0FFF;
	int word = bit / 64;
	int shift = bit % 64;

	if (bit >= 128)
		return (false);
	return ((ec->ec_subscriptions[base + word] & (1ULL << shift)) != 0);
}

static __inline void
oes_client_subscribe(struct oes_client *ec, oes_event_type_t event)
{
	int base = OES_EVENT_IS_NOTIFY(event) ? 2 : 0;
	int bit = event & 0x0FFF;
	int word = bit / 64;
	int shift = bit % 64;

	if (bit < 128)
		ec->ec_subscriptions[base + word] |= (1ULL << shift);
}

static __inline void
oes_client_unsubscribe(struct oes_client *ec, oes_event_type_t event)
{
	int base = OES_EVENT_IS_NOTIFY(event) ? 2 : 0;
	int bit = event & 0x0FFF;
	int word = bit / 64;
	int shift = bit % 64;

	if (bit < 128)
		ec->ec_subscriptions[base + word] &= ~(1ULL << shift);
}

static __inline void
oes_client_unsubscribe_all(struct oes_client *ec)
{
	ec->ec_subscriptions[0] = 0;
	ec->ec_subscriptions[1] = 0;
	ec->ec_subscriptions[2] = 0;
	ec->ec_subscriptions[3] = 0;
}

/*
 * Validate that an event type is a defined enum value.
 * Defined in oes_event.c to avoid duplicating 100+ lines per TU.
 */
bool	oes_event_is_valid(oes_event_type_t ev);

/*
 * Valid event bitmaps.
 *
 * These define which bits correspond to real enum values.
 * Used to mask bitmap subscribe inputs, expand "mute all" correctly,
 * and validate cache keys.
 *
 * AUTH: bits 1-34 (EXEC..RELABEL), 41-42 (SWAPON, SWAPOFF),
 *   43-50 (FILE_READ, FILE_STAT, FILE_WRITE..FILE_MMAP)
 * NOTIFY: bits 1-4,6-9,11,13-63 (low), 64-76 (high)
 *   Gaps at bits 0, 5, 10, 12 (no NOTIFY events defined there)
 */
#define OES_VALID_AUTH_LO	OES_AUTH_EVENT_MASK_LO
#define OES_VALID_AUTH_HI	OES_AUTH_EVENT_MASK_HI
#define OES_VALID_NOTIFY_LO	OES_NOTIFY_EVENT_MASK_LO
#define OES_VALID_NOTIFY_HI	OES_NOTIFY_EVENT_MASK_HI

/*
 * Map AUTH event type to its NOTIFY counterpart.
 * Defined in oes_event.c.
 */
oes_event_type_t oes_auth_to_notify(oes_event_type_t auth_event);

/* Deferred NOSLEEP notify delivery task handler (oes_mac.c). */
void	oes_defer_task_fn(void *arg, int pending);

/*
 * Convert vnode type to EF_TYPE_*
 */
static __inline uint8_t
oes_vtype_to_eftype(int vt)
{
	switch (vt) {
	case VREG:	return (EF_TYPE_REG);
	case VDIR:	return (EF_TYPE_DIR);
	case VLNK:	return (EF_TYPE_LNK);
	case VCHR:	return (EF_TYPE_CHR);
	case VBLK:	return (EF_TYPE_BLK);
	case VFIFO:	return (EF_TYPE_FIFO);
	case VSOCK:	return (EF_TYPE_SOCK);
	default:	return (EF_TYPE_UNKNOWN);
	}
}

/*
 * Function prototypes - oes_dev.c
 */
int	oes_dev_attach(void);

/*
 * Function prototypes - oes_client.c
 */
struct oes_client *oes_client_alloc(void);
void	oes_client_free(struct oes_client *ec);
int	oes_client_subscribe_events(struct oes_client *ec,
	    oes_event_type_t *events, size_t count, uint32_t flags);
int	oes_client_subscribe_bitmap(struct oes_client *ec,
	    const uint64_t auth_bitmap[2], const uint64_t notify_bitmap[2],
	    uint32_t flags);
void	oes_client_get_subscriptions(struct oes_client *ec,
	    uint64_t auth_bitmap[2], uint64_t notify_bitmap[2]);
int	oes_client_set_scope(struct oes_client *ec, uint32_t scope);
void	oes_client_get_scope(struct oes_client *ec, uint32_t *scope);
int	oes_client_set_jail_scope(struct oes_client *ec, struct thread *td,
	    const struct oes_jail_scope_args *args);
int	oes_client_get_jail_scope(struct oes_client *ec, struct thread *td,
	    struct oes_jail_scope_args *args);
struct prison *oes_client_jail_detach_locked(struct oes_client *ec);
bool	oes_client_observes_token(const struct oes_client *ec,
	    const oes_proc_token_t *token);
int	oes_client_set_mode(struct oes_client *ec, uint32_t mode,
	    uint32_t default_deadline_ms, uint32_t queue_size);
void	oes_client_get_mode(struct oes_client *ec, uint32_t *mode,
	    uint32_t *default_deadline_ms, uint32_t *queue_size);
int	oes_client_set_deadline_bound(struct oes_client *ec,
	    oes_event_type_t event, uint32_t milliseconds, bool minimum);
int	oes_client_get_deadline_bound(struct oes_client *ec,
	    oes_event_type_t event, uint32_t *milliseconds, bool minimum);
uint32_t oes_client_effective_deadline_locked(struct oes_client *ec,
	    oes_event_type_t event);
bool	oes_client_is_muted(struct oes_client *ec, struct proc *p,
	    oes_event_type_t event);
bool	oes_client_is_muted_by_token(struct oes_client *ec,
	    const oes_proc_token_t *token, oes_event_type_t event);
bool	oes_client_is_path_muted(struct oes_client *ec, const char *path,
	    bool target, oes_event_type_t event);
bool	oes_client_is_token_muted(struct oes_client *ec, uint64_t ino,
	    uint64_t dev, bool target, oes_event_type_t event);
int	oes_client_mute(struct oes_client *ec, oes_proc_token_t *token,
	    uint32_t flags);
int	oes_client_unmute(struct oes_client *ec, oes_proc_token_t *token);
int	oes_client_mute_path(struct oes_client *ec, const char *path,
	    uint32_t type, bool target);
int	oes_client_unmute_path(struct oes_client *ec, const char *path,
	    uint32_t type, bool target);
int	oes_client_set_mute_invert(struct oes_client *ec, uint32_t type,
	    bool invert);
int	oes_client_get_mute_invert(struct oes_client *ec, uint32_t type,
	    uint32_t *invert);
int	oes_client_set_deadline_miss_mode(struct oes_client *ec, uint32_t mode);
int	oes_client_get_deadline_miss_mode(struct oes_client *ec, uint32_t *mode);
void	oes_client_get_stats(struct oes_client *ec, struct oes_stats *stats);

/* Per-event-type muting */
int	oes_client_mute_events(struct oes_client *ec, oes_proc_token_t *token,
	    uint32_t flags, const oes_event_type_t *events, size_t count);
int	oes_client_unmute_events(struct oes_client *ec, oes_proc_token_t *token,
	    uint32_t flags, const oes_event_type_t *events, size_t count);
int	oes_client_mute_path_events(struct oes_client *ec, const char *path,
	    uint32_t type, bool target, const oes_event_type_t *events,
	    size_t count);
int	oes_client_unmute_path_events(struct oes_client *ec, const char *path,
	    uint32_t type, bool target, const oes_event_type_t *events,
	    size_t count);

/* Query muted lists */
int	oes_client_get_muted_processes(struct oes_client *ec,
	    struct oes_muted_process_entry *entries, size_t count,
	    size_t *actual);
int	oes_client_get_muted_paths(struct oes_client *ec,
	    struct oes_muted_path_entry *entries, size_t count,
	    size_t *actual, bool target);

/* Unmute all */
void	oes_client_unmute_all_processes(struct oes_client *ec);
void	oes_client_unmute_all_paths(struct oes_client *ec, bool target);

/* UID/GID muting */
int	oes_client_mute_uid(struct oes_client *ec, uid_t uid);
int	oes_client_unmute_uid(struct oes_client *ec, uid_t uid);
int	oes_client_mute_gid(struct oes_client *ec, gid_t gid);
int	oes_client_unmute_gid(struct oes_client *ec, gid_t gid);
void	oes_client_unmute_all_uids(struct oes_client *ec);
void	oes_client_unmute_all_gids(struct oes_client *ec);
bool	oes_client_is_uid_muted(struct oes_client *ec, uid_t uid);
bool	oes_client_is_gid_muted(struct oes_client *ec, gid_t gid);

/*
 * Function prototypes - oes_cache.c
 */
void	oes_cache_init(struct oes_client *ec);
void	oes_cache_destroy(struct oes_client *ec);
int	oes_client_cache_add(struct oes_client *ec,
	    const oes_cache_entry_t *entry);
int	oes_client_cache_remove(struct oes_client *ec,
	    const oes_cache_key_t *key);
void	oes_client_cache_clear(struct oes_client *ec);
bool	oes_cache_invalidate_token(const oes_file_token_t *token);
void	oes_cache_invalidate_all(void);
bool	oes_client_cache_lookup(struct oes_client *ec,
	    const struct oes_pending *ep, oes_auth_result_t *result);

/*
 * Function prototypes - oes_event.c
 */
struct oes_pending *oes_pending_alloc(oes_event_type_t event, struct proc *p);
void	oes_signal_reserve_prepare(void);
struct oes_pending *oes_pending_alloc_signal(struct proc *p);
struct oes_pending *oes_pending_alloc_exit(struct proc *p, int *xexitp);
void	oes_pending_free(struct oes_pending *ep);
struct oes_pending *oes_pending_compact(struct oes_pending *ep);
u_long	oes_pending_charge(const struct oes_pending *ep);
void	oes_pending_hold(struct oes_pending *ep);
void	oes_pending_rele(struct oes_pending *ep);
int	oes_event_enqueue(struct oes_client *ec, struct oes_pending *ep);
void	oes_event_note_drop(struct oes_client *ec, oes_event_type_t event);
void	oes_client_lost_fold(struct oes_client *ec, bool all);
void	oes_event_lost_unsent(oes_event_type_t event);
bool	oes_client_lost_pending(struct oes_client *ec);
struct oes_pending *oes_event_dequeue(struct oes_client *ec);
int	oes_event_respond(struct oes_client *ec, uint64_t msg_id,
	    oes_auth_result_t result);
int	oes_event_respond_flags(struct oes_client *ec, uint64_t msg_id,
	    oes_auth_result_t result, uint32_t allowed_flags,
	    uint32_t denied_flags);
void	oes_event_handle_timeout(struct oes_pending *ep);
struct oes_pending *oes_pending_clone(const struct oes_pending *src, int mflags);

struct oes_auth_group *oes_auth_group_alloc(int mflags);
void	oes_auth_group_hold(struct oes_auth_group *ag);
void	oes_auth_group_rele(struct oes_auth_group *ag);
void	oes_auth_group_add_pending(struct oes_auth_group *ag);
void	oes_auth_group_cancel_pending(struct oes_auth_group *ag);
void	oes_auth_group_mark_response(struct oes_auth_group *ag,
	    oes_auth_result_t result);
int	oes_auth_group_wait(struct oes_auth_group *ag,
	    struct oes_pending **eps, size_t count);
void	oes_set_auth_deadline(struct oes_pending *ep, uint32_t deadline_ms);

/*
 * Function prototypes - oes_mac.c (MAC policy integration)
 */
int	oes_mac_policy_init(void);
int	oes_mac_attach(void);
void	oes_gate_reconcile(void);
void	oes_gate_client_update(struct oes_client *ec, bool gone);
#ifdef MAC_CAPABILITY_TEST_PERMISSIVE
int	oes_client_test_reader_entries(struct oes_client *ec,
	    struct oes_test_reader_entries *a);
#endif
bool	oes_gate_cache_in_use(void);
void	oes_gate_set_strict(int *knob, int value);
void	oes_readers_enter(struct epoch_tracker *);
void	oes_readers_exit(struct epoch_tracker *);
#define	OES_READER_NONE		0
#define	OES_READER_READ		1	/* a reader that cannot answer */
#define	OES_READER_ANSWER	2	/* a reader that can answer AUTH */
int	oes_client_is_reader(struct oes_client *, const oes_process_t *);
#define	OES_JOIN_READ		0	/* read, poll, kevent */
#define	OES_JOIN_ANSWER		1	/* write(2) of a response */
#define	OES_JOIN_CHECK		2	/* open, OES_IOC_JOIN */
void	oes_client_join(struct oes_client *, struct thread *, struct file *,
	    int);
bool	oes_process_is_reader(const oes_process_t *);
const char *oes_proc_get_exec_path(struct proc *p, uint32_t *meta_flags);

/*
 * String table helpers
 */
void	oes_strtab_init(struct oes_strtab *st);
uint32_t oes_strtab_add(struct oes_strtab *st, void *msg_base,
	    const char *str);
uint32_t oes_strtab_add_buf(struct oes_strtab *st, void *msg_base,
	    const void *data, size_t len);

/*
 * Helpers to fill process/file info.
 * strtab is used to append path strings to the message's string table.
 */
void	oes_fill_process(oes_process_t *ep, struct proc *p,
	    struct ucred *cred, struct oes_strtab *st, void *msg_base);
void	oes_fill_process_cred(oes_process_t *ep, struct ucred *cred,
	    struct oes_strtab *st, void *msg_base);
void	oes_fill_process_abi(oes_process_t *ep, struct proc *p);
void	oes_fill_file(oes_file_t *ef, struct vnode *vp, struct ucred *cred,
	    struct oes_strtab *st, void *msg_base);
/*
 * Fill from the identity a DescriptorQueue controller presents for a served
 * descriptor (fp->f_type == DTYPE_DQ).  Also reports the object id and the
 * controller's image id (audit_token(3)) when the pointers are given.  Returns the
 * dq_file_ident() error; ENOTTY when the kernel has no dq device.
 */
struct file;
int	oes_fill_file_presented(oes_file_t *ef, struct file *fp,
	    struct oes_strtab *st, void *msg_base, uint64_t *objectp,
	    uint64_t *imageidp);
int	oes_scope_mark_current(pid_t owner_pid, uint64_t *markerp);
void	oes_scope_snapshot(struct oes_pending *ep);
void	oes_pending_set_target_prison(struct oes_pending *ep,
	    struct proc *target);

/*
 * Sysctl variables
 */
SYSCTL_DECL(_security_oes);

#ifdef MAC_CAPABILITY_TEST_PERMISSIVE
/* Test kernels only: mac_capability_testissuer.c. */
void	mac_capability_test_issuer_oes_defer_park(void);
void	mac_capability_test_issuer_oes_gate_park(void);
void	mac_capability_test_issuer_oes_gate_release(void);
void	mac_capability_test_issuer_oes_read_park(void);
#endif

extern int oes_debug;
extern int oes_default_deadline;
extern int oes_default_deadline_miss_mode;
extern int oes_auth_fail_closed;
extern int oes_require_auth_clients;
extern int oes_default_queue_size;
extern int oes_max_clients;
extern int oes_cache_max_entries;
extern char oes_default_muted_paths[];
extern char oes_default_muted_paths_literal[];

/*
 * Debug macros
 */
#define OES_DEBUG(fmt, ...)	do {				\
	if (oes_debug)						\
		printf("oes: " fmt "\n", ##__VA_ARGS__);	\
} while (0)

#define OES_WARN(fmt, ...)	\
	printf("oes: WARNING: " fmt "\n", ##__VA_ARGS__)

#define OES_ERR(fmt, ...)	\
	printf("oes: ERROR: " fmt "\n", ##__VA_ARGS__)

#endif /* _KERNEL */

#endif /* !_SECURITY_OES_INTERNAL_H_ */
