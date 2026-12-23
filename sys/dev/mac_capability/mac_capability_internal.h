/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * mac_capability — framework internals.  Not for service modules.
 */

#ifndef _DEV_MAC_CAPABILITY_MAC_CAPABILITY_INTERNAL_H_
#define _DEV_MAC_CAPABILITY_MAC_CAPABILITY_INTERNAL_H_

#ifdef _KERNEL

#include "mac_capability.h"

#include <sys/queue.h>
#include <sys/cap_authority.h>
#include <sys/event.h>
#include <sys/counter.h>
#include <sys/taskqueue.h>
#include <sys/_task.h>
#include <vm/uma.h>

/* Framework-internal limits. */
#define	MAC_CAPABILITY_MAX_QUEUED		MAC_CAPABILITY_DEFAULT_QUEUE_DEPTH
					/* default RX queue depth */
#define	MAC_CAPABILITY_MAX_QUEUE_DEPTH	4096	/* max configurable queue depth */
#define	MAC_CAPABILITY_MAX_TX_LIMIT	4096	/* max configurable TX soft limit */
#define	MAC_CAPABILITY_TX_HARD_MULT	4	/* TX hard limit = queue_depth * this */
#define	MAC_CAPABILITY_DEF_INSTANCE_LIMIT	1024	/* default instances per service */
#define	MAC_CAPABILITY_MAX_INSTANCES	(1024 * 1024) /* max instances per service */
#define	MAC_CAPABILITY_MAX_SVC_THREADS	4	/* max taskqueue threads per service */

/*
 * Fixed-size message — 16384 bytes (4 pages).
 *
 * Layout:
 *   Header:  queue linkage, metadata, 32 fd slots  (2KB reserved)
 *   Payload: inline data buffer                     (14KB)
 *
 * The entire message is a single UMA slab allocation.
 * No malloc for payload or fd arrays.  Anything larger
 * than the payload area must be sent via an attached fd
 * (shared memory).
 */
/*
 * The UMA zone allocates sizeof(struct mac_capability_msg) + MAC_CAPABILITY_MSG_PAYLOAD_SIZE.
 * MAC_CAPABILITY_MSG_PAYLOAD_SIZE is the usable payload area for user data.
 * Anything larger must be sent via an attached fd (shared memory).
 */
#define	MAC_CAPABILITY_MSG_PAYLOAD_SIZE	14336
/*
 * Messages whose payload fits come from a smaller zone, so a queued request
 * pins ~3 KiB rather than ~16 KiB and its item stays cache-resident.
 */
#define	MAC_CAPABILITY_MSG_SMALL_PAYLOAD	1024

struct mac_capability_msg_fdset {
	struct file	*fds[MAC_CAPABILITY_MAX_FDS];
	struct filecaps	fcaps[MAC_CAPABILITY_MAX_FDS];
	uint8_t		xfer_state[MAC_CAPABILITY_MAX_FDS];
	uint8_t		cloexec_state[MAC_CAPABILITY_MAX_FDS];
	uint8_t		clofork_state[MAC_CAPABILITY_MAX_FDS];
	uint8_t		fde_flags[MAC_CAPABILITY_MAX_FDS];
};

struct mac_capability_msg {
	/* Queue linkage. */
	STAILQ_ENTRY(mac_capability_msg) cm_link;

	/* Message metadata — kernel-stamped, unforgeable. */
	struct mac_capability_process_stamp cm_process;
	struct cap_authority_stamp cm_auth_stamp;
	struct cap_authority *cm_authority; /* Pins queued sender authority. */
	uint64_t	cm_badge;
	uint64_t	cm_reply_token;
	struct ucred	*cm_cred;
	uint32_t	cm_datalen;
	uint8_t		cm_nfds;
	uint8_t		cm_abi;		/* SV_ABI_* of sender, 0 if kernel-originated */
	uint32_t	cm_capacity;	/* payload bytes in this zone item */

	/*
	 * Descriptor slots live in a separate record allocated only for
	 * messages that carry descriptors (most carry none), so a plain
	 * message stays small and cheap to clear.
	 */
	struct mac_capability_msg_fdset *cm_fdset;	/* NULL if cm_nfds == 0 */

	/* Inline payload — user data copied directly here. */
	char		cm_data[];  /* sized by UMA zone: MAC_CAPABILITY_MSG_PAYLOAD_SIZE */
};

/* A list of messages detached from an instance queue, freed outside ci_mtx. */
STAILQ_HEAD(mac_capability_msgq, mac_capability_msg);

/* Instance flags (protected by ci_mtx). */
#define	MAC_CAPABILITY_SF_CLOSED		0x0001
#define	MAC_CAPABILITY_SF_REVOKED		0x0002
#define	MAC_CAPABILITY_SF_FINALIZED	0x0004	/* callback claimed */
#define	MAC_CAPABILITY_SF_REVOKE_DONE	0x0010	/* callback returned */
#define	MAC_CAPABILITY_SF_LINKED		0x0008	/* on service's instance list */
#define	MAC_CAPABILITY_SF_DEAD		(MAC_CAPABILITY_SF_CLOSED | MAC_CAPABILITY_SF_REVOKED)

/* Restriction flags — one-way latch, checked in ioctl handler. */
#define	MAC_CAPABILITY_RF_NO_SEND		0x0001
#define	MAC_CAPABILITY_RF_NO_RECV		0x0002
#define	MAC_CAPABILITY_RF_NO_CALL		0x0004
#define	MAC_CAPABILITY_RF_NO_MINT		0x0008

/*
 * A thread sleeping in MAC_CAPABILITY_CHANNEL_CALL for the reply carrying
 * cw_token.  Lives on the caller's stack, linked on ci_callers under ci_mtx;
 * the TX insert paths hand a matching message over through cw_msg and the
 * caller sleeps on &ci_txq, so every existing wakeup (insert, revoke, close)
 * reaches it.
 */
struct mac_capability_call_waiter {
	LIST_ENTRY(mac_capability_call_waiter) cw_link;
	uint64_t	cw_token;
	struct mac_capability_msg *cw_msg;	/* (M) delivered reply */
};

/* Refcounted callback result; holds no instance or service reference. */
struct mac_capability_callback_state {
	u_int cs_refs;
	volatile u_int cs_done;
	/* Watchers to enqueue on completion, or MAC_CAPABILITY_CS_DONE. */
	struct mac_capability_cs_watch * volatile cs_watch;
};
#define	MAC_CAPABILITY_CS_DONE	((struct mac_capability_cs_watch *)1)

/*
 * Instance — one per struct file.  Internal layout.
 *
 * Locking:
 *   (I)   Immutable after creation.
 *   (M)   Protected by ci_mtx.
 *   (R)   Protected by refcount (ci_refcnt).
 *   (A)   Atomic operations only (one-way latch).
 *   (C)   Atomic counter (see mac_capability_instance_rele()).
 *   (L)   Protected by mac_capability_registry_lock (xlock).
 */
struct mac_capability_instance {
	struct mac_capability_service *ci_service;	/* (I) owning service */
	struct mac_capability_callback_state *ci_callback_state; /* (M) lazy */
	LIST_HEAD(, mac_capability_death_watch) ci_death_watches; /* (M) */
	void		*ci_priv;		/* (I) service-private data */
	/* (M) Published once, immutable; owns its software-authority reference. */
	struct cap_authority_binding ci_binding;
	uint64_t	ci_badge;		/* (I) connection badge */

	struct mac_capability_msgq ci_txq;	/* (M) outbound queue */
	int		ci_txqlen;		/* (M) outbound count */
	struct knlist	ci_rknotes;		/* (M) EVFILT_READ knotes */
	/* (M) CHANNEL_CALL callers awaiting a reply, and timed-out tokens. */
	LIST_HEAD(, mac_capability_call_waiter) ci_callers;
	uint64_t	ci_call_cancelled[MAC_CAPABILITY_CALL_CANCELLED];
	u_int		ci_call_ncancelled;	/* (M) ring entries in use */
	u_int		ci_call_cancel_next;	/* (M) next ring slot */

	struct mac_capability_msgq ci_rxq;	/* (M) inbound queue */
	int		ci_rxqlen;		/* (M) inbound count */
	int		ci_rxheld;		/* (M) RX head held by a handler */
	int		ci_rxqlimit;		/* (I) max RX depth */
	struct knlist	ci_wknotes;		/* (M) EVFILT_WRITE knotes */

	struct task	ci_task;		/* (I) taskqueue task */
	bool		ci_dispatching;		/* (M) task scheduled or running */
	bool		ci_kick_pending;	/* (M) retry wakeup raced dispatch */
	struct mtx	ci_mtx;			/* instance lock */
	volatile u_int	ci_refcnt;		/* (R) reference count */
	/*
	 * (C) Threads in mac_capability_instance_wait_refs(): a release wakes
	 * waiters only while one is registered.
	 */
	volatile u_int	ci_refwaiters;
	/*
	 * (C) Releasers still inside mac_capability_instance_rele() after
	 * dropping their reference, plus MAC_CAPABILITY_REL_DRAIN while
	 * mac_capability_instance_free() waits for them to leave.
	 */
	volatile u_int	ci_releasing;
	int		ci_flags;		/* (M) MAC_CAPABILITY_SF_* */
	int		ci_restricted;		/* (A) MAC_CAPABILITY_RF_* one-way latch */
	int		ci_inflight;		/* (M) active handler+call count */
	struct thread	*ci_handler_td;		/* (M) current handler thread */

	LIST_ENTRY(mac_capability_instance) ci_svc_link; /* (L) service list link */
};

#define	MAC_CAPABILITY_SVCF_DESTROYING	0x0001
/* Destroyed and still pinned by instances: on mac_capability_dead_services. */
#define	MAC_CAPABILITY_SVCF_DEAD_LISTED	0x0002

/*
 * Registered service — internal layout.
 *
 * Locking:
 *   (I)   Immutable after mac_capability_service_create.
 *   (L)   Protected by mac_capability_registry_lock (xlock).
 *   (R)   Protected by refcount (csvc_refcnt).
 */
struct mac_capability_service {
	LIST_ENTRY(mac_capability_service) csvc_link;	/* (L) registry list link */
	char		csvc_name[MAC_CAPABILITY_MAXNAME]; /* (I) service name */
	const struct mac_capability_ops *csvc_ops;	/* (I) operation callbacks */
	/*
	 * (I) Which callbacks csvc_ops has, copied at registration.  Every
	 * path that may run on an open descriptor after a destroy (send,
	 * call, GETINFO, kqfilter, receive) tests these, never csvc_ops
	 * itself outside an op_enter bracket: the providing module may have
	 * unloaded.
	 */
	bool		csvc_has_handler;
	bool		csvc_has_call;
	bool		csvc_has_direct_peer;
	bool		csvc_has_txdrain;
	void		*csvc_arg;		/* (I) callback argument */
	LIST_HEAD(, mac_capability_instance) csvc_instances; /* (L) instance list */
	u_int		csvc_admissions;	/* (L) constructors/authorization */
	int		csvc_ninstances;	/* (L) instance count */
	int		csvc_instance_limit;	/* (I) max instances */
	volatile u_int	csvc_refcnt;		/* (R) reference count */
	int		csvc_flags;		/* (L) MAC_CAPABILITY_SVCF_* */
	struct taskqueue *csvc_taskq;		/* (I) async dispatch queue */
	uint32_t	csvc_queue_depth;	/* (I) per-instance RX limit */
	uint32_t	csvc_tx_limit;		/* (I) per-instance TX soft limit */
	uint32_t	csvc_svc_flags;		/* (I) MAC_CAPABILITY_SVC_* from params */
};

/* Globals. */
extern struct sx mac_capability_registry_lock;
LIST_HEAD(mac_capability_service_list, mac_capability_service);
extern struct mac_capability_service_list mac_capability_services;
extern struct mac_capability_service_list mac_capability_dead_services;
extern uma_zone_t mac_capability_instance_zone;
extern uma_zone_t mac_capability_msg_zone;
extern uma_zone_t mac_capability_msg_small_zone;
extern uma_zone_t mac_capability_msg_fdset_zone;
extern counter_u64_t mac_capability_stat_services;
extern counter_u64_t mac_capability_stat_instances;

/* Internal functions. */
/* Caller pins s; returned state must be released, but does not pin s itself. */
struct mac_capability_callback_state *mac_capability_callback_state_get(
	    struct mac_capability_instance *s);
bool	mac_capability_callback_state_done(struct mac_capability_callback_state *cs);
/* Sleep until the callback returned (event driven); caller holds a reference. */
void	mac_capability_callback_state_wait(struct mac_capability_callback_state *cs,
	    const char *wmesg);
/* ci_releasing: the freeing thread waits for releasers to leave. */
#define	MAC_CAPABILITY_REL_DRAIN	0x80000000u
/* Sleep until at most max (1 or 2) references remain; caller holds one. */
void	mac_capability_instance_wait_refs(struct mac_capability_instance *s,
	    u_int max, const char *wmesg);
void	mac_capability_callback_state_rele(struct mac_capability_callback_state *cs);
/* Caller holds ci_mtx and owns FINALIZED; publish completed rollback/callback. */
void	mac_capability_revoke_done_locked(struct mac_capability_instance *s);
/* Set CLOSED or REVOKED under ci_mtx; runs the death hook on the first. */
void	mac_capability_instance_mark_dead_locked(struct mac_capability_instance *s,
	    int flag);
/* Caller owns FINALIZED and keeps the instance/service alive through return. */
void	mac_capability_revoke_callback(struct mac_capability_instance *s,
	    enum mac_capability_revoke_reason reason);
int	mac_capability_init(void);
void	mac_capability_uninit(void);
struct mac_capability_service *mac_capability_service_lookup(const char *name);
struct mac_capability_msg *mac_capability_msg_get(size_t datalen, int nfds);
void	mac_capability_msg_free(struct mac_capability_msg *msg);
struct mac_capability_instance *mac_capability_instance_init(struct mac_capability_service *svc,
	    uint64_t badge);
void	mac_capability_instance_free(struct mac_capability_instance *s);
int	mac_capability_service_enter_locked(struct mac_capability_service *svc);
int	mac_capability_service_enter(struct mac_capability_service *svc);
void	mac_capability_service_exit(struct mac_capability_service *svc);
int	mac_capability_service_reserve(struct mac_capability_service *svc);
void	mac_capability_service_unreserve(struct mac_capability_service *svc);
int	mac_capability_instance_link(struct mac_capability_service *svc, struct mac_capability_instance *s);
int	mac_capability_instance_create(struct mac_capability_service *svc, struct thread *td,
	    uint64_t badge, int *fdp);
void	mac_capability_dispatch_task(void *context, int pending);
/*
 * Before a message is placed on s's TX queue (ci_mtx held): hand it to a
 * CHANNEL_CALL waiter for its token (MAC_CAPABILITY_TX_TAKEN), mark it for
 * discard as the late reply to a timed-out call (MAC_CAPABILITY_TX_DISCARD;
 * the caller frees it after dropping ci_mtx), or leave it to be queued.
 */
#define	MAC_CAPABILITY_TX_QUEUE		0
#define	MAC_CAPABILITY_TX_TAKEN		1
#define	MAC_CAPABILITY_TX_DISCARD	2
int	mac_capability_call_intercept_locked(struct mac_capability_instance *s,
	    struct mac_capability_msg *msg);
void	mac_capability_call_cancel_locked(struct mac_capability_instance *s,
	    uint64_t token);
void	mac_capability_instance_drain_rxq(struct mac_capability_instance *s,
	    struct mac_capability_msgq *q);
void	mac_capability_free_msgq_deferred(struct mac_capability_msgq *q);
void	mac_capability_reap_init(void);
void	mac_capability_reap_uninit(void);
void	mac_capability_reap_drain(void);
void	mac_capability_service_free(struct mac_capability_service *svc);
extern const struct fileops mac_capability_instance_ops;

#ifdef MAC_CAPABILITY_TEST_PERMISSIVE
/*
 * Test issuers (options MAC_CAPABILITY_TEST_PERMISSIVE, GENERIC-TEST only):
 * mac_capability_authority.c and mac_capability_testissuer.c.  Whoever uses
 * these includes opt_mac_capability.h first.
 */
#define	MAC_CAPABILITY_TEST_ISSUER_NONE		0
#define	MAC_CAPABILITY_TEST_ISSUER_TEST		1
#define	MAC_CAPABILITY_TEST_ISSUER_ANCHORED	2
extern int mac_capability_test_issuer_enabled;	/* the tunable, 0 or 1 */
extern volatile u_int mac_capability_test_issuer_fail_init;
extern volatile u_int mac_capability_test_issuer_fail_count;
extern volatile u_int mac_capability_test_issuer_fail_skip;
int	mac_capability_test_issuer_fail_take(void);
extern volatile u_int mac_capability_test_issuer_oes_trylock_fail;
extern volatile u_int mac_capability_test_issuer_oes_alloc_fail;
/* The OES defer, gate and read hold points; also in oes_internal.h. */
void	mac_capability_test_issuer_oes_defer_park(void);
void	mac_capability_test_issuer_oes_gate_park(void);
void	mac_capability_test_issuer_oes_gate_release(void);
void	mac_capability_test_issuer_oes_read_park(void);
extern volatile u_long mac_capability_test_issuer_created;
extern volatile u_int mac_capability_test_issuer_live;
u_int	mac_capability_test_issuer_state(void);
void	mac_capability_test_issuer_anchor(void);
int	mac_capability_test_issuer_wait_live(u_int);
void	mac_capability_test_issuer_park(pid_t pid, size_t len);
void	mac_capability_test_issuer_fork_park(struct proc *parent);
/* The release park: one pause in instance_rele(), two marks in the free. */
void	mac_capability_test_issuer_rele_park(const void *obj);
void	mac_capability_test_issuer_rele_mark(const void *obj, bool freed);
/* sys_check_gate() for one hook-path gate (mac_capability_system.c). */
int	mac_capability_test_issuer_gate_check(struct ucred *, uint32_t);
#endif

#endif /* _KERNEL */
#endif /* _DEV_MAC_CAPABILITY_MAC_CAPABILITY_INTERNAL_H_ */
