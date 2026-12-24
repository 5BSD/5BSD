/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * mac_capability — message-passing capability framework for kernel modules.
 *
 * Public kernel API for service modules.
 *
 * Architecture:
 *   MAC_CAPABILITY_CALL invokes co_call synchronously in the caller's thread.
 *   MAC_CAPABILITY_SENDMSG enqueues on the RX queue; returns EAGAIN if full.
 *   A per-service taskqueue dequeues and calls co_handler.
 *   The handler calls mac_capability_reply() to respond.
 *   MAC_CAPABILITY_RECVMSG dequeues replies and notifications from the TX queue.
 *   kqueue EVFILT_READ/WRITE report TX/RX queue readiness for RECVMSG
 *   and SENDMSG.  Service events are delivered as RECVMSG payloads;
 *   kqueue notes are readiness notifications, not event payloads.
 *   read()/write() are disabled; all I/O uses structured ioctls.
 */

#ifndef _DEV_MAC_CAPABILITY_MAC_CAPABILITY_H_
#define _DEV_MAC_CAPABILITY_MAC_CAPABILITY_H_

#ifdef _KERNEL

#include <sys/param.h>
#include <sys/cap_authority.h>
#include <sys/lock.h>
#include <sys/sx.h>
#include <sys/mutex.h>
#include <sys/file.h>
#include <sys/refcount.h>
#include <sys/eventhandler.h>
#include <sys/_task.h>

#include "mac_capability_ioctl.h"

/* Opaque types — internal layout is in mac_capability_internal.h. */
struct mac_capability_instance;
struct mac_capability_service;
struct mac_capability_msg;

/*
 * Revocation reason codes — passed to co_revoke.
 */
enum mac_capability_revoke_reason {
	MAC_CAPABILITY_REVOKE_PEER_CLOSED,
	MAC_CAPABILITY_REVOKE_BY_SERVICE,
	MAC_CAPABILITY_REVOKE_UNLOAD,
};

/*
 * Service operations — implement these in your module.
 *
 * The framework holds NO mac_capability locks when calling any callback.
 * Service destruction waits for admitted authorization and initialization,
 * including rollback before publication. Callbacks must not synchronously
 * destroy their own service or wait for that destruction to finish.
 *
 * co_connect(cred, arg, badge_out)
 *     Access control.  Runs in the ioctl caller's thread.
 *     Return 0 to allow, nonzero errno to deny.
 *     NULL → always allow (badge = 0).
 *     Set *badge_out to assign a badge to the instance.
 *
 * co_init(instance, arg)
 *     Per-instance setup.  Called after creation.
 *     Return 0 on success, nonzero errno to abort.
 *     NULL → no init needed.
 *
 * co_handler(instance, msg, arg)
 *     Asynchronous SENDMSG handler.  Runs from the service's taskqueue.
 *     May sleep.  No mac_capability locks held.
 *
 *     Access msg fields via:
 *       mac_capability_msg_data(msg), mac_capability_msg_datalen(msg)
 *       mac_capability_msg_fds(msg), mac_capability_msg_nfds(msg)
 *       mac_capability_msg_fcaps(msg)
 *       mac_capability_msg_badge(msg), mac_capability_msg_token(msg)
 *       mac_capability_msg_cred(msg)
 *
 *     Return 0: message consumed.  Call mac_capability_reply() if the client
 *         expects a response.  No reply = fire-and-forget.
 *     Return MAC_CAPABILITY_HANDLER_RETRY: leave the message at the head of
 *         the instance RX queue without producing a reply.  The service must
 *         later call mac_capability_instance_kick() when progress may be
 *         possible.  This is intended for bounded bearer services which
 *         forward into another backpressured queue.
 *     Return nonzero: automatic error reply sent to the client.
 *     Never concurrent with another co_handler for the same instance.
 *     msg valid only during the call.
 *
 * co_call(instance, req, reqlen, fds, fcaps, nfds,
 *         reply, replylenp, reply_fds, reply_nfdsp, arg)
 *     Synchronous CALL handler in the ioctl caller's thread.
 *     curthread IS the calling process — can jail_attach,
 *     modify credentials, create fds, etc.
 *     NULL = MAC_CAPABILITY_CALL returns EOPNOTSUPP.
 *     fds/nfds are resolved file pointers from the caller.
 *     fcaps carries the caller's Capsicum rights for each fd
 *     (NULL if no fds attached).
 *     reply_fds/reply_nfdsp: output file pointers to return
 *     to the caller.  Set *reply_nfdsp to the count.  The
 *     framework installs them into the caller's fd table.
 *     NULL if no fds to return.
 *     Multiple co_call invocations may run concurrently —
 *     the service must serialize if needed.
 *     Do NOT call mac_capability_instance_revoke(s) from inside co_call.
 *     Returns 0 on success, errno on failure.
 *
 * Services may implement co_handler, co_call, or both.  Services may
 * also emit asynchronous outbound messages with mac_capability_notify() from
 * either model when MAC_CAPABILITY_SVC_NOTIFY is set.
 *
 * co_revoke(instance, badge, reason, arg)
 *     Called exactly once when an instance dies.  Fires after all
 *     handlers and deferred work complete.
 *     NULL → no cleanup.
 *     The framework records callback return separately from the claim that
 *     prevents duplicate invocation.  Callback return alone does not certify
 *     completion of asynchronous resource teardown started by the service.
 *
 * co_fdclose(instance, fd, td, arg)
 *     Called when a specific fd pointing at this instance is closed,
 *     even if other fds still reference it (dup, SCM_RIGHTS).
 *     Lets services track handle count.  NOT called on final close
 *     (co_revoke covers that).
 *     Not invoked after revocation begins.
 *     Counted as in-flight work; revoke and service unload wait for it.
 *     Must not synchronously revoke its own instance.
 *     NULL → no notification.
 *
 * co_txdrain(instance, arg)
 *     Called after userspace removes one message from the instance TX queue.
 *     No mac_capability locks are held.  Bearer services use this to kick a
 *     peer whose RX head is waiting to forward into this queue.
 *     NULL → no notification.
 */
#define	MAC_CAPABILITY_HANDLER_RETRY	(-1)

struct mac_capability_ops {
	int	(*co_connect)(struct ucred *cred, void *arg,
		    uint64_t *badge_out);
	int	(*co_init)(struct mac_capability_instance *s, void *arg);
	int	(*co_handler)(struct mac_capability_instance *s,
		    const struct mac_capability_msg *msg, void *arg);
	void	(*co_revoke)(struct mac_capability_instance *s, uint64_t badge,
		    enum mac_capability_revoke_reason reason, void *arg);
	void	(*co_fdclose)(struct mac_capability_instance *s, int fd,
		    struct thread *td, void *arg);
	void	(*co_txdrain)(struct mac_capability_instance *s, void *arg);
	/*
	 * Optional: return a held instance that may receive this instance's
	 * next message directly on its TX queue, bypassing co_handler and the
	 * service taskqueue, or NULL to use the normal path.  Called only
	 * when no earlier message from this instance is queued or in flight.
	 */
	struct mac_capability_instance *(*co_direct_peer)(
		    struct mac_capability_instance *s, void *arg);
	int	(*co_call)(struct mac_capability_instance *s,
		    const void *req, size_t reqlen,
		    struct file **fds, struct filecaps *fcaps, int nfds,
		    void *reply, size_t *replylenp,
		    struct file **reply_fds, int *reply_nfdsp,
		    void *arg);
};

/*
 * Service creation parameters.  Zero-initialize for defaults.
 */
/*
 * Service creation flags.
 */
#define	MAC_CAPABILITY_SVC_NOTIFY		0x0002	/* emits async RECVMSG notifications */
#define	MAC_CAPABILITY_SVC_MINTABLE		0x0004	/* instances can mint new instances */
/*
 * Attached fds are REFERENCES the kernel service holds or inspects itself
 * and never delivers to another process (the coalition service: enlist,
 * set-leader, set-responsible).  Attaching is then not a transfer: a
 * CAP_XFER_NONE descriptor may be attached and a CAP_XFER_ONCE one is not
 * consumed.  A service that forwards attachments to a peer must not set it.
 */
#define	MAC_CAPABILITY_SVC_REFATTACH		0x0008

struct mac_capability_service_params {
	const char		*name;
	const struct mac_capability_ops	*ops;
	void			*arg;
	uint32_t		queue_depth;	/* 0 = MAC_CAPABILITY_DEFAULT_QUEUE_DEPTH */
	uint32_t		tx_limit;	/* 0 = MAC_CAPABILITY_DEFAULT_TX_LIMIT */
	uint32_t		instance_limit;	/* 0 = MAC_CAPABILITY_DEF_INSTANCE_LIMIT (1024) */
	uint32_t		flags;		/* MAC_CAPABILITY_SVC_* */
};

/* ----------------------------------------------------------------
 * Public kernel API.
 * ---------------------------------------------------------------- */

/* Direct channel identity, used to constrain lifetime binding. */
bool mac_capability_channel_is_service(const struct mac_capability_service *);

/* Service lifecycle. */
int	mac_capability_service_create(const struct mac_capability_service_params *params,
	    struct mac_capability_service **svcp);
void	mac_capability_service_destroy(struct mac_capability_service *svc);

/*
 * mac_capability_destroy_wait: service destroy is about to wait for something
 * outside it.  Handlers run in the destroying thread, sometimes with a mutex
 * held (the instance mutex, for MAC_CAPABILITY_DESTROY_WAIT_INFLIGHT, or the
 * registry lock): they must not sleep or take sleepable locks.  Lets a test
 * know that destroy is held up, and by what, without timing.
 */
enum mac_capability_destroy_wait_reason {
	MAC_CAPABILITY_DESTROY_WAIT_ADMISSION = 1, /* constructors, authorization */
	MAC_CAPABILITY_DESTROY_WAIT_INFLIGHT,	  /* co_call and op-bracketed callbacks */
	MAC_CAPABILITY_DESTROY_WAIT_CALLBACK,	  /* another thread's co_revoke */
	MAC_CAPABILITY_DESTROY_WAIT_REFS,	  /* references on an instance */
	MAC_CAPABILITY_DESTROY_WAIT_REAP,	  /* the reaper's frees */
};
typedef void (*mac_capability_destroy_wait_fn)(void *arg, const char *service,
    enum mac_capability_destroy_wait_reason reason);
EVENTHANDLER_DECLARE(mac_capability_destroy_wait, mac_capability_destroy_wait_fn);
EVENTHANDLER_LIST_DECLARE(mac_capability_destroy_wait);

/*
 * Messaging — from co_handler or any sleeping context.
 * fcaps: per-fd Capsicum rights to preserve.  NULL = full rights
 *        (appropriate for kernel-minted fds).
 */
int	mac_capability_reply(struct mac_capability_instance *s, uint64_t reply_token,
	    const void *out, size_t outlen,
	    struct file **out_fds, struct filecaps *out_fcaps, int out_nfds);
int	mac_capability_notify(struct mac_capability_instance *s, const void *data, size_t datalen,
	    struct file **fds, struct filecaps *fcaps, int nfds);
/*
 * Forward an existing userspace-originated message to another instance.
 * Preserves payload, fds, badge, reply_token, and sender credentials.
 */
int	mac_capability_forward(struct mac_capability_instance *s, const struct mac_capability_msg *msg);

/* Instance management. */
void	mac_capability_instance_revoke(struct mac_capability_instance *s);
void	mac_capability_instance_hold(struct mac_capability_instance *s);
bool	mac_capability_instance_tryhold(struct mac_capability_instance *s);
void	mac_capability_instance_rele(struct mac_capability_instance *s);

/*
 * Death watch: called once when the instance first becomes CLOSED or
 * REVOKED, with the instance mutex held (it must not sleep or take sleepable
 * locks; enqueue a task).  The watch is caller-owned and must stay allocated
 * while armed.  watch returns false, arming nothing, when the instance is
 * already dead; unwatch returns true if it disarmed the watch before it
 * fired.
 */
struct mac_capability_death_watch {
	LIST_ENTRY(mac_capability_death_watch) dw_link;
	void	(*dw_fn)(void *arg);
	void	*dw_arg;
	bool	dw_armed;
};
bool	mac_capability_instance_watch_death(struct mac_capability_instance *s,
	    struct mac_capability_death_watch *w);
bool	mac_capability_instance_unwatch_death(struct mac_capability_instance *s,
	    struct mac_capability_death_watch *w);

/*
 * Completion watch on a callback state: the watcher's task is enqueued on
 * taskqueue_thread once the callback has returned (at once if it already
 * has).  The watch must stay allocated until its task has run.
 */
struct mac_capability_cs_watch {
	struct mac_capability_cs_watch *cw_next;
	struct task	*cw_task;
};
struct mac_capability_callback_state;
void	mac_capability_callback_state_watch(struct mac_capability_callback_state *cs,
	    struct mac_capability_cs_watch *w, struct task *task);
void	mac_capability_instance_kick(struct mac_capability_instance *s);
void	mac_capability_instance_set_priv(struct mac_capability_instance *s, void *priv);
/* Kernel-only operation context. Capture before service/claim locks. It owns
 * no pointers or references; issuer/authority identities are never recycled.
 * A concurrent transition may finish an already admitted operation; this does
 * not implement in-flight I/O drain. Never fill this from a request payload. */
struct mac_capability_authorization {
	struct cap_authority_stamp authority;
	uint64_t process_uniqueid;
	uint64_t process_imageid;
};
void mac_capability_authorization_snapshot_cred(struct ucred *,
    struct mac_capability_authorization *);
void mac_capability_authorization_snapshot(struct thread *,
    struct mac_capability_authorization *);
/* Caller stabilizes the instance and must not hold its ci_mtx: this helper
 * acquires it. A service table lock can stabilize a weak instance pointer only
 * if revoke removes the table entry before instance destruction, and the core
 * invokes that service's revoke callback without ci_mtx held. Capture the
 * operation context before table locks. Image id/action checks remain required. */
bool mac_capability_instance_authorization_allows(struct mac_capability_instance *,
    const struct mac_capability_authorization *, uint64_t accessor_imageid);
void   *mac_capability_instance_get_priv(struct mac_capability_instance *s);
uint64_t mac_capability_instance_get_badge(struct mac_capability_instance *s);

/*
 * Resolve target process from attached procdesc fd array, or self.
 *
 * If nfds > 0, the first fd must be a process descriptor.  If nfds == 0,
 * the calling process is used.
 *
 * On success, returns 0 with:
 *   - PROC_LOCK held on *pp
 *   - _PHOLD active on *pp (prevents exit)
 * The caller MUST call PROC_UNLOCK(*pp) and _PRELE(*pp) when done.
 *
 * On failure, returns an errno and *pp is unchanged.
 */
int	mac_capability_resolve_proc(struct file **fds, int nfds, struct proc **pp);

/* Minting — create a capability from handler context. */
int	mac_capability_mint_fp(struct mac_capability_service *svc, uint64_t badge,
	    struct file **fpp);

/* Message accessors — for use in co_handler. */
const void	*mac_capability_msg_data(const struct mac_capability_msg *msg);
size_t		 mac_capability_msg_datalen(const struct mac_capability_msg *msg);
struct file    **mac_capability_msg_fds(const struct mac_capability_msg *msg);
struct filecaps *mac_capability_msg_fcaps(const struct mac_capability_msg *msg);
int		 mac_capability_msg_nfds(const struct mac_capability_msg *msg);
uint64_t	 mac_capability_msg_badge(const struct mac_capability_msg *msg);
uint64_t	 mac_capability_msg_token(const struct mac_capability_msg *msg);
struct ucred	*mac_capability_msg_cred(const struct mac_capability_msg *msg);

/*
 * Common connect-callback pattern: assign a monotonic badge.
 * Usage: return (MAC_CAPABILITY_CONNECT_BADGE(my_counter, badge_out));
 */
#define	MAC_CAPABILITY_CONNECT_BADGE(counter, badge_out)		\
	(*(badge_out) = atomic_fetchadd_64(&(counter), 1), 0)

/* Explicit process-protection delegation, not ordinary UNIX privilege. */
bool mac_capability_debug_authorized(pid_t, pid_t);

/*
 * Clock discipline delegation (mac_ntpd(4)).  Publishes the one unprivileged
 * uid whose PRIV_ADJTIME, PRIV_NTP_ADJTIME and PRIV_CLOCK_SETTIME checks pass
 * the SYS_GATE_SETTIME claim, and only in a process running an image pinned in
 * its switchboard program-limited grant; -1 withdraws it.  Root is never
 * accepted.  The raw syscalls keep their priv_check(9): the publishing
 * policy's grant still decides, this only stops the claim from refusing that
 * process.  mac_capability_clock_claimed() is true while a provider holds the
 * SYS_GATE_SETTIME claim; the publisher then refuses to widen the delegate.
 */
void mac_capability_clock_delegate(int uid);
bool mac_capability_clock_claimed(void);

#endif /* _KERNEL */
#endif /* _DEV_MAC_CAPABILITY_MAC_CAPABILITY_H_ */
