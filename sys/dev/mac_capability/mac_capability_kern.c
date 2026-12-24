/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * mac_capability: generic capability interface for kernel modules.
 * Kernel API — exported for other modules.
 * Taskqueue dispatch, service lifecycle, reply/notify/revoke.
 */

#include "opt_mac_capability.h"

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/sdt.h>
#include <sys/event.h>
#include <sys/fcntl.h>
#include <sys/file.h>
#include <sys/filedesc.h>
#include <sys/kernel.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mutex.h>
#include <sys/proc.h>
#include <sys/refcount.h>
#include <sys/rmlock.h>
#include <sys/sleepqueue.h>
#include <sys/smp.h>
#include <sys/sx.h>
#include <sys/sysctl.h>
#include <sys/taskqueue.h>
#include <vm/uma.h>

#include <sys/procdesc.h>

#include "mac_capability_internal.h"
#include "mac_capability_label.h"

extern struct sx proctree_lock;

MALLOC_DECLARE(M_MAC_CAPABILITY);

SDT_PROVIDER_DECLARE(mac_capability);
SDT_PROBE_DECLARE(mac_capability, , , dispatch);
SDT_PROBE_DECLARE(mac_capability, , , dispatch__done);
SDT_PROBE_DECLARE(mac_capability, , , reply);
SDT_PROBE_DECLARE(mac_capability, , , reply__done);
SDT_PROBE_DECLARE(mac_capability, , , notify);
SDT_PROBE_DECLARE(mac_capability, , , notify__done);
SDT_PROBE_DECLARE(mac_capability, , , forward);
SDT_PROBE_DECLARE(mac_capability, , , forward__done);
SDT_PROBE_DECLARE(mac_capability, , , revoke);
SDT_PROBE_DECLARE(mac_capability, , , revoke__done);
SDT_PROBE_DECLARE(mac_capability, , , instance__finalize);
SDT_PROBE_DECLARE(mac_capability, , , state);
SDT_PROBE_DECLARE(mac_capability, , , service__create);
SDT_PROBE_DECLARE(mac_capability, , , service__destroy);
SDT_PROBE_DECLARE(mac_capability, , , service__destroy__wait);
SDT_PROBE_DECLARE(mac_capability, , , queue__pressure);
SDT_PROBE_DECLARE(mac_capability, , , rxq__discard);
SDT_PROBE_DECLARE(mac_capability, , , reap__defer);
SDT_PROBE_DECLARE(mac_capability, , , reap__done);

/*
 * Resolve target process: attached procdesc or self.
 * On success, returns with PROC_LOCK held and _PHOLD active.
 * Caller must PROC_UNLOCK and _PRELE.
 */
int
mac_capability_resolve_proc(struct file **fds, int nfds, struct proc **pp)
{
	struct procdesc *pd;
	struct proc *p;

	if (nfds == 0 || fds == NULL || fds[0] == NULL) {
		/* Self */
		p = curthread->td_proc;
		PROC_LOCK(p);
		_PHOLD(p);
		*pp = p;
		return (0);
	}

	if (fds[0]->f_type != DTYPE_PROCDESC)
		return (EINVAL);

	pd = fds[0]->f_data;

	sx_slock(&proctree_lock);
	p = pd->pd_proc;
	if (p == NULL) {
		sx_sunlock(&proctree_lock);
		return (ESRCH);
	}
	PROC_LOCK(p);
	if (p->p_flag & P_WEXIT) {
		PROC_UNLOCK(p);
		sx_sunlock(&proctree_lock);
		return (ESRCH);
	}
	_PHOLD(p);
	sx_sunlock(&proctree_lock);

	*pp = p;
	return (0);
}

/*
 * Detach the RX queue of an instance onto q.  The caller frees q after
 * dropping ci_mtx, through the reaper (mac_capability_free_msgq_deferred()).
 */
void
mac_capability_instance_drain_rxq(struct mac_capability_instance *s,
    struct mac_capability_msgq *q)
{
	struct mac_capability_service *svc;
	const char *name __sdt_used;

	mtx_assert(&s->ci_mtx, MA_OWNED);
	if (STAILQ_EMPTY(&s->ci_rxq))
		return;
	svc = s->ci_service;
	name = svc != NULL ? svc->csvc_name : NULL;
	SDT_PROBE3(mac_capability, , , rxq__discard, name, s->ci_badge,
	    s->ci_rxqlen);
	STAILQ_CONCAT(q, &s->ci_rxq);
	s->ci_rxqlen = 0;
}

/*
 * Deferred frees.  Dropping the last reference to a descriptor a message
 * carries runs the descriptor's close, and a channel endpoint's close
 * drains its service taskqueue and then waits until it holds the only
 * reference to its instance.  The dispatch task runs on that taskqueue and
 * holds a reference to its instance, and the caller of a revoke may hold
 * one to the instance it revokes (a channel revokes its peer that way, and
 * a handler may revoke its own instance).  A message can hold the last
 * reference to such an instance: an endpoint sent on itself and then
 * closed by its holder.  Freed from those contexts, its close would wait
 * for its own caller, and a close that frees a queue holding the last
 * reference to another endpoint nests one close per such link on its
 * stack.  So the revoke, the dispatch task and the close drop each
 * reference that is not the last themselves, and hand a message holding a
 * last reference to the reaper, a task on a taskqueue of its own that
 * holds no lock and no instance reference; a close the reaper runs hands
 * its own messages back, so a chain iterates.  Such a last close completes
 * after the call that freed the message returns (mac_capability(4)).
 * Messages without descriptors are freed at once.
 */
static struct mac_capability_msg *mac_capability_reap_head; /* (atomic) */
static int mac_capability_reap_running;			/* (atomic) */
static struct task mac_capability_reap_task;
static struct taskqueue *mac_capability_reap_tq;

/*
 * Reaper gauges, for measuring the reaper (descriptor-perf-slices.md M-8;
 * the reap-defer and reap-done probes count batches, not a backlog):
 * messages published to the hand-over list and not yet taken by a pass
 * (queued), messages a pass took and has not yet freed (freeing), the
 * descriptor references the messages of both hold (fds), and the messages
 * the reaper has freed since boot (done).  A message is counted in queued
 * and fds before the push that publishes it, moved from queued to freeing
 * after the pass takes the list and before it frees anything, and leaves
 * freeing and fds after its free returns: neither gauge goes below zero,
 * and a message whose free runs a close that blocks stays in freeing.
 * A free that publishes more messages counts them in queued meanwhile.
 * Each gauge is one atomic word; a reading of several is not a snapshot.
 * Only reap_done is pinned (keystore_reaper_closes_last_reference); that
 * the others stay at or above zero rests on this ordering.
 */
static u_long mac_capability_reap_queued;	/* (atomic) */
static u_long mac_capability_reap_freeing;	/* (atomic) */
static u_long mac_capability_reap_fds;		/* (atomic) */
static u_long mac_capability_reap_done;		/* (atomic) */

SYSCTL_DECL(_kern_mac_capability);
SYSCTL_ULONG(_kern_mac_capability, OID_AUTO, reap_queued, CTLFLAG_RD,
    &mac_capability_reap_queued, 0,
    "Messages handed to the reaper and not yet taken by a pass");
SYSCTL_ULONG(_kern_mac_capability, OID_AUTO, reap_freeing, CTLFLAG_RD,
    &mac_capability_reap_freeing, 0,
    "Messages a reaper pass took and has not yet freed");
SYSCTL_ULONG(_kern_mac_capability, OID_AUTO, reap_fds, CTLFLAG_RD,
    &mac_capability_reap_fds, 0,
    "Descriptor references held by messages queued for or being freed by "
    "the reaper");
SYSCTL_ULONG(_kern_mac_capability, OID_AUTO, reap_done, CTLFLAG_RD,
    &mac_capability_reap_done, 0,
    "Messages the reaper has freed since boot");

/* The descriptor references a message handed to the reaper still holds. */
static u_long
mac_capability_msg_held_fds(const struct mac_capability_msg *msg)
{
	u_long n;
	int i;

	n = 0;
	for (i = 0; i < msg->cm_nfds; i++)
		if (msg->cm_fdset->fds[i] != NULL)
			n++;
	return (n);
}

/*
 * The hand-over list is a LIFO linked through cm_link: producers push with
 * a release compare-and-set, the reaper takes the whole list with a swap
 * and an acquire fence.  The order of the frees does not matter.  A push
 * while the task runs pends it again, so nothing is left behind.
 */
static void
mac_capability_reap(void *arg __unused, int pending __unused)
{
	struct mac_capability_msg *msg, *next;
	sbintime_t start __sdt_used;
	u_long fds;
	int n;

	/*
	 * The clock is read on every pass, traced or not: the reaper runs only
	 * for messages that hold a last descriptor reference, and reap-done
	 * reports each pass's count with its duration.
	 */
	start = getsbinuptime();
	/* Set before the list is taken, so a waiter sees one or the other. */
	atomic_store_rel_int(&mac_capability_reap_running, 1);
	msg = (struct mac_capability_msg *)atomic_swap_ptr(
	    (volatile uintptr_t *)&mac_capability_reap_head, (uintptr_t)NULL);
	atomic_thread_fence_acq();
	for (n = 0, next = msg; next != NULL; next = STAILQ_NEXT(next, cm_link))
		n++;
	atomic_subtract_long(&mac_capability_reap_queued, n);
	atomic_add_long(&mac_capability_reap_freeing, n);
	for (n = 0; msg != NULL; msg = next, n++) {
		next = STAILQ_NEXT(msg, cm_link);
		fds = mac_capability_msg_held_fds(msg);
		mac_capability_msg_free(msg);
		atomic_subtract_long(&mac_capability_reap_fds, fds);
		atomic_subtract_long(&mac_capability_reap_freeing, 1);
		atomic_add_long(&mac_capability_reap_done, 1);
	}
	SDT_PROBE2(mac_capability, , , reap__done, n, getsbinuptime() - start);
	atomic_store_rel_int(&mac_capability_reap_running, 0);
}

/* Whether the reaper has work handed to it or is running a pass. */
static bool
mac_capability_reap_busy(void)
{

	return (atomic_load_ptr(&mac_capability_reap_head) != NULL ||
	    atomic_load_acq_int(&mac_capability_reap_running) != 0);
}

/*
 * Wait until the reaper has freed every message handed to it so far, and
 * those their closes handed over in turn.  Never from the reaper itself: a
 * close the reaper runs that waited for the reaper would wait for itself.
 */
void
mac_capability_reap_drain(void)
{

	KASSERT(!taskqueue_member(mac_capability_reap_tq, curthread),
	    ("%s: the reaper would wait for itself", __func__));
	taskqueue_drain(mac_capability_reap_tq, &mac_capability_reap_task);
}

void
mac_capability_reap_init(void)
{

	TASK_INIT(&mac_capability_reap_task, 0, mac_capability_reap, NULL);
	mac_capability_reap_tq = taskqueue_create("mac_capability reap",
	    M_WAITOK, taskqueue_thread_enqueue, &mac_capability_reap_tq);
	taskqueue_start_threads(&mac_capability_reap_tq, 1, PWAIT,
	    "mac_capability reap");
}

void
mac_capability_reap_uninit(void)
{

	taskqueue_drain(mac_capability_reap_tq, &mac_capability_reap_task);
	KASSERT(atomic_load_ptr(&mac_capability_reap_head) == NULL,
	    ("%s: messages left to reap", __func__));
	taskqueue_free(mac_capability_reap_tq);
}

/*
 * Free the messages of q.  Each descriptor reference that is not the last
 * is dropped here; a message still holding a last reference goes to the
 * reaper.  Called without ci_mtx, from the revoke, the dispatch task and
 * the close.
 *
 * The message's reference is dropped on f_count directly, since fdrop()
 * would run the close when it is the last.  "Not the last" may be stale at
 * once: another holder's fdrop() can then be the last and run the close,
 * but in that holder's context, never here.  A reference that is the last
 * stays the message's, so nothing else can drop it before the reaper does.
 * mac_capability_msg_free() skips the slots cleared here.
 */
void
mac_capability_free_msgq_deferred(struct mac_capability_msgq *q)
{
	struct mac_capability_msg *first, *last, *msg, *head;
	struct file *fp;
	bool keep;
	u_long held;
	int i, n;

	first = last = NULL;
	n = 0;
	held = 0;
	while ((msg = STAILQ_FIRST(q)) != NULL) {
		STAILQ_REMOVE_HEAD(q, cm_link);
		keep = false;
		for (i = 0; i < msg->cm_nfds; i++) {
			fp = msg->cm_fdset->fds[i];
			if (fp == NULL)
				continue;
			if (refcount_release_if_not_last(&fp->f_count))
				msg->cm_fdset->fds[i] = NULL;
			else {
				keep = true;
				held++;
			}
		}
		if (!keep) {
			mac_capability_msg_free(msg);
			continue;
		}
		STAILQ_NEXT(msg, cm_link) = first;
		if (first == NULL)
			last = msg;
		first = msg;
		n++;
	}
	if (n == 0)
		return;
	/* Counted before the push: the reaper may free them at once. */
	atomic_add_long(&mac_capability_reap_queued, n);
	atomic_add_long(&mac_capability_reap_fds, held);
	head = atomic_load_ptr(&mac_capability_reap_head);
	do {
		STAILQ_NEXT(last, cm_link) = head;
	} while (!atomic_fcmpset_rel_ptr(
	    (volatile uintptr_t *)&mac_capability_reap_head,
	    (uintptr_t *)&head, (uintptr_t)first));
	SDT_PROBE1(mac_capability, , , reap__defer, n);
	taskqueue_enqueue(mac_capability_reap_tq, &mac_capability_reap_task);
}

static void
mac_capability_msg_free_deferred(struct mac_capability_msg *msg)
{
	struct mac_capability_msgq q;

	STAILQ_INIT(&q);
	STAILQ_INSERT_TAIL(&q, msg, cm_link);
	mac_capability_free_msgq_deferred(&q);
}

/*
 * Enqueue a message on an instance's TX queue.  Caller must hold ci_mtx.
 *
 * If 'force' is true the message bypasses the soft limit (used by
 * mac_capability_reply) but is still subject to the hard limit.  If false,
 * the enqueue is rejected with EAGAIN when the queue exceeds the
 * soft limit (used by mac_capability_notify).
 *
 * Hard limit: prevents a client that never reads from growing
 * kernel memory without bound.  Set to 4× queue_depth.
 *
 * A message refused with an error is returned on *discard for the caller to
 * free after dropping ci_mtx: freeing a message drops the descriptors it
 * carries, which may run a last close.
 */
static int
mac_capability_instance_enqueue_tx(struct mac_capability_instance *s, struct mac_capability_msg *msg,
    bool force, struct mac_capability_msg **discard)
{
	int hard_limit;

	mtx_assert(&s->ci_mtx, MA_OWNED);
	*discard = NULL;
	if ((s->ci_flags & MAC_CAPABILITY_SF_DEAD) || s->ci_service == NULL) {
		*discard = msg;
		return (ECONNRESET);
	}
	hard_limit = (int)s->ci_service->csvc_queue_depth * MAC_CAPABILITY_TX_HARD_MULT;
	if (!force && s->ci_txqlen >= (int)s->ci_service->csvc_tx_limit) {
		SDT_PROBE5(mac_capability, , , queue__pressure,
		    s->ci_service->csvc_name, s->ci_badge, "tx-soft",
		    s->ci_txqlen, (int)s->ci_service->csvc_tx_limit);
		*discard = msg;
		return (EAGAIN);
	}
	if (s->ci_txqlen >= hard_limit) {
		SDT_PROBE5(mac_capability, , , queue__pressure,
		    s->ci_service->csvc_name, s->ci_badge, "tx-hard",
		    s->ci_txqlen, hard_limit);
		*discard = msg;
		return (ENOBUFS);
	}
	STAILQ_INSERT_TAIL(&s->ci_txq, msg, cm_link);
	s->ci_txqlen++;
	KNOTE_LOCKED(&s->ci_rknotes, 0);
	wakeup(&s->ci_txq);
	return (0);
}

/*
 * Allocate a TX message with data, optional fds, and optional fcaps.
 * Called from mac_capability_reply() and mac_capability_notify() in sleeping context (M_WAITOK).
 * If fcaps is non-NULL, each entry is copied so the receiver gets the
 * sender's Capsicum rights.  NULL = full rights (kernel-minted fds).
 * Returns NULL if fhold() fails on a racing close.
 */
static struct mac_capability_msg *
mac_capability_msg_alloc_full(const void *data, size_t datalen,
    struct file * const *fds, const struct filecaps *fcaps,
    const uint8_t *xfer_state, int nfds,
    uint64_t badge, uint64_t reply_token, struct ucred *cred, uint8_t abi)
{
	struct mac_capability_msg *msg;
	int i;

	if (datalen > MAC_CAPABILITY_MSG_PAYLOAD_SIZE)
		return (NULL);
	KASSERT(nfds <= MAC_CAPABILITY_MAX_FDS,
	    ("%s: nfds %d > MAC_CAPABILITY_MAX_FDS", __func__, nfds));

	msg = mac_capability_msg_get(datalen, fds != NULL ? nfds : 0);

	if (datalen > 0 && data != NULL) {
		memcpy(msg->cm_data, data, datalen);
		msg->cm_datalen = datalen;
	}

	if (nfds > 0 && fds != NULL) {
		for (i = 0; i < nfds; i++) {
			if (!fhold(fds[i])) {
				SDT_PROBE5(mac_capability, , , queue__pressure,
				    "<msg>", (uint64_t)0, "fhold-failed",
				    i, nfds);
				while (--i >= 0)
					fdrop(msg->cm_fdset->fds[i], curthread);
				msg->cm_nfds = 0;
				mac_capability_msg_free(msg);
				return (NULL);
			}
			msg->cm_fdset->fds[i] = fds[i];
		}
		msg->cm_nfds = nfds;

		if (fcaps != NULL) {
			for (i = 0; i < nfds; i++)
				filecaps_copy(&fcaps[i],
				    &msg->cm_fdset->fcaps[i], true);
		}
		if (xfer_state != NULL)
			memcpy(msg->cm_fdset->xfer_state, xfer_state,
			    nfds * sizeof(uint8_t));
	}

	msg->cm_badge = badge;
	msg->cm_reply_token = reply_token;
	if (cred != NULL)
		msg->cm_cred = crhold(cred);
	msg->cm_abi = abi;

	return (msg);
}

static struct mac_capability_msg *
mac_capability_msg_alloc(const void *data, size_t datalen,
    struct file * const *fds, const struct filecaps *fcaps, int nfds)
{

	return (mac_capability_msg_alloc_full(data, datalen, fds, fcaps, NULL, nfds,
	    0, 0, NULL, MAC_CAPABILITY_ABI_UNKNOWN));
}

/*
 * Auto-reply: enqueue an error when handler returns nonzero.
 * Runs in taskqueue context (may sleep).
 */
static void
mac_capability_auto_reply(struct mac_capability_instance *s, uint64_t reply_token, int error)
{
	struct mac_capability_msg *msg, *discard;
	uint32_t err32;
	int tx_error;

	msg = mac_capability_msg_get(sizeof(err32), 0);
	err32 = (uint32_t)(error != 0 ? error : EIO);
	memcpy(msg->cm_data, &err32, sizeof(err32));
	msg->cm_datalen = sizeof(err32);
	msg->cm_reply_token = reply_token;

	mtx_lock(&s->ci_mtx);
	tx_error = mac_capability_instance_enqueue_tx(s, msg, true, &discard);
	mtx_unlock(&s->ci_mtx);
	if (discard != NULL)
		mac_capability_msg_free_deferred(discard);
	if (tx_error != 0 && s->ci_service != NULL)
		SDT_PROBE5(mac_capability, , , queue__pressure,
		    s->ci_service->csvc_name, s->ci_badge, "auto-reply-drop",
		    s->ci_txqlen, 0);
}

/* A completion reader must not hold the references revocation drains. */
struct mac_capability_callback_state *
mac_capability_callback_state_get(struct mac_capability_instance *s)
{
	struct mac_capability_callback_state *cs, *candidate;

	candidate = malloc(sizeof(*candidate), M_MAC_CAPABILITY, M_WAITOK | M_ZERO);
	refcount_init(&candidate->cs_refs, 1);
	mtx_lock(&s->ci_mtx);
	if (s->ci_callback_state == NULL) {
		s->ci_callback_state = candidate;
		candidate = NULL;
		if ((s->ci_flags & MAC_CAPABILITY_SF_REVOKE_DONE) != 0) {
			atomic_store_rel_int(&s->ci_callback_state->cs_done, 1);
			s->ci_callback_state->cs_watch = MAC_CAPABILITY_CS_DONE;
		}
	}
	cs = s->ci_callback_state;
	refcount_acquire(&cs->cs_refs);
	mtx_unlock(&s->ci_mtx);
	free(candidate, M_MAC_CAPABILITY);
	return (cs);
}

bool
mac_capability_callback_state_done(struct mac_capability_callback_state *cs)
{

	return (atomic_load_acq_int(&cs->cs_done) != 0);
}

/*
 * Sleep until the callback the state belongs to has returned.  The caller
 * holds a reference on cs.  cs_done is checked again with the sleep queue
 * locked, and the completion sets it before its wakeup(cs), so the wakeup
 * cannot fall between the check and the sleep.
 */
void
mac_capability_callback_state_wait(struct mac_capability_callback_state *cs,
    const char *wmesg)
{

	WITNESS_WARN(WARN_GIANTOK | WARN_SLEEPOK, NULL,
	    "mac_capability_callback_state_wait");
	/* Unload calls this with Giant held; sleepq_wait() must not hold it. */
	DROP_GIANT();
	for (;;) {
		sleepq_lock(cs);
		if (mac_capability_callback_state_done(cs)) {
			sleepq_release(cs);
			break;
		}
		sleepq_add(cs, NULL, wmesg, SLEEPQ_SLEEP, 0);
		sleepq_wait(cs, 0);
	}
	PICKUP_GIANT();
}

/*
 * Watch a callback state for completion (see mac_capability.h).  The watch
 * list is one word: a lock-free stack of watches, or MAC_CAPABILITY_CS_DONE
 * once the callback has returned.  A watch pushed before completion is
 * enqueued by mac_capability_callback_state_complete_watches(); one that
 * finds DONE is enqueued here.  Each watch is pushed at most once.
 */
void
mac_capability_callback_state_watch(struct mac_capability_callback_state *cs,
    struct mac_capability_cs_watch *w, struct task *task)
{
	struct mac_capability_cs_watch *head;

	w->cw_task = task;
	for (;;) {
		/* Acquire: a DONE we see orders after the callback's completion. */
		head = (struct mac_capability_cs_watch *)atomic_load_acq_ptr(
		    (volatile uintptr_t *)&cs->cs_watch);
		if (head == MAC_CAPABILITY_CS_DONE) {
			taskqueue_enqueue(taskqueue_thread, task);
			return;
		}
		w->cw_next = head;
		/* Release: the popper must see w's fields. */
		if (atomic_cmpset_rel_ptr((volatile uintptr_t *)&cs->cs_watch,
		    (uintptr_t)head, (uintptr_t)w))
			return;
	}
}

/* The callback returned: mark DONE and enqueue every watch pushed before. */
static void
mac_capability_callback_state_complete_watches(
    struct mac_capability_callback_state *cs)
{
	struct mac_capability_cs_watch *w, *next;

	/* cs_done is already set (release); publish DONE after it. */
	atomic_thread_fence_rel();
	w = (struct mac_capability_cs_watch *)atomic_swap_ptr(
	    (volatile uintptr_t *)&cs->cs_watch,
	    (uintptr_t)MAC_CAPABILITY_CS_DONE);
	/* Acquire the pushed watches' fields. */
	atomic_thread_fence_acq();
	for (; w != NULL && w != MAC_CAPABILITY_CS_DONE; w = next) {
		/* The task may free w as soon as it is enqueued. */
		next = w->cw_next;
		taskqueue_enqueue(taskqueue_thread, w->cw_task);
	}
}

void
mac_capability_callback_state_rele(struct mac_capability_callback_state *cs)
{

	if (cs != NULL && refcount_release(&cs->cs_refs))
		free(cs, M_MAC_CAPABILITY);
}

void
mac_capability_revoke_done_locked(struct mac_capability_instance *s)
{

	mtx_assert(&s->ci_mtx, MA_OWNED);
	KASSERT((s->ci_flags & MAC_CAPABILITY_SF_FINALIZED) != 0 &&
	    (s->ci_flags & MAC_CAPABILITY_SF_REVOKE_DONE) == 0,
	    ("invalid capability cleanup completion"));
	s->ci_flags |= MAC_CAPABILITY_SF_REVOKE_DONE;
	if (s->ci_callback_state != NULL) {
		/* The instance holds a reference on cs: it outlives this call. */
		atomic_store_rel_int(&s->ci_callback_state->cs_done, 1);
		wakeup(s->ci_callback_state);
		mac_capability_callback_state_complete_watches(s->ci_callback_state);
	}
	wakeup(&s->ci_flags);
}

/*
 * FINALIZED is an exclusion claim, not evidence that service cleanup returned.
 * Keep the completion latch separate.  This covers the callback itself only;
 * asynchronous service-owned cleanup needs its own completion contract.
 */
void
mac_capability_revoke_callback(struct mac_capability_instance *s,
    enum mac_capability_revoke_reason reason)
{
	struct mac_capability_service *svc = s->ci_service;

	mtx_lock(&s->ci_mtx);
	KASSERT((s->ci_flags & MAC_CAPABILITY_SF_FINALIZED) != 0 &&
	    (s->ci_flags & MAC_CAPABILITY_SF_REVOKE_DONE) == 0,
	    ("invalid capability revoke callback claim"));
	mtx_unlock(&s->ci_mtx);
	if (svc != NULL && svc->csvc_ops->co_revoke != NULL)
		svc->csvc_ops->co_revoke(s, s->ci_badge, reason, svc->csvc_arg);
	mtx_lock(&s->ci_mtx);
	mac_capability_revoke_done_locked(s);
	mtx_unlock(&s->ci_mtx);
}

/*
 * Taskqueue dispatch — dequeue from RX, call handler.
 *
 * Each service has a taskqueue with up to min(ncpus, 4) threads.  Each
 * instance has its own struct task and ci_dispatching latch.  FreeBSD's
 * taskqueue permits a running task to be enqueued and picked up by another
 * worker, so the latch -- not the taskqueue itself -- provides per-instance
 * handler serialization while retaining cross-instance parallelism.
 */
void
mac_capability_dispatch_task(void *context, int pending __unused)
{
	struct mac_capability_instance *s = context;
	struct mac_capability_service *svc;
	struct mac_capability_msg *msg;
	struct mac_capability_msgq deadq;
	sbintime_t start __unused;
	bool retry;
	int error;

	svc = s->ci_service;
	if (svc == NULL)
		return;
	STAILQ_INIT(&deadq);

	/*
	 * Hold a reference for the duration of this task.  Close waits
	 * for refcount to reach 1 after taskqueue_drain, so this
	 * guarantees the instance isn't freed while we're running — even
	 * if ci_inflight drops to 0 during self-revoke finalization.
	 */
	mac_capability_instance_hold(s);

	mtx_lock(&s->ci_mtx);
	while ((msg = STAILQ_FIRST(&s->ci_rxq)) != NULL) {
		if (s->ci_flags & MAC_CAPABILITY_SF_DEAD)
			break;

		STAILQ_REMOVE_HEAD(&s->ci_rxq, cm_link);
		s->ci_rxqlen--;
		/*
		 * The message keeps its RX slot while the handler runs: a
		 * RETRY puts it back at the head, and a sender must not have
		 * taken the slot meanwhile or the queue ends up over its limit
		 * and a later drain of one peer message frees no room here.
		 */
		s->ci_rxheld++;
		s->ci_inflight++;

		s->ci_handler_td = curthread;
		mtx_unlock(&s->ci_mtx);

		/*
		 * Call handler — no locks held, may sleep.
		 * Return 0: message consumed.  If the handler called
		 *     mac_capability_reply(), the client gets a response.  If not,
		 *     there is no reply — the client's next read blocks
		 *     until something else arrives (e.g. a notification).
		 * Return MAC_CAPABILITY_HANDLER_RETRY: retain the message at
		 * the RX head until the service explicitly kicks this instance.
		 * Return another nonzero value: automatic error reply.
		 */
		SDT_PROBE2(mac_capability, , , dispatch,
		    svc->csvc_name, msg->cm_badge);
		start = getsbinuptime();
		error = svc->csvc_ops->co_handler(s, msg, svc->csvc_arg);
		SDT_PROBE4(mac_capability, , , dispatch__done,
		    svc->csvc_name, msg->cm_badge, error,
		    getsbinuptime() - start);

		retry = error == MAC_CAPABILITY_HANDLER_RETRY;
		if (error != 0 && !retry)
			mac_capability_auto_reply(s, msg->cm_reply_token, error);
		/* This task holds s: the reaper frees what it carries. */
		if (!retry)
			mac_capability_msg_free_deferred(msg);

		mtx_lock(&s->ci_mtx);
		s->ci_handler_td = NULL;
		s->ci_rxheld--;
		s->ci_inflight--;
		if (retry && !(s->ci_flags & MAC_CAPABILITY_SF_DEAD)) {
			STAILQ_INSERT_HEAD(&s->ci_rxq, msg, cm_link);
			s->ci_rxqlen++;
		} else {
			/* Freed after ci_mtx is dropped, by the reaper. */
			if (retry)
				STAILQ_INSERT_TAIL(&deadq, msg, cm_link);
			/* SENDMSG capacity was genuinely released. */
			KNOTE_LOCKED(&s->ci_wknotes, 0);
		}
		if (s->ci_inflight == 0 && (s->ci_flags & MAC_CAPABILITY_SF_DEAD)) {
			wakeup(&s->ci_inflight);
			/*
			 * If self-revoke set REVOKED during this handler,
			 * fire co_revoke now that the handler is done.
			 */
			if ((s->ci_flags & MAC_CAPABILITY_SF_REVOKED) &&
			    !(s->ci_flags & MAC_CAPABILITY_SF_FINALIZED)) {
				/*
				 * Wait for deferred work first.  Our own
				 * hold adds 1, so wait for refcnt <= 2.
				 * The FINALIZED test cannot end this wait: while
				 * this task holds its reference, close cannot
				 * take the last one, revoke finalizes only at
				 * refcnt <= 1, and service destroy finalizes only
				 * after taskqueue_drain_all() has waited for this
				 * task.  It is kept as the claim check.
				 */
				while (refcount_load(&s->ci_refcnt) > 2 &&
				    !(s->ci_flags & MAC_CAPABILITY_SF_FINALIZED)) {
					mtx_unlock(&s->ci_mtx);
					mac_capability_instance_wait_refs(s, 2,
					    "mac_capabilitysr");
					mtx_lock(&s->ci_mtx);
				}
				/* Another finalizer may have won while we slept. */
				if (!(s->ci_flags & MAC_CAPABILITY_SF_FINALIZED)) {
					s->ci_flags |= MAC_CAPABILITY_SF_FINALIZED;
					mtx_unlock(&s->ci_mtx);
					mac_capability_revoke_callback(s,
					    MAC_CAPABILITY_REVOKE_BY_SERVICE);
					mtx_lock(&s->ci_mtx);
				}
			}
		}
		if (retry)
			break;
	}

	/* If dead, drain any remaining RX messages. */
	if (s->ci_flags & MAC_CAPABILITY_SF_DEAD)
		mac_capability_instance_drain_rxq(s, &deadq);
	s->ci_dispatching = false;
	if (STAILQ_EMPTY(&s->ci_rxq))
		s->ci_kick_pending = false;
	if (s->ci_kick_pending && !(s->ci_flags & MAC_CAPABILITY_SF_DEAD) &&
	    !STAILQ_EMPTY(&s->ci_rxq)) {
		s->ci_kick_pending = false;
		s->ci_dispatching = true;
		taskqueue_enqueue(svc->csvc_taskq, &s->ci_task);
	}

	mtx_unlock(&s->ci_mtx);
	mac_capability_free_msgq_deferred(&deadq);
	mac_capability_instance_rele(s);
}

int
mac_capability_service_create(const struct mac_capability_service_params *p,
    struct mac_capability_service **svcp)
{
	struct mac_capability_service *svc;
	uint32_t queue_depth, instance_limit;

	if (p == NULL || p->name == NULL || p->name[0] == '\0')
		return (EINVAL);
	if (strlen(p->name) >= MAC_CAPABILITY_MAXNAME)
		return (ENAMETOOLONG);
	if (p->ops == NULL)
		return (EINVAL);
	if (p->ops->co_handler == NULL && p->ops->co_call == NULL)
		return (EINVAL);

	queue_depth = p->queue_depth > 0 ? p->queue_depth :
	    MAC_CAPABILITY_MAX_QUEUED;
	if (queue_depth > MAC_CAPABILITY_MAX_QUEUE_DEPTH)
		return (EINVAL);
	instance_limit = p->instance_limit > 0 ? p->instance_limit :
	    MAC_CAPABILITY_DEF_INSTANCE_LIMIT;
	if (instance_limit > MAC_CAPABILITY_MAX_INSTANCES)
		return (EINVAL);

	svc = malloc(sizeof(*svc), M_MAC_CAPABILITY, M_WAITOK | M_ZERO);
	strlcpy(svc->csvc_name, p->name, sizeof(svc->csvc_name));
	svc->csvc_ops = p->ops;
	svc->csvc_has_handler = p->ops->co_handler != NULL;
	svc->csvc_has_call = p->ops->co_call != NULL;
	svc->csvc_arg = p->arg;
	svc->csvc_instance_limit = instance_limit;
	svc->csvc_tx_limit = p->tx_limit > 0 ? p->tx_limit :
	    MAC_CAPABILITY_MAX_QUEUED;
	if (svc->csvc_tx_limit > MAC_CAPABILITY_MAX_TX_LIMIT)
		svc->csvc_tx_limit = MAC_CAPABILITY_MAX_TX_LIMIT;
	svc->csvc_queue_depth = queue_depth;
	svc->csvc_svc_flags = p->flags;
	LIST_INIT(&svc->csvc_instances);
	refcount_init(&svc->csvc_refcnt, 1);

	/* Only create a taskqueue if the service accepts async SENDMSG. */
	if (p->ops->co_handler != NULL) {
		svc->csvc_taskq = taskqueue_create("mac_capability_svc", M_WAITOK,
		    taskqueue_thread_enqueue, &svc->csvc_taskq);
		taskqueue_start_threads(&svc->csvc_taskq,
		    MIN(mp_ncpus, MAC_CAPABILITY_MAX_SVC_THREADS), PWAIT,
		    "mac_capability_%s", p->name);
	}

	sx_xlock(&mac_capability_registry_lock);
	if (mac_capability_service_lookup(p->name) != NULL) {
		SDT_PROBE5(mac_capability, , , queue__pressure,
		    p->name, (uint64_t)0, "service-duplicate",
		    0, 0);
		sx_xunlock(&mac_capability_registry_lock);
		if (svc->csvc_taskq != NULL)
			taskqueue_free(svc->csvc_taskq);
		free(svc, M_MAC_CAPABILITY);
		return (EEXIST);
	}
	LIST_INSERT_HEAD(&mac_capability_services, svc, csvc_link);
	counter_u64_add(mac_capability_stat_services, 1);
	sx_xunlock(&mac_capability_registry_lock);

	*svcp = svc;
	SDT_PROBE5(mac_capability, , , service__create, svc->csvc_name,
	    svc->csvc_svc_flags, svc->csvc_queue_depth, svc->csvc_tx_limit,
	    svc->csvc_instance_limit);
	return (0);
}

/*
 * Internal revoke with reason — shared by mac_capability_instance_revoke()
 * and mac_capability_service_destroy().
 */
static void
mac_capability_instance_revoke_reason(struct mac_capability_instance *s,
    enum mac_capability_revoke_reason reason)
{
	struct mac_capability_service *svc = s->ci_service;
	struct mac_capability_msgq deadq;
	sbintime_t start __unused;

	start = getsbinuptime();
	STAILQ_INIT(&deadq);
	mtx_lock(&s->ci_mtx);
	if (s->ci_flags & MAC_CAPABILITY_SF_DEAD) {
		mtx_unlock(&s->ci_mtx);
		goto out;
	}
	mac_capability_instance_mark_dead_locked(s, MAC_CAPABILITY_SF_REVOKED);
	/*
	 * Detach the RX queue now and free it at "out", with ci_mtx dropped
	 * and through the reaper: a queued message may carry the last
	 * reference to a descriptor, whose close can sleep, and the caller
	 * may hold a reference to the instance that descriptor is.
	 */
	mac_capability_instance_drain_rxq(s, &deadq);
	/* Do NOT drain the TX queue here — let the receiver read
	 * already-queued messages before seeing ECONNRESET. */

	wakeup(&s->ci_txq);
	KNOTE_LOCKED(&s->ci_rknotes, 0);
	KNOTE_LOCKED(&s->ci_wknotes, 0);

	/*
	 * If the current thread IS the handler (self-revoke from
	 * co_handler), don't wait — the handler is still on the stack.
	 * The dispatch loop or close path fires co_revoke later.
	 */
	if (s->ci_handler_td == curthread) {
		mtx_unlock(&s->ci_mtx);
		goto out;
	}

	/* Wait for in-flight handlers and calls. */
	while (s->ci_inflight > 0)
		msleep(&s->ci_inflight, &s->ci_mtx, 0, "mac_capabilityrev", 0);

	/*
	 * If the refcount is > 1, someone else still holds the instance
	 * (e.g., the terminate collection loop or userspace).  Defer
	 * co_revoke to the close path — it will fire after the last
	 * holder releases.
	 */
	if (refcount_load(&s->ci_refcnt) > 1) {
		mtx_unlock(&s->ci_mtx);
		goto out;
	}

	/* Guard: co_revoke fires exactly once. */
	if (s->ci_flags & MAC_CAPABILITY_SF_FINALIZED) {
		mtx_unlock(&s->ci_mtx);
		goto out;
	}
	s->ci_flags |= MAC_CAPABILITY_SF_FINALIZED;
	mtx_unlock(&s->ci_mtx);

	if (svc != NULL) {
		SDT_PROBE6(mac_capability, , , instance__finalize,
		    svc->csvc_name, s->ci_badge, reason,
		    curthread->td_proc->p_pid, curthread->td_ucred,
		    curthread->td_ucred->cr_imageid);
		SDT_PROBE6(mac_capability, , , state, svc->csvc_name, s->ci_badge,
		    s->ci_flags, s->ci_restricted, curthread->td_proc->p_pid,
		    curthread->td_ucred->cr_imageid);
	}
	mac_capability_revoke_callback(s, reason);

out:
	mac_capability_free_msgq_deferred(&deadq);
	if (svc != NULL) {
		SDT_PROBE4(mac_capability, , , revoke__done, svc->csvc_name,
		    s->ci_badge, reason, getsbinuptime() - start);
	}
}

/*
 * Free a service struct.  Called when the last reference drops —
 * either from destroy (if no instances remain) or from the last
 * instance's close.
 */
void
mac_capability_service_free(struct mac_capability_service *svc)
{

	if ((svc->csvc_flags & MAC_CAPABILITY_SVCF_DEAD_LISTED) != 0) {
		sx_xlock(&mac_capability_registry_lock);
		LIST_REMOVE(svc, csvc_link);
		sx_xunlock(&mac_capability_registry_lock);
	}
	if (svc->csvc_taskq != NULL)
		taskqueue_free(svc->csvc_taskq);
	free(svc, M_MAC_CAPABILITY);
}

/* Service destroy is about to wait for something outside it (see mac_capability.h). */
static void
mac_capability_service_destroy_waiting(struct mac_capability_service *svc,
    enum mac_capability_destroy_wait_reason reason)
{

	SDT_PROBE2(mac_capability, , , service__destroy__wait, svc->csvc_name,
	    reason);
	EVENTHANDLER_DIRECT_INVOKE(mac_capability_destroy_wait, svc->csvc_name,
	    reason);
}

void
mac_capability_service_destroy(struct mac_capability_service *svc)
{
	struct mac_capability_instance *s;
	struct mac_capability_msgq deadq;
	struct mac_capability_callback_state *waiting;
	bool need_revoke;

	STAILQ_INIT(&deadq);

	SDT_PROBE2(mac_capability, , , service__destroy, svc->csvc_name,
	    svc->csvc_svc_flags);

	/*
	 * Mark destroying and revoke all instances under xlock.
	 * We do NOT call co_revoke here yet — the force-finalize
	 * pass below handles that after handlers have drained.
	 * We just set REVOKED, drain queues, and wake blocked
	 * readers so userspace sees ECONNRESET.
	 *
	 * Holding xlock prevents concurrent close from removing a
	 * instance out from under us.
	 */
	sx_xlock(&mac_capability_registry_lock);
	svc->csvc_flags |= MAC_CAPABILITY_SVCF_DESTROYING;
	/* Include unlinked constructors, authorization, and failed rollback. */
	if (svc->csvc_admissions != 0)
		mac_capability_service_destroy_waiting(svc,
		    MAC_CAPABILITY_DESTROY_WAIT_ADMISSION);
	while (svc->csvc_admissions != 0)
		sx_sleep(&svc->csvc_admissions, &mac_capability_registry_lock,
		    0, "capadmit", 0);
	LIST_FOREACH(s, &svc->csvc_instances, ci_svc_link) {
		mtx_lock(&s->ci_mtx);
		if (!(s->ci_flags & MAC_CAPABILITY_SF_DEAD)) {
			mac_capability_instance_mark_dead_locked(s,
			    MAC_CAPABILITY_SF_REVOKED);
			/* Detach now, free after the locks drop: a queued
			 * message's attached fd can recurse into
			 * mac_capability_instance_close() and sleep. */
			STAILQ_CONCAT(&deadq, &s->ci_rxq);
			s->ci_rxqlen = 0;
			STAILQ_CONCAT(&deadq, &s->ci_txq);
			s->ci_txqlen = 0;
			wakeup(&s->ci_txq);
			KNOTE_LOCKED(&s->ci_rknotes, 0);
			KNOTE_LOCKED(&s->ci_wknotes, 0);
		}
		mtx_unlock(&s->ci_mtx);
	}
	sx_xunlock(&mac_capability_registry_lock);
	mac_capability_free_msgq_deferred(&deadq);

	/* Wait for all in-flight async handlers to complete. */
	if (svc->csvc_taskq != NULL)
		taskqueue_drain_all(svc->csvc_taskq);

	/*
	 * Wait for in-flight work run in user threads to complete: co_call
	 * and the op-bracketed callback co_fdclose.  After taskqueue drain,
	 * any remaining inflight count is theirs.  Sleep on the busy
	 * instance's own count, under ci_mtx: every path that brings
	 * ci_inflight to 0 on a revoked instance wakes &ci_inflight with
	 * ci_mtx held.  A held reference keeps the instance while the
	 * registry lock is dropped; one that is in flight always has a
	 * reference (CALL holds one, co_fdclose runs under a file reference
	 * before close drops the last).
	 */
	for (;;) {
		struct mac_capability_instance *busy = NULL;

		sx_slock(&mac_capability_registry_lock);
		LIST_FOREACH(s, &svc->csvc_instances, ci_svc_link) {
			mtx_lock(&s->ci_mtx);
			if (s->ci_inflight > 0) {
				/* In-flight work holds a reference (above). */
				KASSERT(refcount_load(&s->ci_refcnt) > 0,
				    ("in-flight instance %p without a reference",
				    s));
				if (mac_capability_instance_tryhold(s))
					busy = s;
			}
			mtx_unlock(&s->ci_mtx);
			if (busy != NULL)
				break;
		}
		sx_sunlock(&mac_capability_registry_lock);
		if (busy == NULL)
			break;
		mtx_lock(&busy->ci_mtx);
		if (busy->ci_inflight > 0)
			mac_capability_service_destroy_waiting(svc,
			    MAC_CAPABILITY_DESTROY_WAIT_INFLIGHT);
		while (busy->ci_inflight > 0)
			msleep(&busy->ci_inflight, &busy->ci_mtx, 0,
			    "mac_capabilitysyn", 0);
		mtx_unlock(&busy->ci_mtx);
		mac_capability_instance_rele(busy);
	}

	/* Remove from registry. */
	sx_xlock(&mac_capability_registry_lock);
	LIST_REMOVE(svc, csvc_link);
	LIST_INSERT_HEAD(&mac_capability_dead_services, svc, csvc_link);
	svc->csvc_flags |= MAC_CAPABILITY_SVCF_DEAD_LISTED;
	counter_u64_add(mac_capability_stat_services, -1);
	sx_xunlock(&mac_capability_registry_lock);

	/*
	 * Force-finalize all instances still on the service list.
	 * After taskqueue_drain_all, no handlers are running.
	 * For each instance: set FINALIZED and fire co_revoke.
	 * This must happen before destroy returns because the
	 * consumer module is about to unload — co_revoke's
	 * function pointer will become stale.
	 *
	 * We do NOT unlink instances or release reservation refs
	 * here.  Close handles that.  If close races, it checks
	 * FINALIZED under ci_mtx and waits for callback return.  A claimed
	 * callback on another thread must also return before unload completes.
	 *
	 * Scan from the list head each time: find the first
	 * instance that isn't FINALIZED, acquire a live reference, mark it,
	 * drop xlock, fire co_revoke, release ref, repeat.
	 * O(N²) worst case, but N is small and this only runs
	 * during module unload.
	 */
	for (;;) {
		waiting = NULL;
		sx_xlock(&mac_capability_registry_lock);
		LIST_FOREACH(s, &svc->csvc_instances, ci_svc_link) {
			mtx_lock(&s->ci_mtx);
			need_revoke =
			    !(s->ci_flags & MAC_CAPABILITY_SF_FINALIZED);
			if (need_revoke && mac_capability_instance_tryhold(s)) {
				s->ci_flags |= MAC_CAPABILITY_SF_FINALIZED;
				mtx_unlock(&s->ci_mtx);
				break;
			}
			if (!(s->ci_flags & MAC_CAPABILITY_SF_REVOKE_DONE)) {
				/*
				 * Close may own a zero-ref instance, or another
				 * finalizer may still be inside module code.  Pin
				 * only its result while registry lock keeps s alive.
				 */
				mtx_unlock(&s->ci_mtx);
				waiting = mac_capability_callback_state_get(s);
				break;
			}
			mtx_unlock(&s->ci_mtx);
		}
		sx_xunlock(&mac_capability_registry_lock);

		if (waiting != NULL) {
			if (!mac_capability_callback_state_done(waiting))
				mac_capability_service_destroy_waiting(svc,
				    MAC_CAPABILITY_DESTROY_WAIT_CALLBACK);
			mac_capability_callback_state_wait(waiting,
			    "caprevokewait");
			mac_capability_callback_state_rele(waiting);
			continue;
		}
		if (s == NULL)
			break;

		/* Our hold plus the file reference are the only permitted refs. */
		if (refcount_load(&s->ci_refcnt) > 2)
			mac_capability_service_destroy_waiting(svc,
			    MAC_CAPABILITY_DESTROY_WAIT_REFS);
		mac_capability_instance_wait_refs(s, 2, "caprevokerefs");
		SDT_PROBE6(mac_capability, , , instance__finalize,
		    svc->csvc_name, s->ci_badge, MAC_CAPABILITY_REVOKE_UNLOAD,
		    curthread->td_proc->p_pid, curthread->td_ucred,
		    curthread->td_ucred->cr_imageid);
		SDT_PROBE6(mac_capability, , , state, svc->csvc_name, s->ci_badge,
		    s->ci_flags, s->ci_restricted, curthread->td_proc->p_pid,
		    curthread->td_ucred->cr_imageid);
		mac_capability_revoke_callback(s, MAC_CAPABILITY_REVOKE_UNLOAD);
		mac_capability_instance_rele(s);
	}

	/*
	 * The messages of the service's instances that went to the reaper,
	 * and what their closes handed on, are freed before destroy returns:
	 * a descriptor the reaper still held would keep the service on the
	 * dead list.
	 */
	if (mac_capability_reap_busy())
		mac_capability_service_destroy_waiting(svc,
		    MAC_CAPABILITY_DESTROY_WAIT_REAP);
	mac_capability_reap_drain();
	/*
	 * Release our initial refcount (from service_create).
	 * Each instance still holds a reservation ref, and close
	 * acquires an additional ref — so the service struct
	 * stays alive until the last close frees it.  If all
	 * instances already closed, we are the last ref.
	 */
	if (refcount_release(&svc->csvc_refcnt))
		mac_capability_service_free(svc);
}

int
mac_capability_reply(struct mac_capability_instance *s, uint64_t reply_token,
    const void *out, size_t outlen,
    struct file **out_fds, struct filecaps *out_fcaps, int out_nfds)
{
	struct mac_capability_msg *msg, *discard;
	sbintime_t start __sdt_used;
	int error;

	start = getsbinuptime();
	if (outlen > MAC_CAPABILITY_MSG_PAYLOAD_SIZE)
		return (EMSGSIZE);
	if (out_nfds < 0 || out_nfds > MAC_CAPABILITY_MAX_FDS)
		return (EINVAL);
	if (outlen > 0 && out == NULL)
		return (EINVAL);
	if (out_nfds > 0 && out_fds == NULL)
		return (EINVAL);

	msg = mac_capability_msg_alloc(out, outlen, out_fds, out_fcaps, out_nfds);
	if (msg == NULL) {
		error = out_nfds > 0 ? EBADF : ENOMEM;
		goto done;
	}

	msg->cm_reply_token = reply_token;
	/* cm_badge, cm_cred, cm_abi intentionally zero for service→client. */

	mtx_lock(&s->ci_mtx);
	error = mac_capability_instance_enqueue_tx(s, msg, true, &discard);
	mtx_unlock(&s->ci_mtx);
	if (discard != NULL)
		mac_capability_msg_free_deferred(discard);

done:
	if (error == 0 && s->ci_service != NULL)
		SDT_PROBE3(mac_capability, , , reply,
		    s->ci_service->csvc_name, s->ci_badge, outlen);
	if (s->ci_service != NULL) {
		SDT_PROBE5(mac_capability, , , reply__done, s->ci_service->csvc_name,
		    s->ci_badge, outlen, error, getsbinuptime() - start);
	}

	return (error);
}

int
mac_capability_notify(struct mac_capability_instance *s, const void *data, size_t datalen,
    struct file **fds, struct filecaps *fcaps, int nfds)
{
	struct mac_capability_msg *msg, *discard;
	sbintime_t start __sdt_used;
	int error;

	start = getsbinuptime();
	if (datalen > MAC_CAPABILITY_MSG_PAYLOAD_SIZE)
		return (EMSGSIZE);
	if (nfds < 0 || nfds > MAC_CAPABILITY_MAX_FDS)
		return (EINVAL);
	if (datalen > 0 && data == NULL)
		return (EINVAL);
	if (nfds > 0 && fds == NULL)
		return (EINVAL);

	msg = mac_capability_msg_alloc(data, datalen, fds, fcaps, nfds);
	if (msg == NULL) {
		error = nfds > 0 ? EBADF : ENOMEM;
		goto done;
	}
	/* cm_badge, cm_cred, cm_abi intentionally zero for service→client. */

	mtx_lock(&s->ci_mtx);
	error = mac_capability_instance_enqueue_tx(s, msg, false, &discard);
	mtx_unlock(&s->ci_mtx);
	if (discard != NULL)
		mac_capability_msg_free_deferred(discard);

done:
	if (error == 0 && s->ci_service != NULL)
		SDT_PROBE3(mac_capability, , , notify,
		    s->ci_service->csvc_name, s->ci_badge, datalen);
	if (s->ci_service != NULL) {
		SDT_PROBE5(mac_capability, , , notify__done, s->ci_service->csvc_name,
		    s->ci_badge, datalen, error, getsbinuptime() - start);
	}

	return (error);
}

int
mac_capability_forward(struct mac_capability_instance *s, const struct mac_capability_msg *src)
{
	struct mac_capability_msg *msg, *discard;
	sbintime_t start __unused;
	int error;

	start = getsbinuptime();
	if (s->ci_service != NULL)
		SDT_PROBE3(mac_capability, , , forward,
		    s->ci_service->csvc_name, s->ci_badge, src->cm_datalen);
#if defined(MAC_CAPABILITY_TEST_PERMISSIVE) && !defined(KLD_MODULE)
	/* The park is in the kernel only (mac_capability_testissuer.c). */
	mac_capability_test_issuer_park(src->cm_process.pid, src->cm_datalen);
#endif

	msg = mac_capability_msg_alloc_full(src->cm_data, src->cm_datalen,
	    src->cm_nfds > 0 ? src->cm_fdset->fds : NULL,
	    src->cm_nfds > 0 ? src->cm_fdset->fcaps : NULL,
	    src->cm_nfds > 0 ? src->cm_fdset->xfer_state : NULL, src->cm_nfds,
	    src->cm_badge, src->cm_reply_token, src->cm_cred, src->cm_abi);
	if (msg == NULL)
		return (src->cm_nfds > 0 ? EBADF : ENOMEM);
	msg->cm_process = src->cm_process;
	msg->cm_auth_stamp = src->cm_auth_stamp;
	msg->cm_authority = src->cm_authority;
	cap_authority_retain(msg->cm_authority);
	if (src->cm_nfds > 0) {
		memcpy(msg->cm_fdset->fde_flags, src->cm_fdset->fde_flags,
		    src->cm_nfds * sizeof(msg->cm_fdset->fde_flags[0]));
		memcpy(msg->cm_fdset->cloexec_state, src->cm_fdset->cloexec_state,
		    src->cm_nfds * sizeof(uint8_t));
		memcpy(msg->cm_fdset->clofork_state, src->cm_fdset->clofork_state,
		    src->cm_nfds * sizeof(uint8_t));
	}

	mtx_lock(&s->ci_mtx);
	error = mac_capability_instance_enqueue_tx(s, msg, false, &discard);
	mtx_unlock(&s->ci_mtx);
	if (discard != NULL)
		mac_capability_msg_free_deferred(discard);

	if (s->ci_service != NULL)
		SDT_PROBE5(mac_capability, , , forward__done,
		    s->ci_service->csvc_name, s->ci_badge,
		    src->cm_datalen, error, getsbinuptime() - start);

	return (error);
}

void
mac_capability_instance_revoke(struct mac_capability_instance *s)
{

	if (s->ci_service != NULL)
		SDT_PROBE3(mac_capability, , , revoke,
		    s->ci_service->csvc_name, s->ci_badge,
		    MAC_CAPABILITY_REVOKE_BY_SERVICE);
	mac_capability_instance_revoke_reason(s, MAC_CAPABILITY_REVOKE_BY_SERVICE);
}

/*
 * Mark the instance CLOSED or REVOKED.  The first such mark runs the death
 * hook, once, with ci_mtx held.
 */
void
mac_capability_instance_mark_dead_locked(struct mac_capability_instance *s,
    int flag)
{
	struct mac_capability_death_watch *w;

	mtx_assert(&s->ci_mtx, MA_OWNED);
	KASSERT(flag == MAC_CAPABILITY_SF_CLOSED ||
	    flag == MAC_CAPABILITY_SF_REVOKED, ("not a death flag: %#x", flag));
	if ((s->ci_flags & MAC_CAPABILITY_SF_DEAD) == 0) {
		while ((w = LIST_FIRST(&s->ci_death_watches)) != NULL) {
			LIST_REMOVE(w, dw_link);
			w->dw_armed = false;
			w->dw_fn(w->dw_arg);
		}
	}
	s->ci_flags |= flag;
}

bool
mac_capability_instance_watch_death(struct mac_capability_instance *s,
    struct mac_capability_death_watch *w)
{
	bool armed;

	KASSERT(!w->dw_armed, ("death watch armed twice"));
	mtx_lock(&s->ci_mtx);
	armed = (s->ci_flags & MAC_CAPABILITY_SF_DEAD) == 0;
	if (armed) {
		w->dw_armed = true;
		LIST_INSERT_HEAD(&s->ci_death_watches, w, dw_link);
	}
	mtx_unlock(&s->ci_mtx);
	return (armed);
}

bool
mac_capability_instance_unwatch_death(struct mac_capability_instance *s,
    struct mac_capability_death_watch *w)
{
	bool disarmed;

	mtx_lock(&s->ci_mtx);
	disarmed = w->dw_armed;
	if (disarmed) {
		LIST_REMOVE(w, dw_link);
		w->dw_armed = false;
	}
	mtx_unlock(&s->ci_mtx);
	return (disarmed);
}

void
mac_capability_instance_hold(struct mac_capability_instance *s)
{

	refcount_acquire(&s->ci_refcnt);
}

/*
 * Take a reference only if the instance is not already being torn down.
 * A close drops the count to zero before co_revoke detaches the instance
 * from its owner's structures, so a lookup through such a structure, made
 * under the structure's lock, must not revive it.
 */
bool
mac_capability_instance_tryhold(struct mac_capability_instance *s)
{

	return (refcount_acquire_if_not_zero(&s->ci_refcnt));
}

/*
 * Drop a reference, and wake a thread waiting in
 * mac_capability_instance_wait_refs() if the count may now have reached
 * its threshold (1 or 2).
 *
 * Once the reference is dropped, a last close may free s
 * (mac_capability_instance_free()).  The releaser therefore registers in
 * ci_releasing before dropping it, and the free waits until every
 * registered releaser has left; the releaser's last access to s is the
 * decrement that leaves, and the wakeup that may follow uses only the
 * address of its word.
 *
 * Waiters register in ci_refwaiters, so a release with no waiter makes no
 * wakeup call.  The seq_cst fences here and in wait_refs order each side's
 * store before its load: either the waiter sees this release, or this
 * release sees the waiter, and its wakeup() takes the sleep queue lock that
 * the waiter holds from its check until it is asleep.
 */
void
mac_capability_instance_rele(struct mac_capability_instance *s)
{
	u_int rel;
	bool last;

	atomic_add_int(&s->ci_releasing, 1);
	last = refcount_release(&s->ci_refcnt);
#if defined(MAC_CAPABILITY_TEST_PERMISSIVE) && !defined(KLD_MODULE)
	/* Test kernel: the armed thread stops here, its reference dropped. */
	if (!last)
		mac_capability_test_issuer_rele_park(s);
#endif
	atomic_thread_fence_seq_cst();
	if (!last && atomic_load_int(&s->ci_refwaiters) != 0 &&
	    refcount_load(&s->ci_refcnt) <= 2)
		wakeup(s);
	/* Our reads of s happen before the freeing thread's (acquire). */
	atomic_thread_fence_rel();
	rel = atomic_fetchadd_int(&s->ci_releasing, -1);
	if (rel == (MAC_CAPABILITY_REL_DRAIN | 1))
		wakeup(__DEVOLATILE(u_int *, &s->ci_releasing));
}

/*
 * Sleep until at most max references remain on s.  The caller holds one of
 * them, and not ci_mtx.  The count is read again with the sleep queue
 * locked, after registering as a waiter (see
 * mac_capability_instance_rele()), so a release cannot fall between the
 * check and the sleep.
 */
void
mac_capability_instance_wait_refs(struct mac_capability_instance *s,
    u_int max, const char *wmesg)
{

	KASSERT(max >= 1 && max <= 2, ("unsupported reference threshold"));
	mtx_assert(&s->ci_mtx, MA_NOTOWNED);
	WITNESS_WARN(WARN_GIANTOK | WARN_SLEEPOK, NULL,
	    "mac_capability_instance_wait_refs");
	/* Unload calls this with Giant held; sleepq_wait() must not hold it. */
	DROP_GIANT();
	atomic_add_int(&s->ci_refwaiters, 1);
	atomic_thread_fence_seq_cst();
	for (;;) {
		sleepq_lock(s);
		if (refcount_load(&s->ci_refcnt) <= max) {
			sleepq_release(s);
			break;
		}
		sleepq_add(s, NULL, wmesg, SLEEPQ_SLEEP, 0);
		sleepq_wait(s, 0);
	}
	atomic_subtract_int(&s->ci_refwaiters, 1);
	PICKUP_GIANT();
}

void
mac_capability_instance_kick(struct mac_capability_instance *s)
{
	struct mac_capability_service *svc;

	mtx_lock(&s->ci_mtx);
	svc = s->ci_service;
	if (svc == NULL || svc->csvc_taskq == NULL ||
	    (s->ci_flags & MAC_CAPABILITY_SF_DEAD)) {
		mtx_unlock(&s->ci_mtx);
		return;
	}
	/*
	 * A running dispatch has already removed the message it is handling
	 * from ci_rxq.  If that handler returns MAC_CAPABILITY_HANDLER_RETRY,
	 * the message goes back to the RX head and waits for a kick, so a kick
	 * that arrives meanwhile must be latched even though ci_rxq looks
	 * empty; otherwise the retried message stalls until some later kick.
	 * The dispatcher drops the latch if the queue is empty when it ends.
	 */
	if (s->ci_dispatching) {
		s->ci_kick_pending = true;
	} else if (STAILQ_EMPTY(&s->ci_rxq)) {
		mtx_unlock(&s->ci_mtx);
		return;
	} else {
		s->ci_dispatching = true;
		taskqueue_enqueue(svc->csvc_taskq, &s->ci_task);
	}
	mtx_unlock(&s->ci_mtx);
}

void
mac_capability_instance_set_priv(struct mac_capability_instance *s, void *priv)
{

	s->ci_priv = priv;
}

void
mac_capability_authorization_snapshot(struct thread *td,
    struct mac_capability_authorization *context)
{
	struct proc *p = td->td_proc;
	bool acquired;

	acquired = !PROC_LOCKED(p);
	if (acquired)
		PROC_LOCK(p);
	cap_authority_stamp_locked(p, &context->authority);
	context->process_uniqueid = p->p_uniqueid;
	context->process_imageid = p->p_ucred->cr_imageid;
	if (acquired)
		PROC_UNLOCK(p);
}

/*
 * The same, from the credential a hook was given and without the process
 * lock, for hooks that may not take it: the prison checks run with the
 * prison's mutex held, which orders after process locks.  The authority is
 * what the credential recorded (mac_capability_cred_authority_stamp());
 * the process identity is constant once assigned at fork.  The credential
 * must be the calling thread's: its stamp is checked against curproc's
 * generation and paired with curproc's identity.
 */
void
mac_capability_authorization_snapshot_cred(struct ucred *cred,
    struct mac_capability_authorization *context)
{
	struct proc *p = curproc;

	KASSERT(cred == curthread->td_ucred,
	    ("%s: credential %p is not the caller's %p", __func__, cred,
	    curthread->td_ucred));
	mac_capability_cred_authority_stamp(cred, p, &context->authority);
	context->process_uniqueid = p->p_uniqueid;
	context->process_imageid = cred->cr_imageid;
}

bool
mac_capability_instance_authorization_allows(struct mac_capability_instance *s,
    const struct mac_capability_authorization *context, uint64_t accessor_imageid)
{
	bool allowed;

	mtx_lock(&s->ci_mtx);
	allowed = (s->ci_flags & MAC_CAPABILITY_SF_DEAD) == 0 &&
	    cap_authority_binding_matches(&s->ci_binding, &context->authority,
	    context->process_uniqueid, context->process_imageid);
	if (allowed && s->ci_binding.authority != NULL)
		allowed = context->process_imageid != 0 &&
		    context->process_imageid == accessor_imageid;
	mtx_unlock(&s->ci_mtx);
	return (allowed);
}

void *
mac_capability_instance_get_priv(struct mac_capability_instance *s)
{

	return (s->ci_priv);
}

uint64_t
mac_capability_instance_get_badge(struct mac_capability_instance *s)
{

	return (s->ci_badge);
}

/*
 * Process -> coalition identity provider hook.
 *
 * An rmlock keeps a reader from racing the coalition module's unload:
 * readers take the shared side (cheap, non-sleepable, so callers may hold a
 * process lock); the module takes the exclusive side only to install or
 * clear its provider.
 */
static struct rmlock mac_capability_proc_coalition_lock;
static mac_capability_proc_coalition_fn mac_capability_proc_coalition_hook;

static void
mac_capability_proc_coalition_lock_init(void *arg __unused)
{

	rm_init(&mac_capability_proc_coalition_lock, "mac_capability_proccoal");
}
SYSINIT(mac_capability_proccoal, SI_SUB_LOCK, SI_ORDER_ANY,
    mac_capability_proc_coalition_lock_init, NULL);

void
mac_capability_proc_coalition_hook_set(mac_capability_proc_coalition_fn fn)
{

	rm_wlock(&mac_capability_proc_coalition_lock);
	mac_capability_proc_coalition_hook = fn;
	rm_wunlock(&mac_capability_proc_coalition_lock);
}

bool
mac_capability_proc_coalition(struct proc *p,
    struct mac_capability_proc_coalition *out)
{
	struct rm_priotracker tracker;
	mac_capability_proc_coalition_fn fn;
	bool found;

	bzero(out, sizeof(*out));
	rm_rlock(&mac_capability_proc_coalition_lock, &tracker);
	fn = mac_capability_proc_coalition_hook;
	found = fn != NULL && fn(p, out);
	rm_runlock(&mac_capability_proc_coalition_lock, &tracker);
	return (found);
}


const void *
mac_capability_msg_data(const struct mac_capability_msg *msg)
{
	return (msg->cm_data);
}

size_t
mac_capability_msg_datalen(const struct mac_capability_msg *msg)
{
	return (msg->cm_datalen);
}

struct file **
mac_capability_msg_fds(const struct mac_capability_msg *msg)
{
	if (msg->cm_fdset == NULL)
		return (NULL);
	return (__DECONST(struct file **, msg->cm_fdset->fds));
}

struct filecaps *
mac_capability_msg_fcaps(const struct mac_capability_msg *msg)
{
	if (msg->cm_fdset == NULL)
		return (NULL);
	return (__DECONST(struct filecaps *, msg->cm_fdset->fcaps));
}

int
mac_capability_msg_nfds(const struct mac_capability_msg *msg)
{
	return (msg->cm_nfds);
}

uint64_t
mac_capability_msg_badge(const struct mac_capability_msg *msg)
{
	return (msg->cm_badge);
}

uint64_t
mac_capability_msg_token(const struct mac_capability_msg *msg)
{
	return (msg->cm_reply_token);
}

struct ucred *
mac_capability_msg_cred(const struct mac_capability_msg *msg)
{
	return (msg->cm_cred);
}
