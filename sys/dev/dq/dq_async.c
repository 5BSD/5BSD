/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * DescriptorQueue: asynchronous page operations and the pager object's
 * lifecycle (D102 as amended by D105 B1-B3, B10).
 *
 * READ_ASYNC (sendfile filling busy pages) and WRITE_ASYNC (writeback of
 * share-busied dirty pages) have no waiting requester.  The queue owns
 * them: each is on q_async with a deadline the queue enforces through one
 * callout armed to the earliest; a reply, the deadline, a revoke or a close
 * unlinks the event under q_mtx and hands it to dq_taskq, whose completion
 * takes the VM object write lock with no dq lock held and finishes the
 * pages: a written page is undirtied and deactivated, a refused one stays
 * dirty and is reactivated, a read page is filled and validated, a failed
 * read reaches sendfile through iodone.  One completion path, one lock
 * order (q_mtx, released, then the VM object lock).
 *
 * The pager object's teardown (B2): o_closing is set under the VM object
 * write lock first, so no new page I/O starts; the pending operations are
 * then completed with an error and waited for (dq's own work only), and the
 * pages removed.  The object's close gives the dq object's creation VM
 * reference up in the deferred close below; a mapping that outlives the
 * descriptor keeps the pager object, and the id, until it goes (C9).  The
 * controller is never waited for (I11).
 */

#include "opt_dq.h"

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/callout.h>
#include <sys/condvar.h>
#include <sys/event.h>
#include <sys/kernel.h>
#include <sys/limits.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mutex.h>
#include <sys/proc.h>
#include <sys/refcount.h>
#include <sys/rwlock.h>
#include <sys/sdt.h>
#include <sys/taskqueue.h>
#include <sys/tree.h>
#include <sys/vmmeter.h>

#include <vm/vm.h>
#include <vm/vm_param.h>
#include <vm/pmap.h>
#include <vm/vm_object.h>
#include <vm/vm_page.h>
#include <vm/vm_pageout.h>
#include <vm/vm_pager.h>
#include <vm/vm_radix.h>

#include <dev/dq/dq.h>
#include <dev/dq/dq_var.h>

static void	dq_async_task(void *arg, int pending);

void
dq_async_queue_init(struct dq_queue *q)
{

	TAILQ_INIT(&q->q_async);
	TAILQ_INIT(&q->q_roomq);
	callout_init_mtx(&q->q_callout, &q->q_mtx, 0);
}

/*
 * A room event (q_mtx held): a slot of the queue or async bytes or an
 * object's async count was freed, or memory with it, or the queue died.
 * An async post refused AGAIN may now go: msync's wait (dq_async_wait)
 * wakes, and the destroy tasks parked on q_roomq are enqueued.  No
 * polling looks for room (owner, 2026-11-19); this is the only way out.
 */
void
dq_queue_room_locked(struct dq_queue *q)
{
	struct dq_object *o;

	DQ_LOCK_ASSERT(q);
	q->q_roomgen++;
	if (!DQ_WAKE(DQ_WAKE_ASYNC_ROOM))
		return;
	wakeup(&q->q_roomgen);
	while ((o = TAILQ_FIRST(&q->q_roomq)) != NULL) {
		TAILQ_REMOVE(&q->q_roomq, o, o_roomlink);
		o->o_onroomq = false;
		DQO_LOCK(o);
		dq_object_destroy_kick_locked(o);
		DQO_UNLOCK(o);
	}
}

/*
 * An event the destroy task waits for (o_mtx held): queue it, or, while
 * a pass runs, have that pass run again.
 */
void
dq_object_destroy_kick_locked(struct dq_object *o)
{

	DQO_LOCK_ASSERT(o);
	switch (o->o_destroy_state) {
	case DQ_DESTROY_IDLE:
		o->o_destroy_state = DQ_DESTROY_QUEUED;
		taskqueue_enqueue(dq_taskq, &o->o_destroy);
		break;
	case DQ_DESTROY_RUNNING:
		o->o_destroy_state = DQ_DESTROY_AGAIN;
		break;
	default:
		break;
	}
}

/* The page deadline (o_mtx held, callout_init_mtx). */
static void
dq_object_destroy_deadline(void *arg)
{
#ifdef DQ_FAULT_INJECTION
	struct dq_object *o = arg;

	/* debug.dq.destroy_deadline_kicks: the kicks that make a pass. */
	if (o->o_destroy_state == DQ_DESTROY_IDLE ||
	    o->o_destroy_state == DQ_DESTROY_RUNNING)
		DQ_FI_COUNT(DQ_FI_DEADLINE_KICKS);
#endif
	dq_object_destroy_kick_locked(arg);
}

/* A pass that did not finish (no lock held): idle, or run again. */
static void
dq_object_destroy_pass_end(struct dq_object *o)
{

	DQO_LOCK(o);
	if (o->o_destroy_state == DQ_DESTROY_AGAIN) {
		o->o_destroy_state = DQ_DESTROY_QUEUED;
		taskqueue_enqueue(dq_taskq, &o->o_destroy);
	} else
		o->o_destroy_state = DQ_DESTROY_IDLE;
	DQO_UNLOCK(o);
}

/*
 * Record that o's async post found no room (q_mtx held): mem when what
 * it lacked was memory, which no dq event frees for sure.
 */
static void
dq_async_noroom_locked(struct dq_queue *q, struct dq_object *o, bool mem)
{

	DQ_LOCK_ASSERT(q);
	o->o_roomgen = q->q_roomgen;
	o->o_noroom_mem = mem;
}

/*
 * A page never waits forever (B1): the policy's deadline, else the default,
 * else DQ_PAGE_DEADLINE_MS.
 */
static sbintime_t
dq_page_deadline_locked(struct dq_object *o)
{
	int ms;

	DQO_LOCK_ASSERT(o);
	ms = o->o_policy.dp_deadline_ms;
	if (ms == DQ_DEADLINE_DEFAULT || ms == 0)
		ms = dq_default_deadline_ms;
	if (ms <= 0)
		ms = DQ_PAGE_DEADLINE_MS;
	return (sbinuptime() + (sbintime_t)ms * SBT_1MS);
}

sbintime_t
dq_page_deadline(struct dq_object *o)
{
	sbintime_t deadline;

	DQO_LOCK(o);
	deadline = dq_page_deadline_locked(o);
	DQO_UNLOCK(o);
	return (deadline);
}

static void
dq_async_arm_locked(struct dq_queue *q, sbintime_t deadline)
{

	DQ_LOCK_ASSERT(q);
	if (q->q_callout_at != 0 && q->q_callout_at <= deadline)
		return;
	q->q_callout_at = deadline;
	callout_reset_sbt(&q->q_callout, deadline, 0, dq_async_timeout, q,
	    C_ABSOLUTE);
}

static void
dq_async_handoff_locked(struct dq_queue *q, struct dq_async *da)
{

	DQ_LOCK_ASSERT(q);
	KASSERT(da->da_posted, ("dq: async %p handed off twice", da));
	TAILQ_REMOVE(&q->q_async, da, da_link);
	da->da_posted = false;
	taskqueue_enqueue(dq_taskq, &da->da_task);
}

/*
 * The controller answered (dq_queue_reply did the unlinking and attached
 * the reply).  The completion runs in the task, never in the ioctl.
 */
void
dq_async_replied_locked(struct dq_queue *q, struct dq_async *da)
{

	da->da_listref = true;
	dq_async_handoff_locked(q, da);
}

/*
 * Fail a posted async operation: deadline, revoke, close or queue close.
 * interrupt: tell the controller, if it already read the event, that the
 * answer is no longer wanted (as a waiter that gives up does).
 */
static void
dq_async_fail_locked1(struct dq_queue *q, struct dq_async *da, bool interrupt)
{
	struct dq_event_k *ev;

	DQ_LOCK_ASSERT(q);
	if (!da->da_posted)
		return;
	ev = da->da_ev;
	if (ev->ev_linked) {
		if (ev->ev_state == DQ_EV_PENDING) {
			TAILQ_REMOVE(&q->q_pending, ev, ev_link);
			q->q_count--;
			q->q_bytes -= ev->ev_size;
			dq_queue_slots_freed(q, 1);
		} else {
			RB_REMOVE(dq_inflight_tree, &q->q_inflight, ev);
			q->q_stats.ds2_inflight--;
			if (interrupt && (q->q_flags & DQ_Q_CLOSING) == 0)
				da->da_interrupt = true;
		}
		ev->ev_linked = false;
		da->da_listref = true;
	}
	ev->ev_state = DQ_EV_FAILED;
	ev->ev_errno = EIO;
	dq_async_handoff_locked(q, da);
}

/* Revoke and queue close (dq_event_fail_locked): no INTERRUPT. */
void
dq_async_fail_locked(struct dq_queue *q, struct dq_async *da)
{

	dq_async_fail_locked1(q, da, false);
}

/*
 * The queue's deadline callout (B1), with q_mtx held: every expired
 * operation goes to the task; the callout is re-armed to the next.
 */
void
dq_async_timeout(void *arg)
{
	struct dq_queue *q;
	struct dq_async *da, *datmp;
	sbintime_t now, next;

	q = arg;
	DQ_LOCK_ASSERT(q);
	q->q_callout_at = 0;
	now = sbinuptime();
	next = 0;
	TAILQ_FOREACH_SAFE(da, &q->q_async, da_link, datmp) {
		if (da->da_deadline <= now) {
			q->q_stats.ds2_async_deadlines++;
			SDT_PROBE2(dq, , , event__deadline, q, da->da_ev);
			dq_async_fail_locked1(q, da, true);
		} else if (next == 0 || da->da_deadline < next)
			next = da->da_deadline;
	}
	if (next != 0)
		dq_async_arm_locked(q, next);
}

/*
 * Post a READ_ASYNC (write false: the pages are exclusive-busy, the object
 * unlocked) or a WRITE_ASYNC (write true: share-busied pages, called from
 * putpages with the object write-locked) for the run ma[0..count), which
 * covers [offset, offset + len) of the file (B3).  M_NOWAIT throughout, no
 * EDEADLK scan (the page daemon owns no queue), no quota sleeps: an
 * allocation failure, a full queue or a bound answers VM_PAGER_AGAIN, a
 * closing or revoked object or queue VM_PAGER_ERROR, a posted operation
 * VM_PAGER_PEND.  The page data is copied with the object lock dropped
 * (the pages are busy and paging is in progress, as the swap and vnode
 * pagers rely on), through pmap_quick_enter_page.  A WRITE_ASYNC's caller
 * is the kernel: the write-back is the kernel's, not a requester's, and
 * no process lock is taken under the VM object lock.
 *
 * A WRITE_ASYNC is counted in o_async from before it first drops the VM
 * object lock (its caller busied the pages under that lock) until its
 * completion or its refusal here (C9, review 4 R4-1): under the VM object
 * write lock, o_async == 0 means no dq write-back holds a page of the
 * object busy or its paging in progress, which the destroy task's settle
 * section relies on.  A refused post uncounts itself and, at 0, kicks
 * only a pass that waits for exactly that (o_asyncwait), never the pass
 * that posted it (review 5 R5-1).  A READ_ASYNC (sendfile) has no copy
 * window and is counted once posted.
 */
int
dq_async_post(struct dq_object *o, vm_object_t obj, vm_page_t *ma, int count,
    off_t offset, size_t len, bool write,
    void (*iodone)(void *, vm_page_t *, int, int), void *arg)
{
	struct dq_queue *q;
	struct dq_event_k *ev;
	struct dq_async *da;
	struct dq_write_body *wb;
	struct dq_read_body *rb;
	void *va;
	size_t bodylen, n, off;
	char *body;
	int error __diagused, i, rv;

	q = o->o_queue;
	if (write)
		VM_OBJECT_ASSERT_WLOCKED(obj);
	bodylen = write ? roundup2(sizeof(*wb) + len, 8) : sizeof(*rb);
	ev = dq_event_alloc_flags(o, write ? DQ_OP_WRITE_ASYNC :
	    DQ_OP_READ_ASYNC, NULL, bodylen, curthread, write, M_NOWAIT);
	da = ev == NULL ? NULL : malloc(sizeof(*da) +
	    (size_t)count * sizeof(vm_page_t), M_DQ, M_NOWAIT | M_ZERO);
	if (da == NULL) {
		/* Memory: a completion frees what this would have taken. */
		if (ev != NULL)
			dq_event_rele(ev);
		DQ_LOCK(q);
		dq_async_noroom_locked(q, o, true);
		DQ_UNLOCK(q);
		return (VM_PAGER_AGAIN);
	}
	body = (char *)&ev->ev_hdr + sizeof(struct dq_event);
	if (write) {
		DQO_LOCK(o);
		KASSERT(o->o_vmowned || o->o_writemappings > 0 || o->o_flushref,
		    ("dq: write-back of object %p with no writer", o));
		o->o_async++;
		DQO_UNLOCK(o);
		wb = (struct dq_write_body *)body;
		wb->dw_offset = offset;
		wb->dw_len = len;
		wb->dw_flags = 0;
		VM_OBJECT_WUNLOCK(obj);
		for (i = 0, off = 0; i < count && off < len; i++,
		    off += PAGE_SIZE) {
			n = MIN(PAGE_SIZE, len - off);
			va = pmap_quick_enter_page(ma[i]);
			memcpy((char *)(wb + 1) + off, va, n);
			pmap_quick_remove_page(va);
		}
		DQ_FI_PAUSE(DQ_FI_ASYNC_POST_COPY, 1);
		VM_OBJECT_WLOCK(obj);
	} else {
		rb = (struct dq_read_body *)body;
		rb->dr_offset = offset;
		rb->dr_len = len;
		rb->dr_pad0 = 0;
	}
	ev->ev_waited = true;
	ev->ev_async = da;
	da->da_ev = ev;
	da->da_obj = obj;
	da->da_offset = offset;
	da->da_invalgen = dq_object_invalgen(o);
	da->da_len = len;
	da->da_write = write;
	da->da_iodone = iodone;
	da->da_arg = arg;
	da->da_count = count;
	memcpy(da->da_pages, ma, (size_t)count * sizeof(vm_page_t));
	TASK_INIT(&da->da_task, 0, dq_async_task, da);
	da->da_deadline = ev->ev_deadline = dq_page_deadline(o);
	if (!write)
		vm_object_pip_add(obj, count);

	rv = VM_PAGER_PEND;
	DQ_LOCK(q);
	DQO_LOCK(o);
	/*
	 * After the last close only write-back is posted (the deferred
	 * close flushes); nothing reaches past the pager's size, which a
	 * shrink moves before it fails what already does (dq_object_cut).
	 * A write counts itself before its copy, so posts copying at once all
	 * count: at the per-object limit one may be refused AGAIN, and is
	 * retried on the room event (review 1 L2).
	 */
	if ((q->q_flags & DQ_Q_CLOSING) != 0 || o->o_state != DQ_OBJ_LIVE ||
	    o->o_closing || (!write && o->o_closed) ||
	    offset + (off_t)len > o->o_vmsize)
		rv = VM_PAGER_ERROR;
	else if (q->q_count >= q->q_depth ||
	    q->q_async_bytes + len > dq_max_inflight_bytes ||
	    (write ? o->o_async > dq_max_inflight_per_object :
	    o->o_async >= dq_max_inflight_per_object)) {
		rv = VM_PAGER_AGAIN;
		dq_async_noroom_locked(q, o, false);
	} else if (write)
		o->o_awrites++;
	else
		o->o_async++;
	if (rv != VM_PAGER_PEND && write) {
		/* The refused write-back's uncount, as a completion's. */
		KASSERT(o->o_async > 0, ("dq: async count"));
		o->o_async--;
		cv_broadcast(&o->o_async_cv);
		if (o->o_async == 0 && o->o_asyncwait &&
		    DQ_WAKE(DQ_WAKE_DESTROY))
			dq_object_destroy_kick_locked(o);
	}
	DQO_UNLOCK(o);
	if (rv == VM_PAGER_PEND) {
		error = dq_event_enqueue_locked(q, ev);
		KASSERT(error == 0, ("dq: async post past the depth"));
		q->q_async_bytes += len;
		q->q_nasync++;
		da->da_posted = true;
		TAILQ_INSERT_TAIL(&q->q_async, da, da_link);
		dq_async_arm_locked(q, da->da_deadline);
	}
	DQ_UNLOCK(q);
	if (rv != VM_PAGER_PEND) {
		if (!write)
			vm_object_pip_wakeupn(obj, count);
		ev->ev_async = NULL;
		dq_event_rele(ev);
		free(da, M_DQ);
	}
	return (rv);
}

/*
 * The completion, in dq_taskq with no dq lock held: finish the pages under
 * the VM object write lock, then account.  A written page is clean only
 * for the bytes the controller took; a partial write leaves the pages it
 * did not cover dirty and active (they are written again later).
 */
static void
dq_async_complete(struct dq_async *da)
{
	struct dq_event_k *ev;
	struct dq_object *o;
	struct dq_queue *q;
	struct dq_data *reply;
	struct dq_interrupt_body ib;
	struct dq_event_k *iev;
	vm_object_t obj;
	vm_page_t m;
	uint64_t written;
	size_t rlen;
	int error, i, ndone;
	struct dq_errrec *er;

	ev = da->da_ev;
	o = ev->ev_object;
	q = o->o_queue;
	obj = da->da_obj;
	reply = ev->ev_reply;
	error = ev->ev_state == DQ_EV_REPLIED ? ev->ev_errno : EIO;
	ndone = 0;
	if (da->da_write) {
		written = 0;
		if (error == 0 && reply != NULL)
			written = ((const struct dq_write_reply *)
			    reply->dd_bytes)->dwr_written;
		ndone = written >= da->da_len ? da->da_count :
		    (int)(written / PAGE_SIZE);
		VM_OBJECT_WLOCK(obj);
		for (i = 0; i < da->da_count; i++) {
			m = da->da_pages[i];
			if (i < ndone) {
				vm_page_undirty(m);
				vm_page_deactivate_noreuse(m);
			} else
				vm_page_activate(m);
			vm_page_sunbusy(m);
		}
		/*
		 * vm_object_page_clean counted these pages written when it
		 * posted them (PEND) and moved cleangeneration on; pages left
		 * dirty by a failure would then be skipped by the next msync,
		 * which would report success without writing them.  Mark the
		 * object possibly dirty again.
		 */
		if (ndone < da->da_count)
			vm_object_set_writeable_dirty(obj);
		vm_object_pip_wakeupn(obj, da->da_count);
		VM_OBJECT_WUNLOCK(obj);
		if (written != 0) {
			/* Vnode writeback raises it too (B7). */
			DQO_LOCK(o);
			dq_file_knote(o, NOTE_WRITE);
			DQO_UNLOCK(o);
		}
	} else {
		/*
		 * As getpages: a short reply inside the pager's size is an
		 * error, not cached zeros; an INVALIDATE while the event was
		 * out (it skipped these busy pages) makes the data suspect,
		 * so nothing is validated and sendfile gets EIO; the bytes
		 * past the size are zeros.  dd_len is all data: the reply
		 * path refuses DQ_REPLY_F_POSTOP for READ_ASYNC (only READ,
		 * WRITE, FALLOCATE and FSPACECTL carry a block), so dd_len
		 * equals dd_plen here.
		 */
		rlen = reply != NULL ? reply->dd_len : 0;
		if (error == 0 && rlen < da->da_len &&
		    da->da_offset + (off_t)rlen < dq_object_vmsize(o))
			error = EIO;
		if (error == 0 && dq_object_invalgen(o) != da->da_invalgen)
			error = EIO;
		if (error == 0) {
			dq_pager_fill_run(da->da_pages, da->da_count,
			    reply != NULL ? reply->dd_bytes : NULL, rlen);
			dq_pager_zero_past(o, da->da_pages, da->da_count,
			    da->da_offset);
			for (i = 0; i < da->da_count; i++) {
				if (da->da_pages[i] != bogus_page)
					vm_page_valid(da->da_pages[i]);
			}
		}
		/* The requested pages stay busy for iodone (N8). */
		da->da_iodone(da->da_arg, da->da_pages, da->da_count,
		    error != 0 ? EIO : 0);
		vm_object_pip_wakeupn(obj, da->da_count);
	}
	/*
	 * A task never sleeps for memory: the INTERRUPT is M_NOWAIT, and a
	 * failed allocation is counted (the controller's late reply gets
	 * ESRCH, which tells it the same).
	 */
	iev = NULL;
	if (da->da_interrupt) {
		ib.din_id = ev->ev_hdr.de_id;
		iev = dq_event_alloc_flags(o, DQ_OP_INTERRUPT, &ib, sizeof(ib),
		    NULL, true, M_NOWAIT);
	}
	DQ_LOCK(q);
	if (da->da_interrupt) {
		if (iev == NULL)
			q->q_stats.ds2_task_drops++;
		else if ((q->q_flags & DQ_Q_CLOSING) == 0)
			(void)dq_event_enqueue_locked(q, iev);
	}
	q->q_async_bytes -= da->da_len;
	q->q_nasync--;
	/*
	 * The object's count drops under q_mtx too, so the room event below
	 * follows every bound an AGAIN looked at (dq_async_post).
	 */
	DQO_LOCK(o);
	KASSERT(o->o_async > 0, ("dq: async count"));
	o->o_async--;
	if (da->da_write) {
		o->o_awrites--;
		if (ndone < da->da_count) {
			o->o_async_errs++;
			er = &o->o_errring[o->o_async_errs % DQ_ERRRING];
			er->er_gen = o->o_async_errs;
			er->er_start = da->da_offset + (off_t)ndone * PAGE_SIZE;
			er->er_end = da->da_offset + (off_t)da->da_len;
		}
	}
	if (da->da_shrink) {
		KASSERT(o->o_shrinkwait > 0, ("dq: shrink wait count"));
		o->o_shrinkwait--;
	}
	o->o_async_done++;
	cv_broadcast(&o->o_async_cv);
	/* A pass that returned on o_async != 0 waits for the last of them. */
	if (o->o_async == 0 && o->o_asyncwait && DQ_WAKE(DQ_WAKE_DESTROY))
		dq_object_destroy_kick_locked(o);
	DQO_UNLOCK(o);
	dq_queue_room_locked(q);
	DQ_UNLOCK(q);
	if (iev != NULL)
		dq_event_rele(iev);
	if (da->da_listref)
		dq_event_rele(ev);
	ev->ev_async = NULL;
	dq_event_rele(ev);		/* the allocation's; frees the reply */
	free(da, M_DQ);
}

static void
dq_async_task(void *arg, int pending __unused)
{

	dq_async_complete(arg);
}

/*
 * Wait for dq's own events with the VM object unlocked, event-driven: the
 * deadline (the caller's, a page deadline) is the only timeout.  all:
 * until no WRITE_ASYNC of the object is pending (msync(MS_SYNC), fsync),
 * woken by each completion.  Otherwise, after the async bounds answered
 * AGAIN, until the room event that frees what the post lacked (a slot, async
 * bytes, the object's async count, memory; dq_queue_room_locked) or the
 * queue's death.  Non-interruptible, as a disk wait; false once the
 * deadline has passed.
 */
bool
dq_async_wait(struct dq_object *o, sbintime_t deadline, bool all)
{
	struct dq_queue *q;
	int error;
	bool ok;

	ok = true;
	if (!all) {
		q = o->o_queue;
		DQ_LOCK(q);
		/*
		 * Memory (design W5).  In a page shortage the page daemon's
		 * wakeup announces it: vm_wait, which has no timeout (the
		 * deadline is looked at when it returns; the page daemon
		 * always makes progress).  Out of page shortage vm_wait
		 * would return at once and the flush would spin: the
		 * allocation failed for kernel address space or an arena,
		 * which a completion or a freed slot gives back, so wait
		 * for a room event, as for the bounds.
		 */
		if (o->o_noroom_mem && vm_page_count_min()) {
			DQ_UNLOCK(q);
			vm_wait(NULL);
			return (sbinuptime() < deadline);
		}
		while (q->q_roomgen == o->o_roomgen &&
		    (q->q_flags & DQ_Q_CLOSING) == 0) {
			error = msleep_sbt(&q->q_roomgen, &q->q_mtx, PVM,
			    "dqroom", deadline, 0, C_ABSOLUTE);
			if (error == EWOULDBLOCK) {
				ok = false;
				break;
			}
		}
		DQ_UNLOCK(q);
		return (ok);
	}
	DQO_LOCK(o);
	while (o->o_awrites > 0) {
		error = cv_timedwait_sbt(&o->o_async_cv, &o->o_mtx, deadline,
		    0, C_ABSOLUTE);
		if (error == EWOULDBLOCK && o->o_awrites > 0) {
			ok = false;
			break;
		}
	}
	DQO_UNLOCK(o);
	return (ok);
}

/*
 * A shrink (dq_object_cut, q_mtx held): the async operations of o that
 * reach past newsize are failed and counted in o_shrinkwait, which the
 * shrink waits on.  A failed write-back leaves its pages dirty; one inside
 * the new size is posted again later, clipped.
 */
void
dq_async_cut_locked(struct dq_queue *q, struct dq_object *o, off_t newsize)
{
	struct dq_async *da, *datmp;

	DQ_LOCK_ASSERT(q);
	TAILQ_FOREACH_SAFE(da, &q->q_async, da_link, datmp) {
		if (da->da_ev->ev_object != o ||
		    da->da_offset + (off_t)da->da_len <= newsize)
			continue;
		DQO_LOCK(o);
		o->o_shrinkwait++;
		DQO_UNLOCK(o);
		da->da_shrink = true;
		dq_async_fail_locked1(q, da, true);
	}
}

/* Complete every posted async operation of the object with an error. */
void
dq_object_cancel_async(struct dq_object *o)
{
	struct dq_queue *q;
	struct dq_async *da, *datmp;

	q = o->o_queue;
	DQ_LOCK(q);
	TAILQ_FOREACH_SAFE(da, &q->q_async, da_link, datmp) {
		if (da->da_ev->ev_object == o)
			dq_async_fail_locked1(q, da, true);
	}
	DQ_UNLOCK(q);
}

/*
 * The controller-side users of the pager object (revoke, queue close,
 * INVALIDATE, SETIDENT) hold a real VM reference on it while they work
 * (C9): nothing waits for them, and the deferred close decides its ending
 * from the references it finds (a hold present then makes the ending
 * mapped).  o_mtx excludes pgo_dealloc's clear of o_object, so the object
 * read under it is not freed while it is referenced; a reference count of
 * 0 means it is terminating.  False when there is no pager object to use.
 */
bool
dq_object_vm_hold(struct dq_object *o, vm_object_t *objp)
{
	vm_object_t obj;

	DQO_LOCK(o);
	obj = o->o_object;
	if (obj == NULL || !refcount_acquire_if_not_zero(&obj->ref_count)) {
		DQO_UNLOCK(o);
		return (false);
	}
	DQO_UNLOCK(o);
	*objp = obj;
	DQ_FI_PAUSE(DQ_FI_VM_HOLD, 1);
	return (true);
}

/*
 * The hold's release.  It may be the last reference and terminate the
 * object here, in the controller's thread: by then no dq write-back is
 * counted or can start (I11, see "The deferred close" below), so
 * vm_object_terminate's paging wait never waits for the controller, and
 * pgo_dealloc only queues the release task.
 */
void
dq_object_vm_drop(struct dq_object *o, vm_object_t obj)
{

	DQO_LOCK_ASSERT_NOTOWNED(o);
	vm_object_deallocate(obj);
}

/* The hold's o_closing test (C9 U4): revoke or an ending removed the pages. */
static bool
dq_object_vm_closing(struct dq_object *o)
{
	bool closing;

	DQO_LOCK(o);
	closing = o->o_closing;
	DQO_UNLOCK(o);
	if (!closing)
		DQ_FI_PAUSE(DQ_FI_VM_HOLD, 2);
	return (closing);
}

/*
 * B2, for revoke and queue close, in this order: o_closing under the VM
 * object write lock (no new page I/O: putpages and getpages answer
 * VM_PAGER_ERROR), the pending async operations completed with an error
 * and waited for (dq's own work), every page removed with pmap_remove_all
 * (a mapping sees the change on its next access; wired pages are handled
 * by vm_object_page_remove).  The VM object lives on with its mappings,
 * which now fault SIGBUS.  A closed object's destroy pass parked on an
 * event the teardown takes away (a room, its deadline, a write-back it
 * cancels before it was counted) is kicked in the section that sets
 * o_closing (review 6 R6-3): it then settles once the cancelled
 * write-backs have uncounted.  A kick in any other state does nothing.
 */
void
dq_object_vm_teardown(struct dq_object *o)
{
	vm_object_t obj;

	if (!dq_object_vm_hold(o, &obj))
		return;
	VM_OBJECT_WLOCK(obj);
	DQO_LOCK(o);
	o->o_closing = true;
	if (DQ_WAKE(DQ_WAKE_DESTROY))
		dq_object_destroy_kick_locked(o);
	DQO_UNLOCK(o);
	VM_OBJECT_WUNLOCK(obj);
	dq_object_cancel_async(o);
	DQO_LOCK(o);
	while (o->o_async > 0)
		cv_wait(&o->o_async_cv, &o->o_mtx);
	DQO_UNLOCK(o);
	VM_OBJECT_WLOCK(obj);
	vm_object_page_remove(obj, 0, 0, 0);
	VM_OBJECT_WUNLOCK(obj);
	dq_object_vm_drop(o, obj);
}

/*
 * The pager object of an object no file ever referenced (a mint whose
 * falloc failed, a RESOLVE FD answer refused or never taken): no mapping
 * was ever made, so the creation reference is shared at most with a
 * transient one, whose drop then terminates.  As B2, without the wait
 * for async operations a file never posted.
 */
void
dq_object_vm_unbound(struct dq_object *o)
{
	vm_object_t obj;

	obj = o->o_object;
	VM_OBJECT_WLOCK(obj);
	DQO_LOCK(o);
	KASSERT(!o->o_fdclosed && o->o_async == 0,
	    ("dq: unbound object %p with a file's state", o));
	o->o_closing = true;
	DQO_UNLOCK(o);
	vm_object_page_remove(obj, 0, 0, 0);
	VM_OBJECT_WUNLOCK(obj);
	DQO_LOCK(o);
	KASSERT(o->o_vmowned, ("dq: unbound object %p without its reference",
	    o));
	o->o_vmowned = false;
	DQO_UNLOCK(o);
	vm_object_deallocate(obj);
}

/*
 * B10: the VM object's size follows the presented size, in the shape of
 * vnode_pager_setsize and shm_dotruncate_locked: a shrink removes the
 * pages past the new end and zeroes the tail of the new last page, after
 * failing the page operations that hold pages past it (dq_object_cut), so
 * it never sleeps on a page only the controller's reply would free; a
 * growth sets the size and drops the old last page if it is partial, clean
 * and idle, since its zeroed tail is now inside the file and only the
 * controller knows what is there.  Called after SETIDENT, a GETATTR reply,
 * an extending WRITE, FALLOCATE, SETATTR{size} and a post-operation size,
 * never with a dq lock held.
 *
 * The target is the presented size as it is now, read under the VM object
 * lock (review 1 H1), never a size the caller saw: two callers that race
 * each sync to the latest di_size, whichever runs last, so the VM object
 * cannot end smaller than the presented size because a stale caller ran
 * second.
 */
void
dq_object_sync_vmsize(struct dq_object *o)
{
	vm_object_t obj;
	vm_pindex_t nobjsize;
	vm_page_t m;
	off_t newsize;
	int base, start;
	bool busy, tail;

	if (!dq_object_vm_hold(o, &obj))
		return;
	if (dq_object_vm_closing(o)) {
		dq_object_vm_drop(o, obj);
		return;
	}
	VM_OBJECT_WLOCK(obj);
	DQO_LOCK(o);
	newsize = (off_t)o->o_ident.di_size;
	DQO_UNLOCK(o);
	nobjsize = OFF_TO_IDX((uint64_t)newsize + PAGE_MASK);
	if (newsize == o->o_vmsize) {
		VM_OBJECT_WUNLOCK(obj);
		dq_object_vm_drop(o, obj);
		return;
	}
	if (newsize > o->o_vmsize) {
		if ((o->o_vmsize & PAGE_MASK) != 0) {
			m = vm_page_lookup(obj, OFF_TO_IDX(o->o_vmsize));
			if (m != NULL && vm_page_tryxbusy(m) != 0) {
				/* Write-protect first: it harvests the
				   modified bit into m->dirty. */
				if (!vm_page_wired(m) &&
				    vm_page_try_remove_write(m) &&
				    m->dirty == 0 && vm_page_try_remove_all(m))
					vm_page_free(m);
				else
					vm_page_xunbusy(m);
			}
		}
		DQO_LOCK(o);
		o->o_vmsize = newsize;
		DQO_UNLOCK(o);
		obj->size = nobjsize;
		VM_OBJECT_WUNLOCK(obj);
		dq_object_vm_drop(o, obj);
		return;
	}

	/*
	 * A shrink.  The pager's size moves first, so no new page-in or
	 * write-back reaches past it (the posts test it under q_mtx and
	 * o_mtx); then the operations already holding pages past it are
	 * failed through their normal completion and the async ones waited
	 * for (dq's own work, never the controller's); then the pages go.
	 */
	DQO_LOCK(o);
	o->o_vmsize = newsize;
	DQO_UNLOCK(o);
	VM_OBJECT_WUNLOCK(obj);
	dq_object_cut(o, newsize, IDX_TO_OFF(nobjsize));
	DQO_LOCK(o);
	while (o->o_shrinkwait > 0)
		cv_wait(&o->o_async_cv, &o->o_mtx);
	DQO_UNLOCK(o);
	VM_OBJECT_WLOCK(obj);
	if (o->o_vmsize == newsize) {
		/*
		 * A busy page left here belongs to a fault whose READ was
		 * failed and which is unwinding, or to the page daemon for a
		 * moment: vm_object_page_remove's sleep on it is not a wait
		 * for the controller.
		 */
		if (nobjsize < obj->size)
			vm_object_page_remove(obj, nobjsize, obj->size, 0);
		/*
		 * The new last page's tail, unless the size grew again
		 * meanwhile (C10 review 1 L1): that growth's sync is waiting
		 * on this object lock and owns the page, which may be wired
		 * and so would keep zeros inside the file.
		 */
		DQO_LOCK(o);
		tail = (off_t)o->o_ident.di_size == newsize;
		DQO_UNLOCK(o);
		base = newsize & PAGE_MASK;
		m = base != 0 && tail ? vm_page_lookup(obj,
		    OFF_TO_IDX(newsize)) : NULL;
		if (m != NULL) {
			/*
			 * The new last page.  Busy (a page-in in flight, which
			 * zeroes past the size itself; a write-back inside the
			 * new size): zero the tail without sleeping.
			 */
			busy = vm_page_tryxbusy(m) == 0;
			if (!busy && !vm_page_none_valid(m)) {
				pmap_zero_page_area(m, base, PAGE_SIZE - base);
				vm_page_set_valid_range(m, base,
				    PAGE_SIZE - base);
				start = roundup2(base, DEV_BSIZE);
				if (start < PAGE_SIZE)
					vm_page_clear_dirty(m, start,
					    PAGE_SIZE - start);
			} else if (busy && vm_page_all_valid(m))
				pmap_zero_page_area(m, base, PAGE_SIZE - base);
			if (!busy)
				vm_page_xunbusy(m);
		}
	}
	obj->size = OFF_TO_IDX((uint64_t)o->o_vmsize + PAGE_MASK);
	VM_OBJECT_WUNLOCK(obj);
	dq_object_vm_drop(o, obj);
}

/*
 * INVALIDATE (B2): the clean cached pages of [offset, offset + len), rounded
 * out to pages, are dropped and unmapped, so the next access faults or
 * reads them again; a dirty page of a shared mapping is kept and written
 * back.  This is vm_object_page_remove(OBJPR_CLEANONLY) except that a busy
 * page is skipped instead of slept on: it is being read from the
 * controller (and will hold what the controller answers) or written back
 * to it (dirty, so kept anyway), and the controller issuing the push must
 * never sleep on a page only its own reply can unbusy.  len 0 is to the
 * end.
 */
void
dq_object_invalidate(struct dq_object *o, off_t offset, off_t len)
{
	struct pctrie_iter pages;
	vm_object_t obj;
	vm_pindex_t start, end;
	vm_page_t p;

	if (!dq_object_vm_hold(o, &obj))
		return;
	if (dq_object_vm_closing(o)) {
		dq_object_vm_drop(o, obj);
		return;
	}
	start = OFF_TO_IDX(offset);
	end = len == 0 ? 0 : OFF_TO_IDX((uint64_t)offset + len + PAGE_MASK);
	VM_OBJECT_WLOCK(obj);
	/*
	 * Before the walk: a page-in already out (its page busy, skipped
	 * below) sees the generation move and reads again, so no byte from
	 * before the change is cached.
	 */
	DQO_LOCK(o);
	o->o_invalgen++;
	DQO_UNLOCK(o);
	if (obj->resident_page_count == 0)
		goto out;
	vm_page_iter_limit_init(&pages, obj, end);
	for (p = vm_radix_iter_lookup_ge(&pages, start); p != NULL;
	    p = vm_radix_iter_step(&pages)) {
		if (vm_page_tryxbusy(p) == 0)
			continue;
		if (vm_page_wired(p)) {
			/* sendfile in flight or a wired mapping: unmap only. */
			pmap_remove_all(p);
			vm_page_xunbusy(p);
			continue;
		}
		if (!vm_page_none_valid(p)) {
			if (!vm_page_try_remove_write(p)) {
				pmap_remove_all(p);
				vm_page_xunbusy(p);
				continue;
			}
			if (p->dirty != 0) {
				vm_page_xunbusy(p);
				continue;
			}
		}
		if (!vm_page_try_remove_all(p)) {
			pmap_remove_all(p);
			vm_page_xunbusy(p);
			continue;
		}
		vm_page_iter_free(&pages, p);
	}
out:
	VM_OBJECT_WUNLOCK(obj);
	dq_object_vm_drop(o, obj);
}

/*
 * The deferred close (A; C9, dq-ux4-close-vs-unmap-r2.md).  dq_close runs at
 * the last reference to the open file, which for a native process is the
 * last descriptor: its mappings hold the pager object, not the file
 * (dq_mmap), as vn_mmap's mappings of a vnode do.  It records the CLOSE
 * subscription, allocates the records, and queues this task, which
 * finishes the object without ever waiting for the controller (I11).
 *
 * The first phase writes back what a shared writable mapping dirtied:
 * while no such mapping is left (o_writemappings) it posts WRITE_ASYNC for
 * every dirty page run until none is pending or unposted, or until the
 * page deadline.  A pass that has not settled returns, and the event it
 * waits for kicks it again, with no polling (owner, 2026-11-19): the last
 * counted write-back's completion or refusal (o_asyncwait), a room event
 * for a write-back refused AGAIN (q_roomq, dq_queue_room_locked), a
 * revoke or queue close, a late-flush request, or the page deadline, the
 * one timeout (o_destroy_co).  A kick never queues the task while a pass
 * runs (o_destroy_state): dq_taskq's second thread would run it at the
 * same time.
 *
 * Settled (the settle section: the VM object write lock and o_mtx), the
 * first phase decides its ending from the VM references it finds:
 *  - unmapped (the creation reference only): no page service is needed
 *    any more.  o_closing, the pages freed (a dirty one counted in
 *    ds2_close_dropped), the creation reference dropped, the id retired
 *    with its CLOSE (DONE);
 *  - mapped (mappings, or a transient holder: a controller push, a
 *    vm.objects reader): the pages stay and are served; with no writable
 *    mapping left a page still dirty is given up, counted and undirtied.
 *    CLOSE is posted with DQ_EVENT_F_MAPPED and the id lives on; the
 *    creation reference is dropped (DETACHED), and the release task posts
 *    RELEASE at the last VM reference (dq_pager.c).
 * A writable mapping that outlives the close is written back when its
 * last unmap comes: the release of the write count makes a late-flush
 * request (dq_object_flush_request_locked), which a running first phase
 * absorbs, or which starts a late pass that owns a VM reference and a hold
 * on o (o_flushref) for as long as it runs: it flushes and settles like
 * the first phase, gives up what it must, and drops its reference.
 *
 * I11: the last VM reference can drop anywhere (a controller push's
 * thread, the page daemon's munmap of a dying process), and
 * vm_object_terminate waits for paging in progress there.  No dq
 * write-back can be in flight then: every one is counted in o_async from
 * before it unlocks its pages (dq_async_post); a pass drops a reference
 * that can be the last only after a settle section, under the VM object
 * write lock, found o_async == 0, no writable mapping, and every dirty
 * page given up and undirtied; pages are dirtied only through a writable
 * mapping, none can be made after the close (one file per object, and the
 * file is gone), and a writable mapping's last unmap requests a pass, with
 * its own reference, before the mapping's reference goes.
 */

/* Count the pages a pass gave up (no dq lock held). */
static void
dq_object_count_dropped(struct dq_queue *q, uint64_t dropped)
{

	if (dropped == 0)
		return;
	DQ_LOCK(q);
	q->q_stats.ds2_close_dropped += dropped;
	DQ_UNLOCK(q);
}

/*
 * A pass that drops a VM reference that can be the last (its settle
 * section found no writable mapping) leaves no write-back and no dirty
 * page behind (I11).
 */
static void
dq_object_assert_settled(struct dq_object *o __unused, vm_object_t obj __unused)
{
#ifdef INVARIANTS
	struct pctrie_iter pages;
	vm_page_t p;

	VM_OBJECT_ASSERT_WLOCKED(obj);
	DQO_LOCK_ASSERT(o);
	KASSERT(o->o_async == 0, ("dq: settled object %p with write-backs", o));
	vm_page_iter_init(&pages, obj);
	for (p = vm_radix_iter_lookup_ge(&pages, 0); p != NULL;
	    p = vm_radix_iter_step(&pages))
		KASSERT(p->dirty == 0,
		    ("dq: settled object %p with dirty page %p", o, p));
#endif
}

/*
 * Post write-back for the dirty runs nobody is writing yet, without
 * sleeping: a busy page is skipped (its write-back is pending, or it is
 * busy for a moment) and looked at again next time.  The VM object is
 * write-locked; vm_pageout_flush may drop it.  True when a run was
 * refused for the bounds (AGAIN) and must be retried.
 */
static bool
dq_pager_flush_nowait(struct dq_object *o, vm_object_t obj, bool *skipped)
{
	struct pctrie_iter pages;
	vm_page_t ma[32], p;
	vm_pindex_t idx;
	int count, maxc;
	bool again;

	VM_OBJECT_ASSERT_WLOCKED(obj);
	maxc = MIN((int)nitems(ma), vm_pageout_page_count);
	again = *skipped = false;
	idx = 0;
	for (;;) {
		vm_page_iter_init(&pages, obj);
		p = vm_radix_iter_lookup_ge(&pages, idx);
		if (p == NULL)
			break;
		idx = p->pindex + 1;
		if (!vm_page_all_valid(p))
			continue;
		if (vm_page_tryxbusy(p) == 0) {
			*skipped = true;
			continue;
		}
		pmap_remove_write(p);
		if (p->dirty == 0) {
			vm_page_xunbusy(p);
			continue;
		}
		ma[0] = p;
		for (count = 1; count < maxc; count++) {
			p = vm_page_lookup(obj, ma[0]->pindex + count);
			if (p == NULL || !vm_page_all_valid(p) ||
			    vm_page_tryxbusy(p) == 0)
				break;
			pmap_remove_write(p);
			if (p->dirty == 0) {
				vm_page_xunbusy(p);
				break;
			}
			ma[count] = p;
		}
		idx = ma[0]->pindex + count;
		o->o_again = false;
		(void)vm_pageout_flush(ma, count, 0, NULL);
		if (o->o_again)
			again = true;
	}
	return (again);
}

/*
 * Park the destroy task until a room event (q_roomq), unless one came
 * since the pass began (roomgen), and arm the page deadline as its one
 * timeout.
 */
static void
dq_object_destroy_park(struct dq_object *o, uint64_t roomgen)
{
	struct dq_queue *q;
	sbintime_t now;

	q = o->o_queue;
	DQ_LOCK(q);
	DQO_LOCK(o);
	if (q->q_roomgen != roomgen || (q->q_flags & DQ_Q_CLOSING) != 0) {
		/* Room came meanwhile: run again at once. */
		o->o_destroy_state = DQ_DESTROY_AGAIN;
	} else if (!o->o_onroomq) {
		TAILQ_INSERT_TAIL(&q->q_roomq, o, o_roomlink);
		o->o_onroomq = true;
	}
	now = sbinuptime();
	if (o->o_destroy_deadline > now) {
		callout_reset_sbt(&o->o_destroy_co, o->o_destroy_deadline, 0,
		    dq_object_destroy_deadline, o, C_ABSOLUTE);
		/* debug.dq.destroy_parks: parked for room, deadline ahead. */
		if (o->o_onroomq && o->o_destroy_state == DQ_DESTROY_RUNNING)
			DQ_FI_COUNT(DQ_FI_DESTROY_PARKS);
	} else
		o->o_destroy_state = DQ_DESTROY_AGAIN;
	DQO_UNLOCK(o);
	DQ_UNLOCK(q);
	dq_object_destroy_pass_end(o);
}

/*
 * A valid page the flush skipped because it was busy (the object
 * write-locked, o_async 0): no dq write-back holds it (they are counted),
 * so its holder (a fault on a mapping, the page daemon for a moment) needs
 * nothing of dq_taskq or the controller: sleep until it is released.
 * True when this slept (the object is unlocked), false when none is busy
 * any more (still locked).
 */
static bool
dq_object_destroy_wait_busy(vm_object_t obj)
{
	struct pctrie_iter pages;
	vm_page_t p;

	VM_OBJECT_ASSERT_WLOCKED(obj);
	vm_page_iter_init(&pages, obj);
	for (p = vm_radix_iter_lookup_ge(&pages, 0); p != NULL;
	    p = vm_radix_iter_step(&pages)) {
		if (!vm_page_all_valid(p) || !vm_page_busied(p))
			continue;
		if (vm_page_busy_sleep(p, "dqdflb", 0))
			return (true);
		/* Released between the look and the sleep: look on. */
	}
	return (false);
}

/*
 * The given-up pages (settle step 4; review 3 R3-1, review 4 R4-1): with no
 * writable mapping left, every page still dirty was refused or is past the
 * deadline.  Count and undirty each under its own exclusive busy
 * (vm_page_undirty asserts only some busy); a page that is not dirty is
 * skipped without busying it (a page-in in flight holds an invalid page,
 * never a dirty one).  A busy dirty page is no dq write-back's (o_async is
 * 0 under the VM object write lock), so this sleeps on it, with o_mtx and
 * the VM object unlocked, and returns false: the caller runs its settle
 * section again.  It does not park: past the deadline a park passes again
 * at once, and nothing would kick it.
 */
static bool
dq_object_give_up(struct dq_object *o, vm_object_t obj, uint64_t *dropped)
{
	struct pctrie_iter pages;
	vm_page_t p;

	VM_OBJECT_ASSERT_WLOCKED(obj);
	DQO_LOCK_ASSERT(o);
	vm_page_iter_init(&pages, obj);
	for (p = vm_radix_iter_lookup_ge(&pages, 0); p != NULL;
	    p = vm_radix_iter_step(&pages)) {
		if (p->dirty == 0)
			continue;
		if (vm_page_tryxbusy(p) == 0) {
			DQO_UNLOCK(o);
			if (!vm_page_busy_sleep(p, "dqgvup", 0))
				VM_OBJECT_WUNLOCK(obj);
			return (false);
		}
		if (p->dirty != 0) {
			vm_page_undirty(p);
			(*dropped)++;
		}
		vm_page_xunbusy(p);
	}
	return (true);
}

static void
dq_object_destroy_task(void *arg, int pending __unused)
{
	struct pctrie_iter pages;
	struct dq_object *o;
	struct dq_queue *q;
	struct dq_event_k *closeev, *relev;
	vm_object_t obj;
	vm_page_t p;
	sbintime_t deadline;
	uint64_t dropped, roomgen;
	bool again, flush, late, mapped, skipped;

	o = arg;
	q = o->o_queue;
	/*
	 * Pass start: a first-phase pass holds the creation reference, a late
	 * pass (o_flushref) its own, so o_object is set.
	 */
	DQO_LOCK(o);
	KASSERT(o->o_destroy_state == DQ_DESTROY_QUEUED,
	    ("dq: destroy task state %d", o->o_destroy_state));
	o->o_destroy_state = DQ_DESTROY_RUNNING;
	o->o_lateflush = false;
	o->o_asyncwait = false;
	late = o->o_flushref;
	obj = o->o_object;
	KASSERT(obj != NULL && (late || o->o_vmowned),
	    ("dq: destroy pass of %p without a VM reference", o));
	if (o->o_destroy_deadline == 0)
		o->o_destroy_deadline = dq_page_deadline_locked(o);
	deadline = o->o_destroy_deadline;
	DQO_UNLOCK(o);
	DQ_FI_COUNT(DQ_FI_DESTROY_PASSES);
	DQ_LOCK(q);
	if (o->o_onroomq) {
		TAILQ_REMOVE(&q->q_roomq, o, o_roomlink);
		o->o_onroomq = false;
	}
	roomgen = q->q_roomgen;
	DQ_UNLOCK(q);
	DQ_FI_PAUSE(DQ_FI_DESTROY_PASS, 1);
	/*
	 * Flush only with no writable mapping left: that mapping's last
	 * unmap requests the flush (a late-flush request).
	 */
	DQO_LOCK(o);
	flush = o->o_state == DQ_OBJ_LIVE && !o->o_closing &&
	    (atomic_load_acq_int(&q->q_flags) & DQ_Q_CLOSING) == 0 &&
	    o->o_writemappings == 0 && sbinuptime() < deadline;
	DQO_UNLOCK(o);
	DQ_FI_PAUSE(DQ_FI_DESTROY_PASS, 2);
	again = skipped = false;
	dropped = 0;
	mapped = false;
	VM_OBJECT_WLOCK(obj);
	if (flush)
		again = dq_pager_flush_nowait(o, obj, &skipped);
settle:
	DQO_LOCK(o);
	if (o->o_async != 0) {
		/* Step 1: the last write-back's completion or refusal kicks. */
		o->o_asyncwait = true;
		DQO_UNLOCK(o);
		VM_OBJECT_WUNLOCK(obj);
		dq_object_count_dropped(q, dropped);
		dq_object_destroy_pass_end(o);
		return;
	}
	if (flush && (again || skipped)) {
		DQO_UNLOCK(o);
		dq_object_count_dropped(q, dropped);
		if (again) {
			/* Refused for the bounds: a room event kicks. */
			VM_OBJECT_WUNLOCK(obj);
			dq_object_destroy_park(o, roomgen);
			return;
		}
		/* Only skipped busy pages: wait for one, then pass again. */
		if (!dq_object_destroy_wait_busy(obj))
			VM_OBJECT_WUNLOCK(obj);
		DQO_LOCK(o);
		o->o_destroy_state = DQ_DESTROY_AGAIN;
		DQO_UNLOCK(o);
		dq_object_destroy_pass_end(o);
		return;
	}
	if (o->o_lateflush) {
		/* Step 2: a request after the flush test; it set AGAIN. */
		KASSERT(o->o_destroy_state == DQ_DESTROY_AGAIN,
		    ("dq: late-flush request in state %d",
		    o->o_destroy_state));
		DQO_UNLOCK(o);
		VM_OBJECT_WUNLOCK(obj);
		dq_object_count_dropped(q, dropped);
		dq_object_destroy_pass_end(o);
		return;
	}
	/* Step 3, the first phase only: the mode. */
	if (!late) {
		mapped = refcount_load(&obj->ref_count) != 1;
		o->o_mapped = mapped;
	}
	/* Step 4: with no writable mapping left, the given-up pages. */
	if ((late || mapped) && o->o_writemappings == 0 &&
	    !dq_object_give_up(o, obj, &dropped)) {
		VM_OBJECT_WLOCK(obj);
		goto settle;
	}

	if (late) {
		/* A late pass's end. */
		KASSERT(o->o_writemappings == 0,
		    ("dq: late pass of %p with a writable mapping", o));
		dq_object_assert_settled(o, obj);
		callout_stop(&o->o_destroy_co);
		o->o_flushref = false;
		o->o_destroy_state = DQ_DESTROY_DETACHED;
		DQO_UNLOCK(o);
		VM_OBJECT_WUNLOCK(obj);
		dq_object_count_dropped(q, dropped);
		vm_object_deallocate(obj);	/* the late pass's */
		dq_object_rele(o);		/* the late pass's hold, last */
		return;
	}

	if (!mapped) {
		/*
		 * The unmapped ending.  From here no page I/O starts
		 * (o_closing) and the creation reference is the last but for
		 * a holder that came since, whose drop then terminates.  The
		 * pages go: none of dq's own I/O can hold one busy now
		 * (o_async is 0, o_closing refuses new I/O at once), so a busy
		 * page is someone's for a moment whose release needs nothing
		 * of this task queue: sleep until it is released and look
		 * again; what was already removed stays removed.
		 */
		o->o_closing = true;
		o->o_vmowned = false;
		DQO_UNLOCK(o);
restart:
		vm_page_iter_init(&pages, obj);
		for (p = vm_radix_iter_lookup_ge(&pages, 0); p != NULL;
		    p = vm_radix_iter_step(&pages)) {
			if (vm_page_tryxbusy(p) == 0) {
				if (vm_page_busy_sleep(p, "dqdbsy", 0))
					VM_OBJECT_WLOCK(obj);
				goto restart;
			}
			if (p->dirty != 0)
				dropped++;
			if (vm_page_wired(p) || !vm_page_try_remove_all(p)) {
				/* sendfile still holds it: unmap, invalidate. */
				pmap_remove_all(p);
				vm_page_invalid(p);
				vm_page_undirty(p);
				vm_page_xunbusy(p);
				continue;
			}
			vm_page_iter_free(&pages, p);
		}
		VM_OBJECT_WUNLOCK(obj);
		dq_object_count_dropped(q, dropped);
		DQ_FI_PAUSE(DQ_FI_DESTROY_ENDING, 1);
		/*
		 * This pass is the last: no kick queues the task again (DONE),
		 * and a softclock thread already past the callout and blocked
		 * on o_mtx is drained before the object can go.
		 */
		DQO_LOCK(o);
		o->o_destroy_state = DQ_DESTROY_DONE;
		closeev = o->o_closeev;
		o->o_closeev = NULL;
		relev = o->o_releaseev;
		o->o_releaseev = NULL;
		DQO_UNLOCK(o);
		callout_drain(&o->o_destroy_co);
		vm_object_deallocate(obj);	/* the creation reference */
		dq_object_retire_ev(o, NULL, closeev);
		if (relev != NULL)
			dq_event_rele(relev);
		dq_object_rele(o);		/* the file's reference */
		return;
	}

	/*
	 * The mapped ending.  With no writable mapping left the given-up
	 * pages were counted and undirtied and stay readable through the
	 * mappings; with one left nothing was undirtied, and its last unmap
	 * requests the flush.
	 */
	if (o->o_writemappings == 0)
		dq_object_assert_settled(o, obj);
	DQO_UNLOCK(o);
	VM_OBJECT_WUNLOCK(obj);
	dq_object_count_dropped(q, dropped);
	DQ_FI_PAUSE(DQ_FI_DESTROY_ENDING, 1);
	/*
	 * CLOSE with DQ_EVENT_F_MAPPED: droppable over the depth, as any
	 * CLOSE (RELEASE ends the id); the list takes its own reference.
	 */
	DQO_LOCK(o);
	closeev = o->o_closeev;
	o->o_closeev = NULL;
	DQO_UNLOCK(o);
	if (closeev != NULL) {
		closeev->ev_hdr.de_flags |= DQ_EVENT_F_MAPPED;
		dq_event_stamp(closeev);
		DQ_LOCK(q);
		if ((q->q_flags & DQ_Q_CLOSING) == 0)
			(void)dq_event_enqueue_locked(q, closeev);
		DQ_UNLOCK(q);
		dq_event_rele(closeev);
	}
	/*
	 * The detach section (review 2 N1, N2).  A late-flush request that
	 * came after the settle section found this pass running and took no
	 * reference: the ending becomes a late pass, with a reference taken
	 * while the creation one is still held.  From here the first phase
	 * changes no shared field.
	 */
	DQO_LOCK(o);
	o->o_vmowned = false;
	callout_stop(&o->o_destroy_co);
	if (o->o_lateflush) {
		vm_object_reference(obj);
		dq_object_hold(o);
		o->o_flushref = true;
		o->o_destroy_deadline = 0;
		o->o_destroy_state = DQ_DESTROY_QUEUED;
		taskqueue_enqueue(dq_taskq, &o->o_destroy);
	} else
		o->o_destroy_state = DQ_DESTROY_DETACHED;
	DQO_UNLOCK(o);
	/*
	 * The creation reference: the last when no mapping and no late pass
	 * holds one (the mappings may all have gone since the decision);
	 * then the release task posts RELEASE.
	 */
	vm_object_deallocate(obj);
	dq_object_rele(o);		/* the file's reference, last */
}

/*
 * The last file reference is gone (dq_close, td the closing thread or
 * NULL).  The CLOSE subscription is read once (review 2 N4): a SETPOLICY
 * after the close changes neither record of this object.  The records
 * are allocated here, sleeping as dq_close's UNLOCK_ALL posts do (fo_close
 * may wait for memory, never for the controller): never on the task.
 * Then, in one o_mtx section, o_fdclosed and QUEUED are published
 * together, so a late-flush request never finds a closed object idle in
 * NONE, and page-ins stop (o_closed) only when no VM reference besides
 * the creation one exists: a mapping keeps its page service.  The file's
 * reference on o passes to the task.
 */
void
dq_object_close_deferred(struct dq_object *o, struct thread *td,
    struct ucred *fcred)
{
	struct dq_event_k *closeev, *relev;
	vm_object_t obj;
	bool sub;

	DQO_LOCK(o);
	sub = (o->o_policy.dp_events & DQ_EVENTS_CLOSE) != 0;
	DQO_UNLOCK(o);
	closeev = relev = NULL;
	if (sub) {
		closeev = dq_event_alloc_flags(o, DQ_OP_CLOSE, NULL, 0, td,
		    false, M_WAITOK);
		/*
		 * RELEASE is a VM event: the last VM reference can go much
		 * later, in another process, after the closer has exited and
		 * its pid was reused (the last attachment, a Linux64
		 * process's munmap, also in a child that inherited the
		 * mapping, the exit or exec of another process).  It carries
		 * the kernel caller (pid 0) with the file's own credential
		 * ids (f_cred), taken here, as deferred I/O on behalf of a
		 * file does (vn_closefile's VOP_CLOSE, NFS write-back): the
		 * requester's for a file a lookup bound, the controller's
		 * for a descriptor it minted (audit 2026-12-02 2b).
		 */
		relev = dq_event_alloc_flags(o, DQ_OP_RELEASE, NULL, 0, td,
		    true, M_WAITOK);
		dq_event_set_caller_ids(relev, fcred);
	}
	obj = o->o_object;
	VM_OBJECT_WLOCK(obj);
	DQO_LOCK(o);
	KASSERT(o->o_destroy_state == DQ_DESTROY_NONE && o->o_vmowned,
	    ("dq: close of %p in state %d", o, o->o_destroy_state));
	o->o_fdclosed = true;
	o->o_fp = NULL;		/* already (dq_object_close_begin) */
	o->o_closeev = closeev;
	o->o_releaseev = relev;
	if (refcount_load(&obj->ref_count) == 1)
		o->o_closed = true;
	o->o_destroy_deadline = 0;
	o->o_destroy_state = DQ_DESTROY_QUEUED;
	taskqueue_enqueue(dq_taskq, &o->o_destroy);
	DQO_UNLOCK(o);
	VM_OBJECT_WUNLOCK(obj);
}

/*
 * A late-flush request (o_mtx held): the last shared writable mapping of
 * an object whose descriptor is closed went (dq_pager_release_writecount),
 * so its dirty pages are written back now, with a fresh page deadline for
 * the bytes written after the close (review 2 N5).  One reference per
 * late pass, taken only where a late pass starts (review 2 N1).
 */
void
dq_object_flush_request_locked(struct dq_object *o)
{

	DQO_LOCK_ASSERT(o);
	DQ_FI_COUNT(DQ_FI_FLUSH_REQUESTS);
	o->o_lateflush = true;
	o->o_destroy_deadline = 0;
	switch (o->o_destroy_state) {
	case DQ_DESTROY_QUEUED:
	case DQ_DESTROY_AGAIN:
		/* The pass clears o_lateflush at its start, or settles again. */
		break;
	case DQ_DESTROY_RUNNING:
		o->o_destroy_state = DQ_DESTROY_AGAIN;
		break;
	case DQ_DESTROY_IDLE:
		if (DQ_WAKE(DQ_WAKE_LATEFLUSH))
			dq_object_destroy_kick_locked(o);
		break;
	case DQ_DESTROY_DETACHED:
		/* The unmapping entry still holds a VM reference. */
		KASSERT(!o->o_flushref, ("dq: two late passes of %p", o));
		vm_object_reference(o->o_object);
		dq_object_hold(o);
		o->o_flushref = true;
		o->o_destroy_state = DQ_DESTROY_QUEUED;
		taskqueue_enqueue(dq_taskq, &o->o_destroy);
		break;
	default:
		/*
		 * NONE: o_fdclosed and QUEUED are published together.  DONE:
		 * an unmapped ending had no mapping, so no write count.
		 */
		KASSERT(false, ("dq: late-flush request of %p in state %d",
		    o, o->o_destroy_state));
		break;
	}
}

/* At mint (dq_object_vm_create): the deferred close's task and callout. */
void
dq_object_destroy_init(struct dq_object *o)
{

	TASK_INIT(&o->o_destroy, 0, dq_object_destroy_task, o);
	callout_init_mtx(&o->o_destroy_co, &o->o_mtx, 0);
}
