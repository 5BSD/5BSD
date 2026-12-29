/*-
 * Copyright (c) 2017-2019 Hans Petter Selasky
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice unmodified, this list of conditions, and the following
 *    disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR
 * IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
 * OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
 * IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT
 * NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
 * THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

#include <sys/cdefs.h>
#include <linux/workqueue.h>
#include <linux/wait.h>
#include <linux/compat.h>
#include <linux/spinlock.h>
#include <linux/rcupdate.h>
#include <linux/irq_work.h>

#include <sys/kernel.h>

#include <sys/queue.h>
#include <sys/sdt.h>

SDT_PROVIDER_DEFINE(linuxkpi_work);
SDT_PROBE_DEFINE1(linuxkpi_work, , , delayed__cancel__start, "void *");
SDT_PROBE_DEFINE2(linuxkpi_work, , , delayed__cancel__done, "void *", "int");
SDT_PROBE_DEFINE3(linuxkpi_work, , , state, "void *", "int", "int");
SDT_PROBE_DEFINE3(linuxkpi_work, , , execute__start, "void *", "void *", "int");
SDT_PROBE_DEFINE2(linuxkpi_work, , , execute__done, "void *", "void *");
SDT_PROBE_DEFINE1(linuxkpi_work, , , cancel__start, "void *");
SDT_PROBE_DEFINE2(linuxkpi_work, , , cancel__done, "void *", "int");
SDT_PROBE_DEFINE1(linuxkpi_work, , , flush__start, "void *");
SDT_PROBE_DEFINE2(linuxkpi_work, , , flush__done, "void *", "int");

/*
 * Define all work struct states
 */
enum {
	WORK_ST_IDLE,			/* idle - not started */
	WORK_ST_TIMER,			/* timer is being started */
	WORK_ST_TASK,			/* taskqueue is being queued */
	WORK_ST_EXEC,			/* callback is being called */
	WORK_ST_CANCEL,			/* cancel is being requested */
	WORK_ST_MAX,
};

/*
 * Define global workqueues
 */
static struct workqueue_struct *linux_system_short_wq;
static struct workqueue_struct *linux_system_long_wq;

struct workqueue_struct *system_wq;
struct workqueue_struct *system_dfl_wq;
struct workqueue_struct *system_long_wq;
struct workqueue_struct *system_unbound_wq;
struct workqueue_struct *system_highpri_wq;
struct workqueue_struct *system_power_efficient_wq;
struct workqueue_struct *system_percpu_wq;

struct taskqueue *linux_irq_work_tq;

static int linux_default_wq_cpus = 4;

static void linux_delayed_work_timer_fn(void *);

/*
 * This function atomically updates the work state and returns the
 * previous state at the time of update.
 */
static uint8_t
linux_update_state(atomic_t *v, const uint8_t *pstate)
{
	int c, old;

	c = v->counter;

	while ((old = atomic_cmpxchg(v, c, pstate[c])) != c)
		c = old;

	SDT_PROBE3(linuxkpi_work, , , state, v, c, pstate[c]);
	return (c);
}

/*
 * A LinuxKPI task is allowed to free itself inside the callback function
 * and cannot safely be referred after the callback function has
 * completed. This function gives the linux_work_fn() function a hint,
 * that the task is not going away and can have its state checked
 * again. Without this extra hint LinuxKPI tasks cannot be serialized
 * across multiple worker threads.
 */
static bool
linux_work_exec_unblock(struct work_struct *work)
{
	struct workqueue_struct *wq;
	struct work_exec *exec;
	bool retval = false;

	wq = work->work_queue;
	if (unlikely(wq == NULL))
		goto done;

	WQ_EXEC_LOCK(wq);
	TAILQ_FOREACH(exec, &wq->exec_head, entry) {
		if (exec->target == work) {
			exec->target = NULL;
			retval = true;
			break;
		}
	}
	WQ_EXEC_UNLOCK(wq);
done:
	return (retval);
}

/*
 * As linux_work_exec_unblock(), for a delayed work whose timer.mtx the
 * caller holds.  When an executor is unblocked it will call the work
 * function again, and that call may free the delayed work, timer.mtx
 * included.  The executor cannot see that it was unblocked before it takes
 * the workqueue's executor lock, so timer.mtx is released here, before that
 * lock is.  Returns true if an executor was unblocked; timer.mtx is then
 * unlocked and the delayed work must not be touched again.
 */
static bool
linux_delayed_work_exec_unblock(struct delayed_work *dwork)
{
	struct workqueue_struct *wq;
	struct work_exec *exec;
	bool retval = false;

	mtx_assert(&dwork->timer.mtx, MA_OWNED);

	wq = dwork->work.work_queue;
	if (unlikely(wq == NULL))
		return (false);

	WQ_EXEC_LOCK(wq);
	TAILQ_FOREACH(exec, &wq->exec_head, entry) {
		if (exec->target == &dwork->work) {
			exec->target = NULL;
			retval = true;
			break;
		}
	}
	if (retval)
		mtx_unlock(&dwork->timer.mtx);
	WQ_EXEC_UNLOCK(wq);
	return (retval);
}

static void
linux_delayed_work_enqueue(struct delayed_work *dwork)
{
	struct taskqueue *tq;

	tq = dwork->work.work_queue->taskqueue;
	taskqueue_enqueue(tq, &dwork->work.work_task);
}

/*
 * Serialize the disable transition with publication to the taskqueue.
 * A callback can free its work, so the lock must outlive the work.  Never
 * hold it over cancellation or a drain.  Delayed work uses timer.mtx.
 *
 * The pool exists from linux_work_init() (SI_SUB_TASKQ) to
 * linux_work_uninit().  Outside that span there is no workqueue, so no work
 * item can be queued or running: every one is idle, and
 * linux_work_submit_lock() answers false without locking.  Work items
 * declared with DECLARE_WORK() exist from SI_SUB_LOCK, and a flush or cancel
 * of one of them that early must answer "was idle", as it always did.
 */
static struct mtx_pool *linux_work_submit_pool;

static inline bool
linux_work_submit_lock(struct work_struct *work)
{
	if (__predict_false(linux_work_submit_pool == NULL))
		return (false);
	mtx_pool_lock(linux_work_submit_pool, work);
	return (true);
}

static inline void
linux_work_submit_unlock(struct work_struct *work, bool locked)
{
	if (locked)
		mtx_pool_unlock(linux_work_submit_pool, work);
}

/*
 * The disable depth of a work item.
 *
 * work_struct.disabled occupies what was padding at the end of the structure
 * before disable_work() existed.  INIT_WORK() is inline, so a module compiled
 * against the older header initialises a work item without clearing the
 * field.  The depth is therefore stored together with a marker in the upper
 * half of the word: only the marker with a non-zero depth below it means
 * "disabled".  Zero and every other pattern, which is what stale or
 * uninitialised memory holds, mean "enabled".  This does not make a stale
 * work item immune: memory that still holds the exact marker (for instance a
 * stack slot that earlier held a disabled work item) reads as disabled.
 */
#define	LINUX_WORK_DISABLE_MARK		0x5db50000
#define	LINUX_WORK_DISABLE_DEPTH	0x0000ffff

static inline int
linux_work_disable_depth(int v)
{
	return ((v & ~LINUX_WORK_DISABLE_DEPTH) == LINUX_WORK_DISABLE_MARK ?
	    (v & LINUX_WORK_DISABLE_DEPTH) : 0);
}

static inline bool
linux_work_disabled(struct work_struct *work)
{
	return (linux_work_disable_depth(atomic_read(&work->disabled)) != 0);
}

/*
 * Raise the disable depth.  The caller holds the lock that serializes this
 * work item's submission (see linux_work_submit_pool); linux_enable_work()
 * does not, hence the compare-and-set.
 *
 * The depth saturates at LINUX_WORK_DISABLE_DEPTH.  A work item that got
 * there has lost count of its disables, so it stays disabled for good:
 * linux_enable_work() does not count down from the saturated value.  That
 * errs to the safe side (the callback never runs again) where counting
 * down would enable the item one enable_work() early.
 */
static void
linux_work_disable_count(struct work_struct *work)
{
	int depth, v;

	do {
		v = atomic_read(&work->disabled);
		depth = linux_work_disable_depth(v);
		if (depth == LINUX_WORK_DISABLE_DEPTH) {
			WARN_ONCE(1, "linuxkpi: work %p disable depth overflow",
			    work);
			return;
		}
	} while (atomic_cmpxchg(&work->disabled, v,
	    LINUX_WORK_DISABLE_MARK | (depth + 1)) != v);
}

/*
 * This function queues the given work structure on the given
 * workqueue. It returns non-zero if the work was successfully
 * [re-]queued. Else the work is already pending for completion.
 */
static bool
linux_queue_work_locked(struct workqueue_struct *wq,
    struct work_struct *work)
{
	static const uint8_t states[WORK_ST_MAX] __aligned(8) = {
		[WORK_ST_IDLE] = WORK_ST_TASK,		/* start queuing task */
		[WORK_ST_TIMER] = WORK_ST_TIMER,	/* NOP */
		[WORK_ST_TASK] = WORK_ST_TASK,		/* NOP */
		[WORK_ST_EXEC] = WORK_ST_TASK,		/* queue task another time */
		[WORK_ST_CANCEL] = WORK_ST_TASK,	/* start queuing task again */
	};

	if (linux_work_disabled(work))
		return (false);

	if (atomic_read(&wq->draining) != 0)
		return (false);

	switch (linux_update_state(&work->state, states)) {
	case WORK_ST_EXEC:
	case WORK_ST_CANCEL:
		if (linux_work_exec_unblock(work) != 0)
			return (true);
		/* FALLTHROUGH */
	case WORK_ST_IDLE:
		work->work_queue = wq;
		taskqueue_enqueue(wq->taskqueue, &work->work_task);
		return (true);
	default:
		return (false);		/* already on a queue */
	}
}

bool
linux_queue_work_on(int cpu __unused, struct workqueue_struct *wq,
    struct work_struct *work)
{
	bool locked, queued;

	locked = linux_work_submit_lock(work);
	queued = linux_queue_work_locked(wq, work);
	linux_work_submit_unlock(work, locked);
	return (queued);
}

/*
 * Callback func for linux_queue_rcu_work
 */
static void
rcu_work_func(struct rcu_head *rcu)
{
	struct rcu_work *rwork;

	rwork = container_of(rcu, struct rcu_work, rcu);
	linux_queue_work_on(WORK_CPU_UNBOUND, rwork->wq, &rwork->work);
}

/*
 * This function queue a work after a grace period
 * If the work was already pending it returns false,
 * if not it calls call_rcu and returns true.
 */
bool
linux_queue_rcu_work(struct workqueue_struct *wq, struct rcu_work *rwork)
{

	if (!linux_work_pending(&rwork->work)) {
		rwork->wq = wq;
		linux_call_rcu(RCU_TYPE_REGULAR, &rwork->rcu, rcu_work_func);
		return (true);
	}
	return (false);
}

/*
 * This function waits for the last execution of a work and then
 * flush the work.
 * It returns true if the work was pending and we waited, it returns
 * false otherwise.
 */
bool
linux_flush_rcu_work(struct rcu_work *rwork)
{

	if (linux_work_pending(&rwork->work)) {
		linux_rcu_barrier(RCU_TYPE_REGULAR);
		linux_flush_work(&rwork->work);
		return (true);
	}
	return (linux_flush_work(&rwork->work));
}

/*
 * This function queues the given work structure on the given
 * workqueue after a given delay in ticks. It returns true if the
 * work was successfully [re-]queued. Else the work is already pending
 * for completion.
 */
bool
linux_queue_delayed_work_on(int cpu, struct workqueue_struct *wq,
    struct delayed_work *dwork, unsigned long delay)
{
	static const uint8_t states[WORK_ST_MAX] __aligned(8) = {
		[WORK_ST_IDLE] = WORK_ST_TIMER,		/* start timeout */
		[WORK_ST_TIMER] = WORK_ST_TIMER,	/* NOP */
		[WORK_ST_TASK] = WORK_ST_TASK,		/* NOP */
		[WORK_ST_EXEC] = WORK_ST_TIMER,		/* start timeout */
		[WORK_ST_CANCEL] = WORK_ST_TIMER,	/* start timeout */
	};
	bool res;

	if (atomic_read(&wq->draining) != 0)
		return (false);

	/*
	 * Clamp the delay to a valid ticks value, some consumers pass
	 * MAX_SCHEDULE_TIMEOUT.
	 */
	if (delay > INT_MAX)
		delay = INT_MAX;

	mtx_lock(&dwork->timer.mtx);
	if (linux_work_disabled(&dwork->work)) {
		res = false;
		goto out;
	}
	switch (linux_update_state(&dwork->work.state, states)) {
	case WORK_ST_EXEC:
	case WORK_ST_CANCEL:
		if (delay == 0)
			dwork->timer.expires = jiffies;
		if (delay == 0 && linux_delayed_work_exec_unblock(dwork)) {
			/* timer.mtx is released; dwork may be gone. */
			return (true);
		}
		/* FALLTHROUGH */
	case WORK_ST_IDLE:
		dwork->work.work_queue = wq;
		dwork->timer.expires = jiffies + delay;

		if (delay == 0) {
			linux_delayed_work_enqueue(dwork);
		} else if (unlikely(cpu != WORK_CPU_UNBOUND)) {
			callout_reset_on(&dwork->timer.callout, delay,
			    &linux_delayed_work_timer_fn, dwork, cpu);
		} else {
			callout_reset(&dwork->timer.callout, delay,
			    &linux_delayed_work_timer_fn, dwork);
		}
		res = true;
		break;
	default:
		res = false;
		break;
	}
out:
	mtx_unlock(&dwork->timer.mtx);
	return (res);
}

void
linux_work_fn(void *context, int pending)
{
	static const uint8_t states[WORK_ST_MAX] __aligned(8) = {
		[WORK_ST_IDLE] = WORK_ST_IDLE,		/* NOP */
		[WORK_ST_TIMER] = WORK_ST_EXEC,		/* delayed work w/o timeout */
		[WORK_ST_TASK] = WORK_ST_EXEC,		/* call callback */
		[WORK_ST_EXEC] = WORK_ST_IDLE,		/* complete callback */
		[WORK_ST_CANCEL] = WORK_ST_EXEC,	/* failed to cancel */
	};
	struct work_struct *work;
	struct workqueue_struct *wq;
	struct work_exec exec;
	struct task_struct *task;

	task = current;

	/* setup local variables */
	work = context;
	wq = work->work_queue;

	/* store target pointer */
	exec.target = work;

	/* insert executor into list */
	WQ_EXEC_LOCK(wq);
	TAILQ_INSERT_TAIL(&wq->exec_head, &exec, entry);
	while (1) {
		switch (linux_update_state(&work->state, states)) {
		case WORK_ST_TIMER:
		case WORK_ST_TASK:
		case WORK_ST_CANCEL:
			WQ_EXEC_UNLOCK(wq);

			/* set current work structure */
			task->work = work;

			/* call work function */
			SDT_PROBE3(linuxkpi_work, , , execute__start, wq, work,
			    pending);
			work->func(work);
			SDT_PROBE2(linuxkpi_work, , , execute__done, wq, work);

			/* set current work structure */
			task->work = NULL;

			WQ_EXEC_LOCK(wq);
			/* check if unblocked */
			if (exec.target != work) {
				/* reapply block */
				exec.target = work;
				break;
			}
			/* FALLTHROUGH */
		default:
			goto done;
		}
	}
done:
	/* remove executor from list */
	TAILQ_REMOVE(&wq->exec_head, &exec, entry);
	WQ_EXEC_UNLOCK(wq);
}

void
linux_delayed_work_fn(void *context, int pending)
{
	struct delayed_work *dwork = context;

	/*
	 * Make sure the timer belonging to the delayed work gets
	 * drained before invoking the work function. Else the timer
	 * mutex may still be in use which can lead to use-after-free
	 * situations, because the work function might free the work
	 * structure before returning.
	 */
	/*
	 * Zero-delay submissions may have no callout to drain.  Wait for
	 * the submitter to release timer.mtx before a callback can free it.
	 */
	mtx_lock(&dwork->timer.mtx);
	mtx_unlock(&dwork->timer.mtx);
	callout_drain(&dwork->timer.callout);

	linux_work_fn(&dwork->work, pending);
}

static void
linux_delayed_work_timer_fn(void *arg)
{
	static const uint8_t states[WORK_ST_MAX] __aligned(8) = {
		[WORK_ST_IDLE] = WORK_ST_IDLE,		/* NOP */
		[WORK_ST_TIMER] = WORK_ST_TASK,		/* start queueing task */
		[WORK_ST_TASK] = WORK_ST_TASK,		/* NOP */
		[WORK_ST_EXEC] = WORK_ST_EXEC,		/* NOP */
		[WORK_ST_CANCEL] = WORK_ST_TASK,	/* failed to cancel */
	};
	struct delayed_work *dwork = arg;

	switch (linux_update_state(&dwork->work.state, states)) {
	case WORK_ST_TIMER:
	case WORK_ST_CANCEL:
		linux_delayed_work_enqueue(dwork);
		break;
	default:
		break;
	}
}

/*
 * This function cancels the given work structure in a
 * non-blocking fashion. It returns non-zero if the work was
 * successfully cancelled. Else the work may still be busy or already
 * cancelled.
 */
bool
linux_cancel_work(struct work_struct *work)
{
	static const uint8_t states[WORK_ST_MAX] __aligned(8) = {
		[WORK_ST_IDLE] = WORK_ST_IDLE,		/* NOP */
		[WORK_ST_TIMER] = WORK_ST_TIMER,	/* can't happen */
		[WORK_ST_TASK] = WORK_ST_IDLE,		/* cancel */
		[WORK_ST_EXEC] = WORK_ST_EXEC,		/* NOP */
		[WORK_ST_CANCEL] = WORK_ST_IDLE,	/* can't happen */
	};
	struct taskqueue *tq;
	bool cancelled;

	if (!linux_work_submit_lock(work))
		return (false);
	MPASS(atomic_read(&work->state) != WORK_ST_TIMER);
	MPASS(atomic_read(&work->state) != WORK_ST_CANCEL);

	cancelled = linux_update_state(&work->state, states) == WORK_ST_TASK;
	if (cancelled) {
		tq = work->work_queue->taskqueue;
		taskqueue_cancel(tq, &work->work_task, NULL);
	}
	mtx_pool_unlock(linux_work_submit_pool, work);
	return (cancelled);
}

/*
 * This function cancels the given work structure in a synchronous
 * fashion. It returns non-zero if the work was successfully
 * cancelled. Else the work was already cancelled.
 */
bool
linux_cancel_work_sync(struct work_struct *work)
{
	static const uint8_t states[WORK_ST_MAX] __aligned(8) = {
		[WORK_ST_IDLE] = WORK_ST_IDLE,		/* NOP */
		[WORK_ST_TIMER] = WORK_ST_TIMER,	/* can't happen */
		[WORK_ST_TASK] = WORK_ST_IDLE,		/* cancel and drain */
		[WORK_ST_EXEC] = WORK_ST_IDLE,		/* too late, drain */
		[WORK_ST_CANCEL] = WORK_ST_IDLE,	/* cancel and drain */
	};
	struct taskqueue *tq;
	bool retval = false;
	int busy, state;

	SDT_PROBE1(linuxkpi_work, , , cancel__start, work);
	WITNESS_WARN(WARN_GIANTOK | WARN_SLEEPOK, NULL,
	    "linux_cancel_work_sync() might sleep");
	for (;;) {
		/* Wait until both the queue pointer and native task are published. */
		if (!linux_work_submit_lock(work))
			break;
		state = linux_update_state(&work->state, states);
		if (state == WORK_ST_IDLE || state == WORK_ST_TIMER) {
			mtx_pool_unlock(linux_work_submit_pool, work);
			break;
		}
		tq = work->work_queue->taskqueue;
		busy = taskqueue_cancel(tq, &work->work_task, NULL);
		mtx_pool_unlock(linux_work_submit_pool, work);
		if (state != WORK_ST_EXEC)
			retval = true;
		if (!busy)
			break;
		/* A running callback may queue itself again. */
		taskqueue_drain(tq, &work->work_task);
	}
	SDT_PROBE2(linuxkpi_work, , , cancel__done, work, retval);
	return (retval);
}

/*
 * This function disables the given work structure in a
 * non-blocking fashion. It returns non-zero if the work was
 * successfully cancelled. Else the work may still be busy or already
 * cancelled.
 */
bool
linux_disable_work(struct work_struct *work)
{
	bool locked;

	locked = linux_work_submit_lock(work);
	linux_work_disable_count(work);
	linux_work_submit_unlock(work, locked);

	return (linux_cancel_work(work));
}

/*
 * This function cancels the given work structure in a synchronous
 * fashion. It returns non-zero if the work was successfully
 * cancelled. Else the work was already cancelled.
 */
bool
linux_disable_work_sync(struct work_struct *work)
{
	bool locked;

	locked = linux_work_submit_lock(work);
	linux_work_disable_count(work);
	linux_work_submit_unlock(work, locked);

	return (linux_cancel_work_sync(work));
}

/*
 * This function undoes one disable of the given work structure.  It
 * returns true if that was the last one, so that the work can be queued
 * again, and false if the work is still disabled or was not disabled.
 */
bool
linux_enable_work(struct work_struct *work)
{
	int depth, v;

	do {
		v = atomic_read(&work->disabled);
		depth = linux_work_disable_depth(v);
		if (depth == 0)
			return (false);
		if (depth == LINUX_WORK_DISABLE_DEPTH) {
			WARN_ONCE(1, "linuxkpi: work %p stays disabled after "
			    "a disable depth overflow", work);
			return (false);
		}
	} while (atomic_cmpxchg(&work->disabled, v, depth == 1 ? 0 :
	    LINUX_WORK_DISABLE_MARK | (depth - 1)) != v);
	return (depth == 1);
}

/*
 * This function cancels the given delayed work structure in a
 * non-blocking fashion. It returns non-zero if the work was
 * successfully cancelled. Else the work may still be busy or already
 * cancelled.
 */
bool
linux_cancel_delayed_work(struct delayed_work *dwork)
{
	static const uint8_t states[WORK_ST_MAX] __aligned(8) = {
		[WORK_ST_IDLE] = WORK_ST_IDLE,		/* NOP */
		[WORK_ST_TIMER] = WORK_ST_CANCEL,	/* try to cancel */
		[WORK_ST_TASK] = WORK_ST_CANCEL,	/* try to cancel */
		[WORK_ST_EXEC] = WORK_ST_EXEC,		/* NOP */
		[WORK_ST_CANCEL] = WORK_ST_CANCEL,	/* NOP */
	};
	struct taskqueue *tq;
	bool cancelled;

	mtx_lock(&dwork->timer.mtx);
	switch (linux_update_state(&dwork->work.state, states)) {
	case WORK_ST_TIMER:
	case WORK_ST_CANCEL:
		cancelled = (callout_stop(&dwork->timer.callout) == 1);
		if (cancelled) {
			atomic_cmpxchg(&dwork->work.state,
			    WORK_ST_CANCEL, WORK_ST_IDLE);
			mtx_unlock(&dwork->timer.mtx);
			return (true);
		}
		/* FALLTHROUGH */
	case WORK_ST_TASK:
		tq = dwork->work.work_queue->taskqueue;
		if (taskqueue_cancel(tq, &dwork->work.work_task, NULL) == 0) {
			atomic_cmpxchg(&dwork->work.state,
			    WORK_ST_CANCEL, WORK_ST_IDLE);
			mtx_unlock(&dwork->timer.mtx);
			return (true);
		}
		/* FALLTHROUGH */
	default:
		mtx_unlock(&dwork->timer.mtx);
		return (false);
	}
}

/*
 * Cancel and drain delayed work, reporting cancelled pending work through
 * cancelled and the taskqueue pending count through pending.
 *
 * Return true if the caller needs to re-check the state after draining.
 */
static bool
linux_cancel_delayed_work_sync_int(struct delayed_work *dwork, u_int *pending,
    bool *cancelled)
{
	static const uint8_t states[WORK_ST_MAX] __aligned(8) = {
		[WORK_ST_IDLE] = WORK_ST_IDLE,		/* NOP */
		[WORK_ST_TIMER] = WORK_ST_IDLE,		/* cancel and drain */
		[WORK_ST_TASK] = WORK_ST_IDLE,		/* cancel and drain */
		[WORK_ST_EXEC] = WORK_ST_IDLE,		/* too late, drain */
		[WORK_ST_CANCEL] = WORK_ST_IDLE,	/* cancel and drain */
	};
	struct taskqueue *tq;
	int ret, state;
	bool stopped;

	WITNESS_WARN(WARN_GIANTOK | WARN_SLEEPOK, NULL,
	    "linux_cancel_delayed_work_sync() might sleep");
	mtx_lock(&dwork->timer.mtx);

	state = linux_update_state(&dwork->work.state, states);
	/*
	 * A taskqueue worker can have dequeued the task without linux_work_fn()
	 * having claimed the callback yet.  In that case taskqueue_cancel()
	 * reports EBUSY with no pending tasks, but our transition to IDLE still
	 * prevents the callback.  Account for this using the state consumed by
	 * the atomic transition, not just the native queue's pending count.
	 * WORK_ST_EXEC, in contrast, means the callback was already claimed.
	 */
	*cancelled = (state == WORK_ST_TIMER || state == WORK_ST_TASK ||
	    state == WORK_ST_CANCEL);
	switch (state) {
	case WORK_ST_IDLE:
		mtx_unlock(&dwork->timer.mtx);
		return (false);
	case WORK_ST_TIMER:
	case WORK_ST_CANCEL:
		stopped = (callout_stop(&dwork->timer.callout) == 1);

		tq = dwork->work.work_queue->taskqueue;
		ret = taskqueue_cancel(tq, &dwork->work.work_task, pending);
		mtx_unlock(&dwork->timer.mtx);

		callout_drain(&dwork->timer.callout);
		taskqueue_drain(tq, &dwork->work.work_task);
		return (stopped || (ret != 0));
	default:
		tq = dwork->work.work_queue->taskqueue;
		ret = taskqueue_cancel(tq, &dwork->work.work_task, pending);
		mtx_unlock(&dwork->timer.mtx);
		if (ret != 0)
			taskqueue_drain(tq, &dwork->work.work_task);
		return (ret != 0);
	}
}

bool
linux_cancel_delayed_work_sync(struct delayed_work *dwork)
{
	u_int pending;
	bool cancelled;
	bool res = false;
	bool ret;

	SDT_PROBE1(linuxkpi_work, , , delayed__cancel__start, dwork);
	do {
		pending = 0;
		cancelled = false;
		ret = linux_cancel_delayed_work_sync_int(dwork, &pending,
		    &cancelled);
		res = res || cancelled || pending != 0;
	} while (ret);

	SDT_PROBE2(linuxkpi_work, , , delayed__cancel__done, dwork, res);
	return (res);
}

/*
 * This function disables the given work structure It returns true if
 * the work was successfully cancelled. Else the work was already cancelled.
 */
bool
linux_disable_delayed_work(struct delayed_work *dwork)
{
	mtx_lock(&dwork->timer.mtx);
	linux_work_disable_count(&dwork->work);
	mtx_unlock(&dwork->timer.mtx);

	return (linux_cancel_delayed_work(dwork));
}

/*
 * This function disables the given work structure in a synchronous
 * fashion. It returns true if the work was successfully
 * cancelled. Else the work was already cancelled.
 */
bool
linux_disable_delayed_work_sync(struct delayed_work *dwork)
{
	mtx_lock(&dwork->timer.mtx);
	linux_work_disable_count(&dwork->work);
	mtx_unlock(&dwork->timer.mtx);

	return (linux_cancel_delayed_work_sync(dwork));
}

/*
 * This function enables the given work structure. It returns true
 * if the work was successfully enabled.
 */
bool
linux_enable_delayed_work(struct delayed_work *dwork)
{
	return (linux_enable_work(&dwork->work));
}

/*
 * This function waits until the given work structure is completed.
 * It returns non-zero if the work was successfully
 * waited for. Else the work was not waited for.
 */
bool
linux_flush_work(struct work_struct *work)
{
	struct taskqueue *tq;
	bool locked, retval;

	SDT_PROBE1(linuxkpi_work, , , flush__start, work);
	WITNESS_WARN(WARN_GIANTOK | WARN_SLEEPOK, NULL,
	    "linux_flush_work() might sleep");

	locked = linux_work_submit_lock(work);
	tq = NULL;
	if (locked && atomic_read(&work->state) != WORK_ST_IDLE)
		tq = work->work_queue->taskqueue;
	linux_work_submit_unlock(work, locked);
	retval = false;
	if (tq != NULL) {
		retval = taskqueue_poll_is_busy(tq, &work->work_task);
		taskqueue_drain(tq, &work->work_task);
	}
	SDT_PROBE2(linuxkpi_work, , , flush__done, work, retval);
	return (retval);
}

/*
 * This function waits until the given delayed work structure is
 * completed. It returns non-zero if the work was successfully waited
 * for. Else the work was not waited for.
 */
bool
linux_flush_delayed_work(struct delayed_work *dwork)
{
	struct taskqueue *tq;
	bool retval;

	WITNESS_WARN(WARN_GIANTOK | WARN_SLEEPOK, NULL,
	    "linux_flush_delayed_work() might sleep");

	mtx_lock(&dwork->timer.mtx);
	switch (atomic_read(&dwork->work.state)) {
	case WORK_ST_IDLE:
		mtx_unlock(&dwork->timer.mtx);
		return (false);
	case WORK_ST_TIMER:
		if (callout_stop(&dwork->timer.callout) == 1)
			linux_delayed_work_enqueue(dwork);
		break;
	}
	tq = dwork->work.work_queue->taskqueue;
	retval = taskqueue_poll_is_busy(tq, &dwork->work.work_task);
	mtx_unlock(&dwork->timer.mtx);
	taskqueue_drain(tq, &dwork->work.work_task);
	return (retval);
}

/*
 * This function returns true if the given work is pending, and not
 * yet executing:
 */
bool
linux_work_pending(struct work_struct *work)
{
	switch (atomic_read(&work->state)) {
	case WORK_ST_TIMER:
	case WORK_ST_TASK:
	case WORK_ST_CANCEL:
		return (true);
	default:
		return (false);
	}
}

/*
 * This function returns true if the given work is busy.
 */
bool
linux_work_busy(struct work_struct *work)
{
	struct taskqueue *tq;

	switch (atomic_read(&work->state)) {
	case WORK_ST_IDLE:
		return (false);
	case WORK_ST_EXEC:
		tq = work->work_queue->taskqueue;
		return (taskqueue_poll_is_busy(tq, &work->work_task));
	default:
		return (true);
	}
}

struct workqueue_struct *
linux_create_workqueue_common(const char *name, int cpus)
{
	struct workqueue_struct *wq;

	/*
	 * If zero CPUs are specified use the default number of CPUs:
	 */
	if (cpus == 0)
		cpus = linux_default_wq_cpus;

	wq = kmalloc(sizeof(*wq), M_WAITOK | M_ZERO);
	wq->taskqueue = taskqueue_create(name, M_WAITOK,
	    taskqueue_thread_enqueue, &wq->taskqueue);
	atomic_set(&wq->draining, 0);
	taskqueue_start_threads(&wq->taskqueue, cpus, PWAIT, "%s", name);
	TAILQ_INIT(&wq->exec_head);
	mtx_init(&wq->exec_mtx, "linux_wq_exec", NULL, MTX_DEF);

	return (wq);
}

void
linux_destroy_workqueue(struct workqueue_struct *wq)
{
	atomic_inc(&wq->draining);
	drain_workqueue(wq);
	taskqueue_free(wq->taskqueue);
	mtx_destroy(&wq->exec_mtx);
	kfree(wq);
}

void
linux_init_delayed_work(struct delayed_work *dwork, work_func_t func)
{
	memset(dwork, 0, sizeof(*dwork));
	dwork->work.func = func;
	TASK_INIT(&dwork->work.work_task, 0, linux_delayed_work_fn, dwork);
	mtx_init(&dwork->timer.mtx, spin_lock_name("lkpi-dwork"), NULL,
	    MTX_DEF | MTX_NOWITNESS);
	callout_init_mtx(&dwork->timer.callout, &dwork->timer.mtx, 0);
}

struct work_struct *
linux_current_work(void)
{
	return (current->work);
}

static void
linux_work_init(void *arg)
{
	int max_wq_cpus = mp_ncpus + 1;

	linux_work_submit_pool = mtx_pool_create("lkpi submit", 128, MTX_DEF);

	/* avoid deadlock when there are too few threads */
	if (max_wq_cpus < 4)
		max_wq_cpus = 4;

	/* set default number of CPUs */
	linux_default_wq_cpus = max_wq_cpus;

	linux_system_short_wq = alloc_workqueue("linuxkpi_short_wq", 0, max_wq_cpus);
	linux_system_long_wq = alloc_workqueue("linuxkpi_long_wq", 0, max_wq_cpus);

	/* populate the workqueue pointers */
	system_long_wq = linux_system_long_wq;
	/*
	 * With Linux v6.17 system_wq was "renamed" to system_percpu_wq with the
	 * old name staying around.
	 * Note: neither implementation here does fully implement the per-cpu
	 * characteristics upstream expects.
	 */
	system_wq = linux_system_short_wq;
	system_dfl_wq = linux_system_short_wq;
	system_percpu_wq = linux_system_short_wq;
	system_power_efficient_wq = linux_system_short_wq;
	system_unbound_wq = linux_system_short_wq;
	system_highpri_wq = linux_system_short_wq;
}
SYSINIT(linux_work_init, SI_SUB_TASKQ, SI_ORDER_THIRD, linux_work_init, NULL);

static void
linux_work_uninit(void *arg)
{
	destroy_workqueue(linux_system_short_wq);
	destroy_workqueue(linux_system_long_wq);
	mtx_pool_destroy(&linux_work_submit_pool);

	/* clear workqueue pointers */
	system_long_wq = NULL;
	system_wq = NULL;
	system_dfl_wq = NULL;
	system_percpu_wq = NULL;
	system_power_efficient_wq = NULL;
	system_unbound_wq = NULL;
	system_highpri_wq = NULL;
}
SYSUNINIT(linux_work_uninit, SI_SUB_TASKQ, SI_ORDER_THIRD, linux_work_uninit, NULL);

void
linux_irq_work_fn(void *context, int pending)
{
	struct irq_work *irqw = context;

	rcu_read_lock();
	irqw->func(irqw);
	rcu_read_unlock();
}

static void
linux_irq_work_init_fn(void *context, int pending)
{
	/*
	 * LinuxKPI performs lazy allocation of memory structures required by
	 * current on the first access to it.  As some irq_work clients read
	 * it with spinlock taken, we have to preallocate td_lkpi_task before
	 * first call to irq_work_queue().  As irq_work uses a single thread,
	 * it is enough to read current once at SYSINIT stage.
	 */
	if (current == NULL)
		panic("irq_work taskqueue is not initialized");
}
static struct task linux_irq_work_init_task =
    TASK_INITIALIZER(0, linux_irq_work_init_fn, &linux_irq_work_init_task);

static void
linux_irq_work_init(void *arg)
{
	linux_irq_work_tq = taskqueue_create_fast("linuxkpi_irq_wq",
	    M_WAITOK, taskqueue_thread_enqueue, &linux_irq_work_tq);
	taskqueue_start_threads(&linux_irq_work_tq, 1, PWAIT,
	    "linuxkpi_irq_wq");
	taskqueue_enqueue(linux_irq_work_tq, &linux_irq_work_init_task);
}
SYSINIT(linux_irq_work_init, SI_SUB_TASKQ, SI_ORDER_SECOND,
    linux_irq_work_init, NULL);

static void
linux_irq_work_uninit(void *arg)
{
	/* taskqueue_drain_all() executes synchronize_rcu() implicitly */
	taskqueue_drain_all(linux_irq_work_tq);
	taskqueue_free(linux_irq_work_tq);
}
SYSUNINIT(linux_irq_work_uninit, SI_SUB_TASKQ, SI_ORDER_SECOND,
    linux_irq_work_uninit, NULL);

struct workqueue_struct *
linux_alloc_ordered_workqueue(const char *fmt, ...)
{
	char name[MAXCOMLEN + 1];
	va_list args;

	va_start(args, fmt);
	vsnprintf(name, sizeof(name), fmt, args);
	va_end(args);
	return (linux_create_workqueue_common(name, 1));
}
