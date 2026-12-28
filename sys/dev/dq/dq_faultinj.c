/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * DescriptorQueue: fault injection for the test suites (options
 * DQ_FAULT_INJECTION).
 *
 * Each knob acts the next N times its point is reached: most widen one
 * window a test must hit, by sleeping one second at a point where no lock
 * is held; refuse_postop_reply and refuse_swap_reply refuse a reply
 * instead, and debug.dqres.fail_fhold fails one process's next inheritance
 * of its served starts.  Everything the option adds is in this file, built
 * only with the option (sys/conf/files); the call sites are under the
 * option.
 *
 * A kernel built with the option is a test kernel and must never be
 * published.  release/scripts/check-test-kernel.sh refuses any kernel or
 * module that carries the marker below or a dq_faultinj_ symbol; both are
 * its row of sys/conf/test-options, with the knobs.  Do not rename either
 * without changing the ledger in the same change.  The older debug.dq
 * fault knobs (dq_queue.c) predate the option and move here later.
 *
 * The option is not available to the dq module: sys/modules/dq/Makefile
 * writes its own opt_dq.h, so a module would silently lose the call sites.
 */

#include "opt_dq.h"

#ifdef KLD_MODULE
#error "options DQ_FAULT_INJECTION is for a kernel with device dq, not for dq.ko"
#endif
#ifndef DQ_FAULT_INJECTION
#error "dq_faultinj.c is built only with options DQ_FAULT_INJECTION"
#endif

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/capsicum.h>
#include <sys/kernel.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mutex.h>
#include <sys/proc.h>
#include <sys/dqres.h>
#include <sys/file.h>
#include <sys/queue.h>
#include <sys/sysctl.h>
#include <sys/taskqueue.h>
#include <sys/time.h>
#include <sys/user.h>
#include <sys/vnode.h>

#include <machine/atomic.h>

#include <dev/dq/dq.h>
#include <dev/dq/dq_var.h>

/*
 * The publication check searches kernels and modules for this string (its
 * row of sys/conf/test-options).
 */
static const char dq_faultinj_marker[] __used =
    "@(#)5BSD DQ_FAULT_INJECTION test kernel: not for publication";

SYSCTL_DECL(_debug_dq);
SYSCTL_DECL(_debug_dqres);

/*
 * A dead served start (DR_CWD_DEAD, DR_ROOT_DEAD) without 2^31 fholds
 * (D200's dead row): the next inheritance of served starts by the process
 * with this pid (fork, rfork, the copy at an attach) fails its fholds of
 * the served cwd and root, as a reference count about to overflow makes
 * fhold fail.  A pid, not a count: no other process's fork meanwhile is
 * touched.  It does not sleep; 0 is off.
 */
static u_int dq_faultinj_fhold_pid;
SYSCTL_UINT(_debug_dqres, OID_AUTO, fail_fhold, CTLFLAG_RW,
    &dq_faultinj_fhold_pid, 0,
    "Test kernel only: the next inheritance of served starts by this pid "
    "fails their fhold (a dead start)");

bool
dq_faultinj_fhold_fail(void)
{
	u_int pid;

	pid = atomic_load_int(&dq_faultinj_fhold_pid);
	if (pid == 0 || pid != (u_int)curproc->p_pid)
		return (false);
	return (atomic_cmpset_int(&dq_faultinj_fhold_pid, pid, 0) != 0);
}

/*
 * The window between a SWAP answer's take and the queue lock, in which
 * the requester can give up and the reply becomes ECANCELED.
 */
static u_int dq_faultinj_swap_take;
SYSCTL_UINT(_debug_dq, OID_AUTO, delay_swap_take, CTLFLAG_RW,
    &dq_faultinj_swap_take, 0,
    "Test kernel only: the next N SWAP replies sleep one second after the "
    "take, before the queue lock");

/*
 * The window between a requester's wake-up with its reply and its apply of
 * the reply's post-operation attributes, in which a later reply to
 * another requester is applied first.
 */
static u_int dq_faultinj_postop_apply;
SYSCTL_UINT(_debug_dq, OID_AUTO, delay_postop_apply, CTLFLAG_RW,
    &dq_faultinj_postop_apply, 0,
    "Test kernel only: the next N post-operation applies sleep one second "
    "first");

/*
 * A post-operation block the kernel refuses (EINVAL, the event left in
 * flight), so a test can see that libdq reports the refusal and keeps
 * offering blocks.
 */
static u_int dq_faultinj_postop_refusals;
SYSCTL_UINT(_debug_dq, OID_AUTO, refuse_postop_reply, CTLFLAG_RW,
    &dq_faultinj_postop_refusals, 0,
    "Test kernel only: the next N replies that carry a post-operation "
    "block are refused with EINVAL");

/*
 * A SWAP answer the kernel refuses before the take (EFTYPE, the event left
 * in flight, the supervisor's descriptor still its own), so a test can see
 * a substituting controller fall back to its served answer (C6).
 */
static u_int dq_faultinj_swap_refusals;
SYSCTL_UINT(_debug_dq, OID_AUTO, refuse_swap_reply, CTLFLAG_RW,
    &dq_faultinj_swap_refusals, 0,
    "Test kernel only: the next N SWAP answers to an open are refused "
    "with EFTYPE before the take");

/*
 * C20 re-check 1 R1-1: DQ_EVENTS_ACL is refused by policy validation
 * (DQ_REASON_ACLEVENTS) until presented ACLs exist, since no served check
 * would enforce an ACL a controller showed.  The pins of the ACL event
 * machinery (dq_xattr_test) admit the bit with this knob.
 */
static int dq_faultinj_acl_events;
SYSCTL_INT(_debug_dq, OID_AUTO, admit_acl_events, CTLFLAG_RW,
    &dq_faultinj_acl_events, 0,
    "Test kernel only: policy validation admits DQ_EVENTS_ACL");

/*
 * Wakeups a test drops to prove that its waiter has no other way out
 * (DQ_WAKE_* of dq_var.h, a mask): with the bit set, that wakeup is not
 * issued.  The dq waits are event-driven (no polling), so a dropped
 * wakeup leaves its waiter asleep until another event the test then
 * makes.  A wakeup with no other event behind it (DQ_WAKE_RELE: the task
 * the last VM reference queues) is held instead, and queued when the bit
 * is cleared (dq_faultinj_defer).
 */
static u_int dq_faultinj_drop_wakeups;
static int	dq_faultinj_drop_sysctl(SYSCTL_HANDLER_ARGS);
SYSCTL_PROC(_debug_dq, OID_AUTO, drop_wakeup,
    CTLTYPE_UINT | CTLFLAG_RW | CTLFLAG_MPSAFE, NULL, 0,
    dq_faultinj_drop_sysctl, "IU",
    "Test kernel only: a mask of DQ_WAKE_* wakeups not issued");

/*
 * Each wakeup dropped counts here, per site (the bit's index), so a test
 * knows the moment its waiter's only way out was taken, and an unrelated
 * drop cannot stand in for it.  debug.dq.wakeups_dropped reads the
 * counts; a write of struct dq_faultinj_dropwait to
 * debug.dq.wakeup_drop_wait sleeps (catching signals) until the site's
 * count reaches dw_count: the test waits on the event, not on a timer.
 */
static struct mtx dq_faultinj_drop_mtx;
MTX_SYSINIT(dq_faultinj_drop, &dq_faultinj_drop_mtx, "dq faultinj drop",
    MTX_DEF);
static uint64_t dq_faultinj_dropped[DQ_WAKE_NSITES];

static int
dq_faultinj_dropped_sysctl(SYSCTL_HANDLER_ARGS)
{
	uint64_t counts[DQ_WAKE_NSITES];

	mtx_lock(&dq_faultinj_drop_mtx);
	memcpy(counts, dq_faultinj_dropped, sizeof(counts));
	mtx_unlock(&dq_faultinj_drop_mtx);
	return (SYSCTL_OUT(req, counts, sizeof(counts)));
}
SYSCTL_PROC(_debug_dq, OID_AUTO, wakeups_dropped,
    CTLTYPE_OPAQUE | CTLFLAG_RD | CTLFLAG_MPSAFE, NULL, 0,
    dq_faultinj_dropped_sysctl, "S",
    "Test kernel only: wakeups drop_wakeup has dropped, per DQ_WAKE_* bit");

struct dq_faultinj_dropwait {
	uint32_t	dw_site;	/* a DQ_WAKE_* bit */
	uint32_t	dw_pad;
	uint64_t	dw_count;	/* until the site's count reaches it */
};

static int
dq_faultinj_dropwait_sysctl(SYSCTL_HANDLER_ARGS)
{
	struct dq_faultinj_dropwait dw;
	int error, idx;

	if (req->newptr == NULL)
		return (SYSCTL_OUT(req, NULL, 0));
	error = SYSCTL_IN(req, &dw, sizeof(dw));
	if (error != 0)
		return (error);
	if (dw.dw_site == 0 || !powerof2(dw.dw_site) ||
	    (idx = ffs(dw.dw_site) - 1) >= DQ_WAKE_NSITES)
		return (EINVAL);
	mtx_lock(&dq_faultinj_drop_mtx);
	while (dq_faultinj_dropped[idx] < dw.dw_count) {
		error = msleep(&dq_faultinj_dropped, &dq_faultinj_drop_mtx,
		    PCATCH, "dqdrpw", 0);
		if (error != 0)
			break;
	}
	mtx_unlock(&dq_faultinj_drop_mtx);
	return (error);
}
SYSCTL_PROC(_debug_dq, OID_AUTO, wakeup_drop_wait,
    CTLTYPE_OPAQUE | CTLFLAG_WR | CTLFLAG_MPSAFE, NULL, 0,
    dq_faultinj_dropwait_sysctl, "S",
    "Test kernel only: sleep until a DQ_WAKE_* site has dropped N wakeups");

bool
dq_faultinj_wake(u_int site)
{

	if ((atomic_load_int(&dq_faultinj_drop_wakeups) & site) == 0)
		return (true);
	mtx_lock(&dq_faultinj_drop_mtx);
	dq_faultinj_dropped[ffs(site) - 1]++;
	wakeup(&dq_faultinj_dropped);
	mtx_unlock(&dq_faultinj_drop_mtx);
	return (false);
}

/*
 * The held wakeups: a task the site's bit kept from being queued, queued
 * when the bit is cleared (no lock of the caller is needed for that:
 * taskqueue_enqueue takes only the queue's own).
 */
struct dq_faultinj_held {
	STAILQ_ENTRY(dq_faultinj_held) dh_link;
	u_int			 dh_site;
	struct taskqueue	*dh_tq;
	struct task		*dh_task;
};
static STAILQ_HEAD(, dq_faultinj_held) dq_faultinj_held =
    STAILQ_HEAD_INITIALIZER(dq_faultinj_held);

/*
 * Hold task instead of queueing it while site's bit is set: true when it
 * is held (counted as a dropped wakeup), false to queue it now.  Called
 * where the caller would queue it, possibly with a VM object lock held:
 * never sleeps (an allocation failure queues it).
 */
bool
dq_faultinj_defer(u_int site, struct taskqueue *tq, struct task *task)
{
	struct dq_faultinj_held *dh;

	if ((atomic_load_int(&dq_faultinj_drop_wakeups) & site) == 0)
		return (false);
	dh = malloc(sizeof(*dh), M_TEMP, M_NOWAIT);
	if (dh == NULL)
		return (false);
	dh->dh_site = site;
	dh->dh_tq = tq;
	dh->dh_task = task;
	mtx_lock(&dq_faultinj_drop_mtx);
	STAILQ_INSERT_TAIL(&dq_faultinj_held, dh, dh_link);
	dq_faultinj_dropped[ffs(site) - 1]++;
	wakeup(&dq_faultinj_dropped);
	mtx_unlock(&dq_faultinj_drop_mtx);
	return (true);
}

static int
dq_faultinj_drop_sysctl(SYSCTL_HANDLER_ARGS)
{
	STAILQ_HEAD(, dq_faultinj_held) go;
	struct dq_faultinj_held *dh, *tmp;
	u_int mask;
	int error;

	mask = atomic_load_int(&dq_faultinj_drop_wakeups);
	error = sysctl_handle_int(oidp, &mask, 0, req);
	if (error != 0 || req->newptr == NULL)
		return (error);
	STAILQ_INIT(&go);
	mtx_lock(&dq_faultinj_drop_mtx);
	atomic_store_int(&dq_faultinj_drop_wakeups, mask);
	STAILQ_FOREACH_SAFE(dh, &dq_faultinj_held, dh_link, tmp) {
		if ((mask & dh->dh_site) != 0)
			continue;
		STAILQ_REMOVE(&dq_faultinj_held, dh, dq_faultinj_held,
		    dh_link);
		STAILQ_INSERT_TAIL(&go, dh, dh_link);
	}
	mtx_unlock(&dq_faultinj_drop_mtx);
	STAILQ_FOREACH_SAFE(dh, &go, dh_link, tmp) {
		taskqueue_enqueue(dh->dh_tq, dh->dh_task);
		free(dh, M_TEMP);
	}
	return (0);
}

/*
 * debug.dq.thread_sleeps.<pid>: each thread of the process asleep, with
 * its wmesg and the time left before its sleep's timeout (0: none).  A
 * test that drops a wakeup proves with it that the waiter is still in its
 * sleep and that the sleep has no timer that could end it, so a wait
 * re-checking on a timer cannot pass for one that waits on the event.
 */
struct dq_faultinj_sleep {
	int32_t		ds_tid;
	uint32_t	ds_pad;
	uint64_t	ds_left_ms;	/* 0: no timeout */
	char		ds_wmesg[WMESGLEN + 1];
};

static int
dq_faultinj_sleeps_sysctl(SYSCTL_HANDLER_ARGS)
{
	struct dq_faultinj_sleep ds;
	struct thread *td;
	struct proc *p;
	sbintime_t now, timo;
	int *name, error;

	name = (int *)arg1;
	if (arg2 != 1)
		return (EINVAL);
	error = sysctl_wire_old_buffer(req, 0);
	if (error != 0)
		return (error);
	p = pfind(name[0]);
	if (p == NULL)
		return (ESRCH);
	/* What kern.proc shows: p_cansee, with the MAC policies' say. */
	error = p_cansee(curthread, p);
	if (error != 0) {
		PROC_UNLOCK(p);
		return (error);
	}
	now = sbinuptime();
	error = 0;
	FOREACH_THREAD_IN_PROC(p, td) {
		memset(&ds, 0, sizeof(ds));
		thread_lock(td);
		if (TD_ON_SLEEPQ(td) && td->td_wmesg != NULL) {
			ds.ds_tid = td->td_tid;
			strlcpy(ds.ds_wmesg, td->td_wmesg,
			    sizeof(ds.ds_wmesg));
			timo = td->td_sleeptimo;
			ds.ds_left_ms = timo == 0 ? 0 : timo > now ?
			    (uint64_t)((timo - now) / SBT_1MS) + 1 : 1;
		}
		thread_unlock(td);
		if (ds.ds_tid == 0)
			continue;
		error = SYSCTL_OUT(req, &ds, sizeof(ds));
		if (error != 0)
			break;
	}
	PROC_UNLOCK(p);
	return (error);
}
static SYSCTL_NODE(_debug_dq, OID_AUTO, thread_sleeps,
    CTLFLAG_RD | CTLFLAG_MPSAFE, dq_faultinj_sleeps_sysctl,
    "Test kernel only: a process's sleeping threads, wmesg and timeout");

static bool
dq_faultinj_take(u_int *counter)
{
	u_int n;

	do {
		n = atomic_load_int(counter);
		if (n == 0)
			return (false);
	} while (!atomic_cmpset_int(counter, n, n - 1));
	return (true);
}

static void
dq_faultinj_pause(u_int *counter, const char *wmesg)
{

	if (dq_faultinj_take(counter))
		pause_sbt(wmesg, SBT_1S, 0, 0);
}

void
dq_faultinj_swap_take_pause(void)
{

	dq_faultinj_pause(&dq_faultinj_swap_take, "dqswtk");
}

void
dq_faultinj_postop_apply_pause(void)
{

	dq_faultinj_pause(&dq_faultinj_postop_apply, "dqpoap");
}

bool
dq_faultinj_postop_refuse(void)
{

	return (dq_faultinj_take(&dq_faultinj_postop_refusals));
}

bool
dq_faultinj_swap_refuse(void)
{

	return (dq_faultinj_take(&dq_faultinj_swap_refusals));
}

bool
dq_faultinj_admit_acl_events(void)
{

	return (atomic_load_int(&dq_faultinj_acl_events) != 0);
}

/*
 * The quota sleeps of waited posts (dq_post_quota_sleep), counted per
 * quota (DQ_QUOTA_OBJECT, DQ_QUOTA_REQUESTER: index quota - 1) as each
 * sleep begins, after ds2_quota_waiters is raised and with the queue lock
 * still held, so a test woken here that reads the statistics finds the
 * waiter counted and asleep.  debug.dq.quota_sleeps reads the counts; a
 * write of struct dq_faultinj_quotawait to debug.dq.quota_sleep_wait
 * sleeps (catching signals) until the quota's count reaches qw_count: the
 * test waits on the sleep itself, not on a sample of wait messages.
 */
#define	DQ_FAULTINJ_NQUOTAS	2
static struct mtx dq_faultinj_quota_mtx;
MTX_SYSINIT(dq_faultinj_quota, &dq_faultinj_quota_mtx, "dq faultinj quota",
    MTX_DEF);
static uint64_t dq_faultinj_quota_slept[DQ_FAULTINJ_NQUOTAS];

static int
dq_faultinj_quota_sleeps_sysctl(SYSCTL_HANDLER_ARGS)
{
	uint64_t counts[DQ_FAULTINJ_NQUOTAS];

	mtx_lock(&dq_faultinj_quota_mtx);
	memcpy(counts, dq_faultinj_quota_slept, sizeof(counts));
	mtx_unlock(&dq_faultinj_quota_mtx);
	return (SYSCTL_OUT(req, counts, sizeof(counts)));
}
SYSCTL_PROC(_debug_dq, OID_AUTO, quota_sleeps,
    CTLTYPE_OPAQUE | CTLFLAG_RD | CTLFLAG_MPSAFE, NULL, 0,
    dq_faultinj_quota_sleeps_sysctl, "S",
    "Test kernel only: quota sleeps of waited posts, object then requester");

struct dq_faultinj_quotawait {
	uint32_t	qw_quota;	/* DQ_QUOTA_OBJECT or _REQUESTER */
	uint32_t	qw_pad;
	uint64_t	qw_count;	/* until the quota's count reaches it */
};

static int
dq_faultinj_quotawait_sysctl(SYSCTL_HANDLER_ARGS)
{
	struct dq_faultinj_quotawait qw;
	int error;

	if (req->newptr == NULL)
		return (SYSCTL_OUT(req, NULL, 0));
	error = SYSCTL_IN(req, &qw, sizeof(qw));
	if (error != 0)
		return (error);
	if (qw.qw_quota != DQ_QUOTA_OBJECT &&
	    qw.qw_quota != DQ_QUOTA_REQUESTER)
		return (EINVAL);
	mtx_lock(&dq_faultinj_quota_mtx);
	while (dq_faultinj_quota_slept[qw.qw_quota - 1] < qw.qw_count) {
		error = msleep(&dq_faultinj_quota_slept,
		    &dq_faultinj_quota_mtx, PCATCH, "dqqslw", 0);
		if (error != 0)
			break;
	}
	mtx_unlock(&dq_faultinj_quota_mtx);
	return (error);
}
SYSCTL_PROC(_debug_dq, OID_AUTO, quota_sleep_wait,
    CTLTYPE_OPAQUE | CTLFLAG_WR | CTLFLAG_MPSAFE, NULL, 0,
    dq_faultinj_quotawait_sysctl, "S",
    "Test kernel only: sleep until a quota has had N quota sleeps");

void
dq_faultinj_quota_sleep(u_int quota)
{

	KASSERT(quota == DQ_QUOTA_OBJECT || quota == DQ_QUOTA_REQUESTER,
	    ("dq_faultinj_quota_sleep: quota %u", quota));
	mtx_lock(&dq_faultinj_quota_mtx);
	dq_faultinj_quota_slept[quota - 1]++;
	wakeup(&dq_faultinj_quota_slept);
	mtx_unlock(&dq_faultinj_quota_mtx);
}

/*
 * An exec's ATTACH parked at its commit, before the token queue's liveness
 * is tested, so a test can end the Broker in between and see the commit
 * refused with the process unchanged.  A write of N to
 * debug.dq.hold_exec_commit parks the next N commits; a write of N to
 * debug.dq.exec_commit_wait sleeps (catching signals) until N are parked;
 * a write to debug.dq.exec_commit_release lets every parked commit go.
 * A parked commit sleeps catching signals too, so a killed process is not
 * kept.
 */
static struct mtx dq_faultinj_commit_mtx;
MTX_SYSINIT(dq_faultinj_commit, &dq_faultinj_commit_mtx,
    "dq faultinj commit", MTX_DEF);
static u_int dq_faultinj_commit_armed;
static u_int dq_faultinj_commit_parked;
static uint64_t dq_faultinj_commit_gen;

static int
dq_faultinj_commit_hold_sysctl(SYSCTL_HANDLER_ARGS)
{
	u_int n;
	int error;

	mtx_lock(&dq_faultinj_commit_mtx);
	n = dq_faultinj_commit_armed;
	mtx_unlock(&dq_faultinj_commit_mtx);
	error = sysctl_handle_int(oidp, &n, 0, req);
	if (error != 0 || req->newptr == NULL)
		return (error);
	mtx_lock(&dq_faultinj_commit_mtx);
	dq_faultinj_commit_armed = n;
	mtx_unlock(&dq_faultinj_commit_mtx);
	return (0);
}
SYSCTL_PROC(_debug_dq, OID_AUTO, hold_exec_commit,
    CTLTYPE_UINT | CTLFLAG_RW | CTLFLAG_MPSAFE, NULL, 0,
    dq_faultinj_commit_hold_sysctl, "IU",
    "Test kernel only: park the next N exec ATTACH commits");

static int
dq_faultinj_commit_wait_sysctl(SYSCTL_HANDLER_ARGS)
{
	u_int n;
	int error;

	n = 0;
	error = sysctl_handle_int(oidp, &n, 0, req);
	if (error != 0 || req->newptr == NULL)
		return (error);
	mtx_lock(&dq_faultinj_commit_mtx);
	while (dq_faultinj_commit_parked < n) {
		error = msleep(&dq_faultinj_commit_parked,
		    &dq_faultinj_commit_mtx, PCATCH, "dqfjcw", 0);
		if (error != 0)
			break;
	}
	mtx_unlock(&dq_faultinj_commit_mtx);
	return (error);
}
SYSCTL_PROC(_debug_dq, OID_AUTO, exec_commit_wait,
    CTLTYPE_UINT | CTLFLAG_RW | CTLFLAG_MPSAFE, NULL, 0,
    dq_faultinj_commit_wait_sysctl, "IU",
    "Test kernel only: sleep until N exec commits are parked");

static int
dq_faultinj_commit_release_sysctl(SYSCTL_HANDLER_ARGS)
{
	u_int n;
	int error;

	n = 0;
	error = sysctl_handle_int(oidp, &n, 0, req);
	if (error != 0 || req->newptr == NULL)
		return (error);
	mtx_lock(&dq_faultinj_commit_mtx);
	dq_faultinj_commit_gen++;
	wakeup(&dq_faultinj_commit_gen);
	mtx_unlock(&dq_faultinj_commit_mtx);
	return (0);
}
SYSCTL_PROC(_debug_dq, OID_AUTO, exec_commit_release,
    CTLTYPE_UINT | CTLFLAG_RW | CTLFLAG_MPSAFE, NULL, 0,
    dq_faultinj_commit_release_sysctl, "IU",
    "Test kernel only: let every parked exec commit go");

void
dq_faultinj_exec_commit_park(void)
{
	uint64_t gen;

	mtx_lock(&dq_faultinj_commit_mtx);
	if (dq_faultinj_commit_armed == 0) {
		mtx_unlock(&dq_faultinj_commit_mtx);
		return;
	}
	dq_faultinj_commit_armed--;
	dq_faultinj_commit_parked++;
	wakeup(&dq_faultinj_commit_parked);
	gen = dq_faultinj_commit_gen;
	while (dq_faultinj_commit_gen == gen) {
		if (msleep(&dq_faultinj_commit_gen, &dq_faultinj_commit_mtx,
		    PCATCH, "dqfjcm", 0) != 0)
			break;
	}
	dq_faultinj_commit_parked--;
	mtx_unlock(&dq_faultinj_commit_mtx);
}

/*
 * Pause points of the close-versus-unmap work (C9, R2-7), so a test can
 * hold one side of a race while it drives the other: a controller-side VM
 * hold (debug.dq.vm_hold_pause), a destroy-task pass before or after its
 * flush test (debug.dq.destroy_pass_pause), a settled pass at its ending
 * (debug.dq.destroy_ending_pause) and a write-back post in the window in
 * which it copies the pages with the VM object unlocked
 * (debug.dq.async_post_copy_pause); and, for the reply generations, a
 * requester's SETATTR between its reply and its apply
 * (debug.dq.setattr_apply_pause) or an fstat(2) GETATTR's
 * (debug.dq.getattr_apply_pause), so a test can apply an older answer
 * after a newer one.  A write of a point (1 or 2, the
 * places dq_var.h names; 0 disarms) arms one pause: the next thread that
 * reaches that point parks there.  A write of struct
 * dq_faultinj_hookwait to <knob>_wait sleeps until that many threads are
 * parked, or until its wa_ms pass (ETIMEDOUT: the point was not reached,
 * which is a test's failure, not something to retry); a write to
 * <knob>_release lets every parked thread go.  A point holds no lock while
 * parked (checked with WITNESS), so the other side of the race can run;
 * one marked fh_sleepok may hold a sleepable lock that side does not take.
 * A parked thread sleeps catching signals, so a killed process is
 * not kept.
 */
struct dq_faultinj_hookwait {
	uint64_t	wa_count;	/* parked threads, or a counter's value */
	uint32_t	wa_ms;		/* the wait's bound */
	uint32_t	wa_pad;
};

struct dq_faultinj_hold {
	const char	*fh_wmesg;
	u_int		 fh_point;	/* armed point; 0: off */
	u_int		 fh_maxpoint;	/* the highest point; 0: 2 */
	u_int		 fh_parked;
	uint64_t	 fh_gen;	/* released generations */
	bool		 fh_sleepok;	/* parks with a sleepable lock held */
};

static struct mtx dq_faultinj_hold_mtx;
MTX_SYSINIT(dq_faultinj_hold, &dq_faultinj_hold_mtx, "dq faultinj hold",
    MTX_DEF);
static struct dq_faultinj_hold dq_faultinj_holds[DQ_FI_NHOLDS] = {
	[DQ_FI_VM_HOLD] =		{ .fh_wmesg = "dqfivh" },
	[DQ_FI_DESTROY_PASS] =		{ .fh_wmesg = "dqfidp" },
	[DQ_FI_DESTROY_ENDING] =	{ .fh_wmesg = "dqfide" },
	[DQ_FI_ASYNC_POST_COPY] =	{ .fh_wmesg = "dqfiac" },
	[DQ_FI_SETATTR_APPLY] =		{ .fh_wmesg = "dqfisa" },
	[DQ_FI_GETATTR_APPLY] =		{ .fh_wmesg = "dqfiga" },
	[DQ_FI_SETIDENT_APPLY] =	{ .fh_wmesg = "dqfisi" },
	[DQ_FI_WRITE_APPLY] =		{ .fh_wmesg = "dqfiwa" },
	[DQ_FI_EXECDECIDE_SET] =	{ .fh_wmesg = "dqfies" },
	[DQ_FI_OWNER_PWD] =		{ .fh_wmesg = "dqfiop" },
	[DQ_FI_EXEC_HOLD] =		{ .fh_wmesg = "dqfieh",
					  .fh_maxpoint = 5 },
	[DQ_FI_FOLLOW] =		{ .fh_wmesg = "dqfifo",
					  .fh_maxpoint = 3 },
	[DQ_FI_DEST] =			{ .fh_wmesg = "dqfidst",
					  .fh_maxpoint = 1 },
	[DQ_FI_JAIL_SOCKET] =		{ .fh_wmesg = "dqfijs",
					  .fh_maxpoint = 2 },
	[DQ_FI_USABLE] =		{ .fh_wmesg = "dqfius",
					  .fh_maxpoint = 1 },
	[DQ_FI_WAIT_ENTER] =		{ .fh_wmesg = "dqfiwe",
					  .fh_maxpoint = 1 },
	[DQ_FI_OBSERVER_COPY] =		{ .fh_wmesg = "dqfiob",
					  .fh_maxpoint = 1,
					  .fh_sleepok = true },
	[DQ_FI_READ_COPY] =		{ .fh_wmesg = "dqfirc",
					  .fh_maxpoint = 1,
					  .fh_sleepok = true },
};

/* Whether knob is armed at point: a caller that unlocks to park asks first. */
bool
dq_faultinj_armed(u_int knob, u_int point)
{

	KASSERT(knob < DQ_FI_NHOLDS, ("dq_faultinj_armed: knob %u", knob));
	return (atomic_load_int(&dq_faultinj_holds[knob].fh_point) == point);
}

void
dq_faultinj_pause_at(u_int knob, u_int point)
{
	struct dq_faultinj_hold *fh;
	uint64_t gen;

	KASSERT(knob < DQ_FI_NHOLDS && point != 0,
	    ("dq_faultinj_pause_at: knob %u point %u", knob, point));
	fh = &dq_faultinj_holds[knob];
	if (atomic_load_int(&fh->fh_point) != point)
		return;
	mtx_lock(&dq_faultinj_hold_mtx);
	if (fh->fh_point != point) {
		mtx_unlock(&dq_faultinj_hold_mtx);
		return;
	}
	fh->fh_point = 0;
	WITNESS_WARN(fh->fh_sleepok ? WARN_SLEEPOK : 0,
	    &dq_faultinj_hold_mtx.lock_object,
	    "dq: pause point %s with a lock held", fh->fh_wmesg);
	fh->fh_parked++;
	wakeup(&fh->fh_parked);
	gen = fh->fh_gen;
	while (fh->fh_gen == gen) {
		if (msleep(&fh->fh_gen, &dq_faultinj_hold_mtx, PCATCH,
		    fh->fh_wmesg, 0) != 0)
			break;
	}
	fh->fh_parked--;
	mtx_unlock(&dq_faultinj_hold_mtx);
}

static int
dq_faultinj_hold_arm_sysctl(SYSCTL_HANDLER_ARGS)
{
	struct dq_faultinj_hold *fh;
	u_int n;
	int error;

	fh = &dq_faultinj_holds[arg2];
	n = atomic_load_int(&fh->fh_point);
	error = sysctl_handle_int(oidp, &n, 0, req);
	if (error != 0 || req->newptr == NULL)
		return (error);
	if (n > (fh->fh_maxpoint != 0 ? fh->fh_maxpoint : 2))
		return (EINVAL);
	mtx_lock(&dq_faultinj_hold_mtx);
	atomic_store_int(&fh->fh_point, n);
	mtx_unlock(&dq_faultinj_hold_mtx);
	return (0);
}

/*
 * Sleep (catching signals) until *valp reaches the hook's count, under
 * mtx; ETIMEDOUT once wa_ms have passed.
 */
static int
dq_faultinj_hookwait(struct sysctl_req *req, struct mtx *mtx, void *chan,
    const volatile void *valp, bool wide, const char *wmesg)
{
	struct dq_faultinj_hookwait wa;
	sbintime_t deadline;
	uint64_t v;
	int error;

	if (req->newptr == NULL)
		return (SYSCTL_OUT(req, NULL, 0));
	error = SYSCTL_IN(req, &wa, sizeof(wa));
	if (error != 0)
		return (error);
	if (wa.wa_pad != 0 || wa.wa_ms == 0)
		return (EINVAL);
	deadline = sbinuptime() + (sbintime_t)wa.wa_ms * SBT_1MS;
	mtx_lock(mtx);
	for (;;) {
		v = wide ? *(const volatile uint64_t *)valp :
		    *(const volatile u_int *)valp;
		if (v >= wa.wa_count)
			break;
		error = msleep_sbt(chan, mtx, PCATCH, wmesg, deadline, 0,
		    C_ABSOLUTE);
		if (error == EWOULDBLOCK) {
			error = ETIMEDOUT;
			break;
		}
		if (error != 0)
			break;
	}
	mtx_unlock(mtx);
	return (error);
}

static int
dq_faultinj_hold_wait_sysctl(SYSCTL_HANDLER_ARGS)
{
	struct dq_faultinj_hold *fh;

	fh = &dq_faultinj_holds[arg2];
	return (dq_faultinj_hookwait(req, &dq_faultinj_hold_mtx,
	    &fh->fh_parked, &fh->fh_parked, false, "dqfihw"));
}

static int
dq_faultinj_hold_release_sysctl(SYSCTL_HANDLER_ARGS)
{
	struct dq_faultinj_hold *fh;
	u_int n;
	int error;

	fh = &dq_faultinj_holds[arg2];
	n = 0;
	error = sysctl_handle_int(oidp, &n, 0, req);
	if (error != 0 || req->newptr == NULL)
		return (error);
	mtx_lock(&dq_faultinj_hold_mtx);
	fh->fh_gen++;
	wakeup(&fh->fh_gen);
	mtx_unlock(&dq_faultinj_hold_mtx);
	return (0);
}

/* points: what the arm accepts, 1 to fh_maxpoint (2 when that is 0). */
#define	DQ_FAULTINJ_HOLD_SYSCTLS_N(name, knob, what, points)		\
SYSCTL_PROC(_debug_dq, OID_AUTO, name,					\
    CTLTYPE_UINT | CTLFLAG_RW | CTLFLAG_MPSAFE, NULL, (knob),		\
    dq_faultinj_hold_arm_sysctl, "IU",					\
    "Test kernel only: park the next " what " at this point ("	\
    points ")");							\
SYSCTL_PROC(_debug_dq, OID_AUTO, name##_wait,				\
    CTLTYPE_OPAQUE | CTLFLAG_WR | CTLFLAG_MPSAFE, NULL, (knob),	\
    dq_faultinj_hold_wait_sysctl, "S",					\
    "Test kernel only: sleep until N are parked at " #name);		\
SYSCTL_PROC(_debug_dq, OID_AUTO, name##_release,			\
    CTLTYPE_UINT | CTLFLAG_RW | CTLFLAG_MPSAFE, NULL, (knob),		\
    dq_faultinj_hold_release_sysctl, "IU",				\
    "Test kernel only: let every thread parked at " #name " go")
#define	DQ_FAULTINJ_HOLD_SYSCTLS(name, knob, what)			\
	DQ_FAULTINJ_HOLD_SYSCTLS_N(name, knob, what, "1 or 2")

DQ_FAULTINJ_HOLD_SYSCTLS(vm_hold_pause, DQ_FI_VM_HOLD,
    "controller-side VM hold");
DQ_FAULTINJ_HOLD_SYSCTLS(destroy_pass_pause, DQ_FI_DESTROY_PASS,
    "destroy-task pass");
DQ_FAULTINJ_HOLD_SYSCTLS(destroy_ending_pause, DQ_FI_DESTROY_ENDING,
    "settled destroy-task pass");
DQ_FAULTINJ_HOLD_SYSCTLS(async_post_copy_pause, DQ_FI_ASYNC_POST_COPY,
    "write-back post in its copy window");
DQ_FAULTINJ_HOLD_SYSCTLS(setattr_apply_pause, DQ_FI_SETATTR_APPLY,
    "SETATTR between its reply and its apply");
DQ_FAULTINJ_HOLD_SYSCTLS(getattr_apply_pause, DQ_FI_GETATTR_APPLY,
    "GETATTR between its reply and its apply");
DQ_FAULTINJ_HOLD_SYSCTLS(setident_apply_pause, DQ_FI_SETIDENT_APPLY,
    "SETIDENT between its number and its apply");
DQ_FAULTINJ_HOLD_SYSCTLS(write_apply_pause, DQ_FI_WRITE_APPLY,
    "WRITE between its reply and its page copy");
DQ_FAULTINJ_HOLD_SYSCTLS(execdecide_set_pause, DQ_FI_EXECDECIDE_SET,
    "set of DQ_QF_EXECDECIDE between its reference and its section");
DQ_FAULTINJ_HOLD_SYSCTLS(owner_pwd_pause, DQ_FI_OWNER_PWD,
    "read of a queue owner's root before PWDDESC_XLOCK");
DQ_FAULTINJ_HOLD_SYSCTLS_N(exec_hold_pause, DQ_FI_EXEC_HOLD,
    "exec in its hold or its guard decision", "1 to 5");
DQ_FAULTINJ_HOLD_SYSCTLS_N(usable_pause, DQ_FI_USABLE,
    "read between its usable test and its post", "1");
DQ_FAULTINJ_HOLD_SYSCTLS_N(wait_enter_pause, DQ_FI_WAIT_ENTER,
    "waited post before its first sleep for the answer", "1");
DQ_FAULTINJ_HOLD_SYSCTLS_N(observer_copy_pause, DQ_FI_OBSERVER_COPY,
    "observer read between taking a record and copying it", "1");
DQ_FAULTINJ_HOLD_SYSCTLS_N(read_copy_pause, DQ_FI_READ_COPY,
    "queue read between marking an event as being copied and copying it",
    "1");

/*
 * Points 1 and 2: kern_execpolicy.c's exec_hold(), for an attached exec
 * only.  Points 3 to 5 are DQ_FI_PAUSE calls in dq_exec.c.
 */
void
dq_faultinj_exec_hold_pause(u_int point)
{

	dq_faultinj_pause_at(DQ_FI_EXEC_HOLD, point);
}

/*
 * debug.dq.queue_die: write a queue's id (ds2_queue_id) to make it die now,
 * from this thread, as the owner's exit or the last close would
 * (dq_queue_die).  Only a test can make a queue die while its owner is
 * inside one of its ioctls (X-22: a set of DQ_QF_EXECDECIDE parked at
 * debug.dq.execdecide_set_pause); ENOENT for an unknown id.
 */
static int
dq_faultinj_queue_die_sysctl(SYSCTL_HANDLER_ARGS)
{
	struct dq_queue *q;
	uint64_t id;
	int error;

	id = 0;
	error = sysctl_handle_64(oidp, &id, 0, req);
	if (error != 0 || req->newptr == NULL)
		return (error);
	mtx_lock(&dq_mtx);
	LIST_FOREACH(q, &dq_queues, q_all) {
		if (q->q_gid == id) {
			dq_queue_hold(q);
			break;
		}
	}
	mtx_unlock(&dq_mtx);
	if (q == NULL)
		return (ENOENT);
	dq_queue_die(q);
	dq_queue_rele(q);
	return (0);
}
SYSCTL_PROC(_debug_dq, OID_AUTO, queue_die,
    CTLTYPE_U64 | CTLFLAG_RW | CTLFLAG_MPSAFE, NULL, 0,
    dq_faultinj_queue_die_sysctl, "QU",
    "Test kernel only: make the queue with this id die now");

/*
 * Supervision follows responsibility (dq-supervision-follows-
 * responsibility.md 8.2, F-20 to F-23): debug.dq.follow_park, with
 * follow_park_wait and follow_park_release as the knobs above.  Points 1
 * and 2 are in responsibility_set(2)'s third-party window (RR1, RR6: the
 * target's exec or fork; RR2: the responsible process's exit), point 3 in
 * an exec's follow commit after its closing test (RR7).  The caller of
 * points 1 and 2 asks dq_faultinj_follow_armed() first: it then holds the
 * target and drops proctree_lock, so the other side of the race (a fork, an
 * exit) can complete while it is parked.
 */
SYSCTL_PROC(_debug_dq, OID_AUTO, follow_park,
    CTLTYPE_UINT | CTLFLAG_RW | CTLFLAG_MPSAFE, NULL, DQ_FI_FOLLOW,
    dq_faultinj_hold_arm_sysctl, "IU",
    "Test kernel only: park the next follow set (1, 2) or commit (3)");
SYSCTL_PROC(_debug_dq, OID_AUTO, follow_park_wait,
    CTLTYPE_OPAQUE | CTLFLAG_WR | CTLFLAG_MPSAFE, NULL, DQ_FI_FOLLOW,
    dq_faultinj_hold_wait_sysctl, "S",
    "Test kernel only: sleep until N are parked at follow_park");
SYSCTL_PROC(_debug_dq, OID_AUTO, follow_park_release,
    CTLTYPE_UINT | CTLFLAG_RW | CTLFLAG_MPSAFE, NULL, DQ_FI_FOLLOW,
    dq_faultinj_hold_release_sysctl, "IU",
    "Test kernel only: let every thread parked at follow_park go");

bool
dq_faultinj_follow_armed(u_int point)
{

	return (atomic_load_int(&dq_faultinj_holds[DQ_FI_FOLLOW].fh_point) ==
	    point);
}

void
dq_faultinj_follow_park(u_int point)
{

	dq_faultinj_pause_at(DQ_FI_FOLLOW, point);
}

/* Test-only windows before the final binding check and after reservation. */
SYSCTL_PROC(_debug_dq, OID_AUTO, jail_socket_park,
    CTLTYPE_UINT | CTLFLAG_RW | CTLFLAG_MPSAFE, NULL, DQ_FI_JAIL_SOCKET,
    dq_faultinj_hold_arm_sysctl, "IU",
    "Test kernel only: park jail_socket before check (1) or after reserve (2)");
SYSCTL_PROC(_debug_dq, OID_AUTO, jail_socket_park_wait,
    CTLTYPE_OPAQUE | CTLFLAG_WR | CTLFLAG_MPSAFE, NULL, DQ_FI_JAIL_SOCKET,
    dq_faultinj_hold_wait_sysctl, "S",
    "Test kernel only: wait for parked jail_socket operations");
SYSCTL_PROC(_debug_dq, OID_AUTO, jail_socket_park_release,
    CTLTYPE_UINT | CTLFLAG_RW | CTLFLAG_MPSAFE, NULL, DQ_FI_JAIL_SOCKET,
    dq_faultinj_hold_release_sysctl, "IU",
    "Test kernel only: release parked jail_socket operations");

void
dq_faultinj_jail_socket_park(u_int point)
{

	dq_faultinj_pause_at(DQ_FI_JAIL_SOCKET, point);
}

/*
 * Counters of the deferred close (C9): destroy-task passes run, kicks the
 * page-deadline callout made (it queued an idle task or marked a running
 * one to run again), parks on the queue's room list with a deadline still
 * ahead, and late-flush requests (the last shared writable mapping of an
 * object whose descriptor is closed went).  Read-only; debug.dq.
 * destroy_park_wait sleeps, as the hooks above, until the park count
 * reaches wa_count.
 */
static struct mtx dq_faultinj_count_mtx;
MTX_SYSINIT(dq_faultinj_count, &dq_faultinj_count_mtx, "dq faultinj count",
    MTX_DEF);
static uint64_t dq_faultinj_counts[DQ_FI_NCOUNTS];

void
dq_faultinj_count(u_int counter)
{

	KASSERT(counter < DQ_FI_NCOUNTS, ("dq_faultinj_count: %u", counter));
	mtx_lock(&dq_faultinj_count_mtx);
	dq_faultinj_counts[counter]++;
	wakeup(&dq_faultinj_counts[counter]);
	mtx_unlock(&dq_faultinj_count_mtx);
}

static int
dq_faultinj_count_sysctl(SYSCTL_HANDLER_ARGS)
{
	uint64_t v;

	mtx_lock(&dq_faultinj_count_mtx);
	v = dq_faultinj_counts[arg2];
	mtx_unlock(&dq_faultinj_count_mtx);
	return (SYSCTL_OUT(req, &v, sizeof(v)));
}
SYSCTL_PROC(_debug_dq, OID_AUTO, destroy_passes,
    CTLTYPE_U64 | CTLFLAG_RD | CTLFLAG_MPSAFE, NULL, DQ_FI_DESTROY_PASSES,
    dq_faultinj_count_sysctl, "QU",
    "Test kernel only: deferred-close destroy-task passes run");
SYSCTL_PROC(_debug_dq, OID_AUTO, destroy_deadline_kicks,
    CTLTYPE_U64 | CTLFLAG_RD | CTLFLAG_MPSAFE, NULL, DQ_FI_DEADLINE_KICKS,
    dq_faultinj_count_sysctl, "QU",
    "Test kernel only: destroy-task kicks made by the page-deadline callout");
SYSCTL_PROC(_debug_dq, OID_AUTO, destroy_parks,
    CTLTYPE_U64 | CTLFLAG_RD | CTLFLAG_MPSAFE, NULL, DQ_FI_DESTROY_PARKS,
    dq_faultinj_count_sysctl, "QU",
    "Test kernel only: destroy-task parks on the room list, deadline ahead");
SYSCTL_PROC(_debug_dq, OID_AUTO, flush_requests,
    CTLTYPE_U64 | CTLFLAG_RD | CTLFLAG_MPSAFE, NULL, DQ_FI_FLUSH_REQUESTS,
    dq_faultinj_count_sysctl, "QU",
    "Test kernel only: late-flush requests (last shared writable unmap "
    "after the close)");

SYSCTL_PROC(_debug_dq, OID_AUTO, ident_walks,
    CTLTYPE_U64 | CTLFLAG_RD | CTLFLAG_MPSAFE, NULL, DQ_FI_IDENT_WALKS,
    dq_faultinj_count_sysctl, "QU",
    "Test kernel only: answers applied to an identity's other objects "
    "(C10 sibling walks)");

/*
 * Gauges (C10): the size proofs kept on the objects' o_proofs lists
 * (dq_object_size_proven adds one, every free removes one), and the
 * references dq holds on queue owners' pwddescs (X-20).  Read-only.
 */
static int64_t dq_faultinj_gauges[DQ_FI_NGAUGES];

void
dq_faultinj_gauge(u_int gauge, int delta)
{

	KASSERT(gauge < DQ_FI_NGAUGES, ("dq_faultinj_gauge: %u", gauge));
	mtx_lock(&dq_faultinj_count_mtx);
	dq_faultinj_gauges[gauge] += delta;
	KASSERT(dq_faultinj_gauges[gauge] >= 0,
	    ("dq_faultinj_gauge: %u below 0", gauge));
	mtx_unlock(&dq_faultinj_count_mtx);
}

static int
dq_faultinj_gauge_sysctl(SYSCTL_HANDLER_ARGS)
{
	int64_t v;

	mtx_lock(&dq_faultinj_count_mtx);
	v = dq_faultinj_gauges[arg2];
	mtx_unlock(&dq_faultinj_count_mtx);
	return (SYSCTL_OUT(req, &v, sizeof(v)));
}
SYSCTL_PROC(_debug_dq, OID_AUTO, proofs_live,
    CTLTYPE_S64 | CTLFLAG_RD | CTLFLAG_MPSAFE, NULL, DQ_FI_PROOFS_LIVE,
    dq_faultinj_gauge_sysctl, "Q",
    "Test kernel only: size proofs kept on all objects (o_proofs)");
SYSCTL_PROC(_debug_dq, OID_AUTO, owner_pwd_refs,
    CTLTYPE_S64 | CTLFLAG_RD | CTLFLAG_MPSAFE, NULL, DQ_FI_OWNER_PWD_REFS,
    dq_faultinj_gauge_sysctl, "Q",
    "Test kernel only: references dq holds on queue owners' pwddescs");

static int
dq_faultinj_park_wait_sysctl(SYSCTL_HANDLER_ARGS)
{

	return (dq_faultinj_hookwait(req, &dq_faultinj_count_mtx,
	    &dq_faultinj_counts[DQ_FI_DESTROY_PARKS],
	    &dq_faultinj_counts[DQ_FI_DESTROY_PARKS], true, "dqfipw"));
}
SYSCTL_PROC(_debug_dq, OID_AUTO, destroy_park_wait,
    CTLTYPE_OPAQUE | CTLFLAG_WR | CTLFLAG_MPSAFE, NULL, 0,
    dq_faultinj_park_wait_sysctl, "S",
    "Test kernel only: sleep until debug.dq.destroy_parks reaches N");

/*
 * Decisions of waits for an answer on an unanswered event (R2-2b): the
 * event given up (withdrawn, or handed to the reader while under copy),
 * or the wait going on through the boundary (dq_wait_delivered), each
 * counted in the q_mtx hold in which it is made; and
 * debug.dq.waits_woken_wait, which sleeps until that count reaches
 * wa_count.  A test that holds the controller's copy of the event at
 * debug.dq.read_copy_pause knows from it that the waiter has decided
 * before it lets the copy go.
 */
SYSCTL_PROC(_debug_dq, OID_AUTO, waits_woken,
    CTLTYPE_U64 | CTLFLAG_RD | CTLFLAG_MPSAFE, NULL, DQ_FI_WAITS_WOKEN,
    dq_faultinj_count_sysctl, "QU",
    "Test kernel only: answer waits that decided on an unanswered event");

static int
dq_faultinj_woken_wait_sysctl(SYSCTL_HANDLER_ARGS)
{

	return (dq_faultinj_hookwait(req, &dq_faultinj_count_mtx,
	    &dq_faultinj_counts[DQ_FI_WAITS_WOKEN],
	    &dq_faultinj_counts[DQ_FI_WAITS_WOKEN], true, "dqfiww"));
}
SYSCTL_PROC(_debug_dq, OID_AUTO, waits_woken_wait,
    CTLTYPE_OPAQUE | CTLFLAG_WR | CTLFLAG_MPSAFE, NULL, 0,
    dq_faultinj_woken_wait_sysctl, "S",
    "Test kernel only: sleep until debug.dq.waits_woken reaches N");

/*
 * The reachability walk of a queue owner's root (dq_fullpath_under, over
 * vn_fullpath_under): debug.dq.fullpath_fail makes the next N walks fail
 * with ENOENT, as a name the cache does not hold makes the walk fail, and
 * debug.dq.fullpath_under runs one walk for a test.  A write of struct
 * dq_faultinj_fullpath names a file and a root directory by descriptor;
 * the same call reads back the walk's errno and, on success, the path
 * from that root.  Descriptors without a vnode, or a root that is not a
 * directory, are EINVAL.
 */
static u_int dq_faultinj_fullpath_fails;
SYSCTL_UINT(_debug_dq, OID_AUTO, fullpath_fail, CTLFLAG_RW,
    &dq_faultinj_fullpath_fails, 0,
    "Test kernel only: the next N root reachability walks fail (ENOENT)");

bool
dq_faultinj_fullpath_fail(void)
{

	return (dq_faultinj_take(&dq_faultinj_fullpath_fails));
}

/*
 * Standing rules (slice SR-W, standing-rules-write-only-and-destinations.md
 * SR-P12 to SR-P14): debug.dq.dest_name_fail makes the next N rename or
 * link destination checks find the directory unnameable;
 * debug.dq.dest_smr_abort makes the next N lock-free walks of a
 * destination check give up (the settle and redo path);
 * debug.dq.standing_refuse_writes makes the next N standing-rule ADDs that
 * use DQ_STANDING_F_WRITES or a two-path operation EINVAL, as a kernel
 * without SR-W refuses them.
 */
static u_int dq_faultinj_dest_name_fails;
SYSCTL_UINT(_debug_dq, OID_AUTO, dest_name_fail, CTLFLAG_RW,
    &dq_faultinj_dest_name_fails, 0,
    "Test kernel only: the next N rename/link destination checks find the "
    "directory unnameable");
static u_int dq_faultinj_dest_smr_aborts;
SYSCTL_UINT(_debug_dq, OID_AUTO, dest_smr_abort, CTLFLAG_RW,
    &dq_faultinj_dest_smr_aborts, 0,
    "Test kernel only: the next N lock-free walks of a rename/link "
    "destination check give up");
static u_int dq_faultinj_standing_refuse;
SYSCTL_UINT(_debug_dq, OID_AUTO, standing_refuse_writes, CTLFLAG_RW,
    &dq_faultinj_standing_refuse, 0,
    "Test kernel only: the next N standing-rule ADDs with WRITES or a "
    "two-path operation are EINVAL");

bool
dq_faultinj_dest_name_fail(void)
{

	return (dq_faultinj_take(&dq_faultinj_dest_name_fails));
}

bool
dq_faultinj_dest_smr_abort(void)
{

	return (dq_faultinj_take(&dq_faultinj_dest_smr_aborts));
}

bool
dq_faultinj_standing_refuse_writes(void)
{

	return (dq_faultinj_take(&dq_faultinj_standing_refuse));
}

/*
 * SR-W implementation review 1: debug.dq.dest_park (with dest_park_wait
 * and dest_park_release) parks a rename or link in dqres_dest_settle after
 * it named the stored destination and before the redo, with no vnode lock
 * held (I-M1: the namespace can change under the stored reference);
 * debug.dq.link_relookup, set to a process id, makes that process's next
 * link take a file system's ERELOOKUP retry with SIGUSR1 posted (I-M2).
 * It is keyed to the pid (review 2 L2) so that no other process's link
 * takes the signal, and the link that takes it clears it.
 */
SYSCTL_PROC(_debug_dq, OID_AUTO, dest_park,
    CTLTYPE_UINT | CTLFLAG_RW | CTLFLAG_MPSAFE, NULL, DQ_FI_DEST,
    dq_faultinj_hold_arm_sysctl, "IU",
    "Test kernel only: park the next destination settle (1)");
SYSCTL_PROC(_debug_dq, OID_AUTO, dest_park_wait,
    CTLTYPE_OPAQUE | CTLFLAG_WR | CTLFLAG_MPSAFE, NULL, DQ_FI_DEST,
    dq_faultinj_hold_wait_sysctl, "S",
    "Test kernel only: sleep until N are parked at dest_park");
SYSCTL_PROC(_debug_dq, OID_AUTO, dest_park_release,
    CTLTYPE_UINT | CTLFLAG_RW | CTLFLAG_MPSAFE, NULL, DQ_FI_DEST,
    dq_faultinj_hold_release_sysctl, "IU",
    "Test kernel only: let every thread parked at dest_park go");
static u_int dq_faultinj_link_relookup_pid;
SYSCTL_UINT(_debug_dq, OID_AUTO, link_relookup, CTLFLAG_RW,
    &dq_faultinj_link_relookup_pid, 0,
    "Test kernel only: the next link by this pid retries on ERELOOKUP with "
    "SIGUSR1 posted (0: off)");

void
dq_faultinj_dest_park(void)
{

	dq_faultinj_pause_at(DQ_FI_DEST, 1);
}

bool
dq_faultinj_link_relookup(pid_t pid)
{
	u_int want;

	want = atomic_load_int(&dq_faultinj_link_relookup_pid);
	if (want == 0 || want != (u_int)pid)
		return (false);
	return (atomic_cmpset_int(&dq_faultinj_link_relookup_pid, want, 0) != 0);
}

struct dq_faultinj_fullpath {
	int32_t		fp_fd;		/* in: the file */
	int32_t		fp_rootfd;	/* in: the root directory */
	int32_t		fp_error;	/* out: the walk's errno */
	int32_t		fp_mode;	/* in: 0 vn_fullpath_under; 1 its
					   lock-free half alone,
					   vn_fullpath_under_smr (SR-W
					   SR-P16; -1: it gave up) */
	char		fp_path[MAXPATHLEN];	/* out: the path, or "" */
};

static int
dq_faultinj_fullpath_vnode(struct thread *td, int fd, struct file **fpp)
{
	struct file *fp;
	int error;

	error = fget(td, fd, &cap_no_rights, &fp);
	if (error != 0)
		return (error);
	if (fp->f_type != DTYPE_VNODE || fp->f_vnode == NULL) {
		fdrop(fp, td);
		return (EINVAL);
	}
	*fpp = fp;
	return (0);
}

static int
dq_faultinj_fullpath_sysctl(SYSCTL_HANDLER_ARGS)
{
	struct dq_faultinj_fullpath *fpa;
	struct file *fp, *rfp;
	char *freebuf, *path;
	size_t buflen;
	int error;

	if (req->newptr == NULL || req->oldptr == NULL)
		return (EINVAL);
	fpa = malloc(sizeof(*fpa), M_TEMP, M_WAITOK | M_ZERO);
	error = SYSCTL_IN(req, fpa, sizeof(*fpa));
	if (error != 0)
		goto out;
	error = dq_faultinj_fullpath_vnode(req->td, fpa->fp_fd, &fp);
	if (error != 0)
		goto out;
	error = dq_faultinj_fullpath_vnode(req->td, fpa->fp_rootfd, &rfp);
	if (error != 0) {
		fdrop(fp, req->td);
		goto out;
	}
	if (rfp->f_vnode->v_type != VDIR ||
	    (fpa->fp_mode != 0 && fpa->fp_mode != 1))
		error = EINVAL;
	else if (fpa->fp_mode == 1) {
		freebuf = malloc(MAXPATHLEN, M_TEMP, M_WAITOK);
		buflen = MAXPATHLEN;
		memset(fpa->fp_path, 0, sizeof(fpa->fp_path));
		fpa->fp_error = dq_faultinj_take(&dq_faultinj_dest_smr_aborts) ?
		    -1 : vn_fullpath_under_smr(fp->f_vnode, rfp->f_vnode,
		    freebuf, &path, &buflen);
		if (fpa->fp_error == 0)
			strlcpy(fpa->fp_path, path, sizeof(fpa->fp_path));
		free(freebuf, M_TEMP);
	} else {
		memset(fpa->fp_path, 0, sizeof(fpa->fp_path));
		fpa->fp_error = dq_fullpath_under(fp->f_vnode, rfp->f_vnode,
		    &path, &freebuf);
		if (fpa->fp_error == 0) {
			strlcpy(fpa->fp_path, path, sizeof(fpa->fp_path));
			free(freebuf, M_TEMP);
		}
	}
	fdrop(rfp, req->td);
	fdrop(fp, req->td);
	if (error == 0)
		error = SYSCTL_OUT(req, fpa, sizeof(*fpa));
out:
	free(fpa, M_TEMP);
	return (error);
}
SYSCTL_PROC(_debug_dq, OID_AUTO, fullpath_under,
    CTLTYPE_OPAQUE | CTLFLAG_RW | CTLFLAG_MPSAFE, NULL, 0,
    dq_faultinj_fullpath_sysctl, "S",
    "Test kernel only: vn_fullpath_under of a file and a root, by "
    "descriptor (struct dq_faultinj_fullpath)");

/*
 * stop_all_proc() on demand, for the R2-3 pins (a served wait stopped where
 * it waits, owner Q9 (a)): the stop ACPI suspend and Xen migration make,
 * which no test can otherwise reach in a guest.  A write of 1 to
 * debug.dq.stop_all_proc stops every process but the writer's, marks the
 * stop complete (debug.dq.stop_all_proc_wait, struct dq_faultinj_hookwait:
 * sleep until the mark reaches wa_count, at most wa_ms, else ETIMEDOUT),
 * then sleeps until debug.dq.stop_all_proc_release (or a signal: the stop
 * never outlives its writer) and resumes everything.  The writer's own
 * process is not stopped, so another of its threads waits, answers and
 * releases.  One stop at a time (EBUSY).  stop_all_proc() itself waits for
 * every thread it stops; a served wait that does not stop holds the writer
 * there, and the waiting thread's bound reports it.
 *
 * A stop is in effect from its write until its resume has finished.  The
 * mark is 1 from the stop's completion until its writer takes the release,
 * 0 otherwise, as the pause points count the threads parked now: a wait
 * for 1 waits for the stop in effect, never succeeds on one that an
 * earlier writer made and released.  A release is taken while a stop is in
 * effect (before its completion too: the stop is then released as soon as
 * it completes) and refused with ESRCH otherwise: it would be lost, the
 * next writer clearing it, and that stop would then keep every other
 * process of the system stopped.  A signal ends the writer's wait with
 * EINTR, never ERESTART, so a restarting handler does not stop the system
 * again.
 *
 * Recorded, not reachable from this knob: if stop_all_proc_block() fails,
 * stop_all_proc() returns without stopping and resume_all_proc() would
 * release a blocker it never took (the upstream pairing; an INVARIANTS
 * panic).  dq_faultinj_sap_busy serialises the knob's writers and nothing
 * else in a test guest takes the blocker, and an uncontended
 * sx_xlock_sig() does not look at signals.
 */
static struct mtx dq_faultinj_sap_mtx;
MTX_SYSINIT(dq_faultinj_sap, &dq_faultinj_sap_mtx, "dq faultinj sap",
    MTX_DEF);
static u_int dq_faultinj_sap_stopped;	/* 1: the stop in effect completed */
static bool dq_faultinj_sap_busy;
static bool dq_faultinj_sap_go;

static int
dq_faultinj_sap_sysctl(SYSCTL_HANDLER_ARGS)
{
	int error, val;

	val = 0;
	error = sysctl_handle_int(oidp, &val, 0, req);
	if (error != 0 || req->newptr == NULL || val == 0)
		return (error);
	mtx_lock(&dq_faultinj_sap_mtx);
	if (dq_faultinj_sap_busy) {
		mtx_unlock(&dq_faultinj_sap_mtx);
		return (EBUSY);
	}
	dq_faultinj_sap_busy = true;
	dq_faultinj_sap_go = false;
	mtx_unlock(&dq_faultinj_sap_mtx);
	stop_all_proc();
	mtx_lock(&dq_faultinj_sap_mtx);
	dq_faultinj_sap_stopped = 1;
	wakeup(&dq_faultinj_sap_stopped);
	error = 0;
	while (!dq_faultinj_sap_go && error == 0)
		error = msleep(&dq_faultinj_sap_go, &dq_faultinj_sap_mtx,
		    PCATCH, "dqsapr", 0);
	dq_faultinj_sap_stopped = 0;
	if (error == ERESTART)
		error = EINTR;
	mtx_unlock(&dq_faultinj_sap_mtx);
	resume_all_proc();
	mtx_lock(&dq_faultinj_sap_mtx);
	dq_faultinj_sap_busy = false;
	mtx_unlock(&dq_faultinj_sap_mtx);
	return (error);
}
SYSCTL_PROC(_debug_dq, OID_AUTO, stop_all_proc,
    CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_MPSAFE, NULL, 0,
    dq_faultinj_sap_sysctl, "I",
    "Test kernel only: stop_all_proc(), then resume_all_proc() at "
    "stop_all_proc_release");

static int
dq_faultinj_sap_wait_sysctl(SYSCTL_HANDLER_ARGS)
{

	return (dq_faultinj_hookwait(req, &dq_faultinj_sap_mtx,
	    &dq_faultinj_sap_stopped, &dq_faultinj_sap_stopped, false,
	    "dqsapw"));
}
SYSCTL_PROC(_debug_dq, OID_AUTO, stop_all_proc_wait,
    CTLTYPE_OPAQUE | CTLFLAG_WR | CTLFLAG_MPSAFE, NULL, 0,
    dq_faultinj_sap_wait_sysctl, "S",
    "Test kernel only: sleep until the stop_all_proc in effect has "
    "completed (count 1)");

static int
dq_faultinj_sap_release_sysctl(SYSCTL_HANDLER_ARGS)
{
	int error, val;

	val = 0;
	error = sysctl_handle_int(oidp, &val, 0, req);
	if (error != 0 || req->newptr == NULL)
		return (error);
	mtx_lock(&dq_faultinj_sap_mtx);
	if (!dq_faultinj_sap_busy) {
		mtx_unlock(&dq_faultinj_sap_mtx);
		return (ESRCH);
	}
	dq_faultinj_sap_go = true;
	wakeup(&dq_faultinj_sap_go);
	mtx_unlock(&dq_faultinj_sap_mtx);
	return (0);
}
SYSCTL_PROC(_debug_dq, OID_AUTO, stop_all_proc_release,
    CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_MPSAFE, NULL, 0,
    dq_faultinj_sap_release_sysctl, "I",
    "Test kernel only: end the debug.dq.stop_all_proc stop in effect "
    "(from its write until its resume; ESRCH: none)");
