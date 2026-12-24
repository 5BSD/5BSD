/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * Test issuers (options MAC_CAPABILITY_TEST_PERMISSIVE): the tunable, the
 * reporting sysctls and the test-only controls.  The state machine itself
 * is in mac_capability_authority.c, which owns struct authority_issuer.
 *
 * A kernel built with the option is a test kernel and must never be
 * published: it is a live row of the test-kernel option ledger,
 * sys/conf/test-options, whose marker (below) and symbol prefix
 * (mac_capability_test_issuer_) release/scripts/check-test-kernel.sh
 * refuses.  Do not rename either without changing the ledger in the same
 * change.  GENERIC-TEST is the one configuration allowed to carry it.
 *
 * The tunable kern.mac_capability.test_issuer is read once, at boot; only
 * the value 1 turns test issuers on.  It cannot be changed afterwards, by
 * anyone.
 */

#include "opt_mac_capability.h"

#ifdef KLD_MODULE
#error "options MAC_CAPABILITY_TEST_PERMISSIVE is for the kernel, not for a module"
#endif
#ifndef MAC_CAPABILITY_TEST_PERMISSIVE
#error "mac_capability_testissuer.c is built only with options MAC_CAPABILITY_TEST_PERMISSIVE"
#endif

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/capsicum.h>
#include <sys/dqres.h>
#include <sys/errno.h>
#include <sys/event.h>
#include <sys/eventhandler.h>
#include <sys/fcntl.h>
#include <sys/file.h>
#include <sys/filedesc.h>
#include <sys/jail.h>
#include <sys/kernel.h>
#include <sys/ktrace.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mutex.h>
#include <sys/proc.h>
#include <sys/refcount.h>
#include <sys/sx.h>
#include <sys/sysctl.h>
#include <sys/taskqueue.h>

#include <machine/atomic.h>

#include "mac_capability_internal.h"

/*
 * The publication check searches kernels and modules for this string (its
 * row of sys/conf/test-options).
 */
static const char mac_capability_test_issuer_marker[] __used =
    "@(#)5BSD MAC_CAPABILITY_TEST_PERMISSIVE test kernel: not for publication";

SYSCTL_DECL(_kern_mac_capability);

int mac_capability_test_issuer_enabled;
SYSCTL_INT(_kern_mac_capability, OID_AUTO, test_issuer,
    CTLFLAG_RDTUN | CTLFLAG_NOFETCH, &mac_capability_test_issuer_enabled, 0,
    "Test kernel only: a root process other than PID 1 may create an "
    "authority issuer until PID 1 anchors the boot");

SYSCTL_ULONG(_kern_mac_capability, OID_AUTO, test_issuers, CTLFLAG_RD,
    __DEVOLATILE(u_long *, &mac_capability_test_issuer_created), 0,
    "Test kernel only: test issuers created");

SYSCTL_UINT(_kern_mac_capability, OID_AUTO, test_issuers_live, CTLFLAG_RD,
    __DEVOLATILE(u_int *, &mac_capability_test_issuer_live), 0,
    "Test kernel only: test issuers not yet freed");

static int
mac_capability_test_issuer_state_sysctl(SYSCTL_HANDLER_ARGS)
{
	static const char *const names[] = {
		[MAC_CAPABILITY_TEST_ISSUER_NONE] = "none",
		[MAC_CAPABILITY_TEST_ISSUER_TEST] = "test",
		[MAC_CAPABILITY_TEST_ISSUER_ANCHORED] = "anchored",
	};
	const char *name;
	u_int state;

	state = mac_capability_test_issuer_state();
	name = state < nitems(names) ? names[state] : "unknown";
	return (sysctl_handle_string(oidp, __DECONST(char *, name), 0, req));
}
SYSCTL_PROC(_kern_mac_capability, OID_AUTO, test_issuer_state,
    CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_MPSAFE, NULL, 0,
    mac_capability_test_issuer_state_sysctl, "A",
    "Test kernel only: none, test (a test issuer was created) or anchored "
    "(PID 1 attempted its issuer)");

/*
 * Test-only controls.  Neither is a tunable, and neither is writable from a
 * jail.  Both can only restrict: one anchors as PID 1's attempt would, the
 * other makes PID 1's next attempt fail after it has anchored.
 */
static SYSCTL_NODE(_debug, OID_AUTO, mac_capability,
    CTLFLAG_RW | CTLFLAG_MPSAFE, 0,
    "Test kernel only: mac_capability test controls");

static int
mac_capability_test_issuer_anchor_sysctl(SYSCTL_HANDLER_ARGS)
{
	int error, value;

	value = 0;
	error = sysctl_handle_int(oidp, &value, 0, req);
	if (error != 0 || req->newptr == NULL)
		return (error);
	if (value != 1)
		return (EINVAL);
	mac_capability_test_issuer_anchor();
	return (0);
}
SYSCTL_PROC(_debug_mac_capability, OID_AUTO, test_issuer_anchor,
    CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_MPSAFE, NULL, 0,
    mac_capability_test_issuer_anchor_sysctl, "I",
    "Test kernel only: write 1 to anchor the boot as PID 1's attempt does");

static int
mac_capability_test_issuer_wait_live_sysctl(SYSCTL_HANDLER_ARGS)
{
	u_int value;
	int error;

	value = 0;
	error = sysctl_handle_int(oidp, &value, 0, req);
	if (error != 0 || req->newptr == NULL)
		return (error);
	return (mac_capability_test_issuer_wait_live(value));
}
SYSCTL_PROC(_debug_mac_capability, OID_AUTO, test_issuers_wait_live,
    CTLTYPE_UINT | CTLFLAG_WR | CTLFLAG_MPSAFE, NULL, 0,
    mac_capability_test_issuer_wait_live_sysctl, "IU",
    "Test kernel only: write N to wait until at most N test issuers are "
    "live (no timeout; EINTR ends it, SA_RESTART resumes it)");

/*
 * Write one SYS_GATE_* bit: the write returns the errno that gate's hook
 * (sys_check_gate()) gives the writer's credential, and nothing else
 * happens.  CTLFLAG_ANYBODY, so a writer without privilege (capprotect
 * CP_SF_NOPRIVS) reaches the gate decision instead of failing the sysctl
 * write check (global-privileges GP2 pin GP2-8).
 */
static int
mac_capability_test_issuer_gate_check_sysctl(SYSCTL_HANDLER_ARGS)
{
	u_int gate;
	int error;

	gate = 0;
	error = sysctl_handle_int(oidp, &gate, 0, req);
	if (error != 0 || req->newptr == NULL)
		return (error);
	return (mac_capability_test_issuer_gate_check(req->td->td_ucred, gate));
}
SYSCTL_PROC(_debug_mac_capability, OID_AUTO, test_gate_check,
    CTLTYPE_UINT | CTLFLAG_WR | CTLFLAG_ANYBODY | CTLFLAG_MPSAFE, NULL, 0,
    mac_capability_test_issuer_gate_check_sysctl, "IU",
    "Test kernel only: write a system gate bit to get its hook's decision "
    "for the writer's credential");

/*
 * A barrier for a single read of test_issuers_live.  First the reaper frees
 * the messages already handed to it, whose descriptors may hold the last
 * reference to a test issuer or to one of its authorities.  Then every task
 * already queued on taskqueue_thread runs: there a test issuer whose last
 * reference dropped is freed (issuer_drop), as are descriptors carried by
 * unix sockets in flight (unp_defer).  A count read after it is not one
 * that a free queued before the write was about to lower; a free that one
 * of these tasks queues in turn is not waited for, and nothing is that may
 * never happen.
 */
static int
mac_capability_test_issuer_settle_sysctl(SYSCTL_HANDLER_ARGS)
{
	int error, value;

	value = 0;
	error = sysctl_handle_int(oidp, &value, 0, req);
	if (error != 0 || req->newptr == NULL)
		return (error);
	if (value != 1)
		return (EINVAL);
	mac_capability_reap_drain();
	taskqueue_drain_all(taskqueue_thread);
	return (0);
}
SYSCTL_PROC(_debug_mac_capability, OID_AUTO, test_issuers_settle,
    CTLTYPE_INT | CTLFLAG_WR | CTLFLAG_MPSAFE, NULL, 0,
    mac_capability_test_issuer_settle_sysctl, "I",
    "Test kernel only: write 1 to run the frees already queued, before "
    "reading test_issuers_live");

volatile u_int mac_capability_test_issuer_fail_init;

static int
mac_capability_test_issuer_fail_init_sysctl(SYSCTL_HANDLER_ARGS)
{
	int error, value;

	value = atomic_load_int(&mac_capability_test_issuer_fail_init);
	error = sysctl_handle_int(oidp, &value, 0, req);
	if (error != 0 || req->newptr == NULL)
		return (error);
	switch (value) {
	case 0:
	case ENOSPC:
	case ENFILE:
	case EMFILE:
		atomic_store_int(&mac_capability_test_issuer_fail_init, value);
		/* Clearing also restores the one-shot, no-skip default. */
		if (value == 0) {
			atomic_store_int(&mac_capability_test_issuer_fail_count,
			    1);
			atomic_store_int(&mac_capability_test_issuer_fail_skip,
			    0);
		}
		return (0);
	default:
		return (EINVAL);
	}
}
SYSCTL_PROC(_debug_mac_capability, OID_AUTO, test_issuer_fail_init,
    CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_MPSAFE, NULL, 0,
    mac_capability_test_issuer_fail_init_sysctl, "I",
    "Test kernel only: the errno (ENOSPC, ENFILE, EMFILE, or 0) PID 1's next "
    "issuer creations fail with, test_issuer_fail_init_count times, after it "
    "anchors");

/*
 * How many consecutive PID 1 creates fail_init fails: 1 (the default) is one
 * transient failure, a larger count an outage that outlasts Capsule's wait.
 */
volatile u_int mac_capability_test_issuer_fail_count = 1;

static int
mac_capability_test_issuer_fail_count_sysctl(SYSCTL_HANDLER_ARGS)
{
	int error, value;

	value = atomic_load_int(&mac_capability_test_issuer_fail_count);
	error = sysctl_handle_int(oidp, &value, 0, req);
	if (error != 0 || req->newptr == NULL)
		return (error);
	if (value < 0)
		return (EINVAL);
	atomic_store_int(&mac_capability_test_issuer_fail_count, value);
	return (0);
}
SYSCTL_PROC(_debug_mac_capability, OID_AUTO, test_issuer_fail_init_count,
    CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_MPSAFE, NULL, 0,
    mac_capability_test_issuer_fail_count_sysctl, "I",
    "Test kernel only: how many of PID 1's issuer creations in a row "
    "test_issuer_fail_init fails (default 1; 0: until it is cleared)");

/*
 * How many of PID 1's creates succeed before fail_init applies: 1 fails the
 * issuer Capsule creates in advance for the next start, not the first one.
 */
volatile u_int mac_capability_test_issuer_fail_skip;

static int
mac_capability_test_issuer_fail_skip_sysctl(SYSCTL_HANDLER_ARGS)
{
	int error, value;

	value = atomic_load_int(&mac_capability_test_issuer_fail_skip);
	error = sysctl_handle_int(oidp, &value, 0, req);
	if (error != 0 || req->newptr == NULL)
		return (error);
	if (value < 0)
		return (EINVAL);
	atomic_store_int(&mac_capability_test_issuer_fail_skip, value);
	return (0);
}
SYSCTL_PROC(_debug_mac_capability, OID_AUTO, test_issuer_fail_init_skip,
    CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_MPSAFE, NULL, 0,
    mac_capability_test_issuer_fail_skip_sysctl, "I",
    "Test kernel only: how many of PID 1's issuer creations succeed before "
    "test_issuer_fail_init applies (default 0)");

/*
 * The errno PID 1's issuer create fails with now, or 0: let
 * test_issuer_fail_init_skip creates succeed, then fail
 * test_issuer_fail_init_count in a row (0: until fail_init is cleared), then
 * clear the fault.  Each counter is consumed with a compare-and-set, so
 * concurrent creates (and sysctl writes) each take one step.
 */
int
mac_capability_test_issuer_fail_take(void)
{
	u_int count, error, skip;

	error = atomic_load_int(&mac_capability_test_issuer_fail_init);
	if (error == 0)
		return (0);
	skip = atomic_load_int(&mac_capability_test_issuer_fail_skip);
	while (skip > 0) {
		if (atomic_fcmpset_int(&mac_capability_test_issuer_fail_skip,
		    &skip, skip - 1))
			return (0);
	}
	count = atomic_load_int(&mac_capability_test_issuer_fail_count);
	while (count > 0) {
		if (!atomic_fcmpset_int(&mac_capability_test_issuer_fail_count,
		    &count, count - 1))
			continue;
		/*
		 * The last failure clears the fault and restores the one-shot
		 * default.  The count is restored even when the clear loses to
		 * a concurrent write of fail_init, so a fault armed in that
		 * window is one-shot rather than "until cleared"; a count
		 * written in the same window is overwritten.  Test kernels only.
		 */
		if (count == 1) {
			(void)atomic_cmpset_int(
			    &mac_capability_test_issuer_fail_init, error, 0);
			atomic_store_int(&mac_capability_test_issuer_fail_count,
			    1);
		}
		break;
	}
	return ((int)error);
}

/*
 * Base exclusion (cap_process(2) BASE EXCLUSION) is anchored at PID 1: only
 * PID 1's fork chain can become excluded.  A Kyua test cannot run there, so
 * on a test kernel with test issuers on, a root process may mark itself
 * excluded, standing in for PID 1, and then exercise the chain rule with a
 * test issuer's Core token (tests/sys/mac_capability/cap_exclusion_test).
 * Refused when the caller is traced, ktraced, has no_new_privs, is attached
 * to a Capability Broker, jailed or in capability mode, as an exec would
 * refuse them.
 */
static int
mac_capability_test_issuer_exclude_self_sysctl(SYSCTL_HANDLER_ARGS)
{
	struct thread *td = curthread;
	struct proc *p = td->td_proc;
	int error, value;

	PROC_LOCK(p);
	value = P_CAP_EXCLUDED(p) ? 1 : 0;
	PROC_UNLOCK(p);
	error = sysctl_handle_int(oidp, &value, 0, req);
	if (error != 0 || req->newptr == NULL)
		return (error);
	if (value != 1)
		return (EINVAL);
	if (mac_capability_test_issuer_enabled != 1 || jailed(td->td_ucred) ||
	    IN_CAPABILITY_MODE(td))
		return (EPERM);
	PROC_LOCK(p);
	if ((p->p_flag & P_TRACED) != 0 ||
	    (p->p_traceflag & KTRFAC_MASK) != 0 ||
	    (p->p_flag2 & P2_NO_NEW_PRIVS) != 0 ||
	    dqres_cred_change_refused(p))
		error = EPERM;
	else
		p->p_flag2 |= P2_CAP_EXCLUDED;
	PROC_UNLOCK(p);
	return (error);
}
SYSCTL_PROC(_debug_mac_capability, OID_AUTO, test_issuer_exclude_self,
    CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_MPSAFE, NULL, 0,
    mac_capability_test_issuer_exclude_self_sysctl, "I",
    "Test kernel only: write 1 to mark the calling process excluded from "
    "OES and Capability Brokers, as PID 1 is (needs test issuers on)");

/*
 * OES test fail point: while set to a pid, every event OES records with
 * that process as its subject is filled as if the subject's process lock
 * were contended (oes_pending_init()'s unlocked fallback).  0 turns it off.
 * Lets a test prove that the reader rule (oes(4), "A client's own
 * processes") does not depend on that lock.
 */
volatile u_int mac_capability_test_issuer_oes_trylock_fail;

static int
mac_capability_test_issuer_oes_trylock_fail_sysctl(SYSCTL_HANDLER_ARGS)
{
	int error, value;

	value = atomic_load_int(&mac_capability_test_issuer_oes_trylock_fail);
	error = sysctl_handle_int(oidp, &value, 0, req);
	if (error != 0 || req->newptr == NULL)
		return (error);
	if (value < 0)
		return (EINVAL);
	atomic_store_int(&mac_capability_test_issuer_oes_trylock_fail, value);
	return (0);
}
SYSCTL_PROC(_debug_mac_capability, OID_AUTO, test_issuer_oes_trylock_fail,
    CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_MPSAFE, NULL, 0,
    mac_capability_test_issuer_oes_trylock_fail_sysctl, "I",
    "Test kernel only: a pid whose OES event records are filled as if its "
    "process lock were contended (0: off)");

/*
 * OES test fail point: while set to a pid, no event record can be allocated
 * for that process as the subject (oes_pending_alloc() fails as it does when
 * its M_NOWAIT allocation finds no memory).  0 turns it off.
 */
volatile u_int mac_capability_test_issuer_oes_alloc_fail;

static int
mac_capability_test_issuer_oes_alloc_fail_sysctl(SYSCTL_HANDLER_ARGS)
{
	int error, value;

	value = atomic_load_int(&mac_capability_test_issuer_oes_alloc_fail);
	error = sysctl_handle_int(oidp, &value, 0, req);
	if (error != 0 || req->newptr == NULL)
		return (error);
	if (value < 0)
		return (EINVAL);
	atomic_store_int(&mac_capability_test_issuer_oes_alloc_fail, value);
	return (0);
}
SYSCTL_PROC(_debug_mac_capability, OID_AUTO, test_issuer_oes_alloc_fail,
    CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_MPSAFE, NULL, 0,
    mac_capability_test_issuer_oes_alloc_fail_sysctl, "I",
    "Test kernel only: a pid for which no OES event record can be "
    "allocated (0: off)");

/*
 * Hold point for OES deferred delivery (oes_mac.c oes_defer_task_fn()).
 * Writes:
 *  1  arm a hold: the deferred task's next round parks before it takes an
 *     event off the queue, so every event queued from then on stays queued;
 *  2  arm a stall: the same.  (Before review R1 a reader-set join waited
 *     for the task and released a hold, never a stall; no join waits now,
 *     so the two differ only on such a kernel, which the R1 pin is run
 *     against.)
 *  3  wait (interruptibly) until the task is parked;
 *  0  release.
 * Read: 0 off, 1 armed, 2 parked.
 */
static struct mtx mac_capability_test_issuer_oes_defer_mtx;
MTX_SYSINIT(mac_capability_test_issuer_oes_defer,
    &mac_capability_test_issuer_oes_defer_mtx, "oes defer hold", MTX_DEF);
static int mac_capability_test_issuer_oes_defer_state;
static int mac_capability_test_issuer_oes_defer_parked;	/* wait channel */

void
mac_capability_test_issuer_oes_defer_park(void)
{

	if (atomic_load_int(&mac_capability_test_issuer_oes_defer_state) == 0)
		return;
	mtx_lock(&mac_capability_test_issuer_oes_defer_mtx);
	while (mac_capability_test_issuer_oes_defer_state != 0) {
		mac_capability_test_issuer_oes_defer_state = 2;
		wakeup(&mac_capability_test_issuer_oes_defer_parked);
		mtx_sleep(&mac_capability_test_issuer_oes_defer_state,
		    &mac_capability_test_issuer_oes_defer_mtx, 0, "oesdhold", 0);
	}
	mtx_unlock(&mac_capability_test_issuer_oes_defer_mtx);
}

static void
mac_capability_test_issuer_oes_defer_release_locked(void)
{

	mtx_assert(&mac_capability_test_issuer_oes_defer_mtx, MA_OWNED);
	mac_capability_test_issuer_oes_defer_state = 0;
	wakeup(&mac_capability_test_issuer_oes_defer_state);
	wakeup(&mac_capability_test_issuer_oes_defer_parked);
}

static int
mac_capability_test_issuer_oes_defer_hold_sysctl(SYSCTL_HANDLER_ARGS)
{
	int error, value;

	value = atomic_load_int(&mac_capability_test_issuer_oes_defer_state);
	error = sysctl_handle_int(oidp, &value, 0, req);
	if (error != 0 || req->newptr == NULL)
		return (error);
	mtx_lock(&mac_capability_test_issuer_oes_defer_mtx);
	switch (value) {
	case 0:
		mac_capability_test_issuer_oes_defer_release_locked();
		break;
	case 1:
	case 2:
		if (mac_capability_test_issuer_oes_defer_state == 0)
			mac_capability_test_issuer_oes_defer_state = 1;
		else
			error = EBUSY;
		break;
	case 3:
		while (error == 0 &&
		    mac_capability_test_issuer_oes_defer_state == 1)
			error = mtx_sleep(
			    &mac_capability_test_issuer_oes_defer_parked,
			    &mac_capability_test_issuer_oes_defer_mtx, PCATCH,
			    "oesdwait", 0);
		if (error == 0 &&
		    mac_capability_test_issuer_oes_defer_state != 2)
			error = ENOENT;		/* released, or never armed */
		break;
	default:
		error = EINVAL;
	}
	mtx_unlock(&mac_capability_test_issuer_oes_defer_mtx);
	return (error);
}
SYSCTL_PROC(_debug_mac_capability, OID_AUTO, test_issuer_oes_defer_hold,
    CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_MPSAFE, NULL, 0,
    mac_capability_test_issuer_oes_defer_hold_sysctl, "I",
    "Test kernel only: 1 holds OES deferred delivery before its next event "
    "(2: the same on this kernel), 3 waits until parked, 0 releases "
    "(read: 0 off, 1 armed, 2 parked)");

/*
 * Hold point for an OES client's first use of the decision cache (oes_mac.c
 * oes_gate_client_update()).  Write 1 to arm: the next update that makes a
 * client's cache use count parks after it has taken sc_gate_sx, before it
 * publishes the hooks that drop cached decisions.  Write 2 to wait until
 * such an update has parked.  Write 0 to release it.  A cache adder that
 * waits for the gate (oes_cache.c oes_cache_add()) releases a parked update
 * itself, so a test can tell an adder that waits from one that returns
 * while the hooks are not yet live.  Read: 0 off, 1 armed, 2 parked.
 *
 * The parked thread holds sc_gate_sx, which every subscribe, cache add and
 * close of OES needs, so the hold must not outlive the test that set it:
 * the park sleeps interruptibly and releases the hold if a signal (or the
 * exit of its process) ends the sleep, and the exit of the process that
 * armed the hold releases it as well, whether or not anything parked.
 */
static struct mtx mac_capability_test_issuer_oes_gate_mtx;
MTX_SYSINIT(mac_capability_test_issuer_oes_gate,
    &mac_capability_test_issuer_oes_gate_mtx, "oes gate hold", MTX_DEF);
static int mac_capability_test_issuer_oes_gate_state;
static pid_t mac_capability_test_issuer_oes_gate_owner;	/* gate_mtx */

/* gate_mtx held: back to off, and wake the parked update and any waiter. */
static void
mac_capability_test_issuer_oes_gate_off(void)
{

	mtx_assert(&mac_capability_test_issuer_oes_gate_mtx, MA_OWNED);
	atomic_store_int(&mac_capability_test_issuer_oes_gate_state, 0);
	mac_capability_test_issuer_oes_gate_owner = 0;
	wakeup(&mac_capability_test_issuer_oes_gate_state);
}

void
mac_capability_test_issuer_oes_gate_park(void)
{
	int error;

	if (atomic_load_int(&mac_capability_test_issuer_oes_gate_state) == 0)
		return;
	mtx_lock(&mac_capability_test_issuer_oes_gate_mtx);
	if (mac_capability_test_issuer_oes_gate_state == 1) {
		atomic_store_int(&mac_capability_test_issuer_oes_gate_state, 2);
		wakeup(&mac_capability_test_issuer_oes_gate_state);
		error = 0;
		while (error == 0 &&
		    mac_capability_test_issuer_oes_gate_state == 2)
			error = mtx_sleep(
			    &mac_capability_test_issuer_oes_gate_state,
			    &mac_capability_test_issuer_oes_gate_mtx, PCATCH,
			    "oesghold", 0);
		/* Interrupted: release this hold, not one armed since. */
		if (error != 0 &&
		    mac_capability_test_issuer_oes_gate_state == 2)
			mac_capability_test_issuer_oes_gate_off();
	}
	mtx_unlock(&mac_capability_test_issuer_oes_gate_mtx);
}

/* Release a parked update; an armed hold nothing has reached stays armed. */
void
mac_capability_test_issuer_oes_gate_release(void)
{

	if (atomic_load_int(&mac_capability_test_issuer_oes_gate_state) != 2)
		return;
	mtx_lock(&mac_capability_test_issuer_oes_gate_mtx);
	if (mac_capability_test_issuer_oes_gate_state == 2)
		mac_capability_test_issuer_oes_gate_off();
	mtx_unlock(&mac_capability_test_issuer_oes_gate_mtx);
}

static void
mac_capability_test_issuer_oes_gate_exit(void *arg __unused, struct proc *p)
{

	if (atomic_load_int(&mac_capability_test_issuer_oes_gate_state) == 0)
		return;
	mtx_lock(&mac_capability_test_issuer_oes_gate_mtx);
	if (mac_capability_test_issuer_oes_gate_state != 0 &&
	    mac_capability_test_issuer_oes_gate_owner == p->p_pid)
		mac_capability_test_issuer_oes_gate_off();
	mtx_unlock(&mac_capability_test_issuer_oes_gate_mtx);
}

static void
mac_capability_test_issuer_oes_gate_init(void *arg __unused)
{

	EVENTHANDLER_REGISTER(process_exit,
	    mac_capability_test_issuer_oes_gate_exit, NULL,
	    EVENTHANDLER_PRI_ANY);
}
SYSINIT(mac_capability_test_issuer_oes_gate, SI_SUB_DRIVERS, SI_ORDER_ANY,
    mac_capability_test_issuer_oes_gate_init, NULL);

static int
mac_capability_test_issuer_oes_gate_hold_sysctl(SYSCTL_HANDLER_ARGS)
{
	int error, value;

	value = atomic_load_int(&mac_capability_test_issuer_oes_gate_state);
	error = sysctl_handle_int(oidp, &value, 0, req);
	if (error != 0 || req->newptr == NULL)
		return (error);
	error = 0;
	mtx_lock(&mac_capability_test_issuer_oes_gate_mtx);
	switch (value) {
	case 0:
		mac_capability_test_issuer_oes_gate_off();
		break;
	case 1:
		if (mac_capability_test_issuer_oes_gate_state == 0) {
			atomic_store_int(
			    &mac_capability_test_issuer_oes_gate_state, 1);
			mac_capability_test_issuer_oes_gate_owner =
			    req->td->td_proc->p_pid;
		} else
			error = EBUSY;
		break;
	case 2:
		/* Until an update parks, or the hold is released (0). */
		while (error == 0 &&
		    mac_capability_test_issuer_oes_gate_state == 1)
			error = mtx_sleep(
			    &mac_capability_test_issuer_oes_gate_state,
			    &mac_capability_test_issuer_oes_gate_mtx, PCATCH,
			    "oesgwait", 0);
		if (error == 0 &&
		    mac_capability_test_issuer_oes_gate_state != 2)
			error = ENOENT;
		break;
	default:
		error = EINVAL;
		break;
	}
	mtx_unlock(&mac_capability_test_issuer_oes_gate_mtx);
	return (error);
}
SYSCTL_PROC(_debug_mac_capability, OID_AUTO, test_issuer_oes_gate_hold,
    CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_MPSAFE, NULL, 0,
    mac_capability_test_issuer_oes_gate_hold_sysctl, "I",
    "Test kernel only: 1 parks the next OES cache first-use gate update "
    "before it publishes, 2 waits for it to park, 0 releases it "
    "(read: 0 off, 1 armed, 2 parked)");

/*
 * Hold point for a read of an OES AUTH event (oes_dev.c oes_read()).  Write 1
 * to arm: the next AUTH event a reader takes parks the read after the event
 * is on ec_delivered and EC_LOCK is dropped, before it is copied out: where
 * the copy itself can sleep on a fault.  Write 2 to wait until a read has
 * parked.  Write 0 to release it.  Read: 0 off, 1 armed, 2 parked.
 *
 * The parked read holds no lock.  The hold ends with the process that armed
 * it, and with a signal to the parked thread, as the gate hold above does.
 */
static struct mtx mac_capability_test_issuer_oes_read_mtx;
MTX_SYSINIT(mac_capability_test_issuer_oes_read,
    &mac_capability_test_issuer_oes_read_mtx, "oes read hold", MTX_DEF);
static int mac_capability_test_issuer_oes_read_state;
static pid_t mac_capability_test_issuer_oes_read_owner;	/* read_mtx */

/* read_mtx held: back to off, and wake the parked read and any waiter. */
static void
mac_capability_test_issuer_oes_read_off(void)
{

	mtx_assert(&mac_capability_test_issuer_oes_read_mtx, MA_OWNED);
	atomic_store_int(&mac_capability_test_issuer_oes_read_state, 0);
	mac_capability_test_issuer_oes_read_owner = 0;
	wakeup(&mac_capability_test_issuer_oes_read_state);
}

void
mac_capability_test_issuer_oes_read_park(void)
{
	int error;

	if (atomic_load_int(&mac_capability_test_issuer_oes_read_state) == 0)
		return;
	mtx_lock(&mac_capability_test_issuer_oes_read_mtx);
	if (mac_capability_test_issuer_oes_read_state == 1) {
		atomic_store_int(&mac_capability_test_issuer_oes_read_state, 2);
		wakeup(&mac_capability_test_issuer_oes_read_state);
		error = 0;
		while (error == 0 &&
		    mac_capability_test_issuer_oes_read_state == 2)
			error = mtx_sleep(
			    &mac_capability_test_issuer_oes_read_state,
			    &mac_capability_test_issuer_oes_read_mtx, PCATCH,
			    "oesrhold", 0);
		/* Interrupted: release this hold, not one armed since. */
		if (error != 0 &&
		    mac_capability_test_issuer_oes_read_state == 2)
			mac_capability_test_issuer_oes_read_off();
	}
	mtx_unlock(&mac_capability_test_issuer_oes_read_mtx);
}

static void
mac_capability_test_issuer_oes_read_exit(void *arg __unused, struct proc *p)
{

	if (atomic_load_int(&mac_capability_test_issuer_oes_read_state) == 0)
		return;
	mtx_lock(&mac_capability_test_issuer_oes_read_mtx);
	if (mac_capability_test_issuer_oes_read_state != 0 &&
	    mac_capability_test_issuer_oes_read_owner == p->p_pid)
		mac_capability_test_issuer_oes_read_off();
	mtx_unlock(&mac_capability_test_issuer_oes_read_mtx);
}

static void
mac_capability_test_issuer_oes_read_init(void *arg __unused)
{

	EVENTHANDLER_REGISTER(process_exit,
	    mac_capability_test_issuer_oes_read_exit, NULL,
	    EVENTHANDLER_PRI_ANY);
}
SYSINIT(mac_capability_test_issuer_oes_read, SI_SUB_DRIVERS, SI_ORDER_ANY,
    mac_capability_test_issuer_oes_read_init, NULL);

static int
mac_capability_test_issuer_oes_read_hold_sysctl(SYSCTL_HANDLER_ARGS)
{
	int error, value;

	value = atomic_load_int(&mac_capability_test_issuer_oes_read_state);
	error = sysctl_handle_int(oidp, &value, 0, req);
	if (error != 0 || req->newptr == NULL)
		return (error);
	error = 0;
	mtx_lock(&mac_capability_test_issuer_oes_read_mtx);
	switch (value) {
	case 0:
		mac_capability_test_issuer_oes_read_off();
		break;
	case 1:
		if (mac_capability_test_issuer_oes_read_state == 0) {
			atomic_store_int(
			    &mac_capability_test_issuer_oes_read_state, 1);
			mac_capability_test_issuer_oes_read_owner =
			    req->td->td_proc->p_pid;
		} else
			error = EBUSY;
		break;
	case 2:
		/* Until a read parks, or the hold is released (0). */
		while (error == 0 &&
		    mac_capability_test_issuer_oes_read_state == 1)
			error = mtx_sleep(
			    &mac_capability_test_issuer_oes_read_state,
			    &mac_capability_test_issuer_oes_read_mtx, PCATCH,
			    "oesrwait", 0);
		if (error == 0 &&
		    mac_capability_test_issuer_oes_read_state != 2)
			error = ENOENT;
		break;
	default:
		error = EINVAL;
		break;
	}
	mtx_unlock(&mac_capability_test_issuer_oes_read_mtx);
	return (error);
}
SYSCTL_PROC(_debug_mac_capability, OID_AUTO, test_issuer_oes_read_hold,
    CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_MPSAFE, NULL, 0,
    mac_capability_test_issuer_oes_read_hold_sysctl, "I",
    "Test kernel only: 1 parks the next read of an OES AUTH event before it "
    "copies the event out, 2 waits for it to park, 0 releases it "
    "(read: 0 off, 1 armed, 2 parked)");

/*
 * Handler park.  A forward of a message sent by the process that armed the
 * park, whose payload length equals debug.mac_capability.test_park_len,
 * stops in mac_capability_forward(),
 * before it copies the message, with the forwarding handler's references
 * held (the channel handler holds the peer), until
 * debug.mac_capability.test_park_release is written.  Arming is consumed by
 * the forward that parks.  Writing debug.mac_capability.test_park_wait
 * sleeps until a forward is parked, so a test can act while a handler is
 * provably in flight.  The sleeps are msleep()/wakeup() on one mutex: the
 * sleep needs it, and only these controls and an armed forward take it.
 */
static struct mtx mac_capability_test_issuer_park_mtx;
MTX_SYSINIT(mac_capability_test_issuer_park,
    &mac_capability_test_issuer_park_mtx, "mac_capability test park", MTX_DEF);
static u_int mac_capability_test_issuer_park_len;	/* (park_mtx), 0: off */
static pid_t mac_capability_test_issuer_park_pid;	/* (park_mtx) */
static bool mac_capability_test_issuer_parked;		/* (park_mtx) */

/* pid: the sender of the message being forwarded. */
void
mac_capability_test_issuer_park(pid_t pid, size_t len)
{

	if (atomic_load_int(&mac_capability_test_issuer_park_len) == 0)
		return;
	mtx_lock(&mac_capability_test_issuer_park_mtx);
	if (mac_capability_test_issuer_park_len != len ||
	    mac_capability_test_issuer_park_pid != pid) {
		mtx_unlock(&mac_capability_test_issuer_park_mtx);
		return;
	}
	mac_capability_test_issuer_park_len = 0;
	mac_capability_test_issuer_parked = true;
	wakeup(&mac_capability_test_issuer_parked);
	while (mac_capability_test_issuer_parked)
		mtx_sleep(&mac_capability_test_issuer_parked,
		    &mac_capability_test_issuer_park_mtx, 0, "mcpark", 0);
	mtx_unlock(&mac_capability_test_issuer_park_mtx);
}

static int
mac_capability_test_issuer_park_len_sysctl(SYSCTL_HANDLER_ARGS)
{
	int error, value;

	value = atomic_load_int(&mac_capability_test_issuer_park_len);
	error = sysctl_handle_int(oidp, &value, 0, req);
	if (error != 0 || req->newptr == NULL)
		return (error);
	if (value < 0 || value > MAC_CAPABILITY_MSG_PAYLOAD_SIZE)
		return (EINVAL);
	mtx_lock(&mac_capability_test_issuer_park_mtx);
	mac_capability_test_issuer_park_len = value;
	mac_capability_test_issuer_park_pid = req->td->td_proc->p_pid;
	mtx_unlock(&mac_capability_test_issuer_park_mtx);
	return (0);
}
SYSCTL_PROC(_debug_mac_capability, OID_AUTO, test_park_len,
    CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_MPSAFE, NULL, 0,
    mac_capability_test_issuer_park_len_sysctl, "I",
    "Test kernel only: park the next forward of a message the writing "
    "process sends with this payload length (0: off)");

static int
mac_capability_test_issuer_park_wait_sysctl(SYSCTL_HANDLER_ARGS)
{
	int error, value;

	value = mac_capability_test_issuer_parked;
	error = sysctl_handle_int(oidp, &value, 0, req);
	if (error != 0 || req->newptr == NULL)
		return (error);
	mtx_lock(&mac_capability_test_issuer_park_mtx);
	while (!mac_capability_test_issuer_parked && error == 0)
		error = mtx_sleep(&mac_capability_test_issuer_parked,
		    &mac_capability_test_issuer_park_mtx, PCATCH, "mcparkw", 0);
	mtx_unlock(&mac_capability_test_issuer_park_mtx);
	return (error);
}
SYSCTL_PROC(_debug_mac_capability, OID_AUTO, test_park_wait,
    CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_MPSAFE, NULL, 0,
    mac_capability_test_issuer_park_wait_sysctl, "I",
    "Test kernel only: reads 1 while a forward is parked; a write sleeps "
    "until one is");

static int
mac_capability_test_issuer_park_release_sysctl(SYSCTL_HANDLER_ARGS)
{
	int error, value;

	value = 0;
	error = sysctl_handle_int(oidp, &value, 0, req);
	if (error != 0 || req->newptr == NULL)
		return (error);
	if (value != 1)
		return (EINVAL);
	mtx_lock(&mac_capability_test_issuer_park_mtx);
	if (!mac_capability_test_issuer_parked)
		error = ENOENT;
	mac_capability_test_issuer_parked = false;
	wakeup(&mac_capability_test_issuer_parked);
	mtx_unlock(&mac_capability_test_issuer_park_mtx);
	return (error);
}
SYSCTL_PROC(_debug_mac_capability, OID_AUTO, test_park_release,
    CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_MPSAFE, NULL, 0,
    mac_capability_test_issuer_park_release_sysctl, "I",
    "Test kernel only: write 1 to let the parked forward go on");

/*
 * Fork park (fix/attach-keeps-libdirs, review 1 H1).  The next fork by the
 * process the arming names stops in the process_fork handler
 * (mac_capability_process.c context_fork()), after fork1() copied the
 * child's p_flag2 and tables and before the handler copies the authority
 * state, until released: the window in which a dq(4) attach of the parent
 * makes an unattached child, without P2_NO_NEW_PRIVS, that inherits the
 * stripped state.  One knob, debug.mac_capability.test_issuer_fork_park:
 * write a pid to arm it (EBUSY while armed or parked), -1 to sleep until a
 * fork is parked (ENOENT if the park was disarmed instead), 0 to release
 * the parked fork or disarm.  Reads 0 (off), 1 (armed) or 2 (parked).  The
 * arming process's exit disarms and releases, so a failed test leaves
 * nothing parked.  No lock is held where the fork parks.
 */
static struct mtx mac_capability_test_issuer_fork_mtx;
MTX_SYSINIT(mac_capability_test_issuer_fork,
    &mac_capability_test_issuer_fork_mtx, "mac_capability fork park",
    MTX_DEF);
static int mac_capability_test_issuer_fork_state;	/* 0, 1 armed, 2 */
static pid_t mac_capability_test_issuer_fork_pid;	/* (fork_mtx) */
static pid_t mac_capability_test_issuer_fork_owner;	/* (fork_mtx) */

static void
mac_capability_test_issuer_fork_off(void)
{

	mtx_assert(&mac_capability_test_issuer_fork_mtx, MA_OWNED);
	atomic_store_int(&mac_capability_test_issuer_fork_state, 0);
	mac_capability_test_issuer_fork_pid = 0;
	mac_capability_test_issuer_fork_owner = 0;
	wakeup(&mac_capability_test_issuer_fork_state);
}

void
mac_capability_test_issuer_fork_park(struct proc *parent)
{

	if (atomic_load_int(&mac_capability_test_issuer_fork_state) != 1)
		return;
	WITNESS_WARN(WARN_GIANTOK | WARN_SLEEPOK, NULL,
	    "mac_capability fork park");
	mtx_lock(&mac_capability_test_issuer_fork_mtx);
	if (mac_capability_test_issuer_fork_state != 1 ||
	    mac_capability_test_issuer_fork_pid != parent->p_pid) {
		mtx_unlock(&mac_capability_test_issuer_fork_mtx);
		return;
	}
	atomic_store_int(&mac_capability_test_issuer_fork_state, 2);
	wakeup(&mac_capability_test_issuer_fork_state);
	while (mac_capability_test_issuer_fork_state == 2)
		mtx_sleep(&mac_capability_test_issuer_fork_state,
		    &mac_capability_test_issuer_fork_mtx, 0, "mcfpark", 0);
	mtx_unlock(&mac_capability_test_issuer_fork_mtx);
}

static void
mac_capability_test_issuer_fork_exit(void *arg __unused, struct proc *p)
{

	if (atomic_load_int(&mac_capability_test_issuer_fork_state) == 0)
		return;
	mtx_lock(&mac_capability_test_issuer_fork_mtx);
	if (mac_capability_test_issuer_fork_state != 0 &&
	    mac_capability_test_issuer_fork_owner == p->p_pid)
		mac_capability_test_issuer_fork_off();
	mtx_unlock(&mac_capability_test_issuer_fork_mtx);
}

static void
mac_capability_test_issuer_fork_init(void *arg __unused)
{

	EVENTHANDLER_REGISTER(process_exit,
	    mac_capability_test_issuer_fork_exit, NULL, EVENTHANDLER_PRI_ANY);
}
SYSINIT(mac_capability_test_issuer_fork, SI_SUB_DRIVERS, SI_ORDER_ANY,
    mac_capability_test_issuer_fork_init, NULL);

static int
mac_capability_test_issuer_fork_park_sysctl(SYSCTL_HANDLER_ARGS)
{
	int error, value;

	value = atomic_load_int(&mac_capability_test_issuer_fork_state);
	error = sysctl_handle_int(oidp, &value, 0, req);
	if (error != 0 || req->newptr == NULL)
		return (error);
	error = 0;
	mtx_lock(&mac_capability_test_issuer_fork_mtx);
	if (value > 0) {
		if (mac_capability_test_issuer_fork_state == 0) {
			mac_capability_test_issuer_fork_pid = value;
			mac_capability_test_issuer_fork_owner =
			    req->td->td_proc->p_pid;
			atomic_store_int(&mac_capability_test_issuer_fork_state,
			    1);
		} else
			error = EBUSY;
	} else if (value == 0) {
		mac_capability_test_issuer_fork_off();
	} else if (value == -1) {
		/* Until a fork parks, or the park is disarmed (0). */
		while (error == 0 && mac_capability_test_issuer_fork_state == 1)
			error = mtx_sleep(&mac_capability_test_issuer_fork_state,
			    &mac_capability_test_issuer_fork_mtx, PCATCH,
			    "mcfwait", 0);
		if (error == 0 && mac_capability_test_issuer_fork_state != 2)
			error = ENOENT;
	} else
		error = EINVAL;
	mtx_unlock(&mac_capability_test_issuer_fork_mtx);
	return (error);
}
SYSCTL_PROC(_debug_mac_capability, OID_AUTO, test_issuer_fork_park,
    CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_MPSAFE, NULL, 0,
    mac_capability_test_issuer_fork_park_sysctl, "I",
    "Test kernel only: a pid parks that process's next fork before its "
    "authority state is copied, -1 waits for it to park, 0 releases it "
    "(read: 0 off, 1 armed, 2 parked)");

/*
 * Release park, for the pin that mac_capability_instance_free() waits for
 * a releaser still inside mac_capability_instance_rele().  The thread that
 * armed it stops in its next release that is not the last one, after the
 * reference is dropped and before it reads the instance again.  Two marks
 * end the park and record which came first: the free found the releaser
 * registered and is about to wait for it (drained), or the instance went
 * back to its zone under the parked releaser (freed).  The marks only
 * record; the free-side one compares the pointer and never reads through
 * it.
 */
#define	MC_RELE_IDLE	0
#define	MC_RELE_ARMED	1
#define	MC_RELE_PARKED	2
#define	MC_RELE_DRAINED	3
#define	MC_RELE_FREED	4
static struct mtx mac_capability_test_issuer_rele_mtx;
MTX_SYSINIT(mac_capability_test_issuer_rele,
    &mac_capability_test_issuer_rele_mtx, "mac_capability test rele",
    MTX_DEF);
static u_int mac_capability_test_issuer_rele_state;	/* (rele_mtx) */
static struct thread *mac_capability_test_issuer_rele_td; /* (rele_mtx) */
static const void *mac_capability_test_issuer_rele_obj;	/* (rele_mtx) */

void
mac_capability_test_issuer_rele_park(const void *obj)
{

	if (atomic_load_int(&mac_capability_test_issuer_rele_state) !=
	    MC_RELE_ARMED)
		return;
	mtx_lock(&mac_capability_test_issuer_rele_mtx);
	if (mac_capability_test_issuer_rele_state == MC_RELE_ARMED &&
	    mac_capability_test_issuer_rele_td == curthread) {
		/* The armed thread's release must be one that may sleep. */
		WITNESS_WARN(WARN_GIANTOK | WARN_SLEEPOK,
		    &mac_capability_test_issuer_rele_mtx.lock_object,
		    "mac_capability_test_issuer_rele_park");
		mac_capability_test_issuer_rele_state = MC_RELE_PARKED;
		mac_capability_test_issuer_rele_obj = obj;
		wakeup(&mac_capability_test_issuer_rele_state);
		/*
		 * A signal ends the park and disarms it, so the process can
		 * be killed or exit with a thread parked.
		 */
		while (mac_capability_test_issuer_rele_state == MC_RELE_PARKED)
			if (mtx_sleep(&mac_capability_test_issuer_rele_state,
			    &mac_capability_test_issuer_rele_mtx, PCATCH,
			    "mcrele", 0) != 0 &&
			    mac_capability_test_issuer_rele_state ==
			    MC_RELE_PARKED)
				mac_capability_test_issuer_rele_state =
				    MC_RELE_IDLE;
	}
	mtx_unlock(&mac_capability_test_issuer_rele_mtx);
}

/* freed: obj is back in its zone; otherwise its free waits for releasers. */
void
mac_capability_test_issuer_rele_mark(const void *obj, bool freed)
{

	if (atomic_load_int(&mac_capability_test_issuer_rele_state) !=
	    MC_RELE_PARKED)
		return;
	mtx_lock(&mac_capability_test_issuer_rele_mtx);
	if (mac_capability_test_issuer_rele_state == MC_RELE_PARKED &&
	    mac_capability_test_issuer_rele_obj == obj) {
		mac_capability_test_issuer_rele_state = freed ?
		    MC_RELE_FREED : MC_RELE_DRAINED;
		wakeup(&mac_capability_test_issuer_rele_state);
	}
	mtx_unlock(&mac_capability_test_issuer_rele_mtx);
}

static int
mac_capability_test_issuer_rele_state_sysctl(SYSCTL_HANDLER_ARGS)
{
	int error, value;

	value = atomic_load_int(&mac_capability_test_issuer_rele_state);
	error = sysctl_handle_int(oidp, &value, 0, req);
	if (error != 0 || req->newptr == NULL)
		return (error);
	if (value != MC_RELE_IDLE && value != MC_RELE_ARMED)
		return (EINVAL);
	mtx_lock(&mac_capability_test_issuer_rele_mtx);
	if (value == MC_RELE_ARMED &&
	    mac_capability_test_issuer_rele_state == MC_RELE_PARKED) {
		error = EBUSY;
	} else {
		mac_capability_test_issuer_rele_td = value == MC_RELE_ARMED ?
		    req->td : NULL;
		mac_capability_test_issuer_rele_state = value;
		wakeup(&mac_capability_test_issuer_rele_state);
	}
	mtx_unlock(&mac_capability_test_issuer_rele_mtx);
	return (error);
}
SYSCTL_PROC(_debug_mac_capability, OID_AUTO, test_rele_state,
    CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_MPSAFE, NULL, 0,
    mac_capability_test_issuer_rele_state_sysctl, "I",
    "Test kernel only: the release park (0 idle, 1 armed, 2 parked, "
    "3 the free waited for the parked release, 4 the instance was freed "
    "under it); write 1 to park the writing thread in its next instance "
    "release that is not the last one, 0 to disarm and let it go on");

static int
mac_capability_test_issuer_rele_wait_sysctl(SYSCTL_HANDLER_ARGS)
{
	int error, value;

	value = 0;
	error = sysctl_handle_int(oidp, &value, 0, req);
	if (error != 0 || req->newptr == NULL)
		return (error);
	mtx_lock(&mac_capability_test_issuer_rele_mtx);
	while (mac_capability_test_issuer_rele_state == MC_RELE_ARMED &&
	    error == 0)
		error = mtx_sleep(&mac_capability_test_issuer_rele_state,
		    &mac_capability_test_issuer_rele_mtx, PCATCH, "mcrelew",
		    0);
	if (error == 0 &&
	    mac_capability_test_issuer_rele_state == MC_RELE_IDLE)
		error = ENOENT;
	mtx_unlock(&mac_capability_test_issuer_rele_mtx);
	return (error);
}
SYSCTL_PROC(_debug_mac_capability, OID_AUTO, test_rele_wait,
    CTLTYPE_INT | CTLFLAG_WR | CTLFLAG_MPSAFE, NULL, 0,
    mac_capability_test_issuer_rele_wait_sysctl, "I",
    "Test kernel only: a write sleeps until the armed release has parked "
    "(ENOENT: not armed)");

static void
mac_capability_test_issuer_init(void *arg __unused)
{
	int value;

	value = 0;
	TUNABLE_INT_FETCH("kern.mac_capability.test_issuer", &value);
	mac_capability_test_issuer_enabled = (value == 1);
	printf("mac_capability: TEST KERNEL (MAC_CAPABILITY_TEST_PERMISSIVE): "
	    "kern.mac_capability.test_issuer=%d; not for publication\n",
	    mac_capability_test_issuer_enabled);
}
SYSINIT(mac_capability_test_issuer, SI_SUB_TUNABLES, SI_ORDER_ANY,
    mac_capability_test_issuer_init, NULL);
