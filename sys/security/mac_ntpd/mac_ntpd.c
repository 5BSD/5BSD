/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2018 Ian Lepore <ian@FreeBSD.org>
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */

#include <sys/param.h>
#include <sys/kernel.h>
#include <sys/lock.h>
#include <sys/module.h>
#include <sys/mutex.h>
#include <sys/priv.h>
#include <sys/sysctl.h>
#include <sys/ucred.h>

#include <dev/mac_capability/mac_capability.h>
#include <security/mac/mac_policy.h>

static SYSCTL_NODE(_security_mac, OID_AUTO, ntpd,
    CTLFLAG_RW | CTLFLAG_MPSAFE, 0,
    "mac_ntpd policy controls");

static int ntpd_enabled = 1;
static int ntpd_uid = 123;
static u_int ntpd_active;
/*
 * Makes a change of the settings above and its publication one transaction.
 * Taken before the System service's claim lock.  ntpd_priv_grant() reads the
 * settings without it.
 */
static struct mtx ntpd_lock;
MTX_SYSINIT(mac_ntpd_lock, &ntpd_lock, "mac_ntpd", MTX_DEF);

/*
 * 5BSD: the capability plane's clock gate (SYS_GATE_SETTIME, claimed by
 * BSDTime) refuses every ambient caller of the clock syscalls.  Publish the
 * ntpd uid to it while this policy is active and enabled, so the user this
 * policy authorises can still step and slew the clock.  The gate checks the
 * same three privileges granted below and never accepts uid 0.
 */
static void
ntpd_publish(void)
{

	mtx_assert(&ntpd_lock, MA_OWNED);
	mac_capability_clock_delegate(ntpd_active && ntpd_enabled ?
	    ntpd_uid : -1);
}

static int
ntpd_sysctl_int(SYSCTL_HANDLER_ARGS)
{
	u_int old;
	int error, value;

	value = *(int *)arg1;
	error = sysctl_handle_int(oidp, &value, 0, req);
	if (error != 0 || req->newptr == NULL)
		return (error);
	/*
	 * A loader tunable reaches this handler when the sysctl registers,
	 * before the lock exists and before mpo_init; mpo_init publishes the
	 * value then.  During a late load a write can also arrive here just
	 * before mpo_init runs and store its value after it.  Such a write
	 * counts as made before the load, so it is not judged against the
	 * claim, but it must not undo a write made since, and it has to publish
	 * the value itself.  The fence pairs with the one in ntpd_init():
	 * either mpo_init sees the value, or this thread sees the policy active.
	 */
	for (;;) {
		old = atomic_load_acq_int(arg1);
		if (atomic_load_acq_int(&ntpd_active) != 0)
			break;
		if (atomic_cmpset_int(arg1, old, value) == 0)
			continue;
		atomic_thread_fence_seq_cst();
		if (atomic_load_acq_int(&ntpd_active) != 0) {
			mtx_lock(&ntpd_lock);
			ntpd_publish();
			mtx_unlock(&ntpd_lock);
		}
		return (0);
	}
	/*
	 * Once active, while the capability plane's clock claim is held, the
	 * delegate may only narrow: the uid is fixed and the policy may be
	 * disabled but not re-enabled.  Concurrent writes are serialized, so
	 * each is judged against the value it replaces.  The check is not
	 * atomic with the claim: a write that races BSDTime's claim takes
	 * effect as though it came just before it, which is allowed then.
	 */
	mtx_lock(&ntpd_lock);
	if (mac_capability_clock_claimed() && value != *(int *)arg1 &&
	    (arg1 == &ntpd_uid || value != 0)) {
		mtx_unlock(&ntpd_lock);
		return (EPERM);
	}
	*(int *)arg1 = value;
	ntpd_publish();
	mtx_unlock(&ntpd_lock);
	return (0);
}

SYSCTL_PROC(_security_mac_ntpd, OID_AUTO, enabled,
    CTLTYPE_INT | CTLFLAG_RWTUN | CTLFLAG_MPSAFE, &ntpd_enabled, 0,
    ntpd_sysctl_int, "I", "Enable mac_ntpd policy");

SYSCTL_PROC(_security_mac_ntpd, OID_AUTO, uid,
    CTLTYPE_INT | CTLFLAG_RWTUN | CTLFLAG_MPSAFE, &ntpd_uid, 0,
    ntpd_sysctl_int, "I", "User id for ntpd user");

static int
ntpd_priv_grant(struct ucred *cred, int priv)
{

	if (ntpd_enabled && cred->cr_uid == ntpd_uid) {
		switch (priv) {
		case PRIV_ADJTIME:
		case PRIV_CLOCK_SETTIME:
		case PRIV_NTP_ADJTIME:
		case PRIV_NETINET_RESERVEDPORT:
		case PRIV_NETINET_REUSEPORT:
			return (0);
		default:
			break;
		}
	}
	return (EPERM);
}

static void
ntpd_init(struct mac_policy_conf *mpc __unused)
{

	mtx_lock(&ntpd_lock);
	atomic_store_rel_int(&ntpd_active, 1);
	/* See ntpd_sysctl_int(): a write that found the policy inactive. */
	atomic_thread_fence_seq_cst();
	ntpd_publish();
	mtx_unlock(&ntpd_lock);
}

static void
ntpd_destroy(struct mac_policy_conf *mpc __unused)
{

	mtx_lock(&ntpd_lock);
	atomic_store_rel_int(&ntpd_active, 0);
	ntpd_publish();
	mtx_unlock(&ntpd_lock);
}

static struct mac_policy_ops ntpd_ops =
{
	.mpo_init = ntpd_init,
	.mpo_destroy = ntpd_destroy,
	.mpo_priv_grant = ntpd_priv_grant,
};

MAC_POLICY_SET(&ntpd_ops, mac_ntpd, "MAC/ntpd",
    MPC_LOADTIME_FLAG_UNLOADOK, NULL);
/* Lets the loader see that a kernel with "options MAC_NTPD" provides it. */
MODULE_VERSION(mac_ntpd, 1);
/*
 * The clock delegate lives in mac_capability, a mandatory part of the 5BSD
 * kernel (sys/conf/files "standard"); a kernel without it refuses the load by
 * name instead of failing on an unresolved symbol.
 */
MODULE_DEPEND(mac_ntpd, mac_capability, 1, 1, 1);
