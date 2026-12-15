/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * mac_capability — MACF credential label management.
 *
 * A credential's label records the software authority of the process it
 * was made for (cl_auth), so that checks which may not take the process
 * lock can read it.  It holds no identity: the process and image ids are
 * the audit token's (audit_token(3)): p_uniqueid and the credential's
 * cr_imageid, which exec assigns itself.
 *
 * A channel(4) end's label holds its cap_process(2) CAP_AUTH_BIND binding.
 * Every credential needs the label from boot on, so this policy is
 * registered as a static boot-time policy (MPC_LOADTIME_FLAG_NOTLATE).
 */

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/cap_authority.h>
#include <sys/channelvar.h>
#include <sys/kernel.h>
#include <sys/libkern.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/module.h>
#include <sys/mutex.h>
#include <sys/proc.h>
#include <sys/ucred.h>
#include <sys/jail.h>
#include <sys/vnode.h>

#include <security/mac/mac_policy.h>

#include "mac_capability_label.h"

MALLOC_DECLARE(M_MAC_CAPABILITY);

struct mac_capability_label {
	/*
	 * The software authority of the process the credential was made
	 * for, as it was when the credential was last given it
	 * (mac_capability_cred_set_authority()), by value with a reference
	 * to its revocation state only.  Read without the process lock, see
	 * mac_capability_cred_authority_stamp().
	 */
	struct cap_authority_record cl_auth;
};

static int mac_capability_label_slot;

#define	SLOT(l)		((struct mac_capability_label *)mac_label_get((l), mac_capability_label_slot))
#define	SLOT_SET(l, v)	mac_label_set((l), mac_capability_label_slot, (uintptr_t)(v))

static void
mac_capability_cred_init_label(struct label *label)
{
	struct mac_capability_label *cl;

	cl = malloc(sizeof(*cl), M_MAC_CAPABILITY, M_WAITOK | M_ZERO);
	SLOT_SET(label, cl);
}

static void
mac_capability_cred_copy_label(struct label *src, struct label *dest)
{
	struct mac_capability_label *scl, *dcl;

	scl = SLOT(src);
	dcl = SLOT(dest);
	if (dcl == NULL)
		return;
	if (scl != NULL)
		cap_authority_record_copy(&dcl->cl_auth, &scl->cl_auth);
}

static void
mac_capability_cred_destroy_label(struct label *label)
{
	struct mac_capability_label *cl;

	cl = SLOT(label);
	if (cl != NULL) {
		cap_authority_record_clear(&cl->cl_auth);
		free(cl, M_MAC_CAPABILITY);
		SLOT_SET(label, NULL);
	}
}

uint64_t
mac_capability_proc_nonce(struct ucred *cred)
{

	return (cred != NULL ? cred->cr_imageid : 0);
}

/*
 * channel(4) ends (channel-ipc-promotion.md 13, D-S2.1).  An end's label
 * holds the binding cap_process(2) CAP_AUTH_BIND gave it, or nothing; the
 * binding becomes a channel property in launch authority slice LA3.  It is
 * published once, after it is complete (release), and read without a lock
 * (acquire); binders are serialised by a pool mutex, so a second bind is
 * EALREADY.  Every send, receive and other command of a bound end checks
 * it, as dev checks a bound instance at the entry of every ioctl: a process
 * outside the binding, or one whose grant is revoked, gets EPERM.
 */
#define	CHAN_BINDING(l)							\
	((struct cap_authority_binding *)mac_label_get((l),		\
	mac_capability_label_slot))

static void
mac_capability_chan_init_label(struct label *label)
{

	mac_label_set(label, mac_capability_label_slot, 0);
}

/* No channel lock is held (mac_chan_destroy()): the drop may sleep. */
static void
mac_capability_chan_destroy_label(struct label *label)
{
	struct cap_authority_binding *b;

	b = CHAN_BINDING(label);
	if (b == NULL)
		return;
	mac_label_set(label, mac_capability_label_slot, 0);
	cap_authority_binding_release(b);
	free(b, M_MAC_CAPABILITY);
}

static int
mac_capability_chan_check(struct label *label)
{
	struct cap_authority_binding *b;
	struct proc *p;
	int error;

	if (label == NULL)
		return (0);
	b = CHAN_BINDING(label);
	atomic_thread_fence_acq();
	if (b == NULL)
		return (0);
	p = curthread->td_proc;
	PROC_LOCK(p);
	error = cap_authority_binding_check_locked(p, b);
	PROC_UNLOCK(p);
	return (error);
}

static int
mac_capability_chan_check_send(struct ucred *cred __unused,
    struct chan_end *ce __unused, struct label *label, u_int nfds __unused)
{

	return (mac_capability_chan_check(label));
}

static int
mac_capability_chan_check_recv(struct ucred *cred __unused,
    struct chan_end *ce __unused, struct label *label)
{

	return (mac_capability_chan_check(label));
}

static int
mac_capability_chan_check_ctl(struct ucred *cred __unused,
    struct chan_end *ce __unused, struct label *label)
{

	return (mac_capability_chan_check(label));
}

/*
 * Publish *b as ce's binding, taking it over (b is the caller's
 * allocation, freed with the label); EALREADY if ce already has one.
 */
int
mac_capability_chan_bind(struct chan_end *ce, struct cap_authority_binding *b)
{
	struct mtx *m;
	int error;

	if (ce->ce_label == NULL)
		return (EOPNOTSUPP);
	m = mtx_pool_find(mtxpool_sleep, ce->ce_label);
	mtx_lock(m);
	if (CHAN_BINDING(ce->ce_label) != NULL)
		error = EALREADY;
	else {
		atomic_thread_fence_rel();
		mac_label_set(ce->ce_label, mac_capability_label_slot,
		    (intptr_t)b);
		error = 0;
	}
	mtx_unlock(m);
	return (error);
}

static struct mac_policy_ops mac_capability_label_mac_ops = {
	.mpo_cred_init_label = mac_capability_cred_init_label,
	.mpo_cred_copy_label = mac_capability_cred_copy_label,
	.mpo_cred_destroy_label = mac_capability_cred_destroy_label,
	.mpo_chan_init_label = mac_capability_chan_init_label,
	.mpo_chan_destroy_label = mac_capability_chan_destroy_label,
	.mpo_chan_check_send = mac_capability_chan_check_send,
	.mpo_chan_check_recv = mac_capability_chan_check_recv,
	.mpo_chan_check_ctl = mac_capability_chan_check_ctl,
};

MAC_POLICY_SET(&mac_capability_label_mac_ops, mac_mac_capability, "MAC_CAPABILITY credential label",
    MPC_LOADTIME_FLAG_NOTLATE, &mac_capability_label_slot);

/*
 * Record the process's software authority in a credential made for it and
 * not yet shared, so that it can be read without the process lock: hooks
 * such as the prison checks run with a jail mutex held, which orders
 * after process locks.  Called with the process lock held, where the
 * authority changes and the credential is installed (auth_install(2),
 * auth_clear(2), exec).  Without a label nothing is recorded, and the
 * credential carries no authority.
 */
void
mac_capability_cred_set_authority(struct ucred *cred, struct proc *p)
{
	struct mac_capability_label *cl;

	PROC_LOCK_ASSERT(p, MA_OWNED);
	cl = SLOT(cred->cr_label);
	if (cl == NULL)
		return;
	cap_authority_record_set(&cl->cl_auth, p);
}

/*
 * The authority stamp of p, taken from the credential it acts with and
 * without its process lock.  Every change to the process's authority
 * advances p_cap_authority_generation under that lock: when the generation
 * recorded in the credential is no longer the process's (a later strip,
 * prison change or invalidation), the stamp is invalid, which only ever
 * refuses.  The generation is read as one aligned 64-bit load and nothing
 * else of the process is read.  Revocation is read live from the
 * revocation state the credential references.
 */
void
mac_capability_cred_authority_stamp(struct ucred *cred, struct proc *p,
    struct cap_authority_stamp *stamp)
{
	struct mac_capability_label *cl;

	bzero(stamp, sizeof(*stamp));
	if (cred == NULL || cred->cr_label == NULL)
		return;
	cl = SLOT(cred->cr_label);
	if (cl == NULL)
		return;
	if (atomic_load_64(&p->p_cap_authority_generation) !=
	    cl->cl_auth.generation)
		return;
	cap_authority_record_stamp(&cl->cl_auth, cred->cr_prison, stamp);
}
