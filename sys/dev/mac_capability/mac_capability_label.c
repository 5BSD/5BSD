/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * mac_capability — MACF credential label management.
 *
 * Each process credential carries a unique 64-bit nonce that is:
 *   - Inherited on fork (same nonce → same program identity)
 *   - Rotated on exec (new nonce → new program identity)
 *   - Kernel-assigned, unforgeable
 *
 * The nonce is stored in a per-credential MAC label slot allocated
 * by MAC_POLICY_SET.  The exec transition hook runs with the process
 * lock held, so this policy must be registered as a static boot-time
 * policy (MPC_LOADTIME_FLAG_NOTLATE).
 */

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/cap_authority.h>
#include <sys/channelvar.h>
#include <sys/imgact.h>
#include <sys/kernel.h>
#include <sys/libkern.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/module.h>
#include <sys/mutex.h>
#include <sys/proc.h>
#include <sys/sdt.h>
#include <sys/ucred.h>
#include <sys/jail.h>
#include <sys/vnode.h>

#include <security/mac/mac_policy.h>

#include "mac_capability_label.h"

MALLOC_DECLARE(M_MAC_CAPABILITY);

struct mac_capability_label {
	uint64_t	cl_nonce;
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

SDT_PROVIDER_DEFINE(mac_capability_nonce);
SDT_PROBE_DEFINE3(mac_capability_nonce, , , assign,
    "struct ucred *", "uint64_t", "pid_t");
SDT_PROBE_DEFINE2(mac_capability_nonce, , , copy,
    "uint64_t", "uint64_t");
SDT_PROBE_DEFINE5(mac_capability_nonce, , , exec__rotate,
    "pid_t", "struct ucred *", "struct ucred *", "uint64_t", "uint64_t");
SDT_PROBE_DEFINE3(mac_capability_nonce, , , backfill,
    "struct ucred *", "uint64_t", "pid_t");

#define	SLOT(l)		((struct mac_capability_label *)mac_label_get((l), mac_capability_label_slot))
#define	SLOT_SET(l, v)	mac_label_set((l), mac_capability_label_slot, (uintptr_t)(v))

static void
mac_capability_label_gen_nonce(struct mac_capability_label *cl)
{

	/* Nonce 0 reserved. */
	do {
		arc4random_buf(&cl->cl_nonce, sizeof(cl->cl_nonce));
	} while (cl->cl_nonce == 0);
}

static void
mac_capability_cred_init_label(struct label *label)
{
	struct mac_capability_label *cl;

	cl = malloc(sizeof(*cl), M_MAC_CAPABILITY, M_WAITOK | M_ZERO);
	SLOT_SET(label, cl);
}

static void
mac_capability_cred_create_init(struct ucred *cred)
{
	struct mac_capability_label *cl;

	cl = SLOT(cred->cr_label);
	if (cl != NULL) {
		mac_capability_label_gen_nonce(cl);
		SDT_PROBE3(mac_capability_nonce, , , assign, cred, cl->cl_nonce,
		    (curthread != NULL ? curthread->td_proc->p_pid : -1));
	}
}

static void
mac_capability_cred_copy_label(struct label *src, struct label *dest)
{
	struct mac_capability_label *scl, *dcl;

	scl = SLOT(src);
	dcl = SLOT(dest);
	if (dcl == NULL)
		return;
	if (scl != NULL) {
		dcl->cl_nonce = scl->cl_nonce;
		cap_authority_record_copy(&dcl->cl_auth, &scl->cl_auth);
		SDT_PROBE2(mac_capability_nonce, , , copy, scl->cl_nonce,
		    dcl->cl_nonce);
	} else {
		mac_capability_label_gen_nonce(dcl);
		SDT_PROBE3(mac_capability_nonce, , , backfill, NULL,
		    dcl->cl_nonce, curthread->td_proc->p_pid);
	}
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

/*
 * Rotate the per-credential identity nonce on exec via the label-refresh
 * hook, NOT execve_will_transition.  A will_transition return of true is
 * treated by the kernel as a set-id credential change and calls
 * setsugid(), which taints every exec'd process (issetugid() == 1, so
 * rtld runs in secure mode).  Nonce rotation is an identity refresh, not
 * a privilege change, so it uses the relabel hook, which gets a private
 * credential without the set-id semantics.
 */
static int
mac_capability_execve_will_relabel(struct ucred *old, struct vnode *vp,
    struct label *vplabel, struct label *interpvplabel,
    struct image_params *imgp, struct label *execlabel)
{

	return (SLOT(old->cr_label) != NULL);
}

static void
mac_capability_execve_relabel(struct ucred *old, struct ucred *new,
    struct vnode *vp, struct label *vplabel,
    struct label *interpvplabel, struct image_params *imgp,
    struct label *execlabel)
{
	struct mac_capability_label *cl;
	uint64_t old_nonce __sdt_used, new_nonce __sdt_used;

	old_nonce = mac_capability_proc_nonce(old);
	cl = SLOT(new->cr_label);
	if (cl != NULL) {
		mac_capability_label_gen_nonce(cl);
		new_nonce = cl->cl_nonce;
		SDT_PROBE5(mac_capability_nonce, , , exec__rotate,
		    curthread->td_proc->p_pid, old, new, old_nonce,
		    new_nonce);
	}
}

uint64_t
mac_capability_proc_nonce(struct ucred *cred)
{
	struct mac_capability_label *cl, *newcl;

	if (cred == NULL || cred->cr_label == NULL)
		return (0);
	cl = SLOT(cred->cr_label);
	if (cl == NULL) {
		/*
		 * Backfill missing labels for credentials that predate
		 * policy registration.  Use M_NOWAIT because this accessor
		 * is used from no-sleep contexts such as MAC hooks.
		 */
		newcl = malloc(sizeof(*newcl), M_MAC_CAPABILITY, M_NOWAIT | M_ZERO);
		if (newcl == NULL)
			return (0);
		mac_capability_label_gen_nonce(newcl);

		mtx_lock(&cred->cr_mtx);
		cl = SLOT(cred->cr_label);
		if (cl == NULL) {
			SLOT_SET(cred->cr_label, newcl);
			cl = newcl;
			newcl = NULL;
			SDT_PROBE3(mac_capability_nonce, , , backfill, cred,
			    cl->cl_nonce,
			    (curthread != NULL ? curthread->td_proc->p_pid : -1));
		}
		mtx_unlock(&cred->cr_mtx);

		if (newcl != NULL)
			free(newcl, M_MAC_CAPABILITY);
	}
	return (cl->cl_nonce);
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
	.mpo_cred_create_init = mac_capability_cred_create_init,
	.mpo_cred_copy_label = mac_capability_cred_copy_label,
	.mpo_cred_destroy_label = mac_capability_cred_destroy_label,
	.mpo_vnode_execve_will_relabel = mac_capability_execve_will_relabel,
	.mpo_vnode_execve_relabel = mac_capability_execve_relabel,
	.mpo_chan_init_label = mac_capability_chan_init_label,
	.mpo_chan_destroy_label = mac_capability_chan_destroy_label,
	.mpo_chan_check_send = mac_capability_chan_check_send,
	.mpo_chan_check_recv = mac_capability_chan_check_recv,
	.mpo_chan_check_ctl = mac_capability_chan_check_ctl,
};

MAC_POLICY_SET(&mac_capability_label_mac_ops, mac_mac_capability, "MAC_CAPABILITY credential nonce",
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
