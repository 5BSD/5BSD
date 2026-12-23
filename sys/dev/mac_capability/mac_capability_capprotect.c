/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * mac_capability_capprotect — Capability Protection.
 *
 * Per-process protection, persistent across exec and descriptor close, removed
 * on process exit. Forked children must install their own protection, except
 * that a child of a ptrace-shielded process inherits a ptrace shield, with
 * its parent as protector, until it executes a new image: until then it
 * shares or holds a copy of the parent's memory. CP_SF_NOPRIVS is also
 * recorded in the process credential (CRED_FLAG_NOPRIVS), which every child,
 * new image and later socket or file credential inherits. The
 * launcher holding a process descriptor may protect that live process and
 * retains lifecycle access. Other access requires an explicitly activated
 * token. Tokens name a shield incarnation, never just a reusable PID.
 * CP_SF_VISIBLE is retained for wire compatibility and does not hide processes.
 * Zero flags selects CP_SF_ALL, including self-restrictions.
 */

#include "opt_capprotect.h"

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/eventhandler.h>
#include <sys/file.h>
#include <sys/imgact.h>
#include <sys/jail.h>
#include <sys/kernel.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/module.h>
#include <sys/mutex.h>
#include <machine/atomic.h>
#include <sys/priv.h>
#include <sys/proc.h>
#include <sys/procdesc.h>
#include <sys/queue.h>
#include <sys/sdt.h>
#include <sys/sx.h>
#include <sys/sysctl.h>
#include <sys/capsicum.h>
#include <sys/ipc.h>
#include <sys/msg.h>
#include <sys/sem.h>
#include <sys/shm.h>
#include <sys/ucred.h>
#include <sys/vnode.h>

#include <security/mac/mac_policy.h>

#include "mac_capability.h"
#include "mac_capability_label.h"

#include <sys/syscallsubr.h>	/* kern_chroot() */
#include "mac_capability_capprotect_proto.h"

MALLOC_DEFINE(M_MAC_CAPABILITY_CP, "mac_capability_cp", "mac_capability capability protection");

#ifdef CAPPROTECT_TEST_ALLOW_TRACED
/*
 * Test kernels only (GENERIC-TEST): a traced process may be shielded, so
 * that a developer can start Capsule or SwitchBoard under a debugger.  A
 * kernel built with the option is never published:
 * release/scripts/check-test-kernel.sh refuses any kernel or module that
 * carries this marker or a capprotect_test_ symbol (its row of
 * sys/conf/test-options).  Do not rename either without changing the
 * ledger in the same change.
 */
static const char capprotect_test_allow_traced_marker[] __used =
    "@(#)5BSD CAPPROTECT_TEST_ALLOW_TRACED test kernel: not for publication";
#endif

SDT_PROVIDER_DEFINE(mac_capability_capprotect);
SDT_PROBE_DEFINE3(mac_capability_capprotect, , , deny,
    "const char *", "uint64_t", "uint64_t");
SDT_PROBE_DEFINE3(mac_capability_capprotect, , , allow,
    "const char *", "uint64_t", "uint64_t");
SDT_PROBE_DEFINE6(mac_capability_capprotect, , , state,
    "const char *", "uint64_t", "uint64_t", "uint32_t", "pid_t", "int");

/* Mutable instance state and both tables are protected by cp_lock. */
struct cp_priv {
	pid_t		cp_target;
	uint64_t	cp_generation;
	uint32_t	cp_flags;
	bool		cp_is_token;
	bool		cp_active;
};

static struct mtx cp_lock;

#define	CP_HASH_SIZE	64	/* buckets, must be power of 2 */

/*
 * Shield table: shielded PROCESSES, keyed by PID, with a unique lifetime generation.
 *
 * Protection is per-process, not per-image: a forked child does not inherit
 * its parent's shield entry, except the ptrace shield until it execs
 * (cp_process_fork()); CP_SF_NOPRIVS reaches it through the credential
 * instead (CRED_FLAG_NOPRIVS).  An entry is dropped when the process exits
 * (before the PID can be reused).  se_protector records the PID that applied
 * the shield (the launcher, or the process itself) and is permitted to act on
 * the target for lifecycle control.
 */
struct shield_entry {
	LIST_ENTRY(shield_entry) se_link;
	pid_t		se_pid;		/* shielded process */
	pid_t		se_protector;	/* who applied it (launcher/self) */
	uint32_t	se_flags;	/* applied explicitly */
	uint32_t	se_iflags;	/* inherited at fork, until exec */
	uint64_t	se_generation;
};
static LIST_HEAD(, shield_entry) *cp_shield_hash;
static u_long cp_shield_hashmask;

/* Auth table: (accessor_pid, target_pid) pairs. */
struct auth_entry {
	LIST_ENTRY(auth_entry) ae_link;
	pid_t		ae_accessor;
	pid_t		ae_target;
	uint32_t	ae_flags;
	struct mac_capability_instance *ae_inst;
};
static LIST_HEAD(, auth_entry) *cp_auth_hash;
static u_long cp_auth_hashmask;

static volatile u_int cp_auth_count;
static u_int cp_max_auth = 4096;

SYSCTL_NODE(_kern, OID_AUTO, mac_capability_capprotect,
    CTLFLAG_RW | CTLFLAG_MPSAFE, 0, "mac_capability capability protection");
SYSCTL_UINT(_kern_mac_capability_capprotect, OID_AUTO, max_auth, CTLFLAG_RDTUN,
    &cp_max_auth, 0,
    "Maximum authorization entries (0 = unlimited)");
SYSCTL_UINT(_kern_mac_capability_capprotect, OID_AUTO, auth_count, CTLFLAG_RD,
    __DEVOLATILE(u_int *, &cp_auth_count), 0,
    "Current number of authorization entries");

static struct mac_capability_service *cp_svc;
static volatile uint64_t cp_next_badge = 1;

/* Fast-path count; shield entries persist until process exit. */
static uint64_t cp_generation;
static volatile int cp_active_shields;

#ifdef CAPPROTECT_TEST_ALLOW_TRACED
/*
 * Test kernels only: the shield count, so a pin can tell that no shield
 * exists at all (global-privileges GP2-12, the no-shield fast path).
 */
static int
capprotect_test_active_shields_sysctl(SYSCTL_HANDLER_ARGS)
{
	int value;

	value = atomic_load_int(&cp_active_shields);
	return (sysctl_handle_int(oidp, &value, 0, req));
}
static SYSCTL_NODE(_debug, OID_AUTO, capprotect, CTLFLAG_RD | CTLFLAG_MPSAFE,
    0, "Test kernel only: capprotect test controls");
SYSCTL_PROC(_debug_capprotect, OID_AUTO, active_shields,
    CTLTYPE_INT | CTLFLAG_RD | CTLFLAG_MPSAFE, NULL, 0,
    capprotect_test_active_shields_sysctl, "I",
    "Test kernel only: number of processes with a shield entry");

/*
 * Exec park (global-privileges GP2-17, GP2-18).  The next exec of the
 * process the arming names stops in its process_exec handler, after
 * do_execve() took the credential the exec works from and before it
 * replaces the process's, until released.  One knob,
 * debug.capprotect.exec_park:
 *    pid	arm it for that process (EBUSY while in use);
 *    -1	sleep until the exec is parked;
 *    -2	sleep until a CP_OP_PROTECT waits for the parked exec;
 *    0		release the exec and disarm.
 * Both sleeps fail with ENOENT once the park is off, so a test that turns
 * it off when its CP_OP_PROTECT returns never sleeps for a wait that did
 * not happen.  Reads 0 (off), 1 (armed), 2 (parked) or 3 (waited for).
 * The arming process's exit turns it off, so a failed test leaves nothing
 * parked, and so does the named process's, which then never execs.
 */
static struct mtx capprotect_test_park_mtx;
MTX_SYSINIT(capprotect_test_park, &capprotect_test_park_mtx,
    "capprotect exec park", MTX_DEF);
static int capprotect_test_park_state;
static pid_t capprotect_test_park_pid;		/* (park_mtx) */
static pid_t capprotect_test_park_owner;	/* (park_mtx) */

static void
capprotect_test_park_off(void)
{

	mtx_assert(&capprotect_test_park_mtx, MA_OWNED);
	atomic_store_int(&capprotect_test_park_state, 0);
	capprotect_test_park_pid = 0;
	capprotect_test_park_owner = 0;
	wakeup(&capprotect_test_park_state);
}

static void
capprotect_test_park_exec(void *arg __unused, struct proc *p,
    struct image_params *imgp __unused)
{

	if (atomic_load_int(&capprotect_test_park_state) != 1)
		return;
	mtx_lock(&capprotect_test_park_mtx);
	if (capprotect_test_park_state == 1 &&
	    capprotect_test_park_pid == p->p_pid) {
		atomic_store_int(&capprotect_test_park_state, 2);
		wakeup(&capprotect_test_park_state);
		while (capprotect_test_park_state != 0)
			mtx_sleep(&capprotect_test_park_state,
			    &capprotect_test_park_mtx, 0, "cpxpark", 0);
	}
	mtx_unlock(&capprotect_test_park_mtx);
}

/*
 * CP_OP_PROTECT is about to wait for p's exec.  The process lock is held
 * until the wait sleeps, and the exec needs it to end.
 */
static void
capprotect_test_park_waited(struct proc *p)
{

	PROC_LOCK_ASSERT(p, MA_OWNED);
	if ((p->p_flag & P_INEXEC) == 0 ||
	    atomic_load_int(&capprotect_test_park_state) != 2)
		return;
	mtx_lock(&capprotect_test_park_mtx);
	if (capprotect_test_park_state == 2 &&
	    capprotect_test_park_pid == p->p_pid) {
		atomic_store_int(&capprotect_test_park_state, 3);
		wakeup(&capprotect_test_park_state);
	}
	mtx_unlock(&capprotect_test_park_mtx);
}

static void
capprotect_test_park_exit(void *arg __unused, struct proc *p)
{

	if (atomic_load_int(&capprotect_test_park_state) == 0)
		return;
	mtx_lock(&capprotect_test_park_mtx);
	if (capprotect_test_park_state != 0 &&
	    (capprotect_test_park_owner == p->p_pid ||
	    capprotect_test_park_pid == p->p_pid))
		capprotect_test_park_off();
	mtx_unlock(&capprotect_test_park_mtx);
}

static void
capprotect_test_park_init(void *arg __unused)
{

	EVENTHANDLER_REGISTER(process_exec, capprotect_test_park_exec, NULL,
	    EVENTHANDLER_PRI_ANY);
	EVENTHANDLER_REGISTER(process_exit, capprotect_test_park_exit, NULL,
	    EVENTHANDLER_PRI_ANY);
}
SYSINIT(capprotect_test_park_handlers, SI_SUB_DRIVERS, SI_ORDER_ANY,
    capprotect_test_park_init, NULL);

static int
capprotect_test_park_sysctl(SYSCTL_HANDLER_ARGS)
{
	int error, value, want;

	value = atomic_load_int(&capprotect_test_park_state);
	error = sysctl_handle_int(oidp, &value, 0, req);
	if (error != 0 || req->newptr == NULL)
		return (error);
	mtx_lock(&capprotect_test_park_mtx);
	if (value > 0) {
		if (capprotect_test_park_state == 0) {
			capprotect_test_park_pid = value;
			capprotect_test_park_owner = req->td->td_proc->p_pid;
			atomic_store_int(&capprotect_test_park_state, 1);
		} else
			error = EBUSY;
	} else if (value == 0) {
		capprotect_test_park_off();
	} else if (value >= -2) {
		want = 1 - value;
		while (error == 0 && capprotect_test_park_state != 0 &&
		    capprotect_test_park_state < want)
			error = mtx_sleep(&capprotect_test_park_state,
			    &capprotect_test_park_mtx, PCATCH, "cpxwait", 0);
		if (error == 0 && capprotect_test_park_state == 0)
			error = ENOENT;
	} else
		error = EINVAL;
	mtx_unlock(&capprotect_test_park_mtx);
	return (error);
}
SYSCTL_PROC(_debug_capprotect, OID_AUTO, exec_park,
    CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_MPSAFE, NULL, 0,
    capprotect_test_park_sysctl, "I",
    "Test kernel only: a pid parks that process's next exec, -1 waits for "
    "it to park, -2 for a CP_OP_PROTECT to wait for it, 0 releases it "
    "(read: 0 off, 1 armed, 2 parked, 3 waited for)");

static int capprotect_test_descmint_bound_sysctl(SYSCTL_HANDLER_ARGS);
SYSCTL_PROC(_debug_capprotect, OID_AUTO, descmint_bound_check,
    CTLTYPE_INT | CTLFLAG_RD | CTLFLAG_MPSAFE, NULL, 0,
    capprotect_test_descmint_bound_sysctl, "I",
    "Test kernel only: first descriptor-mint privilege the reader's jail "
    "refuses, or 0");
#endif

#define	CP_SHIELD_BUCKET(pid)	(&cp_shield_hash[(u_long)(pid) & cp_shield_hashmask])
#define	CP_AUTH_BUCKET(pid)	(&cp_auth_hash[(u_long)(pid) & cp_auth_hashmask])

/*
 * Returns the shield flags for a PID, explicit and inherited, or 0 if not
 * shielded.
 */
static uint32_t
cp_shield_flags(pid_t pid)
{
	struct shield_entry *se;

	mtx_assert(&cp_lock, MA_OWNED);
	LIST_FOREACH(se, CP_SHIELD_BUCKET(pid), se_link) {
		if (se->se_pid == pid)
			return (se->se_flags | se->se_iflags);
	}
	return (0);
}

/*
 * The PID that applied the shield on target may act on it (lifecycle control),
 * or 0 if the target is not shielded.
 */
static pid_t
cp_shield_protector(pid_t pid)
{
	struct shield_entry *se;

	mtx_assert(&cp_lock, MA_OWNED);
	LIST_FOREACH(se, CP_SHIELD_BUCKET(pid), se_link) {
		if (se->se_pid == pid)
			return (se->se_protector);
	}
	return (0);
}

static int
cp_is_authorized(pid_t accessor, pid_t target, uint32_t flag)
{
	struct auth_entry *ae;

	mtx_assert(&cp_lock, MA_OWNED);
	LIST_FOREACH(ae, CP_AUTH_BUCKET(target), ae_link) {
		if (ae->ae_accessor == accessor && ae->ae_target == target &&
		    (ae->ae_flags & flag) != 0)
			return (1);
	}
	return (0);
}

static struct shield_entry *
cp_shield_find(pid_t pid)
{
	struct shield_entry *se;

	mtx_assert(&cp_lock, MA_OWNED);
	LIST_FOREACH(se, CP_SHIELD_BUCKET(pid), se_link)
		if (se->se_pid == pid)
			return (se);
	return (NULL);
}

/*
 * The caller holds the live target's PROC_LOCK through publication.
 *
 * Explicit flags are added to an existing entry.  An entry that only holds
 * the ptrace shield the process inherited at fork takes the caller as its
 * protector: a launcher that protects its child, or the child itself.  The
 * inherited flag is left alone and still drops at exec, so the process then
 * carries exactly the flags it was given.
 */
static int
cp_shield_add(struct proc *p, pid_t protector, uint32_t flags,
    struct cp_priv *priv, struct shield_entry *spare)
{
	struct shield_entry *se;
	int error = 0;

	PROC_LOCK_ASSERT(p, MA_OWNED);
	mtx_lock(&cp_lock);
	if (priv->cp_is_token) {
		error = EINVAL;
		goto out;
	}
#ifndef CAPPROTECT_TEST_ALLOW_TRACED
	/*
	 * A shield never admits a debugger it did not choose.  An attached
	 * tracer would be refused at its next request (p_candebug(9)),
	 * leaving the process traced, and possibly stopped, under a tracer
	 * that can neither continue nor detach it.  Refuse instead; the
	 * caller may retry once the tracer has detached.
	 */
	if ((p->p_flag & P_TRACED) != 0) {
		error = EBUSY;
		goto out;
	}
#endif
	se = cp_shield_find(p->p_pid);
	if (se == NULL) {
		/* Never reuse a generation, even if the counter is exhausted. */
		if (cp_generation == UINT64_MAX) {
			error = EOVERFLOW;
			goto out;
		}
		se = spare;
		spare = NULL;
		se->se_pid = p->p_pid;
		se->se_protector = protector;
		se->se_flags = 0;
		se->se_iflags = 0;
		se->se_generation = ++cp_generation;
		LIST_INSERT_HEAD(CP_SHIELD_BUCKET(p->p_pid), se, se_link);
		atomic_add_int(&cp_active_shields, 1);
	} else if (se->se_flags == 0)
		se->se_protector = protector;
	se->se_flags |= flags;
	priv->cp_target = p->p_pid;
	priv->cp_generation = se->se_generation;
	priv->cp_flags = flags;
	priv->cp_active = true;
out:
	mtx_unlock(&cp_lock);
	free(spare, M_MAC_CAPABILITY_CP);
	return (error);
}

/* Revoke every role of the exiting PID before it can be reused. */
static void
cp_shield_remove_all(pid_t pid)
{
	struct shield_entry *se, *se_tmp;
	struct auth_entry *ae, *ae_tmp;
	u_long i;

	mtx_lock(&cp_lock);
	for (i = 0; i <= cp_shield_hashmask; i++) {
		LIST_FOREACH_SAFE(se, &cp_shield_hash[i], se_link, se_tmp) {
			if (se->se_pid == pid) {
				LIST_REMOVE(se, se_link);
				free(se, M_MAC_CAPABILITY_CP);
				atomic_subtract_int(&cp_active_shields, 1);
			} else if (se->se_protector == pid)
				se->se_protector = 0;
		}
	}
	for (i = 0; i <= cp_auth_hashmask; i++) {
		LIST_FOREACH_SAFE(ae, &cp_auth_hash[i], ae_link, ae_tmp) {
			if (ae->ae_target == pid || ae->ae_accessor == pid) {
				LIST_REMOVE(ae, ae_link);
				atomic_subtract_int(&cp_auth_count, 1);
				free(ae, M_MAC_CAPABILITY_CP);
			}
		}
	}
	mtx_unlock(&cp_lock);
}

static int
cp_auth_add(pid_t accessor, struct cp_priv *priv,
    struct mac_capability_instance *inst)
{
	struct auth_entry *ae, *existing;
	struct shield_entry *se;
	int error = 0;

	ae = malloc(sizeof(*ae), M_MAC_CAPABILITY_CP, M_WAITOK);
	mtx_lock(&cp_lock);
	if (!priv->cp_is_token) {
		error = EINVAL;
		goto out;
	}
	se = cp_shield_find(priv->cp_target);
	if (se == NULL || se->se_generation != priv->cp_generation) {
		error = ESRCH;
		goto out;
	}
	if (priv->cp_active) {
		/* One accessor per token; only its live grant is idempotent. */
		error = EALREADY;
		LIST_FOREACH(existing, CP_AUTH_BUCKET(priv->cp_target), ae_link) {
			if (existing->ae_inst == inst &&
			    existing->ae_accessor == accessor) {
				error = 0;
				break;
			}
		}
		goto out;
	}
	if (cp_max_auth != 0 && cp_auth_count >= cp_max_auth) {
		error = ENOSPC;
		goto out;
	}
	ae->ae_accessor = accessor;
	ae->ae_target = priv->cp_target;
	ae->ae_flags = priv->cp_flags;
	ae->ae_inst = inst;
	LIST_INSERT_HEAD(CP_AUTH_BUCKET(ae->ae_target), ae, ae_link);
	atomic_add_int(&cp_auth_count, 1);
	priv->cp_active = true;
	ae = NULL;
out:
	mtx_unlock(&cp_lock);
	free(ae, M_MAC_CAPABILITY_CP);
	return (error);
}

static void
cp_auth_remove_by_inst(struct mac_capability_instance *inst)
{
	struct auth_entry *ae, *ae_tmp;
	u_long i;

	mtx_lock(&cp_lock);
	for (i = 0; i <= cp_auth_hashmask; i++) {
		LIST_FOREACH_SAFE(ae, &cp_auth_hash[i], ae_link, ae_tmp) {
			if (ae->ae_inst == inst) {
				LIST_REMOVE(ae, ae_link);
				atomic_subtract_int(&cp_auth_count, 1);
				free(ae, M_MAC_CAPABILITY_CP);
			}
		}
	}
	mtx_unlock(&cp_lock);
}

static int
cp_connect(struct ucred *cred __unused, void *arg __unused,
    uint64_t *badge_out)
{

	return (MAC_CAPABILITY_CONNECT_BADGE(cp_next_badge, badge_out));
}

static int
cp_init(struct mac_capability_instance *s, void *arg __unused)
{
	struct cp_priv *priv;

	priv = malloc(sizeof(*priv), M_MAC_CAPABILITY_CP, M_WAITOK | M_ZERO);
	mac_capability_instance_set_priv(s, priv);
	return (0);
}

/*
 * Lock the process a CP_OP_SHIELD (the caller) or a CP_OP_PROTECT (the
 * process behind the attached process descriptor) acts on.  Returns it
 * locked, or NULL when the descriptor's process is gone.
 */
static struct proc *
cp_target_lock(uint32_t op, struct file *pdfp)
{
	struct procdesc *pd;
	struct proc *p;

	if (op != CP_OP_PROTECT) {
		p = curthread->td_proc;
		PROC_LOCK(p);
		return (p);
	}
	pd = pdfp->f_data;
	sx_slock(&proctree_lock);
	p = pd->pd_proc;
	if (p != NULL)
		PROC_LOCK(p);
	sx_sunlock(&proctree_lock);
	return (p);
}

static int
cp_call(struct mac_capability_instance *s,
    const void *req, size_t reqlen,
    struct file **fds, struct filecaps *fcaps __unused, int nfds,
    void *reply __unused, size_t *replylenp,
    struct file **reply_fds, int *reply_nfdsp,
    void *arg __unused)
{
	const struct cp_request *cr;
	struct cp_priv *priv;
	pid_t caller_pid;

	if (reqlen < sizeof(struct cp_request))
		return (EINVAL);

	cr = (const struct cp_request *)req;
	priv = mac_capability_instance_get_priv(s);
	if (priv == NULL)
		return (EINVAL);

	caller_pid = curthread->td_proc->p_pid;

	switch (cr->op) {
	case CP_OP_SHIELD:
	case CP_OP_PROTECT: {
		struct shield_entry *spare;
		struct ucred *newcred, *oldcred;
		struct proc *p;
		uint32_t flags;
		pid_t target __sdt_used;
		int error, ngroups;
		bool setcred, credset;

		flags = cr->flags == 0 ? CP_SF_ALL : cr->flags;
		if ((flags & ~CP_SF_ALL) != 0)
			return (EINVAL);
		if (cr->op == CP_OP_PROTECT && (nfds < 1 || fds[0] == NULL ||
		    fds[0]->f_type != DTYPE_PROCDESC))
			return (EINVAL);
		/*
		 * CP_SF_NOPRIVS also goes into the target's credential
		 * (CRED_FLAG_NOPRIVS), so that its later forks, execs and the
		 * socket and file credentials it makes carry it.  Allocate
		 * before any lock; crget() and crextend() sleep.
		 */
		newcred = (flags & CP_SF_NOPRIVS) != 0 ? crget() : NULL;
		spare = malloc(sizeof(*spare), M_MAC_CAPABILITY_CP, M_WAITOK);
		for (;;) {
			p = cp_target_lock(cr->op,
			    cr->op == CP_OP_PROTECT ? fds[0] : NULL);
			if (p == NULL || (p->p_flag & P_WEXIT) != 0) {
				if (p != NULL)
					PROC_UNLOCK(p);
				free(spare, M_MAC_CAPABILITY_CP);
				if (newcred != NULL)
					crfree(newcred);
				return (ESRCH);
			}
			setcred = newcred != NULL &&
			    (p->p_ucred->cr_flags & CRED_FLAG_NOPRIVS) == 0;
			if (!setcred)
				break;
			/*
			 * Make room for the groups with the process unlocked
			 * and look it up again, rather than let crcopysafe()
			 * drop the lock: a procdesc target could be reaped
			 * while unlocked.
			 */
			if (newcred->cr_agroups < p->p_ucred->cr_agroups) {
				ngroups = p->p_ucred->cr_agroups;
				PROC_UNLOCK(p);
				crextend(newcred, ngroups);
				continue;
			}
			/*
			 * An exec works from the credential it started with,
			 * holds no reference on it and replaces it at its end:
			 * wait for a target's exec to finish, and look the
			 * target up again, for it is not held meanwhile.  The
			 * exec may itself be waiting for the caller (a dq(4)
			 * supervisor or exec guard), so a signal ends the
			 * wait.  A one-shot transfer of the descriptor is spent
			 * by then, so the call is not restarted.
			 */
#ifdef CAPPROTECT_TEST_ALLOW_TRACED
			capprotect_test_park_waited(p);
#endif
			if (execve_block_sig(curthread, p, &error))
				break;
			if (error != 0) {
				free(spare, M_MAC_CAPABILITY_CP);
				crfree(newcred);
				return (EINTR);
			}
		}
		oldcred = NULL;
		credset = false;
		if (setcred) {
			/* The groups fit: crcopysafe() keeps the lock. */
			oldcred = crcopysafe(p, newcred);
		}
		target = p->p_pid;
		error = cp_shield_add(p, caller_pid, flags, priv, spare);
		if (error == 0 && setcred) {
			newcred->cr_flags |= CRED_FLAG_NOPRIVS;
			proc_set_cred(p, newcred);
			credset = true;
			newcred = NULL;
		} else
			oldcred = NULL;	/* still the process's credential */
		if (setcred)
			execve_unblock(curthread, p);
		PROC_UNLOCK(p);
		if (oldcred != NULL)
			crfree(oldcred);
		if (newcred != NULL)
			crfree(newcred);
		/*
		 * The caller's own thread sees the flag from its next check;
		 * other threads, and a CP_OP_PROTECT target's threads, pick
		 * the credential up at their next system call boundary.  The
		 * shield entry refuses their checks meanwhile.
		 */
		if (credset && cr->op == CP_OP_SHIELD)
			thread_cow_update(curthread);
		SDT_PROBE6(mac_capability_capprotect, , , state,
		    (cr->op == CP_OP_PROTECT ? "protect" : "shield"),
		    target, caller_pid, flags, caller_pid, error);
		*replylenp = 0;
		return (error);
	}

	case CP_OP_MINT: {
		struct file *token_fp;
		struct cp_priv *tp;
		struct shield_entry *se;
		pid_t target = 0;
		uint32_t flags = 0;
		int error;

		if (*reply_nfdsp < 1)
			return (EINVAL);
		/* Allocation can sleep; validate the shared tuple afterwards. */
		error = mac_capability_mint_fp(cp_svc, 0, &token_fp);
		if (error != 0)
			return (error);
		tp = mac_capability_instance_get_priv(token_fp->f_data);
		mtx_lock(&cp_lock);
		se = cp_shield_find(priv->cp_target);
		if (priv->cp_is_token || !priv->cp_active || tp == NULL)
			error = EINVAL;
		else if (se == NULL || se->se_generation != priv->cp_generation)
			error = ESRCH;
		else if ((cr->flags & ~priv->cp_flags) != 0)
			error = EINVAL;
		else {
			tp->cp_is_token = true;
			tp->cp_target = target = priv->cp_target;
			tp->cp_generation = priv->cp_generation;
			tp->cp_flags = flags = cr->flags == 0 ?
			    priv->cp_flags : cr->flags;
		}
		mtx_unlock(&cp_lock);
		if (error != 0) {
			fdrop(token_fp, curthread);
			return (error);
		}
		reply_fds[0] = token_fp;
		*reply_nfdsp = 1;
		*replylenp = 0;
		SDT_PROBE6(mac_capability_capprotect, , , state, "token-mint",
		    target, caller_pid, flags, caller_pid, 0);
		return (0);
	}

	case CP_OP_AUTHORIZE: {
		int error;

		error = cp_auth_add(caller_pid, priv, s);
		/* Token fields are immutable after publication. */
		SDT_PROBE6(mac_capability_capprotect, , , state, "authorize",
		    0, caller_pid, cr->flags, caller_pid, error);
		*replylenp = 0;
		return (error);
	}

	case CP_OP_CAPMODE: {
		struct ucred *newcred, *oldcred;
		struct proc *p;

		p = curthread->td_proc;

		/* Allocate before PROC_LOCK (crget does M_WAITOK) */
		newcred = crget();
		PROC_LOCK(p);

		if (p->p_ucred->cr_flags & CRED_FLAG_CAPMODE) {
			/* Already in capability mode — idempotent */
			PROC_UNLOCK(p);
			crfree(newcred);
			*replylenp = 0;
			return (0);
		}

		oldcred = crcopysafe(p, newcred);
		newcred->cr_flags |= CRED_FLAG_CAPMODE;
		proc_set_cred(p, newcred);
		PROC_UNLOCK(p);
		crfree(oldcred);

		SDT_PROBE6(mac_capability_capprotect, , , state, (uintptr_t)"capmode",
		    caller_pid, caller_pid, 0,
		    curthread->td_proc->p_pid, 0);
		*replylenp = 0;
		return (0);
	}

	case CP_OP_CHROOT: {
		struct file *dir_fp;
		struct vnode *vp;
		int error;

		if (nfds < 1 || fds[0] == NULL) {
			return (EINVAL);
		}
		dir_fp = fds[0];
		if (dir_fp->f_type != DTYPE_VNODE)
			return (EINVAL);

		vp = dir_fp->f_vnode;
		if (vp->v_type != VDIR)
			return (ENOTDIR);

		/*
		 * kern_chroot expects a locked+referenced vnode (as from
		 * namei) and releases both the lock and the reference.
		 * vn_lock only acquires the lock, so take an explicit
		 * vref to match kern_chroot's vrele/vput.
		 */
		vref(vp);
		vn_lock(vp, LK_SHARED | LK_RETRY);
		error = kern_chroot(curthread, vp);

		if (error == 0)
			SDT_PROBE6(mac_capability_capprotect, , , state, (uintptr_t)"chroot",
			    caller_pid, caller_pid, 0,
			    curthread->td_proc->p_pid, 0);
		else
			SDT_PROBE6(mac_capability_capprotect, , , state, (uintptr_t)"chroot-error",
			    caller_pid, caller_pid, 0,
			    curthread->td_proc->p_pid, error);
		*replylenp = 0;
		return (error);
	}

	default:
		return (EOPNOTSUPP);
	}
}

static void
cp_revoke(struct mac_capability_instance *s, uint64_t badge __unused,
    enum mac_capability_revoke_reason reason __unused, void *arg __unused)
{
	struct cp_priv *priv;

	priv = mac_capability_instance_get_priv(s);
	if (priv == NULL)
		return;

	/*
	 * A shield now lives for the protected process's lifetime and is
	 * dropped by the process-exit handler, not by closing the descriptor
	 * that applied it.  Only authorization tokens are tied to their
	 * instance and cleaned up here.
	 */
	if (priv->cp_is_token) {
		SDT_PROBE6(mac_capability_capprotect, , , state,
		    "token-remove", priv->cp_target, 0,
		    priv->cp_flags, curthread->td_proc->p_pid, 0);
		cp_auth_remove_by_inst(s);
	}

	free(priv, M_MAC_CAPABILITY_CP);
}

/*
 * Process exit: drop any shield on the exiting process (and authorizations
 * naming it) before its PID can be reused.  This is the sole lifetime bound on
 * a shield in the per-process model.
 */
static void
cp_process_exit(void *arg __unused, struct proc *p)
{

	if (atomic_load_int(&cp_active_shields) == 0 &&
	    atomic_load_int(&cp_auth_count) == 0)
		return;
	cp_shield_remove_all(p->p_pid);
}
static eventhandler_tag cp_exit_tag;

/*
 * Fork of a ptrace-shielded process: the child shares (vfork, RFSPAWN,
 * RFMEM) or holds a copy of (fork) the parent's memory, so it inherits a
 * ptrace shield whose protector is the parent, until it executes a new
 * image.  Only ptrace is inherited.  The child is still PRS_NEW: pfind()
 * and tdfind() do not return it and its process descriptor is not
 * installed yet, so no debugger reaches it before the entry exists.  No
 * lock is held here; the allocation may sleep.
 *
 * The parent is looked up twice so that a fork by a process without a
 * ptrace shield, the common case, allocates nothing.  A shield lasts until
 * its process exits, and the forking thread keeps the parent from exiting;
 * the second lookup only keeps the handler correct without that argument.
 */
static void
cp_process_fork(void *arg __unused, struct proc *p1, struct proc *p2,
    int flags __unused)
{
	struct shield_entry *se;
	bool inherited;

	if (atomic_load_int(&cp_active_shields) == 0)
		return;
	mtx_lock(&cp_lock);
	inherited = (cp_shield_flags(p1->p_pid) & CP_SF_PTRACE) != 0;
	mtx_unlock(&cp_lock);
	if (!inherited)
		return;
	se = malloc(sizeof(*se), M_MAC_CAPABILITY_CP, M_WAITOK);
	inherited = false;
	mtx_lock(&cp_lock);
	if ((cp_shield_flags(p1->p_pid) & CP_SF_PTRACE) != 0) {
		/*
		 * The fork cannot fail here, and must not leave the child
		 * unshielded: fail closed.  The counter never reaches this.
		 */
		if (cp_generation == UINT64_MAX)
			panic("capprotect: shield generations exhausted");
		KASSERT(cp_shield_find(p2->p_pid) == NULL,
		    ("capprotect: pid %d forked with a shield", p2->p_pid));
		se->se_pid = p2->p_pid;
		se->se_protector = p1->p_pid;
		se->se_flags = 0;
		se->se_iflags = CP_SF_PTRACE;
		se->se_generation = ++cp_generation;
		LIST_INSERT_HEAD(CP_SHIELD_BUCKET(p2->p_pid), se, se_link);
		atomic_add_int(&cp_active_shields, 1);
		inherited = true;
		se = NULL;
	}
	mtx_unlock(&cp_lock);
	free(se, M_MAC_CAPABILITY_CP);
	if (inherited)
		SDT_PROBE6(mac_capability_capprotect, , , state, "inherit",
		    p2->p_pid, p1->p_pid, CP_SF_PTRACE, p1->p_pid, 0);
}
static eventhandler_tag cp_fork_tag;

/*
 * Exec: the new image holds nothing of the parent's memory, so the
 * inherited ptrace shield drops.  The entry goes when nothing explicit
 * remains in it.  This runs in exec_new_vmspace() before the old address
 * space is replaced; P_INEXEC refuses every debugger (EBUSY) in between,
 * and an exec that fails after this point kills the process.
 */
static void
cp_process_exec(void *arg __unused, struct proc *p,
    struct image_params *imgp __unused)
{
	struct shield_entry *se, *gone;
	bool dropped;

	if (atomic_load_int(&cp_active_shields) == 0)
		return;
	gone = NULL;
	dropped = false;
	mtx_lock(&cp_lock);
	se = cp_shield_find(p->p_pid);
	if (se != NULL && se->se_iflags != 0) {
		se->se_iflags = 0;
		dropped = true;
		if (se->se_flags == 0) {
			LIST_REMOVE(se, se_link);
			atomic_subtract_int(&cp_active_shields, 1);
			gone = se;
		}
	}
	mtx_unlock(&cp_lock);
	free(gone, M_MAC_CAPABILITY_CP);
	if (dropped)
		SDT_PROBE6(mac_capability_capprotect, , , state,
		    "inherit-drop", p->p_pid, 0, CP_SF_PTRACE, p->p_pid, 0);
}
static eventhandler_tag cp_exec_tag;

static const struct mac_capability_ops cp_ops = {
	.co_connect = cp_connect,
	.co_init = cp_init,
	.co_call = cp_call,
	.co_revoke = cp_revoke,
};

/*
 * MACF policy — selective enforcement based on shield flags.
 *
 * Self access, the recorded launcher, and activated access tokens pass.
 * Fork siblings do not receive implicit authority.
 *
 * Fast-path: if cp_active_shields == 0, no process on the system
 * is shielded and all hooks return immediately (~10ns) without
 * touching the mutex.
 */

static __inline int
cp_no_shields(void)
{

	return (atomic_load_int(&cp_active_shields) == 0);
}

/*
 * The current tracer of a child that carries only the ptrace shield it
 * inherited at fork: the child is P_TRACED and the caller is its p_pptr.
 * PT_ATTACH is checked before the target becomes traced, so a process the
 * shield refuses never becomes such a child's tracer by attaching.  A
 * tracer can still be made without a debug check in two ways:
 *
 * - the debugger that was tracing the parent and followed the fork
 *   (PTRACE_FORK): fork1() made it the child's tracer.  It was admitted to
 *   the parent and controlled it when the child was made, and refusing it
 *   now would refuse PT_DETACH and PT_CONTINUE too and leave the child
 *   stopped (and a vfork parent waiting for it) until the tracer exits;
 * - the child's own PT_TRACE_ME, which makes its current parent the tracer:
 *   the parent itself (admitted anyway as the protector) or, after the
 *   parent exited, the reaper it was reparented to.  The child chose it;
 *   this is a documented residual.
 *
 * A shield applied explicitly is not passed this way: it is refused on a
 * traced process in the first place.
 */
static bool
cp_inherited_tracer(struct proc *p, uint32_t flag)
{
	struct shield_entry *se;

	mtx_assert(&cp_lock, MA_OWNED);
	if (flag != CP_SF_PTRACE)
		return (false);
	PROC_LOCK_ASSERT(p, MA_OWNED);
	if ((p->p_flag & P_TRACED) == 0 || p->p_pptr != curproc)
		return (false);
	se = cp_shield_find(p->p_pid);
	return (se != NULL && (se->se_flags & CP_SF_PTRACE) == 0);
}

/*
 * Shared helper for shield hooks that protect a target PROCESS from others:
 * self-check, fast-path, look up the target PID's shield, allow the target's
 * protector and explicitly authorized accessors, otherwise deny.
 */
static int
cp_check_shield(struct ucred *cred __unused, struct proc *p, uint32_t flag,
    const char *name)
{
	pid_t caller_pid, target_pid;
	uint32_t flags;
	int denied;

	if (curthread->td_proc == p)
		return (0);
	if (p->p_noambient)
		return (EPERM);
	if (cp_no_shields())
		return (0);

	target_pid = p->p_pid;
	caller_pid = curthread->td_proc->p_pid;

	mtx_lock(&cp_lock);
	flags = cp_shield_flags(target_pid);
	if ((flags & flag) == 0) {
		mtx_unlock(&cp_lock);
		return (0);
	}
	denied = caller_pid != cp_shield_protector(target_pid) &&
	    !cp_is_authorized(caller_pid, target_pid, flag) &&
	    !cp_inherited_tracer(p, flag);
	mtx_unlock(&cp_lock);
	if (denied)
		SDT_PROBE3(mac_capability_capprotect, , , deny, name,
		    (uint64_t)target_pid, (uint64_t)caller_pid);
	else
		SDT_PROBE3(mac_capability_capprotect, , , allow, name,
		    (uint64_t)target_pid, (uint64_t)caller_pid);

	return (denied ? EACCES : 0);
}

/*
 * Whether the caller may debug a target whose authority it does not share
 * (the authority debug check consults this first).  Only an explicit ptrace
 * shield grants it to the protector: the protector of an inherited shield is
 * the parent, which the shield admits but which gets nothing of the child's
 * authority from it.  On an exec of its own the parent no longer matches
 * that authority and must be refused, as for a child with no shield.
 */
bool
mac_capability_debug_authorized(pid_t caller, pid_t target)
{
	struct shield_entry *se;
	bool allowed;

	if (cp_no_shields())
		return (false);
	mtx_lock(&cp_lock);
	se = cp_shield_find(target);
	if (se == NULL ||
	    ((se->se_flags | se->se_iflags) & CP_SF_PTRACE) == 0)
		allowed = false;
	else if ((se->se_flags & CP_SF_PTRACE) != 0 &&
	    caller == se->se_protector)
		allowed = true;
	else
		allowed = cp_is_authorized(caller, target, CP_SF_PTRACE);
	mtx_unlock(&cp_lock);
	return (allowed);
}

static int
cp_mac_check_ptrace(struct ucred *cred, struct proc *p)
{

	return (cp_check_shield(cred, p, CP_SF_PTRACE, "ptrace"));
}

/*
 * Inspect (p_caninspect(9)): the process's memory map, auxv and kernel
 * stack, not its memory contents.  No shield refuses it, CP_SF_PTRACE
 * included: a shield protects the process's memory and control, and
 * DTrace's symbolisation and USDT registration need its layout.  Without
 * this hook the framework would ask cp_mac_check_ptrace() instead.  It
 * never calls cp_check_shield(), so a no-ambient process is not refused
 * either (Q3).
 */
static int
cp_mac_check_inspect(struct ucred *cred __unused, struct proc *p)
{

	SDT_PROBE3(mac_capability_capprotect, , , allow, "inspect",
	    (uint64_t)p->p_pid, (uint64_t)curthread->td_proc->p_pid);
	return (0);
}

static int
cp_mac_check_signal(struct ucred *cred __unused, struct proc *p, int signum)
{
	pid_t caller_pid, target_pid;
	uint32_t flags, want;
	int denied;

	if (curthread->td_proc == p)
		return (0);
	if (p->p_noambient)
		return (EPERM);
	if (cp_no_shields())
		return (0);

	target_pid = p->p_pid;
	caller_pid = curthread->td_proc->p_pid;

	mtx_lock(&cp_lock);
	flags = cp_shield_flags(target_pid);
	want = signum == SIGKILL ? CP_SF_SIGKILL :
	    (signum == SIGCONT ? CP_SF_SIGCONT : CP_SF_SIGNAL);
	if ((flags & want) == 0) {
		mtx_unlock(&cp_lock);
		return (0);
	}
	denied = caller_pid != cp_shield_protector(target_pid) &&
	    !cp_is_authorized(caller_pid, target_pid, want);
	mtx_unlock(&cp_lock);
	if (denied)
		SDT_PROBE3(mac_capability_capprotect, , , deny, (uintptr_t)"signal",
		    (uint64_t)target_pid, (uint64_t)caller_pid);
	else
		SDT_PROBE3(mac_capability_capprotect, , , allow, (uintptr_t)"signal",
		    (uint64_t)target_pid, (uint64_t)caller_pid);

	return (denied ? EACCES : 0);
}

/*
 * Visibility (CP_SF_VISIBLE) is not enforced in the per-process model: this
 * hook is credential-to-credential and a credential has no PID (it is shared
 * across processes), so the shielded target cannot be identified here.  Process
 * enumeration hiding, if reintroduced, needs a process-context hook rather than
 * mpo_cred_check_visible.  All other protections remain fully enforced.
 */
static int
cp_mac_cred_check_visible(struct ucred *cr1 __unused, struct ucred *cr2 __unused)
{

	return (0);
}

static int
cp_mac_proc_check_wait(struct ucred *cred, struct proc *p)
{

	/* The real parent may always wait for its child. */
	if (p->p_pptr == curthread->td_proc)
		return (0);
	return (cp_check_shield(cred, p, CP_SF_WAIT, "wait"));
}

static int
cp_mac_proc_check_sched(struct ucred *cred, struct proc *p)
{

	return (cp_check_shield(cred, p, CP_SF_SCHED, "sched"));
}

/*
 * Core dump — suppress if the process is shielded with CP_SF_CORE.
 * Core files expose full process memory (keys, tokens, plaintext).
 * No accessor/target comparison: the process is dumping itself.
 * PROC_LOCK held — MUST NOT sleep.
 */
static int
cp_mac_proc_check_core(struct ucred *cred __unused, struct proc *p)
{
	uint32_t flags;

	if (p->p_noambient)
		return (EPERM);

	if (cp_no_shields())
		return (0);

	mtx_lock(&cp_lock);
	flags = cp_shield_flags(p->p_pid);
	mtx_unlock(&cp_lock);
	if ((flags & CP_SF_CORE) != 0)
		SDT_PROBE3(mac_capability_capprotect, , , deny, (uintptr_t)"core",
		    (uint64_t)p->p_pid, 0);

	return ((flags & CP_SF_CORE) ? EPERM : 0);
}

/*
 * ktrace — block passive monitoring of shielded processes.
 * ktrace records all syscalls, arguments, return values, and I/O.
 * Same accessor/target pattern as ptrace.
 * PROC_LOCK held — MUST NOT sleep.
 */
static int
cp_mac_proc_check_ktrace(struct ucred *cred, struct proc *p,
    int ops __unused)
{

	return (cp_check_shield(cred, p, CP_SF_KTRACE, "ktrace"));
}

/*
 * Suspend — block foreign processes from freezing shielded processes.
 * Gated on CP_SF_SIGNAL: if you're blocking signals, you're blocking
 * suspension.  The signal hook blocks SIGSTOP delivery; this hook
 * catches suspension that bypasses signal delivery.
 * PROC_LOCK held — MUST NOT sleep.
 */
static int
cp_mac_proc_check_suspend(struct ucred *cred, struct proc *p,
    int sig __unused)
{

	return (cp_check_shield(cred, p, CP_SF_SIGNAL, "suspend"));
}

/*
 * Self-restriction hooks — check the CALLER's own shield.
 * These restrict what the shielded process itself can do, not what
 * others can do to it.
 */

static int
cp_check_self_restrict(struct ucred *cred __unused, uint32_t flag,
    const char *name, int errcode)
{
	pid_t pid;
	uint32_t flags;

	if (cp_no_shields())
		return (0);
	pid = curthread->td_proc->p_pid;

	mtx_lock(&cp_lock);
	flags = cp_shield_flags(pid);
	mtx_unlock(&cp_lock);

	if (flags & flag) {
		SDT_PROBE3(mac_capability_capprotect, , , deny, name,
		    (uint64_t)pid, (uint64_t)0);
		return (errcode);
	}

	return (0);
}

/*
 * CP_SF_NOPRIVS refuses every privilege in three ways:
 *
 * - the checked credential carries CRED_FLAG_NOPRIVS, whoever presents it:
 *   the shielded process's own credential and everything copied from it
 *   after the shield (a new image, its sockets' and files' credentials, a
 *   netlink request it sent; netlink_domain.c);
 * - the calling thread's real credential (td_realucred, the counted process
 *   credential it runs with) carries it: a child forked after the shield has
 *   no shield entry of its own, and a check it makes on another credential
 *   (a descriptor's f_cred installed in td_ucred, a jail descriptor
 *   minter's) must still fail.  td_realucred changes only at the thread's
 *   own system call boundary (crcowsync()), so reading it here takes no
 *   lock;
 * - the shield entry of the calling process, which covers its threads until
 *   they pick up the flagged credential at their next system call boundary.
 *
 * The two flag tests are single loads, made before the no-shield fast exit.
 * A check made in a kernel thread sees only the first; netlink captures the
 * sender's flag at send time for that reason.
 *
 * A check about another subject (TDP2_FOREIGNCHK: netlink deciding whether
 * a listener may receive a privileged group broadcast, in the broadcasting
 * thread) is judged on the checked credential only; the caller's own
 * restriction says nothing about the listener.
 *
 * One exemption (network-stacks-and-broker.md 13, CP1): a descriptor a
 * process holds keeps working after the process gives up privilege, as an
 * open file does.  The second and third ways (the caller's own restriction)
 * do not refuse a check that meets all of:
 *
 * - C2: the thread is inside a network descriptor operation (TDP2_DESCOP)
 *   and the checked credential is that operation's (td_descop_cred, the
 *   file's f_cred).  A credential the operation leaves behind (a socket a
 *   driver creates) is judged like any other once the operation is over,
 *   and so is any other credential checked during it;
 * - the credential was marked at its mint (CRED_FLAG_DESCMINT): a process
 *   without privilege never mints a marked credential, crcopy() never
 *   copies the mark, and a mint with a driver right is never marked;
 * - C1: the privilege is one the descriptor's current rights were minted
 *   under (td_descop_privs).  That set is a subset of cp_descmint_privs[],
 *   which holds network-object privileges only, each of them one a vnet
 *   jail's root may hold; a driver that checks anything else under the
 *   descriptor's credential is refused.
 *
 * The first way is never relaxed: a credential that carries
 * CRED_FLAG_NOPRIVS has no privilege, in an operation or out of it.
 */

/*
 * The static bound of the exemption, and the dense index of
 * td_descop_privs: bit i stands for cp_descmint_privs[i].  The mint
 * privileges PRIV_NET_IFCREATE and PRIV_NET_VNET are checked before the
 * credential is marked and are not operation privileges; PRIV_DRIVER,
 * PRIV_FIRMWARE_LOAD and the PRIV_KLD_* privileges are never here.  Every
 * entry is in prison_priv_check()'s list for a jail with its own network
 * stack (debug.capprotect.descmint_bound_check on a test kernel).
 */
static const int cp_descmint_privs[] = {
	PRIV_NET_SETIFFLAGS,
	PRIV_NET_SETIFMTU,
	PRIV_NET_ADDIFADDR,
	PRIV_NET_DELIFADDR,
	PRIV_NETINET_ND6,
	PRIV_NETINET_SCOPE6,
	PRIV_NET_SETIFDESCR,
	PRIV_NET_SETIFMETRIC,
	PRIV_NET_SETIFCAP,
	PRIV_NET_ADDMULTI,
	PRIV_NET_DELMULTI,
	PRIV_NET_ADDIFGROUP,
	PRIV_NET_DELIFGROUP,
	PRIV_NET_HWIOCTL,
	PRIV_NET_SETIFPHYS,
	PRIV_NET_SETLLADDR,
	PRIV_NET_SETIFNAME,
	PRIV_NET_SETIFMAC,
	PRIV_NET_SETIFVNET,
	PRIV_NET_IFDESTROY,
	PRIV_NET_BRIDGE,
	PRIV_NET_LAGG,
};
_Static_assert(nitems(cp_descmint_privs) < 64,
    "td_descop_privs is one 64-bit word");
#define	CP_DESCMINT_MASK	(((uint64_t)1 << nitems(cp_descmint_privs)) - 1)

/*
 * The td_descop_privs bit of a privilege, or 0 for a privilege outside
 * the bound.  Descriptor code builds its per-right sets from this once, at
 * boot; a privilege check calls it only for a restricted caller inside a
 * descriptor operation.
 */
uint64_t
capprotect_descmint_bit(int priv)
{
	size_t i;

	for (i = 0; i < nitems(cp_descmint_privs); i++)
		if (cp_descmint_privs[i] == priv)
			return ((uint64_t)1 << i);
	return (0);
}

static bool
cp_descop_exempt(struct thread *td, struct ucred *cred, int priv)
{

	if ((td->td_pflags2 & TDP2_DESCOP) == 0 ||
	    (cp1_red != 6 && cred != td->td_descop_cred))
		return (false);
	KASSERT((td->td_descop_privs & ~CP_DESCMINT_MASK) == 0,
	    ("%s: td_descop_privs %#jx outside the bound", __func__,
	    (uintmax_t)td->td_descop_privs));
	if ((cred->cr_flags & CRED_FLAG_DESCMINT) == 0)
		return (false);
	if (cp1_red == 3)
		return (true);
	if (cp1_red == 4)
		return (capprotect_descmint_bit(priv) != 0);
	return ((td->td_descop_privs & capprotect_descmint_bit(priv)) != 0);
}

static int
cp_mac_priv_check(struct ucred *cred, int priv)
{
	struct thread *td;

	td = curthread;
	if ((cred->cr_flags & CRED_FLAG_NOPRIVS) != 0) {
		SDT_PROBE3(mac_capability_capprotect, , , deny, "priv-cred",
		    (uint64_t)td->td_proc->p_pid, (uint64_t)0);
		return (EPERM);
	}
	if ((td->td_pflags2 & TDP2_FOREIGNCHK) != 0)
		return (0);
	if (cp1_red == 1) {
		if (cred != td->td_proc->p_ucred)
			return (0);
	} else if ((td->td_pflags2 & TDP2_DESCOP) != 0 &&
	    cp_descop_exempt(td, cred, priv)) {
		SDT_PROBE3(mac_capability_capprotect, , , allow, "priv-descop",
		    (uint64_t)td->td_proc->p_pid, (uint64_t)priv);
		return (0);
	}
	if (cp1_red != 9 &&
	    (td->td_realucred->cr_flags & CRED_FLAG_NOPRIVS) != 0) {
		SDT_PROBE3(mac_capability_capprotect, , , deny, "priv-cred",
		    (uint64_t)td->td_proc->p_pid, (uint64_t)0);
		return (EPERM);
	}
	return (cp_check_self_restrict(cred, CP_SF_NOPRIVS, "priv", EPERM));
}

#ifdef CAPPROTECT_TEST_ALLOW_TRACED
/*
 * Test kernels only: run prison_priv_check() on every entry of the bound
 * for the reader's credential and report the first privilege its jail
 * refuses, or 0.  Read inside a jail with its own network stack it shows
 * that the exemption can never hand such a jail's descriptors a privilege
 * the jail's root lacks (CP1-G5).  Reads need no privilege.
 */
static int
capprotect_test_descmint_bound_sysctl(SYSCTL_HANDLER_ARGS)
{
	size_t i;
	int value;

	value = 0;
	for (i = 0; i < nitems(cp_descmint_privs); i++) {
		if (prison_priv_check(req->td->td_ucred,
		    cp_descmint_privs[i]) != 0) {
			value = cp_descmint_privs[i];
			break;
		}
	}
	return (sysctl_handle_int(oidp, &value, 0, req));
}
#endif

bool
capprotect_noprivs(struct thread *td)
{
	uint32_t flags;

	if (cp1_red != 8 &&
	    (td->td_realucred->cr_flags & CRED_FLAG_NOPRIVS) != 0)
		return (true);
	if (cp_no_shields())
		return (false);
	mtx_lock(&cp_lock);
	flags = cp_shield_flags(td->td_proc->p_pid);
	mtx_unlock(&cp_lock);
	return ((flags & CP_SF_NOPRIVS) != 0);
}

static int
cp_mac_check_fork(struct ucred *cred, int flags __unused)
{

	return (cp_check_self_restrict(cred, CP_SF_NOFORK, "fork", EPERM));
}

/*
 * CP_SF_NOFDRECV removes ambient descriptor receipt (SCM_RIGHTS and the
 * like).  A descriptor arriving over a capability channel the process
 * already holds, as a message attachment or in a CALL reply, stays under
 * the channel's own authority and transfer limits and is not refused here
 * (mac_capability_capprotect(4)); mac_capability_dev.c marks the thread
 * while it asks.
 */
static int
cp_mac_file_check_receive(struct ucred *cred, struct file *fp __unused)
{

	if ((curthread->td_pflags2 & TDP2_CAPCHAN_RECV) != 0)
		return (0);
	return (cp_check_self_restrict(cred, CP_SF_NOFDRECV, "fd_receive",
	    EACCES));
}

static int
cp_mac_vnode_check_exec(struct ucred *cred, struct vnode *vp __unused,
    struct label *vplabel __unused, struct image_params *imgp __unused,
    struct label *execlabel __unused)
{

	return (cp_check_self_restrict(cred, CP_SF_NOEXEC, "exec", EPERM));
}

static int
cp_mac_socket_check_create(struct ucred *cred, int domain __unused,
    int type __unused, int protocol __unused)
{

	return (cp_check_self_restrict(cred, CP_SF_NOSOCK, "socket", EPERM));
}

/*
 * IPC lockdown — block SysV and POSIX IPC for shielded processes.
 * One function handles all IPC hooks since the policy is binary.
 */
static int
cp_mac_ipc_deny(struct ucred *cred __unused)
{
	pid_t pid;
	uint32_t flags;

	if (cp_no_shields())
		return (0);
	pid = curthread->td_proc->p_pid;

	mtx_lock(&cp_lock);
	flags = cp_shield_flags(pid);
	mtx_unlock(&cp_lock);

	if (flags & CP_SF_NOIPC) {
		SDT_PROBE3(mac_capability_capprotect, , , deny, (uintptr_t)"ipc",
		    (uint64_t)pid, (uint64_t)0);
		return (EACCES);
	}

	return (0);
}

/*
 * CP_IPC_CHECK — generate a one-liner MAC hook that delegates to
 * cp_mac_ipc_deny(cred).  All extra parameters are unused.
 */
#define	CP_IPC_CHECK(name, ...)						\
static int								\
name(struct ucred *cred, __VA_ARGS__)					\
{									\
	return (cp_mac_ipc_deny(cred));					\
}

/* SysV shm */
CP_IPC_CHECK(cp_mac_sysvshm_check_shmat,
    struct shmid_kernel *shmsegptr __unused,
    struct label *shmseglabel __unused, int shmflg __unused)
CP_IPC_CHECK(cp_mac_sysvshm_check_shmctl,
    struct shmid_kernel *shmsegptr __unused,
    struct label *shmseglabel __unused, int cmd __unused)
CP_IPC_CHECK(cp_mac_sysvshm_check_shmdt,
    struct shmid_kernel *shmsegptr __unused,
    struct label *shmseglabel __unused)
CP_IPC_CHECK(cp_mac_sysvshm_check_shmget,
    struct shmid_kernel *shmsegptr __unused,
    struct label *shmseglabel __unused, int shmflg __unused)

/* SysV sem */
CP_IPC_CHECK(cp_mac_sysvsem_check_semctl,
    struct semid_kernel *semakptr __unused,
    struct label *semaklabel __unused, int cmd __unused)
CP_IPC_CHECK(cp_mac_sysvsem_check_semget,
    struct semid_kernel *semakptr __unused,
    struct label *semaklabel __unused)
CP_IPC_CHECK(cp_mac_sysvsem_check_semop,
    struct semid_kernel *semakptr __unused,
    struct label *semaklabel __unused, size_t accesstype __unused)

/* SysV msg */
CP_IPC_CHECK(cp_mac_sysvmsq_check_msqget,
    struct msqid_kernel *msqkptr __unused,
    struct label *msqklabel __unused)
CP_IPC_CHECK(cp_mac_sysvmsq_check_msqsnd,
    struct msqid_kernel *msqkptr __unused,
    struct label *msqklabel __unused)
CP_IPC_CHECK(cp_mac_sysvmsq_check_msqrcv,
    struct msqid_kernel *msqkptr __unused,
    struct label *msqklabel __unused)
CP_IPC_CHECK(cp_mac_sysvmsq_check_msqctl,
    struct msqid_kernel *msqkptr __unused,
    struct label *msqklabel __unused, int cmd __unused)

/* POSIX shm */
CP_IPC_CHECK(cp_mac_posixshm_check_create,
    const char *path __unused)
CP_IPC_CHECK(cp_mac_posixshm_check_open,
    struct shmfd *shmfd __unused, struct label *shmlabel __unused,
    accmode_t accmode __unused)

/* POSIX sem */
CP_IPC_CHECK(cp_mac_posixsem_check_open,
    struct ksem *ks __unused, struct label *kslabel __unused)

static struct mac_policy_ops cp_mac_ops = {
	/* Existing shield hooks (protect target from other processes) */
	.mpo_proc_check_debug = cp_mac_check_ptrace,
	.mpo_proc_check_inspect = cp_mac_check_inspect,
	.mpo_proc_check_signal = cp_mac_check_signal,
	.mpo_cred_check_visible = cp_mac_cred_check_visible,
	.mpo_proc_check_wait = cp_mac_proc_check_wait,
	.mpo_proc_check_sched = cp_mac_proc_check_sched,
	.mpo_proc_check_core = cp_mac_proc_check_core,
	.mpo_proc_check_ktrace = cp_mac_proc_check_ktrace,
	.mpo_proc_check_suspend = cp_mac_proc_check_suspend,
	/* Self-restriction hooks (restrict what shielded process can do) */
	.mpo_priv_check = cp_mac_priv_check,
	.mpo_proc_check_fork = cp_mac_check_fork,
	.mpo_file_check_receive = cp_mac_file_check_receive,
	.mpo_vnode_check_exec = cp_mac_vnode_check_exec,
	.mpo_socket_check_create = cp_mac_socket_check_create,
	/* IPC lockdown */
	.mpo_sysvshm_check_shmat = cp_mac_sysvshm_check_shmat,
	.mpo_sysvshm_check_shmctl = cp_mac_sysvshm_check_shmctl,
	.mpo_sysvshm_check_shmdt = cp_mac_sysvshm_check_shmdt,
	.mpo_sysvshm_check_shmget = cp_mac_sysvshm_check_shmget,
	.mpo_sysvsem_check_semctl = cp_mac_sysvsem_check_semctl,
	.mpo_sysvsem_check_semget = cp_mac_sysvsem_check_semget,
	.mpo_sysvsem_check_semop = cp_mac_sysvsem_check_semop,
	.mpo_sysvmsq_check_msqget = cp_mac_sysvmsq_check_msqget,
	.mpo_sysvmsq_check_msqsnd = cp_mac_sysvmsq_check_msqsnd,
	.mpo_sysvmsq_check_msqrcv = cp_mac_sysvmsq_check_msqrcv,
	.mpo_sysvmsq_check_msqctl = cp_mac_sysvmsq_check_msqctl,
	.mpo_posixshm_check_create = cp_mac_posixshm_check_create,
	.mpo_posixshm_check_open = cp_mac_posixshm_check_open,
	.mpo_posixsem_check_open = cp_mac_posixsem_check_open,
};

MAC_POLICY_SET(&cp_mac_ops, mac_mac_capability_capprotect, "MAC_CAPABILITY capability protection",
    MPC_LOADTIME_FLAG_NOTLATE, NULL);

static int
mac_capability_capprotect_modevent(module_t mod __unused, int type, void *unused __unused)
{
	int error;

	switch (type) {
	case MOD_LOAD:
		cp_shield_hash = hashinit(CP_HASH_SIZE, M_MAC_CAPABILITY_CP,
		    &cp_shield_hashmask);
		cp_auth_hash = hashinit(CP_HASH_SIZE, M_MAC_CAPABILITY_CP,
		    &cp_auth_hashmask);
		mtx_init(&cp_lock, "mac_capability_capprotect", NULL, MTX_DEF);
		{
			struct mac_capability_service_params p = {
				.name = "capprotect",
				.ops = &cp_ops,
				.flags = MAC_CAPABILITY_SVC_MINTABLE,
			};
			error = mac_capability_service_create(&p, &cp_svc);
		}
		if (error != 0) {
			mtx_destroy(&cp_lock);
			hashdestroy(cp_shield_hash, M_MAC_CAPABILITY_CP, cp_shield_hashmask);
			hashdestroy(cp_auth_hash, M_MAC_CAPABILITY_CP, cp_auth_hashmask);
			return (error);
		}
		cp_exit_tag = EVENTHANDLER_REGISTER(process_exit, cp_process_exit,
		    NULL, EVENTHANDLER_PRI_ANY);
		cp_fork_tag = EVENTHANDLER_REGISTER(process_fork,
		    cp_process_fork, NULL, EVENTHANDLER_PRI_ANY);
		cp_exec_tag = EVENTHANDLER_REGISTER(process_exec,
		    cp_process_exec, NULL, EVENTHANDLER_PRI_ANY);
		if (bootverbose)
			printf("mac_capability_capprotect: loaded\n");
		return (0);

	case MOD_UNLOAD:
		/*
		 * NOTLATE MAC policies cannot be safely unloaded — the
		 * hooks remain in the static policy list and will be
		 * called after the module text is freed.  Always refuse.
		 */
		return (EBUSY);

	default:
		return (EOPNOTSUPP);
	}
}

static moduledata_t mac_capability_capprotect_mod = {
	"mac_capability_capprotect",
	mac_capability_capprotect_modevent,
	NULL,
};

DECLARE_MODULE(mac_capability_capprotect, mac_capability_capprotect_mod, SI_SUB_PSEUDO, SI_ORDER_ANY);
MODULE_VERSION(mac_capability_capprotect, 1);
MODULE_DEPEND(mac_capability_capprotect, mac_capability, 1, 1, 1);
