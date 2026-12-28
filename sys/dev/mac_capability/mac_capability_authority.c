/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
/* Issued authority is independent of discovery and UNIX credential privilege. */
#include "opt_mac_capability.h"

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/cap_authority.h>
#include <sys/capsicum.h>
#include <sys/event.h>
#include <sys/counter.h>
#include <sys/fcntl.h>
#include <sys/file.h>
#include <sys/filedesc.h>
#include <sys/imgact.h>
#include <sys/jail.h>
#include <sys/kernel.h>
#include <sys/ktrace.h>
#include <sys/sysent.h>
#include <sys/sysproto.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <vm/vm.h>
#include <vm/vm_extern.h>
#include <vm/vm_object.h>
#include <sys/uio.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mutex.h>
#include <sys/priv.h>
#include <sys/proc.h>
#include <sys/procdesc.h>
#include <sys/sdt.h>
#include <sys/sx.h>
#include <sys/refcount.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/syslog.h>
#include <sys/ucred.h>
#include <sys/user.h>
#include <sys/vnode.h>
#include <sys/taskqueue.h>
#include <sys/dqres.h>
#include <sys/channelvar.h>
#include <machine/atomic.h>
#include <security/audit/audit.h>
#include "mac_capability_internal.h"
#include "mac_capability_label.h"

MALLOC_DECLARE(M_MAC_CAPABILITY);

FEATURE(cap_authority, "Protected process authority independent of discovery");
/* auth_issuer(2), auth_grant(2): rtld(1) asks for auth_libdir(2) only here. */
FEATURE(launch_grant, "Launch authority system calls (auth_issuer, auth_grant)");

SDT_PROVIDER_DECLARE(mac_capability);
/*
 * Every issuer creation, allowed or refused, and every test issuer revoked
 * when PID 1 anchors the boot: issuer identity (0 when none was installed),
 * outcome (CAP_AUTH_ISSUER_O_*), reason (CAP_AUTH_ISSUER_R_*), latency
 * (always 0: the decision is synchronous in the caller's thread) and the
 * errno returned.
 */
SDT_PROBE_DEFINE5(mac_capability, , , issuer__decision, "uint64_t", "int",
    "int", "uint64_t", "int");
MALLOC_DEFINE(M_CAP_AUTHORITY, "cap_authority", "issued process authority");

/*
 * Base exclusion (cap_process(2) BASE EXCLUSION, oes-core-exemption.md):
 * PID 1, and any image an already excluded process executes under its
 * installed authority with CAP_AUTH_ROLE_CORE, is left alone by OES and by
 * Capability Brokers.  P2_CAP_EXCLUDED is set only by cap_exclusion_exec()
 * at an exec commit (and, on a test kernel only, by the test control
 * debug.mac_capability.test_issuer_exclude_self); it is inherited by fork
 * and cleared by tracing, a prison change and a Broker attach.
 */
SYSCTL_NODE(_security, OID_AUTO, cap_exclusion, CTLFLAG_RD | CTLFLAG_MPSAFE,
    0, "Base exclusion");
static COUNTER_U64_DEFINE_EARLY(cap_exclusion_granted);
static COUNTER_U64_DEFINE_EARLY(cap_exclusion_cnt_refused_interp);
static COUNTER_U64_DEFINE_EARLY(cap_exclusion_refused_abi);
SYSCTL_COUNTER_U64(_security_cap_exclusion, OID_AUTO, granted, CTLFLAG_RD,
    &cap_exclusion_granted, "Execs that set base exclusion");
SYSCTL_COUNTER_U64(_security_cap_exclusion, OID_AUTO, refused_interp,
    CTLFLAG_RD, &cap_exclusion_cnt_refused_interp,
    "Excluded execs refused because the image was interpreted");
SYSCTL_COUNTER_U64(_security_cap_exclusion, OID_AUTO, refused_abi,
    CTLFLAG_RD, &cap_exclusion_refused_abi,
    "Excluded execs refused for a non-native ABI");
SDT_PROVIDER_DEFINE(cap_exclusion);
/* Every exec commit: pid, whether the new image is excluded. */
SDT_PROBE_DEFINE2(cap_exclusion, , , exec, "pid_t", "bool");
/* Exclusion cleared other than by an exec: pid, CAPX_CLEAR_*. */
SDT_PROBE_DEFINE2(cap_exclusion, , , clear, "pid_t", "int");
/* A refusal made by the exclusion rules: pid, CAPX_R_*, errno. */
SDT_PROBE_DEFINE3(cap_exclusion, , , refuse, "pid_t", "int", "int");

/*
 * The revocation state of an issuer or an authority, separate from the
 * object so that a credential can follow revocation
 * (struct cap_authority_record) without keeping the object, and what it
 * pins, alive.  An authority's refers to its issuer's.  revoked is set
 * together with the owner's own flag and never cleared.  Freeing does not
 * sleep: it is reached from crfree().
 */
struct cap_authority_revocation {
	volatile u_int refs;
	volatile u_int revoked;
	struct cap_authority_revocation *issuer;
};

struct authority_issuer {
	volatile u_int refs;
	volatile u_int revoked;
	struct cap_authority_revocation *rv;
	struct ucred *cred;
	struct task cleanup;
	uint64_t identity;
	volatile uint64_t next;		/* last grant identity (next_identity()) */
#ifdef MAC_CAPABILITY_TEST_PERMISSIVE
	/* Under mac_capability_test_issuer_lock. */
	bool test_made;			/* created off PID 1 */
	bool test_linked;		/* on mac_capability_test_issuer_list */
	LIST_ENTRY(authority_issuer) test_link;
#endif
};
/*
 * A launch grant (DTYPE_LAUNCHGRANT).  Every field but refs, consumed,
 * revoked and the application linkage is written by grant_mint() before the
 * grant is published (a descriptor installed or the application table
 * entered) and never changes afterwards, so a holder of a reference reads
 * it without a lock.
 */
struct cap_authority {
	volatile u_int refs;
	volatile u_int consumed;	/* LG_SINGLE_USE: auth_install() took it */
	volatile u_int revoked;
	struct cap_authority_revocation *rv;
	struct authority_issuer *issuer;
	uint64_t identity;		/* the stamp's (slice LA2 deletes it) */
	uint32_t mode;			/* LG_SINGLE_USE or LG_REGISTERED */
	uint32_t roles;			/* CAP_AUTH_ROLE_* */
	uint32_t nexec;
	struct vnode *executable[LAUNCH_GRANT_IMAGES_MAX];
	unsigned nlibdirs;
	struct file *libdirs[LAUNCH_GRANT_LIBDIRS_MAX];
	struct filecaps libcaps[LAUNCH_GRANT_LIBDIRS_MAX];
	struct task cleanup;
	LIST_ENTRY(cap_authority) application_link;	/* application_lock */
	bool registered;				/* application_lock */
};
static struct fileops issuer_ops, grant_ops;
/* Pinned executable identity, never a caller-supplied pathname or UID. */
#define AUTH_APP_BUCKETS 256
#define AUTH_APP_MAX 4096
static LIST_HEAD(, cap_authority) applications[AUTH_APP_BUCKETS];
static struct mtx application_lock;
MTX_SYSINIT(authority_applications, &application_lock, "authority applications",
    MTX_DEF);
static unsigned application_count;
static volatile uint64_t issuer_sequence;
static bool issuer_revoke(struct authority_issuer *);
static void issuer_drop(struct authority_issuer *);

#ifdef MAC_CAPABILITY_TEST_PERMISSIVE
/*
 * Test issuers (options MAC_CAPABILITY_TEST_PERMISSIVE, GENERIC-TEST only;
 * the tunable and sysctls are in mac_capability_testissuer.c).  With
 * kern.mac_capability.test_issuer=1 an unjailed root process other than
 * PID 1, outside capability mode, may create an issuer until PID 1 attempts
 * its own.  That attempt anchors the boot, which is sticky, and revokes
 * every test issuer still alive: from then on no kernel decision honours a
 * test issuer or anything it produced.  A test issuer is visible only once
 * it is linked, under the lock, after the state is rechecked, so none can
 * be created after the anchor.  The lock is a leaf: nothing else is locked
 * while it is held.
 */
static struct mtx mac_capability_test_issuer_lock;
MTX_SYSINIT(mac_capability_test_issuer, &mac_capability_test_issuer_lock,
    "authority test issuers", MTX_DEF);
static LIST_HEAD(, authority_issuer) mac_capability_test_issuer_list =
    LIST_HEAD_INITIALIZER(mac_capability_test_issuer_list);
static volatile u_int mac_capability_test_issuer_state_value =
    MAC_CAPABILITY_TEST_ISSUER_NONE;
volatile u_long mac_capability_test_issuer_created;
volatile u_int mac_capability_test_issuer_live;

u_int
mac_capability_test_issuer_state(void)
{

	return (atomic_load_acq_int(&mac_capability_test_issuer_state_value));
}

/*
 * PID 1's attempt, or the test-only anchor sysctl: anchor the boot and
 * revoke every test issuer still alive.  An issuer whose last reference is
 * already gone is being freed and holds nothing; it is only unlinked.
 */
void
mac_capability_test_issuer_anchor(void)
{
	LIST_HEAD(, authority_issuer) held = LIST_HEAD_INITIALIZER(held);
	struct authority_issuer *issuer, *next;

	mtx_lock(&mac_capability_test_issuer_lock);
	atomic_store_rel_int(&mac_capability_test_issuer_state_value,
	    MAC_CAPABILITY_TEST_ISSUER_ANCHORED);
	LIST_FOREACH_SAFE(issuer, &mac_capability_test_issuer_list, test_link,
	    next) {
		LIST_REMOVE(issuer, test_link);
		issuer->test_linked = false;
		if (refcount_acquire_if_not_zero(&issuer->refs))
			LIST_INSERT_HEAD(&held, issuer, test_link);
	}
	mtx_unlock(&mac_capability_test_issuer_lock);
	while ((issuer = LIST_FIRST(&held)) != NULL) {
		LIST_REMOVE(issuer, test_link);
		(void)issuer_revoke(issuer);
		SDT_PROBE5(mac_capability, , , issuer__decision,
		    issuer->identity, CAP_AUTH_ISSUER_O_REVOKE,
		    CAP_AUTH_ISSUER_R_ANCHORED, 0, 0);
		log(LOG_WARNING, "mac_capability: TEST MODE: issuer %ju "
		    "revoked: PID 1 anchored the boot\n",
		    (uintmax_t)issuer->identity);
		issuer_drop(issuer);
	}
}

/*
 * A caller other than PID 1, not jailed: may it create a test issuer?  The
 * checks are in order and every refusal is EPERM, the only refusal this
 * operation has.
 */
static int
mac_capability_test_issuer_check(struct thread *td, int *reason)
{
	u_int state;

	if (mac_capability_test_issuer_enabled != 1) {
		*reason = CAP_AUTH_ISSUER_R_NOT_INIT;
		return (EPERM);
	}
	if (IN_CAPABILITY_MODE(td)) {
		*reason = CAP_AUTH_ISSUER_R_CAPMODE;
		return (EPERM);
	}
	if (priv_check(td, PRIV_DRIVER) != 0) {
		*reason = CAP_AUTH_ISSUER_R_PRIV;
		return (EPERM);
	}
	/* An early answer only: _link() rechecks under the lock. */
	state = mac_capability_test_issuer_state();
	if (state == MAC_CAPABILITY_TEST_ISSUER_ANCHORED) {
		*reason = CAP_AUTH_ISSUER_R_ANCHORED;
		return (EPERM);
	}
	return (0);
}

/* Link a new test issuer, unless the boot was anchored meanwhile. */
static int
mac_capability_test_issuer_link(struct authority_issuer *issuer)
{

	mtx_lock(&mac_capability_test_issuer_lock);
	if (mac_capability_test_issuer_state_value ==
	    MAC_CAPABILITY_TEST_ISSUER_ANCHORED) {
		mtx_unlock(&mac_capability_test_issuer_lock);
		return (EPERM);
	}
	atomic_store_rel_int(&mac_capability_test_issuer_state_value,
	    MAC_CAPABILITY_TEST_ISSUER_TEST);
	issuer->test_made = true;
	issuer->test_linked = true;
	LIST_INSERT_HEAD(&mac_capability_test_issuer_list, issuer, test_link);
	atomic_add_long(&mac_capability_test_issuer_created, 1);
	atomic_add_int(&mac_capability_test_issuer_live, 1);
	mtx_unlock(&mac_capability_test_issuer_lock);
	return (0);
}

/* issuer_free(): unlink a test issuer that the anchor did not take. */
static void
mac_capability_test_issuer_unlink(struct authority_issuer *issuer)
{

	if (!issuer->test_made)
		return;
	mtx_lock(&mac_capability_test_issuer_lock);
	if (issuer->test_linked) {
		LIST_REMOVE(issuer, test_link);
		issuer->test_linked = false;
	}
	/* Under the lock, so that a waiter cannot miss the change. */
	atomic_subtract_int(&mac_capability_test_issuer_live, 1);
	wakeup(__DEVOLATILE(u_int *, &mac_capability_test_issuer_live));
	mtx_unlock(&mac_capability_test_issuer_lock);
}

/*
 * The test-only wait sysctl: sleep until at most `most` test issuers are
 * live.  The count only changes under the lock (link and unlink), so
 * checking it and sleeping under the lock cannot miss the wakeup.  A caught
 * signal ends the sleep (EINTR; or ERESTART, which sysctl(2) restarts under
 * SA_RESTART).
 */
int
mac_capability_test_issuer_wait_live(u_int most)
{
	int error;

	error = 0;
	mtx_lock(&mac_capability_test_issuer_lock);
	while (atomic_load_int(&mac_capability_test_issuer_live) > most) {
		error = msleep(__DEVOLATILE(u_int *,
		    &mac_capability_test_issuer_live),
		    &mac_capability_test_issuer_lock, PCATCH, "tissidle", 0);
		if (error != 0)
			break;
	}
	mtx_unlock(&mac_capability_test_issuer_lock);
	return (error);
}
#endif /* MAC_CAPABILITY_TEST_PERMISSIVE */

/*
 * Issuer and grant identities.  Never recycled: exhaustion returns 0, which
 * the callers refuse, rather than wrapping onto an identity in use.
 */
static uint64_t
next_identity(volatile uint64_t *sequence)
{
	uint64_t previous;

	previous = atomic_load_acq_64(sequence);
	while (previous != UINT64_MAX) {
		if (atomic_fcmpset_64(sequence, &previous, previous + 1))
			return (previous + 1);
	}
	return (0);
}

static unsigned
application_bucket(struct vnode *vp)
{
	return (((uintptr_t)vp >> 8) & (AUTH_APP_BUCKETS - 1));
}

static void
application_remove_locked(struct cap_authority *a)
{
	mtx_assert(&application_lock, MA_OWNED);
	KASSERT(a->registered, ("removing unregistered application"));
	LIST_REMOVE(a, application_link);
	a->registered = false;
	application_count--;
}


static struct cap_authority_revocation *
revocation_alloc(struct cap_authority_revocation *issuer)
{
	struct cap_authority_revocation *rv;

	rv = malloc(sizeof(*rv), M_CAP_AUTHORITY, M_WAITOK | M_ZERO);
	refcount_init(&rv->refs, 1);
	if (issuer != NULL)
		refcount_acquire(&issuer->refs);
	rv->issuer = issuer;
	return (rv);
}

static void
revocation_drop(struct cap_authority_revocation *rv)
{
	struct cap_authority_revocation *issuer;

	if (rv == NULL || !refcount_release(&rv->refs))
		return;
	issuer = rv->issuer;
	free(rv, M_CAP_AUTHORITY);
	if (issuer != NULL && refcount_release(&issuer->refs))
		free(issuer, M_CAP_AUTHORITY);
}

static void
revocation_revoke(struct cap_authority_revocation *rv)
{

	atomic_store_rel_int(&rv->revoked, 1);
}

static bool
revocation_revoked(const struct cap_authority_revocation *rv)
{

	return (atomic_load_acq_int(&rv->revoked) != 0 ||
	    (rv->issuer != NULL && atomic_load_acq_int(&rv->issuer->revoked) != 0));
}

static void
issuer_free(void *context, int pending __unused)
{
	struct authority_issuer *issuer = context;

#ifdef MAC_CAPABILITY_TEST_PERMISSIVE
	mac_capability_test_issuer_unlink(issuer);
#endif
	revocation_drop(issuer->rv);
	crfree(issuer->cred);
	free(issuer, M_CAP_AUTHORITY);
}

static void
issuer_drop(struct authority_issuer *issuer)
{
	if (!refcount_release(&issuer->refs))
		return;
	/* Defer credential cleanup from channel destruction contexts. */
	taskqueue_enqueue(taskqueue_thread, &issuer->cleanup);
}

void
cap_authority_retain(struct cap_authority *authority)
{
	if (authority != NULL)
		refcount_acquire(&authority->refs);
}
static void
authority_free(void *context, int pending __unused)
{
	struct cap_authority *a = context;

	for (unsigned i = 0; i < a->nexec; i++) {
		vn_lock(a->executable[i], LK_EXCLUSIVE | LK_RETRY);
		VOP_UNSET_TEXT_CHECKED(a->executable[i]);
		vput(a->executable[i]);
	}
	for (unsigned i = 0; i < a->nlibdirs; i++) {
		fdrop(a->libdirs[i], curthread);
		filecaps_free(&a->libcaps[i]);
	}
	revocation_drop(a->rv);
	issuer_drop(a->issuer);
	free(a, M_CAP_AUTHORITY);
}
void
cap_authority_drop(struct cap_authority *authority)
{
	if (authority == NULL || !refcount_release(&authority->refs))
		return;
	/* Message destruction can hold a channel mutex. Vnode release may sleep. */
	if (authority->nexec != 0 || authority->nlibdirs != 0)
		taskqueue_enqueue(taskqueue_thread, &authority->cleanup);
	else
		authority_free(authority, 0);
}

bool
cap_authority_is_revoked(const struct cap_authority *authority)
{
	return (authority != NULL &&
	    (atomic_load_acq_int(&authority->revoked) ||
	    atomic_load_acq_int(&authority->issuer->revoked)));
}

bool
cap_authority_matches_stamp(const struct cap_authority *authority,
    const struct cap_authority_stamp *stamp)
{
	return (authority == NULL || (stamp->valid != 0 &&
	    stamp->issuer == authority->issuer->identity &&
	    stamp->identity == authority->identity &&
	    !cap_authority_is_revoked(authority)));
}

static bool
authority_valid(struct proc *p)
{
	struct cap_authority *a = p->p_cap_authority;

	PROC_LOCK_ASSERT(p, MA_OWNED);
	return (a != NULL && !p->p_cap_authority_invalid &&
	    !p->p_cap_authority_pending_exec &&
	    !atomic_load_acq_int(&a->revoked) &&
	    !atomic_load_acq_int(&a->issuer->revoked) &&
	    a->issuer->cred->cr_prison == p->p_ucred->cr_prison);
}
/*
 * True when p holds a valid launch grant that pins images (auth_grant(2),
 * as switchboard issues for service-authority.ucl) and is executing one of the
 * images pinned in it.  The identity is the pinned vnode, never a path or uid;
 * the exec hooks drop the grant in a process that runs any other image.
 */
bool
cap_authority_runs_pinned_image(struct proc *p)
{
	struct cap_authority *a;
	bool pinned = false;

	PROC_LOCK(p);
	a = p->p_cap_authority;
	if (authority_valid(p) && p->p_textvp != NULL) {
		for (unsigned i = 0; i < a->nexec; i++) {
			if (a->executable[i] == p->p_textvp) {
				pinned = true;
				break;
			}
		}
	}
	PROC_UNLOCK(p);
	return (pinned);
}
/*
 * The CAP_AUTH_ROLE_* bits of p's valid managed authority when p runs one
 * of its pinned images, with *managed set; 0 and false otherwise (OES
 * records).  PROC_LOCK(p) held.
 */
uint32_t
cap_authority_roles_locked(struct proc *p, bool *managed)
{
	struct cap_authority *a = p->p_cap_authority;

	PROC_LOCK_ASSERT(p, MA_OWNED);
	*managed = false;
	if (!authority_valid(p) || p->p_textvp == NULL)
		return (0);
	for (unsigned i = 0; i < a->nexec; i++) {
		if (a->executable[i] == p->p_textvp) {
			*managed = true;
			return (a->roles);
		}
	}
	return (0);
}

/*
 * The CAP_AUTH_ROLE_* bits of an authority cap_authority_exec_prepare()
 * selected (0 for none).  The roles are written once with the constraint,
 * before the authority can be installed or registered, and never change.
 */
uint32_t
cap_authority_selected_roles(const struct cap_authority *a)
{

	return (a != NULL ? a->roles : 0);
}

/*
 * Traditional debugging cannot manufacture the target's protected authority.
 * The caller holds target's PROC lock and stabilizes actor (curproc, or the
 * parent under proctree_lock for PT_TRACE_ME). Never wait for a second PROC
 * lock: two processes may simultaneously ask to inspect each other.
 * Within an authority, a process may debug another running the same image
 * (the same cr_imageid: fork shares it, exec and nothing else changes it); a
 * kernel credential (image id 0) matches nothing.
 */
int
cap_authority_debug_check(struct proc *actor, struct proc *target)
{
	struct cap_authority *a;
	bool acquired, allowed;

	PROC_LOCK_ASSERT(target, MA_OWNED);
	if (actor == target)
		return (0);
	/* Also covers PT_TRACE_ME, which does not use the ordinary debug hook. */
	if (target->p_noambient)
		return (EPERM);
	a = target->p_cap_authority;
	/*
	 * An authority stripped at supervisor-queue attach is invalid, but
	 * until the target execs its memory is a copy of the holder's: it
	 * keeps the answer it had before the strip.
	 */
	if (a == NULL || (target->p_cap_authority_invalid &&
	    !target->p_cap_authority_stripped) ||
	    atomic_load_acq_int(&a->revoked) ||
	    atomic_load_acq_int(&a->issuer->revoked))
		return (0);
	if (mac_capability_debug_authorized(actor->p_pid, target->p_pid))
		return (0);
	acquired = !PROC_LOCKED(actor);
	if (acquired && !PROC_TRYLOCK(actor))
		return (EBUSY);
	allowed = actor->p_cap_authority == a && authority_valid(actor) &&
	    target->p_ucred->cr_imageid != 0 &&
	    actor->p_ucred->cr_imageid == target->p_ucred->cr_imageid;
	if (acquired)
		PROC_UNLOCK(actor);
	return (allowed ? 0 : EPERM);
}

struct cap_authority *
cap_authority_hold_locked(struct proc *p)
{
	if (!authority_valid(p))
		return (NULL);
	refcount_acquire(&p->p_cap_authority->refs);
	return (p->p_cap_authority);
}
/*
 * The fields of struct launch_grant_info that describe the grant itself;
 * valid and generation are the caller's to fill.  Everything read here is
 * immutable once published but consumed, revoked and refs, read atomically.
 */
static void
grant_describe(const struct cap_authority *a, struct launch_grant_info *info)
{

	bzero(info, sizeof(*info));
	if (a == NULL)
		return;
	info->mode = a->mode;
	info->role = a->roles;
	info->revoked = atomic_load_acq_int(&a->revoked) ||
	    atomic_load_acq_int(&a->issuer->revoked);
	info->nimages = a->nexec;
	info->nlibdirs = a->nlibdirs;
	info->installed = a->mode == LG_SINGLE_USE &&
	    atomic_load_acq_int(&a->consumed) != 0;
	info->references = refcount_load(&a->refs);
	info->issuer = a->issuer->identity;
	info->identity = a->identity;
}

/* auth_self(2): the caller's grant, pending or not; valid controls its use. */
static void
grant_self_locked(struct proc *p, struct launch_grant_info *info)
{

	PROC_LOCK_ASSERT(p, MA_OWNED);
	grant_describe(p->p_cap_authority, info);
	info->generation = p->p_cap_authority_generation;
	info->valid = authority_valid(p);
}

void
cap_authority_stamp_locked(struct proc *p, struct cap_authority_stamp *stamp)
{
	struct cap_authority *a = p->p_cap_authority;

	PROC_LOCK_ASSERT(p, MA_OWNED);
	bzero(stamp, sizeof(*stamp));
	/* Pending or invalid grants never identify an authenticated sender. */
	if (!authority_valid(p))
		return;
	stamp->issuer = a->issuer->identity;
	stamp->identity = a->identity;
	stamp->generation = p->p_cap_authority_generation;
	stamp->kind = CAP_AUTH_MANAGED;
	stamp->valid = 1;
}
/*
 * Record p's authority in rec (struct cap_authority_record), replacing what
 * rec held.  The process lock is held, so p's authority is stable.  The
 * authority's identifying fields are immutable once it is installed.
 */
void
cap_authority_record_set(struct cap_authority_record *rec, struct proc *p)
{
	struct cap_authority_revocation *old;
	struct cap_authority *a;

	PROC_LOCK_ASSERT(p, MA_OWNED);
	old = rec->rv;
	a = p->p_cap_authority;
	if (a == NULL) {
		bzero(rec, sizeof(*rec));
	} else {
		refcount_acquire(&a->rv->refs);
		rec->rv = a->rv;
		rec->issuer_prison = a->issuer->cred->cr_prison;
		rec->issuer = a->issuer->identity;
		rec->identity = a->identity;
		rec->valid = !p->p_cap_authority_invalid &&
		    !p->p_cap_authority_pending_exec;
	}
	rec->generation = p->p_cap_authority_generation;
	revocation_drop(old);
}

/* dst, which may hold a record, takes a copy of src. */
void
cap_authority_record_copy(struct cap_authority_record *dst,
    const struct cap_authority_record *src)
{
	struct cap_authority_revocation *old;

	old = dst->rv;
	*dst = *src;
	if (dst->rv != NULL)
		refcount_acquire(&dst->rv->refs);
	revocation_drop(old);
}

void
cap_authority_record_clear(struct cap_authority_record *rec)
{

	revocation_drop(rec->rv);
	bzero(rec, sizeof(*rec));
}

/*
 * The stamp a record gives, for a credential in prison pr: what
 * cap_authority_stamp_locked() gave when the record was made, while the
 * authority is not revoked and its issuer is in pr.  The caller checks the
 * record's generation against the process.  The prison is compared before
 * revocation is read: an issuer that is not revoked has not been closed, so
 * its credential, and the prison the record names, were still alive at the
 * comparison.
 */
void
cap_authority_record_stamp(const struct cap_authority_record *rec,
    const struct prison *pr, struct cap_authority_stamp *stamp)
{

	bzero(stamp, sizeof(*stamp));
	if (rec->rv == NULL || !rec->valid || rec->issuer_prison != pr ||
	    revocation_revoked(rec->rv))
		return;
	stamp->issuer = rec->issuer;
	stamp->identity = rec->identity;
	stamp->generation = rec->generation;
	stamp->kind = CAP_AUTH_MANAGED;
	stamp->valid = 1;
}

/*
 * Record p's authority in cred, a credential made for p and not yet shared
 * (exec's new credential).  Process lock held.
 */
void
cap_authority_cred_stamp(struct proc *p, struct ucred *cred)
{

	mac_capability_cred_set_authority(cred, p);
}
int
cap_authority_check_locked(struct proc *p, struct cap_authority *bound)
{
	PROC_LOCK_ASSERT(p, MA_OWNED);
	return (bound == NULL || (authority_valid(p) &&
	    p->p_cap_authority == bound) ? 0 : EPERM);
}
void
cap_authority_fork(struct proc *parent, struct proc *child)
{
	PROC_LOCK_ASSERT(parent, MA_OWNED);
	child->p_cap_authority = parent->p_cap_authority;
	if (child->p_cap_authority != NULL)
		refcount_acquire(&child->p_cap_authority->refs);
	child->p_cap_authority_generation = parent->p_cap_authority_generation;
	child->p_cap_authority_invalid = parent->p_cap_authority_invalid;
	child->p_cap_authority_pending_exec = parent->p_cap_authority_pending_exec;
	child->p_cap_authority_stripped = parent->p_cap_authority_stripped;
	child->p_cap_authority_libdirs = parent->p_cap_authority_libdirs;
}
void
cap_authority_exit(struct proc *p)
{
	struct cap_authority *old;

	PROC_LOCK(p);
	old = p->p_cap_authority;
	p->p_cap_authority = NULL;
	PROC_UNLOCK(p);
	cap_authority_drop(old);
}
void
cap_authority_cred_changed(struct proc *p, const struct ucred *old,
    const struct ucred *new)
{
	struct cap_authority *a = p->p_cap_authority;

	PROC_LOCK_ASSERT(p, MA_OWNED);
	/* A process that changes prison is never excluded (rule 5). */
	if (old->cr_prison != new->cr_prison) {
		cap_exclusion_clear_locked(p, CAPX_CLEAR_PRISON);
		/* The responsibility right too, held authority or not. */
		p->p_respset = false;
		/* The loader's directories are the old prison's. */
		p->p_cap_authority_libdirs = false;
	}
	if (a == NULL || p->p_cap_authority_invalid)
		return;
	/* UNIX credential changes do not change software authority. A prison
	 * transition invalidates it permanently, even if the process returns. */
	if (old->cr_prison != new->cr_prison) {
		p->p_cap_authority_invalid = true;
		p->p_cap_authority_generation++;
	}
}

/*
 * A process attached to a supervisor queue no longer acts with its software
 * authority.  As after a prison transition the authority stays named, so
 * the identity remains readable, and is invalid for good: an attached
 * process cannot install another, and exec selects none for it
 * (P2_NO_NEW_PRIVS).  A pending authority is stripped the same way.  Two
 * things outlast the strip: the authority's debug protection, until the
 * image is replaced (cap_authority_debug_check()), and its library
 * directories, which auth_libdir(2) keeps answering
 * (p_cap_authority_libdirs) so that a capability-mode program attached or
 * follow-committed at its exec can still load the libraries its launch
 * named: the directory descriptors, with the rights the issuer gave them,
 * and no role, no attribute, no authority.
 *
 * A process without a usable authority is left as it is.  Never sleeps;
 * the caller holds the process lock and may hold the pwddesc and filedesc
 * locks.
 *
 * A fork of the target that shares neither its descriptor table nor its
 * working-directory state can race the attach: the child may be created
 * unattached, without P2_NO_NEW_PRIVS, and still inherit this state in the
 * fork handler.  It then has no usable authority and keeps the debug
 * protection until it execs, which is harmless; the library directories do
 * not answer for it, because auth_libdir(2) requires P2_NO_NEW_PRIVS too
 * (cap_authority_libdirs_hold_locked()), so a set-id image it executes
 * never searches them.
 */
void
cap_authority_strip_locked(struct proc *p)
{
	PROC_LOCK_ASSERT(p, MA_OWNED);
	/* An attached process attributes nobody else (3.5 D1). */
	p->p_respset = false;
	if (p->p_cap_authority == NULL || p->p_cap_authority_invalid)
		return;
	p->p_cap_authority_invalid = true;
	p->p_cap_authority_pending_exec = false;
	p->p_cap_authority_stripped = true;
	p->p_cap_authority_libdirs = true;
	p->p_cap_authority_generation++;
}
/*
 * Called before image activation: privileged code needs a secure loader.
 * A process that may gain no privilege (P2_NO_NEW_PRIVS, CRED_FLAG_NOPRIVS)
 * selects no authority here, so everything decided from the selection, the
 * roles and the base exclusion included, agrees with the exec's commit.
 */
struct cap_authority *
cap_authority_exec_prepare(struct proc *p, struct vnode *image)
{
	struct cap_authority *a, *selected = NULL;

	PROC_LOCK(p);
	if ((p->p_flag & P_TRACED) != 0 ||
	    (p->p_traceflag & KTRFAC_MASK) != 0 ||
	    (p->p_flag2 & P2_NO_NEW_PRIVS) != 0 ||
	    (p->p_ucred->cr_flags & CRED_FLAG_NOPRIVS) != 0)
		goto out;
	/* Preserve an explicitly scoped managed launch of this same image. */
	a = p->p_cap_authority;
	if (a != NULL &&
	    !p->p_cap_authority_invalid &&
	    !atomic_load_acq_int(&a->revoked) &&
	    !atomic_load_acq_int(&a->issuer->revoked) &&
	    a->issuer->cred->cr_prison == p->p_ucred->cr_prison) {
		for (unsigned i = 0; i < a->nexec; i++) {
			if (a->executable[i] == image) {
				selected = a;
				cap_authority_retain(selected);
				goto out;
			}
		}
	}
	mtx_lock(&application_lock);
	LIST_FOREACH(a, &applications[application_bucket(image)], application_link) {
		if (a->executable[0] == image &&
		    a->issuer->cred->cr_prison == p->p_ucred->cr_prison &&
		    !atomic_load_acq_int(&a->revoked) &&
		    !atomic_load_acq_int(&a->issuer->revoked)) {
			selected = a;
			cap_authority_retain(selected);
			break;
		}
	}
	mtx_unlock(&application_lock);
out:
	PROC_UNLOCK(p);
	return (selected);
}

void
cap_authority_exec(struct proc *p, struct vnode *image,
    struct cap_authority *selected)
{
	struct cap_authority *a = p->p_cap_authority;

	PROC_LOCK_ASSERT(p, MA_OWNED);
	/* Called only after a successful image activation, never on failed exec. */
	/*
	 * The new image holds nothing of the authority's holder.  Stored
	 * for every process: the flag is already clear unless the process
	 * or an ancestor was attached.
	 */
	p->p_cap_authority_stripped = false;
	if (selected != NULL && !atomic_load_acq_int(&selected->revoked) &&
	    !atomic_load_acq_int(&selected->issuer->revoked) &&
	    selected->issuer->cred->cr_prison == p->p_ucred->cr_prison &&
	    (p->p_flag & P_TRACED) == 0 &&
	    (p->p_traceflag & KTRFAC_MASK) == 0 &&
	    (p->p_flag2 & P2_NO_NEW_PRIVS) == 0) {
		for (unsigned i = 0; i < selected->nexec; i++) {
			if (selected->executable[i] != image)
				continue;
			if (selected != a) {
				cap_authority_retain(selected);
				p->p_cap_authority = selected;
				p->p_cap_authority_generation++;
				cap_authority_drop(a);
			}
			p->p_cap_authority_invalid = false;
			p->p_cap_authority_pending_exec = false;
			p->p_cap_authority_libdirs = false;
			return;
		}
	}
	/*
	 * The library directories a dq(4) attach kept serve only an image the
	 * grant pins (any image for an image-less grant), as the valid grant
	 * did: the exec of another image leaves them.
	 */
	if (p->p_cap_authority_libdirs && a != NULL && a->nexec != 0) {
		unsigned i;

		for (i = 0; i < a->nexec; i++) {
			if (a->executable[i] == image)
				break;
		}
		if (i == a->nexec)
			p->p_cap_authority_libdirs = false;
	}
	if (a == NULL || a->nexec == 0 || p->p_cap_authority_invalid)
		return;
	p->p_cap_authority_invalid = true;
	p->p_cap_authority_pending_exec = false;
	p->p_cap_authority_generation++;
}

#ifdef MAC_CAPABILITY_TEST_PERMISSIVE
/*
 * Test kernels only: while positive, each exec that would leave a process
 * other than PID 1 excluded is not excluded instead, and the count drops by
 * one.  Lets a guest test start SwitchBoard under PID 1 without the Core
 * role (switchboard_role_refused_reroot.sh): the count set before a reroot
 * into Capsule is spent on the first SwitchBoard start, and the start after
 * single-user is excluded again.
 */
static int mac_capability_test_issuer_exclusion_refuse;
SYSCTL_INT(_security_cap_exclusion, OID_AUTO, test_refuse, CTLFLAG_RW,
    &mac_capability_test_issuer_exclusion_refuse, 0,
    "Test kernel only: refuse exclusion to this many more execs that "
    "would otherwise be excluded (PID 1's exec excepted)");

static bool
mac_capability_test_issuer_exclusion_refused(void)
{
	int n;

	n = atomic_load_int(&mac_capability_test_issuer_exclusion_refuse);
	do {
		if (n <= 0)
			return (false);
	} while (!atomic_fcmpset_int(
	    &mac_capability_test_issuer_exclusion_refuse, &n, n - 1));
	return (true);
}
#endif

/*
 * Will this exec leave p excluded (P2_CAP_EXCLUDED)?  Called once per
 * IS_CHECK pass by do_execve, right after the software authority for the
 * pass was selected, before any MAC policy sees the image.  The answer is
 * stored in imgp->cap_will_exclude, read by OES at AUTH_EXEC and by
 * Capability Broker exec decisions, and applied by cap_exclusion_exec() at
 * commit.  No side effects.
 *
 * Exclusion is handed on, never acquired: PID 1, or an already excluded
 * process that runs the one image its installed Core-role authority pins.
 * "selected" is what cap_authority_exec_prepare() returned for this image;
 * the prepare already refused tracing, ktrace and no_new_privs and checked
 * revocation and the issuer's prison, and an attached process is never
 * prepared.  A role authority is never a registered application
 * (grant_spec_check()), so a selected Core authority is always the
 * installed one; the identity test below states it anyway.  "interpreted"
 * is true on a pass reached through a #! script or binmisc image: such a
 * pass is never excluded (rule 4).
 */
bool
cap_exclusion_exec_will_exclude(struct proc *p, struct cap_authority *selected,
    bool attached, bool interpreted)
{
	bool excluded;

	/* Most execs: one load, no lock (the bit changes only under it). */
	if (p != initproc &&
	    (atomic_load_int(&p->p_flag2) & P2_CAP_EXCLUDED) == 0)
		return (false);
	PROC_LOCK(p);
	if (p == initproc)
		excluded = true;
	else
		excluded = !attached && !interpreted && P_CAP_EXCLUDED(p) &&
		    selected != NULL &&
		    selected == p->p_cap_authority &&
		    (selected->roles & CAP_AUTH_ROLE_CORE) != 0 &&
		    selected->nexec == 1 &&
		    (p->p_flag & P_TRACED) == 0 &&
		    (p->p_traceflag & KTRFAC_MASK) == 0 &&
		    (p->p_flag2 & P2_NO_NEW_PRIVS) == 0;
	PROC_UNLOCK(p);
#ifdef MAC_CAPABILITY_TEST_PERMISSIVE
	if (excluded && p != initproc &&
	    mac_capability_test_issuer_exclusion_refused())
		excluded = false;
#endif
	return (excluded);
}

/*
 * Is this exec an excluded launcher's start of a System-bundle unit: the
 * authority selected for the image is the process's installed managed one
 * and carries CAP_AUTH_ROLE_SYSTEM?  OES delivers such exec events
 * fail-open; an excluded process's other launches get normal treatment
 * (owner, 2026-11-20).  Called beside cap_exclusion_exec_will_exclude();
 * no side effects.
 */
bool
cap_exclusion_exec_system_launch(struct proc *p, struct cap_authority *selected)
{
	bool system;

	if ((atomic_load_int(&p->p_flag2) & P2_CAP_EXCLUDED) == 0 ||
	    selected == NULL)
		return (false);
	PROC_LOCK(p);
	system = P_CAP_EXCLUDED(p) && selected == p->p_cap_authority &&
	    (selected->roles & CAP_AUTH_ROLE_SYSTEM) != 0;
	PROC_UNLOCK(p);
	return (system);
}

/*
 * An exec predicted excluded must be completed by that image's own native
 * activation (rule 4): a script or binmisc image, or another ABI, is
 * refused with EACCES, never ENOEXEC (execvp(3) and sh(1) would re-run an
 * ENOEXEC image through /bin/sh).  PID 1 is exempt.
 */
int
cap_exclusion_refused_interp(struct proc *p)
{

	counter_u64_add(cap_exclusion_cnt_refused_interp, 1);
	SDT_PROBE3(cap_exclusion, , , refuse, p->p_pid, CAPX_R_INTERP, EACCES);
	return (EACCES);
}

int
cap_exclusion_exec_check_abi(struct image_params *imgp, struct sysentvec *sv)
{

	if (!imgp->cap_will_exclude || imgp->proc == initproc ||
	    (sv->sv_flags & SV_ABI_MASK) == SV_ABI_FREEBSD)
		return (0);
	counter_u64_add(cap_exclusion_refused_abi, 1);
	SDT_PROBE3(cap_exclusion, , , refuse, imgp->proc->p_pid, CAPX_R_ABI,
	    EACCES);
	return (EACCES);
}

/*
 * Apply the base-exclusion decision of this exec.  Called once, right
 * after cap_authority_exec(), with PROC_LOCK held.  The decision is the
 * one cap_exclusion_exec_will_exclude() made before IS_CHECK; nothing
 * that predicate reads can change while P_INEXEC is set: p_candebug()
 * refuses an exec'ing target, so neither ptrace nor ktrace can start;
 * PT_TRACE_ME needs this, single-threaded, thread; DQ_IOC_ATTACH refuses
 * P_INEXEC; and a Capability Broker never attaches an exec predicted
 * excluded.  Only a revocation can race; the process then runs excluded
 * with an invalidated authority, the state of a Core daemon whose issuer
 * was revoked after it started (Q9).
 */
void
cap_exclusion_exec(struct proc *p, struct image_params *imgp)
{

	PROC_LOCK_ASSERT(p, MA_OWNED);
	/*
	 * Really attached (dq-supervision-follows-responsibility.md 3.2,
	 * L12): a follow-pending exec is attached by now, and was never Core
	 * (do_execve's dq_attached).
	 */
	if (imgp->cap_will_exclude) {
		KASSERT(p == initproc || ((p->p_flag & P_TRACED) == 0 &&
		    (p->p_traceflag & KTRFAC_MASK) == 0 &&
		    !dqres_cred_change_refused(p) && imgp->authority_setid),
		    ("cap_exclusion_exec: excluded exec became traced, "
		    "attached or lost its authority"));
		p->p_flag2 |= P2_CAP_EXCLUDED;
		counter_u64_add(cap_exclusion_granted, 1);
	} else
		p->p_flag2 &= ~P2_CAP_EXCLUDED;
	/*
	 * The exec guard's binding right (capability-broker-rules.md 4.3
	 * item 2): an excluded image whose authority carries the role.
	 * Replaced by every exec, never inherited (fork clears it).
	 */
	p->p_execguard = imgp->cap_will_exclude &&
	    (imgp->authority_roles & CAP_AUTH_ROLE_EXECGUARD) != 0;
	/*
	 * The responsibility right (kernel-identity-and-coalitions.md 3.5
	 * D1): the role of the authority this exec selected, excluded or
	 * not, kept when the process drops the authority (auth_clear(2):
	 * switchboard, oes-core-exemption.md 1.12).  Replaced by every exec,
	 * never inherited (fork clears it).
	 */
	p->p_respset =
	    (imgp->authority_roles & CAP_AUTH_ROLE_RESPONSIBILITY) != 0;
	SDT_PROBE2(cap_exclusion, , , exec, p->p_pid, imgp->cap_will_exclude);
}

static COUNTER_U64_DEFINE_EARLY(cap_exclusion_refused_debug);
SYSCTL_COUNTER_U64(_security_cap_exclusion, OID_AUTO, refused_debug,
    CTLFLAG_RD, &cap_exclusion_refused_debug,
    "Debug requests refused by base exclusion");
#ifdef MAC_CAPABILITY_TEST_PERMISSIVE
/*
 * Test kernels only (options MAC_CAPABILITY_TEST_PERMISSIVE, a row of the
 * test-kernel option ledger: never published).  On every other kernel
 * there is no way, at run time or by a loader tunable, for a process that
 * is not excluded to debug an excluded one (rev 3 delta 3.3).
 */
static bool mac_capability_test_issuer_exclusion_debug;
SYSCTL_BOOL(_security_cap_exclusion, OID_AUTO, debug_allowed, CTLFLAG_RDTUN,
    &mac_capability_test_issuer_exclusion_debug, 0,
    "Test kernel only: processes that are not excluded may debug excluded "
    "ones (an attach clears the target's exclusion)");
#endif

/*
 * May td debug, trace or pull from p (p_candebug(9), after the MAC hook)?
 * An excluded process is refused to every actor that is not excluded
 * itself, root included (EPERM).  Inside DQ_IOC_ATTACH, and a self follow
 * of responsibility_set(2) (dq-supervision-follows-responsibility.md 3.3,
 * R-D7, L2), the attach decides for itself, more narrowly
 * (cap_exclusion_attach_check()), and p_cancontrol()'s dq clause
 * (dqres_control_check()) is skipped as well; ptrace, ktrace and procfs
 * never reach here with TDP2_DQ_ATTACH set.  Inspection
 * (p_caninspect(9): memory map, auxv, kernel stack, USDT) is not refused.
 * PROC_LOCK(p) held; the actor's own p_flag2 is read unlocked: it is the
 * caller's process.
 */
int
cap_exclusion_debug_check(struct thread *td, struct proc *p)
{

	PROC_LOCK_ASSERT(p, MA_OWNED);
	if (__predict_true(!P_CAP_EXCLUDED(p)))
		return (0);
	/*
	 * Among excluded processes only a parent may debug its own child that
	 * has not executed an image (owner, 2026-11-20): Core daemons cannot
	 * debug each other, PID 1 or switchboard.  p_pptr may be read with
	 * p's lock.
	 */
	if ((atomic_load_int(&td->td_proc->p_flag2) & P2_CAP_EXCLUDED) != 0 &&
	    p->p_pptr == td->td_proc && (p->p_flag & P_EXEC) == 0)
		return (0);
	if ((td->td_pflags2 & TDP2_DQ_ATTACH) != 0)
		return (0);
#ifdef MAC_CAPABILITY_TEST_PERMISSIVE
	if (mac_capability_test_issuer_exclusion_debug)
		return (0);
#endif
	counter_u64_add(cap_exclusion_refused_debug, 1);
	SDT_PROBE3(cap_exclusion, , , refuse, p->p_pid, CAPX_R_DEBUG, EPERM);
	return (EPERM);
}

static COUNTER_U64_DEFINE_EARLY(cap_exclusion_refused_attach);
SYSCTL_COUNTER_U64(_security_cap_exclusion, OID_AUTO, refused_attach,
    CTLFLAG_RD, &cap_exclusion_refused_attach,
    "Capability Broker attaches refused by base exclusion");

/*
 * May DQ_IOC_ATTACH attach the excluded p?  PROC_LOCK(p) held.  An
 * attachable process has not exec'd (P_EXEC; dqres_attach's EBUSY test),
 * so an excluded target is a fork child of an excluded process still
 * running that process's code.  Only that process may hand it to a
 * Capability Broker: by attaching it itself, or (LA-1k) through an attach
 * token it minted from the child's shield.  An exec'd excluded target (a
 * running Core daemon) is EPERM even to an excluded actor.  The attach
 * clears the target's exclusion (dqres_attach()).
 */
int
cap_exclusion_attach_check(struct thread *td, struct proc *p)
{

	PROC_LOCK_ASSERT(p, MA_OWNED);
	if (__predict_true(!P_CAP_EXCLUDED(p)))
		return (0);
	if (p != initproc && (p->p_flag & P_EXEC) == 0) {
		/* p_pptr may be read with either the proctree or p's lock. */
		if ((atomic_load_int(&td->td_proc->p_flag2) &
		    P2_CAP_EXCLUDED) != 0 && p->p_pptr == td->td_proc)
			return (0);
		/* LA-1k adds the attach-token clause here (oes-core-exemption.md 3.9.1). */
	}
	counter_u64_add(cap_exclusion_refused_attach, 1);
	SDT_PROBE3(cap_exclusion, , , refuse, p->p_pid, CAPX_R_ATTACH, EPERM);
	return (EPERM);
}

/*
 * Clear exclusion for a reason other than an exec (CAPX_CLEAR_*): tracing,
 * a prison change, a Capability Broker attach.  PROC_LOCK held.
 */
void
cap_exclusion_clear_locked(struct proc *p, int reason)
{

	PROC_LOCK_ASSERT(p, MA_OWNED);
	if (!P_CAP_EXCLUDED(p))
		return;
	p->p_flag2 &= ~P2_CAP_EXCLUDED;
	SDT_PROBE2(cap_exclusion, , , clear, p->p_pid, reason);
}

int
cap_authority_check(struct thread *td, struct cap_authority *bound)
{
	int error;

	if (bound == NULL)
		return (0); /* An explicitly unbound bearer capability. */
	PROC_LOCK(td->td_proc);
	error = cap_authority_check_locked(td->td_proc, bound);
	PROC_UNLOCK(td->td_proc);
	return (error);
}

/*
 * Revoke an issuer: its grants and its executable catalogue.  The first
 * caller does the work and returns true; a later one (the last close after
 * a test issuer was revoked by the anchor) returns false.  The flag is set
 * under application_lock, which serialises it against grant_register()'s
 * check and insert.
 */
static bool
issuer_revoke(struct authority_issuer *issuer)
{
	struct cap_authority *a, *next;
	LIST_HEAD(, cap_authority) removed = LIST_HEAD_INITIALIZER(removed);

	mtx_lock(&application_lock);
	if (!atomic_cmpset_int(&issuer->revoked, 0, 1)) {
		mtx_unlock(&application_lock);
		return (false);
	}
	revocation_revoke(issuer->rv);
	for (unsigned i = 0; i < AUTH_APP_BUCKETS; i++) {
		LIST_FOREACH_SAFE(a, &applications[i], application_link, next) {
			if (a->issuer != issuer)
				continue;
			application_remove_locked(a);
			LIST_INSERT_HEAD(&removed, a, application_link);
		}
	}
	mtx_unlock(&application_lock);
	while ((a = LIST_FIRST(&removed)) != NULL) {
		LIST_REMOVE(a, application_link);
		cap_authority_drop(a);
	}
	return (true);
}

static int
issuer_close(struct file *fp, struct thread *td __unused)
{
	struct authority_issuer *issuer = fp->f_data;

	/* Losing the issuer revokes grants and removes its executable catalogue. */
	(void)issuer_revoke(issuer);
	issuer_drop(issuer);
	return (0);
}

static int
grant_close(struct file *fp, struct thread *td __unused)
{

	cap_authority_drop(fp->f_data);
	return (0);
}

static int
authority_stat(struct file *fp __unused, struct stat *st,
    struct ucred *cred __unused)
{

	bzero(st, sizeof(*st));
	st->st_mode = S_IFREG | 0400;
	return (0);
}

static int
issuer_fill_kinfo(struct file *fp __unused, struct kinfo_file *kif,
    struct filedesc *fdp __unused)
{

	kif->kf_type = KF_TYPE_AUTHISSUER;
	return (0);
}

static int
grant_fill_kinfo(struct file *fp __unused, struct kinfo_file *kif,
    struct filedesc *fdp __unused)
{

	kif->kf_type = KF_TYPE_LAUNCHGRANT;
	return (0);
}

static struct fileops issuer_ops = {
	.fo_read = invfo_rdwr, .fo_write = invfo_rdwr,
	.fo_truncate = invfo_truncate, .fo_ioctl = invfo_ioctl,
	.fo_poll = invfo_poll, .fo_kqfilter = invfo_kqfilter,
	.fo_stat = authority_stat, .fo_close = issuer_close,
	.fo_chmod = invfo_chmod, .fo_chown = invfo_chown,
	.fo_sendfile = invfo_sendfile, .fo_cmp = file_kcmp_generic,
	.fo_fill_kinfo = issuer_fill_kinfo,
	.fo_flags = DFLAG_PASSABLE,
};

/*
 * DFLAG_PASSABLE only so that fork(2) can copy the descriptor at all
 * (fdcopy_internal()); every transfer is refused by the CAP_XFER_NONE state
 * a grant descriptor is created with (grant_mint()), and states only ever
 * tighten.
 */
static struct fileops grant_ops = {
	.fo_read = invfo_rdwr, .fo_write = invfo_rdwr,
	.fo_truncate = invfo_truncate, .fo_ioctl = invfo_ioctl,
	.fo_poll = invfo_poll, .fo_kqfilter = invfo_kqfilter,
	.fo_stat = authority_stat, .fo_close = grant_close,
	.fo_chmod = invfo_chmod, .fo_chown = invfo_chown,
	.fo_sendfile = invfo_sendfile, .fo_cmp = file_kcmp_generic,
	.fo_fill_kinfo = grant_fill_kinfo,
	.fo_flags = DFLAG_PASSABLE,
};

static int
get_object(struct thread *td, int fd, const struct fileops *ops,
    uint64_t right, struct file **fp)
{
	cap_rights_t rights;
	int error;

	error = fget(td, fd, cap_rights_init(&rights, right), fp);
	if (error != 0)
		return (error);
	if ((*fp)->f_ops != ops) {
		fdrop(*fp, td);
		return (EINVAL);
	}
	return (0);
}

/*
 * The issuer named by fd, with CAP_WRITE, usable by td: in td's prison and
 * not revoked (else EPERM).
 */
static int
get_issuer(struct thread *td, int fd, struct file **fp)
{
	struct authority_issuer *issuer;
	int error;

	error = get_object(td, fd, &issuer_ops, CAP_WRITE, fp);
	if (error != 0)
		return (error);
	issuer = (*fp)->f_data;
	if (issuer->cred->cr_prison != td->td_ucred->cr_prison ||
	    atomic_load_acq_int(&issuer->revoked)) {
		fdrop(*fp, td);
		return (EPERM);
	}
	return (0);
}

bool
cap_authority_issuer_binds_system(struct thread *td, struct file *fp)
{
	struct authority_issuer *issuer;

	if (fp->f_ops != &issuer_ops)
		return (false);
	issuer = fp->f_data;
	if (issuer->cred->cr_prison != td->td_ucred->cr_prison ||
	    atomic_load_acq_int(&issuer->revoked) != 0)
		return (false);
#ifdef MAC_CAPABILITY_TEST_PERMISSIVE
	/* Set before the issuer is published, never changed. */
	if (issuer->test_made)
		return (false);
#endif
	return (true);
}

/* Capture ownership, not an endpoint lifetime. No descriptor survives this
 * function. The destination must be unpublished and have no owned reference. */
int
cap_authority_binding_acquire(struct thread *td, int issuer_fd, int token_fd,
    uint64_t uniqueid, uint64_t imageid, struct cap_authority_binding *binding)
{
	struct file *issuer, *token;
	struct cap_authority *authority;
	int error;

	bzero(binding, sizeof(*binding));
	if ((uniqueid == 0) != (imageid == 0))
		return (EINVAL);
	error = get_object(td, issuer_fd, &issuer_ops, CAP_WRITE, &issuer);
	if (error != 0)
		return (error);
	error = get_object(td, token_fd, &grant_ops, CAP_FSTAT, &token);
	if (error == 0) {
		authority = token->f_data;
		if (authority->issuer != issuer->f_data ||
		    atomic_load_acq_int(&authority->issuer->revoked) ||
		    authority->issuer->cred->cr_prison != td->td_ucred->cr_prison)
			error = EPERM;
		else {
			cap_authority_retain(authority);
			binding->authority = authority;
			binding->process_uniqueid = uniqueid;
			binding->process_imageid = imageid;
		}
		fdrop(token, td);
	}
	fdrop(issuer, td);
	return (error);
}

void
cap_authority_binding_release(struct cap_authority_binding *binding)
{
	struct cap_authority *authority = binding->authority;

	bzero(binding, sizeof(*binding));
	cap_authority_drop(authority);
}

/* The issuer binds before delivering the capability. The process's
 * uniqueid distinguishes fork descendants; its image id distinguishes execs
 * (audit_token(3)).
 * Neither UNIX credentials nor re-executing the same approved image can match
 * another invocation. Software authority and its revocation remain required. */
int
cap_authority_binding_check_locked(struct proc *p,
    const struct cap_authority_binding *binding)
{
	int error;

	PROC_LOCK_ASSERT(p, MA_OWNED);
	error = cap_authority_check_locked(p, binding->authority);
	if (error == 0 && binding->process_uniqueid != 0 &&
	    (p->p_uniqueid != binding->process_uniqueid ||
	    p->p_ucred->cr_imageid != binding->process_imageid))
		error = EPERM;
	return (error);
}

bool
cap_authority_binding_matches(const struct cap_authority_binding *binding,
    const struct cap_authority_stamp *stamp, uint64_t uniqueid, uint64_t imageid)
{
	return (cap_authority_matches_stamp(binding->authority, stamp) &&
	    (binding->process_uniqueid == 0 ||
	    (binding->process_uniqueid == uniqueid &&
	    binding->process_imageid == imageid)));
}

/*
 * The role bits this kernel accepts.  Kept out of the header: it grows, and
 * userland learns what a running kernel accepts from EINVAL.  The retired
 * value is never accepted again.
 */
#define	CAP_AUTH_ROLES_ACCEPTED						\
	(CAP_AUTH_ROLE_DQ_SUPERVISOR | CAP_AUTH_ROLE_DQ_EXECATTACH |	\
	CAP_AUTH_ROLE_CORE | CAP_AUTH_ROLE_EXECGUARD | CAP_AUTH_ROLE_SYSTEM |	\
	CAP_AUTH_ROLE_RESPONSIBILITY)
CTASSERT((CAP_AUTH_ROLES_ACCEPTED & CAP_AUTH_FLAG_RETIRED_FIXED_UID) == 0);

/*
 * The shape of a mint request, before any descriptor is examined (EINVAL):
 * one mode; a role, or registration, only for exactly one image; library
 * directories only for a grant that pins images.
 */
static int
grant_spec_check(const struct launch_grant_spec *spec)
{

	if (spec->version != LAUNCH_GRANT_VERSION ||
	    (spec->mode != LG_SINGLE_USE && spec->mode != LG_REGISTERED) ||
	    spec->nimages > LAUNCH_GRANT_IMAGES_MAX ||
	    spec->nlibdirs > LAUNCH_GRANT_LIBDIRS_MAX ||
	    (spec->role & ~CAP_AUTH_ROLES_ACCEPTED) != 0)
		return (EINVAL);
	if (spec->role != 0 && spec->nimages != 1)
		return (EINVAL);
	if (spec->mode == LG_REGISTERED &&
	    (spec->nimages != 1 || spec->role != 0))
		return (EINVAL);
	if (spec->nlibdirs != 0 && spec->nimages == 0)
		return (EINVAL);
	return (0);
}

/*
 * Enter a, an LG_REGISTERED grant not yet published, in the application
 * table.  The table takes a reference.  An issuer revoked meanwhile (EPERM)
 * is checked under application_lock, which issuer_revoke() holds while it
 * sets the flag and empties the table of the issuer's grants.
 */
static int
grant_register(struct cap_authority *a)
{
	struct cap_authority *other;
	unsigned bucket;
	int error;

	error = 0;
	bucket = application_bucket(a->executable[0]);
	mtx_lock(&application_lock);
	if (atomic_load_acq_int(&a->issuer->revoked))
		error = EPERM;
	else if (application_count == AUTH_APP_MAX)
		error = ENOSPC;
	else {
		LIST_FOREACH(other, &applications[bucket], application_link) {
			if (other->executable[0] == a->executable[0] &&
			    other->issuer->cred->cr_prison ==
			    a->issuer->cred->cr_prison) {
				error = EEXIST;
				break;
			}
		}
	}
	if (error == 0) {
		cap_authority_retain(a);
		a->registered = true;
		LIST_INSERT_HEAD(&applications[bucket], a, application_link);
		application_count++;
	}
	mtx_unlock(&application_lock);
	return (error);
}

/* Revoke a: it selects nothing from now on, and leaves the table. */
static void
grant_revoke(struct cap_authority *a)
{
	struct cap_authority *old;

	mtx_lock(&application_lock);
	atomic_store_rel_int(&a->revoked, 1);
	revocation_revoke(a->rv);
	old = a->registered ? a : NULL;
	if (old != NULL)
		application_remove_locked(old);
	mtx_unlock(&application_lock);
	cap_authority_drop(old);
}

/*
 * auth_grant(2).  The whole grant is built before it is published: images
 * pinned (text references, so that neither identity nor contents change
 * while a grant can select them), library directories held with the
 * rights the caller had, then, for LG_REGISTERED, the application table
 * entered, then the descriptor installed close-on-exec (locked),
 * close-on-fork after one fork (CAP_CLOFORK_ONCE: the issuer's launch
 * child, which installs it) and never transferable (CAP_XFER_NONE).
 * Nothing in it changes afterwards.
 */
static int
grant_mint(struct thread *td, int issuer_fd,
    const struct launch_grant_spec *spec)
{
	static const struct fdinstall_prop properties = {
		.fip_xfer_state = CAP_XFER_NONE,
		.fip_cloexec_state = CAP_CLOEXEC_LOCKED,
		.fip_clofork_state = CAP_CLOFORK_ONCE,
	};
	struct vnode *images[LAUNCH_GRANT_IMAGES_MAX];
	struct file *dirs[LAUNCH_GRANT_LIBDIRS_MAX];
	struct filecaps dircaps[LAUNCH_GRANT_LIBDIRS_MAX];
	struct authority_issuer *issuer;
	struct cap_authority *a;
	struct file *ifp, *fresh;
	struct vnode *vp;
	cap_rights_t rights;
	uint64_t identity;
	unsigned nimages, ndirs;
	int error, fd;

	error = grant_spec_check(spec);
	if (error != 0)
		return (error);
	error = get_issuer(td, issuer_fd, &ifp);
	if (error != 0)
		return (error);
	issuer = ifp->f_data;
	nimages = ndirs = 0;
	for (; nimages < spec->nimages; nimages++) {
		error = fgetvp_exec(td, spec->image_fds[nimages],
		    &cap_fexecve_rights, &vp);
		if (error != 0)
			goto out;
		if (vp->v_type != VREG) {
			vrele(vp);
			error = EINVAL;
			goto out;
		}
		vn_lock(vp, LK_EXCLUSIVE | LK_RETRY);
		if (nimages == 0)
			AUDIT_ARG_VNODE1(vp);	/* the first image pinned */
		error = vn_text_pin_supported(vp) ? VOP_SET_TEXT(vp) :
		    EOPNOTSUPP;
		VOP_UNLOCK(vp);
		if (error != 0) {
			vrele(vp);
			goto out;
		}
		images[nimages] = vp;
	}
	for (; ndirs < spec->nlibdirs; ndirs++) {
		error = fget_cap(td, spec->libdir_fds[ndirs],
		    cap_rights_init(&rights, CAP_LOOKUP), NULL, &dirs[ndirs],
		    &dircaps[ndirs]);
		if (error != 0)
			goto out;
		if (dirs[ndirs]->f_type != DTYPE_VNODE ||
		    dirs[ndirs]->f_vnode->v_type != VDIR ||
		    (dirs[ndirs]->f_flag & FREAD) == 0 ||
		    (dirs[ndirs]->f_flag & FWRITE) != 0) {
			fdrop(dirs[ndirs], td);
			filecaps_free(&dircaps[ndirs]);
			error = EINVAL;
			goto out;
		}
	}
	/* Collision-free, never reused; exhaustion is final. */
	identity = next_identity(&issuer->next);
	if (identity == 0) {
		error = EOVERFLOW;
		goto out;
	}
	error = falloc_noinstall(td, &fresh);
	if (error != 0)
		goto out;
	a = malloc(sizeof(*a), M_CAP_AUTHORITY, M_WAITOK | M_ZERO);
	refcount_init(&a->refs, 1);	/* the file's */
	TASK_INIT(&a->cleanup, 0, authority_free, a);
	a->issuer = issuer;
	refcount_acquire(&issuer->refs);
	a->rv = revocation_alloc(issuer->rv);
	a->identity = identity;
	a->mode = spec->mode;
	a->roles = spec->role;
	memcpy(a->executable, images, nimages * sizeof(images[0]));
	a->nexec = nimages;
	for (unsigned i = 0; i < ndirs; i++) {
		a->libdirs[i] = dirs[i];
		filecaps_move(&dircaps[i], &a->libcaps[i]);
	}
	a->nlibdirs = ndirs;
	nimages = ndirs = 0;	/* the grant owns them now */
	/* From here the file's last close frees the grant. */
	finit(fresh, FREAD, DTYPE_LAUNCHGRANT, a, &grant_ops);
	if (a->mode == LG_REGISTERED) {
		/* Never installable: auth_install(2) refuses the mode. */
		atomic_store_rel_int(&a->consumed, 1);
		error = grant_register(a);
		if (error != 0) {
			fdrop(fresh, td);
			goto out;
		}
	}
	error = finstall_prop(td, fresh, &fd, O_CLOEXEC, NULL, &properties);
	if (error != 0) {
		/* Registered: it may already have selected an exec. */
		if (a->registered)
			grant_revoke(a);
	} else
		td->td_retval[0] = fd;
	fdrop(fresh, td);
out:
	while (ndirs != 0) {
		ndirs--;
		fdrop(dirs[ndirs], td);
		filecaps_free(&dircaps[ndirs]);
	}
	while (nimages != 0) {
		vp = images[--nimages];
		vn_lock(vp, LK_EXCLUSIVE | LK_RETRY);
		VOP_UNSET_TEXT_CHECKED(vp);
		vput(vp);
	}
	fdrop(ifp, td);
	return (error);
}

int
sys_auth_grant(struct thread *td, struct auth_grant_args *uap)
{
	struct launch_grant_spec spec;
	int error;

	AUDIT_ARG_FD(uap->issuer_fd);
	error = copyin(uap->spec, &spec, sizeof(spec));
	if (error != 0)
		return (error);
	/* What the grant would carry: its role and its mode. */
	AUDIT_ARG_VALUE(spec.role);
	AUDIT_ARG_CMD(spec.mode);
	return (grant_mint(td, uap->issuer_fd, &spec));
}

/*
 * auth_issuer(2).  The issuer is a boot trust anchor, not a superuser
 * privilege: only PID 1 creates one, never a jailed process.  A kernel built
 * with options MAC_CAPABILITY_TEST_PERMISSIVE also creates test issuers,
 * under the conditions of mac_capability_test_issuer_check(), until PID 1's
 * own attempt anchors the boot.
 */
int
sys_auth_issuer(struct thread *td, struct auth_issuer_args *uap)
{
	struct authority_issuer *issuer;
	struct file *fresh;
	uint64_t identity = 0;
	bool test = false;
	int error, fd;
	int reason __unused;	/* SDT only: unused without KDTRACE_HOOKS */

	AUDIT_ARG_FFLAGS(uap->flags);
	if (uap->flags != 0)
		return (EINVAL);
	if (jailed(td->td_ucred)) {
		reason = CAP_AUTH_ISSUER_R_JAILED;
		error = EPERM;
		goto out;
	}
	if (td->td_proc == initproc) {
		reason = CAP_AUTH_ISSUER_R_INIT;
#ifdef MAC_CAPABILITY_TEST_PERMISSIVE
		/* The attempt anchors, whether or not it succeeds. */
		mac_capability_test_issuer_anchor();
		error = mac_capability_test_issuer_fail_take();
		if (error != 0) {
			reason = error == ENOSPC ? CAP_AUTH_ISSUER_R_NOSPC :
			    CAP_AUTH_ISSUER_R_RESOURCE;
			goto out;
		}
#endif
	} else {
#ifdef MAC_CAPABILITY_TEST_PERMISSIVE
		error = mac_capability_test_issuer_check(td, &reason);
		if (error != 0)
			goto out;
		reason = CAP_AUTH_ISSUER_R_TEST;
		test = true;
#else
		reason = CAP_AUTH_ISSUER_R_NOT_INIT;
		error = EPERM;
		goto out;
#endif
	}
	/* Snapshot comparison needs collision-free identity, not a secret.
	 * Consume IDs even on allocation failure; never wrap or reuse. */
	identity = next_identity(&issuer_sequence);
	if (identity == 0) {
		reason = CAP_AUTH_ISSUER_R_NOSPC;
		error = ENOSPC;
		goto out;
	}
	error = falloc_noinstall(td, &fresh);
	if (error != 0) {
		reason = CAP_AUTH_ISSUER_R_RESOURCE;
		goto refused;
	}
	issuer = malloc(sizeof(*issuer), M_CAP_AUTHORITY, M_WAITOK | M_ZERO);
	refcount_init(&issuer->refs, 1);
	issuer->rv = revocation_alloc(NULL);
	issuer->cred = crhold(td->td_ucred);
	TASK_INIT(&issuer->cleanup, 0, issuer_free, issuer);
	issuer->identity = identity;
#ifdef MAC_CAPABILITY_TEST_PERMISSIVE
	if (test && mac_capability_test_issuer_link(issuer) != 0) {
		/* Anchored since the check: never visible, freed here. */
		issuer_free(issuer, 0);
		fdrop(fresh, td);
		reason = CAP_AUTH_ISSUER_R_ANCHORED;
		error = EPERM;
		goto refused;
	}
#endif
	finit(fresh, FREAD | FWRITE, DTYPE_AUTHISSUER, issuer, &issuer_ops);
	/*
	 * An anchor from here on revokes the issuer; the descriptor installed
	 * is then revoked and inert.  A failed install closes the file, which
	 * revokes and drops the issuer.
	 */
	error = finstall(td, fresh, &fd, O_CLOEXEC, NULL);
	fdrop(fresh, td);
	if (error != 0) {
		reason = CAP_AUTH_ISSUER_R_RESOURCE;
		goto refused;
	}
	td->td_retval[0] = fd;
	/*
	 * PID 1 has an issuer for the service manager it starts: the
	 * system route becomes the default route of this boot (channel(4)).
	 */
	if (!test)
		chan_sysroute_arm();
	SDT_PROBE5(mac_capability, , , issuer__decision, identity,
	    CAP_AUTH_ISSUER_O_ALLOW, reason, 0, 0);
	if (test)
		log(LOG_WARNING, "mac_capability: TEST MODE: pid %d (%s) "
		    "created authority issuer %ju off PID 1\n",
		    td->td_proc->p_pid, td->td_proc->p_comm,
		    (uintmax_t)identity);
	return (0);
refused:
	identity = 0;
out:
	SDT_PROBE5(mac_capability, , , issuer__decision, identity,
	    CAP_AUTH_ISSUER_O_DENY, reason, 0, error);
	return (error);
}

/*
 * auth_install(2): take a single-use grant into the caller, pending until
 * the caller executes an image the grant pins (valid at once for a grant
 * that pins none).  The grant travels with a credential of its own, so
 * that it can be read without the process lock (see
 * mac_capability_cred_set_authority()); crcopysafe() may drop the lock:
 * copy before testing.
 */
int
sys_auth_install(struct thread *td, struct auth_install_args *uap)
{
	struct ucred *newcred, *oldcred;
	struct cap_authority *a, *old;
	struct proc *p = td->td_proc;
	struct file *fp;
	int error;

	AUDIT_ARG_FD(uap->grant_fd);
	error = get_object(td, uap->grant_fd, &grant_ops, CAP_WRITE, &fp);
	if (error != 0)
		return (error);
	a = fp->f_data;
	if (a->mode != LG_SINGLE_USE) {
		fdrop(fp, td);
		return (EINVAL);
	}
	old = NULL;
	newcred = crget();
	PROC_LOCK(p);
	oldcred = crcopysafe(p, newcred);
	if ((p->p_flag & P_TRACED) != 0 ||
	    (p->p_traceflag & KTRFAC_MASK) != 0 ||
	    /*
	     * I5 (D137): no authority for an attached process.  Really
	     * attached (dq-supervision-follows-responsibility.md 3.2, L12):
	     * a follow-pending launcher child may install a grant; its exec
	     * runs as attached and selects none.
	     */
	    dqres_cred_change_refused(p) ||
	    atomic_load_acq_int(&a->revoked) ||
	    atomic_load_acq_int(&a->issuer->revoked) ||
	    a->issuer->cred->cr_prison != p->p_ucred->cr_prison)
		error = EPERM;
	else if (!atomic_cmpset_acq_int(&a->consumed, 0, 1))
		error = EALREADY;
	if (error == 0) {
		refcount_acquire(&a->refs);
		old = p->p_cap_authority;
		p->p_cap_authority = a;
		p->p_cap_authority_invalid = false;
		p->p_cap_authority_pending_exec = a->nexec != 0;
		p->p_cap_authority_stripped = false;
		p->p_cap_authority_libdirs = false;
		p->p_cap_authority_generation++;
		mac_capability_cred_set_authority(newcred, p);
		proc_set_cred(p, newcred);
		newcred = NULL;
	}
	PROC_UNLOCK(p);
	fdrop(fp, td);
	cap_authority_drop(old);
	crfree(newcred != NULL ? newcred : oldcred);
	return (error);
}

/* auth_clear(2): the caller holds no grant afterwards.  Never fails. */
int
sys_auth_clear(struct thread *td, struct auth_clear_args *uap __unused)
{
	struct ucred *newcred, *oldcred;
	struct cap_authority *old;
	struct proc *p = td->td_proc;

	newcred = crget();
	PROC_LOCK(p);
	oldcred = crcopysafe(p, newcred);
	old = p->p_cap_authority;
	p->p_cap_authority = NULL;
	p->p_cap_authority_invalid = false;
	p->p_cap_authority_pending_exec = false;
	p->p_cap_authority_stripped = false;
	p->p_cap_authority_libdirs = false;
	p->p_cap_authority_generation++;
	mac_capability_cred_set_authority(newcred, p);
	proc_set_cred(p, newcred);
	PROC_UNLOCK(p);
	cap_authority_drop(old);
	crfree(oldcred);
	return (0);
}

/* auth_revoke(2).  Revoking a revoked grant succeeds and changes nothing. */
int
sys_auth_revoke(struct thread *td, struct auth_revoke_args *uap)
{
	struct cap_authority *a;
	struct file *ifp, *gfp;
	int error;

	AUDIT_ARG_FD(uap->grant_fd);
	AUDIT_ARG_VALUE(uap->issuer_fd);
	error = get_object(td, uap->issuer_fd, &issuer_ops, CAP_WRITE, &ifp);
	if (error != 0)
		return (error);
	error = get_object(td, uap->grant_fd, &grant_ops, CAP_FSTAT, &gfp);
	if (error != 0) {
		fdrop(ifp, td);
		return (error);
	}
	a = gfp->f_data;
	if (a->issuer != ifp->f_data ||
	    a->issuer->cred->cr_prison != td->td_ucred->cr_prison)
		error = EPERM;
	else
		grant_revoke(a);
	fdrop(gfp, td);
	fdrop(ifp, td);
	return (error);
}

/*
 * auth_grant_info(2).  valid: the grant can still be selected by an exec
 * (neither it nor its issuer revoked).  generation is 0: it belongs to a
 * process (auth_self(2)).
 */
int
sys_auth_grant_info(struct thread *td, struct auth_grant_info_args *uap)
{
	struct launch_grant_info info;
	struct file *fp;
	int error;

	AUDIT_ARG_FD(uap->grant_fd);
	error = get_object(td, uap->grant_fd, &grant_ops, CAP_FSTAT, &fp);
	if (error != 0)
		return (error);
	grant_describe(fp->f_data, &info);
	info.valid = !info.revoked;
	fdrop(fp, td);
	return (copyout(&info, uap->info, sizeof(info)));
}

/* auth_self(2): ENOENT when the caller holds no grant, pending or not. */
int
sys_auth_self(struct thread *td, struct auth_self_args *uap)
{
	struct launch_grant_info info;

	PROC_LOCK(td->td_proc);
	grant_self_locked(td->td_proc, &info);
	PROC_UNLOCK(td->td_proc);
	if (info.mode == 0)
		return (ENOENT);
	return (copyout(&info, uap->info, sizeof(info)));
}

/*
 * The authority a dq(4) attach invalidated (D336), held for its library
 * directories only: an exec attached or follow-committed at its commit runs
 * with no software authority, no role and no attribute, and P2_NO_NEW_PRIVS,
 * but its loader still finds the libraries the launch named.  Only the
 * state D336 leaves is served: P2_NO_NEW_PRIVS set (a fork racing the
 * attach can inherit the flag without it, cap_authority_strip_locked()),
 * and an image the grant pins (cap_authority_exec()).  NULL when p has
 * none, lacks P2_NO_NEW_PRIVS, or when the grant or its issuer was revoked
 * or p changed prison since.  PROC_LOCK(p) held.
 *
 * The places that clear p_cap_authority_libdirs (a prison change,
 * auth_install(2), auth_clear(2), an exec of an unpinned image or one that
 * installs a grant) are backed by the live checks here: a revoked grant or
 * issuer, another prison or a missing P2_NO_NEW_PRIVS answers NULL
 * whatever the flag says.
 */
static struct cap_authority *
cap_authority_libdirs_hold_locked(struct proc *p)
{
	struct cap_authority *a = p->p_cap_authority;

	PROC_LOCK_ASSERT(p, MA_OWNED);
	if (a == NULL || !p->p_cap_authority_libdirs ||
	    (p->p_flag2 & P2_NO_NEW_PRIVS) == 0 ||
	    atomic_load_acq_int(&a->revoked) ||
	    atomic_load_acq_int(&a->issuer->revoked) ||
	    a->issuer->cred->cr_prison != p->p_ucred->cr_prison)
		return (NULL);
	cap_authority_retain(a);
	return (a);
}

/*
 * auth_libdir(2): a fresh close-on-exec descriptor for library directory
 * index of the caller's valid grant, or of the grant a dq(4) attach
 * stripped (cap_authority_libdirs_hold_locked()), with the rights the
 * issuer held, as rtld(1) reads them (never from the environment).
 */
int
sys_auth_libdir(struct thread *td, struct auth_libdir_args *uap)
{
	struct cap_authority *a;
	struct filecaps caps;
	int error, fd;

	AUDIT_ARG_VALUE(uap->index);
	if (uap->index >= LAUNCH_GRANT_LIBDIRS_MAX)
		return (EINVAL);
	PROC_LOCK(td->td_proc);
	a = cap_authority_hold_locked(td->td_proc);
	if (a == NULL)
		a = cap_authority_libdirs_hold_locked(td->td_proc);
	PROC_UNLOCK(td->td_proc);
	if (a == NULL)
		return (ENOENT);
	if (uap->index >= a->nlibdirs) {
		cap_authority_drop(a);
		return (ENOENT);
	}
	filecaps_copy(&a->libcaps[uap->index], &caps, true);
	error = finstall(td, a->libdirs[uap->index], &fd, O_CLOEXEC, &caps);
	if (error != 0)
		filecaps_free(&caps);
	else
		td->td_retval[0] = fd;
	cap_authority_drop(a);
	return (error);
}

/*
 * cap_process(2) CAP_AUTH_BIND and CAP_AUTH_BIND_INVOCATION: tie a channel
 * end to a grant, or to one invocation under it.  They become channel
 * properties in slice LA3 (chan_bind_coalition(2), chan_bind_process(2)).
 */
int
cap_authority_bind_call(struct thread *td, int op, int fd, void *data)
{
	struct cap_authority_bind binding;
	struct cap_authority_binding owned_binding;
	struct cap_authority_bind_invocation invocation = {0};
	struct mac_capability_instance *instance;
	struct file *capability;
	struct cap_authority_binding *bound;
	struct chan_end *ce;
	cap_rights_t rights;
	int error;

	if (op == CAP_AUTH_BIND_INVOCATION) {
		error = copyin(data, &invocation, sizeof(invocation));
		if (error != 0)
			return (error);
		if (invocation.process_uniqueid == 0 ||
		    invocation.process_imageid == 0)
			return (EINVAL);
		binding.token_fd = invocation.token_fd;
		binding.capability_fd = invocation.capability_fd;
		binding.flags = invocation.flags;
		binding.reserved = invocation.reserved;
	} else if (op == CAP_AUTH_BIND)
		error = copyin(data, &binding, sizeof(binding));
	else
		return (EINVAL);
	if (error != 0)
		return (error);
	if (binding.flags != 0 || binding.reserved != 0)
		return (EINVAL);
	error = cap_authority_binding_acquire(td, fd, binding.token_fd,
	    invocation.process_uniqueid, invocation.process_imageid,
	    &owned_binding);
	if (error != 0)
		return (error);
	error = fget(td, binding.capability_fd,
	    cap_rights_init_one(&rights, CAP_IOCTL), &capability);
	if (error == 0 && (ce = chan_file_end(capability)) != NULL) {
		/*
		 * A channel(4) end (S2): the binding goes to its label,
		 * which the mac_capability policy checks at every command.
		 */
		bound = malloc(sizeof(*bound), M_MAC_CAPABILITY, M_WAITOK);
		*bound = owned_binding;
		error = mac_capability_chan_bind(ce, bound);
		if (error == 0)
			bzero(&owned_binding, sizeof(owned_binding));
		else
			free(bound, M_MAC_CAPABILITY);
		fdrop(capability, td);
	} else if (error == 0 &&
	    capability->f_ops != &mac_capability_instance_ops) {
		fdrop(capability, td);
		error = EINVAL;
	} else if (error == 0) {
		instance = capability->f_data;
		mtx_lock(&instance->ci_mtx);
		if (instance->ci_binding.authority != NULL)
			error = EALREADY;
		else {
			instance->ci_binding = owned_binding;
			/* The instance ioctl entry and do_sendmsg read ci_bound
			 * without ci_mtx. */
			atomic_store_rel_int(&instance->ci_bound, 1);
			bzero(&owned_binding, sizeof(owned_binding));
		}
		mtx_unlock(&instance->ci_mtx);
		fdrop(capability, td);
	}
	cap_authority_binding_release(&owned_binding);
	return (error);
}
