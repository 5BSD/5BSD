/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 * All rights reserved.
 *
 * ABAC Vnode Label Management
 *
 * Handles vnode label lifecycle, extattr integration, and access checks.
 */

#include "opt_abac.h"

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/kernel.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mount.h>
#include <sys/mutex.h>
#include <sys/namei.h>
#include <sys/priv.h>
#include <sys/proc.h>
#include <sys/sbuf.h>
#include <sys/sysctl.h>
#include <sys/syslog.h>
#include <sys/ucred.h>
#include <sys/vnode.h>
#include <sys/extattr.h>
#include <sys/imgact.h>
#include <sys/acl.h>

#include <machine/atomic.h>

#include <vm/vm.h>
#include <vm/vm_param.h>
#include <vm/pmap.h>
#include <vm/vm_map.h>

#include <security/mac/mac_policy.h>

#include "mac_abac.h"
#include "abac_dtrace.h"

/*
 * Statistics - defined in mac_abac.c, updated here
 */
extern uint64_t abac_labels_read;
extern uint64_t abac_labels_default;

/*
 * Configurable extended attribute name - defined in mac_abac.c
 */
extern char abac_extattr_name[64];

/*
 * Vnode label lifecycle
 */

void
abac_vnode_init_label(struct label *label)
{

	/*
	 * Don't allocate here - labels are allocated on-demand when
	 * extattr is read. This saves ~5KB per vnode for unlabeled files.
	 * Most vnodes have no label, so this is a significant memory savings.
	 */
	SLOT_SET(label, NULL);
}

void
abac_vnode_destroy_label(struct label *label)
{
	struct abac_label *vl;

	vl = SLOT(label);
	/* Don't free sentinel marker or NULL */
	if (vl != NULL && vl != ABAC_LABEL_NEEDS_LOAD)
		abac_label_free(vl);
	SLOT_SET(label, NULL);
}

void
abac_vnode_copy_label(struct label *src, struct label *dest)
{
	struct abac_label *srcvl, *dstvl;

	/* NULL check label pointers before accessing slots */
	if (src == NULL || dest == NULL)
		return;

	srcvl = SLOT(src);
	dstvl = SLOT(dest);

	/*
	 * Handle sentinel markers and NULL:
	 * - If src is NULL or sentinel, dest should be the same (no alloc needed)
	 * - If src has a real label, we need to copy it
	 */
	if (srcvl == NULL || srcvl == ABAC_LABEL_NEEDS_LOAD) {
		/* Free any existing dest label before overwriting */
		if (dstvl != NULL && dstvl != ABAC_LABEL_NEEDS_LOAD)
			abac_label_free(dstvl);
		SLOT_SET(dest, srcvl);
		return;
	}

	/* Source has a real label - allocate dest if needed */
	if (dstvl == NULL || dstvl == ABAC_LABEL_NEEDS_LOAD) {
		dstvl = abac_label_alloc(M_WAITOK);
		if (dstvl == NULL)
			return;
		SLOT_SET(dest, dstvl);
	}

	abac_label_copy(srcvl, dstvl);
}

/*
 * Read the label stored in vp's extended attribute into a label of the
 * caller's own.  Returns NULL if there is none, or none that can be used (a
 * read or parse error): the default object label then applies.  *defaultp
 * tells whether that is because no label is stored.
 *
 * The vnode's slot is neither read nor written here, so holders of the
 * shared vnode lock may do this at the same time.  Sleeps.
 */
static struct abac_label *
abac_vnode_read_extattr(struct vnode *vp, bool *defaultp)
{
	struct abac_label *vl;
	char *buf;
	int buflen, error;

	*defaultp = false;

	/* On the heap: 4KB is too much for the kernel stack. */
	buf = malloc(ABAC_MAX_LABEL_LEN, M_TEMP, M_WAITOK | M_ZERO);
	buflen = ABAC_MAX_LABEL_LEN - 1;
	error = vn_extattr_get(vp, IO_NODELOCKED, ABAC_EXTATTR_NAMESPACE,
	    abac_extattr_name, &buflen, buf, curthread);
	if (error != 0) {
		*defaultp = error == ENOATTR || error == EOPNOTSUPP;
		free(buf, M_TEMP);
		return (NULL);
	}

	/*
	 * Only a vnode with a stored label gets one allocated: this saves
	 * ~5KB for every other vnode.
	 */
	vl = abac_label_alloc(M_WAITOK);
	if (vl != NULL) {
		buf[buflen] = '\0';
		if (abac_label_parse(buf, buflen, vl) != 0) {
			abac_label_free(vl);
			vl = NULL;
		}
	}
	free(buf, M_TEMP);
	return (vl);
}

/* Count and trace the result of abac_vnode_read_extattr() now in a slot. */
static void
abac_vnode_label_stored(struct vnode *vp, struct abac_label *vl,
    bool isdefault)
{

	if (vl != NULL) {
		/* Pass the hash for efficiency. */
		SDT_PROBE2(abac, label, extattr, read, vl->vl_hash, vp);
		atomic_add_64(&abac_labels_read, 1);
	} else if (isdefault) {
		SDT_PROBE1(abac, label, extattr, default, 0);
		atomic_add_64(&abac_labels_default, 1);
	}
}

/*
 * Replace whatever the slot holds by the stored label.  The exclusive vnode
 * lock keeps out every hook that may be using the old one.
 */
static void
abac_vnode_replace_label(struct vnode *vp, struct label *vplabel)
{
	struct abac_label *old, *vl;
	bool isdefault;

	ASSERT_VOP_ELOCKED(vp, __func__);
	vl = abac_vnode_read_extattr(vp, &isdefault);
	old = SLOT(vplabel);
	SLOT_SET(vplabel, vl);
	abac_label_free(old);		/* takes NULL and the sentinel */
	abac_vnode_label_stored(vp, vl, isdefault);
}

/*
 * Refresh vnode label by re-reading from extended attribute.
 * Called via ABAC_SYS_REFRESH syscall for live relabeling.
 */
void
abac_vnode_refresh_label(struct vnode *vp, struct label *vplabel)
{

	abac_vnode_replace_label(vp, vplabel);
}

/*
 * The label to match a vnode against: its own once loaded, else the default
 * object label.  Every reader of a vnode label slot goes through here, so
 * neither NULL (no label) nor the lazy-load sentinel reaches rule matching,
 * whichever hook happens to run first on a fresh single-label vnode.  The
 * vnode must be locked, as for any hook that is given its label.
 */
struct abac_label *
abac_vnode_obj_label(struct vnode *vp, struct label *vplabel)
{
	struct abac_label *obj;

	if (vplabel == NULL)
		return (&abac_default_object);
	if (vp != NULL) {
		/* A loaded label is replaced and freed under the exclusive lock. */
		ASSERT_VOP_LOCKED(vp, __func__);
		abac_vnode_lazy_load(vp, vplabel);
	}
	obj = SLOT(vplabel);
	if (obj == NULL || obj == ABAC_LABEL_NEEDS_LOAD)
		return (&abac_default_object);
	return (obj);
}

/*
 * Associate vnode label from extended attribute (UFS with multilabel).
 */
int
abac_vnode_associate_extattr(struct mount *mp, struct label *mplabel,
    struct vnode *vp, struct label *vplabel)
{

	/* A new vnode, locked exclusively by the file system's vget. */
	abac_vnode_replace_label(vp, vplabel);
	return (0);
}

/*
 * Associate vnode label for single-label filesystems (ZFS, tmpfs, etc).
 *
 * This hook is called during vnode allocation (getnewvnode), before the
 * vnode is fully initialized. On ZFS, the vnode is not ready for VOP
 * operations at this point - attempting vn_extattr_get() will crash.
 *
 * Instead of reading the extattr here, we set the slot to a sentinel
 * marker (ABAC_LABEL_NEEDS_LOAD). The actual extattr read happens lazily
 * on first access check (see abac_vnode_lazy_load).
 *
 * This avoids allocating ~5KB per vnode - memory is only allocated if
 * the vnode actually has a label in its extattr.
 */
void
abac_vnode_associate_singlelabel(struct mount *mp, struct label *mplabel,
    struct vnode *vp, struct label *vplabel)
{

	/* Mark for lazy loading - don't allocate yet */
	SLOT_SET(vplabel, ABAC_LABEL_NEEDS_LOAD);
}

#ifdef ABAC_TEST_HOOKS
/*
 * Label load hold (options ABAC_TEST_HOOKS, a test kernel only: a row of the
 * test-kernel option ledger, sys/conf/test-options, which names this marker
 * and the abac_testhook_ symbol prefix).
 *
 * Writing a process ID to debug.abac.load_hold_pid arms the hold: the next
 * lazy load of a vnode label by that process stops at the point
 * debug.abac.load_hold_point names (1: the label was found unread, before
 * the attribute is read; 2: the attribute was read, before the label is
 * stored) until debug.abac.load_hold_release is written.  That load consumes
 * the setting, so other threads of the process are not held; 0 disarms.  A
 * write of debug.abac.load_hold_wait sleeps until a load is held, and fails
 * with ENOENT once the setting is gone and no load is held.
 *
 * The held thread owns the vnode lock (shared, in the tests).  A signal ends
 * its sleep and the load goes on, so the hold never outlives the process.
 * The sleeps are mtx_sleep()/wakeup() on one mutex; an unarmed load reads
 * one word at each point.
 */
static const char abac_testhook_marker[] __used =
    "@(#)5BSD ABAC_TEST_HOOKS test kernel: not for publication";

#define	ABAC_TESTHOOK_READ	1
#define	ABAC_TESTHOOK_STORE	2

static struct mtx abac_testhook_mtx;
MTX_SYSINIT(abac_testhook, &abac_testhook_mtx, "abac test hold", MTX_DEF);
static int abac_testhook_pid;		/* (atomic; mtx to write) 0: unarmed */
static int abac_testhook_point = ABAC_TESTHOOK_STORE;	/* (mtx) */
static bool abac_testhook_held;		/* (mtx) */

static void
abac_testhook_hold(int point)
{
	int error, pid;

	pid = atomic_load_int(&abac_testhook_pid);
	if (pid == 0 || pid != curproc->p_pid)
		return;
	mtx_lock(&abac_testhook_mtx);
	if (abac_testhook_pid != pid || abac_testhook_point != point) {
		mtx_unlock(&abac_testhook_mtx);
		return;
	}
	atomic_store_int(&abac_testhook_pid, 0);
	abac_testhook_held = true;
	wakeup(&abac_testhook_pid);
	error = 0;
	while (abac_testhook_held && error == 0)
		error = mtx_sleep(&abac_testhook_held, &abac_testhook_mtx,
		    PCATCH, "abachold", 0);
	abac_testhook_held = false;
	mtx_unlock(&abac_testhook_mtx);
}

static SYSCTL_NODE(_debug, OID_AUTO, abac, CTLFLAG_RW | CTLFLAG_MPSAFE, 0,
    "Test kernel only: mac_abac test controls");

static int
abac_testhook_pid_sysctl(SYSCTL_HANDLER_ARGS)
{
	int error, value;

	value = atomic_load_int(&abac_testhook_pid);
	error = sysctl_handle_int(oidp, &value, 0, req);
	if (error != 0 || req->newptr == NULL)
		return (error);
	if (value < 0)
		return (EINVAL);
	mtx_lock(&abac_testhook_mtx);
	if (value != 0 && abac_testhook_held)
		error = EBUSY;
	else {
		atomic_store_int(&abac_testhook_pid, value);
		wakeup(&abac_testhook_pid);
	}
	mtx_unlock(&abac_testhook_mtx);
	return (error);
}
SYSCTL_PROC(_debug_abac, OID_AUTO, load_hold_pid,
    CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_MPSAFE, NULL, 0,
    abac_testhook_pid_sysctl, "I",
    "Test kernel only: hold the next label load of this process (0: off)");

static int
abac_testhook_point_sysctl(SYSCTL_HANDLER_ARGS)
{
	int error, value;

	mtx_lock(&abac_testhook_mtx);
	value = abac_testhook_point;
	mtx_unlock(&abac_testhook_mtx);
	error = sysctl_handle_int(oidp, &value, 0, req);
	if (error != 0 || req->newptr == NULL)
		return (error);
	if (value != ABAC_TESTHOOK_READ && value != ABAC_TESTHOOK_STORE)
		return (EINVAL);
	mtx_lock(&abac_testhook_mtx);
	abac_testhook_point = value;
	mtx_unlock(&abac_testhook_mtx);
	return (0);
}
SYSCTL_PROC(_debug_abac, OID_AUTO, load_hold_point,
    CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_MPSAFE, NULL, 0,
    abac_testhook_point_sysctl, "I",
    "Test kernel only: where a label load is held (1: before it reads the "
    "attribute, 2: before it stores the label)");

static int
abac_testhook_wait_sysctl(SYSCTL_HANDLER_ARGS)
{
	int error, value;

	mtx_lock(&abac_testhook_mtx);
	value = abac_testhook_held;
	mtx_unlock(&abac_testhook_mtx);
	error = sysctl_handle_int(oidp, &value, 0, req);
	if (error != 0 || req->newptr == NULL)
		return (error);
	mtx_lock(&abac_testhook_mtx);
	while (!abac_testhook_held && abac_testhook_pid != 0 && error == 0)
		error = mtx_sleep(&abac_testhook_pid, &abac_testhook_mtx,
		    PCATCH, "abacholdw", 0);
	if (error == 0 && !abac_testhook_held)
		error = ENOENT;
	mtx_unlock(&abac_testhook_mtx);
	return (error);
}
SYSCTL_PROC(_debug_abac, OID_AUTO, load_hold_wait,
    CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_MPSAFE, NULL, 0,
    abac_testhook_wait_sysctl, "I",
    "Test kernel only: reads 1 while a label load is held; a write sleeps "
    "until one is");

static int
abac_testhook_release_sysctl(SYSCTL_HANDLER_ARGS)
{
	int error, value;

	value = 0;
	error = sysctl_handle_int(oidp, &value, 0, req);
	if (error != 0 || req->newptr == NULL)
		return (error);
	if (value != 1)
		return (EINVAL);
	mtx_lock(&abac_testhook_mtx);
	if (!abac_testhook_held)
		error = ENOENT;
	abac_testhook_held = false;
	wakeup(&abac_testhook_held);
	mtx_unlock(&abac_testhook_mtx);
	return (error);
}
SYSCTL_PROC(_debug_abac, OID_AUTO, load_hold_release,
    CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_MPSAFE, NULL, 0,
    abac_testhook_release_sysctl, "I",
    "Test kernel only: write 1 to let the held label load go on");
#endif /* ABAC_TEST_HOOKS */

/*
 * Lazy load vnode label from extended attribute.
 *
 * Called during access checks when the slot contains ABAC_LABEL_NEEDS_LOAD.
 * At this point the vnode should be fully initialized and ready for VOP
 * operations.
 *
 * This function checks for the sentinel marker and, if present, attempts
 * to read the extattr. If extattr exists, a label is allocated and parsed.
 * If not, the slot is set to NULL (use default).
 *
 * The hooks hold the vnode lock shared, so several threads may load the same
 * label at once.  Each reads its own copy; the first to finish stores it and
 * the others free theirs.  The slot must change only once: whoever finds a
 * label in it uses that label until it drops the vnode lock.  Sleeps, as
 * every vnode hook may (the vnode lock is a sleepable lockmgr lock).
 */
void
abac_vnode_lazy_load(struct vnode *vp, struct label *vplabel)
{
	struct abac_label *vl;
	bool isdefault;

	if (vp == NULL || vplabel == NULL)
		return;

	/* Check if lazy load is needed (sentinel marker) */
	if (SLOT(vplabel) != ABAC_LABEL_NEEDS_LOAD)
		return;
	ASSERT_VOP_LOCKED(vp, __func__);

#ifdef ABAC_TEST_HOOKS
	abac_testhook_hold(ABAC_TESTHOOK_READ);
#endif
	vl = abac_vnode_read_extattr(vp, &isdefault);
#ifdef ABAC_TEST_HOOKS
	abac_testhook_hold(ABAC_TESTHOOK_STORE);
#endif
	if (SLOT_CMPSET(vplabel, ABAC_LABEL_NEEDS_LOAD, vl) == 0) {
		/* Another thread loaded it first; the caller uses that one. */
		abac_label_free(vl);
		return;
	}
	abac_vnode_label_stored(vp, vl, isdefault);
}

int
abac_vnode_create_extattr(struct ucred *cred, struct mount *mp,
    struct label *mplabel, struct vnode *dvp, struct label *dvplabel,
    struct vnode *vp, struct label *vplabel, struct componentname *cnp)
{

	/*
	 * Stub: New files get the default object label assigned in
	 * abac_vnode_init_label(). Setting extattr automatically on
	 * file creation is not implemented - use mac_abac_ctl label set.
	 */
	return (0);
}


/*
 * Vnode access checks
 *
 * NOTE: Currently only check_exec is fully implemented with rule evaluation.
 * All other vnode check hooks are stubs that always return 0 (allow).
 * This is intentional for the initial implementation - enforcement of
 * read/write/mmap/etc operations would require careful analysis of the
 * performance impact and proper rule configuration by administrators.
 *
 * To enable enforcement for additional operations:
 * 1. Copy the pattern from abac_vnode_check_exec()
 * 2. Use the appropriate ABAC_OP_* constant
 * 3. Test thoroughly with realistic workloads
 */

int
abac_vnode_check_access(struct ucred *cred, struct vnode *vp,
    struct label *vplabel, accmode_t accmode)
{
	struct abac_label *subj, *obj;
	int error;

	ABAC_CHECK_LIVE(ABAC_OP_ACCESS);
	ABAC_CHECK_ENABLED();

	/* Lazy load label from extattr if needed (ZFS) */
	abac_vnode_lazy_load(vp, vplabel);

	/* Get subject label from credential */
	if (cred == NULL || cred->cr_label == NULL)
		return (0);
	subj = SLOT(cred->cr_label);
	if (subj == NULL)
		subj = &abac_default_subject;

	/* Get object label from vnode */
	if (vplabel == NULL)
		return (0);
	obj = abac_vnode_obj_label(vp, vplabel);

	/* Evaluate rules */
	error = abac_rules_check(cred, subj, obj, ABAC_OP_ACCESS, NULL);

	/* In permissive mode, log but allow */
	if (error != 0 && abac_mode == ABAC_MODE_PERMISSIVE)
		return (0);

	return (error);
}

int
abac_vnode_check_chdir(struct ucred *cred, struct vnode *dvp,
    struct label *dvplabel)
{
	struct abac_label *subj, *obj;
	int error;

	ABAC_CHECK_LIVE(ABAC_OP_CHDIR);
	ABAC_CHECK_ENABLED();

	/* Lazy load label from extattr if needed (ZFS) */
	abac_vnode_lazy_load(dvp, dvplabel);

	if (cred == NULL || cred->cr_label == NULL)
		return (0);
	subj = SLOT(cred->cr_label);
	if (subj == NULL)
		subj = &abac_default_subject;

	if (dvplabel == NULL)
		return (0);
	obj = abac_vnode_obj_label(dvp, dvplabel);

	error = abac_rules_check(cred, subj, obj, ABAC_OP_CHDIR, NULL);

	if (error != 0 && abac_mode == ABAC_MODE_PERMISSIVE)
		return (0);

	return (error);
}

int
abac_vnode_check_chroot(struct ucred *cred, struct vnode *dvp,
    struct label *dvplabel)
{
	struct abac_label *subj, *obj;
	int error;

	ABAC_CHECK_LIVE(ABAC_OP_CHDIR);
	ABAC_CHECK_ENABLED();

	/* Lazy load label from extattr if needed (ZFS) */
	abac_vnode_lazy_load(dvp, dvplabel);

	if (cred == NULL || cred->cr_label == NULL)
		return (0);
	subj = SLOT(cred->cr_label);
	if (subj == NULL)
		subj = &abac_default_subject;

	if (dvplabel == NULL)
		return (0);
	obj = abac_vnode_obj_label(dvp, dvplabel);

	/* Use CHDIR for chroot - both are directory access checks */
	error = abac_rules_check(cred, subj, obj, ABAC_OP_CHDIR, NULL);

	if (error != 0 && abac_mode == ABAC_MODE_PERMISSIVE)
		return (0);

	return (error);
}

int
abac_vnode_check_create(struct ucred *cred, struct vnode *dvp,
    struct label *dvplabel, struct componentname *cnp, struct vattr *vap)
{
	struct abac_label *subj, *obj;
	int error;

	ABAC_CHECK_LIVE(ABAC_OP_CREATE);
	ABAC_CHECK_ENABLED();

	/* Lazy load label from extattr if needed (ZFS) */
	abac_vnode_lazy_load(dvp, dvplabel);

	if (cred == NULL || cred->cr_label == NULL)
		return (0);
	subj = SLOT(cred->cr_label);
	if (subj == NULL)
		subj = &abac_default_subject;

	/* Check against parent directory label */
	if (dvplabel == NULL)
		return (0);
	obj = abac_vnode_obj_label(dvp, dvplabel);

	error = abac_rules_check(cred, subj, obj, ABAC_OP_CREATE, NULL);

	if (error != 0 && abac_mode == ABAC_MODE_PERMISSIVE)
		return (0);

	return (error);
}

int
abac_vnode_check_deleteacl(struct ucred *cred, struct vnode *vp,
    struct label *vplabel, acl_type_t type)
{
	struct abac_label *subj, *obj;
	int error;

	ABAC_CHECK_LIVE(ABAC_OP_WRITE);
	ABAC_CHECK_ENABLED();

	/* Lazy load label from extattr if needed (ZFS) */
	abac_vnode_lazy_load(vp, vplabel);

	if (cred == NULL || cred->cr_label == NULL)
		return (0);
	subj = SLOT(cred->cr_label);
	if (subj == NULL)
		subj = &abac_default_subject;

	if (vplabel == NULL)
		return (0);
	obj = abac_vnode_obj_label(vp, vplabel);

	/* Use WRITE as proxy for ACL modification */
	error = abac_rules_check(cred, subj, obj, ABAC_OP_WRITE, NULL);

	if (error != 0 && abac_mode == ABAC_MODE_PERMISSIVE)
		return (0);

	return (error);
}

int
abac_vnode_check_deleteextattr(struct ucred *cred, struct vnode *vp,
    struct label *vplabel, int attrnamespace, const char *name)
{
	struct abac_label *subj, *obj;
	int error;

	ABAC_CHECK_ENABLED();

	/* Lazy load label from extattr if needed (ZFS) */
	abac_vnode_lazy_load(vp, vplabel);

	/*
	 * Always protect our own label attribute from deletion.
	 * This prevents unauthorized removal of security labels.
	 */
	if (attrnamespace == ABAC_EXTATTR_NAMESPACE &&
	    name != NULL && strcmp(name, abac_extattr_name) == 0) {
		/* Get subject label from credential */
		if (cred == NULL || cred->cr_label == NULL)
			return (EPERM);
		subj = SLOT(cred->cr_label);
		if (subj == NULL)
			subj = &abac_default_subject;

		/* Get object label from vnode */
		if (vplabel == NULL)
			return (EPERM);
		obj = abac_vnode_obj_label(vp, vplabel);

		/* A confined subject may not drop an object's mac_abac label. */
		if (!abac_label_is_default(subj)) {
			if (abac_log_level >= ABAC_LOG_DENY)
				log(LOG_WARNING, "abac: direct deleteextattr of "
				    "mac_abac label denied for confined subject,"
				    " pid %d uid %d\n",
				    curproc != NULL ? curproc->p_pid : 0,
				    (int)cred->cr_uid);
			return (EPERM);
		}

		/* Check setextattr operation - deletion is a form of modification */
		/* Rule-independent checks done; no rule names the operation. */
		if (!ABAC_OPS_LIVE(ABAC_OP_SETEXTATTR))
			return (0);
		error = abac_rules_check(cred, subj, obj, ABAC_OP_SETEXTATTR, NULL);

		/* In permissive mode, log but allow */
		if (error != 0 && abac_mode == ABAC_MODE_PERMISSIVE)
			return (0);

		return (error);
	}

	return (0);
}

int
abac_vnode_check_exec(struct ucred *cred, struct vnode *vp,
    struct label *vplabel, struct image_params *imgp, struct label *execlabel)
{
	struct abac_label *subj, *obj;
	int error;

	ABAC_CHECK_LIVE(ABAC_OP_EXEC);
	ABAC_CHECK_ENABLED();

	/* Lazy load label from extattr if needed (ZFS) */
	abac_vnode_lazy_load(vp, vplabel);

	/* Get subject label from credential */
	if (cred == NULL || cred->cr_label == NULL) {
		return (0);
	}
	subj = SLOT(cred->cr_label);
	if (subj == NULL)
		subj = &abac_default_subject;

	/* Get object label from vnode */
	if (vplabel == NULL) {
		return (0);
	}
	obj = abac_vnode_obj_label(vp, vplabel);

	/* Evaluate rules - no target process for vnode ops */
	error = abac_rules_check(cred, subj, obj, ABAC_OP_EXEC, NULL);

	/* In permissive mode, don't enforce */
	if (error != 0 && abac_mode == ABAC_MODE_PERMISSIVE)
		return (0);

	return (error);
}

int
abac_vnode_check_getacl(struct ucred *cred, struct vnode *vp,
    struct label *vplabel, acl_type_t type)
{
	struct abac_label *subj, *obj;
	int error;

	ABAC_CHECK_LIVE(ABAC_OP_STAT);
	ABAC_CHECK_ENABLED();

	/* Lazy load label from extattr if needed (ZFS) */
	abac_vnode_lazy_load(vp, vplabel);

	if (cred == NULL || cred->cr_label == NULL)
		return (0);
	subj = SLOT(cred->cr_label);
	if (subj == NULL)
		subj = &abac_default_subject;

	if (vplabel == NULL)
		return (0);
	obj = abac_vnode_obj_label(vp, vplabel);

	/* Use STAT as proxy for reading ACLs */
	error = abac_rules_check(cred, subj, obj, ABAC_OP_STAT, NULL);

	if (error != 0 && abac_mode == ABAC_MODE_PERMISSIVE)
		return (0);

	return (error);
}

int
abac_vnode_check_getextattr(struct ucred *cred, struct vnode *vp,
    struct label *vplabel, int attrnamespace, const char *name)
{
	struct abac_label *subj, *obj;
	int error;

	ABAC_CHECK_LIVE(ABAC_OP_GETEXTATTR);
	ABAC_CHECK_ENABLED();

	/* Lazy load label from extattr if needed (ZFS) */
	abac_vnode_lazy_load(vp, vplabel);

	/*
	 * Optionally protect reading of our label attribute.
	 * This can prevent information disclosure about security labels.
	 *
	 * Only check for our specific attribute - don't block other extattrs.
	 */
	if (attrnamespace == ABAC_EXTATTR_NAMESPACE &&
	    name != NULL && strcmp(name, abac_extattr_name) == 0) {
		/* Get subject label from credential */
		if (cred == NULL || cred->cr_label == NULL)
			return (0);  /* Allow if no cred - kernel internal */
		subj = SLOT(cred->cr_label);
		if (subj == NULL)
			subj = &abac_default_subject;

		/* Get object label from vnode */
		if (vplabel == NULL)
			return (0);
		obj = abac_vnode_obj_label(vp, vplabel);

		/* Check getextattr operation */
		error = abac_rules_check(cred, subj, obj, ABAC_OP_GETEXTATTR, NULL);

		/* In permissive mode, log but allow */
		if (error != 0 && abac_mode == ABAC_MODE_PERMISSIVE)
			return (0);

		return (error);
	}

	return (0);
}

int
abac_vnode_check_link(struct ucred *cred, struct vnode *dvp,
    struct label *dvplabel, struct vnode *vp, struct label *vplabel,
    struct componentname *cnp)
{
	struct abac_label *subj, *obj;
	int error;

	ABAC_CHECK_LIVE(ABAC_OP_LINK);
	ABAC_CHECK_ENABLED();

	/* Lazy load label from extattr if needed (ZFS) */
	abac_vnode_lazy_load(vp, vplabel);

	if (cred == NULL || cred->cr_label == NULL)
		return (0);
	subj = SLOT(cred->cr_label);
	if (subj == NULL)
		subj = &abac_default_subject;

	/* Check against target file's label */
	if (vplabel == NULL)
		return (0);
	obj = abac_vnode_obj_label(vp, vplabel);

	error = abac_rules_check(cred, subj, obj, ABAC_OP_LINK, NULL);

	if (error != 0 && abac_mode == ABAC_MODE_PERMISSIVE)
		return (0);

	return (error);
}

int
abac_vnode_check_listextattr(struct ucred *cred, struct vnode *vp,
    struct label *vplabel, int attrnamespace)
{
	struct abac_label *subj, *obj;
	int error;

	ABAC_CHECK_LIVE(ABAC_OP_GETEXTATTR);
	ABAC_CHECK_ENABLED();

	/* Lazy load label from extattr if needed (ZFS) */
	abac_vnode_lazy_load(vp, vplabel);

	if (cred == NULL || cred->cr_label == NULL)
		return (0);
	subj = SLOT(cred->cr_label);
	if (subj == NULL)
		subj = &abac_default_subject;

	if (vplabel == NULL)
		return (0);
	obj = abac_vnode_obj_label(vp, vplabel);

	/* Use GETEXTATTR as proxy for listing extattrs */
	error = abac_rules_check(cred, subj, obj, ABAC_OP_GETEXTATTR, NULL);

	if (error != 0 && abac_mode == ABAC_MODE_PERMISSIVE)
		return (0);

	return (error);
}

int
abac_vnode_check_lookup(struct ucred *cred, struct vnode *dvp,
    struct label *dvplabel, struct componentname *cnp)
{
	struct abac_label *subj, *obj;
	int error;

	ABAC_CHECK_LIVE(ABAC_OP_LOOKUP);
	ABAC_CHECK_ENABLED();

	/* Lazy load label from extattr if needed (ZFS) */
	abac_vnode_lazy_load(dvp, dvplabel);

	if (cred == NULL || cred->cr_label == NULL)
		return (0);
	subj = SLOT(cred->cr_label);
	if (subj == NULL)
		subj = &abac_default_subject;

	if (dvplabel == NULL)
		return (0);
	obj = abac_vnode_obj_label(dvp, dvplabel);

	error = abac_rules_check(cred, subj, obj, ABAC_OP_LOOKUP, NULL);

	if (error != 0 && abac_mode == ABAC_MODE_PERMISSIVE)
		return (0);

	return (error);
}

int
abac_vnode_check_mmap(struct ucred *cred, struct vnode *vp,
    struct label *vplabel, int prot, int flags, int maxprot __unused)
{
	struct abac_label *subj, *obj;
	int error;

	ABAC_CHECK_LIVE(ABAC_OP_MMAP);
	ABAC_CHECK_ENABLED();

	/* Lazy load label from extattr if needed (ZFS) */
	abac_vnode_lazy_load(vp, vplabel);

	/* Get subject label from credential */
	if (cred == NULL || cred->cr_label == NULL)
		return (0);
	subj = SLOT(cred->cr_label);
	if (subj == NULL)
		subj = &abac_default_subject;

	/* Get object label from vnode */
	if (vplabel == NULL)
		return (0);
	obj = abac_vnode_obj_label(vp, vplabel);

	/* Evaluate rules */
	error = abac_rules_check(cred, subj, obj, ABAC_OP_MMAP, NULL);

	/* In permissive mode, log but allow */
	if (error != 0 && abac_mode == ABAC_MODE_PERMISSIVE)
		return (0);

	return (error);
}

/*
 * abac_proc_check_mprotect - Check mprotect() protection changes
 *
 * Useful for W^X enforcement: preventing the same memory from being both
 * writable and executable.  The 'prot' parameter contains the new protection
 * flags (PROT_READ, PROT_WRITE, PROT_EXEC).
 *
 * mprotect(2) names an address range rather than a file, so this is a process
 * check: the framework's vnode_check_mprotect entry point has no call site,
 * and kern_mprotect() calls this one.  Resolve the mapping to recover the
 * object label.
 *
 * Locking: the caller holds no map or VFS lock.  vm_map_lookup_vnode() takes
 * and drops the map read lock and returns a reference, so nothing is held
 * across the shared vnode lock taken here.  That lock is required by
 * abac_vnode_lazy_load(), which reads the label extattr with IO_NODELOCKED,
 * and is held across the rule evaluation because the label it selects belongs
 * to the vnode and may be replaced once the lock is dropped.
 *
 * Use cases:
 *   - Prevent untrusted processes from making memory executable
 *   - Enforce W^X policy on file-backed and anonymous mappings
 */
int
abac_proc_check_mprotect(struct ucred *cred, vm_offset_t addr,
    vm_size_t size __unused, int prot __unused)
{
	struct abac_label *subj, *obj;
	struct proc *p = curthread->td_proc;
	struct vnode *vp;
	int error;

	ABAC_CHECK_LIVE(ABAC_OP_MPROTECT);
	ABAC_CHECK_ENABLED();

	/* Get subject label from credential */
	if (cred == NULL || cred->cr_label == NULL)
		return (0);
	subj = SLOT(cred->cr_label);
	if (subj == NULL)
		subj = &abac_default_subject;

	vp = NULL;
	if (p != NULL && p->p_vmspace != NULL)
		vp = vm_map_lookup_vnode(&p->p_vmspace->vm_map, addr);

	/*
	 * An anonymous mapping has no vnode and so no object label of its own.
	 * Evaluate against the default object rather than returning early:
	 * making anonymous memory executable is precisely what a W^X rule
	 * written against the default object needs to see.  This matches what
	 * the file-backed path does for an unlabelled vnode.
	 */
	obj = &abac_default_object;
	if (vp == NULL)
		error = abac_rules_check(cred, subj, obj, ABAC_OP_MPROTECT,
		    NULL);
	else {
		vn_lock(vp, LK_SHARED | LK_RETRY);
		obj = abac_vnode_obj_label(vp, vp->v_label);
		error = abac_rules_check(cred, subj, obj, ABAC_OP_MPROTECT,
		    NULL);
		vput(vp);
	}

	/* In permissive mode, log but allow */
	if (error != 0 && abac_mode == ABAC_MODE_PERMISSIVE)
		return (0);

	return (error);
}

int
abac_vnode_check_open(struct ucred *cred, struct vnode *vp,
    struct label *vplabel, accmode_t accmode)
{
	struct abac_label *subj, *obj;
	int error;

	ABAC_CHECK_LIVE(ABAC_OP_OPEN);
	ABAC_CHECK_ENABLED();

	/* Lazy load label from extattr if needed (ZFS) */
	abac_vnode_lazy_load(vp, vplabel);

	/* Get subject label from credential */
	if (cred == NULL || cred->cr_label == NULL)
		return (0);
	subj = SLOT(cred->cr_label);
	if (subj == NULL)
		subj = &abac_default_subject;

	/* Get object label from vnode */
	if (vplabel == NULL)
		return (0);
	obj = abac_vnode_obj_label(vp, vplabel);

	/* Evaluate rules */
	error = abac_rules_check(cred, subj, obj, ABAC_OP_OPEN, NULL);

	/* In permissive mode, log but allow */
	if (error != 0 && abac_mode == ABAC_MODE_PERMISSIVE)
		return (0);

	return (error);
}

int
abac_vnode_check_poll(struct ucred *active_cred, struct ucred *file_cred,
    struct vnode *vp, struct label *vplabel)
{
	struct abac_label *subj, *obj;
	int error;

	ABAC_CHECK_LIVE(ABAC_OP_READ);
	ABAC_CHECK_ENABLED();

	/* Lazy load label from extattr if needed (ZFS) */
	abac_vnode_lazy_load(vp, vplabel);

	if (active_cred == NULL || active_cred->cr_label == NULL)
		return (0);
	subj = SLOT(active_cred->cr_label);
	if (subj == NULL)
		subj = &abac_default_subject;

	if (vplabel == NULL)
		return (0);
	obj = abac_vnode_obj_label(vp, vplabel);

	/* Use READ as proxy for poll - checking readability */
	error = abac_rules_check(active_cred, subj, obj, ABAC_OP_READ, NULL);

	if (error != 0 && abac_mode == ABAC_MODE_PERMISSIVE)
		return (0);

	return (error);
}

int
abac_vnode_check_read(struct ucred *active_cred, struct ucred *file_cred,
    struct vnode *vp, struct label *vplabel)
{
	struct abac_label *subj, *obj;
	int error;

	ABAC_CHECK_LIVE(ABAC_OP_READ);
	ABAC_CHECK_ENABLED();

	/* Lazy load label from extattr if needed (ZFS) */
	abac_vnode_lazy_load(vp, vplabel);

	/* Get subject label from credential */
	if (active_cred == NULL || active_cred->cr_label == NULL)
		return (0);
	subj = SLOT(active_cred->cr_label);
	if (subj == NULL)
		subj = &abac_default_subject;

	/* Get object label from vnode */
	if (vplabel == NULL)
		return (0);
	obj = abac_vnode_obj_label(vp, vplabel);

	/* Evaluate rules */
	error = abac_rules_check(active_cred, subj, obj, ABAC_OP_READ, NULL);

	/* In permissive mode, log but allow */
	if (error != 0 && abac_mode == ABAC_MODE_PERMISSIVE)
		return (0);

	return (error);
}

int
abac_vnode_check_readdir(struct ucred *cred, struct vnode *dvp,
    struct label *dvplabel)
{
	struct abac_label *subj, *obj;
	int error;

	ABAC_CHECK_LIVE(ABAC_OP_READDIR);
	ABAC_CHECK_ENABLED();

	/* Lazy load label from extattr if needed (ZFS) */
	abac_vnode_lazy_load(dvp, dvplabel);

	if (cred == NULL || cred->cr_label == NULL)
		return (0);
	subj = SLOT(cred->cr_label);
	if (subj == NULL)
		subj = &abac_default_subject;

	if (dvplabel == NULL)
		return (0);
	obj = abac_vnode_obj_label(dvp, dvplabel);

	error = abac_rules_check(cred, subj, obj, ABAC_OP_READDIR, NULL);

	if (error != 0 && abac_mode == ABAC_MODE_PERMISSIVE)
		return (0);

	return (error);
}

int
abac_vnode_check_readlink(struct ucred *cred, struct vnode *vp,
    struct label *vplabel)
{
	struct abac_label *subj, *obj;
	int error;

	ABAC_CHECK_LIVE(ABAC_OP_READ);
	ABAC_CHECK_ENABLED();

	/* Lazy load label from extattr if needed (ZFS) */
	abac_vnode_lazy_load(vp, vplabel);

	/* Get subject label from credential */
	if (cred == NULL || cred->cr_label == NULL)
		return (0);
	subj = SLOT(cred->cr_label);
	if (subj == NULL)
		subj = &abac_default_subject;

	/* Get object label from vnode */
	if (vplabel == NULL)
		return (0);
	obj = abac_vnode_obj_label(vp, vplabel);

	/* Evaluate rules - use READ since readlink is reading symlink target */
	error = abac_rules_check(cred, subj, obj, ABAC_OP_READ, NULL);

	/* In permissive mode, log but allow */
	if (error != 0 && abac_mode == ABAC_MODE_PERMISSIVE)
		return (0);

	return (error);
}

int
abac_vnode_check_relabel(struct ucred *cred, struct vnode *vp,
    struct label *vplabel, struct label *newlabel)
{
	struct abac_label *subj, *obj, *newvl;
	int error;

	ABAC_CHECK_ENABLED();

	/* Lazy load label from extattr if needed (ZFS) */
	abac_vnode_lazy_load(vp, vplabel);

	if (cred == NULL || cred->cr_label == NULL)
		return (0);
	subj = SLOT(cred->cr_label);
	if (subj == NULL)
		subj = &abac_default_subject;

	if (vplabel == NULL)
		return (0);
	obj = abac_vnode_obj_label(vp, vplabel);

	/* Enforce privilege and no-upgrade before any permissive rule handling. */
	if (newlabel != NULL) {
		newvl = SLOT(newlabel);
		if (newvl != NULL) {
			error = abac_label_check_relabel(cred, subj, newvl,
			    "vnode");
			if (error != 0)
				return (error);
		}
	}

	/* Use SETEXTATTR as proxy for relabeling; nothing to evaluate idle. */
	if (!ABAC_OPS_LIVE(ABAC_OP_SETEXTATTR))
		return (0);
	error = abac_rules_check(cred, subj, obj, ABAC_OP_SETEXTATTR, NULL);

	if (error != 0 && abac_mode == ABAC_MODE_PERMISSIVE)
		return (0);

	return (error);
}

int
abac_vnode_check_rename_from(struct ucred *cred, struct vnode *dvp,
    struct label *dvplabel, struct vnode *vp, struct label *vplabel,
    struct componentname *cnp)
{
	struct abac_label *subj, *obj;
	int error;

	ABAC_CHECK_LIVE(ABAC_OP_RENAME);
	ABAC_CHECK_ENABLED();

	/* Lazy load label from extattr if needed (ZFS) */
	abac_vnode_lazy_load(vp, vplabel);

	if (cred == NULL || cred->cr_label == NULL)
		return (0);
	subj = SLOT(cred->cr_label);
	if (subj == NULL)
		subj = &abac_default_subject;

	/* Check against source file's label */
	if (vplabel == NULL)
		return (0);
	obj = abac_vnode_obj_label(vp, vplabel);

	error = abac_rules_check(cred, subj, obj, ABAC_OP_RENAME, NULL);

	if (error != 0 && abac_mode == ABAC_MODE_PERMISSIVE)
		return (0);

	return (error);
}

int
abac_vnode_check_rename_to(struct ucred *cred, struct vnode *dvp,
    struct label *dvplabel, struct vnode *vp, struct label *vplabel,
    int samedir, struct componentname *cnp)
{
	struct abac_label *subj, *obj;
	int error;

	ABAC_CHECK_LIVE(ABAC_OP_RENAME);
	ABAC_CHECK_ENABLED();

	/* Lazy load label from extattr if needed (ZFS) */
	abac_vnode_lazy_load(dvp, dvplabel);

	if (cred == NULL || cred->cr_label == NULL)
		return (0);
	subj = SLOT(cred->cr_label);
	if (subj == NULL)
		subj = &abac_default_subject;

	/* Check against target directory's label */
	if (dvplabel == NULL)
		return (0);
	obj = abac_vnode_obj_label(dvp, dvplabel);

	error = abac_rules_check(cred, subj, obj, ABAC_OP_RENAME, NULL);

	if (error != 0 && abac_mode == ABAC_MODE_PERMISSIVE)
		return (0);

	return (error);
}

int
abac_vnode_check_revoke(struct ucred *cred, struct vnode *vp,
    struct label *vplabel)
{
	struct abac_label *subj, *obj;
	int error;

	ABAC_CHECK_LIVE(ABAC_OP_WRITE);
	ABAC_CHECK_ENABLED();

	/* Lazy load label from extattr if needed (ZFS) */
	abac_vnode_lazy_load(vp, vplabel);

	if (cred == NULL || cred->cr_label == NULL)
		return (0);
	subj = SLOT(cred->cr_label);
	if (subj == NULL)
		subj = &abac_default_subject;

	if (vplabel == NULL)
		return (0);
	obj = abac_vnode_obj_label(vp, vplabel);

	/* Use WRITE as proxy for revoke - modifies file state */
	error = abac_rules_check(cred, subj, obj, ABAC_OP_WRITE, NULL);

	if (error != 0 && abac_mode == ABAC_MODE_PERMISSIVE)
		return (0);

	return (error);
}

int
abac_vnode_check_setacl(struct ucred *cred, struct vnode *vp,
    struct label *vplabel, acl_type_t type, struct acl *acl)
{
	struct abac_label *subj, *obj;
	int error;

	ABAC_CHECK_LIVE(ABAC_OP_WRITE);
	ABAC_CHECK_ENABLED();

	/* Lazy load label from extattr if needed (ZFS) */
	abac_vnode_lazy_load(vp, vplabel);

	if (cred == NULL || cred->cr_label == NULL)
		return (0);
	subj = SLOT(cred->cr_label);
	if (subj == NULL)
		subj = &abac_default_subject;

	if (vplabel == NULL)
		return (0);
	obj = abac_vnode_obj_label(vp, vplabel);

	/* Use WRITE as proxy for ACL modification */
	error = abac_rules_check(cred, subj, obj, ABAC_OP_WRITE, NULL);

	if (error != 0 && abac_mode == ABAC_MODE_PERMISSIVE)
		return (0);

	return (error);
}

int
abac_vnode_check_setextattr(struct ucred *cred, struct vnode *vp,
    struct label *vplabel, int attrnamespace, const char *name)
{
	struct abac_label *subj, *obj, *stored;
	bool isdefault;
	int error;

	ABAC_CHECK_ENABLED();

	/*
	 * Always protect our own label attribute from modification.
	 * This prevents unauthorized changes to security labels.
	 *
	 * Note: mac_abac_ctl uses this path to set labels, so rules must
	 * allow setextattr for administrative processes. Example:
	 *   allow setextattr type=admin -> *
	 *   deny setextattr * -> *
	 */
	if (attrnamespace == ABAC_EXTATTR_NAMESPACE &&
	    name != NULL && strcmp(name, abac_extattr_name) == 0) {
		/* Get subject label from credential */
		if (cred == NULL || cred->cr_label == NULL)
			return (EPERM);
		subj = SLOT(cred->cr_label);
		if (subj == NULL)
			subj = &abac_default_subject;

		if (vplabel == NULL)
			return (EPERM);

		/*
		 * This hook cannot inspect the value being written, so a confined
		 * subject must use the checked ABAC_SYS_SETLABEL path instead.
		 */
		if (!abac_label_is_default(subj)) {
			if (abac_log_level >= ABAC_LOG_DENY)
				log(LOG_WARNING, "abac: direct setextattr of "
				    "mac_abac label denied for confined subject,"
				    " pid %d uid %d\n",
				    curproc != NULL ? curproc->p_pid : 0,
				    (int)cred->cr_uid);
			return (EPERM);
		}

		/* Check setextattr operation */
		/* Rule-independent checks done; no rule names the operation. */
		if (!ABAC_OPS_LIVE(ABAC_OP_SETEXTATTR))
			return (0);

		/*
		 * The object is what the file is labelled now, whether or not
		 * a hook has read that label before.  A label read here is
		 * used for this check only and not stored in the vnode: the
		 * caller is about to replace the attribute, and the next hook
		 * must read the new one.  The callers run this check before
		 * they enter VOP_SETEXTATTR(), so reading is not nested in
		 * the write.
		 */
		stored = NULL;
		if (SLOT(vplabel) == ABAC_LABEL_NEEDS_LOAD) {
			ASSERT_VOP_LOCKED(vp, __func__);
			stored = abac_vnode_read_extattr(vp, &isdefault);
			obj = stored != NULL ? stored : &abac_default_object;
		} else
			obj = abac_vnode_obj_label(vp, vplabel);
		error = abac_rules_check(cred, subj, obj, ABAC_OP_SETEXTATTR, NULL);
		abac_label_free(stored);

		/* In permissive mode, log but allow */
		if (error != 0 && abac_mode == ABAC_MODE_PERMISSIVE)
			return (0);

		return (error);
	}

	return (0);
}

int
abac_vnode_check_setflags(struct ucred *cred, struct vnode *vp,
    struct label *vplabel, u_long flags)
{
	struct abac_label *subj, *obj;
	int error;

	ABAC_CHECK_LIVE(ABAC_OP_WRITE);
	ABAC_CHECK_ENABLED();

	/* Lazy load label from extattr if needed (ZFS) */
	abac_vnode_lazy_load(vp, vplabel);

	if (cred == NULL || cred->cr_label == NULL)
		return (0);
	subj = SLOT(cred->cr_label);
	if (subj == NULL)
		subj = &abac_default_subject;

	if (vplabel == NULL)
		return (0);
	obj = abac_vnode_obj_label(vp, vplabel);

	/* Use WRITE as proxy for setting file flags */
	error = abac_rules_check(cred, subj, obj, ABAC_OP_WRITE, NULL);

	if (error != 0 && abac_mode == ABAC_MODE_PERMISSIVE)
		return (0);

	return (error);
}

int
abac_vnode_check_setmode(struct ucred *cred, struct vnode *vp,
    struct label *vplabel, mode_t mode)
{
	struct abac_label *subj, *obj;
	int error;

	ABAC_CHECK_LIVE(ABAC_OP_WRITE);
	ABAC_CHECK_ENABLED();

	/* Lazy load label from extattr if needed (ZFS) */
	abac_vnode_lazy_load(vp, vplabel);

	if (cred == NULL || cred->cr_label == NULL)
		return (0);
	subj = SLOT(cred->cr_label);
	if (subj == NULL)
		subj = &abac_default_subject;

	if (vplabel == NULL)
		return (0);
	obj = abac_vnode_obj_label(vp, vplabel);

	/* Use WRITE as proxy for chmod */
	error = abac_rules_check(cred, subj, obj, ABAC_OP_WRITE, NULL);

	if (error != 0 && abac_mode == ABAC_MODE_PERMISSIVE)
		return (0);

	return (error);
}

int
abac_vnode_check_setowner(struct ucred *cred, struct vnode *vp,
    struct label *vplabel, uid_t uid, gid_t gid)
{
	struct abac_label *subj, *obj;
	int error;

	ABAC_CHECK_LIVE(ABAC_OP_WRITE);
	ABAC_CHECK_ENABLED();

	/* Lazy load label from extattr if needed (ZFS) */
	abac_vnode_lazy_load(vp, vplabel);

	if (cred == NULL || cred->cr_label == NULL)
		return (0);
	subj = SLOT(cred->cr_label);
	if (subj == NULL)
		subj = &abac_default_subject;

	if (vplabel == NULL)
		return (0);
	obj = abac_vnode_obj_label(vp, vplabel);

	/* Use WRITE as proxy for chown */
	error = abac_rules_check(cred, subj, obj, ABAC_OP_WRITE, NULL);

	if (error != 0 && abac_mode == ABAC_MODE_PERMISSIVE)
		return (0);

	return (error);
}

int
abac_vnode_check_setutimes(struct ucred *cred, struct vnode *vp,
    struct label *vplabel, struct timespec atime, struct timespec mtime)
{
	struct abac_label *subj, *obj;
	int error;

	ABAC_CHECK_LIVE(ABAC_OP_WRITE);
	ABAC_CHECK_ENABLED();

	/* Lazy load label from extattr if needed (ZFS) */
	abac_vnode_lazy_load(vp, vplabel);

	if (cred == NULL || cred->cr_label == NULL)
		return (0);
	subj = SLOT(cred->cr_label);
	if (subj == NULL)
		subj = &abac_default_subject;

	if (vplabel == NULL)
		return (0);
	obj = abac_vnode_obj_label(vp, vplabel);

	/* Use WRITE as proxy for utimes */
	error = abac_rules_check(cred, subj, obj, ABAC_OP_WRITE, NULL);

	if (error != 0 && abac_mode == ABAC_MODE_PERMISSIVE)
		return (0);

	return (error);
}

int
abac_vnode_check_stat(struct ucred *active_cred, struct ucred *file_cred,
    struct vnode *vp, struct label *vplabel)
{
	struct abac_label *subj, *obj;
	int error;

	ABAC_CHECK_LIVE(ABAC_OP_STAT);
	ABAC_CHECK_ENABLED();

	/* Lazy load label from extattr if needed (ZFS) */
	abac_vnode_lazy_load(vp, vplabel);

	if (active_cred == NULL || active_cred->cr_label == NULL)
		return (0);
	subj = SLOT(active_cred->cr_label);
	if (subj == NULL)
		subj = &abac_default_subject;

	if (vplabel == NULL)
		return (0);
	obj = abac_vnode_obj_label(vp, vplabel);

	error = abac_rules_check(active_cred, subj, obj, ABAC_OP_STAT, NULL);

	if (error != 0 && abac_mode == ABAC_MODE_PERMISSIVE)
		return (0);

	return (error);
}

int
abac_vnode_check_unlink(struct ucred *cred, struct vnode *dvp,
    struct label *dvplabel, struct vnode *vp, struct label *vplabel,
    struct componentname *cnp)
{
	struct abac_label *subj, *obj;
	int error;

	ABAC_CHECK_LIVE(ABAC_OP_UNLINK);
	ABAC_CHECK_ENABLED();

	/* Lazy load label from extattr if needed (ZFS) */
	abac_vnode_lazy_load(vp, vplabel);

	if (cred == NULL || cred->cr_label == NULL)
		return (0);
	subj = SLOT(cred->cr_label);
	if (subj == NULL)
		subj = &abac_default_subject;

	/* Check against target file's label */
	if (vplabel == NULL)
		return (0);
	obj = abac_vnode_obj_label(vp, vplabel);

	error = abac_rules_check(cred, subj, obj, ABAC_OP_UNLINK, NULL);

	if (error != 0 && abac_mode == ABAC_MODE_PERMISSIVE)
		return (0);

	return (error);
}

int
abac_vnode_check_write(struct ucred *active_cred, struct ucred *file_cred,
    struct vnode *vp, struct label *vplabel)
{
	struct abac_label *subj, *obj;
	int error;

	ABAC_CHECK_LIVE(ABAC_OP_WRITE);
	ABAC_CHECK_ENABLED();

	/* Lazy load label from extattr if needed (ZFS) */
	abac_vnode_lazy_load(vp, vplabel);

	/* Get subject label from credential */
	if (active_cred == NULL || active_cred->cr_label == NULL)
		return (0);
	subj = SLOT(active_cred->cr_label);
	if (subj == NULL)
		subj = &abac_default_subject;

	/* Get object label from vnode */
	if (vplabel == NULL)
		return (0);
	obj = abac_vnode_obj_label(vp, vplabel);

	/* Evaluate rules */
	error = abac_rules_check(active_cred, subj, obj, ABAC_OP_WRITE, NULL);

	/* In permissive mode, log but allow */
	if (error != 0 && abac_mode == ABAC_MODE_PERMISSIVE)
		return (0);

	return (error);
}

/*
 * Check mmap protection downgrade (W^X enforcement).
 *
 * This hook is called when mmap() protections might be downgraded
 * (e.g., from RWX to RX or RW). This is the companion to mprotect()
 * for W^X enforcement.
 *
 * Unlike check_mprotect which returns an error, this hook modifies
 * the protection bits directly by clearing disallowed combinations.
 *
 * For example, to enforce W^X on untrusted code:
 *   - If PROT_WRITE and PROT_EXEC are both set, clear PROT_EXEC
 *
 * Currently we don't modify protections - this is a stub for future
 * W^X policy implementation. To enable, rules would look like:
 *   deny mmap type=untrusted -> *   (with PROT_WRITE|PROT_EXEC check)
 */
void
abac_vnode_check_mmap_downgrade(struct ucred *cred, struct vnode *vp,
    struct label *vplabel, int *prot)
{
	/*
	 * Stub implementation - does not modify protections.
	 *
	 * A full W^X implementation would:
	 * 1. Get subject/object labels
	 * 2. Check if policy requires W^X for this combination
	 * 3. If (*prot & (PROT_WRITE | PROT_EXEC)) == (PROT_WRITE | PROT_EXEC)
	 *    then *prot &= ~PROT_EXEC;
	 */
	(void)cred;
	(void)vp;
	(void)vplabel;
	(void)prot;
}

/*
 * Set vnode label in extended attribute.
 *
 * This hook is called when a label needs to be written to persistent
 * storage (extended attribute). It's typically invoked after
 * vnode_check_relabel approves the label change.
 *
 * The intlabel parameter contains the new label to write.
 *
 * Returns 0 on success, error code on failure.
 */
int
abac_vnode_setlabel_extattr(struct ucred *cred, struct vnode *vp,
    struct label *vplabel, struct label *intlabel)
{
	struct abac_label *newlabel;
	char *buf;
	int error, len;

	ABAC_CHECK_ENABLED();

	if (intlabel == NULL)
		return (EINVAL);

	newlabel = SLOT(intlabel);
	if (newlabel == NULL)
		return (EINVAL);

	/*
	 * Allocate buffer on heap for consistency with other label
	 * operations and to reduce kernel stack pressure.
	 */
	buf = malloc(ABAC_MAX_LABEL_LEN, M_TEMP, M_WAITOK);

	/* Serialize label to string format */
	len = abac_label_to_string(newlabel, buf, ABAC_MAX_LABEL_LEN);
	if (len < 0) {
		free(buf, M_TEMP);
		return (EINVAL);
	}

	/* Write to extended attribute */
	error = vn_extattr_set(vp, UIO_SYSSPACE, ABAC_EXTATTR_NAMESPACE,
	    abac_extattr_name, len, buf, curthread);

	free(buf, M_TEMP);

	if (error == 0 && vplabel != NULL) {
		/* Update in-memory label - allocate if needed */
		struct abac_label *vl = SLOT(vplabel);
		if (vl == NULL || vl == ABAC_LABEL_NEEDS_LOAD) {
			vl = abac_label_alloc(M_WAITOK);
			if (vl != NULL) {
				SLOT_SET(vplabel, vl);
				abac_label_copy(newlabel, vl);
			}
		} else {
			abac_label_copy(newlabel, vl);
		}
	}

	return (error);
}

/*
 * Mount label lifecycle
 */

void
abac_mount_init_label(struct label *label)
{

	SLOT_SET(label, NULL);
}

void
abac_mount_destroy_label(struct label *label)
{

	SLOT_SET(label, NULL);
}
