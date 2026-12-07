/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * Resource domains, slice E0a: identity, lifetime, descriptor rights, creation
 * authority and jail binding.  No process membership, no accounting and no
 * enforcement; every policy request is refused.
 *
 * Objects
 *
 *   A domain is an entry in a tree below the root domain.  A child names its
 *   parent for life (the chain is immutable), is keyed by a name unique among
 *   its siblings while it is ALIVE, and has a 64-bit id that is never
 *   reused (with the boot identity, a stale id cannot be mistaken for a new
 *   domain).  States:
 *
 *	ALIVE	  may be opened by key, bound to jails and have children.
 *	RETIRED   retired by a holder of CAP_RDOM_DELETE.  Retiring is
 *		  recursive (a retired domain cannot keep a live subtree
 *		  nobody can reach), removes the key (the name is free to
 *		  create again) and fences new bindings, new children and new
 *		  opens.  Jails already bound, and open descriptors, are not
 *		  touched.
 *	DEAD	  RETIRED with no references.  Entered and freed in one
 *		  critical section, so it is never observable.
 *
 *   References are counted in the domain: bound jails (prisons), open
 *   descriptors (handles) and live child entries (children).  The root
 *   domain is static and never retires.  No tombstone is kept: ids only grow,
 *   so a stale open (expected_id of an identity that is gone, retired or
 *   replaced under the same key) is recognised as ESTALE without any record
 *   of the dead domain.
 *
 * Locks (E0a) and what is proved
 *
 *   allprison_lock  ->  rdom_lock
 *
 *   rdom_lock is a leaf mutex.  While it is held this file takes no other
 *   lock except the lockless uidinfo counter (chgrdomcnt) and never sleeps,
 *   never frees a domain, never calls uifree() and never touches a prison's
 *   locks; frees are collected on a list and done after the unlock.  The
 *   only callers that hold a lock above it are the jail hooks, which hold
 *   allprison_lock (shared or exclusive) and no pr_mtx.  The cdev and
 *   descriptor entry points hold no lock.  Nothing here takes allprison_lock,
 *   so an edge rdom_lock -> allprison_lock does not exist; E0b's PROC_LOCK ->
 *   rdom_lock edge is compatible because the jail attach path drops
 *   allprison_lock before PROC_LOCK.
 *
 *   A domain bound to a prison is released only from rdom_prison_release(),
 *   called from the prison's last-free path, so the domain's last release
 *   always follows the prison's.  A domain is never released by a path that
 *   can reach prison_free().
 *
 * Prison binding (pr_rdom)
 *
 *   pr_rdom, pr_rdom_bound and the prisons count they imply are changed only
 *   with allprison_lock held exclusive, and only while the prison has no
 *   user references beyond its persistence reference and no children, so no
 *   process is in the jail.  Readers hold allprison_lock (shared is enough)
 *   or own the unpublished prison.  The binding is set once explicitly; the
 *   inherited one made at creation may be replaced by that one explicit
 *   bind.  It is dropped at the prison's last free.
 *
 * Creator accounting
 *
 *   A creator in a jail is charged to the topmost jail of its tree, the
 *   ancestor that is a child of prison0 (pr_rdom_made, bounded by
 *   kern.rdom.max_per_prison), so a tenant's nested jails share one cap and
 *   cannot multiply it by children.max.  The top jail outlives its
 *   descendants (each holds its parent), so the pointer a domain keeps is valid
 *   until that jail's own last free, which clears it.  Charge and uncharge are
 *   both under rdom_lock on that one jail, whichever of the domain or the jail
 *   is freed first; a host creator to its real uid (ui_rdomcnt,
 *   kern.rdom.max_per_uid).  A domain remembers a jailed creator's prison
 *   without a reference (a reference could close a cycle with the binding) on
 *   the prison's pr_rdoms list, under rdom_lock; the prison's last free walks
 *   that list (only the domains it created) and clears the pointers before
 *   the prison is freed.
 *
 * Authority
 *
 *   Authority comes from descriptors.  RDOM_ROOT, the only way to a
 *   descriptor over the global root, is refused to a jailed caller (EPERM) and
 *   in capability mode (ECAPMODE); a jail is handed a descriptor for its own
 *   domain by a host opener.  Every other operation works only on descriptors
 *   the caller holds, and a descriptor reaches only its own subtree (there is
 *   no way to open a parent), so a jail cannot name another tenant's domain.
 *   Creation additionally needs PRIV_RDOM_CREATE, which a jail's root has.
 *
 * E0b note
 *
 *   Binding is refused while the jail is not empty, judged by pr_uref (above
 *   persistence) and pr_childcount under allprison_lock exclusive.  An attach
 *   takes its uref before it drops allprison_lock and commits the credential
 *   later, so this holds for E0a, which has no membership.  E0b adds process
 *   membership and MUST re-prove emptiness against that window (a process whose
 *   attach is committed after the bind) and implement the retired-domain fence
 *   at the PROC_LOCK commit of do_jail_attach, not before it.
 */

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/capsicum.h>
#include <sys/conf.h>
#include <sys/fcntl.h>
#include <sys/file.h>
#include <sys/filedesc.h>
#include <sys/jail.h>
#include <sys/kernel.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mutex.h>
#include <sys/priv.h>
#include <sys/proc.h>
#include <sys/queue.h>
#include <sys/rdom.h>
#include <sys/resourcevar.h>
#include <sys/sx.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/tree.h>
#include <sys/ucred.h>
#include <sys/user.h>

CTASSERT(sizeof(struct rdom_root) == 56);
CTASSERT(sizeof(struct rdom_open) == 136);
CTASSERT(sizeof(struct rdom_state) == 160);
CTASSERT(sizeof(struct rdom_info) == 176);
CTASSERT(sizeof(struct rdom_retire) == 56);
CTASSERT(sizeof(struct rdom_next) == 200);
CTASSERT(sizeof(struct rdom_policy) == 40);

static MALLOC_DEFINE(M_RDOM, "rdom", "Resource domains");

enum rdom_st { RDOM_ST_ALIVE, RDOM_ST_RETIRED, RDOM_ST_DEAD };

struct rdom;
RB_HEAD(rdom_keys, rdom);
RB_HEAD(rdom_ids, rdom);

struct rdom {
	RB_ENTRY(rdom)	key_link;	/* parent's by_key while keyed */
	RB_ENTRY(rdom)	id_link;	/* parent's by_id */
	LIST_ENTRY(rdom) creator_link;	/* creator_pr->pr_rdoms */
	struct rdom	*free_next;	/* reap list */
	struct rdom_keys by_key;
	struct rdom_ids	by_id;
	struct rdom	*parent;	/* immutable */
	struct uidinfo	*creator_ui;	/* host creator: held, charged rdomcnt */
	struct prison	*creator_pr;	/* jailed creator: NOT held (see above) */
	uint64_t	id;		/* immutable, never reused */
	u_int		prisons;	/* references */
	u_int		handles;
	u_int		children;
	uint32_t	depth;
	uint32_t	key_len;
	enum rdom_st	state;
	bool		keyed;
	uint8_t		key[RDOM_KEY_MAX];
};

#define	RDOM_REFS(rd)	((rd)->prisons + (rd)->handles + (rd)->children)

static int
rdom_key_cmp(struct rdom *a, struct rdom *b)
{
	int c;

	c = memcmp(a->key, b->key, MIN(a->key_len, b->key_len));
	if (c != 0)
		return (c);
	return ((a->key_len > b->key_len) - (a->key_len < b->key_len));
}

static int
rdom_id_cmp(struct rdom *a, struct rdom *b)
{

	return ((a->id > b->id) - (a->id < b->id));
}

RB_GENERATE_STATIC(rdom_keys, rdom, key_link, rdom_key_cmp);
RB_GENERATE_STATIC(rdom_ids, rdom, id_link, rdom_id_cmp);

static struct rdom root_domain = { .id = 1, .state = RDOM_ST_ALIVE };
static struct mtx rdom_lock;
MTX_SYSINIT(rdom_lock, &rdom_lock, "resource domains", MTX_DEF);
static uint64_t boot_identity[2];
static uint64_t next_id = 2;		/* (rdom_lock) */
static u_int entries;			/* (rdom_lock) live non-root domains */

/* Limits.  Zero refuses every creation. */
static u_int rdom_max = 16384;
static u_int rdom_max_uid = 1024;
static u_int rdom_max_prison = 256;

static SYSCTL_NODE(_kern, OID_AUTO, rdom, CTLFLAG_RD | CTLFLAG_MPSAFE, 0,
    "Resource domains");
SYSCTL_UINT(_kern_rdom, OID_AUTO, max, CTLFLAG_RWTUN, &rdom_max, 0,
    "Maximum live resource domains");
SYSCTL_UINT(_kern_rdom, OID_AUTO, max_per_uid, CTLFLAG_RWTUN, &rdom_max_uid, 0,
    "Maximum live resource domains per creating real uid");
SYSCTL_UINT(_kern_rdom, OID_AUTO, max_per_prison, CTLFLAG_RWTUN,
    &rdom_max_prison, 0,
    "Maximum live resource domains created from one jail");
SYSCTL_UINT(_kern_rdom, OID_AUTO, count, CTLFLAG_RD, &entries, 0,
    "Live resource domains");
static const uint64_t rdom_features = 0;
SYSCTL_U64(_kern_rdom, OID_AUTO, features, CTLFLAG_RD,
    __DECONST(uint64_t *, &rdom_features), 0,
    "Enforcement feature bits (RDOM_CAP_*): none in this version");

static fo_stat_t rdom_stat;
static fo_close_t rdom_close;
static fo_fill_kinfo_t rdom_fill_kinfo;

static const struct fileops rdom_ops = {
	.fo_read = invfo_rdwr,
	.fo_write = invfo_rdwr,
	.fo_truncate = invfo_truncate,
	.fo_ioctl = invfo_ioctl,
	.fo_poll = invfo_poll,
	.fo_kqfilter = invfo_kqfilter,
	.fo_stat = rdom_stat,
	.fo_close = rdom_close,
	.fo_chmod = invfo_chmod,
	.fo_chown = invfo_chown,
	.fo_sendfile = invfo_sendfile,
	.fo_fill_kinfo = rdom_fill_kinfo,
	.fo_flags = DFLAG_PASSABLE,
};

static bool
zero_bytes(const void *p, size_t n)
{
	const uint8_t *b = p;

	while (n-- != 0)
		if (*b++ != 0)
			return (false);
	return (true);
}

static bool
same_boot(const uint64_t boot[2])
{

	return (memcmp(boot, boot_identity, sizeof(boot_identity)) == 0);
}

static bool
rdom_below(struct rdom *rd, struct rdom *anc)
{

	for (; rd != NULL; rd = rd->parent)
		if (rd == anc)
			return (true);
	return (false);
}

/*
 * Reclaim.  All of these run with rdom_lock held and only move a domain onto
 * a list; rdom_free_list() does the frees after the unlock.
 */
static void
rdom_unlink_locked(struct rdom *rd, struct rdom **list)
{
	struct rdom *parent;

	mtx_assert(&rdom_lock, MA_OWNED);
	KASSERT(rd != &root_domain, ("rdom: reclaiming the root"));
	KASSERT(rd->state == RDOM_ST_RETIRED && RDOM_REFS(rd) == 0,
	    ("rdom %ju: reclaim in state %d with %u/%u/%u refs",
	    (uintmax_t)rd->id, rd->state, rd->prisons, rd->handles,
	    rd->children));
	parent = rd->parent;
	rd->state = RDOM_ST_DEAD;
	if (rd->keyed) {
		RB_REMOVE(rdom_keys, &parent->by_key, rd);
		rd->keyed = false;
	}
	RB_REMOVE(rdom_ids, &parent->by_id, rd);
	KASSERT(parent->children > 0, ("rdom %ju: children underflow",
	    (uintmax_t)parent->id));
	parent->children--;
	KASSERT(entries > 0, ("rdom: entries underflow"));
	entries--;
	if (rd->creator_pr != NULL) {
		KASSERT(rd->creator_pr->pr_rdom_made > 0,
		    ("rdom: pr_rdom_made underflow"));
		LIST_REMOVE(rd, creator_link);
		rd->creator_pr->pr_rdom_made--;
		rd->creator_pr = NULL;
	}
	if (rd->creator_ui != NULL)
		(void)chgrdomcnt(rd->creator_ui, -1, 0);
	rd->free_next = *list;
	*list = rd;
}

/* A reference was dropped: reclaim rd and any retired ancestors it freed. */
static void
rdom_reap_locked(struct rdom *rd, struct rdom **list)
{
	struct rdom *parent;

	while (rd != &root_domain && rd->state == RDOM_ST_RETIRED &&
	    RDOM_REFS(rd) == 0) {
		parent = rd->parent;
		rdom_unlink_locked(rd, list);
		rd = parent;
	}
}

static void
rdom_free_list(struct rdom *list)
{
	struct rdom *rd;

	while ((rd = list) != NULL) {
		list = rd->free_next;
		if (rd->creator_ui != NULL)
			uifree(rd->creator_ui);
		free(rd, M_RDOM);
	}
}

/*
 * Retire rd and, because nobody can reach them otherwise, every descendant.
 * Recursion depth is bounded by RDOM_DEPTH_MAX.  The caller holds a handle
 * on rd, so rd itself is never reclaimed here.
 */
static void
rdom_retire_locked(struct rdom *rd, struct rdom **list)
{
	struct rdom *c, *tmp;

	mtx_assert(&rdom_lock, MA_OWNED);
	RB_FOREACH_SAFE(c, rdom_ids, &rd->by_id, tmp)
		rdom_retire_locked(c, list);
	if (rd->state == RDOM_ST_ALIVE) {
		rd->state = RDOM_ST_RETIRED;
		if (rd->keyed) {
			RB_REMOVE(rdom_keys, &rd->parent->by_key, rd);
			rd->keyed = false;
		}
	}
	if (RDOM_REFS(rd) == 0 && rd != &root_domain)
		rdom_unlink_locked(rd, list);
}

static void
rdom_fill_state(struct rdom *rd, struct rdom_state *st)
{

	mtx_assert(&rdom_lock, MA_OWNED);
	memset(st, 0, sizeof(*st));
	memcpy(st->boot, boot_identity, sizeof(st->boot));
	st->id = rd->id;
	st->parent_id = rd->parent != NULL ? rd->parent->id : 0;
	st->prisons = rd->prisons;
	st->handles = rd->handles;
	st->children = rd->children;
	st->capabilities = rdom_features;
	st->state = rd->state == RDOM_ST_ALIVE ? RDOM_STATE_ALIVE :
	    RDOM_STATE_RETIRED;
	st->depth = rd->depth;
	st->key_len = rd->key_len;
	memcpy(st->key, rd->key, rd->key_len);
}

/*
 * Descriptors.
 */
static int
rdom_close(struct file *fp, struct thread *td __unused)
{
	struct rdom *rd = fp->f_data, *list;

	list = NULL;
	mtx_lock(&rdom_lock);
	KASSERT(rd->handles > 0, ("rdom %ju: handle underflow",
	    (uintmax_t)rd->id));
	rd->handles--;
	rdom_reap_locked(rd, &list);
	mtx_unlock(&rdom_lock);
	rdom_free_list(list);
	return (0);
}

static int
rdom_stat(struct file *fp, struct stat *sb, struct ucred *cred __unused)
{
	struct rdom *rd = fp->f_data;

	bzero(sb, sizeof(*sb));
	sb->st_mode = S_IFCHR | S_IRUSR | S_IWUSR;
	sb->st_nlink = 1;
	sb->st_ino = rd->id;
	return (0);
}

static int
rdom_fill_kinfo(struct file *fp, struct kinfo_file *kif,
    struct filedesc *fdp __unused)
{
	struct rdom *rd = fp->f_data;

	kif->kf_type = KF_TYPE_RDOM;
	snprintf(kif->kf_path, sizeof(kif->kf_path), "rdom:%ju",
	    (uintmax_t)rd->id);
	return (0);
}

/* Get the descriptor, which must be a domain and carry the needed rights. */
static int
rdom_fget(struct thread *td, int fd, const cap_rights_t *needed,
    struct file **fpp)
{
	struct file *fp;
	int error;

	error = fget(td, fd, needed, &fp);
	if (error != 0)
		return (error);
	if (fp->f_ops != &rdom_ops) {
		fdrop(fp, td);
		return (EINVAL);
	}
	*fpp = fp;
	return (0);
}

/* A new descriptor for rd; the caller has counted the handle. */
static int
rdom_alloc_fd(struct thread *td, struct file **fpp, int *fdp)
{

	return (falloc_caps(td, fpp, fdp, O_CLOEXEC, NULL));
}

static int
rdom_op_root(struct thread *td, struct rdom_root *req)
{
	struct file *fp;
	int error, fd;

	if (req->version != RDOM_VERSION || req->size != sizeof(*req) ||
	    req->reserved0 != 0 ||
	    !zero_bytes(req->reserved, sizeof(req->reserved)))
		return (EINVAL);
	/*
	 * The root descriptor carries every right over every domain, so it
	 * is never an ambient grant: not to a jail (a jail is handed a
	 * descriptor for its own subtree by a host opener) and not in
	 * capability mode.
	 */
	if (IN_CAPABILITY_MODE(td))
		return (ECAPMODE);
	if (jailed(td->td_ucred))
		return (EPERM);
	error = priv_check(td, PRIV_RDOM_CREATE);
	if (error != 0)
		return (error);
	error = rdom_alloc_fd(td, &fp, &fd);
	if (error != 0)
		return (error);
	mtx_lock(&rdom_lock);
	root_domain.handles++;
	finit(fp, FREAD | FWRITE, DTYPE_RDOM, &root_domain, &rdom_ops);
	mtx_unlock(&rdom_lock);
	fdrop(fp, td);
	memcpy(req->boot, boot_identity, sizeof(req->boot));
	req->id = root_domain.id;
	req->fd = fd;
	return (0);
}

static int
rdom_op_open(struct thread *td, struct rdom_open *req)
{
	struct file *pfp, *fp;
	struct rdom *parent, *rd, *candidate, *list;
	struct prison *cpr;
	struct ucred *cred;
	struct rdom key;
	bool create, injail;
	int error, fd;

	if (req->version != RDOM_VERSION || req->size != sizeof(*req) ||
	    (req->flags & ~RDOM_CREATE) != 0 || req->key_len == 0 ||
	    req->key_len > RDOM_KEY_MAX ||
	    !zero_bytes(req->reserved, sizeof(req->reserved)) ||
	    !zero_bytes(req->key + req->key_len, RDOM_KEY_MAX - req->key_len))
		return (EINVAL);
	create = (req->flags & RDOM_CREATE) != 0;
	/* An expected identity is open-only: never create on a stale id. */
	if (req->expected_id != 0 && create)
		return (EINVAL);
	if (!same_boot(req->boot))
		return (ESTALE);
	error = rdom_fget(td, req->parent_fd, &cap_rdom_configure_rights, &pfp);
	if (error != 0)
		return (error);
	parent = pfp->f_data;
	candidate = NULL;
	if (create) {
		error = priv_check(td, PRIV_RDOM_CREATE);
		if (error != 0)
			goto out_pfp;
		candidate = malloc(sizeof(*candidate), M_RDOM,
		    M_WAITOK | M_ZERO);
	}
	error = rdom_alloc_fd(td, &fp, &fd);
	if (error != 0)
		goto out_cand;

	cred = td->td_ucred;
	cpr = cred->cr_prison;
	injail = cpr != &prison0;
	/*
	 * Charge the topmost jail of the creator's tree (the child of prison0
	 * on its parent chain), so nested jails of one tenant share one cap.
	 * The chain is stable: this thread's credential holds cpr, and each
	 * jail holds its parent.
	 */
	while (injail && cpr->pr_parent != &prison0) {
		KASSERT(cpr->pr_parent != NULL, ("rdom: orphan prison"));
		cpr = cpr->pr_parent;
	}
	list = NULL;
	key.key_len = req->key_len;
	memcpy(key.key, req->key, req->key_len);

	mtx_lock(&rdom_lock);
	rd = NULL;
	if (parent->state != RDOM_ST_ALIVE) {
		error = ESTALE;
	} else {
		rd = RB_FIND(rdom_keys, &parent->by_key, &key);
		if (req->expected_id != 0 && req->expected_id >= next_id) {
			error = EINVAL;
		} else if (req->expected_id != 0 &&
		    (rd == NULL || rd->id != req->expected_id)) {
			/* Ids are never reused, so this identity is gone. */
			error = ESTALE;
		} else if (rd == NULL && !create) {
			error = ENOENT;
		} else if (rd == NULL) {
			if (entries >= rdom_max ||
			    parent->depth >= RDOM_DEPTH_MAX ||
			    next_id == UINT64_MAX)
				error = ENOSPC;
			/*
			 * A jailed creator is charged to its jail only, never to
			 * its uid (a jail's root and the host's root are one uid
			 * and must not share a counter); a host creator to its
			 * real uid.
			 */
			else if (injail ? cpr->pr_rdom_made >= rdom_max_prison :
			    (rdom_max_uid == 0 ||
			    !chgrdomcnt(cred->cr_ruidinfo, 1, rdom_max_uid)))
				error = EDQUOT;
			else {
				rd = candidate;
				candidate = NULL;
				rd->parent = parent;
				rd->id = next_id++;
				rd->depth = parent->depth + 1;
				rd->state = RDOM_ST_ALIVE;
				rd->key_len = req->key_len;
				memcpy(rd->key, req->key, req->key_len);
				RB_INIT(&rd->by_key);
				RB_INIT(&rd->by_id);
				if (injail) {
					rd->creator_pr = cpr;
					LIST_INSERT_HEAD(&cpr->pr_rdoms, rd,
					    creator_link);
					cpr->pr_rdom_made++;
				} else {
					uihold(cred->cr_ruidinfo);
					rd->creator_ui = cred->cr_ruidinfo;
				}
				if (RB_INSERT(rdom_keys, &parent->by_key, rd) !=
				    NULL ||
				    RB_INSERT(rdom_ids, &parent->by_id, rd) !=
				    NULL)
					panic("rdom: duplicate key or id");
				rd->keyed = true;
				parent->children++;
				entries++;
			}
		}
	}
	if (error == 0) {
		KASSERT(rd->state == RDOM_ST_ALIVE,
		    ("rdom %ju: open of a non-alive domain", (uintmax_t)rd->id));
		rd->handles++;
		finit(fp, FREAD | FWRITE, DTYPE_RDOM, rd, &rdom_ops);
		req->id = rd->id;
	}
	mtx_unlock(&rdom_lock);
	if (error != 0) {
		/* fp is still a badfileops file: closing it frees only fd. */
		fdclose(td, fp, fd);
	} else
		req->fd = fd;
	fdrop(fp, td);
	rdom_free_list(list);
out_cand:
	free(candidate, M_RDOM);
out_pfp:
	fdrop(pfp, td);
	return (error);
}

static int
rdom_op_state(struct thread *td, int fd, const cap_rights_t *needed,
    struct rdom_state *st)
{
	struct file *fp;
	int error;

	error = rdom_fget(td, fd, needed, &fp);
	if (error != 0)
		return (error);
	mtx_lock(&rdom_lock);
	rdom_fill_state(fp->f_data, st);
	mtx_unlock(&rdom_lock);
	fdrop(fp, td);
	return (0);
}

static int
rdom_op_info(struct thread *td, struct rdom_info *req)
{

	if (req->version != RDOM_VERSION || req->size != sizeof(*req) ||
	    req->reserved0 != 0 ||
	    !zero_bytes(&req->state, sizeof(req->state)))
		return (EINVAL);
	return (rdom_op_state(td, req->fd, &cap_rdom_observe_rights,
	    &req->state));
}

static int
rdom_op_next(struct thread *td, struct rdom_next *req)
{
	struct file *fp;
	struct rdom *rd, *child;
	struct rdom key;
	int error;

	if (req->version != RDOM_VERSION || req->size != sizeof(*req) ||
	    req->reserved0 != 0 ||
	    !zero_bytes(req->reserved, sizeof(req->reserved)) ||
	    !zero_bytes(&req->state, sizeof(req->state)))
		return (EINVAL);
	error = rdom_fget(td, req->fd, &cap_rdom_observe_rights, &fp);
	if (error != 0)
		return (error);
	rd = fp->f_data;
	error = ENOENT;
	if (req->cursor != UINT64_MAX) {
		key.id = req->cursor + 1;
		mtx_lock(&rdom_lock);
		child = RB_NFIND(rdom_ids, &rd->by_id, &key);
		if (child != NULL) {
			rdom_fill_state(child, &req->state);
			req->cursor = child->id;
			error = 0;
		}
		mtx_unlock(&rdom_lock);
	}
	fdrop(fp, td);
	return (error);
}

static int
rdom_op_retire(struct thread *td, struct rdom_retire *req)
{
	struct file *fp;
	struct rdom *rd, *list;
	int error;

	if (req->version != RDOM_VERSION || req->size != sizeof(*req) ||
	    req->reserved0 != 0 ||
	    !zero_bytes(req->reserved, sizeof(req->reserved)))
		return (EINVAL);
	error = rdom_fget(td, req->fd, &cap_rdom_delete_rights, &fp);
	if (error != 0)
		return (error);
	rd = fp->f_data;
	list = NULL;
	mtx_lock(&rdom_lock);
	if (!same_boot(req->boot) || req->id != rd->id)
		error = ESTALE;
	else if (rd == &root_domain)
		error = EPERM;
	else
		rdom_retire_locked(rd, &list);
	mtx_unlock(&rdom_lock);
	rdom_free_list(list);
	fdrop(fp, td);
	return (error);
}

static int
rdom_op_policy(struct thread *td, struct rdom_policy *req)
{
	struct file *fp;
	int error;

	if (req->version != RDOM_VERSION || req->size != sizeof(*req) ||
	    !zero_bytes(req->reserved, sizeof(req->reserved)))
		return (EINVAL);
	error = rdom_fget(td, req->fd, &cap_rdom_configure_rights, &fp);
	if (error != 0)
		return (error);
	fdrop(fp, td);
	switch (req->knob) {
	case RDOM_KNOB_CPU_BANDWIDTH:
	case RDOM_KNOB_CPU_WEIGHT:
	case RDOM_KNOB_MEMORY:
		return (EOPNOTSUPP);
	default:
		return (EINVAL);
	}
}

/*
 * Jail integration.  See the header comment for the binding rule.
 */
int
rdom_fd_get(struct thread *td, int fd, struct file **fpp)
{

	*fpp = NULL;
	return (rdom_fget(td, fd, &cap_rdom_attach_rights, fpp));
}

/*
 * Bind pr to a domain.  Called with allprison_lock held exclusive, no pr_mtx,
 * pr->pr_parent set, from jail_set.  fp (an ATTACH descriptor from
 * rdom_fd_get) is the explicit request; without it a new jail inherits its
 * parent's domain and an existing jail is left alone.  An inherited binding is
 * taken even if the parent's domain has been retired: retiring does not touch
 * bound jails, and the parent's binding keeps the domain referenced.  Only an
 * explicit bind to a retired domain fails (ENOENT).
 */
int
rdom_prison_bind(struct prison *pr, struct file *fp)
{
	struct rdom *rd, *old, *anc, *list;
	struct prison *parent;
	bool inherit;
	int error;

	sx_assert(&allprison_lock, SA_XLOCKED);
	parent = pr->pr_parent;
	if (parent == NULL)
		return (EPERM);		/* prison0 is bound to the root */
	anc = parent->pr_rdom != NULL ? parent->pr_rdom : &root_domain;
	inherit = fp == NULL;
	if (inherit && pr->pr_rdom_bound)
		return (0);
	if (inherit && pr->pr_rdom != NULL)
		return (0);
	rd = inherit ? anc : fp->f_data;
	if (!inherit) {
		/*
		 * Set once, and only while nobody can be in the jail: a user
		 * reference beyond persistence is a process (attach and fork
		 * take it before they drop allprison_lock; pr_proclist itself
		 * is under allproc_lock).
		 */
		if (pr->pr_rdom_bound ||
		    refcount_load(&pr->pr_uref) >
		    ((pr->pr_flags & PR_PERSIST) != 0 ? 1U : 0U) ||
		    pr->pr_childcount != 0)
			return (EBUSY);
	}
	list = NULL;
	error = 0;
	mtx_lock(&rdom_lock);
	if (!rdom_below(rd, anc))
		error = EPERM;
	else if (!inherit && rd->state != RDOM_ST_ALIVE)
		error = ENOENT;	/* only an explicit bind is fenced */
	else {
		old = pr->pr_rdom;
		if (rd != &root_domain) {
			rd->prisons++;
			pr->pr_rdom = rd;
		} else
			pr->pr_rdom = NULL;
		if (old != NULL) {
			KASSERT(old->prisons > 0, ("rdom %ju: prisons underflow",
			    (uintmax_t)old->id));
			old->prisons--;
			rdom_reap_locked(old, &list);
		}
		if (!inherit)
			pr->pr_rdom_bound = true;
	}
	mtx_unlock(&rdom_lock);
	rdom_free_list(list);
	return (error);
}

uint64_t
rdom_prison_id(struct prison *pr)
{

	sx_assert(&allprison_lock, SA_LOCKED);
	return (pr->pr_rdom != NULL ? pr->pr_rdom->id : root_domain.id);
}

/*
 * The prison's last free: the prison is unreachable.  Drop its binding (the
 * domain may now be reclaimed) and forget it as a creator.
 */
void
rdom_prison_release(struct prison *pr)
{
	struct rdom *rd, *list;

	/*
	 * The prison is unreachable: pr_rdom is stable, and only a creator
	 * removing itself from pr_rdoms (under rdom_lock) can lower
	 * pr_rdom_made.  A prison that never bound or made a domain costs one
	 * load, not the global lock.
	 */
	if (pr->pr_rdom == NULL && atomic_load_int(&pr->pr_rdom_made) == 0)
		return;
	list = NULL;
	mtx_lock(&rdom_lock);
	while ((rd = LIST_FIRST(&pr->pr_rdoms)) != NULL) {
		LIST_REMOVE(rd, creator_link);
		rd->creator_pr = NULL;
		pr->pr_rdom_made--;
	}
	KASSERT(pr->pr_rdom_made == 0, ("rdom: pr_rdom_made leaked"));
	rd = pr->pr_rdom;
	if (rd != NULL) {
		KASSERT(rd->prisons > 0, ("rdom %ju: prisons underflow",
		    (uintmax_t)rd->id));
		rd->prisons--;
		pr->pr_rdom = NULL;
		rdom_reap_locked(rd, &list);
	}
	mtx_unlock(&rdom_lock);
	rdom_free_list(list);
}

/*
 * /dev/rdom.  The device holds no authority: every operation but RDOM_ROOT is
 * judged by the rights of the descriptor it names, and RDOM_ROOT (and domain
 * creation) by PRIV_RDOM_CREATE, which a jail's root holds.
 */
static int
rdom_dev_ioctl(struct cdev *dev __unused, u_long cmd, caddr_t data,
    int flags __unused, struct thread *td)
{

	switch (cmd) {
	case RDOM_ROOT:
		return (rdom_op_root(td, (struct rdom_root *)data));
	case RDOM_OPEN:
		return (rdom_op_open(td, (struct rdom_open *)data));
	case RDOM_INFO:
		return (rdom_op_info(td, (struct rdom_info *)data));
	case RDOM_RETIRE:
		return (rdom_op_retire(td, (struct rdom_retire *)data));
	case RDOM_NEXT:
		return (rdom_op_next(td, (struct rdom_next *)data));
	case RDOM_POLICY:
		return (rdom_op_policy(td, (struct rdom_policy *)data));
	default:
		return (ENOTTY);
	}
}

static struct cdevsw rdom_cdevsw = {
	.d_version = D_VERSION,
	.d_ioctl = rdom_dev_ioctl,
	.d_name = "rdom",
};

static void
rdom_init(void *unused __unused)
{

	RB_INIT(&root_domain.by_key);
	RB_INIT(&root_domain.by_id);
	do {
		arc4random_buf(boot_identity, sizeof(boot_identity));
	} while (zero_bytes(boot_identity, sizeof(boot_identity)));
	(void)make_dev(&rdom_cdevsw, 0, UID_ROOT, GID_WHEEL, 0666, "rdom");
}
SYSINIT(rdom, SI_SUB_DRIVERS, SI_ORDER_MIDDLE, rdom_init, NULL);
