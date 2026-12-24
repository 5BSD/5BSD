/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * DescriptorQueue: standing rules (dq-standing-decisions, stage 1).
 *
 * A controller answers in advance the lookups it always answers the same
 * way.  A rule names a root (a directory, compared by pointer with the
 * lookup's process root), a normalized absolute path under it, exactly or
 * with every name beneath it, the operations it covers and the answer:
 * PASS, an errno, or ASK (post the event: an exception to a shorter rule).
 * Among the rules that fit an event the longest path decides.  The
 * consultation (dq_resolve_consult) asks here after the dead-controller
 * test and the wait guard, just before it would post; a rule's answer
 * leaves the consultation exactly as the reply it states in advance would
 * have, so nothing after it (the slot's PASS, the re-consultation at every
 * symbolic link, the walk's own checks, the errno order) can tell the two
 * apart.  A rule is a function of the root, the operation, the open's
 * class (read or write), the lookup class and the path text, nothing
 * else: every one of them is in the event the controller would have read.
 *
 * Locking.  q_st_lock is a non-sleepable rmlock and a leaf: no lock is
 * taken under it, and it is never held across vhold, vdrop, vrele or
 * malloc.  Readers come from the consultation after the
 * wait guard, which proved they hold no lock; inside they only scan, count
 * and fire a probe.  Writers (ADD, DEL, FLUSH and the queue's death)
 * allocate and take the root's hold before the write lock and release what
 * they removed after it.  rm_wlock waits for the readers inside, so once
 * DEL or FLUSH returns no consultation that starts afterwards sees the
 * removed rule; one that matched it earlier is a reply sent before the
 * controller changed its mind.  The death flushes after DQ_Q_CLOSING is
 * set, which consultations test first: rules end with their controller.
 *
 * Lifetimes.  The consulting thread's binding holds the queue, so the
 * rules outlive every reader; the lock and the counters go with the queue's
 * last reference.  A rule holds its root with vhold only: the pointer is
 * never reused while the rule exists, a non-forced unmount is not blocked,
 * and a doomed root still compares equal (the walk then fails as it would).
 *
 * Slice SR-W (standing-rules-write-only-and-destinations.md rev 3.1):
 * write-only rules (DQ_STANDING_F_WRITES, the write class of dq_st_write),
 * RENAME and LINK rules (the source decided here at the consultation, the
 * destination by dq_standing_dest_decide after its lookup, on the name of
 * the directory the walk reached), the ancestor fit of refusing subtree
 * rules, and relative names matched through their start hint for ERRNO
 * and ASK rules.
 */

#include "opt_dq.h"

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/capsicum.h>
#include <sys/counter.h>
#include <sys/dqres.h>
#include <sys/fcntl.h>
#include <sys/file.h>
#include <sys/filedesc.h>
#include <sys/kernel.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mutex.h>
#include <sys/proc.h>
#include <sys/refcount.h>
#include <sys/rmlock.h>
#include <sys/sdt.h>
#include <sys/vnode.h>

#include <dev/dq/dq.h>
#include <dev/dq/dq_var.h>

/*
 * The operations a rule may name (dq.4): every lookup with a path but the
 * socket ones, INTERNAL and COREDUMP (a kernel consumer's); RENAME and
 * LINK (two paths) only in ERRNO and ASK rules (SR-W 2.1).
 */
#define	DQ_STANDING_OPS_TWOPATH						\
	(DQ_STANDING_OP(DQ_ROP_RENAME) | DQ_STANDING_OP(DQ_ROP_LINK))
#define	DQ_STANDING_OPS_ELIGIBLE					\
	(((1u << (DQ_ROP_MAX + 1)) - 2) &				\
	~(DQ_STANDING_OP(DQ_ROP_SOCKET) | DQ_STANDING_OP(DQ_ROP_SOCKETPAIR) | \
	DQ_STANDING_OP(DQ_ROP_CONNECT) | DQ_STANDING_OP(DQ_ROP_BIND) |	\
	DQ_STANDING_OP(DQ_ROP_INTERNAL) | DQ_STANDING_OP(DQ_ROP_COREDUMP)))
/*
 * The masks are uint32_t (dqs_ops is ABI, DQ_STANDING_OP is 1u << op) and
 * the eligible set shifts by DQ_ROP_MAX + 1: an operation 31 needs a wider
 * dqs_ops first (C18 review 1 L3).
 */
_Static_assert(DQ_ROP_MAX < 31,
    "DQ_STANDING_OPS_ELIGIBLE and dqs_ops hold one bit per operation");
/* Operations with no write class (SR-W 1.1): a WRITES rule never fits them. */
#define	DQ_STANDING_OPS_NEVERWRITE					\
	(DQ_STANDING_OP(DQ_ROP_STAT) | DQ_STANDING_OP(DQ_ROP_ACCESS) |	\
	DQ_STANDING_OP(DQ_ROP_READLINK) | DQ_STANDING_OP(DQ_ROP_REALPATH) | \
	DQ_STANDING_OP(DQ_ROP_GETFH) | DQ_STANDING_OP(DQ_ROP_EXEC) |	\
	DQ_STANDING_OP(DQ_ROP_EXEC_INTERP) | DQ_STANDING_OP(DQ_ROP_CHDIR) | \
	DQ_STANDING_OP(DQ_ROP_CHROOT) | DQ_STANDING_OP(DQ_ROP_INOTIFY))
/*
 * The operations whose name may be an ancestor a refusing subtree rule
 * covers (SR-W 1.6): replacing or removing a directory above the rule's
 * path puts other names under it.  LINK's only on its destination.
 */
#define	DQ_STANDING_OPS_ANCESTOR					\
	(DQ_STANDING_OP(DQ_ROP_RENAME) | DQ_STANDING_OP(DQ_ROP_RMDIR) |	\
	DQ_STANDING_OP(DQ_ROP_UNLINK) | DQ_STANDING_OP(DQ_ROP_SYMLINK) | \
	DQ_STANDING_OP(DQ_ROP_LINK))
CTASSERT(DQ_ROP_MAX < 32);

/* A rule without DQ_STANDING_F_LIMITS: its block is all zero. */
static const struct dq_fd_limits dq_st_nolimits;

void
dq_st_limits_rele(struct dq_st_limits *sl)
{

	if (refcount_release(&sl->sl_refs))
		free(sl, M_DQ);
}

void
dq_standing_init(struct dq_queue *q)
{

	rm_init(&q->q_st_lock, "dq standing");
	q->q_st_pass = counter_u64_alloc(M_WAITOK);
	q->q_st_deny = counter_u64_alloc(M_WAITOK);
}

/* The queue's last reference: its death flushed the rules. */
void
dq_standing_fini(struct dq_queue *q)
{

	KASSERT(q->q_st_n == 0, ("dq: queue %p freed with %u standing rules",
	    q, q->q_st_n));
	counter_u64_free(q->q_st_deny);
	counter_u64_free(q->q_st_pass);
	rm_destroy(&q->q_st_lock);
}

uint64_t
dq_standing_count(struct dq_queue *q, bool deny)
{

	return (counter_u64_fetch(deny ? q->q_st_deny : q->q_st_pass));
}

/*
 * Whether some system call of an operation in ops can return error: the
 * operation's default set, and for the operations that serve several
 * system calls the sets their entry points name (dq_intent_errset).
 */
static bool
dq_standing_errno_some_op(uint32_t ops, int error)
{
	uint32_t rop;

	if ((ops & DQ_STANDING_OP(DQ_ROP_STAT)) != 0 &&
	    (dq_errset_allows(DQ_ES_STATFS, error) ||
	    dq_errset_allows(DQ_ES_PATHCONF, error)))
		return (true);
	if ((ops & DQ_STANDING_OP(DQ_ROP_SETATTR)) != 0 &&
	    (dq_errset_allows(DQ_ES_CHOWN, error) ||
	    dq_errset_allows(DQ_ES_CHFLAGS, error) ||
	    dq_errset_allows(DQ_ES_UTIMES, error)))
		return (true);
	for (rop = 1; rop <= DQ_ROP_MAX; rop++)
		if ((ops & DQ_STANDING_OP(rop)) != 0 &&
		    dq_resolve_errno_allowed(rop, error))
			return (true);
	return (false);
}

/*
 * The write class of an open (SR-W 1.2), from the caller's raw open(2)
 * flags: creation (O_CREAT, unless O_DIRECTORY makes it a plain lookup,
 * vn_open_cred), or, without O_PATH, a write access mode or O_TRUNC.
 * O_PATH ignores the access mode (openflags) and never writes; O_EXEC and
 * O_SEARCH lie outside O_ACCMODE; O_APPEND alone does not count.
 */
static bool
dq_st_open_write(uint32_t mode)
{

	if ((mode & (O_CREAT | O_DIRECTORY)) == O_CREAT)
		return (true);
	if ((mode & O_PATH) != 0)
		return (false);
	return ((mode & O_ACCMODE) != O_RDONLY || (mode & O_TRUNC) != 0);
}

/*
 * The write class of an event (SR-W 1.1): opens by their flags, extattr
 * and ACL calls by their entry point (DQI_WRITE, rq_write), the operations
 * of DQ_STANDING_OPS_NEVERWRITE never, every other one always.
 */
static bool
dq_st_write(uint32_t op, uint32_t mode, bool rqwrite)
{

	switch (op) {
	case DQ_ROP_OPEN:
		return (dq_st_open_write(mode));
	case DQ_ROP_XATTR:
	case DQ_ROP_ACL:
		return (rqwrite);
	default:
		return ((DQ_STANDING_OP(op) & DQ_STANDING_OPS_NEVERWRITE) == 0);
	}
}

/*
 * Does rule k cover operation op in this class?  Without WRITES an open is
 * covered when it reads, or writes under OPEN_WRITE, and every other named
 * operation in both classes; with WRITES only the write class.
 */
static bool
dq_st_covers(const struct dq_standing_k *k, uint32_t op, bool write)
{

	if ((k->sk_ops & DQ_STANDING_OP(op)) == 0)
		return (false);
	if ((k->sk_flags & DQ_STANDING_F_WRITES) != 0)
		return (write);
	if (op == DQ_ROP_OPEN && write)
		return ((k->sk_flags & DQ_STANDING_F_OPEN_WRITE) != 0);
	return (true);
}

/* Do two rules on one path cover a common (operation, class) pair? */
static bool
dq_st_overlap(const struct dq_standing_k *a, const struct dq_standing_k *b)
{
	uint32_t common, op;

	common = a->sk_ops & b->sk_ops;
	for (op = 1; op <= DQ_ROP_MAX; op++) {
		if ((common & DQ_STANDING_OP(op)) == 0)
			continue;
		if ((dq_st_covers(a, op, false) && dq_st_covers(b, op, false)) ||
		    (dq_st_covers(a, op, true) && dq_st_covers(b, op, true)))
			return (true);
	}
	return (false);
}

/*
 * DQ_IOC_STANDING_ADD.  The errnos in dq.4's order: EINVAL for the rule
 * itself, then the root (EBADF, ENOTCAPABLE, EINVAL for a descriptor with
 * no vnode, such as a served one, ENOTDIR), then EEXIST and ENOSPC against
 * the queue's rules.  The queue's death cannot run meanwhile: the owner's
 * ioctl holds the file, and the owner goes single-threaded before it
 * disowns (dq_queue_owner_gone).
 */

int
dq_standing_add(struct dq_queue *q, struct dq_standing_rule *r,
    struct thread *td)
{
	struct dq_standing_k *k, *o;
	cap_rights_t rights;
	struct vnode *vp;
	struct pwd *pwd;
	uint64_t id;
	size_t len, nc;
	u_int i, n;
	int error;

	if (r->dqs_version != DQ_API_VERSION ||
	    (r->dqs_flags & ~DQ_STANDING_F_VALID) != 0 ||
	    (r->dqs_action != DQ_STANDING_PASS &&
	    r->dqs_action != DQ_STANDING_ERRNO &&
	    r->dqs_action != DQ_STANDING_ASK) || r->dqs_pad0 != 0 ||
	    r->dqs_ops == 0 || (r->dqs_ops & ~DQ_STANDING_OPS_ELIGIBLE) != 0)
		return (EINVAL);
	/*
	 * SR-W: a PASS rule cannot vouch for both names of a RENAME or LINK;
	 * a WRITES rule says one thing (not with OPEN_WRITE, not with an
	 * answer block, and not for operations that never write only).
	 */
	if (r->dqs_action == DQ_STANDING_PASS &&
	    (r->dqs_ops & DQ_STANDING_OPS_TWOPATH) != 0)
		return (EINVAL);
	if ((r->dqs_flags & DQ_STANDING_F_WRITES) != 0 &&
	    ((r->dqs_flags & (DQ_STANDING_F_OPEN_WRITE |
	    DQ_STANDING_F_LIMITS)) != 0 ||
	    (r->dqs_ops & ~DQ_STANDING_OPS_NEVERWRITE) == 0))
		return (EINVAL);
#ifdef DQ_FAULT_INJECTION
	/* SR-P14: an older kernel, which knows neither. */
	if (((r->dqs_flags & DQ_STANDING_F_WRITES) != 0 ||
	    (r->dqs_ops & DQ_STANDING_OPS_TWOPATH) != 0) &&
	    dq_faultinj_standing_refuse_writes())
		return (EINVAL);
#endif
	/*
	 * The run-time linker's lookup (class 3) is not consulted again at
	 * symbolic links (dqres_namei_symlink), so a subtree would pass a
	 * link out of it: EXEC_INTERP only in exact rules.
	 */
	if ((r->dqs_flags & DQ_STANDING_F_SUBTREE) != 0 &&
	    (r->dqs_ops & DQ_STANDING_OP(DQ_ROP_EXEC_INTERP)) != 0)
		return (EINVAL);
	len = r->dqs_pathlen;
	if (len >= DQ_PATH_MAX || r->dqs_path[len] != '\0' ||
	    strnlen(r->dqs_path, len) != len ||
	    !dq_path_normalized(r->dqs_path, len))
		return (EINVAL);
	/*
	 * An errno some covered operation's system call can return (D191:
	 * the default set of each DQ_ROP_* in dqs_ops).  Each event is held
	 * to its own set when the rule decides it (dq_standing_decide).
	 * EAGAIN, EINTR and ENOTCAPABLE depend on the event
	 * (DQI_NO_ERESTART, a restricted lookup) and are refused.
	 */
	if (r->dqs_action == DQ_STANDING_ERRNO ? r->dqs_errno == EAGAIN ||
	    r->dqs_errno == EINTR || r->dqs_errno == ENOTCAPABLE ||
	    !dq_standing_errno_some_op(r->dqs_ops, r->dqs_errno) :
	    r->dqs_errno != 0)
		return (EINVAL);

	/*
	 * An answer block (DQ_STANDING_F_LIMITS, Part C BR2): a PASS rule for
	 * opens only, checked as a reply's block is; without the flag the
	 * block and the commands are zero.
	 */
	nc = (size_t)r->dqs_limits.dfl_nioctls +
	    r->dqs_limits.dfl_xfer_nioctls;
	if ((r->dqs_flags & DQ_STANDING_F_LIMITS) != 0) {
		if (r->dqs_action != DQ_STANDING_PASS ||
		    r->dqs_ops != DQ_STANDING_OP(DQ_ROP_OPEN) ||
		    dq_fd_limits_check(&r->dqs_limits) != 0 ||
		    nc > nitems(r->dqs_ioctls) ||
		    dq_fd_limits_cmds_check(r->dqs_ioctls, nc) != 0)
			return (EINVAL);
		for (i = nc; i < nitems(r->dqs_ioctls); i++)
			if (r->dqs_ioctls[i] != 0)
				return (EINVAL);
	} else {
		if (memcmp(&r->dqs_limits, &dq_st_nolimits,
		    sizeof(dq_st_nolimits)) != 0)
			return (EINVAL);
		for (i = 0; i < nitems(r->dqs_ioctls); i++)
			if (r->dqs_ioctls[i] != 0)
				return (EINVAL);
	}

	/* The root, held with vhold; no lock is held here. */
	if (r->dqs_rootfd >= 0) {
		error = fgetvp(td, r->dqs_rootfd,
		    cap_rights_init_one(&rights, CAP_LOOKUP), &vp);
		if (error != 0)
			return (error);
		if (vp->v_type != VDIR) {
			vrele(vp);
			return (ENOTDIR);
		}
		vhold(vp);
		vrele(vp);
	} else if (r->dqs_rootfd == -1) {
		pwd = pwd_hold(td);
		vp = pwd->pwd_rdir;
		vhold(vp);
		pwd_drop(pwd);
	} else
		return (EBADF);

	k = malloc(sizeof(*k) + len + 1, M_DQ, M_WAITOK | M_ZERO);
	k->sk_root = vp;
	k->sk_ops = r->dqs_ops;
	k->sk_flags = r->dqs_flags;
	k->sk_action = r->dqs_action;
	k->sk_errno = r->dqs_errno;
	k->sk_len = len;
	memcpy(k->sk_path, r->dqs_path, len + 1);
	if ((r->dqs_flags & DQ_STANDING_F_LIMITS) != 0) {
		k->sk_lim = malloc(sizeof(*k->sk_lim) + nc * sizeof(uint64_t),
		    M_DQ, M_WAITOK);
		refcount_init(&k->sk_lim->sl_refs, 1);
		k->sk_lim->sl_block = r->dqs_limits;
		memcpy(k->sk_lim->sl_cmds, r->dqs_ioctls, nc * sizeof(uint64_t));
	}

	error = 0;
	id = 0;
	rm_wlock(&q->q_st_lock);
	KASSERT((q->q_flags & DQ_Q_CLOSING) == 0,
	    ("dq: standing rule added to closing queue %p", q));
	n = q->q_st_n;
	/* Sorted by root, then by path length, longest first. */
	for (i = 0; i < n; i++) {
		o = q->q_st_rule[i];
		if (o->sk_root == vp && o->sk_len == len &&
		    memcmp(o->sk_path, k->sk_path, len) == 0 &&
		    dq_st_overlap(o, k)) {
			error = EEXIST;
			break;
		}
	}
	if (error == 0 && n == DQ_STANDING_MAX)
		error = ENOSPC;
	if (error == 0) {
		for (i = 0; i < n; i++) {
			o = q->q_st_rule[i];
			if ((uintptr_t)o->sk_root > (uintptr_t)vp ||
			    (o->sk_root == vp && o->sk_len < len))
				break;
		}
		memmove(&q->q_st_rule[i + 1], &q->q_st_rule[i],
		    (n - i) * sizeof(q->q_st_rule[0]));
		k->sk_id = id = ++q->q_st_next_id;
		q->q_st_rule[i] = k;
		atomic_store_int(&q->q_st_n, n + 1);
		if ((k->sk_ops & DQ_STANDING_OPS_TWOPATH) != 0)
			atomic_store_int(&q->q_st_twopath, q->q_st_twopath + 1);
	}
	rm_wunlock(&q->q_st_lock);
	if (error != 0) {
		vdrop(vp);
		if (k->sk_lim != NULL)
			dq_st_limits_rele(k->sk_lim);
		free(k, M_DQ);
		return (error);
	}
	r->dqs_id = id;
	SDT_PROBE4(dq, , , standing__change, q, DQ_STANDING_CHANGE_ADD, id,
	    n + 1);
	return (0);
}

/* DQ_IOC_STANDING_DEL: ESRCH for an id the queue has no rule of. */
int
dq_standing_del(struct dq_queue *q, uint64_t id)
{
	struct dq_standing_k *k;
	u_int i, n;

	k = NULL;
	rm_wlock(&q->q_st_lock);
	n = q->q_st_n;
	for (i = 0; i < n; i++) {
		if (q->q_st_rule[i]->sk_id == id) {
			k = q->q_st_rule[i];
			memmove(&q->q_st_rule[i], &q->q_st_rule[i + 1],
			    (n - i - 1) * sizeof(q->q_st_rule[0]));
			q->q_st_rule[n - 1] = NULL;
			atomic_store_int(&q->q_st_n, n - 1);
			if ((k->sk_ops & DQ_STANDING_OPS_TWOPATH) != 0)
				atomic_store_int(&q->q_st_twopath,
				    q->q_st_twopath - 1);
			break;
		}
	}
	rm_wunlock(&q->q_st_lock);
	if (k == NULL)
		return (ESRCH);
	vdrop(k->sk_root);
	if (k->sk_lim != NULL)
		dq_st_limits_rele(k->sk_lim);
	free(k, M_DQ);
	SDT_PROBE4(dq, , , standing__change, q, DQ_STANDING_CHANGE_DEL, id,
	    n - 1);
	return (0);
}

/*
 * DQ_IOC_STANDING_FLUSH (what DQ_STANDING_CHANGE_FLUSH) and the queue's
 * death after DQ_Q_CLOSING (DQ_STANDING_CHANGE_DIE, which a queue without
 * rules does not report).  A queue without rules has nothing to remove: an
 * ADD that has not returned yet is ordered after the flush.
 */
void
dq_standing_flush(struct dq_queue *q, uint32_t what)
{
	struct dq_standing_k **gone;
	u_int i, n;

	if (atomic_load_int(&q->q_st_n) == 0) {
		if (what == DQ_STANDING_CHANGE_FLUSH)
			SDT_PROBE4(dq, , , standing__change, q, what, 0, 0);
		return;
	}
	gone = malloc(DQ_STANDING_MAX * sizeof(*gone), M_TEMP, M_WAITOK);
	rm_wlock(&q->q_st_lock);
	n = q->q_st_n;
	for (i = 0; i < n; i++) {
		gone[i] = q->q_st_rule[i];
		q->q_st_rule[i] = NULL;
	}
	atomic_store_int(&q->q_st_n, 0);
	atomic_store_int(&q->q_st_twopath, 0);
	rm_wunlock(&q->q_st_lock);
	for (i = 0; i < n; i++) {
		vdrop(gone[i]->sk_root);
		if (gone[i]->sk_lim != NULL)
			dq_st_limits_rele(gone[i]->sk_lim);
		free(gone[i], M_DQ);
	}
	free(gone, M_TEMP);
	if (n != 0 || what == DQ_STANDING_CHANGE_FLUSH)
		SDT_PROBE4(dq, , , standing__change, q, what, 0, 0);
}

/*
 * The next component of the absolute path text[0, len) after *offp, in
 * (*cp, *clenp); false at its end.  Empty components and "." are skipped,
 * so "//a/./b/" reads as "a", "b".
 */
static bool
dq_st_next(const char *text, size_t len, size_t *offp, const char **cp,
    size_t *clenp)
{
	size_t i, start;

	i = *offp;
	while (i < len) {
		while (i < len && text[i] == '/')
			i++;
		start = i;
		while (i < len && text[i] != '/')
			i++;
		if (i == start || (i - start == 1 && text[start] == '.'))
			continue;
		*offp = i;
		*cp = text + start;
		*clenp = i - start;
		return (true);
	}
	*offp = len;
	return (false);
}

/* Has the text a ".." component?  Then no rule matches it. */
static bool
dq_st_dotdot(const char *text, size_t len)
{
	const char *c;
	size_t clen, off;

	off = 0;
	while (dq_st_next(text, len, &off, &c, &clen))
		if (clen == 2 && c[0] == '.' && c[1] == '.')
			return (true);
	return (false);
}

/*
 * A name in at most two segments: a relative name's start hint (an
 * absolute path under the process root) and the name itself, or a
 * destination directory's name and its last component (SR-W).  Components
 * never span the two: each segment ends at its own end.
 */
struct dq_st_text {
	const char	*t_seg[2];
	size_t		 t_len[2];
	u_int		 t_i;		/* the segment read now */
	size_t		 t_off;		/* in it */
};

static void
dq_st_text_init(struct dq_st_text *t, const char *s0, size_t l0,
    const char *s1, size_t l1)
{

	t->t_seg[0] = s0;
	t->t_len[0] = l0;
	t->t_seg[1] = s1;
	t->t_len[1] = s1 != NULL ? l1 : 0;
	t->t_i = 0;
	t->t_off = 0;
}

static bool
dq_st_text_next(struct dq_st_text *t, const char **cp, size_t *clenp)
{

	for (; t->t_i < 2; t->t_i++, t->t_off = 0) {
		if (t->t_seg[t->t_i] != NULL &&
		    dq_st_next(t->t_seg[t->t_i], t->t_len[t->t_i], &t->t_off,
		    cp, clenp))
			return (true);
	}
	return (false);
}

/* Has either segment a ".." component?  Then no rule matches it. */
static bool
dq_st_text_dotdot(const char *s0, size_t l0, const char *s1, size_t l1)
{

	return (dq_st_dotdot(s0, l0) || (s1 != NULL && dq_st_dotdot(s1, l1)));
}

/*
 * Does the rule's path, component by component, equal the text (or, for
 * a subtree rule, lead it)?  The rule's path is normalized: "/" or
 * "/a/b", so "/usr/lib" never matches "/usr/lib32".  DQ_STM_ANCESTOR: the
 * text ended at a component boundary before the rule's path did, so it
 * names a proper ancestor of it (SR-W 1.6); "/" is an ancestor of every
 * rule but "/".
 */
#define	DQ_STM_NO		0
#define	DQ_STM_YES		1
#define	DQ_STM_ANCESTOR		2
static int
dq_st_match(const struct dq_standing_k *k, struct dq_st_text *t)
{
	const char *c;
	size_t clen, i, end;

	for (i = 1; i < k->sk_len; i = end + 1) {
		for (end = i; end < k->sk_len && k->sk_path[end] != '/'; end++)
			;
		if (!dq_st_text_next(t, &c, &clen))
			return (DQ_STM_ANCESTOR);
		if (clen != end - i || memcmp(c, &k->sk_path[i], clen) != 0)
			return (DQ_STM_NO);
	}
	if ((k->sk_flags & DQ_STANDING_F_SUBTREE) != 0)
		return (DQ_STM_YES);
	return (dq_st_text_next(t, &c, &clen) ? DQ_STM_NO : DQ_STM_YES);
}

/*
 * The deciding rule for one name, or NULL: the first fitting rule in the
 * queue's order (root, then path length, longest first).  A rule fits when
 * its root is root, it covers (op, write) and its path matches the text,
 * or, for a SUBTREE ERRNO rule and an operation of
 * DQ_STANDING_OPS_ANCESTOR (LINK only on its destination), when the text
 * names a proper ancestor of its path; the ancestor branch runs after
 * dq_st_covers' operation test (review 3 L1).  q_st_lock read-held.
 */
static const struct dq_standing_k *
dq_st_scan(struct dq_queue *q, struct vnode *root, uint32_t op, bool write,
    bool dest, const char *s0, size_t l0, const char *s1, size_t l1)
{
	const struct dq_standing_k *k;
	struct dq_st_text t;
	u_int i, n;
	int m;
	bool ancestor;

	ancestor = (DQ_STANDING_OP(op) & DQ_STANDING_OPS_ANCESTOR) != 0 &&
	    (op != DQ_ROP_LINK || dest);
	n = q->q_st_n;
	for (i = 0; i < n; i++) {
		k = q->q_st_rule[i];
		if (k->sk_root != root || !dq_st_covers(k, op, write))
			continue;
		dq_st_text_init(&t, s0, l0, s1, l1);
		m = dq_st_match(k, &t);
		if (m == DQ_STM_YES)
			return (k);
		if (m == DQ_STM_ANCESTOR && ancestor &&
		    (k->sk_flags & DQ_STANDING_F_SUBTREE) != 0 &&
		    k->sk_action == DQ_STANDING_ERRNO)
			return (k);
	}
	return (NULL);
}

/*
 * D191: a rule's errno against this event's set and context, as a reply's
 * is (dq_queue_reply): one the requester's system call cannot return is
 * EIO and counted.  The rule's errno was checked at the add only against
 * its operations' default sets; the event's own set (an entry point's,
 * e.g. STATFS for a STAT rule) and the open flags decide here.
 */
static int
dq_st_errno(struct dq_queue *q, uint32_t op, uint32_t errset, uint32_t mode,
    uint32_t rflags, int error)
{

	if (dq_errset_event_allows(op, errset != 0 ? errset :
	    dq_errset_of_rop(op), mode, rflags, 1, error))
		return (error);
	SDT_PROBE4(dq, , , abi__violation, q, DQ_OP_RESOLVE, DQ_ABI_ERRNO,
	    error);
	DQ_LOCK(q);
	q->q_stats.ds2_bad_replies++;
	DQ_UNLOCK(q);
	return (EIO);
}

/*
 * The consultation's question, after the guard and before the post:
 * DQ_SD_PASS (ans is a PASS of this queue), DQ_SD_ERRNO (*errorp) or
 * DQ_SD_NONE (post the event).  An absolute name or an absolute symbolic
 * link target is decided; a relative one (a cwd, dirfd or link-directory
 * start) only through its valid start hint and only when the deciding
 * rule is ERRNO or ASK (SR-W 3.2): a PASS is never made from a hint.
 * RENAME and LINK are decided here on their source only (no PASS rule
 * names them); the destination after its lookup (dq_standing_dest_decide).
 * rq_st_root is the process root of an eligible event, set by the core
 * (kern_dqres.c); every other request builder leaves it NULL, and the
 * conditions it stands for are tested again here, so a builder that sets
 * it by mistake still posts.
 */
int
dq_standing_decide(struct dq_queue *q, const struct dqres_req *rq,
    bool noinstall, struct dqres_answer *ans, int *errorp,
    struct dq_st_limits **limp)
{
	struct rm_priotracker tracker;
	const struct dq_standing_k *k;
	const char *s0, *s1;
	size_t l0, l1;
	int sd;
	int verdict __sdt_used;
	bool eligible, relative, write;

	*limp = NULL;
	/* A stale count is harmless: an unfinished ADD promised nothing. */
	if (atomic_load_int(&q->q_st_n) == 0)
		return (DQ_SD_NONE);
	eligible = rq->rq_st_root != NULL && rq->rq_root == 0 &&
	    (rq->rq_rflags & (DQ_RF_RINROOT | DQ_RF_ABSTRACT)) == 0 &&
	    rq->rq_class != 2 && rq->rq_op <= DQ_ROP_MAX;
	relative = rq->rq_start_kind == DQ_START_REAL_CWD ||
	    rq->rq_start_kind == DQ_START_REAL_DIRFD ||
	    rq->rq_start_kind == DQ_START_REAL_SYMDIR;
	if (!eligible || (rq->rq_start_kind != DQ_START_REAL_ROOT &&
	    !relative)) {
		SDT_PROBE3(dq, , , standing__miss, q, rq->rq_op,
		    DQ_STANDING_MISS_INELIGIBLE);
		return (DQ_SD_NONE);
	}
	if (relative) {
		if ((rq->rq_rflags & DQ_RF_STARTPATH_VALID) == 0 ||
		    rq->rq_startpath == NULL) {
			SDT_PROBE3(dq, , , standing__miss, q, rq->rq_op,
			    DQ_STANDING_MISS_NOHINT);
			return (DQ_SD_NONE);
		}
		s0 = rq->rq_startpath;
		l0 = rq->rq_startpathlen;
		s1 = rq->rq_path;
		l1 = rq->rq_pathlen;
	} else {
		s0 = rq->rq_path;
		l0 = rq->rq_pathlen;
		s1 = NULL;
		l1 = 0;
	}
	if (dq_st_text_dotdot(s0, l0, s1, l1)) {
		SDT_PROBE3(dq, , , standing__miss, q, rq->rq_op,
		    DQ_STANDING_MISS_DOTDOT);
		return (DQ_SD_NONE);
	}
	write = dq_st_write(rq->rq_op, rq->rq_mode, rq->rq_write);
	sd = DQ_SD_NONE;
	rm_rlock(&q->q_st_lock, &tracker);
	k = dq_st_scan(q, rq->rq_st_root, rq->rq_op, write, false, s0, l0, s1,
	    l1);
	if (k == NULL)
		SDT_PROBE3(dq, , , standing__miss, q, rq->rq_op,
		    DQ_STANDING_MISS_NOFIT);
	else {
		switch (k->sk_action) {
		case DQ_STANDING_PASS:
			/*
			 * A relative name is never passed from its hint: it
			 * is posted, as without the rule (SR-W 3.2).  A block
			 * that cannot stand for this open (its flags need
			 * more rights, or it installs nothing) does not
			 * decide it either (Part C, H4).
			 */
			if (relative) {
				SDT_PROBE3(dq, , , standing__miss, q,
				    rq->rq_op, DQ_STANDING_MISS_NOHINT);
				break;
			}
			if (k->sk_lim != NULL && (noinstall ||
			    !dq_fd_limits_cover(&k->sk_lim->sl_block,
			    rq->rq_mode))) {
				SDT_PROBE3(dq, , , standing__miss, q, rq->rq_op,
				    DQ_STANDING_MISS_LIMITS);
				break;
			}
			if (k->sk_lim != NULL) {
				refcount_acquire(&k->sk_lim->sl_refs);
				*limp = k->sk_lim;
			}
			KASSERT((rq->rq_accept & DQ_RACCEPT(DQ_RESOLVE_PASS)) != 0,
			    ("dq: standing PASS for an event without PASS"));
			KASSERT((k->sk_ops & DQ_STANDING_OPS_TWOPATH) == 0,
			    ("dq: standing PASS rule %ju names a two-path op",
			    (uintmax_t)k->sk_id));
			counter_u64_add(q->q_st_pass, 1);
			sd = DQ_SD_PASS;
			SDT_PROBE4(dq, , , standing__match, q, rq->rq_op,
			    k->sk_id, 0);
			break;
		case DQ_STANDING_ERRNO:
			counter_u64_add(q->q_st_deny, 1);
			sd = DQ_SD_ERRNO;
			*errorp = k->sk_errno;
			SDT_PROBE4(dq, , , standing__match, q, rq->rq_op,
			    k->sk_id, k->sk_errno);
			break;
		default:
			verdict = -1;	/* ASK */
			SDT_PROBE4(dq, , , standing__match, q, rq->rq_op,
			    k->sk_id, verdict);
			break;
		}
	}
	rm_runlock(&q->q_st_lock, &tracker);
	if (sd == DQ_SD_ERRNO)
		*errorp = dq_st_errno(q, rq->rq_op, rq->rq_errset, rq->rq_mode,
		    rq->rq_rflags, *errorp);
	if (sd == DQ_SD_PASS) {
		ans->da_kind = DQ_RESOLVE_PASS;
		ans->da_qgid = q->q_gid;
	}
	return (sd);
}

/* SR-W 2.3: has the queue a rule naming RENAME or LINK?  Lock-free. */
bool
dq_standing_dest_active(struct dq_queue *q)
{

	return (atomic_load_int(&q->q_st_twopath) != 0);
}

/*
 * SR-W 2.3: a RENAME's or LINK's destination, after its lookup and before
 * anything else the system call checks (2.4): the name of the directory
 * the walk reached under root, dir[0, dirlen), and the last component.
 * dir NULL: the directory has no name under root (Q-W4): refused EACCES,
 * counted and traced (DQ_STANDING_MISS_UNNAMED), when an ERRNO rule of
 * this root names op; otherwise nothing.  A queue that began to close
 * fails closed as its lookups do (D136).  No vnode lock is taken: the
 * caller may hold the destination's.
 */
int
dq_standing_dest_decide(struct dq_queue *q, struct vnode *root, uint32_t op,
    const char *dir, size_t dirlen, const char *name, size_t namelen,
    int *errorp)
{
	struct rm_priotracker tracker;
	const struct dq_standing_k *k;
	u_int i, n;
	int sd;

	sd = DQ_SD_NONE;
	rm_rlock(&q->q_st_lock, &tracker);
	if ((atomic_load_acq_int(&q->q_flags) & DQ_Q_CLOSING) != 0) {
		rm_runlock(&q->q_st_lock, &tracker);
		*errorp = EIO;
		return (DQ_SD_ERRNO);
	}
	if (dir == NULL) {
		n = q->q_st_n;
		for (i = 0; i < n; i++) {
			k = q->q_st_rule[i];
			if (k->sk_root == root &&
			    k->sk_action == DQ_STANDING_ERRNO &&
			    (k->sk_ops & DQ_STANDING_OP(op)) != 0)
				break;
		}
		if (i < n) {
			counter_u64_add(q->q_st_deny, 1);
			SDT_PROBE3(dq, , , standing__miss, q, op,
			    DQ_STANDING_MISS_UNNAMED);
			sd = DQ_SD_ERRNO;
			*errorp = EACCES;
		}
		rm_runlock(&q->q_st_lock, &tracker);
		return (sd);
	}
	k = dq_st_scan(q, root, op, true, true, dir, dirlen, name, namelen);
	if (k != NULL && k->sk_action == DQ_STANDING_ERRNO) {
		counter_u64_add(q->q_st_deny, 1);
		sd = DQ_SD_ERRNO;
		*errorp = k->sk_errno;
		SDT_PROBE4(dq, , , standing__match, q, op, k->sk_id,
		    k->sk_errno);
	} else if (k != NULL)
		SDT_PROBE4(dq, , , standing__match, q, op, k->sk_id, -1);
	else
		SDT_PROBE3(dq, , , standing__miss, q, op,
		    DQ_STANDING_MISS_NOFIT);
	rm_runlock(&q->q_st_lock, &tracker);
	if (sd == DQ_SD_ERRNO)
		*errorp = dq_st_errno(q, op, 0, 0, 0, *errorp);
	return (sd);
}
