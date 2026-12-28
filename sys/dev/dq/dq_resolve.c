/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * DescriptorQueue: resolution, stage 1c-i (design 11; D122-D153).
 *
 * The queue's half of an attachment: the binding a pwddesc's record names
 * (one per queue, refcounted, holding the queue), DQ_IOC_ATTACH, and the
 * consultation the kernel core (sys/kern/kern_dqres.c) asks for at every
 * lookup an attached process makes: a queue-level RESOLVE event, waited for
 * with the queue's deadline rules, answered PASS or an errno.  Fail closed
 * throughout (D136): a dead binding, a missed deadline and a lock the
 * requester must not hold while waiting all answer EIO without the
 * controller's word.  socket(2) and socketpair(2) (1c-ii, D139) are
 * consulted the same way with no path; a dead controller is EACCES to them,
 * which they can return, where a lookup gets EIO.
 */

#include "opt_dq.h"

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/capsicum.h>
#include <sys/condvar.h>
#include <sys/counter.h>
#include <sys/fcntl.h>
#include <sys/dqres.h>
#include <sys/fdswap.h>
#include <sys/file.h>
#include <sys/filedesc.h>
#include <sys/jail.h>
#include <sys/kernel.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mutex.h>
#include <sys/osd.h>
#include <sys/proc.h>
#include <sys/procdesc.h>
#include <sys/refcount.h>
#include <sys/sdt.h>
#include <sys/stat.h>
#include <sys/sx.h>
#include <sys/sysctl.h>
#include <sys/ucred.h>
#include <sys/unistd.h>

#include <dev/dq/dq.h>
#include <dev/dq/dq_kern.h>
#include <dev/dq/dq_var.h>

struct dqres_binding {
	u_int			 db_refs;
	struct dq_queue		*db_queue;	/* held */
};

static void	dq_resolve_answer_release(struct thread *td,
	    struct dqres_answer *ans);

static void
dq_binding_hold(struct dqres_binding *b)
{

	refcount_acquire(&b->db_refs);
}

static void
dq_binding_rele(struct dqres_binding *b)
{
	struct dq_queue *q;

	if (!refcount_release(&b->db_refs))
		return;
	q = b->db_queue;
	DQ_LOCK(q);
	if (q->q_binding == b)
		q->q_binding = NULL;
	DQ_UNLOCK(q);
	free(b, M_DQ);
	dq_queue_rele(q);
}

struct dq_queue *
dq_binding_queue(struct dqres_binding *b)
{

	return (b->db_queue);
}

/* The queue's binding, created at its first ATTACH; returned held. */
static struct dqres_binding *
dq_binding_get(struct dq_queue *q)
{
	struct dqres_binding *b, *nb;

	nb = malloc(sizeof(*nb), M_DQ, M_WAITOK | M_ZERO);
	DQ_LOCK(q);
	b = q->q_binding;
	if (b != NULL && refcount_acquire_if_not_zero(&b->db_refs)) {
		DQ_UNLOCK(q);
		free(nb, M_DQ);
		return (b);
	}
	refcount_init(&nb->db_refs, 1);
	nb->db_queue = q;
	dq_queue_hold(q);
	q->q_binding = nb;
	DQ_UNLOCK(q);
	return (nb);
}

/*
 * System-wide witnesses of the two fail-closed counters, which outlive the
 * queue whose ds2_* copy dies with it (kern.dq.stats.*, read-only).
 */
SYSCTL_DECL(_kern_dq);
static SYSCTL_NODE(_kern_dq, OID_AUTO, stats, CTLFLAG_RD | CTLFLAG_MPSAFE, 0,
    "DescriptorQueue statistics of all queues");
static COUNTER_U64_DEFINE_EARLY(dq_gstat_resolve_failclosed);
SYSCTL_COUNTER_U64(_kern_dq_stats, OID_AUTO, resolve_failclosed, CTLFLAG_RD,
    &dq_gstat_resolve_failclosed,
    "Consultations refused without the controller's answer");
static COUNTER_U64_DEFINE_EARLY(dq_gstat_resolve_unmarked);
SYSCTL_COUNTER_U64(_kern_dq_stats, OID_AUTO, resolve_unmarked, CTLFLAG_RD,
    &dq_gstat_resolve_unmarked,
    "Kernel-space lookups by attached threads outside any intent or region");

/*
 * Answer blocks (design dq-jail-scope-and-capmode Part C, BR-D5): the
 * descriptors installed under one, and those whose block asked for more
 * than the kernel installs (clipped, never refused).
 */
MALLOC_DECLARE(M_FILECAPS);
SDT_PROBE_DEFINE(dq, , , limits__clipped);
static COUNTER_U64_DEFINE_EARLY(dq_limits_applied);
SYSCTL_COUNTER_U64(_kern_dq, OID_AUTO, limits_applied, CTLFLAG_RD,
    &dq_limits_applied, "Descriptors installed under an answer block");
static COUNTER_U64_DEFINE_EARLY(dq_limits_clipped);
SYSCTL_COUNTER_U64(_kern_dq, OID_AUTO, limits_clipped, CTLFLAG_RD,
    &dq_limits_clipped,
    "Answer blocks that asked for more than the kernel installs");

static void
dq_limits_count(bool clipped)
{

	counter_u64_add(dq_limits_applied, 1);
	if (clipped) {
		counter_u64_add(dq_limits_clipped, 1);
		SDT_PROBE0(dq, , , limits__clipped);
	}
}

static void
dq_binding_unmarked(struct dqres_binding *b)
{
	struct dq_queue *q;

	q = b->db_queue;
	DQ_LOCK(q);
	q->q_stats.ds2_resolve_unmarked++;
	DQ_UNLOCK(q);
	counter_u64_add(dq_gstat_resolve_unmarked, 1);
	SDT_PROBE1(dq, , , resolve__unmarked, q);
}

/* A two-path operation with mixed starts, fhlink into a served start (D170). */
static void
dq_binding_exdev(struct dqres_binding *b)
{
	struct dq_queue *q;

	q = b->db_queue;
	DQ_LOCK(q);
	q->q_stats.ds2_resolve_exdev++;
	DQ_UNLOCK(q);
}

/* A SWAP or FD answer the program's completion refused (EIO). */
static void
dq_binding_bad_answer(struct dqres_binding *b)
{
	struct dq_queue *q;

	q = b->db_queue;
	DQ_LOCK(q);
	q->q_stats.ds2_bad_replies++;
	DQ_UNLOCK(q);
}

static void
dq_resolve_failclosed(struct dq_queue *q, int why)
{

	DQ_LOCK(q);
	q->q_stats.ds2_resolve_failclosed++;
	DQ_UNLOCK(q);
	counter_u64_add(dq_gstat_resolve_failclosed, 1);
	SDT_PROBE2(dq, , , resolve__failclosed, q, why);
}

/* What a dead binding answers (D136): EIO to lookups, EACCES to sockets. */
static int
dq_resolve_dead_errno(const struct dqres_req *rq)
{

	return (rq->rq_op == DQ_ROP_SOCKET || rq->rq_op == DQ_ROP_SOCKETPAIR ?
	    EACCES : EIO);
}

/*
 * The wait guard (0c item 1): the requester must hold nothing a
 * controller could need while it waits.  Counters every kernel maintains
 * (shared lockmgr, sx and rw read locks), the sleep, critical and pin
 * states, and under INVARIANTS the full lock count, against what the
 * intent expects (0 everywhere in 1c-i).
 */
static bool
dq_resolve_may_wait(struct thread *td, const struct dqres_req *rq)
{

	if (td->td_lk_slocks + td->td_sx_slocks + td->td_rw_rlocks !=
	    (int)rq->rq_expected_locks)
		return (false);
	if (!THREAD_CAN_SLEEP() || td->td_critnest != 0 || td->td_pinned != 0)
		return (false);
#ifdef INVARIANTS
	if (td->td_locks != (int)rq->rq_expected_locks)
		return (false);
#endif
	return (true);
}

/*
 * The DQ_SAPRIV_* bits a RESOLVE's drs_priv evaluates (C14, D196): those
 * vaccess(9) and the file systems can ask of this operation, and no more,
 * since each check fires the priv SDT probes and the MAC priv hooks (dq(4)
 * says so).  SETATTR and TRUNCATE add theirs to dsa_priv's, which the
 * caller evaluated already.
 */
static uint32_t
dq_resolve_priv_which(const struct dqres_req *rq)
{
	const struct dq_setattr_body *sb;
	uint32_t w;
	int acc;

	w = DQ_SAPRIV_LOOKUP;
	switch (rq->rq_op) {
	case DQ_ROP_OPEN:
		if ((rq->rq_mode & O_PATH) != 0)
			break;
		acc = rq->rq_mode & O_ACCMODE;
		if (acc == O_RDONLY || acc == O_RDWR)
			w |= DQ_SAPRIV_READ;
		if (acc == O_WRONLY || acc == O_RDWR ||
		    (rq->rq_mode & O_TRUNC) != 0)
			w |= DQ_SAPRIV_WRITE;
		if ((rq->rq_mode & O_EXEC) != 0)
			w |= DQ_SAPRIV_EXEC;
		if ((rq->rq_mode & O_CREAT) != 0)
			w |= DQ_SAPRIV_WRITE | DQ_SAPRIV_SETGID;
		break;
	case DQ_ROP_ACCESS:
		if ((rq->rq_mode & R_OK) != 0)
			w |= DQ_SAPRIV_READ;
		if ((rq->rq_mode & W_OK) != 0)
			w |= DQ_SAPRIV_WRITE;
		if ((rq->rq_mode & X_OK) != 0)
			w |= DQ_SAPRIV_EXEC;
		break;
	case DQ_ROP_UNLINK:
	case DQ_ROP_RMDIR:
	case DQ_ROP_RENAME:
		/* The parent's VWRITE; the sticky rule's VADMIN. */
		w |= DQ_SAPRIV_WRITE | DQ_SAPRIV_ADMIN;
		break;
	case DQ_ROP_LINK:
		w |= DQ_SAPRIV_WRITE | DQ_SAPRIV_LINK;
		break;
	case DQ_ROP_MKNOD:
		w |= DQ_SAPRIV_MKNOD_DEV;
		/* FALLTHROUGH */
	case DQ_ROP_MKDIR:
	case DQ_ROP_MKFIFO:
	case DQ_ROP_SYMLINK:
	case DQ_ROP_BIND:
	case DQ_ROP_COREDUMP:	/* O_CREAT | FWRITE (C18) */
		/* The parent's VWRITE; S_ISGID of a group not its own. */
		w |= DQ_SAPRIV_WRITE | DQ_SAPRIV_SETGID;
		break;
	case DQ_ROP_CONNECT:
		w |= DQ_SAPRIV_WRITE;
		break;
	case DQ_ROP_EXEC:
	case DQ_ROP_EXEC_INTERP:
		w |= DQ_SAPRIV_EXEC;
		break;
	case DQ_ROP_SETATTR:
	case DQ_ROP_TRUNCATE:
		sb = rq->rq_setattr;
		if (rq->rq_op == DQ_ROP_TRUNCATE ||
		    (sb != NULL && (sb->dsa_mask & DQ_SETATTR_F_UTIMES_NULL) !=
		    0))
			w |= DQ_SAPRIV_WRITE;
		if (sb != NULL && (sb->dsa_mask & DQ_SETATTR_MODE) != 0)
			w |= DQ_SAPRIV_STICKYFILE;
		if (sb != NULL && (sb->dsa_mask & (DQ_SETATTR_UID |
		    DQ_SETATTR_GID)) != 0)
			w |= DQ_SAPRIV_RETAINSUGID;
		break;
	case DQ_ROP_SOCKET:
	case DQ_ROP_SOCKETPAIR:
		w = 0;		/* no path */
		break;
	default:
		break;
	}
	return (w);
}

/*
 * The requester's credential in the body (C14): drs_priv evaluated on the
 * credential the lookup runs with (the real ids for access(2) without
 * AT_EACCESS, as kern_accessat builds it), and at most DQ_NGROUPS_MAX
 * supplementary groups.  td's credential is its own for the whole call,
 * so cr_groups is read without a lock.
 */
static void
dq_resolve_cred(struct thread *td, const struct dqres_req *rq,
    struct dq_resolve_body *rb, size_t groupoff, uint32_t ngroups)
{
	struct ucred *cred, *usecred;
	uint32_t *g;
	uint32_t i;

	cred = td->td_ucred;
	usecred = cred;
	if ((rb->drs_rflags & DQ_RF_REALIDS) != 0 &&
	    (cred->cr_uid != cred->cr_ruid || cred->cr_gid != cred->cr_rgid)) {
		usecred = crdup(cred);
		usecred->cr_uid = cred->cr_ruid;
		usecred->cr_gid = cred->cr_rgid;
	}
	rb->drs_priv = dqres_priv_eval(usecred, dq_resolve_priv_which(rq));
	if (usecred != cred)
		crfree(usecred);
	if (rq->rq_setattr != NULL)
		rb->drs_priv |= rq->rq_setattr->dsa_priv;
	if ((uint32_t)cred->cr_ngroups > ngroups)
		rb->drs_rflags |= DQ_RF_GROUPS_TRUNC;
	rb->drs_ngroups = ngroups;
	rb->drs_groupoff = ngroups != 0 ? (uint32_t)groupoff : 0;
	g = (uint32_t *)(void *)((char *)rb + groupoff);
	for (i = 0; i < ngroups; i++)
		g[i] = (uint32_t)cred->cr_groups[i];
}

/*
 * The consultation (kern_dqres.c's dro_consult).  0 is PASS; an errno is
 * the controller's (allow-listed) or the kernel's own verdict.  ERESTART
 * leaves when the core allowed it (D149) or the lookup creates nothing,
 * never for a caller that misreads it; otherwise it is EINTR.
 */
static int
dq_resolve_consult(struct thread *td, struct dqres_binding *b,
    const struct dqres_req *rq, struct dqres_answer *ans)
{
	struct dq_queue *q;
	struct dq_resolve_body *rb;
	const struct dq_resolve_reply *rr;
	const struct dq_resolve_mint *rm;
	const struct dq_resolve_attr *ra;
	const struct dq_resolve_target *rt;
	struct dq_data *reply;
	struct dq_object *robj;
	struct fdswap rswap;
	sbintime_t deadline;
	struct dq_fd_limits dfl;
	struct fdlimits fl;
	struct dq_st_limits *stlim;
	size_t body, bodylen, groupoff, strlen_;
	uint32_t ngroups;
	char *p;
	uint32_t qflags;
	int error, rerror, ms;
	bool catching, dead, limits, mutates, noinstall;

	bzero(ans, sizeof(*ans));
	q = b->db_queue;
	if ((atomic_load_acq_int(&q->q_flags) & DQ_Q_CLOSING) != 0) {
		/* The controller is gone: fail closed (D136). */
		dq_resolve_failclosed(q, 1);
		return (dq_resolve_dead_errno(rq));
	}
	if (!dq_resolve_may_wait(td, rq)) {
		dq_resolve_failclosed(q, 2);
		SDT_PROBE2(dq, , , resolve__locked, q, rq->rq_op);
		return (EIO);
	}
	/*
	 * Standing rules (dq_standing.c): the controller's answer given in
	 * advance, with exactly the return value and ans its reply would
	 * have produced.  After the guard, so a refusal there stays counted
	 * and traced and the rules' readers hold no lock.
	 */
	noinstall = td->td_dqintent != NULL &&
	    (td->td_dqintent->di_flags & DQI_NOINSTALL) != 0;
	switch (dq_standing_decide(q, rq, noinstall, ans, &error, &stlim)) {
	case DQ_SD_PASS:
		/* A rule's block applies as a PASS reply's (Part C, BR2). */
		if (stlim != NULL) {
			dq_fd_limits_build(&stlim->sl_block, stlim->sl_cmds,
			    &fl);
			dq_st_limits_rele(stlim);
			error = dqres_limits_add(td, &fl);
			if (error != 0) {
				bzero(ans, sizeof(*ans));
				return (error);
			}
		}
		return (0);
	case DQ_SD_ERRNO:
		return (error);
	default:
		break;
	}
	/*
	 * SETATTR and TRUNCATE (D161): the setattr body follows the five
	 * strings at the next 8-byte boundary; the requester's
	 * supplementary groups (C14) follow at the next one.
	 */
	strlen_ = roundup2(sizeof(*rb) + rq->rq_pathlen + 1 +
	    rq->rq_path2len + 1 + rq->rq_startpathlen + 1 +
	    rq->rq_startpath2len + 1 + rq->rq_rootpathlen + 1, 8);
	groupoff = roundup2(strlen_ + (rq->rq_setattr != NULL ?
	    sizeof(struct dq_setattr_body) : 0), 8);
	ngroups = (uint32_t)MIN(MAX(td->td_ucred->cr_ngroups, 0),
	    DQ_NGROUPS_MAX);
	bodylen = roundup2(groupoff + ngroups * sizeof(uint32_t), 8);
	rb = malloc(bodylen, M_DQ, M_WAITOK | M_ZERO);
	if (rq->rq_setattr != NULL)
		memcpy((char *)rb + strlen_, rq->rq_setattr,
		    sizeof(struct dq_setattr_body));
	rb->drs_accept = rq->rq_accept;
	rb->drs_cmode = rq->rq_cmode;
	rb->drs_dev = rq->rq_dev;
	rb->drs_op = rq->rq_op;
	rb->drs_rflags = rq->rq_rflags;
	/* An open whose file is not installed takes no answer block. */
	if (noinstall)
		rb->drs_rflags |= DQ_RF_NOINSTALL;
	/* access(2) without AT_EACCESS runs with the real ids (C14). */
	if (rq->rq_op == DQ_ROP_ACCESS && (td->td_dqintent == NULL ||
	    (td->td_dqintent->di_flags & DQI_EACCESS) == 0))
		rb->drs_rflags |= DQ_RF_REALIDS;
	dq_resolve_cred(td, rq, rb, groupoff, ngroups);
	/*
	 * C16 review 1 (H2): a user lookup whose absolute names and start
	 * hints are relative to another root than the owner's, or that
	 * comes from a jail the owner cannot see, says so; a controller
	 * must not read its names in its own namespace.  Only the
	 * requester's own class with no lock held is evaluated (the
	 * kernel's classes are never named against the owner's namespace),
	 * and a lookup without a path (sockets) is not.
	 */
	if (rq->rq_class == DQ_RCLASS_USER && rq->rq_expected_locks == 0 &&
	    rq->rq_start_kind != DQ_START_NONE &&
	    dq_queue_names_foreign(q, td))
		rb->drs_rflags |= DQ_RF_OTHERROOT;
	rb->drs_start_kind = rq->rq_start_kind;
	rb->drs_start = rq->rq_start;
	rb->drs_start2_kind = rq->rq_start2_kind;
	rb->drs_start2 = rq->rq_start2;
	rb->drs_flags = rq->rq_class;
	rb->drs_mode = rq->rq_mode;
	rb->drs_syscall = rq->rq_syscall;
	/* D191: the entry point's set, else the operation's own. */
	rb->drs_errset = rq->rq_errset != 0 ? rq->rq_errset :
	    dq_errset_of_rop(rq->rq_op);
	rb->drs_pathlen = rq->rq_pathlen;
	rb->drs_path2len = rq->rq_path2len;
	rb->drs_startpathlen = rq->rq_startpathlen;
	rb->drs_startpath2len = rq->rq_startpath2len;
	rb->drs_object = rq->rq_object;
	rb->drs_domain = rq->rq_domain;
	rb->drs_type = rq->rq_type;
	rb->drs_protocol = rq->rq_protocol;
	rb->drs_root = rq->rq_root;
	rb->drs_rootpathlen = rq->rq_rootpathlen;
	p = (char *)(rb + 1);
	memcpy(p, rq->rq_path, rq->rq_pathlen);
	p += rq->rq_pathlen + 1;
	if (rq->rq_path2len != 0)
		memcpy(p, rq->rq_path2, rq->rq_path2len);
	p += rq->rq_path2len + 1;
	if (rq->rq_startpathlen != 0)
		memcpy(p, rq->rq_startpath, rq->rq_startpathlen);
	p += rq->rq_startpathlen + 1;
	if (rq->rq_startpath2len != 0)
		memcpy(p, rq->rq_startpath2, rq->rq_startpath2len);
	p += rq->rq_startpath2len + 1;
	if (rq->rq_rootpathlen != 0)
		memcpy(p, rq->rq_rootpath, rq->rq_rootpathlen);

	DQ_LOCK(q);
	qflags = q->q_qflags;
	DQ_UNLOCK(q);
	/*
	 * The deadline (B1 of 1b and 0c item 1): the default for the
	 * requester's own paths (0 = none), or none on a DQ_QF_NODEADLINE
	 * queue (K2b, an NFS hard mount); a kernel consumer, a kernel
	 * lookup and a caller that holds a lock wait at most
	 * kern.dq.kernel_deadline_ms, never unbounded, whatever the flag.
	 */
	ms = dq_default_deadline_ms;
	if (rq->rq_class != 1 || rq->rq_expected_locks != 0) {
		if (ms <= 0 || ms > dq_kernel_deadline_ms)
			ms = dq_kernel_deadline_ms;
		if (ms <= 0)
			ms = 1;
	} else if ((qflags & DQ_QF_NODEADLINE) != 0)
		ms = 0;
	deadline = ms > 0 ? sbinuptime() + (sbintime_t)ms * SBT_1MS : 0;

	/*
	 * D192: a lookup waits as a local file system's does, whatever is
	 * pending, unless the controller asked for intr (DQ_QF_INTR); a
	 * kernel consumer's and a kernel lookup's never catch.
	 */
	catching = rq->rq_class == 1 && (qflags & DQ_QF_INTR) != 0;
	error = dq_event_post_wait_q(q, DQ_OP_RESOLVE, rb, bodylen, td,
	    deadline, catching, rq->rq_class == 1 && rq->rq_expected_locks == 0,
	    &reply, &rerror, &robj, &rswap);
	mutates = dq_op_mutates(DQ_OP_RESOLVE, rb, bodylen);
	free(rb, M_DQ);
	DQ_LOCK(q);
	q->q_stats.ds2_resolves++;
	if (rq->rq_class != 1)
		q->q_stats.ds2_resolve_kernel++;
	dead = (q->q_flags & DQ_Q_CLOSING) != 0;
	DQ_UNLOCK(q);
	if (error != 0) {
		if (error == EIO) {
			/* The queue closed under the wait, or a deadline. */
			dq_resolve_failclosed(q, 3);
			if (dead)
				error = dq_resolve_dead_errno(rq);
		}
		/*
		 * D149, amended: the call restarts from a slot's first
		 * consultation, and from any consultation of a lookup that
		 * creates nothing (dq_op_mutates' table): neither has done
		 * anything yet.  A later consultation of a lookup that
		 * changes something fails with EINTR, as does any wait of a
		 * caller that misreads ERESTART (DQI_NO_ERESTART).
		 */
		if (error == ERESTART && !rq->rq_may_restart &&
		    (mutates || rq->rq_no_erestart))
			error = EINTR;
		return (error);
	}
	if (rerror != 0) {
		KASSERT(rswap.fs_fp == NULL, ("dq: errno reply with a file"));
		dq_reply_free(reply);
		/*
		 * link, fhlink and rename retry on EAGAIN (DQI_NO_ERESTART):
		 * a controller must not be able to make them loop.
		 */
		if (rerror == EAGAIN && rq->rq_no_erestart)
			rerror = EIO;
		SDT_PROBE3(dq, , , resolve__reply, q, rq->rq_op, rerror);
		return (rerror);
	}
	/*
	 * The reply path accepted a kind of rq_accept with its exact size
	 * (dq_resolve_reply_validate) and, for FD, linked the object it
	 * minted (robj, the creation reference, now the answer's).
	 */
	rr = (const struct dq_resolve_reply *)reply->dd_bytes;
	KASSERT((rq->rq_accept & DQ_RACCEPT(rr->drr_kind)) != 0,
	    ("dq: resolve kind %u outside %#x", rr->drr_kind, rq->rq_accept));
	KASSERT((robj != NULL) == (rr->drr_kind == DQ_RESOLVE_FD),
	    ("dq: resolve FD object"));
	KASSERT((rswap.fs_fp != NULL) == (rr->drr_kind == DQ_RESOLVE_SWAP),
	    ("dq: resolve SWAP file"));
	ans->da_kind = rr->drr_kind;
	ans->da_qgid = q->q_gid;
	ans->da_rflags = rq->rq_rflags;
	switch (rr->drr_kind) {
	case DQ_RESOLVE_FD:
		rm = (const struct dq_resolve_mint *)(rr + 1);
		ans->da_obj = robj;
		ans->da_objid = robj->o_id;
		ans->da_mflags = rm->drm_flags;
		ans->da_okind = rm->drm_kind;
		ans->da_rights = rm->drm_policy.dp_rights;
		ans->da_ident = malloc(sizeof(*ans->da_ident), M_TEMP,
		    M_WAITOK);
		*ans->da_ident = rm->drm_ident;
		break;
	case DQ_RESOLVE_SWAP:
		/* The file taken at the reply (ev_rswap), now the answer's. */
		ans->da_swap = malloc(sizeof(*ans->da_swap), M_TEMP, M_WAITOK);
		*ans->da_swap = rswap;
		ans->da_swflags = ((const struct dq_resolve_swap *)
		    (rr + 1))->drw_flags;
		break;
	case DQ_RESOLVE_REAL:
		/* An absolute, normalized real path (D167). */
		rt = (const struct dq_resolve_target *)(rr + 1);
		ans->da_targetlen = rt->drt_len;
		ans->da_target = malloc(rt->drt_len + 1, M_TEMP, M_WAITOK);
		memcpy(ans->da_target, rt->drt_target, rt->drt_len + 1);
		break;
	case DQ_RESOLVE_ATTR:
	case DQ_RESOLVE_LINK:
	case DQ_RESOLVE_REALP:
		ra = (const struct dq_resolve_attr *)(rr + 1);
		ans->da_ident = malloc(sizeof(*ans->da_ident), M_TEMP,
		    M_WAITOK);
		*ans->da_ident = ra->dra_ident;
		/* LINK's target; REALP's real path (K2a). */
		if (rr->drr_kind != DQ_RESOLVE_ATTR) {
			rt = (const struct dq_resolve_target *)(ra + 1);
			ans->da_targetlen = rt->drt_len;
			ans->da_target = malloc(rt->drt_len + 1, M_TEMP,
			    M_WAITOK);
			memcpy(ans->da_target, rt->drt_target, rt->drt_len + 1);
		}
		break;
	default:
		break;
	}
	/*
	 * An answer block (Part C) tightens the open's intent; an intent
	 * that cannot take it (dqres_limits_add) fails the answer closed.
	 */
	if (dq_resolve_trailer(reply->dd_bytes, reply->dd_len, &body, &dfl,
	    &limits) == 0 && limits) {
		dq_fd_limits_build(&dfl, reply->dd_bytes + body, &fl);
		error = dqres_limits_add(td, &fl);
		if (error != 0) {
			dq_reply_free(reply);
			dq_resolve_answer_release(td, ans);
			free(ans->da_ident, M_TEMP);
			free(ans->da_target, M_TEMP);
			bzero(ans, sizeof(*ans));
			return (error);
		}
	}
	/* rr points into reply: only ans is read from here on. */
	dq_reply_free(reply);
	DQ_LOCK(q);
	/* REAL and REALP are neither: dq:::resolve-real counts them. */
	if (ans->da_kind == DQ_RESOLVE_PASS)
		q->q_stats.ds2_resolve_pass++;
	else if (ans->da_kind != DQ_RESOLVE_REAL &&
	    ans->da_kind != DQ_RESOLVE_REALP)
		q->q_stats.ds2_resolve_served++;
	DQ_UNLOCK(q);
	if ((rq->rq_rflags & DQ_RF_SYMLINK_RESTART) != 0)
		SDT_PROBE3(dq, , , resolve__symlink, q, rq->rq_op,
		    ans->da_kind);
	if (ans->da_kind == DQ_RESOLVE_REAL ||
	    ans->da_kind == DQ_RESOLVE_REALP)
		SDT_PROBE3(dq, , , resolve__real, q, rq->rq_op,
		    ans->da_target);
	else if (ans->da_kind != DQ_RESOLVE_PASS)
		SDT_PROBE3(dq, , , resolve__served, q, rq->rq_op, ans->da_kind);
	SDT_PROBE3(dq, , , resolve__reply, q, rq->rq_op, 0);
	return (0);
}

/* dro_bind: the answer's object becomes a file of the requester (D159). */
static int
dq_resolve_bind(struct thread *td, struct dqres_answer *ans, int fflags,
    struct file **fpp)
{
	struct dq_object *o;

	o = ans->da_obj;
	ans->da_obj = NULL;
	KASSERT(o != NULL, ("dq: bind without an object"));
	return (dq_file_bind(td, o, fflags, fpp));
}

/* dro_answer_release: an FD answer nobody bound (D171). */
static void
dq_resolve_answer_release(struct thread *td, struct dqres_answer *ans)
{
	struct dq_object *o;

	o = ans->da_obj;
	ans->da_obj = NULL;
	if (o != NULL)
		dq_object_retire_unbound(o, td);
	/* A SWAP answer nobody installed, or what its install left. */
	if (ans->da_swap != NULL) {
		fdswap_release(ans->da_swap, td);
		free(ans->da_swap, M_TEMP);
		ans->da_swap = NULL;
	}
}

static int
dq_resolve_file_ident(struct file *fp, struct dq_ident_file *ident,
    uint64_t *qgidp, bool *closedp)
{
	struct dq_object *o;
	uint64_t id, imageid;
	int error;

	error = dq_file_ident(fp, ident, &id, &imageid);
	if (error != 0)
		return (error);
	o = fp->f_data;
	*qgidp = o->o_queue->q_gid;
	*closedp = (atomic_load_acq_int(&o->o_queue->q_flags) &
	    DQ_Q_CLOSING) != 0;
	return (0);
}

/*
 * dro_start (D162, D163): a served descriptor as a lookup start, against
 * the binding's queue (NULL when the caller is unattached).
 */
static int
dq_resolve_start(struct thread *td, struct dqres_binding *b, struct file *fp,
    uint32_t *kindp, uint64_t *objectp)
{

	return (dq_file_start(fp, b != NULL ? b->db_queue : NULL, td, kindp,
	    objectp));
}

/* dro_setattr: the object-level setattr, with no O_PATH gate (D160). */
static int
dq_resolve_setattr(struct thread *td, struct file *fp,
    struct dq_setattr_body *sb)
{

	return (dq_file_object_setattr(fp, sb, td->td_ucred, td));
}

/* dro_queue_closed: CLOSING is set before the queue leaves dq_queues. */
static bool
dq_resolve_queue_closed(uint64_t qgid)
{
	struct dq_queue *q;
	bool closed;

	closed = true;
	mtx_lock(&dq_mtx);
	LIST_FOREACH(q, &dq_queues, q_all) {
		if (q->q_gid == qgid) {
			closed = (atomic_load_acq_int(&q->q_flags) &
			    DQ_Q_CLOSING) != 0;
			break;
		}
	}
	mtx_unlock(&dq_mtx);
	return (closed);
}

/*
 * The install gate of a SWAP answer (dro_swap_gate, finstall_refed_gate).
 * A queue that has died gives its attached processes nothing new: the
 * requester's descriptor-table entry is written with q_mtx held and
 * DQ_Q_CLOSING clear.  The flag is set under q_mtx, in the first section
 * of the queue's death, so an entry is either written before the queue
 * died or not written at all, however long the installing thread was
 * delayed after the reply.  The table lock is taken before q_mtx, the
 * order dq_caller_holds_queue already has; the binding holds the queue.
 */
static int
dq_swap_gate_enter(void *arg)
{
	struct dq_queue *q = arg;

	DQ_LOCK(q);
	if ((q->q_flags & DQ_Q_CLOSING) != 0) {
		DQ_UNLOCK(q);
		dq_resolve_failclosed(q, 1);
		return (EIO);
	}
	return (0);			/* q_mtx held until the exit */
}

static void
dq_swap_gate_exit(void *arg)
{

	DQ_UNLOCK((struct dq_queue *)arg);
}

/* dro_note (D198): a kernel-raised note on an object and its identity. */
static void
dq_binding_note(struct dqres_binding *b, uint64_t id, uint32_t note)
{

	dq_queue_note_object(b->db_queue, id, note);
}

static void
dq_resolve_swap_gate(struct dqres_binding *b, struct fdinstall_gate *g)
{

	g->fg_enter = dq_swap_gate_enter;
	g->fg_exit = dq_swap_gate_exit;
	g->fg_arg = b->db_queue;
}

/* A served-jail record (dqres_ops dro_jail_post). */
static int
dq_binding_jail_post(struct dqres_binding *b, const void *body, size_t len,
    int mode)
{
	int error;

	error = dq_event_post_record(b->db_queue, DQ_OP_JAIL, body, len,
	    curthread, mode == DQRES_JREC_FORCE);
	return (error != 0 && mode == DQRES_JREC_DEPTH ? EAGAIN : 0);
}

/* The binding's queue is closing: lock-free (the consultation's own test). */
static bool
dq_binding_dead(struct dqres_binding *b)
{

	return ((atomic_load_acq_int(&b->db_queue->q_flags) &
	    DQ_Q_CLOSING) != 0);
}

/*
 * Supervision follows responsibility (dq-supervision-follows-
 * responsibility.md 3.2, 5.1).  q_gid, q_cred and q_file are set when the
 * queue is made and never change; the binding holds the queue.
 */
static uint64_t
dq_binding_gid(struct dqres_binding *b)
{

	return (b->db_queue->q_gid);
}

static struct ucred *
dq_binding_cred(struct dqres_binding *b)
{

	return (b->db_queue->q_cred);
}

static struct file *
dq_binding_file(struct dqres_binding *b)
{

	return (b->db_queue->q_file);
}

/*
 * Is the queue's controller jailed now (Q9)?  q_cred is the opener's
 * credential and never a jailed one (a jailed process cannot open the
 * device), so the owner's jail is recorded where it changes: jail_attach(2)
 * calls PR_METHOD_ATTACH with the attaching thread before the process
 * moves, and again with its old prison when the attach is undone, so the
 * last call names the prison the owner is in.  A chrooted owner is not
 * jailed (Part X supports it; FOLLOW carries no path).  Lock-free: the
 * binding holds the queue.
 */
static bool
dq_binding_jailed(struct dqres_binding *b)
{

	return (atomic_load_bool(&b->db_queue->q_owner_jailed));
}

/*
 * The method: every queue the attaching process owns records whether that
 * prison is a jail.  It takes dq_mtx, as dq_queue_owner_gone() finds a
 * process's queues, under allprison_lock and osd_module_lock (both sx),
 * which no dq lock is taken before.  Only a queue owner pays for the walk
 * (P2_DQOWNER, set by dq_open before its queue is listed).
 *
 * The walk sees every queue the process owns because no thread of it can
 * be inside dq_open across it: every attach path first single-threads the
 * process at the user boundary (prison_attach_thread_single,
 * SINGLE_BOUNDARY), and dq_open has no interruptible sleep between its
 * PRIV_DRIVER check and the listing in dq_queue_create().  A TDF_SBDRY
 * sleep there would be the exception: that thread would stay suspended
 * mid-open, with its host credential, and list its queue after the walk,
 * unmarked; nothing here would catch it.  This holds as long as
 * kern_jail.c keeps that single-threading and dq_open keeps no such sleep.
 * (dq_queue_create() starts the flag from the opener's credential; that
 * guards an opener that is already jailed, which PRIV_DRIVER refuses
 * today, not this case.)
 *
 * The same walk moves the queue's reference to the owner's prison
 * (q_owner_pr, under q_mtx), which the exec decision names jails relative
 * to (R-16): the owner sees its own jail as "0" and its descendants by
 * their names under it, as jls(8) in that jail would, and no jail outside
 * it.  The reference taken here is the new prison's; the old one is
 * released after the swap (prison_free defers a last release, so it is
 * safe under these locks).
 *
 * kern_jail.c undoes a failed attach (e_revert_osd) by calling the method
 * again with the old prison, which puts the flag and the prison back.  If
 * an earlier OSD slot refuses that revert call, the walk stops before this
 * method and the flag stays true on an owner still in prison0: check 3
 * then refuses its follows, and the exec decision names only the jails
 * under the prison it failed to enter, failing closed both ways.
 */
static int
dq_queue_owner_jail_attach(void *obj, void *data)
{
	struct prison *opr, *pr;
	struct thread *td;
	struct dq_queue *q;
	bool jailed;

	td = data;
	if ((td->td_proc->p_flag2 & P2_DQOWNER) == 0)
		return (0);
	pr = obj;
	jailed = pr != &prison0;
	mtx_lock(&dq_mtx);
	LIST_FOREACH(q, &dq_queues, q_all) {
		if (q->q_owner != td->td_proc)
			continue;
		atomic_store_bool(&q->q_owner_jailed, jailed);
		prison_hold(pr);
		DQ_LOCK(q);
		opr = q->q_owner_pr;
		q->q_owner_pr = pr;
		DQ_UNLOCK(q);
		prison_free(opr);
	}
	mtx_unlock(&dq_mtx);
	return (0);
}

static osd_method_t dq_queue_owner_osd_methods[PR_MAXMETHOD];

/*
 * The follow's attach at the exec's commit: the guard's attach with
 * pointers to NULL served directories (no served cwd or root, H2), the
 * queue's own file (matched only by that file in the table) and flags 0
 * (no NODIRS: an open real directory does not refuse).
 */
static int
dq_binding_follow_attach(struct dqres_binding *b, struct thread *td)
{
	struct file *cwd, *root;

	cwd = root = NULL;
	return (dq_queue_exec_attach(b->db_queue, td, &cwd, &root, 0));
}

/* DQ_OP_FOLLOW, with the image as the exec found it; lossy (EIO: full). */
static int
dq_binding_follow_post(struct dqres_binding *b, struct thread *td,
    struct dq_follow_record *rec, struct vnode *vp, const struct vattr *va)
{

	dq_exec_file_fill(&rec->dfr_image, va, vp);
	return (dq_event_post_record(b->db_queue, DQ_OP_FOLLOW, rec,
	    sizeof(*rec), td, false));
}

/* SR-W 2.3: a rename's or link's destination after its lookup. */
static bool
dq_binding_dest_active(struct dqres_binding *b)
{

	return (dq_standing_dest_active(b->db_queue));
}

static int
dq_binding_dest_decide(struct dqres_binding *b, struct vnode *root,
    uint32_t op, const char *dir, size_t dirlen, const char *name,
    size_t namelen)
{
	int error;

	if (dq_standing_dest_decide(b->db_queue, root, op, dir, dirlen, name,
	    namelen, &error) == DQ_SD_ERRNO)
		return (error);
	return (0);
}

static const struct dqres_ops dq_resolve_ops = {
	.dro_hold = dq_binding_hold,
	.dro_rele = dq_binding_rele,
	.dro_consult = dq_resolve_consult,
	.dro_unmarked = dq_binding_unmarked,
	.dro_exdev = dq_binding_exdev,
	.dro_bind = dq_resolve_bind,
	.dro_answer_release = dq_resolve_answer_release,
	.dro_file_ident = dq_resolve_file_ident,
	.dro_queue_closed = dq_resolve_queue_closed,
	.dro_owner_gone = dq_queue_owner_gone,
	.dro_start = dq_resolve_start,
	.dro_setattr = dq_resolve_setattr,
	.dro_target = dq_file_target,
	.dro_file_kind = dq_file_kind,
	.dro_file_objid = dq_file_objid,
	.dro_swap_gate = dq_resolve_swap_gate,
	.dro_bad_answer = dq_binding_bad_answer,
	.dro_binding_dead = dq_binding_dead,
	.dro_jail_post = dq_binding_jail_post,
	.dro_note = dq_binding_note,
	.dro_limits_count = dq_limits_count,
	.dro_binding_gid = dq_binding_gid,
	.dro_binding_cred = dq_binding_cred,
	.dro_binding_file = dq_binding_file,
	.dro_binding_jailed = dq_binding_jailed,
	.dro_follow_attach = dq_binding_follow_attach,
	.dro_follow_post = dq_binding_follow_post,
	.dro_dest_active = dq_binding_dest_active,
	.dro_dest_decide = dq_binding_dest_decide,
};

void
dq_resolve_init(void)
{

	/* The queue owner's jail, for the follow's check 3 (Q9). */
	dq_queue_owner_osd_methods[PR_METHOD_ATTACH] =
	    dq_queue_owner_jail_attach;
	(void)osd_jail_register(NULL, dq_queue_owner_osd_methods);
	dqres_register(&dq_resolve_ops);
}

/*
 * The errnos a RESOLVE reply may carry (D191): the set of the requester's
 * system call (sys/dev/dq/dq_errsets_audit.txt), what a FreeBSD kernel
 * returns for it.  Anything else is EIO to the requester and counted
 * (N5 of 1b).  This form, by operation, is the operation's default set.
 */
bool
dq_resolve_errno_allowed(uint32_t rop, int error)
{

	return (dq_errset_allows(dq_errset_of_rop(rop), error));
}

/*
 * Against the event: its own set (drs_errset), then the context rules
 * the open flags and a restricted lookup make (D158; the audit file's
 * end).
 */
bool
dq_resolve_errno_allowed_ev(const struct dq_resolve_body *rb, int error)
{

	return (dq_errset_event_allows(rb->drs_op, rb->drs_errset,
	    rb->drs_mode, rb->drs_rflags, 1, error));
}

static const struct dq_resolve_body *
dq_resolve_ev_body(const struct dq_event_k *ev)
{

	return ((const struct dq_resolve_body *)((const char *)&ev->ev_hdr +
	    sizeof(struct dq_event)));
}

/*
 * Whether the lookup names no directory entry: an empty path
 * (DQ_RF_EMPTYPATH) or a final "." (cache_lookup_dot, vfs_cache.c), which
 * FreeBSD resolves in a directory already removed, whose link count is
 * then 0.  The nlink rule of rev 8 2.4 does not apply to such answers.
 */
static bool
dq_resolve_names_no_entry(const struct dq_resolve_body *rb)
{
	const char *path;
	size_t len;

	if ((rb->drs_rflags & DQ_RF_EMPTYPATH) != 0 || rb->drs_pathlen == 0)
		return (true);
	path = (const char *)(rb + 1);
	len = rb->drs_pathlen;
	while (len > 1 && path[len - 1] == '/')
		len--;
	return (path[len - 1] == '.' && (len == 1 || path[len - 2] == '/'));
}

/*
 * dq_resolve_errno_allowed_ev for a RESOLVE event, for dq_queue_reply
 * (q_mtx held).  An empty-path reopen of a served start may answer EMLINK
 * only when that start is a symbolic link (vn_open_vnode); a real start's
 * type is not known here and keeps the bound.
 */
bool
dq_resolve_reply_errno_allowed(struct dq_queue *q, const struct dq_event_k *ev,
    int error)
{
	const struct dq_resolve_body *rb;
	struct dq_object key, *o;
	int fsclass, startlink;

	DQ_LOCK_ASSERT(q);
	rb = dq_resolve_ev_body(ev);
	startlink = 1;
	fsclass = DQ_ES_FS_LOCAL;
	o = NULL;
	if (rb->drs_start_kind == DQ_START_SERVED) {
		key.o_id = rb->drs_start;
		o = RB_FIND(dq_object_tree, &q->q_objects, &key);
	}
	if ((rb->drs_rflags & DQ_RF_EMPTYPATH) != 0 &&
	    rb->drs_start_kind == DQ_START_SERVED)
		startlink = o != NULL && o->o_kind == DQ_KIND_SYMLINK;
	/*
	 * A lookup from a served start presented on fusefs or NFS: the
	 * errnos FreeBSD passes from a daemon or a server (audit 2026-12-02
	 * 1b).
	 */
	if (o != NULL) {
		DQO_LOCK(o);
		fsclass = dq_errset_fs_class(
		    o->o_ident.di_statfs.ds_fstypename);
		DQO_UNLOCK(o);
	}
	return (dq_errset_event_allows_fs(rb->drs_op, rb->drs_errset,
	    rb->drs_mode, rb->drs_rflags, startlink, fsclass, error));
}

/*
 * A symlink target or a REAL path in a reply: drt_len bytes (1 ..
 * DQ_PATH_MAX - 1, or 0 for a symlink target when emptyok) with no NUL,
 * then a NUL and zeros to the end of the reply, which is exactly the next
 * 8-byte boundary.  symlink(2) accepts an empty target, which readlink(2)
 * returns as 0 bytes and namei follows to ENOENT; a REAL path is never
 * empty.
 */
static int
dq_resolve_target_validate(const struct dq_resolve_target *rt, size_t avail,
    bool emptyok)
{
	size_t i, need;

	if (avail < sizeof(*rt) || rt->drt_pad0 != 0 ||
	    (rt->drt_len == 0 && !emptyok) || rt->drt_len >= DQ_PATH_MAX)
		return (EINVAL);
	need = roundup2(sizeof(*rt) + rt->drt_len + 1, 8);
	if (avail != need ||
	    strnlen(rt->drt_target, rt->drt_len + 1) != rt->drt_len)
		return (EINVAL);
	for (i = sizeof(*rt) + rt->drt_len; i < need; i++) {
		if (((const char *)rt)[i] != '\0')
			return (EINVAL);
	}
	return (0);
}

/* A rights part of the block: valid when set, all zero when not. */
static bool
dq_fdl_rights_ok(bool set, const cap_rights_t *r)
{
	static const cap_rights_t zero;

	return (set ? cap_rights_is_valid(r) :
	    memcmp(r, &zero, sizeof(zero)) == 0);
}

/* A state part of the block: a state of its kind, or 0 when not set. */
static bool
dq_fdl_state_ok(bool set, int kind, uint8_t v)
{

	return (set ? cap_state_rank(kind, v) >= 0 : v == 0);
}

/* A count part: at most DQ_FDL_IOCTLS_MAX when set, 0 when not. */
static bool
dq_fdl_count_ok(bool set, uint32_t n)
{

	return (set ? n <= DQ_FDL_IOCTLS_MAX : n == 0);
}

/*
 * An answer block's own parts and values (a reply's trailer, a standing
 * rule's block): unset parts zero, rights valid at CAP_RIGHTS_VERSION,
 * states of their kind, at most DQ_FDL_IOCTLS_MAX commands in each list.
 */
int
dq_fd_limits_check(const struct dq_fd_limits *dfl)
{
	uint32_t f;

	f = dfl->dfl_flags;
	if ((f & ~DQ_FDL_VALID) != 0 ||
	    dfl->dfl_rights_version != CAP_RIGHTS_VERSION ||
	    dfl->dfl_pad0 != 0 || dfl->dfl_spare != 0 ||
	    !dq_fdl_rights_ok((f & DQ_FDL_RIGHTS) != 0, &dfl->dfl_rights) ||
	    !dq_fdl_rights_ok((f & DQ_FDL_XFER_RIGHTS) != 0,
	    &dfl->dfl_xfer_rights) ||
	    (dfl->dfl_fcntls & ~((f & DQ_FDL_FCNTLS) != 0 ?
	    CAP_FCNTL_ALL : 0)) != 0 ||
	    (dfl->dfl_xfer_fcntls & ~((f & DQ_FDL_XFER_FCNTLS) != 0 ?
	    CAP_FCNTL_ALL : 0)) != 0 ||
	    !dq_fdl_count_ok((f & DQ_FDL_IOCTLS) != 0, dfl->dfl_nioctls) ||
	    !dq_fdl_count_ok((f & DQ_FDL_XFER_IOCTLS) != 0,
	    dfl->dfl_xfer_nioctls) ||
	    !dq_fdl_state_ok((f & DQ_FDL_XFER) != 0, CAP_STATE_XFER,
	    dfl->dfl_xfer_state) ||
	    !dq_fdl_state_ok((f & DQ_FDL_CLOEXEC) != 0, CAP_STATE_CLOEXEC,
	    dfl->dfl_cloexec_state) ||
	    !dq_fdl_state_ok((f & DQ_FDL_CLOFORK) != 0, CAP_STATE_CLOFORK,
	    dfl->dfl_clofork_state))
		return (EINVAL);
	return (0);
}

/* n commands (uint64_t, unaligned) each fit the kernel's u_long. */
int
dq_fd_limits_cmds_check(const void *cmds, size_t n)
{
	uint64_t cmd;
	size_t i;

	for (i = 0; i < n; i++) {
		memcpy(&cmd, (const char *)cmds + i * sizeof(cmd),
		    sizeof(cmd));
		if ((uint64_t)(u_long)cmd != cmd)
			return (EINVAL);
	}
	return (0);
}

/*
 * The answer block of a RESOLVE reply (DQ_RR_F_LIMITS), what does not
 * depend on the event: the reply's flags, the trailer's layout and every
 * part and value of the block.  *bodyp is the reply without the trailer
 * (the whole reply without the flag); with the flag *hasp is set, *dfl is
 * a copy of the block, and the commands start at *bodyp.  The block is
 * copied, not cast: the reply's bytes need not be aligned.
 *
 * The callers: dq_resolve_reply_validate, dq_resolve_mint_prepare,
 * dq_resolve_swap_prepare and dq_resolve_consult.  Each measures its
 * payload by *bodyp; a new kind's payload parse must as well.
 */
int
dq_resolve_trailer(const void *buf, size_t len, size_t *bodyp,
    struct dq_fd_limits *dfl, bool *hasp)
{
	const struct dq_resolve_reply *rr = buf;
	size_t n, tlen;

	*hasp = false;
	*bodyp = len;
	if (len < sizeof(*rr) || (rr->drr_flags & ~DQ_RR_F_VALID) != 0)
		return (EINVAL);
	if ((rr->drr_flags & DQ_RR_F_LIMITS) == 0)
		return (0);
	if (len < sizeof(*rr) + sizeof(*dfl))
		return (EINVAL);
	memcpy(dfl, (const char *)buf + len - sizeof(*dfl), sizeof(*dfl));
	if (dq_fd_limits_check(dfl) != 0)
		return (EINVAL);
	n = (size_t)dfl->dfl_nioctls + dfl->dfl_xfer_nioctls;
	tlen = sizeof(*dfl) + n * sizeof(uint64_t);
	if (len < sizeof(*rr) + tlen)
		return (EINVAL);
	*bodyp = len - tlen;
	if (dq_fd_limits_cmds_check((const char *)buf + *bodyp, n) != 0)
		return (EINVAL);
	*hasp = true;
	return (0);
}

/* With DQ_FDL_RIGHTS, do the block's rights cover what open flags need? */
bool
dq_fd_limits_cover(const struct dq_fd_limits *dfl, uint32_t mode)
{
	cap_rights_t need;

	if ((dfl->dfl_flags & DQ_FDL_RIGHTS) == 0)
		return (true);
	cap_rights_init_zero(&need);
	flags_to_rights((int)mode, &need);
	return (cap_rights_contains(&dfl->dfl_rights, &need));
}

/*
 * The block against the event: only an open that installs a descriptor
 * (not DQ_RF_NOINSTALL) answered PASS, FD, REAL, REALP or SWAP, and, with
 * DQ_FDL_RIGHTS, rights that cover the open's own flags (BR-D4, review 1
 * H4): an open's effects (O_CREAT, O_TRUNC, a write open) happen before
 * the install, so a block that could not stand for them is refused before
 * the open acts, as Capsicum refuses such an openat before vn_open.
 */
static int
dq_resolve_limits_admit(uint32_t op, uint32_t mode, uint32_t rflags,
    uint32_t kind, const struct dq_fd_limits *dfl)
{

	if (op != DQ_ROP_OPEN || (rflags & DQ_RF_NOINSTALL) != 0)
		return (EINVAL);
	switch (kind) {
	case DQ_RESOLVE_PASS:
	case DQ_RESOLVE_FD:
	case DQ_RESOLVE_REAL:
	case DQ_RESOLVE_REALP:
	case DQ_RESOLVE_SWAP:
		break;
	default:
		return (EINVAL);
	}
	return (dq_fd_limits_cover(dfl, mode) ? 0 : EINVAL);
}

/* n commands of a trailer (uint64_t, unaligned) as an M_FILECAPS list. */
static void
dq_fdl_ioctls(struct filecaps *fc, const char *cmds, size_t n)
{
	uint64_t cmd;
	size_t i;

	fc->fc_nioctls = n;
	fc->fc_ioctls = NULL;
	if (n == 0)
		return;
	fc->fc_ioctls = mallocarray(n, sizeof(u_long), M_FILECAPS, M_WAITOK);
	for (i = 0; i < n; i++) {
		memcpy(&cmd, cmds + i * sizeof(cmd), sizeof(cmd));
		fc->fc_ioctls[i] = (u_long)cmd;
	}
}

/* Rights without CAP_FCNTL or CAP_IOCTL limit nothing further. */
static void
dq_fdl_normalize(struct filecaps *fc)
{

	if (!cap_rights_is_set(&fc->fc_rights, CAP_FCNTL))
		fc->fc_fcntls = 0;
	if (!cap_rights_is_set(&fc->fc_rights, CAP_IOCTL)) {
		free(fc->fc_ioctls, M_FILECAPS);
		fc->fc_ioctls = NULL;
		fc->fc_nioctls = 0;
	}
}

/*
 * A validated block (dq_resolve_trailer, or a standing rule's) as the
 * kernel's ceiling: a part left out allows everything.  cmds are the
 * block's commands, the descriptor's list and then the transfer
 * ceiling's.
 */
void
dq_fd_limits_build(const struct dq_fd_limits *dfl, const void *cmds,
    struct fdlimits *fl)
{
	uint32_t f;

	fdlimits_init(fl);
	f = dfl->dfl_flags;
	if ((f & DQ_FDL_RIGHTS) != 0) {
		fl->fl_caps.fc_rights = dfl->dfl_rights;
		fl->fl_set |= FDL_RIGHTS;
	}
	if ((f & DQ_FDL_FCNTLS) != 0) {
		fl->fl_caps.fc_fcntls = dfl->dfl_fcntls;
		fl->fl_set |= FDL_FCNTLS;
	}
	if ((f & DQ_FDL_IOCTLS) != 0) {
		dq_fdl_ioctls(&fl->fl_caps, cmds, dfl->dfl_nioctls);
		fl->fl_set |= FDL_IOCTLS;
	}
	if ((f & DQ_FDL_XFER_RIGHTS) != 0) {
		fl->fl_xcaps.fc_rights = dfl->dfl_xfer_rights;
		fl->fl_set |= FDL_XRIGHTS;
	}
	if ((f & DQ_FDL_XFER_FCNTLS) != 0) {
		fl->fl_xcaps.fc_fcntls = dfl->dfl_xfer_fcntls;
		fl->fl_set |= FDL_XFCNTLS;
	}
	if ((f & DQ_FDL_XFER_IOCTLS) != 0) {
		dq_fdl_ioctls(&fl->fl_xcaps, (const char *)cmds +
		    (size_t)dfl->dfl_nioctls * sizeof(uint64_t),
		    dfl->dfl_xfer_nioctls);
		fl->fl_set |= FDL_XIOCTLS;
	}
	dq_fdl_normalize(&fl->fl_caps);
	dq_fdl_normalize(&fl->fl_xcaps);
	if ((f & DQ_FDL_XFER) != 0) {
		fl->fl_prop.fip_xfer_state = dfl->dfl_xfer_state;
		fl->fl_set |= FDL_XFER;
	}
	if ((f & DQ_FDL_CLOEXEC) != 0) {
		fl->fl_prop.fip_cloexec_state = dfl->dfl_cloexec_state;
		fl->fl_set |= FDL_CLOEXEC;
	}
	if ((f & DQ_FDL_CLOFORK) != 0) {
		fl->fl_prop.fip_clofork_state = dfl->dfl_clofork_state;
		fl->fl_set |= FDL_CLOFORK;
	}
}

/*
 * The reply body of a RESOLVE (D128, D158): an errno carries none;
 * otherwise a struct dq_resolve_reply of a kind the event accepts
 * (drs_accept) with exactly that kind's payload.  Anything else is EINVAL
 * to the controller and the event stays in flight.  An FD answer's mint
 * was validated before the lock (dq_resolve_mint_prepare).  An answer
 * block (DQ_RR_F_LIMITS) is checked first, then removed: each kind's
 * payload is checked as without one.
 */
int
dq_resolve_reply_validate(struct dq_queue *q, const struct dq_event_k *ev,
    int rerrno, const void *buf, size_t len)
{
	const struct dq_resolve_body *rb;
	const struct dq_resolve_reply *rr;
	const struct dq_resolve_attr *ra;
	const struct dq_resolve_target *rt;
	const struct dq_resolve_mint *rm;
	struct dq_fd_limits dfl;
	int reason;
	bool limits;

	if (rerrno != 0)
		return (len == 0 ? 0 : EINVAL);
	if (dq_resolve_trailer(buf, len, &len, &dfl, &limits) != 0)
		return (EINVAL);
	rb = dq_resolve_ev_body(ev);
	rr = buf;
	if (rr->drr_kind >= 32 ||
	    (rb->drs_accept & DQ_RACCEPT(rr->drr_kind)) == 0)
		return (EINVAL);
	if (limits && dq_resolve_limits_admit(rb->drs_op, rb->drs_mode,
	    rb->drs_rflags, rr->drr_kind, &dfl) != 0)
		return (EINVAL);
	len -= sizeof(*rr);
	switch (rr->drr_kind) {
	case DQ_RESOLVE_PASS:
	case DQ_RESOLVE_OK:
		return (len == 0 ? 0 : EINVAL);
	case DQ_RESOLVE_FD:
		/*
		 * dq_resolve_mint_prepare validated the mint and a SYMLINK's
		 * target; the size is checked again against the kind.
		 */
		if (len < sizeof(struct dq_resolve_mint))
			return (EINVAL);
		rm = (const struct dq_resolve_mint *)(rr + 1);
		if (rm->drm_kind != DQ_KIND_SYMLINK)
			return (len == sizeof(struct dq_resolve_mint) ? 0 :
			    EINVAL);
		return (dq_resolve_target_validate(
		    (const struct dq_resolve_target *)((const char *)(rr + 1) +
		    sizeof(struct dq_resolve_mint)),
		    len - sizeof(struct dq_resolve_mint), true));
	case DQ_RESOLVE_SWAP:
		/* dq_resolve_swap_prepare checked the contents. */
		return (len == sizeof(struct dq_resolve_swap) ? 0 : EINVAL);
	case DQ_RESOLVE_REAL:
		/* D167: an absolute, normalized real path. */
		if (dq_resolve_target_validate(
		    (const struct dq_resolve_target *)(rr + 1), len,
		    false) != 0)
			return (EINVAL);
		rt = (const struct dq_resolve_target *)(rr + 1);
		return (dq_path_normalized(rt->drt_target, rt->drt_len) ? 0 :
		    EINVAL);
	case DQ_RESOLVE_ATTR:
	case DQ_RESOLVE_LINK:
	case DQ_RESOLVE_REALP:
		/*
		 * REALP (K2a): a well-formed presented identity, which serves
		 * only D165 (its path, device and file system; the result is
		 * the real vnode, and the identity enters no index, A1), then
		 * the real path under REAL's rules.
		 */
		if (len < sizeof(*ra))
			return (EINVAL);
		ra = (const struct dq_resolve_attr *)(rr + 1);
		if (ra->dra_flags != 0 || ra->dra_pad0 != 0)
			return (EINVAL);
		reason = DQ_REASON_NONE;
		if (dq_ident_validate(DQ_KIND_ANY, &ra->dra_ident,
		    &reason) != 0)
			;
		/* An existing name has a link (rev 8 2.4). */
		else if (rr->drr_kind != DQ_RESOLVE_REALP &&
		    ra->dra_ident.di_nlink == 0 &&
		    !dq_resolve_names_no_entry(rb))
			reason = DQ_REASON_NLINK;
		/*
		 * What namei would have reached: a followed final symlink
		 * is not the answer, and a trailing slash names a directory.
		 */
		else if (rr->drr_kind == DQ_RESOLVE_ATTR &&
		    ((S_ISLNK(ra->dra_ident.di_mode) &&
		    (rb->drs_rflags & DQ_RF_NOFOLLOW) == 0) ||
		    ((rb->drs_rflags & DQ_RF_TRAILINGSLASH) != 0 &&
		    !S_ISDIR(ra->dra_ident.di_mode))))
			reason = DQ_REASON_TYPE;
		if (reason != DQ_REASON_NONE) {
			dq_queue_abi_refuse(q, DQ_OP_RESOLVE, reason);
			return (EINVAL);
		}
		if (rr->drr_kind == DQ_RESOLVE_ATTR)
			return (len == sizeof(*ra) ? 0 : EINVAL);
		if (rr->drr_kind == DQ_RESOLVE_REALP) {
			rt = (const struct dq_resolve_target *)(ra + 1);
			if (dq_resolve_target_validate(rt, len - sizeof(*ra),
			    false) != 0)
				return (EINVAL);
			return (dq_path_normalized(rt->drt_target,
			    rt->drt_len) ? 0 : EINVAL);
		}
		/* LINK: a symlink whose size is the target's length. */
		if (!S_ISLNK(ra->dra_ident.di_mode) ||
		    dq_resolve_target_validate(
		    (const struct dq_resolve_target *)(ra + 1),
		    len - sizeof(*ra), true) != 0 ||
		    ra->dra_ident.di_size !=
		    ((const struct dq_resolve_target *)(ra + 1))->drt_len)
			return (EINVAL);
		return (0);
	default:
		return (EINVAL);
	}
}

static int
dq_resolve_mint_reason(const struct dq_resolve_mint *rm, int reason,
    int error)
{
	int32_t r;

	if (rm->drm_reasonp != NULL) {
		r = reason;
		if (copyout(&r, rm->drm_reasonp, sizeof(r)) != 0 && error == 0)
			error = EFAULT;
	}
	return (error);
}

/*
 * An FD answer, before the queue lock (D130, D171): validate the mint,
 * peek that the event is delivered and accepts FD, create the object
 * unlinked, and hand its id (and DQ_REASON_NONE) to the controller.  A
 * refusal here is EINVAL with the reason (ESRCH for an event that is
 * gone, ENOMEM when the pager object cannot be made, EFAULT when the id
 * cannot be written) and leaves the event in flight.  On success
 * *robjp is the unlinked object; dq_resolve_reply_commit_locked links it,
 * or dq_resolve_reply_abort destroys it.
 * The two pointers are cleared in dd, which observers copy.
 */
static int
dq_resolve_mint_prepare(struct dq_queue *q, uint64_t id, struct dq_data *dd,
    struct dq_object **robjp, uint64_t **objectpp)
{
	struct dq_resolve_mint *rm;
	const struct dq_resolve_body *rb;
	struct dq_event_k key, *ev;
	struct dq_object *o;
	const struct dq_resolve_target *rt;
	uint64_t oid;
	uint32_t rop, mode, rflags;
	struct dq_fd_limits dfl;
	size_t body, extra;
	int error, reason;
	bool limits, noentry;

	*robjp = NULL;
	*objectpp = NULL;
	/*
	 * The event first (review item 1): only a delivered RESOLVE event
	 * whose accept set has FD makes these bytes a mint.  Any other reply
	 * (a READ's data, a WRITE's count) is left to dq_reply_validate, as
	 * is a missing event (ESRCH there).
	 */
	key.ev_hdr.de_id = id;
	DQ_LOCK(q);
	ev = RB_FIND(dq_inflight_tree, &q->q_inflight, &key);
	if (ev == NULL || ev->ev_hdr.de_op != DQ_OP_RESOLVE ||
	    (dq_resolve_ev_body(ev)->drs_accept &
	    DQ_RACCEPT(DQ_RESOLVE_FD)) == 0) {
		DQ_UNLOCK(q);
		return (0);
	}
	rb = dq_resolve_ev_body(ev);
	rop = rb->drs_op;
	mode = rb->drs_mode;
	rflags = rb->drs_rflags;
	noentry = dq_resolve_names_no_entry(rb);
	DQ_UNLOCK(q);
	if (dq_resolve_trailer(dd->dd_bytes, dd->dd_len, &body, &dfl,
	    &limits) != 0)
		return (EINVAL);
	if (body < sizeof(struct dq_resolve_reply) + sizeof(*rm))
		return (EINVAL);
	rm = (struct dq_resolve_mint *)(dd->dd_bytes +
	    sizeof(struct dq_resolve_reply));
	extra = body - sizeof(struct dq_resolve_reply) - sizeof(*rm);
	/*
	 * FILE (iii-a), DIR and SYMLINK (iii-b, D168).  A SYMLINK carries its
	 * target after the mint, its size the target's length, and answers
	 * only a lookup that does not follow a final symlink (O_NOFOLLOW,
	 * lchmod, ...): a following lookup would have gone through it.
	 */
	rt = NULL;
	switch (rm->drm_kind) {
	case DQ_KIND_FILE:
	case DQ_KIND_DIR:
		if (extra != 0)
			return (EINVAL);
		break;
	case DQ_KIND_SYMLINK:
		rt = (const struct dq_resolve_target *)(rm + 1);
		if (dq_resolve_target_validate(rt, extra, true) != 0)
			return (dq_resolve_mint_reason(rm, DQ_REASON_TARGET,
			    EINVAL));
		if ((rflags & DQ_RF_NOFOLLOW) == 0)
			return (dq_resolve_mint_reason(rm, DQ_REASON_KIND,
			    EINVAL));
		break;
	default:
		return (dq_resolve_mint_reason(rm, DQ_REASON_KIND, EINVAL));
	}
	error = dq_ident_validate(rm->drm_kind, &rm->drm_ident, &reason);
	/* An existing name has a link (rev 8 2.4). */
	if (error == 0 && rm->drm_ident.di_nlink == 0 && !noentry) {
		reason = DQ_REASON_NLINK;
		error = EINVAL;
	}
	if (error != 0) {
		DQ_LOCK(q);
		dq_queue_abi_refuse(q, DQ_OP_RESOLVE, reason);
		DQ_UNLOCK(q);
	}
	if (error == 0)
		error = dq_policy_validate_kind(rm->drm_kind, &rm->drm_policy,
		    &reason);
	if (error == 0)
		error = dq_ident_policy_check(&rm->drm_ident, &rm->drm_policy,
		    &reason);
	if (error == 0 && rt != NULL && rm->drm_ident.di_size != rt->drt_len) {
		reason = DQ_REASON_TARGET;
		error = EINVAL;
	}
	if (error != 0)
		return (dq_resolve_mint_reason(rm, reason, error));
	if ((rm->drm_flags & ~(DQ_MINT_F_WRITE | DQ_MINT_F_CREATED)) != 0 ||
	    ((rm->drm_flags & DQ_MINT_F_WRITE) != 0 &&
	    rm->drm_policy.dp_write != DQ_EVENT))
		return (dq_resolve_mint_reason(rm, DQ_REASON_FLAGS, EINVAL));
	/* DQ_MINT_F_CREATED only for an open that could create (D166). */
	if ((rm->drm_flags & DQ_MINT_F_CREATED) != 0 &&
	    (rop != DQ_ROP_OPEN || (mode & O_CREAT) == 0))
		return (dq_resolve_mint_reason(rm, DQ_REASON_FLAGS, EINVAL));
	/*
	 * O_CREAT | O_EXCL succeeds only by creating (rev 8 2.4): an existing
	 * name is EEXIST, which the controller answers as an errno.
	 */
	if (rop == DQ_ROP_OPEN && (mode & (O_CREAT | O_EXCL)) ==
	    (O_CREAT | O_EXCL) && (rm->drm_flags & DQ_MINT_F_CREATED) == 0)
		return (dq_resolve_mint_reason(rm, DQ_REASON_FLAGS, EINVAL));
	/* A truncate's FD is written through: it must be writable. */
	if (rop == DQ_ROP_TRUNCATE && (rm->drm_flags & DQ_MINT_F_WRITE) == 0)
		return (dq_resolve_mint_reason(rm, DQ_REASON_FLAGS, EINVAL));

	error = dq_object_create(q, rm->drm_kind, &rm->drm_ident,
	    &rm->drm_policy, &o);
	if (error != 0)
		return (dq_resolve_mint_reason(rm, DQ_REASON_NONE, ENOMEM));
	if (rt != NULL) {
		/* Fixed before the object is visible (dq_file_target). */
		o->o_target = malloc(rt->drt_len + 1, M_DQ, M_WAITOK);
		memcpy(o->o_target, rt->drt_target, rt->drt_len + 1);
		o->o_targetlen = rt->drt_len;
	}
	oid = o->o_id;
	error = copyout(&oid, rm->drm_objectp, sizeof(oid));
	if (error == 0)
		error = dq_resolve_mint_reason(rm, DQ_REASON_NONE, 0);
	if (error != 0) {
		dq_object_destroy_unlinked(o);
		return (EFAULT);
	}
	*objectpp = rm->drm_objectp;
	rm->drm_objectp = NULL;		/* observers see no pointers */
	rm->drm_reasonp = NULL;
	*robjp = o;
	return (0);
}

/* The request a SWAP answers, for fdswap_take's admit. */
struct dq_swap_req {
	int		 mode;		/* drs_mode: the open's flags */
	uint32_t	 rflags;	/* drs_rflags: the lookup's DQ_RF_* */
};

/* fdswap_take's admit: the open layer's rule against the request. */
static int
dq_resolve_swap_admit(struct file *fp, const cap_rights_t *rights, void *arg)
{
	const struct dq_swap_req *sr = arg;

	return (open_swap_admit(fp, sr->mode, sr->rflags, rights));
}

/*
 * A SWAP answer, before the queue lock: peek that the event is a
 * delivered RESOLVE that accepts SWAP and copy the request's open flags
 * (the kernel's copy, drs_mode); check the payload; then take the file
 * out of the replying process's table (fdswap_take: the transfer policy,
 * the sole-reference rule, and open_swap_admit against the request, all
 * under the table lock and before anything is consumed).  No dq lock is
 * held across the table lock: the order is table, then q_mtx.
 *
 * A refusal is the controller's errno (dq.h), consumes nothing and
 * leaves the event in flight; dq:::swap-refused carries it.  Any other
 * reply (not a RESOLVE that accepts SWAP, or an event that is gone) is
 * left to dq_reply_validate and the ESRCH path, with *sw empty.  On
 * success *sw holds the reference; dq_resolve_reply_commit_locked moves
 * it to the event, or dq_resolve_reply_abort releases it.  drw_fd is
 * cleared in dd, which observers copy: a descriptor number of the
 * controller means nothing to them.
 */
static int
dq_resolve_swap_prepare(struct dq_queue *q, uint64_t id, struct dq_data *dd,
    struct thread *td, struct fdswap *sw)
{
	struct dq_resolve_swap *rw;
	const struct dq_resolve_body *rb;
	struct dq_event_k key, *ev;
	struct dq_swap_req sr;
	struct dq_fd_limits dfl;
	size_t body;
	int error, fd, flags, mode;
	bool limits, plain;

	bzero(sw, sizeof(*sw));
	key.ev_hdr.de_id = id;
	DQ_LOCK(q);
	ev = RB_FIND(dq_inflight_tree, &q->q_inflight, &key);
	if (ev == NULL || ev->ev_hdr.de_op != DQ_OP_RESOLVE ||
	    (dq_resolve_ev_body(ev)->drs_accept &
	    DQ_RACCEPT(DQ_RESOLVE_SWAP)) == 0) {
		DQ_UNLOCK(q);
		return (0);
	}
	rb = dq_resolve_ev_body(ev);
	KASSERT(rb->drs_op == DQ_ROP_OPEN, ("dq: SWAP offered for op %u",
	    rb->drs_op));
	mode = (int)rb->drs_mode;
	sr.mode = mode;
	sr.rflags = rb->drs_rflags;
	DQ_UNLOCK(q);
	/*
	 * Everything dq_resolve_reply_validate refuses, before the take: an
	 * answer block's form and its fit to the open as well.
	 */
	if (dq_resolve_trailer(dd->dd_bytes, dd->dd_len, &body, &dfl,
	    &limits) != 0 ||
	    body != sizeof(struct dq_resolve_reply) + sizeof(*rw) ||
	    (limits && dq_resolve_limits_admit(DQ_ROP_OPEN, (uint32_t)mode,
	    sr.rflags, DQ_RESOLVE_SWAP, &dfl) != 0)) {
		error = EINVAL;
		goto refused;
	}
	rw = (struct dq_resolve_swap *)(dd->dd_bytes +
	    sizeof(struct dq_resolve_reply));
	if ((rw->drw_flags & ~DQ_SWAP_F_VALID) != 0 || rw->drw_spare[0] != 0 ||
	    rw->drw_spare[1] != 0 || rw->drw_spare[2] != 0 ||
	    ((rw->drw_flags & DQ_SWAP_F_CREATED) != 0 &&
	    (mode & O_CREAT) == 0)) {
		error = EINVAL;
		goto refused;
	}
#ifdef DQ_FAULT_INJECTION
	/* debug.dq.refuse_swap_reply: refused before the take (C6 pin). */
	if (dq_faultinj_swap_refuse()) {
		error = EFTYPE;
		goto refused;
	}
#endif
	/*
	 * The entry must stand for the program's own open (FDSWAP_PLAIN)
	 * and moves with the take (FDSWAP_CONSUME, Q6): from here the
	 * supervisor's descriptor is consumed if and only if the take ran,
	 * whatever then becomes of the event (dq_queue_reply: ECANCELED).
	 */
	flags = FDSWAP_PLAIN | FDSWAP_CONSUME;
	if ((rw->drw_flags & DQ_SWAP_F_NOXFER) != 0)
		flags |= FDSWAP_NOXFER;
	fd = rw->drw_fd;
	error = fdswap_take(td, fd, flags, dq_resolve_swap_admit, &sr, sw,
	    &plain);
	if (error != 0) {
		if (plain)
			SDT_PROBE3(dqres, , , subst__refuse, DQ_ROP_OPEN,
			    DQRES_R_SUBST_STATES, error);
		goto refused;
	}
	SDT_PROBE2(dqres, , , subst__consume, q, fd);
	rw->drw_fd = -1;
	return (0);
refused:
	SDT_PROBE3(dq, , , swap__refused, q, id, error);
	return (error);
}

/*
 * A RESOLVE reply's own work around dq_queue_reply (M11), in three steps:
 * before the queue lock, under it once the reply is valid, and the undoing
 * when the reply is refused or its event has gone.
 *
 * Before the lock: an FD answer's mint (dq_resolve_mint_prepare) and a
 * SWAP answer's take of the file (dq_resolve_swap_prepare: the table lock
 * orders before q_mtx).  Nothing for any other reply, an errno, or a reply
 * with a post-operation block, which a RESOLVE never has: that one is
 * refused under the lock before anything is minted or taken.  A refusal
 * here leaves the event in flight and *rc empty.
 */
int
dq_resolve_reply_pre(struct dq_queue *q, const struct dq_reply *r,
    struct dq_data *dd, size_t len, bool postop, struct thread *td,
    struct dq_resolve_rctx *rc)
{
	int error;

	bzero(rc, sizeof(*rc));
	if (r->dr_errno != 0 || postop || len < sizeof(struct dq_resolve_reply))
		return (0);
	switch (((const struct dq_resolve_reply *)dd->dd_bytes)->drr_kind) {
	case DQ_RESOLVE_FD:
		return (dq_resolve_mint_prepare(q, r->dr_id, dd, &rc->rc_robj,
		    &rc->rc_objectp));
	case DQ_RESOLVE_SWAP:
		error = dq_resolve_swap_prepare(q, r->dr_id, dd, td,
		    &rc->rc_swap);
#ifdef DQ_FAULT_INJECTION
		if (error == 0 && rc->rc_swap.fs_fp != NULL)
			dq_faultinj_swap_take_pause();
#endif
		return (error);
	default:
		return (0);
	}
}

/*
 * Under q_mtx, after dq_reply_validate accepted the reply to ev: link an
 * FD answer's object to the queue and the event, and move a SWAP answer's
 * file to the event.  An FD or SWAP answer of an event the peek before the
 * lock did not see (the prepare raced) is EINVAL; so is the link failing
 * (ENXIO, ENOSPC).  Nothing fails after a file has moved.
 */
int
dq_resolve_reply_commit_locked(struct dq_queue *q, struct dq_event_k *ev,
    int rerrno, const struct dq_data *dd, struct dq_resolve_rctx *rc)
{
	int error;

	DQ_LOCK_ASSERT(q);
	if (ev->ev_hdr.de_op != DQ_OP_RESOLVE || rerrno != 0) {
		KASSERT(rc->rc_robj == NULL && rc->rc_swap.fs_fp == NULL,
		    ("dq: RESOLVE answer for op %u errno %d",
		    ev->ev_hdr.de_op, rerrno));
		return (0);
	}
	switch (((const struct dq_resolve_reply *)dd->dd_bytes)->drr_kind) {
	case DQ_RESOLVE_FD:
		if (rc->rc_robj == NULL)
			return (EINVAL);
		/* The link step (as dq_queue_mint links). */
		error = dq_object_link_minted_locked(q, rc->rc_robj);
		if (error != 0)
			return (error);
		ev->ev_robj = rc->rc_robj;	/* the creation reference */
		rc->rc_robj = NULL;
		SDT_PROBE2(dq, , , mint, q, ev->ev_robj);
		return (0);
	case DQ_RESOLVE_SWAP:
		if (rc->rc_swap.fs_fp == NULL)
			return (EINVAL);
		ev->ev_rswap = rc->rc_swap;	/* the event owns the file */
		bzero(&rc->rc_swap, sizeof(rc->rc_swap));
		return (0);
	case DQ_RESOLVE_ATTR:
	case DQ_RESOLVE_LINK:
		/*
		 * A1: the newest statement of what its key is; a stale
		 * object under it leaves the identity index (an FD answer's
		 * object does the same when it is linked).  A REALP
		 * identity is no such statement: it serves only D165 (K2a).
		 */
		dq_ident_unkey_conflicts_locked(q,
		    &((const struct dq_resolve_attr *)((const struct
		    dq_resolve_reply *)dd->dd_bytes + 1))->dra_ident, NULL);
		return (0);
	default:
		return (0);
	}
}

/*
 * Undo what dq_resolve_reply_pre did, with no dq lock held: an FD answer's
 * object is destroyed unlinked, its id never used (D171), and *drm_objectp
 * gets a best-effort zero (undefined on error, dq(4)); a taken file is
 * released.  Returns ESRCH when no file had been taken and ECANCELED when a
 * SWAP answer's take ran.  For a reply whose event has gone (the requester
 * was interrupted or reached its deadline), that is the supervisor's
 * answer: its descriptor was closed by the take, and ECANCELED tells it
 * so, while ESRCH keeps meaning "nothing was taken".
 */
int
dq_resolve_reply_abort(struct dq_resolve_rctx *rc, struct thread *td)
{
	uint64_t zero;
	int error;

	if (rc->rc_robj != NULL) {
		dq_object_destroy_unlinked(rc->rc_robj);
		rc->rc_robj = NULL;
		zero = 0;
		if (rc->rc_objectp != NULL)
			(void)copyout(&zero, rc->rc_objectp, sizeof(zero));
	}
	error = rc->rc_swap.fs_fp != NULL ? ECANCELED : ESRCH;
	fdswap_release(&rc->rc_swap, td);
	return (error);
}

/* An ATTACH start descriptor of q, held (none for -1). */
int
dq_attach_start_get(struct thread *td, struct dq_queue *q, int fd,
    const cap_rights_t *rights, struct file **fpp)
{
	struct file *fp;
	int error;

	*fpp = NULL;
	if (fd == -1)
		return (0);
	error = fget(td, fd, rights, &fp);
	if (error != 0)
		return (error);
	error = dq_file_attach_start(fp, q);
	if (error != 0) {
		fdrop(fp, td);
		return (error);
	}
	*fpp = fp;
	return (0);
}

/*
 * DQ_IOC_ATTACH (D138, D148, D150).  The target comes from a process
 * descriptor, resolved as mac_capability_resolve_proc resolves one, and
 * is held while the core commits under its own locks.
 */
int
dq_queue_attach(struct dq_queue *q, const struct dq_attach_args *args,
    struct thread *td)
{
	struct dqres_binding *b;
	struct procdesc *pd;
	struct file *fp, *cwdfp, *rootfp;
	struct proc *p;
	int error;

	if (args->da_version != DQ_API_VERSION ||
	    (args->da_flags & ~DQ_ATTACH_F_NODIRS) != 0 || args->da_pad0 != 0)
		return (EINVAL);
	/*
	 * Served starts (D169): live served directories of this queue, held
	 * before any lock; -1 for none.
	 */
	cwdfp = rootfp = NULL;
	error = dq_attach_start_get(td, q, args->da_cwdfd, &cap_fchdir_rights,
	    &cwdfp);
	if (error == 0)
		error = dq_attach_start_get(td, q, args->da_rootfd,
		    &cap_fchroot_rights, &rootfp);
	/*
	 * With a root and no cwd the cwd is the root; a cwd must be the root
	 * or a served directory under it (D184).  A root whose reference
	 * count cannot take the cwd's too is EIO, as inheritance makes it a
	 * dead start (DR_CWD_DEAD) rather than a busy one.
	 */
	if (error == 0 && rootfp != NULL && cwdfp == NULL) {
		if (fhold(rootfp))
			cwdfp = rootfp;
		else
			error = EIO;
	} else if (error == 0 && rootfp != NULL && cwdfp != rootfp)
		error = dq_file_attach_under(cwdfp, rootfp);
	if (error != 0)
		goto drop_starts;
	error = fget(td, args->da_procfd, &cap_no_rights, &fp);
	if (error != 0)
		goto drop_starts;
	if (fp->f_type != DTYPE_PROCDESC) {
		fdrop(fp, td);
		error = EINVAL;
		goto drop_starts;
	}
	pd = fp->f_data;
	sx_slock(&proctree_lock);
	p = pd->pd_proc;
	if (p == NULL) {
		sx_sunlock(&proctree_lock);
		fdrop(fp, td);
		error = ESRCH;
		goto drop_starts;
	}
	PROC_LOCK(p);
	/* An exiting target cannot be held (or attached): ESRCH, as unreaped. */
	if ((p->p_flag & P_WEXIT) != 0) {
		PROC_UNLOCK(p);
		sx_sunlock(&proctree_lock);
		fdrop(fp, td);
		error = ESRCH;
		goto drop_starts;
	}
	_PHOLD(p);
	PROC_UNLOCK(p);
	sx_sunlock(&proctree_lock);

	DQ_LOCK(q);
	error = (q->q_flags & DQ_Q_CLOSING) != 0 ? ENXIO : 0;
	DQ_UNLOCK(q);
	if (error == 0) {
		b = dq_binding_get(q);
		error = dqres_attach(td, p, b, q->q_file, &cwdfp, &rootfp,
		    args->da_flags);
		dq_binding_rele(b);
	}
	if (error == 0) {
		DQ_LOCK(q);
		q->q_stats.ds2_attached++;
		DQ_UNLOCK(q);
		SDT_PROBE2(dq, , , attach, q, p->p_pid);
	}
	PRELE(p);
	fdrop(fp, td);
drop_starts:
	if (cwdfp != NULL)
		fdrop(cwdfp, td);
	if (rootfp != NULL)
		fdrop(rootfp, td);
	return (error);
}

/*
 * The exec guard's ATTACH, at the exec's commit (dq_exec.c): td's own
 * process to q's binding, with the starts the guard's answer named (held,
 * consumed on success).
 */
int
dq_queue_exec_attach(struct dq_queue *q, struct thread *td,
    struct file **cwdfpp, struct file **rootfpp, uint32_t flags)
{
	struct dqres_binding *b;
	int error;

	b = dq_binding_get(q);
	error = dqres_exec_attach(td, b, q->q_file, cwdfpp, rootfpp, flags);
	dq_binding_rele(b);
	if (error == 0) {
		DQ_LOCK(q);
		q->q_stats.ds2_attached++;
		DQ_UNLOCK(q);
		SDT_PROBE2(dq, , , attach, q, td->td_proc->p_pid);
	}
	return (error);
}

/*
 * DQ_IOC_JAIL_BIND (dq(4) "Served jails"; dq-jail-scope-and-capmode.md
 * 3.13): B1 and B3 here, B2 first, the rest in the kernel core
 * (dqres_jail_bind).  The served root is held before any lock and passed
 * on; the core consumes it on success.
 */
int
dq_queue_jail_bind(struct dq_queue *q, struct dq_jail_bind *args,
    struct thread *td)
{
	struct dqres_binding *b;
	struct file *rootfp;
	uint64_t serial;
	int error, jid;

	/* B1 */
	if (args->djb_version != DQ_API_VERSION ||
	    (args->djb_flags & ~DQ_JAIL_F_VALID) != 0 ||
	    args->djb_pad0 != 0 || args->djb_serial != 0)
		return (EINVAL);
	/* B2: an attached caller would bind past its own supervisor. */
	if (dqres_proc_attached(td->td_proc))
		return (EPERM);
	/* B3 */
	error = dq_attach_start_get(td, q, args->djb_rootfd,
	    &cap_fchroot_rights, &rootfp);
	if (error != 0)
		return (error);
	b = dq_binding_get(q);
	error = dqres_jail_bind(td, b, &rootfp, args->djb_flags,
	    args->djb_jailfd, &jid, &serial);
	dq_binding_rele(b);
	if (rootfp != NULL)
		fdrop(rootfp, td);
	if (error == 0) {
		args->djb_jid = jid;
		args->djb_serial = serial;
	}
	return (error);
}
