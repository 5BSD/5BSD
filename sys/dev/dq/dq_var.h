/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * DescriptorQueue: kernel-private structures.
 *
 * Lock order, outermost first:
 *   FILEDESC_SLOCK (the EDEADLK scan) -> foffset -> rangelock -> q_rdsx ->
 *   dq_mtx -> q_mtx -> o_mtx.
 * q_st_lock (the standing rules, dq_standing.c) is a leaf apart from all
 * of them: taken with no lock held, nothing taken under it.
 * The EDEADLK scan (dq_caller_holds_queue) runs at the top of every fileop
 * that serializes before posting, before foffset_lock_uio or any
 * rangelock, and again inside dq_event_post_wait: a controller touching
 * its own served descriptor must get EDEADLK, never sleep uninterruptibly
 * in rangelock_*lock behind a requester whose event only it can answer.
 * foffset and the rangelock are not witness locks; the scan is taken with
 * no dq mutex held.  q_file is compared by address while the queue is not
 * CLOSING.  CLOSING is set by the die (dq_queue_die): at the owner's exit,
 * exec or leaving of a shared table, while the file may still be held, or
 * from the cdevpriv destructor after the file's count hit zero; in that
 * last case a reused address can give one false EDEADLK in the window
 * (accepted).
 * q_owner is written with dq_mtx and q_mtx both held and read with either;
 * it is cleared in the q_mtx section that sets DQ_Q_DEAD, so an owned queue
 * is never dead.  The flags obey DIED => CLOSING => DEAD; a queue leaves
 * dq_queues, and is freed, only once DIED.
 * Nothing sleeps under q_mtx or o_mtx except the waits that release q_mtx
 * (the ev_cv waits and the msleeps on o_inflight, q_requesters and
 * q_pending) and one that releases o_mtx: dq_close's wait for o_notify
 * (below).  copyin, copyout, uiomove and M_WAITOK allocations happen
 * with neither held; observer records are M_NOWAIT and a failure is a
 * counted drop.  Knote filters run under the knlist's mutex (o_mtx for an
 * object, q_mtx for a queue or an observer) and never take the other.
 * The identity index (q_idhash) is under q_mtx; the sibling walks
 * (dq_object_knote_siblings, dq_object_mark_locked) take q_mtx then each
 * sibling's o_mtx in turn, never two o_mtx at once.  Reply data (struct dq_data) and WRITE events
 * are refcounted and shared between the waiter and the observer records
 * that hold them; the last release happens with no dq lock held.
 *
 * Pages (stage 1b-ii).  The VM object write lock of an object's pager
 * object (o_object) comes before q_mtx and o_mtx: vm_pageout_flush enters
 * dq_pager_putpages with it held, and the async post takes q_mtx (and
 * o_mtx inside it) under it.  So the VM object lock is never taken with
 * q_mtx or o_mtx held: an async completion (controller reply, deadline,
 * revoke, close) unlinks its event under q_mtx, hands it to dq_taskq, and
 * the task takes the VM object lock with no dq lock held.  The reply ioctl
 * never takes a VM object lock.  o_closing is written with the VM object
 * write lock and o_mtx both held (read under either).  The pager's
 * writecount callbacks take o_mtx under a vm_map lock (the fork copy and
 * vm_map_insert's replace run with the maps locked), so vm_map lock ->
 * o_mtx; dq never takes a map lock.  Waits for dq's own completions
 * (o_async_cv on o_mtx) are the only sleeps revoke and queue close add;
 * controller-side users of the pager hold real VM references, which
 * nothing waits for (C9).  The task never waits for anything but the VM
 * object lock and page busy, so
 * nothing in fo_close, pgo_dealloc, the page daemon or
 * vm_object_terminate waits for the controller (I11).  fo_close also
 * waits for o_notify: a reply ioctl that is telling the MAC policies about
 * the object's file (mac_file_notify_reply) does so without a reference
 * on the file, which would make the reply ioctl, not the program's close,
 * the last close whenever the program closed first, and the release of
 * its flock and OFD locks late.  It counts itself in o_notify instead,
 * while o_fp is set, and dq_close clears o_fp and waits for the count
 * before anything else.  That wait is for kernel code in the hook, not
 * for anything the controller does: it ends without the controller's
 * help.  The per-queue
 * callout runs with q_mtx held (callout_init_mtx) and only hands expired
 * events to the task.  The task queue's own mutex ("dq_taskq") is a leaf:
 * taskqueue_enqueue runs under q_mtx (reply, deadline, revoke, close),
 * under o_mtx (the destroy kicks) and under the VM object lock
 * (pgo_dealloc), and nothing dq owns is taken with it held (tasks run
 * without it; the deferred close's timeout callout only re-enqueues).
 * So: dq_mtx -> q_mtx -> o_mtx, VM object -> q_mtx, VM object -> o_mtx,
 * vm_map -> o_mtx, and q_mtx, o_mtx or VM object -> dq_taskq's mutex,
 * with no cycle.
 *
 * What a dq_taskq task may sleep on (two threads serve every queue's
 * completions, so a task never waits for dq_taskq work, for the controller
 * or for memory).  The completion (dq_async_complete) takes the VM object
 * write lock (its holders never wait while holding it: putpages posts
 * without waiting, msync, a shrink and vm_page_busy_sleep drop it before
 * they sleep) and q_mtx/o_mtx; its INTERRUPT is M_NOWAIT and counted in
 * ds2_task_drops when it fails.  The deferred close (dq_object_destroy_task)
 * returns instead of waiting for an event and is kicked by it; its CLOSE
 * and RELEASE records are allocated by dq_close, never on the task; it
 * sleeps only on a busy page that no dq write-back holds (every dq
 * write-back is counted in o_async from before it unlocks its pages).  The
 * sleeps that remain are bounded and wait on nothing dq queues:
 * vm_object_deallocate's terminate waits for paging in progress when a
 * pass drops the last VM reference, and by then no write-back is counted
 * or can start (dq_async.c, I11), so only a momentary pip can remain;
 * knlist_clear (in the retire and the final queue release, also reached
 * from the pgo_dealloc release task) sleeps while a kevent scan has one of
 * the object's knotes in flux, which ends without dq; seldrain only wakes.
 */

#ifndef _DEV_DQ_DQ_VAR_H_
#define	_DEV_DQ_DQ_VAR_H_

#include <sys/param.h>
#include <sys/_rmlock.h>
#include <sys/_task.h>
#include <sys/callout.h>
#include <sys/counter.h>
#include <sys/condvar.h>
#include <sys/counter.h>
#include <sys/file.h>
#include <sys/lock.h>
#include <sys/mutex.h>
#include <sys/queue.h>
#include <sys/rangelock.h>
#include <sys/sdt.h>
#include <sys/selinfo.h>
#include <sys/sx.h>
#include <sys/tree.h>
#include <sys/fdswap.h>

#include <dev/dq/dq.h>
#include <dev/dq/dq_errsets.h>

MALLOC_DECLARE(M_DQ);

SDT_PROVIDER_DECLARE(dq);
SDT_PROBE_DECLARE(dq, , , queue__open);
SDT_PROBE_DECLARE(dq, , , queue__close);
SDT_PROBE_DECLARE(dq, , , mint);
SDT_PROBE_DECLARE(dq, , , revoke);
SDT_PROBE_DECLARE(dq, , , swap__refused);
SDT_PROBE_DECLARE(dq, , , object__close);
SDT_PROBE_DECLARE(dq, , , event__post);
SDT_PROBE_DECLARE(dq, , , event__deliver);
SDT_PROBE_DECLARE(dq, , , event__reply);
SDT_PROBE_DECLARE(dq, , , event__drop);
SDT_PROBE_DECLARE(dq, , , event__interrupt);
SDT_PROBE_DECLARE(dq, , , event__deadline);
SDT_PROBE_DECLARE(dq, , , reply__late);
SDT_PROBE_DECLARE(dq, , , attach);
SDT_PROBE_DECLARE(dq, , , resolve__post);
SDT_PROBE_DECLARE(dq, , , resolve__reply);
SDT_PROBE_DECLARE(dq, , , resolve__failclosed);
SDT_PROBE_DECLARE(dq, , , resolve__unmarked);
SDT_PROBE_DECLARE(dq, , , resolve__locked);
SDT_PROBE_DECLARE(dq, , , resolve__served);
SDT_PROBE_DECLARE(dq, , , resolve__retire);
SDT_PROBE_DECLARE(dq, , , resolve__real);
SDT_PROBE_DECLARE(dq, , , resolve__symlink);
SDT_PROBE_DECLARE(dq, , , fop__local);
SDT_PROBE_DECLARE(dq, , , room__sleep__start);
SDT_PROBE_DECLARE(dq, , , room__sleep__done);
SDT_PROBE_DECLARE(dq, , , quota__wait);
SDT_PROBE_DECLARE(dq, , , wait__full);
SDT_PROBE_DECLARE(dq, , , wait__abandon);
SDT_PROBE_DECLARE(dq, , , wait__allproc);
SDT_PROBE_DECLARE(dq, , , postop__attr);
/*
 * C10: dq:::ident-apply-start(object, number) at the entry of an answer's
 * apply, no lock held; dq:::ident-apply(object, number, applied, nsiblings)
 * for each object it reached (applied: 1, the size; 2, an attribute; 0,
 * all skipped as older); dq:::knote-identity(object, hint, nsiblings) for
 * each sibling it raised notes on.
 */
SDT_PROBE_DECLARE(dq, , , ident__apply__start);
SDT_PROBE_DECLARE(dq, , , ident__apply);
SDT_PROBE_DECLARE(dq, , , knote__identity);
/*
 * dq:::abi-violation(q, op, kind, value): an answer a FreeBSD kernel could
 * not give (unix-illusion rev 8 2.2, 2.4).  ERRNO: an errno outside the
 * event's set, the requester got EIO (value: the errno); IDENT, LOCK:
 * the reply (or SETIDENT or MINT, op 0) was refused EINVAL and an event stays in
 * flight (value: the DQ_REASON_*).
 */
#define	DQ_ABI_ERRNO		1
#define	DQ_ABI_IDENT		2
#define	DQ_ABI_LOCK		3
SDT_PROBE_DECLARE(dq, , , abi__violation);
/*
 * dq:::ident-unkey(q, o, ino): an answer presented o's (dev, ino, gen) with
 * another type or file system id, so o (stale) left the identity index.
 */
SDT_PROBE_DECLARE(dq, , , ident__unkey);
/* dq:::implied-setattr(q, o, errno): D195's set-id clearing failed. */
SDT_PROBE_DECLARE(dq, , , implied__setattr);

/* dq:::quota-wait's quota (args: queue, event, DQ_QUOTA_*, errno). */
#define	DQ_QUOTA_OBJECT		1	/* kern.dq.max_inflight_per_object */
#define	DQ_QUOTA_REQUESTER	2	/* kern.dq.max_inflight_per_requester */

/*
 * dq:::fop-local's operation: a fileop the kernel answered from the
 * identity or the descriptor, with no event (args: file, DQ_FOP_*, errno).
 */
#define	DQ_FOP_IOCTL		1
#define	DQ_FOP_FCNTL		2
#define	DQ_FOP_FADVISE		3
#define	DQ_FOP_SEEK		4
#define	DQ_FOP_PATHCONF		5
#define	DQ_FOP_STATFS		6
SDT_PROBE_DECLARE(dq, , , standing__match);
SDT_PROBE_DECLARE(dq, , , standing__miss);
SDT_PROBE_DECLARE(dq, , , standing__change);

/* Tunables (dq_dev.c), kern.dq.* */
extern u_int dq_max_io;
extern u_int dq_queue_depth;
extern u_int dq_max_inflight_per_object;
extern u_int dq_max_inflight_per_requester;
extern u_int dq_max_objects;
extern int dq_default_deadline_ms;
extern u_int dq_max_inflight_bytes;
extern int dq_kernel_deadline_ms;	/* class 2/3 and lock-holding waits */

/* The page deadline when neither the policy nor the default sets one. */
#define	DQ_PAGE_DEADLINE_MS	30000

struct taskqueue;
extern struct taskqueue *dq_taskq;	/* async completions (dq_dev.c) */
extern int dq_pager_type;		/* the dq pager's objtype, or -1 */

struct dq_queue;
struct dq_object;
struct dq_observer;
struct dq_event_k;
struct dq_async;
struct vm_object;
struct vm_page;
struct pwd;
struct pwddesc;
int	dq_event_cmp(const struct dq_event_k *, const struct dq_event_k *);
int	dq_object_cmp(const struct dq_object *, const struct dq_object *);

/*
 * Reply data (D101): one refcounted buffer shared by the waiter and every
 * data observer's record, so a reply is copied in once and never copied
 * again under a lock.  dd_len is the controller's length; the allocation
 * is dd_len bytes rounded up to 8, zero padded, so a record copy can take
 * the padding from it.
 */
struct dq_data {
	u_int			 dd_refs;
	size_t			 dd_len;
	size_t			 dd_plen;	/* the reply without its post-op
						   block: what the operation
						   reads (dd_len without one) */
	bool			 dd_postop;	/* DQ_REPLY_F_POSTOP: a struct
						   dq_postop_attr ends dd_bytes */
	char			 dd_bytes[];
};

/*
 * A posted event.  ev_hdr and the body are one allocation; ev_size is the
 * record length (header + body) the controller reads.
 */
enum dq_event_state {
	DQ_EV_PENDING = 1,	/* posted, not yet read by the controller */
	DQ_EV_DELIVERED,	/* read, awaiting the reply */
	DQ_EV_REPLIED,		/* reply attached */
	DQ_EV_INTERRUPTED,	/* waiter gave up after delivery */
	DQ_EV_FAILED,		/* revoke, close, deadline or drop */
};

/*
 * A numbered answer whose waiter has not yet applied it (C10's size rule):
 * on the stack of the thread that posted the event, linked on its queue's
 * q_agenq (under q_mtx, in number order) from the moment the reply is
 * accepted and numbered until the waiter has applied it (dq_agen_done) or
 * gave the reply up.  The oldest number on the list is the queue's
 * low-water mark: a size proof older than it protects no reply still to be
 * applied, and is dropped.
 */
struct dq_agenrec {
	TAILQ_ENTRY(dq_agenrec)	 ar_link;	/* q_agenq */
	uint64_t		 ar_gen;	/* the reply's number */
	bool			 ar_linked;
};

/* A size a write's or an allocation's reply proved (o_proofs). */
struct dq_sizeproof {
	TAILQ_ENTRY(dq_sizeproof) sp_link;
	uint64_t		 sp_gen;	/* the reply's generation */
	uint64_t		 sp_end;	/* the end it proved */
};

struct dq_mutwait;
struct dq_exec_hold;

struct dq_event_k {
	TAILQ_ENTRY(dq_event_k)	 ev_link;	/* q_pending */
	RB_ENTRY(dq_event_k)	 ev_tree;	/* q_inflight */
	u_int			 ev_refs;
	enum dq_event_state	 ev_state;
	bool			 ev_waited;	/* a poster waits for a reply */
	bool			 ev_force;	/* enqueued over the depth (a
						   served jail's bind CHILDs) */
	bool			 ev_linked;	/* on q_pending or in q_inflight */
	bool			 ev_copying;	/* q_mtx: dq_queue_read is copying
						   it out, still PENDING
						   (R2-2b) */
	bool			 ev_abandoned;	/* q_mtx: given up by its waiter
						   under copy: dq_queue_read
						   settles it (R2-2b) */
	bool			 ev_settle_interrupt; /* q_mtx: settled read;
						   the reader posts its
						   INTERRUPT */
	struct cv		 ev_cv;
	int			 ev_errno;	/* reply errno or failure */
	struct dq_data		*ev_reply;	/* reply data; the waiter takes
						   the reference */
	bool			 ev_lock;	/* a LOCK: counted in o_locks */
	struct dq_async		*ev_async;	/* READ_ASYNC/WRITE_ASYNC */
	bool			 ev_mutates;	/* the controller changes state
						   applying it (dq_op_mutates):
						   once delivered, not given up
						   at a user-boundary
						   single-threading */
	bool			 ev_inplace;	/* its waiter holds no lock: a
						   stop_all_proc() stops it where
						   it waits (R2-3, D-R1) */
	struct dq_mutwait	*ev_mutwait;	/* q_mtx: its waiter's wait for
						   the answer while the process
						   single-threads */
	bool			 ev_pagein;	/* a pager READ (DQ_POST_FAULT):
						   a shrink may fail it */
	sbintime_t		 ev_deadline;	/* 0 = none */
	uint64_t		 ev_agen;	/* the reply's number (q_agen),
						   q_mtx */
	struct dq_agenrec	*ev_agenrec;	/* q_mtx: the waiter's record,
						   linked on q_agenq when the
						   reply is numbered */
	struct dq_object	*ev_object;	/* held; NULL for queue-level */
	struct dq_object	*ev_robj;	/* RESOLVE FD (1c-iii): the object
						   minted at the reply, linked,
						   holding its creation reference;
						   the waiter takes it, else
						   dq_event_rele retires it */
	struct fdswap		 ev_rswap;	/* RESOLVE SWAP: the file taken
						   from the controller at the
						   reply; the waiter takes it,
						   else dq_event_rele releases
						   it */
	uint64_t		 ev_requester;	/* per-requester quota key */
	struct dq_exec_hold	*ev_xhold;	/* EXEC_DECIDE (dq_exec.c): the
						   held exec, a reference */
	struct prison		*ev_caller_pr;	/* held: the caller's jail, which
						   names dc_jid relative to the
						   queue owner's at the enqueue;
						   NULL for the host (id 0) */
	struct prison		*ev_owner_pr;	/* held: a supervised
						   EXEC_DECIDE's owner jail, the
						   one its body's jail name and
						   dxe_jid were named against;
						   the enqueue names dc_jid
						   against it too.  NULL: the
						   queue's q_owner_pr then */
	size_t			 ev_size;
	struct dq_event		 ev_hdr;	/* body follows */
};

RB_HEAD(dq_inflight_tree, dq_event_k);
RB_PROTOTYPE(dq_inflight_tree, dq_event_k, ev_tree, dq_event_cmp);

/* Per-requester in-flight accounting (D60), keyed by image id or pid. */
struct dq_requester {
	LIST_ENTRY(dq_requester) rq_link;
	uint64_t		 rq_key;
	u_int			 rq_inflight;
};
#define	DQ_REQUESTER_HASH	64

/*
 * An observer record: a copy of an event or a reply, maybe without data.
 * The header and the fixed body are inline; a data observer's WRITE record
 * holds the event instead of copying its data (or_ev: the body is read
 * from the event's own allocation, which never changes after the post) and
 * its REPLY record holds the reply buffer (or_data) as a second piece.
 * or_size is the whole record as the observer reads it.
 */
struct dq_obs_rec {
	TAILQ_ENTRY(dq_obs_rec)	 or_link;
	size_t			 or_size;
	size_t			 or_inline;	/* body bytes after or_hdr */
	struct dq_event_k	*or_ev;		/* held; body from the event */
	struct dq_data		*or_data;	/* held; second piece */
	struct dq_event		 or_hdr;	/* inline body follows */
};

struct dq_observer {
	LIST_ENTRY(dq_observer)	 ob_link;	/* q_observers */
	struct dq_queue		*ob_queue;	/* holds a q_refs */
	struct sx		 ob_rdsx;	/* one reader at a time */
	u_int			 ob_flags;	/* DQ_OBS_F_* */
	u_int			 ob_count;
	u_int			 ob_depth;
	bool			 ob_closed;	/* unlinked from the queue */
	uint64_t		 ob_seq;
	uint64_t		 ob_drops;
	TAILQ_HEAD(, dq_obs_rec) ob_pending;
	struct selinfo		 ob_sel;	/* knlist on q_mtx */
};

/*
 * An asynchronous page operation (B1-B3): a READ_ASYNC filling sendfile's
 * busy pages or a WRITE_ASYNC carrying share-busied dirty pages.  It owns
 * the event's allocation reference.  While da_posted it is on q_async
 * (under q_mtx) and its event is pending or delivered; a reply, the
 * deadline, a revoke or a close unlinks both and enqueues da_task, which
 * finishes the pages (dq_async_complete) and frees it.
 */
struct dq_async {
	TAILQ_ENTRY(dq_async)	 da_link;	/* q_async while posted */
	struct task		 da_task;
	struct dq_event_k	*da_ev;
	struct vm_object	*da_obj;
	sbintime_t		 da_deadline;
	size_t			 da_len;	/* bytes charged to q_async_bytes */
	bool			 da_write;
	bool			 da_posted;	/* on q_async */
	bool			 da_listref;	/* the task drops the list ref */
	bool			 da_interrupt;	/* failed after delivery */
	bool			 da_shrink;	/* failed by a shrink, which
						   waits for it (o_shrinkwait) */
	off_t			 da_offset;
	uint64_t		 da_invalgen;	/* o_invalgen at the post */
	void			(*da_iodone)(void *, struct vm_page **, int,
				    int);
	void			*da_arg;
	int			 da_count;
	struct vm_page		*da_pages[];
};

enum dq_object_state {
	DQ_OBJ_LIVE = 1,
	DQ_OBJ_REVOKED,
};

struct dq_object {
	struct mtx		 o_mtx;
	struct dq_queue		*o_queue;	/* holds a q_refs */
	struct file		*o_fp;		/* weak; NULL once dq_close has
						   begun */
	u_int			 o_notify;	/* o_mtx: replies telling the
						   policies about o_fp; dq_close
						   waits for them */
	u_int			 o_refs;
	uint64_t		 o_id;
	u_int			 o_kind;
	u_int			 o_state;	/* enum dq_object_state; o_mtx.
						   LIVE to REVOKED once, by a
						   release store: the usable
						   test (dq_object_usable)
						   loads it with acquire and
						   no lock */
	u_int			 o_inflight;	/* posted, not yet answered;
						   LOCK events excepted (B6) */
	u_int			 o_locks;	/* LOCK events posted, unanswered */
	u_int			 o_locked;	/* DQ_LOCKED_*: a LOCK of this
						   kind was ever posted (D14) */
#define	DQ_LOCKED_POSIX		0x1
#define	DQ_LOCKED_FLOCK		0x2
#define	DQ_LOCKED_OFD		0x4
	bool			 o_retired;	/* removed from q_objects */
	char			*o_target;	/* DQ_KIND_SYMLINK: the target
						   (M_DQ, NUL-terminated), fixed
						   before the object is linked */
	size_t			 o_targetlen;	/* == o_ident.di_size */
	struct dq_ident_file	 o_ident;
	/*
	 * Answer numbers (C10, dq_object_gen_newer): every answer that sets
	 * the identity (a reply, SETIDENT, the mint) is numbered from its
	 * queue's q_agen in the order the controller gave it, so all the
	 * objects of one identity share one numbering; o_gen[] is the number
	 * each presented attribute was last set from (o_mtx).
	 */
#define	DQ_GEN_SIZE		0
#define	DQ_GEN_BLOCKS		1
#define	DQ_GEN_MTIME		2
#define	DQ_GEN_CTIME		3
#define	DQ_GEN_ATIME		4
#define	DQ_GEN_MODE		5
#define	DQ_GEN_UID		6
#define	DQ_GEN_GID		7
#define	DQ_GEN_FLAGS		8
#define	DQ_GEN_NLINK		9
#define	DQ_GEN_BIRTHTIME	10
#define	DQ_GEN_OTHER		11	/* gen, filerev, blksize, rdev, path,
					   statfs, pathconf: one group */
#define	DQ_GEN_INO		12	/* di_ino and the index key */
#define	DQ_GEN_N		13
	uint64_t		 o_gen[DQ_GEN_N];
	uint64_t		 o_clrgen;	/* o_mtx: the newest set-id
						   clearing applied (relative) */
	/*
	 * o_mtx: the sizes writes and allocations proved (dq_object_size_
	 * proven) that an older reply's size cannot go below: the proofs no
	 * other proof dominates, generation rising and end falling, none at
	 * or below o_gen[DQ_GEN_SIZE] (no reply that old is applied).
	 */
	TAILQ_HEAD(, dq_sizeproof) o_proofs;
	struct dq_policy	 o_policy;
	struct rangelock	 o_rl;
	struct selinfo		 o_sel;		/* EVFILT_* knotes, on o_mtx */
	RB_ENTRY(dq_object)	 o_tree;	/* q_objects */
	/*
	 * The identity index (N6): objects of one (di_dev, di_ino) share a
	 * q_idhash bucket, so sibling walks touch only that bucket.  The
	 * indexed key is kept here, under q_mtx, because o_ident changes
	 * under o_mtx alone for the fields that are not the key.
	 */
	LIST_ENTRY(dq_object)	 o_idlink;	/* q_idhash, under q_mtx */
	uint64_t		 o_hdev;	/* indexed di_dev, under q_mtx */
	uint64_t		 o_hino;	/* indexed di_ino, under q_mtx */
	uint64_t		 o_hgen;	/* indexed di_gen, under q_mtx: the
						   group is (dev, ino, gen) */
	bool			 o_hashed;	/* on q_idhash */
	bool			 o_unkeyed;	/* q_mtx: out of q_idhash while
						   live, until its next identity
						   (dq_ident_unkey_conflicts_
						   locked) */
	/*
	 * The identity group (C10).  o_hassib: another hashed object of this
	 * identity is on the queue; o_sibwatch: another one has an
	 * EVFILT_VNODE knote (o_vnknotes > 0), so a read raises NOTE_READ on
	 * the group.  Both are written with q_mtx and o_mtx held and read
	 * under either; recomputed for the identity's members at hash, at
	 * unhash and when a member's o_vnknotes crosses 0
	 * (dq_object_group_recompute_locked).  o_vnknotes: EVFILT_VNODE
	 * knotes on this object, o_mtx.
	 */
	bool			 o_hassib;
	bool			 o_sibwatch;
	u_int			 o_vnknotes;
	u_short			 o_rwhint;	/* the identity's write-life hint
						   (F_SET_RW_HINT), the same in
						   every member of its group;
						   q_mtx to write, atomic read
						   (R2-12) */
	/*
	 * Pages (D102, C9).  o_object is the pager object, created at mint
	 * with handle = o; it holds a reference on o, dropped from dq_taskq
	 * after pgo_dealloc (o_rele_task), and o holds the creation VM
	 * reference on it until the deferred close's first phase gives it up
	 * (o_vmowned).  o_object is cleared under o_mtx by pgo_dealloc, so a
	 * controller-side user (revoke, queue close, INVALIDATE, SETIDENT)
	 * takes a real VM reference under o_mtx while it is set
	 * (dq_object_vm_hold), never one of a terminating object.
	 */
	struct vm_object	*o_object;
	bool			 o_closing;	/* B2: no new page I/O; VM object
						   lock and o_mtx to write */
	bool			 o_vmowned;	/* o_mtx: o holds the creation VM
						   reference */
	bool			 o_again;	/* VM object lock: putpages said
						   AGAIN (msync retries) */
	u_int			 o_async;	/* o_mtx: async ops posted, not
						   completed */
	u_int			 o_awrites;	/* o_mtx: of which WRITE_ASYNC */
	uint64_t		 o_async_done;	/* o_mtx: completions */
	uint64_t		 o_async_errs;	/* o_mtx: failed write completions */
	/*
	 * o_mtx: the byte ranges of the last DQ_ERRRING failed write-backs,
	 * by o_async_errs at the failure, so a flush reports only failures
	 * inside its own range (N8 of the review).
	 */
#define	DQ_ERRRING		8
	struct dq_errrec {
		uint64_t	 er_gen;
		off_t		 er_start;
		off_t		 er_end;
	}			 o_errring[DQ_ERRRING];
	uint64_t		 o_dgen;	/* VM object lock: the newest write
						   number whose bytes are in the
						   pages (dq_pager_write_resident,
						   C10 review 1 M2) */
	uint64_t		 o_invalgen;	/* o_mtx: INVALIDATEs; a page-in
						   that saw it change re-reads */
	struct cv		 o_async_cv;	/* o_mtx: a completion */
	off_t			 o_vmsize;	/* the size object->size follows
						   and the pager serves (B10);
						   VM object lock and o_mtx to
						   write, either to read */
	u_int			 o_shrinkwait;	/* o_mtx: async ops a shrink
						   failed and waits for */
	bool			 o_closed;	/* last close: no new page-ins;
						   write-back continues (VM
						   object lock and o_mtx) */
	u_long			 o_writemappings; /* o_mtx: bytes mapped shared
						   and writable */
	/*
	 * The deferred close (C9; dq_async.c, "The deferred close").  Under
	 * o_mtx.  o_fdclosed: the last file reference is gone (dq_close).
	 * o_mapped: the first phase ended with VM references besides its
	 * own (CLOSE carried DQ_EVENT_F_MAPPED; RELEASE follows at the last
	 * VM reference).
	 * o_lateflush: the last shared writable mapping went after the
	 * close and no pass has looked at the count since.  o_asyncwait: a
	 * pass returned from its settle section on o_async != 0 and waits
	 * for the last write-back's kick.  o_flushref: a late pass exists
	 * and owns one VM reference and one hold on o.  o_closeev and
	 * o_releaseev: the CLOSE and RELEASE records, allocated at the close
	 * when the policy then subscribed to CLOSE (NULL otherwise: the only
	 * subscription the endings and the release task use).
	 */
	bool			 o_fdclosed;
	bool			 o_mapped;
	bool			 o_lateflush;
	bool			 o_asyncwait;
	bool			 o_flushref;
	struct task		 o_rele_task;	/* pgo_dealloc's release */
	struct task		 o_destroy;	/* the deferred close (dq_taskq),
						   initialised at mint */
	struct callout		 o_destroy_co;	/* its page deadline (o_mtx) */
	struct dq_event_k	*o_closeev;
	struct dq_event_k	*o_releaseev;
	sbintime_t		 o_destroy_deadline; /* o_mtx; 0: compute at
						   the next pass */
	/*
	 * o_mtx: the destroy task's state.  dq_taskq has two threads and
	 * runs a task queued while it runs on the other one, so the kicks
	 * (dq_object_destroy_kick_locked) never queue it while it runs:
	 * they mark it to run again when the pass ends.
	 */
	enum {
		DQ_DESTROY_NONE = 0,	/* not closed yet */
		DQ_DESTROY_IDLE,	/* waiting for an event */
		DQ_DESTROY_QUEUED,
		DQ_DESTROY_RUNNING,
		DQ_DESTROY_AGAIN,	/* running, kicked meanwhile */
		DQ_DESTROY_DONE,	/* the unmapped ending ran */
		DQ_DESTROY_DETACHED,	/* the mapped ending (or a late
					   pass) ran; a late-flush request
					   starts a late pass */
	}			 o_destroy_state;
	/*
	 * Room (q_mtx): an async post refused AGAIN records q_roomgen in o_roomgen; the next room
	 * event (dq_queue_room_locked) wakes msync's wait and enqueues a
	 * destroy task parked on q_roomq.
	 */
	uint64_t		 o_roomgen;
	bool			 o_noroom_mem;	/* q_mtx: that AGAIN was an
						   allocation failure */
	TAILQ_ENTRY(dq_object)	 o_roomlink;
	bool			 o_onroomq;
};
#define	DQ_IDHASH		64

RB_HEAD(dq_object_tree, dq_object);
RB_PROTOTYPE(dq_object_tree, dq_object, o_tree, dq_object_cmp);

struct dq_queue {
	struct mtx		 q_mtx;
	struct sx		 q_rdsx;	/* serializes read(2) */
	u_int			 q_refs;
	u_int			 q_flags;	/* q_mtx; bits are only ever
						   set, each by a release
						   store: lock-free readers
						   load it with acquire */
#define	DQ_Q_CLOSING		0x1	/* the controller is gone: fail */
#define	DQ_Q_DEAD		0x2	/* the die began: no owner, no entry */
#define	DQ_Q_DIED		0x4	/* the die's teardown is finished */
#define	DQ_Q_PINNED		0x8	/* opened on a pinned file */
	u_int			 q_qflags;	/* DQ_QF_* of the controller
						   (q_mtx; lock-free readers
						   load it with acquire) */
	char			 q_space;	/* wait channel: a slot (D205) */
	struct proc		*q_owner;	/* the opening process, compared
						   and never dereferenced; NULL
						   once DEAD */
	struct thread		*q_dier;	/* runs the die; q_mtx */
	uint64_t		 q_gid;		/* kernel-wide, never reused */
	struct file		*q_file;	/* the opener's file, identity only */
	struct ucred		*q_cred;	/* controller credential */
	struct pwddesc		*q_owner_pd;	/* the owner's pwddesc, held from
						   the open to the die; q_mtx */
	bool			 q_owner_jailed; /* atomic: the owner is in a
						   jail other than prison0 (its
						   jail_attach, dq_resolve.c);
						   the opener's at the open,
						   which PRIV_DRIVER keeps
						   prison0 */
	struct prison		*q_owner_pr;	/* held: the prison the owner
						   is in, moved by the same
						   jail_attach method (dq_mtx
						   and q_mtx; read under
						   q_mtx); an exec decision
						   names jails relative to it
						   (R-16) */
	pid_t			 q_pid;		/* controller pid at open */
	TAILQ_HEAD(, dq_event_k) q_pending;
	struct dq_inflight_tree	 q_inflight;
	u_int			 q_depth;
	u_int			 q_count;
	u_int			 q_highwater;
	uint64_t		 q_bytes;
	uint64_t		 q_next_id;
	uint64_t		 q_seq;
	struct dq_object_tree	 q_objects;
	LIST_HEAD(dq_object_idlist, dq_object) q_idhash[DQ_IDHASH]; /* by (dev, ino) */
	uint64_t		 q_next_object;	/* q_mtx; ids are taken before
						   the object is linked (1c-iii) */
	u_int			 q_nobjects;
	/*
	 * Answer numbers (C10): q_agen numbers every answer that sets an
	 * identity on this queue, in the order the controller gave it;
	 * q_agenq lists the numbered replies whose waiters have not applied
	 * them yet, oldest first (struct dq_agenrec).  Both under q_mtx.
	 */
	uint64_t		 q_agen;
	TAILQ_HEAD(, dq_agenrec) q_agenq;
	u_int			 q_nobservers;
	LIST_HEAD(, dq_observer) q_observers;
	LIST_HEAD(, dq_requester) q_requesters[DQ_REQUESTER_HASH];
	struct selinfo		 q_sel;		/* knlist on q_mtx */
	struct dq_stats2	 q_stats;	/* GET_STATS is a projection */
	LIST_ENTRY(dq_queue)	 q_all;		/* dq_queues, under dq_mtx */
	/* Async page operations (B1, B3), under q_mtx. */
	TAILQ_HEAD(, dq_async)	 q_async;	/* posted, oldest first */
	uint64_t		 q_roomgen;	/* room events (q_mtx) */
	TAILQ_HEAD(, dq_object)	 q_roomq;	/* destroy tasks waiting for
						   room (q_mtx) */
	uint64_t		 q_async_bytes;
	u_int			 q_nasync;
	struct callout		 q_callout;	/* earliest da_deadline; q_mtx */
	sbintime_t		 q_callout_at;	/* 0: not armed */
	struct dqres_binding	*q_binding;	/* attachments (1c), under q_mtx;
						   holds a q_refs */
	/* The exec guard (dq_exec.c). */
	uint64_t		 q_owner_token;	/* the opener's p_dqowner_token */
	struct dq_token_anchor	*q_anchor;	/* its tokens' anchor, made at
						   the first mint; q_mtx */
	/* Standing rules (dq_standing.c). */
	struct rmlock		 q_st_lock;	/* the rules; a leaf */
	struct dq_standing_k	*q_st_rule[DQ_STANDING_MAX]; /* sorted: root,
						   then path length, longest
						   first */
	u_int			 q_st_n;	/* written under q_st_lock, read
						   unlocked by the fast test */
	u_int			 q_st_twopath;	/* rules naming RENAME or LINK:
						   written under q_st_lock,
						   read unlocked (SR-W) */
	uint64_t		 q_st_next_id;	/* under q_st_lock (write) */
	counter_u64_t		 q_st_pass;	/* ds2_standing_pass */
	counter_u64_t		 q_st_deny;	/* ds2_standing_deny */
};

#define	DQ_LOCK(q)		mtx_lock(&(q)->q_mtx)
#define	DQ_UNLOCK(q)		mtx_unlock(&(q)->q_mtx)
#define	DQ_LOCK_ASSERT(q)	mtx_assert(&(q)->q_mtx, MA_OWNED)
#define	DQO_LOCK(o)		mtx_lock(&(o)->o_mtx)
#define	DQO_UNLOCK(o)		mtx_unlock(&(o)->o_mtx)
#define	DQO_LOCK_ASSERT(o)	mtx_assert(&(o)->o_mtx, MA_OWNED)
#define	DQO_LOCK_ASSERT_NOTOWNED(o) mtx_assert(&(o)->o_mtx, MA_NOTOWNED)

/*
 * Test access (dq_testopen.c), declared and defined only in a kernel built
 * with options DQ_TEST_OPEN: a production kernel and its debug file do not
 * carry the name.  Whoever needs it includes opt_dq.h first.
 */
#ifdef DQ_TEST_OPEN
void	dq_testopen_bind(struct thread *);
bool	dq_testopen_root(struct thread *);
#endif

/* Global state (dq_dev.c). */
extern struct mtx dq_mtx;
extern LIST_HEAD(dq_queue_list, dq_queue) dq_queues;
extern u_int dq_nqueues;
extern uint64_t dq_next_gid;

/* dq_queue.c */
struct dq_queue *dq_queue_create(struct thread *td, struct file *fp,
	    struct pwddesc *pdp);
void	dq_queue_hold(struct dq_queue *q);
void	dq_queue_rele(struct dq_queue *q);
void	dq_queue_die(struct dq_queue *q);
void	dq_queue_close(struct dq_queue *q);
void	dq_queue_owner_gone(struct proc *p);
int	dq_queue_owner_pwd(struct dq_queue *q, struct pwd **pwdp);
bool	dq_queue_names_foreign(struct dq_queue *q, struct thread *td);
int	dq_queue_enter(struct dq_queue *q, struct thread *td);
int	dq_queue_read(struct dq_queue *q, struct uio *uio, int ioflag);
int	dq_queue_poll(struct dq_queue *q, int events, struct thread *td);
int	dq_queue_kqfilter(struct dq_queue *q, struct knote *kn);
int	dq_queue_mint(struct dq_queue *q, struct dq_mint_args *args,
	    struct thread *td);
int	dq_queue_mint_observer(struct dq_queue *q, struct dq_observer_args *,
	    struct thread *td);
int	dq_queue_reply(struct dq_queue *q, const struct dq_reply *r,
	    struct thread *td);
int	dq_queue_revoke(struct dq_queue *q, uint64_t object);
int	dq_queue_setident(struct dq_queue *q, struct dq_setident_args *args);
int	dq_queue_setpolicy(struct dq_queue *q, struct dq_setpolicy_args *);
int	dq_queue_push(struct dq_queue *q, const struct dq_push_args *args);
void	dq_queue_stats(struct dq_queue *q, struct dq_stats *st);
void	dq_queue_stats2(struct dq_queue *q, struct dq_stats2 *st);
int	dq_queue_set_depth(struct dq_queue *q, uint32_t depth);
int	dq_queue_flags(struct dq_queue *q, struct dq_queue_flags *qf);
bool	dq_caller_holds_queue(struct dq_queue *q, struct thread *td);
bool	dq_op_mutates(uint32_t op, const void *body, size_t bodylen);

void	dq_object_hold(struct dq_object *o);
void	dq_object_rele(struct dq_object *o);
void	dq_object_retire(struct dq_object *o, struct thread *td);
void	dq_object_retire_ev(struct dq_object *o, struct thread *td,
	    struct dq_event_k *ev);
void	dq_object_knote_siblings(struct dq_object *o, long hint);
void	dq_queue_knote_ident_locked(struct dq_queue *q, uint64_t dev,
	    uint64_t ino, long note);
void	dq_queue_note_object(struct dq_queue *q, uint64_t id, long note);
void	dq_object_mark_locked(struct dq_object *o, u_int bit);
void	dq_object_cut(struct dq_object *o, off_t newsize, off_t pagecut);

void	dq_event_hold(struct dq_event_k *ev);
void	dq_event_rele(struct dq_event_k *ev);
struct dq_event_k *dq_event_alloc_flags(struct dq_object *o, uint32_t op,
	    const void *body, size_t bodylen, struct thread *td, bool kcaller,
	    int mflags);
int	dq_event_enqueue_locked(struct dq_queue *q, struct dq_event_k *ev);
void	dq_event_stamp(struct dq_event_k *ev);
sbintime_t dq_page_deadline(struct dq_object *o);
void	dq_data_hold(struct dq_data *dd);
void	dq_data_rele(struct dq_data *dd);

/*
 * Post an event on an object and wait for the answer.  On success *replyp
 * holds the reply data (NULL when the reply carried none; release with
 * dq_reply_free) and the reply's errno is in *errnop; the return value is
 * the kernel's own verdict (EIO for revoke/close/deadline/drop, EINTR/
 * ERESTART for a signal, EDEADLK).  DQ_POST_NODEADLINE waits without the
 * policy's deadline (LOCK: a blocked SETLKW is legitimate for any time);
 * DQ_POST_LOCK counts the event in o_locks, not o_inflight, so blocked
 * lockers never block readers (B6).
 */
#define	DQ_POST_NODEADLINE	0x1
#define	DQ_POST_LOCK		0x2
/*
 * DQ_POST_FAULT (B4): the wait of a page fault.  The deadline is always
 * set (dq_page_deadline); no signal abandons the wait (DQ_WAIT_FAULT):
 * the waiter sleeps with every signal but SIGKILL blocked, woken by the
 * answer, SIGKILL or the process being taken down, so a fault during
 * SIGCHLD or SIGALRM is not SIGBUS (I12).  Abandonment posts INTERRUPT.
 */
#define	DQ_POST_FAULT		0x4
/*
 * DQ_POST_UNINTR (D195): wait as a local file system does whatever
 * DQ_PF_INTR says: the kernel's own set-id clearing after a write, which
 * no signal of the writer may cut short.
 */
#define	DQ_POST_UNINTR		0x8
/*
 * How a requester waits (D192).  UNINTR: no signal ends the wait, only
 * the answer, the deadline, SIGKILL or the process exiting (a local file
 * system's I/O wait); CATCH: a signal ends it with EINTR or ERESTART (an
 * NFS intr mount, a lock wait), a delivered mutation's always with EINTR
 * and never for a boundary single-threading; FAULT: UNINTR with the page
 * deadline.
 */
#define	DQ_WAIT_UNINTR		0
#define	DQ_WAIT_CATCH		1
#define	DQ_WAIT_FAULT		2
int	dq_event_post_wait(struct dq_object *o, uint32_t op, const void *body,
	    size_t bodylen, struct thread *td, int flags,
	    struct dq_data **replyp, int *errnop);
int	dq_event_post_wait_agen(struct dq_object *o, uint32_t op,
	    const void *body, size_t bodylen, struct thread *td, int flags,
	    struct dq_data **replyp, int *errnop, struct dq_agenrec *ar);
uint64_t dq_agen_done(struct dq_queue *q, struct dq_agenrec *ar);
int	dq_event_post_record(struct dq_queue *q, uint32_t op, const void *body,
	    size_t bodylen, struct thread *td, bool force);
void	dq_event_post_nowait(struct dq_queue *q, struct dq_object *o,
	    uint32_t op, const void *body, size_t bodylen, struct thread *td);
void	dq_reply_free(struct dq_data *reply);
/*
 * A queue-level event (RESOLVE) waited for by a requester with no object:
 * the per-requester quota, the EDEADLK scan, the depth, the deadline (0 =
 * none) and INTERRUPT as for any waited event; it catches signals only
 * when catching (DQ_QF_INTR).  inplace: the requester holds no lock (a
 * class-1 lookup expecting none), so a stop_all_proc() stops it where it
 * waits (R2-3).
 */
int	dq_event_post_wait_q(struct dq_queue *q, uint32_t op, const void *body,
	    size_t bodylen, struct thread *td, sbintime_t deadline,
	    bool catching, bool inplace, struct dq_data **replyp, int *errnop,
	    struct dq_object **robjp, struct fdswap *rswapp);
/*
 * The exec guard's EXEC_DECIDE (dq_exec.c): a queue-level event of an
 * unattached caller, waited for catching signals until the exec's
 * deadline, with the held exec riding on it.  *idp is the event's id once
 * it was posted, else 0.  cflags (DQ_CALLER_F_*) are added to the
 * caller's: an attached process's own exec (DQ_QF_EXECDECIDE) is
 * ATTACHED, a launched one's FOLLOW.  *deadlinep is true when an EIO was
 * the deadline (unanswered, or a full queue at it), false when the queue
 * closed or died: the cause, not the clock read afterwards.
 * opr, when not NULL, is the owner jail the body was named against
 * (dq_exec_body); the event holds it and the enqueue names dc_jid
 * against it, so the header and the body agree.
 */
int	dq_event_post_wait_exec(struct dq_queue *q, const void *body,
	    size_t bodylen, struct thread *td, sbintime_t deadline,
	    struct dq_exec_hold *xh, struct prison *opr, uint32_t cflags,
	    struct dq_data **replyp, uint64_t *idp, bool *deadlinep);
/* Does p own a queue that has not died? */
bool	dq_proc_owns_queue(struct proc *p);
/* n slots of the queue were freed: wake that many waiters for one. */
void	dq_queue_slots_freed(struct dq_queue *q, u_int n);
void	dq_queue_slot_passed(struct dq_queue *q);
void	dq_mutwait_init(void);

/*
 * Objects created apart from their linking (MINT, and the RESOLVE FD reply
 * of 1c-iii, which mints before it knows the event is still there): create
 * holds the creation reference and takes the id; link (q_mtx) makes the
 * object visible; an object never linked is destroyed unlinked (its id is
 * never used).  An object linked but never bound to a file is retired
 * with dq_object_retire_unbound, which drops the creation reference.
 */
/* Fault injection (debug.dq.*): consume one of *counter, true if taken. */
bool	dq_fault_inject(u_int *counter);
extern u_int dq_fail_bind_enfile;
int	dq_object_create(struct dq_queue *q, u_int kind,
	    const struct dq_ident_file *ident, const struct dq_policy *pol,
	    struct dq_object **op);
void	dq_object_link_locked(struct dq_queue *q, struct dq_object *o);
int	dq_object_link_minted_locked(struct dq_queue *q, struct dq_object *o);
void	dq_object_destroy_unlinked(struct dq_object *o);
void	dq_object_retire_unbound(struct dq_object *o, struct thread *td);

/* dq_resolve.c */
struct dqres_binding;
void	dq_resolve_init(void);
/* The binding's queue, kept by the binding: valid while b is. */
struct dq_queue *dq_binding_queue(struct dqres_binding *b);
bool	dq_resolve_errno_allowed(uint32_t rop, int error);
bool	dq_resolve_errno_allowed_ev(const struct dq_resolve_body *rb, int error);
int	dq_resolve_reply_validate(struct dq_queue *q,
	    const struct dq_event_k *ev, int rerrno, const void *buf, size_t len);
bool	dq_resolve_reply_errno_allowed(struct dq_queue *q,
	    const struct dq_event_k *ev, int error);
/*
 * Answer blocks (DQ_RR_F_LIMITS, design dq-jail-scope-and-capmode Part C):
 * a reply's trailer checked and located; a checked block as the kernel's
 * ceiling (sys/filedesc.h struct fdlimits).
 */
struct dq_fd_limits;
struct fdlimits;
int	dq_fd_limits_check(const struct dq_fd_limits *dfl);
int	dq_fd_limits_cmds_check(const void *cmds, size_t n);
bool	dq_fd_limits_cover(const struct dq_fd_limits *dfl, uint32_t mode);
int	dq_resolve_trailer(const void *buf, size_t len, size_t *bodyp,
	    struct dq_fd_limits *dfl, bool *hasp);
void	dq_fd_limits_build(const struct dq_fd_limits *dfl, const void *cmds,
	    struct fdlimits *fl);
/*
 * A RESOLVE reply's own work (M11): an FD answer's object, minted before
 * the lock and linked under it, and where its id was written; a SWAP
 * answer's file, taken before the lock and moved to the event under it.
 * Empty for every other reply.
 */
struct dq_resolve_rctx {
	struct dq_object *rc_robj;
	uint64_t	*rc_objectp;
	struct fdswap	 rc_swap;
};
int	dq_resolve_reply_pre(struct dq_queue *q, const struct dq_reply *r,
	    struct dq_data *dd, size_t len, bool postop, struct thread *td,
	    struct dq_resolve_rctx *rc);
int	dq_resolve_reply_commit_locked(struct dq_queue *q,
	    struct dq_event_k *ev, int rerrno, const struct dq_data *dd,
	    struct dq_resolve_rctx *rc);
int	dq_resolve_reply_abort(struct dq_resolve_rctx *rc, struct thread *td);
int	dq_queue_attach(struct dq_queue *q, const struct dq_attach_args *args,
	    struct thread *td);
int	dq_attach_start_get(struct thread *td, struct dq_queue *q, int fd,
	    const cap_rights_t *rights, struct file **fpp);
int	dq_queue_exec_attach(struct dq_queue *q, struct thread *td,
	    struct file **cwdfpp, struct file **rootfpp, uint32_t flags);
/* An exec's image as the exec guard and DQ_OP_FOLLOW report it (dq_exec.c). */
struct dq_exec_file;
struct vattr;
void	dq_exec_file_fill(struct dq_exec_file *df, const struct vattr *va,
	    struct vnode *vp);
int	dq_queue_jail_bind(struct dq_queue *q, struct dq_jail_bind *args,
	    struct thread *td);

/*
 * dq_standing.c: a rule as the queue keeps it.  Immutable once linked;
 * the root is held with vhold, compared by pointer and never dereferenced
 * by a reader.
 */
/*
 * A standing PASS rule's answer block (DQ_STANDING_F_LIMITS), immutable
 * once made and shared by reference with the decisions that apply it, so
 * none holds q_st_lock while it builds the kernel's ceiling.  Only the
 * commands the block names are kept (12.5 Low 12).
 */
struct dq_st_limits {
	u_int			 sl_refs;
	struct dq_fd_limits	 sl_block;
	uint64_t		 sl_cmds[];	/* nioctls + xfer_nioctls */
};
void	dq_st_limits_rele(struct dq_st_limits *sl);
struct dq_standing_k {
	uint64_t	 sk_id;
	struct vnode	*sk_root;	/* vhold only */
	struct dq_st_limits *sk_lim;	/* DQ_STANDING_F_LIMITS, or NULL */
	uint32_t	 sk_ops, sk_flags, sk_action;
	int		 sk_errno;
	uint16_t	 sk_len;
	char		 sk_path[];	/* sk_len bytes and a NUL */
};
/* dq_standing_decide's answer. */
#define	DQ_SD_NONE		0	/* post the event */
#define	DQ_SD_PASS		1
#define	DQ_SD_ERRNO		2
/* dq:::standing-change's what and dq:::standing-miss's why (dq.4). */
#define	DQ_STANDING_CHANGE_ADD	1
#define	DQ_STANDING_CHANGE_DEL	2
#define	DQ_STANDING_CHANGE_FLUSH 3
#define	DQ_STANDING_CHANGE_DIE	4
#define	DQ_STANDING_MISS_NOFIT	0	/* no rule fits */
#define	DQ_STANDING_MISS_INELIGIBLE 1
#define	DQ_STANDING_MISS_DOTDOT	2	/* a ".." component */
#define	DQ_STANDING_MISS_LIMITS	3	/* the rule's block does not cover
					   the open's flags, or the open
					   installs nothing */
#define	DQ_STANDING_MISS_NOHINT	4	/* a relative start without a valid
					   start hint (SR-W) */
#define	DQ_STANDING_MISS_UNNAMED 5	/* a rename or link destination
					   directory with no name under the
					   process root: refused (SR-W Q-W4) */
struct dqres_req;
struct dqres_answer;
void	dq_standing_init(struct dq_queue *q);
void	dq_standing_fini(struct dq_queue *q);
uint64_t dq_standing_count(struct dq_queue *q, bool deny);
int	dq_standing_add(struct dq_queue *q, struct dq_standing_rule *r,
	    struct thread *td);
int	dq_standing_del(struct dq_queue *q, uint64_t id);
void	dq_standing_flush(struct dq_queue *q, uint32_t what);
/*
 * *limp: with DQ_SD_PASS, the rule's block (referenced) or NULL; noinstall:
 * the open installs no descriptor, so a rule with a block posts.
 */
int	dq_standing_decide(struct dq_queue *q, const struct dqres_req *rq,
	    bool noinstall, struct dqres_answer *ans, int *errorp,
	    struct dq_st_limits **limp);
/*
 * SR-W: a RENAME or LINK destination after its lookup.  active: the queue
 * has a rule naming a two-path operation (lock-free).  dest_decide: the
 * resolved directory's name under root (dir, NULL when it has none) and
 * the last component; DQ_SD_ERRNO with *errorp (counted and traced) or
 * DQ_SD_NONE.
 */
bool	dq_standing_dest_active(struct dq_queue *q);
int	dq_standing_dest_decide(struct dq_queue *q, struct vnode *root,
	    uint32_t op, const char *dir, size_t dirlen, const char *name,
	    size_t namelen, int *errorp);

/*
 * dq_exec.c: the exec guard, and the exec decisions of attached processes
 * (DQ_QF_EXECDECIDE).
 */
struct dq_exec_token;
struct dq_token_anchor;
void	dq_exec_init(void);
void	dq_exec_queue_dying(struct dq_queue *q);
int	dq_execguard_check(struct dq_queue *q, struct thread *td);
/*
 * dq_execguard_mtx around a change of a queue's DQ_QF_EXECDECIDE
 * (dq_queue_flags): true when q is the bound or prepared guard queue,
 * which may not set it; the binding cannot change until the unlock.
 */
bool	dq_execguard_lock_queue(struct dq_queue *q);
void	dq_execguard_unlock(void);
int	dq_execguard_bind(struct dq_queue *q, const struct dq_execguard_bind *b,
	    struct thread *td);
int	dq_execguard_arm(struct dq_queue *q, struct thread *td);
int	dq_execguard_set_watch(struct dq_queue *q,
	    const struct dq_execguard_watch *w, struct thread *td);
int	dq_exec_token_mint(struct dq_queue *q, struct dq_attach_token *args,
	    struct thread *td);
int	dq_exec_token_info(struct dq_queue *q, struct dq_attach_token_info *ti,
	    struct thread *td);
int	dq_exec_token_get(struct thread *td, int fd, struct file **fpp,
	    struct dq_exec_token **tkp);
int	dq_exec_token_queue(struct dq_exec_token *tk, struct dq_queue **qp);
void	dq_exec_hold_ref(struct dq_exec_hold *xh);
void	dq_exec_hold_rele(struct dq_exec_hold *xh);
/* A reply to EXEC_DECIDE: validated before q_mtx, moved under it. */
struct dq_exec_ans;
struct dq_exec_rctx {
	struct dq_exec_hold	*xc_xh;		/* the event's, held */
	struct dq_exec_ans	*xc_ans;	/* validated, until moved */
};
int	dq_exec_reply_pre(struct dq_queue *q, const struct dq_reply *r,
	    struct dq_data *dd, size_t len, bool postop, struct thread *td,
	    struct dq_exec_rctx *xc);
int	dq_exec_reply_commit_locked(struct dq_queue *q, struct dq_event_k *ev,
	    struct dq_exec_rctx *xc);
void	dq_exec_reply_done(struct dq_exec_rctx *xc, struct thread *td);
int	dq_fullpath_under(struct vnode *vp, struct vnode *rdir, char **retbuf,
	    char **freebuf);
int	dq_exec_fd(struct dq_queue *q, struct dq_exec_fd *xf, struct thread *td);
int	dq_exec_offer_check(struct dq_queue *q, struct dq_exec_offer_check *oc,
	    struct thread *td);

/* dq_async.c */
int	dq_async_post(struct dq_object *o, struct vm_object *obj,
	    struct vm_page **ma, int count, off_t offset, size_t len,
	    bool write, void (*iodone)(void *, struct vm_page **, int, int),
	    void *arg);
void	dq_async_fail_locked(struct dq_queue *q, struct dq_async *da);
void	dq_async_replied_locked(struct dq_queue *q, struct dq_async *da);
void	dq_async_timeout(void *arg);
void	dq_async_queue_init(struct dq_queue *q);
bool	dq_async_wait(struct dq_object *o, sbintime_t deadline, bool all);
void	dq_queue_room_locked(struct dq_queue *q);
void	dq_object_destroy_kick_locked(struct dq_object *o);
void	dq_object_cancel_async(struct dq_object *o);
bool	dq_object_vm_hold(struct dq_object *o, struct vm_object **objp);
void	dq_object_vm_drop(struct dq_object *o, struct vm_object *obj);
void	dq_object_vm_teardown(struct dq_object *o);
void	dq_object_vm_unbound(struct dq_object *o);
void	dq_object_sync_vmsize(struct dq_object *o);
void	dq_object_close_begin(struct dq_object *o);
void	dq_object_close_deferred(struct dq_object *o, struct thread *td,
	    struct ucred *fcred);
void	dq_event_set_caller_ids(struct dq_event_k *ev, struct ucred *cred);
void	dq_object_flush_request_locked(struct dq_object *o);
void	dq_object_destroy_init(struct dq_object *o);
void	dq_async_cut_locked(struct dq_queue *q, struct dq_object *o,
	    off_t newsize);
void	dq_object_invalidate(struct dq_object *o, off_t offset, off_t len);

/* dq_pager.c */
int	dq_pager_register(void);
void	dq_pager_unregister(void);
#ifdef DQ_FAULT_INJECTION
/* dq_faultinj.c (options DQ_FAULT_INJECTION): test-kernel windows. */
void	dq_faultinj_swap_take_pause(void);
void	dq_faultinj_postop_apply_pause(void);
bool	dq_faultinj_postop_refuse(void);
bool	dq_faultinj_swap_refuse(void);
bool	dq_faultinj_admit_acl_events(void);
bool	dq_faultinj_wake(u_int site);
void	dq_faultinj_quota_sleep(u_int quota);
void	dq_faultinj_exec_commit_park(void);
bool	dq_faultinj_defer(u_int site, struct taskqueue *tq, struct task *task);
bool	dq_faultinj_fullpath_fail(void);
bool	dq_faultinj_standing_refuse_writes(void);
#endif
/*
 * The wakeups a waiter depends on (dq-served-wait-model.md, section 3).
 * On a test kernel debug.dq.drop_wakeup can drop each, so a test proves
 * its waiter has no other way out.
 */
#define	DQ_WAKE_ANSWER		0x0001	/* a reply's cv_signal */
#define	DQ_WAKE_FAIL		0x0002	/* a failed event's cv_broadcast */
#define	DQ_WAKE_INFLIGHT	0x0004	/* an object's in-flight slot */
#define	DQ_WAKE_REQUESTER	0x0008	/* a requester's in-flight slot */
#define	DQ_WAKE_SLOT		0x0010	/* a slot of the queue freed */
#define	DQ_WAKE_DIE_SPACE	0x0020	/* the queue's death, slot waiters */
#define	DQ_WAKE_REVOKE_SPACE	0x0040	/* a revoke, slot waiters */
#define	DQ_WAKE_REVOKE_QUOTA	0x0080	/* a revoke, quota waiters */
#define	DQ_WAKE_ASYNC_ROOM	0x0100	/* room for an async post */
#define	DQ_WAKE_DESTROY		0x0200	/* a closing object's settle */
#define	DQ_WAKE_PASS		0x0400	/* a slot waiter's unused wakeup */
#define	DQ_WAKE_LATEFLUSH	0x0800	/* a late-flush request's kick (C9) */
#define	DQ_WAKE_RELE		0x1000	/* the last VM reference's release
					   task (C9): held, not lost */
#define	DQ_WAKE_NSITES		13	/* the bits above */
#ifdef DQ_FAULT_INJECTION
#define	DQ_WAKE(site)		dq_faultinj_wake(site)
#else
#define	DQ_WAKE(site)		true
#endif
/*
 * Pause points and counters of the deferred close (C9; dq_faultinj.c).
 * Each pause knob parks the next thread that reaches the armed point:
 *   DQ_FI_VM_HOLD          a controller-side hold of the pager object,
 *                          point 1 inside the hold, point 2 after the
 *                          caller's o_closing test;
 *   DQ_FI_DESTROY_PASS     a destroy-task pass, point 1 before its flush
 *                          test (the deadline computed), point 2 after it,
 *                          both before the VM object lock is taken;
 *   DQ_FI_DESTROY_ENDING   a settled first-phase pass between its mode
 *                          decision and its detach section (point 1);
 *   DQ_FI_ASYNC_POST_COPY  a write-back post in its copy window, the VM
 *                          object unlocked (point 1);
 *   DQ_FI_SETATTR_APPLY    a requester's SETATTR (chmod, chown, utimes,
 *                          truncate) between its reply and the apply of
 *                          what it set (point 1).  A write's implied
 *                          set-id clearing has its own apply and does not
 *                          stop there;
 *   DQ_FI_GETATTR_APPLY    an fstat(2) GETATTR between its reply and the
 *                          apply of its identity (point 1);
 *   DQ_FI_SETIDENT_APPLY   DQ_IOC_SETIDENT between its number and its
 *                          apply (point 1);
 *   DQ_FI_WRITE_APPLY      a WRITE between its reply and the copy of its
 *                          bytes into the pages (point 1);
 *   DQ_FI_EXECDECIDE_SET   a DQ_IOC_QUEUE_FLAGS that sets DQ_QF_EXECDECIDE,
 *                          between its active reference and its q_mtx
 *                          section (point 1);
 *   DQ_FI_OWNER_PWD        dq_queue_owner_pwd between its reference to the
 *                          owner's pwddesc and PWDDESC_XLOCK (point 1);
 *   DQ_FI_EXEC_HOLD        an attached process's exec at exec_hold():
 *                          point 1 before anything there, point 2 just
 *                          before the phases are read; point 3 in a
 *                          supervised decision after its post returned,
 *                          before its outcome is classified (L5); point
 *                          4 in a guard decision whose post ended EIO,
 *                          before its outcome is classified; point 5 in
 *                          a supervised decision after its body was
 *                          built (its jail named) and before its post
 *                          (followups-r1 L1);
 *   DQ_FI_FOLLOW           supervision follows responsibility
 *   DQ_FI_DEST             a rename's or link's destination named by
 *                          dqres_dest_settle, before the redo (SR-W)
 *                          (debug.dq.follow_park; dqres.h): points 1 and
 *                          2 in responsibility_set(2)'s third-party
 *                          window, the target held and unlocked and
 *                          proctree_lock dropped; point 3 at an exec's
 *                          follow commit after its closing test;
 *   DQ_FI_USABLE           a read(2) of a served file after its usable and
 *                          EDEADLK tests and before anything is posted
 *                          (point 1).
 *   DQ_FI_OBSERVER_COPY    an observer's read(2) between taking a record
 *                          off its queue and copying it out (point 1).
 *   DQ_FI_READ_COPY        the controller's read(2) of the queue between
 *                          marking the head event as being copied and
 *                          copying it out (point 1; R2-2b).
 *   DQ_FI_WAIT_ENTER       a waited post's first look at its answer, after
 *                          the post and before its first sleep, q_mtx
 *                          dropped (point 1): a stop_all_proc() that
 *                          aborts the park leaves the thread entering its
 *                          sleep with the stop pending (R2-3 review 1 M1).
 * No lock is held at any point, except the observer's reader lock (an
 * sx(9), which only another read of that observer waits for) at
 * DQ_FI_OBSERVER_COPY and the queue's reader lock (q_rdsx, which only
 * another read of that queue waits for) at DQ_FI_READ_COPY.
 */
#define	DQ_FI_VM_HOLD		0
#define	DQ_FI_DESTROY_PASS	1
#define	DQ_FI_DESTROY_ENDING	2
#define	DQ_FI_ASYNC_POST_COPY	3
#define	DQ_FI_SETATTR_APPLY	4
#define	DQ_FI_GETATTR_APPLY	5
#define	DQ_FI_SETIDENT_APPLY	6
#define	DQ_FI_WRITE_APPLY	7
#define	DQ_FI_EXECDECIDE_SET	8
#define	DQ_FI_OWNER_PWD		9
#define	DQ_FI_EXEC_HOLD		10
#define	DQ_FI_FOLLOW		11
#define	DQ_FI_DEST		12
#define	DQ_FI_JAIL_SOCKET	13
#define	DQ_FI_USABLE		14
#define	DQ_FI_OBSERVER_COPY	15
#define	DQ_FI_READ_COPY		16
#define	DQ_FI_WAIT_ENTER	17
#define	DQ_FI_NHOLDS		18
#define	DQ_FI_DESTROY_PASSES	0	/* debug.dq.destroy_passes */
#define	DQ_FI_DEADLINE_KICKS	1	/* debug.dq.destroy_deadline_kicks */
#define	DQ_FI_DESTROY_PARKS	2	/* debug.dq.destroy_parks */
#define	DQ_FI_FLUSH_REQUESTS	3	/* debug.dq.flush_requests */
#define	DQ_FI_IDENT_WALKS	4	/* debug.dq.ident_walks */
#define	DQ_FI_WAITS_WOKEN	5	/* debug.dq.waits_woken */
#define	DQ_FI_NCOUNTS		6
/*
 * Gauges (C10): debug.dq.proofs_live, the size proofs kept on every
 * object's o_proofs; debug.dq.owner_pwd_refs, the references dq holds on
 * queue owners' pwddescs (each live queue's q_owner_pd, and
 * dq_queue_owner_pwd's while it reads the root: X-20); DQ_FI_GAUGE adds a
 * signed delta.
 */
#define	DQ_FI_PROOFS_LIVE	0
#define	DQ_FI_OWNER_PWD_REFS	1
#define	DQ_FI_NGAUGES		2
#ifdef DQ_FAULT_INJECTION
void	dq_faultinj_pause_at(u_int knob, u_int point);
bool	dq_faultinj_armed(u_int knob, u_int point);
void	dq_faultinj_count(u_int counter);
void	dq_faultinj_gauge(u_int gauge, int delta);
#define	DQ_FI_PAUSE(knob, point)	dq_faultinj_pause_at((knob), (point))
#define	DQ_FI_COUNT(counter)		dq_faultinj_count(counter)
#define	DQ_FI_GAUGE(gauge, delta)	dq_faultinj_gauge((gauge), (delta))
#else
#define	DQ_FI_PAUSE(knob, point)	do { } while (0)
#define	DQ_FI_COUNT(counter)		do { } while (0)
#define	DQ_FI_GAUGE(gauge, delta)	do { } while (0)
#endif
int	dq_object_vm_create(struct dq_object *o);
boolean_t dq_pager_flush(struct dq_object *o, struct vm_object *obj,
	    vm_ooffset_t offset, vm_size_t size, boolean_t syncio,
	    boolean_t invalidate);
void	dq_pager_write_resident(struct dq_object *o, struct vm_object *obj,
	    off_t offset, const char *data, size_t len, uint64_t gen);
void	dq_pager_fill_run(struct vm_page **ma, int count, const char *data,
	    size_t dlen);
void	dq_pager_zero_past(struct dq_object *o, struct vm_page **ma, int count,
	    off_t off);
uint64_t dq_object_invalgen(struct dq_object *o);
off_t	dq_object_vmsize(struct dq_object *o);

/* dq_file.c */
extern const struct fileops dq_fileops;
void	dq_file_init(void);
/* kind DQ_KIND_ANY: an ATTR/LINK identity (any S_IFMT, set-id allowed). */
#define	DQ_KIND_ANY		0
int	dq_ident_validate(u_int kind, const struct dq_ident_file *ident,
	    int *reason);
int	dq_policy_validate(const struct dq_policy *pol, int *reason);
int	dq_policy_validate_kind(u_int kind, const struct dq_policy *pol,
	    int *reason);
/* MNT_ACLS or MNT_NFS4ACLS presented only with DQ_EVENTS_ACL (C20). */
int	dq_ident_policy_check(const struct dq_ident_file *di,
	    const struct dq_policy *pol, int *reasonp);
struct acl;
/* An ACL for a type, kind and presented file system, as ufs checks it. */
int	dq_acl_valid(uint64_t mntflags, int type, struct acl *aclp,
	    bool isdir, bool getreply);
int	dq_extattr_reply_validate(const struct dq_event_k *ev, int rerrno,
	    const void *buf, size_t len);
int	dq_acl_reply_validate(const struct dq_event_k *ev, int rerrno,
	    const void *buf, size_t len);
bool	dq_path_normalized(const char *path, size_t len);
int	dq_object_ident_check(struct dq_object *o,
	    const struct dq_ident_file *ident, int *reasonp);
void	dq_object_rekey_locked(struct dq_queue *q, struct dq_object *o,
	    const struct dq_ident_file *ident);
void	dq_ident_unkey_conflicts_locked(struct dq_queue *q,
	    const struct dq_ident_file *ident, struct dq_object *self);
void	dq_queue_abi_refuse(struct dq_queue *q, uint32_t op, int reason);
int	dq_file_object_setattr(struct file *fp, struct dq_setattr_body *sb,
	    struct ucred *cred, struct thread *td);
int	dq_file_target(struct file *fp, char **targetp, size_t *lenp);
uint32_t dq_file_kind(struct file *fp);
uint64_t dq_file_objid(struct file *fp);
int	dq_file_attach_under(struct file *cwdfp, struct file *rootfp);
int	dq_file_attach_start(struct file *fp, struct dq_queue *q);
int	dq_file_start(struct file *fp, struct dq_queue *q, struct thread *td,
	    uint32_t *kindp, uint64_t *objectp);
int	dq_file_install(struct thread *td, struct dq_object *o,
	    const struct dq_policy *pol, u_int mflags, int *fdp);
void	dq_file_knote(struct dq_object *o, long hint);
extern counter_u64_t dq_postop_ignored;	/* kern.dq.postop_ignored */

/*
 * An answer to apply to an object and its identity group (C10,
 * dq_object_ident_apply): ap_set's fields are absolute values, ap_stamp's
 * times are the kernel's stamps, all with the answer's number ap_gen (0:
 * the kernel's own, no answer).  DQ_AP_END is a lower bound a write or an
 * allocation proved; DQ_AP_SIZE an absolute size; DQ_AP_OTHER the rest of
 * a whole identity (ap_ident); DQ_AP_CLRSETID clears the set-id bits
 * (D195, relative).  ap_hint is raised on every member that applies it
 * (NOTE_EXTEND added where the size grew); DQ_APF_SIBNOTE raises it on the
 * siblings only.  DQ_APF_WALK applies it to the group; DQ_APF_READ walks
 * only when the atime moved by DQ_ATIME_GRAIN seconds or a sibling
 * watches (R5-M1).  ap_data/ap_off/ap_len: bytes a write wrote, put in the
 * siblings' resident pages (the writer's own are its caller's).
 */
struct dq_apply {
	uint64_t		 ap_gen;
	uint32_t		 ap_set;
	uint32_t		 ap_stamp;
	uint32_t		 ap_flags;
	uint64_t		 ap_end;
	uint64_t		 ap_size;
	uint64_t		 ap_blocks;
	uint32_t		 ap_mode;
	uint32_t		 ap_uid;
	uint32_t		 ap_gid;
	uint32_t		 ap_fflags;
	uint32_t		 ap_nlink;
	struct dq_timespec	 ap_atime;
	struct dq_timespec	 ap_mtime;
	struct dq_timespec	 ap_ctime;
	struct dq_timespec	 ap_btime;
	const struct dq_ident_file *ap_ident;
	long			 ap_hint;
	const char		*ap_data;
	off_t			 ap_off;
	size_t			 ap_len;
};
#define	DQ_AP_END		0x00000001
#define	DQ_AP_SIZE		0x00000002
#define	DQ_AP_BLOCKS		0x00000004
#define	DQ_AP_ATIME		0x00000008
#define	DQ_AP_MTIME		0x00000010
#define	DQ_AP_CTIME		0x00000020
#define	DQ_AP_BTIME		0x00000040
#define	DQ_AP_MODE		0x00000080
#define	DQ_AP_UID		0x00000100
#define	DQ_AP_GID		0x00000200
#define	DQ_AP_FLAGS		0x00000400
#define	DQ_AP_NLINK		0x00000800
#define	DQ_AP_OTHER		0x00001000
#define	DQ_AP_CLRSETID		0x00002000
/* A whole identity: every field but the key. */
#define	DQ_AP_IDENT		(DQ_AP_SIZE | DQ_AP_BLOCKS | DQ_AP_ATIME | \
	    DQ_AP_MTIME | DQ_AP_CTIME | DQ_AP_BTIME | DQ_AP_MODE | \
	    DQ_AP_UID | DQ_AP_GID | DQ_AP_FLAGS | DQ_AP_NLINK | DQ_AP_OTHER)
#define	DQ_APF_WALK		0x00000001
#define	DQ_APF_READ		0x00000002
#define	DQ_APF_SIBNOTE		0x00000004
#define	DQ_AR_SIZE		0x1	/* di_size changed */
#define	DQ_AR_GREW		0x2	/* di_size grew */
#define	DQ_AR_ATTR		0x4	/* an attribute was set */
#define	DQ_ATIME_GRAIN		1	/* seconds */
/*
 * The siblings a group apply holds in a stack array, so the usual group (a
 * file opened a few times) needs no allocation on the I/O path; a larger
 * group gets a heap array of exactly its size (dq_object_group_hold).
 */
#define	DQ_APPLY_SIBS		8
int	dq_object_ident_apply(struct dq_object *o, const struct dq_apply *ap,
	    struct dq_agenrec *ar);
void	dq_object_group_atime(struct dq_object *o, struct dq_timespec *at);
u_int	dq_object_group_hold(struct dq_object *o, struct dq_object ***arrp,
	    u_int *capp);
void	dq_object_vnknotes(struct dq_object *o, int delta);
void	dq_object_rwhint_set(struct dq_object *o, uint16_t hint);
void	dq_object_ident_set(struct dq_object *o, const struct dq_ident_file *di,
	    uint64_t gen, long hint, struct dq_agenrec *ar);
void	dq_object_postop_fill(struct dq_object *o, uint32_t op,
	    const struct dq_data *reply, uint64_t minsize, size_t done,
	    struct dq_apply *ap);
bool	dq_object_gen_newer(struct dq_object *o, int field, uint64_t agen);
bool	dq_object_postop_size(struct dq_object *o, uint64_t size,
	    uint64_t agen);
bool	dq_object_size_proven(struct dq_object *o, uint64_t end,
	    uint64_t agen, struct dq_sizeproof **spare);
void	dq_object_proofs_prune(struct dq_object *o, uint64_t gen);
int	dq_file_bind(struct thread *td, struct dq_object *o, int fflags,
	    struct file **fpp);

/* dq_dir.c (1c-iii-b) */
int	dq_dir_readdir(struct file *fp, struct dq_object *o, struct uio *uio,
	    off_t *basep, struct thread *td);
int	dq_readdir_reply_validate(const struct dq_event_k *ev, int rerrno,
	    const void *buf, size_t len);

/* dq_observer.c */
extern const struct fileops dq_observer_fileops;
struct dq_observer *dq_observer_create(struct dq_queue *q, u_int flags);
int	dq_observer_install(struct thread *td, struct dq_observer *ob,
	    int *fdp);
void	dq_observer_fanout_event(struct dq_queue *q, struct dq_event_k *ev);
void	dq_observer_fanout_reply(struct dq_queue *q, uint64_t id, int error,
	    struct dq_data *data);
void	dq_observer_wakeup(struct dq_queue *q);
void	dq_observer_unlink_all(struct dq_queue *q);
void	dq_observer_close_ob(struct dq_observer *ob);

/* dq_observe.c (the dq.observe service) */
int	dq_observe_init(void);
void	dq_observe_uninit(void);

#endif /* !_DEV_DQ_DQ_VAR_H_ */
