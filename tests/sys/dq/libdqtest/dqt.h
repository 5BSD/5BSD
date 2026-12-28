/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * Shared harness of the DescriptorQueue tests.
 *
 * The controller is a thread of the test process serving one or more
 * objects from memory; requesters are forked children (a minted
 * descriptor reaches a requester by inheritance, and the controller's own
 * process is refused with EDEADLK).  The queue is pinned to the process
 * that opened it, so a child holds the object and never the queue.  Results travel back over a pipe.
 *
 * One skip policy: these suites run in plane-on guests where the device,
 * the preloaded modules (linux64, dtraceall, mac_test_hooks, ...) and the
 * programs they need are present, and a skip there is not a pass.  A
 * missing prerequisite fails.  The only skips are by architecture
 * (require.arch), "race not exercised" on a one-CPU machine, a case
 * deferred to another VM tier that says so by name (DEFERRED_*_TIER, as
 * in dq_bootstrap_test), and a kernel option the test kernel is not built
 * with (dq_resolve kernel_consumer_quotaon: options QUOTA), each taken
 * before any check (atf_tc_skip after
 * a failed ATF_CHECK reports the case skipped and hides the failure).
 *
 * The oracle is a real temporary file holding the same bytes, whose
 * identity the object presents (dq_ident_from_stat); the tests compare the
 * two answers field by field.
 */

#ifndef _DQT_H_
#define	_DQT_H_

#include <sys/types.h>
#include <sys/mount.h>
#include <sys/stat.h>

#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>

#include <atf-c.h>
#include <libdq.h>

#define	DQT_MAX_OBJECTS		8
#define	DQT_MAX_SEQS		4096
#define	DQT_MAX_HELD		64
#define	DQT_MAX_INTERRUPTS	64
#define	DQT_MAX_LOCKS		32
#define	DQT_MAX_IOCTL_IN	64
#define	DQT_MAX_RESOLVES	1024
#define	DQT_MAX_JAILREC		256
#define	DQT_MAX_FOLLOW		64
#define	DQT_RPATH		128
#define	DQT_READERS_MAX		2
#define	DQT_PATH_MAX		1024

/* Default wait for a controller-side condition, in milliseconds. */
#define	DQT_WAIT_MS		5000

/*
 * An object is served from memory (data, len: READ and GETATTR answered by
 * the harness, every other event answered with serve_errno or EIO, locks
 * with ENOLCK, or granted (0, no body) when grant_locks is set: a SETLK
 * a test only counts records of, with no lock table) or from a backing
 * file (backing != -1: every event goes to
 * dq_serve_file() with the object's lock state and identity copy).
 */
/*
 * The counters and bodies below are written by the reader threads under
 * their controller's mtx.  -Wthread-safety cannot tie a field to another
 * structure's mutex, so these are not marked: read them between dqt_lock
 * and dqt_unlock of the controller, and change serve_errno and read_errno
 * through dqt_object_serve_errno and dqt_object_read_errno.
 */
struct dqt_object {
	uint64_t	 id;
	int		 fd;		/* in the controller process */
	const unsigned char *data;	/* the bytes served */
	size_t		 len;
	struct dq_ident_file ident;	/* the GETATTR answer / serve copy */
	int		 read_errno;	/* 0: serve bytes; else this errno */
	int		 serve_errno;	/* != 0: answer write-path events so */
	bool		 fence;		/* a fence sentinel */
	bool		 grant_locks;	/* memory object: LOCK answered 0 */
	int		 backing;	/* -1, or the file dq_serve_file serves */
	struct dq_serve_state *lockstate;	/* the queue's (dqt_ctl), shared */
	struct dq_serve_opts sopts;
	unsigned	 reads;		/* READ events seen */
	unsigned	 getattrs;	/* GETATTR events seen */
	unsigned	 closes;	/* CLOSE records seen */
	unsigned	 served;	/* records handed to dq_serve_file */
	unsigned	 serve_failures;	/* dq_serve_file returned -1 */
	/* The last body of each kind, for field assertions. */
	struct dq_write_body last_write;
	struct dq_setattr_body last_setattr;
	struct dq_fsync_body last_fsync;
	struct dq_fallocate_body last_fallocate;
	struct dq_fspacectl_body last_fspacectl;
	struct dq_ioctl_body last_ioctl;
	unsigned char	 last_ioctl_in[DQT_MAX_IOCTL_IN];
	/* Every LOCK and UNLOCK_ALL body, in delivery order. */
	struct dq_lock_body locks[DQT_MAX_LOCKS];
	int		 nlocks;
	struct dq_unlock_all_body unlocks[DQT_MAX_LOCKS];
	int		 nunlocks;
};

/* An event the controller read but was told not to answer. */
struct dqt_held {
	uint64_t	 id;
	uint64_t	 object;
	uint32_t	 op;
	uint32_t	 len;		/* READ: dr_len */
	uint64_t	 offset;	/* READ: dr_offset */
};

enum dqt_order {
	DQT_ORDER_FIFO,			/* answer a batch in delivery order */
	DQT_ORDER_REVERSE,		/* answer a batch last first */
};

/*
 * A field the reader threads write, read and written only with mtx held:
 * -Wthread-safety checks every access.  pthread_mutex_lock(&c->mtx) holds
 * the capability "*&c->mtx", hence the spelling.
 */
#define	DQT_GUARDED	__guarded_by(*&mtx)

struct dqt_ctl;
struct dqt_reader_arg {
	struct dqt_ctl	*c;
	int		 idx;
};

struct dqt_ctl {
	int		 q;		/* the queue, -1 once closed */
	/* Guards the fields marked __guarded_by: the reader threads write them. */
	pthread_mutex_t	 mtx;
	pthread_cond_t	 cv;
	pthread_t	 thr[DQT_READERS_MAX];
	struct dqt_reader_arg rarg[DQT_READERS_MAX];
	/* Batches each reader thread read. */
	unsigned	 thr_batches[DQT_READERS_MAX] DQT_GUARDED;
	int		 nthr;
	bool		 stop DQT_GUARDED;
	bool		 paused DQT_GUARDED;	/* do not read the queue */
	int		 inbatch DQT_GUARDED;	/* readers in a batch */
	bool		 hold_replies DQT_GUARDED;	/* read, record, do not answer */
	int		 reply_delay_ms DQT_GUARDED;
	enum dqt_order	 order DQT_GUARDED;
	struct dqt_object objs[DQT_MAX_OBJECTS];
	int		 nobjs DQT_GUARDED;

	/* What the controller saw, under mtx. */
	unsigned	 events[DQ_OP_REPLY + 1] DQT_GUARDED;
	unsigned	 records DQT_GUARDED;
	unsigned	 reads DQT_GUARDED;		/* successful read(2) calls */
	unsigned	 paused_reads DQT_GUARDED;	/* batches read while paused (none expected) */
	uint64_t	 seqs[DQT_MAX_SEQS] DQT_GUARDED;
	int		 nseqs DQT_GUARDED;
	uint64_t	 last_seq DQT_GUARDED;
	unsigned	 gaps DQT_GUARDED;		/* de_seq jumps (drops) */
	unsigned	 reply_failures DQT_GUARDED;
	int		 last_reply_errno DQT_GUARDED;
	struct dq_caller last_caller;
	struct dqt_held	 held[DQT_MAX_HELD] DQT_GUARDED;
	int		 nheld DQT_GUARDED;
	/* Every READ body seen, in delivery order. */
	struct dqt_read_seen {
		uint64_t	 object;
		uint64_t	 offset;
		uint32_t	 len;
	}		 rd[DQT_MAX_SEQS] DQT_GUARDED;
	int		 nrd DQT_GUARDED;
	/* Every WRITE body seen (offset, length, flags), in delivery order. */
	struct dqt_write_seen {
		uint64_t	 object;
		uint64_t	 offset;
		uint32_t	 len;
		uint32_t	 flags;
	}		 wr[DQT_MAX_SEQS] DQT_GUARDED;
	int		 nwr DQT_GUARDED;
	uint64_t	 interrupted[DQT_MAX_INTERRUPTS] DQT_GUARDED;
	/* Per operation: the sequence and caller of the last record. */
	uint64_t	 op_seq[DQ_OP_REPLY + 1] DQT_GUARDED;
	struct dq_caller op_caller[DQ_OP_REPLY + 1];
	/*
	 * RESOLVE: every event recorded; answered PASS unless its path
	 * contains resolve_fail_match (then resolve_fail_errno) or
	 * resolve_hold_match or its op is resolve_hold_op (then held, see
	 * dqt_held), or its op has an errno in resolve_errno[].
	 */
	struct dqt_resolve_seen {
		uint64_t	 id;
		uint32_t	 op, cls, rflags, mode, syscall, caller_flags;
		uint32_t	 start_kind, start2_kind, accept, cmode;
		int32_t		 pid;
		int32_t		 domain, type, protocol;	/* sockets */
		uint32_t	 pathlen;	/* exact: abstract names */
		char		 path[DQT_RPATH], path2[DQT_RPATH];
		char		 startpath[DQT_RPATH];	/* "" without
						   DQ_RF_STARTPATH_VALID */
		char		 startpath2[DQT_RPATH];
	}		 rs[DQT_MAX_RESOLVES] DQT_GUARDED;
	int		 nrs DQT_GUARDED;
	int		 resolve_errno[DQ_ROP_MAX + 1] DQT_GUARDED;
	char		 resolve_fail_match[DQT_RPATH] DQT_GUARDED;
	int		 resolve_fail_errno DQT_GUARDED;
	char		 resolve_hold_match[DQT_RPATH] DQT_GUARDED;
	uint32_t	 resolve_hold_op DQT_GUARDED;	/* 0: none */
	/* dq_serve_file lock owners: one table per queue (POSIX owners span
	   the objects of one identity), made at the first backing mint. */
	struct dq_serve_state *lockstate;
	int		 ninterrupted DQT_GUARDED;
	/*
	 * Fences (dqt_fence, dqt_close_fence): their sentinels' records are
	 * counted here and nowhere else (not in records, events, rd[] or
	 * held[]), and always answered, held or paused or not; their
	 * sequence numbers still go to seqs[] and the gap count.
	 */
	struct dqt_object *fence_obj;
	unsigned	 fence_reads DQT_GUARDED;
	unsigned	 fence_closes DQT_GUARDED;
	/*
	 * Every terminal record (CLOSE, RELEASE) seen, with its flags, in
	 * delivery order: a CLOSE carrying DQ_EVENT_F_MAPPED does not end
	 * its id, the RELEASE that follows does (C9).
	 */
	struct dqt_term_seen {
		uint64_t	 object;
		uint32_t	 op;
		uint32_t	 flags;
	}		 term[DQT_MAX_SEQS] DQT_GUARDED;
	int		 nterm DQT_GUARDED;
	/*
	 * Every served-jail record (DQ_OP_JAIL), in delivery order, with the
	 * number of RESOLVE events recorded before it (an index into rs[]).
	 */
	struct dqt_jail_seen {
		uint32_t	 kind;
		int32_t		 jid, parent, pid;
		uint64_t	 serial, seq;
		uint64_t	 token0;	/* the first audit token word */
		int		 nrs;
		int32_t		 caller_jid;	/* the header's dc_jid */
		char		 name[64];
	}		 js[DQT_MAX_JAILREC] DQT_GUARDED;
	int		 njs DQT_GUARDED;
	/*
	 * Every follow record (DQ_OP_FOLLOW), in delivery order, with the
	 * number of RESOLVE events recorded before it (an index into rs[]).
	 */
	struct dqt_follow_seen {
		uint32_t	 version, flags;
		int32_t		 pid, ppid, setter_pid, jid, caller_pid;
		uint32_t	 euid, ruid;
		uint64_t	 token0, resp0, setter0;	/* first words */
		uint64_t	 image_fileid;
		uint64_t	 seq, id, object;
		int		 nrs;
	}		 fl[DQT_MAX_FOLLOW] DQT_GUARDED;
	int		 nfl DQT_GUARDED;
};

/*
 * Fail (not skip) unless the capability plane is on (PID 1 is capsule) and
 * the queue device exists: a case that pins what a supervisor's exit or an
 * attachment does must not pass in a guest that tested nothing.
 */
void	dqt_require_plane(void);
/*
 * Fail on a test kernel (options DQ_TEST_OPEN) that was booted without
 * debug.dq.unverified_open="1"; a kernel without the option passes.
 */
void	dqt_require_test_access(void);
/*
 * A debug.dq fault knob of options DQ_FAULT_INJECTION, or the case is owed
 * by the knob tier: it skips with the DEFERRED_KNOB_TIER token on a kernel
 * without the option, and fails on a test kernel that lacks the knob.
 */
void	dqt_require_fault_knob(const char *name);
/*
 * The dropped-wakeup proofs (debug.dq.drop_wakeup, options
 * DQ_FAULT_INJECTION).  dqt_drop_count: how many wakeups the DQ_WAKE_*
 * bit site has dropped.  dqt_drop_wait: block until it has dropped count
 * (the kernel wakes the test at the drop: no polling; the case timeout is
 * the hang detector).  dqt_sleep_left: whether a thread of pid sleeps in
 * wmesg, and the ms left before that sleep's timeout (0: none).
 */
uint64_t dqt_drop_count(u_int site);
void	dqt_drop_wait(u_int site, uint64_t count);
bool	dqt_sleep_left(pid_t pid, const char *wmesg, uint64_t *left_ms);
/*
 * The quota sleeps of waited posts (debug.dq.quota_sleeps, options
 * DQ_FAULT_INJECTION), per quota (DQ_QUOTA_* of sys/dev/dq/dq_var.h).
 * dqt_quota_sleeps: how many such sleeps have begun.  dqt_quota_sleep_wait:
 * block until count have (the kernel wakes the test as the sleep begins,
 * with the waiter counted in ds2_quota_waiters: no polling; the case
 * timeout is the hang detector, as for dqt_drop_wait).
 */
#define	DQT_QUOTA_OBJECT	1	/* kern.dq.max_inflight_per_object */
#define	DQT_QUOTA_REQUESTER	2	/* kern.dq.max_inflight_per_requester */
uint64_t dqt_quota_sleeps(u_int quota);
void	dqt_quota_sleep_wait(u_int quota, uint64_t count);
/*
 * The pause hooks of the deferred close (C9, options DQ_FAULT_INJECTION;
 * sys/dev/dq/dq_var.h names the points).  dqt_hook_arm parks the next
 * thread that reaches point (1 or 2) of knob (dqt_require_fault_knob
 * first); dqt_hook_wait blocks until parked threads are parked there and
 * is false when ms pass first (the point was not reached: a failure, never
 * a retry); dqt_hook_release lets them go.  dqt_hooks_cleanup disarms and
 * releases every hook, no ATF call: a case that arms one is
 * ATF_TC_WITH_CLEANUP and calls it, so no kernel thread stays parked.
 * dqt_counter reads a debug.dq counter (destroy_passes,
 * destroy_deadline_kicks, destroy_parks, flush_requests); dqt_park_wait
 * blocks until debug.dq.destroy_parks reaches parks, false after ms.
 * These knobs and counters are system-wide: a program that uses them is
 * is_exclusive.
 */
#define	DQT_HOOK_VM_HOLD	"debug.dq.vm_hold_pause"
#define	DQT_HOOK_DESTROY_PASS	"debug.dq.destroy_pass_pause"
#define	DQT_HOOK_DESTROY_ENDING	"debug.dq.destroy_ending_pause"
#define	DQT_HOOK_ASYNC_POST_COPY "debug.dq.async_post_copy_pause"
#define	DQT_HOOK_SETATTR_APPLY	"debug.dq.setattr_apply_pause"
#define	DQT_HOOK_GETATTR_APPLY	"debug.dq.getattr_apply_pause"
#define	DQT_HOOK_SETIDENT_APPLY	"debug.dq.setident_apply_pause"
#define	DQT_HOOK_WRITE_APPLY	"debug.dq.write_apply_pause"
#define	DQT_HOOK_EXECDECIDE_SET	"debug.dq.execdecide_set_pause"
#define	DQT_HOOK_OWNER_PWD	"debug.dq.owner_pwd_pause"
#define	DQT_HOOK_EXEC_HOLD	"debug.dq.exec_hold_pause"
/* FK1: 1, 2 responsibility_set(2)'s third-party window; 3 the commit. */
#define	DQT_HOOK_FOLLOW		"debug.dq.follow_park"
/* SR-W: 1 a rename/link destination settled, before the redo. */
#define	DQT_HOOK_DEST		"debug.dq.dest_park"
#define	DQT_HOOK_JAIL_SOCKET	"debug.dq.jail_socket_park"
/* 1: a read(2) of a served file after its tests, before anything is posted. */
#define	DQT_HOOK_USABLE		"debug.dq.usable_pause"
/* 1: an observer's read(2), a record off its queue and not yet copied. */
#define	DQT_HOOK_OBSERVER_COPY	"debug.dq.observer_copy_pause"
/*
 * 1: the controller's read(2) of the queue, the head event marked as being
 * copied out and not yet copied (R2-2b).
 */
#define	DQT_HOOK_READ_COPY	"debug.dq.read_copy_pause"
/* A waited post before its first sleep for the answer (R2-3 M1 pin). */
#define	DQT_HOOK_WAIT_ENTER	"debug.dq.wait_enter_pause"
void	dqt_hook_arm(const char *knob, u_int point);
bool	dqt_hook_wait(const char *knob, uint64_t parked, int ms);
void	dqt_hook_release(const char *knob);
void	dqt_hooks_cleanup(void);
uint64_t dqt_counter(const char *name);
bool	dqt_park_wait(uint64_t parks, int ms);
/*
 * debug.dq.waits_woken: decisions of answer waits on an unanswered event
 * (given up, or waiting on), counted as made (R2-2b).  dqt_woken_wait
 * blocks until it reaches count, false after ms.
 */
bool	dqt_woken_wait(uint64_t count, int ms);
/* Fails, never skips, when the queue device is absent or refuses. */
int	dqt_open_queue(void);
void	dqt_init(struct dqt_ctl *c);		/* queue + 1 reader thread */
void	dqt_init_manual(struct dqt_ctl *c);	/* queue, no reader thread */
void	dqt_start(struct dqt_ctl *c, int nreaders);
void	dqt_stop(struct dqt_ctl *c)
	    __requires_unlocked(c->mtx);		/* join the readers */
void	dqt_close_queue(struct dqt_ctl *c)
	    __requires_unlocked(c->mtx);	/* readers stopped, queue closed */
void	dqt_fini(struct dqt_ctl *c)
	    __requires_unlocked(c->mtx);		/* everything */

/*
 * The recorded state above is written by the reader threads under mtx;
 * a test reads it between dqt_lock and dqt_unlock, and calls no other
 * dqt_ routine in between.  An array entry counted under the lock (held[i]
 * for i < nheld, rs[i] for i < nrs and so on) is complete and never
 * rewritten, so it may be read after a locked wait or search returned it.
 */
void	dqt_lock(struct dqt_ctl *c) __locks_exclusive(c->mtx)
	    __requires_unlocked(c->mtx);
void	dqt_unlock(struct dqt_ctl *c) __unlocks(c->mtx);
/* The number of records of op seen, read under the lock. */
unsigned dqt_events(struct dqt_ctl *c, uint32_t op)
	    __requires_unlocked(c->mtx);

/*
 * The controller's settings, changed under the lock while it runs.
 * dqt_resolve_fail: a RESOLVE whose path contains match (NULL keeps the
 * current one, "" clears it) is answered error.  dqt_resolve_hold: one
 * whose path contains match, or whose op is op (0: none), is held.
 * dqt_resolve_errno: every RESOLVE of op is answered error (0: PASS).
 */
void	dqt_set_order(struct dqt_ctl *c, enum dqt_order order)
	    __requires_unlocked(c->mtx);
void	dqt_set_reply_delay(struct dqt_ctl *c, int ms)
	    __requires_unlocked(c->mtx);
void	dqt_resolve_fail(struct dqt_ctl *c, const char *match, int error)
	    __requires_unlocked(c->mtx);
void	dqt_resolve_hold(struct dqt_ctl *c, const char *match, uint32_t op)
	    __requires_unlocked(c->mtx);
void	dqt_resolve_errno(struct dqt_ctl *c, uint32_t op, int error)
	    __requires_unlocked(c->mtx);
/*
 * An object's answer to its write-path events (WRITE, SETATTR, FSYNC,
 * locks and the rest after READ), and to READ (0: the bytes).
 */
void	dqt_object_serve_errno(struct dqt_ctl *c, struct dqt_object *o,
	    int error)
	    __requires_unlocked(c->mtx);
void	dqt_object_read_errno(struct dqt_ctl *c, struct dqt_object *o,
	    int error)
	    __requires_unlocked(c->mtx);

void	dqt_pause(struct dqt_ctl *c)
	    __requires_unlocked(c->mtx);
void	dqt_resume(struct dqt_ctl *c)
	    __requires_unlocked(c->mtx);
void	dqt_hold(struct dqt_ctl *c, bool hold)
	    __requires_unlocked(c->mtx);

/* The oracle: a real file of these bytes in the test's work directory. */
int	dqt_make_oracle(const char *name, const void *data, size_t len,
	    char *path, size_t pathlen);
void	dqt_ident_of(int fd, const char *path, struct dq_ident_file *ident,
	    struct stat *st, struct statfs *sfs);
void	dqt_fill(unsigned char *buf, size_t len, unsigned seed);

/* Mint an object presenting the oracle's identity and serving data. */
struct dqt_object *dqt_mint(struct dqt_ctl *c, int oracle_fd,
	    const char *path, const void *data, size_t len,
	    const struct dq_policy *pol)
	    __requires_unlocked(c->mtx);
struct dqt_object *dqt_mint_ident(struct dqt_ctl *c,
	    const struct dq_ident_file *ident, const struct dq_policy *pol,
	    const void *data, size_t len)
	    __requires_unlocked(c->mtx);
struct dqt_object *dqt_mint_ident_flags(struct dqt_ctl *c,
	    const struct dq_ident_file *ident, const struct dq_policy *pol,
	    uint32_t mflags, const void *data, size_t len)
	    __requires_unlocked(c->mtx);
/*
 * Mint an object served from a backing file through dq_serve_file(): the
 * identity is the backing file's at path, pol NULL is the write-serving
 * policy (dp_write = DQ_EVENT) and mflags DQ_MINT_F_WRITE makes the
 * descriptor writable.  The object owns a lock state; dqt_fini destroys it.
 */
struct dqt_object *dqt_mint_backing(struct dqt_ctl *c, int backing_fd,
	    const char *path, const struct dq_policy *pol, uint32_t mflags)
	    __requires_unlocked(c->mtx);
/* dq_policy_default() with dp_write = DQ_EVENT. */
void	dqt_policy_write(struct dq_policy *pol);
/* dqt_make_oracle, reopened O_RDWR: a backing file or a writable oracle. */
int	dqt_make_rw(const char *name, const void *data, size_t len,
	    char *path, size_t pathlen);

/*
 * The write-path fixture: a controller, an object served from the file
 * "backing" (at backing_path) and, when oracle_path is not NULL, a second
 * file "oracle" with the same bytes, both O_RDWR.  dqt_fixture_fini fails
 * the case on a reply the controller could not deliver, then frees all.
 */
struct dqt_fixture {
	struct dqt_ctl	 c;
	struct dqt_object *o;
	int		 backing;
	int		 oracle;	/* -1 without one */
};
void	dqt_fixture_init(struct dqt_fixture *f, const void *data, size_t len,
	    char *backing_path, char *oracle_path, const struct dq_policy *pol,
	    uint32_t mflags);
void	dqt_fixture_fini(struct dqt_fixture *f);
/* The object minted with id, or NULL; with the lock held (the reader). */
struct dqt_object *dqt_object_by_id(struct dqt_ctl *c, uint64_t id)
	    __requires_exclusive(c->mtx);

/*
 * Requesters.  fn runs in a forked child and fills result (resultlen bytes),
 * which the parent receives over a pipe whose write end only the child
 * holds: a child that dies is seen at once, never as a timeout.  A result
 * is trusted only whole; dqt_wait zeroes a short one, and fails when a
 * child exited 0 without sending it.
 *
 * dqt_run_child spawns and collects; dqt_collect requires a clean exit
 * (status 0).  dqt_wait returns the wait status for a test that expects
 * the child to die, and must check it.
 *
 * The child's result buffer is the size the spawn names, and never less
 * than DQT_RESULT_MAX (what every child had before; a requester's fn may
 * fill that much whatever its caller collects): dqt_spawn_n and
 * dqt_attach_spawn_n take the caller's sizeof its result, the _run
 * helpers pass theirs, dqt_spawn and dqt_attach_spawn name none.  A wait
 * whose resultlen is larger than the spawn's buffer fails.
 * dqt_spawn_typed() names the result by its type, so a requester whose
 * fn fills a type larger than DQT_RESULT_MAX gets room for it (review L8).
 * A child writes its whole buffer, and the parent reads resultlen and
 * then closes: a _n spawn should be sized to what its wait collects, or a
 * buffer above the pipe's capacity blocks the child, which then dies of
 * SIGPIPE (review L7).
 */
#define	DQT_RESULT_MAX		4096
#define	DQT_EXIT_NORESULT	3	/* the result could not be sent */
#define	DQT_EXIT_NOGO		2	/* no go byte arrived */
typedef void (*dqt_child_fn)(void *arg, void *result);
struct dqt_child {
	pid_t		 pid;
	int		 pipefd;
	size_t		 resultlen;	/* the child's result buffer */
};
void	dqt_spawn(struct dqt_child *ch, dqt_child_fn fn, void *arg);
void	dqt_spawn_n(struct dqt_child *ch, dqt_child_fn fn, void *arg,
	    size_t resultlen);
#define	dqt_spawn_typed(ch, fn, arg, type) \
	dqt_spawn_n((ch), (fn), (arg), sizeof(type))
int	dqt_wait(struct dqt_child *ch, void *result, size_t resultlen);
void	dqt_collect(struct dqt_child *ch, void *result, size_t resultlen);
void	dqt_run_child(dqt_child_fn fn, void *arg, void *result,
	    size_t resultlen);
/* Read until len bytes, EOF or an error; returns the bytes read. */
size_t	dqt_read_full(int fd, void *buf, size_t len);
/* "exit N" or "signal N" for a wait status. */
const char *dqt_status_str(int status, char *buf, size_t len);
/* Fail unless status is a normal exit with 0. */
void	dqt_require_exit0(int status, const char *what);
/*
 * Run fn(arg, res) in a pdfork child that closes q, changes to uid unless
 * it is (uid_t)-1 (before the attach: an attached process cannot), and is
 * attached to q when attach is set before it starts.  The child's
 * nres ints come back over a pipe; a child that exits without them, or
 * not with 0, fails the case.
 */
typedef void (*dqt_int_fn)(void *arg, int *res);
void	dqt_run_ints(int q, dqt_int_fn fn, void *arg, int *res, int nres,
	    uid_t uid, bool attach);

/*
 * An idle target behind a process descriptor (pdrfork with rfflags when
 * not 0, else pdfork with pdflags; a child sharing the table keeps the
 * write end of go, which is the parent's too).  The child runs prep(arg)
 * first when given (its nonzero return is the child's exit status:
 * entering a jail, giving up root) and reports it, then waits for one
 * byte on go; dqt_idle_spawn returns once that report is in.  Without
 * exec_path the child then exits 0; with one it execs exec_path exec_arg,
 * and exits 4 when go is closed without the byte.  dqt_idle_exec sends the byte and waits
 * (30 s) until the child has exec'd; dqt_idle_end ends it in any state.
 */
struct dqt_idle {
	pid_t		 pid;
	int		 pd;
	int		 go[2];
};
typedef int (*dqt_idle_prep)(void *arg);
void	dqt_idle_spawn(struct dqt_idle *s, int rfflags, int pdflags,
	    const char *exec_path, const char *exec_arg, dqt_idle_prep prep,
	    void *arg);
void	dqt_idle_exec(struct dqt_idle *s);
void	dqt_idle_end(struct dqt_idle *s);

/* A system call result: return value and errno. */
struct dqt_rr {
	long		 rv;
	int		 err;
};

/*
 * Record a call's result in a struct dqt_rr: errno is cleared first, and
 * kept only when the call returned -1.
 */
#define	DQT_RR(rr, call) do {						\
	errno = 0;							\
	(rr).rv = (long)(call);						\
	(rr).err = (rr).rv == -1 ? errno : 0;				\
} while (0)
/* A call's errno, or 0 when it did not return -1. */
#define	DQT_ERRNO_OF(call)	((call) == -1 ? errno : 0)
/* The call fails with -1 and errno want (captured before any check). */
#define	DQT_CHECK_REFUSED(call, want) do {				\
	long _dqt_rv;							\
	int _dqt_err;							\
									\
	errno = 0;							\
	_dqt_rv = (long)(call);						\
	_dqt_err = errno;						\
	ATF_CHECK_EQ_MSG(-1, _dqt_rv, "%s returned %ld", #call, _dqt_rv);\
	ATF_CHECK_EQ_MSG((want), _dqt_err, "%s: errno %d want %d", #call,\
	    _dqt_err, (want));						\
} while (0)

/* errno values with their names; strerror(3) shares one buffer. */
#define	DQT_CHECK_ERRNO(want, got, what) do {				\
	char _ws[64], _gs[64];						\
	int _w = (want), _g = (got);					\
	(void)strerror_r(_w, _ws, sizeof(_ws));				\
	(void)strerror_r(_g, _gs, sizeof(_gs));				\
	ATF_CHECK_EQ_MSG(_w, _g, "%s: want %d (%s), got %d (%s)",	\
	    (what), _w, _ws, _g, _gs);					\
} while (0)

/* A dqt_child_fn: read(2) once, up to len (at most 4096) bytes of fd. */
struct dqt_read_arg {
	int		 fd;
	size_t		 len;
};
void	dqt_child_read(void *arg, void *result);	/* result: dqt_rr */

/*
 * Positive fences, for a test that asserts something did not happen.
 * dqt_fence: a child reads one byte of a sentinel object and the
 * controller sees that READ; the queue is FIFO and the reader handles a
 * batch in order, so every record posted before the child's read (by any
 * process, synchronously) has been recorded.  It needs one reader thread
 * that is not paused.  dqt_close_fence: a fresh sentinel with CLOSE events
 * is closed and its CLOSE seen.  It orders only CLOSEs of objects with no
 * pages, async I/O or mappings in flight: the destroy task of such an
 * object waits for them to settle (dq_object_destroy_task, dq_async.c),
 * and the sentinel, which has none, can overtake it.  Pair it with the
 * object count (ds2_objects_live): an object still counted has posted no
 * CLOSE, and one no longer counted has retired and posts no other.
 */
void	dqt_fence(struct dqt_ctl *c)
	    __requires_unlocked(c->mtx);
void	dqt_close_fence(struct dqt_ctl *c)
	    __requires_unlocked(c->mtx);

/* Controller-side waits and queries; every wait has a monotonic deadline. */
int64_t	dqt_now_ms(void);		/* CLOCK_MONOTONIC, in ms */
/* FNV-1a of len bytes: a child sends a digest, not the bytes it read. */
uint64_t dqt_digest(const void *p, size_t len);
/* cond(c, a, b), called with c->mtx held, until it holds or ms pass. */
typedef bool (*dqt_cond_fn)(struct dqt_ctl *c, uintptr_t a, uintptr_t b);
bool	dqt_wait_cond(struct dqt_ctl *c, dqt_cond_fn cond, uintptr_t a,
	    uintptr_t b, int ms)
	    __requires_unlocked(c->mtx);
bool	dqt_wait_events(struct dqt_ctl *c, uint32_t op, unsigned n, int ms)
	    __requires_unlocked(c->mtx);
bool	dqt_wait_held(struct dqt_ctl *c, int n, int ms)
	    __requires_unlocked(c->mtx);
bool	dqt_wait_interrupts(struct dqt_ctl *c, int n, int ms)
	    __requires_unlocked(c->mtx);
/*
 * Terminal records of object: op (DQ_OP_CLOSE or DQ_OP_RELEASE) with
 * mapped DQT_TERM_ANY, DQT_TERM_PLAIN (no DQ_EVENT_F_MAPPED) or
 * DQT_TERM_MAPPED.  dqt_term_count counts those seen; dqt_wait_term waits
 * until n have been, false after ms.
 */
#define	DQT_TERM_ANY		0
#define	DQT_TERM_PLAIN		1
#define	DQT_TERM_MAPPED		2
unsigned dqt_term_count(struct dqt_ctl *c, uint64_t object, uint32_t op,
	    int mapped)
	    __requires_unlocked(c->mtx);
bool	dqt_wait_term(struct dqt_ctl *c, uint64_t object, uint32_t op,
	    int mapped, unsigned n, int ms)
	    __requires_unlocked(c->mtx);
/* Wait until the object has seen n LOCK bodies. */
bool	dqt_wait_locks(struct dqt_ctl *c, struct dqt_object *o, int n, int ms)
	    __requires_unlocked(c->mtx);
void	dqt_stats(struct dqt_ctl *c, struct dq_stats *st)
	    __requires_unlocked(c->mtx);
void	dqt_stats2(struct dqt_ctl *c, struct dq_stats2 *st)
	    __requires_unlocked(c->mtx);
void	dqt_msleep(int ms);
/*
 * Wait until a thread of pid sleeps on the wait channel message wmesg (a
 * requester blocked where the test needs it, instead of a fixed sleep).
 * No ATF call: a forked supervisor may use it.
 */
bool	dqt_wait_wmesg(pid_t pid, const char *wmesg, int ms);
/*
 * Sleeps as events (dqt_sleepwatch.c): dtrace(1) reports each sleep on
 * wmesg by the test process or a descendant, as the sleeper's pid_t on the
 * descriptor fd (poll(2) it with others; end of file once dtrace exited).
 * start returns 0 once the probes are enabled; next reads until pid
 * sleeps there, any until anyone does; both are false at end of file.
 * next_before is next that is also false once the descriptor until polls
 * readable or hung up (pid's process descriptor, or a pipe pid closes when
 * it stops waiting), so a sleep that can no longer come fails the wait
 * instead of hanging it.  stop ends dtrace and the reader.  No ATF call.
 */
struct dqt_sleepwatch {
	pid_t		pid;
	FILE		*out;
	int		fd;
	int		wfd;
	pthread_t	thr;
	bool		running;
};
int	dqt_sleepwatch_start(struct dqt_sleepwatch *w, const char *wmesg);
bool	dqt_sleepwatch_next(struct dqt_sleepwatch *w, pid_t pid);
bool	dqt_sleepwatch_next_before(struct dqt_sleepwatch *w, pid_t pid,
	    int until);
bool	dqt_sleepwatch_any(struct dqt_sleepwatch *w, pid_t *pidp);
/* Read and forget every sleep reported so far. */
void	dqt_sleepwatch_drain(struct dqt_sleepwatch *w);
void	dqt_sleepwatch_stop(struct dqt_sleepwatch *w);
/* The kernel's wait channel messages a test waits for (dq_queue.c). */
#define	DQT_WMESG_REPLY		"dqwait"	/* waiting for a reply */
#define	DQT_WMESG_LOCK		"dqlock"	/* waiting for a LOCK's reply */
#define	DQT_WMESG_INFLIGHT	"dqinfl"	/* the in-flight bound */
/* Poll the queue's statistics until pred(st, arg) holds or ms elapse. */
typedef bool (*dqt_stats_pred)(const struct dq_stats *st, uintptr_t arg);
/* A dqt_stats_pred: at least arg events queued (ds_queue_current). */
bool	dqt_pred_current(const struct dq_stats *st, uintptr_t n);
bool	dqt_wait_stats(struct dqt_ctl *c, dqt_stats_pred pred, uintptr_t arg,
	    int ms)
	    __requires_unlocked(c->mtx);

/*
 * A controller thread handing every record of q to handler through
 * dq_dispatch() (dqt_server.c).  The queue is made non-blocking.  A
 * handler may close the queue and call dqt_server_stop_async; the thread
 * then ends, and dqt_server_stop joins it.
 */
struct dqt_server {
	int		 q;
	dq_handler_t	 handler;
	void		*arg;
	pthread_t	 thr;
	_Atomic(bool)	 stop;
	bool		 running;
	int		 wake[2];
	int		 error;		/* why the thread ended early, or 0 */
};
void	dqt_server_start(struct dqt_server *sv, int q, dq_handler_t handler,
	    void *arg);
void	dqt_server_stop_async(struct dqt_server *sv);
/* Joins the thread; returns the errno that ended it early, or 0. */
int	dqt_server_stop(struct dqt_server *sv);

/*
 * Serve q in the calling thread: hand every record to handle(ev, arg)
 * until done(arg) holds (checked before each wait; NULL: never) or, when
 * pd is not -1, until that process has exited and its last records are
 * read.  Each wait for a record is bounded by ms.  The queue is made
 * non-blocking.  Returns 0, ETIMEDOUT when a wait ran out, or the errno
 * of a failed poll or read.  No ATF call: a forked supervisor may use it.
 */
typedef bool (*dqt_done_fn)(void *arg);
typedef void (*dqt_event_fn)(const struct dq_event *ev, void *arg);
int	dqt_serve_until(int q, int pd, dqt_done_fn done, dqt_event_fn handle,
	    void *arg, int ms);

/*
 * A descriptor over a UNIX domain socket (SCM_RIGHTS) with one byte of
 * data, for requesters (no ATF call).  dqt_send_fd returns 0 or -1;
 * dqt_recv_fd returns the descriptor, or -1 with errno set (EBADMSG for a
 * message without exactly one descriptor).
 */
int	dqt_send_fd(int sock, int fd);
int	dqt_recv_fd(int sock);
int	dqt_recv_fd_flags(int sock, int flags);	/* recvmsg(2) flags */

/*
 * Copy a program installed beside the tests (srcdir: the foreign-ABI
 * programs the Makefile builds) into the work directory as name, mode
 * 0755.  A missing program is a failure.
 */
void	dqt_copy_helper(const atf_tc_t *tc, const char *prog,
	    const char *name);

/*
 * A private fdescfs instance at DQT_FDESC_DIR in the test's work directory
 * (as tests/sys/file/fsetattr_test.c mounts one): the guest may not mount
 * fdescfs on /dev/fd.  option is an extra mount option ("rdlnk") or NULL;
 * the test's ATF cleanup calls dqt_umount_fdesc.
 */
#define	DQT_FDESC_DIR		"fdesc"
void	dqt_mount_fdesc(const char *option);
void	dqt_umount_fdesc(void);
bool	dqt_sysctl_get_uint(const char *name, u_int *value);
void	dqt_sysctl_set_uint(const char *name, u_int value);

/*
 * Global state a case changes (dqt_sysctl.c).  The body saves the value it
 * finds into its work directory before changing it (only the first save of
 * a name counts, so it is the original); the case is ATF_TC_WITH_CLEANUP
 * and its cleanup restores that value.  The restore routines make no ATF
 * calls and do nothing for a name that was never saved.
 *
 * A fault-injection counter (debug.dq.fail_*, debug.dqres.*) is armed only
 * from 0, checked consumed (0 again) at the end of the body, and disarmed
 * by the cleanup: an unconsumed count fails some later, unrelated queue.
 * dqt_knob_save is for a counter that a controller thread arms itself at
 * the right moment: it checks the counter is 0 and saves it.
 */
void	dqt_sysctl_save(const char *name);
void	dqt_sysctl_save_set_uint(const char *name, u_int value);
void	dqt_sysctl_save_set_int(const char *name, int value);
bool	dqt_sysctl_restore(const char *name);
void	dqt_knob_save(const char *name);
void	dqt_knob_arm(const char *name, u_int n);
void	dqt_knob_check_consumed(const char *name);
void	dqt_knob_disarm(const char *name);
/* The mode of a file, such as /dev/dq. */
void	dqt_mode_save_set(const char *file, mode_t mode);
bool	dqt_mode_restore(const char *file);

/* Field-by-field oracle comparisons (ATF_CHECK_EQ_MSG per field). */
void	dqt_check_stat_eq(const struct stat *served, const struct stat *want);
void	dqt_check_statfs_eq(const struct statfs *served,
	    const struct statfs *want);

/*
 * Pages.  dqt_touch reads (or writes wval, then reads) one byte of a
 * mapping and returns 0, or the signal (SIGBUS, SIGSEGV) the access
 * raised; for single-threaded requesters only.  dqt_sync is a pair of
 * pipes for lock-step between the test and one requester: the child posts
 * on toparent[1] and waits on tochild[0], the test the reverse.
 */
int	dqt_touch(volatile unsigned char *p, bool write, unsigned char wval,
	    unsigned char *val);
struct dqt_sync {
	int		 tochild[2];
	int		 toparent[2];
};
void	dqt_sync_init(struct dqt_sync *s);
void	dqt_sync_post(int fd);
bool	dqt_sync_wait(int fd, int ms);

/*
 * Resolution.  dqt_attach_spawn pdforks a requester, attaches it to
 * the controller's queue before it runs fn (a child that has not exec'd,
 * holding no queue descriptor: no child has one), and returns its
 * process descriptor; dqt_attach_wait collects the result and returns the
 * exit status, under dqt_wait's rules; dqt_attach_collect requires a clean
 * exit and dqt_attach_run does the whole round trip.  dqt_find_resolve
 * returns the index (from `from`) of the first recorded RESOLVE whose path
 * or second path contains match, of op (0: any), or -1; dqt_count_resolve
 * counts them.
 */
struct dqt_achild {
	pid_t		 pid;
	int		 pd;
	int		 pipefd;
	size_t		 resultlen;	/* the child's result buffer */
};
void	dqt_attach_spawn(struct dqt_ctl *c, struct dqt_achild *ch,
	    dqt_child_fn fn, void *arg)
	    __requires_unlocked(c->mtx);
void	dqt_attach_spawn_n(struct dqt_ctl *c, struct dqt_achild *ch,
	    dqt_child_fn fn, void *arg, size_t resultlen)
	    __requires_unlocked(c->mtx);
int	dqt_attach_wait(struct dqt_achild *ch, void *result, size_t resultlen);
void	dqt_attach_collect(struct dqt_achild *ch, void *result,
	    size_t resultlen);
void	dqt_attach_run(struct dqt_ctl *c, dqt_child_fn fn, void *arg,
	    void *result, size_t resultlen);
int	dqt_find_resolve(struct dqt_ctl *c, const char *match, uint32_t op,
	    int from)
	    __requires_unlocked(c->mtx);
int	dqt_count_resolve(struct dqt_ctl *c, const char *match, uint32_t op)
	    __requires_unlocked(c->mtx);
/* Copies, under the lock, of the i-th held event's id and RESOLVE record. */
uint64_t dqt_held_id(struct dqt_ctl *c, int i)
	    __requires_unlocked(c->mtx);
void	dqt_resolve_at(struct dqt_ctl *c, int i, struct dqt_resolve_seen *rs)
	    __requires_unlocked(c->mtx);

#endif /* !_DQT_H_ */
