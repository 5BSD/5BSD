/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * The coalition core in base (kernel-identity-and-coalitions.md section 5,
 * slice C1): the process side of a coalition.  A process belongs to at most
 * one coalition, from the fork that linked it (inherited from its parent) or
 * from a first ENLIST or JOIN made before its first exec, until it is
 * reaped.  It never changes coalition.  The capability plane
 * (mac_capability_coalition(4)) embeds a struct coalition_core in each
 * coalition and owns every descriptor operation and non-process member.
 */

#ifndef _SYS_COALITION_H_
#define	_SYS_COALITION_H_

#include <sys/types.h>

#ifdef _KERNEL

#include <sys/_lock.h>
#include <sys/_mutex.h>
#include <sys/queue.h>
#include <sys/resource.h>

struct proc;
struct thread;

/*
 * Core states (5.3).  ACTIVE takes members.  TERMINATE_REQUESTED takes
 * none: fork answers EAGAIN, ENLIST and JOIN answer ESHUTDOWN, and a fork
 * admitted while ACTIVE whose link comes later kills its child at link.
 * TERMINATED: no live process member and no admitted fork remains.  The
 * coalition is freed (REAPED) when its last reference is dropped; a zombie
 * member holds one until it is reaped.
 */
#define	COALITION_CORE_ACTIVE			0
#define	COALITION_CORE_TERMINATE_REQUESTED	1
#define	COALITION_CORE_TERMINATED		2

/*
 * Locks: cc_mtx guards every field marked (m).  Order: the plane's co_sx,
 * then PROC_LOCK, then cc_mtx.  cc_mtx is a leaf: nothing is acquired and
 * no signal is sent while it is held.  (i) is immutable after
 * coalition_core_init(); (r) is written once under the plane's nest lock
 * and read without a lock afterwards.
 */
struct coalition_core {
	struct mtx	cc_mtx;
	TAILQ_HEAD(, proc) cc_procs;	/* (m) live members, walk order */
	u_int		cc_refcount;	/* refcount(9) */
	u_int		cc_state;	/* (m) COALITION_CORE_* */
	u_int		cc_live;	/* (m) members not past exit_resources */
	u_int		cc_zombies;	/* (m) exited members not yet reaped */
	u_int		cc_pending_forks; /* (m) admitted, not yet linked */
	int		cc_walk_sig;	/* (m) signal of the newest walk */
	uint64_t	cc_walk_epoch;	/* (m) newest walk */
	uint64_t	cc_id;		/* (i) permanent id, never 0 */
	pid_t		cc_leader_pid;	/* (m) process leader, 0 = none */
	uint64_t	cc_leader_uniqueid; /* (m) its p_uniqueid, 0 = none */
	uint64_t	cc_tasks_started; /* (m) members linked so far */
	uint64_t	cc_tasks_exited; /* (m) members past exit_resources */
	struct rusage	cc_ru;		/* (m) reaped members' own counters */
	/* (m) reaped members' own rux_runtime and statclock ticks */
	uint64_t	cc_runtime;
	uint64_t	cc_uticks;
	uint64_t	cc_sticks;
	uint64_t	cc_iticks;
	/*
	 * The responsible edge (COALITION_OP_SET_RESPONSIBLE): cc_responsible
	 * holds a reference dropped when this core is freed; NULL with
	 * cc_responsible_id == cc_id is a self-root; cc_responsible_id 0 is
	 * unset.  (r)
	 */
	struct coalition_core *cc_responsible;
	uint64_t	cc_responsible_id;
};

/* Plane callbacks; each is called with no lock held. */
#define	COALITION_CORE_ADDED	1	/* a forked child was linked */
#define	COALITION_CORE_EXITED	2	/* a member passed exit_resources */
#define	COALITION_CORE_UNDONE	3	/* an admitted fork failed */

struct coalition_core_ops {
	/* The last reference is gone: free the container of cc. */
	void	(*cco_free)(struct coalition_core *cc);
	/* Membership or counts changed (COALITION_CORE_*). */
	void	(*cco_notify)(struct coalition_core *cc, int what);
	/* The process leader is exiting: terminate the coalition. */
	void	(*cco_leader_exit)(struct coalition_core *cc);
};

/* Snapshot for the plane's STAT and cleanup replies. */
struct coalition_core_counts {
	u_int		ccc_state;
	u_int		ccc_live;
	u_int		ccc_zombies;
	u_int		ccc_pending_forks;
	pid_t		ccc_leader_pid;
};

/* Usage of live and reaped members (COALITION_OP_RUSAGE). */
struct coalition_core_usage {
	uint32_t	ccu_nprocs;
	uint32_t	ccu_nthreads;
	uint32_t	ccu_zombies;
	uint64_t	ccu_rss_bytes;
	uint64_t	ccu_vsz_bytes;
	uint64_t	ccu_user_usec;
	uint64_t	ccu_sys_usec;
	uint64_t	ccu_inblock;
	uint64_t	ccu_oublock;
	uint64_t	ccu_majflt;
	uint64_t	ccu_minflt;
	uint64_t	ccu_tasks_started;
	uint64_t	ccu_tasks_exited;
};

/* What kinfo_proc, OES and dq(4) report about a process's coalition. */
struct coalition_info {
	uint64_t	ci_id;
	uint64_t	ci_responsible_id;
	pid_t		ci_leader_pid;
	pid_t		ci_responsible_leader_pid;
};

void	coalition_core_register(const struct coalition_core_ops *ops);
void	coalition_core_init(struct coalition_core *cc);
void	coalition_core_ref(struct coalition_core *cc);
void	coalition_core_rel(struct coalition_core *cc);

/* Process membership (kern_coalition.c). */
int	coalition_core_enlist(struct coalition_core *cc, struct proc *p);
int	coalition_core_join(struct coalition_core *cc, struct thread *td);
bool	coalition_core_request_terminate(struct coalition_core *cc);
bool	coalition_core_active(struct coalition_core *cc);
void	coalition_core_walk(struct coalition_core *cc, int sig);
void	coalition_core_counts(struct coalition_core *cc,
	    struct coalition_core_counts *out);
void	coalition_core_usage(struct coalition_core *cc,
	    struct coalition_core_usage *out);
int	coalition_core_set_leader(struct coalition_core *cc, struct proc *p);
void	coalition_core_clear_leader(struct coalition_core *cc);
int	coalition_core_of_proc(struct proc *p, struct coalition_core **ccp);
bool	coalition_proc_info(struct proc *p, struct coalition_info *out);

/* Fork, exit and reap (kern_fork.c, kern_exit.c). */
int	coalition_fork_admit(struct proc *p1, struct coalition_core **ccp);
void	coalition_fork_undo(struct coalition_core *cc);
void	coalition_fork_link(struct proc *p1, struct proc *p2,
	    struct coalition_core *admitted);
void	coalition_fork_done(struct proc *p2);
void	coalition_proc_exit(struct proc *p);
void	coalition_proc_exit_resources(struct proc *p);
void	coalition_proc_reap(struct proc *p);

#endif /* _KERNEL */

#endif /* !_SYS_COALITION_H_ */
