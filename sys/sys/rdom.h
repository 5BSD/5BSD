/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

#ifndef _SYS_RDOM_H_
#define	_SYS_RDOM_H_

#include <sys/types.h>
#include <sys/ioccom.h>

/*
 * Resource domains (rdom(4)): an identity and lifetime substrate.  Version 1
 * enforces nothing; every policy request is refused and RDOM_CAP_* stays 0.
 *
 * Every structure is fixed-size, carries no user address and is not
 * supported for 32-bit callers.  Operations are ioctls on /dev/rdom that name
 * resource-domain descriptors by number; the right each operation needs is
 * checked on the named descriptor (CAP_RDOM_*), not on the caller.
 */
#define	RDOM_VERSION		1
#define	RDOM_KEY_MAX		64
#define	RDOM_DEPTH_MAX		32

/* rdom_open.flags */
#define	RDOM_CREATE		0x1

/* rdom_state.state */
#define	RDOM_STATE_ALIVE	0
#define	RDOM_STATE_RETIRED	1

/* Enforcement feature bits: version 1 implements none. */
#define	RDOM_CAP_CPU_BANDWIDTH	0x1ULL
#define	RDOM_CAP_CPU_WEIGHT	0x2ULL
#define	RDOM_CAP_MEMORY		0x4ULL

/* rdom_policy.knob */
#define	RDOM_KNOB_CPU_BANDWIDTH	1
#define	RDOM_KNOB_CPU_WEIGHT	2
#define	RDOM_KNOB_MEMORY	3

/* RDOM_ROOT: a descriptor with every right for the root domain. */
struct rdom_root {
	uint32_t	version;
	uint32_t	size;
	int32_t		fd;		/* out */
	uint32_t	reserved0;
	uint64_t	boot[2];	/* out: boot identity */
	uint64_t	id;		/* out */
	uint64_t	reserved[2];
};

/*
 * RDOM_OPEN: open or create the child key of the domain parent_fd names
 * (CAP_RDOM_CONFIGURE; creation also needs PRIV_RDOM_CREATE).  The new
 * descriptor carries every right.  boot must be the boot identity.
 * expected_id, if not zero, makes the call open-only and ESTALE unless the
 * key still names exactly that identity.
 */
struct rdom_open {
	uint32_t	version;
	uint32_t	size;
	int32_t		parent_fd;
	int32_t		fd;		/* out */
	uint32_t	flags;
	uint32_t	key_len;
	uint64_t	boot[2];
	uint64_t	expected_id;
	uint64_t	id;		/* out */
	uint8_t		key[RDOM_KEY_MAX];
	uint64_t	reserved[2];
};

/* State of one domain (output only). */
struct rdom_state {
	uint64_t	boot[2];
	uint64_t	id;
	uint64_t	parent_id;	/* 0 for the root */
	uint64_t	prisons;	/* jails bound */
	uint64_t	handles;	/* open descriptors */
	uint64_t	children;	/* live child entries */
	uint64_t	capabilities;	/* RDOM_CAP_*, always 0 */
	uint32_t	state;		/* RDOM_STATE_* */
	uint32_t	depth;
	uint32_t	key_len;
	uint32_t	reserved0;
	uint8_t		key[RDOM_KEY_MAX];
	uint64_t	members;	/* processes in the domain, zombies
					   included; 0 for the root domain */
	uint64_t	reserved[1];
};

/* RDOM_INFO (CAP_RDOM_OBSERVE). */
struct rdom_info {
	uint32_t	version;
	uint32_t	size;
	int32_t		fd;
	uint32_t	reserved0;
	struct rdom_state state;	/* out */
};

/* RDOM_RETIRE (CAP_RDOM_DELETE): id must match, else ESTALE. */
struct rdom_retire {
	uint32_t	version;
	uint32_t	size;
	int32_t		fd;
	uint32_t	reserved0;
	uint64_t	boot[2];
	uint64_t	id;
	uint64_t	reserved[2];
};

/*
 * RDOM_NEXT (CAP_RDOM_OBSERVE): the next direct child with an id above
 * cursor, in id order; ENOENT ends.  cursor=0 starts.
 */
struct rdom_next {
	uint32_t	version;
	uint32_t	size;
	int32_t		fd;
	uint32_t	reserved0;
	uint64_t	cursor;		/* in/out */
	uint64_t	reserved[2];
	struct rdom_state state;	/* out */
};

/*
 * RDOM_POLICY (CAP_RDOM_CONFIGURE): version 1 has no policy.  A known knob
 * fails with EOPNOTSUPP, an unknown one with EINVAL.
 */
struct rdom_policy {
	uint32_t	version;
	uint32_t	size;
	int32_t		fd;
	uint32_t	knob;
	uint64_t	value;
	uint64_t	reserved[2];
};

#define	RDOM_ROOT	_IOWR('R', 200, struct rdom_root)
#define	RDOM_OPEN	_IOWR('R', 201, struct rdom_open)
#define	RDOM_INFO	_IOWR('R', 202, struct rdom_info)
#define	RDOM_RETIRE	_IOW('R', 203, struct rdom_retire)
#define	RDOM_NEXT	_IOWR('R', 204, struct rdom_next)
#define	RDOM_POLICY	_IOW('R', 205, struct rdom_policy)

#ifndef _KERNEL
#include <sys/cdefs.h>

__BEGIN_DECLS
int	rdom_join(int fd);
__END_DECLS
#endif

#ifdef _KERNEL
struct file;
struct proc;
struct prison;
struct rdom;
struct thread;

int	rdom_fd_get(struct thread *td, int fd, struct file **fpp);
int	rdom_prison_bind(struct prison *pr, struct file *fp);
uint64_t rdom_prison_id(struct prison *pr);
void	rdom_prison_release(struct prison *pr);

/*
 * Process membership.  p_rdom is the process's domain, NULL for the root
 * domain, and the process holds one count in the domain while it is set.
 */
void	rdom_member_inherit(struct rdom *rd);
void	rdom_member_release(struct rdom *rd);
uint64_t rdom_proc_id(struct proc *p);

/*
 * Moving a process into a domain, shared by rdom_join(2) and jail
 * attach: prepare decides and takes the count, commit publishes it under
 * PROC_LOCK, done drops the old domain's count after the lock, abort
 * returns an unpublished count.  rm_acq is non-NULL only between prepare
 * and commit.
 */
struct rdom_move {
	struct rdom	*rm_cur;	/* the domain decided on; NULL: root */
	struct rdom	*rm_acq;	/* the count taken, or NULL */
};
enum rdom_move_act {
	RDOM_MOVE_NONE,			/* already at or below the target */
	RDOM_MOVE_DEEPEN,
	RDOM_MOVE_REFUSE		/* not comparable */
};
enum rdom_move_act rdom_move_decide(struct rdom *cur, struct rdom *tgt);
int	rdom_move_prepare(struct proc *p, struct rdom *tgt,
	    struct rdom_move *rm);
int	rdom_move_commit(struct proc *p, struct rdom_move *rm,
	    struct rdom **oldp);
void	rdom_move_done(struct rdom *old);
void	rdom_move_abort(struct rdom_move *rm);
int	rdom_attach_preflight(struct proc *p, struct prison *ppr,
	    struct file *fp);

/*
 * Test-kernel fault injection (options RDOM_FAULT_INJECTION): pause points
 * and attach failure points.  The call sites are under the option.
 */
enum rdom_fi_pause {
	RDOM_FI_ATTACH_AFTER_ACQUIRE,
	RDOM_FI_ATTACH_BEFORE_COMMIT,
	RDOM_FI_ATTACH_AFTER_COMMIT,
	RDOM_FI_JOIN_AFTER_ACQUIRE,
	RDOM_FI_JOIN_BEFORE_STORE,
	RDOM_FI_RELEASE_BEFORE_LOCK,
	RDOM_FI_REAP_BEFORE_RELEASE,
	RDOM_FI_NPAUSE
};
enum rdom_fi_fail {
	RDOM_FI_FAIL_OSD = 1,
	RDOM_FI_FAIL_CPUSET = 2,
	RDOM_FI_FAIL_CHANGE_DIR = 3
};
void	rdom_faultinj_pause(enum rdom_fi_pause point);
int	rdom_faultinj_attach_fail(enum rdom_fi_fail point);
struct rdom *rdom_faultinj_commit_mismatch(struct rdom *cur);
#endif

#endif /* !_SYS_RDOM_H_ */
