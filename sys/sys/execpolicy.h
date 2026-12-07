/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * The exec hold (capability-broker-rules.md 4.2): the point where an exec
 * is paused after every MAC check and before the point of no return, so
 * that a decision phase (dq(4)'s exec guard, and an attached process's own
 * supervisor) can decide it, and commit what it decided immediately before
 * the old address space is destroyed.  The kernel core owns the phase slots, the admission wait and
 * the caps on held execs; a phase owns its decision.
 *
 * With no phase active an exec pays one load in exec_alloc_args(), and one
 * load and one store in the ELF activator.
 */

#ifndef _SYS_EXECPOLICY_H_
#define	_SYS_EXECPOLICY_H_

#ifdef _KERNEL

#include <sys/types.h>

#define	EXEC_HOLD_PHASE_AUTHORIZE	0	/* reserved: OES (OM-4) */
#define	EXEC_HOLD_PHASE_GUARD		1	/* dq(4): the exec guard */
#define	EXEC_HOLD_PHASE_BROKER		2	/* dq(4): an attached process's
						   own supervisor
						   (DQ_QF_EXECDECIDE) */
#define	EXEC_HOLD_NPHASES		3

/* What the ELF activator knows about the image at the decision. */
#define	EXEC_ELF_DYN			0x0001	/* ET_DYN */
#define	EXEC_ELF_INTERP			0x0002	/* has PT_INTERP */
#define	EXEC_ELF_FCTL			0x0004	/* has a feature-control note */
#define	EXEC_ELF_WXNEEDED		0x0008	/* NT_FREEBSD_FCTL_WXNEEDED */
struct exec_elf_facts {
	uint16_t	e_type;
	uint16_t	e_machine;
	uint32_t	flags;			/* EXEC_ELF_* */
	uint32_t	fctl0;
	int32_t		osrel;
	const char	*interp;		/* PT_INTERP, or NULL */
};

struct image_args;
struct image_params;
struct sysentvec;
struct thread;

/*
 * A decision phase.  eho_decide runs in the exec'ing thread with the image
 * unlocked and no lock held; it may sleep and must not change the process.
 * It sets *keepp when it recorded something to commit or to report, which
 * keeps the phase's slot reference in imgp until exec_hold_drop().  Only a
 * kept phase sees eho_commit (immediately before exec_new_vmspace; on an
 * error the process is unchanged and the exec fails with it), eho_result
 * (once, with the exec's outcome) and eho_drop (always, last).
 * eho_admit_wants says, without a lock and without sleeping, whether the
 * phase may hold the calling thread's next exec at all: admission reserves
 * room only for an exec some active phase wants.  eho_admit_exempt
 * (optional) refines a want when the caps are full: the phase will not
 * hold this exec after all (whatever its image), so admission does not
 * make it wait for room; it must not sleep either.
 */
struct exec_hold_ops {
	int	(*eho_decide)(struct thread *, struct image_params *,
		    struct sysentvec *, const struct exec_elf_facts *,
		    bool *keepp);
	int	(*eho_commit)(struct thread *, struct image_params *);
	void	(*eho_result)(struct image_params *, int error);
	void	(*eho_drop)(struct image_params *);
	bool	(*eho_admit_wants)(struct thread *);
	bool	(*eho_admit_exempt)(struct thread *);
};

/* Phase slots: one registration each; EBUSY when taken. */
int	exec_hold_register(int phase, const struct exec_hold_ops *ops);
void	exec_hold_unregister(int phase);	/* clears, then drains */
/*
 * A registered phase asks to be consulted (true) or not (false): one
 * switch, for a phase with one owner (the guard's binding).
 */
void	exec_hold_set_active(int phase, bool active);
/*
 * Or, for a phase that many owners turn on (the queues with
 * DQ_QF_EXECDECIDE): a count of active references, delta +1 or -1; the
 * phase is consulted while it is not 0.  Called with no lock held.  A phase
 * uses one of the two, never both.
 */
void	exec_hold_ref_active(int phase, int delta);
bool	exec_hold_active(void);

/* The exec path (kern_exec.c, imgact_elf.c). */
int	exec_hold_admit(struct thread *td, struct image_args *args);
void	exec_hold_unreserve(struct image_args *args);	/* exec_free_args */
int	exec_hold(struct image_params *imgp, struct sysentvec *sv,
	    const struct exec_elf_facts *ex);
int	exec_hold_commit(struct image_params *imgp);
void	exec_hold_result(struct image_params *imgp, int error);
void	exec_hold_drop(struct image_params *imgp);

/*
 * For a phase that posts the exec and waits (decision row 13): the one
 * deadline of the exec, admission and hold together (absolute,
 * sbinuptime()), and the caps: admission reserved the room, the take
 * confirms it, refuses an exec whose admission reached the deadline
 * (EACCES), or reserves for an exec admission let through without room
 * (counted against the global cap at once, then waiting within the same
 * deadline for its buckets: EACCES at it or with the global cap full,
 * EINTR or ERESTART for a signal).  The room is given back by
 * exec_free_args(), when the exec lets go of its buffer.
 */
sbintime_t exec_hold_deadline(struct image_params *imgp);
int	exec_hold_take(struct image_params *imgp);

/*
 * Whether the guard's decisions are enforced.  Always true except on a
 * test kernel (options CAPABILITY_BROKER_TEST_PERMISSIVE) booted with
 * security.execguard.enforce=0.
 */
bool	execguard_enforced(void);

/*
 * The Veriexec floor (capability-broker-rules.md 4.3 item 3, the lg-3
 * floor for supervisors): 0 when mac_veriexec is absent or does not
 * enforce, or when vp has a checked fingerprint; EPERM otherwise.
 * mac_veriexec registers the check at its initialisation (it never
 * unloads).
 */
struct vnode;
int	execpolicy_veriexec_verified(struct vnode *vp, struct thread *td);
void	execpolicy_register_veriexec(int (*verified)(struct vnode *,
	    struct thread *));

#endif /* _KERNEL */

#endif /* !_SYS_EXECPOLICY_H_ */
