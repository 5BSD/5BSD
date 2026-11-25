/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
#ifndef _SYS_CAP_AUTHORITY_H_
#define _SYS_CAP_AUTHORITY_H_

#include <sys/types.h>

/* Operations on cap_process(2); software identities are kernel-assigned. */
#define CAP_AUTH_ISSUER_CREATE 10
#define CAP_AUTH_ISSUE         11
#define CAP_AUTH_TOKEN_INFO    12
#define CAP_AUTH_INSTALL       13
#define CAP_AUTH_CLEAR         14
#define CAP_AUTH_INFO          15
#define CAP_AUTH_BIND          16
#define CAP_AUTH_REVOKE        17
#define CAP_AUTH_CONSTRAIN     18
#define CAP_AUTH_REGISTER_APP  19
#define CAP_AUTH_SET_LIBDIRS   20
#define CAP_AUTH_GET_LIBDIR    21
#define CAP_AUTH_BIND_INVOCATION 22
#define CAP_AUTH_LEASE_CREATE  23
#define CAP_AUTH_LEASE_BIND    24
#define CAP_AUTH_LEASE_CHECK   25
#define CAP_AUTH_CHECK_INVOCATION 26

#define CAP_AUTH_VERSION 1
#define CAP_AUTH_RETIRED_USER 1 /* Reserved wire value; issuance is rejected. */
#define CAP_AUTH_MANAGED 2

struct cap_authority_spec {
	uint32_t version;
	uint32_t kind;
	uint32_t uid;
	uint32_t reserved;
};

/* Fixed-width layout is shared by native and compat callers. */
struct cap_authority_info {
	uint64_t issuer;
	uint64_t identity;
	uint64_t generation;
	uint32_t kind;
	uint32_t uid;
	uint32_t valid;
	uint32_t consumed;
	uint32_t references;
	uint32_t revoked;
};

struct cap_authority_stamp {
	uint64_t issuer;
	uint64_t identity;
	uint64_t generation;
	uint32_t kind;
	uint32_t uid;
	uint32_t valid;
	uint32_t reserved;
};

/* Issuer-only, before installation; executable identities are immutable. */

/*
 * Constraint flags.  A role is set once, with the constraint, by a holder
 * of the issuer descriptor in the issuer's prison; that is all the kernel
 * checks.  Which programs are given a role is the issuer's policy.  A role
 * requires nexec == 1 and excludes CAP_AUTH_REGISTER_APP.  Every other bit
 * is refused with EINVAL.
 *
 * 0x1 was a fixed-UID flag in development; no committed kernel accepted
 * it, it has been refused since the header was added, and it is never
 * reassigned.
 *
 * Role bit allocation.  One table for every 5BSD design; a bit marked
 * "planned" is refused with EINVAL until the design that owns it lands.
 *
 *   0x00000001  retired fixed-UID flag            always EINVAL
 *   0x00000002  CAP_AUTH_ROLE_DQ_SUPERVISOR        lg-1 (landed)
 *   0x00000004  CAP_AUTH_ROLE_DQ_OBSERVER          planned (legitimacy)
 *   0x00000008  CAP_AUTH_ROLE_DQ_SWAP_NOCRED       planned (legitimacy)
 *   0x00000010  CAP_AUTH_ROLE_DQ_DEVELOPMENT       planned (legitimacy)
 *   0x00000020  CAP_AUTH_ROLE_DQ_EXECATTACH        exec guard: may mint exec
 *                                                 attach tokens
 *   0x00000040  CAP_AUTH_ROLE_CORE                 base exclusion
 *   0x00000080  CAP_AUTH_ROLE_EXECPOLICY           planned (exec guard: may
 *                                                 write /dev/execpolicy)
 *   0x00000100  CAP_AUTH_ROLE_EXECGUARD            exec guard: may bind the
 *                                                 exec guard queue
 *   0x00000200  CAP_AUTH_ROLE_SYSTEM               base exclusion: a System
 *                                                 bundle launch (OES fail-open)
 *
 * Bits 0x400 and up are unallocated.
 *
 * CAP_AUTH_ROLE_CORE: when a process that is already excluded from OES and
 * Capability Brokers (P2_CAP_EXCLUDED; cap_process(2) BASE EXCLUSION)
 * executes the one image the role's authority pins, with the authority
 * installed, the new image is excluded too.  The role grants nothing to a
 * process that is not already excluded.
 */
#define CAP_AUTH_FLAG_RETIRED_FIXED_UID	0x00000001 /* Always EINVAL. */
#define CAP_AUTH_ROLE_DQ_SUPERVISOR	0x00000002
/*
 * CAP_AUTH_ROLE_DQ_EXECATTACH: with CAP_AUTH_ROLE_DQ_SUPERVISOR, the
 * process may mint exec attach tokens for its own dq(4) queue, which the
 * exec guard names to attach a held exec to that queue (dq(4)).
 */
#define CAP_AUTH_ROLE_DQ_EXECATTACH	0x00000020
#define CAP_AUTH_ROLE_CORE		0x00000040
/*
 * CAP_AUTH_ROLE_EXECGUARD: an excluded (Core) process that executes the
 * pinned image may bind the exec guard queue (dq(4)).  Grants nothing to a
 * process that is not excluded.
 */
#define CAP_AUTH_ROLE_EXECGUARD		0x00000100
/*
 * CAP_AUTH_ROLE_SYSTEM: the issuer launches the pinned image as a unit of a
 * System bundle (base software).  When an excluded launcher executes it,
 * OES delivers the exec events fail-open (oes(4)); any other launch by an
 * excluded process gets normal OES treatment.  Grants nothing else.
 */
#define CAP_AUTH_ROLE_SYSTEM		0x00000200
#define CAP_AUTH_EXEC_MAX 8
struct cap_authority_constraint {
	int32_t token_fd;
	uint32_t flags; /* CAP_AUTH_ROLE_*; other bits must be zero. */
	uint32_t nexec;
	uint32_t reserved;
	int32_t executable_fds[CAP_AUTH_EXEC_MAX];
};

/* Issuer-owned library directories, never loader environment authority.
 * GET_LIBDIR takes an index in fd and returns a fresh close-on-exec descriptor.
 */
#define CAP_AUTH_LIBDIR_MAX 3
struct cap_authority_libdirs {
	int32_t token_fd;
	uint32_t count;
	int32_t directory_fds[CAP_AUTH_LIBDIR_MAX];
	uint32_t reserved;
};

/* Register one constrained image for automatic attribution on exec. */
struct cap_authority_application {
	int32_t token_fd;
	uint32_t reserved;
};

struct cap_authority_revoke {
	int32_t token_fd;
	uint32_t reserved;
};

struct cap_authority_bind {
	int32_t token_fd;
	int32_t capability_fd;
	uint32_t flags;
	uint32_t reserved;
};

/* Bind a fresh capability to one observed invocation as well as its software
 * authority. process_identity and execution_nonce come from kernel-stamped
 * receive metadata, never from a request payload. Zero identities are invalid.
 * Fork, successful exec and authority revocation make this handle unusable.
 * This does not authenticate a person or assign roles. */
struct cap_authority_bind_invocation {
	int32_t token_fd;
	int32_t capability_fd;
	uint64_t process_identity;
	uint64_t execution_nonce;
	uint32_t flags; /* Reserved; must be zero. */
	uint32_t reserved;
};
_Static_assert(sizeof(struct cap_authority_bind_invocation) == 32,
    "invocation binding has a fixed-width ABI");

/* Issuer-only current observation through a held process descriptor. Install
 * an exit/exec watch before checking to cover changes since receive metadata
 * was captured. Success is not a lease: later operations still need invocation
 * binding and independent lifetime enforcement. Requires CAP_PDGETPID. */
struct cap_authority_check_invocation {
	int32_t token_fd;
	int32_t process_fd;
	uint64_t process_identity;
	uint64_t execution_nonce;
	uint32_t flags; /* Reserved; must be zero. */
	uint32_t reserved;
};
_Static_assert(sizeof(struct cap_authority_check_invocation) == 32,
    "invocation check has a fixed-width ABI");

/* A messaging-channel lifetime is independent of software authority. The
 * issuer retains control_fd; owner_fd is delivered once to the authenticator.
 * Last close of either file, issuer loss, or the monotonic deadline revokes
 * every bound endpoint. Binding is immutable and does not replace software
 * or invocation restrictions. Owner and control descriptors cannot fork/exec.
 */
#define CAP_AUTH_LEASE_SECONDS_MAX 86400U
struct cap_authority_lease_create {
	uint32_t seconds;
	uint32_t flags;
	uint64_t reserved;
	int32_t control_fd; /* output */
	int32_t owner_fd;   /* output: one permitted delivery, then nontransferable */
};
struct cap_authority_lease_bind {
	int32_t lease_fd;
	int32_t capability_fd;
	uint32_t flags;
	uint32_t reserved;
};
_Static_assert(sizeof(struct cap_authority_lease_create) == 24,
    "lease creation has a fixed-width ABI");
_Static_assert(sizeof(struct cap_authority_lease_bind) == 16,
    "lease binding has a fixed-width ABI");

/*
 * The outcome and reason of an issuer creation, as the
 * mac_capability:::issuer-decision probe reports them.  The values are
 * fixed; 0 is never a reason.  The list is the same on every kernel; the
 * reasons a test issuer can produce occur only on a kernel built with
 * options MAC_CAPABILITY_TEST_PERMISSIVE.
 */
#define	CAP_AUTH_ISSUER_O_ALLOW		1
#define	CAP_AUTH_ISSUER_O_DENY		2
#define	CAP_AUTH_ISSUER_O_REVOKE	3	/* a test issuer, at the anchor */

#define	CAP_AUTH_ISSUER_REASONS(R)					\
	R(INIT,		1, "init")	/* PID 1 */			\
	R(TEST,		2, "test")	/* a test issuer */		\
	R(JAILED,	3, "jailed")	/* the caller is jailed */	\
	R(NOT_INIT,	4, "not-init")	/* not PID 1, no test issuers */ \
	R(CAPMODE,	5, "capmode")	/* in capability mode */	\
	R(PRIV,		6, "priv")	/* no PRIV_DRIVER */		\
	R(ANCHORED,	7, "anchored")	/* PID 1 anchored the boot */	\
	R(NOSPC,	8, "nospc")	/* identity space exhausted */	\
	R(RESOURCE,	9, "resource")	/* no file or descriptor */

#define	CAP_AUTH_ISSUER_R_ENUM(name, value, string)			\
	CAP_AUTH_ISSUER_R_##name = value,
enum cap_auth_issuer_reason {
	CAP_AUTH_ISSUER_REASONS(CAP_AUTH_ISSUER_R_ENUM)
};
#undef	CAP_AUTH_ISSUER_R_ENUM

#ifdef _KERNEL
struct mac_capability_instance;
struct cap_authority_lease;
struct thread;
/* Retain the lease object, never its owner/control file. Acquisition validates
 * issuer ownership, prison and current validity. Release may defer destruction.
 * These references do not prevent close, deadline or issuer revocation. */
int cap_authority_lease_acquire(struct thread *, int, int,
    struct cap_authority_lease **);
void cap_authority_lease_release(struct cap_authority_lease *);
bool cap_authority_lease_valid(const struct cap_authority_lease *);
void cap_authority_lease_detach(struct mac_capability_instance *);
struct proc;
struct thread;
struct ucred;
struct vnode;
struct cap_authority;
struct mac_capability_instance;

/* Immutable after publication; the enclosing object owns the authority reference.
 * This record owns no file, capability instance, or process reference. Issuance
 * validates the software issuer; it confers no storage/delegation authority.
 * Identity arguments must be kernel-observed by the trusted issuer. A zero pair
 * is a software-only binding; mandatory invocation consumers must reject it.
 * Acquire/release outside policy locks: descriptor teardown can sleep.
 */
struct cap_authority_binding {
	struct cap_authority *authority;
	uint64_t process_identity;
	uint64_t execution_nonce;
};
int cap_authority_binding_acquire(struct thread *, int, int, uint64_t, uint64_t,
    struct cap_authority_binding *);
void cap_authority_binding_release(struct cap_authority_binding *);
int cap_authority_binding_check_locked(struct proc *,
    const struct cap_authority_binding *);
bool cap_authority_binding_matches(const struct cap_authority_binding *,
    const struct cap_authority_stamp *, uint64_t, uint64_t);

/* A dependency observes another invocation without retaining its process or
 * descriptors. NULL means no dependency. Acquire outside policy locks; valid
 * is lock-free; release outside policy locks. Revocation stops
 * later admissions, not already admitted operations. */
struct cap_authority_invocation;
int cap_authority_invocation_acquire(struct thread *, int,
    const struct cap_authority_check_invocation *, struct cap_authority_invocation **);
bool cap_authority_invocation_valid(const struct cap_authority_invocation *);
void cap_authority_invocation_release(struct cap_authority_invocation *);
void cap_authority_invocation_invalidate_locked(struct proc *);

int cap_authority_call(struct thread *, int, int, void *);
int cap_authority_debug_check(struct proc *, struct proc *);
struct cap_authority *cap_authority_exec_prepare(struct proc *, struct vnode *);
void cap_authority_exec(struct proc *, struct vnode *, struct cap_authority *);
void cap_authority_fork(struct proc *, struct proc *);
void cap_authority_exit(struct proc *);
void cap_authority_strip_locked(struct proc *);
void cap_authority_cred_changed(struct proc *, const struct ucred *,
    const struct ucred *);
void cap_authority_info_locked(struct proc *, struct cap_authority_info *);
/* Running an image pinned in its valid managed grant; takes the PROC lock. */
bool cap_authority_runs_pinned_image(struct proc *);
struct cap_authority *cap_authority_hold_locked(struct proc *);
void cap_authority_drop(struct cap_authority *);
void cap_authority_retain(struct cap_authority *);
/* Object lifetime only; not software or invocation admission. NULL is unbound. */
bool cap_authority_is_revoked(const struct cap_authority *);
/* Compare only kernel-produced snapshots; this does not authenticate user input. */
bool cap_authority_matches_stamp(const struct cap_authority *,
    const struct cap_authority_stamp *);
int cap_authority_check(struct thread *, struct cap_authority *);
int cap_authority_check_locked(struct proc *, struct cap_authority *);
void cap_authority_stamp_locked(struct proc *, struct cap_authority_stamp *);
/*
 * What a credential records of its process's authority, for checks that may
 * not take the process lock (mac_capability_cred_authority_stamp()).  It
 * holds the authority's fields by value and a reference only to the
 * authority's revocation state, never to the authority itself: an authority
 * pins executables, library directories and its issuer's credential, and a
 * credential is copied into every file, socket and mount its process makes,
 * so a reference from the credential would keep those alive after the
 * process has gone.  issuer_prison is compared, never dereferenced.
 */
struct cap_authority_revocation;
struct prison;
struct cap_authority_record {
	struct cap_authority_revocation *rv;
	const struct prison *issuer_prison;
	uint64_t issuer;
	uint64_t identity;
	uint64_t generation;
	uint32_t kind;
	uid_t uid;
	bool valid;
};
void cap_authority_record_set(struct cap_authority_record *, struct proc *);
void cap_authority_record_copy(struct cap_authority_record *,
    const struct cap_authority_record *);
void cap_authority_record_clear(struct cap_authority_record *);
void cap_authority_record_stamp(const struct cap_authority_record *,
    const struct prison *, struct cap_authority_stamp *);
void cap_authority_cred_stamp(struct proc *, struct ucred *);

/*
 * Base exclusion (cap_process(2) BASE EXCLUSION).  The decision is made
 * once per IS_CHECK pass by do_execve(), before any MAC policy sees the
 * image, stored in imgp->cap_will_exclude and applied at commit.
 */
struct image_params;
struct sysentvec;
bool	cap_exclusion_exec_will_exclude(struct proc *, struct cap_authority *,
	    bool, bool);
bool	cap_exclusion_exec_system_launch(struct proc *, struct cap_authority *);
int	cap_exclusion_exec_check_abi(struct image_params *, struct sysentvec *);
void	cap_exclusion_exec(struct proc *, struct image_params *);
int	cap_exclusion_refused_interp(struct proc *);
/* Why exclusion was cleared (cap_exclusion:::clear). */
#define	CAPX_CLEAR_EXEC		1
#define	CAPX_CLEAR_PTRACE	2
#define	CAPX_CLEAR_KTRACE	3
#define	CAPX_CLEAR_PRISON	4
#define	CAPX_CLEAR_DQ_ATTACH	5
#define	CAPX_CLEAR_EXEC_ATTACH	6
/* Why an excluded exec or a request was refused (cap_exclusion:::refuse). */
#define	CAPX_R_INTERP		1
#define	CAPX_R_ABI		2
#define	CAPX_R_DEBUG		3
#define	CAPX_R_ATTACH		4
void	cap_exclusion_clear_locked(struct proc *, int);
int	cap_exclusion_debug_check(struct thread *, struct proc *);
int	cap_exclusion_attach_check(struct thread *, struct proc *);
uint32_t cap_authority_roles_locked(struct proc *, bool *);
uint32_t cap_authority_selected_roles(const struct cap_authority *);
#endif
#endif
