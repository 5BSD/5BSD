/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
#ifndef _SYS_CAP_AUTHORITY_H_
#define _SYS_CAP_AUTHORITY_H_

#include <sys/cdefs.h>
#include <sys/types.h>

/*
 * Launch authority (launch_authority(7), auth_issuer(2), auth_grant(2)).
 * Two descriptor types: the issuer (DTYPE_AUTHISSUER), the per-boot
 * minting authority, and the launch grant (DTYPE_LAUNCHGRANT), an exec
 * permission minted whole, in one step, by auth_grant(2) and immutable
 * afterwards.
 */
#define	LAUNCH_GRANT_VERSION		1
#define	LAUNCH_GRANT_IMAGES_MAX		8	/* image_fds[] */
#define	LAUNCH_GRANT_LIBDIRS_MAX	3	/* libdir_fds[] */

/* launch_grant_spec.mode: exactly one of these. */
#define	LG_SINGLE_USE	0x00000001	/* installed once, by auth_install(2) */
#define	LG_REGISTERED	0x00000002	/* every exec of its image attributed */

struct launch_grant_spec {
	uint32_t	version;	/* LAUNCH_GRANT_VERSION */
	uint32_t	mode;		/* LG_SINGLE_USE or LG_REGISTERED */
	uint32_t	role;		/* CAP_AUTH_ROLE_* bits; needs nimages 1 */
	uint32_t	nimages;	/* 0..LAUNCH_GRANT_IMAGES_MAX */
	int32_t		image_fds[LAUNCH_GRANT_IMAGES_MAX];
	uint32_t	nlibdirs;	/* 0..LAUNCH_GRANT_LIBDIRS_MAX */
	int32_t		libdir_fds[LAUNCH_GRANT_LIBDIRS_MAX];
};
_Static_assert(sizeof(struct launch_grant_spec) == 64,
    "launch_grant_spec has a fixed-width ABI");

/*
 * What auth_grant_info(2) reports of a grant descriptor and auth_self(2)
 * of the caller's installed grant.  The last block (installed, references,
 * issuer, identity, generation) serves the channel trailer stamp (struct
 * cap_authority_stamp) and SwitchBoard's record table keyed on it; it goes
 * with them (launch-authority-reshape.md slice LA2).
 */
struct launch_grant_info {
	uint32_t	mode;		/* LG_*; 0: no grant (auth_self(2)) */
	uint32_t	role;		/* CAP_AUTH_ROLE_* */
	uint32_t	valid;		/* auth_grant(2) VALIDITY */
	uint32_t	revoked;	/* the grant or its issuer is revoked */
	uint32_t	nimages;
	uint32_t	nlibdirs;
	uint32_t	installed;	/* LG_SINGLE_USE: auth_install(2) took it */
	uint32_t	references;	/* holders: descriptors, processes, ends */
	uint64_t	issuer;		/* the stamp's issuer identity */
	uint64_t	identity;	/* the stamp's grant identity */
	uint64_t	generation;	/* auth_self(2): the caller's epoch */
};
_Static_assert(sizeof(struct launch_grant_info) == 56,
    "launch_grant_info has a fixed-width ABI");

#ifndef _KERNEL
__BEGIN_DECLS
int	auth_issuer(int);
int	auth_grant(int, const struct launch_grant_spec *);
int	auth_install(int);
int	auth_revoke(int, int);
int	auth_grant_info(int, struct launch_grant_info *);
int	auth_self(struct launch_grant_info *);
int	auth_clear(void);
int	auth_libdir(unsigned int);
__END_DECLS
#endif

/*
 * The channel bindings stay on cap_process(2) until they become channel
 * properties (chan_bind_process(2), chan_bind_coalition(2): slice LA3).
 * cap_process(2) op codes 10-15, 17-21 and 23-26 were the other authority
 * operations, replaced by auth_*(2) or deleted with the lease and the
 * invocation check; they are never reassigned.
 */
#define	CAP_AUTH_BIND			16
#define	CAP_AUTH_BIND_INVOCATION	22

struct cap_authority_bind {
	int32_t token_fd;	/* the launch grant */
	int32_t capability_fd;
	uint32_t flags;
	uint32_t reserved;
};

/* Bind a fresh capability to one observed invocation as well as its launch
 * grant. process_uniqueid and process_imageid (audit_token(3)) come from
 * kernel-stamped receive metadata, never from a request payload. Zero identities are invalid.
 * Fork, successful exec and grant revocation make this handle unusable.
 * This does not authenticate a person or assign roles. */
struct cap_authority_bind_invocation {
	int32_t token_fd;	/* the launch grant */
	int32_t capability_fd;
	uint64_t process_uniqueid;
	uint64_t process_imageid;
	uint32_t flags; /* Reserved; must be zero. */
	uint32_t reserved;
};
_Static_assert(sizeof(struct cap_authority_bind_invocation) == 32,
    "invocation binding has a fixed-width ABI");

/*
 * The sender's grant on the channel trailer (deleted in slice LA2, when
 * the audit token alone identifies the sender).  kind is always
 * CAP_AUTH_MANAGED and uid always 0.
 */
#define	CAP_AUTH_RETIRED_USER	1 /* Reserved wire value; never stamped. */
#define	CAP_AUTH_MANAGED	2

struct cap_authority_stamp {
	uint64_t issuer;
	uint64_t identity;
	uint64_t generation;
	uint32_t kind;
	uint32_t uid;
	uint32_t valid;
	uint32_t reserved;
};

/*
 * Role bits (launch_grant_spec.role).  A role is set once, at the mint, by
 * a holder of the issuer descriptor in the issuer's prison; that is all the
 * kernel checks.  Which programs are given a role is the issuer's policy.
 * A role requires nimages == 1 and excludes LG_REGISTERED.  Every other bit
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
 *   0x00000400  CAP_AUTH_ROLE_RESPONSIBILITY       responsibility_set(2): may
 *                                                 attribute a process to a
 *                                                 third process
 *
 * Bits 0x800 and up are unallocated.
 *
 * CAP_AUTH_ROLE_CORE: when a process that is already excluded from OES and
 * Capability Brokers (P2_CAP_EXCLUDED; cap_process(2) BASE EXCLUSION)
 * executes the one image the role's grant pins, with the grant installed,
 * the new image is excluded too.  The role grants nothing to a process that
 * is not already excluded.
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
/*
 * CAP_AUTH_ROLE_RESPONSIBILITY: the process may attribute a process it
 * launches (before that process executes) to any process an audit token
 * names, not only to itself (responsibility_set(2)).  An exec that selects
 * a grant with the role also gives the image that right (p_respset), which
 * auth_clear(2) does not take away.  Grants nothing else.
 */
#define CAP_AUTH_ROLE_RESPONSIBILITY	0x00000400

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
struct proc;
struct file;
struct thread;
struct ucred;
struct vnode;
struct cap_authority;

/* Immutable after publication; the enclosing object owns the authority reference.
 * This record owns no file, capability instance, or process reference. Issuance
 * validates the software issuer; it confers no storage/delegation authority.
 * Identity arguments must be kernel-observed by the trusted issuer. A zero pair
 * is a software-only binding; mandatory invocation consumers must reject it.
 * Acquire/release outside policy locks: descriptor teardown can sleep.
 */
struct cap_authority_binding {
	struct cap_authority *authority;
	uint64_t process_uniqueid;
	uint64_t process_imageid;
};
int cap_authority_binding_acquire(struct thread *, int, int, uint64_t, uint64_t,
    struct cap_authority_binding *);
void cap_authority_binding_release(struct cap_authority_binding *);
int cap_authority_binding_check_locked(struct proc *,
    const struct cap_authority_binding *);
bool cap_authority_binding_matches(const struct cap_authority_binding *,
    const struct cap_authority_stamp *, uint64_t, uint64_t);

/* cap_process(2) CAP_AUTH_BIND and CAP_AUTH_BIND_INVOCATION (until LA3). */
int cap_authority_bind_call(struct thread *, int, int, void *);
int cap_authority_debug_check(struct proc *, struct proc *);
/*
 * Whether fp is an issuer that may bind the system route of channel(4)
 * (CHAN_CTL_BIND_SYSTEM): an issuer descriptor, in td's prison, not
 * revoked, created by PID 1 (not a test issuer).  Existing state only.
 */
bool cap_authority_issuer_binds_system(struct thread *, struct file *);
struct cap_authority *cap_authority_exec_prepare(struct proc *, struct vnode *);
void cap_authority_exec(struct proc *, struct vnode *, struct cap_authority *);
void cap_authority_fork(struct proc *, struct proc *);
void cap_authority_exit(struct proc *);
void cap_authority_strip_locked(struct proc *);
void cap_authority_cred_changed(struct proc *, const struct ucred *,
    const struct ucred *);
/* Running an image pinned in its valid grant; takes the PROC lock. */
bool cap_authority_runs_pinned_image(struct proc *);
/*
 * mac_capability_capprotect(4): whether td is without privilege, because its
 * process is shielded with CP_SF_NOPRIVS or its real credential carries
 * CRED_FLAG_NOPRIVS.  Takes capprotect's table mutex only while some process
 * is shielded.
 */
bool capprotect_noprivs(struct thread *);
/*
 * The bit of priv in a thread's td_descop_privs (the privileges a network
 * descriptor operation may use on its marked credential while the caller
 * is without privilege), or 0 if capprotect never exempts priv.
 */
uint64_t capprotect_descmint_bit(int priv);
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
