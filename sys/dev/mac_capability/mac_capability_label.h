/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * mac_capability_label — per-credential software authority record, the
 * process's coalition for exporters, and channel(4) end bindings.
 *
 * The label holds no identity: a process is identified by its audit token
 * (audit_token(3)); its image by the credential's cr_imageid.
 */

#ifndef _DEV_MAC_CAPABILITY_MAC_CAPABILITY_LABEL_H_
#define _DEV_MAC_CAPABILITY_MAC_CAPABILITY_LABEL_H_

#ifdef _KERNEL

struct ucred;

/* The credential's image id (cr_imageid); until the callers read it. */
uint64_t	mac_capability_proc_nonce(struct ucred *cred);

struct cap_authority_stamp;
struct proc;
/*
 * The process's software authority, recorded in a credential made for it
 * (process lock held), and its stamp read back without the process lock.
 */
void		mac_capability_cred_set_authority(struct ucred *cred,
		    struct proc *p);
void		mac_capability_cred_authority_stamp(struct ucred *cred,
		    struct proc *p, struct cap_authority_stamp *stamp);

/*
 * Coalition identity of a process, for exporters (kinfo_proc, OES).
 *
 * The coalition service lives in a loadable module; it registers a
 * provider with mac_capability_proc_coalition_hook_set() at load and
 * clears it at unload.  mac_capability_proc_coalition() is safe to call
 * with the process lock held (the provider takes only non-sleepable
 * locks) and returns false, with *out zeroed, when the module is absent
 * or the process belongs to no coalition.
 */
struct proc;
struct mac_capability_proc_coalition {
	uint64_t	id;			/* this process's coalition */
	uint64_t	responsible_id;		/* its responsible parent, 0 = unset */
	pid_t		leader_pid;		/* coalition leader, 0 = none */
	pid_t		responsible_leader_pid;	/* responsible parent's leader */
};
typedef bool (*mac_capability_proc_coalition_fn)(struct proc *,
    struct mac_capability_proc_coalition *);
void	mac_capability_proc_coalition_hook_set(mac_capability_proc_coalition_fn);
bool	mac_capability_proc_coalition(struct proc *p,
	    struct mac_capability_proc_coalition *out);

/*
 * channel(4) ends (S2): publish a cap_process(2) CAP_AUTH_BIND binding in
 * the end's label; the label owns it from then on.  EALREADY if bound.
 */
struct chan_end;
struct cap_authority_binding;
int	mac_capability_chan_bind(struct chan_end *ce,
	    struct cap_authority_binding *b);

#endif /* _KERNEL */
#endif /* _DEV_MAC_CAPABILITY_MAC_CAPABILITY_LABEL_H_ */
