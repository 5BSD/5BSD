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
 * channel(4) ends (S2): publish a cap_process(2) CAP_AUTH_BIND binding in
 * the end's label; the label owns it from then on.  EALREADY if bound.
 */
struct chan_end;
struct cap_authority_binding;
int	mac_capability_chan_bind(struct chan_end *ce,
	    struct cap_authority_binding *b);

#endif /* _KERNEL */
#endif /* _DEV_MAC_CAPABILITY_MAC_CAPABILITY_LABEL_H_ */
