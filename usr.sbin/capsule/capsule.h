/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * Capsule PID 1 personality.  Selected by main() when getpid() == 1.
 */

#ifndef CAPSULE_H
#define CAPSULE_H

void	capsule_main(int argc, char *argv[]) __dead2;

/*
 * Keep the connector of its system listener that a SwitchBoard that is not
 * the boot's hands over (CAPSULE_OP_SET_SYSTEM_CONNECTOR), for CTL_OP_LOOKUP.
 * Takes ownership of fd and replaces (closes) the one kept before.  Returns
 * 0, or -1 (errno set, fd closed) leaving the kept one unchanged.
 */
int	capsule_set_system_connector(int fd);

/*
 * The connector kept by capsule_set_system_connector(), borrowed (the caller
 * must not close it), or -1 when none is kept.
 */
int	capsule_system_connector(void);

/*
 * Whether the /etc/rc SwitchBoard runs next is an autoboot, as init passes
 * it: false after single-user (FASTBOOT), so file systems are not checked
 * again while mounted.
 */
bool	capsule_rc_autoboot(void);

/*
 * Apply a system lifecycle transition requested over the capability plane
 * (docs/book/src/plane/capsule.md, P4b).  op is a CTL_OP_* lifecycle
 * opcode.  Returns 0 when applied, EPERM when Capsule is not PID 1.
 */
int	capsule_lifecycle(int op);

/*
 * Whether PID 1 has accepted a transition that stops the world (death,
 * death_single, reroot) and not yet stopped it: SwitchBoard exiting now is
 * part of that transition.  Applies a posted shutdown signal first.  Main
 * context only.
 */
bool	capsule_lifecycle_stop_pending(void);

/*
 * PID 1's SwitchBoard was lost after READY (why: how it ended) for the
 * losses-th time in a row, reaching service_manager_loss_limit (limit):
 * enter single-user, which asks for root's password, instead of rebooting
 * again.
 */
void	capsule_loss_single_user(const char *why, unsigned losses,
	    unsigned limit);

#endif /* CAPSULE_H */
