/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * libexecguard: a Capability Broker's registration with the exec guard
 * (system.ExecGuard.Broker, bsd.execguard.v1).  Transport only: which
 * processes a Broker receives is the guard's policy.
 */

#ifndef _EXECGUARD_H_
#define	_EXECGUARD_H_

#include <sys/cdefs.h>
#include <stdint.h>

#define	EXECGUARD_SERVICE		"system.ExecGuard.Broker"
#define	EXECGUARD_WIRE_VERSION		1

/* Register flags (meaningful with offers, consult = "priority"). */
#define	EXECGUARD_REG_WANTS_FDS		0x00000001
#define	EXECGUARD_REG_WANTS_ENV		0x00000002
#define	EXECGUARD_REG_VALID		0x00000003

struct execguard_registration;

struct execguard_reg_info {
	uint64_t	registration_id;
	uint64_t	guard_epoch;
	int32_t		priority;
	uint32_t	offer_ms;
};

__BEGIN_DECLS
int	execguard_broker_register(int token_fd, uint32_t flags,
	    uint32_t max_offer_ms, struct execguard_registration **regp,
	    struct execguard_reg_info *info);
int	execguard_broker_register_session(int session_fd, int token_fd,
	    uint32_t flags, uint32_t max_offer_ms,
	    struct execguard_registration **regp,
	    struct execguard_reg_info *info);
int	execguard_broker_deregister(struct execguard_registration *reg);
int	execguard_registration_fd(const struct execguard_registration *reg);
void	execguard_registration_close(struct execguard_registration *reg);
__END_DECLS

#endif /* !_EXECGUARD_H_ */
