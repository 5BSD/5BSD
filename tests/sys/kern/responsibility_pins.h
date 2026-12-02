/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

/*
 * responsibility_set(2) and the responsible process in kinfo_proc as the
 * R1 pins use them (kernel-identity-and-coalitions.md 3.3): the call
 * through syscall(2) at the number syscalls.master reserves for it, and the
 * two kinfo_proc fields through the spare longs they take, so that the
 * same programs build on a tree that only reserves the number (where the
 * call fails with ENOSYS and the fields read 0) and on one that implements
 * them.
 */

#ifndef _RESPONSIBILITY_PINS_H_
#define	_RESPONSIBILITY_PINS_H_

#include "audit_token_pins.h"

/* The number reserved in sys/kern/syscalls.master. */
#define	PIN_SYS_responsibility_set	1023

static inline int
pin_responsibility_set(int pd, const audit_token_t *resp, int flags)
{
	return (syscall(PIN_SYS_responsibility_set, pd, resp, flags));
}

/*
 * The responsible process's uniqueid and exec generation; before R1 they
 * are the last two spare longs, which the kernel leaves zero.
 */
#if KI_NSPARE_LONG == 7
#define	KP_R_UNIQUEID(kp)	((uint64_t)(kp)->ki_sparelongs[5])
#define	KP_R_EXECGEN(kp)	((uint64_t)(kp)->ki_sparelongs[6])
#else
#define	KP_R_UNIQUEID(kp)	((kp)->ki_r_uniqueid)
#define	KP_R_EXECGEN(kp)	((kp)->ki_r_execgen)
#endif

/* The role responsibility_set(2) asks of a third-party attribution. */
#ifndef CAP_AUTH_ROLE_RESPONSIBILITY
#define	CAP_AUTH_ROLE_RESPONSIBILITY	0x00000400
#endif

/*
 * What responsibility_helper reports for each token it is given in "set"
 * mode: the errno of responsibility_set(2) on a fresh pdfork child of its
 * own (0: success), that child's pid, and the child's kinfo_proc
 * responsible fields as read after the call.
 */
struct resp_report {
	int32_t		error;
	int32_t		child;
	int32_t		rpid;
	int32_t		pad;
	uint64_t	r_uniqueid;
	uint64_t	r_execgen;
};

#endif /* !_RESPONSIBILITY_PINS_H_ */
