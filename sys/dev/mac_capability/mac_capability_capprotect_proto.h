/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * mac_capability_capprotect — wire protocol for Capability Protection.
 *
 * Shared between kernel and userspace.  Include this header
 * to construct MAC_CAPABILITY_CALL requests for the "capprotect" service.
 */

#ifndef _DEV_MAC_CAPABILITY_MAC_CAPABILITY_CAPPROTECT_PROTO_H_
#define _DEV_MAC_CAPABILITY_MAC_CAPABILITY_CAPPROTECT_PROTO_H_

#include <sys/types.h>

#define	CP_OP_SHIELD		1	/* shield calling process (self, per-PID) */
#define	CP_OP_MINT		2	/* create access token (returns reply fd) */
#define	CP_OP_AUTHORIZE		3	/* authorize caller (on token fd) */
#define	CP_OP_CAPMODE		4	/* enter Capsicum capability mode */
#define	CP_OP_CHROOT		5	/* change filesystem root (dir fd attached) */
#define	CP_OP_PROTECT		6	/* shield a target process (procdesc attached) */

/*
 * Shield flags — bitmask of desired protections.
 * Pass in cp_request.flags.  Zero means all protections.
 *
 * Flags are set once per fd (one-shot).  Protection is per process: the
 * shield is keyed by PID plus a generation number, is applied either by
 * the process itself (CP_OP_SHIELD) or by its launcher before exec
 * (CP_OP_PROTECT), and lives until the process exits or is revoked by an
 * authorized CP_OP_UNSHIELD.  Closing the shield fd does not remove it,
 * and later shield requests for the same process fail with EALREADY.
 */
#define	CP_SF_PTRACE		0x01	/* block ptrace attach */
#define	CP_SF_SIGNAL		0x02	/* block signals (except SIGKILL/SIGCONT) */
#define	CP_SF_VISIBLE		0x04	/* hide from ps/top/procfs */
#define	CP_SF_WAIT		0x08	/* block wait4 from non-parent */
#define	CP_SF_SIGKILL		0x10	/* block SIGKILL (unkillable) */
#define	CP_SF_SIGCONT		0x20	/* block SIGCONT (unstoppable) */
#define	CP_SF_SCHED		0x40	/* block setpriority/cpuset manipulation */
#define	CP_SF_CORE		0x80	/* suppress core dumps (prevent secret leakage) */
#define	CP_SF_KTRACE		0x100	/* block ktrace (passive information disclosure) */
/*
 * Strip all privileges (priv_check returns EPERM).  Also sets
 * CRED_FLAG_NOPRIVS in the process credential, so the process's later
 * forks, execs and socket and file credentials stay without privilege.
 */
#define	CP_SF_NOPRIVS		0x200
#define	CP_SF_NOFORK		0x400	/* block fork/vfork/rfork */
#define	CP_SF_NOIPC		0x800	/* block SysV and POSIX IPC */
#define	CP_SF_NOFDRECV		0x1000	/* block incoming fd passing (SCM_RIGHTS) */
#define	CP_SF_NOEXEC		0x2000	/* block execve */
#define	CP_SF_NOSOCK		0x4000	/* block new socket creation */

/* Shield protection — block external interference */
#define	CP_SF_PROTECT		(CP_SF_PTRACE | CP_SF_SIGNAL | CP_SF_VISIBLE | \
				 CP_SF_WAIT | CP_SF_SIGKILL | CP_SF_SIGCONT | \
				 CP_SF_SCHED | CP_SF_CORE | CP_SF_KTRACE)
/* Self-restriction — limit what the process itself can do */
#define	CP_SF_RESTRICT		(CP_SF_NOPRIVS | CP_SF_NOFORK | \
				 CP_SF_NOIPC | CP_SF_NOFDRECV | \
				 CP_SF_NOEXEC | CP_SF_NOSOCK)
#define	CP_SF_ALL		(CP_SF_PROTECT | CP_SF_RESTRICT)

struct cp_request {
	uint32_t	op;
	uint32_t	flags;		/* shield flags (0 = all) */
} __packed;

#endif /* _DEV_MAC_CAPABILITY_MAC_CAPABILITY_CAPPROTECT_PROTO_H_ */
