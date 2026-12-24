/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * mac_capability_system — wire protocol for system operation gating.
 *
 * Shared between kernel and userspace.  Include this header to
 * construct MAC_CAPABILITY_CALL requests for the "system" service.
 *
 * PURPOSE
 *
 * Gate privileged system operations so that only authorized
 * image ids can perform them.  Even root is denied unless holding
 * an authorized token.
 *
 *
 * OPERATIONS
 *
 *   SYS_OP_CLAIM
 *     Claim one or more system operations.  The caller's image id
 *     becomes the owner.  Once claimed, the MACF hooks deny
 *     the operation to all foreign images.  Same-image processes
 *     (the fork family) can perform the operation in non-BIP kernels.
 *     BIP additionally requires the original PID 1 for owner authority.
 *
 *   SYS_OP_RELEASE
 *     Release the gates selected by the request mask on this connection.
 *     A zero mask releases all of its gates. Unowned bits are rejected.
 *
 *   SYS_OP_MINT
 *     Create an access token fd.  The token, when authorized,
 *     grants the holder's image id permission to perform the
 *     claimed operations.  Returned as a reply fd.
 *
 *   SYS_OP_AUTHORIZE
 *     Called on a token fd. Activates it for the caller's image id.
 *     Repeating for the same image succeeds; a different image id gets
 *     EALREADY and must obtain a fresh token. Fork shares the image id;
 *     exec gives a new one. Authorization lasts until instance revocation,
 *     subject to any software/invocation binding on each operation.
 *
 *   SYS_OP_SETTIME
 *     PERFORM a privileged clock step in kernel context on behalf of a
 *     capability-mode holder that owns (or is authorized against) a claim
 *     covering SYS_GATE_SETTIME.  Unlike SYS_OP_CLAIM (which only installs a
 *     MACF deny hook so the ambient settimeofday(2) syscall is denied to
 *     foreign images), this op lets a born-in-capmode daemon — which cannot
 *     call the non-SYF_CAPENABLED settimeofday(2) at all — set the clock
 *     THROUGH the held capability.  The gate claim replaces PRIV_SETTIMEOFDAY;
 *     capability mode is never loosened (the raw syscall stays refused).
 *
 *
 * GATED OPERATIONS
 *
 *   SYS_GATE_KLDLOAD    — kernel module loading
 *   SYS_GATE_KLDUNLOAD  — kernel module unloading
 *   (module enumeration — kldstat/kldfind/modfind — is deliberately
 *    ungated: read-only kld queries are required by the DTrace toolchain)
 *   SYS_GATE_REBOOT     — system reboot/halt/poweroff
 *   SYS_GATE_SWAPON     — adding swap devices
 *   SYS_GATE_SWAPOFF    — removing swap devices
 *   SYS_GATE_SYSCTL     — security-relevant sysctl writes
 *   SYS_GATE_KENV       — kernel environment modification
 *   SYS_GATE_ACCT       — process accounting control
 */

#ifndef _DEV_MAC_CAPABILITY_MAC_CAPABILITY_SYSTEM_PROTO_H_
#define _DEV_MAC_CAPABILITY_MAC_CAPABILITY_SYSTEM_PROTO_H_

#include <sys/types.h>
#include <sys/sysctl.h>	/* CTL_MAXNAME */

/* Service operations */
#define	SYS_OP_CLAIM		1
#define	SYS_OP_RELEASE		2
#define	SYS_OP_MINT		3
#define	SYS_OP_AUTHORIZE	4
#define	SYS_OP_SETTIME		5	/* perform a clock step (SYS_GATE_SETTIME) */
#define	SYS_OP_ADJTIME		6	/* perform a clock slew  (SYS_GATE_SETTIME) */
#define	SYS_OP_SYSCTL		7	/* perform a sysctl read/write (SYS_GATE_SYSCTL) */
#define	SYS_OP_KLDLOAD		8	/* load a kernel module (SYS_GATE_KLDLOAD) */
#define	SYS_OP_KLDUNLOAD	9	/* unload a kernel module (SYS_GATE_KLDUNLOAD) */
#define	SYS_OP_JAIL_SET		10	/* create a jail (SYS_GATE_JAIL) */
#define	SYS_OP_JAIL_GET		11	/* get a jail descriptor (SYS_GATE_JAIL) */

/* Gated operation bitmask */
#define	SYS_GATE_KLDLOAD	0x0001
#define	SYS_GATE_KLDUNLOAD	0x0002
/*
 * 0x0004 (formerly a module-enumeration gate) is RETIRED and must not be
 * reassigned: enumeration is deliberately ungated, and a claim carrying
 * the old bit is rejected as unknown (fail-closed).
 */
#define	SYS_GATE_REBOOT		0x0008
#define	SYS_GATE_SWAPON		0x0010
#define	SYS_GATE_SWAPOFF	0x0020
#define	SYS_GATE_SYSCTL		0x0040
#define	SYS_GATE_KENV		0x0080
#define	SYS_GATE_ACCT		0x0100
#define	SYS_GATE_AUDIT		0x0200	/* audit administration; condition queries excluded */
#define	SYS_GATE_KENV_READ	0x0400	/* kenv get + dump */
#define	SYS_GATE_SETTIME	0x0800	/* clock step: settimeofday/clock_settime */
#define	SYS_GATE_JAIL		0x1000	/* jail creation: jail_set(2) */
#define	SYS_GATE_NETWORK	0x2000	/* descriptor networking privileges */
#define	SYS_GATE_ALL		0x3ffb	/* all known gates; 0x0004 retired */

struct sys_request {
	uint32_t	op;
	uint32_t	gates;		/* SYS_GATE_* bitmask */
} __packed;

/*
 * SYS_OP_SETTIME request payload.  `op` aliases sys_request.op (offset 0) so
 * sys_call can dispatch before re-casting.  The clock is stepped to the given
 * absolute wall-clock time; only CLOCK_REALTIME is accepted.  Fixed-width and
 * __packed for a stable kernel/userspace wire layout.
 */
struct sys_settime_request {
	uint32_t	op;		/* SYS_OP_SETTIME */
	int32_t		clockid;	/* CLOCK_REALTIME */
	int64_t		sec;		/* seconds since the epoch */
	int64_t		nsec;		/* 0..999999999 */
} __packed;

/*
 * SYS_OP_ADJTIME request/reply payload.  Slew the clock by `delta` (a signed
 * timeval); the reply returns the previously-programmed adjustment in
 * `olddelta`.  Same SYS_GATE_SETTIME authorization as SYS_OP_SETTIME.
 */
struct sys_adjtime_request {
	uint32_t	op;		/* SYS_OP_ADJTIME */
	uint32_t	_pad;
	int64_t		delta_sec;
	int64_t		delta_usec;
} __packed;

struct sys_adjtime_reply {
	int64_t		old_sec;
	int64_t		old_usec;
} __packed;

/*
 * Per-OID sysctl isolation (Phase 1).
 *
 * A SYS_OP_CLAIM whose gates include SYS_GATE_SYSCTL MAY append a
 * sys_sysctl_oidset immediately after the fixed sys_request header.  The kernel
 * detects the payload by req_len > sizeof(struct sys_request):
 *
 *   - No payload (req_len == sizeof(struct sys_request)) => COARSE mode: the
 *     SYSCTL gate isolates EVERY privileged sysctl write, exactly as today.
 *   - A payload is present => SCOPED mode: only listed OIDs are isolated.
 *     In non-BIP kernels other sysctls remain subject to ordinary privilege
 *     checks. BIP denies unclaimed writes by non-bootstrap processes.
 *
 * Claim mode is tracked per connection. A scoped re-claim narrows only
 * that connection; independent coarse claims still isolate every OID.
 * Explicit release and connection closure drop that connection's mode ref.
 * The owner's shared scoped OID set is discarded with its last scoped ref.
 * A no-payload re-claim on an active scoped connection remains a no-op.
 *
 * An isolated OID is named by its MIB (the int[] array, e.g. the mib for
 * kern.maxfiles), bounded by CTL_MAXNAME.  The kernel compares the accessed
 * OID's MIB (reconstructed by walking SYSCTL_PARENT from the leaf) against the
 * claimed set by exact int-array compare.
 *
 * Full CLAIM payload with OIDs, on the wire:
 *
 *     struct sys_request		(op = SYS_OP_CLAIM, gates has SYS_GATE_SYSCTL)
 *     struct sys_sysctl_oidset	(noids, followed by noids sys_sysctl_oid)
 *
 * so the total length is
 *     sizeof(struct sys_request) + sizeof(uint32_t) +
 *         noids * sizeof(struct sys_sysctl_oid)
 * and the kernel validates req_len against that exactly (fail-closed).
 */
#define	SYS_OID_MAXDEPTH	CTL_MAXNAME	/* 24 */
#define	SYS_SYSCTL_MAXOIDS	64		/* per-claim isolated-OID cap */

struct sys_sysctl_oid {
	uint32_t	depth;			/* 1..SYS_OID_MAXDEPTH */
	int		mib[SYS_OID_MAXDEPTH];
} __packed;

struct sys_sysctl_oidset {
	uint32_t		noids;		/* 1..SYS_SYSCTL_MAXOIDS */
	struct sys_sysctl_oid	oids[];		/* noids entries */
} __packed;

/*
 * SYS_OP_SYSCTL request payload — PERFORM a sysctl read and/or write in kernel
 * context for a holder that owns (or is authorized against) a claim covering
 * SYS_GATE_SYSCTL for this OID.  Capability mode confines the raw __sysctl(2)
 * to CTLFLAG_CAPRD/CAPWR nodes, so a born-in-capmode broker cannot read or
 * write an arbitrary node directly; this op runs the sysctl THROUGH the held
 * capability (kernel_sysctl with SCTL_GATED), which skips the capmode node
 * confinement and PRIV_SYSCTL_WRITE while keeping securelevel + the MAC hook.
 * The gate claim replaces PRIV_SYSCTL_WRITE; capability mode is never loosened
 * (the raw syscall stays confined).
 *
 * The node is named by its MIB (resolvable in capmode via the CTLFLAG_CAPRD
 * name2oid magic sysctl).  `newlen` bytes of new value follow mib[] (a write;
 * 0 = read-only).  `oldlen` is the caller's reply-buffer capacity for the old
 * value; the reply carries the old value and *replylenp is its actual length.
 */
struct sys_sysctl_request {
	uint32_t	op;		/* SYS_OP_SYSCTL */
	uint32_t	depth;		/* MIB depth 1..SYS_OID_MAXDEPTH */
	uint32_t	newlen;		/* bytes of new value after mib[]; 0 = read */
	uint32_t	oldlen;		/* caller's old-value reply capacity */
	int		mib[SYS_OID_MAXDEPTH];
	/* followed by newlen bytes of the new value */
} __packed;

/*
 * SYS_OP_KLDLOAD request/reply — LOAD a kernel module in kernel context for a
 * holder of SYS_GATE_KLDLOAD.  kldload(2) is capability-mode enabled but runs
 * priv_check(PRIV_KLD_LOAD), which a born-in-capmode extension broker (an
 * unprivileged capability user) fails; this op runs kern_kldload_gated(), whose
 * held-gate claim replaces PRIV_KLD_LOAD (securelevel still applies).  The
 * module is named exactly as kldload(2) resolves it (a bare module/interface
 * name against the kernel module path, or a .ko name) in `namelen` bytes
 * (NUL-terminated) following the header.  The reply returns the linker file id.
 */
#define	SYS_KLD_NAME_MAX	1024		/* MAXPATHLEN */

struct sys_kldload_request {
	uint32_t	op;		/* SYS_OP_KLDLOAD */
	uint32_t	namelen;	/* 1..SYS_KLD_NAME_MAX, includes NUL */
	/* followed by namelen bytes of the module name */
} __packed;

struct sys_kldload_reply {
	int32_t		fileid;		/* linker file id of the loaded module */
} __packed;

/*
 * SYS_OP_KLDUNLOAD request — UNLOAD the module with the given linker file id
 * for a holder of SYS_GATE_KLDUNLOAD (kern_kldunload_gated(), the gate replacing
 * PRIV_KLD_UNLOAD).  `flags` is a LINKER_UNLOAD_* value (0 = NORMAL).
 */
struct sys_kldunload_request {
	uint32_t	op;		/* SYS_OP_KLDUNLOAD */
	int32_t		fileid;		/* linker file id to unload */
	int32_t		flags;		/* LINKER_UNLOAD_* (0 = normal) */
} __packed;

/*
 * SYS_OP_JAIL_SET request/reply — CREATE a jail in kernel context for a holder
 * of SYS_GATE_JAIL.  jail_set(2) needs PRIV_JAIL_SET and resolves the jail-root
 * "path" with a namei that capability mode refuses, so a born-in-capmode
 * namespace broker cannot create a jail directly; this op runs
 * kern_jail_set_gated() (jail_set minus PRIV_JAIL_SET) under a transient
 * capmode-suspend for the path lookup.  The gate replaces the privilege; the
 * raw syscall stays priv-checked and capmode-confined.
 *
 * The jail parameters are passed as the exact jail_set(2) option vector, packed
 * (the kernel is param-agnostic — it just forwards the daemon's jailparam(3)
 * output): `nparams` entries, each a struct sys_jail_param header giving the
 * name and value byte-lengths, laid out header-then-name-then-value back to
 * back after the fixed request.  `jail_flags` is the JAIL_* bitmask (e.g.
 * JAIL_CREATE | JAIL_GET_DESC | JAIL_OWN_DESC).  To return a descriptor the
 * daemon includes a "desc" param whose value is a 4-byte slot the kernel fills
 * with the jail descriptor fd; the handler transfers that as the reply's single
 * SCM descriptor (an owning descriptor closes the jail on last close, so it is
 * both the attach target and the lifetime anchor).  The reply carries the jid.
 */
#define	SYS_JAIL_MAXPARAMS	16
#define	SYS_JAIL_MAXBUF		4096	/* total packed param bytes */

struct sys_jail_param {
	uint32_t	name_len;	/* bytes of NUL-terminated name */
	uint32_t	value_len;	/* bytes of value (0 = flag/presence) */
	/* name_len bytes of name, then value_len bytes of value */
} __packed;

struct sys_jail_request {
	uint32_t	op;		/* SYS_OP_JAIL_SET */
	uint32_t	jail_flags;	/* JAIL_* bitmask */
	uint32_t	nparams;	/* 1..SYS_JAIL_MAXPARAMS */
	uint32_t	buflen;		/* packed param bytes following (<= SYS_JAIL_MAXBUF) */
	/* followed by buflen bytes: nparams x (sys_jail_param + name + value) */
} __packed;

struct sys_jail_reply {
	int32_t		jid;		/* created jail id */
	int32_t		desc_fd;	/* jail descriptor fd installed in the
					 * caller's table (JAIL_*_DESC), or -1 */
} __packed;

#endif /* _DEV_MAC_CAPABILITY_MAC_CAPABILITY_SYSTEM_PROTO_H_ */
