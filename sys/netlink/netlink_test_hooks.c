/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * NETLINK_TEST_HOOKS: privileged group broadcasts for the pins of
 * global-privileges slice GP2 (GP2-13 to GP2-15).  The only privileged
 * netlink groups in base are rpcnl's per-client upcall groups
 * (rpc/clnt_nl.c, PRIV_NFS_DAEMON), which need a kernel RPC in flight.
 * These knobs register groups of the same kind in a test generic netlink
 * family "nltest" and broadcast on them from the caller's thread, as an
 * rpcnl upcall goes out in the thread of the process making the RPC.
 *
 * A test kernel only (GENERIC-TEST): release/scripts/check-test-kernel.sh
 * refuses a kernel that carries the marker below or a nltest_hook_ symbol
 * (the option's row of sys/conf/test-options).  Do not rename either
 * without changing the ledger in the same change.
 *
 *   debug.netlink.test_rpcnl_next	read: the group id the next
 *					registration takes (the lowest free
 *					generic netlink group slot)
 *   debug.netlink.test_rpcnl_register	read: register one more group in
 *					"nltest" and return its id
 *   debug.netlink.test_rpcnl_bcast	write a group id: broadcast one
 *					message on it needing PRIV_NFS_DAEMON
 *					(a listener receives it only with that
 *					privilege); with NLTEST_BCAST_UNPRIV
 *					set, one needing no privilege, which a
 *					test uses as an ordering marker (the
 *					genlmsghdr version is 1 for the first,
 *					2 for the marker)
 *
 * The broadcast knob is CTLFLAG_ANYBODY, so that a writer without
 * privilege (capprotect CP_SF_NOPRIVS) reaches the broadcast instead of
 * failing the sysctl write check.  Registrations are not undone; the
 * family keeps at most NLTEST_GROUPS groups until reboot.
 */

#include "opt_netlink.h"

#ifdef KLD_MODULE
#error "options NETLINK_TEST_HOOKS is for the kernel, not for a module"
#endif
#ifndef NETLINK_TEST_HOOKS
#error "netlink_test_hooks.c is built only with options NETLINK_TEST_HOOKS"
#endif

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/kernel.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/priv.h>
#include <sys/socket.h>
#include <sys/sx.h>
#include <sys/sysctl.h>

#include <netlink/netlink.h>
#include <netlink/netlink_ctl.h>
#include <netlink/netlink_generic.h>

static const char nltest_hook_marker[] __used =
    "@(#)5BSD NETLINK_TEST_HOOKS test kernel: not for publication";

#define	NLTEST_FAMILY		"nltest"
#define	NLTEST_GROUPS		8	/* registrations a test kernel allows */
#define	NLTEST_CMD_UPCALL	1
#define	NLTEST_BCAST_UNPRIV	0x80000000u
/* genlmsghdr.version tells a privileged broadcast from a marker. */
#define	NLTEST_VERSION_PRIV	1
#define	NLTEST_VERSION_UNPRIV	2

/*
 * nltest_hook_lock serializes the family's registration and the group
 * count; genl_register_*() take the generic netlink lock themselves.
 */
static struct sx nltest_hook_lock;
SX_SYSINIT(nltest_hook_lock, &nltest_hook_lock, "nltest hooks");
static uint16_t nltest_hook_family;
static u_int nltest_hook_ngroups;
static const char *const nltest_hook_names[NLTEST_GROUPS] = {
	"upcall0", "upcall1", "upcall2", "upcall3",
	"upcall4", "upcall5", "upcall6", "upcall7",
};

SYSCTL_NODE(_debug, OID_AUTO, netlink, CTLFLAG_RD | CTLFLAG_MPSAFE, 0,
    "Test kernel only: netlink test controls");

/* The test family, registered on first use.  0 if that failed. */
static uint16_t
nltest_hook_family_locked(void)
{

	sx_assert(&nltest_hook_lock, SA_XLOCKED);
	if (nltest_hook_family == 0)
		nltest_hook_family = genl_register_family(NLTEST_FAMILY, 0, 1,
		    0);
	return (nltest_hook_family);
}

static int
nltest_hook_next_sysctl(SYSCTL_HANDLER_ARGS)
{
	u_int id;

	id = nltest_hook_genl_next_free_group();
	return (sysctl_handle_int(oidp, &id, 0, req));
}
SYSCTL_PROC(_debug_netlink, OID_AUTO, test_rpcnl_next,
    CTLTYPE_UINT | CTLFLAG_RD | CTLFLAG_MPSAFE, NULL, 0,
    nltest_hook_next_sysctl, "IU",
    "Test kernel only: the group id the next test registration takes");

static int
nltest_hook_register_sysctl(SYSCTL_HANDLER_ARGS)
{
	uint16_t family;
	u_int id;

	if (req->oldptr == NULL)
		return (sysctl_handle_int(oidp, NULL, 0, req));
	sx_xlock(&nltest_hook_lock);
	family = nltest_hook_family_locked();
	if (family == 0 || nltest_hook_ngroups == NLTEST_GROUPS) {
		sx_xunlock(&nltest_hook_lock);
		return (ENOSPC);
	}
	id = genl_register_group(family,
	    nltest_hook_names[nltest_hook_ngroups]);
	if (id != 0)
		nltest_hook_ngroups++;
	sx_xunlock(&nltest_hook_lock);
	if (id == 0)
		return (ENOSPC);
	return (sysctl_handle_int(oidp, &id, 0, req));
}
SYSCTL_PROC(_debug_netlink, OID_AUTO, test_rpcnl_register,
    CTLTYPE_UINT | CTLFLAG_RD | CTLFLAG_MPSAFE, NULL, 0,
    nltest_hook_register_sysctl, "IU",
    "Test kernel only: register a test group and return its id");

static int
nltest_hook_bcast_sysctl(SYSCTL_HANDLER_ARGS)
{
	struct nl_writer nw;
	struct genlmsghdr *ghdr;
	uint16_t family;
	u_int value;
	int error, priv;

	value = 0;
	error = sysctl_handle_int(oidp, &value, 0, req);
	if (error != 0 || req->newptr == NULL)
		return (error);
	priv = (value & NLTEST_BCAST_UNPRIV) != 0 ? 0 : PRIV_NFS_DAEMON;
	value &= ~NLTEST_BCAST_UNPRIV;
	if (value == 0 || value > UINT16_MAX)
		return (EINVAL);
	sx_xlock(&nltest_hook_lock);
	family = nltest_hook_family_locked();
	sx_xunlock(&nltest_hook_lock);
	if (family == 0)
		return (ENOSPC);
	if (!nl_writer_group(&nw, NLMSG_SMALL, NETLINK_GENERIC, value, priv,
	    true))
		return (ENOMEM);
	/* nlmsg_flush() drops an unfinished message and frees the buffer. */
	if (!nlmsg_add(&nw, 0, 0, family, 0, sizeof(*ghdr)) ||
	    (ghdr = nlmsg_reserve_object(&nw, struct genlmsghdr)) == NULL) {
		(void)nlmsg_flush(&nw);
		return (ENOMEM);
	}
	ghdr->cmd = NLTEST_CMD_UPCALL;
	ghdr->version = priv != 0 ? NLTEST_VERSION_PRIV : NLTEST_VERSION_UNPRIV;
	ghdr->reserved = 0;
	if (!nlmsg_end(&nw)) {
		(void)nlmsg_flush(&nw);
		return (ENOMEM);
	}
	(void)nlmsg_flush(&nw);
	return (0);
}
SYSCTL_PROC(_debug_netlink, OID_AUTO, test_rpcnl_bcast,
    CTLTYPE_UINT | CTLFLAG_WR | CTLFLAG_ANYBODY | CTLFLAG_MPSAFE, NULL, 0,
    nltest_hook_bcast_sysctl, "IU",
    "Test kernel only: broadcast on a group (PRIV_NFS_DAEMON unless "
    "0x80000000 is set)");
