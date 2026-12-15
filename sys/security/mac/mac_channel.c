/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

/*
 * MAC Framework entry points for channel(4) ends, listeners and
 * connectors (channel-ipc-promotion.md 5.9).  An end carries a label only
 * when a loaded policy declares MPC_OBJECT_CHANNEL.  Every check is
 * called with no channel lock held, so a policy may sleep and take its
 * own locks; each sits behind the framework's per-hook fast path, so an
 * unused hook costs a load and a branch.  A descriptor received over a
 * channel is checked with mac_file_check_receive() (sys_channel.c).
 */

#include <sys/cdefs.h>
#include "opt_mac.h"

#include <sys/param.h>
#include <sys/kernel.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/module.h>
#include <sys/mutex.h>
#include <sys/sdt.h>
#include <sys/systm.h>
#include <sys/channelvar.h>

#include <security/mac/mac_framework.h>
#include <security/mac/mac_internal.h>
#include <security/mac/mac_policy.h>

void
mac_chan_init(struct chan_end *ce)
{
	struct label *label;

	if ((mac_labeled & MPC_OBJECT_CHANNEL) == 0) {
		ce->ce_label = NULL;
		return;
	}
	label = mac_labelzone_alloc(M_WAITOK);
	MAC_POLICY_PERFORM(chan_init_label, label);
	ce->ce_label = label;
}

/*
 * Before the pair, and with it cp_mtx, can be freed, with no channel lock
 * held: a policy frees what its label holds here (the mac_capability
 * binding, which may drop a launch grant), or unlinks it from a list of
 * its own under its own lock only.
 */
void
mac_chan_destroy(struct chan_end *ce)
{
	if (ce->ce_label == NULL)
		return;
	MAC_POLICY_PERFORM(chan_destroy_label, ce->ce_label);
	mac_labelzone_free(ce->ce_label);
	ce->ce_label = NULL;
}

MAC_CHECK_PROBE_DEFINE1(chan_check_create, "struct ucred *");

int
mac_chan_check_create_impl(struct ucred *cred)
{
	int error;

	MAC_POLICY_CHECK(chan_check_create, cred);
	MAC_CHECK_PROBE1(chan_check_create, error, cred);

	return (error);
}

MAC_CHECK_PROBE_DEFINE2(chan_check_connect, "struct ucred *",
    "struct chanlistener *");

int
mac_chan_check_connect_impl(struct ucred *cred, struct chanlistener *cl)
{
	int error;

	MAC_POLICY_CHECK(chan_check_connect, cred, cl);
	MAC_CHECK_PROBE2(chan_check_connect, error, cred, cl);

	return (error);
}

MAC_CHECK_PROBE_DEFINE2(chan_check_accept, "struct ucred *",
    "struct chanlistener *");

int
mac_chan_check_accept_impl(struct ucred *cred, struct chanlistener *cl)
{
	int error;

	MAC_POLICY_CHECK(chan_check_accept, cred, cl);
	MAC_CHECK_PROBE2(chan_check_accept, error, cred, cl);

	return (error);
}

MAC_CHECK_PROBE_DEFINE3(chan_check_send, "struct ucred *",
    "struct chan_end *", "u_int");

int
mac_chan_check_send_impl(struct ucred *cred, struct chan_end *ce,
    u_int nfds)
{
	int error;

	MAC_POLICY_CHECK(chan_check_send, cred, ce, ce->ce_label, nfds);
	MAC_CHECK_PROBE3(chan_check_send, error, cred, ce, nfds);

	return (error);
}

MAC_CHECK_PROBE_DEFINE2(chan_check_recv, "struct ucred *",
    "struct chan_end *");

int
mac_chan_check_recv_impl(struct ucred *cred, struct chan_end *ce)
{
	int error;

	MAC_POLICY_CHECK(chan_check_recv, cred, ce, ce->ce_label);
	MAC_CHECK_PROBE2(chan_check_recv, error, cred, ce);

	return (error);
}

MAC_CHECK_PROBE_DEFINE2(chan_check_ctl, "struct ucred *",
    "struct chan_end *");

int
mac_chan_check_ctl_impl(struct ucred *cred, struct chan_end *ce)
{
	int error;

	MAC_POLICY_CHECK(chan_check_ctl, cred, ce, ce->ce_label);
	MAC_CHECK_PROBE2(chan_check_ctl, error, cred, ce);

	return (error);
}
