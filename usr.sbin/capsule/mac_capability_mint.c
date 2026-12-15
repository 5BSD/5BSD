/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * MAC_CAPABILITY token minting and channel/coalition creation for capsule.
 */

#include <sys/ioctl.h>
#include <sys/socket.h>
#include <netinet/in.h>

#include <dev/mac_capability/mac_capability_capprotect_proto.h>
#include <dev/mac_capability/mac_capability_coalition_proto.h>
#include <dev/mac_capability/mac_capability_ioctl.h>
#include <dev/mac_capability/mac_capability_isolation_proto.h>
#include <dev/mac_capability/mac_capability_system_proto.h>

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <syslog.h>
#include <unistd.h>

#include <channel.h>

#include "mac_capability_priv.h"
#include "gates.h"
#include "capsule_daemon.h"
#include "probes.h"

/*
 * Mint a network isolation access token for one endpoint.  Capsule
 * must already hold a claim covering the endpoint.
 * Returns the token fd on success, -1 on failure.
 */
int
mac_capability_mint_net_token(const struct ort_net_claim *nc)
{
	struct fi_net_request req;
	struct fi_reply reply;
	int token_fd;

	if (mac_capability_isolation_fd == -1) {
		syslog(LOG_WARNING, "mint_net_token: isolation not connected");
		return (-1);
	}

	token_fd = -1;

	memset(&req, 0, sizeof(req));
	req.op = FI_OP_MINT_NET;
	req.domain = nc->domain;
	req.protocol = nc->protocol;
	req.port_min = htons(nc->port_min);
	req.port_max = htons(nc->port_max);
	req.direction = nc->direction;
	req.prefix = nc->prefix;
	memcpy(req.addr, nc->addr, sizeof(req.addr));

	if (mac_capability_do_call_fds(mac_capability_isolation_fd,
	    &req, sizeof(req), NULL, 0, &reply, sizeof(reply),
	    &token_fd, 1) == -1) {
		syslog(LOG_WARNING, "mint_net_token: %m");
		return (-1);
	}

	return (token_fd);
}

int
mac_capability_mint_vsock_token(const struct ort_vsock_claim *vc)
{
	struct fi_vsock_request req;
	struct fi_reply reply;
	int token_fd = -1;

	memset(&req, 0, sizeof(req));
	req.op = FI_OP_MINT_VSOCK;
	req.cid = vc->cid;
	req.port_min = vc->port_min;
	req.port_max = vc->port_max;
	req.direction = vc->direction;
	if (mac_capability_do_call_fds(mac_capability_isolation_fd,
	    &req, sizeof(req), NULL, 0, &reply, sizeof(reply),
	    &token_fd, 1) == -1)
		return (-1);
	return (token_fd);
}

/*
 * Mint a system access token for the given gate bitmask.
 * Returns the token fd on success, -1 on failure.
 */
int
mac_capability_mint_system_token(uint32_t gates)
{
	struct sys_request req;
	int token_fd;

	if (mac_capability_system_fd == -1) {
		syslog(LOG_WARNING, "mint_system_token: system not connected");
		return (-1);
	}

	/*
	 * Claim the requested gates on THIS (persistent) system connection
	 * immediately before minting, so the connection's gate set always
	 * covers what we are about to mint — regardless of what else has been
	 * claimed or released on it.  The kernel CLAIM accumulates idempotently
	 * (re-claiming a held gate is a no-op), the connection lives for the
	 * whole run, and the claim is never released, so the covering claim
	 * outlives the token and every daemon restart.  The gates come from the
	 * (veriexec-verified) manifest declaration relayed by switchboard, not a
	 * hardcoded list — declaration is the grant.
	 */
	if (mac_capability_claim_system_gate_bits(gates) != 0) {
		syslog(LOG_WARNING, "mint_system_token: claim 0x%x: %m", gates);
		return (-1);
	}

	token_fd = -1;

	memset(&req, 0, sizeof(req));
	req.op = SYS_OP_MINT;
	req.gates = gates;

	if (mac_capability_do_call_fds(mac_capability_system_fd,
	    &req, sizeof(req), NULL, 0, NULL, 0, &token_fd, 1) == -1) {
		syslog(LOG_WARNING, "mint_system_token: mint 0x%x: %m", gates);
		return (-1);
	}

	return (token_fd);
}

/*
 * Create a channel: two connected channel(4) ends from
 * mac_capability_channel_create(2), answering the mac_capability(4)
 * channel ioctls through the kernel's transition shim (S2,
 * channel-ipc-promotion.md 13; S3 moves to chan_pair(2)).
 * Sets *capsule_end and *child_end, both close-on-exec.
 * Returns 0 on success, -1 on failure.
 */
int
mac_capability_create_channel(int *capsule_end, int *child_end)
{
	int fds[2];

	/* As before: no channel while Capsule holds no device claim. */
	if (mac_capability_fd == -1)
		return (-1);
	if (mac_capability_channel_create(fds) == -1) {
		syslog(LOG_WARNING, "create_channel: %m");
		return (-1);
	}
	if (fcntl(fds[0], F_SETFD, FD_CLOEXEC) == -1 ||
	    fcntl(fds[1], F_SETFD, FD_CLOEXEC) == -1) {
		syslog(LOG_WARNING, "create_channel: fcntl CLOEXEC: %m");
		close(fds[0]);
		close(fds[1]);
		return (-1);
	}
	*capsule_end = fds[0];
	*child_end = fds[1];
	return (0);
}

/*
 * Create a coalition instance.
 * Returns the coalition fd on success, -1 on failure.
 */
int
mac_capability_create_coalition(void)
{
	int fd;

	if (mac_capability_fd == -1)
		return (-1);
	fd = mac_capability_svc_connect("coalition");
	if (fd >= 0)
		(void)fcntl(fd, F_SETFL, O_NONBLOCK);
	return (fd);
}
