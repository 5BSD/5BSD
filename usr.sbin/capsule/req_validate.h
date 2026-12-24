/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * Shared request validation helpers.  Used by capsule_proto.c
 * (mint handlers) and capsule_proto_claims.c (claim/release
 * handlers) to avoid triplicating field validation logic.
 *
 * These are static inline so both translation units can use
 * them without cross-module linkage, mirroring claim_check.h.
 */

#ifndef REQ_VALIDATE_H
#define REQ_VALIDATE_H

#include <sys/param.h>
#include <sys/socket.h>
#include <netinet/in.h>

#include <stdbool.h>
#include <ctype.h>
#include <stdint.h>
#include <string.h>

#include <capsulert.h>
#include <dev/mac_capability/mac_capability_isolation_proto.h>	/* FI_JAIL_ALL */

#include "capsule_svc_proto.h"
#include "config.h"

/* Exact wire shape; no aliases in trailing bytes or operation dispatch. */
static inline bool
validate_boot_req(const void *payload, uint32_t len,
    const struct capsule_boot_storage_req **reqp, int *errp)
{
	const struct capsule_boot_storage_req *req = payload;
	size_t length, i;

	if (payload == NULL || len != sizeof(*req))
		goto invalid;
	if (req->op != CAPSULE_OP_BOOT_STORAGE &&
	    req->op != CAPSULE_OP_BOOT_CRYPTO)
		goto invalid;
	length = strnlen(req->recipient, sizeof(req->recipient));
	if (length == 0 || length == sizeof(req->recipient))
		goto invalid;
	for (i = length; i < sizeof(req->recipient); i++)
		if (req->recipient[i] != '\0')
			goto invalid;
	*reqp = req;
	return (true);
invalid:
	*errp = EINVAL;
	return (false);
}

static inline bool
validate_service_req(const void *payload, uint32_t len,
    const struct capsule_service_req **reqp, int *errp)
{
	const struct capsule_service_req *req;

	if (len != sizeof(*req)) {
		*errp = EINVAL;
		return (false);
	}
	req = payload;
	if (req->_pad != 0 ||
	    memchr(req->name, '\0', sizeof(req->name)) == NULL ||
	    (strcmp(req->name, "mount") != 0 &&
	    strcmp(req->name, "node") != 0 &&
	    strcmp(req->name, "accounting") != 0)) {
		*errp = EINVAL;
		return (false);
	}
	*reqp = req;
	return (true);
}

/*
 * Validate an capsule_net_req and populate an ort_net_claim.
 * Returns true on success, false on validation failure with
 * *errp set.
 */
static inline bool
validate_net_req(const void *payload, uint32_t len,
    struct ort_net_claim *nc, int *errp)
{
	const struct capsule_net_req *req;

	if (len != sizeof(*req)) {
		*errp = EINVAL;
		return (false);
	}
	req = payload;

	if (req->_pad != 0 || req->_reserved[0] != 0 ||
	    req->_reserved[1] != 0 || req->direction == 0 ||
	    (req->direction & ~ORT_NET_DIR_ANY) != 0 ||
	    (req->domain != 0 && req->domain != AF_INET &&
	    req->domain != AF_INET6 && req->domain != AF_BLUETOOTH) ||
	    (req->protocol != 0 && req->protocol != IPPROTO_TCP &&
	    req->protocol != IPPROTO_UDP &&
	    req->protocol != ORT_BTPROTO_HCI &&
	    req->protocol != ORT_BTPROTO_L2CAP &&
	    req->protocol != ORT_BTPROTO_RFCOMM &&
	    req->protocol != ORT_BTPROTO_SCO &&
	    req->protocol != ORT_BTPROTO_ISO) ||
	    (req->domain == AF_BLUETOOTH &&
	    (req->protocol == IPPROTO_TCP || req->protocol == IPPROTO_UDP)) ||
	    (req->domain != 0 && req->domain != AF_BLUETOOTH &&
	    req->protocol != 0 && req->protocol != IPPROTO_TCP &&
	    req->protocol != IPPROTO_UDP) ||
	    req->prefix > 128 ||
	    (req->domain == AF_INET && req->prefix > 32) ||
	    (req->domain == AF_BLUETOOTH && req->prefix != 0 &&
	    req->prefix != 48) ||
	    (req->domain == 0 && (req->prefix != 0 ||
	    memcmp(req->addr, (const uint8_t[16]){ 0 }, 16) != 0)) ||
	    req->port_min > req->port_max) {
		*errp = EINVAL;
		return (false);
	}

	memset(nc, 0, sizeof(*nc));
	nc->domain = req->domain;
	nc->protocol = req->protocol;
	nc->port_min = req->port_min;
	nc->port_max = req->port_max;
	nc->direction = req->direction;
	nc->prefix = req->prefix;
	memcpy(nc->addr, req->addr, sizeof(nc->addr));
	return (true);
}

static inline bool
validate_vsock_req(const void *payload, uint32_t len,
    struct ort_vsock_claim *vc, int *errp)
{
	const struct capsule_vsock_req *req;

	if (len != sizeof(*req)) {
		*errp = EINVAL;
		return (false);
	}
	req = payload;
	if (req->_pad != 0 ||
	    memcmp(req->_reserved, (const uint8_t[7]){ 0 }, 7) != 0 ||
	    req->port_min > req->port_max || req->direction == 0 ||
	    (req->direction & ~ORT_NET_DIR_ANY) != 0) {
		*errp = EINVAL;
		return (false);
	}
	vc->cid = req->cid;
	vc->port_min = req->port_min;
	vc->port_max = req->port_max;
	vc->direction = req->direction;
	return (true);
}

/*
 * CAPSULE_OP_SET_SYSTEM_CONNECTOR: a SwitchBoard that is not the boot's hands
 * over its system listener's connector, which this Capsule gives to a root
 * control client (CTL_OP_LOOKUP).  A PID 1 Capsule holds nothing for
 * SwitchBoard (channel-ipc-promotion.md S7: the kernel's system route is the
 * boot's discovery), so it answers ENOTSUP, before any other check, as it
 * does for an operation it does not have.  Otherwise the request is the bare
 * header with one descriptor (EINVAL).
 */
static inline bool
validate_system_connector_req(uint32_t len, int fd, bool pid1, int *errp)
{

	if (pid1) {
		*errp = ENOTSUP;
		return (false);
	}
	if (len != sizeof(struct capsule_req_hdr) || fd < 0) {
		*errp = EINVAL;
		return (false);
	}
	return (true);
}

#endif /* REQ_VALIDATE_H */
