/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard
 */
#ifndef _SERVICE_IDENTITY_WIRE_H_
#define _SERVICE_IDENTITY_WIRE_H_

#include <stdbool.h>
#include <string.h>

#include "libservice.h"
#include "switchboard_svc_proto.h"

/* Internal format helpers shared by admission/accept and their pure tests. */
static inline bool
service_identity_size_valid(size_t size)
{
	return (size == sizeof(struct service_identity) ||
	    size == SERVICE_IDENTITY_V1_SIZE);
}

/* Reject unsupported lengths before reading data; leave output unchanged on error. */
static inline bool
service_identity_decode(const void *data, size_t length,
    struct svc_new_client_msg *out)
{
	struct svc_new_client_msg n;
	uint8_t generation = 0;

	if (data == NULL || out == NULL ||
	    (length != SVC_NEW_CLIENT_V1_SIZE && length != sizeof(n)))
		return (false);
	memset(&n, 0, sizeof(n));
	memcpy(&n, data, length);
	if (n.op != SVC_OP_NEW_CLIENT ||
	    (length == SVC_NEW_CLIENT_V1_SIZE &&
	    (n.flags != 0 || n.client_prison != 0)) ||
	    (n.flags & ~SVC_NEW_CLIENT_F_LAUNCH_MAIN) != 0 ||
	    ((n.client_uniqueid == 0) != (n.client_execgen == 0)) ||
	    ((n.flags & SVC_NEW_CLIENT_F_LAUNCH_MAIN) != 0 &&
	    (n.client_uniqueid == 0 || n.client_imageid == 0)))
		return (false);
	for (size_t i = 0; i < sizeof(n.reserved8); i++)
		if (n.reserved8[i] != 0)
			return (false);
	if (strnlen(n.service_name, sizeof(n.service_name)) == sizeof(n.service_name) ||
	    strnlen(n.client_label, sizeof(n.client_label)) == sizeof(n.client_label) ||
	    n.resource_owner[0] == '\0' ||
	    strnlen(n.resource_owner, sizeof(n.resource_owner)) == sizeof(n.resource_owner) ||
	    strnlen(n.container, sizeof(n.container)) == sizeof(n.container))
		return (false);
	for (size_t i = 0; i < SVC_GROUPS_MAX; i++)
		if (strnlen(n.groups[i], sizeof(n.groups[i])) == sizeof(n.groups[i]))
			return (false);
	for (size_t i = 0; i < sizeof(n.generation); i++)
		generation |= n.generation[i];
	if (generation == 0)
		return (false);
	*out = n;
	return (true);
}

/* The message has passed decode. Copy only a supported caller-owned prefix. */
static inline bool
service_identity_export(void *out, size_t size,
    const struct svc_new_client_msg *n)
{
	struct service_identity id;

	if (out == NULL || n == NULL || !service_identity_size_valid(size))
		return (false);
	memset(&id, 0, sizeof(id));
	id.size = size;
	strlcpy(id.service_name, n->service_name, sizeof(id.service_name));
	strlcpy(id.client_label, n->client_label, sizeof(id.client_label));
	strlcpy(id.resource_owner, n->resource_owner, sizeof(id.resource_owner));
	memcpy(id.installation, n->generation, sizeof(id.installation));
	/* Session rights are the unmodified broker grant. */
	id.rights = n->rights;
	id.storage_client_id = n->storage_client_id;
	id.client_imageid = n->client_imageid;
	id.client_abi = n->client_abi;
	strlcpy(id.container, n->container, sizeof(id.container));
	for (size_t i = 0; i < SERVICE_GROUPS_MAX; i++)
		strlcpy(id.groups[i], n->groups[i], sizeof(id.groups[i]));
	if (size != SERVICE_IDENTITY_V1_SIZE) {
		id.flags = (uint8_t)n->flags;
		id.client_prison = n->client_prison;
		id.client_uniqueid = n->client_uniqueid;
		id.client_execgen = n->client_execgen;
	}
	memcpy(out, &id, size);
	return (true);
}
#endif
