/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
#ifndef BSDNETWORK_FABRIC_ADMISSION_H
#define BSDNETWORK_FABRIC_ADMISSION_H
#include <bsm/audit.h>
#include "config.h"

/* Trusted broker lookup metadata, never fields from an application request. */
struct fabric_launch_identity {
	bool launched_main;
	uint64_t uniqueid, execgen;
	int32_t prison;
};
struct fabric_admission {
	char label[NETWORKCMP_CONFIG_LABEL_MAX + 1];
	enum networkcmp_fabric_role role;
	struct fabric_launch_identity identity;
};
/* Config must be parser-validated and immutable. No default or admin bypass.
 * Bind once per accepted Fabric session; caller checks the listener name and
 * translates broker metadata. EACCES for absent role/main proof, EINVAL for
 * invalid arguments. Failure leaves output untouched. No descriptor ownership.
 */
int fabric_admission_bind(const struct networkcmp_config *, const char *,
    const struct fabric_launch_identity *, struct fabric_admission *);
/* Check the original request's kernel audit token BEFORE dispatch/journaling.
 * NULL/mismatched token is EPERM. Never substitute a payload or cached token.
 * This checks sender binding only; method-specific role policy is separate.
 */
int fabric_admission_check(const struct fabric_admission *, const audit_token_t *);
/* Private dispatch identifiers, not wire ordinals. Keep all handlers explicit. */
enum fabric_method {
	FABRIC_METHOD_PROTOCOL_INFO,
	FABRIC_METHOD_ENSURE_NETWORK,
	FABRIC_METHOD_DELETE_NETWORK,
	FABRIC_METHOD_BIND_PORT,
	FABRIC_METHOD_UPDATE_PORT_POLICY,
	FABRIC_METHOD_UPDATE_REMOTE_GROUP,
	FABRIC_METHOD_UNBIND_PORT,
	FABRIC_METHOD_SNAPSHOT,
	FABRIC_METHOD_WATCH,
	FABRIC_METHOD_PLUG_PORT,
	FABRIC_METHOD_UNPLUG_PORT,
	FABRIC_METHOD_GET_PORT,
	FABRIC_METHOD_OPEN_PORT_DATA,
	FABRIC_METHOD_COUNT
};
/* Combined check to run before replay, capture, queueing or kernel effects.
 * Protocol negotiation is common to every admitted role. Unknown methods,
 * mismatched senders and role-denied methods return EPERM.
 */
int fabric_admission_authorize(const struct fabric_admission *,
    const audit_token_t *, enum fabric_method);
struct fidl_bsd_request;
/* Extract the original request stamp, then apply sender and method policy.
 * Missing original message/stamp fails EPERM. No payload identity is accepted.
 */
int fabric_admission_request(const struct fabric_admission *,
    const struct fidl_bsd_request *, enum fabric_method);
struct service_identity;
/* listener_name comes from the provider's own listener table. Only the Fabric
 * listener may translate this broker identity. Legacy/missing metadata is
 * EACCES, invalid arguments EINVAL; output remains unchanged on failure.
 */
int fabric_admission_from_service(const struct networkcmp_config *,
    const char *listener_name, const struct service_identity *,
    struct fabric_admission *);
#endif
