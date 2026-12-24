/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
#include <bsm/libbsm.h>
#include <errno.h>
#include <string.h>
#include "fabric_admission.h"

static bool
role_valid(enum networkcmp_fabric_role role)
{
	return (role == NETWORKCMP_FABRIC_ROLE_AGENT ||
	    role == NETWORKCMP_FABRIC_ROLE_COMPUTE ||
	    role == NETWORKCMP_FABRIC_ROLE_HYPERVISOR);
}

int
fabric_admission_bind(const struct networkcmp_config *config, const char *label,
    const struct fabric_launch_identity *identity, struct fabric_admission *out)
{
	struct fabric_admission admitted;

	if (config == NULL || label == NULL || identity == NULL || out == NULL ||
	    config->nroles > NETWORKCMP_CONFIG_CLIENT_MAX)
		return (EINVAL);
	if (!config->fabric_enabled || label[0] == '\0' ||
	    strnlen(label, sizeof(admitted.label)) == sizeof(admitted.label) ||
	    !identity->launched_main || identity->uniqueid == 0 ||
	    identity->execgen == 0 || identity->prison < 0)
		return (EACCES);
	memset(&admitted, 0, sizeof(admitted));
	for (size_t i = 0; i < config->nroles; i++) {
		if (strncmp(label, config->roles[i].label, sizeof(admitted.label)) != 0)
			continue;
		if (!role_valid(config->roles[i].role))
			return (EACCES);
		admitted.role = config->roles[i].role;
		break;
	}
	if (!role_valid(admitted.role))
		return (EACCES);
	strlcpy(admitted.label, label, sizeof(admitted.label));
	admitted.identity = *identity;
	*out = admitted;
	return (0);
}

int
fabric_admission_check(const struct fabric_admission *admitted,
    const audit_token_t *token)
{
	if (admitted == NULL || token == NULL || !role_valid(admitted->role) ||
	    !admitted->identity.launched_main || admitted->identity.uniqueid == 0 ||
	    admitted->identity.execgen == 0 || admitted->identity.prison < 0 ||
	    audit_token_to_uniqueid(*token) != admitted->identity.uniqueid ||
	    audit_token_to_execgen(*token) != admitted->identity.execgen ||
	    audit_token_to_jid(*token) != admitted->identity.prison)
		return (EPERM);
	return (0);
}

int
fabric_admission_authorize(const struct fabric_admission *admitted,
    const audit_token_t *token, enum fabric_method method)
{
	enum networkcmp_fabric_role required;
	int error;

	error = fabric_admission_check(admitted, token);
	if (error != 0)
		return (error);
	switch (method) {
	case FABRIC_METHOD_PROTOCOL_INFO:
		/* Every typed client negotiates before issuing role-specific work. */
		return (0);
	case FABRIC_METHOD_ENSURE_NETWORK:
	case FABRIC_METHOD_DELETE_NETWORK:
	case FABRIC_METHOD_BIND_PORT:
	case FABRIC_METHOD_UPDATE_PORT_POLICY:
	case FABRIC_METHOD_UPDATE_REMOTE_GROUP:
	case FABRIC_METHOD_UNBIND_PORT:
	case FABRIC_METHOD_SNAPSHOT:
	case FABRIC_METHOD_WATCH:
		required = NETWORKCMP_FABRIC_ROLE_AGENT;
		break;
	case FABRIC_METHOD_GET_PORT:
		/* Agent reconciles bindings; compute observes its plug result. */
		return (admitted->role == NETWORKCMP_FABRIC_ROLE_AGENT ||
		    admitted->role == NETWORKCMP_FABRIC_ROLE_COMPUTE ? 0 : EPERM);
	case FABRIC_METHOD_PLUG_PORT:
	case FABRIC_METHOD_UNPLUG_PORT:
		required = NETWORKCMP_FABRIC_ROLE_COMPUTE;
		break;
	case FABRIC_METHOD_OPEN_PORT_DATA:
		required = NETWORKCMP_FABRIC_ROLE_HYPERVISOR;
		break;
	default:
		return (EPERM);
	}
	return (admitted->role == required ? 0 : EPERM);
}
