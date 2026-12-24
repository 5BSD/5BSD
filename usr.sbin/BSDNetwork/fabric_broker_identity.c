/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
#include <errno.h>
#include <string.h>
#include <libservice.h>
#include <networkcmp_protocol.h>
#include "fabric_admission.h"

int
fabric_admission_from_service(const struct networkcmp_config *config,
    const char *listener_name, const struct service_identity *identity,
    struct fabric_admission *out)
{
	struct fabric_launch_identity launch;

	if (config == NULL || listener_name == NULL || identity == NULL || out == NULL)
		return (EINVAL);
	/* Check size before reading any field beyond the caller's old prefix. */
	if (identity->size != sizeof(*identity) ||
	    strcmp(listener_name, NETWORKCMP_FABRIC_INTERFACE) != 0)
		return (EACCES);
	if (strnlen(identity->service_name, sizeof(identity->service_name)) ==
	    sizeof(identity->service_name) ||
	    strcmp(identity->service_name, listener_name) != 0 ||
	    identity->flags != SERVICE_IDENTITY_F_LAUNCH_MAIN ||
	    identity->client_imageid == 0)
		return (EACCES);
	for (size_t i = 0; i < sizeof(identity->reserved8); i++)
		if (identity->reserved8[i] != 0)
			return (EACCES);
	launch.launched_main = true;
	launch.uniqueid = identity->client_uniqueid;
	launch.execgen = identity->client_execgen;
	launch.prison = identity->client_prison;
	return (fabric_admission_bind(config, identity->client_label, &launch, out));
}
