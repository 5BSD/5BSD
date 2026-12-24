/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard
 */
#ifndef _SERVICE_NAME_RESULT_H_
#define _SERVICE_NAME_RESULT_H_

#include <errno.h>
#include <stdbool.h>
#include <string.h>
#include "switchboard_svc_proto.h"

/* A retry is safe only after a validated peer reply rejects the extension. */
static inline int
service_name_result_negotiate(const char *name, int status,
    int (*exchange)(const struct svc_name_result_req *, bool *, void *),
    void *context)
{
	struct svc_name_result_req request;
	bool peer_reply = false;

	if (status < 0)
		status = EIO;
	memset(&request, 0, sizeof(request));
	request.op = SVC_OP_NAME_RESULT;
	request.status = status;
	if (status == 0)
		request.flags = SVC_NAME_RESULT_IDENTITY_V2;
	strlcpy(request.name, name, sizeof(request.name));
	if (exchange(&request, &peer_reply, context) == 0)
		return (0);
	/* Old SwitchBoard rejects unknown flags before publishing the name. */
	if (!peer_reply || request.flags == 0 || errno != EINVAL)
		return (-1);
	request.flags = 0;
	peer_reply = false;
	return (exchange(&request, &peer_reply, context));
}
#endif
