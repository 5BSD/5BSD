/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
#include <channel.h>
#include <errno.h>
#include <fidl/bsd/runtime_c.h>
#include "fabric_admission.h"

int
fabric_admission_request(const struct fabric_admission *admitted,
    const struct fidl_bsd_request *request, enum fabric_method method)
{
	const struct channel_message *message;
	audit_token_t token;

	if (admitted == NULL || request == NULL)
		return (EPERM);
	message = fidl_bsd_request_native(request);
	if (message == NULL || channel_message_audit_token(message, &token) == -1)
		return (EPERM);
	return (fabric_admission_authorize(admitted, &token, method));
}
