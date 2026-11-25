/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * libexecguard(3): a Capability Broker registers an exec attach token with
 * the exec guard over system.ExecGuard.Broker (bsd.execguard.v1).  One
 * session per registration; closing it deregisters.  Every call waits for
 * the guard's answer or the session's end, with no timeout of its own: the
 * guard is a Core daemon and a session that dies answers at once.
 */

#include <sys/param.h>

#include <errno.h>
#include <fidl/bsd.execguard.v1/c/bsd.h>
#include <fidl/bsd/runtime_c.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <libservice.h>

#include "execguard.h"

struct execguard_registration {
	struct fidl_bsd_connection *connection;
};

struct eg_call {
	bool		done;
	bool		malformed;
	int		error;		/* transport */
	int		status;		/* the guard's errno */
	struct execguard_reg_info info;
};

/* Wait for the call to complete or the session to end. */
static int
eg_wait(struct fidl_bsd_connection *connection, int error,
    struct eg_call *call)
{

	while (error == 0 && !call->done)
		error = fidl_bsd_connection_poll(connection, -1);
	if (error == 0 && call->error != 0)
		error = call->error;
	if (error == 0 && call->malformed)
		error = EPROTO;
	if (error == 0 && call->status != 0)
		error = call->status;
	return (error);
}

static void
eg_info_reply(void *context, int error,
    struct bsd_execguard_v1_ProtocolInfo *value)
{
	struct eg_call *call = context;

	call->done = true;
	call->error = error;
	if (error == 0 && (value == NULL ||
	    value->wire_version != EXECGUARD_WIRE_VERSION))
		call->error = EPROTONOSUPPORT;
}

static void
eg_register_reply(void *context, int error,
    struct bsd_execguard_v1_Broker_Register_Result *value)
{
	struct eg_call *call = context;

	call->done = true;
	call->error = error;
	if (error != 0)
		return;
	if (value == NULL)
		call->malformed = true;
	else if (value->tag == bsd_execguard_v1_Broker_Register_Result_err_tag) {
		if (value->value.err == 0 || value->value.err > ELAST)
			call->malformed = true;
		else
			call->status = (int)value->value.err;
	} else if (value->tag !=
	    bsd_execguard_v1_Broker_Register_Result_response_tag)
		call->malformed = true;
	else {
		call->info.registration_id =
		    value->value.response.registration_id;
		call->info.guard_epoch = value->value.response.guard_epoch;
		call->info.priority = value->value.response.priority;
		call->info.offer_ms = value->value.response.offer_ms;
	}
}

static void
eg_deregister_reply(void *context, int error,
    struct bsd_execguard_v1_Broker_Deregister_Result *value)
{
	struct eg_call *call = context;

	call->done = true;
	call->error = error;
	if (error != 0)
		return;
	if (value == NULL)
		call->malformed = true;
	else if (value->tag ==
	    bsd_execguard_v1_Broker_Deregister_Result_err_tag) {
		if (value->value.err == 0 || value->value.err > ELAST)
			call->malformed = true;
		else
			call->status = (int)value->value.err;
	} else if (value->tag !=
	    bsd_execguard_v1_Broker_Deregister_Result_response_tag)
		call->malformed = true;
}

int
execguard_broker_register_session(int session_fd, int token_fd,
    uint32_t flags, uint32_t max_offer_ms,
    struct execguard_registration **regp, struct execguard_reg_info *info)
{
	struct bsd_execguard_v1_RegisterRequest request;
	struct execguard_registration *reg;
	struct fidl_bsd_empty empty = { 0 };
	struct eg_call call;
	uint32_t txid;
	int error;

	if (regp == NULL || token_fd < 0 ||
	    (flags & ~EXECGUARD_REG_VALID) != 0) {
		(void)close(session_fd);
		errno = EINVAL;
		return (-1);
	}
	reg = calloc(1, sizeof(*reg));
	if (reg == NULL) {
		(void)close(session_fd);
		return (-1);
	}
	/* The connection consumes session_fd only on success. */
	error = fidl_bsd_connection_create(session_fd, FIDL_BSD_CLIENT,
	    &reg->connection);
	if (error != 0) {
		(void)close(session_fd);
		free(reg);
		errno = error;
		return (-1);
	}
	memset(&call, 0, sizeof(call));
	error = eg_wait(reg->connection,
	    bsd_execguard_v1_Broker_GetProtocolInfo(reg->connection, &empty,
	    eg_info_reply, &call, &txid), &call);
	if (error == 0) {
		memset(&call, 0, sizeof(call));
		memset(&request, 0, sizeof(request));
		/* Borrowed: the bindings send a duplicate of the token. */
		request.token = token_fd;
		request.flags = flags;
		request.max_offer_ms = max_offer_ms;
		error = eg_wait(reg->connection,
		    bsd_execguard_v1_Broker_Register(reg->connection, &request,
		    eg_register_reply, &call, &txid), &call);
	}
	if (error != 0) {
		fidl_bsd_connection_destroy(reg->connection);
		free(reg);
		errno = error;
		return (-1);
	}
	if (info != NULL)
		*info = call.info;
	*regp = reg;
	return (0);
}

int
execguard_broker_register(int token_fd, uint32_t flags, uint32_t max_offer_ms,
    struct execguard_registration **regp, struct execguard_reg_info *info)
{
	int session_fd;

	if (service_open(EXECGUARD_SERVICE, &session_fd) == -1)
		return (-1);
	return (execguard_broker_register_session(session_fd, token_fd, flags,
	    max_offer_ms, regp, info));
}

int
execguard_broker_deregister(struct execguard_registration *reg)
{
	struct fidl_bsd_empty empty = { 0 };
	struct eg_call call;
	uint32_t txid;
	int error;

	if (reg == NULL) {
		errno = EINVAL;
		return (-1);
	}
	memset(&call, 0, sizeof(call));
	error = eg_wait(reg->connection,
	    bsd_execguard_v1_Broker_Deregister(reg->connection, &empty,
	    eg_deregister_reply, &call, &txid), &call);
	execguard_registration_close(reg);
	if (error != 0) {
		errno = error;
		return (-1);
	}
	return (0);
}

int
execguard_registration_fd(const struct execguard_registration *reg)
{

	return (fidl_bsd_connection_fd(reg->connection));
}

void
execguard_registration_close(struct execguard_registration *reg)
{

	if (reg == NULL)
		return;
	fidl_bsd_connection_destroy(reg->connection);
	free(reg);
}
