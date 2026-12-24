/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <unistd.h>
#include <libservice.h>
#include "fabric_session.h"

struct fabric_session {
	struct fabric_admission admission;
	struct fidl_bsd_connection *connection;
	struct fabric_dispatch *dispatch;
	size_t holds;
	bool disconnected;
};

static int
close_unadopted(int fd, int error)
{
	if (fd >= 0 && close(fd) == -1)
		return (errno);
	return (error);
}

int
fabric_session_create(int fd, const struct networkcmp_config *config,
    const char *listener, const struct service_identity *identity,
    const struct fidl_bsd_options *options,
    const struct bsd_network_v1_NetworkFabric_server *operations, void *context,
    struct fabric_session **out)
{
	struct fabric_admission admission;
	struct fabric_session *session;
	int error;

	if (out != NULL)
		*out = NULL;
	if (fd < 0 || options == NULL || operations == NULL || out == NULL)
		return (close_unadopted(fd, EINVAL));
	error = fabric_admission_from_service(config, listener, identity, &admission);
	if (error != 0)
		return (close_unadopted(fd, error));
	session = calloc(1, sizeof(*session));
	if (session == NULL)
		return (close_unadopted(fd, ENOMEM));
	session->admission = admission;
	error = service_harden_fd(fd, 0) == -1 ? errno :
	    fidl_bsd_connection_create_with_options(fd, FIDL_BSD_SERVER, options,
	    &session->connection);
	if (error != 0) {
		free(session);
		return (close_unadopted(fd, error));
	}
	/* The connection now owns fd, including all subsequent failure paths. */
	error = fabric_dispatch_bind(session->connection, &session->admission,
	    operations, context, &session->dispatch);
	if (error != 0) {
		fidl_bsd_connection_destroy(session->connection);
		free(session);
		return (error);
	}
	*out = session;
	return (0);
}

struct fidl_bsd_connection *
fabric_session_connection(struct fabric_session *session)
{
	return (session != NULL ? session->connection : NULL);
}

const struct fabric_admission *
fabric_session_identity(const struct fabric_session *session)
{
	return (session != NULL ? &session->admission : NULL);
}

int
fabric_session_hold(struct fabric_session *session)
{
	if (session == NULL)
		return (EINVAL);
	if (session->disconnected || fidl_bsd_connection_error(session->connection) != 0)
		return (ESHUTDOWN);
	if (session->holds == SIZE_MAX)
		return (EOVERFLOW);
	session->holds++;
	return (0);
}

int
fabric_session_release(struct fabric_session *session)
{
	if (session == NULL || session->holds == 0)
		return (EINVAL);
	session->holds--;
	return (0);
}

void
fabric_session_disconnect(struct fabric_session *session, int error)
{
	if (session != NULL && !session->disconnected) {
		session->disconnected = true;
		fidl_bsd_connection_close(session->connection, error > 0 ? error : ECONNRESET);
	}
}

int
fabric_session_destroy(struct fabric_session *session)
{
	if (session == NULL)
		return (EINVAL);
	if (session->holds != 0)
		return (EBUSY);
	fidl_bsd_connection_destroy(session->connection);
	fabric_dispatch_destroy(session->dispatch);
	free(session);
	return (0);
}
