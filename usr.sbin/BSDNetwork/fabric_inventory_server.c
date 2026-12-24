/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include "fabric_control.h"
#include "fabric_inventory.h"
#include "fabric_keeper_inspect.h"
#include "fabric_inventory_server.h"

enum inventory_server_phase { SERVER_WAIT, SERVER_SEND, SERVER_END, SERVER_FAILED };
struct fabric_inventory_server {
	const struct fabric_keeper *keeper;
	struct channel *channel;
	struct fabric_control_peer peer;
	struct fabric_keeper_info record;
	uint64_t cursor;
	enum inventory_server_phase phase;
	int status, error;
};
static int
server_fail(struct fabric_inventory_server *server, int error)
{
	server->phase = SERVER_FAILED;
	server->error = error > 0 && error <= ELAST ? error : EPROTO;
	return (server->error);
}
int
fabric_inventory_server_create(const struct fabric_keeper *keeper,
    struct channel *channel, const struct fabric_control_peer *peer,
    struct fabric_inventory_server **out)
{
	struct fabric_inventory_server *server;

	if (keeper == NULL || channel == NULL || peer == NULL || out == NULL ||
	    peer->generation == 0 || peer->uniqueid == 0 || peer->execgen == 0 ||
	    peer->prison < 0)
		return (EINVAL);
	server = calloc(1, sizeof(*server));
	if (server == NULL)
		return (ENOMEM);
	server->keeper = keeper;
	server->channel = channel;
	server->peer = *peer;
	server->phase = SERVER_WAIT;
	*out = server;
	return (0);
}
int
fabric_inventory_server_receive(struct fabric_inventory_server *server,
    const struct channel_message *message)
{
	uint64_t after;
	int error;

	if (server == NULL || message == NULL)
		return (EINVAL);
	if (server->phase == SERVER_FAILED)
		return (server->error);
	error = fabric_inventory_receive_next(&server->peer, message, &after);
	if (error == ENOMSG)
		return (error);
	if (error != 0)
		return (server_fail(server, error));
	if (server->phase != SERVER_WAIT || after != server->cursor)
		return (server_fail(server, EPROTO));
	server->record = (struct fabric_keeper_info){ 0 };
	server->status = fabric_keeper_inspect_next(server->keeper, after, &server->record);
	server->phase = SERVER_SEND;
	return (0);
}
int
fabric_inventory_server_pump(struct fabric_inventory_server *server)
{
	int error;

	if (server == NULL)
		return (EINVAL);
	if (server->phase == SERVER_FAILED)
		return (server->error);
	if (server->phase != SERVER_SEND)
		return (0);
	error = fabric_inventory_send_item(server->channel, server->peer.generation,
	    server->cursor, server->status, server->status == 0 ? &server->record : NULL);
	if (error == EAGAIN || error == ENOBUFS)
		return (error);
	if (error != 0)
		return (server_fail(server, error));
	if (server->status != 0)
		server->phase = SERVER_END;
	else {
		server->cursor = server->record.slot;
		server->phase = SERVER_WAIT;
	}
	return (0);
}
int
fabric_inventory_server_result(const struct fabric_inventory_server *server)
{
	if (server == NULL)
		return (EINVAL);
	if (server->phase == SERVER_FAILED)
		return (server->error);
	if (server->phase != SERVER_END)
		return (EAGAIN);
	return (server->status == ENOENT ? 0 : server->status);
}
void
fabric_inventory_server_destroy(struct fabric_inventory_server *server)
{
	free(server);
}
