/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
#include <errno.h>
#include <channel.h>
#include "fabric_keeper.h"
#include "fabric_keeper_wire.h"

struct keeper_reply {
	struct channel_message *message;
	const void *data;
	size_t length;
};
static int
reply_move(void *context, uint64_t slot __unused, int fd)
{
	struct keeper_reply *reply = context;
	struct channel_outgoing outgoing =
	    CHANNEL_OUTGOING_INITIALIZER(reply->data, reply->length);

	outgoing.fds = &fd;
	outgoing.nfds = 1;
	outgoing.flags = CHANNEL_SEND_MOVE;
	if (channel_send_reply(reply->message, &outgoing) == -1)
		return (errno != 0 ? errno : EIO);
	return (0);
}

int
fabric_keeper_reply(struct fabric_keeper *keeper, uint64_t slot,
    struct channel_message *message, const void *data, size_t length)
{
	struct keeper_reply reply = { message, data, length };

	if (message == NULL || (length != 0 && data == NULL))
		return (EINVAL);
	return (fabric_keeper_return_to_worker(keeper, slot, reply_move, &reply));
}
