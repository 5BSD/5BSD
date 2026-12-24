/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
#include <sys/types.h>
#include <net/if.h>
#include <net/if_desc.h>
#include <net/vnet_desc.h>
#include <errno.h>
#include <limits.h>
#include <stdbool.h>
#include <string.h>
#include <channel.h>
#include "fabric_control.h"
#include "fabric_keeper_inspect.h"
#include "fabric_inventory.h"

#define INVENTORY_MAGIC UINT32_C(0x46494e56)
#define INVENTORY_VERSION 1
#define INVENTORY_NEXT 1
#define INVENTORY_ITEM 2
struct inventory_header {
	uint32_t magic;
	uint16_t version, operation;
	uint64_t generation, after;
};
struct inventory_item {
	struct inventory_header header;
	int32_t status;
	uint32_t reserved;
	struct fabric_keeper_info info;
};
_Static_assert(sizeof(struct inventory_header) == 24, "inventory request");
_Static_assert(sizeof(struct fabric_keeper_info) == 32, "inventory info");
_Static_assert(sizeof(struct inventory_item) == 64, "inventory response");

static struct inventory_header
header(uint16_t operation, uint64_t generation, uint64_t after)
{
	return ((struct inventory_header){ INVENTORY_MAGIC, INVENTORY_VERSION,
	    operation, generation, after });
}
static int
send_packet(struct channel *channel, const void *data, size_t length)
{
	struct channel_outgoing outgoing = CHANNEL_OUTGOING_INITIALIZER(data, length);

	if (channel_send_event(channel, &outgoing) == -1)
		return (errno != 0 ? errno : EIO);
	return (0);
}
static int
receive_header(const struct fabric_control_peer *peer,
    const struct channel_message *message, size_t length, uint16_t operation,
    struct inventory_header *out)
{
	struct inventory_header decoded;
	const void *data;
	uint32_t magic;
	int error;

	error = fabric_control_authenticate(peer, message);
	if (error != 0)
		return (error);
	if (channel_message_kind(message) != CHANNEL_MESSAGE_EVENT)
		return (EPROTO);
	data = channel_message_data(message);
	if (data == NULL || channel_message_length(message) < sizeof(magic))
		return (EPROTO);
	memcpy(&magic, data, sizeof(magic));
	if (magic != INVENTORY_MAGIC)
		return (ENOMSG);
	if (channel_message_length(message) != length ||
	    channel_message_fd_count(message) != 0)
		return (EPROTO);
	memcpy(&decoded, data, sizeof(decoded));
	if (decoded.version != INVENTORY_VERSION ||
	    decoded.operation != operation || decoded.generation != peer->generation)
		return (EPROTO);
	*out = decoded;
	return (0);
}
static bool
valid_info(const struct fabric_keeper_info *info, uint64_t after)
{
	if (info == NULL || info->slot <= after || info->object_id == 0)
		return (false);
	if (info->kind == FABRIC_KEEPER_INTERFACE)
		return ((info->flags & IFNI_F_OWNING) != 0 &&
		    (info->flags & ~(IFNI_F_OWNING | IFNI_F_LOANED)) == 0 &&
		    (info->rights & IFNR_INFO) != 0 &&
		    (info->rights & ~(IFNR_ALL | IFNR_DRIVER)) == 0);
	if (info->kind == FABRIC_KEEPER_STACK)
		return (info->object_id <= INT_MAX && info->generation == 0 &&
		    info->flags == (VNI_F_OWNING | VNI_F_NETONLY) &&
		    (info->rights & VNR_INFO) != 0 &&
		    (info->rights & ~VNR_ALL) == 0);
	return (false);
}
int
fabric_inventory_send_next(struct channel *channel, uint64_t generation,
    uint64_t after)
{
	struct inventory_header packet;

	if (channel == NULL || generation == 0)
		return (EINVAL);
	packet = header(INVENTORY_NEXT, generation, after);
	return (send_packet(channel, &packet, sizeof(packet)));
}
int
fabric_inventory_receive_next(const struct fabric_control_peer *peer,
    const struct channel_message *message, uint64_t *after)
{
	struct inventory_header packet;
	int error;

	if (after == NULL)
		return (EINVAL);
	error = receive_header(peer, message, sizeof(packet), INVENTORY_NEXT, &packet);
	if (error == 0)
		*after = packet.after;
	return (error);
}
int
fabric_inventory_send_item(struct channel *channel, uint64_t generation,
    uint64_t after, int status, const struct fabric_keeper_info *info)
{
	struct inventory_item packet = { 0 };

	if (channel == NULL || generation == 0 || status < 0 || status > ELAST ||
	    (status == 0 ? !valid_info(info, after) : info != NULL))
		return (EINVAL);
	packet.header = header(INVENTORY_ITEM, generation, after);
	packet.status = status;
	if (status == 0)
		packet.info = *info;
	return (send_packet(channel, &packet, sizeof(packet)));
}
int
fabric_inventory_receive_item(const struct fabric_control_peer *peer,
    const struct channel_message *message, uint64_t expected_after, int *status,
    struct fabric_keeper_info *info)
{
	const struct fabric_keeper_info empty = { 0 };
	struct inventory_header decoded;
	struct inventory_item packet;
	int error;

	if (status == NULL || info == NULL)
		return (EINVAL);
	error = receive_header(peer, message, sizeof(packet), INVENTORY_ITEM, &decoded);
	if (error != 0)
		return (error);
	memcpy(&packet, channel_message_data(message), sizeof(packet));
	if (decoded.after != expected_after || packet.reserved != 0 ||
	    packet.status < 0 || packet.status > ELAST ||
	    (packet.status == 0 ? !valid_info(&packet.info, expected_after) :
	    memcmp(&packet.info, &empty, sizeof(empty)) != 0))
		return (EPROTO);
	*status = packet.status;
	*info = packet.info;
	return (0);
}
int
fabric_inventory_answer(const struct fabric_keeper *keeper, struct channel *channel,
    uint64_t generation, uint64_t after)
{
	struct fabric_keeper_info info;
	int status;

	if (keeper == NULL || channel == NULL || generation == 0)
		return (EINVAL);
	status = fabric_keeper_inspect_next(keeper, after, &info);
	return (fabric_inventory_send_item(channel, generation, after, status,
	    status == 0 ? &info : NULL));
}
