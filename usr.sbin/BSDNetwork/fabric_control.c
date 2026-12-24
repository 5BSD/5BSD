/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
#include <errno.h>
#include <string.h>
#include <bsm/libbsm.h>
#include <channel.h>
#include <libservice.h>
#include <networkcmp_protocol.h>
#include "fabric_control.h"

#define FABRIC_CONTROL_MAGIC UINT32_C(0x46414243)
#define FABRIC_CONTROL_VERSION 1
#define FABRIC_CONTROL_HANDOFF 1
#define FABRIC_CONTROL_READY 4

struct fabric_control_header {
	uint32_t magic;
	uint16_t version, operation;
	uint64_t generation, id;
};
struct fabric_control_handoff {
	struct fabric_control_header header;
	struct service_identity identity;
};
struct fabric_control_ready {
	struct fabric_control_header header;
	uint64_t watermark;
};
struct fabric_control_reply {
	struct fabric_control_header header;
	int32_t error;
	uint32_t reserved;
};
_Static_assert(sizeof(struct fabric_control_header) == 24, "control header");
_Static_assert(sizeof(struct fabric_control_handoff) == 800, "control handoff");
_Static_assert(sizeof(struct fabric_control_ready) == 32, "control ready");
_Static_assert(sizeof(struct fabric_control_reply) == 32, "control reply");

static struct fabric_control_header
make_header(uint16_t operation, uint64_t generation, uint64_t id)
{
	return ((struct fabric_control_header){FABRIC_CONTROL_MAGIC,
	    FABRIC_CONTROL_VERSION, operation, generation, id});
}

static int
identity_copy(const struct service_identity *in, struct service_identity *out)
{
	struct service_identity clean = { .size = sizeof(clean) };

	if (in == NULL || in->size != sizeof(*in))
		return (EINVAL);
	if (strnlen(in->service_name, sizeof(in->service_name)) ==
	    sizeof(in->service_name) ||
	    strcmp(in->service_name, NETWORKCMP_FABRIC_INTERFACE) != 0 ||
	    in->flags != SERVICE_IDENTITY_F_LAUNCH_MAIN ||
	    in->client_imageid == 0 || in->client_uniqueid == 0 ||
	    in->client_execgen == 0 || in->client_prison < 0 ||
	    in->reserved8[0] != 0 || in->reserved8[1] != 0)
		return (EINVAL);
#define COPY_TEXT(field) do { \
	if (strnlen(in->field, sizeof(in->field)) == sizeof(in->field)) \
		return (EINVAL); \
	strlcpy(clean.field, in->field, sizeof(clean.field)); \
} while (0)
	COPY_TEXT(service_name);
	COPY_TEXT(client_label);
	COPY_TEXT(resource_owner);
	COPY_TEXT(container);
	for (unsigned i = 0; i < SERVICE_GROUPS_MAX; i++) {
		COPY_TEXT(groups[i]);
	}
#undef COPY_TEXT
	memcpy(clean.installation, in->installation, sizeof(clean.installation));
	clean.rights = in->rights;
	clean.client_imageid = in->client_imageid;
	clean.client_abi = in->client_abi;
	clean.flags = in->flags;
	clean.client_prison = in->client_prison;
	clean.storage_client_id = in->storage_client_id;
	clean.client_uniqueid = in->client_uniqueid;
	clean.client_execgen = in->client_execgen;
	*out = clean;
	return (0);
}

int
fabric_control_authenticate(const struct fabric_control_peer *peer,
    const struct channel_message *message)
{
	audit_token_t token;

	if (peer == NULL || message == NULL || peer->generation == 0 ||
	    peer->uniqueid == 0 || peer->execgen == 0 || peer->prison < 0)
		return (EINVAL);
	if (channel_message_audit_token(message, &token) == -1 ||
	    audit_token_to_uniqueid(token) != peer->uniqueid ||
	    audit_token_to_execgen(token) != peer->execgen ||
	    audit_token_to_jid(token) != peer->prison)
		return (EPERM);
	return (0);
}

static int
check_message(const struct fabric_control_peer *peer,
    const struct channel_message *message, size_t length, size_t nfds,
    struct fabric_control_header *header)
{
	const void *data;
	int error;

	error = fabric_control_authenticate(peer, message);
	if (error != 0)
		return (error);
	if (channel_message_kind(message) != CHANNEL_MESSAGE_EVENT ||
	    channel_message_length(message) != length ||
	    channel_message_fd_count(message) != nfds)
		return (EPROTO);
	data = channel_message_data(message);
	if (data == NULL)
		return (EPROTO);
	memcpy(header, data, sizeof(*header));
	if (header->magic != FABRIC_CONTROL_MAGIC ||
	    header->version != FABRIC_CONTROL_VERSION ||
	    header->generation != peer->generation || header->id == 0)
		return (EPROTO);
	return (0);
}

int
fabric_control_send_handoff(struct channel *channel, uint64_t generation,
    uint64_t id, int fd, const struct service_identity *identity)
{
	struct fabric_control_handoff packet = {0};
	const struct channel_fd_spec spec = {
	    .type = CHANNEL_FD_TYPE_CHANNEL, .flags = CHANNEL_FD_LOCK_INHERIT };
	struct channel_outgoing outgoing =
	    CHANNEL_OUTGOING_INITIALIZER(&packet, sizeof(packet));
	int error;

	if (channel == NULL || generation == 0 || id == 0 || fd < 0)
		return (EINVAL);
	error = identity_copy(identity, &packet.identity);
	if (error != 0)
		return (error);
	packet.header = make_header(FABRIC_CONTROL_HANDOFF, generation, id);
	outgoing.fds = &fd;
	outgoing.nfds = 1;
	outgoing.fd_specs = &spec;
	outgoing.flags = CHANNEL_SEND_MOVE;
	if (channel_send_event(channel, &outgoing) == -1)
		return (errno != 0 ? errno : EIO);
	return (0);
}

int
fabric_control_receive_handoff(const struct fabric_control_peer *peer,
    struct channel_message *message, uint64_t *id,
    struct service_identity *identity, int *fd)
{
	struct fabric_control_handoff packet;
	struct fabric_control_header header;
	struct service_identity clean;
	struct channel_fd_info info;
	int error, adopted;

	if (id == NULL || identity == NULL || fd == NULL)
		return (EINVAL);
	error = check_message(peer, message, sizeof(packet), 1, &header);
	if (error != 0)
		return (error);
	if (header.operation != FABRIC_CONTROL_HANDOFF)
		return (EPROTO);
	memcpy(&packet, channel_message_data(message), sizeof(packet));
	if (identity_copy(&packet.identity, &clean) != 0)
		return (EPROTO);
	if (channel_message_fd_info(message, 0, &info) == -1)
		return (errno != 0 ? errno : EIO);
	if (info.type != CHANNEL_FD_TYPE_CHANNEL)
		return (EPROTO);
	adopted = channel_message_take_fd(message, 0);
	if (adopted < 0)
		return (errno != 0 ? errno : EIO);
	*id = header.id;
	*identity = clean;
	*fd = adopted;
	return (0);
}

static int
status_valid(enum fabric_control_status status, int error)
{
	return ((status == FABRIC_CONTROL_ADOPTED && error >= 0 && error <= ELAST) ||
	    (status == FABRIC_CONTROL_DRAINED && error == 0));
}

int
fabric_control_send_status(struct channel *channel, uint64_t generation,
    uint64_t id, enum fabric_control_status status, int error)
{
	struct fabric_control_reply packet = {0};
	struct channel_outgoing outgoing =
	    CHANNEL_OUTGOING_INITIALIZER(&packet, sizeof(packet));

	if (channel == NULL || generation == 0 || id == 0 ||
	    !status_valid(status, error))
		return (EINVAL);
	packet.header = make_header(status, generation, id);
	packet.error = error;
	if (channel_send_event(channel, &outgoing) == -1)
		return (errno != 0 ? errno : EIO);
	return (0);
}

int
fabric_control_receive_status(const struct fabric_control_peer *peer,
    const struct channel_message *message, uint64_t *id,
    enum fabric_control_status *status, int *error)
{
	struct fabric_control_header header;
	struct fabric_control_reply packet;
	int result;

	if (id == NULL || status == NULL || error == NULL)
		return (EINVAL);
	result = check_message(peer, message, sizeof(packet), 0, &header);
	if (result != 0)
		return (result);
	memcpy(&packet, channel_message_data(message), sizeof(packet));
	if (packet.reserved != 0 ||
	    !status_valid(header.operation, packet.error))
		return (EPROTO);
	*id = header.id;
	*status = header.operation;
	*error = packet.error;
	return (0);
}

int
fabric_control_send_ready(struct channel *channel, uint64_t generation, uint64_t watermark)
{
	struct fabric_control_ready packet = {0};
	struct channel_outgoing outgoing = CHANNEL_OUTGOING_INITIALIZER(&packet, sizeof(packet));

	if (channel == NULL || generation == 0 || watermark == 0)
		return (EINVAL);
	packet.header = make_header(FABRIC_CONTROL_READY, generation, generation);
	packet.watermark = watermark;
	return (channel_send_event(channel, &outgoing) == -1 ? errno : 0);
}

int
fabric_control_receive_ready(const struct fabric_control_peer *peer,
    const struct channel_message *message, uint64_t *watermark)
{
	struct fabric_control_header header;
	struct fabric_control_ready packet;
	const void *data;
	int error;

	if (watermark == NULL)
		return (EINVAL);
	error = fabric_control_authenticate(peer, message);
	if (error != 0)
		return (error);
	data = channel_message_data(message);
	if (channel_message_kind(message) != CHANNEL_MESSAGE_EVENT || data == NULL ||
	    channel_message_length(message) < sizeof(header))
		return (EPROTO);
	memcpy(&header, data, sizeof(header));
	/* Other control families must validate their own full envelope. */
	if (header.magic != FABRIC_CONTROL_MAGIC || header.operation != FABRIC_CONTROL_READY)
		return (ENOMSG);
	error = check_message(peer, message, sizeof(packet), 0, &header);
	if (error != 0)
		return (error);
	memcpy(&packet, data, sizeof(packet));
	if (header.id != peer->generation || packet.watermark == 0)
		return (EPROTO);
	*watermark = packet.watermark;
	return (0);
}
