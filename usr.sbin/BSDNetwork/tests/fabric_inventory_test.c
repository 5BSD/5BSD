/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
#include <atf-c.h>
#include "../fabric_inventory.c"
struct channel { int unused; };
struct channel_message {
	unsigned char bytes[sizeof(struct inventory_item)];
	size_t length, nfds;
	enum channel_message_kind kind;
};
static struct channel endpoint;
static struct channel_message received;
static const struct fabric_control_peer pinned = {7, 42, 6, 2};
static int auth_error, send_error, inspect_error, inspect_calls;
static uint64_t inspect_cursor;
static struct fabric_keeper_info fixture = {
	.slot = 9, .rights = IFNR_INFO | IFNR_DERIVE,
	.kind = FABRIC_KEEPER_INTERFACE, .object_id = 3,
	.flags = IFNI_F_OWNING,
};
int
fabric_control_authenticate(const struct fabric_control_peer *p,
    const struct channel_message *message)
{
	ATF_REQUIRE(p == &pinned);
	ATF_REQUIRE(message == &received);
	return (auth_error);
}
int
channel_send_event(struct channel *c, const struct channel_outgoing *out)
{
	ATF_REQUIRE(c == &endpoint);
	ATF_REQUIRE_EQ(0, out->nfds);
	ATF_REQUIRE(out->fds == NULL);
	ATF_REQUIRE_EQ(0, out->flags);
	ATF_REQUIRE(out->length <= sizeof(received.bytes));
	if (send_error != 0) { errno = send_error; return (-1); }
	memcpy(received.bytes, out->data, out->length);
	received.length = out->length;
	received.nfds = 0;
	received.kind = CHANNEL_MESSAGE_EVENT;
	return (0);
}
const void *
channel_message_data(const struct channel_message *m) { return (m->bytes); }
size_t
channel_message_length(const struct channel_message *m) { return (m->length); }
size_t
channel_message_fd_count(const struct channel_message *m) { return (m->nfds); }
enum channel_message_kind
channel_message_kind(const struct channel_message *m) { return (m->kind); }
int
fabric_keeper_inspect_next(const struct fabric_keeper *k, uint64_t after,
    struct fabric_keeper_info *out)
{
	ATF_REQUIRE(k != NULL);
	inspect_calls++;
	inspect_cursor = after;
	if (inspect_error != 0)
		return (inspect_error);
	*out = fixture;
	return (0);
}
static void
bad_item(int error)
{
	struct fabric_keeper_info before, out;
	int status = -99;

	memset(&before, 0x5a, sizeof(before));
	out = before;
	ATF_REQUIRE_EQ(error, fabric_inventory_receive_item(&pinned,
	    &received, 4, &status, &out));
	ATF_CHECK_EQ(-99, status);
	ATF_CHECK_EQ(0, memcmp(&before, &out, sizeof(out)));
}
ATF_TC_WITHOUT_HEAD(roundtrip);
ATF_TC_BODY(roundtrip, tc)
{
	struct fabric_keeper_info out;
	uint64_t cursor = 99;
	int status = -1;

	ATF_REQUIRE_EQ(0, fabric_inventory_send_next(&endpoint, 7, 0));
	ATF_REQUIRE_EQ(24, received.length);
	ATF_REQUIRE_EQ(0, fabric_inventory_receive_next(&pinned, &received, &cursor));
	ATF_CHECK_EQ(0, cursor);
	ATF_REQUIRE_EQ(0, fabric_inventory_send_item(&endpoint, 7, 4, 0, &fixture));
	ATF_REQUIRE_EQ(64, received.length);
	ATF_REQUIRE_EQ(0, fabric_inventory_receive_item(&pinned, &received, 4, &status, &out));
	ATF_CHECK_EQ(0, status);
	ATF_CHECK_EQ(0, memcmp(&fixture, &out, sizeof(out)));
	ATF_REQUIRE_EQ(0, fabric_inventory_send_item(&endpoint, 7, 9, ENOENT, NULL));
	ATF_REQUIRE_EQ(0, fabric_inventory_receive_item(&pinned, &received, 9, &status, &out));
	ATF_CHECK_EQ(ENOENT, status);
	ATF_CHECK_EQ(0, out.slot);
	ATF_REQUIRE_EQ(0, fabric_inventory_send_next(&endpoint, 7, UINT64_MAX));
	ATF_REQUIRE_EQ(0, fabric_inventory_receive_next(&pinned, &received, &cursor));
	ATF_CHECK_EQ(UINT64_MAX, cursor);
}
ATF_TC_WITHOUT_HEAD(envelope);
ATF_TC_BODY(envelope, tc)
{
	struct inventory_header packet;
	uint64_t cursor = 99;

	ATF_REQUIRE_EQ(0, fabric_inventory_send_next(&endpoint, 7, 4));
	auth_error = EPERM;
	ATF_CHECK_EQ(EPERM, fabric_inventory_receive_next(&pinned, &received, &cursor));
	ATF_CHECK_EQ(99, cursor);
	auth_error = 0;
	received.nfds = 1;
	ATF_CHECK_EQ(EPROTO, fabric_inventory_receive_next(&pinned, &received, &cursor));
	received.nfds = 0;
	received.length--;
	ATF_CHECK_EQ(EPROTO, fabric_inventory_receive_next(&pinned, &received, &cursor));
	received.length++;
	memcpy(&packet, received.bytes, sizeof(packet));
	packet.generation++;
	memcpy(received.bytes, &packet, sizeof(packet));
	ATF_CHECK_EQ(EPROTO, fabric_inventory_receive_next(&pinned, &received, &cursor));
	packet.generation = 7;
	packet.version++;
	memcpy(received.bytes, &packet, sizeof(packet));
	ATF_CHECK_EQ(EPROTO, fabric_inventory_receive_next(&pinned, &received, &cursor));
	packet.magic++;
	memcpy(received.bytes, &packet, sizeof(packet));
	ATF_CHECK_EQ(ENOMSG, fabric_inventory_receive_next(&pinned, &received, &cursor));
	ATF_CHECK_EQ(99, cursor);
}
ATF_TC_WITHOUT_HEAD(item_validation);
ATF_TC_BODY(item_validation, tc)
{
	struct inventory_item packet;

	ATF_REQUIRE_EQ(0, fabric_inventory_send_item(&endpoint, 7, 4, 0, &fixture));
	auth_error = EPERM;
	bad_item(EPERM);
	auth_error = 0;
	memcpy(&packet, received.bytes, sizeof(packet));
	packet.header.after = 3;
	memcpy(received.bytes, &packet, sizeof(packet));
	bad_item(EPROTO);
	packet.header.after = 4;
	packet.info.slot = 4;
	memcpy(received.bytes, &packet, sizeof(packet));
	bad_item(EPROTO);
	packet.info = fixture;
	packet.reserved = 1;
	memcpy(received.bytes, &packet, sizeof(packet));
	bad_item(EPROTO);
	packet.reserved = 0;
	packet.status = ENOENT; /* Error responses cannot carry an object. */
	memcpy(received.bytes, &packet, sizeof(packet));
	bad_item(EPROTO);
	packet.status = 0;
	packet.info.kind = FABRIC_KEEPER_STACK;
	packet.info.flags = VNI_F_OWNING | VNI_F_NETONLY;
	packet.info.rights = VNR_INFO;
	packet.info.generation = 1;
	memcpy(received.bytes, &packet, sizeof(packet));
	bad_item(EPROTO);
	ATF_CHECK_EQ(EINVAL, fabric_inventory_send_item(&endpoint, 7, 9, 0, &fixture));
	ATF_CHECK_EQ(EINVAL, fabric_inventory_send_item(&endpoint, 7, 0, EPERM, &fixture));
	ATF_CHECK_EQ(EINVAL, fabric_inventory_send_item(&endpoint, 0, 0, 0, &fixture));
}
ATF_TC_WITHOUT_HEAD(answer_retry);
ATF_TC_BODY(answer_retry, tc)
{
	const struct fabric_keeper *k = (const void *)&endpoint;
	struct fabric_keeper_info out;
	int status;

	send_error = EAGAIN;
	ATF_REQUIRE_EQ(EAGAIN, fabric_inventory_answer(k, &endpoint, 7, 4));
	ATF_CHECK_EQ(4, inspect_cursor);
	ATF_CHECK_EQ(1, inspect_calls);
	send_error = 0;
	ATF_REQUIRE_EQ(0, fabric_inventory_answer(k, &endpoint, 7, 4));
	ATF_CHECK_EQ(2, inspect_calls);
	ATF_REQUIRE_EQ(0, fabric_inventory_receive_item(&pinned, &received, 4, &status, &out));
	ATF_CHECK_EQ(0, status);
	inspect_error = ESTALE;
	ATF_REQUIRE_EQ(0, fabric_inventory_answer(k, &endpoint, 7, 4));
	ATF_REQUIRE_EQ(0, fabric_inventory_receive_item(&pinned, &received, 4, &status, &out));
	ATF_CHECK_EQ(ESTALE, status);
	ATF_CHECK_EQ(0, out.slot);
}
ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, roundtrip);
	ATF_TP_ADD_TC(tp, envelope);
	ATF_TP_ADD_TC(tp, item_validation);
	ATF_TP_ADD_TC(tp, answer_retry);
	return (atf_no_error());
}
