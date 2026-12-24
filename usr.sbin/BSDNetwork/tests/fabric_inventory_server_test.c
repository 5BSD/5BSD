/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
#include <atf-c.h>
#include "../fabric_inventory_server.c"
struct channel { int unused; };
struct channel_message { int unused; };
static struct channel endpoint;
static struct channel_message received;
static const struct fabric_keeper *mock_keeper = (const void *)&endpoint;
static const struct fabric_control_peer pinned = {7, 42, 6, 2};
static int decode_error, inspect_error, send_error, inspections, sends;
static uint64_t request_cursor, sent_cursor, sent_slot;
static int sent_status;
static struct fabric_keeper_info fixture = { .slot = 9 };
int
fabric_inventory_receive_next(const struct fabric_control_peer *p,
    const struct channel_message *message, uint64_t *after)
{
	ATF_REQUIRE_EQ(7, p->generation);
	ATF_REQUIRE(message == &received);
	if (decode_error != 0)
		return (decode_error);
	*after = request_cursor;
	return (0);
}
int
fabric_keeper_inspect_next(const struct fabric_keeper *k, uint64_t after,
    struct fabric_keeper_info *out)
{
	ATF_REQUIRE(k == mock_keeper);
	ATF_REQUIRE_EQ(request_cursor, after);
	inspections++;
	if (inspect_error != 0)
		return (inspect_error);
	*out = fixture;
	return (0);
}
int
fabric_inventory_send_item(struct channel *c, uint64_t generation, uint64_t after,
    int status, const struct fabric_keeper_info *info)
{
	ATF_REQUIRE(c == &endpoint);
	ATF_REQUIRE_EQ(7, generation);
	sends++;
	sent_cursor = after;
	sent_status = status;
	sent_slot = info != NULL ? info->slot : 0;
	ATF_REQUIRE((status == 0) == (info != NULL));
	return (send_error);
}
static struct fabric_inventory_server *
create(void)
{
	struct fabric_inventory_server *server;

	ATF_REQUIRE_EQ(0, fabric_inventory_server_create(mock_keeper, &endpoint, &pinned, &server));
	return (server);
}
ATF_TC_WITHOUT_HEAD(cached_retry);
ATF_TC_BODY(cached_retry, tc)
{
	struct fabric_inventory_server *server = create();

	ATF_REQUIRE_EQ(EAGAIN, fabric_inventory_server_result(server));
	ATF_REQUIRE_EQ(0, fabric_inventory_server_pump(server));
	ATF_CHECK_EQ(0, sends);
	ATF_REQUIRE_EQ(0, fabric_inventory_server_receive(server, &received));
	ATF_CHECK_EQ(1, inspections);
	send_error = EAGAIN;
	ATF_REQUIRE_EQ(EAGAIN, fabric_inventory_server_pump(server));
	fixture.slot = 17; /* A retry must send the retained observation. */
	send_error = 0;
	ATF_REQUIRE_EQ(0, fabric_inventory_server_pump(server));
	ATF_CHECK_EQ(9, sent_slot);
	ATF_CHECK_EQ(0, sent_cursor);
	ATF_CHECK_EQ(1, inspections);
	ATF_REQUIRE_EQ(0, fabric_inventory_server_pump(server));
	ATF_CHECK_EQ(2, sends);
	request_cursor = 9;
	ATF_REQUIRE_EQ(0, fabric_inventory_server_receive(server, &received));
	ATF_REQUIRE_EQ(0, fabric_inventory_server_pump(server));
	ATF_CHECK_EQ(17, sent_slot);
	request_cursor = 17;
	inspect_error = ENOENT;
	ATF_REQUIRE_EQ(0, fabric_inventory_server_receive(server, &received));
	ATF_REQUIRE_EQ(EAGAIN, fabric_inventory_server_result(server));
	ATF_REQUIRE_EQ(0, fabric_inventory_server_pump(server));
	ATF_CHECK_EQ(ENOENT, sent_status);
	ATF_CHECK_EQ(0, sent_slot);
	ATF_REQUIRE_EQ(0, fabric_inventory_server_result(server));
	fabric_inventory_server_destroy(server);
}
ATF_TC_WITHOUT_HEAD(sequencing);
ATF_TC_BODY(sequencing, tc)
{
	struct fabric_inventory_server *server = create();

	decode_error = ENOMSG;
	ATF_REQUIRE_EQ(ENOMSG, fabric_inventory_server_receive(server, &received));
	ATF_CHECK_EQ(0, inspections);
	decode_error = 0;
	ATF_REQUIRE_EQ(0, fabric_inventory_server_receive(server, &received));
	ATF_REQUIRE_EQ(EPROTO, fabric_inventory_server_receive(server, &received));
	ATF_REQUIRE_EQ(EPROTO, fabric_inventory_server_pump(server));
	ATF_CHECK_EQ(1, inspections);
	fabric_inventory_server_destroy(server);
	server = create();
	request_cursor = 1;
	ATF_REQUIRE_EQ(EPROTO, fabric_inventory_server_receive(server, &received));
	ATF_REQUIRE_EQ(EPROTO, fabric_inventory_server_result(server));
	fabric_inventory_server_destroy(server);
	server = create(); request_cursor = 0; inspect_error = ENOENT;
	ATF_REQUIRE_EQ(0, fabric_inventory_server_receive(server, &received));
	ATF_REQUIRE_EQ(0, fabric_inventory_server_pump(server));
	ATF_REQUIRE_EQ(EPROTO, fabric_inventory_server_receive(server, &received));
	fabric_inventory_server_destroy(server);
}
ATF_TC_WITHOUT_HEAD(errors);
ATF_TC_BODY(errors, tc)
{
	struct fabric_inventory_server *server = create();

	inspect_error = ESTALE;
	ATF_REQUIRE_EQ(0, fabric_inventory_server_receive(server, &received));
	send_error = ENOBUFS;
	ATF_REQUIRE_EQ(ENOBUFS, fabric_inventory_server_pump(server));
	ATF_REQUIRE_EQ(EAGAIN, fabric_inventory_server_result(server));
	send_error = 0;
	ATF_REQUIRE_EQ(0, fabric_inventory_server_pump(server));
	ATF_REQUIRE_EQ(ESTALE, fabric_inventory_server_result(server));
	ATF_CHECK_EQ(0, sent_slot);
	ATF_CHECK_EQ(1, inspections);
	fabric_inventory_server_destroy(server);
	server = create(); decode_error = EPERM;
	ATF_REQUIRE_EQ(EPERM, fabric_inventory_server_receive(server, &received));
	ATF_REQUIRE_EQ(EPERM, fabric_inventory_server_pump(server));
	fabric_inventory_server_destroy(server);
	server = create(); decode_error = 0; inspect_error = 0; send_error = EPIPE;
	ATF_REQUIRE_EQ(0, fabric_inventory_server_receive(server, &received));
	ATF_REQUIRE_EQ(EPIPE, fabric_inventory_server_pump(server));
	ATF_REQUIRE_EQ(EPIPE, fabric_inventory_server_result(server));
	fabric_inventory_server_destroy(server);
}
ATF_TC_WITHOUT_HEAD(arguments);
ATF_TC_BODY(arguments, tc)
{
	struct fabric_inventory_server *server = NULL;

	ATF_CHECK_EQ(EINVAL, fabric_inventory_server_create(NULL, &endpoint, &pinned, &server));
	ATF_CHECK_EQ(EINVAL, fabric_inventory_server_create(mock_keeper, NULL, &pinned, &server));
	ATF_CHECK(server == NULL);
	ATF_CHECK_EQ(EINVAL, fabric_inventory_server_receive(NULL, &received));
	ATF_CHECK_EQ(EINVAL, fabric_inventory_server_pump(NULL));
	ATF_CHECK_EQ(EINVAL, fabric_inventory_server_result(NULL));
	fabric_inventory_server_destroy(NULL);
}
ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, cached_retry);
	ATF_TP_ADD_TC(tp, sequencing);
	ATF_TP_ADD_TC(tp, errors);
	ATF_TP_ADD_TC(tp, arguments);
	return (atf_no_error());
}
