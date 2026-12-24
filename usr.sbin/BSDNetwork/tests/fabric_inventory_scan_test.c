/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
#include <atf-c.h>
#include <string.h>
#include "../fabric_inventory_scan.c"
struct channel { int unused; };
struct channel_message { int unused; };
static struct channel endpoint;
static struct channel_message received;
static struct fabric_control_peer pinned = {7, 42, 6, 2};
static int send_error, decode_error, item_status, sends;
static uint64_t sent_cursor, decoded_cursor;
static struct fabric_keeper_info fixture = { .slot = 9 };
int
fabric_inventory_send_next(struct channel *c, uint64_t generation, uint64_t after)
{
	ATF_REQUIRE(c == &endpoint);
	ATF_REQUIRE_EQ(7, generation);
	sends++;
	sent_cursor = after;
	return (send_error);
}
int
fabric_inventory_receive_item(const struct fabric_control_peer *p,
    const struct channel_message *message, uint64_t after, int *status,
    struct fabric_keeper_info *out)
{
	ATF_REQUIRE_EQ(0, memcmp(p, &pinned, sizeof(pinned)));
	ATF_REQUIRE(message == &received);
	decoded_cursor = after;
	if (decode_error != 0)
		return (decode_error);
	*status = item_status;
	*out = fixture;
	return (0);
}
static struct fabric_inventory_scan *
create(size_t capacity)
{
	struct fabric_inventory_scan *scan;

	ATF_REQUIRE_EQ(0, fabric_inventory_scan_create(&endpoint, &pinned, capacity, &scan));
	return (scan);
}
static void
no_view(struct fabric_inventory_scan *scan, int error)
{
	const struct fabric_keeper_info *out = &fixture;
	size_t count = 99;

	ATF_REQUIRE_EQ(error, fabric_inventory_scan_view(scan, &out, &count));
	ATF_CHECK(out == &fixture);
	ATF_CHECK_EQ(99, count);
}
ATF_TC_WITHOUT_HEAD(flow_and_backpressure);
ATF_TC_BODY(flow_and_backpressure, tc)
{
	struct fabric_inventory_scan *scan = create(2);
	const struct fabric_keeper_info *out;
	size_t count;

	no_view(scan, EAGAIN);
	send_error = EAGAIN;
	ATF_REQUIRE_EQ(EAGAIN, fabric_inventory_scan_pump(scan));
	ATF_CHECK_EQ(0, sent_cursor);
	decode_error = ENOMSG;
	ATF_REQUIRE_EQ(ENOMSG, fabric_inventory_scan_receive(scan, &received));
	decode_error = 0;
	send_error = 0;
	ATF_REQUIRE_EQ(0, fabric_inventory_scan_pump(scan));
	ATF_REQUIRE_EQ(0, fabric_inventory_scan_pump(scan));
	ATF_CHECK_EQ(2, sends); /* No second request while one is outstanding. */
	ATF_REQUIRE_EQ(0, fabric_inventory_scan_receive(scan, &received));
	ATF_CHECK_EQ(0, decoded_cursor);
	no_view(scan, EAGAIN);
	ATF_REQUIRE_EQ(0, fabric_inventory_scan_pump(scan));
	ATF_CHECK_EQ(9, sent_cursor);
	fixture.slot = 21;
	ATF_REQUIRE_EQ(0, fabric_inventory_scan_receive(scan, &received));
	no_view(scan, EAGAIN); /* A full buffer is not proof of end-of-set. */
	ATF_REQUIRE_EQ(0, fabric_inventory_scan_pump(scan));
	ATF_CHECK_EQ(21, sent_cursor);
	item_status = ENOENT;
	ATF_REQUIRE_EQ(0, fabric_inventory_scan_receive(scan, &received));
	ATF_REQUIRE_EQ(0, fabric_inventory_scan_view(scan, &out, &count));
	ATF_CHECK_EQ(2, count);
	ATF_CHECK_EQ(9, out[0].slot);
	ATF_CHECK_EQ(21, out[1].slot);
	ATF_REQUIRE_EQ(0, fabric_inventory_scan_pump(scan));
	ATF_CHECK_EQ(4, sends);
	fabric_inventory_scan_destroy(scan);
}
ATF_TC_WITHOUT_HEAD(capacity_and_empty);
ATF_TC_BODY(capacity_and_empty, tc)
{
	struct fabric_inventory_scan *scan = create(1);
	const struct fabric_keeper_info *out;
	size_t count;

	ATF_REQUIRE_EQ(0, fabric_inventory_scan_pump(scan));
	ATF_REQUIRE_EQ(0, fabric_inventory_scan_receive(scan, &received));
	ATF_REQUIRE_EQ(0, fabric_inventory_scan_pump(scan));
	fixture.slot = 10;
	ATF_REQUIRE_EQ(ENOSPC, fabric_inventory_scan_receive(scan, &received));
	no_view(scan, ENOSPC);
	ATF_REQUIRE_EQ(ENOSPC, fabric_inventory_scan_pump(scan));
	fabric_inventory_scan_destroy(scan);
	scan = create(1);
	ATF_REQUIRE_EQ(0, fabric_inventory_scan_pump(scan));
	item_status = ENOENT;
	ATF_REQUIRE_EQ(0, fabric_inventory_scan_receive(scan, &received));
	ATF_REQUIRE_EQ(0, fabric_inventory_scan_view(scan, &out, &count));
	ATF_CHECK_EQ(0, count);
	fabric_inventory_scan_destroy(scan);
}
ATF_TC_WITHOUT_HEAD(terminal_errors);
ATF_TC_BODY(terminal_errors, tc)
{
	struct fabric_inventory_scan *scan = create(1);

	ATF_REQUIRE_EQ(EPROTO, fabric_inventory_scan_receive(scan, &received));
	no_view(scan, EPROTO);
	fabric_inventory_scan_destroy(scan);
	scan = create(1);
	ATF_REQUIRE_EQ(0, fabric_inventory_scan_pump(scan));
	ATF_REQUIRE_EQ(0, fabric_inventory_scan_receive(scan, &received));
	ATF_REQUIRE_EQ(EPROTO, fabric_inventory_scan_receive(scan, &received));
	no_view(scan, EPROTO);
	fabric_inventory_scan_destroy(scan);
	scan = create(1);
	ATF_REQUIRE_EQ(0, fabric_inventory_scan_pump(scan));
	item_status = ESTALE;
	ATF_REQUIRE_EQ(ESTALE, fabric_inventory_scan_receive(scan, &received));
	no_view(scan, ESTALE);
	fabric_inventory_scan_destroy(scan);
	scan = create(1);
	send_error = EPIPE;
	ATF_REQUIRE_EQ(EPIPE, fabric_inventory_scan_pump(scan));
	no_view(scan, EPIPE);
	fabric_inventory_scan_destroy(scan);
}
ATF_TC_WITHOUT_HEAD(arguments);
ATF_TC_BODY(arguments, tc)
{
	struct fabric_inventory_scan *scan = NULL;

	ATF_CHECK_EQ(EINVAL, fabric_inventory_scan_create(NULL, &pinned, 1, &scan));
	ATF_CHECK_EQ(EINVAL, fabric_inventory_scan_create(&endpoint, &pinned, 0, &scan));
	ATF_CHECK_EQ(EOVERFLOW, fabric_inventory_scan_create(&endpoint, &pinned, SIZE_MAX, &scan));
	ATF_CHECK(scan == NULL);
	ATF_CHECK_EQ(EINVAL, fabric_inventory_scan_pump(NULL));
	ATF_CHECK_EQ(EINVAL, fabric_inventory_scan_receive(NULL, &received));
	fabric_inventory_scan_destroy(NULL);
}
ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, flow_and_backpressure);
	ATF_TP_ADD_TC(tp, capacity_and_empty);
	ATF_TP_ADD_TC(tp, terminal_errors);
	ATF_TP_ADD_TC(tp, arguments);
	return (atf_no_error());
}
