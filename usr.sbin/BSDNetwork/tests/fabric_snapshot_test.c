/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
#include <sys/param.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <atf-c.h>
#include "fabric_snapshot.h"
#include "fabric_snapshot_wire.h"

struct fixture {
	struct networkcmp_fabric_snapshot_network networks[17];
	struct networkcmp_fabric_snapshot_port ports[2];
	size_t nn, np;
	uint64_t watermark;
	int error, calls;
	bool excessive;
};

static int
read_fixture(void *arg, struct networkcmp_fabric_snapshot_network *networks,
    size_t max_networks, struct networkcmp_fabric_snapshot_port *ports,
    size_t max_ports, size_t *nn, size_t *np, uint64_t *watermark)
{
	struct fixture *f = arg;
	f->calls++;
	if (f->error != 0)
		return (f->error);
	if (f->nn > max_networks || f->np > max_ports)
		return (E2BIG);
	if (f->nn != 0)
		memcpy(networks, f->networks, f->nn * sizeof(*networks));
	if (f->np != 0)
		memcpy(ports, f->ports, f->np * sizeof(*ports));
	*nn = f->excessive ? max_networks + 1 : f->nn;
	*np = f->np;
	*watermark = f->watermark;
	return (0);
}

static void
fixture_init(struct fixture *f)
{
	size_t i;
	memset(f, 0, sizeof(*f));
	f->nn = 17;
	f->np = 2;
	f->watermark = 99;
	for (i = 0; i < f->nn; i++) {
		snprintf(f->networks[i].net_id, sizeof(f->networks[i].net_id),
		    "00000000-0000-0000-0000-%012zu", f->nn - i);
		f->networks[i].net_gen = 1;
		f->networks[i].type = NETWORKCMP_FABRIC_NETWORK_LOCAL;
		f->networks[i].isolation = NETWORKCMP_FABRIC_ISOLATION_VNET;
		f->networks[i].mtu = 1500;
	}
	for (i = 0; i < f->np; i++) {
		snprintf(f->ports[i].port_id, sizeof(f->ports[i].port_id),
		    "00000000-0000-0000-0001-%012zu", f->np - i);
		strlcpy(f->ports[i].net_id, f->networks[0].net_id,
		    sizeof(f->ports[i].net_id));
		f->ports[i].state = NETWORKCMP_FABRIC_SNAPSHOT_EXPECTED;
		f->ports[i].binding_gen = 3;
		f->ports[i].port_gen = 5;
	}
}

ATF_TC_WITHOUT_HEAD(pages_and_replay);
ATF_TC_BODY(pages_and_replay, tc)
{
	struct fabric_snapshot_session session = { 0 };
	struct fabric_snapshot_page first, last, replay, sentinel;
	struct fixture f;
	uint64_t id;
	fixture_init(&f);
	ATF_REQUIRE_EQ(0, fabric_snapshot_take(&session, 17, 2, read_fixture, &f));
	id = session.capture->snapshot_id;
	ATF_REQUIRE_EQ(0, fabric_snapshot_read(&session, id, 0, &first));
	ATF_CHECK_EQ(16, first.nnetworks);
	ATF_CHECK_EQ(0, first.nports);
	ATF_CHECK_EQ(16, first.next_offset);
	ATF_CHECK(!first.done);
	ATF_CHECK_STREQ("00000000-0000-0000-0000-000000000001", first.networks[0].net_id);
	ATF_REQUIRE_EQ(0, fabric_snapshot_read(&session, id, 16, &last));
	ATF_CHECK_EQ(1, last.nnetworks);
	ATF_CHECK_EQ(2, last.nports);
	ATF_CHECK_EQ(19, last.next_offset);
	ATF_CHECK(last.done);
	ATF_CHECK_STREQ("00000000-0000-0000-0001-000000000001", last.ports[0].port_id);
	f.networks[0].net_gen = 123;
	f.watermark = 200;
	ATF_REQUIRE_EQ(0, fabric_snapshot_read(&session, id, 16, &replay));
	ATF_CHECK_EQ(99, replay.high_watermark);
	ATF_CHECK_EQ(1, replay.networks[0].net_gen);
	ATF_CHECK_EQ(1, f.calls);
	memset(&sentinel, 0xa5, sizeof(sentinel));
	replay = sentinel;
	ATF_CHECK_EQ(EINVAL, fabric_snapshot_read(&session, id, 20, &replay));
	ATF_CHECK(memcmp(&sentinel, &replay, sizeof(replay)) == 0);
	ATF_REQUIRE_EQ(0, fabric_snapshot_read(&session, id, 19, &replay));
	ATF_CHECK(replay.done);
	ATF_CHECK_EQ(0, replay.nports + replay.nnetworks);
	fabric_snapshot_close(&session);
}

ATF_TC_WITHOUT_HEAD(replacement_and_failure);
ATF_TC_BODY(replacement_and_failure, tc)
{
	struct fabric_snapshot_session session = { 0 };
	struct fabric_snapshot_page page;
	struct fixture f;
	uint64_t id;
	fixture_init(&f);
	ATF_REQUIRE_EQ(0, fabric_snapshot_take(&session, 17, 2, read_fixture, &f));
	id = session.capture->snapshot_id;
	f.error = EIO;
	ATF_CHECK_EQ(EIO, fabric_snapshot_take(&session, 17, 2, read_fixture, &f));
	ATF_REQUIRE_EQ(0, fabric_snapshot_read(&session, id, 0, &page));
	ATF_CHECK_EQ(99, page.high_watermark);
	f.error = 0;
	ATF_CHECK_EQ(E2BIG, fabric_snapshot_take(&session, 16, 2, read_fixture, &f));
	f.excessive = true;
	ATF_CHECK_EQ(EPROTO, fabric_snapshot_take(&session, 17, 2, read_fixture, &f));
	f.excessive = false;
	f.watermark = 0;
	ATF_CHECK_EQ(EPROTO, fabric_snapshot_take(&session, 17, 2, read_fixture, &f));
	f.watermark = 100;
	ATF_REQUIRE_EQ(0, fabric_snapshot_take(&session, 17, 2, read_fixture, &f));
	ATF_CHECK_EQ(id + 1, session.capture->snapshot_id);
	ATF_CHECK_EQ(ESTALE, fabric_snapshot_read(&session, id, 0, &page));
	session.last_id = UINT64_MAX;
	ATF_CHECK_EQ(EOVERFLOW, fabric_snapshot_take(&session, 17, 2, read_fixture, &f));
	ATF_REQUIRE_EQ(0, fabric_snapshot_read(&session, id + 1, 0, &page));
	fabric_snapshot_close(&session);
	ATF_CHECK_EQ(ESTALE, fabric_snapshot_read(&session, id + 1, 0, &page));
}

ATF_TC_WITHOUT_HEAD(empty_and_bad_records);
ATF_TC_BODY(empty_and_bad_records, tc)
{
	struct fabric_snapshot_session session = { 0 };
	struct fabric_snapshot_page page;
	struct fixture f = { .watermark = 1 };
	ATF_REQUIRE_EQ(0, fabric_snapshot_take(&session, 0, 0, read_fixture, &f));
	ATF_REQUIRE_EQ(0, fabric_snapshot_read(&session, 1, 0, &page));
	ATF_CHECK(page.done);
	ATF_CHECK_EQ(0, page.total_networks + page.total_ports);
	ATF_CHECK_EQ(1, page.high_watermark);
	ATF_CHECK_EQ(EOVERFLOW, fabric_snapshot_take(&session, SIZE_MAX, 0, read_fixture, &f));
	fixture_init(&f);
	f.networks[1] = f.networks[0];
	ATF_CHECK_EQ(EPROTO, fabric_snapshot_take(&session, 17, 2, read_fixture, &f));
	fixture_init(&f);
	memset(f.ports[0].port_id, 'x', sizeof(f.ports[0].port_id));
	ATF_CHECK_EQ(EPROTO, fabric_snapshot_take(&session, 17, 2, read_fixture, &f));
	fixture_init(&f);
	f.ports[0].state = NETWORKCMP_FABRIC_SNAPSHOT_BOUND;
	ATF_CHECK_EQ(EPROTO, fabric_snapshot_take(&session, 17, 2, read_fixture, &f));
	ATF_REQUIRE_EQ(0, fabric_snapshot_read(&session, 1, 0, &page));
	ATF_CHECK(page.done);
	fabric_snapshot_close(&session);
}

ATF_TC_WITHOUT_HEAD(allocation_failure_preserves_capture);
ATF_TC_BODY(allocation_failure_preserves_capture, tc)
{
	struct fabric_snapshot_session session = { 0 };
	struct fabric_snapshot_page page;
	struct fixture f;
	int calls, i;
	fixture_init(&f);
	ATF_REQUIRE_EQ(0, fabric_snapshot_take(&session, 17, 2, read_fixture, &f));
	calls = f.calls;
	for (i = 0; i < 3; i++) {
		fabric_snapshot_test_fail_after(i);
		ATF_CHECK_EQ(ENOMEM, fabric_snapshot_take(&session, 17, 2, read_fixture, &f));
		ATF_CHECK_EQ(calls, f.calls);
		ATF_REQUIRE_EQ(0, fabric_snapshot_read(&session, 1, 0, &page));
		ATF_CHECK_EQ(99, page.high_watermark);
	}
	fabric_snapshot_test_fail_after(-1);
	ATF_REQUIRE_EQ(0, fabric_snapshot_take(&session, 17, 2, read_fixture, &f));
	ATF_CHECK_EQ(2, session.capture->snapshot_id);
	fabric_snapshot_close(&session);
}

ATF_TC_WITHOUT_HEAD(request_lifecycle);
ATF_TC_BODY(request_lifecycle, tc)
{
	struct fabric_snapshot_session session = { 0 }, reconnected = { 0 };
	struct fabric_snapshot_page page, sentinel;
	struct fixture f;
	uint64_t id;

	fixture_init(&f);
	memset(&sentinel, 0xa5, sizeof(sentinel));
	page = sentinel;
	ATF_CHECK_EQ(EINVAL, fabric_snapshot_request(&session, 0, 1,
	    17, 2, read_fixture, &f, &page));
	ATF_CHECK_EQ(EINVAL, fabric_snapshot_request(&session, 0, 0,
	    17, 2, read_fixture, &f, NULL));
	ATF_CHECK_EQ(0, f.calls);
	ATF_CHECK(session.capture == NULL);
	ATF_CHECK(memcmp(&page, &sentinel, sizeof(page)) == 0);
	ATF_REQUIRE_EQ(0, fabric_snapshot_request(&session, 0, 0,
	    17, 2, read_fixture, &f, &page));
	id = page.snapshot_id;
	ATF_CHECK(id != 0);
	ATF_CHECK_EQ(16, page.next_offset);
	/* Continuation reads neither call the reader nor allocate a capture. */
	fabric_snapshot_test_fail_after(0);
	ATF_REQUIRE_EQ(0, fabric_snapshot_request(&session, id, 16,
	    0, 0, NULL, NULL, &page));
	ATF_CHECK_EQ(1, f.calls);
	ATF_CHECK(page.done);
	ATF_CHECK_EQ(19, page.next_offset);
	page = sentinel;
	ATF_CHECK_EQ(ENOMEM, fabric_snapshot_request(&session, 0, 0,
	    17, 2, read_fixture, &f, &page));
	ATF_CHECK(memcmp(&page, &sentinel, sizeof(page)) == 0);
	ATF_CHECK_EQ(id, session.capture->snapshot_id);
	ATF_CHECK_EQ(ESTALE, fabric_snapshot_request(&reconnected, id, 0,
	    17, 2, read_fixture, &f, &page));
	ATF_CHECK_EQ(1, f.calls);
	ATF_REQUIRE_EQ(0, fabric_snapshot_request(&session, 0, 0,
	    17, 2, read_fixture, &f, &page));
	ATF_CHECK_EQ(id + 1, page.snapshot_id);
	ATF_CHECK_EQ(ESTALE, fabric_snapshot_request(&session, id, 0,
	    17, 2, read_fixture, &f, &page));
	fabric_snapshot_close(&session);
	ATF_CHECK_EQ(EOVERFLOW, fabric_snapshot_request(&session, 0, 0,
	    17, 2, read_fixture, &f, &page));
	fabric_snapshot_close(&reconnected);
}

/* Stub the send boundary; inspect arguments, not encoded transport bytes. */
static const struct fabric_snapshot_page *expected_page;
static int expected_error, send_error, send_calls;

int
bsd_network_v1_NetworkFabric_Snapshot_reply(struct fidl_bsd_connection *c,
    struct fidl_bsd_request *r,
    const struct bsd_network_v1_NetworkFabric_Snapshot_Result *result)
{
	const struct bsd_network_v1_FabricSnapshotReply *reply;
	size_t i;

	(void)c;
	(void)r;
	send_calls++;
	if (expected_error != 0) {
		ATF_CHECK_EQ(bsd_network_v1_NetworkFabric_Snapshot_Result_err_tag,
		    result->tag);
		ATF_CHECK_EQ((uint32_t)expected_error, result->value.err);
		return (send_error);
	}
	ATF_REQUIRE_EQ(bsd_network_v1_NetworkFabric_Snapshot_Result_response_tag,
	    result->tag);
	reply = &result->value.response;
#define CHECK_HEADER(field) ATF_CHECK_EQ(expected_page->field, reply->field)
	CHECK_HEADER(snapshot_id);
	CHECK_HEADER(high_watermark);
	CHECK_HEADER(total_networks);
	CHECK_HEADER(total_ports);
	CHECK_HEADER(next_offset);
	CHECK_HEADER(done);
#undef CHECK_HEADER
	ATF_REQUIRE_EQ(expected_page->nnetworks, reply->networks_size);
	ATF_REQUIRE_EQ(expected_page->nports, reply->ports_size);
	ATF_CHECK((reply->networks == NULL) == (reply->networks_size == 0));
	ATF_CHECK((reply->ports == NULL) == (reply->ports_size == 0));
#define CHECK_FIELD(field) ATF_CHECK_EQ(source->field, target->field)
#define CHECK_STRING(field) do { \
	ATF_REQUIRE_EQ(strlen(source->field), target->field##_size); \
	ATF_CHECK(memcmp(source->field, target->field, target->field##_size) == 0); \
} while (0)
	for (i = 0; i < reply->networks_size; i++) {
		const struct networkcmp_fabric_snapshot_network *source =
		    &expected_page->networks[i];
		const struct bsd_network_v1_FabricSnapshotNetwork *target =
		    &reply->networks[i];
		CHECK_STRING(net_id);
		CHECK_STRING(physnet);
		CHECK_FIELD(net_gen);
		CHECK_FIELD(type);
		CHECK_FIELD(segmentation_id);
		CHECK_FIELD(mtu);
		CHECK_FIELD(isolation);
		ATF_CHECK_EQ((uint32_t)source->error, target->error);
	}
	for (i = 0; i < reply->ports_size; i++) {
		const struct networkcmp_fabric_snapshot_port *source =
		    &expected_page->ports[i];
		const struct bsd_network_v1_FabricSnapshotPort *target =
		    &reply->ports[i];
		CHECK_STRING(port_id);
		CHECK_STRING(net_id);
		CHECK_STRING(instance_uuid);
		CHECK_FIELD(state);
		CHECK_FIELD(plug_gen);
		CHECK_FIELD(binding_gen);
		CHECK_FIELD(port_gen);
		ATF_CHECK_EQ((uint32_t)source->error, target->error);
	}
#undef CHECK_STRING
#undef CHECK_FIELD
	return (send_error);
}

ATF_TC_WITHOUT_HEAD(reply_mapping);
ATF_TC_BODY(reply_mapping, tc)
{
	struct fabric_snapshot_session session = { 0 };
	struct fabric_snapshot_page page, invalid;
	struct fixture f;
	int calls;

	fixture_init(&f);
	f.networks[0].type = NETWORKCMP_FABRIC_NETWORK_VLAN;
	strlcpy(f.networks[0].physnet, "provider", sizeof(f.networks[0].physnet));
	f.networks[0].segmentation_id = 123;
	f.networks[0].error = ENETDOWN;
	f.ports[0].state = NETWORKCMP_FABRIC_SNAPSHOT_BOUND;
	strlcpy(f.ports[0].instance_uuid, f.ports[0].port_id,
	    sizeof(f.ports[0].instance_uuid));
	f.ports[0].plug_gen = 42;
	ATF_REQUIRE_EQ(0, fabric_snapshot_request(&session, 0, 0,
	    17, 2, read_fixture, &f, &page));
	expected_page = &page;
	ATF_CHECK_EQ(0, fabric_snapshot_reply(NULL, NULL, &page, 0));
	ATF_REQUIRE_EQ(0, fabric_snapshot_read(&session, page.snapshot_id,
	    16, &page));
	ATF_CHECK_EQ(0, fabric_snapshot_reply(NULL, NULL, &page, 0));
	send_error = EPIPE;
	ATF_CHECK_EQ(EPIPE, fabric_snapshot_reply(NULL, NULL, &page, 0));
	expected_error = ESTALE;
	ATF_CHECK_EQ(EPIPE, fabric_snapshot_reply(NULL, NULL, NULL, ESTALE));
	send_error = 0;
	ATF_CHECK_EQ(0, fabric_snapshot_reply(NULL, NULL, NULL, ESTALE));
	calls = send_calls;
	ATF_CHECK_EQ(EINVAL, fabric_snapshot_reply(NULL, NULL, NULL, -1));
	ATF_CHECK_EQ(EINVAL, fabric_snapshot_reply(NULL, NULL, NULL, 0));
	invalid = page;
	invalid.nnetworks = FABRIC_SNAPSHOT_PAGE_MAX;
	invalid.nports = 1;
	ATF_CHECK_EQ(EINVAL, fabric_snapshot_reply(NULL, NULL, &invalid, 0));
	invalid = page;
	invalid.ports = NULL;
	ATF_CHECK_EQ(EINVAL, fabric_snapshot_reply(NULL, NULL, &invalid, 0));
	ATF_CHECK_EQ(calls, send_calls);
	expected_error = 0;
	ATF_REQUIRE_EQ(0, fabric_snapshot_read(&session, page.snapshot_id,
	    19, &page));
	ATF_CHECK_EQ(0, fabric_snapshot_reply(NULL, NULL, &page, 0));
	fabric_snapshot_close(&session);
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, reply_mapping);
	ATF_TP_ADD_TC(tp, request_lifecycle);
	ATF_TP_ADD_TC(tp, allocation_failure_preserves_capture);
	ATF_TP_ADD_TC(tp, pages_and_replay);
	ATF_TP_ADD_TC(tp, replacement_and_failure);
	ATF_TP_ADD_TC(tp, empty_and_bad_records);
	return (atf_no_error());
}
