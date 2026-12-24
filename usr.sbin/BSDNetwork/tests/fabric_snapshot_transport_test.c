/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
/* Real channels and generated bindings; admission/state-store are fixture inputs. */
#include <sys/ioctl.h>
#include <dev/mac_capability/mac_capability_channel_proto.h>
#include <dev/mac_capability/mac_capability_ioctl.h>
#include <atf-c.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include "freebsd_test_suite/capability_tier.h"
#include "fabric_snapshot_wire.h"

struct fixture {
	struct fabric_snapshot_session session;
	uint64_t watermark;
	unsigned reads;
};

static int
read_state(void *context, struct networkcmp_fabric_snapshot_network *networks,
    size_t max_networks, struct networkcmp_fabric_snapshot_port *ports,
    size_t max_ports, size_t *nn, size_t *np, uint64_t *watermark)
{
	struct fixture *f = context;
	size_t i;

	ATF_REQUIRE_EQ(16, max_networks);
	ATF_REQUIRE_EQ(1, max_ports);
	f->reads++;
	for (i = 0; i < 16; i++) {
		snprintf(networks[i].net_id, sizeof(networks[i].net_id),
		    "00000000-0000-0000-0000-%012zu", 16 - i);
		networks[i].net_gen = i + 1;
		networks[i].type = NETWORKCMP_FABRIC_NETWORK_LOCAL;
		networks[i].isolation = NETWORKCMP_FABRIC_ISOLATION_VNET;
		networks[i].mtu = 1500;
	}
	strlcpy(ports[0].port_id, "00000000-0000-0000-0001-000000000001",
	    sizeof(ports[0].port_id));
	strlcpy(ports[0].net_id, networks[0].net_id, sizeof(ports[0].net_id));
	ports[0].state = NETWORKCMP_FABRIC_SNAPSHOT_EXPECTED;
	ports[0].binding_gen = 3;
	ports[0].port_gen = 5;
	*nn = 16;
	*np = 1;
	*watermark = f->watermark;
	return (0);
}

static void
snapshot(void *context, struct fidl_bsd_connection *connection,
    struct fidl_bsd_request *request,
    struct bsd_network_v1_FabricSnapshotRequest *input)
{
	struct fixture *f = context;
	struct fabric_snapshot_page page;
	int error;

	error = fabric_snapshot_request(&f->session, input->snapshot_id,
	    input->offset, 16, 1, read_state, f, &page);
	ATF_REQUIRE_EQ(0, fabric_snapshot_reply(connection, request,
	    error == 0 ? &page : NULL, error));
}

static void
channel_pair(int *client, int *provider)
{
	struct mac_capability_connect_args connect = { 0 };
	struct mac_capability_sendmsg_args send = { 0 };
	struct mac_capability_recvmsg_args receive = { 0 };
	uint32_t operation = CHANNEL_OP_CREATE;
	int control;

	control = open("/dev/mac_capability", O_RDWR | O_CLOEXEC);
	if (control < 0)
		capability_plane_skip(errno);
	ATF_REQUIRE(control >= 0);
	strlcpy(connect.name, "channel", sizeof(connect.name));
	ATF_REQUIRE_EQ(0, ioctl(control, MAC_CAPABILITY_CONNECT, &connect));
	close(control);
	*client = connect.fd;
	send.payload = &operation;
	send.payload_len = sizeof(operation);
	ATF_REQUIRE_EQ(0, ioctl(*client, MAC_CAPABILITY_SENDMSG, &send));
	receive.fds = provider;
	receive.nfds = 1;
	ATF_REQUIRE_EQ(0, ioctl(*client, MAC_CAPABILITY_RECVMSG, &receive));
	ATF_REQUIRE_EQ(1, receive.nfds);
}

struct response {
	bool done, final;
	int error;
	uint64_t id, watermark;
	uint32_t next;
	size_t networks, ports;
};

static void
received(void *context, int error,
    struct bsd_network_v1_NetworkFabric_Snapshot_Result *result)
{
	struct response *r = context;
	const struct bsd_network_v1_FabricSnapshotReply *page;

	r->done = true;
	r->error = error;
	if (error != 0)
		return;
	if (result->tag == bsd_network_v1_NetworkFabric_Snapshot_Result_err_tag) {
		r->error = result->value.err;
		return;
	}
	ATF_REQUIRE_EQ(bsd_network_v1_NetworkFabric_Snapshot_Result_response_tag,
	    result->tag);
	page = &result->value.response;
	ATF_CHECK_EQ(16, page->total_networks);
	ATF_CHECK_EQ(1, page->total_ports);
	r->id = page->snapshot_id;
	r->watermark = page->high_watermark;
	r->next = page->next_offset;
	r->final = page->done;
	r->networks = page->networks_size;
	r->ports = page->ports_size;
	if (r->networks != 0) {
		ATF_REQUIRE_EQ(16, r->networks);
		ATF_CHECK_EQ(36, page->networks[0].net_id_size);
		ATF_CHECK(memcmp(page->networks[0].net_id,
		    "00000000-0000-0000-0000-000000000001", 36) == 0);
		ATF_CHECK_EQ(16, page->networks[0].net_gen);
	}
	if (r->ports != 0) {
		ATF_REQUIRE_EQ(1, r->ports);
		ATF_CHECK_EQ(bsd_network_v1_FabricSnapshotPortState_EXPECTED,
		    page->ports[0].state);
		ATF_CHECK_EQ(0, page->ports[0].instance_uuid_size);
		ATF_CHECK_EQ(3, page->ports[0].binding_gen);
		ATF_CHECK_EQ(5, page->ports[0].port_gen);
	}
}

static struct response
call(struct fidl_bsd_connection *client, struct fidl_bsd_connection *provider,
    uint64_t id, uint32_t offset)
{
	struct bsd_network_v1_FabricSnapshotRequest request = { id, offset };
	struct response response = { 0 };
	uint32_t txid;
	unsigned i;

	ATF_REQUIRE_EQ(0, bsd_network_v1_NetworkFabric_Snapshot(client,
	    &request, received, &response, &txid));
	for (i = 0; i < 500 && !response.done; i++) {
		(void)fidl_bsd_connection_poll(provider, 10);
		(void)fidl_bsd_connection_poll(client, 0);
	}
	ATF_REQUIRE_MSG(response.done, "Snapshot response did not complete");
	return (response);
}

ATF_TC_WITHOUT_HEAD(paged_roundtrip);
ATF_TC_BODY(paged_roundtrip, tc)
{
	static const struct bsd_network_v1_NetworkFabric_server handlers = {
		.Snapshot = snapshot
	};
	struct fidl_bsd_connection *client, *provider;
	struct fixture f = { .watermark = 99 };
	struct response first, last, replay, next;
	int client_fd, provider_fd;

	channel_pair(&client_fd, &provider_fd);
	ATF_REQUIRE_EQ(0, fidl_bsd_connection_create(client_fd,
	    FIDL_BSD_CLIENT, &client));
	ATF_REQUIRE_EQ(0, fidl_bsd_connection_create(provider_fd,
	    FIDL_BSD_SERVER, &provider));
	ATF_REQUIRE_EQ(0, bsd_network_v1_NetworkFabric_bind(provider, &handlers, &f));
	first = call(client, provider, 0, 0);
	ATF_REQUIRE_EQ(0, first.error);
	ATF_REQUIRE(first.id != 0);
	ATF_CHECK_EQ(16, first.next);
	ATF_CHECK_EQ(16, first.networks);
	ATF_CHECK_EQ(0, first.ports);
	ATF_CHECK(!first.final);
	f.watermark = 100;
	last = call(client, provider, first.id, first.next);
	ATF_REQUIRE_EQ(0, last.error);
	ATF_CHECK_EQ(99, last.watermark);
	ATF_CHECK_EQ(17, last.next);
	ATF_CHECK_EQ(0, last.networks);
	ATF_CHECK_EQ(1, last.ports);
	ATF_CHECK(last.final);
	replay = call(client, provider, first.id, first.next);
	ATF_CHECK_EQ(0, replay.error);
	ATF_CHECK_EQ(last.id, replay.id);
	ATF_CHECK_EQ(last.watermark, replay.watermark);
	ATF_CHECK_EQ(last.next, replay.next);
	ATF_CHECK_EQ(1, f.reads);
	next = call(client, provider, 0, 1);
	ATF_CHECK_EQ(EINVAL, next.error);
	ATF_CHECK_EQ(1, f.reads);
	next = call(client, provider, 0, 0);
	ATF_REQUIRE_EQ(0, next.error);
	ATF_CHECK_EQ(100, next.watermark);
	ATF_CHECK(next.id != first.id);
	replay = call(client, provider, first.id, 0);
	ATF_CHECK_EQ(ESTALE, replay.error);
	fidl_bsd_connection_destroy(client);
	fidl_bsd_connection_destroy(provider);
	fabric_snapshot_close(&f.session);
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, paged_roundtrip);
	return (atf_no_error());
}
