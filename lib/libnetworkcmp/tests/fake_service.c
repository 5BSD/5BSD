/*
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * Scripted system.Network provider for the libnetworkcmp client tests.  It
 * replaces libservice's service_open(): each call creates a real capability
 * channel served by a bsd.network.v1 server on its own thread.  GetLimits
 * replies are held for 20 ms so that calls from several client threads
 * overlap; the highest number held at once is reported.
 */
#include <sys/types.h>

#include <assert.h>
#include <channel.h>
#include <errno.h>
#include <fidl/bsd.network.v1/c/bsd.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <networkcmp.h>
#include "fake_service.h"

int service_open(const char *, int *);
int service_harden_fd(int, unsigned);
int service_budget_timeout(uint32_t *);

/* The client's descriptor hardening and call budget, without libservice. */
int
service_harden_fd(int fd, unsigned flags)
{
	(void)flags;
	return (fd < 0 ? (errno = EBADF, -1) : 0);
}

int
service_budget_timeout(uint32_t *ms)
{
	return (ms == NULL ? (errno = EINVAL, -1) : 0);
}

static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static unsigned created, closed, calls, maximum;
static int next_error;
static bool next_malformed;
static uint8_t fabric_port_state = NETWORKCMP_FABRIC_PORT_BOUND;
static uint32_t fabric_port_error;
static unsigned fabric_snapshot_mode;
static uint64_t fabric_snapshot_id;

#define HELD_MAX 64
struct session {
	struct fidl_bsd_connection *connection;
	struct fidl_bsd_request *held[HELD_MAX];
	unsigned nheld;
	bool malformed[HELD_MAX];
};

struct serve_argument {
	int fd;
};

void
fake_service_reset(void)
{
	pthread_mutex_lock(&lock);
	created = closed = calls = maximum = 0;
	next_error = 0;
	next_malformed = false;
	fabric_port_state = NETWORKCMP_FABRIC_PORT_BOUND;
	fabric_port_error = 0;
	fabric_snapshot_mode = FAKE_SNAPSHOT_NORMAL;
	fabric_snapshot_id = 100;
	pthread_mutex_unlock(&lock);
}

void
fake_service_fabric_snapshot(unsigned mode)
{
	pthread_mutex_lock(&lock);
	fabric_snapshot_mode = mode;
	pthread_mutex_unlock(&lock);
}

void
fake_service_fabric_port(uint8_t state, uint32_t error)
{
	pthread_mutex_lock(&lock);
	fabric_port_state = state;
	fabric_port_error = error;
	pthread_mutex_unlock(&lock);
}

void
fake_service_malformed_reply(void)
{
	pthread_mutex_lock(&lock);
	next_malformed = true;
	pthread_mutex_unlock(&lock);
}

void
fake_service_fail(int error)
{
	pthread_mutex_lock(&lock);
	next_error = error;
	pthread_mutex_unlock(&lock);
}

#define COUNTER(name, value) \
	unsigned name(void) { unsigned result; pthread_mutex_lock(&lock); \
	result = value; pthread_mutex_unlock(&lock); return (result); }
COUNTER(fake_service_created, created)
COUNTER(fake_service_closed, closed)
COUNTER(fake_service_calls, calls)
COUNTER(fake_service_max_concurrent, maximum)

static void
info(void *x, struct fidl_bsd_connection *c, struct fidl_bsd_request *r,
    struct fidl_bsd_empty *e)
{
	struct bsd_network_v1_ProtocolInfo v = { NETWORKCMP_WIRE_VERSION };
	(void)x;
	(void)e;
	assert(bsd_network_v1_Network_GetProtocolInfo_reply(c, r, &v) == 0);
}

static void
limits(void *x, struct fidl_bsd_connection *c, struct fidl_bsd_request *r,
    struct fidl_bsd_empty *e)
{
	struct session *s = x;
	int error;
	bool malformed;
	(void)e;
	pthread_mutex_lock(&lock);
	calls++;
	error = next_error;
	next_error = 0;
	malformed = next_malformed;
	next_malformed = false;
	pthread_mutex_unlock(&lock);
	if (error != 0) {
		fidl_bsd_connection_close(c, error);
		return;
	}
	assert(s->nheld < HELD_MAX);
	fidl_bsd_request_retain(r);
	s->malformed[s->nheld] = malformed;
	s->held[s->nheld++] = r;
	pthread_mutex_lock(&lock);
	if (s->nheld > maximum)
		maximum = s->nheld;
	pthread_mutex_unlock(&lock);
}

/* Answer every held GetLimits. */
static void
release_held(struct session *s)
{
	struct bsd_network_v1_Limits v = {
		NETWORKCMP_FEATURE_TCP | NETWORKCMP_FEATURE_UDP |
		NETWORKCMP_FEATURE_IPV6 | NETWORKCMP_FEATURE_DNS,
		NETWORKCMP_RESOLVE_MAX_RESULTS
	};
	for (unsigned i = 0; i < s->nheld; i++) {
		struct bsd_network_v1_Limits reply = v;
		/* An unknown feature bit is a malformed reply. */
		if (s->malformed[i])
			reply.features |= 0x80000000u;
		if (fidl_bsd_connection_error(s->connection) == 0)
			(void)bsd_network_v1_Network_GetLimits_reply(
			    s->connection, s->held[i], &reply);
		fidl_bsd_request_release(s->held[i]);
	}
	s->nheld = 0;
}

static void *
serve_network(void *argument)
{
	struct serve_argument *arg = argument;
	struct bsd_network_v1_Network_server handlers = {
		.GetProtocolInfo = info,
		.GetLimits = limits
	};
	struct session s = { 0 };
	int fd = arg->fd, error;

	free(arg);

	assert(fidl_bsd_connection_create(fd, FIDL_BSD_SERVER,
	    &s.connection) == 0);
	assert(bsd_network_v1_Network_bind(s.connection, &handlers, &s) == 0);
	for (;;) {
		error = fidl_bsd_connection_poll(s.connection,
		    s.nheld != 0 ? 20 : 10000);
		if (error != 0)
			break;
		if (s.nheld != 0) {
			/* Collect whatever else arrives within the window. */
			(void)fidl_bsd_connection_poll(s.connection, 20);
			release_held(&s);
		}
	}
	release_held(&s);
	fidl_bsd_connection_destroy(s.connection);
	pthread_mutex_lock(&lock);
	closed++;
	pthread_mutex_unlock(&lock);
	return (NULL);
}

static void
fabric_info(void *argument, struct fidl_bsd_connection *connection,
	    struct fidl_bsd_request *request, struct fidl_bsd_empty *empty)
{
	struct bsd_network_v1_FabricPhysnet physnet = {
		.name = "physnet0", .name_size = sizeof("physnet0") - 1,
		.vlan_min = 100, .vlan_max = 200
	};
	struct bsd_network_v1_FabricProtocolInfo info = {
		.wire_version = NETWORKCMP_WIRE_VERSION,
		.features = NETWORKCMP_FABRIC_FEATURE_VLAN |
		    NETWORKCMP_FABRIC_FEATURE_FLAT |
		    NETWORKCMP_FABRIC_FEATURE_LOCAL |
		    NETWORKCMP_FABRIC_FEATURE_MIGRATION,
		.physnets = &physnet,
		.physnets_size = 1
	};
	(void)argument;
	(void)empty;
	assert(bsd_network_v1_NetworkFabric_GetProtocolInfo_reply(connection,
	    request, &info) == 0);
}

static void
fabric_plug(void *argument, struct fidl_bsd_connection *connection,
	    struct fidl_bsd_request *request,
	    struct bsd_network_v1_PlugPortRequest *value)
{
	static const char devname[] = "tap00112233445";
	struct bsd_network_v1_NetworkFabric_PlugPort_Result result = { 0 };
	(void)argument;
	assert(value->request_id != 0);
	result.tag = bsd_network_v1_NetworkFabric_PlugPort_Result_response_tag;
	result.value.response.plug_gen = 7;
	result.value.response.devname = devname;
	result.value.response.devname_size = sizeof(devname) - 1;
	assert(bsd_network_v1_NetworkFabric_PlugPort_reply(connection, request,
	    &result) == 0);
}

static void
fabric_unplug(void *argument, struct fidl_bsd_connection *connection,
	    struct fidl_bsd_request *request,
	    struct bsd_network_v1_UnplugPortRequest *value)
{
	struct bsd_network_v1_NetworkFabric_UnplugPort_Result result = { 0 };
	(void)argument;
	assert(value->request_id != 0 && value->plug_gen == 7);
	result.tag = bsd_network_v1_NetworkFabric_UnplugPort_Result_response_tag;
	assert(bsd_network_v1_NetworkFabric_UnplugPort_reply(connection, request,
	    &result) == 0);
}

static void
fabric_ensure_network(void *argument, struct fidl_bsd_connection *connection,
	    struct fidl_bsd_request *request,
	    struct bsd_network_v1_EnsureNetworkRequest *value)
{
	struct bsd_network_v1_NetworkFabric_EnsureNetwork_Result result = { 0 };
	(void)argument;
	assert(value->request_id != 0 && value->net_id_size == 36);
	assert(value->type == bsd_network_v1_FabricNetworkType_VLAN);
	assert(value->physnet_size == sizeof("physnet0") - 1);
	assert(value->segmentation_id == 150 && value->mtu == 1450);
	assert(value->isolation == bsd_network_v1_FabricIsolation_VNET);
	result.tag = bsd_network_v1_NetworkFabric_EnsureNetwork_Result_response_tag;
	result.value.response.net_gen = 17;
	assert(bsd_network_v1_NetworkFabric_EnsureNetwork_reply(connection, request,
	    &result) == 0);
}

static void
fabric_delete_network(void *argument, struct fidl_bsd_connection *connection,
	    struct fidl_bsd_request *request,
	    struct bsd_network_v1_DeleteNetworkRequest *value)
{
	struct bsd_network_v1_NetworkFabric_DeleteNetwork_Result result = { 0 };
	(void)argument;
	assert(value->request_id != 0 && value->net_id_size == 36 &&
	    value->net_gen == 17);
	result.tag = bsd_network_v1_NetworkFabric_DeleteNetwork_Result_response_tag;
	assert(bsd_network_v1_NetworkFabric_DeleteNetwork_reply(connection, request,
	    &result) == 0);
}

static void
fabric_unbind_port(void *argument, struct fidl_bsd_connection *connection,
	    struct fidl_bsd_request *request,
	    struct bsd_network_v1_UnbindPortRequest *value)
{
	struct bsd_network_v1_NetworkFabric_UnbindPort_Result result = { 0 };
	(void)argument;
	assert(value->request_id != 0 && value->port_id_size == 36 &&
	    value->port_gen == 13);
	result.tag = bsd_network_v1_NetworkFabric_UnbindPort_Result_response_tag;
	assert(bsd_network_v1_NetworkFabric_UnbindPort_reply(connection, request,
	    &result) == 0);
}

static void
fabric_update_remote_group(void *argument,
	    struct fidl_bsd_connection *connection,
	    struct fidl_bsd_request *request,
	    struct bsd_network_v1_UpdateRemoteGroupRequest *value)
{
	struct bsd_network_v1_NetworkFabric_UpdateRemoteGroup_Result result = { 0 };
	(void)argument;
	assert(value->request_id != 0 && value->group_id_size == 36);
	assert(value->prefixes_size == 2);
	assert(value->prefixes[0].family == 1 && value->prefixes[0].prefix == 24);
	assert(value->prefixes[0].address[0] == 192 &&
	    value->prefixes[0].address[1] == 0 &&
	    value->prefixes[0].address[2] == 2 &&
	    value->prefixes[0].address[3] == 0);
	assert(value->prefixes[1].family == 2 && value->prefixes[1].prefix == 64);
	result.tag = bsd_network_v1_NetworkFabric_UpdateRemoteGroup_Result_response_tag;
	assert(bsd_network_v1_NetworkFabric_UpdateRemoteGroup_reply(connection,
	    request, &result) == 0);
}

static void
fabric_bind_port(void *argument, struct fidl_bsd_connection *connection,
	    struct fidl_bsd_request *request,
	    struct bsd_network_v1_BindPortRequest *value)
{
	struct bsd_network_v1_NetworkFabric_BindPort_Result result = { 0 };
	const struct bsd_network_v1_FabricPortPolicy *policy = &value->policy;
	(void)argument;
	assert(value->request_id != 0 && value->port_id_size == 36 &&
	    value->net_id_size == 36 && value->binding_gen == 21);
	assert(strcmp(policy->mac, "02:00:00:00:00:01") == 0);
	assert(policy->fixed_ips_size == 1 && policy->fixed_ips[0].family == 1 &&
	    policy->fixed_ips[0].prefix == 32 &&
	    policy->fixed_ips[0].address[3] == 10);
	assert(policy->allowed_pairs_size == 1 &&
	    strcmp(policy->allowed_pairs[0].mac, "02:00:00:00:00:02") == 0);
	assert(policy->security_rules_size == 1 &&
	    policy->security_rules[0].direction ==
	    bsd_network_v1_FabricSecurityDirection_INGRESS &&
	    policy->security_rules[0].ethertype ==
	    bsd_network_v1_FabricEthertype_IPV4 &&
	    policy->security_rules[0].protocol == 6 &&
	    strcmp(policy->security_rules[0].remote_prefix, "198.51.100.0/24") == 0);
	assert(policy->port_security && policy->admin_up &&
	    policy->role == bsd_network_v1_FabricPortRole_ACTIVE);
	result.tag = bsd_network_v1_NetworkFabric_BindPort_Result_response_tag;
	result.value.response.port_gen = 19;
	assert(bsd_network_v1_NetworkFabric_BindPort_reply(connection, request,
	    &result) == 0);
}

static void
fabric_update_port_policy(void *argument,
	    struct fidl_bsd_connection *connection,
	    struct fidl_bsd_request *request,
	    struct bsd_network_v1_UpdatePortPolicyRequest *value)
{
	struct bsd_network_v1_NetworkFabric_UpdatePortPolicy_Result result = { 0 };
	(void)argument;
	assert(value->request_id != 0 && value->port_id_size == 36 &&
	    value->port_gen == 19 && value->policy.security_rules_size == 1);
	result.tag =
	    bsd_network_v1_NetworkFabric_UpdatePortPolicy_Result_response_tag;
	result.value.response.port_gen = 20;
	assert(bsd_network_v1_NetworkFabric_UpdatePortPolicy_reply(connection,
	    request, &result) == 0);
}

static void
fabric_get_port(void *argument, struct fidl_bsd_connection *connection,
	    struct fidl_bsd_request *request,
	    struct bsd_network_v1_GetPortRequest *value)
{
	struct bsd_network_v1_NetworkFabric_GetPort_Result result = { 0 };
	uint8_t state;
	uint32_t port_error;
	(void)argument;
	assert(value->request_id != 0);
	pthread_mutex_lock(&lock);
	state = fabric_port_state;
	port_error = fabric_port_error;
	pthread_mutex_unlock(&lock);
	result.tag = bsd_network_v1_NetworkFabric_GetPort_Result_response_tag;
	result.value.response.state = state;
	result.value.response.plug_gen = 7;
	result.value.response.binding_gen = 11;
	result.value.response.port_gen = 13;
	result.value.response.error = port_error;
	assert(bsd_network_v1_NetworkFabric_GetPort_reply(connection, request,
	    &result) == 0);
}

static void
fabric_watch(void *argument, struct fidl_bsd_connection *connection,
	    struct fidl_bsd_request *request,
	    struct bsd_network_v1_FabricWatchRequest *value)
{
	struct bsd_network_v1_FabricEvent event = {
		.sequence = 9,
		.port_id = "",
		.net_id = "",
		.kind = bsd_network_v1_FabricEventKind_RECONCILED
	};
	struct bsd_network_v1_NetworkFabric_Watch_Result result = { 0 };
	(void)argument;
	assert(value->timeout_ms == 100 && value->max_events == 8);
	result.tag = bsd_network_v1_NetworkFabric_Watch_Result_response_tag;
	result.value.response.high_watermark = 9;
	if (value->after_sequence != 0) {
		result.value.response.events = &event;
		result.value.response.events_size = 1;
	}
	assert(bsd_network_v1_NetworkFabric_Watch_reply(connection, request,
	    &result) == 0);
}

static void
fabric_open_data(void *argument, struct fidl_bsd_connection *connection,
	    struct fidl_bsd_request *request,
	    struct bsd_network_v1_OpenPortDataRequest *value)
{
	struct bsd_network_v1_NetworkFabric_OpenPortData_Result result = { 0 };
	int fds[2];
	(void)argument;
	assert(value->request_id != 0 && value->plug_gen == 7);
	assert(pipe(fds) == 0);
	result.tag = bsd_network_v1_NetworkFabric_OpenPortData_Result_response_tag;
	result.value.response.tap = fds[0];
	assert(bsd_network_v1_NetworkFabric_OpenPortData_reply(connection,
	    request, &result) == 0);
	(void)close(fds[0]);
	(void)close(fds[1]);
}

static void
fabric_snapshot(void *argument, struct fidl_bsd_connection *connection,
    struct fidl_bsd_request *request,
    struct bsd_network_v1_FabricSnapshotRequest *value)
{
	struct bsd_network_v1_FabricSnapshotNetwork network = {
		.net_id = "11111111-2222-4333-8444-555555555555", .net_id_size = 36,
		.net_gen = 5, .type = bsd_network_v1_FabricNetworkType_LOCAL,
		.physnet = "", .mtu = 1500,
		.isolation = bsd_network_v1_FabricIsolation_VNET
	};
	struct bsd_network_v1_FabricSnapshotPort port = {
		.port_id = "22222222-2222-4333-8444-555555555555", .port_id_size = 36,
		.net_id = "11111111-2222-4333-8444-555555555555", .net_id_size = 36,
		.instance_uuid = "33333333-2222-4333-8444-555555555555", .instance_uuid_size = 36,
		.state = bsd_network_v1_FabricSnapshotPortState_BOUND,
		.plug_gen = 7, .binding_gen = 11, .port_gen = 13
	};
	struct bsd_network_v1_NetworkFabric_Snapshot_Result result = {0};
	struct bsd_network_v1_FabricSnapshotReply *reply = &result.value.response;
	unsigned mode;
	uint64_t id;

	(void)argument;
	pthread_mutex_lock(&lock);
	mode = fabric_snapshot_mode;
	id = value->snapshot_id != 0 ? value->snapshot_id : ++fabric_snapshot_id;
	pthread_mutex_unlock(&lock);
	result.tag = bsd_network_v1_NetworkFabric_Snapshot_Result_response_tag;
	reply->snapshot_id = id;
	reply->high_watermark = 9;
	if (mode == FAKE_SNAPSHOT_EMPTY) {
		reply->done = true;
	} else {
		reply->total_networks = reply->total_ports = 1;
		if (value->offset == 0) {
			assert(value->snapshot_id == 0);
			reply->networks = &network;
			reply->networks_size = 1;
			reply->next_offset = 1;
		} else {
			assert(value->offset == 1 && value->snapshot_id != 0);
			reply->ports = &port;
			reply->ports_size = 1;
			reply->next_offset = 2;
			reply->done = true;
			if (mode == FAKE_SNAPSHOT_CHANGED_ID)
				reply->snapshot_id++;
			if (mode == FAKE_SNAPSHOT_CHANGED_WATERMARK)
				reply->high_watermark++;
			if (mode == FAKE_SNAPSHOT_BAD_CURSOR)
				reply->next_offset++;
			if (mode == FAKE_SNAPSHOT_BAD_UUID)
				port.port_id = "zzzzzzzz-2222-4333-8444-555555555555";
			if (mode == FAKE_SNAPSHOT_EXPECTED) {
				port.state = bsd_network_v1_FabricSnapshotPortState_EXPECTED;
				port.plug_gen = 0;
				port.instance_uuid = "";
				port.instance_uuid_size = 0;
			}
		}
	}
	assert(bsd_network_v1_NetworkFabric_Snapshot_reply(connection, request, &result) == 0);
}

static void *
serve_fabric(void *argument)
{
	struct serve_argument *arg = argument;
	struct bsd_network_v1_NetworkFabric_server handlers = {
		.GetProtocolInfo = fabric_info,
		.PlugPort = fabric_plug,
		.UnplugPort = fabric_unplug,
		.OpenPortData = fabric_open_data,
		.GetPort = fabric_get_port,
		.EnsureNetwork = fabric_ensure_network,
		.DeleteNetwork = fabric_delete_network,
		.UnbindPort = fabric_unbind_port,
		.UpdateRemoteGroup = fabric_update_remote_group,
		.BindPort = fabric_bind_port,
		.UpdatePortPolicy = fabric_update_port_policy,
		.Watch = fabric_watch,
		.Snapshot = fabric_snapshot
	};
	struct fidl_bsd_connection *connection;
	int fd = arg->fd, error;

	free(arg);
	assert(fidl_bsd_connection_create(fd, FIDL_BSD_SERVER, &connection) == 0);
	assert(bsd_network_v1_NetworkFabric_bind(connection, &handlers, NULL) == 0);
	for (;;) {
		error = fidl_bsd_connection_poll(connection, 10000);
		if (error != 0)
			break;
	}
	fidl_bsd_connection_destroy(connection);
	pthread_mutex_lock(&lock);
	closed++;
	pthread_mutex_unlock(&lock);
	return (NULL);
}

int
service_open(const char *name, int *fdp)
{
	pthread_t thread;
	struct serve_argument *argument;
	bool fabric;
	int ends[2];

	if (name == NULL || fdp == NULL ||
	    (strcmp(name, NETWORKCMP_INTERFACE) != 0 &&
	    strcmp(name, NETWORKCMP_FABRIC_INTERFACE) != 0))
		return (errno = EINVAL, -1);
	fabric = strcmp(name, NETWORKCMP_FABRIC_INTERFACE) == 0;
	if (mac_capability_channel_create(ends) != 0)
		return (-1);
	argument = malloc(sizeof(*argument));
	if (argument == NULL) {
		(void)close(ends[0]);
		(void)close(ends[1]);
		return (-1);
	}
	argument->fd = ends[1];
	assert(pthread_create(&thread, NULL,
	    fabric ? serve_fabric : serve_network, argument) == 0);
	assert(pthread_detach(thread) == 0);
	pthread_mutex_lock(&lock);
	created++;
	pthread_mutex_unlock(&lock);
	*fdp = ends[0];
	return (0);
}
