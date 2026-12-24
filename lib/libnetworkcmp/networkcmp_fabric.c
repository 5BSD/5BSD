/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

#include <sys/param.h>
#include <sys/types.h>
#include <sys/capsicum.h>
#include <sys/filio.h>

#include <errno.h>
#include <arpa/inet.h>
#include <fidl/bsd.network.v1/c/bsd.h>
#include <fidl/bsd/runtime_c.h>
#include <limits.h>
#include <net/if.h>
#include <net/if_tap.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>

#include <libservice.h>
#include <service_runtime.h>

#include "networkcmp.h"

#define FABRIC_CALL_TIMEOUT_MS 30000U
#define FABRIC_FEATURE_MASK (NETWORKCMP_FABRIC_FEATURE_VLAN | \
	NETWORKCMP_FABRIC_FEATURE_FLAT | NETWORKCMP_FABRIC_FEATURE_LOCAL | \
	NETWORKCMP_FABRIC_FEATURE_MAC_SPOOF | \
	NETWORKCMP_FABRIC_FEATURE_ARP_SPA | \
	NETWORKCMP_FABRIC_FEATURE_MIGRATION)

struct networkcmp_fabric_client {
	struct fidl_bsd_connection *connection;
	struct networkcmp_fabric_info info;
	pid_t owner;
	pthread_mutex_t lock;
};

struct fabric_snapshot_call {
	struct networkcmp_fabric_snapshot *result;
	size_t max_networks;
	size_t max_ports;
	uint32_t offset;
	bool done;
};

static bool uuid_valid(const char *);

struct fabric_call {
	struct networkcmp_fabric_client *client;
	int error;
	bool malformed;
	int fd;
	struct {
		uint64_t plug_gen;
		char devname[16];
	} result;
	struct networkcmp_fabric_port port;
	struct fabric_snapshot_call *snapshot;
	struct {
		size_t nevents;
		size_t max_events;
		uint64_t after_sequence;
		uint64_t high_watermark;
		struct networkcmp_fabric_event events[
		    NETWORKCMP_FABRIC_EVENTS_MAX];
	} watch;
};

struct issue_context {
	struct networkcmp_fabric_client *client;
	struct fabric_call *call;
	uint32_t txid;
	uint8_t method;
	union {
		struct bsd_network_v1_EnsureNetworkRequest ensure;
		struct bsd_network_v1_DeleteNetworkRequest delete_network;
		struct bsd_network_v1_UnbindPortRequest unbind;
		struct bsd_network_v1_UpdateRemoteGroupRequest update_group;
		struct bsd_network_v1_BindPortRequest bind;
		struct bsd_network_v1_UpdatePortPolicyRequest update_policy;
		struct bsd_network_v1_PlugPortRequest plug;
		struct bsd_network_v1_UnplugPortRequest unplug;
		struct bsd_network_v1_GetPortRequest get_port;
		struct bsd_network_v1_OpenPortDataRequest open_data;
		struct bsd_network_v1_FabricWatchRequest watch;
		struct bsd_network_v1_FabricSnapshotRequest snapshot;
	} request;
};

static int
fabric_data_fd_check(int fd)
{
	static const cap_ioctl_t allowed[] = {
		FIONBIO, FIONREAD, VMIO_SIOCSIFFLAGS, TAPSTAGGING, TAPSBINDVM,
		TAPSTAGGINGV2, TAPSV2RXFREEZE, TAPGV2RXQUEUED, TAPGIFNAME
	};
	cap_rights_t actual, expected;
	cap_ioctl_t ioctls[nitems(allowed) + 1];
	uint32_t fcntls;
	int xfer, cloexec, clofork;
	ssize_t ioctl_count;
	size_t i, n;

	cap_rights_init(&expected, CAP_READ, CAP_WRITE, CAP_EVENT, CAP_IOCTL,
	    CAP_FSTAT);
	if (cap_rights_get(fd, &actual) == -1)
		return (errno);
	if (!cap_rights_contains(&actual, &expected) ||
	    !cap_rights_contains(&expected, &actual))
		return (EPROTO);
	ioctl_count = cap_ioctls_get(fd, ioctls, nitems(ioctls));
	if (ioctl_count == -1)
		return (errno);
	if (ioctl_count != nitems(allowed))
		return (EPROTO);
	n = (size_t)ioctl_count;
	for (i = 0; i < n; i++) {
		size_t j;
		for (j = 0; j < nitems(allowed); j++)
			if (ioctls[i] == allowed[j])
				break;
		if (j == nitems(allowed))
			return (EPROTO);
	}
	if (cap_fcntls_get(fd, &fcntls) == -1)
		return (errno);
	if (fcntls != 0)
		return (EPROTO);
	if (cap_xfer_get(fd, &xfer) == -1)
		return (errno);
	/* The provider's XFER_ONCE is consumed by this successful transfer. */
	if (xfer != CAP_XFER_NONE)
		return (EPROTO);
	if (cap_cloexec_get(fd, &cloexec) == -1)
		return (errno);
	if (cloexec != 0)
		return (EPROTO);
	if (cap_clofork_get(fd, &clofork) == -1)
		return (errno);
	if (clofork != 0)
		return (EPROTO);
	return (0);
}

static int
fabric_call_timeout(void)
{
	uint32_t timeout_ms = FABRIC_CALL_TIMEOUT_MS;

	if (service_budget_timeout(&timeout_ms) == -1)
		return (-1);
	return ((int)(timeout_ms > INT_MAX ? INT_MAX : timeout_ms));
}

static void
fabric_protocol_info_reply(void *context, int error,
	    struct bsd_network_v1_FabricProtocolInfo *value)
{
	struct fabric_call *call = context;
	struct networkcmp_fabric_client *client = call->client;
	size_t i, n;

	if (error != 0) {
		call->error = error;
		return;
	}
	if (value == NULL || value->wire_version != NETWORKCMP_WIRE_VERSION ||
	    (value->features & ~FABRIC_FEATURE_MASK) != 0 ||
	    value->physnets_size > NETWORKCMP_FABRIC_PHYSNETS_MAX) {
		call->error = EPROTO;
		call->malformed = true;
		return;
	}
	n = value->physnets_size;
	for (i = 0; i < n; i++) {
		struct bsd_network_v1_FabricPhysnet *wire = &value->physnets[i];
		struct networkcmp_fabric_physnet *physnet =
		    &client->info.physnets[i];
		size_t j;

		if (wire->name_size == 0 || wire->name_size >= sizeof(physnet->name) ||
		    memchr(wire->name, '\0', wire->name_size) != NULL ||
		    ((wire->vlan_min == 0) != (wire->vlan_max == 0)) ||
		    (wire->vlan_min != 0 && (wire->vlan_min > 4094 ||
		    wire->vlan_max < wire->vlan_min || wire->vlan_max > 4094))) {
			call->error = EPROTO;
			call->malformed = true;
			return;
		}
		for (j = 0; j < i; j++) {
			if (strlen(client->info.physnets[j].name) == wire->name_size &&
			    memcmp(client->info.physnets[j].name, wire->name,
			    wire->name_size) == 0) {
				call->error = EPROTO;
				call->malformed = true;
				return;
			}
		}
		memcpy(physnet->name, wire->name, wire->name_size);
		physnet->name[wire->name_size] = '\0';
		physnet->vlan_min = wire->vlan_min;
		physnet->vlan_max = wire->vlan_max;
	}
	client->info.features = value->features;
	client->info.nphysnets = n;
	call->error = 0;
}

static int
fabric_info_issue(void *arg)
{
	struct issue_context *context = arg;
	struct fidl_bsd_empty empty = { 0 };

	return (bsd_network_v1_NetworkFabric_GetProtocolInfo(
	    context->client->connection, &empty, fabric_protocol_info_reply,
	    context->call, &context->txid));
}

static void
fabric_plug_reply(void *context, int error,
	    struct bsd_network_v1_NetworkFabric_PlugPort_Result *value)
{
	struct fabric_call *call = context;

	if (error != 0) {
		call->error = error;
		return;
	}
	if (value == NULL) {
		call->error = EPROTO;
		call->malformed = true;
	} else if (value->tag ==
	    bsd_network_v1_NetworkFabric_PlugPort_Result_err_tag) {
		if (value->value.err == 0 || value->value.err > ELAST) {
			call->error = EPROTO;
			call->malformed = true;
		} else
			call->error = (int)value->value.err;
	} else if (value->tag ==
	    bsd_network_v1_NetworkFabric_PlugPort_Result_response_tag) {
		const struct bsd_network_v1_PlugPortReply *reply =
		    &value->value.response;
		size_t n = reply->devname_size;

		if (reply->plug_gen == 0 || n == 0 || n >= sizeof(call->result.devname) ||
		    memchr(reply->devname, '\0', n) != NULL) {
			call->error = EPROTO;
			call->malformed = true;
		} else {
			call->result.plug_gen = reply->plug_gen;
			memcpy(call->result.devname, reply->devname, n);
			call->result.devname[n] = '\0';
		}
	} else {
		call->error = EPROTO;
		call->malformed = true;
	}
}

static void
fabric_unplug_reply(void *context, int error,
	    struct bsd_network_v1_NetworkFabric_UnplugPort_Result *value)
{
	struct fabric_call *call = context;

	if (error != 0) {
		call->error = error;
		return;
	}
	if (value == NULL) {
		call->error = EPROTO;
		call->malformed = true;
	} else if (value->tag ==
	    bsd_network_v1_NetworkFabric_UnplugPort_Result_err_tag) {
		if (value->value.err == 0 || value->value.err > ELAST) {
			call->error = EPROTO;
			call->malformed = true;
		} else
			call->error = (int)value->value.err;
	} else if (value->tag ==
	    bsd_network_v1_NetworkFabric_UnplugPort_Result_response_tag)
		call->error = 0;
	else {
		call->error = EPROTO;
		call->malformed = true;
	}
}

static void
fabric_get_port_reply(void *context, int error,
	    struct bsd_network_v1_NetworkFabric_GetPort_Result *value)
{
	struct fabric_call *call = context;
	const struct bsd_network_v1_GetPortReply *reply;

	if (error != 0) {
		call->error = error;
		return;
	}
	if (value == NULL) {
		call->error = EPROTO;
		call->malformed = true;
		return;
	}
	if (value->tag ==
	    bsd_network_v1_NetworkFabric_GetPort_Result_err_tag) {
		if (value->value.err == 0 || value->value.err > ELAST) {
			call->error = EPROTO;
			call->malformed = true;
		} else
			call->error = (int)value->value.err;
		return;
	}
	if (value->tag !=
	    bsd_network_v1_NetworkFabric_GetPort_Result_response_tag) {
		call->error = EPROTO;
		call->malformed = true;
		return;
	}
	reply = &value->value.response;
	if (reply->state < bsd_network_v1_FabricPortState_QUARANTINED ||
	    reply->state > bsd_network_v1_FabricPortState_FAILED ||
	    (reply->state == bsd_network_v1_FabricPortState_QUARANTINED &&
	    (reply->plug_gen == 0 || reply->error != 0)) ||
	    (reply->state == bsd_network_v1_FabricPortState_BOUND &&
	    (reply->plug_gen == 0 || reply->port_gen == 0 || reply->error != 0)) ||
	    (reply->state == bsd_network_v1_FabricPortState_FAILED &&
	    (reply->error == 0 || reply->error > ELAST))) {
		call->error = EPROTO;
		call->malformed = true;
		return;
	}
	call->port.state = (enum networkcmp_fabric_port_state)reply->state;
	call->port.plug_gen = reply->plug_gen;
	call->port.binding_gen = reply->binding_gen;
	call->port.port_gen = reply->port_gen;
	call->port.error = (int)reply->error;
	call->error = 0;
}

static void
fabric_watch_reply(void *context, int error,
	    struct bsd_network_v1_NetworkFabric_Watch_Result *value)
{
	struct fabric_call *call = context;
	const struct bsd_network_v1_FabricWatchReply *reply;
	size_t i;

	if (error != 0) {
		call->error = error;
		return;
	}
	if (value == NULL) {
		call->error = EPROTO;
		call->malformed = true;
		return;
	}
	if (value->tag == bsd_network_v1_NetworkFabric_Watch_Result_err_tag) {
		if (value->value.err == 0 || value->value.err > ELAST) {
			call->error = EPROTO;
			call->malformed = true;
		} else
			call->error = (int)value->value.err;
		return;
	}
	if (value->tag !=
	    bsd_network_v1_NetworkFabric_Watch_Result_response_tag) {
		call->error = EPROTO;
		call->malformed = true;
		return;
	}
	reply = &value->value.response;
	if (reply->events_size > call->watch.max_events ||
	    reply->events_size > NETWORKCMP_FABRIC_EVENTS_MAX ||
	    reply->high_watermark < call->watch.after_sequence) {
		call->error = EPROTO;
		call->malformed = true;
		return;
	}
	call->watch.high_watermark = reply->high_watermark;
	for (i = 0; i < reply->events_size; i++) {
		const struct bsd_network_v1_FabricEvent *src = &reply->events[i];
		struct networkcmp_fabric_event *dst = &call->watch.events[i];
		size_t port_len = src->port_id_size;
		size_t net_len = src->net_id_size;

		if (src->sequence == 0 ||
		    src->sequence <= call->watch.after_sequence ||
		    (i != 0 && src->sequence <=
		    call->watch.events[i - 1].sequence) ||
		    src->sequence > reply->high_watermark ||
		    src->kind < bsd_network_v1_FabricEventKind_PORT_PLUGGED ||
		    src->kind > bsd_network_v1_FabricEventKind_PORT_BOUND ||
		    port_len >= sizeof(dst->port_id) ||
		    net_len >= sizeof(dst->net_id) ||
		    (port_len != 0 && memchr(src->port_id, '\0', port_len) != NULL) ||
		    (net_len != 0 && memchr(src->net_id, '\0', net_len) != NULL) ||
		    src->error > ELAST ||
		    ((src->kind == bsd_network_v1_FabricEventKind_PORT_FAILED ||
		    src->kind == bsd_network_v1_FabricEventKind_NETWORK_FAILED) !=
		    (src->error != 0)) ||
		    (src->kind == bsd_network_v1_FabricEventKind_PORT_BOUND &&
		    (port_len != 36 || net_len != 36 || src->binding_gen == 0 ||
		    src->port_gen == 0)) ||
		    (src->kind >= bsd_network_v1_FabricEventKind_PORT_PLUGGED &&
		    src->kind <= bsd_network_v1_FabricEventKind_PORT_FAILED &&
		    port_len != 36) ||
		    (src->kind == bsd_network_v1_FabricEventKind_NETWORK_FAILED &&
		    net_len != 36) ||
		    (src->kind == bsd_network_v1_FabricEventKind_RECONCILED &&
		    (port_len != 0 || net_len != 0))) {
			call->error = EPROTO;
			call->malformed = true;
			return;
		}
		dst->sequence = src->sequence;
		dst->actor_imageid = src->actor_imageid;
		dst->kind = (enum networkcmp_fabric_event_kind)src->kind;
		if (port_len != 0)
			memcpy(dst->port_id, src->port_id, port_len);
		if (net_len != 0)
			memcpy(dst->net_id, src->net_id, net_len);
		dst->plug_gen = src->plug_gen;
		dst->binding_gen = src->binding_gen;
		dst->port_gen = src->port_gen;
		dst->error = (int)src->error;
	}
	if (reply->events_size != 0 &&
	    call->watch.events[reply->events_size - 1].sequence >
	    reply->high_watermark) {
		call->error = EPROTO;
		call->malformed = true;
		return;
	}
	call->watch.nevents = reply->events_size;
	call->error = 0;
}

static void
fabric_open_data_reply(void *context, int error,
	    struct bsd_network_v1_NetworkFabric_OpenPortData_Result *value)
{
	struct fabric_call *call = context;
	int error_fd, fd;

	if (error != 0) {
		call->error = error;
		return;
	}
	if (value == NULL) {
		call->error = EPROTO;
		call->malformed = true;
	} else if (value->tag ==
	    bsd_network_v1_NetworkFabric_OpenPortData_Result_err_tag) {
		if (value->value.err == 0 || value->value.err > ELAST) {
			call->error = EPROTO;
			call->malformed = true;
		} else
			call->error = (int)value->value.err;
	} else if (value->tag ==
	    bsd_network_v1_NetworkFabric_OpenPortData_Result_response_tag) {
		fd = fidl_bsd_take_fd(&value->value.response.tap);
		if (fd < 0 || (error_fd = fabric_data_fd_check(fd)) != 0) {
			if (fd >= 0)
				(void)close(fd);
			call->error = EPROTO;
			call->malformed = true;
		} else {
			call->fd = fd;
			call->error = 0;
		}
	} else {
		call->error = EPROTO;
		call->malformed = true;
	}
}

static void
fabric_ensure_network_reply(void *context, int error,
	    struct bsd_network_v1_NetworkFabric_EnsureNetwork_Result *value)
{
	struct fabric_call *call = context;

	if (error != 0) {
		call->error = error;
		return;
	}
	if (value == NULL) {
		call->error = EPROTO;
		call->malformed = true;
	} else if (value->tag ==
	    bsd_network_v1_NetworkFabric_EnsureNetwork_Result_err_tag) {
		if (value->value.err == 0 || value->value.err > ELAST) {
			call->error = EPROTO;
			call->malformed = true;
		} else
			call->error = (int)value->value.err;
	} else if (value->tag ==
	    bsd_network_v1_NetworkFabric_EnsureNetwork_Result_response_tag) {
		call->result.plug_gen = value->value.response.net_gen;
		if (call->result.plug_gen == 0) {
			call->error = EPROTO;
			call->malformed = true;
		} else
			call->error = 0;
	} else {
		call->error = EPROTO;
		call->malformed = true;
	}
}

static void
fabric_delete_network_reply(void *context, int error,
	    struct bsd_network_v1_NetworkFabric_DeleteNetwork_Result *value)
{
	struct fabric_call *call = context;

	if (error != 0) {
		call->error = error;
		return;
	}
	if (value == NULL) {
		call->error = EPROTO;
		call->malformed = true;
	} else if (value->tag ==
	    bsd_network_v1_NetworkFabric_DeleteNetwork_Result_err_tag) {
		if (value->value.err == 0 || value->value.err > ELAST) {
			call->error = EPROTO;
			call->malformed = true;
		} else
			call->error = (int)value->value.err;
	} else if (value->tag ==
	    bsd_network_v1_NetworkFabric_DeleteNetwork_Result_response_tag)
		call->error = 0;
	else {
		call->error = EPROTO;
		call->malformed = true;
	}
}

static void
fabric_unbind_port_reply(void *context, int error,
	    struct bsd_network_v1_NetworkFabric_UnbindPort_Result *value)
{
	struct fabric_call *call = context;

	if (error != 0) {
		call->error = error;
		return;
	}
	if (value == NULL) {
		call->error = EPROTO;
		call->malformed = true;
	} else if (value->tag ==
	    bsd_network_v1_NetworkFabric_UnbindPort_Result_err_tag) {
		if (value->value.err == 0 || value->value.err > ELAST) {
			call->error = EPROTO;
			call->malformed = true;
		} else
			call->error = (int)value->value.err;
	} else if (value->tag ==
	    bsd_network_v1_NetworkFabric_UnbindPort_Result_response_tag)
		call->error = 0;
	else {
		call->error = EPROTO;
		call->malformed = true;
	}
}

static void
fabric_update_group_reply(void *context, int error,
	    struct bsd_network_v1_NetworkFabric_UpdateRemoteGroup_Result *value)
{
	struct fabric_call *call = context;

	if (error != 0) {
		call->error = error;
		return;
	}
	if (value == NULL) {
		call->error = EPROTO;
		call->malformed = true;
	} else if (value->tag ==
	    bsd_network_v1_NetworkFabric_UpdateRemoteGroup_Result_err_tag) {
		if (value->value.err == 0 || value->value.err > ELAST) {
			call->error = EPROTO;
			call->malformed = true;
		} else
			call->error = (int)value->value.err;
	} else if (value->tag ==
	    bsd_network_v1_NetworkFabric_UpdateRemoteGroup_Result_response_tag)
		call->error = 0;
	else {
		call->error = EPROTO;
		call->malformed = true;
	}
}

static void
fabric_bind_port_reply(void *context, int error,
	    struct bsd_network_v1_NetworkFabric_BindPort_Result *value)
{
	struct fabric_call *call = context;

	if (error != 0) {
		call->error = error;
		return;
	}
	if (value == NULL) {
		call->error = EPROTO;
		call->malformed = true;
	} else if (value->tag ==
	    bsd_network_v1_NetworkFabric_BindPort_Result_err_tag) {
		if (value->value.err == 0 || value->value.err > ELAST) {
			call->error = EPROTO;
			call->malformed = true;
		} else
			call->error = (int)value->value.err;
	} else if (value->tag ==
	    bsd_network_v1_NetworkFabric_BindPort_Result_response_tag) {
		call->result.plug_gen = value->value.response.port_gen;
		if (call->result.plug_gen == 0) {
			call->error = EPROTO;
			call->malformed = true;
		} else
			call->error = 0;
	} else {
		call->error = EPROTO;
		call->malformed = true;
	}
}

static void
fabric_update_policy_reply(void *context, int error,
	    struct bsd_network_v1_NetworkFabric_UpdatePortPolicy_Result *value)
{
	struct fabric_call *call = context;

	if (error != 0) {
		call->error = error;
		return;
	}
	if (value == NULL) {
		call->error = EPROTO;
		call->malformed = true;
	} else if (value->tag ==
	    bsd_network_v1_NetworkFabric_UpdatePortPolicy_Result_err_tag) {
		if (value->value.err == 0 || value->value.err > ELAST) {
			call->error = EPROTO;
			call->malformed = true;
		} else
			call->error = (int)value->value.err;
	} else if (value->tag ==
	    bsd_network_v1_NetworkFabric_UpdatePortPolicy_Result_response_tag) {
		call->result.plug_gen = value->value.response.port_gen;
		if (call->result.plug_gen == 0) {
			call->error = EPROTO;
			call->malformed = true;
		} else
			call->error = 0;
	} else {
		call->error = EPROTO;
		call->malformed = true;
	}
}

int
networkcmp_fabric_client_open(struct networkcmp_fabric_client **clientp)
{
	struct networkcmp_fabric_client *client;
	struct issue_context context;
	struct fabric_call call;
	int error, fd, timeout;

	if (clientp == NULL)
		return (errno = EINVAL, -1);
	*clientp = NULL;
	client = calloc(1, sizeof(*client));
	if (client == NULL)
		return (-1);
	error = pthread_mutex_init(&client->lock, NULL);
	if (error != 0) {
		free(client);
		return (errno = error, -1);
	}
	if (service_open(NETWORKCMP_FABRIC_INTERFACE, &fd) == -1)
		goto fail;
	if (service_harden_fd(fd, 0) == -1) {
		error = errno;
		(void)close(fd);
		errno = error;
		goto fail;
	}
	error = fidl_bsd_connection_create(fd, FIDL_BSD_CLIENT,
	    &client->connection);
	if (error != 0) {
		(void)close(fd);
		errno = error;
		goto fail;
	}
	client->owner = getpid();
	timeout = fabric_call_timeout();
	if (timeout < 0)
		goto fail;
	memset(&context, 0, sizeof(context));
	memset(&call, 0, sizeof(call));
	context.client = client;
	context.call = &call;
	call.client = client;
	error = fidl_bsd_connection_call(client->connection, timeout,
	    fabric_info_issue, &context);
	if (error != 0) {
		errno = error;
		goto fail;
	}
	if (call.error != 0)
		errno = call.error;
	if (call.error != 0)
		goto fail;
	*clientp = client;
	return (0);

fail:
	if (client->connection != NULL)
		fidl_bsd_connection_destroy(client->connection);
	(void)pthread_mutex_destroy(&client->lock);
	free(client);
	return (-1);
}

const struct networkcmp_fabric_info *
networkcmp_fabric_client_info(const struct networkcmp_fabric_client *client)
{
	if (client == NULL || client->owner != getpid()) {
		errno = EINVAL;
		return (NULL);
	}
	return (&client->info);
}

void
networkcmp_fabric_client_close(struct networkcmp_fabric_client *client)
{
	if (client == NULL)
		return;
	if (client->owner == getpid()) {
		fidl_bsd_connection_destroy(client->connection);
		(void)pthread_mutex_destroy(&client->lock);
		free(client);
	}
}

void
networkcmp_fabric_snapshot_free(struct networkcmp_fabric_snapshot *snapshot)
{
	if (snapshot == NULL)
		return;
	free(snapshot->networks);
	free(snapshot->ports);
	free(snapshot);
}

static bool
snapshot_uuid(char dst[37], const char *src, size_t size, bool optional)
{
	if (optional && size == 0) {
		dst[0] = '\0';
		return (true);
	}
	if (size != 36 || src == NULL || memchr(src, '\0', size) != NULL)
		return (false);
	memcpy(dst, src, size);
	dst[size] = '\0';
	return (uuid_valid(dst));
}

static void
fabric_snapshot_reply(void *context, int error,
    struct bsd_network_v1_NetworkFabric_Snapshot_Result *value)
{
	struct fabric_call *call = context;
	struct fabric_snapshot_call *state = call->snapshot;
	struct networkcmp_fabric_snapshot *capture = state->result;
	const struct bsd_network_v1_FabricSnapshotReply *reply;
	uint64_t total, count, network_count;
	size_t i, index;

	if (error != 0) {
		call->error = error;
		return;
	}
	if (value == NULL)
		goto malformed;
	if (value->tag == bsd_network_v1_NetworkFabric_Snapshot_Result_err_tag) {
		if (value->value.err == 0 || value->value.err > ELAST)
			goto malformed;
		call->error = (int)value->value.err;
		return;
	}
	if (value->tag != bsd_network_v1_NetworkFabric_Snapshot_Result_response_tag)
		goto malformed;
	reply = &value->value.response;
	total = (uint64_t)reply->total_networks + reply->total_ports;
	if (reply->networks_size > NETWORKCMP_FABRIC_SNAPSHOT_PAGE_MAX ||
	    reply->ports_size > NETWORKCMP_FABRIC_SNAPSHOT_PAGE_MAX)
		goto malformed;
	count = reply->networks_size + reply->ports_size;
	if (reply->snapshot_id == 0 || reply->high_watermark == 0 ||
	    total > UINT32_MAX || state->offset > total ||
	    count > NETWORKCMP_FABRIC_SNAPSHOT_PAGE_MAX ||
	    (uint64_t)state->offset + count != reply->next_offset ||
	    reply->next_offset > total ||
	    reply->done != (reply->next_offset == total) ||
	    (!reply->done && count == 0))
		goto malformed;
	network_count = state->offset < reply->total_networks ?
	    MIN(count, reply->total_networks - state->offset) : 0;
	if (reply->networks_size != network_count ||
	    (reply->networks_size != 0 && reply->networks == NULL) ||
	    (reply->ports_size != 0 && reply->ports == NULL))
		goto malformed;
	if (capture != NULL) {
		if (reply->snapshot_id != capture->snapshot_id ||
		    reply->high_watermark != capture->high_watermark ||
		    reply->total_networks != capture->nnetworks ||
		    reply->total_ports != capture->nports)
			goto malformed;
	} else {
		if (reply->total_networks > state->max_networks ||
		    reply->total_ports > state->max_ports) {
			call->error = E2BIG;
			return;
		}
		if ((uint64_t)reply->total_networks > SIZE_MAX /
		    sizeof(*capture->networks) ||
		    (uint64_t)reply->total_ports > SIZE_MAX / sizeof(*capture->ports)) {
			call->error = EOVERFLOW;
			return;
		}
		capture = calloc(1, sizeof(*capture));
		if (capture == NULL) {
			call->error = ENOMEM;
			return;
		}
		state->result = capture;
		capture->snapshot_id = reply->snapshot_id;
		capture->high_watermark = reply->high_watermark;
		capture->nnetworks = reply->total_networks;
		capture->nports = reply->total_ports;
		if (capture->nnetworks != 0)
			capture->networks = calloc(capture->nnetworks, sizeof(*capture->networks));
		if (capture->nports != 0)
			capture->ports = calloc(capture->nports, sizeof(*capture->ports));
		if ((capture->nnetworks != 0 && capture->networks == NULL) ||
		    (capture->nports != 0 && capture->ports == NULL)) {
			call->error = ENOMEM;
			return;
		}
	}
	for (i = 0; i < reply->networks_size; i++) {
		const struct bsd_network_v1_FabricSnapshotNetwork *src = &reply->networks[i];
		struct networkcmp_fabric_snapshot_network *dst;

		index = state->offset + i;
		dst = &capture->networks[index];
		if (!snapshot_uuid(dst->net_id, src->net_id, src->net_id_size, false) ||
		    (index != 0 && strcasecmp(capture->networks[index - 1].net_id, dst->net_id) >= 0) ||
		    src->net_gen == 0 || src->error > ELAST ||
		    src->type < NETWORKCMP_FABRIC_NETWORK_FLAT ||
		    src->type > NETWORKCMP_FABRIC_NETWORK_LOCAL ||
		    src->isolation < NETWORKCMP_FABRIC_ISOLATION_VNET ||
		    src->isolation > NETWORKCMP_FABRIC_ISOLATION_RDOMAIN ||
		    src->physnet_size >= sizeof(dst->physnet) ||
		    (src->physnet_size != 0 && (src->physnet == NULL ||
		    memchr(src->physnet, '\0', src->physnet_size) != NULL)))
			goto malformed;
		if (src->physnet_size != 0)
			memcpy(dst->physnet, src->physnet, src->physnet_size);
		dst->type = (enum networkcmp_fabric_network_type)src->type;
		dst->isolation = (enum networkcmp_fabric_isolation)src->isolation;
		dst->net_gen = src->net_gen;
		dst->segmentation_id = src->segmentation_id;
		dst->mtu = src->mtu;
		dst->error = (int)src->error;
		if ((src->type == NETWORKCMP_FABRIC_NETWORK_LOCAL && src->physnet_size != 0) ||
		    (src->type != NETWORKCMP_FABRIC_NETWORK_LOCAL && src->physnet_size == 0) ||
		    (src->type != NETWORKCMP_FABRIC_NETWORK_VLAN && src->segmentation_id != 0) ||
		    (src->type == NETWORKCMP_FABRIC_NETWORK_VLAN &&
		    (src->segmentation_id == 0 || src->segmentation_id > 4094)))
			goto malformed;
	}
	for (i = 0; i < reply->ports_size; i++) {
		const struct bsd_network_v1_FabricSnapshotPort *src = &reply->ports[i];
		struct networkcmp_fabric_snapshot_port *dst;

		index = state->offset + reply->networks_size + i - capture->nnetworks;
		dst = &capture->ports[index];
		if (!snapshot_uuid(dst->port_id, src->port_id, src->port_id_size, false) ||
		    !snapshot_uuid(dst->net_id, src->net_id, src->net_id_size, true) ||
		    !snapshot_uuid(dst->instance_uuid, src->instance_uuid, src->instance_uuid_size, true) ||
		    (index != 0 && strcasecmp(capture->ports[index - 1].port_id, dst->port_id) >= 0) ||
		    src->state > NETWORKCMP_FABRIC_SNAPSHOT_FAILED || src->error > ELAST ||
		    ((src->state == NETWORKCMP_FABRIC_SNAPSHOT_FAILED) != (src->error != 0)))
			goto malformed;
		if ((src->state == NETWORKCMP_FABRIC_SNAPSHOT_EXPECTED &&
		    (src->plug_gen != 0 || src->binding_gen == 0 || dst->net_id[0] == '\0' ||
		    dst->instance_uuid[0] != '\0')) ||
		    ((src->state == NETWORKCMP_FABRIC_SNAPSHOT_BOUND ||
		    src->state == NETWORKCMP_FABRIC_SNAPSHOT_QUARANTINED) &&
		    (src->plug_gen == 0 || dst->instance_uuid[0] == '\0')) ||
		    (src->state == NETWORKCMP_FABRIC_SNAPSHOT_BOUND &&
		    (src->binding_gen == 0 || src->port_gen == 0 || dst->net_id[0] == '\0')))
			goto malformed;
		dst->state = (enum networkcmp_fabric_snapshot_port_state)src->state;
		dst->plug_gen = src->plug_gen;
		dst->binding_gen = src->binding_gen;
		dst->port_gen = src->port_gen;
		dst->error = (int)src->error;
	}
	state->offset = reply->next_offset;
	state->done = reply->done;
	call->error = 0;
	return;
malformed:
	call->error = EPROTO;
	call->malformed = true;
}

static int
fabric_issue(void *arg)
{
	struct issue_context *context = arg;

	switch (context->method) {
	case 12:
		return (bsd_network_v1_NetworkFabric_Snapshot(
		    context->client->connection, &context->request.snapshot,
		    fabric_snapshot_reply, context->call, &context->txid));
	case 5:
		return (bsd_network_v1_NetworkFabric_EnsureNetwork(
		    context->client->connection, &context->request.ensure,
		    fabric_ensure_network_reply, context->call, &context->txid));
	case 6:
		return (bsd_network_v1_NetworkFabric_DeleteNetwork(
		    context->client->connection, &context->request.delete_network,
		    fabric_delete_network_reply, context->call, &context->txid));
	case 7:
		return (bsd_network_v1_NetworkFabric_UnbindPort(
		    context->client->connection, &context->request.unbind,
		    fabric_unbind_port_reply, context->call, &context->txid));
	case 8:
		return (bsd_network_v1_NetworkFabric_UpdateRemoteGroup(
		    context->client->connection, &context->request.update_group,
		    fabric_update_group_reply, context->call, &context->txid));
	case 9:
		return (bsd_network_v1_NetworkFabric_BindPort(
		    context->client->connection, &context->request.bind,
		    fabric_bind_port_reply, context->call, &context->txid));
	case 10:
		return (bsd_network_v1_NetworkFabric_UpdatePortPolicy(
		    context->client->connection, &context->request.update_policy,
		    fabric_update_policy_reply, context->call, &context->txid));
	case 11:
		return (bsd_network_v1_NetworkFabric_Watch(
		    context->client->connection, &context->request.watch,
		    fabric_watch_reply, context->call, &context->txid));
	case 1:
		return (bsd_network_v1_NetworkFabric_PlugPort(
		    context->client->connection, &context->request.plug,
		    fabric_plug_reply, context->call, &context->txid));
	case 2:
		return (bsd_network_v1_NetworkFabric_UnplugPort(
		    context->client->connection, &context->request.unplug,
		    fabric_unplug_reply, context->call, &context->txid));
	case 3:
		return (bsd_network_v1_NetworkFabric_OpenPortData(
		    context->client->connection, &context->request.open_data,
		    fabric_open_data_reply, context->call, &context->txid));
	case 4:
		return (bsd_network_v1_NetworkFabric_GetPort(
		    context->client->connection, &context->request.get_port,
		    fabric_get_port_reply, context->call, &context->txid));
	default:
		return (EINVAL);
	}
}

static bool
uuid_valid(const char *uuid)
{
	static const uint8_t hyphens[] = { 8, 13, 18, 23 };
	size_t i, h;

	if (uuid == NULL || strnlen(uuid, 37) != 36)
		return (false);
	for (i = 0, h = 0; i < 36; i++) {
		if (h < nitems(hyphens) && i == hyphens[h]) {
			if (uuid[i] != '-')
				return (false);
			h++;
		} else if (!((uuid[i] >= '0' && uuid[i] <= '9') ||
		    (uuid[i] >= 'a' && uuid[i] <= 'f') ||
		    (uuid[i] >= 'A' && uuid[i] <= 'F')))
			return (false);
	}
	return (true);
}

static bool
mac_valid(const char *mac)
{
	size_t i;

	if (mac == NULL || strnlen(mac, 18) != 17)
		return (false);
	for (i = 0; i < 17; i++) {
		if (i % 3 == 2) {
			if (mac[i] != ':')
				return (false);
		} else if (!((mac[i] >= '0' && mac[i] <= '9') ||
		    (mac[i] >= 'a' && mac[i] <= 'f') ||
		    (mac[i] >= 'A' && mac[i] <= 'F')))
			return (false);
	}
	return (true);
}

static bool
mac_unicast(const char *mac)
{
	char octet[3];
	unsigned long value;

	if (!mac_valid(mac))
		return (false);
	octet[0] = mac[0];
	octet[1] = mac[1];
	octet[2] = '\0';
	value = strtoul(octet, NULL, 16);
	return (value != 0 && (value & 1) == 0);
}

static int
fabric_ip_valid(const struct networkcmp_fabric_ip_address *address)
{
	size_t i;

	if (address->family == 1) {
		if (address->prefix > 32)
			return (EINVAL);
		for (i = 4; i < sizeof(address->address); i++)
			if (address->address[i] != 0)
				return (EINVAL);
		return (0);
	}
	if (address->family == 2 && address->prefix <= 128)
		return (0);
	return (EINVAL);
}

static bool
fabric_prefix_valid(const char *prefix, uint8_t ethertype)
{
	char address[INET6_ADDRSTRLEN], *end;
	const char *slash, *digitp;
	unsigned long bits, maxbits;
	uint8_t parsed[16];
	size_t address_len;
	int family;

	slash = strchr(prefix, '/');
	if (slash == NULL || slash == prefix || strchr(slash + 1, '/') != NULL)
		return (false);
	address_len = (size_t)(slash - prefix);
	if (address_len >= sizeof(address))
		return (false);
	if (slash[1] == '\0')
		return (false);
	for (digitp = slash + 1; *digitp != '\0'; digitp++)
		if (*digitp < '0' || *digitp > '9')
			return (false);
	memcpy(address, prefix, address_len);
	address[address_len] = '\0';
	errno = 0;
	bits = strtoul(slash + 1, &end, 10);
	if (errno != 0 || *end != '\0')
		return (false);
	if (ethertype == NETWORKCMP_FABRIC_IPV4) {
		family = AF_INET;
		maxbits = 32;
	} else if (ethertype == NETWORKCMP_FABRIC_IPV6) {
		family = AF_INET6;
		maxbits = 128;
	} else
		return (false);
	return (bits <= maxbits && inet_pton(family, address, parsed) == 1);
}

struct fabric_policy_storage {
	struct bsd_network_v1_FabricPortPolicy wire;
	struct bsd_network_v1_FabricIPAddress *fixed;
	struct bsd_network_v1_FabricAllowedPair *pairs;
	struct bsd_network_v1_FabricSecurityRule *rules;
};

static void
fabric_policy_free(struct fabric_policy_storage *storage)
{
	free(storage->fixed);
	free(storage->pairs);
	free(storage->rules);
}

static int
fabric_policy_prepare(const struct networkcmp_fabric_port_policy *policy,
	    struct fabric_policy_storage *storage)
{
	size_t i;

	memset(storage, 0, sizeof(*storage));
	if (policy == NULL || !mac_unicast(policy->mac) ||
	    (policy->role != NETWORKCMP_FABRIC_PORT_ACTIVE &&
	    policy->role != NETWORKCMP_FABRIC_PORT_STANDBY) ||
	    policy->nfixed_ips > NETWORKCMP_FABRIC_FIXED_IPS_MAX ||
	    policy->nallowed_pairs > NETWORKCMP_FABRIC_ALLOWED_PAIRS_MAX ||
	    policy->nsecurity_rules > NETWORKCMP_FABRIC_SECURITY_RULES_MAX ||
	    (policy->nfixed_ips != 0 && policy->fixed_ips == NULL) ||
	    (policy->nallowed_pairs != 0 && policy->allowed_pairs == NULL) ||
	    (policy->nsecurity_rules != 0 && policy->security_rules == NULL))
		return (EINVAL);
	storage->fixed = calloc(policy->nfixed_ips, sizeof(*storage->fixed));
	storage->pairs = calloc(policy->nallowed_pairs, sizeof(*storage->pairs));
	storage->rules = calloc(policy->nsecurity_rules, sizeof(*storage->rules));
	if ((policy->nfixed_ips != 0 && storage->fixed == NULL) ||
	    (policy->nallowed_pairs != 0 && storage->pairs == NULL) ||
	    (policy->nsecurity_rules != 0 && storage->rules == NULL)) {
		fabric_policy_free(storage);
		return (ENOMEM);
	}
	storage->wire.mac = policy->mac;
	storage->wire.mac_size = strlen(policy->mac);
	storage->wire.fixed_ips = storage->fixed;
	storage->wire.fixed_ips_size = policy->nfixed_ips;
	for (i = 0; i < policy->nfixed_ips; i++) {
		if (fabric_ip_valid(&policy->fixed_ips[i]) != 0)
			goto invalid;
		storage->fixed[i].family = policy->fixed_ips[i].family;
		storage->fixed[i].prefix = policy->fixed_ips[i].prefix;
		memcpy(storage->fixed[i].address, policy->fixed_ips[i].address,
		    sizeof(storage->fixed[i].address));
	}
	storage->wire.allowed_pairs = storage->pairs;
	storage->wire.allowed_pairs_size = policy->nallowed_pairs;
	for (i = 0; i < policy->nallowed_pairs; i++) {
		const struct networkcmp_fabric_allowed_pair *pair =
		    &policy->allowed_pairs[i];

		if (fabric_ip_valid(&pair->address) != 0 ||
		    !mac_unicast(pair->mac))
			goto invalid;
		storage->pairs[i].address.family = pair->address.family;
		storage->pairs[i].address.prefix = pair->address.prefix;
		memcpy(storage->pairs[i].address.address, pair->address.address,
		    sizeof(storage->pairs[i].address.address));
		storage->pairs[i].mac = pair->mac;
		storage->pairs[i].mac_size = strlen(pair->mac);
	}
	storage->wire.security_rules = storage->rules;
	storage->wire.security_rules_size = policy->nsecurity_rules;
	for (i = 0; i < policy->nsecurity_rules; i++) {
		const struct networkcmp_fabric_security_rule *rule =
		    &policy->security_rules[i];
		struct bsd_network_v1_FabricSecurityRule *dst = &storage->rules[i];
		size_t prefix_len, group_len;

		if ((rule->direction != NETWORKCMP_FABRIC_INGRESS &&
		    rule->direction != NETWORKCMP_FABRIC_EGRESS) ||
		    (rule->ethertype != NETWORKCMP_FABRIC_IPV4 &&
		    rule->ethertype != NETWORKCMP_FABRIC_IPV6) ||
		    ((rule->port_min == 0) != (rule->port_max == 0)) ||
		    (rule->port_min != 0 && (rule->port_min > rule->port_max ||
		    (rule->protocol != 6 && rule->protocol != 17))))
			goto invalid;
		prefix_len = strnlen(rule->remote_prefix,
		    sizeof(rule->remote_prefix));
		group_len = strnlen(rule->remote_group_id,
		    sizeof(rule->remote_group_id));
		if ((prefix_len == 0) == (group_len == 0) ||
		    prefix_len >= sizeof(rule->remote_prefix) ||
		    group_len >= sizeof(rule->remote_group_id) ||
		    (group_len != 0 && !uuid_valid(rule->remote_group_id)))
			goto invalid;
		if (prefix_len != 0 &&
		    !fabric_prefix_valid(rule->remote_prefix, rule->ethertype))
			goto invalid;
		dst->direction = rule->direction;
		dst->ethertype = rule->ethertype;
		dst->protocol = rule->protocol;
		dst->port_min = rule->port_min;
		dst->port_max = rule->port_max;
		dst->remote_prefix = rule->remote_prefix;
		dst->remote_prefix_size = prefix_len;
		dst->remote_group_id = rule->remote_group_id;
		dst->remote_group_id_size = group_len;
	}
	storage->wire.port_security = policy->port_security;
	storage->wire.role = (uint8_t)policy->role;
	storage->wire.admin_up = policy->admin_up;
	return (0);
invalid:
	fabric_policy_free(storage);
	return (EINVAL);
}

static int
fabric_finish_locked(struct networkcmp_fabric_client *client,
	    struct issue_context *context, struct fabric_call *call,
	    uint8_t method)
{
	int error, timeout;

	context->client = client;
	context->call = call;
	context->method = method;
	timeout = fabric_call_timeout();
	if (timeout < 0) {
		error = errno;
		goto out;
	}
	error = fidl_bsd_connection_call(client->connection, timeout,
	    fabric_issue, context);
	if (error == 0)
		error = call->error;
	if (call->malformed)
		fidl_bsd_connection_close(client->connection, EPROTO);
out:
	if (call->fd >= 0 && error != 0) {
		(void)close(call->fd);
		call->fd = -1;
	}
	if (error != 0)
		return (errno = error, -1);
	return (0);
}

static int
fabric_finish(struct networkcmp_fabric_client *client,
    struct issue_context *context, struct fabric_call *call, uint8_t method)
{
	int error, result;

	if (client == NULL || client->owner != getpid() || client->connection == NULL)
		return (errno = EINVAL, -1);
	error = pthread_mutex_lock(&client->lock);
	if (error != 0)
		return (errno = error, -1);
	result = fabric_finish_locked(client, context, call, method);
	error = errno;
	(void)pthread_mutex_unlock(&client->lock);
	errno = error;
	return (result);
}

int
networkcmp_fabric_snapshot(struct networkcmp_fabric_client *client,
    size_t max_networks, size_t max_ports, struct networkcmp_fabric_snapshot **out)
{
	struct fabric_snapshot_call snapshot = {
		.max_networks = max_networks, .max_ports = max_ports
	};
	int error;

	if (client == NULL || client->owner != getpid() ||
	    client->connection == NULL || out == NULL ||
	    max_networks > UINT32_MAX || max_ports > UINT32_MAX ||
	    max_networks > UINT32_MAX - max_ports)
		return (errno = EINVAL, -1);
	error = pthread_mutex_lock(&client->lock);
	if (error != 0)
		return (errno = error, -1);
	do {
		struct issue_context context = {0};
		struct fabric_call call = { .fd = -1, .snapshot = &snapshot };

		context.request.snapshot.snapshot_id = snapshot.result == NULL ?
		    0 : snapshot.result->snapshot_id;
		context.request.snapshot.offset = snapshot.offset;
		if (fabric_finish_locked(client, &context, &call, 12) == -1) {
			error = errno;
			networkcmp_fabric_snapshot_free(snapshot.result);
			(void)pthread_mutex_unlock(&client->lock);
			return (errno = error, -1);
		}
	} while (!snapshot.done);
	(void)pthread_mutex_unlock(&client->lock);
	*out = snapshot.result;
	return (0);
}

int
networkcmp_fabric_plug_port(struct networkcmp_fabric_client *client,
	    uint64_t request_id, const char *port_id, const char *instance_uuid,
	    const char *mac, uint8_t migration, uint64_t *plug_gen,
	    char devname[16])
{
	struct issue_context context = { 0 };
	struct fabric_call call = { .fd = -1 };
	size_t port_len, instance_len, mac_len;

	if (request_id == 0 || !uuid_valid(port_id) ||
	    !uuid_valid(instance_uuid) || !mac_valid(mac) || plug_gen == NULL ||
	    devname == NULL || (migration != NETWORKCMP_FABRIC_MIGRATION_NONE &&
	    migration != NETWORKCMP_FABRIC_MIGRATION_DEST))
		return (errno = EINVAL, -1);
	port_len = strlen(port_id);
	instance_len = strlen(instance_uuid);
	mac_len = strlen(mac);
	context.request.plug.request_id = request_id;
	context.request.plug.port_id = port_id;
	context.request.plug.port_id_size = port_len;
	context.request.plug.instance_uuid = instance_uuid;
	context.request.plug.instance_uuid_size = instance_len;
	context.request.plug.mac = mac;
	context.request.plug.mac_size = mac_len;
	context.request.plug.migration = migration;
	if (fabric_finish(client, &context, &call, 1) == -1)
		return (-1);
	*plug_gen = call.result.plug_gen;
	strlcpy(devname, call.result.devname, 16);
	return (0);
}

int
networkcmp_fabric_unplug_port(struct networkcmp_fabric_client *client,
	    uint64_t request_id, const char *port_id, uint64_t plug_gen)
{
	struct issue_context context = { 0 };
	struct fabric_call call = { .fd = -1 };

	if (request_id == 0 || !uuid_valid(port_id) || plug_gen == 0)
		return (errno = EINVAL, -1);
	context.request.unplug.request_id = request_id;
	context.request.unplug.port_id = port_id;
	context.request.unplug.port_id_size = strlen(port_id);
	context.request.unplug.plug_gen = plug_gen;
	return (fabric_finish(client, &context, &call, 2));
}

int
networkcmp_fabric_get_port(struct networkcmp_fabric_client *client,
	    uint64_t request_id, const char *port_id,
	    struct networkcmp_fabric_port *port)
{
	struct issue_context context = { 0 };
	struct fabric_call call = { .fd = -1 };

	if (request_id == 0 || !uuid_valid(port_id) || port == NULL)
		return (errno = EINVAL, -1);
	context.request.get_port.request_id = request_id;
	context.request.get_port.port_id = port_id;
	context.request.get_port.port_id_size = strlen(port_id);
	if (fabric_finish(client, &context, &call, 4) == -1)
		return (-1);
	*port = call.port;
	return (0);
}

int
networkcmp_fabric_watch(struct networkcmp_fabric_client *client,
	    uint64_t after_sequence, uint32_t timeout_ms, size_t max_events,
	    struct networkcmp_fabric_event *events, size_t *nevents,
	    uint64_t *high_watermark)
{
	struct issue_context context = { 0 };
	struct fabric_call call = { .fd = -1 };

	if (max_events == 0 || max_events > NETWORKCMP_FABRIC_EVENTS_MAX ||
	    events == NULL || nevents == NULL || high_watermark == NULL)
		return (errno = EINVAL, -1);
	context.request.watch.after_sequence = after_sequence;
	context.request.watch.timeout_ms = timeout_ms;
	context.request.watch.max_events = (uint16_t)max_events;
	call.watch.after_sequence = after_sequence;
	call.watch.max_events = max_events;
	if (fabric_finish(client, &context, &call, 11) == -1)
		return (-1);
	if (call.watch.nevents > max_events ||
	    call.watch.high_watermark < after_sequence ||
	    (call.watch.nevents != 0 &&
	    call.watch.events[0].sequence <= after_sequence))
		return (errno = EPROTO, -1);
	memcpy(events, call.watch.events,
	    call.watch.nevents * sizeof(call.watch.events[0]));
	*nevents = call.watch.nevents;
	*high_watermark = call.watch.high_watermark;
	return (0);
}

int
networkcmp_fabric_open_port_data(struct networkcmp_fabric_client *client,
	    uint64_t request_id, const char *instance_uuid, const char *port_id,
	    uint64_t plug_gen, int *out_fd)
{
	struct issue_context context = { 0 };
	struct fabric_call call = { .fd = -1 };

	if (request_id == 0 || !uuid_valid(instance_uuid) ||
	    !uuid_valid(port_id) || plug_gen == 0 || out_fd == NULL)
		return (errno = EINVAL, -1);
	*out_fd = -1;
	context.request.open_data.request_id = request_id;
	context.request.open_data.instance_uuid = instance_uuid;
	context.request.open_data.instance_uuid_size = strlen(instance_uuid);
	context.request.open_data.port_id = port_id;
	context.request.open_data.port_id_size = strlen(port_id);
	context.request.open_data.plug_gen = plug_gen;
	if (fabric_finish(client, &context, &call, 3) == -1)
		return (-1);
	*out_fd = call.fd;
	return (0);
}

int
networkcmp_fabric_ensure_network(struct networkcmp_fabric_client *client,
	    uint64_t request_id, const char *net_id,
	    enum networkcmp_fabric_network_type type, const char *physnet,
	    uint16_t segmentation_id, uint16_t mtu,
	    enum networkcmp_fabric_isolation isolation, uint64_t *net_gen)
{
	struct issue_context context = { 0 };
	struct fabric_call call = { .fd = -1 };
	size_t physnet_len;

	if (request_id == 0 || !uuid_valid(net_id) || net_gen == NULL ||
	    (type != NETWORKCMP_FABRIC_NETWORK_FLAT &&
	    type != NETWORKCMP_FABRIC_NETWORK_VLAN &&
	    type != NETWORKCMP_FABRIC_NETWORK_LOCAL) ||
	    (isolation != NETWORKCMP_FABRIC_ISOLATION_VNET &&
	    isolation != NETWORKCMP_FABRIC_ISOLATION_RDOMAIN))
		return (errno = EINVAL, -1);
	if (type == NETWORKCMP_FABRIC_NETWORK_LOCAL) {
		if ((physnet != NULL && physnet[0] != '\0') || segmentation_id != 0)
			return (errno = EINVAL, -1);
		physnet = "";
	} else {
		if (physnet == NULL || (physnet_len = strnlen(physnet, 32)) == 0 ||
		    physnet_len >= 32 ||
		    (type == NETWORKCMP_FABRIC_NETWORK_FLAT && segmentation_id != 0) ||
		    (type == NETWORKCMP_FABRIC_NETWORK_VLAN &&
		    (segmentation_id == 0 || segmentation_id > 4094)))
			return (errno = EINVAL, -1);
	}
	context.request.ensure.request_id = request_id;
	context.request.ensure.net_id = net_id;
	context.request.ensure.net_id_size = 36;
	context.request.ensure.type = (uint8_t)type;
	context.request.ensure.physnet = physnet;
	context.request.ensure.physnet_size = strlen(physnet);
	context.request.ensure.segmentation_id = segmentation_id;
	context.request.ensure.mtu = mtu;
	context.request.ensure.isolation = (uint8_t)isolation;
	if (fabric_finish(client, &context, &call, 5) == -1)
		return (-1);
	*net_gen = call.result.plug_gen;
	return (0);
}

int
networkcmp_fabric_delete_network(struct networkcmp_fabric_client *client,
	    uint64_t request_id, const char *net_id, uint64_t net_gen)
{
	struct issue_context context = { 0 };
	struct fabric_call call = { .fd = -1 };

	if (request_id == 0 || !uuid_valid(net_id) || net_gen == 0)
		return (errno = EINVAL, -1);
	context.request.delete_network.request_id = request_id;
	context.request.delete_network.net_id = net_id;
	context.request.delete_network.net_id_size = 36;
	context.request.delete_network.net_gen = net_gen;
	return (fabric_finish(client, &context, &call, 6));
}

int
networkcmp_fabric_unbind_port(struct networkcmp_fabric_client *client,
	    uint64_t request_id, const char *port_id, uint64_t port_gen)
{
	struct issue_context context = { 0 };
	struct fabric_call call = { .fd = -1 };

	if (request_id == 0 || !uuid_valid(port_id) || port_gen == 0)
		return (errno = EINVAL, -1);
	context.request.unbind.request_id = request_id;
	context.request.unbind.port_id = port_id;
	context.request.unbind.port_id_size = 36;
	context.request.unbind.port_gen = port_gen;
	return (fabric_finish(client, &context, &call, 7));
}

int
networkcmp_fabric_update_remote_group(struct networkcmp_fabric_client *client,
	    uint64_t request_id, const char *group_id,
	    const struct networkcmp_fabric_ip_address *prefixes, size_t nprefixes)
{
	struct bsd_network_v1_FabricIPAddress *wire;
	struct issue_context context = { 0 };
	struct fabric_call call = { .fd = -1 };
	size_t i;
	int error;

	if (request_id == 0 || !uuid_valid(group_id) ||
	    nprefixes > NETWORKCMP_FABRIC_REMOTE_PREFIXES_MAX ||
	    (nprefixes != 0 && prefixes == NULL))
		return (errno = EINVAL, -1);
	wire = calloc(nprefixes, sizeof(*wire));
	if (wire == NULL && nprefixes != 0)
		return (-1);
	for (i = 0; i < nprefixes; i++) {
		const struct networkcmp_fabric_ip_address *prefix = &prefixes[i];
		size_t j, bytes;

		if ((prefix->family != 1 && prefix->family != 2) ||
		    (prefix->family == 1 && prefix->prefix > 32) ||
		    (prefix->family == 2 && prefix->prefix > 128)) {
			error = EINVAL;
			goto out;
		}
		if (prefix->family == 1) {
			for (j = 4; j < sizeof(prefix->address); j++) {
				if (prefix->address[j] != 0) {
					error = EINVAL;
					goto out;
				}
			}
		}
		bytes = sizeof(prefix->address);
		wire[i].family = prefix->family;
		wire[i].prefix = prefix->prefix;
		memcpy(wire[i].address, prefix->address, bytes);
	}
	context.request.update_group.request_id = request_id;
	context.request.update_group.group_id = group_id;
	context.request.update_group.group_id_size = 36;
	context.request.update_group.prefixes = wire;
	context.request.update_group.prefixes_size = nprefixes;
	error = fabric_finish(client, &context, &call, 8) == 0 ? 0 : errno;
out:
	free(wire);
	if (error != 0)
		return (errno = error, -1);
	return (0);
}

int
networkcmp_fabric_bind_port(struct networkcmp_fabric_client *client,
	    uint64_t request_id, const char *port_id, const char *net_id,
	    uint64_t binding_gen, const struct networkcmp_fabric_port_policy *policy,
	    uint64_t *port_gen)
{
	struct fabric_policy_storage storage;
	struct issue_context context = { 0 };
	struct fabric_call call = { .fd = -1 };
	int error;

	if (request_id == 0 || !uuid_valid(port_id) || !uuid_valid(net_id) ||
	    binding_gen == 0 || port_gen == NULL)
		return (errno = EINVAL, -1);
	error = fabric_policy_prepare(policy, &storage);
	if (error != 0)
		return (errno = error, -1);
	context.request.bind.request_id = request_id;
	context.request.bind.port_id = port_id;
	context.request.bind.port_id_size = 36;
	context.request.bind.net_id = net_id;
	context.request.bind.net_id_size = 36;
	context.request.bind.binding_gen = binding_gen;
	context.request.bind.policy = storage.wire;
	error = fabric_finish(client, &context, &call, 9) == 0 ? 0 : errno;
	fabric_policy_free(&storage);
	if (error != 0)
		return (errno = error, -1);
	*port_gen = call.result.plug_gen;
	return (0);
}

int
networkcmp_fabric_update_port_policy(struct networkcmp_fabric_client *client,
	    uint64_t request_id, const char *port_id, uint64_t port_gen,
	    const struct networkcmp_fabric_port_policy *policy,
	    uint64_t *new_port_gen)
{
	struct fabric_policy_storage storage;
	struct issue_context context = { 0 };
	struct fabric_call call = { .fd = -1 };
	int error;

	if (request_id == 0 || !uuid_valid(port_id) || port_gen == 0 ||
	    new_port_gen == NULL)
		return (errno = EINVAL, -1);
	error = fabric_policy_prepare(policy, &storage);
	if (error != 0)
		return (errno = error, -1);
	context.request.update_policy.request_id = request_id;
	context.request.update_policy.port_id = port_id;
	context.request.update_policy.port_id_size = 36;
	context.request.update_policy.port_gen = port_gen;
	context.request.update_policy.policy = storage.wire;
	error = fabric_finish(client, &context, &call, 10) == 0 ? 0 : errno;
	fabric_policy_free(&storage);
	if (error != 0)
		return (errno = error, -1);
	*new_port_gen = call.result.plug_gen;
	return (0);
}
