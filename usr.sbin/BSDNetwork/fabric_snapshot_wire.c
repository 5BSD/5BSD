/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
#include <errno.h>
#include <string.h>
#include "fabric_snapshot_wire.h"

_Static_assert(NETWORKCMP_FABRIC_NETWORK_FLAT ==
    bsd_network_v1_FabricNetworkType_FLAT, "Snapshot enum mapping");
_Static_assert(NETWORKCMP_FABRIC_NETWORK_VLAN ==
    bsd_network_v1_FabricNetworkType_VLAN, "Snapshot enum mapping");
_Static_assert(NETWORKCMP_FABRIC_NETWORK_LOCAL ==
    bsd_network_v1_FabricNetworkType_LOCAL, "Snapshot enum mapping");
_Static_assert(NETWORKCMP_FABRIC_ISOLATION_VNET ==
    bsd_network_v1_FabricIsolation_VNET, "Snapshot enum mapping");
_Static_assert(NETWORKCMP_FABRIC_ISOLATION_RDOMAIN ==
    bsd_network_v1_FabricIsolation_RDOMAIN, "Snapshot enum mapping");
_Static_assert(NETWORKCMP_FABRIC_SNAPSHOT_EXPECTED ==
    bsd_network_v1_FabricSnapshotPortState_EXPECTED, "Snapshot enum mapping");
_Static_assert(NETWORKCMP_FABRIC_SNAPSHOT_QUARANTINED ==
    bsd_network_v1_FabricSnapshotPortState_QUARANTINED, "Snapshot enum mapping");
_Static_assert(NETWORKCMP_FABRIC_SNAPSHOT_BOUND ==
    bsd_network_v1_FabricSnapshotPortState_BOUND, "Snapshot enum mapping");
_Static_assert(NETWORKCMP_FABRIC_SNAPSHOT_FAILED ==
    bsd_network_v1_FabricSnapshotPortState_FAILED, "Snapshot enum mapping");

int
fabric_snapshot_reply(struct fidl_bsd_connection *connection,
    struct fidl_bsd_request *request, const struct fabric_snapshot_page *page,
    int error)
{
	struct bsd_network_v1_NetworkFabric_Snapshot_Result result = { 0 };
	struct bsd_network_v1_FabricSnapshotNetwork networks[FABRIC_SNAPSHOT_PAGE_MAX];
	struct bsd_network_v1_FabricSnapshotPort ports[FABRIC_SNAPSHOT_PAGE_MAX];
	struct bsd_network_v1_FabricSnapshotReply *reply;
	size_t i;

	if (error < 0 || error > ELAST)
		return (EINVAL);
	if (error != 0) {
		result.tag = bsd_network_v1_NetworkFabric_Snapshot_Result_err_tag;
		result.value.err = error;
		return (bsd_network_v1_NetworkFabric_Snapshot_reply(connection,
		    request, &result));
	}
	if (page == NULL || page->nnetworks > FABRIC_SNAPSHOT_PAGE_MAX ||
	    page->nports > FABRIC_SNAPSHOT_PAGE_MAX - page->nnetworks ||
	    (page->nnetworks != 0 && page->networks == NULL) ||
	    (page->nports != 0 && page->ports == NULL))
		return (EINVAL);
	for (i = 0; i < page->nnetworks; i++) {
		const struct networkcmp_fabric_snapshot_network *n =
		    &page->networks[i];
		networks[i] = (struct bsd_network_v1_FabricSnapshotNetwork){
			.net_id = n->net_id, .net_id_size = strlen(n->net_id),
			.net_gen = n->net_gen, .type = n->type,
			.physnet = n->physnet, .physnet_size = strlen(n->physnet),
			.segmentation_id = n->segmentation_id, .mtu = n->mtu,
			.isolation = n->isolation, .error = n->error
		};
	}
	for (i = 0; i < page->nports; i++) {
		const struct networkcmp_fabric_snapshot_port *p = &page->ports[i];
		ports[i] = (struct bsd_network_v1_FabricSnapshotPort){
			.port_id = p->port_id, .port_id_size = strlen(p->port_id),
			.net_id = p->net_id, .net_id_size = strlen(p->net_id),
			.instance_uuid = p->instance_uuid,
			.instance_uuid_size = strlen(p->instance_uuid),
			.state = p->state, .plug_gen = p->plug_gen,
			.binding_gen = p->binding_gen, .port_gen = p->port_gen,
			.error = p->error
		};
	}
	result.tag = bsd_network_v1_NetworkFabric_Snapshot_Result_response_tag;
	reply = &result.value.response;
	*reply = (struct bsd_network_v1_FabricSnapshotReply){
		.snapshot_id = page->snapshot_id,
		.high_watermark = page->high_watermark,
		.total_networks = page->total_networks,
		.total_ports = page->total_ports,
		.next_offset = page->next_offset, .done = page->done,
		.networks = page->nnetworks != 0 ? networks : NULL,
		.networks_size = page->nnetworks,
		.ports = page->nports != 0 ? ports : NULL,
		.ports_size = page->nports
	};
	return (bsd_network_v1_NetworkFabric_Snapshot_reply(connection, request,
	    &result));
}
