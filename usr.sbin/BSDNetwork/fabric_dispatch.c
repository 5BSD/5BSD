/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
#include <errno.h>
#include <stdlib.h>
#include "fabric_dispatch.h"

struct fabric_dispatch {
	struct fabric_admission admission;
	struct bsd_network_v1_NetworkFabric_server operations;
	void *context;
};

static void
dispatch_GetProtocolInfo(void *context, struct fidl_bsd_connection *connection,
    struct fidl_bsd_request *request, struct fidl_bsd_empty *args)
{
	struct fabric_dispatch *dispatch = context;
	int error;

	error = fabric_admission_request(&dispatch->admission, request,
	    FABRIC_METHOD_PROTOCOL_INFO);
	if (error != 0) {
		/* This method has no application-error arm. */
		error = fidl_bsd_connection_shutdown(connection, error);
		if (error != 0)
			fidl_bsd_connection_close(connection, error);
		return;
	}
	dispatch->operations.GetProtocolInfo(dispatch->context, connection, request, args);
}

/* Every generated error-capable method passes through this same gate. */
#define FABRIC_GUARD(name, type, method) \
static void \
dispatch_##name(void *context, struct fidl_bsd_connection *connection, \
    struct fidl_bsd_request *request, struct bsd_network_v1_##type *args) \
{ \
	struct fabric_dispatch *dispatch = context; \
	struct bsd_network_v1_NetworkFabric_##name##_Result result = {0}; \
	int error = fabric_admission_request(&dispatch->admission, request, method); \
	if (error != 0) { \
		result.tag = bsd_network_v1_NetworkFabric_##name##_Result_err_tag; \
		result.value.err = error; \
		error = bsd_network_v1_NetworkFabric_##name##_reply(connection, request, &result); \
		if (error != 0) \
			fidl_bsd_connection_close(connection, error); \
		return; \
	} \
	dispatch->operations.name(dispatch->context, connection, request, args); \
}
FABRIC_GUARD(PlugPort, PlugPortRequest, FABRIC_METHOD_PLUG_PORT)
FABRIC_GUARD(UnplugPort, UnplugPortRequest, FABRIC_METHOD_UNPLUG_PORT)
FABRIC_GUARD(OpenPortData, OpenPortDataRequest, FABRIC_METHOD_OPEN_PORT_DATA)
FABRIC_GUARD(GetPort, GetPortRequest, FABRIC_METHOD_GET_PORT)
FABRIC_GUARD(EnsureNetwork, EnsureNetworkRequest, FABRIC_METHOD_ENSURE_NETWORK)
FABRIC_GUARD(DeleteNetwork, DeleteNetworkRequest, FABRIC_METHOD_DELETE_NETWORK)
FABRIC_GUARD(BindPort, BindPortRequest, FABRIC_METHOD_BIND_PORT)
FABRIC_GUARD(UpdatePortPolicy, UpdatePortPolicyRequest, FABRIC_METHOD_UPDATE_PORT_POLICY)
FABRIC_GUARD(UpdateRemoteGroup, UpdateRemoteGroupRequest, FABRIC_METHOD_UPDATE_REMOTE_GROUP)
FABRIC_GUARD(UnbindPort, UnbindPortRequest, FABRIC_METHOD_UNBIND_PORT)
FABRIC_GUARD(Watch, FabricWatchRequest, FABRIC_METHOD_WATCH)
FABRIC_GUARD(Snapshot, FabricSnapshotRequest, FABRIC_METHOD_SNAPSHOT)
#undef FABRIC_GUARD

static const struct bsd_network_v1_NetworkFabric_server guarded = {
	.GetProtocolInfo = dispatch_GetProtocolInfo,
	.PlugPort = dispatch_PlugPort,
	.UnplugPort = dispatch_UnplugPort,
	.OpenPortData = dispatch_OpenPortData,
	.GetPort = dispatch_GetPort,
	.EnsureNetwork = dispatch_EnsureNetwork,
	.DeleteNetwork = dispatch_DeleteNetwork,
	.BindPort = dispatch_BindPort,
	.UpdatePortPolicy = dispatch_UpdatePortPolicy,
	.UpdateRemoteGroup = dispatch_UpdateRemoteGroup,
	.UnbindPort = dispatch_UnbindPort,
	.Watch = dispatch_Watch,
	.Snapshot = dispatch_Snapshot,
};

int
fabric_dispatch_validate_operations(const struct bsd_network_v1_NetworkFabric_server *operations)
{
	if (operations == NULL)
		return (EINVAL);
	if (operations->GetProtocolInfo == NULL)
		return (EINVAL);
	if (operations->PlugPort == NULL)
		return (EINVAL);
	if (operations->UnplugPort == NULL)
		return (EINVAL);
	if (operations->OpenPortData == NULL)
		return (EINVAL);
	if (operations->GetPort == NULL)
		return (EINVAL);
	if (operations->EnsureNetwork == NULL)
		return (EINVAL);
	if (operations->DeleteNetwork == NULL)
		return (EINVAL);
	if (operations->BindPort == NULL)
		return (EINVAL);
	if (operations->UpdatePortPolicy == NULL)
		return (EINVAL);
	if (operations->UpdateRemoteGroup == NULL)
		return (EINVAL);
	if (operations->UnbindPort == NULL)
		return (EINVAL);
	if (operations->Watch == NULL)
		return (EINVAL);
	if (operations->Snapshot == NULL)
		return (EINVAL);
	return (0);
}

int
fabric_dispatch_bind(struct fidl_bsd_connection *connection,
    const struct fabric_admission *admission,
    const struct bsd_network_v1_NetworkFabric_server *operations, void *context,
    struct fabric_dispatch **out)
{
	struct fabric_dispatch *dispatch;
	int error;

	if (connection == NULL || admission == NULL || operations == NULL || out == NULL)
		return (EINVAL);
	if (fabric_dispatch_validate_operations(operations) != 0)
		return (EINVAL);
	dispatch = calloc(1, sizeof(*dispatch));
	if (dispatch == NULL)
		return (ENOMEM);
	dispatch->admission = *admission;
	dispatch->operations = *operations;
	dispatch->context = context;
	error = bsd_network_v1_NetworkFabric_bind(connection, &guarded, dispatch);
	if (error != 0) {
		/* The generated binder may have installed one handler already. */
		fidl_bsd_connection_close(connection, error);
		free(dispatch);
		return (error);
	}
	*out = dispatch;
	return (0);
}

void
fabric_dispatch_destroy(struct fabric_dispatch *dispatch)
{
	free(dispatch);
}
