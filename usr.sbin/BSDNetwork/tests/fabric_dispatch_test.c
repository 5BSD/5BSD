/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
#include <atf-c.h>
#include <errno.h>
#include <string.h>
#include "fabric_dispatch.h"

/* Pure binding/reply boundary mocks; no real channel or descriptor. */
struct fidl_bsd_connection { int unused; };
struct fidl_bsd_request { int unused; };
static struct fidl_bsd_connection conn;
static struct fidl_bsd_request req;
static struct bsd_network_v1_NetworkFabric_server bound;
static void *bound_context;
static int bind_error, decision, send_error, shutdown_error, closed_error;
static unsigned checks, operations, replies, shutdowns, closes, binds;
static enum fabric_method expected;
static void *expected_args;
static int cookie;

int
fabric_admission_request(const struct fabric_admission *admission,
    const struct fidl_bsd_request *request, enum fabric_method method)
{
	ATF_CHECK_EQ(10, admission->identity.uniqueid);
	ATF_CHECK_EQ(20, admission->identity.execgen);
	ATF_CHECK_EQ(NETWORKCMP_FABRIC_ROLE_AGENT, admission->role);
	ATF_CHECK(request == &req);
	ATF_CHECK_EQ(expected, method);
	checks++;
	return (decision);
}
int
bsd_network_v1_NetworkFabric_bind(struct fidl_bsd_connection *connection,
    const struct bsd_network_v1_NetworkFabric_server *table, void *context)
{
	ATF_CHECK(connection == &conn);
	binds++;
	if (bind_error != 0)
		return (bind_error);
	bound = *table; bound_context = context;
	return (0);
}
int
fidl_bsd_connection_shutdown(struct fidl_bsd_connection *connection, int32_t error)
{
	ATF_CHECK(connection == &conn); ATF_CHECK_EQ(EPERM, error);
	shutdowns++;
	return (shutdown_error);
}
void
fidl_bsd_connection_close(struct fidl_bsd_connection *connection, int error)
{
	ATF_CHECK(connection == &conn);
	closes++; closed_error = error;
}
static void
operation(void *context, struct fidl_bsd_connection *connection,
    struct fidl_bsd_request *request, void *args)
{
	ATF_CHECK(context == &cookie); ATF_CHECK(connection == &conn);
	ATF_CHECK(request == &req); ATF_CHECK(args == expected_args);
	ATF_CHECK_EQ(1, checks); ATF_CHECK_EQ(0, decision);
	operations++;
}
static void
op_GetProtocolInfo(void *context, struct fidl_bsd_connection *connection,
    struct fidl_bsd_request *request, struct fidl_bsd_empty *args)
{
	operation(context, connection, request, args);
}
static void
op_PlugPort(void *context, struct fidl_bsd_connection *connection,
    struct fidl_bsd_request *request, struct bsd_network_v1_PlugPortRequest *args)
{
	operation(context, connection, request, args);
}
int
bsd_network_v1_NetworkFabric_PlugPort_reply(struct fidl_bsd_connection *connection,
    struct fidl_bsd_request *request,
    const struct bsd_network_v1_NetworkFabric_PlugPort_Result *result)
{
	ATF_CHECK(connection == &conn); ATF_CHECK(request == &req);
	ATF_CHECK_EQ(FABRIC_METHOD_PLUG_PORT, expected);
	ATF_CHECK_EQ(bsd_network_v1_NetworkFabric_PlugPort_Result_err_tag, result->tag);
	ATF_CHECK_EQ(EPERM, result->value.err); ATF_CHECK_EQ(1, checks);
	replies++;
	return (send_error);
}
static void
op_UnplugPort(void *context, struct fidl_bsd_connection *connection,
    struct fidl_bsd_request *request, struct bsd_network_v1_UnplugPortRequest *args)
{
	operation(context, connection, request, args);
}
int
bsd_network_v1_NetworkFabric_UnplugPort_reply(struct fidl_bsd_connection *connection,
    struct fidl_bsd_request *request,
    const struct bsd_network_v1_NetworkFabric_UnplugPort_Result *result)
{
	ATF_CHECK(connection == &conn); ATF_CHECK(request == &req);
	ATF_CHECK_EQ(FABRIC_METHOD_UNPLUG_PORT, expected);
	ATF_CHECK_EQ(bsd_network_v1_NetworkFabric_UnplugPort_Result_err_tag, result->tag);
	ATF_CHECK_EQ(EPERM, result->value.err); ATF_CHECK_EQ(1, checks);
	replies++;
	return (send_error);
}
static void
op_OpenPortData(void *context, struct fidl_bsd_connection *connection,
    struct fidl_bsd_request *request, struct bsd_network_v1_OpenPortDataRequest *args)
{
	operation(context, connection, request, args);
}
int
bsd_network_v1_NetworkFabric_OpenPortData_reply(struct fidl_bsd_connection *connection,
    struct fidl_bsd_request *request,
    const struct bsd_network_v1_NetworkFabric_OpenPortData_Result *result)
{
	ATF_CHECK(connection == &conn); ATF_CHECK(request == &req);
	ATF_CHECK_EQ(FABRIC_METHOD_OPEN_PORT_DATA, expected);
	ATF_CHECK_EQ(bsd_network_v1_NetworkFabric_OpenPortData_Result_err_tag, result->tag);
	ATF_CHECK_EQ(EPERM, result->value.err); ATF_CHECK_EQ(1, checks);
	replies++;
	return (send_error);
}
static void
op_GetPort(void *context, struct fidl_bsd_connection *connection,
    struct fidl_bsd_request *request, struct bsd_network_v1_GetPortRequest *args)
{
	operation(context, connection, request, args);
}
int
bsd_network_v1_NetworkFabric_GetPort_reply(struct fidl_bsd_connection *connection,
    struct fidl_bsd_request *request,
    const struct bsd_network_v1_NetworkFabric_GetPort_Result *result)
{
	ATF_CHECK(connection == &conn); ATF_CHECK(request == &req);
	ATF_CHECK_EQ(FABRIC_METHOD_GET_PORT, expected);
	ATF_CHECK_EQ(bsd_network_v1_NetworkFabric_GetPort_Result_err_tag, result->tag);
	ATF_CHECK_EQ(EPERM, result->value.err); ATF_CHECK_EQ(1, checks);
	replies++;
	return (send_error);
}
static void
op_EnsureNetwork(void *context, struct fidl_bsd_connection *connection,
    struct fidl_bsd_request *request, struct bsd_network_v1_EnsureNetworkRequest *args)
{
	operation(context, connection, request, args);
}
int
bsd_network_v1_NetworkFabric_EnsureNetwork_reply(struct fidl_bsd_connection *connection,
    struct fidl_bsd_request *request,
    const struct bsd_network_v1_NetworkFabric_EnsureNetwork_Result *result)
{
	ATF_CHECK(connection == &conn); ATF_CHECK(request == &req);
	ATF_CHECK_EQ(FABRIC_METHOD_ENSURE_NETWORK, expected);
	ATF_CHECK_EQ(bsd_network_v1_NetworkFabric_EnsureNetwork_Result_err_tag, result->tag);
	ATF_CHECK_EQ(EPERM, result->value.err); ATF_CHECK_EQ(1, checks);
	replies++;
	return (send_error);
}
static void
op_DeleteNetwork(void *context, struct fidl_bsd_connection *connection,
    struct fidl_bsd_request *request, struct bsd_network_v1_DeleteNetworkRequest *args)
{
	operation(context, connection, request, args);
}
int
bsd_network_v1_NetworkFabric_DeleteNetwork_reply(struct fidl_bsd_connection *connection,
    struct fidl_bsd_request *request,
    const struct bsd_network_v1_NetworkFabric_DeleteNetwork_Result *result)
{
	ATF_CHECK(connection == &conn); ATF_CHECK(request == &req);
	ATF_CHECK_EQ(FABRIC_METHOD_DELETE_NETWORK, expected);
	ATF_CHECK_EQ(bsd_network_v1_NetworkFabric_DeleteNetwork_Result_err_tag, result->tag);
	ATF_CHECK_EQ(EPERM, result->value.err); ATF_CHECK_EQ(1, checks);
	replies++;
	return (send_error);
}
static void
op_BindPort(void *context, struct fidl_bsd_connection *connection,
    struct fidl_bsd_request *request, struct bsd_network_v1_BindPortRequest *args)
{
	operation(context, connection, request, args);
}
int
bsd_network_v1_NetworkFabric_BindPort_reply(struct fidl_bsd_connection *connection,
    struct fidl_bsd_request *request,
    const struct bsd_network_v1_NetworkFabric_BindPort_Result *result)
{
	ATF_CHECK(connection == &conn); ATF_CHECK(request == &req);
	ATF_CHECK_EQ(FABRIC_METHOD_BIND_PORT, expected);
	ATF_CHECK_EQ(bsd_network_v1_NetworkFabric_BindPort_Result_err_tag, result->tag);
	ATF_CHECK_EQ(EPERM, result->value.err); ATF_CHECK_EQ(1, checks);
	replies++;
	return (send_error);
}
static void
op_UpdatePortPolicy(void *context, struct fidl_bsd_connection *connection,
    struct fidl_bsd_request *request, struct bsd_network_v1_UpdatePortPolicyRequest *args)
{
	operation(context, connection, request, args);
}
int
bsd_network_v1_NetworkFabric_UpdatePortPolicy_reply(struct fidl_bsd_connection *connection,
    struct fidl_bsd_request *request,
    const struct bsd_network_v1_NetworkFabric_UpdatePortPolicy_Result *result)
{
	ATF_CHECK(connection == &conn); ATF_CHECK(request == &req);
	ATF_CHECK_EQ(FABRIC_METHOD_UPDATE_PORT_POLICY, expected);
	ATF_CHECK_EQ(bsd_network_v1_NetworkFabric_UpdatePortPolicy_Result_err_tag, result->tag);
	ATF_CHECK_EQ(EPERM, result->value.err); ATF_CHECK_EQ(1, checks);
	replies++;
	return (send_error);
}
static void
op_UpdateRemoteGroup(void *context, struct fidl_bsd_connection *connection,
    struct fidl_bsd_request *request, struct bsd_network_v1_UpdateRemoteGroupRequest *args)
{
	operation(context, connection, request, args);
}
int
bsd_network_v1_NetworkFabric_UpdateRemoteGroup_reply(struct fidl_bsd_connection *connection,
    struct fidl_bsd_request *request,
    const struct bsd_network_v1_NetworkFabric_UpdateRemoteGroup_Result *result)
{
	ATF_CHECK(connection == &conn); ATF_CHECK(request == &req);
	ATF_CHECK_EQ(FABRIC_METHOD_UPDATE_REMOTE_GROUP, expected);
	ATF_CHECK_EQ(bsd_network_v1_NetworkFabric_UpdateRemoteGroup_Result_err_tag, result->tag);
	ATF_CHECK_EQ(EPERM, result->value.err); ATF_CHECK_EQ(1, checks);
	replies++;
	return (send_error);
}
static void
op_UnbindPort(void *context, struct fidl_bsd_connection *connection,
    struct fidl_bsd_request *request, struct bsd_network_v1_UnbindPortRequest *args)
{
	operation(context, connection, request, args);
}
int
bsd_network_v1_NetworkFabric_UnbindPort_reply(struct fidl_bsd_connection *connection,
    struct fidl_bsd_request *request,
    const struct bsd_network_v1_NetworkFabric_UnbindPort_Result *result)
{
	ATF_CHECK(connection == &conn); ATF_CHECK(request == &req);
	ATF_CHECK_EQ(FABRIC_METHOD_UNBIND_PORT, expected);
	ATF_CHECK_EQ(bsd_network_v1_NetworkFabric_UnbindPort_Result_err_tag, result->tag);
	ATF_CHECK_EQ(EPERM, result->value.err); ATF_CHECK_EQ(1, checks);
	replies++;
	return (send_error);
}
static void
op_Watch(void *context, struct fidl_bsd_connection *connection,
    struct fidl_bsd_request *request, struct bsd_network_v1_FabricWatchRequest *args)
{
	operation(context, connection, request, args);
}
int
bsd_network_v1_NetworkFabric_Watch_reply(struct fidl_bsd_connection *connection,
    struct fidl_bsd_request *request,
    const struct bsd_network_v1_NetworkFabric_Watch_Result *result)
{
	ATF_CHECK(connection == &conn); ATF_CHECK(request == &req);
	ATF_CHECK_EQ(FABRIC_METHOD_WATCH, expected);
	ATF_CHECK_EQ(bsd_network_v1_NetworkFabric_Watch_Result_err_tag, result->tag);
	ATF_CHECK_EQ(EPERM, result->value.err); ATF_CHECK_EQ(1, checks);
	replies++;
	return (send_error);
}
static void
op_Snapshot(void *context, struct fidl_bsd_connection *connection,
    struct fidl_bsd_request *request, struct bsd_network_v1_FabricSnapshotRequest *args)
{
	operation(context, connection, request, args);
}
int
bsd_network_v1_NetworkFabric_Snapshot_reply(struct fidl_bsd_connection *connection,
    struct fidl_bsd_request *request,
    const struct bsd_network_v1_NetworkFabric_Snapshot_Result *result)
{
	ATF_CHECK(connection == &conn); ATF_CHECK(request == &req);
	ATF_CHECK_EQ(FABRIC_METHOD_SNAPSHOT, expected);
	ATF_CHECK_EQ(bsd_network_v1_NetworkFabric_Snapshot_Result_err_tag, result->tag);
	ATF_CHECK_EQ(EPERM, result->value.err); ATF_CHECK_EQ(1, checks);
	replies++;
	return (send_error);
}
static const struct bsd_network_v1_NetworkFabric_server complete = {
	.GetProtocolInfo = op_GetProtocolInfo,
	.PlugPort = op_PlugPort,
	.UnplugPort = op_UnplugPort,
	.OpenPortData = op_OpenPortData,
	.GetPort = op_GetPort,
	.EnsureNetwork = op_EnsureNetwork,
	.DeleteNetwork = op_DeleteNetwork,
	.BindPort = op_BindPort,
	.UpdatePortPolicy = op_UpdatePortPolicy,
	.UpdateRemoteGroup = op_UpdateRemoteGroup,
	.UnbindPort = op_UnbindPort,
	.Watch = op_Watch,
	.Snapshot = op_Snapshot,
};
static void
reset_calls(void)
{
	checks = operations = replies = shutdowns = closes = 0;
	send_error = shutdown_error = closed_error = 0;
}
ATF_TC_WITHOUT_HEAD(all_handlers_guarded);
ATF_TC_BODY(all_handlers_guarded, tc)
{
	struct fabric_admission admission = {.role = NETWORKCMP_FABRIC_ROLE_AGENT,
	    .identity = {true, 10, 20, 3}};
	struct bsd_network_v1_NetworkFabric_server table = complete;
	struct fabric_dispatch *dispatch = NULL;
	struct fidl_bsd_empty info = {0};

	(void)tc;
	ATF_REQUIRE_EQ(0, fabric_dispatch_bind(&conn, &admission, &table, &cookie, &dispatch));
	/* Caller mutations must not change the copied policy or operation table. */
	admission.identity.uniqueid = 999; memset(&table, 0, sizeof(table));
	for (unsigned deny = 0; deny < 2; deny++) {
		reset_calls(); decision = deny ? EPERM : 0;
		expected = FABRIC_METHOD_PROTOCOL_INFO; expected_args = &info;
		bound.GetProtocolInfo(bound_context, &conn, &req, &info);
		ATF_CHECK_EQ(1, checks); ATF_CHECK_EQ(!deny, operations);
		ATF_CHECK_EQ(deny, shutdowns); ATF_CHECK_EQ(0, replies);
		ATF_CHECK_EQ(0, closes);
		{
			struct bsd_network_v1_PlugPortRequest args = {0};
			reset_calls(); expected = FABRIC_METHOD_PLUG_PORT; expected_args = &args;
			bound.PlugPort(bound_context, &conn, &req, &args);
			ATF_CHECK_EQ(1, checks); ATF_CHECK_EQ(!deny, operations);
			ATF_CHECK_EQ(deny, replies); ATF_CHECK_EQ(0, closes);
		}
		{
			struct bsd_network_v1_UnplugPortRequest args = {0};
			reset_calls(); expected = FABRIC_METHOD_UNPLUG_PORT; expected_args = &args;
			bound.UnplugPort(bound_context, &conn, &req, &args);
			ATF_CHECK_EQ(1, checks); ATF_CHECK_EQ(!deny, operations);
			ATF_CHECK_EQ(deny, replies); ATF_CHECK_EQ(0, closes);
		}
		{
			struct bsd_network_v1_OpenPortDataRequest args = {0};
			reset_calls(); expected = FABRIC_METHOD_OPEN_PORT_DATA; expected_args = &args;
			bound.OpenPortData(bound_context, &conn, &req, &args);
			ATF_CHECK_EQ(1, checks); ATF_CHECK_EQ(!deny, operations);
			ATF_CHECK_EQ(deny, replies); ATF_CHECK_EQ(0, closes);
		}
		{
			struct bsd_network_v1_GetPortRequest args = {0};
			reset_calls(); expected = FABRIC_METHOD_GET_PORT; expected_args = &args;
			bound.GetPort(bound_context, &conn, &req, &args);
			ATF_CHECK_EQ(1, checks); ATF_CHECK_EQ(!deny, operations);
			ATF_CHECK_EQ(deny, replies); ATF_CHECK_EQ(0, closes);
		}
		{
			struct bsd_network_v1_EnsureNetworkRequest args = {0};
			reset_calls(); expected = FABRIC_METHOD_ENSURE_NETWORK; expected_args = &args;
			bound.EnsureNetwork(bound_context, &conn, &req, &args);
			ATF_CHECK_EQ(1, checks); ATF_CHECK_EQ(!deny, operations);
			ATF_CHECK_EQ(deny, replies); ATF_CHECK_EQ(0, closes);
		}
		{
			struct bsd_network_v1_DeleteNetworkRequest args = {0};
			reset_calls(); expected = FABRIC_METHOD_DELETE_NETWORK; expected_args = &args;
			bound.DeleteNetwork(bound_context, &conn, &req, &args);
			ATF_CHECK_EQ(1, checks); ATF_CHECK_EQ(!deny, operations);
			ATF_CHECK_EQ(deny, replies); ATF_CHECK_EQ(0, closes);
		}
		{
			struct bsd_network_v1_BindPortRequest args = {0};
			reset_calls(); expected = FABRIC_METHOD_BIND_PORT; expected_args = &args;
			bound.BindPort(bound_context, &conn, &req, &args);
			ATF_CHECK_EQ(1, checks); ATF_CHECK_EQ(!deny, operations);
			ATF_CHECK_EQ(deny, replies); ATF_CHECK_EQ(0, closes);
		}
		{
			struct bsd_network_v1_UpdatePortPolicyRequest args = {0};
			reset_calls(); expected = FABRIC_METHOD_UPDATE_PORT_POLICY; expected_args = &args;
			bound.UpdatePortPolicy(bound_context, &conn, &req, &args);
			ATF_CHECK_EQ(1, checks); ATF_CHECK_EQ(!deny, operations);
			ATF_CHECK_EQ(deny, replies); ATF_CHECK_EQ(0, closes);
		}
		{
			struct bsd_network_v1_UpdateRemoteGroupRequest args = {0};
			reset_calls(); expected = FABRIC_METHOD_UPDATE_REMOTE_GROUP; expected_args = &args;
			bound.UpdateRemoteGroup(bound_context, &conn, &req, &args);
			ATF_CHECK_EQ(1, checks); ATF_CHECK_EQ(!deny, operations);
			ATF_CHECK_EQ(deny, replies); ATF_CHECK_EQ(0, closes);
		}
		{
			struct bsd_network_v1_UnbindPortRequest args = {0};
			reset_calls(); expected = FABRIC_METHOD_UNBIND_PORT; expected_args = &args;
			bound.UnbindPort(bound_context, &conn, &req, &args);
			ATF_CHECK_EQ(1, checks); ATF_CHECK_EQ(!deny, operations);
			ATF_CHECK_EQ(deny, replies); ATF_CHECK_EQ(0, closes);
		}
		{
			struct bsd_network_v1_FabricWatchRequest args = {0};
			reset_calls(); expected = FABRIC_METHOD_WATCH; expected_args = &args;
			bound.Watch(bound_context, &conn, &req, &args);
			ATF_CHECK_EQ(1, checks); ATF_CHECK_EQ(!deny, operations);
			ATF_CHECK_EQ(deny, replies); ATF_CHECK_EQ(0, closes);
		}
		{
			struct bsd_network_v1_FabricSnapshotRequest args = {0};
			reset_calls(); expected = FABRIC_METHOD_SNAPSHOT; expected_args = &args;
			bound.Snapshot(bound_context, &conn, &req, &args);
			ATF_CHECK_EQ(1, checks); ATF_CHECK_EQ(!deny, operations);
			ATF_CHECK_EQ(deny, replies); ATF_CHECK_EQ(0, closes);
		}
	}
	/* Failed denial delivery closes the connection; no operation is called. */
	reset_calls(); decision = EPERM; shutdown_error = EIO;
	expected = FABRIC_METHOD_PROTOCOL_INFO; expected_args = &info;
	bound.GetProtocolInfo(bound_context, &conn, &req, &info);
	ATF_CHECK_EQ(1, closes); ATF_CHECK_EQ(EIO, closed_error); ATF_CHECK_EQ(0, operations);
	{
		struct bsd_network_v1_FabricSnapshotRequest args = {0};
		reset_calls(); send_error = EPIPE; expected = FABRIC_METHOD_SNAPSHOT;
		expected_args = &args;
		bound.Snapshot(bound_context, &conn, &req, &args);
		ATF_CHECK_EQ(1, closes); ATF_CHECK_EQ(EPIPE, closed_error);
		ATF_CHECK_EQ(0, operations);
	}
	fabric_dispatch_destroy(dispatch);
}
ATF_TC_WITHOUT_HEAD(binding_failures);
ATF_TC_BODY(binding_failures, tc)
{
	struct fabric_admission admission = {0};
	struct bsd_network_v1_NetworkFabric_server table;
	struct fabric_dispatch *dispatch = NULL;

	(void)tc;
	binds = 0; closes = 0;
	table = complete; table.GetProtocolInfo = NULL;
	ATF_CHECK_EQ(EINVAL, fabric_dispatch_bind(&conn, &admission, &table, &cookie, &dispatch));
	ATF_CHECK(dispatch == NULL);
	table = complete; table.PlugPort = NULL;
	ATF_CHECK_EQ(EINVAL, fabric_dispatch_bind(&conn, &admission, &table, &cookie, &dispatch));
	ATF_CHECK(dispatch == NULL);
	table = complete; table.UnplugPort = NULL;
	ATF_CHECK_EQ(EINVAL, fabric_dispatch_bind(&conn, &admission, &table, &cookie, &dispatch));
	ATF_CHECK(dispatch == NULL);
	table = complete; table.OpenPortData = NULL;
	ATF_CHECK_EQ(EINVAL, fabric_dispatch_bind(&conn, &admission, &table, &cookie, &dispatch));
	ATF_CHECK(dispatch == NULL);
	table = complete; table.GetPort = NULL;
	ATF_CHECK_EQ(EINVAL, fabric_dispatch_bind(&conn, &admission, &table, &cookie, &dispatch));
	ATF_CHECK(dispatch == NULL);
	table = complete; table.EnsureNetwork = NULL;
	ATF_CHECK_EQ(EINVAL, fabric_dispatch_bind(&conn, &admission, &table, &cookie, &dispatch));
	ATF_CHECK(dispatch == NULL);
	table = complete; table.DeleteNetwork = NULL;
	ATF_CHECK_EQ(EINVAL, fabric_dispatch_bind(&conn, &admission, &table, &cookie, &dispatch));
	ATF_CHECK(dispatch == NULL);
	table = complete; table.BindPort = NULL;
	ATF_CHECK_EQ(EINVAL, fabric_dispatch_bind(&conn, &admission, &table, &cookie, &dispatch));
	ATF_CHECK(dispatch == NULL);
	table = complete; table.UpdatePortPolicy = NULL;
	ATF_CHECK_EQ(EINVAL, fabric_dispatch_bind(&conn, &admission, &table, &cookie, &dispatch));
	ATF_CHECK(dispatch == NULL);
	table = complete; table.UpdateRemoteGroup = NULL;
	ATF_CHECK_EQ(EINVAL, fabric_dispatch_bind(&conn, &admission, &table, &cookie, &dispatch));
	ATF_CHECK(dispatch == NULL);
	table = complete; table.UnbindPort = NULL;
	ATF_CHECK_EQ(EINVAL, fabric_dispatch_bind(&conn, &admission, &table, &cookie, &dispatch));
	ATF_CHECK(dispatch == NULL);
	table = complete; table.Watch = NULL;
	ATF_CHECK_EQ(EINVAL, fabric_dispatch_bind(&conn, &admission, &table, &cookie, &dispatch));
	ATF_CHECK(dispatch == NULL);
	table = complete; table.Snapshot = NULL;
	ATF_CHECK_EQ(EINVAL, fabric_dispatch_bind(&conn, &admission, &table, &cookie, &dispatch));
	ATF_CHECK(dispatch == NULL);
	ATF_CHECK_EQ(0, binds);
	ATF_CHECK_EQ(EINVAL, fabric_dispatch_bind(NULL, &admission, &complete, &cookie, &dispatch));
	ATF_CHECK_EQ(EINVAL, fabric_dispatch_bind(&conn, NULL, &complete, &cookie, &dispatch));
	ATF_CHECK_EQ(EINVAL, fabric_dispatch_bind(&conn, &admission, NULL, &cookie, &dispatch));
	ATF_CHECK_EQ(EINVAL, fabric_dispatch_bind(&conn, &admission, &complete, &cookie, NULL));
	ATF_CHECK_EQ(0, binds);
	bind_error = ENOMEM;
	ATF_CHECK_EQ(ENOMEM, fabric_dispatch_bind(&conn, &admission, &complete, &cookie, &dispatch));
	ATF_CHECK(dispatch == NULL); ATF_CHECK_EQ(1, binds);
	ATF_CHECK_EQ(1, closes); ATF_CHECK_EQ(ENOMEM, closed_error);
	fabric_dispatch_destroy(NULL);
}
ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, all_handlers_guarded);
	ATF_TP_ADD_TC(tp, binding_failures);
	return (atf_no_error());
}
