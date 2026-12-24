/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
#include <sys/types.h>
#include <bsm/libbsm.h>
#include <bsm/audit_token_internal.h>
#include <atf-c.h>
#include <channel.h>
#include <fidl/bsd/runtime_c.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include "fabric_admission.h"
#include <libservice.h>
#include <networkcmp_protocol.h>

static audit_token_t
request_token(uint64_t uniqueid, uint64_t execgen, int prison)
{
	audit_token_t token;
	memset(&token, 0, sizeof(token));
	token.__at_w[AUDIT_TOKEN_W_UNIQUEID] = uniqueid;
	token.__at_w[AUDIT_TOKEN_W_EXECGEN] = execgen;
	token.__at_w[AUDIT_TOKEN_W_PID_JID] = AUDIT_TOKEN_PAIR(123, prison);
	/* Shared image IDs do not substitute for uniqueid/execgen. */
	token.__at_w[AUDIT_TOKEN_W_IMAGEID] = 777;
	return (token);
}

ATF_TC_WITHOUT_HEAD(role_admission);
ATF_TC_BODY(role_admission, tc)
{
	struct networkcmp_config *config = calloc(1, sizeof(*config));
	struct fabric_launch_identity identity = {true, 10, 20, 0};
	struct fabric_admission got, saved;
	const char *labels[] = {"cloud/agent", "cloud/compute", "cloud/hypervisor"};
	const enum networkcmp_fabric_role roles[] = {
	    NETWORKCMP_FABRIC_ROLE_AGENT, NETWORKCMP_FABRIC_ROLE_COMPUTE,
	    NETWORKCMP_FABRIC_ROLE_HYPERVISOR};
	const char *unknown[] = {"", "cloud/agent.child", "cloud/agen", "root"};

	(void)tc;
	ATF_REQUIRE(config != NULL);
	config->fabric_enabled = true;
	config->nroles = 3;
	for (unsigned i = 0; i < 3; i++) {
		strlcpy(config->roles[i].label, labels[i], sizeof(config->roles[i].label));
		config->roles[i].role = roles[i];
		ATF_REQUIRE_EQ(0, fabric_admission_bind(config, labels[i], &identity, &got));
		ATF_CHECK_EQ(roles[i], got.role);
		ATF_CHECK_STREQ(labels[i], got.label);
		ATF_CHECK_EQ(10, got.identity.uniqueid);
		ATF_CHECK_EQ(20, got.identity.execgen);
	}
	memset(&got, 0xa5, sizeof(got)); saved = got;
	for (unsigned i = 0; i < sizeof(unknown) / sizeof(unknown[0]); i++) {
		ATF_CHECK_EQ(EACCES, fabric_admission_bind(config, unknown[i], &identity, &got));
		ATF_CHECK_EQ(0, memcmp(&got, &saved, sizeof(got)));
	}
	identity.launched_main = false;
	ATF_CHECK_EQ(EACCES, fabric_admission_bind(config, labels[0], &identity, &got));
	identity.launched_main = true; identity.uniqueid = 0;
	ATF_CHECK_EQ(EACCES, fabric_admission_bind(config, labels[0], &identity, &got));
	identity.uniqueid = 10; identity.execgen = 0;
	ATF_CHECK_EQ(EACCES, fabric_admission_bind(config, labels[0], &identity, &got));
	identity.execgen = 20; identity.prison = -1;
	ATF_CHECK_EQ(EACCES, fabric_admission_bind(config, labels[0], &identity, &got));
	identity.prison = 0; config->fabric_enabled = false;
	ATF_CHECK_EQ(EACCES, fabric_admission_bind(config, labels[0], &identity, &got));
	config->fabric_enabled = true; config->roles[0].role = NETWORKCMP_FABRIC_ROLE_NONE;
	ATF_CHECK_EQ(EACCES, fabric_admission_bind(config, labels[0], &identity, &got));
	ATF_CHECK_EQ(EINVAL, fabric_admission_bind(NULL, labels[0], &identity, &got));
	ATF_CHECK_EQ(EINVAL, fabric_admission_bind(config, NULL, &identity, &got));
	ATF_CHECK_EQ(EINVAL, fabric_admission_bind(config, labels[0], NULL, &got));
	ATF_CHECK_EQ(EINVAL, fabric_admission_bind(config, labels[0], &identity, NULL));
	ATF_CHECK_EQ(0, memcmp(&got, &saved, sizeof(got)));
	free(config);
}

ATF_TC_WITHOUT_HEAD(request_binding);
ATF_TC_BODY(request_binding, tc)
{
	struct fabric_admission first = { .label = "cloud/agent",
	    .role = NETWORKCMP_FABRIC_ROLE_AGENT, .identity = {true, 10, 20, 3}};
	struct fabric_admission restarted = first, invalid = first;
	audit_token_t same = request_token(10, 20, 3);
	audit_token_t child = request_token(11, 21, 3);
	audit_token_t reexec = request_token(10, 21, 3);
	audit_token_t prison = request_token(10, 20, 4);

	(void)tc;
	ATF_CHECK_EQ(0, fabric_admission_check(&first, &same));
	ATF_CHECK_EQ(EPERM, fabric_admission_check(&first, &child));
	ATF_CHECK_EQ(EPERM, fabric_admission_check(&first, &reexec));
	ATF_CHECK_EQ(EPERM, fabric_admission_check(&first, &prison));
	ATF_CHECK_EQ(EPERM, fabric_admission_check(&first, NULL));
	ATF_CHECK_EQ(EPERM, fabric_admission_check(NULL, &same));
	restarted.identity.uniqueid = 11; restarted.identity.execgen = 21;
	ATF_CHECK_EQ(0, fabric_admission_check(&restarted, &child));
	ATF_CHECK_EQ(EPERM, fabric_admission_check(&restarted, &same));
	ATF_CHECK_EQ(0, fabric_admission_check(&first, &same));
	invalid.identity.launched_main = false;
	ATF_CHECK_EQ(EPERM, fabric_admission_check(&invalid, &same));
	invalid = first; invalid.role = NETWORKCMP_FABRIC_ROLE_NONE;
	ATF_CHECK_EQ(EPERM, fabric_admission_check(&invalid, &same));
}
ATF_TC_WITHOUT_HEAD(method_roles);
ATF_TC_BODY(method_roles, tc)
{
	static const struct {
		enum fabric_method method;
		enum networkcmp_fabric_role role;
		enum networkcmp_fabric_role extra_role;
	} policy[] = {
		{FABRIC_METHOD_PROTOCOL_INFO, NETWORKCMP_FABRIC_ROLE_NONE, NETWORKCMP_FABRIC_ROLE_NONE},
		{FABRIC_METHOD_ENSURE_NETWORK, NETWORKCMP_FABRIC_ROLE_AGENT, NETWORKCMP_FABRIC_ROLE_NONE},
		{FABRIC_METHOD_DELETE_NETWORK, NETWORKCMP_FABRIC_ROLE_AGENT, NETWORKCMP_FABRIC_ROLE_NONE},
		{FABRIC_METHOD_BIND_PORT, NETWORKCMP_FABRIC_ROLE_AGENT, NETWORKCMP_FABRIC_ROLE_NONE},
		{FABRIC_METHOD_UPDATE_PORT_POLICY, NETWORKCMP_FABRIC_ROLE_AGENT, NETWORKCMP_FABRIC_ROLE_NONE},
		{FABRIC_METHOD_UPDATE_REMOTE_GROUP, NETWORKCMP_FABRIC_ROLE_AGENT, NETWORKCMP_FABRIC_ROLE_NONE},
		{FABRIC_METHOD_UNBIND_PORT, NETWORKCMP_FABRIC_ROLE_AGENT, NETWORKCMP_FABRIC_ROLE_NONE},
		{FABRIC_METHOD_SNAPSHOT, NETWORKCMP_FABRIC_ROLE_AGENT, NETWORKCMP_FABRIC_ROLE_NONE},
		{FABRIC_METHOD_WATCH, NETWORKCMP_FABRIC_ROLE_AGENT, NETWORKCMP_FABRIC_ROLE_NONE},
		{FABRIC_METHOD_PLUG_PORT, NETWORKCMP_FABRIC_ROLE_COMPUTE, NETWORKCMP_FABRIC_ROLE_NONE},
		{FABRIC_METHOD_UNPLUG_PORT, NETWORKCMP_FABRIC_ROLE_COMPUTE, NETWORKCMP_FABRIC_ROLE_NONE},
		{FABRIC_METHOD_GET_PORT, NETWORKCMP_FABRIC_ROLE_COMPUTE,
		    NETWORKCMP_FABRIC_ROLE_AGENT},
		{FABRIC_METHOD_OPEN_PORT_DATA, NETWORKCMP_FABRIC_ROLE_HYPERVISOR, NETWORKCMP_FABRIC_ROLE_NONE},
	};
	const enum networkcmp_fabric_role roles[] = {NETWORKCMP_FABRIC_ROLE_AGENT,
	    NETWORKCMP_FABRIC_ROLE_COMPUTE, NETWORKCMP_FABRIC_ROLE_HYPERVISOR};
	struct fabric_admission admitted = {.label = "cloud/main",
	    .identity = {true, 10, 20, 3}};
	audit_token_t same = request_token(10, 20, 3), child = request_token(11, 21, 3);

	(void)tc;
	ATF_REQUIRE_EQ(FABRIC_METHOD_COUNT, sizeof(policy) / sizeof(policy[0]));
	for (unsigned r = 0; r < sizeof(roles) / sizeof(roles[0]); r++) {
		admitted.role = roles[r];
		for (unsigned i = 0; i < sizeof(policy) / sizeof(policy[0]); i++) {
			bool allowed = policy[i].role == NETWORKCMP_FABRIC_ROLE_NONE ||
			    policy[i].role == admitted.role ||
			    policy[i].extra_role == admitted.role;
			ATF_CHECK_EQ(allowed ? 0 : EPERM,
			    fabric_admission_authorize(&admitted, &same, policy[i].method));
			ATF_CHECK_EQ(EPERM,
			    fabric_admission_authorize(&admitted, &child, policy[i].method));
			ATF_CHECK_EQ(EPERM,
			    fabric_admission_authorize(&admitted, NULL, policy[i].method));
		}
		ATF_CHECK_EQ(EPERM, fabric_admission_authorize(&admitted, &same,
		    FABRIC_METHOD_COUNT));
		ATF_CHECK_EQ(EPERM, fabric_admission_authorize(&admitted, &same,
		    (enum fabric_method)-1));
	}
	admitted.role = NETWORKCMP_FABRIC_ROLE_NONE;
	ATF_CHECK_EQ(EPERM, fabric_admission_authorize(&admitted, &same,
	    FABRIC_METHOD_PROTOCOL_INFO));
}

/* Transport-boundary mocks; production calls the actual libfidl/libchannel APIs. */
struct channel_message {
	audit_token_t token;
	int error;
};
struct fidl_bsd_request {
	const struct channel_message *message;
};
static unsigned native_reads, token_reads;
const struct channel_message *
fidl_bsd_request_native(const struct fidl_bsd_request *request)
{
	native_reads++;
	return (request->message);
}
int
channel_message_audit_token(const struct channel_message *message,
    audit_token_t *token)
{
	token_reads++;
	if (message->error != 0) {
		errno = message->error;
		return (-1);
	}
	*token = message->token;
	return (0);
}

ATF_TC_WITHOUT_HEAD(original_request_stamp);
ATF_TC_BODY(original_request_stamp, tc)
{
	struct fabric_admission admitted = {.label = "cloud/agent",
	    .role = NETWORKCMP_FABRIC_ROLE_AGENT, .identity = {true, 10, 20, 3}};
	struct channel_message message = {.token = request_token(10, 20, 3)};
	struct fidl_bsd_request request = {.message = &message};

	(void)tc;
	native_reads = token_reads = 0;
	ATF_CHECK_EQ(EPERM, fabric_admission_request(&admitted, NULL, FABRIC_METHOD_SNAPSHOT));
	ATF_CHECK_EQ(EPERM, fabric_admission_request(NULL, &request, FABRIC_METHOD_SNAPSHOT));
	ATF_CHECK_EQ(0, native_reads); ATF_CHECK_EQ(0, token_reads);
	request.message = NULL;
	ATF_CHECK_EQ(EPERM, fabric_admission_request(&admitted, &request, FABRIC_METHOD_SNAPSHOT));
	ATF_CHECK_EQ(1, native_reads); ATF_CHECK_EQ(0, token_reads);
	request.message = &message; message.error = ENOENT;
	ATF_CHECK_EQ(EPERM, fabric_admission_request(&admitted, &request, FABRIC_METHOD_SNAPSHOT));
	message.error = EIO;
	ATF_CHECK_EQ(EPERM, fabric_admission_request(&admitted, &request, FABRIC_METHOD_SNAPSHOT));
	message.error = 0;
	ATF_CHECK_EQ(0, fabric_admission_request(&admitted, &request, FABRIC_METHOD_SNAPSHOT));
	ATF_CHECK_EQ(EPERM, fabric_admission_request(&admitted, &request, FABRIC_METHOD_PLUG_PORT));
	message.token = request_token(11, 21, 3);
	ATF_CHECK_EQ(EPERM, fabric_admission_request(&admitted, &request, FABRIC_METHOD_SNAPSHOT));
	message.token = request_token(10, 20, 3);
	ATF_CHECK_EQ(0, fabric_admission_request(&admitted, &request, FABRIC_METHOD_SNAPSHOT));
	ATF_CHECK_EQ(7, native_reads); ATF_CHECK_EQ(6, token_reads);
}

ATF_TC_WITHOUT_HEAD(broker_identity_translation);
ATF_TC_BODY(broker_identity_translation, tc)
{
	struct networkcmp_config *config = calloc(1, sizeof(*config));
	struct service_identity identity = {.size = sizeof(identity),
	    .service_name = NETWORKCMP_FABRIC_INTERFACE, .client_label = "cloud/agent",
	    .rights = SERVICE_RIGHTS_ALL, .flags = SERVICE_IDENTITY_F_LAUNCH_MAIN,
	    .client_imageid = 7, .client_uniqueid = 10, .client_execgen = 20,
	    .client_prison = 3};
	struct service_identity invalid;
	struct fabric_admission got, saved;

	(void)tc;
	ATF_REQUIRE(config != NULL);
	config->fabric_enabled = true; config->nroles = 1;
	strlcpy(config->roles[0].label, identity.client_label, sizeof(config->roles[0].label));
	config->roles[0].role = NETWORKCMP_FABRIC_ROLE_AGENT;
	ATF_REQUIRE_EQ(0, fabric_admission_from_service(config,
	    NETWORKCMP_FABRIC_INTERFACE, &identity, &got));
	ATF_CHECK_EQ(10, got.identity.uniqueid); ATF_CHECK_EQ(20, got.identity.execgen);
	ATF_CHECK_EQ(3, got.identity.prison); ATF_CHECK(got.identity.launched_main);
	ATF_CHECK_EQ(NETWORKCMP_FABRIC_ROLE_AGENT, got.role);
	saved = got;
	ATF_CHECK_EQ(EACCES, fabric_admission_from_service(config,
	    "system.Network", &identity, &got));
#define REFUSE(change) do { \
	invalid = identity; change; \
	ATF_CHECK_EQ(EACCES, fabric_admission_from_service(config, \
	    NETWORKCMP_FABRIC_INTERFACE, &invalid, &got)); \
	ATF_CHECK_EQ(0, memcmp(&got, &saved, sizeof(got))); \
} while (0)
	REFUSE(invalid.size = SERVICE_IDENTITY_V1_SIZE);
	REFUSE(invalid.size = 0);
	REFUSE(invalid.flags = 0); /* All ordinary rights cannot replace main proof. */
	REFUSE(invalid.flags = 0xff);
	REFUSE(invalid.client_uniqueid = 0);
	REFUSE(invalid.client_execgen = 0);
	REFUSE(invalid.client_imageid = 0);
	REFUSE(invalid.client_prison = -1);
	REFUSE(invalid.reserved8[0] = 1);
	REFUSE(strlcpy(invalid.service_name, "system.Network.Stack", sizeof(invalid.service_name)));
	REFUSE(memset(invalid.service_name, 'x', sizeof(invalid.service_name)));
	REFUSE(strlcpy(invalid.client_label, "cloud/unknown", sizeof(invalid.client_label)));
	REFUSE(memset(invalid.client_label, 'x', sizeof(invalid.client_label)));
#undef REFUSE
	ATF_CHECK_EQ(EINVAL, fabric_admission_from_service(NULL,
	    NETWORKCMP_FABRIC_INTERFACE, &identity, &got));
	ATF_CHECK_EQ(EINVAL, fabric_admission_from_service(config, NULL, &identity, &got));
	ATF_CHECK_EQ(EINVAL, fabric_admission_from_service(config,
	    NETWORKCMP_FABRIC_INTERFACE, NULL, &got));
	ATF_CHECK_EQ(EINVAL, fabric_admission_from_service(config,
	    NETWORKCMP_FABRIC_INTERFACE, &identity, NULL));
	ATF_CHECK_EQ(0, memcmp(&got, &saved, sizeof(got)));
	free(config);
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, broker_identity_translation);
	ATF_TP_ADD_TC(tp, original_request_stamp);
	ATF_TP_ADD_TC(tp, method_roles);
	ATF_TP_ADD_TC(tp, role_admission);
	ATF_TP_ADD_TC(tp, request_binding);
	return (atf_no_error());
}
