/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
#include <atf-c.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <libservice.h>
#include <networkcmp_protocol.h>
#include "config.h"
#include "fabric_handoffs.h"

struct channel { int unused; };
struct channel_message { int unused; };
static struct channel endpoint;
static struct channel_message message;
static struct networkcmp_config config;
static struct service_identity identity;
static struct fabric_control_peer peer = {7, 42, 6, 2};
static int send_error, decode_error, reply_error;
static uint64_t reply_id, expected_generation;
static enum fabric_control_status reply_status;
static unsigned sends;

int
fabric_control_send_handoff(struct channel *channel, uint64_t generation,
    uint64_t id, int fd, const struct service_identity *in)
{
	ATF_CHECK(channel == &endpoint); ATF_CHECK(generation != 0);
	ATF_CHECK(id != 0); ATF_CHECK_EQ(SERVICE_RIGHTS_ALL, in->rights);
	sends++;
	if (send_error != 0)
		return (send_error);
	ATF_REQUIRE_EQ(0, close(fd));
	return (0);
}
int
fabric_control_receive_status(const struct fabric_control_peer *pin,
    const struct channel_message *msg, uint64_t *id,
    enum fabric_control_status *status, int *error)
{
	ATF_CHECK(msg == &message);
	ATF_CHECK_EQ(expected_generation, pin->generation);
	ATF_CHECK_EQ(42, pin->uniqueid); ATF_CHECK_EQ(6, pin->execgen);
	ATF_CHECK_EQ(2, pin->prison);
	if (decode_error != 0)
		return (decode_error);
	*id = reply_id; *status = reply_status; *error = reply_error;
	return (0);
}
static void
setup(struct network_session_budget **budget, struct fabric_handoffs **registry)
{
	memset(&config, 0, sizeof(config)); config.fabric_enabled = true;
	config.nroles = 1; config.roles[0].role = NETWORKCMP_FABRIC_ROLE_AGENT;
	strlcpy(config.roles[0].label, "agent", sizeof(config.roles[0].label));
	memset(&identity, 0, sizeof(identity)); identity.size = sizeof(identity);
	strlcpy(identity.service_name, NETWORKCMP_FABRIC_INTERFACE, sizeof(identity.service_name));
	strlcpy(identity.client_label, "agent", sizeof(identity.client_label));
	identity.flags = SERVICE_IDENTITY_F_LAUNCH_MAIN;
	identity.client_imageid = 100; identity.client_uniqueid = 200;
	identity.client_execgen = 300; identity.rights = SERVICE_RIGHTS_ALL;
	send_error = decode_error = reply_error = 0; sends = 0;
	expected_generation = peer.generation;
	ATF_REQUIRE_EQ(0, network_session_budget_create(budget));
	ATF_REQUIRE_EQ(0, fabric_handoffs_create(*budget, &config, &endpoint, &peer, registry));
}
static int
send_one(struct fabric_handoffs *registry, uint64_t *id)
{
	int pair[2], error;
	ATF_REQUIRE_EQ(0, pipe(pair));
	error = fabric_handoffs_send(registry, pair[0], &identity, id);
	if (error != 0) {
		ATF_CHECK(fcntl(pair[0], F_GETFD) >= 0);
		ATF_REQUIRE_EQ(0, close(pair[0]));
	} else {
		ATF_CHECK_ERRNO(EBADF, fcntl(pair[0], F_GETFD) == -1);
	}
	ATF_REQUIRE_EQ(0, close(pair[1]));
	return (error);
}
static int
report(struct fabric_handoffs *registry, uint64_t id,
    enum fabric_control_status status, int error, struct fabric_handoff_result *out)
{
	reply_id = id; reply_status = status; reply_error = error;
	return (fabric_handoffs_status(registry, &message, out));
}

ATF_TC_WITHOUT_HEAD(send_rollback);
ATF_TC_BODY(send_rollback, tc)
{
	struct network_session_budget *budget;
	struct fabric_handoffs *registry;
	struct fabric_handoff_result result;
	uint64_t ordinary[NETWORKCMP_MAX_LABEL_WORKERS - 1], id = 99;
	(void)tc;
	setup(&budget, &registry);
	identity.flags = 0;
	ATF_CHECK_EQ(EACCES, send_one(registry, &id));
	ATF_CHECK_EQ(99, id); ATF_CHECK_EQ(0, sends);
	identity.flags = SERVICE_IDENTITY_F_LAUNCH_MAIN;
	send_error = EAGAIN;
	ATF_CHECK_EQ(EAGAIN, send_one(registry, &id)); ATF_CHECK_EQ(99, id);
	for (unsigned i = 0; i < NETWORKCMP_MAX_LABEL_WORKERS - 1; i++)
		ATF_REQUIRE_EQ(0, network_session_budget_reserve(budget, "agent", &ordinary[i]));
	send_error = 0;
	ATF_REQUIRE_EQ(0, send_one(registry, &id));
	ATF_CHECK_EQ(EBUSY, fabric_handoffs_destroy(registry));
	ATF_REQUIRE_EQ(0, report(registry, id, FABRIC_CONTROL_ADOPTED, EACCES, &result));
	ATF_CHECK_EQ(EACCES, result.error); ATF_CHECK_STREQ("agent", result.label);
	ATF_REQUIRE_EQ(0, fabric_handoffs_destroy(registry));
	for (unsigned i = 0; i < NETWORKCMP_MAX_LABEL_WORKERS - 1; i++)
		ATF_REQUIRE_EQ(0, network_session_budget_release(budget, ordinary[i]));
	network_session_budget_destroy(budget);
}

ATF_TC_WITHOUT_HEAD(status_correlation);
ATF_TC_BODY(status_correlation, tc)
{
	struct network_session_budget *budget;
	struct fabric_handoffs *registry;
	struct fabric_handoff_result result, saved;
	uint64_t first, second;
	(void)tc;
	setup(&budget, &registry);
	ATF_REQUIRE_EQ(0, send_one(registry, &first));
	memset(&result, 0xa5, sizeof(result)); saved = result;
	ATF_CHECK_EQ(EPROTO, report(registry, first, FABRIC_CONTROL_DRAINED, 0, &result));
	ATF_CHECK_EQ(0, memcmp(&saved, &result, sizeof(saved)));
	decode_error = EPERM;
	ATF_CHECK_EQ(EPERM, report(registry, first, FABRIC_CONTROL_ADOPTED, 0, &result));
	ATF_CHECK_EQ(0, memcmp(&saved, &result, sizeof(saved)));
	ATF_CHECK_EQ(EBUSY, fabric_handoffs_destroy(registry));
	decode_error = 0;
	ATF_REQUIRE_EQ(0, report(registry, first, FABRIC_CONTROL_ADOPTED, 0, &result));
	ATF_CHECK_EQ(first, result.id); ATF_CHECK_EQ(0, result.error);
	ATF_CHECK_EQ(EPROTO, report(registry, first, FABRIC_CONTROL_ADOPTED, EIO, &result));
	ATF_CHECK_EQ(EPROTO, report(registry, first + 100, FABRIC_CONTROL_DRAINED, 0, &result));
	ATF_CHECK_EQ(EBUSY, fabric_handoffs_destroy(registry));
	ATF_REQUIRE_EQ(0, report(registry, first, FABRIC_CONTROL_DRAINED, 0, &result));
	ATF_CHECK_EQ(EPROTO, report(registry, first, FABRIC_CONTROL_DRAINED, 0, &result));
	ATF_REQUIRE_EQ(0, send_one(registry, &second)); ATF_CHECK(second > first);
	ATF_CHECK_EQ(EPROTO, report(registry, first, FABRIC_CONTROL_DRAINED, 0, &result));
	ATF_REQUIRE_EQ(0, report(registry, second, FABRIC_CONTROL_ADOPTED, EIO, &result));
	ATF_REQUIRE_EQ(0, fabric_handoffs_destroy(registry));
	network_session_budget_destroy(budget);
}

ATF_TC_WITHOUT_HEAD(worker_exit_and_shared_label);
ATF_TC_BODY(worker_exit_and_shared_label, tc)
{
	struct network_session_budget *budget;
	struct fabric_handoffs *first, *second;
	struct fabric_control_peer restarted = peer;
	struct fabric_handoff_result result;
	uint64_t ordinary[NETWORKCMP_MAX_LABEL_WORKERS - 1], id, newer, extra;
	(void)tc;
	setup(&budget, &first);
	restarted.generation++;
	ATF_REQUIRE_EQ(0, fabric_handoffs_create(budget, &config, &endpoint, &restarted, &second));
	for (unsigned i = 0; i < NETWORKCMP_MAX_LABEL_WORKERS - 1; i++)
		ATF_REQUIRE_EQ(0, network_session_budget_reserve(budget, "agent", &ordinary[i]));
	ATF_REQUIRE_EQ(0, send_one(first, &id));
	ATF_CHECK_EQ(ENOSPC, send_one(second, &newer));
	/* Simulated authoritative worker-exit observation, not channel error. */
	ATF_REQUIRE_EQ(0, fabric_handoffs_worker_exited(first));
	ATF_REQUIRE_EQ(0, fabric_handoffs_worker_exited(first));
	ATF_CHECK_EQ(ESRCH, send_one(first, &newer));
	ATF_CHECK_EQ(ESTALE, report(first, id, FABRIC_CONTROL_ADOPTED, 0, &result));
	ATF_REQUIRE_EQ(0, send_one(second, &newer)); ATF_CHECK(newer > id);
	ATF_REQUIRE_EQ(0, fabric_handoffs_destroy(first));
	ATF_CHECK_EQ(ENOSPC, network_session_budget_reserve(budget, "agent", &extra));
	expected_generation = restarted.generation;
	restarted.generation = 999; /* Registry retained the original peer pin. */
	ATF_REQUIRE_EQ(0, report(second, newer, FABRIC_CONTROL_ADOPTED, 0, &result));
	ATF_REQUIRE_EQ(0, fabric_handoffs_worker_exited(second));
	ATF_REQUIRE_EQ(0, network_session_budget_reserve(budget, "agent", &extra));
	ATF_CHECK_EQ(ENOSPC, network_session_budget_reserve(budget, "agent", &id));
	ATF_REQUIRE_EQ(0, fabric_handoffs_destroy(second));
	ATF_REQUIRE_EQ(0, network_session_budget_release(budget, extra));
	for (unsigned i = 0; i < NETWORKCMP_MAX_LABEL_WORKERS - 1; i++)
		ATF_REQUIRE_EQ(0, network_session_budget_release(budget, ordinary[i]));
	network_session_budget_destroy(budget);
}

ATF_TC_WITHOUT_HEAD(shared_total);
ATF_TC_BODY(shared_total, tc)
{
	struct network_session_budget *budget;
	struct fabric_handoffs *registry;
	uint64_t id, ordinary;
	char label[64];
	(void)tc;
	setup(&budget, &registry);
	for (unsigned i = 0; i < NETWORKCMP_MAX_WORKERS - 1; i++) {
		snprintf(label, sizeof(label), "ordinary-%u", i / NETWORKCMP_MAX_LABEL_WORKERS);
		ATF_REQUIRE_EQ(0, network_session_budget_reserve(budget, label, &ordinary));
	}
	ATF_REQUIRE_EQ(0, send_one(registry, &id));
	ATF_CHECK_EQ(ENOSPC, send_one(registry, &ordinary));
	ATF_REQUIRE_EQ(0, fabric_handoffs_worker_exited(registry));
	ATF_REQUIRE_EQ(0, network_session_budget_reserve(budget, "agent", &id));
	ATF_CHECK_EQ(ENOSPC, network_session_budget_reserve(budget, "agent", &ordinary));
	ATF_REQUIRE_EQ(0, fabric_handoffs_destroy(registry));
	network_session_budget_destroy(budget);
}
ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, send_rollback);
	ATF_TP_ADD_TC(tp, status_correlation);
	ATF_TP_ADD_TC(tp, worker_exit_and_shared_label);
	ATF_TP_ADD_TC(tp, shared_total);
	return (atf_no_error());
}
