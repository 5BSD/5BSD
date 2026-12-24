/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
#include <sys/wait.h>
#include <atf-c.h>
#include <errno.h>
#include <pthread.h>
#include <string.h>
#include <unistd.h>
#include <networkcmp.h>
#include "fake_service.h"

struct caller { struct networkcmp_client *client; int error; };

static void *
call_hello(void *argument)
{
	struct caller *caller;
	struct networkcmp_hello_reply reply;

	caller = argument;
	if (networkcmp_hello(caller->client, &reply) == -1)
		caller->error = errno;
	return (NULL);
}

ATF_TC_WITHOUT_HEAD(shared_open_close_reopen);
ATF_TC_BODY(shared_open_close_reopen, tc)
{
	struct networkcmp_client *a, *b, *c;

	fake_service_reset();
	ATF_REQUIRE_EQ(0, networkcmp_client_open(&a));
	ATF_REQUIRE_EQ(0, networkcmp_client_open(&b));
	ATF_CHECK_EQ(a, b);
	ATF_CHECK_EQ(1, fake_service_created());
	networkcmp_client_close(a);
	networkcmp_client_close(b);
	ATF_CHECK_EQ(0, fake_service_closed());
	ATF_REQUIRE_EQ(0, networkcmp_client_open(&c));
	ATF_CHECK_EQ(a, c);
	ATF_CHECK_EQ(1, fake_service_created());
	networkcmp_client_close(c);
}

ATF_TC_WITHOUT_HEAD(concurrent_calls);
ATF_TC_BODY(concurrent_calls, tc)
{
	struct networkcmp_client *client;
	struct caller callers[8];
	pthread_t threads[8];
	unsigned i;

	fake_service_reset();
	ATF_REQUIRE_EQ(0, networkcmp_client_open(&client));
	for (i = 0; i < 8; i++) {
		callers[i] = (struct caller){ .client = client };
		ATF_REQUIRE_EQ(0, pthread_create(&threads[i], NULL, call_hello,
		    &callers[i]));
	}
	for (i = 0; i < 8; i++) {
		ATF_REQUIRE_EQ(0, pthread_join(threads[i], NULL));
		ATF_CHECK_EQ(0, callers[i].error);
	}
	ATF_CHECK(fake_service_max_concurrent() > 1);
	networkcmp_client_close(client);
}

ATF_TC_WITHOUT_HEAD(fork_rejects_inherited_handle);
ATF_TC_BODY(fork_rejects_inherited_handle, tc)
{
	struct networkcmp_client *client;
	struct networkcmp_hello_reply reply;
	int status;
	pid_t pid;

	fake_service_reset();
	ATF_REQUIRE_EQ(0, networkcmp_client_open(&client));
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0)
		_exit(networkcmp_hello(client, &reply) == -1 && errno == EINVAL ?
		    0 : 1);
	ATF_REQUIRE_EQ(pid, waitpid(pid, &status, 0));
	ATF_CHECK(WIFEXITED(status));
	ATF_CHECK_EQ(0, WEXITSTATUS(status));
	networkcmp_client_close(client);
}

ATF_TC_WITHOUT_HEAD(peer_death_is_terminal);
ATF_TC_BODY(peer_death_is_terminal, tc)
{
	struct networkcmp_client *a, *b;
	struct networkcmp_hello_reply reply;
	int first;

	fake_service_reset();
	ATF_REQUIRE_EQ(0, networkcmp_client_open(&a));
	fake_service_fail(ECONNRESET);
	ATF_CHECK_EQ(-1, networkcmp_hello(a, &reply));
	first = errno;
	ATF_CHECK(first != 0 && first != ETIMEDOUT);
	networkcmp_client_close(a);
	ATF_REQUIRE_EQ(0, networkcmp_client_open(&b));
	ATF_CHECK_EQ(a, b);
	ATF_CHECK_ERRNO(first, networkcmp_hello(b, &reply) == -1);
	networkcmp_client_close(b);
}

ATF_TC_WITHOUT_HEAD(malformed_reply_is_terminal);
ATF_TC_BODY(malformed_reply_is_terminal, tc)
{
	struct networkcmp_client *a, *b;
	struct networkcmp_hello_reply reply;
	unsigned calls;

	fake_service_reset();
	ATF_REQUIRE_EQ(0, networkcmp_client_open(&a));
	fake_service_malformed_reply();
	ATF_CHECK_ERRNO(EPROTO, networkcmp_hello(a, &reply) == -1);
	calls = fake_service_calls();
	ATF_CHECK_ERRNO(EPROTO, networkcmp_hello(a, &reply) == -1);
	ATF_CHECK_EQ(calls, fake_service_calls());
	networkcmp_client_close(a);
	ATF_REQUIRE_EQ(0, networkcmp_client_open(&b));
	ATF_CHECK_EQ(a, b);
	ATF_CHECK_ERRNO(EPROTO, networkcmp_hello(b, &reply) == -1);
	ATF_CHECK_EQ(calls, fake_service_calls());
	networkcmp_client_close(b);
}

ATF_TC_WITHOUT_HEAD(fabric_port_client);
ATF_TC_BODY(fabric_port_client, tc)
{
	struct networkcmp_fabric_client *client;
	const struct networkcmp_fabric_info *info;
	struct networkcmp_fabric_port port;
	struct networkcmp_fabric_ip_address prefixes[2] = {
		{ .family = 1, .prefix = 24, .address = { 192, 0, 2, 0 } },
		{ .family = 2, .prefix = 64, .address = { 0x20, 1, 0xd, 0xb8 } }
	};
	struct networkcmp_fabric_ip_address fixed_ip = {
		.family = 1, .prefix = 32, .address = { 192, 0, 2, 10 }
	};
	struct networkcmp_fabric_allowed_pair allowed_pair = {
		.address = { .family = 1, .prefix = 32,
		    .address = { 192, 0, 2, 11 } },
		.mac = "02:00:00:00:00:02"
	};
	struct networkcmp_fabric_security_rule rule = {
		.direction = NETWORKCMP_FABRIC_INGRESS,
		.ethertype = NETWORKCMP_FABRIC_IPV4,
		.protocol = 6,
		.port_min = 22,
		.port_max = 22,
		.remote_prefix = "198.51.100.0/24"
	};
	struct networkcmp_fabric_port_policy policy = {
		.mac = "02:00:00:00:00:01",
		.fixed_ips = &fixed_ip,
		.nfixed_ips = 1,
		.allowed_pairs = &allowed_pair,
		.nallowed_pairs = 1,
		.security_rules = &rule,
		.nsecurity_rules = 1,
		.port_security = true,
		.role = NETWORKCMP_FABRIC_PORT_ACTIVE,
		.admin_up = true
	};
	uint64_t plug_gen, net_gen;
	char devname[16];
	int fd;

	fake_service_reset();
	ATF_REQUIRE_EQ(0, networkcmp_fabric_client_open(&client));
	info = networkcmp_fabric_client_info(client);
	ATF_REQUIRE(info != NULL);
	ATF_CHECK_EQ(1, info->nphysnets);
	ATF_CHECK_STREQ("physnet0", info->physnets[0].name);
	ATF_CHECK_EQ(100, info->physnets[0].vlan_min);
	ATF_CHECK_EQ(200, info->physnets[0].vlan_max);
	ATF_CHECK_EQ(0, networkcmp_fabric_ensure_network(client, 10,
	    "11111111-2222-4333-8444-555555555555",
	    NETWORKCMP_FABRIC_NETWORK_VLAN, "physnet0", 150, 1450,
	    NETWORKCMP_FABRIC_ISOLATION_VNET, &net_gen));
	ATF_CHECK_EQ(17, net_gen);
	ATF_CHECK_ERRNO(EINVAL, networkcmp_fabric_ensure_network(client, 11,
	    "11111111-2222-4333-8444-555555555555",
	    NETWORKCMP_FABRIC_NETWORK_VLAN, "physnet0", 4095, 1450,
	    NETWORKCMP_FABRIC_ISOLATION_VNET, &net_gen) == -1);
	ATF_CHECK_EQ(0, networkcmp_fabric_delete_network(client, 12,
	    "11111111-2222-4333-8444-555555555555", net_gen));
	ATF_CHECK_ERRNO(EINVAL, networkcmp_fabric_delete_network(client, 13,
	    "11111111-2222-4333-8444-555555555555", 0) == -1);
	ATF_CHECK_EQ(0, networkcmp_fabric_plug_port(client, 1,
	    "11111111-2222-4333-8444-555555555555",
	    "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee", "02:00:00:00:00:01",
	    NETWORKCMP_FABRIC_MIGRATION_NONE, &plug_gen, devname));
	ATF_CHECK_EQ(7, plug_gen);
	ATF_CHECK_STREQ("tap00112233445", devname);
	ATF_REQUIRE_EQ(0, networkcmp_fabric_get_port(client, 2,
	    "11111111-2222-4333-8444-555555555555", &port));
	ATF_CHECK_EQ(NETWORKCMP_FABRIC_PORT_BOUND, port.state);
	ATF_CHECK_EQ(7, port.plug_gen);
	ATF_CHECK_EQ(11, port.binding_gen);
	ATF_CHECK_EQ(13, port.port_gen);
	ATF_CHECK_EQ(0, networkcmp_fabric_unbind_port(client, 14,
	    "11111111-2222-4333-8444-555555555555", port.port_gen));
	ATF_CHECK_ERRNO(EINVAL, networkcmp_fabric_unbind_port(client, 15,
	    "11111111-2222-4333-8444-555555555555", 0) == -1);
	ATF_CHECK_EQ(0, networkcmp_fabric_update_remote_group(client, 16,
	    "11111111-2222-4333-8444-555555555555", prefixes,
	    2));
	prefixes[0].prefix = 33;
	ATF_CHECK_ERRNO(EINVAL, networkcmp_fabric_update_remote_group(client, 17,
	    "11111111-2222-4333-8444-555555555555", prefixes,
	    2) == -1);
	ATF_CHECK_ERRNO(EINVAL, networkcmp_fabric_update_remote_group(client, 18,
	    "11111111-2222-4333-8444-555555555555", NULL,
	    NETWORKCMP_FABRIC_REMOTE_PREFIXES_MAX + 1) == -1);
	ATF_CHECK_EQ(0, networkcmp_fabric_bind_port(client, 19,
	    "11111111-2222-4333-8444-555555555555",
	    "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee", 21, &policy, &net_gen));
	ATF_CHECK_EQ(19, net_gen);
	ATF_CHECK_EQ(0, networkcmp_fabric_update_port_policy(client, 21,
	    "11111111-2222-4333-8444-555555555555", net_gen, &policy,
	    &net_gen));
	ATF_CHECK_EQ(20, net_gen);
	rule.remote_prefix[0] = 'x';
	ATF_CHECK_ERRNO(EINVAL, networkcmp_fabric_bind_port(client, 20,
	    "11111111-2222-4333-8444-555555555555",
	    "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee", 21, &policy, &net_gen) == -1);
	ATF_CHECK_EQ(0, networkcmp_fabric_unplug_port(client, 3,
	    "11111111-2222-4333-8444-555555555555", plug_gen));
	ATF_CHECK_ERRNO(EPROTO, networkcmp_fabric_open_port_data(client, 4,
	    "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
	    "11111111-2222-4333-8444-555555555555", plug_gen, &fd) == -1);
	ATF_CHECK_EQ(-1, fd);
	ATF_CHECK_ERRNO(EINVAL, networkcmp_fabric_unplug_port(client, 0,
	    "11111111-2222-4333-8444-555555555555", plug_gen) == -1);
	ATF_CHECK_ERRNO(EINVAL, networkcmp_fabric_get_port(client, 5,
	    "11111111-2222-4333-8444-555555555555", NULL) == -1);
	networkcmp_fabric_client_close(client);
}

ATF_TC_WITHOUT_HEAD(fabric_get_port_states);
ATF_TC_BODY(fabric_get_port_states, tc)
{
	struct networkcmp_fabric_client *client;
	struct networkcmp_fabric_port port;

	fake_service_reset();
	ATF_REQUIRE_EQ(0, networkcmp_fabric_client_open(&client));
	fake_service_fabric_port(NETWORKCMP_FABRIC_PORT_QUARANTINED, 0);
	ATF_REQUIRE_EQ(0, networkcmp_fabric_get_port(client, 1,
	    "11111111-2222-4333-8444-555555555555", &port));
	ATF_CHECK_EQ(NETWORKCMP_FABRIC_PORT_QUARANTINED, port.state);
	ATF_CHECK_EQ(7, port.plug_gen);
	ATF_CHECK_EQ(0, port.error);
	fake_service_fabric_port(NETWORKCMP_FABRIC_PORT_FAILED, EIO);
	ATF_REQUIRE_EQ(0, networkcmp_fabric_get_port(client, 2,
	    "11111111-2222-4333-8444-555555555555", &port));
	ATF_CHECK_EQ(NETWORKCMP_FABRIC_PORT_FAILED, port.state);
	ATF_CHECK_EQ(EIO, port.error);
	fake_service_fabric_port(NETWORKCMP_FABRIC_PORT_FAILED, 0);
	ATF_CHECK_ERRNO(EPROTO, networkcmp_fabric_get_port(client, 3,
	    "11111111-2222-4333-8444-555555555555", &port) == -1);
	ATF_CHECK_ERRNO(EPROTO, networkcmp_fabric_get_port(client, 4,
	    "11111111-2222-4333-8444-555555555555", &port) == -1);
	networkcmp_fabric_client_close(client);
}

ATF_TC_WITHOUT_HEAD(fabric_watch_cursor);
ATF_TC_BODY(fabric_watch_cursor, tc)
{
	struct networkcmp_fabric_client *client;
	struct networkcmp_fabric_event events[8];
	size_t nevents;
	uint64_t watermark;

	fake_service_reset();
	ATF_REQUIRE_EQ(0, networkcmp_fabric_client_open(&client));
	ATF_REQUIRE_EQ(0, networkcmp_fabric_watch(client, 0, 100, 8,
	    events, &nevents, &watermark));
	ATF_CHECK_EQ(0, nevents);
	ATF_CHECK_EQ(9, watermark);
	ATF_REQUIRE_EQ(0, networkcmp_fabric_watch(client, 8, 100, 8,
	    events, &nevents, &watermark));
	ATF_CHECK_EQ(1, nevents);
	ATF_CHECK_EQ(9, watermark);
	ATF_CHECK_EQ(9, events[0].sequence);
	ATF_CHECK_EQ(NETWORKCMP_FABRIC_EVENT_RECONCILED, events[0].kind);
	ATF_CHECK_EQ(0, events[0].port_id[0]);
	ATF_CHECK_ERRNO(EINVAL, networkcmp_fabric_watch(client, 0, 100, 0,
	    events, &nevents, &watermark) == -1);
	networkcmp_fabric_client_close(client);
}

ATF_TC_WITHOUT_HEAD(fabric_snapshot_reassembly);
ATF_TC_BODY(fabric_snapshot_reassembly, tc)
{
	struct networkcmp_fabric_client *client;
	struct networkcmp_fabric_snapshot sentinel, *snapshot = &sentinel;

	fake_service_reset();
	ATF_REQUIRE_EQ(0, networkcmp_fabric_client_open(&client));
	ATF_CHECK_ERRNO(E2BIG, networkcmp_fabric_snapshot(client, 0, 1, &snapshot) == -1);
	ATF_REQUIRE(snapshot == &sentinel);
	ATF_REQUIRE_EQ(0, networkcmp_fabric_snapshot(client, 1, 1, &snapshot));
	ATF_REQUIRE(snapshot != &sentinel);
	ATF_CHECK_EQ(1, snapshot->nnetworks);
	ATF_CHECK_EQ(1, snapshot->nports);
	ATF_CHECK_EQ(9, snapshot->high_watermark);
	ATF_CHECK_STREQ("11111111-2222-4333-8444-555555555555", snapshot->networks[0].net_id);
	ATF_CHECK_EQ(5, snapshot->networks[0].net_gen);
	ATF_CHECK_EQ(NETWORKCMP_FABRIC_SNAPSHOT_BOUND, snapshot->ports[0].state);
	ATF_CHECK_EQ(7, snapshot->ports[0].plug_gen);
	networkcmp_fabric_snapshot_free(snapshot);
	fake_service_fabric_snapshot(FAKE_SNAPSHOT_EXPECTED);
	ATF_REQUIRE_EQ(0, networkcmp_fabric_snapshot(client, 1, 1, &snapshot));
	ATF_CHECK_EQ(NETWORKCMP_FABRIC_SNAPSHOT_EXPECTED, snapshot->ports[0].state);
	ATF_CHECK_EQ(0, snapshot->ports[0].plug_gen);
	ATF_CHECK_EQ(0, snapshot->ports[0].instance_uuid[0]);
	networkcmp_fabric_snapshot_free(snapshot);
	fake_service_fabric_snapshot(FAKE_SNAPSHOT_EMPTY);
	ATF_REQUIRE_EQ(0, networkcmp_fabric_snapshot(client, 0, 0, &snapshot));
	ATF_CHECK_EQ(0, snapshot->nnetworks);
	ATF_CHECK_EQ(0, snapshot->nports);
	ATF_CHECK(snapshot->networks == NULL && snapshot->ports == NULL);
	ATF_CHECK(snapshot->high_watermark != 0);
	networkcmp_fabric_snapshot_free(snapshot);
	networkcmp_fabric_snapshot_free(NULL);
	networkcmp_fabric_client_close(client);
}

ATF_TC_WITHOUT_HEAD(fabric_snapshot_inconsistent_page);
ATF_TC_BODY(fabric_snapshot_inconsistent_page, tc)
{
	struct networkcmp_fabric_client *client;
	struct networkcmp_fabric_snapshot sentinel, *snapshot;
	unsigned mode;

	for (mode = FAKE_SNAPSHOT_CHANGED_ID; mode <= FAKE_SNAPSHOT_BAD_UUID; mode++) {
		fake_service_reset();
		fake_service_fabric_snapshot(mode);
		ATF_REQUIRE_EQ(0, networkcmp_fabric_client_open(&client));
		snapshot = &sentinel;
		ATF_CHECK_ERRNO(EPROTO, networkcmp_fabric_snapshot(client, 1, 1, &snapshot) == -1);
		ATF_REQUIRE(snapshot == &sentinel);
		/* No partial result, and this malformed session is terminal. */
		ATF_CHECK_ERRNO(EPROTO, networkcmp_fabric_snapshot(client, 1, 1, &snapshot) == -1);
		ATF_REQUIRE(snapshot == &sentinel);
		networkcmp_fabric_client_close(client);
	}
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, shared_open_close_reopen);
	ATF_TP_ADD_TC(tp, concurrent_calls);
	ATF_TP_ADD_TC(tp, fork_rejects_inherited_handle);
	ATF_TP_ADD_TC(tp, peer_death_is_terminal);
	ATF_TP_ADD_TC(tp, malformed_reply_is_terminal);
	ATF_TP_ADD_TC(tp, fabric_port_client);
	ATF_TP_ADD_TC(tp, fabric_get_port_states);
	ATF_TP_ADD_TC(tp, fabric_watch_cursor);
	ATF_TP_ADD_TC(tp, fabric_snapshot_reassembly);
	ATF_TP_ADD_TC(tp, fabric_snapshot_inconsistent_page);
	return (atf_no_error());
}
