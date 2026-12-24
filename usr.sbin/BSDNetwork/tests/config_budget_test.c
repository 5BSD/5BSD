/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
#include <atf-c.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "config.h"

ATF_TC_WITHOUT_HEAD(parse_and_budget);
ATF_TC_BODY(parse_and_budget, tc)
{
	struct networkcmp_config config;
	uint64_t reserved = 99;

	(void)tc;
	ATF_REQUIRE_EQ(0, networkcmp_config_parse(
	    "stack_max=4; pf_stack_per_session=3;"
	    "fabric { enabled=true; threads=0; pf_host_reserve=64; }"
	    "clients { a {stack=true; pf_stack=true;}"
	    " b {pf_stack=true;} c {stack=true;} d {} }", &config));
	ATF_CHECK_EQ(3, config.pf_stack_per_session);
	ATF_CHECK_EQ(4, config.nclients);
	ATF_CHECK(config.clients[0].stack);
	ATF_CHECK(config.clients[0].pf_stack);
	ATF_CHECK(!config.clients[1].stack);
	ATF_CHECK(!config.clients[2].pf_stack);
	ATF_CHECK(!config.clients[3].stack);
	ATF_CHECK(!config.clients[3].pf_stack);
	ATF_REQUIRE_EQ(0, networkcmp_config_pf_budget(&config, 584, 63,
	    16, &reserved));
	ATF_CHECK_EQ(520, reserved);
	reserved = 99;
	ATF_CHECK_EQ(ENOSPC, networkcmp_config_pf_budget(&config, 584, 64,
	    16, &reserved));
	ATF_CHECK_EQ(99, reserved);
	ATF_CHECK_EQ(EINVAL, networkcmp_config_pf_budget(&config, 584, 63,
	    0, &reserved));
	config.fabric_threads = 8;
	ATF_REQUIRE_EQ(0, networkcmp_config_pf_budget(&config, 584, 63,
	    0, &reserved));
	ATF_CHECK_EQ(512, reserved);
}

ATF_TC_WITHOUT_HEAD(openstates_budget);
ATF_TC_BODY(openstates_budget, tc)
{
	struct networkcmp_config config;
	uint64_t reserved = 77;

	(void)tc;
	ATF_REQUIRE_EQ(0, networkcmp_config_parse(
	    "fabric {threads=16; pf_host_reserve=64;}"
	    "clients {a {pf_stack=true; pf_states_max=7;}"
	    " b {pf_states_max=13;} c {} d {pf_states_max=0;}}", &config));
	ATF_CHECK_EQ(7, config.clients[0].pf_states_max);
	ATF_CHECK_EQ(13, config.clients[1].pf_states_max);
	ATF_CHECK_EQ(0, config.clients[2].pf_states_max);
	ATF_CHECK(!config.clients[2].pf_states_configured);
	ATF_CHECK(config.clients[3].pf_states_configured);
	ATF_REQUIRE_EQ(0, networkcmp_config_pf_budget(&config, 352, 63,
	    0, &reserved));
	ATF_CHECK_EQ(288, reserved);
	reserved = 77;
	ATF_CHECK_EQ(ENOSPC, networkcmp_config_pf_budget(&config, 351, 63,
	    0, &reserved));
	ATF_CHECK_EQ(77, reserved);
	/* Do not silently accept unenforced policy, including explicit zero. */
	ATF_REQUIRE_EQ(0, networkcmp_config_parse(
	    "clients {a {pf_states_max=0;}}", &config));
	ATF_CHECK_EQ(EOPNOTSUPP, networkcmp_config_runtime_supported(&config));
	ATF_REQUIRE_EQ(0, networkcmp_config_parse(
	    "clients {a {pf_states_max=4294967295;}"
	    " b {pf_states_max=4294967295;}}", &config));
	ATF_REQUIRE_EQ(0, networkcmp_config_pf_budget(&config, UINT64_MAX, 1,
	    1, &reserved));
	ATF_CHECK_EQ(UINT64_C(8589934591), reserved);
}

ATF_TC_WITHOUT_HEAD(reject_invalid);
ATF_TC_BODY(reject_invalid, tc)
{
	static const char *bad[] = {
	    "default {pf_states_max=1;}",
	    "clients {a {pf_states_max=-1;}}",
	    "clients {a {pf_states_max=4294967296;}}",
	    "clients {a {pf_states_max=true;}}",
	    "clients {a {pf_states_max=1.5;}}",
	    "clients {a {pf_states_max=\"1\";}}",
	    "clients {a {pf_states_max=1; pf_states_max=2;}}",
	    "stack_max=0;", "stack_max=-1;", "stack_max=4294967296;",
	    "stack_max=true;", "stack_max=1.5;", "stack_max=\"4\";",
	    "pf_stack_per_session=0;", "pf_stack_per_session=-1;",
	    "fabric=true;", "fabric {enabled=1;}",
	    "fabric {threads=-1;}", "fabric {threads=4294967296;}",
	    "fabric {pf_host_reserve=-1;}", "fabric {pf_host_reserve=false;}",
	    "fabric {threads=1; threads=2;}", "fabric {unknown=1;}",
	    "default {stack=true;}", "default {pf_stack=true;}",
	    "clients {a {stack=1;}}", "clients {a {pf_stack=\"true\";}}",
	    "clients {a {pf_stack=true; pf_stack=false;}}",
	    "stack_max=4; stack_max=5;"
	};
	struct networkcmp_config config, empty = {0};
	size_t i;

	(void)tc;
	for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
		memset(&config, 0xff, sizeof(config));
		ATF_REQUIRE_MSG(networkcmp_config_parse(bad[i], &config) == -1,
		    "accepted invalid configuration %zu", i);
		ATF_CHECK_EQ(0, memcmp(&config, &empty, sizeof(config)));
	}
}

ATF_TC_WITHOUT_HEAD(startup_gate);
ATF_TC_BODY(startup_gate, tc)
{
	struct networkcmp_config config;

	(void)tc;
	ATF_REQUIRE_EQ(0, networkcmp_config_parse("clients {}", &config));
	ATF_CHECK_EQ(NETWORKCMP_STACK_MAX_DEFAULT, config.stack_max);
	ATF_CHECK_EQ(NETWORKCMP_PF_SESSION_DEFAULT, config.pf_stack_per_session);
	ATF_CHECK_EQ(NETWORKCMP_PF_HOST_RESERVE_DEFAULT, config.pf_host_reserve);
	ATF_CHECK_EQ(0, networkcmp_config_runtime_supported(&config));
	ATF_REQUIRE_EQ(0, networkcmp_config_parse(
	    "fabric {enabled=true;}", &config));
	ATF_CHECK_EQ(EOPNOTSUPP, networkcmp_config_runtime_supported(&config));
	ATF_REQUIRE_EQ(0, networkcmp_config_parse(
	    "clients {a {stack=true;}}", &config));
	ATF_CHECK_EQ(EOPNOTSUPP, networkcmp_config_runtime_supported(&config));
	ATF_REQUIRE_EQ(0, networkcmp_config_parse(
	    "clients {a {pf_stack=true;}}", &config));
	ATF_CHECK_EQ(EOPNOTSUPP, networkcmp_config_runtime_supported(&config));
	ATF_CHECK_EQ(EINVAL, networkcmp_config_runtime_supported(NULL));
}

ATF_TC_WITHOUT_HEAD(mappings);
ATF_TC_BODY(mappings, tc)
{
	struct networkcmp_config config;
	const struct networkcmp_config_physnet *net;

	(void)tc;
	ATF_REQUIRE_EQ(0, networkcmp_config_parse(
	    "fabric {roles {agent=\"agent\"; compute=\"compute\";"
	    " hypervisor=\"hypervisor\";} physnets {"
	    " vlan {interface=\"ix0\"; vlan_range=\"1-4094\";}"
	    " flat {flat_bridge=\"bridge0\";} }}", &config));
	ATF_CHECK_EQ(3, config.nroles);
	ATF_CHECK_EQ(NETWORKCMP_FABRIC_ROLE_AGENT,
	    networkcmp_config_fabric_role(&config, "agent"));
	ATF_CHECK_EQ(NETWORKCMP_FABRIC_ROLE_COMPUTE,
	    networkcmp_config_fabric_role(&config, "compute"));
	ATF_CHECK_EQ(NETWORKCMP_FABRIC_ROLE_HYPERVISOR,
	    networkcmp_config_fabric_role(&config, "hypervisor"));
	ATF_CHECK_EQ(NETWORKCMP_FABRIC_ROLE_NONE,
	    networkcmp_config_fabric_role(&config, "unlisted"));
	ATF_CHECK_EQ(NETWORKCMP_FABRIC_ROLE_NONE,
	    networkcmp_config_fabric_role(NULL, "agent"));
	ATF_CHECK_EQ(NETWORKCMP_FABRIC_ROLE_NONE,
	    networkcmp_config_fabric_role(&config, NULL));
	net = networkcmp_config_physnet(&config, "vlan");
	ATF_REQUIRE(net != NULL);
	ATF_CHECK_STREQ("ix0", net->interface);
	ATF_CHECK_EQ(1, net->vlan_lo);
	ATF_CHECK_EQ(4094, net->vlan_hi);
	net = networkcmp_config_physnet(&config, "flat");
	ATF_REQUIRE(net != NULL);
	ATF_CHECK_STREQ("bridge0", net->flat_bridge);
	ATF_CHECK_EQ(0, net->vlan_lo);
	ATF_CHECK(networkcmp_config_physnet(&config, "absent") == NULL);
	ATF_CHECK(networkcmp_config_physnet(NULL, "flat") == NULL);
	ATF_CHECK(networkcmp_config_physnet(&config, NULL) == NULL);
	/* Inactive mappings grant no service; the startup gate is still closed. */
	ATF_CHECK_EQ(0, networkcmp_config_runtime_supported(&config));
	config.fabric_enabled = true;
	ATF_CHECK_EQ(EOPNOTSUPP, networkcmp_config_runtime_supported(&config));
	ATF_REQUIRE_EQ(0, networkcmp_config_parse("fabric {}", &config));
	ATF_CHECK_EQ(NETWORKCMP_FABRIC_ROLE_NONE,
	    networkcmp_config_fabric_role(&config, "agent"));
	ATF_CHECK(networkcmp_config_physnet(&config, "flat") == NULL);
}

ATF_TC_WITHOUT_HEAD(invalid_mappings);
ATF_TC_BODY(invalid_mappings, tc)
{
	static const char *bad[] = {
	    "roles=true", "roles {a=true;}", "roles {a=\"admin\";}",
	    "roles {a=\"Agent\";}", "roles {a=\"\";}",
	    "roles {a=\"agent\\u0000x\";}",
	    "roles {\"a\\u0000x\"=\"agent\";}",
	    "roles {a=\"agent\"; a=\"compute\";}",
	    "roles {\"bad label\"=\"agent\";}",
	    "physnets=true", "physnets {x=true;}", "physnets {x {}}",
	    "physnets {x {interface=\"ix0\";}}",
	    "physnets {x {flat_bridge=\"\";}}",
	    "physnets {x {flat_bridge=\"bridge0\"; vlan_range=\"1-2\";}}",
	    "physnets {x {interface=\"ix0\"; flat_bridge=\"bridge0\"; vlan_range=\"1-2\";}}",
	    "physnets {x {interface=true; vlan_range=\"1-2\";}}",
	    "physnets {x {interface=\"ix0\"; vlan_range=\"0-2\";}}",
	    "physnets {x {interface=\"ix0\"; vlan_range=\"2-1\";}}",
	    "physnets {x {interface=\"ix0\"; vlan_range=\"1-4095\";}}",
	    "physnets {x {interface=\"ix0\"; vlan_range=\"1\";}}",
	    "physnets {x {interface=\"ix0\"; vlan_range=\"-1-2\";}}",
	    "physnets {x {interface=\"ix0\"; vlan_range=\"1-\";}}",
	    "physnets {x {interface=\"ix0\"; vlan_range=\"1-2x\";}}",
	    "physnets {x {interface=\"ix0\"; vlan_range=\"1 -2\";}}",
	    "physnets {x {interface=\"ix0\"; vlan_range=12;}}",
	    "physnets {x {flat_bridge=\"bridge0\\u0000x\";}}",
	    "physnets {x {flat_bridge=\"bridge0\";} x {flat_bridge=\"bridge1\";}}",
	    "physnets {\"x\\u0000y\" {flat_bridge=\"bridge0\";}}",
	    "physnets {x {flat_bridge=\"bridge0\"; unknown=true;}}"
	};
	struct networkcmp_config config, empty = {0};
	char text[512];
	size_t i;

	(void)tc;
	for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
		ATF_REQUIRE(snprintf(text, sizeof(text), "fabric {%s}", bad[i]) <
		    (int)sizeof(text));
		ATF_REQUIRE_MSG(networkcmp_config_parse(text, &config) == -1,
		    "accepted malformed mapping %zu", i);
		ATF_CHECK_EQ(0, memcmp(&config, &empty, sizeof(config)));
	}
}

ATF_TC_WITHOUT_HEAD(mapping_capacity);
ATF_TC_BODY(mapping_capacity, tc)
{
	struct networkcmp_config config;
	char *text;
	size_t length;
	unsigned i, limit, kind, extra;
	int n;

	(void)tc;
	text = malloc(NETWORKCMP_CONFIG_FILE_MAX + 1);
	ATF_REQUIRE(text != NULL);
	for (kind = 0; kind < 2; kind++) {
		limit = kind == 0 ? NETWORKCMP_CONFIG_CLIENT_MAX :
		    NETWORKCMP_CONFIG_PHYSNET_MAX;
		for (extra = 0; extra < 2; extra++) {
			length = (size_t)snprintf(text, NETWORKCMP_CONFIG_FILE_MAX,
			    "fabric {%s {", kind == 0 ? "roles" : "physnets");
			for (i = 0; i < limit + extra; i++) {
				n = snprintf(text + length,
				    NETWORKCMP_CONFIG_FILE_MAX - length,
				    kind == 0 ? "r%u=\"agent\";" :
				    "p%u {flat_bridge=\"bridge0\";}", i);
				ATF_REQUIRE(n > 0 && (size_t)n <
				    NETWORKCMP_CONFIG_FILE_MAX - length);
				length += (size_t)n;
			}
			ATF_REQUIRE(length + 3 < NETWORKCMP_CONFIG_FILE_MAX);
			memcpy(text + length, "}}", 3);
			if (extra == 0) {
				ATF_REQUIRE_EQ(0, networkcmp_config_parse(text, &config));
				ATF_CHECK_EQ(limit, kind == 0 ? config.nroles : config.nphysnets);
			} else {
				ATF_REQUIRE_ERRNO(E2BIG,
				    networkcmp_config_parse(text, &config) == -1);
				ATF_CHECK_EQ(0, config.nroles);
				ATF_CHECK_EQ(0, config.nphysnets);
			}
		}
	}
	free(text);
}

ATF_TC_WITHOUT_HEAD(settings);
ATF_TC_BODY(settings, tc)
{
	struct networkcmp_config config;
	static const char *bad[] = {
	    "max_networks=0", "max_ports=-1", "max_ports=4294967296",
	    "journal_per_client=0", "journal_per_client=true",
	    "state=123", "state=\"relative/path\"", "state=\"\"",
	    "stack_bridge=false", "stack_bridge=\"\""
	};
	char text[256];
	size_t i;

	(void)tc;
	ATF_REQUIRE_EQ(0, networkcmp_config_parse(
	    "clients { \"org.example.sandboxer\" {stack=true; pf_stack=true;} }"
	    "pf_stack_per_session=4; stack_max=4; fabric { enabled=true;"
	    "roles { \"org.openstack.neutron-5bsd-agent\"=\"agent\";"
	    " \"org.openstack.nova-compute\"=\"compute\";"
	    " \"org.libvirt.libvirtd\"=\"hypervisor\"; }"
	    "physnets {physnet1 {interface=\"ix0\"; vlan_range=\"100-999\";}"
	    " provider {flat_bridge=\"bridge0\";} }"
	    "stack_bridge=\"bridge1\"; pf_host_reserve=64; max_networks=256;"
	    "max_ports=1024; threads=0; state=\"/var/db/bsdnetwork/fabric\";"
	    "journal_per_client=128; }", &config));
	ATF_CHECK_EQ(256, config.max_networks);
	ATF_CHECK_EQ(1024, config.max_ports);
	ATF_CHECK_EQ(128, config.journal_per_client);
	ATF_CHECK_STREQ("bridge1", config.stack_bridge);
	ATF_CHECK_STREQ("/var/db/bsdnetwork/fabric", config.fabric_state);
	ATF_CHECK_EQ(EOPNOTSUPP, networkcmp_config_runtime_supported(&config));
	for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
		ATF_REQUIRE(snprintf(text, sizeof(text), "fabric {%s}", bad[i]) <
		    (int)sizeof(text));
		ATF_REQUIRE_MSG(networkcmp_config_parse(text, &config) == -1,
		    "accepted invalid setting %zu", i);
		ATF_CHECK_EQ(0, config.max_ports);
	}
	ATF_REQUIRE_EQ(0, networkcmp_config_parse("fabric {}", &config));
	ATF_CHECK_EQ(NETWORKCMP_FABRIC_NETWORKS_DEFAULT, config.max_networks);
	ATF_CHECK_EQ(NETWORKCMP_FABRIC_PORTS_DEFAULT, config.max_ports);
	ATF_CHECK_EQ(config.max_ports, config.journal_per_client);
	ATF_CHECK_STREQ("", config.fabric_state);
}

ATF_TC_WITHOUT_HEAD(journal_default);
ATF_TC_BODY(journal_default, tc)
{
	struct networkcmp_config config;
	const char *explicit[] = {
	    "fabric {journal_per_client=7; max_ports=13;}",
	    "fabric {max_ports=13; journal_per_client=7;}"
	};
	size_t i;

	(void)tc;
	networkcmp_config_defaults(&config);
	ATF_CHECK_EQ(config.max_ports, config.journal_per_client);
	ATF_REQUIRE_EQ(0, networkcmp_config_parse("clients {}", &config));
	ATF_CHECK_EQ(config.max_ports, config.journal_per_client);
	ATF_REQUIRE_EQ(0, networkcmp_config_parse("fabric {max_ports=13;}", &config));
	ATF_CHECK_EQ(13, config.journal_per_client);
	for (i = 0; i < sizeof(explicit) / sizeof(explicit[0]); i++) {
		ATF_REQUIRE_EQ(0, networkcmp_config_parse(explicit[i], &config));
		ATF_CHECK_EQ(7, config.journal_per_client);
	}
	ATF_REQUIRE_EQ(0, networkcmp_config_parse(
	    "fabric {max_ports=4294967295;}", &config));
	ATF_CHECK_EQ(UINT32_MAX, config.journal_per_client);
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, parse_and_budget);
	ATF_TP_ADD_TC(tp, openstates_budget);
	ATF_TP_ADD_TC(tp, reject_invalid);
	ATF_TP_ADD_TC(tp, startup_gate);
	ATF_TP_ADD_TC(tp, mappings);
	ATF_TP_ADD_TC(tp, invalid_mappings);
	ATF_TP_ADD_TC(tp, mapping_capacity);
	ATF_TP_ADD_TC(tp, settings);
	ATF_TP_ADD_TC(tp, journal_default);
	return (atf_no_error());
}
