/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
#include <atf-c.h>
#include <errno.h>
#include <string.h>
#include <sysctlcmp.h>
#include "config.h"
#include "fabric_limits.h"

/* Only the Sysctl transport is replaced; no host kernel reads or writes. */
struct sysctlcmp_client { int unused; };
static struct sysctlcmp_client client;
static unsigned int units = 1023, bound = 64;
static int cpus = 16, fail_call, short_call, calls, failure;

int
sysctlcmp_get(struct sysctlcmp_client *c, const char *name, void *out, size_t *len)
{
	const void *value;
	size_t size;

	ATF_REQUIRE(c == &client);
	calls++;
	if (calls == fail_call) {
		errno = failure;
		return (-1);
	}
	if (strcmp(name, "net.pf.units_max") == 0) {
		ATF_CHECK_EQ(1, calls);
		value = &units; size = sizeof(units);
	} else if (strcmp(name, "kern.smp.cpus") == 0) {
		ATF_CHECK_EQ(2, calls);
		value = &cpus; size = sizeof(cpus);
	} else {
		ATF_REQUIRE_STREQ("net.pf.bound_units_max", name);
		ATF_CHECK_EQ(3, calls);
		value = &bound; size = sizeof(bound);
	}
	ATF_REQUIRE_EQ(size, *len);
	memcpy(out, value, size);
	*len = calls == short_call ? size - 1 : size;
	return (0);
}

static void
setup(struct networkcmp_config *config)
{
	units = 1023; bound = 64; cpus = 16;
	calls = fail_call = short_call = 0;
	failure = ENOENT;
	ATF_REQUIRE_EQ(0, networkcmp_config_parse(
	    "clients {a {pf_stack=true;} b {pf_stack=true;}}", config));
}

ATF_TC_WITHOUT_HEAD(current_limits);
ATF_TC_BODY(current_limits, tc)
{
	struct networkcmp_config config;
	struct fabric_limits limits;

	(void)tc;
	setup(&config);
	ATF_REQUIRE_EQ(0, fabric_limits_read(&client, &config, &limits));
	ATF_CHECK_EQ(1023, limits.units);
	ATF_CHECK_EQ(64, limits.bound_units_max);
	ATF_CHECK_EQ(16, limits.cpus);
	ATF_CHECK_EQ(528, limits.reserved);
	ATF_CHECK_EQ(3, calls);
	bound = 128;
	calls = 0;
	ATF_CHECK_EQ(ENOSPC, fabric_limits_read(&client, &config, &limits));
	ATF_CHECK_EQ(64, limits.bound_units_max);
	bound = 32;
	calls = 0;
	ATF_REQUIRE_EQ(0, fabric_limits_read(&client, &config, &limits));
	ATF_CHECK_EQ(32, limits.bound_units_max);
	ATF_CHECK_EQ(272, limits.reserved);
}

ATF_TC_WITHOUT_HEAD(fail_closed);
ATF_TC_BODY(fail_closed, tc)
{
	struct networkcmp_config config;
	struct fabric_limits limits, unchanged;
	int i;

	(void)tc;
	memset(&limits, 0xa5, sizeof(limits));
	memcpy(&unchanged, &limits, sizeof(limits));
	for (i = 1; i <= 3; i++) {
		setup(&config); fail_call = i;
		ATF_CHECK_EQ(ENOENT, fabric_limits_read(&client, &config, &limits));
		ATF_CHECK_EQ(0, memcmp(&limits, &unchanged, sizeof(limits)));
		setup(&config); short_call = i;
		ATF_CHECK_EQ(EPROTO, fabric_limits_read(&client, &config, &limits));
		ATF_CHECK_EQ(0, memcmp(&limits, &unchanged, sizeof(limits)));
	}
	setup(&config); fail_call = 1; failure = EACCES;
	ATF_CHECK_EQ(EACCES, fabric_limits_read(&client, &config, &limits));
	setup(&config); units = 0;
	ATF_CHECK_EQ(EPROTO, fabric_limits_read(&client, &config, &limits));
	setup(&config); bound = 0;
	ATF_CHECK_EQ(EPROTO, fabric_limits_read(&client, &config, &limits));
	setup(&config); bound = 1024;
	ATF_CHECK_EQ(EPROTO, fabric_limits_read(&client, &config, &limits));
	setup(&config); cpus = 0;
	ATF_CHECK_EQ(EPROTO, fabric_limits_read(&client, &config, &limits));
	setup(&config); cpus = -1;
	ATF_CHECK_EQ(EPROTO, fabric_limits_read(&client, &config, &limits));
	ATF_CHECK_EQ(EINVAL, fabric_limits_read(NULL, &config, &limits));
	ATF_CHECK_EQ(EINVAL, fabric_limits_read(&client, NULL, &limits));
	ATF_CHECK_EQ(EINVAL, fabric_limits_read(&client, &config, NULL));
	ATF_CHECK_EQ(0, memcmp(&limits, &unchanged, sizeof(limits)));
}
ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, current_limits);
	ATF_TP_ADD_TC(tp, fail_closed);
	return (atf_no_error());
}
