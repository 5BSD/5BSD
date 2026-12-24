/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
#include <errno.h>
#include <sysctlcmp.h>
#include "config.h"
#include "fabric_limits.h"

static int
read_scalar(struct sysctlcmp_client *client, const char *name, void *value,
    size_t size)
{
	size_t length = size;

	if (sysctlcmp_get(client, name, value, &length) == -1)
		return (errno != 0 ? errno : EIO);
	return (length == size ? 0 : EPROTO);
}

int
fabric_limits_read(struct sysctlcmp_client *client,
    const struct networkcmp_config *config, struct fabric_limits *out)
{
	struct fabric_limits candidate = {0};
	unsigned int units, bound;
	int cpus, error;

	if (client == NULL || config == NULL || out == NULL)
		return (EINVAL);
	error = read_scalar(client, "net.pf.units_max", &units, sizeof(units));
	if (error != 0)
		return (error);
	error = read_scalar(client, "kern.smp.cpus", &cpus, sizeof(cpus));
	if (error != 0)
		return (error);
	/* Read the mutable bound last; all checks below use this observation. */
	error = read_scalar(client, "net.pf.bound_units_max", &bound, sizeof(bound));
	if (error != 0)
		return (error);
	if (units == 0 || bound == 0 || bound > units || cpus <= 0)
		return (EPROTO);
	candidate.units = units;
	candidate.bound_units_max = bound;
	candidate.cpus = (uint32_t)cpus;
	error = networkcmp_config_pf_budget(config, units, bound,
	    candidate.cpus, &candidate.reserved);
	if (error != 0)
		return (error);
	*out = candidate;
	return (0);
}
