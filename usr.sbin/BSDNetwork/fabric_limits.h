/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
#ifndef BSDNETWORK_FABRIC_LIMITS_H
#define BSDNETWORK_FABRIC_LIMITS_H
#include <stdint.h>
struct sysctlcmp_client;
struct networkcmp_config;
struct fabric_limits {
	uint32_t units, bound_units_max, cpus;
	uint64_t reserved;
};
/*
 * Read the current host limits through an already acquired Sysctl session and
 * validate the configured PF reservation. Return 0 or errno; leave output
 * untouched on error. No constant fallback when a kernel/provider lacks a key.
 *
 * Call before startup and resource-creating operations; compare successful
 * observations to log changed host limits. Reads do not freeze tunables: PF's
 * kernel cap still governs every bind, including changes after this check.
 * The caller must stop admission on a failed recheck. No polling is needed.
 */
int fabric_limits_read(struct sysctlcmp_client *, const struct networkcmp_config *,
    struct fabric_limits *);
#endif
