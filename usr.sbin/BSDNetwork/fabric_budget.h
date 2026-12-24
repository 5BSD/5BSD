/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
#ifndef BSDNETWORK_FABRIC_BUDGET_H
#define BSDNETWORK_FABRIC_BUDGET_H
#include <stddef.h>
#include <stdint.h>

/*
 * Section 5.3 and revision 1.3a R4-Q2 reservation arithmetic. Inputs are the
 * resolved configuration and current kernel limits, never client request fields.
 * stack_limits contains one stack_max for each label permitted pf_stack;
 * labels without that permission do not contribute. threads is resolved
 * (configuration zero has already become the logical CPU count).
 *
 * Return 0 and publish the reserved count, or an errno with output unchanged.
 * The caller must refuse startup/reconfiguration on error and recheck when
 * the host changes bound_units_max. This calculation does not enforce live
 * stack ownership/counts or issuance limits. states is the sum of explicit
 * per-label OpenStates allowances, charged independently of stack units.
 * Descriptor-lifetime accounting remains required before runtime admission.
 */
int fabric_pf_budget(uint64_t units, uint64_t host_reserve,
    uint64_t threads, uint64_t bound_units_max,
    const uint64_t *stack_limits, size_t nlabels, uint64_t states,
    uint64_t *reserved);
#endif
