/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
#include <errno.h>
#include "fabric_budget.h"

int
fabric_pf_budget(uint64_t units, uint64_t host_reserve, uint64_t threads,
    uint64_t bound_units_max, const uint64_t *stack_limits, size_t nlabels,
    uint64_t states, uint64_t *reserved)
{
	uint64_t available, used, charge;
	size_t i;

	if (reserved == NULL || (nlabels != 0 && stack_limits == NULL) ||
	    units == 0 || bound_units_max == 0 || threads == 0)
		return (EINVAL);
	if (host_reserve > units)
		return (ENOSPC);
	available = units - host_reserve;
	if (threads > available)
		return (ENOSPC);
	if (states > available - threads)
		return (ENOSPC);
	used = threads + states;
	for (i = 0; i < nlabels; i++) {
		/* Check against the remaining space before multiplying. */
		if (stack_limits[i] > (available - used) / bound_units_max)
			return (ENOSPC);
		charge = stack_limits[i] * bound_units_max;
		used += charge;
	}
	*reserved = used;
	return (0);
}
