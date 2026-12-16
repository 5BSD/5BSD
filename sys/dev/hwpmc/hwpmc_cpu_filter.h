/* SPDX-License-Identifier: BSD-2-Clause */
#ifndef _HWPMC_CPU_FILTER_H_
#define _HWPMC_CPU_FILTER_H_
/* Caller provides sys/pmc.h and bool. No hardware or scheduler side effects. */
static inline bool
pmc_cpu_filter_matches(const uint64_t *mask, unsigned cpu)
{
	return (mask == NULL || (cpu < PMC_CPUFILTER_MAXCPU &&
	    (mask[cpu / 64] & (1ULL << (cpu % 64))) != 0));
}
static inline bool
pmc_cpu_filter_valid(const uint64_t *mask, unsigned maxcpu)
{
	bool any = false;
	unsigned cpu;
	if (mask == NULL)
		return (false);
	for (cpu = 0; cpu < PMC_CPUFILTER_MAXCPU; cpu++) {
		if (!pmc_cpu_filter_matches(mask, cpu))
			continue;
		if (cpu >= maxcpu)
			return (false);
		any = true;
	}
	return (any);
}
#endif
