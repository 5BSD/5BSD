/* SPDX-License-Identifier: BSD-2-Clause */
#ifndef _X86_TSC_FREQUENCY_RUNTIME_H_
#define _X86_TSC_FREQUENCY_RUNTIME_H_

/* The caller serializes writers before entering this update. */
static inline void
tsc_frequency_write(uint64_t frequency, uint64_t *tc_frequency, unsigned shift)
{

	atomic_add_64(&tsc_freq_generation, 1);
	atomic_store_rel_64(&tsc_freq, frequency);
	atomic_store_rel_64(tc_frequency, frequency >> shift);
	atomic_add_64(&tsc_freq_generation, 1);
}

/* A bounded, NMI-safe read: never wait for an interrupted writer. */
static inline int
tsc_frequency_read(uint64_t *frequency, uint64_t *epoch)
{
	uint64_t first, value, last;

	first = atomic_load_acq_64(&tsc_freq_generation);
	if ((first & 1) != 0)
		return (0);
	value = atomic_load_acq_64(&tsc_freq);
	last = atomic_load_acq_64(&tsc_freq_generation);
	if (first != last || value == 0)
		return (0);
	*frequency = value;
	*epoch = first;
	return (1);
}
#endif
