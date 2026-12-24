/* SPDX-License-Identifier: BSD-2-Clause */
#ifndef BSDTRACE_SAMPLE_OPTIONS_H
#define BSDTRACE_SAMPLE_OPTIONS_H
#include <stdbool.h>
#include <stdint.h>
#define SAMPLE_EVENT_SIZE 256
/* CPU field in hwpmc IDs is 12 bits. */
#define SAMPLE_CPU_MAX 4096
#define SAMPLE_BACKEND_OP 0x01u
#define SAMPLE_BACKEND_FETCH 0x02u
#define SAMPLE_BACKEND_LBR 0x04u
#define SAMPLE_BACKEND_IBS (SAMPLE_BACKEND_OP | SAMPLE_BACKEND_FETCH)
#define SAMPLE_BACKEND_ALL (SAMPLE_BACKEND_IBS | SAMPLE_BACKEND_LBR)
bool sample_ibs_erratum_1285(unsigned family, unsigned model, unsigned stepping);
unsigned sample_period_backends(uint64_t);
const char *sample_choose_backend(unsigned, unsigned);
const char *sample_choose_backend_for(unsigned, unsigned, unsigned);
const char *sample_choose_backend_privilege(unsigned, unsigned, unsigned,
    const char *, bool);
const char *sample_cpus(const char *, int *, unsigned, unsigned *);
struct sample_options {
 const char *backend, *count_mode, *randomize, *privilege, *event, *branches;
 uint64_t period;
 unsigned load_latency, fetch_latency, frequency;
 bool l3_miss, streaming_stores, software_filter, callchain, ibs_watchdog;
};
/* Pure validation: no driver access, allocation or changes to hardware. */
const char *sample_event(const struct sample_options *, unsigned, unsigned,
    char [SAMPLE_EVENT_SIZE]);
#endif
