/* SPDX-License-Identifier: BSD-2-Clause */
/* Exercise the production legacy NMI handler with fake counter registers. */
#ifdef NDEBUG
#undef NDEBUG
#endif
#include <sys/types.h>
#include <assert.h>
#include <stdint.h>
#include <stdio.h>

typedef uint64_t pmc_value_t;
struct trapframe { int unused; };
struct pmc {
 int sampling, pm_state;
 struct { uint64_t pm_reloadcount; } pm_sc;
 struct { struct { uint64_t pm_amd_evsel; } pm_amd; } pm_md;
};
struct pmc_hw { struct pmc *phw_pmc; };
struct amd_cpu { struct pmc_hw *pc_amdpmcs; };
struct amd_descr { uint32_t pm_evsel, pm_perfctr; int pm_subclass; };
static struct pmc_hw rows[2];
static struct amd_cpu test_cpu = { .pc_amdpmcs = rows }, *amd_pcpu[] = { &test_cpu };
static struct amd_descr descriptors[] = { { 0, 1, 0 }, { 2, 3, 0 } };
static struct amd_descr *amd_pmcdesc = descriptors;
static int amd_npmcs = 2, ibs_result, overflows[2], processed, nmi_counter;
static uint64_t registers[4];
static struct { int pm_intr_processed, pm_intr_ignored; } pmc_stats;
#define PMC_AMD_SUB_CLASS_CORE 0
#define PMC_AMD_SUB_CLASS_UMC 1
#define PMC_STATE_RUNNING 1
#define PMC_HR 0
#define AMD_PMC_ENABLE 1
#define AMD_PMC_UMC_ENABLE 1
#define PMC_TO_MODE(pm) ((pm)->sampling)
#define PMC_IS_SAMPLING_MODE(mode) (mode)
#define AMD_PMC_HAS_OVERFLOWED(i) (overflows[i])
#define AMD_RELOAD_COUNT_TO_PERFCTR_VALUE(v) (-(v))
#define min(a,b) ((a) < (b) ? (a) : (b))
#define DPCPU_GET(v) (v)
#define DPCPU_SET(v,x) ((v) = (x))
#define KASSERT(c,m) assert(c)
#define PMCDBG1(a,b,c,d,e) ((void)0)
#define PMCDBG3(a,b,c,d,e,f,g) ((void)0)
#define counter_u64_add(c,v) ((c) += (v))
static int pmc_cpu_max(void) { return 1; }
static int pmc_ibs_intr(struct trapframe *tf) { (void)tf; return ibs_result; }
static uint64_t rdmsr(unsigned reg) { return registers[reg]; }
static void wrmsr(unsigned reg, uint64_t value) { registers[reg] = value; }
static int pmc_process_interrupt(int ring, struct pmc *pm, struct trapframe *tf)
{ (void)ring; (void)pm; (void)tf; processed++; return 0; }
static int curcpu;
#include <dev/hwpmc/hwpmc_amd_legacy_runtime.h>

int
main(void)
{
 struct trapframe tf = {0};
 struct pmc pm = { .sampling = 1, .pm_state = PMC_STATE_RUNNING,
     .pm_sc.pm_reloadcount = 100, .pm_md.pm_amd.pm_amd_evsel = 1 };
 rows[0].phw_pmc = &pm; registers[0] = 1;
 /* Both sources must be serviced; the core counter is reloaded and restarted. */
 ibs_result = 1; overflows[0] = 1;
 assert(amd_intr(&tf) == 1 && processed == 1 && registers[1] == (uint64_t)-100 && registers[0] == 1);
 assert(nmi_counter == 1 && pmc_stats.pm_intr_processed == 1);
 /* An IBS-only NMI must not consume the owed core NMI credit. */
 overflows[0] = 0;
 assert(amd_intr(&tf) == 1 && nmi_counter == 1 && processed == 1);
 ibs_result = 0;
 assert(amd_intr(&tf) == 1 && nmi_counter == 0);
 assert(amd_intr(&tf) == 0 && pmc_stats.pm_intr_ignored == 1);
 /* A core-only overflow still follows the normal reload path. */
 overflows[0] = 1; assert(amd_intr(&tf) == 1 && processed == 2);
 puts("Legacy AMD shared interrupt checks passed");
 return 0;
}
