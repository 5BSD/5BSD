/* SPDX-License-Identifier: BSD-2-Clause */
/* Execute the production LBR register lifecycle without privileged instructions. */
#ifdef NDEBUG
#undef NDEBUG
#endif
#include <sys/param.h>
#include <sys/pmc.h>
#include <dev/hwpmc/hwpmc_amd.h>
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <dev/hwpmc/hwpmc_ibs_rate.h>
#define MSR_DEBUGCTLMSR 0x1d9
struct pmc {
 unsigned pm_flags;
 enum pmc_mode mode;
 struct { struct { unsigned pm_amd_lbr_select; } pm_amd; } pm_md;
};
#define PMC_TO_MODE(p) ((p)->mode)
struct pmc_hw { struct pmc *phw_pmc; };
struct amd_cpu {
 struct pmc_hw *pc_amdpmcs;
 volatile bool pc_lbr_running;
 uint64_t pc_lbr_debugctl, pc_lbr_select, pc_lbr_extn;
 uint64_t pc_lbr_period, pc_lbr_nextperiod;
};
static struct pmc_hw row;
static struct amd_cpu state = { .pc_amdpmcs = &row }, *amd_pcpu[] = { &state };
static unsigned amd_lbr_depth, writes, reset_writes;
static uint8_t pmc_system_switch_active;
#define DPCPU_SET(name, value) ((name) = (value))
static uint64_t debugctl, selectctl, extn, status, branches[64];
static bool check_reset;
static uint64_t *reg(unsigned msr)
{
 if (msr == MSR_DEBUGCTLMSR) return &debugctl;
 if (msr == AMD_LBR_SELECT) return &selectctl;
 if (msr == AMD_DEBUG_EXTN_CTL) return &extn;
 if (msr == AMD_PMC_GLOBAL_STATUS_CLR) return &status;
 assert(msr >= AMD_LBR_FROM && msr < AMD_LBR_FROM + 2 * amd_lbr_depth);
 return &branches[msr - AMD_LBR_FROM];
}
static uint64_t rdmsr(unsigned msr) { return *reg(msr); }
static void wrmsr(unsigned msr, uint64_t value)
{
 writes++;
 if (msr == AMD_DEBUG_EXTN_CTL && (value & AMD_LBR_V2_ENABLE))
  assert(!state.pc_lbr_running); /* NMI cannot stop an unfinished restart. */
 if (check_reset && msr >= AMD_LBR_FROM && msr < AMD_LBR_FROM + 64) {
  /* An NMI at any clear boundary must see capture disabled. */
  assert(!state.pc_lbr_running && !(extn & AMD_LBR_V2_ENABLE));
  assert(value == 0);
  reset_writes++;
 }
 *reg(msr) = value;
}
static pmc_value_t mock_counter;
static int mock_write_error;
static int amd_read_pmc(int cpu, int ri, struct pmc *pm, pmc_value_t *value)
{
 assert(cpu == 0 && ri == 0 && pm != NULL); *value = mock_counter; return 0;
}
static int amd_write_pmc(int cpu, int ri, struct pmc *pm, pmc_value_t value)
{
 assert(cpu == 0 && ri == 0 && pm != NULL);
 if (mock_write_error) return EIO;
 mock_counter = value; return 0;
}
#include <dev/hwpmc/hwpmc_lbr_runtime.h>
static void
rate_windows(void)
{
 struct amd_lbr_rate_window w = {0};
 uint64_t remaining, period, next;
 /* An excessive remainder may shrink, but elapsed events remain weighted. */
 remaining = period = next = 77;
 assert(amd_lbr_rate_rebase(900000, 1000000, 50000, 4096, UINT32_MAX,
     &remaining, &period, &next));
 assert(remaining == 50000 && period == 150000 && next == 50000);
 /* Without excessive remainder, preserve the interval and all outputs. */
 remaining = period = next = 77;
 assert(!amd_lbr_rate_rebase(400000, 1000000, 50000, 4096, UINT32_MAX,
     &remaining, &period, &next));
 assert(remaining == 77 && period == 77 && next == 77);
 assert(!amd_lbr_rate_rebase(1000001, 1000000, 50000, 4096, UINT32_MAX,
     &remaining, &period, &next));
 assert(!amd_lbr_rate_rebase(900000, 1000000, 4095, 4096, UINT32_MAX,
     &remaining, &period, &next));
 assert(!amd_lbr_rate_rebase(UINT64_MAX, UINT64_MAX, UINT64_MAX / 8 + 1,
     1, UINT64_MAX, &remaining, &period, &next));
 /* Two active slices, including a pause, accumulate toward the target. */
 amd_lbr_rate_begin(&w, 0, 1000, 100000, 100000, 1000000, 2, 7);
 assert(!amd_lbr_rate_observe(&w, 0, 6000, 90000, 100000, 1000000, 2, 7, 100, 4096, UINT32_MAX));
 amd_lbr_rate_begin(&w, 0, 500000, 90000, 100000, 1000000, 2, 7);
 assert(amd_lbr_rate_observe(&w, 0, 505000, 79992, 100000, 1000000, 2, 7, 100, 4096, UINT32_MAX));
 assert(w.candidate == 90001); /* no IBS-specific 16-event rounding */
 /* A new CPU, clock generation or overflow cannot inherit observations. */
 amd_lbr_rate_begin(&w, 1, 506000, 80000, 100000, 1000000, 2, 7);
 assert(w.valid && w.candidate == 0 && w.elapsed == 0);
 assert(!amd_lbr_rate_observe(&w, 1, 516000, 70000, 100000, 1000000, 3, 7, 100, 4096, UINT32_MAX));
 assert(!w.valid);
 amd_lbr_rate_begin(&w, 1, 520000, 80000, 100000, 1000000, 3, 8);
 assert(!amd_lbr_rate_observe(&w, 1, 530000, 81000, 100000, 1000000, 3, 8, 100, 4096, UINT32_MAX));
 assert(!w.valid); /* count moved backwards or was reloaded */
 amd_lbr_rate_begin(&w, 1, 540000, 80000, 100000, 1000000, 3, 8);
 assert(!amd_lbr_rate_observe(&w, 1, 550000, 80000, 100000, 1000000, 3, 8, 100, 4096, UINT32_MAX));
 assert(w.valid && w.candidate == 0 && w.elapsed == 10000); /* no events */
 assert(!amd_lbr_rate_observe(&w, 1, 560000, 70000, 100000, 1000000, 3, 9, 100, 4096, UINT32_MAX));
 assert(!w.valid); /* overflow invalidates the whole slice */
}

int main(void)
{
 struct pmc pm = { .pm_flags = PMC_F_LBR, .mode = PMC_MODE_SS };
 rate_windows();
 pmc_value_t remaining, period, next;
 assert(amd_lbr_sampling_paired(&pm));
 assert(amd_lbr_set_period(0, &pm, AMD_LBR_PERIOD_MAX) == 0);
 assert(amd_lbr_set_period(0, &pm, AMD_LBR_PERIOD_MAX + 1) == EINVAL);
 assert(amd_lbr_set_period(1, &pm, 4096) == EINVAL);
 assert(amd_lbr_write_sampling(0, 0, &pm, 50000, 150000, 50000) == 0);
 assert(amd_lbr_read_sampling(0, 0, &pm, &remaining, &period, &next) == 0);
 assert(remaining == 50000 && period == 150000 && next == 50000);
 assert(amd_lbr_write_sampling(0, 0, &pm, 150001, 150000, 0) == EINVAL);
 assert(amd_lbr_write_sampling(0, 0, &pm, 1, 150000, AMD_LBR_PERIOD_MAX + 1) == EINVAL);
 mock_write_error = 1;
 assert(amd_lbr_write_sampling(0, 0, &pm, 1, 4096, 0) == EIO);
 assert(state.pc_lbr_period == 150000 && state.pc_lbr_nextperiod == 50000);
 mock_write_error = 0; pm.pm_flags = 0;
 assert(!amd_lbr_sampling_paired(&pm));
 assert(amd_lbr_write_sampling(0, 0, &pm, 1, 4096, 0) == EINVAL);
 pm.pm_flags = PMC_F_LBR;
 assert(!amd_lbr_sample_fits(16, 32, false));
 assert(amd_lbr_sample_fits(16, 33, false));
 assert(!amd_lbr_sample_fits(16, 33, true));
 assert(amd_lbr_sample_fits(16, 34, true));
 assert(!amd_lbr_sample_fits(AMD_LBR_MAX + 1, UINT_MAX, false));
 pm.pm_md.pm_amd.pm_amd_lbr_select = AMD_LBR_RETURN;
 row.phw_pmc = &pm;
 for (amd_lbr_depth = 16; amd_lbr_depth <= 32; amd_lbr_depth += 16) {
  debugctl = 0x20; selectctl = 0x80; extn = 0x10;
  amd_lbr_start(0, &pm);
  assert(pmc_system_switch_active);
  assert(state.pc_lbr_running && extn == (0x10 | AMD_LBR_V2_ENABLE));
  assert(debugctl == (0x20 | AMD_LBR_FREEZE_ON_PMI));
  assert(selectctl == (AMD_LBR_SUPPRESS_KERNEL | AMD_LBR_SUPPRESS_FAR | AMD_LBR_RETURN));
  for (unsigned i = 0; i < 2 * amd_lbr_depth; i++) branches[i] = i + 1;
  reset_writes = 0; check_reset = true;
  amd_lbr_switch_system(0);
  check_reset = false;
  assert(reset_writes == 2 * amd_lbr_depth && state.pc_lbr_running);
  assert(pmc_system_switch_active);
  for (unsigned i = 0; i < 2 * amd_lbr_depth; i++) assert(branches[i] == 0);
  assert(state.pc_lbr_debugctl == 0x20 && state.pc_lbr_select == 0x80 && state.pc_lbr_extn == 0x10);
  unsigned before = writes;
  pm.mode = PMC_MODE_TS; amd_lbr_switch_system(0); assert(writes == before);
  pm.mode = PMC_MODE_SS; pm.pm_flags = 0; amd_lbr_switch_system(0); assert(writes == before);
  pm.pm_flags = PMC_F_LBR; row.phw_pmc = NULL; amd_lbr_switch_system(0); assert(writes == before);
  row.phw_pmc = &pm;
  amd_lbr_stop(0);
  assert(!pmc_system_switch_active);
  assert(!state.pc_lbr_running && debugctl == 0x20 && selectctl == 0x80 && extn == 0x10);
  before = writes; amd_lbr_switch_system(0); assert(writes == before);
  /* Restart after backpressure saves the restored owner-independent state. */
  amd_lbr_start(0, &pm); amd_lbr_start(0, &pm); amd_lbr_stop(0);
  assert(debugctl == 0x20 && selectctl == 0x80 && extn == 0x10);
  assert(!pmc_system_switch_active);
  pm.mode = PMC_MODE_TS;
  amd_lbr_start(0, &pm);
  assert(state.pc_lbr_running && !pmc_system_switch_active);
  amd_lbr_stop(0);
  assert(!pmc_system_switch_active);
  pm.mode = PMC_MODE_SS;
 }
 puts("LBR runtime mock checks passed");
 return 0;
}
