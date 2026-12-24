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
#include <dev/hwpmc/hwpmc_lbr_rate.h>
#define MSR_DEBUGCTLMSR 0x1d9
struct pmc {
 unsigned pm_flags;
 enum pmc_mode mode;
 struct { struct { unsigned pm_amd_lbr_select, pm_amd_lbr_target_hz; uint64_t pm_amd_lbr_min_period; } pm_amd; } pm_md;
};
#define PMC_TO_MODE(p) ((p)->mode)
struct pmc_hw { struct pmc *phw_pmc; };
struct amd_cpu {
 struct pmc_hw *pc_amdpmcs;
 volatile bool pc_lbr_running;
 uint64_t pc_lbr_debugctl, pc_lbr_select, pc_lbr_extn;
 uint64_t pc_lbr_period, pc_lbr_nextperiod;
 struct amd_lbr_rate_window pc_lbr_rate;
 volatile unsigned pc_lbr_rate_busy, pc_lbr_rate_sequence;
};
struct amd_descr { unsigned pm_perfctr, pm_evsel; };
static struct amd_descr fake_descr[] = {{ AMD_PMC_CORE_BASE + 1, AMD_PMC_CORE_BASE }}, *amd_pmcdesc = fake_descr;
static struct pmc_hw row;
static struct amd_cpu state = { .pc_amdpmcs = &row }, *amd_pcpu[] = { &state };
static unsigned amd_lbr_depth, writes, reset_writes;
static uint8_t pmc_system_switch_active;
#define DPCPU_SET(name, value) ((name) = (value))
static uint64_t debugctl, selectctl, extn, status, global_status, counter_raw, evsel_raw, branches[64];
static pmc_value_t mock_counter;
static unsigned freeze_depth, inject_pmi_on_read;
static void amd_v2_freeze_core(int cpu) { assert(cpu == 0); freeze_depth++; }
static void amd_v2_thaw_core(int cpu) { assert(cpu == 0 && freeze_depth != 0); freeze_depth--; }
static uint64_t mock_now, mock_clock_hz = 1000000, mock_clock_epoch = 2;
static bool mock_clock_valid = true;
static bool amd_lbr_rate_clock_snapshot(uint64_t *frequency, uint64_t *epoch, uint64_t *now)
{ *frequency = mock_clock_hz; *epoch = mock_clock_epoch; *now = mock_now; return mock_clock_valid; }
#define atomic_cmpset_acq_int(p, old, value) __sync_bool_compare_and_swap((p), (old), (value))
#define atomic_load_acq_int(p) __atomic_load_n((p), __ATOMIC_ACQUIRE)
#define atomic_store_rel_int(p, value) __atomic_store_n((p), (value), __ATOMIC_RELEASE)
#define atomic_add_int(p, value) __atomic_fetch_add((p), (value), __ATOMIC_SEQ_CST)
static bool check_reset;
static uint64_t *reg(unsigned msr)
{
 if (msr == MSR_DEBUGCTLMSR) return &debugctl;
 if (msr == AMD_LBR_SELECT) return &selectctl;
 if (msr == AMD_DEBUG_EXTN_CTL) return &extn;
 if (msr == AMD_PMC_GLOBAL_STATUS_CLR) return &status;
 if (msr == AMD_PMC_GLOBAL_STATUS) return &global_status;
 if (msr == AMD_PMC_CORE_BASE + 1) return &counter_raw;
 if (msr == AMD_PMC_CORE_BASE) return &evsel_raw;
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
 if (msr == AMD_PMC_CORE_BASE + 1)
  mock_counter = AMD_PERFCTR_VALUE_TO_RELOAD_COUNT(value);
}
static int mock_write_error;
static unsigned loss_marks;
static void pmc_sample_loss_mark(struct pmc *pm, unsigned cpu)
{ assert(pm != NULL && cpu == 0); loss_marks++; }
static int amd_read_pmc(int cpu, int ri, struct pmc *pm, pmc_value_t *value)
{
 assert(cpu == 0 && ri == 0 && pm != NULL);
 if (inject_pmi_on_read) { state.pc_lbr_rate_sequence++; inject_pmi_on_read = 0; }
 *value = mock_counter; return 0;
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
 /* A dropped switch-time PMI must reload an enabled counter, but never
  * overwrite an incoming thread's restored value when EVSEL is disabled. */
 state.pc_lbr_period = 65536; mock_counter = 123; evsel_raw = AMD_PMC_ENABLE;
 amd_lbr_discard_interrupt(0, 0, &pm);
 assert(loss_marks == 1 && mock_counter == 65536);
 evsel_raw = 0; mock_counter = 123; amd_lbr_discard_interrupt(0, 0, &pm);
 assert(loss_marks == 2 && mock_counter == 123);
 assert(amd_lbr_frequency_validate(0, true, true) == EINVAL);
 assert(amd_lbr_frequency_validate(AMD_LBR_FREQUENCY_MAX + 1, true, true) == EINVAL);
 assert(amd_lbr_frequency_validate(100, false, true) == EOPNOTSUPP);
 assert(amd_lbr_frequency_validate(100, true, false) == EOPNOTSUPP);
 assert(amd_lbr_frequency_validate(AMD_LBR_FREQUENCY_MAX, true, true) == 0);
 pmc_value_t remaining, period, next;
 pm.pm_md.pm_amd.pm_amd_lbr_target_hz = 100;
 pm.pm_md.pm_amd.pm_amd_lbr_min_period = 4096;
 assert(amd_lbr_set_period(0, &pm, 4095) == EINVAL);
 assert(amd_lbr_write_sampling(0, 0, &pm, 1, 4095, 0) == EINVAL);
 assert(amd_lbr_write_sampling(0, 0, &pm, 1, 4096, 4095) == EINVAL);
 pm.pm_md.pm_amd.pm_amd_lbr_target_hz = 0;
 /* Real switch helpers preserve only active slices for the owning thread. */
 struct amd_lbr_rate_window saved = {0}, other_history = {0};
 pm.pm_md.pm_amd.pm_amd_lbr_target_hz = 100;
 pm.pm_md.pm_amd.pm_amd_lbr_min_period = 4096;
 state.pc_lbr_period = 100000; mock_counter = 100000; mock_now = 1000;
 amd_lbr_rate_start(0, &pm);
 mock_counter = 90000; mock_now = 6000; amd_lbr_rate_stop(0, &pm);
 amd_lbr_rate_save(0, 0, &pm, &saved);
 assert(saved.valid && saved.elapsed == 5000 && saved.events == 10000);
 state.pc_lbr_rate = (struct amd_lbr_rate_window){0};
 /* A second thread has independent counts and cannot change the first. */
 mock_counter = 100000; mock_now = 7000; amd_lbr_rate_start(0, &pm);
 mock_counter = 99900; mock_now = 12000; amd_lbr_rate_stop(0, &pm);
 amd_lbr_rate_save(0, 0, &pm, &other_history);
 assert(other_history.events == 100 && saved.events == 10000);
 amd_lbr_rate_restore(0, 0, &pm, &saved);
 mock_counter = 90000; mock_now = 500000; amd_lbr_rate_start(0, &pm);
 mock_counter = 79992; mock_now = 505000; amd_lbr_rate_stop(0, &pm);
 assert(state.pc_lbr_rate.candidate == 90001);
 /* A pending PMI or an interrupt racing an observation invalidates history. */
 global_status = 1; mock_now++; amd_lbr_rate_start(0, &pm);
 assert(!state.pc_lbr_rate.valid); global_status = 0;
 mock_counter = 100000; mock_now++; amd_lbr_rate_start(0, &pm);
 state.pc_lbr_rate_sequence++; mock_counter = 90000; mock_now += 5000;
 amd_lbr_rate_stop(0, &pm); assert(!state.pc_lbr_rate.valid);
 mock_clock_valid = false; mock_now++; amd_lbr_rate_start(0, &pm);
 assert(!state.pc_lbr_rate.valid); mock_clock_valid = true;
 state.pc_lbr_rate_busy = 1; saved.valid = true;
 amd_lbr_rate_save(0, 0, &pm, &saved); assert(!saved.valid);
 state.pc_lbr_rate_busy = 0;
 /* PMI intervals shorter than 10 ms combine without losing weight. */
 state.pc_lbr_rate = (struct amd_lbr_rate_window){0};
 state.pc_lbr_period = 100000; state.pc_lbr_nextperiod = 0;
 state.pc_lbr_rate_sequence = 0; mock_counter = 100000; mock_now = 1000000;
 amd_lbr_rate_start(0, &pm);
 for (unsigned i = 0; i < 9; i++) {
  mock_now += 1000;
  unsigned seq = state.pc_lbr_rate_sequence++;
  assert(amd_lbr_rate_completed(0, &pm, 100000, seq) == 100000);
 }
 mock_now += 1000;
 assert(amd_lbr_rate_completed(0, &pm, 100000, state.pc_lbr_rate_sequence++) == 212500);
 /* A PMI that interrupts an observer cannot wait or mutate its window. */
 state.pc_lbr_rate_busy = 1;
 unsigned seq = state.pc_lbr_rate_sequence++;
 assert(amd_lbr_rate_completed(0, &pm, 100000, seq) == 100000);
 state.pc_lbr_rate_busy = 0;
 /* A sparse running interval can rebase while retaining accrued weight. */
 row.phw_pmc = &pm; state.pc_lbr_running = true;
 state.pc_lbr_period = 1000000; state.pc_lbr_nextperiod = 0;
 state.pc_lbr_rate_sequence = 0; mock_counter = 950000; mock_now = 2000000;
 state.pc_lbr_rate = (struct amd_lbr_rate_window){0};
 amd_lbr_rate_start(0, &pm); state.pc_lbr_rate.candidate = 50000;
 mock_counter = 900000; mock_now += 10000; amd_lbr_rate_tick(0, &pm);
 assert(freeze_depth == 0 && mock_counter == 50000);
 assert(state.pc_lbr_period == 150000 && state.pc_lbr_nextperiod == 50000);
 /* An overlapping PMI invalidates the observation and blocks reprogramming. */
 state.pc_lbr_period = 1000000; mock_counter = 950000; mock_now += 10000;
 state.pc_lbr_rate = (struct amd_lbr_rate_window){0}; amd_lbr_rate_start(0, &pm);
 state.pc_lbr_rate.candidate = 50000; mock_counter = 900000; mock_now += 10000;
 inject_pmi_on_read = 1; amd_lbr_rate_tick(0, &pm);
 assert(freeze_depth == 0 && !state.pc_lbr_rate.valid && mock_counter == 900000);
 state.pc_lbr_running = false; row.phw_pmc = NULL;
 pm.pm_md.pm_amd.pm_amd_lbr_target_hz = 0;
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
