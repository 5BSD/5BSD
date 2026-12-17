/* SPDX-License-Identifier: BSD-2-Clause */
#ifdef NDEBUG
#undef NDEBUG
#endif
#include <sys/param.h>
#include <sys/pmc.h>
#include <sys/pmclog.h>
#include <dev/hwpmc/hwpmc_ibs.h>
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <dev/hwpmc/hwpmc_ibs_rate.h>

struct trapframe { int unused; };
struct pmc_target;
struct pmc {
 int pm_state, pm_mode;
 unsigned pm_row;
 struct { pmc_value_t pm_reloadcount; } pm_sc;
 LIST_HEAD(, pmc_target) pm_targets;
 uint64_t pm_caps;
 struct { struct { uint32_t ibs_flag, ibs_type; uint64_t ibs_ctl, ibs_ctl2;
     uint32_t ibs_target_hz; uint64_t ibs_min_period; } pm_ibs; } pm_md;
 struct { int pps_stalled, pps_cpustate; uint64_t pps_rate_throttles; unsigned gap; } pm_pcpu_state[2];
};
static void pmc_sample_stop_gap_mark(struct pmc *pm, unsigned cpu)
{ pm->pm_pcpu_state[cpu].gap = 1; }
struct pmc_multipart {
 unsigned pl_type, pl_length;
 uint64_t pl_mpdata[64];
};
struct pmc_hw { struct pmc *phw_pmc; };
struct ibs_cpu {
 unsigned pc_status[IBS_NPMCS];
 unsigned pc_stop_pending[IBS_NPMCS];
 unsigned pc_rate_tick[IBS_NPMCS], pc_rate_count[IBS_NPMCS];
 unsigned pc_throttled[IBS_NPMCS];
 unsigned pc_stop_valid[IBS_NPMCS];
 unsigned pc_stop_seq[IBS_NPMCS];
 uintptr_t pc_stop_owner[IBS_NPMCS];
 uint64_t pc_remaining[IBS_NPMCS];
 uint64_t pc_period[IBS_NPMCS];
 uint64_t pc_soft_period[IBS_NPMCS], pc_soft_remaining[IBS_NPMCS];
 uint64_t pc_next_period[IBS_NPMCS];
 unsigned pc_progress_seq[IBS_NPMCS], pc_progress_ready[IBS_NPMCS];
 uint64_t pc_progress_base[IBS_NPMCS], pc_progress_preload[IBS_NPMCS];
 uint64_t pc_progress_epoch[IBS_NPMCS];
 struct ibs_rate_interrupt pc_rate_interrupt[IBS_NPMCS];
 struct ibs_rate_active_clock pc_rate_clock[IBS_NPMCS];
 struct ibs_rate_sparse pc_rate_sparse[IBS_NPMCS];
 struct ibs_rate_sparse_slice pc_rate_slice[IBS_NPMCS];
 struct ibs_rate_observer pc_rate_observer[IBS_NPMCS];
 struct ibs_rate_proposal pc_rate_proposal[IBS_NPMCS];
 uint64_t pc_rate_tick_candidate[IBS_NPMCS];
 unsigned pc_rate_tick_sequence[IBS_NPMCS];
 bool pc_rate_tick_rebase[IBS_NPMCS];
 uint64_t pc_rate_active_epoch[IBS_NPMCS];
 int pc_nmi_credit;
 struct pmc_hw pc_ibspmcs[IBS_NPMCS];
};
static struct ibs_cpu cpu_state, second_cpu_state;
static struct ibs_cpu *cpu_array[] = { &cpu_state, &second_cpu_state };
static struct ibs_cpu **ibs_pcpu = cpu_array;
int pmc_ibs_intr(struct trapframe *);
static unsigned current_cpu;
static uint64_t ibs_features, cpu_regs[2][16];
#define regs cpu_regs[current_cpu]
static bool ibs_fetch_ctl2_supported, ibs_op_ctl2_supported;
static bool ibs_fetch_reset_toggle, ibs_fetch_ignore_zero_rip;
static bool ibs_legacy_count_clear;
static unsigned writes, enqueues, rejected, delay_us, delay_calls;
static unsigned write_attempts, inject_at, inject_unit, hook_calls;
static bool inject_after, inject_valid, inject_timeout_read, inject_progress_read;
static bool inject_rate_publish, inject_rebase_before_stop, inject_rebase_after_stop, inject_rebase_during_write;
static unsigned inject_rate_publish_skip, inject_sparse_stop_read;
static struct pmc *last_sample_pmc;
static uint64_t expected_sample_weight;
static void mock_interrupt(void);
static int queue_error;
static unsigned ticks, cpu_sampled[2], ibs_max_samples_per_tick = 100;
static int hz = 1000, tsc_is_invariant = 1;
static uint64_t mock_tsc, mock_tsc_hz = 1000000000, mock_tsc_epoch = 2;
static bool mock_clock_unstable, mock_clock_epoch_during_read;
static uint64_t rdtsc_ordered(void)
{
 if (mock_clock_epoch_during_read) mock_tsc_epoch += 2;
 return mock_tsc;
}
static int tsc_frequency_snapshot(uint64_t *freq, uint64_t *epoch)
{
 if (mock_clock_unstable) return 0;
 *freq = mock_tsc_hz; *epoch = mock_tsc_epoch; return 1;
}
#define pmc_sampled cpu_sampled[current_cpu]
static unsigned long ibs_throttles, ibs_unattributed_completions;
#define DPCPU_SET(name, value) ((name) = (value))
#define atomic_add_long(p, value) (*(p) += (value))
static unsigned inject_ptr_kind, inject_ptr_unit;
static bool inject_ptr_after;
static void mock_atomic_store_ptr(uintptr_t *p, uintptr_t value)
{
 bool fire = inject_ptr_kind != 0 && p == &cpu_state.pc_stop_owner[inject_ptr_unit] &&
     ((inject_ptr_kind == 1 && value != 0) || (inject_ptr_kind == 2 && value == 0));
 if (fire && !inject_ptr_after) {
  inject_ptr_kind = 0;
  regs[(inject_ptr_unit == IBS_PMC_FETCH ? IBS_FETCH_CTL : IBS_OP_CTL) - IBS_FETCH_CTL] |=
      inject_ptr_unit == IBS_PMC_FETCH ? IBS_FETCH_CTL_VALID : IBS_OP_CTL_VALID;
  mock_interrupt();
 }
 *p = value;
 if (fire && inject_ptr_after) {
  inject_ptr_kind = 0;
  regs[(inject_ptr_unit == IBS_PMC_FETCH ? IBS_FETCH_CTL : IBS_OP_CTL) - IBS_FETCH_CTL] |=
      inject_ptr_unit == IBS_PMC_FETCH ? IBS_FETCH_CTL_VALID : IBS_OP_CTL_VALID;
  mock_interrupt();
 }
}
#define atomic_store_ptr(p, value) mock_atomic_store_ptr((p), (value))
#define atomic_load_ptr(p) (*(p))
#define atomic_interrupt_fence() __asm __volatile("" ::: "memory")
#define PMCDBG3(...) ((void)0)
static struct { unsigned msr; uint64_t value; } log_writes[4096];
static void (*delay_hook)(void), (*write_hook)(void);
static struct pmc *hook_pmc;
static struct trapframe frame;
#define IBS_RESTART_WAIT_US 50
#define IBS_NMI_CREDIT_MAX 2
#define curcpu current_cpu
#define pmc_cpu_max() 2
#ifndef PMC_STATE_RUNNING
#define PMC_STATE_RUNNING 1
#endif
#define __diagused
#define KASSERT(c, msg) assert(c)
#define PMCDBG1(...) ((void)0)
#define PMCDBG2(...) ((void)0)
static void mock_atomic_store_int(unsigned *p, unsigned value)
{
 if (inject_rebase_during_write && p == &cpu_state.pc_stop_valid[inject_unit] &&
     value == 0 && cpu_state.pc_status[inject_unit] == 3) {
  inject_rebase_during_write = false;
  mock_interrupt();
 }
 *p = value;
}
#define atomic_store_int(p, v) mock_atomic_store_int((p), (v))
static unsigned mock_atomic_load_int(unsigned *p)
{
 if (inject_sparse_stop_read && p == &cpu_state.pc_stop_valid[inject_unit] &&
     --inject_sparse_stop_read == 0)
  mock_interrupt();
 if (inject_rebase_after_stop && p == &cpu_state.pc_stop_valid[inject_unit] &&
     cpu_state.pc_status[inject_unit] == 3) {
  inject_rebase_after_stop = false;
  mock_interrupt();
 }
 return *p;
}
#define atomic_load_int(p) mock_atomic_load_int(p)
#define atomic_load_acq_int(p) (*(p))
#define atomic_store_rel_int(p, v) (*(p) = (v))
static void mock_atomic_add_int(unsigned *p, unsigned value)
{
 *p += value;
 if (inject_rate_publish &&
     p == &cpu_state.pc_rate_proposal[inject_unit].sequence && (*p & 1) != 0) {
  if (inject_rate_publish_skip != 0)
   inject_rate_publish_skip--;
  else {
   inject_rate_publish = false;
   mock_interrupt();
  }
 }
}
#define atomic_add_int(p, v) mock_atomic_add_int((p), (v))
static int atomic_cmpset_int(unsigned *p, unsigned before, unsigned after)
{
 if (inject_rebase_before_stop && p == &cpu_state.pc_status[inject_unit] &&
     before == 1 && after == 2) {
  inject_rebase_before_stop = false;
  mock_interrupt();
 }
 if (*p != before) return 0;
 *p = after;
 return 1;
}
static unsigned atomic_readandclear_int(unsigned *p)
{
 unsigned value = *p;
 *p = 0;
 return value;
}
#define lfence() ((void)0)
#define PMC_HR 0
static uint64_t rdmsr(unsigned msr)
{
 uint64_t value;
 assert(msr >= IBS_FETCH_CTL && msr <= IBS_FETCH_CTL2);
 value = regs[msr - IBS_FETCH_CTL];
 if (inject_progress_read && msr == (inject_unit == IBS_PMC_FETCH ? IBS_FETCH_CTL : IBS_OP_CTL)) {
  inject_progress_read = false;
  if (inject_unit == IBS_PMC_FETCH)
   regs[IBS_FETCH_CTL - IBS_FETCH_CTL] =
       (regs[IBS_FETCH_CTL - IBS_FETCH_CTL] & ~IBS_FETCH_CTL_CURCNTMASK) |
       IBS_FETCH_COUNT_TO_CTL(cpu_state.pc_period[IBS_PMC_FETCH] + 16);
  mock_interrupt();
 }
 /* Deliver after the read, before the caller publishes its timeout credit. */
 if (inject_timeout_read && delay_calls == IBS_RESTART_WAIT_US &&
     msr == (inject_unit == IBS_PMC_FETCH ? IBS_FETCH_CTL : IBS_OP_CTL)) {
  inject_timeout_read = false;
  mock_interrupt();
 }
 return value;
}
static void wrmsr(unsigned msr, uint64_t value)
{
 unsigned attempt = ++write_attempts;
 void (*hook)(void) = write_hook;
 if (inject_at == attempt && !inject_after) {
  inject_at = 0; mock_interrupt();
 }
 write_hook = NULL;
 if (hook) hook();
 assert(writes < nitems(log_writes));
 log_writes[writes].msr = msr; log_writes[writes++].value = value;
 assert(msr >= IBS_FETCH_CTL && msr <= IBS_FETCH_CTL2);
 regs[msr - IBS_FETCH_CTL] = value;
 if (inject_at == attempt && inject_after) {
  inject_at = 0; mock_interrupt();
 }
}
static void mock_delay(unsigned usec)
{
 delay_us += usec; delay_calls++;
 if (delay_hook) delay_hook();
}
#define DELAY(n) mock_delay(n)
static int pmc_process_interrupt_mp(int ring, struct pmc *pm,
    struct trapframe *tf, struct pmc_multipart *mp)
{
 (void)ring; (void)pm; (void)tf;
 assert(mp->pl_length <= nitems(mp->pl_mpdata));
 if (mp->pl_type == PMC_CC_MULTIPART_IBS_OP) {
  assert(mp->pl_length == PMC_MPIDX_OP_MAX);
  assert(mp->pl_mpdata[PMC_MPIDX_OP_CAPS] == ibs_features);
  if (expected_sample_weight != 0)
   assert(mp->pl_mpdata[PMC_MPIDX_OP_PERIOD] == expected_sample_weight);
  else assert(mp->pl_mpdata[PMC_MPIDX_OP_PERIOD] ==
      (ibs_pcpu[curcpu]->pc_soft_period[IBS_PMC_OP] != 0 ?
      ibs_pcpu[curcpu]->pc_soft_period[IBS_PMC_OP] :
      ibs_pcpu[curcpu]->pc_period[IBS_PMC_OP] != 0 ?
      ibs_pcpu[curcpu]->pc_period[IBS_PMC_OP] : IBS_OP_CTL_TO_INTERVAL(pm->pm_md.pm_ibs.ibs_ctl)));
 } else {
  assert(mp->pl_type == PMC_CC_MULTIPART_IBS_FETCH);
  assert(mp->pl_length == PMC_MPIDX_FETCH_MAX);
  if (expected_sample_weight != 0)
   assert(mp->pl_mpdata[PMC_MPIDX_FETCH_PERIOD] == expected_sample_weight);
  else assert(mp->pl_mpdata[PMC_MPIDX_FETCH_PERIOD] ==
      (ibs_pcpu[curcpu]->pc_soft_period[IBS_PMC_FETCH] != 0 ?
      ibs_pcpu[curcpu]->pc_soft_period[IBS_PMC_FETCH] :
      ibs_pcpu[curcpu]->pc_period[IBS_PMC_FETCH] != 0 ?
      ibs_pcpu[curcpu]->pc_period[IBS_PMC_FETCH] : IBS_FETCH_CTL_TO_INTERVAL(pm->pm_md.pm_ibs.ibs_ctl)));
  assert(mp->pl_mpdata[PMC_MPIDX_FETCH_CAPS] == ibs_features);
 }
 if (queue_error) { rejected++; return queue_error; }
 last_sample_pmc = pm;
 enqueues++;
 return 0;
}
#include <dev/hwpmc/hwpmc_ibs_runtime.h>

/* Compile the actual MI period orchestration with deterministic drain hooks. */
#ifndef PMC_TO_MODE
#define PMC_TO_MODE(pm) ((pm)->pm_mode)
#define PMC_TO_ROWINDEX(pm) ((pm)->pm_row)
#endif
#ifndef PMC_IS_VIRTUAL_MODE
#define PMC_IS_VIRTUAL_MODE(mode) ((mode) == PMC_MODE_TS || (mode) == PMC_MODE_TC)
#endif
struct pmc_thread {
 LIST_ENTRY(pmc_thread) pt_next;
 struct { pmc_value_t pt_pmcval, pt_pmcperiod, pt_pmcnextperiod; } pt_pmcs[2];
 struct ibs_rate_thread_state extra[2];
};
struct pmc_process {
 LIST_HEAD(, pmc_thread) pp_tds;
 int *pp_tdslock;
 struct { pmc_value_t pp_pmcval; } pp_pmcs[2];
};
struct pmc_target {
 LIST_ENTRY(pmc_target) pt_next;
 struct pmc_process *pt_process;
};
struct pmc_classdep {
 int (*pcd_set_period)(int, struct pmc *, pmc_value_t);
 size_t pcd_thread_extra_size;
 unsigned pcd_thread_extra_rows;
};
static void *
pmc_thread_extra(struct pmc_thread *pt, struct pmc_classdep *pcd, int ri)
{
 assert(pcd->pcd_thread_extra_size == sizeof(pt->extra[ri]));
 assert(ri >= 0 && ri < 2);
 return &pt->extra[ri];
}
static unsigned period_step, period_calls, period_locks;
static pmc_value_t expected_old_period;
static void smp_rendezvous(void (*setup)(void *), void (*action)(void *),
    void (*teardown)(void *), void *arg)
{
 assert(setup == NULL && action == NULL && teardown == NULL && arg == NULL);
 assert(period_step == 0 || period_step == 2);
 period_step++;
}
static void pmc_wait_for_pmc_idle(struct pmc *pm)
{
 assert(pm->pm_state != PMC_STATE_RUNNING && period_step == 1);
 period_step++;
}
static void mtx_lock_spin(int *lock)
{
 assert(*lock == 0); *lock = 1; period_locks++;
}
static void mtx_unlock_spin(int *lock)
{
 assert(*lock == 1); *lock = 0;
}
static int set_period_callback(int ri, struct pmc *pm, pmc_value_t value)
{
 assert(period_step == (pm->pm_mode == PMC_MODE_TS ? 3 : 0));
 assert(pm->pm_sc.pm_reloadcount == expected_old_period);
 period_calls++;
 return ibs_set_period(ri, pm, value);
}
#include <dev/hwpmc/hwpmc_period_runtime.h>

static void reset(struct pmc *pm)
{
 current_cpu = 0;
 memset(pm, 0, sizeof(*pm)); memset(cpu_regs, 0, sizeof(cpu_regs));
 memset(cpu_sampled, 0, sizeof(cpu_sampled));
 memset(&cpu_state, 0, sizeof(cpu_state));
 memset(&second_cpu_state, 0, sizeof(second_cpu_state));
 pm->pm_state = PMC_STATE_RUNNING;
 pm->pm_pcpu_state[0].pps_cpustate = 1;
 pm->pm_caps = PMC_CAP_SYSTEM | PMC_CAP_USER;
 pm->pm_md.pm_ibs.ibs_ctl = 0x1000;
 writes = enqueues = rejected = delay_us = delay_calls = 0; queue_error = 0;
 write_attempts = inject_at = hook_calls = 0; inject_unit = IBS_PMC_FETCH;
 inject_sparse_stop_read = 0;
 inject_after = inject_valid = inject_timeout_read = inject_progress_read = false;
 inject_rate_publish = inject_rebase_before_stop = inject_rebase_after_stop = inject_rebase_during_write = false; inject_rate_publish_skip = 0; last_sample_pmc = NULL;
 expected_sample_weight = 0;
 ibs_features = 0;
 ibs_fetch_ctl2_supported = ibs_op_ctl2_supported = false;
 ibs_fetch_reset_toggle = ibs_fetch_ignore_zero_rip = false;
 ibs_legacy_count_clear = false;
 delay_hook = write_hook = NULL;
 ticks = pmc_sampled = 0; ibs_max_samples_per_tick = 100; ibs_throttles = 0; ibs_unattributed_completions = 0;
 hz = 1000; tsc_is_invariant = 1; mock_tsc = 0;
 mock_tsc_hz = 1000000000; mock_tsc_epoch = 2;
 mock_clock_unstable = mock_clock_epoch_during_read = false;
}
static void mock_interrupt(void)
{
 unsigned ctl = inject_unit == IBS_PMC_FETCH ? IBS_FETCH_CTL : IBS_OP_CTL;
 uint64_t valid = inject_unit == IBS_PMC_FETCH ? IBS_FETCH_CTL_VALID : IBS_OP_CTL_VALID;
 hook_calls++;
 if (inject_valid) regs[ctl - IBS_FETCH_CTL] |= valid;
 (void)pmc_ibs_intr(&frame);
}
static void delayed_interrupt(void)
{
 if (delay_calls == 3) mock_interrupt();
}

static void interrupt_fetch(void)
{
 pmc_ibs_process_fetch(hook_pmc, &frame, rdmsr(IBS_FETCH_CTL));
}
static void sample(struct pmc *pm, int unit)
{
 if (unit == IBS_PMC_FETCH)
  pmc_ibs_process_fetch(pm, &frame, rdmsr(IBS_FETCH_CTL));
 else
  pmc_ibs_process_op(pm, &frame, rdmsr(IBS_OP_CTL));
}
/* Exercise the real shared-NMI dispatcher, including empty delayed NMIs. */
static void hardware_privilege_filter_checks(void)
{
 struct pmc pm;
 uint64_t domains[] = { PMC_CAP_USER, PMC_CAP_SYSTEM,
     PMC_CAP_USER | PMC_CAP_SYSTEM };
 for (unsigned i = 0; i < nitems(domains); i++) {
  reset(&pm);
  ibs_features = CPUID_IBSID_ADDRBIT63FILTERING | CPUID_IBSID_BRNTRGT;
  pm.pm_caps = domains[i];
  assert(ibs_start_pmc(0, IBS_PMC_OP, &pm) == 0);
  regs[IBS_OP_RIP - IBS_FETCH_CTL] = 0x1000;
  regs[IBS_OP_DATA3 - IBS_FETCH_CTL] = IBS_OP_DATA3_DCLINADDRVALID;
  regs[IBS_OP_DC_LINADDR - IBS_FETCH_CTL] = 0xffff800000001000ULL;
  sample(&pm, IBS_PMC_OP);
  assert(enqueues == (i == 2 ? 1U : 0U));
  regs[IBS_OP_DATA3 - IBS_FETCH_CTL] = 0;
  regs[IBS_OP_DATA - IBS_FETCH_CTL] = IBS_OP_DATA_BRANCHRETIRED;
  regs[IBS_OP_TGT_RIP - IBS_FETCH_CTL] = 0xffff800000001000ULL;
  sample(&pm, IBS_PMC_OP);
  assert(enqueues == (i == 2 ? 2U : 0U));
  regs[IBS_OP_DATA - IBS_FETCH_CTL] = 0;
  sample(&pm, IBS_PMC_OP);
  assert(enqueues == (i == 0 ? 1U : i == 1 ? 0U : 3U));
 }
}

static void latency_filter_checks(void)
{
 struct pmc pm;
 const uint64_t load_miss = IBS_OP_DATA3_LOAD | IBS_OP_DATA3_DCMISS;
 const uint64_t cases[] = {
  load_miss | (127ULL << 32), load_miss | (128ULL << 32),
  load_miss | (129ULL << 32), IBS_OP_DATA3_LOAD | (200ULL << 32),
  IBS_OP_DATA3_DCMISS | (200ULL << 32)
 };
 for (unsigned i = 0; i < nitems(cases); i++) {
  reset(&pm);
  pm.pm_md.pm_ibs.ibs_ctl |= IBS_OP_CTL_LATFLTEN | IBS_OP_CTL_LDLAT_TO_CTL(128);
  assert(ibs_start_pmc(0, IBS_PMC_OP, &pm) == 0);
  regs[IBS_OP_DATA3 - IBS_FETCH_CTL] = cases[i];
  sample(&pm, IBS_PMC_OP);
  assert(enqueues == (i == 2 ? 1U : 0U));
  assert(cpu_state.pc_status[IBS_PMC_OP] == IBS_CPU_RUNNING);
  assert(cpu_state.pc_rate_count[IBS_PMC_OP] == 1);
 }
 for (unsigned i = 0; i < 3; i++) {
  reset(&pm);
  pm.pm_md.pm_ibs.ibs_ctl2 = IBS_FETCH_CTL2_LAT_TO_CTL(128);
  assert(ibs_start_pmc(0, IBS_PMC_FETCH, &pm) == 0);
  regs[IBS_FETCH_CTL - IBS_FETCH_CTL] |= (uint64_t)(127 + i) << 32;
  sample(&pm, IBS_PMC_FETCH);
  assert(enqueues == (i == 0 ? 0U : 1U));
  assert(cpu_state.pc_status[IBS_PMC_FETCH] == IBS_CPU_RUNNING);
  assert(cpu_state.pc_rate_count[IBS_PMC_FETCH] == 1);
 }
 /* Maximum encodings preserve the same boundary semantics. */
 for (unsigned i = 0; i < 2; i++) {
  reset(&pm);
  pm.pm_md.pm_ibs.ibs_ctl |= IBS_OP_CTL_LATFLTEN | IBS_OP_CTL_LDLAT_TO_CTL(2048);
  assert(ibs_start_pmc(0, IBS_PMC_OP, &pm) == 0);
  regs[IBS_OP_DATA3 - IBS_FETCH_CTL] = load_miss | (uint64_t)(2048 + i) << 32;
  sample(&pm, IBS_PMC_OP);
  assert(enqueues == i);
  reset(&pm);
  pm.pm_md.pm_ibs.ibs_ctl2 = IBS_FETCH_CTL2_LAT_TO_CTL(1920);
  assert(ibs_start_pmc(0, IBS_PMC_FETCH, &pm) == 0);
  regs[IBS_FETCH_CTL - IBS_FETCH_CTL] |= (uint64_t)(1919 + i) << 32;
  sample(&pm, IBS_PMC_FETCH);
  assert(enqueues == i);
 }
 /* A latency match must still pass the optional privilege filter. */
 reset(&pm);
 pm.pm_caps = PMC_CAP_USER;
 pm.pm_md.pm_ibs.ibs_flag = IBS_FLAG_SW_FILTER;
 pm.pm_md.pm_ibs.ibs_ctl |= IBS_OP_CTL_LATFLTEN | IBS_OP_CTL_LDLAT_TO_CTL(128);
 assert(ibs_start_pmc(0, IBS_PMC_OP, &pm) == 0);
 regs[IBS_OP_DATA3 - IBS_FETCH_CTL] = load_miss | (200ULL << 32);
 regs[IBS_OP_RIP - IBS_FETCH_CTL] = 0xffff800000001000ULL;
 sample(&pm, IBS_PMC_OP);
 assert(enqueues == 0);
 regs[IBS_OP_RIP - IBS_FETCH_CTL] = 0x1000;
 sample(&pm, IBS_PMC_OP);
 assert(enqueues == 1);
 /* With no threshold, latency bits do not exclude otherwise valid samples. */
 reset(&pm);
 assert(ibs_start_pmc(0, IBS_PMC_OP, &pm) == 0);
 sample(&pm, IBS_PMC_OP);
 assert(enqueues == 1);
}

static void dispatcher_checks(void)
{
 struct pmc fetch, op;
 unsigned before;

 ibs_pcpu = NULL;
 assert(pmc_ibs_intr(&frame) == 0);
 ibs_pcpu = cpu_array;
 reset(&fetch);
 memset(&op, 0, sizeof(op));
 op.pm_state = PMC_STATE_RUNNING;
 op.pm_caps = PMC_CAP_USER | PMC_CAP_SYSTEM;
 op.pm_md.pm_ibs.ibs_ctl = 0x1000;
 cpu_state.pc_ibspmcs[IBS_PMC_FETCH].phw_pmc = &fetch;
 cpu_state.pc_ibspmcs[IBS_PMC_OP].phw_pmc = &op;
 ibs_start_pmc(0, IBS_PMC_FETCH, &fetch);
 ibs_start_pmc(0, IBS_PMC_OP, &op);
 assert(pmc_ibs_intr(&frame) == 0 && enqueues == 0);

 /* Both units must be serviced even if their NMIs coalesce. */
 regs[IBS_FETCH_CTL - IBS_FETCH_CTL] |= IBS_FETCH_CTL_VALID;
 regs[IBS_OP_CTL - IBS_FETCH_CTL] |= IBS_OP_CTL_VALID;
 assert(pmc_ibs_intr(&frame) == 1 && enqueues == 2);
 assert(cpu_state.pc_nmi_credit == 1);
 assert(!(rdmsr(IBS_FETCH_CTL) & IBS_FETCH_CTL_VALID));
 assert(!(rdmsr(IBS_OP_CTL) & IBS_OP_CTL_VALID));

 /* A new valid sample must not consume the old empty-NMI credit. */
 regs[IBS_OP_CTL - IBS_FETCH_CTL] |= IBS_OP_CTL_VALID;
 assert(pmc_ibs_intr(&frame) == 1 && enqueues == 3);
 assert(cpu_state.pc_nmi_credit == 1);
 assert(pmc_ibs_intr(&frame) == 1 && enqueues == 3);
 assert(cpu_state.pc_nmi_credit == 0);
 assert(pmc_ibs_intr(&frame) == 0);

 /* Repeated coalescing is bounded and cannot hide unknown NMIs forever. */
 for (unsigned i = 0; i < IBS_NMI_CREDIT_MAX + 2; i++) {
  regs[IBS_FETCH_CTL - IBS_FETCH_CTL] |= IBS_FETCH_CTL_VALID;
  regs[IBS_OP_CTL - IBS_FETCH_CTL] |= IBS_OP_CTL_VALID;
  before = enqueues;
  assert(pmc_ibs_intr(&frame) == 1 && enqueues == before + 2);
 }
 assert(cpu_state.pc_nmi_credit == IBS_NMI_CREDIT_MAX);
 for (unsigned i = 0; i < IBS_NMI_CREDIT_MAX; i++)
  assert(pmc_ibs_intr(&frame) == 1);
 assert(pmc_ibs_intr(&frame) == 0);

 /* Either independent stop state owns an otherwise empty delayed NMI. */
 for (unsigned i = 0; i < IBS_NPMCS; i++) {
  cpu_state.pc_status[i] = IBS_CPU_STOPPING;
  before = enqueues;
  assert(pmc_ibs_intr(&frame) == 1 && enqueues == before);
  cpu_state.pc_status[i] = IBS_CPU_STOPPED;
  assert(pmc_ibs_intr(&frame) == 0);
 }
}

static void stop_restart_checks(void)
{
 struct pmc pm, next;
 unsigned ctl, ctl2, old_writes, stop_writes;
 uint64_t enable, valid, disable;

 for (unsigned unit = 0; unit < IBS_NPMCS; unit++) {
  ctl = unit == IBS_PMC_FETCH ? IBS_FETCH_CTL : IBS_OP_CTL;
  ctl2 = unit == IBS_PMC_FETCH ? IBS_FETCH_CTL2 : IBS_OP_CTL2;
  enable = unit == IBS_PMC_FETCH ? IBS_FETCH_CTL_ENABLE : IBS_OP_CTL_ENABLE;
  valid = unit == IBS_PMC_FETCH ? IBS_FETCH_CTL_VALID : IBS_OP_CTL_VALID;
  disable = unit == IBS_PMC_FETCH ? IBS_FETCH_CTL2_DISABLE : IBS_OP_CTL2_DISABLE;
  /* Legacy stop never waits; one late empty NMI survives owner replacement. */
  for (unsigned family10 = 0; family10 < 2; family10++) {
   reset(&pm); ibs_legacy_count_clear = family10;
   cpu_state.pc_ibspmcs[unit].phw_pmc = &pm;
   ibs_start_pmc(0, unit, &pm); old_writes = writes;
   ibs_stop_pmc(0, unit, &pm);
   assert(pm.pm_pcpu_state[0].gap == 0);
   assert(delay_us == 0 && writes - old_writes == (family10 ? 2 : 1));
   assert(!(rdmsr(ctl) & enable) && cpu_state.pc_stop_pending[unit] == 1);
   old_writes = writes; ibs_stop_pmc(0, unit, &pm);
   assert(writes == old_writes && cpu_state.pc_stop_pending[unit] == 1);
   next = pm; cpu_state.pc_ibspmcs[unit].phw_pmc = &next;
   ibs_start_pmc(0, unit, &next);
   regs[ctl - IBS_FETCH_CTL] |= valid;
   assert(pmc_ibs_intr(&frame) == 1 && last_sample_pmc == &next);
   assert(cpu_state.pc_stop_pending[unit] == 1);
   assert(pmc_ibs_intr(&frame) == 1);
   assert(pmc_ibs_intr(&frame) == 0 && delay_us == 0);
  }
  /* Inject a VALID NMI before and after each stop register write. */
  for (unsigned mode = 0; mode < 3; mode++) {
   stop_writes = mode == 1 ? 2 : 1;
   for (unsigned at = 1; at <= stop_writes; at++) {
    for (unsigned after = 0; after < 2; after++) {
     reset(&pm); ibs_legacy_count_clear = mode == 1;
     if (mode == 2) {
      ibs_features = CPUID_IBSID_IBSDIS;
      ibs_fetch_ctl2_supported = ibs_op_ctl2_supported = true;
     }
     cpu_state.pc_ibspmcs[unit].phw_pmc = &pm;
     ibs_start_pmc(0, unit, &pm);
     inject_at = write_attempts + at; inject_after = after;
     inject_unit = unit; inject_valid = true;
     ibs_stop_pmc(0, unit, &pm);
     assert(hook_calls == 1 && enqueues == 0 && delay_us == 0);
     assert(pm.pm_pcpu_state[0].gap == 1);
     assert(cpu_state.pc_status[unit] == IBS_CPU_STOPPED);
     assert(mode == 2 ? (rdmsr(ctl2) & disable) != 0 : (rdmsr(ctl) & enable) == 0);
     /* Any remaining late credit is finite; never classify forever. */
     for (unsigned n = 0; n < IBS_NMI_CREDIT_MAX + IBS_NPMCS + 1; n++)
      (void)pmc_ibs_intr(&frame);
     assert(pmc_ibs_intr(&frame) == 0);
    }
   }
  }
  /* A late completion on a different CPU must not charge CPU 0's owner. */
  reset(&pm); next = pm;
  ibs_features = CPUID_IBSID_IBSDIS;
  ibs_fetch_ctl2_supported = ibs_op_ctl2_supported = true;
  assert(ibs_config_pmc(0, unit, &pm) == 0);
  ibs_start_pmc(0, unit, &pm);
  current_cpu = 1; next.pm_pcpu_state[1].pps_cpustate = 1;
  assert(ibs_config_pmc(1, unit, &next) == 0);
  ibs_start_pmc(1, unit, &next); ibs_stop_pmc(1, unit, &next);
  regs[ctl - IBS_FETCH_CTL] |= valid;
  assert(pmc_ibs_intr(&frame) == 1);
  assert(next.pm_pcpu_state[1].gap == 1 && next.pm_pcpu_state[0].gap == 0 &&
      pm.pm_pcpu_state[0].gap == 0 && pm.pm_pcpu_state[1].gap == 0);
  assert(ibs_config_pmc(1, unit, NULL) == 0);
  current_cpu = 0; ibs_stop_pmc(0, unit, &pm);
  assert(ibs_config_pmc(0, unit, NULL) == 0);
  /* NMI on either side of token publication/clearing cannot charge a new owner. */
  for (unsigned dismode = 0; dismode < 2; dismode++) {
   for (unsigned after = 0; after < 2; after++) {
    reset(&pm); ibs_features = dismode ? CPUID_IBSID_IBSDIS : 0;
    ibs_fetch_ctl2_supported = ibs_op_ctl2_supported = dismode;
    cpu_state.pc_ibspmcs[unit].phw_pmc = &pm;
    ibs_start_pmc(0, unit, &pm);
    inject_ptr_kind = 1; inject_ptr_unit = unit; inject_ptr_after = after;
    ibs_stop_pmc(0, unit, &pm);
    assert(inject_ptr_kind == 0 && pm.pm_pcpu_state[0].gap == 1);
    pm.pm_pcpu_state[0].gap = 0;
    inject_ptr_kind = 2; inject_ptr_unit = unit; inject_ptr_after = after;
    assert(ibs_config_pmc(0, unit, NULL) == 0);
    assert(inject_ptr_kind == 0 && pm.pm_pcpu_state[0].gap == !after);
    next = pm; next.pm_pcpu_state[0].gap = 0;
    assert(ibs_config_pmc(0, unit, &next) == 0);
    assert(next.pm_pcpu_state[0].gap == 0);
   }
  }
  /* Late VALID is attributed only while the stopped owner remains configured. */
  for (unsigned dismode = 0; dismode < 2; dismode++) {
   reset(&pm); ibs_features = dismode ? CPUID_IBSID_IBSDIS : 0;
   ibs_fetch_ctl2_supported = ibs_op_ctl2_supported = dismode;
   cpu_state.pc_ibspmcs[unit].phw_pmc = &pm;
   ibs_start_pmc(0, unit, &pm); ibs_stop_pmc(0, unit, &pm);
   assert(pm.pm_pcpu_state[0].gap == 0);
   regs[ctl - IBS_FETCH_CTL] |= valid;
   assert(pmc_ibs_intr(&frame) == 1 && pm.pm_pcpu_state[0].gap == 1);
   assert(ibs_config_pmc(0, unit, NULL) == 0);
   assert(cpu_state.pc_stop_owner[unit] == 0);
   next = pm; next.pm_pcpu_state[0].gap = 0;
   assert(ibs_config_pmc(0, unit, &next) == 0);
   regs[ctl - IBS_FETCH_CTL] |= valid;
   assert(pmc_ibs_intr(&frame) == 1 && next.pm_pcpu_state[0].gap == 0);
   assert(ibs_unattributed_completions == 1);
   assert(ibs_config_pmc(0, unit, NULL) == 0);
   /* Reusing the old address after deconfiguration must not revive its token. */
   pm.pm_pcpu_state[0].gap = 0;
   assert(ibs_config_pmc(0, unit, &pm) == 0);
   regs[ctl - IBS_FETCH_CTL] |= valid;
   assert(pmc_ibs_intr(&frame) == 1 && pm.pm_pcpu_state[0].gap == 0);
   assert(ibs_unattributed_completions == 2);
  }
  /* DIS stop retains the old sample for its NMI; normal restarts don't wait. */
  reset(&pm); ibs_features = CPUID_IBSID_IBSDIS;
  ibs_fetch_ctl2_supported = ibs_op_ctl2_supported = true;
  cpu_state.pc_ibspmcs[unit].phw_pmc = &pm;
  ibs_start_pmc(0, unit, &pm); ibs_stop_pmc(0, unit, &pm);
  assert(delay_us == 0 && (rdmsr(ctl2) & disable));
  assert(pmc_ibs_intr(&frame) == 0);
  ibs_start_pmc(0, unit, &pm); assert(delay_us == 0);
  regs[ctl - IBS_FETCH_CTL] |= valid;
  ibs_stop_pmc(0, unit, &pm); assert(rdmsr(ctl) & valid);
  assert(pm.pm_pcpu_state[0].gap == 1);
  inject_unit = unit; inject_valid = false; delay_hook = delayed_interrupt;
  next = pm; next.pm_pcpu_state[0].gap = 0;
  cpu_state.pc_ibspmcs[unit].phw_pmc = &next;
  ibs_start_pmc(0, unit, &next);
  assert(next.pm_pcpu_state[0].gap == 0);
  assert(delay_us == 3 && hook_calls == 1 && enqueues == 0);
  assert(!(rdmsr(ctl) & valid) && !(rdmsr(ctl2) & disable));
  assert(pmc_ibs_intr(&frame) == 0);
  /* A restart timeout is bounded and still accounts for the delayed NMI. */
  regs[ctl - IBS_FETCH_CTL] |= valid; ibs_stop_pmc(0, unit, &next);
  delay_hook = NULL; delay_us = delay_calls = 0;
  ibs_start_pmc(0, unit, &next);
  assert(delay_us == IBS_RESTART_WAIT_US && cpu_state.pc_stop_pending[unit] == 1);
  assert(pmc_ibs_intr(&frame) == 1 && pmc_ibs_intr(&frame) == 0);
  /* The pending NMI can arrive between the timeout read and credit store. */
  regs[ctl - IBS_FETCH_CTL] |= valid; ibs_stop_pmc(0, unit, &next);
  delay_us = delay_calls = 0; inject_timeout_read = true;
  ibs_start_pmc(0, unit, &next);
  assert(!inject_timeout_read && delay_us == IBS_RESTART_WAIT_US);
  assert(cpu_state.pc_stop_pending[unit] == 0 && pmc_ibs_intr(&frame) == 0);
  /* Interrupt-context backpressure clears VALID, so restart needn't wait. */
  regs[ctl - IBS_FETCH_CTL] |= valid; queue_error = ENOMEM;
  assert(pmc_ibs_intr(&frame) == 1 && next.pm_pcpu_state[0].pps_stalled);
  assert(!(rdmsr(ctl) & valid) && (rdmsr(ctl2) & disable));
  queue_error = 0; next.pm_pcpu_state[0].pps_stalled = 0;
  delay_us = delay_calls = 0; ibs_start_pmc(0, unit, &next);
  assert(delay_us == 0);
  /* A stop immediately after the enabling write must not be undone by start. */
  ibs_stop_pmc(0, unit, &next);
  inject_at = write_attempts + 3; inject_after = inject_valid = true;
  queue_error = ENOMEM;
  ibs_start_pmc(0, unit, &next);
  assert(next.pm_pcpu_state[0].pps_stalled && (rdmsr(ctl2) & disable));
  assert(cpu_state.pc_status[unit] == IBS_CPU_STOPPED);
 }
}

/* IbsDis reload must freeze CTL2 until the next CTL1 is installed. */
static void rearm_checks(void)
{
 struct pmc pm;
 unsigned ctl, ctl2, before;
 uint64_t valid, disable;
 for (unsigned unit = 0; unit < IBS_NPMCS; unit++) {
  ctl = unit == IBS_PMC_FETCH ? IBS_FETCH_CTL : IBS_OP_CTL;
  ctl2 = unit == IBS_PMC_FETCH ? IBS_FETCH_CTL2 : IBS_OP_CTL2;
  valid = unit == IBS_PMC_FETCH ? IBS_FETCH_CTL_VALID : IBS_OP_CTL_VALID;
  disable = unit == IBS_PMC_FETCH ? IBS_FETCH_CTL2_DISABLE : IBS_OP_CTL2_DISABLE;
  for (unsigned filtered = 0; filtered < 2; filtered++) {
   reset(&pm); ibs_features = CPUID_IBSID_IBSDIS;
   ibs_fetch_ctl2_supported = ibs_op_ctl2_supported = true;
   /* A non-DIS configuration bit must survive all reload writes. */
   pm.pm_md.pm_ibs.ibs_ctl2 = unit == IBS_PMC_FETCH ?
       IBS_FETCH_CTL2_EXCLADDR63EQ1 : IBS_OP_CTL2_EXCLRIP63EQ1;
   if (filtered) {
    pm.pm_caps = PMC_CAP_USER;
    pm.pm_md.pm_ibs.ibs_flag = IBS_FLAG_SW_FILTER;
   }
   regs[(unit == IBS_PMC_FETCH ? IBS_FETCH_LINADDR : IBS_OP_RIP) - IBS_FETCH_CTL] =
       0xffffffff80001000ULL;
   cpu_state.pc_ibspmcs[unit].phw_pmc = &pm;
   ibs_start_pmc(0, unit, &pm);
   regs[ctl - IBS_FETCH_CTL] |= valid;
   before = writes;
   assert(pmc_ibs_intr(&frame) == 1 && enqueues == !filtered);
   assert(writes == before + 3);
   assert(log_writes[before].msr == ctl2);
   assert(log_writes[before].value == (pm.pm_md.pm_ibs.ibs_ctl2 | disable));
   assert(log_writes[before + 1].msr == ctl);
   assert(!(log_writes[before + 1].value & valid));
   assert(log_writes[before + 2].msr == ctl2);
   assert(log_writes[before + 2].value == pm.pm_md.pm_ibs.ibs_ctl2);
   assert(delay_us == 0 && cpu_state.pc_status[unit] == IBS_CPU_RUNNING);
  }
 }
}

/* Only dispatched-op mode with writable count retains the hardware seed. */
static void op_random_checks(void)
{
 struct pmc pm;
 const uint64_t random_mask = 0x7fULL << 32;
 const uint64_t seeds[] = { 0, 0x15ULL << 32, 0x7fULL << 32 };
 uint64_t captured, expected;
 for (unsigned dis = 0; dis < 2; dis++) {
  for (unsigned writable = 0; writable < 2; writable++) {
   for (unsigned dispatched = 0; dispatched < 2; dispatched++) {
    for (unsigned filtered = 0; filtered < 2; filtered++) {
     for (unsigned seed = 0; seed < nitems(seeds); seed++) {
      reset(&pm);
      ibs_features = (dis ? CPUID_IBSID_IBSDIS : 0) |
          (writable ? CPUID_IBSID_RDWROPCNT : 0);
      ibs_op_ctl2_supported = dis;
      if (dispatched) pm.pm_md.pm_ibs.ibs_ctl |= IBS_OP_CTL_COUNTERCONTROL;
      if (filtered) {
       pm.pm_caps = PMC_CAP_USER;
       pm.pm_md.pm_ibs.ibs_flag = IBS_FLAG_SW_FILTER;
      }
      regs[IBS_OP_RIP - IBS_FETCH_CTL] = 0xffffffff80001000ULL;
      cpu_state.pc_ibspmcs[IBS_PMC_OP].phw_pmc = &pm;
      ibs_start_pmc(0, IBS_PMC_OP, &pm);
      /* Non-random current-count bits and VALID must not survive reload. */
      captured = rdmsr(IBS_OP_CTL) | IBS_OP_CTL_VALID |
          (IBS_OP_CTL_CURCNTMASK & ~random_mask) | seeds[seed];
      regs[IBS_OP_CTL - IBS_FETCH_CTL] = captured;
      assert(pmc_ibs_intr(&frame) == 1 && enqueues == !filtered);
      expected = pm.pm_md.pm_ibs.ibs_ctl | IBS_OP_CTL_ENABLE;
      if (writable && dispatched) expected |= seeds[seed];
      assert(rdmsr(IBS_OP_CTL) == expected);
      assert(!(rdmsr(IBS_OP_CTL2) & IBS_OP_CTL2_DISABLE));
      assert(delay_us == 0);
     }
    }
   }
  }
 }
}

/* Rate-limit accepted and filtered streams without queue-dependent recovery. */
static void rate_checks(void)
{
 struct pmc pm, next;
 unsigned ctl, before;
 uint64_t valid;
 for (unsigned unit = 0; unit < IBS_NPMCS; unit++) {
  ctl = unit == IBS_PMC_FETCH ? IBS_FETCH_CTL : IBS_OP_CTL;
  valid = unit == IBS_PMC_FETCH ? IBS_FETCH_CTL_VALID : IBS_OP_CTL_VALID;
  for (unsigned dis = 0; dis < 2; dis++) {
   for (unsigned filtered = 0; filtered < 2; filtered++) {
    reset(&pm); ibs_max_samples_per_tick = 2;
    ibs_features = dis ? CPUID_IBSID_IBSDIS : 0;
    ibs_fetch_ctl2_supported = ibs_op_ctl2_supported = dis;
    if (filtered) {
     pm.pm_caps = PMC_CAP_USER;
     pm.pm_md.pm_ibs.ibs_flag = IBS_FLAG_SW_FILTER;
    }
    regs[(unit == IBS_PMC_FETCH ? IBS_FETCH_LINADDR : IBS_OP_RIP) - IBS_FETCH_CTL] =
        0xffffffff80001000ULL;
    ibs_config_pmc(0, unit, &pm); ibs_start_pmc(0, unit, &pm);
    for (unsigned n = 0; n < 2; n++) {
     regs[ctl - IBS_FETCH_CTL] |= valid;
     assert(pmc_ibs_intr(&frame) == 1);
    }
    assert(enqueues == (filtered ? 0 : 2));
    assert(cpu_state.pc_status[unit] == IBS_CPU_STOPPED);
    assert(cpu_state.pc_throttled[unit] && pmc_sampled && ibs_throttles == 1);
    assert(!pm.pm_pcpu_state[0].pps_stalled);
    /* Repeated flushes in the same tick neither rearm nor lose the request. */
    before = writes; pmc_sampled = 0; ibs_process_samples(0);
    assert(writes == before && pmc_sampled && ibs_throttles == 1);
    /* Queue pressure must remain independently stalled across a tick. */
    ticks++; pm.pm_pcpu_state[0].pps_stalled = 1;
    pmc_sampled = 0; ibs_process_samples(0);
    assert(writes == before && pmc_sampled && pm.pm_pcpu_state[0].pps_stalled);
    pm.pm_pcpu_state[0].pps_stalled = 0;
    pmc_sampled = 0; ibs_process_samples(0);
    assert(cpu_state.pc_status[unit] == IBS_CPU_RUNNING);
    assert(!cpu_state.pc_throttled[unit] && !pmc_sampled);
    /* A fresh tick permits another bounded burst. */
    for (unsigned n = 0; n < 2; n++) {
     regs[ctl - IBS_FETCH_CTL] |= valid; (void)pmc_ibs_intr(&frame);
    }
    assert(ibs_throttles == 2 && cpu_state.pc_throttled[unit]);
    /* Explicit stop and unconfigure cancel any reference to this owner. */
    ibs_stop_pmc(0, unit, &pm); ibs_config_pmc(0, unit, NULL);
    before = writes; ticks++; ibs_process_samples(0);
    assert(writes == before && !cpu_state.pc_throttled[unit]);
    /* Replacing the owner cannot evade this CPU/unit's tick budget. */
    next = pm; ibs_config_pmc(0, unit, &next); ibs_start_pmc(0, unit, &next);
    for (unsigned n = 0; n < 2; n++) {
     regs[ctl - IBS_FETCH_CTL] |= valid; (void)pmc_ibs_intr(&frame);
    }
    ibs_stop_pmc(0, unit, &next); ibs_config_pmc(0, unit, NULL);
    ibs_config_pmc(0, unit, &pm); before = writes; ibs_start_pmc(0, unit, &pm);
    assert(writes == before && cpu_state.pc_throttled[unit]);
    ticks++; pm.pm_pcpu_state[0].pps_cpustate = 0;
    ibs_process_samples(0);
    assert(writes == before && !cpu_state.pc_throttled[unit]);
   }
  }
 }
 /* Fetch and Op can throttle together and both recover after an empty drain. */
 reset(&pm); next = pm; ibs_max_samples_per_tick = 1;
 ibs_config_pmc(0, IBS_PMC_FETCH, &pm); ibs_config_pmc(0, IBS_PMC_OP, &next);
 ibs_start_pmc(0, IBS_PMC_FETCH, &pm); ibs_start_pmc(0, IBS_PMC_OP, &next);
 regs[IBS_FETCH_CTL - IBS_FETCH_CTL] |= IBS_FETCH_CTL_VALID;
 regs[IBS_OP_CTL - IBS_FETCH_CTL] |= IBS_OP_CTL_VALID;
 assert(pmc_ibs_intr(&frame) == 1 && ibs_throttles == 2);
 ticks++; pmc_sampled = 0; ibs_process_samples(0);
 assert(cpu_state.pc_status[0] == IBS_CPU_RUNNING &&
     cpu_state.pc_status[1] == IBS_CPU_RUNNING && !pmc_sampled);
 /* An immediate new NMI during deferred restart must keep its new obligation. */
 reset(&pm); ibs_max_samples_per_tick = 1;
 ibs_features = CPUID_IBSID_IBSDIS;
 ibs_fetch_ctl2_supported = ibs_op_ctl2_supported = true;
 ibs_config_pmc(0, IBS_PMC_FETCH, &pm); ibs_start_pmc(0, IBS_PMC_FETCH, &pm);
 regs[IBS_FETCH_CTL - IBS_FETCH_CTL] |= IBS_FETCH_CTL_VALID;
 (void)pmc_ibs_intr(&frame);
 ticks++; pmc_sampled = 0;
 inject_at = write_attempts + 3; inject_after = inject_valid = true;
 ibs_process_samples(0);
 assert(cpu_state.pc_status[0] == IBS_CPU_STOPPED &&
     cpu_state.pc_throttled[0] && pmc_sampled && ibs_throttles == 2);
 /* A stopped event must never be revived by a stale deferred request. */
 pm.pm_state = 0; before = writes; ticks++; ibs_process_samples(0);
 assert(writes == before && !cpu_state.pc_throttled[0]);
 /* Per-owner accounting survives CPU migration and saturates rather than wrapping. */
 reset(&pm); next = pm;
 ibs_defer_restart(&cpu_state, IBS_PMC_OP, &pm);
 assert(ibs_rate_total(&pm) == 1 && ibs_rate_total(&next) == 0);
 ibs_defer_restart(&cpu_state, IBS_PMC_OP, &pm);
 assert(ibs_rate_total(&pm) == 1); /* same obligation is not counted twice */
 pm.pm_pcpu_state[1].pps_rate_throttles = 3;
 assert(ibs_rate_total(&pm) == 4);
 pm.pm_pcpu_state[1].pps_rate_throttles = UINT64_MAX;
 assert(ibs_rate_total(&pm) == UINT64_MAX);
 pm.pm_pcpu_state[0].pps_rate_throttles = UINT64_MAX;
 cpu_state.pc_throttled[IBS_PMC_OP] = 0;
 ibs_defer_restart(&cpu_state, IBS_PMC_OP, &pm);
 assert(pm.pm_pcpu_state[0].pps_rate_throttles == UINT64_MAX);
 /* Tick wrap and a zero tunable still permit bounded progress. */
 reset(&pm); ticks = ~0U; ibs_max_samples_per_tick = 0;
 ibs_config_pmc(0, IBS_PMC_OP, &pm); ibs_start_pmc(0, IBS_PMC_OP, &pm);
 regs[IBS_OP_CTL - IBS_FETCH_CTL] |= IBS_OP_CTL_VALID;
 (void)pmc_ibs_intr(&frame); assert(cpu_state.pc_throttled[IBS_PMC_OP]);
 ticks = 0; ibs_process_samples(0);
 assert(cpu_state.pc_status[IBS_PMC_OP] == IBS_CPU_RUNNING);
}

static void allocation_period_test(void)
{
 struct pmc pm;
 uint64_t config, maximum;

 reset(&pm);
 for (int ext = 0; ext < 2; ext++) {
  ibs_features = ext ? CPUID_IBSID_OPCNTEXT : 0;
  for (int unit = IBS_PMC_FETCH; unit <= IBS_PMC_OP; unit++) {
   maximum = unit == IBS_PMC_FETCH ? IBS_FETCH_MAX_RATE :
       (ext ? IBS_OP_MAX_RATE : IBS_OP_MAX_RATE_PREEXT);
   config = unit == IBS_PMC_FETCH ? IBS_FETCH_INTERVAL_TO_CTL(65536) :
       IBS_OP_INTERVAL_TO_CTL(65536);
   assert(ibs_validate_period(unit, config, 65536, 65536) == 0);
   assert(ibs_validate_period(unit, 0, 0, 1000) == EINVAL);
   assert(ibs_validate_period(unit, config, 65520, 65520) == EINVAL);
   assert(ibs_validate_period(unit, config, 65537, 65537) == EINVAL);
   assert(ibs_validate_period(unit, config, 65552, 65552) == EINVAL);
   assert(ibs_validate_period(unit, config, 65536, 131072) == EINVAL);
   assert(ibs_validate_period(unit, config, UINT64_MAX, UINT64_MAX) == EINVAL);
   config = unit == IBS_PMC_FETCH ? IBS_FETCH_INTERVAL_TO_CTL(maximum) :
       IBS_OP_INTERVAL_TO_CTL(maximum);
   assert(ibs_validate_period(unit, config, maximum, maximum) == 0);
   assert(ibs_validate_period(unit, config, maximum + 16, maximum + 16) == 0);
   assert(ibs_validate_period(unit, config, IBS_SAMPLE_MAX_PERIOD, IBS_SAMPLE_MAX_PERIOD) == 0);
   assert(ibs_validate_period(unit, config, IBS_SAMPLE_MAX_PERIOD + 16, IBS_SAMPLE_MAX_PERIOD + 16) == EINVAL);
   assert(ibs_validate_period(unit, config, maximum + 16, maximum + 32) == EINVAL);
  }
 }
 ibs_features = 0;
 assert(ibs_validate_period(IBS_PMC_OP, IBS_OP_INTERVAL_TO_CTL(134217712),
     134217712, 134217712) == EINVAL);
 assert(ibs_validate_period(IBS_NPMCS, 0, 65536, 65536) == EINVAL);
}

static void multi_interval_boundary_test(void)
{
 struct pmc pm;
 pmc_value_t value, saved_period;
 uint64_t period, maximum, valid;
 unsigned ctl;

 for (unsigned dis = 0; dis < 2; dis++) {
  for (int unit = IBS_PMC_FETCH; unit <= IBS_PMC_OP; unit++) {
   for (unsigned after = 0; after < 2; after++) {
    reset(&pm);
    ibs_features = CPUID_IBSID_RDWROPCNT | (dis ? CPUID_IBSID_IBSDIS : 0);
    maximum = ibs_hardware_max(unit); period = 2 * maximum + 65536;
    ctl = unit == IBS_PMC_FETCH ? IBS_FETCH_CTL : IBS_OP_CTL;
    assert(ibs_config_pmc(0, unit, &pm) == 0);
    assert(ibs_write_sampling(0, unit, &pm, period, period) == 0);
    assert(ibs_start_pmc(0, unit, &pm) == 0);
    regs[ctl - IBS_FETCH_CTL] |= unit == IBS_PMC_FETCH ?
        IBS_FETCH_COUNT_TO_CTL(4096ULL) : IBS_OP_COUNT_TO_CTL(4096ULL);
    inject_unit = unit; inject_valid = true; inject_after = after;
    inject_at = write_attempts + 1;
    assert(ibs_stop_pmc(0, unit, &pm) == 0);
    assert(ibs_read_sampling(0, unit, &pm, &value, &saved_period) == 0);
    assert(value == period - maximum && saved_period == period);
    assert(enqueues == 0);
   }
   reset(&pm);
   ibs_features = CPUID_IBSID_RDWROPCNT | (dis ? CPUID_IBSID_IBSDIS : 0);
   maximum = ibs_hardware_max(unit); period = 2 * maximum + 65536;
   ctl = unit == IBS_PMC_FETCH ? IBS_FETCH_CTL : IBS_OP_CTL;
   valid = unit == IBS_PMC_FETCH ? IBS_FETCH_CTL_VALID : IBS_OP_CTL_VALID;
   assert(ibs_config_pmc(0, unit, &pm) == 0);
   assert(ibs_write_sampling(0, unit, &pm, period, period) == 0);
   assert(ibs_start_pmc(0, unit, &pm) == 0);
   queue_error = EAGAIN;
   for (unsigned i = 0; rejected == 0; i++) {
    assert(i < 4);
    regs[ctl - IBS_FETCH_CTL] |= valid;
    sample(&pm, unit);
   }
   assert(enqueues == 0 && pm.pm_pcpu_state[0].pps_stalled != 0);
   assert(ibs_read_sampling(0, unit, &pm, &value, &saved_period) == 0);
   assert(value == period && saved_period == period);
   queue_error = 0; pm.pm_pcpu_state[0].pps_stalled = 0;
   assert(ibs_start_pmc(0, unit, &pm) == 0);
   regs[ctl - IBS_FETCH_CTL] |= valid;
   sample(&pm, unit);
   assert(enqueues == 0);
   assert(ibs_read_sampling(0, unit, &pm, &value, &saved_period) == 0);
   assert(value == period - maximum);
  }
 }
 /* Old Op lacks partial-progress reads but can count complete chunks. */
 reset(&pm);
 maximum = IBS_OP_MAX_RATE_PREEXT; period = 2 * maximum + 65536;
 assert(ibs_config_pmc(0, IBS_PMC_OP, &pm) == 0);
 assert(ibs_write_sampling(0, IBS_PMC_OP, &pm, period, period) == 0);
 assert(ibs_write_sampling(0, IBS_PMC_OP, &pm, 1, period) == EINVAL);
 assert(ibs_write_sampling(0, IBS_PMC_OP, &pm, 65537, period) == EINVAL);
 assert(cpu_state.pc_soft_remaining[IBS_PMC_OP] == period);
 assert(ibs_start_pmc(0, IBS_PMC_OP, &pm) == 0);
 regs[IBS_OP_CTL - IBS_FETCH_CTL] |= IBS_OP_COUNT_TO_CTL(4096ULL);
 assert(ibs_stop_pmc(0, IBS_PMC_OP, &pm) == 0);
 assert(ibs_read_sampling(0, IBS_PMC_OP, &pm, &value, &saved_period) == 0);
 assert(value == period);
 assert(ibs_start_pmc(0, IBS_PMC_OP, &pm) == 0);
 for (unsigned i = 0; i < 3; i++) {
  regs[IBS_OP_CTL - IBS_FETCH_CTL] |= IBS_OP_CTL_VALID;
  sample(&pm, IBS_PMC_OP);
  assert(enqueues == (i == 2 ? 1U : 0U));
 }
}

static void multi_interval_test(void)
{
 struct pmc pm;
 pmc_value_t remaining, saved_period;
 uint64_t maximum, period, valid, count, budget, expected;
 unsigned ctl;

 for (unsigned dis = 0; dis < 2; dis++) {
  for (int unit = IBS_PMC_FETCH; unit <= IBS_PMC_OP; unit++) {
   for (unsigned ext = 0; ext < 2; ext++) {
    reset(&pm);
    ibs_features = CPUID_IBSID_RDWROPCNT | (dis ? CPUID_IBSID_IBSDIS : 0) |
        (ext ? CPUID_IBSID_OPCNTEXT : 0);
    maximum = ibs_hardware_max(unit); period = 2 * maximum + 65536;
    ctl = unit == IBS_PMC_FETCH ? IBS_FETCH_CTL : IBS_OP_CTL;
    valid = unit == IBS_PMC_FETCH ? IBS_FETCH_CTL_VALID : IBS_OP_CTL_VALID;
    count = unit == IBS_PMC_FETCH ? IBS_FETCH_COUNT_TO_CTL(4096) : IBS_OP_COUNT_TO_CTL(4096ULL);
    assert(ibs_config_pmc(0, unit, &pm) == 0);
    assert(ibs_write_sampling(0, unit, &pm, period, period) == 0);
    assert(ibs_start_pmc(0, unit, &pm) == 0);
    assert(cpu_state.pc_period[unit] == maximum);
    assert(ibs_read_sampling(0, unit, &pm, &remaining, &saved_period) == 0);
    assert(remaining == period && saved_period == period);

    /* The first overflow is intermediate and still consumes rate budget. */
    ibs_max_samples_per_tick = 1;
    regs[ctl - IBS_FETCH_CTL] |= valid;
    sample(&pm, unit);
    assert(enqueues == 0 && cpu_state.pc_throttled[unit] != 0);
    assert(ibs_read_sampling(0, unit, &pm, &remaining, &saved_period) == 0);
    assert(remaining == period - maximum && saved_period == period);
    ticks++;
    ibs_max_samples_per_tick = 100;
    ibs_process_samples(0);
    assert(cpu_state.pc_throttled[unit] == 0);
    assert(cpu_state.pc_period[unit] == 65536);

    /* Stop in the shortened chunk: count the new 4096 events only once. */
    regs[ctl - IBS_FETCH_CTL] |= count;
    assert(ibs_stop_pmc(0, unit, &pm) == 0);
    expected = period - maximum - 4096;
    for (unsigned i = 0; i < 2; i++) {
     assert(ibs_read_sampling(0, unit, &pm, &remaining, &saved_period) == 0);
     assert(remaining == expected && saved_period == period);
    }
    assert(ibs_config_pmc(0, unit, NULL) == 0);
    assert(cpu_state.pc_soft_period[unit] == 0 && cpu_state.pc_soft_remaining[unit] == 0);
    current_cpu = 1; pm.pm_pcpu_state[1].pps_cpustate = 1;
    assert(ibs_config_pmc(1, unit, &pm) == 0);
    assert(ibs_write_sampling(1, unit, &pm, remaining, saved_period) == 0);
    assert(ibs_start_pmc(1, unit, &pm) == 0);
    for (unsigned i = 0; enqueues == 0; i++) {
     assert(i < 8);
     budget = second_cpu_state.pc_remaining[unit];
     assert(budget <= expected);
     expected -= budget;
     regs[ctl - IBS_FETCH_CTL] |= valid;
     sample(&pm, unit);
     assert(enqueues == (expected == 0 ? 1U : 0U));
     assert(ibs_read_sampling(1, unit, &pm, &remaining, &saved_period) == 0);
     assert(remaining == (expected != 0 ? expected : period));
     assert(saved_period == period);
    }
    assert(ibs_stop_pmc(1, unit, &pm) == 0);
    /* Return to an ordinary fixed interval without retaining old debt. */
    assert(ibs_write_sampling(1, unit, &pm, 65536, 65536) == 0);
    assert(second_cpu_state.pc_soft_period[unit] == 0);
    assert(second_cpu_state.pc_soft_remaining[unit] == 0);
   }
  }
 }
 current_cpu = 0;
}

static void thread_period_test(void)
{
 struct pmc pm;
 pmc_value_t remaining, period;
 uint64_t initial;
 unsigned before;

 for (unsigned dis = 0; dis < 2; dis++) {
  for (int unit = IBS_PMC_FETCH; unit <= IBS_PMC_OP; unit++) {
   reset(&pm);
   ibs_features = CPUID_IBSID_RDWROPCNT | (dis ? CPUID_IBSID_IBSDIS : 0);
   initial = pm.pm_md.pm_ibs.ibs_ctl;
   assert(ibs_config_pmc(0, unit, &pm) == 0);
   assert(ibs_write_sampling(0, unit, &pm, 98304, 131072) == 0);
   assert(ibs_start_pmc(0, unit, &pm) == 0);
   assert(ibs_stop_pmc(0, unit, &pm) == 0);
   assert(ibs_read_sampling(0, unit, &pm, &remaining, &period) == 0);
   assert(remaining == 98304 && period == 131072);
   assert(ibs_config_pmc(0, unit, NULL) == 0);
   current_cpu = 1;
   pm.pm_pcpu_state[1].pps_cpustate = 1;
   assert(ibs_config_pmc(1, unit, &pm) == 0);
   before = writes;
   assert(ibs_write_sampling(1, unit, &pm, remaining, period) == 0);
   assert(writes == before); /* State transport does not touch MSRs. */
   assert(ibs_start_pmc(1, unit, &pm) == 0);
   assert(ibs_read_sampling(1, unit, &pm, &remaining, &period) == 0);
   assert(remaining == 98304 && period == 131072);
   assert(ibs_stop_pmc(1, unit, &pm) == 0);

   /* Another thread using this PMC has a different learned period. */
   assert(ibs_write_sampling(1, unit, &pm, 196608, 262144) == 0);
   assert(ibs_start_pmc(1, unit, &pm) == 0);
   assert(ibs_read_sampling(1, unit, &pm, &remaining, &period) == 0);
   assert(remaining == 196608 && period == 262144);
   assert(ibs_stop_pmc(1, unit, &pm) == 0);
   before = writes;
   assert(ibs_write_sampling(1, unit, &pm, 196608, 131072) == EINVAL);
   assert(ibs_write_sampling(1, unit, &pm, 65536, 65537) == EINVAL);
   assert(ibs_write_sampling(1, unit, &pm, 0, UINT64_MAX) == EINVAL);
   assert(writes == before);
   assert(ibs_read_sampling(1, unit, &pm, &remaining, &period) == 0);
   assert(remaining == 196608 && period == 262144);
   assert(pm.pm_md.pm_ibs.ibs_ctl == initial);

   /* Completed saved intervals reload their saved period on start. */
   assert(ibs_write_sampling(1, unit, &pm, 0, 131072) == 0);
   assert(ibs_start_pmc(1, unit, &pm) == 0);
   assert(ibs_read_sampling(1, unit, &pm, &remaining, &period) == 0);
   assert(remaining == 131072 && period == 131072);
  }
 }
 current_cpu = 0;
}

static void cpu_period_test(void)
{
 struct pmc pm;
 pmc_value_t value;
 uint64_t original, config, valid;
 unsigned ctl;

 for (unsigned dis = 0; dis < 2; dis++) {
  for (int unit = IBS_PMC_FETCH; unit <= IBS_PMC_OP; unit++) {
   reset(&pm);
   ibs_features = CPUID_IBSID_RDWROPCNT | (dis ? CPUID_IBSID_IBSDIS : 0);
   pm.pm_md.pm_ibs.ibs_ctl |= unit == IBS_PMC_FETCH ?
       IBS_FETCH_CTL_RANDOMIZE : IBS_OP_CTL_COUNTERCONTROL;
   original = pm.pm_md.pm_ibs.ibs_ctl;
   ctl = unit == IBS_PMC_FETCH ? IBS_FETCH_CTL : IBS_OP_CTL;
   valid = unit == IBS_PMC_FETCH ? IBS_FETCH_CTL_VALID : IBS_OP_CTL_VALID;
   assert(ibs_config_pmc(0, unit, &pm) == 0);
   assert(ibs_config_pmc(1, unit, &pm) == 0);
   /* Model different learned periods without modifying shared policy. */
   second_cpu_state.pc_period[unit] = 131072;
   second_cpu_state.pc_remaining[unit] = 131072;
   pm.pm_pcpu_state[1].pps_cpustate = 1;
   for (unsigned cpu = 0; cpu < 2; cpu++) {
    current_cpu = cpu;
    assert(ibs_start_pmc(cpu, unit, &pm) == 0);
    config = rdmsr(ctl);
    assert(ibs_remaining(unit, config) == (cpu ? 131072 : 65536));
    assert((config & (unit == IBS_PMC_FETCH ? IBS_FETCH_CTL_RANDOMIZE :
        IBS_OP_CTL_COUNTERCONTROL)) != 0);
    regs[ctl - IBS_FETCH_CTL] |= valid;
    sample(&pm, unit);
    assert(ibs_read_pmc(cpu, unit, &pm, &value) == 0);
    /* Op's simulated completed CurCnt seed is zero in this fixture. */
    assert(value == (cpu ? 131072 : 65536));
    if (cpu == 1) {
     ibs_max_samples_per_tick = 1;
     regs[ctl - IBS_FETCH_CTL] |= valid;
     sample(&pm, unit);
     assert(second_cpu_state.pc_throttled[unit] != 0);
     assert(second_cpu_state.pc_remaining[unit] == 131072);
     ticks++;
     ibs_process_samples(cpu);
     assert(second_cpu_state.pc_throttled[unit] == 0);
     assert(ibs_read_pmc(cpu, unit, &pm, &value) == 0 && value == 131072);
    }
    assert(ibs_stop_pmc(cpu, unit, &pm) == 0);
    assert(ibs_read_pmc(cpu, unit, &pm, &value) == 0);
    assert(value == (cpu ? 131072 : 65536));
    assert(pm.pm_md.pm_ibs.ibs_ctl == original);
   }
   /* A new control-path write restores the shared initial period. */
   assert(ibs_write_pmc(1, unit, &pm, 65536) == 0);
   assert(second_cpu_state.pc_period[unit] == 65536);
   assert(ibs_config_pmc(1, unit, NULL) == 0);
   assert(second_cpu_state.pc_period[unit] == 0);
   assert(cpu_state.pc_period[unit] == 65536);
  }
 }
 current_cpu = 0;
}

static void remaining_period_test(void)
{
 struct pmc pm, other;
 pmc_value_t value;
 unsigned ctl;
 uint64_t count, valid;

 for (int dis = 0; dis < 2; dis++) {
  for (int unit = IBS_PMC_FETCH; unit <= IBS_PMC_OP; unit++) {
   reset(&pm);
   ibs_features = CPUID_IBSID_RDWROPCNT | (dis ? CPUID_IBSID_IBSDIS : 0);
   ctl = unit == IBS_PMC_FETCH ? IBS_FETCH_CTL : IBS_OP_CTL;
   valid = unit == IBS_PMC_FETCH ? IBS_FETCH_CTL_VALID : IBS_OP_CTL_VALID;
   ibs_config_pmc(0, unit, &pm);
   assert(ibs_write_pmc(0, unit, &pm, 65536) == 0);
   assert(writes == 0);
   ibs_start_pmc(0, unit, &pm);
   count = unit == IBS_PMC_FETCH ? IBS_FETCH_COUNT_TO_CTL(4096ULL) :
       IBS_OP_COUNT_TO_CTL(4096ULL);
   regs[ctl - IBS_FETCH_CTL] |= count;
   ibs_stop_pmc(0, unit, &pm);
   assert(ibs_read_pmc(0, unit, &pm, &value) == 0 && value == 61440);
   /* The MI thread value survives another owner of the same unit. */
   other = pm;
   ibs_config_pmc(0, unit, NULL);
   ibs_config_pmc(0, unit, &other);
   assert(cpu_state.pc_remaining[unit] == 65536);
   ibs_config_pmc(0, unit, NULL);
   ibs_config_pmc(0, unit, &pm);
   assert(ibs_write_pmc(0, unit, &pm, value) == 0);
   ibs_start_pmc(0, unit, &pm);
   assert((rdmsr(ctl) & count) == count);
   ibs_read_pmc(0, unit, &pm, &value);
   assert(value == 61440);
   /* An overflow reloads the full period, never the completed prefix. */
   regs[ctl - IBS_FETCH_CTL] |= valid;
   sample(&pm, unit);
   ibs_read_pmc(0, unit, &pm, &value);
   assert(value == 65536);
   assert(ibs_write_pmc(0, unit, &pm, 65537) == EINVAL);
  }
 }
 /* A completed NMI may clear VALID before stop reads its snapshot. */
 for (int dis = 0; dis < 2; dis++) {
  for (int unit = IBS_PMC_FETCH; unit <= IBS_PMC_OP; unit++) {
   for (int after = 0; after < 2; after++) {
    reset(&pm);
    ibs_features = CPUID_IBSID_RDWROPCNT | (dis ? CPUID_IBSID_IBSDIS : 0);
    ibs_config_pmc(0, unit, &pm);
    ibs_start_pmc(0, unit, &pm);
    inject_unit = unit; inject_valid = true; inject_after = after;
    inject_at = write_attempts + 1;
    ibs_stop_pmc(0, unit, &pm);
    ibs_read_pmc(0, unit, &pm, &value);
    assert(hook_calls == 1 && enqueues == 0 && value == 0);
    assert(ibs_write_pmc(0, unit, &pm, 32768) == 0);
    ibs_read_pmc(0, unit, &pm, &value);
    assert(value == 32768); /* A subsequent explicit write replaces completion. */
   }
  }
 }
 reset(&pm);
 ibs_config_pmc(0, IBS_PMC_OP, &pm);
 ibs_start_pmc(0, IBS_PMC_OP, &pm);
 regs[IBS_OP_CTL - IBS_FETCH_CTL] |= IBS_OP_COUNT_TO_CTL(1234ULL);
 ibs_stop_pmc(0, IBS_PMC_OP, &pm);
 ibs_read_pmc(0, IBS_PMC_OP, &pm, &value);
 assert(value == 65536); /* No RDWROPCNT: do not interpret reserved bits. */
 assert(ibs_remaining(IBS_PMC_OP, IBS_OP_INTERVAL_TO_CTL(65536) |
     IBS_OP_CTL_VALID | IBS_OP_COUNT_TO_CTL(127ULL)) == 0);
}

/* Interleave two CPUs and carry the MI per-thread value across migration. */
static void migration_period_test(void)
{
 struct pmc pm, other;
 pmc_value_t outgoing, value;
 unsigned ctl;
 uint64_t enable;

 for (int dis = 0; dis < 2; dis++) {
  for (int unit = IBS_PMC_FETCH; unit <= IBS_PMC_OP; unit++) {
   reset(&pm);
   pm.pm_pcpu_state[1].pps_cpustate = 1;
   other = pm;
   ibs_features = CPUID_IBSID_RDWROPCNT | (dis ? CPUID_IBSID_IBSDIS : 0);
   ctl = unit == IBS_PMC_FETCH ? IBS_FETCH_CTL : IBS_OP_CTL;
   enable = unit == IBS_PMC_FETCH ? IBS_FETCH_CTL_ENABLE : IBS_OP_CTL_ENABLE;
   ibs_config_pmc(0, unit, &pm);
   assert(ibs_write_pmc(0, unit, &pm, 61440) == 0);
   ibs_start_pmc(0, unit, &pm);
   current_cpu = 1;
   ibs_config_pmc(1, unit, &pm);
   assert(ibs_write_pmc(1, unit, &pm, 32768) == 0);
   ibs_start_pmc(1, unit, &pm);
   current_cpu = 0;
   ibs_stop_pmc(0, unit, &pm);
   ibs_read_pmc(0, unit, &pm, &outgoing);
   assert(outgoing == 61440);
   ibs_config_pmc(0, unit, NULL);
   current_cpu = 1;
   ibs_read_pmc(1, unit, &pm, &value);
   assert(value == 32768 && (rdmsr(ctl) & enable));
   ibs_stop_pmc(1, unit, &pm);
   ibs_config_pmc(1, unit, NULL);
   ibs_config_pmc(1, unit, &pm);
   assert(ibs_write_pmc(1, unit, &pm, outgoing) == 0);
   ibs_start_pmc(1, unit, &pm);
   ibs_read_pmc(1, unit, &pm, &value);
   assert(value == 61440);
   current_cpu = 0;
   ibs_config_pmc(0, unit, &other);
   ibs_start_pmc(0, unit, &other);
   ibs_read_pmc(0, unit, &other, &value);
   assert(value == 65536);
   /* Each CPU's rate limit and pending work remain independent. */
   ibs_max_samples_per_tick = 1;
   sample(&other, unit);
   assert(cpu_state.pc_throttled[unit] == 1);
   assert(second_cpu_state.pc_throttled[unit] == 0);
   assert(cpu_sampled[0] == 1 && cpu_sampled[1] == 0);
   current_cpu = 1;
   ibs_read_pmc(1, unit, &pm, &value);
   assert(value == 61440 && (rdmsr(ctl) & enable));
   sample(&pm, unit);
   assert(second_cpu_state.pc_throttled[unit] == 1);
   assert(pm.pm_pcpu_state[1].pps_rate_throttles == 1);
   ibs_stop_pmc(1, unit, &pm);
   ibs_config_pmc(1, unit, NULL);
   pm.pm_pcpu_state[1].pps_cpustate = 0;
   current_cpu = 0;
   ibs_stop_pmc(0, unit, &other);
   ibs_config_pmc(0, unit, NULL);
   ibs_config_pmc(0, unit, &pm);
   ibs_start_pmc(0, unit, &pm); /* Same-tick budget follows the CPU. */
   assert(cpu_state.pc_throttled[unit] == 1);
   assert(pm.pm_pcpu_state[0].pps_rate_throttles == 1);
   ticks++;
   current_cpu = 1;
   ibs_process_samples(1);
   assert(!(rdmsr(ctl) & enable));
   current_cpu = 0;
   ibs_process_samples(0);
   assert(rdmsr(ctl) & enable);
   assert(ibs_rate_total(&pm) == 2);
  }
 }
 current_cpu = 0;
}

static void set_period_test(void)
{
 struct pmc pm;
 struct pmc_classdep pcd = { .pcd_set_period = set_period_callback,
     .pcd_thread_extra_size = sizeof(struct ibs_rate_thread_state),
     .pcd_thread_extra_rows = IBS_NPMCS };
 struct pmc_process processes[2];
 struct pmc_thread threads[4];
 struct pmc_target targets[2];
 int locks[2];
 uint64_t config, config2;

 for (int virtual = 0; virtual < 2; virtual++) {
  for (int unit = IBS_PMC_FETCH; unit <= IBS_PMC_OP; unit++) {
   reset(&pm);
   ibs_features = CPUID_IBSID_OPCNTEXT;
   pm.pm_state = 0;
   pm.pm_mode = virtual ? PMC_MODE_TS : PMC_MODE_SS;
   pm.pm_row = 1;
   pm.pm_md.pm_ibs.ibs_ctl |= unit == IBS_PMC_FETCH ?
       IBS_FETCH_CTL_RANDOMIZE : IBS_OP_CTL_COUNTERCONTROL;
   pm.pm_md.pm_ibs.ibs_ctl2 = 0x100;
   config2 = pm.pm_md.pm_ibs.ibs_ctl2;
   assert(ibs_set_period(unit, &pm, 131072) == 0);
   config = pm.pm_md.pm_ibs.ibs_ctl;
   expected_old_period = pm.pm_sc.pm_reloadcount = 131072;
   LIST_INIT(&pm.pm_targets);
   memset(processes, 0, sizeof(processes));
   memset(threads, 0, sizeof(threads)); memset(locks, 0, sizeof(locks));
   if (virtual) {
    for (unsigned i = 0; i < 2; i++) {
     processes[i].pp_tdslock = &locks[i];
     processes[i].pp_pmcs[0].pp_pmcval = 42;
     processes[i].pp_pmcs[1].pp_pmcval = 100000;
     LIST_INIT(&processes[i].pp_tds);
     targets[i].pt_process = &processes[i];
     LIST_INSERT_HEAD(&pm.pm_targets, &targets[i], pt_next);
     for (unsigned j = 0; j < 2; j++) {
      struct pmc_thread *pt = &threads[i * 2 + j];
      pt->pt_pmcs[0].pt_pmcval = 42;
      pt->pt_pmcs[0].pt_pmcperiod = 84;
      pt->pt_pmcs[1].pt_pmcval = 100000;
      pt->pt_pmcs[1].pt_pmcperiod = 131072;
      pt->pt_pmcs[1].pt_pmcnextperiod = 262144;
      pt->extra[unit].clock.elapsed = 123;
      LIST_INSERT_HEAD(&processes[i].pp_tds, pt, pt_next);
     }
    }
   }
   period_step = period_calls = period_locks = 0;
   assert(pmc_set_sampling_period(&pm, &pcd, unit, 65537) == EINVAL);
   assert(pm.pm_sc.pm_reloadcount == 131072 && pm.pm_md.pm_ibs.ibs_ctl == config);
   assert(period_calls == 1 && period_locks == 0);
   if (virtual) assert(threads[0].pt_pmcs[1].pt_pmcval == 100000 &&
       threads[0].pt_pmcs[1].pt_pmcperiod == 131072 &&
       threads[0].pt_pmcs[1].pt_pmcnextperiod == 262144);
   period_step = period_calls = period_locks = 0;
   assert(pmc_set_sampling_period(&pm, &pcd, unit, 65536) == 0);
   assert(ibs_period(&pm, unit) == 65536 && pm.pm_sc.pm_reloadcount == 65536);
   assert(pm.pm_md.pm_ibs.ibs_ctl2 == config2);
   assert((pm.pm_md.pm_ibs.ibs_ctl & (unit == IBS_PMC_FETCH ?
       IBS_FETCH_CTL_RANDOMIZE : IBS_OP_CTL_COUNTERCONTROL)) != 0);
   assert(period_calls == 1 && period_locks == (virtual ? 2 : 0));
   if (virtual) for (unsigned i = 0; i < 4; i++)
    assert(threads[i].extra[unit].clock.elapsed == 0);
   if (virtual) {
    for (unsigned i = 0; i < 2; i++) {
     assert(locks[i] == 0 && processes[i].pp_pmcs[0].pp_pmcval == 42);
     assert(processes[i].pp_pmcs[1].pp_pmcval == 65536);
    }
    for (unsigned i = 0; i < 4; i++)
     assert(threads[i].pt_pmcs[0].pt_pmcval == 42 && threads[i].pt_pmcs[1].pt_pmcval == 0 &&
         threads[i].pt_pmcs[0].pt_pmcperiod == 84 && threads[i].pt_pmcs[1].pt_pmcperiod == 0 &&
         threads[i].pt_pmcs[1].pt_pmcnextperiod == 0);
   }
   /* A class with extras only for row zero must not touch row one. */
   if (virtual && unit == IBS_PMC_OP) {
    pcd.pcd_thread_extra_rows = 1;
    threads[0].extra[unit].clock.elapsed = 987;
    expected_old_period = pm.pm_sc.pm_reloadcount;
    period_step = period_calls = period_locks = 0;
    assert(pmc_set_sampling_period(&pm, &pcd, unit, 65536) == 0);
    assert(threads[0].extra[unit].clock.elapsed == 987);
    pcd.pcd_thread_extra_rows = IBS_NPMCS;
   }
   expected_old_period = pm.pm_sc.pm_reloadcount;
   period_step = period_calls = period_locks = 0;
   uint64_t long_period = 2 * ibs_hardware_max(unit) + 65536;
   assert(pmc_set_sampling_period(&pm, &pcd, unit, long_period) == 0);
   assert(pm.pm_sc.pm_reloadcount == long_period);
   assert(ibs_period(&pm, unit) == ibs_hardware_max(unit));
   assert(ibs_validate_period(unit, pm.pm_md.pm_ibs.ibs_ctl, long_period, long_period) == 0);
   assert(ibs_config_pmc(0, unit, &pm) == 0);
   assert(ibs_write_pmc(0, unit, &pm, long_period) == 0);
   assert(cpu_state.pc_soft_period[unit] == long_period);
   assert(cpu_state.pc_soft_remaining[unit] == long_period);
   assert(ibs_config_pmc(0, unit, NULL) == 0);
   expected_old_period = long_period;
   period_step = period_calls = period_locks = 0;
   assert(pmc_set_sampling_period(&pm, &pcd, unit, 65536) == 0);
   expected_old_period = 65536;
   period_step = period_calls = period_locks = 0;
   pm.pm_state = PMC_STATE_RUNNING;
   assert(pmc_set_sampling_period(&pm, &pcd, unit, 131072) == EBUSY);
   assert(period_step == 0 && period_calls == 0 && period_locks == 0);
   assert(pm.pm_sc.pm_reloadcount == 65536);
  }
 }
}

static uint64_t rate_test_random(uint64_t *state)
{
 *state ^= *state << 13;
 *state ^= *state >> 7;
 *state ^= *state << 17;
 return *state;
}

/* A completion interrupt racing stop consumes exactly one hardware chunk. */
static void pending_period_state_test(void)
{
 struct pmc pm;
 pmc_value_t remaining, period, next;
 uint64_t long_period, short_period = 65536, chunk;

 for (unsigned unit = 0; unit < IBS_NPMCS; unit++) {
  reset(&pm);
  ibs_features = CPUID_IBSID_RDWROPCNT;
  long_period = 2 * ibs_hardware_max(unit) + 65536;
  assert(ibs_config_pmc(0, unit, &pm) == 0);
  assert(ibs_write_sampling_state(0, unit, &pm, long_period,
      long_period, short_period) == 0);
  chunk = cpu_state.pc_remaining[unit];
  assert(!ibs_advance_interval(&cpu_state, unit));
  assert(ibs_read_sampling_state(0, unit, &pm, &remaining, &period, &next) == 0);
  assert(remaining == long_period - chunk && period == long_period && next == short_period);
  assert(ibs_config_pmc(0, unit, NULL) == 0);
  current_cpu = 1;
  assert(ibs_config_pmc(1, unit, &pm) == 0);
  assert(ibs_write_sampling_state(1, unit, &pm, remaining, period, next) == 0);
  while (!ibs_advance_interval(&second_cpu_state, unit)) { }
  assert(second_cpu_state.pc_soft_period[unit] == short_period);
  assert(second_cpu_state.pc_soft_remaining[unit] == short_period);
  assert(second_cpu_state.pc_next_period[unit] == 0);
  assert(ibs_write_sampling_state(1, unit, &pm, short_period,
      short_period, long_period) == 0);
  assert(ibs_start_pmc(1, unit, &pm) == 0);
  expected_sample_weight = short_period;
  sample(&pm, unit);
  assert(enqueues == 1);
  expected_sample_weight = 0;
  assert(second_cpu_state.pc_soft_period[unit] == long_period);
  assert(ibs_write_sampling_state(1, unit, &pm, short_period,
      short_period, 65537) == EINVAL);
  assert(second_cpu_state.pc_soft_period[unit] == long_period);
  assert(ibs_config_pmc(1, unit, NULL) == 0);
  assert(second_cpu_state.pc_next_period[unit] == 0);
 }
 current_cpu = 0;
}

static void long_period_stop_race_test(void)
{
 struct pmc pm;
 pmc_value_t remaining, period;
 uint64_t long_period, chunk;

 for (unsigned unit = 0; unit < IBS_NPMCS; unit++) {
  for (unsigned dis = 0; dis < 2; dis++) {
   for (unsigned after = 0; after < 2; after++) {
    reset(&pm);
    ibs_features = CPUID_IBSID_RDWROPCNT |
        (dis ? CPUID_IBSID_IBSDIS : 0);
    ibs_fetch_ctl2_supported = ibs_op_ctl2_supported = dis;
    long_period = 2 * ibs_hardware_max(unit) + 65536;
    pm.pm_sc.pm_reloadcount = long_period;
    cpu_state.pc_ibspmcs[unit].phw_pmc = &pm;
    assert(ibs_write_sampling(0, unit, &pm, long_period, long_period) == 0);
    chunk = cpu_state.pc_remaining[unit];
    assert(ibs_start_pmc(0, unit, &pm) == 0);
    inject_unit = unit; inject_valid = true;
    inject_at = write_attempts + 1; inject_after = after;
    assert(ibs_stop_pmc(0, unit, &pm) == 0);
    assert(hook_calls == 1 && enqueues == 0);
    assert(ibs_read_sampling(0, unit, &pm, &remaining, &period) == 0);
    assert(period == long_period && remaining == long_period - chunk);
   }
  }
 }
}

static void progress_snapshot_test(void)
{
 struct pmc pm;
 uint64_t events, epoch, ctl, mask, valid, count;

 for (unsigned unit = 0; unit < IBS_NPMCS; unit++) {
  reset(&pm);
  ibs_features = CPUID_IBSID_RDWROPCNT;
  pm.pm_md.pm_ibs.ibs_flag = IBS_RATE_TRACK_INTERNAL;
  if (unit == IBS_PMC_OP) pm.pm_md.pm_ibs.ibs_ctl |= IBS_OP_CTL_COUNTERCONTROL;
  ctl = unit == IBS_PMC_FETCH ? IBS_FETCH_CTL : IBS_OP_CTL;
  mask = unit == IBS_PMC_FETCH ? IBS_FETCH_CTL_CURCNTMASK : IBS_OP_CTL_CURCNTMASK;
  valid = unit == IBS_PMC_FETCH ? IBS_FETCH_CTL_VALID : IBS_OP_CTL_VALID;
  assert(ibs_config_pmc(0, unit, &pm) == 0);
  assert(ibs_write_sampling(0, unit, &pm, 65536, 65536) == 0);
  assert(ibs_start_pmc(0, unit, &pm) == 0);
  assert(ibs_progress_snapshot(&cpu_state, unit, &pm, &events, &epoch));
  assert(events == 0 && epoch == 1);
  struct pmc other = pm;
  assert(!ibs_progress_snapshot(&cpu_state, unit, &other, &events, &epoch));
  count = unit == IBS_PMC_FETCH ? 4096 : 4133;
  regs[ctl - IBS_FETCH_CTL] = (regs[ctl - IBS_FETCH_CTL] & ~mask) |
      (unit == IBS_PMC_FETCH ? IBS_FETCH_COUNT_TO_CTL(count) : IBS_OP_COUNT_TO_CTL(count));
  assert(ibs_progress_snapshot(&cpu_state, unit, &pm, &events, &epoch));
  assert(events == count);
  /* An NMI between MSR and sequence reads invalidates this snapshot. */
  inject_unit = unit; inject_valid = true; inject_progress_read = true;
  events = 9; epoch = 9;
  assert(!ibs_progress_snapshot(&cpu_state, unit, &pm, &events, &epoch));
  assert(events == 9 && epoch == 9 && !inject_progress_read);
  assert(ibs_progress_snapshot(&cpu_state, unit, &pm, &events, &epoch));
  assert(events == (unit == IBS_PMC_FETCH ? 0U : 65536U));
  assert(epoch == (unit == IBS_PMC_FETCH ? 2U : 1U));
  assert(cpu_state.pc_progress_preload[unit] == (unit == IBS_PMC_OP ? 37U : 0U));
  count = cpu_state.pc_progress_preload[unit] + 1024;
  regs[ctl - IBS_FETCH_CTL] = (regs[ctl - IBS_FETCH_CTL] & ~mask) |
      (unit == IBS_PMC_FETCH ? IBS_FETCH_COUNT_TO_CTL(count) : IBS_OP_COUNT_TO_CTL(count));
  assert(ibs_progress_snapshot(&cpu_state, unit, &pm, &events, &epoch));
  assert(events == (unit == IBS_PMC_FETCH ? 1024U : 65536U + 1024U));
  if (unit == IBS_PMC_FETCH)
   regs[ctl - IBS_FETCH_CTL] = (regs[ctl - IBS_FETCH_CTL] & ~mask) |
       IBS_FETCH_COUNT_TO_CTL(65536);
  regs[ctl - IBS_FETCH_CTL] |= valid;
  uint64_t completed;
  if (unit == IBS_PMC_FETCH) {
   /* Any VALID count, including synthetic garbage, is unusable. */
   regs[ctl - IBS_FETCH_CTL] = (regs[ctl - IBS_FETCH_CTL] & ~mask) |
       IBS_FETCH_COUNT_TO_CTL(16) | valid;
   assert(!ibs_progress_snapshot(&cpu_state, unit, &pm, &completed, &epoch));
  } else {
   assert(ibs_progress_snapshot(&cpu_state, unit, &pm, &completed, &epoch));
  }
  assert(pmc_ibs_intr(&frame) == 1);
  assert(ibs_progress_snapshot(&cpu_state, unit, &pm, &events, &epoch));
  if (unit == IBS_PMC_FETCH)
   assert(events == 0 && epoch == 3);
  else
   assert(events == completed && events == 131072 - 37U);
  assert(ibs_stop_pmc(0, unit, &pm) == 0);
  assert(!ibs_progress_snapshot(&cpu_state, unit, &pm, &events, &epoch));
  assert(ibs_start_pmc(0, unit, &pm) == 0);
  assert(ibs_progress_snapshot(&cpu_state, unit, &pm, &events, &epoch) &&
      epoch == (unit == IBS_PMC_FETCH ? 4U : 2U));
  assert(ibs_stop_pmc(0, unit, &pm) == 0);
  assert(ibs_config_pmc(0, unit, NULL) == 0);
  assert(ibs_config_pmc(0, unit, &pm) == 0);
  assert(ibs_write_sampling(0, unit, &pm, 65536, 65536) == 0);
  assert(ibs_start_pmc(0, unit, &pm) == 0);
  assert(ibs_progress_snapshot(&cpu_state, unit, &pm, &events, &epoch) &&
      epoch == (unit == IBS_PMC_FETCH ? 5U : 3U));
  assert(events == 0);
  if (unit == IBS_PMC_FETCH) {
   cpu_state.pc_progress_preload[unit] = 4096;
   regs[ctl - IBS_FETCH_CTL] = (regs[ctl - IBS_FETCH_CTL] & ~mask) | valid;
   assert(pmc_ibs_intr(&frame) == 1);
   assert(ibs_progress_snapshot(&cpu_state, unit, &pm, &events, &epoch));
   assert(events == 0 && epoch == 6);
   assert((cpu_state.pc_progress_seq[unit] & 1) == 0);
  }
 }
 /* Throttling and queue stalls close the sequence and restart a new epoch. */
 for (unsigned unit = 0; unit < IBS_NPMCS; unit++) {
  for (unsigned stall = 0; stall < 2; stall++) {
   reset(&pm); ibs_features = CPUID_IBSID_RDWROPCNT;
   pm.pm_md.pm_ibs.ibs_flag = IBS_RATE_TRACK_INTERNAL;
   ctl = unit == IBS_PMC_FETCH ? IBS_FETCH_CTL : IBS_OP_CTL;
   valid = unit == IBS_PMC_FETCH ? IBS_FETCH_CTL_VALID : IBS_OP_CTL_VALID;
   assert(ibs_config_pmc(0, unit, &pm) == 0);
   assert(ibs_write_sampling(0, unit, &pm, 65536, 65536) == 0);
   assert(ibs_start_pmc(0, unit, &pm) == 0);
   if (unit == IBS_PMC_FETCH)
    regs[ctl - IBS_FETCH_CTL] |= IBS_FETCH_COUNT_TO_CTL(65536);
   regs[ctl - IBS_FETCH_CTL] |= valid;
   if (stall) queue_error = EAGAIN;
   else ibs_max_samples_per_tick = 1;
   assert(pmc_ibs_intr(&frame) == 1);
   assert((cpu_state.pc_progress_seq[unit] & 1) == 0);
   assert(!ibs_progress_snapshot(&cpu_state, unit, &pm, &events, &epoch));
   if (stall) {
    queue_error = 0; pm.pm_pcpu_state[0].pps_stalled = 0;
    assert(ibs_start_pmc(0, unit, &pm) == 0);
   } else {
    ticks++; ibs_max_samples_per_tick = 100; ibs_process_samples(0);
   }
   assert(ibs_progress_snapshot(&cpu_state, unit, &pm, &events, &epoch));
   assert(epoch == (unit == IBS_PMC_FETCH ? 3U : 2U));
   assert(events == (unit == IBS_PMC_FETCH ? 0U : 65536U));
  }
 }
 /* Op hardware without readable current counts is not eligible. */
 ibs_features = 0;
 assert(!ibs_progress_snapshot(&cpu_state, IBS_PMC_OP, &pm, &events, &epoch));
}

static void rate_interrupt_delivery_test(void)
{
 struct pmc pm;
 uint64_t first, next;

 for (int unit = IBS_PMC_FETCH; unit <= IBS_PMC_OP; unit++) {
  reset(&pm); ibs_features = CPUID_IBSID_RDWROPCNT;
  pm.pm_md.pm_ibs.ibs_flag = IBS_RATE_TRACK_INTERNAL;
  assert(ibs_config_pmc(0, unit, &pm) == 0);
  first = 65536;
  assert(ibs_write_sampling(0, unit, &pm, first, first) == 0);
  pm.pm_md.pm_ibs.ibs_target_hz = 100;
  assert(ibs_start_pmc(0, unit, &pm) == 0);
  expected_sample_weight = first;
  mock_tsc = 1000; sample(&pm, unit);
  assert(cpu_state.pc_rate_interrupt[unit].valid && enqueues == 1);
  assert(cpu_state.pc_period[unit] == first);
  mock_tsc += 1000000; sample(&pm, unit);
  next = 139264;
  assert(enqueues == 2 && cpu_state.pc_soft_period[unit] == next);
  assert(cpu_state.pc_remaining[unit] == next);
  assert(cpu_state.pc_period[unit] == next);
  /* Clock loss invalidates the baseline, but does not alter the sample. */
  expected_sample_weight = next;
  mock_clock_unstable = true; mock_tsc += 1000000; sample(&pm, unit);
  assert(!cpu_state.pc_rate_interrupt[unit].valid && enqueues == 3);
  assert(cpu_state.pc_soft_period[unit] == next);
  mock_clock_unstable = false; mock_tsc += 1000000; sample(&pm, unit);
  assert(cpu_state.pc_rate_interrupt[unit].valid && enqueues == 4);
  assert(cpu_state.pc_soft_period[unit] == next);
  /* A calibration change during the timestamp read cannot bridge epochs. */
  mock_clock_epoch_during_read = true; mock_tsc += 1000000; sample(&pm, unit);
  assert(!cpu_state.pc_rate_interrupt[unit].valid && enqueues == 5);
  assert(cpu_state.pc_soft_period[unit] == next);
  mock_clock_epoch_during_read = false; mock_tsc += 1000000; sample(&pm, unit);
  assert(cpu_state.pc_rate_interrupt[unit].valid && enqueues == 6);
  /* Restart retains the active-time window for this configured PMC. */
  assert(ibs_stop_pmc(0, unit, &pm) == 0);
  assert(ibs_start_pmc(0, unit, &pm) == 0);
  mock_tsc += 1000000; sample(&pm, unit);
  assert(cpu_state.pc_soft_period[unit] != next && enqueues == 7);
  next = cpu_state.pc_soft_period[unit]; expected_sample_weight = next;
  assert(ibs_stop_pmc(0, unit, &pm) == 0);
  assert(ibs_config_pmc(0, unit, NULL) == 0);
  assert(pm.pm_md.pm_ibs.ibs_target_hz == 100 &&
      !cpu_state.pc_rate_interrupt[unit].valid);
  /* Target belongs to the PMC; a new owner cannot inherit its baseline. */
  struct pmc other = pm;
  other.pm_md.pm_ibs.ibs_target_hz = 0;
  assert(ibs_config_pmc(0, unit, &other) == 0);
  assert(!cpu_state.pc_rate_interrupt[unit].valid);
  assert(ibs_config_pmc(0, unit, NULL) == 0);
  /* The same PMC keeps its target when scheduled on another CPU. */
  current_cpu = 1;
  assert(ibs_config_pmc(1, unit, &pm) == 0);
  assert(ibs_write_sampling(1, unit, &pm, next, next) == 0);
  assert(ibs_start_pmc(1, unit, &pm) == 0);
  mock_tsc += 1000000; sample(&pm, unit);
  assert(second_cpu_state.pc_rate_interrupt[unit].valid);
  assert(second_cpu_state.pc_soft_period[unit] == 0);
  mock_tsc += 1000000; sample(&pm, unit);
  assert(second_cpu_state.pc_soft_period[unit] != 0);
  assert(ibs_stop_pmc(1, unit, &pm) == 0);
  assert(ibs_config_pmc(1, unit, NULL) == 0);
  current_cpu = 0;
  expected_sample_weight = 0;

  /* Intermediate hardware chunks never act as completed samples. */
  reset(&pm); ibs_features = CPUID_IBSID_RDWROPCNT;
  pm.pm_md.pm_ibs.ibs_flag = IBS_RATE_TRACK_INTERNAL;
  assert(ibs_config_pmc(0, unit, &pm) == 0);
  first = 2 * ibs_hardware_max(unit) + 65536;
  assert(ibs_write_sampling(0, unit, &pm, first, first) == 0);
  pm.pm_md.pm_ibs.ibs_target_hz = 100;
  assert(ibs_start_pmc(0, unit, &pm) == 0);
  expected_sample_weight = first;
  mock_tsc = 1000; sample(&pm, unit);
  assert(enqueues == 0 && !cpu_state.pc_rate_interrupt[unit].valid);
  sample(&pm, unit);
  assert(enqueues == 0 && !cpu_state.pc_rate_interrupt[unit].valid);
  sample(&pm, unit);
  assert(enqueues == 1 && cpu_state.pc_rate_interrupt[unit].valid);
  expected_sample_weight = 0;
 }
}

static void rate_pause_delivery_test(void)
{
 struct pmc pm;
 uint64_t period;

 for (int unit = IBS_PMC_FETCH; unit <= IBS_PMC_OP; unit++) {
  reset(&pm); ibs_features = CPUID_IBSID_RDWROPCNT;
  pm.pm_md.pm_ibs.ibs_flag = IBS_RATE_TRACK_INTERNAL;
  pm.pm_md.pm_ibs.ibs_target_hz = 4000;
  assert(ibs_config_pmc(0, unit, &pm) == 0);
  assert(ibs_write_sampling(0, unit, &pm, 131072, 131072) == 0);
  period = 131072;
  for (unsigned i = 0; i < 8; i++) {
   assert(ibs_start_pmc(0, unit, &pm) == 0);
   mock_tsc += 100000;
   expected_sample_weight = period;
   sample(&pm, unit);
   mock_tsc += 100000;
   assert(ibs_stop_pmc(0, unit, &pm) == 0);
   if (cpu_state.pc_soft_period[unit] != 0)
    period = cpu_state.pc_soft_period[unit];
   mock_tsc += 10000000; /* Longer than the maximum observation window. */
  }
  assert(enqueues == 8 && period != 131072);
  assert(ibs_config_pmc(0, unit, NULL) == 0);
  assert(!cpu_state.pc_rate_interrupt[unit].valid &&
      !cpu_state.pc_rate_clock[unit].configured);
  expected_sample_weight = 0;
 }
}

static void rate_tick_delivery_test(void)
{
 struct pmc pm;
 uint64_t ctl, mask;

 for (int unit = IBS_PMC_FETCH; unit <= IBS_PMC_OP; unit++) {
  reset(&pm); ibs_features = CPUID_IBSID_RDWROPCNT;
  pm.pm_md.pm_ibs.ibs_flag = IBS_RATE_TRACK_INTERNAL;
  pm.pm_md.pm_ibs.ibs_target_hz = 100;
  assert(ibs_config_pmc(0, unit, &pm) == 0);
  assert(ibs_write_sampling(0, unit, &pm, 65536, 65536) == 0);
  assert(ibs_start_pmc(0, unit, &pm) == 0 && pmc_sampled == 1);
  ctl = unit == IBS_PMC_FETCH ? IBS_FETCH_CTL : IBS_OP_CTL;
  mask = unit == IBS_PMC_FETCH ? IBS_FETCH_CTL_CURCNTMASK : IBS_OP_CTL_CURCNTMASK;
  mock_tsc = 1000; pmc_sampled = 0; ibs_process_samples(0);
  assert(pmc_sampled == 1 && cpu_state.pc_rate_observer[unit].valid);
  assert(cpu_state.pc_rate_tick_candidate[unit] == 0);
  regs[ctl - IBS_FETCH_CTL] = (regs[ctl - IBS_FETCH_CTL] & ~mask) |
      (unit == IBS_PMC_FETCH ? IBS_FETCH_COUNT_TO_CTL(32768ULL) : IBS_OP_COUNT_TO_CTL(32768ULL));
  mock_tsc += 1000000; pmc_sampled = 0; ibs_process_samples(0);
  assert(pmc_sampled == 1 && cpu_state.pc_rate_tick_candidate[unit] == 98304);
  assert(cpu_state.pc_rate_tick_sequence[unit] == cpu_state.pc_progress_seq[unit]);
  assert(cpu_state.pc_period[unit] == 65536); /* No reload yet. */
  assert(!cpu_state.pc_rate_tick_rebase[unit]);
  /* Empty observations retain the proposal and the event/time baseline. */
  mock_tsc += 500000; pmc_sampled = 0; ibs_process_samples(0);
  assert(cpu_state.pc_rate_tick_candidate[unit] == 98304);
  regs[ctl - IBS_FETCH_CTL] = (regs[ctl - IBS_FETCH_CTL] & ~mask) |
      (unit == IBS_PMC_FETCH ? IBS_FETCH_COUNT_TO_CTL(49152ULL) : IBS_OP_COUNT_TO_CTL(49152ULL));
  mock_tsc += 500000; pmc_sampled = 0; ibs_process_samples(0);
  assert(cpu_state.pc_rate_tick_candidate[unit] == 106496);
  assert(cpu_state.pc_period[unit] == 65536);
  /* Time rollback must not carry an old candidate into the new window. */
  mock_tsc = 500; pmc_sampled = 0; ibs_process_samples(0);
  assert(cpu_state.pc_rate_tick_candidate[unit] == 0);
  assert(cpu_state.pc_rate_observer[unit].stamp == 500);
  /* An NMI during the counter read invalidates this candidate. */
  inject_unit = unit; inject_valid = true; inject_progress_read = true;
  mock_tsc += 1000000; pmc_sampled = 0; ibs_process_samples(0);
  assert(pmc_sampled == 1 && cpu_state.pc_rate_tick_candidate[unit] == 0);
  assert(!inject_progress_read);
  /* A clock change across the timestamp must discard the baseline. */
  mock_clock_epoch_during_read = true; mock_tsc += 1000000;
  pmc_sampled = 0; ibs_process_samples(0);
  assert(pmc_sampled == 1 && !cpu_state.pc_rate_observer[unit].valid);
  mock_clock_epoch_during_read = false;
  assert(ibs_stop_pmc(0, unit, &pm) == 0);
  pmc_sampled = 0; ibs_process_samples(0);
  assert(pmc_sampled == 0);
  assert(ibs_config_pmc(0, unit, NULL) == 0);
  assert(!cpu_state.pc_rate_observer[unit].valid);
 }
 /* Repeated sparse observations converge without changing the hardware. */
 for (int unit = IBS_PMC_FETCH; unit <= IBS_PMC_OP; unit++) {
  uint64_t long_period;
  reset(&pm); ibs_features = CPUID_IBSID_RDWROPCNT;
  pm.pm_md.pm_ibs.ibs_flag = IBS_RATE_TRACK_INTERNAL;
  pm.pm_md.pm_ibs.ibs_target_hz = 100;
  assert(ibs_config_pmc(0, unit, &pm) == 0);
  long_period = IBS_FETCH_MAX_RATE + 16;
  assert(ibs_write_sampling(0, unit, &pm, long_period, long_period) == 0);
  assert(ibs_start_pmc(0, unit, &pm) == 0);
  ctl = unit == IBS_PMC_FETCH ? IBS_FETCH_CTL : IBS_OP_CTL;
  mask = unit == IBS_PMC_FETCH ? IBS_FETCH_CTL_CURCNTMASK : IBS_OP_CTL_CURCNTMASK;
  mock_tsc = 1000; ibs_process_samples(0);
  for (uint64_t i = 1; i <= 32; i++) {
   regs[ctl - IBS_FETCH_CTL] = (regs[ctl - IBS_FETCH_CTL] & ~mask) |
       (unit == IBS_PMC_FETCH ? IBS_FETCH_COUNT_TO_CTL(i * 16) : IBS_OP_COUNT_TO_CTL(i * 16));
   mock_tsc += 1000000; ibs_process_samples(0);
  }
  assert(cpu_state.pc_soft_period[unit] < long_period);
  assert(cpu_state.pc_soft_remaining[unit] >= IBS_FETCH_MIN_RATE);
  assert(cpu_state.pc_next_period[unit] == cpu_state.pc_soft_remaining[unit]);
  assert(cpu_state.pc_soft_period[unit] > cpu_state.pc_soft_remaining[unit]);
 }
 /* Ordinary fixed-period events must not schedule periodic observations. */
 reset(&pm); assert(ibs_config_pmc(0, IBS_PMC_FETCH, &pm) == 0);
 assert(ibs_start_pmc(0, IBS_PMC_FETCH, &pm) == 0 && pmc_sampled == 0);
 ibs_process_samples(0); assert(pmc_sampled == 0);
 /* Legacy Op without a readable count is not eligible for tick polling. */
 reset(&pm); pm.pm_md.pm_ibs.ibs_flag = IBS_RATE_TRACK_INTERNAL;
 pm.pm_md.pm_ibs.ibs_target_hz = 100;
 assert(ibs_config_pmc(0, IBS_PMC_OP, &pm) == 0);
 assert(ibs_start_pmc(0, IBS_PMC_OP, &pm) == 0 && pmc_sampled == 0);
 ibs_process_samples(0); assert(pmc_sampled == 0);
}

static void rate_proposal_handoff_test(void)
{
 struct pmc pm;
 uint64_t ctl, mask, candidate;

 for (int unit = IBS_PMC_FETCH; unit <= IBS_PMC_OP; unit++) {
  /* The real timer path publishes; a completed sample consumes its proposal. */
  reset(&pm); ibs_features = CPUID_IBSID_RDWROPCNT;
  pm.pm_md.pm_ibs.ibs_flag = IBS_RATE_TRACK_INTERNAL;
  pm.pm_md.pm_ibs.ibs_target_hz = 100;
  assert(ibs_config_pmc(0, unit, &pm) == 0);
  assert(ibs_write_sampling(0, unit, &pm, 65536, 65536) == 0);
  assert(ibs_start_pmc(0, unit, &pm) == 0);
  ctl = unit == IBS_PMC_FETCH ? IBS_FETCH_CTL : IBS_OP_CTL;
  mask = unit == IBS_PMC_FETCH ? IBS_FETCH_CTL_CURCNTMASK : IBS_OP_CTL_CURCNTMASK;
  mock_tsc = 1000; ibs_process_samples(0);
  regs[ctl - IBS_FETCH_CTL] = (regs[ctl - IBS_FETCH_CTL] & ~mask) |
      (unit == IBS_PMC_FETCH ? IBS_FETCH_COUNT_TO_CTL(32768ULL) : IBS_OP_COUNT_TO_CTL(32768ULL));
  mock_tsc += 1000000; ibs_process_samples(0);
  candidate = cpu_state.pc_rate_tick_candidate[unit];
  assert(candidate == 98304 && cpu_state.pc_rate_proposal[unit].period == candidate);
  expected_sample_weight = 65536;
  mock_tsc += 100000; sample(&pm, unit);
  assert(enqueues == 1 && cpu_state.pc_soft_period[unit] == candidate);
  assert(cpu_state.pc_remaining[unit] == candidate);
  expected_sample_weight = 0;

  /* Inject during invalidation and during publication of a new proposal. */
  for (unsigned skip = 0; skip < 2; skip++) {
  reset(&pm); ibs_features = CPUID_IBSID_RDWROPCNT;
  pm.pm_md.pm_ibs.ibs_flag = IBS_RATE_TRACK_INTERNAL;
  pm.pm_md.pm_ibs.ibs_target_hz = 100;
  assert(ibs_config_pmc(0, unit, &pm) == 0);
  assert(ibs_write_sampling(0, unit, &pm, 65536, 65536) == 0);
  assert(ibs_start_pmc(0, unit, &pm) == 0);
  mock_tsc = 1000; ibs_process_samples(0);
  regs[ctl - IBS_FETCH_CTL] = (regs[ctl - IBS_FETCH_CTL] & ~mask) |
      (unit == IBS_PMC_FETCH ? IBS_FETCH_COUNT_TO_CTL(32768ULL) : IBS_OP_COUNT_TO_CTL(32768ULL));
  mock_tsc += 1000000; inject_unit = unit; inject_valid = true;
  inject_rate_publish = true; inject_rate_publish_skip = skip;
  expected_sample_weight = 65536; ibs_process_samples(0);
  assert(!inject_rate_publish && enqueues == 1);
  assert(cpu_state.pc_soft_period[unit] == 0);
  assert((cpu_state.pc_rate_proposal[unit].sequence & 1) == 0);
  assert(cpu_state.pc_rate_proposal[unit].period == (skip == 0 ? 0U : 98304U));
  cpu_state.pc_rate_interrupt[unit].valid = false;
  mock_tsc += 100000; sample(&pm, unit);
  assert(cpu_state.pc_soft_period[unit] == 0 && enqueues == 2);
  expected_sample_weight = 0;
  }

  /* A pending period committed at this boundary invalidates the old basis. */
  reset(&pm); ibs_features = CPUID_IBSID_RDWROPCNT;
  pm.pm_md.pm_ibs.ibs_flag = IBS_RATE_TRACK_INTERNAL;
  pm.pm_md.pm_ibs.ibs_target_hz = 100;
  assert(ibs_config_pmc(0, unit, &pm) == 0);
  assert(ibs_write_sampling_state(0, unit, &pm, 65536, 65536, 131072) == 0);
  assert(ibs_start_pmc(0, unit, &pm) == 0);
  ibs_rate_proposal_publish(&cpu_state, unit, 98304, 65536,
      cpu_state.pc_progress_seq[unit], cpu_state.pc_rate_active_epoch[unit],
      mock_tsc_epoch, mock_tsc_hz, 1000);
  mock_tsc = 2000; expected_sample_weight = 65536;
  sample(&pm, unit);
  assert(enqueues == 1 && cpu_state.pc_soft_period[unit] == 131072);
  assert(cpu_state.pc_next_period[unit] == 0);
  expected_sample_weight = 0;

  /* Every tag and an interrupted writer must be rejected independently. */
  for (unsigned mode = 0; mode < 9; mode++) {
   struct ibs_rate_proposal *pub;
   uint64_t active, epoch, hz_value, stamp;
   unsigned progress;
   reset(&pm); ibs_features = CPUID_IBSID_RDWROPCNT;
   pm.pm_md.pm_ibs.ibs_flag = IBS_RATE_TRACK_INTERNAL;
   pm.pm_md.pm_ibs.ibs_target_hz = 100;
   assert(ibs_config_pmc(0, unit, &pm) == 0);
   assert(ibs_write_sampling(0, unit, &pm, 65536, 65536) == 0);
   assert(ibs_start_pmc(0, unit, &pm) == 0);
   active = cpu_state.pc_rate_active_epoch[unit];
   epoch = mock_tsc_epoch; hz_value = mock_tsc_hz; stamp = 1000;
   progress = cpu_state.pc_progress_seq[unit];
   if (mode == 1) active++;
   if (mode == 2) epoch += 2;
   if (mode == 3) hz_value++;
   if (mode == 4) stamp = 3000;
   if (mode == 5) progress += 2;
   if (mode == 8) progress++;
   ibs_rate_proposal_publish(&cpu_state, unit, 131072, 65536, progress,
       active, epoch, hz_value, stamp);
   pub = &cpu_state.pc_rate_proposal[unit];
   if (mode == 0) {
    struct pmc other = pm;
    uint64_t observed = 0;
    cpu_state.pc_progress_seq[unit]++;
    assert(!ibs_rate_proposal_read(&cpu_state, unit, &other,
        mock_tsc_hz, mock_tsc_epoch, 2000, &observed));
    cpu_state.pc_progress_seq[unit]--;
   }
   if (mode == 8) {
    uint64_t observed = 0;
    cpu_state.pc_progress_seq[unit] = progress + 1;
    assert(!ibs_rate_proposal_read(&cpu_state, unit, &pm,
        mock_tsc_hz, mock_tsc_epoch, 2000, &observed));
    cpu_state.pc_progress_seq[unit] = 0;
   }
   if (mode == 6) pub->sequence++; /* NMI interrupted the tick writer. */
   if (mode == 7) mock_clock_unstable = true;
   mock_tsc = 2000; expected_sample_weight = 65536;
   sample(&pm, unit);
   assert(enqueues == 1);
   assert(cpu_state.pc_soft_period[unit] == (mode == 0 ? 131072U : 0U));
   expected_sample_weight = 0;
  }
 }
}

static void rebase_change_clock(void) { mock_tsc_epoch += 2; }
static void rebase_stop_owner(void) { hook_pmc->pm_state = 0; }
static void private_rebase_handoff_test(void)
{
 struct pmc pm;
 for (unsigned unit = 0; unit < IBS_NPMCS; unit++) {
  for (unsigned dismode = 0; dismode < 2; dismode++) {
   unsigned ctl = unit == IBS_PMC_FETCH ? IBS_FETCH_CTL : IBS_OP_CTL;
   uint64_t mask = unit == IBS_PMC_FETCH ? IBS_FETCH_CTL_CURCNTMASK : IBS_OP_CTL_CURCNTMASK;
   uint64_t longperiod = IBS_FETCH_MAX_RATE + 16, candidate = 65536;
   for (unsigned race = 0; race < 9; race++) {
    reset(&pm); ibs_features = CPUID_IBSID_RDWROPCNT | (dismode ? CPUID_IBSID_IBSDIS : 0);
    longperiod = race == 7 ? 1000000 : IBS_FETCH_MAX_RATE + 16;
    ibs_fetch_ctl2_supported = ibs_op_ctl2_supported = dismode;
    pm.pm_md.pm_ibs.ibs_flag = IBS_RATE_TRACK_INTERNAL;
    pm.pm_md.pm_ibs.ibs_target_hz = 100;
    assert(ibs_config_pmc(0, unit, &pm) == 0);
    assert(ibs_write_sampling(0, unit, &pm, longperiod, longperiod) == 0);
    assert(ibs_start_pmc(0, unit, &pm) == 0);
    regs[ctl - IBS_FETCH_CTL] = (regs[ctl - IBS_FETCH_CTL] & ~mask) |
        (unit == IBS_PMC_FETCH ? IBS_FETCH_COUNT_TO_CTL(32768ULL) : IBS_OP_COUNT_TO_CTL(32768ULL));
    cpu_state.pc_rate_tick_candidate[unit] = candidate;
    cpu_state.pc_rate_tick_sequence[unit] = cpu_state.pc_progress_seq[unit];
    cpu_state.pc_rate_observer[unit].valid = true;
    cpu_state.pc_rate_observer[unit].cpu = 0;
    cpu_state.pc_rate_observer[unit].clock_hz = mock_tsc_hz;
    cpu_state.pc_rate_observer[unit].clock_epoch = mock_tsc_epoch;
    cpu_state.pc_rate_observer[unit].run_epoch = cpu_state.pc_progress_epoch[unit];
    cpu_state.pc_rate_tick_rebase[unit] = true;
    inject_unit = unit; inject_valid = true;
    if (race == 1) inject_rebase_before_stop = true;
    if (race == 2) { inject_at = write_attempts + 1; inject_after = false; }
    if (race == 3) inject_rebase_after_stop = true;
    if (race == 4) inject_rebase_during_write = true;
    if (race == 5) write_hook = rebase_change_clock;
    if (race == 6 || race == 7) inject_rebase_before_stop = true;
    if (race == 6) ibs_max_samples_per_tick = 1;
    if (race == 7) queue_error = ENOMEM;
    if (race == 8) { hook_pmc = &pm; write_hook = rebase_stop_owner; }
    ibs_rate_tick_rebase(&cpu_state, unit, &pm);
    if (race >= 6) {
     assert(cpu_state.pc_status[unit] == IBS_CPU_STOPPED);
     assert(cpu_state.pc_progress_ready[unit] == 0);
     if (race == 6) assert(cpu_state.pc_throttled[unit] == 1);
     if (race == 7) assert(pm.pm_pcpu_state[0].pps_stalled == 1);
     if (race == 8) assert(pm.pm_state != PMC_STATE_RUNNING);
     continue;
    }
    assert(cpu_state.pc_status[unit] == IBS_CPU_RUNNING);
    assert(cpu_state.pc_progress_ready[unit] == 1);
    if (race == 0 || race == 4) {
     assert(pm.pm_pcpu_state[0].gap == (race == 4));
     assert(cpu_state.pc_soft_period[unit] == 98304);
     assert(cpu_state.pc_soft_remaining[unit] == (race == 4 ? 98304 : candidate));
     assert(cpu_state.pc_next_period[unit] == candidate);
     expected_sample_weight = 98304;
     sample(&pm, unit);
     assert(enqueues == 1);
     assert(cpu_state.pc_soft_period[unit] == candidate);
     expected_sample_weight = 0;
    } else {
     assert(cpu_state.pc_soft_period[unit] == longperiod);
     assert(cpu_state.pc_next_period[unit] == 0);
     assert(pm.pm_pcpu_state[0].gap == (race == 2 || race == 3));
     assert(cpu_state.pc_soft_remaining[unit] > 0);
     sample(&pm, unit);
    }
   }
  }
 }
 /* Op current counts need not align to the 16-event period granularity. */
 for (uint64_t low = 0; low < 16; low++) {
  uint64_t accrued = 32768 + low;
  uint64_t padding = (16 - (accrued & 15)) & 15;
  reset(&pm); ibs_features = CPUID_IBSID_RDWROPCNT;
  pm.pm_md.pm_ibs.ibs_flag = IBS_RATE_TRACK_INTERNAL;
  pm.pm_md.pm_ibs.ibs_target_hz = 100;
  assert(ibs_config_pmc(0, IBS_PMC_OP, &pm) == 0);
  assert(ibs_write_sampling(0, IBS_PMC_OP, &pm, IBS_FETCH_MAX_RATE + 16,
      IBS_FETCH_MAX_RATE + 16) == 0);
  assert(ibs_start_pmc(0, IBS_PMC_OP, &pm) == 0);
  regs[IBS_OP_CTL - IBS_FETCH_CTL] =
      (regs[IBS_OP_CTL - IBS_FETCH_CTL] & ~IBS_OP_CTL_CURCNTMASK) |
      IBS_OP_COUNT_TO_CTL(accrued);
  cpu_state.pc_rate_tick_candidate[IBS_PMC_OP] = 65536;
  cpu_state.pc_rate_tick_sequence[IBS_PMC_OP] = cpu_state.pc_progress_seq[IBS_PMC_OP];
  cpu_state.pc_rate_observer[IBS_PMC_OP].valid = true;
  cpu_state.pc_rate_observer[IBS_PMC_OP].cpu = 0;
  cpu_state.pc_rate_observer[IBS_PMC_OP].clock_hz = mock_tsc_hz;
  cpu_state.pc_rate_observer[IBS_PMC_OP].clock_epoch = mock_tsc_epoch;
  cpu_state.pc_rate_observer[IBS_PMC_OP].run_epoch = cpu_state.pc_progress_epoch[IBS_PMC_OP];
  cpu_state.pc_rate_tick_rebase[IBS_PMC_OP] = true;
  ibs_rate_tick_rebase(&cpu_state, IBS_PMC_OP, &pm);
  assert(cpu_state.pc_soft_period[IBS_PMC_OP] == accrued + 65536 + padding);
  assert(cpu_state.pc_soft_remaining[IBS_PMC_OP] == 65536 + padding);
  assert(cpu_state.pc_next_period[IBS_PMC_OP] == 65536);
  expected_sample_weight = accrued + 65536 + padding;
  sample(&pm, IBS_PMC_OP);
  assert(enqueues == 1 && cpu_state.pc_soft_period[IBS_PMC_OP] == 65536);
 }
 expected_sample_weight = 0;
 /* Large periods preserve bounded arithmetic and a valid first chunk. */
 for (unsigned unit = 0; unit < IBS_NPMCS; unit++) {
  for (unsigned large = 0; large < 2; large++) {
   uint64_t candidate = large ? (IBS_SAMPLE_MAX_PERIOD / 16) & ~(uint64_t)15 : 65536;
   uint64_t remaining = candidate * 8 + 16;
   uint64_t period = IBS_SAMPLE_MAX_PERIOD;
   reset(&pm); ibs_features = CPUID_IBSID_RDWROPCNT | CPUID_IBSID_OPCNTEXT;
   pm.pm_md.pm_ibs.ibs_flag = IBS_RATE_TRACK_INTERNAL;
   pm.pm_md.pm_ibs.ibs_target_hz = 100;
   assert(ibs_config_pmc(0, unit, &pm) == 0);
   assert(ibs_write_sampling(0, unit, &pm, remaining, period) == 0);
   assert(ibs_start_pmc(0, unit, &pm) == 0);
   cpu_state.pc_rate_tick_candidate[unit] = candidate;
   cpu_state.pc_rate_tick_sequence[unit] = cpu_state.pc_progress_seq[unit];
   cpu_state.pc_rate_observer[unit].valid = true;
   cpu_state.pc_rate_observer[unit].cpu = 0;
   cpu_state.pc_rate_observer[unit].clock_hz = mock_tsc_hz;
   cpu_state.pc_rate_observer[unit].clock_epoch = mock_tsc_epoch;
   cpu_state.pc_rate_observer[unit].run_epoch = cpu_state.pc_progress_epoch[unit];
   cpu_state.pc_rate_tick_rebase[unit] = true;
   ibs_rate_tick_rebase(&cpu_state, unit, &pm);
   assert(cpu_state.pc_soft_period[unit] == period - remaining + candidate);
   assert(cpu_state.pc_soft_remaining[unit] == candidate);
   assert(cpu_state.pc_next_period[unit] == candidate);
   assert(cpu_state.pc_period[unit] <= ibs_hardware_max(unit));
  }
 }
 /* A proposal from another CPU must not reprogram this CPU's owner. */
 for (unsigned unit = 0; unit < IBS_NPMCS; unit++) {
  unsigned before;
  reset(&pm); ibs_features = CPUID_IBSID_RDWROPCNT;
  pm.pm_md.pm_ibs.ibs_flag = IBS_RATE_TRACK_INTERNAL;
  pm.pm_md.pm_ibs.ibs_target_hz = 100;
  assert(ibs_config_pmc(0, unit, &pm) == 0);
  assert(ibs_write_sampling(0, unit, &pm, IBS_FETCH_MAX_RATE + 16,
      IBS_FETCH_MAX_RATE + 16) == 0);
  assert(ibs_start_pmc(0, unit, &pm) == 0);
  current_cpu = 1; pm.pm_pcpu_state[1].pps_cpustate = 1;
  assert(ibs_config_pmc(1, unit, &pm) == 0);
  assert(ibs_write_sampling(1, unit, &pm, IBS_FETCH_MAX_RATE + 16,
      IBS_FETCH_MAX_RATE + 16) == 0);
  assert(ibs_start_pmc(1, unit, &pm) == 0);
  second_cpu_state.pc_rate_tick_candidate[unit] = 65536;
  second_cpu_state.pc_rate_tick_sequence[unit] = second_cpu_state.pc_progress_seq[unit];
  second_cpu_state.pc_rate_observer[unit].valid = true;
  second_cpu_state.pc_rate_observer[unit].cpu = 0;
  second_cpu_state.pc_rate_observer[unit].clock_hz = mock_tsc_hz;
  second_cpu_state.pc_rate_observer[unit].clock_epoch = mock_tsc_epoch;
  second_cpu_state.pc_rate_observer[unit].run_epoch = second_cpu_state.pc_progress_epoch[unit];
  second_cpu_state.pc_rate_tick_rebase[unit] = true;
  before = writes;
  ibs_rate_tick_rebase(&second_cpu_state, unit, &pm);
  assert(writes == before && second_cpu_state.pc_status[unit] == IBS_CPU_RUNNING);
  assert(cpu_state.pc_soft_period[unit] == IBS_FETCH_MAX_RATE + 16);
  assert(second_cpu_state.pc_soft_period[unit] == IBS_FETCH_MAX_RATE + 16);
  current_cpu = 0;
 }
 /* Stale windows must not stop hardware. */
 for (unsigned unit = 0; unit < IBS_NPMCS; unit++) {
  for (unsigned kind = 1; kind < 4; kind++) {
   unsigned before;
   reset(&pm); ibs_features = CPUID_IBSID_RDWROPCNT;
   pm.pm_md.pm_ibs.ibs_flag = IBS_RATE_TRACK_INTERNAL;
   pm.pm_md.pm_ibs.ibs_target_hz = 100;
   assert(ibs_config_pmc(0, unit, &pm) == 0);
   assert(ibs_write_sampling(0, unit, &pm, IBS_FETCH_MAX_RATE + 16,
       IBS_FETCH_MAX_RATE + 16) == 0);
   assert(ibs_start_pmc(0, unit, &pm) == 0);
   cpu_state.pc_rate_tick_candidate[unit] = 65536;
   cpu_state.pc_rate_tick_sequence[unit] = cpu_state.pc_progress_seq[unit];
   cpu_state.pc_rate_observer[unit].valid = true;
   cpu_state.pc_rate_observer[unit].cpu = 0;
   cpu_state.pc_rate_observer[unit].clock_hz = mock_tsc_hz;
   cpu_state.pc_rate_observer[unit].clock_epoch = mock_tsc_epoch;
   cpu_state.pc_rate_observer[unit].run_epoch = cpu_state.pc_progress_epoch[unit];
   cpu_state.pc_rate_tick_rebase[unit] = true;
   if (kind == 1) cpu_state.pc_rate_tick_sequence[unit] += 2;
   if (kind == 2) mock_tsc_epoch += 2;
   if (kind == 3) cpu_state.pc_rate_observer[unit].run_epoch++;
   before = writes;
   ibs_rate_tick_rebase(&cpu_state, unit, &pm);
   assert(writes == before && cpu_state.pc_status[unit] == IBS_CPU_RUNNING);
  }
 }
}
static void change_pending_during_stop(void)
{
 cpu_state.pc_next_period[inject_unit] = 196608;
}
static void private_pending_rebase_test(void)
{
 struct pmc pm;
 for (unsigned unit = 0; unit < IBS_NPMCS; unit++) {
  for (unsigned dismode = 0; dismode < 2; dismode++) {
   unsigned ctl = unit == IBS_PMC_FETCH ? IBS_FETCH_CTL : IBS_OP_CTL;
   uint64_t mask = unit == IBS_PMC_FETCH ? IBS_FETCH_CTL_CURCNTMASK : IBS_OP_CTL_CURCNTMASK;
   for (unsigned race = 0; race < 5; race++) {
    reset(&pm); ibs_features = CPUID_IBSID_RDWROPCNT | (dismode ? CPUID_IBSID_IBSDIS : 0);
    ibs_fetch_ctl2_supported = ibs_op_ctl2_supported = dismode;
    pm.pm_md.pm_ibs.ibs_flag = IBS_RATE_TRACK_INTERNAL;
    pm.pm_md.pm_ibs.ibs_target_hz = 100;
    assert(ibs_config_pmc(0, unit, &pm) == 0);
    uint64_t original_period = race == 4 ? 1000000 : IBS_FETCH_MAX_RATE + 16;
    assert(ibs_write_sampling_state(0, unit, &pm, original_period,
        original_period, 131072) == 0);
    assert(ibs_start_pmc(0, unit, &pm) == 0);
    regs[ctl - IBS_FETCH_CTL] = (regs[ctl - IBS_FETCH_CTL] & ~mask) |
        (unit == IBS_PMC_FETCH ? IBS_FETCH_COUNT_TO_CTL(32768ULL) : IBS_OP_COUNT_TO_CTL(32768ULL));
    cpu_state.pc_rate_tick_candidate[unit] = 65536;
    cpu_state.pc_rate_tick_sequence[unit] = cpu_state.pc_progress_seq[unit];
    cpu_state.pc_rate_observer[unit].valid = true;
    cpu_state.pc_rate_observer[unit].cpu = 0;
    cpu_state.pc_rate_observer[unit].clock_hz = mock_tsc_hz;
    cpu_state.pc_rate_observer[unit].clock_epoch = mock_tsc_epoch;
    cpu_state.pc_rate_observer[unit].run_epoch = cpu_state.pc_progress_epoch[unit];
    cpu_state.pc_rate_tick_rebase[unit] = true;
    inject_unit = unit; inject_valid = true;
    if (race == 1) inject_rebase_before_stop = true;
    if (race == 2) { inject_at = write_attempts + 1; inject_after = false; }
    if (race == 3) write_hook = change_pending_during_stop;
    if (race == 4) {
     inject_rebase_before_stop = true;
     expected_sample_weight = original_period;
    }
    ibs_rate_tick_rebase(&cpu_state, unit, &pm);
    assert(cpu_state.pc_status[unit] == IBS_CPU_RUNNING);
    assert(cpu_state.pc_next_period[unit] == (race == 3 ? 196608 : race == 4 ? 0 : 131072));
    if (race == 4) {
     assert(enqueues == 1 && cpu_state.pc_soft_period[unit] == 131072);
     assert(pm.pm_pcpu_state[0].gap == 0);
     expected_sample_weight = 0;
    } else if (race == 0) {
     assert(cpu_state.pc_soft_period[unit] == 98304);
     assert(cpu_state.pc_soft_remaining[unit] == 65536);
     expected_sample_weight = 98304; sample(&pm, unit);
     assert(enqueues == 1 && cpu_state.pc_soft_period[unit] == 131072);
     assert(cpu_state.pc_next_period[unit] == 0);
     expected_sample_weight = 0;
    } else {
     assert(cpu_state.pc_soft_period[unit] == IBS_FETCH_MAX_RATE + 16);
     assert(pm.pm_pcpu_state[0].gap == (race == 2));
    }
   }
  }
 }
 /* Saved current/next periods and the shorter remainder survive migration. */
 for (unsigned unit = 0; unit < IBS_NPMCS; unit++) {
  unsigned ctl = unit == IBS_PMC_FETCH ? IBS_FETCH_CTL : IBS_OP_CTL;
  uint64_t mask = unit == IBS_PMC_FETCH ? IBS_FETCH_CTL_CURCNTMASK : IBS_OP_CTL_CURCNTMASK;
  pmc_value_t value, period, next;
  reset(&pm); ibs_features = CPUID_IBSID_RDWROPCNT;
  pm.pm_md.pm_ibs.ibs_flag = IBS_RATE_TRACK_INTERNAL;
  pm.pm_md.pm_ibs.ibs_target_hz = 100;
  assert(ibs_config_pmc(0, unit, &pm) == 0);
  assert(ibs_write_sampling_state(0, unit, &pm, IBS_FETCH_MAX_RATE + 16,
      IBS_FETCH_MAX_RATE + 16, 131072) == 0);
  assert(ibs_start_pmc(0, unit, &pm) == 0);
  regs[ctl - IBS_FETCH_CTL] = (regs[ctl - IBS_FETCH_CTL] & ~mask) |
      (unit == IBS_PMC_FETCH ? IBS_FETCH_COUNT_TO_CTL(32768ULL) : IBS_OP_COUNT_TO_CTL(32768ULL));
  cpu_state.pc_rate_tick_candidate[unit] = 65536;
  cpu_state.pc_rate_tick_sequence[unit] = cpu_state.pc_progress_seq[unit];
  cpu_state.pc_rate_observer[unit].valid = true;
  cpu_state.pc_rate_observer[unit].cpu = 0;
  cpu_state.pc_rate_observer[unit].clock_hz = mock_tsc_hz;
  cpu_state.pc_rate_observer[unit].clock_epoch = mock_tsc_epoch;
  cpu_state.pc_rate_observer[unit].run_epoch = cpu_state.pc_progress_epoch[unit];
  cpu_state.pc_rate_tick_rebase[unit] = true;
  ibs_rate_tick_rebase(&cpu_state, unit, &pm);
  assert(ibs_stop_pmc(0, unit, &pm) == 0);
  assert(ibs_read_sampling_state(0, unit, &pm, &value, &period, &next) == 0);
  assert(value == 65536 && period == 98304 && next == 131072);
  assert(ibs_config_pmc(0, unit, NULL) == 0);
  current_cpu = 1; pm.pm_pcpu_state[1].pps_cpustate = 1;
  assert(ibs_config_pmc(1, unit, &pm) == 0);
  assert(ibs_write_sampling_state(1, unit, &pm, value, period, next) == 0);
  assert(ibs_start_pmc(1, unit, &pm) == 0);
  expected_sample_weight = 98304; sample(&pm, unit);
  assert(enqueues == 1 && second_cpu_state.pc_soft_period[unit] == 131072);
  assert(second_cpu_state.pc_next_period[unit] == 0);
  expected_sample_weight = 0; current_cpu = 0;
 }
 /* A second rebase may shorten the interval without replacing the first
  * rebase's pending period. */
 for (unsigned unit = 0; unit < IBS_NPMCS; unit++) {
  unsigned ctl = unit == IBS_PMC_FETCH ? IBS_FETCH_CTL : IBS_OP_CTL;
  uint64_t mask = unit == IBS_PMC_FETCH ? IBS_FETCH_CTL_CURCNTMASK : IBS_OP_CTL_CURCNTMASK;
  reset(&pm); ibs_features = CPUID_IBSID_RDWROPCNT | CPUID_IBSID_OPCNTEXT;
  pm.pm_md.pm_ibs.ibs_flag = IBS_RATE_TRACK_INTERNAL;
  pm.pm_md.pm_ibs.ibs_target_hz = 100;
  assert(ibs_config_pmc(0, unit, &pm) == 0);
  assert(ibs_write_sampling(0, unit, &pm, IBS_SAMPLE_MAX_PERIOD,
      IBS_SAMPLE_MAX_PERIOD) == 0);
  assert(ibs_start_pmc(0, unit, &pm) == 0);
  for (unsigned round = 0; round < 2; round++) {
   uint64_t proposed = round == 0 ? IBS_FETCH_MAX_RATE : 65536;
   regs[ctl - IBS_FETCH_CTL] = (regs[ctl - IBS_FETCH_CTL] & ~mask) |
       (unit == IBS_PMC_FETCH ? IBS_FETCH_COUNT_TO_CTL(32768ULL) : IBS_OP_COUNT_TO_CTL(32768ULL));
   cpu_state.pc_rate_tick_candidate[unit] = proposed;
   cpu_state.pc_rate_tick_sequence[unit] = cpu_state.pc_progress_seq[unit];
   cpu_state.pc_rate_observer[unit].valid = true;
   cpu_state.pc_rate_observer[unit].cpu = 0;
   cpu_state.pc_rate_observer[unit].clock_hz = mock_tsc_hz;
   cpu_state.pc_rate_observer[unit].clock_epoch = mock_tsc_epoch;
   cpu_state.pc_rate_observer[unit].run_epoch = cpu_state.pc_progress_epoch[unit];
   cpu_state.pc_rate_tick_rebase[unit] = true;
   ibs_rate_tick_rebase(&cpu_state, unit, &pm);
   assert(cpu_state.pc_next_period[unit] == IBS_FETCH_MAX_RATE);
  }
  assert(cpu_state.pc_soft_period[unit] == 131072);
  assert(cpu_state.pc_soft_remaining[unit] == 65536);
  expected_sample_weight = 131072; sample(&pm, unit);
  assert(enqueues == 1 && cpu_state.pc_soft_period[unit] == IBS_FETCH_MAX_RATE);
  expected_sample_weight = 0;
 }
}
static void rate_rebase_policy_test(void)
{
 assert(!ibs_rate_needs_rebase(100, 0));
 assert(!ibs_rate_needs_rebase(8 * 65536ULL, 65536));
 assert(ibs_rate_needs_rebase(8 * 65536ULL + 1, 65536));
 assert(!ibs_rate_needs_rebase(UINT64_MAX, UINT64_MAX / 8 + 1));
 assert(ibs_rate_needs_rebase(UINT64_MAX, UINT64_MAX / 8));
}

static void
rate_thread_handoff_test(void)
{
 struct pmc pm;
 struct ibs_rate_thread_state saved[2] = {{0}};
 uint64_t elapsed;

 for (int unit = IBS_PMC_FETCH; unit <= IBS_PMC_OP; unit++) {
  reset(&pm);
  pm.pm_md.pm_ibs.ibs_flag |= IBS_RATE_TRACK_INTERNAL;
  /* Two threads hand distinct stopped histories through the real callbacks. */
  for (unsigned i = 0; i < 2; i++) {
   cpu_state.pc_rate_clock[unit].elapsed = 100 + i;
   cpu_state.pc_rate_clock[unit].running = false;
   cpu_state.pc_rate_interrupt[unit].stamp = 200 + i;
   cpu_state.pc_rate_interrupt[unit].valid = true;
   ibs_save_thread_extra(0, unit, &pm, &saved[i]);
  }
  memset(&cpu_state.pc_rate_clock[unit], 0, sizeof(cpu_state.pc_rate_clock[unit]));
  memset(&cpu_state.pc_rate_interrupt[unit], 0, sizeof(cpu_state.pc_rate_interrupt[unit]));
  for (unsigned i = 0; i < 2; i++) {
   ibs_restore_thread_extra(0, unit, &pm, &saved[i]);
   assert(cpu_state.pc_rate_clock[unit].elapsed == 100 + i);
   assert(cpu_state.pc_rate_interrupt[unit].stamp == 200 + i);
   assert(cpu_state.pc_rate_interrupt[unit].valid);
  }
  /* A migration invalidates the restored observation before using it. */
  saved[0].clock.configured = true; saved[0].clock.cpu = 0;
  saved[0].clock.clock_hz = 1000; saved[0].clock.clock_epoch = 2;
  ibs_restore_thread_extra(1, unit, &pm, &saved[0]);
  assert(ibs_rate_active_begin(&second_cpu_state.pc_rate_clock[unit],
      &second_cpu_state.pc_rate_interrupt[unit], 1, 500, 1000, 2));
  assert(!second_cpu_state.pc_rate_interrupt[unit].valid);
  assert(ibs_rate_active_read(&second_cpu_state.pc_rate_clock[unit],
      &second_cpu_state.pc_rate_interrupt[unit], 1, 501, 1000, 2, &elapsed));
  assert(elapsed == 1);
 }
}

static void
rate_alternating_threads_test(void)
{
 struct pmc pm;
 struct ibs_rate_thread_state history[2];
 pmc_value_t value[2], period[2], next[2];

 for (int unit = IBS_PMC_FETCH; unit <= IBS_PMC_OP; unit++) {
  reset(&pm); ibs_features = CPUID_IBSID_RDWROPCNT;
  pm.pm_md.pm_ibs.ibs_flag = IBS_RATE_TRACK_INTERNAL;
  pm.pm_md.pm_ibs.ibs_target_hz = 4000;
  memset(history, 0, sizeof(history));
  value[0] = value[1] = period[0] = period[1] = 131072;
  next[0] = next[1] = 0;
  for (unsigned round = 0; round < 8; round++) {
   for (unsigned thread = 0; thread < 2; thread++) {
    assert(ibs_config_pmc(0, unit, &pm) == 0);
    ibs_restore_thread_extra(0, unit, &pm, &history[thread]);
    assert(ibs_write_sampling_state(0, unit, &pm, value[thread],
        period[thread], next[thread]) == 0);
    assert(ibs_start_pmc(0, unit, &pm) == 0);
    mock_tsc += thread == 0 ? 100000 : 300000;
    expected_sample_weight = period[thread]; sample(&pm, unit);
    mock_tsc += thread == 0 ? 100000 : 300000;
    assert(ibs_stop_pmc(0, unit, &pm) == 0);
    assert(ibs_read_sampling_state(0, unit, &pm, &value[thread],
        &period[thread], &next[thread]) == 0);
    ibs_save_thread_extra(0, unit, &pm, &history[thread]);
    assert(ibs_config_pmc(0, unit, NULL) == 0);
    mock_tsc += 10000000;
   }
  }
  assert(enqueues == 16 && period[0] > 131072 && period[1] < 131072);
  assert(history[0].interrupt.valid && history[1].interrupt.valid);
  expected_sample_weight = 0;
 }
}

static void
rate_sparse_consume_test(void)
{
 struct pmc pm;
 uint64_t original = IBS_FETCH_MAX_RATE + 65536;

 for (int unit = IBS_PMC_FETCH; unit <= IBS_PMC_OP; unit++) {
  for (int dis = 0; dis < 2; dis++) {
   for (int scenario = 0; scenario < 8; scenario++) {
    reset(&pm);
    ibs_features = CPUID_IBSID_RDWROPCNT | (dis ? CPUID_IBSID_IBSDIS : 0);
    ibs_fetch_ctl2_supported = ibs_op_ctl2_supported = dis;
    pm.pm_md.pm_ibs.ibs_flag = IBS_RATE_TRACK_INTERNAL;
    pm.pm_md.pm_ibs.ibs_target_hz = 100;
    assert(ibs_config_pmc(0, unit, &pm) == 0);
    assert(ibs_write_sampling_state(0, unit, &pm, original - 32769,
        original, 131072) == 0);
    cpu_state.pc_status[unit] = IBS_CPU_STOPPED;
    cpu_state.pc_rate_clock[unit] = (struct ibs_rate_active_clock){
        .configured = true, .cpu = 0, .clock_hz = mock_tsc_hz,
        .clock_epoch = mock_tsc_epoch, .last_wall = 1 };
    cpu_state.pc_rate_sparse[unit] = (struct ibs_rate_sparse){
        .valid = true, .cpu = 0, .clock_hz = mock_tsc_hz,
        .clock_epoch = mock_tsc_epoch, .period = original, .candidate = 65536 };
    mock_tsc = 2;
    if (scenario == 1) cpu_state.pc_rate_sparse[unit].clock_epoch += 2;
    if (scenario == 2) cpu_state.pc_rate_sparse[unit].period += 16;
    if (scenario == 3) cpu_state.pc_rate_sparse[unit].cpu = 1;
    if (scenario == 4) mock_tsc = 0; /* Clock rollback. */
    if (scenario == 5) {
     inject_unit = unit; inject_valid = true; inject_rebase_during_write = true;
     cpu_state.pc_stop_owner[unit] = (uintptr_t)&pm;
    }
    if (scenario == 6) cpu_state.pc_rate_sparse[unit].candidate = original;
    if (scenario == 7) pm.pm_md.pm_ibs.ibs_min_period = 131072;
    assert(ibs_start_pmc(0, unit, &pm) == 0);
    if (scenario == 0) {
     assert(cpu_state.pc_soft_period[unit] == 98320);
     assert(cpu_state.pc_soft_remaining[unit] == 65551);
     assert(cpu_state.pc_next_period[unit] == 131072);
     expected_sample_weight = 98320; sample(&pm, unit);
     assert(enqueues == 1 && cpu_state.pc_soft_period[unit] == 131072);
     expected_sample_weight = 0;
    } else if (scenario == 5) {
     assert(!inject_rebase_during_write && pm.pm_pcpu_state[0].gap == 1);
     assert(cpu_state.pc_soft_remaining[unit] == cpu_state.pc_soft_period[unit]);
    } else {
     assert(cpu_state.pc_soft_period[unit] == original);
     assert(cpu_state.pc_soft_remaining[unit] == original - 32769);
     assert(cpu_state.pc_next_period[unit] == 131072);
     if (scenario != 6) assert(!cpu_state.pc_rate_sparse[unit].valid);
    }
   }
  }
  /* Below the rebase threshold, the next completed sample uses the estimate. */
  reset(&pm); ibs_features = CPUID_IBSID_RDWROPCNT;
  pm.pm_md.pm_ibs.ibs_flag = IBS_RATE_TRACK_INTERNAL;
  pm.pm_md.pm_ibs.ibs_target_hz = 100;
  assert(ibs_config_pmc(0, unit, &pm) == 0);
  assert(ibs_write_sampling_state(0, unit, &pm, 65536, 65536, 0) == 0);
  cpu_state.pc_status[unit] = IBS_CPU_STOPPED;
  cpu_state.pc_rate_clock[unit] = (struct ibs_rate_active_clock){
      .configured = true, .cpu = 0, .clock_hz = mock_tsc_hz,
      .clock_epoch = mock_tsc_epoch, .last_wall = 1 };
  cpu_state.pc_rate_sparse[unit] = (struct ibs_rate_sparse){
      .valid = true, .cpu = 0, .clock_hz = mock_tsc_hz,
      .clock_epoch = mock_tsc_epoch, .period = 65536, .candidate = 131072 };
  mock_tsc = 2; assert(ibs_start_pmc(0, unit, &pm) == 0);
  mock_tsc = 1000; expected_sample_weight = 65536; sample(&pm, unit);
  assert(enqueues == 1 && cpu_state.pc_soft_period[unit] == 131072);
  assert(!cpu_state.pc_rate_sparse[unit].valid);
  expected_sample_weight = 0;
 }
}

static void
rate_sparse_repeated_switch_test(void)
{
 struct pmc pm;
 struct ibs_rate_thread_state history;
 pmc_value_t remaining, period, next;
 uint64_t ctl, mask, count;
 bool rebased;

 for (int unit = IBS_PMC_FETCH; unit <= IBS_PMC_OP; unit++) {
  reset(&pm); ibs_features = CPUID_IBSID_RDWROPCNT;
  pm.pm_md.pm_ibs.ibs_flag = IBS_RATE_TRACK_INTERNAL;
  pm.pm_md.pm_ibs.ibs_target_hz = 100;
  memset(&history, 0, sizeof(history));
  remaining = period = 8388608; next = 0; rebased = false;
  ctl = unit == IBS_PMC_FETCH ? IBS_FETCH_CTL : IBS_OP_CTL;
  mask = unit == IBS_PMC_FETCH ? IBS_FETCH_CTL_CURCNTMASK : IBS_OP_CTL_CURCNTMASK;
  for (unsigned round = 0; round < 190; round++) {
   assert(ibs_config_pmc(0, unit, &pm) == 0);
   ibs_restore_thread_extra(0, unit, &pm, &history);
   assert(ibs_write_sampling_state(0, unit, &pm, remaining, period, next) == 0);
   assert(ibs_start_pmc(0, unit, &pm) == 0);
   count = unit == IBS_PMC_FETCH ? IBS_FETCH_CTL_TO_COUNT(regs[ctl - IBS_FETCH_CTL]) :
       IBS_OP_CTL_TO_COUNT(regs[ctl - IBS_FETCH_CTL]);
   regs[ctl - IBS_FETCH_CTL] = (regs[ctl - IBS_FETCH_CTL] & ~mask) |
       (unit == IBS_PMC_FETCH ? IBS_FETCH_COUNT_TO_CTL(count + 16) :
        IBS_OP_COUNT_TO_CTL(count + 16));
   mock_tsc += 1000000;
   assert(ibs_stop_pmc(0, unit, &pm) == 0);
   assert(ibs_read_sampling_state(0, unit, &pm, &remaining, &period, &next) == 0);
   ibs_save_thread_extra(0, unit, &pm, &history);
   assert(ibs_config_pmc(0, unit, NULL) == 0);
   if (period < 8388608) rebased = true;
   mock_tsc += 10000000;
  }
  assert(rebased && enqueues == 0 && next != 0);
  assert(remaining <= period && period < 8388608);
 }
}

static void
rate_sparse_accounting_test(void)
{
 struct ibs_rate_sparse state = {0};
 const uint64_t base = 8388608;
 for (unsigned i = 0; i < 9; i++)
  ibs_rate_sparse_add(&state, 0, 1000000000, 2, base, 1000000, 16000, 10, IBS_FETCH_MIN_RATE);
 assert(state.valid && state.candidate == 0 && state.events == 144000);
 ibs_rate_sparse_add(&state, 0, 1000000000, 2, base, 1000000, 16000, 10, IBS_FETCH_MIN_RATE);
 assert(state.candidate != 0 && state.candidate < base && state.events == 0);
 /* Zero-event time contributes until a later event completes a window. */
 uint64_t first = state.candidate;
 ibs_rate_sparse_add(&state, 0, 1000000000, 2, base, 10000000, 0, 10, IBS_FETCH_MIN_RATE);
 assert(state.candidate == first && state.elapsed == 10000000);
 ibs_rate_sparse_add(&state, 0, 1000000000, 2, base, 1, 16, 10, IBS_FETCH_MIN_RATE);
 assert(state.candidate < first && state.elapsed == 0);
 /* Migration, calibration or period changes discard old windows. */
 ibs_rate_sparse_add(&state, 1, 1000000000, 2, base, 1, 16, 10, IBS_FETCH_MIN_RATE);
 assert(state.valid && state.cpu == 1 && state.candidate == 0 && state.events == 16);
 ibs_rate_sparse_add(&state, 1, 1000000000, 4, base, 1, 32, 10, IBS_FETCH_MIN_RATE);
 assert(state.clock_epoch == 4 && state.events == 32);
 ibs_rate_sparse_add(&state, 1, 1000000000, 4, base + 16, 1, 48, 10, IBS_FETCH_MIN_RATE);
 assert(state.period == base + 16 && state.events == 48);
 state.elapsed = UINT64_MAX;
 ibs_rate_sparse_add(&state, 1, 1000000000, 4, base + 16, 1, 1, 10, IBS_FETCH_MIN_RATE);
 assert(!state.valid);
}

static void
rate_sparse_switch_test(void)
{
 struct pmc pm;
 struct ibs_rate_thread_state history[2];
 pmc_value_t remaining[2], period[2], next[2];
 uint64_t ctl, mask, count, increment;

 for (int unit = IBS_PMC_FETCH; unit <= IBS_PMC_OP; unit++) {
  reset(&pm); ibs_features = CPUID_IBSID_RDWROPCNT;
  pm.pm_md.pm_ibs.ibs_flag = IBS_RATE_TRACK_INTERNAL;
  pm.pm_md.pm_ibs.ibs_target_hz = 10;
  memset(history, 0, sizeof(history));
  remaining[0] = remaining[1] = period[0] = period[1] = 8388608;
  next[0] = next[1] = 0;
  ctl = unit == IBS_PMC_FETCH ? IBS_FETCH_CTL : IBS_OP_CTL;
  mask = unit == IBS_PMC_FETCH ? IBS_FETCH_CTL_CURCNTMASK : IBS_OP_CTL_CURCNTMASK;
  for (unsigned round = 0; round < 12; round++) {
   for (unsigned thread = 0; thread < 2; thread++) {
    assert(ibs_config_pmc(0, unit, &pm) == 0);
    ibs_restore_thread_extra(0, unit, &pm, &history[thread]);
    assert(ibs_write_sampling_state(0, unit, &pm, remaining[thread],
        period[thread], next[thread]) == 0);
    assert(ibs_start_pmc(0, unit, &pm) == 0);
    count = unit == IBS_PMC_FETCH ? IBS_FETCH_CTL_TO_COUNT(regs[ctl - IBS_FETCH_CTL]) :
        IBS_OP_CTL_TO_COUNT(regs[ctl - IBS_FETCH_CTL]);
    increment = thread == 0 ? 16000 : 160;
    regs[ctl - IBS_FETCH_CTL] = (regs[ctl - IBS_FETCH_CTL] & ~mask) |
        (unit == IBS_PMC_FETCH ? IBS_FETCH_COUNT_TO_CTL(count + increment) :
         IBS_OP_COUNT_TO_CTL(count + increment));
    mock_tsc += 1000000; /* 1 ms active, less than the 10 ms observation window. */
    assert(ibs_stop_pmc(0, unit, &pm) == 0);
    assert(ibs_read_sampling_state(0, unit, &pm, &remaining[thread],
        &period[thread], &next[thread]) == 0);
    ibs_save_thread_extra(0, unit, &pm, &history[thread]);
    assert(ibs_config_pmc(0, unit, NULL) == 0);
    mock_tsc += 10000000;
   }
  }
  assert(enqueues == 0);
  assert(history[0].sparse.candidate > history[1].sparse.candidate);
  assert(history[1].sparse.candidate >= IBS_FETCH_MIN_RATE);
  assert(history[0].sparse.candidate < period[0]);
  /* A completion during a run makes the complete slice unmeasurable. */
  assert(ibs_config_pmc(0, unit, &pm) == 0);
  ibs_restore_thread_extra(0, unit, &pm, &history[0]);
  assert(ibs_write_sampling_state(0, unit, &pm, remaining[0], period[0], next[0]) == 0);
  assert(ibs_start_pmc(0, unit, &pm) == 0);
  cpu_state.pc_progress_seq[unit] += 2;
  mock_tsc += 1000000;
  assert(ibs_stop_pmc(0, unit, &pm) == 0);
  ibs_save_thread_extra(0, unit, &pm, &history[0]);
  assert(!history[0].sparse.valid);
  assert(ibs_config_pmc(0, unit, NULL) == 0);
  /* A stopped completion during handoff invalidates an otherwise good slice. */
  assert(ibs_config_pmc(0, unit, &pm) == 0);
  ibs_restore_thread_extra(0, unit, &pm, &history[1]);
  assert(ibs_write_sampling_state(0, unit, &pm, remaining[1], period[1], next[1]) == 0);
  assert(ibs_start_pmc(0, unit, &pm) == 0);
  mock_tsc += 1000000;
  assert(ibs_stop_pmc(0, unit, &pm) == 0);
  inject_unit = unit; inject_valid = true; inject_sparse_stop_read = 2;
  ibs_save_thread_extra(0, unit, &pm, &history[1]);
  assert(inject_sparse_stop_read == 0 && !history[1].sparse.valid);
  inject_valid = false;
  assert(ibs_config_pmc(0, unit, NULL) == 0);
 }
}

static void
rate_allocation_policy_test(void)
{
 /* Old callers did not initialize union padding; the flag gates the field. */
 assert(ibs_frequency_validate(0, UINT32_MAX, IBS_PMC_FETCH, 0, false, false) == 0);
 assert(ibs_frequency_validate(IBS_FLAG_FREQUENCY, 0, IBS_PMC_FETCH, 0, true, true) == EINVAL);
 assert(ibs_frequency_validate(IBS_FLAG_FREQUENCY, IBS_FREQUENCY_MAX + 1,
     IBS_PMC_FETCH, 0, true, true) == EINVAL);
 assert(ibs_frequency_validate(IBS_RATE_TRACK_INTERNAL, 100, IBS_PMC_FETCH, 0, true, true) == EINVAL);
 assert(ibs_frequency_validate(IBS_FLAG_FREQUENCY, 100, IBS_PMC_FETCH, 0, false, true) == EOPNOTSUPP);
 assert(ibs_frequency_validate(IBS_FLAG_FREQUENCY, 100, IBS_PMC_FETCH, 0, true, false) == EOPNOTSUPP);
 assert(ibs_frequency_validate(IBS_FLAG_FREQUENCY, 100, IBS_PMC_OP, 0, true, true) == EOPNOTSUPP);
 assert(ibs_frequency_validate(IBS_FLAG_FREQUENCY | IBS_FLAG_SW_FILTER, 100,
     IBS_PMC_OP, CPUID_IBSID_RDWROPCNT, true, true) == 0);
 assert(ibs_frequency_validate(IBS_FLAG_FREQUENCY, IBS_FREQUENCY_MAX,
     IBS_PMC_FETCH, 0, true, true) == 0);
 struct ibs_rate_sparse state = {0};
 for (unsigned i = 0; i < 100; i++)
  ibs_rate_sparse_add(&state, 0, 1000000000, 1, 262144, 10000000,
      16, 1000, 131072);
 assert(state.candidate == 131072);
}

static void rate_active_clock_test(void)
{
 struct ibs_rate_active_clock clock[2] = {{0}, {0}};
 struct ibs_rate_interrupt observer[2] = {{0}, {0}};
 uint64_t period[2] = {131072, 131072}, elapsed, next;
 unsigned adjusted[2] = {0, 0};

 /* Two threads alternate on one CPU; neither inherits the other's baseline. */
 for (unsigned i = 0; i < 8; i++) {
  uint64_t base = (uint64_t)i * 10000000;
  for (unsigned j = 0; j < 2; j++) {
   uint64_t start = base + j * 300000;
   uint64_t duration = j ? 400000 : 200000;
   assert(ibs_rate_active_begin(&clock[j], &observer[j], 0, start, 1000000000, 2));
   assert(ibs_rate_active_read(&clock[j], &observer[j], 0, start + duration / 2,
       1000000000, 2, &elapsed));
   if (ibs_rate_interrupt_observe(&observer[j], 0, elapsed, period[j],
       1000000000, 2, 0, 2000000, 100, period[j], 65536,
       IBS_SAMPLE_MAX_PERIOD, &next)) {
    period[j] = next; adjusted[j]++;
   }
   assert(ibs_rate_active_end(&clock[j], &observer[j], 0, start + duration,
       1000000000, 2));
  }
 }
 assert(adjusted[0] == 7 && adjusted[1] == 7 && period[0] != period[1]);
 /* Migration and calibration changes force a new observation. */
 assert(ibs_rate_active_begin(&clock[0], &observer[0], 1, 1000000000, 1000000000, 2));
 assert(!observer[0].valid && clock[0].elapsed == 0);
 assert(ibs_rate_active_end(&clock[0], &observer[0], 1, 1000000010, 1000000000, 2));
 observer[0].valid = true;
 assert(ibs_rate_active_begin(&clock[0], &observer[0], 1, 1000000020, 1000000000, 4));
 assert(!observer[0].valid);
 /* Clock rollback, overflow and incoherent snapshots invalidate the baseline. */
 observer[0].valid = true;
 assert(!ibs_rate_active_read(&clock[0], &observer[0], 1, 1000000019,
     1000000000, 4, &elapsed) && !observer[0].valid);
 assert(ibs_rate_active_begin(&clock[0], &observer[0], 1, 1, 1000000000, 4));
 clock[0].elapsed = UINT64_MAX - 1; observer[0].valid = true;
 assert(!ibs_rate_active_read(&clock[0], &observer[0], 1, 3, 1000000000, 4,
     &elapsed) && !observer[0].valid);
 assert(ibs_rate_active_begin(&clock[0], &observer[0], 1, 10, 1000000000, 4));
 observer[0].valid = true;
 assert(!ibs_rate_active_read(&clock[0], &observer[0], 1, 11, 1000000000, 6,
     &elapsed) && !observer[0].valid);
}

static void rate_interrupt_test(void)
{
 struct ibs_rate_interrupt state = {0};
 const uint64_t min = 65536, max = IBS_SAMPLE_MAX_PERIOD;
 uint64_t next = 777;

 /* Full periods are estimates; closely spaced samples adjust without ticks. */
 assert(!ibs_rate_interrupt_observe(&state, 0, 1000, 65536, 1000000000,
     1, 10, 20000000, 100, 131072, min, max, &next) && next == 777);
 assert(ibs_rate_interrupt_observe(&state, 0, 1001000, 65536, 1000000000,
     1, 10, 20000000, 100, 131072, min, max, &next));
 assert(next == 196608);
 /* A different completed software weight, not the prior proposal, is used. */
 assert(ibs_rate_interrupt_observe(&state, 0, 21001000, 131072, 1000000000,
     1, 10, 20000000, 100, 131072, min, max, &next));
 assert(next == 122880);
 /* Long gaps, same timestamp, migration, restart and clock changes rebaseline. */
 assert(!ibs_rate_interrupt_observe(&state, 0, 42001001, 65536, 1000000000,
     1, 10, 20000000, 100, 131072, min, max, &next));
 assert(!ibs_rate_interrupt_observe(&state, 0, 42001001, 65536, 1000000000,
     1, 10, 20000000, 100, 131072, min, max, &next));
 assert(!ibs_rate_interrupt_observe(&state, 1, 42002001, 65536, 1000000000,
     1, 10, 20000000, 100, 131072, min, max, &next));
 assert(!ibs_rate_interrupt_observe(&state, 1, 42003001, 65536, 1000000000,
     1, 11, 20000000, 100, 131072, min, max, &next));
 assert(!ibs_rate_interrupt_observe(&state, 1, 42004001, 65536, 1000000000,
     2, 11, 20000000, 100, 131072, min, max, &next));
 assert(!ibs_rate_interrupt_observe(&state, 1, 42005001, 65536, 900000000,
     2, 11, 20000000, 100, 131072, min, max, &next));
 assert(!ibs_rate_interrupt_observe(&state, 1, 42006001, 0, 900000000,
     2, 11, 20000000, 100, 131072, min, max, &next) && !state.valid);
 assert(!ibs_rate_interrupt_observe(&state, 1, 42007001, 65536, 900000000,
     2, 11, 0, 100, 131072, min, max, &next) && !state.valid);
 assert(!ibs_rate_interrupt_observe(&state, 1, 42008001, 65536, 900000000,
     2, 11, 20000000, 100, 131072, min + 1, max, &next) && !state.valid);
}

static void rate_observer_test(void)
{
 struct ibs_rate_observer state = {0};
 uint64_t next = 777;
 const uint64_t min = 65536, max = IBS_SAMPLE_MAX_PERIOD;

 assert(!ibs_rate_observe(&state, 0, 1000, 0, 1000000000, 1, 9, 100,
     131072, min, max, &next) && next == 777);
 /* No events must retain the original time window for a sparse source. */
 assert(!ibs_rate_observe(&state, 0, 10001000, 0, 1000000000, 1, 9, 100,
     131072, min, max, &next));
 assert(ibs_rate_observe(&state, 0, 20001000, 65536, 1000000000, 1, 9, 100,
     131072, min, max, &next) && next == 118784);
 /* Migration, a clock epoch change, or a counter rollback establishes a baseline. */
 assert(!ibs_rate_observe(&state, 1, 10, 5, 1000000000, 1, 9, 100,
     next, min, max, &next));
 assert(!ibs_rate_observe(&state, 1, 20, 10, 1000000000, 2, 9, 100,
     next, min, max, &next));
 assert(!ibs_rate_observe(&state, 1, 30, 15, 1000000000, 3, 9, 100,
     next, min, max, &next));
 assert(!ibs_rate_observe(&state, 1, 40, 2, 1000000000, 3, 9, 100,
     next, min, max, &next));
 assert(!ibs_rate_observe(&state, 1, 39, 3, 1000000000, 3, 9, 100,
     next, min, max, &next));
 /* A restart on the same CPU must also discard the old active-time window. */
 assert(!ibs_rate_observe(&state, 1, 45, 4, 1000000000, 3, 10, 100,
     next, min, max, &next));
 assert(state.run_epoch == 10 && state.stamp == 45);
 assert(!ibs_rate_observe(&state, 1, 50, 4, 0, 3, 9, 100,
     next, min, max, &next) && !state.valid);
 assert(!ibs_rate_observe(&state, 1, 50, 4, 1000000000, 3, 9, 100,
     next, min + 1, max, &next) && !state.valid);
 /* Every committed proposal remains representable, even at numeric limits. */
 for (unsigned i = 0; i < 200; i++) {
  uint64_t previous = min + (uint64_t)i * 16;
  memset(&state, 0, sizeof(state));
  assert(!ibs_rate_observe(&state, 0, 1, 0, UINT64_MAX, 4, 9, 1,
      previous, min, max, &next));
  assert(ibs_rate_observe(&state, 0, 2, UINT64_MAX - i, UINT64_MAX, 4, 9, 1,
      previous, min, max, &next));
  assert(next >= min && next <= max && (next & 15) == 0);
 }
}

static void software_period_test(void)
{
 const uint64_t minimum = 65536, maximum = 1048560;
 uint64_t hardware, total, weight;
 int64_t remaining;
 int result;

 /* A 2*MaxCnt+minimum period produces three interrupts, one sample. */
 weight = 2 * maximum + minimum;
 remaining = (int64_t)weight;
 total = 0;
 assert(ibs_period_plan(&remaining, weight, minimum, maximum, &hardware) == 0);
 assert(hardware == maximum);
 total += hardware; remaining -= hardware;
 assert(ibs_period_plan(&remaining, weight, minimum, maximum, &hardware) == 0);
 assert(hardware == minimum);
 total += hardware; remaining -= hardware;
 assert(ibs_period_plan(&remaining, weight, minimum, maximum, &hardware) == 0);
 assert(hardware == maximum);
 total += hardware; remaining -= hardware;
 assert(total == weight && remaining == 0);
 assert(ibs_period_plan(&remaining, weight, minimum, maximum, &hardware) == 1);
 assert(remaining == (int64_t)weight);

 /* A tiny tail is paid on the preceding interval, with residual carried. */
 weight = maximum + 16;
 remaining = (int64_t)weight;
 assert(ibs_period_plan(&remaining, weight, minimum, maximum, &hardware) == 0);
 assert(hardware == minimum);
 remaining -= hardware;
 assert(ibs_period_plan(&remaining, weight, minimum, maximum, &hardware) == 0);
 assert(hardware == weight - minimum);
 remaining -= hardware;
 assert(ibs_period_plan(&remaining, weight, minimum, maximum, &hardware) == 1);

 /* Overshoot, severe debt and sub-minimum residuals always stay bounded. */
 remaining = -16;
 assert(ibs_period_plan(&remaining, minimum, minimum, maximum, &hardware) == 1);
 assert(remaining == (int64_t)minimum - 16 && hardware == minimum);
 remaining = INT64_MIN;
 assert(ibs_period_plan(&remaining, maximum, minimum, maximum, &hardware) == 1);
 assert(remaining == (int64_t)maximum && hardware == maximum);
 remaining = 15;
 assert(ibs_period_plan(&remaining, minimum, minimum, maximum, &hardware) == 1);
 assert(remaining == (int64_t)minimum + 15 && hardware == minimum);

 /* Quantization error is retained in software instead of silently lost. */
 remaining = (int64_t)maximum + 31;
 assert(ibs_period_plan(&remaining, maximum + 31, minimum, maximum, &hardware) == 0);
 assert(hardware == minimum);
 remaining -= hardware;
 assert(ibs_period_plan(&remaining, maximum + 31, minimum, maximum, &hardware) == 0);
 assert(hardware == maximum + 16 - minimum);
 remaining -= hardware;
 assert(remaining == 15);
 assert(ibs_period_plan(&remaining, maximum + 31, minimum, maximum, &hardware) == 1);
 assert(remaining == (int64_t)maximum + 46);

 /* Repeated reloads conserve events, including non-aligned periods. */
 for (unsigned i = 0; i < 5; i++) {
  const uint64_t periods[] = { minimum, minimum + 7, maximum + 31,
      3 * maximum + 7, 17 * maximum + minimum };
  uint64_t samples = 0;
  weight = periods[i]; remaining = (int64_t)weight; total = 0;
  for (unsigned j = 0; j < 10000; j++) {
   result = ibs_period_plan(&remaining, weight, minimum, maximum, &hardware);
   assert(result == 0 || result == 1);
   samples += result;
   assert(hardware >= minimum && hardware <= maximum && (hardware & 15) == 0);
   assert(total + (uint64_t)remaining == (samples + 1) * weight);
   total += hardware; remaining -= (int64_t)hardware;
  }
  assert(samples > 0);
 }
 remaining = INT64_MAX;
 assert(ibs_period_plan(&remaining, INT64_MAX / 2, minimum, maximum, &hardware) == 0);
 assert(remaining == INT64_MAX && hardware == maximum);
 remaining = (int64_t)minimum - 1;
 assert(ibs_period_plan(&remaining, INT64_MAX / 2, minimum, maximum, &hardware) == 1);
 assert(remaining == INT64_MAX / 2 + (int64_t)minimum - 1 && hardware == maximum);

 /* Invalid policy or signed-range inputs do not commit outputs. */
 for (unsigned i = 0; i < 5; i++) {
  remaining = 123; hardware = 456;
  result = ibs_period_plan(&remaining,
      i == 0 ? UINT64_MAX : i == 1 ? minimum - 1 : maximum,
      i == 2 ? 0 : minimum, i == 3 ? minimum - 16 : i == 4 ? maximum + 1 : maximum,
      &hardware);
  assert(result == -1 && remaining == 123 && hardware == 456);
 }
}

static void rate_arithmetic_test(void)
{
 uint64_t state = UINT64_C(0x2d998caf14bb2a13);
 struct ibs_rate_product product;

 product = ibs_rate_multiply(UINT64_MAX, UINT64_MAX);
 assert(product.high == UINT64_MAX - 1 && product.low == 1);
 assert(ibs_rate_ratio(65536, 1000000000, 10000000, 100, UINT64_MAX) == 65536);
 assert(ibs_rate_ratio(UINT64_MAX, UINT64_MAX, 1, 1, 1000) == 1000);
 assert(ibs_rate_ratio(1, 1, UINT64_MAX, UINT64_MAX, UINT64_MAX) == 0);
 assert(ibs_rate_ratio(UINT64_MAX, UINT64_MAX, UINT64_MAX, UINT64_MAX, UINT64_MAX) == 1);
 assert(ibs_rate_ratio(0, UINT64_MAX, 1, 1, UINT64_MAX) == 0);
 assert(ibs_rate_ratio(1, 1, 0, 1, 123) == 123);
 assert(ibs_rate_ratio(UINT64_MAX, UINT64_MAX, 3, 7, 0) == 0);
#if defined(__SIZEOF_INT128__)
 /* Independent compiler-wide arithmetic is the userspace oracle only. */
 for (unsigned i = 0; i < 20000; i++) {
  uint64_t a = rate_test_random(&state), b = rate_test_random(&state);
  uint64_t c = rate_test_random(&state), d = rate_test_random(&state);
  uint64_t ceiling = rate_test_random(&state), expected;
  __uint128_t numerator, denominator, quotient;
  if ((i & 3) == 0) { a >>= 32; b >>= 32; c >>= 32; d >>= 32; }
  if ((i & 3) == 1) { c >>= 48; d >>= 48; }
  if ((i & 3) == 2) { a >>= 48; b >>= 48; }
  numerator = (__uint128_t)a * b;
  denominator = (__uint128_t)c * d;
  product = ibs_rate_multiply(a, b);
  assert(product.low == (uint64_t)numerator && product.high == (uint64_t)(numerator >> 64));
  quotient = denominator == 0 ? ceiling : numerator / denominator;
  expected = quotient > ceiling ? ceiling : (uint64_t)quotient;
  assert(ibs_rate_ratio(a, b, c, d, ceiling) == expected);
 }
#else
 (void)rate_test_random(&state);
#endif
 assert(ibs_rate_adjust(65536, 65536, 10000000, 1000000000, 100, 16, 134217712) == 65536);
 assert(ibs_rate_adjust(65536, 65536, 10000000, 1000000000, 200, 16, 134217712) == 61440);
 assert(ibs_rate_adjust(65536, 65536, 10000000, 1000000000, 50, 16, 134217712) == 73728);
 {
  uint64_t falling = 65536, rising = 65536;
  for (unsigned i = 0; i < 128; i++) {
   uint64_t next_falling = ibs_rate_adjust(falling, 32768, 10000000,
       1000000000, 100, 16, 134217712);
   uint64_t next_rising = ibs_rate_adjust(rising, 131072, 10000000,
       1000000000, 100, 16, 134217712);
   assert(next_falling <= falling && next_falling >= 32768);
   assert(next_rising >= rising && next_rising <= 131072);
   falling = next_falling; rising = next_rising;
  }
  assert(falling == 32768 && rising == 131072);
 }
 assert(ibs_rate_adjust(65536, 0, 1, 1, 1, 16, 134217712) == 65536);
 assert(ibs_rate_adjust(65536, 1, 0, 1, 1, 16, 134217712) == 65536);
 assert(ibs_rate_adjust(65536, 1, 1, 0, 1, 16, 134217712) == 65536);
 assert(ibs_rate_adjust(65536, 1, 1, 1, 0, 16, 134217712) == 65536);
 assert(ibs_rate_adjust(65536, 1, UINT64_MAX, 1, UINT32_MAX, 65536, 134217712) == 65536);
 assert(ibs_rate_adjust(65536, UINT64_MAX, 1, UINT64_MAX, 1, 16, 134217712) == 134217712);
 assert(ibs_rate_adjust(UINT64_MAX, 1, 1, 1, 1, 1, UINT64_MAX) ==
     UINT64_MAX - ((UINT64_MAX - 1) / 8 + ((UINT64_MAX - 1) % 8 != 0)));
 assert(ibs_rate_adjust(1, UINT64_MAX, 1, UINT64_MAX, 1, 1, UINT64_MAX) ==
     1 + (UINT64_MAX - 1) / 8 + ((UINT64_MAX - 1) % 8 != 0));
}

int main(void)
{
 struct pmc pm;
 unsigned old_writes;
 hardware_privilege_filter_checks();
 latency_filter_checks();
 progress_snapshot_test();
 rate_interrupt_delivery_test();
 rate_pause_delivery_test();
 rate_tick_delivery_test();
 rate_proposal_handoff_test();
 private_rebase_handoff_test();
 private_pending_rebase_test();
 rate_rebase_policy_test();
 rate_thread_handoff_test();
 rate_alternating_threads_test();
 rate_sparse_consume_test();
 rate_sparse_repeated_switch_test();
 rate_sparse_accounting_test();
 rate_allocation_policy_test();
 rate_sparse_switch_test();
 rate_active_clock_test();
 rate_interrupt_test();
 rate_observer_test();
 software_period_test();
 long_period_stop_race_test();
 pending_period_state_test();
 rate_arithmetic_test();
 set_period_test();
 allocation_period_test();
 multi_interval_boundary_test();
 multi_interval_test();
 thread_period_test();
 cpu_period_test();
 remaining_period_test();
 migration_period_test();
 /* A full queue must halt either unit and permit MI's later restart. */
 for (int unit = IBS_PMC_FETCH; unit <= IBS_PMC_OP; unit++) {
  unsigned ctl = unit == IBS_PMC_FETCH ? IBS_FETCH_CTL : IBS_OP_CTL;
  uint64_t enable = unit == IBS_PMC_FETCH ? IBS_FETCH_CTL_ENABLE : IBS_OP_CTL_ENABLE;
  reset(&pm); ibs_start_pmc(0, unit, &pm);
  cpu_state.pc_status[1 - unit] = IBS_CPU_RUNNING;
  queue_error = ENOMEM; sample(&pm, unit);
  assert(rejected == 1 && enqueues == 0);
  assert(pm.pm_pcpu_state[0].pps_stalled);
  assert(cpu_state.pc_status[unit] == IBS_CPU_STOPPED);
  assert(cpu_state.pc_status[1 - unit] == IBS_CPU_RUNNING);
  assert(!(rdmsr(ctl) & enable));
  old_writes = writes; sample(&pm, unit);
  assert(writes == old_writes && rejected == 1);
  queue_error = 0; pm.pm_pcpu_state[0].pps_stalled = 0;
  ibs_start_pmc(0, unit, &pm); sample(&pm, unit);
  assert(enqueues == 1 && (rdmsr(ctl) & enable));
 }
 /* The first legacy stop write clears count while retaining ENABLE (#420). */
 reset(&pm); ibs_legacy_count_clear = true;
 ibs_start_pmc(0, IBS_PMC_FETCH, &pm); writes = 0;
 ibs_stop_pmc(0, IBS_PMC_FETCH, &pm);
 assert(log_writes[0].value & IBS_FETCH_CTL_ENABLE);
 assert(!(log_writes[0].value & IBS_FETCH_CTL_MAXCNTMASK));
 assert(!(log_writes[1].value & IBS_FETCH_CTL_ENABLE));
 reset(&pm); ibs_legacy_count_clear = true;
 ibs_start_pmc(0, IBS_PMC_OP, &pm); writes = 0;
 ibs_stop_pmc(0, IBS_PMC_OP, &pm);
 assert(log_writes[0].value & IBS_OP_CTL_ENABLE);
 assert(!(log_writes[0].value & IBS_OP_CTL_MAXCNTMASK));
 assert(!(log_writes[1].value & IBS_OP_CTL_ENABLE));
 /* Stop cannot rearm itself when a delayed sample interrupts its drain. */
 reset(&pm); ibs_start_pmc(0, IBS_PMC_FETCH, &pm);
 hook_pmc = &pm; write_hook = interrupt_fetch;
 ibs_stop_pmc(0, IBS_PMC_FETCH, &pm);
 assert(enqueues == 0 && !(rdmsr(IBS_FETCH_CTL) & IBS_FETCH_CTL_ENABLE));
 /* A stale valid sample during start cannot activate before state is ready. */
 reset(&pm); hook_pmc = &pm; write_hook = interrupt_fetch;
 regs[0] = IBS_FETCH_CTL_VALID;
 ibs_start_pmc(0, IBS_PMC_FETCH, &pm); assert(enqueues == 0);
 /* Families with the reset quirk must get a 0->1 ENABLE transition. */
 reset(&pm); ibs_start_pmc(0, IBS_PMC_FETCH, &pm); writes = 0;
 ibs_fetch_reset_toggle = true; sample(&pm, IBS_PMC_FETCH);
 assert(enqueues == 1 && writes == 2);
 assert(!(log_writes[0].value & IBS_FETCH_CTL_ENABLE));
 assert(log_writes[1].value & IBS_FETCH_CTL_ENABLE);
 /* Erratum 1197 samples are discarded but sampling must continue. */
 reset(&pm); ibs_start_pmc(0, IBS_PMC_FETCH, &pm);
 ibs_fetch_ignore_zero_rip = true; sample(&pm, IBS_PMC_FETCH);
 assert(enqueues == 0 && (rdmsr(IBS_FETCH_CTL) & IBS_FETCH_CTL_ENABLE));
 regs[IBS_FETCH_LINADDR - IBS_FETCH_CTL] = 0x401000;
 sample(&pm, IBS_PMC_FETCH); assert(enqueues == 1);
 /* Software rejection is not backpressure and must rearm normally. */
 reset(&pm); pm.pm_caps = PMC_CAP_USER;
 pm.pm_md.pm_ibs.ibs_flag = IBS_FLAG_SW_FILTER;
 regs[IBS_OP_RIP - IBS_FETCH_CTL] = 0xffffffff80001000ULL;
 ibs_start_pmc(0, IBS_PMC_OP, &pm); sample(&pm, IBS_PMC_OP);
 assert(enqueues == 0 && !pm.pm_pcpu_state[0].pps_stalled);
 assert(rdmsr(IBS_OP_CTL) & IBS_OP_CTL_ENABLE);
 /* Alternate disable must remain asserted through the stop drain. */
 reset(&pm); ibs_features = CPUID_IBSID_IBSDIS;
 ibs_op_ctl2_supported = true;
 ibs_start_pmc(0, IBS_PMC_OP, &pm); ibs_stop_pmc(0, IBS_PMC_OP, &pm);
 assert(rdmsr(IBS_OP_CTL2) & IBS_OP_CTL2_DISABLE);
 ibs_start_pmc(0, IBS_PMC_OP, &pm);
 assert(!(rdmsr(IBS_OP_CTL2) & IBS_OP_CTL2_DISABLE));
 /* Preserve the recorded feature word, including unknown future EAX bits. */
 for (int unit = 0; unit < IBS_NPMCS; unit++) {
  reset(&pm);
  ibs_features = CPUID_IBSID_IBSFFV | CPUID_IBSID_FETCHSAM | CPUID_IBSID_OPSAM |
      CPUID_IBSID_BRNTRGT | CPUID_IBSID_IBSOPDATA4 |
      CPUID_IBSID_IBSUPDTDDTLBSTATS | (1ULL << 31);
  ibs_start_pmc(0, unit, &pm);
  sample(&pm, unit);
  assert(enqueues == 1);
 }
 dispatcher_checks();
 stop_restart_checks();
 rearm_checks();
 op_random_checks();
 rate_checks();
 puts("IBS runtime mock checks passed");
 return 0;
}
