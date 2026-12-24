/* SPDX-License-Identifier: BSD-2-Clause */
/* Private implementation, also compiled by the inert MSR fixture. */
#include <dev/hwpmc/hwpmc_ibs_rate.h>

/*
 * Sparse LBR observations use actual counter progress, not a completed-sample
 * weight.  The caller supplies a stopped or otherwise stable counter and a
 * sequence that changes on each overflow.  A migration, clock recalibration,
 * period change, overflow or backwards counter invalidates the window.
 * A complete sample consumes any candidate at its boundary; the caller must
 * not reprogram a live interval merely because a candidate exists.
 */
/* Definition is shared with the CPU descriptor and the mocked fixture. */
#include <dev/hwpmc/hwpmc_lbr_rate.h>

static inline void
amd_lbr_rate_begin(struct amd_lbr_rate_window *w, unsigned cpu, uint64_t now,
    uint64_t remaining, uint64_t period, uint64_t clock_hz, uint64_t clock_epoch,
    unsigned sequence)
{
 if (clock_hz == 0 || period == 0 || remaining > period) {
  *w = (struct amd_lbr_rate_window){0};
  return;
 }
 if (!w->valid || w->cpu != cpu || w->clock_hz != clock_hz ||
     w->clock_epoch != clock_epoch || w->period != period ||
     w->sequence != sequence || remaining != w->remaining || now < w->stamp)
  *w = (struct amd_lbr_rate_window){0};
 w->cpu = cpu; w->clock_hz = clock_hz; w->clock_epoch = clock_epoch;
 w->period = period; w->remaining = remaining; w->stamp = now;
 w->sequence = sequence; w->valid = true;
}

static inline bool
amd_lbr_rate_observe(struct amd_lbr_rate_window *w, unsigned cpu, uint64_t now,
    uint64_t remaining, uint64_t period, uint64_t clock_hz, uint64_t clock_epoch,
    unsigned sequence, uint32_t target_hz, uint64_t minimum, uint64_t maximum)
{
 uint64_t elapsed, events, threshold, previous;

 if (!w->valid || clock_hz == 0 || target_hz == 0 || minimum == 0 ||
     minimum > maximum || period < minimum || period > maximum ||
     w->cpu != cpu || w->clock_hz != clock_hz ||
     w->clock_epoch != clock_epoch || w->sequence != sequence ||
     w->period != period || now <= w->stamp || remaining > w->remaining) {
  *w = (struct amd_lbr_rate_window){0};
  return (false);
 }
 elapsed = now - w->stamp;
 events = w->remaining - remaining;
 if (elapsed > UINT64_MAX - w->elapsed || events > UINT64_MAX - w->events) {
  *w = (struct amd_lbr_rate_window){0};
  return (false);
 }
 w->elapsed += elapsed; w->events += events;
 w->stamp = now; w->remaining = remaining;
 threshold = clock_hz / 100;
 if (threshold == 0) threshold = 1;
 if (w->elapsed < threshold || w->events == 0)
  return (false);
 previous = w->candidate != 0 ? w->candidate : period;
 w->candidate = ibs_rate_adjust(previous, w->events, w->elapsed,
     clock_hz, target_hz, minimum, maximum);
 w->elapsed = w->events = 0;
 return (true);
}

/*
 * Plan a sparse-interval rebase without discarding already counted events.
 * The caller may apply it only with the counter stopped and overflow status
 * clear, while excluding another reprogramming or ownership change.  The
 * adjusted current period remains the weight of the next sample; subsequent
 * intervals use the proposed period.  Return false without touching outputs
 * if the remainder is not excessive or if any input is invalid.
 */
static inline bool
amd_lbr_rate_rebase(uint64_t remaining, uint64_t period, uint64_t candidate,
    uint64_t minimum, uint64_t maximum, uint64_t *new_remaining,
    uint64_t *new_period, uint64_t *next_period)
{
 uint64_t accrued;

 if (minimum == 0 || minimum > maximum || period < minimum || period > maximum ||
     candidate < minimum || candidate > maximum || remaining > period ||
     !ibs_rate_needs_rebase(remaining, candidate))
  return (false);
 accrued = period - remaining;
 /* candidate < remaining, so this sum is strictly below period. */
 *new_remaining = candidate;
 *new_period = accrued + candidate;
 *next_period = candidate;
 return (true);
}

#define AMD_LBR_PERIOD_MAX (1ULL << 47)

/*
 * The normal-context observer owns this gate; an NMI never waits for it and
 * instead advances the sequence.  A failed clock, pending overflow or changed
 * sequence invalidates the window rather than attributing ambiguous events.
 */
static void
amd_lbr_rate_start(int cpu, struct pmc *pm)
{
 struct amd_cpu *pac = amd_pcpu[cpu];
 uint64_t frequency, epoch, now;
 pmc_value_t remaining;
 unsigned sequence;

 if (pm->pm_md.pm_amd.pm_amd_lbr_target_hz == 0)
  return;
 if (!atomic_cmpset_acq_int(&pac->pc_lbr_rate_busy, 0, 1)) {
  atomic_add_int(&pac->pc_lbr_rate_sequence, 1);
  return;
 }
 sequence = atomic_load_acq_int(&pac->pc_lbr_rate_sequence);
 if ((rdmsr(AMD_PMC_GLOBAL_STATUS) & 1) != 0 ||
     !amd_lbr_rate_clock_snapshot(&frequency, &epoch, &now) ||
     amd_read_pmc(cpu, 0, pm, &remaining) != 0 || remaining == 0 ||
     sequence != atomic_load_acq_int(&pac->pc_lbr_rate_sequence) ||
     (rdmsr(AMD_PMC_GLOBAL_STATUS) & 1) != 0)
  pac->pc_lbr_rate = (struct amd_lbr_rate_window){0};
 else
  amd_lbr_rate_begin(&pac->pc_lbr_rate, cpu, now, remaining,
      pac->pc_lbr_period, frequency, epoch, sequence);
 atomic_store_rel_int(&pac->pc_lbr_rate_busy, 0);
}

/* Called with the counter disabled and its global bit cleared. */
static void
amd_lbr_rate_stop(int cpu, struct pmc *pm)
{
 struct amd_cpu *pac = amd_pcpu[cpu];
 uint64_t frequency, epoch, now;
 pmc_value_t remaining;
 unsigned sequence;

 if (pm->pm_md.pm_amd.pm_amd_lbr_target_hz == 0)
  return;
 if (!atomic_cmpset_acq_int(&pac->pc_lbr_rate_busy, 0, 1)) {
  atomic_add_int(&pac->pc_lbr_rate_sequence, 1);
  return;
 }
 sequence = atomic_load_acq_int(&pac->pc_lbr_rate_sequence);
 if ((rdmsr(AMD_PMC_GLOBAL_STATUS) & 1) != 0 ||
     !amd_lbr_rate_clock_snapshot(&frequency, &epoch, &now) ||
     amd_read_pmc(cpu, 0, pm, &remaining) != 0 || remaining == 0 ||
     sequence != atomic_load_acq_int(&pac->pc_lbr_rate_sequence) ||
     (rdmsr(AMD_PMC_GLOBAL_STATUS) & 1) != 0)
  pac->pc_lbr_rate = (struct amd_lbr_rate_window){0};
 else
  (void)amd_lbr_rate_observe(&pac->pc_lbr_rate, cpu, now, remaining,
      pac->pc_lbr_period, frequency, epoch, sequence,
      pm->pm_md.pm_amd.pm_amd_lbr_target_hz,
      pm->pm_md.pm_amd.pm_amd_lbr_min_period, AMD_LBR_PERIOD_MAX);
 atomic_store_rel_int(&pac->pc_lbr_rate_busy, 0);
}

/*
 * Called from the PMI with the core gate closed.  Never wait for a normal
 * context that the PMI may have interrupted.  Its prior sequence belongs to
 * the just-completed interval; the caller has already incremented it.
 */
static uint64_t
amd_lbr_rate_completed(int cpu, struct pmc *pm, uint64_t period,
    unsigned previous_sequence)
{
 struct amd_cpu *pac = amd_pcpu[cpu];
 struct amd_lbr_rate_window *w = &pac->pc_lbr_rate;
 uint64_t frequency, epoch, now, next;
 unsigned sequence = previous_sequence + 1;

 if (pm->pm_md.pm_amd.pm_amd_lbr_target_hz == 0)
  return (period);
 if (!atomic_cmpset_acq_int(&pac->pc_lbr_rate_busy, 0, 1))
  return (period);
 if (!amd_lbr_rate_clock_snapshot(&frequency, &epoch, &now) ||
     sequence != atomic_load_acq_int(&pac->pc_lbr_rate_sequence)) {
  *w = (struct amd_lbr_rate_window){0};
  atomic_store_rel_int(&pac->pc_lbr_rate_busy, 0);
  return (period);
 }
 (void)amd_lbr_rate_observe(w, cpu, now, 0, period, frequency, epoch,
     previous_sequence, pm->pm_md.pm_amd.pm_amd_lbr_target_hz,
     pm->pm_md.pm_amd.pm_amd_lbr_min_period, AMD_LBR_PERIOD_MAX);
 next = w->valid && w->candidate != 0 ? w->candidate :
     pac->pc_lbr_nextperiod != 0 ? pac->pc_lbr_nextperiod : period;
 if (next < pm->pm_md.pm_amd.pm_amd_lbr_min_period ||
     next > AMD_LBR_PERIOD_MAX)
  next = period;
 if (!w->valid || next != period) {
  *w = (struct amd_lbr_rate_window){0};
  amd_lbr_rate_begin(w, cpu, now, next, next, frequency, epoch, sequence);
 } else {
  /* Keep sub-10 ms windows across successive complete intervals. */
  w->stamp = now;
  w->remaining = next;
  w->period = next;
  w->sequence = sequence;
 }
 pac->pc_lbr_nextperiod = 0;
 atomic_store_rel_int(&pac->pc_lbr_rate_busy, 0);
 return (next);
}

/*
 * Snapshot while frozen, calculate with other core PMCs running, and freeze
 * again only to apply a validated rebase.  The PMI never waits for this gate;
 * a concurrent overflow advances the sequence and invalidates the proposal.
 */
static void
amd_lbr_rate_tick(int cpu, struct pmc *pm)
{
 struct amd_cpu *pac = amd_pcpu[cpu];
 struct amd_lbr_rate_window *w = &pac->pc_lbr_rate;
 uint64_t frequency, epoch, now, frequency2, epoch2, now2;
 uint64_t new_remaining, new_period, next;
 pmc_value_t remaining, remaining2;
 unsigned sequence;
 bool valid;

 if (pm->pm_md.pm_amd.pm_amd_lbr_target_hz == 0 ||
     !atomic_cmpset_acq_int(&pac->pc_lbr_rate_busy, 0, 1))
  return;
 sequence = atomic_load_acq_int(&pac->pc_lbr_rate_sequence);
 amd_v2_freeze_core(cpu);
 valid = pac->pc_lbr_running && pac->pc_amdpmcs[0].phw_pmc == pm &&
     (rdmsr(AMD_PMC_GLOBAL_STATUS) & 1) == 0 &&
     amd_lbr_rate_clock_snapshot(&frequency, &epoch, &now) &&
     amd_read_pmc(cpu, 0, pm, &remaining) == 0 && remaining != 0 &&
     sequence == atomic_load_acq_int(&pac->pc_lbr_rate_sequence) &&
     (rdmsr(AMD_PMC_GLOBAL_STATUS) & 1) == 0;
 amd_v2_thaw_core(cpu);
 if (!valid || sequence != atomic_load_acq_int(&pac->pc_lbr_rate_sequence)) {
  *w = (struct amd_lbr_rate_window){0};
  goto out;
 }
 if (!w->valid)
  amd_lbr_rate_begin(w, cpu, now, remaining, pac->pc_lbr_period,
      frequency, epoch, sequence);
 else
  (void)amd_lbr_rate_observe(w, cpu, now, remaining, pac->pc_lbr_period,
      frequency, epoch, sequence, pm->pm_md.pm_amd.pm_amd_lbr_target_hz,
      pm->pm_md.pm_amd.pm_amd_lbr_min_period, AMD_LBR_PERIOD_MAX);
 if (!w->valid || w->candidate == 0)
  goto out;
 /* Recheck ownership, overflow and the exact remaining count under the gate. */
 amd_v2_freeze_core(cpu);
 valid = pac->pc_lbr_running && pac->pc_amdpmcs[0].phw_pmc == pm &&
     sequence == atomic_load_acq_int(&pac->pc_lbr_rate_sequence) &&
     (rdmsr(AMD_PMC_GLOBAL_STATUS) & 1) == 0 &&
     amd_lbr_rate_clock_snapshot(&frequency2, &epoch2, &now2) &&
     frequency2 == frequency && epoch2 == epoch && now2 >= now &&
     amd_read_pmc(cpu, 0, pm, &remaining2) == 0 && remaining2 != 0 &&
     remaining2 <= remaining &&
     sequence == atomic_load_acq_int(&pac->pc_lbr_rate_sequence) &&
     (rdmsr(AMD_PMC_GLOBAL_STATUS) & 1) == 0;
 if (valid && amd_lbr_rate_rebase(remaining2, pac->pc_lbr_period,
     w->candidate, pm->pm_md.pm_amd.pm_amd_lbr_min_period,
     AMD_LBR_PERIOD_MAX, &new_remaining, &new_period, &next)) {
  wrmsr(amd_pmcdesc[0].pm_perfctr,
      AMD_RELOAD_COUNT_TO_PERFCTR_VALUE(new_remaining));
  pac->pc_lbr_period = new_period;
  pac->pc_lbr_nextperiod = next;
  *w = (struct amd_lbr_rate_window){0};
  amd_lbr_rate_begin(w, cpu, now2, new_remaining, new_period,
      frequency2, epoch2, sequence);
 } else if (!valid)
  *w = (struct amd_lbr_rate_window){0};
 amd_v2_thaw_core(cpu);
out:
 atomic_store_rel_int(&pac->pc_lbr_rate_busy, 0);
}

/* A target thread owns its rate history; configuration precedes restoration. */
static void
amd_lbr_rate_save(int cpu, int ri, struct pmc *pm, void *storage)
{
 struct amd_cpu *pac = amd_pcpu[cpu];
 struct amd_lbr_rate_window *saved = storage;

 if (ri != 0 || pm->pm_md.pm_amd.pm_amd_lbr_target_hz == 0)
  return;
 if (!atomic_cmpset_acq_int(&pac->pc_lbr_rate_busy, 0, 1)) {
  *saved = (struct amd_lbr_rate_window){0};
  atomic_add_int(&pac->pc_lbr_rate_sequence, 1);
  return;
 }
 *saved = pac->pc_lbr_rate;
 atomic_store_rel_int(&pac->pc_lbr_rate_busy, 0);
}

static void
amd_lbr_rate_restore(int cpu, int ri, struct pmc *pm, const void *storage)
{
 struct amd_cpu *pac = amd_pcpu[cpu];
 const struct amd_lbr_rate_window *saved = storage;

 if (ri != 0 || pm->pm_md.pm_amd.pm_amd_lbr_target_hz == 0)
  return;
 if (!atomic_cmpset_acq_int(&pac->pc_lbr_rate_busy, 0, 1)) {
  atomic_add_int(&pac->pc_lbr_rate_sequence, 1);
  return;
 }
 pac->pc_lbr_rate = *saved;
 atomic_store_rel_int(&pac->pc_lbr_rate_busy, 0);
}

static inline int
amd_lbr_frequency_validate(uint32_t target, bool invariant, bool clock_ready)
{
 if (target == 0 || target > AMD_LBR_FREQUENCY_MAX)
  return (EINVAL);
 if (!invariant || !clock_ready)
  return (EOPNOTSUPP);
 return (0);
}

/* A negative reload must fit the signed 48-bit core counter. */

static inline bool
amd_lbr_period_valid(uint64_t period)
{
 return (period != 0 && period <= AMD_LBR_PERIOD_MAX);
}

/*
 * A PMI can land while LBR history is being cleared at a system switch or
 * while a stopped owner is being replaced.  It cannot safely emit the stack.
 * Record that loss.  An enabled counter must be reloaded or it would remain
 * past zero until it wraps; a disabled counter may already hold the incoming
 * thread's restored value and must not be overwritten.
 */
static void
amd_lbr_discard_interrupt(int cpu, int ri, struct pmc *pm)
{
 struct amd_cpu *pac = amd_pcpu[cpu];

 pmc_sample_loss_mark(pm, cpu);
 if (ri == 0 && amd_lbr_period_valid(pac->pc_lbr_period) &&
     (rdmsr(amd_pmcdesc[ri].pm_evsel) & AMD_PMC_ENABLE) != 0)
  wrmsr(amd_pmcdesc[ri].pm_perfctr,
      AMD_RELOAD_COUNT_TO_PERFCTR_VALUE(pac->pc_lbr_period));
}

/* Only LBR uses the paired transport and its period validation. */
static bool
amd_lbr_sampling_paired(struct pmc *pm)
{
 return ((pm->pm_flags & PMC_F_LBR) != 0);
}

static int
amd_lbr_set_period(int ri, struct pmc *pm, pmc_value_t period)
{
 if (ri != 0 || !amd_lbr_sampling_paired(pm) || !amd_lbr_period_valid(period) ||
     (pm->pm_md.pm_amd.pm_amd_lbr_target_hz != 0 &&
     period < pm->pm_md.pm_amd.pm_amd_lbr_min_period))
  return (EINVAL);
 return (0);
}

/* Switch-in/out runs with this row configured, and writes occur stopped. */
static int
amd_lbr_read_sampling(int cpu, int ri, struct pmc *pm, pmc_value_t *remaining,
    pmc_value_t *period, pmc_value_t *next)
{
 struct amd_cpu *pac = amd_pcpu[cpu];
 int error;

 if (ri != 0 || !amd_lbr_sampling_paired(pm) ||
     !amd_lbr_period_valid(pac->pc_lbr_period))
  return (EINVAL);
 error = amd_read_pmc(cpu, ri, pm, remaining);
 if (error == 0) {
  *period = pac->pc_lbr_period;
  *next = pac->pc_lbr_nextperiod;
 }
 return (error);
}

static int
amd_lbr_write_sampling(int cpu, int ri, struct pmc *pm, pmc_value_t remaining,
    pmc_value_t period, pmc_value_t next)
{
 struct amd_cpu *pac = amd_pcpu[cpu];
 int error;

 if (ri != 0 || !amd_lbr_sampling_paired(pm) ||
     !amd_lbr_period_valid(period) || remaining == 0 || remaining > period ||
     (next != 0 && !amd_lbr_period_valid(next)) ||
     (pm->pm_md.pm_amd.pm_amd_lbr_target_hz != 0 &&
     (period < pm->pm_md.pm_amd.pm_amd_lbr_min_period ||
     (next != 0 && next < pm->pm_md.pm_amd.pm_amd_lbr_min_period))))
  return (EINVAL);
 error = amd_write_pmc(cpu, ri, pm, remaining);
 if (error == 0) {
  pac->pc_lbr_period = period;
  pac->pc_lbr_nextperiod = next;
 }
 return (error);
}

/* Capacity excludes the multipart header and already reserves one PC. */
static bool
amd_lbr_sample_fits(unsigned depth, unsigned capacity, bool callchain)
{
	return (depth <= AMD_LBR_MAX &&
	    2 * depth + 1 + (callchain ? 1 : 0) <= capacity);
}

/*
 * Reserve core row zero for LBR requests. MI row ownership then prevents
 * independent sessions from changing this CPU's single LBR filter. Only
 * user-only sampling requests are accepted. Clear on every start,
 * including rescheduling, so snapshots never cross thread/address spaces.
 */
static void
amd_lbr_start(int cpu, const struct pmc *pm)
{
	struct amd_cpu *pac = amd_pcpu[cpu];
	unsigned i;

	/* Restart after a full sample ring must retain the original MSRs. */
	if (!pac->pc_lbr_running) {
		pac->pc_lbr_debugctl = rdmsr(MSR_DEBUGCTLMSR);
		pac->pc_lbr_select = rdmsr(AMD_LBR_SELECT);
		pac->pc_lbr_extn = rdmsr(AMD_DEBUG_EXTN_CTL);
	}
	pac->pc_lbr_running = false;
	__compiler_membar();
	wrmsr(AMD_DEBUG_EXTN_CTL, pac->pc_lbr_extn & ~AMD_LBR_V2_ENABLE);
	for (i = 0; i < amd_lbr_depth; i++) {
		wrmsr(AMD_LBR_FROM + 2 * i, 0);
		wrmsr(AMD_LBR_FROM + 2 * i + 1, 0);
	}
	wrmsr(AMD_LBR_SELECT, AMD_LBR_SUPPRESS_KERNEL | AMD_LBR_SUPPRESS_FAR |
	    pm->pm_md.pm_amd.pm_amd_lbr_select);
	wrmsr(MSR_DEBUGCTLMSR, pac->pc_lbr_debugctl | AMD_LBR_FREEZE_ON_PMI);
	wrmsr(AMD_PMC_GLOBAL_STATUS_CLR, AMD_PMC_LBRS_FROZEN);
	DPCPU_SET(pmc_system_switch_active, PMC_TO_MODE(pm) == PMC_MODE_SS);
	wrmsr(AMD_DEBUG_EXTN_CTL, pac->pc_lbr_extn | AMD_LBR_V2_ENABLE);
	__compiler_membar();
	pac->pc_lbr_running = true;
}

static void
amd_lbr_stop(int cpu)
{
	struct amd_cpu *pac = amd_pcpu[cpu];

	DPCPU_SET(pmc_system_switch_active, 0);
	pac->pc_lbr_running = false;
	__compiler_membar();
	wrmsr(AMD_DEBUG_EXTN_CTL, pac->pc_lbr_extn & ~AMD_LBR_V2_ENABLE);
	wrmsr(MSR_DEBUGCTLMSR, pac->pc_lbr_debugctl);
	wrmsr(AMD_LBR_SELECT, pac->pc_lbr_select);
	wrmsr(AMD_PMC_GLOBAL_STATUS_CLR, AMD_PMC_LBRS_FROZEN);
}

/*
 * Called immediately before every scheduler address-space change. Kernel
 * branches are suppressed, so clearing before the switch also covers first
 * runs and thread exits without attributing the old address space to the new
 * thread. An NMI during clearing must neither sample nor re-enable LBR.
 * Publish running only after the last MSR write: an NMI may stop capture as
 * soon as it sees running, and no subsequent write may undo that stop.
 */
static void
amd_lbr_switch_system(int cpu)
{
	struct amd_cpu *pac = amd_pcpu[cpu];
	struct pmc *pm = pac->pc_amdpmcs[0].phw_pmc;
	unsigned i;

	if (!pac->pc_lbr_running || pm == NULL ||
	    (pm->pm_flags & PMC_F_LBR) == 0 ||
	    PMC_TO_MODE(pm) != PMC_MODE_SS)
		return;
	pac->pc_lbr_running = false;
	__compiler_membar();
	wrmsr(AMD_DEBUG_EXTN_CTL, pac->pc_lbr_extn & ~AMD_LBR_V2_ENABLE);
	for (i = 0; i < amd_lbr_depth; i++) {
		wrmsr(AMD_LBR_FROM + 2 * i, 0);
		wrmsr(AMD_LBR_FROM + 2 * i + 1, 0);
	}
	wrmsr(AMD_PMC_GLOBAL_STATUS_CLR, AMD_PMC_LBRS_FROZEN);
	wrmsr(AMD_DEBUG_EXTN_CTL, pac->pc_lbr_extn | AMD_LBR_V2_ENABLE);
	__compiler_membar();
	pac->pc_lbr_running = true;
}
