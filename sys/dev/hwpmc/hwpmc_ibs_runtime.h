/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026, Netflix, Inc.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */

/* Private register-transition and sample-delivery implementation.
 * Included by the driver and the deterministic MSR mock test. The including
 * translation unit supplies the PMC context and register/queue primitives.
 */
#ifndef _DEV_HWPMC_IBS_RUNTIME_H_
#define _DEV_HWPMC_IBS_RUNTIME_H_
#include <dev/hwpmc/hwpmc_ibs_rate.h>
#define IBS_CPU_RUNNING 1
#define IBS_CPU_STOPPING 2
#define IBS_CPU_STOPPED 3

/* Allocation must agree with MI's remaining-count range and hwpmc policy. */
static int
ibs_validate_period(int ri, uint64_t config, uint64_t requested, uint64_t reload)
{
	uint64_t period, minimum, maximum;

	if (ri == IBS_PMC_FETCH) {
		period = IBS_FETCH_CTL_TO_INTERVAL(config);
		minimum = IBS_FETCH_MIN_RATE;
		maximum = IBS_FETCH_MAX_RATE;
	} else if (ri == IBS_PMC_OP) {
		period = IBS_OP_CTL_TO_INTERVAL(config);
		minimum = IBS_OP_MIN_RATE;
		maximum = (ibs_features & CPUID_IBSID_OPCNTEXT) != 0 ?
		    IBS_OP_MAX_RATE : IBS_OP_MAX_RATE_PREEXT;
	} else
		return (EINVAL);
	if (requested < minimum || requested > IBS_SAMPLE_MAX_PERIOD || (requested & 15) != 0 ||
	    period != MIN(requested, maximum) || reload != requested)
		return (EINVAL);
	return (0);
}

/* Commit only after MI has drained a stopped PMC and serialized controls. */
static int
ibs_set_period(int ri, struct pmc *pm, pmc_value_t value)
{
	uint64_t config, hardware;
	int error;

	hardware = MIN(value, ri == IBS_PMC_FETCH ? IBS_FETCH_MAX_RATE :
	    (ibs_features & CPUID_IBSID_OPCNTEXT) != 0 ?
	    IBS_OP_MAX_RATE : IBS_OP_MAX_RATE_PREEXT);
	config = pm->pm_md.pm_ibs.ibs_ctl;
	if (ri == IBS_PMC_FETCH)
		config = (config & ~IBS_FETCH_CTL_MAXCNTMASK) |
		    IBS_FETCH_INTERVAL_TO_CTL(hardware);
	else if (ri == IBS_PMC_OP)
		config = (config & ~IBS_OP_CTL_MAXCNTMASK) |
		    IBS_OP_INTERVAL_TO_CTL(hardware);
	else
		return (EINVAL);
	error = ibs_validate_period(ri, config, value, value);
	if (error != 0)
		return (error);
	pm->pm_md.pm_ibs.ibs_ctl = config;
	return (0);
}

/* The allocation-time mincount is aligned and retained with the PMC. */
static inline uint64_t
ibs_minimum(const struct pmc *pm)
{
 return (MAX((uint64_t)IBS_FETCH_MIN_RATE, pm->pm_md.pm_ibs.ibs_min_period));
}

/* MI sampling values are events remaining, not an up-counter reading. */
static uint64_t
ibs_period(const struct pmc *pm, int ri)
{
	return (ri == IBS_PMC_FETCH ?
	    IBS_FETCH_CTL_TO_INTERVAL(pm->pm_md.pm_ibs.ibs_ctl) :
	    IBS_OP_CTL_TO_INTERVAL(pm->pm_md.pm_ibs.ibs_ctl));
}

/* The shared configuration is the initial policy, not CPU-local progress. */
static uint64_t
ibs_cpu_period(int cpu, int ri, const struct pmc *pm)
{
	uint64_t period;

	period = ibs_pcpu[cpu]->pc_period[ri];
	return (period != 0 ? period : ibs_period(pm, ri));
}

static uint64_t
ibs_period_control(const struct pmc *pm, int ri, uint64_t period)
{
	uint64_t config;

	config = pm->pm_md.pm_ibs.ibs_ctl;
	if (ri == IBS_PMC_FETCH)
		return ((config & ~IBS_FETCH_CTL_MAXCNTMASK) |
		    IBS_FETCH_INTERVAL_TO_CTL(period));
	return ((config & ~IBS_OP_CTL_MAXCNTMASK) |
	    IBS_OP_INTERVAL_TO_CTL(period));
}

static uint64_t
ibs_remaining(int ri, uint64_t config)
{
	uint64_t period, count, valid;

	if (ri == IBS_PMC_FETCH) {
		period = IBS_FETCH_CTL_TO_INTERVAL(config);
		count = IBS_FETCH_CTL_TO_COUNT(config);
		valid = IBS_FETCH_CTL_VALID;
	} else {
		period = IBS_OP_CTL_TO_INTERVAL(config);
		count = (ibs_features & CPUID_IBSID_RDWROPCNT) != 0 ?
		    IBS_OP_CTL_TO_COUNT(config) : 0;
		valid = IBS_OP_CTL_VALID;
	}
	/* A completed Op interval has randomized CurCnt bits, not progress. */
	if ((config & valid) != 0 || count >= period)
		return (0);
	return (period - count);
}

static uint64_t
ibs_hardware_max(int ri)
{
	return (ri == IBS_PMC_FETCH ? IBS_FETCH_MAX_RATE :
	    (ibs_features & CPUID_IBSID_OPCNTEXT) != 0 ?
	    IBS_OP_MAX_RATE : IBS_OP_MAX_RATE_PREEXT);
}

/*
 * A nonblocking same-CPU snapshot. The sequence covers NMI completion and
 * rearm; ready excludes the normal start/stop register transitions. The
 * returned epoch changes at every start, so paused time is never reused.
 */
static inline bool
ibs_progress_snapshot(struct ibs_cpu *pac, int ri, const struct pmc *pm,
    uint64_t *events, uint64_t *epoch)
{
	uint64_t base, period, preload, config, count, valid, run_epoch;
	u_int sequence, after;

	if ((pm->pm_md.pm_ibs.ibs_flag & IBS_RATE_TRACK_INTERNAL) == 0 ||
	    pac->pc_ibspmcs[ri].phw_pmc != pm ||
	    (ri == IBS_PMC_OP && (ibs_features & CPUID_IBSID_RDWROPCNT) == 0))
		return (false);
	sequence = atomic_load_acq_int(&pac->pc_progress_seq[ri]);
	if ((sequence & 1) != 0 ||
	    atomic_load_acq_int(&pac->pc_progress_ready[ri]) == 0 ||
	    atomic_load_int(&pac->pc_status[ri]) != IBS_CPU_RUNNING)
		return (false);
	base = pac->pc_progress_base[ri];
	preload = pac->pc_progress_preload[ri];
	period = pac->pc_period[ri];
	run_epoch = pac->pc_progress_epoch[ri];
	/* Order the register read with both sequence checks on x86. */
	lfence();
	config = rdmsr(ri == IBS_PMC_FETCH ? IBS_FETCH_CTL : IBS_OP_CTL);
	lfence();
	after = atomic_load_acq_int(&pac->pc_progress_seq[ri]);
	if (after != sequence || pac->pc_ibspmcs[ri].phw_pmc != pm ||
	    atomic_load_acq_int(&pac->pc_progress_ready[ri]) == 0 ||
	    atomic_load_int(&pac->pc_status[ri]) != IBS_CPU_RUNNING ||
	    period == 0 || preload > period)
		return (false);
	valid = ri == IBS_PMC_FETCH ? IBS_FETCH_CTL_VALID : IBS_OP_CTL_VALID;
	/* Fetch count is undefined at VALID on documented AMD families. */
	if (ri == IBS_PMC_FETCH && (config & valid) != 0)
		return (false);
	count = ri == IBS_PMC_FETCH ? IBS_FETCH_CTL_TO_COUNT(config) :
	    (config & valid) != 0 ? period : IBS_OP_CTL_TO_COUNT(config);
	if (count < preload)
		return (false);
	*events = base + count - preload;
	*epoch = run_epoch;
	return (true);
}

/* Mark a completed hardware interval before its NMI changes reload state. */
static inline void
ibs_progress_begin(struct ibs_cpu *pac, int ri, const struct pmc *pm)
{
	uint64_t count, preload;

	if ((pm->pm_md.pm_ibs.ibs_flag & IBS_RATE_TRACK_INTERNAL) == 0)
		return;
	atomic_add_int(&pac->pc_progress_seq[ri], 1);
	/*
	 * A completed Fetch count is undefined on documented AMD CPUs.  Start
	 * a new observation epoch instead of joining windows across completion.
	 * Running Fetch counts expose bits 19:4, with randomized low bits hidden.
	 */
	if (ri == IBS_PMC_FETCH) {
		pac->pc_progress_base[ri] = 0;
		pac->pc_progress_epoch[ri]++;
		return;
	}
	preload = pac->pc_progress_preload[ri];
	count = pac->pc_period[ri];
	if (count < preload) {
		/* No reliable delta: invalidate the window until the next start. */
		atomic_store_rel_int(&pac->pc_progress_ready[ri], 0);
		return;
	}
	pac->pc_progress_base[ri] += count - preload;
}

static inline void
ibs_progress_end(struct ibs_cpu *pac, int ri, const struct pmc *pm)
{

	if ((pm->pm_md.pm_ibs.ibs_flag & IBS_RATE_TRACK_INTERNAL) != 0)
		atomic_add_int(&pac->pc_progress_seq[ri], 1);
}

/* Plan only a hardware chunk; the full software remainder stays unchanged. */
static void
ibs_plan_chunk(struct ibs_cpu *pac, int ri)
{
	uint64_t left, hardware, maximum;
	int64_t scratch;
	int result __diagused;

	left = pac->pc_soft_remaining[ri];
	maximum = ibs_hardware_max(ri);
	KASSERT(left > 0 && left <= pac->pc_soft_period[ri],
	    ("invalid IBS software remainder"));
	if (left <= maximum) {
		/* A resumed partial final chunk uses a current-count preload. */
		hardware = MAX(IBS_FETCH_MIN_RATE, (left + 15) & ~(uint64_t)15);
	} else {
		scratch = (int64_t)left;
		result = ibs_period_plan(&scratch, pac->pc_soft_period[ri],
		    IBS_FETCH_MIN_RATE, maximum, &hardware);
		KASSERT(result == 0, ("unexpected software overflow while planning"));
	}
	pac->pc_period[ri] = hardware;
	pac->pc_remaining[ri] = MIN(left, hardware);
}

/* A stop consumes only progress since the last preload, never its prefix. */
static void
ibs_save_remaining(struct ibs_cpu *pac, int ri, uint64_t remaining)
{
	if (pac->pc_soft_period[ri] != 0) {
		remaining = MIN(remaining, pac->pc_remaining[ri]);
		pac->pc_soft_remaining[ri] -= pac->pc_remaining[ri] - remaining;
	}
	pac->pc_remaining[ri] = remaining;
}

/* Account one completed hardware interval; false means no software sample. */
static bool
ibs_advance_interval(struct ibs_cpu *pac, int ri)
{
	bool complete;

	if (pac->pc_soft_period[ri] == 0)
		return (true);
	KASSERT(pac->pc_soft_remaining[ri] >= pac->pc_remaining[ri],
	    ("IBS hardware interval exceeds software remainder"));
	pac->pc_soft_remaining[ri] -= pac->pc_remaining[ri];
	complete = pac->pc_soft_remaining[ri] == 0;
	if (complete) {
		if (pac->pc_next_period[ri] != 0) {
			pac->pc_soft_period[ri] = pac->pc_next_period[ri];
			pac->pc_next_period[ri] = 0;
		}
		pac->pc_soft_remaining[ri] = pac->pc_soft_period[ri];
	}
	ibs_plan_chunk(pac, ri);
	return (complete);
}

static int
ibs_read_pmc(int cpu, int ri, struct pmc *pm, pmc_value_t *value)
{
	struct ibs_cpu *pac;

	KASSERT(cpu >= 0 && cpu < pmc_cpu_max(),
	    ("[ibs] invalid read CPU %d", cpu));
	KASSERT(ri >= 0 && ri < IBS_NPMCS,
	    ("[ibs] invalid read row %d", ri));
	pac = ibs_pcpu[cpu];
	(void)pm;
	if (atomic_load_int(&pac->pc_status[ri]) == IBS_CPU_RUNNING)
		*value = ibs_remaining(ri, rdmsr(ri == IBS_PMC_FETCH ?
		    IBS_FETCH_CTL : IBS_OP_CTL));
	else
		*value = atomic_load_int(&pac->pc_stop_valid[ri]) != 0 ? 0 :
		    pac->pc_remaining[ri];
	if (pac->pc_soft_period[ri] != 0)
		*value = pac->pc_soft_remaining[ri] -
		    (pac->pc_remaining[ri] - MIN(*value, pac->pc_remaining[ri]));
	return (0);
}

static int
ibs_read_sampling(int cpu, int ri, struct pmc *pm, pmc_value_t *value,
    pmc_value_t *period)
{
	int error;

	error = ibs_read_pmc(cpu, ri, pm, value);
	if (error == 0)
		*period = ibs_pcpu[cpu]->pc_soft_period[ri] != 0 ?
		    ibs_pcpu[cpu]->pc_soft_period[ri] : ibs_cpu_period(cpu, ri, pm);
	return (error);
}

/* Restore a stopped unit without modifying the shared initial policy. */
static int
ibs_write_sampling(int cpu, int ri, struct pmc *pm, pmc_value_t value,
    pmc_value_t period)
{

	KASSERT(cpu >= 0 && cpu < pmc_cpu_max(),
	    ("[ibs] invalid write CPU %d", cpu));
	KASSERT(ri >= 0 && ri < IBS_NPMCS,
	    ("[ibs] invalid write row %d", ri));
	if (period > ibs_hardware_max(ri)) {
		if (period > IBS_SAMPLE_MAX_PERIOD || (period & 15) != 0 || value > period)
			return (EINVAL);
		/* Old Op hardware cannot preload an arbitrary partial last chunk. */
		if (ri == IBS_PMC_OP && (ibs_features & CPUID_IBSID_RDWROPCNT) == 0 &&
		    value != 0 && (value < IBS_OP_MIN_RATE || (value & 15) != 0))
			return (EINVAL);
		ibs_pcpu[cpu]->pc_soft_period[ri] = period;
		ibs_pcpu[cpu]->pc_soft_remaining[ri] = value != 0 ? value : period;
		ibs_plan_chunk(ibs_pcpu[cpu], ri);
	} else {
		if (ibs_validate_period(ri, ibs_period_control(pm, ri, period),
		    period, period) != 0 || value > period)
			return (EINVAL);
		ibs_pcpu[cpu]->pc_soft_period[ri] = 0;
		ibs_pcpu[cpu]->pc_soft_remaining[ri] = 0;
		ibs_pcpu[cpu]->pc_period[ri] = period;
		ibs_pcpu[cpu]->pc_remaining[ri] = value;
	}
	ibs_pcpu[cpu]->pc_next_period[ri] = 0;
	/* Start owns the register writes; never touch an old occupant here. */
	atomic_store_int(&ibs_pcpu[cpu]->pc_stop_valid[ri], 0);
	return (0);
}

static int
ibs_write_pmc(int cpu, int ri, struct pmc *pm, pmc_value_t value)
{
	return (ibs_write_sampling(cpu, ri, pm, value,
	    pm->pm_sc.pm_reloadcount > ibs_hardware_max(ri) ?
	    pm->pm_sc.pm_reloadcount : ibs_period(pm, ri)));
}

/* Restore the complete interval state without exposing partial updates. */
static int
ibs_read_sampling_state(int cpu, int ri, struct pmc *pm, pmc_value_t *value,
    pmc_value_t *period, pmc_value_t *next)
{
	int error;

	error = ibs_read_sampling(cpu, ri, pm, value, period);
	if (error == 0)
		*next = ibs_pcpu[cpu]->pc_next_period[ri];
	return (error);
}

static int
ibs_write_sampling_state(int cpu, int ri, struct pmc *pm, pmc_value_t value,
    pmc_value_t period, pmc_value_t next)
{
	struct ibs_cpu *pac;
	int error;

	if (next != 0 && (next < IBS_FETCH_MIN_RATE ||
	    next > IBS_SAMPLE_MAX_PERIOD || (next & 15) != 0))
		return (EINVAL);
	/* Old Op hardware cannot resume an arbitrary partial software chunk. */
	if (next != 0 && ri == IBS_PMC_OP &&
	    (ibs_features & CPUID_IBSID_RDWROPCNT) == 0 && value != 0 &&
	    (value < IBS_OP_MIN_RATE || (value & 15) != 0))
		return (EINVAL);
	error = ibs_write_sampling(cpu, ri, pm, value, period);
	if (error == 0 && next != 0) {
		pac = ibs_pcpu[cpu];
		if (pac->pc_soft_period[ri] == 0) {
			pac->pc_soft_period[ri] = period;
			pac->pc_soft_remaining[ri] = value != 0 ? value : period;
			ibs_plan_chunk(pac, ri);
		}
		pac->pc_next_period[ri] = next;
	}
	return (error);
}

/* Configure the current owner and cancel any previous deferred restart. */
static int
ibs_config_pmc(int cpu, int ri, struct pmc *pm)
{
	struct pmc_hw *phw;

	PMCDBG3(MDP, CFG, 1, "cpu=%d ri=%d pm=%p", cpu, ri, pm);

	KASSERT(cpu >= 0 && cpu < pmc_cpu_max(),
	    ("[ibs,%d] illegal CPU value %d", __LINE__, cpu));
	KASSERT(ri >= 0 && ri < IBS_NPMCS,
	    ("[ibs,%d] illegal row-index %d", __LINE__, ri));

	phw = &ibs_pcpu[cpu]->pc_ibspmcs[ri];

	KASSERT(pm == NULL || phw->phw_pmc == NULL,
	    ("[ibs,%d] pm=%p phw->pm=%p hwpmc not unconfigured",
		__LINE__, pm, phw->phw_pmc));

	atomic_store_int(&ibs_pcpu[cpu]->pc_throttled[ri], 0);
	ibs_pcpu[cpu]->pc_soft_period[ri] = 0;
	ibs_pcpu[cpu]->pc_soft_remaining[ri] = 0;
	ibs_pcpu[cpu]->pc_next_period[ri] = 0;
	if ((pm != NULL && (pm->pm_md.pm_ibs.ibs_flag & IBS_RATE_TRACK_INTERNAL) != 0) ||
	    (phw->phw_pmc != NULL &&
	    (phw->phw_pmc->pm_md.pm_ibs.ibs_flag & IBS_RATE_TRACK_INTERNAL) != 0)) {
		atomic_store_int(&ibs_pcpu[cpu]->pc_progress_ready[ri], 0);
		atomic_store_int(&ibs_pcpu[cpu]->pc_progress_seq[ri], 0);
		ibs_pcpu[cpu]->pc_progress_base[ri] = 0;
		ibs_pcpu[cpu]->pc_progress_preload[ri] = 0;
		ibs_rate_active_reset(&ibs_pcpu[cpu]->pc_rate_clock[ri],
		    &ibs_pcpu[cpu]->pc_rate_interrupt[ri]);
		ibs_pcpu[cpu]->pc_rate_sparse[ri] = (struct ibs_rate_sparse){0};
		ibs_pcpu[cpu]->pc_rate_slice[ri].valid = false;
		ibs_pcpu[cpu]->pc_rate_observer[ri].valid = false;
		ibs_pcpu[cpu]->pc_rate_tick_candidate[ri] = 0;
		ibs_pcpu[cpu]->pc_rate_tick_rebase[ri] = false;
	}
	/* Epoch survives owner changes, so a resumed CPU cannot reuse a window. */
	ibs_pcpu[cpu]->pc_period[ri] = pm != NULL ? ibs_period(pm, ri) : 0;
	ibs_pcpu[cpu]->pc_remaining[ri] = ibs_pcpu[cpu]->pc_period[ri];
	atomic_store_int(&ibs_pcpu[cpu]->pc_stop_valid[ri], 0);
	atomic_store_ptr(&ibs_pcpu[cpu]->pc_stop_owner[ri], 0);
	atomic_interrupt_fence(); /* NMI must see this before the owner can change. */
	phw->phw_pmc = pm;

	return (0);
}

/* Switch paths call these after configuration or stop, while the row is held. */
static void
ibs_save_thread_extra(int cpu, int ri, struct pmc *pm, void *storage)
{
 struct ibs_rate_thread_state *state = storage;
 struct ibs_cpu *pac = ibs_pcpu[cpu];

 if ((pm->pm_md.pm_ibs.ibs_flag & IBS_RATE_TRACK_INTERNAL) == 0)
  return;
 KASSERT(!pac->pc_rate_clock[ri].running, ("IBS rate clock still running"));
 struct ibs_rate_sparse_slice *slice = &pac->pc_rate_slice[ri];
 struct ibs_rate_active_clock *clock = &pac->pc_rate_clock[ri];
 uint64_t remaining = pac->pc_soft_period[ri] != 0 ?
     pac->pc_soft_remaining[ri] : pac->pc_remaining[ri];
 uint64_t period = pac->pc_soft_period[ri] != 0 ?
     pac->pc_soft_period[ri] : ibs_cpu_period(cpu, ri, pm);
 unsigned stop_sequence = atomic_load_acq_int(&pac->pc_stop_seq[ri]);
 if (slice->valid && clock->configured && clock->cpu == (unsigned)cpu &&
     clock->clock_hz == slice->clock_hz && clock->clock_epoch == slice->clock_epoch &&
     clock->elapsed > slice->elapsed && slice->cpu == (unsigned)cpu &&
     slice->period == period && remaining <= slice->remaining &&
     atomic_load_acq_int(&pac->pc_progress_seq[ri]) == slice->sequence &&
     atomic_load_int(&pac->pc_stop_valid[ri]) == 0) {
  ibs_rate_sparse_add(&pac->pc_rate_sparse[ri], cpu, slice->clock_hz,
      slice->clock_epoch, period, clock->elapsed - slice->elapsed,
      slice->remaining - remaining, pm->pm_md.pm_ibs.ibs_target_hz,
      ibs_minimum(pm));
 } else
  pac->pc_rate_sparse[ri] = (struct ibs_rate_sparse){0};
 /* An NMI may have retired a stopped sample during the calculation. */
 if (atomic_load_int(&pac->pc_stop_valid[ri]) != 0 ||
     atomic_load_acq_int(&pac->pc_stop_seq[ri]) != stop_sequence)
  pac->pc_rate_sparse[ri] = (struct ibs_rate_sparse){0};
 slice->valid = false;
 state->clock = *clock;
 state->interrupt = pac->pc_rate_interrupt[ri];
 state->sparse = pac->pc_rate_sparse[ri];
}

static void
ibs_restore_thread_extra(int cpu, int ri, struct pmc *pm, const void *storage)
{
 const struct ibs_rate_thread_state *state = storage;
 struct ibs_cpu *pac = ibs_pcpu[cpu];

 if ((pm->pm_md.pm_ibs.ibs_flag & IBS_RATE_TRACK_INTERNAL) == 0)
  return;
 KASSERT(!state->clock.running, ("saved IBS rate clock still running"));
 pac->pc_rate_clock[ri] = state->clock;
 pac->pc_rate_interrupt[ri] = state->interrupt;
 pac->pc_rate_sparse[ri] = state->sparse;
}

/* Called only after the PMC's running and queued references are gone. */
static uint64_t
ibs_rate_total(const struct pmc *pm)
{
	uint64_t total, value;

	total = 0;
	for (int cpu = 0; cpu < pmc_cpu_max(); cpu++) {
		value = pm->pm_pcpu_state[cpu].pps_rate_throttles;
		if (UINT64_MAX - total < value)
			return (UINT64_MAX);
		total += value;
	}
	return (total);
}

/* CPU-local accounting survives owner replacement within the same tick. */
static bool
ibs_rate_limited(struct ibs_cpu *pac, int ri)
{
	u_int now;

	now = (u_int)ticks;
	if (pac->pc_rate_tick[ri] != now) {
		pac->pc_rate_tick[ri] = now;
		pac->pc_rate_count[ri] = 0;
	}
	return (pac->pc_rate_count[ri] >= MAX(1, ibs_max_samples_per_tick));
}

static void
ibs_defer_restart(struct ibs_cpu *pac, int ri, struct pmc *pm)
{
	if (atomic_cmpset_int(&pac->pc_throttled[ri], 0, 1)) {
		atomic_add_long(&ibs_throttles, 1);
		if (pm->pm_pcpu_state[curcpu].pps_rate_throttles != UINT64_MAX)
			pm->pm_pcpu_state[curcpu].pps_rate_throttles++;
	}
	/* Also request processing when all samples were software-filtered. */
	DPCPU_SET(pmc_sampled, 1);
}

/* Disable an older unit without the unconditional stop-time drain. */
static void
ibs_disable_legacy(int ri, uint64_t config)
{
	u_int msr;
	uint64_t enable, valid, count;

	msr = ri == IBS_PMC_FETCH ? IBS_FETCH_CTL : IBS_OP_CTL;
	enable = ri == IBS_PMC_FETCH ? IBS_FETCH_CTL_ENABLE : IBS_OP_CTL_ENABLE;
	valid = ri == IBS_PMC_FETCH ? IBS_FETCH_CTL_VALID : IBS_OP_CTL_VALID;
	count = ri == IBS_PMC_FETCH ? IBS_FETCH_CTL_MAXCNTMASK :
	    IBS_OP_CTL_MAXCNTMASK | IBS_OP_CTL_CURCNTMASK;
	config &= ~(count | valid);
	/* Family 10h erratum 420: clear count before clearing ENABLE. */
	if (ibs_legacy_count_clear)
		wrmsr(msr, config);
	wrmsr(msr, config & ~enable);
}

/* Tick observations need a readable running counter. */
static inline bool
ibs_rate_tick_eligible(const struct pmc *pm, int ri)
{

	return ((pm->pm_md.pm_ibs.ibs_flag & IBS_RATE_TRACK_INTERNAL) != 0 &&
	    pm->pm_md.pm_ibs.ibs_target_hz != 0 &&
	    (ri != IBS_PMC_OP || (ibs_features & CPUID_IBSID_RDWROPCNT) != 0));
}

/* Caller runs on the PMC's CPU; a failed snapshot invalidates the window. */
static bool
ibs_rate_clock_snapshot(uint64_t *frequency, uint64_t *epoch, uint64_t *now)
{
 uint64_t second_frequency, second_epoch;

 if (!tsc_is_invariant || !tsc_frequency_snapshot(frequency, epoch))
  return (false);
 *now = rdtsc_ordered();
 return (tsc_frequency_snapshot(&second_frequency, &second_epoch) &&
     *frequency == second_frequency && *epoch == second_epoch);
}

static void
ibs_rate_clock_begin(struct ibs_cpu *pac, int ri, struct pmc *pm, unsigned cpu)
{
 uint64_t frequency = 0, epoch = 0, now;

 if ((pm->pm_md.pm_ibs.ibs_flag & IBS_RATE_TRACK_INTERNAL) == 0 ||
     pm->pm_md.pm_ibs.ibs_target_hz == 0)
  return;
 if (!ibs_rate_clock_snapshot(&frequency, &epoch, &now)) {
  ibs_rate_active_reset(&pac->pc_rate_clock[ri], &pac->pc_rate_interrupt[ri]);
  pac->pc_rate_sparse[ri] = (struct ibs_rate_sparse){0};
 } else {
  struct ibs_rate_active_clock *clock = &pac->pc_rate_clock[ri];
  if (clock->running || (!clock->configured && pac->pc_rate_sparse[ri].valid) ||
      (clock->configured &&
      (clock->cpu != cpu || clock->clock_hz != frequency ||
      clock->clock_epoch != epoch || now < clock->last_wall)))
   pac->pc_rate_sparse[ri] = (struct ibs_rate_sparse){0};
  (void)ibs_rate_active_begin(clock, &pac->pc_rate_interrupt[ri],
      cpu, now, frequency, epoch);
 }
 /* A completion or ambiguous stop invalidates this start snapshot. */
 pac->pc_rate_slice[ri] = (struct ibs_rate_sparse_slice){
     .elapsed = pac->pc_rate_clock[ri].elapsed,
     .remaining = pac->pc_soft_period[ri] != 0 ? pac->pc_soft_remaining[ri] :
         pac->pc_remaining[ri],
     .period = pac->pc_soft_period[ri] != 0 ? pac->pc_soft_period[ri] :
         ibs_cpu_period(cpu, ri, pm),
     .clock_hz = frequency, .clock_epoch = epoch, .cpu = cpu,
     .sequence = atomic_load_acq_int(&pac->pc_progress_seq[ri]),
     .valid = pac->pc_rate_clock[ri].running && ibs_rate_tick_eligible(pm, ri)
 };
}

static void
ibs_rate_clock_end(struct ibs_cpu *pac, int ri, struct pmc *pm, unsigned cpu)
{
 uint64_t frequency, epoch, now;

 if ((pm->pm_md.pm_ibs.ibs_flag & IBS_RATE_TRACK_INTERNAL) == 0 ||
     pm->pm_md.pm_ibs.ibs_target_hz == 0)
  return;
 if (!ibs_rate_clock_snapshot(&frequency, &epoch, &now))
  ibs_rate_active_reset(&pac->pc_rate_clock[ri], &pac->pc_rate_interrupt[ri]);
 else
  (void)ibs_rate_active_end(&pac->pc_rate_clock[ri], &pac->pc_rate_interrupt[ri],
      cpu, now, frequency, epoch);
}

/*
 * A saved sparse estimate belongs to one thread and period. Rebase only a
 * stopped row, before touching the MSRs, and retain any pending next period.
 * A delayed stopped completion makes the interval ambiguous and is reported
 * by the existing stop-gap path; never guess the accrued count in that case.
 */
static void
ibs_rate_sparse_rebase(int cpu, int ri, struct pmc *pm)
{
 struct ibs_cpu *pac = ibs_pcpu[cpu];
 struct ibs_rate_sparse *sparse = &pac->pc_rate_sparse[ri];
 struct ibs_rate_active_clock *clock = &pac->pc_rate_clock[ri];
 uint64_t frequency, epoch, now, oldperiod, remaining, accrued, padding;
 uint64_t adjusted, next, candidate;
 unsigned stop_sequence;
 int error;

 if (!ibs_rate_tick_eligible(pm, ri) || !sparse->valid || sparse->candidate == 0)
  return;
 oldperiod = pac->pc_soft_period[ri] != 0 ? pac->pc_soft_period[ri] :
     ibs_cpu_period(cpu, ri, pm);
 remaining = pac->pc_soft_period[ri] != 0 ? pac->pc_soft_remaining[ri] :
     pac->pc_remaining[ri];
 candidate = sparse->candidate;
 if (pac->pc_ibspmcs[ri].phw_pmc != pm || pm->pm_state != PMC_STATE_RUNNING ||
     atomic_load_int(&pac->pc_status[ri]) != IBS_CPU_STOPPED ||
     atomic_load_int(&pac->pc_stop_valid[ri]) != 0 || !clock->configured ||
     clock->running || clock->cpu != (unsigned)cpu || sparse->cpu != (unsigned)cpu ||
     !ibs_rate_clock_snapshot(&frequency, &epoch, &now) ||
     frequency != sparse->clock_hz || epoch != sparse->clock_epoch ||
     clock->clock_hz != frequency || clock->clock_epoch != epoch || now < clock->last_wall ||
     sparse->period != oldperiod || remaining > oldperiod ||
     candidate < ibs_minimum(pm) || candidate > IBS_SAMPLE_MAX_PERIOD ||
     (candidate & 15) != 0) {
  *sparse = (struct ibs_rate_sparse){0};
  return;
 }
 if (!ibs_rate_needs_rebase(remaining, candidate))
  return;
 stop_sequence = atomic_load_acq_int(&pac->pc_stop_seq[ri]);
 accrued = oldperiod - remaining;
 padding = (16 - (accrued & 15)) & 15;
 adjusted = accrued + candidate + padding;
 next = pac->pc_next_period[ri] != 0 ? pac->pc_next_period[ri] : candidate;
 error = ibs_write_sampling_state(cpu, ri, pm, candidate + padding, adjusted, next);
 if (error != 0) {
  *sparse = (struct ibs_rate_sparse){0};
  return;
 }
 if (atomic_load_int(&pac->pc_stop_valid[ri]) != 0 ||
     atomic_load_acq_int(&pac->pc_stop_seq[ri]) != stop_sequence) {
  /* The sample's precise count is unavailable after the stop race. */
  pmc_sample_stop_gap_mark(pm, cpu);
  pac->pc_remaining[ri] = 0;
  if (pac->pc_soft_period[ri] != 0) {
   pac->pc_soft_remaining[ri] = pac->pc_soft_period[ri];
   ibs_plan_chunk(pac, ri);
  }
 }
 *sparse = (struct ibs_rate_sparse){0};
}

/*
 * A stopped IbsDis unit keeps VALID until its delayed NMI is received. Only
 * restart needs to wait, and only while that bit remains set. If the bounded
 * wait expires, retain one late-NMI credit before clearing the old sample.
 * No wait is necessary on the usual no-pending-sample path.
 */
static int
ibs_start_pmc(int cpu __diagused, int ri, struct pmc *pm)
{
	struct ibs_cpu *pac;
	uint64_t config, config2, enable, valid, disable, period, remaining, count;
	u_int msr, msr2, i;
	bool ctl2, dis;

	KASSERT(cpu >= 0 && cpu < pmc_cpu_max(),
	    ("[ibs,%d] illegal CPU value %d", __LINE__, cpu));
	KASSERT(ri >= 0 && ri < IBS_NPMCS,
	    ("[ibs,%d] illegal row-index %d", __LINE__, ri));
	PMCDBG2(MDP, STA, 1, "ibs-start cpu=%d ri=%d", cpu, ri);
	pac = ibs_pcpu[cpu];
	if ((pm->pm_md.pm_ibs.ibs_flag & IBS_RATE_TRACK_INTERNAL) != 0)
		atomic_store_rel_int(&pac->pc_progress_ready[ri], 0);
	if (ibs_rate_limited(pac, ri)) {
		ibs_defer_restart(pac, ri, pm);
		return (0);
	}
	atomic_store_int(&pac->pc_throttled[ri], 0);
	ibs_rate_sparse_rebase(cpu, ri, pm);
	msr = ri == IBS_PMC_FETCH ? IBS_FETCH_CTL : IBS_OP_CTL;
	msr2 = ri == IBS_PMC_FETCH ? IBS_FETCH_CTL2 : IBS_OP_CTL2;
	enable = ri == IBS_PMC_FETCH ? IBS_FETCH_CTL_ENABLE : IBS_OP_CTL_ENABLE;
	valid = ri == IBS_PMC_FETCH ? IBS_FETCH_CTL_VALID : IBS_OP_CTL_VALID;
	disable = ri == IBS_PMC_FETCH ? IBS_FETCH_CTL2_DISABLE : IBS_OP_CTL2_DISABLE;
	ctl2 = ri == IBS_PMC_FETCH ? ibs_fetch_ctl2_supported : ibs_op_ctl2_supported;
	dis = (ibs_features & CPUID_IBSID_IBSDIS) != 0;
	period = ibs_cpu_period(cpu, ri, pm);
	config = ibs_period_control(pm, ri, period) | enable;
	remaining = pac->pc_remaining[ri];
	if (remaining == 0 || remaining > period)
		remaining = period;
	count = period - remaining;
	if (ri == IBS_PMC_FETCH)
		config |= IBS_FETCH_COUNT_TO_CTL(count);
	else if ((ibs_features & CPUID_IBSID_RDWROPCNT) != 0)
		config |= IBS_OP_COUNT_TO_CTL(count);
	if ((pm->pm_md.pm_ibs.ibs_flag & IBS_RATE_TRACK_INTERNAL) != 0) {
		pac->pc_progress_preload[ri] = ri == IBS_PMC_FETCH ?
		    IBS_FETCH_CTL_TO_COUNT(config) : IBS_OP_CTL_TO_COUNT(config);
		pac->pc_progress_epoch[ri]++;
		pac->pc_rate_active_epoch[ri]++;
	}
	/* Unreadable old Op counters cannot preserve partial progress. */
	pac->pc_remaining[ri] = remaining;
	atomic_store_int(&pac->pc_stop_valid[ri], 0);
	config2 = pm->pm_md.pm_ibs.ibs_ctl2 & ~disable;

	atomic_store_int(&pac->pc_status[ri], IBS_CPU_STOPPED);
	if (dis) {
		/* Keep DIS asserted until the new control and state are ready. */
		wrmsr(msr2, config2 | disable);
		for (i = 0; i < IBS_RESTART_WAIT_US; i++) {
			if ((rdmsr(msr) & valid) == 0)
				break;
			DELAY(1);
		}
		if ((rdmsr(msr) & valid) != 0) {
			atomic_store_int(&pac->pc_stop_pending[ri], 1);
			/* An NMI may have cleared VALID before the credit store. */
			if ((rdmsr(msr) & valid) == 0)
				atomic_store_int(&pac->pc_stop_pending[ri], 0);
		}
		wrmsr(msr, config);
		ibs_rate_clock_begin(pac, ri, pm, cpu);
		atomic_store_int(&pac->pc_status[ri], IBS_CPU_RUNNING);
		wrmsr(msr2, config2);
	} else {
		/* Clear stale VALID before publishing RUNNING. */
		wrmsr(msr, 0);
		if (ctl2)
			wrmsr(msr2, config2);
		ibs_rate_clock_begin(pac, ri, pm, cpu);
		atomic_store_int(&pac->pc_status[ri], IBS_CPU_RUNNING);
		wrmsr(msr, config);
	}
	/* The final enabling write can itself be followed by an NMI stop. */
	if ((pm->pm_md.pm_ibs.ibs_flag & IBS_RATE_TRACK_INTERNAL) != 0 &&
	    atomic_load_int(&pac->pc_status[ri]) == IBS_CPU_RUNNING) {
		atomic_store_rel_int(&pac->pc_progress_ready[ri], 1);
		if (ibs_rate_tick_eligible(pm, ri))
			DPCPU_SET(pmc_sampled, 1);
	}
	return (0);
}

static int
ibs_stop_pmc_impl(int cpu __diagused, int ri, struct pmc *pm, bool in_intr)
{
	struct ibs_cpu *pac;
	uint64_t config, enable, valid, disable;
	u_int msr, msr2;

	KASSERT(cpu >= 0 && cpu < pmc_cpu_max(),
	    ("[ibs,%d] illegal CPU value %d", __LINE__, cpu));
	KASSERT(ri >= 0 && ri < IBS_NPMCS,
	    ("[ibs,%d] illegal row-index %d", __LINE__, ri));
	PMCDBG1(MDP, STO, 1, "ibs-stop ri=%d", ri);
	pac = ibs_pcpu[cpu];
	if ((pm->pm_md.pm_ibs.ibs_flag & IBS_RATE_TRACK_INTERNAL) != 0)
		atomic_store_rel_int(&pac->pc_progress_ready[ri], 0);
	if (atomic_load_int(&pac->pc_status[ri]) == IBS_CPU_RUNNING)
		atomic_store_int(&pac->pc_stop_valid[ri], 0);
	/* Repeated stops must not create more credits or re-disable a unit. */
	if (!atomic_cmpset_int(&pac->pc_status[ri], IBS_CPU_RUNNING,
	    IBS_CPU_STOPPING))
		return (0);
	ibs_rate_clock_end(pac, ri, pm, cpu);
	msr = ri == IBS_PMC_FETCH ? IBS_FETCH_CTL : IBS_OP_CTL;
	msr2 = ri == IBS_PMC_FETCH ? IBS_FETCH_CTL2 : IBS_OP_CTL2;
	enable = ri == IBS_PMC_FETCH ? IBS_FETCH_CTL_ENABLE : IBS_OP_CTL_ENABLE;
	valid = ri == IBS_PMC_FETCH ? IBS_FETCH_CTL_VALID : IBS_OP_CTL_VALID;
	disable = ri == IBS_PMC_FETCH ? IBS_FETCH_CTL2_DISABLE : IBS_OP_CTL2_DISABLE;
	if ((ibs_features & CPUID_IBSID_IBSDIS) != 0) {
		wrmsr(msr2, pm->pm_md.pm_ibs.ibs_ctl2 | disable);
		config = rdmsr(msr);
		if (!in_intr && (config & valid) != 0) {
			if ((pm->pm_md.pm_ibs.ibs_flag & IBS_RATE_TRACK_INTERNAL) != 0)
				pac->pc_rate_slice[ri].valid = false;
			pmc_sample_stop_gap_mark(pm, cpu);
		}
		if (!in_intr)
			ibs_save_remaining(pac, ri, ibs_remaining(ri, config));
		else if (pac->pc_soft_period[ri] == 0)
			pac->pc_remaining[ri] = ibs_cpu_period(cpu, ri, pm);
		/* This NMI already owns the sample; do not delay its restart. */
		if (in_intr)
			wrmsr(msr, config & ~(enable | valid));
	} else {
		/* Publish before disabling: clearing ENABLE can generate an NMI. */
		atomic_store_int(&pac->pc_stop_pending[ri], 1);
		config = rdmsr(msr);
		if (!in_intr && (config & valid) != 0) {
			if ((pm->pm_md.pm_ibs.ibs_flag & IBS_RATE_TRACK_INTERNAL) != 0)
				pac->pc_rate_slice[ri].valid = false;
			pmc_sample_stop_gap_mark(pm, cpu);
		}
		if (!in_intr)
			ibs_save_remaining(pac, ri, ibs_remaining(ri, config));
		else if (pac->pc_soft_period[ri] == 0)
			pac->pc_remaining[ri] = ibs_cpu_period(cpu, ri, pm);
		ibs_disable_legacy(ri, config);
	}
	atomic_store_ptr(&pac->pc_stop_owner[ri], (uintptr_t)pm);
	atomic_interrupt_fence(); /* Publish the token before STOPPED. */
	atomic_store_int(&pac->pc_status[ri], IBS_CPU_STOPPED);
	return (0);
}

static int
ibs_stop_pmc(int cpu, int ri, struct pmc *pm)
{

	int error;

	error = ibs_stop_pmc_impl(cpu, ri, pm, false);
	/* Explicit stop/switch-out cancels the deferred restart obligation. */
	atomic_store_int(&ibs_pcpu[cpu]->pc_throttled[ri], 0);
	return (error);
}

/* One nonblocking tick writer; an NMI may interrupt any field store. */
static void
ibs_rate_proposal_publish(struct ibs_cpu *pac, int ri, uint64_t period,
    uint64_t source_period, u_int progress_sequence, uint64_t active_epoch,
    uint64_t clock_epoch, uint64_t clock_hz, uint64_t stamp)
{
	struct ibs_rate_proposal *proposal;

	proposal = &pac->pc_rate_proposal[ri];
	atomic_add_int(&proposal->sequence, 1);
	proposal->period = period;
	proposal->source_period = source_period;
	proposal->progress_sequence = progress_sequence;
	proposal->active_epoch = active_epoch;
	proposal->clock_epoch = clock_epoch;
	proposal->clock_hz = clock_hz;
	proposal->stamp = stamp;
	atomic_add_int(&proposal->sequence, 1);
}

/* An NMI never waits for the tick writer that it may have interrupted. */
static bool
ibs_rate_proposal_read(struct ibs_cpu *pac, int ri, struct pmc *pm,
    uint64_t clock_hz, uint64_t clock_epoch, uint64_t now, uint64_t *period)
{
	struct ibs_rate_proposal *proposal;
	uint64_t value, source_period, current_period, active, epoch, hz_value, stamp;
	u_int first, after, progress;

	proposal = &pac->pc_rate_proposal[ri];
	first = atomic_load_acq_int(&proposal->sequence);
	if ((first & 1) != 0)
		return (false);
	value = proposal->period;
	source_period = proposal->source_period;
	progress = proposal->progress_sequence;
	active = proposal->active_epoch;
	epoch = proposal->clock_epoch;
	hz_value = proposal->clock_hz;
	stamp = proposal->stamp;
	after = atomic_load_acq_int(&proposal->sequence);
	current_period = pac->pc_soft_period[ri] != 0 ? pac->pc_soft_period[ri] :
	    ibs_cpu_period(curcpu, ri, pm);
	if (first != after || (progress & 1) != 0 ||
	    source_period != current_period || value < ibs_minimum(pm) ||
	    value > IBS_SAMPLE_MAX_PERIOD || (value & 15) != 0 ||
	    pac->pc_ibspmcs[ri].phw_pmc != pm ||
	    active != pac->pc_rate_active_epoch[ri] || epoch != clock_epoch ||
	    hz_value != clock_hz || stamp > now ||
	    progress + 1U != atomic_load_acq_int(&pac->pc_progress_seq[ri]))
		return (false);
	*period = value;
	return (true);
}

/*
 * Collect a coherent same-CPU running-count observation.  Its proposal may be
 * used at a sample boundary or independently validated for a private rebase.
 */
static void
ibs_rate_tick_observe(struct ibs_cpu *pac, int ri, struct pmc *pm)
{
	struct ibs_rate_observer *state;
	uint64_t frequency, epoch, frequency2, epoch2, now, events, run_epoch;
	uint64_t previous, next, source_period;
	pmc_value_t remaining, observed_period;
	u_int sequence;

	state = &pac->pc_rate_observer[ri];
	pac->pc_rate_tick_rebase[ri] = false;
	if (!tsc_is_invariant || !tsc_frequency_snapshot(&frequency, &epoch)) {
		state->valid = false;
		pac->pc_rate_tick_candidate[ri] = 0;
		ibs_rate_proposal_publish(pac, ri, 0, 0, 0, 0, 0, 0, 0);
		return;
	}
	sequence = atomic_load_acq_int(&pac->pc_progress_seq[ri]);
	if ((sequence & 1) != 0 ||
	    !ibs_progress_snapshot(pac, ri, pm, &events, &run_epoch)) {
		pac->pc_rate_tick_candidate[ri] = 0;
		ibs_rate_proposal_publish(pac, ri, 0, 0, 0, 0, 0, 0, 0);
		return;
	}
	source_period = pac->pc_soft_period[ri] != 0 ? pac->pc_soft_period[ri] :
	    ibs_cpu_period(curcpu, ri, pm);
	/* Only reuse a proposal from this unchanged run, clock and NMI sequence. */
	if (state->valid && state->cpu == curcpu && state->clock_hz == frequency &&
	    state->clock_epoch == epoch && state->run_epoch == run_epoch &&
	    pac->pc_rate_tick_sequence[ri] == sequence &&
	    pac->pc_rate_tick_candidate[ri] != 0)
		previous = pac->pc_rate_tick_candidate[ri];
	else {
		pac->pc_rate_tick_candidate[ri] = 0;
		ibs_rate_proposal_publish(pac, ri, 0, 0, 0, 0, 0, 0, 0);
		previous = source_period;
	}
	if (ibs_read_sampling(curcpu, ri, pm, &remaining, &observed_period) != 0 ||
	    observed_period != source_period) {
		pac->pc_rate_tick_candidate[ri] = 0;
		ibs_rate_proposal_publish(pac, ri, 0, 0, 0, 0, 0, 0, 0);
		return;
	}
	now = rdtsc_ordered();
	if (!tsc_frequency_snapshot(&frequency2, &epoch2) ||
	    frequency != frequency2 || epoch != epoch2) {
		state->valid = false;
		pac->pc_rate_tick_candidate[ri] = 0;
		ibs_rate_proposal_publish(pac, ri, 0, 0, 0, 0, 0, 0, 0);
		return;
	}
	if (sequence != atomic_load_acq_int(&pac->pc_progress_seq[ri]) ||
	    pac->pc_ibspmcs[ri].phw_pmc != pm ||
	    atomic_load_int(&pac->pc_status[ri]) != IBS_CPU_RUNNING ||
	    atomic_load_acq_int(&pac->pc_progress_ready[ri]) == 0) {
		pac->pc_rate_tick_candidate[ri] = 0;
		ibs_rate_proposal_publish(pac, ri, 0, 0, 0, 0, 0, 0, 0);
		return;
	}
	/* A rollback requires a fresh proposal as well as a fresh baseline. */
	if (state->valid && (now < state->stamp || events < state->events)) {
		pac->pc_rate_tick_candidate[ri] = 0;
		ibs_rate_proposal_publish(pac, ri, 0, 0, 0, 0, 0, 0, 0);
	}
	if (ibs_rate_observe(state, curcpu, now, events, frequency, epoch,
	    run_epoch, pm->pm_md.pm_ibs.ibs_target_hz, previous,
	    ibs_minimum(pm), IBS_SAMPLE_MAX_PERIOD, &next)) {
		pac->pc_rate_tick_sequence[ri] = sequence;
		pac->pc_rate_tick_candidate[ri] = next;
		ibs_rate_proposal_publish(pac, ri, next, source_period, sequence,
		    pac->pc_rate_active_epoch[ri], epoch, frequency, now);
	}
	/* Diagnostic only: a future reload must revalidate this decision. */
	if (pac->pc_rate_tick_candidate[ri] != 0)
		pac->pc_rate_tick_rebase[ri] = ibs_rate_needs_rebase(remaining,
		    pac->pc_rate_tick_candidate[ri]);
}

/*
 * Private frequency rebase.  Preserve the events accrued in the current
 * sample's weight.  Preserve any pending next period; otherwise use the
 * proposal for the following sample.
 */
static void
ibs_rate_tick_rebase(struct ibs_cpu *pac, int ri, struct pmc *pm)
{
	struct ibs_rate_observer *observer;
	uint64_t proposed, oldperiod, remaining, adjusted, accrued, padding;
	uint64_t new_remaining, pending, hz_value, clock_epoch;
	u_int seq, stop_seq;
	int error __diagused;
	bool clock_ok;

	observer = &pac->pc_rate_observer[ri];
	if (!pac->pc_rate_tick_rebase[ri])
		return;
	proposed = pac->pc_rate_tick_candidate[ri];
	pending = pac->pc_next_period[ri];
	seq = pac->pc_rate_tick_sequence[ri];
	oldperiod = pac->pc_soft_period[ri] != 0 ? pac->pc_soft_period[ri] :
	    ibs_cpu_period(curcpu, ri, pm);
	if (!tsc_is_invariant || !observer->valid || observer->cpu != curcpu ||
	    observer->run_epoch != pac->pc_progress_epoch[ri] ||
	    !tsc_frequency_snapshot(&hz_value, &clock_epoch) ||
	    observer->clock_hz != hz_value || observer->clock_epoch != clock_epoch ||
	    (seq & 1) != 0 || seq != atomic_load_acq_int(&pac->pc_progress_seq[ri]) ||
	    pac->pc_ibspmcs[ri].phw_pmc != pm ||
	    pm->pm_state != PMC_STATE_RUNNING ||
	    atomic_load_int(&pac->pc_status[ri]) != IBS_CPU_RUNNING ||
	    atomic_load_acq_int(&pac->pc_progress_ready[ri]) == 0 ||
	    proposed < ibs_minimum(pm) || proposed > IBS_SAMPLE_MAX_PERIOD ||
	    (proposed & 15) != 0)
		return;

	(void)ibs_stop_pmc_impl(curcpu, ri, pm, false);
	if (pac->pc_ibspmcs[ri].phw_pmc != pm ||
	    pm->pm_state != PMC_STATE_RUNNING ||
	    atomic_load_int(&pac->pc_status[ri]) != IBS_CPU_STOPPED ||
	    atomic_load_int(&pac->pc_throttled[ri]) != 0 ||
	    pm->pm_pcpu_state[curcpu].pps_stalled ||
	    !pm->pm_pcpu_state[curcpu].pps_cpustate)
		return;

	stop_seq = atomic_load_acq_int(&pac->pc_stop_seq[ri]);
	remaining = pac->pc_soft_period[ri] != 0 ? pac->pc_soft_remaining[ri] :
	    pac->pc_remaining[ri];
	clock_ok = tsc_is_invariant &&
	    tsc_frequency_snapshot(&hz_value, &clock_epoch) &&
	    observer->clock_hz == hz_value && observer->clock_epoch == clock_epoch &&
	    observer->run_epoch == pac->pc_progress_epoch[ri];
	if (clock_ok && seq == atomic_load_acq_int(&pac->pc_progress_seq[ri]) &&
	    atomic_load_int(&pac->pc_stop_valid[ri]) == 0 &&
	    pac->pc_next_period[ri] == pending &&
	    oldperiod == (pac->pc_soft_period[ri] != 0 ? pac->pc_soft_period[ri] :
	        ibs_cpu_period(curcpu, ri, pm)) &&
	    remaining <= oldperiod && ibs_rate_needs_rebase(remaining, proposed)) {
		accrued = oldperiod - remaining;
		/*
		 * Op counts may be unaligned.  Pad both the new period and its
		 * remainder so accrued progress is unchanged and the period is
		 * representable.  The threshold bounds the sum by oldperiod.
		 */
		padding = (16 - (accrued & 15)) & 15;
		new_remaining = proposed + padding;
		adjusted = accrued + new_remaining;
		error = ibs_write_sampling_state(curcpu, ri, pm, new_remaining,
		    adjusted, pending != 0 ? pending : proposed);
		KASSERT(error == 0, ("invalid IBS frequency rebase"));
	}

	/*
	 * A stopped VALID may be a delayed completion from an older interval.
	 * Its gap is reported; do not guess which chunk it belonged to.  The
	 * sequence also catches an NMI while the period setter clears VALID.
	 */
	if (atomic_load_int(&pac->pc_stop_valid[ri]) != 0 ||
	    atomic_load_acq_int(&pac->pc_stop_seq[ri]) != stop_seq) {
		pac->pc_remaining[ri] = 0;
		if (pac->pc_soft_period[ri] != 0)
			pac->pc_soft_remaining[ri] = pac->pc_soft_period[ri];
	}
	if (pac->pc_soft_period[ri] != 0 && pac->pc_remaining[ri] == 0) {
		if (pac->pc_soft_remaining[ri] == 0)
			pac->pc_soft_remaining[ri] = pac->pc_soft_period[ri];
		ibs_plan_chunk(pac, ri);
	}

	/* A stopped unit cannot consume a stale proposal from this run. */
	pac->pc_rate_tick_candidate[ri] = 0;
	pac->pc_rate_tick_rebase[ri] = false;
	pac->pc_rate_observer[ri].valid = false;
	ibs_rate_proposal_publish(pac, ri, 0, 0, 0, 0, 0, 0, 0);
	if (pm->pm_state == PMC_STATE_RUNNING)
		(void)ibs_start_pmc(curcpu, ri, pm);
}

/* Called on this CPU after ring processing, including when the rings are empty. */
static void
ibs_process_samples(int cpu)
{
	struct ibs_cpu *pac;
	struct pmc *pm;
	int ri;

	pac = ibs_pcpu[cpu];
	for (ri = 0; ri < IBS_NPMCS; ri++) {
		pm = pac->pc_ibspmcs[ri].phw_pmc;
		if (atomic_load_int(&pac->pc_throttled[ri]) != 0) {
			if (pm == NULL || pm->pm_state != PMC_STATE_RUNNING ||
			    !pm->pm_pcpu_state[cpu].pps_cpustate) {
				atomic_store_int(&pac->pc_throttled[ri], 0);
				continue;
			}
			/* Queue pressure is cleared only by MI drain. */
			if (ibs_rate_limited(pac, ri) ||
			    pm->pm_pcpu_state[cpu].pps_stalled) {
				DPCPU_SET(pmc_sampled, 1);
				continue;
			}
			(void)ibs_start_pmc(cpu, ri, pm);
		}
		if (pm != NULL && pm->pm_state == PMC_STATE_RUNNING &&
		    pm->pm_pcpu_state[cpu].pps_cpustate &&
		    !pm->pm_pcpu_state[cpu].pps_stalled &&
		    atomic_load_int(&pac->pc_status[ri]) == IBS_CPU_RUNNING &&
		    ibs_rate_tick_eligible(pm, ri)) {
			/* A stop can leave one harmless extra requested tick. */
			DPCPU_SET(pmc_sampled, 1);
			ibs_rate_tick_observe(pac, ri, pm);
			ibs_rate_tick_rebase(pac, ri, pm);
		}
	}
}

/*
 * Private interrupt-side rate adjustment. Only a completed software sample
 * reaches here. The clock generation brackets the timestamp; failure drops
 * the baseline so no window can span an unknown calibration change.
 */
static void
ibs_rate_completed(struct ibs_cpu *pac, int ri, struct pmc *pm, uint64_t weight)
{
	uint64_t frequency, epoch, now, active_now, limit, next, previous;
	struct ibs_rate_interrupt *state;
	bool have_proposal, adjusted;

	if ((pm->pm_md.pm_ibs.ibs_flag & IBS_RATE_TRACK_INTERNAL) == 0 ||
	    pm->pm_md.pm_ibs.ibs_target_hz == 0)
		return;
	state = &pac->pc_rate_interrupt[ri];
	if (hz <= 0 || !ibs_rate_clock_snapshot(&frequency, &epoch, &now)) {
		ibs_rate_active_reset(&pac->pc_rate_clock[ri], state);
		return;
	}
	if (!pac->pc_rate_clock[ri].running &&
	    !ibs_rate_active_begin(&pac->pc_rate_clock[ri], state, curcpu, now,
	    frequency, epoch))
		return;
	if (!ibs_rate_active_read(&pac->pc_rate_clock[ri], state, curcpu, now,
	    frequency, epoch, &active_now))
		return;
	limit = frequency / (u_int)hz;
	limit = limit > UINT64_MAX / 2 ? UINT64_MAX : limit * 2;
	if (limit == 0) {
		state->valid = false;
		return;
	}
	previous = pac->pc_soft_period[ri] != 0 ? pac->pc_soft_period[ri] :
	    ibs_cpu_period(curcpu, ri, pm);
	have_proposal = ibs_rate_proposal_read(pac, ri, pm, frequency, epoch,
	    now, &next);
	if (!have_proposal && pac->pc_rate_sparse[ri].valid &&
	    pac->pc_rate_sparse[ri].cpu == curcpu &&
	    pac->pc_rate_sparse[ri].clock_hz == frequency &&
	    pac->pc_rate_sparse[ri].clock_epoch == epoch &&
	    pac->pc_rate_sparse[ri].period == previous &&
	    pac->pc_rate_sparse[ri].candidate >= ibs_minimum(pm) &&
	    pac->pc_rate_sparse[ri].candidate <= IBS_SAMPLE_MAX_PERIOD &&
	    (pac->pc_rate_sparse[ri].candidate & 15) == 0) {
		next = pac->pc_rate_sparse[ri].candidate;
		have_proposal = true;
	}
	/* A completion ends the sparse, no-completion measurement window. */
	pac->pc_rate_sparse[ri] = (struct ibs_rate_sparse){0};
	if (have_proposal)
		previous = next;
	adjusted = ibs_rate_interrupt_observe(state, curcpu, active_now, weight, frequency,
	    epoch, 0, limit, pm->pm_md.pm_ibs.ibs_target_hz,
	    previous, ibs_minimum(pm), IBS_SAMPLE_MAX_PERIOD, &next);
	if (!adjusted && !have_proposal)
		return;
	if (!adjusted)
		next = previous;
	/* The just-completed sample keeps weight; next begins at this boundary. */
	pac->pc_soft_period[ri] = next;
	pac->pc_soft_remaining[ri] = next;
	pac->pc_next_period[ri] = 0;
	ibs_plan_chunk(pac, ri);
}

/* Reload a serviced sample while IbsDis hardware remains frozen. */
static void
ibs_rearm_pmc(struct pmc *pm, int ri, uint64_t captured)
{
	uint64_t config, config2, enable, disable;
	u_int msr, msr2;
	bool dis;

	msr = ri == IBS_PMC_FETCH ? IBS_FETCH_CTL : IBS_OP_CTL;
	msr2 = ri == IBS_PMC_FETCH ? IBS_FETCH_CTL2 : IBS_OP_CTL2;
	enable = ri == IBS_PMC_FETCH ? IBS_FETCH_CTL_ENABLE : IBS_OP_CTL_ENABLE;
	disable = ri == IBS_PMC_FETCH ? IBS_FETCH_CTL2_DISABLE : IBS_OP_CTL2_DISABLE;
	dis = (ibs_features & CPUID_IBSID_IBSDIS) != 0;
	if (ibs_pcpu[curcpu]->pc_soft_period[ri] == 0)
		ibs_pcpu[curcpu]->pc_remaining[ri] = ibs_cpu_period(curcpu, ri, pm);
	config = ibs_period_control(pm, ri, ibs_cpu_period(curcpu, ri, pm));
	uint64_t preload = ibs_cpu_period(curcpu, ri, pm) -
	    ibs_pcpu[curcpu]->pc_remaining[ri];
	if (ri == IBS_PMC_FETCH)
		config |= IBS_FETCH_COUNT_TO_CTL(preload);
	else if ((ibs_features & CPUID_IBSID_RDWROPCNT) != 0)
		config |= IBS_OP_COUNT_TO_CTL(preload);
	/* Hardware preloads the low seven current-count bits with a seed. */
	if (ri == IBS_PMC_OP && preload == 0 &&
	    (ibs_features & CPUID_IBSID_RDWROPCNT) != 0 &&
	    (captured & IBS_OP_CTL_COUNTERCONTROL) != 0)
		config |= captured & (0x7fULL << 32);
	if ((pm->pm_md.pm_ibs.ibs_flag & IBS_RATE_TRACK_INTERNAL) != 0)
		ibs_pcpu[curcpu]->pc_progress_preload[ri] = ri == IBS_PMC_FETCH ?
		    IBS_FETCH_CTL_TO_COUNT(config) : IBS_OP_CTL_TO_COUNT(config);
	config2 = pm->pm_md.pm_ibs.ibs_ctl2 & ~disable;
	if (dis)
		wrmsr(msr2, config2 | disable);
	/* Families 16h-18h need an ENABLE transition to reset Fetch count. */
	if (ri == IBS_PMC_FETCH && ibs_fetch_reset_toggle)
		wrmsr(msr, config & ~enable);
	wrmsr(msr, config | enable);
	if (dis)
		wrmsr(msr2, config2);
}

static int
ibs_accept_sample(const struct pmc *pm, const struct pmc_multipart *mp)
{
	unsigned domains;
	uint64_t threshold, data;
	const uint64_t *v = mp->pl_mpdata;

	/* Hardware latency filters may admit false positives; refine as Linux does. */
	if (mp->pl_type == PMC_CC_MULTIPART_IBS_FETCH) {
		threshold = (pm->pm_md.pm_ibs.ibs_ctl2 &
		    IBS_FETCH_CTL2_LATFILTERMASK) >> 1;
		if (threshold != 0 && IBS_FETCH_CTL_TO_LAT(v[PMC_MPIDX_FETCH_CTL]) <
		    threshold * IBS_FETCH_CTL2_LAT_STEP)
			return (0);
	} else if ((pm->pm_md.pm_ibs.ibs_ctl & IBS_OP_CTL_LATFLTEN) != 0) {
		threshold = ((pm->pm_md.pm_ibs.ibs_ctl & IBS_OP_CTL_LDLATTRSHMASK)
		    >> 59) + 1;
		threshold *= 128;
		data = v[PMC_MPIDX_OP_DATA3];
		if ((data & (IBS_OP_DATA3_LOAD | IBS_OP_DATA3_DCMISS)) !=
		    (IBS_OP_DATA3_LOAD | IBS_OP_DATA3_DCMISS) ||
		    IBS_OP_DATA3_TO_DCLAT(data) <= threshold)
			return (0);
	}

	/* Hardware filters the sampled RIP, not every address in a raw record. */
	if ((pm->pm_md.pm_ibs.ibs_flag & IBS_FLAG_SW_FILTER) == 0 &&
	    (ibs_features & CPUID_IBSID_ADDRBIT63FILTERING) == 0)
		return (1);
	domains = (pm->pm_caps & PMC_CAP_USER ? IBS_FILTER_USER : 0) |
	    (pm->pm_caps & PMC_CAP_SYSTEM ? IBS_FILTER_KERNEL : 0);
	if (mp->pl_type == PMC_CC_MULTIPART_IBS_FETCH)
		return (ibs_filter_accept(domains, v[PMC_MPIDX_FETCH_LINADDR],
		    1, 0, 0, 0, 0));
	return (ibs_filter_accept(domains, v[PMC_MPIDX_OP_RIP],
	    (ibs_features & CPUID_IBSID_RIPINVALIDCHK) == 0 ||
	    (v[PMC_MPIDX_OP_DATA] & IBS_OP_DATA_RIPINVALID) == 0,
	    v[PMC_MPIDX_OP_DATA3], v[PMC_MPIDX_OP_DC_LINADDR],
	    (ibs_features & CPUID_IBSID_BRNTRGT) != 0 &&
	    (v[PMC_MPIDX_OP_DATA] & IBS_OP_DATA_BRANCHRETIRED) != 0,
	    v[PMC_MPIDX_OP_TGT_RIP]));
}

static void
pmc_ibs_process_fetch(struct pmc *pm, struct trapframe *tf, uint64_t config)
{
	struct pmc_multipart mpd;
	struct ibs_cpu *pac;
	bool throttle;
	uint64_t weight;

	if (pm == NULL)
		return;

	if (pm->pm_state != PMC_STATE_RUNNING ||
	    atomic_load_int(&ibs_pcpu[curcpu]->pc_status[IBS_PMC_FETCH]) !=
	    IBS_CPU_RUNNING || pm->pm_pcpu_state[curcpu].pps_stalled)
		return;

	pac = ibs_pcpu[curcpu];
	ibs_progress_begin(pac, IBS_PMC_FETCH, pm);
	(void)ibs_rate_limited(pac, IBS_PMC_FETCH);
	if (pac->pc_rate_count[IBS_PMC_FETCH] < MAX(1, ibs_max_samples_per_tick))
		pac->pc_rate_count[IBS_PMC_FETCH]++;
	throttle = ibs_rate_limited(pac, IBS_PMC_FETCH);
	weight = pac->pc_soft_period[IBS_PMC_FETCH] != 0 ?
	    pac->pc_soft_period[IBS_PMC_FETCH] : ibs_cpu_period(curcpu, IBS_PMC_FETCH, pm);
	if (!ibs_advance_interval(pac, IBS_PMC_FETCH))
		goto rearm;
	ibs_rate_completed(pac, IBS_PMC_FETCH, pm, weight);
	memset(&mpd, 0, sizeof(mpd));

	mpd.pl_type = PMC_CC_MULTIPART_IBS_FETCH;
	mpd.pl_length = PMC_MPIDX_FETCH_MAX;
	mpd.pl_mpdata[PMC_MPIDX_FETCH_CAPS] = ibs_features;
	/* Capture the completed interval before rearm changes any period. */
	mpd.pl_mpdata[PMC_MPIDX_FETCH_PERIOD] = weight;
	mpd.pl_mpdata[PMC_MPIDX_FETCH_CTL] = config;
	if ((ibs_features & CPUID_IBSID_IBSFETCHCTLEXTD) != 0) {
		mpd.pl_mpdata[PMC_MPIDX_FETCH_EXTCTL] = rdmsr(IBS_FETCH_EXTCTL);
	}
	mpd.pl_mpdata[PMC_MPIDX_FETCH_LINADDR] = rdmsr(IBS_FETCH_LINADDR);
	if ((config & IBS_FETCH_CTL_PHYSADDRVALID) != 0) {
		mpd.pl_mpdata[PMC_MPIDX_FETCH_PHYSADDR] =
		    rdmsr(IBS_FETCH_PHYSADDR);
	}
	if (ibs_fetch_ctl2_supported) {
		mpd.pl_mpdata[PMC_MPIDX_FETCH_CTL2] = rdmsr(IBS_FETCH_CTL2);
	}

	if ((!ibs_fetch_ignore_zero_rip || mpd.pl_mpdata[PMC_MPIDX_FETCH_LINADDR] != 0) &&
	    ibs_accept_sample(pm, &mpd) &&
	    pmc_process_interrupt_mp(PMC_HR, pm, tf, &mpd) != 0) {
		/* MI drains the ring and restarts stalled PMCs through start_pmc. */
		pm->pm_pcpu_state[curcpu].pps_stalled = 1;
		(void)ibs_stop_pmc_impl(curcpu, IBS_PMC_FETCH, pm, true);
		ibs_progress_end(pac, IBS_PMC_FETCH, pm);
		return;
	}

rearm:
	if (throttle) {
		(void)ibs_stop_pmc_impl(curcpu, IBS_PMC_FETCH, pm, true);
		ibs_defer_restart(pac, IBS_PMC_FETCH, pm);
	} else
		ibs_rearm_pmc(pm, IBS_PMC_FETCH, config);
	ibs_progress_end(pac, IBS_PMC_FETCH, pm);
}

static void
pmc_ibs_process_op(struct pmc *pm, struct trapframe *tf, uint64_t config)
{
	struct pmc_multipart mpd;
	struct ibs_cpu *pac;
	bool throttle;
	uint64_t weight;

	if (pm == NULL)
		return;

	if (pm->pm_state != PMC_STATE_RUNNING ||
	    atomic_load_int(&ibs_pcpu[curcpu]->pc_status[IBS_PMC_OP]) !=
	    IBS_CPU_RUNNING || pm->pm_pcpu_state[curcpu].pps_stalled)
		return;

	pac = ibs_pcpu[curcpu];
	ibs_progress_begin(pac, IBS_PMC_OP, pm);
	(void)ibs_rate_limited(pac, IBS_PMC_OP);
	if (pac->pc_rate_count[IBS_PMC_OP] < MAX(1, ibs_max_samples_per_tick))
		pac->pc_rate_count[IBS_PMC_OP]++;
	throttle = ibs_rate_limited(pac, IBS_PMC_OP);
	weight = pac->pc_soft_period[IBS_PMC_OP] != 0 ?
	    pac->pc_soft_period[IBS_PMC_OP] : ibs_cpu_period(curcpu, IBS_PMC_OP, pm);
	if (!ibs_advance_interval(pac, IBS_PMC_OP))
		goto rearm;
	ibs_rate_completed(pac, IBS_PMC_OP, pm, weight);
	memset(&mpd, 0, sizeof(mpd));

	mpd.pl_type = PMC_CC_MULTIPART_IBS_OP;
	mpd.pl_length = PMC_MPIDX_OP_MAX;
	mpd.pl_mpdata[PMC_MPIDX_OP_CAPS] = ibs_features;
	/* Capture the completed interval before rearm changes any period. */
	mpd.pl_mpdata[PMC_MPIDX_OP_PERIOD] = weight;
	mpd.pl_mpdata[PMC_MPIDX_OP_CTL] = config;
	mpd.pl_mpdata[PMC_MPIDX_OP_RIP] = rdmsr(IBS_OP_RIP);
	mpd.pl_mpdata[PMC_MPIDX_OP_DATA] = rdmsr(IBS_OP_DATA);
	mpd.pl_mpdata[PMC_MPIDX_OP_DATA2] = rdmsr(IBS_OP_DATA2);
	mpd.pl_mpdata[PMC_MPIDX_OP_DATA3] = rdmsr(IBS_OP_DATA3);
	mpd.pl_mpdata[PMC_MPIDX_OP_DC_LINADDR] = rdmsr(IBS_OP_DC_LINADDR);
	mpd.pl_mpdata[PMC_MPIDX_OP_DC_PHYSADDR] = rdmsr(IBS_OP_DC_PHYSADDR);
	if ((ibs_features & CPUID_IBSID_BRNTRGT) != 0) {
		mpd.pl_mpdata[PMC_MPIDX_OP_TGT_RIP] = rdmsr(IBS_OP_TGT_RIP);
	}
	if ((ibs_features & CPUID_IBSID_IBSOPDATA4) != 0) {
		mpd.pl_mpdata[PMC_MPIDX_OP_DATA4] = rdmsr(IBS_OP_DATA4);
	}
	if (ibs_op_ctl2_supported) {
		mpd.pl_mpdata[PMC_MPIDX_OP_CTL2] = rdmsr(IBS_OP_CTL2);
	}

	if (ibs_accept_sample(pm, &mpd) &&
	    pmc_process_interrupt_mp(PMC_HR, pm, tf, &mpd) != 0) {
		/* MI drains the ring and restarts stalled PMCs through start_pmc. */
		pm->pm_pcpu_state[curcpu].pps_stalled = 1;
		(void)ibs_stop_pmc_impl(curcpu, IBS_PMC_OP, pm, true);
		ibs_progress_end(pac, IBS_PMC_OP, pm);
		return;
	}

rearm:
	if (throttle) {
		(void)ibs_stop_pmc_impl(curcpu, IBS_PMC_OP, pm, true);
		ibs_defer_restart(pac, IBS_PMC_OP, pm);
	} else
		ibs_rearm_pmc(pm, IBS_PMC_OP, config);
	ibs_progress_end(pac, IBS_PMC_OP, pm);
}

/*
 * A VALID sample from a stopped unit belongs to the previous occupant. On
 * legacy hardware, leave STOPPING's register writes to the stop routine (an
 * NMI must not race its read/modify/write). Once stopped, clear late VALID.
 * DIS makes the separate ctl2 stop authoritative, so its NMI can clear ctl1
 * immediately, including while restart is waiting for the pending interrupt.
 */
static bool
ibs_discard_stopped(struct ibs_cpu *pac, int ri, uint64_t config, struct pmc *pm)
{
	uint64_t enable, valid, disable;
	u_int state, msr, msr2;
	bool dis;

	dis = (ibs_features & CPUID_IBSID_IBSDIS) != 0;
	state = atomic_load_int(&pac->pc_status[ri]);
	msr = ri == IBS_PMC_FETCH ? IBS_FETCH_CTL : IBS_OP_CTL;
	msr2 = ri == IBS_PMC_FETCH ? IBS_FETCH_CTL2 : IBS_OP_CTL2;
	enable = ri == IBS_PMC_FETCH ? IBS_FETCH_CTL_ENABLE : IBS_OP_CTL_ENABLE;
	valid = ri == IBS_PMC_FETCH ? IBS_FETCH_CTL_VALID : IBS_OP_CTL_VALID;
	disable = ri == IBS_PMC_FETCH ? IBS_FETCH_CTL2_DISABLE : IBS_OP_CTL2_DISABLE;
	if (state == IBS_CPU_RUNNING && (!dis || (rdmsr(msr2) & disable) == 0))
		return (false);
	/* Preserve completion if this NMI clears VALID during the stop snapshot. */
	if (state == IBS_CPU_STOPPING) {
		atomic_add_int(&pac->pc_stop_seq[ri], 1);
		atomic_store_int(&pac->pc_stop_valid[ri], 1);
		if (pm != NULL)
			pmc_sample_stop_gap_mark(pm, curcpu);
		else
			atomic_add_long(&ibs_unattributed_completions, 1);
	} else if (state == IBS_CPU_STOPPED && pm != NULL &&
	    atomic_load_ptr(&pac->pc_stop_owner[ri]) == (uintptr_t)pm) {
		atomic_add_int(&pac->pc_stop_seq[ri], 1);
		atomic_store_int(&pac->pc_stop_valid[ri], 1);
		pmc_sample_stop_gap_mark(pm, curcpu);
	} else {
		/* A stopped completion cannot safely be charged to this owner. */
		atomic_add_long(&ibs_unattributed_completions, 1);
	}
	if (dis) {
		wrmsr(msr, config & ~(enable | valid));
		atomic_store_int(&pac->pc_stop_pending[ri], 0);
	} else if (state != IBS_CPU_STOPPING) {
		ibs_disable_legacy(ri, config);
		/* An unexpected enabled late sample can itself owe one NMI. */
		atomic_store_int(&pac->pc_stop_pending[ri], (config & enable) != 0);
	}
	return (true);
}

/*
 * Interrupt handler.  This function needs to return '1' if the
 * interrupt was this CPU's PMCs or '0' otherwise.  It is not allowed
 * to sleep or do anything a 'fast' interrupt handler is not allowed
 * to do.
 */
int
pmc_ibs_intr(struct trapframe *tf)
{
	struct ibs_cpu *pac;
	struct pmc *pm;
	int retval, cpu;
	uint64_t config;

	if (ibs_pcpu == NULL)
		return (0);

	cpu = curcpu;
	KASSERT(cpu >= 0 && cpu < pmc_cpu_max(),
	    ("[ibs,%d] out of range CPU %d", __LINE__, cpu));

	retval = 0;

	pac = ibs_pcpu[cpu];
	if (pac == NULL)
		return (0);

	/*
	 * Fetch and op share an NMI.  Both valid bits may be set on entry,
	 * so service each valid source or the skipped unit can stay frozen
	 * with no NMI pending to re-arm it.
	 */
	config = rdmsr(IBS_FETCH_CTL);
	if ((config & IBS_FETCH_CTL_VALID) != 0) {
		pm = pac->pc_ibspmcs[IBS_PMC_FETCH].phw_pmc;

		retval++;

		if (!ibs_discard_stopped(pac, IBS_PMC_FETCH, config, pm))
			pmc_ibs_process_fetch(pm, tf, config);
	}

	config = rdmsr(IBS_OP_CTL);
	if ((config & IBS_OP_CTL_VALID) != 0) {
		pm = pac->pc_ibspmcs[IBS_PMC_OP].phw_pmc;

		retval++;

		if (!ibs_discard_stopped(pac, IBS_PMC_OP, config, pm))
			pmc_ibs_process_op(pm, tf, config);
	}

	/*
	 * When both units were serviced, the second unit's NMI is still
	 * owed and will arrive with no valid bit set.  It is not always
	 * the next NMI: on Zen 6 one or more NMIs carrying a single new
	 * sample can arrive first, and those may carry both samples again.
	 * Count the owed NMIs and let each NMI with no valid bit consume one,
	 * so they are not reported as unknown.  Cap the count, since every
	 * leftover credit would hide a genuine unknown NMI later.
	 */
	if (retval == 2) {
		if (pac->pc_nmi_credit < IBS_NMI_CREDIT_MAX)
			pac->pc_nmi_credit++;
	} else if (retval == 0 && pac->pc_nmi_credit > 0) {
		pac->pc_nmi_credit--;
		retval = 1;
	}
	if (retval > 1)
		retval = 1;

	if (retval == 0) {
		/* Do not consume a legacy stop's credit before it finishes. */
		if ((ibs_features & CPUID_IBSID_IBSDIS) == 0 &&
		    (atomic_load_int(&pac->pc_status[IBS_PMC_FETCH]) == IBS_CPU_STOPPING ||
		    atomic_load_int(&pac->pc_status[IBS_PMC_OP]) == IBS_CPU_STOPPING))
			return (1);
		/* A credit survives restart and is consumed only by an empty NMI. */
		for (int ri = 0; ri < IBS_NPMCS; ri++) {
			if (atomic_readandclear_int(&pac->pc_stop_pending[ri]) != 0)
				return (1);
		}
	}

	/* The caller updates the interrupt statistics. */

	return (retval);
}

#endif
