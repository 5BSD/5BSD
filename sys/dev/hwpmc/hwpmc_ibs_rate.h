/* SPDX-License-Identifier: BSD-2-Clause */
#ifndef _DEV_HWPMC_IBS_RATE_H_
#define _DEV_HWPMC_IBS_RATE_H_

/* Never accepted from an allocation request. */
#define IBS_RATE_TRACK_INTERNAL 0x80000000U

/* A flag distinguishes the extension from old, uninitialized union padding. */
static inline int
ibs_frequency_validate(unsigned flags, uint32_t target, int ri, uint64_t features,
    bool invariant_clock, bool clock_ready)
{
 if ((flags & ~(IBS_FLAG_SW_FILTER | IBS_FLAG_FREQUENCY)) != 0)
  return (EINVAL);
 if ((flags & IBS_FLAG_FREQUENCY) == 0)
  return (0);
 if (target == 0 || target > IBS_FREQUENCY_MAX)
  return (EINVAL);
 if (!invariant_clock || !clock_ready ||
     (ri == IBS_PMC_OP && (features & CPUID_IBSID_RDWROPCNT) == 0))
  return (EOPNOTSUPP);
 return (0);
}

/* Two limbs keep overflow handling independent of compiler 128-bit helpers. */
struct ibs_rate_product {
	uint64_t high, low;
};

static inline struct ibs_rate_product
ibs_rate_multiply(uint64_t a, uint64_t b)
{
	struct ibs_rate_product result;
	uint64_t low, middle, carry;

	low = (uint64_t)(uint32_t)a * (uint32_t)b;
	carry = (a >> 32) * (uint32_t)b + (low >> 32);
	middle = (uint64_t)(uint32_t)a * (b >> 32) + (uint32_t)carry;
	result.low = (middle << 32) | (uint32_t)low;
	result.high = (a >> 32) * (b >> 32) + (carry >> 32) + (middle >> 32);
	return (result);
}

/* floor(a*b/(c*d)), saturated at ceiling; zero divisor also saturates. */
static inline uint64_t
ibs_rate_ratio(uint64_t a, uint64_t b, uint64_t c, uint64_t d,
    uint64_t ceiling)
{
	struct ibs_rate_product numerator, denominator, remainder = {0, 0};
	uint64_t quotient, carry, borrow, next;
	int bit;

	numerator = ibs_rate_multiply(a, b);
	denominator = ibs_rate_multiply(c, d);
	if (denominator.high == 0 && denominator.low == 0)
		return (ceiling);
	if (numerator.high == 0 && denominator.high == 0) {
		quotient = numerator.low / denominator.low;
		return (quotient > ceiling ? ceiling : quotient);
	}
	quotient = 0;
	for (bit = 127; bit >= 0; bit--) {
		next = bit >= 64 ? (numerator.high >> (bit - 64)) & 1 :
		    (numerator.low >> bit) & 1;
		carry = remainder.high >> 63;
		remainder.high = (remainder.high << 1) | (remainder.low >> 63);
		remainder.low = (remainder.low << 1) | next;
		if (carry != 0 || remainder.high > denominator.high ||
		    (remainder.high == denominator.high && remainder.low >= denominator.low)) {
			borrow = remainder.low < denominator.low;
			remainder.low -= denominator.low;
			remainder.high -= denominator.high;
			remainder.high -= borrow;
			if (bit >= 64)
				return (ceiling);
			quotient |= (uint64_t)1 << bit;
			if (quotient >= ceiling)
				return (ceiling);
		}
	}
	return (quotient);
}

/* Smooth one eighth toward events*clock_hz/(elapsed*sample_hz). */
static inline uint64_t
ibs_rate_adjust(uint64_t previous, uint64_t events, uint64_t elapsed,
    uint64_t clock_hz, uint32_t sample_hz, uint64_t minimum, uint64_t maximum)
{
	uint64_t desired, difference, step, result;

	if (minimum == 0 || minimum > maximum)
		return (previous);
	result = previous;
	/* No observed events or no usable clock interval: retain the period. */
	if (events != 0 && elapsed != 0 && clock_hz != 0 && sample_hz != 0) {
		desired = ibs_rate_ratio(events, clock_hz, elapsed, sample_hz, UINT64_MAX);
		difference = desired >= previous ? desired - previous : previous - desired;
		step = difference / 8 + (difference % 8 != 0);
		result = desired >= previous ? previous + step : previous - step;
	}
	if (result < minimum)
		return (minimum);
	if (result > maximum)
		return (maximum);
	return (result);
}
/* Round a bounded period to the counter's 16-event granularity. */
static inline uint64_t
ibs_rate_round(uint64_t candidate, uint64_t minimum, uint64_t maximum)
{
	uint64_t rounded;

	rounded = candidate & ~(uint64_t)15;
	if (candidate - rounded >= 8 && rounded <= maximum - 16)
		rounded += 16;
	return (rounded < minimum ? minimum : rounded);
}

/*
 * Interrupt-to-interrupt frequency estimate.  A completed sample's weight is
 * the configured period, not a claim that Fetch exposes an exact count at
 * VALID. The caller serializes access, supplies a coherent clock snapshot,
 * and changes active_epoch whenever sampling pauses, restarts, or migrates.
 * Only full software samples enter here, never intermediate hardware chunks.
 * max_elapsed rejects stale intervals and must be nonzero.
 */
struct ibs_rate_interrupt {
	uint64_t stamp, clock_hz, clock_epoch, active_epoch;
	unsigned cpu;
	bool valid;
};

static inline bool
ibs_rate_interrupt_observe(struct ibs_rate_interrupt *state, unsigned cpu,
    uint64_t now, uint64_t completed_weight, uint64_t clock_hz,
    uint64_t clock_epoch, uint64_t active_epoch, uint64_t max_elapsed,
    uint32_t sample_hz, uint64_t previous, uint64_t minimum, uint64_t maximum,
    uint64_t *next)
{
	uint64_t elapsed, candidate;
	bool same_window;

	if (clock_hz == 0 || sample_hz == 0 || completed_weight == 0 ||
	    max_elapsed == 0 || minimum == 0 || minimum > maximum ||
	    (minimum & 15) != 0 || (maximum & 15) != 0) {
		state->valid = false;
		return (false);
	}
	same_window = state->valid && state->cpu == cpu &&
	    state->clock_hz == clock_hz && state->clock_epoch == clock_epoch &&
	    state->active_epoch == active_epoch && now > state->stamp;
	elapsed = same_window ? now - state->stamp : 0;
	state->stamp = now;
	state->clock_hz = clock_hz;
	state->clock_epoch = clock_epoch;
	state->active_epoch = active_epoch;
	state->cpu = cpu;
	state->valid = true;
	if (!same_window || elapsed > max_elapsed)
		return (false);
	candidate = ibs_rate_adjust(previous, completed_weight, elapsed,
	    clock_hz, sample_hz, minimum, maximum);
	*next = ibs_rate_round(candidate, minimum, maximum);
	return (true);
}

/*
 * Private active-time bookkeeping for one sampling owner.  A caller must
 * serialize begin/stop against sample observation and never share this state
 * between threads.  Timestamps require a coherent, invariant clock snapshot.
 * A CPU or clock-generation change discards the observation; invariant TSC
 * alone does not prove that different CPUs have equal offsets.
 *
 * This is a building block for the unfinished frequency controller, not a
 * claim that Linux perf's wall-clock interrupt estimator has these semantics.
 */
struct ibs_rate_active_clock {
 uint64_t elapsed, start, last_wall, clock_hz, clock_epoch;
 unsigned cpu;
 bool running, configured;
};

static inline void
ibs_rate_active_reset(struct ibs_rate_active_clock *clock,
    struct ibs_rate_interrupt *observation)
{
 *clock = (struct ibs_rate_active_clock){0};
 observation->valid = false;
}

static inline bool
ibs_rate_active_begin(struct ibs_rate_active_clock *clock,
    struct ibs_rate_interrupt *observation, unsigned cpu, uint64_t now,
    uint64_t clock_hz, uint64_t clock_epoch)
{
 if (clock_hz == 0 || clock->running) {
  ibs_rate_active_reset(clock, observation);
  return (false);
 }
 if (clock->configured && (clock->cpu != cpu || clock->clock_hz != clock_hz ||
     clock->clock_epoch != clock_epoch || now < clock->last_wall))
  ibs_rate_active_reset(clock, observation);
 clock->cpu = cpu;
 clock->clock_hz = clock_hz;
 clock->clock_epoch = clock_epoch;
 clock->start = clock->last_wall = now;
 clock->configured = clock->running = true;
 return (true);
}

static inline bool
ibs_rate_active_read(struct ibs_rate_active_clock *clock,
    struct ibs_rate_interrupt *observation, unsigned cpu, uint64_t now,
    uint64_t clock_hz, uint64_t clock_epoch, uint64_t *elapsed)
{
 uint64_t delta;

 if (!clock->running || !clock->configured || clock_hz == 0 ||
     clock->cpu != cpu || clock->clock_hz != clock_hz ||
     clock->clock_epoch != clock_epoch || now < clock->last_wall ||
     now < clock->start) {
  ibs_rate_active_reset(clock, observation);
  return (false);
 }
 delta = now - clock->start;
 if (delta > UINT64_MAX - clock->elapsed) {
  ibs_rate_active_reset(clock, observation);
  return (false);
 }
 *elapsed = clock->elapsed + delta;
 clock->last_wall = now;
 return (true);
}

static inline bool
ibs_rate_active_end(struct ibs_rate_active_clock *clock,
    struct ibs_rate_interrupt *observation, unsigned cpu, uint64_t now,
    uint64_t clock_hz, uint64_t clock_epoch)
{
 uint64_t elapsed;

 if (!ibs_rate_active_read(clock, observation, cpu, now, clock_hz,
     clock_epoch, &elapsed))
  return (false);
 clock->elapsed = elapsed;
 clock->running = false;
 return (true);
}

/* Accumulated, unambiguous slices without a hardware completion. */
struct ibs_rate_sparse {
 uint64_t elapsed, events, candidate, period, clock_hz, clock_epoch;
 unsigned cpu;
 bool valid;
};

/* A CPU-local start snapshot, invalidated whenever a run becomes ambiguous. */
struct ibs_rate_sparse_slice {
 uint64_t elapsed, remaining, period, clock_hz, clock_epoch;
 unsigned cpu, sequence;
 bool valid;
};

/*
 * Accumulate active time only. A zero-event slice still contributes time.
 * Estimate at most once per 10 ms of active time to bound switch overhead.
 * The private candidate can be applied only at a validated stopped or
 * completed-sample boundary.
 */
static inline void
ibs_rate_sparse_add(struct ibs_rate_sparse *state, unsigned cpu,
    uint64_t clock_hz, uint64_t clock_epoch, uint64_t period,
    uint64_t elapsed, uint64_t events, uint32_t target_hz, uint64_t minimum)
{
 uint64_t threshold, previous;

 if (clock_hz == 0 || target_hz == 0 || minimum < IBS_FETCH_MIN_RATE ||
     minimum > IBS_SAMPLE_MAX_PERIOD || (minimum & 15) != 0 || period < minimum ||
     period > IBS_SAMPLE_MAX_PERIOD || (period & 15) != 0 || elapsed == 0) {
  *state = (struct ibs_rate_sparse){0};
  return;
 }
 if (!state->valid || state->cpu != cpu || state->clock_hz != clock_hz ||
     state->clock_epoch != clock_epoch || state->period != period)
  *state = (struct ibs_rate_sparse){ .cpu = cpu, .clock_hz = clock_hz,
      .clock_epoch = clock_epoch, .period = period, .valid = true };
 if (elapsed > UINT64_MAX - state->elapsed || events > UINT64_MAX - state->events) {
  *state = (struct ibs_rate_sparse){0};
  return;
 }
 state->elapsed += elapsed;
 state->events += events;
 threshold = clock_hz / 100;
 if (threshold == 0) threshold = 1;
 if (state->elapsed < threshold || state->events == 0)
  return;
 previous = state->candidate != 0 ? state->candidate : period;
 state->candidate = ibs_rate_round(ibs_rate_adjust(previous, state->events,
     state->elapsed, clock_hz, target_hz, minimum,
     IBS_SAMPLE_MAX_PERIOD), minimum, IBS_SAMPLE_MAX_PERIOD);
 state->events = state->elapsed = 0;
}

/* Saved with a target thread; a migration invalidates the clock on begin. */
struct ibs_rate_thread_state {
 struct ibs_rate_active_clock clock;
 struct ibs_rate_interrupt interrupt;
 struct ibs_rate_sparse sparse;
};

/* Linux perf resets an excessive remainder once it exceeds eight periods. */
static inline bool
ibs_rate_needs_rebase(uint64_t remaining, uint64_t proposed)
{

	return (proposed != 0 && proposed <= UINT64_MAX / 8 &&
	    remaining > proposed * 8);
}

/* Tick writer / same-CPU NMI reader; an odd sequence means in progress. */
struct ibs_rate_proposal {
	u_int sequence, progress_sequence;
	uint64_t period, source_period, active_epoch, clock_epoch, clock_hz, stamp;
};

/*
 * One CPU-local frequency observation window. The caller supplies coherent
 * event counts and a clock epoch that changes for every calibration change;
 * this helper does not read a clock or synchronize against an NMI.
 */
struct ibs_rate_observer {
	uint64_t stamp, events, clock_hz, clock_epoch, run_epoch;
	unsigned cpu;
	bool valid;
};

static inline bool
ibs_rate_observe(struct ibs_rate_observer *state, unsigned cpu, uint64_t now,
    uint64_t events, uint64_t clock_hz, uint64_t clock_epoch, uint64_t run_epoch,
    uint32_t sample_hz, uint64_t previous, uint64_t minimum, uint64_t maximum,
    uint64_t *next)
{
	uint64_t candidate;

	if (clock_hz == 0 || sample_hz == 0 || minimum == 0 || minimum > maximum ||
	    (minimum & 15) != 0 || (maximum & 15) != 0) {
		state->valid = false;
		return (false);
	}
	if (!state->valid || state->cpu != cpu || state->clock_hz != clock_hz ||
	    state->clock_epoch != clock_epoch || state->run_epoch != run_epoch ||
	    now < state->stamp ||
	    events < state->events) {
		state->stamp = now;
		state->events = events;
		state->clock_hz = clock_hz;
		state->clock_epoch = clock_epoch;
		state->run_epoch = run_epoch;
		state->cpu = cpu;
		state->valid = true;
		return (false);
	}
	/* Accumulate sparse observations until both elapsed time and events exist. */
	if (now == state->stamp || events == state->events)
		return (false);
	candidate = ibs_rate_adjust(previous, events - state->events,
	    now - state->stamp, clock_hz, sample_hz, minimum, maximum);
	state->stamp = now;
	state->events = events;
	*next = ibs_rate_round(candidate, minimum, maximum);
	return (true);
}

/*
 * Plan the next hardware interval from a signed software remainder.  A
 * completed software interval returns 1; an intermediate interval returns 0.
 * Invalid bounds return -1 without changing either output.  Keep software
 * periods within half the signed range so adding a positive residual below
 * minimum cannot overflow.  The caller serializes count updates and owns the
 * last software sample weight; this helper neither reads nor writes hardware.
 */
static inline int
ibs_period_plan(int64_t *remaining, uint64_t period, uint64_t minimum,
    uint64_t maximum, uint64_t *hardware)
{
	int64_t left;
	uint64_t next;
	int sample;

	if (minimum == 0 || minimum > maximum ||
	    maximum > INT64_MAX / 2 || period < minimum ||
	    period > INT64_MAX / 2 || (minimum & 15) != 0 ||
	    (maximum & 15) != 0)
		return (-1);
	left = *remaining;
	sample = left < (int64_t)minimum;
	if (sample) {
		/* Drop excessive debt, otherwise carry the residual forward. */
		if (left <= -(int64_t)period)
			left = (int64_t)period;
		else
			left += (int64_t)period;
	}
	next = (uint64_t)left;
	if (next > maximum) {
		/* Leave a full final interval instead of a very short tail. */
		next -= maximum;
		if (next > maximum)
			next = maximum;
		if (next < minimum)
			next = minimum;
	}
	if (next < minimum)
		next = minimum;
	/* IBS MaxCnt represents multiples of sixteen events. */
	*hardware = next & ~(uint64_t)15;
	*remaining = left;
	return (sample);
}

#endif
