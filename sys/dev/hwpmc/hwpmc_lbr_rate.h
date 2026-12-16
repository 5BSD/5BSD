/* SPDX-License-Identifier: BSD-2-Clause */
#ifndef _DEV_HWPMC_LBR_RATE_H_
#define _DEV_HWPMC_LBR_RATE_H_

/* CPU-local active interval and accumulated stopped-thread history. */
struct amd_lbr_rate_window {
 uint64_t stamp, remaining, period, clock_hz, clock_epoch;
 uint64_t elapsed, events, candidate;
 unsigned cpu, sequence;
 bool valid;
};

#endif
