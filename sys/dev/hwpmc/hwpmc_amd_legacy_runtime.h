/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2003-2008 Joseph Koshy
 * Copyright (c) 2007 The FreeBSD Foundation
 * All rights reserved.
 *
 * Portions of this software were developed by A. Joseph Koshy under
 * sponsorship from the FreeBSD Foundation and Google, Inc.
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
/* Legacy AMD core and IBS share the NMI; tested with inert hardware. */
#ifndef _DEV_HWPMC_AMD_LEGACY_RUNTIME_H_
#define _DEV_HWPMC_AMD_LEGACY_RUNTIME_H_

static int
amd_intr(struct trapframe *tf)
{
	struct amd_cpu *pac;
	struct pmc *pm;
	pmc_value_t v;
	uint64_t config, evsel, perfctr;
	uint32_t active = 0, count = 0;
	int i, error, retval, cpu, ibs_handled;

	cpu = curcpu;
	KASSERT(cpu >= 0 && cpu < pmc_cpu_max(),
	    ("[amd,%d] out of range CPU %d", __LINE__, cpu));

	PMCDBG3(MDP, INT, 1, "cpu=%d tf=%p um=%d", cpu, tf, TRAPF_USERMODE(tf));

	retval = 0;

	pac = amd_pcpu[cpu];

	ibs_handled = pmc_ibs_intr(tf);

	/*
	 * look for all PMCs that have interrupted:
	 * - look for a running, sampling PMC which has overflowed
	 *   and which has a valid 'struct pmc' association
	 *
	 * If found, we call a helper to process the interrupt.
	 *
	 * PMCs interrupting at the same time are collapsed into
	 * a single interrupt. Check all the valid pmcs for
	 * overflow.
	 */
	for (i = 0; i < amd_npmcs; i++) {
		if (amd_pmcdesc[i].pm_subclass != PMC_AMD_SUB_CLASS_CORE)
		    break;

		if ((pm = pac->pc_amdpmcs[i].phw_pmc) == NULL ||
		    !PMC_IS_SAMPLING_MODE(PMC_TO_MODE(pm))) {
			continue;
		}

		/* Consider pmc with valid handle as active */
		active++;

		if (!AMD_PMC_HAS_OVERFLOWED(i))
			continue;

		retval = 1;	/* Found an interrupting PMC. */

		if (pm->pm_state != PMC_STATE_RUNNING)
			continue;

		/* Stop the PMC, reload count. */
		evsel   = amd_pmcdesc[i].pm_evsel;
		perfctr = amd_pmcdesc[i].pm_perfctr;
		v       = pm->pm_sc.pm_reloadcount;
		config  = rdmsr(evsel);


		if (amd_pmcdesc[i].pm_subclass == PMC_AMD_SUB_CLASS_UMC) {
			KASSERT((config & ~AMD_PMC_UMC_ENABLE) ==
			    (pm->pm_md.pm_amd.pm_amd_evsel & ~AMD_PMC_UMC_ENABLE),
			    ("[amd,%d] config mismatch reg=0x%jx pm=0x%jx", __LINE__,
			    (uintmax_t)config, (uintmax_t)pm->pm_md.pm_amd.pm_amd_evsel));

			wrmsr(evsel, config & ~AMD_PMC_UMC_ENABLE);
		} else {
			KASSERT((config & ~AMD_PMC_ENABLE) ==
			    (pm->pm_md.pm_amd.pm_amd_evsel & ~AMD_PMC_ENABLE),
			    ("[amd,%d] config mismatch reg=0x%jx pm=0x%jx", __LINE__,
			    (uintmax_t)config, (uintmax_t)pm->pm_md.pm_amd.pm_amd_evsel));

			wrmsr(evsel, config & ~AMD_PMC_ENABLE);
		}
		wrmsr(perfctr, AMD_RELOAD_COUNT_TO_PERFCTR_VALUE(v));

		/* Restart the counter if logging succeeded. */
		error = pmc_process_interrupt(PMC_HR, pm, tf);
		if (error == 0)
			wrmsr(evsel, config);
	}

	/*
	 * Due to NMI latency, there can be a scenario in which
	 * multiple pmcs gets serviced in an earlier NMI and we
	 * do not find an overflow in the subsequent NMI.
	 *
	 * For such cases we keep a per-cpu count of active NMIs
	 * and compare it with min(active pmcs, 2) to determine
	 * if this NMI was for a pmc overflow which was serviced
	 * in an earlier request or should be ignored.
	 */
	if (retval) {
		DPCPU_SET(nmi_counter, min(2, active));
	} else if (!ibs_handled) {
		if ((count = DPCPU_GET(nmi_counter))) {
			retval = 1;
			DPCPU_SET(nmi_counter, --count);
		}
	}

	retval |= ibs_handled;
	if (retval)
		counter_u64_add(pmc_stats.pm_intr_processed, 1);
	else
		counter_u64_add(pmc_stats.pm_intr_ignored, 1);

	PMCDBG1(MDP, INT, 2, "retval=%d", retval);
	return (retval);
}

#endif
