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

/* Support for the AMD IBS */

#include <sys/param.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mutex.h>
#include <sys/pcpu.h>
#include <sys/priv.h>
#include <sys/proc.h>
#include <sys/pmc.h>
#include <sys/pmckern.h>
#include <sys/pmclog.h>
#include <machine/atomic.h>
#include <dev/hwpmc/hwpmc_loss_runtime.h>
#include <sys/smp.h>
#include <sys/sysctl.h>
#include <sys/systm.h>

#define	EXTERR_CATEGORY	EXTERR_CAT_HWPMC_IBS
#include <sys/exterrvar.h>

#include <machine/clock.h>
#include <machine/cpu.h>
#include <machine/cpufunc.h>
#include <machine/md_var.h>
#include <machine/specialreg.h>
#include <x86/x86_var.h>

#include <dev/hwpmc/hwpmc_ibs_rate.h>

#define	IBS_RESTART_WAIT_US	50 /* Pending IbsDis sample at restart */
#define	IBS_NMI_CREDIT_MAX	2  /* Max owed IBS NMIs per CPU */

/* Preserve the size of the machine-dependent allocation union. */
_Static_assert(sizeof(struct pmc_md_ibs_op_pmcallocate) <=
    sizeof(((struct pmc_op_pmcallocate *)0)->pm_md),
    "IBS allocation extension exceeds existing union");

/* AMD IBS PMCs */
struct ibs_descr {
	struct pmc_descr pm_descr;  /* "base class" */
};

/*
 * Globals
 */
static uint64_t ibs_features;
static uint64_t ibs_fetch_allowed_mask;
static uint64_t ibs_op_allowed_mask;
static uint64_t ibs_fetch_ctl2_allowed_mask;
static uint64_t ibs_op_ctl2_allowed_mask;
static bool ibs_fetch_ctl2_supported;
static bool ibs_op_ctl2_supported;
static bool ibs_fetch_reset_toggle;
static bool ibs_legacy_count_clear;
static bool ibs_fetch_ignore_zero_rip;

static uint64_t ibs_fetch_extra_mask;
static uint64_t ibs_fetch_ctl2_extra_mask;
static uint64_t ibs_op_extra_mask;
static uint64_t ibs_op_ctl2_extra_mask;

SYSCTL_DECL(_kern_hwpmc);
static u_int ibs_max_samples_per_tick = 100;
static u_long ibs_throttles;
static u_long ibs_unattributed_completions;
SYSCTL_UINT(_kern_hwpmc, OID_AUTO, ibs_max_samples_per_tick, CTLFLAG_RDTUN,
    &ibs_max_samples_per_tick, 0,
    "Maximum IBS interrupts per unit per CPU per tick (zero treated as one)");
SYSCTL_ULONG(_kern_hwpmc, OID_AUTO, ibs_throttles, CTLFLAG_RD,
    &ibs_throttles, 0, "IBS interrupt-rate throttle transitions");
SYSCTL_ULONG(_kern_hwpmc, OID_AUTO, ibs_unattributed_completions, CTLFLAG_RD,
    &ibs_unattributed_completions, 0,
    "Stopped IBS completions without a safely attributable owner");
SYSCTL_INT(_kern_hwpmc, OID_AUTO, ibs_frequency_version, CTLFLAG_RD,
    (int *)NULL, 1, "Adaptive IBS frequency allocation ABI version");
#ifdef __amd64__
#define IBS_SOFTWARE_FILTER_SUPPORTED 1
#else
#define IBS_SOFTWARE_FILTER_SUPPORTED 0
#endif
SYSCTL_INT(_kern_hwpmc, OID_AUTO, ibs_software_filter, CTLFLAG_RD,
    (int *)NULL, IBS_SOFTWARE_FILTER_SUPPORTED,
    "IBS sampled-address software privilege filtering");

SYSCTL_U64(_kern_hwpmc, OID_AUTO, ibs_fetch_extra_mask, CTLFLAG_RDTUN,
    &ibs_fetch_extra_mask, 0,
    "Extra allowed bits in the IBS fetch control MSR (override; default 0)");

SYSCTL_U64(_kern_hwpmc, OID_AUTO, ibs_fetch_ctl2_extra_mask, CTLFLAG_RDTUN,
    &ibs_fetch_ctl2_extra_mask, 0,
    "Extra allowed bits in the IBS fetch control 2 MSR (override; default 0)");

SYSCTL_U64(_kern_hwpmc, OID_AUTO, ibs_op_extra_mask, CTLFLAG_RDTUN,
    &ibs_op_extra_mask, 0,
    "Extra allowed bits in the IBS op control MSR (override; default 0)");

SYSCTL_U64(_kern_hwpmc, OID_AUTO, ibs_op_ctl2_extra_mask, CTLFLAG_RDTUN,
    &ibs_op_ctl2_extra_mask, 0,
    "Extra allowed bits in the IBS op control 2 MSR (override; default 0)");

/*
 * Per-processor information
 */

struct ibs_cpu {
	u_int		pc_status[IBS_NPMCS];
	u_int		pc_stop_pending[IBS_NPMCS];
	u_int		pc_rate_tick[IBS_NPMCS];
	u_int		pc_rate_count[IBS_NPMCS];
	u_int		pc_throttled[IBS_NPMCS];
	u_int		pc_stop_valid[IBS_NPMCS];
	/* CPU-local NMI sequence; survives owner reconfiguration. */
	u_int		pc_stop_seq[IBS_NPMCS];
	/* Non-owning; cleared before the configured PMC pointer can change. */
	uintptr_t	pc_stop_owner[IBS_NPMCS];
	uint64_t	pc_remaining[IBS_NPMCS];
	uint64_t	pc_period[IBS_NPMCS];
	uint64_t	pc_soft_period[IBS_NPMCS], pc_soft_remaining[IBS_NPMCS];
	uint64_t	pc_next_period[IBS_NPMCS];
	u_int		pc_progress_seq[IBS_NPMCS], pc_progress_ready[IBS_NPMCS];
	uint64_t	pc_progress_base[IBS_NPMCS], pc_progress_preload[IBS_NPMCS];
	uint64_t	pc_progress_epoch[IBS_NPMCS];
	struct ibs_rate_interrupt pc_rate_interrupt[IBS_NPMCS];
	struct ibs_rate_active_clock pc_rate_clock[IBS_NPMCS];
	struct ibs_rate_sparse pc_rate_sparse[IBS_NPMCS];
	struct ibs_rate_sparse_slice pc_rate_slice[IBS_NPMCS];
	struct ibs_rate_observer pc_rate_observer[IBS_NPMCS];
	struct ibs_rate_proposal pc_rate_proposal[IBS_NPMCS];
	uint64_t	pc_rate_tick_candidate[IBS_NPMCS];
	u_int		pc_rate_tick_sequence[IBS_NPMCS];
	bool		pc_rate_tick_rebase[IBS_NPMCS];
	uint64_t	pc_rate_active_epoch[IBS_NPMCS];
	int		pc_nmi_credit;	/* owed NMIs already serviced */
	struct pmc_hw	pc_ibspmcs[IBS_NPMCS];
};
static struct ibs_cpu **ibs_pcpu;

static void
ibs_init_policy(void)
{

	ibs_fetch_allowed_mask = IBS_FETCH_ALLOWED_MASK_BASE;
	ibs_fetch_ctl2_allowed_mask = 0;

	ibs_op_allowed_mask = IBS_OP_CTL_MAXCNTBASEMASK;
	ibs_op_ctl2_allowed_mask = 0;

	if ((ibs_features & CPUID_IBSID_ZEN4IBSEXTENSIONS) != 0)
		ibs_fetch_allowed_mask |= IBS_FETCH_CTL_L3MISSONLY;

	if ((ibs_features & CPUID_IBSID_OPCNT) != 0)
		ibs_op_allowed_mask |= IBS_OP_CTL_COUNTERCONTROL;

	if ((ibs_features & CPUID_IBSID_OPCNTEXT) != 0)
		ibs_op_allowed_mask |= IBS_OP_CTL_MAXCNTEXTMASK;

	if ((ibs_features & CPUID_IBSID_ZEN4IBSEXTENSIONS) != 0)
		ibs_op_allowed_mask |= IBS_OP_CTL_L3MISSONLY;

	if ((ibs_features & CPUID_IBSID_FETCHLATFILTERING) != 0)
		ibs_fetch_ctl2_allowed_mask |= IBS_FETCH_CTL2_LATFILTERMASK;

	if ((ibs_features & CPUID_IBSID_STRMSTANDRMTSOCKET) != 0)
		ibs_op_ctl2_allowed_mask |= IBS_OP_CTL2_STRMSTFILTER;

	if ((ibs_features & CPUID_IBSID_IBSDIS) != 0) {
		ibs_fetch_ctl2_supported = true;
		ibs_op_ctl2_supported = true;
	}

	/*
	 * ctl2 MSRs only exist on Zen 6; writing them on older silicon
	 * would #GP.
	 */
	if (!ibs_fetch_ctl2_supported)
		ibs_fetch_ctl2_supported = (ibs_fetch_ctl2_allowed_mask != 0);
	if (!ibs_op_ctl2_supported)
		ibs_op_ctl2_supported = (ibs_op_ctl2_allowed_mask != 0);
}

static int
ibs_validate_fetch_config(uint64_t config)
{
	uint64_t allowed_mask;

	allowed_mask = ibs_fetch_allowed_mask | ibs_fetch_extra_mask;
	if ((config & ~allowed_mask) != 0) {
		return (EXTERROR(EINVAL,
		    "IBS fetch ctl config 0x%jx has bits outside allowed mask"
		    " 0x%jx", (uintmax_t)config, (uintmax_t)allowed_mask));
	}

	return (0);
}

static int
ibs_validate_op_config(uint64_t config)
{
	uint64_t allowed_mask;

	allowed_mask = ibs_op_allowed_mask;

	if ((config & IBS_OP_CTL_LATFLTEN) != 0) {
		if ((ibs_features & CPUID_IBSID_IBSLOADLATENCYFILT) == 0)
			return (EXTERROR(EINVAL,
			    "IBS op load-latency filter is not supported"));
		/*
		 * Zen 6 decouples L3MISSONLY from load-latency filtering
		 * (AMD pub 69205); enforce the pairing only on older parts.
		 */
		if ((ibs_features & CPUID_IBSID_IBSDIS) == 0 &&
		    (config & IBS_OP_CTL_L3MISSONLY) == 0)
			return (EXTERROR(EINVAL,
			    "IBS op load-latency filter requires l3miss"));

		allowed_mask |= IBS_OP_CTL_LDLATMASK | IBS_OP_CTL_L3MISSONLY;
	}

	allowed_mask |= ibs_op_extra_mask;

	if ((config & ~allowed_mask) != 0) {
		return (EXTERROR(EINVAL,
		    "IBS op ctl config 0x%jx has bits outside allowed mask"
		    " 0x%jx", (uintmax_t)config, (uintmax_t)allowed_mask));
	}

	return (0);
}

static int
ibs_validate_fetch_ctl2_config(uint64_t config)
{
	uint64_t allowed_mask;

	if (config == 0)
		return (0);

	if (!ibs_fetch_ctl2_supported)
		return (EXTERROR(EINVAL,
		    "IBS fetch ctl2 features are not supported on this CPU"));

	allowed_mask = ibs_fetch_ctl2_allowed_mask | ibs_fetch_ctl2_extra_mask;

	if ((config & ~allowed_mask) != 0) {
		return (EXTERROR(EINVAL,
		    "IBS fetch ctl2 config 0x%jx has bits outside allowed"
		    " mask 0x%jx", (uintmax_t)config, (uintmax_t)allowed_mask));
	}

	return (0);
}

static int
ibs_validate_op_ctl2_config(uint64_t config)
{
	uint64_t allowed_mask;

	if (config == 0)
		return (0);

	if (!ibs_op_ctl2_supported)
		return (EXTERROR(EINVAL,
		    "IBS op ctl2 features are not supported on this CPU"));

	allowed_mask = ibs_op_ctl2_allowed_mask | ibs_op_ctl2_extra_mask;

	if ((config & ~allowed_mask) != 0) {
		return (EXTERROR(EINVAL,
		    "IBS op ctl2 config 0x%jx has bits outside allowed mask"
		    " 0x%jx", (uintmax_t)config, (uintmax_t)allowed_mask));
	}

	return (0);
}

static int
ibs_validate_pmc_config(int ri, uint64_t config, uint64_t config2)
{
	int error;

	switch (ri) {
	case IBS_PMC_FETCH:
		error = ibs_validate_fetch_config(config);
		if (error != 0)
			return (error);
		return (ibs_validate_fetch_ctl2_config(config2));
	case IBS_PMC_OP:
		error = ibs_validate_op_config(config);
		if (error != 0)
			return (error);
		return (ibs_validate_op_ctl2_config(config2));
	default:
		return (EXTERROR(EINVAL, "Unsupported IBS PMC type %ju",
		    (uintmax_t)ri));
	}
}

/*
 * Retrieve a configured PMC pointer from hardware state.
 */
static int
ibs_get_config(int cpu, int ri, struct pmc **ppm)
{

	*ppm = ibs_pcpu[cpu]->pc_ibspmcs[ri].phw_pmc;

	return (0);
}

static int ibs_validate_period(int, uint64_t, uint64_t, uint64_t);

/*
 * Check if a given PMC allocation is feasible.
 */
static int
ibs_allocate_pmc(int cpu __unused, int ri, struct pmc *pm,
    const struct pmc_op_pmcallocate *a)
{
	uint64_t caps, config, config2, clock_hz, clock_epoch;
	bool clock_ready;
	int error;

	KASSERT(ri >= 0 && ri < IBS_NPMCS,
	    ("[ibs,%d] illegal row index %d", __LINE__, ri));

	/* Row discriminators; the allocation loop probes every row. */
	if (a->pm_class != PMC_CLASS_IBS)
		return (EINVAL);
	if (a->pm_md.pm_ibs.ibs_type != ri)
		return (EINVAL);

	if (pmc_multipart_capacity() < (ri == IBS_PMC_FETCH ?
	    PMC_MPIDX_FETCH_MAX : PMC_MPIDX_OP_MAX))
		return (EXTERROR(EOPNOTSUPP, "hwpmc callchaindepth too small for IBS"));

	clock_ready = false;
	if ((a->pm_md.pm_ibs.ibs_flag & IBS_FLAG_FREQUENCY) != 0)
		clock_ready = tsc_frequency_snapshot(&clock_hz, &clock_epoch);
	error = ibs_frequency_validate(a->pm_md.pm_ibs.ibs_flag,
	    a->pm_md.pm_ibs.ibs_target_hz, ri, ibs_features,
	    tsc_is_invariant != 0, clock_ready);
	if (error != 0)
		return (error);
	if ((a->pm_md.pm_ibs.ibs_flag & IBS_FLAG_SW_FILTER) != 0) {
		/* Address bit 63 distinguishes domains only in the amd64 ABI. */
		if (!IBS_SOFTWARE_FILTER_SUPPORTED)
			return (EOPNOTSUPP);
		/* Software filtering does not reduce the hardware capture domain. */
		error = priv_check(curthread, PRIV_PMC_SYSTEM);
		if (error != 0)
			return (error);
	}
	pm->pm_md.pm_ibs.ibs_flag = a->pm_md.pm_ibs.ibs_flag;
	pm->pm_md.pm_ibs.ibs_target_hz = 0;
	pm->pm_md.pm_ibs.ibs_min_period = MAX((uint64_t)IBS_FETCH_MIN_RATE,
	    roundup2((uint64_t)pmc_get_mincount(), 16));
	if ((a->pm_md.pm_ibs.ibs_flag & IBS_FLAG_FREQUENCY) != 0) {
		pm->pm_md.pm_ibs.ibs_flag |= IBS_RATE_TRACK_INTERNAL;
		pm->pm_md.pm_ibs.ibs_target_hz = a->pm_md.pm_ibs.ibs_target_hz;
	}
	caps = pm->pm_caps;

	PMCDBG2(MDP, ALL, 1, "ibs-allocate ri=%d caps=0x%x", ri, caps);

	if ((ibs_features & CPUID_IBSID_ADDRBIT63FILTERING) != 0 ||
	    (a->pm_md.pm_ibs.ibs_flag & IBS_FLAG_SW_FILTER) != 0) {
		if ((caps & (PMC_CAP_USER | PMC_CAP_SYSTEM)) == 0)
			return (EXTERROR(EINVAL,
			    "IBS requires at least USER or SYSTEM capability"));
	} else {
		if ((caps & PMC_CAP_SYSTEM) == 0)
			return (EXTERROR(EINVAL,
			    "IBS requires SYSTEM capability"));
		if ((caps & PMC_CAP_USER) != 0)
			return (EXTERROR(EINVAL,
			    "IBS USER filtering requires Zen 6 addr63 support"));
	}

	if (!PMC_IS_SAMPLING_MODE(a->pm_mode))
		return (EXTERROR(EINVAL, "IBS only supports sampling mode"));

	config = a->pm_md.pm_ibs.ibs_ctl;
	config2 = a->pm_md.pm_ibs.ibs_ctl2;
	error = ibs_validate_pmc_config(ri, config, config2);
	if (error != 0)
		return (error);
	error = ibs_validate_period(ri, config, a->pm_count,
	    pm->pm_sc.pm_reloadcount);
	if (error != 0)
		return (EXTERROR(error,
		    "IBS software interval must be supported, with matching hardware "
		    "encoding, and agree with the "
		    "requested count and kernel minimum-count policy"));
	pm->pm_md.pm_ibs.ibs_ctl = config;
	pm->pm_md.pm_ibs.ibs_ctl2 = config2;

	if ((ibs_features & CPUID_IBSID_ADDRBIT63FILTERING) != 0) {
		if ((caps & PMC_CAP_USER) != 0 &&
		    (caps & PMC_CAP_SYSTEM) == 0) {
			if (ri == IBS_PMC_FETCH)
				pm->pm_md.pm_ibs.ibs_ctl2 |=
				    IBS_FETCH_CTL2_EXCLADDR63EQ1;
			else
				pm->pm_md.pm_ibs.ibs_ctl2 |=
				    IBS_OP_CTL2_EXCLRIP63EQ1;
		} else if ((caps & PMC_CAP_SYSTEM) != 0 &&
		    (caps & PMC_CAP_USER) == 0) {
			if (ri == IBS_PMC_FETCH)
				pm->pm_md.pm_ibs.ibs_ctl2 |=
				    IBS_FETCH_CTL2_EXCLADDR63EQ0;
			else
				pm->pm_md.pm_ibs.ibs_ctl2 |=
				    IBS_OP_CTL2_EXCLRIP63EQ0;
		}
	}

	PMCDBG3(MDP, ALL, 2,
	    "ibs-allocate ri=%d -> config=0x%jx config2=0x%jx", ri,
	    config, config2);

	return (0);
}

/*
 * Report final sampling statistics after MI has made the PMC quiescent.
 */
static uint64_t ibs_rate_total(const struct pmc *pm);

static int
ibs_release_pmc(int cpu, int ri, struct pmc *pmc)
{
	struct pmc_hw *phw __diagused;

	KASSERT(cpu >= 0 && cpu < pmc_cpu_max(),
	    ("[ibs,%d] illegal CPU value %d", __LINE__, cpu));
	KASSERT(ri >= 0 && ri < IBS_NPMCS,
	    ("[ibs,%d] illegal row-index %d", __LINE__, ri));

	PMCDBG1(MDP, ALL, 1, "ibs-release ri=%d", ri);

	phw = &ibs_pcpu[cpu]->pc_ibspmcs[ri];

	KASSERT(phw->phw_pmc == NULL,
	    ("[ibs,%d] PHW pmc %p non-NULL", __LINE__, phw->phw_pmc));

	pmclog_process_sample_stats(pmc, ibs_rate_total(pmc));
	return (0);
}

#include <dev/hwpmc/hwpmc_ibs_runtime.h>

/*
 * Describe a PMC.
 */
static int
ibs_describe(int cpu, int ri, struct pmc_info *pi, struct pmc **ppmc)
{
	struct pmc_hw *phw;

	KASSERT(cpu >= 0 && cpu < pmc_cpu_max(),
	    ("[ibs,%d] illegal CPU %d", __LINE__, cpu));
	KASSERT(ri >= 0 && ri < IBS_NPMCS,
	    ("[ibs,%d] row-index %d out of range", __LINE__, ri));

	phw = &ibs_pcpu[cpu]->pc_ibspmcs[ri];

	if (ri == IBS_PMC_FETCH) {
		strlcpy(pi->pm_name, "IBS-FETCH", sizeof(pi->pm_name));
		pi->pm_class = PMC_CLASS_IBS;
		pi->pm_enabled = true;
		*ppmc          = phw->phw_pmc;
	} else {
		strlcpy(pi->pm_name, "IBS-OP", sizeof(pi->pm_name));
		pi->pm_class = PMC_CLASS_IBS;
		pi->pm_enabled = true;
		*ppmc          = phw->phw_pmc;
	}

	return (0);
}

/*
 * Processor-dependent initialization.
 */
static int
ibs_pcpu_init(struct pmc_mdep *md, int cpu)
{
	struct ibs_cpu *pac;
	struct pmc_cpu *pc;
	struct pmc_hw  *phw;
	int first_ri, n;

	KASSERT(cpu >= 0 && cpu < pmc_cpu_max(),
	    ("[ibs,%d] insane cpu number %d", __LINE__, cpu));

	PMCDBG1(MDP, INI, 1, "ibs-init cpu=%d", cpu);

	ibs_pcpu[cpu] = pac = malloc(sizeof(struct ibs_cpu), M_PMC,
	    M_WAITOK | M_ZERO);

	/*
	 * Set the content of the hardware descriptors to a known
	 * state and initialize pointers in the MI per-cpu descriptor.
	 */
	pc = pmc_pcpu[cpu];
	first_ri = md->pmd_classdep[PMC_MDEP_CLASS_INDEX_IBS].pcd_ri;

	KASSERT(pc != NULL, ("[ibs,%d] NULL per-cpu pointer", __LINE__));

	for (n = 0, phw = pac->pc_ibspmcs; n < IBS_NPMCS; n++, phw++) {
		phw->phw_state = PMC_PHW_FLAG_IS_ENABLED |
		    PMC_PHW_CPU_TO_STATE(cpu) | PMC_PHW_INDEX_TO_STATE(n);
		phw->phw_pmc = NULL;
		pc->pc_hwpmcs[n + first_ri] = phw;
	}

	return (0);
}

/*
 * Processor-dependent cleanup prior to the KLD being unloaded.
 */
static int
ibs_pcpu_fini(struct pmc_mdep *md, int cpu)
{
	struct ibs_cpu *pac;
	struct pmc_cpu *pc;
	int first_ri, i;

	KASSERT(cpu >= 0 && cpu < pmc_cpu_max(),
	    ("[ibs,%d] insane cpu number (%d)", __LINE__, cpu));

	PMCDBG1(MDP, INI, 1, "ibs-cleanup cpu=%d", cpu);

	/*
	 * Turn off IBS.
	 */
	wrmsr(IBS_FETCH_CTL, 0);
	wrmsr(IBS_OP_CTL, 0);
	if (ibs_fetch_ctl2_supported)
		wrmsr(IBS_FETCH_CTL2, 0);
	if (ibs_op_ctl2_supported)
		wrmsr(IBS_OP_CTL2, 0);

	/*
	 * Free up allocated space.
	 */
	if ((pac = ibs_pcpu[cpu]) == NULL)
		return (0);

	ibs_pcpu[cpu] = NULL;

	pc = pmc_pcpu[cpu];
	KASSERT(pc != NULL, ("[ibs,%d] NULL per-cpu state", __LINE__));

	first_ri = md->pmd_classdep[PMC_MDEP_CLASS_INDEX_IBS].pcd_ri;

	/*
	 * Reset pointers in the MI 'per-cpu' state.
	 */
	for (i = 0; i < IBS_NPMCS; i++)
		pc->pc_hwpmcs[i + first_ri] = NULL;

	free(pac, M_PMC);

	return (0);
}

/*
 * Initialize ourselves.
 */
int
pmc_ibs_initialize(struct pmc_mdep *pmc_mdep, int ncpus)
{
	u_int regs[4];
	struct pmc_classdep *pcd;

	/*
	 * Allocate space for pointers to PMC HW descriptors and for
	 * the MDEP structure used by MI code.
	 */
	ibs_pcpu = malloc(sizeof(struct ibs_cpu *) * pmc_cpu_max(), M_PMC,
	    M_WAITOK | M_ZERO);

	/* Initialize AMD IBS handling. */
	pcd = &pmc_mdep->pmd_classdep[PMC_MDEP_CLASS_INDEX_IBS];

	pcd->pcd_caps		= IBS_PMC_CAPS;
	pcd->pcd_class		= PMC_CLASS_IBS;
	pcd->pcd_num		= IBS_NPMCS;
	pcd->pcd_ri		= pmc_mdep->pmd_npmc;
	pcd->pcd_width		= 0;
	pcd->pcd_thread_extra_size = sizeof(struct ibs_rate_thread_state);
	pcd->pcd_save_thread_extra = ibs_save_thread_extra;
	pcd->pcd_restore_thread_extra = ibs_restore_thread_extra;

	pcd->pcd_allocate_pmc	= ibs_allocate_pmc;
	pcd->pcd_config_pmc	= ibs_config_pmc;
	pcd->pcd_describe	= ibs_describe;
	pcd->pcd_get_config	= ibs_get_config;
	pcd->pcd_pcpu_fini	= ibs_pcpu_fini;
	pcd->pcd_pcpu_init	= ibs_pcpu_init;
	pcd->pcd_release_pmc	= ibs_release_pmc;
	pcd->pcd_start_pmc	= ibs_start_pmc;
	pcd->pcd_stop_pmc	= ibs_stop_pmc;
	pcd->pcd_process_samples = ibs_process_samples;
	pcd->pcd_read_pmc	= ibs_read_pmc;
	pcd->pcd_write_pmc	= ibs_write_pmc;
	pcd->pcd_read_sampling	= ibs_read_sampling_state;
	pcd->pcd_write_sampling	= ibs_write_sampling_state;
	pcd->pcd_set_period	= ibs_set_period;

	pmc_mdep->pmd_npmc	+= IBS_NPMCS;

	if (cpu_exthigh >= CPUID_IBSID) {
		do_cpuid(CPUID_IBSID, regs);
		ibs_features = regs[0];
		if ((ibs_features & CPUID_IBSID_IBSFFV) == 0)
			ibs_features = 0;
	} else {
		ibs_features = 0;
	}

	ibs_legacy_count_clear = CPUID_TO_FAMILY(cpu_id) == 0x10;
	ibs_fetch_reset_toggle = CPUID_TO_FAMILY(cpu_id) >= 0x16 &&
	    CPUID_TO_FAMILY(cpu_id) <= 0x18;
	ibs_fetch_ignore_zero_rip = CPUID_TO_FAMILY(cpu_id) == 0x19 &&
	    CPUID_TO_MODEL(cpu_id) < 0x10;
	ibs_init_policy();

	PMCDBG0(MDP, INI, 0, "ibs-initialize");

	return (0);
}

/*
 * Finalization code for AMD CPUs.
 */
void
pmc_ibs_finalize(struct pmc_mdep *md)
{
	PMCDBG0(MDP, INI, 1, "ibs-finalize");

	/* Safe even if the IBS class was skipped at initialize time. */
	if (ibs_pcpu == NULL)
		return;

	for (int i = 0; i < pmc_cpu_max(); i++)
		KASSERT(ibs_pcpu[i] == NULL,
		    ("[ibs,%d] non-null pcpu cpu %d", __LINE__, i));

	free(ibs_pcpu, M_PMC);
	ibs_pcpu = NULL;
}
