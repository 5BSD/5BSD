/* SPDX-License-Identifier: BSD-2-Clause */
/* Private implementation, also compiled by the inert MSR fixture. */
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
