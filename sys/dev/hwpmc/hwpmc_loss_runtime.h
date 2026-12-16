/* SPDX-License-Identifier: BSD-2-Clause */
/* Sticky loss bits may be set from NMI and sample-draining contexts. */
#ifndef _DEV_HWPMC_LOSS_RUNTIME_H_
#define _DEV_HWPMC_LOSS_RUNTIME_H_
#define PMC_SAMPLE_LOST 0x01U
#define PMC_SAMPLE_GAP 0x02U
#define PMC_SAMPLE_STOP_GAP 0x04U

static inline void
pmc_sample_loss_mark(struct pmc *pm, unsigned int cpu)
{
	atomic_set_int(&pm->pm_pcpu_state[cpu].pps_sample_lost, PMC_SAMPLE_LOST);
}

static inline void
pmc_sample_gap_mark(struct pmc *pm, unsigned int cpu)
{
	atomic_set_int(&pm->pm_pcpu_state[cpu].pps_sample_lost, PMC_SAMPLE_GAP);
}

static inline void
pmc_sample_stop_gap_mark(struct pmc *pm, unsigned int cpu)
{
	atomic_set_int(&pm->pm_pcpu_state[cpu].pps_sample_lost, PMC_SAMPLE_STOP_GAP);
}

/* Called only once hardware and the sample references have drained. */
static inline void
pmc_sample_loss_report(struct pmc *pm, unsigned int ncpu)
{
	struct pmc_owner *po = pm->pm_owner;
	unsigned int flags = 0, reasons = 0;

	if (po == NULL || (po->po_flags & (PMC_PO_OWNS_LOGFILE |
	    PMC_PO_SAMPLE_STATS | PMC_PO_SHUTDOWN)) !=
	    (PMC_PO_OWNS_LOGFILE | PMC_PO_SAMPLE_STATS))
		return;
	for (unsigned int cpu = 0; cpu < ncpu; cpu++)
		flags |= atomic_load_int(&pm->pm_pcpu_state[cpu].pps_sample_lost);
	if ((flags & PMC_SAMPLE_LOST) != 0)
		pmclog_process_dropnotify(po);
	if ((flags & PMC_SAMPLE_GAP) != 0)
		reasons |= PMCLOG_GAP_THREAD_STATE;
	if ((flags & PMC_SAMPLE_STOP_GAP) != 0)
		reasons |= PMCLOG_GAP_IBS_STOP;
	if (reasons != 0)
		pmclog_process_sample_gap(po, pm->pm_id, reasons);
}
#endif
