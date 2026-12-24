/* SPDX-License-Identifier: BSD-2-Clause */
#ifndef _DEV_HWPMC_PERIOD_RUNTIME_H_
#define _DEV_HWPMC_PERIOD_RUNTIME_H_

/* Called with the module SX lock exclusive; no concurrent start or detach. */
static int
pmc_set_sampling_period(struct pmc *pm, struct pmc_classdep *pcd, int adjri,
    pmc_value_t value)
{
	struct pmc_target *target;
	struct pmc_process *pp;
	struct pmc_thread *pt;
	u_int ri;
	int error;

	if (pm->pm_state == PMC_STATE_RUNNING)
		return (EBUSY);
	KASSERT(pcd->pcd_set_period != NULL, ("missing period callback"));
	if (PMC_IS_VIRTUAL_MODE(PMC_TO_MODE(pm))) {
		/* Finish switch-ins that observed RUNNING before the stop. */
		smp_rendezvous(NULL, NULL, NULL, NULL);
		pmc_wait_for_pmc_idle(pm);
		/* Finish the surrounding switch-out hooks before changing state. */
		smp_rendezvous(NULL, NULL, NULL, NULL);
	}
	error = pcd->pcd_set_period(adjri, pm, value);
	if (error != 0)
		return (error);
	pm->pm_sc.pm_reloadcount = value;
	ri = PMC_TO_ROWINDEX(pm);
	LIST_FOREACH(target, &pm->pm_targets, pt_next) {
		pp = target->pt_process;
		pp->pp_pmcs[ri].pp_pmcval = value;
		mtx_lock_spin(pp->pp_tdslock);
		LIST_FOREACH(pt, &pp->pp_tds, pt_next) {
			pt->pt_pmcs[ri].pt_pmcval = 0;
			pt->pt_pmcs[ri].pt_pmcperiod = 0;
			pt->pt_pmcs[ri].pt_pmcnextperiod = 0;
			if (pcd->pcd_thread_extra_size != 0 &&
			    (u_int)adjri < pcd->pcd_thread_extra_rows)
				memset(pmc_thread_extra(pt, pcd, adjri), 0,
				    pcd->pcd_thread_extra_size);
		}
		mtx_unlock_spin(pp->pp_tdslock);
	}
	return (0);
}
#endif
