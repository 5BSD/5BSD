/* SPDX-License-Identifier: BSD-2-Clause */
#ifndef _DEV_HWPMC_THREAD_RUNTIME_H_
#define _DEV_HWPMC_THREAD_RUNTIME_H_

/* The caller must leave the critical section, even if no descriptor exists. */
static struct pmc_process *
pmc_switch_lookup(struct proc *p)
{
 critical_enter();
 return (pmc_find_process_descriptor(p, PMC_FLAG_HOLD));
}

/* Mapping hooks retain the descriptor while they examine target rows. */
static struct pmc_process *
pmc_mapping_lookup(struct proc *p)
{
 return (pmc_find_process_descriptor(p, PMC_FLAG_HOLD));
}

/* The hash lock serializes the final put with descriptor destruction. */
static void
pmc_process_descriptor_put(struct pmc_process *pp)
{
 mtx_lock_spin(&pmc_processhash_mtx);
 KASSERT(pp->pp_hookrefs != 0, ("pmc process hook reference underflow"));
 pp->pp_hookrefs--;
 if (pp->pp_hookrefs == 0 && pp->pp_hookwait)
  wakeup(pp);
 mtx_unlock_spin(&pmc_processhash_mtx);
}

/* A switch hook already holds pp alive while it pins a loaded instance. */
static void
pmc_process_descriptor_hold(struct pmc_process *pp)
{
 mtx_lock_spin(&pmc_processhash_mtx);
 KASSERT(pp->pp_hookrefs != 0 && pp->pp_hookrefs != UINT_MAX,
     ("invalid pmc process reference"));
 pp->pp_hookrefs++;
 mtx_unlock_spin(&pmc_processhash_mtx);
}

static void
pmc_loaded_process_hold(struct pmc *pm, struct pmc_process *pp, unsigned int cpu,
    uint64_t generation)
{
 KASSERT(pm->pm_pcpu_state[cpu].pps_process == NULL,
     ("pmc CPU already has a process owner"));
 pmc_process_descriptor_hold(pp);
 pm->pm_pcpu_state[cpu].pps_process = pp;
 pm->pm_pcpu_state[cpu].pps_generation = generation;
}

/* Unconfigure the hardware before releasing its process owner. */
static void
pmc_loaded_process_put(struct pmc *pm, unsigned int cpu)
{
 struct pmc_process *pp;

 pp = pm->pm_pcpu_state[cpu].pps_process;
 KASSERT(pp != NULL, ("pmc CPU lacks a process owner"));
 pm->pm_pcpu_state[cpu].pps_process = NULL;
 pmc_process_descriptor_put(pp);
}

/* The descriptor is unhashed; no new hook reference can be acquired. */
static void
pmc_process_descriptor_drain(struct pmc_process *pp)
{
 mtx_lock_spin(&pmc_processhash_mtx);
 while (pp->pp_hookrefs != 0) {
  pp->pp_hookwait = true;
  msleep_spin(pp, &pmc_processhash_mtx, "pmchooks", 0);
 }
 mtx_unlock_spin(&pmc_processhash_mtx);
}

/* Publish only after the target row and process reference are ready. */
static void
pmc_publish_process_target(struct pmc_process *pp, struct pmc *pm, unsigned int ri,
    pmc_value_t initial)
{
 KASSERT(pp->pp_pmcs[ri].pp_generation != UINT64_MAX,
     ("pmc association generation exhausted"));
 pp->pp_pmcs[ri].pp_generation++;
 pp->pp_pmcs[ri].pp_pmcval = initial;
 pp->pp_refcnt++;
 atomic_store_rel_ptr((uintptr_t *)&pp->pp_pmcs[ri].pp_pmc, (uintptr_t)pm);
}

/* Switch-out may race with unpublication or replacement of a target row. */
static bool
pmc_target_is_associated(struct pmc_process *pp, struct pmc *pm,
    unsigned int ri, uint64_t generation)
{
 return ((struct pmc *)atomic_load_acq_ptr(
     (uintptr_t *)&pp->pp_pmcs[ri].pp_pmc) == pm &&
     pp->pp_pmcs[ri].pp_generation == generation);
}

#include <dev/hwpmc/hwpmc_target_runtime.h>

/* A detached row must not receive the old association's count. */
static bool
pmc_reclaim_target_is_published(struct pmc_process *pp, struct pmc *pm,
    unsigned int ri)
{
 return ((struct pmc *)atomic_load_acq_ptr(
     (uintptr_t *)&pp->pp_pmcs[ri].pp_pmc) == pm);
}

/* Preserve a sample's route even if its target is later detached. */
static void
pmc_sample_set_profile(struct pmc_sample *sample, const struct pmc *pm,
    unsigned int cpu, uintptr_t pc)
{
 sample->ps_profile = pm->pm_pcpu_state[cpu].pps_profile != 0;
 if (sample->ps_profile)
  sample->ps_profile_pc = pc;
}

/* The same virtual PMC may be loaded for several target processes. */
static bool
pmc_reclaim_matches_target(const struct pmc_process *pp, const struct thread *td)
{
 return (pp->pp_proc == td->td_proc);
}

/* Classes can reserve paired state for selected PMCs only. */
static bool
pmc_sampling_is_paired(const struct pmc_classdep *pcd, struct pmc *pm)
{
 return (pcd->pcd_write_sampling != NULL &&
     (pcd->pcd_sampling_paired == NULL || pcd->pcd_sampling_paired(pm)));
}

/* Retry from the preallocated pool only; this is called in a critical section. */
static struct pmc_thread *
pmc_sampling_thread_resolve(struct pmc_process *pp, struct thread *td,
    bool paired)
{
	struct pmc_thread *pt;

	pt = pmc_find_thread_descriptor(pp, td, PMC_FLAG_NONE);
	if (pt == NULL && paired)
		pt = pmc_find_thread_descriptor(pp, td,
		    PMC_FLAG_ALLOCATE | PMC_FLAG_NOWAIT | PMC_FLAG_POOLONLY);
	return (pt);
}

/* Never share paired sampling state when a descriptor was not allocated. */
static bool
pmc_sampling_thread_missing(bool paired, const struct pmc_thread *pt,
    struct pmc *pm, unsigned int cpu)
{
	if (!paired || pt != NULL)
		return (false);
	atomic_add_long(&pmc_missing_thread_state, 1);
	pmc_sample_gap_mark(pm, cpu);
	return (true);
}

/* Keep linked descriptors owned by pp while retrying a failed allocation. */
static void
pmc_add_thread_descriptors_from_proc(struct proc *p, struct pmc_process *pp)
{
	struct pmc_thread *spare;
	struct thread *td;

	KASSERT(!PROC_LOCKED(p), ("process unexpectedly locked"));
	for (;;) {
		PROC_LOCK(p);
		FOREACH_THREAD_IN_PROC(p, td) {
			/* Do not consume the reserved entry for an existing thread. */
			if (pmc_find_thread_descriptor(pp, td, PMC_FLAG_NONE) != NULL)
				continue;
			if (pmc_find_thread_descriptor(pp, td,
			    PMC_FLAG_ALLOCATE | PMC_FLAG_NOWAIT) == NULL)
				break;
		}
		PROC_UNLOCK(p);
		if (td == NULL)
			return;
		/* Allocate outside PROC_LOCK, then retry with a pool entry available. */
		spare = malloc(THREADENTRY_SIZE, M_PMC, M_WAITOK | M_ZERO);
		pmc_thread_descriptor_pool_free(spare);
	}
}
#endif
