/* SPDX-License-Identifier: BSD-2-Clause */
#ifndef _DEV_HWPMC_TARGET_RUNTIME_H_
#define _DEV_HWPMC_TARGET_RUNTIME_H_

/* The caller retains pp while reserving a target row. */
static struct pmc *
pmc_target_row_get(struct pmc_process *pp, unsigned int ri)
{
 struct pmc_targetstate *row = &pp->pp_pmcs[ri];
 struct pmc *pm;

 /* Empty rows need no lock; recheck a nonempty row under the lock. */
 if (atomic_load_acq_ptr((uintptr_t *)&row->pp_pmc) == 0)
  return (NULL);
 mtx_lock_spin(&pmc_processhash_mtx);
 pm = (struct pmc *)atomic_load_acq_ptr((uintptr_t *)&row->pp_pmc);
 if (pm != NULL) {
  KASSERT(row->pp_readrefs != UINT_MAX, ("pmc target reference overflow"));
  row->pp_readrefs++;
 }
 mtx_unlock_spin(&pmc_processhash_mtx);
 return (pm);
}

static void
pmc_target_row_put(struct pmc_process *pp, unsigned int ri)
{
 struct pmc_targetstate *row = &pp->pp_pmcs[ri];

 mtx_lock_spin(&pmc_processhash_mtx);
 KASSERT(row->pp_readrefs != 0, ("pmc target reference underflow"));
 if (--row->pp_readrefs == 0 && row->pp_readwait)
  wakeup(row);
 mtx_unlock_spin(&pmc_processhash_mtx);
}

/* Block new row readers and wait for all earlier readers to leave. */
static void
pmc_target_row_unpublish(struct pmc_process *pp, unsigned int ri)
{
 struct pmc_targetstate *row = &pp->pp_pmcs[ri];

 mtx_lock_spin(&pmc_processhash_mtx);
 atomic_store_rel_ptr((uintptr_t *)&row->pp_pmc, 0);
 while (row->pp_readrefs != 0) {
  row->pp_readwait = true;
  msleep_spin(row, &pmc_processhash_mtx, "pmcmap", 0);
 }
 row->pp_readwait = false;
 mtx_unlock_spin(&pmc_processhash_mtx);
}

#endif
