/* SPDX-License-Identifier: BSD-2-Clause */
#ifdef NDEBUG
#undef NDEBUG
#endif
#include <assert.h>
#include <stdbool.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct proc;
struct thread { struct thread *next; int id; struct proc *td_proc; };
struct proc { struct thread *first; bool locked; };
struct pmc_thread { int owner; };
struct pmc_process;
struct pmc { unsigned gaps[2]; struct { struct pmc_process *pps_process; uint64_t pps_generation; unsigned pps_profile; } pm_pcpu_state[2]; };
struct pmc_sample { bool ps_profile; uintptr_t ps_profile_pc; };
struct pmc_classdep { void (*pcd_write_sampling)(void); bool (*pcd_sampling_paired)(struct pmc *); };
static void mock_paired_transport(void) {}
static bool mock_paired_select(struct pmc *pm) { return (pm->gaps[0] != 0); }
static void pmc_sample_gap_mark(struct pmc *pm, unsigned cpu) { pm->gaps[cpu]++; }
typedef uint64_t pmc_value_t;
struct pmc_targetstate {
 struct pmc *pp_pmc; pmc_value_t pp_pmcval; uint64_t pp_generation;
 unsigned pp_readrefs; bool pp_readwait;
};
struct pmc_process {
 struct pmc_thread *rows[4]; struct proc *pp_proc; int pp_refcnt;
 unsigned pp_hookrefs; bool pp_hookwait;
 struct pmc_targetstate pp_pmcs[4];
};
static struct pmc_process *publishing;
static pmc_value_t expected_initial;
static void mock_publish(uintptr_t *slot, uintptr_t pm)
{
 if (pm != 0) {
  assert(publishing != NULL && publishing->pp_refcnt == 1);
  assert(publishing->pp_pmcs[2].pp_pmcval == expected_initial);
  assert(*slot == 0);
 }
 *slot = pm;
}
#define atomic_store_rel_ptr(slot, value) mock_publish((slot), (value))
#define atomic_load_acq_ptr(slot) __atomic_load_n((slot), __ATOMIC_ACQUIRE)
static unsigned critical_depth, switch_lookups, wakes;
static int pmc_processhash_mtx;
static unsigned hash_lock_calls;
static struct pmc_targetstate *unpublish_before_lock;
static void mtx_lock_spin(int *lock) {
 assert(*lock == 0); *lock = 1;
 if (lock == &pmc_processhash_mtx) {
  hash_lock_calls++;
  if (unpublish_before_lock != NULL) {
   unpublish_before_lock->pp_pmc = NULL;
   unpublish_before_lock = NULL;
  }
 }
}
static void mtx_unlock_spin(int *lock) { assert(*lock == 1); *lock = 0; }
static void wakeup(void *p) { assert(p != NULL && pmc_processhash_mtx == 1); wakes++; }
#define PMC_FLAG_HOLD 0x10
static struct pmc_process *switch_result;
static void mock_critical_enter(void) { critical_depth++; }
static void mock_critical_exit(void) { assert(critical_depth == 1); critical_depth--; }
#define critical_enter() mock_critical_enter()
#define critical_exit() mock_critical_exit()
static struct pmc_process *
pmc_find_process_descriptor(struct proc *p, unsigned mode)
{
 assert(p != NULL && mode == PMC_FLAG_HOLD && critical_depth <= 1);
 switch_lookups++;
 if (switch_result != NULL) switch_result->pp_hookrefs++;
 return switch_result;
}
static unsigned drain_sleeps;
static void pmc_process_descriptor_put(struct pmc_process *);
static void pmc_target_row_put(struct pmc_process *, unsigned int);
static struct pmc_process *map_wait_process;
static unsigned map_drain_sleeps;
static int mock_msleep_spin(void *channel, int *lock, const char *name, int timeout)
{
 struct pmc_process *pp = channel;
 if (!strcmp(name, "pmcmap")) {
  struct pmc_targetstate *row = channel;
  assert(lock == &pmc_processhash_mtx && *lock == 1 && timeout == 0);
  assert(map_wait_process != NULL && row == &map_wait_process->pp_pmcs[2]);
  assert(row->pp_readwait && row->pp_readrefs == 2 && row->pp_pmc == NULL);
  map_drain_sleeps++;
  mtx_unlock_spin(lock);
  pmc_target_row_put(map_wait_process, 2);
  assert(row->pp_readrefs == 1);
  pmc_target_row_put(map_wait_process, 2);
  assert(row->pp_readrefs == 0);
  mtx_lock_spin(lock);
  return 0;
 }
 assert(lock == &pmc_processhash_mtx && *lock == 1 && pp->pp_hookwait);
 assert(!strcmp(name, "pmchooks") && timeout == 0 && pp->pp_hookrefs == 2);
 drain_sleeps++;
 mtx_unlock_spin(lock);
 pmc_process_descriptor_put(pp);
 assert(pp->pp_hookrefs == 1);
 pmc_process_descriptor_put(pp);
 assert(pp->pp_hookrefs == 0);
 mtx_lock_spin(lock);
 return 0;
}
#define msleep_spin(channel, lock, name, timeout) \
 mock_msleep_spin((channel), (lock), (name), (timeout))
static struct pmc_thread *reserve;
static unsigned attempts, failed, waits, linked;
static unsigned long pmc_missing_thread_state;
#define atomic_add_long(p, n) (*(p) += (n))
#define PMC_FLAG_NONE 0
#define PMC_FLAG_ALLOCATE 1
#define PMC_FLAG_NOWAIT 2
#define PMC_FLAG_POOLONLY 4
#define THREADENTRY_SIZE sizeof(struct pmc_thread)
#define M_PMC 0
#define M_WAITOK 1
#define M_ZERO 2
#define PROC_LOCKED(p) ((p)->locked)
#define PROC_LOCK(p) do { assert(!(p)->locked); (p)->locked = true; } while (0)
#define PROC_UNLOCK(p) do { assert((p)->locked); (p)->locked = false; } while (0)
#define FOREACH_THREAD_IN_PROC(p, td) for ((td) = (p)->first; (td); (td) = (td)->next)
#define KASSERT(c, msg) assert(c)
static struct proc *active_proc;
static struct pmc_thread *
pmc_find_thread_descriptor(struct pmc_process *pp, struct thread *td, unsigned mode)
{
 struct pmc_thread *entry;
 assert(active_proc->locked);
 entry = pp->rows[td->id];
 if (entry != NULL || mode == PMC_FLAG_NONE) return entry;
 if ((mode & PMC_FLAG_POOLONLY) != 0 && reserve == NULL) return NULL;
 attempts++;
 if (attempts == 2 && failed++ == 0) return NULL;
 if (reserve != NULL) { entry = reserve; reserve = NULL; }
 else { entry = calloc(1, sizeof(*entry)); assert(entry != NULL); }
 entry->owner = td->id + 1;
 pp->rows[td->id] = entry; linked++;
 return entry;
}
static struct pmc_thread *
mock_malloc(size_t size, int type, int flags)
{
 struct pmc_thread *entry;
 (void)type;
 assert(!active_proc->locked && flags == (M_WAITOK | M_ZERO));
 waits++;
 entry = calloc(1, size); assert(entry != NULL); return entry;
}
static void
pmc_thread_descriptor_pool_free(struct pmc_thread *entry)
{
 assert(!active_proc->locked && reserve == NULL);
 reserve = entry;
}
#define malloc(size, type, flags) mock_malloc(size, type, flags)
#include <dev/hwpmc/hwpmc_thread_runtime.h>
#undef malloc

static uint64_t tsc_freq_generation, tsc_freq;
static unsigned snapshot_reads, inject_snapshot_at;
static uint64_t
mock_tsc_load(uint64_t *value)
{
 uint64_t result = *value;
 snapshot_reads++;
 if (snapshot_reads == inject_snapshot_at) {
  tsc_freq_generation += 2;
  tsc_freq = 2000000000;
 }
 return result;
}
#define atomic_load_acq_64(p) mock_tsc_load(p)
#define atomic_add_64(p, v) (*(p) += (v))
#define atomic_store_rel_64(p, v) (*(p) = (v))
#include <x86/x86/tsc_frequency_runtime.h>
#undef atomic_load_acq_64
#undef atomic_add_64
#undef atomic_store_rel_64

static void
clock_snapshot_test(void)
{
 uint64_t freq = 17, epoch = 19;
 tsc_freq = 1000000000; tsc_freq_generation = 4;
 assert(tsc_frequency_read(&freq, &epoch) && freq == tsc_freq && epoch == 4);
 tsc_freq_generation = 5; freq = 17; epoch = 19;
 assert(!tsc_frequency_read(&freq, &epoch) && freq == 17 && epoch == 19);
 for (unsigned i = 1; i <= 2; i++) {
  tsc_freq_generation = 4; tsc_freq = 1000000000;
  snapshot_reads = 0; inject_snapshot_at = i;
  assert(!tsc_frequency_read(&freq, &epoch) && freq == 17 && epoch == 19);
 }
 /* An update after the final read leaves a valid older snapshot. */
 tsc_freq_generation = 4; tsc_freq = 1000000000;
 snapshot_reads = 0; inject_snapshot_at = 3;
 assert(tsc_frequency_read(&freq, &epoch) && freq == 1000000000 && epoch == 4);
 inject_snapshot_at = 0; snapshot_reads = 0;
 assert(tsc_frequency_read(&freq, &epoch) && freq == 2000000000 && epoch == 6);
 tsc_freq = 0;
 assert(!tsc_frequency_read(&freq, &epoch));
}

int main(void)
{
 struct thread td[3] = {{&td[1], 0, NULL}, {&td[2], 1, NULL}, {NULL, 2, NULL}};
 struct proc proc = {td, false};
 struct pmc_process pp = { .rows = {NULL}, .pp_proc = &proc };
 struct proc other_proc = {NULL, false};
 struct pmc pm = {0}, other = {0};
 struct pmc_sample sample = {0};
 struct pmc_classdep classdep = {0};
 assert(!pmc_sampling_is_paired(&classdep, &pm));
 classdep.pcd_write_sampling = mock_paired_transport;
 assert(pmc_sampling_is_paired(&classdep, &pm));
 classdep.pcd_sampling_paired = mock_paired_select;
 assert(!pmc_sampling_is_paired(&classdep, &pm));
 pm.gaps[0] = 1;
 assert(pmc_sampling_is_paired(&classdep, &pm));
 pm.gaps[0] = 0;
 /* A later attachment change cannot reroute an already queued sample. */
 pm.pm_pcpu_state[0].pps_profile = 1;
 pmc_sample_set_profile(&sample, &pm, 0, 0x1234);
 pm.pm_pcpu_state[0].pps_profile = 0;
 assert(sample.ps_profile && sample.ps_profile_pc == 0x1234);
 pmc_sample_set_profile(&sample, &pm, 0, 0x1234);
 assert(!sample.ps_profile);
 /* Switch lookup is nonpreemptible before it obtains a descriptor. */
 switch_result = &pp;
 assert(pmc_switch_lookup(&proc) == &pp && critical_depth == 1);
 assert(pp.pp_hookrefs == 1);
 pp.pp_hookwait = true;
 pmc_process_descriptor_put(&pp);
 assert(pp.pp_hookrefs == 0 && wakes == 1);
 critical_exit();
 switch_result = NULL;
 assert(pmc_switch_lookup(&proc) == NULL && critical_depth == 1);
 critical_exit();
 assert(switch_lookups == 2 && critical_depth == 0);
 /* Mapping readers hold the descriptor without entering a critical section. */
 switch_result = &pp; pp.pp_hookwait = false;
 assert(pmc_mapping_lookup(&proc) == &pp && pp.pp_hookrefs == 1);
 pmc_process_descriptor_put(&pp);
 assert(pp.pp_hookrefs == 0 && critical_depth == 0);
 switch_result = NULL;
 assert(pmc_mapping_lookup(&proc) == NULL && critical_depth == 0);
 /* Two CPU-resident instances retain the owner after the hook returns. */
 pp.pp_hookrefs = 1; pp.pp_hookwait = false;
 pmc_loaded_process_hold(&pm, &pp, 0, 41);
 pmc_loaded_process_hold(&pm, &pp, 1, 42);
 assert(pp.pp_hookrefs == 3 && pm.pm_pcpu_state[0].pps_process == &pp &&
     pm.pm_pcpu_state[1].pps_process == &pp);
 pmc_process_descriptor_put(&pp); /* The switch hook ends. */
 pp.pp_hookwait = true;
 pmc_loaded_process_put(&pm, 0);
 assert(pp.pp_hookrefs == 1 && wakes == 1 && pm.pm_pcpu_state[0].pps_process == NULL);
 pmc_loaded_process_put(&pm, 1);
 assert(pp.pp_hookrefs == 0 && wakes == 2 && pm.pm_pcpu_state[1].pps_process == NULL);
 /* A destroyer sleeps only when references exist and wakes on the last put. */
 pp.pp_hookrefs = 2; pp.pp_hookwait = false;
 pmc_process_descriptor_drain(&pp);
 assert(pp.pp_hookrefs == 0 && pp.pp_hookwait && drain_sleeps == 1 && wakes == 3);
 pp.pp_hookwait = false;
 pmc_process_descriptor_drain(&pp);
 assert(drain_sleeps == 1 && wakes == 3);
 /* The pointer is published after all state a switch-in may read. */
 publishing = &pp; expected_initial = 131072;
 pmc_publish_process_target(&pp, &pm, 2, expected_initial);
 assert(pp.pp_pmcs[2].pp_pmc == &pm && pp.pp_refcnt == 1);
 assert(pmc_target_is_associated(&pp, &pm, 2, 1));
 assert(pmc_reclaim_target_is_published(&pp, &pm, 2));
 assert(!pmc_reclaim_target_is_published(&pp, &other, 2));
 assert(!pmc_target_is_associated(&pp, &pm, 2, 2));
 assert(pm.pm_pcpu_state[0].pps_generation == 41 &&
     pm.pm_pcpu_state[1].pps_generation == 42);
 assert(pmc_target_row_get(&pp, 2) == &pm);
 assert(pmc_target_row_get(&pp, 2) == &pm);
 assert(pp.pp_pmcs[2].pp_readrefs == 2);
 map_wait_process = &pp;
 pmc_target_row_unpublish(&pp, 2);
 assert(map_drain_sleeps == 1 && pp.pp_pmcs[2].pp_readrefs == 0);
 assert(!pp.pp_pmcs[2].pp_readwait && pp.pp_pmcs[2].pp_pmc == NULL);
 unsigned locks_before = hash_lock_calls;
 assert(pmc_target_row_get(&pp, 2) == NULL);
 assert(hash_lock_calls == locks_before); /* Empty-row fast path. */
 pp.pp_pmcs[2].pp_pmc = &pm;
 unpublish_before_lock = &pp.pp_pmcs[2];
 assert(pmc_target_row_get(&pp, 2) == NULL); /* Recheck under lock. */
 assert(unpublish_before_lock == NULL && pp.pp_pmcs[2].pp_readrefs == 0);
 pp.pp_pmcs[2].pp_pmc = &pm;
 assert(!pmc_target_is_associated(&pp, &other, 2, 1));
 pp.pp_pmcs[2].pp_pmc = &other;
 assert(!pmc_target_is_associated(&pp, &pm, 2, 1));
 assert(pmc_target_is_associated(&pp, &other, 2, 1));
 pp.pp_pmcs[2].pp_pmc = NULL;
 assert(!pmc_target_is_associated(&pp, &pm, 2, 1));
 assert(!pmc_reclaim_target_is_published(&pp, &pm, 2));
 /* Reattaching the same PMC must not match its old loaded generation. */
 pp.pp_refcnt = 0;
 pmc_publish_process_target(&pp, &pm, 2, expected_initial);
 assert(pp.pp_pmcs[2].pp_generation == 2);
 assert(!pmc_target_is_associated(&pp, &pm, 2, 1));
 assert(pmc_target_is_associated(&pp, &pm, 2, 2));
 publishing = NULL;
 /* A PMC loaded for another process must not be reclaimed by detach. */
 td[0].td_proc = &proc;
 assert(pmc_reclaim_matches_target(&pp, &td[0]));
 td[0].td_proc = &other_proc;
 assert(!pmc_reclaim_matches_target(&pp, &td[0]));
 td[0].td_proc = &proc;
 assert(!pmc_sampling_thread_missing(false, NULL, &pm, 0));
 assert(pmc_missing_thread_state == 0);
 assert(pmc_sampling_thread_missing(true, NULL, &pm, 1));
 assert(pmc_missing_thread_state == 1 && pm.gaps[0] == 0 && pm.gaps[1] == 1);
 assert(other.gaps[0] == 0 && other.gaps[1] == 0);
 clock_snapshot_test();
 active_proc = &proc;
 pmc_add_thread_descriptors_from_proc(&proc, &pp);
 assert(attempts == 4 && failed == 1 && waits == 1 && linked == 3);
 for (int i = 0; i < 3; i++) assert(pp.rows[i] != NULL && pp.rows[i]->owner == i + 1);
 assert(!pmc_sampling_thread_missing(true, pp.rows[0], &pm, 0));
 assert(pmc_missing_thread_state == 1);
 assert(reserve == NULL && !proc.locked);
 /* A second pass leaves all linked entries untouched. */
 pmc_add_thread_descriptors_from_proc(&proc, &pp);
 assert(attempts == 4 && waits == 1 && linked == 3);
 for (int i = 0; i < 3; i++) free(pp.rows[i]);
 memset(&pp, 0, sizeof(pp));
 PROC_LOCK(&proc);
 assert(pmc_sampling_thread_resolve(&pp, &td[0], true) == NULL);
 assert(pmc_sampling_thread_missing(true, NULL, &pm, 1));
 PROC_UNLOCK(&proc);
 reserve = calloc(1, sizeof(*reserve)); assert(reserve != NULL);
 PROC_LOCK(&proc);
 assert(pmc_sampling_thread_resolve(&pp, &td[0], true) == pp.rows[0]);
 assert(pp.rows[0] != NULL && pp.rows[0]->owner == 1 && reserve == NULL);
 assert(pmc_sampling_thread_resolve(&pp, &td[0], true) == pp.rows[0]);
 PROC_UNLOCK(&proc);
 free(pp.rows[0]);
 puts("Thread descriptor mock checks passed");
 return 0;
}
