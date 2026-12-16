/* SPDX-License-Identifier: BSD-2-Clause */
#ifdef NDEBUG
#undef NDEBUG
#endif
#include <assert.h>
#include <limits.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

struct pmc { unsigned marker; };
struct pmc_targetstate {
 struct pmc *pp_pmc;
 unsigned pp_readrefs;
 bool pp_readwait;
};
struct pmc_process { struct pmc_targetstate pp_pmcs[2]; };
static pthread_mutex_t pmc_processhash_mtx = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t row_changed = PTHREAD_COND_INITIALIZER;
static pthread_mutex_t control = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t progress = PTHREAD_COND_INITIALIZER;
static bool sleeping, finished;
#define KASSERT(c, msg) assert(c)
#define atomic_load_acq_ptr(p) __atomic_load_n((p), __ATOMIC_ACQUIRE)
#define atomic_store_rel_ptr(p, v) __atomic_store_n((p), (v), __ATOMIC_RELEASE)
#ifdef __clang__
#define NO_THREAD_SAFETY_ANALYSIS __attribute__((no_thread_safety_analysis))
#else
#define NO_THREAD_SAFETY_ANALYSIS
#endif
static void mtx_lock_spin(pthread_mutex_t *) NO_THREAD_SAFETY_ANALYSIS;
static void mtx_unlock_spin(pthread_mutex_t *) NO_THREAD_SAFETY_ANALYSIS;
static void msleep_spin(void *, pthread_mutex_t *, const char *, int)
    NO_THREAD_SAFETY_ANALYSIS;
static void mtx_lock_spin(pthread_mutex_t *m) { assert(pthread_mutex_lock(m) == 0); }
static void mtx_unlock_spin(pthread_mutex_t *m) { assert(pthread_mutex_unlock(m) == 0); }
static void wakeup(void *p) { assert(p != NULL); assert(pthread_cond_broadcast(&row_changed) == 0); }
static void msleep_spin(void *p, pthread_mutex_t *m, const char *name, int timeout)
{
 assert(p != NULL && !strcmp(name, "pmcmap") && timeout == 0);
 assert(pthread_mutex_lock(&control) == 0);
 sleeping = true;
 assert(pthread_cond_broadcast(&progress) == 0);
 assert(pthread_mutex_unlock(&control) == 0);
 assert(pthread_cond_wait(&row_changed, m) == 0);
}
#include <dev/hwpmc/hwpmc_target_runtime.h>
static void *detach(void *arg)
{
 struct pmc_process *pp = arg;
 pmc_target_row_unpublish(pp, 0);
 assert(pthread_mutex_lock(&control) == 0);
 finished = true;
 assert(pthread_cond_broadcast(&progress) == 0);
 assert(pthread_mutex_unlock(&control) == 0);
 return NULL;
}
int main(void)
{
 struct pmc_process pp = {0};
 struct pmc old = {1}, other = {2}, replacement = {3};
 pthread_t t;
 for (unsigned i = 0; i < 500; i++) {
  sleeping = finished = false;
  atomic_store_rel_ptr((uintptr_t *)&pp.pp_pmcs[0].pp_pmc, (uintptr_t)&old);
  atomic_store_rel_ptr((uintptr_t *)&pp.pp_pmcs[1].pp_pmc, (uintptr_t)&other);
  assert(pmc_target_row_get(&pp, 0) == &old);
  assert(pmc_target_row_get(&pp, 0) == &old);
  assert(pmc_target_row_get(&pp, 1) == &other);
  assert(pthread_create(&t, NULL, detach, &pp) == 0);
  assert(pthread_mutex_lock(&control) == 0);
  while (!sleeping) assert(pthread_cond_wait(&progress, &control) == 0);
  assert(!finished);
  assert(pthread_mutex_unlock(&control) == 0);
  assert(pmc_target_row_get(&pp, 0) == NULL);
  pmc_target_row_put(&pp, 0);
  assert(pthread_mutex_lock(&control) == 0);
  assert(!finished);
  assert(pthread_mutex_unlock(&control) == 0);
  pmc_target_row_put(&pp, 0);
  assert(pthread_join(t, NULL) == 0);
  assert(finished && pp.pp_pmcs[0].pp_readrefs == 0);
  assert(pp.pp_pmcs[1].pp_readrefs == 1); /* Other row never blocked drain. */
  atomic_store_rel_ptr((uintptr_t *)&pp.pp_pmcs[0].pp_pmc, (uintptr_t)&replacement);
  assert(pmc_target_row_get(&pp, 0) == &replacement);
  pmc_target_row_put(&pp, 0);
  pmc_target_row_put(&pp, 1);
 }
 puts("Target row concurrency checks passed");
 return 0;
}
