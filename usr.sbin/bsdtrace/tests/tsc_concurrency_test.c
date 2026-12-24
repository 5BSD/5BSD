/* SPDX-License-Identifier: BSD-2-Clause */
#ifdef NDEBUG
#undef NDEBUG
#endif
#include <assert.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>

static _Atomic uint64_t tsc_freq_generation, tsc_freq, test_tc_frequency;
static _Atomic unsigned finished, reads;
static pthread_mutex_t writer_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_barrier_t start;
#define atomic_load_acq_64(p) atomic_load_explicit((_Atomic uint64_t *)(p), memory_order_acquire)
#define atomic_add_64(p, v) ((void)atomic_fetch_add_explicit((_Atomic uint64_t *)(p), (v), memory_order_seq_cst))
#define atomic_store_rel_64(p, v) atomic_store_explicit((_Atomic uint64_t *)(p), (v), memory_order_release)
#include <x86/x86/tsc_frequency_runtime.h>

static void *
writer(void *unused)
{
 (void)unused;
 int error = pthread_barrier_wait(&start);
 assert(error == 0 || error == PTHREAD_BARRIER_SERIAL_THREAD);
 for (unsigned i = 0; i < 40000; i++) {
  uint64_t next;
  assert(pthread_mutex_lock(&writer_lock) == 0);
  next = atomic_load(&tsc_freq_generation) / 2 + 1;
  tsc_frequency_write(1000 + next % 2, (uint64_t *)(void *)&test_tc_frequency, 1);
  assert(pthread_mutex_unlock(&writer_lock) == 0);
 }
 atomic_fetch_add(&finished, 1);
 return NULL;
}

static void *
reader(void *unused)
{
 uint64_t frequency, epoch;
 (void)unused;
 int error = pthread_barrier_wait(&start);
 assert(error == 0 || error == PTHREAD_BARRIER_SERIAL_THREAD);
 while (atomic_load(&finished) != 2) {
  if (tsc_frequency_read(&frequency, &epoch)) {
   assert((epoch & 1) == 0 && frequency == 1000 + (epoch / 2) % 2);
   atomic_fetch_add(&reads, 1);
  }
 }
 return NULL;
}

int
main(void)
{
 pthread_t a, b, r;
 uint64_t frequency, epoch;
 atomic_store(&tsc_freq, 1000);
 atomic_store(&test_tc_frequency, 500);
 assert(pthread_barrier_init(&start, NULL, 3) == 0);
 assert(pthread_create(&a, NULL, writer, NULL) == 0);
 assert(pthread_create(&b, NULL, writer, NULL) == 0);
 assert(pthread_create(&r, NULL, reader, NULL) == 0);
 assert(pthread_join(a, NULL) == 0 && pthread_join(b, NULL) == 0);
 assert(pthread_join(r, NULL) == 0);
 assert(tsc_frequency_read(&frequency, &epoch));
 assert(epoch == 160000 && frequency == 1000 && atomic_load(&test_tc_frequency) == 500);
 assert(pthread_barrier_destroy(&start) == 0);
 printf("TSC frequency concurrency checks passed (%u snapshots)\n", atomic_load(&reads));
 return 0;
}
