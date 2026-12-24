/* SPDX-License-Identifier: BSD-2-Clause */
/* Production shutdown code with inert locks, process signals and sleeps. */
#ifdef NDEBUG
#undef NDEBUG
#endif
#include <sys/param.h>
#include <sys/pmclog.h>
#include <sys/queue.h>
#include <assert.h>
#include <stdbool.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <errno.h>
#define PMC_PO_OWNS_LOGFILE 0x00000001
#define PMC_PO_SHUTDOWN 0x00000010
#define PMC_PO_SAMPLE_STATS 0x00000080
struct pmclog_buffer { char *plb_base, *plb_ptr, *plb_fence; };
struct pmc_owner {
 unsigned po_flags;
 int po_error;
 LIST_HEAD(, pmc) po_pmcs;
 struct proc *po_kthread;
 struct pmclog_buffer *po_curbuf[1];
};
static struct pmclog_buffer buffers[2];
static char storage[2][64];
static int next_buffer;
#define curcpu 0
#define KASSERT(condition, message) assert(condition)
#define __diagused
#define PMCDBG2(a, b, c, d, e, f) ((void)0)
static int pmclog_get_buffer(struct pmc_owner *po)
{
 assert(po->po_curbuf[0] == NULL);
 if (next_buffer == 2) return ENOMEM;
 po->po_curbuf[0] = &buffers[next_buffer++];
 return 0;
}
static void pmclog_schedule_io(struct pmc_owner *po, int wakeup)
{
 assert(po->po_curbuf[0] && wakeup == 0);
 po->po_curbuf[0] = NULL;
}
static int pmc_kthread_mtx, locked, signals, sleeps, drained, cancelled;
static struct pmc_owner *owner;
static int queued, terminal_records;
static void mtx_lock(int *lock) { assert(lock == &pmc_kthread_mtx && !locked); locked = 1; }
static void mtx_unlock(int *lock) { assert(lock == &pmc_kthread_mtx && locked); locked = 0; }
#define PROC_LOCK(p) assert((p) == owner->po_kthread)
#define PROC_UNLOCK(p) assert((p) == owner->po_kthread)
static void kern_psignal(struct proc *p, int sig)
{ assert(p == owner->po_kthread && sig == SIGHUP); signals++; }
static void wakeup_one(void *p) { assert(p == owner && locked); }
static void msleep(void *p, int *lock, int pri, const char *msg, int ticks)
{
 assert(p == owner->po_kthread && lock == &pmc_kthread_mtx && locked);
 assert(pri == PPAUSE && !strcmp(msg, "pmckstp") && ticks == 0);
 /* The first wake is spurious: shutdown must still wait for the writer. */
 if (++sleeps == 1) return;
 if (owner->po_flags & PMC_PO_OWNS_LOGFILE) {
  assert(signals == 0 && (owner->po_flags & PMC_PO_SHUTDOWN));
  drained++;
 } else {
  assert(signals == 1);
  cancelled++;
 }
 owner->po_kthread = NULL;
}
#define PMCDBG1(a, b, c, d, e) ((void)0)
#define DELAY(us) assert((us) == 50)
static void pmclog_schedule_all(struct pmc_owner *po)
{
 assert(po == owner && locked && (po->po_flags & PMC_PO_SHUTDOWN));
 /* Three CPU buffers were pending when admission was closed. */
 assert(terminal_records == 0);
 queued += 3;
}
static void pmclog_process_closelog(struct pmc_owner *po)
{
 assert(po == owner && locked && queued == 3 && terminal_records == 0);
 terminal_records++;
 queued++;
}
struct pmc_pcpu_state { unsigned pps_sample_lost; };
struct pmc { struct pmc_owner *pm_owner; uint32_t pm_id;
 LIST_ENTRY(pmc) pm_next; struct pmc_pcpu_state *pm_pcpu_state; };
#define atomic_set_int(p, v) ((void)__atomic_fetch_or((p), (v), __ATOMIC_RELAXED))
#define atomic_load_int(p) __atomic_load_n((p), __ATOMIC_RELAXED)
void pmclog_process_dropnotify(struct pmc_owner *);
void pmclog_process_sample_gap(struct pmc_owner *, uint32_t, uint32_t);
#include <dev/hwpmc/hwpmc_loss_runtime.h>
static uint32_t summary_words[4];
static unsigned summary_used, summary_records, drop_records, gap_records, record_type;
static bool summary_fail;
static unsigned fail_record_type;
#define PMCLOG_RESERVE_WITH_ERROR(po, type, len) do { \
 assert((po) == owner && (((type) == PMCLOG_TYPE_SAMPLE_STATS && \
     (len) == sizeof(struct pmclog_sample_stats)) || \
     ((type) == PMCLOG_TYPE_DROPNOTIFY && (len) == sizeof(struct pmclog_dropnotify)) || \
     ((type) == PMCLOG_TYPE_SAMPLE_GAP && (len) == sizeof(struct pmclog_sample_gap)))); \
 if (summary_fail || fail_record_type == (type)) { error = ENOMEM; goto error; } \
 record_type = (type); summary_used = 0; \
} while (0)
#define PMCLOG_EMIT32(v) do { assert(summary_used < 4); summary_words[summary_used++] = (v); } while (0)
#define PMCLOG_EMIT64(v) do { uint64_t sv = (v); PMCLOG_EMIT32((uint32_t)sv); PMCLOG_EMIT32((uint32_t)(sv >> 32)); } while (0)
#define PMCLOG_DESPATCH(po) do { assert((po) == owner); \
 if (record_type == PMCLOG_TYPE_SAMPLE_STATS) { assert(summary_used == 4); summary_records++; } \
 else if (record_type == PMCLOG_TYPE_SAMPLE_GAP) { assert(summary_used == 2 && summary_words[0] == 77 && summary_words[1] == (PMCLOG_GAP_THREAD_STATE | PMCLOG_GAP_IBS_STOP)); gap_records++; } \
 else { assert(record_type == PMCLOG_TYPE_DROPNOTIFY && summary_used == 0); drop_records++; } \
} while (0)
void pmclog_process_sample_stats(struct pmc *, uint64_t);
int pmclog_close(struct pmc_owner *po);
#include <dev/hwpmc/hwpmc_logging_runtime.h>
int main(void)
{
 uint32_t init_header = (PMCLOG_HEADER_MAGIC << 24) |
     (PMCLOG_TYPE_INITIALIZE << 16) | sizeof(struct pmclog_initialize);
 assert(pmclog_initial_header(init_header, 0) == init_header);
 assert(pmclog_initial_header(init_header, PMC_LOG_F_UNCOMMITTED) ==
     PMCLOG_HEADER_UNCOMMITTED(init_header));
 assert(!PMCLOG_HEADER_CHECK_MAGIC(pmclog_initial_header(init_header,
     PMC_LOG_F_UNCOMMITTED)));
 struct proc thread = {0};
 struct pmc_owner po = {0};
 union { uint32_t words[(sizeof(struct pmclog_pmcallocatedyn) + 16) / 4];
  struct { struct pmclog_pmcallocatedyn entry; unsigned char guard[16]; } layout;
 } wire;
 char name[PMC_NAME_MAX] = "soft-event";
 memset(&wire, 0xa5, sizeof(wire));
 pmclog_write_dynamic(wire.words + sizeof(struct pmclog_header) / sizeof(uint32_t),
     77, 88, 99, name);
 assert(wire.layout.entry.pl_pmcid == 77 && wire.layout.entry.pl_event == 88 &&
     wire.layout.entry.pl_flags == 99 && wire.layout.entry.pl_pad == 0 &&
     !strcmp(wire.layout.entry.pl_evname, "soft-event"));
 for (unsigned i = 0; i < sizeof(wire.layout.guard); i++) assert(wire.layout.guard[i] == 0xa5);
 for (unsigned i = 0; i < sizeof(struct pmclog_header) / sizeof(uint32_t); i++)
  assert(wire.words[i] == 0xa5a5a5a5);
 pmclog_write_dynamic(wire.words + sizeof(struct pmclog_header) / sizeof(uint32_t),
     1, 2, 3, NULL);
 for (unsigned i = 0; i < PMC_NAME_MAX; i++) assert(wire.layout.entry.pl_evname[i] == 0);
 for (unsigned i = 0; i < sizeof(wire.layout.guard); i++) assert(wire.layout.guard[i] == 0xa5);
 owner = &po;
 struct pmc_pcpu_state state[3] = {0}, other_state[3] = {0};
 struct pmc pm = { .pm_owner = &po, .pm_id = 77, .pm_pcpu_state = state };
 struct pmc other = { .pm_owner = &po, .pm_pcpu_state = other_state };
 LIST_INIT(&po.po_pmcs);
 for (unsigned flags = 0; flags < 4; flags++) {
  po.po_flags = (flags & 1 ? PMC_PO_OWNS_LOGFILE : 0) |
      (flags & 2 ? PMC_PO_SAMPLE_STATS : 0);
  pmclog_process_sample_stats(&pm, UINT64_MAX);
  assert(summary_records == (flags == 3));
 }
 assert(summary_words[0] == 77 && summary_words[1] == 0 &&
     summary_words[2] == UINT32_MAX && summary_words[3] == UINT32_MAX);
 summary_fail = true; pmclog_process_sample_stats(&pm, 9);
 assert(summary_records == 1 && po.po_error == ENOMEM);
 summary_fail = false; po.po_error = 0; pm.pm_owner = NULL;
 pmclog_process_sample_stats(&pm, 9); assert(summary_records == 1);
 pm.pm_owner = &po;
 po.po_flags = PMC_PO_OWNS_LOGFILE | PMC_PO_SAMPLE_STATS;
 pmc_sample_loss_report(&pm, 3); assert(drop_records == 0);
 pmc_sample_loss_mark(&pm, 2); pmc_sample_loss_mark(&pm, 2);
 pmc_sample_loss_report(&other, 3); assert(drop_records == 0 && gap_records == 0);
 pmc_sample_gap_mark(&pm, 0); pmc_sample_gap_mark(&pm, 0);
 pmc_sample_stop_gap_mark(&pm, 1);
 pmc_sample_loss_report(&pm, 3); assert(drop_records == 1 && gap_records == 1);
 po.po_flags |= PMC_PO_SHUTDOWN;
 pmc_sample_loss_report(&pm, 3); assert(drop_records == 1 && gap_records == 1);
 po.po_flags &= ~PMC_PO_SHUTDOWN;
 LIST_INSERT_HEAD(&po.po_pmcs, &pm, pm_next);
 assert(pmclog_close(&po) == EBUSY && !locked && queued == 0);
 LIST_REMOVE(&pm, pm_next);
 fail_record_type = PMCLOG_TYPE_SAMPLE_GAP;
 pmc_sample_loss_report(&pm, 3); assert(drop_records == 2 && gap_records == 1 && po.po_error == ENOMEM);
 assert(pmclog_close(&po) == 0 && terminal_records == 0 && queued == 3);
 po.po_error = 0; queued = 0; po.po_flags = 0; fail_record_type = 0;

 po.po_flags = PMC_PO_OWNS_LOGFILE;
 po.po_kthread = &thread;
 assert(pmclog_close(&po) == 0);
 assert(pmclog_close(&po) == 0);
 assert(queued == 4 && terminal_records == 1 && !locked);
 pmclog_stop_kthread(&po, true);
 assert(drained == 1 && signals == 0 && !po.po_kthread);
 for (int scenario = 0; scenario < 4; scenario++) {
  po.po_flags = PMC_PO_OWNS_LOGFILE | (scenario != 2 ? PMC_PO_SHUTDOWN : 0);
  po.po_kthread = scenario == 3 ? NULL : &thread;
  signals = sleeps = drained = cancelled = 0;
  pmclog_stop_kthread(&po, scenario != 1);
  assert(!locked && !po.po_kthread && !(po.po_flags & PMC_PO_OWNS_LOGFILE));
  assert(sleeps == (scenario == 3 ? 0 : 2));
  assert(drained == (scenario == 0));
  assert(cancelled == (scenario == 1 || scenario == 2));
  assert(signals == cancelled);
 }
 /* A record crossing a buffer boundary must reserve its bytes there. */
 po.po_flags = 0;
 po.po_curbuf[0] = NULL;
 for (int i = 0; i < 2; i++) {
  buffers[i].plb_base = buffers[i].plb_ptr = storage[i];
  buffers[i].plb_fence = storage[i] + sizeof(storage[i]);
 }
 assert((char *)pmclog_reserve(&po, 52, false) == storage[0]);
 assert(buffers[0].plb_ptr == storage[0] + 52);
 assert((char *)pmclog_reserve(&po, 16, false) == storage[1]);
 assert(buffers[1].plb_ptr == storage[1] + 16);
 assert((char *)pmclog_reserve(&po, 8, false) == storage[1] + 16);
 po.po_flags |= PMC_PO_SHUTDOWN;
 assert(pmclog_reserve(&po, 4, false) == NULL);
 assert((char *)pmclog_reserve(&po, 4, true) == storage[1] + 24);
 po.po_flags = 0;
 assert((char *)pmclog_reserve(&po, 36, false) == storage[1] + 28);
 assert(pmclog_reserve(&po, 4, false) == NULL);
 puts("Logger drain/cancel mock checks passed");
 return 0;
}
