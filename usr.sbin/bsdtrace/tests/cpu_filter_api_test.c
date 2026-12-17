/* SPDX-License-Identifier: BSD-2-Clause */
/* Check the real libpmc encoding without entering the kernel. */
#ifdef NDEBUG
#undef NDEBUG
#endif
#include <sys/types.h>
#include <sys/param.h>
#include <sys/module.h>
#include <dev/hwpmc/hwpmc_ibs.h>
#if defined(__amd64__)
#include <cpuid.h>
#endif
#include <assert.h>
#include <errno.h>
#include <limits.h>
#include <pmc.h>
#include <pmclog.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <stdarg.h>
#include <stdio.h>
#include <unistd.h>
static unsigned calls;
static int allocation_test, allocation_calls, allocation_lbr;
static uint64_t allocation_period, allocation_maximum;
static unsigned allocation_unit, allocation_frequency;
_Static_assert(offsetof(struct pmc_md_amd_op_pmcallocate, pm_amd_lbr_target_hz) == 16,
    "LBR extension must occupy existing allocation-union padding");
_Static_assert(sizeof(struct pmc_md_amd_op_pmcallocate) <=
    sizeof(((struct pmc_op_pmcallocate *)0)->pm_md), "AMD allocation union grew");
_Static_assert(offsetof(struct pmc_md_ibs_op_pmcallocate, ibs_target_hz) == 24,
    "IBS extension must occupy existing allocation-union padding");
_Static_assert(sizeof(struct pmc_md_ibs_op_pmcallocate) <=
    sizeof(((struct pmc_op_pmcallocate *)0)->pm_md), "IBS allocation union grew");
int modfind(const char *name)
{ assert(allocation_test && strcmp(name, PMC_MODULE_NAME) == 0); return 123; }
int modstat(int id, struct module_stat *stat)
{ assert(allocation_test && id == 123); stat->data.intval = 999; return 0; }
static int fail_call;
static int log_flags, log_fd;
int syscall(int number, ...)
{
 va_list ap;
 (void)number;
 va_start(ap, number);
 int op = va_arg(ap, int);
 if (allocation_test) {
  void *data = va_arg(ap, void *);
  va_end(ap);
  if (op == PMC_OP_GETMODULEVERSION) { *(uint32_t *)data = PMC_VERSION; return 0; }
  if (op == PMC_OP_GETCPUINFO) {
   struct pmc_op_getcpuinfo *info = data;
   memset(info, 0, sizeof(*info));
   info->pm_cputype = PMC_CPU_AMD_K8; info->pm_ncpu = 1;
   info->pm_npmc = 3; info->pm_nclass = 2;
   info->pm_classes[0].pm_class = PMC_CLASS_IBS;
   info->pm_classes[0].pm_num = 2;
   info->pm_classes[1].pm_class = PMC_CLASS_K8;
   info->pm_classes[1].pm_num = 1;
   return 0;
  }
  if (op == PMC_OP_GETDYNEVENTINFO) return 0;
  assert(op == PMC_OP_PMCALLOCATE);
  struct pmc_op_pmcallocate *request = data;
  assert(request->pm_count == allocation_period);
  if (allocation_lbr) {
   assert(request->pm_class == PMC_CLASS_K8);
   assert(request->pm_flags == (PMC_F_LBR | PMC_F_LBR_FREQUENCY));
   assert(request->pm_md.pm_amd.pm_amd_lbr_target_hz == allocation_frequency);
   assert((request->pm_caps & PMC_CAP_USER) != 0);
   allocation_calls++; request->pm_pmcid = 99;
   return 0;
  }
  assert(request->pm_md.pm_ibs.ibs_type == allocation_unit);
  assert(request->pm_md.pm_ibs.ibs_flag ==
      (allocation_frequency ? IBS_FLAG_FREQUENCY : 0));
  assert(request->pm_md.pm_ibs.ibs_target_hz == allocation_frequency);
  uint64_t encoded = allocation_unit == IBS_PMC_FETCH ?
      IBS_FETCH_CTL_TO_INTERVAL(request->pm_md.pm_ibs.ibs_ctl) :
      IBS_OP_CTL_TO_INTERVAL(request->pm_md.pm_ibs.ibs_ctl);
  assert(encoded == (allocation_period < allocation_maximum ? allocation_period : allocation_maximum));
  allocation_calls++; request->pm_pmcid = 99;
  return 0;
 }
 if (op == PMC_OP_PMCRELEASESTATS) {
  struct pmc_op_pmcreleasestats *r = va_arg(ap, void *);
  va_end(ap);
  assert(r->pm_pmcid == 42 && r->pm_reserved == 0 && r->pm_rate_throttles == 0);
  calls++;
  if (fail_call) { errno = ENOSYS; return -1; }
  r->pm_rate_throttles = UINT64_MAX;
  return 0;
 }
 if (op == PMC_OP_CONFIGURELOG) {
  const struct pmc_op_configurelog *r = va_arg(ap, void *);
  va_end(ap);
  assert(r->pm_flags == log_flags && r->pm_logfd == log_fd);
  calls++;
  if (fail_call) { errno = EINVAL; return -1; }
  return 0;
 }
 assert(op == PMC_OP_PMCSETCPUFILTER);
 const struct pmc_op_pmccpufilter *request = va_arg(ap, void *);
 va_end(ap);
 assert(request->pm_pmcid == 42 && request->pm_reserved == 0);
 for (unsigned i = 0; i < PMC_CPUFILTER_WORDS; i++) {
  uint64_t expected = i == 0 ? 1ULL | (1ULL << 63) :
      i == 1 ? 1 : i == 63 ? 1ULL << 63 : 0;
  assert(request->pm_cpus[i] == expected);
 }
 calls++;
 if (fail_call) { errno = ENOSYS; return -1; }
 return 0;
}
/* Exercise the production parser, including split records and long paths. */
static void map_reader_test(void)
{
 struct pmclog_map_in_ext m = {0};
 struct pmclog_ev ev;
 void *parser;
 unsigned len;
 m.pl_pid = 42; m.pl_pageshift = 12; m.pl_tsc = 555;
 m.pl_start = 0x600000; m.pl_end = 0x603000; m.pl_offset = 0x12000;
 memset(m.pl_pathname, 'x', sizeof(m.pl_pathname) - 1);
 for (int mode = 0; mode < 6; mode++) {
  len = sizeof(m);
  m.pl_end = mode == 1 ? m.pl_start : 0x603000;
  m.pl_offset = mode == 2 ? UINT64_MAX : 0x12000;
  m.pl_pageshift = mode == 3 ? 64 : 12;
  m.pl_pathname[sizeof(m.pl_pathname) - 1] = mode == 4 ? 'x' : 0;
  if (mode == 5) len = offsetof(struct pmclog_map_in_ext, pl_pathname) - 4;
  m.pl_header = 0xee000000 | PMCLOG_TYPE_MAP_IN_EXT << 16 | len;
  parser = pmclog_open(PMCLOG_FD_NONE); assert(parser != NULL);
  for (unsigned i = 0; i < len; i++) {
   assert(pmclog_feed(parser, (char *)&m + i, 1) == 0);
   int rc = pmclog_read(parser, &ev);
   if (i + 1 != len) assert(rc == -1 && ev.pl_state == PMCLOG_REQUIRE_DATA);
   else if (mode != 0) assert(rc == -1 && ev.pl_state == PMCLOG_ERROR);
   else {
    assert(rc == 0 && ev.pl_state == PMCLOG_OK && ev.pl_type == PMCLOG_TYPE_MAP_IN_EXT);
    assert(ev.pl_tsc == 555 && ev.pl_u.pl_mix.pl_pid == 42);
    assert(ev.pl_u.pl_mix.pl_start == 0x600000 && ev.pl_u.pl_mix.pl_end == 0x603000);
    assert(ev.pl_u.pl_mix.pl_offset == 0x12000 && ev.pl_u.pl_mix.pl_pageshift == 12);
    assert(strlen(ev.pl_u.pl_mix.pl_pathname) == PATH_MAX - 1);
   }
  }
  pmclog_close(parser);
 }
}
/* Exercise the production protection-event parser, including fragmented input. */
static void
protect_reader_test(void)
{
 struct pmclog_map_protect m;
 struct pmclog_ev ev;
 for (int mode = 0; mode < 7; mode++) {
  memset(&m, 0, sizeof(m));
  m.pl_pid = 42; m.pl_oldprot = 1; m.pl_newprot = 5;
  m.pl_start = 0x600000; m.pl_end = 0x601000; m.pl_tsc = 555;
  if (mode == 1) m.pl_end = m.pl_start;
  if (mode == 2) m.pl_reserved = 1;
  if (mode == 3) m.pl_newprot = 13;
  if (mode == 4) m.pl_newprot = m.pl_oldprot;
  if (mode == 5) m.pl_newprot = 3;
  unsigned len = mode == 6 ? sizeof(m) - 4 : sizeof(m);
  m.pl_header = 0xee000000 | PMCLOG_TYPE_MAP_PROTECT << 16 | len;
  void *parser = pmclog_open(PMCLOG_FD_NONE); assert(parser != NULL);
  if (mode == 0) {
   for (unsigned i = 0; i < len; i++) {
    assert(pmclog_feed(parser, (char *)&m + i, 1) == 0);
    int rc = pmclog_read(parser, &ev);
    if (i + 1 != len) assert(rc == -1 && ev.pl_state == PMCLOG_REQUIRE_DATA);
    else assert(rc == 0 && ev.pl_state == PMCLOG_OK);
   }
   assert(ev.pl_type == PMCLOG_TYPE_MAP_PROTECT && ev.pl_tsc == 555);
   assert(ev.pl_u.pl_mp.pl_pid == 42 && ev.pl_u.pl_mp.pl_oldprot == 1);
   assert(ev.pl_u.pl_mp.pl_newprot == 5 && ev.pl_u.pl_mp.pl_start == 0x600000);
   assert(ev.pl_u.pl_mp.pl_end == 0x601000);
  } else {
   assert(pmclog_feed(parser, (char *)&m, len) == 0);
   assert(pmclog_read(parser, &ev) == -1 && ev.pl_state == PMCLOG_ERROR);
  }
  pmclog_close(parser);
 }
}
/* Reject malformed stream fragments before typed records are read. */
static void
invalid_log_reader_test(void)
{
 const uint32_t lengths[] = {0, 4, 12, 17, 65532};
 for (unsigned mode = 0; mode < 2; mode++) {
  for (unsigned i = 0; i < sizeof(lengths) / sizeof(lengths[0]); i++) {
   uint32_t h = 0xee000000 | PMCLOG_TYPE_PMCALLOCATE << 16 | lengths[i];
   struct pmclog_ev ev;
   void *parser = pmclog_open(PMCLOG_FD_NONE);
   assert(parser != NULL);
   if (mode) {
    for (unsigned j = 0; j < 3; j++) {
     assert(pmclog_feed(parser, (char *)&h + j, 1) == 0);
     assert(pmclog_read(parser, &ev) == -1 && ev.pl_state == PMCLOG_REQUIRE_DATA);
    }
    assert(pmclog_feed(parser, (char *)&h + 3, 1) == 0);
   } else assert(pmclog_feed(parser, (char *)&h, sizeof(h)) == 0);
   assert(pmclog_read(parser, &ev) == -1 && ev.pl_state == PMCLOG_ERROR);
   pmclog_close(parser);
  }
 }
 const unsigned types[] = {PMCLOG_TYPE_PMCALLOCATE, PMCLOG_TYPE_PMCALLOCATEDYN,
     PMCLOG_TYPE_CALLCHAIN, PMCLOG_TYPE_INITIALIZE, PMCLOG_TYPE_PROC_CREATE,
     PMCLOG_TYPE_MAP_IN, PMCLOG_TYPE_PMCATTACH};
 for (unsigned i = 0; i < sizeof(types) / sizeof(types[0]); i++) {
  struct pmclog_header h = {0}; struct pmclog_ev ev;
  void *parser = pmclog_open(PMCLOG_FD_NONE);
  assert(parser != NULL);
  h.pl_header = 0xee000000 | types[i] << 16 | sizeof(h);
  assert(pmclog_feed(parser, (char *)&h, sizeof(h)) == 0);
  assert(pmclog_read(parser, &ev) == -1 && ev.pl_state == PMCLOG_ERROR);
  pmclog_close(parser);
 }
 union pmclog_entry chain = {0}; struct pmclog_ev ev;
 size_t oversized = offsetof(struct pmclog_callchain, pl_pc) +
     (PMC_CALLCHAIN_DEPTH_MAX + 1) * sizeof(uintfptr_t);
 if (oversized <= sizeof(chain)) {
  void *parser = pmclog_open(PMCLOG_FD_NONE);
  assert(parser != NULL);
  chain.pl_cc.pl_header = 0xee000000 | PMCLOG_TYPE_CALLCHAIN << 16 | oversized;
  assert(pmclog_feed(parser, (char *)&chain, oversized) == 0);
  assert(pmclog_read(parser, &ev) == -1 && ev.pl_state == PMCLOG_ERROR);
  pmclog_close(parser);
 }
 struct pmclog_pmcallocatedyn dyn = {0};
 void *parser = pmclog_open(PMCLOG_FD_NONE);
 assert(parser != NULL);
 dyn.pl_header = 0xee000000 | PMCLOG_TYPE_PMCALLOCATEDYN << 16 | sizeof(dyn);
 memset(dyn.pl_evname, 'x', sizeof(dyn.pl_evname));
 assert(pmclog_feed(parser, (char *)&dyn, sizeof(dyn)) == 0);
 assert(pmclog_read(parser, &ev) == -1 && ev.pl_state == PMCLOG_ERROR);
 pmclog_close(parser);
}

static void
pmu_index_test(void)
{
#if defined(__amd64__)
 const char *cpu = "GenuineIntel-6-3C";
 const char *first = pmc_pmu_event_get_by_idx(cpu, 0);
 assert(first != NULL && *first != 0);
 assert(pmc_pmu_event_get_by_idx(cpu, -1) == NULL);
 assert(pmc_pmu_event_get_by_idx(cpu, INT_MAX) == NULL);
 struct pmclog_initialize init = {0};
 struct pmclog_pmcallocate alloc = {0};
 struct pmclog_ev ev;
 void *parser = pmclog_open(PMCLOG_FD_NONE);
 assert(parser != NULL);
 init.pl_header = 0xee000000 | PMCLOG_TYPE_INITIALIZE << 16 | sizeof(init);
 strlcpy(init.pl_cpuid, cpu, sizeof(init.pl_cpuid));
 assert(pmclog_feed(parser, (char *)&init, sizeof(init)) == 0);
 assert(pmclog_read(parser, &ev) == 0 && ev.pl_type == PMCLOG_TYPE_INITIALIZE);
 alloc.pl_header = 0xee000000 | PMCLOG_TYPE_PMCALLOCATE << 16 | sizeof(alloc);
 alloc.pl_flags = PMC_F_EV_PMU;
 alloc.pl_event = INT_MAX;
 assert(pmclog_feed(parser, (char *)&alloc, sizeof(alloc)) == 0);
 assert(pmclog_read(parser, &ev) == -1 && ev.pl_state == PMCLOG_ERROR);
 pmclog_close(parser);
#endif
}

static void dynamic_allocation_reader_test(void)
{
 struct pmclog_pmcallocatedyn record = {0};
 struct pmclog_ev ev;
 void *parser = pmclog_open(PMCLOG_FD_NONE);
 assert(parser != NULL);
 record.pl_header = 0xee000000 | PMCLOG_TYPE_PMCALLOCATEDYN << 16 | sizeof(record);
 record.pl_pmcid = 77; record.pl_event = 88; record.pl_flags = PMC_F_DESCENDANTS;
 strlcpy(record.pl_evname, "soft-event", sizeof(record.pl_evname));
 for (unsigned i = 0; i < sizeof(record); i++) {
  assert(pmclog_feed(parser, (char *)&record + i, 1) == 0);
  int rc = pmclog_read(parser, &ev);
  if (i + 1 != sizeof(record)) assert(rc == -1 && ev.pl_state == PMCLOG_REQUIRE_DATA);
  else assert(rc == 0 && ev.pl_type == PMCLOG_TYPE_PMCALLOCATEDYN &&
      ev.pl_u.pl_ad.pl_pmcid == 77 && ev.pl_u.pl_ad.pl_event == 88 &&
      ev.pl_u.pl_ad.pl_flags == PMC_F_DESCENDANTS &&
      !strcmp(ev.pl_u.pl_ad.pl_evname, "soft-event"));
 }
 pmclog_close(parser);
}
static void stats_reader_test(void)
{
 struct pmclog_sample_stats st = {0};
 struct pmclog_ev ev;
 _Static_assert(sizeof(st) == 32, "summary wire size");
 _Static_assert(sizeof(struct pmc_op_pmcreleasestats) == 16, "release request size");
 _Static_assert(offsetof(struct pmc_op_pmcreleasestats, pm_rate_throttles) == 8,
     "release counter offset");
 _Static_assert(sizeof(struct pmclog_ev_sample_stats) <= sizeof(struct pmclog_ev_pmcattach),
     "summary must not enlarge public event union");
 _Static_assert(_Alignof(struct pmclog_ev_sample_stats) <= _Alignof(struct pmclog_ev_procexit),
     "summary must not increase public event alignment");
 _Static_assert(offsetof(struct pmclog_sample_stats, pl_rate_throttles) == 24,
     "summary counter offset");
 for (unsigned mode = 0; mode < 3; mode++) {
  unsigned len = mode == 2 ? sizeof(st) - 4 : sizeof(st);
  st.pl_header = 0xee000000 | PMCLOG_TYPE_SAMPLE_STATS << 16 | len;
  st.pl_pmcid = 77; st.pl_rate_throttles = UINT64_MAX;
  st.pl_reserved = mode == 1;
  void *parser = pmclog_open(PMCLOG_FD_NONE); assert(parser != NULL);
  for (unsigned i = 0; i < len; i++) {
   assert(pmclog_feed(parser, (char *)&st + i, 1) == 0);
   int rc = pmclog_read(parser, &ev);
   if (i + 1 != len) assert(rc == -1 && ev.pl_state == PMCLOG_REQUIRE_DATA);
   else if (mode) assert(rc == -1 && ev.pl_state == PMCLOG_ERROR);
   else assert(rc == 0 && ev.pl_u.pl_stats.pl_pmcid == 77 &&
       ev.pl_u.pl_stats.pl_rate_throttles == UINT64_MAX);
  }
  pmclog_close(parser);
 }
}
static void gap_reader_test(void)
{
 struct pmclog_sample_gap gap = {0};
 struct pmclog_ev ev;
 _Static_assert(sizeof(gap) == 24, "gap wire size");
 _Static_assert(sizeof(struct pmclog_ev_sample_gap) <= sizeof(struct pmclog_ev_pmcattach),
     "gap must not enlarge public event union");
 for (unsigned mode = 0; mode < 12; mode++) {
  unsigned len = mode == 5 ? sizeof(gap) - 4 : sizeof(gap);
  gap.pl_header = 0xee000000 | PMCLOG_TYPE_SAMPLE_GAP << 16 | len;
  gap.pl_pmcid = mode == 6 || mode == 8 || mode == 9 || mode == 11 ? PMC_ID_INVALID : 77;
  gap.pl_reasons = mode == 9 || mode == 10 ? PMCLOG_GAP_SYSTEM_LOSS :
      mode == 11 ? PMCLOG_GAP_SYSTEM_LOSS | PMCLOG_GAP_IBS_UNATTRIBUTED :
      mode == 6 || mode == 7 ? PMCLOG_GAP_IBS_UNATTRIBUTED :
      mode == 8 ? PMCLOG_GAP_IBS_UNATTRIBUTED | PMCLOG_GAP_IBS_STOP :
      mode == 1 ? 0 : mode == 2 ? 16 :
      mode == 3 ? PMCLOG_GAP_IBS_STOP : mode == 4 ? (PMCLOG_GAP_THREAD_STATE | PMCLOG_GAP_IBS_STOP) : PMCLOG_GAP_THREAD_STATE;
  void *parser = pmclog_open(PMCLOG_FD_NONE); assert(parser != NULL);
  for (unsigned i = 0; i < len; i++) {
   assert(pmclog_feed(parser, (char *)&gap + i, 1) == 0);
   int rc = pmclog_read(parser, &ev);
   if (i + 1 != len) assert(rc == -1 && ev.pl_state == PMCLOG_REQUIRE_DATA);
   else if (mode == 1 || mode == 2 || mode == 5 || mode == 7 || mode == 8 || mode == 10 || mode == 11) assert(rc == -1 && ev.pl_state == PMCLOG_ERROR);
   else assert(rc == 0 && ev.pl_type == PMCLOG_TYPE_SAMPLE_GAP &&
       ev.pl_u.pl_gap.pl_pmcid == gap.pl_pmcid &&
       ev.pl_u.pl_gap.pl_reasons == gap.pl_reasons);
  }
  pmclog_close(parser);
 }
}
static void allocation_period_test(void)
{
#if defined(__amd64__)
 unsigned a, b, c, d, features = 0;
 __cpuid(0x80000000, a, b, c, d);
 if (a >= CPUID_IBSID) { __cpuid(CPUID_IBSID, a, b, c, d); features = a; }
 allocation_test = 1;
 assert(pmc_init() == 0);
 for (allocation_unit = IBS_PMC_FETCH; allocation_unit <= IBS_PMC_OP; allocation_unit++) {
  const char *event = allocation_unit == IBS_PMC_FETCH ? "ibs-fetch" : "ibs-op";
  allocation_maximum = allocation_unit == IBS_PMC_FETCH ? IBS_FETCH_MAX_RATE :
      (features & CPUID_IBSID_OPCNTEXT) ? IBS_OP_MAX_RATE : IBS_OP_MAX_RATE_PREEXT;
  uint64_t periods[] = {65536, allocation_maximum, allocation_maximum + 16,
      4294967296ULL, IBS_SAMPLE_MAX_PERIOD};
  for (unsigned i = 0; i < sizeof(periods) / sizeof(periods[0]); i++) {
   pmc_id_t id = 0;
   allocation_period = periods[i];
   int before = allocation_calls;
   assert(pmc_allocate(event, PMC_MODE_TS, 0, PMC_CPU_ANY, &id, allocation_period) == 0);
   assert(id == 99 && allocation_calls == before + 1);
  }
  if (allocation_unit == IBS_PMC_FETCH || (features & CPUID_IBSID_RDWROPCNT)) {
   const char *frequency_event = allocation_unit == IBS_PMC_FETCH ?
       "ibs-fetch,freq=1000" : "ibs-op,freq=1000";
   pmc_id_t id = 0;
   allocation_period = 65536; allocation_frequency = 1000;
   assert(pmc_allocate(frequency_event, PMC_MODE_TS, 0, PMC_CPU_ANY,
       &id, allocation_period) == 0 && id == 99);
   allocation_frequency = 0;
  }
  const char *bad_frequency[] = {"freq=0", "freq=100001", "freq=-1",
      "freq=+1", "freq= 1", "freq=1x", "freq=99999999999999999999",
      "freq=1,freq=2"};
  for (unsigned i = 0; i < sizeof(bad_frequency) / sizeof(bad_frequency[0]); i++) {
   char spec[128]; pmc_id_t id = 0; int before = allocation_calls;
   snprintf(spec, sizeof(spec), "%s,%s", event, bad_frequency[i]);
   assert(pmc_allocate(spec, PMC_MODE_TS, 0, PMC_CPU_ANY, &id, 65536) == -1 && errno == EINVAL);
   assert(allocation_calls == before);
  }
  uint64_t bad[] = {65520, 65537, IBS_SAMPLE_MAX_PERIOD + 16, UINT64_MAX};
  for (unsigned i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
   pmc_id_t id = 0;
   int before = allocation_calls;
   assert(pmc_allocate(event, PMC_MODE_TS, 0, PMC_CPU_ANY, &id, bad[i]) == -1 && errno == EINVAL);
   assert(allocation_calls == before);
  }
 }
 allocation_lbr = 1; allocation_period = 65536; allocation_frequency = 1000;
 pmc_id_t lbr_id = 0;
 assert(pmc_allocate("k8-fr-retired-taken-branches,usr,freq=1000", PMC_MODE_TS,
     PMC_F_LBR, PMC_CPU_ANY, &lbr_id, allocation_period) == 0 && lbr_id == 99);
 const char *bad_lbr[] = {"freq=0", "freq=100001", "freq=-1", "freq=+1",
     "freq= 1", "freq=1x", "freq=99999999999999999999", "freq=1,freq=2"};
 for (unsigned i = 0; i < sizeof(bad_lbr) / sizeof(bad_lbr[0]); i++) {
  char spec[128]; int before = allocation_calls;
  snprintf(spec, sizeof(spec), "k8-fr-retired-taken-branches,usr,%s", bad_lbr[i]);
  assert(pmc_allocate(spec, PMC_MODE_TS, PMC_F_LBR, PMC_CPU_ANY,
      &lbr_id, allocation_period) == -1 && errno == EINVAL);
  assert(allocation_calls == before);
 }
 assert(pmc_allocate("k8-fr-retired-taken-branches,usr,freq=1000", PMC_MODE_TS,
     0, PMC_CPU_ANY, &lbr_id, allocation_period) == -1 && errno == EINVAL);
 allocation_lbr = 0; allocation_frequency = 0;
#endif
}
int main(void)
{
 int cpus[] = {4095, 0, 64, 63, 0}, bad = -1;
 assert(pmc_set_cpu_filter(42, NULL, 1) == -1 && errno == EINVAL);
 assert(pmc_set_cpu_filter(42, cpus, 0) == -1 && errno == EINVAL);
 assert(pmc_set_cpu_filter(42, cpus, 4097) == -1 && errno == EINVAL);
 assert(pmc_set_cpu_filter(42, &bad, 1) == -1 && errno == EINVAL);
 bad = 4096;
 assert(pmc_set_cpu_filter(42, &bad, 1) == -1 && errno == EINVAL);
 assert(calls == 0);
 assert(pmc_set_cpu_filter(42, cpus, 5) == 0 && calls == 1);
 fail_call = 1;
 assert(pmc_set_cpu_filter(42, cpus, 5) == -1 && errno == ENOSYS && calls == 2);
 fail_call = 0;
 log_fd = 10;
 assert(pmc_configure_logfile(log_fd) == 0 && calls == 3);
 log_flags = PMC_LOG_F_MAP_EXT | PMC_LOG_F_SAMPLE_STATS | PMC_LOG_F_UNCOMMITTED | PMC_LOG_F_MAP_PROTECT;
 assert(pmc_configure_logfile_flags(log_fd, log_flags) == 0 && calls == 4);
 assert(pmc_configure_logfile_flags(-1, log_flags) == -1 && errno == EINVAL);
 assert(pmc_configure_logfile_flags(log_fd, 16) == -1 && errno == EINVAL && calls == 4);
 fail_call = 1;
 assert(pmc_configure_logfile_flags(log_fd, log_flags) == -1 && errno == EINVAL && calls == 5);
 fail_call = 0; log_fd = -1; log_flags = 0;
 assert(pmc_configure_logfile(-1) == 0 && calls == 6);
 uint64_t throttles = 9;
 assert(pmc_release_with_stats(42, NULL) == -1 && errno == EINVAL && calls == 6);
 assert(pmc_release_with_stats(42, &throttles) == 0 && throttles == UINT64_MAX && calls == 7);
 fail_call = 1; throttles = 9;
 assert(pmc_release_with_stats(42, &throttles) == -1 && errno == ENOSYS && throttles == 9 && calls == 8);
 fail_call = 0;
 map_reader_test();
 protect_reader_test();
 stats_reader_test();
 gap_reader_test();
 dynamic_allocation_reader_test();
 invalid_log_reader_test();
 pmu_index_test();
 allocation_period_test();
 puts("CPU filter API mock checks passed");
 return 0;
}
