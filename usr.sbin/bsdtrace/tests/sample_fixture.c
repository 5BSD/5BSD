/* SPDX-License-Identifier: BSD-2-Clause */
#include <sys/param.h>
#include <sys/cpuset.h>
#include <sys/pmc.h>
#include <sys/pmclog.h>
#include <sys/thr.h>
#include <pthread.h>
#include <stddef.h>
#include <sys/wait.h>
#include <unistd.h>
#include <errno.h>
#include <dev/hwpmc/hwpmc_ibs.h>
#include "sample_options.h"
#include <dev/hwpmc/hwpmc_cpu_filter.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
/* Exercise hardware-independent planning with synthetic CPU capabilities. */
static int options_test(void)
{
 const unsigned base = CPUID_IBSID_IBSFFV | CPUID_IBSID_OPSAM | CPUID_IBSID_FETCHSAM;
 const unsigned modern = base | CPUID_IBSID_OPCNT | CPUID_IBSID_OPCNTEXT |
     CPUID_IBSID_ZEN4IBSEXTENSIONS | CPUID_IBSID_IBSLOADLATENCYFILT |
     CPUID_IBSID_FETCHLATFILTERING | CPUID_IBSID_ADDRBIT63FILTERING |
     CPUID_IBSID_STRMSTANDRMTSOCKET | CPUID_IBSID_IBSDIS | CPUID_IBSID_RDWROPCNT;
 struct sample_options o = { .backend = "ibs-op", .period = 65536 };
 char event[SAMPLE_EVENT_SIZE];
 const char *error;
#define CHECK(x) do { if (!(x)) { fprintf(stderr, "options check failed at %d: %s\n", __LINE__, #x); return 1; } } while (0)
#define OK(bits) CHECK(sample_event(&o, bits, 7, event) == NULL)
#define BAD(bits, message) do { error = sample_event(&o, bits, 7, event); CHECK(error != NULL && strstr(error, message) != NULL); } while (0)
 uint64_t mask[PMC_CPUFILTER_WORDS] = {0};
 CHECK(!pmc_cpu_filter_valid(mask, 4096));
 CHECK(!pmc_cpu_filter_valid(NULL, 4096));
 CHECK(pmc_cpu_filter_matches(NULL, 100));
 for (unsigned cpu = 0; cpu < PMC_CPUFILTER_MAXCPU; cpu++) {
  memset(mask, 0, sizeof(mask));
  mask[cpu / 64] = 1ULL << (cpu % 64);
  CHECK(pmc_cpu_filter_matches(mask, cpu));
  CHECK(!pmc_cpu_filter_matches(mask, (cpu + 1) % PMC_CPUFILTER_MAXCPU));
  CHECK(!pmc_cpu_filter_matches(mask, PMC_CPUFILTER_MAXCPU));
  CHECK(pmc_cpu_filter_valid(mask, cpu + 1));
  CHECK(!pmc_cpu_filter_valid(mask, cpu));
 }
 mask[0] = 1;
 CHECK(!pmc_cpu_filter_valid(mask, 64)); /* High bits must not be ignored. */
 int cpus[8];
 unsigned ncpus;
 CHECK(sample_cpus("2,0-1,1,7", cpus, 8, &ncpus) == NULL);
 CHECK(ncpus == 4 && cpus[0] == 0 && cpus[1] == 1 && cpus[2] == 2 && cpus[3] == 7);
 CHECK(sample_cpus("4095", cpus, 8, &ncpus) == NULL && ncpus == 1 && cpus[0] == 4095);
 CHECK(sample_cpus("0-8", cpus, 8, &ncpus) != NULL);
 const char *bad_cpus[] = {"", "-1", "1-0", "1-", "1,", ",1", "1,,2", "1 2", "1,+2", "4096", "0-4096", "999999999999999999999", NULL};
 for (unsigned i = 0; bad_cpus[i] != NULL; i++)
  CHECK(sample_cpus(bad_cpus[i], cpus, 8, &ncpus) != NULL);
 OK(base); CHECK(!strcmp(event, "ibs-op"));
 OK(modern); CHECK(!strcmp(event, "ibs-op,opcount"));
 o.count_mode = "cycles"; OK(modern); CHECK(!strcmp(event, "ibs-op"));
 o.count_mode = "ops"; BAD(base, "operation counting");
 o.count_mode = "invalid"; BAD(modern, "count mode"); o.count_mode = NULL;
 o.period = 4096; BAD(modern, "65536");
 o.period = 65537; BAD(modern, "multiple of 16");
 o.period = 134217712; OK(modern); OK(base);
 o.period = 134217728; OK(modern); OK(base);
 o.period = IBS_SAMPLE_MAX_PERIOD; OK(base); OK(modern);
 o.period += 16; BAD(modern, "4611686018427387888");
 o.period = UINT64_MAX; BAD(base, "multiple of 16"); o.period = 65536;
 o.privilege = "user"; BAD(base, "hardware privilege"); OK(modern);
 CHECK(!strcmp(event, "ibs-op,opcount,usr"));
 o.software_filter = true; OK(base); CHECK(!strcmp(event, "ibs-op,usr,swfilt"));
 o.privilege = "kernel"; OK(base); CHECK(!strcmp(event, "ibs-op,os,swfilt"));
 o.privilege = "all"; OK(base); CHECK(!strcmp(event, "ibs-op,swfilt"));
 o.software_filter = false;
 o.privilege = "kernel"; OK(modern); CHECK(strstr(event, ",os") != NULL);
 o.privilege = "all"; OK(base); CHECK(!strcmp(event, "ibs-op"));
 o.privilege = "invalid"; BAD(modern, "privilege must"); o.privilege = NULL;
 o.l3_miss = true; BAD(base, "L3 miss"); OK(modern);
 o.load_latency = 128; BAD(base, "L3 miss"); OK(modern); CHECK(strstr(event, "ldlat=128") != NULL);
 o.load_latency = 129; BAD(modern, "multiple of 128");
 o.load_latency = 2048; OK(modern); o.load_latency = 2176; BAD(modern, "2048");
 o.load_latency = 0; o.l3_miss = false;
 o.streaming_stores = true; BAD(base, "streaming store"); OK(modern);
 CHECK(strstr(event, ",streamstore") != NULL); o.streaming_stores = false;
 o.event = "cycles"; BAD(modern, "requires lbr"); o.event = NULL;
 o.frequency = 100; BAD(base, "readable current counter");
 OK(modern); CHECK(strstr(event, ",freq=100") != NULL);
 o.frequency = IBS_FREQUENCY_MAX + 1; BAD(modern, "frequency exceeds");
 o.frequency = 100; o.backend = "ibs-fetch"; OK(base);
 CHECK(strstr(event, ",freq=100") != NULL);
 o.frequency = 0; OK(base); CHECK(!strcmp(event, "ibs-fetch,randomize"));
 o.period = 1048560; OK(base); o.period = 1048576; OK(base); OK(modern); o.period = 65536;
 o.randomize = "off"; OK(base); CHECK(!strcmp(event, "ibs-fetch"));
 o.randomize = "invalid"; BAD(base, "randomize must"); o.randomize = "on";
 o.fetch_latency = 128; BAD(base, "fetch latency filtering"); OK(modern);
 CHECK(strstr(event, ",fetchlat=128") != NULL);
 o.fetch_latency = 1920; OK(modern);
 o.fetch_latency = 129; BAD(modern, "multiple of 128");
 o.fetch_latency = 2048; BAD(modern, "1920"); o.fetch_latency = 0;
 o.count_mode = "ops"; BAD(modern, "require ibs-op"); o.count_mode = NULL;
 o.backend = "lbr"; BAD(modern, "require ibs-fetch"); o.randomize = NULL;
 o.frequency = 100; OK(0); CHECK(strstr(event, ",freq=100") != NULL);
 o.frequency = AMD_LBR_FREQUENCY_MAX + 1; BAD(0, "frequency exceeds"); o.frequency = 0;
 OK(0); CHECK(!strcmp(event, "k8-fr-retired-taken-branches,usr"));
 CHECK(sample_event(&o, modern, 3, event) != NULL);
 o.event = "cycles"; OK(0); CHECK(!strcmp(event, "k8-bu-cpu-clk-unhalted,usr"));
 o.event = "instructions"; OK(0); CHECK(!strcmp(event, "k8-fr-retired-x86-instructions,usr"));
 o.event = "branch-misses"; OK(0); CHECK(strstr(event, "branches-mispredicted,usr") != NULL);
 o.event = "branches"; OK(0); o.event = "cycles,os"; BAD(0, "LBR event must");
 o.event = NULL; o.privilege = "kernel"; BAD(0, "user privilege only");
 o.privilege = "all"; BAD(0, "user privilege only"); o.privilege = "user";
 o.branches = "any"; OK(0); CHECK(strstr(event, ",lbr_mask=0xfc") != NULL);
 o.branches = "calls,returns"; OK(0); CHECK(strstr(event, ",lbr_mask=0x38") != NULL);
 o.branches = "conditional"; OK(0); CHECK(strstr(event, ",lbr_mask=0x4") != NULL);
 o.branches = "direct-calls"; OK(0); CHECK(strstr(event, ",lbr_mask=0x8") != NULL);
 o.branches = "indirect-calls"; OK(0); CHECK(strstr(event, ",lbr_mask=0x10") != NULL);
 o.branches = "indirect-jumps,direct-jumps"; OK(0); CHECK(strstr(event, ",lbr_mask=0xc0") != NULL);
 o.branches = ""; BAD(0, "invalid LBR branches");
 o.branches = "calls,"; BAD(0, "invalid LBR branches");
 o.branches = "any,calls"; BAD(0, "invalid LBR branches");
 o.branches = "kernel"; BAD(0, "invalid LBR branches");
 o.backend = "ibs-op"; BAD(modern, "requires lbr"); o.backend = "lbr";
 o.branches = NULL;
 o.period = 4097; OK(0); o.period = 4095; BAD(0, "4096");
 o.period = 4294967295ULL; OK(0); o.period++; BAD(0, "4294967295");
 o.period = 65536; o.l3_miss = true; BAD(0, "requires IBS");
 o.l3_miss = false; o.backend = "invalid"; BAD(modern, "unknown sample backend");
 return 0;
#undef BAD
#undef OK
#undef CHECK
}
static int filter_policy_test(void)
{
 const uint64_t user = 0x401000, kernel = 0xffffffff80001000ULL;
 const unsigned both = IBS_FILTER_USER | IBS_FILTER_KERNEL;
#define ACCEPT(dom, rip, valid, data3, addr, branch, target) \
 ibs_filter_accept(dom, rip, valid, data3, addr, branch, target)
#define REQUIRE(c) do { if (!(c)) { fprintf(stderr, "filter policy failed at line %d\n", __LINE__); return 1; } } while (0)
 REQUIRE(ACCEPT(IBS_FILTER_USER, user, 1, 0, 0, 0, 0));
 REQUIRE(!ACCEPT(IBS_FILTER_USER, kernel, 1, 0, 0, 0, 0));
 REQUIRE(ACCEPT(IBS_FILTER_KERNEL, kernel, 1, 0, 0, 0, 0));
 REQUIRE(!ACCEPT(IBS_FILTER_KERNEL, user, 1, 0, 0, 0, 0));
 REQUIRE(!ACCEPT(IBS_FILTER_USER, user, 0, 0, 0, 0, 0));
 REQUIRE(!ACCEPT(IBS_FILTER_KERNEL, kernel, 0, 0, 0, 0, 0));
 REQUIRE(ACCEPT(both, kernel, 0, 0, 0, 0, 0));
 REQUIRE(ACCEPT(both, user, 0, 0, 0, 0, 0));
 REQUIRE(!ACCEPT(IBS_FILTER_USER, user, 1, IBS_OP_DATA3_DCLINADDRVALID, kernel, 0, 0));
 REQUIRE(ACCEPT(IBS_FILTER_USER, user, 1, IBS_OP_DATA3_DCLINADDRVALID, user, 0, 0));
 REQUIRE(ACCEPT(IBS_FILTER_USER, user, 1, 0, kernel, 0, 0));
 REQUIRE(!ACCEPT(IBS_FILTER_USER, user, 1, 0, 0, 1, kernel));
 REQUIRE(ACCEPT(IBS_FILTER_USER, user, 1, 0, 0, 1, user));
 REQUIRE(ACCEPT(IBS_FILTER_USER, user, 1, 0, 0, 0, kernel));
 REQUIRE(ACCEPT(both, user, 1, IBS_OP_DATA3_DCLINADDRVALID, kernel, 1, kernel));
 REQUIRE(!ACCEPT(0, user, 1, 0, 0, 0, 0));
 REQUIRE(!ACCEPT(0, kernel, 1, 0, 0, 0, 0));
#undef REQUIRE
#undef ACCEPT
 return 0;
}
static unsigned hdr(unsigned type, unsigned size) { return 0xee000000 | type << 16 | size; }

static void metadata_records(const char *mode)
{
 struct pmclog_map_in mi = {0};
 struct pmclog_map_out mo = {0};
 struct pmclog_proccreate pc = {0};
 struct pmclog_procexec ex = {0};
 struct pmclog_procfork pf = {0};
 struct pmclog_procexit pe = {0};
 struct pmclog_sysexit se = {0};
 size_t len;
#define EMIT(v, t) do { (v).pl_header = hdr(t, sizeof(v)); fwrite(&(v), sizeof(v), 1, stdout); } while (0)
 if (!strncmp(mode, "metadata-alloc", 14)) {
  struct pmclog_pmcallocate fixed = {0};
  struct pmclog_pmcallocatedyn dyn = {0};
  fixed.pl_header = hdr(PMCLOG_TYPE_PMCALLOCATE, sizeof(fixed));
  fixed.pl_tsc = 90; fixed.pl_pmcid = 7; fixed.pl_event = 123;
  fixed.pl_flags = PMC_F_LBR; fixed.pl_rate = 4294967296ULL;
  if (!strcmp(mode, "metadata-alloc-short")) {
   fixed.pl_header = hdr(PMCLOG_TYPE_PMCALLOCATE, sizeof(fixed) - 4);
   fwrite(&fixed, sizeof(fixed) - 4, 1, stdout);
  } else fwrite(&fixed, sizeof(fixed), 1, stdout);
  dyn.pl_header = hdr(PMCLOG_TYPE_PMCALLOCATEDYN, sizeof(dyn));
  dyn.pl_tsc = 91; dyn.pl_pmcid = 8; dyn.pl_event = 456;
  dyn.pl_flags = PMC_F_DESCENDANTS; strcpy(dyn.pl_evname, "soft-event");
  if (!strcmp(mode, "metadata-alloc-badname")) memset(dyn.pl_evname, 'x', sizeof(dyn.pl_evname));
  if (!strcmp(mode, "metadata-alloc-dynshort")) {
   dyn.pl_header = hdr(PMCLOG_TYPE_PMCALLOCATEDYN, sizeof(dyn) - 4);
   fwrite(&dyn, sizeof(dyn) - 4, 1, stdout);
  } else fwrite(&dyn, sizeof(dyn), 1, stdout);
  fixed.pl_tsc = 92; fixed.pl_pmcid = 0x10009; fixed.pl_rate = 12345;
  fwrite(&fixed, sizeof(fixed), 1, stdout);
 }
 pc.pl_pid = 42; pc.pl_tsc = 100; strcpy(pc.pl_pcomm, "worker\n");
 if (!strcmp(mode, "metadata-bad-comm")) memset(pc.pl_pcomm, 'x', sizeof(pc.pl_pcomm));
 EMIT(pc, PMCLOG_TYPE_PROC_CREATE);
 mi.pl_pid = 42; mi.pl_tsc = 101; mi.pl_start = 0x400000; mi.pl_pageshift = 12;
 strcpy(mi.pl_pathname, "/tmp/a\"b\\c\n\377");
 len = roundup2(offsetof(struct pmclog_map_in, pl_pathname) + strlen(mi.pl_pathname) + 1, 4);
 if (!strcmp(mode, "metadata-bad-path")) {
  memset(mi.pl_pathname, 'x', sizeof(mi.pl_pathname)); len = sizeof(mi);
 }
 if (!strcmp(mode, "metadata-short-map")) len = offsetof(struct pmclog_map_in, pl_pathname);
 mi.pl_header = hdr(PMCLOG_TYPE_MAP_IN, len); fwrite(&mi, len, 1, stdout);
 pf.pl_oldpid = 42; pf.pl_newpid = 43; pf.pl_tsc = 102;
 if (!strcmp(mode, "metadata-short-fork")) {
  pf.pl_header = hdr(PMCLOG_TYPE_PROCFORK, sizeof(struct pmclog_header));
  fwrite(&pf, sizeof(struct pmclog_header), 1, stdout);
 } else EMIT(pf, PMCLOG_TYPE_PROCFORK);
 ex.pl_pid = 43; ex.pl_pmcid = 7; ex.pl_tsc = 103;
 ex.pl_base = 0x800000; ex.pl_dyn = 0x600000; strcpy(ex.pl_pathname, "/bin/worker");
 len = roundup2(offsetof(struct pmclog_procexec, pl_pathname) + strlen(ex.pl_pathname) + 1, 4);
 if (!strcmp(mode, "metadata-bad-exec")) {
  memset(ex.pl_pathname, 'x', sizeof(ex.pl_pathname)); len = sizeof(ex);
 }
 ex.pl_header = hdr(PMCLOG_TYPE_PROCEXEC, len); fwrite(&ex, len, 1, stdout);
 mo.pl_pid = 42; mo.pl_tsc = 13000; mo.pl_start = 0x400000; mo.pl_end = 0x410000;
 if (!strcmp(mode, "metadata-bad-range")) mo.pl_end = mo.pl_start - 1;
 EMIT(mo, PMCLOG_TYPE_MAP_OUT);
 /* Deliberately precede an older buffered sample in file order. */
 pe.pl_pid = 42; pe.pl_pmcid = 7; pe.pl_tsc = 13001; pe.pl_value = 123456;
 EMIT(pe, PMCLOG_TYPE_PROCEXIT);
 se.pl_pid = 43; se.pl_tsc = 13002; EMIT(se, PMCLOG_TYPE_SYSEXIT);
#undef EMIT
}

static void extended_map(const char *mode)
{
 struct pmclog_map_in_ext m = {0};
 size_t len;
 m.pl_pid = 42; m.pl_tsc = 110; m.pl_pageshift = 12;
 m.pl_start = 0x600000; m.pl_end = 0x603000; m.pl_offset = 0x12000;
 strcpy(m.pl_pathname, "/bin/worker");
 if (!strcmp(mode, "mapext-utf8"))
  strcpy(m.pl_pathname, "/tmp/caf\303\251-\360\237\230\200");
 if (!strcmp(mode, "mapext-invalid-utf8"))
  strcpy(m.pl_pathname, "/tmp/\300\257-\355\240\200-\364\220\200\200-\342X");
 len = roundup2(offsetof(struct pmclog_map_in_ext, pl_pathname) + strlen(m.pl_pathname) + 1, 4);
 if (!strcmp(mode, "mapext-empty")) m.pl_end = m.pl_start;
 if (!strcmp(mode, "mapext-wrap")) m.pl_end = m.pl_start - 1;
 if (!strcmp(mode, "mapext-offset-wrap")) m.pl_offset = UINT64_MAX - 1;
 if (!strcmp(mode, "mapext-shift")) m.pl_pageshift = 64;
 if (!strcmp(mode, "mapext-short")) len = offsetof(struct pmclog_map_in_ext, pl_pathname) - 4;
 if (!strcmp(mode, "mapext-bad-path")) {
  memset(m.pl_pathname, 'x', sizeof(m.pl_pathname)); len = sizeof(m);
 }
 m.pl_header = hdr(PMCLOG_TYPE_MAP_IN_EXT, len);
 fwrite(&m, len, 1, stdout);
}
/* A separate process alternates its affinity; it changes no system policy. */
static int
migration_workload(bool report_only)
{
 cpuset_t allowed, one;
 int cpus[2], count = 0;
 volatile unsigned long value = 1;
 CPU_ZERO(&allowed);
 if (cpuset_getaffinity(CPU_LEVEL_WHICH, CPU_WHICH_PID, -1,
     sizeof(allowed), &allowed) != 0) return (77);
 for (int i = 0; i < CPU_SETSIZE && count < 2; i++)
  if (CPU_ISSET(i, &allowed)) cpus[count++] = i;
 if (count < 2) return (77);
 if (report_only) { printf("%d %d\n", cpus[0], cpus[1]); return (0); }
 for (int round = 0; round < 24; round++) {
  CPU_ZERO(&one); CPU_SET(cpus[round & 1], &one);
  if (cpuset_setaffinity(CPU_LEVEL_WHICH, CPU_WHICH_PID, -1,
      sizeof(one), &one) != 0) { perror("set migration affinity"); return (1); }
  for (unsigned i = 0; i < 2000000; i++) value = value * 3 + i + 1;
 }
 (void)value;
 return (0);
}

/* Dependent loads through a 128 MiB cycle generate long-latency accesses. */
static int
latency_workload(void)
{
 const uint32_t count = 1U << 25, mask = count - 1;
 uint32_t *table, index = 0;
 volatile uint32_t result;
 table = malloc((size_t)count * sizeof(*table));
 if (table == NULL) return 1;
 for (uint32_t i = 0; i < count; i++) table[i] = (i * 5 + 1) & mask;
 for (unsigned i = 0; i < 8000000; i++) index = table[index];
 result = index;
 (void)result;
 free(table);
 return 0;
}

#define THREAD_WORKERS 4
struct thread_work {
 pthread_barrier_t *barrier;
 long tid;
 int error;
};
static void *
thread_worker(void *arg)
{
 struct thread_work *work = arg;
 volatile unsigned long value = 1;
 int error;
 work->error = thr_self(&work->tid);
 error = pthread_barrier_wait(work->barrier);
 if (error != 0 && error != PTHREAD_BARRIER_SERIAL_THREAD) work->error = error;
 for (unsigned i = 0; i < 40000000; i++) value = value * 3 + i + 1;
 (void)value;
 return NULL;
}
static int
thread_workload(void)
{
 pthread_t threads[THREAD_WORKERS];
 struct thread_work work[THREAD_WORKERS] = {0};
 pthread_barrier_t barrier;
 int error;
 if (pthread_barrier_init(&barrier, NULL, THREAD_WORKERS + 1) != 0) return 1;
 for (unsigned i = 0; i < THREAD_WORKERS; i++) {
  work[i].barrier = &barrier;
  if (pthread_create(&threads[i], NULL, thread_worker, &work[i]) != 0)
   return 1; /* Process exit also stops workers waiting at the barrier. */
 }
 error = pthread_barrier_wait(&barrier);
 if (error != 0 && error != PTHREAD_BARRIER_SERIAL_THREAD) return 1;
 for (unsigned i = 0; i < THREAD_WORKERS; i++)
  if (pthread_join(threads[i], NULL) != 0 || work[i].error != 0) return 1;
 if (pthread_barrier_destroy(&barrier) != 0) return 1;
 for (unsigned i = 0; i < THREAD_WORKERS; i++) printf("%ld\n", work[i].tid);
 return 0;
}

int main(int argc, char **argv)
{
 struct pmclog_initialize in = {0};
 struct pmclog_callchain cc = {0};
 struct pmclog_header end = {0};
 unsigned char *mh = (unsigned char *)cc.pl_pc;
 unsigned n = 10, type = PMC_CC_MULTIPART_IBS_OP, len;
 const char *mode = argc > 1 ? argv[1] : "ibs-op";
 if (!strcmp(mode, "latency-workload")) return latency_workload();
 if (!strcmp(mode, "thread-workload")) return thread_workload();
 if (!strcmp(mode, "migration-cpus")) return migration_workload(true);
 if (!strcmp(mode, "migration-workload")) return migration_workload(false);
 if (!strcmp(mode, "filter-policy")) return filter_policy_test();
 if (!strcmp(mode, "options")) return options_test();
 in.pl_header = hdr(PMCLOG_TYPE_INITIALIZE, sizeof(in));
 if (!strcmp(mode, "uncommitted"))
  in.pl_header = PMCLOG_HEADER_UNCOMMITTED(in.pl_header);
 in.pl_version = PMC_VERSION; in.pl_tsc_freq = 1000000000;
 strcpy(in.pl_cpuid, "AuthenticAMD-25-75-2");
 if (!strcmp(mode, "erratum1285-b1") || !strcmp(mode, "erratum1285-empty")) strcpy(in.pl_cpuid, "AuthenticAMD-25-01-1");
 if (!strcmp(mode, "erratum1285-b2")) strcpy(in.pl_cpuid, "AuthenticAMD-25-01-2");
 if (!strcmp(mode, "erratum1285-other")) strcpy(in.pl_cpuid, "AuthenticAMD-25-01-0");
 if (!strncmp(mode, "src-legacy-", 11)) strcpy(in.pl_cpuid, "AuthenticAMD-23-01-2");
 if (!strncmp(mode, "src-erratum-", 12)) strcpy(in.pl_cpuid, "AuthenticAMD-25-01-2");
 if (!strcmp(mode, "src-bad-cache-state")) strcpy(in.pl_cpuid, "AuthenticAMD-25-20-2");
 if (!strcmp(mode, "src-bad-model")) strcpy(in.pl_cpuid, "AuthenticAMD-25-117-2");
 if (!strcmp(mode, "src-no-terminator")) memset(in.pl_cpuid + 13, '0', sizeof(in.pl_cpuid) - 13);
 if (!strcmp(mode, "fork-workload")) {
  pid_t child = fork(), waited;
  int status;
  if (child < 0) return 1;
  if (child > 0) {
   printf("%d\n", child);
   do { waited = waitpid(child, &status, 0); } while (waited < 0 && errno == EINTR);
   return waited == child && WIFEXITED(status) ? WEXITSTATUS(status) : 1;
  }
  mode = "workload";
 }
 if (!strcmp(mode,"workload") || !strcmp(mode,"workload-exit")) {
  volatile unsigned long x = 1;
  for (unsigned long i=0;i<50000000;i++) {
   if (x & 1) x = x * 3 + 1;
   else x = x / 2 + i;
  }
  return !strcmp(mode, "workload-exit") ? 7 : 0;
 }
 if (!strncmp(mode, "fetch-e1543-c1", 14)) strcpy(in.pl_cpuid, "AuthenticAMD-26-02-1");
 if (!strcmp(mode, "fetch-refill-erratum")) strcpy(in.pl_cpuid, "AuthenticAMD-26-02-1");
 if (!strcmp(mode, "fetch-e1543-b0")) strcpy(in.pl_cpuid, "AuthenticAMD-26-10-0");
 if (!strcmp(mode, "fetch-e1543-other")) strcpy(in.pl_cpuid, "AuthenticAMD-26-02-2");
 if (!strcmp(mode, "fetch-e1543-unknown")) strcpy(in.pl_cpuid, "AuthenticAMD-26-XX-0");
 if (!strncmp(mode, "caps-e1541-c1", 13)) strcpy(in.pl_cpuid, "AuthenticAMD-26-02-1");
 if (!strcmp(mode, "caps-e1541-other")) strcpy(in.pl_cpuid, "AuthenticAMD-26-02-2");
 if (!strcmp(mode, "caps-e1541-b0")) strcpy(in.pl_cpuid, "AuthenticAMD-26-10-0");
 if (!strcmp(mode,"wrong-cpu")) strcpy(in.pl_cpuid,"GenuineIntel-6-1-1");
 if (fwrite(&in, sizeof(in), 1, stdout) != 1) return 1;
 if (!strncmp(mode, "metadata", 8)) metadata_records(mode);
 if (!strncmp(mode, "mapext", 6)) extended_map(mode);
 if (!strncmp(mode, "map-protect", 11)) {
  struct pmclog_map_protect m = {0};
  m.pl_header = hdr(PMCLOG_TYPE_MAP_PROTECT, sizeof(m));
  m.pl_pid = 42; m.pl_tsc = 101; m.pl_start = 0x600000; m.pl_end = 0x603000;
  m.pl_oldprot = 3; m.pl_newprot = 5;
  if (!strcmp(mode, "map-protect-short")) m.pl_header = hdr(PMCLOG_TYPE_MAP_PROTECT, sizeof(m) - 4);
  if (!strcmp(mode, "map-protect-range")) m.pl_end = m.pl_start;
  if (!strcmp(mode, "map-protect-reserved")) m.pl_reserved = 1;
  if (!strcmp(mode, "map-protect-prot")) m.pl_newprot = 8;
  if (!strcmp(mode, "map-protect-same")) m.pl_oldprot = m.pl_newprot;
  if (!strcmp(mode, "map-protect-noexec")) { m.pl_oldprot = 1; m.pl_newprot = 3; }
  unsigned bytes = !strcmp(mode, "map-protect-short") ? sizeof(m) - 4 : sizeof(m);
  if (fwrite(&m, bytes, 1, stdout) != 1) return 1;
 }
 if (!strcmp(mode,"legacy-op")) n=7;
 if (!strcmp(mode,"legacy-fetch")) { n=4; type=PMC_CC_MULTIPART_IBS_FETCH; }
 if (!strcmp(mode,"fetch") || !strcmp(mode,"fetch-memory")) { n=5; type=PMC_CC_MULTIPART_IBS_FETCH; }
 if (!strcmp(mode,"lbr") || !strcmp(mode,"odd-lbr") || !strcmp(mode,"lbr-stack") || !strncmp(mode,"lbr-period",10)) { n=32; type=PMC_CC_MULTIPART_AMD_LBR; }
 if (!strcmp(mode,"lbr-period-full")) n=64;
 mh[0]=type; mh[1]=n;
 cc.pl_pmcid=7; cc.pl_pid=42; cc.pl_tid=100042; cc.pl_tsc=12345;
 cc.pl_cpuflags=PMC_CALLCHAIN_TO_CPUFLAGS(3,PMC_CC_F_MULTIPART | PMC_CC_F_USERSPACE);
 if (type == PMC_CC_MULTIPART_IBS_OP) {
  cc.pl_pc[2]=0x401020;
  cc.pl_pc[3]=(1ULL<<37)|(1ULL<<36)|(1ULL<<35)|(12<<16);
 } else if (type == PMC_CC_MULTIPART_IBS_FETCH) {
  cc.pl_pc[1]=23ULL<<32; cc.pl_pc[3]=0x402030;
 } else {
  cc.pl_pc[1]=(1ULL<<63)|0x401000; cc.pl_pc[2]=(1ULL<<63)|0x402000;
  /* An invalid entry and an erratum-marked entry must not become branches. */
  cc.pl_pc[3]=0xdead; cc.pl_pc[4]=0;
  cc.pl_pc[5]=0xbeef; cc.pl_pc[6]=(1ULL<<63)|(1ULL<<61)|0xcafe;
  cc.pl_pc[7]=0x403000; cc.pl_pc[8]=(1ULL<<62)|0x404000;
  cc.pl_pc[9]=0x405000; cc.pl_pc[10]=(3ULL<<62)|0x406000;
 }
 if (!strcmp(mode,"load-memory") || !strcmp(mode,"store-memory") ||
     !strcmp(mode,"invalid-memory") || !strcmp(mode,"nonmemory") || !strcmp(mode,"load-hit") || !strcmp(mode,"zero-memory")) {
  cc.pl_pc[3] |= 7;
  cc.pl_pc[5] = IBS_OP_DATA3_LOAD | IBS_OP_DATA3_DCMISS |
      IBS_OP_DATA3_DCLINADDRVALID | IBS_OP_DATA3_DCPHYADDRVALID | (123ULL << 32);
  cc.pl_pc[6] = 0x70001234; cc.pl_pc[7] = 0x12345000;
  if (!strcmp(mode,"store-memory")) cc.pl_pc[5] = (cc.pl_pc[5] & ~IBS_OP_DATA3_LOAD) | IBS_OP_DATA3_STORE;
  if (!strcmp(mode,"invalid-memory")) cc.pl_pc[5] &= ~(IBS_OP_DATA3_DCLINADDRVALID | IBS_OP_DATA3_DCPHYADDRVALID);
  if (!strcmp(mode,"nonmemory")) cc.pl_pc[5] &= ~IBS_OP_DATA3_LOAD;
  if (!strcmp(mode,"zero-memory")) cc.pl_pc[6] = cc.pl_pc[7] = 0;
  if (!strcmp(mode,"load-hit")) cc.pl_pc[5] &= ~IBS_OP_DATA3_DCMISS;
 }
 if (!strncmp(mode, "fetch-refill-", 13)) {
  type = PMC_CC_MULTIPART_IBS_FETCH; n = PMC_MPIDX_FETCH_MAX;
  memset(&cc.pl_pc[1], 0, n * sizeof(cc.pl_pc[0]));
  cc.pl_pc[1 + PMC_MPIDX_FETCH_CTL] = IBS_FETCH_CTL_VALID | IBS_FETCH_CTL_L1TLBMISS;
  cc.pl_pc[1 + PMC_MPIDX_FETCH_EXTCTL] = (1ULL << 32) | 123;
  cc.pl_pc[1 + PMC_MPIDX_FETCH_LINADDR] = 0x402030;
  cc.pl_pc[1 + PMC_MPIDX_FETCH_CAPS] = CPUID_IBSID_IBSFFV | CPUID_IBSID_FETCHSAM | CPUID_IBSID_IBSFETCHCTLEXTD;
  if (!strcmp(mode, "fetch-refill-unsupported"))
   cc.pl_pc[1 + PMC_MPIDX_FETCH_CAPS] &= ~CPUID_IBSID_IBSFETCHCTLEXTD;
  if (!strcmp(mode, "fetch-refill-nomiss"))
   cc.pl_pc[1 + PMC_MPIDX_FETCH_CTL] &= ~IBS_FETCH_CTL_L1TLBMISS;
  if (!strcmp(mode, "fetch-refill-zero")) cc.pl_pc[1 + PMC_MPIDX_FETCH_EXTCTL] = 0;
  if (!strcmp(mode, "fetch-refill-old")) n = PMC_MPIDX_FETCH_CAPS;
  mh[0] = type; mh[1] = n;
 }
 if (!strncmp(mode, "fetch-e1543-", 12)) {
  type = PMC_CC_MULTIPART_IBS_FETCH; n = PMC_MPIDX_FETCH_MAX;
  memset(&cc.pl_pc[1], 0, n * sizeof(cc.pl_pc[0]));
  cc.pl_pc[1] = IBS_FETCH_CTL_VALID | IBS_FETCH_CTL_ICMISS | IBS_FETCH_CTL_PHYSADDRVALID;
  if (!strcmp(mode, "fetch-e1543-c1-complete")) cc.pl_pc[1] |= IBS_FETCH_CTL_COMPLETE;
  if (!strcmp(mode, "fetch-e1543-c1-itlb")) cc.pl_pc[1] |= IBS_FETCH_CTL_L1TLBMISS | IBS_FETCH_CTL_L2TLBMISS;
  if (!strcmp(mode, "fetch-e1543-c1-zero")) cc.pl_pc[1] &= ~IBS_FETCH_CTL_ICMISS;
  cc.pl_pc[1 + PMC_MPIDX_FETCH_LINADDR] = 0x402030;
  cc.pl_pc[1 + PMC_MPIDX_FETCH_PHYSADDR] = 0x56789000;
  cc.pl_pc[1 + PMC_MPIDX_FETCH_CAPS] = CPUID_IBSID_IBSFFV | CPUID_IBSID_FETCHSAM;
  mh[0] = type; mh[1] = n;
 }
 if (!strcmp(mode,"fetch-memory")) {
  cc.pl_pc[1] |= IBS_FETCH_CTL_COMPLETE | IBS_FETCH_CTL_ICMISS |
      IBS_FETCH_CTL_L1TLBMISS | IBS_FETCH_CTL_PHYSADDRVALID;
  cc.pl_pc[4] = 0x56789000;
 }
 if (!strncmp(mode, "caps-", 5)) {
  n = PMC_MPIDX_OP_MAX;
  cc.pl_pc[1 + PMC_MPIDX_OP_CAPS] = CPUID_IBSID_IBSFFV | CPUID_IBSID_OPSAM |
      CPUID_IBSID_BRNTRGT | CPUID_IBSID_IBSOPDATA4;
  cc.pl_pc[1 + PMC_MPIDX_OP_TGT_RIP] = 0x403000;
  cc.pl_pc[1 + PMC_MPIDX_OP_DATA4] = IBS_OP_DATA4_LDRESYNC;
  cc.pl_pc[1 + PMC_MPIDX_OP_DATA3] = IBS_OP_DATA3_LOAD | IBS_OP_DATA3_DCLINADDRVALID;
  if (!strcmp(mode, "caps-l2-hit") || !strcmp(mode, "caps-l2-miss") ||
      !strcmp(mode, "caps-e1541-c1-hit") || !strcmp(mode, "caps-e1541-c1-miss") ||
      !strcmp(mode, "caps-e1541-c1-nolinear") || !strcmp(mode, "caps-e1541-other") ||
      !strcmp(mode, "caps-e1541-b0"))
   cc.pl_pc[1 + PMC_MPIDX_OP_DATA3] |= IBS_OP_DATA3_DCL1TLBMISS;
  if (!strcmp(mode, "caps-e1541-c1-miss"))
   cc.pl_pc[1 + PMC_MPIDX_OP_DATA3] |= IBS_OP_DATA3_DCL2TLBMISS;
  if (!strcmp(mode, "caps-e1541-c1-nolinear"))
   cc.pl_pc[1 + PMC_MPIDX_OP_DATA3] &= ~IBS_OP_DATA3_DCLINADDRVALID;
  if (!strcmp(mode, "caps-l2-miss"))
   cc.pl_pc[1 + PMC_MPIDX_OP_DATA3] |= IBS_OP_DATA3_DCL2TLBMISS;
  if (!strcmp(mode, "caps-new-invalid") || !strcmp(mode, "caps-new-valid"))
   cc.pl_pc[1 + PMC_MPIDX_OP_CAPS] |= CPUID_IBSID_IBSUPDTDDTLBSTATS;
  if (!strcmp(mode, "caps-new-valid"))
   cc.pl_pc[1 + PMC_MPIDX_OP_DATA3] |= IBS_OP_DATA3_DCPHYADDRVALID;
  if (!strcmp(mode, "caps-unsupported"))
   cc.pl_pc[1 + PMC_MPIDX_OP_CAPS] = CPUID_IBSID_IBSFFV | CPUID_IBSID_OPSAM;
  if (!strcmp(mode, "caps-invalid")) cc.pl_pc[1 + PMC_MPIDX_OP_CAPS] = 0;
  if (!strcmp(mode, "caps-nonmemory")) cc.pl_pc[1 + PMC_MPIDX_OP_DATA3] &= ~IBS_OP_DATA3_LOAD;
  if (!strcmp(mode, "caps-nonbranch")) cc.pl_pc[1 + PMC_MPIDX_OP_DATA] = 0;
  if (!strcmp(mode, "caps-nonbranch-stale"))
   cc.pl_pc[1 + PMC_MPIDX_OP_DATA] = IBS_OP_DATA_BRANCHTAKEN | IBS_OP_DATA_BRANCHMISPREDICTED;
  if (!strcmp(mode, "caps-branch-not-taken"))
   cc.pl_pc[1 + PMC_MPIDX_OP_DATA] = IBS_OP_DATA_BRANCHRETIRED;
  if (!strcmp(mode, "caps-rip-valid") || !strcmp(mode, "caps-rip-invalid"))
   cc.pl_pc[1 + PMC_MPIDX_OP_CAPS] |= CPUID_IBSID_RIPINVALIDCHK;
  if (!strcmp(mode, "caps-rip-invalid") || !strcmp(mode, "caps-rip-unsupported"))
   cc.pl_pc[1 + PMC_MPIDX_OP_DATA] |= IBS_OP_DATA_RIPINVALID;
  if (!strcmp(mode, "caps-reserved")) cc.pl_pc[1 + PMC_MPIDX_OP_CAPS] |= 1ULL << 32;
  if (!strcmp(mode, "caps-fetch")) {
   memset(cc.pl_pc, 0, sizeof(cc.pl_pc));
   type = PMC_CC_MULTIPART_IBS_FETCH;
   n = PMC_MPIDX_FETCH_MAX;
   cc.pl_pc[1 + PMC_MPIDX_FETCH_LINADDR] = 0x402030;
   cc.pl_pc[1 + PMC_MPIDX_FETCH_CAPS] = CPUID_IBSID_IBSFFV | CPUID_IBSID_FETCHSAM | CPUID_IBSID_IBSFETCHCTLEXTD;
  }
  mh[0] = type; mh[1] = n;
 }
 if (!strncmp(mode, "src-", 4)) {
  unsigned code = 3;
  uint64_t data2 = 0, data3 = IBS_OP_DATA3_LOAD | IBS_OP_DATA3_DCMISS |
      IBS_OP_DATA3_L2MISS | IBS_OP_DATA3_DCLINADDRVALID | IBS_OP_DATA3_DCPHYADDRVALID | (321ULL << 32);
  uint32_t caps = CPUID_IBSID_IBSFFV | CPUID_IBSID_OPSAM | CPUID_IBSID_ZEN4IBSEXTENSIONS;
  n = PMC_MPIDX_OP_MAX;
  if (!strncmp(mode, "src-legacy-", 11) || !strncmp(mode, "src-erratum-", 12) ||
      !strcmp(mode, "src-bad-cache-state")) caps &= ~CPUID_IBSID_ZEN4IBSEXTENSIONS;
  if (!strcmp(mode, "src-l1")) data3 &= ~IBS_OP_DATA3_DCMISS;
  if (!strcmp(mode, "src-l2")) data3 &= ~IBS_OP_DATA3_L2MISS;
  if (!strcmp(mode, "src-l3") || !strcmp(mode, "src-owned-cache")) code = 1;
  if (!strcmp(mode, "src-near-cache") || !strcmp(mode, "src-legacy-local") ||
      !strcmp(mode, "src-bad-cache-state")) code = 2;
  if (!strcmp(mode, "src-far-cache")) code = 5;
  if (!strcmp(mode, "src-legacy-remote")) code = 4;
  if (!strcmp(mode, "src-pmem")) code = 6;
  if (!strcmp(mode, "src-cxl")) code = 8;
  if (!strcmp(mode, "src-io") || !strcmp(mode, "src-uc-io")) code = 7;
  if (!strcmp(mode, "src-new-code")) code = 17;
  if (!strcmp(mode, "src-remote-dram")) data2 |= IBS_OP_DATA2_RMTNODE;
  if (!strncmp(mode, "src-socket-", 11)) {
   caps |= CPUID_IBSID_STRMSTANDRMTSOCKET;
   if (!strcmp(mode, "src-socket-remote") || !strcmp(mode, "src-socket-stream") ||
       !strcmp(mode, "src-socket-nonmemory") || !strcmp(mode, "src-socket-l1") ||
       !strcmp(mode, "src-socket-unsupported") || !strcmp(mode, "src-socket-uc"))
    data2 |= IBS_OP_DATA2_RMTSOCKET;
   if (!strcmp(mode, "src-socket-stream")) {
    data3 |= IBS_OP_DATA3_STORE;
    data2 |= IBS_OP_DATA2_STRMST;
   }
   if (!strcmp(mode, "src-socket-nonmemory")) data3 &= ~IBS_OP_DATA3_LOAD;
   if (!strcmp(mode, "src-socket-l1")) data3 &= ~IBS_OP_DATA3_DCMISS;
   if (!strcmp(mode, "src-socket-uc")) data3 |= IBS_OP_DATA3_UCMEMACCESS;
   if (!strcmp(mode, "src-socket-unsupported")) caps &= ~CPUID_IBSID_STRMSTANDRMTSOCKET;
  }
  if (!strcmp(mode, "src-owned-cache")) data2 |= IBS_OP_DATA2_HITO;
  if (!strcmp(mode, "src-uc") || !strcmp(mode, "src-uc-io")) data3 |= IBS_OP_DATA3_UCMEMACCESS;
  if (!strcmp(mode, "src-uc-io")) data3 &= ~(IBS_OP_DATA3_DCMISS | IBS_OP_DATA3_L2MISS);
  if (!strcmp(mode, "src-store")) data3 = (data3 & ~IBS_OP_DATA3_LOAD) | IBS_OP_DATA3_STORE;
  if (!strncmp(mode, "src-stream-", 11)) {
   caps |= CPUID_IBSID_STRMSTANDRMTSOCKET;
   data3 |= IBS_OP_DATA3_STORE;
   if (!strcmp(mode, "src-stream-yes") || !strcmp(mode, "src-stream-uc"))
    data2 |= IBS_OP_DATA2_STRMST;
   if (!strcmp(mode, "src-stream-uc")) {
    data3 |= IBS_OP_DATA3_UCMEMACCESS;
    code = 7; /* Stale Data2 source bits must not turn UC into I/O. */
   }
   if (!strcmp(mode, "src-stream-unsupported")) {
    caps &= ~CPUID_IBSID_STRMSTANDRMTSOCKET;
    data2 |= IBS_OP_DATA2_STRMST;
   }
  }
  if (!strcmp(mode, "src-locked") || !strcmp(mode, "src-nonmemory-locked"))
   data3 |= IBS_OP_DATA3_LOCKEDOP;
  if (!strcmp(mode, "src-nonmemory-locked")) data3 &= ~IBS_OP_DATA3_LOAD;
  if (!strcmp(mode, "src-nonmemory")) data3 &= ~IBS_OP_DATA3_LOAD;
  if (!strcmp(mode, "src-mab")) { code = 0; data3 |= IBS_OP_DATA3_NOMABALLOC; }
  if (!strcmp(mode, "src-erratum-prefetch")) {
   data3 |= IBS_OP_DATA3_PREFETCH; data3 &= ~IBS_OP_DATA3_L2MISS;
  }
  if (!strcmp(mode, "src-erratum-mab")) {
   data3 |= IBS_OP_DATA3_NOMABALLOC; data3 &= ~IBS_OP_DATA3_L2MISS;
  }
  cc.pl_pc[1 + PMC_MPIDX_OP_CAPS] = caps;
  cc.pl_pc[1 + PMC_MPIDX_OP_DATA2] = data2 | (code & 7) | ((code & 0x18) << 3);
  cc.pl_pc[1 + PMC_MPIDX_OP_DATA3] = data3;
  mh[0] = type; mh[1] = n;
 }
 if (!strncmp(mode, "period-", 7)) {
  type = PMC_CC_MULTIPART_IBS_OP; n = PMC_MPIDX_OP_MAX;
  cc.pl_pc[1] = IBS_OP_INTERVAL_TO_CTL(65536) | IBS_OP_CTL_VALID |
      IBS_OP_COUNT_TO_CTL(127ULL);
  cc.pl_pc[1 + PMC_MPIDX_OP_CAPS] = CPUID_IBSID_IBSFFV | CPUID_IBSID_OPSAM;
  if (!strcmp(mode, "period-ops")) {
   cc.pl_pc[1] |= IBS_OP_CTL_COUNTERCONTROL;
   cc.pl_pc[1 + PMC_MPIDX_OP_CAPS] |= CPUID_IBSID_OPCNT;
  }
  if (!strcmp(mode, "period-extended") || !strcmp(mode, "period-reserved") ||
      !strcmp(mode, "period-legacy-ext")) {
   cc.pl_pc[1] |= IBS_OP_INTERVAL_TO_CTL(134217712);
   if (!strcmp(mode, "period-extended"))
    cc.pl_pc[1 + PMC_MPIDX_OP_CAPS] |= CPUID_IBSID_OPCNTEXT;
  }
  if (!strcmp(mode, "period-legacy-ext") || !strcmp(mode, "period-legacy-ops")) {
   n = 7;
   if (!strcmp(mode, "period-legacy-ops")) cc.pl_pc[1] |= IBS_OP_CTL_COUNTERCONTROL;
  }
  if (!strcmp(mode, "period-zero")) cc.pl_pc[1] = IBS_OP_CTL_VALID;
  if (!strcmp(mode, "period-fetch")) {
   type = PMC_CC_MULTIPART_IBS_FETCH; n = PMC_MPIDX_FETCH_MAX;
   cc.pl_pc[1] = IBS_FETCH_INTERVAL_TO_CTL(1048560) |
       IBS_FETCH_COUNT_TO_CTL(16) | IBS_FETCH_CTL_VALID | IBS_FETCH_CTL_RANDOMIZE;
   cc.pl_pc[1 + PMC_MPIDX_FETCH_CAPS] = CPUID_IBSID_IBSFFV | CPUID_IBSID_FETCHSAM;
  }
  mh[0] = type; mh[1] = n;
 }
 if (!strncmp(mode, "weight-", 7)) {
  type = PMC_CC_MULTIPART_IBS_OP; n = PMC_MPIDX_OP_MAX;
  cc.pl_pc[1] = IBS_OP_INTERVAL_TO_CTL(65536) | IBS_OP_CTL_VALID;
  cc.pl_pc[1 + PMC_MPIDX_OP_CAPS] = CPUID_IBSID_IBSFFV | CPUID_IBSID_OPSAM;
  cc.pl_pc[1 + PMC_MPIDX_OP_PERIOD] = 131072;
  if (!strcmp(mode, "weight-legacy")) n = PMC_MPIDX_OP_PERIOD;
  if (!strcmp(mode, "weight-zero")) cc.pl_pc[1 + PMC_MPIDX_OP_PERIOD] = 0;
  if (!strcmp(mode, "weight-wide")) cc.pl_pc[1 + PMC_MPIDX_OP_PERIOD] = UINT64_MAX;
  if (!strcmp(mode, "weight-fetch")) {
   type = PMC_CC_MULTIPART_IBS_FETCH; n = PMC_MPIDX_FETCH_MAX;
   memset(&cc.pl_pc[1], 0, n * sizeof(cc.pl_pc[0]));
   cc.pl_pc[1] = IBS_FETCH_INTERVAL_TO_CTL(65536) | IBS_FETCH_CTL_VALID;
   cc.pl_pc[1 + PMC_MPIDX_FETCH_CAPS] = CPUID_IBSID_IBSFFV | CPUID_IBSID_FETCHSAM;
   cc.pl_pc[1 + PMC_MPIDX_FETCH_PERIOD] = 262144;
  }
  mh[0] = type; mh[1] = n;
 }
 if (!strcmp(mode,"stack") || !strcmp(mode,"lbr-stack")) {
  cc.pl_pc[n + 1] = 0x1234; cc.pl_pc[n + 2] = 0x5678;
 }
 if (!strncmp(mode,"lbr-period",10)) {
  mh[2]=PMC_CC_MULTIPART_AMD_LBR_PERIOD; mh[3]=1;
  cc.pl_pc[n+1]=!strcmp(mode,"lbr-period-zero") ? 0 : 65536;
  n++;
  if (!strcmp(mode,"lbr-period-duplicate")) {
   mh[4]=PMC_CC_MULTIPART_AMD_LBR_PERIOD; mh[5]=1; cc.pl_pc[n+1]=1; n++;
  }
  if (!strcmp(mode,"lbr-period-orphan")) mh[0]=42;
 }
 if (!strcmp(mode,"odd-lbr")) mh[1]=31;
 if (!strcmp(mode,"oversized")) mh[1]=255;
 if (!strcmp(mode,"short-ibs")) mh[1]=2;
 if (!strcmp(mode,"truncated-multipart")) n=0;
 len=offsetof(struct pmclog_callchain,pl_pc)+(n+2+(!strcmp(mode,"stack") || !strcmp(mode,"lbr-stack") ? 1 : 0))*8;
 cc.pl_header=hdr(PMCLOG_TYPE_CALLCHAIN,len);
 if (!strcmp(mode,"truncated-multipart")) { len=offsetof(struct pmclog_callchain,pl_pc)+8; cc.pl_header=hdr(PMCLOG_TYPE_CALLCHAIN,len); }
 if (!strcmp(mode,"bad-length")) cc.pl_header=hdr(PMCLOG_TYPE_CALLCHAIN,1);
 if (strcmp(mode,"empty") && strcmp(mode,"erratum1285-empty")) {
  if (fwrite(&cc,len,1,stdout)!=1) return 1;
 }
 if (!strcmp(mode,"loss")) {
  end.pl_header=hdr(PMCLOG_TYPE_DROPNOTIFY,sizeof(end)); fwrite(&end,sizeof(end),1,stdout);
 }
 if (!strncmp(mode, "gap-", 4)) {
  struct pmclog_sample_gap gap = {0};
  unsigned size = !strcmp(mode, "gap-short") ? sizeof(gap) - 4 : sizeof(gap);
  gap.pl_header = hdr(PMCLOG_TYPE_SAMPLE_GAP, size);
  gap.pl_pmcid = 7;
  gap.pl_reasons = !strcmp(mode, "gap-zero") ? 0 :
      !strcmp(mode, "gap-unknown") ? 16 :
      !strcmp(mode, "gap-stop") ? PMCLOG_GAP_IBS_STOP :
      !strcmp(mode, "gap-both") ? (PMCLOG_GAP_THREAD_STATE | PMCLOG_GAP_IBS_STOP) :
      !strcmp(mode, "gap-system") || !strcmp(mode, "gap-system-badowner") ? PMCLOG_GAP_SYSTEM_LOSS :
      !strcmp(mode, "gap-system-badcombo") ? PMCLOG_GAP_SYSTEM_LOSS | PMCLOG_GAP_IBS_UNATTRIBUTED :
      !strcmp(mode, "gap-unattributed") || !strcmp(mode, "gap-badowner") ? PMCLOG_GAP_IBS_UNATTRIBUTED :
      !strcmp(mode, "gap-badcombo") ? PMCLOG_GAP_IBS_UNATTRIBUTED | PMCLOG_GAP_IBS_STOP : PMCLOG_GAP_THREAD_STATE;
  if (!strcmp(mode, "gap-unattributed") || !strcmp(mode, "gap-badcombo") || !strcmp(mode, "gap-system-badcombo") || !strcmp(mode, "gap-system")) gap.pl_pmcid = PMC_ID_INVALID;
  fwrite(&gap, size, 1, stdout);
 }
 if (!strncmp(mode, "stats-", 6)) {
  struct pmclog_sample_stats st = {0};
  unsigned size = !strcmp(mode, "stats-short") ? sizeof(st) - 4 : sizeof(st);
  st.pl_header = hdr(PMCLOG_TYPE_SAMPLE_STATS, size);
  st.pl_pmcid = 7;
  st.pl_reserved = !strcmp(mode, "stats-reserved");
  st.pl_rate_throttles = !strcmp(mode, "stats-zero") ? 0 : UINT64_MAX;
  fwrite(&st, size, 1, stdout);
 }
 end.pl_header=hdr(PMCLOG_TYPE_CLOSELOG,sizeof(end));
 if (strcmp(mode,"unclosed")) fwrite(&end,sizeof(end),1,stdout);
 if (!strcmp(mode,"trailing")) putchar(1);
 return ferror(stdout) ? 1 : 0;
}
