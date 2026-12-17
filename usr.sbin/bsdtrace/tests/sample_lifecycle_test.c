/* SPDX-License-Identifier: BSD-2-Clause */
/* Exercise the production command without files, processes, signals or MSRs. */
#ifdef NDEBUG
#undef NDEBUG
#endif
#include <assert.h>
#if defined(__amd64__)
#include <cpuid.h>
static unsigned mock_lbr_cpu_depth = 16, mock_cpu_signature;
#undef __cpuid
#undef __cpuid_count
#define __cpuid(leaf, a, b, c, d) do { \
 (a) = (leaf) == 1 ? mock_cpu_signature : 0x80000022; (b) = 0x68747541; \
 (c) = 0x444d4163; (d) = 0x69746e65; (void)(leaf); \
} while (0)
#define __cpuid_count(leaf, sub, a, b, c, d) do { \
 (a) = (leaf) == 0x8000001b ? 7 : 7; \
 (b) = mock_lbr_cpu_depth << 4; (c) = (d) = 0; (void)(sub); \
} while (0)
#endif
#define sample_mark_system_gap mock_sample_mark_system_gap
#define sample_publish_log mock_sample_publish_log
#define sysctlbyname mock_sysctlbyname
#define geteuid mock_geteuid
#define sigaction mock_sigaction
#define open mock_open
#define close mock_close
#define lseek mock_lseek
#define fcntl mock_fcntl
#define pipe2 mock_pipe2
#define fork mock_fork
#define read mock_read
#define write mock_write
#define execvp mock_execvp
#define waitpid mock_waitpid
#define kqueue mock_kqueue
#define kevent mock_kevent
#define pmc_cpuinfo mock_pmc_cpuinfo
#define pmc_pmcinfo mock_pmc_pmcinfo
#define pmc_init mock_pmc_init
#define pmc_allocate mock_pmc_allocate
#define pmc_attach mock_pmc_attach
#define pmc_set_cpu_filter mock_pmc_set_cpu_filter
#define nanosleep mock_nanosleep
#define pmc_start mock_pmc_start
#define pmc_stop mock_pmc_stop
#define pmc_release mock_pmc_release
#define pmc_release_with_stats mock_pmc_release_with_stats
#define pmc_configure_logfile mock_pmc_configure_logfile
#define pmc_configure_logfile_flags mock_pmc_configure_logfile_flags
#define pmc_close_logfile mock_pmc_close_logfile
#define pmc_flush_logfile mock_pmc_flush_logfile
#define pmc_get_driver_stats mock_pmc_get_driver_stats
#include "../sample.c"

static int summary_throttled, summary_error;
static int init_failure, info_failure, lbr_unavailable, init_calls, lbr_queries;
static const char *fail_sysctl, *short_sysctl;
static const char *override_sysctl;
static unsigned override_value;
static struct pmc_cpuinfo test_cpuinfo = { .pm_ncpu = 3 };
static int missing_reads, missing_increment, missing_failure;
static int stats_reads, stats_failure, stats_increment, overwrites_reads, overwrites_failure, overwrites_increment;
static int unattributed_reads, unattributed_failure, unattributed_increment;
static int gap_marks, gap_failure, publish_calls, publish_failure;
int mock_sample_publish_log(int fd) { assert(fd == 10); publish_calls++; if (publish_failure) { errno = EIO; return -1; } return 0; }
static uint32_t gap_reason;
int mock_sample_mark_system_gap(int fd, uint32_t reason) { assert(fd == 10); gap_marks++; gap_reason |= reason; if (gap_failure == gap_marks) { errno = ENOSPC; return -1; } return 0; }
static int expected_flags, expected_frequency, events, flush_error, drain_error, stopped, freed;
static bool interrupt_capture;
static bool fail_open, fail_close_log, fail_seek;
static int closed_capture_fd;
static int configured_mock, started_mock, flushed, reaped, closed_log;
static int system_mock, allocation_calls, allocations, fail_allocate, fail_start, fail_stop;
static int start_eagain_remaining, start_retry_sleeps;
static int expected_cpu_count, filtered_mock, filter_calls, fail_filter;
static int watchdog_mode, base_count, attach_calls, fail_attach, expect_map_protect;
int mock_sysctlbyname(const char *name, void *out, size_t *size,
    const void *newval, size_t newsize)
{
 (void)newval; (void)newsize;
 if (fail_sysctl != NULL && strcmp(name, fail_sysctl) == 0) { errno = EIO; return -1; }
 if (short_sysctl != NULL && strcmp(name, short_sysctl) == 0) { *size = 1; return 0; }
 if (override_sysctl != NULL && strcmp(name, override_sysctl) == 0) {
  assert(*size == sizeof(unsigned)); *(unsigned *)out = override_value; return 0;
 }
 if (strcmp(name, "kern.hwpmc.amd_lbr_depth") == 0) lbr_queries++;
 if (strcmp(name, "kern.hwpmc.stats.overwrites") == 0) {
  assert(*size == sizeof(uint64_t));
  overwrites_reads++;
  if (overwrites_failure == overwrites_reads) { errno = EIO; return -1; }
  *(uint64_t *)out = 10 + (overwrites_increment && overwrites_reads > 1);
  return 0;
 }
 if (strcmp(name, "kern.hwpmc.ibs_unattributed_completions") == 0) {
  assert(*size == sizeof(unsigned long));
  unattributed_reads++;
  if (unattributed_failure == unattributed_reads) { errno = EIO; return -1; }
  *(unsigned long *)out = 10 + (unattributed_increment && unattributed_reads > 1);
  return 0;
 }
 if (strcmp(name, "kern.hwpmc.missing_thread_state") == 0) {
  assert(*size == sizeof(unsigned long));
  missing_reads++;
  if (missing_failure == missing_reads) { errno = EIO; return -1; }
  *(unsigned long *)out = 10 + (missing_increment && missing_reads > 1);
  return 0;
 }
 assert(*size == sizeof(unsigned));
 *(unsigned *)out = strstr(name, "sample_loss_version") ? 3 :
     strstr(name, "callchaindepth") ? 128 :
     strstr(name, "amd_lbr_depth") ? (lbr_unavailable ? 0 : 16) : 1;
 return 0;
}
uid_t mock_geteuid(void) { return 0; }
int mock_sigaction(int sig, const struct sigaction *act, struct sigaction *old)
{ (void)sig; (void)act; if (old) memset(old, 0, sizeof(*old)); return 0; }
int mock_open(const char *path, int flags, ...)
{ (void)path; assert((flags & O_EXCL) && (flags & O_ACCMODE) == O_RDWR); if (fail_open) { errno = EEXIST; return -1; } return 10; }
int mock_close(int fd) { if (fd == 10) closed_capture_fd++; return 0; }
off_t mock_lseek(int fd, off_t offset, int whence)
{ assert(fd == 10 && offset == 0 && whence == SEEK_SET); if (fail_seek) { errno = EIO; return -1; } return 0; }
int mock_fcntl(int fd, int cmd, ...) { (void)fd; (void)cmd; return 0; }
int mock_pipe2(int fd[2], int flags)
{ assert(flags == O_CLOEXEC); fd[0] = 12; fd[1] = 13; return 0; }
pid_t mock_fork(void) { assert(!system_mock); return 12345; }
ssize_t mock_read(int fd, void *buf, size_t n)
{ (void)fd; (void)buf; (void)n; abort(); }
ssize_t mock_write(int fd, const void *buf, size_t n)
{ (void)buf; assert(fd == 13 && started_mock); return n; }
int mock_execvp(const char *file, char * const *argv)
{ (void)file; (void)argv; abort(); }
pid_t mock_waitpid(pid_t pid, int *status, int flags)
{ assert(pid == 12345 && flags == 0); *status = 7 << 8; reaped++; return pid; }
int mock_kqueue(void) { return 11; }
int mock_kevent(int fd, const struct kevent *changes, int nc,
    struct kevent *out, int count, const struct timespec *timeout)
{
 (void)timeout;
 assert(fd == 11);
 if (changes) {
  assert(nc == 5);
  for (int i = 0; i < nc; i++)
   if (changes[i].filter == EVFILT_PROC) assert(!system_mock);
  return 0;
 }
 assert(count == 1 && started_mock);
 memset(out, 0, sizeof(*out));
 if (events++ == 0) { out->filter = EVFILT_SIGNAL; out->ident = SIGIO; }
 else {
  assert(events == 2);
  out->filter = interrupt_capture ? EVFILT_SIGNAL :
      system_mock ? EVFILT_TIMER : EVFILT_PROC;
  out->ident = interrupt_capture ? SIGINT : 12345;
 }
 return 1;
}
int mock_pmc_cpuinfo(const struct pmc_cpuinfo **info)
{
 assert(system_mock);
 if (info_failure) return -1;
 *info = &test_cpuinfo; return 0;
}
int mock_pmc_pmcinfo(int cpu, struct pmc_pmcinfo **info)
{
 assert(system_mock && cpu >= 0 && cpu < 3);
 if (cpu == 1) { errno = ENXIO; return -1; }
 *info = calloc(1, sizeof(**info));
 assert(*info != NULL);
 return 0;
}
int mock_pmc_init(void) { init_calls++; return init_failure ? -1 : 0; }
int mock_pmc_allocate(const char *event, enum pmc_mode mode, uint32_t flags,
    int cpu, pmc_id_t *id, uint64_t count)
{
 bool watchdog = watchdog_mode && allocation_calls >= base_count;
 assert(event && mode == (system_mock ? PMC_MODE_SS : PMC_MODE_TS));
 assert(count == (watchdog ? 1000000 : 65536));
 assert(!watchdog || strcmp(event, "k8-bu-cpu-clk-unhalted,usr,os") == 0);
 assert((strstr(event, ",freq=1000") != NULL) == (!watchdog && expected_frequency != 0));
 assert(cpu == (system_mock ? (allocation_calls % base_count) * 2 : PMC_CPU_ANY));
 assert(flags == (uint32_t)expected_flags && configured_mock);
 allocation_calls++;
 assert(allocation_calls <= expected_cpu_count);
 if (fail_allocate && allocation_calls == 2) { errno = EBUSY; return -1; }
 *id = 42 + allocations++;
 return 0;
}
int mock_pmc_attach(pmc_id_t id, pid_t pid)
{ assert(!system_mock && id == (pmc_id_t)(42 + attach_calls) && pid == 12345);
 assert(!filtered_mock || filter_calls == expected_cpu_count); attach_calls++;
 if (fail_attach == attach_calls) { errno = ESRCH; return -1; } return 0; }
int mock_pmc_set_cpu_filter(pmc_id_t id, const int *cpus, unsigned ncpus)
{
 assert(filtered_mock && !system_mock && id == (pmc_id_t)(42 + filter_calls) && allocations == expected_cpu_count);
 assert(started_mock == 0 && ncpus == 2 && cpus[0] == 0 && cpus[1] == 2);
 filter_calls++;
 if (fail_filter == filter_calls) { errno = EINVAL; return -1; }
 return 0;
}
int mock_nanosleep(const struct timespec *request, struct timespec *remaining)
{
 assert(request->tv_sec == 0 && request->tv_nsec == 10000000 && remaining == NULL);
 start_retry_sleeps++;
 return 0;
}
int mock_pmc_start(pmc_id_t id)
{
 assert(id == (pmc_id_t)(42 + started_mock));
 if (start_eagain_remaining > 0) { start_eagain_remaining--; errno = EAGAIN; return -1; }
 if (fail_start && id == 43) { errno = EINVAL; return -1; }
 started_mock++;
 return 0;
}
int mock_pmc_stop(pmc_id_t id) { assert(id == (pmc_id_t)(42 + stopped)); stopped++; if (fail_stop) { errno = EIO; return -1; } return 0; }
int mock_pmc_release(pmc_id_t id)
{ assert(id == (pmc_id_t)(42 + freed) && stopped == started_mock); freed++; return 0; }
int mock_pmc_release_with_stats(pmc_id_t id, uint64_t *throttles)
{
 if (summary_error) { errno = ENOSYS; return -1; }
 int rc = mock_pmc_release(id);
 *throttles = summary_throttled ? 3 : 0;
 return rc;
}
int mock_pmc_configure_logfile(int fd)
{
 if (fd >= 0) { assert(fd == 10); configured_mock++; return 0; }
 assert(freed == allocations && closed_log == 1);
 if (drain_error) { errno = EIO; return -1; }
 return 0;
}
int mock_pmc_configure_logfile_flags(int fd, int flags)
{
 assert(fd == 10 && flags == (PMC_LOG_F_MAP_EXT | PMC_LOG_F_SAMPLE_STATS | PMC_LOG_F_UNCOMMITTED |
     (expect_map_protect ? PMC_LOG_F_MAP_PROTECT : 0)));
 return mock_pmc_configure_logfile(fd);
}
int mock_pmc_close_logfile(void)
{ assert(freed == allocations); closed_log++; if (fail_close_log) { errno = EIO; return -1; } return 0; }
int mock_pmc_flush_logfile(void)
{ flushed++; if (flush_error) { errno = ENOSPC; return -1; } return 0; }
int mock_pmc_get_driver_stats(struct pmc_driverstats *stats)
{ stats_reads++; if (stats_failure == stats_reads) { errno = EIO; return -1; }
 memset(stats, 0, sizeof(*stats));
 if (stats_reads > 1 && stats_increment == 1) stats->pm_intr_bufferfull++;
 if (stats_reads > 1 && stats_increment == 2) stats->pm_buffer_requests_failed++;
 return 0; }
int main(void)
{
#if !defined(__amd64__)
 puts("Sampling lifecycle mock checks unavailable on this architecture");
 return 77;
#else
 char command[] = "sample", backend[] = "-b", op[] = "ibs-op";
 char separator[] = "--", unused[] = "unused", inherit_arg[] = "--inherit";
 char lbr_arg[] = "lbr", callchain_arg[] = "--callchain";
 char fetch_arg[] = "ibs-fetch", frequency_arg[] = "--frequency", target_arg[] = "1000";
 char *frequency[] = {command, backend, fetch_arg, frequency_arg, target_arg, separator, unused, NULL};
 char *lbr_frequency[] = {command, backend, lbr_arg, frequency_arg, target_arg, separator, unused, NULL};
 char *callchain[] = {command, backend, op, callchain_arg, separator, unused, NULL};
 char *lbr_callchain[] = {command, backend, lbr_arg, callchain_arg, separator, unused, NULL};
 char *normal[] = {command, backend, op, separator, unused, NULL};
 char *inherit[] = {command, backend, op, inherit_arg, separator, unused, NULL};
 char *lbr[] = {command, backend, lbr_arg, inherit_arg, separator, unused, NULL};
 char cpu_arg[] = "-C", single[] = "0", selection[] = "0,2";
 char duration_arg[] = "-d", duration[] = "1", all_arg[] = "-a";
 char *cpu[] = {command, backend, op, cpu_arg, single, duration_arg, duration, NULL};
 char *multi[] = {command, backend, op, cpu_arg, selection, duration_arg, duration, NULL};
 char *all[] = {command, backend, op, all_arg, duration_arg, duration, NULL};
 char *filtered[] = {command, backend, op, cpu_arg, selection, separator, unused, NULL};
 char *filtered_inherit[] = {command, backend, op, cpu_arg, selection, inherit_arg, separator, unused, NULL};
 char watchdog_arg[] = "--ibs-watchdog", watchdog_period[] = "1000000";
 char *watchdog[] = {command, backend, op, watchdog_arg, watchdog_period, separator, unused, NULL};
 char *watchdog_system[] = {command, backend, op, watchdog_arg, watchdog_period, cpu_arg, selection, duration_arg, duration, NULL};
 char *watchdog_filtered[] = {command, backend, op, watchdog_arg, watchdog_period, cpu_arg, selection, separator, unused, NULL};
 char *watchdog_inherit[] = {command, backend, op, watchdog_arg, watchdog_period, inherit_arg, separator, unused, NULL};
 mock_cpu_signature = 0x00a00f11; assert(sample_ibs_1285_cpu());
 mock_cpu_signature = 0x00a00f12; assert(sample_ibs_1285_cpu());
 mock_cpu_signature = 0x00a00f10; assert(!sample_ibs_1285_cpu());
 mock_cpu_signature = 0x00a10f11; assert(!sample_ibs_1285_cpu());
 mock_cpu_signature = 0;
 system_mock = 1;
 /* Exercise both actual list formats with failed and short driver queries. */
 {
  char output[4096];
  FILE *capture = tmpfile();
  int saved = dup(STDOUT_FILENO);
  FILE *restore = saved >= 0 ? fdopen(saved, "w") : NULL;
  assert(capture != NULL && restore != NULL);
  assert(fflush(stdout) == 0 && dup2(fileno(capture), STDOUT_FILENO) >= 0);
  fail_sysctl = "kern.hwpmc.amd_lbr_depth";
  short_sysctl = "kern.hwpmc.ibs_software_filter";
  sample_list(true); sample_list(false);
  assert(fflush(stdout) == 0 && dup2(saved, STDOUT_FILENO) >= 0);
  assert(fclose(restore) == 0 && fseek(capture, 0, SEEK_SET) == 0);
  size_t nread = fread(output, 1, sizeof(output) - 1, capture);
  output[nread] = 0;
  assert(strstr(output, "\"kernel_lbr_depth\":null") != NULL);
  assert(strstr(output, "\"software_filter_driver\":null") != NULL);
  assert(strstr(output, "LBR driver:     unknown") != NULL);
  assert(strstr(output, "Software privilege filter driver: unknown") != NULL);
  assert(fclose(capture) == 0);
  fail_sysctl = short_sysctl = NULL;
 }
 /* A short response must not reuse the preceding successful value. */
 {
  struct sample_options options = { .backend = "ibs-op" };
  unsigned depth;
  assert(sample_driver_check(&options, false, &depth) == NULL && depth == 0);
  short_sysctl = "kern.hwpmc.log_drain_version";
  assert(sample_driver_check(&options, false, &depth) != NULL);
  short_sysctl = "kern.hwpmc.callchaindepth";
  assert(sample_driver_check(&options, false, &depth) != NULL);
  short_sysctl = NULL;
  override_sysctl = "kern.hwpmc.callchaindepth"; override_value = UINT_MAX;
  assert(sample_driver_check(&options, false, &depth) != NULL);
  override_sysctl = NULL;
  options.frequency = 1000;
  fail_sysctl = "kern.hwpmc.ibs_frequency_version";
  assert(sample_driver_check(&options, false, &depth) != NULL);
  fail_sysctl = NULL; options.frequency = 0;
  options.ibs_watchdog = true;
  fail_sysctl = "kern.hwpmc.amd_ibs_core_nmi_version";
  assert(sample_driver_check(&options, false, &depth) != NULL);
  fail_sysctl = NULL;
  assert(sample_driver_check(&options, false, &depth) == NULL);
  options.ibs_watchdog = false;
  options.callchain = true;
  fail_sysctl = "kern.hwpmc.callchain_slot_version";
  assert(sample_driver_check(&options, false, &depth) != NULL);
  fail_sysctl = NULL;
  override_sysctl = "kern.hwpmc.callchaindepth";
  override_value = PMC_MPIDX_OP_MAX + 2;
  assert(sample_driver_check(&options, false, &depth) != NULL);
  override_value++;
  assert(sample_driver_check(&options, false, &depth) == NULL);
  override_sysctl = NULL; options.callchain = false;
  options.backend = "lbr";
  options.frequency = 1000;
  fail_sysctl = "kern.hwpmc.amd_lbr_frequency_version";
  assert(sample_driver_check(&options, false, &depth) != NULL);
  fail_sysctl = NULL;
  assert(sample_driver_check(&options, false, &depth) == NULL);
  options.frequency = 0;
  options.callchain = true;
  fail_sysctl = "kern.hwpmc.amd_lbr_callchain_version";
  assert(sample_driver_check(&options, false, &depth) != NULL);
  fail_sysctl = NULL;
  override_sysctl = "kern.hwpmc.callchaindepth"; override_value = 35;
  assert(sample_driver_check(&options, false, &depth) != NULL);
  override_value = 36;
  assert(sample_driver_check(&options, false, &depth) == NULL && depth == 16);
  override_sysctl = NULL; options.callchain = false;
  assert(sample_driver_check(&options, false, &depth) == NULL && depth == 16);
  override_sysctl = "kern.hwpmc.amd_lbr_depth"; override_value = AMD_LBR_MAX + 1;
  assert(sample_driver_check(&options, false, &depth) != NULL);
  override_value = UINT_MAX;
  assert(sample_driver_check(&options, false, &depth) != NULL);
  override_sysctl = NULL;
  short_sysctl = "kern.hwpmc.amd_lbr_depth";
  assert(sample_driver_check(&options, false, &depth) != NULL);
  short_sysctl = "kern.hwpmc.amd_lbr_system_version";
  assert(sample_driver_check(&options, true, &depth) != NULL);
  short_sysctl = NULL;
 }
 init_calls = lbr_queries = 0;
 assert(sample_kernel_ibs_class() == 0);
 test_cpuinfo.pm_nclass = 1;
 test_cpuinfo.pm_classes[0].pm_class = PMC_CLASS_IBS;
 test_cpuinfo.pm_classes[0].pm_num = 2;
 assert(sample_kernel_ibs_class() == 1);
 test_cpuinfo.pm_classes[0].pm_num = 0;
 assert(sample_kernel_ibs_class() == 0);
 test_cpuinfo.pm_nclass = PMC_CLASS_MAX + 1;
 assert(sample_kernel_ibs_class() == -1);
 init_failure = 1;
 assert(sample_kernel_ibs_class() == -1);
 init_failure = 0; info_failure = 1;
 assert(sample_kernel_ibs_class() == -1);
 info_failure = 0; test_cpuinfo.pm_nclass = 0;
 /* CPU feature bits alone cannot establish a usable LBR stack. */
 mock_lbr_cpu_depth = 0;
 assert(sample_lbr_cpuid() == 0);
 assert(sample_default_backend(SAMPLE_BACKEND_LBR, NULL, false, true, false) == NULL);
 mock_lbr_cpu_depth = AMD_LBR_MAX + 1;
 assert(sample_lbr_cpuid() == 0);
 assert(sample_default_backend(SAMPLE_BACKEND_LBR, NULL, false, true, false) == NULL);
 mock_lbr_cpu_depth = AMD_LBR_MAX;
 assert(sample_lbr_cpuid() == 7);
 assert(!strcmp(sample_default_backend(SAMPLE_BACKEND_LBR, NULL, false, true, false), "lbr"));
 mock_lbr_cpu_depth = 16;
 /* Real selection excludes known unavailable driver classes; dry run does not. */
 init_calls = lbr_queries = 0;
 assert(!strcmp(sample_default_backend(SAMPLE_BACKEND_ALL, NULL, false, true, false), "ibs-op"));
 assert(!strcmp(sample_default_backend(SAMPLE_BACKEND_IBS, NULL, false, true, true), "ibs-fetch"));
 assert(!strcmp(sample_default_backend(SAMPLE_BACKEND_LBR, NULL, false, true, true), "lbr"));
 assert(init_calls == 0 && lbr_queries == 0);
 assert(!strcmp(sample_default_backend(SAMPLE_BACKEND_ALL, NULL, false, false, false), "lbr"));
 assert(!strcmp(sample_default_backend(SAMPLE_BACKEND_ALL, NULL, false, false, true), "lbr"));
 fail_sysctl = "kern.hwpmc.amd_lbr_frequency_version";
 assert(sample_default_backend(SAMPLE_BACKEND_ALL, NULL, false, false, true) == NULL);
 fail_sysctl = NULL;
 assert(sample_default_backend(SAMPLE_BACKEND_ALL, "kernel", false, false, false) == NULL);
 assert(sample_default_backend(SAMPLE_BACKEND_ALL, "all", false, false, false) == NULL);
 init_calls = lbr_queries = 0;
 assert(!strcmp(sample_default_backend(SAMPLE_BACKEND_LBR, NULL, false, false, false), "lbr"));
 assert(init_calls == 0 && lbr_queries == 1);
 init_calls = lbr_queries = 0;
 assert(sample_default_backend(SAMPLE_BACKEND_IBS, NULL, false, false, false) == NULL);
 assert(init_calls == 1 && lbr_queries == 0);
 lbr_unavailable = 1;
 assert(sample_default_backend(SAMPLE_BACKEND_ALL, NULL, false, false, false) == NULL);
 test_cpuinfo.pm_nclass = 1;
 test_cpuinfo.pm_classes[0].pm_class = PMC_CLASS_IBS;
 test_cpuinfo.pm_classes[0].pm_num = 2;
 assert(!strcmp(sample_default_backend(SAMPLE_BACKEND_ALL, NULL, false, false, false), "ibs-op"));
 test_cpuinfo.pm_nclass = 0; lbr_unavailable = 0; init_failure = 1;
 assert(!strcmp(sample_default_backend(SAMPLE_BACKEND_ALL, NULL, false, false, false), "ibs-op"));
 init_failure = 0;
 /* A transient linker conflict is retried; a persistent one is bounded. */
 start_eagain_remaining = 2; start_retry_sleeps = 0; started_mock = 0;
 assert(sample_start_retry(42) == 0 && started_mock == 1 && start_retry_sleeps == 2);
 start_eagain_remaining = 5; start_retry_sleeps = 0; started_mock = 0;
 assert(sample_start_retry(42) == -1 && errno == EAGAIN && start_retry_sleeps == 4);
 start_eagain_remaining = 0; start_retry_sleeps = 0; started_mock = 1; fail_start = 1;
 assert(sample_start_retry(43) == -1 && errno == EINVAL && start_retry_sleeps == 0);
 fail_start = 0; started_mock = 0;
 for (int scenario = 0; scenario < 58; scenario++) {
  expect_map_protect = scenario != 57;
  fail_sysctl = scenario == 57 ? "kern.hwpmc.map_protect_version" : NULL;
  watchdog_mode = scenario >= 49 && scenario <= 56; attach_calls = 0; fail_attach = scenario == 55 ? 2 : 0;
  mock_cpu_signature = scenario == 46 ? 0x00a00f11 : 0;
  expected_frequency = scenario == 32 || scenario == 33;
  interrupt_capture = scenario == 29;
  stats_reads = overwrites_reads = 0;
  stats_failure = scenario == 24 ? 1 : scenario == 25 ? 2 : 0;
  stats_increment = scenario == 39 || scenario == 41 || scenario == 42 || scenario == 47 || scenario == 48 ? 1 : scenario == 40 ? 2 : 0;
  overwrites_failure = scenario == 26 ? 1 : scenario == 27 ? 2 : 0;
  overwrites_increment = scenario == 28 || scenario == 43;
  unattributed_reads = gap_marks = publish_calls = 0; gap_reason = 0;
  publish_failure = scenario == 44;
  unattributed_failure = scenario == 34 ? 1 : scenario == 35 ? 2 : 0;
  unattributed_increment = scenario == 36 || scenario == 37 || scenario == 41 || scenario == 47 || scenario == 48;
  gap_failure = scenario == 47 ? 2 : scenario == 37 || scenario == 43 || scenario == 48;
  fail_open = scenario == 20; fail_close_log = scenario == 21;
  fail_seek = scenario == 22; closed_capture_fd = 0;
  missing_reads = 0; missing_increment = scenario == 23; missing_failure = scenario == 38 ? 2 : 0;
  events = stopped = freed = configured_mock = started_mock = flushed = reaped = closed_log = 0;
  summary_throttled = scenario == 18; summary_error = scenario == 19;
  flush_error = scenario == 3; drain_error = scenario == 4;
  system_mock = (scenario >= 5 && scenario < 14) || scenario == 50;
  filtered_mock = (scenario >= 14 && scenario < 23) || scenario == 51 || scenario == 54; filter_calls = 0; fail_filter = scenario == 54 ? 2 : scenario == 16;
  fail_allocate = scenario == 8 || scenario == 12 || scenario == 52; fail_start = scenario == 9 || scenario == 13 || scenario == 53;
  fail_stop = scenario == 45;
  allocation_calls = allocations = 0;
  base_count = (scenario >= 6 && scenario < 14) || scenario == 50 ? 2 : 1;
  expected_cpu_count = base_count * (watchdog_mode ? 2 : 1);
  expected_flags = scenario == 1 ? PMC_F_DESCENDANTS :
      scenario == 2 ? PMC_F_DESCENDANTS | PMC_F_LBR : scenario >= 10 && scenario < 14 ? PMC_F_LBR :
      scenario == 15 ? PMC_F_LBR : scenario == 17 ? PMC_F_DESCENDANTS :
      scenario == 30 ? PMC_F_CALLCHAIN :
      scenario == 31 ? PMC_F_LBR | PMC_F_CALLCHAIN : scenario == 33 ? PMC_F_LBR :
      scenario == 42 ? PMC_F_DESCENDANTS | PMC_F_LBR :
      scenario == 56 ? PMC_F_DESCENDANTS : 0;
  optind = 1; optreset = 1;
  char **args = scenario == 42 ? lbr : scenario == 33 ? lbr_frequency : scenario == 32 ? frequency : scenario == 31 ? lbr_callchain : scenario == 30 ? callchain : scenario == 1 ? inherit : scenario == 2 ? lbr :
      scenario == 5 ? cpu : scenario == 7 || scenario == 11 ? all : scenario >= 6 && scenario < 23 ? multi : normal;
  int argc = scenario == 32 || scenario == 33 ? 7 : scenario == 1 || scenario == 2 || scenario == 42 || scenario == 7 || scenario == 11 || scenario == 30 || scenario == 31 ? 6 :
      system_mock ? 7 : 5;
  if (scenario >= 10 && scenario < 14) args[2] = lbr_arg;
  if (watchdog_mode) {
   args = scenario == 50 ? watchdog_system : scenario == 51 || scenario == 54 ? watchdog_filtered :
       scenario == 56 ? watchdog_inherit : watchdog;
   argc = scenario == 50 ? 9 : scenario == 51 || scenario == 54 ? 9 : scenario == 56 ? 8 : 7;
  }
  if (filtered_mock && !watchdog_mode) {
   args = scenario == 17 ? filtered_inherit : filtered;
   argc = scenario == 17 ? 8 : 7;
   args[2] = scenario == 15 ? lbr_arg : op;
  }
  int log_fd = -2;
  int rc = cmd_sample_capture(argc, args, &log_fd);
  if (fail_open || stats_failure == 1 || overwrites_failure == 1 ||
      unattributed_failure == 1) {
   assert(rc == 1 && log_fd == -1 && allocations == 0 && configured_mock == 0);
   continue;
  }
  if (scenario == 41 || scenario == 47) {
   assert(gap_marks == 2);
   assert(gap_reason == (PMCLOG_GAP_SYSTEM_LOSS | PMCLOG_GAP_IBS_UNATTRIBUTED));
  } else {
   assert(gap_marks == (scenario == 23 || scenario == 25 || scenario == 27 || scenario == 28 || scenario == 35 || scenario == 36 || scenario == 37 || (scenario >= 38 && scenario <= 43) || scenario == 48));
   if (gap_marks) assert(gap_reason == (scenario < 35 || scenario >= 38 ? PMCLOG_GAP_SYSTEM_LOSS : PMCLOG_GAP_IBS_UNATTRIBUTED));
  }
  assert(publish_calls == !(fail_close_log || drain_error || gap_failure ||
      flush_error || fail_allocate || fail_start || fail_stop || fail_filter || fail_attach || summary_error));
  assert(log_fd == (fail_close_log || drain_error || fail_seek || gap_failure || publish_failure ||
      flush_error || fail_allocate || fail_start || fail_stop || fail_filter || fail_attach || summary_error ? -1 : 10));
  assert(rc == (flush_error || drain_error || fail_allocate || fail_start || fail_filter || fail_attach || summary_throttled || summary_error || fail_close_log || fail_seek || publish_failure || fail_stop || missing_increment || missing_failure || stats_failure || stats_increment || overwrites_failure || overwrites_increment || unattributed_failure || unattributed_increment ? 1 : system_mock || interrupt_capture ? 0 : 7));
  assert(closed_capture_fd == (log_fd == -1));
  assert(filter_calls == (filtered_mock ? (fail_filter ? fail_filter : expected_cpu_count) : 0));
  assert(flushed == (fail_allocate || fail_start || fail_filter || fail_attach ? 0 : 1));
  assert(stopped == started_mock && freed == allocations && closed_log == 1);
  assert(reaped == (!system_mock && !flush_error && !fail_filter && !interrupt_capture && !(watchdog_mode && fail_allocate) ? 1 : 0));
  assert(allocations == (fail_allocate ? 1 : expected_cpu_count));
  assert(started_mock == (fail_allocate || fail_filter || fail_attach ? 0 : fail_start ? 1 : expected_cpu_count));
 }
 puts("Sampling lifecycle mock checks passed");
 return 0;
#endif
}
