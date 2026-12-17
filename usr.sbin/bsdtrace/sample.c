/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard
 *
 * AMD sampling uses hwpmc's process ownership and native log transport.
 * It deliberately does not feed sampled records to the Intel PT decoder.
 */
#include <sys/param.h>
#include <sys/event.h>
#include <sys/pmc.h>
#include <sys/pmclog.h>
#include <sys/sysctl.h>
#include <sys/wait.h>
#include <dev/hwpmc/hwpmc_ibs.h>
#include <dev/hwpmc/hwpmc_amd.h>
#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <inttypes.h>
#include <limits.h>
#include <pmc.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#if defined(__amd64__)
#include <cpuid.h>
#endif
#include "bsdtrace.h"
#include "sample_options.h"

bool
sample_is_amd(void)
{
#if defined(__amd64__)
 unsigned a, b, c, d;
 char vendor[13];
 __cpuid(0, a, b, c, d);
 memcpy(vendor, &b, 4); memcpy(vendor + 4, &d, 4);
 memcpy(vendor + 8, &c, 4); vendor[12] = 0;
 return (strcmp(vendor, "AuthenticAMD") == 0);
#else
 return (false);
#endif
}

static bool
sample_ibs_1285_cpu(void)
{
#if defined(__amd64__)
 unsigned a, b, c, d, family, base_family, model;
 if (!sample_is_amd()) return (false);
 __cpuid(1, a, b, c, d);
 base_family = (a >> 8) & 15;
 family = base_family == 15 ? base_family + ((a >> 20) & 255) : base_family;
 model = (a >> 4) & 15;
 if (base_family == 6 || base_family == 15) model |= ((a >> 16) & 15) << 4;
 return (sample_ibs_erratum_1285(family, model, a & 15));
#else
 return (false);
#endif
}

static unsigned
sample_cpuid(unsigned leaf, unsigned reg)
{
#if defined(__amd64__)
	unsigned a, b, c, d, max;
	char vendor[13];
	__cpuid(0, a, b, c, d);
	memcpy(vendor, &b, 4); memcpy(vendor + 4, &d, 4);
	memcpy(vendor + 8, &c, 4); vendor[12] = 0;
	if (strcmp(vendor, "AuthenticAMD") != 0)
		return (0);
	__cpuid(0x80000000, max, b, c, d);
	if (max < leaf)
		return (0);
	__cpuid_count(leaf, 0, a, b, c, d);
	return (reg == 0 ? a : b);
#else
	(void)leaf; (void)reg;
	return (0);
#endif
}

/* Mirror the driver's supported LBR stack-depth bounds for CPU validation. */
static unsigned
sample_lbr_cpuid(void)
{
 unsigned features, depth;

 features = sample_cpuid(0x80000022, 0);
 depth = (sample_cpuid(0x80000022, 1) >> 4) & 63;
 return (depth != 0 && depth <= AMD_LBR_MAX ? features : 0);
}

/* Report class presence separately from CPU features and transport support. */
static int
sample_kernel_ibs_class(void)
{
 const struct pmc_cpuinfo *info;

 if (pmc_init() != 0 || pmc_cpuinfo(&info) != 0 || info == NULL ||
     info->pm_nclass > PMC_CLASS_MAX)
  return (-1);
 for (unsigned i = 0; i < info->pm_nclass; i++)
  if (info->pm_classes[i].pm_class == PMC_CLASS_IBS &&
      info->pm_classes[i].pm_num != 0)
   return (1);
 return (0);
}

/* A dry run validates CPU/options without requiring a loaded driver. */
const char *
sample_default_backend(unsigned allowed, const char *privilege,
    bool software_filter, bool dry_run, bool frequency)
{
 unsigned ibs, lbr, depth;
 size_t size;

 ibs = sample_cpuid(0x8000001b, 0);
 if (frequency && (ibs & CPUID_IBSID_RDWROPCNT) == 0)
  allowed &= ~SAMPLE_BACKEND_OP;
 lbr = sample_lbr_cpuid();
 if (!dry_run) {
  if (frequency) {
   size = sizeof(depth);
   if (sysctlbyname("kern.hwpmc.ibs_frequency_version", &depth, &size, NULL, 0) != 0 ||
       size != sizeof(depth) || depth != 1)
    allowed &= ~SAMPLE_BACKEND_IBS;
   size = sizeof(depth);
   if (sysctlbyname("kern.hwpmc.amd_lbr_frequency_version", &depth, &size, NULL, 0) != 0 ||
       size != sizeof(depth) || depth != 1)
    allowed &= ~SAMPLE_BACKEND_LBR;
  }
  if ((allowed & SAMPLE_BACKEND_IBS) != 0 && sample_kernel_ibs_class() == 0)
   allowed &= ~SAMPLE_BACKEND_IBS;
  if ((allowed & SAMPLE_BACKEND_LBR) != 0) {
   size = sizeof(depth);
   if (sysctlbyname("kern.hwpmc.amd_lbr_depth", &depth, &size, NULL, 0) == 0 &&
       size == sizeof(depth) && depth == 0)
    allowed &= ~SAMPLE_BACKEND_LBR;
  }
 }
 return (sample_choose_backend_privilege(ibs, lbr, allowed, privilege,
     software_filter));
}

/* A failed or short query is unknown, not an advertised zero. */
static bool
sample_query_uint(const char *name, unsigned *value)
{
 size_t size = sizeof(*value);

 return (sysctlbyname(name, value, &size, NULL, 0) == 0 &&
     size == sizeof(*value));
}

/* Validate all transport prerequisites before opening a log or a PMC. */
static const char *
sample_driver_check(const struct sample_options *options, bool system_scope,
    unsigned *depth)
{
 unsigned value, slot_words;
 bool lbr;

 lbr = strcmp(options->backend, "lbr") == 0;
 *depth = 0;
 if (lbr && (!sample_query_uint("kern.hwpmc.amd_lbr_depth", depth) ||
     *depth == 0 || *depth > AMD_LBR_MAX))
  return ("running kernel lacks AMD LBR capture support");
 if (lbr && system_scope &&
     (!sample_query_uint("kern.hwpmc.amd_lbr_system_version", &value) || value != 1))
  return ("running kernel lacks scheduler-safe AMD system LBR capture");
 if (options->frequency &&
     (!sample_query_uint(lbr ? "kern.hwpmc.amd_lbr_frequency_version" :
     "kern.hwpmc.ibs_frequency_version", &value) || value != 1))
  return (lbr ? "running kernel lacks adaptive LBR frequency support" :
      "running kernel lacks adaptive IBS frequency support");
 if (options->ibs_watchdog &&
     (!sample_query_uint("kern.hwpmc.amd_ibs_core_nmi_version", &value) || value != 1))
  return ("running kernel lacks shared AMD IBS and core interrupt handling");
 if (options->software_filter &&
     (!sample_query_uint("kern.hwpmc.ibs_software_filter", &value) || value != 1))
  return ("running kernel lacks IBS software privilege filtering");
 if (options->branches != NULL &&
     (!sample_query_uint("kern.hwpmc.amd_lbr_filter_mask", &value) ||
     value != AMD_LBR_BRANCH_MASK))
  return ("running kernel lacks AMD LBR branch selection");
 if (!sample_query_uint("kern.hwpmc.multipart_samples_version", &value) || value != 1)
  return ("running kernel needs the bounded AMD multipart sample transport");
 if (!sample_query_uint("kern.hwpmc.log_drain_version", &value) || value != 1)
  return ("running kernel needs orderly hwpmc log drain and error reporting");
 if (!sample_query_uint("kern.hwpmc.sample_loss_version", &value) || value != 3)
  return ("running kernel lacks per-PMC sample loss and coverage reporting");
 if (options->callchain &&
     (!sample_query_uint("kern.hwpmc.callchain_slot_version", &value) || value != 1))
  return ("running kernel lacks safe deferred callchain capture");
 if (lbr && options->callchain &&
     (!sample_query_uint("kern.hwpmc.amd_lbr_callchain_version", &value) || value != 1))
  return ("running kernel lacks combined LBR and callchain capture");
 if (!sample_query_uint("kern.hwpmc.callchaindepth", &slot_words) ||
     slot_words > PMC_CALLCHAIN_DEPTH_MAX ||
     slot_words < (lbr ? 2 * *depth + 3 :
     !strcmp(options->backend, "ibs-fetch") ? PMC_MPIDX_FETCH_MAX + 2 :
     PMC_MPIDX_OP_MAX + 2) + (options->callchain ? 1 : 0))
  return ("hwpmc callchaindepth is too small or invalid for this sample format");
 return (NULL);
}

static void
sample_json_uint(const char *name, bool available, unsigned value)
{
 printf(",\"%s\":", name);
 if (available)
  printf("%u", value);
 else
  printf("null");
}

void
sample_list(bool json)
{
 unsigned ibs, lbr, depth, kernel_depth = 0, transport = 0, software_filter = 0;
 unsigned log_drain = 0, system_lbr = 0, ibs_budget = 0, sample_loss = 0, frequency_version = 0;
 unsigned lbr_frequency_version = 0, ibs_core_nmi_version = 0, map_protect_version = 0;
 bool have_depth, have_system_lbr, have_transport, have_log_drain;
 bool have_sample_loss, have_software_filter, have_ibs_budget, have_frequency, have_lbr_frequency;
 bool sample_known_bad, sample_known_good, have_ibs_core_nmi, have_map_protect;
 int kernel_ibs;

 ibs = sample_cpuid(0x8000001b, 0);
 lbr = sample_cpuid(0x80000022, 0);
 kernel_ibs = sample_kernel_ibs_class();
 depth = (lbr & 2) ? (sample_cpuid(0x80000022, 1) >> 4) & 63 : 0;
 have_depth = sample_query_uint("kern.hwpmc.amd_lbr_depth", &kernel_depth);
 have_system_lbr = sample_query_uint("kern.hwpmc.amd_lbr_system_version", &system_lbr);
 have_transport = sample_query_uint("kern.hwpmc.multipart_samples_version", &transport);
 have_log_drain = sample_query_uint("kern.hwpmc.log_drain_version", &log_drain);
 have_sample_loss = sample_query_uint("kern.hwpmc.sample_loss_version", &sample_loss);
 have_software_filter = sample_query_uint("kern.hwpmc.ibs_software_filter", &software_filter);
 have_ibs_budget = sample_query_uint("kern.hwpmc.ibs_max_samples_per_tick", &ibs_budget);
 have_frequency = sample_query_uint("kern.hwpmc.ibs_frequency_version", &frequency_version);
 have_ibs_core_nmi = sample_query_uint("kern.hwpmc.amd_ibs_core_nmi_version", &ibs_core_nmi_version);
 have_map_protect = sample_query_uint("kern.hwpmc.map_protect_version", &map_protect_version);
 have_lbr_frequency = sample_query_uint("kern.hwpmc.amd_lbr_frequency_version", &lbr_frequency_version);
 if (have_ibs_budget && ibs_budget == 0)
  ibs_budget = 1;
 sample_known_bad = (have_transport && transport != 1) ||
     (have_log_drain && log_drain != 1) || (have_sample_loss && sample_loss != 3);
 sample_known_good = have_transport && have_log_drain && have_sample_loss &&
     !sample_known_bad;
 if (json) {
  printf(",\"amd_sampling\":{\"ibs_fetch\":%s,\"ibs_op\":%s,\"lbr_depth\":%u",
      (ibs & 3) == 3 ? "true" : "false", (ibs & 5) == 5 ? "true" : "false", depth);
  sample_json_uint("kernel_lbr_depth", have_depth, kernel_depth);
  sample_json_uint("transport_version", have_transport, transport);
  sample_json_uint("log_drain_version", have_log_drain, log_drain);
  sample_json_uint("kernel_lbr_system_version", have_system_lbr, system_lbr);
  sample_json_uint("sample_loss_version", have_sample_loss, sample_loss);
  printf(",\"kernel_ibs_class\":%s", kernel_ibs < 0 ? "null" :
      kernel_ibs ? "true" : "false");
  sample_json_uint("ibs_max_samples_per_tick", have_ibs_budget, ibs_budget);
  sample_json_uint("ibs_frequency_version", have_frequency, frequency_version);
  sample_json_uint("ibs_core_nmi_version", have_ibs_core_nmi, ibs_core_nmi_version);
  sample_json_uint("map_protect_version", have_map_protect, map_protect_version);
  sample_json_uint("lbr_frequency_version", have_lbr_frequency, lbr_frequency_version);
  printf(",\"op_counter_read_write\":%s",
      ibs & CPUID_IBSID_RDWROPCNT ? "true" : "false");
  printf(",\"op_count\":%s,\"op_max_period\":%u,"
      "\"l3_miss\":%s,\"load_latency\":%s,\"fetch_latency\":%s,"
      "\"hardware_privilege_filter\":%s,\"streaming_stores\":%s,\"software_filter_driver\":%s}",
      ibs & CPUID_IBSID_OPCNT ? "true" : "false",
      ibs & CPUID_IBSID_OPCNTEXT ? IBS_OP_MAX_RATE : IBS_OP_MAX_RATE_PREEXT,
      ibs & CPUID_IBSID_ZEN4IBSEXTENSIONS ? "true" : "false",
      ibs & CPUID_IBSID_IBSLOADLATENCYFILT ? "true" : "false",
      ibs & CPUID_IBSID_FETCHLATFILTERING ? "true" : "false",
      ibs & CPUID_IBSID_ADDRBIT63FILTERING ? "true" : "false",
      ibs & CPUID_IBSID_STRMSTANDRMTSOCKET ? "true" : "false",
      !have_software_filter ? "null" : software_filter == 1 ? "true" : "false");
 } else {
  printf("\nAMD sampling (hwpmc)\n"
      "  IBS Fetch CPU:  %s\n  IBS Op CPU:     %s\n"
      "  LBR CPU depth:  %u\n  LBR driver:     %s\n"
      "  LBR CPU scope:  %s\n"
      "  Capture:        bsdtrace sample -b ibs-op|ibs-fetch|lbr\n",
      (ibs & 3) == 3 ? "supported" : "unavailable",
      (ibs & 5) == 5 ? "supported" : "unavailable", depth,
      !have_depth ? "unknown (hwpmc query unavailable)" :
      kernel_depth ? "available" : "unavailable in running kernel",
      !have_system_lbr ? "unknown (hwpmc query unavailable)" :
      system_lbr == 1 ? "available" : "unavailable in running kernel");
  printf("  IBS class:      %s\n", kernel_ibs < 0 ? "unknown (hwpmc query unavailable)" :
      kernel_ibs ? "present in running hwpmc" : "absent in running hwpmc");
  printf("  Sample driver:  %s\n", sample_known_good ? "available" :
      sample_known_bad ? "requires updated hwpmc transport, logger and loss reporting" :
      "unknown (hwpmc query unavailable)");
  printf("  Software privilege filter driver: %s\n", !have_software_filter ?
      "unknown (hwpmc query unavailable)" : software_filter == 1 ?
      "available" : "requires updated hwpmc");
  printf("  Frequency driver: %s\n", !have_frequency ? "unknown (hwpmc query unavailable)" :
      frequency_version == 1 ? "available" : "unavailable in running kernel");
  printf("  Mapping protection events: %s\n", !have_map_protect ? "unknown (kernel query unavailable)" :
      map_protect_version == 1 ? "available" : "unavailable in running kernel");
  printf("  IBS watchdog driver: %s\n", !have_ibs_core_nmi ? "unknown (hwpmc query unavailable)" :
      ibs_core_nmi_version == 1 ? "available" : "unavailable in running kernel");
  printf("  LBR frequency driver: %s\n", !have_lbr_frequency ? "unknown (hwpmc query unavailable)" :
      lbr_frequency_version == 1 ? "available" : "unavailable in running kernel");
  printf("  Op current counter read/write: %s\n",
      ibs & CPUID_IBSID_RDWROPCNT ? "available" : "unavailable");
  if (have_ibs_budget)
   printf("  IBS interrupt budget: %u interrupts per unit/CPU per tick\n", ibs_budget);
  else
   printf("  IBS interrupt budget: unknown (hwpmc query unavailable)\n");
  printf("  IBS filters:    L3 miss=%s load latency=%s fetch latency=%s\n"
      "                  privilege=%s streaming stores=%s\n"
      "  IBS Op maximum period: %u\n",
      ibs & CPUID_IBSID_ZEN4IBSEXTENSIONS ? "yes" : "no",
      ibs & CPUID_IBSID_IBSLOADLATENCYFILT ? "yes" : "no",
      ibs & CPUID_IBSID_FETCHLATFILTERING ? "yes" : "no",
      ibs & CPUID_IBSID_ADDRBIT63FILTERING ? "yes" : "no",
      ibs & CPUID_IBSID_STRMSTANDRMTSOCKET ? "yes" : "no",
      ibs & CPUID_IBSID_OPCNTEXT ? IBS_OP_MAX_RATE : IBS_OP_MAX_RATE_PREEXT);
 }
}

static uint64_t
positive(const char *s, uint64_t max, const char *what)
{
	char *end;
	uint64_t v;
	if (*s < '0' || *s > '9')
		errx(1, "invalid %s: %s", what, s);
	errno = 0;
	v = strtoull(s, &end, 10);
	if (errno || *end || v == 0 || v > max)
		errx(1, "invalid %s: %s", what, s);
	return (v);
}

enum {
 OPT_COUNT_MODE = 256, OPT_RANDOMIZE, OPT_L3_MISS, OPT_LOAD_LATENCY,
 OPT_FETCH_LATENCY, OPT_STREAMING_STORES, OPT_PRIVILEGE, OPT_EVENT, OPT_DRY_RUN, OPT_BRANCHES, OPT_SOFTWARE_FILTER, OPT_INHERIT, OPT_CALLCHAIN, OPT_FREQUENCY, OPT_IBS_WATCHDOG
};
static const struct option sample_longopts[] = {
 {"all-cpus", no_argument, NULL, 'a'},
 {"cpu", required_argument, NULL, 'C'},
 {"count-mode", required_argument, NULL, OPT_COUNT_MODE},
 {"randomize", required_argument, NULL, OPT_RANDOMIZE},
 {"l3-miss", no_argument, NULL, OPT_L3_MISS},
 {"load-latency", required_argument, NULL, OPT_LOAD_LATENCY},
 {"fetch-latency", required_argument, NULL, OPT_FETCH_LATENCY},
 {"streaming-stores", no_argument, NULL, OPT_STREAMING_STORES},
 {"privilege", required_argument, NULL, OPT_PRIVILEGE},
 {"event", required_argument, NULL, OPT_EVENT},
 {"software-filter", no_argument, NULL, OPT_SOFTWARE_FILTER},
 {"branches", required_argument, NULL, OPT_BRANCHES},
 {"inherit", no_argument, NULL, OPT_INHERIT},
 {"callchain", no_argument, NULL, OPT_CALLCHAIN},
 {"frequency", required_argument, NULL, OPT_FREQUENCY},
 {"ibs-watchdog", required_argument, NULL, OPT_IBS_WATCHDOG},
 {"dry-run", no_argument, NULL, OPT_DRY_RUN},
 {"help", no_argument, NULL, 'h'},
 {NULL, 0, NULL, 0}
};

static void
sample_usage(void)
{
	fprintf(stderr, "usage: bsdtrace sample -b ibs-op|ibs-fetch|lbr "
	    "[-n period] [-d seconds] [-o file.pmc] [options] (-p pid | -C cpus | -a | -- command ...)\n"
	    "  -C cpus                      Select CPUs (0,2-3); optionally combine with -p or command\n"
	    "  -a, --all-cpus               Select all currently active CPUs\n"
	    "  --count-mode ops|cycles       IBS Op counter source\n"
	    "  --randomize on|off            IBS Fetch tagging (default on)\n"
	    "  --l3-miss                    IBS L3 miss samples only\n"
	    "  --load-latency cycles         IBS Op threshold: 128..2048, step 128\n"
	    "  --fetch-latency cycles        IBS Fetch threshold: 128..1920, step 128\n"
	    "  --streaming-stores            IBS Op streaming store filter\n"
	    "  --privilege user|kernel|all   IBS hardware filter; LBR user only\n"
	    "  --software-filter            IBS sampled-address privilege filtering\n"
	    "  --event cycles|instructions|branches|branch-misses   LBR trigger\n"
	    "  --branches list              LBR: any, conditional, calls, direct-calls,\n"
	    "                               indirect-calls, returns, direct-jumps, indirect-jumps\n"
	    "  --inherit                    Include existing and future descendants\n"
	    "  --callchain                  Capture interrupt-context stack frames\n"
	    "  --frequency hz               Adaptive sample target (1..100000)\n"
	    "  --ibs-watchdog cycles        Extra core counter for IBS Op interrupt recovery\n"
	    "  --dry-run                    Validate CPU options; print event without capture\n"
	    "Samples one process and its threads; --inherit also follows descendants.\n"
	    "IBS defaults to user + kernel execution; LBR records user branches.\n"
	    "The period defaults to 65536 events. Output is a native hwpmc log.\n"
	    "Stopping capture leaves the target running. Requires root + hwpmc.\n");
}

/* A concurrent module operation may transiently prevent the initial snapshot. */
static int
sample_start_retry(pmc_id_t id)
{
 const struct timespec delay = { .tv_sec = 0, .tv_nsec = 10000000 };

 for (unsigned attempt = 0; ; attempt++) {
  if (pmc_start(id) == 0)
   return (0);
  if (errno != EAGAIN || attempt == 4)
   return (-1);
  if (nanosleep(&delay, NULL) != 0)
   return (-1);
 }
}

int
cmd_sample_capture(int argc, char **argv, int *log_fd)
{
	struct kevent ev, changes[6];
	struct pmc_driverstats before, after;
	struct sigaction sa = { .sa_handler = SIG_IGN }, old[4];
	const int sigs[] = {SIGINT, SIGTERM, SIGIO, SIGPIPE};
	const char *backend = NULL, *out = "bsdtrace-samples.pmc", *error;
	struct sample_options options = { .period = 65536 };
	bool dry_run = false, inherit = false, all_cpus = false, system_scope, process_filter;
	const char *cpu_list = NULL;
	const struct pmc_cpuinfo *cpuinfo;
	struct pmc_pmcinfo *pmcinfo;
	int cpus[SAMPLE_CPU_MAX];
	unsigned ncpus = 1, c;
	char eventbuf[SAMPLE_EVENT_SIZE], byte = 1;
	pmc_id_t ids[2 * SAMPLE_CPU_MAX];
	pid_t pid = 0, child = -1;
	unsigned depth = 0, seconds = 0, bits, map_protect_version;
	size_t size = sizeof(depth);
	int ch, fd = -1, kq = -1, gate[2] = {-1, -1}, nc = 0, rc = 1;
	int status = 0, i, saved, configured = 0, allocated = 0, started = 0;
	int signals = 0, released = 0, stats = 0;
	uint64_t overwrites_before = 0, overwrites_after, watchdog_period = 0;
	bool overwrites_observed = false;
	bool log_ready = false, missing_observed = false, capture_ready = false;
	bool map_protect = false;
	unsigned long missing_before = 0, missing_after;
	unsigned long unattributed_before = 0, unattributed_after;
	bool unattributed_observed = false, unattributed_gap = false;
	bool system_gap = false;

	if (log_fd != NULL) *log_fd = -1;
	while ((ch = getopt_long(argc, argv, "+ab:n:d:o:p:C:h", sample_longopts, NULL)) != -1) {
		switch (ch) {
		case 'a': all_cpus = true; break;
		case 'C': cpu_list = optarg; break;
		case 'b': backend = optarg; break;
		case 'n': options.period = positive(optarg, IBS_SAMPLE_MAX_PERIOD, "period"); break;
		case 'd': seconds = positive(optarg, INT_MAX / 1000, "duration"); break;
		case 'o': out = optarg; break;
		case 'p': pid = positive(optarg, INT_MAX, "pid"); break;
		case OPT_COUNT_MODE: options.count_mode = optarg; break;
		case OPT_RANDOMIZE: options.randomize = optarg; break;
		case OPT_L3_MISS: options.l3_miss = true; break;
		case OPT_LOAD_LATENCY: options.load_latency = positive(optarg, UINT_MAX, "load latency"); break;
		case OPT_FETCH_LATENCY: options.fetch_latency = positive(optarg, UINT_MAX, "fetch latency"); break;
		case OPT_STREAMING_STORES: options.streaming_stores = true; break;
		case OPT_PRIVILEGE: options.privilege = optarg; break;
		case OPT_EVENT: options.event = optarg; break;
		case OPT_SOFTWARE_FILTER: options.software_filter = true; break;
		case OPT_BRANCHES: options.branches = optarg; break;
		case OPT_INHERIT: inherit = true; break;
		case OPT_CALLCHAIN: options.callchain = true; break;
		case OPT_FREQUENCY: options.frequency = positive(optarg, IBS_FREQUENCY_MAX, "frequency"); break;
		case OPT_IBS_WATCHDOG: watchdog_period = positive(optarg, UINT_MAX, "IBS watchdog period"); break;
		case OPT_DRY_RUN: dry_run = true; break;
		case 'h': sample_usage(); return (0);
		default: sample_usage(); return (1);
		}
	}
	system_scope = pid == 0 && optind == argc;
	process_filter = !system_scope && (all_cpus || cpu_list != NULL);
	if (backend == NULL || ((pid != 0) && optind < argc) ||
	    (system_scope && !all_cpus && cpu_list == NULL) ||
	    (all_cpus && cpu_list != NULL)) {
		sample_usage(); return (1);
	}
	if (system_scope && inherit) errx(1, "--inherit requires process scope");
	cpus[0] = PMC_CPU_ANY;
	if (cpu_list != NULL &&
	    (error = sample_cpus(cpu_list, cpus, SAMPLE_CPU_MAX, &ncpus)) != NULL)
		errx(1, "%s", error);
	options.backend = backend;
	options.ibs_watchdog = watchdog_period != 0;
	bits = sample_cpuid(0x8000001b, 0);
	error = sample_event(&options, bits, sample_lbr_cpuid(), eventbuf);
	if (error != NULL) errx(1, "%s", error);
	if (watchdog_period != 0 && strcmp(backend, "ibs-op") != 0)
		errx(1, "IBS watchdog requires ibs-op");
	if (watchdog_period != 0 && watchdog_period < IBS_OP_MIN_RATE)
		errx(1, "IBS watchdog period must be at least %u cycles", IBS_OP_MIN_RATE);
	if (dry_run) {
		if (system_scope)
			printf("event=%s period=%" PRIu64 " mode=system cpus=%s\n",
			    eventbuf, options.period, all_cpus ? "all-active" : cpu_list);
		else
			printf("event=%s period=%" PRIu64 " mode=process%s inherit=%s\n",
			    eventbuf, options.period, !strcmp(backend, "lbr") ? " lbr=yes" : "",
			    inherit ? "yes" : "no");
		if (process_filter) printf("process_cpu_filter=%s\n", all_cpus ? "all-active" : cpu_list);
		if (options.callchain) puts("callchain=interrupt-context");
		if (watchdog_period) printf("ibs_watchdog=cycles period=%" PRIu64 "\n", watchdog_period);
		puts("CPU options validated; kernel, permissions, counter availability, CPU online state and target not checked.");
		return (0);
	}
	if (!strcmp(backend, "ibs-op") && sample_ibs_1285_cpu())
		warnx("AMD erratum 1285 can stall IBS Op sampling; missed samples are unknown");
	if (watchdog_period != 0)
		warnx("IBS watchdog adds core-counter interrupts and records; recovery is best effort");
	error = sample_driver_check(&options, system_scope, &depth);
	if (error != NULL) errx(1, "%s", error);
	if (!system_scope) {
		size = sizeof(missing_before);
		if (sysctlbyname("kern.hwpmc.missing_thread_state", &missing_before,
		    &size, NULL, 0) != 0 || size != sizeof(missing_before))
			errx(1, "running kernel lacks sampling thread-state loss accounting");
		missing_observed = true;
	}
	if (geteuid() != 0) errx(1, "AMD capture requires root");
	if (pmc_init() != 0) err(1, "hwpmc unavailable (load hwpmc)");
	map_protect = sample_query_uint("kern.hwpmc.map_protect_version", &map_protect_version) &&
	    map_protect_version == 1;
	if (all_cpus) {
		if (pmc_cpuinfo(&cpuinfo) != 0) err(1, "hwpmc CPU information");
		if (cpuinfo->pm_ncpu > SAMPLE_CPU_MAX) errx(1, "too many hwpmc CPUs");
		ncpus = 0;
		for (c = 0; c < cpuinfo->pm_ncpu; c++) {
			if (pmc_pmcinfo(c, &pmcinfo) != 0) {
				if (errno == ENXIO) continue; /* inactive CPU */
				err(1, "hwpmc CPU %u information", c);
			}
			free(pmcinfo);
			cpus[ncpus++] = c;
		}
		if (ncpus == 0) errx(1, "no active hwpmc CPUs");
	}
	for (i = 0; i < 4; i++) {
		if (sigaction(sigs[i], &sa, &old[i]) != 0) { warn("sigaction"); goto done; }
		signals++;
	}
	if (pmc_get_driver_stats(&before) != 0) {
		warn("read initial hwpmc loss counters"); goto done;
	}
	stats = 1;
	size = sizeof(overwrites_before);
	if (sysctlbyname("kern.hwpmc.stats.overwrites", &overwrites_before,
	    &size, NULL, 0) != 0 || size != sizeof(overwrites_before)) {
		warnx("could not read initial hwpmc overwritten-sample counter");
		goto done;
	}
	overwrites_observed = true;
	if (strcmp(backend, "lbr") != 0) {
		size = sizeof(unattributed_before);
		if (sysctlbyname("kern.hwpmc.ibs_unattributed_completions",
		    &unattributed_before, &size, NULL, 0) != 0 ||
		    size != sizeof(unattributed_before)) {
			warnx("could not read IBS unattributed-completion counter");
			goto done;
		}
		unattributed_observed = true;
	}
	fd = open(out, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
	if (fd < 0) { warn("create %s", out); goto done; }
	if (pmc_configure_logfile_flags(fd, PMC_LOG_F_MAP_EXT | PMC_LOG_F_SAMPLE_STATS | PMC_LOG_F_UNCOMMITTED |
	    (map_protect ? PMC_LOG_F_MAP_PROTECT : 0)) != 0) { warn("configure log (extended mappings, summaries and guarded logs require matching libpmc/kernel)"); goto done; }
	configured = 1;
	unsigned base_count = system_scope ? ncpus : 1;
	unsigned counter_count = base_count * (watchdog_period != 0 ? 2 : 1);
	for (c = 0; c < counter_count; c++) {
		bool watchdog = c >= base_count;
		int cpu = system_scope ? cpus[c % base_count] : PMC_CPU_ANY;
		const char *event = watchdog ? "k8-bu-cpu-clk-unhalted,usr,os" : eventbuf;
		uint32_t flags = (inherit ? PMC_F_DESCENDANTS : 0) |
		    (!watchdog && depth ? PMC_F_LBR : 0) |
		    (!watchdog && options.callchain ? PMC_F_CALLCHAIN : 0);
		if (pmc_allocate(event, system_scope ? PMC_MODE_SS : PMC_MODE_TS,
		    flags, cpu, &ids[c], watchdog ? watchdog_period : options.period) != 0) {
			warn("allocate %s on %s %d", watchdog ? "IBS watchdog" : backend,
			    system_scope ? "CPU" : "process scope", cpu); goto done;
		}
		allocated++;
	}
	if (process_filter) {
		for (c = 0; c < counter_count; c++) {
			if (pmc_set_cpu_filter(ids[c], cpus, ncpus) != 0) {
				warn("set process CPU filter (matching libpmc and hwpmc required)"); goto done;
			}
		}
	}
	kq = kqueue();
	if (kq < 0) { warn("kqueue"); goto done; }
	(void)fcntl(kq, F_SETFD, FD_CLOEXEC);
	if (!system_scope && pid == 0) {
		if (pipe2(gate, O_CLOEXEC) != 0) { warn("pipe"); goto done; }
		child = fork();
		if (child < 0) { warn("fork"); goto done; }
		if (child == 0) {
			for (i = 0; i < signals; i++) sigaction(sigs[i], &old[i], NULL);
			close(gate[1]); close(fd); close(kq);
			if (read(gate[0], &byte, 1) != 1) _exit(125);
			close(gate[0]);
			execvp(argv[optind], argv + optind);
			warn("exec %s", argv[optind]); _exit(127);
		}
		pid = child;
		close(gate[0]); gate[0] = -1;
	}
	if (!system_scope)
		EV_SET(&changes[nc++], pid, EVFILT_PROC, EV_ADD | EV_ONESHOT,
		    NOTE_EXIT, 0, NULL);
	for (i = 0; i < 4; i++) {
		EV_SET(&changes[nc++], sigs[i], EVFILT_SIGNAL, EV_ADD, 0, 0, NULL);
	}
	if (seconds) EV_SET(&changes[nc++], 1, EVFILT_TIMER, EV_ADD | EV_ONESHOT,
	    NOTE_SECONDS, seconds, NULL);
	if (kevent(kq, changes, nc, NULL, 0, NULL) != 0) { warn("register events"); goto done; }
	if (!system_scope) {
		for (c = 0; c < counter_count; c++) {
			if (pmc_attach(ids[c], pid) != 0) {
				warn("attach %d", pid); goto done;
			}
		}
	}
	for (c = 0; c < counter_count; c++) {
		if (sample_start_retry(ids[c]) != 0) { warn("start sampling"); goto done; }
		started++;
	}
	if (child > 0) {
		if (write(gate[1], &byte, 1) != 1) { warn("release child"); goto done; }
		released = 1; close(gate[1]); gate[1] = -1;
	}
	capture_ready = true;
	if (system_scope)
		fprintf(stderr, "Sampling %s across %u CPUs to %s (discontinuous samples)\n",
		    backend, ncpus, out);
	else
		fprintf(stderr, "Sampling %s for pid %d to %s (discontinuous samples)\n",
		    backend, pid, out);
	for (;;) {
		if (kevent(kq, NULL, 0, &ev, 1, NULL) < 0) {
			if (errno == EINTR) continue;
			warn("wait for capture"); capture_ready = false; goto done;
		}
		if (ev.flags & EV_ERROR) { errno = ev.data; warn("capture event"); capture_ready = false; goto done; }
		if (ev.filter == EVFILT_SIGNAL && ev.ident == SIGIO) {
			/* Last-target detach also sends SIGIO; it is not a write error.
			 * Wait for the root process exit to preserve command status.
			 */
			if (pmc_flush_logfile() != 0) {
				warn("hwpmc log error"); capture_ready = false; goto done;
			}
			continue;
		}
		rc = 0;
		if (child > 0 && ev.filter == EVFILT_PROC) {
			pid_t waited;
			do { waited = waitpid(child, &status, 0); } while (waited < 0 && errno == EINTR);
			if (waited < 0) { warn("waitpid"); capture_ready = false; rc = 1; }
			else if (WIFEXITED(status)) rc = WEXITSTATUS(status);
			else if (WIFSIGNALED(status)) rc = 128 + WTERMSIG(status);
			child = -1;
		}
		break;
	}
done:
	saved = errno;
	for (i = 0; i < started; i++)
		if (pmc_stop(ids[i]) != 0) { warn("stop sampling"); capture_ready = false; rc = 1; }
	/* Release every counter before draining their shared log. */
	for (i = 0; i < allocated; i++) {
		uint64_t throttles;
		if (pmc_release_with_stats(ids[i], &throttles) != 0) {
			warn("release sampling with statistics"); capture_ready = false; rc = 1;
			/* Older kernels may reject the new operation before releasing. */
			(void)pmc_release(ids[i]);
		} else if (throttles != 0) {
			warnx("PMC %#x was rate-throttled %ju times (missed samples unknown)",
			    ids[i], (uintmax_t)throttles);
			rc = 1;
		}
	}
	if (configured) {
		if (pmc_close_logfile() != 0) { warn("close sample log"); rc = 1; }
		else log_ready = true;
		if (pmc_configure_logfile(-1) != 0) {
			warn("deconfigure log"); rc = 1; log_ready = false;
		}
	}
	if (missing_observed) {
		size = sizeof(missing_after);
		if (sysctlbyname("kern.hwpmc.missing_thread_state", &missing_after,
		    &size, NULL, 0) != 0 || size != sizeof(missing_after)) {
			warnx("could not verify hwpmc thread-state loss counter");
			system_gap = true;
			rc = 1;
		} else if (missing_after != missing_before) {
			warnx("hwpmc skipped sampling intervals without thread state (system-wide)");
			system_gap = true;
			rc = 1;
		}
	}
	if (stats) {
		if (pmc_get_driver_stats(&after) != 0) {
			warn("read final hwpmc loss counters");
			system_gap = true;
			rc = 1;
		} else if (after.pm_intr_bufferfull != before.pm_intr_bufferfull ||
		    after.pm_buffer_requests_failed != before.pm_buffer_requests_failed) {
			warnx("hwpmc loss counters changed during capture (system-wide)");
			system_gap = true;
			rc = 1;
		}
	}
	if (overwrites_observed) {
		size = sizeof(overwrites_after);
		if (sysctlbyname("kern.hwpmc.stats.overwrites", &overwrites_after,
		    &size, NULL, 0) != 0 || size != sizeof(overwrites_after)) {
			warnx("could not verify hwpmc overwritten-sample counter");
			system_gap = true;
			rc = 1;
		} else if (overwrites_after != overwrites_before) {
			warnx("hwpmc discarded deferred samples during capture (system-wide)");
			system_gap = true;
			rc = 1;
		}
	}
	if (unattributed_observed) {
		size = sizeof(unattributed_after);
		if (sysctlbyname("kern.hwpmc.ibs_unattributed_completions",
		    &unattributed_after, &size, NULL, 0) != 0 ||
		    size != sizeof(unattributed_after)) {
			warnx("could not verify IBS unattributed-completion counter");
			unattributed_gap = true;
			rc = 1;
		} else if (unattributed_after != unattributed_before) {
			warnx("an IBS completion had no attributable owner "
			    "(system-wide; possible coverage gap)");
			unattributed_gap = true;
			rc = 1;
		}
	}
	if (log_ready &&
	    ((system_gap && sample_mark_system_gap(fd, PMCLOG_GAP_SYSTEM_LOSS) != 0) ||
	    (unattributed_gap && sample_mark_system_gap(fd, PMCLOG_GAP_IBS_UNATTRIBUTED) != 0))) {
		warn("could not record system-wide coverage gap in %s", out);
		/* The on-disk log may still look complete if invalidation failed. */
		log_ready = false;
		rc = 1;
	}
	if (log_ready && !capture_ready)
		log_ready = false;
	if (log_ready && sample_publish_log(fd) != 0) {
		warn("could not publish sample log %s", out);
		log_ready = false;
		rc = 1;
	}
	if (fd >= 0 && log_fd != NULL && log_ready) {
		if (lseek(fd, 0, SEEK_SET) < 0) {
			warn("rewind %s", out); rc = 1;
		} else {
			*log_fd = fd;
			fd = -1;
		}
	}
	if (fd >= 0 && close(fd) != 0) {
		warn("close %s", out); rc = 1;
	}
	if (kq >= 0) close(kq);
	for (i = 0; i < signals; i++) sigaction(sigs[i], &old[i], NULL);
	if (gate[0] >= 0) close(gate[0]);
	if (gate[1] >= 0) close(gate[1]);
	if (child > 0 && !released) {
		while (waitpid(child, &status, 0) < 0 && errno == EINTR) {}
	}
	errno = saved;
	return (rc);
}

int
cmd_sample(int argc, char **argv)
{
	return (cmd_sample_capture(argc, argv, NULL));
}
