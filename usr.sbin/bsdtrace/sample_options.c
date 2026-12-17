/* SPDX-License-Identifier: BSD-2-Clause */
#include <sys/types.h>
#include <dev/hwpmc/hwpmc_ibs.h>
#include <dev/hwpmc/hwpmc_amd.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include "sample_options.h"

/* AMD 56683 revision 1.08 lists Milan B1 and B2 for erratum 1285. */
bool
sample_ibs_erratum_1285(unsigned family, unsigned model, unsigned stepping)
{
 return (family == 0x19 && model == 0x01 && (stepping == 1 || stepping == 2));
}

/* Backends whose documented period bounds can represent this value. */
unsigned
sample_period_backends(uint64_t period)
{
 unsigned allowed = 0;

 if (period >= IBS_FETCH_MIN_RATE && period <= IBS_SAMPLE_MAX_PERIOD &&
     (period & 15) == 0)
  allowed |= SAMPLE_BACKEND_IBS;
 if (period >= 4096 && period <= UINT_MAX)
  allowed |= SAMPLE_BACKEND_LBR;
 return (allowed);
}

const char *
sample_choose_backend_for(unsigned ibs, unsigned lbr, unsigned allowed)
{
 if (ibs & CPUID_IBSID_IBSFFV) {
  if ((allowed & SAMPLE_BACKEND_OP) && (ibs & CPUID_IBSID_OPSAM)) return ("ibs-op");
  if ((allowed & SAMPLE_BACKEND_FETCH) && (ibs & CPUID_IBSID_FETCHSAM)) return ("ibs-fetch");
 }
 if ((allowed & SAMPLE_BACKEND_LBR) && (lbr & 7) == 7) return ("lbr");
 return (NULL);
}

/* Prefer a usable user-only LBR to IBS that cannot apply its privilege filter. */
const char *
sample_choose_backend_privilege(unsigned ibs, unsigned lbr, unsigned allowed,
    const char *privilege, bool software_filter)
{
 unsigned usable = allowed;

 /* AMD LBR currently captures user branches only. */
 if (privilege != NULL &&
     (!strcmp(privilege, "kernel") || !strcmp(privilege, "all")))
  usable &= ~SAMPLE_BACKEND_LBR;
 if (privilege != NULL && !strcmp(privilege, "user") && !software_filter &&
     !(ibs & CPUID_IBSID_ADDRBIT63FILTERING) &&
     (usable & SAMPLE_BACKEND_LBR) && (lbr & 7) == 7)
  usable &= ~SAMPLE_BACKEND_IBS;
 return (sample_choose_backend_for(ibs, lbr, usable));
}

const char *
sample_choose_backend(unsigned ibs, unsigned lbr)
{
 return (sample_choose_backend_for(ibs, lbr, SAMPLE_BACKEND_ALL));
}

/* Return an inclusion mask; the kernel stores its suppress-bit inverse. */
static unsigned
branch_mask(const char *list)
{
 char copy[128], *cursor, *word;
 unsigned mask = 0;

 if (!strcmp(list, "any")) return (AMD_LBR_BRANCH_MASK);
 if (strlcpy(copy, list, sizeof(copy)) >= sizeof(copy)) return (0);
 cursor = copy;
 while ((word = strsep(&cursor, ",")) != NULL) {
  if (!strcmp(word, "conditional")) mask |= AMD_LBR_CONDITIONAL;
  else if (!strcmp(word, "calls")) mask |= AMD_LBR_DIRECT_CALL | AMD_LBR_INDIRECT_CALL;
  else if (!strcmp(word, "direct-calls")) mask |= AMD_LBR_DIRECT_CALL;
  else if (!strcmp(word, "indirect-calls")) mask |= AMD_LBR_INDIRECT_CALL;
  else if (!strcmp(word, "returns")) mask |= AMD_LBR_RETURN;
  else if (!strcmp(word, "indirect-jumps")) mask |= AMD_LBR_INDIRECT_JUMP;
  else if (!strcmp(word, "direct-jumps")) mask |= AMD_LBR_DIRECT_JUMP;
  else return (0);
 }
 return (mask);
}

const char *
sample_event(const struct sample_options *o, unsigned ibs, unsigned lbr,
    char event[SAMPLE_EVENT_SIZE])
{
 const char *name, *priv, *count = "", *random = "";
 char latency[32] = "", filter[32] = "", frequency[24] = "";
 unsigned mask;
 bool op, fetch, branch;

 op = strcmp(o->backend, "ibs-op") == 0;
 fetch = strcmp(o->backend, "ibs-fetch") == 0;
 branch = strcmp(o->backend, "lbr") == 0;
 if (!op && !fetch && !branch) return ("unknown sample backend");
 if (o->count_mode && strcmp(o->count_mode, "ops") &&
     strcmp(o->count_mode, "cycles")) return ("count mode must be ops or cycles");
 if (o->randomize && strcmp(o->randomize, "on") &&
     strcmp(o->randomize, "off")) return ("randomize must be on or off");
 if (o->privilege && strcmp(o->privilege, "user") &&
     strcmp(o->privilege, "kernel") && strcmp(o->privilege, "all"))
  return ("privilege must be user, kernel or all");
 if (!op && (o->count_mode || o->load_latency || o->streaming_stores))
  return ("count mode, load latency and streaming stores require ibs-op");
 if (!fetch && (o->randomize || o->fetch_latency))
  return ("randomization and fetch latency require ibs-fetch");
 if (o->frequency > IBS_FREQUENCY_MAX) return ("frequency exceeds 100000 samples per second");
 if (o->frequency) snprintf(frequency, sizeof(frequency), ",freq=%u", o->frequency);
 if (branch && o->software_filter) return ("software filtering requires IBS");
 if (branch && o->l3_miss) return ("L3 miss filtering requires IBS");
 if (!branch && o->branches) return ("branch selection requires lbr");
 if (!branch && o->event) return ("event selection requires lbr");
 if (o->load_latency && (o->load_latency < 128 ||
     o->load_latency > 2048 || o->load_latency % 128))
  return ("load latency must be a multiple of 128 between 128 and 2048");
 if (o->fetch_latency && (o->fetch_latency < 128 ||
     o->fetch_latency > 1920 || o->fetch_latency % 128))
  return ("fetch latency must be a multiple of 128 between 128 and 1920");
 if (branch) {
  if (o->branches) {
   mask = branch_mask(o->branches);
   if (!mask) return ("invalid LBR branches: use any or a comma-separated list of conditional,calls,direct-calls,indirect-calls,returns,direct-jumps,indirect-jumps");
   snprintf(filter, sizeof(filter), ",lbr_mask=0x%x", mask);
  }
  if (o->privilege && strcmp(o->privilege, "user"))
   return ("LBR capture supports user privilege only");
  name = "k8-fr-retired-taken-branches";
  if (o->event) {
   if (!strcmp(o->event, "cycles")) name = "k8-bu-cpu-clk-unhalted";
   else if (!strcmp(o->event, "instructions")) name = "k8-fr-retired-x86-instructions";
   else if (!strcmp(o->event, "branch-misses")) name = "k8-fr-retired-taken-branches-mispredicted";
   else if (strcmp(o->event, "branches"))
    return ("LBR event must be cycles, instructions, branches or branch-misses");
  }
  if (o->period < 4096 || o->period > UINT_MAX)
   return ("LBR period must be between 4096 and 4294967295");
  if ((lbr & 7) != 7) return ("CPU lacks supported LBR v2 depth, PerfMon v2 or PMI freeze");
  snprintf(event, SAMPLE_EVENT_SIZE, "%s,usr%s%s", name, filter, frequency);
  return (NULL);
 }
 if (o->frequency && op && !(ibs & CPUID_IBSID_RDWROPCNT))
  return ("IBS Op frequency requires a readable current counter");
 if (o->period < IBS_FETCH_MIN_RATE || o->period > IBS_SAMPLE_MAX_PERIOD ||
     (o->period & 15))
  return ("IBS period must be a multiple of 16 between 65536 and 4611686018427387888");
 if (!(ibs & CPUID_IBSID_IBSFFV) || !(ibs & (op ? CPUID_IBSID_OPSAM : CPUID_IBSID_FETCHSAM)))
  return (op ? "CPU does not advertise IBS Op" : "CPU does not advertise IBS Fetch");
 if (o->l3_miss && !(ibs & CPUID_IBSID_ZEN4IBSEXTENSIONS))
  return ("CPU lacks IBS L3 miss filtering");
 if (o->load_latency && !(ibs & CPUID_IBSID_IBSLOADLATENCYFILT))
  return ("CPU lacks IBS load latency filtering");
 if (o->fetch_latency && !(ibs & CPUID_IBSID_FETCHLATFILTERING))
  return ("CPU lacks IBS fetch latency filtering");
 if (o->streaming_stores && !(ibs & CPUID_IBSID_STRMSTANDRMTSOCKET))
  return ("CPU lacks IBS streaming store filtering");
 priv = "";
 if (o->privilege && strcmp(o->privilege, "all")) {
  if (!(ibs & CPUID_IBSID_ADDRBIT63FILTERING) && !o->software_filter)
   return ("CPU lacks IBS hardware privilege filtering; use --software-filter or --privilege all");
  priv = !strcmp(o->privilege, "user") ? ",usr" : ",os";
 }
 if (op) {
  if (o->count_mode && !strcmp(o->count_mode, "ops") && !(ibs & CPUID_IBSID_OPCNT))
   return ("CPU lacks IBS operation counting; use --count-mode cycles");
  if ((ibs & CPUID_IBSID_OPCNT) && (!o->count_mode || !strcmp(o->count_mode, "ops")))
   count = ",opcount";
  if (o->load_latency) snprintf(latency, sizeof(latency), ",ldlat=%u", o->load_latency);
 } else {
  if (!o->randomize || !strcmp(o->randomize, "on")) random = ",randomize";
  if (o->fetch_latency) snprintf(latency, sizeof(latency), ",fetchlat=%u", o->fetch_latency);
 }
 snprintf(event, SAMPLE_EVENT_SIZE, "%s%s%s%s%s%s%s%s%s", o->backend,
     count, random, o->l3_miss ? ",l3miss" : "", latency,
     o->streaming_stores ? ",streamstore" : "", priv,
     o->software_filter ? ",swfilt" : "", frequency);
 return (NULL);
}

/* Parse Linux-style CPU lists into a sorted, duplicate-free selection. */
const char *
sample_cpus(const char *list, int *cpus, unsigned capacity, unsigned *count)
{
 bool selected[SAMPLE_CPU_MAX] = {false};
 unsigned first, last, value, i;
 const char *p = list;
 *count = 0;
 if (p == NULL || *p == 0) return ("empty CPU list");
 for (;;) {
  if (*p < '0' || *p > '9') return ("invalid CPU list");
  value = 0;
  do {
   value = value * 10 + (*p++ - '0');
   if (value >= SAMPLE_CPU_MAX) return ("CPU number exceeds hwpmc ID range");
  } while (*p >= '0' && *p <= '9');
  first = last = value;
  if (*p == '-') {
   p++;
   if (*p < '0' || *p > '9') return ("invalid CPU range");
   value = 0;
   do {
    value = value * 10 + (*p++ - '0');
    if (value >= SAMPLE_CPU_MAX) return ("CPU number exceeds hwpmc ID range");
   } while (*p >= '0' && *p <= '9');
   last = value;
   if (last < first) return ("descending CPU range");
  }
  for (i = first; i <= last; i++) selected[i] = true;
  if (*p == 0) break;
  if (*p++ != ',' || *p == 0) return ("invalid CPU list");
 }
 for (i = 0; i < SAMPLE_CPU_MAX; i++) {
  if (!selected[i]) continue;
  if (*count == capacity) return ("too many CPUs");
  cpus[(*count)++] = i;
 }
 return (NULL);
}
