/* SPDX-License-Identifier: BSD-2-Clause */
#ifdef NDEBUG
#undef NDEBUG
#endif
#include <assert.h>
#include "../capture.c"
#include "sample_options.h"
#include <dev/hwpmc/hwpmc_ibs.h>
static bool amd, ready = true, last_selection_dry, expected_callchain, expected_frequency, expected_watchdog;
static const char *selected = "ibs-op", *expected_backend, *expected_format;
static unsigned mock_ibs = CPUID_IBSID_IBSFFV | CPUID_IBSID_OPSAM |
    CPUID_IBSID_FETCHSAM | CPUID_IBSID_ADDRBIT63FILTERING;
static int captures, decodes, hwt_execs, hwt_traces, capture_rc, decode_rc;
static char **expected_tail;
static int expected_tail_count;
bool sample_is_amd(void) { return amd; }
const char *sample_default_backend(unsigned allowed, const char *privilege, bool software_filter, bool dry_run, bool frequency)
{
 last_selection_dry = dry_run;
 if (frequency && !(mock_ibs & CPUID_IBSID_RDWROPCNT)) allowed &= ~SAMPLE_BACKEND_OP;
 if (selected == NULL) return NULL;
 return sample_choose_backend_privilege(mock_ibs, 7, allowed, privilege, software_filter);
}
int cmd_exec(int argc, char **argv)
{ assert(argc > 0 && !strcmp(argv[0], "exec")); hwt_execs++; return 23; }
int cmd_trace(int argc, char **argv)
{ assert(argc > 0 && !strcmp(argv[0], "trace")); hwt_traces++; return 24; }
int cmd_sample_capture(int argc, char **argv, int *log_fd)
{
 bool backend = false, duration = false, callchain = false, frequency = false, watchdog = false;
 assert(optind == 1 && optreset == 1 && argv[argc] == NULL);
 if (log_fd != NULL) *log_fd = ready ? 42 : -1;
 captures++;
 for (int i = 1; i < argc; i++) {
  if (!strcmp(argv[i], "-b")) { assert(!strcmp(argv[++i], expected_backend)); backend = true; }
  else if (!strcmp(argv[i], "-d")) { assert(!strcmp(argv[++i], "30")); duration = true; }
  else if (!strcmp(argv[i], "--callchain")) callchain = true;
  else if (!strcmp(argv[i], "--frequency")) { assert(!strcmp(argv[++i], "1000")); frequency = true; }
  else if (!strcmp(argv[i], "--ibs-watchdog")) { assert(!strcmp(argv[++i], "1000000")); watchdog = true; }
  else if (!strcmp(argv[i], "--") || !strcmp(argv[i], "-p")) {
   assert(argc - i - 1 == expected_tail_count);
   for (int j = 0; j < expected_tail_count; j++) assert(!strcmp(argv[i + j + 1], expected_tail[j]));
   break;
  }
 }
 assert(backend && duration && callchain == expected_callchain && frequency == expected_frequency && watchdog == expected_watchdog);
 return capture_rc;
}
int sample_decode_fd(int fd, bool metadata, bool json)
{
 assert(fd == 42 && !metadata && json == !strcmp(expected_format, "json"));
 decodes++; return decode_rc;
}
int main(void)
{
 char *exec[] = {(char[]){"exec"}, (char[]){"--"}, (char[]){"target"}, (char[]){"-b"}, (char[]){"pt"}, NULL};
 char *trace[] = {(char[]){"trace"}, (char[]){"123"}, NULL};
 char *explicit_pt[] = {(char[]){"exec"}, (char[]){"-bpt"}, (char[]){"--"}, (char[]){"target"}, NULL};
 char *explicit_amd[] = {(char[]){"exec"}, (char[]){"-blbr"}, (char[]){"-fjson"}, (char[]){"--"}, (char[]){"target"}, (char[]){"-b"}, (char[]){"pt"}, NULL};
 char *dry[] = {(char[]){"exec"}, (char[]){"-n"}, (char[]){"--period"}, (char[]){"65536"}, (char[]){"--inherit"}, (char[]){"--"}, (char[]){"target"}, (char[]){"-b"}, (char[]){"pt"}, NULL};
 char *bad[] = {(char[]){"exec"}, (char[]){"-C"}, (char[]){"--"}, (char[]){"target"}, NULL};
 char *missing[] = {(char[]){"trace"}, NULL};
 char *extra[] = {(char[]){"trace"}, (char[]){"123"}, (char[]){"456"}, NULL};
 char *format[] = {(char[]){"exec"}, (char[]){"-fprofile"}, (char[]){"--"}, (char[]){"target"}, NULL};
 expected_tail = exec + 2; expected_tail_count = 3;
 expected_backend = "ibs-op"; expected_format = "text";
 assert(cmd_capture(5, exec, false) == 23 && hwt_execs == 1 && captures == 0);
 assert(cmd_capture(2, trace, true) == 24 && hwt_traces == 1);
 amd = true;
 assert(cmd_capture(4, explicit_pt, false) == 23 && captures == 0);
 assert(cmd_capture(5, exec, false) == 0 && captures == 1 && decodes == 1);
 capture_rc = 7;
 assert(cmd_capture(5, exec, false) == 7 && captures == 2 && decodes == 2);
 capture_rc = 0; decode_rc = 1;
 assert(cmd_capture(5, exec, false) == 1); decode_rc = 0;
 assert(cmd_capture(9, dry, false) == 0 && captures == 4 && decodes == 3);
 assert(last_selection_dry);
 expected_tail = trace + 1; expected_tail_count = 1;
 assert(cmd_capture(2, trace, true) == 0 && captures == 5);
 assert(!last_selection_dry);
 expected_tail = exec + 2; expected_tail_count = 3;
 amd = false; expected_backend = "lbr"; expected_format = "json";
 assert(cmd_capture(7, explicit_amd, false) == 0 && captures == 6);
 amd = true;
 assert(cmd_capture(4, bad, false) == 1 && captures == 6);
 assert(cmd_capture(1, missing, true) == 1 && captures == 6);
 assert(cmd_capture(3, extra, true) == 1 && captures == 6);
 assert(cmd_capture(4, format, false) == 1 && captures == 6);
 selected = NULL;
 assert(cmd_capture(5, exec, false) == 1 && captures == 6);
 selected = "ibs-op";
 char *branch[] = {(char[]){"exec"}, (char[]){"--branches"}, (char[]){"returns"},
     (char[]){"--"}, (char[]){"target"}, NULL};
 char *fetch[] = {(char[]){"exec"}, (char[]){"--fetch-latency"}, (char[]){"128"},
     (char[]){"--"}, (char[]){"target"}, NULL};
 char *conflict[] = {(char[]){"exec"}, (char[]){"--branches"}, (char[]){"returns"},
     (char[]){"--load-latency"}, (char[]){"128"}, (char[]){"--"}, (char[]){"target"}, NULL};
 expected_tail = branch + 4; expected_tail_count = 1;
 expected_backend = "lbr"; expected_format = "text";
 assert(cmd_capture(5, branch, false) == 0 && captures == 7);
 expected_tail = fetch + 4; expected_backend = "ibs-fetch";
 assert(cmd_capture(5, fetch, false) == 0 && captures == 8);
 assert(cmd_capture(7, conflict, false) == 1 && captures == 8);
 char *user[] = {(char[]){"exec"}, (char[]){"--privilege"}, (char[]){"user"},
     (char[]){"--"}, (char[]){"target"}, NULL};
 char *user_sw[] = {(char[]){"exec"}, (char[]){"--privilege"}, (char[]){"user"},
     (char[]){"--software-filter"}, (char[]){"--"}, (char[]){"target"}, NULL};
 mock_ibs &= ~CPUID_IBSID_ADDRBIT63FILTERING;
 expected_tail = user + 4; expected_backend = "lbr";
 assert(cmd_capture(5, user, false) == 0 && captures == 9);
 expected_tail = user_sw + 5; expected_backend = "ibs-op";
 assert(cmd_capture(6, user_sw, false) == 0 && captures == 10);
 char *user_last[] = {(char[]){"exec"}, (char[]){"--privilege"}, (char[]){"kernel"},
     (char[]){"--privilege"}, (char[]){"user"}, (char[]){"--"}, (char[]){"target"}, NULL};
 expected_tail = user_last + 6; expected_backend = "lbr";
 assert(cmd_capture(7, user_last, false) == 0 && captures == 11);
 char *small_period[] = {(char[]){"exec"}, (char[]){"--period"}, (char[]){"4096"},
     (char[]){"--"}, (char[]){"target"}, NULL};
 char *last_period[] = {(char[]){"exec"}, (char[]){"--period"}, (char[]){"4096"},
     (char[]){"--period"}, (char[]){"65536"}, (char[]){"--"}, (char[]){"target"}, NULL};
 char *explicit_period[] = {(char[]){"exec"}, (char[]){"-bibs-op"},
     (char[]){"--period"}, (char[]){"4096"}, (char[]){"--"}, (char[]){"target"}, NULL};
 mock_ibs |= CPUID_IBSID_ADDRBIT63FILTERING;
 expected_tail = small_period + 4; expected_backend = "lbr";
 assert(cmd_capture(5, small_period, false) == 0 && captures == 12);
 expected_tail = last_period + 6; expected_backend = "ibs-op";
 assert(cmd_capture(7, last_period, false) == 0 && captures == 13);
 expected_tail = explicit_period + 5; expected_backend = "ibs-op";
 assert(cmd_capture(6, explicit_period, false) == 0 && captures == 14);
 assert(sample_period_backends(4095) == 0);
 assert(sample_period_backends(4096) == SAMPLE_BACKEND_LBR);
 assert(sample_period_backends(65536) == SAMPLE_BACKEND_ALL);
 assert(sample_period_backends(65537) == SAMPLE_BACKEND_LBR);
 assert(sample_period_backends((uint64_t)UINT32_MAX + 1) == SAMPLE_BACKEND_IBS);
 assert(sample_period_backends(UINT64_MAX) == 0);
 expected_tail = user + 4; expected_backend = "ibs-op";
 assert(cmd_capture(5, user, false) == 0 && captures == 15);
 expected_tail = exec + 2; expected_tail_count = 3;
 assert(sample_choose_backend(0, 0) == NULL);
 assert(sample_choose_backend(CPUID_IBSID_OPSAM, 0) == NULL);
 assert(!strcmp(sample_choose_backend(CPUID_IBSID_IBSFFV | CPUID_IBSID_OPSAM | CPUID_IBSID_FETCHSAM, 7), "ibs-op"));
 assert(!strcmp(sample_choose_backend(CPUID_IBSID_IBSFFV | CPUID_IBSID_FETCHSAM, 7), "ibs-fetch"));
 assert(!strcmp(sample_choose_backend(0, 7), "lbr"));
 for (unsigned i = 0; i < 7; i++) assert(sample_choose_backend(0, i) == NULL);
 assert(!strcmp(sample_choose_backend_for(CPUID_IBSID_IBSFFV | CPUID_IBSID_OPSAM |
     CPUID_IBSID_FETCHSAM, 7, SAMPLE_BACKEND_FETCH), "ibs-fetch"));
 assert(!strcmp(sample_choose_backend_for(CPUID_IBSID_IBSFFV | CPUID_IBSID_OPSAM,
     7, SAMPLE_BACKEND_LBR), "lbr"));
 assert(sample_choose_backend_for(CPUID_IBSID_IBSFFV | CPUID_IBSID_OPSAM,
     0, SAMPLE_BACKEND_FETCH) == NULL);
 assert(sample_choose_backend_for(CPUID_IBSID_IBSFFV | CPUID_IBSID_OPSAM,
     7, 0) == NULL);
 assert(sample_choose_backend_privilege(0, 7, SAMPLE_BACKEND_ALL, "kernel", false) == NULL);
 assert(sample_choose_backend_privilege(0, 7, SAMPLE_BACKEND_ALL, "all", false) == NULL);
 assert(!strcmp(sample_choose_backend_privilege(0, 7, SAMPLE_BACKEND_ALL, "user", false), "lbr"));
 /* Without LBR, keep IBS so its validator can explain the missing filter. */
 assert(!strcmp(sample_choose_backend_privilege(CPUID_IBSID_IBSFFV |
     CPUID_IBSID_OPSAM, 0, SAMPLE_BACKEND_ALL, "user", false), "ibs-op"));
 char *unaligned[] = {(char[]){"exec"}, (char[]){"--period"}, (char[]){"65537"},
     (char[]){"--"}, (char[]){"target"}, NULL};
 char *long_period[] = {(char[]){"exec"}, (char[]){"--period"}, (char[]){"4294967296"},
     (char[]){"--"}, (char[]){"target"}, NULL};
 expected_tail = unaligned + 4; expected_tail_count = 1; expected_backend = "lbr";
 assert(cmd_capture(5, unaligned, false) == 0);
 expected_tail = long_period + 4; expected_backend = "ibs-op";
 assert(cmd_capture(5, long_period, false) == 0);
 expected_tail = exec + 2; expected_tail_count = 3;
 selected = "ibs-op"; expected_backend = selected; expected_format = "text";
 char *stack[] = {(char[]){"exec"}, (char[]){"--callchain"},
     (char[]){"--"}, (char[]){"target"}, NULL};
 expected_tail = stack + 3; expected_tail_count = 1; expected_callchain = true;
 assert(cmd_capture(4, stack, false) == 0);
 mock_ibs = 0; expected_backend = "lbr";
 assert(cmd_capture(4, stack, false) == 0);
 mock_ibs = CPUID_IBSID_IBSFFV | CPUID_IBSID_OPSAM |
     CPUID_IBSID_FETCHSAM | CPUID_IBSID_ADDRBIT63FILTERING;
 expected_backend = "ibs-op";
 expected_callchain = false;
 char *freq[] = {(char[]){"exec"}, (char[]){"--frequency"}, (char[]){"1000"},
     (char[]){"--"}, (char[]){"target"}, NULL};
 /* With no readable Op counter the common entry chooses IBS Fetch. */
 mock_ibs &= ~CPUID_IBSID_RDWROPCNT;
 expected_backend = "ibs-fetch"; expected_tail = freq + 4; expected_tail_count = 1;
 expected_frequency = true; assert(cmd_capture(5, freq, false) == 0);
 /* A machine without IBS can use LBR for the same adaptive request. */
 mock_ibs = 0; expected_backend = "lbr";
 assert(cmd_capture(5, freq, false) == 0);
 mock_ibs = CPUID_IBSID_IBSFFV | CPUID_IBSID_OPSAM |
     CPUID_IBSID_FETCHSAM | CPUID_IBSID_ADDRBIT63FILTERING;
 expected_frequency = false; expected_backend = "ibs-op";
 char *watchdog[] = {(char[]){"exec"}, (char[]){"--ibs-watchdog"}, (char[]){"1000000"},
     (char[]){"--"}, (char[]){"target"}, NULL};
 expected_watchdog = true; expected_tail = watchdog + 4; expected_tail_count = 1;
 assert(cmd_capture(5, watchdog, false) == 0);
 mock_ibs = CPUID_IBSID_IBSFFV | CPUID_IBSID_FETCHSAM;
 assert(cmd_capture(5, watchdog, false) == 1);
 mock_ibs = CPUID_IBSID_IBSFFV | CPUID_IBSID_OPSAM |
     CPUID_IBSID_FETCHSAM | CPUID_IBSID_ADDRBIT63FILTERING;
 expected_watchdog = false;
 expected_tail = exec + 2; expected_tail_count = 3;
 ready = false; capture_rc = 1;
 int old_decodes = decodes;
 assert(cmd_capture(5, exec, false) == 1 && decodes == old_decodes);
 puts("Capture dispatch checks passed");
 return 0;
}
