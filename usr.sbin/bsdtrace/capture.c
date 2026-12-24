/* SPDX-License-Identifier: BSD-2-Clause */
/* Common process capture entry point. Explicit backend requests never fall back. */
#include <err.h>
#include <errno.h>
#include <getopt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "bsdtrace.h"
#include "sample_options.h"

static const struct option capture_options[] = {
 {"period", required_argument, NULL, 256},
 {"count-mode", required_argument, NULL, 257},
 {"randomize", required_argument, NULL, 257},
 {"l3-miss", no_argument, NULL, 257},
 {"load-latency", required_argument, NULL, 257},
 {"fetch-latency", required_argument, NULL, 257},
 {"streaming-stores", no_argument, NULL, 257},
 {"privilege", required_argument, NULL, 257},
 {"event", required_argument, NULL, 257},
 {"software-filter", no_argument, NULL, 257},
 {"branches", required_argument, NULL, 257},
 {"inherit", no_argument, NULL, 257},
 {"callchain", no_argument, NULL, 257},
 {"frequency", required_argument, NULL, 257},
 {"ibs-watchdog", required_argument, NULL, 257},
 {"cpu", required_argument, NULL, 257},
 {"dry-run", no_argument, NULL, 'n'},
 {"help", no_argument, NULL, 'h'},
 {NULL, 0, NULL, 0}
};

int
cmd_capture(int argc, char **argv, bool attach)
{
 const char *backend = NULL, *privilege = NULL, *period_text = NULL;
 char default_format[] = "text", default_output[] = "bsdtrace-samples.pmc";
 char *format = default_format, *output = default_output, *backend_arg = NULL;
 char sample_arg[] = "sample", duration_arg[] = "-d", duration[] = "30";
 char dry_arg[] = "--dry-run", period_arg[] = "-n", select_arg[] = "-b";
 char output_arg[] = "-o", pid_arg[] = "-p", separator[] = "--";
 char **args, **owned;
 size_t capacity = 16;
 int ch, index, count = 1, allocated = 0, unsupported = 0, rc, decoded;
 bool dry = false, help = false, sampling, software_filter = false, frequency = false;
 int log_fd = -1;
 unsigned allowed = SAMPLE_BACKEND_ALL;

 /* Each option consumes at least one input byte, including clustered flags. */
 for (int i = 0; i < argc; i++) capacity += strlen(argv[i]) + 1;
 args = calloc(capacity, sizeof(*args));
 owned = calloc(capacity, sizeof(*owned));
 if (args == NULL || owned == NULL) err(1, "capture arguments");
 args[0] = sample_arg;
 optind = 1; optreset = 1; opterr = 0;
 while ((ch = getopt_long(argc, argv,
     "+f:b:s:d:t:m:o:r:T:P:M:Y:F:AhnpCWK", capture_options, &index)) != -1) {
  switch (ch) {
  case 'b': backend = optarg; break;
  case 'f': format = optarg; break;
  case 'o': output = optarg; break;
  case 'd': case 't': args[count++] = duration_arg; args[count++] = optarg; break;
  case 'n': dry = true; args[count++] = dry_arg; break;
  case 'h': help = true; break;
  case 256: period_text = optarg; args[count++] = period_arg; args[count++] = optarg; break;
  case 257:
   if (!strcmp(capture_options[index].name, "privilege")) privilege = optarg;
   if (!strcmp(capture_options[index].name, "software-filter")) software_filter = true;
   if (!strcmp(capture_options[index].name, "frequency")) frequency = true;
   if (!strcmp(capture_options[index].name, "count-mode") ||
       !strcmp(capture_options[index].name, "load-latency") ||
       !strcmp(capture_options[index].name, "streaming-stores") ||
       !strcmp(capture_options[index].name, "ibs-watchdog"))
    allowed &= SAMPLE_BACKEND_OP;
   else if (!strcmp(capture_options[index].name, "randomize") ||
       !strcmp(capture_options[index].name, "fetch-latency"))
    allowed &= SAMPLE_BACKEND_FETCH;
   else if (!strcmp(capture_options[index].name, "branches") ||
       !strcmp(capture_options[index].name, "event"))
    allowed &= SAMPLE_BACKEND_LBR;
   else if (!strcmp(capture_options[index].name, "l3-miss") ||
       !strcmp(capture_options[index].name, "software-filter"))
    allowed &= SAMPLE_BACKEND_IBS;
   if (asprintf(&owned[allocated], "--%s", capture_options[index].name) < 0)
    err(1, "capture option");
   args[count++] = owned[allocated++];
   if (capture_options[index].has_arg) args[count++] = optarg;
   break;
  default: unsupported = ch; break;
  }
 }
 if (privilege != NULL && strcmp(privilege, "user") != 0)
  allowed &= SAMPLE_BACKEND_IBS;
 sampling = backend != NULL ? (!strcmp(backend, "ibs-op") ||
     !strcmp(backend, "ibs-fetch") || !strcmp(backend, "lbr")) : sample_is_amd();
 if (!sampling) {
  /* Leave the original Intel/HWT parser and its option semantics intact. */
  optind = 1; optreset = 1; opterr = 1;
  rc = attach ? cmd_trace(argc, argv) : cmd_exec(argc, argv);
  goto out;
 }
 rc = 1;
 if (help) {
  fprintf(stderr, "usage: bsdtrace %s [-b ibs-op|ibs-fetch|lbr] "
      "[-d seconds] [-o file.pmc] [-f text|json] [--period events] "
      "[-n] [sampling options] %s\n"
      "AMD capture selects a CPU- and driver-supported backend compatible with the requested options.\n"
      "It collects samples with gaps, then decodes them; it is not a continuous trace.\n"
      "Use bsdtrace sample -h for sampling controls. Use --cpu for a CPU filter.\n"
      "All target threads are sampled. --inherit also follows descendants.\n"
      "-n validates options without capture. Default duration: 30 seconds.\n",
      attach ? "trace" : "exec", attach ? "pid" : "-- command [args...]");
  rc = 0; goto out;
 }
 if (unsupported) {
  warnx("option is unsupported for AMD sampling; use bsdtrace %s -h for supported controls",
      attach ? "trace" : "exec");
  goto out;
 }
 if (strcmp(format, "text") && strcmp(format, "json")) {
  warnx("AMD sampling output format must be text or json"); goto out;
 }
 if (optind == argc || (attach && optind + 1 != argc)) {
  warnx(attach ? "trace requires one pid" : "exec requires a command"); goto out;
 }
 if (backend == NULL && allowed == 0) {
  warnx("sampling options require incompatible AMD backends"); goto out;
 }
 if (backend == NULL && period_text != NULL &&
     *period_text >= '0' && *period_text <= '9') {
  char *end;
  unsigned long long value;
  unsigned period_allowed;

  errno = 0;
  value = strtoull(period_text, &end, 10);
  if (errno == 0 && *end == '\0' && value != 0) {
   period_allowed = sample_period_backends(value);
   /* Preserve a backend-specific error when no requested mode can use it. */
   if ((period_allowed & allowed) != 0)
    allowed &= period_allowed;
  }
 }
 if (backend == NULL) backend = sample_default_backend(allowed, privilege, software_filter, dry, frequency);
 if (backend == NULL) {
  warnx(dry ? "CPU does not advertise a compatible AMD backend" :
      "no compatible AMD backend is available from the CPU and running driver; check bsdtrace list");
  goto out;
 }
 /* Put the default before explicit durations, so the user's last value wins. */
 memmove(args + 3, args + 1, (count - 1) * sizeof(*args));
 args[1] = duration_arg; args[2] = duration; count += 2;
 backend_arg = strdup(backend);
 if (backend_arg == NULL) err(1, "capture backend");
 args[count++] = select_arg; args[count++] = backend_arg;
 args[count++] = output_arg; args[count++] = output;
 args[count++] = attach ? pid_arg : separator;
 while (optind < argc) args[count++] = argv[optind++];
 args[count] = NULL;
 fprintf(stderr, "bsdtrace: backend=%s%s; sampled capture with gaps (not continuous tracing)\n",
     backend, strcmp(backend, "lbr") == 0 ? " (user branches only)" : "");
 optind = 1; optreset = 1; opterr = 1;
 rc = cmd_sample_capture(count, args, dry ? NULL : &log_fd);
 if (log_fd >= 0) {
  decoded = sample_decode_fd(log_fd, false, strcmp(format, "json") == 0);
  if (rc == 0) rc = decoded;
 }
out:
 for (int i = 0; i < allocated; i++) free(owned[i]);
 free(backend_arg); free(owned); free(args);
 optind = 1; optreset = 1; opterr = 1;
 return (rc);
}
