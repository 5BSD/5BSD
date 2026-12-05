/* SPDX-License-Identifier: BSD-2-Clause */
/* Compare Linux getrlimit and prlimit64 for a native infinite core limit. */
#include "linux_test.h"
#define RLIMIT_CORE 4
static int
test(int argc, char **argv, char **envp)
{
 struct rlimit a, b;
 (void)argc; (void)argv; (void)envp;
 /* The wrapper explicitly requires an inherited unlimited core hard limit. */
 if (sys4(SYS_prlimit64, 0, RLIMIT_CORE, 0, &a) != 0) return 1;
 if (a.rlim_max != RLIM_INFINITY) return 2;
 a.rlim_cur=RLIM_INFINITY;
 if (sys4(SYS_prlimit64, 0, RLIMIT_CORE, &a, 0) != 0) return 3;
 if (sys2(SYS_getrlimit, RLIMIT_CORE, &a) != 0) return 4;
 if (sys4(SYS_prlimit64, 0, RLIMIT_CORE, 0, &b) != 0) return 5;
 if (a.rlim_cur != RLIM_INFINITY || a.rlim_max != RLIM_INFINITY ||
     a.rlim_cur != b.rlim_cur || a.rlim_max != b.rlim_max) return 6;
 a.rlim_cur=12345; a.rlim_max=RLIM_INFINITY;
 if (sys4(SYS_prlimit64, 0, RLIMIT_CORE, &a, 0) != 0) return 7;
 if (sys2(SYS_getrlimit, RLIMIT_CORE, &a) != 0) return 8;
 if (sys4(SYS_prlimit64, 0, RLIMIT_CORE, 0, &b) != 0) return 9;
 if (a.rlim_cur != 12345 || a.rlim_max != RLIM_INFINITY ||
     a.rlim_cur != b.rlim_cur || a.rlim_max != b.rlim_max) return 10;
 if (sys2(SYS_getrlimit, RLIMIT_CORE, 0) != -EFAULT) return 11;
 return 0;
}
