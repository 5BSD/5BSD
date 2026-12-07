/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Linux setrlimit with ~0UL (Linux RLIM_INFINITY) reads back as infinite
 * through getrlimit and prlimit64, on resources that have no dummy-limit path.
 * Exit status 77 means a prerequisite is missing (a finite hard limit
 * cannot be raised by an unprivileged process); the wrapper turns it into a
 * skip.
 */
#include "linux_test.h"
#define RLIMIT_CPU 0
#define RLIMIT_FSIZE 1
static int
check(int res, int base)
{
 struct rlimit a, b;
 if (sys4(SYS_prlimit64, 0, res, 0, &a) != 0) return base + 1;
 if (a.rlim_max != RLIM_INFINITY) return 77;
 a.rlim_cur = a.rlim_max = RLIM_INFINITY;
 if (sys2(SYS_setrlimit, res, &a) != 0) return base + 2;
 if (sys2(SYS_getrlimit, res, &a) != 0) return base + 3;
 if (sys4(SYS_prlimit64, 0, res, 0, &b) != 0) return base + 4;
 if (a.rlim_cur != RLIM_INFINITY || a.rlim_max != RLIM_INFINITY ||
     a.rlim_cur != b.rlim_cur || a.rlim_max != b.rlim_max) return base + 5;
 a.rlim_cur = 4096; a.rlim_max = RLIM_INFINITY;
 if (sys2(SYS_setrlimit, res, &a) != 0) return base + 6;
 if (sys2(SYS_getrlimit, res, &a) != 0) return base + 7;
 if (a.rlim_cur != 4096 || a.rlim_max != RLIM_INFINITY) return base + 8;
 return 0;
}
static int
test(int argc, char **argv, char **envp)
{
 int rc;
 (void)argc; (void)argv; (void)envp;
 if ((rc = check(RLIMIT_CPU, 10)) != 0) return rc;
 return check(RLIMIT_FSIZE, 20);
}
