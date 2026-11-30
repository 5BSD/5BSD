/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * The exec guard's test switch (options CAPABILITY_BROKER_TEST_PERMISSIVE,
 * capability-broker-rules.md D-EG19).
 *
 * Everything the option adds to the kernel is in this file, and this file
 * is built only with the option (sys/conf/files), so a kernel carries all
 * of it or none of it.  Without the option the guard is always enforced
 * and security.execguard.enforce does not exist, as a loader setting or
 * at run time.
 *
 * A kernel built with the option is a test kernel and must never be
 * published.  release/scripts/check-test-kernel.sh refuses any kernel or
 * module that carries the marker below or an execguard_test_ symbol name;
 * both are its row of sys/conf/test-options.  Do not rename either without
 * changing the ledger in the same change.
 */

#include "opt_execpolicy.h"

#ifndef CAPABILITY_BROKER_TEST_PERMISSIVE
#error "kern_execpolicy_test.c is built only with the option"
#endif

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/execpolicy.h>
#include <sys/kernel.h>
#include <sys/sysctl.h>

bool	execguard_test_enforced(void);

/* The publication check searches kernels for this string. */
static const char execguard_test_marker[] __used =
    "@(#)5BSD CAPABILITY_BROKER_TEST_PERMISSIVE test kernel: not for publication";

SYSCTL_DECL(_security_execguard);

/*
 * security.execguard.enforce: loader tunable, fixed for the boot.  0: no
 * exec is held for the guard and a required scope refuses nothing (rows 3
 * of capability-broker-rules.md 4.5); any other value reads back as 1.
 */
static int execguard_test_enforce = 1;
SYSCTL_INT(_security_execguard, OID_AUTO, enforce,
    CTLFLAG_RDTUN | CTLFLAG_NOFETCH, &execguard_test_enforce, 0,
    "Test kernel only: 0 runs every exec without the exec guard");

static void
execguard_test_init(void *arg __unused)
{
	int value;

	value = 1;
	TUNABLE_INT_FETCH("security.execguard.enforce", &value);
	execguard_test_enforce = value == 0 ? 0 : 1;
	if (execguard_test_enforce == 0)
		printf("execguard: TEST KERNEL: security.execguard.enforce=0; "
		    "not for publication\n");
}
SYSINIT(execguard_test, SI_SUB_TUNABLES, SI_ORDER_ANY, execguard_test_init,
    NULL);

bool
execguard_test_enforced(void)
{

	return (execguard_test_enforce != 0);
}
