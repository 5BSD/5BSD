/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * Access to the queue device for the DescriptorQueue tests: the plane and
 * test-kernel checks, and the open that fails rather than skips.
 * lib/libdq/tests compiles this file too (see its Makefile).
 */

#include <sys/param.h>
#include <sys/sysctl.h>
#include <sys/user.h>

#include <atf-c.h>
#include <errno.h>
#include <kenv.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>

#include "capsule_plane.h"
#include "dqt.h"

/*
 * The case needs Capsule as PID 1.  A boot that turned the plane off
 * (capability_plane="NO", the plane-off and stack tiers) cannot run it: it
 * skips with DEFERRED_PLANEON_TIER, which vm-provider.sh counts as a case
 * owed by a plane-on run, not a pass.  On any other boot the plane should
 * be on, and PID 1 not being Capsule is a failure.
 */
void
dqt_require_plane(void)
{
	char plane[KENV_MVALLEN + 1];
	struct kinfo_proc kp;
	size_t len;
	int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_PID, 1 };

	len = sizeof(kp);
	if (sysctl(mib, nitems(mib), &kp, &len, NULL, 0) != 0)
		atf_tc_fail("kern.proc.pid.1: %s", strerror(errno));
	if (strcmp(kp.ki_comm, "capsule") != 0) {
		if (kenv(KENV_GET, "capability_plane", plane,
		    sizeof(plane)) > 0 && capsule_plane_disabled(plane))
			atf_tc_skip("DEFERRED_PLANEON_TIER: needs Capsule as "
			    "PID 1; this boot has capability_plane=%s (PID 1 "
			    "is %s)", plane, kp.ki_comm);
		atf_tc_fail("the capability plane is off: PID 1 is %s, not "
		    "capsule", kp.ki_comm);
	}
	if (access(DQ_DEVICE, F_OK) != 0)
		atf_tc_fail("%s: %s", DQ_DEVICE, strerror(errno));
}

/*
 * A kernel built with options DQ_TEST_OPEN, and only such a kernel, has the
 * debug.dq.unverified_open sysctl.  On it the tests must have been given
 * test access by the loader (debug.dq.unverified_open="1"): a test kernel
 * booted without the setting is a rig that was not set up, and fails here
 * by name instead of in whatever the first refused open breaks.  A kernel
 * without the sysctl is not a test kernel and is opened as before.
 */
void
dqt_require_test_access(void)
{
	size_t len;
	int v;

	len = sizeof(v);
	if (sysctlbyname("debug.dq.unverified_open", &v, &len, NULL, 0) != 0) {
		if (errno == ENOENT)
			return;
		atf_tc_fail("debug.dq.unverified_open: %s", strerror(errno));
	}
	if (len != sizeof(v) || v != 1)
		atf_tc_fail("test kernel without test access: set "
		    "debug.dq.unverified_open=\"1\" in loader.conf "
		    "(it reads %d)", v);
}

/*
 * A fault knob of options DQ_FAULT_INJECTION (dq_faultinj.c).  A kernel
 * without the option is the main tier, where such a case cannot run: it
 * skips with DEFERRED_KNOB_TIER, which vm-provider.sh counts as a case
 * owed by the knob tier (KERNEL_TIER=test, GENERIC-TEST), not a pass.  On
 * a test kernel the knob must be there.  The option's first knob,
 * debug.dq.delay_swap_take, came with the option itself, so a test kernel
 * that has it and lacks the knob asked for has the option and was built
 * before that knob was added.
 */
void
dqt_require_fault_knob(const char *name)
{
	size_t len;
	u_int v;

	/* Its size only: a knob or a 64-bit counter or gauge. */
	len = 0;
	if (sysctlbyname(name, NULL, &len, NULL, 0) == 0)
		return;
	if (errno != ENOENT)
		atf_tc_fail("%s: %s", name, strerror(errno));
	len = sizeof(v);
	if (sysctlbyname("debug.dq.unverified_open", &v, &len, NULL, 0) == 0) {
		len = sizeof(v);
		if (sysctlbyname("debug.dq.delay_swap_take", &v, &len, NULL,
		    0) == 0)
			atf_tc_fail("the test kernel has options "
			    "DQ_FAULT_INJECTION but not its knob %s: the "
			    "kernel predates %s (rebuild GENERIC-TEST from "
			    "this tree)", name, name);
		atf_tc_fail("the test kernel lacks %s: options "
		    "DQ_FAULT_INJECTION is missing from GENERIC-TEST", name);
	}
	atf_tc_skip("DEFERRED_KNOB_TIER: %s needs options "
	    "DQ_FAULT_INJECTION (GENERIC-TEST, KERNEL_TIER=test)", name);
}

/* Never skips: a queue device that is absent or refuses is a failure. */
int
dqt_open_queue(void)
{
	int q;

	dqt_require_test_access();
	q = dq_open();
	if (q == -1)
		atf_tc_fail("%s: %s", DQ_DEVICE, strerror(errno));
	return (q);
}

/* DQ_WAKE_NSITES and struct dq_faultinj_* of sys/dev/dq (test kernel). */
#define	DQT_WAKE_NSITES	13

uint64_t
dqt_drop_count(u_int site)
{
	uint64_t counts[DQT_WAKE_NSITES];
	size_t len;
	int idx;

	idx = ffs((int)site) - 1;
	ATF_REQUIRE(site != 0 && powerof2(site) && idx < DQT_WAKE_NSITES);
	len = sizeof(counts);
	ATF_REQUIRE_MSG(sysctlbyname("debug.dq.wakeups_dropped", counts, &len,
	    NULL, 0) == 0 && len == sizeof(counts),
	    "debug.dq.wakeups_dropped: %s", strerror(errno));
	return (counts[idx]);
}

void
dqt_drop_wait(u_int site, uint64_t count)
{
	struct {
		uint32_t	site;
		uint32_t	pad;
		uint64_t	count;
	} dw;

	dw.site = site;
	dw.pad = 0;
	dw.count = count;
	ATF_REQUIRE_MSG(sysctlbyname("debug.dq.wakeup_drop_wait", NULL, NULL,
	    &dw, sizeof(dw)) == 0, "debug.dq.wakeup_drop_wait: %s",
	    strerror(errno));
}

/* DQ_QUOTA_* of sys/dev/dq/dq_var.h: index quota - 1 (test kernel). */
#define	DQT_NQUOTAS	2

uint64_t
dqt_quota_sleeps(u_int quota)
{
	uint64_t counts[DQT_NQUOTAS];
	size_t len;

	ATF_REQUIRE(quota == DQT_QUOTA_OBJECT || quota == DQT_QUOTA_REQUESTER);
	len = sizeof(counts);
	ATF_REQUIRE_MSG(sysctlbyname("debug.dq.quota_sleeps", counts, &len,
	    NULL, 0) == 0 && len == sizeof(counts),
	    "debug.dq.quota_sleeps: %s", strerror(errno));
	return (counts[quota - 1]);
}

void
dqt_quota_sleep_wait(u_int quota, uint64_t count)
{
	struct {
		uint32_t	quota;
		uint32_t	pad;
		uint64_t	count;
	} qw;

	qw.quota = quota;
	qw.pad = 0;
	qw.count = count;
	ATF_REQUIRE_MSG(sysctlbyname("debug.dq.quota_sleep_wait", NULL, NULL,
	    &qw, sizeof(qw)) == 0, "debug.dq.quota_sleep_wait: %s",
	    strerror(errno));
}

bool
dqt_sleep_left(pid_t pid, const char *wmesg, uint64_t *left_ms)
{
	struct {
		int32_t		tid;
		uint32_t	pad;
		uint64_t	left_ms;
		char		wmesg[WMESGLEN + 1];
	} *ds;
	int mib[CTL_MAXNAME];
	size_t len, miblen;
	size_t i, n;
	bool found;

	miblen = nitems(mib) - 1;
	ATF_REQUIRE_MSG(sysctlnametomib("debug.dq.thread_sleeps", mib,
	    &miblen) == 0, "debug.dq.thread_sleeps: %s", strerror(errno));
	mib[miblen++] = (int)pid;
	len = 0;
	ATF_REQUIRE_MSG(sysctl(mib, (u_int)miblen, NULL, &len, NULL, 0) == 0,
	    "debug.dq.thread_sleeps.%d: %s", (int)pid, strerror(errno));
	len += 4 * sizeof(*ds);		/* threads that fall asleep meanwhile */
	ds = malloc(len);
	ATF_REQUIRE(ds != NULL);
	ATF_REQUIRE_MSG(sysctl(mib, (u_int)miblen, ds, &len, NULL, 0) == 0,
	    "debug.dq.thread_sleeps.%d: %s", (int)pid, strerror(errno));
	n = len / sizeof(*ds);
	found = false;
	for (i = 0; i < n && !found; i++) {
		if (strcmp(ds[i].wmesg, wmesg) == 0) {
			found = true;
			*left_ms = ds[i].left_ms;
		}
	}
	free(ds);
	return (found);
}

/*
 * The pause hooks and counters of the deferred close (C9; dq_faultinj.c,
 * struct dq_faultinj_hookwait).  See dqt.h.
 */
struct dqt_hookwait {
	uint64_t	count;
	uint32_t	ms;
	uint32_t	pad;
};

static const char *const dqt_hook_knobs[] = {
	DQT_HOOK_VM_HOLD,
	DQT_HOOK_DESTROY_PASS,
	DQT_HOOK_DESTROY_ENDING,
	DQT_HOOK_ASYNC_POST_COPY,
	DQT_HOOK_SETATTR_APPLY,
	DQT_HOOK_GETATTR_APPLY,
	DQT_HOOK_SETIDENT_APPLY,
	DQT_HOOK_WRITE_APPLY,
	DQT_HOOK_EXECDECIDE_SET,
	DQT_HOOK_OWNER_PWD,
	DQT_HOOK_EXEC_HOLD,
	DQT_HOOK_FOLLOW,
	DQT_HOOK_DEST,
	DQT_HOOK_JAIL_SOCKET,
	DQT_HOOK_USABLE,
	DQT_HOOK_OBSERVER_COPY,
	DQT_HOOK_READ_COPY,
	DQT_HOOK_WAIT_ENTER,
};

void
dqt_hook_arm(const char *knob, u_int point)
{

	dqt_require_fault_knob(knob);
	ATF_REQUIRE_MSG(sysctlbyname(knob, NULL, NULL, &point,
	    sizeof(point)) == 0, "%s: %s", knob, strerror(errno));
}

static bool
dqt_hookwait(const char *name, uint64_t count, int ms)
{
	struct dqt_hookwait wa;

	ATF_REQUIRE(ms > 0);
	wa.count = count;
	wa.ms = (uint32_t)ms;
	wa.pad = 0;
	if (sysctlbyname(name, NULL, NULL, &wa, sizeof(wa)) == 0)
		return (true);
	ATF_REQUIRE_MSG(errno == ETIMEDOUT, "%s: %s", name, strerror(errno));
	return (false);
}

bool
dqt_hook_wait(const char *knob, uint64_t parked, int ms)
{
	char name[128];

	(void)snprintf(name, sizeof(name), "%s_wait", knob);
	return (dqt_hookwait(name, parked, ms));
}

void
dqt_hook_release(const char *knob)
{
	char name[128];
	u_int one;

	one = 1;
	(void)snprintf(name, sizeof(name), "%s_release", knob);
	ATF_REQUIRE_MSG(sysctlbyname(name, NULL, NULL, &one, sizeof(one)) == 0,
	    "%s: %s", name, strerror(errno));
}

void
dqt_hooks_cleanup(void)
{
	char name[128];
	u_int v;
	size_t i;

	for (i = 0; i < nitems(dqt_hook_knobs); i++) {
		v = 0;
		(void)sysctlbyname(dqt_hook_knobs[i], NULL, NULL, &v,
		    sizeof(v));
		(void)snprintf(name, sizeof(name), "%s_release",
		    dqt_hook_knobs[i]);
		v = 1;
		(void)sysctlbyname(name, NULL, NULL, &v, sizeof(v));
	}
}

uint64_t
dqt_counter(const char *name)
{
	uint64_t v;
	size_t len;

	len = sizeof(v);
	ATF_REQUIRE_MSG(sysctlbyname(name, &v, &len, NULL, 0) == 0 &&
	    len == sizeof(v), "%s: %s", name, strerror(errno));
	return (v);
}

bool
dqt_park_wait(uint64_t parks, int ms)
{

	return (dqt_hookwait("debug.dq.destroy_park_wait", parks, ms));
}

bool
dqt_woken_wait(uint64_t count, int ms)
{

	return (dqt_hookwait("debug.dq.waits_woken_wait", count, ms));
}
