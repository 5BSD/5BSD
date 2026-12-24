/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

/*
 * hwpmc and AMD PerfMonV2 inside a bhyve guest (issue
 * 2026-12-24-hwpmc-amd-perfmon-v2-gp-under-bhyve.md).
 *
 * bhyve virtualizes no performance counters and does not emulate the
 * PerfMonV2 global-control MSRs.  When its CPUID passed host leaf
 * 0x80000022 through, a guest's hwpmc saw PerfMonV2, wrote
 * AMD_PMC_GLOBAL_CTL in amd_pcpu_init() and took a general protection
 * fault at boot with hwpmc preloaded.
 *
 *   bhyve_perfmon_v2_declined   the guest's hwpmc does not use the
 *                               PerfMonV2 path (FreeBSD 0efaebd5ab8):
 *                               kern.hwpmc.amd_perfmon_v2 is 0
 *
 * It runs only in an AMD bhyve guest.  It tests the guest kernel, whose red
 * form does not get this far (the guest panics at boot when hwpmc is
 * preloaded).  The host side, the vmm's CPUID leaf 0x80000022 (FreeBSD
 * 8fb539b081d), is pinned by vmm_run_live_test:amd_perfmon_leaf_hidden: a
 * guest reading the leaf would test the host kernel, not the stage.
 *
 * The GLOBAL_CTL probe of 0efaebd5ab8 cannot be pinned under bhyve, which
 * hides PerfCtrExtCore, so the PerfMonV2 path is declined before the probe;
 * the probe is the backstop for a hypervisor that advertises it.
 */

#include <sys/param.h>
#include <sys/sysctl.h>

#include <machine/cpufunc.h>

#include <atf-c.h>
#include <errno.h>
#include <string.h>

/* Skip unless this is an AMD CPU in a bhyve guest. */
static void
require_amd_bhyve(void)
{
	char guest[32];
	u_int regs[4];
	size_t len;

	len = sizeof(guest);
	if (sysctlbyname("kern.vm_guest", guest, &len, NULL, 0) != 0)
		atf_tc_fail("kern.vm_guest: %s", strerror(errno));
	if (strcmp(guest, "bhyve") != 0)
		atf_tc_skip("not a bhyve guest (kern.vm_guest %s)", guest);
	do_cpuid(0, regs);
	if (memcmp(&regs[1], "Auth", 4) != 0 ||
	    memcmp(&regs[3], "enti", 4) != 0 ||
	    memcmp(&regs[2], "cAMD", 4) != 0)
		atf_tc_skip("not an AMD CPU");
}

ATF_TC_WITHOUT_HEAD(bhyve_perfmon_v2_declined);
ATF_TC_BODY(bhyve_perfmon_v2_declined, tc)
{
	size_t len;
	bool v2;

	require_amd_bhyve();
	len = sizeof(v2);
	if (sysctlbyname("kern.hwpmc.amd_perfmon_v2", &v2, &len, NULL,
	    0) != 0) {
		if (errno == ENOENT)
			atf_tc_skip("hwpmc is not loaded (or not its AMD class)");
		atf_tc_fail("kern.hwpmc.amd_perfmon_v2: %s", strerror(errno));
	}
	ATF_CHECK_MSG(!v2, "hwpmc uses PerfMonV2 in a bhyve guest");
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, bhyve_perfmon_v2_declined);
	return (atf_no_error());
}
