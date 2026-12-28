/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * Resource accounting cannot be turned off in 5BSD.  A kernel booted with
 * the old kern.racct.enable=0 tunable ignores it with a console notice:
 * kern.racct.enable reads 1 and every process has racct state. The test
 * needs such a boot. Otherwise it skips.
 */

#include <sys/types.h>
#include <sys/rctl.h>
#include <sys/kenv.h>
#include <sys/sysctl.h>

#include <errno.h>
#include <kenv.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>

#include <atf-c.h>

static void
require_tunable_zero(void)
{
	char value[16];

	/* The two spellings getenv_bool() reads as false. */
	if (kenv(KENV_GET, "kern.racct.enable", value, sizeof(value)) < 0 ||
	    (strcmp(value, "0") != 0 && strcasecmp(value, "false") != 0))
		atf_tc_skip("DEFERRED_RACCT_ZERO_TIER: needs a boot with "
		    "kern.racct.enable=0 (vm-provider.sh RACCT_TUNABLE_ZERO=1)");
}

/*
 * Whether the boot's console messages hold line.  The kernel message
 * buffer is read first; a long run may have pushed the boot out of it, and
 * then the copy the boot saved, /var/run/dmesg.boot, is read.
 */
static bool
boot_message(const char *line)
{
	char *buf;
	size_t len;
	FILE *fp;
	char l[512];
	bool found;

	len = 0;
	ATF_REQUIRE(sysctlbyname("kern.msgbuf", NULL, &len, NULL, 0) == 0);
	len += 4096;
	buf = malloc(len + 1);
	ATF_REQUIRE(buf != NULL);
	ATF_REQUIRE(sysctlbyname("kern.msgbuf", buf, &len, NULL, 0) == 0);
	buf[len] = '\0';
	found = strstr(buf, line) != NULL;
	free(buf);
	if (found)
		return (true);
	fp = fopen("/var/run/dmesg.boot", "r");
	if (fp == NULL)
		return (false);
	while (!found && fgets(l, sizeof(l), fp) != NULL)
		found = strstr(l, line) != NULL;
	fclose(fp);
	return (found);
}

ATF_TC(tunable_zero_ignored);
ATF_TC_HEAD(tunable_zero_ignored, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "kern.racct.enable=0 at boot leaves resource accounting on");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(tunable_zero_ignored, tc)
{
	char out[4096], filter[32];
	size_t len;
	bool enabled;

	require_tunable_zero();
	ATF_CHECK_MSG(boot_message("racct: kern.racct.enable=0 ignored: "
	    "resource accounting cannot be disabled"),
	    "the boot did not report that it ignored kern.racct.enable=0");
	ATF_REQUIRE(feature_present("racct"));
	enabled = false;
	len = sizeof(enabled);
	ATF_REQUIRE_MSG(sysctlbyname("kern.racct.enable", &enabled, &len,
	    NULL, 0) == 0, "kern.racct.enable: %s", strerror(errno));
	ATF_CHECK_MSG(enabled, "kern.racct.enable reads 0");
	/* This process has racct state: rctl answers for it. */
	snprintf(filter, sizeof(filter), "process:%d", (int)getpid());
	ATF_CHECK_MSG(rctl_get_racct(filter, strlen(filter) + 1, out,
	    sizeof(out)) == 0, "rctl_get_racct: %s", strerror(errno));
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, tunable_zero_ignored);
	return (atf_no_error());
}
