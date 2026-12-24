/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * Manifest parsing for the launchd-style pre-exec policy vocabulary:
 * limits{} (setrlimit ceilings), umask, band (scheduling class), and the
 * calendar / queue_directory / on_mount activation sources.  Exercises
 * capbundle_parse_unit_ucl() directly at the parser boundary — no daemon or
 * capability kernel required.
 */

#include <sys/param.h>
#include <sys/stat.h>
#include <sys/socket.h>

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <atf-c.h>

#include "libcapbundle_internal.h"

static int
parse_unit(const char *body, struct capbundle_service *svc, char *errbuf,
    size_t errlen)
{
	struct capbundle bundle;
	FILE *f;

	memset(&bundle, 0, sizeof(bundle));
	strlcpy(bundle.bundle_id, "org.test.policy", sizeof(bundle.bundle_id));

	f = fopen("Unit.ucl", "w");
	ATF_REQUIRE(f != NULL);
	ATF_REQUIRE(fputs(body, f) >= 0);
	ATF_REQUIRE_EQ(0, fclose(f));

	if (errbuf != NULL && errlen > 0)
		errbuf[0] = '\0';
	return (capbundle_parse_unit_ucl("Unit.ucl", ".", &bundle, "worker",
	    svc, errbuf, errlen));
}

/* ---- limits{} --------------------------------------------------------- */

ATF_TC_WITHOUT_HEAD(limits_defaults_when_absent);
ATF_TC_BODY(limits_defaults_when_absent, tc)
{
	struct capbundle_service svc;
	char err[256];

	ATF_REQUIRE_EQ_MSG(0, parse_unit("activation { boot = true; }\n", &svc,
	    err, sizeof(err)), "unexpected error: %s", err);
	/* Unspecified rlimits inherit; core defaults to 0 (no dumps). */
	ATF_CHECK_EQ(SVC_LIMIT_UNSET, svc.limits.mem);
	ATF_CHECK_EQ(SVC_LIMIT_UNSET, svc.limits.cpu);
	ATF_CHECK_EQ(SVC_LIMIT_UNSET, svc.limits.nproc);
	ATF_CHECK_EQ(SVC_LIMIT_UNSET, svc.limits.nofile);
	ATF_CHECK_EQ(SVC_LIMIT_UNSET, svc.limits.stack);
	ATF_CHECK_EQ(SVC_LIMIT_UNSET, svc.limits.fsize);
	ATF_CHECK_EQ(0, svc.limits.core);
	/* And the other policy defaults. */
	ATF_CHECK_EQ(-1, svc.umask_val);
	ATF_CHECK_EQ(SVC_BAND_STANDARD, svc.band);
}

ATF_TC_WITHOUT_HEAD(limits_integers_parse);
ATF_TC_BODY(limits_integers_parse, tc)
{
	struct capbundle_service svc;
	char err[256];

	ATF_REQUIRE_EQ_MSG(0, parse_unit(
	    "activation { boot = true; }\n"
	    "limits { cpu = 30; nproc = 64; nofile = 1024; core = 0; }\n",
	    &svc, err, sizeof(err)), "unexpected error: %s", err);
	ATF_CHECK_EQ(30, svc.limits.cpu);
	ATF_CHECK_EQ(64, svc.limits.nproc);
	ATF_CHECK_EQ(1024, svc.limits.nofile);
	ATF_CHECK_EQ(0, svc.limits.core);
	/* Untouched fields still inherit. */
	ATF_CHECK_EQ(SVC_LIMIT_UNSET, svc.limits.mem);
}

ATF_TC_WITHOUT_HEAD(limits_size_suffixes_parse);
ATF_TC_BODY(limits_size_suffixes_parse, tc)
{
	struct capbundle_service svc;
	char err[256];

	ATF_REQUIRE_EQ_MSG(0, parse_unit(
	    "activation { boot = true; }\n"
	    "limits { memory = \"512M\"; stack = \"8M\"; fsize = \"2G\"; }\n",
	    &svc, err, sizeof(err)), "unexpected error: %s", err);
	ATF_CHECK_EQ((int64_t)512 * 1024 * 1024, svc.limits.mem);
	ATF_CHECK_EQ((int64_t)8 * 1024 * 1024, svc.limits.stack);
	ATF_CHECK_EQ((int64_t)2 * 1024 * 1024 * 1024, svc.limits.fsize);
}

ATF_TC_WITHOUT_HEAD(limits_negative_rejected);
ATF_TC_BODY(limits_negative_rejected, tc)
{
	struct capbundle_service svc;
	char err[256];

	ATF_CHECK_EQ(-1, parse_unit(
	    "activation { boot = true; }\nlimits { nproc = -5; }\n", &svc, err,
	    sizeof(err)));
	ATF_CHECK(strstr(err, "nproc") != NULL);
}

ATF_TC_WITHOUT_HEAD(limits_bad_suffix_rejected);
ATF_TC_BODY(limits_bad_suffix_rejected, tc)
{
	struct capbundle_service svc;
	char err[256];

	ATF_CHECK_EQ(-1, parse_unit(
	    "activation { boot = true; }\nlimits { memory = \"512Q\"; }\n",
	    &svc, err, sizeof(err)));
	ATF_CHECK(strstr(err, "memory") != NULL);
}

ATF_TC_WITHOUT_HEAD(limits_unknown_key_rejected);
ATF_TC_BODY(limits_unknown_key_rejected, tc)
{
	struct capbundle_service svc;
	char err[256];

	ATF_CHECK_EQ(-1, parse_unit(
	    "activation { boot = true; }\nlimits { bogus = 1; }\n", &svc, err,
	    sizeof(err)));
}

ATF_TC_WITHOUT_HEAD(limits_size_overflow_rejected);
ATF_TC_BODY(limits_size_overflow_rejected, tc)
{
	struct capbundle_service svc;
	char err[256];

	/* 1e12 * 1024^4 overflows int64_t — must be rejected, not wrapped. */
	ATF_CHECK_EQ(-1, parse_unit(
	    "activation { boot = true; }\nlimits { memory = \"999999999999T\"; }\n",
	    &svc, err, sizeof(err)));
	ATF_CHECK(strstr(err, "overflow") != NULL);
}

/* ---- soft/hard limits, new rlimits, nice, throttle, sockets ------------ */

ATF_TC_WITHOUT_HEAD(limits_extra_keys_parse);
ATF_TC_BODY(limits_extra_keys_parse, tc)
{
	struct capbundle_service svc;
	char err[256];

	ATF_REQUIRE_EQ_MSG(0, parse_unit(
	    "activation { boot = true; }\n"
	    "limits { data = \"64M\"; memlock = \"1M\"; rss = \"32M\"; }\n",
	    &svc, err, sizeof(err)), "unexpected error: %s", err);
	ATF_CHECK_EQ(64 * 1024 * 1024, svc.limits.data);
	ATF_CHECK_EQ(1024 * 1024, svc.limits.memlock);
	ATF_CHECK_EQ(32 * 1024 * 1024, svc.limits.rss);
	ATF_CHECK_EQ(SVC_LIMIT_UNSET, svc.soft.data);
}

ATF_TC_WITHOUT_HEAD(limits_soft_hard_split);
ATF_TC_BODY(limits_soft_hard_split, tc)
{
	struct capbundle_service svc;
	char err[256];

	ATF_REQUIRE_EQ_MSG(0, parse_unit(
	    "activation { boot = true; }\n"
	    "limits { nofile { soft = 256; hard = 1024; } cpu = 30; }\n",
	    &svc, err, sizeof(err)), "unexpected error: %s", err);
	ATF_CHECK_EQ(1024, svc.limits.nofile);
	ATF_CHECK_EQ(256, svc.soft.nofile);
	ATF_CHECK_EQ(30, svc.limits.cpu);
	ATF_CHECK_EQ(SVC_LIMIT_UNSET, svc.soft.cpu);
}

ATF_TC_WITHOUT_HEAD(limits_soft_above_hard_rejected);
ATF_TC_BODY(limits_soft_above_hard_rejected, tc)
{
	struct capbundle_service svc;
	char err[256];

	ATF_CHECK_EQ(-1, parse_unit(
	    "activation { boot = true; }\n"
	    "limits { nofile { soft = 2048; hard = 1024; } }\n",
	    &svc, err, sizeof(err)));
	ATF_CHECK(strstr(err, "soft exceeds hard") != NULL);
}

ATF_TC_WITHOUT_HEAD(limits_split_needs_both);
ATF_TC_BODY(limits_split_needs_both, tc)
{
	struct capbundle_service svc;
	char err[256];

	ATF_CHECK_EQ(-1, parse_unit(
	    "activation { boot = true; }\nlimits { nofile { soft = 8; } }\n",
	    &svc, err, sizeof(err)));
	ATF_CHECK_EQ(-1, parse_unit(
	    "activation { boot = true; }\n"
	    "limits { nofile { soft = 8; hard = 9; extra = 1; } }\n",
	    &svc, err, sizeof(err)));
}

ATF_TC_WITHOUT_HEAD(nice_and_throttle_parse);
ATF_TC_BODY(nice_and_throttle_parse, tc)
{
	struct capbundle_service svc;
	char err[256];

	ATF_REQUIRE_EQ_MSG(0, parse_unit(
	    "activation { boot = true; }\nnice = -3;\nthrottle = 30;\n"
	    "restart = \"on-crash\";\n", &svc, err, sizeof(err)),
	    "unexpected error: %s", err);
	ATF_CHECK(svc.nice_set);
	ATF_CHECK_EQ(-3, svc.nice_val);
	ATF_CHECK_EQ(30, svc.throttle_interval);
	ATF_CHECK_EQ(CAPBUNDLE_RESTART_ON_CRASH, svc.restart);
}

ATF_TC_WITHOUT_HEAD(nice_throttle_defaults_and_bounds);
ATF_TC_BODY(nice_throttle_defaults_and_bounds, tc)
{
	struct capbundle_service svc;
	char err[256];

	ATF_REQUIRE_EQ(0, parse_unit("activation { boot = true; }\n", &svc,
	    err, sizeof(err)));
	ATF_CHECK(!svc.nice_set);
	ATF_CHECK_EQ(0, svc.throttle_interval);
	ATF_CHECK_EQ(-1, parse_unit(
	    "activation { boot = true; }\nnice = 21;\n", &svc, err,
	    sizeof(err)));
	ATF_CHECK_EQ(-1, parse_unit(
	    "activation { boot = true; }\nthrottle = 0;\n", &svc, err,
	    sizeof(err)));
	ATF_CHECK_EQ(-1, parse_unit(
	    "activation { boot = true; }\nrestart = \"sometimes\";\n", &svc,
	    err, sizeof(err)));
}

ATF_TC_WITHOUT_HEAD(socket_mode_owner_group_parse);
ATF_TC_BODY(socket_mode_owner_group_parse, tc)
{
	struct capbundle_service svc;
	char err[256];

	ATF_REQUIRE_EQ_MSG(0, parse_unit(
	    "activation { socket { name = \"s\"; listen = \"unix:/run/s.sock\"; "
	    "mode = \"0660\"; owner = \"daemon\"; group = \"operator\"; } }\n",
	    &svc, err, sizeof(err)), "unexpected error: %s", err);
	ATF_REQUIRE_EQ(1, svc.nactivation_sockets);
	ATF_CHECK_EQ(0660, svc.activation_sockets[0].path_mode);
	ATF_CHECK_STREQ("daemon", svc.activation_sockets[0].path_owner);
	ATF_CHECK_STREQ("operator", svc.activation_sockets[0].path_group);
}

ATF_TC_WITHOUT_HEAD(socket_mode_rejects);
ATF_TC_BODY(socket_mode_rejects, tc)
{
	struct capbundle_service svc;
	char err[256];

	/* Not valid octal, out of range, an integer, or a non-unix socket. */
	ATF_CHECK_EQ(-1, parse_unit(
	    "activation { socket { name = \"s\"; listen = \"unix:/run/s\"; "
	    "mode = \"0999\"; } }\n", &svc, err, sizeof(err)));
	ATF_CHECK_EQ(-1, parse_unit(
	    "activation { socket { name = \"s\"; listen = \"unix:/run/s\"; "
	    "mode = \"01777\"; } }\n", &svc, err, sizeof(err)));
	ATF_CHECK_EQ(-1, parse_unit(
	    "activation { socket { name = \"s\"; listen = \"unix:/run/s\"; "
	    "mode = 660; } }\n", &svc, err, sizeof(err)));
	ATF_CHECK_EQ(-1, parse_unit(
	    "activation { socket { name = \"s\"; listen = \"tcp:*:80\"; "
	    "mode = \"0600\"; } }\n", &svc, err, sizeof(err)));
}

/* ---- umask ------------------------------------------------------------ */

ATF_TC_WITHOUT_HEAD(umask_octal_string_parses);
ATF_TC_BODY(umask_octal_string_parses, tc)
{
	struct capbundle_service svc;
	char err[256];

	ATF_REQUIRE_EQ_MSG(0, parse_unit(
	    "activation { boot = true; }\numask = \"0077\";\n", &svc, err,
	    sizeof(err)), "unexpected error: %s", err);
	ATF_CHECK_EQ(0077, svc.umask_val);
}

ATF_TC_WITHOUT_HEAD(umask_out_of_range_rejected);
ATF_TC_BODY(umask_out_of_range_rejected, tc)
{
	struct capbundle_service svc;
	char err[256];

	ATF_CHECK_EQ(-1, parse_unit(
	    "activation { boot = true; }\numask = \"1000\";\n", &svc, err,
	    sizeof(err)));
	ATF_CHECK(strstr(err, "umask") != NULL);
}

ATF_TC_WITHOUT_HEAD(umask_bad_octal_rejected);
ATF_TC_BODY(umask_bad_octal_rejected, tc)
{
	struct capbundle_service svc;
	char err[256];

	ATF_CHECK_EQ(-1, parse_unit(
	    "activation { boot = true; }\numask = \"09\";\n", &svc, err,
	    sizeof(err)));
}

/* ---- band ------------------------------------------------------------- */

ATF_TC_WITHOUT_HEAD(band_names_parse);
ATF_TC_BODY(band_names_parse, tc)
{
	struct capbundle_service svc;
	char err[256];

	ATF_REQUIRE_EQ_MSG(0, parse_unit(
	    "activation { boot = true; }\nlevel = \"background\";\n", &svc, err,
	    sizeof(err)), "unexpected error: %s", err);
	ATF_CHECK_EQ(SVC_BAND_BACKGROUND, svc.band);

	ATF_REQUIRE_EQ_MSG(0, parse_unit(
	    "activation { boot = true; }\nlevel = \"interactive\";\n", &svc, err,
	    sizeof(err)), "unexpected error: %s", err);
	ATF_CHECK_EQ(SVC_BAND_INTERACTIVE, svc.band);
}

ATF_TC_WITHOUT_HEAD(band_unknown_rejected);
ATF_TC_BODY(band_unknown_rejected, tc)
{
	struct capbundle_service svc;
	char err[256];

	ATF_CHECK_EQ(-1, parse_unit(
	    "activation { boot = true; }\nlevel = \"turbo\";\n", &svc, err,
	    sizeof(err)));
	ATF_CHECK(strstr(err, "level") != NULL);
}

/* ---- activation.schedule (calendar) ----------------------------------- */

ATF_TC_WITHOUT_HEAD(schedule_cron_parses);
ATF_TC_BODY(schedule_cron_parses, tc)
{
	struct capbundle_service svc;
	char err[256];

	ATF_REQUIRE_EQ_MSG(0, parse_unit(
	    "activation { schedule = \"30 3 * * *\"; }\n", &svc, err,
	    sizeof(err)), "unexpected error: %s", err);
	ATF_CHECK(svc.has_calendar);
	ATF_CHECK_EQ(30, svc.calendar.minute);
	ATF_CHECK_EQ(3, svc.calendar.hour);
	ATF_CHECK_EQ(SVC_CAL_ANY, svc.calendar.mday);
	ATF_CHECK_EQ(SVC_CAL_ANY, svc.calendar.month);
	ATF_CHECK_EQ(SVC_CAL_ANY, svc.calendar.wday);
	ATF_CHECK(!svc.calendar_persistent);
}

ATF_TC_WITHOUT_HEAD(schedule_aliases_parse);
ATF_TC_BODY(schedule_aliases_parse, tc)
{
	struct capbundle_service svc;
	char err[256];

	ATF_REQUIRE_EQ_MSG(0, parse_unit(
	    "activation { schedule = \"daily\"; persistent = true; }\n", &svc,
	    err, sizeof(err)), "unexpected error: %s", err);
	ATF_CHECK(svc.has_calendar);
	ATF_CHECK_EQ(0, svc.calendar.minute);
	ATF_CHECK_EQ(0, svc.calendar.hour);
	ATF_CHECK_EQ(SVC_CAL_ANY, svc.calendar.mday);
	ATF_CHECK(svc.calendar_persistent);

	ATF_REQUIRE_EQ_MSG(0, parse_unit(
	    "activation { schedule = \"weekly\"; }\n", &svc, err, sizeof(err)),
	    "unexpected error: %s", err);
	ATF_CHECK_EQ(0, svc.calendar.wday);

	ATF_REQUIRE_EQ_MSG(0, parse_unit(
	    "activation { schedule = \"monthly\"; }\n", &svc, err, sizeof(err)),
	    "unexpected error: %s", err);
	ATF_CHECK_EQ(1, svc.calendar.mday);
}

ATF_TC_WITHOUT_HEAD(schedule_out_of_range_rejected);
ATF_TC_BODY(schedule_out_of_range_rejected, tc)
{
	struct capbundle_service svc;
	char err[256];

	/* hour 25 is out of range. */
	ATF_CHECK_EQ(-1, parse_unit(
	    "activation { schedule = \"0 25 * * *\"; }\n", &svc, err,
	    sizeof(err)));
	ATF_CHECK(strstr(err, "schedule") != NULL);
}

ATF_TC_WITHOUT_HEAD(schedule_wrong_field_count_rejected);
ATF_TC_BODY(schedule_wrong_field_count_rejected, tc)
{
	struct capbundle_service svc;
	char err[256];

	ATF_CHECK_EQ(-1, parse_unit(
	    "activation { schedule = \"0 3 *\"; }\n", &svc, err, sizeof(err)));
}

ATF_TC_WITHOUT_HEAD(persistent_without_schedule_rejected);
ATF_TC_BODY(persistent_without_schedule_rejected, tc)
{
	struct capbundle_service svc;
	char err[256];

	ATF_CHECK_EQ(-1, parse_unit(
	    "activation { boot = true; persistent = true; }\n", &svc, err,
	    sizeof(err)));
	ATF_CHECK(strstr(err, "persistent") != NULL);
}

ATF_TC_WITHOUT_HEAD(timer_and_schedule_mutually_exclusive);
ATF_TC_BODY(timer_and_schedule_mutually_exclusive, tc)
{
	struct capbundle_service svc;
	char err[256];

	/* One timer slot: a monotonic interval and a calendar can't coexist. */
	ATF_CHECK_EQ(-1, parse_unit(
	    "activation { timer = { interval = 60; }; schedule = \"daily\"; }\n",
	    &svc, err, sizeof(err)));
	ATF_CHECK(strstr(err, "mutually exclusive") != NULL);
}

/* ---- activation.queue_directory / on_mount ---------------------------- */

ATF_TC_WITHOUT_HEAD(queue_directory_absolute_parses);
ATF_TC_BODY(queue_directory_absolute_parses, tc)
{
	struct capbundle_service svc;
	char err[256];

	ATF_REQUIRE_EQ_MSG(0, parse_unit(
	    "activation { queue_directory = \"/var/spool/out\"; }\n", &svc, err,
	    sizeof(err)), "unexpected error: %s", err);
	ATF_CHECK_STREQ("/var/spool/out", svc.queue_directory);
}

ATF_TC_WITHOUT_HEAD(queue_directory_relative_rejected);
ATF_TC_BODY(queue_directory_relative_rejected, tc)
{
	struct capbundle_service svc;
	char err[256];

	ATF_CHECK_EQ(-1, parse_unit(
	    "activation { queue_directory = \"spool/out\"; }\n", &svc, err,
	    sizeof(err)));
	ATF_CHECK(strstr(err, "queue_directory") != NULL);
}

ATF_TC_WITHOUT_HEAD(on_mount_parses);
ATF_TC_BODY(on_mount_parses, tc)
{
	struct capbundle_service svc;
	char err[256];

	ATF_REQUIRE_EQ_MSG(0, parse_unit(
	    "activation { on_mount = true; }\n", &svc, err, sizeof(err)),
	    "unexpected error: %s", err);
	ATF_CHECK(svc.activation_on_mount);
}

/* Retired user-authority declarations must not be silently accepted. */
ATF_TC_WITHOUT_HEAD(retired_authority_rejected);
ATF_TC_BODY(retired_authority_rejected, tc)
{
	struct capbundle_service svc;
	const char *values[] = { "true", "false" };
	char body[256], err[256];
	unsigned i;

	for (i = 0; i < sizeof(values) / sizeof(values[0]); i++) {
		snprintf(body, sizeof(body), "activation { boot = true; } "
		    "mint_authority = %s;", values[i]);
		ATF_REQUIRE_EQ(-1, parse_unit(body, &svc, err, sizeof(err)));
		ATF_CHECK(strstr(err, "mint_authority") != NULL);
	}
}

/* ---- private helper units --------------------------------------------- */

ATF_TC_WITHOUT_HEAD(helper_unit_parses);
ATF_TC_BODY(helper_unit_parses, tc)
{
	struct capbundle_service svc;
	char err[256];

	/* helper=true is a complete activation: no boot/ipc/timer needed. */
	ATF_REQUIRE_EQ_MSG(0, parse_unit(
	    "activation { helper = true; }\n", &svc, err, sizeof(err)),
	    "unexpected error: %s", err);
	ATF_CHECK(svc.is_helper);
	ATF_CHECK(!svc.activation_boot);
	/*
	 * A helper publishes no ipc name, but the parser injects a synthetic
	 * bundle-local provider name ("helper.<bundle-id>.<unit>") into
	 * provides[] so the on-demand registry can resolve service_helper_open().
	 */
	ATF_CHECK_EQ(1U, svc.nprovides);
	ATF_CHECK(strncmp(svc.provides[0], "helper.", 7) == 0);
}

ATF_TC_WITHOUT_HEAD(helper_with_ipc_rejected);
ATF_TC_BODY(helper_with_ipc_rejected, tc)
{
	struct capbundle_service svc;
	char err[256];

	/* A private helper must not publish a system.* name. */
	ATF_CHECK_EQ(-1, parse_unit(
	    "activation { helper = true; ipc = [\"system.Thing\"]; }\n", &svc,
	    err, sizeof(err)));
	ATF_CHECK(strstr(err, "helper") != NULL);
}

ATF_TC_WITHOUT_HEAD(non_helper_defaults_false);
ATF_TC_BODY(non_helper_defaults_false, tc)
{
	struct capbundle_service svc;
	char err[256];

	ATF_REQUIRE_EQ_MSG(0, parse_unit("activation { boot = true; }\n", &svc,
	    err, sizeof(err)), "unexpected error: %s", err);
	ATF_CHECK(!svc.is_helper);
}


/* ---- reserved environment-key prefix guard ---------------------------- */

ATF_TC_WITHOUT_HEAD(reserved_env_prefix_guard);
ATF_TC_BODY(reserved_env_prefix_guard, tc)
{
	struct capbundle_service svc;
	char err[256];

	/*
	 * The reserved prefix is the full "SWITCHBOARD_" (12 chars).  A key that
	 * shares only its first 9 characters ("SWITCHBOA...") is NOT reserved and
	 * must be accepted -- the guard used to strncmp() 9 and wrongly rejected it.
	 */
	ATF_REQUIRE_EQ_MSG(0, parse_unit(
	    "activation { boot = true; }\n"
	    "environment { \"SWITCHBOATER\" = \"y\"; }\n",
	    &svc, err, sizeof(err)), "unexpected error: %s", err);
	/* The genuine reserved prefixes are still rejected. */
	ATF_CHECK_EQ(-1, parse_unit(
	    "activation { boot = true; }\n"
	    "environment { \"SWITCHBOARD_X\" = \"y\"; }\n",
	    &svc, err, sizeof(err)));
	ATF_CHECK_EQ(-1, parse_unit(
	    "activation { boot = true; }\n"
	    "environment { \"CAPSULE_X\" = \"y\"; }\n",
	    &svc, err, sizeof(err)));
}

/* ---- watchdog{} ------------------------------------------------------- */

ATF_TC_WITHOUT_HEAD(watchdog_interval_parses);
ATF_TC_BODY(watchdog_interval_parses, tc)
{
	struct capbundle_service svc;
	char err[256];

	ATF_REQUIRE_EQ_MSG(0, parse_unit(
	    "activation { boot = true; }\nwatchdog { interval = 30; }\n",
	    &svc, err, sizeof(err)), "unexpected error: %s", err);
	ATF_CHECK_EQ(30u, svc.watchdog_interval);
}

ATF_TC_WITHOUT_HEAD(watchdog_defaults_zero);
ATF_TC_BODY(watchdog_defaults_zero, tc)
{
	struct capbundle_service svc;
	char err[256];

	ATF_REQUIRE_EQ_MSG(0, parse_unit("activation { boot = true; }\n", &svc,
	    err, sizeof(err)), "unexpected error: %s", err);
	ATF_CHECK_EQ(0u, svc.watchdog_interval);
}

ATF_TC_WITHOUT_HEAD(watchdog_zero_interval_rejected);
ATF_TC_BODY(watchdog_zero_interval_rejected, tc)
{
	struct capbundle_service svc;
	char err[256];

	ATF_CHECK_EQ(-1, parse_unit(
	    "activation { boot = true; }\nwatchdog { interval = 0; }\n",
	    &svc, err, sizeof(err)));
	ATF_CHECK(strstr(err, "watchdog") != NULL);
}

ATF_TC_WITHOUT_HEAD(watchdog_out_of_range_rejected);
ATF_TC_BODY(watchdog_out_of_range_rejected, tc)
{
	struct capbundle_service svc;
	char err[256];

	/* 24h + 1s exceeds CAPBUNDLE_MAX_WATCHDOG_INTERVAL. */
	ATF_CHECK_EQ(-1, parse_unit(
	    "activation { boot = true; }\nwatchdog { interval = 86401; }\n",
	    &svc, err, sizeof(err)));
	ATF_CHECK(strstr(err, "watchdog") != NULL);
}

ATF_TC_WITHOUT_HEAD(watchdog_missing_interval_rejected);
ATF_TC_BODY(watchdog_missing_interval_rejected, tc)
{
	struct capbundle_service svc;
	char err[256];

	ATF_CHECK_EQ(-1, parse_unit(
	    "activation { boot = true; }\nwatchdog { }\n",
	    &svc, err, sizeof(err)));
	ATF_CHECK(strstr(err, "watchdog") != NULL);
}

ATF_TC_WITHOUT_HEAD(watchdog_unknown_key_rejected);
ATF_TC_BODY(watchdog_unknown_key_rejected, tc)
{
	struct capbundle_service svc;
	char err[256];

	ATF_CHECK_EQ(-1, parse_unit(
	    "activation { boot = true; }\n"
	    "watchdog { interval = 30; action = \"kill\"; }\n",
	    &svc, err, sizeof(err)));
}

ATF_TC_WITHOUT_HEAD(oom_policy);
ATF_TC_BODY(oom_policy, tc)
{
	struct capbundle_service svc;
	char err[256];
	ATF_REQUIRE_EQ(0, parse_unit("activation { boot = true; }", &svc, err, sizeof(err)));
	ATF_CHECK(!svc.oom_protect);
	ATF_REQUIRE_EQ(0, parse_unit("activation { boot = true; } oom_protect = true;", &svc, err, sizeof(err)));
	ATF_CHECK(svc.oom_protect);
	ATF_REQUIRE_EQ(0, parse_unit("activation { boot = true; } oom_protect = false;", &svc, err, sizeof(err)));
	ATF_CHECK(!svc.oom_protect);
	ATF_CHECK_EQ(-1, parse_unit("activation { exec = true; } oom_protect = true;", &svc, err, sizeof(err)));
	ATF_CHECK_EQ(-1, parse_unit("activation { boot = true; } oom_protect = 1;", &svc, err, sizeof(err)));
	ATF_CHECK_EQ(-1, parse_unit("activation { boot = true; } oom_protect = [true];", &svc, err, sizeof(err)));
	ATF_CHECK_EQ(-1, parse_unit("activation { boot = true; } oom_protect = true; oom_protect = false;", &svc, err, sizeof(err)));
}
/* Launch roles (kernel identity R2, D8; review 1 L1, L3). */
ATF_TC_WITHOUT_HEAD(roles_policy);
ATF_TC_BODY(roles_policy, tc)
{
	struct capbundle_service svc;
	char err[256];

	ATF_REQUIRE_EQ(0, parse_unit("activation { boot = true; }", &svc, err, sizeof(err)));
	ATF_CHECK_EQ(0, svc.roles);
	ATF_REQUIRE_EQ_MSG(0, parse_unit("activation { boot = true; } roles = [\"responsibility\"];", &svc, err, sizeof(err)), "%s", err);
	ATF_CHECK_EQ(SVC_ROLE_RESPONSIBILITY, svc.roles);
	ATF_REQUIRE_EQ_MSG(0, parse_unit("activation { boot = true; } roles = \"responsibility\";", &svc, err, sizeof(err)), "%s", err);
	ATF_CHECK_EQ(SVC_ROLE_RESPONSIBILITY, svc.roles);
	ATF_CHECK_EQ(-1, parse_unit("activation { boot = true; } roles = [\"core\"];", &svc, err, sizeof(err)));
	ATF_CHECK(strstr(err, "unknown role") != NULL);
	ATF_CHECK_EQ(-1, parse_unit("activation { boot = true; } roles = [\"responsibility\", \"responsibility\"];", &svc, err, sizeof(err)));
	ATF_CHECK(strstr(err, "duplicate") != NULL);
	ATF_CHECK_EQ(-1, parse_unit("activation { boot = true; } roles = [1];", &svc, err, sizeof(err)));
	ATF_CHECK_EQ(-1, parse_unit("activation { boot = true; } roles = true;", &svc, err, sizeof(err)));
	ATF_CHECK_EQ(-1, parse_unit("activation { boot = true; } roles = [\"responsibility\"]; roles = [\"responsibility\"];", &svc, err, sizeof(err)));
	ATF_CHECK_EQ(-1, parse_unit("activation { exec = true; } roles = [\"responsibility\"];", &svc, err, sizeof(err)));
	ATF_CHECK_EQ(-1, parse_unit("activation { helper = true; } roles = [\"responsibility\"];", &svc, err, sizeof(err)));
	ATF_CHECK(strstr(err, "private helper") != NULL);
}

/*
 * noprivs costs a unit its launch grant (mac_capability_capprotect(4)), so a
 * unit that needs the grant may not ask for it, by name or through a group.
 */
ATF_TC_WITHOUT_HEAD(protect_noprivs_needs_no_grant);
ATF_TC_BODY(protect_noprivs_needs_no_grant, tc)
{
	static const struct {
		const char *unit;
		const char *need;	/* NULL: accepted */
	} cases[] = {
		{ "ambient = true; protect = [\"noprivs\"];", NULL },
		{ "ambient = true; protect = [\"restrict\"];", NULL },
		{ "ambient = true; protect = [\"all\"];", NULL },
		{ "protect = [\"protect\", \"nofork\"];", NULL },
		{ "protect = [\"noprivs\"];", "starts in capability mode" },
		{ "protect = [\"restrict\"];", "starts in capability mode" },
		{ "protect = [\"all\"];", "starts in capability mode" },
		{ "ambient = true; control = \"core\"; "
		    "protect = [\"noprivs\"];", "a Core unit" },
		{ "ambient = true; roles = [\"responsibility\"]; "
		    "protect = [\"noprivs\"];", "a unit with roles" },
		{ "ambient = true; attributes = [\"org.test.one\"]; "
		    "protect = [\"noprivs\"];", "software attributes" },
		{ "ambient = true; capabilities { system = [\"reboot\"]; } "
		    "protect = [\"noprivs\"];", "system capabilities" },
	};
	struct capbundle_service svc;
	char err[256], unit[256];
	size_t i;
	int error;

	for (i = 0; i < nitems(cases); i++) {
		snprintf(unit, sizeof(unit), "activation { boot = true; } %s",
		    cases[i].unit);
		err[0] = '\0';
		error = parse_unit(unit, &svc, err, sizeof(err));
		if (cases[i].need == NULL) {
			ATF_CHECK_MSG(error == 0, "%s: %s", unit, err);
			continue;
		}
		ATF_CHECK_MSG(error == -1, "%s: accepted", unit);
		ATF_CHECK_MSG(strstr(err, "removes the launch grant") != NULL &&
		    strstr(err, cases[i].need) != NULL, "%s: %s", unit, err);
	}
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, roles_policy);
	ATF_TP_ADD_TC(tp, protect_noprivs_needs_no_grant);
	ATF_TP_ADD_TC(tp, helper_unit_parses);
	ATF_TP_ADD_TC(tp, helper_with_ipc_rejected);
	ATF_TP_ADD_TC(tp, non_helper_defaults_false);
	ATF_TP_ADD_TC(tp, oom_policy);
	ATF_TP_ADD_TC(tp, limits_defaults_when_absent);
	ATF_TP_ADD_TC(tp, limits_integers_parse);
	ATF_TP_ADD_TC(tp, limits_size_suffixes_parse);
	ATF_TP_ADD_TC(tp, limits_extra_keys_parse);
	ATF_TP_ADD_TC(tp, limits_soft_hard_split);
	ATF_TP_ADD_TC(tp, limits_soft_above_hard_rejected);
	ATF_TP_ADD_TC(tp, limits_split_needs_both);
	ATF_TP_ADD_TC(tp, nice_and_throttle_parse);
	ATF_TP_ADD_TC(tp, nice_throttle_defaults_and_bounds);
	ATF_TP_ADD_TC(tp, socket_mode_owner_group_parse);
	ATF_TP_ADD_TC(tp, socket_mode_rejects);
	ATF_TP_ADD_TC(tp, limits_negative_rejected);
	ATF_TP_ADD_TC(tp, limits_bad_suffix_rejected);
	ATF_TP_ADD_TC(tp, limits_unknown_key_rejected);
	ATF_TP_ADD_TC(tp, limits_size_overflow_rejected);
	ATF_TP_ADD_TC(tp, umask_octal_string_parses);
	ATF_TP_ADD_TC(tp, umask_out_of_range_rejected);
	ATF_TP_ADD_TC(tp, umask_bad_octal_rejected);
	ATF_TP_ADD_TC(tp, band_names_parse);
	ATF_TP_ADD_TC(tp, band_unknown_rejected);
	ATF_TP_ADD_TC(tp, schedule_cron_parses);
	ATF_TP_ADD_TC(tp, schedule_aliases_parse);
	ATF_TP_ADD_TC(tp, schedule_out_of_range_rejected);
	ATF_TP_ADD_TC(tp, schedule_wrong_field_count_rejected);
	ATF_TP_ADD_TC(tp, persistent_without_schedule_rejected);
	ATF_TP_ADD_TC(tp, timer_and_schedule_mutually_exclusive);
	ATF_TP_ADD_TC(tp, queue_directory_absolute_parses);
	ATF_TP_ADD_TC(tp, queue_directory_relative_rejected);
	ATF_TP_ADD_TC(tp, on_mount_parses);
	ATF_TP_ADD_TC(tp, retired_authority_rejected);
	ATF_TP_ADD_TC(tp, watchdog_interval_parses);
	ATF_TP_ADD_TC(tp, watchdog_defaults_zero);
	ATF_TP_ADD_TC(tp, watchdog_zero_interval_rejected);
	ATF_TP_ADD_TC(tp, watchdog_out_of_range_rejected);
	ATF_TP_ADD_TC(tp, watchdog_missing_interval_rejected);
	ATF_TP_ADD_TC(tp, watchdog_unknown_key_rejected);
	ATF_TP_ADD_TC(tp, reserved_env_prefix_guard);

	return (atf_no_error());
}
