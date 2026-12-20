#
# SPDX-License-Identifier: BSD-2-Clause
#
# Copyright (c) 2026 Kory Heard
#
# The installed DTrace scripts that name Capsule's USDT probes compile and
# start against the running PID 1 Capsule.  Without -Z, dtrace(1) refuses a
# probe description that matches no probe, so a script still naming a probe
# Capsule no longer has (channel S7 removed channel-create) fails here.
#
# Plane-on only: the probes are those of Capsule as PID 1 (provider
# capsule1).  A plane-off boot skips with DEFERRED_PLANEON_TIER.  dtrace(4)
# must be loaded at boot (a late kldload is refused): the case fails, naming
# the loader setting, when it is not.
#

capsule_pid1()
{
	local comm plane

	comm=$(ps -o comm= -p 1)
	[ "$comm" = capsule ] && return 0
	plane=$(kenv -q capability_plane)
	case "$plane" in
	[Nn][Oo]|[Oo][Ff][Ff]|0|[Ff][Aa][Ll][Ss][Ee])
		atf_skip "DEFERRED_PLANEON_TIER: needs Capsule as PID 1; this boot has capability_plane=$plane (PID 1 is $comm)" ;;
	esac
	atf_fail "the capability plane is on but PID 1 is $comm, not capsule"
}

capsule_provider()
{
	dtrace -l -P capsule1 > provider.out 2> provider.err ||
	    atf_fail "dtrace -l -P capsule1 failed: $(head -n 1 provider.err) (boot with dtraceall_load=\"YES\")"
	[ "$(wc -l < provider.out)" -gt 1 ] ||
	    atf_fail "PID 1 Capsule lists no capsule1 probes"
}

atf_test_case capsule_minting_compiles
capsule_minting_compiles_head()
{
	atf_set "descr" "share/dtrace/capsule-minting compiles against the PID 1 Capsule's probes without -Z"
	atf_set "require.progs" "dtrace"
	atf_set "require.user" "root"
}
capsule_minting_compiles_body()
{
	capsule_pid1
	capsule_provider
	atf_check -s exit:0 -o empty -e empty \
	    dtrace -e -s /usr/share/dtrace/capsule-minting
}

atf_test_case capability_observe_capsule
capability_observe_capsule_head()
{
	atf_set "descr" "share/dtrace/capability-observe starts against the PID 1 Capsule and ends after its one-second run"
	atf_set "require.progs" "dtrace"
	atf_set "require.user" "root"
}
capability_observe_capsule_body()
{
	capsule_pid1
	capsule_provider
	# The script's last argument is its own run time: tick-1sec exits.
	atf_check -s exit:0 -o match:"^STATUS probe result count" -e ignore \
	    /usr/share/dtrace/capability-observe capsule 1 1
}

atf_init_test_cases()
{
	atf_add_test_case capsule_minting_compiles
	atf_add_test_case capability_observe_capsule
}
