#
# SPDX-License-Identifier: BSD-2-Clause
#
# Copyright (c) 2026 Kory Heard
#
# The mac_capability call probes as a quiet-host measurement reads them
# (5bsd-designs/descriptor-perf-slices.md section 8, M-2): call's fourth
# argument says whether the instance is bound to a launch grant, and every
# call made while tracing fires call-done with its errno and a duration
# measured from the call's own start.  dtrace -c starts the helper after the
# probes are enabled, so each of its calls begins traced.
#
# A duration measured from 0 would be the uptime; one measured from the
# call's start is shorter than the uptime at which tracing began (BEGIN),
# whole seconds compared, since the helper runs after BEGIN.

atf_test_case call_probes_bound_and_duration
call_probes_bound_and_duration_head()
{
	atf_set "descr" "call reports an unbound instance as 0 and each " \
	    "traced call fires call-done with its errno and its own duration"
	atf_set "require.user" "root"
	atf_set "require.progs" "dtrace"
}
call_probes_bound_and_duration_body()
{
	local n=3

	dtrace -l -n 'mac_capability:::call' >/dev/null 2>dtrace.err ||
	    atf_fail "mac_capability DTrace provider unavailable: $(head -1 dtrace.err)"
	atf_check -o save:fired -e ignore dtrace -q -n '
	    BEGIN { t0 = timestamp / 1000000000; }
	    mac_capability:::call /pid == $target/
	    { printf("CALL %d\n", arg3); }
	    mac_capability:::call-done /pid == $target/
	    { printf("DONE %d %d\n", arg4, (arg5 >> 32) < t0 ? 1 : 0); }' \
	    -c "$(atf_get_srcdir)/mac_capability_exec_helper call_unknown $n"
	# EOPNOTSUPP is 45.
	calls=$(grep -c '^CALL 0$' fired)
	dones=$(grep -c '^DONE 45 1$' fired)
	[ "$calls" -eq "$n" ] ||
	    atf_fail "$calls unbound call probes for $n calls: $(tr '\n' ' ' < fired)"
	[ "$dones" -eq "$n" ] ||
	    atf_fail "$dones call-done probes with the call's duration for $n calls: $(tr '\n' ' ' < fired)"
}

atf_init_test_cases()
{
	atf_add_test_case call_probes_bound_and_duration
}
