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
# A duration measured from 0 is getsbinuptime() at call-done, so in whole
# seconds it is at least the kernel's time_uptime read at BEGIN, which the
# helper's calls follow.  One measured from the call's own start is a few
# microseconds, under that whenever the system has been up a second, which
# every booted test system has.  (DTrace's timestamp counts from CPU reset,
# not from the kernel's timecounter start, so it cannot be the bound.)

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
	    BEGIN { up = `time_uptime; }
	    mac_capability:::call /pid == $target/
	    { printf("CALL %d\n", arg3); }
	    mac_capability:::call-done /pid == $target/
	    { printf("DONE %d %d\n", arg4, (arg5 >> 32) < up ? 1 : 0); }' \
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
