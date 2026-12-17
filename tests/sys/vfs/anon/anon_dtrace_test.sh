#!/bin/sh
#
# SPDX-License-Identifier: BSD-2-Clause
#
# Exercise the generic anonymous-mount lifecycle probes in a guest.

atf_test_case lifecycle
lifecycle_head()
{
	atf_set "descr" "anonymous tmpfs creation, anchor, release and unlink are traceable"
	atf_set "require.user" "root"
}
lifecycle_body()
{
	dtrace -l -n 'vfs:anon::mount' >/dev/null 2>dtrace.err ||
	    atf_fail "anonymous-mount DTrace provider unavailable: $(cat dtrace.err)"
	mkdir work
	printf 'cd work\n%s -r ../result am1_lifecycle\n' \
	    "$(atf_get_srcdir)/mount_anon_test" > run.sh
	atf_check -o save:fired -e ignore dtrace -q -n '
	    vfs:anon::mount, vfs:anon::anchor, vfs:anon::release,
	    vfs:anon::unlink /progenyof($target)/ { @n[probename] = count(); }
	    END { printa("%s %@d\n", @n); }' -c "/bin/sh run.sh"
	case $(cat result) in
	skipped:*) atf_skip "$(sed 's/^skipped: //' result)" ;;
	esac
	grep -q '^passed' result || atf_fail "mount fixture: $(cat result)"
	for probe in mount anchor release unlink; do
		grep -Eq "^${probe} [1-9][0-9]*\$" fired ||
		    atf_fail "${probe} did not fire: $(cat fired)"
	done
}

atf_init_test_cases()
{
	atf_add_test_case lifecycle
}
