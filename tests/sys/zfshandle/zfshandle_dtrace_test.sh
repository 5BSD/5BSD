#!/bin/sh
#
# SPDX-License-Identifier: BSD-2-Clause
#
# A successful anonymous mount must not emit a second op-entry.
# Run only on a disposable test system: the fixture creates a ZFS pool.

atf_test_case mount_operation_pairs
mount_operation_pairs_head()
{
	atf_set "descr" "TrustedZFS ioctl entry and return probes pair across an anonymous mount"
	atf_set "require.user" "root"
	atf_set "is.exclusive" "true"
}
mount_operation_pairs_body()
{
	[ -c /dev/zfs ] || atf_skip "ZFS is unavailable"
	dtrace -l -n 'trustedzfs:::op-entry' >/dev/null 2>dtrace.err ||
	    atf_fail "trustedzfs DTrace provider unavailable: $(cat dtrace.err)"
	mkdir work
	printf 'cd work\n%s -r ../result mount_dirfd_io\n' \
	    "$(atf_get_srcdir)/zfshandle_mount_test" > run.sh
	printf '%s -r ../cleanup mount_dirfd_io:cleanup\n' \
	    "$(atf_get_srcdir)/zfshandle_mount_test" >> run.sh
	atf_check -o save:fired -e ignore dtrace -q -n '
	    trustedzfs:::op-lock-wait, trustedzfs:::op-entry, trustedzfs:::op-return,
	    trustedzfs:::anon-mount /progenyof($target)/
	    { @n[probename] = count(); }
	    END { printa("%s %@d\n", @n); }' -c "/bin/sh run.sh"
	case $(cat result) in
	skipped:*) atf_skip "$(sed 's/^skipped: //' result)" ;;
	esac
	grep -q '^passed' result || atf_fail "mount fixture: $(cat result)"
	atf_check -o ignore grep -Eq '^anon-mount [1-9][0-9]*$' fired
	entries=$(awk '$1 == "op-entry" { print $2 }' fired)
	returns=$(awk '$1 == "op-return" { print $2 }' fired)
	waits=$(awk '$1 == "op-lock-wait" { print $2 }' fired)
	[ -n "$entries" ] && [ "$entries" = "$returns" ] &&
	    [ "$entries" = "$waits" ] ||
	    atf_fail "unpaired TrustedZFS operations: $(cat fired)"
}

atf_test_case capsicum_denial_script
capsicum_denial_script_head()
{
	atf_set "descr" "the TrustedZFS denial script reports Capsicum errno"
	atf_set "require.user" "root"
	atf_set "is.exclusive" "true"
}
capsicum_denial_script_body()
{
	[ -c /dev/zfs ] || atf_skip "ZFS is unavailable"
	[ -r /usr/share/dtrace/trustedzfs-denials ] ||
	    atf_fail "trustedzfs-denials is not installed"
	mkdir work
	printf 'cd work\n%s -r ../result ioctl_allowlist\n' \
	    "$(atf_get_srcdir)/zfshandle_security_test" > run.sh
	printf '%s -r ../cleanup ioctl_allowlist:cleanup\n' \
	    "$(atf_get_srcdir)/zfshandle_security_test" >> run.sh
	atf_check -o save:fired -e save:dtrace.err dtrace -q \
	    -s /usr/share/dtrace/trustedzfs-denials \
	    -n 'capsicum:::ioctl-deny, capsicum:::check-deny
	        /progenyof($target)/ {
	            printf("TARGET_DENY %s %d %d\n", probename, pid, arg5);
	        }' \
	    -c "/bin/sh run.sh"
	case $(cat result) in
	skipped:*) atf_skip "$(sed 's/^skipped: //' result)" ;;
	esac
	grep -q '^passed' result || atf_fail "allowlist fixture: $(cat result)"
	# The fixture generates both denial kinds in the same process.  Each
	# carries ENOTCAPABLE (93) at arg5 and the script must report both.
	awk '$1 == "TARGET_DENY" && $2 == "ioctl-deny" && $4 == 93 { ioctl[$3] = 1 }
	    $1 == "TARGET_DENY" && $2 == "check-deny" && $4 == 93 { check[$3] = 1 }
	    $2 == "capsicum" && $4 == "ioctl-deny" && $NF == "errno=93" { ri[$1] = 1 }
	    $2 == "capsicum" && $4 == "check-deny" && $NF == "errno=93" { rc[$1] = 1 }
	    END { for (pid in ioctl)
	        if (check[pid] && ri[pid] && rc[pid]) exit 0; exit 1 }' fired || {
		cat fired >&2
		atf_fail "both target denial kinds were not reported with ENOTCAPABLE"
	}
}

atf_init_test_cases()
{
	atf_add_test_case mount_operation_pairs
	atf_add_test_case capsicum_denial_script
}
