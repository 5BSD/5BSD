# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Kory Heard

# Build the Linux program as ./linux_perf_event.
build_linux_program()
{
	atf_check -s exit:0 -o empty -e empty clang --target=x86_64-linux-gnu \
	    -fuse-ld=lld -nostdlib -static -fno-stack-protector -fno-builtin \
	    -O2 -Wall -Wextra -Werror -o linux_perf_event \
	    "$(atf_get_srcdir)/linux_perf_event.c"
	atf_check -s exit:0 -o empty -e empty brandelf -t Linux linux_perf_event
}

atf_test_case perf_event
perf_event_head()
{
	atf_set "descr" "Linux perf_event_open software counters, fd lifecycle, and rejection contracts"
	atf_set "require.arch" "amd64"
	atf_set "require.progs" "clang ld.lld brandelf timeout"
	atf_set "require.kmods" "linux64"
	atf_set "timeout" "180"
}
perf_event_body()
{
	build_linux_program
	atf_check -s exit:0 -o save:perf-cases.txt -e empty ./linux_perf_event -l
	[ "$(wc -l <perf-cases.txt | tr -d ' ')" -eq 14 ] ||
	    atf_fail "missing perf_event cases"
	while read -r name; do
		timeout 30 ./linux_perf_event "$name" 2>stderr.txt
		rc=$?
		cat stderr.txt >&2
		[ "$rc" -eq 0 ] || atf_fail "$name: exit status $rc"
	done <perf-cases.txt
}

# A Linux ioctl never passes through kern_ioctl(), so the perf handler checks
# the descriptor's ioctl allowlist and the MAC policies itself.
atf_test_case perf_ioctl_limit
perf_ioctl_limit_head()
{
	atf_set "descr" "A perf event descriptor limited with cap_ioctls_limit(2) refuses every command outside the list, by Linux number, and leaves the event alone"
	atf_set "require.arch" "amd64"
	atf_set "require.progs" "clang ld.lld brandelf"
	atf_set "require.kmods" "linux64"
}
perf_ioctl_limit_body()
{
	build_linux_program
	atf_check -s exit:0 -o empty -e empty ./linux_perf_event ioctl_limit \
	    "$(atf_get_srcdir)/linux_perf_ioctl_limit" ./linux_perf_event
}

# A deny toggle of mac_test_hooks acts on every process, so the case is
# exclusive, keeps the toggle set for one program, and clears it in the
# cleanup too.
DENY_IOCTL=security.mac.test_hooks.deny.file_check_ioctl
EACCES=13

atf_test_case perf_ioctl_mac cleanup
perf_ioctl_mac_head()
{
	atf_set "descr" "A MAC policy that refuses ioctl(2) refuses the perf event commands"
	atf_set "require.arch" "amd64"
	atf_set "require.user" "root"
	atf_set "require.progs" "clang ld.lld brandelf"
	atf_set "require.kmods" "linux64 mac_test_hooks"
	atf_set "is.exclusive" "true"
}
perf_ioctl_mac_body()
{
	build_linux_program
	atf_check -s exit:0 -o empty -e empty \
	    ./linux_perf_event ioctl_policy_allowed
	atf_check -s exit:0 -o ignore -e empty sysctl ${DENY_IOCTL}=${EACCES}
	./linux_perf_event ioctl_policy_denied 2>denied.txt
	rc=$?
	atf_check -s exit:0 -o ignore -e empty sysctl ${DENY_IOCTL}=0
	cat denied.txt >&2
	[ "$rc" -eq 0 ] || atf_fail "ioctl_policy_denied: exit status $rc"
	atf_check -s exit:0 -o empty -e empty \
	    ./linux_perf_event ioctl_policy_allowed
}
perf_ioctl_mac_cleanup()
{
	sysctl ${DENY_IOCTL}=0 >/dev/null 2>&1 || true
}

atf_init_test_cases()
{
	atf_add_test_case perf_event
	atf_add_test_case perf_ioctl_limit
	atf_add_test_case perf_ioctl_mac
}
