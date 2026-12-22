# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Kory Heard
atf_test_case pidfd
pidfd_head()
{
	atf_set "descr" "Linux pidfd_open/pidfd_send_signal/pidfd_getfd: exit readiness, signals, fd theft"
	atf_set "require.arch" "amd64"
	atf_set "require.progs" "clang"
	atf_set "require.kmods" "linux64"
	atf_set "timeout" "60"
}
pidfd_body()
{
	atf_check -s exit:0 -o empty -e empty clang --target=x86_64-linux-gnu \
	    -fuse-ld=lld -nostdlib -static -fno-stack-protector -fno-builtin \
	    -O2 -Wall -Wextra -Werror -o pidfd \
	    "$(atf_get_srcdir)/linux_pidfd.c"
	atf_check -s exit:0 -o empty -e empty ./pidfd
}
# The number of native processes the exit-hook case starts and reaps.
EXIT_HOOK_PROCS=200

# The linux64 malloc type's request count (vmstat -m "Req" of "linux").
linux_malloc_requests()
{
	vmstat -m | awk '$1 == "linux" && NF == 5 { print $4; found = 1 }
	    END { if (!found) exit 1 }'
}

atf_test_case exit_hook_pidfd_holders_only
exit_hook_pidfd_holders_only_head()
{
	atf_set "descr" "The linux64 process_exit hook queues an exit task only for a process that a Linux pidfd names: native processes exiting with no pidfd allocate nothing from M_LINUX"
	atf_set "require.kmods" "linux64"
}
exit_hook_pidfd_holders_only_body()
{
	before=$(linux_malloc_requests) ||
	    atf_fail "no linux malloc type in vmstat -m"
	i=0
	while [ $i -lt $EXIT_HOOK_PROCS ]; do
		/usr/bin/true || atf_fail "true exited non-zero"
		i=$((i + 1))
	done
	after=$(linux_malloc_requests) ||
	    atf_fail "no linux malloc type in vmstat -m"
	delta=$((after - before))
	[ $delta -eq 0 ] ||
	    atf_fail "$EXIT_HOOK_PROCS native exits made $delta M_LINUX allocations (an exit task each before the fix)"
}

atf_init_test_cases()
{
	atf_add_test_case pidfd
	atf_add_test_case exit_hook_pidfd_holders_only
}
