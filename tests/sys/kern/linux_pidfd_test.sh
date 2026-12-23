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

# The calls linux_pidfd_probes.c makes, one per run.
PROBE_ROWS="open_fails open getfd getfd_fails sig_refused sig_zero sig_sent"

atf_test_case probes_fire_once_per_event
probes_fire_once_per_event_head()
{
	atf_set "descr" "The pidfd SDT probes fire once for the event they name and never for a refused call: create for an opened pidfd, getfd for a copied descriptor, send for a delivered signal"
	atf_set "require.arch" "amd64"
	atf_set "require.progs" "clang dtrace"
	atf_set "require.kmods" "linux64 dtraceall"
	atf_set "require.user" "root"
}
probes_fire_once_per_event_body()
{
	atf_check -s exit:0 -o empty -e empty clang --target=x86_64-linux-gnu \
	    -fuse-ld=lld -nostdlib -static -fno-stack-protector -fno-builtin \
	    -O2 -Wall -Wextra -Werror -I"$(atf_get_srcdir)" -o probes \
	    "$(atf_get_srcdir)/linux_pidfd_probes.c"

	# Each row runs under its own name, so that execname tells them apart.
	{
		for row in $PROBE_ROWS; do
			cp probes "pp_${row}"
			echo "./pp_${row} ${row} || { echo ${row}: \$?; exit 1; }"
		done
		echo "echo all rows ran"
	} > rows.sh

	cat > probes.d <<'EOF'
#pragma D option quiet
linuxulator:pidfd:linux_pidfd_create:create,
linuxulator:pidfd:linux_pidfd_getfd:getfd,
linuxulator:pidfd:linux_pidfd_send_signal:send
/substr(execname, 0, 3) == "pp_"/
{
	@fired[execname, probename] = count();
}
END
{
	printa("%s %s %@d\n", @fired);
}
EOF
	# dtrace -c enables the probes before the script runs and ends with it.
	# It cannot start a static Linux program itself, and it splits its
	# argument on blanks only.
	atf_check -s exit:0 -o save:dtrace.out -e save:dtrace.err \
	    dtrace -s probes.d -o fired -c "/bin/sh ${PWD}/rows.sh"
	cat dtrace.err >&2
	atf_check -o inline:"all rows ran\n" cat dtrace.out
	atf_check -s exit:1 -o empty -e empty grep -i drop dtrace.err

	# open_fails has no line: nothing may fire for it.
	cat > expected <<'EOF'
pp_getfd create 1
pp_getfd getfd 1
pp_getfd_fails create 1
pp_open create 1
pp_sig_refused create 1
pp_sig_sent create 1
pp_sig_sent send 1
pp_sig_zero create 1
EOF
	atf_check -o file:expected sh -c "grep . fired | LC_ALL=C sort"
}

atf_init_test_cases()
{
	atf_add_test_case pidfd
	atf_add_test_case exit_hook_pidfd_holders_only
	atf_add_test_case probes_fire_once_per_event
}
