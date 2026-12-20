#
# SPDX-License-Identifier: BSD-2-Clause
#
# Copyright (c) 2026 Kory Heard
#
# Bootstrap and channel protocol tests for capsule + switchboard.
#
# These verify that capsule starts switchboard as its child, the channel
# channel protocol works, and bootstrap restart logic is sound.
#

. "$(atf_get_srcdir)/capd_test_harness.sh"

PATH="$(dirname "$(atf_get_srcdir)"):${PATH}"
export PATH

daemon_pid=
pidfile=
conffile=
sockpath=
logfile=
switchboard_bin=
switchboard_src=
disable_signal_shields=false
shield_helper=

prepare_paths()
{
	capd_paths_init
	pidfile=$CAPD_PIDFILE
	conffile=$CAPD_CONFIG
	sockpath=$CAPD_CAPSULE_SOCKET
	logfile=$CAPD_LOG
}

# Capsule opens these mandatory capability services during initialization,
# before a test-specific mock switchboard process is started.  Keep the complete
# prerequisite set in ATF metadata so Kyua loads it before each test body.
require_capsule_stack_kmods()
{
	capd_require_stack_kmods
}

build_mock_switchboard()
{
	switchboard_src=
	switchboard_bin="$(atf_get_srcdir)/capd_bootstrap_fixture"
	if [ ! -x "$switchboard_bin" ]; then
		atf_fail "bootstrap fixture not found: $switchboard_bin"
	fi
}

find_shield_helper()
{
	local candidate selected srcdir

	selected=$(atf_config_get capd_shield_helper "${CAPD_SHIELD_HELPER:-}")
	if atf_config_has capd_shield_helper || [ -n "$selected" ]; then
		[ -x "$selected" ] || atf_fail "selected shield helper is not executable: $selected"
		shield_helper=$selected
		return 0
	fi

	if [ -n "$shield_helper" ] && [ -x "$shield_helper" ]; then
		return 0
	fi
	srcdir=$(atf_get_srcdir)
	for candidate in \
	    "${srcdir}/mac_capability_shield_helper" \
	    "/usr/tests/sys/mac_capability/mac_capability_shield_helper" \
	    "$(command -v mac_capability_shield_helper 2>/dev/null)"
	do
		if [ -n "$candidate" ] && [ -x "$candidate" ]; then
			shield_helper=$candidate
			return 0
		fi
	done
	atf_fail "mac_capability_shield_helper is unavailable"
}
write_config()
{
	cat > "$conffile" <<EOF
pidfile = "$pidfile";
control_socket = "$sockpath";
control_socket_mode = "0700";
lookup_route_export = true;
service_manager = "$switchboard_bin";
EOF
	if $disable_signal_shields; then
		cat >> "$conffile" <<'EOF'
integrity {
    signal = false;
    sigkill = false;
    sigcont = false;
}
EOF
	fi
}

start_capsule()
{
	prepare_paths
	mkdir -p "$(pwd)/switchboard.d"
	write_config
	capd_find_guardian
	capd_launch_capsule
	daemon_pid=$("$capd_guardian_bin" ctl -s "$CAPD_GUARDIAN_SOCKET" status |
	    sed -n 's/^running pid=//p')
}

# Wait, on file events and without a deadline of its own (the case's ATF
# timeout bounds it), until a file exists and is not empty, or until the
# Capsule log contains a fixed string.
wait_for_file()
{
	"$(atf_get_srcdir)/capd_wait_file" "$1"
}

wait_for_log()
{
	"$(atf_get_srcdir)/capd_wait_file" "$logfile" "$1"
}

wait_for_authenticated_shutdown()
{
	if ! capd_wait_guardian_exit; then
		capd_dump_diagnostics
		atf_fail "Capsule did not exit after authenticated shutdown"
	fi
	capd_close_lease
	if [ -n "$capd_guardian_pid" ]; then
		wait "$capd_guardian_pid" 2>/dev/null ||
		    atf_fail "guardian reported an unclean Capsule shutdown"
		capd_guardian_pid=
	fi
	daemon_pid=
}

stop_capsule()
{
	local result

	capd_paths_init
	capd_find_guardian
	capd_stop_stack
	result=$?
	daemon_pid=
	return "$result"
}

cleanup_common()
{
	local cleanup_status

	cleanup_status=0
	# ATF invokes cleanup in a new process.  Exiting the body closes its
	# guardian lease, so the guardian may already be performing the intended
	# fail-safe shutdown when this graceful request races it.  Cleanup is
	# successful if the recovery pass proves that no stack remains; tests
	# concerned with graceful shutdown assert that behavior in their body.
	stop_capsule || true
	capd_cleanup_stack || cleanup_status=1
	rm -rf capsule.pid capsule.conf switchboard.d capsule.sock \
	    capsule.log mock_switchboard mock_switchboard.c mock-mode \
	    switchboard-started.out switchboard-ping-ok.out
	return "$cleanup_status"
}

# -------------------------------------------------------------------
# Test cases
# -------------------------------------------------------------------

atf_test_case bootstrap_starts_switchboard cleanup
bootstrap_starts_switchboard_head()
{
	atf_set "descr" "capsule starts switchboard as its child via pdfork"
	atf_set "require.user" "root"
	require_capsule_stack_kmods
}
bootstrap_starts_switchboard_body()
{
	build_mock_switchboard
	start_capsule

	if ! wait_for_file switchboard-started.out; then
		cat "$logfile" 2>/dev/null
		atf_fail "bootstrap fixture did not start"
	fi

	# Verify the channel fd was inherited.
	atf_check -s exit:0 -o match:"channel_fd=" grep "channel_fd=" switchboard-started.out

	# Verify capsule logged the start.
	atf_check -s exit:0 -o ignore grep "bootstrap: started switchboard" "$logfile"

	# Verify capsule is still healthy.
	capd_capsule_ctl "$sockpath" status | grep -q running ||
	    atf_fail "Capsule status request failed"
}
bootstrap_starts_switchboard_cleanup()
{
	cleanup_common
}

# R17 of the channel promotion (channel-ipc-promotion.md S0), inverted: until
# S4b Capsule held the system route's server end and handed it to every
# SwitchBoard start as fd 9, named by SWITCHBOARD_DISCOVERY_FD; until S7 it
# also delegated a mac_capability channel factory as fd 4, named by
# SWITCHBOARD_CHANNEL_SVC_FD.  The kernel's system route and chan_pair(2)
# replace both, so the start receives neither.
atf_test_case bootstrap_hands_discovery_fd cleanup
bootstrap_hands_discovery_fd_head()
{
	atf_set "descr" "SwitchBoard's start receives no discovery route and no channel factory: no fd 9, no mac_capability instance at fd 4, neither variable"
	atf_set "require.user" "root"
	require_capsule_stack_kmods
}
bootstrap_hands_discovery_fd_body()
{
	build_mock_switchboard
	start_capsule

	if ! wait_for_file switchboard-started.out; then
		cat "$logfile" 2>/dev/null
		atf_fail "bootstrap fixture did not start"
	fi
	atf_check -s exit:0 -o ignore grep -x "discovery_env=none" \
	    switchboard-started.out
	atf_check -s exit:0 -o ignore grep -x "discovery_fd9=none" \
	    switchboard-started.out
	atf_check -s exit:0 -o ignore grep -x "channel_svc_env=none" \
	    switchboard-started.out
	# fd 4 may be reused before the fixture's main(); what S7 removes is the
	# mac_capability channel service there (the fixture names it).
	cat switchboard-started.out
	atf_check -s exit:0 -o ignore grep -E "^channel_svc_fd4=(none|other)$" \
	    switchboard-started.out
	atf_check -s exit:1 \
	    grep "bootstrap: boot discovery channel created" "$logfile"
}
bootstrap_hands_discovery_fd_cleanup()
{
	cleanup_common
}

atf_test_case lookup_without_route cleanup
lookup_without_route_head()
{
	atf_set "descr" "CTL_OP_LOOKUP answers ENOENT, with no descriptor, while no route is held"
	atf_set "require.user" "root"
	require_capsule_stack_kmods
}
lookup_without_route_body()
{
	capd_find_lookup_exec
	prepare_paths
	mkdir -p "$(pwd)/switchboard.d"
	# No service manager: no SwitchBoard start, so no SwitchBoard hands a
	# route over (Capsule creates none of its own since channel S4b).
	cat > "$conffile" <<EOF
pidfile = "$pidfile";
control_socket = "$sockpath";
control_socket_mode = "0700";
lookup_route_export = true;
service_manager = "";
EOF
	capd_find_guardian
	capd_launch_capsule
	daemon_pid=$("$capd_guardian_bin" ctl -s "$CAPD_GUARDIAN_SOCKET" status |
	    sed -n 's/^running pid=//p')
	# A refusal that carried a descriptor would exit 76 (EX_PROTOCOL).
	atf_check -s exit:69 -e match:"No such file or directory" \
	    "$capd_lookup_exec_bin" -s "$sockpath" /usr/bin/true
	atf_check -s exit:0 -o ignore grep "control: lookup: no route held" "$logfile"
}
lookup_without_route_cleanup()
{
	cleanup_common
}

# Since channel S4b Capsule holds only the route its SwitchBoard hands over:
# the connector of that SwitchBoard's system listener (a SwitchBoard that is
# not the boot's cannot bind the system route).  capd_lookup_exec installs
# it (cap_process(2) SET accepts a connector only).
atf_test_case lookup_capsule_route cleanup
lookup_capsule_route_head()
{
	atf_set "descr" "CTL_OP_LOOKUP hands out the connector SwitchBoard sent, which installs as a route"
	atf_set "require.user" "root"
	require_capsule_stack_kmods
}
lookup_capsule_route_body()
{
	echo "route-then-sleep" > mock-mode
	build_mock_switchboard
	capd_find_lookup_exec
	start_capsule
	if ! wait_for_file switchboard-route.out; then
		cat "$logfile" 2>/dev/null
		atf_fail "bootstrap fixture did not hand its route over"
	fi
	atf_check -s exit:0 -o ignore grep -x handed switchboard-route.out
	atf_check -s exit:1 grep "bootstrap: boot discovery channel created" "$logfile"
	atf_check -s exit:0 -o empty -e empty \
	    "$capd_lookup_exec_bin" -s "$sockpath" /usr/bin/true
	atf_check -s exit:1 grep "control: lookup: no route held" "$logfile"
}
lookup_capsule_route_cleanup()
{
	cleanup_common
}

# Channel S7: CAPSULE_OP_CREATE_CHANNEL (opcode 4) is retired.  Before S7
# Capsule answered it with status 0 and a channel pair; SwitchBoard makes its
# pairs with chan_pair(2) since S3.  Now the opcode is an unknown operation:
# ENOTSUP (45, sys/errno.h), no descriptor, and Capsule goes on serving
# the channel.
atf_test_case create_channel_retired cleanup
create_channel_retired_head()
{
	atf_set "descr" "CAPSULE_OP_CREATE_CHANNEL answers ENOTSUP with no descriptor, and Capsule keeps serving"
	atf_set "require.user" "root"
	require_capsule_stack_kmods
}
create_channel_retired_body()
{
	echo "create-channel-then-sleep" > mock-mode
	build_mock_switchboard
	start_capsule
	if ! wait_for_file switchboard-retired.out; then
		cat "$logfile" 2>/dev/null
		atf_fail "bootstrap fixture did not report the retired operation"
	fi
	atf_check -s exit:0 -o ignore \
	    grep -x "status=45 fds=0 errno=0" \
	    switchboard-retired.out
	atf_check -s exit:0 -o ignore grep "capsule_proto: unknown op 4" \
	    "$logfile"
	capd_capsule_ctl "$sockpath" status | grep -q running ||
	    atf_fail "Capsule status request failed"
}
create_channel_retired_cleanup()
{
	rm -f mock-mode
	cleanup_common
}

atf_test_case bootstrap_channel_ping cleanup
bootstrap_channel_ping_head()
{
	atf_set "descr" "switchboard can ping capsule over the channel"
	atf_set "require.user" "root"
	require_capsule_stack_kmods
}
bootstrap_channel_ping_body()
{
	echo "ping-then-sleep" > mock-mode
	build_mock_switchboard
	start_capsule

	if ! wait_for_file switchboard-ping-ok.out; then
		cat "$logfile" 2>/dev/null
		atf_fail "bootstrap fixture did not start or ping failed"
	fi

	atf_check -s exit:0 -o match:"ok" cat switchboard-ping-ok.out
	capd_capsule_ctl "$sockpath" status | grep -q running ||
	    atf_fail "Capsule status request failed"
}
bootstrap_channel_ping_cleanup()
{
	rm -f mock-mode
	cleanup_common
}

atf_test_case capsule_manager_channel_not_inherited cleanup
capsule_manager_channel_not_inherited_head()
{
	atf_set "descr" "The manager channel answers the manager execution Capsule started, and no other: its fork child has no such descriptor (EBADF) and its next execution does not keep it (Capsule sees the channel end)"
	atf_set "require.user" "root"
	require_capsule_stack_kmods
}
capsule_manager_channel_not_inherited_body()
{
	# T0a pin (kernel-identity-and-coalitions.md 2.4, coordinator decision
	# 2026-11-27): bootstrap.c locks the delegated channel against fork and,
	# after the manager's exec, against exec (capsicum.h CAP_CLOFORK_LOCKED,
	# CAP_CLOEXEC_ONCE), so capsule_proto.c's first-sender check is never
	# reached by another process or execution.
	echo "channel-not-inherited" > mock-mode
	build_mock_switchboard
	echo "$switchboard_bin" > mock-self
	start_capsule

	if ! wait_for_file switchboard-pins.out; then
		cat "$logfile" 2>/dev/null
		atf_fail "bootstrap fixture did not report its answers"
	fi
	# 0: answered; 9: EBADF (no descriptor at that number in the child).
	atf_check -s exit:0 \
	    -o inline:"first=0\nfork_getfd=9\nfork_send=9\nafter=0\nsetfd=0\n" \
	    cat switchboard-pins.out
	# The manager then executes again: its channel closes either way (exec
	# or, on a failed exec, exit), which Capsule logs.
	wait_for_log "switchboard closed channel" ||
	    atf_fail "Capsule did not see the manager channel end"
	if [ -e switchboard-exec-failed.out ]; then
		cat switchboard-exec-failed.out
		atf_fail "the manager's next execution did not start: $(cat switchboard-exec-failed.out)"
	fi
	# The new execution held no channel: Capsule ends it as a lost manager.
	wait_for_log "switchboard killed by signal" ||
	    atf_fail "Capsule did not end the manager after its channel closed"
}
capsule_manager_channel_not_inherited_cleanup()
{
	rm -f mock-mode mock-self switchboard-pins.out \
	    switchboard-exec-failed.out
	cleanup_common
}

atf_test_case control_reload_reaches_switchboard cleanup
control_reload_reaches_switchboard_head()
{
	atf_set "descr" "authenticated Capsule reload is forwarded to switchboard"
	atf_set "require.user" "root"
	require_capsule_stack_kmods
	atf_set "timeout" "60"
}
control_reload_reaches_switchboard_body()
{
	echo "wait-for-reload" > mock-mode
	build_mock_switchboard
	start_capsule

	if ! wait_for_file switchboard-started.out; then
		cat "$logfile" 2>/dev/null
		atf_fail "switchboard did not start"
	fi
	capd_capsule_ctl "$sockpath" reload >/dev/null ||
	    atf_fail "Capsule reload request failed"
	if ! wait_for_file switchboard-reload.out; then
		cat "$logfile" 2>/dev/null
		atf_fail "switchboard did not receive the forwarded reload"
	fi
	atf_check -s exit:0 -o inline:'reloaded\n' cat switchboard-reload.out
}
control_reload_reaches_switchboard_cleanup()
{
	rm -f mock-mode switchboard-reload.out
	cleanup_common
}

atf_test_case bootstrap_channel_loss_kills_switchboard cleanup
bootstrap_channel_loss_kills_switchboard_head()
{
	atf_set "descr" "loss of the exclusive Capsule channel kills the switchboard instance"
	atf_set "require.user" "root"
	require_capsule_stack_kmods
	atf_set "timeout" "60"
}
bootstrap_channel_loss_kills_switchboard_body()
{
	echo "close-channel-then-sleep" > mock-mode
	build_mock_switchboard
	start_capsule

	if ! wait_for_file switchboard-started.out; then
		cat "$logfile" 2>/dev/null
		atf_fail "bootstrap fixture did not start"
	fi

	wait_for_log "switchboard killed by signal" ||
	    atf_fail "Capsule did not kill the switchboard instance"
	atf_check -s exit:0 -o ignore \
	    grep "switchboard closed channel" "$logfile"
	atf_check -s exit:0 -o ignore \
	    grep "switchboard killed by signal" "$logfile"
	stop_capsule
}
bootstrap_channel_loss_kills_switchboard_cleanup()
{
	rm -f mock-mode
	cleanup_common
}

# Every request SwitchBoard sends gets an answer, or the channel ends so that
# SwitchBoard sees ECONNRESET (SwitchBoard waits for replies with no
# deadline).  answered_case MODE EXPECTED: the fixture sends a request
# Capsule cannot serve, then a PING, and records both answers.
answered_case()
{
	echo "$1" > mock-mode
	build_mock_switchboard
	start_capsule
	if ! wait_for_file switchboard-answers.out; then
		cat "$logfile" 2>/dev/null
		atf_fail "Capsule did not answer the $1 request"
	fi
	atf_check -s exit:0 -o inline:"$2\n" cat switchboard-answers.out
	capd_capsule_ctl "$sockpath" status | grep -q running ||
	    atf_fail "Capsule status request failed"
}

atf_test_case channel_short_message_answered cleanup
channel_short_message_answered_head()
{
	atf_set "descr" "a message too short for an op is answered EINVAL, and the next request too"
	atf_set "require.user" "root"
	require_capsule_stack_kmods
	atf_set "timeout" "60"
}
channel_short_message_answered_body()
{
	answered_case short-then-ping "short status=22 ping=0"
}
channel_short_message_answered_cleanup()
{
	rm -f mock-mode switchboard-answers.out
	cleanup_common
}

atf_test_case channel_oversized_message_answered cleanup
channel_oversized_message_answered_head()
{
	atf_set "descr" "a message larger than any request is received whole and answered EMSGSIZE, and the next request too"
	atf_set "require.user" "root"
	require_capsule_stack_kmods
	atf_set "timeout" "60"
}
channel_oversized_message_answered_body()
{
	answered_case oversized-then-ping "oversized status=40 ping=0"
}
channel_oversized_message_answered_cleanup()
{
	rm -f mock-mode switchboard-answers.out
	cleanup_common
}

atf_test_case channel_extra_descriptors_answered cleanup
channel_extra_descriptors_answered_head()
{
	atf_set "descr" "a request with more descriptors than it takes is served (extras closed), and the next request too"
	atf_set "require.user" "root"
	require_capsule_stack_kmods
	atf_set "timeout" "60"
}
channel_extra_descriptors_answered_body()
{
	answered_case fds-then-ping "fds status=0 ping=0"
}
channel_extra_descriptors_answered_cleanup()
{
	rm -f mock-mode switchboard-answers.out
	cleanup_common
}

atf_test_case channel_unsendable_reply_ends_channel cleanup
channel_unsendable_reply_ends_channel_head()
{
	atf_set "descr" "a reply Capsule cannot queue, even status-only, ends the channel rather than leaving the request unanswered"
	atf_set "require.user" "root"
	require_capsule_stack_kmods
	atf_set "timeout" "180"
}
channel_unsendable_reply_ends_channel_body()
{
	echo "flood" > mock-mode
	build_mock_switchboard
	start_capsule
	if ! wait_for_file switchboard-answers.out; then
		cat "$logfile" 2>/dev/null
		atf_fail "the flood fixture did not start"
	fi
	wait_for_log "switchboard killed by signal" ||
	    atf_fail "waiting for the end of the channel failed"
	if ! grep -q "status-only reply failed.*ending the SwitchBoard channel" "$logfile" ||
	    ! grep -q "switchboard killed by signal" "$logfile"; then
		cat switchboard-answers.out "$logfile" >&2
		atf_fail "Capsule did not end the channel when it could not reply"
	fi
	stop_capsule
}
channel_unsendable_reply_ends_channel_cleanup()
{
	rm -f mock-mode switchboard-answers.out
	cleanup_common
}

atf_test_case wait_file_follows_replaced_file
wait_file_follows_replaced_file_head()
{
	atf_set "descr" "capd_wait_file follows a path whose file is replaced by a rename and written afterwards"
	atf_set "timeout" "60"
}
wait_file_follows_replaced_file_body()
{
	local pid

	echo old > target.out
	"$(atf_get_srcdir)/capd_wait_file" target.out wanted &
	pid=$!
	# Replace the file with an empty one, then write the text into the
	# replacement: a wait still watching the old file would never end.
	: > empty.tmp
	mv empty.tmp target.out
	echo wanted >> target.out
	wait "$pid" || atf_fail "capd_wait_file failed"
}

atf_test_case channel_end_resets_held_lookup cleanup
channel_end_resets_held_lookup_head()
{
	atf_set "descr" "a lookup SwitchBoard received but never answered ends with ECONNRESET when Capsule ends the channel and kills SwitchBoard"
	atf_set "require.user" "root"
	require_capsule_stack_kmods
	atf_set "timeout" "180"
}
channel_end_resets_held_lookup_body()
{
	local probe probe_pid

	probe="$(atf_get_srcdir)/../switchboard/service_probe"
	[ -x "$probe" ] || atf_fail "service_probe not found: $probe"
	echo "hold-lookup-then-flood" > mock-mode
	build_mock_switchboard
	capd_find_lookup_exec
	start_capsule
	wait_for_file switchboard-started.out ||
	    atf_fail "bootstrap fixture did not start"
	# The probe looks up on the route the SwitchBoard double handed Capsule
	# (its own line, connected through that connector); the double accepts
	# the line, receives the lookup and never answers it, then fills its
	# Capsule channel until Capsule cannot reply and kills it.
	"$capd_lookup_exec_bin" -s "$sockpath" "$probe" org.test.held \
	    > probe.out 2>&1 &
	probe_pid=$!
	wait_for_file switchboard-lookup-held.out ||
	    atf_fail "the double did not receive the lookup"
	wait_for_log "switchboard killed by signal" ||
	    atf_fail "waiting for the end of the channel failed"
	grep -q "status-only reply failed.*ending the SwitchBoard channel" \
	    "$logfile" || {
		cat "$logfile" >&2
		atf_fail "SwitchBoard was not killed by Capsule ending the channel"
	}
	# Without a deadline: the probe's wait must end now that the only
	# holder of its endpoint is dead (the ATF timeout bounds a hang).
	wait "$probe_pid" || true
	# 54: ECONNRESET.
	if ! grep -Eq "^FAIL org\.test\.held errno=54 " probe.out; then
		cat probe.out >&2
		atf_fail "the held lookup did not end with ECONNRESET"
	fi
	stop_capsule
}
channel_end_resets_held_lookup_cleanup()
{
	rm -f mock-mode probe.out switchboard-answers.out \
	    switchboard-lookup-held.out
	cleanup_common
}

atf_test_case bootstrap_ready_logged cleanup
bootstrap_ready_logged_head()
{
	atf_set "descr" "capsule logs when switchboard sends READY"
	atf_set "require.user" "root"
	require_capsule_stack_kmods
}
bootstrap_ready_logged_body()
{
	build_mock_switchboard
	start_capsule

	if ! wait_for_file switchboard-started.out; then
		cat "$logfile" 2>/dev/null
		atf_fail "bootstrap fixture did not start"
	fi

	if ! wait_for_log "capsule_proto: switchboard ready"; then
		cat "$logfile" 2>/dev/null
		atf_fail "capsule did not process switchboard READY"
	fi
}
bootstrap_ready_logged_cleanup()
{
	cleanup_common
}

atf_test_case bootstrap_restart_on_crash cleanup
bootstrap_restart_on_crash_head()
{
	atf_set "descr" "capsule restarts switchboard after it crashes"
	atf_set "require.user" "root"
	require_capsule_stack_kmods
}
bootstrap_restart_on_crash_body()
{
	echo "crash-immediately" > mock-mode
	build_mock_switchboard
	start_capsule

	# Wait for the restart log entry.
	if ! wait_for_log "scheduling restart"; then
		cat "$logfile" 2>/dev/null
		atf_fail "bootstrap restart not observed"
	fi

	# Verify capsule logged the exit.
	atf_check -s exit:0 -o ignore \
	    grep "bootstrap: switchboard exited" "$logfile"

	# Verify capsule is still alive.
	capd_capsule_ctl "$sockpath" status | grep -q running ||
	    atf_fail "Capsule status request failed"
}
bootstrap_restart_on_crash_cleanup()
{
	rm -f mock-mode
	cleanup_common
}

atf_test_case bootstrap_clean_shutdown cleanup
bootstrap_clean_shutdown_head()
{
	atf_set "descr" "shutdown stops switchboard before capsule exits"
	atf_set "require.user" "root"
	require_capsule_stack_kmods
}
bootstrap_clean_shutdown_body()
{
	build_mock_switchboard
	start_capsule

	if ! wait_for_file switchboard-started.out; then
		cat "$logfile" 2>/dev/null
		atf_fail "bootstrap fixture did not start"
	fi

	capd_capsule_ctl "$sockpath" shutdown >/dev/null ||
	    atf_fail "Capsule shutdown request failed"
	wait_for_authenticated_shutdown

	atf_check -s exit:0 -o ignore \
	    grep "bootstrap: stopping switchboard" "$logfile"
}
bootstrap_clean_shutdown_cleanup()
{
	cleanup_common
}

atf_test_case ambient_signals_denied_control_shutdown_allowed cleanup
ambient_signals_denied_control_shutdown_allowed_head()
{
	atf_set "descr" "foreign ambient signals are denied while control shutdown remains authorized"
	atf_set "require.user" "root"
	require_capsule_stack_kmods
	atf_set "timeout" "60"
}
ambient_signals_denied_control_shutdown_allowed_body()
{
	local operation signal_status

	disable_signal_shields=true
	build_mock_switchboard
	find_shield_helper
	start_capsule

	if ! wait_for_file switchboard-started.out; then
		cat "$logfile" 2>/dev/null
		atf_fail "switchboard did not start"
	fi

	# The build-time helper is exec'd from a vnode known to rotate the
	# image id (proved by cap_pro_exec_new_imageid).  A system
	# /bin/kill cannot be used as that proof: depending on its executable
	# vnode and mount policy, it may not present a distinct nonzero image id and
	# therefore is not a reliable foreign observer.  Exercise the general,
	# SIGKILL, and SIGCONT branches.
	for operation in signal0 signal sigkill sigcont; do
		"$shield_helper" "$operation" "$daemon_pid"
		signal_status=$?
		case "$signal_status" in
		0) ;;
		1)
			if [ "$operation" = sigcont ]; then
				atf_fail "foreign same-session SIGCONT bypassed MAC policy; install and boot a kernel containing the p_cansignal MAC veto"
			fi
			atf_fail "foreign ambient $operation unexpectedly reached Capsule"
			;;
		*)
			atf_fail "signal helper failed for $operation (status $signal_status)"
			;;
		esac
		capd_capsule_ctl "$sockpath" status | grep -q running ||
		    atf_fail "Capsule status request failed"
	done

	# Configuration cannot turn the mandatory shields back off.
	atf_check -s exit:0 -o ignore \
	    grep "integrity.signal=false ignored" "$logfile"
	atf_check -s exit:0 -o ignore \
	    grep "integrity.sigkill=false ignored" "$logfile"
	atf_check -s exit:0 -o ignore \
	    grep "integrity.sigcont=false ignored" "$logfile"

	# service(8) uses this authenticated control path, not kill(2).
	capd_capsule_ctl "$sockpath" shutdown | grep -q "shutdown initiated" ||
	    atf_fail "Capsule shutdown request failed"
	wait_for_authenticated_shutdown
	atf_check -s exit:0 test ! -e "$pidfile"
}
ambient_signals_denied_control_shutdown_allowed_cleanup()
{
	cleanup_common
}

atf_test_case bootstrap_no_service_manager cleanup
bootstrap_no_service_manager_head()
{
	# Daemon personality only: PID 1 rejects this configuration and enters
	# authenticated single-user with the reason (capsule(8)).
	atf_set "descr" "the daemon personality starts without a service_manager"
	atf_set "require.user" "root"
	require_capsule_stack_kmods
}
bootstrap_no_service_manager_body()
{
	if ! sh -c 'exec 3</dev/mac_capability' 2>/dev/null; then
		atf_skip "/dev/mac_capability not available"
	fi
	prepare_paths
	mkdir -p "$(pwd)/switchboard.d"

	# Config with empty service_manager.
	cat > "$conffile" <<EOF
pidfile = "$pidfile";
control_socket = "$sockpath";
control_socket_mode = "0700";
service_manager = "";
EOF

	capd_find_guardian
	capd_launch_capsule
	daemon_pid=$("$capd_guardian_bin" ctl -s "$CAPD_GUARDIAN_SOCKET" status |
	    sed -n 's/^running pid=//p')

	# Should log that no service_manager is configured.
	atf_check -s exit:0 -o ignore \
	    grep "no service_manager configured" "$logfile"

	# Daemon should still be healthy.
	capd_capsule_ctl "$sockpath" status | grep -q running ||
	    atf_fail "Capsule status request failed"
}
bootstrap_no_service_manager_cleanup()
{
	cleanup_common
}

atf_init_test_cases()
{
	atf_add_test_case bootstrap_starts_switchboard
	atf_add_test_case bootstrap_hands_discovery_fd
	atf_add_test_case bootstrap_channel_ping
	atf_add_test_case capsule_manager_channel_not_inherited
	atf_add_test_case channel_short_message_answered
	atf_add_test_case channel_oversized_message_answered
	atf_add_test_case channel_extra_descriptors_answered
	atf_add_test_case channel_unsendable_reply_ends_channel
	atf_add_test_case channel_end_resets_held_lookup
	atf_add_test_case wait_file_follows_replaced_file
	atf_add_test_case lookup_without_route
	atf_add_test_case lookup_capsule_route
	atf_add_test_case create_channel_retired
	atf_add_test_case control_reload_reaches_switchboard
	atf_add_test_case bootstrap_channel_loss_kills_switchboard
	atf_add_test_case bootstrap_ready_logged
	atf_add_test_case bootstrap_restart_on_crash
	atf_add_test_case bootstrap_clean_shutdown
	atf_add_test_case ambient_signals_denied_control_shutdown_allowed
	atf_add_test_case bootstrap_no_service_manager
}
