#
# SPDX-License-Identifier: BSD-2-Clause
#
# Copyright (c) 2026 Kory Heard
#
# Service lifecycle tests for switchboard.
#
# Ported from capsule_stress_test.sh and capsule_svc_test.sh for the
# two-daemon architecture (capsule + switchboard).  These tests verify
# restart policies, shutdown sequencing, credential dropping,
# environment contracts, and dependency ordering.
#

_helpers="$(dirname "$0")/test_helpers.sh"
if [ ! -f "$_helpers" ]; then
	_helpers="/usr/src/usr.sbin/switchboard/tests/test_helpers.sh"
fi
. "$_helpers"

assert_stack_alive()
{
	if ! capd_guardian_is_running; then
		cat "$logfile" 2>/dev/null
		atf_fail "capsule exited unexpectedly"
	fi
	capd_capsule_ctl "$sockpath" status | grep -q running ||
	    atf_fail "Capsule status request failed"
}

# Wait, on file events and with no deadline of its own, until FILE exists
# and is not empty, or contains TEXT (capd_wait_file); the case's ATF
# timeout bounds the wait.
svc_wait()
{
	"$(atf_get_srcdir)/capd_wait_file" "$@"
}

# The stack log's line number of the first match of a regular expression.
svc_log_line()
{
	grep -En "$1" "$logfile" | head -n 1 | cut -d: -f1
}

# Fail with the stack log on stderr.
fail_case()
{
	cat "$logfile" >&2 2>/dev/null
	atf_fail "$1"
}

# ===================================================================
# Restart policy: restart=never
# ===================================================================

atf_test_case restart_never_no_restart cleanup
restart_never_no_restart_head()
{
	atf_set "descr" "restart=never service stays stopped after exit"
	atf_set "require.user" "root"
	require_capsule_stack_kmods
}
restart_never_no_restart_body()
{
	capd_require_unit_issuer
	prepare_paths
	make_fixture_svc system exit0 'restart = "never";' \
	    lifecycle-exit "${WORK}/exit0.pid" 0

	start_stack
	if ! wait_for_file exit0.pid; then
		cat "$logfile" 2>/dev/null
		atf_fail "service did not start"
	fi
	sleep 1
	atf_check -s exit:0 -o ignore \
	    grep 'service [^ ]*exit0[^ ]*: exited status 0' "$logfile"
	atf_check -s not-exit:0 \
	    grep 'service [^ ]*exit0[^ ]*: restarting\|service [^ ]*exit0[^ ]*: scheduling restart' "$logfile"
	assert_stack_alive
}
restart_never_no_restart_cleanup()
{
	cleanup_common
}

# ===================================================================
# Restart policy: restart=on-failure ignores clean exit
# ===================================================================

atf_test_case restart_on_failure_ignores_clean cleanup
restart_on_failure_ignores_clean_head()
{
	atf_set "descr" "restart=on-failure does not restart on exit(0)"
	atf_set "require.user" "root"
	require_capsule_stack_kmods
}
restart_on_failure_ignores_clean_body()
{
	capd_require_unit_issuer
	prepare_paths
	make_fixture_svc system clean-exit 'restart = "on-failure";' \
	    lifecycle-exit "${WORK}/clean.pid" 0

	start_stack
	if ! wait_for_file clean.pid; then
		cat "$logfile" 2>/dev/null
		atf_fail "service did not start"
	fi
	sleep 1
	atf_check -s exit:0 -o ignore \
	    grep 'service [^ ]*clean-exit[^ ]*: exited status 0' "$logfile"
	atf_check -s not-exit:0 \
	    grep 'service [^ ]*clean-exit[^ ]*: restarting\|service [^ ]*clean-exit[^ ]*: scheduling restart' "$logfile"
	assert_stack_alive
}
restart_on_failure_ignores_clean_cleanup()
{
	cleanup_common
}

# ===================================================================
# Restart policy: restart=on-failure restarts on error
# ===================================================================

atf_test_case restart_on_failure_restarts_on_error cleanup
restart_on_failure_restarts_on_error_head()
{
	atf_set "descr" "restart=on-failure restarts after nonzero exit"
	atf_set "require.user" "root"
	require_capsule_stack_kmods
}
restart_on_failure_restarts_on_error_body()
{
	capd_require_unit_issuer
	prepare_paths
	make_fixture_svc system fail-once 'restart = "on-failure";' \
	    lifecycle-restart-once "${WORK}/fail-once.ran" \
	    "${WORK}/fail-once-restarted.pid" 1 pid

	start_stack
	if ! sh -c "i=0; while [ ! -s fail-once-restarted.pid ] && [ \$i -lt 200 ]; do i=\$((i + 1)); sleep 0.1; done; test -s fail-once-restarted.pid"; then
		cat "$logfile" 2>/dev/null
		atf_fail "service did not restart"
	fi
	atf_check -s exit:0 -o ignore \
	    grep 'service [^ ]*fail-once[^ ]*: exited status 1' "$logfile"
	assert_stack_alive
}
restart_on_failure_restarts_on_error_cleanup()
{
	if [ -f fail-once-restarted.pid ]; then
		kill "$(cat fail-once-restarted.pid)" 2>/dev/null || true
	fi
	cleanup_common
}

# ===================================================================
# Restart policy: restart=always restarts on clean exit
# ===================================================================

atf_test_case restart_always_restarts_clean cleanup
restart_always_restarts_clean_head()
{
	atf_set "descr" "restart=always restarts even after exit(0)"
	atf_set "require.user" "root"
	require_capsule_stack_kmods
}
restart_always_restarts_clean_body()
{
	capd_require_unit_issuer
	prepare_paths
	make_fixture_svc system exit0-always 'restart = "always";' \
	    lifecycle-restart-once "${WORK}/exit0-always.ran" \
	    "${WORK}/exit0-always-restarted.pid" 0 pid

	start_stack
	if ! sh -c "i=0; while [ ! -s exit0-always-restarted.pid ] && [ \$i -lt 200 ]; do i=\$((i + 1)); sleep 0.1; done; test -s exit0-always-restarted.pid"; then
		cat "$logfile" 2>/dev/null
		atf_fail "service did not restart"
	fi
	assert_stack_alive
}
restart_always_restarts_clean_cleanup()
{
	if [ -f exit0-always-restarted.pid ]; then
		kill "$(cat exit0-always-restarted.pid)" 2>/dev/null || true
	fi
	cleanup_common
}

# ===================================================================
# Circuit breaker: fast-crashing service gets disabled
# ===================================================================

atf_test_case circuit_breaker_disables cleanup
circuit_breaker_disables_head()
{
	atf_set "descr" "crashing restart=always service is disabled by circuit breaker"
	atf_set "require.user" "root"
	require_capsule_stack_kmods
}
circuit_breaker_disables_body()
{
	capd_require_unit_issuer
	prepare_paths
	make_fixture_svc system crash 'restart = "always"; max_failures = 3;' \
	    lifecycle-exit "${WORK}/crash.pid" 1

	start_stack
	if ! sh -c "i=0; while ! grep -q 'service [^ ]*crash[^ ]*: started pid' '$logfile' && [ \$i -lt 50 ]; do i=\$((i + 1)); sleep 0.1; done; grep -q 'service [^ ]*crash[^ ]*: started pid' '$logfile'"; then
		cat "$logfile" 2>/dev/null
		atf_fail "service did not start"
	fi
	atf_check -s exit:0 -o ignore sh -c \
	    "i=0; while ! grep -q 'service [^ ]*crash[^ ]*: failed .* disabling' '$logfile' && [ \$i -lt 1800 ]; do i=\$((i + 1)); sleep 0.1; done; grep -q 'service [^ ]*crash[^ ]*: failed .* disabling' '$logfile'"
	assert_stack_alive
}
circuit_breaker_disables_cleanup()
{
	cleanup_common
}

# ===================================================================
# Circuit breaker: a disabled unit stays down until an operator starts it
# ===================================================================

atf_test_case disabled_unit_stays_down cleanup
disabled_unit_stays_down_head()
{
	atf_set "descr" "a unit the circuit breaker disabled shows as disabled, its activation timer does not relaunch it, and an operator start does"
	atf_set "require.user" "root"
	atf_set "timeout" "300"
	require_capsule_stack_kmods
}
disabled_unit_stays_down_body()
{
	local starts

	use_private_control
	prepare_paths
	# Crashes at once; its one-second timer keeps creating demand.
	make_fixture_svc system org.test.crashy.unit \
	    'restart = "always"; max_failures = 3;
activation { boot = true; timer = { interval = 1; } }' \
	    lifecycle-exit "${WORK}/crashy.pid" 1 >/dev/null
	start_stack
	svc_wait "$logfile" " times, disabling" ||
	    fail_case "the circuit breaker did not trip"
	starts=$(grep -c 'service org\.test\.crashy\.unit/unit: started pid' "$logfile")
	atf_check -s exit:0 -o match:"org\.test\.crashy\.unit/unit +stopped +disabled" \
	    "$SWITCHBOARDCTL" status

	# The next timer fire after the disable is refused, and launches nothing.
	svc_wait "$logfile" \
	    "activation: timer launch of 'org.test.crashy.unit/unit' failed" ||
	    fail_case "the timer's demand was not refused"
	[ "$(grep -c 'service org\.test\.crashy\.unit/unit: started pid' "$logfile")" -eq "$starts" ] ||
	    fail_case "the timer relaunched the disabled unit"

	# An operator start clears it.
	rm -f crashy.pid
	atf_check -s exit:0 -o match:"starting" \
	    "$SWITCHBOARDCTL" start "org.test.crashy.unit/unit"
	svc_wait crashy.pid || fail_case "the operator start did not launch the unit"
	assert_stack_alive
}
disabled_unit_stays_down_cleanup()
{
	cleanup_common
	rm -f crashy.pid
}

atf_test_case disabled_socket_unit_stays_quiet cleanup
disabled_socket_unit_stays_quiet_head()
{
	atf_set "descr" "a connection to a disabled socket-activated unit is refused once; the listener does not keep firing"
	atf_set "require.user" "root"
	atf_set "timeout" "300"
	require_capsule_stack_kmods
}
disabled_socket_unit_stays_quiet_body()
{
	local n

	use_private_control
	prepare_paths
	# Crashes at once until the circuit breaker disables it.
	make_fixture_svc system org.test.sock.unit \
	    "restart = \"always\"; max_failures = 2;
activation { boot = true; socket = { name = \"l\"; listen = \"unix:${WORK}/sock.unit\"; } }" \
	    lifecycle-exit "${WORK}/sock.pid" 1 >/dev/null
	start_stack
	svc_wait "$logfile" " times, disabling" ||
	    fail_case "the circuit breaker did not trip"

	# A client connects and is never accepted: the listener stays readable.
	nc -U -d "${WORK}/sock.unit" >/dev/null 2>&1 &
	echo $! > nc.pid
	svc_wait "$logfile" "activation: socket " ||
	    fail_case "the connection created no demand"
	# Each control request is answered after everything queued before it:
	# a listener that fired on every pass would have logged again by the
	# second answer.
	"$SWITCHBOARDCTL" reload >/dev/null || fail_case "reload failed"
	"$SWITCHBOARDCTL" reload >/dev/null || fail_case "reload failed"
	n=$(grep -c "activation: socket .*'org\.test\.sock\.unit/unit'" "$logfile")
	[ "$n" -eq 1 ] ||
	    fail_case "one pending connection created demand $n times"
	grep -q "activation: socket launch of 'org.test.sock.unit/unit' failed" \
	    "$logfile" || fail_case "the disabled unit was not refused"
	assert_stack_alive
}
disabled_socket_unit_stays_quiet_cleanup()
{
	[ ! -f nc.pid ] || kill "$(cat nc.pid)" 2>/dev/null || true
	cleanup_common
	rm -f nc.pid sock.pid
}

# ===================================================================
# Shutdown: SIGTERM-ignoring service gets SIGKILL after timeout
# ===================================================================

atf_test_case shutdown_kills_sigterm_ignorer cleanup
shutdown_kills_sigterm_ignorer_head()
{
	atf_set "descr" "shutdown kills a service that ignores SIGTERM"
	atf_set "require.user" "root"
	require_capsule_stack_kmods
}
shutdown_kills_sigterm_ignorer_body()
{
	capd_require_unit_issuer
	local svc_pid

	prepare_paths
	make_fixture_svc system ignore-term 'stop_timeout = 1;' \
	    lifecycle-ignore-term "${WORK}/ignore-term.pid"

	start_stack
	if ! wait_for_file ignore-term.pid; then
		cat "$logfile" 2>/dev/null
		atf_fail "service did not start"
	fi
	svc_pid=$(cat ignore-term.pid)

	capd_capsule_ctl "$sockpath" shutdown >/dev/null ||
	    atf_fail "Capsule shutdown request failed"
	wait "$daemon_pid" 2>/dev/null || true
	daemon_pid=
	wait_for_pid_exit "$svc_pid" || {
		cat "$logfile" 2>/dev/null
		atf_fail "SIGTERM-ignoring service survived shutdown"
	}
}
shutdown_kills_sigterm_ignorer_cleanup()
{
	if [ -f ignore-term.pid ]; then
		kill -KILL "$(cat ignore-term.pid)" 2>/dev/null || true
	fi
	cleanup_common
}

# ===================================================================
# Shutdown: the drain waits for each unit's stop, however busy
# ===================================================================

atf_test_case shutdown_drain_waits_under_load cleanup
shutdown_drain_waits_under_load_head()
{
	atf_set "descr" "the shutdown drain waits for a quiescing unit to stop while that unit sends SwitchBoard many requests"
	atf_set "require.user" "root"
	atf_set "timeout" "300"
	require_capsule_stack_kmods
}
shutdown_drain_waits_under_load_body()
{
	capd_require_unit_issuer
	local svc_pid

	prepare_paths
	# Asked to quiesce, the unit sends 700 requests, one at a time and so
	# at least one SwitchBoard event each: more than the 600 event
	# iterations that bounded the drain.  Then it acknowledges and exits 0.
	make_fixture_svc system org.test.flood.unit \
	    'activation { boot = true; ipc = ["org.test.flood.svc"]; }' \
	    lifecycle-quiesce-flood org.test.flood.svc "${WORK}/flood.ready" \
	    "${WORK}/flood.done" 700 >/dev/null

	start_stack
	svc_wait flood.ready || fail_case "service did not start"
	svc_pid=$(sed -n 's/^ready pid=//p' flood.ready)
	[ -n "$svc_pid" ] || fail_case "service recorded no pid"

	capd_capsule_ctl "$sockpath" shutdown >/dev/null ||
	    atf_fail "Capsule shutdown request failed"
	wait "$daemon_pid" 2>/dev/null || true
	daemon_pid=
	pwait "$svc_pid" 2>/dev/null || true
	# How far the unit got (rewritten after each heartbeat), and when
	# SwitchBoard gave up on it, for a run that fails.
	echo "progress: $(cat flood.done.progress 2>/dev/null)"
	grep -E "flood|stop timeout|SIGKILL|drain" "$logfile" 2>/dev/null | tail -20
	[ -s flood.done ] ||
	    fail_case "SwitchBoard finished its drain before the unit stopped"
	cat flood.done
	grep -Eq 'service org\.test\.flood\.unit[^ ]*: exited status 0' \
	    "$logfile" || fail_case "the unit did not exit by itself"
}
shutdown_drain_waits_under_load_cleanup()
{
	if [ -f flood.ready ]; then
		kill -KILL "$(sed -n 's/^ready pid=//p' flood.ready)" \
		    2>/dev/null || true
	fi
	cleanup_common
	rm -f flood.ready flood.done flood.done.progress
}

# ===================================================================
# Shutdown: child subtree is cleaned up
# ===================================================================

atf_test_case shutdown_kills_subtree cleanup
shutdown_kills_subtree_head()
{
	atf_set "descr" "shutdown cleans up child processes spawned by a service"
	atf_set "require.user" "root"
	require_capsule_stack_kmods
}
shutdown_kills_subtree_body()
{
	capd_require_unit_issuer
	local child_pid

	prepare_paths
	make_fixture_svc system subtree 'stop_timeout = 1;' \
	    lifecycle-subtree "${WORK}/subtree-parent.pid" \
	    "${WORK}/subtree-child.pid"

	start_stack
	if ! wait_for_file subtree-child.pid; then
		cat "$logfile" 2>/dev/null
		atf_fail "service did not start"
	fi
	child_pid=$(cat subtree-child.pid)

	capd_capsule_ctl "$sockpath" shutdown >/dev/null ||
	    atf_fail "Capsule shutdown request failed"
	wait "$daemon_pid" 2>/dev/null || true
	daemon_pid=
	wait_for_pid_exit "$child_pid" || {
		cat "$logfile" 2>/dev/null
		atf_fail "service child survived shutdown"
	}
	wait_for_pid_exit "$(cat subtree-parent.pid)" || {
		cat "$logfile" 2>/dev/null
		atf_fail "service parent survived shutdown"
	}
}
shutdown_kills_subtree_cleanup()
{
	if [ -f subtree-child.pid ]; then
		kill -KILL "$(cat subtree-child.pid)" 2>/dev/null || true
	fi
	if [ -f subtree-parent.pid ]; then
		kill -KILL "$(cat subtree-parent.pid)" 2>/dev/null || true
	fi
	cleanup_common
}

# ===================================================================
# Managed quiesce: admission closes before the provider acknowledges drain
# ===================================================================

atf_test_case managed_quiesce_roundtrip cleanup
managed_quiesce_roundtrip_head()
{
	atf_set "descr" "switchboard requests managed quiesce and waits for the provider result before termination"
	atf_set "require.user" "root"
	require_capsule_stack_kmods
}
managed_quiesce_roundtrip_body()
{
	use_private_control
	find_capd_service_fixture
	prepare_paths
	make_svc_bin system org.test.quiesce \
	    "activation { boot = true; ipc = [\"org.test.quiesce\"]; }
stop_timeout = 5;
arguments = [\"quiesce\", \"org.test.quiesce\", \"$(pwd)/quiesce.ready\", \"$(pwd)/quiesce.result\"];" \
	    "$capd_service_fixture"
	write_config
	start_stack
	wait_for_file quiesce.ready || atf_fail "quiesce provider did not become ready"
	atf_check -s exit:0 -o match:"stopping" \
	    "$SWITCHBOARDCTL" stop org.test.quiesce/quiesce
	wait_for_file quiesce.result || {
		cat "$logfile" 2>/dev/null
		atf_fail "provider did not complete managed quiesce"
	}
	atf_check -s exit:0 -o inline:"admission=closed
result=complete
" cat quiesce.result
	atf_check -s exit:0 -o ignore grep "service org.test.quiesce/quiesce: stopping" "$logfile"
	assert_stack_alive
}
managed_quiesce_roundtrip_cleanup()
{
	cleanup_common
	rm -f quiesce.ready quiesce.result
}

# ===================================================================
# Private worker channels: explicit, linear authority handoff
# ===================================================================

atf_test_case private_worker_channel cleanup
private_worker_channel_head()
{
	atf_set "descr" "libservice creates a private worker channel whose endpoints survive only the intended fork and cannot be delegated"
	atf_set "require.user" "root"
	require_capsule_stack_kmods
}
private_worker_channel_body()
{
	capd_require_unit_issuer
	find_capd_service_fixture
	prepare_paths
	make_svc_bin system worker-channel \
	    'restart = "never"; arguments = ["worker-channel", "worker-channel.out"];' \
	    "$capd_service_fixture"
	write_config
	start_stack
	if ! wait_for_file worker-channel.out; then
		cat "$logfile" 2>/dev/null
		atf_fail "worker-channel fixture did not complete"
	fi
	atf_check -s exit:0 -o inline:"pair=private
provider_in_child=closed
worker_in_child=open
transfer=none
payload=worker
" cat worker-channel.out
	assert_stack_alive
}
private_worker_channel_cleanup()
{
	cleanup_common
	rm -f worker-channel.out
}

# ===================================================================
# Service environment is minimal
# ===================================================================

atf_test_case service_environment_minimal cleanup
service_environment_minimal_head()
{
	atf_set "descr" "service child receives minimal environment"
	atf_set "require.user" "root"
	require_capsule_stack_kmods
}
service_environment_minimal_body()
{
	capd_require_unit_issuer
	prepare_paths
	make_fixture_svc system env-probe '' \
	    lifecycle-environment "${WORK}/env-probe.out"

	export SHOULD_NOT_LEAK=secret
	# Account time restrictions must not inherit the launcher's timezone.
	export TZ=UTC+11
	export TZDIR="${WORK}/untrusted-zoneinfo"
	start_stack
	unset SHOULD_NOT_LEAK TZ TZDIR
	if ! wait_for_file env-probe.out; then
		cat "$logfile" 2>/dev/null
		atf_fail "service did not start"
	fi

	atf_check -s exit:0 -o match:"^PATH=/sbin:/bin:/usr/sbin:/usr/bin$" \
	    grep "^PATH=" env-probe.out
	atf_check -s exit:0 -o match:"^SERVICE_BOOTSTRAP_FD=5$" \
	    grep "^SERVICE_BOOTSTRAP_FD=" env-probe.out
	atf_check -s not-exit:0 grep "^CAPSULE_" env-probe.out
	atf_check -s not-exit:0 grep "^SWITCHBOARD_COMPONENT_FDS=" env-probe.out
	atf_check -s not-exit:0 grep "SHOULD_NOT_LEAK" env-probe.out
	atf_check -s not-exit:0 grep "^TZ=" env-probe.out
	atf_check -s not-exit:0 grep "^TZDIR=" env-probe.out
	assert_stack_alive
}
service_environment_minimal_cleanup()
{
	cleanup_common
}

# ===================================================================
# Descriptor limits: switchboard raises the inherited ceiling
# ===================================================================

atf_test_case service_descriptor_limit_inheritance cleanup
service_descriptor_limit_inheritance_head()
{
	atf_set "descr" \
	    "switchboard raises its descriptor limit; children inherit it and may lower it"
	atf_set "require.user" "root"
	require_capsule_stack_kmods
}
service_descriptor_limit_inheritance_body()
{
	use_private_control
	prepare_paths
	make_fixture_svc system fd-limit '' \
	    lifecycle-rlimit "${WORK}/fd-limit.out"

	start_stack
	if ! wait_for_file fd-limit.out; then
		cat "$logfile" 2>/dev/null
		atf_fail "service did not report its descriptor limits"
	fi
	i=0
	while [ "$(wc -l < fd-limit.out)" -lt 2 ] && [ "$i" -lt 100 ]; do
		i=$((i + 1))
		sleep 0.1
	done
	[ "$(wc -l < fd-limit.out)" -eq 2 ] ||
	    atf_fail "service did not finish reporting descriptor limits"
	atf_check -s exit:0 -o save:fd-status.out \
	    "$SWITCHBOARDCTL" status

	inherited=$(sed -n '1p' fd-limit.out)
	lowered=$(sed -n '2p' fd-limit.out)
	reported=$(sed -n \
	    's/.*fd-budget: soft=\([0-9][0-9]*\).*/\1/p' fd-status.out)
	kernel_max=$(sysctl -n kern.maxfilesperproc)

	[ -n "$reported" ] || atf_fail "status omitted descriptor budget"
	[ "$inherited" = "$reported" ] ||
	    atf_fail "child inherited $inherited descriptors; switchboard reports $reported"
	[ "$inherited" -ge "$kernel_max" ] ||
	    atf_fail "switchboard limit $inherited is below kernel maximum $kernel_max"
	[ "$lowered" = 256 ] ||
	    atf_fail "child could not lower its soft descriptor limit: $lowered"
	assert_stack_alive
}
service_descriptor_limit_inheritance_cleanup()
{
	cleanup_common
	rm -f fd-status.out
}

# ===================================================================
# Credential dropping: user= runs as that user
# ===================================================================

atf_test_case service_runs_as_user cleanup
service_runs_as_user_head()
{
	atf_set "descr" "service with user= runs as that user"
	atf_set "require.user" "root"
	require_capsule_stack_kmods
}
service_runs_as_user_body()
{
	capd_require_unit_issuer
	prepare_paths
	make_fixture_svc system whoami 'user = "nobody"; group = "nogroup";' \
	    lifecycle-identity "${WORK}/whoami-svc.out"
	touch whoami-svc.out
	chmod 666 whoami-svc.out

	start_stack
	if ! sh -c "i=0; while [ ! -s whoami-svc.out ] && [ \$i -lt 100 ]; do i=\$((i + 1)); sleep 0.1; done; test -s whoami-svc.out"; then
		cat "$logfile" 2>/dev/null
		atf_fail "service did not write output"
	fi
	expected_uid=$(id -u nobody)
	expected_gid=$(pw groupshow nogroup | cut -d: -f3)
	[ "$(head -1 whoami-svc.out)" = "$expected_uid" ] ||
	    atf_fail "service did not run as nobody"
	[ "$(tail -1 whoami-svc.out)" = "$expected_gid" ] ||
	    atf_fail "service did not run with group nogroup"
	assert_stack_alive
}
service_runs_as_user_cleanup()
{
	cleanup_common
}

# ===================================================================
# Authenticated reload: new manifests are forwarded to switchboard
# ===================================================================

atf_test_case control_reload cleanup
control_reload_head()
{
	atf_set "descr" "Capsule control reload triggers manifest reload in switchboard"
	atf_set "require.user" "root"
	require_capsule_stack_kmods
}
control_reload_body()
{
	capd_require_unit_issuer
	start_stack

	# Add a new bundle after startup.
	make_fixture_svc system new-svc '' \
	    lifecycle-hold "${WORK}/new-svc.pid" - running

	# Use Capsule's authenticated control endpoint; ambient SIGHUP is shielded.
	reload_stack

	if ! wait_for_file new-svc.pid; then
		cat "$logfile" 2>/dev/null
		atf_fail "new service did not start after reload"
	fi
	assert_stack_alive
}
control_reload_cleanup()
{
	if [ -f new-svc.pid ]; then
		kill "$(cat new-svc.pid)" 2>/dev/null || true
	fi
	cleanup_common
}

# ===================================================================
# Restart backoff: fast-crashing service gets delayed restart
# ===================================================================

atf_test_case restart_backoff cleanup
restart_backoff_head()
{
	atf_set "descr" "fast-crashing service gets delayed restart (backoff)"
	atf_set "require.user" "root"
	require_capsule_stack_kmods
}
restart_backoff_body()
{
	capd_require_unit_issuer
	prepare_paths
	make_fixture_svc system fastcrash 'restart = "always";' \
	    lifecycle-exit "${WORK}/fastcrash.pid" 1

	start_stack
	if ! sh -c "i=0; while ! grep -q 'service [^ ]*fastcrash[^ ]*: started pid' '$logfile' && [ \$i -lt 50 ]; do i=\$((i + 1)); sleep 0.1; done; grep -q 'service [^ ]*fastcrash[^ ]*: started pid' '$logfile'"; then
		cat "$logfile" 2>/dev/null
		atf_fail "service did not start"
	fi
	atf_check -s exit:0 -o ignore sh -c \
	    "i=0; while ! grep -q 'scheduling restart' '$logfile' && [ \$i -lt 100 ]; do i=\$((i + 1)); sleep 0.1; done; grep -q 'scheduling restart' '$logfile'"
	assert_stack_alive
}
restart_backoff_cleanup()
{
	cleanup_common
}

# ===================================================================
# Explicit withdrawal: a ready provider withdraws one claimed name
# ===================================================================

atf_test_case svc_unregister_explicit cleanup
svc_unregister_explicit_head()
{
	atf_set "descr" "a ready provider can explicitly withdraw one claimed name via SVC_OP_NAME_WITHDRAW"
	atf_set "require.user" "root"
	require_capsule_stack_kmods
}
svc_unregister_explicit_body()
{
	capd_require_unit_issuer
	find_capd_service_fixture

	find_switchboard
	prepare_paths
	make_svc_bin system org.test.unreg.svc \
	    "activation { boot = true; ipc = [\"org.test.unreg.svc\"]; }
arguments = [\"unregister\", \"org.test.unreg.svc\", \"$(pwd)/unreg-register.out\", \"$(pwd)/unreg-result.out\"];" \
	    "$capd_service_fixture"
	write_config

	start_stack
	if ! wait_for_file unreg-register.out; then
		cat "$logfile" 2>/dev/null
		atf_fail "service did not register"
	fi
	atf_check -s exit:0 -o match:"register_status=0" \
	    cat unreg-register.out

	if ! wait_for_file unreg-result.out; then
		cat "$logfile" 2>/dev/null
		atf_fail "service did not unregister"
	fi
	atf_check -s exit:0 -o match:"unregister_status=0" \
	    cat unreg-result.out

	# Verify switchboard logged the explicit lifecycle transition.
	atf_check -s exit:0 -o ignore \
	    grep "org.test.unreg.svc.*withdrawn\|withdrawn.*org.test.unreg.svc" "$logfile"
	assert_stack_alive
}
svc_unregister_explicit_cleanup()
{
	cleanup_common
	rm -f unreg_svc unreg_svc.c unreg-register.out unreg-result.out
}

# ===================================================================
# Claim protocol state machine
# ===================================================================

atf_test_case svc_name_claim_state_machine cleanup
svc_name_claim_state_machine_head()
{
	atf_set "descr" \
	    "name claims enforce manifest authority, duplicate state, withdrawal, and re-claim before READY"
	atf_set "require.user" "root"
	require_capsule_stack_kmods
}
svc_name_claim_state_machine_body()
{
	capd_require_unit_issuer
	find_capd_service_fixture

	prepare_paths
	make_svc_bin system org.test.claim.svc \
	    "activation { boot = true; ipc = [\"org.test.claim.svc\"]; }
arguments = [\"claim-protocol\", \"org.test.claim.svc\", \"$(pwd)/claim-state.out\"];" \
	    "$capd_service_fixture"
	write_config

	start_stack
	if ! wait_for_file claim-state.out; then
		cat "$logfile" 2>/dev/null
		atf_fail "claim protocol fixture did not complete"
	fi
	atf_check -s exit:0 -o inline:"unauthorized=EACCES
first=ok
duplicate=EALREADY
withdraw=ok
repeated_withdraw=ENOENT
reclaim=ok
" cat claim-state.out
	assert_stack_alive
}
svc_name_claim_state_machine_cleanup()
{
	cleanup_common
	rm -f claim_svc claim_svc.c claim-state.out
}

# ===================================================================
# Withdrawal races an in-flight activation
# ===================================================================

atf_test_case svc_withdraw_cancels_activation cleanup
svc_withdraw_cancels_activation_head()
{
	atf_set "descr" \
	    "withdrawing an activating name fails queued lookups and rejects the late result"
	atf_set "require.user" "root"
	require_capsule_stack_kmods
}
svc_withdraw_cancels_activation_body()
{
	capd_require_unit_issuer
	local client_bundle i

	find_capd_service_fixture
	prepare_paths
	make_svc_bin system org.test.cancel.svc \
	    "activation { boot = true; ipc = [\"org.test.cancel.svc\"]; }
arguments = [\"cancel-activation\", \"org.test.cancel.svc\",
    \"$(pwd)/cancel-provider.ready\", \"$(pwd)/cancel-provider.trigger\",
    \"$(pwd)/cancel-provider.result\"];" \
	    "$capd_service_fixture"
	# compat-lookup reads "<flattened-runtime-label>.target"; the runtime
	# label is org.test.cancel-client/cancel-client.
	printf '%s\n' "org.test.cancel.svc" > \
	    org.test.cancel-client.cancel-client.target
	client_bundle=$(make_svc_bin system cancel-client \
	    'restart = "never"; arguments = ["compat-lookup"];' \
	    "$capd_service_fixture")
	sed -i '' -e 's/ipc = \[[^]]*\]; //' -e 's/arguments = \["compat-ready", "[^"]*"\];/arguments = ["compat-ready"];/' \
	    "${client_bundle}/Units/cancel-client.unit/Unit.ucl"
	write_config

	start_stack
	wait_for_file cancel-provider.ready ||
	    atf_fail "provider did not complete check-in"
	i=0
	while ! grep -q "activation of endpoint 'org.test.cancel.svc' requested" \
	    "$logfile" 2>/dev/null && [ "$i" -lt 100 ]; do
		i=$((i + 1))
		sleep 0.1
	done
	if [ "$i" -ge 100 ]; then
		cat "$logfile" 2>/dev/null
		atf_fail "lookup did not trigger endpoint activation"
	fi
	touch cancel-provider.trigger
	wait_for_file cancel-provider.result ||
	    atf_fail "provider did not report activation cancellation"
	wait_for_file org.test.cancel-client.cancel-client.result ||
	    atf_fail "queued client did not receive cancellation"
	atf_check -s exit:0 -o inline:"withdraw=ok
pending=ECANCELED
late_result=EPROTO
" cat cancel-provider.result
	atf_check -s exit:0 -o match:'^rc=1$' cat org.test.cancel-client.cancel-client.result
	atf_check -s exit:0 -o ignore \
	    grep "activation of endpoint 'org.test.cancel.svc'.*Operation canceled" \
	    "$logfile"
	assert_stack_alive
}
svc_withdraw_cancels_activation_cleanup()
{
	cleanup_common
	rm -f cancel-client.target org.test.cancel-client.cancel-client.result \
	    cancel-provider.ready cancel-provider.trigger \
	    cancel-provider.result
}

# ===================================================================
# Process-descriptor capability-mode readiness
# ===================================================================

atf_test_case capmode_is_authoritative_readiness cleanup
capmode_is_authoritative_readiness_head()
{
	atf_set "descr" \
	    "endpoint publication requires both READY and verified capability-mode entry"
	atf_set "require.user" "root"
	require_capsule_stack_kmods
}
capmode_is_authoritative_readiness_body()
{
	use_private_control
	local i pid

	find_capd_service_fixture
	prepare_paths
	make_svc_bin system org.test.capmode.gate \
	    'arguments = ["readiness-gate", "protocol-ready.out", "capmode-ready.out"];' \
	    "$capd_service_fixture"
	sed -i '' -e 's/ipc = \[[^]]*\]; //' -e 's/arguments = \["compat-ready", "[^"]*"\];/arguments = ["compat-ready"];/' \
	    "${APPS_DIR}/org.test.capmode.gate.cap/Units/gate.unit/Unit.ucl"
	write_config
	start_stack

	if ! wait_for_file protocol-ready.out; then
		cat "$logfile" 2>/dev/null
		atf_fail "fixture did not send the READY message"
	fi
	atf_check -s exit:0 -o match:"org.test.capmode.gate.*starting" \
	    "$SWITCHBOARDCTL" status
	atf_check -s exit:0 -o not-match:"org.test.capmode.gate.*running" \
	    "$SWITCHBOARDCTL" status

	pid=$(sed -n 's/^pid=\([0-9][0-9]*\).*/\1/p' protocol-ready.out)
	[ -n "$pid" ] || atf_fail "fixture did not report its pid"
	kill -USR1 "$pid"
	if ! wait_for_file capmode-ready.out; then
		cat "$logfile" 2>/dev/null
		atf_fail "fixture did not enter capability mode"
	fi
	i=0
	while [ "$i" -lt 100 ]; do
		if "$SWITCHBOARDCTL" status |
		    grep -q "org.test.capmode.gate.*running"; then
			break
		fi
		i=$((i + 1))
		sleep 0.1
	done
	[ "$i" -lt 100 ] ||
	    atf_fail "NOTE_CAPMODE did not promote the service to RUNNING"
	atf_check -s exit:0 -o match:"capability sandbox entered" \
	    grep "capability sandbox entered" "$logfile"
}
capmode_is_authoritative_readiness_cleanup()
{
	cleanup_common
	rm -f protocol-ready.out capmode-ready.out
}

# ===================================================================
# Provider-driven idle shutdown: stop after timeout, relaunch on demand
# ===================================================================

atf_test_case idle_stop_and_relaunch cleanup
idle_stop_and_relaunch_head()
{
	atf_set "descr" "a provider that opts into idle shutdown is stopped after the timeout, keeps its name reservation, and is relaunched by the next lookup"
	atf_set "require.user" "root"
	require_capsule_stack_kmods
}
idle_stop_and_relaunch_body()
{
	use_private_control
	local pid1 pid2

	find_capd_service_fixture
	prepare_paths
	make_svc_bin system org.test.idle.svc \
	    "activation { boot = true; ipc = [\"org.test.idle.svc\"]; }
visible = [\"user\"];
arguments = [\"idle-provider\", \"org.test.idle.svc\", \"1\", \"$(pwd)/idlep\"];" \
	    "$capd_service_fixture"
	write_config
	start_stack
	if ! wait_for_file idlep.launch1; then
		cat "$logfile" 2>/dev/null
		atf_fail "idle provider did not become ready"
	fi
	pid1=$(sed -n 's/^pid=//p' idlep.launch1)
	[ -n "$pid1" ] || atf_fail "first launch did not record a pid"

	# switchboard must idle-stop it, keeping reservations for on-demand relaunch.
	atf_check -s exit:0 -o ignore sh -c \
	    "i=0; while ! grep -q 'org.test.idle.svc.*idle timeout, stopping' '$logfile' && [ \$i -lt 200 ]; do i=\$((i + 1)); sleep 0.1; done; grep -q 'idle timeout, stopping' '$logfile'"
	# It must not still be running, and must not have been removed entirely.
	atf_check -s exit:0 -o not-match:"org.test.idle.svc.*running" \
	    "$SWITCHBOARDCTL" status
	atf_check -s exit:0 -o match:"org.test.idle.svc" \
	    "$SWITCHBOARDCTL" status

	# A lookup relaunches it on demand and succeeds.
	if ! run_lookup_client org.test.idle.svc 15; then
		cat "$logfile" 2>/dev/null
		atf_fail "on-demand lookup of the idle-stopped provider failed"
	fi
	if ! wait_for_file idlep.launch2; then
		cat "$logfile" 2>/dev/null
		atf_fail "provider was not relaunched on demand"
	fi
	pid2=$(sed -n 's/^pid=//p' idlep.launch2)
	[ -n "$pid2" ] && [ "$pid2" != "$pid1" ] ||
	    atf_fail "relaunch pid ($pid2) did not differ from first pid ($pid1)"
	assert_stack_alive
}
idle_stop_and_relaunch_cleanup()
{
	cleanup_common
	rm -f idlep.count idlep.launch1 idlep.launch2
}

# ===================================================================
# Active work can decline an idle stop and keep the listener usable
# ===================================================================

atf_test_case idle_busy_keeps_provider cleanup
idle_busy_keeps_provider_head()
{
	atf_set "descr" "an idle quiesce declined with EBUSY resumes the same provider and accepts new demand"
	atf_set "require.user" "root"
	require_capsule_stack_kmods
}
idle_busy_keeps_provider_body()
{
	use_private_control
	local pid1 pid2

	find_capd_service_fixture
	prepare_paths
	make_svc_bin system org.test.idle.busy \
	    "activation { boot = true; ipc = [\"org.test.idle.busy\"]; }
visible = [\"user\"];
arguments = [\"idle-busy\", \"org.test.idle.busy\", \"$(pwd)/idlebusy.out\"];" \
	    "$capd_service_fixture"
	write_config
	start_stack
	if ! wait_for_file idlebusy.out; then
		cat "$logfile" 2>/dev/null
		atf_fail "idle-busy provider did not become ready"
	fi
	pid1=$(sed -n 's/^pid=\([0-9]*\).*$/\1/p' idlebusy.out)
	atf_check -s exit:0 -o ignore sh -c \
	    "i=0; while ! grep -q 'busy=1' idlebusy.out && [ \$i -lt 100 ]; do i=\$((i + 1)); sleep 0.1; done; grep -q 'busy=1' idlebusy.out"
	if ! run_lookup_client org.test.idle.busy 10; then
		cat "$logfile" 2>/dev/null
		atf_fail "lookup after declined idle stop failed"
	fi
	pid2=$(sed -n 's/^pid=\([0-9]*\).*$/\1/p' idlebusy.out)
	[ -n "$pid1" ] && [ "$pid1" = "$pid2" ] ||
	    atf_fail "provider changed across declined idle stop"
	atf_check -s exit:0 -o match:"org.test.idle.busy.*running" \
	    "$SWITCHBOARDCTL" status
	assert_stack_alive
}
idle_busy_keeps_provider_cleanup()
{
	cleanup_common
	rm -f idlebusy.out
}

# ===================================================================
# Demand before the idle timeout keeps the provider running
# ===================================================================

atf_test_case idle_demand_cancels_stop cleanup
idle_demand_cancels_stop_head()
{
	atf_set "descr" "a lookup before the idle timeout cancels the pending idle stop; the provider keeps running"
	atf_set "require.user" "root"
	require_capsule_stack_kmods
}
idle_demand_cancels_stop_body()
{
	use_private_control
	find_capd_service_fixture
	prepare_paths
	make_svc_bin system org.test.idle.demand \
	    "activation { boot = true; ipc = [\"org.test.idle.demand\"]; }
visible = [\"user\"];
arguments = [\"idle-provider\", \"org.test.idle.demand\", \"5\", \"$(pwd)/idled\"];" \
	    "$capd_service_fixture"
	write_config
	start_stack
	if ! wait_for_file idled.launch1; then
		cat "$logfile" 2>/dev/null
		atf_fail "idle provider did not become ready"
	fi

	# Create demand well inside the 5s window; the naming broker cancels the
	# idle timer.
	if ! run_lookup_client org.test.idle.demand 10; then
		cat "$logfile" 2>/dev/null
		atf_fail "lookup that should keep the provider alive failed"
	fi

	# Wait past the original timeout and confirm it never idle-stopped or
	# relaunched.
	sleep 6
	atf_check -s not-exit:0 \
	    grep 'org.test.idle.demand.*idle timeout, stopping' "$logfile"
	atf_check -s exit:0 -o match:"org.test.idle.demand.*running" \
	    "$SWITCHBOARDCTL" status
	[ ! -f idled.launch2 ] ||
	    atf_fail "provider was relaunched despite demand keeping it alive"
	assert_stack_alive
}
idle_demand_cancels_stop_cleanup()
{
	cleanup_common
	rm -f idled.count idled.launch1 idled.launch2
}

# ===================================================================
# Provider cancels its own pending idle stop with seconds == 0
# ===================================================================

atf_test_case idle_cancel_keeps_running cleanup
idle_cancel_keeps_running_head()
{
	atf_set "descr" "service_idle_shutdown(ctx, 0) clears a pending idle stop so the provider keeps running"
	atf_set "require.user" "root"
	require_capsule_stack_kmods
}
idle_cancel_keeps_running_body()
{
	use_private_control
	find_capd_service_fixture
	prepare_paths
	make_svc_bin system org.test.idle.cancel \
	    "activation { boot = true; ipc = [\"org.test.idle.cancel\"]; }
arguments = [\"idle-cancel\", \"org.test.idle.cancel\", \"1\", \"$(pwd)/idlec.ready\"];" \
	    "$capd_service_fixture"
	write_config
	start_stack
	if ! wait_for_file idlec.ready; then
		cat "$logfile" 2>/dev/null
		atf_fail "idle-cancel provider did not become ready"
	fi

	# Past the armed (then cancelled) 1s timeout: it must still be running.
	sleep 3
	atf_check -s not-exit:0 \
	    grep 'org.test.idle.cancel.*idle timeout, stopping' "$logfile"
	atf_check -s exit:0 -o match:"org.test.idle.cancel.*running" \
	    "$SWITCHBOARDCTL" status
	assert_stack_alive
}
idle_cancel_keeps_running_cleanup()
{
	cleanup_common
	rm -f idlec.ready
}

# Control-request input validation over the capability plane: switchboard must
# reject a request with a nonzero reserved flags field or an embedded NUL in the
# text payload (EINVAL=22).  capd_protocol_fixture crafts the malformed request
# and sends it over system.switchboard of the private stack, through the route
# use_private_control provides; the reply status is the rejection.
atf_test_case sctl_rejects_malformed_requests cleanup
sctl_rejects_malformed_requests_head()
{
	atf_set "descr" \
	    "Control protocol rejects unknown flags and embedded NUL labels"
	atf_set "require.user" "root"
	require_capsule_stack_kmods
}
sctl_rejects_malformed_requests_body()
{
	local fixture

	use_private_control
	# The fixture speaks as a registered application of the private stack.
	fixture=$(install_exec_app ctlfixture \
	    "$(atf_get_srcdir)/capd_protocol_fixture") ||
	    atf_fail "cannot install the protocol fixture"
	start_stack
	for kind in flags nul; do
		atf_check -s exit:0 -o match:"status=22" \
		    "$capd_lookup_exec_bin" -s "$CAPD_CAPSULE_SOCKET" \
		    "$fixture" control-invalid "$kind"
	done
	assert_stack_alive
}
sctl_rejects_malformed_requests_cleanup()
{
	cleanup_common
}

# The route use_private_control relies on, on any kernel: the private Capsule
# hands out the route its own SwitchBoard minted, and a program run with it
# reaches that SwitchBoard.  service_probe opens a private lookup handle first,
# which needs a live SwitchBoard to adopt it and acknowledge (exit 2 when there
# is no route); the absent name then fails with ENOENT from that SwitchBoard.
# No unit authority is needed, so this runs without a unit issuer.  An
# unattributed caller's out-of-scope lookup is also reported as ENOENT by
# design, so switchboardctl's own admission is covered by the
# use_private_control cases instead.
atf_test_case private_control_route cleanup
private_control_route_head()
{
	atf_set "descr" \
	    "a program reaches the private SwitchBoard only through its Capsule's route"
	atf_set "require.user" "root"
	require_capsule_stack_kmods
}
private_control_route_body()
{
	local probe

	probe="$(atf_get_srcdir)/service_probe"
	prepare_paths
	capd_find_lookup_exec
	start_stack
	# A test-local stack runs only with the plane off, where this process
	# inherited no route: a plain program reaches no SwitchBoard.
	atf_check -s exit:2 -o match:"no-ambient-channel" \
	    "$probe" org.test.route.absent
	# Through the private Capsule's route the handle is adopted and the
	# lookup is answered.
	atf_check -s exit:1 -o match:"^FAIL org.test.route.absent errno=2 " \
	    "$capd_lookup_exec_bin" -s "$CAPD_CAPSULE_SOCKET" \
	    "$probe" org.test.route.absent
	assert_stack_alive
}
private_control_route_cleanup()
{
	cleanup_common
}

# ===================================================================
# Ambient lookups wait for switchboard's answer (2026-11-20 decision)
# ===================================================================
#
# A program run from a shell resolves a name over its private lookup channel
# (service_probe through the private Capsule's route).  The lookup has no
# time limit of its own: it ends with switchboard's answer, which comes
# within switchboard's activation bound, or with ECONNRESET when the
# switchboard serving it exits.  Each case keeps the activation pending for
# longer than the former 2 s client bound, which made all three end in
# ETIMEDOUT before.

# Start service_probe for <name> in the background, output in <file>.
ambient_probe_start()
{
	local name="$1" out="$2"

	"$capd_lookup_exec_bin" -s "$CAPD_CAPSULE_SOCKET" \
	    "$(atf_get_srcdir)/service_probe" "$name" >"$out" 2>&1 &
	ambient_probe_pid=$!
}

# Wait for the background probe and check its one line against <pattern>.
ambient_probe_expect()
{
	local pattern="$1" out="$2"

	wait "$ambient_probe_pid" || true
	ambient_probe_pid=
	if ! grep -Eq "$pattern" "$out"; then
		cat "$out"
		cat "$logfile" 2>/dev/null
		atf_fail "lookup answered $(cat "$out"), want $pattern"
	fi
}

# A boot-started provider that claims <name> and fails its activation with
# ECANCELED once the test creates cancel-provider.trigger.  The route a
# test-local Capsule exports is a user-domain channel (uid 0): it resolves only
# names whose provider declares user visibility.
install_cancel_provider()
{
	make_svc_bin system org.test.cancel.svc \
	    "activation { boot = true; ipc = [\"org.test.cancel.svc\"]; }
visible = [\"user\"];
arguments = [\"cancel-activation\", \"org.test.cancel.svc\",
    \"$(pwd)/cancel-provider.ready\", \"$(pwd)/cancel-provider.trigger\",
    \"$(pwd)/cancel-provider.result\"];" \
	    "$capd_service_fixture" >/dev/null
}

atf_test_case ambient_lookup_waits_for_slow_activation cleanup
ambient_lookup_waits_for_slow_activation_head()
{
	atf_set "descr" \
	    "an ambient lookup waits out an on-demand activation longer than 2 s"
	atf_set "require.user" "root"
	atf_set "timeout" "60"
	require_capsule_stack_kmods
}
ambient_lookup_waits_for_slow_activation_body()
{
	capd_require_unit_issuer
	find_capd_service_fixture
	prepare_paths
	capd_find_lookup_exec
	# Launched by the lookup; ready 4 s later, inside switchboard's bound.
	# Visible to the user-domain route (install_cancel_provider).
	make_svc_bin system org.test.slow.svc \
	    "activation { ipc = [\"org.test.slow.svc\"]; }
visible = [\"user\"];
arguments = [\"delayed-provider\", \"org.test.slow.svc\", \"4000\",
    \"$(pwd)/slow-provider.started\", \"$(pwd)/slow-provider.result\"];" \
	    "$capd_service_fixture" >/dev/null
	write_config
	start_stack
	ambient_probe_start org.test.slow.svc probe.out
	ambient_probe_expect '^OK org\.test\.slow\.svc fd=' probe.out
	# The lookup launched the provider (service_probe closes the session at
	# once, so the provider's own accept is not checked).
	atf_check -s exit:0 -o match:'exposed=1' cat slow-provider.started
	assert_stack_alive
}
ambient_lookup_waits_for_slow_activation_cleanup()
{
	cleanup_common
	rm -f probe.out slow-provider.started slow-provider.result
}

atf_test_case ambient_lookup_returns_activation_refusal cleanup
ambient_lookup_returns_activation_refusal_head()
{
	atf_set "descr" \
	    "an activation that fails after more than 2 s is answered with its own error"
	atf_set "require.user" "root"
	atf_set "timeout" "60"
	require_capsule_stack_kmods
}
ambient_lookup_returns_activation_refusal_body()
{
	capd_require_unit_issuer
	find_capd_service_fixture
	prepare_paths
	capd_find_lookup_exec
	install_cancel_provider
	write_config
	start_stack
	wait_for_file cancel-provider.ready ||
	    atf_fail "provider did not complete check-in"
	ambient_probe_start org.test.cancel.svc probe.out
	wait_for_log "activation of endpoint 'org.test.cancel.svc' requested" ||
	    atf_fail "lookup did not trigger endpoint activation"
	# A regression pin derived from the removed 2 s client bound
	# (SERVICE_LOOKUP_TIMEOUT_MS): the lookup must still be waiting after
	# it.  Any delay past 2 s is the same case.
	sleep 3
	touch cancel-provider.trigger
	# 85: ECANCELED, the provider's own refusal.
	ambient_probe_expect \
	    "^FAIL org\.test\.cancel\.svc errno=85 " \
	    probe.out
	assert_stack_alive
}
ambient_lookup_returns_activation_refusal_cleanup()
{
	cleanup_common
	rm -f probe.out cancel-provider.ready cancel-provider.trigger \
	    cancel-provider.result
}

atf_test_case ambient_lookup_disabled_provider_refused cleanup
ambient_lookup_disabled_provider_refused_head()
{
	atf_set "descr" \
	    "a lookup of a name whose provider the circuit breaker disabled is refused with ECANCELED, not reported as unregistered"
	atf_set "require.user" "root"
	atf_set "timeout" "180"
	require_capsule_stack_kmods
}
ambient_lookup_disabled_provider_refused_body()
{
	capd_require_unit_issuer
	find_capd_service_fixture
	prepare_paths
	capd_find_lookup_exec
	# Crashes at once, before it claims its name, until the breaker trips.
	make_svc_bin system org.test.broken.svc \
	    "activation { boot = true; ipc = [\"org.test.broken.svc\"]; }
visible = [\"user\"];
restart = \"always\";
max_failures = 2;
arguments = [\"lifecycle-exit\", \"$(pwd)/broken.pid\", \"1\"];" \
	    "$capd_service_fixture" >/dev/null
	write_config
	start_stack
	svc_wait "$logfile" " times, disabling" ||
	    fail_case "the circuit breaker did not trip"
	ambient_probe_start org.test.broken.svc probe.out
	# 85: ECANCELED, the disabled provider's refusal.
	ambient_probe_expect \
	    "^FAIL org\.test\.broken\.svc errno=85 " \
	    probe.out
	assert_stack_alive
}
ambient_lookup_disabled_provider_refused_cleanup()
{
	cleanup_common
	rm -f probe.out broken.pid
}

atf_test_case ambient_lookup_switchboard_death_resets cleanup
ambient_lookup_switchboard_death_resets_head()
{
	atf_set "descr" \
	    "a lookup whose switchboard exits fails with ECONNRESET; the next switchboard's route works"
	atf_set "require.user" "root"
	atf_set "timeout" "90"
	require_capsule_stack_kmods
}
ambient_lookup_switchboard_death_resets_body()
{
	local switchboard_pid tailpid

	capd_require_unit_issuer
	find_capd_service_fixture
	prepare_paths
	capd_find_lookup_exec
	install_cancel_provider
	# Only this case kills switchboard: lift the shield's ambient SIGKILL
	# denial for it, as supervisor_death_is_observable does.
	export SWITCHBOARD_TEST_SHIELD_NO_SIGKILL=1
	write_config
	start_stack
	wait_for_file cancel-provider.ready ||
	    atf_fail "provider did not complete check-in"
	switchboard_pid=$(sed -n \
	    's/.*bootstrap: started switchboard pid \([0-9][0-9]*\).*/\1/p' \
	    "$logfile" | tail -n 1)
	case "$switchboard_pid" in
	''|*[!0-9]*) atf_fail "could not identify the switchboard PID" ;;
	esac
	ambient_probe_start org.test.cancel.svc probe.out
	wait_for_log "activation of endpoint 'org.test.cancel.svc' requested" ||
	    atf_fail "lookup did not trigger endpoint activation"
	# Past the removed 2 s client bound, as above: the lookup is still
	# waiting when switchboard dies.
	sleep 3
	kill -KILL "$switchboard_pid" || atf_fail "could not kill switchboard"
	# 54: ECONNRESET.
	ambient_probe_expect \
	    "^FAIL org\.test\.cancel\.svc errno=54 " \
	    probe.out
	# Since channel S4b there is no hand-over: Capsule held the route the
	# dead switchboard handed it (its system listener's connector), whose
	# lines end with it.  The switchboard Capsule starts next hands over
	# its own; a lookup through that one is answered.  The wait is for its
	# hand-over line, the second in the log (tail -F follows the log by
	# kqueue; if none came, the case would end at its timeout).
	mkfifo handover.fifo || atf_fail "mkfifo"
	tail -n +1 -F "$logfile" > handover.fifo 2>/dev/null &
	tailpid=$!
	grep -m 2 'startup: system connector handed to capsule' \
	    < handover.fifo > /dev/null
	kill "$tailpid" 2>/dev/null
	wait "$tailpid" 2>/dev/null
	ambient_probe_start org.test.route.absent probe2.out
	ambient_probe_expect '^FAIL org\.test\.route\.absent errno=2 ' probe2.out
}
ambient_lookup_switchboard_death_resets_cleanup()
{
	cleanup_common
	rm -f probe.out probe2.out cancel-provider.ready \
	    cancel-provider.trigger cancel-provider.result handover.fifo
}

atf_test_case ambient_lookup_requester_exit_answers cleanup
ambient_lookup_requester_exit_answers_head()
{
	atf_set "descr" \
	    "a unit's child is not left waiting on a pending lookup when its unit stops, and switchboard drops the lookup"
	atf_set "require.user" "root"
	atf_set "timeout" "90"
	require_capsule_stack_kmods
}
ambient_lookup_requester_exit_answers_body()
{
	local child

	use_private_control
	capd_require_unit_issuer
	find_capd_service_fixture
	prepare_paths
	install_cancel_provider
	# The unit's child looks up the held name and rides out SIGTERM.
	make_svc_bin system org.test.orphan \
	    "restart = \"never\";
arguments = [\"orphan-lookup\", \"org.test.cancel.svc\",
    \"$(pwd)/orphan.started\", \"$(pwd)/orphan.result\"];" \
	    "$capd_service_fixture" >/dev/null
	write_config
	start_stack
	wait_for_file cancel-provider.ready ||
	    atf_fail "provider did not complete check-in"
	wait_for_file orphan.started || atf_fail "the unit's child did not start"
	child=$(sed -n 's/^pid=\([0-9][0-9]*\)$/\1/p' orphan.started)
	case "$child" in
	''|*[!0-9]*) atf_fail "invalid child PID" ;;
	esac
	wait_for_log "activation of endpoint 'org.test.cancel.svc' requested" ||
	    atf_fail "the child's lookup did not trigger activation"
	"$SWITCHBOARDCTL" stop "org.test.orphan/orphan" >/dev/null ||
	    atf_fail "could not stop the requester's unit"
	# The child is not left waiting: today it ends with its unit (a
	# coalition's members are killed when the leader exits); if it
	# outlived the unit it would be answered ECONNRESET
	# (on_demand_requester_gone(), pinned in on_demand_test).  Wait for
	# it to exit; a child left waiting ends the case at its timeout.
	pwait "$child" >/dev/null 2>&1 || true
	if [ -s orphan.result ]; then
		atf_check -s exit:0 -o match:'^rc=-1 errno=54$' cat orphan.result
	fi
	# Switchboard drops the pending lookup when it handles the exit or the
	# close, which may come after the child is gone.
	wait_for_log "canceled 1 pending lookup" ||
	    atf_fail "switchboard kept the lookup pending"
	assert_stack_alive
}
ambient_lookup_requester_exit_answers_cleanup()
{
	cleanup_common
	rm -f orphan.started orphan.result cancel-provider.ready \
	    cancel-provider.trigger cancel-provider.result
}

# ===================================================================
# FS0: supervision and SwitchBoard on dev (dq-supervision-follows-
# responsibility.md 8.1, P12 and P13)
# ===================================================================
#
# An attached requester is run under dqpass (tests/sys/dq, from
# share/examples/dq): it opens a dq(4) queue, pdforks, attaches the child
# (DQ_IOC_ATTACH) before the child executes the command, answers every
# RESOLVE with PASS and, with -v, prints one line per event, "dqpass: pid
# <pid> <op> ...", on its standard error; its exit status is the command's
# (125 when a consultation was dropped or unmarked).  capd_lookup_exec
# installs the private Capsule's discovery route in its process slot and
# executes dqpass; the slot is inherited by fork and kept across exec, so
# the attached command looks up over that route as an unattached one does.
#
# These cases need the stack tier (a unit issuer: GENERIC-TEST,
# kern.mac_capability.test_issuer=1, plane off) and test access to dq(4) on
# that kernel: debug.dq.unverified_open="1" in the loader (vm-provider.sh
# STACK_TIER=1 KERNEL_TIER=test PLANE_OFF=1
# LOADER_EXTRA='debug.dq.unverified_open="1"').

# Set fs0_dqpass to dqpass, or fail: a missing dq(4) device, test access or
# program is a rig that was not set up, never a pass.
fs0_require_dqpass()
{
	local v

	fs0_dqpass="$(atf_get_srcdir)/../../sys/dq/dqpass"
	[ -x "$fs0_dqpass" ] || atf_fail "dqpass is not installed: $fs0_dqpass"
	[ -c /dev/dq ] || atf_fail "/dev/dq is missing"
	# Only a test kernel (options DQ_TEST_OPEN) has the knob, and there it
	# must be on (libdqtest's dqt_require_test_access()).
	if v=$(sysctl -n debug.dq.unverified_open 2>/dev/null) &&
	    [ "$v" != 1 ]; then
		atf_fail "test kernel without test access to dq(4): set" \
		    "debug.dq.unverified_open=\"1\" in LOADER_EXTRA (it reads $v)"
	fi
}

# The pid of the attached process whose exec of a path containing <name>
# dqpass reported in <events>, or nothing.
fs0_attached_exec_pid()
{
	sed -n "s/^dqpass: pid \([0-9][0-9]*\) exec .*$1.*/\1/p" "$2" |
	    head -n 1
}

atf_test_case fs0_p12_attached_lookup_launches_unattached_provider cleanup
fs0_p12_attached_lookup_launches_unattached_provider_head()
{
	atf_set "descr" "FS0 P12 (dq-supervision-follows-responsibility.md" \
	    "8.1, G5): on dev an attached ambient requester's lookup of an" \
	    "on-demand unit launches the provider unattached (none of its" \
	    "lookups is posted to the requester's queue), and an unattached" \
	    "requester's lookup is then served by the same provider pid (one" \
	    "launch per name and uid); both requesters connect." \
	    "Stack tier with debug.dq.unverified_open=1"
	atf_set "require.user" "root"
	require_capsule_stack_kmods
}
fs0_p12_attached_lookup_launches_unattached_provider_body()
{
	local apid ppid rc

	capd_require_unit_issuer
	fs0_require_dqpass
	find_capd_service_fixture
	prepare_paths
	capd_find_lookup_exec
	# On demand only (no boot activation).  The idle period is the
	# fixture's ceiling (3600 s): the provider must stay up for the case.
	make_svc_bin system org.test.fs0p12.svc \
	    "activation { ipc = [\"org.test.fs0p12.svc\"]; }
visible = [\"user\"];
arguments = [\"idle-provider\", \"org.test.fs0p12.svc\", \"3600\",
    \"$(pwd)/p12\"];" \
	    "$capd_service_fixture" >/dev/null
	write_config
	start_stack

	# The attached requester: its lookup launches the provider.
	rc=0
	"$capd_lookup_exec_bin" -s "$CAPD_CAPSULE_SOCKET" \
	    "$fs0_dqpass" -v -o p12a.report \
	    "$(atf_get_srcdir)/service_probe" org.test.fs0p12.svc \
	    >p12a.out 2>p12a.events || rc=$?
	# (m) the attached requester connected, and dqpass saw no dropped or
	# unmarked consultation (125).
	if [ "$rc" -ne 0 ] ||
	    ! grep -Eq '^OK org\.test\.fs0p12\.svc fd=' p12a.out; then
		cat p12a.out p12a.events p12a.report >&2 2>/dev/null
		fail_case "attached lookup: exit $rc, $(cat p12a.out)"
	fi
	# (+) the requester was attached: its own exec was posted.
	apid=$(fs0_attached_exec_pid service_probe p12a.events)
	[ -n "$apid" ] || {
		cat p12a.events >&2
		fail_case "the requester's exec was not posted: not attached"
	}

	# The provider launched once; it opened p12.count (an openat(2)
	# lookup) before it reported ready, so while the requester waited and
	# dqpass still served the queue.
	svc_wait p12.launch1 || fail_case "the provider did not start"
	ppid=$(sed -n 's/^pid=//p' p12.launch1)
	case "$ppid" in
	''|*[!0-9]*) fail_case "invalid provider pid '$ppid'" ;;
	esac
	atf_check -s exit:0 -o inline:"1\n" cat p12.count
	[ "$ppid" != "$apid" ] || fail_case "provider pid is the requester's"
	# Dev: the provider is not attached: no event of its pid, none naming
	# its files.
	if grep -Eq "^dqpass: pid $ppid " p12a.events ||
	    grep -Eq 'p12\.(count|launch)' p12a.events; then
		cat p12a.events >&2
		fail_case "the provider's lookups were posted: it is attached"
	fi

	# The unattached requester reaches the same provider.
	ambient_probe_start org.test.fs0p12.svc p12b.out
	ambient_probe_expect '^OK org\.test\.fs0p12\.svc fd=' p12b.out
	atf_check -s exit:0 -o inline:"1\n" cat p12.count
	[ ! -e p12.launch2 ] || fail_case "a second provider was launched"
	kill -0 "$ppid" 2>/dev/null ||
	    fail_case "the provider $ppid is gone"
	[ "$(grep -c 'service org\.test\.fs0p12\.svc/svc: started pid' \
	    "$logfile")" -eq 1 ] || fail_case "more than one launch logged"
	grep -q "service org\.test\.fs0p12\.svc/svc: started pid $ppid " \
	    "$logfile" || fail_case "the launch logged is not pid $ppid"
	assert_stack_alive
}
fs0_p12_attached_lookup_launches_unattached_provider_cleanup()
{
	cleanup_common
	rm -f p12a.out p12a.events p12a.report p12b.out p12.count \
	    p12.launch1 p12.launch2
}

atf_test_case fs0_p13_attached_switchboardctl_start cleanup
fs0_p13_attached_switchboardctl_start_head()
{
	atf_set "descr" "FS0 P13 (dq-supervision-follows-responsibility.md" \
	    "8.1, R-D13) as dev behaves: an attached switchboardctl selects no" \
	    "software authority at its exec (the attach sets P2_NO_NEW_PRIVS," \
	    "D150, and cap_authority_exec_prepare() then selects none), so" \
	    "its lookup of the control plane is refused and its start of a" \
	    "stopped unit fails (EX_UNAVAILABLE) and launches nothing, while" \
	    "an attached lookup of a plain service over the same route" \
	    "succeeds; the same start by the unattached switchboardctl" \
	    "starts the unit." \
	    "Stack tier with debug.dq.unverified_open=1"
	atf_set "require.user" "root"
	require_capsule_stack_kmods
}
fs0_p13_attached_switchboardctl_start_body()
{
	local apid ctl prc rc starts

	use_private_control
	fs0_require_dqpass
	# The control image use_private_control installed (its wrapper runs it
	# through capd_lookup_exec).
	ctl="${APPS_DIR}/$(basename "$(atf_config_get switchboardctl_bundle \
	    /Capabilities/System/SwitchBoardControl.cap)")"
	ctl="$ctl/Units/switchboardctl.unit/bin/switchboardctl"
	[ -x "$ctl" ] || atf_fail "control image is missing: $ctl"
	# A unit that exits at once and stays stopped.
	make_fixture_svc system org.test.fs0p13.unit \
	    'restart = "never";
activation { boot = true; }' \
	    lifecycle-exit "${WORK}/p13.pid" 0 >/dev/null
	# A plain on-demand service: the attached route's positive control.
	find_capd_service_fixture
	make_svc_bin system org.test.fs0p13.svc \
	    "activation { ipc = [\"org.test.fs0p13.svc\"]; }
visible = [\"user\"];
arguments = [\"idle-provider\", \"org.test.fs0p13.svc\", \"3600\",
    \"$(pwd)/p13svc\"];" \
	    "$capd_service_fixture" >/dev/null
	start_stack
	svc_wait p13.pid || fail_case "the unit did not start"
	svc_wait "$logfile" "service org.test.fs0p13.unit/unit: stopped" ||
	    fail_case "the unit did not stop"
	starts=$(grep -c 'service org\.test\.fs0p13\.unit/unit: started pid' \
	    "$logfile")
	rm -f p13.pid

	# The attached start.
	rc=0
	"$capd_lookup_exec_bin" -s "$CAPD_CAPSULE_SOCKET" \
	    "$fs0_dqpass" -v -o p13a.report "$ctl" \
	    start org.test.fs0p13.unit/unit >p13a.out 2>p13a.events || rc=$?
	# (+) it ran attached: its exec was posted.
	apid=$(fs0_attached_exec_pid switchboardctl p13a.events)
	[ -n "$apid" ] || {
		cat p13a.events >&2
		fail_case "switchboardctl's exec was not posted: not attached"
	}
	# (+) the route itself works for an attached process: an attached
	# lookup of a plain service through the same capd_lookup_exec and
	# dqpass path connects.  So the refusal below is the control plane's
	# (no software authority), not a broken discovery route.
	prc=0
	"$capd_lookup_exec_bin" -s "$CAPD_CAPSULE_SOCKET" \
	    "$fs0_dqpass" -v -o p13p.report \
	    "$(atf_get_srcdir)/service_probe" org.test.fs0p13.svc \
	    >p13p.out 2>p13p.events || prc=$?
	if [ "$prc" -ne 0 ] ||
	    ! grep -Eq '^OK org\.test\.fs0p13\.svc fd=' p13p.out; then
		cat p13p.out p13p.events >&2
		fail_case "attached lookup of a plain service: exit $prc"
	fi
	[ -n "$(fs0_attached_exec_pid service_probe p13p.events)" ] ||
	    fail_case "the control probe's exec was not posted: not attached"
	# (m) it returned, refused: no control session without authority.
	if [ "$rc" -ne 69 ] || ! grep -q \
	    'cannot reach switchboard control plane (system.switchboard)' \
	    p13a.events; then
		cat p13a.out p13a.events >&2
		fail_case "attached start: exit $rc, want 69 (refused)"
	fi
	# The refusal is not a transport failure of the route.
	if grep -q 'Input/output error' p13a.events; then
		cat p13a.events >&2
		fail_case "attached start: the route failed (EIO)"
	fi
	grep 'cannot reach switchboard control plane' p13a.events
	[ ! -e p13.pid ] || fail_case "the attached start launched the unit"
	[ "$(grep -c 'service org\.test\.fs0p13\.unit/unit: started pid' \
	    "$logfile")" -eq "$starts" ] ||
	    fail_case "the attached start launched the unit"
	atf_check -s exit:0 -o match:"org\.test\.fs0p13\.unit/unit +stopped" \
	    "$SWITCHBOARDCTL" status

	# (+) the unattached start of the same unit succeeds.
	atf_check -s exit:0 -o match:"starting" \
	    "$SWITCHBOARDCTL" start org.test.fs0p13.unit/unit
	svc_wait p13.pid || fail_case "the unattached start did not launch it"
	assert_stack_alive
}
fs0_p13_attached_switchboardctl_start_cleanup()
{
	cleanup_common
	rm -f p13a.out p13a.events p13a.report p13.pid p13p.out p13p.events \
	    p13p.report p13svc.count p13svc.launch1
}

# ===================================================================
# Liveness watchdog: a heartbeating unit is left running
# ===================================================================

atf_test_case watchdog_heartbeat_keeps_alive cleanup
watchdog_heartbeat_keeps_alive_head()
{
	atf_set "descr" "a unit that heartbeats within its watchdog interval is never restarted"
	atf_set "require.user" "root"
	require_capsule_stack_kmods
}
watchdog_heartbeat_keeps_alive_body()
{
	capd_require_unit_issuer
	find_capd_service_fixture
	prepare_paths
	# A generous interval versus the ~0.5s heartbeat cadence keeps the margin
	# wide enough for the emulated launch latency; the wedge tests use a tight
	# interval where the expiry is the intended outcome.
	make_svc_bin system org.test.wd.hold \
	    "activation { boot = true; }
watchdog { interval = 8; }
restart = \"always\";
arguments = [\"watchdog-hold\", \"org.test.wd.hold\", \"$(pwd)/wdh.ready\"];" \
	    "$capd_service_fixture"
	write_config
	start_stack
	if ! wait_for_file wdh.ready; then
		cat "$logfile" 2>/dev/null
		atf_fail "watchdog provider did not become ready"
	fi
	# Wait well past the 8s interval; a heartbeating unit must not expire.
	sleep 12
	# No watchdog expiry, and the unit was launched exactly once (never
	# killed and relaunched) — proof the heartbeats kept resetting the timer.
	atf_check -s not-exit:0 -o ignore -e ignore \
	    grep 'org.test.wd.hold.*watchdog expired' "$logfile"
	launches=$(grep -c 'org.test.wd.hold.*started pid' "$logfile")
	[ "$launches" = "1" ] ||
	    atf_fail "heartbeating unit was (re)launched $launches times, expected 1"
	assert_stack_alive
}
watchdog_heartbeat_keeps_alive_cleanup()
{
	cleanup_common
	rm -f wdh.ready
}

# ===================================================================
# Liveness watchdog: a wedged unit (stops heartbeating) is restarted
# ===================================================================

atf_test_case watchdog_restarts_wedged cleanup
watchdog_restarts_wedged_head()
{
	atf_set "descr" "a unit that stops heartbeating is killed by the watchdog and relaunched by its restart policy"
	atf_set "require.user" "root"
	require_capsule_stack_kmods
}
watchdog_restarts_wedged_body()
{
	capd_require_unit_issuer
	local pid1 pid2

	find_capd_service_fixture
	prepare_paths
	make_svc_bin system org.test.wd.wedge \
	    "activation { boot = true; }
watchdog { interval = 2; }
restart = \"always\";
arguments = [\"watchdog-wedge\", \"org.test.wd.wedge\", \"$(pwd)/wdw\"];" \
	    "$capd_service_fixture"
	write_config
	start_stack
	if ! wait_for_file wdw.launch1; then
		cat "$logfile" 2>/dev/null
		atf_fail "watchdog provider did not become ready"
	fi
	pid1=$(sed -n 's/^pid=//p' wdw.launch1)
	[ -n "$pid1" ] || atf_fail "first launch did not record a pid"

	# The first instance never heartbeats: the watchdog must fire.
	atf_check -s exit:0 -o ignore sh -c \
	    "i=0; while ! grep -q 'org.test.wd.wedge.*watchdog expired' '$logfile' && [ \$i -lt 200 ]; do i=\$((i + 1)); sleep 0.1; done; grep -q 'watchdog expired' '$logfile'"

	# The restart policy must relaunch it; the recovered instance heartbeats.
	if ! sh -c "i=0; while [ ! -s wdw.launch2 ] && [ \$i -lt 200 ]; do i=\$((i + 1)); sleep 0.1; done; test -s wdw.launch2"; then
		cat "$logfile" 2>/dev/null
		atf_fail "wedged unit was not restarted after watchdog expiry"
	fi
	pid2=$(sed -n 's/^pid=//p' wdw.launch2)
	[ -n "$pid2" ] && [ "$pid2" != "$pid1" ] ||
	    atf_fail "relaunch pid ($pid2) did not differ from first pid ($pid1)"
	assert_stack_alive
}
watchdog_restarts_wedged_cleanup()
{
	cleanup_common
	rm -f wdw.count wdw.launch1 wdw.launch2
}

# ===================================================================
# Liveness watchdog: end-user (USER-domain) units are watched too
# ===================================================================

atf_test_case watchdog_user_unit_restarts cleanup
watchdog_user_unit_restarts_head()
{
	atf_set "descr" "a wedged USER-domain unit is restarted by the watchdog, proving the feature serves end-user applications"
	atf_set "require.user" "root"
	require_capsule_stack_kmods
}
watchdog_user_unit_restarts_body()
{
	capd_require_unit_issuer
	find_capd_service_fixture
	prepare_paths
	make_svc_bin user org.test.wd.userapp \
	    "activation { boot = true; }
watchdog { interval = 2; }
restart = \"always\";
arguments = [\"watchdog-wedge\", \"org.test.wd.userapp\", \"$(pwd)/wdu\"];" \
	    "$capd_service_fixture"
	write_config
	start_stack
	if ! wait_for_file wdu.launch1; then
		cat "$logfile" 2>/dev/null
		atf_fail "user watchdog unit did not become ready"
	fi
	atf_check -s exit:0 -o ignore sh -c \
	    "i=0; while ! grep -q 'org.test.wd.userapp.*watchdog expired' '$logfile' && [ \$i -lt 200 ]; do i=\$((i + 1)); sleep 0.1; done; grep -q 'watchdog expired' '$logfile'"
	if ! sh -c "i=0; while [ ! -s wdu.launch2 ] && [ \$i -lt 200 ]; do i=\$((i + 1)); sleep 0.1; done; test -s wdu.launch2"; then
		cat "$logfile" 2>/dev/null
		atf_fail "wedged user unit was not restarted after watchdog expiry"
	fi
	assert_stack_alive
}
watchdog_user_unit_restarts_cleanup()
{
	cleanup_common
	rm -f wdu.count wdu.launch1 wdu.launch2
}

# ===================================================================
# Unit removal: the other units' timers keep working
# ===================================================================

atf_test_case removal_keeps_unit_timers cleanup
removal_keeps_unit_timers_head()
{
	atf_set "descr" "removing a stopped unit leaves the idle and watchdog timers of the units added after it working"
	atf_set "require.user" "root"
	atf_set "timeout" "300"
	require_capsule_stack_kmods
}
removal_keeps_unit_timers_body()
{
	local timer removal idle watchdog

	capd_require_unit_issuer
	find_capd_service_fixture
	prepare_paths
	# The timers under test, and a witness whose own idle timer bounds the
	# wait for them: its unit is first in SwitchBoard's unit index, so a
	# removal never moves it, and its timeout is twice theirs, armed before
	# theirs, so it fires after them once setup has taken less than one
	# period.  Setup is two reloads.
	timer=30
	make_svc_bin system org.test.keep.witness \
	    "activation { boot = true; ipc = [\"org.test.keep.witness\"]; }
visible = [\"user\"];
arguments = [\"idle-provider\", \"org.test.keep.witness\", \"$((timer * 2))\", \"$(pwd)/kwit\"];" \
	    "$capd_service_fixture" >/dev/null
	write_config
	start_stack
	svc_wait kwit.launch1 || fail_case "the witness did not start"

	# A unit that exits at once and stays stopped, after the witness:
	# removed below.
	make_fixture_svc system org.test.gone.unit \
	    'restart = "never";
activation { boot = true; }' \
	    lifecycle-exit "${WORK}/gone.pid" 0 >/dev/null
	reload_stack
	svc_wait gone.pid || fail_case "the unit to remove did not start"
	svc_wait "$logfile" "service org.test.gone.unit/unit: stopped" ||
	    fail_case "the unit to remove did not stop"

	# Units added now follow the stopped one in the index.
	make_svc_bin system org.test.keep.idle \
	    "activation { boot = true; ipc = [\"org.test.keep.idle\"]; }
visible = [\"user\"];
arguments = [\"idle-provider\", \"org.test.keep.idle\", \"$timer\", \"$(pwd)/kidle\"];" \
	    "$capd_service_fixture" >/dev/null
	make_svc_bin system org.test.keep.wd \
	    "activation { boot = true; }
watchdog { interval = $timer; }
restart = \"always\";
arguments = [\"watchdog-wedge\", \"org.test.keep.wd\", \"$(pwd)/kwd\"];" \
	    "$capd_service_fixture" >/dev/null
	reload_stack
	svc_wait kidle.launch1 || fail_case "idle provider did not start"
	svc_wait kwd.launch1 || fail_case "watchdog provider did not start"

	rm -rf "${APPS_DIR}/org.test.gone.unit.cap"
	reload_stack
	svc_wait "$logfile" "removing stopped service 'org.test.gone.unit/unit'" ||
	    fail_case "the stopped unit was not removed"

	svc_wait "$logfile" \
	    "service org.test.keep.witness/witness: idle timeout, stopping" ||
	    fail_case "the witness's idle timer did not fire"
	grep -q 'service org\.test\.keep\.idle/idle: idle timeout, stopping' \
	    "$logfile" || fail_case "idle timer lost after a unit removal"
	grep -q 'service org\.test\.keep\.wd/wd: watchdog expired' \
	    "$logfile" || fail_case "watchdog lost after a unit removal"
	removal=$(svc_log_line "removing stopped service 'org\.test\.gone\.unit")
	idle=$(svc_log_line 'org\.test\.keep\.idle[^ ]*: idle timeout, stopping')
	watchdog=$(svc_log_line 'org\.test\.keep\.wd[^ ]*: watchdog expired')
	[ "$removal" -lt "$idle" ] && [ "$removal" -lt "$watchdog" ] ||
	    fail_case "a timer fired before the removal (lines $removal $idle $watchdog); the case did not test a removal"
	assert_stack_alive
}
removal_keeps_unit_timers_cleanup()
{
	cleanup_common
	rm -f gone.pid kidle.count kidle.launch1 kwd.count kwd.launch1 kwd.launch2 \
	    kwit.count kwit.launch1
}

atf_init_test_cases()
{
	# Restart policies
	atf_add_test_case restart_never_no_restart
	atf_add_test_case restart_on_failure_ignores_clean
	atf_add_test_case restart_on_failure_restarts_on_error
	atf_add_test_case restart_always_restarts_clean
	atf_add_test_case circuit_breaker_disables
	atf_add_test_case disabled_unit_stays_down
	atf_add_test_case disabled_socket_unit_stays_quiet
	atf_add_test_case restart_backoff

	# Shutdown
	atf_add_test_case shutdown_kills_sigterm_ignorer
	atf_add_test_case shutdown_drain_waits_under_load
	atf_add_test_case shutdown_kills_subtree
	atf_add_test_case managed_quiesce_roundtrip
	atf_add_test_case private_worker_channel

	# Service contracts
	atf_add_test_case service_environment_minimal
	atf_add_test_case service_descriptor_limit_inheritance
	atf_add_test_case service_runs_as_user

	# Reload
	atf_add_test_case control_reload
	atf_add_test_case removal_keeps_unit_timers

	# Naming protocol
	atf_add_test_case svc_unregister_explicit
	atf_add_test_case svc_name_claim_state_machine
	atf_add_test_case svc_withdraw_cancels_activation
	atf_add_test_case sctl_rejects_malformed_requests
	atf_add_test_case private_control_route
	atf_add_test_case ambient_lookup_waits_for_slow_activation
	atf_add_test_case ambient_lookup_returns_activation_refusal
	atf_add_test_case ambient_lookup_disabled_provider_refused
	atf_add_test_case ambient_lookup_switchboard_death_resets
	atf_add_test_case ambient_lookup_requester_exit_answers
	atf_add_test_case capmode_is_authoritative_readiness

	# FS0 pins: supervision and SwitchBoard on dev
	atf_add_test_case fs0_p12_attached_lookup_launches_unattached_provider
	atf_add_test_case fs0_p13_attached_switchboardctl_start

	# Provider-driven idle shutdown
	atf_add_test_case idle_stop_and_relaunch
	atf_add_test_case idle_busy_keeps_provider
	atf_add_test_case idle_demand_cancels_stop
	atf_add_test_case idle_cancel_keeps_running

	# Liveness watchdog (system + user domains)
	atf_add_test_case watchdog_heartbeat_keeps_alive
	atf_add_test_case watchdog_restarts_wedged
	atf_add_test_case watchdog_user_unit_restarts
}
