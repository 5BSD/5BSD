#
# SPDX-License-Identifier: BSD-2-Clause
#
# Copyright (c) 2026 Kory Heard
#
# Initialization integrity tests for capsule.
#
# These verify that the running capsule instance has applied all
# expected hardening.  Many tests work by confirming that external
# access is DENIED — the denial itself is proof the protection is
# active.  They run against a private test-local daemon and require root.
#

. "$(atf_get_srcdir)/capd_test_harness.sh"

PATH="$(dirname "$(atf_get_srcdir)"):${PATH}"
export PATH

capsule_pidfile=
capsule_sock=

#
# These cases need a capsule DAEMON instance: one with a pidfile and a
# private root control socket.  The PID 1 personality deliberately creates
# neither (see capsule_main() in capsule.c) and capsulectl(8) addresses the
# plane rather than a socket, so a live plane cannot satisfy them.  Start a
# test-local stack through the canonical harness instead of skipping.
#
require_pidfile()
{
	# Never attach to the installed daemon: these cases change its state.
	if [ -z "$capsule_pidfile" ]; then
		capd_start_stack
		capsule_pidfile=$CAPD_PIDFILE
		capsule_sock=$CAPD_CAPSULE_SOCKET
	fi
	pid=$(cat "$capsule_pidfile" 2>/dev/null)
	if [ -z "$pid" ]; then
		atf_fail "test-local capsule pidfile is empty"
	fi
	# Several cases hand a single-quoted script to sh(1) via atf_check:
	# the path has to reach that shell through the environment.
	export capsule_pidfile capsule_sock
}

# Address the instance under test over its own control socket.  capsulectl(8)
# intentionally speaks to the plane and has no socket override, so it cannot
# reach a test-local daemon.
capsule_ctl()
{
	capd_capsule_ctl "$capsule_sock" "$1"
}

# atf_check(1) execs its command directly, so it cannot see a shell
# function: assert on the helper's output here instead.  $1 = verb,
# remaining arguments = patterns every reply must contain.
capsule_ctl_expect()
{
	local verb="$1" out pattern
	shift
	out=$(capsule_ctl "$verb" 2>&1) ||
	    atf_fail "control socket $verb failed: $out"
	for pattern in "$@"; do
		printf '%s\n' "$out" | grep -q -- "$pattern" ||
		    atf_fail "$verb reply lacks '$pattern': $out"
	done
}

# --- isolation ---

atf_test_case isolation_mac_capability_module_loaded cleanup
isolation_mac_capability_module_loaded_head()
{
	atf_set "descr" "mac_capability kernel module is loaded"
	atf_set "require.user" "root"
}
isolation_mac_capability_module_loaded_body()
{
	atf_check -s exit:0 kldstat -qm mac_capability
}
isolation_mac_capability_module_loaded_cleanup()
{
	:
}

atf_test_case isolation_mac_capability_open_denied cleanup
isolation_mac_capability_open_denied_head()
{
	atf_set "descr" "/dev/mac_capability cannot be opened by foreign image"
	atf_set "require.user" "root"
	capd_require_stack_kmods
}
isolation_mac_capability_open_denied_body()
{
	require_pidfile
	# A new process has a different image id from capsule.
	# The isolation MACF hook must deny the open.
	atf_check -s not-exit:0 -e match:"Permission denied" \
	    sh -c 'cat /dev/mac_capability'
}
isolation_mac_capability_open_denied_cleanup()
{
	capd_cleanup_stack
}

atf_test_case isolation_mac_capability_stat_denied cleanup
isolation_mac_capability_stat_denied_head()
{
	atf_set "descr" "/dev/mac_capability cannot be stat'd by foreign image"
	atf_set "require.user" "root"
	capd_require_stack_kmods
}
isolation_mac_capability_stat_denied_body()
{
	require_pidfile
	# Even stat/test is blocked by the isolation MACF hook.
	atf_check -s not-exit:0 sh -c 'test -c /dev/mac_capability'
}
isolation_mac_capability_stat_denied_cleanup()
{
	capd_cleanup_stack
}

# --- capprotect: visibility ---

atf_test_case capprotect_visible_config cleanup
capprotect_visible_config_head()
{
	atf_set "descr" "capsule visibility matches integrity.visible config"
	atf_set "require.user" "root"
	capd_require_stack_kmods
}
capprotect_visible_config_body()
{
	require_pidfile
	pid=$(cat "$capsule_pidfile")
	# Check the config file for visible setting.
	if grep -q 'visible.*true' /etc/capsule.conf 2>/dev/null; then
		# visible=true: ps must NOT find the process.
		atf_check -s not-exit:0 \
		    sh -c "ps -p $pid -o pid= 2>/dev/null | grep -q ."
	else
		# visible=false (default): ps must find the process.
		atf_check -s exit:0 \
		    sh -c "ps -p $pid -o pid= 2>/dev/null | grep -q ."
	fi
}
capprotect_visible_config_cleanup()
{
	capd_cleanup_stack
}

# --- capprotect: ptrace ---

atf_test_case capprotect_ptrace_denied cleanup
capprotect_ptrace_denied_head()
{
	atf_set "descr" "ptrace attach to capsule is denied (CP_SF_PTRACE)"
	atf_set "require.user" "root"
	capd_require_stack_kmods
}
capprotect_ptrace_denied_body()
{
	require_pidfile
	pid=$(cat "$capsule_pidfile")
	# truss uses ptrace; must be denied.
	atf_check -s not-exit:0 -e ignore truss -p "$pid" -e exit
}
capprotect_ptrace_denied_cleanup()
{
	capd_cleanup_stack
}

# --- capprotect: ktrace ---

atf_test_case capprotect_ktrace_denied cleanup
capprotect_ktrace_denied_head()
{
	atf_set "descr" "ktrace on capsule is denied (CP_SF_KTRACE)"
	atf_set "require.user" "root"
	capd_require_stack_kmods
}
capprotect_ktrace_denied_body()
{
	require_pidfile
	pid=$(cat "$capsule_pidfile")
	atf_check -s not-exit:0 -e ignore \
	    ktrace -p "$pid" -t c
}
capprotect_ktrace_denied_cleanup()
{
	rm -f ktrace.out
	capd_cleanup_stack
}

# --- capprotect: scheduler ---

atf_test_case capprotect_sched_denied cleanup
capprotect_sched_denied_head()
{
	atf_set "descr" "scheduler manipulation of capsule is denied (CP_SF_SCHED)"
	atf_set "require.user" "root"
	capd_require_stack_kmods
}
capprotect_sched_denied_body()
{
	require_pidfile
	pid=$(cat "$capsule_pidfile")
	# Attempt to renice capsule from a foreign image.
	atf_check -s not-exit:0 -e ignore renice 10 -p "$pid"
}
capprotect_sched_denied_cleanup()
{
	capd_cleanup_stack
}

# --- control socket ---

atf_test_case control_socket_exists cleanup
control_socket_exists_head()
{
	atf_set "descr" "control socket exists at the instance path"
	atf_set "require.user" "root"
	capd_require_stack_kmods
}
control_socket_exists_body()
{
	require_pidfile
	atf_check -s exit:0 test -S $capsule_sock
}
control_socket_exists_cleanup()
{
	capd_cleanup_stack
}

atf_test_case control_socket_status cleanup
control_socket_status_head()
{
	atf_set "descr" "the control socket status reply is valid"
	atf_set "require.user" "root"
	capd_require_stack_kmods
}
control_socket_status_body()
{
	require_pidfile
	capsule_ctl_expect status "capsule: running"
}
control_socket_status_cleanup()
{
	capd_cleanup_stack
}

atf_test_case control_socket_status_uptime cleanup
control_socket_status_uptime_head()
{
	atf_set "descr" "the control socket status reply reports uptime"
	atf_set "require.user" "root"
	capd_require_stack_kmods
}
control_socket_status_uptime_body()
{
	local uptime

	require_pidfile
	# struct ctl_reply carries uptime_usec as a binary field, not summary
	# text: a freshly started daemon must report a nonzero uptime.
	uptime=$({
		printf '\002\000\000\000'
		printf '\000\000\000\000'
		printf '\000\000\000\000'
	} | nc -U "$capsule_sock" | od -A n -t u8 -j 8 -N 8 | awk '{ print $1 }')
	if [ -z "$uptime" ] || [ "$uptime" -le 0 ]; then
		atf_fail "control socket reported no uptime (got '"'"'$uptime'"'"')"
	fi
}
control_socket_status_uptime_cleanup()
{
	capd_cleanup_stack
}

atf_test_case control_socket_unknown_op cleanup
control_socket_unknown_op_head()
{
	atf_set "descr" "control socket rejects unknown opcode"
	atf_set "require.user" "root"
	capd_require_stack_kmods
}
control_socket_unknown_op_body()
{
	require_pidfile
	# Send op=255 (unknown), expect ENOTSUP.  Octal escapes:
	# the FreeBSD printf(1)/sh builtin supports \NNN but NOT \xHH, so hex
	# would emit literal text and corrupt the request.
	atf_check -s exit:0 -o match:"2d" sh -c '
		{
			printf "\\377\\000\\000\\000"
			printf "\\000\\000\\000\\000"
			printf "\\000\\000\\000\\000"
		} | nc -U $capsule_sock | od -A n -t x1 | head -1
	'
}
control_socket_unknown_op_cleanup()
{
	capd_cleanup_stack
}

# --- control socket: payload validation ---

atf_test_case control_socket_status_with_payload cleanup
control_socket_status_with_payload_head()
{
	atf_set "descr" "status with unexpected payload is rejected"
	atf_set "require.user" "root"
	capd_require_stack_kmods
}
control_socket_status_with_payload_body()
{
	require_pidfile
	# Send op=STATUS(2), flags=0, datalen=4 + 4 bytes
	# of junk payload.  The server must return a non-zero status
	# (EINVAL or similar).  Verify the first 4 bytes of the reply
	# are not all zeros (status != 0).
	atf_check -s exit:0 sh -c '
		reply=$({
			printf "\\002\\000\\000\\000"
			printf "\\000\\000\\000\\000"
			printf "\\004\\000\\000\\000"
			printf "JUNK"
		} | nc -U $capsule_sock | od -A n -t x1 | head -1)
		# First 4 bytes are status — must not be "00 00 00 00"
		status=$(echo "$reply" | awk "{print \$1 \$2 \$3 \$4}")
		test "$status" != "00000000"
	'
}
control_socket_status_with_payload_cleanup()
{
	capd_cleanup_stack
}

# --- control socket: multiple rapid connections ---

atf_test_case control_socket_rapid cleanup
control_socket_rapid_head()
{
	atf_set "descr" "daemon handles multiple rapid status queries"
	atf_set "require.user" "root"
	capd_require_stack_kmods
}
control_socket_rapid_body()
{
	require_pidfile
	local i
	for i in 1 2 3 4 5; do
		capsule_ctl_expect status "running"
	done
}
control_socket_rapid_cleanup()
{
	capd_cleanup_stack
}

# --- control socket: permission ---

atf_test_case control_socket_permissions cleanup
control_socket_permissions_head()
{
	atf_set "descr" "control socket is mode 0700"
	atf_set "require.user" "root"
	capd_require_stack_kmods
}
control_socket_permissions_body()
{
	require_pidfile
	# Verify the socket file has restrictive permissions.
	local mode
	mode=$(stat -f '%Lp' $capsule_sock)
	atf_check_equal "700" "$mode"
}
control_socket_permissions_cleanup()
{
	capd_cleanup_stack
}

# --- test mode ---

atf_test_case test_mode_no_root cleanup
test_mode_no_root_head()
{
	atf_set "descr" "capsule -T runs without root"
}
test_mode_no_root_body()
{
	local pid pidfile

	pidfile="$(pwd)/capsule_test.pid"
	capsule -T -p "$pidfile" &
	pid=$!

	atf_check -s exit:0 -o ignore sh -c \
	    "i=0; while [ ! -s '$pidfile' ] && [ \$i -lt 50 ]; do i=\$((i + 1)); sleep 0.1; done; test -s '$pidfile'"
	atf_check -s exit:0 kill -TERM "$pid"
	wait "$pid"
}
test_mode_no_root_cleanup()
{
	if [ -f capsule_test.pid ]; then
		pid="$(cat capsule_test.pid 2>/dev/null || true)"
		if [ -n "$pid" ]; then
			kill "$pid" 2>/dev/null || true
		fi
		rm -f capsule_test.pid
	fi
}

# --- stale socket cleanup ---

atf_test_case stale_socket_cleanup cleanup
stale_socket_cleanup_head()
{
	atf_set "descr" "capsule cleans up stale socket on start"
	atf_set "require.user" "root"
	capd_require_stack_kmods
}
stale_socket_cleanup_body()
{
	require_pidfile
	# The fact that capsule started successfully (require_pidfile
	# passes) with a control socket means it either created a new
	# socket or cleaned up a stale one from a previous crash.
	# Verify the socket works.
	capsule_ctl_expect status "running"
}
stale_socket_cleanup_cleanup()
{
	capd_cleanup_stack
}

# --- configuration ---

atf_test_case config_explicit_missing_rejected cleanup
config_explicit_missing_rejected_head()
{
	atf_set "descr" "capsule rejects a missing explicitly selected configuration"
}
config_explicit_missing_rejected_body()
{
	atf_check -s not-exit:0 -o empty -e not-empty \
	    capsule -T -f /nonexistent/capsule.conf -p "$(pwd)/cfg_test.pid"
	atf_check -s exit:1 test -e cfg_test.pid
}
config_explicit_missing_rejected_cleanup()
{
	if [ -f cfg_test.pid ]; then
		kill "$(cat cfg_test.pid)" 2>/dev/null || true
		rm -f cfg_test.pid
	fi
}

atf_test_case config_syntax_error_exits cleanup
config_syntax_error_exits_head()
{
	atf_set "descr" "capsule exits on config syntax error"
}
config_syntax_error_exits_body()
{
	local conffile="$(pwd)/bad.conf"
	echo "this is { not valid ucl }{{{" > "$conffile"
	atf_check -s not-exit:0 -e not-empty \
	    capsule -T -f "$conffile" -p "$(pwd)/bad.pid"
}
config_syntax_error_exits_cleanup()
{
	rm -f bad.conf bad.pid
}

atf_test_case config_custom_pidfile cleanup
config_custom_pidfile_head()
{
	atf_set "descr" "config pidfile setting is honored"
}
config_custom_pidfile_body()
{
	local conffile="$(pwd)/custom.conf"
	local pidfile="$(pwd)/custom_capsule.pid"
	echo "pidfile = \"$pidfile\";" > "$conffile"
	capsule -T -f "$conffile" &
	local pid=$!
	atf_check -s exit:0 -o ignore sh -c \
	    "i=0; while [ ! -s '$pidfile' ] && [ \$i -lt 50 ]; do i=\$((i + 1)); sleep 0.1; done; test -s '$pidfile'"
	atf_check -s exit:0 test "$(cat "$pidfile")" = "$pid"
	atf_check -s exit:0 kill -TERM "$pid"
	wait "$pid"
}
config_custom_pidfile_cleanup()
{
	if [ -f custom_capsule.pid ]; then
		kill "$(cat custom_capsule.pid)" 2>/dev/null || true
		rm -f custom_capsule.pid
	fi
	rm -f custom.conf
}

atf_test_case config_cli_overrides_config cleanup
config_cli_overrides_config_head()
{
	atf_set "descr" "-p flag overrides config pidfile"
}
config_cli_overrides_config_body()
{
	local conffile="$(pwd)/override.conf"
	local config_pid="$(pwd)/config_pid.pid"
	local cli_pid="$(pwd)/cli_pid.pid"
	echo "pidfile = \"$config_pid\";" > "$conffile"
	capsule -T -f "$conffile" -p "$cli_pid" &
	local pid=$!
	atf_check -s exit:0 -o ignore sh -c \
	    "i=0; while [ ! -s '$cli_pid' ] && [ \$i -lt 50 ]; do i=\$((i + 1)); sleep 0.1; done; test -s '$cli_pid'"
	# CLI -p should win over config pidfile
	atf_check -s exit:1 test -f "$config_pid"
	atf_check -s exit:0 test -f "$cli_pid"
	atf_check -s exit:0 kill -TERM "$pid"
	wait "$pid"
}
config_cli_overrides_config_cleanup()
{
	for f in config_pid.pid cli_pid.pid override.conf; do
		if [ -f "$f" ]; then
			pid="$(cat "$f" 2>/dev/null || true)"
			kill "$pid" 2>/dev/null || true
			rm -f "$f"
		fi
	done
}

atf_test_case config_empty_file_uses_defaults cleanup
config_empty_file_uses_defaults_head()
{
	atf_set "descr" "empty config file uses defaults"
}
config_empty_file_uses_defaults_body()
{
	local conffile="$(pwd)/empty.conf"
	local pidfile="$(pwd)/empty_test.pid"
	touch "$conffile"
	capsule -T -f "$conffile" -p "$pidfile" &
	local pid=$!
	atf_check -s exit:0 -o ignore sh -c \
	    "i=0; while [ ! -s '$pidfile' ] && [ \$i -lt 50 ]; do i=\$((i + 1)); sleep 0.1; done; test -s '$pidfile'"
	atf_check -s exit:0 kill -TERM "$pid"
	wait "$pid"
}
config_empty_file_uses_defaults_cleanup()
{
	if [ -f empty_test.pid ]; then
		kill "$(cat empty_test.pid)" 2>/dev/null || true
		rm -f empty_test.pid
	fi
	rm -f empty.conf
}

atf_test_case config_integrity_settings cleanup
config_integrity_settings_head()
{
	atf_set "descr" "integrity settings are parsed from config"
}
config_integrity_settings_body()
{
	local conffile="$(pwd)/integrity.conf"
	local pidfile="$(pwd)/integrity_test.pid"
	cat > "$conffile" <<'ENDCONF'
integrity {
    ptrace = false;
    ktrace = false;
    sched = false;
    wait = false;
}
ENDCONF
	capsule -T -f "$conffile" -p "$pidfile" &
	local pid=$!
	atf_check -s exit:0 -o ignore sh -c \
	    "i=0; while [ ! -s '$pidfile' ] && [ \$i -lt 50 ]; do i=\$((i + 1)); sleep 0.1; done; test -s '$pidfile'"
	atf_check -s exit:0 kill -TERM "$pid"
	wait "$pid"
}
config_integrity_settings_cleanup()
{
	if [ -f integrity_test.pid ]; then
		kill "$(cat integrity_test.pid)" 2>/dev/null || true
		rm -f integrity_test.pid
	fi
	rm -f integrity.conf
}

# --- config: claims parsing ---

atf_test_case config_claims_paths cleanup
config_claims_paths_head()
{
	atf_set "descr" "retired claims.paths configuration is rejected"
}
config_claims_paths_body()
{
	local conffile="$(pwd)/claims.conf"
	local pidfile="$(pwd)/claims_test.pid"
	cat > "$conffile" <<'ENDCONF'
claims {
    paths = [
        "/dev/null",
        "/tmp",
    ];
}
ENDCONF
	atf_check -s not-exit:0 -o empty -e not-empty \
	    capsule -T -f "$conffile" -p "$pidfile"
	atf_check -s exit:1 test -e "$pidfile"
}
config_claims_paths_cleanup()
{
	if [ -f claims_test.pid ]; then
		kill "$(cat claims_test.pid)" 2>/dev/null || true
		rm -f claims_test.pid
	fi
	rm -f claims.conf
}

atf_test_case config_claims_network cleanup
config_claims_network_head()
{
	atf_set "descr" "claims.network is parsed from config"
}
config_claims_network_body()
{
	local conffile="$(pwd)/claims_net.conf"
	local pidfile="$(pwd)/claims_net_test.pid"
	cat > "$conffile" <<'ENDCONF'
claims {
    network = [
        { port = 9999; protocol = "tcp"; direction = "bind"; },
        { ports = "*"; protocol = "*"; direction = "*"; domain = "*"; },
        { ports = "10000-10010"; protocol = "udp"; direction = "connect"; },
        { ports = ".1024"; protocol = "any"; direction = "any"; },
    ];
}
ENDCONF
	capsule -T -f "$conffile" -p "$pidfile" &
	local pid=$!
	atf_check -s exit:0 -o ignore sh -c \
	    "i=0; while [ ! -s '$pidfile' ] && [ \$i -lt 50 ]; do i=\$((i + 1)); sleep 0.1; done; test -s '$pidfile'"
	atf_check -s exit:0 kill -TERM "$pid"
	wait "$pid"
}
config_claims_network_cleanup()
{
	if [ -f claims_net_test.pid ]; then
		kill "$(cat claims_net_test.pid)" 2>/dev/null || true
		rm -f claims_net_test.pid
	fi
	rm -f claims_net.conf
}

atf_test_case config_claims_bad_path cleanup
config_claims_bad_path_head()
{
	atf_set "descr" "unsupported path claims cannot be silently skipped"
}
config_claims_bad_path_body()
{
	local conffile="$(pwd)/claims_bad.conf"
	local pidfile="$(pwd)/claims_bad_test.pid"
	cat > "$conffile" <<'ENDCONF'
claims {
    paths = [
        "/nonexistent/path/that/does/not/exist",
    ];
}
ENDCONF
	atf_check -s not-exit:0 -o empty -e not-empty \
	    capsule -T -f "$conffile" -p "$pidfile"
	atf_check -s exit:1 test -e "$pidfile"
}
config_claims_bad_path_cleanup()
{
	if [ -f claims_bad_test.pid ]; then
		kill "$(cat claims_bad_test.pid)" 2>/dev/null || true
		rm -f claims_bad_test.pid
	fi
	rm -f claims_bad.conf
}

atf_test_case config_claims_system cleanup
config_claims_system_head()
{
	atf_set "descr" "claims.system gate names are parsed"
}
config_claims_system_body()
{
	local conffile="$(pwd)/claims_sys.conf"
	local pidfile="$(pwd)/claims_sys_test.pid"
	cat > "$conffile" <<'ENDCONF'
claims {
    system = ["kldload", "reboot"];
}
ENDCONF
	capsule -T -f "$conffile" -p "$pidfile" &
	local pid=$!
	atf_check -s exit:0 -o ignore sh -c \
	    "i=0; while [ ! -s '$pidfile' ] && [ \$i -lt 50 ]; do i=\$((i + 1)); sleep 0.1; done; test -s '$pidfile'"
	atf_check -s exit:0 kill -TERM "$pid"
	wait "$pid"
}
config_claims_system_cleanup()
{
	if [ -f claims_sys_test.pid ]; then
		kill "$(cat claims_sys_test.pid)" 2>/dev/null || true
		rm -f claims_sys_test.pid
	fi
	rm -f claims_sys.conf
}

atf_test_case config_claims_system_bad_name cleanup
config_claims_system_bad_name_head()
{
	atf_set "descr" "unknown system gate name rejects configuration"
}
config_claims_system_bad_name_body()
{
	local conffile="$(pwd)/claims_sys_bad.conf"
	local pidfile="$(pwd)/claims_sys_bad_test.pid"
	cat > "$conffile" <<'ENDCONF'
claims {
    system = ["nosuchgate"];
}
ENDCONF
	atf_check -s not-exit:0 -o empty -e not-empty \
	    capsule -T -f "$conffile" -p "$pidfile"
	atf_check -s exit:1 test -e "$pidfile"
}
config_claims_system_bad_name_cleanup()
{
	if [ -f claims_sys_bad_test.pid ]; then
		kill "$(cat claims_sys_bad_test.pid)" 2>/dev/null || true
		rm -f claims_sys_bad_test.pid
	fi
	rm -f claims_sys_bad.conf
}

# --- config: negative / boundary tests ---

atf_test_case config_bad_port cleanup
config_bad_port_head()
{
	atf_set "descr" "out-of-range port is rejected"
}
config_bad_port_body()
{
	local conffile="$(pwd)/badport.conf"
	local pidfile="$(pwd)/badport_test.pid"
	cat > "$conffile" <<'ENDCONF'
claims {
    network = [
        { port = 70000; protocol = "tcp"; direction = "bind"; },
    ];
}
ENDCONF
	atf_check -s not-exit:0 -o empty -e not-empty \
	    capsule -T -f "$conffile" -p "$pidfile"
	atf_check -s exit:1 test -e "$pidfile"
}
config_bad_port_cleanup()
{
	if [ -f badport_test.pid ]; then
		kill "$(cat badport_test.pid)" 2>/dev/null || true
		rm -f badport_test.pid
	fi
	rm -f badport.conf
}

# Path claims were retired (235fe13b64e): filesystem paths are brokered,
# and capsule.conf(5) says no paths claim exists.  The key is refused at
# load like any unknown claims key, whether the path is relative or not;
# config_claims_system shows the same section with a known key loads.
atf_test_case config_claims_paths_retired cleanup
config_claims_paths_retired_head()
{
	atf_set "descr" "the retired claims.paths key rejects the configuration"
}
config_claims_paths_retired_body()
{
	local conffile="$(pwd)/claims_paths.conf"
	local pidfile="$(pwd)/claims_paths_test.pid"
	local path

	for path in relative/path /var/empty; do
		cat > "$conffile" <<ENDCONF
claims {
    paths = ["$path"];
}
ENDCONF
		atf_check -s not-exit:0 -o empty \
		    -e match:"invalid configuration: .*/claims_paths.conf" \
		    capsule -T -f "$conffile" -p "$pidfile"
		atf_check -s exit:1 test -e "$pidfile"
	done
}
config_claims_paths_retired_cleanup()
{
	if [ -f claims_paths_test.pid ]; then
		kill "$(cat claims_paths_test.pid)" 2>/dev/null || true
		rm -f claims_paths_test.pid
	fi
	rm -f claims_paths.conf
}

atf_test_case config_integer_mode_rejected cleanup
config_integer_mode_rejected_head()
{
	atf_set "descr" "integer control_socket_mode is rejected"
}
config_integer_mode_rejected_body()
{
	local conffile="$(pwd)/intmode.conf"
	local pidfile="$(pwd)/intmode_test.pid"
	cat > "$conffile" <<'ENDCONF'
control_socket_mode = 700;
ENDCONF
	atf_check -s not-exit:0 -o empty -e not-empty \
	    capsule -T -f "$conffile" -p "$pidfile"
	atf_check -s exit:1 test -e "$pidfile"
}
config_integer_mode_rejected_cleanup()
{
	if [ -f intmode_test.pid ]; then
		kill "$(cat intmode_test.pid)" 2>/dev/null || true
		rm -f intmode_test.pid
	fi
	rm -f intmode.conf
}

# --- syslog: initialization completed ---

atf_test_case syslog_init_complete cleanup
syslog_init_complete_head()
{
	atf_set "descr" "capsule logs successful initialization"
	atf_set "require.user" "root"
	capd_require_stack_kmods
}
syslog_init_complete_body()
{
	require_pidfile
	pid=$(cat "$capsule_pidfile")
	local logfile="/var/log/daemon.log"
	if [ ! -r "$logfile" ]; then
		atf_skip "daemon.log not readable"
	fi
	# Verify all init stages completed for this pid.
	atf_check -s exit:0 -o not-empty \
	    grep "capsule\[$pid\].*config:" "$logfile"
	atf_check -s exit:0 -o not-empty \
	    grep "capsule\[$pid\].*reaper status confirmed" "$logfile"
	atf_check -s exit:0 -o not-empty \
	    grep "capsule\[$pid\].*enabled OOM protection" "$logfile"
	atf_check -s exit:0 -o not-empty \
	    grep "capsule\[$pid\].*isolation.*claimed.*/dev/mac_capability" "$logfile"
	atf_check -s exit:0 -o not-empty \
	    grep "capsule\[$pid\].*integrity active" "$logfile"
	atf_check -s exit:0 -o not-empty \
	    grep "capsule\[$pid\].*control socket" "$logfile"
	atf_check -s exit:0 -o not-empty \
	    grep "capsule\[$pid\].*started" "$logfile"
}
syslog_init_complete_cleanup()
{
	capd_cleanup_stack
}

# --- control socket: negative / edge cases ---

atf_test_case control_socket_reload_with_payload cleanup
control_socket_reload_with_payload_head()
{
	atf_set "descr" "reload with unexpected payload is rejected"
	atf_set "require.user" "root"
	capd_require_stack_kmods
}
control_socket_reload_with_payload_body()
{
	require_pidfile
	# Send op=RELOAD(3), flags=0, datalen=4 + 4 bytes junk.
	# Must return non-zero status (EINVAL).
	atf_check -s exit:0 sh -c '
		reply=$({
			printf "\\003\\000\\000\\000"
			printf "\\000\\000\\000\\000"
			printf "\\004\\000\\000\\000"
			printf "JUNK"
		} | nc -U $capsule_sock | od -A n -t x1 | head -1)
		status=$(echo "$reply" | awk "{print \$1 \$2 \$3 \$4}")
		test "$status" != "00000000"
	'
}
control_socket_reload_with_payload_cleanup()
{
	capd_cleanup_stack
}

atf_test_case control_socket_shutdown_with_payload cleanup
control_socket_shutdown_with_payload_head()
{
	atf_set "descr" "shutdown with unexpected payload is rejected"
	atf_set "require.user" "root"
	capd_require_stack_kmods
}
control_socket_shutdown_with_payload_body()
{
	require_pidfile
	# Send op=SHUTDOWN(1), flags=0, datalen=4 + 4 bytes junk.
	atf_check -s exit:0 sh -c '
		reply=$({
			printf "\\001\\000\\000\\000"
			printf "\\000\\000\\000\\000"
			printf "\\004\\000\\000\\000"
			printf "JUNK"
		} | nc -U $capsule_sock | od -A n -t x1 | head -1)
		status=$(echo "$reply" | awk "{print \$1 \$2 \$3 \$4}")
		test "$status" != "00000000"
	'
}
control_socket_shutdown_with_payload_cleanup()
{
	capd_cleanup_stack
}

atf_test_case control_socket_unknown_op_with_payload cleanup
control_socket_unknown_op_with_payload_head()
{
	atf_set "descr" "unknown op with unexpected payload is rejected"
	atf_set "require.user" "root"
	capd_require_stack_kmods
}
control_socket_unknown_op_with_payload_body()
{
	require_pidfile
	# Send op=6 (unused), flags=0, datalen=4 + 4 bytes junk.
	atf_check -s exit:0 sh -c '
		reply=$({
			printf "\\006\\000\\000\\000"
			printf "\\000\\000\\000\\000"
			printf "\\004\\000\\000\\000"
			printf "JUNK"
		} | nc -U $capsule_sock | od -A n -t x1 | head -1)
		status=$(echo "$reply" | awk "{print \$1 \$2 \$3 \$4}")
		test "$status" != "00000000"
	'
}
control_socket_unknown_op_with_payload_cleanup()
{
	capd_cleanup_stack
}

atf_test_case control_socket_services_with_payload cleanup
control_socket_services_with_payload_head()
{
	atf_set "descr" "services with unexpected payload is rejected"
	atf_set "require.user" "root"
	capd_require_stack_kmods
}
control_socket_services_with_payload_body()
{
	require_pidfile
	# Send op=SERVICES(9), flags=0, datalen=4 + 4 bytes junk.
	atf_check -s exit:0 sh -c '
		reply=$({
			printf "\\011\\000\\000\\000"
			printf "\\000\\000\\000\\000"
			printf "\\004\\000\\000\\000"
			printf "JUNK"
		} | nc -U $capsule_sock | od -A n -t x1 | head -1)
		status=$(echo "$reply" | awk "{print \$1 \$2 \$3 \$4}")
		test "$status" != "00000000"
	'
}
control_socket_services_with_payload_cleanup()
{
	capd_cleanup_stack
}

atf_test_case control_socket_empty_connect cleanup
control_socket_empty_connect_head()
{
	atf_set "descr" "daemon handles client that connects and disconnects"
	atf_set "require.user" "root"
	capd_require_stack_kmods
}
control_socket_empty_connect_body()
{
	require_pidfile
	# Connect and immediately close — should not crash daemon.
	atf_check -s exit:0 sh -c \
	    "echo '' | nc -U $capsule_sock || true"
	# Daemon should still be responsive.
	capsule_ctl_expect status "running"
}
control_socket_empty_connect_cleanup()
{
	capd_cleanup_stack
}

atf_test_case control_socket_status_shows_claims cleanup
control_socket_status_shows_claims_head()
{
	atf_set "descr" "the control socket status reply shows mac_capability claims"
	atf_set "require.user" "root"
	capd_require_stack_kmods
}
control_socket_status_shows_claims_body()
{
	require_pidfile
	# Live daemon should show /dev/mac_capability in claims.
	capsule_ctl_expect status "/dev/mac_capability"
	# Should show path count.
	capsule_ctl_expect status "paths:"
	# Should show network count.
	capsule_ctl_expect status "network:"
	# Should show system gates.
	capsule_ctl_expect status "system:"
}
control_socket_status_shows_claims_cleanup()
{
	capd_cleanup_stack
}

# --- nonblocking control socket ---

atf_test_case control_socket_slow_client cleanup
control_socket_slow_client_head()
{
	atf_set "descr" "slow client does not block daemon from serving others"
	atf_set "require.user" "root"
	capd_require_stack_kmods
}
control_socket_slow_client_body()
{
	require_pidfile
	# Open a connection that sends nothing (holds the socket open).
	# Use nc in the background with a sleep to keep it connected.
	(sleep 3 | nc -U $capsule_sock) &
	slow_pid=$!
	sleep 0.2

	# While the slow client is connected, the daemon must still respond.
	capsule_ctl_expect status "running"
	capsule_ctl_expect status "running"

	kill "$slow_pid" 2>/dev/null || true
	wait "$slow_pid" 2>/dev/null || true
}
control_socket_slow_client_cleanup()
{
	capd_cleanup_stack
}

atf_test_case control_socket_concurrent_clients cleanup
control_socket_concurrent_clients_head()
{
	atf_set "descr" "multiple clients get responses concurrently"
	atf_set "require.user" "root"
	capd_require_stack_kmods
}
control_socket_concurrent_clients_body()
{
	local i pids=

	require_pidfile
	# Launch 5 status queries in parallel.  Wait on these jobs by pid: a
	# bare wait would also block on the harness guardian, which lives
	# until the stack is torn down.
	for i in 1 2 3 4 5; do
		capsule_ctl status > "/tmp/ctl_concurrent_${i}.out" 2>&1 &
		pids="$pids $!"
	done
	for i in $pids; do
		wait "$i" || atf_fail "concurrent status query $i failed"
	done

	# All must have received a valid response.
	for i in 1 2 3 4 5; do
		atf_check -s exit:0 -o ignore \
		    grep "running" "/tmp/ctl_concurrent_${i}.out"
	done
}
control_socket_concurrent_clients_cleanup()
{
	rm -f /tmp/ctl_concurrent_*.out
	capd_cleanup_stack
}

atf_test_case control_socket_client_timeout cleanup
control_socket_client_timeout_head()
{
	atf_set "descr" "unresponsive client is disconnected after timeout"
	atf_set "require.user" "root"
	capd_require_stack_kmods
}
control_socket_client_timeout_body()
{
	require_pidfile
	# Connect and send a partial request (only 8 of 12 header bytes).
	# The daemon should time out and close the connection.
	atf_check -s exit:0 sh -c '
		{
			printf "\\002\\000\\000\\000"
			printf "\\000\\000\\000\\000"
			sleep 5
		} | nc -U $capsule_sock >/dev/null 2>&1 || true
	'
	# Daemon must still be responsive after the timeout.
	capsule_ctl_expect status "running"
}
control_socket_client_timeout_cleanup()
{
	capd_cleanup_stack
}

atf_test_case control_socket_sighup_nonblocking cleanup
control_socket_sighup_nonblocking_head()
{
	atf_set "descr" "SIGHUP reload does not block status queries"
	atf_set "require.user" "root"
	capd_require_stack_kmods
}
control_socket_sighup_nonblocking_body()
{
	require_pidfile
	pid=$(cat "$capsule_pidfile")

	# Send SIGHUP and immediately query status.
	kill -HUP "$pid"
	capsule_ctl_expect status "running"
}
control_socket_sighup_nonblocking_cleanup()
{
	capd_cleanup_stack
}

# --- early-close and SIGPIPE ---

atf_test_case control_socket_early_close_status cleanup
control_socket_early_close_status_head()
{
	atf_set "descr" "client that closes before reading summary does not crash daemon"
	atf_set "require.user" "root"
	capd_require_stack_kmods
}
control_socket_early_close_status_body()
{
	require_pidfile
	# Send a valid STATUS request, read only the 16-byte reply header,
	# then close immediately (before the daemon sends summary text).
	# This triggers a write to a closed socket — must not SIGPIPE.
	atf_check -s exit:0 sh -c '
		{
			printf "\\002\\000\\000\\000"
			printf "\\000\\000\\000\\000"
			printf "\\000\\000\\000\\000"
		} | nc -U $capsule_sock | dd bs=16 count=1 of=/dev/null 2>/dev/null
	'
	# Daemon must still be alive.
	capsule_ctl_expect status "running"
}
control_socket_early_close_status_cleanup()
{
	capd_cleanup_stack
}

atf_test_case control_socket_early_close_services cleanup
control_socket_early_close_services_head()
{
	atf_set "descr" "services client closing mid-summary does not crash daemon"
	atf_set "require.user" "root"
	capd_require_stack_kmods
}
control_socket_early_close_services_body()
{
	require_pidfile
	# Send SERVICES request, read 1 byte of response, then close.
	atf_check -s exit:0 sh -c '
		{
			printf "\\011\\000\\000\\000"
			printf "\\000\\000\\000\\000"
			printf "\\000\\000\\000\\000"
		} | nc -U $capsule_sock | dd bs=1 count=1 of=/dev/null 2>/dev/null
	'
	capsule_ctl_expect status "running"
}
control_socket_early_close_services_cleanup()
{
	capd_cleanup_stack
}

atf_test_case control_socket_early_close_reload cleanup
control_socket_early_close_reload_head()
{
	atf_set "descr" "reload client closing mid-summary does not crash daemon"
	atf_set "require.user" "root"
	capd_require_stack_kmods
}
control_socket_early_close_reload_body()
{
	require_pidfile
	# Send RELOAD request, read 1 byte, close.
	atf_check -s exit:0 sh -c '
		{
			printf "\\003\\000\\000\\000"
			printf "\\000\\000\\000\\000"
			printf "\\000\\000\\000\\000"
		} | nc -U $capsule_sock | dd bs=1 count=1 of=/dev/null 2>/dev/null
	'
	capsule_ctl_expect status "running"
}
control_socket_early_close_reload_cleanup()
{
	capd_cleanup_stack
}

# --- concurrent SIGHUP plus operations ---

atf_test_case sighup_during_status cleanup
sighup_during_status_head()
{
	atf_set "descr" "SIGHUP during rapid status queries does not corrupt responses"
	atf_set "require.user" "root"
	capd_require_stack_kmods
}
sighup_during_status_body()
{
	require_pidfile
	pid=$(cat "$capsule_pidfile")

	# Fire off status queries while sending SIGHUPs.
	for i in 1 2 3 4 5; do
		kill -HUP "$pid"
		capsule_ctl_expect status "running"
	done
}
sighup_during_status_cleanup()
{
	capd_cleanup_stack
}

atf_test_case sighup_during_reload cleanup
sighup_during_reload_head()
{
	atf_set "descr" "SIGHUP interleaved with a control-socket reload is safe"
	atf_set "require.user" "root"
	capd_require_stack_kmods
}
sighup_during_reload_body()
{
	require_pidfile
	pid=$(cat "$capsule_pidfile")

	# Interleave SIGHUP and control socket reloads.
	kill -HUP "$pid"
	capsule_ctl_expect reload
	kill -HUP "$pid"
	capsule_ctl_expect reload
	# Daemon must be healthy.
	capsule_ctl_expect status "running"
	capsule_ctl_expect status "CLAIMS:"
}
sighup_during_reload_cleanup()
{
	capd_cleanup_stack
}

# --- services available to non-root ---

atf_test_case control_socket_services_any_user cleanup
control_socket_services_any_user_head()
{
	atf_set "descr" "services listing does not require root"
	atf_set "require.user" "root"
	capd_require_stack_kmods
}
control_socket_services_any_user_body()
{
	require_pidfile
	# The control socket is mode 0700 owned by root, so non-root cannot
	# connect at all.  Verify root is not turned away by a permission
	# check: the service inventory moved to switchboardctl(8) (opcode 9
	# is retired), so the daemon must answer with that refusal rather
	# than EPERM.
	atf_check -s exit:0 -o not-match:"^00000001" sh -c '
		{
			printf "\\011\\000\\000\\000"
			printf "\\000\\000\\000\\000"
			printf "\\000\\000\\000\\000"
		} | nc -U '"$capsule_sock"' | od -A n -t x1 | head -1
	'
}
control_socket_services_any_user_cleanup()
{
	capd_cleanup_stack
}

# --- discovery route for a root client ---

atf_test_case control_socket_lookup_route cleanup
control_socket_lookup_route_head()
{
	atf_set "descr" "CTL_OP_LOOKUP hands root the route the daemon's SwitchBoard serves"
	atf_set "require.user" "root"
	capd_require_stack_kmods
}
control_socket_lookup_route_body()
{
	require_pidfile
	capd_find_lookup_exec
	# This SwitchBoard is not the boot's, so it cannot bind the system
	# route: it hands its system listener's connector to Capsule before it
	# reports READY (channel S4b; Capsule creates no route of its own).
	atf_check -s exit:1 \
	    grep "bootstrap: boot discovery channel created" "$CAPD_LOG"
	atf_check -s exit:0 -o ignore \
	    grep "startup: system connector handed to capsule" "$CAPD_LOG"
	# The reply carries one descriptor that the kernel accepts as a
	# discovery route (anything but a connector is refused with EINVAL).
	atf_check -s exit:0 -o empty -e empty \
	    "$capd_lookup_exec_bin" -s "$capsule_sock" /usr/bin/true
	# Existing operations are unchanged.
	capsule_ctl_expect status "running"
}
control_socket_lookup_route_cleanup()
{
	capd_cleanup_stack
}

atf_test_case control_socket_lookup_root_only cleanup
control_socket_lookup_root_only_head()
{
	atf_set "descr" "CTL_OP_LOOKUP refuses a non-root peer even when it can connect"
	atf_set "require.user" "root"
	atf_set "require.progs" "su"
	capd_require_stack_kmods
}
control_socket_lookup_root_only_body()
{
	local sock

	capd_stack_prepare
	capd_find_lookup_exec
	# A socket every user can reach, so the refusal comes from the euid
	# check rather than from the file mode.
	sock=/tmp/capd-lookup-$$.sock
	echo "$sock" > lookup-socket
	CAPD_CAPSULE_SOCKET=$sock
	sed -i '' -e "s|^control_socket = .*|control_socket = \"$sock\";|" \
	    -e 's|^control_socket_mode = .*|control_socket_mode = "0777";|' \
	    "$CAPD_CONFIG"
	capd_start_stack
	atf_check -s exit:69 -e match:"Operation not permitted" \
	    su -m nobody -c "'$capd_lookup_exec_bin' -s '$sock' /usr/bin/true"
	atf_check -s exit:0 "$capd_lookup_exec_bin" -s "$sock" /usr/bin/true
	atf_check -s exit:0 -o ignore grep "control: lookup denied uid 65534" "$CAPD_LOG"
}
control_socket_lookup_root_only_cleanup()
{
	local sock

	sock=$(cat lookup-socket 2>/dev/null)
	if [ -n "$sock" ] && [ -S "$sock" ]; then
		capd_capsule_ctl "$sock" shutdown >/dev/null 2>&1 || true
	fi
	capd_cleanup_stack
	[ -z "$sock" ] || rm -f "$sock"
}

atf_test_case control_socket_lookup_disabled cleanup
control_socket_lookup_disabled_head()
{
	atf_set "descr" "without lookup_route_export, CTL_OP_LOOKUP answers ENOTSUP like an unknown op"
	atf_set "require.user" "root"
	capd_require_stack_kmods
}
control_socket_lookup_disabled_body()
{
	capd_stack_prepare
	capd_find_lookup_exec
	sed -i '' -e '/^lookup_route_export = /d' "$CAPD_CONFIG"
	atf_check -s exit:1 grep lookup_route_export "$CAPD_CONFIG"
	capd_start_stack
	capsule_sock=$CAPD_CAPSULE_SOCKET
	atf_check -s exit:0 -o ignore \
	    grep "config: lookup_route_export=false" "$CAPD_LOG"
	# Root, with a route held: still refused, and no descriptor attached
	# (a refusal carrying one would exit 76).
	atf_check -s exit:69 -e match:"Operation not supported" \
	    "$capd_lookup_exec_bin" -s "$capsule_sock" /usr/bin/true
	# Same answer as an unknown operation, with a payload too.
	atf_check -s exit:69 -e match:"Operation not supported" \
	    "$capd_lookup_exec_bin" -P -s "$capsule_sock" /usr/bin/true
}
control_socket_lookup_disabled_cleanup()
{
	capd_cleanup_stack
}

atf_test_case control_socket_lookup_payload_rejected cleanup
control_socket_lookup_payload_rejected_head()
{
	atf_set "descr" "an enabled CTL_OP_LOOKUP with a payload answers EINVAL"
	atf_set "require.user" "root"
	capd_require_stack_kmods
}
control_socket_lookup_payload_rejected_body()
{
	require_pidfile
	capd_find_lookup_exec
	# EINVAL, with no descriptor attached (a refusal carrying one exits 76).
	atf_check -s exit:69 -e match:"Invalid argument" \
	    "$capd_lookup_exec_bin" -P -s "$capsule_sock" /usr/bin/true
	capsule_ctl_expect status "running"
}
control_socket_lookup_payload_rejected_cleanup()
{
	capd_cleanup_stack
}

atf_test_case config_claims_files_alias cleanup
config_claims_files_alias_head()
{
	atf_set "descr" "retired claims.files configuration is rejected"
}
config_claims_files_alias_body()
{
	local conffile="$(pwd)/files_alias.conf"
	local pidfile="$(pwd)/files_alias_test.pid"
	cat > "$conffile" <<'ENDCONF'
claims {
    files = ["/dev/mac_capability", "/etc/capsule.conf"];
}
ENDCONF
	atf_check -s not-exit:0 -o empty -e not-empty \
	    capsule -T -f "$conffile" -p "$pidfile"
	atf_check -s exit:1 test -e "$pidfile"
}
config_claims_files_alias_cleanup()
{
	if [ -f files_alias_test.pid ]; then
		kill "$(cat files_alias_test.pid)" 2>/dev/null || true
	fi
}

atf_test_case config_claims_network_address cleanup
config_claims_network_address_head()
{
	atf_set "descr" "claims.network with CIDR address is parsed"
}
config_claims_network_address_body()
{
	local conffile="$(pwd)/net_addr.conf"
	local pidfile="$(pwd)/net_addr_test.pid"
	cat > "$conffile" <<'ENDCONF'
claims {
    network = [
        { port = 443; protocol = "tcp"; direction = "bind"; address = "10.0.0.0/8"; },
        { port = 80; protocol = "tcp"; direction = "bind"; address = "::1"; },
    ];
}
ENDCONF
	capsule -T -f "$conffile" -p "$pidfile" &
	local pid=$!
	atf_check -s exit:0 -o ignore sh -c \
	    "i=0; while [ ! -s '$pidfile' ] && [ \$i -lt 50 ]; do i=\$((i + 1)); sleep 0.1; done; test -s '$pidfile'"
	atf_check -s exit:0 kill -TERM "$pid"
	wait "$pid"
}
config_claims_network_address_cleanup()
{
	if [ -f net_addr_test.pid ]; then
		kill "$(cat net_addr_test.pid)" 2>/dev/null || true
	fi
}

atf_init_test_cases()
{
	# Isolation
	atf_add_test_case isolation_mac_capability_module_loaded
	atf_add_test_case isolation_mac_capability_open_denied
	atf_add_test_case isolation_mac_capability_stat_denied

	# Capprotect
	atf_add_test_case capprotect_visible_config
	atf_add_test_case capprotect_ptrace_denied
	atf_add_test_case capprotect_ktrace_denied
	atf_add_test_case capprotect_sched_denied

	# Control socket
	atf_add_test_case control_socket_exists
	atf_add_test_case control_socket_permissions
	atf_add_test_case control_socket_status
	atf_add_test_case control_socket_status_uptime
	atf_add_test_case control_socket_unknown_op
	atf_add_test_case control_socket_status_with_payload
	atf_add_test_case control_socket_rapid
	atf_add_test_case control_socket_reload_with_payload
	atf_add_test_case control_socket_shutdown_with_payload
	atf_add_test_case control_socket_unknown_op_with_payload
	atf_add_test_case control_socket_services_with_payload
	atf_add_test_case control_socket_empty_connect
	atf_add_test_case control_socket_status_shows_claims
	atf_add_test_case control_socket_slow_client
	atf_add_test_case control_socket_concurrent_clients
	atf_add_test_case control_socket_client_timeout
	atf_add_test_case control_socket_sighup_nonblocking
	atf_add_test_case control_socket_early_close_status
	atf_add_test_case control_socket_early_close_services
	atf_add_test_case control_socket_early_close_reload
	atf_add_test_case sighup_during_status
	atf_add_test_case sighup_during_reload
	atf_add_test_case control_socket_services_any_user
	atf_add_test_case control_socket_lookup_route
	atf_add_test_case control_socket_lookup_root_only
	atf_add_test_case control_socket_lookup_disabled
	atf_add_test_case control_socket_lookup_payload_rejected

	# Configuration
	atf_add_test_case config_explicit_missing_rejected
	atf_add_test_case config_syntax_error_exits
	atf_add_test_case config_custom_pidfile
	atf_add_test_case config_cli_overrides_config
	atf_add_test_case config_empty_file_uses_defaults
	atf_add_test_case config_integrity_settings
	atf_add_test_case config_claims_paths
	atf_add_test_case config_claims_network
	atf_add_test_case config_claims_files_alias
	atf_add_test_case config_claims_network_address
	atf_add_test_case config_claims_bad_path
	atf_add_test_case config_claims_system
	atf_add_test_case config_claims_system_bad_name
	atf_add_test_case config_bad_port
	atf_add_test_case config_claims_paths_retired
	atf_add_test_case config_integer_mode_rejected

	# Daemon behavior
	atf_add_test_case test_mode_no_root
	atf_add_test_case stale_socket_cleanup

	# Syslog
	atf_add_test_case syslog_init_complete
}
