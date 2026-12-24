#!/usr/libexec/atf-sh
#
# SPDX-License-Identifier: BSD-2-Clause
#
# Copyright (c) 2026 Kory Heard
#
# Kernel identity slice R2 (kernel-identity-and-coalitions.md 3.4): the
# responsible process (responsibility_set(2)) of the units a test-local
# switchboard starts, read back as ps(1)'s rpid (kinfo_proc ki_rpid).  The
# decision is the coalition edge's (responsibility.c):
#
#   switchboard_boot_unit_responsible_is_switchboard
#	a boot unit answers to switchboard (its parent);
#   switchboard_unit_responsible_is_requester
#	a private helper answers to the process that requested it, while
#	switchboard holds no launch grant (its responsibility right);
#   requester_gone_restart_fails
#	the helper's restart, after its requester exited, is refused and
#	never falls back to switchboard (only a request's first launch may:
#	F9, unit-tested in responsibility_test, since a requester cannot be
#	made to exit between its request and that launch on demand);
#   ssh_instance_self_responsible
#	stand-in until S-rc SR5 brings per-connection sshd -i: a unit
#	switchboard decides "self" for on the same native launch path (an
#	on-demand provider an ambient lookup starts) is responsible for
#	itself.
#
# Every case needs the stack tier (a unit issuer: GENERIC-TEST with
# kern.mac_capability.test_issuer=1).  Waits are on events that come on
# every kernel (capd_wait_file on a result or the stack's log, pwait on an
# exit); what R2 changes is read after them, so a kernel or world without
# it fails the check instead of running out the ATF timeout.  Before R2
# every unit answers to the process that started switchboard.

. "$(dirname "$0")/test_helpers.sh"

r2_head()
{
	atf_set "require.user" "root"
	atf_set "timeout" "120"
	require_capsule_stack_kmods
}

# Fail with the stack's log on stderr.
r2_fail()
{
	cat "$logfile" >&2 2>/dev/null
	atf_fail "$1"
}

# The pid of the latest launch of unit <label> the log reports.
r2_started_pid()
{
	# '|' delimits: a label has a '/'.
	sed -n "s|.*service $1: started pid \([0-9][0-9]*\) .*|\1|p" \
	    "$logfile" | tail -n 1
}

# The responsible pid of process <pid> (ps rpid, kinfo_proc ki_rpid).
r2_rpid()
{
	ps -o rpid= -p "$1" | tr -d ' '
}

# Wait for the stack log to contain <text>.
r2_wait_log()
{
	"$(atf_get_srcdir)/capd_wait_file" "$logfile" "$1" ||
	    r2_fail "the log never said: $1"
}

# Follow the stack log from its start and print the first of: "refused"
# (R2 refused the launch for requester <ppid>), "fallback" (R2 launched it
# as switchboard's), "started <pid>" (a launch of org.test.r2gone/probe
# other than <hpid>).  Event-driven (tail -F); the ATF timeout bounds it.
r2_first_after_kill()
{
	local ppid="$1" hpid="$2" tp

	rm -f r2.fifo
	mkfifo r2.fifo || r2_fail "mkfifo"
	tail -n +1 -F "$logfile" > r2.fifo 2>/dev/null &
	tp=$!
	awk -v p="$ppid" -v h="$hpid" '
	index($0, "requester pid " p " uniqueid") &&
	    index($0, "is gone; not launched on its behalf") {
		print "refused"; exit
	}
	index($0, "requester pid " p " uniqueid") &&
	    index($0, "is gone; the launch is switchboard'"'"'s") {
		print "fallback"; exit
	}
	match($0, /service org\.test\.r2gone\/probe: started pid [0-9]+ /) {
		n = split(substr($0, RSTART, RLENGTH), f, " ")
		if (f[n] != h) { print "started " f[n]; exit }
	}' < r2.fifo
	kill "$tp" 2>/dev/null
	wait "$tp" 2>/dev/null
	rm -f r2.fifo
}

# Wait for the parent's helper_open outcome (ok, or failed: a launch the
# attribution refused fails the open; connected: no reply) and fail unless
# it is ok, so a regression fails here instead of running out the timeout.
r2_helper_opened()
{
	local what

	what=$("$(atf_get_srcdir)/capd_wait_file" "${WORK}/helper-parent.out" \
	    "helper_open=ok" "helper_open=failed" "helper_open=connected") ||
	    r2_fail "waiting for the parent's helper_open failed"
	[ "$what" = "helper_open=ok" ] ||
	    r2_fail "the parent's helper_open: ${what}: $(tr '\n' ' ' < "${WORK}/helper-parent.out")"
}

# A bundle <bid> with a boot parent that opens its private helper "probe"
# and reports to helper-parent.out, and the helper, which serves one client
# and holds.  <helper_extra> goes into the helper's Unit.ucl.
r2_helper_bundle()
{
	local bid="$1" helper_extra="$2" dir="${APPS_DIR}/R2Helper.cap"

	find_capd_service_fixture
	mkdir -p "${dir}/Units/parent.unit/bin" "${dir}/Units/probe.unit/bin"
	cat > "${dir}/Bundle.ucl" <<-UCL
	schema = "org.5bsd.capability-bundle";
	bundle_id = "${bid}";
	version = "1.0.0";
	sequence = 1;
	author = "test";
	publisher = "org.test";
	units = ["parent", "probe"];
	UCL
	cat > "${dir}/Units/parent.unit/Unit.ucl" <<-UCL
	activation { boot = true; }
	restart = "never";
	directories = ["${WORK}"];
	arguments = ["helper-open", "probe", "helper-parent.out"];
	UCL
	cp "${capd_service_fixture}" "${dir}/Units/parent.unit/bin/parent"
	chmod 0555 "${dir}/Units/parent.unit/bin/parent"
	cat > "${dir}/Units/probe.unit/Unit.ucl" <<-UCL
	activation { helper = true; }
	${helper_extra}
	directories = ["${WORK}"];
	arguments = ["helper-provider", "helper-probe.out"];
	UCL
	cp "${capd_service_fixture}" "${dir}/Units/probe.unit/bin/probe"
	chmod 0555 "${dir}/Units/probe.unit/bin/probe"
}

atf_test_case switchboard_boot_unit_responsible_is_switchboard cleanup
switchboard_boot_unit_responsible_is_switchboard_head()
{
	atf_set "descr" "A boot unit's responsible process is switchboard," \
	    "set before the unit executes (responsibility_set(2), R2)"
	r2_head
}
switchboard_boot_unit_responsible_is_switchboard_body()
{
	local upid sbpid rpid what

	require_mac_capability
	capd_require_unit_issuer
	make_fixture_svc system org.test.r2boot 'restart = "never";' \
	    lifecycle-hold "${WORK}/r2boot.pid" - x >/dev/null
	start_stack
	# Its launch is attributed before "started pid" is logged; a refused
	# attribution is logged instead.
	what=$("$(atf_get_srcdir)/capd_wait_file" "$logfile" \
	    "service org.test.r2boot/r2boot: started pid" \
	    "responsibility: org.test.r2boot/r2boot: responsibility_set") ||
	    r2_fail "waiting for the boot unit's launch failed"
	case $what in
	*"started pid") ;;
	*) r2_fail "the boot unit's attribution was refused" ;;
	esac
	"$(atf_get_srcdir)/capd_wait_file" "${WORK}/r2boot.pid" ||
	    r2_fail "the boot unit did not start"
	upid=$(cat "${WORK}/r2boot.pid")
	sbpid=$(ps -o ppid= -p "$upid" | tr -d ' ')
	[ -n "$sbpid" ] || r2_fail "the unit $upid is gone"
	# The unit's parent is switchboard.
	[ "$(ps -o comm= -p "$sbpid")" = switchboard ] ||
	    r2_fail "the unit's parent $sbpid is $(ps -o comm= -p "$sbpid")"
	rpid=$(r2_rpid "$upid")
	[ "$rpid" = "$sbpid" ] ||
	    r2_fail "boot unit $upid answers to $rpid, not switchboard $sbpid"
}
switchboard_boot_unit_responsible_is_switchboard_cleanup()
{
	cleanup_common
}

atf_test_case switchboard_unit_responsible_is_requester cleanup
switchboard_unit_responsible_is_requester_head()
{
	atf_set "descr" "A private helper's responsible process is the" \
	    "process that requested it, named by the request's stamp (R2)"
	r2_head
}
switchboard_unit_responsible_is_requester_body()
{
	local ppid hpid rpid

	require_mac_capability
	capd_require_unit_issuer
	start_stack
	r2_helper_bundle org.test.r2req 'restart = "never";'
	reload_stack
	r2_helper_opened
	ppid=$(r2_started_pid org.test.r2req/parent)
	hpid=$(r2_started_pid org.test.r2req/probe)
	[ -n "$ppid" ] && [ -n "$hpid" ] ||
	    r2_fail "no launch of the parent ($ppid) or the helper ($hpid)"
	rpid=$(r2_rpid "$hpid")
	[ "$rpid" = "$ppid" ] ||
	    r2_fail "helper $hpid answers to $rpid, not its requester $ppid"
	# Review 1 M1/L2: switchboard holds no grant (as before R2), so no
	# launch child is parked with one; the attribution above came from
	# the responsibility right its image took at exec.
	grep -q "launch grant dropped (auth_self: " "$logfile" ||
	    r2_fail "switchboard did not report its grant dropped"
	! grep -q "launch grant still held after auth_clear" "$logfile" ||
	    r2_fail "switchboard still holds its launch grant"
}
switchboard_unit_responsible_is_requester_cleanup()
{
	cleanup_common
}

atf_test_case requester_gone_restart_fails cleanup
requester_gone_restart_fails_head()
{
	atf_set "descr" "A helper restarted after its (unsupervised)" \
	    "requester exited is not launched on its behalf, and never" \
	    "falls back to switchboard: only a request's first launch may" \
	    "(F9 with review 1 M3, R2)"
	r2_head
}
requester_gone_restart_fails_body()
{
	local ppid hpid h2 what

	require_mac_capability
	capd_require_unit_issuer
	start_stack
	# The helper is launched again after it fails.
	r2_helper_bundle org.test.r2gone 'restart = "on-failure";'
	reload_stack
	r2_helper_opened
	ppid=$(r2_started_pid org.test.r2gone/parent)
	hpid=$(r2_started_pid org.test.r2gone/probe)
	[ -n "$ppid" ] && [ -n "$hpid" ] ||
	    r2_fail "no launch of the parent ($ppid) or the helper ($hpid)"
	[ "$(r2_rpid "$hpid")" = "$ppid" ] ||
	    r2_fail "helper $hpid answers to $(r2_rpid "$hpid"), not $ppid"
	# The requester (restart = "never") exits, and switchboard reaps it
	# (an unreaped zombie could still be named) before it logs the stop.
	kill -TERM "$ppid" || r2_fail "cannot signal the requester $ppid"
	pwait "$ppid"
	r2_wait_log "service org.test.r2gone/parent: stopped"
	# The helper fails; its restart finds the requester gone.  Wait for
	# what comes first: R2's answer for the requester (refused, or the
	# fallback to switchboard) or a new launch of the helper, which a
	# switchboard without R2 makes (review 2 R2-L1).
	kill -KILL "$hpid" || r2_fail "cannot signal the helper $hpid"
	what=$(r2_first_after_kill "$ppid" "$hpid")
	case $what in
	refused) ;;
	fallback) r2_fail "the restart fell back to switchboard" ;;
	started*) r2_fail "the helper started again as ${what#started }" ;;
	*) r2_fail "the log ended without an answer ($what)" ;;
	esac
	h2=$(r2_started_pid org.test.r2gone/probe)
	[ "$h2" = "$hpid" ] || r2_fail "the helper started again as $h2"
}
requester_gone_restart_fails_cleanup()
{
	cleanup_common
}

atf_test_case ssh_instance_self_responsible cleanup
ssh_instance_self_responsible_head()
{
	atf_set "descr" "Stand-in until SR5's per-connection sshd -i: a unit" \
	    "an ambient lookup starts on demand is responsible for itself" \
	    "(disclaimed before it executes, R2)"
	r2_head
}
ssh_instance_self_responsible_body()
{
	local ppid rpid

	require_mac_capability
	capd_require_unit_issuer
	find_capd_service_fixture
	capd_find_lookup_exec
	make_svc_bin system org.test.r2self.svc \
	    "activation { ipc = [\"org.test.r2self.svc\"]; }
visible = [\"user\"];
arguments = [\"idle-provider\", \"org.test.r2self.svc\", \"3600\",
    \"${WORK}/r2self\"];" \
	    "$capd_service_fixture" >/dev/null
	start_stack
	"$capd_lookup_exec_bin" -s "$CAPD_CAPSULE_SOCKET" \
	    "$(atf_get_srcdir)/service_probe" org.test.r2self.svc \
	    > r2self.probe 2>&1 ||
	    r2_fail "the lookup failed: $(cat r2self.probe)"
	"$(atf_get_srcdir)/capd_wait_file" "${WORK}/r2self.launch1" ||
	    r2_fail "the provider did not start"
	ppid=$(sed -n 's/^pid=//p' "${WORK}/r2self.launch1")
	rpid=$(r2_rpid "$ppid")
	[ "$rpid" = "$ppid" ] ||
	    r2_fail "provider $ppid answers to $rpid, not to itself"
}
ssh_instance_self_responsible_cleanup()
{
	cleanup_common
	rm -f r2self.probe
}

atf_init_test_cases()
{
	atf_add_test_case switchboard_boot_unit_responsible_is_switchboard
	atf_add_test_case switchboard_unit_responsible_is_requester
	atf_add_test_case requester_gone_restart_fails
	atf_add_test_case ssh_instance_self_responsible
}
