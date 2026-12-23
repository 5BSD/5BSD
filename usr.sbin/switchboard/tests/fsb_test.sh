#
# SPDX-License-Identifier: BSD-2-Clause
#
# Copyright (c) 2026 Kory Heard
#
# FSB: SwitchBoard follows supervision (dq-supervision-follows-
# responsibility.md rev 2.3.11-2.3.13: F-6 as G-6 and H-1 to H-3 amend it).
#
# Stack tier: a unit issuer (GENERIC-TEST, kern.mac_capability.test_issuer=1)
# and test access to dq(4) (debug.dq.unverified_open="1" in the loader;
# vm-provider.sh STACK_TIER=1 KERNEL_TIER=test PLANE_OFF=1 LOADER_EXTRA=...).
#
# A running unit cannot be attached (DQ_IOC_ATTACH refuses a process that has
# executed: EBUSY), which g7_running_unit_attach_refused pins (step 0a of the
# FSB handoff).  So the requesters are attached at their exec instead (the
# G-7 fallback): fsb_guard, the exec guard, answers ATTACH with an exec
# attach token of fsb_supervisor's queue for the parents' image, in the order
# H-1 gives (guard listening, supervisor sends its token, guard armed, then
# the parents start).  Parents are path-activated units: the test starts one
# by writing to its trigger file, after the guard is armed.
#
# Results: a parent writes "pid=<n>" and "phase=waiting" when it is ready,
# waits for one byte on its FIFO, acts, and appends its outcome and "done=1".
# Every wait is on a file event (capd_wait_file), and on the process that
# would write it where one is known (-p: the wait fails when it exits).
#
# Exec guard caveat: while fsb_guard is armed every exec on the guest is held
# for its answer, the test's own commands included; it answers all but its
# target PASS at once.  Cleanup stops it first.

. "$(dirname "$0")/test_helpers.sh"

fsb_wait()
{
	"$(atf_get_srcdir)/capd_wait_file" "$@"
}

# Wait until <file>, written by the fixture running as <pid>, has one of the
# texts.  Fails when the fixture exits first, and when it reports an error:
# it writes "event=fixture-error" and then holds, so no other event comes.
fsb_wait_result()
{
	local file got pid

	pid="$1"
	file="$2"
	shift 2
	got=$(fsb_wait -p "$pid" "$file" "$@" "event=fixture-error") ||
	    return 1
	[ "$got" != "event=fixture-error" ]
}
fsb_fail()
{
	cat "$logfile" >&2 2>/dev/null
	atf_fail "$1"
}

# The private stack is still up (as switchboard_svc_test.sh checks).
assert_stack_alive()
{
	if ! capd_guardian_is_running; then
		cat "$logfile" 2>/dev/null
		atf_fail "capsule exited unexpectedly"
	fi
	capd_capsule_ctl "$sockpath" status | grep -q running ||
	    atf_fail "Capsule status request failed"
}

# On a failed body, the pieces' own output: the guard, the supervisors,
# the parents' results, the fixtures' stderr and the stack log, so that a
# failure is diagnosable from the report alone.
fsb_dump()
{
	local rc=$? f

	[ "$rc" -eq 0 ] && return 0
	for f in "$WORK"/guard.out "$WORK"/sup*.out "$WORK"/p?.out \
	    "$WORK"/fixture-errors "$WORK"/fixture-init-failure.result; do
		[ -f "$f" ] || continue
		echo "==== $f" >&2
		cat "$f" >&2
	done
	if [ -n "${logfile:-}" ] && [ -f "$logfile" ]; then
		echo "==== $logfile" >&2
		cat "$logfile" >&2
	fi
	return "$rc"
}

# The rig: a unit issuer, dq(4) with test access, and the programs.
fsb_require()
{
	local p v

	trap fsb_dump EXIT
	capd_require_unit_issuer
	[ -c /dev/dq ] || atf_fail "/dev/dq is missing"
	if v=$(sysctl -n debug.dq.unverified_open 2>/dev/null) &&
	    [ "$v" != 1 ]; then
		atf_fail "test kernel without test access to dq(4): set" \
		    "debug.dq.unverified_open=\"1\" in LOADER_EXTRA (it reads $v)"
	fi
	fsb_dir=$(atf_get_srcdir)
	for p in fsb_supervisor fsb_dqstatus fsb_guard capd_wait_file; do
		[ -x "$fsb_dir/$p" ] || atf_fail "$p is not installed"
	done
	find_capd_service_fixture
	prepare_paths
}

fsb_head()
{
	atf_set "require.user" "root"
	# Every wait below ends on an event, so this bounds a hang only.  A
	# case took 60 to 234 s at a host load of 15 to 24, and the default
	# 300 s once ended one that was not stuck: 900 is three times that.
	atf_set "timeout" "900"
	require_capsule_stack_kmods
}

# The FSB bundle org.test.fsb (a System bundle of the private stack):
# parenta, parentb, parentc, path-activated by $WORK/p<X>.go and sharing one
# image (hard links of $WORK/fsb-parent.bin, so the guard names them all by
# one file), and the private helper probe.
#   fsb_bundle <probe extra UCL> <A arguments> <B arguments> <C arguments>
#       [parent extra UCL]
fsb_bundle()
{
	local probe_extra="$1" pextra="${5:-}" dir u args

	dir="${APPS_DIR}/Fsb.cap"
	mkdir -p "$dir/Units/probe.unit/bin"
	cat > "$dir/Bundle.ucl" <<-UCL
	schema = "org.5bsd.capability-bundle";
	bundle_id = "org.test.fsb";
	version = "1.0.0";
	sequence = 1;
	author = "test";
	publisher = "org.test";
	units = ["parenta", "parentb", "parentc", "probe"];
	UCL
	cp "$capd_service_fixture" "$WORK/fsb-parent.bin"
	chmod 0555 "$WORK/fsb-parent.bin"
	for u in a b c; do
		case $u in
		a) args=$2 ;;
		b) args=$3 ;;
		c) args=$4 ;;
		esac
		mkdir -p "$dir/Units/parent$u.unit/bin"
		: > "$WORK/p$u.go"
		rm -f "$WORK/p$u.trigger" "$WORK/p$u.out"
		mkfifo "$WORK/p$u.trigger"
		ln "$WORK/fsb-parent.bin" "$dir/Units/parent$u.unit/bin/parent$u"
		cat > "$dir/Units/parent$u.unit/Unit.ucl" <<-UCL
		activation { path { path = "$WORK/p$u.go"; } }
		restart = "never";
		directories = ["$WORK"];
		arguments = [$args];
		$pextra
		UCL
	done
	cat > "$dir/Units/probe.unit/Unit.ucl" <<-UCL
	activation { helper = true; }
	restart = "never";
	directories = ["$WORK"];
	arguments = ["helper-provider-all", "helper-probe.out"];
	$probe_extra
	UCL
	cp "$capd_service_fixture" "$dir/Units/probe.unit/bin/probe"
	chmod 0555 "$dir/Units/probe.unit/bin/probe"
	fsb_parent_image="$WORK/fsb-parent.bin"
	fsb_probe_image="$dir/Units/probe.unit/bin/probe"
}

# The arguments of a parent in mode helper-open-trigger, opening probe.
fsb_opener()
{
	echo "\"helper-open-trigger\", \"p$1.trigger\", \"probe\", \"p$1.out\""
}

# The pid of the latest "service <instance>: started pid <n>" line.
fsb_started_pid()
{
	sed -n "s|.*service $1: started pid \\([0-9][0-9]*\\) .*|\\1|p" \
	    "$logfile" | tail -n 1
}

# Wait for the launch of <unit>: 0 once its process is started, 1 when
# SwitchBoard reports the launch failed.
fsb_wait_started()
{
	local line

	line=$(fsb_wait "$logfile" "service $1: started pid" \
	    "service $1: exec failed" "svc_exec $1: launch aborted") ||
	    return 1
	case "$line" in
	*": started pid") return 0 ;;
	esac
	return 1
}

# Start parent<X> by its path trigger; set fsb_pid to its pid once it is
# ready ("phase=waiting" in p<X>.out).
fsb_launch()
{
	local u="$1"

	echo go >> "$WORK/p$u.go"
	fsb_wait_started "org.test.fsb/parent$u" ||
	    fsb_fail "parent$u was not launched"
	fsb_pid=$(fsb_started_pid "org.test.fsb/parent$u")
	[ -n "$fsb_pid" ] || fsb_fail "parent$u: no pid in its launch line"
	fsb_wait_result "$fsb_pid" "$WORK/p$u.out" "phase=waiting" ||
	    fsb_fail "parent$u ($fsb_pid) did not become ready: $(cat "$WORK/p$u.out")"
}

# Trigger parent<X> (pid fsb_pid of its launch) and wait for its outcome.
fsb_trigger()
{
	local u="$1" pid="$2"

	printf t > "$WORK/p$u.trigger"
	fsb_wait_result "$pid" "$WORK/p$u.out" "done=1" ||
	    fsb_fail "parent$u ($pid) has no outcome: $(cat "$WORK/p$u.out")"
}

# Require fsb_dqstatus of <pid> to print "flags=<flags> qgid=<id>".
# atf_check runs a program, never a shell function, so it names the program.
fsb_check_status()
{
	atf_check -s exit:0 -o inline:"flags=$2 qgid=$3\n" \
	    "$fsb_dir/fsb_dqstatus" "$1"
}

# The H-1 order: fsb_guard for <image>, <count> ATTACH answers, with the
# token of a new fsb_supervisor (further arguments go to it); sets
# fsb_qgid, fsb_guard_pid, fsb_sup_pid and fsb_sup_out.
fsb_guard_start()
{
	local image="$1" count="$2" n
	shift 2

	n=$((${fsb_nsup:-0} + 1))
	fsb_nsup=$n
	rm -f "$WORK/guard.sock" "$WORK/guard.out"
	"$fsb_dir/fsb_guard" -s "$WORK/guard.sock" -i "$image" -n "$count" \
	    > "$WORK/guard.out" 2>&1 &
	fsb_guard_pid=$!
	echo "$fsb_guard_pid" > "$WORK/guard.pid"
	fsb_wait -p "$fsb_guard_pid" "$WORK/guard.out" "guard: listening" ||
	    fsb_fail "guard: $(cat "$WORK/guard.out")"
	fsb_sup_out="$WORK/sup$n.out"
	"$fsb_dir/fsb_supervisor" -t "$WORK/guard.sock" "$@" \
	    > "$fsb_sup_out" 2>&1 &
	fsb_sup_pid=$!
	echo "$fsb_sup_pid" >> "$WORK/sup.pids"
	fsb_wait -p "$fsb_sup_pid" "$fsb_sup_out" "fsb: token sent" ||
	    fsb_fail "supervisor: $(cat "$fsb_sup_out")"
	fsb_wait -p "$fsb_guard_pid" "$WORK/guard.out" "guard: armed" ||
	    fsb_fail "guard: $(cat "$WORK/guard.out")"
	fsb_qgid=$(sed -n 's/^fsb: qgid //p' "$fsb_sup_out")
	case "$fsb_qgid" in
	''|0|*[!0-9]*) fsb_fail "no queue id: $(cat "$fsb_sup_out")" ;;
	esac
}

# Stop the guard (its binding ends with it).
fsb_guard_stop()
{
	[ -n "${fsb_guard_pid:-}" ] || return 0
	kill "$fsb_guard_pid" 2>/dev/null
	wait "$fsb_guard_pid" 2>/dev/null
	fsb_guard_pid=
	rm -f "$WORK/guard.pid"
}

# Require "guard: attach pid <pid>" (m: the attach happened).
fsb_require_attach()
{
	grep -q "^guard: attach pid $1\$" "$WORK/guard.out" ||
	    fsb_fail "the guard did not attach pid $1: $(cat "$WORK/guard.out")"
}

fsb_cleanup()
{
	local p

	# The guard first: while it is bound every exec waits for it.
	if [ -r "$WORK/guard.pid" ]; then
		read -r p < "$WORK/guard.pid"
		kill "$p" 2>/dev/null
	fi
	if [ -r "$WORK/sup.pids" ]; then
		while read -r p; do
			kill "$p" 2>/dev/null
		done < "$WORK/sup.pids"
	fi
	cleanup_common
	rm -f guard.pid guard.out guard.sock sup.pids sup*.out p?.go \
	    p?.trigger p?.out helper-probe.out fsb-parent.bin gate gate.reached \
	    reached.out
}

# FSB review 1 H1: no run container was refused (a name another instance
# held) or failed to be removed (removed under another name than its own).
fsb_check_containers()
{
	if grep -Eq 'runtime container: File exists|runtime cleanup: remove' \
	    "$logfile"; then
		fsb_fail "a run container collided or leaked"
	fi
}

# SwitchBoard's pid, from Capsule's log line.
fsb_switchboard_pid()
{
	sed -n 's/.*bootstrap: started switchboard pid \([0-9][0-9]*\).*/\1/p' \
	    "$logfile" | tail -n 1
}

# SB-6: neither SwitchBoard nor Capsule is supervised.
fsb_check_sb6()
{
	local sb cap

	sb=$(fsb_switchboard_pid)
	cap=$daemon_pid
	[ -n "$sb" ] && [ -n "$cap" ] || fsb_fail "no SwitchBoard/Capsule pid"
	fsb_check_status "$sb" 0x0 0
	fsb_check_status "$cap" 0x0 0
}

# ===================================================================
# Step 0a (G-7): a running unit cannot be attached
# ===================================================================

atf_test_case g7_running_unit_attach_refused cleanup
g7_running_unit_attach_refused_head()
{
	atf_set "descr" "FSB step 0a (G-7): DQ_IOC_ATTACH of a running" \
	    "capability-mode unit is refused (EPERM, from the attach's debug" \
	    "check, which comes before the executed-process EBUSY), and the" \
	    "unit keeps running unsupervised; so the FSB pins attach their" \
	    "requesters at their exec through the exec guard"
	fsb_head
}
g7_running_unit_attach_refused_body()
{
	local pid out

	fsb_require
	fsb_bundle "" "$(fsb_opener a)" "$(fsb_opener b)" "$(fsb_opener c)"
	start_stack
	fsb_launch a
	pid=$fsb_pid
	out="$WORK/sup1.out"
	"$fsb_dir/fsb_supervisor" -p "$pid" > "$out" 2>&1 &
	echo $! >> "$WORK/sup.pids"
	fsb_wait -p $! "$out" "fsb: attach pid $pid error" ||
	    fsb_fail "supervisor: $(cat "$out")"
	atf_check -s exit:0 -o match:"^fsb: attach pid $pid error 1\$" \
	    cat "$out"
	# (+) the unit runs on, not supervised.
	kill -0 "$pid" 2>/dev/null || fsb_fail "the unit $pid is gone"
	fsb_check_status "$pid" 0x0 0
	assert_stack_alive
}
g7_running_unit_attach_refused_cleanup()
{
	fsb_cleanup
}

# ===================================================================
# SB-1, SB-6, SB-13: a supervised requester's helper is its own instance
# ===================================================================

# parenta attached to Q (guard, one ATTACH), opens the helper; then
# parentb, unattached, does.  Sets sb1_a, sb1_h1, sb1_b, sb1_h2.
fsb_sb1_flow()
{
	local h1 h2

	fsb_bundle "" "$(fsb_opener a)" "$(fsb_opener b)" "$(fsb_opener c)"
	start_stack
	sb1_sbexecgen=$(ps -o execgen= -p "$(fsb_switchboard_pid)" | tr -d ' ')
	fsb_guard_start "$fsb_parent_image" 1
	fsb_launch a
	sb1_a=$fsb_pid
	fsb_require_attach "$sb1_a"
	fsb_check_status "$sb1_a" 0x1 "$fsb_qgid"
	fsb_trigger a "$sb1_a"
	atf_check -s exit:0 -o match:'^helper_open=ok$' cat "$WORK/pa.out"
	atf_check -s exit:0 -o match:'^received=pong$' cat "$WORK/pa.out"
	grep -q "on_demand: launching 'org.test.fsb/probe@q$fsb_qgid'" \
	    "$logfile" || fsb_fail "no keyed launch logged"
	h1=$(fsb_started_pid "org.test.fsb/probe@q$fsb_qgid")
	[ -n "$h1" ] || fsb_fail "helper H1 was not started"
	sb1_h1=$h1
	fsb_check_status "$h1" 0x1 "$fsb_qgid"
	grep -q "^fsb: follow pid $h1 setter " "$fsb_sup_out" ||
	    fsb_fail "no FOLLOW of H1 ($h1): $(cat "$fsb_sup_out")"
	grep -Eq "^fsb: pid $h1 op [0-9]+ path .*helper-probe\\.out\$" \
	    "$fsb_sup_out" || fsb_fail "H1's open was not posted"
	# (+) parenta's own lookups were posted.
	grep -q "^fsb: pid $sb1_a op " "$fsb_sup_out" ||
	    fsb_fail "parenta's lookups were not posted"

	# parentb, unattached (the guard gave its one ATTACH).
	fsb_launch b
	sb1_b=$fsb_pid
	fsb_check_status "$sb1_b" 0x0 0
	fsb_trigger b "$sb1_b"
	atf_check -s exit:0 -o match:'^helper_open=ok$' cat "$WORK/pb.out"
	atf_check -s exit:0 -o match:'^received=pong$' cat "$WORK/pb.out"
	h2=$(fsb_started_pid "org.test.fsb/probe")
	[ -n "$h2" ] || fsb_fail "helper H2 was not started"
	[ "$h2" != "$h1" ] || fsb_fail "parentb reached the keyed helper"
	sb1_h2=$h2
	fsb_check_status "$h2" 0x0 0
	if grep -q "^fsb: pid $h2 " "$fsb_sup_out"; then
		fsb_fail "H2's lookups were posted to Q"
	fi
}

atf_test_case sb1_supervised_requester_gets_keyed_helper cleanup
sb1_supervised_requester_gets_keyed_helper_head()
{
	atf_set "descr" "FSB SB-1: a requester attached to queue Q opens a" \
	    "private helper: the helper is a keyed instance (probe@q<Q>)" \
	    "that follows Q (FOLLOW, attached, its lookups posted); an" \
	    "unattached requester then gets another, unattached instance"
	fsb_head
}
sb1_supervised_requester_gets_keyed_helper_body()
{
	fsb_require
	fsb_sb1_flow
	fsb_check_sb6
	assert_stack_alive
}
sb1_supervised_requester_gets_keyed_helper_cleanup()
{
	fsb_cleanup
}

atf_test_case sb6_switchboard_never_supervised cleanup
sb6_switchboard_never_supervised_head()
{
	atf_set "descr" "FSB SB-6 (R-D12): after a full SB-1, SwitchBoard and" \
	    "Capsule are not supervised and SwitchBoard ran no new image;" \
	    "(+) the supervised requester reads ATTACHED"
	fsb_head
}
sb6_switchboard_never_supervised_body()
{
	fsb_require
	fsb_sb1_flow
	fsb_check_sb6
	atf_check -s exit:0 -o inline:"$sb1_sbexecgen\n" \
	    sh -c "ps -o execgen= -p $(fsb_switchboard_pid) | tr -d ' '"
	fsb_check_status "$sb1_a" 0x1 "$fsb_qgid"
	assert_stack_alive
}
sb6_switchboard_never_supervised_cleanup()
{
	fsb_cleanup
}

atf_test_case sb13_keyed_helper_checks_in cleanup
sb13_keyed_helper_checks_in_head()
{
	atf_set "descr" "FSB SB-13: SB-1's followed helper claimed its name," \
	    "reported ready by its launch token (latched once) and is listed" \
	    "RUNNING as probe@q<Q> by switchboardctl status"
	fsb_head
}
sb13_keyed_helper_checks_in_body()
{
	use_private_control
	fsb_require
	fsb_sb1_flow
	grep -q "naming: 'helper.org.test.fsb.probe' registered by" \
	    "$logfile" || fsb_fail "the helper name was not registered"
	[ "$(grep -c "service org.test.fsb/probe: launch token latched" \
	    "$logfile")" -ge 1 ] || fsb_fail "no launch token latch logged"
	fsb_guard_stop
	atf_check -s exit:0 \
	    -o match:"org\\.test\\.fsb/probe@q$fsb_qgid +running" \
	    "$SWITCHBOARDCTL" status
	assert_stack_alive
}
sb13_keyed_helper_checks_in_cleanup()
{
	fsb_cleanup
}

# ===================================================================
# SB-2: requesters on one queue share an instance
# ===================================================================

atf_test_case sb2_keyed_coalescing_by_queue cleanup
sb2_keyed_coalescing_by_queue_head()
{
	atf_set "descr" "FSB SB-2: parenta and parentb attached to Q share one" \
	    "keyed helper; parentc attached to Q2 gets its own"
	fsb_head
}
sb2_keyed_coalescing_by_queue_body()
{
	local a b c q q2 h h2 sup1

	fsb_require
	fsb_bundle "" "$(fsb_opener a)" "$(fsb_opener b)" "$(fsb_opener c)"
	start_stack
	fsb_guard_start "$fsb_parent_image" 2
	q=$fsb_qgid
	sup1=$fsb_sup_out
	fsb_launch a
	a=$fsb_pid
	fsb_launch b
	b=$fsb_pid
	fsb_require_attach "$a"
	fsb_require_attach "$b"
	fsb_guard_stop
	fsb_guard_start "$fsb_parent_image" 1
	q2=$fsb_qgid
	fsb_launch c
	c=$fsb_pid
	fsb_require_attach "$c"
	[ "$q" != "$q2" ] || fsb_fail "one queue id for two queues"

	fsb_trigger a "$a"
	fsb_trigger b "$b"
	fsb_trigger c "$c"
	for u in a b c; do
		atf_check -s exit:0 -o match:'^received=pong$' \
		    cat "$WORK/p$u.out"
	done
	[ "$(grep -c "on_demand: launching 'org.test.fsb/probe@q$q'" \
	    "$logfile")" -eq 1 ] || fsb_fail "Q's helper launched twice"
	h=$(fsb_started_pid "org.test.fsb/probe@q$q")
	h2=$(fsb_started_pid "org.test.fsb/probe@q$q2")
	[ -n "$h" ] && [ -n "$h2" ] || fsb_fail "a keyed helper is missing"
	[ "$h" != "$h2" ] || fsb_fail "Q2 reached Q's helper"
	fsb_check_status "$h" 0x1 "$q"
	fsb_check_status "$h2" 0x1 "$q2"
	# (+) each requester's own lookups were posted to its own queue.
	grep -q "^fsb: pid $a op " "$sup1" || fsb_fail "A not posted to Q"
	grep -q "^fsb: pid $c op " "$fsb_sup_out" ||
	    fsb_fail "C not posted to Q2"
	fsb_check_containers
	fsb_check_sb6
	assert_stack_alive
}
sb2_keyed_coalescing_by_queue_cleanup()
{
	fsb_cleanup
}

# ===================================================================
# SB-3: shared units stay shared
# ===================================================================

# SB-3 covers the SYSTEM provider only.  The per-user-agent half of the
# design row is dropped (coordinator, 2026-12-21): the harness has no helper
# for a per-user agent of a given uid, and R2 already pins per-user agents as
# responsible for themselves.
atf_test_case sb3_shared_provider_stays_shared cleanup
sb3_shared_provider_stays_shared_head()
{
	atf_set "descr" "FSB SB-3 (R-D11): a supervised requester's on-demand" \
	    "SYSTEM provider (user-visible) is launched unattached and" \
	    "responsible for itself, under no key"
	fsb_head
}
sb3_shared_provider_stays_shared_body()
{
	local a p

	fsb_require
	make_svc_bin system org.test.fsb3.svc \
	    "activation { ipc = [\"org.test.fsb3.svc\"]; }
visible = [\"user\"];
arguments = [\"idle-provider\", \"org.test.fsb3.svc\", \"3600\",
    \"$(pwd)/fsb3\"];" \
	    "$capd_service_fixture" >/dev/null
	fsb_bundle "" "\"connect\", \"org.test.fsb3.svc\", \"pa.out\"" \
	    "$(fsb_opener b)" "$(fsb_opener c)"
	start_stack
	fsb_guard_start "$fsb_parent_image" 1
	echo go >> "$WORK/pa.go"
	fsb_wait_started "org.test.fsb/parenta" ||
	    fsb_fail "parenta was not launched"
	a=$(fsb_started_pid "org.test.fsb/parenta")
	fsb_require_attach "$a"
	fsb_wait_result "$a" "$WORK/pa.out" "confined=" "errno=" ||
	    fsb_fail "parenta has no outcome: $(cat "$WORK/pa.out")"
	atf_check -s exit:0 -o match:'^connect=ok$' cat "$WORK/pa.out"
	p=$(fsb_started_pid "org.test.fsb3.svc/svc")
	[ -n "$p" ] || fsb_fail "the provider was not started"
	fsb_check_status "$p" 0x0 0
	atf_check -s exit:0 -o inline:"$p\n" \
	    sh -c "ps -o rpid= -p $p | tr -d ' '"
	if grep -q "org.test.fsb3.svc/svc@q" "$logfile"; then
		fsb_fail "the shared provider was keyed"
	fi
	# (+) parenta's lookup was posted.
	grep -q "^fsb: pid $a op " "$fsb_sup_out" ||
	    fsb_fail "parenta's lookups were not posted"
	assert_stack_alive
}
sb3_shared_provider_stays_shared_cleanup()
{
	fsb_cleanup
	rm -f fsb3.count fsb3.launch1
}

# ===================================================================
# SB-4 and SB-7: the launch gate pause
# ===================================================================

# Export the launch-gate pause for the helper (before start_stack).
fsb_gate_env()
{
	rm -f "$WORK/gate" "$WORK/gate.reached" "$WORK/reached.out"
	mkfifo "$WORK/gate" "$WORK/gate.reached"
	export SWITCHBOARD_TEST_LAUNCH_GATE_LABEL="org.test.fsb/probe"
	export SWITCHBOARD_TEST_LAUNCH_GATE_FIFO="$WORK/gate"
}

# Trigger parenta so that its helper's launch pauses at the gate; returns
# once SwitchBoard is paused there.  parenta is answered only after the
# launch, so an outcome of parenta before the byte means that the launch did
# not pause; that outcome is written to the same file and ends the wait.
fsb_gate_reach()
{
	local a="$1" got r

	: > "$WORK/reached.out"
	cat "$WORK/gate.reached" >> "$WORK/reached.out" &
	r=$!
	{
		fsb_wait_result "$a" "$WORK/pa.out" "done=1"
		echo "OUTCOME" >> "$WORK/reached.out"
	} &
	printf t > "$WORK/pa.trigger"
	got=$(fsb_wait "$WORK/reached.out" "OUTCOME" "r") || got=error
	if [ "$got" != "r" ]; then
		kill "$r" 2>/dev/null
		fsb_fail "the helper's launch did not pause at the gate: $(cat "$WORK/pa.out")"
	fi
	# (m) the reached byte.
	atf_check -s exit:0 -o inline:"r" cat "$WORK/reached.out"
}

atf_test_case sb4_requester_gone_at_the_gate cleanup
sb4_requester_gone_at_the_gate_head()
{
	atf_set "descr" "FSB SB-4 (R-D10): a supervised requester killed while" \
	    "its helper waits at the launch gate: nothing is launched on its" \
	    "behalf, never switchboard-responsible"
	fsb_head
}
sb4_requester_gone_at_the_gate_body()
{
	local a line

	fsb_require
	fsb_bundle "" "$(fsb_opener a)" "$(fsb_opener b)" "$(fsb_opener c)"
	fsb_gate_env
	start_stack
	fsb_guard_start "$fsb_parent_image" 1
	fsb_launch a
	a=$fsb_pid
	fsb_require_attach "$a"
	fsb_gate_reach "$a"
	kill -9 "$a"
	"$fsb_dir/fsb_dqstatus" -w "$a" || fsb_fail "cannot wait for $a"
	printf g > "$WORK/gate"
	# Released, the launch is refused, or (a regression) goes on.
	line=$(fsb_wait "$logfile" \
	    "responsibility: org.test.fsb/probe: requester pid $a" \
	    "service org.test.fsb/probe@q$fsb_qgid: started pid" \
	    "service org.test.fsb/probe: started pid") ||
	    fsb_fail "no outcome of the released launch"
	case "$line" in
	responsibility:*) ;;
	*)	fsb_fail "the helper was launched for a dead requester" ;;
	esac
	grep -q "requester pid $a uniqueid [0-9]* is gone; not launched on its behalf (supervised)" \
	    "$logfile" || fsb_fail "the launch was not refused as supervised"
	[ ! -e "$WORK/helper-probe.out" ] || fsb_fail "the helper ran"
	if grep -q "requester_gone=$a:" "$logfile"; then
		fsb_fail "the helper was attributed to switchboard"
	fi
	fsb_check_sb6
	assert_stack_alive
}
sb4_requester_gone_at_the_gate_cleanup()
{
	unset SWITCHBOARD_TEST_LAUNCH_GATE_LABEL SWITCHBOARD_TEST_LAUNCH_GATE_FIFO
	fsb_cleanup
}

atf_test_case sb7_queue_dies_before_helper_exec cleanup
sb7_queue_dies_before_helper_exec_head()
{
	atf_set "descr" "FSB SB-7: the requester's queue closes while its" \
	    "helper waits at the launch gate: the helper follows, its exec" \
	    "fails EACCES (refused_dead), the requester is answered and lives"
	fsb_head
}
sb7_queue_dies_before_helper_exec_body()
{
	local a dead0 dead1

	fsb_require
	fsb_bundle "" "$(fsb_opener a)" "$(fsb_opener b)" "$(fsb_opener c)"
	fsb_gate_env
	rm -f "$WORK/kill.fifo"
	mkfifo "$WORK/kill.fifo"
	start_stack
	fsb_guard_start "$fsb_parent_image" 1 -k "$WORK/kill.fifo"
	fsb_launch a
	a=$fsb_pid
	fsb_require_attach "$a"
	dead0=$(sysctl -n kern.dq.follow.refused_dead)
	fsb_gate_reach "$a"
	printf k > "$WORK/kill.fifo"
	fsb_wait -p "$fsb_sup_pid" "$fsb_sup_out" "fsb: queue closed" ||
	    fsb_fail "the queue did not close"
	printf g > "$WORK/gate"
	fsb_wait_result "$a" "$WORK/pa.out" "done=1" ||
	    fsb_fail "parenta has no outcome: $(cat "$WORK/pa.out")"
	atf_check -s exit:0 -o match:'^helper_open=failed$' cat "$WORK/pa.out"
	atf_check -s exit:0 -o match:'^errno=54$' cat "$WORK/pa.out"
	dead1=$(sysctl -n kern.dq.follow.refused_dead)
	[ "$dead1" -gt "$dead0" ] ||
	    fsb_fail "refused_dead did not move ($dead0 -> $dead1)"
	kill -0 "$a" 2>/dev/null || fsb_fail "parenta was killed"
	[ ! -e "$WORK/helper-probe.out" ] || fsb_fail "the helper ran"
	fsb_check_containers
	fsb_check_sb6
	assert_stack_alive
}
sb7_queue_dies_before_helper_exec_cleanup()
{
	unset SWITCHBOARD_TEST_LAUNCH_GATE_LABEL SWITCHBOARD_TEST_LAUNCH_GATE_FIFO
	fsb_cleanup
	rm -f kill.fifo
}

# ===================================================================
# SB-5: management from a supervised sender
# ===================================================================

atf_test_case sb5_management_refused_to_supervised_sender cleanup
sb5_management_refused_to_supervised_sender_head()
{
	atf_set "descr" "FSB SB-5 (R-D13, B2): an attached switchboardctl gets" \
	    "no control session for status, services, tree, reload, start or" \
	    "stop (exit 69); nothing changes; (+) an attached lookup of a" \
	    "plain service connects"
	fsb_head
}
sb5_management_refused_to_supervised_sender_body()
{
	local cmd ctl dqpass line rc running

	use_private_control
	fsb_require
	dqpass="$(atf_get_srcdir)/../../sys/dq/dqpass"
	[ -x "$dqpass" ] || atf_fail "dqpass is not installed: $dqpass"
	ctl="${APPS_DIR}/$(basename "$(atf_config_get switchboardctl_bundle \
	    /Capabilities/System/SwitchBoardControl.cap)")"
	ctl="$ctl/Units/switchboardctl.unit/bin/switchboardctl"
	make_fixture_svc system org.test.fsb5.stopped \
	    'restart = "never";
activation { boot = true; }' \
	    lifecycle-exit "${WORK}/fsb5.stopped.pid" 0 >/dev/null
	make_svc_bin system org.test.fsb5.svc \
	    "activation { boot = true; ipc = [\"org.test.fsb5.svc\"]; }
visible = [\"user\"];
arguments = [\"idle-provider\", \"org.test.fsb5.svc\", \"3600\",
    \"$(pwd)/fsb5\"];" \
	    "$capd_service_fixture" >/dev/null
	start_stack
	line=$(fsb_wait "$logfile" \
	    "service org.test.fsb5.stopped/stopped: stopped" \
	    "service org.test.fsb5.stopped/stopped: exec failed" \
	    "svc_exec org.test.fsb5.stopped/stopped: launch aborted" \
	    "service org.test.fsb5.stopped/stopped: cleanup failed" \
	    "service org.test.fsb5.stopped/stopped: cleanup deadline reached") ||
	    fsb_fail "no outcome of the unit that stops"
	case "$line" in
	*": stopped") ;;
	*)	fsb_fail "the unit did not stop: $line" ;;
	esac
	fsb_wait_started "org.test.fsb5.svc/svc" ||
	    fsb_fail "the provider did not start"
	running=$(fsb_started_pid "org.test.fsb5.svc/svc")
	for cmd in status services tree reload \
	    "start org.test.fsb5.stopped/stopped" \
	    "stop org.test.fsb5.svc/svc"; do
		rc=0
		# shellcheck disable=SC2086
		"$capd_lookup_exec_bin" -s "$CAPD_CAPSULE_SOCKET" \
		    "$dqpass" "$ctl" $cmd > fsb5.out 2> fsb5.err || rc=$?
		# (m) it ran: its exit status was read.
		[ "$rc" -eq 69 ] || {
			cat fsb5.out fsb5.err >&2
			fsb_fail "attached '$cmd': exit $rc, want 69"
		}
		grep -q 'cannot reach switchboard control plane' fsb5.err ||
		    fsb_fail "attached '$cmd': not refused at the control plane"
	done
	[ "$(grep -c 'service org\.test\.fsb5\.stopped/stopped: started pid' \
	    "$logfile")" -eq 1 ] || fsb_fail "the stopped unit was started"
	[ "$(fsb_started_pid "org.test.fsb5.svc/svc")" = "$running" ] ||
	    fsb_fail "the running provider was restarted"
	kill -0 "$running" 2>/dev/null || fsb_fail "the provider was stopped"
	# (+) an attached lookup over the same route connects.
	rc=0
	"$capd_lookup_exec_bin" -s "$CAPD_CAPSULE_SOCKET" "$dqpass" \
	    "$(atf_get_srcdir)/service_probe" org.test.fsb5.svc \
	    > fsb5.out 2> fsb5.err || rc=$?
	[ "$rc" -eq 0 ] && grep -Eq '^OK org\.test\.fsb5\.svc fd=' fsb5.out ||
	    fsb_fail "attached lookup of a plain service: exit $rc"
	assert_stack_alive
}
sb5_management_refused_to_supervised_sender_cleanup()
{
	fsb_cleanup
	rm -f fsb5.out fsb5.err fsb5.stopped.pid fsb5.count fsb5.launch1
}

# ===================================================================
# SB-8 and SB-20: role-carrying helpers
# ===================================================================

atf_test_case sb8_role_carrying_helper_refused cleanup
sb8_role_carrying_helper_refused_head()
{
	atf_set "descr" "FSB SB-8 (L8): a helper that declares an attribute is" \
	    "refused EPERM to a supervised requester and nothing follows;" \
	    "(+) an unattached requester gets it with its attribute"
	fsb_head
}
sb8_role_carrying_helper_refused_body()
{
	local a b c0 c1

	fsb_require
	fsb_bundle 'attributes = ["org.test.fsb.attr"];' \
	    "$(fsb_opener a)" "$(fsb_opener b)" "$(fsb_opener c)"
	start_stack
	fsb_guard_start "$fsb_parent_image" 1
	fsb_launch a
	a=$fsb_pid
	fsb_require_attach "$a"
	c0=$(sysctl -n kern.dq.follow.committed)
	fsb_trigger a "$a"
	atf_check -s exit:0 -o match:'^helper_open=failed$' cat "$WORK/pa.out"
	atf_check -s exit:0 -o match:'^errno=1$' cat "$WORK/pa.out"
	if grep -q "launching 'org.test.fsb/probe@q" "$logfile"; then
		fsb_fail "a keyed helper was launched"
	fi
	c1=$(sysctl -n kern.dq.follow.committed)
	[ "$c0" = "$c1" ] || fsb_fail "a follow committed ($c0 -> $c1)"
	fsb_launch b
	b=$fsb_pid
	fsb_trigger b "$b"
	atf_check -s exit:0 -o match:'^received=pong$' cat "$WORK/pb.out"
	assert_stack_alive
}
sb8_role_carrying_helper_refused_cleanup()
{
	fsb_cleanup
}

atf_test_case sb20_role_carrying_helper_refused_at_latch cleanup
sb20_role_carrying_helper_refused_at_latch_head()
{
	atf_set "descr" "FSB SB-20 (H-2): a key-0 role-carrying helper attached" \
	    "at its exec by the guard is refused at its first message: its" \
	    "waiter gets EPERM and it never checks in; (+) after the guard's" \
	    "one ATTACH, the next open gets the helper with its attribute"
	fsb_head
}
sb20_role_carrying_helper_refused_at_latch_body()
{
	local b c h

	fsb_require
	fsb_bundle 'attributes = ["org.test.fsb.attr"];' \
	    "$(fsb_opener a)" "$(fsb_opener b)" "$(fsb_opener c)"
	start_stack
	fsb_guard_start "$fsb_probe_image" 1
	fsb_launch b
	b=$fsb_pid
	fsb_trigger b "$b"
	h=$(fsb_started_pid "org.test.fsb/probe")
	[ -n "$h" ] || fsb_fail "the helper was not started"
	fsb_require_attach "$h"
	atf_check -s exit:0 -o match:'^helper_open=failed$' cat "$WORK/pb.out"
	atf_check -s exit:0 -o match:'^errno=1$' cat "$WORK/pb.out"
	grep -q "service org.test.fsb/probe: role-carrying helper attached at its commit; stopped" \
	    "$logfile" || fsb_fail "no latch refusal logged"
	"$fsb_dir/fsb_dqstatus" -w "$h" || fsb_fail "cannot wait for $h"
	if grep -q "service org.test.fsb/probe: application reported ready" \
	    "$logfile"; then
		fsb_fail "the refused helper checked in"
	fi
	# (+) the guard is spent: a key-0 helper with its attribute.
	fsb_launch c
	c=$fsb_pid
	fsb_trigger c "$c"
	atf_check -s exit:0 -o match:'^received=pong$' cat "$WORK/pc.out"
	assert_stack_alive
}
sb20_role_carrying_helper_refused_at_latch_cleanup()
{
	fsb_cleanup
}

# ===================================================================
# SB-9: re-key at the latch
# ===================================================================

atf_test_case sb9_guard_attached_helper_rekeyed cleanup
sb9_guard_attached_helper_rekeyed_head()
{
	atf_set "descr" "FSB SB-9 (M8, G-3): a key-0 helper attached at its exec" \
	    "by the guard to queue G is re-keyed to G at its first message;" \
	    "its unattached requester is answered; the next unattached" \
	    "requester gets a new, unattached instance"
	fsb_head
}
sb9_guard_attached_helper_rekeyed_body()
{
	local b c h h2 line n0 n1

	fsb_require
	fsb_bundle "" "$(fsb_opener a)" "$(fsb_opener b)" "$(fsb_opener c)"
	start_stack
	fsb_guard_start "$fsb_probe_image" 1
	fsb_launch b
	b=$fsb_pid
	fsb_trigger b "$b"
	h=$(fsb_started_pid "org.test.fsb/probe")
	[ -n "$h" ] || fsb_fail "the helper was not started"
	fsb_require_attach "$h"
	atf_check -s exit:0 -o match:'^received=pong$' cat "$WORK/pb.out"
	grep -q "re-keyed org.test.fsb/probe to @q$fsb_qgid" "$logfile" ||
	    fsb_fail "the helper was not re-keyed to $fsb_qgid"
	fsb_check_status "$h" 0x1 "$fsb_qgid"
	fsb_launch c
	c=$fsb_pid
	fsb_trigger c "$c"
	atf_check -s exit:0 -o match:'^received=pong$' cat "$WORK/pc.out"
	h2=$(fsb_started_pid "org.test.fsb/probe")
	[ -n "$h2" ] && [ "$h2" != "$h" ] ||
	    fsb_fail "the unattached requester reached the re-keyed helper"
	fsb_check_status "$h2" 0x0 0
	# H1: the re-keyed helper's container goes with it, under its own
	# name; the new key-0 instance above did not collide with it.
	# SwitchBoard removes the container before it logs "stopped", and
	# nothing else starts or stops here: exactly one entry goes.
	n0=$(ls -A "$SWITCHBOARD_RUN_DIR" | wc -l)
	kill -9 "$h"
	"$fsb_dir/fsb_dqstatus" -w "$h" || fsb_fail "cannot wait for $h"
	line=$(fsb_wait "$logfile" \
	    "service org.test.fsb/probe@q$fsb_qgid: stopped" \
	    "service org.test.fsb/probe: cleanup failed" \
	    "service org.test.fsb/probe: cleanup deadline reached") ||
	    fsb_fail "the re-keyed helper's exit was not handled"
	case "$line" in
	*": stopped") ;;
	*)	fsb_fail "the re-keyed helper was not cleaned up" ;;
	esac
	n1=$(ls -A "$SWITCHBOARD_RUN_DIR" | wc -l)
	[ "$n1" -eq "$((n0 - 1))" ] ||
	    fsb_fail "the run directory kept the helper's container ($n0 -> $n1)"
	fsb_check_containers
	fsb_check_sb6
	assert_stack_alive
}
sb9_guard_attached_helper_rekeyed_cleanup()
{
	fsb_cleanup
}

# ===================================================================
# SB-11, SB-12, SB-14, SB-19: what the launch token admits
# ===================================================================

atf_test_case sb11_table_sharer_refused cleanup
sb11_table_sharer_refused_head()
{
	atf_set "descr" "FSB SB-11: a process sharing a supervised unit's" \
	    "descriptor table sends on its unit channel: refused EACCES;" \
	    "the unit's own heartbeat is admitted by its launch token"
	fsb_head
}
sb11_table_sharer_refused_body()
{
	local a

	fsb_require
	fsb_bundle "" "\"sharer-heartbeat\", \"pa.trigger\", \"pa.out\"" \
	    "$(fsb_opener b)" "$(fsb_opener c)"
	start_stack
	fsb_guard_start "$fsb_parent_image" 1
	fsb_launch a
	a=$fsb_pid
	fsb_require_attach "$a"
	fsb_trigger a "$a"
	atf_check -s exit:0 -o match:'^sharer=13$' cat "$WORK/pa.out"
	atf_check -s exit:0 -o match:'^self=0$' cat "$WORK/pa.out"
	assert_stack_alive
}
sb11_table_sharer_refused_cleanup()
{
	fsb_cleanup
}

# SB-12 cannot be red on RED-CLOEXEC: libservice hands the control end to
# libchannel, whose channel_create() duplicates it with CAP_CLOEXEC_LOCKED
# and closes fd 3, so the re-exec closes the end whatever switchboard set on
# L->child_end.  The pin guards that behaviour, not switchboard's flag.
atf_test_case sb11b_unsupervised_table_sharer_refused cleanup
sb11b_unsupervised_table_sharer_refused_head()
{
	atf_set "descr" "FSB SB-11b (review 1 L3): an unsupervised unit's" \
	    "table-sharing child, which holds the unit's authority, sends a" \
	    "stamped heartbeat on the unit channel: refused EACCES (the" \
	    "stamped path needs the launch image); the unit's own is admitted"
	fsb_head
}
sb11b_unsupervised_table_sharer_refused_body()
{
	local a

	fsb_require
	fsb_bundle "" "\"sharer-heartbeat\", \"pa.trigger\", \"pa.out\"" \
	    "$(fsb_opener b)" "$(fsb_opener c)"
	start_stack
	fsb_launch a
	a=$fsb_pid
	fsb_check_status "$a" 0x0 0
	fsb_trigger a "$a"
	atf_check -s exit:0 -o match:'^sharer=13$' cat "$WORK/pa.out"
	atf_check -s exit:0 -o match:'^self=0$' cat "$WORK/pa.out"
	assert_stack_alive
}
sb11b_unsupervised_table_sharer_refused_cleanup()
{
	fsb_cleanup
}

atf_test_case sb12_reexec_closes_the_end cleanup
sb12_reexec_closes_the_end_head()
{
	atf_set "descr" "FSB SB-12: a supervised ambient unit executes its own" \
	    "program again: its unit channel end did not survive (EBADF)"
	fsb_head
}
sb12_reexec_closes_the_end_body()
{
	local a

	fsb_require
	fsb_bundle "" "\"reexec-heartbeat\", \"pa.trigger\", \"pa.out\"" \
	    "\"reexec-heartbeat\", \"pb.trigger\", \"pb.out\"" \
	    "\"reexec-heartbeat\", \"pc.trigger\", \"pc.out\"" \
	    'ambient = true;'
	start_stack
	fsb_guard_start "$fsb_parent_image" 1
	fsb_launch a
	a=$fsb_pid
	fsb_require_attach "$a"
	# (+) its READY was admitted (by its launch token).  The unit reports a
	# refusal in its result; SwitchBoard logs an admission before it answers.
	fsb_wait_result "$a" "$WORK/pa.out" "phase=waiting" ||
	    fsb_fail "parenta's READY was not admitted: $(cat "$WORK/pa.out")"
	atf_check -s exit:0 -o ignore grep \
	    "service org.test.fsb/parenta: application reported ready" \
	    "$logfile"
	printf t > "$WORK/pa.trigger"
	fsb_wait_result "$a" "$WORK/pa.out" "done=1" ||
	    fsb_fail "parenta has no outcome: $(cat "$WORK/pa.out")"
	atf_check -s exit:0 -o match:'^reexec=9$' cat "$WORK/pa.out"
	assert_stack_alive
}
sb12_reexec_closes_the_end_cleanup()
{
	fsb_cleanup
}

atf_test_case sb14_token_domain_has_no_grants cleanup
sb14_token_domain_has_no_grants_head()
{
	atf_set "descr" "FSB SB-14 (G-2): a supervised unit's lookups by token" \
	    "are anonymous: the control name, an endpoint requiring its" \
	    "attribute and a SYSTEM-only name are ENOENT, its heartbeat is" \
	    "admitted; (+) the same unit unattached reaches all three"
	fsb_head
}
sb14_token_domain_has_no_grants_body()
{
	local a b probe

	fsb_require
	make_svc_bin system org.test.fsb14.e \
	    "activation { ipc = [{ name = \"org.test.fsb14.e\"; requires = [\"org.test.fsb.attr\"]; }]; }
visible = [\"user\"];
arguments = [\"idle-provider\", \"org.test.fsb14.e\", \"3600\", \"$(pwd)/fsb14e\"];" \
	    "$capd_service_fixture" >/dev/null
	make_svc_bin system org.test.fsb14.s \
	    "activation { ipc = [\"org.test.fsb14.s\"]; }
arguments = [\"idle-provider\", \"org.test.fsb14.s\", \"3600\", \"$(pwd)/fsb14s\"];" \
	    "$capd_service_fixture" >/dev/null
	probe="\"token-probe\", \"p%s.trigger\", \"p%s.out\", \"org.test.fsb14.e\", \"org.test.fsb14.s\""
	fsb_bundle "" "$(printf "$probe" a a)" "$(printf "$probe" b b)" \
	    "$(printf "$probe" c c)" 'attributes = ["org.test.fsb.attr"];'
	start_stack
	fsb_guard_start "$fsb_parent_image" 1
	fsb_launch a
	a=$fsb_pid
	fsb_require_attach "$a"
	fsb_trigger a "$a"
	atf_check -s exit:0 -o match:'^control=2$' cat "$WORK/pa.out"
	atf_check -s exit:0 -o match:'^endpoint=2$' cat "$WORK/pa.out"
	atf_check -s exit:0 -o match:'^system=2$' cat "$WORK/pa.out"
	atf_check -s exit:0 -o match:'^heartbeat=0$' cat "$WORK/pa.out"
	# (+) the same manifest unattached (the guard gave its one ATTACH).
	fsb_launch b
	b=$fsb_pid
	fsb_check_status "$b" 0x0 0
	fsb_trigger b "$b"
	atf_check -s exit:0 -o match:'^control=0$' cat "$WORK/pb.out"
	atf_check -s exit:0 -o match:'^endpoint=0$' cat "$WORK/pb.out"
	atf_check -s exit:0 -o match:'^system=0$' cat "$WORK/pb.out"
	atf_check -s exit:0 -o match:'^heartbeat=0$' cat "$WORK/pb.out"
	assert_stack_alive
}
sb14_token_domain_has_no_grants_cleanup()
{
	fsb_cleanup
	rm -f fsb14e.count fsb14e.launch1 fsb14s.count fsb14s.launch1
}

atf_test_case sb19_self_jailed_unit_refused cleanup
sb19_self_jailed_unit_refused_head()
{
	atf_set "descr" "FSB SB-19 (H2): an unsupervised ambient unit that" \
	    "enters a jail is refused on its unit channel (EACCES), as on" \
	    "dev; (+) its heartbeat before the jail entry is admitted"
	fsb_head
}
sb19_self_jailed_unit_refused_body()
{
	local jid

	fsb_require
	jail -c name=fsb19 persist path=/ || atf_fail "cannot create a jail"
	echo fsb19 > "$WORK/jail.name"
	jid=$(jls -j fsb19 jid)
	# Root, as jail_attach(2) needs: a unit runs as "capability" by default.
	fsb_bundle "" "\"jail-heartbeat\", \"$jid\", \"pa.out\"" \
	    "$(fsb_opener b)" "$(fsb_opener c)" \
	    'ambient = true; user = "root"; group = "wheel";'
	start_stack
	echo go >> "$WORK/pa.go"
	fsb_wait_started "org.test.fsb/parenta" ||
	    fsb_fail "parenta was not launched"
	fsb_wait_result "$(fsb_started_pid org.test.fsb/parenta)" \
	    "$WORK/pa.out" "done=1" ||
	    fsb_fail "parenta has no outcome: $(cat "$WORK/pa.out")"
	atf_check -s exit:0 -o match:'^before=0$' cat "$WORK/pa.out"
	atf_check -s exit:0 -o match:'^after=13$' cat "$WORK/pa.out"
	assert_stack_alive
}
sb19_self_jailed_unit_refused_cleanup()
{
	fsb_cleanup
	jail -r fsb19 2>/dev/null
	rm -f jail.name
}

# ===================================================================
# SB-15: ambient requesters never reach a helper
# ===================================================================

atf_test_case sb15_ambient_helper_lookup_refused cleanup
sb15_ambient_helper_lookup_refused_head()
{
	atf_set "descr" "FSB SB-15 (Q7): an attached program's lookup of a" \
	    "helper name over its line is refused as on dev and launches" \
	    "nothing; (+) the same probe of a plain service connects"
	fsb_head
}
sb15_ambient_helper_lookup_refused_body()
{
	local dqpass rc

	fsb_require
	capd_find_lookup_exec
	dqpass="$(atf_get_srcdir)/../../sys/dq/dqpass"
	[ -x "$dqpass" ] || atf_fail "dqpass is not installed: $dqpass"
	make_svc_bin system org.test.fsb15.svc \
	    "activation { ipc = [\"org.test.fsb15.svc\"]; }
visible = [\"user\"];
arguments = [\"idle-provider\", \"org.test.fsb15.svc\", \"3600\",
    \"$(pwd)/fsb15\"];" \
	    "$capd_service_fixture" >/dev/null
	fsb_bundle "" "$(fsb_opener a)" "$(fsb_opener b)" "$(fsb_opener c)"
	start_stack
	rc=0
	"$capd_lookup_exec_bin" -s "$CAPD_CAPSULE_SOCKET" "$dqpass" \
	    "$(atf_get_srcdir)/service_probe" helper.org.test.fsb.probe \
	    > fsb15.out 2> fsb15.err || rc=$?
	# (m) the probe ran and printed its answer, as on dev: the line
	# refuses every helper.* name with EACCES (domain.c).
	atf_check -s exit:0 -o match:'^FAIL helper\.org\.test\.fsb\.probe errno=13( |$)' \
	    cat fsb15.out
	if grep -q "service org.test.fsb/probe" "$logfile"; then
		fsb_fail "a helper was launched"
	fi
	rc=0
	"$capd_lookup_exec_bin" -s "$CAPD_CAPSULE_SOCKET" "$dqpass" \
	    "$(atf_get_srcdir)/service_probe" org.test.fsb15.svc \
	    > fsb15.out 2> fsb15.err || rc=$?
	[ "$rc" -eq 0 ] && grep -Eq '^OK org\.test\.fsb15\.svc fd=' fsb15.out ||
	    fsb_fail "attached lookup of a plain service: exit $rc"
	assert_stack_alive
}
sb15_ambient_helper_lookup_refused_cleanup()
{
	fsb_cleanup
	rm -f fsb15.out fsb15.err fsb15.count fsb15.launch1
}

atf_init_test_cases()
{
	atf_add_test_case g7_running_unit_attach_refused
	atf_add_test_case sb1_supervised_requester_gets_keyed_helper
	atf_add_test_case sb2_keyed_coalescing_by_queue
	atf_add_test_case sb3_shared_provider_stays_shared
	atf_add_test_case sb4_requester_gone_at_the_gate
	atf_add_test_case sb5_management_refused_to_supervised_sender
	atf_add_test_case sb6_switchboard_never_supervised
	atf_add_test_case sb7_queue_dies_before_helper_exec
	atf_add_test_case sb8_role_carrying_helper_refused
	atf_add_test_case sb9_guard_attached_helper_rekeyed
	atf_add_test_case sb11_table_sharer_refused
	atf_add_test_case sb11b_unsupervised_table_sharer_refused
	atf_add_test_case sb12_reexec_closes_the_end
	atf_add_test_case sb13_keyed_helper_checks_in
	atf_add_test_case sb14_token_domain_has_no_grants
	atf_add_test_case sb15_ambient_helper_lookup_refused
	atf_add_test_case sb19_self_jailed_unit_refused
	atf_add_test_case sb20_role_carrying_helper_refused_at_latch
}
