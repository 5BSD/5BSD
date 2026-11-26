#!/bin/sh
#
# SPDX-License-Identifier: BSD-2-Clause
#
# Copyright (c) 2026 Kory Heard
#
# SwitchBoard starts under Capsule as PID 1 (capsule(8)): the
# EXTRA_SCRIPT of a vm-provider.sh reroot run (REROOT=1, PLANE_OFF=1,
# KERNEL_TIER=test, LOADER_EXTRA with kern.mac_capability.test_issuer="1").
# Cases that pass through single-user need SINGLE_USER_SHELL=/root/vm-extra.sh,
# so that this script is also the single-user shell, and
# SINGLE_USER_PASSWORDS=sbnoissuer: after a failed boot Capsule asks for
# root's password, which the before pass sets to that.  The loader variable
# sb_case selects:
#
#   plain      one SwitchBoard start with its issuer; the control tools work;
#   next       the issuer Capsule creates in advance for the next start fails
#              once (ENFILE): Capsule logs it and capsulectl status shows it;
#   firstboot  PID 1's first create fails (ENFILE): SwitchBoard is never
#              started, PID 1 enters recovery, and after the single-user shell
#              the boot runs /etc/rc and reaches multi-user.
#
# Killing SwitchBoard after boot no longer restarts it: as PID 1, Capsule
# reboots the system (capsule(8); owner decision 2026-11-25).  The former
# cases crash (a restart after boot keeps the route and skips /etc/rc) and
# refused (a restart refused for want of an issuer enters single-user), and
# the restart half of next, described a path PID 1 no longer takes.  The
# reboot is pinned by capsule_pid1_sb_crash_core.sh (SIGSEGV: the core is
# kept) and capsule_pid1_sb_kill.sh (SIGKILL) in this directory.
#
# The single-user and post-single-user passes are told apart by a state file,
# /var/db/sb-no-issuer.state, which also carries the single-user pass's
# failure count to the pass after it: the harness judges the run on that last
# pass (and on SINGLE_USER_SHELL_PASS, which the single-user pass prints only
# when it found nothing wrong).  Whether /etc/rc ran is read from an rc.d
# script this test installs, ordered before fsck, that appends a line to
# /var/db/sb-no-issuer.rc for every /etc/rc run once root is writable.  A run
# with a read-only root (the first rc of a boot, before rc mounts it
# read-write) leaves no line: the marker counts only the runs this test
# compares, those on a running system and after single-user.
#
# The script waits for nothing itself: the harness deadline (vm-provider.sh
# TIMEOUT_S) bounds the run.
set -u
case=$(kenv -q sb_case || echo plain)
ENFILE=23
REASON='Too many open files in system'
STATE=/var/db/sb-no-issuer.state
RCLOG=/var/db/sb-no-issuer.rc
failures=0
fail() { echo "SB_NO_ISSUER_FAIL: $*"; failures=$((failures + 1)); }
note() { echo "SB_NO_ISSUER: $*"; }
knob() { sysctl -n "$1" 2>/dev/null || echo absent; }
logs() { { dmesg -a; cat /var/log/messages /var/log/capability.log; } 2>/dev/null; }
# Messages with one pattern, each once (the console copy of a message also
# reaches /var/log/messages).  Only NOTICE and above reach the files.
count() { logs | grep -o "$1" | sort -u | wc -l | tr -d ' '; }
rcruns() { [ -f "$RCLOG" ] && wc -l < "$RCLOG" | tr -d ' ' || echo 0; }
showlogs() {
	logs | grep -E 'bootstrap: |inherited service fds|authority issuer|catalogue|etc-rc: |after boot' |
	    sort -u | sed 's/^/SB_NO_ISSUER_LOG: /'
}
# What the control tools can do from this (pre-existing) shell: reads
# (status) and an administrative request that changes nothing (reload).
tools() {
	capsulectl status > /tmp/sb-cs.out 2>&1; cs=$?
	switchboardctl status > /tmp/sb-ss.out 2>&1; ss=$?
	switchboardctl reload > /tmp/sb-sr.out 2>&1; sr=$?
	note "$1 capsulectl_status=$cs [$(tr '\n' ' ' < /tmp/sb-cs.out | head -c 240)]"
	note "$1 switchboardctl_status=$ss [$(head -c 120 /tmp/sb-ss.out | tr '\n' ' ')]"
	note "$1 switchboardctl_reload=$sr [$(head -c 120 /tmp/sb-sr.out | tr '\n' ' ')]"
}
# The rc.d marker: runs first in every /etc/rc, before fsck.
install_rc_marker() {
	cat > /etc/rc.d/sbnoissuer <<'EOS'
#!/bin/sh
# PROVIDE: sbnoissuer
# BEFORE: fsck
echo "rc $(date +%s)" >> /var/db/sb-no-issuer.rc 2>/dev/null
EOS
	chmod 555 /etc/rc.d/sbnoissuer
}
# The pass after single-user: /etc/rc ran once more and the system is up.
after_single_user() {	# after_single_user LABEL RCRUNS_BEFORE
	[ "$(rcruns)" -gt "$2" ] ||
	    fail "$1: /etc/rc did not run on the way back to multi-user"
	[ -n "$(pgrep -x syslogd)" ] || fail "$1: no syslogd (rc did not run)"
	[ "$(count 'restart after boot: /etc/rc not replayed')" = 0 ] ||
	    fail "$1: the start after single-user skipped /etc/rc"
	[ "$(count 'startup: running /etc/rc (fastboot, after single-user)')" -ge 1 ] ||
	    fail "$1: /etc/rc after single-user was not a fastboot (init passes no autoboot)"
	logs | grep -q 'inherited service fds: .* authority=8 discovery=9' ||
	    fail "$1: SwitchBoard has no issuer or no boot discovery route"
	tools "$1"
	[ "$cs$ss$sr" = 000 ] || fail "$1: a control tool failed"
}

note "pass ${VM_REROOT:-single-user}, case $case, state $(cat $STATE 2>/dev/null || echo none), pid1=$(ps -o comm= -p 1 | tr -d ' ')"

# --- single-user: this script is the shell PID 1 started (no VM_REROOT).
if [ -z "${VM_REROOT:-}" ]; then
	[ "$(ps -o comm= -p 1 | tr -d ' ')" = capsule ] || fail 'PID 1 is not capsule'
	case $case:$(cat $STATE 2>/dev/null) in
	firstboot:)
		logs | grep -q "no authority issuer: $REASON; switchboard not started; entering recovery" ||
		    fail 'firstboot: Capsule did not log why it entered recovery' ;;
	*)	fail "single-user in case $case, state $(cat $STATE 2>/dev/null)" ;;
	esac
	# Recovery after the reroot leaves root read-only, as single-user does.
	mount -u -o rw / || fail 'cannot mount root read-write'
	# Clear the fault so the boot that follows has its issuer.
	sysctl debug.mac_capability.test_issuer_fail_init=0 >/dev/null ||
	    fail 'cannot clear fail_init'
	echo "single $(rcruns) $failures" > $STATE
	note "single-user: failures=$failures; leaving single-user"
	[ "$failures" = 0 ] && echo SINGLE_USER_SHELL_PASS
	exit 0
fi

case ${VM_REROOT:-} in
before)
	[ "$(knob kern.mac_capability.test_issuer)" = 1 ] || fail 'test_issuer is not 1'
	rm -f $STATE $RCLOG
	install_rc_marker
	echo sbnoissuer | pw usermod root -h 0 || fail 'cannot set the root password'

	case $case in
	plain) ;;
	next)
		sysctl debug.mac_capability.test_issuer_fail_init_skip=1 &&
		    sysctl debug.mac_capability.test_issuer_fail_init_count=1 &&
		    sysctl debug.mac_capability.test_issuer_fail_init=$ENFILE ||
		    fail 'cannot arm fail_init' ;;
	firstboot)
		sysctl debug.mac_capability.test_issuer_fail_init_count=1 &&
		    sysctl debug.mac_capability.test_issuer_fail_init=$ENFILE ||
		    fail 'cannot arm fail_init' ;;
	*) fail "unknown sb_case $case" ;;
	esac
	[ "$failures" = 0 ] && echo SB_NO_ISSUER_BEFORE_PASS
	exit $((failures != 0))
	;;
after) ;;
*)
	fail "VM_REROOT=${VM_REROOT:-unset}: run this with vm-provider.sh REROOT=1"
	exit 1 ;;
esac

# --- after the reroot, and again after a return from single-user.
[ "$(ps -o comm= -p 1 | tr -d ' ')" = capsule ] || fail 'PID 1 is not capsule'
state=$(cat $STATE 2>/dev/null || true)
case $state in
single\ *)
	set -- $state
	[ "${3:-x}" = 0 ] ||
	    fail "$case: the single-user pass failed ${3:-?} check(s) (see its SB_NO_ISSUER_FAIL lines)"
	after_single_user "$case-returned" "$2"
	rm -f $STATE /etc/rc.d/sbnoissuer
	note "fail_init_now=$(knob debug.mac_capability.test_issuer_fail_init)"
	[ "$failures" = 0 ] && echo SB_NO_ISSUER_AFTER_PASS
	exit $((failures != 0)) ;;
'') ;;
*)	fail "after the reroot in state $state"; exit 1 ;;
esac
[ "$case" != firstboot ] || { fail 'firstboot: the boot went on without an issuer'; exit 1; }
starts=$(count 'bootstrap: started switchboard pid [0-9]*')
aborts=$(count 'switchboard [0-9]* - - application catalogue init failed')
sched=$(count 'bootstrap: scheduling restart in [0-9]*s')
next_missing=$(count "no authority issuer for the next switchboard start: $REASON")
note "starts=$starts catalogue_aborts=$aborts restart_scheduled=$sched next_missing=$next_missing rc_runs=$(rcruns)"
# Also R17 of the channel promotion (channel-ipc-promotion.md S0): Capsule
# hands SwitchBoard's start the boot discovery route as fd 9; S7 inverts it.
logs | grep -q 'inherited service fds: .* authority=8 discovery=9' ||
    fail 'SwitchBoard does not report its issuer and the boot discovery route'
[ "$aborts$sched" = 00 ] || fail 'SwitchBoard aborted or was restarted during boot'
tools boot
[ "$cs$ss$sr" = 000 ] || fail 'boot: a control tool failed'

case $case in
plain)
	[ "$next_missing" = 0 ] || fail 'plain: the next issuer is missing'
	! grep -q 'next authority issuer' /tmp/sb-cs.out ||
	    fail 'plain: capsulectl status reports a missing next issuer'
	;;
next)
	[ "$next_missing" = 1 ] || fail 'next: Capsule did not log the missing next issuer'
	grep -q "next authority issuer: none ($REASON)" /tmp/sb-cs.out ||
	    fail 'next: capsulectl status does not report the missing next issuer'
	[ "$(knob debug.mac_capability.test_issuer_fail_init)" = 0 ] ||
	    fail 'next: the fault did not clear after one failure'
	showlogs
	;;
esac
note "fail_init_now=$(knob debug.mac_capability.test_issuer_fail_init) count_now=$(knob debug.mac_capability.test_issuer_fail_init_count) skip_now=$(knob debug.mac_capability.test_issuer_fail_init_skip)"
rm -f /etc/rc.d/sbnoissuer
[ "$failures" = 0 ] && echo SB_NO_ISSUER_AFTER_PASS
exit $((failures != 0))
