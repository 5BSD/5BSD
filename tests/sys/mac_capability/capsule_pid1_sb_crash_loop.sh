#!/bin/sh
#
# SPDX-License-Identifier: BSD-2-Clause
#
# Copyright (c) 2026 Kory Heard
#
# Capsule's crash-loop guard and kept cores (capsule(8), capsule.conf(5);
# owner decision 2026-11-29).  SwitchBoard lost after READY reboots the
# system; the loss that makes service_manager_loss_limit in a row enters
# single-user, which asks for root's password, instead; every orderly stop
# clears the count; each loss keeps SwitchBoard's core as
# /var/crash/switchboard.core.0 and keeps the newest service_manager_cores.
#
# EXTRA_SCRIPT of a plane-on vm-provider.sh run, which is also the
# single-user shell: LOADER_EXTRA='dtraceall_load="YES"'
# SINGLE_USER_SHELL=/root/vm-extra.sh SINGLE_USER_PASSWORDS="wrongpw looppw1".
# The state in /var/db/pin-sbloop.state selects the pass:
#   (none)   boot 1, the shipped defaults (limit 3, cores 3): root gets a
#            password, the console is marked secure, capsule.conf gets
#            limit 2 and cores 2 for the next boots; DTrace crashes
#            SwitchBoard (SIGSEGV);
#   crash1   boot 2: the loss was counted (1) and its core kept as .0;
#            an operator reboot (shutdown -r now);
#   orderly  boot 3: the reboot removed the count; crash again;
#   crash2   boot 4: count 1, cores .0 and .1; crash again, the second loss
#            in a row with limit 2;
#   crash3   the single-user shell (after the wrong and the right password):
#            the newest two cores only, the count removed by the guard's
#            own stop; it saves the results so the login after it runs this
#            script again, and exits, which tries the boot again;
#   single   boot 5: Capsule is PID 1; what Capsule logged; restore.
# Before the guard (dev 1fbef954525) capsule.conf(5) has no such keys: the
# boot after the first crash rejects the file and enters single-user in
# state crash1, where this script fails.
set -u
M=/var/db/pin-sbloop.state
SAVE=/var/db/pin-sbloop.conf
C=/var/crash
L=$C/service_manager.losses
state=$(cat $M 2>/dev/null || true)
echo "PIN_SBLOOP: pass ${VM_REROOT:-single-user} state ${state:-none} pid1=$(ps -o comm= -p 1 | tr -d ' ')"
ls -l $C | sed 's/^/PIN_SBLOOP_LS: /'

fail() {
	echo "PIN_SBLOOP_FAIL: $*"
	exit 1
}

count() {
	cat $L 2>/dev/null || echo none
}

# The kept cores present, oldest name last: "0 1" for .0 and .1.
kept() {
	k=
	for i in 0 1 2 3; do
		[ -f $C/switchboard.core.$i ] && k="$k $i"
	done
	echo "${k# }"
}

check_core() {
	f=$C/switchboard.core.$1
	[ -f "$f" ] || fail "no $f"
	perm=$(stat -f '%Sp %Su' "$f")
	[ "$perm" = "-rw------- root" ] || fail "$f is $perm"
}

# Raise SIGSEGV in SwitchBoard with DTrace, as capsule_pid1_sb_crash_core.sh
# does, and wait for Capsule's reboot or single-user to end this script.
crash() {
	sb=$(ps -ax -o pid= -o ppid= -o comm= | awk '$2 == 1 && ($3 == "switchboard" || $3 == "(fexecv)") { print $1 }')
	[ -n "$sb" ] || fail "no switchboard"
	echo "PIN_SBLOOP: crashing switchboard pid $sb"
	echo "$1" > $M
	sync
	rm -f /tmp/pin-sbloop.fifo
	mkfifo /tmp/pin-sbloop.fifo
	dtrace -w -q -n 'BEGIN { printf("ready\n"); }' \
	    -n "syscall::kevent:return /pid == $sb/ { raise(SIGSEGV); exit(0); }" \
	    > /tmp/pin-sbloop.fifo 2>&1 &
	exec 3< /tmp/pin-sbloop.fifo
	if ! read -r line <&3 || [ "$line" != ready ]; then
		cat <&3
		fail "dtrace did not start: ${line:-}"
	fi
	switchboardctl status > /dev/null 2>&1 || true
	pwait "$sb"
	echo "PIN_SBLOOP: switchboard exited"
	if capsulectl status > /dev/null 2>&1; then
		fail "switchboard was restarted"
	fi
	# Capsule's reboot or single-user sweep ends this script; the run
	# deadline bounds one that never comes.
	exec sleep 2147483647
}

if [ -z "${VM_REROOT:-}" ]; then
	# The single-user shell.
	[ "$state" = crash3 ] || fail "single-user in state ${state:-none}"
	[ ! -e $C/switchboard.core ] || fail "switchboard.core was not moved"
	[ "$(kept)" = "0 1" ] || fail "kept cores '$(kept)', not '0 1'"
	check_core 0
	check_core 1
	[ "$(count)" = none ] || fail "count $(count) after the guard's stop"
	echo PIN_SBLOOP_SINGLE_CHECKED
	# The login after single-user runs the guest script again.
	tar -cf /var/db/vm-provider-reroot.tar -C /tmp kyua-results
	echo single > $M
	sync
	echo SINGLE_USER_SHELL_PASS
	exit 0
fi

case $state in
'')
	[ "$(count)" = none ] || fail "count $(count) on a fresh system"
	echo looppw1 | pw usermod root -h 0 || fail "pw"
	grep -q '^console[[:space:]]' /etc/ttys ||
	    printf 'console\tnone\tunknown\toff\tsecure\n' >> /etc/ttys
	echo "PIN_SBLOOP: ttys console: $(grep '^console' /etc/ttys)"
	rm -f $SAVE
	[ ! -e /etc/capsule.conf ] || cp -p /etc/capsule.conf $SAVE
	printf 'service_manager_loss_limit = 2;\nservice_manager_cores = 2;\n' \
	    >> /etc/capsule.conf
	rm -f $C/switchboard.core $C/switchboard.core.*
	crash crash1
	;;
crash1)
	[ "$(count)" = 1 ] || fail "count $(count) after one loss, not 1"
	[ ! -e $C/switchboard.core ] || fail "switchboard.core was not moved"
	[ "$(kept)" = 0 ] || fail "kept cores '$(kept)', not '0'"
	check_core 0
	echo PIN_SBLOOP_COUNTED_PASS
	echo orderly > $M
	sync
	shutdown -r now || fail "shutdown -r now"
	# The shutdown's process sweep ends this script.
	exec sleep 2147483647
	;;
orderly)
	[ "$(count)" = none ] || fail "count $(count) after an orderly reboot"
	[ "$(kept)" = 0 ] || fail "kept cores '$(kept)' after an orderly reboot"
	echo PIN_SBLOOP_ORDERLY_CLEARS_PASS
	crash crash2
	;;
crash2)
	[ "$(count)" = 1 ] || fail "count $(count), not 1"
	[ "$(kept)" = "0 1" ] || fail "kept cores '$(kept)', not '0 1'"
	echo PIN_SBLOOP_SECOND_CORE_PASS
	crash crash3
	;;
single)
	[ "$(ps -o comm= -p 1 | tr -d ' ')" = capsule ] || fail "PID 1 is not capsule"
	rm -f $M /var/db/vm-provider-reroot.tar
	# What Capsule said about each loss.
	grep -a 'init\[1\]: .*switchboard' /var/log/messages |
	    sed 's/^/PIN_SBLOOP_LOG: /'
	for want in 'after boot, loss 1 of 3 in a row; rebooting' \
	    'after boot, loss 1 of 2 in a row; rebooting' \
	    'after boot, 2 times in a row (service_manager_loss_limit 2); entering single-user' \
	    'switchboard core kept as /var/crash/switchboard.core.0'; do
		grep -aqF "$want" /var/log/messages || fail "not logged: $want"
	done
	if [ -e $SAVE ]; then
		cp -p $SAVE /etc/capsule.conf
	else
		rm -f /etc/capsule.conf
	fi
	rm -f $SAVE $C/switchboard.core.*
	echo PIN_SBLOOP_AFTER_PASS
	;;
*)
	fail "state $state"
	;;
esac
