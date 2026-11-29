#!/bin/sh
#
# SPDX-License-Identifier: BSD-2-Clause
#
# Copyright (c) 2026 Kory Heard
#
# SwitchBoard crashing after boot (SIGSEGV) reboots the system and leaves a
# root-only core (capsule(8), switchboard(8); core(5): kern.authority_coredump,
# on by default on every kernel, exempts a root Core-role process).
# EXTRA_SCRIPT of a plane-on vm-provider.sh run with
# LOADER_EXTRA='dtraceall_load="YES"'.  Pass 1: a debugger still cannot
# attach to SwitchBoard (gcore, ptrace); DTrace still can, and raises
# SIGSEGV in it (a core).  Capsule must log the signal and reboot the
# system (owner decision 2026-11-25); the reboot's process sweep ends this
# script.  If SwitchBoard is restarted instead (the old Capsule), the
# next lookup is answered and the pin fails at once. Pass 2 (after the reboot):
# Capsule kept the core as /var/crash/switchboard.core.0 (capsule(8); the
# kernel opens a set-id process's core O_EXCL, so the name is left free for
# the next one), mode 0600, owned by root, and counted the loss: 1 in
# /var/crash/service_manager.losses (the run's power-off clears it).
set -u
M=/var/db/pin-sbcrash.pass1
if [ -e "$M" ]; then
	rm -f "$M"
	echo "PIN_SBCRASH: pass 2 pid1=$(ps -o comm= -p 1 | tr -d ' ')"
	# What the previous boot logged about the exit (syslogd may die with
	# SwitchBoard's tree before the console shows Capsule's line).
	grep -a -E 'exited on signal|switchboard killed by signal|switchboard exited with status' /var/log/messages |
	    sed 's/^/PIN_SBCRASH_LOG: /'
	ls -l /var/crash
	c=/var/crash/switchboard.core.0
	if [ ! -f "$c" ]; then
		echo "PIN_SBCRASH_FAIL: no $c"
		exit 1
	fi
	if [ -e /var/crash/switchboard.core ]; then
		echo "PIN_SBCRASH_FAIL: /var/crash/switchboard.core was not moved"
		exit 1
	fi
	n=$(cat /var/crash/service_manager.losses 2>/dev/null)
	if [ "$n" != 1 ]; then
		echo "PIN_SBCRASH_FAIL: loss count is '${n}', not 1"
		exit 1
	fi
	echo PIN_SBCRASH_LOSS_COUNTED
	perm=$(stat -f '%Sp %Su %Sg' "$c")
	echo "PIN_SBCRASH: core $perm $(stat -f %z "$c") bytes"
	file "$c" 2>/dev/null || true
	case $perm in
	"-rw------- root "*) echo PIN_SBCRASH_CORE_PASS ;;
	*) echo "PIN_SBCRASH_FAIL: core is $perm"; exit 1 ;;
	esac
	exit 0
fi
sb=$(ps -ax -o pid= -o ppid= -o comm= | awk '$2 == 1 && ($3 == "switchboard" || $3 == "(fexecv)") { print $1 }')
echo "PIN_SBCRASH: switchboard pid=$sb"
ps -o pid,ppid,comm,args -p "$sb"
[ -n "$sb" ] || { echo "PIN_SBCRASH_FAIL: no switchboard"; exit 1; }
rm -f /var/crash/switchboard.core /var/crash/switchboard.core.*
# Debugger protection rests on SwitchBoard's capprotect ptrace shield.
if gcore -c /tmp/pin-sb.core "$sb" > /tmp/pin-gcore.out 2>&1; then
	echo "PIN_SBCRASH_FAIL: gcore attached to switchboard"
	exit 1
fi
echo "PIN_SBCRASH_PTRACE_REFUSED: $(tr '\n' ' ' < /tmp/pin-gcore.out)"
: > "$M"
sync
# DTrace may still act on SwitchBoard: raise SIGSEGV at its next kevent(2)
# return, which the switchboardctl request below causes.  dtrace(1) prints
# "ready" from BEGIN once its probes are enabled; the read waits for it.
mkfifo /tmp/pin-dtrace.fifo
dtrace -w -q -n 'BEGIN { printf("ready\n"); }' \
    -n "syscall::kevent:return /pid == $sb/ { raise(SIGSEGV); exit(0); }" \
    > /tmp/pin-dtrace.fifo 2>&1 &
exec 3< /tmp/pin-dtrace.fifo
if ! read -r line <&3 || [ "$line" != ready ]; then
	echo "PIN_SBCRASH_FAIL: dtrace did not start: ${line:-}"
	cat <&3
	exit 1
fi
echo PIN_SBCRASH_DTRACE_ENABLED
switchboardctl status > /dev/null 2>&1 || true
pwait "$sb"
echo PIN_SBCRASH_SWITCHBOARD_EXITED
cat <&3
# Capsule is now rebooting the system, whose sweep ends this script.  A
# restarted SwitchBoard (the old Capsule) answers this request instead.
if capsulectl status > /dev/null 2>&1; then
	echo "PIN_SBCRASH_FAIL: switchboard was restarted; no reboot"
	exit 1
fi
# No SwitchBoard answers: wait for the reboot's sweep (the run deadline
# bounds a reboot that never comes).
echo "PIN_SBCRASH: no switchboard answers; waiting for the reboot"
exec sleep 2147483647
