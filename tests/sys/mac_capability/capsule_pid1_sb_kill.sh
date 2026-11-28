#!/bin/sh
#
# SPDX-License-Identifier: BSD-2-Clause
#
# Copyright (c) 2026 Kory Heard
#
# SwitchBoard killed after boot (SIGKILL, which leaves no core) reboots the
# system with the reason on the console (capsule(8)).  EXTRA_SCRIPT of a
# plane-on vm-provider.sh run with LOADER_EXTRA='dtraceall_load="YES"'. Pass 1:
# a debugger still cannot attach to SwitchBoard (gcore, ptrace); DTrace still
# can, and raises SIGKILL in it.  Capsule must log the signal and reboot the
# system (owner decision 2026-11-25); the reboot's process sweep ends this
# script.  If SwitchBoard is restarted instead (the old Capsule), the next
# lookup is answered and the pin fails at once. Pass 2 (after the reboot):
# Capsule is PID 1 again.
set -u
M=/var/db/pin-sbkill.pass1
if [ -e "$M" ]; then
	rm -f "$M"
	echo "PIN_SBKILL: pass 2 pid1=$(ps -o comm= -p 1 | tr -d ' ')"
	# What the previous boot logged about the exit (syslogd may die with
	# SwitchBoard's tree before the console shows Capsule's line).
	grep -a -E 'exited on signal|switchboard killed by signal|switchboard exited with status' /var/log/messages |
	    sed 's/^/PIN_SBKILL_LOG: /'
	[ "$(ps -o comm= -p 1 | tr -d ' ')" = capsule ] || { echo "PIN_SBKILL_FAIL: pid1"; exit 1; }
	echo PIN_SBKILL_REBOOTED_PASS
	exit 0
fi
sb=$(ps -ax -o pid= -o ppid= -o comm= | awk '$2 == 1 && ($3 == "switchboard" || $3 == "(fexecv)") { print $1 }')
echo "PIN_SBKILL: switchboard pid=$sb"
ps -o pid,ppid,comm,args -p "$sb"
[ -n "$sb" ] || { echo "PIN_SBKILL_FAIL: no switchboard"; exit 1; }
# Debugger protection rests on SwitchBoard's capprotect ptrace shield.
if gcore -c /tmp/pin-sb.core "$sb" > /tmp/pin-gcore.out 2>&1; then
	echo "PIN_SBKILL_FAIL: gcore attached to switchboard"
	exit 1
fi
echo "PIN_SBKILL_PTRACE_REFUSED: $(tr '\n' ' ' < /tmp/pin-gcore.out)"
: > "$M"
sync
# DTrace may still act on SwitchBoard: raise SIGKILL at its next kevent(2)
# return, which the switchboardctl request below causes.  dtrace(1) prints
# "ready" from BEGIN once its probes are enabled; the read waits for it.
mkfifo /tmp/pin-dtrace.fifo
dtrace -w -q -n 'BEGIN { printf("ready\n"); }' \
    -n "syscall::kevent:return /pid == $sb/ { raise(SIGKILL); exit(0); }" \
    > /tmp/pin-dtrace.fifo 2>&1 &
exec 3< /tmp/pin-dtrace.fifo
if ! read -r line <&3 || [ "$line" != ready ]; then
	echo "PIN_SBKILL_FAIL: dtrace did not start: ${line:-}"
	cat <&3
	exit 1
fi
echo PIN_SBKILL_DTRACE_ENABLED
switchboardctl status > /dev/null 2>&1 || true
pwait "$sb"
echo PIN_SBKILL_SWITCHBOARD_EXITED
cat <&3
# Capsule is now rebooting the system, whose sweep ends this script.  A
# restarted SwitchBoard (the old Capsule) answers this request instead.
if capsulectl status > /dev/null 2>&1; then
	echo "PIN_SBKILL_FAIL: switchboard was restarted; no reboot"
	exit 1
fi
# No SwitchBoard answers: wait for the reboot's sweep (the run deadline
# bounds a reboot that never comes).
echo "PIN_SBKILL: no switchboard answers; waiting for the reboot"
exec sleep 2147483647
