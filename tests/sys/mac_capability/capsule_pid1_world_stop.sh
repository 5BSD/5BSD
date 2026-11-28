#!/bin/sh
#
# SPDX-License-Identifier: BSD-2-Clause
#
# Copyright (c) 2026 Kory Heard
#
# Capsule stops a SwitchBoard that does not exit by SIGKILL after
# kern.init_shutdown_timeout seconds (capsule(8)).  EXTRA_SCRIPT of a plane-on
# vm-provider.sh run with LOADER_EXTRA='dtraceall_load="YES"';
# kern.init_shutdown_timeout is set to 7 here (it is not a loader tunable).
# SwitchBoard is made to stop (SIGSTOP from DTrace, which the shield does not
# refuse) at its first system call after Capsule's SIGTERM, so it cannot exit
# by itself.  Capsule must give up after kern.init_shutdown_timeout seconds,
# kill it and power off. Pass: "switchboard did not stop in 7 seconds;
# killing", then the power-off.  Before this behaviour existed: the bound is the
# WORLD_WATCH guess, "switchboard did not stop in 30 seconds; killing".
set -u
sysctl kern.init_shutdown_timeout=7 ||
    { echo "PIN_WORLDSTOP_FAIL: cannot set kern.init_shutdown_timeout"; exit 1; }
echo "PIN_WORLDSTOP: kern.init_shutdown_timeout=$(sysctl -n kern.init_shutdown_timeout)"
sb=$(ps -ax -o pid= -o ppid= -o comm= | awk '$2 == 1 && ($3 == "switchboard" || $3 == "(fexecv)") { print $1 }')
[ -n "$sb" ] || { echo "PIN_WORLDSTOP_FAIL: no switchboard"; exit 1; }
echo "PIN_WORLDSTOP: switchboard pid=$sb"
# The tracer must outlive the revoke of this terminal at shutdown: daemon(8)
# puts it in a session of its own.  It reports "ready" from BEGIN.  It arms
# on Capsule's pdkill(2) of SIGTERM, not on proc:::signal-send: stop() sends
# SIGSTOP from probe context, and an enabled signal-send probe then recurses
# into dtrace_probe() and panics (2026-11-26-dtrace-stop-action-recursion-
# panic.md).
mkfifo /tmp/pin-ws.fifo
daemon -f sh -c "exec dtrace -w -q \
    -n 'BEGIN { printf(\"ready\\n\"); }' \
    -n 'syscall::pdkill:entry /pid == 1 && arg1 == SIGTERM/ { armed = 1; }' \
    -n 'syscall:::entry /pid == $sb && armed/ { stop(); printf(\"stopped\\n\"); exit(0); }' \
    > /tmp/pin-ws.fifo 2>&1"
exec 3< /tmp/pin-ws.fifo
if ! read -r line <&3 || [ "$line" != ready ]; then
	echo "PIN_WORLDSTOP_FAIL: dtrace did not start: ${line:-}"
	cat <&3
	exit 1
fi
echo PIN_WORLDSTOP_DTRACE_ENABLED
capsulectl poweroff || { echo "PIN_WORLDSTOP_FAIL: capsulectl poweroff"; exit 1; }
# The shutdown ends this script.
exec sleep 2147483647
