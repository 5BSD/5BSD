#!/bin/sh
#
# SPDX-License-Identifier: BSD-2-Clause
#
# Copyright (c) 2026 Kory Heard
#
# Capsule as PID 1 applies the kernel's shutdown request in its main context,
# not in the signal handler (capsule(8) SIGNALS): applied in the handler, it
# could interleave with a capsulectl(8) request the main context was applying
# and leave howto, Reboot and the transition from different requests.
# EXTRA_SCRIPT of a plane-on vm-provider.sh run with
# EXTRA_DIR=tests/sys/mac_capability/capsule_pid1_extra and
# LOADER_EXTRA='dtraceall_load="YES"'.
#
# acpi-s5 asks ACPI for S5, which the kernel turns into shutdown_nice(9)'s
# SIGUSR2 with SI_KERNEL, as for the power button (capsule_pid1_power.sh).
# DTrace marks PID 1's thread from the kernel's sendsig() for a caught signal
# until the handler's sigreturn(2), and reports whether the capsule-lifecycle
# probe (capsule_lifecycle_apply()) fired inside that window.  The tracer
# writes to /dev/console from a session of its own: the death path revokes
# this terminal right after the request is applied.
# Pass: "PIN_SIGCTX_PASS: lifecycle op 6 applied in the main context", then
# the power-off.  Before this behaviour existed: "PIN_SIGCTX_FAIL: lifecycle
# op 6 applied in the signal handler", then the power-off.
set -u
echo "PIN_SIGCTX: pid1=$(ps -o comm= -p 1 | tr -d ' ')"
cc -o /tmp/acpi-s5 /root/vm-extra.d/acpi-s5.c ||
    { echo "PIN_SIGCTX_FAIL: cannot build acpi-s5"; exit 1; }
dtrace -l -n 'capsule1:::capsule-lifecycle' > /dev/null 2>&1 ||
    { echo "PIN_SIGCTX_FAIL: no capsule1:::capsule-lifecycle probe"; exit 1; }
mkfifo /tmp/pin-sigctx.fifo
daemon -f sh -c "exec dtrace -w -q -x switchrate=20hz \
    -n 'BEGIN { system(\"echo ready > /tmp/pin-sigctx.fifo\"); }' \
    -n 'fbt:kernel:sendsig:entry /pid == 1/ { self->inhandler = 1; }' \
    -n 'syscall::sigreturn:entry /pid == 1/ { self->inhandler = 0; }' \
    -n 'capsule1:::capsule-lifecycle /self->inhandler/ {
	printf(\"PIN_SIGCTX_FAIL: lifecycle op %d applied in the signal handler\\n\", arg0);
	exit(0); }' \
    -n 'capsule1:::capsule-lifecycle /!self->inhandler/ {
	printf(\"PIN_SIGCTX_PASS: lifecycle op %d applied in the main context\\n\", arg0);
	exit(0); }' \
    > /dev/console 2>&1"
if ! read -r line < /tmp/pin-sigctx.fifo || [ "$line" != ready ]; then
	echo "PIN_SIGCTX_FAIL: dtrace did not start: ${line:-}"
	exit 1
fi
echo PIN_SIGCTX_DTRACE_ENABLED
if ! /tmp/acpi-s5; then
	echo "PIN_SIGCTX_FAIL: acpi-s5 failed"
	exit 1
fi
# The shutdown's process sweep ends this script.
exec sleep 2147483647
