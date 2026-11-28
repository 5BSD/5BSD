#!/bin/sh
#
# SPDX-License-Identifier: BSD-2-Clause
#
# Copyright (c) 2026 Kory Heard
#
# Capsule as PID 1 honours the kernel's shutdown request (capsule(8)
# SIGNALS).  EXTRA_SCRIPT of a plane-on vm-provider.sh run with
# EXTRA_DIR=tests/sys/mac_capability/capsule_pid1_extra. A transition signal
# sent from userland (kill(2): SI_USER) is still refused; the kernel's shutdown
# request is honoured.  acpi-s5 (EXTRA_DIR, compiled here with the stage's cc)
# asks ACPI for S5, which acpi_EnterSleepState() turns into
# shutdown_nice(RB_POWEROFF): the SIGUSR2 with SI_KERNEL that the ACPI power
# button also produces.  Root's kill(1) is refused by the signal shield before
# it reaches PID 1 (EPERM); either refusal is a pass. Pass:
# PIN_POWER_USER_SIGNAL_REFUSED, then the death path and a power-off before the
# run deadline.  Before this behaviour existed: nothing ends this script, so the
# run deadline does (PHASE_STEP_EXPIRED step=extra).
set -u
echo "PIN_POWER: pid1=$(ps -o comm= -p 1 | tr -d ' ')"
if kill -INT 1 2>/tmp/pin-kill.err; then
	echo "PIN_POWER: kill -INT 1 delivered"
else
	echo "PIN_POWER: kill -INT 1 refused by the kernel: $(cat /tmp/pin-kill.err)"
fi
# The signal's handler runs, and PID 1 takes what it posted, before PID 1
# waits in kevent(2) for the next request, so an answered request proves the
# signal requested nothing (an honoured SIGINT would have started the reboot).
if ! capsulectl rescan; then
	echo "PIN_POWER_FAIL: capsulectl rescan failed after kill -INT 1"
	exit 1
fi
if ! capsulectl status > /dev/null; then
	echo "PIN_POWER_FAIL: capsulectl status failed after kill -INT 1"
	exit 1
fi
echo PIN_POWER_USER_SIGNAL_REFUSED
echo PIN_POWER_KERNEL_REQUEST
cc -o /tmp/acpi-s5 /root/vm-extra.d/acpi-s5.c ||
    { echo "PIN_POWER_FAIL: cannot build acpi-s5"; exit 1; }
if ! /tmp/acpi-s5; then
	echo "PIN_POWER_FAIL: acpi-s5 failed"
	exit 1
fi
# The shutdown's process sweep ends this script.
exec sleep 2147483647
