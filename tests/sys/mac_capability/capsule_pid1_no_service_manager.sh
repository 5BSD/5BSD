#!/bin/sh
#
# SPDX-License-Identifier: BSD-2-Clause
#
# Copyright (c) 2026 Kory Heard
#
# Capsule as PID 1 halts with the reason on an empty service_manager
# (capsule.conf(5)).  EXTRA_SCRIPT of a vm-provider.sh reroot run (REROOT=1,
# KERNEL_TIER=test, PLANE_OFF=1). Before the reroot, /etc/capsule.conf sets
# service_manager = ""; Capsule as PID 1 must print the reason and halt (owner
# decision 2026-11-25). Pass: "Capsule: configuration rejected:
# /etc/capsule.conf: service_manager is empty", "Capsule: the boot cannot
# continue; halting", the kernel's halt message, and no VM_REROOT=after
# pass.  Before this behaviour existed: PID 1 waits for a convergence nothing
# will report, to the run deadline
set -u
case ${VM_REROOT:-none} in
before)
	printf 'service_manager = "";\n' > /etc/capsule.conf
	sync
	echo "PIN_NOSM: /etc/capsule.conf has an empty service_manager"
	;;
after)
	echo "PIN_NOSM_FAIL: the guest came back after the rejected configuration (pid1=$(ps -o comm= -p 1 | tr -d ' '))"
	exit 1
	;;
*)
	echo "PIN_NOSM_FAIL: needs REROOT=1"
	exit 1
	;;
esac
