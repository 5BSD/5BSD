#!/bin/sh
#
# SPDX-License-Identifier: BSD-2-Clause
#
# Copyright (c) 2026 Kory Heard
#
# Capsule as PID 1 halts with the reason on a capsule.conf it rejects
# (capsule.conf(5)).  EXTRA_SCRIPT of a vm-provider.sh reroot run (REROOT=1,
# KERNEL_TIER=test, PLANE_OFF=1). Before the reroot, /etc/capsule.conf is made
# unparsable; Capsule as PID 1 must print the reason and halt (owner decision
# 2026-11-25). Pass: "Capsule: configuration rejected: /etc/capsule.conf" once,
# "Capsule: the boot cannot continue; halting", the kernel's halt message, and
# no VM_REROOT=after pass.  Before this behaviour existed: capsule_fatal()
# reboots ("rebooting in 30 seconds"), the plane-off loader boots stock init
# again and this script runs with VM_REROOT=after.
set -u
case ${VM_REROOT:-none} in
before)
	printf 'service_manager = "/usr/libexec/switchboard" {{{ not ucl\n' > /etc/capsule.conf
	sync
	echo "PIN_BADCONF: /etc/capsule.conf is now malformed"
	;;
after)
	echo "PIN_BADCONF_FAIL: the guest came back after the rejected configuration (pid1=$(ps -o comm= -p 1 | tr -d ' '))"
	exit 1
	;;
*)
	echo "PIN_BADCONF_FAIL: needs REROOT=1"
	exit 1
	;;
esac
