#!/bin/sh
#
# SPDX-License-Identifier: BSD-2-Clause
#
# Copyright (c) 2026 Kory Heard
#
# reboot -r under Capsule as PID 1 (the static reroot seed).  EXTRA_SCRIPT of a
# plane-on vm-provider.sh run. Pass 1: reboot -r under Capsule (capsulectl
# reroot -> CAPSULE_OP_LIFECYCLE -> reroot()); its process sweep ends this
# script.  Pass 2, after the reroot: Capsule is PID 1 again and the plane is up
# (the guest script ran its gate again to get here).  Before this behaviour
# existed: the reroot does not complete (PID 1 dies, or goes to single-user,
# both fatal console lines), or pass 2 never runs.
set -u
M=/var/db/pin-reroot.pass1
if [ -e "$M" ]; then
	rm -f "$M"
	p1=$(ps -o comm= -p 1 | tr -d ' ')
	echo "PIN_REROOT: pass 2 pid1=$p1 boottime=$(sysctl -n kern.boottime)"
	echo "PIN_REROOT: before: $(cat /var/db/pin-reroot.boottime)"
	ls -l /dev/reroot 2>&1 | head -3
	[ "$p1" = capsule ] || { echo "PIN_REROOT_FAIL: pid1 is $p1"; exit 1; }
	capsulectl status > /dev/null || { echo "PIN_REROOT_FAIL: capsulectl status"; exit 1; }
	echo PIN_REROOT_PASS
	exit 0
fi
sysctl -n kern.boottime > /var/db/pin-reroot.boottime
: > "$M"
sync
echo "PIN_REROOT_BEGIN pid1=$(ps -o comm= -p 1 | tr -d ' ')"
if ! reboot -r; then
	echo "PIN_REROOT_FAIL: reboot -r refused"
	exit 1
fi
# The reroot's process sweep ends this script.
exec sleep 2147483647
