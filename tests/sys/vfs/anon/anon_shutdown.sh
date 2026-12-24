#!/bin/sh
#
# SPDX-License-Identifier: BSD-2-Clause
#
# Copyright (c) 2026 Kory Heard
#
# AM-Z of anonymous-mounts-tmpfs-nullfs.md (slice AM3): the guest shutdown
# case that replaces the described-only AP-H3s.  A vm-provider
# SHUTDOWN_SCRIPT, run after the results are exported:
#
#   SHUTDOWN_SCRIPT=tests/sys/vfs/anon/anon_shutdown.sh vm-provider.sh ...
#
# 1. Reports the anonymous mounts and the processes that hold anchors.
#    bsdlog's TrustedZFS store is one only where BSDFilesystem has its pool
#    (zroot); a vm-provider guest's pool is kyuaroot, so there bsdlog runs on
#    its ephemeral store and anon_hold's claim stands in for it (the same
#    ZFD_MOUNT anchors).  bsdlog cannot be stopped at runtime (a core unit).
# 2. Makes a pool on a memory disk (mountpoint=none: a dataset mounted by
#    path cannot be mounted anonymously, EBUSY) and starts anon_hold, which holds a
#    TrustedZFS claim of a dataset of it (handle and root descriptor), an
#    anonymous tmpfs and an anonymous nullfs, and reads its ready line.
# 3. Powers off with reboot(2) and no world stop (halt -q -p), so every
#    anchor is still open when vfs_unmountall() unmounts
#    the anonymous mounts.  Before AM3 the unmount of a TrustedZFS mount
#    slept in "mntref" until its anchors closed, which they never do here:
#    such a kernel never powers off, and the run ends at its deadline, not
#    clean.
#
# Every wait is on an event: a FIFO read, a command's exit.
set -u
pool=amzhold
fail() { echo "SHUTDOWN_SCRIPT_FAIL: $*"; exit 1; }
report() {
	echo "AMZ $1: vfs.anon_mounts=$(sysctl -n vfs.anon_mounts) vfs.anon_orphans=$(sysctl -n vfs.anon_orphans)"
	mount -p | awk '$2 == "[anon]" { print "AMZ   " $3 " " $1 }'
	for p in $(ps -ax -o pid=); do
		n=$(procstat --libxo json -f "$p" 2>/dev/null | grep -o anon_anchor | wc -l)
		[ "$n" -eq 0 ] ||
		    echo "AMZ   anchors held by $p $(ps -o comm= -p "$p"): $n"
	done
}

report before

md=$(mdconfig -a -t swap -s 256m) || fail "mdconfig"
zpool create -f -O mountpoint=none "$pool" "/dev/$md" || fail "zpool create"
zfs create "$pool/data" || fail "zfs create"
fifo=$(mktemp -u /tmp/anon_hold.XXXXXX)
mkfifo "$fifo" || fail "mkfifo"
/usr/tests/sys/vfs/anon/anon_hold "$pool/data" > "$fifo" &
hold=$!
read -r ready < "$fifo" || fail "anon_hold exited before its ready line"
rm -f "$fifo"
case $ready in
ANON_HOLD_READY*) echo "AMZ $ready (pid $hold)" ;;
*) fail "anon_hold: $ready" ;;
esac
report "before reboot(2)"
echo SHUTDOWN_SCRIPT_PASS
sync
# reboot(2) with RB_HALT | RB_POWEROFF and no signal to init: the kernel
# unmounts everything with the anchors still open.
halt -q -p
fail "halt -q -p returned (status $?)"
