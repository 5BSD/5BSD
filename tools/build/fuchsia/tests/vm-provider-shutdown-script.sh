#!/bin/sh
#
# SPDX-License-Identifier: BSD-2-Clause
#
# Copyright (c) 2026 Kory Heard

set -eu
root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT HUP INT TERM
# The guest block: runs the script when there is one, and reports a script
# that returned instead of powering the guest off.
sed -n '/^# --- shutdown script (/,/^# --- end of the shutdown script$/p' \
    "$root/vm-provider.sh" | sed "s|/root/vm-shutdown.sh|$work/shutdown.sh|g" \
    > "$work/block.sh"
grep -q 'sh .*shutdown.sh 2>&1' "$work/block.sh"
: > "$work/shutdown.sh"
sh "$work/block.sh" > "$work/none.out"
[ ! -s "$work/none.out" ]
printf '#!/bin/sh\necho SHUTDOWN_SCRIPT_PASS\nexit 3\n' > "$work/shutdown.sh"
sh "$work/block.sh" > "$work/returned.out"
grep -qx SHUTDOWN_SCRIPT_BEGIN "$work/returned.out"
grep -qx SHUTDOWN_SCRIPT_PASS "$work/returned.out"
grep -qx SHUTDOWN_SCRIPT_RETURNED=3 "$work/returned.out"
# The host verdict: the pass line, and no return.
sed -n '/^# --- shutdown-script verdict (/,/^# --- end of the shutdown-script verdict$/p' \
    "$root/vm-provider.sh" > "$work/verdict.sh"
grep -q '^shutdown_script_passed()' "$work/verdict.sh"
verdict() {	# serial log -> 0 when passed
	log=$1 sh -c '. "$1"; shutdown_script_passed' sh "$work/verdict.sh"
}
printf 'SHUTDOWN_SCRIPT_BEGIN\r\nSHUTDOWN_SCRIPT_PASS\r\nacpi0: Powering system off...\r\n' > "$work/pass.log"
verdict "$work/pass.log"
cp "$work/returned.out" "$work/returned.log"
if verdict "$work/returned.log"; then exit 1; fi
printf 'SHUTDOWN_SCRIPT_BEGIN\nSHUTDOWN_SCRIPT_FAIL: no anchor\n' > "$work/fail.log"
if verdict "$work/fail.log"; then exit 1; fi
echo 'PASS the guest block runs the shutdown script and reports a return; the verdict needs its pass line and no return'
