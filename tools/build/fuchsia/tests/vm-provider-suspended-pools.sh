#!/bin/sh
#
# SPDX-License-Identifier: BSD-2-Clause
#
# Copyright (c) 2026 Kory Heard
#
# vm-provider.sh: a ZFS pool a test left suspended makes the run not clean
# (vcache-t0 review 2 L-4).  Runs the actual guest and host blocks, with a
# stub zpool(8); no guest.
#  1. guest: only the pools zpool lists as SUSPENDED are written to the
#     exported suspended-pools file and named on a SUSPENDED_POOLS line;
#     with none suspended the file is empty and no line is printed;
#  2. host: a non-empty file gives the SUSPENDED_POOLS line and
#     VM_NOT_CLEAN; an empty or missing one leaves the verdict alone.
set -eu
root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT HUP INT TERM

sed -n '/^# --- suspended pools, guest/,/^# --- end of the suspended pools, guest/p' \
    "$root/vm-provider.sh" > "$work/guest.sh"
sed -n '/^# --- suspended pools, host/,/^# --- end of the suspended pools, host/p' \
    "$root/vm-provider.sh" > "$work/host.sh"
grep -q 'SUSPENDED' "$work/guest.sh"
grep -q 'VM_NOT_CLEAN' "$work/host.sh"

# A stub zpool that prints the "name health" lines in $ZPOOL_LIST.
mkdir -p "$work/bin"
cat > "$work/bin/zpool" <<'EOS'
#!/bin/sh
[ "$*" = "list -H -o name,health" ] || { echo "zpool stub: $*" >&2; exit 2; }
printf '%b' "$ZPOOL_LIST"
EOS
chmod +x "$work/bin/zpool"

guest() {	# guest "zpool list output"
	rm -rf "$work/R"
	mkdir "$work/R"
	ZPOOL_LIST=$1 PATH="$work/bin:$PATH" R="$work/R" sh "$work/guest.sh"
}

out=$(guest 'zroot\tONLINE\nvc0\tSUSPENDED\ntank\tDEGRADED\nvc1\tSUSPENDED\n')
echo "$out" | grep -qx 'SUSPENDED_POOLS: vc0 vc1 '
[ "$(cat "$work/R/suspended-pools")" = "$(printf 'vc0\nvc1')" ]

out=$(guest 'zroot\tONLINE\n')
[ -z "$out" ] || { echo "FAIL: a line with no suspended pool: $out"; exit 1; }
[ -e "$work/R/suspended-pools" ] && [ ! -s "$work/R/suspended-pools" ]

host() {	# host: the verdict after the block, with work=$work/H
	sh -c "verdict=VM_CLEAN; work='$work/H'; . '$work/host.sh'; echo verdict=\$verdict"
}

mkdir -p "$work/H/results/kyua-results"
printf 'vc0\n' > "$work/H/results/kyua-results/suspended-pools"
out=$(host)
echo "$out" | grep -qx 'SUSPENDED_POOLS: vc0 '
echo "$out" | grep -qx 'verdict=VM_NOT_CLEAN'

: > "$work/H/results/kyua-results/suspended-pools"
out=$(host)
[ "$out" = 'verdict=VM_CLEAN' ] || { echo "FAIL: empty file: $out"; exit 1; }

rm "$work/H/results/kyua-results/suspended-pools"
out=$(host)
[ "$out" = 'verdict=VM_CLEAN' ] || { echo "FAIL: no file: $out"; exit 1; }

echo 'PASS a pool left SUSPENDED is listed and makes the run VM_NOT_CLEAN'
