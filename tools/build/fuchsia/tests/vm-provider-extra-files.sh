#!/bin/sh
#
# SPDX-License-Identifier: BSD-2-Clause
#
# Copyright (c) 2026 Kory Heard

set -eu
root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT HUP INT TERM
{
	echo 'die() { echo "vm-provider: $*" >&2; exit 2; }'
	sed -n '/^# --- extra files (/,/^# --- end of the extra files$/p' \
	    "$root/vm-provider.sh"
	echo 'echo accepted'
} > "$work/block.sh"
grep -q 'EXTRA_DIR file name' "$work/block.sh"
check() { extra_dir=$1 sh "$work/block.sh" 2>&1; }
[ "$(check '')" = accepted ]
mkdir "$work/d"
[ "$(check "$work/d")" = accepted ]
# Names of packages.
touch "$work/d/brotli-1.2.1_2,1.pkg" "$work/d/openjdk25-25.0.5.1+2.f.1_3.pkg" \
    "$work/d/tool-1.0~rc1.pkg"
[ "$(check "$work/d")" = accepted ]
# A name the manifest cannot carry stops the run with status 2.
for name in 'a b' 'a=b' 'a#b' 'a\b'; do
	touch "$work/d/$name"
	status=0
	out=$(check "$work/d") || status=$?
	[ "$status" = 2 ] && [ "$out" = "vm-provider: EXTRA_DIR file name: $name" ]
	rm "$work/d/$name"
done
# No die() is left in the manifest: there it ends only a subshell.
[ "$(sed -n '/^# -* manifest ---/,/METALOG.raw"$/p' "$root/vm-provider.sh" |
    grep -c 'METALOG.raw"$')" = 1 ]
if sed -n '/^# -* manifest ---/,/METALOG.raw"$/p' "$root/vm-provider.sh" |
    grep -qw die; then
	echo 'die() inside the manifest'; exit 1
fi
echo 'PASS package names are accepted, and a name the manifest cannot carry stops the run'
