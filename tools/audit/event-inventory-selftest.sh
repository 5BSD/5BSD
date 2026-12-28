#!/bin/sh
#
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
#
# Self-test of tools/audit/event-inventory.sh: runs it on copies of its
# input files changed in known ways and checks each exit status.
#
#   sh tools/audit/event-inventory-selftest.sh [SRCTOP]
#
# Exits 0 when every case gives its expected status.  Reads the tree,
# writes only below a temporary directory; needs no build.

set -eu
LC_ALL=C
export LC_ALL

SRCTOP=${1:-$(cd "$(dirname "$0")/../.." && pwd)}
SCRIPT=$SRCTOP/tools/audit/event-inventory.sh
FILES="sys/security/audit/audit_bsm.c sys/security/audit/audit.c
    sys/security/audit/audit_bsm_klib.c sys/bsm/audit_kevents.h
    contrib/openbsm/etc/audit_event tools/audit/event-inventory.known
    sys/kern/syscalls.master"

tmp=$(mktemp -d "${TMPDIR:-/tmp}/event-inventory-selftest.XXXXXX")
trap 'rm -rf "$tmp"' EXIT

fail=0

# fresh: a copy of the inputs in $tmp/t.
fresh() {
	rm -rf "$tmp/t"
	for f in $FILES "$SRCTOP"/sys/*/linux/syscalls.master; do
		f=${f#"$SRCTOP"/}
		mkdir -p "$tmp/t/$(dirname "$f")"
		cp "$SRCTOP/$f" "$tmp/t/$f"
	done
}

# expect NAME STATUS: run the script on $tmp/t.
expect() {
	set +e
	TMPDIR=$tmp sh "$SCRIPT" "$tmp/t" > "$tmp/out" 2>&1
	st=$?
	set -e
	if [ "$st" -eq "$2" ]; then
		echo "ok   $1 (exit $st)"
	else
		echo "FAIL $1: exit $st, expected $2"
		sed 's/^/     /' "$tmp/out"
		fail=1
	fi
}

# edit FILE PERL: change one input in place; refuse a no-op edit.
edit() {
	cp "$tmp/t/$1" "$tmp/before"
	perl -0pi -e "$2" "$tmp/t/$1"
	if cmp -s "$tmp/t/$1" "$tmp/before"; then
		echo "FAIL selftest: edit of $1 changed nothing"
		exit 2
	fi
}

fresh
expect "tree as it is" 0

# A remap written through a local variable is not recognised: its targets
# must come back as convert gaps, not pass.
fresh
edit sys/security/audit/audit_bsm.c \
    's/ar->ar_event = audit_msgctl_to_event\(ar->ar_arg_svipc_cmd\);/{ au_event_t e = audit_msgctl_to_event(ar->ar_arg_svipc_cmd); ar->ar_event = e; }/'
expect "two-step remap form" 1

# A remap target keeps the name check.
fresh
edit contrib/openbsm/etc/audit_event 's/^\d+:AUE_MSGCTL_RMID:[^\n]*\n//m'
expect "remap target without an audit_event line" 1

# An audit_event line whose number belongs to another name.
fresh
edit contrib/openbsm/etc/audit_event 's/^(\d+):AUE_PDRFORK:/$1:AUE_NOT_PDRFORK:/m'
expect "audit_event number under another name" 1

# A pre-conversion helper also used as a converter remap.
fresh
edit sys/security/audit/audit_bsm.c \
    's/ar->ar_event = audit_msgctl_to_event\(/ar->ar_event = auditon_command_event(/'
expect "helper both before and inside the converter" 2

# A removed converter case and a stale known entry.
fresh
edit sys/security/audit/audit_bsm.c 's/\tcase AUE_JAIL_SOCKET:\n//'
expect "removed converter case" 1
fresh
printf 'AUE_CLOSE convert upstream\n' >> "$tmp/t/tools/audit/event-inventory.known"
expect "stale known entry" 1

exit $fail
