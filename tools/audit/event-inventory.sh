#!/bin/sh
#
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
#
# Audit event inventory (locking-audit triage part 2, section 2, "Audit
# token and BSM integration").  For every audit event a system call can
# record, check that
#   convert: kaudit_to_bsm() in sys/security/audit/audit_bsm.c has a case
#	for its number (an event with no case makes no record at all: the
#	converter prints "BSM conversion requested for unknown event" and
#	returns BSM_NOAUDIT), and
#   name: contrib/openbsm/etc/audit_event has a line for its number
#	(praudit(1) and auditreduce(1) look events up by number; without a
#	line they show or take only the number),
# unless tools/audit/event-inventory.known lists the gap with its reason.
#
# Events are compared by number: every name is resolved through
# sys/bsm/audit_kevents.h, following aliases (#define AUE_O_CREAT
# AUE_OPEN_RWTC), so an alias is not a false gap and a mistyped number is
# caught.  Gaps are reported under the name the source uses.
#
# Sources of events:
# - the second field of every sys/kern/syscalls.master and
#   sys/*/linux/syscalls.master entry;
# - the events audit_bsm_klib.c derives from a system call's arguments
#   before conversion (audit_commit(): open flags, sysctl names, auditon
#   commands), comments stripped;
# - the targets of remaps done inside kaudit_to_bsm() itself
#   ("ar->ar_event = helper(...)", today msgctl and semctl) get the name
#   check (the record is closed under their number) but not the convert
#   check: the record is built under the case that matched (AUE_MSGCTL,
#   AUE_SEMCTL).  A helper also called before conversion in audit.c
#   exits 2 for a human look.  A remap in another form (through a local
#   variable, split lines) is not seen: its targets are then reported as
#   convert gaps, never hidden.
#   The name check also requires the audit_event line's own name to
#   resolve to the same number.
# Events defined as AUE_NULL (0) are never recorded and are skipped.
#
# Limits: kernel events made outside system calls (audit_new() call sites
# such as AUE_CORE in audit_proc_coredump()) are not enumerated; cases
# under #if/#ifdef count as present; the tree is read as text.
#
#   sh tools/audit/event-inventory.sh [SRCTOP]
#
# Exits 0 when every gap is listed and every listed gap is still real,
# 1 otherwise (an unlisted gap, or a stale entry to remove), 2 on a usage
# or input error.  Reads the tree only; needs no build.

set -eu
LC_ALL=C
export LC_ALL

SRCTOP=${1:-$(cd "$(dirname "$0")/../.." && pwd)}
KNOWN=${KNOWN:-$SRCTOP/tools/audit/event-inventory.known}
BSM=$SRCTOP/sys/security/audit/audit_bsm.c
KLIB=$SRCTOP/sys/security/audit/audit_bsm_klib.c
KEVENTS=$SRCTOP/sys/bsm/audit_kevents.h
EVENTFILE=$SRCTOP/contrib/openbsm/etc/audit_event
AUDITC=$SRCTOP/sys/security/audit/audit.c

for f in "$BSM" "$AUDITC" "$KLIB" "$KEVENTS" "$EVENTFILE" "$KNOWN" \
    "$SRCTOP/sys/kern/syscalls.master"; do
	if [ ! -r "$f" ]; then
		echo "event-inventory: cannot read $f" >&2
		exit 2
	fi
done

tmp=$(mktemp -d "${TMPDIR:-/tmp}/event-inventory.XXXXXX")
trap 'rm -rf "$tmp"' EXIT

# C text without comments (block and line comments).
nocomment() {
	awk '{
		out = ""
		while (length($0) > 0) {
			if (inc) {
				i = index($0, "*/")
				if (i == 0) { $0 = ""; break }
				$0 = substr($0, i + 2); inc = 0
			} else {
				i = index($0, "/*")
				if (i == 0) { out = out $0; break }
				out = out substr($0, 1, i - 1)
				$0 = substr($0, i + 2); inc = 1
			}
		}
		sub(/\/\/.*/, "", out)
		print out
	}' "$1"
}

# Resolve names (stdin, one per line) to "NAME NUMBER" through the
# kevents defines, following aliases; an unresolved name prints "?".
resolve() {
	awk 'NR == FNR {
		if ($1 == "#define" && $2 ~ /^AUE_/) v[$2] = $3
		next
	}
	{
		n = $1
		for (i = 0; i < 16 && (n in v); i++) n = v[n]
		print $1, (n ~ /^[0-9]+$/ ? n : "?")
	}' "$KEVENTS" -
}

# Helpers kaudit_to_bsm() itself calls to remap the event, and the AUE
# names their bodies return.
nocomment "$BSM" | awk '
	/^kaudit_to_bsm\(/ { inf = 1 } inf && /^}/ { inf = 0 }
	inf && match($0, /ar_event[ \t]*=[ \t]*[a-z_][a-z0-9_]*[ \t]*\(/) {
		s = substr($0, RSTART, RLENGTH)
		sub(/^ar_event[ \t]*=[ \t]*/, "", s); sub(/[ \t]*\($/, "", s)
		print s
	}' | sort -u > "$tmp/remapfn"
nocomment "$KLIB" > "$tmp/klib"
awk 'NR == FNR { fn[$1] = 1; next }
	/^[a-z_][a-z0-9_]*\(/ { name = $0; sub(/\(.*/, "", name)
		inf = (name in fn) }
	inf && /^}/ { inf = 0 }
	inf { while (match($0, /AUE_[A-Z0-9_]+/)) {
		print substr($0, RSTART, RLENGTH)
		$0 = substr($0, RSTART + RLENGTH) } }' \
    "$tmp/remapfn" "$tmp/klib" | sort -u > "$tmp/remapped"

# A helper audit_commit() already runs before conversion must not also be
# a converter remap: its targets would then need cases, and subtracting
# them would hide real gaps.  Such a tree needs a human look.
nocomment "$AUDITC" | awk '{ while (match($0,
	    /ar_event[ \t]*=[ \t]*[a-z_][a-z0-9_]*[ \t]*\(/)) {
		s = substr($0, RSTART, RLENGTH); $0 = substr($0, RSTART + RLENGTH)
		sub(/^ar_event[ \t]*=[ \t]*/, "", s); sub(/[ \t]*\($/, "", s)
		print s } }' | sort -u > "$tmp/prefn"
if [ -n "$(comm -12 "$tmp/remapfn" "$tmp/prefn")" ]; then
	echo "event-inventory: called both before conversion ($AUDITC) and" \
	    "as a converter remap:" >&2
	comm -12 "$tmp/remapfn" "$tmp/prefn" >&2
	exit 2
fi

# Every event a system call entry or the pre-conversion mapping can record.
{
	for m in "$SRCTOP"/sys/kern/syscalls.master \
	    "$SRCTOP"/sys/*/linux/syscalls.master; do
		[ -r "$m" ] || continue
		awk '$1 ~ /^[0-9]+$/ && $2 ~ /^AUE_/ { print $2 }' "$m"
	done
} | sort -u > "$tmp/sysev"
grep -o 'AUE_[A-Z0-9_]*' "$tmp/klib" | cat - "$tmp/sysev" | sort -u |
    grep -v '^AUE_NULL$' | resolve > "$tmp/events"
if grep -q ' ?$' "$tmp/events"; then
	echo "event-inventory: names with no number in $KEVENTS:" >&2
	grep ' ?$' "$tmp/events" | sed 's/ ?$//' >&2
	exit 2
fi
awk '$2 != 0' "$tmp/events" | sort > "$tmp/ev"
# The convert check leaves out names produced only by a converter remap
# (they are recorded under the case that matched); the name check keeps
# them, since the record is closed under their number.
comm -23 "$tmp/remapped" "$tmp/sysev" > "$tmp/remaponly"
awk 'NR == FNR { r[$1] = 1; next } !($1 in r)' "$tmp/remaponly" "$tmp/ev" \
    > "$tmp/evconv"

# Converter case numbers inside kaudit_to_bsm().
nocomment "$BSM" | awk '/^kaudit_to_bsm\(/ { inf = 1 } inf && /^}/ { inf = 0 }
	inf { while (match($0, /case[ \t]+AUE_[A-Z0-9_]+/)) {
		s = substr($0, RSTART, RLENGTH); sub(/case[ \t]+/, "", s)
		print s; $0 = substr($0, RSTART + RLENGTH) } }' |
    sort -u | resolve | awk '{ print $2 }' | sort -u > "$tmp/cases"
if [ ! -s "$tmp/cases" ]; then
	echo "event-inventory: no kaudit_to_bsm() cases found in $BSM" >&2
	exit 2
fi

# Numbers in the userland event table (number:name:description:classes)
# whose name resolves to the same number through audit_kevents.h, so a
# number given to another event's line does not pass.
awk -F: '!/^#/ && $1 ~ /^[0-9]+$/ { print $2 " " $1 }' "$EVENTFILE" > "$tmp/evlines"
awk 'NR == FNR { if ($1 == "#define" && $2 ~ /^AUE_/) v[$2] = $3; next }
	{ n = $1; for (i = 0; i < 16 && (n in v); i++) n = v[n]
	  if (n == $2) print $2 }' "$KEVENTS" "$tmp/evlines" | sort -u > "$tmp/names"

awk 'NR == FNR { c[$1] = 1; next } !($2 in c) { print $1 " convert" }' \
    "$tmp/cases" "$tmp/evconv" > "$tmp/gaps"
awk 'NR == FNR { c[$1] = 1; next } !($2 in c) { print $1 " name" }' \
    "$tmp/names" "$tmp/ev" >> "$tmp/gaps"
sort -o "$tmp/gaps" "$tmp/gaps"

# Known gaps: "EVENT CHECK REASON...", comments with "#".
awk '!/^[ \t]*(#|$)/ { print $1, $2 }' "$KNOWN" | sort > "$tmp/known"
if [ -n "$(uniq -d "$tmp/known")" ]; then
	echo "event-inventory: duplicate entries in $KNOWN:" >&2
	uniq -d "$tmp/known" >&2
	exit 2
fi

status=0
comm -23 "$tmp/gaps" "$tmp/known" > "$tmp/new"
comm -13 "$tmp/gaps" "$tmp/known" > "$tmp/stale"
if [ -s "$tmp/new" ]; then
	echo "Unlisted gaps (add a converter case or audit_event line, or"
	echo "list the event in $KNOWN with its reason):"
	sed 's/^/  /' "$tmp/new"
	status=1
fi
if [ -s "$tmp/stale" ]; then
	echo "Stale entries in $KNOWN (the gap is gone; remove them):"
	sed 's/^/  /' "$tmp/stale"
	status=1
fi
printf 'events %d (name check), %d (convert check), remapped in the converter %d, converter cases %d, known gaps %d, unlisted %d, stale %d\n' \
    "$(wc -l < "$tmp/ev")" "$(wc -l < "$tmp/evconv")" \
    "$(wc -l < "$tmp/remapped")" \
    "$(wc -l < "$tmp/cases")" "$(wc -l < "$tmp/known")" \
    "$(wc -l < "$tmp/new")" "$(wc -l < "$tmp/stale")"
exit $status
