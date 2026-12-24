#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
#
# The allocation site table of the VM integration of resource domains
# (rdom-e4-memory-vm-integration.md, 4.3): every function of sys/ that calls
# one of the page allocation, grab, insert, rename or replace functions of an
# object is a row of sys/vm/rdom_sites.txt, with the class of its caller:
#
#   exits    a refusal (NULL or an error) leaves the function: it needs no more
#   loops    it retries on a refusal: it passes no refusal to its caller, so it
#            must charge ahead (pre-flight), defer the charge, or force it
#   library  the page functions themselves
#   unowned  it works on objects that no domain owns (a device, the kernel,
#            a vnode; tmpfs, POSIX and SysV shared memory have owners)
#
# usage: vmsites.sh [-s SRC] list|check [TABLE]
#   list    print "file function" for every caller, one per line, sorted
#   check   compare with the table; print every difference; exit 1 on any:
#             a caller with no row; a row with no caller; a row of class
#             "exits" whose call is a grab that loops (no NOWAIT or WAITFAIL
#             in the call); the row of vm_fault_copy_entry not saying
#             "pre-flight".
# The loop property of the raw vm_page_alloc* callers is a human decision the
# table records; the check only makes it be written down.

set -e
SRC=${SRC:-$(cd "$(dirname "$0")/../.." && pwd)}
if [ "$1" = "-s" ]; then SRC=$2; shift 2; fi
cmd=${1:-check}
TABLE=${2:-$SRC/sys/vm/rdom_sites.txt}

PAT='vm_page_(alloc|alloc_iter|alloc_contig|alloc_contig_domain|alloc_domain_iter|grab|grab_iter|grab_unlocked|grab_valid|grab_valid_iter|grab_valid_unlocked|grab_zero_partial|grab_pages|grab_pages_unlocked|insert|iter_insert|iter_rename|replace|replace_hold)[(]'

# file function line callname text-of-call
scan() {
	( cd "$SRC/sys" && grep -rlE "$PAT" --include='*.c' . 2>/dev/null |
	    grep -v '^\./contrib/' | sort | while read f; do
		awk -v F="${f#./}" -v PAT="$PAT" '
		/^[A-Za-z_][A-Za-z0-9_]*\(/ { fname = $0; sub(/\(.*/, "", fname) }
		{
			line = $0
			if (line ~ /^[[:space:]]*(\*|\/\*|\/\/)/) next
			if (match(line, PAT) == 0) next
			if (RSTART == 1) next	# a definition
			call = substr(line, RSTART + 8, RLENGTH - 9)
			text = line
			# the whole statement: up to the next semicolon
			n = NR
			while (text !~ /;/ && (getline nl) > 0) text = text " " nl
			print F, fname, call, text
		}' "$f"
	done )
}

case $cmd in
list)
	scan | awk '{ print $1, $2 }' | sort -u
	;;
check)
	tmp=$(mktemp -d /tmp/vmsites.XXXXXX); trap 'rm -rf $tmp' EXIT
	scan > $tmp/calls
	awk '{ print $1, $2 }' $tmp/calls | sort -u > $tmp/pairs
	grep -v '^[[:space:]]*#' "$TABLE" | awk 'NF >= 3 { print $1, $2, $3 }' > $tmp/rows
	grep -v '^[[:space:]]*#' "$TABLE" | awk 'NF >= 3 { print }' > $tmp/fullrows
	fail=0
	# a caller with no row
	while read f fn; do
		if ! awk -v F="$f" -v N="$fn" '$1 == F && ($2 == N || $2 == "*") { ok = 1 } END { exit !ok }' $tmp/rows; then
			echo "no row: $f $fn"; fail=1
		fi
	done < $tmp/pairs
	# a row with no caller
	while read f fn cl; do
		if ! awk -v F="$f" -v N="$fn" '$1 == F && (N == "*" || $2 == N) { ok = 1 } END { exit !ok }' $tmp/pairs; then
			echo "no caller: $f $fn"; fail=1
		fi
	done < $tmp/rows
	# classes
	while read f fn cl; do
		case $cl in exits|loops|library|unowned) ;; *) echo "bad class '$cl': $f $fn"; fail=1;; esac
	done < $tmp/rows
	# A row that still says "unowned" while deferring to 1b is stale once
	# 1b assigns owners to tmpfs and shared-memory objects.  Do not let the
	# static inventory pass until those call paths have a real classification.
	while read f fn cl decision; do
		if [ "$cl" = unowned ] && echo "$decision" | grep -q '1b:'; then
			echo "stale 1b unowned row: $f $fn"
			fail=1
		fi
	done < $tmp/fullrows
	# an "exits" row whose grab loops
	while read f fn call text; do
		case $call in grab*|vm_page_grab*) ;; *) continue;; esac
		cl=$(awk -v F="$f" -v N="$fn" '$1 == F && $2 == N { print $3; exit } $1 == F && $2 == "*" { w = $3 } END { if (w != "") print w }' $tmp/rows | head -1)
		if [ "$cl" = exits ]; then
			case "$text" in
			*NOWAIT*|*WAITFAIL*|*NOCREAT*) ;;
			# Helpers whose own contract ends on a refusal, whatever
			# the call passes: the valid grabs add WAITFAIL and answer
			# VM_PAGER_AGAIN after the room test; grab_pages ends the
			# range at a page the object cannot have
			# (vm_page_alloc_refused()).  vm_page_grab_zero_partial is
			# not one: it loops (forced charge, swap interlock).
			*) case "$call" in
				grab_valid|grab_valid_iter|grab_valid_unlocked|\
				grab_pages|grab_pages_unlocked) ;;
				*) echo "exits row loops: $f $fn calls vm_page_$call without NOWAIT or WAITFAIL"; fail=1;;
			   esac ;;
			esac
		fi
	done < $tmp/calls
	# the wired copy is pre-flighted
	if ! grep -E '^vm/vm_fault\.c[[:space:]]+vm_fault_copy_entry[[:space:]]+loops[[:space:]]+pre-flight' "$TABLE" > /dev/null; then
		echo "vm_fault_copy_entry: the row must be 'loops pre-flight'"; fail=1
	fi
	exit $fail
	;;
*)
	echo "usage: vmsites.sh [-s SRC] list|check [TABLE]" >&2; exit 2;;
esac
