#!/bin/sh
#
# SPDX-License-Identifier: BSD-2-Clause
#
# Copyright (c) 2026 Kory Heard
#
# vm-provider.sh: guest-wide stalls during the kyua step are recorded and
# reported next to HOST_LOAD (owner decision 2026-12-23; VMEM-HANG.md).  Runs
# the actual guest and host blocks, with a stub iostat(8); no guest.
#  1. guest: guest_stall_gaps writes "<end> <gap> <idle>" exactly for the
#     data lines GUEST_STALL_PERIOD + 2 seconds or more after the data line
#     before, and skips iostat's header lines;
#  2. guest: guest_stall_start records into $R/guest-stalls and
#     guest_stall_stop ends the recording awk, writes "stopped" to the status
#     file and prints GUEST_STALL_RECORDED; a recorder that already ended is
#     "died" with a GUEST_STALL_RECORDER_DIED line; with no iostat there is
#     no record and a GUEST_STALL_UNAVAILABLE line;
#  3. host: a record gives GUEST_STALL count/max/at/recorder and one
#     GUEST_STALL_GAP line per stall with its idle share and the cases
#     running during it (results.db, when sqlite3 is here), "between cases",
#     or "unattributed" for a store with no committed result; an empty record
#     gives "GUEST_STALL count=0"; no record, no line; no status file reads
#     "recorder=unfinished".
set -eu
root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
stub_pid=
cleanup() {
	[ -z "$stub_pid" ] || kill "$stub_pid" 2> /dev/null || true
	rm -rf "$work"
}
trap cleanup EXIT HUP INT TERM

sed -n '/^# --- guest stall, guest/,/^# --- end of the guest stall, guest/p' \
    "$root/vm-provider.sh" > "$work/guest.sh"
sed -n '/^# --- guest stall, host/,/^# --- end of the guest stall, host/p' \
    "$root/vm-provider.sh" > "$work/host.sh"
grep -q 'guest_stall_gaps()' "$work/guest.sh"
grep -q 'GUEST_STALL_GAP' "$work/host.sh"
! grep -q 'vmstat' "$work/guest.sh" ||
    { echo "FAIL: the recorder still uses vmstat (vm.vmtotal)"; exit 1; }

# 1. The gap filter: P = 1, so gaps of 3 s or more count; 2 s is rounding.
# Header lines (iostat repeats them) are skipped.
out=$(printf '%s\n' \
    '100        tty             cpu' \
    '100  tin  tout  us ni sy in id' \
    '100    0    10   5  0  2  0 93' \
    '101    0    10   5  0  2  0 93' \
    '102    0    10   5  0  2  0 93' \
    '104    0    10   5  0  2  0 90' \
    '105    0    10   5  0  2  0 90' \
    '110    0    10   1  0  1  0 98' \
    '110        tty             cpu' \
    '110  tin  tout  us ni sy in id' \
    '111    0    10  97  0  3  0  0' \
    '114    0    10  99  0  1  0  0' \
    '115    0    10  99  0  1  0  0' |
    sh -c ". '$work/guest.sh'; guest_stall_gaps")
[ "$out" = "$(printf '110 5 98\n114 3 0')" ] ||
    { echo "FAIL: gaps: '$out'"; exit 1; }

# 2. Start and stop, with a stub iostat that writes a header and a line every
# tick and records its pid (it ends at its first write after the pipe closes).
mkdir -p "$work/bin" "$work/R"
cat > "$work/bin/iostat" <<EOS
#!/bin/sh
[ "\$*" = "-C -n 0 -w 1" ] || { echo "iostat stub: \$*" >&2; exit 2; }
echo \$\$ > "$work/stub.pid"
echo '       tty             cpu'
echo ' tin  tout  us ni sy in id'
while :; do echo '   0    10   5  0  2  0 93'; sleep 1; done
EOS
chmod +x "$work/bin/iostat"
run_guest() {	# run_guest SCRIPT: the guest block, then SCRIPT
	PATH="$work/bin:$PATH" R="$work/R" sh -c ". '$work/guest.sh'
	$1"
}
out=$(run_guest '
	guest_stall_start
	[ -n "$guest_stall_pid" ] || { echo "no recorder pid"; exit 1; }
	guest_stall_stop
	kill -0 "$guest_stall_pid" 2> /dev/null && echo "recorder still running"
	# The pid is the gap awk itself (guest_stall_gaps execs it), so it is
	# gone once guest_stall_stop returns; a recorder left behind a killed
	# subshell would still be listed here.
	# "[!]" keeps the pattern from matching the text of this script.
	pgrep -f "prev [!]= .. && .1 - prev >= min" > /dev/null &&
	    echo "recorder still running"
	exit 0')
[ -s "$work/stub.pid" ] && stub_pid=$(cat "$work/stub.pid")
echo "$out" | grep -qx 'GUEST_STALL_RECORDED=0' ||
    { echo "FAIL: start/stop: '$out'"; exit 1; }
! echo "$out" | grep -q 'recorder still running' ||
    { echo "FAIL: the recorder outlived guest_stall_stop"; exit 1; }
! echo "$out" | grep -q 'GUEST_STALL_RECORDER_DIED' ||
    { echo "FAIL: a running recorder read as died: '$out'"; exit 1; }
[ -f "$work/R/guest-stalls" ] && [ ! -s "$work/R/guest-stalls" ]
[ "$(cat "$work/R/guest-stalls.status")" = stopped ]

# A recorder killed before the stop (as a test's pkill could) is "died".
rm -rf "$work/R"; mkdir "$work/R"
out=$(run_guest '
	guest_stall_start
	kill "$guest_stall_pid"
	wait "$guest_stall_pid" 2> /dev/null || true
	guest_stall_stop')
[ -s "$work/stub.pid" ] && stub_pid=$(cat "$work/stub.pid")
echo "$out" | grep -qx 'GUEST_STALL_RECORDER_DIED' ||
    { echo "FAIL: a dead recorder: '$out'"; exit 1; }
[ "$(cat "$work/R/guest-stalls.status")" = died ]

# A dead recorder's pid that now names another process (pid reuse) is not
# signalled: an orphaned sleep (not this shell's child, like a process of
# kyua's) stands in for it and must survive the stop.
rm -rf "$work/R"; mkdir "$work/R"
out=$(run_guest '
	guest_stall_start
	kill "$guest_stall_pid"
	wait "$guest_stall_pid" 2> /dev/null || true
	other=$(sh -c "sleep 60 > /dev/null 2>&1 & echo \$!")
	guest_stall_pid=$other
	guest_stall_stop
	kill -0 "$other" 2> /dev/null && echo "other survived"
	kill "$other" 2> /dev/null
	exit 0')
[ -s "$work/stub.pid" ] && stub_pid=$(cat "$work/stub.pid")
echo "$out" | grep -qx 'GUEST_STALL_RECORDER_DIED' ||
    { echo "FAIL: a reused pid read as the recorder: '$out'"; exit 1; }
echo "$out" | grep -qx 'other survived' ||
    { echo "FAIL: the stop signalled a process that is not the recorder"; exit 1; }

rm -rf "$work/R"; mkdir "$work/R"
out=$(PATH=/nonexistent R="$work/R" /bin/sh -c "
	. '$work/guest.sh'; guest_stall_start; guest_stall_stop")
[ "$out" = 'GUEST_STALL_UNAVAILABLE: no iostat' ] ||
    { echo "FAIL: no iostat: '$out'"; exit 1; }
[ ! -e "$work/R/guest-stalls" ]

# 3. Host.
host() {
	sh -c "set -eu; work='$work/H'; . '$work/host.sh'"
}
K=$work/H/results/kyua-results
mkdir -p "$K"
out=$(host)
[ -z "$out" ] || { echo "FAIL: a line with no record: '$out'"; exit 1; }

: > "$K/guest-stalls"
echo stopped > "$K/guest-stalls.status"
out=$(host)
[ "$out" = 'GUEST_STALL count=0 recorder=stopped' ] ||
    { echo "FAIL: empty record: '$out'"; exit 1; }
rm "$K/guest-stalls.status"
out=$(host)
[ "$out" = 'GUEST_STALL count=0 recorder=unfinished' ] ||
    { echo "FAIL: no status file: '$out'"; exit 1; }

# Stalls ending at 1798000020 (12 s, idle 95) and 1798000100 (40 s, idle 0):
# the first inside case a:one, the second between cases.
printf '%s\n' '1798000020 12 95' '1798000100 40 0' > "$K/guest-stalls"
echo died > "$K/guest-stalls.status"
if command -v sqlite3 > /dev/null 2>&1; then
	# A store kyua never committed to (an expired step): no rows.
	sqlite3 "$K/results.db" <<'SQL'
CREATE TABLE test_programs (test_program_id INTEGER PRIMARY KEY,
    relative_path TEXT);
CREATE TABLE test_cases (test_case_id INTEGER PRIMARY KEY,
    test_program_id INTEGER, name TEXT);
CREATE TABLE test_results (test_case_id INTEGER PRIMARY KEY,
    start_time TIMESTAMP, end_time TIMESTAMP);
SQL
	out=$(host)
	echo "$out" | grep -qx 'GUEST_STALL_GAP gap=40s idle=0% end=2026-12-23T04:28:20Z cases=unattributed' ||
	    { echo "FAIL: empty store: '$out'"; exit 1; }
	sqlite3 "$K/results.db" <<'SQL'
INSERT INTO test_programs VALUES (1, 'a');
INSERT INTO test_cases VALUES (1, 1, 'one'), (2, 1, 'two');
INSERT INTO test_results VALUES (1, 1798000000000000, 1798000030000000),
    (2, 1798000031000000, 1798000050000000);
SQL
	want_first='cases=a:one'
	want_second='cases=between cases'
else
	echo "NOTE: no sqlite3 on this host; attribution reads 'unattributed'"
	want_first='cases=unattributed'
	want_second='cases=unattributed'
fi
out=$(host)
echo "$out" | grep -qx 'GUEST_STALL count=2 max=40s at=2026-12-23T04:28:20Z recorder=died' ||
    { echo "FAIL: summary: '$out'"; exit 1; }
echo "$out" | grep -qx "GUEST_STALL_GAP gap=12s idle=95% end=2026-12-23T04:27:00Z $want_first" ||
    { echo "FAIL: first gap: '$out'"; exit 1; }
echo "$out" | grep -qx "GUEST_STALL_GAP gap=40s idle=0% end=2026-12-23T04:28:20Z $want_second" ||
    { echo "FAIL: second gap: '$out'"; exit 1; }

echo 'PASS guest stalls are recorded during kyua and reported with their cases'
