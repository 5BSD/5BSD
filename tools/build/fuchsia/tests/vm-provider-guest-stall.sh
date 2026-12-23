#!/bin/sh
#
# SPDX-License-Identifier: BSD-2-Clause
#
# Copyright (c) 2026 Kory Heard
#
# vm-provider.sh: guest-wide stalls during the kyua step are recorded and
# reported next to HOST_LOAD (owner decision 2026-12-23; VMEM-HANG.md).  Runs
# the actual guest and host blocks, with a stub vmstat(8); no guest.
#  1. guest: guest_stall_gaps writes "<end> <gap>" exactly for the gaps of
#     GUEST_STALL_PERIOD + 2 seconds or more between stamped lines;
#  2. guest: guest_stall_start records into $R/guest-stalls, and
#     guest_stall_stop ends the recording awk and prints
#     GUEST_STALL_RECORDED; with no vmstat there is no record and a
#     GUEST_STALL_UNAVAILABLE line;
#  3. host: a record gives GUEST_STALL count/max/at and one GUEST_STALL_GAP
#     line per stall naming the cases running during it (results.db, when
#     sqlite3 is here), or "between cases"; an empty record gives
#     "GUEST_STALL count=0"; no record, no line.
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

# 1. The gap filter: P = 1, so gaps of 3 s or more count; 2 s is rounding.
out=$(printf '%s\n' 100 101 102 104 105 110 110 111 114 115 |
    sh -c ". '$work/guest.sh'; guest_stall_gaps")
[ "$out" = "$(printf '110 5\n114 3')" ] ||
    { echo "FAIL: gaps: '$out'"; exit 1; }

# 2. Start and stop, with a stub vmstat that writes a line every tick and
# records its pid (it ends at its first write after the pipe closes).
mkdir -p "$work/bin" "$work/R"
cat > "$work/bin/vmstat" <<EOS
#!/bin/sh
[ "\$*" = "-w 1" ] || { echo "vmstat stub: \$*" >&2; exit 2; }
echo \$\$ > "$work/stub.pid"
while :; do echo tick; sleep 1; done
EOS
chmod +x "$work/bin/vmstat"
out=$(PATH="$work/bin:$PATH" R="$work/R" sh -c "
	. '$work/guest.sh'
	guest_stall_start
	[ -n \"\$guest_stall_pid\" ] || { echo 'no recorder pid'; exit 1; }
	echo pid=\$guest_stall_pid
	guest_stall_stop
	kill -0 \"\$guest_stall_pid\" 2> /dev/null && echo 'recorder still running'
	# The pid is the gap awk itself (guest_stall_gaps execs it), so it is
	# gone once guest_stall_stop returns; a recorder left behind a killed
	# subshell would still be listed here.
	pgrep -f 'prev != .. && .1 - prev >= min' > /dev/null &&
	    echo 'recorder still running'
	exit 0")
[ -s "$work/stub.pid" ] && stub_pid=$(cat "$work/stub.pid")
echo "$out" | grep -qx 'GUEST_STALL_RECORDED=0' ||
    { echo "FAIL: start/stop: '$out'"; exit 1; }
! echo "$out" | grep -q 'recorder still running' ||
    { echo "FAIL: the recorder outlived guest_stall_stop"; exit 1; }
[ -f "$work/R/guest-stalls" ] && [ ! -s "$work/R/guest-stalls" ]

rm -rf "$work/R"; mkdir "$work/R"
out=$(PATH=/nonexistent R="$work/R" /bin/sh -c "
	. '$work/guest.sh'; guest_stall_start; guest_stall_stop")
[ "$out" = 'GUEST_STALL_UNAVAILABLE: no vmstat' ] ||
    { echo "FAIL: no vmstat: '$out'"; exit 1; }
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
out=$(host)
[ "$out" = 'GUEST_STALL count=0' ] || { echo "FAIL: empty record: '$out'"; exit 1; }

# Stalls ending at 1798000020 (12 s) and 1798000100 (40 s): the first inside
# case a:one, the second between cases.
printf '%s\n' '1798000020 12' '1798000100 40' > "$K/guest-stalls"
if command -v sqlite3 > /dev/null 2>&1; then
	sqlite3 "$K/results.db" <<'SQL'
CREATE TABLE test_programs (test_program_id INTEGER PRIMARY KEY,
    relative_path TEXT);
CREATE TABLE test_cases (test_case_id INTEGER PRIMARY KEY,
    test_program_id INTEGER, name TEXT);
CREATE TABLE test_results (test_case_id INTEGER PRIMARY KEY,
    start_time TIMESTAMP, end_time TIMESTAMP);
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
echo "$out" | grep -qx 'GUEST_STALL count=2 max=40s at=2026-12-23T04:28:20Z' ||
    { echo "FAIL: summary: '$out'"; exit 1; }
echo "$out" | grep -qx "GUEST_STALL_GAP gap=12s end=2026-12-23T04:27:00Z $want_first" ||
    { echo "FAIL: first gap: '$out'"; exit 1; }
echo "$out" | grep -qx "GUEST_STALL_GAP gap=40s end=2026-12-23T04:28:20Z $want_second" ||
    { echo "FAIL: second gap: '$out'"; exit 1; }

echo 'PASS guest stalls are recorded during kyua and reported with their cases'
