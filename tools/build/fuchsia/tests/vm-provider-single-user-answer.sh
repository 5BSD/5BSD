#!/bin/sh
#
# SPDX-License-Identifier: BSD-2-Clause
#
# Copyright (c) 2026 Kory Heard
#
# vm-monitor.py --answer (vm-provider.sh SINGLE_USER_SHELL) end to end, with
# a stand-in QEMU: a Python program that serves the console socket, prints
# the single-user prompt in two writes (no newline) to the serial log,
# echoes what it reads like a tty, with an unrelated console line before
# each echo, and copies the whole answer to the log.  No guest.  The echo
# decisions themselves are unit-tested in vm-monitor-typist.sh.
# - The prompt is answered once, after it is whole, through the socket; the
#   answer gets through and the monitor prints CONSOLE_ANSWERED.
# - A second prompt after the answer stops the run as a problem.
# - An answer that is not printable ASCII is refused before anything runs.
# - With --passwords, each "Password:" prompt (no echo: the stand-in copies
#   nothing to the log) gets the next word at once, in order, on the one
#   connection the shell answer then uses, before the shell prompt is
#   answered; a password prompt after the last word stops the run.
set -eu
root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
mon=$root/vm-monitor.py
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT HUP INT TERM
fail() { echo "FAIL: $*"; exit 1; }
log=$work/serial.log sock=$work/console.sock
cat > "$work/fake.py" <<'EOS'
import socket, sys
log, sock, prompts = sys.argv[1], sys.argv[2], int(sys.argv[3])
pw = int(sys.argv[4]) if len(sys.argv) > 4 else 0
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.bind(sock); s.listen(1)
conn = None
def out(t):
    with open(log, "a") as f:
        f.write(t)
def client():
    # One console connection for the whole interaction, as QEMU's socket
    # chardev serves one client; the monitor keeps it open.
    global conn
    if conn is None:
        conn, _ = s.accept()
    return conn
for i in range(pw):
    out("Password:")
    c = client()
    got = b""
    while not got.endswith(b"\n"):
        d = c.recv(64)
        if not d:
            break
        got += d
    out("\npw: " + got.decode().strip() + "\n")
for i in range(prompts):
    out("Enter full pathname of shell")
    out(" or RETURN for /bin/sh: ")
    c = client()
    got = b""
    while not got.endswith(b"\n"):
        d = c.recv(1)
        if not d:
            break
        got += d
        if d != b"\n":
            out("\nkernel: unrelated console line\n")
        out(d.decode())
    out("\ngot: " + got.decode().strip() + "\n")
    # The monitor closes the connection after the answer; a second prompt
    # gets a new one (and is a problem).
    conn.close(); conn = None
out("Powering system off\n")
EOS
# run PROMPTS [TEXT]: start the stand-in, monitor it; sets mrc, out.
# PW (password prompts) and PWWORDS (--passwords) are optional.
run() {
	: > "$log"
	rm -f "$sock"
	python3.12 -I "$work/fake.py" "$log" "$sock" "$1" "${PW:-0}" & q=$!
	mrc=0
	out=$(python3.12 -I "$mon" --pid $q --log "$log" \
	    --deadline $(($(date +%s) + 600)) --fatal 'panic:' \
	    --known "$root/known-lor.txt" --grace 1 \
	    --answer 'Enter full pathname of shell.*: $' \
	    --answer-text "${2:-/root/single.sh}" --console "$sock" \
	    ${PWWORDS:+--passwords "$PWWORDS"} 2>&1) || mrc=$?
	kill $q 2>/dev/null || :
	wait $q 2>/dev/null || :
}
run 1
[ $mrc = 0 ] || fail "answered once: exit $mrc ($out)"
echo "$out" | grep -qx CONSOLE_ANSWERED || fail "no CONSOLE_ANSWERED: $out"
grep -qx 'got: /root/single.sh' "$log" || fail "answer not received: $(cat "$log")"
run 2
[ $mrc = 3 ] || fail "second prompt: exit $mrc ($out)"
echo "$out" | grep -qx 'KERNEL/INIT PROBLEM in serial log' || fail "second prompt: $out"
run 1 "$(printf '/root/x\001')"
[ $mrc = 2 ] || fail "control character: exit $mrc ($out)"
PW=2 PWWORDS="bad good" run 1
[ $mrc = 0 ] || fail "two passwords: exit $mrc ($out)"
grep -qx 'pw: bad' "$log" && grep -qx 'pw: good' "$log" ||
    fail "passwords not received in order: $(cat "$log")"
echo "$out" | grep -qx 'CONSOLE_PASSWORD_SENT 2' || fail "no CONSOLE_PASSWORD_SENT 2: $out"
grep -qx 'got: /root/single.sh' "$log" || fail "shell answer after passwords: $(cat "$log")"
PW=2 PWWORDS="only" run 1
[ $mrc = 3 ] || fail "password prompt after the last word: exit $mrc ($out)"
echo 'PASS the single-user passwords are sent in order, one per prompt; a prompt after the last stops the run'
echo 'PASS the single-user prompt is answered once, when whole, through the console socket; a second prompt stops the run; a control character is refused'
