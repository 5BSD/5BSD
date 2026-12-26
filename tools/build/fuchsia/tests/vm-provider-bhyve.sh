#!/bin/sh
#
# SPDX-License-Identifier: BSD-2-Clause
#
# Copyright (c) 2026 Kory Heard
#
# vm-provider.sh's bhyve backend on the actual blocks, with a stand-in
# bhyve and bhyvectl (shell scripts) and a stand-in /dev/vmm directory; no
# guest and no vmm(4) access needed.
#  1. backend selection: bhyve by default where it can run, QEMU by default
#     where it cannot (each reason named: device, tools, firmware, a comma
#     in the work or firmware path) or with NEED_LA57=1, with the reason in
#     words (VM_BACKEND_DEFAULT); VM_BACKEND=qemu always QEMU;
#     VM_BACKEND=bhyve refused when bhyve cannot run or with NEED_LA57=1;
#     a stage kernel without the hwpmc PerfMonV2 fix (by its message text)
#     is not bhyve's on an AMD host; BHYVE_NESTED_SVM off by default, 0/1
#     as given, 1 refused where hw.vmm.svm.nested is not 1, anything else
#     refused, reported as ignored under QEMU; PAIR_BACKEND refuses another backend;
#     PAIR_WITH refuses a pair whose other side recorded another backend,
#     at the start and, for sides started together, after the run.
#  2. the VM name names the fair-slot slot an ancestor holds and this pid; a
#     VM of that name that exists already stops the run; vm.backend records
#     the backend.
#  3. the bhyve command: each QEMU disk at the same place with the same
#     serial, read-only source and ports images, -o x86.nested_svm=true
#     only when nested SVM is on, -u -H -P -M and no -N
#     (a guest reboot boots again), UEFI boot, com1 on stdio, the name last;
#     a comma in any path bhyve's options name stops the run.
#  4. the exit: bhyve's statuses map to powered off (the only clean one),
#     halted, triple fault, error, wrapper failure, signal; a guest that
#     reboots and then powers off is clean; a VM left behind is destroyed
#     and makes the run not clean, and a destroy that leaves the VM (exit 0
#     or not) is VM_DESTROY_FAILED; at the deadline a guest that printed
#     NMI_CAPTURE_READY gets an NMI capture that ends at the ddb prompt, or
#     at its budget when the console stays quiet or never stops printing,
#     then is destroyed; a guest without the line is not injected; a fatal
#     line destroys it after the grace; a failed destroy kills bhyve's child;
#     a start wrapper that cannot run bhyve is wrapper-failed, not a
#     power-off; a bhyve stopped before it created its VM (an expired
#     deadline) is killed, not left to boot; a ready line inside another
#     line does not count.
#  5. every way out: a runner that dies (die: EXIT trap; HUP, INT, TERM)
#     destroys the VM and keeps its exit status, also a TERM right after
#     the launch, before the VM exists; a runner killed outright takes
#     bhyve with it (PROC_PDEATHSIG_CTL).
#  6. a single-user prompt is answered through the FIFO console end to end;
#     vm-monitor refuses --bhyvectl without --vm-name.
# The stand-in VM's child (bhyve's monitor-mode VM process) ends by itself
# after STUB_LIFE seconds: that is the failure event of the cases that wait
# for something to end it (a missing destroy, kill, parent-death signal or
# capture budget), so a regression fails them instead of hanging.
set -eu
root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
vp=$root/vm-provider.sh
mon=$root/vm-monitor.py
work=$(mktemp -d)
STUB_LIFE=120
bgpids=
trap 'for p in $bgpids; do kill "$p" 2>/dev/null || true; done
      for f in child flood; do
          [ ! -s "$work/$f.pid" ] || kill "$(cat "$work/$f.pid")" 2>/dev/null || true
      done
      rm -rf "$work"' EXIT HUP INT TERM
fail() { echo "FAIL: $*"; exit 1; }
block() { sed -n "/^# --- $1 (/,/^# --- end of the $1\$/p" "$vp"; }
# The runner reaps the hypervisor in the monitor block, then cleans up
# (run.sh below does the same).
sed -n '/^# --- end of the monitor$/,/^# --- LOR verdict/p' "$vp" | grep -qx 'vm_cleanup' ||
    fail 'the runner does not clean up after the monitor'
for b in 'backend selection' 'path checks' 'vm name' 'vm cleanup' 'bhyve command' 'monitor' 'vm exit' 'pair check'; do
	block "$b" > "$work/$(echo "$b" | tr ' ' -).sh"
	[ -s "$work/$(echo "$b" | tr ' ' -).sh" ] || fail "no '$b' block"
done
guest() { sed -n '/^cat >> "$x\/kyua-planeon.sh" <<.EOF.$/,/^EOF$/p' "$vp" | sed '1d;$d'; }
guest | sed -n '/^# --- NMI capture (/,/^# --- end of the NMI capture$/p' > "$work/nmi.sh"
grep -q "kdb.enter.unknown=show allpcpu; ps; alltrace" "$work/nmi.sh" ||
    fail 'the guest does not set the NMI ddb script'
! grep -v '^#' "$work/nmi.sh" | grep -q 'kdb.enter.panic\|kdb.enter.default' ||
    fail 'the NMI script would change what a panic does'
# The guest block: the script and the ready line only under bhyve, with the
# reserve as the budget.  A stand-in sysctl records its call.
mkdir -p "$work/gbin"
printf '#!/bin/sh\necho "sysctl $*" >> "%s/gcalls"\n' "$work" > "$work/gbin/sysctl"
chmod +x "$work/gbin/sysctl"
for b in qemu bhyve; do
	rm -f "$work/gcalls"
	out=$(PATH=$work/gbin:$PATH VM_BACKEND=$b PHASE_RESERVE=7 sh "$work/nmi.sh")
	case $b in
	qemu)	[ -z "$out" ] && [ ! -e "$work/gcalls" ] || fail "the NMI script is set under qemu: $out" ;;
	bhyve)	[ "$out" = 'NMI_CAPTURE_READY budget=7' ] && grep -q 'kdb.enter.unknown=' "$work/gcalls" ||
		    fail "the NMI script under bhyve: $out" ;;
	esac
done
guest | grep -q '^# --- end of the phase bounds$' && guest | sed -n '/^# --- end of the phase bounds$/,$p' |
    grep -q '^# --- NMI capture (' || fail 'the NMI capture block is not after the measured reserve'
printf 'die() { echo "vm-provider: $*" >&2; exit 2; }\n' > "$work/die.sh"

# Stand-ins.  bhyve: records its arguments and pid, creates its VM in the
# stand-in /dev/vmm and, by STUB_MODE, powers off (exit 1); reboots, as a
# monitor-mode parent does (the first VM child exits 0, the VM is booted
# again in a new child, which powers off: exit 1); leaves its VM behind;
# shows a single-user prompt and echoes its stdin; or runs a VM child until
# that is killed (the monitor-mode child: then it removes its VM, as the
# kernel does at the last close, and exits 4), printing NMI_CAPTURE_READY
# budget=STUB_BUDGET first unless STUB_READY=no.  bhyvectl --destroy
# removes the VM and ends the child (the kernel's destroy ends the VM's
# run) unless STUB_DESTROY=fail (exit 1) or lie (exit 0, the VM stays, as
# when libvmmapi only warns); --inject-nmi writes a ddb capture ending at
# the prompt (STUB_NMI=quiet: nothing; flood: a line every 0.2 s until the
# destroy, never the prompt; fail: exit 1).  STUB_MODE=late is bhyve before
# its VM exists: it prints "late stand-in started" and becomes (exec, no
# child) a program that creates the VM STUB_LATE seconds after a destroy
# has been tried (a bhyve slow to open its VM: the fix kills it at once,
# the delay only lets a regression show), then boots it as hang does;
# STUB_READY=inline prints the ready text inside another line.
bin=$work/bin vmm=$work/vmm
mkdir -p "$bin" "$vmm"
cat > "$work/late.py" <<'EOF'
import os, select, sys, time
d, name, life = sys.argv[1], sys.argv[2], int(sys.argv[3])
calls = os.path.join(d, "calls")
open(calls, "a").close()
fd = os.open(calls, os.O_RDONLY)
kq = select.kqueue()
kq.control([select.kevent(fd, select.KQ_FILTER_VNODE,
    select.KQ_EV_ADD | select.KQ_EV_CLEAR, select.KQ_NOTE_WRITE | select.KQ_NOTE_EXTEND)], 0)
end = time.monotonic() + life
while "--destroy" not in open(calls).read():
    left = end - time.monotonic()
    if left <= 0 or not kq.control(None, 1, left):
        sys.exit(98)
time.sleep(int(os.environ.get("STUB_LATE", "2")))
open(os.path.join(d, "vmm", name), "w").close()
print("late guest booting", flush=True)
child = os.fork()
if child == 0:
    os.execvp("sleep", ["sleep", str(life)])
with open(os.path.join(d, "child.pid"), "w") as f:
    f.write("%d\n" % child)
os.waitpid(child, 0)
os.unlink(os.path.join(d, "vmm", name))
sys.exit(4)
EOF
cat > "$bin/bhyve" <<'EOF'
#!/bin/sh
d=$STUB_DIR
for a; do name=$a; done
printf '%s\n' "$@" > "$d/bhyve.args"
echo $$ > "$d/bhyve.pid"
if [ "$STUB_MODE" = late ]; then
	echo "late stand-in started"
	exec python3.12 -I "$d/late.py" "$d" "$name" "$STUB_LIFE"
fi
: > "$d/vmm/$name"
# A guest that ends by itself does so once the monitor watches bhyve (its
# first LOAD line), unless STUB_WAIT=none.
case $STUB_MODE:${STUB_WAIT:-monitor} in
poweroff:monitor|reboot:monitor|leak:monitor|single:monitor)
	python3.12 -I "$d/waitline.py" "$d/progress.txt" '^LOAD ' "$STUB_LIFE" || exit 99 ;;
esac
case $STUB_MODE in
poweroff) echo "Powering system off"; rm -f "$d/vmm/$name"; exit 1 ;;
reboot)	sh -c 'echo "boot 1"; echo "Rebooting..."; exit 0' || exit 4
	echo "boot 2"; echo "Powering system off"; rm -f "$d/vmm/$name"; exit 1 ;;
leak)	echo "Powering system off"; exit 1 ;;
single)	printf 'Enter full pathname of shell or RETURN for /bin/sh: '
	got=
	while :; do
		c=$(dd bs=1 count=1 2> /dev/null)
		[ -n "$c" ] || break
		printf '%s' "$c"
		got=$got$c
	done
	printf '\ngot: %s\nPowering system off\n' "$got"
	rm -f "$d/vmm/$name"; exit 1 ;;
panic)	echo "panic: stand-in" ;;
*)	echo "stand-in up"
	case ${STUB_READY:-yes} in
	yes)	echo "NMI_CAPTURE_READY budget=${STUB_BUDGET:-2}" ;;
	inline)	echo "test output: NMI_CAPTURE_READY budget=${STUB_BUDGET:-2}" ;;
	esac ;;
esac
sleep "$STUB_LIFE" &
echo $! > "$d/child.pid"
wait $!
rm -f "$d/vmm/$name"
exit 4
EOF
cat > "$bin/bhyvectl" <<'EOF'
#!/bin/sh
d=$STUB_DIR
echo "bhyvectl $*" >> "$d/calls"
name= verb=
for a; do case $a in --vm=*) name=${a#--vm=} ;; --destroy|--inject-nmi) verb=$a ;; esac; done
case $verb in
--destroy)
	case ${STUB_DESTROY:-ok} in
	fail)	exit 1 ;;
	lie)	exit 0 ;;
	esac
	[ -e "$d/vmm/$name" ] || exit 1
	rm -f "$d/vmm/$name"
	for f in flood child; do
		[ ! -s "$d/$f.pid" ] || kill "$(cat "$d/$f.pid")" 2> /dev/null || :
	done
	exit 0 ;;
--inject-nmi)
	case ${STUB_NMI:-ddb} in
	fail)	exit 1 ;;
	quiet)	exit 0 ;;
	flood)	( while :; do echo "flood: g_vfs_done(): error 5"; sleep 0.2; done ) \
		    >> "$STUB_LOG" 2> /dev/null < /dev/null &
		echo $! > "$d/flood.pid"
		exit 0 ;;
	esac
	printf 'NMI/cpu0 ... going to debugger\n[ thread pid 11 tid 100003 ]\nStopped at      cpu_idle+0x1a\ndb:0:kdb.enter.unknown>  alltrace\nTracing command init pid 1 tid 100002 td 0xfffff80003a1b000\ndb> ' >> "$STUB_LOG"
	exit 0 ;;
esac
exit 64
EOF
: > "$work/firmware.fd"
chmod +x "$bin/bhyve" "$bin/bhyvectl"
export STUB_DIR=$work STUB_LIFE
# waitline FILE REGEX: until a line of FILE matches (kqueue on its writes),
# for at most STUB_LIFE seconds.
cat > "$work/waitline.py" <<'EOF'
import os, re, select, sys, time
path, rx, life = sys.argv[1], re.compile(sys.argv[2], re.M), int(sys.argv[3])
fd = os.open(path, os.O_RDONLY)
kq = select.kqueue()
kq.control([select.kevent(fd, select.KQ_FILTER_VNODE,
    select.KQ_EV_ADD | select.KQ_EV_CLEAR, select.KQ_NOTE_WRITE | select.KQ_NOTE_EXTEND)], 0)
end = time.monotonic() + life
while not rx.search(open(path).read()):
    left = end - time.monotonic()
    if left <= 0 or not kq.control(None, 1, left):
        sys.exit(1)
EOF
waitline() { python3.12 -I "$work/waitline.py" "$1" "$2" "$STUB_LIFE"; }

# 1. Backend selection.
# Stand-in sysctl: hw.vmm.svm.nested prints STUB_NESTED (absent when
# empty); hw.vmm.svm.features exists unless STUB_AMD=0 (an Intel host).
cat > "$work/sysctl" <<'EOF2'
#!/bin/sh
case "$*" in
*hw.vmm.svm.nested*) [ -n "${STUB_NESTED:-}" ] || exit 1; echo "$STUB_NESTED" ;;
*hw.vmm.svm.features*) [ "${STUB_AMD:-1}" = 1 ] || exit 1; echo 515841279 ;;
*) exit 1 ;;
esac
EOF2
chmod +x "$work/sysctl"
# Stand-in stages: the hwpmc message text is the marker of the PerfMonV2
# fix (0efaebd5ab8): fix = the new text; old = the old text in the kernel;
# oldmod = the old text in hwpmc.ko only; none = no PerfMonV2 path.
for st in fix:kernel:MSR old:kernel:EVSEL oldmod:hwpmc.ko:EVSEL none:kernel:; do
	n=${st%%:*} f=${st#*:}; f=${f%%:*} m=${st##*:}
	mkdir -p "$work/stage-$n/boot/kernel"
	printf 'ELF\0junk\0' > "$work/stage-$n/boot/kernel/kernel"
	[ -z "$m" ] || printf '\0hwpmc: AMD PerfMonV2 %s read failed on one or more CPUs!\n\0' "$m" >> "$work/stage-$n/boot/kernel/$f"
done
sel() {	# env...: prints "backend reason|bhyve state" or "DIE message"
	env "$@" sh -c '. "$1"; work=${SEL_WORK:-$2}; cpus=4 mem=8192; stage=${SEL_STAGE:-$2/stage-fix}
	. "$3" 2> "$2/sel.err" || exit $?
	echo "$vm_backend $backend_reason|$bhyve_state"
	[ -z "$backend_note" ] || echo "$backend_note" > "$2/sel.note"' sh "$work/die.sh" "$work" "$work/backend-selection.sh" 2>&1 ||
	    echo "DIE $(cat "$work/sel.err")"
}
# note env...: the VM_BACKEND_DEFAULT text of that selection (empty: none).
note() { rm -f "$work/sel.note"; sel "$@" > /dev/null; cat "$work/sel.note" 2> /dev/null || :; }
ok="BHYVE=$bin/bhyve BHYVECTL=$bin/bhyvectl BHYVE_UEFI=$work/firmware.fd VMMCTL=$work/vmmctl SYSCTL=$work/sysctl"
: > "$work/vmmctl"; chmod 600 "$work/vmmctl"
[ "$(sel $ok)" = "bhyve default|usable" ] || fail "the default is not bhyve with bhyve usable: $(sel $ok)"
[ "$(note $ok)" = "bhyve: usable here (VM_BACKEND=qemu selects QEMU)" ] || fail "default bhyve note: $(note $ok)"
[ "$(sel $ok VM_BACKEND=bhyve)" = "bhyve VM_BACKEND|usable" ] || fail "VM_BACKEND=bhyve: $(sel $ok VM_BACKEND=bhyve)"
[ "$(sel $ok VM_BACKEND=qemu)" = "qemu VM_BACKEND|usable" ] || fail "VM_BACKEND=qemu: $(sel $ok VM_BACKEND=qemu)"
[ -z "$(note $ok VM_BACKEND=qemu)" ] && [ -z "$(note $ok VM_BACKEND=bhyve)" ] ||
    fail 'a VM_BACKEND choice printed a default note'
[ "$(sel $ok NEED_LA57=1)" = "qemu NEED_LA57|usable" ] || fail "NEED_LA57=1: $(sel $ok NEED_LA57=1)"
note $ok NEED_LA57=1 | grep -qx 'qemu: NEED_LA57=1 (this runner gives a bhyve guest no 57-bit addresses)' ||
    fail "NEED_LA57=1 note: $(note $ok NEED_LA57=1)"
[ "$(sel $ok NEED_LA57=1 VM_BACKEND=qemu)" = "qemu VM_BACKEND|usable" ] || fail 'NEED_LA57=1 VM_BACKEND=qemu refused'
# A comma in the work directory (as given, or the cwd of a relative one) or
# the firmware path: bhyve cannot run, the default is QEMU, VM_BACKEND=bhyve
# is refused.
mkdir -p "$work/c,d"
: > "$work/f,w.fd"
for c in "SEL_WORK=$work/c,d/w:$work/c,d/w" "BHYVE_UEFI=$work/f,w.fd:$work/f,w.fd"; do
	[ "$(sel $ok "${c%%:*}")" = "qemu bhyve-unusable|a path in bhyve's options has a comma: ${c#*:}" ] ||
	    fail "${c%%:*}: $(sel $ok "${c%%:*}")"
	note $ok "${c%%:*}" | grep -qxF "qemu: bhyve cannot run here: a path in bhyve's options has a comma: ${c#*:}" ||
	    fail "${c%%:*} note: $(note $ok "${c%%:*}")"
	sel $ok "${c%%:*}" VM_BACKEND=bhyve | grep -q '^DIE .*has a comma' || fail "${c%%:*}: VM_BACKEND=bhyve accepted"
done
r=$(cd "$work/c,d" && env $ok SEL_WORK=rel sh -c '. "$1"; work=$SEL_WORK; cpus=4 mem=8192; . "$3"
	echo "$vm_backend $backend_reason"' sh "$work/die.sh" "$work" "$work/backend-selection.sh")
[ "$r" = "qemu bhyve-unusable" ] || fail "a relative work directory under a comma: $r"
sel $ok NEED_LA57=1 VM_BACKEND=bhyve | grep -q '^DIE .*NEED_LA57=1' || fail 'NEED_LA57=1 VM_BACKEND=bhyve accepted'
sel $ok VM_BACKEND=xen | grep -q '^DIE .*must be qemu or bhyve' || fail 'VM_BACKEND=xen accepted'
sel $ok NEED_LA57=2 | grep -q '^DIE ' || fail 'NEED_LA57=2 accepted'
if [ "$(id -u)" != 0 ]; then
	# Root reads any file: the permission case needs an ordinary user.
	chmod 000 "$work/vmmctl"
	sel $ok | grep -q '^qemu bhyve-unusable|.*not readable and writable' || fail "unreadable device: $(sel $ok)"
	note $ok | grep -q '^qemu: bhyve cannot run here: .*not readable and writable' || fail "unreadable device note: $(note $ok)"
	sel $ok VM_BACKEND=bhyve | grep -q '^DIE .*not readable and writable' || fail 'VM_BACKEND=bhyve on an unreadable device accepted'
	chmod 600 "$work/vmmctl"
fi
for c in "VMMCTL=$work/none:vmm(4) is not loaded" "BHYVE_UEFI=$work/nofw.fd:no UEFI firmware" \
    "BHYVE=$work/nobhyve:no executable $work/nobhyve" "BHYVECTL=$work/noctl:no executable $work/noctl"; do
	sel $ok "${c%%:*}" | grep -qF "qemu bhyve-unusable|" || fail "${c%%:*}: not qemu: $(sel $ok "${c%%:*}")"
	note $ok "${c%%:*}" | grep -qF "qemu: bhyve cannot run here: " || fail "${c%%:*}: no note: $(note $ok "${c%%:*}")"
	[ "$(sel $ok "${c%%:*}" VM_BACKEND=qemu)" = "qemu VM_BACKEND|$(sel $ok "${c%%:*}" | sed 's/^[^|]*|//')" ] ||
	    fail "${c%%:*}: VM_BACKEND=qemu: $(sel $ok "${c%%:*}" VM_BACKEND=qemu)"
	sel $ok "${c%%:*}" VM_BACKEND=bhyve | grep -q "^DIE .*${c#*:}" ||
	    fail "${c%%:*}: VM_BACKEND=bhyve not refused with '${c#*:}': $(sel $ok "${c%%:*}" VM_BACKEND=bhyve)"
done
# The stage kernel's hwpmc PerfMonV2 fix (M1): a stage without it is not
# bhyve's on an AMD host (default QEMU, VM_BACKEND=bhyve refused), with the
# file named; with it, or with no PerfMonV2 path, or on an Intel host, bhyve.
for c in "old:the stage's kernel lacks the hwpmc PerfMonV2 fix" "oldmod:the stage's hwpmc.ko lacks the hwpmc PerfMonV2 fix"; do
	st=${c%%:*} why=${c#*:}
	sel $ok SEL_STAGE=$work/stage-$st | grep -qF "qemu bhyve-unusable|$why (FreeBSD 0efaebd5ab8)" ||
	    fail "stage-$st: not qemu with the hwpmc reason: $(sel $ok SEL_STAGE=$work/stage-$st)"
	note $ok SEL_STAGE=$work/stage-$st | grep -qF "qemu: bhyve cannot run here: $why" ||
	    fail "stage-$st note: $(note $ok SEL_STAGE=$work/stage-$st)"
	sel $ok SEL_STAGE=$work/stage-$st VM_BACKEND=bhyve | grep -qF "DIE vm-provider: VM_BACKEND=bhyve: $why" ||
	    fail "stage-$st: VM_BACKEND=bhyve not refused: $(sel $ok SEL_STAGE=$work/stage-$st VM_BACKEND=bhyve)"
	sel $ok SEL_STAGE=$work/stage-$st VM_BACKEND=qemu | grep -q '^qemu VM_BACKEND|' ||
	    fail "stage-$st: VM_BACKEND=qemu refused"
done
[ "$(sel $ok SEL_STAGE=$work/stage-none)" = "bhyve default|usable" ] || fail "a stage with no PerfMonV2 path: $(sel $ok SEL_STAGE=$work/stage-none)"
[ "$(sel $ok SEL_STAGE=$work/stage-old STUB_AMD=0)" = "bhyve default|usable" ] || fail "an Intel host refused a stage without the fix: $(sel $ok SEL_STAGE=$work/stage-old STUB_AMD=0)"
# BHYVE_NESTED_SVM: off by default; 0 and 1 are taken as given (1 only where
# hw.vmm.svm.nested reads 1), anything else (auto included) stops the run.
nsvm() {	# env...: "nested why" of the selection
	env "$@" sh -c '. "$1"; work=$2; cpus=4 mem=8192; stage=$2/stage-fix
	. "$3" 2> "$2/sel.err" || exit $?
	echo "$bhyve_nested_svm $nested_svm_why"' sh "$work/die.sh" "$work" "$work/backend-selection.sh" ||
	    echo "DIE $(cat "$work/sel.err")"
}
[ "$(nsvm $ok STUB_NESTED=1)" = "0 off by default (BHYVE_NESTED_SVM=1 turns it on)" ] || fail "nested SVM is not off by default: $(nsvm $ok STUB_NESTED=1)"
[ "$(nsvm $ok STUB_NESTED=1 BHYVE_NESTED_SVM=0)" = "0 BHYVE_NESTED_SVM=0" ] || fail 'BHYVE_NESTED_SVM=0 not taken'
[ "$(nsvm $ok STUB_NESTED=1 BHYVE_NESTED_SVM=1)" = "1 BHYVE_NESTED_SVM=1" ] || fail 'BHYVE_NESTED_SVM=1 not taken'
for n in 0 ''; do
	nsvm $ok STUB_NESTED=$n BHYVE_NESTED_SVM=1 | grep -q '^DIE .*BHYVE_NESTED_SVM=1: the host.s vmm permits no nested SVM' ||
	    fail "BHYVE_NESTED_SVM=1 accepted with hw.vmm.svm.nested '$n': $(nsvm $ok STUB_NESTED=$n BHYVE_NESTED_SVM=1)"
done
[ "$(nsvm $ok STUB_NESTED=0 BHYVE_NESTED_SVM=1 VM_BACKEND=qemu)" = "1 BHYVE_NESTED_SVM=1" ] ||
    fail 'BHYVE_NESTED_SVM=1 under VM_BACKEND=qemu stopped the run (it is only ignored there)'
for v in auto yes; do
	nsvm $ok BHYVE_NESTED_SVM=$v | grep -q '^DIE .*BHYVE_NESTED_SVM must be 0 or 1' || fail "BHYVE_NESTED_SVM=$v accepted"
done
# PAIR_BACKEND: both sides declare it.
[ "$(sel $ok VM_BACKEND=qemu PAIR_BACKEND=qemu)" = "qemu VM_BACKEND|usable" ] || fail 'PAIR_BACKEND=qemu refused for qemu'
[ "$(sel $ok PAIR_BACKEND=bhyve)" = "bhyve default|usable" ] || fail 'PAIR_BACKEND=bhyve refused for the bhyve default'
sel $ok PAIR_BACKEND=qemu | grep -q '^DIE .*PAIR_BACKEND_MISMATCH: this run would use bhyve, its pair declares qemu' ||
    fail 'a default bhyve run with PAIR_BACKEND=qemu accepted'
sel $ok VM_BACKEND=qemu PAIR_BACKEND=bhyve | grep -q '^DIE .*PAIR_BACKEND_MISMATCH: this run would use qemu, its pair declares bhyve' ||
    fail 'a qemu run with PAIR_BACKEND=bhyve accepted'
[ "$(sel $ok VM_BACKEND=bhyve PAIR_BACKEND=bhyve)" = "bhyve VM_BACKEND|usable" ] || fail 'PAIR_BACKEND=bhyve refused for bhyve'
sel $ok PAIR_BACKEND=xen | grep -q '^DIE .*PAIR_BACKEND must be' || fail 'PAIR_BACKEND=xen accepted'
# PAIR_WITH: the other side's vm.backend, or a pre-backend QEMU run (qemu.pid).
mkdir -p "$work/pq" "$work/pb" "$work/pold" "$work/pnone"
echo qemu > "$work/pq/vm.backend"; echo bhyve > "$work/pb/vm.backend"; echo 1 > "$work/pold/qemu.pid"
[ "$(sel $ok VM_BACKEND=qemu PAIR_WITH=$work/pq)" = "qemu VM_BACKEND|usable" ] || fail 'a qemu pair of a qemu run refused'
[ "$(sel $ok VM_BACKEND=qemu PAIR_WITH=$work/pold)" = "qemu VM_BACKEND|usable" ] || fail 'a pre-backend QEMU run is not qemu'
[ "$(sel $ok PAIR_WITH=$work/pb)" = "bhyve default|usable" ] || fail 'a bhyve pair of a default bhyve run refused'
sel $ok PAIR_WITH=$work/pold | grep -q '^DIE .*PAIR_BACKEND_MISMATCH: this run would use bhyve' ||
    fail 'a default bhyve run paired with a pre-backend QEMU run accepted'
[ "$(sel $ok VM_BACKEND=bhyve PAIR_WITH=$work/pb)" = "bhyve VM_BACKEND|usable" ] || fail 'a bhyve pair of a bhyve run refused'
sel $ok VM_BACKEND=bhyve PAIR_WITH=$work/pq | grep -q '^DIE .*PAIR_BACKEND_MISMATCH: this run would use bhyve, its pair .* ran on qemu' ||
    fail 'a bhyve run paired with a qemu run accepted'
sel $ok VM_BACKEND=qemu PAIR_WITH=$work/pb | grep -q '^DIE .*PAIR_BACKEND_MISMATCH' || fail 'a qemu run paired with a bhyve run accepted'
[ "$(sel $ok PAIR_WITH=$work/pnone)" = "bhyve default|usable" ] || fail 'a pair not started yet refused at the start'
# After the run: the other side, started together, has recorded its backend
# since (the pair-check block, with the selection's pair_check).
pair_end() {	# OTHER_BACKEND (none: not started): prints mismatch and output
	rm -f "$work/pnone/vm.backend"
	PAIR_WITH=$work/pnone VM_BACKEND=qemu sh -c '. "$1"; work=$2; cpus=4 mem=8192; . "$3"
	[ "$5" = none ] || echo "$5" > "$PAIR_WITH/vm.backend"
	. "$4"
	echo "MISMATCH $pair_mismatch"' sh "$work/die.sh" "$work" "$work/backend-selection.sh" "$work/pair-check.sh" "$1" 2>&1
}
pair_end none | grep -qx 'MISMATCH 0' && pair_end none | grep -q '^PAIR_WITH: .* has recorded no backend yet' ||
    fail "a pair not started yet: $(pair_end none)"
pair_end qemu | grep -qx 'MISMATCH 0' || fail "a qemu pair after the run: $(pair_end qemu)"
pair_end bhyve | grep -qx 'MISMATCH 1' && pair_end bhyve | grep -q '^PAIR_BACKEND_MISMATCH: this run used qemu, its pair .* used bhyve' ||
    fail "a mixed pair found after the run: $(pair_end bhyve)"
grep -q '^    \[ "\$pair_mismatch" = 0 \] &&$' "$vp" || fail 'the verdict does not read pair_mismatch'
echo 'PASS backend: bhyve by default where it can run, qemu by default where it cannot or with NEED_LA57 (reason named), VM_BACKEND=qemu always qemu, VM_BACKEND=bhyve only when able to run and not with NEED_LA57, a mixed pair is refused (declared, recorded, or found after the run)'

# 2. The VM name.
slots=$work/slots
mkdir -p "$slots/slot1" "$slots/slot3"
echo 999999999 > "$slots/slot1/pid"
echo $$ > "$slots/slot3/pid"
name_run() {
	GUEST_SLOTS=$slots NR_REASON=${NR_REASON:-} NR_NOTE=${NR_NOTE:-} sh -c '. "$1"; work=$2 vm_backend=bhyve vmm_devdir=$3
	cpus=4 mem=8192 backend_reason=${NR_REASON:-VM_BACKEND} bhyve_state=usable bhyve=b bhyve_uefi=f
	backend_note=${NR_NOTE:-} bhyve_nested_svm=1 nested_svm_why="auto: hw.vmm.svm.nested=1"
	. "$4"; echo "NAME $vm_name $$"' sh "$work/die.sh" "$work" "$vmm" "$work/vm-name.sh"
}
out=$(name_run) || fail "name block failed: $out"
n=$(echo "$out" | sed -n 's/^NAME \([^ ]*\) \([0-9]*\)$/\1 \2/p')
set -- $n
[ "$1" = "kyua-slot3-$2" ] || fail "VM name: $out"
[ "$(cat "$work/vm.name")" = "$1" ] || fail 'vm.name not written'
[ "$(cat "$work/vm.backend")" = bhyve ] || fail 'vm.backend not written'
echo "$out" | grep -q "^VM_BACKEND_HOST: backend=bhyve vm=$1 cpus=4 mem_mb=8192 reason=VM_BACKEND bhyve=usable$" ||
    fail "no VM_BACKEND_HOST line: $out"
! echo "$out" | grep -q '^VM_BACKEND_DEFAULT' || fail "a VM_BACKEND choice printed VM_BACKEND_DEFAULT: $out"
echo "$out" | grep -qx 'BHYVE_NESTED_SVM: 1 (auto: hw.vmm.svm.nested=1)' || fail "no BHYVE_NESTED_SVM line: $out"
out=$(NR_REASON=default NR_NOTE='bhyve: usable here (VM_BACKEND=qemu selects QEMU)' name_run) || fail "name block failed: $out"
echo "$out" | grep -q 'reason=default bhyve=usable$' &&
    echo "$out" | grep -qx 'VM_BACKEND_DEFAULT: bhyve: usable here (VM_BACKEND=qemu selects QEMU)' ||
    fail "the default's reason line is not printed: $out"
rm -f "$work/vm.name" "$vmm"/*
# Under QEMU a set BHYVE_NESTED_SVM is reported as ignored; unset, nothing.
for v in 1 ''; do
	out=$(BHYVE_NESTED_SVM=$v sh -c '. "$1"; work=$2 vm_backend=qemu vmm_devdir=$3
	cpus=4 mem=8192 backend_reason=default bhyve_state=usable backend_note=
	bhyve_nested_svm=0 nested_svm_why=x
	. "$4"' sh "$work/die.sh" "$work" "$vmm" "$work/vm-name.sh") || fail "qemu name block: $out"
	case $v in
	1) echo "$out" | grep -qx 'BHYVE_NESTED_SVM: ignored (backend qemu)' || fail "BHYVE_NESTED_SVM=1 under qemu not reported: $out" ;;
	*) ! echo "$out" | grep -q '^BHYVE_NESTED_SVM' || fail "an unset BHYVE_NESTED_SVM reported under qemu: $out" ;;
	esac
done
rm -f "$slots/slot3/pid"
out=$(name_run)
echo "$out" | grep -q '^NAME kyua-noslot-' || fail "no slot: $out"
# A VM of the name exists already: the run stops.  ($$ of the next sh is
# not known before it runs, so its pid file names it.)
cat > "$work/collide.sh" <<EOF
. "$work/die.sh"; work=$work vm_backend=bhyve vmm_devdir=$vmm
cpus=4 mem=8192 backend_reason=VM_BACKEND bhyve_state=usable bhyve=b bhyve_uefi=f
: > "$vmm/kyua-noslot-\$\$"
. "$work/vm-name.sh"
EOF
rc=0; GUEST_SLOTS=$slots sh "$work/collide.sh" > "$work/out" 2>&1 || rc=$?
[ $rc = 2 ] && grep -q 'a VM named kyua-noslot-[0-9]* exists already' "$work/out" ||
    fail "an existing VM name was not refused (exit $rc): $(cat "$work/out")"
rm -f "$vmm"/*
echo 'PASS VM name: kyua-SLOT-PID from the slot an ancestor holds, noslot otherwise; an existing name stops the run'

# 3. The bhyve command, against the QEMU command's disks.
qemu_cmd() {
	sed -n '/^set -- "\$qemu" -L/,/^printf .%s\\n. "\$@" > "\$work\/command.txt"$/p' "$vp" | sed '$d'
}
qemu_cmd > "$work/qemu-cmd.sh"
grep -q 'virtio-blk-pci,drive=results,serial=kyua-results' "$work/qemu-cmd.sh" || fail 'no QEMU command'
common='work=$1 cpus=4 mem=8192 src_image=/img/src.img ports_image=/img/ports.img scratch_disk=1 serial_args= qmp=q qemu=Q qemu_data=D'
sh -c "$common"'; . "$2"; printf "%s\n" "$@"' sh "$work" "$work/qemu-cmd.sh" > "$work/qemu.args"
# The bhyve block launches the stand-in (STUB_MODE=poweroff exits at once).
cat > "$work/cmd.sh" <<EOF
$common
. "$work/die.sh"
bhyve=$bin/bhyve bhyvectl=$bin/bhyvectl bhyve_uefi=$work/firmware.fd vm_name=kyua-noslot-1 vm_backend=bhyve vmm_devdir=$vmm
bhyve_nested_svm=\${NSVM:-0}
log=$work/cmd-serial.log
: > "\$log"
. "$work/vm-cleanup.sh"
. "$work/bhyve-command.sh"
rc=0; wait "\$qpid" || rc=\$?
vm_reaped=1
vm_cleanup
trap - EXIT HUP INT TERM
echo "RC \$rc"
EOF
out=$(STUB_MODE=poweroff STUB_WAIT=none sh "$work/cmd.sh" "$work") || fail "bhyve command block: $out"
echo "$out" | grep -qx 'RC 1' || fail "stand-in status not passed through: $out"
grep -qx 'Powering system off' "$work/cmd-serial.log" || fail 'bhyve stdout is not the serial log'
[ -p "$work/console.fifo" ] || fail 'no console FIFO'
[ "$(head -n 1 "$work/command.txt")" = "$bin/bhyve" ] &&
    tail -n +2 "$work/command.txt" | cmp -s "$work/bhyve.args" - || fail 'command.txt is not what ran'
args=$(cat "$work/bhyve.args")
for want in '-c' '4' '-m' '8192M' '-H' '-P' '-u' '-M' "bootrom,$work/firmware.fd" 'com1,stdio' \
    '0,hostbridge' '31,lpc' '4,virtio-net' "rundir=$work"; do
	printf '%s\n' "$args" | grep -qxF -- "$want" || fail "bhyve argument $want missing: $args"
done
! printf '%s\n' "$args" | grep -qxF -- '-N' || fail 'bhyve runs with -N: a guest reboot would end the run'
[ "$(printf '%s\n' "$args" | tail -n 1)" = kyua-noslot-1 ] || fail 'the VM name is not the last argument'
! printf '%s\n' "$args" | grep -qxF -- 'x86.nested_svm=true' || fail "nested SVM without bhyve_nested_svm: $args"
# Nested SVM: -o x86.nested_svm=true, before the name.
rm -f "$work/console.fifo"
out=$(NSVM=1 STUB_MODE=poweroff STUB_WAIT=none sh "$work/cmd.sh" "$work") || fail "bhyve command block, nested SVM: $out"
[ "$(tail -n 3 "$work/bhyve.args" | tr '\n' ' ')" = "-o x86.nested_svm=true kyua-noslot-1 " ] ||
    fail "nested SVM option not passed before the name: $(tr '\n' ' ' < "$work/bhyve.args")"
rm -f "$work/console.fifo"
STUB_MODE=poweroff STUB_WAIT=none sh "$work/cmd.sh" "$work" > /dev/null || fail 'bhyve command block (rerun)'
args=$(cat "$work/bhyve.args")
# Disks: each QEMU file with its serial (none for the root) at the same
# place in bhyve's slot order; the source and ports images read-only.
awk '/^file=/ { split($0, a, ","); f = substr(a[1], 6) }
    /^virtio-blk-pci,/ { s = "-"; if (match($0, /serial=[a-z-]+/)) s = substr($0, RSTART + 7, RLENGTH - 7)
	print f, s }' "$work/qemu.args" > "$work/qemu.disks"
grep '^[0-9]*,virtio-blk,' "$work/bhyve.args" | sort -t, -n -k1,1 |
    awk -F, '{ s = "-"; for (i = 4; i <= NF; i++) if ($i ~ /^ser=/) s = substr($i, 5); print $3, s }' > "$work/bhyve.disks"
[ "$(wc -l < "$work/qemu.disks")" -eq 5 ] || fail "QEMU disks not read: $(cat "$work/qemu.disks")"
cmp -s "$work/qemu.disks" "$work/bhyve.disks" ||
    fail "disks differ: qemu $(tr '\n' ' ' < "$work/qemu.disks"), bhyve $(tr '\n' ' ' < "$work/bhyve.disks")"
grep -qx '5,virtio-blk,/img/src.img,ro,ser=usr-src' "$work/bhyve.args" || fail 'source image not read-only'
grep -qx '6,virtio-blk,/img/ports.img,ro,ser=usr-ports' "$work/bhyve.args" || fail 'ports image not read-only'
# A comma in any path bhyve's options name stops the run (the path checks
# block, run here with each path in turn).
block 'path checks' > "$work/comma.sh"
grep -q 'a path in bhyve' "$work/comma.sh" || fail 'no comma check'
for c in "work=/w,x" "bhyve_uefi=/f,x" "src_image=/s,x" "ports_image=/p,x"; do
	rc=0; sh -c ". '$work/die.sh'; work=/w bhyve_uefi=/f src_image= ports_image= vm_backend=bhyve $c; . '$work/comma.sh'" > "$work/out" 2>&1 || rc=$?
	[ $rc = 2 ] && grep -q 'has a comma' "$work/out" || fail "a comma in $c accepted"
done
sh -c ". '$work/die.sh'; work=/w bhyve_uefi=/f src_image=/s ports_image= vm_backend=bhyve; . '$work/comma.sh'" ||
    fail 'paths without a comma refused'
echo 'PASS bhyve command: each QEMU disk at its place with its serial, read-only images, UEFI, monitor mode with reboot, UTC clock, console in the serial log; commas refused'

# 4. Runs: the monitor block and the exit block on the stand-in.
cat > "$work/run.sh" <<EOF
. "$work/die.sh"
work=$work cpus=4 mem=8192 src_image= ports_image= scratch_disk=0
bhyve=\${STUB_BHYVE:-$bin/bhyve} bhyvectl=$bin/bhyvectl bhyve_uefi=$work/firmware.fd vm_backend=bhyve vmm_devdir=$vmm
vm_name=kyua-noslot-\$\$
log=$work/serial.log monitor=$mon known_lor=$root/known-lor.txt
fatal='panic:|Fatal trap|UEFI Interactive Shell' forced=0 end=\$((\$(date +%s) + \${DEADLINE_S:-600}))
: > "\$log"
. "$work/vm-cleanup.sh"
. "$work/bhyve-command.sh"
. "$work/monitor.sh"
vm_cleanup
trap - EXIT HUP INT TERM
. "$work/vm-exit.sh"
echo "RESULT mrc=\$mrc forced=\$forced rc=\$rc meaning=\$(vm_exit_meaning "\$rc") ok=\$vm_exit_ok off=\$guest_off leaked=\${vm_leaked:-0}"
EOF
export STUB_LOG=$work/serial.log
run() {	# env...: run the stand-in; sets out
	rm -f "$work/calls" "$work/child.pid" "$work/flood.pid" "$work/console.fifo" "$vmm"/*
	: > "$work/progress.txt"
	out=$(env "$@" sh "$work/run.sh" 2>&1) || fail "run $*: $out"
	[ -n "${KEEP_VM:-}" ] || ! ls "$vmm" | grep -q . || fail "run $*: a VM is left in /dev/vmm: $(ls "$vmm")"
	return 0
}
res() { echo "$out" | grep -qx "RESULT $1" || fail "$2: $(echo "$out" | tr '\n' '|')"; }
run STUB_MODE=poweroff
res 'mrc=0 forced=0 rc=1 meaning=powered-off ok=1 off=1 leaked=0' 'a guest that powers off'
[ ! -e "$work/calls" ] || fail "bhyvectl called for a clean run: $(cat "$work/calls")"
run STUB_MODE=reboot
res 'mrc=0 forced=0 rc=1 meaning=powered-off ok=1 off=1 leaked=0' 'a guest that reboots, then powers off'
grep -qx 'boot 2' "$work/serial.log" || fail 'the second boot is not in the serial log'
run STUB_MODE=leak
res 'mrc=0 forced=0 rc=1 meaning=powered-off ok=1 off=1 leaked=1' 'a VM left behind'
echo "$out" | grep -q '^VM_LEFT_BEHIND: kyua-noslot-' || fail "no VM_LEFT_BEHIND: $out"
grep -q -- '--destroy' "$work/calls" || fail 'a VM left behind was not destroyed'
KEEP_VM=1 run STUB_MODE=leak STUB_DESTROY=lie
res 'mrc=0 forced=0 rc=1 meaning=powered-off ok=1 off=1 leaked=1' 'a VM left behind that bhyvectl claims to destroy'
echo "$out" | grep -q '^VM_DESTROY_FAILED: kyua-noslot-[0-9]* still exists' || fail "lie: no VM_DESTROY_FAILED: $out"
! echo "$out" | grep -q '^VM_LEFT_BEHIND' || fail "lie: reported destroyed: $out"
rm -f "$vmm"/*
run STUB_MODE=hang DEADLINE_S=2
res 'mrc=4 forced=1 rc=4 meaning=error-or-destroyed ok=0 off=0 leaked=0' 'the deadline'
for l in TIMEOUT 'NMI_CAPTURE_INJECTED kyua-noslot-[0-9]* budget=2s' 'NMI_CAPTURE_END reason=ddb-prompt' 'VM_DESTROYED kyua-noslot-[0-9]*'; do
	echo "$out" | grep -qx "$l" || fail "deadline: no '$l': $out"
done
[ "$(sed -n '1p;2p' "$work/calls" | sed 's/=[^ ]*//')" = "bhyvectl --vm --inject-nmi
bhyvectl --vm --destroy" ] || fail "deadline: not an NMI and then a destroy: $(cat "$work/calls")"
grep -q 'Tracing command init' "$work/serial.log" || fail 'the capture is not in the serial log'
for m in quiet flood; do
	t0=$(date +%s)
	run STUB_MODE=hang DEADLINE_S=2 STUB_NMI=$m STUB_BUDGET=3
	echo "$out" | grep -qx 'NMI_CAPTURE_END reason=bound' || fail "$m capture: not ended at its budget: $out"
	res 'mrc=4 forced=1 rc=4 meaning=error-or-destroyed ok=0 off=0 leaked=0' "a $m capture"
	t=$(( $(date +%s) - t0 ))
	[ "$t" -lt "$STUB_LIFE" ] || fail "the $m capture did not end before the stand-in did (${t}s)"
done
grep -q '^flood: ' "$work/serial.log" || fail 'the flood stand-in printed nothing'
run STUB_MODE=hang DEADLINE_S=2 STUB_READY=no
echo "$out" | grep -qx 'NMI_CAPTURE_SKIPPED the guest reported no NMI_CAPTURE_READY' || fail "no ready line: $out"
! grep -q -- '--inject-nmi' "$work/calls" || fail 'injected without NMI_CAPTURE_READY'
res 'mrc=4 forced=1 rc=4 meaning=error-or-destroyed ok=0 off=0 leaked=0' 'a guest that reported no NMI_CAPTURE_READY'
run STUB_MODE=hang DEADLINE_S=2 STUB_READY=inline
echo "$out" | grep -qx 'NMI_CAPTURE_SKIPPED the guest reported no NMI_CAPTURE_READY' || fail "a ready line inside another line counted: $out"
# bhyve stopped before it created its VM (the deadline passed during the
# image build): it is killed (137), not left to create and boot its VM.
t0=$(date +%s)
run STUB_MODE=late DEADLINE_S=-5
res 'mrc=4 forced=1 rc=137 meaning=signal-9 ok=0 off=0 leaked=0' 'bhyve stopped before its VM existed'
echo "$out" | grep -q '^VM_NOT_CREATED kyua-noslot-[0-9]*: ' || fail "late: no VM_NOT_CREATED: $out"
! echo "$out" | grep -q '^VM_DESTROYED' || fail "late: an absent VM counted as destroyed: $out"
! grep -q 'late guest booting' "$work/serial.log" || fail 'late: the VM was created and booted after the stop'
t=$(( $(date +%s) - t0 ))
[ "$t" -lt "$STUB_LIFE" ] || fail "late: the stop waited for the stand-in's own end (${t}s)"
run STUB_MODE=hang DEADLINE_S=2 STUB_NMI=fail
echo "$out" | grep -qx 'NMI_CAPTURE_FAILED inject exit=1' || fail "failed injection: $out"
res 'mrc=4 forced=1 rc=4 meaning=error-or-destroyed ok=0 off=0 leaked=0' 'a failed injection'
run STUB_MODE=panic
res 'mrc=3 forced=1 rc=4 meaning=error-or-destroyed ok=0 off=0 leaked=0' 'a fatal line'
echo "$out" | grep -qx 'KERNEL/INIT PROBLEM in serial log' || fail "fatal: $out"
! grep -q -- '--inject-nmi' "$work/calls" || fail 'a fatal line got an NMI capture'
# The destroy fails (exit 1, or exit 0 with the VM still there): bhyve's VM
# child is killed; the parent exits 4 and the stand-in removes its VM, as
# the kernel does at its last close.
for d in fail lie; do
	run STUB_MODE=hang DEADLINE_S=2 STUB_DESTROY=$d
	res 'mrc=4 forced=1 rc=4 meaning=error-or-destroyed ok=0 off=0 leaked=0' "a destroy that does not ($d)"
	echo "$out" | grep -q '^VM_DESTROY_FAILED kyua-noslot-[0-9]* still exists' || fail "$d: not reported: $out"
	! echo "$out" | grep -q '^VM_DESTROYED' || fail "$d: reported destroyed: $out"
done
# The start wrapper cannot run bhyve: 127, not a power-off.
: > "$work/noexec"; chmod 644 "$work/noexec"
run STUB_BHYVE=$work/noexec
echo "$out" | grep -q 'rc=127 meaning=wrapper-failed ok=0 off=0 leaked=0$' || fail "wrapper failure: $out"
grep -q 'cannot execute' "$work/bhyve.log" || fail "wrapper failure reason: $(cat "$work/bhyve.log")"
# The exit meanings of the statuses no stand-in run produced.
for c in 0:unexpected-0 2:halted 3:triple-fault 5:suspended 126:wrapper-failed 137:signal-9 \
    143:signal-15 255:signal-127 256:error 9:error; do
	m=$(rc=${c%%:*} vm_backend=bhyve work=$work sh -c '. "$1"; echo "$(vm_exit_meaning $rc) $vm_exit_ok $guest_off"' sh "$work/vm-exit.sh")
	[ "$m" = "${c#*:} 0 0" ] || fail "bhyve status ${c%%:*}: $m"
done
m=$(rc=0 vm_backend=qemu work=$work sh -c '. "$1"; echo "$(vm_exit_meaning $rc) $vm_exit_ok"' sh "$work/vm-exit.sh")
[ "$m" = "exited 1" ] || fail "qemu status 0: $m"
echo 'PASS runs: power-off (also after a reboot) is the clean exit; a VM left behind is destroyed, by its /dev/vmm entry; the deadline captures by NMI only after a whole ready line, within its budget; a fatal line destroys; a failed destroy kills the child; a bhyve without its VM yet is killed; a wrapper failure is not a power-off'

# 5. Every way out of the runner.
# kev PID SIGNAL_TARGET: register for PID's exit, send SIGKILL to
# SIGNAL_TARGET (none: no signal), and print PID's wait status, or "none"
# if it is not seen to exit within STUB_LIFE + 60 s (the stand-in's own end
# comes first and is then the status).
kev() {
	python3.12 -I - "$1" "$2" "$STUB_LIFE" <<'EOF'
import os, select, signal, sys
pid, target, life = int(sys.argv[1]), sys.argv[2], int(sys.argv[3])
kq = select.kqueue()
kq.control([select.kevent(pid, select.KQ_FILTER_PROC,
    select.KQ_EV_ADD | select.KQ_EV_ONESHOT, select.KQ_NOTE_EXIT)], 0)
if target != "none":
    os.kill(int(target), signal.SIGKILL)
ev = kq.control(None, 1, life + 60)
print(ev[0].data if ev else "none")
EOF
}
# A runner that starts the stand-in and then waits on it, or dies.
cat > "$work/runner.sh" <<EOF
mode=\$1
. "$work/die.sh"
work=$work cpus=4 mem=8192 src_image= ports_image= scratch_disk=0
bhyve=$bin/bhyve bhyvectl=$bin/bhyvectl bhyve_uefi=$work/firmware.fd vm_backend=bhyve vmm_devdir=$vmm
vm_name=kyua-noslot-\$\$ log=$work/serial.log
: > "\$log"
. "$work/vm-cleanup.sh"
. "$work/bhyve-command.sh"
waitline() { python3.12 -I "$work/waitline.py" "\$1" "\$2" "$STUB_LIFE"; }
case \$mode in
die)	waitline "\$log" '^stand-in up' && die "stand-in failure" ;;
*)	wait "\$qpid" ;;
esac
EOF
start_runner() {	# MODE [STUB_MODE [LINE]]
	rm -f "$work/calls" "$work/child.pid" "$work/bhyve.pid" "$work/console.fifo" "$vmm"/*
	: > "$work/serial.log"
	# An asynchronous command of a non-interactive sh starts with SIGINT
	# ignored, and a signal ignored at entry cannot be trapped: the runner
	# gets SIGINT back at its default, as from a terminal.
	STUB_MODE=${2:-hang} python3.12 -I -c 'import os, signal, sys
signal.signal(signal.SIGINT, signal.SIG_DFL)
os.execvp("sh", ["sh"] + sys.argv[1:])' "$work/runner.sh" "$1" > "$work/runner.out" 2>&1 &
	rpid=$!; bgpids="$bgpids $rpid"
	waitline "$work/serial.log" "${3:-^stand-in up}" || fail "$1: the stand-in did not start: $(cat "$work/runner.out")"
}
# die after the start: the EXIT trap destroys the VM; the status stays 2.
start_runner die
rc=0; wait "$rpid" || rc=$?
[ $rc = 2 ] || fail "die: runner exit $rc: $(cat "$work/runner.out")"
grep -q -- '--destroy' "$work/calls" || fail 'die: the VM was not destroyed'
! ls "$vmm" | grep -q . || fail 'die: a VM is left'
# HUP, INT, TERM: the trap destroys the VM; exit 128+N.
for s in HUP:129 INT:130 TERM:143; do
	start_runner wait
	kill -"${s%%:*}" "$rpid"
	rc=0; wait "$rpid" || rc=$?
	[ $rc = "${s#*:}" ] || fail "SIG${s%%:*}: runner exit $rc: $(cat "$work/runner.out")"
	grep -q -- '--destroy' "$work/calls" || fail "SIG${s%%:*}: the VM was not destroyed"
	! ls "$vmm" | grep -q . || fail "SIG${s%%:*}: a VM is left"
done
# TERM right after the launch, before bhyve has created its VM: the trap
# kills bhyve rather than wait for a VM it has not made.
t0=$(date +%s)
start_runner wait late '^late stand-in started'
kill -TERM "$rpid"
rc=0; wait "$rpid" || rc=$?
[ $rc = 143 ] || fail "early SIGTERM: runner exit $rc: $(cat "$work/runner.out")"
t=$(( $(date +%s) - t0 ))
[ "$t" -lt "$STUB_LIFE" ] || fail "early SIGTERM: the trap waited for the stand-in's own end (${t}s)"
! grep -q 'late guest booting' "$work/serial.log" || fail 'early SIGTERM: the VM was created and booted after the stop'
! ls "$vmm" | grep -q . || fail 'early SIGTERM: a VM is left'
# SIGKILL: no trap runs; bhyve (here the stand-in) gets SIGKILL from the
# kernel when its parent dies.  (The real VM child then exits on its monitor
# pipe and the kernel destroys the VM; the stand-in's child is ended here.)
start_runner wait
st=$(kev "$(cat "$work/bhyve.pid")" "$rpid")
wait "$rpid" 2> /dev/null || :
[ ! -s "$work/child.pid" ] || kill "$(cat "$work/child.pid")" 2> /dev/null || :
[ "$st" = 9 ] || fail "SIGKILL: bhyve's wait status $st, not killed by SIGKILL (PROC_PDEATHSIG_CTL)"
echo 'PASS way out: die, HUP, INT and TERM destroy the VM and keep the status; a TERM before the VM exists kills bhyve; a runner killed outright takes bhyve with it'

# 6. The single-user answer through the FIFO console, end to end: the
# stand-in prints the prompt and echoes what bhyve's stdin (console.fifo)
# gives it, as the guest's UART and tty do.
run STUB_MODE=single SINGLE_USER_SHELL=/root/vm-extra.sh
res 'mrc=0 forced=0 rc=1 meaning=powered-off ok=1 off=1 leaked=0' 'single-user answer'
echo "$out" | grep -qx 'CONSOLE_ANSWERED' || fail "the prompt was not answered: $out"
grep -qx 'got: /root/vm-extra.sh' "$work/serial.log" || fail "the answer did not arrive: $(cat "$work/serial.log")"
rc=0; python3.12 -I "$mon" --pid 1 --log /dev/null --deadline 0 --fatal x \
    --known /dev/null --bhyvectl "$bin/bhyvectl" > /dev/null 2>&1 || rc=$?
[ $rc = 2 ] || fail "--bhyvectl without --vm-name: exit $rc"
echo 'PASS console: a single-user prompt is answered through console.fifo; --bhyvectl needs --vm-name'
