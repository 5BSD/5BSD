#!/usr/bin/env python3
#
# SPDX-License-Identifier: BSD-2-Clause
#
# Copyright (c) 2026 Kory Heard
#
# vm-monitor.py -- watch a vm-provider.sh guest until QEMU exits.
#
# usage: vm-monitor.py --pid PID --log SERIAL_LOG --deadline EPOCH
#            --fatal REGEX --known KNOWN_LOR [--fatal-lor yes|no]
#            [--grace SECONDS] [--progress FILE]
#            [--answer REGEX --answer-text TEXT --console SOCKET|FIFO]
#            [--label NAME] [--bhyvectl PATH --vm-name NAME [--vmm-devdir DIR]]
#        vm-monitor.py --has-unknown-lor SERIAL_LOG KNOWN_LOR
#
# The first form waits, without polling, on three events through one
# kqueue: the hypervisor's exit (EVFILT_PROC NOTE_EXIT on PID: QEMU, or
# bhyve's monitor-mode parent), writes to the serial log
# (EVFILT_VNODE NOTE_WRITE|NOTE_EXTEND) and the deadline (the kevent
# timeout).  Each write is read and checked: a line matching --fatal, or
# (unless --fatal-lor no) a complete WITNESS lock order reversal report that
# matches no known-lor.txt entry, is a problem.  On a problem it prints
# "KERNEL/INIT PROBLEM in serial log", lets the guest finish printing for at
# most the grace period (ending at once if the hypervisor exits), then
# stops the hypervisor unless it has already exited ("qemu had already
# exited"; --label names it in that line, default qemu).  At the deadline it
# prints TIMEOUT and does the same without the grace.  It returns only after
# the hypervisor has exited.
#
# Stopping: QEMU gets SIGTERM.  With --bhyvectl and --vm-name (the bhyve
# backend) SIGTERM would press the guest's ACPI power button, so the VM is
# destroyed instead: "bhyvectl --vm=NAME --destroy", which returns once the
# kernel has torn the VM down.  The VM counts as destroyed only when
# DIR/NAME (--vmm-devdir, default /dev/vmm) existed before and is gone
# after (bhyvectl exits 0 when libvmmapi only warned that the destroy
# failed, and a VM not created yet is no proof).  Then bhyve's monitor-mode
# child gets SIGKILL (pgrep -P PID; the parent then exits by itself with
# status 4, and the kernel destroys a monitor-mode VM, if it still exists,
# when that parent's last descriptor closes).  A parent with no child is
# left to exit only when its VM was destroyed (it cannot boot a destroyed
# VM again); otherwise it is killed.
#
# NMI capture: at the deadline a bhyve guest that printed
# "NMI_CAPTURE_READY budget=S" (vm-provider.sh's guest script, which set the
# ddb(4) script an NMI runs, kdb.enter.unknown: every CPU, process and
# thread stack on the console) first gets "bhyvectl --vm=NAME --inject-nmi"
# (NMI_CAPTURE lines), after which ddb waits at its "db> " prompt.  The
# capture ends at that prompt, at the hypervisor's exit, or when its budget
# is spent (reason=bound), whatever the guest keeps printing.  The budget is
# S, the guest's own PHASE_RESERVE: the time it measured for its expiry dump
# (the stacks on this console and the results export), which a guest that
# missed the deadline did not make; the capture replaces that dump.  A guest
# without the line (no DDB, or it never got that far) is stopped at once.
#
# Exit status: 0, the hypervisor exited by itself with no problem seen; 3,
# stopped for a problem; 4, stopped at the deadline; 5, it had exited before
# the monitor could watch it (the run is not clean); 2, usage or setup
# failure (the caller must then stop it itself).
#
# With --answer, the line being written (no newline yet) that matches REGEX
# is a prompt; anchor REGEX to the prompt's end (": $") so that a prompt
# written in two parts is answered only once it is whole.  The first prompt
# is answered once: TEXT, which must be printable ASCII, and a newline are
# typed on the guest console through SOCKET (QEMU's socket chardev for the
# serial port) or FIFO (the named pipe bhyve's com1 reads as its stdin), one
# byte per echo (class Typist), and "CONSOLE_ANSWERED" is printed.  A second prompt is a problem.  vm-provider.sh
# uses it to answer the single-user shell prompt (SINGLE_USER_SHELL).
#
# With --passwords (space-separated printable ASCII words; needs --console),
# each whole "Password:" prompt (the line being written ends with it) is
# answered with the next word and a newline, written at once: getpass(3)
# turns the echo off, so there is nothing to wait for, and the UART and tty
# queues take a word; the connection stays open until the shell answer has
# been typed (or the run ends), so that QEMU never sees it close with bytes
# still queued.  "CONSOLE_PASSWORD_SENT N" is printed for the N-th.
# A password prompt after the last word is a problem.  vm-provider.sh uses
# it for the single-user password (SINGLE_USER_PASSWORDS).
#
# With --progress, the monitor appends to FILE a host-load sample (LOAD:
# epoch, the 1/5/15 minute load averages, logical CPUs, QEMU processes
# running, bhyve VMs (entries of /dev/vmm, every user's), fair-slot guest
# slots held, lockf(1) processes on the heavy-build lock) at its start, at
# every
# guest progress line (PHASE_*, BSDTIME_SESSIONS_PROGRESS, KYUA_*START,
# KYUA_SUMMARY; also written as PROGRESS lines) and at its end.  Samples
# follow events, never a timer: a long step without output has samples only
# at its ends.
#
# The second form reads a whole serial log after the run: exit 0 when some
# reversal report matches no known-lor.txt entry, 1 when none does, 2 when
# the log or the list cannot be read (the caller must count that as an
# unknown reversal).  Both forms classify a report the same way: the text
# after "lock order reversal:" through the end of its "attempted at" stack
# (the syscall or kernel-thread entry frame), or up to the next report or the
# first line that is not part of a report, against each entry with
# re.search.  There is no line cap: a multi-hop report ("All lock orders
# from ...") lists every hop's stack before the attempted one, and an entry
# must be able to require frames of that last stack.

import errno
import os
import re
import select
import signal
import socket
import stat
import subprocess
import sys
import time

# After a fatal console line the kernel is still printing the rest of the
# report (a panic's backtrace, "cpuid =", the dump attempt) or is about to
# power off.  Keep QEMU this long so those lines reach the serial log; the
# wait ends as soon as QEMU exits.  Five seconds covers the panic and
# shutdown output of the recorded TCG guest runs, which print within one or
# two seconds of the first fatal line.
FATAL_GRACE_S = 5.0
PASSWORD_PROMPT = re.compile(r"Password:\s*$")
# What ddb(4) prints when it waits for a command: the end of an NMI capture.
DDB_PROMPT = b"db> "
# The guest's leave to inject, with the capture's budget in seconds: a whole
# console line.  After a guest reboot the last such line may be the earlier
# boot's; the NMI then finds no ddb script and ddb stops at its prompt at
# once, an empty capture and no harm.
NMI_READY = re.compile(r"^NMI_CAPTURE_READY budget=([0-9]+)\s*$")
VMM_DEVDIR = "/dev/vmm"

PROGRESS_LINE = re.compile(r"^(PHASE_\w+|BSDTIME_SESSIONS_PROGRESS=|KYUA_\w*START|KYUA_SUMMARY:)")
HEAVY_BUILD_LOCK = "/usr/obj/5BSD-heavy-build.lock"
GUEST_SLOTS = "/usr/obj/dq-guest-slots"


def count(argv):
    """Lines of a pgrep(1) answer; -1 when it cannot run."""
    try:
        out = subprocess.run(argv, capture_output=True, text=True,
                             check=False).stdout
    except OSError:
        return -1
    return len(out.split())


def slots_held():
    """Guest slots held through fair-slot.sh: DIR/slotN whose pid file
    names a live process (a slot left by a dead owner is not held)."""
    try:
        names = os.listdir(GUEST_SLOTS)
    except OSError:
        return -1
    held = 0
    for n in names:
        if not (n.startswith("slot") and n[4:].isdigit()):
            continue
        try:
            with open(os.path.join(GUEST_SLOTS, n, "pid")) as f:
                os.kill(int(f.read().strip()), 0)
        except PermissionError:
            pass  # alive, another user's
        except (OSError, ValueError):
            continue
        held += 1
    return held


def vms_running():
    """bhyve VMs on the host, every user's: the entries of /dev/vmm (none
    when the directory is absent); -1 when it cannot be read."""
    try:
        return len(os.listdir(VMM_DEVDIR))
    except FileNotFoundError:
        return 0
    except OSError:
        return -1


def load_sample():
    """Read-only: the heavy-build lock is never taken; lockf(1) processes
    on it (the holder and any waiters) are counted instead."""
    la = os.getloadavg()
    return ("LOAD %d %.2f %.2f %.2f ncpu=%d qemus=%d vms=%d slots=%d "
            "heavy_build_lockf=%d" % (
                int(time.time()), la[0], la[1], la[2], os.cpu_count() or 0,
                count(["pgrep", "^qemu-system"]), vms_running(), slots_held(),
                count(["pgrep", "-f", "^lockf .*" + re.escape(HEAVY_BUILD_LOCK)])))


class Progress:
    """Guest progress lines and host-load samples, appended to a file.  The
    first sample is taken once the hypervisor's exit is watched (watch), so
    a LOAD line in the file means the monitor is watching."""

    def __init__(self, path):
        self.f = open(path, "a", buffering=1) if path else None
        self.partial = b""

    def sample(self):
        if self.f:
            self.f.write(load_sample() + "\n")

    def feed(self, data):
        if not self.f:
            return
        lines = (self.partial + data).split(b"\n")
        self.partial = lines.pop()
        for raw in lines:
            line = raw.decode("utf-8", "replace").replace("\r", "").strip()
            if PROGRESS_LINE.match(line):
                self.f.write("PROGRESS %d %s\n" % (int(time.time()), line))
                self.sample()


HEADER = "lock order reversal:"
# Lines that belong to a WITNESS reversal report (after the header).
# The frame that ends a kernel stack in a report: syscall or thread entry.
# amd64: the 64-bit syscall entry, the ia32 int 0x80 entry (IDTVEC: X
# prefix; int0x80_syscall_common), kernel threads; arm64: the EL0 exception
# vectors (handle_el0_sync and the rest) and fork_trampoline.
STACK_END = re.compile(r"^#\d+ \S+ at (fast_syscall_common|Xfast_syscall|X?int0x80_syscall\w*|handle_el0_\w+|fork_trampoline|fork_exit)\+")
REPORT_LINE = re.compile(r'^(\s*$| 1st | 2nd | 3rd |lock order |All lock orders|"|#\d+ )')


def load_known(path):
    try:
        with open(path) as f:
            return [re.compile(l.strip()) for l in f
                    if l.strip() and not l.lstrip().startswith("#")]
    except OSError:
        return []


def is_known(block, pats):
    return any(p.search(block) for p in pats)


def report_at(lines, i):
    """The report whose header is on lines[i], and whether it is complete:
    followed by another report or a line that is not part of a report, or
    its "attempted at" stack has reached the syscall or kernel-thread entry
    frame that ends a WITNESS stack."""
    out = [lines[i].split(HEADER, 1)[1]]
    attempted = False
    for l in lines[i + 1:]:
        if HEADER in l:
            out.append(l.split(HEADER, 1)[0])
            return "\n".join(out), True
        if not REPORT_LINE.match(l):
            return "\n".join(out), True
        out.append(l)
        if l.startswith("lock order ") and l.rstrip().endswith("attempted at:"):
            attempted = True
        elif attempted and STACK_END.search(l):
            return "\n".join(out), True
    return "\n".join(out), False


def has_unknown_lor(log, known):
    """True when some reversal report in log matches no entry of known.  A
    report the log ends inside is judged on what it holds."""
    pats = load_known(known)
    with open(log, errors="replace") as f:
        lines = [l.rstrip("\r") for l in f.read().split("\n")]
    return any(not is_known(report_at(lines, i)[0], pats)
               for i, l in enumerate(lines) if HEADER in l)


class Watch:
    def __init__(self, fatal, pats, check_lor, answer=None, passwords=None):
        self.fatal = re.compile(fatal)
        self.passwords = passwords or []
        self.password_lines = set()  # line numbers that held a password prompt
        self.passwords_sent = 0
        self.want_password = False
        self.pats = pats
        self.check_lor = check_lor
        self.lines = []
        self.partial = b""
        self.open_reports = []      # indexes of header lines not yet classified
        self.answer = re.compile(answer) if answer else None
        self.prompt_lines = set()   # line numbers that held a whole prompt
        self.answered = 0
        self.want_answer = False

    def prompt_count(self, tail):
        """Prompts seen so far.  A prompt is the line still being written
        (no newline yet) when it matches the answer pattern, which the
        caller anchors to the prompt's end (": $"), so a prompt written in
        two parts counts only once it is whole.  Each line counts once."""
        if self.answer.search(tail):
            self.prompt_lines.add(len(self.lines))
        return len(self.prompt_lines)

    def feed(self, data):
        """Add log bytes; return a problem description or None."""
        buf = self.partial + data
        parts = buf.split(b"\n")
        self.partial = parts.pop()
        first = len(self.lines)
        for p in parts:
            self.lines.append(p.rstrip(b"\r").decode("utf-8", "replace"))
        new = self.lines[first:]
        tail = self.partial.rstrip(b"\r").decode("utf-8", "replace")
        for l in new + [tail]:
            if self.fatal.search(l):
                return "fatal console line: " + l.strip()
        if self.passwords and PASSWORD_PROMPT.search(tail):
            self.password_lines.add(len(self.lines))
            if len(self.password_lines) > len(self.passwords):
                return "password prompt after the last password"
            if len(self.password_lines) > self.passwords_sent:
                self.want_password = True
        if self.answer is not None:
            n = self.prompt_count(tail)
            if n > self.answered:
                if self.answered >= 1:
                    return "console prompt again after it was answered"
                self.want_answer = True
        if not self.check_lor:
            return None
        for i in range(first, len(self.lines)):
            if HEADER in self.lines[i]:
                self.open_reports.append(i)
        return self.classify()

    def report(self, i):
        """The report starting at header line i, and whether it is complete
        (report_at); one the log has not finished yet stays open."""
        return report_at(self.lines, i)

    def classify(self):
        """Judge the open reports that are complete; keep the others open.
        Returns a problem description or None."""
        still = []
        problem = None
        for i in self.open_reports:
            block, done = self.report(i)
            if not done:
                still.append(i)
            elif not is_known(block, self.pats) and problem is None:
                problem = "lock order reversal matching no known-lor.txt entry"
        self.open_reports = still
        return problem


class Typist:
    """Types an answer on a serial console one byte at a time.

    The port has no flow control, so a byte the guest has not taken yet is
    dropped: each byte is typed only once the console has echoed the one
    before.  Other output may arrive around the echo (kernel messages,
    printf without a newline), so the echo of the pending byte is found in
    what arrived since it was typed, by where it can be: anywhere on the
    line the cursor was on (it may be split by a partial printf), or at the
    start of a line begun since (a message ended the cursor's line first).
    Whole lines in between that do not start with it are other output.
    The newline that ends the answer is the last byte: nothing waits for
    its echo.  The answer must be printable ASCII: a control character
    echoes as two characters (^X) under ECHOCTL.
    """

    def __init__(self, text):
        if not text or any(b < 0x20 or b > 0x7e for b in text):
            raise ValueError("the answer must be non-empty printable ASCII")
        self.queue = [bytes([b]) for b in text] + [b"\n"]
        self.pending = None
        self.since = bytearray()

    def next(self):
        """The byte to type now."""
        self.pending = self.queue.pop(0)
        del self.since[:]
        return self.pending

    def done(self):
        return not self.queue

    def output(self, data):
        """Console output that arrived since the last byte was typed."""
        if self.pending is not None:
            self.since.extend(data)

    def ready(self):
        """True when the next byte may be typed."""
        if self.pending is None:
            return True
        segs = bytes(self.since).replace(b"\r", b"").split(b"\n")
        if self.pending in segs[0]:
            return True
        return any(seg.startswith(self.pending) for seg in segs[1:])


class Vm:
    """The watched hypervisor process: its exit event and how to stop it.

    The shell reaps the hypervisor as soon as it exits, after which its pid
    may name another process: it is never signalled once its exit event has
    arrived (exited)."""

    def __init__(self, pid, kq, label, bhyvectl=None, vm_name=None,
                 vmm_devdir=VMM_DEVDIR):
        self.pid, self.kq, self.label = pid, kq, label
        self.bhyvectl, self.vm_name = bhyvectl, vm_name
        self.vmm_devdir = vmm_devdir
        self.exited = False

    def saw(self, evs):
        """Record an exit event among evs; True when the hypervisor exited."""
        if any(ev.filter == select.KQ_FILTER_PROC for ev in evs):
            self.exited = True
        return self.exited

    def wait_exit(self, timeout):
        """Block until the EVFILT_PROC exit event, or for at most timeout
        seconds (None: no limit, 0: only look); True when it arrived."""
        deadline = None if timeout is None else time.monotonic() + timeout
        while not self.exited:
            left = None if deadline is None else max(0.0, deadline - time.monotonic())
            if self.saw(self.kq.control(None, 4, left)):
                break
            if deadline is not None and time.monotonic() >= deadline:
                break
        return self.exited

    def bhyvectl_run(self, verb):
        """bhyvectl --vm=NAME VERB; its exit status (127: cannot run)."""
        try:
            return subprocess.run([self.bhyvectl, "--vm=" + self.vm_name, verb],
                                  check=False).returncode
        except OSError as e:
            print("vm-monitor: %s: %s" % (self.bhyvectl, e), flush=True)
            return 127

    def force(self):
        """Stop it now (the caller has seen no exit event yet)."""
        if self.bhyvectl is None:
            os.kill(self.pid, signal.SIGTERM)
            return
        dev = os.path.join(self.vmm_devdir, self.vm_name)
        existed = os.path.exists(dev)
        rc = self.bhyvectl_run("--destroy")
        # Destroyed only when the VM was there before and is gone after: a
        # VM bhyve has not created yet (pid is still the start wrapper, or
        # bhyve before it opens its VM) is not destroyed by its absence.
        destroyed = existed and not os.path.exists(dev)
        if destroyed:
            print("VM_DESTROYED %s" % self.vm_name, flush=True)
        elif existed:
            print("VM_DESTROY_FAILED %s still exists (bhyvectl exit %d)"
                  % (self.vm_name, rc), flush=True)
        else:
            print("VM_NOT_CREATED %s: bhyve is stopped before its VM exists"
                  % self.vm_name, flush=True)
        # bhyve's monitor-mode child runs the VM: killing it makes the
        # parent (pid) exit by itself, with 4 as after a destroy.  A parent
        # without a child whose VM was destroyed is already exiting (a
        # destroyed VM cannot be booted again); any other childless parent
        # is killed (137), and the kernel destroys a VM it may have made by
        # then at its last close.
        try:
            kids = subprocess.run(["pgrep", "-P", str(self.pid)],
                                  capture_output=True, text=True,
                                  check=False).stdout.split()
        except OSError:
            kids = []
        for k in kids:
            try:
                os.kill(int(k), signal.SIGKILL)
            except (ProcessLookupError, ValueError):
                pass
        if not kids and not destroyed:
            os.kill(self.pid, signal.SIGKILL)

    def stop(self, grace):
        """Wait up to grace seconds (0: only look) for the exit event, then
        stop the hypervisor (force) and wait for its exit.  Returns True if
        it had exited by itself."""
        if not self.wait_exit(grace):
            try:
                self.force()
            except ProcessLookupError:
                pass
            else:
                # The exit event has not been consumed yet: wait for it.
                self.wait_exit(None)
                return False
        print("%s had already exited" % self.label, flush=True)
        return True

    def nmi_capture(self, read_console, lines):
        """At the deadline, for bhyve: inject an NMI and let the guest print
        its ddb(4) capture, if the guest reported NMI_CAPTURE_READY (the
        last such line of lines gives the budget).  read_console() reads
        what the console wrote and returns the line being written.  Ends
        at the ddb prompt, at the exit event, or at the budget."""
        if self.bhyvectl is None or self.exited:
            return
        read_console()
        budget = None
        for line in reversed(lines):
            m = NMI_READY.search(line)
            if m:
                budget = int(m.group(1))
                break
        if budget is None:
            print("NMI_CAPTURE_SKIPPED the guest reported no NMI_CAPTURE_READY",
                  flush=True)
            return
        rc = self.bhyvectl_run("--inject-nmi")
        if rc != 0:
            print("NMI_CAPTURE_FAILED inject exit=%d" % rc, flush=True)
            return
        print("NMI_CAPTURE_INJECTED %s budget=%ds" % (self.vm_name, budget),
              flush=True)
        end_at = time.monotonic() + budget
        while True:
            if read_console().rstrip(b"\r") == DDB_PROMPT:
                end = "ddb-prompt"
                break
            left = end_at - time.monotonic()
            if left <= 0:
                end = "bound"
                break
            if self.saw(self.kq.control(None, 4, left)):
                read_console()
                end = "exit"
                break
        print("NMI_CAPTURE_END reason=%s" % end, flush=True)


def monitor(args):
    pid, log, deadline = int(args["--pid"]), args["--log"], float(args["--deadline"])
    grace = float(args.get("--grace", FATAL_GRACE_S))
    w = Watch(args["--fatal"], load_known(args["--known"]),
              args.get("--fatal-lor", "yes") != "no", args.get("--answer"),
              (args.get("--passwords") or "").split())
    progress = Progress(args.get("--progress"))
    try:
        return watch(args, pid, log, deadline, grace, w, progress)
    finally:
        progress.sample()


class Console:
    """The one connection that types on the guest console: QEMU's socket
    chardev (a UNIX socket) or the named pipe bhyve's com1 reads (its stdin,
    which bhyve holds open for writing too, so closing this end is no EOF)."""

    def __init__(self, path):
        if stat.S_ISFIFO(os.stat(path).st_mode):
            self.fd, self.sock = os.open(path, os.O_WRONLY), None
        else:
            self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self.sock.connect(path)

    def sendall(self, data):
        if self.sock is not None:
            self.sock.sendall(data)
            return
        while data:
            data = data[os.write(self.fd, data):]

    def close(self):
        if self.sock is not None:
            self.sock.close()
        else:
            os.close(self.fd)


def watch(args, pid, log, deadline, grace, w, progress):
    kq = select.kqueue()
    fd = os.open(log, os.O_RDONLY)
    kq.control([select.kevent(fd, select.KQ_FILTER_VNODE,
                              select.KQ_EV_ADD | select.KQ_EV_CLEAR,
                              select.KQ_NOTE_WRITE | select.KQ_NOTE_EXTEND)], 0)
    label = args.get("--label") or "qemu"
    try:
        kq.control([select.kevent(pid, select.KQ_FILTER_PROC,
                                  select.KQ_EV_ADD | select.KQ_EV_ONESHOT,
                                  select.KQ_NOTE_EXIT)], 0)
    except OSError as e:
        if e.errno != errno.ESRCH:
            raise
        progress.sample()
        # The hypervisor is gone before it could be watched (and may
        # already be reaped): never signal the pid; read what it wrote.
        while True:
            d = os.read(fd, 1 << 16)
            if not d:
                break
            progress.feed(d)
            p = w.feed(d)
            if p:
                print("KERNEL/INIT PROBLEM in serial log", flush=True)
                break
        print("%s had exited before the monitor started" % label, flush=True)
        return 5
    progress.sample()
    vm = Vm(pid, kq, label, args.get("--bhyvectl"), args.get("--vm-name"),
            args.get("--vmm-devdir") or VMM_DEVDIR)

    typist = [None]

    def drain():
        while True:
            d = os.read(fd, 1 << 16)
            if not d:
                return None
            if typist[0] is not None:
                typist[0].output(d)
            progress.feed(d)
            p = w.feed(d)
            if p:
                return p

    def read_console():
        """Everything written since, judged by nothing (the capture after
        the deadline); the line being written."""
        while True:
            d = os.read(fd, 1 << 16)
            if not d:
                return w.partial
            progress.feed(d)
            w.feed(d)

    def answer():
        """Start typing the answer, once."""
        w.want_answer = False
        w.answered += 1
        typist[0] = Typist(args["--answer-text"].encode())
        console_open()
        type_next()

    console = [None]

    def console_open():
        """The one console connection, opened at the first prompt and kept
        until the shell answer is typed (or the run ends): QEMU's socket
        chardev takes bytes only as the guest's UART can receive them, and
        a connection closed with bytes still queued can lose them."""
        if console[0] is None:
            console[0] = Console(args["--console"])
        return console[0]

    def send_password():
        """Type the next password word in one write (no echo to wait for)."""
        w.want_password = False
        word = w.passwords[w.passwords_sent]
        w.passwords_sent += 1
        console_open().sendall(word.encode() + b"\n")
        print("CONSOLE_PASSWORD_SENT %d" % w.passwords_sent, flush=True)

    def type_next():
        console[0].sendall(typist[0].next())
        if typist[0].done():
            console[0].close()
            console[0] = None
            print("CONSOLE_ANSWERED", flush=True)

    problem = drain()
    if problem is None and w.want_password:
        send_password()
    if problem is None and w.want_answer:
        answer()
    while problem is None:
        left = deadline - time.time()
        if left <= 0:
            print("TIMEOUT", flush=True)
            vm.nmi_capture(read_console, w.lines)
            vm.stop(0)
            return 4
        exited = vm.saw(kq.control(None, 4, left))
        problem = drain()
        if problem is None and w.want_password and not exited:
            send_password()
        if problem is None and w.want_answer and not exited:
            answer()
        elif (problem is None and not exited and typist[0] is not None and
              not typist[0].done() and typist[0].ready()):
            type_next()
        if exited and problem is None:
            return 0
        if exited:
            # The guest is gone: the post-run checks of vm-provider.sh see
            # the whole log; report what was seen.
            print("KERNEL/INIT PROBLEM in serial log", flush=True)
            print("%s had already exited" % label, flush=True)
            return 3
    print("KERNEL/INIT PROBLEM in serial log", flush=True)
    vm.stop(grace)
    return 3


def main(argv):
    if len(argv) == 4 and argv[1] == "--has-unknown-lor":
        try:
            return 0 if has_unknown_lor(argv[2], argv[3]) else 1
        except (OSError, ValueError, re.error) as e:
            print("vm-monitor: %s" % e, file=sys.stderr)
            return 2
    args, it = {}, iter(argv[1:])
    for a in it:
        args[a] = next(it, None)
    need = ("--pid", "--log", "--deadline", "--fatal", "--known")
    if args.get("--passwords") is not None:
        need += ("--console",)
        words = args["--passwords"].split()
        if not words or any(any(b < 0x21 or b > 0x7e for b in x.encode())
                            for x in words):
            print("vm-monitor: --passwords: printable ASCII words",
                  file=sys.stderr)
            return 2
    if (args.get("--bhyvectl") is None) != (args.get("--vm-name") is None):
        print("vm-monitor: --bhyvectl and --vm-name go together",
              file=sys.stderr)
        return 2
    if args.get("--answer") is not None:
        need += ("--answer-text", "--console")
        try:
            Typist((args.get("--answer-text") or "").encode())
        except ValueError as e:
            print("vm-monitor: --answer-text: %s" % e, file=sys.stderr)
            return 2
    if any(args.get(k) is None for k in need):
        print("usage: vm-monitor.py --pid PID --log LOG --deadline EPOCH "
              "--fatal REGEX --known FILE [--fatal-lor yes|no] "
              "[--grace S] [--progress FILE] [--answer REGEX --answer-text TEXT "
              "--console SOCKET|FIFO] [--passwords 'WORD ...' --console SOCKET|FIFO] "
              "[--label NAME] [--bhyvectl PATH --vm-name NAME [--vmm-devdir DIR]]",
              file=sys.stderr)
        return 2
    try:
        return monitor(args)
    except (OSError, ValueError, re.error) as e:
        print("vm-monitor: %s" % e, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
