#!/bin/sh
#
# SPDX-License-Identifier: BSD-2-Clause
#
# Copyright (c) 2026 Kory Heard
#
# vm-provider.sh -- FIDL provider validation in a disposable plane-on guest.
# Derived from the plane-on Kyua runner described in
# docs/book/src/develop/testing.md ("VM, plane on").  Before Kyua it exercises
# BSDTime through the live broker: activation, reads, unauthorized writes,
# denied core restart and repeated sessions.  KYUA_VARS passes -v settings (for example
# test_suites.FreeBSD.vm_clock_test=true so gate_test runs real clock gates).
#
# Boot a NO_ROOT-staged world under bhyve (UEFI) or QEMU (TCG, disk
# snapshot; see VM_BACKEND below) with the capability plane ON (Capsule as
# PID 1, SwitchBoard running, all providers converged), run the selected
# Kyua suites unattended from the root serial-console login, collect the
# results over the serial console and on a raw results disk, and power off
# through Capsule.
#
# usage: vm-provider.sh STAGE_DIR WORK_DIR "suite1 suite2 ..." [TIMEOUT_S]
#
#   STAGE_DIR  NO_ROOT installworld+distribution+installkernel root (METALOG).
#              It is only READ: overlay files live in WORK_DIR and are fed to
#              makefs through mtree "contents=" (manifest mode).
#   WORK_DIR   new directory (must not exist); image, serial log, results.
#   suites     paths or program:case filters relative to /usr/tests, e.g. "usr.sbin/BSDTime
#              usr.sbin/switchboard".  Each must have a Kyuafile in the stage.
#   TIMEOUT_S  deadline for the whole run (default 10800), counted from image
#              creation.  The guest bounds its steps by it, less a reserve it
#              measures for a dump and the results export, so it reports a
#              blocked step and exports the results before the host stops
#              the guest at the deadline (docs/book/src/develop/testing.md).
#
# Environment: FATAL_LOR (yes; no lets the guest run on after a lock order
# reversal that matches no known-lor.txt entry, for a sweep that reads them
# all from the serial log, but the run still ends UNKNOWN_LOR and
# VM_NOT_CLEAN), CPUS (default 8), MEM_MB (8192; 12288 when the suites
#   include sys/posixshm: its largepage_* cases need a free aligned 1 GB
#   range, and an 8 GB guest has only four, which incidental cached pages
#   can occupy, so ENOMEM there is expected), PARALLELISM (kyua, default 1),
#   with sys/dq (or a program under it) in the suites, imgact_binmisc and
#   dtraceall are preloaded for them; with sys/mac_capability or its
#   issuer-decision probe programs, channel_contract_test, lib/libservice
#   or its service_ambient_test, sys/security/mac_abac or its
#   label_command_test, dtraceall; with sys/mac_capability or
#   its cap_exclusion_test, also filemon (all of sys gets all three); with
#   sys/kern or sys/kern/ptrace_sleep_test, fusefs (its presleep cases serve
#   one); with a kernel that does not compile them in (MINIMAL), ufs and
#   cryptodev from the stage,
#   ROOT_FS (ufs, the default, or zfs: a ZFS root pool for the suites that
#   require one, such as the Linux ptrace ones),
#   REQUIRE_UNITS (space-separated SwitchBoard labels that must be "running"
#   before tests start; default: the twelve core providers that
#   software-application-guest.sh requires), QEMU, QEMU_DATA (the QEMU
#   backend's emulator and firmware directory),
#   DRYRUN=1 (build and check the image, do not boot), LOADER_EXTRA (extra
#   loader.conf lines), SRC_IMAGE and PORTS_IMAGE (UFS images mounted
#   read-only at /usr/src and /usr/obj/5BSD-ports).
#   RACCT_TUNABLE_ZERO=1 boots with kern.racct.enable="0", the tunable 5BSD
#   ignores: the tier of mac_capability_accounting_racct_test, whose cases
#   skip with DEFERRED_RACCT_ZERO_TIER otherwise.
#   TEST_PKGDIR (default /usr/obj/5BSD-test-packages/All): the directory of
#   the pinned test-stage packages that every guest image carries under
#   /usr/local (tools/build/fuchsia/test-stage-packages: Python 3.12, python3
#   and python, pytest, py-dpkt and nist-kat for the suites that require
#   them), built from /usr/obj/5BSD-ports.  They are part of the guest test
#   stage only, never of base or a base package set; a run without every
#   pinned package refuses to start (TEST_PACKAGES_MISSING).
#   INIT_PATH (a guest path): the program the kernel starts as PID 1 (loader
#   init_path) in place of stock init (PLANE_OFF=1) or Capsule (plane on).
#   It must exec that program (/sbin/init or /sbin/capsule) with its
#   arguments once done, so the boot goes on as usual: a PID 1 fixture,
#   such as channel_inject_test's channel_inject_init (PLANE_OFF=1), whose
#   case pid1_system_route skips with DEFERRED_CHAN_PID1_BOOT in any other
#   boot, or service_reachability_test's prebind_init (plane on), whose case
#   prebind_lookup_answered skips with DEFERRED_SB_PREBIND_BOOT; run that
#   case alone in the fixture's boot (the program's other cases skip there).
#   ISOLATION_ENFORCE=1 retains production device isolation for deployment
#   checks; the default 0 permits raw-device provider test fixtures.
#   With PLANE_OFF=1 the default is 1 (the enforced tier, below), and the
#   guest gate checks the booted value either way.
#   SCRATCH_DISK (auto, 1 or 0; default auto): a blank 1 GB disk with the
#   serial kyua-scratch for storage_test:disk_import_and_binding, attached
#   when a suite is usr.sbin/capsule or narrower (see the block below).
#   SYSCTL_WRITE (space-separated sysctl names; default none): the image's
#   system.Sysctl policy lets every client write these names through the
#   provider (the policy matches prefixes: each name also covers the
#   subtree under it, so name leaves).  The plane reserves the provider's isolated names
#   (kern.maxfiles) for the provider, so a test that must change one asks
#   the provider; the shipped policy grants no client a write.  For
#   sys/kern/kern_descrip_test:kern_maxfiles__increase:
#   SYSCTL_WRITE=kern.maxfiles with
#   KYUA_VARS=test_suites.FreeBSD.allow_sysctl_side_effects=1.
#   STACK_TIER=1 requires the stack tier: KERNEL_TIER=test, PLANE_OFF=1, and in
#   the guest kern.mac_capability.test_issuer=1 with the boot not anchored.
#   A run that asks for it and does not get it fails (STACK_TIER_FAIL) rather
#   than counting every stack case as deferred.
#   TESTS_SRC_ROOTS (space-separated checkout paths; default none): every
#   ELF test program of the stage must come from one checkout; a deliberate
#   overlay lists every checkout its programs come from, the main one
#   included.  Otherwise the run stops with STALE_TESTS before the image is
#   built (check-stage-tests.py prints each TESTS_SRC_ROOT).  Scripts and
#   data under usr/tests (Kyuafiles, atf-sh programs, dq_suites.subr,
#   *.expected) record no source path and are not checked.
#   KERNEL_TIER (main or test; default main): the kernel tier of the run.
#   main is GENERIC, or any kernel without a test-kernel option; test is
#   GENERIC-TEST, and must be asked for: a stage whose kernel carries a
#   test-kernel option is refused unless KERNEL_TIER=test.
#   STAGE_SRC (default: this runner's tree): the source tree the stage was
#   built from; its sys/conf/test-options is the knob ledger the test-kernel
#   proof checks, so a dev control run by a branch's runner reads its own.
#   VM_BACKEND (qemu or bhyve; default bhyve where it can run): the
#   hypervisor.  bhyve needs /dev/vmmctl readable and writable by this user
#   (a member of group vmm in this login session), bhyve, bhyvectl, the UEFI
#   firmware, no comma in the paths its options name, and, on an AMD host,
#   a stage kernel with the hwpmc PerfMonV2 fix (FreeBSD 0efaebd5ab8; a
#   kernel without it panics at boot under this host's bhyve).  Without
#   VM_BACKEND the run uses bhyve when all of that holds and the run does
#   not need 57-bit addresses (NEED_LA57=1), and QEMU otherwise (owner
#   decision 2026-12-26; docs/book/src/develop/testing.md).  VM_BACKEND=qemu
#   always selects QEMU; VM_BACKEND=bhyve that cannot run stops the run.
#   The run header's VM_BACKEND_HOST line names the backend, why
#   (reason=default, bhyve-unusable, NEED_LA57 or VM_BACKEND) and whether
#   bhyve could run here (bhyve=usable or the reason it cannot); a run that
#   took the default also prints VM_BACKEND_DEFAULT with the reason in
#   words.  WORK_DIR/vm.backend records the backend.  Pairs: PAIR_BACKEND
#   (qemu or bhyve), given to both sides by the queue, stops a run whose
#   backend differs (PAIR_BACKEND_MISMATCH), so sides started together
#   agree without reading each other; PAIR_WITH
#   (the other side's work directory) compares with that run's recorded
#   backend (vm.backend; a run without the file and with a qemu.pid was
#   QEMU): at the start when it is recorded already (a mismatch stops the
#   run) and again after the run (a mismatch makes it not clean; a side not
#   started yet is left to the other side's own check).
#   Both backends boot the same image (an EFI system partition is the third
#   partition: bhyve's UEFI firmware loads loader.efi from it, QEMU's BIOS
#   gptboot or gptzfsboot; so the stage must have /boot/loader.efi, which
#   installworld installs on amd64) with the same vCPUs, memory, virtio
#   disks in the same order and serials, an unconnected virtio NIC and the
#   serial console in serial.log.  bhyve runs in monitor mode (-M: a guest
#   reboot boots the VM again with the same disk, as QEMU does, and the
#   kernel destroys the VM when bhyve exits or is killed; an unprivileged
#   user may create no other kind) with the RTC in UTC (-u: the guest clock
#   must agree with the host's RUN_DEADLINE), HLT and PAUSE exits (-H -P),
#   under the name kyua-SLOT-PID (the fair-slot.sh slot an ancestor holds,
#   or noslot, and this runner's pid), recorded in WORK_DIR/vm.name.  The
#   guest's root image is written (bhyve has no disk snapshot; the image is
#   the run's own).  BHYVE, BHYVECTL, BHYVE_UEFI (default
#   /usr/local/share/uefi-firmware/BHYVE_UEFI.fd), VMMCTL and VMM_DEVDIR
#   (/dev/vmmctl, /dev/vmm) name the tools, firmware and device paths; none
#   of the paths bhyve's options name may contain a comma.
#   BHYVE_NESTED_SVM (0 or 1; default 0): give a bhyve guest AMD SVM
#   (bhyve -o x86.nested_svm=true), so the guest's vmm(4) loads and the
#   tests/sys/vmm live cases can create VMs (without it, and under QEMU,
#   whose TCG SVM lacks NRIP save, vmm's load fails and they fail at
#   vm_create).  Off by default:
#   a 5BSD guest's vmm running its own guest under nested SVM takes a
#   general protection fault at its first VMRUN (svm_dr_enter_guest reads
#   MSR_DEBUGCTLMSR, which the host's vmm does not emulate; issue
#   2026-12-26-nested-svm-l1-debugctl-rdmsr-gp-panics-guest), which panics
#   the guest and ends the run; there is no automatic setting while that
#   issue is open.  1 on a host whose hw.vmm.svm.nested is not 1 stops the
#   run before the image build.  The header's BHYVE_NESTED_SVM line says
#   which and why, or that the setting was ignored under QEMU.
#   NEED_LA57=1: the run needs 57-bit user addresses (R-VMEM-style runs:
#   mac_capability_accounting_test:acct_vmem_overflow_refuses_nobody).  A
#   bhyve guest has them only on an LA57 host CPU and this runner does not
#   assume one, so NEED_LA57=1 runs QEMU (TCG -cpu max emulates them) and
#   refuses VM_BACKEND=bhyve.  Without LA57 that case skips with
#   DEFERRED_LA57_TIER, counted as not a pass.
#
# Mandatory options.  Before any tier, release/scripts/check-mandatory-kernel.sh
# reads every kernel under the stage's boot directory and the run is refused
# when one lacks an option of sys/conf/mandatory-options (AUDIT,
# CAPABILITY_MODE, CAPABILITIES, RACCT, RCTL).
#
# Kernel tier.  The main tiers (plane on, PLANE_OFF=1, ISOLATION_ENFORCE=1)
# boot a kernel without any option of the test-kernel option ledger
# (sys/conf/test-options); the knob tier boots GENERIC-TEST.  Which one a
# run had is proved, not taken from a name.  On the host,
# release/scripts/check-test-kernel.sh reads the stage's boot/kernel (a
# refusal means a test kernel) and its whole boot directory (which must
# agree), and the kernel file's SHA-256 and version string are recorded.  In
# the guest, the booted kern.bootfile must have that hash, kern.version must
# be that version, and the ledger's knobs for live options must exist
# exactly on a test kernel.  TEST_KERNEL=yes|no is printed only when all
# agree, and the run is not clean otherwise.  The guest writes the proof,
# every knob's value, the plane state and the MAC policy modules kldstat
# lists to tier.txt in the results, and appends the knobs again after the
# suites.
#
# Two tiers run tests/sys/mac_capability (docs/book/src/develop/testing.md):
# the plane-on run, where its isolation denial cases skip because the policy
# only traces denials, and the enforced tier, PLANE_OFF=1 (enforce=1), which
# runs them.  The second is an addition to the plane-on run, not a substitute.
#
# Why not /etc/rc.local: under Capsule, SwitchBoard runs /etc/rc as a oneshot
# under a temporary boot grant and launches the native capability units only
# after rc exits (usr.sbin/switchboard/startup.c run_rc_bootstrap).  A test
# started from rc.local would run before the plane converges and with rc's
# grant.  The supported unattended hook -- used by the software-authority
# rig (prepare-root.py / stage-vm.py / run-vm.py) -- is an autologin getty on
# ttyu0 whose root .profile runs the script, ending in `capsulectl poweroff`.
#
# v2: Capsule claims /dev/mac_capability through mac_capability_isolation at
# plane start (usr.sbin/capsule/mac_capability_claims.c), and the claim denies
# open(2) and stat(2) to every other process, root included.  The provider
# tests open the device to build their own channel, so the image boots with
# kern.mac_capability_isolation.enforce=0 (boot-only test mode; ownership
# denials stay enforced -- docs/book/src/operations/boot-knobs.md).  The gate
# checks that the tunable took effect and that root can open the device.
# Suites that start a test-local Capsule (capd_start_stack/capd_launch_capsule)
# still skip here by design: they need a guest with no Capsule running.
set -eu

usage() { sed -n '7,/^set -eu/p' "$0" | sed -e '/^set -eu/d' -e 's/^# \{0,1\}//' >&2; exit 64; }
die() { echo "vm-provider: $*" >&2; exit 2; }
[ $# -ge 3 ] && [ $# -le 4 ] || usage
stage=$1 work=$2 suites=$3 timeout=${4:-10800}
# First runnable emulator (the QEMU backend): $QEMU, the local build
# carrying the X86Access page-straddle fix (emulators/qemu
# patch-target_i386_tcg_access.c; unpatched TCG QEMU 11.1.2 corrupts guest
# memory), then the installed port.
qemu=
for q in ${QEMU:-} /usr/obj/5bsd-qemu-fstt/qemu-system-x86_64-fstt-fixed \
    /usr/local/bin/qemu-system-x86_64; do
	if "$q" --version >/dev/null 2>&1; then qemu=$q; break; fi
done
qemu_data=${QEMU_DATA:-/usr/local/share/qemu}
kyua_vars=${KYUA_VARS:-}
# PLANE_OFF=1: boot with capability_plane="NO" (stock init; the "VM, plane off"
# tier) for raw kernel-service suites.  EXTRA_SCRIPT: a host shell script run
# as root in the guest before Kyua; its output is captured in the results.
# It runs as a step ("extra"): bounded by the run deadline, and processes it
# leaves behind when it exits are named (PHASE_STEP_LEFTOVER) and killed.
# RUN_DEADLINE (absolute epoch seconds) and PHASE_RESERVE (seconds reserved
# for the provider expiry dump/export) are passed to each step, including
# EXTRA_SCRIPT. They are a snapshot, not a promise of available wall time;
# the guest clock must agree with the host and the measured reserve can vary.
# EXTRA_DIR: a host directory whose regular files are installed executable in
# the guest under /root/vm-extra.d (for example legacy latency benches).
# SHUTDOWN_SCRIPT: a host shell script run as root in the guest after the
#   results are exported, in place of the standard poweroff, for tests of a
#   shutdown path (a reboot(2) without the world stop, for example).  It is
#   the shutdown, not a step: no deadline but the run's own.  It must print
#   a line SHUTDOWN_SCRIPT_PASS once its own checks pass and then power the
#   guest off itself; if it returns, the standard poweroff follows and the
#   run is not clean.  A kernel that hangs in the shutdown ends at the run
#   deadline, not clean.
# REROOT=1 (with PLANE_OFF=1, KERNEL_TIER=test and EXTRA_SCRIPT): the reroot
#   stage.  The extra script runs twice, with VM_REROOT=before on the plane-off
#   boot and, once it exits 0, the guest reroots into Capsule as PID 1 with
#   the plane on (kenv -u capability_plane; kenv init_path=/sbin/capsule;
#   reboot -r) and runs it again with VM_REROOT=after, then the suites.  Both
#   runs must exit 0.  Otherwise VM_REROOT=none.
# SINGLE_USER_SHELL (a guest path): the run expects PID 1 to enter single-user
#   once (for example the extra script refusing a restart).  The serial port
#   becomes a QEMU socket chardev that still logs to serial.log (bhyve's
#   console always reads the named pipe console.fifo), "entering
#   recovery" and the single-user shell prompt are no longer fatal, and the
#   monitor answers that prompt once with this path (printable ASCII only),
#   typed one byte per echo, which runs as the
#   single-user shell; its exit returns the guest to multi-user.  A second
#   prompt stops the run.  The run is clean only if the prompt was answered
#   and that shell printed a line SINGLE_USER_SHELL_PASS (its own checks).
# SINGLE_USER_PASSWORDS (with SINGLE_USER_SHELL; space-separated printable
#   ASCII words): the single-user root password prompts ("Password:", echo
#   off) are answered with these words in order, one per prompt, before the
#   shell prompt, for example a wrong one and then the right one (Capsule
#   asks for the password after a failed boot).  A prompt after the last
#   word stops the run; the run is clean only if every word was sent.
plane_off=${PLANE_OFF:-0}
case "$plane_off" in 0|1) ;; *) echo "PLANE_OFF must be 0 or 1" >&2; exit 64;; esac
# No Capsule claims the device with the plane off, so that tier enforces the
# isolation policy unless told otherwise: its isolation suites need it.
if [ "$plane_off" = 1 ]; then
	isolation=${ISOLATION_ENFORCE:-1}
else
	isolation=${ISOLATION_ENFORCE:-0}
fi
case "$isolation" in 0|1) ;; *) echo "ISOLATION_ENFORCE must be 0 or 1" >&2; exit 64;; esac
extra_script=${EXTRA_SCRIPT:-}
[ -z "$extra_script" ] || [ -f "$extra_script" ] || die "no such EXTRA_SCRIPT: $extra_script"
extra_dir=${EXTRA_DIR:-}
[ -z "$extra_dir" ] || [ -d "$extra_dir" ] || die "no such EXTRA_DIR: $extra_dir"
# --- extra files (tests/vm-provider-extra-files.sh runs this block)
# Checked here: the manifest is written in a subshell, where die() would end
# only the manifest.  Package names have "," "+" and "~".
if [ -n "$extra_dir" ]; then
	for f in "$extra_dir"/*; do
		[ -f "$f" ] || continue
		case ${f##*/} in *[!A-Za-z0-9_.,+~-]*) die "EXTRA_DIR file name: ${f##*/}";; esac
	done
fi
# --- end of the extra files
shutdown_script=${SHUTDOWN_SCRIPT:-}
[ -z "$shutdown_script" ] || [ -f "$shutdown_script" ] || die "no such SHUTDOWN_SCRIPT: $shutdown_script"
# --- reroot request (tests/vm-provider-reroot.sh runs this block)
reroot=${REROOT:-0}
case $reroot in 0|1) ;; *) die "REROOT must be 0 or 1";; esac
[ "$reroot" = 0 ] ||
    { [ "$plane_off" = 1 ] && [ "${KERNEL_TIER:-main}" = test ] &&
      [ -n "$extra_script" ] && [ "${STACK_TIER:-0}" = 0 ]; } ||
    die "REROOT=1 needs PLANE_OFF=1, KERNEL_TIER=test and EXTRA_SCRIPT, without STACK_TIER=1"
# --- end of the reroot request
# LINUX_COMPAT_DIR: a host directory holding compat/linux/... (test data, e.g.
# the overlay staged by stage-linux-compat.sh); its tree is installed under
# /compat/linux with its symlinks and modes, and linprocfs and linsysfs are
# mounted at /compat/linux/proc and /compat/linux/sys.  The plane refuses a
# late kldload, so pass linux64_load, linprocfs_load and linsysfs_load in
# LOADER_EXTRA as well.
# SRC_IMAGE: a host UFS image of a source tree (for example makefs of a git
# archive), attached read-only as a third disk and mounted read-only at
# /usr/src, for suites that read the tree (usr.sbin/bsd-build).  The image
# is test data and is never written; without it the guest has no source tree.
# With it the guest is a build host, so the image also gets the empty standard
# object root build-bsd(8) writes to, /usr/obj/usr/src and its repo
# directory (the bsd_build_test cases that run build-bsd there skip without
# them).
src_image=${SRC_IMAGE:-}
if [ -n "$src_image" ]; then
	# die is defined further down.
	case $src_image in
	/*,*|[!/]*) echo "SRC_IMAGE must be an absolute path without a comma" >&2; exit 64;;
	esac
	[ -f "$src_image" ] || { echo "no such SRC_IMAGE: $src_image" >&2; exit 64; }
fi
# PORTS_IMAGE: likewise a UFS image of a ports tree, mounted read-only at
# /usr/obj/5BSD-ports (build-bsd's default ports checkout).  It follows the source
# image in disk order, so it requires SRC_IMAGE.
ports_image=${PORTS_IMAGE:-}
if [ -n "$ports_image" ]; then
	[ -n "$src_image" ] || { echo "PORTS_IMAGE requires SRC_IMAGE" >&2; exit 64; }
	case $ports_image in
	/*,*|[!/]*) echo "PORTS_IMAGE must be an absolute path without a comma" >&2; exit 64;;
	esac
	[ -f "$ports_image" ] || { echo "no such PORTS_IMAGE: $ports_image" >&2; exit 64; }
fi
linux_compat_dir=${LINUX_COMPAT_DIR:-}
if [ -n "$linux_compat_dir" ]; then
	[ -d "$linux_compat_dir/compat/linux" ] ||
	    die "LINUX_COMPAT_DIR has no compat/linux: $linux_compat_dir"
	linux_compat_dir=$(cd "$linux_compat_dir" && pwd)
	# Checked here, not in the manifest pipeline, where die cannot stop us.
	bad=$(cd "$linux_compat_dir" && find compat/linux -print | grep -v '^[A-Za-z0-9_./+-]*$' || true)
	[ -z "$bad" ] || die "LINUX_COMPAT_DIR has unsupported path names: $bad"
fi
case " $suites " in
*" sys/posixshm"*) mem_default=12288 ;;
*) mem_default=8192 ;;
esac
# The modules the dq suites need that nothing else preloads: the plane
# refuses a late kldload, and those suites fail (never skip) without
# them.  imgact_binmisc for dq_resolve_test's binmisc row, dtraceall for
# dq_dtrace_test and dq_socket_test's probes, and for the issuer-decision
# probe in authority_issuer_probe_test and authority_test_issuer_anchor_test,
# and for the sched:::sleep waits of service_ambient_test's signal cases,
# channel_contract_test's sleep waits and probe counts, and mac_abac
# label_command_test's sleep waits.  LOADER_EXTRA still carries
# the Linux modules, mac_test_hooks and the rest of the recipe (DQ chapter
# of the book, section 17); a module named twice is loaded once.
# cap_exclusion_test's T1 cases need fasttrap (in dtraceall) and filemon;
# they declare require.kmods, so a guest without them is KMOD_SKIPPED,
# not clean.  The lists add up: a run of sys/dq and sys/mac_capability
# programs gets every module either needs.
dq_loader=
dq_loader_add() {
	dq_loader="${dq_loader:+$dq_loader
}$1"
}
case " $suites " in
*" sys "*|*" sys/dq "*|*" sys/dq/"*)
	dq_loader_add 'imgact_binmisc_load="YES"' ;;
esac
case " $suites " in
*" sys "*|*" sys/dq "*|*" sys/dq/"*|*" sys/mac_capability "*|\
*" sys/mac_capability/authority_issuer_probe_test"*|\
*" sys/mac_capability/authority_test_issuer_anchor_test"*|\
*" sys/mac_capability/cap_exclusion_test"*|\
*" sys/mac_capability/channel_contract_test"*|\
*" lib/libservice "*|*" lib/libservice/service_ambient_test"*|\
*" lib/libservice/session_wait_test"*|\
*" sys/security "*|*" sys/security/mac_abac "*|\
*" sys/security/mac_abac/label_command_test"*)
	dq_loader_add 'dtraceall_load="YES"' ;;
esac
case " $suites " in
*" sys "*|*" sys/mac_capability "*|*" sys/mac_capability/cap_exclusion_test"*)
	dq_loader_add 'filemon_load="YES"' ;;
esac
# mac_do loads at boot only (mac_do(4)).  Its suites declare require.kmods;
# with its default rules (none) it grants nothing to anyone else.
# sys/mac_capability runs keep their environment: the node case that needs
# mac_do lives in sys/mac (mac_do_node_test).
case " $suites " in
*" sys "*|*" sys/mac "*|*" sys/mac/do"*|*" sys/mac/mac_do_lifecycle_test"*|\
*" sys/mac/mac_do_node_test"*)
	dq_loader_add 'mac_do_load="YES"' ;;
esac
# end of dq_loader
# ptrace_sleep_test's presleep cases hold a lookup in a fusefs file system
# they serve; the plane refuses a late kldload of fusefs.
case " $suites " in
*" sys/kern "*|*" sys/kern/ptrace_sleep_test"*)
	dq_loader="${dq_loader:+$dq_loader
}fusefs_load=\"YES\"" ;;
esac
# SCRATCH_DISK (auto, 1 or 0; default auto): a blank 1 GB disk attached last,
# with the serial kyua-scratch, for the one case that destroys a disk,
# usr.sbin/capsule/storage_test:disk_import_and_binding.  The guest writes its
# device name to that case's scratch-device input, and the case refuses a disk
# whose ident is not kyua-scratch.  auto attaches it when a suite is
# usr.sbin/capsule, the program or the case (a wider selection such as
# usr.sbin gets no disk and the case skips as DEFERRED_GUEST_SETUP unless
# SCRATCH_DISK=1); zfs is then preloaded too (the plane refuses a late
# kldload).
scratch_disk=${SCRATCH_DISK:-auto}
case "$scratch_disk" in
auto)
	scratch_disk=0
	for s in $suites; do
		case "usr.sbin/capsule/storage_test:disk_import_and_binding" in
		"${s%/}"|"${s%/}"/*|"${s%/}":*)
			case "${s%/}" in
			usr.sbin/capsule*) scratch_disk=1 ;;
			esac ;;
		esac
	done ;;
0|1) ;;
*) echo "SCRATCH_DISK must be auto, 0 or 1" >&2; exit 64;;
esac
if [ "$scratch_disk" = 1 ]; then
	case "$dq_loader" in
	*zfs_load*) ;;
	*) dq_loader="${dq_loader:+$dq_loader
}zfs_load=\"YES\"" ;;
	esac
fi
cpus=${CPUS:-4} mem=${MEM_MB:-$mem_default} par=${PARALLELISM:-1}
root_fs=${ROOT_FS:-ufs}
# ROOT_SIZE: the guest root filesystem (makefs -s; default 8g).  Long
# bsd-build runs with python and the source and ports images fill 8g.  The
# guest reports ROOT_DF before and after the suites.
root_size=${ROOT_SIZE:-8g}
case $root_size in [1-9]g|[1-9][0-9]g) ;; *) echo "ROOT_SIZE must be 1g to 99g" >&2; exit 64;; esac
case "$root_fs" in ufs|zfs) ;; *) echo "ROOT_FS must be ufs or zfs" >&2; exit 64;; esac
units=${REQUIRE_UNITS:-system.Log/bsdlog system.Network/bsdnetwork system.Trace/bsdtrace system.Filesystem/bsdfilesystem system.Audit/bsdaudit system.Time/bsdtime system.SystemExtension/bsdextension system.Notify/bsdnotify system.Device/bsddevice system.Power/bsdpower system.Sysctl/bsdsysctl system.Crypto/bsdcrypto}

isnum() { case $1 in ''|*[!0-9]*) return 1;; esac; [ "$1" -gt 0 ]; }
[ -z "${GATE_TIMEOUT:-}" ] ||
    die "GATE_TIMEOUT is gone: the gate waits on events, bounded by the run deadline"
for n in "$timeout" "$cpus" "$mem" "$par"; do isnum "$n" || die "not a positive integer: $n"; done
case $suites in *[!A-Za-z0-9_./:\ -]*|'') die "suite list may only contain [A-Za-z0-9_./:-] and spaces";; esac
case $units in *[!A-Za-z0-9_./\ -]*) die "REQUIRE_UNITS has unexpected characters";; esac
case $kyua_vars in *[!A-Za-z0-9_.=\ -]*) die "KYUA_VARS has unexpected characters";; esac
sysctl_write=${SYSCTL_WRITE:-}
case $sysctl_write in *[!A-Za-z0-9_.\ ]*) die "SYSCTL_WRITE has unexpected characters";; esac
tests_src_roots=${TESTS_SRC_ROOTS:-}
case $tests_src_roots in *[!A-Za-z0-9_./+\ -]*) die "TESTS_SRC_ROOTS has unexpected characters";; esac
sysctl_conf=Capabilities/System/Sysctl.cap/Units/bsdsysctl.unit/Config/sysctl.conf

stage=$(cd "$stage" 2>/dev/null && pwd) || die "no stage dir"
[ -f "$stage/METALOG" ] || die "no METALOG in $stage (not a NO_ROOT stage)"
# makefs does not infer root permissions from the staging directory. Losing
# the "." record produces a root that unprivileged services cannot traverse;
# fexecve then fails loading the interpreter after replacing the old vmspace.
awk '
    ($1 == "." || $1 == "./") && !seen++ {
        for (i = 2; i <= NF; i++) {
            if ($i == "type=dir") directory = 1;
            if ($i ~ /^mode=0*[0-7]+$/ && $i ~ /[1357]$/) searchable = 1;
        }
    }
    END { exit !(seen && directory && searchable) }
' "$stage/METALOG" || die "METALOG must explicitly describe a searchable root directory (mode=0755)"
for f in sbin/capsule boot/kernel/kernel boot/pmbr boot/gptboot boot/loader.efi usr/bin/kyua usr/tests/Kyuafile; do
	[ -e "$stage/$f" ] || die "stage lacks /$f"
done
[ -L "$stage/usr/sbin/capsulectl" ] || [ -x "$stage/usr/sbin/capsulectl" ] || die "stage lacks /usr/sbin/capsulectl"
grep -q '^\./Capabilities/Run ' "$stage/METALOG" || die "METALOG has no ./Capabilities/Run"
grep -qE '^\./etc/rc( |$)' "$stage/METALOG" || die "/etc/rc not in METALOG: stage skipped 'make distribution'"
for s in $suites; do
	case $s in -*|/*|*..*) die "suite must be relative to /usr/tests without '..' or a leading '-': $s";; esac
	program=${s%%:*}
	case $s in
	*:*)
		case_name=${s#*:}
		case $case_name in ''|*[!A-Za-z0-9_]*) die "invalid test case name: $s";; esac
		[ -n "$program" ] && [ -f "$stage/usr/tests/$program" ] &&
		    [ -x "$stage/usr/tests/$program" ] || die "no such test program in stage: $s"
		;;
	*)
		[ -f "$stage/usr/tests/$program/Kyuafile" ] ||
		    { [ -f "$stage/usr/tests/$program" ] && [ -x "$stage/usr/tests/$program" ]; } ||
		    die "no such suite in stage: $s"
		;;
	esac
done
# Pinned test-stage packages (above): each NAME-VERSION in
# test-stage-packages must be TEST_PKGDIR/NAME-VERSION.pkg.
test_pkgdir=${TEST_PKGDIR:-/usr/obj/5BSD-test-packages/All}
test_pkglist=$(sed -e 's/#.*//' "$(dirname "$0")/test-stage-packages" | awk 'NF { print $1 ":" $2 }')
[ -n "$test_pkglist" ] || die "test-stage-packages lists no package"
test_pkgs=
for e in $test_pkglist; do
	p=${e%%:*} sum=${e#*:}
	case $p in *[!A-Za-z0-9_.,+-]*) die "test-stage-packages: bad name $p";; esac
	[ -f "$test_pkgdir/$p.pkg" ] ||
	    die "TEST_PACKAGES_MISSING: $test_pkgdir/$p.pkg (build the pinned test-stage packages: docs/book/src/develop/testing.md)"
	[ "$(sha256 -q "$test_pkgdir/$p.pkg")" = "$sum" ] ||
	    die "TEST_PACKAGES_MISMATCH: $test_pkgdir/$p.pkg is not the pinned build (sha256 in test-stage-packages)"
	test_pkgs="$test_pkgs $p"
done
test_pkgdir=$(cd "$test_pkgdir" && pwd)
# Every ELF test program of the stage must come from one checkout (or from
# the checkouts TESTS_SRC_ROOTS names): a stage copied forward with only
# some test directories reinstalled runs another branch's tests under the
# oracles (check-stage-tests.py; 5bsd-issues
# 2026-11-18-guest-stage-stale-tests-sys-file-binaries.md).  Scripts and
# data files are not checked.
set --
for r in $tests_src_roots; do set -- "$@" --allow "$r"; done
st=0; python3.12 -I "$(dirname "$0")/check-stage-tests.py" "$stage" "$@" || st=$?
case $st in
0)	;;
3)	die "STALE_TESTS: the stage's ELF test programs are not from one checkout (see above)" ;;
*)	die "check-stage-tests.py could not check the stage (exit $st)" ;;
esac
# --- backend selection (tests/vm-provider-bhyve.sh runs this block)
# VM_BACKEND, NEED_LA57, PAIR_BACKEND and PAIR_WITH (header).  bhyve can
# run when the vmm(4) control device is readable and writable by this user
# (eaccess: group vmm counts only in a login session started after the
# membership), bhyve, bhyvectl and the UEFI firmware exist and no path its
# options name has a comma.  Without VM_BACKEND, bhyve is the default where
# it can run and the run does not need LA57; otherwise QEMU, and
# backend_note says why (VM_BACKEND_DEFAULT line).
need_la57=${NEED_LA57:-0}
case $need_la57 in 0|1) ;; *) die "NEED_LA57 must be 0 or 1";; esac
bhyve=${BHYVE:-/usr/sbin/bhyve} bhyvectl=${BHYVECTL:-/usr/sbin/bhyvectl}
bhyve_uefi=${BHYVE_UEFI:-/usr/local/share/uefi-firmware/BHYVE_UEFI.fd}
vmmctl=${VMMCTL:-/dev/vmmctl} vmm_devdir=${VMM_DEVDIR:-/dev/vmm}
bhyve_why=
if [ ! -e "$vmmctl" ]; then
	bhyve_why="no $vmmctl (vmm(4) is not loaded)"
elif [ ! -r "$vmmctl" ] || [ ! -w "$vmmctl" ]; then
	bhyve_why="$vmmctl is not readable and writable by this user (not in group vmm in this login session)"
elif [ ! -x "$bhyve" ]; then
	bhyve_why="no executable $bhyve"
elif [ ! -x "$bhyvectl" ]; then
	bhyve_why="no executable $bhyvectl"
elif [ ! -f "$bhyve_uefi" ]; then
	bhyve_why="no UEFI firmware $bhyve_uefi (edk2-bhyve; BHYVE_UEFI)"
else
	# The work directory as the path checks will see it (made absolute
	# below); SRC_IMAGE and PORTS_IMAGE refuse a comma themselves.
	case $work in /*) _bw=$work ;; *) _bw=$(pwd)/$work ;; esac
	for _o in "$_bw" "$bhyve_uefi"; do
		case $_o in *,*) bhyve_why="a path in bhyve's options has a comma: $_o"; break ;; esac
	done
fi
# A stage kernel without the hwpmc PerfMonV2 fix (FreeBSD 0efaebd5ab8,
# 5BSD c242e5ae8d2) panics at boot in amd_pcpu_init under bhyve on an AMD
# host whose vmm passes CPUID leaf 0x80000022 through (any host kernel
# without FreeBSD 8fb539b081d, 5BSD 8c49f87238a; issue
# 2026-12-24-hwpmc-amd-perfmon-v2-gp-under-bhyve.md).  The marker is in the
# binary: the fix renamed hwpmc's "PerfMonV2 EVSEL read failed" message to
# "PerfMonV2 MSR read failed", so a kernel or hwpmc.ko with the old text has
# the PerfMonV2 path without the fix (one with neither text has no PerfMonV2
# path).  hw.vmm.svm.* exists only on an AMD (SVM) host.  Remove this check
# once no host runs a vmm without 8fb539b081d.
if [ -z "$bhyve_why" ] && ${SYSCTL:-sysctl} -n hw.vmm.svm.features > /dev/null 2>&1; then
	for _k in "$stage/boot/kernel/kernel" "$stage/boot/kernel/hwpmc.ko"; do
		[ -f "$_k" ] || continue
		if grep -q -a -F 'hwpmc: AMD PerfMonV2 EVSEL read failed' "$_k"; then
			bhyve_why="the stage's ${_k##*/} lacks the hwpmc PerfMonV2 fix (FreeBSD 0efaebd5ab8): under bhyve on this AMD host it panics at boot in amd_pcpu_init"
			break
		fi
	done
fi
backend_note=
case ${VM_BACKEND:-} in
'')
	if [ "$need_la57" = 1 ]; then
		vm_backend=qemu backend_reason=NEED_LA57
		backend_note="qemu: NEED_LA57=1 (this runner gives a bhyve guest no 57-bit addresses)"
	elif [ -n "$bhyve_why" ]; then
		vm_backend=qemu backend_reason=bhyve-unusable
		backend_note="qemu: bhyve cannot run here: $bhyve_why"
	else
		vm_backend=bhyve backend_reason=default
		backend_note="bhyve: usable here (VM_BACKEND=qemu selects QEMU)"
	fi ;;
bhyve)
	[ "$need_la57" = 0 ] ||
	    die "VM_BACKEND=bhyve with NEED_LA57=1: this runner gives a bhyve guest no 57-bit addresses; use VM_BACKEND=qemu"
	[ -z "$bhyve_why" ] || die "VM_BACKEND=bhyve: $bhyve_why"
	vm_backend=bhyve backend_reason=VM_BACKEND ;;
qemu)	vm_backend=qemu backend_reason=VM_BACKEND ;;
*)	die "VM_BACKEND must be qemu or bhyve" ;;
esac
bhyve_state=${bhyve_why:-usable}
# Nested SVM for a bhyve guest (BHYVE_NESTED_SVM, header; off by default).
# 1 needs the host's vmm to permit it (hw.vmm.svm.nested reads 1; the sysctl
# exists only on an SVM host), checked here so the run stops before the
# image build instead of at bhyve's start.  There is no automatic setting
# while the DEBUGCTL issue below is open: on this host it would turn nested
# SVM on for every run and panic any guest that runs a VM.
case ${BHYVE_NESTED_SVM:-0} in
0|1)	bhyve_nested_svm=${BHYVE_NESTED_SVM:-0}
	if [ -n "${BHYVE_NESTED_SVM:-}" ]; then
		nested_svm_why="BHYVE_NESTED_SVM=$BHYVE_NESTED_SVM"
	else
		nested_svm_why="off by default (BHYVE_NESTED_SVM=1 turns it on)"
	fi ;;
*)	die "BHYVE_NESTED_SVM must be 0 or 1" ;;
esac
if [ "$vm_backend" = bhyve ] && [ "$bhyve_nested_svm" = 1 ] &&
    [ "$(${SYSCTL:-sysctl} -n hw.vmm.svm.nested 2> /dev/null)" != 1 ]; then
	die "BHYVE_NESTED_SVM=1: the host's vmm permits no nested SVM (hw.vmm.svm.nested is not 1, or not an AMD host)"
fi
# Pairs run on one backend: the one both sides declare (PAIR_BACKEND), and
# the other side's, when it has recorded it already (PAIR_WITH; checked
# again after the run, pair_check).
case ${PAIR_BACKEND:-} in
''|qemu|bhyve) ;;
*) die "PAIR_BACKEND must be qemu or bhyve" ;;
esac
[ -z "${PAIR_BACKEND:-}" ] || [ "$PAIR_BACKEND" = "$vm_backend" ] ||
    die "PAIR_BACKEND_MISMATCH: this run would use $vm_backend, its pair declares $PAIR_BACKEND"
# pair_check: the other side's recorded backend (pair_backend; empty when
# it has not started), and whether it differs from this run's.
pair_check() {
	pair_backend=
	if [ -f "$PAIR_WITH/vm.backend" ]; then
		pair_backend=$(cat "$PAIR_WITH/vm.backend")
	elif [ -f "$PAIR_WITH/qemu.pid" ]; then
		pair_backend=qemu
	fi
	[ -z "$pair_backend" ] || [ "$pair_backend" = "$vm_backend" ]
}
if [ -n "${PAIR_WITH:-}" ] && ! pair_check; then
	die "PAIR_BACKEND_MISMATCH: this run would use $vm_backend, its pair $PAIR_WITH ran on $pair_backend"
fi
# --- end of the backend selection
if [ "$vm_backend" = qemu ]; then
	[ -n "$qemu" ] || die "no runnable QEMU (set QEMU=)"
	echo "qemu: $qemu ($("$qemu" --version | head -n 1))"
	[ -d "$qemu_data" ] || die "no QEMU firmware dir $qemu_data"
fi
[ ! -e "$work" ] || die "work dir exists: $work"
mkdir -p "$work"
work=$(cd "$work" && pwd)
# --- path checks (tests/vm-provider-bhyve.sh runs this block)
case $vm_backend in
qemu)	[ ${#work} -le 80 ] || die "work path too long for the QMP UNIX socket: $work" ;;
bhyve)	# bhyve's option strings separate fields with commas.
	for _o in "$work" "$bhyve_uefi" "$src_image" "$ports_image"; do
		case $_o in *,*) die "a path in bhyve's options has a comma: $_o";; esac
	done ;;
esac
# --- end of the path checks
# --- vm name (tests/vm-provider-bhyve.sh runs this block)
# The bhyve VM's name: kyua-SLOT-PID, unique among live runners (the pid)
# and naming the guest slot (fair-slot.sh writes the holder's pid to
# DIR/slotN/pid; the first ancestor of this runner that holds one), or
# noslot.  A VM of that name that exists already stops the run.
vm_slot() {
	_p=$$
	while [ -n "$_p" ] && [ "$_p" -gt 1 ]; do
		for _s in "${GUEST_SLOTS:-/usr/obj/dq-guest-slots}"/slot*; do
			[ "$(cat "$_s/pid" 2> /dev/null)" = "$_p" ] && { echo "${_s##*/}"; return 0; }
		done
		_p=$(ps -o ppid= -p "$_p" 2> /dev/null | tr -d ' ')
	done
	echo noslot
}
vm_name=
if [ "$vm_backend" = bhyve ]; then
	vm_name=kyua-$(vm_slot)-$$
	[ ! -e "$vmm_devdir/$vm_name" ] || die "a VM named $vm_name exists already"
	echo "$vm_name" > "$work/vm.name"
	echo "bhyve: $bhyve firmware: $bhyve_uefi"
fi
echo "$vm_backend" > "$work/vm.backend"
echo "VM_BACKEND_HOST: backend=$vm_backend${vm_name:+ vm=$vm_name} cpus=$cpus mem_mb=$mem reason=$backend_reason bhyve=$bhyve_state"
[ -z "$backend_note" ] || echo "VM_BACKEND_DEFAULT: $backend_note"
if [ "$vm_backend" = bhyve ]; then
	echo "BHYVE_NESTED_SVM: $bhyve_nested_svm ($nested_svm_why)"
elif [ -n "${BHYVE_NESTED_SVM:-}" ]; then
	echo "BHYVE_NESTED_SVM: ignored (backend qemu)"
fi
# --- end of the vm name

# ------------------------------------------------------------ kernel tier ---
# The binary check of the source tree this runner belongs to, run twice: on
# the stage's boot/kernel (the kernel and its modules, which decide the
# tier) and on the whole boot directory (which must agree).  Exit 0, no
# test-kernel option; 1 with "was built with options X", a test kernel;
# anything else is a check that read nothing, and the run stops.
# --- kernel tier, host side (tests/vm-provider-test-kernel-proof.sh runs this block)
kernel_tier=${KERNEL_TIER:-main}
stack_tier_request=${STACK_TIER:-0}
case $stack_tier_request in 0|1) ;; *) die "STACK_TIER must be 0 or 1";; esac
[ "$stack_tier_request" = 0 ] ||
    { [ "$kernel_tier" = test ] && [ "${PLANE_OFF:-0}" = 1 ]; } ||
    die "STACK_TIER=1 needs KERNEL_TIER=test and PLANE_OFF=1"
case $kernel_tier in main|test) ;; *) die "KERNEL_TIER must be main or test";; esac
src_root=$(cd "$(dirname "$0")/../../.." && pwd)
tk_check=$src_root/release/scripts/check-test-kernel.sh
# STAGE_SRC: the source tree the stage was built from, when it is not this
# runner's (a dev control run by a branch's runner): its ledger names the
# knobs that stage's test kernel has, so a branch's new knobs do not make a
# control's test-kernel proof inconsistent.
tk_ledger=${STAGE_SRC:-$src_root}/sys/conf/test-options
[ -f "$tk_check" ] && [ -f "$tk_ledger" ] ||
    die "no release/scripts/check-test-kernel.sh in $src_root or sys/conf/test-options in ${STAGE_SRC:-$src_root}"
# tk_run mode path name: sets tk_found (yes or no) and tk_option.
tk_run() {
	tk_status=0
	sh "$tk_check" -l "$tk_ledger" "$1" "$2" > "$work/test-kernel-check-$3.out" \
	    2> "$work/test-kernel-check-$3.err" || tk_status=$?
	case $tk_status in
	0)	tk_found=no tk_option=none ;;
	1)	tk_option=$(sed -n 's/.* was built with options \([A-Z0-9_]*\), a test-kernel option$/\1/p' \
		    "$work/test-kernel-check-$3.err" | head -n 1)
		[ -n "$tk_option" ] || { cat "$work/test-kernel-check-$3.err" >&2
		    die "the test-kernel check could not read the stage's $3"; }
		tk_found=yes ;;
	*)	cat "$work/test-kernel-check-$3.err" >&2
		die "the test-kernel check of the stage's $3 failed (exit $tk_status)" ;;
	esac
}
tk_run -o "$stage/boot/kernel" kernel
test_kernel_host=$tk_found test_option=$tk_option
tk_run -d "$stage" boot
[ "$tk_found" = "$test_kernel_host" ] ||
    die "the stage's boot directory (test option: $tk_option) disagrees with its boot/kernel (test option: $test_option)"
kernel_sha256=$(sha256 -q "$stage/boot/kernel/kernel") || die "cannot hash the stage's kernel"
kernel_version=$(strings -a "$stage/boot/kernel/kernel" |
    sed -n 's/^@(#)\(5BSD [0-9][^ ]* #[0-9][0-9]* .*\)$/\1/p' | head -n 1)
case $kernel_version in
''|*[!A-Za-z0-9\ .:#_/+-]*) die "cannot read the version string of the stage's kernel";;
esac
test_knobs=$(sh "$tk_check" -l "$tk_ledger" -L |
    awk -F '|' '$2 == "live" && $6 != "-" { gsub(",", " ", $6); printf "%s ", $6 }')
case $test_knobs in *[!a-z0-9_.\ ]*) die "unexpected knob names in the ledger";; esac
echo "TEST_KERNEL_HOST: binary-check=$test_kernel_host option=$test_option kernel-sha256=$kernel_sha256"
# Every tier: the stage's kernels carry every option of
# sys/conf/mandatory-options (a separate check from the test-kernel one).
mk_check=$src_root/release/scripts/check-mandatory-kernel.sh
[ -f "$mk_check" ] ||
    die "no release/scripts/check-mandatory-kernel.sh in $src_root"
sh "$mk_check" -d "$stage" > "$work/mandatory-kernel-check.out" \
    2> "$work/mandatory-kernel-check.err" ||
    { cat "$work/mandatory-kernel-check.err" >&2
      die "the stage's kernel lacks an option of sys/conf/mandatory-options"; }
echo "MANDATORY_KERNEL_HOST: $(cat "$work/mandatory-kernel-check.out")"
echo "TEST_KERNEL_HOST: version=$kernel_version"
case $kernel_tier:$test_kernel_host in
main:yes) die "the stage's kernel was built with options $test_option: a test kernel runs only with KERNEL_TIER=test";;
test:no) die "KERNEL_TIER=test, but the stage's kernel carries no test-kernel option";;
esac
# --- end of the kernel tier, host side

# --- base modules, host side (tests/vm-provider-base-modules.sh runs this block)
# Every guest mounts UFS (its root, the source and ports images, the
# suites' md(4) file systems), and the plane gate requires bsdcrypto, which
# opens /dev/crypto.  The plane refuses a late kldload, so a kernel that does
# not compile ufs or cryptodev in (MINIMAL) gets the stage's module
# preloaded.  The kernel's symbol table names its compiled-in modules
# (_mod_metadata_md_<name>); the mandatory-option check above has already
# refused a kernel without a symbol table.
base_loader= base_preloaded=
readelf -sW "$stage/boot/kernel/kernel" > "$work/kernel-symbols" 2> /dev/null ||
    die "cannot read the symbol table of the stage's kernel"
for module in ufs cryptodev; do
	awk -v s="_mod_metadata_md_$module" '$8 == s { found = 1 }
	    END { exit !found }' "$work/kernel-symbols" && continue
	[ -f "$stage/boot/kernel/$module.ko" ] ||
	    die "the stage's kernel has no $module module compiled in, and the stage has no boot/kernel/$module.ko to preload"
	base_loader="$base_loader${module}_load=\"YES\"
"
	base_preloaded="${base_preloaded:+$base_preloaded }$module"
done
rm -f "$work/kernel-symbols"
echo "BASE_MODULES_HOST: preloaded=${base_preloaded:-none}"
# --- end of the base modules, host side

# ---------------------------------------------------------------- overlay ---
x=$work/extra
mkdir -p "$x"
cat > "$x/loader.conf" <<EOF
console="comconsole"
autoboot_delay="1"
# Plane ON: no capability_plane="NO" here (docs/book/src/develop/testing.md,
# "VM, plane on").
# Test mode: Capsule's claim on /dev/mac_capability would otherwise refuse the
# provider tests' open(2) with EACCES.  Ownership checks stay enforced.
kern.mac_capability_isolation.enforce="$isolation"
EOF
# loader.conf.local is read after loader.conf.d/capsule.conf: no init
# fallback, so a Capsule that cannot start fails the run instead of silently
# booting stock init (plane off) and turning every provider test into a skip.
printf 'init_path="%s"\n' "${INIT_PATH:-/sbin/capsule}" > "$x/loader.conf.local"
if [ "$plane_off" = 1 ]; then
	# No Capsule claims the device with the plane off; the isolation
	# setting chosen above (enforcing by default) is written as is.
	sed -i '' '/^# Test mode:/,/^kern.mac_capability_isolation.enforce=/d' \
	    "$x/loader.conf"
	printf 'kern.mac_capability_isolation.enforce="%s"\n' "$isolation" \
	    >> "$x/loader.conf"
	printf 'capability_plane="NO"\n' >> "$x/loader.conf"
	: > "$x/loader.conf.local"
	# Read last, after loader.conf.d/capsule.conf's init_path.
	[ -z "${INIT_PATH:-}" ] ||
	    printf 'init_path="%s"\n' "$INIT_PATH" > "$x/loader.conf.local"
fi
# LOADER_EXTRA: more loader.conf lines, e.g. if_vxlan_load="YES".
if [ "$root_fs" = zfs ]; then
	printf 'zfs_load="YES"\nvfs.root.mountfrom="zfs:kyuaroot"\n' >> "$x/loader.conf"
fi
[ -z "$base_loader" ] || printf '%s' "$base_loader" >> "$x/loader.conf"
[ -z "$dq_loader" ] || printf '%s\n' "$dq_loader" >> "$x/loader.conf"
case ${RACCT_TUNABLE_ZERO:-0} in
0) ;;
1) printf 'kern.racct.enable="0"\n' >> "$x/loader.conf" ;;
*) die "RACCT_TUNABLE_ZERO must be 0 or 1" ;;
esac
# bhyve boots the guest through UEFI, so efirt(4) registers its shutdown_final
# handler (SHUTDOWN_PRI_LAST - 1), which powers off through the firmware's
# ResetSystem before acpi_shutdown_final() runs and prints "Powering system
# off...", the console line the verdict takes as the guest's own clean
# power-off.  hw.efi.poweroff=0 leaves the power-off to ACPI, as under QEMU's
# BIOS boot, so both backends power off by the same path and print the same
# line.  LOADER_EXTRA, read later, may set it back.
[ "$vm_backend" != bhyve ] || printf 'hw.efi.poweroff="0"\n' >> "$x/loader.conf"
[ -z "${LOADER_EXTRA:-}" ] || printf '%s\n' "$LOADER_EXTRA" >> "$x/loader.conf"
if [ -n "$extra_script" ]; then cp "$extra_script" "$x/extra.sh"; else : > "$x/extra.sh"; fi
if [ -n "$shutdown_script" ]; then cp "$shutdown_script" "$x/shutdown.sh"; else : > "$x/shutdown.sh"; fi
cat > "$x/fstab" <<'EOF'
/dev/vtbd0p2	/	ufs	rw	1	1
tmpfs		/tmp	tmpfs	rw,mode=1777	0	0
tmpfs		/Capabilities/Run	tmpfs	rw,mode=0700	0	0
EOF
[ "$root_fs" = ufs ] || sed -i '' '/^\/dev\/vtbd0p2	\/	ufs/d' "$x/fstab"
# The third and fourth disks (after root and results); a failed mount stops rc.
[ -z "$src_image" ] || printf '/dev/vtbd2\t/usr/src\tufs\tro\t0\t0\n' >> "$x/fstab"
[ -z "$ports_image" ] || printf '/dev/vtbd3\t/usr/obj/5BSD-ports\tufs\tro\t0\t0\n' >> "$x/fstab"
if [ -n "$linux_compat_dir" ]; then
	cat >> "$x/fstab" <<'EOF'
linprocfs	/compat/linux/proc	linprocfs	rw	0	0
linsysfs	/compat/linux/sys	linsysfs	rw	0	0
EOF
fi
cat > "$x/rc.conf" <<'EOF'
hostname="kyua-planeon"
sendmail_enable="NONE"
sshd_enable="NO"
dumpdev="NO"
devmatch_enable="NO"
# Routed but unconnected NIC (hubport, no user netdev).
ifconfig_vtnet0="inet 10.0.2.15/24"
defaultrouter="10.0.2.2"
EOF
: > "$x/rc.local"		# rc.local must not run anything (see header)
printf 'ttyu0\t"/usr/libexec/getty kyuaplane"\tvt100\ton\tsecure\n' > "$x/ttys"
{ cat "$stage/etc/gettytab"; printf '\nkyuaplane|Kyua plane-on VM console:\\\n\t:al=root:tc=3wire:\n'; } > "$x/gettytab"
{ cat "$stage/root/.profile"; cat <<'EOF'

# vm-provider: one-shot serial-login action (interactive ttyu0 login only).
# A reroot (REROOT=1) need not clear /tmp: the results it saved under /var/db
# start the script again.
case "$-" in *i*) ;; *) return ;; esac
if [ "$(tty)" = /dev/ttyu0 ] && { [ ! -e /tmp/.kyua-planeon-started ] || [ -e /var/db/vm-provider-reroot.tar ]; }; then
	: > /tmp/.kyua-planeon-started
	sh /root/kyua-planeon.sh
	# 99: log out once so capsule respawns getty with the ambient channel.
	[ $? = 99 ] && exit
fi
EOF
} > "$x/profile"
# root's login shell may be zsh, which reads .zprofile rather than .profile.
{ cat "$stage/root/.zprofile"; cat <<'EOF'

# vm-provider: one-shot serial-login action (zsh login shells).
if [[ -o interactive ]] && [ "$(tty)" = /dev/ttyu0 ] && { [ ! -e /tmp/.kyua-planeon-started ] || [ -e /var/db/vm-provider-reroot.tar ]; }; then
	: > /tmp/.kyua-planeon-started
	sh /root/kyua-planeon.sh
	[ $? = 99 ] && exit
fi
EOF
} > "$x/zprofile"
printf '%s\n' "$suites" > "$x/suites"
if [ -n "$sysctl_write" ]; then
	# The default policy's empty write list becomes the given names.
	[ -f "$stage/$sysctl_conf" ] || die "SYSCTL_WRITE: stage lacks /$sysctl_conf"
	list=$(for n in $sysctl_write; do printf '"%s", ' "$n"; done | sed -e 's/, $//')
	awk -v list="$list" '
	    /^default[[:space:]]*\{/ { indef = 1 }
	    indef && !done && /^[[:space:]]*write[[:space:]]*=[[:space:]]*\[\];/ {
		sub(/\[\]/, "[" list "]"); done = 1
	    }
	    indef && /^\}/ { indef = 0 }
	    { print }
	    END { exit !done }
	' "$stage/$sysctl_conf" > "$x/sysctl.conf" ||
	    die "SYSCTL_WRITE: no empty default write list in /$sysctl_conf"
fi
# The run's deadline, fixed once: the guest bounds its steps by it (less the
# reserve it measures for the dump and the export) and the host monitor
# stops the guest at it.  Image creation counts against the run.
run_deadline=$(( $(date +%s) + timeout ))
cat > "$x/kyua-planeon.sh" <<EOF
#!/bin/sh
# Generated by vm-provider.sh; runs from the root autologin on ttyu0.
# /usr/local holds the pinned test-stage packages (Python, pytest).
PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin; export PATH
RUN_DEADLINE=$run_deadline
PARALLELISM=$par
REQUIRE_UNITS="$units"
KYUA_VARS="$kyua_vars"
PLANE_OFF=$plane_off
ISOLATION_ENFORCE=$isolation
KERNEL_TIER=$kernel_tier
STACK_TIER_REQUEST=$stack_tier_request
TEST_KERNEL_HOST=$test_kernel_host
TEST_OPTION=$test_option
KERNEL_SHA256=$kernel_sha256
KERNEL_VERSION="$kernel_version"
TEST_KNOBS="$test_knobs"
REROOT=$reroot
SCRATCH_DISK=$scratch_disk
VM_BACKEND=$vm_backend
EOF
cat >> "$x/kyua-planeon.sh" <<'EOF'
R=/tmp/kyua-results
mkdir -p "$R"
echo KYUA_PLANEON_START
# --- phase bounds (tests/vm-provider-phase-bounds.sh runs this block)
# A step (run_step, and the gate's wait) runs bounded by the run's deadline
# less PHASE_RESERVE, the time measured below for what an expiry has to do
# before the host stops the guest (the results export and the stacks of the
# blocked processes), so the guest, not the host, meets the deadline first:
# it exports the results and reports what it was waiting on.  No step has a
# bound of its own here; components keep their declared bounds.  PHASE lines
# go to the console device itself, so no descriptor is added to what steps
# inherit.
# Steps are the commands that wait on another component (a lookup, a
# provider, SwitchBoard, the suites, the extra script, the test kernel's
# barrier) and the kyua reports.  Not steps, so ended only by the host at
# the deadline, without a dump or an export: the reroot restore, the
# test-kernel and tier proofs, the plane-on and plane-off readiness
# checks, the gate's own `switchboardctl status` reads (its 30 s
# bound), the script's local commands between steps (pgrep, awk, cp, dmesg,
# df, sysctl reads, the scratch-disk naming), the reroot itself (tar, sync,
# reboot -r) and the end of the script: the final export, sync, poweroff.
if [ -z "${PHASE_CONSOLE:-}" ]; then
	if tty -s; then PHASE_CONSOLE=$(tty); else PHASE_CONSOLE=/dev/console; fi
fi
PHASE_RESERVE=0
# An expiry is recorded in a file: it must survive the subshells of command
# substitutions and pipelines (the kyua step runs inside one).
PHASE_EXPIRED_FILE=$R/phase-expired
rm -f "$PHASE_EXPIRED_FILE"
PHASE_LOG_LINE=$(wc -l < /var/log/messages 2>/dev/null || echo 0)
PHASE_LOG_LINE=$((PHASE_LOG_LINE + 0))
phase_say() { echo "$*" >> "$PHASE_CONSOLE"; }
# An expiry's lines begin on a line of their own: the step's output (kyua's
# case lines) can be in the middle of a line on the same console.
phase_say_fresh() { printf '\n%s\n' "$*" >> "$PHASE_CONSOLE"; }
phase_expired() { [ -e "$PHASE_EXPIRED_FILE" ]; }
phase_left() { echo $(( RUN_DEADLINE - PHASE_RESERVE - $(date +%s) )); }
# strerror(EINTR) (lib/libc/gen/errlst.c), as err(3) prints it after pwait's
# "kevent": run_step waits again on this failure only.
PWAIT_EINTR_TEXT='Interrupted system call'
# "PID COMM" pairs of what a dump shows: process $1 and its descendants, if
# a step is given (a gate expiry and a stopped dependency have none, and
# show the named processes only; PID 0 is no default, every process
# descends from it) (a
# step runs under timeout(1) as its reaper, so descendants that lost their
# parent are still under it), then SwitchBoard, PID 1 and the phase's
# provider.  One ps and one awk whatever the number of processes, so the
# reserve measured at the start is what an expiry in a large tree costs.
phase_procs() {
	ps -ax -o pid= -o ppid= -o comm= | awk -v root="${1:-}" '
	{ pid[NR] = $1; par[NR] = $2; c = $3
	  for (i = 4; i <= NF; i++) c = c "_" $i
	  comm[$1] = c }
	function show(p) { if (!(p in shown)) { shown[p] = 1; print p, comm[p] } }
	END {
		if (root != "" && (root in comm)) {
			tree[root] = 1; show(root)
			do {
				more = 0
				for (n = 1; n <= NR; n++)
					if (!(pid[n] in tree) && (par[n] in tree)) {
						tree[pid[n]] = 1; show(pid[n]); more = 1
					}
			} while (more)
		}
		for (n = 1; n <= NR; n++) if (comm[pid[n]] == "switchboard") show(pid[n])
		if (1 in comm) show(1)
		for (n = 1; n <= NR; n++) if (comm[pid[n]] == "BSDTime") show(pid[n])
	}'
}
# The kernel stacks of those processes: what a step was waiting on.  Printed
# on the console, which the host keeps whatever happens next.  One procstat,
# of all processes and filtered: given PIDs, procstat stops at the first
# that has exited, and a step's processes are still running (measured: the
# stacks of SwitchBoard, PID 1 and BSDTime were lost behind a test's shell).
phase_stacks() {
	local step=$1 pids
	phase_say_fresh "PHASE_DUMP_BEGIN step=$step"
	set -- $(phase_procs "${2:-}")
	pids=
	while [ $# -ge 2 ]; do
		phase_say "--- procstat -kk $1 ($2)"
		pids="$pids $1"
		shift 2
	done
	procstat -kk -a 2>&1 | awk -v pids="$pids" '
	BEGIN { n = split(pids, p, " "); for (i = 1; i <= n; i++) want[p[i]] = 1 }
	NR == 1 || ($1 in want)' >> "$PHASE_CONSOLE"
}
# The rest of the dump, after the results are saved: the system log since
# the script began and SwitchBoard's status (switchboardctl's own 30 s
# bound; it may wait on the SwitchBoard being examined).
phase_dump_rest() {
	local step=$1
	{ echo "--- /var/log/messages since line $PHASE_LOG_LINE"
	  tail -n "+$((PHASE_LOG_LINE + 1))" /var/log/messages 2>&1
	  echo "--- switchboardctl status"
	  switchboardctl status 2>&1; } >> "$PHASE_CONSOLE"
	phase_say "PHASE_DUMP_END step=$step"
}
# Only the explicitly identified second disk is written.
results_export() {
	[ "$(geom disk list vtbd1 2>/dev/null | awk '/ident:/ {print $2}')" = kyua-results ] &&
	    tar -cf /dev/vtbd1 -C /tmp kyua-results
}
# An expiry of step $1, whose processes are timeout(1) $2 (their reaper;
# empty for none) and its descendants: record it, save the results, print
# the stacks, kill the step (timeout's own expiry action on SIGALRM:
# SIGKILL to every descendant), then the rest of the dump.
# The export comes first because the reserve is a measurement taken at the
# start, not a guarantee: when the host is slower at the expiry than it was
# then, the host stops the guest inside this function, and what is cut must be
# the end of the stacks (already partly on the console), not the archive,
# which is all that is left of the suites' results.  (Measured: a run under
# a -j16 buildworld measured 4 s for the stacks and lost its archive behind
# 8 s of them.)  The step's processes are still running during the export.
# For the kyua step that costs nothing: kyua commits results.db once, at the
# end of its run, so an expiry there never exports committed results in it
# (measured: the store rolls back to empty); the finished cases are in
# kyua-test.out, which the archive carries.
# The kill is not waited for: an expiry is typically a process asleep in
# the kernel, which may never exit, and the dump must not wait behind it.
# (A caller that reads the step through a pipe does wait behind a process
# that cannot die: it holds the pipe's write end.  The script then stops
# there until the host stops the guest, after everything above is done.)
# PHASE_EXPIRY_TIMES says whether the reserve held: the measured seconds of
# the export and the stacks, the reserve they were given, and the seconds
# left to the run deadline after them (negative: past it).
phase_expire() {
	local step=$1 reaper=$2 e0 e1 e2
	: > "$PHASE_EXPIRED_FILE"
	e0=$(date +%s)
	results_export && phase_say_fresh PHASE_EXPIRY_RESULTS_SAVED
	e1=$(date +%s)
	phase_stacks "$step" "$reaper"
	[ -z "$reaper" ] || kill -ALRM "$reaper" 2>/dev/null
	e2=$(date +%s)
	phase_say_fresh "PHASE_EXPIRY_TIMES step=$step export=$((e1 - e0)) stacks=$((e2 - e1)) reserve=$PHASE_RESERVE left=$((RUN_DEADLINE - e2))"
	phase_dump_rest "$step"
}
# The wrapper a step runs in, as timeout(1)'s child.  timeout, as the reaper
# of the step's processes, exits only when all of them have, so the
# command's own exit must end the step: the wrapper records the status,
# names the processes the command left behind (reparented to the reaper:
# PHASE_STEP_LEFTOVER, a leak's evidence), and sends the reaper SIGALRM,
# its expiry action, which kills them.
PHASE_STEP_WRAPPER='
"$@"
rc=$?
echo "$rc" > "$PHASE_STEP_RC"
left=$(pgrep -P "$PPID" | grep -vx "$$")
if [ -n "$left" ]; then
	for p in $left; do
		echo "PHASE_STEP_LEFTOVER step=$PHASE_STEP_NAME pid=$p comm=$(ps -o comm= -p "$p")" >> "$PHASE_CONSOLE"
	done
	kill -ALRM "$PPID"
fi
exit "$rc"'
# run_step NAME COMMAND...: run the program COMMAND with the caller's
# redirections under timeout(1) as its reaper (no time limit of its own),
# bounded by phase_left: pwait -t.  Prints PHASE_STEP lines; returns
# COMMAND's status, or 124 when the step expired or was skipped after an
# expiry (phase_expired tells which, not the status).
# pwait's kevent(2) wait fails with EINTR when the kernel stops every
# process (stop_all_proc(): weed_inhib() aborts interruptible sleeps with
# ERESTART, which kqueue_scan() returns as EINTR, as upstream does); the
# dq allproc pins (debug.dq.stop_all_proc) do that in a running test.
# pwait then exits EX_OSERR with "kevent: <strerror(EINTR)>".  That wait
# is begun again, bounded by what is left of the run deadline: each new
# wait follows one such stop, an event, not a timer.  Any other pwait
# failure with the step alive still leaves the step unbounded, so it is
# treated as expired.
run_step() {
	local name=$1 begin left spid rc rcf errf; shift
	if phase_expired; then
		phase_say "PHASE_STEP $name skipped: the run deadline was reached"
		return 124
	fi
	begin=$(date +%s)
	phase_say "PHASE_STEP $name begin"
	left=$(phase_left)
	if [ "$left" -le 0 ]; then
		phase_say_fresh "PHASE_STEP_EXPIRED step=$name elapsed=0 (no time left before the run deadline)"
		phase_expire "$name" ""
		return 124
	fi
	# Outside $R, so an expiry export does not carry it.
	rcf=$(mktemp -t vm-step-rc)
	RUN_DEADLINE=$RUN_DEADLINE PHASE_RESERVE=$PHASE_RESERVE \
	    PHASE_STEP_RC=$rcf PHASE_STEP_NAME=$name PHASE_CONSOLE=$PHASE_CONSOLE \
	    timeout -s KILL 0 sh -c "$PHASE_STEP_WRAPPER" sh "$@" &
	spid=$!
	errf=$(mktemp -t vm-step-pwait)
	while :; do
		rc=0
		pwait -t "${left}s" "$spid" > /dev/null 2> "$errf" || rc=$?
		# EX_OSERR (71) from an interrupted kevent(2), the step alive:
		# wait again for what is left (phase_left at or below zero
		# expires the step below, as pwait's own 124 does).
		if [ "$rc" = 71 ] && kill -0 "$spid" 2>/dev/null &&
		    grep -q "kevent: $PWAIT_EINTR_TEXT\$" "$errf"; then
			phase_say "PHASE_STEP_REWAIT step=$name elapsed=$(( $(date +%s) - begin )) (pwait: kevent interrupted)"
			left=$(phase_left)
			if [ "$left" -le 0 ]; then
				rc=124
				break
			fi
			continue
		fi
		break
	done
	rm -f "$errf"
	# pwait failing otherwise (rc not 0 or 124) with the step alive: it can
	# no longer be bounded, so it is treated as expired.
	if [ "$rc" = 124 ] || { [ "$rc" != 0 ] && kill -0 "$spid" 2>/dev/null; }; then
		phase_say_fresh "PHASE_STEP_EXPIRED step=$name elapsed=$(( $(date +%s) - begin ))"
		phase_expire "$name" "$spid"
		rm -f "$rcf"
		return 124
	fi
	rc=0; wait "$spid" || rc=$?
	# The command's own status (timeout answers 124 after the leftovers'
	# SIGALRM); none when the wrapper itself was killed.
	[ ! -s "$rcf" ] || rc=$(cat "$rcf")
	rm -f "$rcf"
	phase_say "PHASE_STEP $name end status=$rc elapsed=$(( $(date +%s) - begin ))"
	return "$rc"
}
# The reserve, measured now: the stacks part of a dump and one export (an
# early archive on the results disk).  Each interval is rounded up to whole
# seconds (date(1) has 1 s resolution), and one more second covers the
# guest clock.  The baseline dump takes the script's own process tree through
# the same ps, awk and procstat as an expiry, whose cost does not grow with
# the tree, in number of commands.  The clock is read from the RTC at boot
# with 1 s resolution.
t0=$(date +%s)
phase_stacks baseline $$
phase_say "PHASE_DUMP_END step=baseline"
t1=$(date +%s)
results_export > /dev/null 2>&1
t2=$(date +%s)
PHASE_RESERVE=$(( (t1 - t0 + 1) + (t2 - t1 + 1) + 1 ))
echo "PHASE_RESERVE=$PHASE_RESERVE stacks=$((t1 - t0)) export=$((t2 - t1)) deadline_in=$((RUN_DEADLINE - t2))"
# --- end of the phase bounds
# --- NMI capture (tests/vm-provider-bhyve.sh runs this block)
# Under bhyve only, what an NMI from the host prints (vm-monitor at the run
# deadline: bhyvectl --inject-nmi).  The NMI enters ddb(4) with no reason,
# which runs the script kdb.enter.unknown: every CPU, every process and
# every thread's stack, on this console; ddb then waits at its db> prompt
# (a kdb.enter script cannot continue the kernel).  The same script would
# also run at every other reasonless entry (a kernel breakpoint or trace
# trap, each ddb step), so it is set only where the host injects; panics
# (kdb.enter.panic), fatal traps, WITNESS and sysctl entries never run it.
# NMI_CAPTURE_READY tells the host it may inject, and with how long a
# budget: the reserve just measured, the time this guest set aside for its
# own expiry dump, which a guest that missed the deadline could not make
# (vm-monitor.py, NMI capture).  A kernel without DDB has no such sysctl.
if [ "$VM_BACKEND" = bhyve ]; then
	if sysctl debug.ddb.scripting.script='kdb.enter.unknown=show allpcpu; ps; alltrace' > /dev/null 2>&1; then
		echo "NMI_CAPTURE_READY budget=$PHASE_RESERVE"
	else
		echo NMI_CAPTURE_UNAVAILABLE
	fi
fi
# --- end of the NMI capture
# --- reroot, after (REROOT=1): the reroot cleared /tmp; restore the results
# and skip what the plane-off boot already proved.
rerooted=no stack_tier=no
VM_REROOT=none
if [ "$REROOT" = 1 ]; then
	VM_REROOT=before
	if [ -e /var/db/vm-provider-reroot.tar ]; then
		rerooted=yes VM_REROOT=after
		tar -xf /var/db/vm-provider-reroot.tar -C /tmp
		rm -f /var/db/vm-provider-reroot.tar
		echo "REROOT_AFTER: pid1=$(ps -o comm= -p 1 | tr -d ' ') capability_plane=$(kenv -q capability_plane || echo unset)"
	fi
fi
export VM_REROOT
# --- knob values (tests/vm-provider-test-kernel-proof.sh runs this block)
# knob_values: "knob NAME=VALUE" for each ledger knob, in ledger order, from
# one sysctl(8).  -i skips a name this kernel lacks (written "absent") and
# goes on past a name whose format it cannot read.  Outside the proof, so the
# after-suites list of a rerooted boot has it too.
knob_values() {
	sysctl -ie $TEST_KNOBS 2>/dev/null | awk -v knobs="$TEST_KNOBS" '
	    { i = index($0, "="); if (i > 1) v[substr($0, 1, i - 1)] = substr($0, i + 1) }
	    END {
		n = split(knobs, k, " ")
		for (j = 1; j <= n; j++)
			print "knob " k[j] "=" ((k[j] in v) ? v[k[j]] : "absent")
	    }'
}
# --- end of the knob values
if [ "$rerooted" = no ]; then
# --- test-kernel proof (tests/vm-provider-test-kernel-proof.sh runs this block)
# The booted kernel must be the file the host checked, and the ledger's knobs
# must exist exactly when the host found a test-kernel option.
bootfile=$(sysctl -n kern.bootfile 2>/dev/null || echo unknown)
booted_sha256=$(sha256 -q "$bootfile" 2>/dev/null || echo unreadable)
booted_version=$(sysctl -n kern.version 2>/dev/null | head -n 1)
# sysctl -d names a node with a handler (debug.dq.thread_sleeps), which
# sysctl -N lists only through its children, that is not at all.
known=" $(sysctl -id $TEST_KNOBS 2>/dev/null | sed -n "s/^\([^:]*\):.*/\1/p" | tr "\n" " ") "
present= absent=
for k in $TEST_KNOBS; do
	case "$known" in
	*" $k "*) present="$present $k" ;;
	*) absent="$absent $k" ;;
	esac
done
test_kernel=inconsistent
if [ "$booted_sha256" = "$KERNEL_SHA256" ] && [ "$booted_version" = "$KERNEL_VERSION" ]; then
	if [ "$TEST_KERNEL_HOST" = yes ] && [ -z "$absent" ]; then
		test_kernel=yes
	elif [ "$TEST_KERNEL_HOST" = no ] && [ -z "$present" ]; then
		test_kernel=no
	fi
fi
{
	echo "KERNEL_TIER=$KERNEL_TIER"
	echo "TEST_KERNEL=$test_kernel"
	echo "test-kernel-binary-check host=$TEST_KERNEL_HOST option=$TEST_OPTION"
	echo "kernel-sha256 host=$KERNEL_SHA256 booted=$booted_sha256 bootfile=$bootfile"
	echo "kernel-version host=$KERNEL_VERSION"
	echo "kernel-version booted=$booted_version"
	echo "kern.ident=$(sysctl -n kern.ident 2>/dev/null || echo unknown)"
	knob_values
	echo "plane-off=$PLANE_OFF pid1=$(ps -o comm= -p 1 | tr -d ' ') capability_plane=$(kenv -q capability_plane || echo unset)"
	echo "kern.mac_capability_isolation.enforce=$(sysctl -n kern.mac_capability_isolation.enforce 2>/dev/null || echo unset)"
	echo "mac-modules=$(kldstat -v 2>/dev/null | awk '$2 ~ /^mac_/ { print $2 }' | sort -u | tr '\n' ' ')"
} > "$R/tier.txt"
sed 's/^/TIER_INFO: /' "$R/tier.txt"
case $KERNEL_TIER:$test_kernel in
main:no|test:yes) echo TEST_KERNEL_PROOF_PASS ;;
*) echo "TEST_KERNEL_PROOF_FAIL: tier $KERNEL_TIER, booted kernel $test_kernel" ;;
esac
# --- end of the test-kernel proof
# --- stack tier (tests/vm-provider-test-kernel-proof.sh runs this block)
# A test kernel, plane off, with test issuers on and the boot not anchored:
# test-local Capsule stacks get a unit issuer.  The cases that need one fail
# here, rather than skip, when it is missing (atf config stack_tier=1).
stack_tier=no
if [ "$test_kernel" = yes ] && [ "$PLANE_OFF" = 1 ] &&
    [ "$(sysctl -n kern.mac_capability.test_issuer 2>/dev/null)" = 1 ] &&
    [ "$(sysctl -n kern.mac_capability.test_issuer_state 2>/dev/null)" != anchored ]; then
	stack_tier=yes
	KYUA_VARS="$KYUA_VARS test_suites.FreeBSD.stack_tier=1"
fi
stack_issuers_before=$(sysctl -n kern.mac_capability.test_issuers 2>/dev/null || echo 0)
echo "stack-tier=$stack_tier" >> "$R/tier.txt"
echo "TIER_INFO: stack-tier=$stack_tier"
if [ "${STACK_TIER_REQUEST:-0}" = 1 ] && [ "$stack_tier" != yes ]; then
	echo "STACK_TIER_FAIL: the stack tier was requested and is not met:" \
	    "test kernel=$test_kernel plane-off=$PLANE_OFF" \
	    "test_issuer=$(sysctl -n kern.mac_capability.test_issuer 2>/dev/null || echo absent)" \
	    "state=$(sysctl -n kern.mac_capability.test_issuer_state 2>/dev/null || echo absent)"
fi
# --- end of the stack tier
if [ "$PLANE_OFF" = 1 ]; then
echo "PLANEOFF_PID1=$(ps -o comm= -p 1 | tr -d ' ')"
enf=$(sysctl -n kern.mac_capability_isolation.enforce 2>/dev/null || echo unset)
echo "PLANEOFF_ISOLATION_ENFORCE=$enf"
if [ "$enf" = "$ISOLATION_ENFORCE" ]; then echo PLANEOFF_READY; else
	echo "PLANEOFF_GATE: kern.mac_capability_isolation.enforce=$enf (want $ISOLATION_ENFORCE)"; fi
else
gate=PASS
pid1=$(ps -o comm= -p 1 | tr -d ' ')
echo "PLANEON_PID1=$pid1"
[ "$pid1" = capsule ] || { echo "PLANEON_GATE: PID 1 is not capsule"; gate=FAIL; }
cp=$(kenv -q capability_plane || true)
[ -z "$cp" ] || { echo "PLANEON_GATE: capability_plane=$cp"; gate=FAIL; }
pgrep -x switchboard >/dev/null || { echo "PLANEON_GATE: no switchboard process"; gate=FAIL; }
enf=$(sysctl -n kern.mac_capability_isolation.enforce 2>/dev/null || echo unset)
echo "PLANEON_ISOLATION_ENFORCE=$enf"
[ "$enf" = "$ISOLATION_ENFORCE" ] || { echo "PLANEON_GATE: kern.mac_capability_isolation.enforce=$enf (want $ISOLATION_ENFORCE)"; gate=FAIL; }
if [ "$ISOLATION_ENFORCE" = 1 ]; then
	if LC_ALL=C sh -c ': 3<>/dev/mac_capability' > "$R/device-open.txt" 2>&1; then
		echo 'PLANEON_GATE: root unexpectedly opened the claimed capability device'; gate=FAIL
	elif grep -Eq 'Permission denied|Operation not permitted' "$R/device-open.txt"; then
		echo PLANEON_DEVICE_ISOLATION_DENIED
	else
		echo 'PLANEON_GATE: device open failed for an unexpected reason'; cat "$R/device-open.txt"; gate=FAIL
	fi
else
	[ -c /dev/mac_capability ] || { echo "PLANEON_GATE: no /dev/mac_capability"; gate=FAIL; }
	sh -c ': 3<>/dev/mac_capability' 2>/dev/null ||
	    { echo "PLANEON_GATE: root cannot open /dev/mac_capability"; gate=FAIL; }
fi
# --- gate wait (tests/vm-provider-phase-bounds.sh runs this block)
# Provider convergence, waited on events.  SwitchBoard has no status watch
# (recorded ask: 5bsd-issues/2026-11-22-switchboard-no-status-watch.md), so
# the status is read again whenever SwitchBoard logs a unit line ("service
# ...", "rc unit ...", "unit ...", "oneshot ...": every transition a
# waited-for unit can make logs one, a native unit's "service L: stopped"
# after its exit cleanup included; or a restarted SwitchBoard's "switchboard
# started") to messages or daemon.log; its other lines (each status request
# logs its control connection) do not wake the wait.  A required unit must
# be one that reaches "running" (a native service or an rc unit): a oneshot
# ends "done" and fails the gate.  A required unit that is not
# running is waited for while it is starting, stopping, or stopped with a
# restart scheduled (restart-pending); in any other state, or with its
# cleanup blocked (cleanup=blocked: replacement stays refused), it will not
# run by itself and the wait ends.  Bounded by the run deadline.
GATE_LOGS="/var/log/messages /var/log/daemon.log"
gate_check() {
	local u state
	gate_sizes=$(for f in $GATE_LOGS; do stat -f %z "$f" 2>/dev/null || echo -; done)
	gate_waiting= missing= gate_status_rc=0
	switchboardctl status > "$R/switchboard-status.txt" 2>&1 || gate_status_rc=$?
	if [ "$gate_status_rc" != 0 ]; then
		# A status that cannot be read says nothing about the units:
		# wait for SwitchBoard's next line (a restarted SwitchBoard
		# logs "switchboard started"), to the run deadline if none
		# comes; the expiry dump then shows why.
		gate_waiting=" (switchboardctl status failed)" missing=" (switchboardctl status failed)"
		return 1
	fi
	for u in $REQUIRE_UNITS; do
		state=$(awk -v u="$u" '$1 == u { s = $2; for (i = 3; i <= NF; i++) {
			if ($i == "restart-pending") s = s "+pending"
			if ($i == "cleanup=blocked") s = s "+blocked" } }
		    END { print (s == "" ? "absent" : s) }' "$R/switchboard-status.txt")
		[ "$state" = running ] && continue
		missing="$missing $u"
		case $state in
		*+blocked) ;;
		starting|stopping|*+pending) gate_waiting="$gate_waiting $u" ;;
		esac
	done
	[ -z "$gate_waiting" ]
}
# Block until a SwitchBoard unit line is appended to a log of GATE_LOGS
# after the sizes gate_check saw (so a line between the check and this wait
# is not lost), or the log is rotated, or for at most $1 seconds: exit 124
# then; 2 when no log can be watched.
gate_log_wait() {
	python3.12 -I -c '
import os, re, select, sys, time
left, files, sizes = float(sys.argv[1]), sys.argv[2].split(), sys.argv[3].split()
unit = re.compile(rb"switchboard\[[0-9]+\]: (service |rc unit |unit |oneshot |switchboard started)")
kq, watched = select.kqueue(), {}
for f, z in zip(files, sizes):
    try:
        fd = os.open(f, os.O_RDONLY)
    except OSError:
        continue
    kq.control([select.kevent(fd, select.KQ_FILTER_VNODE,
        select.KQ_EV_ADD | select.KQ_EV_CLEAR,
        select.KQ_NOTE_WRITE | select.KQ_NOTE_EXTEND |
        select.KQ_NOTE_RENAME | select.KQ_NOTE_DELETE)], 0)
    watched[fd] = int(z) if z.isdigit() else 0
if not watched:
    sys.exit(2)
def appended_unit_line():
    for fd, off in watched.items():
        if os.fstat(fd).st_size < off:
            return True
        os.lseek(fd, off, os.SEEK_SET)
        data = b""
        while True:
            d = os.read(fd, 1 << 16)
            if not d:
                break
            data += d
        whole = data[:data.rfind(b"\n") + 1]
        watched[fd] = off + len(whole)
        if any(unit.search(l) for l in whole.split(b"\n")):
            return True
    return False
end = time.monotonic() + left
while not appended_unit_line():
    t = end - time.monotonic()
    if t <= 0:
        sys.exit(124)
    for ev in kq.control(None, 4, t):
        if ev.fflags & (select.KQ_NOTE_RENAME | select.KQ_NOTE_DELETE):
            sys.exit(0)
' "$1" "$GATE_LOGS" "$gate_sizes"
}
gate_begin=$(date +%s)
phase_say "PHASE_STEP gate-convergence begin"
while ! gate_check; do
	left=$(phase_left) rc=124
	if [ "$left" -gt 0 ]; then
		rc=0; gate_log_wait "$left" || rc=$?
	fi
	if [ "$rc" = 124 ]; then
		phase_say_fresh "PHASE_STEP_EXPIRED step=gate-convergence elapsed=$(( $(date +%s) - gate_begin )) waiting for:$gate_waiting"
		phase_expire gate-convergence ""
		break
	fi
	[ "$rc" = 0 ] || { echo "PLANEON_GATE: log wait failed ($rc)"; break; }
done
phase_say "PHASE_STEP gate-convergence end elapsed=$(( $(date +%s) - gate_begin ))"
# --- end of the gate wait
cat "$R/switchboard-status.txt"
if [ -n "$missing" ]; then echo "PLANEON_GATE: not running:$missing"; gate=FAIL; fi
# --- lookup probe (tests/vm-provider-phase-bounds.sh runs this block)
# Until channel S7 Capsule installed a discovery route only in gettys forked
# after switchboard handed it one, so a console login started earlier had
# none and the relogin below fetched one.  Since S7 (and S4b) every login
# reaches switchboard through the kernel's system route, whenever its getty
# started: a lookup made before the bind waits and is answered after it.  The
# relogin is therefore only a single retry of the probe in a fresh login
# session; it no longer obtains a route.  The marker name
# PLANEON_RELOGIN_FOR_AMBIENT_LOOKUP is kept for the tools that read it.
# (Login sessions are USER-domain: providers without visible = ["user"] are
# ENOENT there by design.)
# The probe is an ambient lookup, which has no client timeout: a step.
probe=0
[ "$gate" != PASS ] ||
    run_step lookup-probe logger -t vm-provider lookup-probe > /dev/null 2>&1 || probe=$?
if [ "$gate" = PASS ] && [ "$probe" != 0 ] && ! phase_expired && [ ! -e /tmp/.kyua-relogin ]; then
	: > /tmp/.kyua-relogin
	rm -f /tmp/.kyua-planeon-started
	echo PLANEON_RELOGIN_FOR_AMBIENT_LOOKUP
	exit 99
fi
echo "PLANEON_GATE_$gate"
# --- end of the lookup probe
# ------------------------------------------------ BSDTime through the broker
# --- lifecycle phase (tests/vm-provider-phase-bounds.sh runs this block)
lc=PASS
# The phase's dependencies: the services its commands look up (BSDTimectl;
# the controls logger, BSDPowerctl and sysctlcmpctl).  A unit not listed is
# not one: a disabled unit the phase does not use does not end it.
PHASE_DEPS="system.Time/bsdtime system.Log/bsdlog system.Power/bsdpower system.Sysctl/bsdsysctl"
# phase_deps_stopped STATUS_FILE STATUS_RC: true, with a line for each, when
# a dependency will not run by itself (PHASE_DEPENDENCY_STOPPED: stopped
# without a scheduled restart, done, or absent) or the status could not be
# read (PHASE_DEPENDENCY_UNKNOWN); either ends the phase after a dump.
# Starting, stopping and restart-pending are transient: the phase's
# commands then wait for the unit, bounded like every step.
phase_deps_stopped() {
	if [ "$2" != 0 ]; then
		echo "PHASE_DEPENDENCY_UNKNOWN reason=status-failed rc=$2: $(head -n 1 "$1" 2>/dev/null)"
	elif ! awk -v deps="$PHASE_DEPS" '
	    BEGIN { n = split(deps, d, " "); for (i = 1; i <= n; i++) want[d[i]] = 1 }
	    ($1 in want) { seen[$1] = 1; r = 0; pending = 0
		for (i = 3; i <= NF; i++) {
			if ($i ~ /^restarts=/) r = substr($i, 10)
			if ($i == "restart-pending") pending = 1
		}
		if ($2 != "running" && $2 != "starting" && $2 != "stopping" && !pending) {
			print "PHASE_DEPENDENCY_STOPPED unit=" $1 " state=" $2 " restarts=" r
			found = 1
		} }
	    END { for (u in want) if (!(u in seen)) {
			print "PHASE_DEPENDENCY_STOPPED unit=" u " state=absent restarts=0"
			found = 1 }
		exit found }' "$1"; then
		:
	else
		return 1
	fi
	# Also in a file of the results: a kernel message can land in the
	# middle of the console line.
	: > "$R/phase-dependency"
	phase_stacks dependency
	phase_dump_rest dependency
	return 0
}
# The 200 sessions, one step (a program for timeout(1), so sh -c):
# progress at sessions 1, 2, 4, 8, ... and the last, so a stall is placed
# within a factor of two without choosing a line interval.
BSDTIME_SESSIONS_SH='
i=0 next=1
while [ $i -lt 200 ]; do
	if ! BSDTimectl get > "$R/session.out" 2> "$R/session.err"; then
		echo "BSDTIME_SESSION_FAILED index=$i: $(cat "$R/session.err")"
		break
	fi
	i=$((i + 1))
	if [ $i = $next ] || [ $i = 200 ]; then
		echo "BSDTIME_SESSIONS_PROGRESS=$i at=$(date +%s)"
		next=$((next * 2))
	fi
done
echo "$i" > "$R/sessions.count"'
export R
bsdtime_lifecycle() {
	local c r t1 t2 pid1 i rc
	# Controls: other providers reached through the same ambient lookup path.
	for c in "logger -t vm-provider lookup-control" "BSDPowerctl states" "sysctlcmpctl get kern.ostype"; do
		if run_step "control:${c%% *}" $c > "$R/control.out" 2>&1; then r=ok; else r="fail: $(head -n 1 "$R/control.out")"; fi
		echo "BSDTIME_CONTROL [$c]: $r"
	done
	rc=0; t1=$(run_step get1 BSDTimectl get 2>"$R/get1.err") || rc=$?
	[ "$rc" = 0 ] || { echo "BSDTIME: get failed: $(cat "$R/get1.err")"; lc=FAIL; }
	echo "BSDTIME_GET1=$t1"
	# The root console label is not granted set authority by the shipped policy;
	# the provider itself must refuse (EPERM), not the lookup.
	for c in "adjust 0.000001" "set 1"; do
		if run_step "write:${c%% *}" BSDTimectl $c > "$R/write.out" 2>&1; then
			echo "BSDTIME: unauthorized $c succeeded"; lc=FAIL
		elif grep -q 'not permitted' "$R/write.out"; then
			echo "BSDTIME_UNAUTHORIZED_REFUSED [$c]: $(cat "$R/write.out")"
		else
			echo "BSDTIME: unauthorized $c failed for another reason: $(cat "$R/write.out")"; lc=FAIL
		fi
	done
	pid1=$(pgrep -x BSDTime | head -n 1)
	echo "BSDTIME_PROVIDER_PID=$pid1"
	# A core provider cannot be stopped at runtime (software-regressions-guest.sh);
	# provider replacement happens through a release transaction and reboot.
	if run_step restart switchboardctl restart system.Time/bsdtime > "$R/restart.out" 2>&1; then
		echo "BSDTIME: core provider restart was permitted"; lc=FAIL
	elif grep -q 'management class core' "$R/restart.out"; then
		echo "BSDTIME_CORE_RESTART_DENIED"
	else
		echo "BSDTIME: restart failed unexpectedly: $(cat "$R/restart.out")"; lc=FAIL
	fi
	rc=0
	run_step status-after-restart switchboardctl status > "$R/status-after-restart.txt" 2>&1 || rc=$?
	phase_expired && return
	if phase_deps_stopped "$R/status-after-restart.txt" "$rc"; then
		lc=FAIL; return
	fi
	awk '$1 == "system.Time/bsdtime" && $2 == "running" { f=1 } END { exit !f }' \
	    "$R/status-after-restart.txt" ||
	    { echo "BSDTIME: provider not running after denied restart"; lc=FAIL; }
	[ "$(pgrep -x BSDTime | head -n 1)" = "$pid1" ] ||
	    { echo "BSDTIME: provider process changed"; lc=FAIL; }
	# Many short sessions against the live provider.
	rm -f "$R/sessions.count"
	run_step sessions sh -c "$BSDTIME_SESSIONS_SH"
	i=$(cat "$R/sessions.count" 2>/dev/null || echo 0)
	echo "BSDTIME_SESSIONS=$i"
	[ "$i" = 200 ] || lc=FAIL
	rc=0; t2=$(run_step get2 BSDTimectl get 2> "$R/get2.err") || rc=$?
	if [ "$rc" = 0 ]; then
		awk -v a="${t1%%.*}" -v b="${t2%%.*}" 'BEGIN { exit !(b >= a && a > 0) }' ||
		    { echo "BSDTIME: clock reads not monotonic"; lc=FAIL; }
	else
		echo "BSDTIME: second get failed: $(cat "$R/get2.err")"; lc=FAIL
	fi
}
# A stopped dependency ends this phase only, with a verdict; the suites
# still run.
if phase_expired; then
	lc=FAIL
elif phase_deps_stopped "$R/switchboard-status.txt" "$gate_status_rc"; then
	lc=FAIL
else
	bsdtime_lifecycle
fi
! phase_expired || lc=FAIL
echo "BSDTIME_LIFECYCLE_$lc"
# --- end of the lifecycle phase
fi
fi # rerooted = no
if [ -s /root/vm-extra.sh ]; then
	echo EXTRA_SCRIPT_BEGIN
	# A step: bounded by the run deadline, and the processes the script
	# leaves behind are killed when it exits (PHASE_STEP_LEFTOVER).
	{ extra_status=0
	  run_step extra sh /root/vm-extra.sh 2>&1 || extra_status=$?
	  echo "$extra_status" > "$R/extra.exit"
	} | tee "$R/extra.out"
	echo "EXTRA_SCRIPT_STATUS=$(cat "$R/extra.exit")"
	echo EXTRA_SCRIPT_END
fi
# --- reroot, before (REROOT=1; tests/vm-provider-reroot.sh runs this block)
if [ "$REROOT" = 1 ] && [ "$rerooted" = no ]; then
	if [ "$(cat "$R/extra.exit" 2>/dev/null)" = 0 ]; then
		mv "$R/extra.out" "$R/extra.before.out"
		tar -cf /var/db/vm-provider-reroot.tar -C /tmp kyua-results
		sync
		echo REROOT_BEGIN
		kenv -u capability_plane
		kenv init_path=/sbin/capsule
		reboot -r
		# reboot -r kills this shell; reaching here is a failure.
		sleep 600
		echo "REROOT_FAIL: reboot -r returned"
	else
		echo "REROOT_FAIL: the extra script failed before the reroot"
	fi
fi
# --- end of the reroot
# The scratch disk (SCRATCH_DISK=1): name it in storage_test's input.
if [ "$SCRATCH_DISK" = 1 ]; then
	sd=
	for d in $(sysctl -n kern.disks); do
		[ "$(diskinfo -s "/dev/$d" 2>/dev/null)" = kyua-scratch ] && sd=/dev/$d
	done
	if [ -n "$sd" ] && [ -d /usr/tests/usr.sbin/capsule ]; then
		printf '%s\n' "$sd" > /usr/tests/usr.sbin/capsule/scratch-device
		echo "SCRATCH_DISK=$sd"
	else
		echo "SCRATCH_DISK_MISSING: no kyua-scratch disk or no usr.sbin/capsule tests"
	fi
fi
echo "ROOT_DF_BEFORE: $(df -k / | awk 'NR == 2 { print $2 "K total, " $4 "K free" }')"
cd /usr/tests
suites=$(cat /root/kyua-planeon.suites)
vars=; for v in $KYUA_VARS; do vars="$vars -v $v"; done
# --- guest stall, guest (tests/vm-provider-guest-stall.sh runs this block)
# A guest-wide stall (the guest does not schedule anything for a while: no
# vCPU getting host CPU under TCG on a loaded host, or the guest's own CPUs
# saturated) makes a case slow for a reason outside it.  During the kyua
# step one iostat(8) prints a CPU line every GUEST_STALL_PERIOD seconds; it
# reads only counters (kern.cp_time, devstat), never a walk of the process
# or VM object lists.  An awk stamps each line with the guest clock (srand()
# returns the seed it replaces: the time of the call before) and a second
# awk appends "<end epoch> <gap seconds> <idle %>" to $R/guest-stalls for
# each data line that came late.  Nothing is forked per tick.  The stamps
# are whole seconds, so a line on time is P or P+1 seconds after the one
# before (it can cross one more second boundary); a gap of P+2 or more cannot
# come from rounding and means the line was over a second late, which is the
# threshold.  The idle column is the guest's own CPU split over that late
# interval.  High idle means the guest had spare CPU, so the host starved it;
# low idle does not decide, because the ticks a descheduled vCPU missed are
# charged at its next interrupt to whatever ran then.
# The stamps are CLOCK_REALTIME (awk has no monotonic clock): a case that
# steps the clock can invent or hide a gap, and the host's attribution then
# names that case.  $R/guest-stalls.status says how the recording ended.
GUEST_STALL_PERIOD=1
guest_stall_gaps() {	# stdin: "<epoch> <iostat line>"; stdout: the record
	exec awk -v min=$((GUEST_STALL_PERIOD + 2)) '
	    $NF !~ /^[0-9]+$/ { next }
	    prev != "" && $1 - prev >= min {
		printf "%d %d %d\n", $1, $1 - prev, $NF; fflush() }
	    { prev = $1 }'
}
guest_stall_start() {
	guest_stall_pid=
	if ! command -v iostat > /dev/null 2>&1; then
		echo "GUEST_STALL_UNAVAILABLE: no iostat"
		return 0
	fi
	: > "$R/guest-stalls"
	echo running > "$R/guest-stalls.status"
	# guest_stall_gaps execs its awk, so $! is that awk: killing it ends
	# the stamping awk and then iostat with SIGPIPE at their next line (a
	# shell started with SIGPIPE ignored would leave iostat writing to the
	# closed pipe until poweroff; it costs nothing).
	iostat -C -n 0 -w "$GUEST_STALL_PERIOD" 2> /dev/null |
	    awk '{ srand(); print srand(), $0; fflush() }' |
	    guest_stall_gaps >> "$R/guest-stalls" &
	guest_stall_pid=$!
}
guest_stall_stop() {
	[ -n "$guest_stall_pid" ] || return 0
	# A recorder that is no longer running (killed by a test, or an awk
	# error) left a record that does not cover the whole step.  Its pid
	# may then name another process (kyua forks heavily and pids wrap), so
	# only this shell's child is the recorder: the awk, or the subshell
	# that has not exec'd it yet.  By now this shell's only other children
	# are the recorder's own stages (the kyua pipeline has ended).
	case $(ps -o ppid= -o comm= -p "$guest_stall_pid" 2> /dev/null |
	    awk '{ print $1, $2 }') in
	"$$ awk"|"$$ sh") guest_stall_ours=yes ;;
	*) guest_stall_ours=no ;;
	esac
	if [ "$guest_stall_ours" = yes ]; then
		kill "$guest_stall_pid" 2> /dev/null || true
		wait "$guest_stall_pid" 2> /dev/null || true
		echo stopped > "$R/guest-stalls.status"
	else
		echo died > "$R/guest-stalls.status"
		echo "GUEST_STALL_RECORDER_DIED"
	fi
	echo "GUEST_STALL_RECORDED=$(wc -l < "$R/guest-stalls" | tr -d ' ')"
}
# --- end of the guest stall, guest
guest_stall_start
# Preserve test progress on the serial console as well as the results disk.
# Suite failures are summarized below; they must not prevent artifact export.
# Preserve the actual test status across tee without depending on pipefail.
{
    test_status=0
    # Verified file-handle lifetime cases require a disk-backed workdir.
    # Keep /tmp as tmpfs for cases that explicitly exercise that filesystem.
    # Bounded like every step: on expiry the dump shows the running test.
    run_step kyua env TMPDIR=/var/tmp kyua -v parallelism="$PARALLELISM" $vars test -r "$R/results.db" $suites 2>&1 || test_status=$?
    printf '%s\n' "$test_status" > "$R/kyua-test.status"
} | tee "$R/kyua-test.out" || true
guest_stall_stop
echo "KYUA_TEST_STATUS=$(cat "$R/kyua-test.status")"
# A ZFS pool a test left suspended (the g_vcache cases leave one when it
# cannot resume after a cut) stays for the cases after it, which share the
# kernel: it is listed, and the run is not clean.
# --- suspended pools, guest (tests/vm-provider-suspended-pools.sh runs this block)
if command -v zpool > /dev/null 2>&1; then
	zpool list -H -o name,health 2> /dev/null |
	    awk '$2 == "SUSPENDED" { print $1 }' > "$R/suspended-pools"
	[ ! -s "$R/suspended-pools" ] ||
	    echo "SUSPENDED_POOLS: $(tr '\n' ' ' < "$R/suspended-pools")"
fi
# --- end of the suspended pools, guest
# After an expiry only the reserve is left, and it was spent on the expiry
# export: the reports (over a results.db kyua did not finish) are skipped,
# and so is the export below, so that it cannot be cut short over the
# archive already saved.  The reports are steps: one that meets the run
# deadline exports the finished results.db instead of losing it.
if phase_expired; then
	echo "KYUA_REPORTS_SKIPPED: the run deadline was reached"
else
run_step report-verbose kyua report -r "$R/results.db" --verbose > "$R/report-verbose.txt" 2>&1 || true
run_step report-junit kyua report-junit -r "$R/results.db" --output="$R/results.junit.xml" 2>/dev/null || true
# kyua counts an expected failure as a success: list those too (filter
# xfail, result expected_failure).
for kind in failed broken skipped xfail; do
	result=$kind; [ "$kind" != xfail ] || result=expected_failure
	echo "KYUA_${kind}_LIST_BEGIN" | tr a-z A-Z
	run_step "report-$kind" kyua report -r "$R/results.db" --results-filter "$kind" 2>&1 | grep -E " -> +$result" || true
	echo "KYUA_${kind}_LIST_END" | tr a-z A-Z
done
echo KYUA_SKIP_REASONS_BEGIN
grep -o 'skipped: .*' "$R/kyua-test.out" | sed -e 's/ *\[[0-9.]*s\]$//' | sort | uniq -c | sort -rn
echo KYUA_SKIP_REASONS_END
run_step report-failures kyua report -r "$R/results.db" --verbose --results-filter broken,failed 2>&1 | head -n 4000
fi
cp /var/log/capability.log /var/log/messages "$R/" 2>/dev/null || true
dmesg -a > "$R/dmesg.txt" 2>&1 || true
echo "KYUA_SUMMARY: $(tail -n 1 "$R/kyua-test.out")"
echo "ROOT_DF_AFTER: $(df -k / | awk 'NR == 2 { print $2 "K total, " $4 "K free" }')"
# The ledger's knobs again, after the suites, in tier.txt.
{
	echo "after-suites:"
	knob_values
} >> "$R/tier.txt"
sed -n '/^after-suites:$/,$s/^/TIER_INFO: /p' "$R/tier.txt"
# The stack tier must have given its stacks test issuers, and freed them.
if [ "$stack_tier" = yes ]; then
	# Read once, after the test kernel's barrier: it runs the frees already
	# queued (a case that dropped its last issuer reference just before the
	# end), so a count left is a leak, reported without waiting for it.
	# The barrier waits in the kernel (the reaper, the taskqueue): a step.
	run_step issuers-settle sysctl debug.mac_capability.test_issuers_settle=1 > /dev/null 2>&1 ||
	    echo "NOTE: debug.mac_capability.test_issuers_settle is absent or did not finish; the live count is read without the barrier"
	after=$(sysctl -n kern.mac_capability.test_issuers)
	live=$(sysctl -n kern.mac_capability.test_issuers_live)
	# Only the Capsule stack suites must create issuers; a run of other
	# suites on the tier (sys/dq alone) creates none and can still be clean.
	# A suite needs them when it is a stack suite, a program or case under
	# one, or a directory above one (usr.sbin, lib, ".": kyua runs the stack
	# suites beneath it).
# --- stack suites (tests/vm-provider-stack-tier-verdict.sh runs this block)
	stack_suites_required() {
		for _s in $1; do
			_s=${_s%%:*}
			_s=${_s%/}
			for _p in usr.sbin/switchboard usr.sbin/capsule lib/libservice; do
				case $_s in
				.|"$_p"|"$_p"/*) return 0 ;;
				esac
				case $_p in
				"$_s"/*) return 0 ;;
				esac
			done
		done
		return 1
	}
# --- end of the stack suites
	if stack_suites_required "$(cat /root/kyua-planeon.suites)"; then
		required=yes
	else
		required=no
	fi
	echo "STACK_TIER: test issuers created=$((after - stack_issuers_before)) live=$live state=$(sysctl -n kern.mac_capability.test_issuer_state) required=$required" |
	    tee -a "$R/tier.txt"
	[ $required = no ] || [ "$after" -gt "$stack_issuers_before" ] ||
	    echo "STACK_TIER_FAIL: stack suites ran and no test issuer was created"
	[ "$live" -eq 0 ] || echo "NOTE: $live test issuers still alive after the suites"
fi
if phase_expired; then
	echo "KYUA_RESULTS_DISK: the expiry export is kept"
else
	results_export && echo KYUA_RESULTS_DISK_WRITTEN
fi
sync
echo KYUA_VM_DONE
# --- shutdown script (tests/vm-provider-shutdown-script.sh runs this block)
if [ -s /root/vm-shutdown.sh ]; then
	echo SHUTDOWN_SCRIPT_BEGIN
	sh /root/vm-shutdown.sh 2>&1
	echo "SHUTDOWN_SCRIPT_RETURNED=$?"
fi
# --- end of the shutdown script
if [ "$PLANE_OFF" = 1 ] && [ "$rerooted" = no ]; then shutdown -p now; else
/usr/sbin/capsulectl poweroff || { echo PLANEON_CAPSULECTL_POWEROFF_FAILED; shutdown -p now; }
fi
EOF
sh -n "$x/kyua-planeon.sh" || die "generated guest script has a syntax error"

# ----------------------------------------------------- test-stage packages ---
rm -rf "$x/testpkgs" "$x/testpkgs-blob"; mkdir -p "$x/testpkgs"
for p in $test_pkgs; do
	bsdtar -xf "$test_pkgdir/$p.pkg" -C "$x/testpkgs" --exclude '+*' -s ',^/,,' ||
	    die "cannot extract $test_pkgdir/$p.pkg"
done
bad=$(cd "$x/testpkgs" && find . -mindepth 1 -maxdepth 1 ! -name usr -print)
[ -z "$bad" ] || die "test-stage packages install outside /usr: $bad"
bad=$(cd "$x/testpkgs" && find usr -print | grep -v '^usr$' | grep -v '^usr/local\(/\|$\)' || true)
[ -z "$bad" ] || die "test-stage packages install outside /usr/local: $(echo "$bad" | head -n 3)"
# A space is allowed (nist-kat's vector directories); the manifest encodes it.
bad=$(cd "$x/testpkgs" && find usr -print | grep -v '^[A-Za-z0-9_./+@,= -]*$' || true)
[ -z "$bad" ] || die "test-stage package path with unexpected characters: $(echo "$bad" | head -n 3)"
# Symlink targets go into the manifest as they are: same characters, no space.
bad=$(cd "$x/testpkgs" && find usr -type l -print | while IFS= read -r l; do
	t=$(readlink "$l"); case $t in *[!A-Za-z0-9_./+@,=-]*) echo "$l -> $t";; esac; done)
[ -z "$bad" ] || die "test-stage package symlink target with unexpected characters: $(echo "$bad" | head -n 3)"
# --------------------------------------------------------------- manifest ---
over='boot/loader.conf boot/loader.conf.local etc/fstab etc/rc.conf etc/rc.local etc/ttys etc/gettytab root/.profile root/.zprofile root/kyua-planeon.sh root/kyua-planeon.suites root/vm-extra.sh root/vm-shutdown.sh'
[ -z "$sysctl_write" ] || over="$over $sysctl_conf"
re=$(for p in $over; do printf '%s|' "$p"; done | sed -e 's/|$//' -e 's/\./\\./g')
{
	echo '#mtree 2.0'
	grep -v '^#' "$stage/METALOG" | grep -vE "^\./($re)( |\$)"
	m() { echo "./$1 type=file uname=root gname=wheel mode=$2 contents=$x/$3"; }
	m boot/loader.conf 0644 loader.conf
	m boot/loader.conf.local 0644 loader.conf.local
	m etc/fstab 0644 fstab
	m etc/rc.conf 0644 rc.conf
	m etc/rc.local 0644 rc.local
	m etc/ttys 0644 ttys
	m etc/gettytab 0644 gettytab
	m root/.profile 0644 profile
	m root/.zprofile 0644 zprofile
	m root/kyua-planeon.sh 0555 kyua-planeon.sh
	m root/kyua-planeon.suites 0444 suites
	m root/vm-extra.sh 0555 extra.sh
	m root/vm-shutdown.sh 0555 shutdown.sh
	[ -z "$sysctl_write" ] || m "$sysctl_conf" 0644 sysctl.conf
	# A stage has /usr/src and /usr/obj but no ports mount point.
	[ -z "$ports_image" ] || echo "./usr/obj/5BSD-ports type=dir uname=root gname=wheel mode=0755"
	if [ -n "$src_image" ]; then
		for d in usr/obj/usr usr/obj/usr/src usr/obj/usr/src/repo; do
			echo "./$d type=dir uname=root gname=wheel mode=0755"
		done
	fi
	if [ -n "$extra_dir" ]; then
		echo "./root/vm-extra.d type=dir uname=root gname=wheel mode=0755"
		for f in "$extra_dir"/*; do
			[ -f "$f" ] || continue
			b=$(basename "$f")
			echo "./root/vm-extra.d/$b type=file uname=root gname=wheel mode=0555 contents=$(cd "$extra_dir" && pwd)/$b"
		done
	fi
	# The pinned test-stage packages, extracted (not registered with pkg:
	# the guest has no package database to keep), modes kept.  mtree(5)
	# names are vis-encoded (a space is \040); a file whose path has a space
	# is read through a hard link with a plain name (contents= is taken
	# literally).
	mkdir -p "$x/testpkgs-blob"; nblob=0
	(cd "$x/testpkgs" && find usr -mindepth 1 -print | env -i LC_ALL=C sort) |
	while IFS= read -r p; do
		mode=$(stat -f %Lp "$x/testpkgs/$p")
		name=$(printf '%s' "$p" | sed 's/ /\\040/g')
		if [ -L "$x/testpkgs/$p" ]; then
			target=$(readlink "$x/testpkgs/$p")
			echo "./$name type=link uname=root gname=wheel mode=0755 link=$target"
		elif [ -d "$x/testpkgs/$p" ]; then
			echo "./$name type=dir uname=root gname=wheel mode=$mode"
		elif [ -f "$x/testpkgs/$p" ]; then
			src=$x/testpkgs/$p
			case $p in *" "*)
				nblob=$((nblob + 1)); ln "$src" "$x/testpkgs-blob/$nblob"
				src=$x/testpkgs-blob/$nblob ;;
			esac
			echo "./$name type=file uname=root gname=wheel mode=$mode contents=$src"
		fi
	done
	if [ -n "$linux_compat_dir" ]; then
		# Directories, symlinks and files of the overlay, modes kept;
		# the mount points for linprocfs and linsysfs.
		echo "./compat type=dir uname=root gname=wheel mode=0755"
		(cd "$linux_compat_dir" && find compat/linux -print | env -i LC_ALL=C sort) |
		while read -r p; do
			mode=$(stat -f %Lp "$linux_compat_dir/$p")
			if [ -L "$linux_compat_dir/$p" ]; then
				echo "./$p type=link uname=root gname=wheel mode=0755 link=$(readlink "$linux_compat_dir/$p")"
			elif [ -d "$linux_compat_dir/$p" ]; then
				echo "./$p type=dir uname=root gname=wheel mode=$mode"
			elif [ -f "$linux_compat_dir/$p" ]; then
				echo "./$p type=file uname=root gname=wheel mode=$mode contents=$linux_compat_dir/$p"
			fi
		done
		echo "./compat/linux/proc type=dir uname=root gname=wheel mode=0555"
		echo "./compat/linux/sys type=dir uname=root gname=wheel mode=0555"
	fi
} | awk 'NR == 1 { print; next } NF { print }' > "$work/METALOG.raw"
# Keep one record per path (makefs rejects duplicates in manifest mode); the
# last record wins: signing can update executable sizes after installation.
{ head -n 1 "$work/METALOG.raw"; tail -n +2 "$work/METALOG.raw" | awk '{ record[$1] = $0 } END { for (path in record) print record[path] }' |
    env -i LC_ALL=C sort -k1,1; } > "$work/METALOG"
for p in $over; do
	n=$(grep -c "^\./$p " "$work/METALOG" || true)
	[ "$n" = 1 ] || die "overlay record for $p appears $n times"
done

# ------------------------------------------------------------------ image ---
# Manifest mode: makefs resolves plain records relative to the cwd (the stage)
# and overlay records through contents=, so the stage is never written.
# One image for both backends: the EFI system partition is the third
# partition (the root stays p2, as fstab says), holding the stage's
# loader.efi as the removable-media default /EFI/BOOT/BOOTX64.EFI, which
# bhyve's UEFI firmware runs; QEMU's BIOS runs gptboot or gptzfsboot from the
# first.  (The layout of tools/test/bhyve-hosttest/images/mkimage.sh.)
mkdir -p "$work/esp/EFI/BOOT"
cp "$stage/boot/loader.efi" "$work/esp/EFI/BOOT/BOOTX64.EFI"
makefs -t msdos -o fat_type=16 -o sectors_per_cluster=1 -o volume_label=EFISYS \
    -s 33m "$work/esp.img" "$work/esp" > "$work/makefs-esp.log" 2>&1 ||
    { tail -n 20 "$work/makefs-esp.log" >&2; die "makefs of the EFI system partition failed"; }
if [ "$root_fs" = zfs ]; then
(cd "$stage" && makefs -t zfs -s "$root_size" -o poolname=kyuaroot -o bootfs=kyuaroot \
    -o rootpath=/ "$work/root.ufs" "$work/METALOG") > "$work/makefs.log" 2>&1 ||
    { tail -n 20 "$work/makefs.log" >&2; die "makefs failed"; }
mkimg -s gpt -f raw -b "$stage/boot/pmbr" -p "freebsd-boot:=$stage/boot/gptzfsboot" \
    -p "freebsd-zfs:=$work/root.ufs" -p "efi:=$work/esp.img" -o "$work/guest.img"
else
(cd "$stage" && makefs -t ffs -B little -s "$root_size" -o version=2,softupdates=1,label=root \
    "$work/root.ufs" "$work/METALOG") > "$work/makefs.log" 2>&1 ||
    { tail -n 20 "$work/makefs.log" >&2; die "makefs failed"; }
mkimg -s gpt -f raw -b "$stage/boot/pmbr" -p "freebsd-boot:=$stage/boot/gptboot" \
    -p "freebsd-ufs:=$work/root.ufs" -p "efi:=$work/esp.img" -o "$work/guest.img"
fi
rm -rf "$work/root.ufs" "$work/esp.img" "$work/esp"
truncate -s 512m "$work/results.img"
[ "$scratch_disk" = 0 ] || truncate -s 1g "$work/scratch.img"
echo "image: $work/guest.img"
if [ "${DRYRUN:-0}" = 1 ]; then echo DRYRUN_IMAGE_OK; exit 0; fi

# ------------------------------------------------------------------- boot ---
log=$work/serial.log
# --- vm cleanup (tests/vm-provider-bhyve.sh runs this block)
# bhyve starts through VM_PDEATHSIG_EXEC, a child of this runner that asks
# the kernel for SIGKILL when its parent exits (procctl(2)
# PROC_PDEATHSIG_CTL, kept across the exec), checks that its parent is still
# this runner (the request would otherwise watch init), and execs bhyve.  A
# runner killed outright (SIGKILL: no trap runs) so takes bhyve's monitor
# parent with it; the VM child then exits on its monitor pipe and the kernel
# destroys the monitor-mode VM when the last descriptor closes.
# Its own failures exit 126 (the request or the parent check) or 127 (the
# exec), statuses bhyve never uses (vm exit: wrapper-failed), with the
# reason on stderr (bhyve.log).
VM_PDEATHSIG_EXEC='
import ctypes, os, signal, sys
def fail(status, why):
    os.write(2, ("vm-provider: " + why + "\n").encode())
    os._exit(status)
libc = ctypes.CDLL(None, use_errno=True)
libc.procctl.argtypes = (ctypes.c_int, ctypes.c_int64, ctypes.c_int, ctypes.c_void_p)
P_PID, PROC_PDEATHSIG_CTL = 0, 11
sig = ctypes.c_int(signal.SIGKILL)
if libc.procctl(P_PID, os.getpid(), PROC_PDEATHSIG_CTL, ctypes.byref(sig)) != 0:
    fail(126, "PROC_PDEATHSIG_CTL: " + os.strerror(ctypes.get_errno()))
if os.getppid() != int(sys.argv[1]):
    fail(126, "the runner exited before the hypervisor started")
try:
    os.execv(sys.argv[2], sys.argv[2:])
except OSError as e:
    fail(127, "cannot execute " + sys.argv[2] + ": " + e.strerror)'
# vm_destroy: bhyvectl --destroy, judged by whether the VM's device is gone
# afterwards (bhyvectl exits 0 when libvmmapi only warned that the destroy
# failed); false while it still exists.
vm_destroy() {
	"$bhyvectl" --vm="$vm_name" --destroy >> "$work/bhyvectl.log" 2>&1 || :
	[ ! -e "$vmm_devdir/$vm_name" ]
}
# vm_force_stop: stop the guest now (its exit not yet reaped).  QEMU gets
# SIGTERM.  bhyve's SIGTERM would press the guest's power button, so its VM
# is destroyed (bhyvectl --destroy returns once the kernel has torn it down)
# and its monitor-mode child killed, after which the parent exits by itself
# (the kernel destroys the VM at that exit if the destroy failed).  A parent
# without a child is left to exit only when its VM existed and is gone (it
# cannot boot a destroyed VM again); otherwise, the VM still there or not
# created yet (the start wrapper, or bhyve before it opens its VM), it is
# killed.
vm_force_stop() {
	case ${vm_backend:-qemu} in
	qemu)
		kill "$qpid" 2> /dev/null || echo "qemu had already exited" ;;
	bhyve)
		_destroyed=0
		if [ -e "$vmm_devdir/$vm_name" ]; then
			if vm_destroy; then
				_destroyed=1
			else
				echo "VM_DESTROY_FAILED: $vm_name still exists after bhyvectl --destroy"
			fi
		fi
		pkill -KILL -P "$qpid" 2> /dev/null || [ "$_destroyed" = 1 ] ||
		    kill -KILL "$qpid" 2> /dev/null || echo "bhyve had already exited" ;;
	esac
}
# vm_cleanup: on every way out once the hypervisor has started (the EXIT,
# HUP, INT and TERM traps, and the normal path before the verdict), once.
# A hypervisor not yet reaped (vm_reaped) is stopped and reaped; a reaped
# one's pid may name another process and is never signalled.  Then a bhyve
# VM of this run's name that still exists is destroyed and the run is not
# clean (vm_leaked; VM_LEFT_BEHIND, or VM_DESTROY_FAILED when it stays).
vm_cleanup() {
	[ "${vm_cleaned:-0}" = 0 ] || return 0
	vm_cleaned=1
	if [ -n "${qpid:-}" ] && [ "${vm_reaped:-0}" = 0 ]; then
		vm_force_stop
		wait "$qpid" 2> /dev/null || true
		vm_reaped=1
	fi
	[ "${vm_backend:-qemu}" = bhyve ] && [ -n "${vm_name:-}" ] || return 0
	[ -e "$vmm_devdir/$vm_name" ] || return 0
	vm_leaked=1
	if vm_destroy; then
		echo "VM_LEFT_BEHIND: $vm_name existed after bhyve exited; destroyed"
	else
		echo "VM_DESTROY_FAILED: $vm_name still exists (see $work/bhyvectl.log)"
	fi
}
vm_traps() {
	trap vm_cleanup EXIT
	trap 'vm_cleanup; exit 129' HUP
	trap 'vm_cleanup; exit 130' INT
	trap 'vm_cleanup; exit 143' TERM
}
# --- end of the vm cleanup
# The monitor watches this file for writes: it exists before the hypervisor
# starts (QEMU and bhyve open it without replacing it).
: > "$log"
if [ "$vm_backend" = qemu ]; then
qmp=$work/qmp.sock
cat > "$work/qmp-events.py" <<'EOF'
import json, socket, sys, time
path, out = sys.argv[1], sys.argv[2]
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
deadline = time.monotonic() + 30
while True:
    try:
        s.connect(path); break
    except OSError:
        if time.monotonic() > deadline: sys.exit(1)
        time.sleep(0.2)
buf = b''
with open(out, 'w') as f:
    while True:
        d = s.recv(65536)
        if not d: break
        buf += d
        while b'\n' in buf:
            line, buf = buf.split(b'\n', 1)
            if not line.strip(): continue
            msg = json.loads(line)
            f.write(json.dumps(msg) + '\n'); f.flush()
            if 'QMP' in msg: s.sendall(b'{"execute":"qmp_capabilities"}\r\n')
EOF
# SINGLE_USER_SHELL needs console input: a socket chardev that still logs
# everything the guest prints to the serial log.
serial_args="-serial file:$log"
console_sock=$work/console.sock
[ -z "${SINGLE_USER_SHELL:-}" ] || serial_args="-chardev socket,id=con0,path=$console_sock,server=on,wait=off,logfile=$log,logappend=on -serial chardev:con0"
set -- "$qemu" -L "$qemu_data" -accel tcg,thread=multi -machine q35 -cpu max \
    -m "$mem" -smp "$cpus" \
    -drive "file=$work/guest.img,format=raw,if=none,id=root,snapshot=on" \
    -device virtio-blk-pci,drive=root,bootindex=1 \
    -drive "file=$work/results.img,format=raw,if=none,id=results" \
    -device virtio-blk-pci,drive=results,serial=kyua-results \
    -netdev hubport,id=n0,hubid=0 -device virtio-net-pci,netdev=n0 \
    -display none -monitor none $serial_args \
    -qmp "unix:$qmp,server=on,wait=off"
[ -z "$src_image" ] || set -- "$@" \
    -drive "file=$src_image,format=raw,if=none,id=src,readonly=on" \
    -device virtio-blk-pci,drive=src,serial=usr-src
[ -z "$ports_image" ] || set -- "$@" \
    -drive "file=$ports_image,format=raw,if=none,id=ports,readonly=on" \
    -device virtio-blk-pci,drive=ports,serial=usr-ports
[ "$scratch_disk" = 0 ] || set -- "$@" \
    -drive "file=$work/scratch.img,format=raw,if=none,id=scratch" \
    -device virtio-blk-pci,drive=scratch,serial=kyua-scratch
printf '%s\n' "$@" > "$work/command.txt"
vm_traps
"$@" > "$work/qemu.log" 2>&1 &
qpid=$!
echo "$qpid" > "$work/qemu.pid"
python3.12 "$work/qmp-events.py" "$qmp" "$work/qmp-events.jsonl" 2>"$work/qmp.err" &
mpid=$!
else
# --- bhyve command (tests/vm-provider-bhyve.sh runs this block)
# The QEMU command's devices in the same order, so the guest numbers its
# disks the same (vtbd0 root, vtbd1 results, then the source, ports and
# scratch disks) with the same serials; the NIC has no backend, like QEMU's
# lone hub port.  Monitor mode without -N: a guest reboot makes the monitor
# parent re-initialize the VM and fork a new VM child on the same,
# written, guest.img, which is what QEMU's reboot does (the capsule_pid1
# pins that reboot need it).  The console is com1 on stdio: stdout appends
# to the serial log, stdin is the named pipe console.fifo, opened
# read-write so that bhyve never reads an end of file and SINGLE_USER_SHELL
# can type into it; a re-initialized VM's child inherits both.
console_sock=$work/console.fifo
mkfifo "$console_sock"
# bhyve binds its bhyvectl control socket under rundir; the default,
# /var/run/bhyve, is root's, so an unprivileged bhyve exits 71 there.
set -- "$bhyve" -c "$cpus" -m "${mem}M" -H -P -u -M \
    -o "rundir=$work" \
    -l "bootrom,$bhyve_uefi" -l com1,stdio \
    -s 0,hostbridge -s 31,lpc \
    -s "2,virtio-blk,$work/guest.img" \
    -s "3,virtio-blk,$work/results.img,ser=kyua-results" \
    -s 4,virtio-net
[ -z "$src_image" ] || set -- "$@" -s "5,virtio-blk,$src_image,ro,ser=usr-src"
[ -z "$ports_image" ] || set -- "$@" -s "6,virtio-blk,$ports_image,ro,ser=usr-ports"
[ "$scratch_disk" = 0 ] || set -- "$@" -s "7,virtio-blk,$work/scratch.img,ser=kyua-scratch"
[ "${bhyve_nested_svm:-0}" = 0 ] || set -- "$@" -o x86.nested_svm=true
set -- "$@" "$vm_name"
printf '%s\n' "$@" > "$work/command.txt"
vm_traps
python3.12 -I -c "$VM_PDEATHSIG_EXEC" "$$" "$@" 0<> "$console_sock" >> "$log" 2> "$work/bhyve.log" &
qpid=$!
echo "$qpid" > "$work/bhyve.pid"
# --- end of the bhyve command
mpid=
fi
end=$run_deadline forced=0
fatal='panic:|Fatal trap|entering recovery|Enter full pathname of shell|mountroot>|Going nowhere without my init|could not quiesce init|init died'
# SINGLE_USER_SHELL: the run expects PID 1 to enter single-user once; the
# monitor answers the shell prompt with this guest path instead of stopping.
[ -z "${SINGLE_USER_SHELL:-}" ] ||
	fatal='panic:|Fatal trap|mountroot>|Going nowhere without my init|could not quiesce init|init died'
# bhyve's UEFI firmware starts its shell when it found nothing to boot.
[ "$vm_backend" = qemu ] || fatal="$fatal|UEFI Interactive Shell"
# A lock order reversal stops the run unless it matches known-lor.txt (a
# recorded false positive, reported as KNOWN_LOR).  FATAL_LOR=no only keeps
# the guest running (a comparison sweep reads the reversals from the serial
# log); an unknown reversal still makes the run VM_NOT_CLEAN.
known_lor=$(dirname "$0")/known-lor.txt
monitor=$(dirname "$0")/vm-monitor.py
unknown_lor() {
	grep -aq 'lock order reversal' "$log" 2>/dev/null || return 1
	ul=0; python3.12 -I "$monitor" --has-unknown-lor "$log" "$known_lor" || ul=$?
	case $ul in
	0)	return 0 ;;
	1)	return 1 ;;
	*)	echo "vm-monitor could not classify the reversals (exit $ul): counted as unknown"
		return 0 ;;
	esac
}
# --- monitor (tests/vm-provider-kill-after-exit.sh runs this block)
# vm-monitor.py waits on the hypervisor's exit, the serial log's writes and
# the deadline (one kqueue, no polling), stops the guest on a fatal console
# line or an unknown reversal (after a short grace, unless the guest exits
# first) or at the deadline (bhyve: after an NMI capture of the guest's
# stacks), and returns once the hypervisor has exited: 0 by itself, 3
# stopped for a problem, 4 at the deadline, 5 gone before it could be
# watched (not clean: nothing was checked live).  Anything else is the monitor
# failing; the guest is then stopped here so the run still ends with its
# results and verdict.
set --
if [ "${vm_backend:-qemu}" = bhyve ]; then
	set -- --label bhyve --bhyvectl "$bhyvectl" --vm-name "$vm_name" \
	    --vmm-devdir "$vmm_devdir"
fi
if [ -n "${SINGLE_USER_SHELL:-}" ]; then
	set -- "$@" --answer 'Enter full pathname of shell.*: $' \
	    --answer-text "$SINGLE_USER_SHELL" --console "$console_sock"
	[ -z "${SINGLE_USER_PASSWORDS:-}" ] ||
	    set -- "$@" --passwords "$SINGLE_USER_PASSWORDS"
	python3.12 -I "$monitor" --pid "$qpid" --log "$log" --deadline "$end" \
	    --progress "$work/progress.txt" \
	    --fatal "$fatal" --known "$known_lor" --fatal-lor "${FATAL_LOR:-yes}" \
	    "$@" > "$work/monitor.out" &
else
	python3.12 -I "$monitor" --pid "$qpid" --log "$log" --deadline "$end" \
	    --progress "$work/progress.txt" \
	    --fatal "$fatal" --known "$known_lor" --fatal-lor "${FATAL_LOR:-yes}" \
	    "$@" &
fi
wpid=$!
mrc=0; wait "$wpid" || mrc=$?
case $mrc in
0)	;;
3|4|5)	forced=1 ;;
*)	echo "vm-monitor failed (exit $mrc): stopping the guest"; forced=1
	vm_force_stop ;;
esac
rc=0; wait "$qpid" 2>/dev/null || rc=$?
vm_reaped=1
[ -z "${SINGLE_USER_SHELL:-}" ] || cat "$work/monitor.out"
# --- end of the monitor
# The hypervisor is reaped: a VM it left behind is destroyed and makes the
# run not clean; nothing is left for the traps.
vm_cleanup
trap - EXIT HUP INT TERM
n=$(grep -ac 'lock order reversal' "$log" 2>/dev/null || true)
# --- LOR verdict (tests/vm-provider-known-lor.sh runs this block)
# The monitor classifies only complete reports while the guest runs: one printed
# just before the guest powered off is decided here, on the whole log.
lor_unknown=0
if unknown_lor; then
	lor_unknown=1
	echo "UNKNOWN_LOR (a reversal matches no known-lor.txt entry; see the serial log)"
elif [ "${n:-0}" -gt 0 ]; then
	echo "KNOWN_LOR=$n (matched known-lor.txt; see the serial log)"
fi
# --- end of the LOR verdict
[ -z "$mpid" ] || wait "$mpid" 2>/dev/null || true
mkdir -p "$work/results"
bsdtar -xf "$work/results.img" -C "$work/results" 2>/dev/null || echo "results disk: no archive"
# --- vm exit (tests/vm-provider-bhyve.sh runs this block)
# What the hypervisor's exit status says (rc), and whether the guest powered
# off (guest_off).  QEMU: 0 is a clean exit; the guest powered off when QMP
# reported a guest-initiated SHUTDOWN.  bhyve (bhyve(8) EXIT STATUS; the
# monitor-mode parent passes its child's on): 1 powered off, 2 halted,
# 3 triple fault, 4 an error (also a destroyed VM, or the parent's report
# of a killed child), 5 suspended; a guest reboot is no exit (the parent
# boots the VM again), so 0 is unexpected; 126 and 127 are the start
# wrapper's own failures (VM_PDEATHSIG_EXEC); 128+N killed by signal N.
# Only a powered-off guest is a clean bhyve exit.
vm_exit_meaning() {
	case ${vm_backend:-qemu}:$1 in
	qemu:0)	echo exited ;;
	bhyve:0) echo unexpected-0 ;;
	bhyve:1) echo powered-off ;;
	bhyve:2) echo halted ;;
	bhyve:3) echo triple-fault ;;
	bhyve:4) echo error-or-destroyed ;;
	bhyve:5) echo suspended ;;
	bhyve:126|bhyve:127) echo wrapper-failed ;;
	*:129|*:1[3-9][0-9]|*:2[0-4][0-9]|*:25[0-5]) echo "signal-$(($1 - 128))" ;;
	*)	echo error ;;
	esac
}
guest_off=0 vm_exit_ok=0
case ${vm_backend:-qemu} in
qemu)
	[ "$rc" != 0 ] || vm_exit_ok=1
	python3.12 -c 'import json,sys
ev=[json.loads(l) for l in open(sys.argv[1]) if l.strip()]
sys.exit(0 if any(e.get("event")=="SHUTDOWN" and e.get("data",{}).get("guest") is True and e["data"].get("reason")=="guest-shutdown" for e in ev) else 1)' "$work/qmp-events.jsonl" 2>/dev/null && guest_off=1 ;;
bhyve)
	[ "$rc" != 1 ] || vm_exit_ok=1 guest_off=1 ;;
esac
# --- end of the vm exit
# --- pair check (tests/vm-provider-bhyve.sh runs this block)
# PAIR_WITH again, after the run: a pair started together finds the other
# side's record now (pair_check, backend selection).  A side that has not
# started is left to its own check, which finds this run's record.
pair_mismatch=0
if [ -n "${PAIR_WITH:-}" ]; then
	if ! pair_check; then
		pair_mismatch=1
		echo "PAIR_BACKEND_MISMATCH: this run used $vm_backend, its pair $PAIR_WITH used $pair_backend"
	elif [ -z "$pair_backend" ]; then
		echo "PAIR_WITH: $PAIR_WITH has recorded no backend yet; its own check compares with this run"
	fi
fi
# --- end of the pair check
# --- stack-tier verdict (tests/vm-provider-stack-tier-verdict.sh runs this block)
# STACK_TIER=1 also needs the results disk's tier.txt, which tar writes whole,
# to show the tier met and its test issuers created (when its suites need
# them: required=no says they do not; a line without the field needs them)
# and all freed: a kernel message landing mid-line on the console can hide a
# STACK_TIER_FAIL line.
stack_tier_met() {
	[ "$stack_tier_request" = 1 ] || return 0
	t=$work/results/kyua-results/tier.txt
	[ -f "$t" ] && grep -qx 'stack-tier=yes' "$t" &&
	    awk '$1 == "STACK_TIER:" && $4 ~ /^created=[0-9]+$/ && $5 ~ /^live=[0-9]+$/ {
		split($4, c, "="); split($5, l, "=")
		ok = (($7 == "required=no" || c[2] + 0 > 0) && l[2] + 0 == 0)
	    } END { exit !ok }' "$t"
}
# --- end of the stack-tier verdict
# SINGLE_USER_SHELL: the prompt was answered (once: a second prompt stops the
# run) and the single-user shell reported its own checks passed.
single_user_passed() {
	{ [ -z "${SINGLE_USER_PASSWORDS:-}" ] ||
	  grep -qx "CONSOLE_PASSWORD_SENT $(echo $SINGLE_USER_PASSWORDS | wc -w | tr -d ' ')" \
	      "$work/monitor.out" 2>/dev/null; } &&
	grep -qx CONSOLE_ANSWERED "$work/monitor.out" 2>/dev/null &&
	    LC_ALL=C tr -d '\r' < "$log" | grep -aqx 'SINGLE_USER_SHELL_PASS'
}
# --- shutdown-script verdict (tests/vm-provider-shutdown-script.sh runs this block)
# SHUTDOWN_SCRIPT: its own checks passed, and it powered the guest off
# itself (it never returned to the standard poweroff).
shutdown_script_passed() {
	LC_ALL=C tr -d '\r' < "$log" | grep -aqx 'SHUTDOWN_SCRIPT_PASS' &&
	    ! LC_ALL=C tr -d '\r' < "$log" | grep -aq '^SHUTDOWN_SCRIPT_RETURNED'
}
# --- end of the shutdown-script verdict
verdict=VM_NOT_CLEAN
if [ $forced = 0 ] && [ $lor_unknown = 0 ] && [ $vm_exit_ok = 1 ] && [ "${vm_leaked:-0}" = 0 ] &&
    [ "$pair_mismatch" = 0 ] &&
    [ $guest_off = 1 ] && stack_tier_met &&
    [ "$(cat "$work/results/kyua-results/kyua-test.status" 2>/dev/null)" = 0 ] &&
    LC_ALL=C tr -d '\r' < "$log" | grep -aqx 'KYUA_VM_DONE' &&
    ! LC_ALL=C tr -d '\r' < "$log" | grep -aq '^STACK_TIER_FAIL' &&
    [ "$(LC_ALL=C tr -d '\r' < "$log" | grep -acx 'TEST_KERNEL_PROOF_PASS')" = 1 ] &&
    ! LC_ALL=C tr -d '\r' < "$log" | grep -aq '^TEST_KERNEL_PROOF_FAIL' &&
    { [ "$plane_off" = 1 ] && LC_ALL=C tr -d '\r' < "$log" | grep -aqx 'PLANEOFF_READY' ||
      { LC_ALL=C tr -d '\r' < "$log" | grep -aqx 'PLANEON_GATE_PASS' &&
        LC_ALL=C tr -d '\r' < "$log" | grep -aqx 'BSDTIME_LIFECYCLE_PASS'; }; } &&
    { [ -z "$extra_script" ] ||
      [ "$(cat "$work/results/kyua-results/extra.exit" 2>/dev/null)" = 0 ]; } &&
    { [ -z "$shutdown_script" ] || shutdown_script_passed; } &&
    { [ "$reroot" = 0 ] || { LC_ALL=C tr -d '\r' < "$log" | grep -aq '^REROOT_AFTER: pid1=capsule ' &&
      ! LC_ALL=C tr -d '\r' < "$log" | grep -aq '^REROOT_FAIL'; }; } &&
    { [ -z "${SINGLE_USER_SHELL:-}" ] || single_user_passed; } &&
    grep -aq 'Powering system off' "$log" && ! grep -aqE "$fatal" "$log"; then
	verdict=VM_CLEAN
fi
# The conditions above, read again one by one when the run is not clean, so
# that it always says why (VM_NOT_CLEAN_REASON; the conjunction stays the
# verdict).
if [ "$verdict" = VM_NOT_CLEAN ]; then
	ncr() { echo "VM_NOT_CLEAN_REASON: $*"; }
	logq() { LC_ALL=C tr -d '\r' < "$log" | grep -aq "$@"; }
	[ $forced = 0 ] || ncr "forced: the guest was stopped, it did not power off by itself"
	[ $lor_unknown = 0 ] || ncr "an unknown lock order reversal"
	[ $vm_exit_ok = 1 ] || ncr "${vm_backend}_exit=$rc ($(vm_exit_meaning "$rc"))"
	[ $guest_off = 1 ] || ncr "the guest did not power off"
	[ "${vm_leaked:-0}" = 0 ] || ncr "the bhyve VM $vm_name was left behind"
	[ "$pair_mismatch" = 0 ] || ncr "PAIR_BACKEND_MISMATCH: the pair ran on two backends"
	stack_tier_met || ncr "the stack tier was asked for and not met"
	[ "$(cat "$work/results/kyua-results/kyua-test.status" 2>/dev/null)" = 0 ] ||
	    ncr "kyua test status $(cat "$work/results/kyua-results/kyua-test.status" 2>/dev/null || echo missing)"
	logq -x 'KYUA_VM_DONE' || ncr "no KYUA_VM_DONE"
	! logq '^STACK_TIER_FAIL' || ncr "STACK_TIER_FAIL"
	[ "$(LC_ALL=C tr -d '\r' < "$log" | grep -ac -x 'TEST_KERNEL_PROOF_PASS')" = 1 ] ||
	    ncr "TEST_KERNEL_PROOF_PASS not seen exactly once"
	! logq '^TEST_KERNEL_PROOF_FAIL' || ncr "TEST_KERNEL_PROOF_FAIL"
	{ [ "$plane_off" = 1 ] && logq -x 'PLANEOFF_READY' ||
	  { logq -x 'PLANEON_GATE_PASS' && logq -x 'BSDTIME_LIFECYCLE_PASS'; }; } ||
	    ncr "the tier gate did not pass (PLANEOFF_READY, or PLANEON_GATE_PASS and BSDTIME_LIFECYCLE_PASS)"
	[ -z "$extra_script" ] ||
	    [ "$(cat "$work/results/kyua-results/extra.exit" 2>/dev/null)" = 0 ] ||
	    ncr "EXTRA_SCRIPT exit $(cat "$work/results/kyua-results/extra.exit" 2>/dev/null || echo missing)"
	[ -z "$shutdown_script" ] || shutdown_script_passed || ncr "SHUTDOWN_SCRIPT did not pass"
	[ "$reroot" = 0 ] || { logq '^REROOT_AFTER: pid1=capsule ' && ! logq '^REROOT_FAIL'; } ||
	    ncr "the reroot into Capsule did not complete"
	[ -z "${SINGLE_USER_SHELL:-}" ] || single_user_passed || ncr "the single-user shell did not pass"
	grep -aq 'Powering system off' "$log" || ncr "no 'Powering system off' on the console"
	! grep -aqE "$fatal" "$log" || ncr "a fatal console pattern matched"
fi
# --- phase verdict (tests/vm-provider-phase-bounds.sh runs this block)
# A step that ran out the run deadline, or a lifecycle dependency that was
# stopped or could not be read, is never clean, whatever else passed.  The
# console line can be broken by a kernel message landing in it, so the
# files the guest writes for the same facts in the exported results count
# too (tar writes them whole).  PHASE_STEP_LEFTOVER is not here: it is
# shown in the summary below as evidence and is not a verdict (the kyua
# step's leftovers are processes test programs leaked, which the suites'
# own results judge).
if LC_ALL=C tr -d '\r' < "$log" | grep -aqE '(PHASE_STEP_EXPIRED step=|^PHASE_DEPENDENCY_STOPPED|^PHASE_DEPENDENCY_UNKNOWN)' ||
    [ -e "$work/results/kyua-results/phase-expired" ] ||
    [ -e "$work/results/kyua-results/phase-dependency" ]; then
	verdict=VM_NOT_CLEAN
fi
# --- end of the phase verdict
# --- suspended pools, host (tests/vm-provider-suspended-pools.sh runs this block)
if [ -s "$work/results/kyua-results/suspended-pools" ]; then
	echo "SUSPENDED_POOLS: $(tr '\n' ' ' < "$work/results/kyua-results/suspended-pools")"
	verdict=VM_NOT_CLEAN
fi
# --- end of the suspended pools, host
echo "${vm_backend}_exit=$rc ($(vm_exit_meaning "$rc")) forced=$forced guest_poweroff=$guest_off backend=$vm_backend"
LC_ALL=C tr -d '\r' < "$log" | grep -aE '^(TIER_INFO: (KERNEL_TIER|TEST_KERNEL|stack-tier)=|STACK_TIER|REROOT_|TEST_KERNEL_PROOF|PLANEON_GATE|PLANEOFF|KYUA_SUMMARY|PLANEON_PID1|PLANEON_ISOLATION|BSDTIME|PHASE_RESERVE|PHASE_STEP_EXPIRED|PHASE_DEPENDENCY_STOPPED|PHASE_DEPENDENCY_UNKNOWN|PHASE_EXPIRY|PHASE_STEP_LEFTOVER|KYUA_REPORTS_SKIPPED|KYUA_RESULTS_DISK)' || true
# Host load over the run and the guest's last progress line (vm-monitor).
if [ -s "$work/progress.txt" ]; then
	awk '$1 == "LOAD" { n++; if (n == 1) first = $3; last = $3; if ($3 + 0 > peak + 0) peak = $3
		for (i = 6; i <= NF; i++) { split($i, kv, "=")
			if (kv[2] + 0 > max[kv[1]] + 0) max[kv[1]] = kv[2] } }
	    END { if (n) printf "HOST_LOAD samples=%d start=%s peak=%s end=%s max_qemus=%d max_vms=%d max_slots=%d max_heavy_build_lockf=%d backend=%s\n",
		n, first, peak, last, max["qemus"], max["vms"], max["slots"], max["heavy_build_lockf"], backend }' \
	    backend="$vm_backend" "$work/progress.txt"
	awk '$1 == "PROGRESS" { l = $0 } END { if (l != "") { sub(/^PROGRESS /, "", l); print "LAST_PROGRESS at=" l } }' \
	    "$work/progress.txt"
fi
# --- guest stall, host (tests/vm-provider-guest-stall.sh runs this block)
# The guest's stall record (guest stall, guest), next to HOST_LOAD: one
# GUEST_STALL line, then a GUEST_STALL_GAP line per stall.  gap= is the
# interval between the sampler's lines (the stall itself is about one period
# shorter), idle= the guest's idle CPU over it, cases= the cases running
# during it from results.db: "unattributed" without sqlite3 here or with no
# committed result (kyua commits at its end, so an expired step has none),
# "between cases" when none was running.  recorder= says how the recording
# ended: stopped, died (the record stops early) or unfinished (the guest
# never reached the stop, as after an expiry).  Evidence, not a verdict: a
# timeout under host load is rerun at low load before it counts
# (process.md).
gs=$work/results/kyua-results/guest-stalls
if [ -f "$gs" ]; then
	gs_rec=$(cat "$gs.status" 2> /dev/null || true)
	case $gs_rec in
	stopped|died) ;;
	*) gs_rec=unfinished ;;
	esac
	read -r gs_n gs_max gs_at <<-GS
	$(awk 'NR == 1 || $2 > max { max = $2; at = $1 } END { print NR + 0, max + 0, at + 0 }' "$gs")
	GS
	if [ "$gs_n" -eq 0 ]; then
		echo "GUEST_STALL count=0 recorder=$gs_rec"
	else
		echo "GUEST_STALL count=$gs_n max=${gs_max}s at=$(date -u -r "$gs_at" +%Y-%m-%dT%H:%M:%SZ) recorder=$gs_rec"
		db=$work/results/kyua-results/results.db
		gs_attr=no
		if [ -s "$db" ] && command -v sqlite3 > /dev/null 2>&1 &&
		    [ "$(sqlite3 -readonly "$db" 'SELECT count(*) FROM test_results' 2> /dev/null)" -gt 0 ] 2> /dev/null; then
			gs_attr=yes
		fi
		while read -r gs_end gs_gap gs_idle; do
			gs_cases=unattributed
			if [ "$gs_attr" = yes ]; then
				gs_cases=$(sqlite3 -readonly "$db" \
				    "SELECT group_concat(p.relative_path || ':' || c.name, ',')
				    FROM test_results r
				    JOIN test_cases c ON r.test_case_id = c.test_case_id
				    JOIN test_programs p ON c.test_program_id = p.test_program_id
				    WHERE r.start_time <= $((gs_end * 1000000))
				    AND r.end_time >= $(((gs_end - gs_gap) * 1000000))" 2> /dev/null) ||
				    gs_cases=unattributed
				[ -n "$gs_cases" ] || gs_cases="between cases"
			fi
			echo "GUEST_STALL_GAP gap=${gs_gap}s idle=${gs_idle:-?}% end=$(date -u -r "$gs_end" +%Y-%m-%dT%H:%M:%SZ) cases=$gs_cases"
		done < "$gs"
	fi
fi
# --- end of the guest stall, host
# --- deferred tiers (tests/vm-provider-deferred-tiers.sh runs this block)
nskip=$(LC_ALL=C tr -d '\r' < "$log" | sed -n '/^KYUA_SKIPPED_LIST_BEGIN$/,/^KYUA_SKIPPED_LIST_END$/p' | grep -c ' -> ' || true)
echo "skipped=$nskip (a skip in a plane-on suite is not a pass; see KYUA_SKIPPED_LIST in $log)"
# Cases that named the tier they belong to: the run is not complete without
# a run of the same stage and suites in that tier.
deferred_known=
for token in DEFERRED_ENFORCED_TIER DEFERRED_PLANEOFF_TIER DEFERRED_PLANEON_TIER \
    DEFERRED_DEVICE_TIER DEFERRED_STACK_TIER DEFERRED_PID1_ONLY DEFERRED_SOURCE_TIER DEFERRED_KNOB_TIER \
    DEFERRED_GUEST_SETUP DEFERRED_DISPOSABLE_GUEST DEFERRED_TEST_KERNEL_TIER \
    DEFERRED_RACCT_ZERO_TIER DEFERRED_QUOTA_KERNEL_TIER \
    DEFERRED_DEBUG_KERNEL_TIER DEFERRED_ZFS_ROOT_TIER DEFERRED_UFS_ROOT_TIER \
    DEFERRED_SOAK_TIER \
    DEFERRED_PRODUCTION_KERNEL_TIER DEFERRED_PANIC_RUN DEFERRED_CHAN_PID1_BOOT \
    DEFERRED_SB_PREBIND_BOOT DEFERRED_LA57_TIER DEFERRED_NGROUPS_TIER \
    "configuration property 'authority_anchor'" \
    "configuration property 'rdom_scremote_hang'"; do
	case $token in DEFERRED_*) deferred_known="$deferred_known $token";; esac
	ndefer=$(LC_ALL=C tr -d '\r' < "$log" | sed -n '/^KYUA_SKIPPED_LIST_BEGIN$/,/^KYUA_SKIPPED_LIST_END$/p' | grep -c "$token" || true)
	[ "$ndefer" -eq 0 ] || case $token in
	DEFERRED_ENFORCED_TIER)
		echo "DEFERRED_TO_ENFORCED_TIER=$ndefer (run PLANE_OFF=1 with the same stage and suites; not a pass)";;
	DEFERRED_KNOB_TIER)
		echo "DEFERRED_TO_KNOB_TIER=$ndefer (cases that need a fault knob of options DQ_FAULT_INJECTION or the dq(4) test access: run KERNEL_TIER=test with a GENERIC-TEST stage and the same suites, with LOADER_EXTRA=debug.dq.unverified_open=\"1\" for the dq test access; not a pass)";;
	DEFERRED_PLANEOFF_TIER)
		echo "DEFERRED_TO_PLANEOFF_TIER=$ndefer (test-local stacks: run PLANE_OFF=1, and their unit cases on the stack tier; not a pass)";;
	DEFERRED_PLANEON_TIER)
		echo "DEFERRED_TO_PLANEON_TIER=$ndefer (they need Capsule as PID 1: run without PLANE_OFF with the same stage and suites; not a pass)";;
	DEFERRED_STACK_TIER)
		echo "DEFERRED_TO_STACK_TIER=$ndefer (run on GENERIC-TEST with KERNEL_TIER=test PLANE_OFF=1 and kern.mac_capability.test_issuer=1; not a pass)";;
	DEFERRED_PID1_ONLY)
		echo "DEFERRED_PID1_ONLY=$ndefer (they need the PID 1 Capsule; no tier runs them; not a pass)";;
	DEFERRED_SOURCE_TIER)
		echo "DEFERRED_TO_SOURCE_TIER=$ndefer (they read /usr/src: run with SRC_IMAGE; not a pass)";;
	DEFERRED_GUEST_SETUP)
		echo "DEFERRED_GUEST_SETUP=$ndefer (they need a guest setup no tier provides yet, such as a scratch disk or a stopped devd; not a pass)";;
	DEFERRED_TEST_KERNEL_TIER)
		echo "DEFERRED_TO_TEST_KERNEL_TIER=$ndefer (run on GENERIC-TEST with KERNEL_TIER=test; not a pass)";;
	DEFERRED_RACCT_ZERO_TIER)
		echo "DEFERRED_TO_RACCT_ZERO_TIER=$ndefer (run with RACCT_TUNABLE_ZERO=1; not a pass)";;
	DEFERRED_QUOTA_KERNEL_TIER)
		echo "DEFERRED_TO_QUOTA_KERNEL_TIER=$ndefer (run with a stage whose kernel has options QUOTA, such as GENERIC; not a pass)";;
	DEFERRED_DEBUG_KERNEL_TIER)
		echo "DEFERRED_TO_DEBUG_KERNEL_TIER=$ndefer (they check through WITNESS or INVARIANTS: run with a stage whose kernel has both, such as GENERIC; not a pass)";;
	DEFERRED_ZFS_ROOT_TIER)
		echo "DEFERRED_TO_ZFS_ROOT_TIER=$ndefer (they check a ZFS behaviour: run with ROOT_FS=zfs and the same stage and suites; not a pass)";;
	DEFERRED_UFS_ROOT_TIER)
		echo "DEFERRED_TO_UFS_ROOT_TIER=$ndefer (they check a UFS behaviour: run without ROOT_FS=zfs, a UFS root, with the same stage and suites; not a pass)";;
	DEFERRED_PRODUCTION_KERNEL_TIER)
		echo "DEFERRED_TO_PRODUCTION_KERNEL_TIER=$ndefer (they check a kernel without a test option: run with a stage whose kernel is GENERIC or GENERIC-NODEBUG; not a pass)";;
	DEFERRED_CHAN_PID1_BOOT)
		echo "DEFERRED_TO_CHAN_PID1_BOOT=$ndefer (they read what the PID 1 fixture recorded at boot: run sys/kern/channel_inject_test:pid1_system_route alone with PLANE_OFF=1 INIT_PATH=/usr/tests/sys/kern/channel_inject_init; not a pass)";;
	DEFERRED_SB_PREBIND_BOOT)
		echo "DEFERRED_TO_SB_PREBIND_BOOT=$ndefer (they read what the PID 1 fixture recorded at boot: run usr.sbin/switchboard/service_reachability_test:prebind_lookup_answered alone, plane on, with INIT_PATH=/usr/tests/usr.sbin/switchboard/prebind_init; not a pass)";;
	DEFERRED_LA57_TIER)
		echo "DEFERRED_TO_LA57_TIER=$ndefer (they need 57-bit user addresses: run with NEED_LA57=1, which selects the QEMU backend; not a pass)";;
	DEFERRED_NGROUPS_TIER)
		echo "DEFERRED_TO_NGROUPS_TIER=$ndefer (a credential with more supplementary groups than DQ_NGROUPS_MAX: run with LOADER_EXTRA=kern.ngroups=\"4096\" and the same stage and suites; not a pass)";;
	DEFERRED_PANIC_RUN)
		echo "DEFERRED_TO_PANIC_RUN=$ndefer (a case that ends the guest by design: run alone with its KYUA_VARS opt-in; the verdict is the panic text in the serial log; not a pass)";;
	DEFERRED_SOAK_TIER)
		echo "DEFERRED_TO_SOAK_TIER=$ndefer (long runs: run with KYUA_VARS=test_suites.FreeBSD.soak=yes and the same stage and suites; not a pass)";;
	DEFERRED_DISPOSABLE_GUEST)
		echo "DEFERRED_DISPOSABLE_GUEST=$ndefer (destructive cases: run them in a guest of their own with their opt-in, disposable_vm=yes or live_securelevel=yes in KYUA_VARS; not a pass)";;
	"configuration property 'authority_anchor'")
		echo "DEFERRED_TO_ANCHOR_RUN=$ndefer (they anchor the boot: run alone with KYUA_VARS=test_suites.FreeBSD.authority_anchor=1; not a pass)";;
	"configuration property 'rdom_scremote_hang'")
		echo "DEFERRED_TO_SCREMOTE_RUN=$ndefer (the pre-existing PT_SC_REMOTE hang: run alone with KYUA_VARS=test_suites.FreeBSD.rdom_scremote_hang=1 and a short TIMEOUT_S; not a pass)";;
	*)
		echo "DEFERRED_TO_DEVICE_TIER=$ndefer (run without ISOLATION_ENFORCE=1 with the same stage and suites; not a pass)";;
	esac
done
# A skip naming a DEFERRED_* token that the list above does not count is
# reported on no line of its own, and the plain-skip accounting below leaves
# out every DEFERRED_* skip: list each one, and the run is not clean until
# the token is added above (or the test is fixed).
deferred_unknown=$(LC_ALL=C tr -d '\r' < "$log" | sed -n '/^KYUA_SKIPPED_LIST_BEGIN$/,/^KYUA_SKIPPED_LIST_END$/p' |
    grep ' -> ' | awk -v known="$deferred_known" '
	BEGIN { n = split(known, k, " "); for (i = 1; i <= n; i++) ok[k[i]] = 1 }
	match($0, /DEFERRED_[A-Z0-9_]+/) && !(substr($0, RSTART, RLENGTH) in ok)')
ndefer=$(printf '%s' "$deferred_unknown" | grep -c ' -> ' || true)
if [ "$ndefer" -ne 0 ]; then
	echo "DEFERRED_UNKNOWN=$ndefer (skips naming a DEFERRED_* token this runner does not count; not a pass):"
	printf '%s\n' "$deferred_unknown" | grep ' -> ' | sed -e 's/^/DEFERRED_UNKNOWN: /'
	verdict=VM_NOT_CLEAN
fi
# --- end of the deferred tiers
# --- skip accounting (tests/vm-provider-plain-skips.sh runs this block)
skiplist() {
	LC_ALL=C tr -d '\r' < "$log" | sed -n "/^KYUA_$1_LIST_BEGIN\$/,/^KYUA_$1_LIST_END\$/p" |
	    grep ' -> ' | sed -e 's/ *\[[0-9.]*s\]$//' || true
}
# A case skipped because the stage lacks a program or file it requires
# (kyua's require.progs and require.files, atf-sh's atf_require_prog) did
# not run: the stage is incomplete, as with a missing kernel module (below),
# and the run is not clean.  A device a kernel option provides (kcov's
# "Failed to open /dev/kcov") is not a stage input: it stays a plain skip.
prereq_re="Required (program|file) '[^']+' not found|required program [^ ]+ could not be found"
prereq=$(skiplist SKIPPED | grep -E "$prereq_re" || true)
nprereq=$(printf '%s' "$prereq" | grep -c ' -> ' || true)
if [ "$nprereq" -ne 0 ]; then
	echo "STAGE_PREREQ_SKIPPED=$nprereq (the stage lacks a program or file these cases require; not a pass):"
	printf '%s\n' "$prereq" | sed -e 's/^/STAGE_PREREQ_SKIP: /'
	verdict=VM_NOT_CLEAN
fi
# A skip without a DEFERRED_* token, a missing kernel module or a stage
# prerequisite is still a case that did not run, and kyua and the verdict
# count it as a success.  Each is listed so that a VM_CLEAN run is never read
# as a pass of those cases.
plain=$(skiplist SKIPPED | grep -vE "DEFERRED_[A-Z0-9_]+|configuration property 'authority_anchor'|configuration property 'rdom_scremote_hang'|Required kmods are not loaded|$prereq_re" || true)
nplain=$(printf '%s' "$plain" | grep -c ' -> ' || true)
if [ "$nplain" -ne 0 ]; then
	echo "PLAIN_SKIPS=$nplain (skips without a DEFERRED_* token; these cases did not run; not a pass):"
	printf '%s\n' "$plain" | sed -e 's/^/PLAIN_SKIP: /'
fi
# kyua counts an expected failure (atf_tc_expect_*) as a success.
xfail=$(skiplist XFAIL)
nxfail=$(printf '%s' "$xfail" | grep -c ' -> ' || true)
if [ "$nxfail" -ne 0 ]; then
	echo "EXPECTED_FAILURES=$nxfail (cases marked as expected to fail; kyua counts them as passed; not a pass):"
	printf '%s\n' "$xfail" | sed -e 's/^/EXPECTED_FAILURE: /'
fi
# --- end of the skip accounting
# A case kyua skipped for a module that is not loaded did not run: the stage
# or the loader configuration is incomplete, and the run is not clean.
nkmod=$(LC_ALL=C tr -d '\r' < "$log" | sed -n '/^KYUA_SKIPPED_LIST_BEGIN$/,/^KYUA_SKIPPED_LIST_END$/p' | grep -c 'Required kmods are not loaded' || true)
if [ "$nkmod" -ne 0 ]; then
	echo "KMOD_SKIPPED=$nkmod (required kernel modules not loaded; not a pass)"
	verdict=VM_NOT_CLEAN
fi
echo "$verdict"
[ "$verdict" = VM_CLEAN ]
