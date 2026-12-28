# Testing

5BSD tests are ATF programs run by Kyua, the same framework FreeBSD uses;
the FreeBSD Developers' Handbook and atf-c(3), atf-sh(3), kyua(1) and
Kyuafile(5) cover the basics and this chapter does not repeat them. What is
5BSD-specific is where a test has to run. A capability provider cannot be
tested in the process that tests it, a kernel service test cannot run while
PID 1 owns `/dev/mac_capability`, and a Linux syscall or a virtual device is
only proven in a disposable guest. This chapter maps each kind of test to the
tier it needs, shows the two harness patterns every provider ships, and lists
the suites with the command that runs them.

The tree also records testing mandates in its design documents, and they are
enforced by the runners rather than left as advice. The one to carry around
is from `docs/book/src/develop/testing.md`: a skipped privileged test
is not a pass.

## Four execution tiers

| Tier | What it can prove | How you get there |
|---|---|---|
| In-session | protocol encoding, parsers, client libraries, device models with mocked rings; root cases skip | `kyua test` in the object tree or `/usr/tests` |
| VM, plane on | providers over a real channel, capsule and switchboard lifecycle, software attributes, container reclaim | a guest booted with capsule as PID 1 and `kern.mac_capability_isolation.enforce=0` |
| VM, plane off | kernel `mac_capability` services, isolation-policy denials (enforce=1), TrustedZFS handles, raw provider transports that must own `/dev/mac_capability` | `capability_plane="NO"` in loader.conf, stock init runs, `kern.mac_capability_isolation.enforce=1` |
| QEMU or bhyve gate | Linux ABI, OES, mac_abac, WASPNest devices; the host builds, the guest is the only evidence | `tools/test/*-qemu`, `tools/test/linuxulator`, `tests/waspnest` |

A test is written for one tier and skips cleanly in the others, naming the
missing thing, which is how the plane-on runners can treat a skip as a
failure.

## The provider_test pattern

Every provider directory under `usr.sbin/BSD*/tests` has a `provider_test.c`.
It is a plane-on test, not an in-process one: the daemon source is compiled a
second time with a `*_TESTING` define that guards out `main()` and exports
the per-session worker, the test creates a real channel through
`/dev/mac_capability`, forks, runs the worker in the child on the provider
end, and drives the client end with the provider's own client library
exactly as a consumer would (raw libservice(3) sessions carry hand-built
malformed frames). The core of `usr.sbin/BSDTime/tests/Makefile`:

```make
PACKAGE=	bsdtime-tests
TESTSDIR=	${TESTSBASE}/usr.sbin/BSDTime

ATF_TESTS_C+= provider_test
CFLAGS+= -I${SRCTOP}/lib/libtimecmp -I${FIDLGEN.timecmp}
CFLAGS+= -I${SRCTOP}/lib/libfidl/include -I${SRCTOP}/lib/libchannel
CFLAGS+= -I${SRCTOP}/lib/libservice -I${SRCTOP}/sys
SRCS.provider_test= provider_test.c BSDTime.c config.c
CFLAGS.provider_test+= -DBSDTIME_TESTING
LIBADD.provider_test= timecmp fidl_bsd channel service ucl
NO_SHARED.provider_test= yes

.PATH: ${SRCTOP}/usr.sbin/BSDTime
# Bindings generated into the object tree (lib/libfidl/fidl-bindings.mk).
FIDL_BINDINGS+=	timecmp
FIDL_SCHEMAS.timecmp=	lib/libtimecmp/timecmp.fidl
FIDL_LIBRARY.timecmp=	bsd.time.v1
.include "${SRCTOP}/lib/libfidl/fidl-bindings.mk"
.include <bsd.test.mk>
```

The seam in the daemon is small. `usr.sbin/BSDPower/BSDPower_test.h` declares
`bsdpower_test_serve_session(int fd, const char *label, const struct powercmp_config *)`
plus setters for the two values `main()` would otherwise cache before
entering capability mode (the sleep-state mask and the narrowed `/dev/acpi`
descriptor). The label is passed by the test, so per-label policy is exercised
without a switchboard. BSDTime goes further and mints a real
`SYS_GATE_SETTIME` token through the system service so `SET` reaches the gate.

Requirements are set in source rather than in `TEST_METADATA`:

```c
ATF_TC(states_reports_cached_mask);
ATF_TC_HEAD(states_reports_cached_mask, tc)
{ atf_tc_set_md_var(tc, "require.user", "root"); }
ATF_TC_BODY(states_reports_cached_mask, tc)
{
	struct fixture fixture;
	struct powercmp_config config;
	uint32_t supported = UINT32_MAX;

	require_plane();
	make_config(&config, false, NULL);
	fixture_create(&fixture, &config);	/* real libpowercmp client */
	ATF_REQUIRE_EQ(0, powercmp_states(fixture.client, &supported));
	ATF_CHECK_EQ(TEST_STATES, supported);
	fixture_destroy(&fixture);
}
```

`require_plane()` opens `/dev/mac_capability` and calls `atf_tc_skip` with
the errno text when it cannot. The case names in these files are the
checklist a new provider should copy: `*_denied_by_default_policy`,
`*_allowed_reaches_gate` (or `_reaches_device`), and, for FIDL providers,
hand-built frames for `method_before_negotiation_is_rejected`,
`unknown_method_is_rejected`, `short_frame_is_rejected`,
`trailing_bytes_are_rejected`, `*_missing_body_is_rejected`,
`legacy_wire_is_rejected` and `rejects_attached_fd`, plus an
`evolution_test` pairing with a peer built from the next schema version.
Positive, negative, malformed-wire and
policy cases sit in one program with section banners.

A minimal program in this shape compiles against the installed headers with
`cc -o example_test example_test.c -L/usr/lib/private -lprivateatf-c`
(in the tree, `bsd.test.mk` links it for you) and skips in-session with
"no /dev/mac_capability: needs a plane-on VM":

```c
#include <sys/stat.h>
#include <atf-c.h>

static void
require_plane(void)
{
	struct stat st;

	if (stat("/dev/mac_capability", &st) == -1)
		atf_tc_skip("no /dev/mac_capability: needs a plane-on VM");
}

ATF_TC(hello_ok);
ATF_TC_HEAD(hello_ok, tc) { atf_tc_set_md_var(tc, "require.user", "root"); }
ATF_TC_BODY(hello_ok, tc)
{
	require_plane();
	ATF_CHECK_EQ(0, 0);		/* replace: HELLO round trip */
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, hello_ok);
	return (atf_no_error());
}
```

## The fake_service harness

The client library of a provider is tested with no plane and no privilege by
replacing libservice at link time. `lib/libcryptocmp/tests/fake_service.c`
re-implements `service_acquire`, `service_open`, `service_session_create`,
`service_session_call` and the rest of the ABI the client uses, and
synthesizes the provider's reply in-process. The test program links
`fake_service.c` and the client source, and leaves `service` out of `LIBADD`:

```make
ATF_TESTS_C+=client_protocol_test
SRCS.client_protocol_test=client_protocol_test.c fake_service.c cryptocmp.c
NO_SHARED.client_protocol_test=yes
LIBADD.client_protocol_test=pthread
```

The harness API is one arm-the-next-fault setter and a few counters
(`lib/libcryptocmp/tests/fake_service.h`): `fake_service_fault_next()` with
faults such as `FAKE_SERVICE_FAULT_TRUNCATE`, `_WRONG_MAGIC`,
`_WRONG_VERSION`, `_WRONG_OPCODE`, `_POSITIVE_STATUS`, `_MISSING_FD` and
`_UNEXPECTED_FD`; `fake_service_status_next()`; and `fake_service_calls()`,
`fake_service_created()`, `fake_service_closed()`, `fake_service_failed()`.
The counters are how a test proves the client neither leaked a session nor
skipped the RPC. Six libraries carry the pattern (libcryptocmp, libtracecmp,
libauditcmp, liblogcmp, libnotify, libnetworkcmp), each with a
`client_lifecycle_test.c` or `client_protocol_test.c`, and five of them share
`fake_service_max_concurrent()` to assert the client never holds two sessions
at once. These cases use `ATF_TC_WITHOUT_HEAD`, need no root, and run
anywhere.

## Tests that need a real plane

The provider tests, the capsule and switchboard suites and the container
proofs need capsule as PID 1. The in-tree guest rig is
`tools/test/capability-containers/rig/build-image-authority.sh`, which stages
a bootable image with `init_path="/sbin/capsule:/sbin/init:/rescue/init"`, and
`boot-qemu.sh IMG [rw]`, which boots it under QEMU TCG with the serial
console on TCP 4321 and a disk snapshot unless `rw` is given.

Capsule claims `/dev/mac_capability` through the isolation service as soon as
the plane starts, and that claim refuses every other process, root included,
both `open(2)` and `stat(2)` (`EACCES`). A provider test opens the device to
make its own channel, so on a normally booted plane it skips with "capability
plane unavailable: /dev/mac_capability: Permission denied". A plane-on test
image therefore also sets `kern.mac_capability_isolation.enforce=0` in
`/boot/loader.conf` (boot-only, see [Boot Knobs](../operations/boot-knobs.md)):
the resource-access denial is traced and allowed, while ownership denials stay
enforced, so a test can open the device but cannot take over or release
Capsule's claim. For the same reason the suites that start a test-local
Capsule and switchboard (`capd_start_stack`, `capd_launch_capsule`) skip with
"claimed by the live plane" in this tier; they run in a guest with no Capsule
running, which is what `run_capsule_switchboard_capability_tests.sh` below
requires.

The focused cross-daemon suite is run by
`usr.sbin/switchboard/tests/run_capsule_switchboard_capability_tests.sh [-o objtop] [-r results-directory]`
as root in the guest. It refuses to start if a capsule or switchboard is
already running, links static copies of the tools from the object tree so a
tainted root exec cannot bind them to stale installed libraries, stages
`CapabilityKyuafile` (thirteen programs, all `is_exclusive=true`), and runs
one Kyua invocation per named case. Its rule is the strictest in the tree: a
`skipped`, `broken` or `failed` result fails the case, a daemon left running
fails the case, and the run stops at the first failure to avoid contaminated
results.

The rules those tests follow are written down in
`docs/book/src/develop/testing.md`. The test owns every process it starts
and stops its stack before passing; `pkill -f`, `killall` and PID guesses are
forbidden; readiness is event-driven (file events with `capd_wait_file`,
process exit with pwait(1) or kqueue) with no guessed deadline of its own,
never a fixed sleep or a polling loop: the case's ATF timeout bounds a wait
that never ends, and the evidence is printed before the wait; fixtures are built with the tree, not compiled from heredocs at run
time; a denial test checks the exact errno or protocol status and that no
side effect happened. The compiled fixtures are `capd_test_guardian`
(`usr.sbin/capsule/tests`), which starts a protected capsule with pdfork(2)
and keeps the process descriptor as the only termination authority;
`capd_test_harness.sh` beside it, which supplies guarded start, stop and
event waits to shell tests (a case its timeout ends in such a wait has the
wait and the stack's state reported by `capd_cleanup_stack`); `capd_service_fixture` (`lib/libservice/tests`),
a scenario-selected managed service that sends its ready record only after
the observed operation has completed; `capd_protocol_fixture`
(`usr.sbin/switchboard/tests`), which sends deliberately malformed control
requests; and `capd_bootstrap_fixture`, a minimal service-manager double for
capsule bootstrap tests.

## Tests that need the plane off

`tests/sys/mac_capability` drives the kernel services directly by opening
`/dev/mac_capability`. It runs under plain `kyua` in the two VM tiers
described below. Boot a guest with `capability_plane="NO"` (at the loader
prompt or in `/boot/loader.conf`) to keep the plane off: capsule still runs
first but hands off to stock `/sbin/init`, the plane never claims the
device, and the kernel services stay compiled in.
`build-image-authority.sh` does this for you with `CAPLANE_OFF=1`. The old
plane-free `run_tests.sh`, which loaded and unloaded services that are now
compiled in, is retired.

The suite's three fixture services, `mac_capability_test_keystore`,
`mac_capability_test_kernelstore` and `mac_capability_test_cleanup`
(sources in `tests/sys/mac_capability/fixtures`), are built by buildkernel
from `sys/modules` when tests are enabled (or with `ALL_MODULES`) and ship
with the `mac-capability-tests` package, never with a kernel package. They
install in `/usr/tests/sys/mac_capability/fixtures`, off the kernel module
path, so nothing outside the suite loads them by name. The cases load them
themselves: a keystore or kernelstore case kldloads its fixture by absolute
path the first time it connects (`require_fixture()`), and it stays loaded;
the unload cases load and unload the cleanup fixture. No loader
configuration is needed, and a fixture that is missing or refused fails the
case. `vm-provider.sh` reports a run in which kyua skipped any case for a
module that is not loaded (`Required kmods are not loaded`) as
`VM_NOT_CLEAN`. The fixtures register test services: run the suite only in
a disposable guest.
`tests/sys/zfshandle/run_tests.sh` is the TrustedZFS plane-free runner and
needs root and a plane-free boot.

The choice between the two VM tiers is therefore made by what the test must
own. A device-suite test that claims `/dev/mac_capability` is plane-off; an
integration test that talks to a running switchboard is plane-on. One guest
image serves both, rebuilt with or without `CAPLANE_OFF=1`.

`tests/sys/mac_capability` runs in both VM tiers with
`tools/build/fuchsia/vm-provider.sh STAGE WORK "sys/mac_capability"`. The
plane-on run is the standard one. Its isolation cases that expect the policy
to refuse an access (all of `mac_capability_isolation_test`'s denial cases
and `mac_capability_system_test:sysctl_isolation_union_and_subtract`) call
`require_isolation_enforced()` and skip there with the token
`DEFERRED_ENFORCED_TIER`, naming `kern.mac_capability_isolation.enforce=0`,
because that tier's test mode only traces such denials.  The runner counts
them in a `DEFERRED_TO_ENFORCED_TIER=N` line: a plane-on result for this
suite is incomplete until the same stage and suites have also passed in the
enforced tier. They run in the enforced tier, the same command with
`PLANE_OFF=1`: the runner boots `capability_plane="NO"` with
`kern.mac_capability_isolation.enforce=1` (the plane-off default of
`ISOLATION_ENFORCE`) and reports `PLANEOFF_READY` only if the booted value
is the one asked for. The enforced tier is an addition to the plane-on run,
never a substitute: run both.

The production combination, plane on with the policy enforcing, is the third
tier: `ISOLATION_ENFORCE=1` without `PLANE_OFF`.  The gate then checks that
root cannot open the claimed `/dev/mac_capability`.  What this tier proves is
that providers, switchboard and the integration suites work as deployed; run
it with those suites (for example `usr.sbin/switchboard usr.sbin/BSDLog
usr.sbin/BSDNotify sys/dq/dq_bootstrap_test`).  `tests/sys/mac_capability`
drives the device itself and is not part of it.  A case of a deployed-tier
suite that needs the device skips with `DEFERRED_DEVICE_TIER`, counted as
`DEFERRED_TO_DEVICE_TIER=N`: it runs in the plane-on test tier.  Cases that
start a test-local Capsule and switchboard skip with any plane on as
`DEFERRED_PLANEOFF_TIER` (`DEFERRED_TO_PLANEOFF_TIER=N`).  The reverse, a
case that needs Capsule as PID 1 (`dqt_require_plane` in `tests/sys/dq`),
skips on a boot with `capability_plane="NO"` (the plane-off and stack tiers)
as `DEFERRED_PLANEON_TIER` (`DEFERRED_TO_PLANEON_TIER=N`, not a pass) and
fails on any other boot whose PID 1 is not Capsule.  Those that launch
no unit run plane-off on any kernel.  Those that launch units need a unit
issuer, which only PID 1 creates on GENERIC; they call
`capd_require_unit_issuer` and skip elsewhere with `DEFERRED_STACK_TIER`
(`DEFERRED_TO_STACK_TIER=N`, not a pass).  They run on the stack tier:
`GENERIC-TEST` booted plane-off with `kern.mac_capability.test_issuer=1`
(`STACK_TIER=1 KERNEL_TIER=test PLANE_OFF=1`, with `LOADER_EXTRA` holding
the two lines `kern.mac_capability.test_issuer="1"` and
`debug.dq.unverified_open="1"`).  The second gives the suites test access to
dq(4) on `GENERIC-TEST` (`options DQ_TEST_OPEN`): the stack cases that run
a requester attached under `dqpass` (`switchboard_svc_test:fs0_*`) and
`tests/sys/dq` cases fail without it rather than skip.
There a test-local Capsule gets a test issuer until PID 1 anchors the boot
(`options MAC_CAPABILITY_TEST_PERMISSIVE`, mac_capability(4)).  The runner
labels such a run `stack-tier=yes`; `STACK_TIER=1` requires it, so a run that
asks for the stack tier and misses a condition fails (`STACK_TIER_FAIL`)
instead of counting every stack case as deferred.  It passes `stack_tier=1` to the suites so a
missing issuer fails instead of skipping, and fails the run when stack
suites (switchboard, capsule, libservice) ran and no test issuer was
created; a stack-tier run of other suites alone (`sys/dq`) creates none
and can still be clean (`required=no` on its `STACK_TIER:` line).  The harness checks the kernel's
TEST MODE line for each stack it starts, prints the issuer's identity, and
fails a case whose stack leaves a test issuer alive.
`sys/mac_capability/authority_test_issuer_anchor_test` anchors the boot, so
it runs only in a guest of its own, with
`KYUA_VARS=test_suites.FreeBSD.authority_anchor=1`; elsewhere it is counted as
`DEFERRED_TO_ANCHOR_RUN=N`.
`sys/kern/rdom_scremote_test` is the same kind of explicit-run program: its one
case injects `jail_attach(2)` with `PT_SC_REMOTE` into a tracee whose sibling
threads sleep in a pipe read, which hangs the debugger and the tracee on dev
and on the branch (`5bsd-issues/2026-12-08-ptrace-sc-remote-jail-attach-hangs-
with-sleeping-siblings.md`).  Run it alone, with a short `TIMEOUT_S`, as
`KYUA_VARS=test_suites.FreeBSD.rdom_scremote_hang=1`; the expected outcome is
`PHASE_STEP_EXPIRED step=kyua`, `VM_NOT_CLEAN`, no kyua result for the program
and the stacks in `serial.log`.  Elsewhere it is counted as
`DEFERRED_TO_SCREMOTE_RUN=N`, never as a plain skip.
The rdom(4) path pins (`sys/kern/rdom_paths_test`,
`sys/kern/rdom_linux_pins_test`) run on a `GENERIC-TEST` stage with
`KERNEL_TIER=test` and `LOADER_EXTRA` holding the three lines
`mac_test_hooks_load="YES"`, `linux64_load="YES"` and
`debug.dq.unverified_open="1"`, the same on both sides of a pair: `linux64` is for the Linux program, and `debug.dq.unverified_open` is the
dq(4) test access the exec-guard case needs (without it that case skips with
`DEFERRED_KNOB_TIER` and `sys/dq/dq_jail_test` fails).  It and
`sys/mac_capability/authority_issuer_probe_test` read the
`mac_capability:::issuer-decision` probe with dtrace(1); the runner preloads
`dtraceall` for them, since the plane refuses a late kldload.  What happens
when PID 1 itself anchors is the reroot stage: `REROOT=1` with
`KERNEL_TIER=test PLANE_OFF=1` and
`EXTRA_SCRIPT=tests/sys/mac_capability/authority_test_issuer_reroot.sh`.  The
extra script runs with `VM_REROOT=before` on the plane-off boot, the guest
then reroots into Capsule as PID 1 with the plane on (`kenv -u
capability_plane; kenv init_path=/sbin/capsule; reboot -r`), and runs it
again with `VM_REROOT=after` before the suites.  The run is clean only when
both runs exit 0 and Capsule is PID 1 after the reroot.  By default the
script also sets `debug.mac_capability.test_issuer_fail_init` (with
`test_issuer_fail_init_skip=1`), so the issuer PID 1 creates in advance for the
next SwitchBoard start fails after it anchors; `LOADER_EXTRA` with
`vm_reroot_variant="plain"` selects the plain reroot.
`tests/sys/mac_capability/switchboard_no_issuer_reroot.sh` is the same kind of
extra script for SwitchBoard starts under Capsule: the loader
variable `sb_case` is `plain`, `next` (the issuer Capsule
creates in advance for the next start fails once) or `firstboot` (the first
create fails: recovery).  `firstboot` ends in
single-user, so the host reads its result from the serial log; that
single-user asks for root's password, so the run also takes
`SINGLE_USER_PASSWORDS=sbnoissuer`.  Killing
SwitchBoard after boot reboots the system (capsule(8)), so the former `crash`
and `refused` cases are retired; `capsule_pid1_sb_crash_core.sh` and
`capsule_pid1_sb_kill.sh` pin the reboot, and
`capsule_pid1_sb_crash_loop.sh` the crash-loop guard and the kept cores
(five boots and one authenticated single-user: with
`SINGLE_USER_SHELL=/root/vm-extra.sh` and
`SINGLE_USER_PASSWORDS="wrongpw looppw1"`).  The other
`tests/sys/mac_capability/capsule_pid1_*.sh` extra scripts pin the rest of
Capsule's PID-1 duties, each judged from its `PIN_*` console lines because it
ends the guest's boot: `capsule_pid1_power.sh` (a kernel shutdown request,
with `EXTRA_DIR=tests/sys/mac_capability/capsule_pid1_extra`),
`capsule_pid1_reroot.sh` (`reboot -r` under Capsule),
`capsule_pid1_world_stop.sh` (the `kern.init_shutdown_timeout` bound on
stopping SwitchBoard), `capsule_pid1_secure_single.sh` (`shutdown now` on a
console /etc/ttys marks secure gives the single-user shell without a
password, with `SINGLE_USER_SHELL=/root/vm-extra.sh`), and, as a `REROOT=1`
extra script, `capsule_pid1_policy_single.sh` (a rejected `capsule.conf`
enters single-user with its reason and asks for root's password; the loader
variable `pin_case` is `badconf` or `nosm`; with
`SINGLE_USER_SHELL=/root/vm-extra.sh` and
`SINGLE_USER_PASSWORDS="wrongpw pinpw1"`, a wrong password first).  The crash, crash-loop, kill and world-stop
scripts need `LOADER_EXTRA='dtraceall_load="YES"'`.
`usr.sbin/switchboard/tests/rc_units_reroot_test.sh` is the extra script of
the SwitchBoard init pins (`switchboard-init-rescope.md`, SR0) that need boot
configuration or a transition: the loader variable `srcpin_case` is `boot`
(rc.conf knobs read at boot, then a reboot with a firstboot sentinel),
`trans` (a reboot requested during /etc/rc), `reroot` (a reroot requested
during /etc/rc; on dev the reroot hangs at "Trying to mount root", so the
run ends only at its deadline with the failure it printed before the
reroot: give its run a deadline that covers the case's boots), `bgfsck`
(securelevel at the first getty, then an unclean reboot; it needs
`nmdm_load="YES"`) or `single` (`shutdown now`; it needs
`SINGLE_USER_SHELL=/root/vm-extra.sh`).  It reboots the guest plane-on
itself, saving the results as the reroot does, and prints one
`SRCPIN_PASS:` or `SRCPIN_FAIL:` line per pin and a `SRCPIN_SUMMARY`.  The
same pins' full-boot cases are `usr.sbin/switchboard/rc_units_boot_test`
and `getty_test` (plane on) and
`libexec/rc/rc_routing_test` (plane on and `PLANE_OFF=1`).
`tests/sys/mac_capability/switchboard_role_refused_reroot.sh` (with
`SINGLE_USER_SHELL=/root/vm-extra.sh` and
`SINGLE_USER_PASSWORDS="wrongpw sbrolepw"`) sets the test kernel's
`security.cap_exclusion.test_refuse=1` before the reroot, so the first
SwitchBoard start under Capsule runs without the Core role: it must refuse
the boot with the reason on the console, and the boot must end in
single-user without running /etc/rc.  The `usr.sbin/bsd-build` cases that read the
source tree need `SRC_IMAGE` (and `PORTS_IMAGE` for package plans); without it
they are counted as `DEFERRED_TO_SOURCE_TIER=N`.  With the source and
the ports images, a long bsd-build run fills the default 8 GB guest root:
give it `ROOT_SIZE=16g`.  `usr.sbin/capsule/storage_test:disk_import_and_binding`
destroys a disk: when a suite is `usr.sbin/capsule`, the program or the case
(or with `SCRATCH_DISK=1`; a wider selection such as `usr.sbin` gets no disk) the runner attaches a blank
1 GB disk with the serial `kyua-scratch`, preloads zfs, and names the disk
in the case's `scratch-device` input; the case refuses any disk with
another ident.  Cases that need a guest setup no tier provides yet
(`devctl_device_test` with devd and auditd stopped,
`bsd_build_test:generation_reconciliation`'s ACL subtest, which needs root,
md(4) and a kernel with `options UFS_ACL`, as GENERIC has, or else the zfs
module), `disk_import_and_binding` run without its disk, and
`mac_capability_isolation_test:net_sctp_*` without `sctp_load="YES"` in
`LOADER_EXTRA`, skip with
`DEFERRED_GUEST_SETUP` and are counted as `DEFERRED_GUEST_SETUP=N`, not as
passes.  Destructive cases
that need an opt-in and a guest of their own (`disposable_vm=yes`,
`live_securelevel=yes`) skip with `DEFERRED_DISPOSABLE_GUEST`.
A case skipped because the stage lacks a program or file it requires
(kyua's "Required program/file ... not found", atf-sh's required program)
makes the run `VM_NOT_CLEAN` (`STAGE_PREREQ_SKIPPED=N`), as a missing
kernel module does (`KMOD_SKIPPED=N`).  A device only a kernel option
provides (`/dev/kcov`) is not a stage input and stays a plain skip.  A skip
whose `DEFERRED_*` token the runner does not count (a new token not yet added
to its list) is listed as `DEFERRED_UNKNOWN=N`, one `DEFERRED_UNKNOWN:` line
each, and makes the run `VM_NOT_CLEAN`.  Every other skip without a
`DEFERRED_*` token is listed, all of them, as `PLAIN_SKIPS=N` with one
`PLAIN_SKIP:` line each, and expected failures, which kyua counts as passed,
as `EXPECTED_FAILURES=N`; neither changes the verdict, so read `VM_CLEAN`
together with these lines.  The bsd-build cases that wrap a Python unittest
program (`py_unittest` in `bsd_build_test.sh`) fail on an expected failure
and skip, naming each subtest, when any subtest skipped: a bare
`OK (skipped=N)` is not a pass.

`mac_capability_accounting_racct_test` needs a boot with the ignored
`kern.racct.enable=0` tunable: run it with `RACCT_TUNABLE_ZERO=1`; elsewhere
its cases skip with `DEFERRED_RACCT_ZERO_TIER`.  Cases that need the test
kernel's handler park (`debug.mac_capability.test_park_*`, GENERIC-TEST) or its
TrustedZFS verb park (`debug.zfshandle.test_park_*`, `zfshandle_gates_test`)
skip elsewhere with `DEFERRED_TEST_KERNEL_TIER`; run them with
`KERNEL_TIER=test`.  Cases that check a ZFS behaviour of their working
directory (`lib/libmapstate`'s ordered-boot ladder and its ZFS durability
rules) skip on a UFS root with `DEFERRED_ZFS_ROOT_TIER`; run them with
`ROOT_FS=zfs`.  Long runs (`lib/libmapstate`'s soak) skip with
`DEFERRED_SOAK_TIER` unless `KYUA_VARS=test_suites.FreeBSD.soak=yes`.
`sys/dq/dq_creds_test:groups_truncated` needs more supplementary groups
than `DQ_NGROUPS_MAX` and skips with `DEFERRED_NGROUPS_TIER` unless the
guest boots with `LOADER_EXTRA=kern.ngroups="4096"`.
All are counted on their own lines, not as passes.
`sys/vfs/ufs_quota_lock_order` and
`sys/dq/dq_resolve_test:kernel_consumer_quotaon` need a kernel with
`options QUOTA`, which GENERIC and MINIMAL have, and skip on a kernel
configured without it with `DEFERRED_QUOTA_KERNEL_TIER`.  A case that sees its
defect only through WITNESS or INVARIANTS
(`ufs_suspend_atime:closed_at_resume`, `ufs_quota_lock_order`) skips on a
kernel without them (GENERIC-NODEBUG) with `DEFERRED_DEBUG_KERNEL_TIER`.

A `tests/sys/dq` case that needs a fault knob of `options DQ_FAULT_INJECTION`
(`debug.dq.delay_swap_take`, `debug.dq.delay_postop_apply`,
`debug.dq.refuse_postop_reply`, `debug.dq.drop_wakeup`,
`debug.dq.quota_sleep_wait`) calls
`dqt_require_fault_knob` and skips on a kernel without the option with
`DEFERRED_KNOB_TIER`, counted as `DEFERRED_TO_KNOB_TIER=N`: it runs in the
knob tier, `KERNEL_TIER=test` with a GENERIC-TEST stage.

Python is part of the guest test stage, never of base or a base package set
(owner decision, 2026-11-20).  Every image vm-provider.sh builds carries the
packages pinned in `tools/build/fuchsia/test-stage-packages`, extracted under
`/usr/local` (not registered with pkg): Python 3.12 with the `python3` and
`python` commands, pytest, py-dpkt and the nist-kat vectors, the run-time
closure that `sys/opencrypto/runtests`, `sys/kern/sonewconn_overflow`, the
pytest programs (`sys/kern/virtio_iommu_identity_test.py`) and the bsd-build
Python programs need.  They are built from `/usr/obj/5BSD-ports` at the
revision the list names and read from `TEST_PKGDIR`
(`/usr/obj/5BSD-test-packages/All` by default); a run without every pinned
package refuses to start (`TEST_PACKAGES_MISSING`).  To rebuild them, run a
builder guest with `SRC_IMAGE` and `PORTS_IMAGE` that `make install`s
`lang/python3`, `lang/python`, `devel/py-pytest@py312`, `net/py-dpkt@py312`
and `security/nist-kat` offline (distfiles fetched on the host with
`make fetch-recursive DISTDIR=...`) and `pkg create`s their run-time
closure; root on the host is not needed.  A suite that still finds one of
them missing is a stage defect (`STAGE_PREREQ_SKIPPED`).

Cases that drive their private SwitchBoard with `switchboardctl` call
`use_private_control` (`usr.sbin/switchboard/tests/test_helpers.sh`): it runs
`switchboardctl` through `capd_lookup_exec`, which installs the private
Capsule's discovery route (control operation `CTL_OP_LOOKUP`) in the process
slot in place of the inherited one, so a test can never drive the system
SwitchBoard.  The private SwitchBoard admits a copy of the shipped control
bundle registered by the test-local issuer.

Each of these tiers also has a kernel tier.  The main tiers (plane on,
`PLANE_OFF=1`, `ISOLATION_ENFORCE=1`) boot a kernel without any test-kernel
option (`GENERIC`); the knob tier boots `GENERIC-TEST`, which carries every
live option of the test-kernel option ledger, `sys/conf/test-options` (today
`DQ_TEST_OPEN`), and whose knobs the loader sets
(`debug.dq.unverified_open="1"` through `LOADER_EXTRA`).  `KERNEL_TIER`
defaults to `main`; the knob tier must be asked for with `KERNEL_TIER=test`,
and the runner refuses a stage whose kernel carries a test-kernel option
otherwise.  The runner proves the tier rather than trusting a configuration
name: on the host it runs `release/scripts/check-test-kernel.sh` on the
stage's `boot/kernel` (a refusal means a test kernel) and on its whole boot
directory, which must agree, and records the kernel file's SHA-256 and
version string; in the guest the booted `kern.bootfile` must have that
hash, `kern.version` must be that version, and the ledger's knobs must
exist exactly on a test kernel.  Only then does it print
`TIER_INFO: TEST_KERNEL=yes` or `=no` and `TEST_KERNEL_PROOF_PASS`; a run
is `VM_CLEAN` only with exactly one such line and no
`TEST_KERNEL_PROOF_FAIL`.  The proof, every knob's value, the plane state
and the loaded MAC policy modules (`kldstat -v`) are written to `tier.txt`
in the results, next to the Kyua database, and the knobs are appended again
after the suites.

Every guest mounts UFS, and the plane gate needs bsdcrypto, which opens
`/dev/crypto`.  A stage kernel that compiles neither in, such as `MINIMAL`,
gets the stage's `ufs.ko` and `cryptodev.ko` preloaded, since the plane
refuses a late kldload; the runner reads the kernel's symbol table to decide
and prints `BASE_MODULES_HOST: preloaded=...`.  A stage with neither the
module nor its `.ko` stops the run.

A stage's ELF test programs must all come from one checkout. Before it
builds the image the runner reads the source file names recorded in every
ELF program under the stage's `usr/tests`
(`tools/build/fuchsia/check-stage-tests.py`, one `TESTS_SRC_ROOT=` line per
checkout) and stops with `STALE_TESTS` when there is more than one, naming
programs of each minority checkout. A stage copied forward from another
branch's stage with only some test directories reinstalled fails this way:
the oracles that run whole suites (`dq_tree_suites_test`,
`dq_oracle_test`) would otherwise compare another branch's tests. Make the
stage fresh from the branch's world, or reinstall all of `usr/tests` from
the branch; a deliberate overlay lists every checkout its programs come
from, the main one included, in `TESTS_SRC_ROOTS`. The check proves which
checkout built each program, not which commit, and scripts and data under
`usr/tests` (Kyuafiles, atf-sh programs, `dq_suites.subr`, `*.expected`)
record no source path and are not checked.

`vm-provider.sh` boots the guest under one of two hypervisors, chosen by
`VM_BACKEND`:

- **bhyve** (the default where it can run; owner decision, 2026-12-26):
  hardware virtualization, several times faster than TCG. It needs
  `/dev/vmmctl` readable and writable by the user running the runner,
  which means membership in group `vmm` in the current login session (root
  adds it once with `pw groupmod vmm -m USER`; the membership counts only
  in sessions started afterwards), plus `bhyve`, `bhyvectl`, the UEFI
  firmware of the `edk2-bhyve` package (`BHYVE_UEFI`, default
  `/usr/local/share/uefi-firmware/BHYVE_UEFI.fd`), and no comma in the
  work directory or firmware path (below). On an AMD host the stage
  kernel must carry the hwpmc PerfMonV2 fix (FreeBSD 0efaebd5ab8, 5BSD
  c242e5ae8d2): while the host's vmm passes CPUID leaf 0x80000022 through
  (a host kernel without FreeBSD 8fb539b081d, as this host runs today), a
  kernel without it panics at boot in hwpmc's `amd_pcpu_init`. The runner
  tells by the text in the kernel and `hwpmc.ko` (the fix renamed
  "PerfMonV2 EVSEL read failed" to "PerfMonV2 MSR read failed") and treats
  such a stage as one bhyve cannot run. `VM_BACKEND=bhyve` where bhyve
  cannot run, for any of these reasons, stops the run rather than falling
  back.
- **qemu**: TCG with `-cpu max`, the backend of the evidence before
  2026-12-26. Without `VM_BACKEND` a run uses it when bhyve cannot run
  here and when it needs 57-bit user addresses (`NEED_LA57=1`, below);
  `VM_BACKEND=qemu` selects it everywhere, for example to repeat an older
  QEMU run or for a pair whose other side ran on QEMU.

The run header's `VM_BACKEND_HOST: backend= [vm=] cpus= mem_mb= reason=
bhyve=` line records which one ran, why (`default`: bhyve chosen by
default; `bhyve-unusable`: QEMU by default because bhyve cannot run here;
`NEED_LA57`; or `VM_BACKEND`) and whether bhyve could have run here
(`bhyve=usable` or the reason it cannot). A run that took the default also
prints `VM_BACKEND_DEFAULT: bhyve: usable here ...` or
`VM_BACKEND_DEFAULT: qemu: ...` with the reason in words.
`WORK/vm.backend` holds the backend, and the summary's exit line (`bhyve_exit=N (meaning) ... backend=` or `qemu_exit=N ...`) and
`HOST_LOAD ... backend=` repeat it. The two sides of a pair run on one
backend. The queue gives both sides `PAIR_BACKEND=qemu|bhyve` (it only
checks: a QEMU pair also sets `VM_BACKEND=qemu`), and a side
whose backend differs stops at once with `PAIR_BACKEND_MISMATCH`; sides
started together agree that way without reading each other. Each side can
also name the other's work directory in `PAIR_WITH=`: the runner compares
with the backend that run recorded (`vm.backend`; a run without it that
has a `qemu.pid`, made before the backends, counts as QEMU) at the start,
when it is recorded already (a mismatch stops the run), and again after
the run (a mismatch makes it `VM_NOT_CLEAN`; a side that has not started
yet is left to its own check, which then finds this run's record).

Both backends boot the same image. The runner adds an EFI system partition
as the third GPT partition (the root stays `p2`), holding the stage's
`/boot/loader.efi` as `/EFI/BOOT/BOOTX64.EFI`, which bhyve's UEFI firmware
runs, while QEMU's BIOS runs `gptboot` or `gptzfsboot` from the first
partition. Every stage must therefore have `/boot/loader.efi`, which
installworld installs on amd64; a stage built `WITHOUT_LOADER_EFI` is
refused by both backends. The guest gets the same vCPUs, memory, virtio
disks in the same order (`vtbd0` root, `vtbd1` results, then the source,
ports and scratch images, read-only where QEMU's are) with the same
serials, and a virtio NIC with no backend, as QEMU's lone hub port. No
path that bhyve's comma-separated options name (the work directory, the
firmware, `SRC_IMAGE`, `PORTS_IMAGE`) may contain a comma.

A bhyve guest has no AMD SVM unless `BHYVE_NESTED_SVM=1` passes `-o
x86.nested_svm=true` (refused before the image build when the host's
`hw.vmm.svm.nested` is not 1; reported as ignored under QEMU). Without it the guest's vmm(4) fails to load ("SVM:
not available") and every `tests/sys/vmm` live case fails at `vm_create`;
under QEMU the same happens ("SVM: NRIP Save feature not available": TCG's
SVM lacks it). It stays off by default, with no automatic setting,
because with it a 5BSD guest's vmm panics at its first nested
VMRUN (a general protection fault reading `MSR_DEBUGCTLMSR` in
`svm_dr_enter_guest`, which the host's vmm does not emulate), which ends
the run; cases that only create a VM and read its state
(`vmm_run_live_test:amd_perfmon_leaf_hidden`) run with it. The header's
`BHYVE_NESTED_SVM:` line says which and why. A run that includes
`tests/sys/vmm` is therefore not clean on either backend today: its live
cases fail at `vm_create`, because `require.kmods vmm` is met by a vmm.ko
whose load failed (recorded in
`2026-12-26-nested-svm-l1-debugctl-rdmsr-gp-panics-guest.md`).

bhyve runs with the RTC in UTC (`-u`: the guest's clock must agree with the
host's `RUN_DEADLINE`), HLT and PAUSE exits (`-H -P`) and in monitor mode
(`-M`): the kernel destroys a monitor-mode VM when bhyve exits or is
killed, and an unprivileged user can create no other kind. A guest reboot
is transparent, as under QEMU: the monitor parent re-initializes the VM
and boots it again in a new child on the same `guest.img`, which keeps the
guest's writes (the `capsule_pid1_sb_crash_core`, `sb_kill` and
`sb_crash_loop` pins reboot inside one run and need this). bhyve therefore
exits only when the guest stops: 1 is a power-off, the only clean bhyve
exit; 2 is halted, 3 a triple fault, 4 an error or a destroyed VM, 5
suspended, 126 and 127 the start wrapper's own failures (`wrapper-failed`:
bhyve never ran), and 128+N a signal. A bhyve guest boots through UEFI, so
the runner sets `hw.efi.poweroff="0"`: the guest then powers off through
ACPI, as under QEMU, and prints the `Powering system off` line the verdict
requires (the firmware's ResetSystem would power off before that line).
bhyve has no disk snapshot: the
run's own `guest.img` is written. The console is com1 on bhyve's stdio,
stdout appended to `serial.log` and stdin the named pipe `console.fifo`,
through which `SINGLE_USER_SHELL` and `SINGLE_USER_PASSWORDS` are typed.

The VM is named `kyua-SLOT-PID`: the `fair-slot.sh` slot one of the
runner's ancestors holds (or `noslot`) and the runner's pid, written to
`WORK/vm.name`; a VM of that name that exists already stops the run. bhyve
is stopped by destroying the VM (`bhyvectl --vm=NAME --destroy`), never by
SIGTERM, which bhyve turns into a press of the guest's power button. A
VM counts as destroyed only when `/dev/vmm/NAME` existed before the
destroy and is gone after it: bhyvectl exits 0 when libvmmapi only warned
that the destroy failed, and a VM bhyve has not created yet (a deadline
that passed during the image build, a signal right after the launch) is
no proof. bhyve's monitor-mode child is then killed, and a bhyve without
a child is killed too unless its VM was destroyed (exit 137: not clean),
so it can never go on to create and boot its VM unwatched. The runner
traps EXIT, HUP, INT and TERM and destroys its VM on every way out (an
asynchronous command of a non-interactive shell starts with SIGINT ignored,
and then no trap can catch it); a runner killed outright takes bhyve with
it, because bhyve starts with SIGKILL as its parent-death signal
(`procctl(2)` `PROC_PDEATHSIG_CTL`), and the kernel then destroys the
monitor-mode VM. After the guest's exit the runner checks `/dev/vmm/NAME`:
a VM left behind is destroyed and the run is not clean (`VM_LEFT_BEHIND`,
or `VM_DESTROY_FAILED` when it stays).

At the run deadline (the guest missed its own; see below) a bhyve guest
can first get an NMI capture. Under bhyve only, the guest script sets,
right after measuring its `PHASE_RESERVE`, the ddb(4) script an NMI runs,
`kdb.enter.unknown` (`show allpcpu; ps; alltrace`: every CPU, process and
thread stack, on the serial console), and prints
`NMI_CAPTURE_READY budget=S` with S its `PHASE_RESERVE`
(`NMI_CAPTURE_UNAVAILABLE` on a kernel without DDB). The script is set
only there because it also runs at every other reasonless ddb entry (a
kernel breakpoint or trace trap, each ddb step); a panic
(`kdb.enter.panic`), a fatal trap, WITNESS and sysctl entries never run
it. Only after that line does the monitor inject (`bhyvectl
--inject-nmi`, `NMI_CAPTURE_INJECTED ... budget=Ss`); otherwise it prints
`NMI_CAPTURE_SKIPPED` and stops the guest at once. The capture ends at
ddb's `db> ` prompt, at the guest's exit, or when the budget is spent,
whatever the guest keeps printing (`NMI_CAPTURE_END
reason=ddb-prompt|exit|bound`), and the VM is then destroyed. The budget
is the guest's own measurement of what its expiry dump costs (the stacks
on this console and the results export): a guest that missed the deadline
did not make that dump, and the capture takes its place in the same time.
The QEMU backend has no such capture; a stalled QEMU guest's memory is
dumped through QMP (`dump-guest-memory`) by a run's own capture script, as
in the FX-T2 runs.

A case that needs 57-bit user addresses
(`mac_capability_accounting_test:acct_vmem_overflow_refuses_nobody`) runs
with `NEED_LA57=1`, which runs QEMU (TCG `-cpu max` emulates LA57; the
runner does not assume an LA57 host CPU for bhyve) and refuses
`VM_BACKEND=bhyve`. Elsewhere, including every run that takes the bhyve
default, it skips with `DEFERRED_LA57_TIER`, counted as
`DEFERRED_TO_LA57_TIER=N`, not a pass: a queue that names that case runs
it in a run of its own with `NEED_LA57=1`.

bhyve's vCPUs are ordinary host threads that run at hardware speed and
yield on HLT (`-H`), where a TCG vCPU spends host CPU translating. A busy
4-vCPU bhyve guest therefore takes four host CPUs, and `fair-slot.sh`'s
four slots are all sixteen CPUs of the build host. The slot model is kept;
three slots are the reasonable setting whenever a heavy build (`-j16`
under the build lock) may run at the same time, and they also keep guest
memory (8 GB each, 12 GB with `sys/posixshm`, allocated on touch, not
wired) inside the host's 46 GB, which four 12 GB guests would not be. Four
slots stay right for a quiet host running 8 GB guests.

**bhyve as the default.** The parity runs planned on 2026-12-23 (QEMU
against bhyve on one stage, case by case) were dropped by the owner on
2026-12-26: the goal is only that guest runs work on bhyve, and the default
changed in a commit of its own after bhyve runs of
int/2026-12-26-bhyvenow (dev 358ce34bb1f plus the hwpmc fix, then merged
to dev as d106f6794db) booted, ran and powered off by themselves; the one
VM_CLEAN run limited `tests/sys/vmm` to `amd_perfmon_leaf_hidden`, and the
runs with the whole vmm program were not clean only for the vmm cases
above. What is known to differ: AMD performance counters are not virtualized, so
the guest's hwpmc falls back to its software class and cases that need
hardware PMCs, IBS or LBR skip or fail differently than under TCG; the
`tests/sys/vmm` live cases fail under both (above); LA57 cases need `NEED_LA57=1` (QEMU); upstream tests with
tight wall-clock bounds can fail at build-level host load on either
backend (process rule 2's low-load rerun applies). A result that differs
from an older QEMU run of the same case is root-caused before it counts,
as any branch-versus-dev difference is.

The runner watches the guest without polling: `tools/build/fuchsia/vm-monitor.py`
waits on one kqueue for the hypervisor's exit (QEMU, or bhyve's
monitor-mode parent), writes to the serial log and the deadline. A fatal
console line (panic, fatal trap, a mountroot or shell prompt, init dying,
and under bhyve the UEFI shell, which the firmware starts when it found
nothing to boot) or, with `FATAL_LOR=yes` (the default), a complete
WITNESS lock order reversal report that matches no entry of
`tools/build/fuchsia/known-lor.txt` stops the run: the monitor prints
`KERNEL/INIT PROBLEM in serial log`, lets the guest finish printing for at
most `FATAL_GRACE_S` (5 s, ending at once if the hypervisor exits) and then
stops the guest, or reports that it had already exited; the deadline prints
`TIMEOUT`. Either way the results disk is extracted and the verdict printed.

The guest meets that deadline first. The host fixes the deadline once,
before it builds the guest image (so the image build counts against
`TIMEOUT_S`), and passes it into the guest script (`RUN_DEADLINE`); at its
start the guest times the stacks part of a diagnostic dump and one results
export (`PHASE_RESERVE=`, with a second for each 1 s-resolution measurement
and one for the guest clock). A step is bounded by the deadline less that
reserve, with no bound of its own. The steps are the commands that wait on
another component: the plane-on gate's convergence wait, the ambient lookup
probe (`lookup-probe`), each BSDTime lifecycle command, the extra script
(`extra`), the kyua run, the kyua reports (`report-*`) and the stack tier's
settle barrier (`issuers-settle`). Not steps, and so ended only by the host
at the deadline, without a dump or an export: the reroot restore, the
test-kernel and tier proofs, the plane-on and plane-off readiness checks,
the gate's own `switchboardctl status` reads (bounded by that command's
30 s), the script's local commands between steps (`pgrep`, `awk`, `cp`,
`dmesg`, `df`, sysctl reads, the scratch-disk naming), the reroot itself
(`tar`, `sync`, `reboot -r`) and the end of the script (the final export,
`sync`, `poweroff`). A step
runs under `timeout(1)` as the reaper of its processes, without a time
limit; `pwait -t` bounds it. A step still running then prints
`PHASE_STEP_EXPIRED step=NAME`, saves the results to the results disk
(`PHASE_EXPIRY_RESULTS_SAVED`), prints the kernel stacks (one
`procstat -kk`) of its processes, SwitchBoard, PID 1 and BSDTime, kills
every process of the step, prints
`PHASE_EXPIRY_TIMES step= export= stacks= reserve= left=` (the seconds the
export and the stacks took, the reserve they were given and the seconds
left to the deadline after them), then prints the system log since the
script began and `switchboardctl status`. The export is first because the
reserve is a measurement from the start of the run, not a guarantee: on a
host that is slower at the expiry the host stops QEMU during the stacks,
and the archive is already written. kyua commits its results database
once, at the end of its run, so the `results.db` that an expiry in the
kyua step exports holds no committed result (SQLite rolls it back to an
empty store when it is opened beside its journal); the cases that had
finished are in `kyua-test.out` and on the console. The stacks come from
one `procstat -kk -a`, filtered, so a process that exits meanwhile costs
nothing. These lines start a console line of their own, whatever the step had
printed. The kill is not waited for, so
the export, the stacks and the dump never wait behind a process that
cannot die; a caller that reads a step through a pipe (the kyua run, the
extra script, the BSDTime reads) does, and the script then stops there
until the host stops QEMU. The expiry is recorded in a file, so it survives
the subshells steps run in; the remaining steps, the kyua reports and the
final export are skipped
(`KYUA_REPORTS_SKIPPED`, `KYUA_RESULTS_DISK: the expiry export is kept`),
and the run is not clean: the host reads `PHASE_STEP_EXPIRED` and
`PHASE_DEPENDENCY_STOPPED` from the console and the files `phase-expired`
and `phase-dependency` from the extracted results, since a kernel message
can break a console line. A step's command that leaves processes behind
gets them named (`PHASE_STEP_LEFTOVER step= pid= comm=`) and killed, the
extra script's included; that line is evidence in the summary and does not
change the verdict (the suites' own results judge what test programs
leak). PHASE lines are written to the console device, so
steps inherit no extra descriptor. Each step prints `PHASE_STEP NAME begin`
and `... end status=N elapsed=S`; the 200 BSDTime sessions print
`BSDTIME_SESSIONS_PROGRESS=N` at 1, 2, 4, ... and 200.

SwitchBoard has no status watch, so the gate reads the status again
whenever SwitchBoard logs a unit line (`service ...`, `rc unit ...`,
`unit ...`, `oneshot ...`) or
restarts, to `messages` or `daemon.log`; the line each status request logs
does not wake it. It waits for a required unit that is starting, stopping
or stopped with `restart-pending`, and stops waiting for one in any other
state (it will not run by itself). A required unit must reach `running`,
so `REQUIRE_UNITS` can name native and rc units but not a oneshot, which
ends `done`. A status read that fails waits the same way, to the deadline.
`GATE_TIMEOUT` is refused: the gate has no bound of its own. A lifecycle dependency (Time, Log,
Power, Sysctl) that will not run by itself ends that phase only, with
`PHASE_DEPENDENCY_STOPPED unit=...` and a dump (as the gate expiry, it has
no step, so its stacks are those of SwitchBoard, PID 1 and BSDTime only); a status that cannot be
read gives `PHASE_DEPENDENCY_UNKNOWN`; the suites still run, and the run is
not clean. With `--progress`, `vm-monitor.py` records each progress line and
a host-load sample (load averages, CPUs, QEMU processes, bhyve VMs in
`/dev/vmm`, fair-slot guest slots held, `lockf(1)` processes on the
heavy-build lock; read-only) once the hypervisor is watched, at every
progress line and at the end; the run's output ends with
`HOST_LOAD samples=... start= peak= end= max_qemus= max_vms= max_slots=
max_heavy_build_lockf= backend=` and `LAST_PROGRESS at=EPOCH LINE`.
During the kyua step (only there: the BSDTime phase and extra scripts are
not covered) the guest records guest-wide stalls, times when the guest
schedules nothing, as under TCG on a loaded host. One `iostat -C -n 0 -w 1`
(counters only) stamped by awk, nothing forked per tick, writes
`<end epoch> <gap> <idle>` to `kyua-results/guest-stalls` for every CPU line
at least 3 s after the one before (the stamps are whole seconds, so a line
on time is 1 or 2 s after the last; 3 s or more means it was over a second
late). The stamps are the guest's realtime clock: a case that steps the
clock can invent or hide a gap, and is then the case named. After
`HOST_LOAD` the run prints `GUEST_STALL count=N max=Ns at=TIME recorder=R`
(or `GUEST_STALL count=0 recorder=R`), where R is `stopped`, `died` (the
recorder ended early, so the record does not cover the whole step) or
`unfinished` (the guest never reached the stop, as after an expiry), and
one `GUEST_STALL_GAP gap= idle= end= cases=` line per stall. `gap=` is the
interval between the sampler's lines, so the stall itself is about a second
shorter; `idle=` is the guest's idle CPU over that interval (high: the guest
had spare CPU, so the host starved it; low does not decide, because a
descheduled vCPU's missed ticks are charged to whatever ran next); `cases=`
names the cases running
during it from `results.db`, `between cases` when none was, and
`unattributed` when the host has no sqlite3 or the store has no committed
result (kyua commits at its end, so an expired step has none). A stall is
evidence, not a verdict: a case that timed out under host load is rerun
once at low load before it counts against a branch (the branch process).
`known-lor.txt` holds Python regular expressions matched against a whole
report, through the end of its "attempted at" stack (a multi-hop report
lists every hop first, so there is no line cap), each entry naming the
analysis that classes its family; matched reports are counted as
`KNOWN_LOR=N`. `tools/build/fuchsia/tests/known-lor/` holds recorded
reports each entry must class (`known-*.txt`) or must not (`unknown-*.txt`). An entry hides more
than its report: WITNESS reports a pair of lock classes once per boot, so
every later reversal between the same two classes goes unreported for the
rest of the boot. Entries should therefore match only at shutdown, where
nothing follows; the tmpfs-unmount family entry does, the unionfs entries
(test-time unmounts) do not. After the guest exits
the runner classifies the whole log again, so a reversal printed just
before power-off still makes the run `VM_NOT_CLEAN` (`UNKNOWN_LOR`).
`FATAL_LOR=no` only keeps the guest running past an unknown reversal (for a
sweep that reads them all from the serial log); the run still ends
`UNKNOWN_LOR` and `VM_NOT_CLEAN`.

The dq oracles' expected-differences files (`tests/sys/dq/dqpass.expected`,
`dqtree.expected`) fail on an entry that matches no case. An entry whose
difference exists only with the capability plane on carries `[plane-on]` in
its owner tag. On a guest whose PID 1 is known and not `capsule`
(`PLANE_OFF=1`) such an entry is reported `not exercised` instead, provided
its cases ran (they were then compared like any other case); a PID 1 that
cannot be read counts as the plane on.

The runner's own checks (the tier selection and gate above, the stage root
metadata preflight, the stage's test checkout, the monitor, the
known-lor classes, the extra-script status) are shell scripts under
`tools/build/fuchsia/tests/`; `make -C tools/build/fuchsia check-runner`
runs them on the build host without booting a guest, and `check` includes it.

The other plane-free runner is `tools/test/capability-qemu/run.sh`, which
stages kernel, modules, libraries and test binaries onto a CD image, boots a
`-snapshot` guest, installs from the CD, reboots into single-user mode and
runs a generated Kyuafile with `kyua -c none -v test_suites.capability.allow_sysctl_side_effects=true test -k Kyuafile`.
The install and run are separate boots so the replacement kernel and modules
start clean, and raw provider-transport tests run before init claims the
device.

## The QEMU gates

Some subsystems are never considered tested on the host. The Linuxulator
gate, `tools/test/linuxulator/README.md`, is explicit: QEMU is the
correctness gate, the host only builds artifacts and runs QEMU, and every
supplied image must boot from ZFS; a UFS-root run fails. The runner is

```sh
python3 tools/test/linuxulator/qemu-gate.py \
    --amd64-image /tmp/gate/amd64.img \
    --amd64-swap-image /tmp/gate/amd64-swap.img \
    --amd64-swap-image2 /tmp/gate/amd64-swap2.img \
    --qemu-dir /path/to/qemu/bin \
    --firmware-dir /path/to/qemu/share/qemu \
    --output /tmp/gate/new-results-directory
```

with images built by `build-zfs-images.sh`. It requires complete named case
sets and fails on a missing or duplicated result, a timeout, an unclean QEMU
exit or a recognized kernel fault string. The ATF wrappers it drives,
`tests/sys/kern/linux_*_test.sh`, compile a freestanding Linux payload in
the guest with `clang --target=x86_64-linux-gnu -fuse-ld=lld -nostdlib -static`
and run it; the `linux_break_*` set (epoll, files, futex, mmap, mseal, pidfd,
procvm, signalfd, signals, sockets) is the adversarial half.

The WASPNest gate is `tests/waspnest/waspnest-test.sh`, installed as
`/usr/tests/waspnest/waspnest-test`, with exactly one argument:
`list | status | post-reboot | audit | host | plan | release-ready | run`.
`host` runs the three rootless Kyua corpora (device models in
`tests/sys/kern/vsock_device_harness`, guest transport in `vsock_rx_harness`,
VMM in `tests/sys/vmm`); `run` needs root and, by default, the installed
`/usr/tests` payload (`WASPNEST_ALLOW_UNTRUSTED_SOURCE=yes` permits a reviewed
checkout); `release-ready` refuses while any row in the TSV ledgers
(`waspnest-suite.tsv`, `virtio-feature-activation.tsv`,
`waspnest-nonvirtio-coverage.tsv`) is unresolved. `PROFILE` selects the live
lanes: `qualification`, `full-qualification`, `intel-qualification`,
`nested`, `nested-default`; the default is chosen from
`hw.vmm.vmx.initialized`.

The smaller rigs share one shape: `tools/test/oes-qemu/run.sh IMAGE` and
`tools/test/mac-abac-qemu/run.sh IMAGE` boot a disposable guest under TCG
(no host root, no `/dev/vmm`), attach the current module, library and Kyua
suite on a read-only CD, and run `kyua test -k Kyuafile` inside.
`tools/test/trustedzfs-qemu` ships only the guest-side scripts.

## Fuzz corpora

There is one set of libFuzzer harnesses in the tree,
`tests/usr.sbin/bluetooth/BSDBluetooth/fuzz`. Its Makefile builds 24
`fuzz_*` harnesses over the parsers that consume untrusted bytes (ATT server
and client, advertising data, SMP, L2CAP signalling and data, HCI events,
config, mesh network, transport, provisioning, proxy, friend, SBC audio) with
`-fsanitize=fuzzer,address,undefined`, plus 17 `std_*` replay drivers without
the libFuzzer runtime. It is deliberately not wired into `bsd.test.mk`.
The corpus is not committed: `make corpus`, which `make check` and every
`run-*` target run first, writes the seed inputs of `gen_corpus.sh` into
`corpus/`, and the inputs libFuzzer evolves there stay out of the tree:

```sh
make            # build all harnesses and replay drivers
make corpus     # regenerate the seed corpus
make check      # replay the seed corpus under ASan/UBSan (CI-safe)
make run-att    # coverage-guided fuzz of one harness
make smoke      # brief coverage-guided run of every harness
```

Two harnesses `#include` the kernel L2CAP translation units directly to reach
static handlers, with the kernel-only header guards predefined.

## The -tests packages

Every daemon and library ships its suite as a pkgbase package. `packages/Makefile`
lists 47 of them behind `MK_TESTS`; a package is three files. The program's
tests Makefile names the package and the install directory:

```make
PACKAGE=	bsdlog-tests
TESTSDIR=	${TESTSBASE}/usr.sbin/BSDLog
```

`packages/bsdlog-tests/Makefile` declares the dependencies
(`atf`, `kyua`, `bsdlog`, `switchboardctl`, `set-base`) and points at
`release/packages/ucl/bsdlog-tests-all.ucl`, whose `annotations { set = "tests" }`
puts it in `5BSD-set-tests`. Packaging is covered in
[Packaging and Shipping](packaging.md). On an installed system the suite is
then at the path `TESTSDIR` named:

```sh
pkg install 5BSD-bsdlog-tests
kyua test -k /usr/tests/usr.sbin/BSDLog/Kyuafile
kyua report --verbose
```

`kyua test -k /usr/tests/Kyuafile` runs everything installed; in the object
tree, `kyua test -k` on the generated Kyuafile does the same before
installation. The `run_capsule_switchboard_capability_tests.sh` runner works
in both modes with the same cases and fixtures; only binary paths change.

Some 5BSD packages carry more than one suite: `runtime-tests` holds the
BSDTime and BSDPower tests because those daemons live in the `runtime`
package, and `libsysctlcmp-tests` holds the BSDSysctl provider test.

## Suites and how to run them

This table is the inventory's suite table, corrected where the tree at HEAD
differs (the Bluetooth fuzz count is the Makefile's).

| Suite | Path | Covers | How to run | Approx count |
|---|---|---|---|---|
| Bluetooth ATF | `tests/usr.sbin/bluetooth/BSDBluetooth` | blued/meshd/libble/libmesh vs spec oracles | in-session (`kyua test`); hardware cases skip | 165 programs / ~3,750 cases |
| Bluetooth fuzz | `.../BSDBluetooth/fuzz` | untrusted PDU parsers | in-session `make check` / `make smoke` | 23 harnesses + 17 replay drivers / 5,248 seeds |
| Component libs + ctl tools | `lib/*/tests`, `usr.sbin/*ctl/tests` | protocol, parser, client API | in-session (root cases skip) | ~40 dirs / ~700 cases |
| Daemon suites (BSD*) | `usr.sbin/BSD*/tests` | provider policy, sessions, bundles | in-session unprivileged; full = VM plane-on | 15 dirs / ~600 cases |
| Capsule + switchboard | `usr.sbin/{capsule,switchboard}/tests` | boot, lifecycle, management, rc adoption | VM plane-on (`run_capsule_switchboard_capability_tests.sh`) | 36 programs / ~370 cases |
| mac_capability | `tests/sys/mac_capability` | kernel capability services | VM plane-on (`vm-provider.sh`) plus the enforced plane-off tier (`PLANE_OFF=1`, enforce=1); the cases load their fixtures | 10 programs / ~506 cases |
| Anonymous mounts | `tests/sys/vfs/anon`, `tests/sys/dq/dq_resolve_test:mount_anon_*` | `mount_anon(2)` tmpfs anchors and nullfs views (derived-descriptor rule, forced read-only), TrustedZFS anchors on the anchor record (no unmount waits for an anchor), no stacking, events; the last anchor's release beside a competing unmount and orphans (`anon_release_test`, on the unmount hold of `options VFS_TEST_HOOKS`); the shutdown case holds anchors across a `reboot(2)` without the world stop; `tests/sys/audit/mount_anon` the AUE_MOUNT_ANON records | VM plane-on with `LOADER_EXTRA` holding `dtraceall_load="YES"` and `unionfs_load="YES"` (AP-Z3, the release races and the unionfs cases declare `require.kmods`) and `SHUTDOWN_SCRIPT=tests/sys/vfs/anon/anon_shutdown.sh`, on UFS and ZFS roots; `anon_release_test` and the dq case on the knob tier (GENERIC-TEST; elsewhere `DEFERRED_TEST_KERNEL_TIER`) | 4 programs / 48 cases, and 2 audit cases |
| zfshandle / tzfs | `tests/sys/{zfshandle,tzfs}` | TrustedZFS handles, config | VM plane-off / trustedzfs-qemu | 12 programs / ~69 cases |
| Capsicum/descriptor rights | `tests/sys/kern`, `tests/sys/capsicum` | new rights + envfd + capmode exec | in-session (root); envfd exclusive | ~10 programs / ~340 cases |
| Linuxulator | `tests/sys/kern/linux_*` + `tools/test/linuxulator` | Linux ABI, ptrace, rseq | QEMU gate (ZFS-root guest) | 58 sh programs; 1,146 option runs |
| OES / mac_abac | `tests/sys/security` | endpoint security, ABAC | QEMU gate (`tools/test/*-qemu`) or VM root | 48 + 3 programs |
| WASPNest models | `tests/sys/kern/vsock_device_harness`, `vsock_rx_harness`, `tests/sys/vmm` | device models, guest vsock, VMM | in-session rootless (`run.sh`, ASan) / `run-vmm-root.sh` | 166 programs / ~2,290 cases |
| WASPNest live | `tests/sys/kern/vsock_e2e`, `tests/waspnest` | guest activation, checkpoint, nested VMX, soak | bhyve host root (`waspnest-test run`) | 11 release gates |
| Container proofs | `tools/test/capability-containers` | reclaim/reconcile model | QEMU rig, plane-on (`run-all.sh`) | 14 proofs |
| DTrace catalog | `tests/sys/kern/dtrace_catalog_test.sh` | shipped D scripts compile | in-session root | 14 scripts |
| praudit old readers | `usr.sbin/praudit/tests` | every token type prints as before; a record with the 5BSD procident token read by a praudit that does not know it | in-session; the standing check is the checked-in golden files (`input/golden_*`, `input/procident_old_*`, dev's praudit output); `praudit_procident_old_reader` runs only with `old_praudit` set to a praudit built before the token, else it skips | 13 cases |
| DTrace fbt exclusion | `tests/sys/kern/dtrace_fbt_exclusion_test.sh` | fbt keeps out of DTrace itself; every fbt entry probe under kinst, pid, sdt and syscall probes | listing case: in-session root; enabling case: VM root with `allow_dtrace_fbt_selftest=yes` | 2 cases |
| ktest sglist | `tests/sys/kern/sglist_boundary_test.py` | kernel sglist boundaries | in-session root (kmod) | 1 |
| Release integrity | `tests/release` | base-integrity tool | in-session | 2 cases |

Kernel and security suites that need a module or global state say so with
`TEST_METADATA`, the FreeBSD way; `tests/sys/security/mac_abac/Makefile`
sets `required_user="root"`, `required_kmods="mac_abac"` and
`is_exclusive="true"` per program. The 5BSD daemon suites do not use
`TEST_METADATA` at all: requirements live in the C source, in `atf_set` in
shell tests, or in the Kyuafile.

## The mandates

The design documents state what a suite must contain, and the wording is
worth knowing because reviewers apply it. The former Linuxulator option review (since folded
into [System Calls](../compat/linux/syscalls.md)) set the target as a conformance suite where every row has at least one
positive and one negative check, plus adversarial, stress and lifecycle
coverage. The former Linuxulator implementation gate added that tests assert
semantics rather than duplicate implementation branches (an OFD lock test
proves an unrelated close does not release the lock; a seal test attempts the
prohibited write), that a library's fallback must not be mistaken for use of
the new feature, and that infrastructure errors fail the gate.
`docs/book/src/develop/testing.md` states the objective for the plane:
the suite must show that authority is created, confined, transferred, used,
revoked and recovered correctly under success, denial, concurrency, crash and
timeout conditions. `docs/service-discovery-model.md` heads its test matrix
"do NOT skimp".

In practice a new provider's suite has four parts: positive cases for every
op; negative cases for every policy denial with the exact errno; adversarial
cases for every malformed wire shape (short, oversized, wrong magic, wrong
version, unknown opcode, attached descriptor where none belongs); and
lifecycle cases (provider restart, session loss, reclaim of what the provider
owned for an uninstalled bundle). The Bluetooth suite shows what the far end
of this looks like: `spec_requirements.tsv` binds each requirement ID to a
Bluetooth Core citation, a Kyua selector and an independent oracle,
`spec_traceability_audit.sh` refuses a Kyuafile whose cases lack a citation,
and `coverage.sh` fails when any file in `coverage-baseline.txt` drops below
its recorded line or branch coverage.

## Known gaps

Two BSDFilesystem tests are disabled pending a fake-service harness for that
library (`tests/sys/tzfs/Makefile`). The lane metadata
(`quick`, `kernel`, `stack`, `installed`, `stress`, `hardware`) described in
`docs/book/src/develop/testing.md` is a design; CI selection by lane is
not fully implemented. The Linuxulator wrappers compile their
payloads at run time in the guest, which the capability daemon rules forbid
for daemon tests; the two disciplines are scoped to different subsystems.
