# Bazel migration: DTrace and security-audit review log

Last updated: 2026-11-14. This is an open review ledger, not a coverage certificate.

## Review required for each migrated component

- Preserve existing provider sources, probe macros, compile options, regular/PIC
  object rewriting, provider linkage and build-option behavior.
- Preserve existing audit sources, event identifiers, conditional definitions,
  dependencies and delivery/error behavior. DTrace and ordinary logging do not
  substitute for security audit events.
- Record missing instrumentation as a candidate with a concrete operation and
  rationale. An absence of component-specific probes is not itself a defect:
  syscall, scheduler, filesystem or shared-library probes may already cover it.
- Verify configured Bazel actions and final artifacts, then record separate
  runtime evidence of probe firing and audit delivery. A source grep or a BUILD
  file is insufficient to close a runtime finding.
- Include kernel and modules: SDT/provider definitions, CTF where required,
  module loading/unloading and enabled/disabled configurations. These migrations
  and runtime checks remain pending.
- Do not put credentials, private keys or sensitive payloads into probe/audit
  arguments. Review disabled-probe overhead and enabled tracing costs for hot paths.

## Installed locale/fortify execution and privileged jail cases (2026-11-05)

The selected 2 GiB disk-backed VM executes all 418 original cases: 417 passes,
one existing iconv expected failure, no skips. All ten root/jail and five terminal
fortify cases pass. Programs use native libraries/resources at installed paths;
source and case/user metadata stay bound to prior original Make reviews. DOF
initialization remains disabled for these isolated executions. SIGABRT/conversion
success does not establish live provider firing, audit/syslog delivery or
performance overhead. Seven imported locale cases retain absent individual
encoding scenarios, explicitly outside coverage. See
INSTALLED-ATF-VM-QUALIFICATION.md for resource bounds and supplied bootstrap kernel
scope; this does not qualify normal Capsule/daemon startup or a whole OS image.

## Locale conversion/state and declared LC_CTYPE inputs (2026-11-05)

Twenty-eight unchanged original programs retain aliases, scoped compatibility and
all forty original ATF registrations. Thirty host cases pass with native C/sys/ATF
and private native LC_CTYPE fixtures. Seven imported cases still omit unsupported
individual locale scenarios as in original source; ten installed Citrus-resource
cases are not executed. DOF initialization is disabled for isolated checks, so
conversion/state correctness does not prove live provider firing, audit delivery
or overhead. No probe/audit source is removed. See
LIBC-LOCALE-TEST-QUALIFICATION.md for fixture/installation/interface evidence and
remaining installed-resource VM scope.

## Fortify overflow detection and stdin terminal execution (2026-11-05)

Twelve unchanged original programs preserve _FORTIFY_SOURCE=2 and child SIGABRT
checks. All 368 ordinary cases pass, including five ttyname_r cases now using real
stdin PTYs. All 378 original ATF metadata records agree with Make; ten root/jail
cases remain unexecuted. Terminal allocation preserves supervisor output capture,
process-group deadlines and cleanup; 25 lifecycle regressions pass. DOF startup is
disabled for isolated runtime checks. Abort observation does not prove syslog/audit
delivery, live provider firing or tracing/performance overhead. No original probe
or audit source is removed. See LIBC-FORTIFY-TEST-QUALIFICATION.md.

## Original hash algorithms and selector validation (2026-11-05)

The unchanged MD5/SHA1 shell and SHA256/384/512 programs run against declared
native MD/crypto/C runtimes, including original vector alignment and million-byte
SHA1 scenarios. DOF initialization is disabled for these isolated tests. Existing
provider code is retained; algorithm correctness cases do not prove live provider
firing, audit delivery or tracing overhead. Optional OpenSSL inventory matches
original Make on both enabled/disabled controls. A requested-suite acceptance gap
is fixed and demonstrated by a real negative frontend run; no omitted suite is
counted as runtime proof. See LIBC-HASH-TEST-QUALIFICATION.md.

## NSS, resolver and standard-time test contribution (2026-11-05)

Original sources and all eleven installed programs are preserved, including the
dynamic threaded resolver, original host lists and timeout metadata. Forty-four
native local NSS database cases and original day-of-week parsing pass. External
and no-remote test tags force fresh host database execution. DOF initialization
is disabled for these isolated tests; no provider firing or audit delivery claim
follows from libc lookup/parsing success. External DNS and privileged timezone
behavior remain installed-system requirements. No probe/audit source was removed.
See LIBC-LOCAL-TEST-BATCH-QUALIFICATION.md for independent installation/ELF evidence.

## Libc regex helper, exhaustion and shell behavior (2026-11-05)

All original thirty regex cases are exercised with native libc: twenty-nine
passes and the unchanged expected failure for left-associative matching.
Native helper/shell/ATF/locale dependencies are declared; original sources remain
unchanged. DTrace DOF initialization is disabled for these isolated executions.
Provider firing, audit delivery and tracing/resource overhead are not qualified;
regular-expression execution is not a substitute for those checks. See
LIBC-REGEX-TEST-QUALIFICATION.md for installation/ELF/runtime evidence.

## Libc TLS helper loading and pthread execution (2026-11-05)

Original linked and dlopen TLS programs/helpers retain their source, callback
imports, exported TLS symbols and pthread dependencies. Both original cases pass
with captured native libc/libsys/ATF/pthread/helpers. Own-child loader traces show
successful native helper opens, including the runtime dlopen path. DTrace DOF
initialization is disabled for these isolated runtime tests; this does not qualify
provider firing, audit delivery or tracing overhead. No probe/audit source was
removed or newly invented. See LIBC-TLS-TEST-QUALIFICATION.md for retained evidence.

## Libc stdio formats, streams and interruption (2026-11-05)

Thirty original test programs retain scoped compiler/library policy and full
installed ATF inventories. Seventy-five selected cases pass against native
libc/libsys/ATF with native math/MD and declared numeric locales where required.
Private stream/file/socket/signal operations exercise ordinary system paths;
no source audit hook is removed or replaced. DOF init remains explicitly disabled,
so neither probe firing nor audit delivery is established. Other stdio and
installed-image cases remain open. See LIBC-STDIO-TEST-QUALIFICATION.md.

## Libc string operation tests (2026-11-05)

All 42 original test programs preserve no-builtin calls, per-consumer textual C
bodies and original installed ATF metadata. Thirty-one selected native cases
pass, including native libmd-dependent memory tests. DOF initialization remains
explicitly disabled; these are not live probe or audit-delivery checks. These
ordinary arithmetic/string test operations introduce no new security-sensitive
mutation requiring a new audit event. Remaining locale/guard-page/installed-image
cases stay open. See LIBC-STRING-TEST-QUALIFICATION.md.

## Libc DB/RPC actual installed program review (2026-11-05)

The five original DB C test programs retain real private structure definitions
for tamper/bounds tests; all sixteen C cases pass against native libc. Raw RPC
and XDR now exercise actual installed programs with native libc/rpcsvc/util,
replacing the earlier partial-object/SDK-runtime prototype scope. Both generated
protocol products match original Make. DOF init remains explicitly disabled;
these are not live probe/audit-delivery tests. External RPC services and the DB
shell suite remain installed-system cases. See
LIBC-DB-RPC-TEST-QUALIFICATION.md for exact metadata/ELF/debug evidence.

## Libc imported test-family dependency review (2026-11-05)

All 24 selected programs across C063/inet/setjmp/termios/time/ttyio preserve their
original installed ATF programs and metadata. Selected native execution covers
26 cases, including real libthr setjmp/TLS and PTY ttyio behavior, with DOF init
explicitly disabled. The original threadjmp pthread library key was ineffective;
Make and Bazel now link real libthr, verified independently. This is not live
DTrace firing or audit-delivery evidence. C063 ownership/permission/execution
cases still require privileged installed-system checks; they are not silently
counted as executed. Termios's non-terminal early return is recorded as a runtime
coverage gap. See LIBC-NETBSD-TEST-BATCH-QUALIFICATION.md for source and ELF proof.

## Libc stdbit installed arithmetic tests (2026-11-05)

Fourteen original arithmetic ATF programs retain their real libc function calls
(-fno-builtin), with all seventy operation/type cases passing against declared
native libc/libsys/ATF. DOF initialization is explicitly disabled by the test
adapter. This establishes arithmetic runtime behavior, not probe firing or audit
delivery. These test programs introduce no security-sensitive system mutation
requiring a new audit event. Existing library provider behavior is unchanged.
See LIBC-STDBIT-TEST-QUALIFICATION.md for installation and ELF evidence.

## Libc hidden weak DTrace aliases (2026-11-05)

The real libc provider uses hidden weak aliases ($dtrace.function), as explicitly
emitted by dt_link.c, alongside keyed hidden global aliases. The relocatable DOF
verifier now accepts each form only with its matching binding, preserving exact
symbol lookup, visibility, executable bounds and patch validation. Twenty-two
fixture methods pass directly and under Bazel in the final eight-target native
frontend r4 qualification. The native/fresh-Make libc carrier review validates
12 real function bindings, 14 ordinary and 15 enabled sites. This does not prove
weak-symbol interposition behavior in a final executable, live firing, linked
addresses or audit delivery. See LIBC-SOURCE-ALIASES-QUALIFICATION.md.

## Relocatable rescue probe binding review (2026-11-05)

Independent controls now account for the earlier 21 external-only DTrace
application differences using original dt_link.c object-path hashes, with other
symbol properties and allocated/relocation contracts unchanged. All 23 provider
cohorts validate 64 real function bindings (73 ordinary and 77 enabled sites),
matching schemas, symbol-relative locations and bounded code patches. The 45
filename-string cases also pass original compiler controls. Raw identities stay
recorded. No live registration/firing, final-address/debug or audit-delivery claim
follows. See LIBC-SOURCE-ALIASES-QUALIFICATION.md for evidence and remaining gates.
Libc source aliases now retain original pre-compilation identities, including
cancelpoints_; the subsequent native runtime tests do not replace live tracing.

## Installed rescue and full original-object comparison (2026-11-05)

The actual rescue-named static executable and package retain the configured
application/provider composition. Six private installed-layout cases verify
aliases, argv fallback and static properties, with DOF initialization explicitly
disabled. They do not establish probe registration/firing or real guest-root
helper/PID1/audit behavior. The original full Make rescue reference independently
builds all applications; 592 object comparisons have 503 direct contract matches,
45 readonly-string differences, 23 provider DOF differences and 21 symbolic/
relocation differences without allocated changes. These remain explicit controls
and binding-review work, not blanket accepted path noise. Full final ELF/common
library parity and tracing/resource costs remain open. See
RESCUE-INSTALLATION-QUALIFICATION.md.

## Configured rescue provider correction (2026-11-05)

The first DTrace-disabled core passed runtime smoke tests but failed independent
original Make object metadata: chflags/chmod/cp/ln/mkdir/mv/realpath/rm/rmdir/sleep
still forced coverage definitions, provider headers and rewritten/provider output.
All three source-owned aspects now follow dtrace_enabled. Enabled declarations
are unchanged; all 92 corrected untraced object lists/aliases match original Make.
A maintained configured-provider regression test passes. The final default
pipeline retains all 208 previously original-reproduced output hashes.

This establishes configured application artifact selection, not live DOF
registration/firing, disabled-probe overhead, audit delivery or full independent
alternate-library/debug parity. Pool/credential/helper/guest and resource cases
remain open. See RESCUE-CONFIGURATION-QUALIFICATION.md.

## Rescue helper composition (2026-11-05)

The existing seven regular librescue objects now enter the native final link
directly before ordinary archives, retaining original disabled-SSP and RESCUE
policies. Login_class continues its existing rescue recipe without WITH_DTRACE;
no ordinary libutil provider is substituted for this replacement. Whole pipeline
byte parity and safe host tests do not establish live login/credential events,
NSS behavior, recovery-shell exec, system/popen helpers or audit delivery.
Private guest installation and runtime checks remain necessary.

## Five ZFS rescue variants (2026-11-05)

Bectl/zfsbootcfg/zfs/zpool/zdb bring the bounded default core to 103 programs.
Their 14 source compiler recipes declare no direct rescue provider object.
Existing library/kernel instrumentation is retained, including distinct rescue
ICP. Source review finds be_log_history and zpool_log_history call sites in
bectl/zfs/zpool; these are pool history, not evidence of BSM audit delivery.
Zfsbootcfg boot metadata changes and zdb pool/device access need an explicit
runtime audit review before deciding whether new events/providers are needed.

107 host runtime methods include only help/argument rejection for the five new
programs, exiting before pool discovery/bootenv access. No successful pool write,
bootenv transition, live probe firing or audit event delivery is established.
Guest cases must cover create/import/export, snapshot/clone/rollback, send/recv,
bootenv activation, labels/boot metadata, denied operations and failure recovery
on private disposable pools. Review event fields without exposing keys or data;
measure tracing and storage costs. See RESCUE-103-PROGRAM-QUALIFICATION.md.

## Four rescue storage/network/firewall variants (2026-11-05)

Camcontrol/geom/ifconfig/pfctl expand the core to 98 applications. Their original
recipes declare no new direct provider object; existing library/kernel coverage
must be evaluated for device management, interface transitions and firewall
control. Source-specific compatibility options and constructor order are retained.
Typed DTrace artifact maps preserve old providers through the changed extraction
metadata; pipeline parity does not establish live registration or firing.

Host tests cover rejection before control operations and PF no-action parsing with
an explicit nonexistent private device path. They do not establish successful
storage commands, partition/label writes, network reconfiguration or kernel PF
behavior. Candidate guest cases include CAM/NVMe errors and recovery, GEOM
transactions, interface/VNET/wireless state changes and PF rule/table/state/jail/
ethernet behavior. Review audit delivery and event fields without leaking packet,
authentication or storage payloads. Registration/firing and enabled/disabled costs
remain open. See RESCUE-NINETY-EIGHT-PROGRAM-QUALIFICATION.md for exact evidence.

## Three rescue shell/editor variants (2026-11-05)

Sh/csh/vi expand the selected core to 94 applications. Original recipes declare
no new direct rescue provider. Sh carries its kill/test/printf builtin sources
under the original SHELL policy; the standalone kill provider is not newly enabled
in this variant. Bounded source review does not establish new direct BSM audit
coverage. Existing syscall, process, filesystem and library coverage still needs
runtime review before proposing program-specific additions.

Tests exercise shell builtins/expansion/arithmetic, private redirection/pipelines,
original csh command/file-loop semantics and private vi/ex edits with recovery files
confined to the test directory. Candidate guest review: interactive login/job
control and terminal restoration, installed shell helper paths, editor crash/recovery,
privileged shell/session audit integration and event delivery without recording
secrets or command payloads indiscriminately. Live probes/audit delivery and costs
remain open. A real public-header alias ownership gap was fixed and compiler
consumption verified; it is not a tracing coverage claim. Csh catalog policy also
needs diagnosis: NO_NLS_CATALOGS has no found bundled source consumer. See
RESCUE-NINETY-FOUR-PROGRAM-QUALIFICATION.md for exact evidence and limitations.

## Six rescue init/network/iSCSI/archive variants (2026-11-05)

Init/ping/dhclient/iscsictl/iscsid/tar expand the core to 91 applications. DHCP
retains anchored dhcplife state/script start/done sites: schemas, actual functions/
patch sites and object-path-derived aliases agree with original objects. Init's
BOOTTRACE calls remain; invalid-runlevel tests do not exercise real PID-1 lifecycle.
Tar's executable provider is excluded by original RESCUE policy; native libarchive
instrumentation remains linked through its existing producer. Review that ordinary
SDK DTrace/drti producer against native bootstrap before full source-build acceptance.
No new direct BSM coverage is established by the bounded source scan.

Private tar tests cover five compression choices and binary/hard/symbolic links.
Host argument rejections do not establish DHCP leases, ping packet delivery,
iSCSI sessions or audit delivery. Candidate guest review: DHCP state/script/error
flows, iSCSI authentication/session/privilege failures without exposing secrets,
init login/session/lifecycle events and archive metadata/ACL restore. Evaluate
existing kernel/library coverage before adding probes. Live registration/firing,
audit delivery and disabled/enabled costs remain separate gates. See
RESCUE-NINETY-ONE-PROGRAM-QUALIFICATION.md for evidence and retained differences.

## Five rescue UFS/NFS variants (2026-11-05)

Dump/restore/fsck_ffs/fsdb/mount_nfs expand the core to 85 applications. Fsck_ffs
retains the anchored ffscheck provider and ten phase start/done sites; actual
schemas/function/patch sites and path-hash aliases agree with original objects.
Fsdb's reuse of fsck implementation sources does not enable this separate main
provider. Bounded source/recipe review finds no new direct DTrace/BSM integration
for the other four variants; no live audit-delivery coverage is claimed.

Runtime tests execute all five checker phases and debugger reads on private UFS1/
UFS2 regular images, plus dump/restore table paths. DOF initialization is disabled
in the host test environment; phase execution does not establish registered/firing
probes. Candidate guest review: successful/error NFS mount and RPC paths, dirty or
corrupt filesystem recovery, backup failures and metadata/ACL restore audit
requirements. Evaluate existing kernel/library coverage before adding probes.
See RESCUE-EIGHTY-FIVE-PROGRAM-QUALIFICATION.md for bound evidence and exclusions.

## Nine rescue lifecycle/storage/transfer variants (2026-11-05)

Reboot/shutdown/dumpon/savecore/mount/mdmfs/nos-tun/nc/fetch bring the core to 80.
Mount retains its original anchored provider: actual object schemas, function/
patch sites and path aliases agree. Bounded source review preserves reboot and
shutdown BOOTTRACE/syslog, savecore syslog fallback and nos-tun syslog calls;
rescue does not enable ordinary savecore Casper or nc statistics. Source/library
instrumentation preservation does not prove live registration, firing or BSM audit
delivery. No new direct BSM integration is claimed from this source scan.

Host checks exercise loopback transfers and safe pre-mutation argument rejection.
Candidate runtime review: Capsule lifecycle handoff/fallback and corresponding
security audit events, crash-dump read/write/error logging, successful mount events,
and privileged tunnel operations, in disposable guests. Existing kernel/library
coverage must be evaluated before proposing new per-program probes. HTTPS/IPsec
and live Fetch library probes remain open. See
RESCUE-EIGHTY-PROGRAM-QUALIFICATION.md for bound construction evidence.

## Six rescue compression/pager/network variants (2026-11-05)

Xz/zstd/less/route/rtsol/mount_msdosfs expand the selected core to 71 applications.
Their maintained recipes declare no new direct DTrace provider or BSM audit calls
in this bounded review. Native library instrumentation remains intact; rtsol
omits Casper under the original RESCUE condition, and route omits JAIL while
preserving IPv4/IPv6 and Netlink selections. Shared source inventories preserve
all ordinary declarations. Audit source/recipe evidence is separate from live
registration, firing and audit delivery.

Host tests request two-worker xz/zstd compression and test aliases, private pager
input and usage rejection before network/mount changes. They do not observe an
exact worker count or qualify successful administration. Both native Netlink
profiles pass, but route/IPv6 solicitation, mounted FAT operations and associated
kernel audit events still need dedicated VM qualification. The one curses header
input difference is reproduced as an exact generator provenance comment; it is
retained as a byte difference, with no source/header/binary rewriting. See
RESCUE-SEVENTY-ONE-PROGRAM-QUALIFICATION.md for accepted/rejected evidence.

## Eight rescue text/compression/configuration variants (2026-11-05)

Sed/gzip/bzip2/mt/md5/ldconfig/sysctl/fsck_msdosfs expand the core to 65.
Sysctl preserves sysctltool; FAT checking preserves fatcheck and its static anchor.
All FAT probe sites belong to actual check.o, not main.o. Maintained ET_REL
comparison verifies source-bound sites, schemas, functions and actual path hashes,
including separately qualified sysctl diagnostic filename controls. Raw DOF/debug
encoding and live firing remain open. Gzip retains its original RESCUE provider
exclusion; md5 omits original Casper/Capsicum definitions under RESCUE. Other
recipes in this batch declare no direct provider to add during migration.

The static executable contains native libpthread initializer/create symbols;
source-owned library probes remain intact. Host wrappers disable DOF startup and
perform private compression/text/FAT checks plus read-only sysctl lookup. These
do not qualify live library/provider registration, thread stress or audit delivery.
Review mutable sysctl, linker hints and tape operations in dedicated privileged
runtime tests. Ordinary gzip still has its existing SDK DTrace/drti generator
path; review it against the qualified native bootstrap before complete source
build acceptance. Rescue gzip deliberately does not exercise that producer.
See RESCUE-SIXTY-FIVE-PROGRAM-QUALIFICATION.md for accepted/rejected evidence.

## Eight rescue filesystem variants (2026-11-05)

Clri/fsirand/dumpfs/tunefs/newfs/fsck/newfs_msdos/umount expand the core to 57.
Umount preserves its original provider and static DOF anchor. Maintained ET_REL
comparison checks schemas and actual function/relocation/patch sites; aliases
independently match real object path hashes. The remaining seven application
recipes declare no direct provider or BSM integration in this bounded review.
Preserve inherited libufs/libutil/kernel observability separately.

Host tests perform real UFS1/UFS2 creation, inspection, relabeling, generation
randomization and inode clearing only on private regular files, plus private
FAT12 image creation. No filesystem is mounted and no installed helper or host
device is used. DOF initialization stays disabled. Mounted unmount/provider
firing, privileged storage authorization and audit delivery require VM runtime
qualification; private file-image success does not close them. See
RESCUE-FIFTY-SEVEN-PROGRAM-QUALIFICATION.md for execution/dependency evidence.

## Thirteen rescue system-program variants (2026-11-05)

Kldload/kldunload retain moduleload/moduleunload providers; fresh original/native
ET_REL checks verify schemas, actual function and patched sites with independently
verified object-path alias hashes. Kldstat excludes modulequery under the original
RESCUE condition. Kldconfig/dmesg/rcorder/mknod/devfs/mount_cd9660/mount_nullfs/
mount_unionfs/swapon/mdconfig declare no direct provider or BSM calls in the
bounded source/recipe scan. Their syscall/shared-library instrumentation is
separate from application provider coverage.

Review module authorization, mounts, device/GEOM and swap audit delivery during
privileged VM qualification. Host checks reject invalid options/types before
those changes and only process private rcorder files. An initial test incorrectly
assumed mknod's one-argument form made a FIFO; source and native/host EPERM results
show it requests a character device. The accepted test rejects an invalid type
before creation. No privilege bypass or substitute syscall was introduced.
Live provider registration/firing and audit delivery remain open; all host child
DOF initialization is disabled. See RESCUE-FORTY-NINE-PROGRAM-QUALIFICATION.md.

## Nine additional rescue variants and native static libraries (2026-11-05)

Ls/df/ps/pkill/tail/tee/id/chroot/chown expand the core to 36 applications. Df's
diskspace and chown's fileowner providers are preserved; maintained ET_REL
comparison verifies schemas, symbol-relative function/patch sites and actual
path-derived aliases. Tail/tee/chroot deliberately omit their providers under
Make's RESCUE exclusions, and tail omits Casper. Id preserves configured
USE_BSM_AUDIT, including its audit identity query path; numeric id host checks
do not exercise that privileged query or establish audit event delivery.

The newly linked native static-library providers retain their existing source
rules; host wrappers disable DOF initialization and do not establish provider
registration/firing. Review privileged root/ownership/signal changes and their
kernel audit delivery in dedicated runtime qualification. Usage-only chroot/
pkill checks perform no root change or signalling, and chown touches only a
private file with the test's existing numeric identity. No new probes or audit
events are invented during migration. See
RESCUE-THIRTY-SIX-PROGRAM-QUALIFICATION.md for exact evidence and limitations.

## Eight additional rescue application variants (2026-11-05)

Date/chio/kenv/setfacl/stty/kill/sync/dd are native RESCUE variants in the bounded
27-application core. Original Make enables ddio, signaltool and flushall providers
here; the native variants preserve them. Kenv/envquery and setfacl/aclwrite are
explicitly excluded by their Makefiles in RESCUE/BOOTSTRAPPING; retain that policy
rather than silently expanding instrumentation during migration. Date/chio/stty
have no direct provider in their maintained recipes. No direct BSM audit call or
include was found in the eight application source/header sets. Kernel syscall
coverage is separate; review clock-change, signal, kernel-environment and ACL
mutation audit delivery when their privileged runtime cases are qualified.

Fresh original Make/provider comparisons establish three actual ET_REL function
bindings, probe locations, schemas and patched sites; path-derived alias hashes
are independently checked. Full raw DOF/debug encoding parity, live registration,
probe firing and audit delivery remain open. Safe host tests disable DOF startup
and do not change the system clock, kernel environment or hardware. Sync's source
always calls global sync; it is built/linked but not executed by host tests.
See RESCUE-TWENTY-SEVEN-PROGRAM-QUALIFICATION.md for evidence and rejected runs.

## Standalone Lua review (2026-11-03)

The 31 selected standalone Lua sources and maintained library recipes contain no
DTrace provider source or BSM audit integration to preserve. This archive runs in
the firmware loader environment; it cannot emit events through the running OS's
DTrace/audit facilities. The native candidate retains the separate loader
verification compile path. Firmware diagnostics and verification failure behavior
must be exercised with the completed loader; no runtime observability closure is
claimed from archive inspection. Userland Lua is a separate component/context. ARM64 and RISC-V archive/ABI
qualification uses host inspection only and does not add runtime observability
evidence.

## Hesiod consumer review (2026-11-04)

hesinfo.c and its original Makefile declare no component-specific DTrace provider
or BSM audit calls to preserve. The new consumer uses configured native libc,
including its existing resolver/NSS provider path when enabled. A safe usage
case does not establish live resolver probe firing. DNS/Hesiod resolution and
its inherited observability require service runtime qualification; no absence
of a dedicated CLI provider is treated as an instrumentation defect.

## NIS consumer review (2026-11-04)

ypcat, ypmatch, ypwhich and common yplib_host sources declare no dedicated DTrace
provider or BSM audit calls. Their native construction preserves the original
RPC operations and configured libc resolver/NSS path. Safe -x alias tests do not
exercise live RPC, resolver probes or authentication audit delivery. Those
remain runtime gates; no instrumentation coverage is claimed from source triage.

## Vacation consumer review (2026-11-04)

The maintained vacation source uses its existing syslog/debug logger for usage,
errors and reply decisions; native construction preserves that source unchanged.
No dedicated DTrace provider or BSM audit calls are declared by this component.
The safe missing-login test observes exit/output behavior before database/mail
operations; it does not qualify live delivery logging, resolver probes or audit
delivery. Isolated mail/database scenarios remain required.

## Telnet consumer and baud source correction (2026-11-04)

The client and libtelnet declare no dedicated DTrace provider or BSM calls.
The OpenSSL profile retains the original PAM library dependency, including its
existing pamchain provider. The corrected baud path traces the actual bounded
frame rather than an argument-end pointer. Wire tests and no-connection CLI
cases do not exercise live PAM events, network negotiation, encryption or audit
delivery. Those require isolated service/runtime qualification; no telemetry
payload or credential logging is introduced by this migration.

## Findings and follow-up

| Component | Finding | Status / next evidence |
|---|---|---|
| libssh | sshkeys provider is declared; regular/PIC rewrites and static anchor are wired. | Build/symbol parity recorded in README; broader live probe firing remains open. |
| libpam and migrated PAM modules | Existing pamchain and module provider rules are present. | Build checks exist; qualify live success/failure events during isolated authentication tests. |
| chmod, chown | Existing modechange/fileowner providers are wired into native targets. | Check actual events and argument semantics; audit policy review remains open. |
| id | USE_BSM_AUDIT follows the typed audit option. | Check enabled/disabled runtime behavior; this flag alone is not proof of event emission. |
| sshd-session | Make includes audit.c/audit-bsm.c/audit-linux.c and BSM definitions conditionally. | Native server migration pending: preserve these conditions and qualify successful/failed authentication, session start/end and event delivery. |
| login, su, passwd | Native BUILD targets absent in this review. login/su contain existing audit paths. | Inventory each program's events and preserve them during migration; inspect passwd/PAM event responsibility separately. |
| libc | BUILD currently exports Versions.def only; Make declares nameres provider. | Pending libc migration, not a demonstrated provider omission from a native libc build. |
| devd | BUILD currently installs NVMe configuration only; Make declares devd provider. | Pending executable migration; preserve device-event probes. |
| rtld-elf | BUILD provides headers/support source, not a migrated loader; Make declares rtldtrace provider. | Pending loader migration; preserve lazy-load DTrace behavior and loader events. |
| rc.d | Native package fragment covers ZFS scripts, not the complete rc.d inventory. | Audit startup/configuration scripts remain a whole-system packaging gate. |
| SSH agent/key helpers | Key-provider coverage in libssh is not proof of helper-specific lifecycle or policy events. | Review key add/remove/use, provider loading and access-denial observability without exposing key material. No confirmed omission yet. |
| Kerberos support/com_err/profile, CBOR/FIDO | Recent component migrations do not establish protocol/device-operation observability. | Review at the Kerberos authentication and FIDO operation boundaries; do not add redundant low-level events just to populate a checklist. |
| Capability daemons, mac_abac, openES, Capsule/Switchboard | Complete native target/event review not performed by this scan. | Inventory service decisions, denial/delivery paths and existing probes before marking their migration qualified. |
| Kernel/modules/drivers | Native migration and runtime coverage incomplete. | Review SDT, CTF, syscall/audit hooks and module lifecycle; verify on the matching test kernel. |

## Initial retrospective source triage

Scanned directories containing both BUILD.bazel and Makefile for direct Make
DTrace/provider/audit markers. Found 95 candidates. The table below records this
bounded scan; it does not cover inherited Make includes, all source-level hooks,
macro expansion, generated metadata or transitive runtime behavior. Some BUILD
files are only exports/install fragments, not converted programs. No row is
marked runtime-qualified by this scan. Components without markers still require
semantic review; they are not automatically exempt or defective.

The four rows without direct Bazel markers were inspected above (libc, devd,
rtld-elf, rc.d): each is a partial export/install target. The remaining markers
are triage evidence only, not proof of complete preservation.

| Component | Direct Bazel marker | Next review |
|---|---|---|
| `bin/cat` | Present | Configured graph/artifact and runtime review |
| `bin/chflags` | Present | Configured graph/artifact and runtime review |
| `bin/chmod` | Present | Configured graph/artifact and runtime review |
| `bin/cp` | Present | Configured graph/artifact and runtime review |
| `bin/cpuset` | Present | Configured graph/artifact and runtime review |
| `bin/dd` | Present | Configured graph/artifact and runtime review |
| `bin/df` | Present | Configured graph/artifact and runtime review |
| `bin/getfacl` | Present | Configured graph/artifact and runtime review |
| `bin/kenv` | Present | Configured graph/artifact and runtime review |
| `bin/kill` | Present | Configured graph/artifact and runtime review |
| `bin/ln` | Present | Configured graph/artifact and runtime review |
| `bin/mkdir` | Present | Configured graph/artifact and runtime review |
| `bin/mv` | Present | Configured graph/artifact and runtime review |
| `bin/pwait` | Present | Configured graph/artifact and runtime review |
| `bin/realpath` | Present | Configured graph/artifact and runtime review |
| `bin/rm` | Present | Configured graph/artifact and runtime review |
| `bin/rmdir` | Present | Configured graph/artifact and runtime review |
| `bin/setfacl` | Present | Configured graph/artifact and runtime review |
| `bin/sleep` | Present | Configured graph/artifact and runtime review |
| `bin/sync` | Present | Configured graph/artifact and runtime review |
| `bin/timeout` | Present | Configured graph/artifact and runtime review |
| `cddl/lib/libdtrace` | Present | Configured graph/artifact and runtime review |
| `cddl/usr.sbin/dtrace` | Present | Configured graph/artifact and runtime review |
| `cddl/usr.sbin/lockstat` | Present | Configured graph/artifact and runtime review |
| `cddl/usr.sbin/plockstat` | Present | Configured graph/artifact and runtime review |
| `lib/libarchive` | Present | Configured graph/artifact and runtime review |
| `lib/libc` | Absent; partial target inspected | Configured graph/artifact and runtime review |
| `lib/libcasper/libcasper` | Present | Configured graph/artifact and runtime review |
| `lib/libcasper/services/cap_dns` | Present | Configured graph/artifact and runtime review |
| `lib/libcasper/services/cap_fileargs` | Present | Configured graph/artifact and runtime review |
| `lib/libcasper/services/cap_grp` | Present | Configured graph/artifact and runtime review |
| `lib/libcasper/services/cap_net` | Present | Configured graph/artifact and runtime review |
| `lib/libcasper/services/cap_netdb` | Present | Configured graph/artifact and runtime review |
| `lib/libcasper/services/cap_pwd` | Present | Configured graph/artifact and runtime review |
| `lib/libcasper/services/cap_sysctl` | Present | Configured graph/artifact and runtime review |
| `lib/libcasper/services/cap_syslog` | Present | Configured graph/artifact and runtime review |
| `lib/libfetch` | Present | Configured graph/artifact and runtime review |
| `lib/libpam/libpam` | Present | Configured graph/artifact and runtime review |
| `lib/libpam/modules/pam_chroot` | Present | Configured graph/artifact and runtime review |
| `lib/libpam/modules/pam_deny` | Present | Configured graph/artifact and runtime review |
| `lib/libpam/modules/pam_exec` | Present | Configured graph/artifact and runtime review |
| `lib/libpam/modules/pam_ftpusers` | Present | Configured graph/artifact and runtime review |
| `lib/libpam/modules/pam_group` | Present | Configured graph/artifact and runtime review |
| `lib/libpam/modules/pam_guest` | Present | Configured graph/artifact and runtime review |
| `lib/libpam/modules/pam_lastlog` | Present | Configured graph/artifact and runtime review |
| `lib/libpam/modules/pam_login_access` | Present | Configured graph/artifact and runtime review |
| `lib/libpam/modules/pam_nologin` | Present | Configured graph/artifact and runtime review |
| `lib/libpam/modules/pam_permit` | Present | Configured graph/artifact and runtime review |
| `lib/libpam/modules/pam_radius` | Present | Configured graph/artifact and runtime review |
| `lib/libpam/modules/pam_rhosts` | Present | Configured graph/artifact and runtime review |
| `lib/libpam/modules/pam_rootok` | Present | Configured graph/artifact and runtime review |
| `lib/libpam/modules/pam_securetty` | Present | Configured graph/artifact and runtime review |
| `lib/libpam/modules/pam_self` | Present | Configured graph/artifact and runtime review |
| `lib/libpam/modules/pam_ssh` | Present | Configured graph/artifact and runtime review |
| `lib/libpam/modules/pam_tacplus` | Present | Configured graph/artifact and runtime review |
| `lib/libpam/modules/pam_unix` | Present | Configured graph/artifact and runtime review |
| `lib/libthr` | Present | Configured graph/artifact and runtime review |
| `lib/libutil` | Present | Configured graph/artifact and runtime review |
| `libexec/rc/rc.d` | Absent; partial target inspected | Configured graph/artifact and runtime review |
| `libexec/rtld-elf` | Absent; partial target inspected | Configured graph/artifact and runtime review |
| `packages/dtrace` | Present | Configured graph/artifact and runtime review |
| `sbin/devd` | Absent; partial target inspected | Configured graph/artifact and runtime review |
| `sbin/kldload` | Present | Configured graph/artifact and runtime review |
| `sbin/kldstat` | Present | Configured graph/artifact and runtime review |
| `sbin/kldunload` | Present | Configured graph/artifact and runtime review |
| `sbin/mount` | Present | Configured graph/artifact and runtime review |
| `sbin/sysctl` | Present | Configured graph/artifact and runtime review |
| `sbin/umount` | Present | Configured graph/artifact and runtime review |
| `secure/lib/libssh` | Present | Configured graph/artifact and runtime review |
| `share/dtrace` | Present | Configured graph/artifact and runtime review |
| `usr.bin/brandelf` | Present | Configured graph/artifact and runtime review |
| `usr.bin/du` | Present | Configured graph/artifact and runtime review |
| `usr.bin/env` | Present | Configured graph/artifact and runtime review |
| `usr.bin/fsync` | Present | Configured graph/artifact and runtime review |
| `usr.bin/gzip` | Present | Configured graph/artifact and runtime review |
| `usr.bin/id` | Present | Configured graph/artifact and runtime review |
| `usr.bin/limits` | Present | Configured graph/artifact and runtime review |
| `usr.bin/lockf` | Present | Configured graph/artifact and runtime review |
| `usr.bin/logger` | Present | Configured graph/artifact and runtime review |
| `usr.bin/mkfifo` | Present | Configured graph/artifact and runtime review |
| `usr.bin/mktemp` | Present | Configured graph/artifact and runtime review |
| `usr.bin/pathchk` | Present | Configured graph/artifact and runtime review |
| `usr.bin/renice` | Present | Configured graph/artifact and runtime review |
| `usr.bin/split` | Present | Configured graph/artifact and runtime review |
| `usr.bin/stat` | Present | Configured graph/artifact and runtime review |
| `usr.bin/tail` | Present | Configured graph/artifact and runtime review |
| `usr.bin/tar` | Present | Configured graph/artifact and runtime review |
| `usr.bin/tee` | Present | Configured graph/artifact and runtime review |
| `usr.bin/touch` | Present | Configured graph/artifact and runtime review |
| `usr.bin/truncate` | Present | Configured graph/artifact and runtime review |
| `usr.bin/vmstat` | Present | Configured graph/artifact and runtime review |
| `usr.bin/wc` | Present | Configured graph/artifact and runtime review |
| `usr.sbin/chown` | Present | Configured graph/artifact and runtime review |
| `usr.sbin/daemon` | Present | Configured graph/artifact and runtime review |
| `usr.sbin/jail` | Present | Configured graph/artifact and runtime review |

## Subsequent component reviews

- 2026-10-26, krb5/include/krb5: generated public/error/plugin-header installation.
  No executable/runtime hook changed. Header parity with Make is recorded in
  README; no runtime DTrace/audit coverage is inferred. Kerberos authentication
  event review remains pending with the protocol libraries and server migration.

- 2026-10-26, krb5/lib/crypto: inspected maintained Makefiles and vendor crypto C
  sources for DTrace/provider declarations and audit calls; none found in this
  focused scan. Native source-path/ABI checks and three vector tests are recorded
  in README. No runtime hooks were added or removed. Review authentication-event
  ownership with the core protocol/server migration; avoid exposing keys or
  intermediate cryptographic material through new events.

- 2026-10-26, core krb5/lib/krb5 (migration in progress): native sources retain
  os/trace.c, including KRB5_TRACE and trace callbacks; no DISABLE_TRACING define
  was introduced. This is source-level evidence only. MIT diagnostic tracing is
  distinct from DTrace probes and security audit events. Runtime tracing and
  authentication-event delivery remain pending with protocol/server qualification.

- 2026-10-26, krb5/lib/gssapi (migration in progress): source inventory retains
  krb5/acquire_cred.c and TRACE_GSS_CLIENT_KEYTAB_FAIL. The focused scan found
  this diagnostic trace event; it does not establish complete event coverage
  or security-audit delivery. Runtime tracing, failed/successful authentication
  and protocol integration remain pending.

- 2026-10-26, pam_ksu: native declaration uses pam_module with the maintained
  pam_ksu_provider.d and pam_ksu_probes.h, retaining authenticate and setcred
  probe call sites. The independent Make reference completed; native provider
  object comparison and runtime probe/audit delivery are not yet qualified.

- 2026-10-26, MIT pam_krb5: native sources retain module/auth.c and
  pam-util/logging.c, including pam_syslog authentication and diagnostic paths.
  No direct DTrace provider was found in the focused module/Make scan. Logging
  is not evidence of security-audit delivery. Runtime log/audit delivery and
  authentication flows remain pending; all 20 source/copy inputs match Make.

- 2026-10-26, SSH server dependency review: sshd-session's maintained Make
  inventory includes audit.c, audit-bsm.c and audit-linux.c; MK_AUDIT adds
  USE_BSM_AUDIT, HAVE_GETAUDIT_ADDR and libbsm. MK_BLOCKLIST_SUPPORT adds
  blocklist.c/libblocklist, and MK_TCP_WRAPPERS adds libwrap. MK_DTRACE retains
  sshauth_provider.d with its static anchor and WITH_COVERAGE_DTRACE. The provider
  declares decision, method-start and method-done probes. Native libbsm, libwrap
  and libblocklist are still absent and must precede a qualified default server
  graph. No feature is disabled to avoid those dependencies. Server graph,
  generated probe artifacts, audit delivery and live authentication remain open.

- 2026-10-26, libblocklist: native declarations retain lib/bl.c,
  lib/blocklist.c and port/vsyslog_r.c with their maintained configuration.
  This is the reporting library used by services; it does not establish daemon
  receipt, firewall enforcement or audit-event delivery. Native artifact and
  IPC runtime qualification remain pending.

- 2026-10-26, authentication r2 follow-up: retained package/ABI comparisons now
  pass for pam_ksu, pam_krb5, GSSAPI and libblocklist. pam_ksu's comparison retains
  the probe symbol checks; generated numeric probe IDs are normalized, while
  raw defined/undefined probe sets must agree. This does not demonstrate live
  probe firing or audit event delivery. libblocklist IPC/daemon enforcement
  remains untested. Earlier entries describe their state at the time of review.

- 2026-10-26, libbsm: native declarations now retain all 15 maintained library
  source paths, including audit submission, token construction and wrappers.
  The vendor token fixture generator is a separate non-installed build target.
  It is not evidence of successful kernel audit submission or daemon receipt.
  Native build, format/runtime comparison and live audit integration remain
  pending. libwrap and the full native SSH server graph remain outstanding.

- 2026-10-26, libbsm follow-up: native build, source inventory, installation,
  static symbols and shared ABI now match the Make reference. The vendor token
  generator also builds. Runtime token checks, kernel audit submission and
  audit daemon delivery remain unqualified; package/ABI parity does not prove
  that security events are emitted or persisted.

- 2026-10-26, libwrap: all 20 native sources match the Make compile inventory.
  The focused source review retains refuse.c denial syslog calls, diag.c
  diagnostics and hosts_access.c matching diagnostics. These log paths are
  not proof of audit subsystem integration. Live allow/deny decisions and log
  delivery remain untested. No new event provider was introduced by migration.

- 2026-10-26, SSH listener: all 14 native source inputs match Make. This is the
  listener only; sshd-session's PAM, BSM audit, blocklist and sshauth DTrace
  provider remain required separate integration work. No server runtime or
  authentication/audit event delivery is claimed from this source inventory.

- 2026-10-26, sshd-session native graph: all 42 C source paths match Make,
  including audit-bsm.c, auth-pam.c and blocklist.c. The sshauth provider has
  declared native header generation and object rewriting with its static
  anchor. The first build passed installation checks but callback exports
  differed; alwayslink now preserves direct-object semantics and requalification
  is in progress. This source/build evidence does not establish live DTrace
  probe firing, PAM log delivery, kernel BSM audit delivery or blocklist actions.

- 2026-10-26, SSH session r2: callback exports now match Make. Generated
  sshauth provider header bytes and the retained provider anchor, DOF lifecycle
  routines and all three probe/enabled symbols match. The isolated startup and
  configuration checks pass with native component libraries and the common
  source SDK foundation. These checks do not trigger authentication or prove
  DTrace firing, security audit persistence or blocklist actions; those remain
  explicit integration gates.

- 2026-10-26, sshd-auth: all 46 Make C sources are retained, including audit,
  PAM, blocklist and platform sandbox code. Native header generation and probe
  rewriting retain the sshauth provider pipeline. Package/ABI comparisons pass;
  authentication, sandbox enforcement, live probes and audit delivery still
  require integration qualification. Startup-only ATF checks are now maintained
  for all three SSH server executables and are being run through Bazel.

- 2026-10-26, praudit/auditreduce/audit: native source inventories retain the
  maintained OpenBSM programs and libbsm calls. Package/debug/ABI comparisons
  pass. Praudit's ten existing fixture/error behaviors pass with native and Make
  component libraries. This proves decoding behavior for those fixtures, not
  live event production, kernel audit controls or daemon persistence. Those
  runtime gates remain open, as do auditreduce selection checks.

- 2026-10-26, auditreduce: ten selection/inversion/date cases pass against the
  maintained one-record fixture using native and Make components. This is
  offline trail processing; audit controls and daemon persistence are not
  exercised. Native libauditd is in progress and retains auditd_lib.c, but no
  daemon lifecycle or live event delivery claim follows from that declaration.

- 2026-10-26, libauditd/auditd: private library package and ABI parity pass.
  The daemon graph retains auditd.c, audit_warn.c and auditd_fbsd.c, including
  its syslog paths and the BSM control library. Configuration modes/manuals and
  daemon ABI match Make; full directory inventory recheck is pending. Live
  lifecycle, trail rotation, warning execution and persistence have not been
  exercised. No new provider or event coverage claim is made.

- 2026-10-26, libusb: all eight maintained C sources and versioned ABI are
  preserved; component installation and symbol comparisons pass. No USB I/O or
  hotplug events have been exercised. Probe/event coverage review for device
  lifecycle and transfer errors remains pending with the hardware integration
  work; the migration does not establish new tracing or audit coverage.

- 2026-10-26, usbconfig/usbdump: maintained source inventories, package/ABI and
  help/startup parity pass. A focused source scan found no direct DTrace/SDT,
  syslog or audit calls in these program C files. Device reset, configuration
  changes, firmware operations and capture access are candidates for a later
  observability/security-audit review; absence alone does not establish a
  missing-event requirement. Live hardware behavior remains unqualified.

- 2026-10-26, route: native route.c/show.c/route_netlink.c and generated keyword
  inventory match Make. IPv4/IPv6 loopback queries pass; route changes and
  monitoring are not exercised. Audit/tracing review of route mutation and
  routing-table/jail selection remains pending, including kernel-side event
  coverage. Read-only query parity does not establish that event coverage.

- 2026-10-26, mount_nullfs/mount_unionfs: maintained sources and package/ABI
  comparisons pass. Only argument rejection was exercised, with no nmount call.
  Review still needs to establish coverage when these helpers are invoked
  directly rather than through mount(8), including kernel audit events and
  mount-operation probes. Existing mount(8) provider preservation alone does
  not establish direct-helper event coverage.

### libkiconv review (2026-10-26)

The four migrated C sources retain the existing sysctl interfaces for driver
and charset listing and kern.iconv.add. A focused source scan found no direct
DTrace/SDT probes, syslog calls or audit calls in these sources. This is not
proof of missing kernel audit coverage: review kern.iconv.add authorization and
kernel event delivery with the mount callers before recommending new events.
No conversion table was changed on the host. Native/Make source, installation
and ABI comparisons are retained in bazel-kiconv-20261026 under /usr/obj/usr/src;
live syscall/audit/probe behavior remains pending.

### CD9660/MS-DOS mount helper follow-up (2026-10-26)

Native targets preserve each helper's source and libkiconv/libutil dependencies.
Review must cover nmount, optional iconv kernel-module loading and conversion
table registration through libkiconv. Startup/argument checks do not exercise
these paths. Kernel audit delivery and mount(8) versus direct-helper tracing
remain pending; no new probes or audit calls were invented to satisfy migration
checks. Evidence is retained at bazel-kiconv-mounts-20261026 under /usr/obj/usr/src.

### mount_virtiofs (2026-10-26)

The migrated helper uses sysctl tag discovery, opens a virtiofs device read/write
and passes the descriptor to nmount. Focused source inspection found no direct
DTrace/SDT, audit or syslog calls. Review kernel mount audit events and transport
session tracing before proposing additional instrumentation; usage-only tests
do not exercise those paths. No device or mount operation occurred on the host.

### mount_nfs and shared mounttab.c (2026-10-26)

Both Make-selected sources are compiled natively with the maintained NFS define.
The shared mount-table source retains syslog errors for open/write/remove,
allocation and malformed entries. Focused inspection found no direct DTrace/SDT
or audit calls in these two sources. Mount(8) tracing and kernel NFS/mount audit
coverage must be assessed together before adding instrumentation. Protocol,
authentication, retry/reconnect and mount-table failure paths remain untested;
argument checks exit before module loading or networking.

### rpc.umntall (2026-10-26)

Native build retains rpc.umntall.c and mounttab.c. Shared mount-table syslog
reporting is preserved; focused inspection found no direct audit/DTrace/SDT
calls in rpc.umntall.c. RPC notifications, mount-record expiry and persistence
need isolated functional tests and an audit-event review. Only invalid-option
startup was executed; the no-argument path is state-changing and was excluded.

### showmount and nfsstat (2026-10-26)

Focused inspection of both migrated C sources found no direct DTrace/SDT,
audit or syslog calls. showmount performs RPC enumeration; nfsstat observes
kernel statistics and has a counter-reset option. Review counter-reset audit
expectations and existing kernel instrumentation separately from ordinary
read-only statistics. Invalid-option tests preserve host state and do not
qualify RPC delivery, statistics output or audit coverage.

### mountd export reload provider (2026-10-26)

The native graph preserves exports:reload-start and reload-done, their enabled
checks, static anchor and DOF lifecycle. Generated header bytes match Make;
linked-symbol evidence is retained at bazel-mountd-r2-20261026. Existing syslog
reporting is unchanged. Live export reload probes and kernel export/audit events
remain unqualified. Direct startup is excluded because PID-file creation precedes
option validation; qualify service behavior in an isolated environment.

### nfsd and nfsuserd (2026-10-27)

Both source inventories and existing syslog paths are retained. Focused source
inspection found no direct DTrace/SDT or audit calls. Review existing kernel
NFS events together with server registration, stable restart, identity mapping
and administrative mutation paths before recommending new events. Neither
daemon was executed; nfsuserd can load nfscommon before parsing arguments.
Build/package parity does not establish service or audit-event delivery.

### rpcinfo (2026-10-27)

The native source preserves PORTMAP and existing query/mutation paths. Focused
inspection found no direct DTrace/SDT, audit or syslog calls. Distinguish ordinary
RPC queries from registration deletion when reviewing event requirements, and
inspect rpcbind's authorization/audit behavior before proposing instrumentation.
Only invalid-option startup ran; no RPC request or registration change occurred.

### rpcbind (2026-10-27)

All ten maintained C sources are retained, including security and warmstart.
Focused inspection found no direct DTrace/SDT or audit calls. Existing logging
and wrapper authorization remain in the source graph. Review registration
changes, forwarding, access denials and persisted warm-start state against
kernel and service audit coverage. Build/ABI comparisons establish neither
network authorization behavior nor event delivery; no service was started.

### NFS administration utilities (2026-10-27)

Native graphs retain nfsdumpstate, nfsrevoke, pnfsdsfile, pnfsdscopymr and
pnfsdskill sources. Review kernel NFSSVC_ADMINREVOKE and NFSSVC_PNFSDS audit
coverage together with pNFS file-attribute mutations. Distinguish read-only
state dumps from revocation, data-server removal and migration. Current checks
exercise only early errors; no administrative event delivery is qualified.
Source review also noticed pnfsdskill's existing usage text names pnfsdsfile;
that pre-existing diagnostic issue is preserved, not silently fixed for parity.

### nfscbd and nfsdtop (2026-10-27)

nfscbd's native graph retains its callback-service source. Kernel NFSCBD and
CBADDSOCK paths need runtime/audit qualification; startup was not attempted.
nfsdtop's complete installed script matches Make bytes, including FBT probes for
nfsrvd_read/write and nfsvno_read/write. Live probe availability, kernel structure
layouts, filter behavior and output processing remain untested. The script's
preserved DTrace code is not evidence that its probes work on the host kernel.

### file and libmagic (2026-10-27)

The native graphs preserve file.c, all 22 library sources and the seven-source
execution-platform magic compiler. Focused source/Make inspection found no direct
DTrace/SDT or audit submission integration. Content classification alone does not
establish a missing security audit requirement; review applications using libmagic
at authorization boundaries for their own decision/event logging. The 83 upstream
fixture passes exercise classification, not kernel audit delivery or probe coverage.

### whereis (2026-10-27)

Maintained source/header are retained with no direct DTrace/SDT or audit APIs
found by focused inspection. This read-only lookup utility has no newly identified
privileged decision requiring application audit integration. Its existing man and
locate command construction uses query strings in popen commands; review shell
quoting and helper lookup separately before claiming robust arbitrary-query
handling. Current qualification covers controlled binary lookup with explicit
directory lists, so neither helper execution nor event delivery was exercised.

### tsort and what (2026-10-27)

Maintained single-source implementations are retained. Focused source inspection
found no direct DTrace/SDT or audit submission calls. These graph-ordering and
identifier-extraction utilities introduce no identified privileged authorization
decision. Tests cover output and exit behavior, not syscall audit or tracing.
Existing tsort cycle diagnostics remain in source; quiet-cycle tests do not
qualify their delivery. No probes or audit hooks were removed for this migration.

### soelim (2026-10-27)

The maintained source is retained; focused inspection found no direct DTrace/SDT
or audit submission APIs. Include expansion reads input-selected paths without
introducing privileged authorization. Callers processing untrusted documents
must choose appropriate filesystem access; migration tests establish include
resolution and diagnostics, not sandbox confinement or audit event coverage.
No probe or audit implementation was removed.

### unifdef and unifdefall (2026-10-27)

The maintained conditional-processing source and wrapper script are retained.
Focused C/header inspection found no direct DTrace/SDT or audit submission APIs.
The current tests exercise text transformation, not filesystem mutation options
or wrapper subprocesses. No privileged authorization boundary requiring a new
application audit hook was identified. unifdefall's compiler and shell-helper
runtime coverage remains pending; byte-identical packaging is not that evidence.

### banner (2026-10-27)

Maintained rendering/font source is unchanged. Focused inspection found no direct
DTrace/SDT or audit submission APIs. No privileged authorization boundary was
identified in this text-rendering utility. Its existing -d/-t debugging modes are
not DTrace probes and were not qualified in the six rendering/width comparisons.

### calendar (2026-10-27)

All eleven maintained sources and native libutil dependency are retained. Focused
calendar-source inspection found no direct DTrace/SDT or audit submission APIs.
Native libutil retains its existing configured logincap provider. Review calendar
-a user enumeration, setusercontext transitions and mail delivery together with
libutil/kernel audit coverage before qualifying service use. Current explicit-file
runtime cases do not exercise those operations or establish probe/event delivery.

### compress and uncompress (2026-10-27)

Both maintained sources and alias behavior are retained. Focused inspection found
no direct DTrace/SDT or audit submission APIs. File modes can replace/remove input
files; current tests check that behavior only on isolated fixtures. Kernel file
operation audit coverage and broader overwrite/permission/error behavior remain
separate concerns. No probes or audit paths were removed during migration.

### file2c (2026-10-27)

The maintained one-source byte-to-C converter is retained. Source inspection
shows plain stdin/stdout formatting with no direct probe or audit submission
integration. The generator dependency head retains Capsicum protections; its
current host/SDK assertion was preserved and recorded as a qualification failure.
No protection was removed to obtain passing generated-fixture tests.

### ctags (2026-10-27)

All seven maintained parser/output sources are retained. Focused inspection found
no direct DTrace/SDT or audit submission APIs. Tag-file writes were exercised only
in isolated test directories. Append/update subprocess behavior and non-C parsers
remain unqualified. Existing usage advertises -v although both native and Make
binaries reject it; record for a separate source correctness fix.

### indent (2026-10-27)

All maintained parser/formatter sources are retained. Focused inspection found
no direct DTrace/SDT or audit submission APIs. Current tests use stdin/stdout
formatting with explicit profile policy; backup creation and file replacement
remain unqualified. These formatting results establish no syscall audit coverage.

### bsdiff and bspatch (2026-10-27)

Maintained patch-generation/application sources and bspatch Capsicum entry and
rights limits are retained. Focused inspection found no direct DTrace/SDT or audit
submission hooks. Patch application writes the caller-selected output; successful
isolated cross-applications establish neither patch authenticity nor updater
policy enforcement. Future updater integration must authenticate inputs and audit
its own authorization decisions. Malformed-patch cleanup/error paths remain open.

### caesar and rot13 (2026-10-27)

Maintained rotation source and shell wrapper are retained. Focused inspection
found no direct DTrace/SDT or audit submission APIs; no privileged authorization
boundary is introduced by this text transformation. Explicit rotations are
qualified, while automatic detection and installed wrapper invocation remain open.

### bsdiff/bspatch native test follow-up (2026-10-27)

The four ordinary patch workflows now execute in native Bazel cc_test targets.
No production sources or Capsicum checks changed. Existing absence of direct
DTrace/audit hooks is unchanged; these tests do not establish kernel syscall
audit coverage or authenticated updater authorization.

### enigma / crypt (2026-10-27)

Focused source inspection found no direct DTrace/SDT or audit submission hooks.
The legacy cipher and key-input behavior are unchanged. The manual already warns
about its cryptographic limitations; migration tests establish compatibility,
not secure encryption. Key prompting and I/O failures remain unqualified. This
unprivileged stream utility introduces no new authorization decision; general
syscall audit coverage still needs system qualification.

### getent (2026-10-27)

Focused source inspection found no direct DTrace/SDT or audit submission hooks.
The native target retains libc NSS interfaces without replacing database lookup
with fixtures or compiled-in accounts. Deterministic interface tests and separate
host NSS comparisons pass; password lookup, remote NSS and system audit behavior
remain unqualified. getent performs queries, not authentication decisions; audit
requirements for sensitive database access must be evaluated at the service or
system boundary rather than inferred from these output comparisons.

### ipcs (2026-10-27)

The maintained ipcsnapshot provider has query-start and query-done probes around
sysctl snapshot queries. Native generation and final DOF presence are verified
with DTrace enabled; disabled builds exclude the provider as Make does. No probe
was removed. Source inspection found no direct audit submission hooks. Live probe
firing, kvm/core-file access coverage, jail views and system syscall auditing
remain unqualified; read-only limit-query parity does not establish those paths.

### dtc (2026-10-27)

Focused inspection found no direct DTrace/SDT or audit submission hooks in the
maintained compiler sources. Native migration preserves those sources and their
C++ options. Input compilation and binary output parity are checked; included
file access, parser failures and board integration remain unqualified. This
compiler introduces no new privileged authorization policy. Kernel/driver probe
preservation is a separate obligation when its generated trees enter board builds.

### elfctl (2026-10-27)

Focused inspection found no direct DTrace/SDT or audit submission hooks. The tool
can edit execution-mitigation flags in writable ELF files; source behavior is
unchanged. Qualification edits only disposable copies and verifies exact note
changes. Existing filesystem/signature policy must still govern permitted edits;
this migration establishes neither authorization enforcement nor audit coverage
for executable-policy changes. Record that operation for future system audit
review; do not infer it from successful file-write tests.

### factor and primes (2026-10-27)

Focused source inspection found no direct DTrace/SDT or audit submission hooks.
primes retains its maintained capability-mode entry; all four native maintained
behaviors execute it. factor retains optional OpenSSL number operations. These
unprivileged numeric utilities add no authorization decision in this migration.
Large-number/entropy paths and general syscall audit coverage remain unqualified.

### libcapability (2026-10-27)

The library source contains no direct DTrace/SDT or audit submission hooks.
It crosses meaningful kernel boundaries through capability ioctls, confinement
calls and coalition operations. Native migration retains these calls and source
ABI headers. Eight passing host executions validate four userland/error-path
cases in static/shared variants; three maintained live service cases remain
unrun. Verify tracing and authorization audit at the mac_capability/module and
service boundaries during matching-kernel qualification; library argument tests
do not establish that coverage. No authorization or probe behavior was changed.

### libchannel (2026-10-27; partial migration)

Preserves the maintained 15-probe provider for request/dispatch/handler lifecycle,
creation, queue/send/receive, completion/discard, peer death and pressure limits.
Traced native and Make DSOs contain all probe names and .SUNW_dof; untraced DSOs
do not contain that section. Live firing, argument correctness, static-consumer
provider retention and full DOF semantics remain unqualified. An unintended
extra anchor symbol was found by static-export comparison and removed.
Kernel channel authorization and descriptor transfer still need module/service
tracing and audit qualification; library-only build comparisons cannot establish
those protections. Matching-kernel functional and soak tests remain outstanding.

Channel follow-up: all three native static test executables retain the channel
provider name and DOF via provider-only alwayslink. The SDK-linked Make references
do not retain that provider. Record this as a known retention difference, not
complete tracing equivalence; live firing and registration remain unverified.
The complete 38-case native graph now builds, with no runtime executions claimed.

### libfidl initial graph (2026-10-27)

The native graph retains the maintained fidl_bsd provider and generates its header
before compiling runtime code with WITH_DTRACE. DTrace processes declared ordinary
and PIC objects, with provider-only alwayslink for native consumers. Static/shared
symbol comparisons pass against Make after normalizing internal path-hash aliases.
This does not establish live provider registration, probe argument accuracy,
service audit coverage or runtime behavior. These remain explicit qualification
obligations along with channel/kernel tracing.

FIDL follow-up: the maintained native wire-codec test passes 39,639 checks against
freshly generated bindings. This covers userland codec/descriptor behavior, not
live channel/module authorization, service auditing or DTrace firing. The live C
binding program builds but remains unrun pending a matching guest kernel.

### libcapreclaim (2026-10-27; candidate)

No direct DTrace/SDT provider or audit submission hooks were found in this
library. Its callbacks enumerate and destroy resources; authorization and
security-relevant destruction records must be reviewed in the service callers.
The 28 maintained cases exercise owner/grace reconciliation and failure paths
with test callbacks; static/shared passing results do not demonstrate real
resource destruction auditing or service-level probe coverage. Native migration
preserves the existing implementation without introducing observability hooks.

### libucl (2026-10-27; candidate)

No direct DTrace/SDT or audit submission hooks were found in the imported C
implementation. UCL parses and emits data; security policy decisions and records
belong to its callers. Review configuration acceptance/rejection, reload and
policy-change auditing in Capsule/Switchboard as they migrate. This native build
preserves the imported sources and does not claim service audit coverage.

### libcapsulert (2026-10-27; candidate)

Preserves capsuleclaims:rights-parsed instrumentation for jail, file and storage
rights parsing through the maintained diagnostics provider. The traced shared
library contains DOF and the untraced library does not; static/shared symbols
match Make with DTrace path-hash normalization. Live firing and argument values
remain unverified. No direct audit submission was found in the three library
sources. Review successful/failed policy application and reload audit in service
callers; parsing/namespace tests do not establish authorization enforcement or
service-level audit coverage. Filesystem policy parsing has no dedicated test
program in the maintained libcapsulert test Makefile; record that coverage gap
for subsequent service qualification, without inventing a passing result.

### libcapimage (2026-10-27; candidate)

No direct DTrace/SDT or audit submission hooks were found in capimage.c. This
library verifies and signs executable policies, so service callers and the kernel
must be checked for verification failures, key/trust decisions and authority-grant
records. The migrated ELF/signature tests and syscall-wrapper test establish only
userland behavior. Seven live-kernel tests and root trust-directory qualification
remain unrun; no kernel integrity or audit coverage is claimed from these tests.

### libcapbundle (2026-10-27; candidate)

No direct DTrace/SDT or audit submission hooks were found in the four library
sources. The parser and signing/verification boundary requires caller-level audit
of trust decisions, rejected manifests, management-class changes and activation
policy. The 179 C tests cover parsing/validation/API behavior, not actual authority
grants or service audit records. Preserve and qualify the Capsule/Switchboard
records when their native targets become available. Shell-format tests remain
unrun until their matching switchboardctl dependency is native and declared.

### libtrustedzfs (2026-10-27; candidate)

No direct DTrace/SDT or audit submission hooks were found in trustedzfs.c. Calls
cross into ZFS handle ioctls for creation, destruction, snapshots, mount and other
operations; review kernel and caller audit/probe coverage at those boundaries.
The 13 descriptor tests preserve ioctl wrapping and test actual descriptor
restriction behavior but do not demonstrate a real ZFS-handle operation or its
audit trail. No host pool/dataset mutation was performed during qualification.

### libservice (2026-10-27; library candidate)

Carries forward four ambient-registration probes (create/send/ack/result) and six
runtime probes for retry, health, budget and lease pressure. Native rules process
both providers through the maintained service_ambient_provider.d. Symbol/archive
comparison passes against Make with only internal DTrace path-hash normalization;
live registration, firing and arguments remain unverified. Service authorization,
worker authority changes, discovery fallback and storage access must be checked
with Capsule/Switchboard runtime and audit behavior; building the library alone
does not establish those protections or their observability.

Service follow-up (2026-10-27): 11 runtime/bootstrap/deadline cases now pass with
the maintained test compilation/injection behavior. They do not exercise live
provider registration, kernel authority or service audit records. The real
switchboardctl helper now builds, but its management operations and authorization
paths have not been exercised; no audit-coverage claim follows from that build.

### libfilesystemcmp (2026-10-27; incomplete build candidate)

The library uses generated FIDL bindings and service calls; qualification must
include filesystem service/kernel audit of storage opens, policy rejection,
snapshots, rollback and transaction operations. Generated binding equality and
library symbols do not prove those operations or their audit coverage. No
standalone tests Makefile exists here; service API and live integration coverage
must be carried forward. Link ordering and installation remain unfinished.

Filesystem client follow-up (2026-10-27): dependency ordering and complete
installation comparisons now pass against Make. All nine generated bindings
match. Live filesystem operation and audit/probe qualification remain unchanged
and unverified; installation equality is not runtime evidence.

Service API follow-up (2026-10-27): API argument/descriptor rejection and identity
wire-layout cases pass natively. All 22 API/ambient/identity cases build; live
sender identity, discovery context, provider/session behavior and auditing remain
unrun. Root/exclusive requirements and cleanup are represented, but exact ATF
case-timeout enforcement remains an adapter gap before live qualification.

### 2026-10-27 ATF deadlines

Service API declarations now carry maintained explicit timeout values; native
runner deadlines preserve cleanup after a timed-out body. Lifecycle 17/17 and
two actually executed API host cases passed; see README and
bazel-atf-phase-timeouts-20261027. Live service/kernel cases remain unexecuted.
Remaining gaps: other suites' timeout metadata, outer cancellation cleanup,
detached descendants and remaining ATF metadata semantics. No probe coverage or
full-runtime qualification is inferred from these harness checks.

### 2026-10-27 libservice installed test payload

Native installation now preserves all maintained libservice tests/helpers,
Capsule harness, exclusive Kyua metadata and ten provider source fixtures.
All 107 installation records and eight program ELF linkage contracts match the
independent Make reference (bazel-libservice-full-install-r2-20261027). Provider
source exports serve the installed worker-authority contract check; they are not
native daemon build targets. The shell suite and guardian were not executed.
Runtime authority/cleanup and live DTrace observations remain unqualified; the
existing library provider implementation was not changed in this step.

### 2026-10-27 libservice source dependency observation

A reversible service_client.c comment edit caused exactly the two library
compilations and the source-including client_deadline_test compilation. Identical
object outputs allowed downstream DTrace/link/install/test reuse. The unchanged
repeat ran no actions; baseline executed 11 host cases and reused two API cases.
All 13 passed outcomes were accounted for, with cached results distinguished.
See bazel-libservice-incremental-audit-20261027/verified.json. This is build graph
observability, not evidence of live DTrace probes or managed service operation.

### 2026-10-27 Switchboard native build

The native daemon preserves USE_BSM_AUDIT and switchboard_audit.c, its libbsm
dependency, and the maintained provider with 76 declared probes. Traced/untraced
binary comparisons match Make symbols and ELF linkage; DOF is present only in
the traced daemon. Probe declaration count is not evidence that every probe has
a compiled callsite or fires at runtime. Full DOF and live audit/probe checks
remain open, alongside the daemon's test migration and managed-service runtime.

The switchboard-nss helper has no own DTrace provider or direct libbsm dependency
in either Make or Bazel. Review the launcher's audit coverage when qualifying NSS
success/failure and authority stripping; do not infer that helper operations are
individually audited. The native migration did not add or remove instrumentation.
See the bazel-switchboard-{native-r2,install,notrace}-20261027 evidence directories.

### 2026-10-27 Switchboard logic and NSS tests

36 cases across seven maintained programs pass through native Bazel adapters.
NSS child setup/failure tests preserve their injected syscall/exec checks; these
exercise call ordering and fail-closed control flow, not kernel enforcement.
Real NSS helper framing and account round trips now use the declared native
helper under ordinary credentials. Manifest comparison, calendar selection,
bundle selection and rc ingestion are covered without launching Switchboard.
Audit emission, live DTrace and protected NSS-launch tests remain open. Evidence:
bazel-switchboard-tests-r2-20261027/qualification/host-results.json.

### 2026-10-27 Switchboard policy cases

18 additional host cases passed: pure lookup/launch/storage-recipient decisions,
container identity/fresh-directory behavior, restart names, descriptor limit
raising and injected OOM-policy failures. Two descriptor-reserve cases terminate
with SIGSYS using either Make or Bazel builds and identical source-SDK libraries;
source/host descriptor syscall numbers differ. Keep these live policy cases
pending a matching kernel; do not infer reserve/shedding coverage from the pure
limit tests. Four other credential/Capsicum cases remain unexecuted. No new live
DTrace or audit-emission evidence. See the policy-tests and fd-budget-host-abi
qualification directories recorded in README.

### 2026-10-27 Switchboard management and registry behavior

66 additional cases ran and passed: management/control decisions, rc selection,
responsible-parent decisions with injected coalition operations, real kqueue
registry watch/retry/coalescing behavior on temporary roots, and bounded policy
parsing. Native shared implementation targets compile the five common management/
NSS units once for two consumers; the action log confirms reuse. Runtime audit
records, active probes, coalition enforcement and real daemon startup remain
separate qualification gates. Evidence: bazel-switchboard-management-tests-
20261027/qualification/host-results.json and binary-comparison.json.

### 2026-10-27 static provider retention regression — unresolved

Seven launch/cleanup cases pass, using real process descriptors/kqueue with
injected failure paths and syscall doubles for authority revocation. The binary
audit fails two of the four programs: cleanup_status retains 188,760 extra text
bytes; worker_cleanup retains 392,051. Provider-only alwayslink is not sufficient
to preserve archive dead-code selection: the forced provider's strong DOF
relocations root otherwise-unused instrumented functions and dependencies.

Do not count this batch as qualified. Revisit prior traced static consumers and
qualify selective retention together with live probes; dropping registration or
silencing the comparison is not a fix. No CPU/RSS performance claim is made from
ELF size alone. See bazel-switchboard-cleanup-tests-20261027/qualification/
link-retention-audit.json and the retained provider undefined-symbol evidence.

### 2026-10-27 per-member DOF prototype — garbage-collection gate failed

Ordinary archive selection retains only the selected code/DOF members in four
prototype consumers, including a plain member in a mixed library. The fifth,
--gc-sections case still retains instrumented code after its caller is discarded:
registration constructors remain roots. Do not promote this experiment as the
fix or count preserved DOF records as live-probe evidence. Current host lacks
DTrace helper/control devices. Investigate standard ELF section associations and
retain both the unused-member and dead-caller regressions. R4/r5 experiment
qualification receipts record the passes and the unresolved failure separately.


### 2026-10-27 static DTrace metadata liveness counterexample

The archive-member prototype is still not qualified. Single-section metadata
association works in an isolated link experiment, but a new two-function,
two-section native Bazel fixture exposes the general problem. Associating a
shared DOF/init/fini record to only one function either retains unrelated code
or drops observability for a surviving function. This is not fixed by ordinary
executable tests passing. Evidence:
/usr/obj/usr/src/bazel-dtrace-link-order-20261027/receipt.json and
/usr/obj/usr/src/bazel-dtrace-archive-experiment-r6-20261027/qualification/multiple-association.json.
Captured input/output hashes, commands, and verifier scripts are retained.
The association experiments use host links of copied objects; the unmodified
multi-section candidate was also built through build-bsd and executed. No live
probe firing was established. No production consumer selects this experiment.
Require section-correct metadata or final-selected-code generation before
adopting a static tracing retention fix. Current alwayslink consumers still
need requalification against the original static-code-retention regression.


### 2026-10-27 DTrace per-section generation, association still pending

The optional `-x linksection=index` now gives build tools separate metadata for
one executable input section. Sixteen bounded tests pass, including sequential
rewrites and invalid requests with no input mutation. Ten default-mode captured
experiment outputs remain byte-identical. See
/usr/obj/usr/src/bazel-dtrace-section-filter-check-20261027/{receipt.json,default-parity.json}.
This does not resolve static retention by itself. Section metadata/registration
association and live probes remain required; existing alwayslink consumers
remain unqualified against the retention regression. Shared probe symbols,
is-enabled sites, PIC/shared linking, and tool-startup cost need coverage before
production adoption. No existing production rule opts into this filter.


### 2026-10-27 section-associated static prototype passes native retention suite

The archive_members experiment now generates/associates metadata per discovered
code section and preserves provider boundaries through relocatable linking.
Ten Bazel tests verify retained function/DOF/init/fini symbols and ordinary
execution, including shared probe/is-enabled symbols and application constructors.
R5 evidence: /usr/obj/usr/src/bazel-dtrace-section-member-r5-20261027. Four
corrected constructor cases executed; six earlier passes were cached. The R4
failure exposed a fixture initializer optimized away before instrumentation;
its replacement requires observable runtime initialization. Twenty-three
standalone generation/collision checks also pass under
/usr/obj/usr/src/bazel-dtrace-member-collision-check-20261027.
Live registration and probe firing, PIC/shared, real-library retention and
resource measurements remain outstanding. Existing base-library alwayslink
consumers have NOT yet been switched or requalified. No live-probe or system
completion claim follows from this fixture suite.


### 2026-10-27 real-library candidate removes observed cleanup retention excess

The default-off experimental_dtrace_section_archives setting now lets the
normal libcapsulert/libchannel graph qualify section-associated objects.
The candidate passes 18 selected tests (15 executed, three cached) and strict
symbol/linkage comparison for all four Switchboard cleanup binaries. The prior
274/678 extra globals disappear; text falls to 1,081,579/821,564 bytes for
cleanup_status_test/worker_cleanup_test. Evidence:
/usr/obj/usr/src/bazel-switchboard-section-dtrace-20261027/qualification/.
This is code-size evidence, not measured runtime/build CPU, memory or I/O.
Four PIC shared-library load/unload tests also pass, alongside ten static tests,
in /usr/obj/usr/src/bazel-dtrace-pic-member-20261027. Live probes remain untested;
real shared-library DOF semantics, package/debug metadata, cache and resource
gates remain before the experimental setting can become a default.


### 2026-10-27 bounded transformation cost measured, broad performance open

Five alternating default/candidate trials on identical real libcapsulert and
libchannel compiler inputs show ~5--6 ms additional CPU per three-object
transformation (~8--9%), similar per-command peak RSS, more write operations,
and larger logical intermediate outputs. Candidate output hashes repeat across
fresh roots. Corrected evidence:
/usr/obj/usr/src/bazel-dtrace-action-resources-r2-20261027/receipt.json.
The original run is explicitly invalidated because Python's inherited heap
contaminated RSS. A small native supervisor now measures children, with preserved
success/failure/signal/collision checks. Immediate ZFS allocation readings lagged;
a later allocation-snapshot.json records actual observed allocation separately.
No full Make-vs-Bazel, runtime, cold-cache or aggregate parallel memory claim is
made. Live probes and larger function-section-heavy inputs remain required.


### 2026-10-27 emitted and installed probe-site coverage verified offline

Candidate library installation metadata/debug links match Make (40 libcapsulert
records and eight libchannel library-only records). Static/shared symbol and
shared dependency comparisons pass; static archive layout intentionally combines
provider metadata with its code members. Emitted provider schemas, argument
mappings and function-relative offsets match Make for three libcapsulert sites
and 24 libchannel sites (19 channel probe records). Offline DOF relocation and
amd64 instruction checks validate every site against function bounds and patched
instruction bytes. The same checks pass after debug splitting/stripping using
CRC-bound separate debug files. Six static/PIC fixtures also validate is-enabled
sites. Evidence: bazel-section-dtrace-install-20261027/qualification and
bazel-dtrace-pic-member-20261027/qualification/enabled-site-checks.json under
/usr/obj/usr/src. This is stronger than section-presence evidence, but still
not live registration or probe firing. Runtime kernel/VM qualification remains.


### 2026-10-27 staged client and semantic invalidation evidence

Ordinary static/shared clients now link and run against extracted candidate
installation payloads. Static links retain correctly patched metadata without
Bazel-specific whole-archive forcing; 41 ordinary/15 enabled sites include SDK
libc providers and pass offline validation. Shared loader selection is verified;
unused target archives contribute no provider metadata. This remains parser/API
validation, not live channel IPC or DTrace firing. Evidence:
/usr/obj/usr/src/bazel-staged-capability-client-r2-20261027.
The unchanged installation repeat executes zero actions and reproduces ten
outputs. A fixture provider int->long edit triggers generation/compile/link
invalidation and changes emitted metadata; restoring exact source bytes/mtime
reproduces original artifacts. Both changed/restored phases pass 14 tests
(11 executed, three cached). Evidence:
/usr/obj/usr/src/bazel-dtrace-provider-invalidation-20261027.
Local cache/fixture checks do not qualify remote execution or the full system.


### 2026-10-27 libcapsulert installed test linkage correction

Independent pkg comparison exposed static Bazel test binaries versus shared Make
test binaries. The native tests now use declared capsulert/ATF shared dependencies;
eleven shared-runtime ATF cases pass. Library provider metadata remains in the
shared library; this change does not establish live DTrace registration/firing.
Evidence: bazel-capsulert-test-packages-r3-20261027 under /usr/obj/usr/src.
Prior static test/install evidence must not be used to claim shared install parity.


### 2026-10-27 libchannel packaged tests

Native test packages preserve Make's static channel_test/call_bench/ipc_soak
link policy and allocation wrappers. Separate debug CRCs and installed shell/
Kyuafile bytes pass offline comparison. This does not establish live channel IPC,
soak performance or DTrace firing; matching-kernel VM execution remains required.
Evidence: /usr/obj/usr/src/bazel-channel-tests-make-packages-20261027.


### 2026-10-27 Switchboard activation test review

activation.c already includes switchboard_audit.h/switchboard_probes.h and emits
AUE_SWITCHBOARD_ONDEMAND. The new native test keeps its maintained fixture behavior;
no new production probe or audit omission is established by this migration.
DTrace metadata presence matches the Make test, but live firing and audit-record
emission are not covered by these ten activation tests. Evidence:
/usr/obj/usr/src/bazel-switchboard-activation-20261027.


### 2026-10-27 NSS exchange observability review

nss_exchange.c and nss_child.c have no direct DTrace/audit calls. Review whether
existing caller-level diagnostics sufficiently expose helper launch refusal,
timeouts, malformed replies and descriptor cleanup before adding instrumentation;
this is an open observability review item, not proof of a missing security audit.
The native exchange test matches Make's lack of a DOF section. Its protected
process cases require matching-kernel execution and remain unqualified.
Evidence: /usr/obj/usr/src/bazel-switchboard-nss-exchange-r2-20261027.


### 2026-10-27 NSS isolation integration graph

The maintained isolation probe inspects executable-constructor state; it does not
claim to inspect every shared-library constructor. Native linkage matches Make,
and no instrumentation was removed. Four declared integration cases require a
matching kernel; two also need nonempty supervisor authority/discovery inputs.
None ran in this qualification. Keep the earlier NSS caller-level diagnostics
review open. Evidence: bazel-switchboard-nss-integration-r2-20261027 under /usr/obj/usr/src.


### 2026-10-27 bundle registry review

bundle_registry.c retains SWITCHBOARD_PROBE_MANIFEST_REJECT and syslog diagnostics
for trust/parse rejection. Migration changes no production instrumentation. The
long-path basename bug was fixed in libcapbundle, with a maintained directory
fixture regression. Three unprivileged cases pass; five root cases and live probe
firing remain open. Evidence: bazel-switchboard-registry-r3-20261027.


### 2026-10-27 domain/anointment audit contract

The native anoint_test preserves USE_BSM_AUDIT and the maintained switchboard_audit
capture stub. Passing host cases include refusal/audit-count assertions; these
check call arguments/counts, not emitted kernel audit records. Domain/anointment
binary DOF presence matches Make (none); shared-library metadata and live provider
firing are separate concerns. Forty host cases pass; sixteen root/channel cases
and one descriptor-syscall ABI case remain open. Evidence:
/usr/obj/usr/src/bazel-switchboard-domain-r3-20261027.


### 2026-10-27 on-demand test migration

Native on-demand tests preserve the maintained supervisor/service-protocol fixture
and exclusive scheduling. Production source probe/audit headers remain declared;
no probe removal or new instrumentation was introduced. Matching Make's absence
of test-binary DOF does not establish live provider firing. Eighteen host cases
pass; five live root/channel cases remain open. Evidence:
/usr/obj/usr/src/bazel-switchboard-on-demand-r2-20261027.


### 2026-10-27 plain scope contracts

Scope identity/storage/CLI fixtures keep maintained assertions and production
source inclusion; ELF/DOF presence matches Make. These test parsing and scoped
storage identities, not live audit emission or probe firing. No instrumentation
was removed. Evidence: /usr/obj/usr/src/bazel-switchboard-scope-contract-r2-20261027.


### 2026-10-27 scope runtime fixture

Native scope_runtime_test retains maintained management/runtime implementation
inclusion and static-library DOF presence matching Make. Its assertions do not
establish live broker events, kernel audit records or probe firing. No production
instrumentation was removed. Evidence: bazel-switchboard-scope-runtime-20261027.


### 2026-10-27 scope registry fixture

Maintained scope registry assertions and real parsed bundles pass with captured
libraries. The fixture intentionally supplies authenticated owner UIDs and bypasses
filesystem-owner scanning; it does not qualify that trust boundary or live probes.
Native binary metadata matches Make. Bazel test integration remains pending.
Evidence: /usr/obj/usr/src/bazel-switchboard-scope-registry-20261027.

### 2026-10-27 scope registry Bazel execution

The unchanged scope_registry_test now passes as a native Bazel test, using explicit
runtime library runfiles and a static exec adapter. No test output normalization
or registry assertions were removed. The runner preserves stderr and failing exit
status/signals, checked separately against the captured binary. Evidence:
/usr/obj/usr/src/bazel-switchboard-scope-registry-run-20261027.
This is fixture-level registry behavior, not live broker authorization, audit
emission, kernel operation or DTrace firing. No new production probe requirement
is inferred from the test runner.

### 2026-10-27 verified-handle consumer

Native verified_handle_consumer_test passes unchanged with syscall wrappers and
CAPIMAGE_EXPERIMENTAL_CONSUMER confined to the fixture. It does not fire DTrace
probes or demonstrate kernel audit emission. The compiled authority.c, capimage.c
and libcapbundle_sign.c contain no direct audit/probe calls found in this review;
review caller-level rejection diagnostics when qualifying the live broker, rather
than inferring missing instrumentation from this mocked consumer test alone.
Bazel and recorded Make ELF both lack a DOF section. Evidence:
/usr/obj/usr/src/bazel-switchboard-verified-consumer-20261027/qualification.

### 2026-10-27 Switchboard integration helper builds

capd_test_guardian, capd_service_fixture, capd_protocol_fixture and service_probe
now have native Switchboard targets. All match recorded Make ELF/symbol structure;
none has a DOF section in either build. These are test helpers, including deliberate
malformed protocol inputs and ambient-channel reachability checks. Their successful
compilation does not establish live probe/audit coverage or daemon reachability.
Preserve explicit missing-channel/skip outcomes when wiring the shell suites;
do not report them as successful service operation. Evidence:
/usr/obj/usr/src/bazel-switchboard-fixtures-r2-20261027/qualification.

### 2026-10-27 Switchboard shell payloads

The staged anoint_observability_test carries the configured DTrace setting and
matches Make bytes with DTrace enabled. This verifies generation only; neither
its source-contract assertions nor dtrace parsing/firing were executed. Nine shell
programs and four support files have byte/metadata parity evidence under
/usr/obj/usr/src/bazel-switchboard-shell-files-r2-20261027/qualification.
Source fixture staging and explicit runtime tool dependencies remain required.

### 2026-10-27 bundle shell tool selection

The maintained bundle integration script now invokes an explicitly configured
control executable by its quoted path. This prevents PATH fallback from testing a
different binary. Existing test assertions and probe/audit expectations remain;
only executable selection changed. Selection checks source the script with ATF
stubs and do not execute bodies or establish live observability coverage.
Evidence: bazel-switchboard-shell-files-r3-20261027/qualification under /usr/obj/usr/src.

### 2026-10-27 Switchboard installed test index and debug payloads

The complete native Kyuafile preserves Make's test interfaces and eight exclusive
program declarations byte-for-byte. All 43 binary/debug pairs have matching debug
links and CRCs, preserving separate symbols for diagnosis. This does not establish
live DTrace firing, audit emission or installed runtime execution. The source
fixtures consumed by observability/manifest shell checks remain to be staged.
Evidence: /usr/obj/usr/src/bazel-switchboard-test-install-20261027/qualification.

### 2026-10-27 Switchboard source-contract fixtures

All 32 maintained source fixtures are now declared and staged, including
switchboard_provider.d, switchboard_probes.h, the anointment tracing script and
bsdinstruments capability profile. All bytes and file metadata match recorded
Make installation. The 19 staged UCL manifests also match the current complete
source-tree inventory. Tests consuming these fixtures still require execution;
no DTrace parsing/firing or live audit emission is claimed.
Evidence: /usr/obj/usr/src/bazel-switchboard-source-fixtures-20261027/qualification.

### 2026-10-27 complete Switchboard test archive

All source-contract fixtures and test binaries now coexist in one native test
archive with correct directories and the Make-equivalent Kyuafile. Forty-three
separate debug pairs validate after extraction. Archive qualification does not
execute the suite or establish DTrace/audit behavior. Evidence:
/usr/obj/usr/src/bazel-switchboard-test-archive-20261027/qualification/switchboard.

### 2026-10-27 manifest contract execution blocked before body

All four maintained manifest policy cases were attempted through native Bazel ATF.
Every case failed before its assertions because candidate dirname aborts during
Capsicum rights validation on this older host. Isolated reproduction and source/
installed mask differences are retained in bazel-switchboard-manifest-tests-20261027/
diagnosis under /usr/obj/usr/src. There are zero passing runtime cases in this
attempt. Matching-system execution and regular-file fixture staging remain pending;
no live management-gate/audit behavior follows from the case names or source greps.

### 2026-10-27 regular source-contract tree

Contract source fixtures now use a declared directory artifact containing regular
files, preserving installed find -type f semantics. All 32 fixture bytes match and
runfiles enumeration succeeds. This removes a representation discrepancy without
changing manifest expectations. No ATF body, audit emission or probe firing is
claimed; matching-system shell runtime remains pending. Evidence:
/usr/obj/usr/src/bazel-switchboard-manifest-tree-r2-20261027/qualification.

### 2026-10-27 Capsule native candidate

All maintained Capsule sources and the 58-declaration capsule DTrace provider are
carried into native Bazel. Compared with fresh Make: 82 function/probe schemas and
118 resolved sites match, including argument schemas/provider attributes. No live
firing is established. Source review found no direct BSM audit API calls in the
Capsule C sources searched; assess caller/kernel audit coverage for privileged
bootstrap, claim and control operations during live qualification before proposing
new instrumentation. Comments referring to an implementation audit are not BSM
emission. Build parity is not PID 1 or management-policy runtime evidence.
Evidence: /usr/obj/usr/src/bazel-capsule-r3-20261027/qualification.

### 2026-10-27 Capsule pure-helper test migration

Reviewed req_validate_test, capsule_lifecycle_test and capsule_plane_test: these
exercise header-defined validation/decision helpers and introduce no runtime
DTrace providers or direct audit emission. All 13 cases pass natively via Bazel.
This does not cover observability of the caller's actual PID1 transitions or
request handling; the daemon's existing DTrace site comparison remains separate.
No probe/audit instrumentation was removed during this test migration.

### 2026-10-27 Capsule release/ambient test review

system_release_test deliberately replaces CAPSULE_PROBE_DYN_RELEASE_SYSTEM with
a no-op in its maintained source and mocks release-system calls. The Bazel target
preserves that contract; its three passing cases do not prove probe firing or
kernel audit emission. capsule_ambient_test checks descriptor hygiene; only the
negative-descriptor case ran on this host. Successful pins need the matching
cap_clofork syscall ABI. No production probe was removed by this migration.

### 2026-10-27 config_test static DTrace discrepancy

Native Capsule config_test has capsuleclaims plus nameres/semwait provider metadata;
the maintained Make test reference has nameres/semwait only. Native/Make report
15/12 function-probe schemas respectively. Site decoding succeeds for both, but
schema parity fails. This is an open static-link/reference-provenance investigation;
do not disable probes or use matching symbol counts as proof of DTrace parity.
Inventories retained in bazel-capsule-config-20261027/qualification under /usr/obj/usr/src.

### 2026-10-27 config_test discrepancy cause confirmed

Linker extraction tracing proves normal Make linkage omits libcapsulert.a's
separate diagnostics_provider.o while extracting instrumented claim_parse.o.
A diagnostic relink retaining the original provider matches native provider
attributes and all 15 function/probe schemas, with valid decoded sites. The
native opt-in section-associated archive therefore retains metadata absent from
this normal Make reference. This diagnoses the earlier gap; it does not establish
live firing or fix Make's general static-provider retention. Preserve this as a
Make observability issue for follow-up; do not remove native probes for equality.
Evidence: bazel-capsule-config-20261027/qualification/link-diagnosis under /usr/obj/usr/src.

### 2026-10-27 libutil opt-in static-provider correction

libutil now has the same opt-in section-associated archive mode used by other
candidate libraries. Its native DTrace generator uses an explicit uninstrumented
bootstrap configuration to avoid a generator/libproc/libutil dependency cycle.
Target instrumentation remains requested. In the two Capsule storage/import
binaries, unrelated login/account code is no longer pulled by a whole-provider
reference. Both host cases pass, but crypto and other symbol differences remain.
Live logincap probe firing and broader libutil regressions remain unqualified.

### 2026-10-27 libutil shared-provider regression check

The opt-in section-associated libutil shared library matches fresh Make's logincap
provider attributes and one function/probe schema including arguments/site counts.
Both binaries pass amd64 site decoding; all 124 dynamic exports match. This closes
the shared metadata comparison for this configuration, not live registration/firing
or general runtime coverage. Evidence: bazel-libutil-bootstrap-20261027/qualification
under /usr/obj/usr/src. Repeated identical build reuses all actions and captures
identical artifacts; no performance claim follows from that cache check alone.

### 2026-10-27 Capsule test payload helpers

The installed capd_test_guardian and capd_bootstrap_fixture are maintained test
doubles; their native builds match Make's exported symbols/linkage and no DOF.
They are not production daemon observability coverage. Packaging the existing
shell tests and VM launch scripts does not demonstrate probe firing, audit events,
PID1 operation or successful boot; those executions remain pending.

### 2026-10-27 libstats userland migration

libstats compiles shared subr_stats.c/tcp_stats.c in userland mode. Source review
found no maintained userland DTrace provider or audit hooks to carry forward;
SI_SUB_KDTRACE is a kernel initialization ordering constant, not a probe. Both
Make/native shared outputs lack DOF and match exported symbols. Statistics library
operations are not by themselves an identified authentication/audit boundary;
no missing audit hook is asserted from this review. Kernel-mode builds and
observability/performance behavior remain unqualified. Evidence:
/usr/obj/usr/src/bazel-stats-install-20261027/qualification/stats.

### 2026-10-27 libipsec migration

The maintained library compiles policy conversion/error reporting plus generated
lexer/parser code, with no DTrace provider in its Makefile. Make/native shared
outputs both lack DOF. This userland policy parser is not proof of auditing at
kernel IPsec policy installation; that boundary remains a separate review/runtime
gate. No probe or audit coverage was added or claimed. Evidence:
/usr/obj/usr/src/bazel-ipsec-20261027/qualification/ipsec.

### 2026-10-27 nc migration

Maintained nc Makefile has no provider generation and both Make/native binaries
lack DOF in STATS enabled/disabled builds. The STATS option carries forward
statistics reporting; it is not DTrace or audit-event coverage. Generic network
connections should be reviewed at existing socket/kernel audit boundaries rather
than inventing utility audit hooks during build migration. No network runtime or
live observability qualification is claimed. Evidence: bazel-nc-r2-20261027 and
bazel-nc-nostats-20261027 qualification directories under /usr/obj/usr/src.

### Capsule logic runner follow-up (2026-10-27)

The 13 existing request/lifecycle/plane logic cases now execute through Kyua;
all passed with declared ATF/libc/libsys loader identities. They test pure
helpers and do not establish daemon audit events or DTrace probe firing.
No production probes were changed. Evidence:
/usr/obj/usr/src/bazel-capsule-logic-kyua-r3-20261027.

### Capsule release runner follow-up (2026-10-27)

Three mocked system-release cases and one negative-fd case passed through Kyua.
The existing system_release_test replacement of CAPSULE_PROBE_DYN_RELEASE_SYSTEM
remains a no-op, so these passes establish release-decision behavior, not live
DTrace or audit-event delivery. Successful ambient pinning awaits a matching
kernel. Evidence: /usr/obj/usr/src/bazel-capsule-release-kyua-20261027.

### cksum / sum (2026-10-27)

Native Bazel migration preserves checksumtool:file-start and file-done, selected
by the maintained DTrace option. Verified schema/argument maps and two ordinary
plus two enabled patched sites against fresh Make output. Untraced build has no
DOF. Evidence: bazel-cksum-20261027/qualification/dof-*.json under /usr/obj/usr/src.
No probes were dropped or introduced; live registration/firing remains untested.
This read-only checksum utility has no audit event integration added here.

### getaddrinfo (2026-10-27)

Reviewed maintained source/Makefile during migration: no utility-specific DTrace
provider or audit emission exists to carry forward. Numeric-address Bazel tests
exercise formatting/resolution without DNS traffic. Resolver-library probes and
NSS/DNS observability are not established by those tests; assess them with the
resolver integration suite rather than inferring coverage from utility success.
Evidence: /usr/obj/usr/src/bazel-getaddrinfo-tests-20261027.

### POSIX shared-memory / message-queue control utilities (2026-10-27)

Reviewed posixshmcontrol and posixmqcontrol source and Make definitions: neither
has a utility-specific DTrace provider or audit emission. No probes were lost in
Bazel migration; linked Make/Bazel binaries both lack DOF. IPC creation/removal,
permission changes and jail-scoped operations merit kernel audit/probe coverage
review during matching-kernel lifecycle qualification. Current eight CLI checks
establish only argument handling, not those events or isolation semantics.
Evidence: /usr/obj/usr/src/bazel-posix-controls-20261027/qualification.

### ministat, number, lsvfs (2026-10-27)

Source/Make review found no utility-specific DTrace provider or audit emission in
these commands. Both Make and Bazel linked binaries lack DOF. No probes were
removed. ministat retains caph_limit_stdio, input rights limits and caph_enter;
its runtime could not execute with the older host libc. Matching-system tests
must exercise those transitions without disabling the protections. number's
formatting checks passed; lsvfs kernel enumeration remains unqualified.
Evidence: /usr/obj/usr/src/bazel-small-utilities-r2-20261027/qualification.

### tty, logname, users (2026-10-27)

No utility-specific DTrace provider or audit emission appears in the maintained
sources/Makefiles. Bazel preserves the existing behavior and Capsicum calls;
linked Make/Bazel outputs have no DOF. tty terminal/status tests do not establish
login/PAM/session audit coverage. logname/users need session-level tests with
matching userspace and kernel, including utmpx reads under capability mode.
Evidence: bazel-login-utilities-20261027 and bazel-tty-tests-20261027 under
/usr/obj/usr/src.

### look and mkstr (2026-10-27)

No utility-specific DTrace provider or audit emission exists in the reviewed
source/Make definitions. Both Make/Bazel linked outputs lack DOF. look retains
input rights restrictions, catalog caching and capability entry; those paths
still need matching-system runtime checks. mkstr private-file transformation
comparisons establish output behavior only, not audit-event delivery.
Evidence: /usr/obj/usr/src/bazel-look-mkstr-20261027/qualification.

### mkdep and pagesize scripts (2026-10-27)

Both are installed byte-for-byte from maintained scripts, with no embedded
DTrace/audit instrumentation to migrate. Their compiler, shell and sysctl calls
retain existing observability; runtime comparisons do not qualify audit/probe
emission from those dependencies. No instrumented implementation was replaced.
Evidence: /usr/obj/usr/src/bazel-base-scripts-r2-20261027/qualification.

### which and perror (2026-10-27)

No utility-specific DTrace/audit instrumentation appears in maintained sources
or Make definitions; linked Make/Bazel outputs both lack DOF. perror's catalog
caching, standard-I/O limits and capability entry remain intact and await runtime
qualification. which private-path comparisons establish lookup semantics only,
not exec or audit-event behavior; no discovered command is executed.
Evidence: /usr/obj/usr/src/bazel-which-perror-20261027/qualification.

### locale (2026-10-27)

No utility-specific DTrace provider or audit emission exists in the reviewed
source/Make definitions. Matching Make/Bazel ELF outputs lack DOF; no probes were
removed. Nine POSIX C-locale output/error checks passed, but filesystem-backed
locale enumeration, non-C catalog access and resolver/library observability are
not established by those checks. Installed ATF payload was preserved exactly.
Evidence: /usr/obj/usr/src/bazel-locale-r2-20261027.

### ts timestamp utility (2026-10-27)

Reviewed maintained source/Make: no utility-specific DTrace provider or audit
emission to migrate. Linked Make/Bazel binaries lack DOF. Native tests retain
clock_gettime/localtime calls but use literal output formatting; they do not
qualify clock behavior, timing accuracy or syscall tracing coverage.
Evidence: /usr/obj/usr/src/bazel-ts-tests-20261027.

### backlight and ktrdump (2026-10-27)

Neither utility adds its own DTrace provider or audit calls in the maintained
source/Make definitions; matching binaries lack DOF. ktrdump consumes kernel KTR
records, so absence of userland DOF must not be interpreted as absence of tracing
functionality. Kernel record decoding and live/dump coverage remain untested.
Backlight ioctl and Capsicum behavior are retained but device/audit observability
needs separate runtime qualification. No host tracing/device settings changed.
Evidence: /usr/obj/usr/src/bazel-device-diagnostics-20261027/qualification.

### libmt and mt (2026-10-27)

Reviewed maintained source/Make definitions: no dedicated DTrace provider or
audit emission to migrate; Make/Bazel library and utility outputs lack DOF.
Native XML parser test establishes data handling only. Tape ioctl operations,
permission failures and audit/kernel probe delivery remain unqualified and
require isolated device fixtures; no host tape operation was attempted.
Evidence: bazel-mt-20261027 and bazel-mt-status-20261027 under /usr/obj/usr/src.

### fstat / fuser (2026-10-27)

No utility-specific DTrace provider or audit emission was found in the maintained
source/Make definitions; matching linked outputs lack DOF. This does not establish
observability of procstat queries or fuser signal delivery. Those kernel-backed
paths, jail visibility and permission failures require isolated runtime tests.
Current invalid-option checks exit before inspection/signalling; production
source and behavior were not changed.
Evidence: /usr/obj/usr/src/bazel-fstat-20261027/qualification.

### from, logins, ruptime, rwho (2026-10-27)

Maintained sources/Makefiles have no dedicated DTrace provider or audit calls;
linked Make/Bazel binaries have no DOF. from/rwho retain their capability entry
and descriptor restrictions. Account/mailbox/spool access and permission failures
need isolated runtime fixtures; build parity does not establish NSS, audit or
kernel-probe coverage. No instrumentation was removed or added in this migration.
Evidence: /usr/obj/usr/src/bazel-account-status-20261027/qualification.

### USB HID library and utilities (2026-10-27)

No dedicated DTrace/audit instrumentation appears in the maintained HID library
and utility Make/source definitions; Make/Bazel linked outputs lack DOF.
usbhidaction uses syslog, which remains unchanged. Device access, configured
command execution and syslog/audit delivery need isolated runtime tests. The
pre-existing full-width report-field shift/bounds concern in libusbhid/data.c
also requires focused qualification; current evidence is build/install only.
Evidence: /usr/obj/usr/src/bazel-usbhid-20261027/qualification.

### HID field follow-up (2026-10-27)

The prior data.c bounds concern is reproduced and corrected in common source.
A guard-page test fails before the fix (139), then passes 5,120 field combinations
with the Bazel and Make libraries. No instrumentation changed. USB device access,
usbhidaction command execution and syslog/audit delivery remain unqualified.
Evidence: /usr/obj/usr/src/bazel-usbhid-fixed-20261027/qualification/libusbhid;
before/after test runs are recorded in README.md.

### last and ac (2026-10-27)

No dedicated DTrace providers, SDT probes, explicit audit submission or syslog
calls were found in these utility sources/Make definitions. Both Make and Bazel
outputs lack DOF. last retains caph_limit_stdio, timezone/catalog caching and
caph_enter via source Capsicum headers; host libc ABI prevents runtime validation.
ac's private-file smoke checks do not establish session accounting correctness.
Follow-up: nonempty synthetic login/logout/boot/clock-change records, libxo modes,
permission/error paths and kernel audit observation in a matching environment.
No instrumentation was removed. Evidence: bazel-account-history-20261027 and
bazel-account-history-tests-20261027 under /usr/obj/usr/src.

### lastcomm (2026-10-27)

No dedicated DTrace/SDT provider, explicit audit submission or syslog call found
in lastcomm/readrec sources or Make definition. Both linked variants lack DOF.
Six existing accounting-read TAP cases pass against Bazel and Make using private
fixtures; these check consumption of records, not kernel accounting generation
or audit event delivery. Follow-up: malformed/truncated record behavior, access
failures and matching-environment accounting/audit integration. No probes removed.
Evidence: /usr/obj/usr/src/bazel-lastcomm-20261027/qualification.

### lastcomm native TAP execution follow-up (2026-10-27)

The maintained six-assertion accounting TAP suite now passes through Bazel/Kyua
with lastcomm selected from a declared executable label. A name-collision test
proves candidate lookup ahead of host commands. This closes the native runner
gap, not the pending live accounting/audit or i386 execution gaps. Installed
payload is byte-identical to the prior qualified archive; no probes changed.
Evidence: /usr/obj/usr/src/bazel-lastcomm-kyua-adapter-20261027.

### getconf (2026-10-27)

Preserved configquery operation-start/operation-done, including enabled checks
and errno-preserving wrappers around trace_sysconf. Native and Make schemas and
function-relative sites match and both pass AMD64 patch validation; absolute
link addresses differ. Three maintained ATF cases pass through Bazel/Kyua.
The provider currently covers the sysconf wrapper; confstr/pathconf and errors
outside that wrapper need separate coverage review. No explicit audit submission
was added. Live probe firing and DTrace-disabled variant qualification remain
outstanding. Evidence: /usr/obj/usr/src/bazel-getconf-tests-r2-20261027/qualification.

### getconf DTrace-disabled follow-up (2026-10-27)

The native dtrace=false variant now matches Make WITHOUT_DTRACE: absent DOF,
fifteen defined globals, matching installation/debug metadata, and three passing
maintained ATF cases through Kyua. The earlier DTrace-disabled qualification gap
is closed. Live firing, confstr/pathconf instrumentation coverage and audit
integration remain unqualified. Evidence: bazel-getconf-nodtrace-20261027 under
/usr/obj/usr/src.

### getopt, proccontrol and protect (2026-10-27)

No dedicated DTrace/SDT providers, explicit audit submissions or syslog calls were
found in the maintained sources/Make definitions; Make/Bazel outputs have no DOF.
getopt retains caph_limit_stdio/caph_enter and source-header dependency, but host
libc blocks execution. proccontrol/protect validation-only checks do not cover
kernel procctl auditing, policy changes, inheritance, or group operations. Those
need isolated-child/matching-kernel coverage and audit observation. The preexisting
protect repeated-ID parsing issue is recorded in README.md. No instrumentation
was removed. Evidence: /usr/obj/usr/src/bazel-process-utilities-20261027/qualification.

### procstat and pargs/penv/pwdx aliases (2026-10-27)

Preserved processquery operation-start/operation-done around the traced process
lookup wrapper, with provider schema and AMD64 site parity against Make. No live
firing observed. Argument validation passes for all aliases, but actual queries,
libxo modes, credentials/files/kqueues, coalition/VM outputs, core files and
kernel-stack coverage remain unqualified. The installed ATF suite is retained;
matching-library/kernel execution and audit observation remain follow-up work.
No explicit userland audit submission added or probes removed. The signed VM
count warning is recorded in README.md.
Evidence: /usr/obj/usr/src/bazel-procstat-20261027/qualification.

### procstat configuration/type follow-up (2026-10-27)

DTrace-disabled and tests-disabled component variants now have fresh Make parity
evidence, respectively bazel-procstat-nodtrace-20261027 and
bazel-procstat-notests-20261027 under /usr/obj/usr/src. The common-source VM display
count/index type now matches its unsigned public API. Seven other count-type
diagnostics remain inventoried in README.md and the untraced qualification run.
Neither this type fix nor option parity establishes live DTrace firing, process
query behavior, audit events or execution of the installed ATF suite.

### procstat count-caller follow-up (2026-10-27)

Program process counts, sort helper and VM display now agree with unsigned
libprocstat count APIs. Fresh default Make/Bazel binary/install parity is retained
in bazel-procstat-counts-20261027 under /usr/obj/usr/src. Four library-side signed
count diagnostics remain; no public ABI change, pointer cast or warning suppression
was introduced. Live query/audit/ATF and post-correction live DTrace qualification
remain outstanding.

### dmesg, mknod and nfsiod (2026-10-27)

No dedicated DTrace/SDT providers or explicit audit submission found in these
sources/Make definitions; Make/Bazel linked outputs lack DOF. dmesg consumes
syslog-style kernel records but this migration does not verify record generation,
ring reads/clearing or timestamps. mknod needs isolated successful-node and failed
permission/audit coverage. nfsiod can load NFS before parsing options and therefore
was not executed on the host; module loading and NFS sysctl control need VM audit
qualification. No probes removed or extra service manifests introduced.
Evidence: /usr/obj/usr/src/bazel-sbin-utilities-20261027/qualification.

### accton and chkgrp (2026-10-27)

No dedicated DTrace/SDT providers, explicit audit submissions or syslog calls found
in these source/Make definitions; linked Make/Bazel outputs lack DOF. accton tests
stop before acct(), so enabling/disabling accounting and corresponding kernel
audit events remain VM qualification work. chkgrp private valid/malformed input
checks and two native Bazel cases pass; this is not exhaustive parser or audit
coverage. No probes removed or extra policy files introduced.
Evidence: bazel-account-admin-20261027 and bazel-account-admin-tests-20261027 under
/usr/obj/usr/src.

### libshmring initial native library (2026-10-27)

Preserved the shmring provider, including create/open/close, read/write,
consumer-arm/producer-wakeup, corrupt and record-reject probes. Shared-library
schemas and function-relative sites match Make; AMD64 patch checks pass. This is
metadata coverage only. Live firing, producer/consumer concurrency, rights and
corruption cases await native test/benchmark integration and matching runtime.
No probes removed and no extra audit events invented.
Evidence: /usr/obj/usr/src/bazel-shmring-20261027/qualification/libshmring.

### libshmring native runtime follow-up (2026-10-27)

All fifteen maintained ATF cases pass through Kyua in bazel-shmring-tests-20261027,
including concurrency, rights, corruption and wakeups; the static benchmark also
completes a bounded smoke run. These improve runtime coverage but do not establish
live DTrace firing or measured observer overhead. Existing provider preservation
checks remain scoped to the shared-library evidence above.

### libauditcmp initial native candidate (2026-10-27)

The library is itself the bsd.audit.v1 client and preserves its request bindings
and legacy record validation. No dedicated DTrace provider is declared by its
maintained Makefile. Byte-identical generated bindings and matching shared exports
do not establish audit delivery, peer identity attribution, rejection behavior or
provider persistence. Those require maintained client/lifecycle and service tests;
none were executed in this library-only turn. Static C++ symbol parity is pending.
Evidence: /usr/obj/usr/src/bazel-auditcmp-pic-20261027/qualification/libauditcmp.

libauditcmp follow-up: static-symbol mismatch resolved by preserving distinct Make
C and C++ static compilation semantics. Exact static/shared symbols now match in
bazel-auditcmp-staticflags-20261027. Audit delivery and lifecycle checks remain
pending; no observability coverage is implied by this compilation correction.

libauditcmp test follow-up: four maintained API/record validation cases pass through
Kyua in bazel-auditcmp-tests-r3-20261027. Both static test programs and full test
installation build, but seven root/matching-kernel lifecycle cases remain unrun.
No actual BSDAudit backend persistence, session attribution or service failure
coverage is claimed by these four checks.

### liblogcmp native library (2026-10-27)

Preserves logcmp provider: component open, message send/receive/reject, record
enqueue, wakeup send, ring attach, flush/query completion and reconnect. Native
and Make shared-library provider schemas, function-relative locations and AMD64
patch sites agree (twelve function/probe schema entries). Evidence is retained at
/usr/obj/usr/src/bazel-logcmp-20261027/qualification/liblogcmp. Live firing,
observer overhead, data delivery and service failure behavior remain unqualified;
no new audit events or service manifests were invented.

### liblogcmp test integration and host boundary (2026-10-27)

Native static test programs now build, retaining the maintained lifecycle wrapper,
fake provider and explicit generated bindings. Six API/record-validation cases
pass; wakeup is broken on the running host. Independent Make wakeup also dies
with SIGSYS. Retained truss output shows syscall 1000 returning ENOSYS after
cap_fcntls_limit; source syscall.h identifies it as cap_xfer_limit. No fallback,
skip or disabled test was added. The 26 root/matching-kernel lifecycle cases
remain unrun. No live logging, observer overhead or backend persistence is claimed.
Evidence: /usr/obj/usr/src/bazel-logcmp-tests-20261027, including failure-test-reports
and qualification/make-wakeup.

### BSDLog native executable candidate (2026-10-27)

The maintained bsdlog provider is declared through native header/object actions;
WITH_DTRACE remains configurable. Native/Make executables both contain DOF and
matching global definitions. Schema/site inventory and live service firing remain
unqualified; DOF presence alone does not establish correct operational coverage.
No provider events were removed and no policy fixture was invented.
Evidence: /usr/obj/usr/src/bazel-bsdlog-r5-20261027/qualification.

BSDLog follow-up: daemon_install qualification now compares full provider schemas
and function-relative locations, including all argument mappings and probe offsets.
Twenty-two function/probe entries and thirty-six ordinary AMD64 sites match Make;
ordering of location records is ignored, with full records retained. Both binaries
pass instruction patch checks. No live firing, persistence or performance claim.
Evidence: /usr/obj/usr/src/bazel-bsdlog-install-20261027/qualification/BSDLog.

BSDLog test follow-up: native configuration and session suites pass 8 and 9 cases.
Store suites total 3 passes and 43 broken cases on this host; a representative
Make case reproduces the missing cap_xfer_limit syscall. No storage persistence
qualification is claimed. Native C++ runtime symbol over-inclusion in three test
binaries remains under investigation. Tests preserve Make's direct untraced source
compilation; daemon DTrace qualification is separate.

BSDLog static-test follow-up: libc++ charconv alwayslink was unnecessarily pulling
static code; using explicit shared roots removes thirteen excess definitions and
retains 2050 shared exports with both libc++ runtime checks passing. Remaining
339 global differences include ABI definitions that Make keeps local, so the
previous description as entirely extra code was too broad. Static/shared ABI
archive modeling remains unresolved; no runtime kernel gate was relaxed.

BSDLog/libc++ follow-up: regular archive now embeds hidden ABI objects and shared
linkage uses separate PIC objects, fixing all remaining static test global-symbol
differences. Four static tests match Make exactly; config/session rerun passes
17 cases. Shared libc++ exports and BSDLog executable structure remain equal.
This does not change the missing-kernel-syscall gate or establish live DTrace.
Evidence: bazel-cxx-variants-r3-20261027 and bazel-cxx-downstream-20261027.

BSDLog storage test follow-up: native storage and barrier binaries have exact
Make global-symbol parity. The maintained deterministic ingestion-barrier case
passes, preserving all four fault-injection wrappers. Full storage-manager runtime
(22 cases), persisted backend behavior and live DTrace remain unqualified.
Evidence: /usr/obj/usr/src/bazel-bsdlog-storage-barrier-20261027.

BSDLog policy-test follow-up: native fallback/quota/fairness each pass their
maintained case; provider's six cases remain built-only. Exact static parity now
passes after fixing Make's fairness session.o flag collision with a distinct
wrapper object. No live provider audit/DTrace coverage is implied by these local
policy and fairness fixtures. Evidence: bazel-bsdlog-policy-tests-r2-20261027.

BSDLog evolution follow-up: explicit bsd:2 peer generation is byte-equal to Make,
and peer/harness static globals match. Both cross-version runtime pairings remain
unexecuted pending matching-kernel qualification. This does not establish live
provider compatibility or DTrace delivery. Evidence: bazel-bsdlog-evolution-r2-20261027;
generator comparison: bazel-bsdlog-evolution-20261027/qualification/generation-parity.json.

### BSDLog latency benchmark shared-link correction (2026-10-27)

Native latency_bench preserves shared libchannel for request USDT observations.
Make unexpectedly produced a static helper due to bsd.progs.mk override-list
membership handling. Corrected that handling and unset-default preservation;
a fresh Make build now matches native shared linkage (37 globals, six direct
project DSOs plus libc, PIE/BIND_NOW). Evidence is in
/usr/obj/usr/src/bazel-bsdlog-latency-20261027/qualification. The helper has no
own DOF by design; shared libchannel owns the request probes. Live firing and
latency distributions remain unmeasured on a matching kernel. No audit/probe
coverage is inferred from the successful link.

### BSDAudit native daemon (2026-10-27)

The native BSDAudit executable carries all four maintained provider probes:
request-done, session, submit and reject. Binary DOF comparison with fresh Make
passes ten function/probe schema entries, relative site records and AMD64 patch
checks. Evidence: /usr/obj/usr/src/bazel-bsdaudit-20261027/qualification.
This is preservation of emitted probes, not live firing or successful kernel audit
submission. No probe/audit integration omission was established by this build;
service runtime coverage remains outstanding.

### libservice multi-provider archive qualification gap (2026-10-27)

BSDAudit rate_test reveals 61 extra symbols from native static service linkage.
The aggregate DTrace provider retention contributes to extracting otherwise unused
service objects. The existing experimental per-member transformation cannot yet
handle libservice's combined service_ambient/service_runtime script when a member
has sites for only one provider: rate-r3 fails with "No probe sites found for
declared provider". The experiment was removed. Preserve both providers while
fixing extraction; do not suppress this error or disable instrumentation. Evidence:
/usr/obj/usr/src/bazel-bsdaudit-rate-20261027/qualification and
/usr/obj/usr/src/bazel-bsdaudit-rate-r3-20261027/bazel.stderr.

### Resolution of libservice multi-provider metadata failure (2026-10-27)

Explicit section linking now omits only providers absent from the selected code
section and still rejects an entirely empty result. Twenty-six filter regressions
pass. With experimental per-member mode, libservice preserves service_ambient and
service_runtime, all seven emitted function/probe schemas and relative sites,
verified against the retained Make shared library; AMD64 patch checks pass.
Its two DOF records replace the aggregate single record. Static BSDAudit rate
symbol parity is restored without disabling probes. Evidence: bazel-bsdaudit-rate-r4,
bazel-dtrace-multiprovider-check and bazel-service-multiprovider, all dated 20261027
under /usr/obj/usr/src. Live registration/firing remains outstanding.

### libfidl static extraction and shared probes (2026-10-27)

The retained aggregate FIDL provider forced unused runtime/C++ code into BSDAudit
shutdown/lifecycle tests. Existing experimental per-member mode now avoids that
retention and restores exact Make symbol parity. Shared libfidl retains all nineteen
function/probe schema entries, relative sites and 257 dynamic symbols versus the
Make reference; AMD64 patch checks pass. Evidence: bazel-fidl-downstream-20261027
under /usr/obj/usr/src. Seventeen host-safe downstream cases pass. Live tracing and
kernel-dependent audit-service cases remain unqualified.

### Time service dependency migration (2026-10-27)

libtimecmp native targets retain diagnostics_provider.d (wait-start, wait-done,
reply-malformed) and WITH_DTRACE selection. Static/shared symbol parity passes;
DOF schemas/sites and live probe firing are not yet qualified. BSDTime source has
request, clock-set and clock-adjust probes plus syslog notices for changes. Its
Make LIBADD and direct source inspection show no explicit libauditcmp integration;
review end-to-end time-change auditing through service/kernel paths before calling
that an audit gap or adding duplicate records. No instrumentation was removed.

libtimecmp follow-up: shared DOF comparison now passes against the fresh Make
reference: timecmp provider attributes, six function/probe schema entries,
relative sites and AMD64 patch validation; one DOF record in each library.
Evidence: /usr/obj/usr/src/bazel-libtimecmp-20261027/dof-qualification.
The six entries represent three probe names emitted at multiple function sites.
Live provider registration/firing remains untested.

BSDTime daemon follow-up (2026-10-27): native graph retains the existing request,
clock-set and clock-adjust provider. Fresh Make comparison passes six emitted
function/probe schemas, relative sites and AMD64 patch validation; one DOF record
in each executable. Evidence: bazel-bsdtime-r2-20261027/dof-qualification under
/usr/obj/usr/src. No live probe firing or clock-changing execution was performed.
The previously recorded end-to-end audit-path review remains open.

### BSDTimectl observability review (2026-10-27)

The operator CLI has no own DTrace provider or direct audit integration, matching
Make. It calls libtimecmp (wait/reply diagnostics), while BSDTime supplies request
and successful-clock-change probes and syslog notices. Review the complete audit
path at the service/kernel boundary; do not infer durable audit coverage from
client-library probes. No maintained component tests exist for this CLI. Retain
get/set/adjust, malformed inputs, signed deltas and denied-authority scenarios for
matching-kernel disposable-VM qualification. No clock operation was run during
native build/install comparison.

### libpowercmp observability review (2026-10-27)

The maintained library Makefile and sources declare no own DTrace provider;
the native graph preserves that behavior. Shared service/FIDL/channel dependencies
have their separately recorded instrumentation, which does not prove power-policy
or durable audit coverage. Review BSDPower's suspend/inhibitor operations and the
kernel gate audit path during daemon migration. Legacy protocol validation passes;
scripted-server client and constructor runtime still need the matching kernel.
No power-management command was executed.

### BSDPower daemon instrumentation (2026-10-27)

Native candidate preserves the existing request and suspend probes and source
syslog notices. Fresh Make comparison passes seven function/probe entries,
provider attributes, relative sites and AMD64 patches (one DOF record each).
Evidence: /usr/obj/usr/src/bazel-bsdpower-20261027/dof-qualification. Probe count
is emitted function/probe pairs, not distinct probe names. Live registration,
suspend behavior and durable audit integration remain open; source/Make inspection
shows no direct libauditcmp dependency. Review service and kernel audit paths before
adding records. No power-management operation was executed.

### BSDPowerctl observability review (2026-10-27)

The maintained operator CLI has no own USDT provider or direct audit-library call;
its native build preserves that. Real requests use powercmp/service dependencies
and BSDPower, whose probes are recorded separately. Duration tests exercise actual
CLI control flow with maintained simulated time/inhibitor hooks, not real power
policy enforcement or audit delivery. Keep denied authority, lease cleanup after
client death and permitted suspend/audit scenarios for disposable-VM qualification.

### libnotify native probe preservation (2026-10-27)

The native library preserves notify rpc/publish/next/reject/reconnect declarations.
Shared-library Make comparison passes all five emitted schemas, provider attributes,
relative sites and AMD64 patches. Evidence: bazel-libnotify-20261027/dof-qualification
under /usr/obj/usr/src. This does not establish live registration or notification
behavior. BSDNotify's explicit auditcmp/logcmp integration remains to be carried
forward when its daemon graph is implemented.

## BSDNotify native daemon review (2026-10-27)

The native daemon retains the maintained bsdnotify DTrace provider: eleven probe
schemas and relative sites match Make; AMD64 patch-site checks pass. Evidence:
/usr/obj/usr/src/bazel-bsdnotify-r2-20261027/dof-qualification. Live firing and
audit-event runtime coverage remain unqualified. Separate policy-embedding checks
now cover the daemon's unsigned CAPIMAGE_MANIFEST; this is not audit-delivery or
signature verification evidence.

### BSDNotify dispatcher/session migration follow-up (2026-10-27)

The native dispatcher suite runs the maintained embedded-router tests (23 pass).
The session and schema-evolution peer binaries match Make symbol inventories,
but their real channel runtime remains unrun on this older host. These results
do not establish end-to-end audit delivery or live DTrace firing. Preserve those
matching-kernel gates rather than treating dispatcher socket tests as substitutes.

## libsysctlcmp native migration review (2026-10-27)

The maintained library Makefile and sysctlcmp.c/sysctlcmp_legacy.c contain no own
DTrace provider or direct audit submission. Native migration has not added probes
or removed instrumentation. Review provider-side BSDSysctl authorization/audit
coverage and shared channel probes before claiming end-to-end observation of
sysctl reads/writes; the seven passing protocol/argument tests establish neither
live probe firing nor audit delivery. Real-channel client_strings runtime remains
pending on a matching kernel.

## BSDMemory daemon candidate (2026-10-27)

Retained bsdmemory provider and trace_pressure dependency-health probes. Eight
schemas/relative sites match Make and patch-site checks pass; live firing remains
unverified. BSDMemory source has no direct audit submission in the reviewed
paths. Review provider-side sysctl/notification audit behavior and whether
pressure-publication/dependency transitions need additional events; do not infer
coverage from the client's linkage alone. No new instrumentation was invented
as part of the build migration.

## BSDSysctl daemon candidate (2026-10-27)

Retained the bsdsysctl provider, including session open failure/limit/close-reason
instrumentation from trace_pressure.h. Nineteen schemas/sites match Make; live
firing is unqualified. The reviewed daemon source has no direct audit submission;
review underlying sysctl auditing and provider authorization-denial coverage
before claiming read/write audit completeness. Binary/DTrace metadata checks do
not establish that runtime chain. No additional probes were introduced during
migration.

### BSDSysctl static contract follow-up (2026-10-27)

The shell contract now passes against an explicitly supplied Bazel daemon and
declared source/profile fixtures. Evidence is bazel-bsdsysctl-observability-20261027.
This closes the fixed-host-path issue for the contract; live probes and end-to-end
audit delivery remain unverified. Host shell/grep/readelf are harness dependencies.

## libvmcmp native migration review (2026-10-27)

No own DTrace provider or direct audit submission appears in the maintained
libvmcmp Makefile/client source. BSDVM's provider probes and channel instrumentation
need review and live qualification as service tests migrate. The library lacks a
separate test subdirectory; build/install parity does not establish vsock endpoint
isolation, transport recovery or audit completeness. No instrumentation was added
or removed by this migration.

## BSDVM native daemon review (2026-10-27)

The native daemon preserves its optional bsdvm provider: five probe schemas,
provider attributes and relative sites match fresh Make, with valid AMD64 patch
sites (bazel-bsdvm-20261027/dof-qualification). Live firing is unqualified. The
source has request completion and vsock-list instrumentation but no direct audit
submission found in this review. Review the underlying transport/authorization
audit chain and runtime denial coverage when migrating service tests; binary
parity does not prove complete audit delivery. No probes were added or removed.

BSDVM follow-up: nine registry/validation cases now pass through native Bazel/Kyua
(bazel-bsdvm-tests-r3-20261027). Registry/provider test binaries match Make's static
symbol inventories; their VMD_TESTING build has no daemon DTrace definition, as
in Make. Provider runtime, live probes and end-to-end audit remain unqualified.

BSDVM's latency candidate now preserves Make's shared libchannel linkage and has
no own DOF, matching Make (bazel-bsdvm-remaining-r3-20261027). Lifecycle, serve and
evolution binaries also match static symbol inventories. No live probe firing,
latency, channel isolation or audit delivery is established by these build checks.

## libnetworkcmp native migration review (2026-10-27)

Preserved the existing networkcmp component-open and message-send/receive/reject
probes. Nine function/probe schemas, provider attributes and relative sites match
fresh Make in bazel-libnetworkcmp-20261027/dof-qualification; two native archive
member DOF records replace Make's one combined record. Live firing remains open.
The reviewed client has no direct audit submission; review BSDNetwork's existing
auditcmp calls and the transport/authorization chain before asserting end-to-end
network audit completeness. No instrumentation was added or removed.

libnetworkcmp follow-up: three maintained native test candidates now compile the
same client sources and link the same static libraries as Make. No tests or live
probes were executed in this step; runtime audit and channel behavior remain open.

## BSDNetwork native daemon review (2026-10-27)

Preserved the bsdnetwork provider: fifteen function/probe schemas, attributes and
relative sites match fresh Make, with valid AMD64 patches
(bazel-bsdnetwork-20261027/dof-qualification). Unlike the client library, the daemon
includes auditcmp and contains audit event construction/submission code. Build
parity does not prove delivery, denial coverage, lost-event handling or live probe
firing; qualify these with the real provider and audit service. No instrumentation
was added or removed by this migration.

BSDNetwork follow-up: fifteen config and seven policy cases pass using native
candidate libraries and the actual shipped policy fixture. This checks parser and
policy behavior, not end-to-end authorization, audit delivery or live DTrace.
Evidence: bazel-bsdnetwork-config-r2-20261027. No instrumentation changed.

BSDNetwork follow-up: resolver/recovery/provider test binaries now match Make's
symbol/linkage inventories (bazel-bsdnetwork-provider-r2-20261027). The static
provider retains linked-library DOF; no live probes or audit delivery were tested.
The tests compile maintained resolver/provider sources; no instrumentation changed.

BSDNetwork state/worker follow-up: two sampler, two coalescing and one deadline
case pass under native Bazel/Kyua using the maintained test mocks and real source.
No production instrumentation changed. These validate selected failure/shutdown
and deadline logic; live network/PF operations, probes and audit delivery remain
unqualified. Evidence: bazel-bsdnetwork-state-20261027 and
bazel-bsdnetwork-worker-unit-20261027.

BSDNetwork evolution/latency follow-up: the native benchmark retains shared
libchannel linkage and no own DOF, matching Make. Static evolution/peer symbol
inventories and nine generated files also match. Evidence is
bazel-bsdnetwork-evolution-20261027. No live channel probes, latency measurements
or audit delivery were exercised; no production instrumentation changed.

BSDNetwork worker/PF follow-up: static symbol inventories match Make for both
candidates (bazel-bsdnetwork-pf-worker-r2-20261027). They have not executed; live
probe/audit delivery remains open. PF's maintained fixture uses a stand-in fd and
real channels, so it does not qualify vnet-jail binding or actual firewall changes.
No instrumentation was added or removed.

## libtracecmp native migration review (2026-10-27)

Preserved existing open/send/receive/reject probes. Four schemas, attributes and
relative sites match Make; AMD64 patch sites validate with one DOF record each
(bazel-libtracecmp-20261027/dof-qualification). The reviewed client contains no
direct audit submission; review BSDTrace's policy/audit chain when migrating its
daemon/tests. Live tracing, device authority and audit delivery remain unqualified.
No instrumentation was added or removed.

libtracecmp test follow-up: four ABI/validation/API/tuning cases pass, but both
static test binaries fail global-symbol comparison with Make. C++ runtime and
libspl selection differences remain under investigation; these tests are not fully
qualified. No live tracing, device access or lifecycle execution was performed.
Evidence: bazel-libtracecmp-tests-20261027/qualification/binary-parity.json.

libtracecmp parity correction: explicit static runtime precedence plus DTrace
public/implementation header isolation now restores exact Make symbol inventories
for both tests (bazel-libtracecmp-tests-r4-20261027). Four host-safe cases pass.
SPL's assert.h no longer replaces the lifecycle fixture's system assert.h; no
assertion was removed or weakened. Lifecycle/live tracing remain unexecuted.

### DTrace consumer dependency follow-up (2026-10-27)

Public-header isolation uncovered a missing direct Solaris compatibility dependency
in plockstat; it is now declared. Retained public-consumers-r2 evidence builds both
DTrace library forms and both command consumers. dtrace still reports two handle
pointer-type warnings from compatibility-header precedence; correction and consumer
ABI/install regression checks remain open. No probes were removed, and no live
DTrace or audit behavior was exercised.

### DTrace compatibility wrapper correction (2026-10-27)

The preceding pointer warnings are corrected using the existing Solaris libproc
wrapper as a declared native header dependency for dtrace/plockstat. The r3 consumer
rebuild is clean for these commands and matches fresh Make symbol/linkage evidence.
This does not establish live probe behavior or full library ABI/install regression.
libtracecmp full installation now matches thirty-two records and retains both tests;
four host-safe cases pass, while real-channel lifecycle testing remains open.

### DTrace library structural regression (2026-10-27)

After header isolation, fresh Make comparison matches library static/shared symbols
and shared linkage. The complete directory-aware installation check found and fixed
two omitted directory ownership records; all twenty-five records now match. This
corrects the scope of the earlier twenty-three-entry claim. No live tracing or
new probe/audit coverage is established by installation or symbol equality.

### BSDTrace daemon review (2026-10-27)

Native compilation carries forward bsdtrace USDT instrumentation: session start/end,
delegation, rejection and request completion. Eight function/probe schemas and
relative patch locations match fresh Make. audit_policy still invokes audit_submit
with AUE_TRACECMP_POLICY; libbsm is an explicit dependency. No probe or audit source
was changed. This is source/binary structural evidence, not live probe firing or
successful audit-record delivery. Maintained policy/session/shutdown/lifecycle/
bootstrap/quota/evolution tests and runtime qualification remain to migrate.

### BSDTrace policy/session tests (2026-10-27)

Eleven maintained policy cases pass through the native candidate runtime. The real
per-session daemon test now builds with matching Make static symbols after correcting
C++ runtime precedence. It was not executed on the older host: real channels and
one-shot descriptor semantics remain matching-kernel gates. These tests do not prove
live DTrace access, audit delivery or probe firing; no new instrumentation was added.

### BSDTrace lifecycle test runtime limitation (2026-10-27)

Quota and three shutdown cases passed in the initial native run. One shutdown case
and lifecycle failed with empty results. Both Make/Bazel direct reproductions die
with SIGSYS; a retained Make lifecycle syscall trace identifies cap_process (1011)
returning ENOSYS during logging. No logging stubs or source fallback were added to
obtain passes. Corrected native builds match Make's static symbols, while runtime
qualification remains open on a matching kernel. Bootstrap remains unexecuted.

### BSDTrace evolution/benchmark build coverage (2026-10-27)

The maintained latency benchmark is now a native build candidate with shared
libchannel, matching Make. It exercises the real per-session client/server when run,
but uses the source's /dev/null stand-in for a DTrace consumer. No actual DTrace
consumer authorization, live probe observation or performance result follows from
its successful build. Evolution is compiled with separate bsd:2 peer bindings;
real-channel schema negotiation remains an unexecuted runtime gate.

### BSDTrace installed observability contract (2026-10-27)

The complete native test archive now carries the unchanged shell observability,
security and bounded-worker contract checks, plus all six maintained source fixtures.
Bytes and metadata match Make. The shell contract was not executed, and source grep
checks alone do not prove live probe firing, audit delivery or enforced isolation.
Existing host syscall/runtime failures remain open matching-kernel qualification.

### BSDTrace instrumentation-disabled variant (2026-10-27)

The native daemon has no DOF when dtrace=false, matching fresh component Make output;
service policy and full installed inventory remain intact. Twelve policy/quota cases
are reported passing from two cached suites, not newly executed. Functional libdtrace
API linkage remains intentional. No live audit/tracing or full-world option behavior
was qualified by this component comparison.

### libtracecmp instrumentation-disabled variant (2026-10-27)

Native/Make client libraries both omit DOF with optional instrumentation disabled,
while keeping required libdtrace API linkage. Generated bindings, symbols, shared
linkage and full installation compare equal. Four host-safe cases passed freshly;
real-channel lifecycle and live tracing/audit qualification remain unexecuted.

### libcryptocmp source observability review (2026-10-27)

The current client has no dedicated DTrace provider/probe calls or audit calls in
cryptocmp.c and no DTrace provider in its Makefile. Native migration preserves that
state; it does not add instrumentation silently. Review transport failure, terminal
client state and operation completion observability with the provider's existing
coverage. Any later crypto instrumentation must avoid keys, secret material and
payload disclosure. Provider-side audit delivery and operation authorization have
not been reviewed/qualified by this client build comparison.

### libcryptocmp API test coverage (2026-10-27)

Two existing argument-validation cases pass in the native build. The scripted-provider
protocol test compiles and matches Make's static symbols but is unexecuted because it
uses real capability channels. Neither result establishes provider audit delivery,
operation authorization, secret handling or live transport observability. No test
mocks or client instrumentation were changed by the migration.

### libcryptocmp installed tests (2026-10-27)

The full native archive now carries both maintained test binaries and protocol
root/timeout metadata, with exact Make installation comparison. Installing a protocol
test is not evidence of executed channel behavior or crypto-provider authorization;
those matching-kernel runtime gates remain open. No instrumentation changes occurred.

### libcryptodesc wrapper observability review (2026-10-27)

The current wrapper source/Makefile has no dedicated DTrace provider or audit calls;
native migration preserves that state. Two pre-ioctl argument-validation cases pass,
not real kernel descriptor operations. Review operation/error/revocation coverage
with kernel/provider instrumentation before adding client probes; avoid exposing key
material. Descriptor authorization, kernel audit delivery and live probes remain
unqualified by library build/install comparisons.

### libextensioncmp source observability review (2026-10-27)

The current client source/Makefile declares no dedicated DTrace provider or audit
calls. Native migration preserves that state. Review explicit/process-wide session
recovery, terminal transport failures and inherited-session rejection with provider
observability; no probes were silently added or removed. Build/install parity does
not establish extension authorization or kernel-module loading audit delivery.

### BSDCrypto daemon observability review (2026-10-27)

Native compilation retains crypto request completion, named-list and reclamation
probes; fourteen function/probe schemas and relative sites match Make. Existing
worker auditcmp_submit calls and audit client lifecycle remain compiled with native
libauditcmp. No probes/audit calls were changed or removed. Live audit delivery,
probe firing, crypto descriptor authorization and key lifecycle remain unqualified;
content/symbol comparisons do not establish those runtime properties.

### BSDCrypto policy test coverage (2026-10-27)

Eight maintained policy validation cases pass in the native candidate runtime.
They test allowed/invalid request profiles and selection constraints before provider
operations; they do not prove crypto algorithm correctness, audit delivery, live
probe behavior or descriptor authorization. No observability code was changed.

### BSDCrypto provider/lifecycle build coverage (2026-10-27)

The actual provider/lifecycle test code builds with Make-equivalent static symbols;
quota admission/release passes as a host-safe case. Provider and lifecycle were not
run, so no channel authority, crypto descriptor, audit delivery or live probe claims
follow. Existing test fixtures and production observability calls remain unchanged.

### BSDCrypto benchmark/evolution build coverage (2026-10-27)

The native latency benchmark preserves shared libchannel for request probes and the
maintained real client/provider code. Build/linkage equality is not a latency or
live-probe result. Separate next-version peer bindings compile and match Make;
real-channel negotiation, provider authorization and audit delivery remain runtime
gates. No instrumentation or source assertions changed.

### BSDCrypto installed contract tests (2026-10-27)

The complete archive now installs the unchanged manifest/provider-security shell
contract and its daemon-source/Makefile fixtures. Bytes and metadata match Make;
the shell was not executed. Runtime authorization, audit delivery and live probe
qualification remain separate gates; no test source or observability code changed.

### BSDExtension source review (2026-10-27)

Native daemon candidate carries bsdextension_provider.d and the existing shims
from bsdextension.c/reclaim.c: request completion, list, reclaim pass, accept retry
and worker rejection. Source review finds syslog events for ENSURE/STAT/RELOAD
and failure handling, but no direct audit submission in these daemon sources.
Review whether module loading, policy reload and reclaim decisions require explicit
audit records; logging alone does not establish audit integration. No production
instrumentation or policy changed. Live firing, delivery and runtime authority
remain untested by this build migration.

BSDExtension r4 build comparison matches eighteen function/probe schemas and
validated AMD64 sites against fresh Make, plus four dynamic globals and one DOF
record. This confirms carried-forward instrumentation structure, not live firing.

### BSDExtension reclaim logging/runtime gate (2026-10-27)

Four maintained reclaim cases terminate with SIGSYS for both Make and Bazel on
this host. Fresh Make tracing reaches cap_process feature detection then syscall
1011/ENOSYS while the reclaim paths exercise logging. Eight reclaim cases pass;
all fifteen allowlist and eight policy cases pass. Logging remains intact and
these failures remain runtime gates. No live module operation, provider channel,
probe firing or audit-delivery qualification follows from these tests.

### BSDExtension evolution/latency build coverage (2026-10-27)

Native helpers retain production client/provider code and shared libchannel for
latency instrumentation. Make-equivalent binaries and generated files do not
establish live probe firing or latency. The inherited-session regression passes
without provider requests. No observability code changed.

### libdevicecmp source review (2026-10-27)

No dedicated DTrace probes or direct audit submission were found in devicecmp.c.
Native targets preserve the existing client source and production FIDL transport.
Review whether open/list failures and reconnect/session transitions warrant client
instrumentation, and assess daemon/kernel audit coverage separately. No new probes
or audit calls were invented for the migration. Three argument-validation cases
pass before opening provider sessions; protocol runtime remains unqualified.

### BSDDevice source and probe review (2026-10-27)

The native daemon retains request-completion, open, list and worker-rejection
probes and existing syslog diagnostics. Six function/probe schemas and AMD64
patch sites match fresh Make output. No direct daemon audit submission was found;
review device grants/denials and descriptor rights against kernel/service audit
coverage. Source probes and logging were not changed. Seven policy tests pass,
including the OpenES attribute endpoint constraint, but do not qualify live OpenES,
device access, audit delivery or probe firing.

### BSDDevice test/helper coverage (2026-10-27)

Provider/lifecycle builds retain actual daemon sources and match Make symbols.
The quota case passes without provider activity. Evolution and latency preserve
real client/provider code; latency links libchannel shared for its probes.
Those builds are not live request, audit-delivery or latency qualification.
No observability source or test assertion changed.

### libnamespacecmp source review (2026-10-27)

No dedicated DTrace probe or direct audit submission was found in the client
source. Native targets preserve actual namespace FIDL calls and attachment logic.
Review namespace entry/destruction failures, session recovery and jail attachment
against provider/kernel audit coverage; build parity does not establish that
coverage. No instrumentation was added or removed. No live jail action executed.

### BSDNamespace source review (2026-10-27)

The native daemon candidate carries the maintained request completion, namespace
entry and reclaim-pass probes. Existing syslog/logcmp diagnostics remain intact.
No direct audit submission was found in bsdnamespace.c or reclaim.c; review
namespace creation/attachment/destruction and owner-map cleanup against provider
and kernel audit coverage. No instrumentation, policy or test logic changed.
Live jail activity, probe firing and audit delivery are not established by builds.

### BSDNamespace reclaim runtime limitation (2026-10-27)

Six naming and four owner-map cases pass. Cleanup reaches cap_process-dependent
logging and terminates with SIGSYS for both fresh Make and Bazel binaries on this
host; syscall trace records 1011/ENOSYS. Logging remains intact and the case stays
an unresolved matching-kernel runtime gate. No live provider/jail lifecycle or
audit-delivery/probe-firing claim follows from the successful build comparison.

### BSDNamespace helper build coverage (2026-10-27)

Native evolution and latency helpers preserve the actual client/provider and
shared libchannel. Make-equivalent generated code and linkage do not establish
live request tracing, namespace audit coverage or comparative latency. No source
instrumentation or test assertion changed.

### liboes source/probe review (2026-10-27)

Native liboes preserves the oesclient batch-read, corrupt-buffer and authorization
response probes in diagnostics.h/provider.d and their actual call sites. Four
function/probe schemas and validated AMD64 patch locations match fresh Make.
No live OES client creation, authorization response, event stream, probe firing
or audit delivery executed. No diagnostics or client source changed.

### liboes maintained test coverage (2026-10-27)

Nine cases across ownership, path, protocol and scripted broker-client suites
passed through Bazel. These exercise existing pipe/ioctl/allocation and broker
seams; they do not execute a live OES kernel stream or prove audit delivery or
probe firing. Test assertions and production diagnostics remain unchanged.

### liboes DTrace-disabled configuration (2026-10-27)

Fresh Make and native Bazel shared libraries both omit the DOF section with
DTrace disabled; their exported symbols and dynamic linkage match. Nine fixture
cases pass (three cached suites and one freshly executed suite). This adds no
live probe-firing or OES stream evidence.

### BSDFilesystem native daemon review (2026-10-27)

Preserved request message/validation/grant/reply and reclaim pass/destroy/snapshot
probes in the maintained request/layout code. Eight function/probe schemas and
AMD64 patch locations match fresh Make's DOF. No production instrumentation
changed. No live firing or audit-delivery qualification was performed; direct
security audit coverage remains a separate review item, especially grants and
storage mutations. DTrace metadata parity does not establish audit coverage.

### BSDFilesystem configuration test coverage (2026-10-27)

Seven maintained configuration cases pass under Bazel; the installation-specific
policy/layout case skips without explicit deployment inputs. The package fixture
checks do not exercise live ZFS or OES, request grant auditing, reclamation or
probe firing. Production code and test assertions are unchanged.

### BSDFilesystem OES/request test coverage (2026-10-27)

Two maintained factory seam cases pass; actual factory/session/handoff binaries
match Make but their live OES/channel behavior has not executed. The namespace
suite passes 38 cases and skips descriptor hardening (host kernel support) and
OES device alias (root). Provider binary parity does not qualify runtime grants
or probe firing. Real request-loop sources and logging remain intact; no source
instrumentation or assertions were altered to avoid host limitations.

### BSDFilesystem storage test limits (2026-10-27)

Nine quota cases and the unit-manifest admission case pass. Cleanup explicitly
expects failure for its documented storage ownership gate defect; that remains
unresolved. Worker shutdown fails on both Make and Bazel with PD_NOWAITPID/EINVAL
on the older host. No assertions or logging changed. Build parity for lifecycle,
anchor, abort, staging recovery and retention does not establish live storage
safety, audit delivery or reclamation probe firing.

### BSDFilesystem evolution and latency helpers (2026-10-27)

The helpers retain real client/provider sources and shared libchannel for the
latency executable. Generated bindings, symbols and linkage match Make; this does
not establish live protocol compatibility, latency, audit delivery or firing of
libchannel request probes. No instrumentation or assertions changed.

### BSDFilesystem DTrace-disabled build (2026-10-27)

Fresh Make and native Bazel omit the daemon DOF section when DTrace is disabled,
while matching symbols/linkage and preserving the unit policy payload. This is
build evidence only; no runtime test or live probe firing occurred in this variant.

### sysctlcmpctl and sysextctl source review (2026-10-27)

Neither control-program source declares direct DTrace probes or audit/syslog
calls in the reviewed source. Their executables have no DOF, matching Make;
client-library/daemon instrumentation remains downstream. Whether privileged
sysctl changes and extension lifecycle requests require additional direct audit
records remains a review item. No runtime audit-delivery claim follows from
binary parity; no instrumentation or application source changed.

### Service-control test runtime gate (2026-10-27)

The scripted helper binaries match Make. Shell cases did not execute successfully:
ATF setup hits a Capsicum assertion in staged dirname. No live sysctl/extension
operations, audit delivery or probe firing were qualified; existing source and
assertions remain intact.

### tracectl source review (2026-10-27)

The command source has no direct DTrace or audit/syslog calls in this review.
Native executable symbols/linkage and absent DOF match Make. Whether control
operations need direct audit records remains a review item; no live tracing,
policy enforcement or audit-delivery behavior has been exercised.

### libbsdfilesystem initial build (2026-10-27)

The native library preserves its real transport and downstream service/channel
libraries. Both Make and Bazel lack a library DOF section. No live grant, release,
mount, event or audit behavior was exercised. Direct observability requirements
remain to be reviewed with the client runtime tests; no instrumentation changed.

### libbsdfilesystem fixture test coverage (2026-10-27)

All six maintained request/reply/lifecycle/mount-wrapper cases pass with their
existing scripted transport. Production transport remains separate and unchanged.
This does not demonstrate live mounts, capability-channel grants, audit delivery
or firing of downstream probes.

### tzfsctl source review (2026-10-27)

No direct DTrace/audit/syslog calls were found in the control-program source;
absent executable DOF matches Make. Client/provider instrumentation is downstream.
Request/release/mount audit coverage remains a runtime review item. Only build,
linkage and package comparisons were performed; scripted shell and live storage
behavior were not executed. No production instrumentation changed.

### chio, devfs and conscontrol (2026-10-27)

Reviewed the utility sources during native build/install comparison. No direct
SDT/DTrace providers or userspace audit emission were found; absent DOF matches
Make for all three. Changer commands, devfs rule/permission changes and console
selection are operations for a future kernel audit-coverage review. Absence of
userspace instrumentation does not establish absence of syscall/kernel audit
coverage. No device operation, audit delivery or runtime tracing was exercised.
Evidence: /usr/obj/usr/src/bazel-device-utilities-20261027 and the corresponding
fresh component Make references. Instrumentation additions are not silently
introduced as part of the build migration.

### adjkerntz and ldconfig (2026-10-27)

No direct SDT providers or userspace audit emission were found in these program
sources; absent DOF matches Make. Adjkerntz retains its existing syslog calls.
Clock/timezone changes and library-hints replacement warrant an audit-coverage
review at the syscall/kernel boundary. Build parity does not prove event delivery
or policy coverage. No clock or host hints-file mutation was performed.

### pfilctl, recoverdisk and dumpfs (2026-10-27)

Source inspection found no direct SDT provider or userspace audit emission;
absent DOF matches the Make binaries. Packet-filter hook changes and disk/device
access remain candidates for kernel/syscall audit-coverage review. No policy
mutation, real-disk recovery, filesystem scan or audit-delivery test ran. The
native rules preserve current behavior rather than inventing probes during build
migration. Recoverdisk needs a disposable regular-file test before runtime claims.

### clri, fsirand, newfs_msdos and fsck_msdosfs (2026-10-27)

Clri/fsirand/newfs_msdos have no emitted DOF in either native or Make binaries.
Fsck_msdosfs preserves fatcheck check-start/check-done, generated headers and
static anchoring. Two schemas, argument mappings and site counts match Make;
amd64 probe sites validate. Live tracing and audit-delivery coverage remain open.
Inode changes, inode randomization and filesystem creation warrant kernel/syscall
audit-coverage review; the FAT32 runtime check used temporary regular files only.

### fsck_msdosfs provider-disabled build (2026-10-27)

Fresh native/Make DTrace-disabled binaries match 48 globals and lack DOF. The
normal build's two fatcheck schemas remain separately verified. Twelve maintained
filesystem regression cases have native declarations and installation parity;
none were run through ATF on the incompatible host. No live probe/audit claim.

### fsck dispatcher and umbctl (2026-10-27)

No direct SDT/userspace audit emission was found in their C sources; absent DOF
matches Make. Filesystem-check dispatch and modem configuration warrant separate
syscall/kernel audit-coverage review. No check dispatch, modem change, live probe
or audit delivery was exercised by the build/install comparisons.

### fsck_ffs (2026-10-27)

Native FFS preserves ffscheck phase-start/phase-done and its static DOF anchor.
One DOF record and both schemas match Make, with five probe and five enabled
sites per schema in main; amd64 site checks pass. Audit delivery and live probe
firing are untested. Installation preserves executable aliases; no repair was run.

### FFS runtime follow-up (2026-10-27)

The provider-disabled native FFS checker has absent DOF and matches Make.
Provider-enabled native and Make tools accepted reproducibly created UFS1/UFS2
regular-file images with forced read-only checking. No live DTrace consumer or
audit-delivery observation was attached; runtime success is not probe validation.

### growfs and tunefs (2026-10-27)

No direct SDT/userspace audit calls found; native and Make default binaries lack
DOF. Filesystem growth and tuning warrant a separate audit-coverage review. No
filesystem mutation, kernel audit delivery or runtime trace was exercised.
Growfs developer-debug buildability is not runtime observability qualification.

### mksnap_ffs (2026-10-27)

No direct SDT/userspace audit emission found; absent DOF matches Make. Snapshot
creation and privilege transitions need runtime audit-coverage review. Archive
setuid metadata parity is not installed setuid or audit-delivery qualification.

### etherswitchcfg and nos-tun (2026-10-27)

Neither source scan found direct SDT or userspace audit calls; native and Make
binaries both lack DOF. nos-tun retains existing syslog error/lifecycle messages.
Switch configuration, tunnel setup and teardown warrant runtime audit-coverage
review. No live device mutation, logging delivery or kernel audit was exercised.

### libibverbs (2026-10-27)

The migrated C-source scan found no direct SDT/DTrace, userspace audit or syslog
calls. RDMA device discovery, provider loading and resource operations require
runtime observability review. Symbol parity alone does not establish event or
kernel-audit delivery. No RDMA device was opened during this qualification.

### bnxtre and mlx5 userspace providers (2026-10-27)

The migrated C-source scan found no direct SDT/DTrace, userspace audit or syslog
calls. Provider registration and device/queue operations need runtime coverage
review; symbol comparison does not validate event emission or hardware behavior.
No RDMA device operations or live tracing were performed.

### libpcap capture backends (2026-10-27)

The BPF, netmap and RDMA backend scan found no direct SDT/DTrace, userspace audit
or syslog calls. Packet-capture authorization and observability require runtime
review; static/shared symbol parity does not establish kernel audit delivery.
No live capture or device access was exercised.

### pflogd (2026-10-27)

The maintained daemon uses vsyslog and retains chroot/setresuid privilege
separation. No direct SDT/DTrace or userspace audit calls were found; native and
Make binaries both lack DOF. Runtime qualification must cover logging delivery,
privilege transitions, capture and rotation. Compatibility macros for pledge and
unveil predate this migration and are unchanged; their presence is not evidence
of enforced confinement. No live daemon/audit checks ran.

### dumpon (2026-10-27)

No direct SDT/DTrace, userspace audit or syslog calls were found in the program;
absent DOF matches Make. Dump-device and encryption configuration warrant runtime
audit-coverage review. No dump configuration or encryption operation was exercised.

### libpjdlog and decryptcore (2026-10-27)

pjdlog retains syslog output and decryptcore's optional syslog mode. No direct
SDT/DTrace or userspace audit calls were found in the scanned sources. Decryption
error reporting, logging delivery and audit coverage require runtime checks;
binary/install comparisons do not establish these behaviors.

### swapon / swapoff / swapctl (2026-10-27)

No direct SDT/DTrace, userspace audit or syslog calls were found; absent DOF
matches Make. Swap attachment/removal and encrypted backing-device operations
need runtime audit-coverage review. No swap state was changed during comparison.

### ffsinfo (2026-10-27)

No direct SDT/DTrace, userspace audit or syslog calls were found in ffsinfo.c or
the shared growfs debug source. Native and Make binaries lack DOF. This run
qualifies build/install artifacts only; no filesystem inspection was executed.

### GEOM frontend (2026-10-27)

No direct SDT/DTrace, userspace audit or syslog calls were found in core/geom.c
or misc/subr.c. Absent DOF matches Make. Storage-changing class commands need
runtime audit and privilege-coverage review after plugins are staged. Alias and
binary comparisons do not demonstrate confinement or audit delivery.

### GEOM label and multipath (2026-10-27)

No direct SDT/DTrace, userspace audit or syslog calls were found in the two class
sources. Label changes and multipath configuration need runtime audit-coverage
review. Build/install parity does not qualify device operations or audit delivery.

### GEOM mirror and zoned (2026-10-27)

No direct SDT/DTrace, userspace audit or syslog calls were found in either class
source. Mirroring and zoned-storage operations require runtime audit review.
Binary/install comparisons do not establish device behavior or audit delivery.

### GEOM part and raid (2026-10-27)

No direct SDT/DTrace, userspace audit or syslog calls were found in either class
source. Partition and RAID changes need runtime audit/privilege coverage review.
This run provides build/install artifact evidence only, not storage behavior.

### GEOM ELI (2026-10-27)

No direct SDT/DTrace, userspace audit or syslog calls were found in the userspace
class source or the four reused g_eli_crypto/g_eli_hmac/g_eli_key/pkcs5v2 sources.
Encryption/key management and device attachment need runtime audit/privilege
coverage review. Symbol and installation parity does not demonstrate audit
record delivery or cryptographic/device behavior.

### mdmfs and shutdown (2026-10-27)

mdmfs has no direct SDT/DTrace, userspace audit or syslog calls. Its helper/device
operations need runtime audit review. shutdown preserves existing BOOTTRACE and
syslog lifecycle/error calls through unchanged source compilation; neither
binary has DOF, matching Make. No direct userspace audit call was found. Capsule
shutdown delegation, log delivery, credentials and shutdown effects require
isolated runtime qualification; none was exercised on the host.

### reboot (2026-10-27)

Existing BOOTTRACE/syslog and pututxline calls remain in unchanged native source;
no direct SDT/DTrace or userspace audit call was found. Absent DOF matches Make.
The six ATF cases deliberately wrap sysctlbyname/pututxline and suppress lifecycle
side effects, so passing them is not trace/log/audit-delivery evidence. Nextboot
changes, real Capsule delegation, fallback authorization and lifecycle record
coverage require isolated VM qualification.

### mount_fusefs and quotacheck (2026-10-27)

No direct SDT/DTrace, userspace audit or syslog calls were found in either main
source, quotacheck's local preen.c, or its shared fsutil.c/utilities.c inputs.
Absent DOF matches Make. FUSE mount/helper authorization and quota metadata
updates need isolated runtime and audit-coverage review; artifact comparisons
do not establish those behaviors.

### fsdb (2026-10-27)

Make does not enable WITH_COVERAGE_DTRACE for fsdb; native output likewise lacks
DOF. The shared fsck phase provider is not silently enabled for this consumer.
No direct userspace audit/syslog or SDT calls were found in the local fsdb files.
Destructive inode/block edits need audit and authorization coverage review.
Read-only regular-file tests establish neither live tracing nor write auditing.

### dump and restore (2026-10-27)

No direct SDT/DTrace, userspace audit or syslog calls were found in either source
directory. Absent DOF matches Make. Backup data access, remote tape commands,
restore ownership/ACL handling and dumpdates updates need runtime authorization
and audit review. Artifact parity does not establish transport or restoration
correctness; no backup/restore operations ran in this qualification.

### routed and rtquery (2026-10-27)

Routed's existing syslog/vsyslog diagnostics remain through unchanged source;
no direct SDT/DTrace or userspace audit calls were found. Rtquery has no direct
syslog/SDT/audit calls. Both lack DOF, matching Make. Route changes, RIP packet
handling/authentication and log delivery need isolated network/runtime review.
Binary and package metadata comparisons do not establish those behaviors.

### rtsol and rtsold (2026-10-27)

The shared source preserves cap_vsyslog diagnostics. No direct SDT/DTrace or
userspace audit calls were found, and absent binary DOF matches Make. Casper
service libraries retain their own independently built tracing. Packet receipt,
interface-flag updates, script execution and log delivery need isolated runtime
and authorization/audit review. Compilation does not prove those boundaries.

### ddb (2026-10-27)

No direct userspace audit, syslog or SDT/DTrace calls were found in ddb's three
sources. Absent DOF matches Make. Installing/removing debugger scripts and reading
capture/core data require privilege/audit review on an isolated matching kernel.
The exact packaged ddb.conf is preserved; it was not applied to the host.

### savecore (2026-10-27)

Existing cap_vsyslog/vsyslog diagnostics remain in unchanged source; no direct
SDT/DTrace or userspace audit calls were found. Binary DOF absence matches Make.
Dump-device access, saved crash-data permissions, log delivery and live-dump
creation need isolated matching-kernel qualification. No crash data was read or
created, and the maintained log test has not run under Bazel yet.

### setkey (2026-10-27)

No direct SDT/DTrace, userspace audit or syslog calls were found in the command,
parser or reused PF_KEY/key_debug implementation. Absent DOF matches Make. Key
and security-policy updates, diagnostic disclosure and PF_KEY authorization need
runtime audit/privilege review on isolated systems. Generated-source and binary
parity do not establish secure key handling or kernel policy behavior.

### dhclient (2026-10-27)

The existing dhcplife state/script-start/script-done provider is preserved; DOF
schema/argument/site parity and amd64 site validation pass against Make. This is
not live probe-firing evidence. Syslog/Casper diagnostics remain in the source.
Privilege separation, packet handling, lease persistence and script execution
need isolated runtime/audit review; no DHCP operation was executed here.

### Dhclient parser tests (2026-10-27)

Native Bazel now executes the unchanged option-domain-search/date parser test.
The production daemon DTrace graph is unchanged. The parser test builds the
same subset as Make without enabling daemon lifecycle probes. PCP/VNET remains
installed with exclusivity metadata but needs a privileged runtime fixture;
a parser pass is not evidence of DHCP network or lifecycle-probe behavior.

### GEOM Gate programs (2026-10-27)

Reviewed ggatec, ggated, ggatel and their shared ggate.c. No explicit userspace
DTrace provider or BSM audit integration appears in these sources; the Make and
Bazel executable artifacts both lack a DOF section. Shared logging uses syslog
and is preserved. Review export authorization/configuration changes, attachment
and detach failures, and network connection lifecycle for audit/observability
coverage. Do not infer userspace coverage from libthr probes or kernel GEOM
instrumentation. Kernel module behavior and real device/network I/O remain
unqualified by these artifact/install comparisons.

### Standalone dnctl (2026-10-27)

No explicit DTrace provider or BSM audit calls found in the maintained dnctl
sources/Makefile; Make and Bazel binaries both lack DOF. The control path can
configure/delete/flush Dummynet state. Review kernel control-operation auditing
and error visibility before claiming end-to-end audit coverage. Native ABI test
passes; shell dry-run tests are present but blocked before their bodies by the
older-host Capsicum mismatch. No live shaper operation was exercised.

### HAST daemon and control utility (2026-10-27)

Reviewed hastd/hastctl sources and Makefiles: no explicit userspace DTrace
provider or BSM audit hooks found, and both native/Make executable pairs lack
DOF. Existing pjdlog role changes, worker termination and errors are preserved.
Review control authorization, role transitions, replication reconnect/failover,
and metadata-changing operations for audit/probe coverage. Artifact and parser
comparisons do not establish runtime failover or kernel/storage observability.

### Ping program (2026-10-27)

No explicit DTrace provider or BSM audit hooks found in the maintained ping
sources; Make and Bazel binaries both lack DOF. Preserve existing Casper DNS
and Capsicum integration. Review audit coverage of privileged raw-socket setup
and DNS delegation in their implementing subsystems; the build comparison does
not demonstrate runtime audit events. Setuid metadata is preserved in the
archive. No network or packet-injection test was performed in this increment.

### reroot_seed internal helper (2026-10-27)

No explicit userspace DTrace or BSM hook in the helper; full Make/native static
binaries contain no DOF. Existing LOG_AUTH emergency syslog and RB_REROOT request
are preserved. Audit the privileged kernel root-transition path when qualifying
init; symbol/build parity alone does not prove audit or lifecycle behavior.
The helper was not executed.

### Native init embedding (2026-10-27)

Native init retains maintained source and logging behavior; Make/native binaries
lack DOF. This increment verifies declared seed embedding and installation
metadata, not PID1 lifecycle, login/audit events or root-transition logging.
Review those behaviors in a booted matching-system qualification. No init or
reroot_seed execution was performed.

### resolvconf generated scripts (2026-10-27)

All generated shell payloads match Make. This template migration adds no
instrumentation; runtime resolver updates and subscriber restarts need separate
operational/audit review. No subscriber or resolver mutation was executed.

### OpenBSD-derived pfctl (2026-10-27)

No explicit userspace DTrace provider or BSM audit call found in pfctl/glue C
sources; Make/native binaries lack DOF. Audit control-operation coverage at the
PF ioctl/kernel boundary for rule loading, table changes, jail/ether extensions
and authorization failures. Artifact/parser parity establishes no runtime
firewall audit coverage. No PF control command was executed in this increment.

### libveriexec (2026-10-27)

Native graph preserves exec_script, grantbylabel and veriexec check/get sources.
Artifact parity does not exercise their kernel MAC calls or script execution.
Review denial and authorization audit behavior at those kernel boundaries when
performing runtime qualification; library build success is not enforcement proof.

### BearSSL (2026-10-27)

Native declarations carry the maintained cryptographic sources unchanged.
Symbol/link and installation checks do not establish crypto runtime correctness
or audit coverage. Review security-event logging at secureboot/veriexec consumers
when those components are converted; upstream crypto runtime tests remain pending.

### BearSSL optional crypto follow-up (2026-10-27)

Upstream crypto runtime tests now pass with SSL enabled, subject to the recorded
Power8 unavailability. No logging/probe behavior was added or removed. These
known-answer/arithmetic tests do not establish audit coverage, TLS integration,
trust selection or enforcement at secureboot/veriexec consumers.

### libsecureboot trust initialization (2026-10-27)

Native tests exercise real certificate decoding/anchor construction and cached
initialization, not signature/chain enforcement. Review found ve_test_hash in
vets.c prints Failed but does not accumulate that failure into ve_self_tests'
return value; its return currently counts verified certificates/OpenPGP results.
Track and qualify error propagation and callers before claiming enforced
cryptographic self-tests. This migration has not modified that behavior.

### veriexec command and manifest parser (2026-10-27)

The native graph preserves production sources and generated parser/lexer.
Four maintained tests verify valid input, hash-length rejection, ioctl failure
propagation and recovered syntax errors via the existing ioctl recorder. They
do not exercise kernel MAC audit events, manifest loading or denial enforcement.
Review those runtime/audit paths on a qualified system; no kernel state changed.

### libsecureboot hash-result follow-up (2026-10-27)

The hash self-test return-status weakness noted above is fixed: failed KATs
return cached zero before later signature successes. Native clean/SHA256/SHA384
corruption cases pass. Existing failure messages are retained. Strict-mode caller
checks zero; verify_prep/tvo still intentionally ignore the return. Their policy
and complete boot enforcement have not been qualified by this unit-level fix.

### Signed-file and trust-rotation test (2026-10-27)

Native verification emits existing success/rejection diagnostics during 25
in-process signed-file checks. Return values and verified payload bytes are
asserted; no audit event completeness claim is made. Kernel manifest loading,
system policy changes and firmware logging are outside this test's scope.

### freebsd-version (2026-10-27)

Native generation preserves the maintained shell program. Default/-u reporting
was exercised; no kernel/jail command was run. This utility gains no new tracing
or audit behavior. Kernel/jail query and deployment-version consistency checks
remain part of system qualification.


## zsh ABI-table increment (2026-10-27)

Native table generation preserves upstream algorithms and target preprocessing.
It does not yet build zsh. Existing `trace_pressure.h`, `FIVEBSD_TRACE`,
`WITH_DTRACE` and `zsh_provider.d` integration must be preserved when adding
native compilation/linking. No probe additions/removals or runtime audit
coverage claims follow from the four byte-equal generated files.


### zsh executable follow-up (2026-10-27)

The native amd64 executable preserves all nine Make DOF probe records, compared
by parsed provider/function/name, argument types and site counts. Source
instrumentation is unchanged; runtime attachment/firing is not yet tested.
Evidence: `bazel-zsh-runtime-r5-20261027/qualification/binary-parity.json` under
`/usr/obj/usr/src`. The noninteractive shell smoke test passes but does not
establish job-control/pty tracing or audit integration coverage.


### zsh installation follow-up (2026-10-27)

The full native installation now preserves Make's debug split/link and all
configuration/completion/manual payloads. No instrumentation sources changed.
The earlier nine-record DOF comparison remains executable-level evidence;
probe firing and interactive behavior still require runtime qualification.


### zsh upstream runtime and disabled probes (2026-10-27)

The native DTrace-enabled candidate passes 62 of 63 retained upstream groups;
privileged behavior is skipped under the current UID, and conditional host
limitations remain logged. W02/W03 job-control groups run successfully, but
these tests do not attach DTrace consumers or prove probe firing. The explicitly
DTrace-disabled candidate matches Make and contains no DOF section. No probe
source was removed or rewritten to achieve these results.


### zsh static-root follow-up (2026-10-27)

The static non-PIE native zsh retains all nine Make DOF records and passes its
smoke test without candidate shared libraries. This checks instrumentation
retention through static linking; runtime probe attachment/firing remains
unqualified. No observability source or test assertion was weakened.


## libsm/rmail native migration (2026-10-27)

The maintained component Makefiles contain no DTrace provider integration;
native migration adds/removes no instrumentation. rmail's observed paths are
usage/input rejection only; successful sendmail handoff and mail-delivery
logging/audit behavior are unqualified. Review those paths with the mail-service
integration tests rather than inferring coverage from library tests or packaging.


## csh native generator/executable increment (2026-10-27)

The maintained csh Makefile has no DTrace provider step. The native migration
preserves its source set and generated inputs without instrumentation changes.
The arithmetic/array smoke test does not cover interactive job control,
password/lock behavior using crypt, signal/audit integration or login startup.
Keep these as runtime qualification gaps, not inferred coverage from linking.


### csh installation/iconv-stub follow-up (2026-10-27)

Both csh/tcsh executable names retain valid split debug linkage in default and
iconv-disabled/no-examples archives. Configuration/catalog payloads match Make.
The smoke test still covers arithmetic/arrays only; locale switching, login,
interactive job control, lock/password paths and audit behavior remain outside
this runtime evidence. No instrumentation or production shell source changed.


### csh static/NLS-disabled and bin test gaps (2026-10-27)

Static csh retains matching symbols and split debug linkage without dynamic
runtime dependencies. The smoke scope remains arithmetic/arrays. The bin
file-presence inventory exposes 19 missing test BUILD directories; no audit,
probe or service behavior coverage should be inferred from 42 component BUILD
files. Preserve privilege/jail requirements when integrating those test suites.


## cat ATF integration (2026-10-27)

The maintained suites now expose all 13 cases and fixtures natively. No probe
source changed; test packaging retains the executable debug link. Every case
currently fails in helper initialization with a Capsicum assertion reproduced
by Make-built dirname as well. Consequently none of the cat option/body tests
or probe behavior gains runtime qualification from this run. Failure logs and
cross-build-system reproductions are retained; no skip/fallback was added.

## echo test integration (2026-10-27)

Both maintained cases now select the candidate explicitly, retaining installed
/bin/echo defaults. No production executable, probe or audit behavior changed.
Installation/debug parity passes; both ATF bodies remain unexecuted because
helper startup hits the diagnosed host/SDK Capsicum ABI mismatch.

## bsdcat (2026-10-28)

No program-local DTrace or audit calls were found in the imported cat C/header
sources. It consumes the existing native libarchive graph, including that
library's configured instrumentation; this change adds no probes and does not
qualify probe attachment. Eighteen compression/CLI cases pass, 1,051 assertions,
zero skips. Program/harness globals, dependency order, generated registry and
both installed debug links match Make. The local suite still uses host shell
utilities/libc; full runtime closure and performance remain open.

## stdbuf/libstdbuf (2026-10-28)

These two small C components contain no DTrace providers or audit calls.
No instrumentation was removed or added. The preload constructor's output
buffering is exercised in eight native child-process cases; debug links and
binary metadata match Make. Installed absolute-path integration, stdin and
privileged-loader behavior remain unqualified. A preload library must avoid
unnecessary dependencies and namespace pollution; native libstdbuf retains
Make's sole libc dependency.

## xstr, revoke, tcopy (2026-10-28)

No program-local DTrace or audit call integration was found in these source
files, and none was added or removed by the native build declarations. revoke
calls the kernel revoke syscall; its syscall audit behavior and live-device
access revocation are not exercised by usage/nonexistent-path checks. tcopy's
SIMH-TAP fixture checks do not qualify physical device errors, file sets,
signals, privileges or tape-driver instrumentation. xstr's file/stdin and
persistent table outputs match Make. All three executable debug links match
their packaged debug files. Runtime comparisons are retained outside Bazel's
test catalog; converting them to maintained native tests remains work.

## Kernel config tool (2026-10-28)

No tool-local DTrace/audit call sites were found in config's C/C++, parser or
lexer sources. This migration preserves config output, including configured
kernel option headers, without changing instrumentation policy. GENERIC and
-g output inventories match Make, but no kernel/module probes were compiled,
loaded or exercised. Kernel audit/DTrace retention remains a separate gate.

## install / bootstrap_install (2026-10-28)

All five installcopy probes are preserved with matching argument schemas and
site counts: range-start/done, fallback and sync-start/done. Normal copy paths
were exercised but probes were not attached or counted at runtime. Bootstrap
source selection intentionally excludes probes and copy_file_range, as Make
does. No new audit hooks were added. Ownership and identity-database tests use
-U/private files and do not qualify privileged installs or account changes.
The full maintained ATF suite is packaged, with native runtime registration
still pending; no assertion or kernel-compatibility fallback was introduced.

## mtree / nmtree (2026-10-28)

No local DTrace/audit integration was found in the imported mtree/mknod C
sources. None was removed or added. Native conversion/merge cases pass and
private-tree checks observe hash/mode/missing/extra differences. Missing/extra
entries retain the maintained exit-0 behavior with stdout diagnostics; this
must be considered by future integrity-check callers. No completeness or
security conclusion can be drawn from that exit code alone. These tests do
not qualify privileged mutation, ownership/flags, or full ATF coverage.

## libkldelf / kldxref (2026-10-28)

No local DTrace/audit sites were found in these sources. All eight relocation
backend registrations are retained through linker sets in both native shared
and static-bootstrap consumers. Hints generation and failed-output preservation
were checked on private copies of two amd64 modules; no kernel modules or
probes were loaded. Other architecture relocation paths, live loader behavior
and kernel instrumentation retention remain separate qualification gates.

The maintained PNP, explicit-input and hints-failure audits now execute through
six Bazel test targets for native and bootstrap kldxref (37 checks per variant).
They exercise malformed metadata and failed output updates without loading
modules. This expands utility error-path coverage; no DTrace/audit sites were
added, removed or runtime-attached, and kernel instrumentation remains untested.

## Core kernel object interfaces (2026-10-28)

Native generation preserves all C/header bytes from makeobjops for the eight
core sys/kern interfaces when invoked with identical source basenames. It does
not filter methods or substitute stub implementations. Kernel compilation and
runtime dispatch, tracing and audit behavior have not been exercised by this
output-generation comparison.

## Vnode interfaces (2026-10-28)

Native vnode generation is byte-equal to all four Make-generated artifacts.
The C output preserves 166 SDT definitions and 166 call sites; vnode_if.h
preserves 166 declarations and 116 inline call sites. There is no filtering or
stub substitution. This confirms source preservation only: kernel compilation,
linker retention and live DTrace attachment remain untested. The generator does
not supply per-operation audit-record integration; broader audit behavior lives
in its callers and has not been qualified by this generation comparison.

The same makeobjops comparison now covers all 132 current object interfaces,
including devices and non-host architectures: 264 byte-equal C/header outputs.
makeobjops does not itself generate SDT or audit sites. No instrumentation was
added or removed; driver instrumentation and audit behavior must still be
checked when the corresponding implementation objects are compiled and linked.

## Actual GENERIC layout objects (2026-10-28)

Native genoffset/genoffset_test/genassym retain the current GENERIC options,
including HWPMC_HOOKS. Their symbol sizes and generated offsets/constants match
a fresh Make reference. These are layout objects, not instrumentation-bearing
kernel runtime implementations; this does not qualify live PMC, DTrace or audit
behavior. No option was removed to avoid declaring its headers.

## Generated kernel config/env/hints objects (2026-10-28)

CTF conversion retains DWARF for GENERIC's debug configuration. CTF labels,
types/data records and allocated payload sections match Make, including the
embedded kernel configuration. These data objects add no probe sites; kernel
CTF merging, debugger use and live DTrace/audit behavior remain unqualified.

## Compiled vnode implementation (2026-10-28)

Native GENERIC vnode_if.o retains 166 SDT probe symbols, 166 probe-set pointers,
415 argument-type pointers and 5312 bytes of tracepoint records. All allocated
section bytes and canonical relocation records match Make, as do CTF dumps;
DWARF is retained. This advances beyond source-only preservation evidence.
Kernel final-link retention, live SDT attachment and audit behavior are still
unqualified. Generated assertion filenames are normalized by compiler flags,
not by filtering comparison output or disabling assertions.

## Native kernel version data (2026-10-28)

GENERIC vers.o now retains CTF and DWARF, matching Make's allocated data and
CTF label/type/data dumps. This data object adds no probe sites. Compiler and
source identity are explicit build inputs; supplied provenance is not verified
boot or a cryptographic source attestation. Final kernel CTF merging, debugger
access and live instrumentation remain open.

## nullfs module compilation (2026-10-28)

All three native module objects retain Make-equivalent allocated data and
relocations. null_subr.c defines four SDT probes (cache hit/miss, node start/done)
and one provider; the probe/argument sets retain 4/7 pointers and tracepoints
retain 12 relocations. null_vfsops.c retains 3 module-metadata records. CTF
labels/types/data match and DWARF remains present. No new direct audit callbacks
were added; filesystem audit integration must be evaluated through the complete
VFS/system path. Native module linking and live SDT/audit qualification are open.

## Linked nullfs candidate (2026-10-28)

Native linking/export processing preserves Make-equivalent SDT/module data and
canonical allocated relocations. CTF label/type/data dumps match after merge,
and debuglink CRC is valid. The runtime retains its required loader symbol table,
while only the two declared vnode-operation symbols remain global exports.
Native kldxref emits the same linker.hints as for Make. This is a static linked
module check, not a module load, live probe attachment, filesystem or audit test.

## Open CTF correctness failure (2026-10-28)

The registered nullfs artifact test exposes wrong symbol/type associations after
export localization in BOTH current Make and native outputs. Earlier equal dumps
were equal but wrong: null_vnodeops maps to sdt_provider rather than vop_vector,
and some SDT variable types are wrong. No claim of valid live DTrace types follows
from previous parity. A late merge with -f fixes this module but misassigns a
same-named static/global collision fixture; that prototype was removed. Exact
ELF symbol identity must be preserved through localization before qualification.

### CTF localization reproduction expanded (2026-10-28)

The maintained `tools/build/bazel/tests/ctf/localization-audit.py` diagnostic
now reproduces incorrect data **and function-return** types with exported,
localized and same-name static symbols. Both installed-tool and Bazel-native
runs pass their source-type baseline and fail both the current ordering and
the rejected fuzzy-merge alternative. Native evidence is retained at
`/usr/obj/usr/src/ctf-localization-native-r2-20261028`. This is additional failure
evidence, not a fix or module qualification. See `tests/ctf/LOCALIZATION.md`
under the Bazel tooling for scope and next implementation requirements.

### CTF v2 reader discrepancy found during module qualification

The format matrix exposed `cddl/contrib/opensolaris/common/ctf/ctf_open.c`
rounding each function-section record to four bytes in `init_symtab`. The
maintained ctf(5) function-section description, ctfdump, ctfmerge input reader
and kernel FBT reader use packed records; only the following type section
requires alignment. The new objcopy candidate and independently validated
fixtures now use packed records. The existing libctf reader discrepancy is
not fixed or runtime-qualified here and should receive a focused API regression
before a separate fix. Native generated CTF is version 3, where record widths
make this discrepancy invisible. Do not infer v2 consumer correctness from
the passing objcopy/ctfdump matrix.

### fdescfs native module review (2026-10-28)

The two fdescfs C sources have no explicit SDT probe declarations or direct
AUDIT calls. This is carried forward unchanged from Make, not evidence
that filesystem operations bypass the kernel's common audit hooks. Assess
whether component-specific probes are useful separately; no probes or
audit behavior were added or removed for the build migration.

### unionfs native module review (2026-10-28)

`union_subr.c` declares and fires `copyup__start` and `copyup__done`.
The native GENERIC build preserves both probes. All SDT sections, their
relocations, and runtime symbol listings match the Make reference in
`/usr/obj/usr/src/bazel-filesystem-modules-20261028/qualification`.
This is artifact evidence; no live DTrace firing was tested.

### tmpfs/pseudofs conversion in progress (2026-10-28)

Tmpfs declares 11 SDT probes across rename/node/capacity/vnode/reclaim/resize.
Its SDT section bytes match Make in the initial artifact comparison, but
rodata/relocation/CTF mismatches remain under investigation. It includes
audit.h but the inspected sources contain no direct AUDIT_* calls. Pseudofs
has no explicit SDT or AUDIT_* calls. These observations do not establish
common VFS audit coverage; live probe/audit qualification remains open.

Tmpfs/pseudofs follow-up: header identity and CTF ordering mismatches were
resolved without source changes. Complete runtime symbol and relocation
listings now match Make; text/data/rodata and raw CTF also match. Evidence:
`/usr/obj/usr/src/bazel-tmpfs-pseudofs-ctf-20261028/qualification`. Live probe
firing and common VFS audit coverage remain untested.

### GEOM nop/gate (2026-10-28)

The inspected g_nop.c and g_gate.c have no explicit SDT_* declarations or
AUDIT_* calls. Their complete runtime symbols and relocations match Make;
no observability source changes were made for migration. Assess useful
GEOM fault-injection and gate I/O instrumentation separately, together with
common GEOM tracing/audit coverage. No live I/O or probe attachment was run.

### GEOM Linux LVM, multipath and zoned (2026-10-28)

Multipath declares six SDT probes: config restore/remove/disconnect/fail/taste
and io restart. Its SDT probe/argument/tracepoint sections and complete
symbol/relocation listings match Make in the native artifact comparison.
No live probe firing or failover was exercised. Inspected Linux LVM/zoned
sources have no explicit SDT_* or AUDIT_* calls; migration adds/removes none.
Assess common GEOM instrumentation and useful component-specific coverage
separately. Evidence: bazel-geom-expanded-20261028/qualification under /usr/obj/usr/src.

### GEOM mirror (2026-10-28)

Neither inspected g_mirror.c nor g_mirror_ctl.c declares SDT_* or AUDIT_*
calls. The native module's complete runtime symbol and relocation listings
match Make; no instrumentation changes were made. Assess mirror failover,
resync and common GEOM tracing/audit coverage separately. Runtime behavior
and live instrumentation remain unqualified.

### GEOM GPT (2026-10-28)

The inspected g_part_gpt.c has no explicit SDT_* or AUDIT_* calls. Native
module symbols/relocations match Make. Generated interface integration does
not alter instrumentation. Assess common GEOM/partition auditing and useful
GPT-specific probes separately; no live partition operation was performed.

### BSD/EBR/MBR partition modules (2026-10-28)

The inspected three scheme sources and geom_bsd_enc.c have no explicit
SDT_* or AUDIT_* calls. Native symbols and relocations match Make. No
instrumentation was added or removed; common partition/GEOM audit and
probe coverage needs separate runtime review. Evidence is retained under
/usr/obj/usr/src/bazel-partition-modules-20261028/qualification.

### GEOM label (2026-10-28)

The ten inspected g_label*.c sources contain no explicit SDT_* or AUDIT_*
calls. Native runtime symbols and relocations match Make. No probes/audit
behavior were changed; common GEOM discovery instrumentation and useful
format-specific label probes require separate review. Runtime label detection
was not exercised. Evidence: bazel-geom-label-20261028/qualification under /usr/obj/usr/src.

### GEOM flashmap (2026-10-28)

No explicit SDT_* or AUDIT_* calls were found in geom_flashmap.c. Native
symbols/relocations match Make with export-all semantics; no instrumentation
was changed. Common GEOM tracing and flash slicing runtime coverage remain
to be reviewed and exercised.

### GEOM uzip (2026-10-28)

No explicit SDT_* or AUDIT_* calls were found in the inspected uzip C sources.
The enabled native module matches Make symbols/relocations. Disabling ZSTDIO
removes the zstd implementation and feature symbols as configured. No source
instrumentation was altered; live compression I/O, error paths and common
GEOM tracing/audit coverage still need qualification.

### GEOM RAID (2026-10-28)

The inspected RAID C sources contain no explicit SDT_* or AUDIT_* calls
(despite g_raid.c including sdt.h). Runtime symbols/relocations match Make.
Metadata detection, rebuild/resync, degraded I/O and fault handling are
candidates for instrumentation review alongside common GEOM coverage. No
live array, fault-injection or audit behavior was qualified.

### GEOM ELI (2026-10-28)

The nine inspected ELI sources have no explicit SDT_PROBE_DEFINE or AUDIT_*
calls. Native runtime symbols/relocations match Make without instrumentation
changes. Encryption worker, authentication failure and key lifecycle coverage
require separate review with common GEOM/crypto tracing and audit hooks.
No encrypted storage operation or live probe/audit behavior was tested.

### MAC DDB/priority/NTP (2026-10-28)

mac_ddb registers init, DDB command registration/execution and KDB backend
checks. mac_priority and mac_ntpd register privilege-grant hooks. The inspected
sources contain no explicit SDT_* or AUDIT_* calls; common MAC/audit hooks
need runtime review. Native symbol and relocation listings match Make,
preserving registrations. No policy grants/denials or audit records were
exercised. Evidence: bazel-mac-modules-20261028/qualification under /usr/obj/usr/src.

### MAC port ACL/PIM (2026-10-28)

Port ACL registers init/destroy and socket_check_bind; PIM registers priv_grant.
Neither inspected source has explicit SDT_* or AUDIT_* calls. Native symbol
and relocation-record comparisons preserve hook registrations. Common MAC
audit/tracing and live bind/privilege behavior need runtime review; no policy
module was loaded for this build qualification.

### mac_do (2026-10-28)

Configuration and rule__grant SDT probes are retained with byte-matching
provider/probe/argument/tracepoint sections and relocation listings. Registered
hooks include init/destroy, credential setcred enter/check/exit and privilege
grant. Artifact parity does not establish credential authorization or audit
behavior. Live grants/denials, jail interaction and probe firing remain open.
Evidence: bazel-mac-do-20261028/qualification under /usr/obj/usr/src.

### mac_abac (2026-10-28)

Native ABAC preserves all provider/probe/argument/tracepoint section bytes
and relocation listings against Make, including rule evaluation, grant/deny,
rule-management and label/extattr probes. Existing policy source remains
unchanged. Live probe firing, rule decisions and audit-record semantics have
not been tested by the build comparison. Evidence: bazel-abac-20261028/qualification
under /usr/obj/usr/src.

### Veriexec fingerprint modules (2026-10-28)

The four native SHA registration modules preserve their original source and
crypto implementations. They contain no SDT probes or direct audit calls.
Core Veriexec already defines fingerprint status/start/done probes in
veriexec_metadata.c and capimage verification probes in veriexec_capimage.c;
these core sources are not qualified by the fingerprint module builds.
Review live registration/unregistration, verification failures and audit
coverage when converting and testing the core module. Do not add per-block
crypto probes merely to increase instrumentation counts. No live module
load, verification decision or probe firing is claimed here.

### Core Veriexec native build (2026-10-28)

All five core SDT definitions (fingerprint status/start/done and capimage
verify start/done) retain Make-identical provider/probe/argument/tracepoint
sections in both diagnostic compiler settings. The lookup paths retain their
AUDITVNODE1 flags. Artifact comparison does not establish live audit events or
probe firing. Registration, invalid signatures, vnode replacement/cache
invalidation, key changes and concurrent verification still need runtime
qualification with the completed kernel. VERIFIED_EXEC_DEBUG currently has
no source consumer; toggling its preserved build setting does not change
runtime behavior or observability.

### Capability accounting, identity and coalition (2026-10-28)

Accounting's two SDT definitions and coalition's twenty-two definitions retain
Make-identical provider/probe/argument/tracepoint sections. Identity currently
has no SDT definitions or direct audit calls. Track identity operation grants,
denials and credential changes for an observability review; do not count
matching absent sections as probe coverage. Accounting and coalition runtime
limits, cleanup/races, deny reporting and audit delivery remain untested by
these artifact comparisons. No instrumentation or policy source was changed.

### Capability node and channel modules (2026-10-28)

Node's call__done/deny probes and channel's create/forward/handler__done/state
probes retain Make-identical SDT sections. The channel-create syscall registers
sy_auevent=AUE_NULL in existing code. Record that as an audit coverage question
for syscall creation/denial and related descriptor operations; preserving its
build does not establish audit coverage. No audit event or SDT policy was
changed during conversion. Live probe firing, syscall/module registration,
authorization and descriptor lifecycle/concurrency remain unqualified.

### Capability isolation, mount and system (2026-10-28)

Preserved all twelve isolation probes, two mount probes and three system
probes; their SDT section bytes match Make. The system policy registers
system_check_auditon and system_check_auditctl hooks. These constrain audit
control operations; their presence does not prove audit record generation
or delivery for every capability action. Live allow/deny decisions, probe
firing, audit control behavior and jail/mount/network lifecycle still need
runtime tests. No security or instrumentation behavior was altered here.

### Core capability and capprotect (2026-10-28)

Core source inventory retains 33 core, five device and four label SDT
definitions (42 total); the kern source uses the provider without defining
additional probes. Capprotect retains three definitions. All SDT sections
match Make after export processing. Service/mint/reply/revoke, descriptor
transfer, label transitions, protected operations and failure-path probe
delivery still need runtime qualification, including races and resource
measurements. Process/authority built-ins remain a separate kernel review;
module artifact parity does not establish their audit/probe coverage.

### Capability process and authority built-ins (2026-10-28)

Neither source currently defines SDT probes. Review process-context creation,
inheritance/teardown and authority token creation/revocation/expiry for useful
probe and audit coverage during runtime qualification. Object-level parity
preserves current behavior; it does not prove observability or enforcement.
No probes, callbacks or audit behavior were changed during conversion.

### MAC framework control group (2026-10-28)

The seventeen new built-in object comparisons include all allocated SDT
sections and their relocation records. Existing audit-control policy checks
and MAC_CHECK_PROBE definitions remain in the source. mac_kdb has no direct
probe definitions in this group; review debugger/policy observability in the
context of its existing call paths. Live MAC dispatch, policy registration,
lock context, rejection/error paths and audit event delivery remain open.
The four network/VFS groups are not covered by this object qualification.

### MAC network and VFS framework objects (2026-10-28)

mac_net, mac_inet, mac_inet6 and mac_vfs retain their allocated SDT sections
and relocation records byte-for-byte relative to Make. The complete 21-source
GENERIC framework inventory now has native object comparison evidence.
Network packet/label lifecycle, VFS operations, mapping/revocation paths,
policy registration/dispatch and live audit/probe behavior still require a
linked test kernel. Existing probes were preserved, not expanded.

### GENERIC audit kernel object group (2026-10-28)

All fourteen selected sources retain their allocated data and runtime
relocations; audit_pipe.c retains seven auditpipe probes (open, close, submit,
append, drop, ioctl, read). Matching compiled audit code is not evidence of
live event delivery or completeness of event selection. Qualify pipe/trail
output, selection, queue limits/drop, rotation, storage failure and MAC
interaction on a completed test kernel. The conditional audit_dtrace.c
DTAUDIT/DTRACEALL build and dynamic audit provider remain outstanding.

### MAC test modules (2026-10-28)

mac_test and mac_test_hooks contain no direct SDT definitions. Their existing
sysctl counters/controls and assertions are test instrumentation, preserved
by native artifact parity. mac_test_hooks exposes per-hook invocation
counters and denial controls. Later runtime tests must demonstrate counter
increments and the requested denials on the actual linked test kernel;
compilation does not establish hook invocation, race safety or audit delivery.

### openES module (2026-10-28)

All compiled SDT sections match Make; oes_event.c contains nine direct probe
definitions. The existing authorization-denial AUDIT_ARG_TEXT annotation in
oes_mac.c and process audit identity capture in oes_client.c are preserved.
Neither compiled parity nor these call sites establish actual event/audit
delivery. Runtime qualification must exercise allow/deny, client disconnect,
timeout modes, queue/drop pressure and cache invalidation with ABAC enabled.
No probes, audit behavior or security policy were changed in this conversion.

### Built-in ABAC and openES variants (2026-10-28)

The twenty built-in objects preserve all allocated SDT sections and runtime
relocations relative to their maintained kernel Make recipes. This extends
artifact evidence beyond the earlier loadable module variants, without
claiming live policy interaction. Label/credential transitions, rule changes,
openES client failure/timeout, cache invalidation, hook ordering and audit
output must still be exercised on a linked test kernel. No instrumentation
or enforcement behavior was changed.

### Complete GENERIC capability built-ins (2026-10-28)

All fifteen selected capability sources now have native built-in object
comparisons, preserving allocated probe sections and runtime relocations.
This extends earlier module evidence and retains the recorded identity,
process/authority and channel-create audit questions. Live kernel dispatch,
service/module coexistence, credential transitions, descriptor lifecycle,
revocation/timeout races and audit/probe delivery remain unqualified. No
instrumentation or security source behavior was changed.

### Veriexec/parser/SHA2 built-in variants (2026-10-28)

Native object comparisons preserve the core verification probes and all
allocated runtime sections relative to Make. The parser contains no direct
SDT or audit call sites; review malformed input, load/reload and acceptance/
rejection diagnostics during runtime qualification. Cryptographic primitives
need functional vectors and integration checks, not per-block probes added
solely for coverage counts. Live trust/key changes and verification/cache
behavior remain open. No instrumentation or policy source changed.

### libkern common support routines (2026-10-28)

The forty-eight converted support objects match Make code/data and runtime
relocations. Avoid adding probes to each hot string/memory/crypto helper for
coverage counts; test behavior through vectors and instrument meaningful
call sites where needed. Timing-sensitive helpers still need appropriate
functional/performance review beyond artifact parity. Random-provider and
x86 CRC implementations remain outside this object group.

### Remaining GENERIC libkern objects (2026-10-28)

arc4random and x86 CRC object code/CTF/relocations match Make within the
complete fifty-object aggregate. Live entropy initialization/reseeding,
random-provider behavior and CPU dispatch/CRC vectors still need execution
tests. Do not infer entropy quality or instruction compatibility from a
successful compile. No runtime source or instrumentation policy changed.

### devfs kernel object group (2026-10-28)

The five native objects preserve Make's code/data and runtime relocations,
including existing MAC vnode association, relabel/update and symlink hooks.
Do not infer live hook invocation from artifact parity. Runtime qualification
must cover node lifecycle, devfs rules, jailed views, device I/O and label
propagation; assess audit/probe coverage along those paths. No instrumentation,
filesystem policy or source behavior changed in this build conversion.

### tmpfs and pseudofs built-in variants (2026-10-28)

Native built-in object comparisons preserve all allocated sections and runtime
relocations against Make, extending the earlier module artifact evidence.
Live VFS/MAC/audit integration, vnode cache lifetimes, concurrent teardown and
memory-pressure behavior still need a linked test kernel. Review tracing at
those operations without interpreting build parity as executed hook coverage.
No filesystem or instrumentation source behavior changed.

### System V IPC kernel group (2026-10-28)

Native objects preserve existing SDT sections and runtime relocations,
including message wait/wake and shared-memory lifecycle probes, plus existing
AUDIT_ARG_SVIPC call sites. Live delivery is not established by compilation.
Runtime coverage must include success/denial, blocking interruption, resource
limits, IPC removal, jail isolation and semaphore undo on process exit. No
IPC policy, instrumentation or runtime source changed.

### Shared memory and synchronization built-ins (2026-10-28)

Native objects preserve allocated sections and runtime relocations against
Make, retaining configured HWPMC/KTRACE and existing lock instrumentation.
This does not demonstrate lock ordering, contention/wakeup behavior, audit
output or shared-memory lifecycle. The open ZFS/filedesc WITNESS report
remains undiagnosed. Exercise lock stress, waiter interruption, shared-memory
mapping/truncation/removal and MAC checks on a completed test kernel; measure
resource usage and latency rather than inferring performance from compilation.

### Sleepqueue and turnstile objects (2026-10-28)

Native objects retain configured instrumentation and allocated runtime sections
relative to Make, with profiling/stack/scheduler option headers compared byte
for byte. Runtime wait/wake, signal interruption, priority propagation and
contention measurement remain required; object parity cannot diagnose the
open lock-order report or establish latency. No probe or synchronization
source behavior changed during conversion.

### Deferred work kernel objects (2026-10-28)

Preserved seven taskqueue, eight group-taskqueue and four epoch probe
definitions; allocated SDT sections and runtime relocations match Make.
Runtime checks must cover enqueue/run/cancel/drain and epoch callbacks under
concurrency and teardown, along with real probe delivery and resource usage.
No source instrumentation or scheduling/reclamation behavior changed.

### Timer and callout objects (2026-10-28)

Native objects preserve configured instrumentation, allocated data and runtime
relocations relative to Make. Live clock selection/adjustment, callout callback
lifecycle and timer delivery still need tests; collect timing and contention
measurements under load. Object parity does not establish clock accuracy or
latency. No source timing or instrumentation behavior was altered.

### Kqueue built-in object (2026-10-28)

`sys/kern/kern_event.c` has 16 SDT probe definitions covering queue creation,
close, registration, attachment/drop, process attachment, scan/wait/copyout
and drain/detach. Native GENERIC output matches Make allocated sections and
runtime relocations, including probe metadata; raw CTF and symbols also
match. Evidence: `/usr/obj/usr/src/bazel-events-kernel-20261028/qualification`.
No source instrumentation was changed. Live probe firing, event semantics
and audit coverage remain runtime/integration qualification; compilation
parity alone does not establish those properties.

### Pipe/socket built-in objects (2026-10-28)

sys_pipe.c, uipc_socket.c and uipc_sockbuf.c contain respectively 17, 15 and
2 SDT probe definitions. Native GENERIC objects match Make symbols, raw CTF,
allocated sections and runtime relocations, including SDT metadata. Evidence:
`/usr/obj/usr/src/bazel-sockets-kernel-20261028/qualification`. Existing MAC
calls remain unchanged; live enforcement and probe firing are unqualified.
Audit coverage across socket syscalls and descriptor passing requires the
syscall-layer/integration review; object parity does not establish coverage.

### UNIX-domain sockets and socket syscalls (2026-10-28)

uipc_usrreq.c has 20 SDT probe definitions, including SCM_RIGHTS transfer,
transfer denial/consumption, local-socket lifecycle and garbage collection.
uipc_syscalls.c has existing AUDIT_ARG_SOCKET/FD/SOCKADDR calls and MAC checks
for create/bind/listen/accept/connect/send/receive/setsockopt. It has no local
SDT_PROBE_DEFINE declarations; lower socket layers carry probes. No missing
probe requirement is inferred solely from that absence.

Both native GENERIC objects match Make symbols, raw CTF, allocated sections
and runtime relocations, including existing instrumentation. Evidence:
`/usr/obj/usr/src/bazel-unix-sockets-kernel-20261028/qualification`.
Live descriptor-transfer denials, audit records, probes and policy outcomes
remain to be exercised; source/object inspection is not runtime proof.

### Descriptor management and general I/O (2026-10-28)

kern_descrip.c contains ten SDT probe definitions for advisory locking,
descriptor install/dup/close, fork inheritance and exec/fork flag enforcement
and consumption. sys_generic.c has audit arguments and MAC ioctl checks,
but no local SDT_PROBE_DEFINE declarations. Both native GENERIC objects match
Make symbols, raw CTF, allocated sections and runtime relocations. Evidence:
`/usr/obj/usr/src/bazel-descriptor-io-kernel-20261028/qualification`.

Source-review follow-ups (not changed by this build conversion):
- kern_fcntl currently calls AUDIT_ARG_FD(cmd), followed by AUDIT_ARG_CMD(cmd),
  despite having a separate fd parameter. Review descriptor attribution and
  exercise emitted audit records before claiming correct fcntl audit coverage.
- kern_dup retains an XXXRW comment for recording the destination descriptor
  with AUDIT_ARG_FD2. Review against current mode/flags semantics and audit
  event encoding; do not mechanically activate the historical comment.
- The recorded filedesc/ZFS lock-order reversal remains open. Compilation
  parity does not establish safe close/kqueue/vnode locking under contention.

Live probe firing, audit records and policy enforcement remain unqualified.

### Capsicum and process descriptors (2026-10-28)

sys_capability.c contains 36 SDT probe definitions; sys_procdesc.c contains
four. Existing instrumentation covers rights/mode/transfer operations and
process-descriptor open/transfer; both sources have audit argument calls.
Native GENERIC objects match Make symbols, raw CTF, allocated sections and
runtime relocations, including probe metadata. Evidence:
`/usr/obj/usr/src/bazel-capsicum-procdesc-kernel-20261028/qualification`.
No source instrumentation or policy checks were changed. Live rights denial,
transfer, process lifecycle, audit output and probe firing remain unqualified.

### Fork and exit handling (2026-10-28)

kern_fork.c defines the proc:create SDT probe; kern_exit.c defines proc:exit
and two proclife exit-status/reap probes. Existing KDTRACE_HOOKS paths and
audit argument calls remain unchanged. Native GENERIC objects match Make
symbols, raw CTF, allocated sections and runtime relocations, including probe
metadata. Evidence:
`/usr/obj/usr/src/bazel-process-lifecycle-kernel-20261028/qualification`.

Follow-up: kern_exit.c retains comments questioning the wait idtype/id audit
arguments; consecutive AUDIT_ARG_VALUE(idtype) and AUDIT_ARG_VALUE(options)
also merit checking against actual audit event encoding. Review emitted
records for each wait identifier type before claiming coverage. No audit
semantics were changed in this build conversion. Live process probes, audit
records, inheritance and teardown races remain unqualified.

### Signals and credentials (2026-10-28)

kern_sig.c defines proc signal-send/clear/discard probes; kern_prot.c defines
credential UID/GID and setid-exec probes. Existing audit arguments record
signal and credential operations. Native GENERIC objects match Make symbols,
raw CTF, allocated sections and runtime relocations, preserving existing
instrumentation. Evidence:
`/usr/obj/usr/src/bazel-signal-credentials-kernel-20261028/qualification`.
No policy or instrumentation source was changed. Live signal-denial behavior,
credential transitions, MAC decisions, audit records and probe firing remain
unqualified; compile parity alone does not establish end-to-end coverage.

### Executable loading (2026-10-28)

kern_exec.c defines proc exec/exec-failure/exec-success SDT probes, includes
KDTRACE/HWPMC/HWT hooks and records argv/environment/vnode/fd audit arguments.
Native GENERIC output matches Make symbols, raw CTF, allocated sections and
runtime relocations, including instrumentation. Evidence:
`/usr/obj/usr/src/bazel-exec-kernel-20261028/qualification`.
Generated hook options match Make; no instrumentation was disabled or runtime
source changed. Live successful/failed exec, tracing hooks, audit records and
policy enforcement remain unqualified.

### Thread management (2026-10-28)

kern_thread.c defines proc:lwp-exit; kern_thr.c has signal/process audit
arguments and hardware tracing/performance-counter hook paths. Native GENERIC
objects match Make symbols, raw CTF, allocated sections and runtime
relocations. All generated tracing/WITNESS options match Make. Evidence:
`/usr/obj/usr/src/bazel-threads-kernel-20261028/qualification`.
No hooks were disabled and no runtime source changed. Thread lifecycle,
audit records, hook firing and contention remain runtime qualification;
absence of local SDT definitions in kern_thr.c alone is not a coverage verdict.

### User-mutex synchronization (2026-10-28)

kern_umtx.c defines four SDT probes for wake, sleep-start, sleep-done and
priority-inheritance ownership. Native GENERIC output matches Make symbols,
raw CTF, allocated sections and runtime relocations, including probe metadata.
Evidence: `/usr/obj/usr/src/bazel-umtx-kernel-20261028/qualification`.
No source instrumentation changed. No AUDIT_ARG calls were found locally;
that alone does not establish a missing audit requirement for synchronization
operations. Live contention, ownership transitions, probes and MAC outcomes
remain unqualified.

### Resource limits and process accounting (2026-10-28)

kern_resource.c defines four procresource nice/limit start/done probes;
kern_acct.c defines acct:config and retains mac_system_check_acct calls.
Native GENERIC objects match Make symbols, raw CTF, allocated sections and
runtime relocations, including probe metadata. Evidence:
`/usr/obj/usr/src/bazel-resource-accounting-kernel-20261028/qualification`.
No runtime source changed. No local AUDIT_ARG calls were found in either
source; review syscall event mapping and emitted argument records for
setrlimit/setpriority/acct before claiming complete audit coverage. Local
absence alone is not proof that syscall auditing is absent. Live probes,
accounting records and permission enforcement remain unqualified.

### Privilege checks, login classes and identity (2026-10-28)

kern_priv.c defines three privilege success/error/credential-error probes;
its MAC integration remains unchanged. kern_loginclass.c and kern_mib.c have
no local SDT_PROBE_DEFINE or AUDIT_ARG calls. Review login-class transition
observability with syscall event mapping and resource accounting before
claiming complete coverage; local absence alone is not an auditing verdict.
All three native GENERIC objects match Make symbols, raw CTF, allocated
sections and runtime relocations. Evidence:
`/usr/obj/usr/src/bazel-identity-privilege-kernel-20261028/qualification`.
Live policy decisions, audit records and probe firing remain unqualified.

### RACCT and RCTL (2026-10-28)

kern_racct.c defines accounting/lifecycle/throttle probes; kern_rctl.c defines
three enforcement probes for deny, signal and throttle. Native GENERIC objects
match Make symbols, raw CTF, allocated sections and runtime relocations.
Evidence: `/usr/obj/usr/src/bazel-resource-control-kernel-r2-20261028/qualification`.
No instrumentation source changed. No local AUDIT_ARG calls were found;
review rule-management syscall audit mapping and emitted records before
claiming administrative-operation coverage. Live resource enforcement,
accounting accuracy and probe firing remain unqualified.

### CPU affinity and scheduling helpers (2026-10-28)

kern_cpuset.c defines affinity set-start/set-done probes. kern_switch.c and
ksched.c have no local SDT_PROBE_DEFINE or AUDIT_ARG calls; scheduler-level
instrumentation requires separate sched_ule review. Native GENERIC objects
match Make symbols, raw CTF, allocated sections and runtime relocations.
Evidence: `/usr/obj/usr/src/bazel-affinity-scheduling-kernel-20261028/qualification`.
No instrumentation source changed. Review administrative affinity/scheduling
syscall audit mapping and records before claiming coverage. Live probes,
permission decisions and scheduling behavior remain unqualified.

### ULE scheduler (2026-10-28)

sched_ule.c calls shared sched probes for load, priority changes/lending,
on/off/remain-CPU, surrender and enqueue/dequeue, and retains HWPMC/HWT and
KDTRACE hook paths. Absence of local SDT_PROBE_DEFINE declarations does not
mean these calls lack instrumentation. Native GENERIC output matches Make
symbols, raw CTF, allocated sections and runtime relocations. Evidence:
`/usr/obj/usr/src/bazel-ule-kernel-20261028/qualification`.
All generated hook/scheduler option headers match Make. No runtime source
changed. Shared provider linkage and live firing, context-switch hooks and
scheduler behavior remain linked-kernel qualification.

### Synchronization and SMP coordination (2026-10-28)

kern_synch.c defines the sched:preempt probe and has KTR sleep/switch call sites.
subr_smp.c has KTR signal-forwarding and CPU stop/restart call sites. Native
GENERIC output matches Make symbols, raw CTF, allocated sections and runtime
relocations. Evidence:
`/usr/obj/usr/src/bazel-synch-smp-kernel-20261028/qualification`.
No instrumentation source changed. This qualifies only the selected GENERIC
configuration, not arbitrary KTR configurations. Live probes, cross-CPU
coordination and sleep/wakeup behavior remain unqualified.

### Sysctl handling (2026-10-28)

kern_sysctl.c defines the sysctl:write probe and retains MAC/Capsicum checks.
Native GENERIC output matches Make symbols, raw CTF, allocated sections and
runtime relocations, including probe metadata. Evidence:
`/usr/obj/usr/src/bazel-sysctl-kernel-20261028/qualification`.
No instrumentation source changed. No local AUDIT_ARG calls were found;
review sysctl syscall event mapping and emitted records before claiming
administrative-write audit coverage. Live permissions, probe firing and
concurrent sysctl lifecycle behavior remain unqualified.

### Kernel environment and event handlers (2026-10-28)

kern_environment.c defines kenv set/unset probes and retains MAC checks.
subr_eventhandler.c has KTR_EVH list/item lifecycle call sites. Native GENERIC
objects match Make symbols, raw CTF, allocated sections and runtime
relocations. Evidence:
`/usr/obj/usr/src/bazel-environment-events-kernel-20261028/qualification`.
No instrumentation source changed; arbitrary KTR variants were not tested.
Review kenv syscall audit mapping and emitted records before claiming
administrative-write coverage. Live probes, permissions and handler lifecycle
concurrency remain unqualified.

### Kernel module/linker management (2026-10-28)

kern_linker.c defines load-deny/load/unload probes and retains MAC and hardware
tracing/performance-counter paths. kern_module.c has no local SDT_PROBE_DEFINE
or AUDIT_ARG calls. Native GENERIC objects match Make symbols, raw CTF,
allocated sections and runtime relocations. Evidence:
`/usr/obj/usr/src/bazel-module-linker-kernel-20261028/qualification`.
No source instrumentation changed. Review module syscall audit mapping and
emitted records before claiming administrative coverage. Live registration,
load/unload, policy decisions and probe firing remain unqualified; no host
module loading was performed.

### Kernel ELF loader backends (2026-10-28)

link_elf.c and link_elf_obj.c retain mac_kld_check_load calls. No local SDT
probe or AUDIT_ARG calls were found; the previously reviewed kern_linker layer
provides load/deny/unload probes. Native GENERIC objects match Make symbols,
raw CTF, allocated sections and runtime relocations. Evidence:
`/usr/obj/usr/src/bazel-elf-loaders-kernel-20261028/qualification`.
No instrumentation source changed. Live backend errors, caller-level probes,
audit coverage and policy denial remain unqualified; no host modules loaded.

### Kernel object dispatch and preload metadata (2026-10-28)

subr_kobj.c and subr_module.c have no local SDT/AUDIT call sites. Object lookup
statistics are conditional on KOBJ_STATS; that variant was not qualified.
Absence of probes does not itself establish an instrumentation requirement
for internal method lookup or preload metadata. Native GENERIC objects match
Make symbols, raw CTF, allocated sections and runtime relocations. Evidence:
`/usr/obj/usr/src/bazel-kobj-preload-kernel-20261028/qualification`.
No runtime source changed. Live dispatch and boot preload behavior remain
unqualified.

### Kernel startup (2026-10-28)

init_main.c retains BOOTTRACE SYSINIT/startup call sites and KDTRACE_HOOKS
initialization paths. Native GENERIC output matches Make symbols, raw CTF,
allocated sections and runtime relocations. Evidence:
`/usr/obj/usr/src/bazel-init-kernel-20261028/qualification`.
No startup or instrumentation source changed. This is compile evidence only;
boot trace collection, SYSINIT ordering and PID 1 operation remain unqualified.

### Clock handling (2026-10-28)

kern_clock.c defines/calls sched:tick; kern_clocksource.c has KTR clock-event,
interrupt and idle/active call sites. Native GENERIC objects match Make symbols,
raw CTF, allocated sections and runtime relocations. Evidence:
`/usr/obj/usr/src/bazel-clocks-kernel-20261028/qualification`.
No tracing source changed. Arbitrary KTR configurations and live tick/probe
firing, clock accuracy and interrupt overhead remain unqualified.

### Event timers and timer descriptors (2026-10-28)

sys_timerfd.c defines 14 SDT probes for allocation, configuration, expiration,
read/wait and close; creation records clock/flags audit arguments. kern_et.c
has no local SDT/AUDIT calls. Native GENERIC objects match Make symbols, raw
CTF, allocated sections and runtime relocations. Evidence:
`/usr/obj/usr/src/bazel-event-timers-kernel-20261028/qualification`.
No instrumentation source changed. Live timer delivery, audit records and
probe firing remain unqualified; creation arguments alone do not establish
complete audit coverage of timer operations.

### Eventfd and inotify (2026-10-28)

sys_eventfd.c defines 14 SDT probes and records creation flags for audit;
vfs_inotify.c defines five probes covering wait, watch add/remove and queueing.
Native GENERIC objects match Make symbols, raw CTF, allocated sections and
runtime relocations. Evidence:
`/usr/obj/usr/src/bazel-notifications-kernel-20261028/qualification`.
No instrumentation source changed. Inotify audit mapping and records require
review before claiming coverage; local probes alone are not audit records.
Live delivery, permissions, probe firing and lifecycle races remain unqualified.

### Kernel threads and POSIX scheduling (2026-10-28)

kern_kthread.c retains TSTHREAD timestamp logging; p1003_1b.c retains scheduling
policy privilege checks. No local SDT/AUDIT calls were found in these sources
or posix4_mib.c. Review scheduling syscall audit mapping and records before
claiming coverage; lower scheduler layers provide separate probes. Native
GENERIC objects match Make symbols, raw CTF, allocated sections and runtime
relocations. Evidence:
`/usr/obj/usr/src/bazel-kthread-posix-kernel-20261028/qualification`.
No runtime source changed. Live thread lifecycle, policy decisions and logging
remain unqualified.

### Getrandom and UUID generation (2026-10-28)

sys_getrandom.c and kern_uuid.c have no local SDT/AUDIT calls. Review syscall
mapping and provider-level observability before deciding whether additional
instrumentation is needed; randomness payloads should not be logged. Native
GENERIC objects match Make symbols, raw CTF, allocated sections and runtime
relocations. Evidence:
`/usr/obj/usr/src/bazel-random-uuid-kernel-20261028/qualification`.
No runtime source changed. Entropy quality/provider behavior and live syscall
semantics are not established by compilation parity.

### Kernel logging and message buffers (2026-10-28)

subr_log.c and subr_msgbuf.c have no local SDT/AUDIT calls. They implement
logging transport/storage, so absent probes do not establish missing audit
coverage. Native GENERIC objects match Make symbols, raw CTF, allocated
sections and runtime relocations. Evidence:
`/usr/obj/usr/src/bazel-logging-kernel-20261028/qualification`.
No source instrumentation changed. End-to-end delivery to normal logging
services, buffer wraparound and reader lifecycle remain unqualified.

### Kernel formatted output and sbuf (2026-10-28)

subr_prf.c and subr_sbuf.c have no local SDT/AUDIT calls. These formatting
primitives underpin logging; their lack of probes alone is not a coverage
failure. Native GENERIC objects match Make symbols, raw CTF, allocated
sections and runtime relocations. Evidence:
`/usr/obj/usr/src/bazel-formatted-output-kernel-20261028/qualification`.
No runtime source changed. Console delivery, sbuf drain/error handling and
concurrent logging remain unqualified.

### UIO helpers and range locking (2026-10-28)

subr_uio.c and kern_rangelock.c have no local SDT/AUDIT call sites. Review
higher-level I/O observability and contention measurements before deciding
whether low-level probes are needed. Native GENERIC objects match Make symbols,
raw CTF, allocated sections and runtime relocations. Evidence:
`/usr/obj/usr/src/bazel-uio-rangelock-kernel-20261028/qualification`.
No runtime source changed. Copy-fault handling, contention and filesystem
performance remain unqualified.

### SMR and pctrie helpers (2026-10-28)

subr_smr.c and subr_pctrie.c have no local SDT/AUDIT call sites. Review existing
counters/debugger facilities and reclamation/lookup measurements before
adding low-level instrumentation. Native GENERIC objects match Make symbols,
raw CTF, allocated sections and runtime relocations. Evidence:
`/usr/obj/usr/src/bazel-smr-pctrie-kernel-20261028/qualification`.
No runtime source changed. Concurrency, reclamation and resource behavior
remain unqualified.

### Counters and blist (2026-10-28)

Neither source has local SDT/AUDIT calls. Counters themselves support system
observability; internal allocator operations do not automatically need audit
records. Native GENERIC objects match Make symbols, raw CTF, allocated sections
and runtime relocations after correcting the machine-header __FILE__ mapping.
Evidence: `/usr/obj/usr/src/bazel-counter-blist-kernel-r2-20261028/qualification`.
Initial diagnostic-string/relocation mismatch is retained in the initial run.
Concurrent counter and allocator behavior remain unqualified.

### Hash tables and identifier allocation (2026-10-28)

subr_hash.c and subr_unit.c have no local SDT/AUDIT call sites. Internal
allocation/lookup primitives do not automatically require audit records;
review caller-level observability and contention measurements as needed.
Native GENERIC objects match Make symbols, raw CTF, allocated sections and
runtime relocations. Evidence:
`/usr/obj/usr/src/bazel-hash-unit-kernel-20261028/qualification`.
No runtime source changed. Concurrent lookup and identifier lifetime behavior
remain unqualified.

### ACL helpers and VFS ACL entry points (2026-10-28)

vfs_acl.c defines six probes for get/check/set/remove and has type/vnode/fd
audit arguments. subr_acl_nfs4.c has no local SDT/AUDIT calls; higher VFS
layers provide instrumentation. Native GENERIC objects match Make symbols,
raw CTF, allocated sections and runtime relocations. Evidence:
`/usr/obj/usr/src/bazel-acl-kernel-20261028/qualification`.
No runtime source changed. Live ACL/MAC decisions, inheritance, audit records
and probe firing remain unqualified. The unselected ufs_acl/POSIX.1e variant
is not covered by this evidence.

### VFS extended attributes (2026-10-28)

vfs_extattr.c defines six get/list/set/remove probes and records command,
namespace, attribute-name and descriptor audit arguments. Native GENERIC
output matches Make symbols, raw CTF, allocated sections and runtime
relocations. Evidence:
`/usr/obj/usr/src/bazel-extattr-kernel-20261028/qualification`.
No runtime source changed. Live namespace/MAC decisions, audit records,
filesystem persistence and probe firing remain unqualified.

### VFS pathname lookup (2026-10-28)

vfs_lookup.c defines lookup entry/return probes and records directory-fd,
user-path and vnode audit arguments. Native GENERIC output matches Make
symbols, raw CTF, allocated sections and runtime relocations. Evidence:
`/usr/obj/usr/src/bazel-lookup-kernel-20261028/qualification`.
No runtime source changed. Live path resolution, security boundaries, audit
records and probe firing remain unqualified.

### VFS name cache (2026-10-28)

vfs_cache.c has 23 SDT probe definitions. Native GENERIC output matches Make
symbols, raw CTF, allocated sections and runtime relocations, preserving probe
metadata. Evidence:
`/usr/obj/usr/src/bazel-namecache-kernel-20261028/qualification`.
No runtime source changed. No local AUDIT_ARG calls were found; assess cached
lookup auditing with the surrounding namei/syscall paths rather than inferring
coverage from includes. Live probes, cache invalidation, permissions and
concurrent filesystem behavior remain unqualified.

### VFS vnode operations (2026-10-28)

vfs_vnops.c retains seven AUDIT_ARG_VNODE1 sites and conditional HWPMC/HWT
mmap hooks. No local SDT probe definitions were found; vnode interface probes
are generated separately and need end-to-end coverage with their callers.
Native GENERIC output matches Make symbols, raw CTF, allocated sections and
runtime relocations. Evidence:
`/usr/obj/usr/src/bazel-vnops-kernel-r4-20261028/qualification`.
No runtime source changed. Actual audit records, mmap hook delivery and
filesystem behavior remain unqualified.

### VFS defaults, hashing and initialization (2026-10-28)

No local SDT definitions or AUDIT_ARG calls were found in vfs_default.c,
vfs_hash.c or vfs_init.c. Generated vnode interface probes and surrounding
syscall audit paths must be assessed together; absence of local calls does
not establish missing coverage. Native GENERIC output matches Make symbols,
raw CTF, allocated sections and runtime relocations. Evidence:
`/usr/obj/usr/src/bazel-vfs-defaults-kernel-20261028/qualification`.
No runtime source changed. Live probe/audit coverage, fallback dispatch and
concurrent vnode lifecycle behavior remain unqualified.

### VFS mount and root mount (2026-10-28)

vfs_mount.c retains four mount SDT probe definitions and audit calls for flags,
filesystem type and filesystem identifier. vfs_mountroot.c has no local SDT
or AUDIT_ARG calls; early boot coverage must be assessed in its boot context.
Native GENERIC output matches Make symbols, raw CTF, allocated sections and
runtime relocations. Evidence:
`/usr/obj/usr/src/bazel-mount-kernel-20261028/qualification`.
No runtime source changed. Probe delivery, audit records, mount authorization,
root discovery and concurrent unmount remain unqualified. The recorded
ZFS/filedesc WITNESS issue remains open and is not resolved by object parity.

### VFS system calls (2026-10-28)

vfs_syscalls.c retains four SDT probe definitions (copy range start/done,
chflags and chroot) and its existing AUDIT_ARG calls for descriptors, vnodes,
flags, ownership, modes and other syscall arguments. Native GENERIC output
matches Make symbols, raw CTF, allocated sections and runtime relocations.
Evidence: `/usr/obj/usr/src/bazel-vfs-syscalls-kernel-20261028/qualification`.
No runtime source changed. This does not prove complete audit argument coverage
or live probe firing; syscall records, authorization and error paths need
linked-kernel tests.

### VFS vnode lifecycle (2026-10-28)

vfs_subr.c retains four SDT probe definitions for syncer start/done and detach
start/done. No local AUDIT_ARG calls were found; audit coverage must be assessed
at the surrounding syscall layer. Native GENERIC output matches Make symbols,
raw CTF, allocated sections and runtime relocations. Evidence:
`/usr/obj/usr/src/bazel-vfs-lifecycle-kernel-20261028/qualification`.
No runtime source changed. Live probes, vnode reclamation, syncer behavior and
concurrent lifecycle operations remain unqualified.

### Buffered and clustered VFS I/O (2026-10-28)

vfs_bio.c retains nine buffer-cache SDT probe definitions for reclamation,
space waits, flushes, write waits and I/O completion. No local SDT definitions
were found in vfs_cluster.c and neither source has local AUDIT_ARG calls;
assess surrounding vnode/syscall coverage before proposing additional probes.
Native GENERIC output matches Make symbols, raw CTF, allocated sections and
runtime relocations. Evidence:
`/usr/obj/usr/src/bazel-vfs-buffer-io-kernel-20261028/qualification`.
No runtime source changed. Probe delivery, pressure/error paths and CPU,
memory and disk I/O performance remain unqualified.

### Asynchronous VFS I/O (2026-10-28)

vfs_aio.c retains 26 SDT probe definitions spanning submit, queue, scheduling,
completion, cancellation, reaping, limits, process rundown, fsync and list I/O.
No local AUDIT_ARG calls were found; syscall audit integration must be assessed
with event mappings and surrounding entry points. Native GENERIC output
matches Make symbols, raw CTF, allocated sections and runtime relocations.
Evidence: `/usr/obj/usr/src/bazel-vfs-aio-kernel-20261028/qualification`.
No runtime source changed. Probe delivery, asynchronous ordering, cancellation,
resource limits and runtime performance remain unqualified.

### VFS exports (2026-10-28)

vfs_export.c retains eight nfsexport SDT probe definitions covering export
configuration, address lists, default exports, mapped credentials, grants and
lookups. No local AUDIT_ARG calls were found; assess mount syscall audit
records and service-level policy together. Native GENERIC output matches Make
symbols, raw CTF, allocated sections and runtime relocations. Evidence:
`/usr/obj/usr/src/bazel-vfs-export-kernel-r2-20261028/qualification`.
No runtime source changed. Live NFS authorization, mapped identities, probes
and policy update concurrency remain unqualified.

### File locking (2026-10-28)

kern_lockf.c retains seven SDT probe definitions for wait start/done,
cancellation, conflicts, deadlock, grant and wake. No local AUDIT_ARG calls
were found; assess fcntl/flock syscall auditing separately. Native GENERIC
output matches Make symbols, raw CTF, allocated sections and runtime
relocations. Evidence:
`/usr/obj/usr/src/bazel-file-locks-kernel-20261028/qualification`.
No runtime source changed. Live probes, lock contention, deadlock detection,
owner cleanup and lock performance remain unqualified.

### Memory descriptors and scatter/gather lists (2026-10-28)

No local SDT definitions or AUDIT_ARG calls were found in subr_memdesc.c or
subr_sglist.c. These helpers serve lower-level memory and I/O consumers;
assess caller instrumentation before introducing hot-path probes. Native
GENERIC output matches Make symbols, raw CTF, allocated sections and runtime
relocations. Evidence:
`/usr/obj/usr/src/bazel-memory-descriptors-kernel-20261028/qualification`.
No runtime source changed. Driver integration, boundary/error handling and
runtime CPU/memory/I/O performance remain unqualified.

### x86 bus DMA (2026-10-28)

The x86 bounce implementation includes subr_busdma_bounce.c, retaining four
busdma SDT definitions for reserve failure, deferral, readiness and callbacks.
The included source is a declared textual dependency. Native GENERIC output
matches Make symbols, raw CTF, allocated sections and runtime relocations.
Evidence: `/usr/obj/usr/src/bazel-busdma-kernel-20261028/qualification`.
No runtime source changed. Live DMA behavior, probe delivery, callback races,
IOMMU integration and performance remain unqualified.

### Device statistics and resource manager (2026-10-28)

subr_devstat.c retains the io provider start/done probes. No local SDT
or AUDIT_ARG calls were found in subr_rman.c; assess resource consumers and
existing debugger/sysctl visibility before proposing instrumentation.
Native GENERIC output matches Make symbols, raw CTF, allocated sections and
runtime relocations. Evidence:
`/usr/obj/usr/src/bazel-device-resources-kernel-20261028/qualification`.
No runtime source changed. Live I/O probes, accounting accuracy and resource
allocation behavior remain unqualified.

### Disk helpers and range sets (2026-10-28)

No local SDT definitions or AUDIT_ARG calls were found in subr_disk.c or
subr_rangeset.c. Assess GEOM/device/syscall callers for observability before
adding probes to these helpers. Native GENERIC output matches Make symbols,
raw CTF, allocated sections and runtime relocations. Evidence:
`/usr/obj/usr/src/bazel-disk-ranges-kernel-20261028/qualification`.
No runtime source changed. Live disk control, range-boundary/error behavior
and runtime performance remain unqualified.

### Buffer rings and mutex pools (2026-10-28)

No local SDT definitions or AUDIT_ARG calls were found in subr_bufring.c or
kern_mtxpool.c. Assess callers and shared locking instrumentation before
adding hot-path probes. Native GENERIC output matches Make symbols, raw CTF,
allocated sections and runtime relocations. Evidence:
`/usr/obj/usr/src/bazel-buffer-mutex-pools-kernel-20261028/qualification`.
No runtime source changed. Live concurrency, lifetime/error paths and
contention performance remain unqualified.

### Helper hooks and object storage (2026-10-28)

No local SDT definitions or AUDIT_ARG calls were found in kern_hhook.c,
kern_khelp.c or kern_osd.c. These framework callbacks are not themselves
DTrace probes; assess consumers, module lifecycle and jail paths for coverage.
Native GENERIC output matches Make symbols, raw CTF, allocated sections and
runtime relocations. Evidence:
`/usr/obj/usr/src/bazel-helper-hooks-kernel-20261028/qualification`.
No runtime source changed. Live callback/lifetime behavior, teardown races
and performance remain unqualified.

### Device hints and firmware loading (2026-10-28)

subr_firmware.c retains seven SDT probe definitions for load waits, lookup,
module loading and binary loading. No local SDT or AUDIT_ARG calls were found
in subr_hints.c; assess device configuration callers for coverage. Native
GENERIC output matches Make symbols, raw CTF, allocated sections and runtime
relocations. Evidence:
`/usr/obj/usr/src/bazel-hints-firmware-kernel-20261028/qualification`.
No runtime source changed. Live firmware probes, missing-image/privilege
errors, loading concurrency and hardware integration remain unqualified.

### Device-control notifications (2026-10-28)

No local SDT definitions or AUDIT_ARG calls were found in kern_devctl.c.
Assess device-event consumers and bus lifecycle instrumentation together;
event delivery itself does not prove trace or audit coverage. Native GENERIC
output matches Make symbols, raw CTF, allocated sections and runtime
relocations. Evidence:
`/usr/obj/usr/src/bazel-devctl-kernel-20261028/qualification`.
No runtime source changed. Live notifications, reader/wakeup races, privilege
checks and queue-pressure behavior remain unqualified.

### Bus framework (2026-10-28)

subr_bus.c retains four newbus SDT definitions around driver attach/detach
callbacks. Early boot callbacks precede probe enablement, so runtime coverage
must distinguish boot from later device operations. Native GENERIC output
matches Make symbols, raw CTF, allocated sections and runtime relocations.
Evidence: `/usr/obj/usr/src/bazel-bus-kernel-20261028/qualification`.
No runtime source changed. Live driver callbacks, failure paths, suspend/resume,
IOMMU integration and device-management concurrency remain unqualified.

### Device initialization and common DMA (2026-10-28)

No local SDT definitions or AUDIT_ARG calls were found in subr_autoconf.c
or subr_bus_dma.c. Assess deferred initialization diagnostics and driver/
architecture DMA probes together before adding instrumentation. Native GENERIC
output matches Make symbols, raw CTF, allocated sections and runtime
relocations. Evidence:
`/usr/obj/usr/src/bazel-device-init-dma-kernel-20261028/qualification`.
No runtime source changed. Live ordering, DMA mappings, callback/error paths
and performance remain unqualified.

### Physical I/O dispatch (2026-10-28)

No local SDT definitions or AUDIT_ARG calls were found in kern_physio.c.
Assess device/GEOM I/O probes and surrounding read/write audit paths together
before adding instrumentation. Native GENERIC output matches Make symbols,
raw CTF, allocated sections and runtime relocations. Evidence:
`/usr/obj/usr/src/bazel-physio-kernel-20261028/qualification`.
No runtime source changed. Live mapping/transfer/error behavior and runtime
CPU/memory/disk performance remain unqualified.

### Character-device lifecycle (2026-10-28)

No local SDT definitions or AUDIT_ARG calls were found in kern_conf.c.
Assess driver/devfs lifecycle probes and device syscall audit paths together
before proposing instrumentation. Native GENERIC output matches Make symbols,
raw CTF, allocated sections and runtime relocations. Evidence:
`/usr/obj/usr/src/bazel-character-devices-kernel-20261028/qualification`.
No runtime source changed. Live creation/destruction, reference races and
private-data cleanup remain unqualified.

### Clock and FAT timestamp conversion (2026-10-28)

No local SDT definitions or AUDIT_ARG calls were found in subr_clock.c or
subr_fattime.c. Assess clock/filesystem consumers before adding instrumentation
to conversion helpers. Native GENERIC output matches Make symbols, raw CTF,
allocated sections and runtime relocations. Evidence:
`/usr/obj/usr/src/bazel-clock-conversion-kernel-20261028/qualification`.
No runtime source changed. Calendar/range/precision behavior and driver clock
integration remain unqualified; special clock calibration compilation is pending.

### Clock calibration (2026-10-28)

subr_clockcalib.c retains TSENTER/TSEXIT boot timing hooks and existing
calibration diagnostics. No local SDT definitions or AUDIT_ARG calls were
found; early boot timing is the relevant instrumentation context. Native
GENERIC output with the special -O3/MMX/SSE/SSE2 settings matches Make
symbols, raw CTF, allocated sections and runtime relocations. Evidence:
`/usr/obj/usr/src/bazel-clock-calibration-kernel-20261028/qualification`.
No runtime source changed. Actual calibration, clock wrap/failure paths and
boot timing remain unqualified.

### Real-time clock management (2026-10-28)

No local SDT definitions or AUDIT_ARG calls were found in subr_rtc.c.
Assess clock drivers, diagnostics and time-setting syscall audit paths
together before adding instrumentation. Native GENERIC output matches Make
symbols, raw CTF, allocated sections and runtime relocations. Evidence:
`/usr/obj/usr/src/bazel-rtc-kernel-20261028/qualification`.
No runtime source changed. Live hardware clock access, invalid values and
synchronization behavior remain unqualified.

### NTP and feed-forward clock support (2026-10-28)

No local SDT definitions or AUDIT_ARG calls were found in kern_ntptime.c or
kern_ffclock.c. Assess time-setting syscall audit mappings and existing clock
status diagnostics together. Native GENERIC output matches Make symbols, raw
CTF, allocated sections and runtime relocations. Evidence:
`/usr/obj/usr/src/bazel-clock-discipline-kernel-20261028/qualification`.
GENERIC has PPS_SYNC enabled and FFCLOCK disabled; the enabled FFCLOCK branch
is unqualified. No runtime source changed. Live adjustment/privilege paths,
PPS behavior and clock stability remain unqualified.

### CPU idle and memory barriers (2026-10-28)

No local SDT definitions or AUDIT_ARG calls were found in kern_idle.c or
kern_membarrier.c. Assess scheduler/architecture probes and syscall audit
mappings together before adding hot-path instrumentation. Native GENERIC
output matches Make symbols, raw CTF, allocated sections and runtime
relocations. Evidence:
`/usr/obj/usr/src/bazel-idle-membarrier-kernel-20261028/qualification`.
No runtime source changed. Live SMP ordering, idle transitions and runtime
performance remain unqualified.

### CPU frequency and per-CPU storage (2026-10-28)

No local SDT definitions or AUDIT_ARG calls were found in kern_cpu.c or
subr_pcpu.c. Assess frequency driver callbacks, sysctl access and allocator
instrumentation together before adding probes. Native GENERIC output matches
Make symbols, raw CTF, allocated sections and runtime relocations. Evidence:
`/usr/obj/usr/src/bazel-cpu-frequency-storage-kernel-20261028/qualification`.
No runtime source changed. Live frequency transitions, per-CPU lifetime,
concurrency and performance remain unqualified.

### Thread contexts and shared pages (2026-10-28)

No local SDT definitions or AUDIT_ARG calls were found in kern_context.c or
kern_sharedpage.c. Assess syscall/signal and VM instrumentation together
before adding probes. Native GENERIC output matches Make symbols, raw CTF,
allocated sections and runtime relocations. Evidence:
`/usr/obj/usr/src/bazel-context-sharedpage-kernel-20261028/qualification`.
No runtime source changed. Live context restoration, signal masks, user-pointer
errors and shared-page/VDSO behavior remain unqualified.

### Process control (2026-10-28)

kern_procctl.c retains 26 procctl SDT definitions covering commands, denials,
process security controls and reaper operations. No local AUDIT_ARG calls
were found; syscall event/argument audit mappings require separate review.
Native GENERIC output matches Make symbols, raw CTF, allocated sections and
runtime relocations. Evidence:
`/usr/obj/usr/src/bazel-process-control-kernel-20261028/qualification`.
No runtime source changed. Live probes, authorization, inheritance, reaper
races and audit records remain unqualified.

### Process metadata and enumeration (2026-10-28)

kern_proc.c retains the proc SDT provider and KDTRACE_HOOKS lifecycle handling.
No local SDT probe definitions or AUDIT_ARG calls were found; assess proc
provider consumers and syscall/sysctl auditing together. Native output matches
Make symbols, raw CTF, allocated sections and relocations. Evidence:
`/usr/obj/usr/src/bazel-process-metadata-kernel-20261028/qualification`.
Live provider behavior, metadata visibility and lifecycle races remain unqualified.

### beep (2026-10-28)

Native beep preserves the existing source, including capability-mode entry.
This conversion adds no application probes or audit calls. Audio device and
syscall instrumentation must be assessed with the driver stack. Eight safe
argument/error cases match Make; actual playback and capability-mode device
setup remain unqualified. Evidence:
`/usr/obj/usr/src/bazel-beep-20261028/qualification/parity.json`.


### 2026-10-28: bintrans

Native conversion carries bintrans.c, uuencode.c, uudecode.c and qp.c unchanged.
No local SDT/DTrace/AUDIT hooks found in those sources. This does not establish
missing syscall auditing; encoding/decoding uses ordinary file/stdio paths.
No new probes or audit policy added. Direct fixture and alias behavior compares
with Make; ATF startup remains blocked by the recorded capability-rights ABI
assertion, and legacy TAP Bazel runtime integration remains pending.


### 2026-10-28: at

at, panic, parsetime and perm sources contain no local SDT/DTrace/AUDIT hooks;
conversion leaves them unchanged. Scheduling and privilege transitions deserve
an installed-system audit check together with atrun/PAM: early invalid-input
comparisons do not exercise those paths. No inference that syscall audit hooks
are absent, and no new probes or audit policy introduced in this conversion.


### 2026-10-28: atrun

atrun/gloadavg contain no local SDT/DTrace/AUDIT hooks. PAM and login capability
paths stay enabled and link existing native libraries with their configured
DTrace inputs. Runtime source is unchanged. VM checks must cover PAM account
and session handling, credential changes, queued/batch job execution and syslog;
compile/link/manual parity and cache reuse do not qualify those behaviors.


### 2026-10-28: chat and comsat

Neither source has local SDT/DTrace/AUDIT hooks; native conversion preserves
sources unchanged. chat tty/modem exchanges, timeouts and syslog, and comsat
mail notification/terminal writes deserve integration coverage. Early invocation
checks do not exercise them. No claim that syscall auditing is absent; no probe
or audit-policy changes introduced.


### 2026-10-28: c89 and c99

No local SDT/DTrace/AUDIT hooks in either unchanged compiler frontend. Process
exec auditing, where applicable, belongs to the existing exec path; absence of
local hooks does not establish missing syscall audit coverage. Argument and
language-mode qualification uses host cc and does not test live audit events.


### 2026-10-28: killall

Preserves signalall operation-start and operation-done probes via native DTrace
rules. Two probe schemas match Make and both ordinary/is-enabled instruction
sites pass offline validation. Configured-disabled build omits DOF. No live
firing, signal delivery or jail semantics qualified; runtime comparisons only
list signals and show help. No runtime sources or audit policy modified.


### 2026-10-28: lessecho

No local SDT/DTrace/AUDIT hooks in lessecho/version sources. Shared less sources
and configuration remain unchanged. Quoting/error behavior compares with Make;
no new tracing or audit policy is introduced and no live audit check is claimed.


### 2026-10-28: ctlstat

No local SDT/DTrace/AUDIT hooks in unchanged ctlstat source. CTL ioctl and
statistics collection paths need installed-VM coverage, including JSON and
Prometheus modes; early option checks do not exercise those paths. No claim
that syscall auditing is absent and no new probes/audit policy introduced.


### 2026-10-28: finger

No local SDT/DTrace/AUDIT hooks found in the five unchanged source files.
User/session lookup, config aliases and remote queries still need integration
coverage; invalid-option parity does not cover them. No new probes or audit
policy; absence of local hooks does not establish missing syscall auditing.


### 2026-10-28: fingerd

No local SDT/DTrace/AUDIT hooks in unchanged source. Optional blocklist success
and denial reports remain configured with MK_BLOCKLIST_SUPPORT's Bazel counterpart;
verify their live behavior with an isolated service. Both artifact variants match
Make; debug protocol checks cover only disabled reporting. Syslog, inetd/TCP and
real-client execution remain runtime gates. No new probe or audit policy added.


### 2026-10-28: leave

No local SDT/DTrace/AUDIT hooks in unchanged source. Capsicum setup preserved;
both Make and native binaries abort at the recorded capability-rights assertion
on current host/SDK startup. Timer and terminal behaviors remain unqualified.
No security bypass, probes or audit policy added to get a runtime pass.


### 2026-10-28: ipcrm

Shared ipc.c contains ipcsnapshot wrappers, but ipcrm's maintained Make recipe
does not enable WITH_COVERAGE_DTRACE; native compilation preserves that behavior.
ipcrm.c has no local SDT/DTrace/AUDIT hooks. Review whether destructive IPC
operations warrant explicit probes/audit coverage independently of conversion;
no claim that syscall audit hooks are absent. Private ID-removal tests pass for
all three IPC classes; key/global/jail and kernel-memory paths remain open.


### 2026-10-28: ldd

No local SDT/DTrace/AUDIT hooks in unchanged ldd source. Runtime-loader paths and
O_VERIFY input open behavior are preserved. Known-ELF dependency reporting
compares with Make on the current loader; this does not qualify live loader or
exec audit events, arbitrary architectures or a newly built installed image.


### 2026-10-28: lock

No local SDT/DTrace/AUDIT hooks in unchanged lock source; native PAM keeps its
configured library instrumentation. Private temporary-key PTY checks pass, but
PAM authentication, syslog events, setuid transitions and console locking remain
installed-system coverage. No new probes/audit policy or authentication bypass.


### 2026-10-28: login

Preserves login auth/fail DTrace probes and optional BSM login_audit compilation.
Full-feature probe schemas and ordinary instruction sites match Make offline;
disabled-feature build omits DOF/BSM as configured. Live PAM authentication,
credential transitions, terminal/session setup, BSM event emission and provider
registration still require VM qualification. No bypass or runtime source change.

### 2026-10-28: chpass

No direct SDT/DTrace, BSM audit or syslog calls found in local chpass sources.
Native build preserves sources and crypt/util dependencies, with optional
ypclnt. Account-change audit coverage is a follow-up across chpass, libutil
password database operations and installed kernel audit configuration; no new
hooks or runtime bypass added. NIS-enabled artifact qualification remains
blocked by missing SDK/world NIS inputs; non-NIS artifact parity is not live
account-change or audit-event qualification.

### 2026-10-28: libc YP object group

No direct SDT/DTrace, BSM audit or syslog hooks found in xdryp.c/yplib.c.
Preserves maintained sources and libc namespace/private interfaces. Generated
RPC schema code and six object variants have offline comparison evidence only;
NIS network, cache, timeout and identity-lookup behavior remain runtime coverage.
No new instrumentation, network calls or credentials were exercised here.

### 2026-10-28: libc XDR object group

No direct SDT/DTrace, BSM audit or syslog hooks found in the eight XDR sources.
Preserves libc namespace handling and RPC private interfaces. All ordinary/PIC
objects have offline symbol and text comparison evidence; malformed-stream,
record I/O, allocation-failure and live RPC behavior require runtime coverage.
Existing NetBSD XDR tests are identified but not yet integrated or executed here.

### 2026-10-28: existing XDR runtime case

Unchanged NetBSD double/enumeration encode/decode case now passes as a Bazel ATF
test linked to native XDR PIC objects. Native symbol ownership and Make fixture
bytes verified separately. This adds serialization runtime evidence only; it
does not cover transport events, kernel audit, live RPC services or full libc.

### 2026-10-28: librpcsvc

No direct SDT/DTrace, BSM audit or syslog hooks found in handwritten librpcsvc
sources. Native build carries those sources and generated RPC XDR schemas
unchanged. Artifact comparison covers the NIS-disabled variant, not network
calls, key handling, service authentication or live audit behavior. NIS variant
and installed-system runtime qualification remain open.

### 2026-10-28: maintained RPC suite

Native-built installed-program variants preserve both NetBSD RPC test programs.
Local raw RPC and XDR cases passed with checked native ATF/librpcsvc/libutil and
SDK libc/libsys. This exercises SDK libc's RPC implementation; it is not proof
of a native complete libc. Six network/service cases remain explicit unrun
qualification work. No test source edits or root/service requirement bypasses.

### 2026-10-28: libc RPC implementation

Carries all 58 configured RPC sources and crypt RPC generation. Existing syslog
error paths in transport/configuration handling remain unchanged. No direct
SDT/DTrace/BSM audit hooks found in the RPC C sources; no new hooks introduced.
116 ordinary/PIC objects have symbol/text parity, not live network, key-service,
NSS-cache, syslog-emission or audit-event qualification. Complete native libc
linkage and service/runtime tests remain necessary.

### 2026-10-28: libc nameser and ISC groups

No direct SDT/DTrace, BSM audit or syslog calls found in the six nameser and two
ISC C sources. All 16 ordinary/PIC objects have symbol/text parity evidence.
Resolver name-resolution probes remain in the separate resolv sources, which
are not yet converted here. Live DNS, event scheduling, resolver probes and
installed libc behavior remain runtime qualification work.

### 2026-10-28: libc resolver objects

Preserves resolver query/server start/done hooks and enabled checks, generated
from the unchanged libc nameres_provider.d shared with NSS/semaphore providers.
Raw res_send objects retain the DOF archive anchor and eight probe/enabled
references; generated header and 28 object variants match Make offline. Final
combined libc DOF rewriting, retention, registered provider sites and live DNS
probe/audit behavior are still unqualified. No probe disabling or partial-provider
substitution was used to make the build pass.

### 2026-10-28: libc inet object group

No direct SDT/DTrace, BSM audit or syslog hooks found in the 14 inet C sources.
Native objects preserve maintained implementations; 28 ordinary/PIC variants
have symbol/text parity evidence. Address-parser runtime tests, malformed input
coverage and complete libc qualification remain open. No new probes or audit
policy introduced.

### 2026-10-28: inet parser runtime cases

Four unchanged NetBSD basic/error cases pass against native inet_addr/inet_ntoa
and inet_network definitions. Saved-binary symbol checks establish native routine
ownership; SDK libc remains for other functions. No live networking, audit events,
new probes or full libc/system runtime qualification is implied.

### 2026-10-28: libc network/NSS objects

Retains nsdispatch's configured name-resolution probe references and shared libc
DOF anchor in ordinary/PIC objects. Maintained syslog/error handling and generated
NSS parser behavior remain unchanged. 82 objects have symbol/text comparison;
parser generation differences are confined to verified #line paths. No live NSS,
cache daemon, NIS/Hesiod, kernel/network or audit-event behavior is qualified.
Final shared libc provider processing and registration remain open.

### 2026-10-28: libc configuration staging

Native staging preserves all libc network/NSS/RPC/account/MAC configuration and
reuses existing pwd_mkdb generation. Make metadata and bytes match with NIS on
and off (fresh staging only). Generated account files remain untagged state.
No host account mutation, MAC policy installation, live authentication/NSS or
audit event behavior was exercised; those remain installed-system tests.

### 2026-10-28: libc ACL/MAC object group

Carries the maintained ACL, extended-attribute and MAC interfaces unchanged,
including the userland mode of the shared NFSv4 ACL implementation. The word
"audit" in ACL text parsing is an ACE type, not a newly added audit hook. No
direct SDT/DTrace/BSM hook was found in these local C sources. Object comparison
does not establish kernel audit emission, mac_abac/openES behavior, permission
enforcement or live filesystem ACL compatibility; runtime qualification remains.

## 2026-10-28: libc database routines

Reviewed the 31 database compilation sources (btree, dispatch, hash/ndbm,
mpool and recno). No direct DTrace/SDT or BSM audit calls were found in this
source group. Existing diagnostics remain unchanged. Database-level probes
could improve latency/error visibility, but require a deliberate API/provider
design; the migration adds none. Security auditing belongs also at callers
that modify accounts or policy; this object comparison does not qualify those
callers or establish runtime audit coverage. Ordinary/PIC .text and symbol
parity evidence: bazel-libc-db-build-20261028/qualification/parity.json.

## 2026-10-28: libc gdtoa conversion routines

Reviewed libc gdtoa wrappers and imported netlib sources. No direct DTrace/SDT
or BSM audit calls were found. The migration preserves source behavior and adds
no hot-path probes. Conversion edge-case runtime tests remain necessary at libc
integration; object parity alone does not establish numeric API correctness.
Evidence: bazel-libc-gdtoa-build-20261028/qualification/parity.json (42 objects).

## 2026-10-28: libc stdio

Reviewed the 111 maintained stdio sources. No direct DTrace/SDT or BSM audit
calls were found; native targets retain existing locking/cancellation and error
paths. Adding probes to frequently called stream functions would require a
separate cost/semantics review. No probes were invented during migration.
Object parity (222 ordinary/PIC objects) is recorded in
bazel-libc-stdio-build-20261028-r2/qualification/parity.json. Runtime concurrency,
EINTR and stream behavior still require the maintained stdio test suite.

## 2026-10-28: libc locale

Reviewed locale sources, including the iconv-enabled and disabled C16/C32 paths.
No direct DTrace/SDT or BSM audit calls were found. Existing diagnostics remain;
no conversion-loop probes were introduced. This is not proof of locale-data or
Citrus module loading behavior, nor of runtime audit coverage. Both configured
ordinary/PIC object sets match Make; evidence is in
bazel-libc-locale-{yes,no}-build-20261028-r2/qualification/parity.json.

## 2026-10-28: libc iconv/Citrus

Reviewed regular Citrus/iconv sources and static wrappers. No direct DTrace/SDT
or BSM audit calls were found. Existing secure_getenv(PATH_I18NMODULE), default
module path selection and libc_dlopen behavior remain unchanged. Module loading
and encoding database use require runtime qualification; matching object code
does not prove either. No probe or auditing policy changes were added.
Evidence: bazel-libc-iconv-build-20261028/qualification/parity.json (55 objects).

## 2026-10-28: libc_nonshared

The shared wrapper inventory retains the iconv forwarding functions and empty
stub without new runtime code or probes. The iconv source audit applies; native
hidden symbol visibility is compared explicitly to Make for all 12 members.
No complete libc link or runtime module-loading claim follows from the archive
and metadata checks. Evidence: bazel-libc-nonshared-build-20261028-r3/qualification.

## 2026-10-28: libc stdtime/tzcode

Reviewed time routines and imported timezone code; no direct DTrace/SDT or BSM
audit calls found. Existing time conversion, locking and optional timezone-change
detection code remain unchanged. Both option values match maintained Make object
code. Source time32.c retains its documented temporal-locality/post-2038 TODO;
this migration neither repairs nor proves those semantics. Runtime reload and
edge-case testing remains necessary with a complete native libc and zone data.
Evidence: bazel-libc-{stdtime,stdtime-detect}-build-20261028/qualification.

## 2026-10-28: libc regex

Reviewed regcomp, regerror, regexec, regfree and textually included engine.c.
No direct DTrace/SDT or BSM audit calls were found. No probes were added to
matching loops. libc's collation path remains enabled and must be exercised by
runtime tests with locale data; standalone libregex evidence is not a substitute.
Object evidence: bazel-libc-regex-build-20261028/qualification/parity.json.

## 2026-10-28: non-allocator libc stdlib

Reviewed the maintained non-allocator stdlib sources. No direct DTrace/SDT or
BSM audit calls found. Native targets preserve cancellation, destructor, exit,
secure environment and sorting paths without new probes or policy. Lifecycle
and thread tests remain necessary at aggregate libc qualification; .text and
symbol parity alone do not prove those behaviors. Allocator observability is
outside this source group's coverage. Evidence: bazel-libc-stdlib-build-20261028/
qualification/parity.json (148 ordinary/PIC objects).

## 2026-10-28: jemalloc

Maintained platform headers enable JEMALLOC_UTRACE; jemalloc.c retains its
UTRACE_CALL hook through the platform preamble. Native targets consume those
headers unchanged. Matching undefined symbols and .text in both malloc modes
preserve the compiled paths, but no live ktrace/utrace execution or allocator
performance is claimed. Debug assertions remain in debug archives and absent
from production archives. Evidence: bazel-libc-jemalloc{,-production}-build-20261028/
qualification/parity.json and production qualification/modes.json.

## 2026-10-28: sized-free wrappers

Both wrappers forward to __free and retain weak aliases without direct probes or
audit hooks. Native object parity and the maintained sized_deallocation ATF case
pass. The test links native wrappers and SDK allocator, so runtime jemalloc utrace
behavior is not established. Evidence: bazel-libc-sized-free-test-20261028-r2,
including qualification/link-proof.json and the saved ATF report.

## 2026-10-28: libc UUID

No direct DTrace/SDT or BSM audit calls found in the nine UUID sources. Creation
uses uuidgen; kernel syscall auditing is separate from this userland group.
Existing uuid_create sets success status and ignores uuidgen's return value;
error-path behavior deserves separate runtime review and is not changed during
migration. Object parity does not establish generation success or uniqueness.
Evidence: bazel-libc-uuid-build-20261028/qualification/parity.json (18 objects).

## 2026-10-28: libc message catalogs

No direct DTrace/SDT or BSM audit calls found in msgcat.c. Existing NLSPATH access
uses secure_getenv and remains unchanged. Matching objects do not establish
runtime catalog search, privilege filtering or concurrent cache behavior; those
remain complete-libc tests. Evidence: bazel-libc-msgcat-build-20261028/qualification.

## 2026-10-28: compat-43, secure and stdbit

No direct DTrace/SDT or BSM audit calls found in the migrated groups. The existing
stack-protector failure path logs LOG_CRIT through syslog and raises SIGABRT;
object parity preserves it but does not establish delivery to logging services.
Legacy signal/identity operations delegate to existing interfaces; kernel audit
coverage is separate. No hooks or policy were changed. Runtime fortify/signal
and bit-operation tests remain open. Evidence: bazel-libc-smallgroups-build-20261028-r2.

## 2026-10-28: gmon, libc startup and x86 context

No direct DTrace/SDT or BSM audit hooks found in these groups. gmon retains its
profil-based sampling and mcount bookkeeping; getcontextx retains CPUID and
sysarch extended-state handling. Object parity does not verify profiling output,
startup relocation or CPU-state capture. No hooks or runtime behavior changed.
Evidence: bazel-libc-startup-build-20261028/qualification.

## 2026-10-28: libc C system wrappers

No direct DTrace/SDT or BSM audit calls found in the 61 migrated C wrappers,
including shared ptrace/recvmmsg/sendmmsg sources. Interposition, cancellation and
kernel syscall observation must be checked in their owning layers; object parity
alone does not establish audit coverage or runtime thread semantics. No hooks or
policy changes were added. Evidence: bazel-libc-syswrappers-build-20261028-r2/
qualification/parity.json (122 ordinary/PIC objects).

## 2026-10-28: libc static/shared libsys variants

No direct DTrace/SDT or BSM audit calls found in auxv.c, interposing_table.c or
libc_stubs.c. Native groups preserve auxiliary-vector access, interposition table
and intentional shared trap stub. Runtime filter resolution and thread dispatch
still require full-library tests. Evidence: bazel-libc-libsysvariants-build-20261028/
qualification/parity.json. No hooks or runtime source changes introduced.

## 2026-10-28: common libc/libsys C sources

No direct DTrace/SDT or BSM audit calls found in the eight common sources migrated
in libc mode. Time-interface vDSO and syscall paths, errno and page-size helpers
remain unchanged. Kernel observation and actual fast-path use require runtime
qualification. Evidence: bazel-libc-libsyscommon-build-20261028/qualification/parity.json.

## 2026-10-28: amd64 libc/libsys support

No direct DTrace/SDT or BSM audit hooks found in the ten migrated C/assembly
sources. Existing sysarch/syscall and error paths remain unchanged. Kernel syscall
observation is separate; text and relocation parity do not prove runtime tracing
or CPU-state correctness. Evidence: bazel-libc-libsysamd64-build-20261028/qualification.

## 2026-10-28: x86 libc timecounter, PKRU and CPU-number support

No direct DTrace/SDT or BSM audit hooks found in these three sources. Existing
clock fallback, Hyper-V and CPU-feature selection code remains unchanged.
Object parity for both Hyper-V settings does not establish actual fast-path use,
latency or runtime observation. Evidence: bazel-libc-libsysx86-{yes,no}-build-20261028/
qualification/parity.json. No instrumentation added to timing-sensitive paths.

## 2026-10-28: libc string and wide-character routines

No direct DTrace/SDT or BSM audit hooks found in the migrated string/amd64-string
sources or explicit_bzero. No instrumentation added to these hot paths.
Optimized and portable object comparisons preserve the selected implementation,
including timing-safe and explicit-zero routines, but do not establish timing,
zeroization at runtime, IFUNC selection or memory-boundary behavior. Maintained
string tests (including timing-safe, memcpy and locale cases) still need native
runtime integration; object parity does not replace those tests.

## 2026-10-28: amd64 libc general routines

No direct SDT/DTrace or BSM audit hooks found in the 16 migrated sources.
Jump/context and floating-point paths retain their existing behavior; no new
instrumentation added. Object parity is not runtime signal-state, FP-control or
tracing evidence. Six maintained makecontext argument/return cases pass with
native makecontext and SDK context syscalls; setjmp/sigsetjmp and maintained
fpsetmask/fpsetround tests still need native runtime integration.

## 2026-10-28: libc directory/traversal/glob group

No direct SDT/DTrace or BSM audit hooks found in the 23 migrated sources.
Existing filesystem syscalls retain their kernel observation paths; that is not
proof of runtime audit delivery. Seven maintained directory tests pass using
native open/read/close/seek/tell routines with SDK support. Native fts/glob,
Blocks, Capsicum, compatibility ABI and concurrent traversal tests remain open.
No new instrumentation was added to traversal loops.

## 2026-10-28: libc process, signal and time helpers

No direct SDT/DTrace or BSM audit hooks found in these 42 migrated sources.
Process creation, exec and signal syscalls retain their existing kernel paths;
object parity does not prove audit-event delivery or runtime process behavior.
Ten native signal conversion/set-operation cases pass; no real signal delivery
or process-launch runtime qualification is claimed. The posix_spawn comparison
caught incorrect broad -fexceptions use; corrected for this group, with a
cross-component libc flag/exception-section audit now required before linking.

## 2026-10-28: non-cancellation libc exception-flag correction

Removed broad -fexceptions from 31 libc BUILD files after confirming Make's
final per-source cancellation restriction. Requalification covers 1,694 objects
including raw exception/unwind section contents, and 24 passing ATF cases.
This is not active unwinding, DTrace registration or BSM event-delivery evidence.
No provider definitions or source instrumentation changed. Alternate configuration
qualification and future cancellation-point handling remain explicit requirements.

## 2026-10-28: alternate exception-flag configurations

Renewed six alternate component configurations after removing broad libc
-fexceptions. All 594 object and raw exception-section comparisons match Make.
No new runtime tracing or cancellation claims. Future sem_new.c migration must
declare semwait_trace.h and the shared nameres provider header, preserve the
SEMWAIT park/wake probes and static anchor, and include those contributors in
the complete libc provider link. libthr/librt broad exception flags are deliberate;
their separately named no-unwind options remain future qualification work.

## 2026-10-28: semaphore cancellation group

sem_new.c's existing SEMWAIT park/wake start/done references and nameres static
anchor are preserved in the native group. Declared semwait_trace.h/provider
header dependencies are conditional on DTrace. All four DTrace/unwind mode
combinations match Make objects and exception sections; action arguments and
raw probe reference presence are also checked. sem.c has no direct probes.
Active provider registration, concurrent wait/wake/cancellation behavior and
latency still require complete libc linking and runtime qualification.

## 2026-10-28: random-number and entropy routines

No direct SDT/DTrace or BSM audit hooks found in the migrated random/entropy
sources. No instrumentation of generated random values or entropy material was
added. getentropy's existing syscall path is preserved and three native cases
pass; runtime audit delivery is not established. arc4random private _elf_aux_info
linkage requires native libc/libsys integration before its maintained fork and
uniform-bound tests can run. Repeated reseed, concurrency, fallback and latency
qualification remain open; object parity is not cryptographic validation.

## 2026-10-28: libc system/path/terminal helper group

No direct SDT/DTrace or BSM audit hooks found in these 57 migrated sources.
Existing syslog/diagnostic behavior and syscall observation paths are retained;
object/exception-section parity does not establish runtime event delivery.
wordexp's maintained shell builtin, syslog socket recovery and terminal/service
interaction require later runtime qualification. crypt.c contains pre-existing
legacy compatibility stubs; no cryptographic behavior or new instrumentation
is asserted by its native compilation.

## 2026-10-28: libc general support group

No direct SDT/DTrace or BSM audit hooks found in the 26 migrated sources.
Existing thread interposition and extended-error paths are unchanged. Native
object/exception-section parity does not qualify runtime thread initialization,
login-record writes or event delivery. Static pututxline testing and full native
libc/libthr runtime integration remain required. Existing stub functions are
part of libc's maintained design, not migration workarounds.

## 2026-10-28: libc loader interfaces and imported utilities

No direct SDT/DTrace or BSM audit hooks found in these seven migrated sources.
Existing weak loader-service stubs, TLS bootstrap interfaces and imported
utility implementations are unchanged. Object/exception-section parity does not
prove loader interposition, TLS lifetime, tracing or lookup-cache behavior.
Full native loader/libc runtime qualification remains required.

## 2026-10-28: libc account and group lookup routines

No direct SDT/DTrace or BSM audit hooks found in these five sources. Existing NSS
routing and cache interaction remain source-identical; lower-level NSS provider
probes belong to the separate net group and eventual combined libc DOF link.
Three configuration comparisons pass, but authentication, account-policy effects,
NIS/Hesiod service behavior, NSS cache recovery and concurrent lookup runtime
coverage remain outstanding. No host account/group or NSS configuration changed.

## 2026-10-28: libc capability-rights helper

No direct SDT/DTrace or BSM audit hooks found in subr_capability.c. Its maintained
userspace implementation is compiled directly; no new policy or instrumentation
added. Ordinary/PIC object and exception-section parity does not establish kernel
rights enforcement or runtime auditing. Existing capsicum tests and full native
libc/kernel integration remain necessary for those claims.

## 2026-10-28: generated syscall inventory

The native Bazel symbol list is generated with syscall.mk's existing ABI filter;
all 452 native inventory entries match. Existing eight generated outputs remain
byte-identical, including tracing argument generation. No new probes, syscall
wrappers or policy changes are introduced in this producer change. Assembly and
runtime audit/tracing behavior remain to be qualified with the native consumers.

## 2026-10-28: native generated amd64 syscall assembly

450 generated stubs preserve Make's PSEUDO/interposed/handwritten exclusions,
compatibility symbol versions and stack notes. Static libc gets full syscall
bodies; shared libc gets the existing empty filtered bodies. All 900 objects
match text, global/undefined symbols and text relocations against fresh Make.
No tracing or audit policy changed. Syscall entry auditing and DTrace syscall
providers belong to kernel/runtime qualification, which this object comparison
does not establish. Complete native libc/libsys links and runtime tests remain.

## 2026-10-28: native libsys complete amd64 source groups

477 sources/954 ordinary and PIC objects preserve Make's text, symbols and text
relocations, with identical ABI map. libsys exposes audit syscalls; this does not
mean it owns kernel audit policy. No new SDT providers or audit logging are added.
The direct syscall smoke test covers successful pipe I/O and EBADF, not audit
records, DTrace syscall probes, thread errno, IFUNC timekeeping or shared-library
interposition. Those remain full runtime/kernel qualification obligations.

## 2026-10-28: compiler-rt builtins and shared libsys

Native compiler-rt preserves the 165 configured amd64 builtin implementations;
no probes or audit policy were added. Arithmetic/conversion tests prove a bounded
runtime subset. Static and shared direct syscall tests pass; the latter loads
verified native libsys.so.7. ABI and linker-property parity does not qualify
thread-local errno selection, IFUNC timekeeping, audit records, syscall tracing,
atomic contention or full compiler-generated arithmetic. Those broader runtime
checks remain outstanding. A caught whole-archive linkage error was fixed in the
dependency graph, retaining shared runtime test coverage against recurrence.

## 2026-10-28: compiler-rt/libsys installation and debug artifacts

Installation preserves the qualified native archives and exposes libsys's split
DWARF companion through a verified GNU debug-link CRC. Headers/manual payloads and
links match Make in default and split-manpage modes. This supports later debugging
and tracing workflows but does not itself establish DTrace probe behavior, live
symbolication, audit records or full debugger/runtime correctness. No runtime
instrumentation or security policy was changed by these installation targets.

## 2026-10-28: whole-libc DTrace composition and runtime smoke checks

Native libc combines resolver/NSS/semaphore probe objects into one provider per
ordinary/PIC variant. Linked shared libc and the static smoke executable contain
12 schemas, 14 ordinary sites and 15 enabled sites; the maintained DOF validator
checks function ranges and patched NOP/RET/XOR instructions. Shared schema/site
counts match Make, and constructor/destructor ordering preserves DOF init/fini.
Actual registration and live probe firing are not established by these checks.
The existing allocation, text, stream, mapping, fork/pipe and numeric-resolution
smoke checks pass with native libraries, but do not replace libc runtime suites,
audit-record tests, thread/cancellation checks or performance qualification.

## 2026-10-28: full-runtime libc ATF selection

33 maintained ATF cases now run against complete native libc/libsys instead of
embedding selected libc objects. Loader and imported-symbol checks cover all ten
programs. Added the existing arc4random fork/uniform cases after full native auxv
became available. Passing these cases does not establish live DTrace firing,
audit-record coverage, entropy strength, thread cancellation or all libc features.
No instrumentation or audit policy was altered for this test integration.

## 2026-10-28 libc shared public interface

Native libc shared consumers now have an explicit interface including nonshared
public wrappers. Link qualification covers iconv_open/iconv_close/iconvctl; their
existing maintained test is not run until conversion modules/data are declared.
No probes or audit hooks were removed or added. The shared smoke program now
links native libc directly; two static/shared smoke cases passed. Live DTrace
and audit behavior remain outside this evidence. See checkpoint link-interface
section and bazel-libc-link-interface-20261028-r3 qualification report.

## 2026-10-28 Citrus modules

All 23 lib/libiconv_modules targets preserve their maintained C sources, including
shared mapper_serial/mapper_parallel implementation. Source scan found no existing
DTRACE/SDT_PROBE or audit_ calls in these modules. No hooks were removed. These
conversion libraries do not themselves establish a new authentication/audit
boundary; do not invent probes merely to satisfy migration coverage. Runtime
loader provenance is covered by 23 passing native Bazel tests; conversion data,
full conversion semantics, installation and performance remain to qualify.

## 2026-10-28 mkesdb and mkcsmapper

Native lexer/parser generation preserves the maintained .l/.y sources and their
error handling. Source scan found no existing DTRACE/SDT_PROBE or audit_ hooks in
these utilities; none were removed. They produce conversion databases rather
than establish a new authentication boundary. Byte parity covers all 656 binary
databases produced by the maintained i18n build with native static tools versus
fresh Make generators. Native data actions, installation and full iconv runtime
remain outstanding; this is generator qualification, not service auditing.

## 2026-10-28 native character-map data actions

415 per-source CitrusDatabase actions expose their generator, source and output
to Bazel execution records. This moves data generation into the dependency graph;
it does not introduce runtime probes or change conversion code. Initial execution
configuration build produced approximately 2 GiB of JSON action diagnostics;
record this as build diagnostic-storage overhead for full-system performance
qualification. Broader conversion/runtime and installation remain incomplete.

## 2026-10-28 encoding data generation

237 native database actions and 182 template outputs preserve the maintained
conversion inputs; all match Make's complete output inventory and bytes. Big5's
six variable-driven actions explicitly record the template, variable table,
script and native awk dependency. No conversion C code, probes or audit hooks
were changed. Alias/index generation, installation and end-to-end conversion
remain necessary before declaring the iconv runtime qualified.

## 2026-10-28 encoding indexes

Native index actions declare all maintained encoding alias files and generate
both text inventories before compiling their databases. Bazel analysis rejects
index membership inconsistent with generated encoding databases. All four text
and binary outputs match Make. No runtime probes or audit hooks were changed;
mapper indexes, installation and full conversion tests are still outstanding.

## 2026-10-28 mapper indexes

Native mapper directory/pivot generation declares family metadata and every
maintained source fragment. Both text and binary index outputs match Make,
including KOI parallel and ISO-8859 GR/zone/serial mappings. No runtime C code,
DTrace probes or audit hooks changed. All 656 generated binary i18n files now have
native generation/parity evidence; installation and full iconv runtime remain
unqualified. Generation evidence must not be reported as conversion testing.

## 2026-10-28 i18n installation

The complete native i18n installation archive now matches Make for all 687 file
payloads/metadata and 35 component directory records. This includes static ISO646
maps, not only generated binary databases. No runtime code, probes or audit hooks
changed. This establishes installation coverage for share/i18n only; dynamic
module installation, end-to-end conversion and package publication remain.

## 2026-10-28 installed Citrus modules

All 23 stripped installed modules retain their previously qualified .text bytes,
pass separate-debug CRC checks and load with native runtime libraries. Metadata
matches Make for 72 unique file/link/directory records. No conversion source,
DTrace or audit hooks changed. Existing loader tests now also qualify installation
copies; this remains module loading evidence, not end-to-end character conversion.

## 2026-10-28 native iconv CLI and prepared runtime qualification

The existing CLI source is unchanged; its native libc/nonshared link interface
is now explicit. The complete native data/module fixture and maintained
privilege-dropping chroot checker are prepared. Runtime checks are pending host
root assistance because unprivileged chroot is disabled. No new probes, host
policy exceptions or path redirection were added to conversion code. Linkage
checks must not be reported as completed conversion tests.

## 2026-10-28 installed database generators

Both stripped installed generator programs preserve their native .text, retain
valid separate debug links and reproduce all 656 database outputs with native
libc/libsys. Manuals and full component installation metadata match Make. No
runtime source, DTrace probes or audit hooks changed. This is generator execution
evidence; it does not substitute for the pending isolated iconv conversion run.

## 2026-10-28 installed libc observability preservation

The native stripped libc installation artifact retains byte-identical .text and
.SUNW_dof sections from the previously qualified full libc. Its separate debug
CRC/name and DWARF-info presence pass; the existing smoke probe runs using that
installed library copy and native libsys. No probes or audit hooks were removed.
Live DTrace provider registration/firing and full system runtime are not established
by section preservation. Library payload metadata matches Make; documentation,
catalog/config coverage and broader tests remain separate work.

## 2026-10-28 libc catalogs and gencat

All 27 libc catalog bytes and 28 directory records match the maintained Make
installation. Catalog generation now declares a static native-libc execution
tool. NLS-disabled qualification produces no catalogs and runs no catalog action.
No conversion/catalog C sources, DTrace probes or audit hooks changed; changes
are link dependencies and package directory metadata. Catalog lookup behavior and
normal installed gencat runtime remain outside this evidence.

## 2026-10-28 libc manuals and aliases

All 459 maintained libc manual sources and 972 aliases now have native declared
installation paths; default and iconv-disabled/split-package variants match Make
bytes, metadata and hardlink inode relationships. This is documentation coverage,
not evidence of runtime probe or audit behavior. No runtime sources or hooks were
changed. Canonical alias-chain handling preserves the existing Make relationships.

## 2026-10-28 aggregate libc installation

The combined package payload preserves the four previously qualified native
library/debug binaries byte-for-byte, including the existing DTrace-bearing
library. All package-tagged installation records match maintained Make in the
qualified amd64 configuration. No runtime sources, probes or audit hooks change.
Generated account databases remain separate initial state; neither account
migration nor authentication behavior is demonstrated by this archive check.

## 2026-10-28 libc NOSSP variant

All 1442 NOSSP member executable sections match the maintained Make archive;
the ordinary PIC archive remains byte-identical to its earlier qualification.
DTrace-transformed libc objects use the NOSSP configuration, while drti keeps
its separately built compiler policy. An initially overbroad transition was
rejected by symbol comparison and replaced with a libc-only setting. No C
sources, probes or audit hooks changed. This does not establish live DTrace
registration/firing or qualify the still-unbuilt native runtime linker.

## 2026-10-28 runtime-linker core

Native rtld preserves its maintained lazy DTrace provider and patched core
object code. All 12 core executable-section payloads and normalized global/
undefined symbols match Make. The provider has DOF and probe-site relocations
without libc-dependent runtime imports or constructor sections. With dtrace
disabled, all 12 core objects still match Make and no DTrace generation action
runs. This is compilation/provider evidence; final loader linkage and live
probe firing remain unqualified. No audit or signature-check source changed.

## 2026-10-28 runtime-linker replacement libc

All 42 replacement-libc objects match independent Make executable sections and
global/undefined symbols. The core, replacement code and provider inventories
reconcile to all 55 Make compilation outputs. Private rtld namespace headers
and generic string implementations are retained. No runtime C sources, DTrace
probes or audit hooks changed; final loader runtime remains unqualified.

## 2026-10-28 selected runtime-linker dependencies

The six libc NOSSP and 32 libsys PIC objects selected for rtld match Make's
explicit inventory, executable-section bytes and global/undefined symbols.
Selection forwards declared compiler outputs without pulling in transitive
library objects. No C source, DTrace provider or audit hook changed. Final
loader dependency checks and runtime observability remain pending linkage.

## 2026-10-28 linked native runtime loader

Native rtld links with the lazy provider and matches Make's ten DTrace schemas.
Twelve ordinary and fourteen enabled sites pass instruction-byte validation;
there are no constructor dependencies. The disabled variant has no DOF. Both
loaders execute the native-libc smoke program with confirmed native libc/libsys
selection. Live probe registration/firing and broad loader runtime behavior are
not established. Link-map rejection gates preserve Make's dependency isolation;
no signature verification, audit or runtime C source was changed.

## 2026-10-28 installed runtime-loader payload

Stripping rtld preserves byte-identical native .text and .SUNW_dof sections.
Its separate debug filename/CRC and DWARF presence pass. The stripped artifact
executes a native-libc smoke probe with explicit native libc/libsys selection.
No runtime sources, probes or audit hooks changed. This does not establish
live DTrace firing, full installation or the broader loader runtime suite.

## 2026-10-28 explicit-loader ATF execution

Two maintained rtld ATF cases pass under the declared native loader with native
libc/libsys/private ATF provenance. Test C sources are unchanged. The adapter
records explicit-loader selection and preserves body/cleanup result handling;
19 protocol/lifecycle regressions pass. No runtime probes or audit hooks changed.
This does not qualify child exec interpreter selection or live DTrace firing.

## 2026-10-28 runtime-linker deep binding

The maintained deep-binding ATF case passes under native rtld with independently
verified fixture dependency separation and $ORIGIN behavior matching Make.
Original C sources and assertions remain unchanged. Native loader/runtime
provenance is recorded; no audit or DTrace hooks changed. This single case
does not establish general loader behavior or live probe firing.

## 2026-10-28 native libthr loading cases

Two existing dlopen ATF cases pass through native rtld with native libthr.
Process-local name traces confirm the declared fixture lookup, with no host
libthr lookup. Original C sources and checks are unchanged. Handle-close
behavior and the recursion regression are covered; thread creation, TLS and
physical library unmapping are not established. No probes/audit hooks changed.

## 2026-10-28 rtld integer and signature-verifier cases

Two unchanged maintained ATF cases now pass through native rtld. Parser
extraction equals Make's output. Signature classification and syscall transport
are injected by the original test; real cryptographic checks and kernel
transport are not established by this evidence. No DTrace or audit hooks were
added, removed or modified. Existing rtld probe qualification remains separate;
live probe firing and broader runtime coverage remain open.

## 2026-10-28 descriptor-loading fixture builds

Both maintained descriptor-test programs and their child now build with Bazel.
Four ELF dependency/interpreter/search-path layouts match independent Make
references. No test source, fexecve behavior, DTrace probe or audit hook changed.
These are compilation/link checks only. The eleven ATF runtime cases remain
unqualified against native rtld until an isolated installed runtime is used.

## 2026-10-28 top-level rtld test packaging

Seven test executables now have native installation/debug manifests and their
maintained Kyua index. Twenty metadata records match rootless Make installation;
all seven debug-link/CRC/DWARF pairs validate. This is packaging evidence only,
with helper/deepbind installation still separate and no new runtime cases.
No production code, DTrace probes or audit hooks changed.

## 2026-10-28 descriptor helper installation

The target child and complete libpythagoras installation now join the test
archive. Twenty-six records match Make; nine debug pairs validate. The static
archive contains the correct ordinary object with matching code and symbols.
No production or test C source, audit hooks or DTrace probes changed. This does
not add runtime qualification for the pending descriptor cases.

## 2026-10-28 complete rtld tests installation

Deepbind's three DSOs, program, links, debug files and nested Kyua index now
complete the maintained rtld test-directory archive. Forty metadata records
match Make and thirteen debug pairs validate. The existing deepbind_simple case
passes again from stripped archive payloads under native rtld, preserving the
$ORIGIN fixture layout. No C source, DTrace probes or audit hooks changed.
Descriptor child-exec coverage and live probe firing remain separate gates.

## 2026-10-28 configured rtld test inclusion

The existing tests setting now controls inclusion of the complete loader test
suite in the rtld install archive. Disabled output is byte-identical to the
qualified loader-only archive; enabled output matches the qualified 49-record
union. One shared source-owned inventory serves both archive targets. No probe,
audit hook, runtime source or test semantics changed. No new runtime passes.

## 2026-10-28 getty

Converted all four maintained getty translation units without changing C source.
No dedicated DTrace/SDT or audit calls were found in these units. Existing syslog
configuration, terminal and login-exec diagnostics remain compiled. Getty hands
off to login; absence of direct audit calls here does not establish an audit
failure, nor does linking libutil prove its probes fired. Record PTY/serial
startup, chat failures, login handoff and corresponding login/PAM audit events
for integrated runtime qualification; consider dedicated terminal-state probes
only after that review. Build/metadata/symbol parity passed; no getty process was
started on a host terminal.

## 2026-10-28 revnetgroup and phttpget

Native conversion preserves all existing C sources and diagnostics. Build,
installation and four bounded runtime comparisons match Make. No dedicated
DTrace or audit integration was introduced; mapping generation and HTTP request
lifecycle/error visibility remain review candidates, not migration completion
criteria proven by symbol parity. HTTP network behavior has not been exercised.
libulog/ulog-helper conversion remains open; its login-record side effects
require separate qualification without writing host accounting databases.

## 2026-10-28 libulog and ulog-helper build graph

All maintained library/helper sources remain unchanged. libulog writes utmpx
records through pututxline and forks/execs the installed helper for pseudo-terminal
recording. No dedicated DTrace or direct audit calls were found in the converted
library units. ABI and six ordinary/PIC object comparisons match Make; this does
not prove accounting updates or authorization behavior. Isolated tests must
cover PTY ownership, login/logout records, helper failures and relevant audit
policy without writing host accounting data. Setuid installation metadata and
runtime qualification are still pending.

## 2026-10-28 libulog/helper installation

The installation graph now preserves headers, compatibility aliases, manuals,
debug data and helper setuid metadata. Twenty-three records match Make; no
library/helper source, probes or audit hooks changed. Metadata qualification
does not establish helper authorization or utmpx accounting behavior. Isolated
PTY and login/logout tests remain pending; the helper was not executed and host
accounting state was not modified.

## 2026-10-28 rpc.sprayd and rpc.rquotad

Native build conversion preserves the daemon sources and explicit generated RPC
protocol interfaces. Existing syslog registration, reply and argument failures
remain compiled. No dedicated DTrace/direct audit calls were found in these
daemon units. Runtime review must cover inetd versus standalone startup,
registration cleanup, malformed requests, AUTH_UNIX rejection and ordinary/
extended quota replies. Symbol/header/install parity does not establish these
behaviors or audit coverage. No daemon was started on the host.

## 2026-10-28 tcpd

Native conversion preserves tcpd.c, its syslog severity/facility definitions
and host-access policy delegation to libwrap. Default and IPv6-disabled build/
install comparisons match Make. No probe/audit hooks were added or removed.
Record isolated allow/deny, hostname/ident failure, IPv4/IPv6 and daemon-exec
checks with syslog/audit review for runtime qualification. Compile-time option
parity does not establish policy behavior; no wrapper/service was executed.

## 2026-10-28 rbootd

All six existing source units are compiled unchanged; object code and symbols
match Make. Existing syslog allocation, request, unknown-packet and connection
messages remain present. No dedicated DTrace or direct audit hooks were found
in these units. Isolated BPF/interface startup, reload, client authorization,
boot/read/error responses and their log visibility remain runtime review items.
Build parity is not evidence of packet handling or audit correctness. The daemon
was not executed and no BPF device or network listener was opened.

## 2026-10-28 TFTP client/server

The shared file/I/O/options/transfer/utils sources are explicitly declared for
both native programs without source changes. Existing logging and wrapper-policy
behavior is retained by compilation; no new audit/probe behavior is claimed.
Local client mode/status parity passed. Record isolated read/write permissions,
option negotiation, retries, netascii/octet transfers and IPv4/IPv6 failures for
runtime/logging review. Server functional tests use the installed absolute path
and include root-required cases, so a host-loader/program fallback would not
qualify these candidates. Server/test-suite execution remains open.

## 2026-10-28 TFTP maintained test packaging

The existing C functional test and shell test now have native build/installation
targets. Timeout/exclusivity metadata and eleven test-package records match Make;
script and Kyua bytes match. Separate test archives preserve package ownership
of shared debug ancestors. No test source, daemon path or runtime assertions
were changed. This adds zero executed transfer cases; isolated installed daemon,
inetd, privilege and networking checks remain necessary.

## 2026-10-28 TFTP wrapper-disabled configuration

The existing configured graph now has independent Make evidence for disabled
TCP wrappers. The artifact removes libwrap and the three calls actually present
in the maintained LIBWRAP branch. No C source or logging/audit hooks changed.
No runtime authorization or transfer was exercised; disabled-wrapper operation
and access-control behavior still require isolated networking qualification.

## 2026-10-28 ntalkd

All six maintained source units, including shared ttymsg.c, compile unchanged
and match Make executable code/symbols. No DTrace or audit behavior is added by
this graph conversion. Invitation processing, terminal-write authorization,
delivery failures and logging remain isolated runtime review items. Build and
installation parity does not establish those behaviors; no daemon or terminal
announcement was executed on the host.

## 2026-10-28 mknetid

All three source units compile unchanged and match Make executable object code
and symbols. No direct SDT/DTrace, audit or syslog call was found in these
sources. This map-generation utility's error/output behavior and NIS default-
domain lookup remain runtime qualification items; no instrumentation was added.
The enabled native libc builds successfully, but its NIS behavior is not proved
by this component's build and installation comparison.

## 2026-10-28 mknetid diagnostics exercised

Explicit-file runtime qualification now checks duplicate warnings and their
quiet suppression, malformed passwd diagnostics, and required-file errors,
as well as supplementary groups and optional-file behavior. All six cases
match fixed expected results and Make under the same native loader/libraries.
No default-domain lookup, NIS service, live probes or audit stream is exercised.
These are external qualification checks; native Bazel test registration is
still outstanding.

## 2026-10-28 mknetid ATF registration catches harness failure

Registered six diagnostic/map cases in the maintained ATF suite. Both Bazel
runs abort in the dirname helper before any case body, at the capability-rights
validation assertion reached from stream-rights limiting. This is a real open
runtime compatibility gate; no instrumentation, capability check or assertion
was removed to obtain a pass. Exact rights/host compatibility diagnosis is
pending. Wrapper/Kyua build parity alone does not count as runtime coverage.

## 2026-10-28 Capsicum helper failure diagnosed

A descriptor-rights probe confirms that this running host returns the older
5BSD rights allocation: current libc rejects bits 0x6e000000 in word 1, while
host libc accepts the same returned rights. Some rights also changed meaning
at their old bit positions. Keep the assertion and the inherited-authority
intersection intact. Qualified execution requires a compatible kernel/runtime;
the mknetid ATF suite still has no passing runtime cases on this host.
The prior SDK/native harness split was removed because it did not solve this
ABI mismatch. See checkpoint and bazel-cap-rights-host-20261028 evidence.

## 2026-10-28 guest rights compatibility verified

The newer GENERIC kernel passes the static current-SDK descriptor-rights ATF
probe under the maintained networkless QEMU fixture runner. The returned mask
matches current CAP_ALL exactly and validates without suppressing assertions.
This contrasts with the older host's invalid mask and confirms the matching-
kernel route. No live DTrace/audit observation or mknetid ATF run is implied.
See bazel-rights-vm-20261028/run/result.json and serial.log.

## 2026-10-28 mknetid registered test bodies pass in QEMU

The six unchanged ATF shell bodies now pass with their Bazel runner/runfiles
replayed in a matching-kernel guest. This exercises duplicate/malformed/missing-
file diagnostics without disabling capability assertions or replacing helpers.
Evidence: bazel-rights-vm-20261028/mknetid-run-r3/serial.log and result.json.
The older-host failure remains reproducible; this is guest execution coverage,
not a passing host Bazel run or a live NIS service/DTrace/audit qualification.

## 2026-10-28 mknetid test archive

The unchanged six-case shell suite and Kyua index now have a standalone native
installation archive whose three metadata records and both payloads match Make.
This preserves diagnostic tests for installation; it adds no new runtime/probe
claims and does not establish complete-system test discovery.

## 2026-10-28 rpc.rwalld / rpc.rstatd / rpc.rusersd

Five C source units compile unchanged and match Make object code/symbols.
Existing syslog calls remain; no dedicated SDT/DTrace or audit call was found
in these sources. Remote wall executes the maintained wall command through
popen, so guest qualification must cover process invocation, terminal delivery
and authorization before runtime claims. rusers session disclosure and rstat
kernel/device statistics require actual RPC requests in isolation. Build and
installation parity does not establish those behaviors; no services started.

## 2026-10-28 pppoed

Native compilation preserves the maintained source and existing syslog/vsyslog
calls; its executable object matches Make. No dedicated DTrace/SDT or audit call
was found. Review guest coverage for module loading, netgraph node/hook creation,
discovery/session failures, fork/exec and configured command authorization.
No network or module-loading runtime was exercised in this build conversion.

## 2026-10-28 mail.local and smrsh

Both unchanged program objects match Make. Existing syslog diagnostics remain;
no dedicated audit/SDT/DTrace calls were found in their source files. Prioritize
isolated mailbox ownership/locking and delivery failure tests for mail.local,
and command allowlisting, path validation, metacharacter rejection and exec
failure tests for smrsh. No live mail, logging or authorization claim follows
from build/install parity. Custom SENDMAIL build flags remain unqualified.

## 2026-10-28 private libevent1

Eight maintained sources produce Make-identical ordinary/PIC executable code
and symbols. Build parity preserves existing logging and backend code but does
not establish event delivery, descriptor lifetime, timeout, signal, or teardown
behavior. Qualify kqueue/poll/select paths with consumers in a compatible guest;
no runtime or tracing coverage is claimed by this dependency conversion.

## 2026-10-28 tftp-proxy

Both native objects match Make executable code/symbols. Existing syslog and
PF error reporting remain unchanged; no dedicated audit/SDT/DTrace calls were
found in these two sources. Qualification still needs actual PF rule creation,
rollback/removal, malformed/failed transfer handling, privilege changes and
session cleanup under event-loop load in an isolated guest. No /dev/pf access
or network traffic was performed by this build/install comparison.

## 2026-10-28 private libevent1 installation

Private header, archive, DSO/link and debug packaging now match maintained
Make component metadata. Runtime source/logging behavior is unchanged. This
adds installation evidence only; readiness/timer/signal/backend and teardown
runtime qualification remains outstanding.

## 2026-10-28 ftp-proxy

Both compiled sources match Make executable code and symbols, preserving
existing syslog and privilege-drop code. No dedicated SDT/DTrace/audit calls
were found. Guest qualification must exercise FTP command/address handling,
PF rule creation/removal, dropped privileges, failures and concurrent sessions.
This conversion adds build/install evidence, not network or authorization proof.

## 2026-10-28 BOOTP subtree builds

Four programs compile unchanged with per-program defines preserved; 31 object
code/symbol comparisons match Make. Runtime review remains for configuration
parsing, address/interface lookup, gateway relay, vendor options, malformed
packets and service/client error reporting. No BOOTP traffic or live tracing
was exercised; installation and runtime qualification remain open.

## 2026-10-28 BOOTP installation

All four executable/debug payloads and five manual entries now have Make-parity
installation evidence, including the gateway manual hardlink. No runtime source
or logging was altered. BOOTP packet/configuration/relay/error behavior still
needs isolated execution; packaging checks do not supply that coverage.

## 2026-10-28 save-entropy and makewhatis.local

Exact maintained script bytes and manuals are preserved by native installation.
Existing entropy error logging remains unchanged. No script was executed;
qualify entropy-slot rotation/permissions/failure reporting and manual database
maintenance in isolated writable fixtures before runtime claims. Installation
parity does not establish random-device or maintenance behavior.

## 2026-10-28 blocklist helper scripts

Native archive payloads preserve both maintained scripts exactly, including
existing error messages and legacy-IPFW rejection. No firewall command was
executed. Runtime review remains for add/remove/flush, failed PF operations,
address/protocol parsing and legacy configuration errors in an isolated guest.
No security-policy correctness or live audit coverage is claimed by packaging.

## 2026-10-28 pkg-serve

The unchanged program object matches Make code/symbols. Preserve its existing
ATF file/mtime/malformed-request/traversal cases for native runtime integration.
Capability-mode containment and actual file service require execution on a
compatible kernel; build/install checks alone are insufficient. No repository
was served and no transport/authentication or policy correctness is claimed.

## 2026-10-28 pkg-serve ATF runtime coverage

All 14 maintained ATF assertions pass under captured Bazel runner/runfiles in
the matching-kernel guest, including malformed-request/error handling and the
existing traversal case. Shell assertions are unchanged; executable selection
is explicit through ATF configuration. This is bounded protocol coverage, not
an exhaustive confinement/authorization review or transport/signing proof.
The incompatible-host failures remain recorded. No host repository was served.

## 2026-10-28 pkg-serve test packaging verified

The maintained 14-case shell suite and Kyua index now match Make installation
bytes and metadata; tar ancestor directories are independently checked too.
This preserves the previously guest-exercised diagnostics/protocol assertions
for installation. No additional runtime, SSH, signing or audit claim is added.


### nuageinit installation (2026-10-28)

Native installation preserves the existing Lua program/module and manual bytes;
no source or observability behavior changed. Five Make metadata records and three
payloads match the qualified archive. Existing tests in libexec/nuageinit/tests
remain to be migrated and run in isolation; they exercise user creation, SSH
configuration and other system mutations. flua/module integration is pending.
No runtime, audit-event or DTrace coverage is claimed for this installation-only
change. Evidence: bazel-nuageinit-20261028-r2/qualification/installation-parity.json
under /usr/obj/usr/src.


### liblua native archives (2026-10-28)

All 32 sources are carried into ordinary/PIE native targets; 64 object text and
global-symbol comparisons pass against Make. Source scan found no DTRACE,
SDT_PROBE or audit() integration in the Lua C/header inputs. No probes were
removed or invented. Lua's language debug hooks are separate from OS audit and
DTrace coverage. Review audit needs at privileged flua/nuageinit operations when
those runtimes are qualified; this internal library build establishes no audit
or runtime behavior. Bootstrap and interpreter/module tests remain pending.
Evidence: /usr/obj/usr/src/bazel-lua-20261028-r2/qualification/parity.json.


### flua interpreter (2026-10-28)

The native target carries lua.c, linit_flua.c and modules/lposix.c unchanged,
including exported symbols needed by modules. All three object code/symbol
comparisons pass against Make. Five bounded runtime checks exercise language,
math, coroutines, built-in POSIX loading and error handling, not privileged
system mutations. Module-specific audit/security behavior, interactive readline
and bootstrap behavior remain open. Nuageinit runtime is not yet qualified.
Evidence: /usr/obj/usr/src/bazel-flua-20261028-r2/qualification/.


### flua lfs/fbsd modules (2026-10-28)

Original module sources are compiled unchanged; both PIC object code and symbols
match Make. Temporary filesystem operations, missing-path errors and fbsd API
argument rejection are checked with the exact built modules. This does not
establish process-spawn/pipe cleanup, privileged filesystem behavior, or audit
coverage of consumers. Keep those runtime/security checks open when qualifying
nuageinit and other privileged Lua users. Evidence:
/usr/obj/usr/src/bazel-flua-modules-20261028-r2/qualification/.


### flua hash module (2026-10-28)

Unchanged lhash.c is compiled against native libmd; object code and symbols match
Make. One-shot, incremental and binary output checks pass on four inputs for
native/Make modules. These checks do not establish context reuse after finalizing,
GC memory erasure, side-channel behavior or privileged consumer audit coverage.
The manual says uppercase hex while the existing implementation emits lowercase;
this pre-existing documentation discrepancy is recorded, not silently changed by
the build migration. Evidence: /usr/obj/usr/src/bazel-flua-hash-20261028-r2/
qualification/{parity.json,runtime/results.json}.


### flua jail module (2026-10-28)

Unchanged lua_jail.c is carried into native jail.so; object code and global
symbols match Make. Loading and seven invalid-type rejection checks pass,
without invoking jail operations. Kernel audit behavior for jail creation,
attachment, removal and parameter changes remains unverified and belongs in
isolated VM runtime qualification. No audit or privilege-enforcement completion
claim follows from these checks. Evidence:
/usr/obj/usr/src/bazel-flua-jail-20261028/qualification/.


### flua UCL module (2026-10-28)

Original lua_ucl.c is carried into native ucl.so with object code/symbol parity.
Typed in-memory configuration parsing, JSON roundtrip and malformed-input
rejection pass against the native libucl dependency. These checks do not qualify
file includes, schema validation, parser resource limits or privileged consumers'
audit behavior. Nuageinit integration remains open. Evidence:
/usr/obj/usr/src/bazel-flua-ucl-20261028/qualification/.


### private libyaml (2026-10-28)

All eight original C sources are declared in the native library target; ordinary
and PIC machine code/global symbols match Make. Build/install qualification does
not establish parser resource limits, malformed-input handling, emitter runtime
behavior or privileged consumers' audit integration. Runtime qualification will
continue through the flua YAML binding and its consumers. Evidence:
/usr/obj/usr/src/bazel-yaml-20261028/qualification/.


### flua YAML binding (2026-10-28)

Four original binding C files and four Lua files are carried forward. Object code
and Lua payload parity pass against Make. Mapping, serialization roundtrip, alias
and syntax-error checks pass using the archived Lua payload. These checks do not
establish hostile-input resource limits, exhaustive YAML semantics, or audit
coverage of privileged configuration consumers. Nuageinit integration remains
open. Evidence: /usr/obj/usr/src/bazel-flua-lyaml-20261028-r2/qualification/.


### flua FreeBSD kenv/linker modules (2026-10-28)

Original kenv.c and linker.c compile unchanged with object code/global-symbol
parity against Make. Manuals and nested installation paths are preserved. Runtime
kernel-environment and module load/unload behavior, privilege denial, cleanup and
kernel audit events remain unqualified; run those checks in an isolated VM.
No host kernel state was changed. Evidence:
/usr/obj/usr/src/bazel-flua-freebsd-20261028/qualification/parity.json.


### combined flua installation (2026-10-28)

All interpreter/module payloads match their qualified component archives. A
staged integration run imports all modules and exchanges YAML data through UCL.
No kernel environment, jail or module-loading operations are exercised; those
privileged behavior/audit gates remain open. This external run is not yet a
Bazel-owned test suite. Evidence:
/usr/obj/usr/src/bazel-flua-complete-20261028/qualification/.


### Bazel-owned flua runtime tests (2026-10-28)

Four maintained cc_test targets now execute the declared native interpreter,
loader, libraries, modules and Lua files. All pass: imports, hash known answer,
YAML/UCL interchange/error and temporary filesystem behavior. Sources/probes of
the interpreter/modules are unchanged. Privileged operation/audit checks remain
open; these tests import jail/kenv/linker without invoking their system mutations.
Evidence: /usr/obj/usr/src/bazel-flua-tests-20261028-r3/test-reports/.


### flua test-input invalidation (2026-10-28)

Added binary SHA-256 digest comparison to the Bazel-owned hash test. An unchanged
repeat used four cached results; this Lua file change reran all four shared-script
tests without compile/link work. Production artifacts stayed byte-identical.
This verifies execution of the updated assertions, not privileged runtime/audit
coverage. Evidence: /usr/obj/usr/src/bazel-flua-cache-qualification-20261028/.


### nuageinit test payload migration (2026-10-28)

Three ATF scripts and fourteen Lua fixtures install byte-identically to Make;
crypt helper code/global symbols match. Existing assertions, including user,
SSH, hostname, timezone and authorization configuration scenarios, are preserved.
These cases have not executed under the new native test path and their audit or
privilege behavior is not qualified. Root-only cases require isolated VM coverage.
Evidence: /usr/obj/usr/src/bazel-nuageinit-tests-20261028-r3/qualification/.


### nuageinit native Lua fixtures (2026-10-28)

Five unchanged fixtures now execute under Bazel with native flua and declared
nuage/lfs inputs. Pathname, file overwrite/append, base64, hostname validation/file
generation and SSH configuration rewriting checks pass under NUAGE_FAKE_ROOTDIR.
No host configuration or users changed. ATF shell-level expectations, live service
behavior and user-management/audit operations remain unqualified. All four flua
regression tests also reran successfully with the extended test launcher.
Evidence: /usr/obj/usr/src/bazel-nuageinit-runtime-20261028/test-reports/.


### pw native build (2026-10-28)

All fifteen original C files are carried forward, including pw_log.c; object code
and symbols match Make. Source scan found no direct audit(), DTRACE, SDT_PROBE
or syslog references in these C files. That does not establish absent kernel
syscall auditing or adequate account-management audit coverage. Review configured
pw logging, failed mutations and kernel audit behavior during isolated runtime
qualification. No user/group operations executed on the host. Evidence:
/usr/obj/usr/src/bazel-pw-20261028/qualification/.


### pw ATF unit execution (2026-10-28)

Seven existing descriptor parsing cases pass with native program/runtime inputs,
including forked invalid/negative/overflow diagnostics and EX_USAGE checks.
Existing unit assertions/stub remain unchanged. This does not qualify user/group
mutation logging, syscall audit, password database locking or privilege handling.
Evidence: /usr/obj/usr/src/bazel-pw-unit-20261028/test-reports/.


### pwd_mkdb native subprocess tests (2026-10-28)

Six existing ATF scenarios pass using native libc/libsys and explicit native rtld
for both harness and generator subprocesses. Real database records and metadata
are checked. Host account databases remain unchanged. Failure preservation and
shell-policy checks here do not establish kernel audit event coverage, concurrent
locking or root-only user-management flows. Evidence:
/usr/obj/usr/src/bazel-pwd-mkdb-native-20261028/test-reports/.


### pwd_mkdb installed ATF artifacts (2026-10-28)

ATF binary/Kyua/debug installation now matches runtime-tests metadata from Make.
Make caught const-dropping casts in the new optional-loader helper; replaced with
checked string copies and reran all six database cases successfully. No assertion
or expected diagnostic was weakened. Broader privilege/audit coverage remains
open. Evidence: /usr/obj/usr/src/bazel-pwd-mkdb-test-install-20261028-r2/.


### DMA mailbox helper (2026-10-28)

Unchanged dma-mbox-create.c carries its existing Capsicum and syslog integration
into the native target; machine code/global symbols match Make. Root:mail and
04554 metadata are preserved. No privilege transition, mailbox write or syslog
runtime event is claimed: qualify success/failure paths and audit behavior in an
isolated VM. Evidence: /usr/obj/usr/src/bazel-dma-mbox-20261028/qualification/.

### 2026-10-28 DMA aliases generators

Native yacc/lex rules now generate the unchanged DMA alias grammar and scanner,
including the explicitly declared yacc interface file. Four generated artifacts
match Make except exact preprocessor path spelling (evidence:
/usr/obj/usr/src/bazel-dma-generators-20261028/generator-parity.json).
No application observability behavior changed. Agent compile/runtime, malformed
aliases, delivery failure logging and privilege behavior remain unqualified.

### 2026-10-28 DMA agent compilation

All twelve agent objects now match Make .text and global/undefined symbols.
Existing delivery, queue ownership and failure syslog calls are carried forward
unchanged. This is build evidence, not verification that logs reach a running
logger. Mail submission, TLS, queue retries, privilege transitions and audit
coverage still need isolated runtime qualification. No probes or audit hooks
were added during this conversion.

### 2026-10-28 DMA agent installation

Installation parity now covers mail-group executable/debug ownership, setgid
mode, restrictive configuration modes, config package tags and manual hardlink.
This does not demonstrate mail delivery or logging at runtime. Queue retries,
SMTP/TLS failure reporting and privileged mailbox behavior remain on the runtime
qualification list. Evidence: bazel-dma-agent-install-20261028/qualification/dma/parity.json.

### 2026-10-28 ypxfr and native RPC libc dependency

Nine ypxfr object bodies and symbols match Make. Existing yp_error/vsyslog
reporting is preserved; no new DTrace or audit instrumentation was added.
Install/debug metadata and executable dependencies now match Make. Five RPC
consumers retain matching symbols/dependencies, and rpcsvc static archives are
byte-identical after the dependency change. Live map transfer, peer validation,
partial-write cleanup, syslog delivery and audit coverage remain unqualified.
Evidence: bazel-ypxfr-install-20261028/qualification/ypxfr/parity.json and
bazel-rpcsvc-native-libc-regression-20261028-r2/regression-parity.json.

### 2026-10-28 Hyper-V helper scripts

All five script payloads are unchanged and installation metadata matches Make.
The scripts consume /etc/rc.subr and network configuration; hv_set_ifconfig also
edits /etc/rc.conf. Interface reconfiguration, virtual-function failover,
command failures and reporting still require isolated Hyper-V runtime testing.
No host networking was changed. No probes/logging hooks were added during this
packaging conversion. Evidence: bazel-hyperv-scripts-20261028/qualification/hyperv/parity.json.

### 2026-10-28 main rc files

Fourteen rc/default/helper payloads and their installation metadata match Make.
No shell source or logging behavior changed. Startup, shutdown, diskless setup,
suspend/resume and network transitions remain runtime qualification requirements.
Existing rc tests and the full rc.d service collection are not covered by this
nonrecursive installation comparison. Evidence: bazel-rc-core-20261028-r2/qualification/rc/parity.json.

### 2026-10-28 always-installed rc.d service groups

Ninety unchanged scripts across fifteen groups now have native installation
metadata matching Make. This carries forward existing service startup/logging
commands, including mac_abacd, syslogd and NFS services, without executing them.
Start/stop/restart behavior, error reporting, rc ordering and service dependencies
remain runtime test requirements; no daemon functionality is established by
script packaging parity. Conditional groups are not covered by this result.
Evidence: bazel-rc-services-20261028/qualification/rc/parity.json.

### 2026-10-28 conditional rc groups using shared settings

Eighteen additional unchanged scripts (audit, jail, PF, NIS, nscd and gssd) now
follow native configuration selection. Enabled and disabled installation payloads
match Make. This establishes selection and metadata parity, not daemon startup,
audit delivery, firewall behavior, jail creation or NIS communication. No service
was started on the host. Other optional rc groups and runtime tests remain open.

### 2026-10-28 all single-option rc service groups

The selected-service table now covers 31 single-option groups, with 158 scripts
including unconditional services when enabled. All-on/all-off payload and
metadata parity pass against Make. No script source changed. This includes SSH,
NTP, sound, wireless and ZFS service scripts but does not prove those services
start, authenticate, log correctly or communicate with hardware. ACPI, Kerberos
alternatives and KTLS conjunction remain separate pending work.

### 2026-10-28 compound rc service selection

ACPI architecture selection, MIT/Heimdal alternatives and KTLS prerequisites now
have native installation expressions. Enabled variants and disabled prerequisites
match Make metadata/payloads. Architecture checks inspect configured dependencies
only. The scripts remain unchanged; power management, Kerberos authentication,
TLS offload, error reporting and boot ordering still need runtime qualification.
No service was started or host configuration changed.

### 2026-10-28 rc ATF installation

All eleven maintained rc shell-test wrappers and Kyua metadata match Make.
No test assertions changed and no cases executed. Installed-system/root cases
need isolation; existing integrity-related cases require applicability review
without reintroducing out-of-scope BIP. Source-fixture tests should use declared
native inputs. Packaging these tests does not prove startup or logging behavior.

### 2026-10-28 safe_eval execution

Both maintained safe_set assertions pass with native Bazel tools in a matching-
kernel QEMU replay. Host execution aborts before assertions due to Capsicum ABI
mismatch. This verifies two shell-input filtering cases only, not general rc
startup or privileged service behavior. Source-path selection uses standard ATF
configuration; assertions and safe_eval implementation are unchanged.

### 2026-10-28 os-release startup fixture cases

Three existing cases pass using native Bazel payloads in matching-kernel replay:
metadata creation, denied install preservation, and input/temporary-file failures.
Their existing fixtures replace external operations with temporary-file seams;
this is not an actual system startup. Missing native env/libutil runtime was
caught and fixed. All rc test installation payloads still match Make. No host
os-release file or installed configuration changed.

### 2026-10-28 SSH/syslog startup fixture tests

Seven existing fixture cases pass with native Bazel payloads in QEMU replay:
key-generation failure handling, disabled/existing key logic, prechecks, socket
preparation/read failures, chroot lists and explicit quoted paths. Existing stubs
and temporary fixtures are preserved. This does not demonstrate live SSH login,
real key generation, syslog delivery or boot ordering. Native /bin/sh is staged
for existing shebangs in the private VM; host state is untouched.

### 2026-10-28 ATF pytest wrapper

Native target preserves the existing source's stderr diagnostics, debug argument
printing and execvp failure reports. The source contains no DTrace probes or
audit calls. This unprivileged test-launch adapter does not introduce a new
privileged policy operation; no new audit instrumentation added. Build and
installation parity pass; actual pytest dispatch/runtime remains unqualified.

### 2026-10-29 ATF shell test installation

All existing shell-test bodies and diagnostics are preserved. Generated wrapper
bytes and the integration interpreter substitution match Make; hierarchy
discovery uses the existing Kyuafile. No new DTrace or audit instrumentation
was needed for this installation-only change. Kernel-module-related and other
ATF test behavior has not been executed or qualified by these archive checks.

### 2026-10-29 runtime-linker test source closure

Restored common.c/common.h to native set_var_test, matching Make's source list.
Its helper functions and ATF failure reporting are now present in the installed
ELF as well as the other fd-loading tests. The broader recursive symbol check
caught the omission. Test source/assertions are unchanged; no new runtime result
or DTrace/audit instrumentation is claimed.

### 2026-10-29 twelve /bin shell suites

Preserved all existing test bodies and diagnostics for chmod, cp, date, hostname,
ln, ls, mkdir, mv, pwd, rm, rmdir and test. No DTrace/audit calls were found in
these shell test bodies; no instrumentation added for installation-only work.
Kyua unprivileged-user and required-file constraints are retained. Runtime and
privileged filesystem behavior are not qualified by these payload comparisons.

### 2026-10-29 imported dd/expr/sleep suites

Existing test assertions and diagnostics are preserved. expr applies exactly
Make's command/diagnostic substitutions; sleep's missing Make registration is
restored. This change concerns test installation, not production dd/sleep probes
or runtime audit coverage. No new instrumentation or runtime success claimed.

### 2026-10-29 /bin aggregation

No production sources or probe declarations changed. Chflags test installation
preserves its existing assertions/diagnostics. Pkill's redundant direct libelf
link was removed while retaining libkvm's declared dependency. Aggregate build
and ELF interface checks do not establish live tracing, audit or process-control
runtime behavior; those gates remain separate.

### 2026-10-29 /sbin shell suite installation

Existing test bodies and diagnostics preserved for md5, mdconfig, nvmecontrol,
route, bectl and growfs. No production source or DTrace/audit declaration was
changed. A source scan found no explicit SDT/DTRACE/audit references in their
C/header files; this is an instrumentation review candidate, not evidence that
kernel-level syscall audit/tracing is absent. Installation parity does not prove
runtime tracing, audit, ZFS, device or network behavior.

### 2026-10-29 devd client test

Preserved both stream and seqpacket test bodies and diagnostics. No runtime
probe/audit qualification performed. Production devd migration is still pending;
Make conditionally compiles devd_provider.d with WITH_DTRACE, which must be
carried into its native graph. The current devd BUILD file only installs nvmf.conf.

### 2026-10-29 devd provider migration

Native devd now carries devd_provider.d through header generation, compiled-object
probe rewriting and provider linkage. Provider attributes, argument mappings,
function/probe schemas and site counts match fresh Make output: nine ordinary
and twelve enabled sites validated against function bounds and instruction bytes.
DTrace-disabled output has no DOF. No live probe firing or audit runtime claim.

### 2026-10-29 md5 archive/Casper selection

No production source or probe/audit declaration changed. Casper selection now
matches Make's optional capability-service integration. ELF parity verifies the
selected dependency interface, not live capability-service or audit behavior.

### 2026-10-29 recursive /sbin parity fixes

No production sources or probe definitions changed. mdconfig drops redundant
direct libbsdxml/libsbuf linkage while preserving libgeom's own dependency graph.
Installation and ELF interface checks do not establish live tracing, audit,
device-management, network or ZFS behavior. Those runtime gates remain open.

### 2026-10-29 resizewin, runat, mdo, pom and mididump

No explicit SDT/DTRACE/audit references found in these five utility C/header
sources. Source scan is not evidence of absent kernel syscall tracing or audit.
No sources modified. mdo's credential/authorization behavior warrants a dedicated
runtime audit review; resizewin terminal and mididump device behavior also remain
unqualified. Current evidence covers installation and ELF interfaces only.

### 2026-10-29 command, lorder and ssh-copy-id

Script bodies and lorder test assertions are installed unchanged. No probes or
audit hooks added or removed. ssh-copy-id's remote authentication/key-installation
behavior was not exercised; installed byte equality is not runtime qualification.

### 2026-10-29 newgrp/passwd

No explicit SDT/DTRACE/audit references found in these command sources; passwd
includes syslog.h and delegates authentication/password changes through PAM.
That scan does not determine kernel or PAM audit coverage. Preserve sources and
review authentication success/failure audit behavior during VM qualification.
No runtime authentication or credential operation was performed in this batch.

### 2026-10-29 su audit and provider migration

Preserved existing audit_submit call sites for authentication/account/session
outcomes and the su provider. Enabled binary matches Make's probe schemas and
two patched ordinary sites, with libbsm declared; disabled configuration removes
the audit dependency and DOF. Sources unchanged. Live audit success/failure
records, probe firing and PAM/credential semantics require VM qualification.

### 2026-10-29 rctl, who and gcore

No explicit SDT/DTRACE/audit references found in these command C/header sources.
This does not establish absence of kernel tracing/audit. No source modifications.
Review resource-control updates and process-attachment/core-dump auditing during
VM runtime qualification; current evidence covers installation and ELF interfaces.

### 2026-10-29 w/uptime

No explicit SDT/DTRACE/audit references found in local w C/header sources.
Production sources and shared ps formatter unchanged. Kernel/libkvm process-query
and login-session behavior remain runtime qualification items; source scanning
and ELF parity do not establish live tracing/audit coverage.

### 2026-10-29 sockstat

Preserved socketsnapshot provider and tracing wrapper. Native/Make schemas and
two ordinary/two enabled patched sites match; disabled variant omits DOF. No
explicit audit references found in command C/header sources; kernel auditing may
still apply. Live snapshot tracing, Casper IPC and output tests remain pending.

### 2026-10-29 sockstat parsing tests

Eleven maintained parsing cases executed successfully through native Bazel ATF
runners; assertions and source preserved. These cases test port selection parsing,
not live socket snapshot probes, Casper IPC, kernel auditing or service behavior.

### 2026-10-29 netstat

No explicit DTRACE/SDT/audit references found in command C/header sources and no
provider in its maintained Makefile. No instrumentation added or removed. Source
scan does not establish kernel tracing/audit coverage; live statistics and route
query behavior remain runtime qualification items.

### 2026-10-29 mkuzip

No explicit DTRACE/SDT/audit references found in local mkuzip C/header sources.
No instrumentation or production sources changed. Compression/thread scheduling,
image mounting, kernel tracing and audit behavior remain runtime qualification
items; installation/ELF parity alone does not establish them.

### 2026-10-29 etdump

No explicit DTRACE/SDT/audit references found in local etdump C/header sources.
No instrumentation/source modifications. Parsing real and malformed boot images,
including shared conversion routines, remains a runtime qualification item.

### 2026-10-29 mkimg

No explicit DTRACE/SDT/audit references found in local mkimg C/header sources.
No sources/instrumentation changed. Installation and ELF parity do not qualify
image layout, sparse I/O, format compatibility, or kernel/device audit behavior.
Existing image/offset tests remain to be migrated and executed.

### 2026-10-29 mkimg test declarations (not runtime-qualified)

The 160 image-format/scheme/geometry/sector cases and 10 partition-offset
regressions are declared with original shell bodies and expected fixtures.
Execution is blocked at source-built jot fixture generation by the already
recorded host/source Capsicum rights ABI mismatch. No DTrace probes or audit
hooks were introduced or removed. No runtime, image bootability, disk I/O,
memory, or performance claim follows from this batch. See checkpoint evidence.

Mkimg follow-up: declared bootstrap jot resolves fixture generation; exact
installation parity passes in bazel-mkimg-tests-20261029-r4. Native ATF startup
still hits the documented host Capsicum ABI failure; no image/runtime or
performance qualification is claimed. Original probes/audit behavior is unchanged.

### 2026-10-29 morse, random and vtfontcvt

Native migration preserves the maintained production sources. Focused source
inspection found no direct DTrace/SDT or audit submission calls. Morse retains
its optional speaker/TTY access and ioctls; those device paths require separate
runtime qualification. Random retains its normal entropy/file paths, and
vtfontcvt its output file/font compression behavior. No new privileged boundary
or observability mechanism was introduced; syscall audit coverage is not
established by build/metadata parity. Device and file-format runtime coverage
remains open rather than adding migration-only probes.

### 2026-10-29 wg

Native migration retains all subcommands and the FreeBSD interface-control and
userspace IPC sources. Focused inspection found no direct DTrace/SDT or audit
submission hooks. Interface/key configuration is security-sensitive: system
qualification should check authorization and syscall audit behavior without
logging private keys. No migration-only instrumentation was added. Build and
installation parity do not qualify live interface changes, peer handshakes,
cryptographic vectors, credential boundaries or observability of updates.

### 2026-10-29 iscsictl / libiscsiutil

Migration retains libiscsiutil syslog handling, CHAP processing and iscsictl's
CAM/iSCSI ioctls. Focused inspection found no direct DTrace/SDT or audit submission
hooks. Session creation/modification/removal, credential handling and module/device
access need VM qualification and audit review. Existing logging is not proof of
security audit coverage; secrets must not be added to instrumentation. No live
sessions, device operations or source instrumentation changes occurred here.

### 2026-10-29 genl and quota

Native migration preserves existing sources and quota's setuid installation
metadata. Focused inspection found no direct DTrace/SDT or audit submission
hooks. Installed credential behavior, quota authorization, remote RPC and
netlink interaction require separate runtime qualification; metadata parity
alone proves none of these. No migration-only instrumentation was introduced.

### 2026-10-29 xo CLI

Native migration preserves the formatting CLI and library calls. Focused CLI
source inspection found no direct DTrace/SDT or audit submission hooks. No new
privileged boundary or instrumentation is introduced. Format/error/locale tests
remain pending; successful linking to libxo is not functional output proof.

Xo test follow-up (2026-10-29): all eight maintained format cases are declared
with unchanged assertions and fixtures. Recursive installation parity passes;
the attempted text case fails in ATF startup on the incompatible host Capsicum
ABI. Formatting/runtime behavior and observability remain unqualified by this
attempt. No production instrumentation or authority behavior changed.

### 2026-10-29 pkgconf / libpkgconf

Maintained package audit-log handling in libpkgconf/audit.c is retained. This
logs package-resolution activity; it is not evidence of OS security-audit
integration. No production instrumentation or privilege boundary was changed.
Environment-controlled paths, sysroot handling and downstream build behavior
remain runtime qualification items. CLI install parity does not establish them.

### 2026-10-29 bomtool and spdxtool

Native migration retains package metadata, licensing and serialization sources.
Focused inspection found no direct DTrace/SDT or OS audit submission hooks.
Build/install parity does not validate generated inventory correctness or license
interpretation. Functional document and input-error coverage remains open; no
new privileged boundary or migration-only instrumentation was introduced.

### 2026-10-29 mail

Native rules retain all 23 maintained C sources and five local headers.
Focused C/header scan found no explicit DTrace/SDT, audit_submit/auditon or
setuid/setgid call sites. No probes or audit calls were removed or invented.
Four maintained signal/dead.letter tests pass with the native mailx executable;
mail delivery, mailbox permissions and editor/shell invocation remain runtime
coverage gaps. Consider mail submission/error observability in a separate
behavioral review; this build migration introduces no production policy changes.

### 2026-10-29 whois and FTP client

Focused WHOIS/tnftp source/header scan found no explicit DTrace/SDT,
audit_submit/auditon or setuid/setgid call sites. Native rules retain all
maintained sources and FTP IPv6 configuration without adding/removing probes.
Network transactions, credentials, transfers, proxy/active/passive paths and
WHOIS referrals remain runtime coverage gaps. Any new audit policy needs a
separate behavioral/security review, not inferred from build/install parity.

### 2026-10-29 fortune group

Fortune, strfile and unstr retain their maintained source and shared format
header. Focused source inspection found no explicit DTrace/SDT/audit-submit
integration to carry forward. Exact installed tip/index bytes and three ELF
pairs are compared; random choice, regex/locale behavior and malformed database
handling remain runtime coverage gaps. Index generation executes the declared
native strfile; it does not substitute a synthetic database or host PATH tool.

### 2026-10-29 locate group

Native rules preserve locate.bigram's Capsicum helper calls and all source/header
inputs; no explicit DTrace/SDT/audit_submit/auditon sites were found in focused
C/header scanning. Fifteen host runtime encoding/query comparisons succeeded;
both Make/native bigram binaries fail host loading for missing
cap_rights_intersect@FBSD_1.9 and remain unqualified. Maintenance scripts and
filesystem visibility/privacy behavior require separate runtime qualification.
No source checks or capability calls were removed to bypass host limitations.

### 2026-10-29 tip/cu

Native rules preserve ACULOG and PRISTINE, loginit/logent and the maintained
seteuid/setegid transitions. Source scan found no explicit DTrace/SDT or
OS audit_submit/auditon calls. ACU accounting is not OS audit integration.
Keep serial sessions, lock ownership, privilege transitions, shell escapes,
transfers and logging/privacy behavior on the runtime review list. No source
behavior or privilege checks were modified to achieve build parity.

### 2026-10-29 man/mandoc

Native rules preserve the man shell frontend and all 61 formatter/database C
sources. Focused mandoc C/header scan found no explicit DTrace/SDT or
OS audit_submit/auditon integration. Rendering evidence covers three pages and
five formats with explicit SDK libraries; host libc failure remains recorded.
Manual-database writes, package-trigger execution and man pager/shell lookup
remain runtime review items. Package trigger contents and application source
policy were not modified as part of the migration.

### 2026-10-29 host/drill

Native targets retain all maintained DNS-client sources, resolver/crypto
library dependencies and drill's trust-anchor default. Focused client C/header
scan found no explicit DTrace/SDT or OS audit_submit/auditon integration.
DNSSEC validation failures, resolver transport/timeouts and trust-anchor
loading remain runtime/observability review items. No audit/probe hooks or
security decisions were changed to obtain build parity.

### 2026-10-29 gprof

Native rules retain all maintained profiling-analysis sources and explanatory
data. Focused C/header scan found no explicit DTrace/SDT or audit_submit/auditon
sites. gprof profile analysis is distinct from DTrace probe integration; this
build check does not establish producer instrumentation or profiling accuracy.
Profile generation, kernel inputs and call-graph/output checks remain open.

### 2026-10-29 truss

Native build retains ptrace/process-descriptor handling, Capsicum helpers,
syscall filters and libsysdecode. No explicit DTrace/SDT or audit_submit/auditon
sites were found in focused local C/header scanning; syscall observation through
ptrace is distinct from adding DTrace/audit integration. All 17 maintained ATF
cases are declared but fail before their bodies at the documented host Capsicum
ABI mismatch. None is runtime-qualified. Preserve process lifecycle, ABI
translation, syscall filtering and privilege/capability checks for matching-kernel
qualification; no source checks were weakened to bypass this host limitation.

### 2026-10-29 bmake

Native rules retain meta/trace and filemon support, including declared kernel
filemon ioctl headers. No explicit DTrace/SDT or audit_submit/auditon sites were
found in focused source scanning. Filemon records are distinct from DTrace/OS
audit integration. 398 selected maintained unit-output comparisons and Lua
expectation check pass; /dev/filemon-dependent cases are excluded by the suite
and remain open, along with real ports/meta-mode dependency monitoring.

### 2026-10-29 bc/dc

Native targets preserve arithmetic/runtime sources, generated libraries/help,
error handling, NLS catalogs and libedit. Focused C/header scanning found no
explicit DTrace/SDT or audit_submit/auditon sites. Maintained selected bc/dc
suites pass with saved native binaries; generated/problematic cases, interactive
history/terminal and locale coverage remain open. No runtime/security logic or
expected test outputs changed to obtain build or suite parity.

### 2026-10-29 bc/dc fixture installation follow-up

Native tests-enabled installation now includes the complete maintained fixture
patterns and both plain test wrappers, verified against Make. No production
source, expectations, probes or audit behavior changed. Earlier host suite
passes remain separate from native Bazel test registration and installed-image
runtime qualification, which are still outstanding.

### 2026-10-29 Bluetooth user libraries and clients

Reviewed lib/libbluetooth, lib/libsdp and usr.bin/bluetooth source/build files.
No explicit DTrace provider/SDT probes or direct audit calls were found in these
components. Native declarations preserve their maintained source inventory;
no instrumentation was removed. Review candidates include rfcomm_sppd session
establishment/failure and service registration through libsdp. This is an
observability follow-up, not a claim that kernel socket auditing is absent.
Kernel Bluetooth modules and operational auditing were not qualified here.

### 2026-10-29 lutok

No explicit DTrace/SDT or direct audit calls found in contrib/lutok or
lib/liblutok. The native ordinary/PIE libraries preserve all maintained sources.
Lua exception translation and stack cleanup need consumer runtime coverage;
archive parity alone does not qualify those behaviors.

### 2026-10-29 SQLite

No explicit DTrace/SDT or direct audit calls found in the maintained sqlite3.c
amalgamation or lib/libsqlite3 build files. Native build preserves that source
and uses native libthr, whose separate instrumentation is retained. SQLite
transaction/locking/recovery behavior needs runtime tests through consumers;
binary/installation comparisons do not qualify it.

### 2026-10-29 Kyua

No explicit SDT/DTrace or direct audit calls found in reviewed Kyua C++ sources.
Native source inventory preserves logging, results and jail implementation.
Jail/module preparation remains an audit-review candidate; no privileged
operation was exercised. Plain-test reporting passed with host runtime libraries.

### 2026-10-29 mlx4 user provider

No explicit SDT/DTrace or direct audit calls found in libmlx4 sources/build files.
Native target retains all seven maintained source files. RDMA resource lifecycle,
error paths and kernel/provider observability require hardware/runtime review;
archive/ELF parity does not qualify them. No kernel driver conversion is claimed.

### 2026-10-29 cxgb4 and irdma user providers

No explicit DTrace/SDT or direct audit calls found in the reviewed provider
sources/build files. Native targets retain all maintained sources. Queue and
completion errors, memory registration and device lifecycle observability need
hardware/runtime review; no RDMA operation was exercised by build parity checks.

### 2026-10-29 libibverbs utilities

No explicit DTrace/SDT or direct audit calls found in reviewed libibverbs example
sources or utility build files. Native source inventory preserves diagnostics.
Device opening, memory registration and queue lifecycle remain observability
review candidates; no claim about kernel-side auditing or probes follows from
this userland source scan. Hardware behavior remains unqualified.

### 2026-10-29 librdmacm and consumers

No explicit SDT/DTrace or direct audit calls found in reviewed librdmacm C/header
sources. Native declarations preserve maintained diagnostics and source selection.
Connection/address resolution, multicast and error paths remain runtime and
observability-review candidates. No hardware operations were performed; these
build comparisons do not assess kernel auditing or driver instrumentation.

### 2026-10-29 ibumad and ibmad

No explicit SDT/DTrace or direct audit calls found in the reviewed management
library sources/build files. Native targets preserve source inventory and existing
diagnostics. Management-datagram routing, timeout and permission failures remain
runtime/observability-review candidates. No device operations were exercised.

### 2026-10-29 osmcomp and ibstat

No explicit SDT/DTrace or direct audit calls found in the reviewed common-library,
ibstat and shared diagnostic C sources. Native targets preserve logging and all
selected sources. Thread/timer lifecycle, device status queries and management
operation error paths remain runtime/observability-review candidates. No device
operations were exercised by these structural build comparisons.

### 2026-10-29 libibnetdisc and optional diagnostics

No explicit SDT/DTrace or direct audit calls found in reviewed libibnetdisc and
infiniband-diags C/C++ sources. Native targets preserve existing diagnostics.
Discovery/cache lifecycle, management writes and failure reporting remain runtime
and observability-review candidates. No port/configuration-changing commands or
hardware queries were executed by this build qualification.

### 2026-10-29 OpenSM vendor/core libraries

No explicit SDT/DTrace or direct audit calls found in reviewed libvendor and
osm_log/osm_mad_pool/osm_helper sources. Native declarations preserve logging.
Management-datagram lifecycle and permission failures remain runtime/audit-review
candidates. No subnet-manager or privileged network operation was executed.

### 2026-10-29 OpenSM executable

No explicit SDT/DTrace or direct audit calls found in reviewed OpenSM C/lexer/
parser sources. Native declaration preserves logging and source inventory.
Subnet changes, QoS configuration, console commands and permission/error paths
remain runtime and audit-review candidates. No daemon or hardware operation ran.

### 2026-10-29 libibcm and OFED aggregate

No explicit SDT/DTrace or direct audit calls found in reviewed libibcm sources.
Native target retains the maintained cm.c implementation. Connection-management
permission/error paths remain runtime/audit-review candidates. Aggregate parity
preserves existing component sources but adds no claim about kernel probes or
hardware behavior; no RDMA device operation was performed.

### 2026-10-29 LLVM Demangle

No explicit SDT/DTrace or direct audit calls found in reviewed Demangle sources
and headers. Native component preserves source inventory and assertion selection.
Malformed-input/resource-consumption runtime coverage remains unqualified; no
compiler or whole-toolchain instrumentation coverage is claimed.

### 2026-10-29 LLVM minimal Support/TableGen

Inspected the selected Support/TableGen sources for DTRACE, SDT_PROBE, AUDIT and
audit_submit references; none found. No probes or audit integration were removed.
This internal build-tool library does not by itself justify adding privileged
operation audit events. TableGen execution and complete compiler/runtime tracing
remain outside this archive comparison.

### 2026-10-29 llvm-min-tblgen bootstrap

Three maintained generator source files are carried into the native graph.
No program-source instrumentation was changed. Native libthr remains a declared
dependency, preserving its configured DTrace generation path. Qualification here
executes value-type generation only; no tracing-session claim is made.

### 2026-10-29 full LLVM TableGen bootstrap

All 72 maintained source entries are represented. A scan of TableGen sources for
DTRACE, SDT_PROBE and audit_submit found no matches. No instrumentation was
removed or upstream source changed. Native runtime library dependencies retain
their existing configured instrumentation; no tracing-session test was run.

### 2026-10-29 Clang TableGen bootstrap

The 22 generator sources plus RISCVVIntrinsicUtils.cpp retain their source
behavior. DTRACE, SDT_PROBE and audit_submit scans found no matches; no probes
were removed. This build-time code generator introduces no privileged service
operation requiring a new audit event. Runtime tracing sessions were not tested.

### 2026-10-29 Clang diagnostic generated headers

This batch adds generation actions only and changes no generator or compiler
sources. All maintained diagnostic families are retained; no probes or audit
hooks were removed. Actual compiler diagnostic behavior remains to qualify after
native compiler linkage.

### 2026-10-29 Clang attribute definitions

Only generation declarations/provider wiring changed. Maintained AST, Sema and
serialization definitions are retained byte-for-byte against the reference. No
generator/compiler source instrumentation was changed. Runtime behavior remains
unqualified until the consuming compiler is built and tested.

### 2026-10-29 AST generation and inventory correction

Only generator declarations/header providers changed. Three previously omitted
attribute generation recipes are now represented; no source probes or audit hooks
were changed. Generated AST/attribute byte parity does not establish runtime
instrumentation or compiler behavior.

### 2026-10-29 Clang architecture builtin definitions

Generation declarations and one Make prerequisite correction only; no compiler or
TableGen source instrumentation changes. Target runtime/probe behavior is not
established by generated-definition byte comparisons.

### 2026-10-29 Clang builtin tables

Only generation declarations and a Make prerequisite correction changed. No
compiler/generator sources, probes or audit integration were modified. Generated
byte parity does not establish builtin runtime behavior.

### 2026-10-29 libclang generated-header aggregate

All 136 maintained generated headers are represented with exact path/payload
comparison. No compiler/generator sources or instrumentation changed. Static
analyzer registration output is included; this does not qualify analyzer execution
or diagnostic instrumentation.

### 2026-10-29 Clang lexer

All 25 maintained Lex sources are carried into native compilation without source
changes. This component consumes diagnostic/attribute definitions rather than
introducing a privileged service operation. No instrumentation was removed;
lexer runtime and tracing behavior remain to qualify with the linked compiler.

### 2026-10-29 Clang parser and directive definitions

All 18 maintained Parse sources are represented without source changes. Existing
instrumentation is preserved; this object/generator comparison does not establish
parser runtime or tracing behavior. No new privileged service operation is added.

### 2026-10-29 Clang serialization

All 17 maintained sources are represented without source changes. Scan for DTRACE,
SDT_PROBE and audit_submit found no matches. No probes/audit hooks were removed;
module/PCH runtime behavior remains unqualified until compiler linkage/tests.

### 2026-10-29 LLVM target-parser definitions

Only source-definition exports, generation actions and header providers changed.
No compiler/backend source instrumentation was changed. Target runtime/tracing
behavior is outside this generated-output comparison.

### 2026-10-29 Clang Basic

All 74 maintained sources are represented, including target implementations and
version handling. Scan for DTRACE, SDT_PROBE and audit_submit found no matches.
No source instrumentation changed. Actual compiler target/runtime behavior remains
outside the object-symbol comparison.

### 2026-10-29 Clang AST

109 mandatory plus one LLDB-selected source are represented without source changes.
DTRACE, SDT_PROBE and audit_submit scan found no matches. No instrumentation was
removed. Bytecode/constexpr runtime and debugger interactions remain unqualified
until compiler linkage and execution tests.

### 2026-10-29 Clang Sema

All 86 maintained Sema sources are represented without source changes. DTRACE,
SDT_PROBE and audit_submit scan found no matches. No probes/audit hooks were removed.
Semantic/diagnostic runtime behavior awaits linked compiler tests.

### 2026-10-29 LLVM intrinsic/runtime-call definitions

Generation declarations only; no compiler, runtime-library, probe or audit source
changes. Exact table parity does not establish runtime-call behavior or target
instrumentation correctness.

### 2026-10-29 Clang CodeGen

All 100 maintained CodeGen sources are represented without source changes. Scan
for DTRACE, SDT_PROBE and audit_submit found no matches. No instrumentation was
removed. Emitted-code instrumentation and runtime behavior await linked compiler
and system tests; object-symbol comparison is not proof of those properties.

### 2026-10-29 Clang Driver

Native Driver covers 75 maintained sources; no compiler sources, probes or audit
behavior were changed. Per-object symbol and archive inventory checks pass; full
compiler execution/tool discovery and runtime observability remain unqualified.
See bazel-clang-driver-qualification-20261029 for retained evidence.

### 2026-10-29 Clang Frontend

All 38 Frontend sources retain their original source behavior. Object symbols
and archive membership match Make; compiler diagnostics/module runtime and
observability are not yet qualified. No probes or audit hooks were changed.
Evidence: bazel-clang-frontend-qualification-20261029.

### 2026-10-29 Clang Analysis

Native Analysis preserves 22 core and eight clang_full source selections without
source/probe/audit changes. Default and reduced configurations match fresh Make
object symbols and archive inventories. Runtime analysis diagnostics remain
unqualified. Evidence: bazel-clang-analysis[-minimal]-qualification-20261029.

### 2026-10-29 Clang StaticAnalyzer

190 maintained sources compile with matching per-object symbols/archive inventory;
clang_full=false rejects explicit component requests. No source/probe/audit changes.
Checker diagnostics, analyzer runtime and Z3 support remain unqualified. Evidence:
bazel-clang-static-analyzer-qualification-20261029.

### 2026-10-29 Clang Tooling

21 maintained sources match Make object symbols and archive inventory. No source,
probe or audit changes. Dependency scanning, compilation-database handling and
refactoring runtime remain unqualified. Evidence:
bazel-clang-tooling-qualification-20261029.

### 2026-10-29 Clang support component batch

APINotes, ASTMatchers, CrossTU, Edit, ExtractAPI, FrontendTool, Index, InstallAPI
and Rewrite retain their maintained sources/probes/audit behavior. All 34 object
symbol comparisons and nine archive inventories pass. Runtime behavior remains
unqualified. Evidence: bazel-clang-support-components-qualification-20261029.

### 2026-10-29 Clang Format

20 core plus one optional source preserve original probe/audit/source behavior.
Default and both optional selectors pass object/archive checks; formatter runtime
and diagnostics remain unqualified. Retained evidence:
bazel-clang-format[-enabled|-extras]-qualification-20261029.

### 2026-10-29 libclang aggregate

Default 839-source inventory/archive/symbol multiplicities match Make references;
reduced 640-source selection matches expanded Make. No compiler/probe/audit source
changes. This is an object aggregate; compiler execution, emitted code and runtime
observability remain unqualified. Evidence: bazel-clang-aggregate-qualification-20261029.

### 2026-10-29 LLVM IR

All 77 maintained IR sources match Make object symbols/archive inventory. No source,
probe or audit changes. IR verifier/runtime, optimization behavior and emitted-code
observability remain unqualified. Evidence: bazel-llvm-ir-qualification-20261029.

### 2026-10-29 LLVM Analysis

119 maintained sources match Make object symbols/archive membership. No source,
probe or audit changes. Analysis runtime, optimization semantics and emitted-code
observability remain unqualified. Evidence: bazel-llvm-analysis-qualification-20261029.

### 2026-10-29 LLVM Transforms

311 core/315 extras objects preserve source/probe/audit behavior and match Make
symbol/archive references. Missing private .def dependency was declared; no compiler
source workaround. Transform semantics and emitted-code observability remain
unqualified. Evidence: bazel-llvm-transforms[-extras]-qualification-20261029.

### 2026-10-29 LLVM CodeGen

311 default source objects match Make symbols/archive inventories. Source-selection
checks cover default/no-LLD/extras variants. No compiler/probe/audit source changes.
Machine-code generation, debug-location behavior and runtime observability remain
unqualified. Evidence: bazel-llvm-codegen-qualification-20261029.

### 2026-10-29 LLVM MC

84 default source objects match Make symbols/archive inventories; default/reduced
source selections match expanded Make. No compiler/probe/audit source changes.
Assembler/disassembler and encoded instruction behavior remain unqualified.
Evidence: bazel-llvm-mc-qualification-20261029.

### 2026-10-29 LLVM IR support batch

Bitcode, Bitstream, AsmParser, IRReader, IRPrinter, Linker and CodeGenTypes preserve
source/probe/audit behavior. All 16 default objects and eight extras-enabled Bitcode
objects match Make symbols/archive inventories. Parsing/linking/bitcode runtime
remains unqualified. Evidence: bazel-llvm-ir-support-qualification-20261029 and
bazel-llvm-bitcode-extras-qualification-20261029.

### 2026-10-29 LLVM Object/BinaryFormat

45 default objects match Make symbols/archive inventories; three source selections
match expanded Make. No source/probe/audit changes. Object parser/writer/relocation
runtime behavior remains unqualified. Evidence:
bazel-llvm-object-formats-qualification-20261029.

### 2026-10-29 LLVM ProfileData/Remarks/CGData

39 default sources match Make source/object/archive inventories. No source/probe/
audit changes. Profiling, coverage, optimization remarks and codegen-data runtime
behavior remain unqualified. Evidence: bazel-llvm-profile-qualification-20261029.

### 2026-10-29 LLVM DebugInfo

93 default and 188 extras sources match Make source/object/archive inventories.
No compiler/probe/audit source changes. Debug format parsing, symbolization and
debugger behavior remain unqualified. Evidence:
bazel-llvm-debug[-extras]-qualification-20261029.

### 2026-10-29 LLVM SandboxIR/TextAPI

31 default sources match Make source/object/archive inventories. No source/probe/
audit changes. IR tracking and text-stub runtime behavior remain unqualified.
Evidence: bazel-llvm-sandbox-textapi-qualification-20261029.

### 2026-10-29 LLVM frontend and driver support

20 maintained sources match Make object/archive inventories; two generated option
tables match bytes. No compiler/probe/audit source changes. Tool-driver, OpenMP and
offload runtime remains unqualified. Evidence:
bazel-llvm-frontend-drivers-qualification-20261029.

### 2026-10-29 LLVM TargetParser

13 maintained sources match Make source/object/archive inventories after fixing
reference-helper generation ordering. No compiler/probe/audit source changes.
Runtime CPU detection and cross-target behavior remain unqualified. Evidence:
bazel-llvm-targetparser-qualification-20261029.

### 2026-10-29 LLVM LTO/Passes

11 default objects match Make symbol/archive inventories; default/reduced source
selections match expanded Make. No compiler/probe/audit source changes. LTO,
pass-pipeline and plugin runtime behavior remain unqualified. Evidence:
bazel-llvm-lto-passes-qualification-20261029.

### LLVM ObjectYAML (2026-10-29)

The new 11-source component preserves upstream sources and compile-time contracts.
No DTrace probes or audit hooks added; object symbol parity does not establish
runtime observability. YAML conversion/error paths await linked-tool runtime tests.
Evidence: `/usr/obj/usr/src/bazel-llvm-objectyaml-qualification-20261029`.

### LLVM DWARFLinker (2026-10-29)

The 17-source optional debug-info linking component preserves upstream sources.
No probes or audit hooks added. Symbol parity does not establish runtime error
reporting or observability; linked-tool debug-info tests remain required. Evidence:
`/usr/obj/usr/src/bazel-llvm-dwarflinker-qualification-20261029`.

### LLVM ObjCopy (2026-10-29)

The 22-source object transformation component preserves upstream implementation.
No DTrace probes/audit hooks added. File mutation and malformed-input diagnostics
require linked llvm-objcopy runtime tests; compile/symbol parity does not prove them.
Evidence: `/usr/obj/usr/src/bazel-llvm-objcopy-qualification-20261029`.

### Installed LLVM Support (2026-10-29)

155 default C/C++/assembly objects preserve upstream sources. No new probes/audit
hooks added. Signal handling, process spawning, filesystem operations, threading,
compression and hashing need linked-tool/runtime tests; symbol parity does not
establish those semantics or performance. Evidence:
`/usr/obj/usr/src/bazel-llvm-support-qualification-20261029`.

### LLVM ExecutionEngine / ORC / JITLink (2026-10-29)

108 extras-enabled object comparisons cover upstream GDBRegistrationListener and
Orc/TargetProcess/JITLoaderGDB, including __jit_debug_descriptor and
__jit_debug_register_code machinery. No new probes/audit hooks were added. Runtime
debugger interaction, code registration/unregistration, EH frames, generated-code
memory permissions and remote process diagnostics still require linked-tool tests.
Evidence: `/usr/obj/usr/src/bazel-llvm-executionengine-qualification-20261029`.

### LLVM Target / XRay / DWARFCFIChecker / DWP / Debuginfod / MCA (2026-10-29)

48 component objects preserve upstream sources; no new probes/audit hooks added.
XRay trace processing and unwind analysis are included, but trace collection and
end-to-end diagnostics remain unqualified. LLVM curl/httplib are disabled in maintained
configuration: no HTTP behavior claim. Debug package writes and target diagnostics
need linked-tool tests. Evidence:
`/usr/obj/usr/src/bazel-llvm-toolsupport-qualification-20261029`.

### X86 backend generated tables (2026-10-29)

15 native outputs match Make bytes. No probe/audit changes; generated-code tracing,
backend diagnostics and execution remain unqualified. Evidence:
`/usr/obj/usr/src/bazel-llvm-x86-tables-qualification-20261029`.

### X86 backend (2026-10-29)

87 extras-enabled objects preserve upstream sources, including speculative-execution
and load-value-injection mitigation passes and unwind/debug machinery. No DTrace
probe/audit changes. ELF type/binding/visibility parity is checked; initial missing
hidden-visibility build is rejected. Runtime mitigation correctness, unwind behavior
and generated-code tracing remain unqualified. Evidence:
`/usr/obj/usr/src/bazel-llvm-x86-backend-qualification-20261029`.

### ARM backend (2026-10-29)

14 generated tables match Make bytes; 66 backend objects match ELF symbol type,
binding, visibility and defined state. Upstream sources unchanged, no new probes/
audit hooks. Target diagnostics, unwind/debug behavior and execution/tracing of
generated ARM code still require runtime qualification. Evidence under
`/usr/obj/usr/src/bazel-llvm-arm-tables-qualification-20261029` and
`/usr/obj/usr/src/bazel-llvm-arm-backend-qualification-20261029`.

### PowerPC backend generated tables (2026-10-29)

12 generated tables match Make bytes. No source probes or audit hooks changed;
backend diagnostics and generated-code execution/tracing remain unqualified.
Evidence: `/usr/obj/usr/src/bazel-llvm-powerpc-tables-qualification-20261029`.

### PowerPC backend (2026-10-29)

54 backend objects preserve upstream sources and match Make ELF symbol type,
binding, visibility and defined state. No added DTrace probes/audit hooks. Backend
diagnostics, unwind/debug behavior and generated-code tracing/execution still need
runtime qualification. Evidence:
`/usr/obj/usr/src/bazel-llvm-powerpc-backend-qualification-20261029`.

### AArch64 backend tables (2026-10-29)

20 generated outputs match Make bytes, including four GlobalISel combiner/lowering
tables. No source probe/audit changes. Runtime backend diagnostics, unwind/debug
behavior and generated-code tracing/execution remain unqualified. Evidence:
`/usr/obj/usr/src/bazel-llvm-aarch64-tables-qualification-20261029`.

### AArch64 backend (2026-10-29)

77 installed-world backend objects preserve upstream sources and match Make ELF
symbol type/binding/visibility/defined state. Disassembly, external symbolization and
code-generation sources included; no new DTrace probes/audit hooks. Runtime target
diagnostics, unwind/debug behavior and generated-code execution/tracing remain open.
Evidence: `/usr/obj/usr/src/bazel-llvm-aarch64-backend-qualification-20261029`.

### RISC-V backend tables (2026-10-29)

20 native generated outputs match Make bytes, with each regular/GlobalISel input
closure verified. No source probes/audit hooks changed. Backend diagnostics, unwind/
debug behavior and generated-code execution/tracing remain unqualified. Evidence:
`/usr/obj/usr/src/bazel-llvm-riscv-tables-qualification-20261029`.

### RISC-V backend (2026-10-29)

63 extras-enabled objects preserve upstream sources and match Make ELF symbol
type/binding/visibility/defined state. No new probes/audit hooks. Runtime target
diagnostics, unwind/debug behavior, MCA behavior and generated-code execution/tracing
still need qualification. Evidence:
`/usr/obj/usr/src/bazel-llvm-riscv-backend-qualification-20261029`.

### BPF and LoongArch backends (2026-10-29)

20 generated tables match Make bytes; 61 backend objects match ELF symbol type,
binding, visibility and defined state. Sources unchanged, no added probes/audit
hooks. BPF loading/verifier/execution, LoongArch generated-code execution and target
diagnostics/unwind/debug behavior remain unqualified. Evidence:
`/usr/obj/usr/src/bazel-llvm-optional-tables-qualification-20261029` and
`/usr/obj/usr/src/bazel-llvm-optional-backends-qualification-20261029`.

### LLVM aggregate reconciliation / Telemetry / Analysis entry (2026-10-29)

Whole-source reconciliation found two omissions and corrected their conditional
selection. New Telemetry and optional Analysis entry objects match Make ELF symbols;
no upstream source/probe/audit changes. Telemetry compilation does not demonstrate
runtime telemetry delivery/collection. Whole-library source coverage does not prove
linkage or runtime observability. Evidence:
`/usr/obj/usr/src/bazel-llvm-aggregate-qualification-20261029`.

### LLVM aggregate/shared candidate (2026-10-29)

1740-member native archive and libprivatellvm.so.21 candidate now link. Shared ELF
dynamic symbols match pre-existing Make baseline; no new probe/audit instrumentation.
No compiler/library runtime executed in this batch. Runtime diagnostics, telemetry
and generated-code tracing remain unqualified. Evidence:
`/usr/obj/usr/src/bazel-llvm-shared-qualification-20261029`.

### Clang shared linkage (2026-10-29)

Native libprivateclang.so.21 links from the previously reconciled component
aggregate. Global/weak dynamic symbol records match the pre-existing Make library;
this does not test DTrace delivery, auditing or compiler runtime. No compiler
source or probe changes were made. Evidence: bazel-clang-shared-qualification-20261029
under /usr/obj/usr/src.

### Clang driver execution (2026-10-29)

The native five-source driver executes and emits C/C++ objects for five default
backend families. No source/probe changes. This does not establish audit events,
DTrace delivery, linker operation or generated-program runtime. Retain these gaps
alongside the compiler installation and configuration qualification work.

### Maintained compiler execution test (2026-10-29)

Default and X86-only codegen_test runs pass; these exercise compilation and ELF
architecture checks, not audit or DTrace delivery. Prior observability gaps remain.

### Compiler SDK execution and installation candidate (2026-10-29)

Both maintained C/C++ static link/run tests pass using declared compiler and staged
SDK inputs. PIE omission corrected in runtime and installed driver targets.
Installed ELF protections and 15 archive records inspected; source manual/script
payloads checked. This does not qualify audit/DTrace delivery, dynamic runtime,
resource-header installation, fresh Make parity or whole-system behavior.

### Fresh Clang driver reference (2026-10-29)

Fresh driver ELF symbol and 15-record installation comparisons pass, including
all eight nonbinary payloads and debuglink CRC. Existing SDK/library dependencies
were reused. These artifact checks do not establish runtime audit/probe delivery.

### Clang resource headers (2026-10-29)

Default 256 and optional 272 resource headers and installation metadata match
fresh Make; all nine generated input closures match reference depfiles. Header
payload generation has no runtime audit/probe behavior. This does not qualify
compiler runtime libraries or an installed complete toolchain.

### Composed compiler archive (2026-10-29)

277 installation records, 264 nonbinary payloads and three debuglink CRCs verified
against scoped Make references. No source/probe changes; these packaging checks
do not establish dynamic runtime audit/probe delivery or installed-system behavior.

### Staged compiler execution (2026-10-29)

Eight C/C++ static/dynamic link/run cases, automatic resource discovery and six
aliases checked from the composed archive. Loader paths checked for compiler and
dynamic outputs. SDK runtime/linker and host rtld/kernel remain dependencies.
This diagnostic does not exercise audit/DTrace delivery or the CC script under a
matching root; installed-system tests remain required.

### Native LLD (2026-10-29)

55-source ELF linker inventory, generated option table, fresh Make ELF symbols,
five installation records and debuglink verified. Native compiler/linker C/C++
execution tests pass. No source/probe changes. This does not qualify linker audit
or DTrace delivery, LTO/cross-link variants or complete installed-system behavior.

### LLVM object-inspection utilities (2026-10-29)

llvm-nm, llvm-cxxfilt, llvm-size and llvm-strings retain all seven Make sources.
Direct source inspection found no explicit DTrace/SDT or audit calls in these
translation units. No instrumentation was removed or added. They are object/file
inspection utilities; this check does not establish kernel audit delivery or decide
whether future instrumentation is desirable. Maintained native execution smoke
coverage and fresh Make source/options/install comparisons pass.

### Native readobj and symbolizer (2026-10-29)

All 14 Make sources retained; private headers and option-generation dependencies
are declared. Source scan finds DTraceDOF/DF_1_GLOBAUDIT decoding in readobj, not
instrumentation calls. No probe/audit code changed. Maintained smoke tests cover
ELF inspection, linked source-line resolution and readelf/addr2line aliases; they
do not establish kernel audit delivery or DTrace execution. Relocatable symbol
lookup limitation reproduced with Make and recorded in the development checkpoint.

### Native objcopy/strip (2026-10-29)

All three driver sources and four option tables retained; no explicit DTrace/SDT
or audit calls found in the upstream driver sources/private header. No instrumentation
changed. Maintained tests check code-byte preservation and separate debug-file
resolution after stripping. This does not qualify retention of every custom ELF
section or system-wide DTrace/audit delivery; production artifact helpers still
use the declared SDK tools and their existing keep-section policy.

### Native objdump (2026-10-29)

All nine Make sources retained. Source scan finds Mach-O DTrace DOF section-name
decoding, not an instrumentation call. No probe/audit changes. Maintained native
AMD64 disassembly and section-reporting checks pass; runtime decoding of Mach-O
DOF and system-wide audit/DTrace delivery are not established by this test.

### Native coverage/profile-data utilities (2026-10-29)

All fourteen Make sources retained. Direct upstream source/header scan found no
DTrace/SDT or audit calls; no instrumentation code changed. The maintained profile
test verifies compiler-generated counters, native profile merging and a source
coverage report using the SDK profile runtime. This is not kernel DTrace/audit
qualification, a native compiler-runtime build or full PGO/gcov coverage.

### Clang scanner and formatter candidates (2026-10-29)

All three Make sources retained. Direct source scan found no explicit DTrace/SDT
or audit calls in the two upstream tools; no instrumentation changed. Diagnostic
include-change and formatting checks pass, but maintained tests remain open and
formatter fresh Make parity requires a library built with formatting support.

### Compiler profile runtime (2026-10-29)

Native 14 C/one C++ profile sources preserve LLVM instrumentation support. Source
and Makefile review found no DTrace generation or audit integration in this
component; timestamp Probe identifiers are LLVM profile data, not DTrace probes.
The maintained profiles_test exercises instrumented execution/profile merge/
coverage with the native archive. No DTrace or system audit runtime claim, and
no new audit hooks introduced by this build conversion.

### Native amd64 csu (2026-10-29)

Declared all ten installed startup objects and their compile/partial-link
variants. Fresh Make comparisons preserve ABI/feature/ignore-init ELF notes and
non-debug relocations. GCRT source selection is retained, but profiling startup
has not been executed. C/C++ static smoke cases pass. This is not a DTrace/audit
runtime qualification; full csu constructor/destructor and startup-mode tests
remain necessary. No runtime source or instrumentation hooks changed.

### Static csu initialization/finalization tests (2026-10-29)

Eight existing ATF cases now pass with native startup objects under ordinary
rules_cc links. Covers C/C++ construction/destruction, preinit/init ordering,
fini arrays and the static DSO handle. Source fixtures are unchanged. No new
DTrace or audit hooks; dynamic/DSO/GCRT behavior remains unqualified. The tests'
fork failure branches remain as upstream source; this run does not exercise
resource-exhaustion behavior.

### Dynamic/PIE/DSO and errno csu tests (2026-10-29)

The 36-case maintained matrix passes with verified native startup selection.
Includes .ctors/.dtors, preinit/init/fini arrays, C++ constructors/destructors,
DSO handle and errno reset before main with/without pthread. Existing source
fixtures remain unchanged. An explicit final-link response-file interface fixes
CcInfo flags being dropped during dynamic dependency processing. No DTrace/audit
hooks added or removed; GCRT execution and exhaustive failure handling remain
unqualified. Runtime closure checks retain the host rtld.

### csu test installation (2026-10-29)

The full suite installation now matches Make metadata/Kyua registration, with 15
debuglink CRCs and debug-payload symbol comparisons. Preserves explicit-static
errno debug policy and DSO helper linkage. All 36 Bazel cases pass after the
packaging changes. No runtime source changes, new probes or audit hooks; actual
installed-system execution remains a separate gate.

### Extracted csu test payload execution (2026-10-29)

Kyua executed all 36 cases using the archive's registrations and stripped
programs, with packaged DSO helper and declared runtime libraries. JUnit and
post-run payload/loader audits pass. This supplements build-tree execution;
no booted-system, DTrace/audit or kernel behavior claim beyond these tests.

### Sanitizer headers and minimal UBSan (2026-10-29)

Preserved the maintained 16 public interface headers and minimal handler source.
Runtime test validates actual signed-overflow diagnostics, recovery and SIGABRT;
no handler substitution. Minimal UBSan uses sanitizer instrumentation rather than
DTrace/audit providers. No runtime source modifications or new audit hooks. Other
handlers, concurrency and sanitizer libraries remain unqualified.

### ASan support and statistics client archives (2026-10-29)

Declared ASan preinitialization/static C++ and x86_64 assembly sources, plus the
statistics client, with source-owned common compiler-rt build policy. Archive
members/symbols and install metadata match Make. No source hooks changed. These
are sanitizer/statistics support components; full runtime instrumentation and
reporting have not been executed. No DTrace/audit runtime claim.

### ASan compiler runtime (2026-10-29)

Main ASan and its C++ companion preserve their maintained source inventories.
The runtime test verifies real heap-boundary and lifetime diagnostics. This does
not establish C++ instrumentation, leak detection, concurrency, or tracing/audit
coverage. No production instrumentation was added or removed for this migration.

### Standalone UBSan (2026-10-29)

The native main/C++ archives preserve the maintained source inventories. The
runtime test checks actual C signed-overflow diagnostics, not replacement
handlers. C++ type checks and broader handler coverage remain open; no production
DTrace/audit instrumentation was added or removed.

### SafeStack/statistics/CFI archives (2026-10-29)

Native source inventories preserve the maintained runtime implementations. No
DTrace/audit instrumentation was added or removed. Statistics reporting and CFI
diagnostics require real instrumented consumers before runtime claims; SafeStack
requires main/thread unsafe-stack placement and lifecycle checks.

### Fuzzing runtime archives (2026-10-29)

The native source inventories retain the maintained libFuzzer implementations.
No production DTrace/audit instrumentation changes. Sanitizer coverage, corpus
execution and interceptor behavior need actual instrumented consumers; archive
build success is not runtime coverage evidence.

### Fuzzer callback/coverage execution (2026-10-29)

Supplied-main and custom-main tests pass 100 real instrumented callbacks each,
with coverage registration and in-memory corpus growth in their logs. Optional
sanitizer crash hooks are unavailable and warnings remain visible. Crash
reporting, ASan integration, disk corpus and fork/interceptor behavior remain
open; no production tracing/audit code was changed.

### MemorySanitizer archive candidates (2026-10-29)

The native MSan/C++ source lists preserve maintained implementations. Runtime
uninitialized-read reports, origin tracking, thread and interceptor behavior
remain untested; archive comparison cannot establish them. No production
DTrace/audit code was changed.

### ThreadSanitizer archive candidates (2026-10-29)

Native main/C++ archive inventories retain the maintained implementation and
amd64 assembly object. Race reports, synchronization, thread lifecycle,
interceptors and setjmp behavior remain runtime qualification work. No production
DTrace/audit instrumentation was changed.

### XRay runtime archive candidates (2026-10-29)

Native core/basic/FDR/profiling source inventories and amd64 trampoline are
retained. Instrumented patch/unpatch, callback delivery, recorded log correctness,
concurrency and tracing overhead need runtime qualification. No production
DTrace/audit integration was added or removed.

### Deadlock-detector archive (2026-10-29)

Native DD preserves the maintained source inventory and archive contract. Actual
lock-order inversion reporting, clean execution and interceptor/thread behavior
remain runtime work. No production DTrace/audit instrumentation was changed.

### Dynamic ASan candidate (2026-10-29)

The shared runtime retains explicit maintained sources and ASAN_DYNAMIC semantics.
Startup ordering and memory-error reporting need a real dynamically linked
consumer; static ASan tests are not evidence for this variant. No production
DTrace/audit instrumentation was modified.

### Dynamic ASan startup failure (2026-10-29)

Maintained runtime test fails before main through jemalloc configuration readlink
and ASan initialization. Identical harness/probe also fails with the Make shared
runtime. Static ASan still passes. Diagnosis remains open; retain the failed gate
and warnings rather than claiming dynamic memory-error reporting works.

### Shared ASan TLS startup correction (2026-10-29)

The failure above is resolved for tested layouts: FreeBSD module 1 may lack a TLS
segment, so sanitizer discovery now selects the earliest actual TLS module and
avoids extending empty ranges. Shared ASan with/without executable TLS and static
ASan pass real clean/bounds/lifetime checks. Fresh Make shared runtime also passes.
Thread/dlopen TLS lifecycle and C++ allocations remain unqualified.

### Shared ASan worker-thread checks (2026-10-29)

Worker variants with/without executable TLS pass clean creation/join/destructor
checks and real instrumented heap-boundary/lifetime failures. TLS-bearing workers
verify fresh initialization and isolation. Dynamic TLS loading, high concurrency
and C++ allocation remain open; no tracing/audit implementation changes.

### Compiler-runtime aggregate (2026-10-29)

All 27 amd64 runtime components now participate in a single installation graph.
The ten selected runtime tests retain their documented scopes; aggregate build
success does not add coverage for untested sanitizer/tracing modes. No production
DTrace/audit behavior changes. Profile member ordering was corrected.

### MIT libverto (2026-10-29)

Native library/event-loop conversion preserves the bundled source implementation.
The selected module.c, verto.c and verto-k5ev.c contain no explicit DTrace provider
or audit submission calls. Consider event registration/dispatch/failure probes
when reviewing KDC/kadmind observability; absence here does not establish missing
security auditing in their consumers. One native pipe-read lifecycle test passes;
signal, child, timeout callback and concurrency behavior are not qualified.

### MIT Kerberos apputils (2026-10-29)

The migrated net-server.c and udppktinfo.c contain no explicit DTrace provider
or audit submission calls. Review connection acceptance, dispatch failure and
UDP ancillary-data errors for useful probes when qualifying KDC/kadmind. Preserve
consumer-owned authentication auditing; this archive comparison does not prove
those daemon paths or justify adding duplicate security events.

### MIT GSS-RPC (2026-10-29)

The migrated RPC C sources contain no explicit DTrace provider or audit calls.
Review authentication rejection and RPC transport/dispatch failures with KDC
consumer observability. The XDR wire-format test does not establish authentication
or audit coverage; no probes or audit submissions were added during conversion.

### MIT RADIUS and kprop support (2026-10-29)

The six migrated krad C sources and kprop_util.c have no explicit DTrace provider
or audit calls. Review RADIUS retry/timeouts and replication connection/transfer
failures at their consumer boundaries; avoid duplicating authentication audit
records owned by KDC/OTP callers. Three upstream RADIUS unit executables pass;
daemon-backed packet/client tests and replication runtime remain outstanding.

### MIT KDB (2026-10-29)

The migrated database library C sources have no explicit DTrace provider or
audit submission calls. Review backend load/failure, update-log operations and
key mutation visibility with the KDC/kadmin consumers. The string-attribute unit
test covers in-memory entry operations; it does not establish backend, update-log,
replication or authentication-audit correctness. No probes were added here.

### MIT administration client library (2026-10-29)

The migrated common/client C sources contain no explicit DTrace provider or
audit submission calls. Existing logger.c behavior is carried forward. Review
RPC/authentication failures and administrative operations jointly with kadmind;
do not confuse client logging with authoritative server-side security auditing.
Only build/install artifact comparisons were performed for this component.

### MIT administration server library (2026-10-29)

The fourteen migrated srv C sources have no explicit DTrace provider or audit
submission calls. Review principal/policy mutations, password-quality rejection
and hook failures alongside kadmind's authoritative request/authentication logs.
Artifact comparisons preserve the existing sources; they do not establish
security-audit completeness or runtime behavior of those operations.

### MIT interactive subsystem support (2026-10-29)

The migrated ss C sources contain no explicit DTrace provider or audit calls.
Review command dispatch and errors at kadmin/ktutil consumer boundaries; avoid
recording command text containing secrets. Archive/generator checks do not prove
interactive terminal, pager, signal or authoritative administrative audit behavior.

### Common kadmin command implementation (2026-10-29)

The migrated kadmin.c and ss_wrapper.c contain no explicit DTrace provider or
audit submission calls. Review command failure/dispatch observability together
with kadmind's authoritative audit trail; do not log secret command arguments.
Parser tests and artifact comparisons do not establish interactive or remote
administrative operation auditing.

### MIT ktutil (2026-10-29)

The migrated ktutil.c/ktutil_funcs.c contain no explicit DTrace provider or audit
submissions. Review keytab write failures and entry mutation observability while
excluding key material/passwords. The PTY test qualifies dummy-key local lifecycle
operations only; no authoritative KDC or system audit coverage is inferred.

### klist (2026-10-29)

Native build/install parity and the ktutil-to-klist keytab lifecycle pass.
Reviewed clients/klist/klist.c: no DTrace/SDT or audit hooks were found by the
source scan. No probes were added or removed by the build conversion. Whether
credential-cache/keytab inspection needs additional audit coverage remains a
security-policy review; this test does not qualify network authentication.

### kdestroy, kswitch and kpasswd (2026-10-29)

Native binary/manual/debug installation matches fresh Make references. Source
scans of the three clients found no DTrace/SDT or audit hooks. Build conversion
does not add or remove instrumentation. Credential destruction, default-cache
selection and password-change auditing deserve policy review; neither absence
of local hooks nor artifact parity establishes behavior of library/server audit
paths. Authenticated runtime and observability qualification remain open.

### kinit and kvno (2026-10-29)

Native artifact/install comparisons pass. Scans of client entry-point sources
found no DTrace/SDT or audit hooks; the conversion preserves existing sources,
including kinit_kdb.c. Ticket acquisition/renewal and service-ticket request
audit coverage needs review across client libraries and KDC boundaries. No
authenticated runtime or tracing claim follows from these artifact checks.

### kadmin_common PIE variant (2026-10-29)

The PIE variant reuses the existing source and generator declarations. No source
instrumentation changed. Archive parity and the ordinary date-parser test do
not establish administration-command runtime or audit coverage.

### kadmin.local (2026-10-29)

Artifact parity passes; scans of keytab.c/keytab_local.c found no DTrace/SDT or
audit hooks. Existing common-library/server instrumentation is unchanged. Local
keytab/database mutations need runtime and audit-policy review; none were run.

### kadmin and k5srvutil (2026-10-29)

Native binary/script/manual installation matches Make. The existing keytab.c
source and helper script are preserved; no instrumentation added or removed.
Remote keytab/principal operations and their audit behavior remain runtime
qualification work. The earlier keytab source scan found no local probe hooks.

### kdb5_util (2026-10-29)

Artifact/install and error-generator parity pass. A dbutil source scan found no
DTrace/SDT or audit hooks; sources are unchanged. Database creation/destruction,
master-key rotation and dump/restore require runtime and audit-policy review.
No database operations or observability runtime tests were executed.

### DB2 Kerberos backend (2026-10-29)

The native graph retains db2_exp.c's audit_as_req callback and lockout.c's
krb5_db2_lockout_audit implementation. These are Kerberos authentication-result/
lockout hooks; they do not themselves prove integration with the OS audit
subsystem. Plugin artifact/install parity passes. Loading and authentication/
lockout behavior remain runtime qualification work. No instrumentation changed.

### Database lifecycle runtime (2026-10-29)

Native DB2 loading, creation/stash, local principal add/query/delete, dump and
restore pass in an isolated Bazel test. Restored principal survives deletion
from the source database. This test does not inspect audit events or exercise
authentication lockout callbacks; those observability gates remain open.

### krb5kdc (2026-10-29)

Native target retains kdc_audit.c and kdc_log.c plus authentication/request sources.
The KDC audit-plugin interface header is now a declared build input. Artifact
parity does not prove plugins are loaded or OS audit events are emitted; no
daemon or authentication/audit runtime was exercised in this batch.

### KDC TCP authentication runtime (2026-10-29)

The native KDC now passes a loopback keytab AS/TGS lifecycle with native clients,
service-ticket listing and cache destruction. KDC log paths are test-local.
This does not assert audit-plugin delivery or OS audit events; negative
authentication, lockout and observability checks remain outstanding.

### kadmind (2026-10-29)

The native target retains server_stubs.c request logging through krb5_klog_syslog
and the ACL/self authorization and password-change sources. Build/install parity
does not establish OS audit integration or successful delivery of request logs.
Remote authorization, denial and logging runtime tests remain outstanding.

### kprop, kpropd and kproplog (2026-10-29)

Native build/install parity passes. kpropd retains syslog connection, resync,
permission-denial and failure reporting. No DTrace/SDT or explicit audit hook
was found in the three entry-point source scans. Native libutil selection is
preserved; tracing and log delivery were not exercised. Authenticated replication
and observability runtime coverage remain outstanding.

### GSS sample client/server (2026-10-29)

Native artifact/install comparisons pass. Scans of gss-client.c, gss-server.c
and gss-misc.c found no DTrace/SDT, audit or syslog hooks. Sources are unchanged.
GSS authentication/message protection and observability runtime remain open.

### Sample/simple authentication programs (2026-10-29)

All four native program installations match Make. sserver retains syslog error
reporting for sockets and authentication; source scans found no DTrace/SDT or
explicit audit hooks in the four programs. Authentication exchange and logging
runtime remain untested. Vendor source instrumentation is unchanged.

### ksu (2026-10-29)

Both installation configurations match Make. main.c retains syslog reporting
for authorization/authentication failures and successful authentication. No
privilege transitions, audit-event delivery or log runtime were tested.

### TLS and OTP plugins (2026-10-29)

Native artifacts/installations match Make. OTP retains com_err diagnostics for
secret/configuration and request-processing failures. Source scans found no
DTrace/SDT or explicit audit hooks in these four plugin C files. TLS/OTP negative
cases and observability runtime remain open; vendor instrumentation is unchanged.

### SPAKE, PKINIT and test preauthentication plugins (2026-10-29)

Native artifacts/installations match Make. Existing Kerberos TRACE_* call sites,
including PKINIT certificate matching/rejection and verification diagnostics,
remain in the source graph. These are not evidence of DTrace or OS audit-event
delivery. Protocol and observability runtime checks remain outstanding.

### Configured audit-plugin boundary and GSSAPI headers (2026-10-29)

The default Make plugin traversal explicitly excludes the audit directory. Native
conversion has not enabled it. Existing KDC audit-interface source coverage must
not be reported as a built/loaded audit backend. Four GSSAPI public header payloads
now match Make; no runtime instrumentation changed.

### krb5-config installation (2026-10-29)

The maintained shell script is installed unchanged with byte-identical manual
and metadata parity. Nine host reporting comparisons pass; no instrumentation
changes or security-service runtime claims arise from this developer utility.

### Top-level Kerberos public headers (2026-10-29)

Five header installation records match Make, with only an exact generated
filename-comment difference in profile.h. No runtime instrumentation changed;
installed-header consumer and whole-system qualification remain separate.

### Kerberos aggregate (2026-10-29)

The 45-archive aggregate changes build visibility and grouping only. Existing
probe, logging and audit source coverage is unchanged. Database and TCP/keytab
KDC tests pass in bazel-krb-aggregate-20261029-r2; this adds no OS audit, DTrace,
replication, OTP/PKINIT or remote administration runtime qualification.

### lib9p artifact migration (2026-10-29)

The native target includes the maintained log.c and filesystem backend unchanged.
log.c writes its formatted messages to a FILE stream; no dedicated DTrace provider
or OS audit integration is declared by this library Makefile. Native Casper
dependencies retain their own existing probe targets. Review protocol operations
and filesystem authorization observability separately; build parity is not proof
of audit-event delivery or 9P runtime correctness.

lib9p wire_test now covers Tversion serialization and malformed strings/short
packets. It does not exercise backend authorization, logging delivery or OS audit.

### libbegemot (2026-10-29)

The native target preserves rpoll.c and its USE_SELECT configuration. The
maintained Makefile declares no DTrace provider; the source has no DTrace/SDT,
syslog or OS audit hooks. Event-dispatch/timer tracing could help diagnosis,
but no new instrumentation is introduced by this build migration. Runtime
behavior and event observability are not established by artifact parity.

libbegemot runtime_static/runtime_shared now exercise selected readiness and
timer lifecycle behavior. No instrumentation was added; no DTrace or audit-event
delivery claim follows from these tests.

### Legacy libblacklist (2026-10-29)

Native targets retain the old_bl.c logger callback and blacklist.c vsyslog_r
registration, plus the maintained portability implementation. No dedicated
DTrace provider or OS audit hook is declared by its Makefile. Socket exchange,
error-log delivery and daemon policy effects still require runtime qualification;
artifact parity does not establish those behaviors.

Legacy libblacklist runtime_test now verifies private-socket action/message,
credentials and descriptor transfer. Its logger writes diagnostics to stderr;
this does not prove host syslog delivery or blocklistd policy/audit behavior.

### libble (2026-10-29)

The native target carries ble.c and both private daemon contracts unchanged.
No DTrace provider, syslog or OS audit hook appears in this library's maintained
recipe/source. The native libservice dependency retains its existing provider
targets. Capability hand-off and daemon operation need integration tests; this
artifact comparison does not prove probe or audit-event delivery.

### libbsdconf (2026-10-29)

All ten maintained parser/format sources are carried forward. No DTrace/SDT,
syslog or OS audit hooks appear in these sources or a provider in the Makefile.
Configuration write authorization/auditing remains a consumer responsibility;
artifact parity does not qualify parser behavior or audit-event delivery.

libbsdconf runtime_static/runtime_shared now cover selected temporary-file
rewrite, parse and CHECK semantics. No instrumentation or host configuration
changes are involved, and audit-event delivery remains unqualified.

### libbsdstat (2026-10-29)

The native target preserves bsdstat.c, including stderr diagnostics for unknown
statistics and missing derived callbacks. No provider or OS audit integration
is declared by its Makefile. Statistics acquisition and any related probes
belong to derived consumers and require separate qualification.

### BlocksRuntime (2026-10-29)

Vendor data/runtime sources and platform atomics configuration are preserved.
The maintained Makefile declares no DTrace provider. Capture/lifetime tests
exercise the compiler/runtime ABI; they do not add or qualify OS audit delivery.

### libalias family (2026-10-29)

Main and seven userland protocol modules preserve their maintained sources.
The userland Makefiles declare no DTrace providers. Packet translation, module
loading, error logging and any kernel-side audit integration require separate
runtime review; this build migration does not establish those behaviors.

libalias module_test now verifies two load/unload cycles for all seven native
userland modules through explicit runfiles. No packets are translated and no
protocol handler/audit/probe delivery is qualified by this lifecycle test.

The five existing libalias NAT/RTSP test and benchmark programs now build natively
with Make-equivalent symbol and dynamic metadata. Their maintained C sources
have no direct DTrace/audit calls; this adds no new tracing requirements. Packet
handling and observability still need isolated runtime qualification, including
proof that smedia executes the intended native RTSP handler. perf is built but
has not been run or used to claim a performance result.

### gensnmptree (2026-10-29)

The native build preserves the maintained generator source and feature defines.
Its Makefile declares no DTrace provider. This local source-to-source build tool
has no new audit integration in this migration; SNMP daemon/network behavior is
outside this prerequisite's checks. Enum header/function generation on tc.def
matches Make, but no daemon, protocol or audit-delivery claim follows.

### libbsnmp native library (2026-10-29)

Six maintained source files and generated snmptc.h now build natively. The
component Makefile declares no DTrace provider. The migration preserves source
behavior and does not add audit policy. SNMP network operations, authentication,
error paths and daemon-level observability remain runtime qualification work;
archive/DSO parity establishes none of those behaviors.

The maintained libbsnmp malformed-ASN.1 regression now passes through Bazel ATF
with and without OpenSSL. This checks a parser error return only; it supplies no
new evidence for SNMP daemon/network logging, probes or audit delivery.

### bsnmpget/bsnmpwalk/bsnmpset (2026-10-29)

Native client and four-source internal library preserve maintained sources; their
Makefiles declare no DTrace provider. Source syslog/error paths remain unchanged.
Authentication, SNMP writes, transport failures and server-side audit behavior
still require runtime qualification. Build/install parity is not network coverage.

### bsnmpd native executable (2026-10-29)

Native sources/generated tree preserve the maintained daemon behavior and exported
symbols. The Makefile declares no DTrace provider. Daemon authentication, module
loading, configuration reload, SNMP writes and audit/log behavior need isolated
runtime tests; build parity does not establish those. No production source changes
or new audit-policy requirements were introduced.

### SNMP USM/VACM/target modules (2026-10-29)

Native module builds preserve maintained sources/generated tables and unresolved
daemon ABI symbols. Their Makefiles declare no DTrace providers. USM credential
changes, VACM permission changes and notification-target changes are security-
relevant runtime audit/log review items; artifact parity does not prove their
observability or authorization behavior. No new probes or audit policy added.

### LM75/PF/bridge/wireless SNMP modules (2026-10-29)

Native source/table builds preserve maintained module behavior. Their Makefiles
specify no DTrace providers. Privileged PF, bridge and wireless operations need
runtime authorization/audit/log review; LM75 reads require sensor/hardware coverage.
Generated bytes and ELF parity establish none of those runtime properties. No
kernel interfaces, probes, logging implementations or audit policy were changed.

### MIB-II and netgraph modules (2026-10-29)

The native implementations preserve maintained sources and generated tables;
Makefiles declare no DTrace providers. Interface/routing reads and writes and
netgraph operations require matching-kernel runtime authorization/audit/log tests.
Artifact and installation parity do not establish safe mutations or delivery of
observability events. No kernel, logging or audit-policy changes were made.

### SNMP host resources (2026-10-29)

Native hostres/printcap compilation preserves sources and NDEBUG policy. The
Makefile declares no DTrace provider. Process/storage/device/printer enumeration
and configuration interfaces require runtime permission and audit/log review.
No host information collection or mutation was performed by build qualification;
artifact parity alone does not qualify observability behavior.

### HAST SNMP module (2026-10-29)

Native module sources and shared HAST parser/lexer preserve existing behavior;
its Makefile declares no DTrace provider. HAST configuration/status, control-socket
access and storage/replication authorization/audit behavior still require isolated
runtime review. No replication, storage, logging or audit-policy changes occurred.

### libcache (2026-10-29)

Native targets preserve the maintained cache implementation and notify/service
linkage. The Makefile declares no local DTrace provider; no probes were removed.
Notify discovery budgets, pressure/invalidation delivery, watcher lifetime and
fork behavior require the maintained unit tests and real service runtime coverage.
Build/install parity does not prove those paths or their observability. No audit
or logging policy was changed by the conversion.

libcache follow-up: all twenty maintained cache unit cases now execute through
Bazel, including pressure/invalidation, watcher lifecycle and budget/backoff cases.
They use the existing injected notify implementation; real service event delivery
and matching-kernel tracing/audit behavior remain unqualified.

### libcuse (2026-10-29)

Native default/debug builds preserve cuse_lib.c and its existing optional debug
messages. No Make-declared DTrace provider exists. /dev/cuse access, unit allocation,
device creation/destruction, command dispatch and shared-memory operations require
kernel-backed authorization, lifecycle and observability testing. Artifact parity
alone does not establish those behaviors. No device or host service was modified.

### libder (2026-10-29)

The internal DER parser archive has no Make-declared DTrace provider. Native
compilation preserves upstream parsing/error behavior. Malformed-input and
round-trip/fuzz testing remain, as does checking signature failure diagnostics in
pkg consumers. No new audit policy or claim of cryptographic validation is made.

libder follow-up: both maintained upstream public/private key parser/construction/
round-trip tests now pass as native Bazel tests. This does not close malformed-
input fuzz coverage or pkg consumer signature-failure reporting.

### libpkgecc (2026-10-29)

Native ordinary/PIE archives preserve the maintained pkg-specific ECC sources,
randomness shim and symbol renames. No Make-declared DTrace provider exists.
Artifact parity is not cryptographic validation; known-answer/negative signature
checks and pkg failure diagnostics still require consumer runtime qualification.
No signing keys, repository state, installation or audit policy were changed.

### pkg bootstrap executable (2026-10-29)

The native program preserves all six maintained sources and native dependency
linkage. No local Make-declared DTrace provider is present; archive/fetch dependency
probe generation is carried by their existing targets. Repository selection,
signature rejection, download/extraction failure reporting and bootstrap authorization
still require isolated runtime tests. No network fetch or package installation ran.

pkg signature follow-up: RSA/ECDSA production callbacks now have passing native
accept/reject coverage, including wrong-key, tampered/truncated-signature and
changed-package cases. Expected rejection diagnostics appear in saved test logs.
ECC file-key callback initialization was corrected. End-to-end fingerprint trust,
revocation, EdDSA, download and extraction diagnostics remain unqualified.

### libcompat / liby (2026-10-29)

Native static archive sources preserve the existing implementations. No DTrace
provider or audit integration was added. Archive/member/symbol and installation
comparisons pass; this does not establish runtime observability coverage. liby
contains yacc main/error defaults and libcompat contains legacy regex, rexec and
cuserid interfaces; any audit requirement for remote authentication in rexec
needs a separate semantic review, not an inferred probe added during migration.

### libdl (2026-10-29)

libdl retains libc's existing weak dlfcn stubs and ELF filtering to libc.so.7;
the migration adds no runtime instrumentation. Shared symbol versions and FILTER
metadata match Make. Dynamic-loader instrumentation belongs to the actual rtld
implementation; filter artifact parity does not qualify its DTrace probes or
audit lifecycle. Native explicit-filter runtime testing is pending.

Libdl runtime result: bazel-libdl-runtime-20261029-r2 passes its one native
consumer test and rebuilds the installation archive. Saved test ELF inspection
confirms NEEDED libdl.so.1 and the Bazel native solib RUNPATH, alongside libc.so.7.
The successful case covers linked loader entry points, explicit filter loading,
symbol lookup, missing-symbol errors and handle closure on the current host.
It does not qualify a wholly native libc/rtld or other architectures. Full-system,
bootstrap, packaging, cache and performance gates remain open.

### libfdt userland archive (2026-10-29)

The nine vendor sources are carried without production changes. Archive ordering
and symbols match Make, with no installed payload. No DTrace providers or audit
integration are added by this migration; device-tree parsing/mutation runtime,
malformed input handling and bootloader consumers remain separate qualification.

### libefivar (2026-10-29)

Native graph retains all eight maintained source files and matches archive,
shared-library and installation metadata. No production probe/audit change was
made. EFI variable mutation crosses device/ioctl boundaries; audit coverage and
actual firmware behavior require separate runtime review. No EFI variables were
read or modified as part of this artifact qualification.

### libgpio (2026-10-29)

Native source and installation parity is established without production changes.
No DTrace provider or audit hook was added during migration. Device opens and
GPIO ioctls need a qualified device or VM fixture for runtime/audit assessment;
artifact parity does not establish pin control, event delivery or permissions.

### libstdthreads (2026-10-29)

Native five-source wrapper library matches Make installation and versioned symbols.
No production audit/probe behavior changed. Its pthread calls retain the native
libthr dependency; native runtime coverage is pending against matching libc/libsys.
Condition-variable/timed-wait, cancellation and broader contention observability
are not established by the initial creation/join/mutex/TSS lifecycle test.

Libstdthreads runtime result: bazel-libstdthreads-runtime-20261029-r2 passes its
one native test case with matching native stdthreads/thr/libc/libsys dependencies.
It checks four joined threads returning 17, 400 mutex-protected increments,
exactly one call_once initialization, four TSS destructor calls and main-thread
TSS isolation. SDK startup/header inputs and host kernel/loader remain in use.
This is selected API lifecycle coverage, not complete C11 threading or stress/
performance qualification. No production source change was required.

### libpathconv (2026-10-29)

Both lexical conversion sources are preserved without production changes.
No audit or DTrace integration was added. Build/install comparisons pass;
existing disabled tests need proper result/exit handling before runtime claims.
The functions perform lexical path conversion, not filesystem authorization;
callers must not infer access-control or symlink resolution from these results.

### Maintained libpathconv conversion fixture and native tests (2026-10-29)

Moved all existing test.pl examples into one shared cases.tsv: four abs2rel,
23 rel2abs and 17 common cases exercised in both directions, 61 total. Preserved
fixture copyright/license. A native cc_test reads the fixture and calls the
native library directly; it fails on mismatches, malformed input or empty input.
The legacy Perl driver reads the same fixture, invokes helpers without shell
interpolation, checks child status and returns nonzero on mismatches. Existing
Make test registration remains disabled; its command helpers are not TAP tests.

Run bazel-libpathconv-tests-20261029 passes one Bazel case containing all 61
conversions. Independent Make-archive runner checks pass the same 61 examples
and reject an intentionally wrong expected result. The corrected Perl driver
also passes 61 cases and rejects that wrong result using Make-linked helpers.
Evidence: native saved test log/receipt and
bazel-libpathconv-reference-20261029/{runner-check,perl-runner-check}.json.
This does not cover arbitrary buffer-boundary/fuzz behavior or full-system runtime.
Existing build-bsd/source_graph explicit test inputs support this unchanged.

### libutil++ (2026-10-29)

Internal string-formatting archives and manuals match Make. Public header RAII
wrappers are declared build inputs; no implementation or instrumentation change
was made. File-descriptor, FILE and pidfile lifetime behavior still needs the
existing ATF cases, including their actual cleanup and error paths. Archive
symbols alone do not establish those resource-lifecycle properties.

Libutil++ ATF result: bazel-libutilpp-tests-20261029-r2 passes all four maintained
cases (stringf basic/va_list, FILE_up and pidfile basic). The first missing-unwind
link failure remains in the prior run evidence. SDK unwinding and startup inputs
and the host kernel/loader remain part of this selected runtime qualification.
Full Make test/reference run bazel-libutilpp-full-make-20261029 is still running;
native test installation and fresh Make test ELF/metadata comparisons remain
next work. No full installed-suite or system qualification is claimed yet.

Libutil++ full qualification result: bazel-libutilpp-full-20261029-r3 passes all
four ATF cases and the configured test installation. Fresh Make comparison matches
18 changed destinations with zero missing/extra paths or metadata mismatches;
14 regular payloads match symbols, ordered dynamic tags, text/manual bytes and
three debug-link CRCs. Kyuafile bytes match, including all three test programs.
Evidence: full-install-audit.json/full-payload-audit.json under
bazel-libutilpp-reference-20261029, plus the saved native artifacts/test reports.
The initial manifest-provider error and r2 parity differences remain documented.
This completes selected libutil++ archive/manual/test installation qualification,
not system-wide, cross-platform, independent bootstrap or performance gates.

### libnetmap and librss (2026-10-30)

All maintained library sources are preserved; no production probes or audit hooks
were added. Native artifact/install parity passes for both. Netmap descriptor
ownership tests remain to be wired; privileged registration/mmap needs a qualified
netmap kernel. RSS sysctl/affinity behavior is untested. Neither artifact comparison
establishes packet performance, kernel event coverage or policy enforcement.

Netmap test result: bazel-libnetmap-full-20261030 passes borrowed_fd and invalid_fd
(two reported ATF cases). Tests-enabled installation matches the fresh full Make
reference at all 14 changed destinations, with zero missing/extra or metadata
mismatches. Seven regular payloads match symbols, ordered dynamic tags, headers,
Kyuafile bytes and two debug-link CRCs. Evidence is retained in
bazel-libnetmap-reference-20261029/full-install-audit.json and
full-payload-audit.json plus saved native test reports/artifacts. capability_openat
remains explicitly unrun; successful registration, mmap and packet behavior need
a qualified netmap kernel. No production implementation changes were required.

### libmp (2026-10-30)

OpenSSL-backed arithmetic implementation is unchanged; native archive/shared and
installation metadata match Make. No DTrace/audit hooks were introduced. Arithmetic
correctness requires the maintained TAP suite; process exit zero alone is not
sufficient because this suite prints comparison failures in TAP records.

Libmp final component result: bazel-libmp-full-20261030-r2 passes its maintained
25-check TAP arithmetic program as one Kyua case. Runtime provenance verifies
native libmp/libcrypto and declared SDK libc/libsys. Fresh Make comparison matches
all 14 changed installation destinations and eight regular payloads, including
ordered dynamic metadata, symbols, Kyuafile bytes and two debug-link CRCs. Test
consumer linkage now follows libmp's transitive crypto dependency without an
extra direct NEEDED entry. Evidence: full-install-audit.json/full-payload-audit.json
under bazel-libmp-reference-20261030 and saved native test reports/artifacts.
No production arithmetic code changed. Independent bootstrap, full-system and
performance qualification gates remain open.

### libtelnet internal archives (2026-10-30)

Default and explicitly OpenSSL/Kerberos-disabled archive variants match Make.
Authentication/encryption source selection follows inputs; production code and
instrumentation are unchanged. SRA/PAM authentication and live protocol/error-path
audit behavior remain unqualified. Legacy Heimdal support is an explicit missing
configuration, not a passing subset or a silently dropped source.

### libsamplerate (2026-10-30)

Native candidate carries the maintained four vendor sources and three coefficient
tables without production changes. No new probes are introduced. Audio conversion
correctness, throughput and numerical-quality qualification are still outstanding;
archive/install comparison alone cannot establish those properties.

### virtual_oss null/OSS backends (2026-10-30)

Native candidates preserve the existing backend source; no production edits or
new probes. These two backends have no Make DTrace generator. The Bluetooth
backend's btaudio_provider.d must be carried forward in its subsequent migration.
Module loading, CUSE/device runtime and audio performance remain unqualified.

### virtual_oss Bluetooth backend (2026-10-30)

Preserved btaudio command-start/command-done DTrace generation in native actions.
Default native/Make DOF schemas match; both ELFs independently validate two probe
and two is-enabled instruction sites and function bounds. Disabled builds match
Make artifacts and have no DOF sections. Live registration/firing and Bluetooth
I/O remain unqualified. Evidence: bazel-voss-bt-reference-20261030/*dof*.json.

### virtual_oss programs (2026-10-30)

Native daemon and command candidates preserve maintained sources and backend
dynamic exports. Their Makefiles declare no DTrace provider; the Bluetooth
backend owns the carried-forward btaudio probes. CUSE/device interactions and
end-to-end audio execution remain qualification work, not implied by linkage.

### libuvmem (2026-10-30)

Native candidate compiles the existing userland branch of sys/kern/subr_vmem.c,
without changing production behavior or enabling its kernel-only code. Make
declares no library DTrace provider. Allocator correctness, contention and memory
consumption remain runtime/performance qualification work.

### libvmmapi (2026-10-30)

Native amd64 candidate preserves common/machine-dependent sources and snapshot
definition. Make declares no library DTrace provider; kernel probes are outside
this library build. VM ioctls, snapshots, dirty-log behavior, audit interactions
and performance require matching-kernel qualification. No VM is started here.

### bhyvectl (2026-10-30)

Native amd64 candidate preserves sources and configured snapshot command code.
Make declares no program DTrace provider. Kernel-side probe/audit coverage,
VM control and snapshot operations need matching-kernel runtime qualification.
No live VM control is issued during artifact checks.

### bhyveload (2026-10-30)

Native amd64 build preserves source and userboot callback interface. Its Makefile
declares no DTrace provider; live userboot loading, VM ioctl behavior and kernel
observability remain unqualified. No guest was created or loaded.

### bhyve support outputs (2026-10-30)

Slirp helper native candidate preserves maintained sources; no DTrace generation
is declared by its Makefile. GDB descriptions and keyboard layouts are data.
The engine's vsock_provider.d remains required in subsequent native engine work.
No helper network sandbox, guest or tracing runtime was exercised here.

### bhyve engine default amd64 (2026-10-30)

Native provider generation/object rewriting preserves default Make DOF metadata:
164 probe schemas, 278 ordinary sites and 95 is-enabled sites. Function bounds
and patched instruction bytes validate independently in native/Make binaries.
Registration-only engine objects require alwayslink to retain Make's direct-object
semantics; strict symbol comparison detected and corrected their initial omission.
Live provider registration/firing and VM workload performance remain unqualified.
Evidence: bazel-bhyve-reference-20261030/*dof*.json.

Bhyve option follow-up (2026-10-30): snapshot-disabled Make/native outputs match
130 DOF schemas, 183 ordinary sites and ten is-enabled sites. DTrace-disabled
outputs match full subtree artifacts and have no DOF sections. Marked one
probe-only cleanup local __unused so Make -Werror also builds without tracing;
cleanup and error semantics are unchanged. No live firing or VM test is claimed.

Bhyve OpenSSL/netgraph follow-up (2026-10-30): corrected source selection so
virtio-crypto is absent when its OpenSSL backend is disabled. Default retains
the device and libcrypto; separate noopenssl/nonetgraph artifacts match Make.
No crypto runtime/device execution or live network/provider firing is claimed.

### libssp and libssp_nonshared (2026-10-30)

Native candidates preserve maintained secure sources. Make declares no DTrace
provider; stack failure reporting/runtime termination remains separate runtime
qualification. Explicit no-SSP policy on the shared implementation avoids
recursive guard instrumentation. No failure path is executed on the host.

### libgcc_eh (2026-10-30)

Native amd64 static unwind archive and five installed headers match fresh Make
artifact/install comparisons. No new tracing or audit hooks were introduced.
The migration preserves the unwind implementation and per-source frame-API
define; archive parity does not prove live exception propagation, stack walks,
signal-frame behavior or sanitizer interaction. Those runtime checks remain open.

### libgcc_s (2026-10-30)

Native amd64 shared runtime artifact/install comparison passes, including versioned
unwind exports. No tracing/audit hooks were added or removed. Live exception
propagation, signal-frame walks and sanitizer interaction remain unqualified;
matching ELF exports and debug CRCs are not a runtime unwind test.

### Compiler-runtime compatibility installations (2026-10-30)

Libgcc_s_asneeded contains no implementation objects; libc++experimental currently
contains only upstream keep.cpp. Neither contains runtime service logic or new
probe/audit opportunities. Artifact/install parity passes; runtime linker
AS_NEEDED behavior is not established by linker-script byte equality.

### libgcc_s live stack traversal (2026-10-30)

Bazel backtrace_test passes with explicit native DSO identity checks, three
ordered caller frames and callback-requested stop. This supplies limited live
stack-walk evidence beyond ELF/debug inspection. It does not cover exception
cleanup, signal frames, concurrent walks, sanitizer integration or performance.

### Legacy libcom_err (2026-10-30)

Artifact/install parity passes for the legacy Heimdal error-formatting and table
library. No runtime authentication decisions occur here, and no new audit/probe
hooks were added. Hook and error-table runtime behavior remains unqualified;
MIT com_err qualification is a separate implementation and cannot establish it.

### librpcsec_gss (2026-10-30)

Native MIT-configured artifact/install comparison passes. Authentication context
establishment, credential lookup, service callbacks and message wrapping remain
runtime qualification areas; no new probes or audit hooks were introduced.
Review whether context establishment/rejection and credential lifecycle events
need caller-level audit coverage when exercising authenticated RPC/NFS. Avoid
recording credential or message secrets in any future instrumentation. Legacy
GSS dispatcher qualification remains blocked on a matching SDK configuration.

### libipt (2026-10-30)

Native decoder artifact/install parity and public version consumer test pass.
No decoder algorithms or tracing hooks changed. Intel PT packet decoding, corrupt
trace handling, image/section resolution and capture-to-decoder integration still
need runtime fixtures/hardware evidence. No throughput or memory claim is made.

### OpenCSD (2026-10-30)

Native private-library artifact/install comparison passes for 45 C++ sources
and 43 installed headers. No tracing/audit hooks or decoder algorithms changed.
ETE, ETMv3/4, PTM/STM, frame decoding and image/memory-access error paths remain
runtime fixture work; no capture integration or decoding performance claim.

### PMC event generation (2026-10-30)

Native execution-platform jevents output matches fresh Make for x86, arm64 and
powerpc event datasets. These are offline JSON-to-C generation checks; no PMC
allocation, kernel sampling, trace collection or event accuracy on physical
processors was exercised. No observability hooks were changed.

### libpmc (2026-10-30)

Native amd64 artifacts/install parity passes with native event generation and
source PMC ABI headers. Runtime qualification remains for allocation, attachment,
start/stop/read, log parsing and counter access controls on a matching kernel.
An existing size_t*/ssize_t* parser-length diagnostic in pmclog_read/get_event
was observed without suppression; review signedness and fragmented/malformed
record handling with parser fixtures before claiming runtime correctness.
No new probes or audit hooks were introduced by this build migration.

### libpmcstat (2026-10-30)

Ordinary and PIE internal archives match fresh Make member/symbol inventories.
No probes or audit hooks changed. Runtime coverage still needs sampled event/log
processing, process lifecycle, ELF image/symbol resolution, malformed logs and
error cleanup on a matching system. Archive parity does not prove those paths.

### libblemesh (2026-10-30)

Native library carries the maintained mesh provider and source-retained anchor.
DOF schemas/providers and patched amd64 site counts match Make; function bounds
and instruction bytes are checked. No live probe firing or protocol simulation
was exercised yet. Existing key-material exclusion policy is unchanged.

Mesh runtime follow-up: 69 unchanged crypto/network/transport/replay ATF cases
pass against the native static library. This includes malformed/tampered messages
and replay rejection; live provider firing and daemon audit paths remain open.

### libsmdb / libsmutil (2026-10-30)

Internal archive parity is verified; no implementation or probes changed.
Database/map error handling, file locking and safe-file ownership/permission
checks need runtime consumer coverage. Review audit needs at Sendmail callers;
no mail delivery, TLS operation or security-boundary qualification is claimed.

### libmilter (2026-10-30)

Native artifact/install parity passes for the 12-source public filter library.
No implementation or observability hooks changed. Filter negotiation, malformed
protocol frames, connection/worker lifecycle, timeouts and shutdown remain
runtime qualification work. Review audit/logging at service consumers without
exposing mail contents or credentials.

### libvgl and NSS TACACS+ (2026-10-30)

Native artifacts/install metadata match Make; no implementation/hooks changed.
Libvgl needs console acquisition/restoration, framebuffer and input runtime
coverage. NSS TACACS+ needs lookup results, thread lifecycle, service failure
and credential/server policy coverage. Neither is established by ABI comparison.

### libotelexport (2026-10-30)

Eleven maintained formatting/configuration ATF cases pass against native archives.
No exporter logic or hooks changed. Collector delivery, TLS validation, queue
pressure/drop reporting and concurrent shutdown need further runtime coverage.

### OpenMP runtime (2026-10-30)

Native 31-C++/one-assembly runtime and installation match Make artifacts.
Existing OMPT and ITT implementation inputs are included; no hooks changed.
Parallel teams, task scheduling, barriers, shutdown, OMPT callbacks and runtime
CPU/memory behavior need execution qualification before claiming correctness.

OpenMP runtime follow-up: native shared-library identity verified; 16 rounds of
four-thread teams, barrier visibility, dynamic reduction and task dependencies
pass. OMPT/ITT callback observation and comparative performance remain open.

### libunbound (2026-10-30)

Native archive/shared installation matches Make with lex/yacc-generated inputs.
No resolver behavior or hooks changed. DNSSEC acceptance/rejection, cache behavior,
resolver cancellation/shutdown and configuration failures need runtime coverage.
Do not infer DNS security correctness from artifact parity.

Unbound runtime follow-up: verified native shared-library identity, valid/invalid
configuration parsing and eight context lifecycles with local A/NXDOMAIN/NODATA
results. No DNSSEC/network/asynchronous behavior or performance claim.

### Legacy GSS dispatcher (2026-10-30)

Artifact/install parity now passes with explicitly staged legacy headers.
No credential or mechanism logic changed. Mechanism loading, context/credential
lifetimes, malformed tokens and authentication errors require runtime coverage;
review caller audit behavior without logging secrets.

### Local-Unbound programs (2026-10-30)

Four executables and their manuals/setup script now have native build/install
parity with Make. No DTrace or audit calls were found by the scoped source scan
of vendor daemon/smallapp directories. This is not a whole-library hook audit.
Review startup/shutdown, configuration rejection, privilege changes and remote
control authorization/logging when qualifying live runtime; do not log DNS
secrets or treat symbol parity as DNSSEC or authentication evidence. No source
behavior or observability hooks were changed in this migration.

### Blocklist/blacklist program family (2026-10-30)

Native migration preserves vendor logging and configuration; blocklistd passes
vsyslog_r (or verbose logging) into bl_create. No new DTrace/audit integration was
added. Review socket peer authorization, rejected messages, helper failures,
state changes and reload diagnostics during live qualification. Artifact parity
does not establish firewall effects, denial behavior or audit completeness.

### auditdistd and setaudit (2026-10-30)

The native graph carries auditdistd's sandbox and pjdlog sources unchanged;
sandbox.c logs identity/group lookup failures, privilege changes and Capsicum
failures. Setaudit retains getaudit_addr/setaudit_addr, mask parsing and execvp.
No additional DTrace/audit hooks were introduced. Matching-kernel tests still
need to verify child audit identity, failed transitions, TLS authorization,
trail recovery and privilege-separated worker behavior. Artifact comparison
alone establishes none of those security behaviors.

### Cron and crontab (2026-10-30)

Native daemon generation preserves six DTrace probe schemas and seven ordinary/
enabled sites, with emitted instruction/range checks against Make. Existing
PAM and job privilege code is unchanged. Live job launch, exec failure and child
wait probes remain untested. Review audit coverage for crontab edits, failed PAM
sessions, credential changes and spool access; preserving probes does not prove
audit completeness. Setuid mode and schg are checked in installation metadata;
no privileged executable was run on the host.

Cron follow-up: the DTrace-disabled native and Make variants are an explicit
`dtrace=false`/`WITHOUT_DTRACE` parity check; they are not cron's default. On
2026-11-01, a fresh format-5 `build-bsd bazel-test` build used the shared
DTrace-enabled default and its ELF contains `.SUNW_dof` plus all six expected
provider probe/enabled symbol pairs. This proves artifact instrumentation is
retained in the enabled build, not that probes fire at runtime. The disabled
variant has no DOF by design. Scheduler behavior, live probe firing and audit
coverage remain unqualified. Evidence:
`/usr/obj/usr/src/bazel-cron-dtrace-default-20261101/receipt.json`,
`artifacts/manifest.json`, and `dtrace-artifact-check.json`.

### authpf (2026-10-30)

Native migration preserves existing syslog diagnostics for malformed SSH_CLIENT,
noninteractive sessions, user/shell checks, PF device access, session locks and
credential changes. The scoped source scan found no explicit DTrace/audit hooks.
Review audit coverage for rule changes, privilege failures and session cleanup
in isolated runtime tests. Preserved logs and privileged metadata do not prove
correct authorization or live firewall effects.

### EFI utilities (2026-10-30)

Native migration preserves five EFI utilities and their dependencies. A scoped
scan of the five main C files found no explicit DTrace, audit_ or syslog calls.
Review audit coverage for variable writes, boot-order changes and wake-setting
changes; qualify authorization/error paths only in disposable firmware/VM state.
Device-path parser/formatter correctness and table output also remain runtime
tests. No firmware changes were made during artifact comparison.

### Quota administration programs (2026-10-30)

Native edquota, quot, quotaon/off and repquota preserve existing program sources.
A scoped scan of the four main source files found no explicit DTrace, audit_ or
syslog calls. Review audit coverage for quota edits and enabling/disabling limits;
existing quot UFS1/UFS2 tests require a privileged isolated filesystem fixture.
Artifact parity does not establish enforcement or accounting correctness.

### Disk inspection, trim and snapshot tools (2026-10-30)

Native candidates preserve diskinfo, trim and snapinfo program sources. Diskinfo
uses device ioctls for media geometry, identifiers, attributes and flush behavior;
trim's destructive discard path requires a disposable device fixture. No explicit
DTrace/audit/syslog hooks were found by the scoped scan of the three main C files.
Review audit coverage for discard requests and failed device authorization.
Runtime gates include metadata output, bounded read/write/flush benchmarking,
discard ranges/error handling and UFS snapshot enumeration. The old diskinfo
Make test target embeds device names and must not serve as a portable automated
fixture. None of these tools was executed against host storage.

### MAC label utilities (2026-10-30)

Native migration preserves mac_from_text/free, file/link label APIs, and
setpmac's mac_set_proc then execvp sequence. No explicit new DTrace/audit/syslog
hooks were added. Review kernel audit records and user-visible failures for
relabeling, symlink handling and denied process transitions on the target policy.
Build parity does not prove authorization, audit coverage or enforcement.

### Extended-attribute utilities (2026-10-30)

Native rmextattr generation preserves 12 probe schemas and 14 ordinary/enabled
sites, verified against Make including emitted instruction checks. File/link
get/list/set/delete instrumentation remains unchanged. Live firing, namespace
permissions and failed mutation audit coverage require runtime qualification.
Extattrctl has no explicit probes in the scanned main source. Maintained ATF
installation matches, but duplicate symlink_nofollow registration needs repair
before test discovery/execution can be claimed complete.

Extattr follow-up: duplicate symlink_nofollow registration is removed. All 19
source-defined cases are discovered exactly once in the installed native script
using host ATF list-only mode. Actual case execution and live probes remain open.

### Chroot, setfib and rtprio/idprio (2026-10-30)

Chroot's existing rootchange provider is preserved: two schemas and two ordinary/
enabled sites match emitted Make metadata and instruction checks. No explicit
DTrace/audit/syslog hooks were found in the scoped setfib/rtprio source scan.
Review kernel audit coverage for root, FIB and scheduling transitions, failures
and subsequent exec. Live policy and probe behavior remain unqualified.

### Power, watchdog and kernel-state utilities (2026-10-30)

Native candidates preserve powerd, watchdogd/watchdog and pstat/swapinfo sources.
Watchdogd retains syslog diagnostics for checks that run too long, including
existing timing handling around logging. No explicit DTrace/audit hooks were
found in the scoped three-program scan. Review audit coverage for watchdog
arming/disarming and power changes, and qualification of state-query access.
Never execute watchdogd's old Make test target on the host as build validation;
use an isolated VM watchdog with explicit recovery and timeout expectations.

### RPC status and locking programs (2026-10-30)

Native migration preserves generated dispatch and existing daemon syslog paths,
including lock allocation, client/socket creation and unlock failures. Review
kernel/userland correlation for lock recovery, monitor notifications and denied
remote requests. No new hooks were introduced; packet validation, crash/restart
persistence and live locking behavior remain runtime tests, not artifact claims.


### RPC-over-TLS daemons (2026-10-30)

rpc.tlsclntd/rpc.tlsservd retain maintained daemon/shared TLS sources and
rpcgen -L -C -M generation. Selected amd64 installation and payload comparisons
pass against Make (bazel-rpc-tls-reference-20261030). No instrumentation or
authentication behavior was changed. Runtime qualification remains necessary
for kernel RPC upcalls, valid/invalid/expired certificates, trust-store changes,
mutual authentication, TLS negotiation failures, reconnect/shutdown, concurrent
requests and diagnostic logging. This build comparison does not establish
runtime audit coverage, probe firing or network behavior.


### ARP and binmiscctl (2026-10-30)

Native builds preserve maintained source and ARP's configurable Netlink backend.
Source scan found no direct DTRACE, SDT_PROBE or audit_ references in these
program directories. Make installation/payload comparisons pass; this does not
establish runtime audit coverage. Future isolated tests should cover ARP
add/delete/query, malformed input, privilege denial, both networking backends
and libxo output; binmiscctl add/remove/enable/disable, interpreter matching,
invalid registrations and authorization denial. No host state was changed.


### Automounter group (2026-10-30)

All maintained sources, lexer generation, command hard links and configuration
helpers are preserved. Source scan found no direct DTRACE/SDT_PROBE/audit_
references in the local C/header/lexer sources. Make artifact comparisons pass;
this is not runtime audit evidence. Qualification should cover map errors,
helper execution and failures, kernel upcalls, mount authorization denial,
concurrent requests, reload/shutdown and timed unmounts, including diagnostics.
LDAP/NIS/NFS/media integration requires isolated fixtures. No host mounts or
service state were changed.


### Bluetooth command utilities (2026-10-30)

l2control/l2ping/hccontrol/bcmfw retain maintained sources and dependencies.
Source scan found no direct DTRACE/SDT_PROBE/audit_ references in these command
directories. Native Make artifact comparisons pass, with no hardware execution.
Follow-up runtime cases: malformed addresses/commands, privilege denial, absent
controllers, HCI query/update errors, L2CAP timeout/payload handling and firmware
transfer interruption/failure. Audit/logging adequacy for controller changes and
firmware loading needs review; this build migration does not add or prove it.


### hcsecd (2026-10-30)

Native migration preserves daemon/parser/lexer behavior and syslog diagnostics;
artifact comparisons and generated-header dependency checks pass. Runtime
qualification should cover valid/invalid/duplicate map entries, pairing acceptance
and rejection, key persistence/reload, stale temporary files and permissions,
controller loss and lifecycle signals. No runtime audit/probe evidence claimed.

Security-review finding: parser.y dump_config(), guarded by __config_debug__,
formats PIN and full link-key bytes for LOG_DEBUG. This pre-existing diagnostic
needs credential-redaction review before enabling that variant. The normal
Makefile/native target does not add that define. No daemon behavior was changed
in this build migration; neither pairing nor key storage was exercised.


### Bluetooth HID daemon and control utility (2026-10-30)

Maintained source behavior and daemon syslog versus control stderr diagnostics
are preserved by separate parser compilation modes. Source scan found no direct
DTRACE/SDT_PROBE/audit_ references in these program directories. Make artifact
comparisons and parser action checks pass; no live input devices were accessed.
Follow-up: malformed HID descriptors/maps, SDP failures, controller disconnect,
reconnection, input-device authorization denial, keyboard/mouse events and
cleanup of uinput devices. Build results do not prove runtime audit coverage.


### Bluetooth PAN/RFCOMM PPP (2026-10-30)

Native builds retain maintained btpand/rfcomm_pppd source and shared SDP code.
Source scan found no direct DTRACE/SDT_PROBE/audit_ references in their program
directories. Make artifact comparisons pass; this does not prove runtime audit
coverage. Qualify BNEP malformed packets/filtering, SDP errors, peer disconnects,
TAP privilege denial and cleanup, PPP execution/argument handling and failed
session setup in isolated fixtures. No PAN service, TAP device or PPP session
was started during this migration.


### USB Bluetooth firmware loaders (2026-10-30)

ath3kfw/iwmbtfw/rtlbtfw source behavior and devd policies are unchanged. Local
source scan found no direct DTRACE/SDT_PROBE/audit_ references. Artifact comparisons
pass against Make; no USB or firmware operation ran. Follow-up cases include
missing/truncated/malformed firmware, device revision mismatch, failed/short USB
transfers, detach during loading, permission denial, devd invocation and retry
behavior. Firmware-loading audit/logging adequacy remains a separate review;
build comparison does not prove runtime audit coverage.


### Bluetooth service discovery (2026-10-30)

sdpd/sdpcontrol retain source behavior and pass Make artifact comparisons. Source
scan found no direct DTRACE/SDT_PROBE/audit_ references in these directories.
The daemon creates an accessible local control socket and separately obtains
peer credentials for privileged operations; tests must exercise both allowed
and denied registration/update/removal, not infer authorization from socket mode.
Also qualify supplementary-group/GID/UID dropping, malformed/continued SDP
requests, disconnect cleanup and diagnostics. No live daemon or controller test
was run, and artifact parity does not establish runtime audit coverage.


### BLE/mesh and virtual HCI control tools (2026-10-30)

bluedctl/meshctl/vhcitool retain maintained source behavior; Make artifact
comparisons pass. Source scan found no direct DTRACE/SDT_PROBE/audit_ references
in the three tool directories. Qualification should cover unavailable/denied
control endpoints, malformed responses, BLE/mesh operation errors, virtual HCI
create/destroy and packet exchange, permissions and disconnect cleanup. The
shared test emulator is declared as a source input, not replaced or duplicated.
No daemon control request or virtual-controller operation was executed; runtime
audit coverage and end-to-end Bluetooth behavior remain unproven.


### meshd (2026-10-30)

Native build preserves MESHD_DTRACE_PROBES selection and maintained provider
instrumentation around application connections/events, bearer queues/failures
and persistence. Native/Make providers and 13 probe schemas match; both binaries
pass amd64 checks for 13 ordinary sites and zero enabled-check sites. Evidence:
bazel-meshd-reference-20261030/native-dof.json and make-dof.json. No live probe
firing is established. Qualify disabled-DTrace build, live event/error probes,
control authorization, malformed PDUs, provisioning/persistence/restart and
bearer backpressure with isolated fixtures. No daemon or network operation ran.


### Bluetooth capability controller helper (2026-10-30)

The native helper preserves controller policy bytes and matches Make install/
payload metadata with its parent directory dependency. No runtime broker request
was executed. Qualification must cover stamped session grants, missing/excess
rights, malformed adapter requests, privileged HCI descriptor creation/transfer,
peer disconnect and resource retirement. Embedded .5bsd.policy parity alone does
not prove runtime entitlement enforcement or signed-image verification. Main
BSDBluetooth daemon and aggregate bundle migration remain outstanding.


### BSDBluetooth main daemon and bundle (2026-10-30)

Native migration retains WITH_DTRACE and USE_BSM_AUDIT selection, native BSM
linkage and the maintained provider. Enabled build matches Make artifacts;
providers/129 probe schemas match, with 158 ordinary instruction sites validated
in each daemon and zero enabled-check sites. This is not live firing or audit
record evidence. Qualification must cover service activation, stamped grants,
controller descriptor transfer, GATT service ownership/reclamation, ATT/SMP/ISO
protocol errors, pairing keys/persistence, adapter removal and authorization
failures, plus audit/probe-enabled and disabled variants. No runtime service was
started. Embedded unsigned policy parity does not prove enforcement/signing.


BSDBluetooth option follow-up (2026-10-30): independent audit-disabled and
DTrace-disabled build comparisons pass. Audit-off retains 129 DTrace schemas
and 158 validated ordinary sites; DTrace-off retains direct libbsm linkage and
has no executable DOF. Neither result proves emitted audit records, live probes
or runtime authorization. Both options remain enabled by default. The combined
disabled/disabled configuration was not exercised in this comparison.


### Bluetooth aggregate/configuration script (2026-10-30)

The aggregate preserves Make USB inclusion policy; selection matches 20/14
archives with USB on/off. Maintained bluetooth-config shell and manual bytes
match Make installation, with no execution. Interactive configuration writes,
service enable/disable and failure/recovery behavior still need isolated tests.
Aggregate build success adds no live audit/probe/controller evidence. No host
configuration, service or device was changed.


### Boot support utilities (2026-10-30)

boot0cfg/boottrace/btxld native builds retain maintained source behavior and pass
Make artifact comparisons. boottrace has existing BOOTTRACE calls around command
execution; these are separate from DTrace provider instrumentation and were not
runtime-tested. Source scan found no direct DTRACE/SDT_PROBE/audit_ references in
these directories. Qualify disposable-image boot-sector writes, authorization
failures and readback, malformed BTX/ELF inputs, and command failure/boot logging.
No host disk write or boot-state change was performed.


### cpucontrol (2026-10-30)

Native cpucontrol retains maintained sources, including shared ucode_subr.c.
No direct DTRACE/SDT_PROBE/audit_ references were found in these sources.
Build/install comparisons pass; no device operations were executed. Runtime
qualification must cover authorization failures, malformed microcode inputs,
update errors and diagnostics on supported hardware. This does not establish
audit coverage or live probe behavior.


### getpmac, gpioctl and cdcontrol (2026-10-30)

Native rules preserve maintained program behavior. Source scan found no direct
DTRACE/SDT_PROBE/audit_ references in these three utility directories. Artifact
comparisons pass; runtime checks remain for MAC label selection/access failures,
GPIO pin read/write/configuration and device failures, and CD commands/ioctls.
Review relevant kernel audit/event coverage separately; absence of direct userland
references does not prove absence of kernel auditing. No hardware was accessed.


### ckdist, dumpcis and flowctl (2026-10-30)

Native rules retain maintained sources. No direct DTRACE/SDT_PROBE/audit_ calls
were found in these utilities or shared crc.c. Artifact comparisons passed,
but checksum failure diagnostics, malformed CIS parsing and netgraph access
failures/flow decoding need runtime qualification. Review existing kernel audit
coverage before deciding whether additional userland instrumentation is needed.
No device or netgraph operations were executed.


### memcontrol and pciconf (2026-10-30)

No direct DTRACE/SDT_PROBE/audit_ calls were found in these utility sources.
Native builds preserve the maintained sources and pass Make artifact comparisons.
Review kernel audit coverage for PCI writes/mapping and memory-range attribute
changes; qualify privilege failures and malformed arguments on suitable isolated
systems. PCI decoding and memory-range operation behavior remain runtime gaps.
No host device operation was executed.


### policyctl (2026-10-30)

No direct DTRACE/SDT_PROBE/audit_ references were found in policyctl.c. Native
artifacts and installed tests match Make; test enumeration succeeds. Test bodies
for roundtrip policy, empty attributes, rejected inputs, providers and invalid
bundles still need execution with the native binary and declared runtime. No
policy activation, installed-system changes or signing operations were performed.


### policyctl test execution prerequisite (2026-10-30)

Five native Bazel cases now exist, but all failed in ATF startup at dirname's
caph_limit_stdio assertion, before policyctl bodies. Read-only host rights probe
confirms rights bits outside source CAP_ALL1. SDK libc diagnostic reproduces it;
no fallback retained. Matching-kernel tests and upgrade ABI review are needed.
Evidence: /usr/obj/usr/src/bazel-policyctl-tests-reference-20261030/capsicum-abi.json.


### capsign (2026-10-30)

Native rules preserve maintained signing sources and install all existing tests
and stage scripts. No direct DTRACE/SDT_PROBE/audit_ calls were found in capsign's
C sources. Artifact comparisons pass; no signing/test body ran. Runtime work must
cover invalid keys, tampered ELF/policies, no-clobber/stage failures and the actual
kernel signature consumers. Review signing-event diagnostics/audit coverage.
Build parity does not establish trust enforcement or verified boot.


### capsulectl (2026-10-30)

No direct DTRACE/SDT_PROBE/audit_ calls in capsulectl.c. Native static real-service
test helper retains service/channel providers absent from the staged Make link:
52 versus 26 schemas, all Make schemas retained unchanged. Both instruction-site
checks pass; strict DTrace equality fails and live firing remains open. Evidence:
/usr/obj/usr/src/bazel-capsulectl-reference-20261030/dof-difference.json.
Qualify production lifecycle authorization and control failures separately from
the maintained fake-service fixture. No live control operations were performed.


### certctl (2026-10-30)

No direct DTRACE/SDT_PROBE/audit_ calls were found in certctl.c. Native executable
and complete test installation match Make artifacts. Test bodies remain unrun;
qualify trust/distrust/rehash, malformed certificates, filesystem/write failures
and atomicity using the maintained tests. Review certificate-store change audit
coverage. No host certificate-store modification was performed.


### jexec, lastlogin and nologin (2026-10-30)

No direct DTRACE/SDT_PROBE/audit_ references were found in these utility sources.
Native rules preserve behavior; nologin's static ELF structure was explicitly
verified. Runtime work includes jail attachment/identity/authorization failures,
accounting records and libxo output, login refusal and existing logging behavior.
Review kernel audit coverage for jail attachment rather than infer it from the
absence of direct userland calls. No live jail or login operation was performed.


### build-bsd frontend subtree (2026-10-30)

Native frontend and static policy helpers preserve maintained sources. Complete
installation comparisons pass and plan-only world/kernel/packages behavior was
compared on the host. Helper/parser test execution and static-library DTrace
retention remain unqualified; the earlier static service archive discrepancy
must not be generalized into a pass here. No publication, signing, deployment,
policy activation or host system change was executed.


### Frontend policy helper runtime follow-up (2026-10-30)

Native and Make UCL normalization tests and corrected Capsule static_only CLI
case pass using host test interpreters/tools. The stale fixture had removed
attachment/content fields; current-schema fixture and explicit removed-field
rejections now pass without changing parser behavior. No PID/socket or daemon
activation occurred. Bazel-run suites and matching-kernel/live authority tests
remain separate requirements. Evidence is in the frontend reference directory.


### Bus-control utilities (2026-10-30)

No direct DTRACE/SDT_PROBE/audit_ references were found in i2c, spi, pwm or smbmsg
sources. Native artifact comparisons pass; runtime device authorization, transfer
errors and parameter boundaries remain open. Preserve pwm's Capsicum setup and
qualify with a compatible kernel. Review underlying ioctl audit/probe coverage
before adding instrumentation. No bus operation or device write was performed.


### rmt, utx, tcpdrop and wake (2026-10-30)

No direct DTRACE/SDT_PROBE/audit_ calls were found in these utility sources. Native
artifact comparisons pass. Runtime checks remain for protocol/input errors, utmpx
changes, connection-drop authorization and BPF wake packet operations. Review
existing kernel/library audit coverage for these operations before adding probes.
No device, accounting, connection or packet operation was executed.


### Storage administration utilities (2026-10-30)

No direct DTRACE/SDT_PROBE/audit_ references were found in sesutil, smart or
zonectl sources. Native artifact and test-installation comparisons pass. Qualify
enclosure control/health decoding and zone transitions/errors with appropriate
isolated devices. Review CAM/ioctl audit and probe coverage separately from these
userland source scans. No disk, enclosure, zoned-device or test-body execution.

### 2026-10-30: mac_abacd and mac_abac_ctl

Both existing `abacdaemon`/`abacctl` providers are retained with DTrace enabled
by default. Fresh Make and native binaries have identical two-schema provider
inventories per utility; each has three validated ordinary instruction sites
and no is-enabled sites. Evidence: `bazel-abac-tools-reference-20261030` under
`/usr/obj/usr/src`, per-tool `native-dof.json`/`make-dof.json` and `dof-audit.py`.
This checks generated DOF and patched instructions, not live event delivery.

The management sources refer to kernel audit handling rather than directly
linking libbsm. No audit integration was added or removed. End-to-end audit
records for policy updates, label changes, and denied actions still need
matching-kernel runtime qualification; artifact parity cannot establish them.

### 2026-10-30: iovctl and ip6addrctl

Reviewed maintained source/build inputs: neither utility declares a userland
DTrace provider or direct audit-library integration. Native targets retain that
behavior. Potential observability follow-up: SR-IOV configuration changes and
IPv6 address-selection policy add/delete/flush/install operations, including
jail attribution, should have their kernel audit coverage checked before deciding
whether additional userland instrumentation is necessary. No new probes/audit
semantics were invented for migration. No live reconfiguration was performed.

### 2026-10-30: console tools

kbdmap/vidfont, vidcontrol, and kbdcontrol have no declared userland DTrace
provider or direct audit-library integration in their maintained build/source
inputs. Migration preserves that behavior. Review console ioctl audit coverage
for keyboard map/function-key changes, font/video mode changes, and privilege
failures during runtime qualification; do not infer an audit gap solely from
absence of userland libbsm. Interactive device operations and live tracing were
not run on the host. kbdcontrol's reduced bootstrap variant remains unqualified.

### 2026-10-30: newsyslog

Retained the generated `logrotate` provider and static anchor with DTrace enabled
by default. Native and fresh Make metadata agree on rotate-start/done,
compress-start/done and notify schemas; validation covers five ordinary and five
is-enabled patched sites. Evidence: `bazel-newsyslog-reference-20261030` under
`/usr/obj/usr/src`, `native-dof.json`, `make-dof.json`, and `dof-audit.py`.
Live probe firing and the maintained TAP rotation/compression suite were not
executed. No direct audit-library integration was added; audit requirements for
rotation/configuration changes remain a runtime coverage review item.

### 2026-10-30: newsyslog explicit no-DTrace configuration

The optional DTrace-disabled build now matches fresh Make ELF/debug/install
artifacts. The installed executable has no DOF and its separated debug file
has no DTrace probe symbols; the default artifacts retain both. Audit evidence:
`/usr/obj/usr/src/bazel-newsyslog-options-reference-20261030/options-audit.json`.
This is configuration coverage, not removal of default instrumentation. Live
probe firing and TAP runtime qualification remain pending.

### 2026-10-30: rarpd, rtadvd and rtadvctl

These maintained source/build inputs declare no userland DTrace provider or
direct audit-library integration. Migration preserves that behavior. Follow-up
runtime coverage should examine RARP request/reply paths, router advertisement
and renumbering handling, configuration reloads, and control-socket authorization
with kernel audit attribution. Absence of userland libbsm alone does not establish
missing audit events. No network daemon or control operation ran on the host.

### 2026-10-30: inetd

Preserved inetd spawn/refuse probes. Default native and fresh Make artifacts
match both schemas and two ordinary instruction sites; no is-enabled sites
exist in this provider. Explicit DTrace-disabled builds omit DOF and probe
symbols in both implementations, without changing the enabled default.
Evidence: `/usr/obj/usr/src/bazel-inetd-reference-20261030/dof-audit.py`,
`native-dof.json`/`make-dof.json`, and the corresponding options-reference audit.
Live event delivery, accepted/refused connections, login-cap transitions, TCP
wrapper rules, IPv6 and IPsec behavior remain runtime qualification items.
No direct audit-library dependency was introduced; kernel audit coverage for
service creation/refusal needs runtime examination.

### 2026-10-30: acpiconf, acpidump and einj

The maintained inputs declare no userland DTrace providers or direct audit
library dependencies. Native targets preserve that behavior. Runtime review
should cover attribution/denial of ACPI ioctl operations, firmware reads,
suspend requests, and error-injection requests using appropriate isolated
hardware/VM fixtures. No such operation was executed on the host. Kernel audit
coverage must be examined before treating absent userland libbsm as a gap.

### 2026-10-30: acpidb

Preserved the maintained ACPICA debugger/application compile definitions and
native libthr dependency. The local frontend declares no DTrace provider or
direct audit-library linkage; ACPICA's debugger/debug output is a separate
mechanism. Thread instrumentation belongs to libthr and is not a new acpidb
provider. Runtime review should cover AML loading, interpreter exceptions,
simulated region I/O and debugger/thread shutdown. None was exercised here;
no host firmware execution or system-state change was performed.

### 2026-10-30: iasl

Preserved ACPICA ASL compiler defines and its existing diagnostics. No local
DTrace provider or direct audit-library integration is declared. Offline runtime
checks exercise preprocessing, compilation, disassembly and parser rejection;
these do not establish broad diagnostics coverage or live system observability.
No AML was loaded into firmware/kernel or executed by an interpreter. Audit
requirements for deployment of compiled tables belong to the loader/deployment
path and are not inferred from successful offline compilation.

### 2026-10-30: ifmcstat, mtest and ndp

No userland DTrace provider or direct audit-library integration appears in these
maintained inputs. Native builds preserve this behavior. Runtime follow-up should
cover multicast join/leave/source filtering, neighbor add/delete/flush, permission
denials, and both ndp backend paths with kernel audit attribution. No multicast
or neighbor-state mutation was executed on the host. Artifact parity and feature
selection checks do not establish live observability coverage.

### 2026-10-30: rrenumd

No userland DTrace provider or direct audit-library dependency is declared in
maintained rrenumd inputs. Native compilation preserves that behavior. Runtime
review should cover configuration rejection, IPsec setup, renumbering send/retry
and receive handling, plus privilege failures in isolated networking. No daemon
was started and no renumbering packet was sent. Kernel audit attribution remains
a runtime question; absence of userland libbsm alone does not answer it.

### 2026-10-30: hwstat and reclaimstat

No local DTrace provider or direct audit-library integration is declared by these
programs. hwstat retains its native otelexport dependency and existing export
formats; reclaimstat consumes the maintained capreclaim interface header.
Mocked sensor/metrics/RAPL C tests passed for both implementations, including
counter rollover/failure cases. This is not evidence of real counter accuracy,
live export delivery, or kernel audit attribution. Hardware access denials,
reclaim visibility and external export behavior remain runtime review items.

### 2026-10-30: hwstat runtime qualification follow-up

All 33 mocked sensor/metrics/RAPL/sampling cases passed under native Bazel test
execution with declared native loader/libraries; none skipped. Host-runtime
Make/native timing cases additionally cover child exit, failure, signals, masks,
poll intervals and reaping. These exercise maintained measurement logic but do
not demonstrate real hardware-counter accuracy, live export delivery or kernel
audit coverage. The shell suite remains unexecuted.

### 2026-10-30: logctl static helper provider discrepancy

logctl introduces no local provider; it consumes the existing logging libraries.
The real static test helper retains all 26 Make probe schemas unchanged but has
74 additional schemas from fidl_bsd, libchannel, logcmp, service_ambient,
service_runtime and shmring in the native experimental traced-archive build.
Both binaries pass patched amd64 site validation; exact provider/schema parity
fails and remains explicitly open. No probes were disabled to make comparisons
pass. Evidence and comparison scripts are in
/usr/obj/usr/src/bazel-logctl-reference-20261030/dof-difference.json and adjacent
scripts; strict dof-audit.py retains its failure. Host shell runtime passes use
maintained fake service responses and do not establish live probe firing,
logging-service authorization or kernel audit attribution.

### 2026-10-30: sysconf

No local DTrace provider or direct libbsm integration is declared by sysconf.
Native integration preserves libbsdconf/libjail dependencies and all ten sources.
Configuration modification attribution, jail behavior and live audit coverage
remain review items. Runtime attempts have identical seven-case Capsicum
assertion failures per Make/native build on this older host; four cases per
build pass. Do not interpret installation parity or matching failures as complete
runtime/observability qualification. See bazel-sysconf-reference-20261030 under
/usr/obj/usr/src for the retained evidence.

### 2026-10-30: timezone operator tools

zic and zdump declare no local DTrace provider or direct audit-library integration.
Native targets preserve upstream sources/configuration. Offline slim/fat compile,
alias, transition and invalid-input checks pass against fresh Make artifacts;
these do not establish system timezone-update audit attribution or live tracing.
Any administrative timezone-change audit coverage remains a separate runtime
review item; no host configuration was modified during qualification.

### 2026-10-30: tzsetup

No local DTrace provider or direct audit-library integration is declared.
Normal and bootstrap builds preserve their intended dependency split. Private-root
checks cover dry-run, selection, reinstall and rejection; they do not establish
administrative audit attribution for timezone changes. Interactive dialog and
installed-system runtime remain unqualified. The bootstrap source fix only
conditions UI-specific clock state/query; no instrumentation was removed.

### 2026-10-30: uhsoctl, wlandebug, wlanstat and uathload

No local DTrace provider or direct libbsm integration is declared by these tools.
uhsoctl retains its existing syslog calls; wlanstat retains libbsdstat and
wlandebug retains libifconfig. Firmware generation is qualified without loading
firmware onto hardware. Modem control, debug-mask changes, hardware statistics
and firmware-operation authorization/audit attribution require runtime review.
Installation and firmware-byte parity do not establish those behaviors.

### 2026-10-30: fwcontrol and dconschat

Neither tool declares a local DTrace provider or direct libbsm integration.
Native targets preserve the shared FireWire ROM source and dconschat libkvm
access path. Controller reset/configuration, DMA/console access and associated
authorization/audit attribution need runtime review with appropriate fixtures.
Current evidence covers build/install artifacts only; no host device or kernel
memory operation was executed.

### 2026-10-30: services_mkdb

No local DTrace provider or direct libbsm integration is declared. The native
database generator preserves maintained parsing/storage code and matches fresh
Make output bytes. This does not establish installed NSS lookup tracing or audit
attribution of configuration/database replacement. Database generation ran only
inside the build action; no host /etc/services or /var/db/services.db was changed.

### 2026-10-30: sa and vipw

Neither declares a local DTrace provider or direct libbsm integration. sa consumes
kernel-produced accounting records; private fixture tests cover format conversion
and accumulation, not live accounting delivery or attribution. vipw retains its
native libutil dependency; password-lock/edit/update behavior and associated audit
coverage remain runtime review items. No host password or accounting state changed.

### 2026-10-30: moused and msconvd

Both retain existing syslog paths; neither declares a local DTrace provider or
direct libbsm integration. Native integration includes the complete maintained
moused parser/quirks/evdev/list helpers. Device access, configuration changes,
hotplug failures and daemon startup/shutdown attribution need runtime review.
Installation parity and aggregate coverage do not establish those behaviors;
no daemon was started on the host.

### 2026-10-30: nscd

Native integration preserves existing syslog and internal debug paths and all
three agents. No local DTrace provider or direct libbsm integration is declared.
Lookup cache hit/miss/expiry, agent failures, credential boundaries and daemon
lifecycle attribution require runtime review. Source/installation parity does
not establish those behaviors; no host NSS configuration or cache state changed.

### 2026-10-30: mptable and mlxcontrol

Neither declares a local DTrace provider or direct audit-library integration.
Native builds preserve source behavior and controller headers. Physical-memory
access, controller administration and authorization/audit attribution remain
runtime review items. Installation parity is the evidence available here; no
host controller or memory operation ran.

### 2026-10-30: camdd

No local DTrace provider or direct libbsm integration is declared. Native targets
preserve CAM/mt/util/thread dependencies. Private regular-file copy checks pass;
CAM completion latency, queue depth/error reporting and device-access audit
attribution need runtime review with suitable hardware/VM fixtures. File-copy
correctness is not evidence of device performance or complete I/O observability.

### 2026-10-30: mptutil

No local DTrace provider or direct libbsm integration is declared. Both normal
and DEBUG source branches are compiled and artifact-compared; DEBUG retains
additional administrative operations and diagnostics. Controller event handling,
configuration/volume changes and authorization/audit attribution require runtime
review. No controller command was executed during these checks.

### 2026-10-30: mpsutil and mprutil

No local DTrace provider or direct libbsm integration is declared. Native builds
retain debug/diagnostic sources and invocation-name interface selection. Alias
argument/version checks pass without opening controllers. Firmware updates,
controller event/configuration operations and their authorization/audit attribution
remain runtime review items; artifact parity does not establish those behaviors.

### 2026-10-30: mfiutil and mrsasutil

No local DTrace provider or direct libbsm integration is declared in Make.
Native normal/debug builds retain all twelve source files and diagnostic command
registration. The repaired legacy debug dump lookup is device-specific; runtime
sysctl availability remains unqualified. Firmware writes, volume/configuration
changes, event retrieval and authorization/audit attribution require controller
runtime review. No controller operations were executed during artifact checks.

### 2026-10-30: fifolog

The three utilities/internal library declare no local DTrace provider or direct
libbsm integration in Make. The native graph retains all library members and the
generated date parser. Private-file compression/round-trip/filter checks pass
for native and Make binaries. Circular wraparound, corruption handling, crash
recovery, write/sync latency and attribution of log-file access remain review
items. These correctness checks do not establish I/O performance.

### 2026-10-30: uefisign, valectl and zzz

These Make components declare no local DTrace provider or direct libbsm linkage.
Native builds preserve the source/dependency inventories. Signing/key-access
attribution and the uefisign child capability boundary need runtime qualification.
VALE create/attach/detach and polling operations, and power-device suspend requests,
need matching-kernel observability/audit review. Artifact checks do not establish
these operations or their performance; none were executed on the host.

### 2026-10-30: oeslogger

Preserved oeslogger event-handled, wait-done and dispatch-error provider schemas.
Native and Make executables match all three schemas and five ordinary probe
sites; instruction/function-bound checks pass. Optional disabled builds contain
no DOF. These checks cover the executable provider, not runtime firing or all
liboes/dependency providers. Event subscription/authorization, event JSON output,
stream loss/error reporting and live tracing still need matching-system tests.
No OES event session was opened during this qualification.

### 2026-10-30: tcpdchk, tcpdmatch and tcpsso

No local DTrace provider or direct libbsm linkage is declared by these Make
components. The diagnostic programs retain fakelog/scaffold sources and libwrap
policy evaluation. Private tcpdmatch allow/deny verdict checks pass for both
builds. Policy diagnostic coverage, name-service behavior, and tcpsso socket-option
attribution/error paths need further runtime review; no host socket control was
performed. These checks establish no performance result.

### 2026-10-30: gssd

No local DTrace provider or direct libbsm dependency is declared in the daemon's
Makefile. Native MIT builds preserve all RPC sources and byte-identical generated
protocol code. Kernel GSS upcalls, credential-cache/keytab lifecycle, principal
mapping, authentication failures and NFS security-context observability require
runtime qualification. No daemon or credential operation was executed here.

### 2026-10-30: networkcmpctl

The command declares no local provider/direct libbsm linkage. Shared production
linkage preserves libnetworkcmp. Its static test helper exposes the unresolved
archive DOF difference: 79 native versus 26 Make schemas; all 26 unchanged,
53 extra native schemas; instruction/function-bound checks pass. Live service,
policy attribution, state/resolve tracing and audit behavior remain unqualified.
Twelve of fourteen maintained host ATF executions pass. Both unavailable cases
SIGSYS at cap_process (source syscall 1011 versus installed host header 636).
Matching-kernel qualification is required; the expectation was not weakened.

### 2026-10-30: sndctl, prometheus_sysctl_exporter and mld6query

No local DTrace providers or direct libbsm linkage are declared by these Make
components. Native targets preserve their sources, libraries and IPSEC definition.
Read-only exporter metric/filter/HTTP checks pass; sound-device changes, multicast
transmission/response handling, socket privilege attribution and latency require
separate runtime review. No such device/network operations were performed here.

### 2026-10-30: Hyper-V KVP and VSS daemons

No local DTrace provider or direct libbsm dependency is declared by these daemon
Makefiles. Native targets retain vendor source and utility protocol headers.
KVP persistent-pool/network-script failures and VSS filesystem freeze/thaw/error
recovery need runtime observability and audit review in a suitable Hyper-V guest.
No daemon/device operation was performed during the artifact checks.

### 2026-10-30: crunchgen and crunchide

No local DTrace providers/direct libbsm integration are declared. Native tools
retain both ELF classes and the maintained skeleton generator. Private symbol
transformation/generated-output checks pass; a complete rescue build must still
verify preservation of its constituent programs' probes and audit paths. These
tool checks do not establish instrumentation retention in a linked rescue image.

### 2026-10-30: installer helper binaries

The four helper Makefiles declare no local DTrace provider or direct libbsm
linkage. Native sources preserve archive extraction, download, GEOM partitioning
and console-child logic, but artifact checks do not qualify these operations.
Disk changes/rollback and error attribution, archive paths, fetch integrity and
child/terminal lifecycle require disposable installation/runtime tests. None of
these operations was executed against the host.

### 2026-10-30: installer scripts/data

Native installation preserves every maintained tests-disabled installer script,
repository/configuration input and verification helper byte-for-byte. This does
not qualify script logging, failure propagation, storage/network changes, or
security enforcement. Installed ATF fixtures and full installation/upgrade runtime
remain pending; tests=true is explicitly rejected by the aggregate target.

### Installer test reference (2026-10-30)

Fresh maintained Make build/install/installconfig with MK_TESTS=yes completed
under /usr/obj/usr/src/bazel-bsdinstall-tests-make-20261030. Installed test
fixtures contain 111 files, including 98 srctree files; generated manual and
sysctl inventories contain 19127 and 7940 lines respectively. Evidence and
SHA-256 inventory: /usr/obj/usr/src/bazel-installer-tests-reference-20261030/
fixture-audit.json, book-check.stdout and book-check.stderr.

Running the installed check-book.sh against its installed source fixtures and
inventories exits 1: persistent-state-contract.md links to a missing architecture
heading; network-provenance.md names PF_XTAG_LOOP and PF_XTAG_ICMP_ERROR which
are absent from the checker-selected headers. Two dynamic sysctl patterns are
reported unverified separately. These are observed Make-reference failures,
not successful runtime qualification or a reason to weaken the checker.

Bazel installer tests remain explicitly incompatible pending complete declared
fixture and inventory inputs. No frontend input or packaging contract changed;
build-bsd integration needs no change for this reference-only qualification.

Installer reference follow-up: fixed the stale historical BIP link without
restoring BIP scope. PF_XTAG_LOOP and PF_XTAG_ICMP_ERROR are real definitions in
sys/sys/mbuf.h. check-book.sh now exposes `-g headers`; both the checker and
Make test staging consume that shared inventory, including mbuf.h. The fresh
r2 Make build/install/installconfig succeeded and installed 112 test files.
The installed book checker reports zero failures and two explicitly unverified
dynamic sysctl patterns. Private-copy negative cases reject a removed constant
and a removed header. Evidence: bazel-installer-tests-reference-20261030/fixed/
audit.json under /usr/obj/usr/src. An initial negative-test attempt encountered
the copied installed header's 0444 mode; only the private copy was made writable
for the completed checks. This qualifies the reference fixture correction, not
the still-pending Bazel fixture graph or full installer runtime.
Frontend review: build-bsd and backend packaging use the maintained test Makefile;
no new frontend option or staging override is required by this correction.

### Native book installation (2026-10-30)

Added //docs/book native source ownership and //share/doc/5bsd:install_archive.
The reviewed 81-file source inventory is reusable by installer test fixtures;
package evaluation rejects missing or unlisted files against a native glob.
Metadata resides outside docs/book/src, so it is not accidentally installed as
book content. Installation derives directory paths from chapter paths and uses
runtime package ownership, with declared mtree/account policy for ancestors.

Fresh Make build/install/installconfig and native build through build-bsd match
all 91 installation records (including directory package tags) and all 81
regular payloads byte for byte. Evidence: /usr/obj/usr/src/bazel-book-reference-
20261030/book/{install-audit.json,payload-audit.json}, native capture
/usr/obj/usr/src/bazel-book-20261030, Make stage
/usr/obj/usr/src/bazel-book-make-20261030. No generated manual/sysctl test
inventories or installed installer tests are claimed migrated by this change.
The full installer tests=true restriction remains until its graph is complete.
Frontend review: existing format-5 explicit targets support the new archive;
no frontend/backend option change is required. The manual documents its scope.

### Native installer source fixtures and shell tests (2026-10-30)

Added usr.sbin/bsdinstall/tests native ownership: ten maintained ATF shell
programs, their Kyuafile, and 99 source fixtures (81 shared book chapters,
14 real kernel headers, the checker, syscall table, vmimage helper and manual).
The srctree directory artifact declares every input; file exports have scoped
visibility. No Make invocation occurs in these native actions.

The deliberately partial fixture_archive matches all 132 corresponding Make
installation records and 110 payload files byte for byte. Its comparator names
book-man-pages and book-sysctls as the two pending generated files; full-suite
parity is NOT claimed. The parent installer tests=true incompatibility remains.
Native and Make wrappers enumerate identical metadata for all 47 ATF cases
across ten programs using host atf-sh. Test bodies were not run. The native
source fixtures pass check-book using the two Make-generated inventories;
this mixed-input check does not qualify native inventory generation.
Evidence: /usr/obj/usr/src/bazel-installer-fixtures-reference-20261030/tests/
{install-audit.json,payload-audit.json,runtime-audit.json}; native capture:
/usr/obj/usr/src/bazel-installer-fixtures-20261030. The full Make reference is
bazel-bsdinstall-tests-make-20261030-r2 under /usr/obj/usr/src.
Frontend review: maintained format-5 targets handle these fixture targets;
no new frontend option or bypass is needed. Manual describes the partial scope.

### Fixture namespace scaling and inventory sizing (2026-10-30)

Both bsd_fixture_tree.bzl and fixture_tree.py previously compared every fixture
path with every preceding path, making conflict checks quadratic. Replaced
those pairwise scans with complete-name membership and parent-prefix checks.
Duplicates, ancestor conflicts in either input order, invalid paths, and
existing-file overwrite protection remain tested by fixture-tree-test.py
(four tests passed). Namespace validation now completes before materialization.
The maintained build-bsd rebuild of installer fixtures succeeded; all 103
captured outputs have unchanged SHA-256 hashes against the prior candidate.

Sizing prototype selected the exact input classes scanned by check-book.sh:
manual-name source files, Make metadata, and sys/ C/header files, excluding
symlinks and .git as the existing find scans do. The 29615 regular files total
422928046 logical bytes. Corrected materialization measured 3.44 s wall,
1.35 s user, 1.41 s system, 33036 KiB maximum RSS, 5814 block input operations,
30604 block output operations, and 272993 KiB allocated disk on this host.
Maintained man/sysctl generators over that staged set took 0.681/2.717 s and
matched the fresh Make inventories byte for byte. These are warm-host,
one-run prototype measurements, not end-to-end Bazel performance qualification
or a baseline speedup measurement. The source-discovery prototype is not wired
into Bazel; tracked source membership, mutation tests, and cache behavior
remain necessary before removing the installer tests=true restriction.

Evidence: /usr/obj/usr/src/bazel-book-inventory-prototype-20261030/
(discovery.json, materialize.time, comparison.json, unit-tests.log,
native-output-parity.json); native rebuild:
/usr/obj/usr/src/bazel-installer-fixtures-linear-20261030.
Frontend review: fixture helper behavior and output contract are preserved;
existing format-5 targets exercised the change, so no frontend option/manual
change is required. Repository-design reference consulted:
https://bazel.build/rules/lib/builtins/path (readdir membership watching) and
https://bazel.build/rules/lib/builtins/repository_ctx (watch/watch_tree).

### Book inventory repository experiment rejected (2026-10-30)

Added book_inventory_sources.py and its two regression tests. Discovery matches
the maintained regular-file selection, ignores .git and directory symlinks,
and records directory/entry membership for later invalidation integration.
Tests cover manual/sysctl selection, cyclic and file symlinks, ignored metadata,
and unselected-file-to-directory transitions. These are Python utility checks,
not proof of Bazel mutation invalidation.

The first native repository candidate failed: ctx.watch_tree followed the
existing contrib/zsh/Doc/Doc -> /usr/src/contrib/zsh/Doc cycle. Inspection of
the actual Bazel 9.3.1 bootstrap source found that RepoRecordedInput.Dirents
hashes only Dirent::getName, so readdir(watch="yes") alone cannot safely detect
same-name entry-type replacement. The alternative watched all 10932 directory
listings and 144104 entries. It was intentionally interrupted after 266.924 s
with no build actions executed: broad content invalidation and this analysis
cost are not accepted for the intended incremental design. Client time output
is not server CPU/RSS measurement and must not be reported as total resources.

Removed the candidate repository rule, MODULE registration, and generator
wiring from the working source. Exact candidate sources and rejection decision
are retained in /usr/obj/usr/src/bazel-installer-inventories-reference-20261030/
rejected-watch-candidate; first and second run evidence are
bazel-installer-inventories-20261030 and -r2 under /usr/obj/usr/src.
Discovery test output is discovery-tests.log in the reference directory.
Next requirement: efficient type-aware source membership tracking (including
same-name regular-file/directory/symlink changes), then actual Bazel mutation,
cache and complete inventory parity tests. Consider a narrowly reviewed Bazel
watching improvement before adopting broad per-file repository watches.
The installer aggregate remains tests=true incompatible. No generated outputs
are substituted and no source-change class is silently ignored.
Frontend review: rejected wiring has been removed; the discovery utility is
not a new build input or user-facing option, so no frontend/backend change is
required by this committed diagnostic step.

### Accept-filter modules reviewed (2026-11-01)

`accf_data`, `accf_dns`, `accf_http` and `accf_tls` contain no direct DTrace,
SDT or audit markers. The Bazel migration preserves the maintained module
sources and does not add tracing solely to populate a checklist. This source
review is not runtime evidence for accept-filter operations or network-stack
observability; module load and socket-behavior qualification remain open.

`sys/crypto/rc4/rc4.c` contains no direct DTrace, SDT or audit markers. Its
module build preserves Make's `EXPORT_SYMS=YES` behavior; no runtime tracing or
crypto-operation audit coverage is established by that binary parity.

`nmdm` retains its existing `nmdm__rate__configured` SDT probe and associated
tracepoint/probe/argument-type sections in byte-identical Bazel and Make module
outputs. This is emitted-metadata parity only; runtime probe firing and actual
null-modem behavior remain unqualified.

`if_edsc` has no direct DTrace, SDT or audit markers. Its Bazel and Make module
outputs are byte-identical with the selected profile; no live network interface
or kernel audit behavior is inferred.

`bridgestp` has no direct DTrace, SDT or audit markers. Its source and install
metadata have Make parity in the tied amd64 GENERIC build; the module was not
loaded, so protocol operation and runtime audit/trace behavior remain unknown.

`if_disc` has no direct DTrace, SDT or audit markers. Its tied GENERIC module
and install manifest match Make, but discard-interface packet behavior was not
run and no runtime observability or audit coverage is established.

`if_enc` has no direct DTrace, SDT or audit markers. Its tied GENERIC module
and install manifest match Make; IPsec capture operation and runtime audit or
trace behavior remain unqualified.

`if_me` has no direct DTrace, SDT or audit markers. Its tied GENERIC module and
install manifest match Make; minimal-encapsulation runtime and audit behavior
remain unqualified.

`if_gif` and `if_gre` retain the `giftunnel` and `gretunnel` SDT providers and
probes already present in their source. Their tied amd64 GENERIC module outputs
match Make byte for byte, which preserves the emitted SDT metadata. No probe
firing or tunnel runtime behavior was tested; no runtime observability or audit
coverage is established by this build parity.

`virtio_rtc` has no direct SDT or audit markers in its driver source. The
Bazel/Make binary comparison covers emitted content only; no virtio RTC device
or runtime observability behavior was tested.

`virtio_mem` has no direct SDT or audit markers in its driver source. Its
Bazel/Make output parity does not establish runtime memory hotplug behavior or
observability coverage.

`virtio_vsock` declares the existing `vsock` SDT provider and its credit and
packet probes. Its tied amd64 GENERIC Bazel module is byte-identical to Make,
including the emitted SDT set sections. The bounds regression test is not a
probe-firing or socket-transport test; live probe and transport behavior remain
unverified.

`virtio_snd` and `virtio_pmem` have no direct SDT or audit markers in their
driver sources. Their byte-identical module outputs preserve Make's emitted
metadata, but do not establish runtime audio or persistent-memory behavior.

`virtio_random` has no direct SDT or audit markers in its driver source. Its
module byte parity does not establish runtime random-device behavior or
entropy-harvesting coverage.

`acl_nfs4` and `acl_posix1e` have no direct SDT probe markers. The NFSv4 ACL
source recognizes audit and alarm ACL entry types only to reject them; this
does not provide audit event instrumentation. Their tied amd64 GENERIC module
outputs match Make, but ACL operations and runtime audit/trace behavior were
not exercised.

`alq` has no direct SDT or audit markers. Its Bazel module now carries the
same canonical source path as Make in assertion strings and the tied amd64
GENERIC module bytes match; ALQ operations and runtime audit/trace behavior
were not exercised.

The `cc_cdg`, `cc_chd`, `cc_cubic`, `cc_dctcp`, `cc_hd`, `cc_htcp`,
`cc_newreno` and `cc_vegas` sources have no direct SDT or audit markers. Their
Make/Bazel CTF and core debug sections match; no congestion-control behavior,
live tracing or audit event coverage was exercised.

The `ng_async`, `ng_hub`, `ng_pipe`, `ng_tee`, `ng_split` and `ng_vlan` sources
were reviewed for source-declared SDT/DTrace and audit hooks; none were found.
Their native Bazel module outputs match fresh tied GENERIC Make bytes. No module
runtime behavior, node lifecycle, live tracing or audit event coverage was
exercised. `ng_pipe` uses PCG through the kernel PRNG header; its PCG header is
an explicit Bazel dependency.

The `ng_tag`, `ng_one2many` and `ng_vlan_rotate` sources were also scanned for
direct SDT/DTrace and audit hooks; none were found. Their Bazel module bytes
match fresh tied GENERIC Make output. Runtime behavior, live probes and audit
event coverage were not tested.

`ng_tcpmss` has no direct SDT/DTrace or audit hooks in the source scan. Its
Bazel module matches the tied GENERIC Make module byte for byte. The module
was not loaded, so node behavior and runtime observability remain unqualified.

`ng_patch` and `ng_gif_demux` also contain no direct SDT/DTrace or audit hooks.
Their tied GENERIC module files match Make byte for byte. Neither module was
loaded; runtime behavior and observability remain unqualified.

`ng_car` and `ng_socket` also have no direct SDT/DTrace or audit hooks. Their
tied GENERIC Bazel modules match Make byte for byte. Neither was loaded, so
CAR shaping, socket-node behavior and runtime observability remain unqualified.

The existing `hub` and `vlan_rotate` Netgraph ATF programs contain nine cases.
Their Bazel declarations preserve Make's root requirement and exclusive
execution metadata. On the unprivileged host, the runner reported all nine as
skipped before entering their bodies; the qualification frontend rejected that
run as insufficient runtime evidence. This verifies the precondition path only.
No Netgraph module was loaded, and no DTrace firing or audit behavior was
qualified.

`ng_ip_input` has no direct SDT/DTrace or audit markers in the scanned source.
Its declared Bazel module and install manifest build successfully and match a
fresh tied GENERIC Make module byte for byte. The module was not loaded; packet
delivery, probe firing and runtime audit coverage remain unqualified.

`ng_checksum` has no direct SDT/DTrace or audit markers in the scanned source.
Its declared module and install manifest match fresh tied GENERIC Make output.
Checksum rewriting behavior, packet-path performance and runtime audit/trace
coverage remain unqualified because the module was not loaded or exercised.

`ng_pppoe` has no direct SDT/DTrace or audit markers in the scanned source.
Its module and install metadata match fresh tied GENERIC Make output. PPPoE
session behavior, packet handling, runtime audit/trace coverage and performance
remain unqualified because the module was not loaded or exercised.

The `speaker` driver and `cd9660_iconv` module source have no direct SDT/DTrace
or audit markers in the source scan. Both tied amd64 GENERIC modules match
fresh Make output byte for byte. Neither module was loaded; driver/iconv
runtime behavior, live probe firing and audit event coverage remain
unqualified.

### Processor monitoring module source review (2026-11-01)

Scanned `sys/dev/coretemp`, `sys/dev/amdtemp`, `sys/dev/amdsmn` and
`sys/dev/amdsmu` while adding their native module graphs. None contains direct
SDT/DTrace or audit markers. Existing hardware accesses, sysctl interfaces and
kernel module metadata are unchanged. All four no-CTF/no-split-debug modules
are byte-identical to fresh tied GENERIC Make outputs, with matching install
metadata, at
`/usr/obj/usr/src/bazel-temperature-modules-make-reference-20261101/evidence/`.
No module was loaded, and hardware monitoring, management writes, live probe
firing and audit event coverage remain open runtime checks.

### Device facility module batch (2026-11-01)

The native `firmware`, `cuse` and `cryptodev` module artifacts retain seven,
two and one SDT probe pointers respectively. Their provider/probe/argument/
tracepoint sections and all relocation records compare exactly with fresh
tied GENERIC Make output in the CTF/debug profile. The opencrypto provider is
declared externally by cryptodev, as in its maintained source. The no-debug
module files compare byte for byte, and the installed CTF/debug sections match
apart from build-ID and debuglink identity. Evidence is under
`/usr/obj/usr/src/bazel-device-facilities-parity-r5-20261101/` and
`/usr/obj/usr/src/bazel-device-facilities-ctf-debug-parity-r3-20261101/`.

Source review found no direct SDT/DTrace or audit markers in `backlight.c`,
`cpuctl.c`, `filemon.c` or its included `filemon_wrapper.c`, and no direct audit
markers in the other three module sources. Existing generic syscall audit
behavior is not established by that source scan. The module conversion changes
build declarations only. Module load/device/crypto behavior, live probe firing,
audit event coverage and performance remain runtime qualification work.


### VirtIO family completion candidate (2026-11-01)

Fourteen new amd64 module declarations complete native descriptions of the
recorded twenty-module VirtIO family. New core artifacts preserve six SDT probe
pointers (four virtio lifecycle probes and two virtqueue probes); block preserves
two request probes; networking preserves six receive/transmit/reinitialization
probes. In the CTF/debug profile, their complete SDT sections and relocation
records match independent Make output. The other new driver sources have no
direct SDT/provider or audit markers in the bounded source scan. The DTrace
transport implements existing HyperTrace protocol behavior; its name is not
evidence of a separate generated provider or actual delivery.

All fourteen no-debug module files match Make byte for byte. CTF/debug data,
symbols, relocations and install records match; console has an additional
non-file-backed BSS offset difference beyond build-ID/debuglink identity. The
strict failure and bounded section review remain retained. See
[VirtIO evidence](VIRTIO-QUALIFICATION.md) for commands, exact limits and paths.

No module was loaded. Device attach/detach, queue reset/failure handling,
filesystem sharing, graphics/input, IOMMU behavior, crypto operations, HyperTrace
delivery, live probe firing and security-audit coverage still require matching-
kernel tests. Absent direct probes do not prove absent system-level observation.
Source scans and build parity do not close those runtime or performance gates.

## ARM64 / RISC-V kernel layout foundation (2026-11-01)

The new cross-target consumers compile the maintained `sys/kern/genoffset.c`
and run native layout extraction. No production kernel routine, provider,
probe site or audit path was changed; the object defines layout symbols.
This establishes target ABI/layout compiler evidence only. No claim is made
about architecture-specific SDT relocations, CTF conversion, live probes,
audit event delivery, module loading or their costs. These remain required
when kernel/module bodies are migrated. See
[CROSS-ARCHITECTURE-QUALIFICATION.md](CROSS-ARCHITECTURE-QUALIFICATION.md).

## filemon ARM64 / RISC-V module bodies (2026-11-01)

Original filemon.c and included filemon_wrapper.c now build for both target
ABIs. The bounded source scan finds no direct SDT/DTrace provider or audit
marker; no C source/probe was removed or rewritten. Exact no-debug output and
installed CTF/code/symbol/relocation parity in debug variants do not establish
syscall wrapper behavior or event coverage. Matching-kernel load/unload and
read/write/open/exec/fork/exit recording, enabled tracing/audit and overhead
remain open. See [module evidence](CROSS-MODULE-QUALIFICATION.md).

## ARM64 / RISC-V backlight, firmware, CUSE, cryptodev (2026-11-01)

The original sources carry firmware's seven lifecycle/wait/lookup SDT schemas,
CUSE's command-start/command-done schemas, and cryptodev's opencrypto ioctl-error
schema. Backlight and cryptodesc_kdf have no direct provider/probe/audit markers
in this bounded scan; subsystem observation is a separate question. No C or
probe was changed. Complete no-debug bytes and all enabled installed code/CTF/
symbol/relocation/SDT sections match independent target Make builds. This
preserves declarations/sites but does not demonstrate live firing, argument
semantics, audit delivery or overhead. Matching-kernel firmware load/error/wait,
CUSE command/copy/unload, crypto ioctl/KDF success/error and backlight registration/
get/set/failure tests remain open. See
[cohort evidence](CROSS-FACILITIES-QUALIFICATION.md).

## ARM64 / RISC-V64 VirtIO family (2026-11-01)

The nineteen selected modules preserve original source and generated interface
inputs. The bounded scan records core virtio (four schemas), virtqueue (two),
block (two), network (six), and vsock (four). No C/probe/audit path was changed.
All installed SDT/code/relocation/CTF sections match independent target Make
builds in both CTF modes. The retained source scan distinguishes direct markers
from subsystem observation. This proves artifact preservation, not live probe
firing, argument semantics, audit delivery, HyperTrace operation or overhead.
Matching-kernel device, failure and resource tests remain open. See
[cross VirtIO evidence](CROSS-VIRTIO-QUALIFICATION.md).

## ARM64 / RISC-V64 filesystems and ACLs (2026-11-01)

The bounded 26-source scan records nineteen SDT schemas: two in cd9660_vnops,
four in null_subr, nine in tmpfs_subr, two in tmpfs_vnops and two in union_subr.
Other scanned sources have no direct SDT/audit markers; subsystem observation
remains a separate question. No C/probe/audit path changed. Complete no-debug
module bytes and installed enabled SDT/CTF/code/relocation sections match Make.
Live firing, argument semantics, ACL/MAC enforcement, audit event delivery,
filesystem failure behavior and overhead remain unqualified. See
[filesystem evidence](CROSS-FILESYSTEMS-QUALIFICATION.md).

## ARM64 / RISC-V64 MAC and OES modules (2026-11-01)

The bounded 28-C-source scan records 21 ABAC schemas in mac_abac.c, two in
mac_do.c, nine in oes_event.c and one audit marker in oes_mac.c. Header-defined
sites and subsystem observation are outside that direct-marker count. No C,
probe or audit behavior changed. Complete no-debug bytes and installed enabled
SDT/CTF/code/relocation sections match independent Make artifacts. Live firing,
argument semantics, ABAC/MAC enforcement, authorization/event/cache behavior,
audit delivery and overhead remain open. See
[security-module evidence](CROSS-SECURITY-QUALIFICATION.md).

## ARM64 / RISC-V64 seventeen Netgraph modules (2026-11-01)

No direct SDT provider/schema or audit marker occurs in the bounded seventeen-C-
source scan. Core/header/socket/network observation remains a separate question.
No C/probe/audit path changed; installed code/CTF/relocation sections match Make.
Review graph control/reconfiguration, socket privilege/credential checks, queues
and error paths against existing tracing/audit coverage; absence in these leaf
sources alone is not a basis to add or declare adequate instrumentation. Matching-
kernel forwarding/control/failure/security behavior, event delivery and overhead
remain open. See [Netgraph evidence](CROSS-NETGRAPH-QUALIFICATION.md).

## ARM64 / RISC-V64 TCP and virtual-interface modules (2026-11-01)

The bounded nineteen-C-source scan records three SDT schemas in if_gif.c and
three in if_gre.c. Other scanned sources have no direct provider/schema/audit
marker; header-defined and TCP/network/core observation remain separate. No C,
probe or audit path changed. Exact no-debug bytes and installed enabled code,
CTF, relocations and SDT match Make. Matching-kernel traffic/control/error/security
behavior, live probes, audit delivery and TCP/congestion/resource performance
remain open. See [network evidence](CROSS-NETWORK-QUALIFICATION.md).

## makefs and fstyp device-test helpers (2026-11-01)

The bounded 42-translation-unit scan (38 makefs, 3 newfs, 1 mdconfig) finds no
direct DTrace/SDT provider/probe or explicit audit submission. Included headers,
libc/GEOM/kernel observation and live events remain separate. No production C,
probe or audit behavior changed. Review image creation and privileged device
creation/format/detach policy and error paths against existing system coverage;
leaf-marker absence alone does not determine which new probes belong there.
Native newfs/mdconfig installed sections match Make except debug links; makefs
retains documented path/layout differences. All 22 original fstyp cases pass in
a disposable guest, including original md cleanup, but live probes, audit
delivery, full helper suites and overhead remain open. See
[makefs/full-suite evidence](MAKEFS-QUALIFICATION.md).

## ARM64 / RISC-V64 GEOM and portable service modules (2026-11-01)

The bounded 57-original-C-source scan records six SDT schemas in g_multipath.c.
Two generated RAID interface sources and header/core/subsystem observation remain
separate. No C/probe/audit path changed. Exact no-debug bytes and installed enabled
code/CTF/relocation/SDT sections match Make, including both UZIP ZSTD branches.
Matching-kernel provider and failure/recovery/key/I/O behavior, ALQ/null-modem/
accept-filter operation, live event semantics and resource overhead remain open.
See [storage/service evidence](CROSS-STORAGE-QUALIFICATION.md).

## Netgraph core and eighteen new module candidates (2026-11-01)

The bounded twenty-three-original-C-source scan records four SDT schemas in
ng_base.c, extending earlier leaf-module scans with actual core source coverage.
Other scanned sources have no direct provider/schema/audit marker; header and
network/socket observation remain separate. No C/probe/audit path changed.
Exact no-debug bytes and installed CTF/debug code/SDT/relocation sections match
Make across amd64, ARM64 and RISC-V64. Live event semantics, privileged graph/
socket authorization, protocol/control/data/failure behavior and overhead remain
open. See [new Netgraph evidence](NETGRAPH-CORE-NODES-QUALIFICATION.md).

## ng_mppc on amd64, ARM64 and RISC-V64 (2026-11-01)

The four original C sources (ng_mppc, mppcc, mppcd and sha1) contain no direct
SDT/DTrace/audit/CTR markers in the bounded scan retained with
`bazel-netgraph-mppc-review-20261101/observability.json`. Existing C code is
unchanged. Compile/artifact/install checks do not establish compression or
encryption behavior, privileged graph/control audit coverage, framework probe
firing or cryptographic suitability. Review those using matching-kernel runtime
traffic and error cases; custom MPPC option combinations remain open.

## Seven Bluetooth kernel modules on three architectures (2026-11-01)

The bounded 24-source scan retains 138 direct marker lines in 14 files, including
47 SDT schema macro lines and 74 probe-call macro lines. Original C is unchanged;
SDT provider/probe/argument sections and relocations match independent Make
artifacts where present across amd64, ARM64 and RISC-V64. These are textual and
artifact checks. Live probe firing/arguments, virtual and USB controller traffic,
firmware paths, privileged sockets/control audit coverage, errors and hardware
runtime remain unqualified. See BLUETOOTH-MODULES-QUALIFICATION.md and retained
`bazel-bluetooth-review-20261101/observability.json` for scope and evidence.

## POSIX and System V IPC modules on three architectures (2026-11-01)

The bounded five-source scan retains 173 direct audit/tracing marker lines in
uipc_mqueue.c, uipc_sem.c, sysv_msg.c, sysv_sem.c and sysv_shm.c. Original C and
its existing audit/MAC paths are unchanged; default GENERIC module code and
metadata compare against independent Make artifacts on amd64, ARM64 and RISC-V64.
Live IPC/control permissions, audit arguments, failures, credentials/namespaces,
resource bounds and concurrency remain unqualified. See
IPC-MODULES-QUALIFICATION.md and retained
`bazel-ipc-modules-review-20261101/observability.json` for bounded evidence.

## Complete makefs runtime fixture (2026-11-01)

The complete 63-case native inventory preserves the original scripts, root
requirements, helper/kernel requirements, timeouts and cleanup. Native runtime
helpers retain their existing build instrumentation, including rmdir's declared
DTrace provider. This tranche changes no production C or original test bodies.
The guest uses the matching execution kernel as explicit bootstrap, without
claiming native ZFS module coverage. Live probe firing/arguments and audit-event
coverage remain unqualified; running filesystem tests does not establish them.
See MAKEFS-RUNTIME-QUALIFICATION.md for the open runtime gate and retained
fixture failures.

## Eight filesystem modules on three architectures (2026-11-01)

The bounded sixty-four-source scan retains 312 audit/tracing marker lines in
twenty-nine files across
autofs, ext2fs, FUSE, FAT/iconv, 9P, tarfs and UFS/FFS. Original C and existing
SDT/audit/MAC paths are unchanged; default modules compare with independent Make
artifacts, including preserved SDT metadata where present. Both tarfs ZSTD
branches compare separately. Live mount/IO/control authorization, corruption,
credential/namespace and concurrency cases, probe/audit arguments and storage
performance remain unqualified. See FILESYSTEM-MODULES-QUALIFICATION.md and
`bazel-filesystem-modules-review-20261101/observability.json` for bounded evidence.

## NFS modules on three architectures (2026-11-01)

The bounded thirty-two-source scan retains 92 SDT/KDTRACE/audit/CTR marker lines
in eleven files; a separate nfs_kdtrace.h scan retains nineteen wrapper/config
lines. Original C and existing server SDT schemas/client callback paths are
unchanged. Default artifacts compare with Make including SDT sections and
relocations where present; NFS-root enabled/disabled selections compare separately.
These textual/artifact checks do not establish live client/server/provider probes,
lock/authentication/TLS/GSS paths, credential/MAC/audit denials or NFS-root boot.
See NFS-MODULES-QUALIFICATION.md and retained source/header scan JSON for scope.

### RPC/GSS module source audit (2026-11-01)

krpc, kgssapi and kgssapi_krb5 preserve 57 maintained C sources plus seven
generated C sources across amd64, ARM64 and RISC-V64. The bounded static scan
records thirteen existing SDT marker lines in clnt_dg.c, clnt_rc.c and replay.c.
This is a textual inventory, not a runtime probe count or proof of complete
audit/DTrace coverage. Generated interfaces and installed module sections
compare with independent Make references; matching-kernel load/unload, provider
registration, TLS/GSS/Kerberos authentication/denials, live arguments and NFS
recovery still need qualification. Evidence: bazel-rpc-gss-review-20261101.

### Virtual-network module source audit (2026-11-01)

The seven original C sources for CARP, bridge, epair, lagg and VLAN are preserved
on amd64, ARM64 and RISC-V64. A bounded scan records twenty existing SDT marker
lines in if_bridge.c, if_epair.c, if_lagg.c and if_vlan.c. ip_carp.c,
ieee8023ad_lacp.c and sha1.c have no matches for the audited patterns; failover
and LACP state-transition observability need review during runtime qualification.
Compiled installed sections compare with Make, but provider registration, live
arguments, traffic/failure paths and privilege/MAC/audit denials remain untested.
Evidence: bazel-virtual-interface-review-20261101; scope and limits are in
VIRTUAL-INTERFACE-MODULES-QUALIFICATION.md.

## 2026-11-01: libntp and ntptime

Reviewed the 105 maintained libntp C sources, generated version source and
ntptime. Neither selected Make graph declares a component DTrace provider or
BSM source/hook; original sources and clock syscalls are retained unchanged.
Native qualification covers ordinary/PIE compilation, conditional OpenSSL,
installation and the help path that exits before clock calls. Isolated
privileged clock-adjustment behavior and its syscall/security-audit coverage
remain a separate review/runtime gate. No new instrumentation or tracing
performance claim is made. See NTP-QUALIFICATION.md for artifact evidence.

### PF/dummynet source and wrapper audit (2026-11-01)

Forty original C sources remain unchanged across amd64, ARM64 and RISC-V64.
The bounded scan records 134 direct SDT/KDTRACE/audit/CTR marker lines, plus
44 PF wrapper marker lines and 49 marker/configuration lines in the forced
openbsd_compat.h header. Categories can overlap and do not count active probes.
Installed compiled sections match independent Make references. Live provider
registration/arguments and runtime filtering, flow export, VNET/jails, MAC/audit
denials, state/queue recovery and failure/concurrency paths remain unqualified.

The following sources have no matches for these audited marker patterns. This
is a review queue, not a requirement to add a probe indiscriminately: review
interface/rule lifecycle and NAT64, queue/AQM/drop decisions, quota/pfsync and
jail boundaries as their runtime tests are implemented.

- `contrib/openbsd-pf/sys/net/pf_if.c`
- `contrib/openbsd-pf/sys/net/pf_osfp.c`
- `contrib/openbsd-pf/sys/net/pf_ruleset.c`
- `contrib/openbsd-pf/sys/net/radix.c`
- `contrib/openbsd-pf/sys/netinet/in4_cksum.c`
- `contrib/openbsd-pf/sys/netinet/inet_nat64.c`
- `sys/netpfil/dummynet/dn_aqm_codel.c`
- `sys/netpfil/dummynet/dn_aqm_pie.c`
- `sys/netpfil/dummynet/dn_heap.c`
- `sys/netpfil/dummynet/dn_sched_fifo.c`
- `sys/netpfil/dummynet/dn_sched_fq_codel.c`
- `sys/netpfil/dummynet/dn_sched_fq_pie.c`
- `sys/netpfil/dummynet/dn_sched_prio.c`
- `sys/netpfil/dummynet/dn_sched_qfq.c`
- `sys/netpfil/dummynet/dn_sched_rr.c`
- `sys/netpfil/dummynet/dn_sched_wf2q.c`
- `sys/netpfil/dummynet/ip_dummynet.c`
- `sys/netpfil/openbsd-pf/openbsd_compat.c`
- `sys/netpfil/openbsd-pf/openbsd_ifq.c`
- `sys/netpfil/openbsd-pf/openbsd_net.c`
- `sys/netpfil/openbsd-pf/pf_divert.c`
- `sys/netpfil/openbsd-pf/pf_pfsync.c`
- `sys/netpfil/openbsd-pf/pf_quota.c`
- `sys/netpfil/openbsd-pf/pf_sysctl.c`

Evidence and exact scans: bazel-packet-filter-review-20261101. Scope and remaining
gates: PACKET-FILTER-MODULES-QUALIFICATION.md.

## 2026-11-01: NTP control clients and AutoOpts

ntpdc, ntpq and the private AutoOpts amalgamation preserve their maintained
sources and conditional OpenSSL behavior. No component provider/BSM hook occurs
in these selected sources. Tests cover help/version after ordinary readiness
initialization; remote-control authentication, rejection and network behavior
remain runtime review gates. The remaining ntpd Make graph explicitly declares
timediscipline_provider.d, DTRACE_STATIC_ANCHOR and WITH_COVERAGE_DTRACE, which
must survive its future native migration. See NTP-CLIENTS-QUALIFICATION.md.

## 2026-11-01: WLAN core, policy, rate and software crypto modules

The 44 unique maintained C inputs retain 14 direct textual probe/audit/CTR
marker lines. Exact compile/object and installed CTF sections match Make;
this inventory does not prove live probe coverage. Review association,
authentication/key lifecycle, scan/roaming, crypto failures, ACL/rate decisions,
mesh/TDMA and packet-drop observability alongside the matching-kernel runtime
suite. The following sources have no direct marker matched by this scan;
shared headers and callers may provide observability and require review:

- `sys/crypto/rijndael/rijndael-alg-fst.c`
- `sys/crypto/rijndael/rijndael-api.c`
- `sys/net80211/ieee80211.c`
- `sys/net80211/ieee80211_acl.c`
- `sys/net80211/ieee80211_action.c`
- `sys/net80211/ieee80211_adhoc.c`
- `sys/net80211/ieee80211_ageq.c`
- `sys/net80211/ieee80211_amrr.c`
- `sys/net80211/ieee80211_crypto.c`
- `sys/net80211/ieee80211_crypto_ccmp.c`
- `sys/net80211/ieee80211_crypto_gcm.c`
- `sys/net80211/ieee80211_crypto_gcmp.c`
- `sys/net80211/ieee80211_crypto_none.c`
- `sys/net80211/ieee80211_crypto_tkip.c`
- `sys/net80211/ieee80211_crypto_wep.c`
- `sys/net80211/ieee80211_ddb.c`
- `sys/net80211/ieee80211_dfs.c`
- `sys/net80211/ieee80211_freebsd.c`
- `sys/net80211/ieee80211_hostap.c`
- `sys/net80211/ieee80211_ht.c`
- `sys/net80211/ieee80211_hwmp.c`
- `sys/net80211/ieee80211_input.c`
- `sys/net80211/ieee80211_ioctl.c`
- `sys/net80211/ieee80211_mesh.c`
- `sys/net80211/ieee80211_monitor.c`
- `sys/net80211/ieee80211_node.c`
- `sys/net80211/ieee80211_output.c`
- `sys/net80211/ieee80211_phy.c`
- `sys/net80211/ieee80211_power.c`
- `sys/net80211/ieee80211_radiotap.c`
- `sys/net80211/ieee80211_ratectl.c`
- `sys/net80211/ieee80211_ratectl_none.c`
- `sys/net80211/ieee80211_regdomain.c`
- `sys/net80211/ieee80211_rssadapt.c`
- `sys/net80211/ieee80211_scan_sta.c`
- `sys/net80211/ieee80211_scan_sw.c`
- `sys/net80211/ieee80211_superg.c`
- `sys/net80211/ieee80211_tdma.c`
- `sys/net80211/ieee80211_vht.c`
- `sys/net80211/ieee80211_wds.c`
- `sys/net80211/ieee80211_xauth.c`

Evidence: bazel-wlan-review-20261101/observability.json. Scope and open gates:
WLAN-MODULES-QUALIFICATION.md.

## 2026-11-01: remaining NTP private libraries

Reviewed the maintained 21 libparse and 24 plus optional OpenSSL libevent
translation units and declared textual inputs. Neither Make component declares
a DTrace provider or explicit BSM submission; the bounded source scan found no
direct DTrace/SDT or audit-submission markers. This does not qualify transitive
observability or runtime. All source and option branches remain declared;
ntpd's separate timediscipline provider/static anchor/coverage requirement stays
open for its forthcoming migration. See NTP-PRIVATE-LIBRARIES-QUALIFICATION.md.

## 2026-11-01: NVMe, NVD and AHCI storage modules

Sixteen unique C sources retain seventeen direct textual SDT/DTRACE marker lines
in NVMe controller/queue and AHCI reset paths. Matching installed sections prove
retention, not live firing or argument coverage. Review submit/completion/error,
queue/abort/reset timing, namespace/GEOM and controller lifecycle, attachment,
DMA/IOMMU and hotplug visibility with matching-kernel runtime tests. Audit policy
requirements need contextual review; ordinary disk I/O is not automatically a
per-operation audit event. Sources without a direct matched marker:

- `sys/dev/ahci/ahci_generic.c`
- `sys/dev/ahci/ahci_pci.c`
- `sys/dev/ahci/ahciem.c`
- `sys/dev/nvd/nvd.c`
- `sys/dev/nvme/nvme.c`
- `sys/dev/nvme/nvme_ahci.c`
- `sys/dev/nvme/nvme_ctrlr_cmd.c`
- `sys/dev/nvme/nvme_ns.c`
- `sys/dev/nvme/nvme_ns_cmd.c`
- `sys/dev/nvme/nvme_pci.c`
- `sys/dev/nvme/nvme_sim.c`
- `sys/dev/nvme/nvme_sysctl.c`
- `sys/dev/nvme/nvme_test.c`

Exact scan: bazel-storage-review-20261101/observability.json. Scope/open gates:
STORAGE-MODULES-QUALIFICATION.md.

## 2026-11-01: ntpdate, ntp-keygen and sntp

Reviewed the selected ntpdate source, two keygen sources and eight sntp sources.
Their maintained Make components declare no DTrace provider, and the bounded
source scan found no direct SDT/DTrace or explicit BSM submission. Native
migration preserves all twelve compilation units including ntpdate version.c,
plus actual private-library dependencies and option branches. This does not
prove transitive instrumentation or protocol/clock/key-generation runtime.
ntpd's maintained timediscipline provider/static anchor/coverage selection is
still open. See NTP-REMAINING-CLIENTS-QUALIFICATION.md for bounded evidence.

## 2026-11-01: CAM core and peripheral module

Thirty original C inputs retain eighteen direct textual SDT/DTRACE/audit/CTR
marker lines. The opt_kdtrace.h input is explicit and extracted from genuine
GENERIC config output; no tracing option was disabled. Matching module sections
establish retention, not runtime probe counts or argument coverage. Review
transport/SIM/peripheral discovery, scheduling/queue pressure, command lifecycle,
errors/timeouts/retries/reset and audit policy with matching-kernel runtime tests.
Sources without a directly matched marker are contextual review candidates:

- `sys/cam/ata/ata_all.c`
- `sys/cam/ata/ata_pmp.c`
- `sys/cam/ata/ata_xpt.c`
- `sys/cam/cam_compat.c`
- `sys/cam/cam_iosched.c`
- `sys/cam/cam_queue.c`
- `sys/cam/cam_sim.c`
- `sys/cam/nvme/nvme_all.c`
- `sys/cam/nvme/nvme_xpt.c`
- `sys/cam/scsi/scsi_all.c`
- `sys/cam/scsi/scsi_cd.c`
- `sys/cam/scsi/scsi_ch.c`
- `sys/cam/scsi/scsi_enc.c`
- `sys/cam/scsi/scsi_enc_safte.c`
- `sys/cam/scsi/scsi_enc_ses.c`
- `sys/cam/scsi/scsi_pass.c`
- `sys/cam/scsi/scsi_pt.c`
- `sys/cam/scsi/scsi_sa.c`
- `sys/cam/scsi/scsi_sg.c`
- `sys/cam/scsi/scsi_targ_bh.c`
- `sys/cam/scsi/scsi_target.c`
- `sys/cam/scsi/scsi_xpt.c`
- `sys/cam/scsi/smp_all.c`
- `sys/dev/nvme/nvme_util.c`

Exact scan: bazel-cam-review-20261101/observability.json. Scope and remaining
gates: CAM-MODULE-QUALIFICATION.md.

## 2026-11-01: DTrace provider and HyperTrace transport modules

Nine original C inputs retain 72 direct textual SDT/DTRACE/audit/CTR marker
lines, including provider/control definitions. Matching artifacts establish
retention, not active probes, successful trace sessions or correct live arguments.
The source without a direct matched marker is:

- `sys/dev/dttransport/dttransport.c`

Review queue/session lifecycle, enqueue/backpressure, registration/teardown,
authentication/denial and failure visibility with callers and live HyperTrace
protocol tests. Qualify provider attach/detach, actual audit/NFS/allocation/
profile/SDT firing, permissions, VM forwarding and concurrency separately.
Evidence: bazel-dtrace-providers-review-20261101/observability.json.
Scope/open gates: DTRACE-PROVIDER-MODULES-QUALIFICATION.md.

## 2026-11-01: ntpd time discipline

Preserved the maintained timediscipline select-start/select-done and
adjust-start/adjust-done provider, WITH_COVERAGE_DTRACE and static DOF anchor.
Default/OpenSSL-off native and Make outputs match all four schemas, five
ordinary/nine is-enabled sites and actual AMD64 patched instruction checks.
DTrace-off removes the provider/anchor as Make does. Live registration/firing
is still unqualified. The bounded daemon-source scan found no direct BSM audit
submission; authentication/control/configuration auditing beyond existing
logging, and broader packet/refclock instrumentation, remain review gaps rather
than automatically added probes. See NTPD-QUALIFICATION.md.

## 2026-11-01: NTP family installation aggregation

The combined archive retains byte-identical program/debug/config payloads from
prior immutable component qualifications. Additional checks on actual installed
native/Make ntpd binaries validate all four maintained time-discipline schemas
and five ordinary/nine is-enabled sites after stripping, with separate debug
symbols and the combined native payload hash. This does not qualify live probe
registration/firing, broader audit coverage or live service behavior. Pure doc
inventory/manual transformation adds no runtime instrumentation.


## 2026-11-01: core DTrace, FBT, kinst and dtraceall

The original core, ISA/decoder/stack-walk, FBT and instruction-tracing sources
are carried forward unchanged, including embedded textual C fragments. Actual
compile inputs, target layout constants, assembly guards and object order
were checked for all three architectures. The bounded compiled-source marker
scan retained 862 matching lines in observability.json; absence of a direct
marker does not imply a defect in decoder, assembly, task queue or aggregator
code. Review lifecycle/failure visibility, permission denials, stack-walk faults,
FBT/kinst attach/detach and user-visible audit integration with actual callers.
No probes or audit calls were added just to satisfy a scan. Runtime module
loading, actual probe firing, concurrency and complete BSM audit coverage remain
open. See DTRACE-CORE-MODULES-QUALIFICATION.md and
bazel-dtrace-core-review-r4-20261101/observability.json for the per-source queue.

## 2026-11-01: ctladm and iscsid

The unchanged source closure and ISCSI/proxy defines are checked against actual
compile records. No direct DTrace/SDT or explicit BSM submission marker was found
in this bounded program C/header scan. Review CTL privileged denials and port
mutations plus iscsid authentication, session lifecycle and failure visibility;
absence of markers is a review queue, not proof of a defect or complete coverage.
Only usage paths have run; all eleven installed CTL root cases remain guest-only
qualification work. See CTL-ISCSID-QUALIFICATION.md.


## 2026-11-01: syscall providers, fasttrap and dtrace_test

Native builds retain original native/Linux syscall argument conversion,
entry/return provider registration, fasttrap ISA and Unicode helper sources,
and the original DTrace test module. Generated tables match independent original
generation exactly; scan records preserve compiled source hashes/marker lines
in bazel-dtrace-remaining-review-r2-20261101/observability.json. No new probe or
audit call was added merely to satisfy a scan. Review load/unload error handling,
native/Linux ABI arguments and compatibility calls, fasttrap patch/restore
faults, permission denials and concurrency in isolated runtime qualification.
The original kernel test module has only been built, not executed. See
DTRACE-REMAINING-MODULES-QUALIFICATION.md for the bounded artifact/action gate.

## 2026-11-01: ctld target service

Original C/C++/grammar/lexer sources are unchanged; actual generator/source
inputs and C/C++/PIE selections were checked. The bounded source scan found no
direct DTrace/SDT provider or explicit BSM submission. Review configuration and
privileged port mutations, authentication, session lifecycle and recovery with
actual service callers. Only the pre-kernel usage path ran; no live-service,
probe-firing or transitive audit-coverage claim is made. See CTLD-QUALIFICATION.md.


## 2026-11-01: complete DTrace directory composition

All maintained directory modules are now included in native per-architecture
module/debug/install groups. Exact artifacts match their earlier component
captures across all six plain/CTF profiles; aggregation does not modify sources
or instrumentation. Earlier source-specific observability review queues remain
open. No provider registration, probe firing, module lifecycle or kernel-test
runtime result is inferred from aggregate build success. See
DTRACE-FAMILY-QUALIFICATION.md.


## 2026-11-01: opensolaris compatibility module

Seven unchanged CPU/proc/atomic and SPL utility/allocation sources now have
native component declarations. The bounded direct marker scan found no matched
DTrace/SDT/audit/CTR lines in those seven source files. This is a review queue,
not proof of missing or complete instrumentation: examine source/header and
caller coverage for CPU/proc lifecycle, allocation failures, synchronization
and permission/failure visibility with the dependent providers. Do not add probes
solely to satisfy a marker scan. Actual module lifecycle and live DTrace
integration remain open. See OPENSOLARIS-MODULE-QUALIFICATION.md and
bazel-opensolaris-review-r2-20261101/observability.json.

## 2026-11-01: OpenBSD tcpdump and 5BSD glue

All 87 maintained translation units and physical Make source/header closure
were checked in both INET6_SUPPORT configurations. The bounded compiled-source
scan found no direct DTrace/SDT provider or explicit BSM submission. Review live
capture authorization, BPF/drop failures, interface control and privileged
operation visibility with actual callers. Existing direct 5BSD privsep glue is
preserved; offline packet tests do not qualify a new isolation design, live
capture, runtime probes or complete audit coverage. See TCPDUMP-QUALIFICATION.md.

## 2026-11-01: virtiofsd and shared filesystem backend

All nine unchanged production translation units and Make source/header inputs
are checked. Three original daemon ATF cases retain the real source integration
and timeout; no direct DTrace/SDT or explicit BSM marker was found by the bounded
compiled-source scan. Review peer credentials, export/path/handle denials,
malformed frames, resource limits, disconnect/timeout and state-transfer failures
with actual callers. Original local daemon tests passing does not establish live
hypervisor/guest instrumentation, broad audit coverage or performance. See
VIRTIOFSD-QUALIFICATION.md.


## 2026-11-01: ACPI support modules

All sixteen unchanged selected source files have native module candidates.
The bounded direct DTrace/SDT/audit/CTR marker scan found no matched lines in
these files; that is not a conclusion about shared-header/caller instrumentation.
Review ACPI attach/detach, method evaluation and notification failures,
WMI/backlight/input events, permission checks and APEI error visibility with
actual hardware and core ACPI callers. Do not add probes solely to satisfy a
marker scan. No runtime device/fault-injection result is inferred from module
build success. See ACPI-SUPPORT-MODULES-QUALIFICATION.md and
bazel-acpi-support-review-r3-20261101/observability.json.

## 2026-11-01: bsdtrace userland

All fourteen production sources and 763 Make source/header prerequisites are
checked. A bounded direct SDT/DTrace/BSM marker scan found no matches; review
trace authorization/ioctl errors, target credentials, attach/exec/exit, capture
and metadata failures and lost/overflowed buffers with HWT/kernel callers.
Eleven safe CLI/offline cases do not establish live tracing, root boundaries
or transitive instrumentation. No probes were added solely for a scan. See
BSDTRACE-QUALIFICATION.md and bazel-bsdtrace-parity-r2-20261101/observability.json.

## 2026-11-01: PCI Ethernet drivers

All 26 production C units across alc/ale/aq/bce/bge/et/jme/msk/nfe/re/rge/sge/vte
were scanned for direct DTrace/SDT/audit markers; none were found. This does
not establish missing transitive network/MII instrumentation. Review firmware,
reset, link transitions, ring allocation/exhaustion, interrupts and error paths
with network-stack callers. No probes were added solely to satisfy the scan.
See PCI-ETHERNET-QUALIFICATION.md and the retained compile/observability audit.

## 2026-11-01: base-accounts

The literal production shell script is unchanged and contains no direct
DTrace/SDT/BSM/syslog calls. All eleven original private-root cases now exercise
the native installed script/pw/pwd_mkdb chain, including creation/refusal,
locally modified/removed entries and reference errors. This does not establish
account-change audit delivery or transitive pw/libutil instrumentation; review
those privileged account-write/error paths with their audit consumers. No
probes were added solely for a scan. See BASE-ACCOUNTS-QUALIFICATION.md for
unchanged source/test payload parity, guest identity and cleanup evidence.

## 2026-11-01: MII, MDIO and miiproxy

A direct scan of all 38 physical production C files found no DTrace/SDT/audit
markers. Native builds retain the original sources and generated interface
contracts on amd64, ARM64 and RISC-V64. Review link/autonegotiation, PHY reset,
MDIO transactions and proxy attach/detach/error paths with network-stack
callers. This scan does not establish missing transitive instrumentation or
hardware behavior. No probes were added solely for a scan. See
MII-FAMILY-QUALIFICATION.md and its retained input/observability audits.

## 2026-11-01: iflib, etherswitch and toecore

All four physical production C files are scanned. Thirteen marker lines in
iflib.c retain SDT/DTrace definitions and calls. Across six iflib configurations,
eight SDT data/relocation sections and all SDT/DTrace symbol records match Make;
all four suspend/resume descriptors are explicitly checked. This does not prove
live probe firing or transitive coverage of etherswitch/toecore errors. Review
link/queue pressure, DMA failures, switch/TOE attach/detach and error paths with
network-stack callers. No probes were added solely for a scan. See
NETWORK-SUPPORT-QUALIFICATION.md and sdt-review.json in its evidence directory.

## 2026-11-01: mailwrapper

The unchanged production C unit retains openlog/syslog/closelog on missing or
unreadable configuration fallback, and err/errx diagnostics on parse/exec
failures. It has no direct DTrace/SDT/BSM hooks. Native/Make runtime section
payloads match in all four program-present selections; only DWARF differs.
Four unprivileged private-configuration tests cover dispatch, argument order,
no mapping, malformed mapping and explicit exec failure; they deliberately
avoid host configuration/default-MTA paths and do not qualify syslog delivery,
privileged LOCALBASE handling or MTA execution/audit consumers. No probes or
new runtime APIs were added for this scan. The initial missing -DPIC/warning
policy was corrected and actual ordered flags/input hashes checked; earlier
userland macro/warning reconciliation remains a separate completion gate.
The pre-existing dmagent_enabled selector's extra CRYPT condition is also an
explicit follow-up, outside this source-correct mailwrapper selection graph.
See MAILWRAPPER-QUALIFICATION.md and the retained final artifact/compile audits.

## 2026-11-01: dtracedctl

The unchanged C source has no direct DTrace/SDT/BSM hooks. It retains stderr
parser diagnostics and the real deadline-bounded daemon IO/wire helpers. Both
plain/full-LTO profiles retain Make runtime sections; parser-only tests return
before daemon connection. Inspect authorization, connection/handshake failures,
cleanup/stats acknowledgements, malformed peers and deadline errors in isolated
daemon integration; no live-probe or logging-delivery claim follows from the
parser cases. No instrumentation was removed or added just for this scan.
See DTRACEDCTL-QUALIFICATION.md and actual compile/link/ELF audits.

## 2026-11-01: PPP family

The 57 default PPP C units and pppctl retain their unchanged production source.
No direct DTrace/SDT/BSM calls were found; PPP keeps openlog/vsyslog, session
logging and error diagnostics. The existing sig.c diagnostic retains __FILE__
semantics with a relative native source spelling, explicitly bounded by original
object comparisons. Three pppctl argument-error methods return before network
operations; logging delivery, privileged transitions, authentication and device
negotiation remain isolated runtime gates. No probes or production behavior
were changed for this scan. See PPP-QUALIFICATION.md for all captured evidence
and dependency-library/runtime limits.


## USB network module review (2026-11-01)

Twenty unchanged production C sources for nineteen selected USB network modules
contain no direct DTrace/SDT, audit or CTR markers in the bounded source scan.
All 114 native architecture/plain/CTF module configurations preserve Make
installed sections and debug-link contracts as described in
[USB network qualification](USB-NETWORK-QUALIFICATION.md). The absence of direct
markers is a review candidate for attach/detach, link changes and recoverable
USB transfer failures, not proof that shared network/USB tracing is absent.
Review existing shared probes and disabled/enabled overhead before adding hot
packet-path instrumentation. No live probe firing, USB hardware operation or
new event coverage is claimed. Scan hashes and lines are retained in
/usr/obj/usr/src/bazel-usb-ethernet-review-r3-20261101/observability.json.

### cxgbetool / mlx5tool (2026-11-01)

The eleven unchanged production C entries have no DTrace/SDT provider, FIDL
code generation or explicit BSM audit calls. Native ownership retains all
original C/table/header inputs; no probes were removed. Review audit coverage
of privileged register/filter/firmware/reset/dump operations as a future policy
item. Only eight source-reviewed pre-device argument methods ran, never those
privileged operations. See NIC-TOOLS-QUALIFICATION.md for actual compile/object,
installation and hardware-runtime limits; no new tracing/audit policy is claimed.

## Core kernel objects (2026-11-01)

Seventy-one unchanged sys/kern source entries now have native amd64 object
inspection. Twenty-seven contain direct SDT/DTrace, AUDIT, CTR or LOCKSTAT
markers in the bounded line scan; forty-four have no such direct marker.
The retained source hashes/lines are in
/usr/obj/usr/src/bazel-kernel-core-review-r1-20261101/observability.json.
Original machine code and CTF preservation are inspected as described in
[the core checkpoint](CORE-KERNEL-QUALIFICATION.md). Source scanning and object
parity do not prove live event delivery. Existing exec/jail, ptrace/socket/TTY,
message queue, kTLS and vsock event paths must run on the matching test kernel;
review shared coverage before adding events to marker-free sources. No tracing
activation, new event policy or hot-path runtime change was introduced.

## Virtual-memory kernel built-ins (2026-11-02)

Twenty-four unchanged sys/vm sources retain their original native machine code
and CTF against the configured Make reference. Eleven contain direct trace,
audit, CTR or lockstat markers in the bounded source scan; thirteen do not.
See [virtual-memory qualification](VM-KERNEL-QUALIFICATION.md) and its retained
source hashes/lines. Fault/reclaim, paging/swap, mappings, object lifecycle and
UMA event delivery remain matching-kernel runtime gates. Review shared probes
and measured disabled/enabled overhead before adding hot-path events. No new
runtime probe/policy change or event-delivery qualification is claimed.

## IPv4/TCP kernel built-ins (2026-11-02)

Forty-three unchanged selected sys/netinet sources retain original machine code
and CTF against Make. The bounded scan recognizes actual TCP/IP/UDP/MIB probe
wrappers, not only generic SDT tokens: fourteen sources have recognized markers,
twenty-nine do not. The initial narrower scan is retained separately. See
[IPv4/TCP qualification](IPV4-KERNEL-QUALIFICATION.md) and its source-bound lines,
physical interfaces and symbolic relocation comparisons. Packet/session,
retransmit/timer/MIB events and audit delivery remain matching-kernel runtime
checks. No host network/tracing activation or new hot-path instrumentation was
performed; review shared coverage and measured overhead before adding events.

## IPv6 kernel built-ins (2026-11-02)

Twenty-nine unchanged selected sys/netinet6 sources retain original machine code
and CTF against Make. A bounded scan including real network probe wrappers finds
recognized markers in 6 sources and none in 23. See
[IPv6 qualification](IPV6-KERNEL-QUALIFICATION.md) for source hashes/lines and
compiled interface/relocation evidence. Packet, ICMPv6, neighbor discovery,
routing/fragmentation/session event delivery and audit remain matching-kernel
runtime gates. No host network/tracing activation or new hot-path probes were
introduced; shared coverage and measured overhead must guide further changes.

## WPA private libraries and passphrase (2026-11-02)

The selected 12 utility, 19 default crypto and one passphrase source files have
no direct DTrace/SDT schemas, FIDL generation or BSM audit calls in the bounded
source scan. Ordinary/PIE builds preserve all 63 default object code sections
and reviewed macro/warning policy. See [WPA qualification](WPA-PRIVATE-QUALIFICATION.md)
for source/header/relocation bindings and runtime input/TTY checks. This does
not qualify daemon control, wireless authentication events or security audit
delivery. Review shared instrumentation and actual event delivery when the
remaining supplicant/hostapd services are migrated; no invented probes or host
tracing/service activation was added.

## Network built-ins (2026-11-02)

The 32-source network cohort preserves existing code and probe plumbing.
A bounded marker scan finds SDT/DTrace, audit, CTR, lockstat or network probe
markers in 12 sources and none in 20. Marker absence alone is not a coverage
defect. Qualify live BPF, bridge/interface, filtering, routing, RSS and VNET
behavior with the matching isolated test kernel before adding new events.
See NETWORK-KERNEL-QUALIFICATION.md for retained scan/input/artifact evidence;
no runtime probe or controlled tracing-performance result is claimed.

## WPA common library and hostapd control client (2026-11-02)

The eleven common-library sources and one client source have no direct SDT/
DTrace, FIDL or BSM audit markers in the source-bound scan. All 23 default
ordinary/PIE/client code objects retain original text and reviewed input policy.
See [common/client qualification](WPA-COMMON-CLIENT-QUALIFICATION.md). Safe CLI
and rtld tests do not qualify daemon control/events or authentication audit
delivery; review shared instrumentation with the remaining WPA services.
No runtime tracing policy or new probes were introduced.

## MII built-ins (2026-11-02)

The bounded call-shaped scan recognizes no direct tracing/audit calls in the
36-source MII cohort. The initial broad _PROBE candidate scan incorrectly
counted BUS_PROBE device-match scores; it is retained and superseded by a scan
that excludes device scores and protocol-state constants. Existing network,
IPv6 and IPv4 source-marker counts remain 12/6/14 after the same narrow check.
Review shared bus/network hooks before proposing new hot-path events.
No PHY attach, negotiation or live hardware tracing is qualified; see
MII-KERNEL-QUALIFICATION.md for evidence and remaining gates.

## Wireless built-ins (2026-11-02)

The 37-source wireless cohort preserves existing code and compiled probe
plumbing. The bounded call-shaped scan finds recognized tracing/audit/CTR
markers in ieee80211_proto, ieee80211_scan and ieee80211_sta; 34 sources have
none. Device-match and protocol-state constants are excluded. Review shared
coverage and measured overhead before adding events. No live association,
scanning, cipher, AP/mesh, roaming or hardware behavior is qualified; see
WIRELESS-KERNEL-QUALIFICATION.md for evidence and remaining gates.

## OpenCrypto built-ins (2026-11-02)

The bounded call-shaped scan finds recognized tracing/audit/CTR markers in
criov, crypto, cryptodev and cryptodeflate; 21 sources have none. Existing
code/probe plumbing is preserved. Review shared hooks before adding hot-path
events. Live provider/session, /dev/crypto, KTLS and existing known-answer tests
remain runtime gates; see OPENCRYPTO-KERNEL-QUALIFICATION.md.

## WPA private support libraries (2026-11-02)

Nine private libraries retain all 418 reviewed ordinary/PIE object code and
constant sections across actual OpenSSL/EAPOL/IPv6 selections. See
[support qualification](WPA-SUPPORT-QUALIFICATION.md) and its source-bound scan.
No runtime probes were introduced or disabled. Archive parity does not prove
wired packet, authentication, RADIUS/PASN/WPS or daemon event delivery; exercise
shared instrumentation and service logging with the completed consumers.

## Native amd64 VDSO (2026-11-02)

The unchanged sigtramp and VDSO wrapper assembly contain no directly recognized
SDT/DTrace/audit calls. Full byte equality with Make preserves existing CFI and
unwind data; live signal delivery, nested/alternate-stack signals and libexecinfo
signal-frame unwinding still require the matching isolated kernel. Avoid adding
hot-path code or widening the compact image to manufacture tracing coverage.
See VDSO-QUALIFICATION.md for actual producer inputs, validation tests and limits.

## WPA AP, EAP and TLS private libraries (2026-11-02)

All 660 ordinary/PIE objects preserve actual Make code, constants and raw
non-debug relocations across four OpenSSL/EAPOL configurations. The source-bound
92-file direct-call marker scan records no recognized SDT/DTrace/audit/FIDL calls;
shared instrumentation and event delivery remain unqualified. No probe or
production body was removed. Authentication, TLS interoperability and wireless/
service runtime coverage belongs with completed program consumers. See
[the final private-library qualification](WPA-FINAL-PRIVATE-QUALIFICATION.md).

## Native wpa_cli (2026-11-02)

The unchanged client source has no recognized direct SDT/DTrace/audit/FIDL
call markers; its source hash and scan are retained in
bazel-wpa-cli-observability-20261102.json. Four execution-bound program objects
preserve actual Make text, constants and 9,718 raw non-debug relocations.
Sixteen safe CLI/loader methods return before daemon connections; they do not
prove control events, wireless/authentication behavior or shared probe delivery.
See [the client qualification](WPA-CLI-QUALIFICATION.md) for all remaining gates.

## Low-level amd64 built-ins (2026-11-02)

The source-bound call-shaped scan recognizes tracing/audit markers in pmap.c
and sys_machdep.c, with none in 30 other selected sources. Existing code/probe
plumbing is unchanged. Machine code, allocated payloads and symbolic nondebug
relocations are preserved; object comparison does not prove live exception,
syscall, memory or tracing behavior. Review shared hooks before adding hot-path
events. See AMD64-LOWLEVEL-QUALIFICATION.md for evidence and remaining gates.

## x86 core built-ins (2026-11-02)

The bounded source-bound call-shaped scan recognizes tracing/audit/CTR markers
in cpu_machdep.c and mp_x86.c, with none in 20 other selected sources. Existing
code/probe plumbing remains unchanged. Exact code/CTF and symbolic relocations
do not prove interrupt, CPU, SMP, clock or tracing runtime behavior. Review shared
hooks before adding hot-path events. See X86-CORE-KERNEL-QUALIFICATION.md.

## Debugger built-ins (2026-11-02)

The bounded source-bound call-shaped scan finds no recognized direct tracing/
audit/CTR calls in these 22 sources. Existing code is unchanged. This does not
establish missing shared hooks or qualify live debugger entry/commands, CTF type
lookup, breakpoints/watchpoints or textdump behavior. Use an isolated matching
kernel; see DDB-CORE-KERNEL-QUALIFICATION.md for evidence and remaining gates.

## WPA access-point daemon (2026-11-02)

The bounded source-bound call-shaped scan finds no recognized direct SDT/DTrace,
audit or FIDL calls in the five hostapd program translation units. The native
build preserves their source, macro/warning policy, raw code and nondebug
relocations. Safe CLI/loader tests return before driver/interface setup and do
not qualify access-point authentication, EAP, security-event/audit delivery or
shared instrumentation. Review the shared WPA/kernel event paths before adding
probes; no invented hot-path hooks were added. See WPA-HOSTAPD-QUALIFICATION.md.

## WPA supplicant daemon (2026-11-02)

The source-bound call-shaped scan finds no recognized direct SDT/DTrace/audit/
FIDL calls in these 27 program sources. Native metadata preserves all selected
program source, compiler policy, raw code/constants and raw nondebug relocations.
Safe non-root CLI tests return before supplicant/driver initialization; no WLAN
service is activated. Real association/EAP/security-event/audit delivery and
shared hooks remain explicit runtime gates. No speculative probes were added.
See WPA-SUPPLICANT-QUALIFICATION.md for immutable/compact evidence and limits.

## ACPI platform built-ins (2026-11-02)

The bounded source-bound call-shaped scan recognizes tracing/audit/CTR markers
in acpi.c and acpi_ec.c, with none in 27 other selected sources. Existing source
and compiled probe plumbing are preserved. Object/generator parity does not
qualify firmware AML, EC, power/thermal events, interrupt routing, suspend/resume
or live event delivery. Review shared hooks before adding hot-path events.
See ACPICA-CORE-KERNEL-QUALIFICATION.md for evidence and remaining gates.

## ACPICA engine batch (2026-11-02)

156 source-hash-bound upstream engine files have no call-shaped DTrace/audit/CTR
markers in the bounded scan. Code/probe plumbing is unchanged; absence is not a
finding that shared kernel instrumentation is missing. AML evaluation, firmware
events and ACPI diagnostics require isolated full-kernel/hardware qualification.
Evidence: bazel-kernel-acpica-engine-review-r1-20261102/observability.json under
/usr/obj/usr/src; see ACPICA-ENGINE-KERNEL-QUALIFICATION.md.

## ISCI built-in batch (2026-11-02)

109 source-hash-bound ISCI/SCIL files have no call-shaped DTrace/audit/CTR markers
in the bounded scan. Absence does not prove missing shared instrumentation.
No production instrumentation changed. Controller attach, command completion,
reset/error recovery and disk I/O need relevant hardware/runtime qualification.
Evidence: /usr/obj/usr/src/bazel-kernel-isci-review-r1-20261102/observability.json;
see ISCI-KERNEL-QUALIFICATION.md for build evidence and limitations.

## WPA family composition and evidence repair (2026-11-02)

The aggregate retains all five programs and sixteen private source groups; no tracing/FIDL/audit instrumentation changed. Twenty-three safe methods do not qualify daemon authentication or event delivery. WPA-FAMILY-QUALIFICATION.md records immutable composition and a rejected mutated historical client capture. Fresh read-only Make/object/ELF/install checks replace unsafe one-off section-dump evidence; no old payload or receipt was rewritten.

## LinuxKPI built-in batch (2026-11-02)

Bounded call-shaped marker checks find existing tracing/CTR calls in
linux_80211_fullmac.c, linux_firmware.c, linux_shrinker.c and linux_work.c among
46 source-hash-bound files. Probe plumbing is unchanged. No matches in the other
42 files do not establish missing shared hooks. Wireless/firmware, memory pressure,
workers/RCU and device-compatibility runtime paths remain to be qualified.
Evidence: /usr/obj/usr/src/bazel-kernel-linuxkpi-review-r2-20261102/observability.json;
see LINUXKPI-KERNEL-QUALIFICATION.md for build/policy corrections and limitations.

## libxo CSV encoder (2026-11-02)

The original enc_csv.c has no direct recognized SDT/DTrace, FIDL or BSM audit calls. Native source/flags and encoding behavior are retained without adding probes. Five dynamic API methods cover encoding/options/loader dependencies; installed-path discovery and whole-family/system behavior remain separate gates. See LIBXO-CSV-QUALIFICATION.md.

## OpenZFS built-in batch (2026-11-02)

237 source-bound files include 21 with existing call-shaped tracing/CTR/audit-family
markers (SPL DTrace, ARC/DBUF/DMU and ZFS vnode/worker paths). Production probe
plumbing is unchanged. No matches in 216 files do not prove missing shared hooks.
Pool/ZIL/sync/snapshot/send-receive/error-recovery workload tests and probe behavior
remain unqualified. The recorded ZFS/filedesc WITNESS reversal remains open.
Evidence: /usr/obj/usr/src/bazel-kernel-openzfs-review-r1-20261102/observability.json;
see OPENZFS-KERNEL-QUALIFICATION.md for build, CTF comparison and runtime limits.

## APM native leaf (2026-11-02)

The original apm.c has no direct recognized SDT/DTrace, FIDL or BSM calls. Native source, warning/PIC/PIE policy and package ownership are retained. Three safe CLI/loader methods do not cover device status or power ioctls; no hardware path ran. See APM-PROGRAM-QUALIFICATION.md.

## Atheros built-in batch (2026-11-02)

Among 130 source-bound driver/HAL files, the bounded call-shaped scan finds existing
tracing/CTR-family calls in if_ath.c. No matches in 129 other files do not establish
missing shared hooks. Production instrumentation is unchanged. Radio attach,
calibration, authentication, rate control, TX/RX and recovery remain runtime gates.
Evidence: /usr/obj/usr/src/bazel-kernel-ath-review-r1-20261102/observability.json;
see ATH-KERNEL-QUALIFICATION.md for build/policy and CTF comparison limits.

## Intel NIC built-in batch (2026-11-02)

Among 69 source-bound files, existing call-shaped tracing/CTR-family markers occur
in if_igb_iov.c, if_ix.c, if_sriov.c and ice_fw_logging.c. No matches in 65 other files
do not establish missing shared hooks. No production instrumentation changed.
Queue/offload/RSS/netmap/SR-IOV/RDMA and reset/recovery behavior remain runtime gates.
Evidence: /usr/obj/usr/src/bazel-kernel-intel-nic-review-r1-20261102/observability.json;
see INTEL-NIC-KERNEL-QUALIFICATION.md for build/header ownership and comparison scope.

## Mellanox built-in batch (2026-11-02)

Among 52 source-bound files, existing bounded call-shaped tracing/CTR-family markers
appear in mlx5_health.c. No matches in 51 other files do not prove missing shared
hooks. Production instrumentation is unchanged. Firmware/health/reset, queue and
IPsec/TLS/SR-IOV/RDMA runtime behavior remain gates.
Evidence: /usr/obj/usr/src/bazel-kernel-mlx-review-r1-20261102/observability.json;
see MLX-KERNEL-QUALIFICATION.md for comparison scope and remaining device tests.

## Storage HBA built-in batch (2026-11-02)

The bounded call-shaped marker scan finds no matches in 39 OCS FC/SmartPQI files;
this is not evidence of missing shared instrumentation. Production hooks remain
unchanged. CAM/storage error, timeout/reset/recovery, DMA/queue/hotplug and multipath
runtime behavior still needs relevant device qualification.
Evidence: /usr/obj/usr/src/bazel-kernel-storage-hba-review-r1-20261102/observability.json;
see STORAGE-HBA-KERNEL-QUALIFICATION.md for scope and remaining gates.

## Storage core built-in batch (2026-11-02)

The bounded call-shaped scan finds existing tracing/CTR-family markers in 12 of
76 CAM/GEOM/NVMe/UFSHCI files. The other 64 files do not establish missing shared
hooks. Production instrumentation stays unchanged. Controller attach, queues,
interrupt/DMA, timeout/reset/recovery, partition/label and hotplug/multipath runtime
behavior still need relevant device qualification.
Evidence: /usr/obj/usr/src/bazel-kernel-storage-core-review-r1-20261102/observability.json;
see STORAGE-CORE-KERNEL-QUALIFICATION.md for exact scope and remaining gates.

## Filesystem/RPC built-in batch (2026-11-02)

Existing bounded call-shaped tracing/CTR/audit-family markers occur in 17 of
101 selected filesystem/RPC files. The other 84 do not prove missing shared hooks.
NFS tracing preserves the original OpenZFS/SPL/Solaris header and forced-config
precedence. Production instrumentation is unchanged. Live probes, RPC/TLS/auth,
NFS locking/recovery and local filesystem consistency/error behavior remain gates.
Evidence: /usr/obj/usr/src/bazel-kernel-filesystems-rpc-review-r1-20261102/observability.json;
see FILESYSTEMS-RPC-KERNEL-QUALIFICATION.md for exact scope and limitations.

## Device I/O built-in batch (2026-11-02)

Among 98 selected USB/input/audio/console sources, bounded call-shaped markers occur
in five files: HID bus, PCM channel and USB device/hub/transfer paths. Other files
do not prove missing shared hooks. Production probes are unchanged. Controller/
device attach, hotplug/error recovery, audio rates/formats/mixing and console/input
behavior require runtime/device qualification.
Evidence: /usr/obj/usr/src/bazel-kernel-device-io-review-r1-20261102/observability.json;
see DEVICE-IO-KERNEL-QUALIFICATION.md for scope and remaining gates.

## PAM module compiler/link policy correction (2026-11-02)

The 24 default selected modules retain 19 module-specific provider declarations.
The five without their own provider are pam_capability, pam_echo, pam_krb5,
pam_passwdqc and pam_xdg; shared PAM dispatch instrumentation still exists.
This is an audit follow-up, not proof that every such module needs a new probe.
Provider definitions and production C are unchanged. Exact 94 object code
comparisons, source-proven path-key alias/site evidence and installation metadata
do not establish live probe firing or authentication/audit behavior. Those gates
remain open; see PAM-MODULE-POLICY-QUALIFICATION.md.

## Virtualization built-ins (2026-11-02)

The bounded source-bound scan of 60 converted Hyper-V, Xen and VirtIO files finds call-shaped tracing/CTR/audit markers in eight. It does not establish runtime probe coverage or missing hooks in the others. See VIRTUALIZATION-KERNEL-QUALIFICATION.md and the retained observability.json; existing instrumentation remains.

## Storage-controller built-ins (2026-11-02)

The bounded source-bound scan finds call-shaped tracing/CTR/audit markers in five of 62 converted controller files. This is neither runtime coverage nor proof of missing shared hooks. See STORAGE-CONTROLLERS-KERNEL-QUALIFICATION.md and retained observability.json. Production instrumentation remains.

## Ethernet built-ins (2026-11-02)

The bounded source-bound scan finds call-shaped tracing/CTR/audit markers in 1 of 73 converted files. This is neither runtime coverage nor proof of missing shared hooks. See ETHERNET-KERNEL-QUALIFICATION.md and retained observability.json. Production instrumentation remains.

## Combined static PAM product (2026-11-02)

The baseline archive retains 20 providers (core plus 19 modules), 56 probe records,
100 ordinary and six enabled sites, with actual function/DOF relocation bindings.
Five selected modules still lack their own provider, as recorded above. The two
fully static registry tests opt out of original drti helper loading and invoke no
PAM handlers; they do not qualify authentication/audit paths or live probe firing.
See STATIC-PAM-QUALIFICATION.md for exact compiler, alias/site and runtime scope.

## Network stack and PF built-ins (2026-11-02)

The bounded source-bound scan finds call-shaped tracing/CTR/audit markers in 27 of 102 converted files. This is neither runtime coverage nor proof of missing shared hooks. See NETWORK-POLICY-KERNEL-QUALIFICATION.md and retained observability.json. Production instrumentation remains.

## Kernel codec/crypto built-ins (2026-11-02)

The bounded source-bound scan finds call-shaped tracing/CTR/audit markers in 1 of 94 converted files. This is neither runtime coverage nor proof of missing shared hooks. See CODECS-CRYPTO-KERNEL-QUALIFICATION.md and retained observability.json. Production instrumentation remains.

## Peripheral-device built-ins (2026-11-02)

The bounded source-bound scan finds call-shaped tracing/CTR/audit markers in 9 of 90 converted files. This is neither runtime coverage nor proof of missing shared hooks. See PERIPHERAL-DEVICES-KERNEL-QUALIFICATION.md and retained observability.json. Production instrumentation remains.

## Platform-support built-ins (2026-11-02)

A bounded source-hash-bound scan finds call-shaped tracing/CTR/audit markers in 0 of 56 files. This neither proves absent shared instrumentation nor live probe coverage. See PLATFORM-SUPPORT-KERNEL-QUALIFICATION.md and retained observability.json. Existing hooks remain.

## Monitoring/device built-ins (2026-11-02)

A bounded source-bound scan finds call-shaped tracing/CTR/audit markers in 1 of 52 converted files. These include tracing implementations whose indirect hooks require runtime qualification; marker absence proves no instrumentation gap. See MONITORING-DEVICES-KERNEL-QUALIFICATION.md and observability.json. Existing source instrumentation remains.

### Original PAM tests (2026-11-02)

Seven original test program producers now preserve Make source/flag selection,
including embedded lastlog test code without the production-only WITH_DTRACE
flag. Production PAM module/provider sources are unchanged. Fourteen safe
wrapper runs explicitly disable DOF registration before startup through the
standard Bazel environment provider; this is a runtime test input, not removal
of probes from production binaries. PAM-TESTS-QUALIFICATION.md retains the ten
unexecuted installed-path/root cases and full instrumentation/runtime gates.

## DTrace built-ins (2026-11-02)

A bounded source-bound scan finds call-shaped tracing/audit markers in 4 of 15 converted files. Indirect provider machinery requires live qualification; this scan proves neither delivery nor an instrumentation gap. See DTRACE-BUILTINS-KERNEL-QUALIFICATION.md and observability.json. Production probes remain.

## Generated KOBJ interfaces (2026-11-02)

The bounded source-bound scan finds no matching call-shaped tracing/audit markers in 49 original schemas. This proves neither absent shared/indirect instrumentation nor runtime behavior. See KOBJ-BUILTINS-KERNEL-QUALIFICATION.md and retained observability.json. Original schemas/generator remain.

## Generated kernel RPC protocols (2026-11-02)

A bounded source-bound scan finds no matching call-shaped tracing/audit markers in the two original RPC schemas. This neither proves absent shared hooks nor runtime behavior. See RPC-BUILTINS-KERNEL-QUALIFICATION.md and observability.json. Original schemas/generator/instrumentation remain.

## SIMD crypto built-ins (2026-11-02)

The bounded source-bound scan finds no matching call-shaped tracing/audit markers in five converted crypto files. This proves neither absent shared hooks nor runtime coverage. See SIMD-CRYPTO-KERNEL-QUALIFICATION.md and retained observability.json. Production instrumentation remains.

## PAM family (2026-11-02)

Original pamchain instrumentation remains in the shared54-source compile path.
Default linked provider attributes, four probe records, six ordinary and six
enabled sites match fresh Make at identical linked addresses. Complete DOF
section review resolves only actual FNV path-key strings and consequent string
indices/length/load boundary; provenance is exact. Safe tests disable DOF
registration before startup. These checks do not qualify live probe delivery,
loader registration, privileged accounting or authentication behavior. See
PAM-FAMILY-QUALIFICATION.md and retained shared-dof-audit-r3 evidence.

## Custom-named radix/SHA built-ins (2026-11-02)

A bounded scan finds no matching call-shaped tracing/audit markers in four converted radix/SHA files. This proves neither absent shared hooks nor runtime coverage. See CUSTOM-NAMES-KERNEL-QUALIFICATION.md and retained observability.json; production sources and instrumentation remain unchanged.

## Final helper and refreshed VDSO (2026-11-02)

The force-dynamic source is empty by the original Make recipe; it adds no runtime instrumentation. Existing VDSO assembly and CFI/unwind bytes remain unchanged and its products match fresh Make completely. Live signal delivery and shared tracing/audit coverage remain separate runtime gates. See FINAL-PRODUCERS-KERNEL-QUALIFICATION.md.

## DWATCH scripts and profiles (2026-11-02)

All original tracing script/profile/template bytes and 99 hardlink alias semantics
match original Make installations in both tested configurations. This preserves
embedded DTrace pragmas, providers and probe patterns. The new syntax-only test
uses native sh -n with constructor-time DOF opt-out; it never evaluates DWATCH
or activates tracing. Actual event delivery, D compilation and privilege/runtime
behavior remain unqualified. See DWATCH-QUALIFICATION.md for immutable evidence.

## Generated core and clock calibration (2026-11-02)

The bounded scan records 333 call-shaped tracing/audit markers in generated vnode code and two clock timestamp enter/exit wrappers. All five generated source bodies match independent same-policy Make output; six object machine-code/CTF/runtime sections and strict relocations match. This preserves existing hooks without establishing live tracing or audit completeness. See GENERATED-CORE-KERNEL-QUALIFICATION.md and retained observability.json.

## LLDB generator inputs (2026-11-02)

Four original TableGen C++ sources and all .td inputs remain unchanged. Nineteen
generated library headers equal original Make output; code and 789 allocated
relocations match with hash-bound diagnostic filenames. The safe producer
checks never attach/launch a debugging target or activate tracing. This does
not establish liblldb/LLDB debugger or tracing behavior; those remain open.
See LLDB-GENERATORS-QUALIFICATION.md for actual and cached execution bindings.

## config inventory API (2026-11-02)

The new config -J parser inventory is build metadata, with no kernel C/assembly,
DTrace probe or runtime audit changes. Tests exercise success and failure paths
using Make-built and native config; native linker/runtime observability remains
an open full-system gate. See KERNEL-CONFIG-INVENTORY-QUALIFICATION.md.

## Kernel aggregate input guard (2026-11-02)

The new catalog/provider/validation action changes build metadata only. No
runtime kernel source, probes or audit calls changed. Source-level marker/code
qualification remains in the per-object evidence; live kernel observability
awaits a linked and booted native kernel.

## Complete native kernel link (2026-11-02)

The full selected amd64 GENERIC link and CTF/debug pipeline now execute, retaining
all allocated sections across postprocessing. The socket fix adds a declared
audit header dependency only; source/probe/audit bodies are unchanged and its
text/CTF exactly match Make. ELF kernel symbols/debug CRC are checked. DTrace
probe and audit behavior still require boot/runtime qualification; a successful
link is not evidence of those live behaviors.

## Complete controlled kernel artifact parity (2026-11-02)

All 2,462 compiled object machine-code, allocated data and CTF payloads now match
the independent same-policy Make control. Corrected linked runtime sections,
loader symbols and merged CTF match as well, with only independently validated
build-ID contents separate. This carries existing compiled probe/audit code
through the build; it is not live DTrace/audit behavior qualification. The fix
changes linker input spelling only, with no C/assembly runtime-source edits.
See FULL-KERNEL-PARITY-QUALIFICATION.md for the real DT_NEEDED defect found and
rejected initial artifacts.


### AMD ECC injection and watchdog modules (2026-11-02)

Native amd_ecc_inject/amdsbwd preserve the original sources and exact CTF;
plain files and configured debug artifact/install contracts match Make. The
scoped source scan found no dedicated SDT or explicit security-audit hooks.
This does not establish a defect: generic kernel/FBT/syscall coverage needs
runtime review. Follow up on authorization and audit coverage for privileged
ECC injection sysctl writes, and tracing/audit of watchdog arm/disarm/timeout
transitions. These operations were not exercised during build qualification;
ECC hardware actions and watchdog arming are not safe host build tests. Hardware
or supported isolated-VM evidence is still required for operational claims.
See HARDWARE-MODULE-GAP-QUALIFICATION.md for compiled scope and retained evidence.


### AAC/GPIO/Apple hardware module batch (2026-11-02)

Native aac/aac_linux/aacraid/aacraid_linux, adlngpio, amdgpio, apple_bce,
arcmsr and asmc preserve all 19 original C sources. Plain artifacts are exact;
CTF/debug runtime and installation contracts match Make. The scoped source scan
found no dedicated SDT or explicit audit hooks in these files; generic kernel,
FBT, CAM, USB and syscall coverage still requires operational evidence. Review
privileged storage-management/Linux ioctl audit coverage, GPIO configuration,
BCE queue/USB bridge failures and SMC fan-control writes. Absence of a local
probe is not by itself a defect. Loading, hardware control and probe/audit
runtime delivery were not exercised in this build qualification. See
NINE-HARDWARE-MODULES-QUALIFICATION.md for evidence and remaining hardware gates.


### Atheros loadable module family (2026-11-02)

The ten default modules and Onoe/AMRR alternatives retain 140 original C sources,
including the separately documented source correctness fixes. A scoped call-shaped
scan of SDT/DTRACE_PROBE/AUDIT_ARG/audit/CTR-family calls found three CTR calls in
if_ath.c; no local matches in the other 139 sources do not prove missing generic
FBT/framework coverage. Follow up on load-time HAL/rate-control symbol dependency
closure, device attach/detach, calibration, association/authentication, rate-control
transitions, Tx/Rx, power management and failure recovery. Privileged wireless
configuration and diagnostics need tracing/audit delivery review. Build parity
is established; radio operation and probe/audit runtime delivery are not.
See ATH-MODULES-QUALIFICATION.md for exact compiled scope and source fixes.

## Private LLDB library (2026-11-02)

All 756 actual native PIC compiler records match original Make policy and
690,249 consumed-file hashes. The original physical-filename payload differences
remain retained; a complete independent original-Make compiler filename-policy
control proves all 756 allocated object sections and all allocated linked DSO
sections byte-exact without observer rewriting. Archive member SHA/order, 59
consumed generated headers, five install records and actual split-debug CRC pass.
One safe API wrapper verifies native LLDB/Clang/LLVM loading and pure data APIs
with DOF initialization disabled before startup; debugger initialization, process
attach/launch, live tracing and the upstream suite remain untested. This is the
default amd64 shared configuration, not full LLDB/world completion. See
LLDB-LIBRARY-QUALIFICATION.md for immutable receipts, actual link/input bindings,
retained failed controls and SDK scope. Existing frontend APIs/manual remain
applicable; no new build-bsd interface was introduced.


### Broadcom bus/wireless module family (2026-11-02)

The twelve modules preserve 66 physical C sources and 9 generated interfaces; the
bounded call-shaped scan found no dedicated SDT/DTRACE_PROBE/AUDIT_ARG/audit/CTR
calls. Generic FBT/bus/WLAN/framework coverage remains to be exercised. Review
privileged GPIO/NVRAM/SPROM access, bus resource/power/clock changes, bridge
attach/detach, failures, wireless authentication and data paths. Module-source
export fixes restore 28 shared symbols required by five consumers; full loading
still needs external GPIO providers. No live radio, device control or probe/audit
delivery was exercised. See BROADCOM-MODULES-QUALIFICATION.md for exact scope.


### GPIO module family (2026-11-02)

Eight physical C sources and two KOBJ schemas now pass native artifact/input
qualification. The bounded call-shaped SDT/DTRACE_PROBE/AUDIT_ARG/audit/CTR scan
has 0 local matches; raw source hashes/lines are retained in the GPIO review.
This does not establish generic FBT/framework coverage. Review GPIO ioctl pin
ownership and privileged configuration, ACPI event callbacks, IIC/SPI transfer
failures and attach/detach/resource lifetime through real module/hardware tests.
The combined Broadcom/GPIO ELF tests restore the known GPIO provider boundary;
SPI providers and live probe/audit delivery remain open. See
GPIO-MODULES-QUALIFICATION.md for exact accepted and rejected control evidence.


### SPI controller/bus/flash/HID module family (2026-11-02)

Ten physical C sources and one KOBJ schema pass native artifact/input qualification.
The bounded call-shaped SDT/DTRACE_PROBE/AUDIT_ARG/audit/CTR scan has 0 local
matches; source hashes and matched lines are retained with the SPI review. Generic
FBT/framework coverage and live probe/audit delivery remain unqualified. Review
transfer and pin ownership, DMA/interrupt completion, flash writes, ACPI/HID events,
error/timeout recovery, and attach/detach/resource lifetime on actual devices.
Static strong-import/provider closure now passes for the native kernel and the
twenty-four Broadcom/GPIO/SPI modules; this does not prove loader/runtime behavior.
See SPI-MODULES-QUALIFICATION.md for accepted evidence and remaining gates.

## LLDB CLI qualification (2026-11-02)

Two native Python wrappers pass three pre-initialization command paths each,
with loader-only checks of actual native LLDB/Clang/LLVM dependencies and DOF
disabled before startup. No attach/launch/listen or live tracing. Six actual
compiler actions bind 5,162 original Make inputs; four final direct-object links
preserve original order. Both programs match all allocated payloads of explicit
independent Make controls, and ten install records/debug CRCs pass. Ordinary
filename and lazy-archive failures are retained. See LLDB-CLI-QUALIFICATION.md;
these checks do not qualify debugger runtime or the upstream test suite.


### HID/evdev module family (2026-11-02)

Twenty-seven physical C sources and one KOBJ schema pass native artifact/input
qualification. The bounded call-shaped SDT/DTRACE_PROBE/AUDIT_ARG/audit/CTR scan
has 7 local matches; raw source hashes/lines are retained with the HID review.
Generic FBT/framework and live probe/audit delivery remain unqualified. Review
evdev read/write/ioctl/mmap/revoke/grab permission and ownership, input injection,
HID report parsing, game-controller callbacks, hotplug and detach/resource lifetime.
Three public hgame callbacks now retain global exports required by four references
from three explicitly dependent controller modules; actual positive/negative ELF
tests cover the original defect. Static kernel-plus-48-module strong-import coverage
passes, while actual device/event/loader behavior remains open. See
HID-MODULES-QUALIFICATION.md for exact accepted and old rejected policy evidence.


The HID checkpoint also checks existing instrumentation rather than only scanning
for absence: hidbus has four report start/done DTrace call sites; vhid defines the
Bluetooth report-injection SDT probe. Actual compiled SDT provider/probe/argument/
tracepoint sections and relocations match original Make exactly for both modules.
Runtime registration and event delivery remain unqualified. The raw contracts are
retained in the HID review's compiled-probe-preservation.json.

## LLDB family composition (2026-11-02)

Three native safe wrappers pass together: library API/data checks and both
pre-initialization CLI checks, actual private DSO loader paths, DOF disabled
before startup. No attach/launch/listen. Three component archives retain all
fifteen Make records and exact accepted payloads; LLDB-off has zero products
and an explicitly requested disabled suite fails before execution. Original
Make parent-option controls and recursive selection are separately recorded
in LLDB-FAMILY-QUALIFICATION.md; no full debugger/world runtime claim.


### Module export versus loader compatibility correction (2026-11-02)

Local-only provider findings are explicit ELF export-contract findings, not proof
of default load failure: source defaults allow local symbols in module lookup.
Explicit Broadcom/hgame public exports remain, but their static negative fixtures
do not emulate that runtime compatibility behavior. VM tests must record both
leak_locals settings and qualify default/disabled lookup, dependency metadata,
built-in providers, load/unload, probe registration and live event delivery.
No kernel policy or host sysctl changed. See MODULE-LOADER-EXPORT-CONTRACT.md.


### Crypto/accelerator module family (2026-11-02)

Seventy-seven physical C sources, two assembly sources and one interface schema
pass native artifact/input qualification. The bounded source scan has 39 matching
SDT/DTRACE_PROBE/AUDIT_ARG/audit/CTR lines, retained with source hashes. Actual
OpenCrypto SDT provider/probe/argument/tracepoint sections and relocations match
Make exactly. This is compiled preservation, not live registration or event delivery.
Review session/dispatch/completion/error events, hardware/FPU ownership, CPU dispatch
and fallback, key-buffer cleanup and audit semantics without exposing secrets.
All module export policies remain original; local-symbol fallback and strict ELF
contract distinctions still apply. No live crypto device/session was exercised.
See CRYPTO-MODULES-QUALIFICATION.md for exact input/artifact scope and remaining gates.


### printenv and original environment tests (2026-11-02)

Printenv source has no direct tracing/audit probe declarations; its existing
Capsicum stdio restriction and capmode entry remain unchanged. The native
object/program allocated payloads match Make exactly, preserving error and
streaming behavior. Four original ATF cases pass using declared runtime tools,
with DTRACE_DOF_INIT_DISABLE=1 before process startup. No live tracing,
registration, debugger or host configuration operation was performed. Test
closure and retained failure details are in PRINTENV-QUALIFICATION.md.

## I2C/SMBus module review (2026-11-02)

The bounded scan of 47 physical C sources and four KOBJ schemas records eleven
existing SDT declarations/calls in iiconf.c: iicbus provider, acquire start/done
and transfer start/done. Actual plain iicbus provider/probe/argument/tracepoint
sections and relocations match original Make exactly; live registration/event
delivery remains open. Evidence: bazel-i2c-modules-review-r1-20261102 under
/usr/obj/usr/src; see I2C-MODULES-QUALIFICATION.md.

Keep per-controller/device gaps on the audit queue: transaction submission/
completion, arbitration/locking/contention, timeout/NACK/retry, mux selection,
interrupt/polling/DMA ownership and hotplug/error cleanup. User-visible EEPROM/
RTC/GPIO writes and sensor/input access also need security/audit review; do not
assume every raw bus transaction should be audited or expose payload secrets.
Static preservation proves neither hardware coverage nor comprehensive probes.

## Sound module review (2026-11-02)

The scan of 33 physical C sources and seven KOBJ schemas retains twelve existing
PCM source marker matches: drain start/done, xrun, trigger, buffer-wait start/done
and their declarations. Actual plain sound provider/probe/argument/tracepoint
sections and relocations match untouched Make exactly. Review evidence is under
/usr/obj/usr/src/bazel-sound-modules-review-r1-20261102; see
SOUND-MODULES-QUALIFICATION.md. Registration and event delivery remain open.

Keep controller/device observability gaps on the queue: DMA/interrupt ownership,
stream submit/complete, channel/mixer transitions, underrun/overrun and latency,
USB hotplug, device detach/error cleanup, MIDI and access-control/audit review.
Avoid sample/audio payloads in telemetry. Compile-time preservation is not
comprehensive probe coverage, live delivery or a real-time performance result.


### Internal rescue replacements (2026-11-02)

The seven rescue replacement sources include login_class's logincap probe wrapper;
original librescue Make recipes omit WITH_DTRACE, so the native variants preserve
that disabled-probe compilation policy. Both checked configurations have exact
object allocated payloads, runtime relocations and symbol records. No credential,
login/session, exec/system/popen, sysctl or shell-list function was executed.
Future rescue runtime/error and audit coverage remains open; see
LIBRESCUE-QUALIFICATION.md.

## Remaining selected USB cohort (2026-11-02)

The bounded source scan records 23 marker matches over 97 physical C files,
firmw.S, usb_if.m and fw_stub.awk. Actual SDT provider/probe/argument/tracepoint
sections and relocations match respective Make references in cp2112, if_mtw,
if_run, if_uath, udbp, if_ural, if_urtw, usb and if_zyd. Evidence is under
/usr/obj/usr/src/bazel-usb-remaining-modules-review-r1-20261102; see
USB-REMAINING-MODULES-QUALIFICATION.md. Static preservation does not establish
registration, event delivery or complete instrumentation.

Keep USB runtime coverage on the queue: enumerate/reset/detach/hotplug, transfer
submit/complete/cancel, controller DMA/interrupt ownership, contention/timeouts,
HID/serial/storage/video/WLAN/gadget state and firmware registration/unregistration
failures. Review access-control/audit paths and firmware provenance/version,
without logging device data, input reports or packet payload secrets. Actual
i2ctinyusb duplicate sysinit/metadata was corrected and checked statically in
both variants; runtime controller attach/error cleanup still needs qualification.


### Native rescue dispatcher generation (2026-11-02)

The original crunchgen and generated dispatcher retain exact checked Make code,
allocated data, non-debug relocations and symbols. Generator actions use declared
runtime inputs and DTRACE_DOF_INIT_DISABLE=1 before native tool startup. Six
runtime fixture methods execute only two print/return stubs through the actual
generated dispatcher, with the same child-startup disable flag. No original rescue
application, login/credential operation, tracing registration or host install is
exercised. Future crunched application probe/DOF preservation and full static
constructor/runtime behavior remain open; see RESCUE-DISPATCH-QUALIFICATION.md.


### Remaining FIRMWS module qualification (2026-11-02)

The bounded scan of fourteen LiquidIO C files, firmw.S and fw_stub.awk finds no
explicit source probe/audit markers. All 38 modules retain original compiled
probe-section inventories (none present in this cohort). Shared header/subsystem
instrumentation and runtime firmware lifecycle/driver behavior require separate
review; prefer shared register/get/put/unregister/error hooks over per-image probes.
Do not log firmware contents. Live loading, hardware, probes and audit remain
unqualified. See FIRMWARE-MODULES-QUALIFICATION.md for immutable evidence.

### Rescue direct-stub producer (November 2)

Both original crunchgen actions execute freshly with unusable MAKE, empty PATH
and DOF initialization disabled before startup. All 103 direct output digests
match actual original Make stubs. The harmless fixture compiles real generated
stubs and executes seven methods; nine analysis-test results are cached. Two
fresh tool compiler records and three digest-bound prior records preserve
explicit cache provenance and 166 original dependency checks. See
[producer qualification](CRUNCHGEN-DIRECT-STUBS-QUALIFICATION.md); no real rescue
application execution or tracing/probe activation is claimed.


### ISP and Myricom module qualification (2026-11-02)

A bounded scan of six C files finds no explicit probe/audit markers; eleven
compiled module section comparisons preserve existing instrumentation payloads.
This does not cover shared header/subsystem or live instrumentation. Shared
firmware lifecycle and driver attach/reset/interrupt/rx/tx review remains open.
Prefer shared lifecycle hooks; do not log firmware contents. See
CARRAY-FIRMWARE-MODULES-QUALIFICATION.md for scoped evidence.


### libalias and NTB module qualification (2026-11-02)

The bounded scan of twenty actual C files and ntb_if.m retains 34 explicit marker
lines: eight in if_ntb.c, twenty-six in ntb_transport.c. Existing compiled section
payloads match original Make. KTR-enabled builds/live events and shared subsystem
instrumentation remain separate gates. Preserve existing KTR transport hooks;
review libalias helper/protocol/error paths and NTB link/memory-window/doorbell,
DMA/queue/reset/rx/tx failures for useful shared events without per-packet logs or
payload disclosure. Remaining scanned files lack explicit markers; that does
not prove lack of inherited instrumentation. See ALIAS-NTB-MODULES-QUALIFICATION.md.

### Real rescue objects and crunchide build (November 2)

Six fresh native compiler actions bind 391 actual consumed source/header
occurrences to original Make, using hash-checked copied native dependency files.
The three real rescue application variants retain child SSP/debug, disable PIE
and omit their RESCUE-disabled tracing/Casper feature branches. No real rescue
application executes here. Crunchide original/native raw-layout negative checks
run only on private copies with DOF initialization disabled before startup; the
supported ld-r combined-input transformation remains a gate. See
[build-only evidence](RESCUE-CORE-OBJECTS-QUALIFICATION.md).


### FireWire and Hyper-V module qualification (2026-11-02)

The bounded scan of 36 C files, vmbus_vector.S and vmbus_if.m records four explicit
DTrace marker lines: one net send-pressure event and three storage connect/request
pressure events. Six modules preserve original compiled SDT tracepoint sections;
hv_netvsc/hv_storvsc also retain their probe/argument sections. Existing complete
section/payload comparisons pass. Other scanned files lack explicit markers under
this scan; inherited subsystem/header instrumentation and live firing remain open.
Review FireWire bus/reset/isochronous/DMA/errors and VMBus channel/ring/interrupt/
network/storage lifecycle for useful shared events without per-packet logging or
payload disclosure. See FIREWIRE-HYPERV-MODULES-QUALIFICATION.md.


### NVMe-oF, TCP and kernel-test modules (2026-11-02)

The bounded scan of 27 physical C files records seven explicit DTrace marker
lines in NVMe-oF disconnect/reconnect/capsule-pressure paths. A separate scan
retains 72 TCP_LOG_EVENT-family call lines in HPTS/LRO/BBR/RACK/common code. Eight
modules preserve compiled probe/tracepoint sections against respective original/
control Make. Other files lack explicit markers under these patterns, not all
instrumentation. Review lifecycle/error and test-failure reporting with useful
shared events; avoid per-packet logs or payload/key disclosure. No new probes
added. 34 compiled ktest registrations are static preservation evidence only;
live execution, two example-wrapper intentional-failure skips and failure-path
reporting remain VM gates. See STORAGE-TCP-KTEST-MODULES-QUALIFICATION.md.


### IPMI, storage, one-wire, PWM and VMware modules (2026-11-02)

The bounded scan of 41 physical C files and three KOBJ schemas finds no explicit
DTrace/SDT/CTR/audit marker lines under its recorded patterns. Selected compiled
modules also have no SDT/DTrace sections in the recorded inventory. That does not
establish absence of logging or instrumentation in shared subsystems/headers.
Review IPMI transactions/timeouts, CAM/storage command/recovery/errors, one-wire/
PWM lifecycle and VMCI datagram/doorbell/queue-pair/VMXNET3 attach/reset/rx/tx for
useful shared events; avoid per-packet logs or payload/credential disclosure.
No probes added by this migration. See DEVICE-FAMILIES-MODULES-QUALIFICATION.md.

## Rescue combined-object producers (November 2, 2026)

[Qualification](RESCUE-COMBINED-OBJECTS-QUALIFICATION.md) binds 6 uncached CPP,
135 consumed inputs, 3 ordered ld-r actions and 3 original crunchide actions.
DTRACE_DOF_INIT_DISABLE=1 is declared before the execution tool starts; no tracing
is activated. Source, objects and literal basename-sensitive hidden symbols are
preserved. Exact allocated/relocation/symbol parity and independently repeated
whole-file producer controls pass; decoded debug filename/comp_dir differences
remain explicit. Two new negative tests execute, ten prior results are cached;
no production rescue runtime or full installation claim.


### AXGBE, BNXT, BXE, CXGB and QLNX modules (2026-11-02)

The bounded scan of 76 ordinary C files and one generated interface schema finds
zero direct DTrace/SDT/CTR/audit-call candidate lines. Compiled if_bxe and if_cxgb
still contain SDT tracepoint-set and relocation sections through included code;
these sections agree with original Make. This demonstrates why source-only
absence is not an instrumentation-absence conclusion. No probes added. Review
shared driver attach/reset/recovery, queue lifecycle and RDMA completion/error
observability before adding events; avoid per-packet logging or payload leakage.
Live events and alternate options remain unqualified. See
NETWORK-FAMILIES-MODULES-QUALIFICATION.md for retained inventories and exact scope.

## Bounded static rescue runtime (November 2, 2026)

[Actual subset qualification](RESCUE-CORE-PROGRAM-QUALIFICATION.md) proves four
direct object inputs, three native archives and native startup selection; whole
binary bytes equal original generated Make with identical library/startup bytes.
Ten production-application runtime methods execute with LC_ALL=C and DOF init
disabled before startup. Actual main/expand_number header occurrences86 match
Make; libutil member runtime code/relocations/symbols match. The first link failed
on omitted libutil and ran no tests; that evidence is retained. No tracing is
activated, no full rescue install is claimed, and libutil's existing compiler-
policy discrepancy remains a distinct follow-up gate.


### Intel Ethernet modules (2026-11-02)

The bounded source scan of 99 C files and two KOBJ schemas records twenty
DTrace/SDT/CTR/audit-call candidate lines, including comments and macros. Four
compiled modules (if_em, if_ice, if_igc, if_ix) preserve their SDT tracepoint/probe
sections and relocation payloads against Make. Other modules lack these sections
in the recorded profile; inherited subsystem events and alternate configurations
are separate questions. No new probes or live event qualification. Review shared
attach/reset/recovery, VF lifecycle, firmware error/logging and queue allocation
paths for useful events without per-packet logging or payload/credential leakage.
See INTEL-ETHERNET-MODULES-QUALIFICATION.md for evidence and limits.

## Libutil compile-policy correction (November 2, 2026)

No production source/probe changes. All 68 normal/PIC recipes preserve original
WITH_DTRACE and header bytes; 3,778 original/actual consumed-input occurrences
match. Make mutates login_class objects during its later DTrace step; two original
compile-only controls prove native raw allocated sections/relocations exactly,
without comparing unlike partial-link/provider stages. Native before/after DSO
and 34 archive-member runtime sections/relocations remain exact; only three DSO
DWARF sections change. Eleven actual rescue methods run with DOF initialization
disabled before process startup, including head's real expand_number path.
Four PIC object checks and an actual compiler negative validate the feature.
No tracing activated. Full original provider/DOF site/relocation and DSO payload
parity, installed-library tests, live events and complete rescue remain open.
See LIBUTIL-COMPILE-POLICY-QUALIFICATION.md for exact evidence and rejected checks.

### Platform, GPIO and watchdog modules (2026-11-02)

The bounded source scan of 35 C files and one KOBJ schema records 0 explicit
DTrace/SDT/CTR/audit candidate lines, including comments/macros. Compiled section
inventories are retained against original or explicit filename-policy Make controls;
0 modules have preserved compiled SDT/DTrace sections. This does not
establish absence of shared subsystem logging/events or live instrumentation.
Review GPIO/controller lifecycle, watchdog arm/disarm/expiry, sensor access errors,
serial attach/detach and firmware-resource failures with shared subsystem hooks;
avoid excessive polling logs or disclosure of firmware/memory contents. No probes
added. See PLATFORM-FAMILIES-MODULES-QUALIFICATION.md for exact evidence and limits.

### Storage adapter modules (2026-11-02)

The bounded 260-C-file source scan finds twelve DTrace/SDT/CTR/audit candidate
lines, including macros/comments, in MPR/MPS allocation/request/free paths. These
two modules retain compiled probe/tracepoint sections and relocation payloads
against Make. No new/live probes are qualified. Other source-only absences do not
establish absence of shared CAM/storage instrumentation. Review command/error/
recovery, DMA/completion and controller reset/lifecycle with useful shared events;
avoid per-I/O logs and payload disclosure. Four original binary objects have no
source scan coverage; they remain explicit vendor objects. See
STORAGE-ADAPTERS-MODULES-QUALIFICATION.md for scope and retained evidence.

## Eight-program rescue subset (November 2, 2026)

No production C/probe sources changed. Actual RESCUE variants preserve original
source probe exclusions; normal instrumented programs stay separate. Expr uses
the actual original no-header Yacc mode, with exact generated body except 38
producer #line filename fields. All 17 current compiler policies/691 consumed
occurrences and eight original ordered stub/link/crunchide pipelines are bound
to actual bytes. Original Make's identical-input whole static ELF matches native,
including compiled instrumentation contributed by native archives. Twenty-one
real methods execute private files/stdin and disable DOF initialization before
each product starts. No live events or complete original-library/rescue/install
claim. Pwd keeps canonical relative __FILE__ diagnostics; its untouched Make
mismatch and independent compiler filename-policy control are retained. See
RESCUE-EIGHT-PROGRAM-QUALIFICATION.md for current/cached evidence and all gates.

### System and I/O modules (2026-11-02)

The bounded 116-C-file/nine-schema scan finds 57 explicit DTrace/SDT/CTR/audit
candidate lines, including comments/macros, in IOAT/MD/MMC/SDIO/SNP/UART and
image-activation paths. Seven compiled modules (imgact_binmisc, geom_md, mmc,
sdio, snp, uart, xdr) retain probe/tracepoint sections and relocation payloads
against respective Make controls. No new/live probes qualified. Other source
absences do not establish missing shared-subsystem instrumentation. Review shared
request/completion/error/recovery, device lifecycle, terminal and image activation
with useful events; avoid per-I/O logs or payload/credential disclosure. The test
framework is compiled, not executed. See SYSTEM-IO-MODULES-QUALIFICATION.md.

## Fourteen-program rescue subset (November 2, 2026)

Five added original RESCUE variants retain WITH_COVERAGE_DTRACE, genuine native
header producers and object/provider transformations; hostname is untraced.
All six raw/rewritten allocated code and relocation contracts match original
Make. Complete DOF schemas and actual ET_REL function/patch/relocation sites
match; only independently verified FNV path keys and their exactly derived
string/alignment layout differ. No production probe source/checker changes or
artifact rewriting. Thirty-one actual methods disable DOF initialization before
product startup; no registration, live event or full rescue claim. See
RESCUE-FOURTEEN-PROGRAM-QUALIFICATION.md for original/current/cached evidence.

## Network/routing/entropy module cohort (November 2, 2026)

[Qualification](NETWORK-SERVICES-MODULES-QUALIFICATION.md): bounded 186-source scan
records 160 candidate DTrace/SDT/KTR/audit lines, including comments/macros. All
22 modules with actual compiled SDT/DTrace sections retain exact original section
payloads and relocations. No probes were added. This does not establish live
network events, audit completeness or lack of instrumentation elsewhere; follow
up in actual VM/runtime qualification. Raw source/section hashes are retained in
bazel-network-services-modules-review-r1-20261102/observability-review.json.

## Nineteen-program rescue subset (November 2, 2026)

Chflags/chmod/cp/mv/rm preserve original RESCUE and DTrace definitions, actual
header/object producers and all source probes. Six raw/transformed runtime
contracts and 398 consumed pairs are audited, with explicit original assertion
filename controls for chflags/cp. Five complete provider schemas, actual ELF
relocation/function/NOP sites and all DOF fields match except verified FNV path
names and their exactly derived string/alignment extents. Cp sites resolve to
actual utils.o definitions. Forty-three real methods disable DOF initialization
before startup; no live registration/event or installed mv helper claim. The
initial cp -n test expectation failure and unchanged accepted ELF remain bound.
See RESCUE-NINETEEN-PROGRAM-QUALIFICATION.md for source/action/cached proof limits.

## RDMA/InfiniBand/Mellanox modules (November 2, 2026)

[Qualification](RDMA-MODULES-QUALIFICATION.md): bounded 195 physical C/schema-input
scan records two candidate DTrace/SDT/KTR/audit lines. All four modules with actual
compiled SDT/DTrace sections preserve exact payloads and relocations. No probes
were added. Source-line counts include macros/comments; this is not a claim of
missing instrumentation elsewhere, live probe delivery, audit completeness or
RDMA/device runtime behavior. Raw bindings and actual section comparisons:
bazel-rdma-modules-review-r1-20261102/observability-review.json.

## Chelsio modules (November 2, 2026)

[Qualification](CHELSIO-MODULES-QUALIFICATION.md): bounded 50 physical C/schema
input scan records 448 SDT/DTrace/KTR/audit candidate lines (including comments/
macros). All four modules with compiled SDT/DTrace sections preserve exact
payloads and relocations. No probes were added. No hardware/RDMA/TLS/storage
offload runtime, live events, audit completeness or instrumentation-absence
claim is established. Raw bindings: bazel-chelsio-modules-review-r1-20261102/
observability-review.json.

## libutil original static provider (November 2, 2026)

[LIBUTIL-STATIC-ARCHIVE-QUALIFICATION.md](LIBUTIL-STATIC-ARCHIVE-QUALIFICATION.md)
records the separate original logincap provider in the default component archive.
The setusercontext schema/argument mapping and actual ET_REL function/NOP site
at offset 560 pass the unchanged maintained checker. All nine DOF section
payloads/descriptors are accounted for with verified FNV path keys and checked
string/alignment extents. No probes were removed or added; synthetic static
anchor removal applies to this component archive only. Existing default CcInfo
provider semantics, activation/registration, event delivery and audit coverage
remain separate gates. Raw hash bindings and inventories are retained.

## libutil selected static provider (November 2, 2026)

[LIBUTIL-STATIC-CONSUMER-QUALIFICATION.md](LIBUTIL-STATIC-CONSUMER-QUALIFICATION.md)
corrects original missing-provider and native unrelated-provider extraction using
the existing retained anchor. Both exact extraction graphs and logincap schema/
actual relocation/site contracts pass. No probe call was removed or added.
Four safe consumer methods disable registration before process startup and never
call credential-changing functions. Historical rescue full-byte equality is
explicitly rejected for 220 bytes in eleven DOF UTSNAME kernel-version fields;
all other bytes match. No artifact normalization is used. Broader host provenance,
action-cache hermeticity, registration and live events remain open. The prior
archive-only anchor-removal paragraph describes its historical source policy.

## libutil linked DSO payload (November 2, 2026)

[LIBUTIL-DSO-PAYLOAD-QUALIFICATION.md](LIBUTIL-DSO-PAYLOAD-QUALIFICATION.md)
accounts for every allocated section and all nine DOF sections after correcting
PIC order. The unchanged reader verifies original logincap schema and actual
linked function/address/NOP sites. A cross-origin provider/class pair correctly
fails the strict path-key link; no symbol waiver or artifact normalization.
No probes changed or ran. Host provenance/cache hermeticity, registration, live
events and separate debug/source lookup remain open.

## Compatibility/storage/tracing modules (November 2, 2026)

[Qualification](COMPAT-SERVICES-MODULES-QUALIFICATION.md): bounded 125 physical
C/schema input scan records 149 SDT/DTrace/KTR/audit candidate lines, including
comments/macros. Seven modules contain compiled SDT/DTrace sections; all payloads
and relocations match original Make. No probes were added and live firing,
hardware/service runtime and audit completeness remain unqualified. Raw binding:
bazel-compat-services-modules-review-r1-20261102/observability-review.json.

### Wireless/crypto/EFI/SGX module cohort (2026-11-02)

The bounded scan of 453 distinct source/schema inputs records sixteen candidate
SDT/DTrace/KTR/audit lines, including comments/macros. Three compiled modules
contain SDT/DTrace sections; their payloads and relocations match original Make
outputs. No probe was added or removed. This does not establish live delivery,
audit completeness or absence of inherited instrumentation. Evidence:
bazel-final-drivers-modules-review-r1-20261102/observability-review.json;
[cohort scope](FINAL-DRIVERS-MODULES-WORK.md).

### OpenSSL crypto kernel module (2026-11-02)

The bounded nineteen-source scan records no direct SDT/DTrace/KTR/audit candidate
lines under retained patterns, and neither compiled original/native inventory
has SDT/DTrace sections. This does not establish inherited instrumentation
absence or audit completeness. No probes were changed. Evidence:
bazel-ossl-module-review-r1-20261102/observability-review.json;
[module scope](OSSL-MODULE-QUALIFICATION.md).

### VMM kernel module (2026-11-02)

The bounded 185-source inventory records 109 SDT/DTrace/KTR/audit candidate lines,
including comments/macros. Compiled original/native VMM SDT/DTrace section
payloads and relocations match. No probes were changed. Guest execution, live
event delivery and audit completeness remain unqualified. Evidence:
bazel-vmm-module-review-r1-20261102/observability-review.json;
[module/layout/consumer scope](VMM-MODULE-QUALIFICATION.md).

### Linux64 module (2026-11-02)

The bounded 33-source/master scan records 28 SDT/DTrace/KTR/audit candidate lines,
including comments/macros. Original/native compiled SDT/DTrace sections and
relocations match. Native generated syscall payloads and VDSO also match their
originals. No probes are changed; Linuxulator runtime, event delivery and audit
completeness remain unqualified. Evidence:
bazel-linux64-module-review-r1-20261102/observability-review.json;
[module/generated-input scope](LINUX64-MODULE-QUALIFICATION.md).

### libutil original tests and installation (2026-11-03)

The existing default traced libutil composition is preserved. All native test
processes receive DTRACE_DOF_INIT_DISABLE=1 before constructors through maintained
ATF/Kyua adapters. The Kyua inherited-mode environment regression observes that
value at constructor time; its deliberate bad-value TAP result is rejected
without interpreting zero program exit as success. No probe source or credential
operation is changed or executed; the flopen signal-failure control wraps kill
without delivering signals. No live event or cache-hermeticity claim. See
[original test/install scope](LIBUTIL-TEST-INSTALLATION-QUALIFICATION.md).

### ZFS loadable module (2026-11-03)

All 261 unchanged source units (254 C, seven assembly) are native module inputs.
The bounded scan records 115 instrumentation candidate lines including comments
and macros. All eight compiled SDT sections/relocations equal original Make;
the complete plain module also matches whole-file. This preserves observed
compiled instrumentation, without claiming live delivery or complete audit
coverage. No C/probe source changes. See
[ZFS module qualification](ZFS-MODULE-QUALIFICATION.md) and
bazel-zfs-module-review-r1-20261103/observability-review.json.

### Legacy BIOS/BTX assembly products (2026-11-03)

The bounded seven assembly contexts (six physical sources, shared boot0 variant)
have zero recognized call-shaped SDT/DTrace/KTR/audit tokens. Seven complete
objects and flat images are exact original bytes; no assembly or probe source
changes. Artifact tests inspect data only. Boot/runtime event delivery and audit
completeness remain open. Evidence: bazel-legacy-boot-review-r1-20261103/
observability-review.json; [scope](LEGACY-BOOT-QUALIFICATION.md).

### Boot2/BTX startup and corrected source-built btxld (2026-11-03)

Ten physical compiled/textually included C/assembly sources cover seven boot/CRT
objects and btxld's two sources in target/execution configurations: eleven actual
compiler witnesses, 310 original/native consumed pairs. A bounded call-shaped
SDT/DTrace/CTR/audit scan recognizes zero sites; it does not model all preprocessor
instrumentation or live events. Boot objects' complete allocated payloads and
nondebug relocations, btxld allocated/loader contracts, five ordered links and
seven complete generated outputs match original Make proof. Actual source-built
tool input hashes bind the BTX producer; unchanged binary bytes justify its
cached producer reuse after policy correction. No fabricated fresh execution.
Nine install records and CRC-valid debug splits are qualified; separate DWARF
source semantics remain open. No image is executed and no disk, boot, probe,
security or performance behavior is claimed. Details and rejected evidence:
[BOOT2-QUALIFICATION.md](BOOT2-QUALIFICATION.md).

### ARM64/RISC-V routing module expansion (2026-11-03)

Six unchanged C sources implement dummymbuf, fib_dxr and dpdk_lpm4/6. A bounded
physical-source SDT/DTrace/CTR/audit scan finds zero marker candidates; no live
firing or completeness claim. All eight plain modules match original whole-file;
eight CTF/runtime section and debuglink comparisons preserve compiled behavior.
24 actual compilers/3,056 canonical consumed pairs and 32 ordered links match
original controls. Separate debug files differ; debugger source lookup remains
open. No source/probe/audit behavior was changed or executed. Evidence:
bazel-cross-routing-review-r4-20261103/supplement.json and
[CROSS-ROUTING-MODULES-QUALIFICATION.md](CROSS-ROUTING-MODULES-QUALIFICATION.md).

### ARM64/RISC-V firmware composition (2026-11-03)

The unchanged firmw.S/fw_stub.awk and 29 architecture-specific generated
registration C instances have zero bounded SDT/DTrace/CTR/audit marker candidates.
All 29 plain module bytes and 29 CTF/runtime/debuglink comparisons preserve
compiled behavior. All 140 actual compiler contexts and 82 explicit binary-input
bindings pass original controls; no firmware/device/code is executed. Core
firmware registration/load privilege and audit behavior, live firing and complete
provider coverage remain unqualified. Existing amd64 module/debug/install bytes
are unchanged. Evidence: bazel-cross-firmware-review-r1-20261103/supplement.json;
[CROSS-FIRMWARE-MODULES-QUALIFICATION.md](CROSS-FIRMWARE-MODULES-QUALIFICATION.md).

### ARM64/RISC-V input module expansion (2026-11-03)

The bounded 29-source scan finds 7 marker lines. All 52 plain modules match
original Make whole bytes; the 52 CTF/runtime comparisons preserve observed
compiled SDT/provider/probe/tracepoint sections and relocations in 8
instrumented module variants. Four positive provider and four negative
localization tests pass across both architectures/modes. No input device is
exercised. Input ownership, read/write/ioctl/mmap/revoke/grab, injection,
controller decoding, hotplug and detach/lifetime handling remain runtime
follow-up work; source scans and compiled equality do not prove live
probe/audit coverage. Evidence:
bazel-cross-input-review-r1-20261103/supplement.json and
[CROSS-INPUT-MODULES-QUALIFICATION.md](CROSS-INPUT-MODULES-QUALIFICATION.md).

### 2026-11-03 userland SDK target/execution roles

Explicit target/host SDK roles preserve original compiler/target identities and
reject stale/foreign execution inputs. No runtime instrumentation or source
code is rewritten by SDK preparation. The actual cross component action and
loader proofs remain distinct from foreign runtime tracing, complete world
bootstrap and host-provenance hermeticity. See USERLAND-SDK-QUALIFICATION.md.

### ARM64/RISC-V USB serial/input expansion (2026-11-03)

The bounded 29-source scan finds zero explicit SDT/DTrace/CTR/audit marker
lines or matching compiled probe sections in this cohort. All 58 plain modules
match Make whole-file and all 58 CTF/runtime checks preserve observed compiled
artifacts. Four actual known-provider tests resolve USB serial callbacks
through ucom; no target module/device is executed. Keep runtime follow-ups for
tty/open/read/write/ioctl/modem ownership, transfer cancellation/flush,
keyboard/mouse/touchpad event delivery, suspend/resume, hotplug and
detach/lifetime behavior. Framework/FBT coverage and live probe/audit delivery
remain unqualified. Evidence:
bazel-cross-usb-input-review-r2-20261103/supplement.json and
[CROSS-USB-INPUT-MODULES-QUALIFICATION.md](CROSS-USB-INPUT-MODULES-QUALIFICATION.md).

### 2026-11-03 libbz2/bzip2 three-ABI component evidence

Original/native production objects retain exact allocated code/data and runtime
relocation sections for 45 compiler contexts. Source runtime files are unchanged;
no tracing payload is rewritten or suppressed. Native sample execution and
cross host artifact inspection have distinct scopes. Compressed DWARF is now
preserved at the original executable link stage; raw separate debug/source-path
differences remain open. Four ARM64/six RISC-V local mapping-symbol offsets are
bound specifically to nonallocated DWARF sections, with raw diffs retained.
See BZIP2-THREE-ARCH-QUALIFICATION.md for actual witnesses and limitations.

### ARM64/RISC-V USB core/peripheral expansion (2026-11-03)

The bounded 59-source scan records 26 explicit marker lines in cp2112.c,
usb_dev.c, usb_hub.c and usb_transfer.c; 12 module variants retain exact
matching compiled SDT/tracepoint sections. Other scanned sources have no
matching explicit markers; framework/FBT completeness and live probe/audit
delivery remain open. Artifact provider tests cover actual USB
controller/storage/GPIO consumer edges. Runtime follow-ups include enumeration,
interrupts/DMA, transfer cancellation, GPIO/I2C, mass-storage I/O/eject,
gadget/templates, video/framebuffer, hotplug and suspend/resume/detach
lifetime. See
[CROSS-USB-CORE-MODULES-QUALIFICATION.md](CROSS-USB-CORE-MODULES-QUALIFICATION.md)
and bazel-cross-usb-core-review-r1-20261103/supplement.json. No instrumentation
source changes or live module loads occur.

### bzip2 recovery/package family on three ABIs (2026-11-03)

The batch changes build/installation/test declarations without runtime C or
instrumentation changes. Exact allocated sections and runtime relocation checks
cover all 48 production objects and nine linked DSO/program/recovery payloads;
actual consumed inputs and twelve expanded links are retained. Sixteen declared
test invocations include host-only cross artifact inspection and safe native
multiblock recovery/CRC negatives against the selected library; independent
original native recovery also passes. This proves no live probe, audit-delivery,
foreign runtime or framework tracing completeness. Package timestamps and
separate DWARF/source lookup remain explicit. See BZIP2-FAMILY-QUALIFICATION.md.

### Cross-target I/O-bus expansion (2026-11-03)

A bounded 77-source scan records eleven explicit marker lines in iiconf.c and
four matching compiled iicbus probe-section variants. Other sources lack
matching explicit markers in this scan; framework/FBT completeness, live probes
and audit delivery remain unqualified. Artifact tests cover actual 1-Wire
consumer/exporter edges and reproduce the previous localization defect. Runtime
follow-ups cover GPIO events/permissions, I2C/SMBus arbitration/timeouts,
RTC/sensors, 1-Wire discovery/CRC/errors, PWM, SPI/flash and
attach/detach/suspend lifetime. Untouched and filename-controlled Make
references remain distinct. See
[CROSS-IO-BUSES-QUALIFICATION.md](CROSS-IO-BUSES-QUALIFICATION.md).

### libz on three userland ABIs (2026-11-03)

Owner-local build/install/test declarations preserve runtime C and existing
instrumentation. All 96 production objects and three DSO allocated payloads
match independent original controls, with actual input and link bindings.
Native upstream and BSD-wrapper tests plus immutable selected-DSO loader traces
pass; cross artifacts are inspected by native tools. This establishes no live
probe delivery or foreign runtime claim. Header producer identity was checked
even when bytes matched. Separate DWARF/source lookup and full-world consumers
remain open. See ZLIB-THREE-ARCH-QUALIFICATION.md.

## Network protocol/interface cross-target checkpoint (2026-11-03)

The 28-module ARM64/RISC-V cohort preserves 157 candidate marker lines across
84 bound physical C sources and exact compiled instrumentation contracts in
68 variants. The 71 sources without direct matched markers remain candidates
for operation-specific review; shared tracing may already cover them. The
actual 344 compilers/55,296 consumed pairs preserve original definitions and
forced-header policy. No C implementation or probes changed. Live firing,
audit delivery and enabled/disabled costs remain open. See
[CROSS-NETWORK-PROTOCOLS-QUALIFICATION.md](CROSS-NETWORK-PROTOCOLS-QUALIFICATION.md)
and the retained observability-r1.json source/line inventory.

### Private zstd on three userland ABIs (2026-11-03)

The batch changes owner-local build/install/test declarations and a narrow
original-source export, with no runtime C or instrumentation edits. Actual
233-context/9,937-input checks and six raw linked allocated comparisons preserve
the selected original implementation under explicitly recorded same-source
filename-policy controls. Ordinary filename mismatches are retained, not
normalized away. Original visibility, pthread, PIC and ARM64 workaround policies
are explicit. Five declared tests and independent native CLI replays pass, with
selected-library loader traces; foreign execution, live tracing delivery and
full framework coverage are not claimed. Separate DWARF/source lookup remains
open. See ZSTD-THREE-ARCH-QUALIFICATION.md.

### Cross-target storage modules (2026-11-03)

The qualified component and family reviews retain 93 physical primary source
hashes and 65 lexical marker lines
in bazel-cross-storage-buses-work-r1-20261103/observability-r1.json. Actual shared
and child compiler reviews bind 56,434 canonical consumed pairs. No runtime C or
probes changed. The lexical inventory does not establish instrumentation
completeness or absence elsewhere. Runtime follow-up must exercise CAM command
errors, timeouts/reset, DMA/interrupts, hot removal, MMC/SDIO and fabric
reconnection with enabled/disabled tracing costs. Live firing/audit delivery,
full systems and performance remain open; see CROSS-STORAGE-BUSES-QUALIFICATION.md.

### Complete original cross-kernel baseline (2026-11-03)

The actual ARM64/RISC-V built-in compiler catalogue retains 2,054 distinct
physical primary source files and 3,772 lexical DTrace/SDT/audit marker lines in
bazel-cross-kernel-policy-catalogue-r1-20261103/observability.json. The successful
original dependency audit covers 408,447 pairs, including generator compilers.
No probe/source changes are made. Lexical counts do not prove instrumentation
completeness, absence, live firing or audit delivery. Native cross-kernel
DTrace generation, runtime tracing and enabled/disabled CPU/memory/I/O costs
remain qualification gates; see CROSS-KERNEL-BASELINE.md.

### Default libmd prerequisite on three ABIs (2026-11-03)

No runtime digest source or tracing policy changes. Actual regular/PIC compiler
inputs, per-source optimization/assembly policy and archive extraction are bound
for 158 contexts/4,762 consumed pairs. Native static/shared digest reference
checks pass; target ABI/archives are inspected with declared host tools for
foreign builds. This establishes neither instrumentation completeness nor live
probe/audit delivery. Whole-system consumer rebuilds, foreign execution,
separate DWARF/source lookup, cache and performance remain open. See
LIBMD-THREE-ARCH-QUALIFICATION.md for the ordinary versus explicit original
filename-control boundary and rejected SSP/header-origin policy evidence.

### Native common cross-kernel owners (2026-11-03)

The selected common/crypto cohort retains hashes for 49 physical primary C
sources in bazel-cross-kernel-common-work-r1-20261103/observability.json. The
existing lexical observation finds zero DTrace/SDT/audit marker lines in these
files; that does not prove instrumentation absence or establish a requirement
for direct probes in each support routine. Review higher-level entropy/crypto
request and error paths when qualifying live tracing/audit delivery. No C or
probe edits occur. Actual 282-context/19,054-pair input review preserves source
identities; CTF/runtime object contracts match original Make. Live firing and
instrumentation completeness/cost remain open; see CROSS-KERNEL-COMMON-QUALIFICATION.md.

### XZ/liblzma on three ABIs (2026-11-03)

No runtime C or tracing policy changes. Actual production compiler policies,
header origins and 46,575 consumed-file/digest pairs are retained for 561
contexts; real static-consumer variants separately bind 63 contexts/5,079 pairs.
All production linked allocated payloads match untouched originals, and native
single/two-thread compression and error-path replay matches raw original output.
These checks establish neither instrumentation completeness nor probe/audit
delivery or cost. Foreign runtime, separate DWARF/source lookup, full-world
consumers, bootstrap/cache and measured performance remain open. See
XZ-THREE-ARCH-QUALIFICATION.md for accepted evidence and rejected candidate
header/link policies; no filename or diagnostic output is rewritten.

### 2026-11-03: cross-kernel VM built-ins

The selected 24 physical VM C sources retain their original hashes and 122
existing lexical DTrace/SDT/audit marker lines. Across 96 ARM64/RISC-V plain
and CTF/debug configurations, allocated sections, named symbols and runtime
relocations match original Make; all 48 CTF payloads match. See
CROSS-KERNEL-VM-QUALIFICATION.md and the retained work-root observability.json.
This preserves compiled instrumentation but does not prove complete coverage,
live probe firing, authorization outcomes or workload/performance behavior.

### BSD XML on three ABIs (2026-11-03)

Runtime C and existing parser fixture sources remain unchanged. Thirty actual
compiler contexts retain original policy and 1,020 consumed-file/digest pairs;
allocated sections/runtime relocations match untouched originals for 24
objects and independent source-filename controls for six xmlparse objects.
All linked DSO allocated payloads match those controls without rewriting.
Native parser tests exercise streaming namespaces, entities and error handling;
these checks do not establish instrumentation coverage, probe delivery or cost.
Separate DWARF/source lookup, foreign execution and full-world consumers remain
open. See BSDXML-THREE-ARCH-QUALIFICATION.md.

### 2026-11-03: cross-kernel network built-ins

The selected 89 physical network C sources retain their hashes and 124 lexical
DTrace/SDT/audit marker lines. All 350 ARM64/RISC-V plain and CTF/debug object
configurations preserve original allocated sections, named symbols and runtime
relocations; all 175 CTF payloads match. The provenance-comment header
differences are independently controlled and recorded, not rewritten. See
CROSS-KERNEL-NETWORK-QUALIFICATION.md and the work-root observability.json.
This is compiled instrumentation preservation, not live probe or audit
completeness, network runtime, or performance qualification.

### 2026-11-03: cross-kernel core source owner

All 212 physical primary sources match original build hashes. The retained
work-root observability.json records 1,813 lexical marker lines using
DTRACE|SDT_|AUDIT_|audit_, including declarations, calls and comments, and lists
sources without direct markers for semantic follow-up. No runtime C/probe
changes occur. All 842 object configurations retain original allocated bytes,
symbols and runtime relocations, with exact CTF payloads or matching absence.
See CROSS-KERNEL-CORE-QUALIFICATION.md. This preserves compiled instrumentation;
live tracing/audit delivery, whether particular operations need more coverage,
and enabled/disabled runtime cost still require qualification.

### 2026-11-03: rejected nullfs CTF object/type mappings

Strict composite module review finds five ARM64 CTF object/type associations
change incorrectly at native export localization. SDT probe/provider and sysctl
records are among the affected globals. Primary C/probe sources are unchanged;
this demonstrates why matching code bytes or lexical markers cannot prove
instrumentation metadata correctness. Raw stage-specific ctfdump output and
symbol/type lists are retained in the module execution-runtime work root.
Correct and qualify the transform pipeline, including semantic controls for
Make and all supported architectures, before closing module instrumentation.
See KOBJ-EXECUTION-RUNTIME-QUALIFICATION.md. No live probe delivery is claimed.

The follow-up identifies stale foreign SDK tools: the identity-preserving CTF
objcopy source fix is already committed (d7f9be55deb). The maintained 65-case
format suite passes on the unchanged native r4 tool and rejects both foreign
r4 tools on localization. Refresh/qualify the foreign cross-tools and new SDKs;
keep the old failures. No new probe edits, fuzzy type matching or transform-order
workaround is required. Actual post-refresh instrumentation remains unqualified.


### 2026-11-03: three-architecture libcrypto core checkpoint

This checkpoint changes only Bazel metadata and artifact tests; original C and
assembly sources and their instrumentation remain unchanged. All 5,826 object
contexts preserve allocated payloads/runtime relocations against explicit
original filename-policy controls; full DSO allocated payloads/symbols match.
This does not establish tracing or audit delivery. No new probe/audit coverage
is claimed for libcrypto; semantic assessment of operations needing additional
coverage, recursive OpenSSL and runtime/performance remain open. Separate
DWARF/source lookup remains open, including RISC-V debug-local symbol offsets.
See LIBCRYPTO-CORE-THREE-ARCH-QUALIFICATION.md for retained rejections and scope.


### 2026-11-03: real foreign module CTF rejection after tool refresh

No runtime C/probe sources changed. Both refreshed stage objcopy tools pass
format checks and preserve expected nullfs SDT types through localization in
captured-action replay. The final shared link drops the CTF symbol-table link;
RISC-V replay additionally changes 106 object associations, including expected
SDT types. New maintained host artifact tests accept native nullfs but reject
both actual foreign profiles. This is a real metadata preservation gate, not
live tracing/audit qualification. Correct exact linker symbol provenance and
rerun original/native controls; do not disable CTF or waive the test. See
CROSS-MODULE-CTF-QUALIFICATION.md for precise SDK/profile scope and retained data.

## Private EFI Lua context (2026-11-03)

The same 31 source units now compile in separate regular/private EFI contexts.
The private policy retains verifier and verified-source imports while captured
regular archive bytes remain unchanged. Source/provider inventory is shared;
no existing DTrace/BSM source was omitted. Host artifact/ABI checks establish no
firmware diagnostic delivery or verification failure behavior. Those remain
runtime gates for the completed loader.

## EFI support library (2026-11-03)

All 19 selected units per architecture retain the maintained firmware disk,
network, console, clock, character and EFI variable interfaces. The source/recipe
inventory has no DTrace provider or BSM audit source to carry forward in this
pre-kernel archive. No assertion was disabled to obtain comparison equality;
relative assertion filenames remain an explicit raw difference. Actual firmware
I/O, variable failures and diagnostics require completed-loader VM/runtime tests.
Host artifact tests and filename controls do not close those runtime gates.

## Loader FDT contexts (2026-11-03)

Nine vendor sources, the loader command and EFI platform wrapper retain their
original inventories and diagnostics. The maintained recipes contain no DTrace
or BSM source to omit in these pre-kernel contexts. AMD64 tests execute real
vendor tree/overlay algorithms, not loader command or firmware callbacks. Actual
DTB acquisition, command failures, overlays/fixups and boot handoff diagnostics
remain complete-loader runtime/VM review items.

## Standalone Ficl candidate (2026-11-03)

All fifteen maintained source units, assertions and the generated softword entry
point are retained. The Make recipe has no DTrace provider or BSM audit source
for this pre-kernel interpreter. The recipe test checks generation, not execution
of Forth words or loader commands. Interpreter failures, console behavior,
verification diagnostics and boot handoff remain runtime review items. Absolute
versus relative assertion filenames remain an explicitly recorded difference;
assertions were not disabled to obtain matching comparisons.

## Cross and private EFI Ficl contexts (2026-11-03)

One source inventory now produces separate shared/private objects on AMD64,
ARM64 and RISC-V. Verifier imports are present only in the selected contexts;
no assertion or source diagnostics were suppressed. Ninety object-output action
bindings and original compiler controls cover compilation, not execution of
Forth words, loader verification failures or firmware handoff. There is no new
DTrace/BSM provider source in these maintained pre-kernel recipes to carry over.
Interpreter and boot diagnostics still need runtime review.

The AMD64 verifier-disabled variant also passes; its shared archive stays byte
identical across the EFI toggle. Restoring the setting reproduces the private
archive bytes, and a separate repeat reuses compiler/archive outputs. These build
checks do not execute failure diagnostics or establish system-wide cache/perf.

## Regular standalone library candidate (2026-11-03)

The full 191-unit AMD64 regular inventory retains tslog, panic/assert diagnostics,
network/filesystem I/O, allocator, compression, GELI and ZFS sources. Per-source
options retain Make's three Rijndael NDEBUG definitions. No additional diagnostic
or assertion suppression was introduced. No separate DTrace provider or BSM
userland audit source is selected by this pre-kernel recipe. Actual loader I/O,
error diagnostics, entropy/verification and boot timing remain runtime/VM review
items; original object/code comparisons do not close those gates.

## Cross regular and private EFI standalone library (2026-11-04)

Regular ARM64/RISC-V and private AMD64/ARM64/RISC-V EFI preserve the selected inventories,
ABI options and existing three Rijndael NDEBUG definitions. The private source
selection retains verifier, PCR, UEFI variable/database interfaces and self-test
code. Actual generated input/object/archive chains are qualified, including
one-object manifest-name invalidation. Header framing/reference tests do not
execute firmware trust decisions, certificate/key rotation, device I/O, loader
panic/error paths or measured-boot delivery. Those remain full-loader runtime/VM
review items. No new assertion or diagnostic suppression was introduced.

## Loader font/help generation (2026-11-04)

The execution converter retains its original vtfontcvt/lz4 sources and diagnostic
paths. The maintained Make recipe selects no dedicated DTrace provider or BSM
source for this offline conversion. Help continues to use the original AWK
algorithm; errors propagate through failed Bazel actions, and malformed-script
coverage rejects partial successful output. No assertion or diagnostic was
suppressed. These generation checks do not exercise final loader commands,
firmware I/O or boot failure diagnostics; those remain runtime qualification.

## Loader version generation (2026-11-04)

The original version algorithm and C payload framing are retained. Missing
revision/invalid metadata fail the build; no version, user, host or clock fallback
is manufactured for native actions. Reproducible mode skips unused host metadata
calls. This offline generator has no dedicated DTrace provider or BSM source;
firmware/loader failure paths still require final runtime qualification.

## EFI entry source review (2026-11-04)

All 58 selected AMD64 entry sources retain their original implementations, command
registration, diagnostics and assertion policy, including startup exceptions,
consoles, graphics, disk/network, verifier/error paths and Lua integration. The
Make profile adds no dedicated DTrace provider or host BSM audit integration to
this firmware executable. No provider or audit source was dropped during native
compilation; adding host audit hooks to this firmware stage is not appropriate.
Actual diagnostic output and failure behavior still require final firmware/VM
qualification. Assertion filename differences are recorded, not normalized away
in production. See LOADER-ENTRY-QUALIFICATION.md.

## EFI final ELF link (2026-11-04)

The complete selected entry object order and normal private archive extraction
preserve linker-set command registrations and original diagnostic/assertion code.
The final payload comparison checks allocated section bytes, addresses, program
headers and symbol closure against an independently linked original under the
recorded filename controls. No dead-code policy, assertion suppression or runtime
audit/provider substitution was added. Firmware diagnostic execution still needs
VM qualification. See LOADER-LINK-QUALIFICATION.md.

## Loader PE/debug transformations (2026-11-04)

Debug splitting preserves every runtime ELF section and the PE action preserves
Make's command/Lua linker-set policy. The source-built elfcopy retains original
error handling and ELF/PE algorithms. Its libc/libthr dependency retains DTrace
provider generation, including the real full dtrace tool closure; no probe or
provider was suppressed to reduce build time. Runtime diagnostic execution and
firmware errors still require VM tests. PE signature/key policy is not proven by
conversion equality. See LOADER-PE-QUALIFICATION.md.

## EFI boot1/gptboot source review (2026-11-04)

The twelve actual entries retain the original protocol selection, UFS/ZFS reads,
GPT decisions, verifier calls, diagnostics and warning/assertion policy. gptboot's
EFI_DEBUG and its local ZFS exclusion match the maintained Make policy. Neither
original firmware profile supplies a host DTrace provider or BSM source; none is
dropped by native compilation. Actual firmware/filesystem/device/error execution
still needs runtime qualification. See EFI-BOOTSTRAP-QUALIFICATION.md.

## EFI Forth/simple entry review (2026-11-04)

Both interpreter source selections and all 116 entries retain existing command
registration, verifier calls, error reporting and assertion/warning policy. Forth
uses the real private Ficl library and version input; simple has no interpreter
archive. No firmware-side provider or host audit source is removed by the native
model. Original compiler controls account for filename strings without production
assertion suppression. Actual interpreter/device/failure execution remains a
firmware qualification gate. See EFI-INTERPRETERS-QUALIFICATION.md.

## Cross Lua EFI entry and host DTrace ABI review (2026-11-04)

The ARM64/RISC-V 48-entry profiles retain tslog, verifier/verity command sources,
FDT selection, startup assembly and original freestanding assertion policy.
Original filename controls explain diagnostic strings; production assertions stay
enabled. No host BSM audit or DTrace firmware provider is removed. Actual loader
commands, error delivery and firmware diagnostics remain runtime qualifications.

Cross qualification exposed host libarchive DTrace linking a target drti.o.
The consumer C/C++ toolchain now selects this runtime artifact for all thirteen
source-owned providers; execution tools use their native toolchain and cross
programs use the target toolchain. Full cross loader builds pass with probes
enabled. Final compiler/input audits cover the 96 entry producers, not runtime
host probe firing. See CROSS-EFI-LOADER-QUALIFICATION.md for retained failures,
current artifact checks and open runtime/performance gates.

## Boot data and font conversion review (2026-11-04)

Original Lua/Forth script inventories, secureboot.lua, loader defaults, font data,
logo and manuals are retained as source-owned payloads with Make byte comparisons.
No firmware command logging/verifier code is rewritten or probe/audit source dropped.
Font conversion uses the actual native vtfontcvt and declared ordered BDF inputs;
no generated font is substituted from an SDK. Actual firmware scripts, diagnostics,
font rendering and failure paths remain runtime qualifications. Cross compiled path
strings are checked in allocated target sections, alongside installed destinations.
The new artifact tests and cache checks do not claim DTrace firing or BSM delivery.
See BOOT-DATA-QUALIFICATION.md.

## Cross EFI boot1/gptboot review (2026-11-04)

The native migration preserves original boot1/gptboot sources, verifier calls,
EFI diagnostics and local EFI_DEBUG/ZFS distinctions. No firmware probe or BSM
source is removed to obtain a passing build. Host artifact tests inspect binaries;
they do not prove firmware error delivery, probe firing or audit delivery. Runtime
qualification remains open. See CROSS-EFI-BOOTSTRAP-QUALIFICATION.md.

## ARM64/RISC-V EFI Forth/simple migration (2026-11-04)

The variants retain original entry sources, verifier, filesystem/network and
firmware diagnostics. The private Ficl interpreter and version.veriexec input
remain explicit for Forth; simple retains ordinary version and FDT help. No
DTrace or BSM source is removed. Artifact parity and host tests do not prove
firmware diagnostic delivery, probe firing or runtime audit behavior. See
CROSS-EFI-VARIANTS-QUALIFICATION.md; firmware/runtime qualification remains open.

## Freestanding toolchain closure (2026-11-04)

No boot, kernel, DTrace or BSM source is removed. Native execution tools retain
their userland toolchain and DTrace context; boot targets select explicit native
freestanding toolchains. All fifteen selected EFI images retain their earlier
bytes. Configured input counts do not qualify runtime probe/audit delivery or
physical resource consumption. See FREESTANDING-TOOLCHAIN-QUALIFICATION.md.

## Managed action-cache and installer materialization review (2026-11-04)

Only the bootstrap installer gains declared build runtime paths. Its existing
BOOTSTRAP_XINSTALL policy remains; the production installer and its DTrace
provider sources are unchanged. Canonical archive restoration and actual staged
link tests do not establish probe firing or audit delivery. No source/provider
is removed to seed the cache. Runtime and full-system tracing gates remain open.

2026-11-04: The shared Ficl softcore AWK generator declares its logical C filename
with #line 1 before the original output body. Make and Bazel retain original body
line numbers; assertion diagnostics no longer embed a Bazel configuration path.
No DTrace provider, probe, audit hook or service authorization behavior changes.
Firmware execution and separate-debug/source lookup remain explicit gates.

2026-11-04: The IA32 libefi context preserves original assertions and per-file
warning policy. No production macro filename mapping, NDEBUG, DTrace probe or
audit hook change was introduced. Teken's raw assertion filename difference is
retained and independently controlled. The new runfiles guard prevents a test
from silently consuming the wrong configured ABI.

2026-11-04: IA32 standalone contexts preserve the original i386 ffs_subr-only
size policy and existing three Rijndael NDEBUG selections. No extra assertion,
DTrace probe or audit hook is removed. The six assertion filename differences
remain raw and are explained by isolated original compiler controls, not maps
in production. Target execution and separate-debug/source lookup remain open.

## IA32 interpreter contexts (2026-11-04)

The regular and private EFI Lua/Ficl DO32 contexts reuse the existing selected
source inventories; no probe or audit source is removed or replaced. These run
in the loader rather than the running kernel's DTrace/audit environment. This
batch adds no new tracing facility. EFI Lua now preserves the loader's
authenticated-source admission checks on IA32 as well as native width. Archive
contracts and compiler records are inspected; firmware execution remains open.

## Complete IA32 EFI Lua construction (2026-11-04)

The 56-object entry graph retains the existing loader verification commands and
source checks, and preserves MI sources shared with the qualified native-width
loader. IA32 uses its actual long-mode setup/trampoline sources; AMD64 exception,
trap and multiboot sources are not substituted. No DTrace or kernel security-audit
provider source is removed or disabled. Host checks inspect actual ELF/PE output;
firmware execution and observation of authentication failures remain open. A
real-image ABI test found the converter's PE32+ header defect; the test remains
strict and the shared producer is fixed for Make and Bazel.

## BIOS libi386 platform archive (2026-11-04)

The thirty original BIOS, PXE, console, boot-information and trampoline sources
remain intact. There is no kernel DTrace/audit provider in this preboot archive;
this migration does not remove or disable one. Disk diagnostics remain a typed
per-source build option and are not treated as security audit delivery. Native
archive/API checks and original compiler controls cover construction only; BIOS
execution, PXE behavior and hardware console/disk observation remain open.

## BTX startup object (2026-11-04)

The original btxcsu, btxsys and btxv86 assembly sources are unchanged. Explicit
ELF32 standalone compilation replaces the hosted ABI construction. Startup and
system-call trampoline symbols and relocations match original Make; no tracing
or audit provider is removed. The host test inspects startup ordering and debug
integrity. BIOS execution and guest observation remain open.

## Complete default BIOS Lua producer (2026-11-04)

The original 36 entry C sources and their included ELF templates remain intact;
no assertion, provider or security-audit path is removed to make artifacts match.
The selected regular verifier-disabled profile is explicit; other source profiles
are incompatible pending qualification. The two BTX assembler sources are
unchanged while their build context becomes the correct standalone ABI. The
static-client strip removes an invalid inherited startup debug-link metadata
record in both Make and Bazel; executable load segments are preserved. Construction
and archive tests do not provide BIOS execution or runtime audit delivery evidence.

## Standalone legacy BIOS ABI correction (2026-11-04)

The five boot0/serial/MBR/protective-MBR/cdboot declarations now select the actual
i386 standalone ABI. All original assembly and diagnostics remain unchanged;
fresh Make objects and flat images are whole-byte identical. No OS DTrace/BSM
provider is removed or disabled. Host artifact tests do not execute firmware or
prove event delivery. Non-default boot-policy and firmware/runtime checks remain
open; see LEGACY-STANDALONE-QUALIFICATION.md.

## GPT/ISO BIOS boot consumers (2026-11-04)

The original GPT/ISO program, GPT loader, serial, disk and console sources and
included filesystem/GPT C templates are unchanged. The native migration retains
their diagnostic and failure paths; no assertion is disabled to match Make. These
preboot components have no OS DTrace/BSM provider to move. The ISO size failure
remains an actual build-action failure. Artifact/option controls do not establish
BIOS disk/console execution, firmware observations or live audit delivery.

## GPT/ZFS BIOS consumer (2026-11-04)

The ten original program/serial/console/cache/device/disk/partition/ZFS command
compiler contexts retain their original sources and diagnostics. In particular,
disk.c's assertion is enabled; an independent original compiler filename control
explains the diagnostic string difference without suppressing it. Existing
BOOT2/GPT/MBR/ZFS/GELI policy and the explicit zfsimpl.c Make prerequisite remain
declared. No OS DTrace/BSM provider occurs in these preboot sources. Matching
compiler/image contracts do not qualify BIOS/ZFS runtime or live audit delivery.

## PXE BIOS consumer (2026-11-04)

Original pxeldr.S and its keyboard/serial/argument/handoff paths are unchanged.
All four console-selector object/prefix variants equal actual original Make
bytes. No OS DTrace/BSM provider occurs in this preboot assembler; host image
checks do not prove firmware/network execution or event delivery. The original
client size guard remains an actual action failure, and unqualified interpreters
are rejected rather than silently replaced.

## Shared BIOS interpreter family (2026-11-04)

All 108 original Lua/Forth/simple entry compiler contexts preserve C/assembly,
assertions and preboot diagnostic paths. Two new entry assertion filename
controls and original library controls explain allocated diagnostic strings;
no assertion-disable flag is introduced. The default/explicit alias and PXE
changes select real producers and preserve source-defined help ownership.
These artifact checks establish neither firmware/interpreter execution nor OS
DTrace/BSM delivery. Graphical/verifier and full runtime coverage remain open.


## AMD64 kboot platform library (2026-11-04)

The eight original sources retain startup, Linux syscall assembly and diagnostic
behavior. Original Make declares no DTrace provider, FIDL binding or installed
program for this internal archive; no instrumentation was dropped by conversion.
Artifact/API checks do not establish Linux syscall runtime behavior, DTrace/BSM
delivery or complete loader startup. Runtime and complete kboot remain open.


## AMD64 Lua kboot consumer (2026-11-04)

All 39 original contexts preserve the loader commands, console, Linux host I/O,
ELF loaders, Lua bindings and existing tslog source. The original component has
no DTrace provider or FIDL binding; no such generator was dropped. Filename-only
controls preserve assertions, including relocation addends affected by string
lengths. Artifact/install checks do not qualify Linux syscall/kexec execution,
DTrace/BSM delivery or normal OS startup. The prior library-only checkpoint's
missing consumer is now covered for selected construction, with runtime open.


## Hosted userboot harness (2026-11-04)

The actual original callback interface and C harness retain their behavior.
Original metadata declares no DTrace provider or FIDL generator for the harness;
none is omitted. Three actual usage/library/disk error-path executions establish
only those host behaviors. Native interpreter shared objects, callback execution,
guest/kernel startup and DTrace/BSM delivery remain unqualified.


## Native userboot shared-object construction (2026-11-04)

Both 42-source variants carry forward original command/console, environment,
interpreter, ELF/ZFS and tslog sources. Original variant metadata declares no
DTrace provider or FIDL generator; none was omitted. Both real interpreters now
execute selected console/environment callbacks through the original hosted
harness. Those empty-root checks do not establish scripted/guest/kernel startup
or DTrace/BSM delivery. Full linked-image controls and alternate profiles remain
required by the construction checkpoint.


## Userboot image parity and extracted Forth alias (2026-11-04)

Current original link controls preserve all native allocated code/data and ELF
load segments. Current Ficl diagnostic line/file behavior is compared from fresh
generation, not an obsolete filename control. Reproducible Make generation no
longer reads the host clock for its comment. The extracted automatic-default
Forth alias exercises original console/environment callbacks; scripted/disk/guest
startup and DTrace/BSM delivery remain open.


## usr.bin component archive closure (2026-11-04)

The six archive additions retain existing native producers and manifests; no C,
DTrace/FIDL generator, probe or audit integration changes. Gzip's existing traced
producer remains in its dependency graph. The bc/dc producer rename preserves
actual script bytes and installed/Kyuafile names. Artifact/recovery/package checks
do not establish full usr.bin, OS probe delivery or system runtime/performance.


## LLVM and usr.bin test-root family composition in progress (2026-11-04)

The current work changes component selection and installation composition, not
LLVM compiler contexts, FIDL/DTrace generation or audit event definitions.
Retain each selected producer and reject duplicate installed destinations;
archive grouping does not prove probe firing or security audit delivery. The
usr.bin root installs the unchanged source-owned automatic Kyuafile rather than
inventing a second child-test allowlist. Native/archive/runtime qualification is
pending; complete installed tests and OS observability remain open.


## usr.bin parent composition checkpoint (2026-11-04)

The native parent now accounts for the selected production owners. Structural
comparison proves 192 leaf edits only grant their installation archive to the
source-owned parent; no compiler, DTrace/FIDL, installation-content or audit
policy change is hidden in those edits. Parent selection is native source policy,
not runtime Make discovery. The incomplete original installed-test hierarchy
and seven unconverted optional programs remain explicit gates. Configured owner
analysis does not establish runtime probe firing, audit delivery or full OS
qualification. Preserve those checks through complete world/kernel assembly.


## Generic usr.bin Kyuafile export correction (2026-11-04)

The missing source visibility grant now admits the usr.bin subtree exactly as
bin/sbin/libexec were admitted. The actual archived generic Kyuafile and regress.m4
match original Make bytes, 0444 root/wheel modes, package tags and the 0755 test
directory. No probe, audit policy, child discovery or runtime code is altered.
This closes the root metadata export; complete child suites and runtime
observability checks remain open.


## Original TAP test installation batch in progress (2026-11-04)

The shared installation helper preserves eleven original suites and their
fixtures/metadata, retaining existing native sample/runtime declarations. It
does not rewrite programs, test scripts, probes, generators or audit events.
Configured archive analysis is not suite execution; original installation and
actual archived content comparisons remain pending. Full installed tests and
probe/audit runtime checks remain open.

## Heimdal roken/vers/compile_et candidate (2026-11-04)

The three original component Makefiles contain no DTrace provider or audit-link
selection; no original instrumentation source was removed in this conversion.
The candidate adds no probes/audit events. Error-table generation is a build
operation; absence of dedicated security audit events is not by itself a defect.
Roken includes network/process/file helpers used by other consumers: a separate
operation-level instrumentation review remains necessary when those consumers
are qualified. No runtime probe firing or audit-delivery coverage is claimed.

## Process-library installation contributions (2026-11-04)

This batch adds metadata, archives and a self-process test; it changes no original
library C, CDDL/ZFS/CTF conditions or provider definitions. Original libproc,
libprocstat and librtld_db Makefiles declare no component DTrace provider to carry
over. The separate usr.bin/procstat processquery provider and its native generation
remain present and unchanged; installation comparisons do not establish probe
firing. libproc's process creation/ptrace and runtime-linker operations still need
operation-level audit-delivery/probe review with the original process-control
suite. The read-only self-process test does not close that coverage question.

## Native AMD64 libthread_db (2026-11-04)

The four original sources and both linker-set agents are carried forward. The
original Makefile declares no dedicated DTrace/audit provider. The library delegates
process/thread control to the real debugger's ps_* callbacks; matching imports
are retained and no callback substitute is linked. Thread/register/TLS/event and
ptrace audit/probe delivery must be qualified with that debugger integration.
Build/install/version comparisons do not close runtime observability coverage.

## Capsicum helper and protobuf parent (2026-11-05)

This batch changes native build/installation/test declarations only. It preserves
the original helper header, protobuf implementation sources and Capsicum ATF
assertions. Four real C/C++ stream restriction cases pass on the host. These
cases check narrowing and failure behavior, not audit-event delivery. The Make
owners add no dedicated provider inventory here; capability/audit/probe delivery
and the consuming services remain separate runtime qualification requirements.

## libxo parent composition (2026-11-05)

The original library/CSV sources and leaf recipes contain no DTrace provider or
BSM audit call to preserve. Parent composition changes no implementation or
instrumentation policy. xo_syslog.c remains in the native library, with its
existing send/reconnect and logging hooks; formatted output and CSV tests do not
exercise structured syslog delivery, retries or loss reporting. Record those as
runtime qualification work alongside the original functional suite. No invented
probe or audit event is added merely to satisfy a migration inventory.

## libcasper production parent and connection cases (2026-11-05)

The original nine libraries retain their DTrace source/probe macros, WITH_DTRACE
selection, object rewriting and provider linkage. Fresh native/original emitted
inventories match nine providers, thirty-five schema entries and sixty-eight
ordinary sites; all function addresses/ranges and patched bytes validate for
each build. See CASPER-PARENT-COMPOSITION-QUALIFICATION.md. Native connection
cases pass with tracing disabled at runtime; no provider registration/live firing
or tracing-overhead claim follows. Service command allow/deny probes must still
be exercised with actual service requests and tracing in a qualified environment.

No BSM audit call appears in the selected original library/service C sources or
leaf recipes. Request decision probes are not security-audit delivery evidence;
application/service audit policy and loss/error behavior remain an open runtime
review item. This batch adds no invented event and changes no probe payload.

## AMD64 startup and administration-script batch (2026-11-05)

No production C, assembly or shell implementation changes occur in this batch.
Startup object contracts preserve allocated code/data/notes and relocation
bindings, including repeated note sections, against current original Make.
Existing constructor/destructor/TLS/errno cases execute; no synthetic DTrace or
BSM hook is added to startup. Script, data and manual bytes match original Make
for eight administration owners. Existing logging/reporting and calls to audited
account/service tools remain in those original bytes; this is not proof of audit
delivery or service/user-management behavior. Those scenarios require the actual
installed runtime/VM qualification, not host account or service changes.

## Fwget and periodic installation declarations (2026-11-05)

This candidate adds explicit native installation ownership, not rewritten shell
programs. Original fwget/hardware-install/PCI/USB source bytes and periodic jobs,
security functions and default configuration are unchanged. Configuration group
options preserve whether each job is installed, including accounting, NTP,
Sendmail, ZFS, PF and TCP wrapper jobs. No new probes, audit events or delivery
claims are made. Native archive payload parity and runtime job execution remain
pending; shell logging, audit delivery and hardware installation were not run on
the host. The original Make references pass independently of this pending native
qualification. The reference-helper metadata fix changes diagnostic recipe-log
placement only, with an actual bmake regression and source-set checks retained.

## Bsdconfig and discovery roots (2026-11-05)

All 42 bsdconfig Make owners are represented by literal native install maps;
source programs, shared shell helpers and examples are unchanged. Configured
metadata and original source bytes compare for all 157 ungenerated bsdconfig
payloads. This preserves current logging/audit call sites but does not prove
delivery or add component probes. Original generic Kyuafiles also compare at the
library and administration roots; those files discover installed suites and do
not create test cases or instrumentation. Native archives, the generated manual,
installed traversal and functional scenarios remain pending. No password,
networking, package-install or system-configuration helper was executed on the
host as a substitute for VM qualification.

## Switchboardctl production candidate (2026-11-05)

The new production rule compiles the same six command sources and embeds the
original policy; existing static test objects and all C source bytes remain
unchanged. Declared source libraries retain their existing instrumentation.
No command-specific provider or new audit event is invented. Configured metadata
parity passes, but native object/provider review, runtime capability operations,
audit delivery and policy enforcement remain pending. The .5bsd.policy payload
is unsigned policy input, with separate downstream signing requirements.
Dtraced's existing header targets do not establish daemon conversion; production,
its option profiles and runtime tracing/collector behavior remain open.

## Dtraced native production candidate (2026-11-05)

All eleven C++ sources and existing headers are unchanged. The new rule preserves
source logging and explicitly declares HyperTrace/dttransport dependencies.
Original DTRACED_DEBUG/ROBUST conditionals are carried into native settings;
configured action checks cover them and sanitizer/LTO selection. No probes or
audit events were added, and no live tracing/collector behavior is claimed.
A source scan finds the existing vsyslog error/warning/debug/info functions in
dtraced_errmsg.cc and no direct SDT_PROBE/DTRACE_PROBE or named BSM submission
calls in these sources. This is not a claim about lower-layer instrumentation.
Candidate security-audit review: client-request/job acceptance, rejection and
termination in dtraced_clientrequest.cc and dtraced_process.cc, including remote
collector/transport authority changes. Event requirements, delivery and overhead
need source/security review and runtime qualification; ordinary syslog is not
proof of security-audit coverage. Native object/provider, archive and VM runtime
checks remain pending.

The final dtraced dependency review also preserves all 71 original source headers
from Make's source sys/transport include contexts, including sys/sdt.h and the
current HyperTrace/VMM interfaces. Actual configured input-depset checks pass in
every regular/PIC context across five profiles. No native preprocessing, emitted
probe/CTF contract, module behavior or audit delivery is inferred from that check.

## Native composition checkpoint (2026-11-05)

Dtraced and switchboardctl now compile/link natively and pass strict original
loader/interface/hardening, installation metadata and debug CRC comparisons.
Private-header and link-provider corrections change build declarations, plus
SPL's maintained Make dependency catalogue; production C/C++ sources and their
instrumentation are unchanged. These checks do not establish live probe delivery,
collector/job/transport behavior, security-audit delivery or instrumentation
performance. See COMPOSITION-QUALIFICATION-20261105.md for source-bound evidence.

The library follow-up catches and corrects RPC include precedence in nvpair.
Original SPL userland XDR adaptation is restored without modifying probes or
production C sources. All nine CTF/SPL/AVL/nvpair targets pass; original nvpair
metadata/member-symbol/shared-ELF/debug comparisons pass. Serialization checks
are bounded runtime evidence, not live DTrace, audit or performance acceptance.

## Complete selected administration construction (2026-11-05)

The combined production usr.sbin request now builds all 242 Make-selected AMD64
owners, including their selected capability daemons, with DTrace enabled and
335 installation archive contributions. It is construction evidence, not live
probe/audit delivery or daemon runtime acceptance. The sole source declaration
fix adds vmgenc.h to bhyve's existing snapshot header interface, preserving the
original snapshot feature and unchanged instrumentation/C sources. Original
snapshot-enabled bhyvectl ELF/install/debug comparisons pass. Full per-program
probe/audit requirements and resource/runtime qualification remain open.

## Optional administration programs (2026-11-05)

| Owner | Existing instrumentation and review queue |
| --- | --- |
| bootparamd | Optional syslog request logging via -s remains unchanged. No explicit DTrace provider or OpenBSM audit calls were found in these sources. Review network-service/request and bootparams-file access observability; active RPC logging/audit remains untested. |
| callbootd | No explicit DTrace or OpenBSM integration found. Client request/error reporting remains unchanged; live RPC behavior is not qualified by its usage test. |
| ofwdump | No explicit DTrace or OpenBSM calls found. Review firmware-device access observability separately; safe usage qualification does not open the device. |
| freebsd-update | Unchanged shell updater; no explicit DTrace/OpenBSM calls or logger/syslog invocation found. Review update-operation observability if this legacy optional workflow is retained. Only syntax/payload is qualified; no update is executed. |

Native optional-admin r2 preserves all original C/shell sources and build flags.
Its independent metadata/data/ELF/debug and safe usage checks pass; this does not
establish live probe delivery, audit requirements, service security or performance.

## Printing subtree (2026-11-05)

The native rules preserve original sources and the inherited INET6 selection,
internal library and libedit dependencies, setuid/setgid package modes and
configuration. Existing lpd/common routines use syslog; no explicit DTrace
providers or OpenBSM audit calls were found in this subtree. Review queue/spool
mutation, network requests and privileged job-management operations for audit
requirements. Do not infer instrumentation coverage from compilation.

Eleven program ELF/debug comparisons, full component metadata/data, both
internal archives and four pure-output lptest/filter runtime cases qualify.
No daemon, queue/spool mutation, printer, privileged execution, live logging/
audit/probe delivery or resource-performance acceptance is established.

## NIS administration (2026-11-05)

Native construction now includes ypbind, yp_mkdb, yppoll, yppush, ypset, ypserv,
rpc.ypxfrd, rpc.yppasswdd, rpc.ypupdated and ypldap. Original program sources,
RPC state transformations and parser semantics are retained. This is not
evidence of live DTrace/OpenBSM coverage or authentication correctness.

Review binding/domain changes, map transfer and update authorization, password
changes and LDAP synchronization for required audit events and error logging.
The local yp_mkdb test checks database payload/metadata, duplicate and filtering
behavior, permissions and exclusive creation. It never mutates the host domain,
clears RPC maps or contacts services. Network RPC, credentials, service lifecycle,
probe/audit delivery and resource/performance qualification remain open.

## Sendmail administration (2026-11-05)

The native sendmail, editmap, mailstats, makemap and praliases targets preserve
original C sources, feature defines and existing sm_syslog integration. No
explicit DTrace provider or OpenBSM audit calls were found in the reviewed
contrib/sendmail src/libsm/libsmutil subtrees. Keep queue/mailbox mutation, map
updates, relay authorization, TLS negotiation and credential/privilege handling
on the audit/probe review queue. Five existing libsm tests and original
installation/ELF/debug comparisons do not establish live logging, privileged
execution, SMTP delivery, queue operation, TLS or resource/performance acceptance.

## CDDL production composition (2026-11-05)

The complete selected production parent retains original program sources and
DTrace feature selection. Disabling CDDL now also disables ordinary and
experimental DTrace instrumentation, as Make requires. No probes or audit
events are removed from an enabled profile by the composition change.

Fourteen selected library/API/stream-queue/syntax/settings test targets pass;
this does not establish live provider registration or event delivery. Preserve
DTrace authorization/probe delivery, ZFS pool/device mutation, service/audit
behavior and resource-performance qualification as separate gates. The restored
SPL allocation wrappers and private libumem header boundary require no program
rewrite; full original object/installed-world parity remains open.

## Secure production composition (2026-11-05)

The secure parent reuses existing OpenSSL/SSH compilation and DTrace providers;
no instrumentation or original program sources are changed. Twelve selected
crypto/TLS/module/archive/SSH-config/SFTP/settings test targets pass. Configuration
checks do not authenticate users; direct SFTP checks do not establish network
transport or audit delivery. Preserve login/PAM/credential handling, rejected
authentication, SFTP path authorization, provider/probe events, service logging
and controlled resource measurements as explicit runtime/audit gates.

## Eight-family integration (2026-11-05)

All 34 selected bounded tests pass with NIS and sendmail enabled across the
combined production families. Correcting SSH/SFTP runtime libc declarations
preserves actual program sources, probe providers and test bodies. The new
recorded executable materialization build reruns no tests and changes no
production instrumentation. Complete audit/probe delivery, authentication,
network services and system/resource performance remain separate open gates.


## MIT Kerberos composition (2026-11-05)

Production composition and profile PIE/dependency fixes change only native build
declarations; original program sources and instrumentation remain intact. The
52 combined selected tests include bounded MIT crypto/support/principal/GSS/profile
checks, not live KDC, GSS/NFS or credential-lifecycle service qualification. KDC
audit source selection is retained. Original gssd/KDC metadata/ELF/debug parity
does not establish audit delivery or probe behavior. Keep network authentication,
service startup, credential failure/recovery, audit/probe events and resource
measurements as explicit runtime gates.


## libc network generator groundwork (2026-11-05)

Original script and kernel extraction source remain unchanged. Only declared
Bazel generator inputs/output calling convention change; no probes, audit hooks
or test expectations are altered. Network programs and their runtime/probe/audit
behavior are not yet qualified by this generator comparison.


## libc network/getaddrinfo tests (2026-11-06)

All original C/C++ and helper sources remain unchanged; generated extraction
source and shell transformations match Make. No probe/audit macros, events or
production sources are removed by this contribution. Thirty-seven bounded host
cases cover address conversions, threaded NSS recursion and public protocol/
service database behavior. Original VNET jail lifecycle and live DNS/timeout
cases remain separate open runtime checks, as do audit delivery and probe firing.
This test construction does not qualify network service instrumentation.


## libc stdlib and dlopen test libraries (2026-11-06)

Original test/helper/plugin sources remain unchanged. Native thread/Blocks/C++
link dependencies and library loading preserve source instrumentation; no probes,
audit events or callbacks are removed to obtain passing tests. Original locale,
getopt, sorting, allocator, environment, exit/destructor and threaded plugin cases
are exercised within the documented host scope. Expected SIGSEGV and original
unconditional skip are explicit outcomes. System/chroot execution, expensive
benchmark, production audit delivery and probe firing remain separate gates.


## libc AMD64 system-call tests (2026-11-06)

All original test/helper sources remain unchanged, including original textual
wait inclusion and shared mlock helper. Native ABI/compatibility dependencies,
fortify opt-out, IPC exclusivity and cleanup/user/deadline metadata are retained.
Nineteen bounded process/private-file cases pass. The 264 deferred global IPC,
root, networking, resource-limit and wired-memory cases do not establish runtime
probe firing, audit delivery or safe global-state restoration. Keep those as
explicit installed-guest and instrumentation qualification gates.


## General libc tests and exec/spawn children (2026-11-06)

Original sources/instrumentation remain intact. The login-record test preserves
its static link; original thread/Blocks/math/utility dependencies and test DSO
remain explicit. Thirty-six bounded host cases pass with two original architecture
skips. Login/session-record writes, child exec/spawn, hostname/domain changes,
syslog and other deferred cases do not yet establish production audit delivery
or probe firing. Keep those 201 unexecuted cases and their isolation/cleanup as
explicit installed-guest and instrumentation qualification gates.

## Libc SSP and complete test-parent composition (2026-11-06)

All original SSP helpers and shell source remain unchanged. The native graph
preserves stack-protector/bounds instrumentation on h_raw and runs all nineteen
original success/fault shell cases with actual native libraries. An explicit
native unwinder fixes the first link failure; it is not a signal shim. Parent
composition adds no new syscall, service or event-delivery implementation.
Independent fresh Make comparisons cover 375 executables and five DSOs including
original ELF symbol/version contracts; this is not live DTrace firing or audit
event-delivery proof. No newly identified missing program-specific provider is
asserted for test fixtures. Positive sanitizer Make parity, complete original
installed-case execution and live tracing/audit qualification remain open. See
LIBC-TEST-PARENT-QUALIFICATION.md for retained evidence and exact runtime bounds.

## Complete selected AMD64 libm tests (2026-11-06)

All 47 original test sources and original libm implementation/provider sources
remain unchanged. Native test compilation preserves -fno-builtin so the original
cases exercise library functions, AMD64 long-double/rounding definitions and
specific fe_round policy. All 463 actual original cases pass with native runtime
libraries. Independent Make ELF symbol/version contracts and both configured
compile variants are checked. No component-specific DTrace/audit event gap is
asserted merely because these numerical test fixtures contain no provider.
Actual live DTrace firing/audit delivery remains a separate system gate.
RISC-V source-selected expected-death results need explicit runner support before
cross-runtime qualification; AMD64 passing cases do not establish that support.
See MSUN-TEST-QUALIFICATION.md for evidence and preserved failed attempts.

## librt/libsbuf/libexecinfo/libkvm original tests (2026-11-06)

All twelve original test sources and library implementation/provider sources
remain unchanged. Native rules preserve helper translation units, declared
private layouts/headers, original symbol retention for backtraces and ATF user/
cleanup/deadline metadata. All 33 reviewed host cases pass from installed-form
executables; no root kernel-memory or real-time scheduling body is run on the
host. Original fixed-name semaphore operations remain deferred to disposable
guests. No new component-specific probe requirement is asserted from the absence
of providers in test fixtures. Live tracing/audit delivery, guest kernel-memory/
scheduling/IPC cases and cross-ABI execution remain explicit open gates. See
FOUR-LIBRARY-TEST-QUALIFICATION.md for hash-bound evidence and deferred labels.

## Original libnv ATF/TAP tests (2026-11-06)

All eleven original test sources and libnv implementation/provider sources remain
unchanged. Native test construction retains the msgio translation unit, private
wire-layout headers, GNU++17/ABI dependencies and selected original NO_ASAN policy.
The high-FD regression and 128 other ATF cases pass from installed-form binaries;
one original ASan-required case skips. All six TAP programs pass the actual Kyua
engine with verified native libnv/libc/libsys trace receipts. This is not ASan,
live DTrace or security-audit delivery qualification. The unexecuted global
sysctl case has an original restoration gap on failure/skip/interruption; repair
and qualify its cleanup before privileged guest acceptance. No component-specific
probe deficit is inferred solely from test fixtures lacking providers. See
NV-TEST-QUALIFICATION.md for retained outputs, final bindings and all open scopes.

## Original libproc tests and helpers (2026-11-06)

All original test/helper and libproc implementation/provider sources remain
unchanged. Native construction preserves dynamic/static execution, helper -O0,
retained symbol tables and local/weak/strong aliases. Native transitive static
providers avoid concealing library link dependencies behind bare archive imports.
All ten installed-form original mapping/symbol/breakpoint/signal cases pass while
debugging only their own children. This does not qualify live DTrace provider
firing, audit delivery, other-process tracing or additional kernel-policy/ABI
profiles. No missing provider is inferred from test fixtures themselves. See
PROC-TEST-QUALIFICATION.md for immutable controls and final source/action/runtime
bindings; normal-service VM and whole-system observability gates remain open.

## Original Casper fileargs authority tests (2026-11-06)

The original test, libcasper/cap_fileargs implementation and existing DTrace
provider sources remain unchanged. Native construction preserves required CASPER,
rights/operation checks, private native headers and all eleven cleanup-bearing
registrations. All eleven cases pass from installed-form code and real native
broker/service libraries; none is bypassed with unrestricted inline fallbacks.
The directory-discovering dispatcher is original data, with added/removed child
metadata checks. DTRACE_DOF_INIT_DISABLE is explicit during these tests; no live
provider-firing or audit-delivery claim follows. No missing provider is inferred
from test fixtures. See FILEARGS-TEST-QUALIFICATION.md for immutable controls,
retained first failure and the remaining whole-system/cross-ABI/service gates.

## Original libarchive test construction (2026-11-06)

All original implementation/provider and test-body sources remain unchanged.
Native test construction preserves OpenSSL private digest layout, exact original
registry selection, original disabled fuzz source and BROKEN_TESTS fragments.
Three original in-memory cases pass with native DSOs and original Make assertion
controls; this is not full filesystem/compressor/security-policy qualification.
DTRACE_DOF_INIT_DISABLE is explicit during these host checks. No live provider
firing, security-audit delivery or new test-fixture probe deficit is claimed.
LIBARCHIVE-TEST-QUALIFICATION.md records complete installation/registry/cache
controls and remaining suite, architecture and normal-system acceptance gates.

## Original libxo tests and encoders (2026-11-06)

Implementation and provider sources remain unchanged. The native test graph
preserves the actual dynamically loaded encoder and its original absolute
installed symlink rather than replacing discovery for host tests. All 92
non-encoder saved-output bodies pass; eleven encoder runtime cases remain
installed-system work. An original shared harness bug concealed four default
text cases through duplicate XP names; resetting the per-invocation format and
restoring stale references from existing explicit-text expectations repairs both
build systems. No new live DTrace firing or audit-delivery evidence is claimed.
See LIBXO-TEST-QUALIFICATION.md for final bindings and open system/cross gates.

## Original libbe boot-environment test construction (2026-11-06)

Original helper, shell body, implementation and provider sources are unchanged.
The native helper preserves explicit ZFS/library ABI dependencies; metadata
retains root and cleanup requirements. The original pool-creation/cloning body
is not executed on the host. No teardown, upgrade workflow, live provider firing
or audit-delivery claim follows from construction/ELF/metadata parity. See
LIBBE-TEST-QUALIFICATION.md for retained evidence and the disposable-system gate.

## Original ATF C/detail test construction (2026-11-06)

Original test-body, implementation and provider sources are unchanged. All
original helper code is retained, including unreferenced direct helper objects
required by Make, rather than silently dropping it through archive extraction.
All 214 registrations match actual native/Make metadata, but bodies do not run
in this batch. No live provider firing, audit delivery or missing test-fixture
probe deficit is inferred. ATF-C-TEST-QUALIFICATION.md records retained failures,
final installation/ELF/metadata bindings and open system/cross/runtime gates.

## Original ATF C++/detail tests (2026-11-06)

Original body, implementation and provider sources remain unchanged. Native
construction preserves exception unwinding through explicit native libgcc_s,
original compiler settings and direct helper-object inclusion. All sixteen
selected environment/exception/text bodies pass. Loader checks bind all eight
named native libraries; a transitive host-libsys resolution was rejected and
fixed in private runtime links. Body runs explicitly disable DOF initialization;
metadata loader checks have their own documented environment. No live provider
firing, audit delivery or new test-fixture probe deficit is claimed. See
ATF-CXX-TEST-QUALIFICATION.md for retained databases, final bindings and open gates.

## Complete ATF parent and protocol fixtures (2026-11-06)

Original library/provider and test-body sources remain unchanged. Complete native
parent assembly preserves compiler settings, original supplied registration and
all deliberate failure/death/timeout helper fixtures. All 333 real SDK-discovered
case identities match Make; fixtures are not mislabeled as standalone passes.
Sixteen prior C++ body passes are retained, while remaining bodies and protocol
outcome handling still need execution qualification. No live provider firing,
audit delivery or root-integrity proof follows from assembly/discovery. See
ATF-PARENT-QUALIFICATION.md for complete original profile controls and final hashes.

## CAM, Capsicum and jail original test contributions (2026-11-06)

Original test/library implementation sources are unchanged. All five original
programs and twenty registration metadata records match Make. Seven original
host-safe bodies pass, including monotonic Capsicum stream restrictions and jail
metadata validation. Thirteen CAM privilege/device cases remain unexecuted;
CAM/Capsicum/jail assembly or userland metadata parsing does not prove device
access policy, live kernel jail events, probe firing or security audit delivery.
DOF initialization remains disabled for isolated bodies. Preserve those separate
runtime checks; no absence-of-probes defect or new audit event is inferred from
this test wiring. See CAM-CAPSICUM-JAIL-TEST-QUALIFICATION.md.

## Native crypt original body and installation checks (2026-11-06)

Original crypt/provider/test sources are unchanged after the controlled comment
mutation is byte-restored. Both local hash cases pass; imported salt handling
retains its original expected failure, with identical Make program/crypt DSO
results. This does not establish normal login/PAM, password policy or security
audit delivery. DOF initialization is disabled for isolated cases, so there is no
live provider-firing or tracing-overhead claim. Preserve those broader checks;
no new event or instrumentation defect is inferred from this build migration.
See CRYPT-TEST-QUALIFICATION.md for original outcomes and final artifact hashes.

## Native installed libmd digest cases (2026-11-06)

All fourteen unchanged original generated shell cases pass against native installed
drivers and original references. Test/provider sources and generated test semantics
are preserved. DOF initialization is disabled for isolated cases: digest outputs
do not prove live provider firing, audit delivery or tracing overhead. Native
library/test installation metadata and debug contracts match Make independently;
complete system instrumentation/runtime and resource checks remain separate.
See LIBMD-SYSTEM-TEST-QUALIFICATION.md for the distinct portable/native boundary.

## libutil++ native original wrapper cases (2026-11-06)

All four unchanged original cases pass with native final ABI providers: string
formatting/va_list, FILE ownership and pidfile lifecycle. Original libutil provider
and test source is retained. These C++ wrapper checks do not establish the larger
C libutil suite, login/authentication events, audit delivery or live DTrace probe
firing. DOF initialization is disabled for isolated executions; overhead and
installed-system service behavior remain separate. See
LIBUTIL-CXX-TEST-QUALIFICATION.md for original Make parity and exact scope.

## Native original C libutil suite (2026-11-06)

Original test, wrapper and production/provider sources remain unchanged. Twenty
ATF cases pass; six TAP programs pass with 253 checked assertions and 31 original
humanize skips retained explicitly. Login list/time failure injection is preserved,
not a proof of ordinary login/PAM/SSH or audit delivery. DOF initialization remains
disabled for isolated bodies. Separate trace-only native util/C/sys binding checks
are retained; they do not establish live probe firing, security audit events or
performance overhead. Preserve normal-service and installed-system qualification
as separate gates. See LIBUTIL-TEST-QUALIFICATION.md for exact execution scope.

## Selected library test parent composition (2026-11-06)

Fourteen existing test contributions become reachable through the selected library
parents; no test or provider implementation source changes. Configured reachability
is 57/66 recorded original test entry roots, not runtime coverage. The construction
run executes only a source helper; earlier byte-identical test archives retain
their original body/probe/audit scope. No new live probe firing, audit delivery,
service behavior or overhead is inferred from the larger construction. Casper and
directory package-claim reconciliation remain explicit. See
LIBRARY-TEST-PARENT-WIRING.md for actual graphs, captures and guard failure.

## Native Casper complete installed test parent (2026-11-06)

Native Casper/service sources and their DTrace providers are unchanged. Two
original broker connection cases, eleven fileargs cases and two account TAP
programs pass with native runtime bindings; TAP checks 387 assertions with no
skips. Fifty original cases remain unexecuted. The root discovery correction uses
a supplied original Kyua controller and includes the unchanged service dispatcher;
it does not alter instrumentation or authentication semantics. DOF initialization
is disabled for isolated execution, and separate trace-only loader checks do not
prove per-body tracing, live provider firing, security audit delivery or overhead.
Whole-system Capsule/service/SSH/PAM, cross-target and resource/performance gates
remain explicit. See CASPER-PARENT-QUALIFICATION.md for Make payload/metadata
parity, original discovery evidence and precise execution scope.

## Separate original library package directory claims (2026-11-06)

libmp/libbsnmp production and test archives now preserve distinct original Make
package claims for shared debug directories and original test-directory claims.
This changes installation composition only; production/test sources and providers
are unchanged. Construction executes only the source helper, not original library
bodies. No new probe firing, audit delivery, service behavior or resource/performance
claim follows. See LIBRARY-PACKAGE-DIRECTORY-QUALIFICATION.md for metadata evidence
and the separate ELF/archive/debugger/runtime and whole-system gates.

## Complete recorded library directory-policy batch (2026-11-06)

All 25 affected parents preserve original production/test package directory claims.
Their native construction retains providers; only source helpers execute in these
runs. Four source-including test link boundaries now match original Make lazy
archive/service selection without provider removal or duplicate-symbol flags.
Five scripted fixture service-symbol sets match their original programs. This is
construction/symbol/installation evidence, not original body execution, live probe
firing, audit delivery, normal service behavior or resource/performance coverage.
The restored libservice worker-contract source fixture is installed from declared
sources and compared against the original selected fixture inventory. See
LIBRARY-DIRECTORY-POLICY-COMPLETION.md for exact limitations and system gates.


## 2026-11-06 libfidl static provider independent-object comparison

The actual native and original Make archive provider/runtime members validate
with dtrace-dof-inventory.py's amd64 ET_REL resolver: one provider, 19 matching
schemas, 19 actual relocation bindings and 26 ordinary patched sites each.
Generated path-derived identifiers differ and remain visible in the report;
no symbol rewriting or alias normalization is used to claim raw parity. Archive
member ordering differs and awaits correction after live full-library controls.
This establishes metadata/site coverage only, not live registration/firing or
static-consumer behavior. Evidence: bazel-library-fidl-dtrace-review-r1-20261106
under /usr/obj/usr/src. See LIBFIDL-BINARY-QUALIFICATION.md for companion ELF results.


## 2026-11-06 four static archive providers bound to actual companion members

libcapsulert/libchannel/libservice/libshmring native and original Make archives
validate 5 provider records, 46 matching probe schemas and 63 ordinary patched
sites on each side. The inspector accepts explicit actual companion objects and
rejects ambiguous definitions/duplicate inputs. Each changed generated alias
belongs to an actual validated binding; every non-DTrace symbol and archive
member order matches. Raw strict symbol failures remain retained, not normalized
away. No final static extraction, registration or live firing claim is made.
Thirty host regressions pass; maintained Bazel validation is queued, not passed.
See DTRACE-RELOCATABLE-METADATA-QUALIFICATION.md and the hash-bound actual members
in /usr/obj/usr/src/bazel-library-static-dtrace-review-r1-20261106.


## 2026-11-06 complete stat test installation

All three original shell suites (26 metadata cases) now belong to stat's selected
native parent. Production stat/readlink/mountpoint source, DTrace provider rules
and definitions remain unchanged; the negative production archive is byte-identical.
Native/Make script bytes and host-interpreter metadata match; no bodies, probe
registration/firing or new audit-hook coverage are claimed. Mount/chroot/jail
cases await qualified VM execution. See STAT-PARENT-QUALIFICATION.md.


## 2026-11-06 six source-owned archive orders corrected

The six corrected native archive declarations preserve every original member and
its source order. Twelve normal/no-DTrace original comparisons pass. The traced
archives retain 55 matching probe schemas and 79 independently validated ordinary
patched sites, with raw path-keyed aliases retained and every changed alias bound
to its actual compiled function. No provider or probe body is removed. Prototype
construction passes but its representation/runtime remains independently
unqualified. No test bodies, live registration or firing are claimed. See
LIBRARY-STATIC-ORDER-QUALIFICATION.md and its immutable comparison bindings.


## 2026-11-06 libcapreclaim actual installed dynamic body

All 28 original callback/descriptor cases pass against the exact stripped
installation artifact with native component/ATF/libc/libsys runtime. Actual
original/native metadata and case-report identities match; loader traces accept
only those four captured DSOs. No implementation/test/probe source was rewritten.
The original destroy provider records names rather than destroying system
resources. Host functional execution explicitly disables DOF initialization;
this is not daemon reclamation, live tracing or kernel/VM acceptance. See
CAPRECLAIM-NATIVE-TEST-QUALIFICATION.md for immutable results and limits.


## 2026-11-06 capability parser/image installed test ABI

All 204 selected safe original host body targets pass with native runtime (179
capbundle C, 11 capsulert C, 13 capimage ATF and one original plain client). The
211 C-program metadata identities retain eight privileged/kernel cases for VM;
the capbundle shell-format suite is not executed here. The actual stripped plain
client's original syscall wrapper/mock-kernel fixture is retained; no production
trust or handle kernel enforcement claim is made. ATF functional runs disable DOF
initialization explicitly. Production library tars/probe inputs are unchanged.
See CAPABILITY-INSTALLED-TEST-QUALIFICATION.md for captured bodies and limits.


## 2026-11-06 original dynamic dependency graph restored

Powercmp/timecmp direct dependencies and notify/sysdecode load order now match
actual original Make ELF, without source/probe rewriting or linker filtering.
Own object archives remain byte-identical to prior captures, including traced
notify/timecmp providers. The actual installed sysdecode rights-formatting case
passes with native runtime; kernel policy, service endpoints and live tracing are
not established. See LIBRARY-DYNAMIC-DEPENDENCY-QUALIFICATION.md.


## 2026-11-14 PMC/OpenCSD architecture and generator review

ARM64 PMC event generation now selects its declared architecture/test datasets;
OpenCSD preserves all 45 original sources, and ordinary/PIE PMC support archives
retain all six originals. Original/native Make-order, symbol and ELF comparisons
pass; generated event C bytes match original Make. This is code generation and
artifact evidence, not live hardware-counter/trace-decoder operation.

The three reviewed library Makefiles and local PMC/support sources declare no
DTrace provider or audit-delivery implementation to carry into this conversion.
No production probe or audit source was rewritten. OpenCSD's ordinary diagnostic
logging is not security audit. Review kernel PMC allocation/start/stop and trace
access authorization/audit at their owning interfaces before claiming end-to-end
coverage; absence of a library-specific provider alone is not a defect. No host
PMC operations, probe firing, audit delivery or tracing overhead are qualified.
See the focused PMC checkpoint in COMPLETION-PLAN.md and its retained evidence.


## 2026-11-14 complete ARM64 /bin artifact review

The complete all-options-on aggregate preserves linked DTrace provider schemas
and counts against original Make in all 41 ELF programs. Twenty-two programs
carry 70 locations: cat, chflags, chmod, cp, cpuset, dd, df, getfacl, kenv, kill,
ln, mkdir, mv, pwait, realpath, rm, rmdir, setfacl, sleep, sync, timeout and zsh.
Generation now selects the target object ABI independently of the host executable.
No provider or production implementation source is rewritten.

Matching absence is explicitly recorded for chio, date, echo, ed, expr, hostname,
ls, nproc, pax, pkill, ps, pwd, sh, stty, test, uuidgen, domainname, rmail and csh.
The freebsd-version component is a matching script. Absence alone is not a defect;
existing syscall/library probes and kernel audit may cover operations. Candidate
review areas are chio's device ioctls, process signalling/control and filesystem
mutation/ACL operations at their owning authorization and kernel audit interfaces.
This batch does not establish audit delivery or require new probes in each program.
No linked ARM64 patch-instruction, target execution, live registration/firing or
tracing-overhead claim is made. See the complete /bin checkpoint and retained
program/Make metadata reports in COMPLETION-PLAN.md.


## 2026-11-14 ARM64 module administration artifact review

Kldload/moduleload, kldstat/modulequery and kldunload/moduleunload preserve the
original Make linked provider schemas and two locations each on ARM64. Their
generator now selects the target object ABI before execution-host transition.
All four tool ELF and complete component installation contracts match Make.
Kldconfig has matching provider absence. No production probe source was changed.

Review module-path mutation through kldconfig's sysctl and module-admission
allow/deny/audit at their owning kernel/broker interfaces; matching absence is
not by itself a missing audit event. These artifact checks do not execute module
changes, validate linked ARM64 patch instructions or establish live firing,
audit delivery or tracing overhead. The earlier general review rows remain
applicable. Evidence is in the module-tool checkpoint in COMPLETION-PLAN.md.


## 2026-12-05 libprivatelmdb (mapped-state library L0)

libprivatelmdb (contrib/lmdb) has no DTrace provider and no audit events in
Make, and its Bazel graph adds none. Its operations are file I/O, mmap and
process-shared mutexes, observable at the existing syscall and pid providers;
the mapped-state library that consumes it (L1a) owns any probes. Absence is
not a defect here. See LMDB-QUALIFICATION.md: only the compile-only targets
are built so far; the shared object, tests and packages wait on the stale
libc graph.


## 2026-12-06 libmapstate (mapped-state library L1a)

libmapstate has no DTrace provider and no audit events in Make, and its
Bazel graph adds none: the design (mapped-state-library.md rev 2.2.1)
declares none for L1a.  What it observes, it counts in
`mapstate_stats(3)` (commits, syncs, evictions, rebuilds, unclean starts,
system-crash rebuilds, PREVSNAPSHOT recoveries, dropped writer records,
map-full aborts, CRC mismatches, frozen digest failures, reclaimed reader
slots); its I/O is visible at the existing syscall and pid providers.
Absence is not a defect here.  See MAPSTATE-QUALIFICATION.md: only the
compile-only targets are built; the shared object, tests and packages wait
on the stale libc graph.
