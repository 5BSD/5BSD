# Native bsdtrace component qualification

## Current status, 2026-12-17

The chronological notes below describe the state at each checkpoint. Their
statements that adaptive IBS frequency sampling is private or unavailable
were superseded by `3d3a6454471`: `bsdtrace sample --frequency` and the
libpmc `freq=` option now request it, and the hwpmc allocator accepts it with
an invariant, available TSC and, for IBS Op, a readable current counter.
The same driver advertises `kern.hwpmc.ibs_frequency_version=1`. Per-thread
history and sparse sampling changes preceded that public interface. The
option requires a matching running kernel and remains subject to the driver's
capability checks.

The maintained build-bsd qualification at
`/usr/obj/usr/src/bsdtrace-branch-fields-qualification-20261217/receipt.json`
passed its 35 selected targets and 23 selected tests, including the IBS runtime
fixture. An incremental GENERIC build passed for the immediately preceding
kernel change. These checks do not establish real frequency accuracy, MSR or
NMI ordering, scheduler overhead, or physical capture. In particular, delayed
IBS completion after counter reassignment remains unresolved; the counter and
capture warnings report some uncertainty but cannot identify every late sample.
No new kernel was installed or loaded. The later decoder-only commit does not
change the kernel build.

## AMD sampling extension, 2026-12-16

The evidence below is historical and binds the Intel-only sources. It does
not qualify the AMD extension. The current graph adds `sample.c`,
`sample_options.c` and `sample_decode.c`, links libpmc, declares the pmc package
dependency, and installs `sample_test`, `sample_fixture`, `ibs_runtime_test`,
`sample_lifecycle_test`, `lbr_runtime_test` and `pmclog_runtime_test` beside the original tests. Safe native cases include decoder, option, filter
policy and mocked-runtime checks; live capture remains an installed root and
hardware gate. Re-run the maintained format-5 component
build, installation parity and native tests with fresh source/header bindings
before claiming Bazel qualification. A matching-kernel AMD hardware run is
also required before claiming operational IBS/LBR capture.

The normal build-bsd frontend already selects these maintained Make/Bazel
component targets. No new frontend option, staging root, signing policy or
publication bypass is needed. This change updates the dependency graph and
frontend manual rather than adding a separate build workflow.

## Historical Intel-only qualification

2026-11-01. Make remains the production/default backend. The native amd64
candidate now owns all fourteen maintained C units, source-header ABI closure,
library dependencies, complete nine-record installation and unchanged original
suite installation. Eleven original safe ATF cases pass. No production C,
header, original test body or timeout changed. This does not establish live
hardware tracing, cross-userland or a complete native world/kernel/package build.

## Source and configuration ownership

Ordinary rules_cc compilation declares the original fourteen C sources and
original ipt/elf/dwarf/z/m library order. GNU C17 and PIE are explicit, matching
Make. The compiler's current default also selects C17, but the target no longer
relies on that default. All fourteen actual final compile actions preserve
source hashes and the 763 original Make source/header prerequisites under
/usr/src, including the source-tree HWT/user ABI headers. Native physical
processor-trace include roots occur in Make order before the separately
generated libipt public header. Make itself uses the tracked physical
intel-pt.h source header, whose unused version macros still contain template
tokens; this migration does not silently replace that selected source.

The new sys/sys and sys/vm providers list actual source headers and restrict
visibility to this consumer. There is no production Make interpretation,
source copy, generated BUILD substitute or fallback to undeclared host headers.
Current component qualification is amd64 only; ARM64/RISC-V userland remains
open despite the broader HWT framework's architecture support.

## Installation and artifact comparisons

All nine Make component records match: /usr/sbin/bsdtrace, two debug directories,
its separate debug file, compressed bsdtrace.8, /usr/include/bsdtrace_ptwrite.h,
the tests directory and both original test-package files. Package ownership is
bsdtrace (including dev/debug tags) and bsdtrace-tests. Compressed manual,
public header, installed test script and Kyuafile bytes match literally. Both
actual Make/native installed program debuglink CRC checks pass.

The final immutable program capture matches the independent Make ELF contract,
PIE/hardening, imported/exported versioned symbols and exact NEEDED order.
Section names agree; only seven DWARF sections differ: .debug_abbrev,
.debug_aranges, .debug_info, .debug_line, .debug_loc, .debug_ranges and .debug_str.
No runtime section difference is reported. Full ELF bytes differ; this is not
a proof of complete behavior, hardware operation or full ABI equivalence.

## Original tests and remaining runtime gates

All thirteen unchanged original cases are installed. Eleven execute through
the maintained native ATF adapter with eleven reported passes and no skips:
usage_surface, list_runs, decode_missing_files, decode_empty_trace,
decode_corrupt_meta, decode_truncated_pt, exec_requires_command,
trace_requires_pid, option_validation, decode_capture_env and decode_extended_meta.
These exercise CLI validation, read-only HWT availability reporting and offline
robustness using temporary inputs. They do not activate host tracing or alter
services, clock, modules or installed files.

Two installed-path cases remain explicit disposable-guest gates:
ptwrite_header_compiles consumes /usr/include/bsdtrace_ptwrite.h and cc;
meta_unparsable_warns consumes /boot/kernel/kernel. Neither was counted as a
native pass, and host installed files were not substituted. Live HWT/Intel PT,
root/credential boundaries, exec/trace capture and replay, source/kernel ABI
interaction, buffer loss/overflow and recovery still need the real hardware
integration suite. Native pkg creation/dependencies/publication, full system
composition and controlled CPU/disk-I/O/memory performance also remain open.

## Evidence and corrected audit provenance

All paths below are under /usr/obj/usr/src:

- bazel-bsdtrace-make-r2-20261101: fresh independent maintained Make program
  and NO_ROOT installation, baseline SDK/profile checks and sixteen jobs.
- bazel-bsdtrace-resume-revalidation-20261101.json: all 16,835 saved SDK and
  Make bindings/staged outputs match the actual resumed host, zero mismatches.
- bazel-postupgrade-sdk-20261101: immutable fresh SDK preparation and complete
  input/snapshot verification. The old SDK's changed /usr/bin/kyua rejection,
  old Make mismatch and deliberate r2 cancellation remain recorded in
  BSDTRACE-CHECKPOINT.md; no old receipt was rewritten.
- bazel-bsdtrace-qualification-r3-20261101: passed source/frontend build and
  eleven original cases after resumption. The program actions were cached
  from the earlier canceled r2 run. bazel-bsdtrace-parity-r1-20261101 retains
  its passing artifact/install checks and the initial failed compile audit,
  which correctly refused to count absent actions as verified.
- bazel-bsdtrace-qualification-r4-20261101: final explicit-C17 candidate,
  passed maintained build-bsd bazel-test receipt, thirteen selected targets,
  eleven reported passing cases and direct fourteen-compile action evidence.
- bazel-bsdtrace-parity-r2-20261101: immutable receipt/target/output/hash-bound
  ELF, install, literal payload, debug CRC and compile-input reports/scripts.
- bazel-bsdtrace-r4-disk-budget-20261101.json: warm final execution guarded by
  an 18GiB minimum start and continuous 16GiB free-space floor; no interruption.

The resumed broad dependency build wrote a 7.7GB expanded execution JSON log.
It was streamed rather than loaded into memory for audit. The final warm
explicit-C17 build reported 15 actions and 4.850 seconds; its guard observed
20,967,211,008 initial and 20,343,144,448 minimum/final free bytes. These are
execution observations, not a controlled performance comparison. No disk data
or earlier evidence was deleted to pass qualification.

Existing normal format-5 targets/tests and maintained ATF/install adapters
express this component without frontend C, backend API, SDK-stager or source
qualifier changes. The maintained README/manual are updated in the same change.
The saved patch is historical checkpoint evidence; the active declarations now
include the subsequently qualified explicit GNU C17 setting.

## Observability follow-up

A bounded scan of all fourteen compiled sources found no direct DTrace/SDT
provider or explicit BSM submission. Preserve the actual source behavior;
review trace authorization/ioctl errors, target credentials, attach/exec/exit,
metadata/capture failures and dropped/lost buffers with HWT and kernel callers.
A marker scan is not evidence of complete or absent transitive instrumentation.

The Linux comparison follow-up adds CPU-gated IBS controls, LBR trigger selection,
and a shared option validator exercised by `amd_options`. It also corrects
libpmc IBS privilege defaults and exact load-latency parsing. Qualification must
use the matching libpmc; an older host library does not validate these changes.
No package staging, signing, or publication policy changes are required.

### AMD comparison against Linux (2026-12-16)

Reviewed upstream commit `d74658b96e25068f71203c4be3d2c2c827f8b10c`:
[AMD IBS](https://github.com/torvalds/linux/blob/d74658b96e25068f71203c4be3d2c2c827f8b10c/arch/x86/events/amd/ibs.c)
and [AMD LBR](https://github.com/torvalds/linux/blob/d74658b96e25068f71203c4be3d2c2c827f8b10c/arch/x86/events/amd/lbr.c).
This was a source comparison, not a hardware qualification or Linux parity claim.

| Area | bsdtrace / hwpmc result |
| --- | --- |
| IBS counter mode, randomized Fetch tagging, L3 miss, latency and streaming-store controls | Exposed by the CLI with CPU capability checks. Thresholds must be exact multiples; unsupported requests fail. |
| IBS period | Corrected to hwpmc's 65536 minimum and extended Op maximum. Linux permits smaller hardware periods and also implements adaptive frequency sampling; neither is claimed here. |
| Privilege filtering | Fixed libpmc's unconditional SYSTEM capability. Default samples both domains; explicit hardware filtering is CPU-gated. Explicit `--software-filter` now provides sampled-address filtering on older CPUs, gated by kernel capability and system profiling privilege. |
| LBR capture | Source agrees on register layout, suppress-bit semantics, newest-first ordering, clearing on task switches, and rejecting reserved-bit entries (erratum 1452). Our backend additionally requires PMI freeze. |
| LBR event selection | CLI now selects cycles, instructions, taken branches or mispredicted taken branches. This selects the trigger, not the recorded branch types. |
| LBR interpretation | Raw addresses and named speculation states. Linux additionally classifies branches, corrects fused-instruction addresses, and supports additional software branch classification. Our CLI now supports hardware near-branch selection with `--branches`. |
| Capture scope | One process and its threads. Optional `--inherit` includes existing and future descendants; the original process controls capture lifetime. IBS and user-only LBR support CPU lists (`-C`) and all active CPUs (`-a`); system LBR requires the matching scheduler hook. CPU selection can be intersected with a process/descendant capture. No adaptive frequency or combined IBS + LBR samples. Linux IBS also rejects branch-stack requests. |
| IBS interpretation | Recorded capabilities and CPU model gate optional fields and memory-source attribution, including erratum 1293. Register words remain available. Symbolization and additional optional fields are still outstanding. |
| Log transport | Bounded multipart payloads, orderly explicit drain, write-error propagation, terminal-marker ordering and buffer rollover are covered by native/mocked checks. Live draining and sustained-load behavior remain unqualified. |
| IBS older-silicon quirks | Linux has Fetch count-reset handling for families 16h–18h and zero-Fetch-RIP rejection for family 19h models below 10h (erratum 1197). Both workarounds are now implemented and covered by register-mock checks; the host's family 19h model 75h is outside those ranges. |
| Backpressure and NMI behavior | Linux has throttling and per-event stop states. Our IBS handler now stops on enqueue failure and uses the MI stalled-counter restart path; the CLI reports loss counters. Fetch and Op have independent stop state. Mocked runtime checks pass; physical interrupt races and sustained-overflow behavior remain unqualified. |

The current host advertises IBS Fetch/Op, extended Op counting and L3-miss
filtering, but not the newer latency, streaming-store or hardware privilege
filters. LBR v2 depth is 16. CPU support is reported separately from running
kernel support by `bsdtrace list`; `sample --dry-run` validates CPU options only.

#### Parity goal progress

The Linux parity goal is active. The first follow-up adds hardware near-branch
selection (`--branches`) across bsdtrace, libpmc, and hwpmc. The matching driver
advertises `kern.hwpmc.amd_lbr_filter_mask`; old kernels cannot silently ignore
an explicit selection. The AMD allocation structure uses its former trailing
padding for the mask, and the hwpmc minor ABI advances to 0x05. Existing default
capture still records all near-branch types. Kernel/far-branch suppression and
process ownership rules are retained.

Remaining work includes adaptive rate control and backpressure; older-CPU quirks;
software LBR classification and fusion correction; richer IBS data decoding and
symbolization. Live validation requires a matching kernel and appropriate CPUs.
These are outstanding goal items, not a claim of Linux parity.

The next follow-up adds explicit IBS software privilege filtering, with the
allocation flag carried through libpmc and enforced by hwpmc before enqueueing
samples. It uses sampled RIP and validity rather than the interrupt's CPL.
User-only filtering also rejects valid kernel data addresses and branch targets.
Raw interrupt-context metadata is retained, so this is not a sanitized export.
The minor ABI is now 0x06, and `kern.hwpmc.ibs_software_filter` gates the CLI.
New synthetic policy tests cover both domains, invalid RIPs and valid/invalid
address fields. Hardware and NMI-race qualification remain outstanding.

The runtime follow-up fixes rearming after queue failure, separates the Fetch/Op
stop state, clears stale hardware state before publishing RUNNING, retains
ENABLE while clearing the count in the legacy disable sequence (erratum 420),
and keeps alternate DIS asserted through the stop drain. It adds the Fetch
ENABLE transition for families 16h-18h and zero-RIP rejection for family 19h
models below 10h (erratum 1197).

`ibs_runtime_test` compiles the same private runtime header used by the driver,
with MSR, delay, queue and interrupt-context substitutes. It exercises full-ring
failure/restart for both units, stop isolation, injected interruptions during
stop/start, ordered legacy disable, alternate disable, software rejection and
Fetch quirk handling. The mock does not prove real MSR semantics or concurrency.
The existing bounded 50-us stop drain remains; precise stop/restart races and
attribution of delayed NMIs after the drain still need hardware validation.
The new helper is included in both installed test manifests and native tests.
No staging, signing, publication or build-bsd command change is required.

The decoder follow-up exposes the common IBS memory operation/cache-miss fields,
valid linear/physical addresses, load-miss latency, completion-to-retirement
cycles and Fetch status. Invalid fields are null/unavailable rather than zero;
valid zero addresses remain distinguishable. LBR entries now name the three
recorded speculation states while retaining raw validity/speculation bits.
`amd_memory_decode` covers loads, stores, cache hits, invalid/stale address bits,
non-memory records, valid zero addresses and Fetch physical-address validity.
Symbolization and fused-branch correction remain outstanding parity work.
Memory-source interpretation is added by the follow-up below. Capability metadata is added by
the follow-up below.
No capture ABI, installation layout or publication policy change is introduced.

The capture-scope follow-up exposes hwpmc descendant attachment/inheritance as
`--inherit`. Unlike Linux perf's default inheritance, this is opt-in. Capture
still ends when the original process exits, at its duration limit, or on a stop
signal. Linux reference: pinned `tools/perf/Documentation/perf-record.txt`
(`--no-inherit`), in the same commit listed above.

Lifecycle review found that SIGIO also reports the last target detaching; the
CLI now checks logger errors and waits for the original process exit rather
than classifying that notification as failure. The logger publishes write
errors before SIGIO, drains a closed log before deconfiguration, and preserves
write errors through cleanup. `kern.hwpmc.log_drain_version=1` gates capture.
The command lifecycle mock executes production code with inert syscall/driver
substitutes; it covers inheritance allocation, normal SIGIO before exit, and
logger errors, but does not qualify kernel draining or hardware capture.

Explicit log deconfiguration drains; owner exit still cancels a blocked writer,
so an abandoned pipe cannot hold the exiting owner indefinitely. The installed
`pmclog_runtime_test` executes the real shutdown routine with simulated writer
completion and spurious wakeups. The live AMD case now checks inherited child
PID records and nonzero command status, but requires a matching kernel and has
not been run on this host. Drain/error propagation still needs live qualification.

The logger now freezes admission, queues all CPU buffers, and then appends one
terminal close marker. Repeated close is idempotent; a missing terminal-marker
allocation is reported at deconfiguration, and reconfiguration resets the old
shutdown state. The bounded 50-us admission settling delay is retained and is
not a new proof of cross-CPU ordering under physical load.

The same review found a lost-record bug when a record crossed a log-buffer
boundary: the new buffer's write cursor was not advanced, so the next record
could overwrite it. The reservation fix is exercised using the production
allocator routine in the logger runtime mock, including terminal-only admission
and pool exhaustion. Deconfiguration now clears returned per-CPU buffer pointers.

Validation for this follow-up: the native command/tests and hwpmc module build;
23 safe ATF cases pass and two root/live cases skip. After the logger additions,
the lifecycle case was rerun successfully. Both lifecycle helpers pass ASan and
UBSan. Removing the rollover cursor fix, moving the terminal marker before CPU
buffers, or restoring cancellation during explicit drain each causes the logger
mock to fail. These checks do not substitute for a matching-kernel guest/live
run or full Bazel install-artifact qualification. No module was loaded and no
system upgrade was installed.

The CPU-scope follow-up adds IBS `-C`/`--cpu` lists and ranges and
`-a`/`--all-cpus`. It uses one system-sampling PMC per CPU, skips inactive CPUs
only during all-CPU discovery, and rolls back every allocated/started PMC after
a partial failure. A CPU list selects system execution, not a process affinity
filter; PID/command scope and inheritance cannot be combined with it. Periods
apply per CPU and startup is sequential. Linux perf also supports process/CPU
intersection and CPU hotplug behavior that this implementation does not claim.
The pinned perf-record documentation's `--cpu` and `--all-cpus` entries are the
comparison reference. The LBR driver still enforces process scope.

The pure parser fixture covers ranges, duplicates, ID bounds, malformed lists,
and bounded output. The command lifecycle mock checks single/multiple/all-CPU
capture, inactive CPU discovery, and partial allocation/start rollback. An
installed live IBS system-scope case requires the matching kernel and remains
unrun here. These additions use existing Make/Bazel sources and test manifests;
no build-bsd staging or publication policy changes are needed.

CPU-scope validation: native Make build passes; 23 ATF cases pass and three
root/live cases skip. The option fixture and ten-scenario command lifecycle
mock pass ASan/UBSan. The scenarios include sparse active CPUs and cleanup
on the second allocation or start failing. No hardware or full Bazel artifact
qualification is claimed for this follow-up.

The capability-metadata follow-up appends CPUID Fn8000001B EAX to each IBS
payload (six Fetch words, eleven Op words; ABI minor 0x07). This avoids deriving
optional field support from the decoder host. Legacy payloads remain readable
with unavailable capability-dependent fields. The decoder now exposes supported
branch targets, load-resync state, and DTLB level with the capability-dependent
physical-address validity rule. The runtime mock checks the actual emitted
mask; native fixtures cover old/new layouts, supported/unsupported/invalid
capabilities, DTLB states, non-memory/non-branch samples and reserved metadata.

The comparison uses pinned Linux `arch/x86/events/amd/ibs.c`,
`arch/x86/include/asm/perf_event.h`, and `arch/x86/include/asm/amd/ibs.h`.
Linux minima are 16 Fetch cycles and 144 Op events, with perf interrupt
accounting/throttling. The hwpmc minimum stays 65536 pending equivalent rate
control and interrupt-load validation; it is a software-policy difference,
not a claim that AMD hardware lacks shorter periods.

Capability-payload validation: native bsdtrace/tests, libpmc and hwpmc builds
pass; 24 ATF cases pass and three root/live cases skip. Updated capability and
runtime cases pass after adding minimum-length legacy payloads and nonzero/
future feature bits. ASan/UBSan checked 2262 valid, truncated and mutated logs,
plus the minimum legacy layouts and the actual IBS runtime mock. Full Bazel
artifact/install qualification and physical AMD capture remain outstanding.

The memory-source follow-up interprets the pinned Linux legacy/extended IBS
source encodings using the capture's family/model and capability word. It
reports cache levels, memory/I/O sources, locality and reliable modified-cache
indications. It applies erratum 1293 and family 19h cache-hit-state exclusions;
unknown identity or encodings stay unavailable. The register extraction now
retains both high DataSrc bits, preventing a future code from aliasing a known
older source. Uncacheable records never produce a cache-hit classification or
cache-miss latency, even when stale bits suggest one; I/O remains distinguishable.

The recorded CPUID string uses decimal family but hexadecimal model/stepping,
as emitted by `hwpmc_amd.c`; the old synthetic fixture's decimal-looking model
was corrected. Bounded parsing leaves malformed/nonterminated identities
unknown without losing raw samples. The new native fixture checks source tables,
local/remote DRAM, errata, invalid model strings, non-memory/store records and
uncached latency. Both maintained test graphs include it. This changes decoding
and shared bit definitions, not the capture ABI or publication workflow.

Memory-source validation: bsdtrace/tests, matching libpmc and hwpmc module
builds pass. The native suite reports 25 passes and three root/live skips.
ASan/UBSan checked 2302 valid/truncated/mutated logs and 23 targeted source
fixtures, whose output also parses as JSON. Manual lint and Bazel declaration
syntax checks pass; full Bazel build/install and hardware qualification have
not been performed for these artifacts.

### Maintained qualification preparation, 2026-12-16

Fresh SDK preparation completed through `libmd-plan.py --sdk-only` and
`libmd-stage-tools.py`, using the standard development world profile at
`/usr/obj/usr/src/amd64.amd64/.src_opts`. Inputs, copied payloads and snapshot
hashes are bound in
`/usr/obj/usr/src/bsdtrace-amd-sdk-20261216/toolchain-inputs.json`.
The maintained `repository-cache.py` exported the local Bazel 9.3.1 distribution
only after checking its SHA256 against the ports distinfo
(`6169ed42d506f3466fac899cc0a1ffa05718dece512cde9c2cd5eebf4e9ff4c3`).
The cache and its receipt are under
`/usr/obj/usr/src/bsdtrace-amd-bazel-cache-20261216`.

The current Make-built frontend accepts this format-5 qualification plan:

```
/usr/obj/usr/src/amd64.amd64/usr.sbin/bsd-build/build-bsd bazel-test \
  --bazel-inputs /usr/obj/usr/src/bsdtrace-amd-qualification-inputs-20261216.json \
  --output /usr/obj/usr/src/bsdtrace-amd-qualification-20261216 \
  --jobs 16 --signing unsigned
```

The inputs select the program, installation archive and 23 explicit safe native
ATF cases. Execution was refused with `build lock: Resource temporarily
unavailable` while another maintained system build held the lock. The exclusion
was not bypassed; no Bazel actions or selected tests executed in this attempt.
Retry through the frontend when the lock is available; SDK and source bindings
must still pass its validation. This preparation does not establish component
build/test or Make installation parity, package publication, bundle signing,
verified boot, or protection against compromised root. The parity goal remains
active, including the functional and physical-hardware gaps listed above.

### System-wide user LBR follow-up

The kernel now permits privileged, non-jailed AMD LBR system-sampling
allocations on core row zero. The command accepts `-C` and `-a` for LBR and
requires `kern.hwpmc.amd_lbr_system_version=1`; `list` reports that driver
capability separately. The user-only trigger and kernel/far branch suppression
remain enforced, including for direct libpmc callers.

Pinned Linux `amd_pmu_lbr_sched_task()` clears history on task switch because
records have no address-space identifier. ULE now invokes an optional PMC
system-switch callback before ordinary context switches, thread-exit switches,
and initial CPU entry. A kernel-owned per-CPU byte gates this callback; only
running system LBR sets it. IBS, other system sampling, process LBR and CPUs
outside the capture set do not enter the callback. This still covers switches
where neither process has virtual PMCs.
The AMD callback clears only an active system LBR counter. Clearing before the
switch is valid for this user-only mode: kernel branches cannot refill the
history between clearing and entry into the new task. The callback marks LBR
not running while disabling and clearing its MSRs, so an intervening NMI skips
capture and does not re-enable partially cleared history. It preserves the
original control-register values for eventual stop/release.

PMC minor ABI 0x08 binds the module to a base kernel containing the new hook;
an old kernel cannot silently load this implementation. The maintained
Make/Bazel graphs include the private runtime header, module header closure,
and installed `lbr_runtime_test`. The existing build-bsd frontend and backend
entry points cover these changes; its manual now identifies the base-kernel
requirement. No staging, signing, packaging-policy or publication bypass is
introduced.

Validation: native bsdtrace/tests, matching libpmc, hwpmc module, and GENERIC
`sched_ule.o`/`kern_pmc.o` compile. The suite reports 25 passes and three live/root
skips (`/tmp/bsdtrace-system-lbr-tests.db`). The actual LBR runtime implementation
passes inert MSR checks at depths 16 and 32: clearing, NMI-visible disabled state,
non-LBR/process/inactive exclusions, original-register restoration and restart.
The command lifecycle mock now covers fourteen scenarios, including multi-CPU
LBR, sparse all-CPU discovery, partial allocation failure and partial startup
failure. Both mocks pass ASan/UBSan. These are compile and mock results, not
proof of live task-switch/NMI interleavings, CPU hotplug, row contention or
sustained capture. Full kernel linkage/boot and physical AMD qualification
remain outstanding, as does the maintained Bazel execution behind the build
lock. Nothing was installed or loaded.

The follow-up narrows the original global system-sampling gate to
`pmc_system_switch_active`, maintained locally by LBR start/stop. A stop caused
by sample-ring pressure clears the gate, and the existing restart path restores
it. The base kernel owns the byte, so its storage remains valid when the module
is absent. No new build-bsd option or staging/publication policy is needed;
existing kernel source closures include `pmckern.h` and both changed kernel
translation units. The frontend manual records the narrower scope.

The LBR running flag is now volatile with explicit compiler barriers around
register programming. Start and scheduler reset publish running only after the
last enable write. Otherwise an NMI could stop capture after publication and
the interrupted code could subsequently re-enable it. The inert production-code
fixture checks disabled state at every enable write, per-CPU gate transitions,
process-mode exclusion, and stop/restart. ASan/UBSan passes. The generated AMD
object was inspected for the retained disabled store and final running store;
this supplements the mock but does not prove physical NMI behavior.

Performance remains unmeasured. For depth 16, an active system-LBR switch resets
32 branch registers plus three control/status registers. Without active system
LBR on that CPU, the added scheduler path only reads the per-CPU gate and
branches; it does not call PMC or write MSRs. The pinned Linux AMD backend also
clears each FROM/TO pair through a perf scheduling callback. Its surrounding
perf lifecycle differs, so register counts alone are not a latency comparison.
Hardware qualification must measure baseline versus a matching kernel with no
capture, IBS capture, and LBR capture separately, including a context-switch
heavy workload and capture on a subset of CPUs.

### Process/CPU intersection follow-up

`sample -C cpus -p pid` and `sample -C cpus -- command` now restrict process
sampling to the selected CPUs, including `--inherit` descendants. `-a` combined
with a process selects a snapshot of all currently active CPUs. This uses one
virtual counter and does not change target affinity. Its period advances during
eligible target execution, rather than providing a separate period per CPU.
Without a process, the existing system-scope per-CPU counters remain unchanged.

The new `pmc_set_cpu_filter()` API sends a fixed 4096-bit bitmap through an
appended syscall operation. The kernel validates the reserved word, nonempty
mask, bounds and active CPUs. It accepts only newly allocated process-sampling
PMCs before any attachment or start. The mask is immutable for the capture,
shared by all targets and freed with the counter. The scheduling-in path skips
hardware placement on excluded CPUs, so this is a capture filter, not a decoder
filter over unrelated system samples. A rejected filter setup releases the
counter and log before creating or attaching the target. CPU hotplug does not
expand a filter. PMC minor ABI is now 0x09.

The maintained Make/Bazel graphs include the private predicate header, kernel
closure, new library manual and direct API fixture. The existing frontend and
backend targets need no new option; the build-bsd manual records the matching
library/kernel requirement. No staging, signing or publication policy changes.

Native command/tests, libpmc and hwpmc builds pass. The suite reports 25 passes
and three root/live skips (`/tmp/bsdtrace-cpufilter-tests.db`). The predicate
fixture checks all 4096 bit positions, empty masks, out-of-range selections and
unfiltered behavior. The production-command mock now has eighteen scenarios,
including process/CPU selection, LBR, descendants and filter-setup rollback.
Both fixtures pass ASan/UBSan. The direct library fixture checks bitmap encoding,
duplicates, invalid inputs and propagation of an unavailable kernel operation
without entering the kernel. These do not establish live migration, descendant
scheduling, CPU hotplug or kernel ioctl admission behavior. Matching-kernel AMD
hardware validation and full maintained Bazel/install qualification remain open.

### Offline mapping metadata follow-up

`sample-decode -m` now exposes the saved map-in/map-out, process-create,
fork, exec, counter-exit and process-exit records in text and JSON. Sample
records also carry their PMC ID. The comparable pinned Linux perf script
controls are `--show-task-events` and `--show-mmap-events` in
`tools/perf/Documentation/perf-script.txt` at
`d74658b96e25068f71203c4be3d2c2c827f8b10c`.

Output preserves file order and recorded TSCs. In the current producer,
`pmclog_process_callchain()` preserves `ps_tsc` while mapping and lifecycle
writers timestamp their reservations, so a buffered sample can follow a newer
unmap or exit in the file. A future resolver must not apply the current map
state blindly in file order. It must also distinguish PROCEXIT (counter value)
from SYSEXIT (process lifetime), handle fork/exec/PID reuse, and account for
ambiguous ordering rather than silently assigning a symbol.

The current MAP_IN record has only PID, page shift, start and path; it has no
mapping end, file offset or build ID. The decoder explicitly reports the latter
three JSON fields as null and does not open paths. Initial process-map logging
also merges adjacent executable regions backed by the same vnode without
retaining offsets. Exact general mapping reconstruction and verified binary
identity therefore remain open requirements, not accomplishments of this
metadata export. Timestamp sorting alone will not supply the missing fields.

Known mapping/lifecycle records are length-checked even when metadata is
hidden. Variable strings require an in-record terminator; command names and
unmap ranges are validated. Strings escape controls and non-ASCII bytes to
preserve arbitrary pathname bytes without emitting terminal controls or invalid
JSON. This byte encoding is documented; it is not UTF-8 decoding.

The existing Make and Bazel source, test and installation targets already
include all changed files and the grep runtime used by the escaping regression.
The maintained `build-bsd` format-5 qualification route needs no new frontend
option, backend target, signing/staging helper or publication policy change.
The command manual documents the option and its limits. Native command/tests
build successfully; `/tmp/bsdtrace-metadata-tests.db` records 25 passes and
three live/root skips. The added escaping assertions pass separately in
`/tmp/bsdtrace-metadata-escaping-tests.db`. The production decoder passes
ASan/UBSan with a parsed JSON byte round-trip, twelve malformed metadata runs
(with and without metadata display), and 160 deterministic truncation/mutation
inputs. Manual lint and scoped diff whitespace checks pass. These are offline
checks, not hardware qualification or full Bazel execution. The competing
build-bsd package process (PID 38993) was revalidated live; the pending maintained
Bazel qualification has not bypassed its build lock.

### Extended user mapping ranges

The metadata follow-up above described the legacy format. New bsdtrace captures
now opt into `PMC_LOG_F_MAP_EXT` through `pmc_configure_logfile_flags()`.
`PMCLOG_TYPE_MAP_IN_EXT` carries PID, page shift, inclusive start, exclusive end,
byte offset in the backing file at start, and pathname. The pinned Linux
`include/uapi/linux/perf_event.h` defines analogous address/length/pgoff fields
for MMAP2, plus identity and protection fields that this extension does not yet
supply. Legacy map records remain readable, with unavailable geometry reported
as null; kernel mappings and mappings without known regular-file geometry
continue to use that format.

The executable mmap hook now passes range and offset to the PMC producer.
Initial mapping collection accumulates the vm_map entry offset and backing
object offsets, checking overflow. Extended logs retain each executable entry
instead of dropping adjacent entries backed by the same vnode. This is a
separate `pmckern_mmap` descriptor: the kernel-object list descriptor consumed
by HWT is unchanged. PMC minor ABI 0x0a binds hwpmc to the matching base kernel.
The option is set before publishing a new log stream, is immutable for that
stream, and is reset on reconfiguration. Existing `pmc_configure_logfile()`
clients still request zero flags and retain legacy map records. Unknown flags
and flags on close are rejected. Older kernels reject the extension explicitly.

libpmc parses the extended record into `pl_u.pl_mix`. The new parsed member does
not enlarge the existing public event union; compile assertions check this,
including a successful `-m32` header check. The wire record has fixed 64-bit
geometry and a checked 48-byte pathname offset. bsdtrace exports the real
geometry in text/JSON. Both readers reject empty/reversed ranges, overflowing
file extents, invalid page shifts and unterminated paths. pmcstat raw log display
prints the extended geometry. Its profile mapper still assumes an image-wide
text mapping and cannot represent arbitrary slices without changing the bias
used by its plugins; it now explicitly refuses extended records rather than
silently making that assumption. Extending that resolver remains unfinished.

The existing Make/Bazel sources, header closures, tests and installation rules
cover the implementation. Both manual manifests add the API alias. The
build-bsd manual records the matching kernel/library requirement; no frontend C,
backend-target, staging, signing or publication-policy change is needed.

Native libpmc, bsdtrace/tests, hwpmc, libpmcstat, pmcstat and HWT builds pass.
GENERIC vfs_vnops.o, kern_linker.o and kern_pmc.o compile; this is not a full
kernel link or boot. `/tmp/bsdtrace-mapext-tests.db` records 25 passes and three
root/live skips. The real-library fixture covers default and extended config
flags, close/error behavior, byte-at-a-time extended record input, maximum
pathname length and malformed geometry. The production parser passes ASan/UBSan
with that reader fixture; the decoder passes twelve malformed runs and 160
truncation/mutation inputs, and matching pmcstat raw decoding succeeds. The
syscall-interposing API fixture itself is run natively; the sanitizer reader
harness does not interpose on sanitizer runtime syscalls. Command/library manual
lint and scoped whitespace checks pass. The much larger build-bsd manual has
pre-existing lint messages; none point to the newly added mapping paragraph.

This supplies missing geometry, not complete symbolization. Build IDs, binary
replacement/deletion, mmap/unmap timestamp races, initial-snapshot races,
protection changes/JIT mappings, temporal ordering and live COW/file-slice
validation remain open. Full Bazel/install qualification is also still open:
the former package-build process exited, and the maintained retry correctly
rejected its stale SDK pmclog.h binding before running Bazel. A fresh SDK receipt
is being prepared instead of rebinding that old receipt.


### Extended mapping qualification follow-up (2026-12-16)

Fresh SDK preparation completed at
`/usr/obj/usr/src/bsdtrace-amd-sdk-mapext-20261216`. The maintained qualification
verified that receipt. Its first three attempts stopped before compilation on
missing offline module archives (skylib, then protobuf, then Swift/Java rule
archives); these are input-preparation failures, not passing builds. Each
attempt retains a separate evidence directory. Archive preparation checks BCR
source metadata against `MODULE.bazel.lock` and then checks the archive against
the metadata integrity value. Qualification retains download-disabled and
lockfile-error modes, using the supported format-5 `distdirs` input.

Independent maintained Make references now pass for `pmu-events/jevents`,
`libpmc`, and `usr.sbin/bsdtrace`, using 16 jobs, Make metadata, isolated objects
and NO_ROOT stages under `/usr/obj/usr/src`:

- `bsdtrace-amd-mapext-jevents-reference-20261216`
- `bsdtrace-amd-mapext-libpmc-reference-r2-20261216`
- `bsdtrace-amd-mapext-command-reference-20261216`

The libpmc reference binds the independently built jevents executable by receipt
and artifact hashes. The command reference similarly binds the new shared
libpmc and audits the link. This resolves the initial libpmc reference's missing
jevents failure without substituting previously generated tables. Both failed
and successful reference directories are retained.

The command's staged tests with that matching libpmc report 25 passes and three
root/live skips in `/tmp/bsdtrace-mapext-reference-tests.db`. Of those passes,
`ptwrite_header_compiles` and `meta_unparsable_warns` consume host-installed
header/kernel paths and do not qualify the new stage's installed interfaces.
The other 23 cases supply offline CLI, decoder and runtime-fixture evidence.
The Make reference receipts do not claim Bazel parity, package publication or
hardware qualification. No host installation or reboot occurred. The maintained
build-bsd frontend and format-5 backend already support these qualification
inputs; no additional frontend, signing or publication-policy change is needed.

The fourth attempt also exposed missing registry patches and the Kotlin rule
archive. Complete locked module archive/patch preparation is recorded in
`/usr/obj/usr/src/bsdtrace-amd-module-closure-20261216/downloads.json`, alongside
the earlier archive inventories. The fifth attempt progressed into analysis
(187 packages and 18,342 configured targets observed), where it reported absent
SDK generator targets: basename, cmp, grep, head, lex, m4, mktemp, sort, tr and
wc, including their runtime closures. This is not successful compilation.
A new maintained SDK plan at `bsdtrace-amd-sdk-mapext-r2-20261216` is complete;
staging is running with those tools explicitly selected in
`bsdtrace-amd-sdk-mapext-tools-r2-20261216.json`. The previous SDK and failed
attempts are retained without receipt changes. Artifact/install comparison
against the independent Make references remains pending a successful Bazel run.
The command reference also retains `offline-tests.txt` and
`offline-test-evidence.json`; all three Make references' source and implementation
hashes were rechecked against the current tree with zero mismatches.

The fifth analysis run subsequently ended with exit 1, 187 loaded packages and
18,354 configured targets. Its 20 absent tool/runtime labels are all covered by
the replacement SDK tool selection; no other error category was found in that
run. The independent Make stage's seven ELF executables also pass the maintained
split-debug checker (debuglink names, CRCs, ELF identity and any build-ID pairing),
recorded in its `split-debug-evidence.json`. This does not substitute for a
comparison with the pending Bazel artifacts. The maintained `build-bsd plan
kernel --jobs 16 --kernel GENERIC --signing unsigned` plan was checked to retain
`/usr/src`, `/usr/obj`, source provenance checks and the normal kernel option
checks; a full kernel build/boot has not been claimed.


### IBS switch-out delay identified in source review

The scheduler overhead discussion above describes the new system LBR reset
hook. Process-scoped IBS has a separate, larger existing cost:
`pmc_process_csw_out()` invokes the class stop callback for each scheduled,
non-stalled virtual PMC, and `ibs_stop_pmc()` unconditionally executes 50
`DELAY(1)` iterations plus register clears. Its legacy path also delays one
microsecond before clearing ENABLE. This sequence exists in the original HEAD
IBS implementation as well; it is not introduced by the LBR scheduler hook.
These are explicit software delays, not measured end-to-end context-switch
latencies, and they do not apply to ordinary untraced threads.

At the pinned Linux commit, legacy `perf_ibs_stop()` uses STARTED, STOPPING and
STOPPED state to consume delayed NMIs without an unconditional 50-us wait.
Family 10h alone gets the two-write erratum-420 disable sequence. With IbsDis,
Linux stops through CTL2 and waits during start only while VALID remains set,
up to 50 us; its NMI stop path clears VALID to avoid that wait. Bringing our
stop/start state handling closer to this remains implementation work. Merely
removing DELAY would discard the current delayed-NMI handling assumption.
Validation must cover an NMI at each stop/start register transition, a delayed
NMI with VALID clear, both IBS units pending, stop from enqueue failure,
restart on another process, and repeated stop. Hardware interrupt attribution
and switch-heavy performance measurements remain required after mock checks.


### Production IBS dispatcher regression coverage

`pmc_ibs_intr()` now lives alongside the private runtime implementation so the
existing inert MSR fixture compiles the actual dispatcher as well as the sample
processors. The dispatcher body is unchanged. The fixture checks a missing CPU
state, no pending source, simultaneous valid Fetch/Op samples, a new valid
sample before an owed empty NMI, bounded accumulated credits, exhaustion back
to an unhandled NMI, and independent STOPPING states. These cases exercise the
interrupt accounting needed by the planned stop-delay redesign; they do not
remove the delay or qualify physical NMI delivery.

The expanded fixture passes native Make and ASan/UBSan. hwpmc recompiles
`hwpmc_ibs.o` and links successfully against the existing GENERIC build headers
(`/tmp/bsdtrace-ibs-dispatch-module.log`); it was not loaded. Existing Make/Bazel
header closures and the `amd_runtime` case include the change, so no new target,
installation entry, build-bsd frontend option, or signing/publication policy is
needed. A fresh independent command reference is being built because the test
source changed; the previous reference remains historical evidence.

The replacement SDK completed with the missing tools included. The maintained
r6 Bazel run verifies that receipt and has progressed into dependency analysis
without the prior missing-tool errors. It is still running, so no completed
Bazel artifact/install comparison is claimed yet.


### Refreshed Make reference and archive-order correction

`bsdtrace-amd-mapext-command-reference-r2-20261216` now passes the maintained
Make build/install reference with the production dispatcher fixture included.
Its `offline-tests.txt` records 23/23 selected cases passing from the private
stage with the independently built matching libpmc. Host-installed-path and
live/root cases were not selected or counted in this run; the raw result is
`/tmp/bsdtrace-mapext-reference-r2-tests.db`.

The r6 Bazel analysis ended on a separate source-graph inconsistency:
`//lib/libc:shared_objects_archive` selected `mount_anon.o` but libc's explicit
member order omitted it. `make -C /usr/src/lib/libc -V SRCS` places
`mount_anon.S` between `cap_clofork_get.S` and `rdom_join.S`; the source-owned
Bazel archive order now includes that object in the same position. The strict
archive membership check is retained. No syscall implementation or generated
syscall list was changed. This synchronizes the existing maintained backend;
no build-bsd frontend option or stage/signing/publication-policy change is
needed. The r7 qualification uses the same verified inputs and a fresh output
directory; completion and artifact/install comparison remain pending.


### PIE integration correction

The r7 run passed target analysis and executed 14,547 build processes, then
failed at the command link: ordinary `sample_options.o` contained absolute
`R_X86_64_32` relocations incompatible with bsdtrace's PIE link. The helper now
uses Make's C17/PIE/PIC settings explicitly. The six native test executables also
use explicit C17, PIE compilation and PIE links, matching their Make builds;
the syscall-interposing API fixture retains its required exported syscall
symbol. This fixes the maintained Bazel declarations without weakening PIE.
The r7 run executed none of its 23 tests and is not a passing qualification.

The r8 input additionally selects libpmc's shared library, static archive and
installation archive, so comparison can cover its new API and manual alias as
well as the command installation. It uses the same verified SDK and locked
module inputs. No frontend C, Make recipe, stage policy, signing policy or
publication-policy change is required for this declaration correction. Source
whitespace checks pass; Bazel build/test and artifact comparison are pending.


### Completed AMD command/library build and installation qualification

The maintained r8 run passed all 23 selected tests and captured both command and
libpmc artifacts. Artifact comparison then found two remaining declaration
gaps. The test installation copied six raw executables without Make's separate
debug files; these now use `utility_installation()` and its maintained debug
directory policy. The command's Bazel dependency order put libpmc first, whereas
Make's LIBADD puts it after libm; the declaration now preserves Make's order.
The r9 split-debug run and final r10 run both passed qualification. These changes
use existing maintained installation rules and require no build-bsd frontend C,
Make, signing or publication-policy changes.

Final build evidence is under
`/usr/obj/usr/src/bsdtrace-amd-mapext-qualification-r10-20261216`: a passed
maintained build-bsd receipt, 28 selected targets, and 23/23 selected tests
passing (cache status is retained in the test reports). No installed-path or
live/root case is counted. The original r8 run executed all 23 cases; later
runs retain their own reported cache/execution status.

`bsdtrace-amd-mapext-install-parity-r10-20261216` contains the immutable capture
bindings, private extraction receipts, the comparison receipt and its exact
`check.py`. All 19 command/test paths and 74 libpmc paths match the independent
Make component METALOG inventories. The comparison covers owner/group/mode,
package tags, symlink and hardlink relationships, literal non-ELF payloads,
ELF dependency order, imports/exports and hardening, static-library symbol
comparison, and eight executable/shared-library split-debug pairs. ELF section
differences and byte identities remain explicit in the receipt; this is not a
claim of identical compiler output or full behavioral ABI equivalence.

The comparison uses `component.METALOG`, not the combined root-stage METALOG:
the latter also contains the two locale symlinks created by base mtree setup.
Those are not component installation payloads. The six previously absent debug
files were actual component gaps and are now present and validated. Independent
references are `bsdtrace-amd-mapext-command-reference-r3-20261216` and
`bsdtrace-amd-mapext-libpmc-reference-r2-20261216`; subsequent corrections changed
Bazel declarations, not their native C/Make inputs. The command reference's
predecessor r2 also records 23/23 staged offline tests passing.

This completes this build/install comparison, not the overall parity goal.
The IBS unconditional stop delay, adaptive rate control, richer offline
symbolization and LBR interpretation, full matching-kernel validation, physical
interrupt/migration/overflow qualification and performance measurements remain
open. No host installation, module loading, upgrade or reboot was performed.


### IBS stop-delay redesign: source and mock validation

The unconditional stop drain described above is now removed in the dev
worktree. Legacy stop publishes a bounded late-NMI credit before disabling the
unit; only family 10h uses the two-write count-clear erratum sequence. Repeated
stop does not mint additional credits. A credit survives restart under another
PMC and is consumed by an otherwise empty interrupt. As in Linux's legacy
STOPPED accounting, this cannot perfectly distinguish a delayed IBS NMI from
an unrelated NMI when VALID is clear. Unknown-NMI policy is unchanged.

With IbsDis, stop asserts CTL2 DIS and leaves a pending VALID sample for its NMI.
Restart waits at most 50 microseconds only while VALID remains set. A stop from
sample enqueue failure clears VALID in that interrupt, avoiding a later wait.
A timed-out restart retains one bounded late-NMI credit before replacing the
old sample. A second VALID read closes the race where the pending NMI clears
the sample between the timeout read and credit publication. The new regression
failed on the initial implementation and passes with this correction. Start
performs no writes after its final enabling write, so an immediate NMI-driven
stop cannot be undone by the returning start routine.

The production runtime/dispatcher fixture covers Fetch and Op, legacy modern
and family-10h disable sequences, VALID interrupts before and after each stop
register write, repeated stop, ownership replacement, delayed empty interrupts,
IbsDis no-pending restart, delayed delivery during restart, bounded timeout,
the timeout-read race, enqueue failure and an NMI immediately after enabling.
Native Make and ASan/UBSan runs pass. The hwpmc module rebuilds and links against
existing GENERIC headers (`/tmp/bsdtrace-ibs-stop-module.log`); it was not loaded.
The native build log is `/tmp/bsdtrace-ibs-stop-build-r2.log`.

The existing Make program, Bazel `ibs_runtime_headers` dependency and
`sample_test:amd_runtime` case cover these private source changes. No public
build input, installation inventory, frontend option, stage/signing helper or
publication policy changes, so `build-bsd.c` and its backend targets need no
change. The r10 Bazel/install receipts above predate this redesign and do not
qualify its new fixture binaries; refreshed Bazel validation remains pending.
These checks establish modeled register transitions, not hardware NMI timing,
full matching-kernel correctness or measured scheduler overhead. Adaptive rate
control, offline symbolization/LBR interpretation and the broader live hardware
qualification remain open. No installation, upgrade or reboot was performed.


### IbsDis sample reload and refreshed stop qualification

The maintained `build-bsd bazel-test` run at
`/usr/obj/usr/src/bsdtrace-amd-ibs-stop-qualification-20261216` passed all 23
selected tests and its 28 selected targets. This qualifies the stop redesign's
userland fixture build; the matching native `sample_test:amd_runtime` case also
passes (`/tmp/bsdtrace-ibs-stop-runtime.db`). It does not qualify live hardware.

Further comparison with pinned Linux `perf_ibs_handle_irq()` found that its
successful rearm brackets the CTL1 reload with CTL2 DIS. Our sample handlers
previously wrote CTL1 alone. Both now use `ibs_rearm_pmc()`: assert DIS while
preserving CTL2 filter settings, reload CTL1, then restore CTL2 with DIS clear.
Legacy hardware keeps its single reload write (plus the existing Fetch reset
toggle where required). Accepted and software-filtered samples use this path;
enqueue failure still stops without rearming. No delays are added.

The new production-runtime regression fails on the former single-write path
and passes with the fix. It checks both Fetch and Op, accepted and discarded
samples, three-write ordering, cleared VALID, preserved filter settings and no
delay. Native Make, ASan/UBSan and the hwpmc module build pass; logs are
`/tmp/bsdtrace-ibs-rearm-build.log` and `/tmp/bsdtrace-ibs-rearm-module.log`.
A fresh Bazel run is in progress at
`/usr/obj/usr/src/bsdtrace-amd-ibs-rearm-qualification-20261216`; the preceding
stop receipt predates this follow-up. Existing private-header closures and test
targets cover the helper; no build-bsd frontend, stage, signing or publication
change is required.

Rate-control review remains open. Linux accounts interrupts even for several
sample-discard paths and uses perf core overflow/throttle handling, whereas
our queue-capacity stall is resumed by `pmc_process_samples()` only after it
processes at least one queued sample. A future rate throttle cannot simply set
`pps_stalled`: an empty queue would not guarantee restart. Frequency control
also needs per-CPU active-event state and recorded effective periods rather
than merely a CLI period conversion. The pinned Linux Op rearm additionally
preserves writable current-count random bits for dispatched-op counting; this
is another remaining source-comparison item. The existing minimum-period
policy is unchanged until these mechanisms are implemented and tested.

The rearm qualification subsequently completed successfully: its receipt reports
28 selected targets and 23/23 selected tests passed. The native runtime case
also passed (`/tmp/bsdtrace-ibs-rearm-runtime.db`). This supersedes the pending
status immediately above for build/test validation only; physical interrupt
behavior and performance remain unqualified.


### Preserve dispatched-op random count on sample reload

Pinned Linux `perf_ibs_handle_irq()` retains `IBS_OP_CUR_CNT_RAND` (bits 38:32)
from the captured Op control register when RDWROPCNT and dispatched-op counting
are both enabled. `arch/x86/include/asm/perf_event.h` at the same commit explains
that hardware preloads these seven low current-count bits with random values.
Our prior reload discarded them. `ibs_rearm_pmc()` now receives the captured
control value and preserves only those bits under those same conditions.
Cycle-count mode and CPUs without writable current count keep their previous
reload behavior. The captured sample itself is unchanged; high current-count
bits and VALID do not propagate into the next interval.

The new regression failed before the fix. Its matrix covers legacy/IbsDis,
writable/read-only count, cycle/dispatched-op modes, accepted/software-filtered
samples and zero/mixed/all-set seven-bit seeds. Native Make, ASan/UBSan,
`sample_test:amd_runtime` and the hwpmc module build pass. Evidence includes
`/tmp/bsdtrace-ibs-random-build.log`, `/tmp/bsdtrace-ibs-random-module.log` and
`/tmp/bsdtrace-ibs-random-runtime.db`. The maintained build-bsd receipt at
`/usr/obj/usr/src/bsdtrace-amd-ibs-random-qualification-20261216` reports 28
selected targets and 23/23 selected tests passed. There is no new public ABI,
SDK input, CLI option, installation entry or build/signing/publication policy;
existing Make/Bazel header closures cover the private runtime change and no
build-bsd frontend/backend change is required. No live hardware result is
claimed and no module was loaded.

Rate-control comparison now also includes `kernel/events/core.c` at the pinned
Linux commit, saved as `/tmp/linux-perf-core-pinned.c`. Its
`__perf_event_account_interrupt()` counts interrupts against a per-tick budget,
requests a perf tick when throttling, and adjusts frequency periods using the
completed interval. `perf_event_task_tick()` advances the accounting sequence
and unthrottles active contexts; `perf_adjust_period()` smooths period changes
by one eighth. This is more than queue-pressure handling.

For our integration, `hardclock()` currently calls `PMC_FN_DO_SAMPLES` only when
`PMC_CPU_HAS_SAMPLES()` is set. `pmc_process_samples()` returns before its stalled
restart loop when it processed no samples. A rate-limited, software-filtered
IBS stream therefore needs an explicit CPU-local restart obligation independent
of queued records, with stop/detach/migration cancellation and no stale PMC
pointer retained after release. CPU-local accounting must include rejected
samples, and restart must not accidentally clear a queue-pressure stall. These
requirements remain implementation work, along with effective-period metadata,
frequency-mode API/CLI controls and the lower-period policy. They are not
satisfied by the random-count reload fix.


### IBS interrupt budget and queue-independent deferred restart

The dev backend now counts valid running Fetch/Op samples before software
filtering and pauses a unit at its per-CPU, per-tick budget. The loader tunable
`kern.hwpmc.ibs_max_samples_per_tick` defaults to 100; zero is treated as one.
The ceiling is shared by successive owners of a hardware unit within a tick.
It is a fixed interrupt budget, not adaptive frequency targeting or a measured
NMI-time budget. `kern.hwpmc.ibs_throttles` counts aggregate throttle transitions,
including deferred starts. It is not yet per-capture throttle/loss metadata.
Minimum capture periods remain unchanged.

An optional kernel-only `pcd_process_samples` callback runs after MI processes
all three rings, even if they were empty. IBS sets the existing CPU sample-work
flag when it needs a deferred restart; no new scheduler hook is introduced.
The callback reschedules itself within the same tick, and after the tick changes
it restarts only a currently configured, running, CPU-enabled PMC whose separate
queue-full stall has cleared. The obligation contains no saved PMC pointer.
Explicit stop and unconfigure cancel it. A successful restart clears the old
obligation before enabling, so an immediate new NMI may safely establish a new
one. Only the currently configured owner can be resumed. The default no-sample
hardclock gate remains unchanged.

The actual config, stop/start, dispatcher and deferred callback are compiled
into the inert fixture. Tests cover both units and legacy/IbsDis paths, accepted
and entirely filtered streams, same-tick repeated drains, empty-queue restart,
independent queue pressure, stop/unconfigure, owner replacement without budget
reset, disabled/stopped PMCs, simultaneous Fetch/Op throttling, immediate NMI
on deferred restart, and tick wrap. Native Make, ASan/UBSan and the native
`amd_runtime` case pass. The module rebuild recompiles hwpmc_mod, IBS and the
other affected classes and links successfully; it was not loaded. Logs are
`/tmp/bsdtrace-ibs-rate-build-r2.log`, `/tmp/bsdtrace-ibs-rate-module.log`, and
`/tmp/bsdtrace-ibs-rate-runtime.db`. hwpmc(4) documents the new controls; mandoc
reports the same IMPLEMENTATION NOTES section-order warning as HEAD.

Make and Bazel already include hwpmc(4), the runtime header and fixture. The
class callback changes only the `_KERNEL` part of sys/pmc.h, but that file is a
bound SDK input. The maintained Bazel run correctly refused the prior SDK:
`SDK input changed: /usr/obj/usr/src/amd64.amd64/tmp/usr/include/sys/pmc.h`.
It did not run tests. A fresh SDK plan is being prepared at
`/usr/obj/usr/src/bsdtrace-amd-sdk-ibs-rate-20261216`; earlier receipts must not
be reused as proof for this change. The existing build-bsd exporter/verifier
and normal targets handle this dependency change, so no frontend option,
stage/signing helper or publication-policy change is needed.

Remaining work includes the refreshed SDK/Bazel checks, per-capture throttle
records, adaptive frequency control and effective-period metadata, full kernel
validation, and physical NMI/restart/migration/performance tests. No hardware
qualification, installation, upgrade or reboot is claimed.


### Discover the running kernel's IBS budget

`bsdtrace list` now reports the running kernel's effective interrupt budget per
unit/CPU/tick. JSON includes `amd_sampling.ibs_max_samples_per_tick`, with null
when the sysctl is unavailable; a zero tunable is reported as its effective
minimum of one. This is driver policy rather than a CPU capability or requested
frequency. The manual points to hwpmc(4) and its aggregate throttle counter.
On the unchanged older host kernel, the freshly built command produced valid
JSON with null as expected. The updated native `amd_cli`, `amd_lifecycle` and
`amd_runtime` cases pass (3/3, `/tmp/bsdtrace-ibs-rate-cli-tests.db`). The command
build log is `/tmp/bsdtrace-ibs-rate-cli-build.log`.

The fresh SDK exporter remains active as of this update; it has not yet emitted
a completed receipt. The next qualification input is prepared at
`/usr/obj/usr/src/bsdtrace-amd-ibs-rate-qualification-inputs-20261216.json` and
points to the new SDK workspace/receipt, retaining the verified tool and locked
module inputs. It must only be run after the exporter succeeds. The prior SDK
and failed freshness check are preserved. No target or install inventory changes
are needed for the CLI field; existing command/test/manual rules include it.

The maintained GENERIC kernel plan was rechecked at
`/tmp/bsdtrace-ibs-rate-kernel-plan.txt`: standard /usr/src and /usr/obj, 16 CPUs,
source provenance checks, normal kernel identity/options checks and development
malloc settings. This was a plan check only, not a full build, installed-kernel
check, bundle-signature verification or verified-boot/root-protection proof.

The SDK exporter has now completed successfully and emitted
`bsdtrace-amd-sdk-ibs-rate-20261216/toolchain-inputs.json`. The maintained rerun
uses the prepared new input at
`/usr/obj/usr/src/bsdtrace-amd-ibs-rate-qualification-r2-20261216`; it is still
running and no passed receipt is claimed yet.

Capture-specific throttle accounting must not use a delta of the global
`ibs_throttles` counter: unrelated captures can change it. Source review found
that `pmc_release_pmc_descriptor()` stops and unconfigures system PMCs, marks
virtual PMCs deleted, and waits for their running/queued references before the
class release callback and before unlinking the owner. This gives a candidate
final-summary point for per-PMC counters; it does not by itself implement
throttle records or live statistics. Such counters must include CPU migration
and descendant activity, and log emission failure must follow the existing
logger error/drain semantics. Tests must distinguish two concurrent owners,
filtered-only throttling, explicit stop/restart and final release.

A new clean GENERIC build was not started because process inspection found
other queued buildkernel commands for GENERIC/GENERIC-TEST/GENERIC-NODEBUG under
`/usr/obj/5BSD-heavy-build.lock`. Starting another clean build against the same
objects would interfere with that work. Their results are not claimed as this
task's qualification. The module and fixture results above remain the current
kernel-source evidence.

The rate qualification has passed the new SDK's full-content verification and
entered dependency compilation. It is still running; compiler progress is not
a test verdict. The verified export is retained rather than rebuilding it.

The per-capture reporting design also needs an opt-in wire-format extension:
libpmc's pmclog reader returns PMCLOG_ERROR on an unknown record type, and the
kernel currently rejects configure-log flags other than PMC_LOG_F_MAP_EXT.
Throttle information therefore cannot be emitted unconditionally into legacy
logs. A summary must identify the PMC and report throttle transitions (not an
invented number of lost samples), and the capture must request the corresponding
format explicitly. Its decoder and pmcstat handling need explicit semantics,
with fixed-width wire layout and checks that the public event union does not
silently grow. This is an identified compatibility requirement, not an
implemented record or a claim of completed per-capture reporting.


### Completed interrupt-budget build/test and install comparison

The maintained run at
`/usr/obj/usr/src/bsdtrace-amd-ibs-rate-qualification-r2-20261216` completed
successfully with the fresh SDK: 28 selected targets and all 23 selected tests
passed, including the production IBS throttle fixture and updated CLI case.
Its SDK verification and captured test/artifact receipts remain under that
output. The preceding progress-only statements are superseded by this result.

The independent Make command/test reference was refreshed at
`/usr/obj/usr/src/bsdtrace-amd-ibs-rate-command-reference-20261216` and passed.
Its staged command, staged fixture programs and independently staged libpmc
passed the same 23 selected offline cases (23/23, no skips) using explicit PATH
and LD_LIBRARY_PATH selections; results are
`/tmp/bsdtrace-ibs-rate-staged-tests.db` and
`/tmp/bsdtrace-ibs-rate-staged-tests.log`. No installed-path or hardware case
is included in this count.

`/usr/obj/usr/src/bsdtrace-amd-ibs-rate-install-parity-20261216` records a passed
comparison of 19 command/test paths and 74 library paths against the independent
Make references. It checks component inventories, owner/group/mode, package
tags, links, non-ELF payload bytes, ELF metadata, archive symbols and split-debug
pairing using the maintained verifiers. Its exact `check.py` is retained and
its SHA-256 matches the comparison receipt. The libpmc reference remains the
prior mapext r2 reference because the library implementation and public API did
not change in the interrupt-budget work. ELF byte/section differences remain
recorded; no claim of byte-identical output or full behavioral equivalence is
made.

This closes the fresh-SDK/Bazel and command-install comparison for the current
interrupt-budget implementation. It does not close the overall Linux parity
goal: per-capture throttle reporting, adaptive frequency/period accounting,
offline symbolization/LBR interpretation, full matching-kernel validation and
physical NMI/migration/overflow/performance qualification remain outstanding.
No upgrade, module loading or reboot was performed.


### Opt-in final per-PMC throttle summaries: native validation

PMC minor ABI 0x0b adds `PMC_LOG_F_SAMPLE_STATS` and fixed-width record type 22,
`PMCLOG_TYPE_SAMPLE_STATS`. The 32-byte wire record contains the common header,
PMC ID, a reserved zero word and a saturating 64-bit throttle-transition count.
The existing configure-log function accepts this additive flag; legacy callers
still request no summaries. New records are never emitted unconditionally to
legacy streams. Public reader-union size/alignment is preserved; native and
-m32 compile-time layout assertions pass.

Each PMC now has a CPU-local throttle count, incremented only when a new deferred
restart obligation is created, including starts refused by an exhausted budget.
No counter allocation occurs in the NMI. IBS release sums the counts after MI
has stopped/unconfigured system counters or descheduled virtual counters and
waited for running/queued references. It emits one final summary while the owner
is still linked, using the normal logger reservation/error path. The count
covers the PMC lifetime and saturates; it is not an exact count of missed
samples. bsdtrace creates fresh PMCs per capture and releases them before log
close, making these totals capture-specific there. A generic client that reuses
a PMC across streams must account for lifetime semantics.

The production summary emitter lives in the existing private logger runtime
header so its opt-in, absent-owner, payload and failed-reservation paths are
exercised by the inert logger fixture. Runtime tests cover independent owner
counts, repeated obligations, CPU aggregation and overflow saturation. Reader
tests feed one byte at a time and reject short records/reserved bits. The raw
pmcstat reader prints summaries; the profile consumer warns about nonzero gaps.
The bsdtrace decoder displays summaries without requiring -m and returns failure
for any nonzero rate-throttle total, with missed_samples explicitly unknown.
The capture command itself still reports lifecycle/logger errors; immediate
capture-status reporting of its own throttle total remains a follow-up.

Native libpmc, bsdtrace, hwpmc, libpmcstat and pmcstat builds pass. The standalone
libpmcstat attempt initially used old installed headers and failed; rebuilding
with explicit matching source include paths passed. No headers were installed.
Five focused ATF cases pass (`/tmp/bsdtrace-ibs-summary-tests-r2.db`), including
loss/malformed records, API options, runtime and lifecycle tests. IBS and logger
fixtures pass ASan/UBSan. The rebuilt pmcstat decoded the summary fixture into
`/tmp/ibs-summary-pmcstat-raw.txt`. Module build logs are
`/tmp/bsdtrace-ibs-summary-module.log` and the logger-header follow-up
`/tmp/bsdtrace-ibs-summary-module-r2.log`.

The existing Make targets include the changes. The Bazel logger fixture now
explicitly depends on `//sys/sys:pmc_user_headers` because it uses the real wire
structure. The wire/API headers require another SDK export and refreshed
library/command references before Bazel/install qualification; the completed
rate-budget receipts above predate these summaries and do not qualify them.
The maintained build-bsd exporter, verifier and library/reference bindings
already support this input change; no frontend C option, new staging path,
signing helper or publication-policy change is required. The new flag and
semantics are documented in pmc_configure_logfile(3) and bsdtrace(8).

Full kernel/physical NMI and release ordering remain unqualified. Adaptive
frequency control, effective-period accounting, capture-status reporting,
offline symbolization/LBR interpretation and the wider parity goal remain open.
No installation, module loading, upgrade or reboot was performed.


### Immediate capture status through release-time statistics

The additive `pmc_release_with_stats(pmc_id_t, uint64_t *)` interface and
`PMC_OP_PMCRELEASESTATS` now return the final lifetime throttle count as part of
release. The new operation reuses the existing owned-PMC lookup and release
path. It sums CPU-local counters after hardware/queued references drain and
before descriptor destruction, then copies out a fixed 16-byte request/response.
Native and -m32 checks verify the count at offset 8. The old release operation
is unchanged. The new library wrapper rejects a null result before the syscall
and leaves caller output unchanged on error; as documented, a kernel copyout
failure can occur after release has already completed.

`bsdtrace sample` uses the returned per-PMC count to report throttling and return
failure immediately, while still draining/closing the capture log. If the stats
operation fails it attempts ordinary release for cleanup and retains failure
status. It does not read or scan the capture file, so this reporting adds work
proportional to the number of counters/CPUs rather than capture size. Offline
summary records remain available to sample-decode and pmcstat.

The API fixture checks zero-initialized request fields, null rejection, a full
64-bit result and unchanged output on syscall failure. The production command's
lifecycle fixture covers own-capture throttling and an unsupported stats
operation, verifying release and logger cleanup. Five focused ATF cases pass
(`/tmp/bsdtrace-ibs-release-tests.db`); libpmc, bsdtrace and hwpmc compile. Logs
are `/tmp/bsdtrace-ibs-release-libpmc.log`,
`/tmp/bsdtrace-ibs-release-command.log`, and
`/tmp/bsdtrace-ibs-release-module.log`. This is source/mock validation, not a
live-kernel test of the new operation or copyout/release races.

Make and Bazel installation declarations both add the
pmc_release_with_stats(3) alias to pmc_allocate(3), and bsdtrace(8) describes
immediate status. The library remains an additive libpmc.so.5 interface in the
uninstalled minor-0x0b feature batch. The maintained SDK plan is being refreshed
at `/usr/obj/usr/src/bsdtrace-amd-sdk-ibs-stats-20261216`; fresh library and command
references and Bazel/install comparison remain required. Existing build-bsd
export/verification/installation machinery supports the new inputs and alias;
no frontend C option, signing helper, staging relocation or publication-policy
change is required. Previous rate-budget receipts do not qualify this API.


### Refreshed release-statistics Make references and staged tests

The independent Make references for the new summary/API batch both passed:
`/usr/obj/usr/src/bsdtrace-amd-ibs-stats-libpmc-reference-20261216` and
`/usr/obj/usr/src/bsdtrace-amd-ibs-stats-command-reference-20261216`.
The command reference binds the newly built library through
`/usr/obj/usr/src/bsdtrace-amd-ibs-stats-library-inputs-20261216.json`.
The library dynamic symbol table contains both pmc_release and
pmc_release_with_stats; its component.METALOG includes the new manual alias.

All 23 selected offline ATF cases passed with zero skips using the command and
library from these reference stages (PATH and LD_LIBRARY_PATH), with native
fixtures from the matching source build. Results are in
`/tmp/bsdtrace-ibs-stats-staged-tests.db`. This covers CLI validation, decoding,
malformed/loss records and mocked backend/lifecycle/API behavior; it is not a
live-kernel or physical-hardware qualification.

The new SDK exporter remains running. The prepared qualification inputs add
pmcstat and libpmcstat to the existing set, for 30 build targets and 23 tests.
Fresh Bazel and installation comparison results remain pending. The existing
build-bsd frontend and maintained reference/export/verification helpers handle
these inputs without a new frontend option or publication-policy change.


### Release-statistics Bazel and installation qualification

The refreshed SDK export at
`/usr/obj/usr/src/bsdtrace-amd-sdk-ibs-stats-20261216` completed successfully.
The maintained build-bsd bazel-test run at
`/usr/obj/usr/src/bsdtrace-amd-ibs-stats-qualification-20261216` passed all
30 selected build targets and all 23 selected tests. The extra build targets
cover pmcstat and libpmcstat, whose readers now consume throttle summaries.
The run verified SDK input, execution-host dependency and snapshot content;
it did not perform publication, signing or verified-boot qualification.

Installation comparison against the fresh independent Make references passed
19 command paths and 75 library paths, including the new release-statistics
manual alias. Results are at
`/usr/obj/usr/src/bsdtrace-amd-ibs-stats-install-parity-20261216/receipt.json`.
The exact comparison driver is preserved there as check.py and its SHA256
matches the receipt. It uses the maintained immutable-artifact resolver,
archive extraction, stage metadata, ELF, archive-symbol and debug verifiers.
This verifies installation inventory/metadata, literal payloads, link groups,
ELF metadata/dependencies/symbols and debug pairing; it does not establish
byte-identical programs or complete behavioral ABI equivalence.

Together with the 23/23 staged Make tests above, these receipts qualify the
selected userland build and offline/mock test scope for the throttle-summary
and release-statistics batch. Physical IBS/LBR capture, NMI timing, migration,
release concurrency and performance remain unqualified. Adaptive frequency
control, effective-period accounting and offline symbolization/LBR
interpretation remain open toward the full parity goal. No installation,
module loading, upgrade or reboot was performed. Existing build-bsd frontend
and maintained build/export/verification helpers handled this batch; no new
frontend option, signing policy or publication path was needed.


### Recorded hardware periods and pending virtual-period accounting

The decoder now exposes hardware_period and hardware_period_unit for IBS
records. It decodes MaxCnt, never the randomized Op CurCnt bits; extended Op
counts and dispatched-op units require recorded capability evidence. Unknown
legacy extended periods and unavailable units remain null/unavailable. The
hardware interval is not a software sampling weight or an exact distance
between samples. No wire/header change is needed because the control register
and capability words already exist in the record. The manual documents these
limits and removes the stale claim that CPU/system-wide capture is absent.

New amd_decode fixtures cover base/extended/reserved intervals, missing legacy
capabilities, zero intervals, randomized current counts, dispatched-op units,
and Fetch text/JSON. Native command/tests build successfully; mandoc and scoped
diff whitespace checks pass. Fresh Bazel and command Make-reference validation
will use the existing, unchanged release-statistics SDK and library reference.
No new build-bsd option, backend target, signing, staging or publication policy
is needed: the maintained targets already own the changed decoder and fixtures.

Further source review confirms a separate virtual-period issue remains:
pmc_process_csw_in writes a saved remaining-event value before start, while
ibs_write_pmc writes CurCnt and ibs_start_pmc subsequently replaces the control
register from the original PMC configuration. ibs_read_pmc returns raw CurCnt,
although pmc_process_csw_out expects remaining events. Legacy stop can also
clear the count before that read. This has not been hardware-reproduced or
fixed by the decoder change. A fix must preserve progress across switch-out,
handle NMI races and old Op CPUs without readable/writable CurCnt, and retain
per-thread migration semantics. Pinned Linux get_ibs_op_count distinguishes
valid completed MaxCnt from an in-progress readable CurCnt, while its
perf_ibs_event_update/period_left and set-period paths preserve remaining work.
Adaptive frequency support must build on corrected accounting; it remains open.


### Hardware-period decoder validation

The maintained run at
`/usr/obj/usr/src/bsdtrace-amd-period-qualification-20261216` passed all
30 build targets and 23 tests with the unchanged release-statistics SDK.
The independent command Make reference at
`/usr/obj/usr/src/bsdtrace-amd-period-command-reference-20261216` passed.
The three changed/relevant decoder suites (amd_decode, amd_capabilities and
amd_malformed) also passed with zero skips against that staged command and
the release-statistics library stage; the result database is
`/tmp/bsdtrace-period-staged-tests.db`.

Installation comparison passed 19 command and 75 library paths at
`/usr/obj/usr/src/bsdtrace-amd-period-install-parity-20261216`; check.py preserves
the exact driver bound by the receipt's SHA256. The comparison uses the fresh
command reference and unchanged release-statistics library reference, with
the same inventory/metadata, literal-content, link, ELF and debug-pairing
scope described above. This qualifies decoder/build behavior only, not the
still-open virtual-period accounting fix, adaptive sampling or live hardware.
No installation, module loading, upgrade or reboot was performed.


### IBS remaining-period save/restore

The backend now implements the MI sampling contract in terms of events
remaining. Its read/write functions live in the production runtime header so
the MSR fixture exercises the actual callbacks. A write saves CPU-local desired
remaining work without touching a previous occupant's registers; start restores
that progress in the writable current-count field after establishing the new
control state. Stop saves the remaining work before legacy stop clears counter
bits, or after IbsDis freezes the unit. Completed samples and rearm reset to a
full interval. The generic per-thread saved-value path carries the returned
remaining count across owner changes and scheduling; no scheduler hook changes.

A stop-time completion latch preserves a valid sample indication if an NMI
clears VALID before the stop snapshot is read. The stopped read sees completion
rather than interpreting randomized Op current-count bits as partial progress.
An explicit write replaces that completion state. The fixture exercises both
units, legacy and IbsDis stop, before/after stop-write NMIs, owner replacement,
restored live readings, full-period reload, invalid oversized writes and old Op
capability behavior. Existing runtime stop/rearm/throttle fixtures still pass.
Fetch retains 16-cycle precision. Old Op CPUs without RDWROPCNT cannot report
partial progress and restart the interrupted interval; the manual states this.

Native tests and hwpmc module builds pass; logs are
`/tmp/ibs-remaining-tests-build-r3.log` and `/tmp/ibs-remaining-module-r2.log`.
The amd_runtime ATF case passes (`/tmp/ibs-remaining-runtime-tests.db`), including
the production runtime fixtures. The IBS fixture also passes ASan/UBSan at
`/tmp/ibs-remaining-asan`. Scoped whitespace checks pass. pmc.ibs(3) lint reports
its existing line-33 Tn style diagnostic, with no new diagnostic in this text.
These checks do not prove physical MSR behavior, real migration/concurrent
threads or NMI timing. Full kernel/hardware qualification remains outstanding.

No public ABI or wire layout changes. Existing Make/Bazel targets already own
the modified runtime, fixture and manual; no build-bsd frontend, staging,
signing or publication-policy change is needed. Fresh selected Bazel and
installation qualification for this batch remains required; the preceding
period-decoder receipts predate this backend change. Adaptive frequency,
effective software sample weights, symbolization and remaining parity work
are still open. No module was loaded and nothing was installed or rebooted.


### Two-CPU remaining-period fixture

The IBS runtime fixture now has independent register banks, per-CPU sample-work
flags and hardware state for two CPUs. It interleaves two threads using the
same PMC with different remaining periods, carries the MI-saved value to the
other CPU, replaces the old CPU's owner, and verifies that the second CPU's
progress is unchanged. Additional interleavings verify CPU-local throttle
budgets, cancellation of the old CPU's deferred restart, and correct per-PMC
throttle totals after migration. Both Fetch/Op and legacy/IbsDis variants pass.
The production runtime itself is unchanged by this test expansion.

The native fixture and ASan/UBSan pass (`/tmp/ibs-migration-asan`); its build log
is `/tmp/ibs-migration-tests-build.log`. These deterministic interleavings
exercise the production callbacks, not the actual scheduler, simultaneous
hardware execution or physical NMI delivery. Real migration remains a gate.
The maintained Bazel runtime-header dependency already includes the modified
production header, so no SDK ABI change or build-bsd frontend change is needed.

The next maintained build-bsd validation attempt did not start: it exited at
its global build lock because another build-bsd package job was active
(`/tmp/ibs-remaining-bazel.log`). The lock was not bypassed. The independent
libpmc Make reference for the changed manual is running at
`/usr/obj/usr/src/bsdtrace-amd-remaining-libpmc-reference-20261216`; fresh
command reference and installation comparison remain to be completed.


### Remaining-period reference progress and register semantics

The fresh libpmc Make reference passed at
`/usr/obj/usr/src/bsdtrace-amd-remaining-libpmc-reference-20261216`; its verified
receipt and shared-library hashes bind
`/usr/obj/usr/src/bsdtrace-amd-remaining-library-inputs-20261216.json`.
The command reference is building against that binding at
`/usr/obj/usr/src/bsdtrace-amd-remaining-command-reference-20261216`.
Bazel has not run this batch: the other maintained package job still holds the
frontend lock. The expanded amd_runtime ATF case passes with no skips in
`/tmp/ibs-migration-runtime-tests.db`.

AMD's Family 17h OSRR 56255 revision 3.03, printed pages 144-146,
https://www.amd.com/content/dam/amd/en/documents/processor-tech-docs/programmer-references/56255_OSRR.pdf,
describes Fetch and Op current-count initialization on enable, writable current
fields and undefined counter readings when disabled or sample-valid. This
supports saving before legacy disable and using VALID as completion instead
of interpreting the randomized count. It does not replace qualification on
other families or IbsDis hardware.

Adaptive-mode integration must also address PMC_OP_PMCSETCOUNT: the current
MI implementation changes pm_reloadcount without a class callback to update
IBS MaxCnt, and saved per-thread values are bounded by pm_reloadcount at
switch-in. Merely changing an IBS CPU-local period would therefore violate
the generic remaining-count bound. The new restore fix does not implement
live period changes or frequency mode; these MI/MD semantics remain work.


### Remaining-period staged Make validation

The command Make reference completed successfully at
`/usr/obj/usr/src/bsdtrace-amd-remaining-command-reference-20261216`, using the
fresh library binding described above. All 23 selected offline ATF cases pass
with zero skips from its installed stage/usr/tests/usr.sbin/bsdtrace/Kyuafile,
with PATH selecting its staged bsdtrace and LD_LIBRARY_PATH selecting the
remaining-period library stage. This run uses the installed fixture binaries,
including the two-CPU IBS runtime fixture, not fixtures from the native object
tree. Results: `/tmp/ibs-remaining-staged-tests.db`.

The Make reference and staged-test scope is now complete for this batch.
Bazel and its installation comparison are still pending the maintained global
build lock; `/tmp/ibs-remaining-install-parity.py` is prepared with both fresh
reference paths but has not been run or claimed as passing. No build-bsd lock
was bypassed. The prior period-decoder Bazel results do not qualify these
new runtime changes. This does not qualify a booted kernel or physical IBS/LBR
hardware, and adaptive frequency and the remaining parity work are still open.


### Kernel IBS allocation-period validation

The kernel allocator now validates the interval in addition to control-bit
allowlists: requested periods must meet the current 65536 minimum, hardware
maximum and 16-event alignment, match encoded MaxCnt, and match the MI effective
reload count. A kernel mincount clamp that would make MI and IBS disagree is
rejected with an explanatory error instead of programming a different range
than the generic thread accounting assumes. The manual tells callers to select
a supported multiple of 16 at least as large as kern.hwpmc.mincount.
The pure validation body is shared with the production runtime fixture; tests
cover zero/below-minimum, unaligned and mismatched counts, clamping, overflow,
maximum boundaries and unsupported extended Op intervals. The IbsDis stop path
also reuses its already-frozen register snapshot, removing a redundant read.

The native runtime ATF case passes in `/tmp/ibs-period-validation-tests.db`;
ASan/UBSan passes at `/tmp/ibs-period-validation-asan`. Module compilation passed
(`/tmp/ibs-period-validation-module.log`), as did scoped whitespace checks.
No live allocator call or hardware MSR access was exercised. These validation
checks are prerequisites for lower-period/adaptive controls, not frequency-mode
support, and the minimum-period policy is unchanged.

Existing Make/Bazel runtime-header and module dependencies include the change;
the manual uses existing installation declarations. No build-bsd frontend,
staging, signing or publication-policy change is needed. The previous staged
Make references/tests predate this additional validation and manual revision;
final references and Bazel/install comparison must be refreshed for the next
combined batch. The maintained build-bsd lock is still held by another package
job and was not bypassed. Nothing was installed, loaded or rebooted.


### Coherent stopped IBS period updates

PMCSETCOUNT now retains the exclusive module SX lock. An optional kernel-only
pcd_set_period callback lets IBS validate and update its encoded interval; other
classes retain their previous count-assignment behavior. The IBS callback
preserves non-period control bits and CTL2, rejects invalid intervals without
committing, and updates MaxCnt on success. The generic helper then updates
pm_reloadcount and clears this row's saved per-thread partial intervals in all
targets, initializing per-process fallback counts to the new period. This
supports pmc_set(3) on stopped IBS counters; it is not live frequency control.

For virtual PMCs, the helper synchronizes CPUs before the existing idle/drain
wait to finish switch-ins which observed RUNNING before stop, and synchronizes
again afterwards to finish trailing switch-out work after its running reference
has dropped. ULE invokes the context-switch hooks with its spin-lock count held;
these control-path rendezvous operations do not add work to each switch or NMI.
The exclusive SX lock prevents concurrent start/detach/control operations.
The existing idle wait and physical CPU synchronization still require matching
kernel validation; the fixture does not prove their live concurrency behavior.

The actual orchestration is in hwpmc_period_runtime.h and compiled into the IBS
fixture with deterministic rendezvous/drain hooks. Tests check synchronization
order, running rejection, invalid-update preservation, both IBS units and
system/virtual scope, reset of four saved threads in two targets, unchanged
other counter rows and preserved hardware qualifiers. Existing period/migration
and NMI fixtures continue to pass. Native ATF result:
`/tmp/ibs-set-period-tests.db`; ASan/UBSan: `/tmp/ibs-set-period-asan`; module
build: `/tmp/ibs-set-period-module.log`; test build:
`/tmp/ibs-set-period-tests-build.log`. Scoped whitespace checks pass.

Make discovers the new included header normally. Maintained Bazel module/kernel
header dependencies and the runtime-fixture header target now declare it.
pmc_set(3) and pmc.ibs(3) document the behavior. No new build-bsd frontend option,
staging root, signing or publication policy is required. The kernel class
callback changes sys/pmc.h inputs; refresh the SDK/reference/Bazel/install
qualification for the combined batch before claiming that scope. The previous
receipts predate this callback and tests. Adaptive frequency, effective software
sample weights, offline symbolization and physical qualification remain open.
Nothing was installed, loaded or rebooted.


### Adaptive-period arithmetic foundation

The private hwpmc_ibs_rate.h provides overflow-safe computation of
floor(events * clock_hz / (elapsed * requested_hz)), saturation and one-eighth
period smoothing. The ratio follows the pinned Linux perf_calculate_period
relationship and the smoothing follows perf_adjust_period's one-eighth step.
The implementation uses two 64-bit limbs for exact products and bounded long
division only when the products do not fit the ordinary 64-bit fast path.
It avoids compiler 128-bit division dependencies and handles zero/unusable
observations, saturation and caller-provided minimum/maximum bounds.

This is a tested arithmetic prerequisite, not an enabled frequency mode.
It is included by the production runtime but is not yet called by capture;
active-time accounting, effective sample weights, per-thread period state,
periodic/overflow update integration and API/CLI controls still need wiring.
No hardware minimum or existing fixed-period behavior changes in this step.

The runtime fixture compares 20,000 deterministic vectors against independent
userspace compiler-wide arithmetic, and checks boundary values, zero divisors,
maximum saturation, signed-difference extremes, zero-observation retention and
monotonic convergence toward stable targets without overshoot. Native fixture
and ATF validation pass in `/tmp/ibs-rate-math-tests.db`; ASan/UBSan passed at
`/tmp/ibs-rate-math-asan`. Build logs are
`/tmp/ibs-rate-math-tests-build-r2.log` and `/tmp/ibs-rate-math-module.log`.
Forced freestanding amd64/i386 object builds at `/tmp/ibs-rate-math-link.o` and
`/tmp/ibs-rate-math-link32.o` have no 128-bit division-helper reference; i386
uses the ordinary 64-bit __udivdi3. This is compile evidence, not an i386 kernel
link or hardware performance result.

Maintained Bazel runtime/header/module declarations include the new header;
Make discovers the include normally. No build-bsd frontend option, staging,
signing or publication-policy change is needed. Combined SDK/reference/Bazel
and installation qualification remains pending along with the runtime wiring.
No installation, module loading or reboot was performed.

### Adaptive frequency integration audit (2026-12-16)

Re-read the pinned Linux kernel/events/core.c and arch/x86/events/amd/ibs.c
at d74658b96e25068f71203c4be3d2c2c827f8b10c, together with the current dev
scheduler, clock and PMC paths. The arithmetic ATF result was independently
rechecked with kyua report: /tmp/ibs-rate-math-tests.db has one case, no skips,
failures or broken results. Frequency capture remains unimplemented.

The comparison establishes these integration requirements:

* Linux perf_adjust_freq_unthr_events stops/updates active frequency events on
  ticks, derives the count delta, adjusts the period and restarts. Its overflow
  path separately uses perf_clock and only adjusts for a positive interval
  shorter than two ticks. An overflow-only controller is insufficient for
  sparse samples. Our kern_clock.c hardclock path calls PMC_FN_DO_SAMPLES only
  if PMC_CPU_HAS_SAMPLES is set. hwpmc_mod.c clears that flag before processing
  rings and class callbacks. ibs_process_samples currently handles throttled
  counters only. Frequency mode must request and renew periodic work while
  active, including before its first overflow; fixed mode need not acquire
  that extra periodic work. A final pending callback after stop must remain
  harmless and must not retain an owner pointer after unconfiguration.
* Linux's software period can exceed hardware MaxCnt. perf_event_set_period
  splits it into hardware intervals and avoids a tiny final interval by
  shortening the preceding one. perf_event_try_update subtracts actual count
  deltas from period_left. Intermediate hardware overflows are not automatically
  software samples. Merely clamping the desired period to MaxCnt cannot deliver
  equivalent low-frequency behavior. Export the effective software sample
  period separately from the existing hardware_period decoded from the MSR.
* Current MI switch-in restores pt_pmcval and asserts that it is positive and
  no greater than the shared pm_reloadcount. The IBS backend encodes its period
  in shared configuration. A per-CPU adaptive period alone cannot preserve the
  period/remaining pair across thread migration, or isolate concurrently
  sampled threads sharing a PMC. Extend the saved sampling state and its
  switch-in/out contract together; do not remove the assertion without
  replacing the invariant. The stopped-control pmc_set synchronization helper
  is not an interrupt/tick update mechanism.
* Existing pmc_rdtsc is a bounded register read, but clock calibration needs a
  separate contract. x86/tsc.c exposes a writable machdep.tsc_freq and updates
  tsc_freq atomically; an invariant TSC does not make that software calibration
  immutable. A TSC-based controller must reject an unusable clock and discard
  an observation spanning a calibration change. CPU-local intervals restarted
  on switch-in avoid subtracting timestamps taken on different CPUs. Whether
  to retain accumulated active time across migration must be explicit.
* Do not infer that generic binuptime deadlocks solely from its generation
  retry loop: kern_tc.c updates the next timehands, restores its generation,
  then publishes it. However, its selected tc_get_timecount implementation and
  FFCLOCK variants still require an NMI-safety audit before use here. This
  review does not qualify generic timecounter reads in an NMI.

Required follow-up tests include tick updates without any sample, intermediate
hardware overflows, effective sample weights, migration with different CPU
clock offsets, a calibration change, concurrent targets sharing one PMC,
stop/unconfigure during pending periodic work, and tick/NMI count-update
interleavings. Mock arithmetic tests do not establish any of those properties.

This audit changes no build inputs or runtime interfaces. The maintained
build-bsd frontend was checked for feature-specific integration; no new
frontend, staging, signing or publication setting is warranted by this audit.
The pending combined SDK/reference/Bazel qualification and physical matching-
kernel tests remain required. No module was loaded and nothing was installed
or rebooted.

### Software-period interval planner (2026-12-16)

Added ibs_period_plan to the existing private hwpmc_ibs_rate.h. It accepts a
signed software remainder and separates software sample completion from an
intermediate hardware interval. It splits periods larger than MaxCnt, arranges
for a substantial final interval, carries overshoot and quantization residue,
and discards excessive negative debt. Hardware intervals are rounded down to
sixteen events while the software remainder retains the rounding difference.
The software period and maximum are limited to INT64_MAX/2 to leave safe signed
addition headroom; invalid bounds preserve both output arguments.

This implements the interval-planning prerequisite identified in the pinned
Linux perf_event_set_period comparison. One explicit difference is a hardware
minimum clamp after a small negative remainder is carried forward: even when
that reload produces a software remainder below minimum, the proposed hardware
interval remains at least minimum. This avoids encoding a sub-minimum hardware
interval; it does not erase the debt from software accounting. Existing fixed
capture policy and encoded periods are unchanged because capture does not yet
call this helper. Sample-weight tracking and serialized count updates belong
to the future caller, not to this pure planner.

The runtime fixture tests three hardware interrupts yielding one software
sample, short-tail splitting, severe negative debt, overshoot, quantization,
invalid-input output preservation and signed-range boundaries. Five simulated
capture streams execute 10,000 hardware intervals each and check conservation
of event counts across software reloads, hardware bounds and alignment.
ASan/UBSan passed at /tmp/ibs-software-period-asan. The module compiled without
loading: /tmp/ibs-software-period-module.log. Native test build and ATF receipts
are /tmp/ibs-software-period-tests-build-r2.log and
/tmp/ibs-software-period-tests.db. These tests exercise the production helper
in a mock fixture, not physical IBS or real scheduler/NMI interleavings.

The existing Make includes and maintained Bazel header targets already declare
hwpmc_ibs_rate.h. The build-bsd frontend and its backend integration require no
new setting, staging rule or publication change for this private helper.
Combined SDK/reference/Bazel qualification remains pending. Frequency mode,
per-thread adaptive state and effective software sample weights are still not
wired into capture. Nothing was installed or loaded, and no reboot occurred.

### Virtual PMC running-reference ordering (2026-12-16)

The adaptive-state switch-path audit found that pmc_process_csw_out dropped
pm_runcount before reading the stopped counter, saving per-thread state,
performing accounting/logging and clearing the hardware owner. The detach
reclaim helper likewise dropped its reference before clearing the CPU owner.
Both paths now retain that running reference until after unconfiguration;
switch-out also retains it through its saved-state and logging operations.
The last count decrement is the last access to that PMC in each affected path.
This makes the ordering consistent with release/detach waits that use the
running count as evidence that CPU use has finished.

This change reorders existing operations; it adds no lock, rendezvous, MSR
access or counter operation to context switches. It is not a measured
performance result. The stopped-period control helper retains its final
rendezvous to finish surrounding switch hooks; its comment no longer describes
saved-state work as occurring after the running reference is dropped.

The hwpmc module build passed in /tmp/ibs-switch-reference-module.log. The
existing IBS fixture rebuild/result paths are
/tmp/ibs-switch-reference-tests-build.log and /tmp/ibs-switch-reference-tests.db.
Those fixtures check stopped-period orchestration and backend state machines;
they do not execute the real MI scheduler paths or prove release concurrency.
Scoped whitespace checking passed. Matching-kernel concurrency validation is
still required. In particular, this source-ordering correction does not claim
to settle switch-in admission during deletion, target/process descriptor
lifetime around architecture hooks, or all release-path synchronization.

No new files or build interfaces were introduced. Existing Make/Bazel module
inputs cover hwpmc_mod.c and the private period header. The build-bsd frontend
and maintained staging/signing/publication workflow require no change for this
ordering fix. Full combined build qualification remains pending. Adaptive
saved-thread state and frequency capture remain open. Nothing was installed,
loaded or rebooted.

### Period-state qualification refresh in progress (2026-12-16)

Fresh maintained Make references passed for the current period-validation,
stopped-period, software-period arithmetic/planner and switch-out ordering
batch:

* /usr/obj/usr/src/bsdtrace-amd-period-state-libpmc-reference-20261216
* /usr/obj/usr/src/bsdtrace-amd-period-state-command-reference-20261216

The command build used the exact library artifact and receipt bound by
/usr/obj/usr/src/bsdtrace-amd-period-state-library-inputs-20261216.json.
Both component receipts report passed. The actual staged Kyuafile was run
with the matching staged command and library: /tmp/ibs-period-state-staged-tests.db
reports 28 cases, 25 passed, no failures/broken cases and three privileged live
AMD cases skipped. The two extra passing PT cases (meta_unparsable_warns and
ptwrite_header_compiles) are outside the existing hermetic Bazel selection.
No skipped case is hardware evidence. Build logs are
/tmp/ibs-period-state-libpmc-reference.log and
/tmp/ibs-period-state-command-reference.log.

The fresh SDK plan completed at
/usr/obj/usr/src/bsdtrace-amd-sdk-period-state-20261216/plan.json.
Its maintained libmd-stage-tools export is still running (exec session 98527,
observed process 24737); /tmp/ibs-period-state-sdk-tools.log is not a completion
receipt. Do not start a second exporter or treat this SDK as qualified until
that process finishes and its toolchain-inputs.json is checked.

Prepared /usr/obj/usr/src/bsdtrace-amd-period-state-qualification-inputs-20261216.json
contains the existing 30 userland build targets/23 tests plus
//sys/modules/hwpmc:generic_module to compile and link the current module in
Bazel. The global build lock is currently held; package-build process 36375
was confirmed live. No new Bazel execution has started. The matching install
comparison driver /tmp/ibs-period-state-install-parity.py is prepared but has
not run; old parity receipts do not qualify this batch. Continue with the
maintained build-bsd bazel-test command once the SDK export succeeds and the
lock is available, then compare the immutable install archives against these
new Make references.

This refresh changes no build policy or frontend option. It uses the maintained
SDK/reference helpers and standard /usr/obj paths. No installation, module
loading, upgrade or reboot occurred. Adaptive frequency and physical runtime
qualification remain incomplete.

### Adaptive thread-state allocation constraints (2026-12-16)

Source review while the period-state SDK export runs confirms that
THREADENTRY_SIZE in hwpmc_mod.c is sizeof(struct pmc_thread) plus pmd_npmc times
sizeof(struct pmc_threadpmcstate). Enlarging every row to hold IBS adaptive
state would therefore charge that storage to every hardware/software row of
every tracked thread, not just to the two IBS rows. Allocation occurs before
taking pp_tdslock; it can be M_NOWAIT in an epoch or explicitly nonblocking
path. Descriptor pooling permits return from critical sections and clears the
entire allocation with memset before reuse. An optional allocation design must
preserve those constraints: no allocation in sampling NMIs, no new sleeping
allocation in context switches, and complete state reset on pool reuse.

Saved-row state is also cleared on unlink and on stopped-period replacement;
linking asserts a cleared pt_pmcval. Adaptive state must be initialized and
cleared at those same ownership transitions, not only on CPU migration. This
review is an implementation constraint, not completed adaptive support or a
memory/performance measurement.

The SDK staging sys/pmc.h was checked byte-for-byte against current dev and
includes pcd_set_period. Export session 98527 is still live and has advanced
to hashing files in the copied SDK snapshot. Its completion and subsequent
Bazel execution remain pending; the global build lock was rechecked as held.

### Period-state SDK export completed (2026-12-16)

Export session 98527 finished with exit status zero; it is no longer running.
The completed receipt is
/usr/obj/usr/src/bsdtrace-amd-sdk-period-state-20261216/toolchain-inputs.json,
SHA256 2ddc5bb30fa0f0136c03536f984e07a885b75419b31daee4b68bd69644b5e4af.
It records native x86_64-unknown-freebsd16.0 format 1 and 8,344 snapshot-file
bindings. The staged sys/pmc.h was independently hashed against both its receipt
entry and current dev source, and matched. The exporter completed its maintained
input rechecks and copied-payload verification before emitting this receipt.
This is SDK export evidence, not a successful Bazel build or hardware run.

The maintained build-bsd bazel-test command was then attempted with the prepared
period-state inputs and --jobs 16 --signing unsigned. It returned status 1 with
"build lock: Resource temporarily unavailable" in /tmp/ibs-period-state-bazel.log.
The unrelated package-build process 36375 remains live. No Bazel process was
started and there is no new Bazel session to poll. Resume that same prepared
qualification when the lock becomes available; do not repeat SDK export or the
already-passed Make references. Installation parity remains unrun. This
supersedes the earlier statements that SDK export was still in progress.

### LBR classification dependency check (2026-12-16)

Rechecked pinned Linux arch/x86/events/amd/lbr.c against current
sample_decode.c. Both discard entries with neither valid nor speculative set,
and discard reserved bit 61 entries for erratum 1452. The three retained
valid/spec combinations have matching wrong-path, non-speculative correct-path
and speculative correct-path interpretations. Existing raw words remain
available in bsdtrace JSON.

Linux amd_pmu_lbr_filter additionally calls branch_type_fused on the recorded
from/to addresses, adjusts the from address by the decoded instruction offset,
and optionally emits common_branch_type. That is instruction decoding, not
information carried directly by the LBR status bits. Current bsdtrace does not
claim either branch classification or fusion correction. Implementing it
offline requires executable bytes matched to the sampled address space and
time; current MAP_IN_EXT records provide ranges/offsets but build_id remains
null. Reliable mapping lifecycle and binary identity must precede derived
classification. Do not infer branch type solely from the configured branch
filter or consult the decoding host's unrelated executable at a reused path.

This check changes no runtime or build inputs. Prepared period-state SDK,
Make references and qualification inputs remain valid for their recorded
scope; Bazel and install parity are still pending the global build lock.

### CPU-local IBS hardware periods (2026-12-16)

The IBS backend now stores pc_period for each unit on each CPU, separately
from the PMC's shared initial control policy. Start and overflow rearm construct
the hardware MaxCnt from this local period while preserving shared qualifiers.
A completed-sample stop saves the local full period, including when the rate
budget defers restart. Configuration and explicit MI counter writes reset local
period/remaining from the shared initial period; unconfiguration clears both.
Existing fixed-period capture still initializes every CPU from the same policy.
No external frequency mode or per-thread adaptive-state transport is enabled.

The actual runtime fixture configures the same PMC on two simulated CPUs with
65536/131072 local periods, checks separate hardware programming and readback,
verifies that rearm and stop retain the local value and shared controls remain
unchanged, and tests throttle/deferred restart. Fetch/Op and legacy/IbsDis paths
are covered. An explicit counter write returns to the shared period and
unconfiguration clears only the affected CPU's state. The production code adds
two 64-bit period fields per CPU; it does not enlarge per-thread descriptors.
This is not a performance measurement or physical concurrency qualification.

ASan/UBSan passed in /tmp/ibs-local-period-asan; module build passed in
/tmp/ibs-local-period-module.log. Native test build/result paths are
/tmp/ibs-local-period-tests-build-r2.log and /tmp/ibs-local-period-tests.db.
The previous period-state Make/staged-test receipts predate this new fixture;
refresh the command reference before installation-parity claims for this batch.
The libpmc reference and SDK public headers did not change in this step.

Existing maintained Make/Bazel inputs already declare the modified private
runtime header, module source and fixture. No build-bsd frontend, staging,
signing or publication change is required. The prepared Bazel module/test run
remains pending the unrelated global build lock. No module was loaded and
nothing was installed or rebooted. Adaptive thread-state transport, time/count
accounting, sample weights and frequency controls remain open.

### Paired IBS thread period/remaining transport (2026-12-16)

Added optional kernel-only pcd_read_sampling/pcd_write_sampling callbacks and
pt_pmcperiod alongside the existing per-thread remaining count. IBS implements
the pair using its CPU-local period and remaining count. MI switch-out saves
both values after stopping hardware; switch-in restores the saved period or
uses the shared initial period for a new thread. A completed saved interval
reloads its saved period. The range assertion now bounds remaining by that
period, preserving the invariant instead of deleting it. Other classes retain
the shared reload period and their existing read/write methods.

IBS validates the hardware period and remaining count before committing either
local field. Invalid restore inputs leave local state unchanged. MI does not
start a PMC after a rejected write: it clears desired running state,
unconfigures the CPU owner and drops its running reference. Link assertions,
unlink clearing, the zeroed descriptor pool and stopped pmc_set updates account
for the additional field. No per-switch allocation, extra lock or extra MSR
operation is introduced by the state transport itself. The per-thread row is
eight bytes larger, for every row in each tracked thread descriptor; no runtime
overhead benchmark has been performed.

The inert fixture exercises the production callbacks with partial progress
(98304 remaining of 131072), restoration on another CPU, a second logical
thread with a different period, rejected-restoration preservation, no MSR
writes during restoration, and completed-interval reload. Fetch/Op and
legacy/IbsDis combinations run. Stopped-period tests now check reset of both
fields for four threads while preserving another row. ASan/UBSan passed at
/tmp/ibs-thread-period-asan. Native ATF passed (one case, no skips) at
/tmp/ibs-thread-period-tests.db; build log:
/tmp/ibs-thread-period-tests-build.log. These fixtures exercise callback state
transport, not the live MI scheduler, target lifetime or real migration races.

Both the initial and final-cleanup module builds passed, with terminal exit
status zero: /tmp/ibs-thread-period-module.log and
/tmp/ibs-thread-period-module-r2.log. Session 41846 is complete.
The kernel-only sys/pmc.h change alters SDK header input bytes. Refresh SDK and
command/reference qualification for the combined adaptive batch rather than
claiming the earlier period-state receipt covers this revision. Existing
Make/Bazel header dependencies cover the changed sources; the maintained
build-bsd frontend, staging, signing and publication policy need no new option.

This transports the hardware interval only. Software periods spanning multiple
hardware intervals still need their own remaining/weight state, clock and
count accounting, periodic/overflow adjustment and user controls. Frequency
mode remains unimplemented. No installation, module loading or reboot occurred.

### Recorded IBS software sampling periods (2026-12-16)

IBS Fetch and Op multipart payloads append PMC_MPIDX_*_PERIOD after their
capability word. The uninstalled ABI minor is now 0x0c. The backend captures
the sample's period before rearm, currently the saved thread hardware period
because capture is still fixed-period. This ordering follows the pinned Linux
IBS handler's capture of last_period before calculating the next interval.
When multi-overflow software sampling is wired, the producer must supply the
software sample weight here rather than substituting the current MaxCnt.

bsdtrace sample-decode reports sample_period independently of hardware_period.
Available JSON values are decimal strings; absent legacy fields and zero values
are null (text: unavailable). The decoder never invents the software weight
from an MSR. Both use the configured event units; neither promises exact sample
spacing or counts dropped/filtered samples. pmcstat's raw display also prints
nonzero periods when the multipart length includes the new field. Existing
register and capability offsets are unchanged, and shorter historical records
remain readable by the updated consumers. Allocation capacity checks include
the appended word. Manuals describe the field and its limitations.

Validation: all 25 selected native offline cases passed with no skips in
/tmp/ibs-sample-period-tests.db. New fixtures distinguish software and hardware
periods, cover Fetch/Op, legacy omission, zero/unavailable and full uint64 decimal
output. The production NMI fixture checks the emitted period, including the
earlier two-CPU/throttle/migration cases. ASan/UBSan passed at
/tmp/ibs-sample-period-asan. Native module, libpmc, command and test builds passed:
/tmp/ibs-sample-period-module.log, /tmp/ibs-sample-period-libpmc.log,
/tmp/ibs-sample-period-command.log and /tmp/ibs-sample-period-tests-build.log.

A direct pmcstat build exposed stale host headers; buildenv then exposed stale
staged libpmc headers. The component includes target required explicit install
-U/-M/-D metadata flags in addition to NO_ROOT. It refreshed only the standard
/usr/obj/usr/src/amd64.amd64/tmp development headers, recording metadata at
/usr/obj/usr/src/ibs-sample-period-includes.metalog. The staged pmclog.h hash now
matches source. A clean buildenv pmcstat rebuild passed at
/tmp/ibs-sample-period-pmcstat-buildenv-r4.log. Synthetic raw-log checks passed
for Op period 131072, Fetch period 262144 and legacy omission; outputs:
/tmp/ibs-sample-period-pmcstat-{op,fetch,legacy}.txt. No running-kernel capture was
performed. The earlier failed attempts are not build evidence. Manual lint has
only the pre-existing pmc.ibs.3 line 33 useless Tn style note.

Existing Make/Bazel targets cover the changed headers, sources, manuals and
existing test cases; the build-bsd frontend requires no new option or policy.
SDK and component-reference refresh is required for this new header/log ABI
batch before Bazel/install-parity claims. Earlier receipts remain historical.
Adaptive frequency, multi-overflow state/accounting and matching-kernel hardware
qualification remain open. Nothing was installed on the host, loaded or rebooted.

### Multi-overflow integration contract (2026-12-16)

The paired MI sampling callbacks provide a path to transport total software
period/remaining rather than adding another per-row allocation immediately.
The current implementation still transports a hardware interval; this change
of meaning has not been made. CPU-local state must separately retain the
programmed hardware period and its remaining count at the last preload, plus
the software period and total remainder. Stop/read accounting must subtract
only the difference between that preload remainder and the stopped hardware
remainder. Subtracting the full MaxCnt after a resumed interval would count
already-consumed progress a second time.

On a valid hardware overflow, account the outstanding hardware remainder once.
An intermediate overflow must rearm and consume interrupt budget without
emitting a software sample; a completed software interval captures its weight
before choosing the next period. Throttle and ring-stall stop paths must retain
the already-accounted next state rather than subtracting the old valid sample
again. A switch-out with an unserviced valid sample must retain the existing
stop-valid race handling. Unsupported old Op current-count reads must continue
to report their restart limitation instead of inventing partial progress.

Public allocation and stopped pmc_set validation currently reject periods above
hardware MaxCnt. libpmc independently rejects them and bsdtrace validates them
again; its numeric parser also currently caps -n at UINT_MAX. All these layers
must change together when the runtime accepts long periods. The encoded first
hardware interval must still agree between library and kernel, and the MI
reload count must retain the software period rather than a clipped hardware
value. The existing software-period planner is not yet sufficient by itself.

The Linux comparison confirms the required ordering in perf_ibs_handle_irq:
event count/period_left update, last_period capture, software-overflow decision,
then sample construction only on software overflow. Current bsdtrace interrupt
handlers construct a record for every hardware overflow, so merely lifting
allocation limits would be incorrect. No limits or capture behavior were
changed during this integration review. Next runtime validation must include
multiple hardware overflows per sample, partial stop/migration in the middle
of a chunk, a throttle at an intermediate overflow, and preservation of the
software weight distinct from MaxCnt.

### Multi-overflow runtime implementation (2026-12-16)

This supersedes the runtime status in the integration-contract review above.
The private IBS runtime now tracks a CPU-local software period and remainder
separately from each hardware interval. Intermediate overflows advance that
remainder without emitting a sample, but still consume the interrupt budget.
Completed software intervals record their full software weight. Paired thread
state carries the remainder through stop, restart, and migration. Public
allocation, libpmc, and command period limits have NOT yet been lifted.

The native module linked successfully (`/tmp/ibs-multi-runtime-module.log`).
The production-runtime mock passed its native ATF case with no skip
(`/tmp/ibs-multi-runtime-tests.db`), including intermediate-overflow throttling,
partial migration, stop/NMI boundaries, ring rejection, and legacy Op counting.
These are simulated register transitions, not hardware or live scheduler proof.

### Automatic process capture selection (2026-12-16)

`bsdtrace exec` and `trace` now route through `capture.c`. With no explicit
backend, AMD vendor detection selects sampling, preferring advertised IBS Op,
IBS Fetch, then LBR v2 with PerfMon v2 and PMI freeze. Other platforms retain
the HWT command path. Explicit backend requests are preserved; driver failures
never silently change the requested backend. A CPU with no supported AMD
facility gets an actionable diagnostic rather than advice to load Intel PT.

AMD process commands accept duration, output, text/JSON formatting, and the
sampling long options. `--period` supplies the sampling period, while `-n`
retains the process-command dry-run meaning. Unsupported Intel controls are
rejected. The selected backend and non-continuous nature of sampling are
reported on stderr. All target threads participate; descendants require
`--inherit`. The default duration is 30 seconds and the native log defaults to
`bsdtrace-samples.pmc`, created exclusively. Successful log draining allows
post-capture sample decoding; failed output creation or draining does not
cause an existing or incomplete file to be decoded. Target failure status is
preserved even if decoding succeeds. `sample` remains an explicit sampling
interface and `sample-decode` remains the offline AMD-log interface.

Validation:

- Native command and tests build passed, including the stricter test warning
  flags (`/tmp/bsdtrace-capture-build-r3.log` and
  `/tmp/bsdtrace-capture-tests-r4.log`).
- The initial 25-case offline run passed without skips
  (`/tmp/bsdtrace-capture-tests.db`). After the final log-readiness guard and
  documentation/list changes, all five affected ATF cases passed without
  skips (`/tmp/bsdtrace-capture-final-tests.db`).
- `capture_dispatch_test` exercises automatic and explicit routing, target
  argument boundaries, attach cardinality, dry-run, unsupported controls,
  output formats, missing capabilities, and exit-status handling using inert
  command substitutes. The lifecycle harness additionally covers output-file
  collisions and failed log close. ASan/UBSan passed on the final dispatch
  fixture (`/tmp/bsdtrace-capture-final-asan`).
- On the current AMD host, the built `bsdtrace exec -n -- /usr/bin/true`
  selected IBS Op with operation counting and returned success. This checks
  CPU option selection only: it does not validate the running kernel,
  permissions, counter availability, target execution, or physical sampling.
- Manual lint and scoped tracked-file whitespace checks passed. Make and
  Bazel declare the new command source and installed test helper; both edited
  Bazel files parse. Bazel execution and refreshed SDK/install parity remain
  pending; syntax validation is not Bazel qualification.

The maintained build-bsd frontend was checked. This change introduces no new
build input interface, staging policy, signing requirement, or publication
path; normal Make and Bazel declarations carry the new source and helper.
No upgrade, module load, hardware capture, or reboot was performed. Adaptive
frequency control, public long-period support, symbolization/classification,
and physical AMD qualification remain part of the active parity goal.

### Public long IBS periods (2026-12-16)

Public allocation, stopped `pmc_set`, libpmc, and bsdtrace now accept aligned
software periods from 65536 through `IBS_SAMPLE_MAX_PERIOD`
(4611686018427387888). This supersedes the earlier statement that public
limits had not been lifted. The upper bound retains signed planner headroom.
Allocation validates the complete requested/reload count independently of the
hardware encoding, which must encode min(requested, hardware maximum).
The runtime plans the actual hardware intervals and retains the complete
software period through the normal start and paired thread-state paths.
Invalid requests leave the existing period unchanged. Legacy Op restores
that would require an unrepresentable fractional or sub-minimum final chunk
are rejected before state changes.

`sample -n` accepts 64-bit periods. The common process commands expose the
same value through `--period`, preserving `exec`/`trace -n` as dry-run.
LBR retains its separate 32-bit period limit. The manual and human-readable
interrupt-budget status distinguish emitted samples from intermediate
hardware interrupts; the existing sysctl/JSON key name is unchanged.

Validation evidence:

- Native hwpmc module, libpmc, command, and test builds passed. Logs:
  `/tmp/ibs-public-period-module.log`,
  `/tmp/ibs-public-period-libpmc.log`,
  `/tmp/ibs-public-period-command.log`, and
  `/tmp/ibs-public-period-api-build-r2.log`. Final interrupt-budget wording
  also rebuilt successfully in `/tmp/ibs-public-period-module-r2.log` and
  `/tmp/ibs-public-period-command-r2.log`.
- `/tmp/ibs-public-period-tests.db`: 25/25 selected offline ATF cases passed,
  with no skips. This includes automatic process-command long-period dry-run,
  maximum and overflow validation, unchanged LBR bounds, stopped setter and
  normal first-write transport, and the existing multi-overflow fixtures.
- The real linked libpmc parser is exercised with inert module/syscall
  substitutes by `cpu_filter_api_test`: Fetch and Op requests at the minimum,
  hardware maximum, just above hardware maximum, 2^32, and software maximum
  preserve the complete allocation count and clip only the encoded hardware
  count. Invalid inputs never reach the mocked allocation syscall. Native
  CPUID supplies the library's hardware capability branch; backend fixtures
  separately cover extended and legacy Op configurations.
- `/tmp/ibs-public-period-asan-r3`: production backend runtime mock passed
  ASan/UBSan. Manual lint has only the pre-existing pmc.ibs.3 `Tn` style
  warning. Scoped tracked-file whitespace checks passed; edited Bazel test
  declarations parse.

Make/Bazel test linkage declares the additional inert `modfind`/`modstat`
substitutes. The maintained build-bsd frontend needs no new interface or
policy for this change; its existing source/header staging still requires a
fresh SDK and install-reference qualification of the combined work. That
Bazel execution has not been performed; the global build-bsd lock was still
held when checked after this batch. No physical capture, module load,
installation, upgrade, or reboot was performed. Frequency adaptation and the
remaining decoding/qualification work are still open.

### Common offline decoder selection (2026-12-16)

`bsdtrace decode` now recognizes an AMD hwpmc recording by its initialize
header before looking for an Intel PT metadata sidecar. Selection does not
use the local CPU vendor or filename extension. The opened descriptor is
handed directly to `sample_decode_fd`; the sample parser owns and closes it,
including failed `fdopen`. This avoids reopening a potentially changed path
between detection and decoding. `sample-decode` calls the same reader.

`--input-format auto|pt|pmc` provides an explicit override for damaged or
ambiguous input. The default is auto; unrecognized content retains the PT
path. AMD logs accept text/JSON output and `--metadata` for mapping/lifecycle
records. PT-only sidecars/function filters and unsupported sample output
formats are rejected. Explicit sidecar reading is deferred until format
selection, and overlong sidecar names are rejected rather than truncated.
The command now requires exactly one input recording.

Native builds passed (`/tmp/bsdtrace-decode-dispatch-build-r3.log` and
`/tmp/bsdtrace-decode-dispatch-tests-build-r4.log`). The initial offline suite
passed 25/25 without skips (`/tmp/bsdtrace-decode-dispatch-tests.db`); after the
final sidecar path-length guard, all seven affected cases passed without
skips (`/tmp/bsdtrace-decode-final-tests.db`). Coverage includes an AMD log
named `.pt`, output equality with the direct sample decoder, metadata output,
format overrides, malformed/incomplete logs, incompatible options, extra
operands, and overlong sidecar paths. The existing PT metadata/decode tests
continue to pass.

Ten valid and malformed fixtures also passed through the refactored sample
reader under ASan/UBSan (`/tmp/bsdtrace-sample-decode-fd-asan`), including Op,
Fetch, LBR, extended mappings, sample weights, oversized/bad-length/multipart
records, an unclosed log, and a non-AMD capture header. This is offline parser
evidence, not hardware capture evidence. Manual lint and scoped tracked-file
whitespace checks passed.

The affected sources and ATF cases are already declared by maintained Make
and Bazel targets. The build-bsd source-root/staging integration was checked;
no build policy or frontend interface change is required. Fresh combined SDK,
Bazel execution, install parity, adaptive frequency control, symbolization and
LBR classification, and physical qualification remain outstanding. No module
was loaded and no installation or reboot was performed.

### Preserve capture file identity during automatic decoding (2026-12-16)

The automatic AMD process commands now retain the capture file descriptor
through hwpmc log close and deconfiguration, rewind it, and transfer ownership
to the sample decoder. They no longer reopen the output pathname after
capture. Automatic decoding is skipped on close, deconfiguration, or rewind
failure. Direct `bsdtrace sample` still closes its write-only descriptor;
automatic decoding opens its new, exclusively created log read/write. Target
exit status and decoder errors retain their existing handling.

The native command and tests built (`/tmp/bsdtrace-capture-fd-build.log` and
`/tmp/bsdtrace-capture-fd-test-build-r2.log`). Three affected ATF cases passed
without skips (`/tmp/bsdtrace-capture-fd-final.db`): the lifecycle mock checks
ownership, descriptor closure on errors, failed drain/rewind, and capture
routing; decode and CPU-only dry-run cases also passed. A separate ASan/UBSan
probe opened an IBS fixture, replaced its pathname with an LBR fixture, and
confirmed the already-open descriptor decoded IBS
(`/tmp/bsdtrace-fd-identity`, `/tmp/bsdtrace-fd-identity.json`). This is an
offline file-identity check, not a live hardware capture.

Existing Make and Bazel targets already declare the changed source and test
files. The build-bsd frontend was reviewed; this change adds no build input,
staging, signing, validation, or publication policy. Fresh combined Bazel and
SDK qualification remains outstanding. No module was loaded and no system
installation or reboot was performed.

### Combined SDK and Make references (2026-12-16)

The current combined AMD changes, including public long periods, automatic
capture/decoding, and descriptor-preserving sample decoding, have fresh
independent inputs under the standard object tree:

- SDK export: `/usr/obj/usr/src/bsdtrace-amd-sdk-combined-20261216`.
  `toolchain-inputs.json` SHA256 is
  `b236ac51236d0893d27f2027966ab7e8396f93bfe4ada4b9bfcdb53ef94be582`;
  it binds 8,344 snapshot files for x86_64-unknown-freebsd16.0. Its exported
  `sys/pmc.h`, `dev/hwpmc/hwpmc_ibs.h`, and `pmc.h` were hashed against the
  current source and matched. The receipt explicitly reports no Bazel run.
- Isolated libpmc Make reference:
  `/usr/obj/usr/src/bsdtrace-amd-combined-libpmc-reference-20261216`;
  its receipt reports `passed`. The exact shared artifact and receipt hashes
  are bound by `/usr/obj/usr/src/bsdtrace-amd-combined-library-inputs-20261216.json`.
- Isolated bsdtrace Make reference:
  `/usr/obj/usr/src/bsdtrace-amd-combined-command-reference-r2-20261216`;
  its receipt reports `passed` and its build consumed that bound library.
  The first reference attempt in the adjacent directory failed its generator
  audit because an unrelated libpmc generator binding was supplied. It is
  not a passing reference; the r2 attempt omitted that unnecessary binding.
- The staged command and test helpers, with the matching libpmc artifact,
  passed 25 selected offline ATF cases with no skips or failures:
  `/tmp/bsdtrace-amd-combined-staged-tests.db`. Privileged live AMD cases were
  not run, so these results do not qualify the running kernel or hardware.

The maintained `build-bsd bazel-test` inputs are prepared at
`/usr/obj/usr/src/bsdtrace-amd-combined-qualification-inputs-20261216.json`
(31 targets, 23 tests, including the hwpmc module). No Bazel action has yet
run against these inputs. The build-bsd global lock was held by a separate
live `build-bsd packages` process (PID 36375) when checked; it was not
interrupted or bypassed. The future comparison driver
`/tmp/ibs-combined-install-parity.py` is prepared and syntax-checked, SHA256
`e2aa30b2fad9c0b589594c3908a15e83c9384caff61c8b92c1a501a45a4d01ba`;
it has not been run and does not establish installation parity yet.

The build frontend and existing targets were inspected. These qualification
artifacts use the maintained SDK/export and Make-reference workflows; no
frontend, staging, signing, or publication requirement changed. Adaptive
frequency, symbolization/LBR classification, Bazel/install qualification,
and real hardware validation remain open. Nothing was installed or loaded,
and the host was not rebooted.

### Unicode and byte-preserving metadata (2026-12-16)

The sample decoder previously escaped every non-ASCII byte as a separate
Unicode character, so a valid UTF-8 name such as `café` decoded incorrectly.
It now decodes well-formed UTF-8 to Unicode escapes, including surrogate pairs
for supplementary characters. Invalid, truncated, overlong, surrogate, and
out-of-range sequences are escaped byte by byte. The new `path_bytes` and
`comm_bytes` hexadecimal fields preserve every original non-NUL byte in both
text and JSON output, including invalid UTF-8. The manual describes this;
no file identity or symbol resolution is inferred from the path.

Native command/test build passed (`/tmp/bsdtrace-utf8-build-r2.log`), and the
three affected offline ATF cases passed without skips
(`/tmp/bsdtrace-utf8-final-tests.db`). A separate ASan/UBSan probe parsed the
JSON and checked Unicode equality for a two- and four-byte UTF-8 filename,
and exact hex-byte round trips for that filename and malformed sequences
(`/tmp/bsdtrace-utf8-asan`). Manual lint and scoped tracked-file whitespace
checks passed. These are offline decoding checks, not hardware evidence.

Existing Make/Bazel source and test targets include the changes; build-bsd was
reviewed and has no changed input, staging, validation, signing, or publishing
policy. The previous combined r2 command reference predates this change. Its
replacement is being built at
`/usr/obj/usr/src/bsdtrace-amd-combined-command-reference-r3-20261216`; do not
consider it passed until its receipt and process completion are checked. The
updated parity driver `/tmp/ibs-combined-install-parity-r3.py` is syntax-checked,
SHA256 `34bbd6421fc29bed7ba2d8cdca10aaff6f7c39f459ed96abdaeb358bd91fbd05`,
but has not been run. The shared build-bsd lock was still held by the other
live build. No installation, module load, or reboot occurred.

The r3 command reference subsequently finished successfully; its receipt
reports `passed`. Its staged command and matching libpmc passed the three
affected decoder ATF cases without skips
(`/tmp/bsdtrace-amd-combined-r3-staged-tests.db`). The combined r3 parity
driver remains unrun pending the maintained Bazel build.

### Capability-aware IBS instruction-pointer validity (2026-12-16)

The pinned Linux IBS handler checks the Op RIP-invalid flag only when
`IBS_CAPS_RIPINVALIDCHK` is advertised. The decoder previously interpreted
the bit even when the CPU did not advertise it, or the recorded capability
word was absent/invalid. It now reports `ip_valid` as true or false only
when the captured valid feature word advertises the check; otherwise JSON
uses null and text says unavailable. The raw IP and multipart words remain
available. This is a reporting correction; it does not change the existing
kernel software-filter policy or claim that an unchecked IP is invalid.

The native command and test build passed (`/tmp/bsdtrace-rip-valid-build.log`)
and four relevant offline ATF cases passed without skips
(`/tmp/bsdtrace-rip-valid-tests.db`). ASan/UBSan JSON checks covered supported
valid and invalid flags, an unsupported flag set in a reserved bit, and a
legacy record without capabilities (`/tmp/bsdtrace-rip-valid-asan`). Manual
lint and scoped tracked-file whitespace checks passed. Existing Make/Bazel
source and test declarations carry the changes; build-bsd frontend and
staging/signing/publication requirements were reviewed and did not change.

This source update supersedes the r3 command Make reference. Its replacement
is running at
`/usr/obj/usr/src/bsdtrace-amd-combined-command-reference-r4-20261216`; check
the process and receipt before treating it as passed. The r4 parity driver
`/tmp/ibs-combined-install-parity-r4.py` is syntax-checked, SHA256
`d9a1a6e334485b430039bc049ee27fbf2b5d688cb3f0b622aeea1630389a47ef`,
and has not been run. The unrelated live build still holds the build-bsd
lock. No hardware capture, installation, module load, or reboot occurred.

The r4 command reference subsequently completed with a `passed` receipt.
Its staged command and matching libpmc passed all four affected ATF cases
without skips (`/tmp/bsdtrace-amd-combined-r4-staged-tests.db`). The r4 parity
driver remains unrun pending the maintained Bazel build.

### Family 1Ah fetch errata (2026-12-16)

AMD revision guides 58251 and 58730, both revision 1.30, list errata 1543,
1544, 1550 and 1551 for CPUID 00B00F21h (family 1Ah, model 02h, stepping 1)
and 00B10F10h (family 1Ah, model 10h, stepping 0), respectively:

- https://docs.amd.com/api/khub/documents/HwPCwoUzi4L8X5f_1Khe9A/content
- https://docs.amd.com/api/khub/documents/l7TodT1HuS0vIc3~4AgUvw/content

The offline decoder now retains the capture's stepping and handles only these
exact documented identities. For an incomplete fetch, erratum 1543 can
make the IC miss bit and physical address incorrect, so reported IC miss and
the supposedly valid physical address are unavailable. Errata 1544 and
1550 can corrupt either reported IC-miss value; the decoder therefore makes
that field unavailable for these revisions even for completed fetches. Zero
latency with a reported hit, or with an incomplete fetch, is unavailable when
1544 or 1543 may apply. Erratum 1551 can turn ITLB hits into misses, so set
ITLB miss bits are unavailable while clear bits remain reported. The
`fetch_erratum_*_possible` fields indicate conditions in which the documented
errata might matter; they do not prove corruption of a particular sample.
For other or unknown CPU identities those markers are unavailable, not a
claim that the CPU is unaffected. Original control and address registers
remain in the raw multipart output.

The native command/test build passed (`/tmp/bsdtrace-fetch-errata-build-r4.log`)
and four related offline ATF cases passed without skips
(`/tmp/bsdtrace-fetch-errata-final-r2.db`). Coverage includes both documented
CPU identities, completed and incomplete fetches, set TLB flags, zero
latency, another stepping, and malformed CPU identity. The sanitizer probe
`/tmp/bsdtrace-fetch-errata-asan` exercised seven fixture forms before the final
one-line 1550 marker correction; the final correction was checked by ATF.
Manual lint and scoped tracked-file whitespace checks passed. These are
source/fixture checks, not a claim that this host has either documented CPU or
that real hardware was tested.

The same guides list additional IBS Op and fetch errata, including 1541,
1556 and 1557; their conditions, exact affected revisions and interactions
with the current Op decoder remain to be reviewed. The maintained Make/Bazel
source and test targets already carry this decoder change, and build-bsd was
checked for build-input, staging, validation, signing and publication impact;
no frontend change is needed. The r5 command reference was started before the
last marker correction and must not qualify the final source. A fresh command
reference and the pending Bazel/install comparison remain required. The
separate live build still holds the global build-bsd lock. No module was loaded
and no installation or reboot was performed.

Follow-up verification: the final source, including the 1550 marker condition,
passed seven fixture forms with ASan/UBSan
(`/tmp/bsdtrace-fetch-errata-final-asan`). A direct local CPUID instruction
reported family 19h, model 75h, stepping 2; that is not either of the two
family 1Ah identities covered by the handling above and does not establish
whether this host has other errata. The fresh command reference is running
at `/usr/obj/usr/src/bsdtrace-amd-combined-command-reference-r6-20261216`;
check its process and receipt before claiming it passed. The prepared r6
parity checker `/tmp/ibs-combined-install-parity-r6.py` is syntax-checked,
SHA256 `51498ce0b34aa87288f1af64c70a3be0fa088126f7d6637c173f4dd09d402990`,
and has not run.

The r6 command Make reference completed and its receipt reports `passed`.
The staged command with matching libpmc passed the four affected ATF cases,
without skips (`/tmp/bsdtrace-amd-combined-r6-staged-tests.db`). The r6 Bazel
install comparison remains unrun. The reviewed 1557 condition (a nonzero data
miss latency with the miss bit clear) is already suppressed by the current
Op decoder, which reports latency only for a cacheable load with a data-cache
miss. Erratum 1556's TLB refill-latency field is not currently interpreted.
Erratum 1541 still requires handling: the documented family 1Ah model 02h
stepping 1 can report incorrect L2 DTLB status on L1 DTLB misses. The cited
AMD guides identify the relevant conditions; no hardware qualification is
implied by this source review.

### IBS Op DTLB erratum 1541 (2026-12-16)

AMD revision guide 58251 revision 1.30 identifies erratum 1541 for CPUID
00B00F21h (family 1Ah model 02h stepping 1): when the sampled operation
reports an L1 DTLB miss, the L2 DTLB miss bit and TLB refill latency may be
wrong. The affected revision and condition are documented in the AMD guide:
https://docs.amd.com/api/khub/documents/HwPCwoUzi4L8X5f_1Khe9A/content#page=32
and its revision cross-reference on page 11.

For exactly that identity, the decoder now reports a derived DTLB result as
unavailable whenever an otherwise valid Op memory sample reports an L1 DTLB
miss. `dtlb_erratum_1541_possible` indicates that condition, not proof of
corruption. An L1 hit remains reported; unrelated or unknown CPU identities
have an unavailable erratum marker rather than an assertion of immunity.
Existing address/capability validation still applies before either result.
Raw registers remain in the record. TLB refill latency is not currently
interpreted, and the existing decoder suppresses data-cache miss latency when
there was no miss, covering the condition described by erratum 1557 without
presenting a potentially stale nonzero latency.

The native build passed (`/tmp/bsdtrace-op1541-build.log`). Four offline ATF
cases passed without skips (`/tmp/bsdtrace-op1541-tests.db`). Six fixtures
passed ASan/UBSan (`/tmp/bsdtrace-op1541-asan`), covering both L2 bit values,
an L1 hit, another stepping, model 10h stepping 0, and an invalid linear
address. These tests do not qualify physical IBS behavior. Manual lint and
scoped tracked-file whitespace checks passed. Make/Bazel targets already
include the changed source and fixtures; build-bsd frontend, staging,
validation, signing, and publishing requirements were reviewed and did not
change.

The prior r6 command reference predates this change. Its replacement is
running at `/usr/obj/usr/src/bsdtrace-amd-combined-command-reference-r7-20261216`;
check the process and receipt before claiming success. The prepared r7 parity
checker `/tmp/ibs-combined-install-parity-r7.py` is syntax-checked, SHA256
`6458cd2e30df17cc5b3dfe92946c8784f3dd51fa110178060b3adf0b99715af7`,
and has not run. The shared build-bsd lock remains held by the other live
build. No hardware capture, module load, installation, or reboot occurred.

The r7 command Make reference finished with a `passed` receipt. Its staged
command and matching libpmc passed the four affected offline ATF cases without
skips (`/tmp/bsdtrace-amd-combined-r7-staged-tests.db`). The r7 Bazel and
install-parity checks remain unrun.

### Counter allocation records and dynamic-record bounds (2026-12-16)

Source inspection found a pre-existing hwpmc dynamic-allocation logging bug:
`pmclog_process_pmcallocate` reserved a record containing four 32-bit fields
and a 64-byte name, but emitted an additional 64-bit reload count before the
name. This exceeded the reservation by eight bytes and disagreed with the
existing libpmc reader's ABI. The working-tree fix emits the existing dynamic
format exactly, through a fixed-size encoder, without changing the wire ABI.
Compile-time layout assertions and a canary-protected test of the production
encoder cover the header, payload, trailing boundary and missing-name path. A
libpmc fixture independently exercises the existing dynamic-record reader.
The issue record is
`/home/koryheard/5bsd-issues/2026-12-16-hwpmc-dynamic-allocation-record-overrun.md`.
No installed-kernel status is inferred, and no live soft-PMC capture was run.

The bsdtrace sample decoder now validates fixed and dynamic allocation records
even when metadata is hidden. With `sample-decode -m` or `decode --metadata`,
it emits PMC ID, event number, flags, and the sampling period recorded at
allocation for fixed sampling counters. This period is not assumed to track a
later `pmc_set`; counting-mode and dynamic records report it unavailable.
Dynamic records expose their event name and original name bytes. Truncated
records or unterminated dynamic names are rejected. The manual documents the
scope; event numbers are not presented as resolved names or symbolization.

The native module build passed (`/tmp/bsdtrace-dynamic-log-module.log`), as did
command/test builds (`/tmp/bsdtrace-allocation-metadata-build-r2.log`,
`/tmp/bsdtrace-dynamic-log-tests-build-r3.log`) and four selected offline ATF
cases with no skips (`/tmp/bsdtrace-allocation-final-tests.db`). These include
the production-encoder canary fixture and linked libpmc reader fixture.
ASan/UBSan passed for the encoder (`/tmp/bsdtrace-dynamic-log-asan`) and for
valid/truncated/bad-name sample-decoder fixtures
(`/tmp/bsdtrace-allocation-decode-asan`). Manual lint and scoped tracked-file
whitespace checks passed. No physical hardware behavior is established.

Existing Make and Bazel source/header/test declarations include the changes.
The maintained build-bsd frontend was checked: no build-input, staging,
validation, signing, or publication policy changed. The prior r7 command
reference predates this change. Its replacement is running at
`/usr/obj/usr/src/bsdtrace-amd-combined-command-reference-r8-20261216`;
check the process and receipt before claiming it passed. The prepared r8
parity checker `/tmp/ibs-combined-install-parity-r8.py` is syntax-checked,
SHA256 `8bf0333dc9d68092093fe4ebe27f4376dc211027a966e7fb82b0098d3a0c1581`,
and is unrun. The other live build still holds the global build-bsd lock.
No module was loaded, no upgrade installed, and no reboot performed.

The r8 command reference subsequently completed with a `passed` receipt.
Its staged command and matching libpmc passed the four affected offline ATF
cases without skips (`/tmp/bsdtrace-amd-combined-r8-staged-tests.db`). The r8
Bazel and installation-parity checks remain unrun; the module build above is
native compilation, not a loaded-kernel test.

### Shared libpmc log validation (2026-12-16)

The shared libpmc log reader now checks each header's magic, alignment and
size against the saved-record capacity before copying the record. It validates
the supported record's fixed or variable layout before reading fields,
including bounded callchains and terminated strings. The internal buffered
length pointer now matches its `size_t` storage. The common PMU event-name
lookup also bounds an index by walking the generated table to its sentinel;
unknown indexes return NULL rather than accessing outside the table. These
are validation changes to existing formats, not a new log ABI. The issue is
recorded at `/home/koryheard/5bsd-issues/2026-12-16-libpmc-log-record-validation.md`.

Native libpmc build passed (`/tmp/bsdtrace-pmclog-validate-build-r3.log`). The
final 25-case offline suite passed without skips
(`/tmp/bsdtrace-pmclog-pmu-final.db`), including the linked libpmc fixtures
for split and complete malformed headers, typed records, a frame-count bound,
a valid dynamic allocation and direct/log-driven PMU lookup. A standalone
ASan/UBSan harness compiled both the actual parser and PMU lookup source and
passed (`/tmp/bsdtrace-pmclog-pmu-asan-r2.log`). `pmcstat -R` successfully read
both an IBS period fixture and a mapping/lifecycle fixture through the changed
library (`/tmp/bsdtrace-pmclog-validate-op.txt` and
`/tmp/bsdtrace-pmclog-validation-metadata.txt`). These checks do not establish
behavior for every historical or cross-architecture log, and no installed
system library was replaced.

An earlier full test run overlapped a native shared-library rebuild and had
two loader failures (`/tmp/bsdtrace-pmclog-validation-full.db`); it is not a
passing result. The clean final run above occurred after that rebuild. The
first sanitizer attempt used a test program that overrides `syscall`, which
also intercepted sanitizer runtime calls; it failed and is not used as parser
evidence. The standalone sanitizer harness avoids those substitutions.
The command Make reference r9 also failed its immutable-source audit because
test source changed during its run; it is not a passing reference. Earlier
r9/r10 library references predate the final PMU lookup change.

The fresh libpmc reference
`/usr/obj/usr/src/bsdtrace-amd-combined-libpmc-reference-r11-20261216` has a
`passed` receipt. Its exact library artifact is bound in
`/usr/obj/usr/src/bsdtrace-amd-combined-library-inputs-r11-20261216.json`.
The matching command reference is running at
`/usr/obj/usr/src/bsdtrace-amd-combined-command-reference-r10-20261216`;
check its process and receipt before claiming success. The prepared parity
checker `/tmp/ibs-combined-install-parity-r10.py` is syntax-checked, SHA256
`05a5ccdbdd25abcf5dc0336571ca18ed2e5932641cf09a54bc51acca66405087`, and has
not been run. Existing Make/Bazel declarations include the affected sources
and tests. The maintained build-bsd frontend and its input, staging,
validation, signing and publishing requirements were checked; no frontend
change was needed. The unrelated live build still holds the shared build lock,
so Bazel and install parity remain unrun. No module, installation, upgrade,
or reboot was performed.

The r10 command reference subsequently completed with a `passed` receipt.
The staged command and r11 libpmc artifact passed all 25 selected offline ATF
cases without skips (`/tmp/bsdtrace-amd-combined-r10-staged-tests.db`). The r10
Bazel and installation-parity checks remain unrun; these results do not qualify
the installed library, kernel, hardware, or historical logs outside the tested
fixtures.

### Opt-in long-period CPU-migration hardware test (2026-12-16)

Added `sample_test:amd_live_longperiod_migration` for a matching test kernel
and real AMD IBS Fetch hardware. It is explicitly gated by
`BSDTRACE_RUN_HARDWARE_TESTS=1`, requires root and amd64, verifies the running
logger and CPU capability, and skips if fewer than two CPUs are available.
Its separate workload alternates its own affinity between two allowed CPUs
without modifying system-wide affinity. It requests a 1,114,096-cycle Fetch
software period, exceeding the hardware maximum, then requires samples from
both CPUs and the exact recorded software period on every Fetch sample. A
capture error, loss/throttle report, missing samples on either CPU, or wrong
period fails rather than passing by comparing nothing. This test exercises a
real workload only when explicitly opted in; it does not implement or test
adaptive frequency mode.

Native test build passed (`/tmp/bsdtrace-migration-live-build.log`). The
workload and CPU-selection modes ran successfully as an ordinary process on
this host, including under ASan/UBSan (`/tmp/bsdtrace-migration-fixture-asan`);
no hardware tracing was invoked. A shell shim verified that the disabled
opt-in gate exits before calling sysctl or capture. Kyua on this non-root host
skipped the live test for its root requirement
(`/tmp/bsdtrace-migration-opt-in-gate.db`); that skip is not a hardware pass.
The actual AWK result check accepted synthetic two-CPU/full-period records
and rejected wrong-period and one-CPU records. Four existing offline cases
passed without skips (`/tmp/bsdtrace-migration-offline-tests.db`). Shell syntax
and scoped tracked-file whitespace checks passed.

The installed ATF script and existing `sample_fixture` Make/Bazel targets
include this case; it is deliberately excluded from the hermetic Bazel test
suite because that suite cannot perform physical capture. The existing
`pmc_user_headers` Bazel target already provides `sys/cpuset.h`. The
build-bsd frontend was checked; there is no new build input, staging,
validation, signing, or publication policy. The previous command reference
predates the test change; a fresh reference is running at
`/usr/obj/usr/src/bsdtrace-amd-combined-command-reference-r11-20261216` and
must not be treated as passed until its receipt and process completion are
checked. The prepared parity checker `/tmp/ibs-combined-install-parity-r11.py`
is syntax-checked, SHA256
`008e619c56466d40322e819b21ef54487379aabb1c3c3f28f162ae754a1da0ea`, and is
unrun. The shared build-bsd lock remains held by another live build. Real
hardware qualification, adaptive frequency, symbolization, Bazel execution,
and installation parity remain outstanding. No module was loaded, no upgrade
installed, and no reboot performed.

The r11 command Make reference subsequently completed with a `passed`
receipt. Its staged test run passed the four selected offline cases and
skipped the new live case for lack of root
(`/tmp/bsdtrace-amd-combined-r11-staged-tests.db`: 4 passed, 1 skipped,
0 failures). The skip is not a hardware qualification. The r11 Bazel and
install-parity checks remain unrun.

### Long-period stop completion race (2026-12-16)

Added deterministic runtime-mock coverage for a valid IBS completion injected
before or after the first stop-register write, for Fetch and Op with both
legacy and IBS disable-control paths. The assertion checks that the stopped
sampling state retains its full effective software period and subtracts one
hardware chunk exactly once. This exercises the actual IBS runtime code with
mock registers and interrupt delivery; it does not establish physical NMI or
MSR behavior. Native bsdtrace tests built successfully; sample_test:amd_runtime
passed in /tmp/ibs-stop-race-20261216.db, and the same mock passed under
AddressSanitizer and UndefinedBehaviorSanitizer. No production implementation
or build policy changed, so build-bsd and its backend require no update for
this test-only addition. Adaptive frequency remains unimplemented. The
unrelated package build process 36375 was still live when checked; Bazel and
install-parity qualification remain pending. Nothing was installed or rebooted.

### IBS locked-operation decode (2026-12-16)

Compared the pinned Linux perf_ibs_get_mem_lock with AMD IBS Op Data3 and
added locked_op to bsdtrace's text and JSON sample output. A set locked-op bit
is reported for a sampled load or store; a clear bit or a non-memory operation
is unavailable, matching Linux's locked-versus-NA semantics. Raw payloads
remain unchanged. Offline fixture cases cover a locked load, an unset bit and
a set bit on a non-memory record, including text output. The native bsdtrace
and test builds passed, and sample_test:amd_memory_source passed in
/tmp/ibs-locked-decode-20261216.db. This is decoder/fixture evidence, not a
live hardware capture. Existing Make/Bazel targets already include the changed
sources and manual; this changes no build policy, so build-bsd needs no change.
The previous command install reference and its Bazel qualification input are
stale for this source change and must be refreshed before use. Adaptive
frequency, Bazel/install parity and live hardware qualification remain open.
Nothing was installed or rebooted.

### Pending IBS sampling-period state (2026-12-16)

Added a pending period distinct from the current effective period and
remaining count. The optional hwpmc sampling callbacks and tracked-thread row
state transport it over switch-out/in, and detach, pool reuse, and stopped
period replacement clear it. A pending period takes effect only after the
current software interval completes; the emitted sample retains the old
interval's weight. The restore validates the pending period and rejects
unrepresentable old-Op partial state before changing it. Short and long
intervals can transition in either direction. The extra saved value costs eight
bytes per PMC row in each tracked-thread descriptor, plus two 64-bit values per
CPU for IBS; no thread descriptor or new switch work is added to unprofiled
threads. This is a source-level accounting, not a performance measurement.

The native hwpmc module and bsdtrace test builds passed. The runtime mock
passed in /tmp/ibs-next-state-final-20261216.db; its ASan/UBSan run also passed.
The mock directly exercises the real IBS callback and interval code, migration
between simulated CPUs, validation, period reset, and an emitted old-weight
sample. It does not execute the real MI scheduler path or hardware. The
controller still needs clock/count accounting, tick/NMI serialization,
per-thread-descriptor failure handling, control/ABI wiring, and further tests;
no adaptive frequency interface is enabled. Existing Make/Bazel source lists
already include these files. Build-bsd's staging, security and publication
requirements are unchanged. The public source header change makes prior SDK and
Make reference receipts stale: refresh them before Bazel/install-parity work.
Nothing was loaded, installed or rebooted.

### hwpmc descriptor allocation retry (2026-12-16)

Source review found that the nonblocking allocation failure path in
pmc_add_thread_descriptors_from_proc returned already-linked descriptors to
the freelist without unlinking them. That clears their list links and makes
them simultaneously reachable through process and pool ownership. The retry
now retains linked descriptors, obtains a spare with M_WAITOK after dropping
PROC_LOCK, and skips already-present descriptors before consuming the spare.
A source-level fixture injects failure on the second allocation and checks
retention, retry, lock context and an idempotent second scan. The maintained
Make and Bazel test/package target lists include the fixture and the hwpmc
kernel source header. Native module and tests built; sample_test:amd_runtime
passed in /tmp/pmc-thread-retry-final-20261216.db, and the mock passed
ASan/UBSan before the formatting-only header edit. The fixture does not run
the real kernel allocator or prove progress under adversarial pool contention.
The separate new-thread allocation failure and per-process sampling fallback
remain to be handled before adaptive mode is enabled. Build-bsd has no changed
staging, security or publication policy; its frontend needs no change here.
Bazel execution/install parity and live hardware checks remain pending; prior
references are stale. Nothing was loaded, installed or rebooted.

### Missing IBS thread state (2026-12-16)

A thread-create hook runs inside the preemptible epoch, so allocation of its
hwpmc thread descriptor may be M_NOWAIT and may fail. Previously the sampling
switch path asserted that a descriptor existed on INVARIANTS kernels and,
without INVARIANTS, fell back to a per-process value. That fallback cannot
preserve an IBS thread's paired effective/pending periods and remainder.
For classes using paired sampling callbacks, switch-in now skips an interval
without a descriptor and switch-out drops an unexpectedly unsavable state;
both increment the read-only system-wide kern.hwpmc.missing_thread_state
counter. Other classes retain their existing behavior. This makes loss visible;
it does not allocate a replacement descriptor or recover sampling for that
thread. No adaptive controller or ABI is enabled.

Process-scoped bsdtrace IBS capture requires that counter on its running
kernel, snapshots it and returns failure with an explicitly system-wide loss
warning if it changes or cannot be checked after capture. Another profiler can
contribute, so the warning is not proof that this capture caused the increase.
Dry-run and system-scope capture do not require the counter. The native module,
command and tests built. The runtime, lifecycle (including injected counter
increase), and dry-run cases passed 3/3 in /tmp/pmc-missing-state-20261216.db;
the thread-state mock also passed ASan/UBSan. These are source and mock checks,
not a live scheduler or matching-kernel test. Existing Make/Bazel source and
fixture targets contain the modified inputs. The build-bsd frontend and its
staging/signing/publication policy need no change for this sysctl and command
behavior. Prior SDK and install reference receipts remain stale; Bazel/install
parity and real hardware qualification are pending. Nothing was loaded,
installed or rebooted.

### Pool-only recovery for missing IBS thread descriptors (2026-12-16)

When paired IBS sampling switches a thread in without a descriptor, it now
retries insertion from the existing thread freelist before skipping the
interval. The new lookup mode never calls malloc or free, including on a
racing duplicate; an unused entry goes back through the critical-section-safe
pool return. If the pool remains empty the existing system-wide loss counter
and bsdtrace failure reporting remain in effect. This permits recovery after
an entry becomes available; it does not refill an empty pool or guarantee
recovery while no entries are returned. Unprofiled threads do not execute the
retry, and profiled threads with descriptors use their existing lookup path.

The native hwpmc module and bsdtrace tests built. The amd_runtime and
amd_lifecycle cases passed 2/2 in /tmp/pmc-pool-recovery-20261216.db; the
thread fixture also passed ASan/UBSan. That fixture exercises the real retry
policy with mocked descriptor lookup and pool behavior, not the real kernel
allocator, scheduler or concurrent pool implementation. Existing Make/Bazel
and build-bsd build-policy integration requires no new target for this edit;
Bazel/install parity and matching-kernel hardware testing remain outstanding.
No module was loaded and nothing was installed or rebooted.

### Tracked-thread creation allocation (2026-12-16)

For a process marked P_HWPMC, kern_thr.c now invokes the existing thread-create
hook under the hwpmc exclusive SX rather than inside the non-sleepable epoch.
The new thread has been linked but is not runnable yet, and PROC_LOCK has been
dropped. The hook asserts the lock and epoch contract and can therefore use
M_WAITOK for its thread descriptor; attach/detach and module cleanup also use
the same SX. This removes the specific NOWAIT allocation failure at this hook,
while the previously added pool-only recovery and loss counter remain for
other missing-state paths. It adds serialization and potential allocation
latency to creation of tracked threads; no performance measurement or live
lock-order proof was performed. Threads of processes without P_HWPMC keep the
existing path.

The native hwpmc module and amd64 GENERIC kern_thr.o built from the modified
source. Existing amd_runtime and amd_lifecycle mock tests passed 2/2 in
/tmp/pmc-thread-create-20261216.db; neither executes the real creation hook.
A matching-kernel multithread stress and WITNESS run remain required, along
with adaptive frequency, Bazel/install parity and hardware qualification.
Make/Bazel already list kern_thr.c and the hwpmc module inputs; this changes no
build-bsd staging, signing, verification or publication policy. Nothing was
loaded, installed or rebooted.

### Matching-kernel tracked-thread creation fixture (2026-12-16)

Added opt-in sample_test:amd_live_thread_creation for a matching kernel and
AMD IBS Fetch CPU. A child creates four simultaneous pthread workers after
capture attaches, runs each for 40 million arithmetic iterations, and reports
their kernel thread IDs. The test decodes the IBS log and requires at least
one Fetch sample for each worker. It also requires the thread-state loss
counter; the capture fails if that system-wide counter increases. Because IBS
is statistical, a missing worker sample needs investigation and is not alone
proof of a descriptor defect. Run only with BSDTRACE_RUN_HARDWARE_TESTS=1 on
a suitable test kernel; a separate WITNESS log check is still needed to assess
lock ordering.

The fixture's Make target now links pthread, and the Bazel target declares the
matching libthr static interface and shared dependency. The native test build
passed, the workload ran without tracing and emitted four distinct IDs, and
its sample-ID validator accepted complete synthetic data and rejected missing
workers. amd_runtime and amd_lifecycle passed; the new live case skipped for
lack of root in /tmp/ibs-thread-creation-fixture-20261216.db. No live capture
or matching-kernel result is claimed. Build-bsd staging and policy need no
change; refresh stale SDK and install references before Bazel/install parity.
Nothing was loaded, installed or rebooted.

### Automatic AMD backend selection with controls (2026-12-16)

The common exec/trace dispatcher previously chose the CPU's first preferred
backend before considering options, so an AMD user requesting --branches or
--fetch-latency could receive an incompatibility error despite having the
required backend. Automatic selection now intersects the requested controls'
backend requirements, then prefers IBS Op, IBS Fetch, and LBR among supported
CPU capabilities. Mutually exclusive controls are rejected before capture;
explicit -b requests continue through their existing validation without
fallback. Selection still uses CPU feature advertisement, and missing or
incompatible running-kernel support remains an explicit error.

The native command and tests built. amd_options, amd_lifecycle (including
mocked dispatch and conflict cases), and amd_dry_run passed 3/3 in
/tmp/bsdtrace-auto-options-20261216.db. On this AMD host, an ordinary dry run
with --randomize off selected IBS Fetch, and an incompatible --branches plus
--count-mode request failed before capture. These are userland and CPU-feature
checks, not live tracing. The maintained Bazel capture-header closure now
declares its sample-options dependency; Make already includes it. Build-bsd
staging, signing and publication policy do not change. Existing SDK/install
references are stale, and Bazel/install parity, adaptive frequency and live
hardware qualification remain open. Nothing was loaded, installed or rebooted.

### Current recovery SDK and Make references (2026-12-16)

Refreshed the source-bound SDK and isolated Make references after the thread
state, fixture and automatic-selection changes. The SDK receipt is
/usr/obj/usr/src/bsdtrace-amd-sdk-recovery-20261216/plan.json/toolchain-inputs.json
(SHA256 286892c9b58fd1d3d5fbca9e50be57d95218e40ea6a2a199f0b45003b887ce45;
8,344 files, x86_64-unknown-freebsd16.0). Its sys/pmc.h and hwpmc_ibs.h
snapshot hashes match current source. One first export invocation supplied a
directory where the tool expected a settings file and failed before staging;
the recorded receipt is from the corrected completed invocation.

The isolated libpmc and bsdtrace Make references under
/usr/obj/usr/src/bsdtrace-amd-libpmc-recovery-20261216 and
/usr/obj/usr/src/bsdtrace-amd-command-recovery-20261216 each report passed;
the latter binds the former through bsdtrace-amd-library-inputs-recovery-
20261216.json. Their staged command, matching staged library, and tests passed
25 cases and skipped the root-only live-thread case, with no failures, in
/tmp/bsdtrace-amd-recovery-staged-20261216.db. This is not live hardware proof.

Prepared /usr/obj/usr/src/bsdtrace-amd-recovery-qualification-inputs-20261216.json
with 33 targets, including sys/kern:generic_threads and the new thread fixture,
and 23 safe tests. The maintained build-bsd plan accepts it, but the plan does
not verify the SDK receipt or execute Bazel. The separate package build process
36375 was live when checked; do not bypass its global lock. Bazel execution,
install parity, adaptive frequency and matching-kernel hardware qualification
remain outstanding. No module was loaded, no installation or reboot occurred.

### Automatic user-only backend selection (2026-12-16)

Automatic AMD process capture now chooses CPU-supported LBR for --privilege
user when IBS lacks hardware privilege filtering, software filtering was not
requested, and the other options permit LBR. An explicit IBS backend or an
IBS-only option still uses the existing validation and explains the missing
filter; --software-filter keeps IBS eligible. The last repeated --privilege
value controls selection, consistent with capture option parsing. This choice
uses CPUID only; missing running-kernel LBR support is still reported rather
than silently changing semantics.

The native command and tests built. amd_dry_run, amd_lifecycle and amd_options
passed 3/3 in /tmp/bsdtrace-auto-privilege-20261216.db; an extra no-LBR fallback
case passed in /tmp/bsdtrace-auto-privilege-final-20261216.db. On the host AMD
CPU, a user-only dry run selected LBR. This validates dispatch and CPU-feature
handling, not live LBR capture. Existing Make and Bazel targets include these
sources; the build-bsd frontend's staging and publication policy is unchanged.
The command Make reference and staged tests recorded in the previous section
predate this edit and must be refreshed for final parity; the SDK and libpmc
inputs are unaffected by these command-only changes. Adaptive frequency,
Bazel/install parity, and hardware qualification remain outstanding. Nothing
was loaded, installed or rebooted.

### IBS latency-filter refinement (2026-12-16)

Compared against pinned Linux arch/x86/events/amd/ibs.c: hardware latency
controls are followed by a software check. The dev backend had programmed the
controls but omitted that check. It now discards an Op result unless it is a
load and data-cache miss with reported latency strictly greater than the
requested threshold; Fetch discards results below the requested threshold.
The checks happen before existing privilege filtering and after interrupt
budget accounting, and preserve raw payloads of retained records. The manual
states these boundary rules.

The amd64 hwpmc module and bsdtrace test programs built. The actual runtime
mock checks both boundary values at 128 and the maximum representable threshold,
non-load/non-miss Op records, disabled filtering, composition with software
privilege filtering, rearm and interrupt accounting. amd_runtime and
amd_options passed in /tmp/ibs-latency-refinement-20261216.db; the extended
amd_runtime passed in /tmp/ibs-latency-refinement-final-20261216.db and under
ASan/UBSan. These mocks do not establish AMD hardware filtering behavior or
live NMI safety. The existing Make/Bazel runtime header closure already names
the modified header; build-bsd staging and publication requirements did not
change. Previous command reference and SDK-based module qualification predate
the source edit and must be refreshed or re-executed. The package-build lock
was still held by live process 36375. Adaptive frequency, Bazel/install parity
and matching-kernel hardware qualification remain open. Nothing was loaded,
installed or rebooted.

### Hardware-assisted IBS privilege checks (2026-12-16)

The pinned Linux IBS handler performs a final sampled-address check for both
hardware-assisted and software privilege filtering. The dev handler previously
applied its conservative check only when software filtering was requested.
It now also applies that check on CPUs advertising hardware privilege
filtering; both-domain sampling continues to preserve the record. Existing
invalid-RIP and address-domain handling is shared between the two paths.
The bsdtrace and pmc.ibs manuals describe the final check.

The native hwpmc module and tests built. amd_runtime and amd_filter_policy
passed in /tmp/ibs-hardware-domain-20261216.db; the runtime mock also passed
ASan/UBSan. The fixture exercises retained and rejected records under the
hardware-feature flag as well as the existing software path. It is not live
hardware, a real NMI, or a proof of installed-system behavior. Existing
Make/Bazel targets include these files; no build-bsd staging or publication
policy changed. Updated command and library Make references, Bazel/install
parity, adaptive frequency, and matching-kernel hardware qualification remain
outstanding. No module was loaded and nothing was installed or rebooted.

### Opt-in physical IBS Op latency qualification (2026-12-16)

Added sample_test:amd_live_ibs_op_latency, gated by root,
BSDTRACE_RUN_HARDWARE_TESTS=1, AMD IBS Op, and the advertised load-latency
capability. It runs a 128 MiB dependent-load workload with a 128-cycle
threshold and checks every decoded sample's raw Data3 word for a load, a data
cache miss, and latency strictly greater than the threshold. It requires at
least one sample; a zero-sample result is inconclusive about filter correctness.
This validates hardware behavior only when run against a known matching kernel
on a CPU advertising the feature. It does not establish Fetch latency behavior.

The test program built, and its workload completed untraced. Its actual awk
validator accepted a synthetically valid record and rejected threshold-equal,
non-load, and non-miss records. amd_runtime passed, while the new live case
skipped for lack of root in /tmp/ibs-op-live-latency-fixture-20261216.db. The
current Ryzen 7 255 reports IBS Op/Fetch but load_latency=false and
fetch_latency=false; it cannot qualify either latency filter, regardless of
kernel installation. Existing Make/Bazel target lists already include the
changed fixture and ATF script. Build-bsd staging and publication policy are
unchanged. The previous command Make reference is stale; adaptive frequency,
Bazel/install parity and physical testing remain open. Nothing was loaded,
installed or rebooted.

### Running hwpmc IBS class reporting (2026-12-16)

bsdtrace list now queries libpmc for the running driver's IBS class and reports
it separately from CPU-advertised IBS features and transport versions. JSON
kernel_ibs_class is true or false when the class query succeeds, and null when
the query fails or returns malformed class metadata. Text uses present, absent,
or unknown. Class presence is not a promise that a particular row, privilege,
transport or capture request will work. The query uses pmc_init/modfind and
does not load a module or start a capture.

The native command and tests built. list_runs, amd_cli and amd_lifecycle
passed 3/3 in /tmp/bsdtrace-ibs-class-final-20261216.db; mock cases cover an
existing class, absent/zero-row class, failed initialization/CPU query, and
invalid class count. On this host, read-only list output reports CPU IBS Op and
Fetch but kernel_ibs_class=null because the running driver query is
unavailable. This is capability reporting, not proof of a matching kernel.
The existing Make/Bazel target lists include the modified files; build-bsd
staging, security and publication policy do not change. Previous command and
libpmc Make references are stale after the recent source/manual edits; adaptive
frequency, Bazel/install parity and live hardware qualification remain open.
Nothing was loaded, installed or rebooted.

### Adaptive frequency observation windows (2026-12-16)

Added a private IBS rate-observation helper which consumes a coherent
CPU-local event total, clock reading, frequency, and caller-supplied clock
epoch. It retains the window when no events have occurred (important for
sparse sampling), resets the baseline on CPU migration, clock frequency/epoch
change, timestamp rollback, or counter rollback, and rounds proposed periods
to valid 16-event steps within the requested bounds. Numeric-edge tests check
that proposals remain representable. Existing fixed-period capture does not
call this helper and gains no periodic observation work.

This is not an enabled adaptive-frequency mode. The helper does not read the
hardware or clock, serialize with NMIs, detect a clock update by itself, or
transport an observation across a switch. Its caller must supply coherent
counts and a clock generation that changes for every calibration update;
current tsc_freq has no such generation, and concurrent update/read ordering
still needs a design. Tick scheduling, overflow accounting, control/ABI wiring,
and actual frequency tests remain required before exposing this mode.

The native hwpmc module and bsdtrace tests built; amd_runtime passed in
/tmp/ibs-rate-observer-final-20261216.db, and the expanded runtime mock passed
ASan/UBSan. The mock covers sparse windows, migration, clock epochs including
a same-frequency epoch change, rollbacks, invalid input and bounds. It is not
a live clock or NMI test. Existing Make/Bazel source targets include this
private header; build-bsd staging and publication policy are unchanged.
Previous command references are stale; Bazel/install parity and matching
hardware qualification remain open. No module was loaded and nothing was
installed or rebooted.

### NMI-safe TSC frequency generation (2026-12-16)

Added an x86 kernel frequency snapshot that returns the TSC frequency and an
even generation only if no frequency update overlapped its reads. The existing
runtime frequency update now serializes writers with a spin mutex and marks
its generation odd during the update. A snapshot observing an odd or changed
generation returns immediately, including if it interrupted the writer; it does
not spin or acquire that mutex. Every update advances the generation, including
updates back to a previous frequency. The mutex is initialized at SI_SUB_LOCK;
the late calibration call occurs at SI_SUB_CLOCKS. This adds locking only to
TSC frequency updates, not ordinary clock reads or fixed-period sampling.
No performance measurement or runtime lock-order qualification was performed.

The native amd64 GENERIC tsc.o built. The bsdtrace runtime fixture, using the
actual snapshot-read helper with mocked atomic loads, passed in
/tmp/ibs-tsc-snapshot-final-20261216.db and under ASan/UBSan. It checks a stable
read, an interrupted writer, changes during either read, an update immediately
after the last read, and zero frequency. It does not exercise the kernel
writer lock, real NMI delivery, hardware calibration, i386, or concurrent CPUs.
Adaptive frequency remains disabled: coherent IBS event accounting, tick/NMI
integration, observer lifecycle and command/API controls are still needed.

Added the new private header to the existing Bazel clock-object and test
closures. A prepared input at /usr/obj/usr/src/bsdtrace-amd-clock-qualification-
inputs-20261216.json adds sys/x86/x86:generic_x86_core_tsc, but its SDK binding
predates the changed machine clock header and must be refreshed before use.
Build-bsd staging, signing, verification and publication policy did not change.
The separate package build process 36375 was still live. Bazel/install parity,
matching-kernel WITNESS and physical hardware tests remain outstanding. No
module was loaded and nothing was installed or rebooted.

### Concurrent TSC snapshot validation (2026-12-16)

Moved the frequency update sequence into the same private runtime header as the
snapshot reader, retaining the kernel's existing spin-lock serialization around
it. Added a pthread fixture with two serialized writers alternating frequency
values and a concurrent reader checking that every accepted frequency matches
its generation; the final timecounter value is checked after both writers
finish. The reader also runs while generations are odd and treats rejected
snapshots as expected. The fixture uses C atomics and a pthread mutex, not the
kernel atomic implementation or spin mutex.

The native amd64 GENERIC tsc.o and bsdtrace tests built. amd_runtime passed in
/tmp/ibs-tsc-concurrency-20261216.db, including the existing injected-read
boundary cases and the new concurrent fixture. A separate ASan/UBSan run of the
concurrency fixture passed and observed over three million coherent snapshots.
This is not a kernel lock-order, real NMI, or TSC calibration test. Make and
Bazel install/test graphs now include the fixture and pthread dependency; the
build-bsd staging, signing and publication policy remains unchanged. Current
SDK and command Make references predate these changes. Adaptive frequency,
Bazel/install parity, matching-kernel WITNESS, and AMD hardware qualification
remain open. Nothing was loaded, installed or rebooted.

### Private IBS event-progress snapshots (2026-12-16)

Added the private event-progress bookkeeping needed by the unfinished
frequency controller. While its internal tracking flag is set, IBS NMIs mark
an update sequence around completion and rearm; a same-CPU reader checks that
sequence, owner and running state around an ordered register read. Fetch uses
its current count only while VALID is clear; on completion it starts a new
observation epoch instead of using a counter that AMD documents as undefined.
Running Fetch counts expose bits 19:4 and have hidden randomized low bits.
Op uses its programmed maximum at VALID and subtracts the randomized preload
carried into the next interval. Stop and
restart change readiness, and each start advances a CPU-local run epoch that
survives owner changes. The observation helper now resets when that run epoch
changes, including a restart on the same CPU. Old Op hardware without readable
current counts is not eligible for these snapshots. A count regression makes
the current window unavailable until the next start.

The tracking flag is private, the allocator rejects it, and no controller or
public frequency mode enables it. Fixed-period IBS incurs a flag check in the
NMI path but does not update the new progress state or schedule periodic work;
no performance measurement was made. The native module and tests built.
amd_runtime passed in /tmp/ibs-progress-final-r7-20261216.db, and the expanded
runtime mock passed ASan/UBSan. The revised mock covers a read interrupted by
an NMI, rejecting a Fetch VALID count and rebaselining its epoch, Op
pre/post-VALID consistency and randomized preload, owner/restart epochs,
throttling, queue stall and recovery.
The mock does not prove real MSR ordering or physical counter behavior.
The observer still requires clock/event snapshot coordination, tick scheduling,
per-thread controller lifecycle, allocation/CLI controls, and real hardware
qualification. Existing Make/Bazel source closures include the modified
headers; build-bsd staging and publication policy are unchanged. Nothing was
loaded, installed or rebooted.

### Fetch measurement correction and module qualification (2026-12-16)

AMD Family 17h OSRR 56255 describes the Fetch count as undefined while VALID
is set. The private tracker now rejects a Fetch snapshot in that state and
starts a new observation epoch at each completion; it cannot infer a complete
count from the VALID register. Its running snapshots have 16-cycle granularity
and hidden randomized low bits. The private flag remains rejected by the public
allocator, and no adaptive frequency feature is exposed. The actual runtime
mock and its ASan/UBSan build pass with an arbitrary VALID Fetch count. This
does not establish real hardware ordering, sampling accuracy, or eligibility
of a future controller.

The preceding build-bsd Bazel qualification built 34 of 35 top-level targets
and ran all 23 selected tests, but failed because the hwpmc logging module
did not declare hwpmc_logging_runtime.h. The module target now declares it.
This result is not a successful qualification; a fresh run is required.

### Corrected module and installation comparison (2026-12-16)

The maintained build-bsd Bazel qualification completed with status passed at
/usr/obj/usr/src/bsdtrace-amd-progress-qualification-r3-20261216/receipt.json:
35 selected targets, including the amd64 hwpmc module, and 23 selected native
userland tests passed. This is the unsigned source-configured qualification,
not a system build, verified boot, or hardware capture test.

The fresh Make command reference is
/usr/obj/usr/src/bsdtrace-amd-command-fetch-epoch-20261216; the Make libpmc
reference is /usr/obj/usr/src/bsdtrace-amd-libpmc-progress-20261216. The
comparison receipt at /usr/obj/usr/src/bsdtrace-amd-fetch-epoch-install-parity-20261216/receipt.json
passed for 25 command and 75 library non-directory paths. It checks installation
inventory and metadata, literal payloads, ELF metadata, archive symbols,
hardlinks, and debug pairing. It is not byte identity of all executables, a
package lifecycle check, or runtime/hardware qualification. No host install,
module load or reboot occurred.

### Private interrupt-side rate estimator (2026-12-16)

The pinned Linux perf core adjusts frequency at sample interrupts as well as
periodically. A private estimator now accepts the just-completed full software
sample weight and the elapsed clock interval, smooths the estimated target
period, and rounds it to IBS granularity. The sample weight is an estimate,
not a claim that the VALID Fetch counter is defined. It rebaselines on CPU,
clock, or active-epoch changes, time reversal, or an excessively long gap;
invalid input clears the baseline. Its caller must serialize access, change
the active epoch when sampling is paused/restarted, and skip intermediate
hardware chunks. The active epoch must be independent of the Fetch progress
epoch, which also changes at each completion.

The actual helper was exercised by the IBS runtime mock and ASan/UBSan, and
the native hwpmc module built. This is a private, unconnected building block:
there is no NMI invocation, clock/period-update synchronization, lifecycle
management, allocation ABI or CLI frequency option. No performance or live
hardware measurement has been made. The previous qualification and install
comparison predate this change and do not qualify its new source inputs.
Build-bsd staging, signing and publication requirements are unchanged.

### Interrupt estimator qualification (2026-12-16)

The maintained unsigned build-bsd Bazel qualification passed 35 selected
targets and 23 selected tests, receipt
/usr/obj/usr/src/bsdtrace-amd-interrupt-rate-qualification-20261216/receipt.json.
A fresh Make command reference at
/usr/obj/usr/src/bsdtrace-amd-command-interrupt-rate-20261216 and the existing
libpmc reference were compared with its artifacts. The comparison passed for
25 command and 75 library non-directory paths; its receipt is
/usr/obj/usr/src/bsdtrace-amd-interrupt-rate-install-parity-20261216/receipt.json.
The comparison checks installation metadata, literal payloads, ELF metadata,
archive symbols, hardlink relationships and debug pairing; it is not binary
identity for every executable, package lifecycle, or physical capture.
Adaptive mode remains private and unconnected. No module load, installation
or reboot was performed.

### Private interrupt path integration (2026-12-16)

The private rate estimator is now called at completed IBS software-sample
boundaries. It uses a same-CPU ordered TSC read bracketed by nonblocking
frequency-generation snapshots, requires an invariant TSC, changes a separate
active epoch on restart, and commits a new CPU-local period only after saving
the completed sample weight. Intermediate hardware chunks never invoke it.
Owner reconfiguration clears the CPU-local timing baseline. The allocator
rejects the internal flag and no public path sets the private target:
this remains unreachable from users and is not an adaptive-frequency feature.

The actual runtime mock checks Fetch and Op delivery, old/new sample weights,
restart, loss of clock availability, generation change during timestamp read,
and long multi-chunk samples. The mock and ASan/UBSan passed, and the native
module built before the final one-line previous-period correction. These are
not live clock/NMI race, frequency-accuracy or performance measurements. The
periodic sparse-event observer, allocation/lifecycle plumbing and user options
remain unfinished. Build-bsd packaging, signing and publication policy are
unchanged. The previous qualification and install comparison predate this
change; fresh results are required. Nothing was loaded, installed or rebooted.

### Interrupt path build and symbol qualification (2026-12-16)

The maintained build-bsd Bazel qualification passed 35 selected targets and
23 selected tests; receipt:
/usr/obj/usr/src/bsdtrace-amd-interrupt-connect-qualification-20261216/receipt.json.
The Make/Bazel installation comparison passed 25 command and 75 libpmc paths;
receipt: /usr/obj/usr/src/bsdtrace-amd-interrupt-connect-install-parity-20261216/receipt.json.
It checks component inventory, installation metadata, literal payloads, ELF
metadata, archive symbols, hardlinks and debug pairing, not full executable
byte identity, package lifecycle or physical capture. The final native module
build and ASan/UBSan runtime fixture also passed.

Correction: the earlier claim that the production compiler eliminates this
path was based on inspecting an older object in the wrong directory. The real
MAKEOBJDIRPREFIX resolves the module output to the additional amd64.amd64/sys
path. A separate temporary hwpmc_ibs.c copy made its CPU-local private target
volatile and produced an object referencing tsc_frequency_snapshot,
rdtsc_ordered, tsc_is_invariant and hz; linking that probe with the qualified
TSC object resolved tsc_frequency_snapshot. The probe is not the production
module and does not establish a matching kernel build, module loading or NMI
safety. The existing GENERIC kernel image predates tsc_frequency_snapshot.
Frequency mode remains disabled and requires a matching rebuilt kernel and
lifecycle, ABI, sparse sampling and hardware work. No host installation,
module load or reboot occurred.

### Per-PMC private frequency target (2026-12-16)

Moved the private target from CPU-local IBS state to the kernel-only IBS PMC
state. Allocation initializes it to zero, the public allocator continues to
reject the private flag, and no public frequency mode is available. Each CPU
keeps its own baseline and active epoch; reconfiguration clears the baseline
without erasing the event target. The runtime mock covers changing owners and
moving the same event between CPUs, and passes with ASan/UBSan. The native
module built, and its actual object directory is
/usr/obj/usr/src/amd64.amd64/sys/GENERIC/modules/usr/src/amd64.amd64/sys/modules/hwpmc.
That module references tsc_frequency_snapshot, rdtsc_ordered and
tsc_is_invariant; it requires a matching rebuilt kernel. No hardware, NMI
ordering, performance, or active frequency-control behavior is established
by these tests. Existing Bazel/installation qualification predates this
change and must be rerun with a refreshed source-bound SDK. Build-bsd staging,
signing, and publication policies remain unchanged.

### Matching GENERIC build and per-PMC qualification (2026-12-16)

The refreshed SDK's maintained build-bsd qualification passed 35 selected
targets and 23 tests at /usr/obj/usr/src/bsdtrace-amd-per-pmc-qualification-20261216/receipt.json.
The Make/Bazel installation comparison passed for 25 command and 75 libpmc
non-directory paths; receipt /usr/obj/usr/src/bsdtrace-amd-per-pmc-install-parity-20261216/receipt.json.
It covers installation metadata, literal payloads, ELF metadata, archive
symbols, hardlink relationships and debug pairing, not package lifecycle or
physical capture. The staged IBS mock passed. On the running AMD host, staged
`bsdtrace exec -n` chose IBS Op by default and IBS Fetch with `--randomize off`;
both explicitly said kernel and target availability were not checked.

An incremental build-bsd GENERIC kernel failed at kernel.full link with mixed
.SUNW_ctf label scopes; an old tsc.o had no label while the new vers.o had the
current label. The subsequent default clean build completed with 16 jobs and
its source-provenance check passed: /usr/obj/usr/src/build-runs/20261216T115610Z-6782.
The clean tsc.o and vers.o both have the current 5BSD label. The resulting
/usr/obj/usr/src/amd64.amd64/sys/GENERIC/kernel has SHA256
0da1b1abcf59ee86e0bbf4145aa45267fe9a4f4bda4c5c68ec0388c62ad3b447 and defines
hz, rdtsc_ordered, tsc_freq, tsc_frequency_snapshot, tsc_is_invariant and
tsc_perf_stat, all referenced by the freshly built hwpmc module at
/usr/obj/usr/src/amd64.amd64/sys/GENERIC/modules/usr/src/sys/modules/hwpmc/hwpmc.ko
(SHA256 4d6e3d2187762da924a5ae4b28ca600986165fdf49f6515e24704592d80642d5).
This checks symbol presence, not module loading, live interrupt behavior or
hardware accuracy. The running kernel is unchanged. No upgrade, module load,
installation or reboot occurred; adaptive frequency remains unavailable.

### Private periodic IBS observations (2026-12-16)

The private IBS frequency path now requests the existing per-CPU hwpmc tick
hook while an eligible tracked event is running. It brackets a same-CPU
running-counter snapshot with the NMI progress sequence and TSC frequency
generation, keeps a CPU-local observer, and records a candidate period.
Ordinary fixed-period events do not request recurring observations. Older Op
counters without readable current count are excluded. A stop may leave one
harmless requested tick; a replacement owner gets a fresh observer.

The candidate is not applied or exported: it is experimental state, not an
NMI-safe publication interface. Sparse-event reload, pending-sample handling,
full controller synchronization, public ABI/CLI and hardware qualification
remain incomplete, so the allocator still rejects the private flag. The
mock checks tick rearming, fixed-period non-rearming, a counter-read NMI,
clock-generation change, stop, and unreadable Op. Its normal run and the
native module build passed. This does not measure tick overhead or prove
real NMI ordering. The previous kernel and Bazel qualification predate this
change; a new build is required. Build-bsd packaging/signing/publication
policy is unaffected. No module load, install, or reboot was performed.

### Private periodic observation qualification (2026-12-16)

The maintained build-bsd qualification passed 35 selected targets and 23
tests, receipt /usr/obj/usr/src/bsdtrace-amd-private-tick-qualification-20261216/receipt.json.
The fresh Make command reference and libpmc reference compared successfully
against the Bazel install artifacts for 25 command and 75 library paths;
receipt /usr/obj/usr/src/bsdtrace-amd-private-tick-install-parity-20261216/receipt.json.
The comparison covers inventory, installation metadata, literal payloads,
ELF metadata, archive symbols, hardlink relationships and debug pairing, not
all executable byte identity, package lifecycle, or physical capture. The
staged IBS runtime mock also passed. The earlier matching kernel build predates
the tick change. The private candidate is not consumed, public frequency mode
is unavailable, and the timer/NMI reload design, performance and hardware
validation remain open. Nothing was installed, loaded, or rebooted.

### Private periodic proposal continuity (2026-12-16)

The periodic IBS observer now smooths successive proposals from the previous
proposal when CPU, active/progress epoch, clock generation, and NMI sequence
remain unchanged. A sparse observation with no event progress keeps that
proposal; an NMI, owner/run change, clock change, time or counter rollback
prevents reuse. This fixes the private observer repeatedly smoothing from an
unchanged hardware period. The candidate is still not a publication interface
and does not reprogram hardware. The runtime mock exercises consecutive
observations, empty intervals, rollback, and 32 sparse ticks on Fetch and Op,
checking convergence while the hardware period stays unchanged. Normal and
ASan/UBSan fixture results and the native module build are tracked separately;
they do not establish real NMI or timing correctness. The previous Bazel,
Make comparison and GENERIC build predate this change. Sparse-event reload,
loss accounting, public ABI/CLI and hardware qualification remain open.
Build-bsd staging, signing, and publication policy are unaffected. Nothing
was installed, loaded or rebooted.

### Periodic proposal continuity qualification (2026-12-16)

The maintained build-bsd qualification passed 35 selected targets and 23
tests; receipt /usr/obj/usr/src/bsdtrace-amd-tick-retain-qualification-20261216/receipt.json.
The refreshed Make command and existing libpmc references compared with the
Bazel install artifacts for 25 command and 75 library paths; receipt
/usr/obj/usr/src/bsdtrace-amd-tick-retain-install-parity-20261216/receipt.json.
The comparison covers installation metadata, literal payloads, ELF metadata,
archive symbols, hardlinks and debug pairing, not package lifecycle, full
executable byte identity, or live capture. The staged IBS mock also passed.
The previous full kernel build predates this change. The timer-side reload,
user-facing frequency mode, performance measurement and hardware proof are
still outstanding. Nothing was installed, loaded or rebooted.

### Private tick-to-NMI proposal handoff (2026-12-16)

The private tick path now publishes a proposal using an odd/even sequence.
A same-CPU NMI never waits for an interrupted writer and accepts a proposal
only for the immediately preceding progress sequence, same owner and active
run, matching TSC frequency/generation, and a timestamp no later than the
NMI clock. A completed software sample can use that proposal for its next
period; the completed sample retains its prior weight. This supersedes the
earlier statement that tick proposals are never consumed. The handoff does not
provide timer-side reload, so a sparse event can still wait a long time for
the next sample. Public allocation rejects the internal flag and no user-facing
frequency mode exists.

The actual runtime mock exercises both units, a successful tick-to-sample
handoff, mismatched owner/run/progress/clock/time, an odd publication sequence,
and injected NMIs during invalidation and publication. It checks that stale
proposals are rejected and completed sample weight is preserved. The native
module and mock built; ASan/UBSan is separately checked. These synthetic tests
do not prove real memory ordering, interrupt timing, performance, or physical
counter behavior. The prior kernel and qualification predate this change.
Build-bsd packaging/signing/publication policy is unchanged. Nothing was
installed, loaded, or rebooted.

### Handoff qualification and period-basis correction (2026-12-16)

The preceding handoff passed 35 selected build-bsd Bazel targets and 23 tests,
receipt /usr/obj/usr/src/bsdtrace-amd-rate-handoff-qualification-20261216/receipt.json.
The Make/Bazel installation comparison passed for 25 command and 75 library
paths, receipt /usr/obj/usr/src/bsdtrace-amd-rate-handoff-install-parity-20261216/receipt.json.
It covers installation metadata, literal payloads, ELF metadata, archive
symbols, hardlinks and debug pairing, not full executable byte identity,
package lifecycle or hardware capture. The staged runtime mock passed.

Source review then found that an old-period proposal could override a pending
period committed at the sample boundary. The private handoff now records the
source software period and rejects a proposal if the boundary has changed it;
it also explicitly rejects odd progress tags. The runtime mock covers the
pending-period case on both IBS units and validates the odd-tag rejection.
These changes postdate the above qualification and require a fresh run.
Timer-side sparse reload, public frequency controls, live NMI ordering and
hardware qualification remain open. The earlier kernel predates this change.
Build-bsd packaging, signing and publication policy is unchanged. Nothing was
installed, loaded or rebooted.

### Period-basis correction qualification (2026-12-16)

The maintained build-bsd qualification passed 35 selected targets and 23
tests; receipt /usr/obj/usr/src/bsdtrace-amd-handoff-basis-qualification-20261216/receipt.json.
The Make/Bazel installation comparison passed 25 command and 75 library
paths; receipt /usr/obj/usr/src/bsdtrace-amd-handoff-basis-install-parity-20261216/receipt.json.
It checks installation metadata, literal payloads, ELF metadata, archive
symbols, hardlinks and debug pairing, not package lifecycle, all executable
byte identity or hardware capture. The staged IBS mock passed. The previous
full kernel build predates this change. Timer-side reload, public frequency
mode, real NMI ordering, overhead and hardware qualification remain open.
Nothing was installed, loaded or rebooted.

### Private sparse-period rebase decision (2026-12-16)

The private tick observer now obtains a same-CPU software remainder inside
the existing progress-sequence and clock checks and records whether that
remainder exceeds eight times its proposed period. This follows the threshold
in the pinned Linux perf core and avoids multiplication overflow. It is only
a diagnostic decision: it is not a safe publication contract and does not
stop, reprogram or reload IBS hardware. Timer/NMI sample delivery and loss
accounting must be solved before using it. Public allocation continues to
reject the internal flag.

The actual runtime mock checks strict threshold boundaries, numeric limits,
and sparse Fetch/Op observations where the decision becomes true while the
hardware period remains unchanged. The mock and native module built;
ASan/UBSan is separately checked. This is no proof of real interrupt timing,
performance, or hardware sampling. The previous qualification and kernel
pre-date this change. Build-bsd packaging, signing and publication policies
are unchanged. Nothing was installed, loaded or rebooted.

### Sparse-remainder decision qualification (2026-12-16)

The maintained build-bsd qualification passed 35 selected targets and 23
tests; receipt /usr/obj/usr/src/bsdtrace-amd-rebase-policy-qualification-20261216/receipt.json.
The Make/Bazel installation comparison passed for 25 command and 75 library
paths; receipt /usr/obj/usr/src/bsdtrace-amd-rebase-policy-install-parity-20261216/receipt.json.
The comparison covers installation metadata, literal payloads, ELF metadata,
archive symbols, hardlinks and debug pairing, not all executable byte identity,
package lifecycle or physical capture. The staged IBS runtime mock passed.
The earlier full kernel build predates this change. The rebase decision remains
diagnostic: safe timer-side reload, any loss reporting, public frequency mode,
NMI ordering, performance and hardware qualification are still open. Nothing
was installed, loaded or rebooted.

### Private IBS timer rebase (2026-12-16)

The private IBS rate experiment can now rebase a sparse running interval after
a validated tick proposal. It preserves observed accrued events in the current
sample weight and applies an existing pending period after that sample, or the
proposed period if none was pending. Op progress that is not 16-event aligned is preserved by padding the programmed remainder
and period together. The hook rechecks the running PMC, progress sequence,
clock generation and pending period around stop; a stop-race gap is reported
and its interval is reinitialized rather than guessed. Throttled, stalled,
stopped and stale-owner cases do not restart through the rebase path.

The real runtime source is compiled by the inert MSR fixture, which exercises
both units, legacy and IbsDis stop paths, unaligned Op counts, large bounds,
two CPUs, migration of a rebased interval with a pending period, clock changes,
throttle, queue backpressure and injected NMIs. The public allocator rejects the internal flag and sets the target frequency to
zero: this is development infrastructure, not an available frequency option.
A preexisting pending period is left intact while the current interval may
still be rebased; repeated rebases preserve its value until the sample boundary.
The known late completion after counter reassignment remains unresolved.

The build-bsd frontend's inputs, security policy, staging and publication
requirements did not change. The existing Make module target and Bazel module
and fixture targets cover the changed source. Synthetic tests cannot establish
physical NMI ordering, hardware counter semantics, context-switch overhead or
capture performance; no updated kernel was installed or loaded.
