# SPDX-License-Identifier: BSD-2-Clause
# Optional host-tool SDK. Bootstrap explicitly; never fetch while installing.
# (buildworld does not use this Makefile: it builds fidlc as a bootstrap tool
# from fidlc/ and generates the system's bindings with fidlgen-build.py.)
.include <src.opts.mk>
.MAIN: all
PACKAGE= libfidl
FIDL_TOOLS_OBJ?= /usr/obj/5bsd-fidl
PYTHON?= python3.12
GO?= go

FILESGROUPS= FIDL_COMMANDS FIDL_ADAPTER FIDL_HELPER FIDL_TEMPLATES \
    FIDL_NOTICE ICU_NOTICE
FIDL_COMMANDS= ${FIDL_TOOLS_OBJ}/fidlc ${FIDL_TOOLS_OBJ}/fidl-format \
    ${FIDL_TOOLS_OBJ}/fidl-lint
FIDL_COMMANDSDIR= /usr/bin
FIDL_ADAPTER= generate-bsd.py
FIDL_ADAPTERNAME= fidlgen-bsd
FIDL_ADAPTERDIR= /usr/bin
FIDL_HELPER= generate_bsd_c.py generate_bsd_c_types.py generate_bsd_c_wire.py fidlgen_natural.py \
    fidlgen_reserved.py gotemplate.py
FIDL_HELPERDIR= /usr/libexec/fidl
# Upstream's fidlgen_cpp templates for the natural types (fidlgen_natural.py).
FIDL_TEMPLATES= ${FIDLGEN_TEMPLATES:@t@${SRCTOP}/contrib/fuchsia/tools/fidl/fidlgen_cpp/codegen/${t}.tmpl@}
FIDLGEN_TEMPLATES= file_markers file_common_types_header \
    file_common_types_source file_natural_types_header \
    file_natural_types_source natural_struct natural_table natural_union \
    fragment_enum fragment_bits fragment_const fragment_alias
FIDL_TEMPLATESDIR= /usr/libexec/fidl/templates
.for group in ${FILESGROUPS}
${group}PACKAGE= libfidl-tools
${group}MODE= 0555
.endfor
FIDL_HELPERMODE= 0444
FIDL_TEMPLATESMODE= 0444
# The tools embed Fuchsia code (BSD-2-Clause plus PATENTS) and the FXL ICU
# UTF helper (ICU license).
FIDL_NOTICE= ${SRCTOP}/contrib/fuchsia/LICENSE ${SRCTOP}/contrib/fuchsia/PATENTS
FIDL_NOTICEDIR= /usr/share/licenses/libfidl-tools/fuchsia
# Record the package license ancestor as well as the notice directory.
DIRS+= FIDL_NOTICEPARENT
FIDL_NOTICEPARENT= ${FIDL_NOTICEDIR:H}
FIDL_NOTICEPARENTTAGS= ${FIDL_NOTICEDIRTAGS}

ICU_NOTICE= ${SRCTOP}/contrib/fuchsia/src/lib/fxl/third_party/icu/LICENSE
ICU_NOTICEDIR= /usr/share/licenses/libfidl-tools/icu
# Record the package license ancestor as well as the notice directory.
DIRS+= ICU_NOTICEPARENT
ICU_NOTICEPARENT= ${ICU_NOTICEDIR:H}
ICU_NOTICEPARENTTAGS= ${ICU_NOTICEDIRTAGS}

.for group in FIDL_NOTICE ICU_NOTICE
${group}PACKAGE= libfidl-tools
${group}MODE= 0444
.endfor
MAN= fidlgen-bsd.1

.PHONY: bootstrap generators check check-bindings check-native check-soak \
    check-fuzz check-bench check-bench-compare
bootstrap:
	${PYTHON} ${.CURDIR}/build-fidl.py --src ${SRCTOP} --obj ${FIDL_TOOLS_OBJ}
# Go is needed only for the conformance-test generator (gidl) and the Rust
# generator; nothing in buildworld or the C/C++ bindings uses it.
generators:
	${PYTHON} ${.CURDIR}/build-generators.py --src ${SRCTOP} --obj ${FIDL_TOOLS_OBJ} --go ${GO}
# Generate every binding set twice and require byte-identical output; check
# that each evolution test's next schema is additive at bsd:1.
check-bindings:
	${PYTHON} ${.CURDIR}/test-bindings.py --src ${SRCTOP} --tools ${FIDL_TOOLS_OBJ}
# The guest runner's own checks: shell only, no guest is booted.
check-runner:
.for t in vm-provider-extra-status vm-provider-root-metadata \
    vm-provider-plane-off-enforce vm-provider-deferred-tiers \
    vm-provider-kmod-skips vm-provider-plain-skips vm-provider-test-packages vm-provider-test-kernel-proof \
    vm-provider-dq-preload vm-provider-reroot vm-provider-stack-tier-verdict \
    vm-provider-base-modules vm-provider-scratch-disk vm-provider-log-bytes \
    vm-provider-kill-after-exit vm-provider-known-lor vm-provider-stale-tests \
    vm-monitor-typist vm-provider-single-user-answer \
    vm-provider-phase-bounds vm-provider-shutdown-script \
    vm-provider-suspended-pools vm-provider-extra-files \
    vm-provider-guest-stall vm-provider-bhyve
	sh ${.CURDIR}/tests/${t}.sh
.endfor
check: check-bindings check-runner
	${PYTHON} ${.CURDIR}/tests/import_test.py
	${PYTHON} ${.CURDIR}/tests/gotemplate_test.py
	${PYTHON} ${.CURDIR}/build-fidl.py --src ${SRCTOP} --obj ${FIDL_TOOLS_OBJ} --test-only

# Native CI: requires a matching 5BSD kernel and already bootstrapped tools.
check-native:
	${PYTHON} ${.CURDIR}/test-bindings.py --src ${SRCTOP} --tools ${FIDL_TOOLS_OBJ}
	${PYTHON} ${.CURDIR}/build-runtime.py --src ${SRCTOP} --tools ${FIDL_TOOLS_OBJ} --test
	${PYTHON} ${.CURDIR}/build-runtime.py --src ${SRCTOP} --tools ${FIDL_TOOLS_OBJ} --test --sanitize
	${PYTHON} ${.CURDIR}/test-installed.py --src ${SRCTOP} --tools ${FIDL_TOOLS_OBJ} --packages
	${PYTHON} ${.CURDIR}/test-provider.py --src ${SRCTOP} --tools ${FIDL_TOOLS_OBJ} --packages
	${PYTHON} ${.CURDIR}/test-provider.py --src ${SRCTOP} --tools ${FIDL_TOOLS_OBJ} --sanitize

# Opt-in sustained resource checks, separate from the ordinary CI suite.
FIDL_SOAK_SECONDS?= 600
FIDL_SANITIZER_SOAK_SECONDS?= 300
check-soak:
	${PYTHON} ${.CURDIR}/test-provider.py --src ${SRCTOP} --tools ${FIDL_TOOLS_OBJ} --soak-seconds ${FIDL_SOAK_SECONDS}
	${PYTHON} ${.CURDIR}/test-provider.py --src ${SRCTOP} --tools ${FIDL_TOOLS_OBJ} --sanitize --soak-seconds ${FIDL_SANITIZER_SOAK_SECONDS}

# Native coverage-guided fuzzing uses an isolated instrumented object tree.
FIDL_FUZZ_SECONDS?= 300
check-fuzz:
	${PYTHON} ${.CURDIR}/build-runtime.py --src ${SRCTOP} --tools ${FIDL_TOOLS_OBJ} --fuzz
	${PYTHON} ${.CURDIR}/fuzz-runtime.py --seconds ${FIDL_FUZZ_SECONDS}

# Comparative raw-libchannel/C++/C measurement over one native channel in an
# -O2 tree: synchronous and pipelined round trips, descriptor-heavy calls,
# event bursts, payloads up to the 14,336-byte ceiling and a mixed workload,
# with heap-allocation and system-call counts per request (ipc_bench list).
# build-runtime.py --bench also records the original six round-trip runs in
# bench/bench.json.  Each trial appends one JSON line per scenario to
# ${FIDL_BENCH_DIR}/<timestamp>.json, which bench-compare.py summarizes
# (medians with run-to-run spread).  Run on an otherwise idle host;
# FIDL_BENCH_CPUS=C,S pins the client and the server to those CPUs.
FIDL_BENCH_CALLS?= 20000
FIDL_BENCH_WARMUP?= 1000
FIDL_BENCH_TRIALS?= 3
FIDL_BENCH_DIR?= /usr/obj/5bsd-fidl-bench
FIDL_BENCH_OBJ?= /usr/obj/5bsd-fidl-runtime/bench
FIDL_BENCH_ENV= IPC_BENCH_KTRACE_DIR=${FIDL_BENCH_DIR}
.if defined(FIDL_BENCH_CPUS)
FIDL_BENCH_ENV+= IPC_BENCH_CPUS=${FIDL_BENCH_CPUS}
.endif
check-bench:
	${PYTHON} ${.CURDIR}/build-runtime.py --src ${SRCTOP} --tools ${FIDL_TOOLS_OBJ} --bench --bench-calls ${FIDL_BENCH_CALLS}
	@mkdir -p ${FIDL_BENCH_DIR}
	@out=${FIDL_BENCH_DIR}/$$(date -u +%Y%m%dT%H%M%SZ).json; \
	trial=1; while [ $$trial -le ${FIDL_BENCH_TRIALS} ]; do \
	    env ${FIDL_BENCH_ENV} ${FIDL_BENCH_OBJ}/ipc-bench suite ${FIDL_BENCH_CALLS} ${FIDL_BENCH_WARMUP} $$trial >> $$out || exit 1; \
	    trial=$$((trial + 1)); \
	done; \
	echo "IPC bench results: $$out"; \
	${PYTHON} ${.CURDIR}/bench-compare.py $$out
# Deltas between two results files: make check-bench-compare BEFORE=a AFTER=b
check-bench-compare:
	${PYTHON} ${.CURDIR}/bench-compare.py ${BEFORE} ${AFTER}

.include <bsd.prog.mk>
