# ARM64 DTrace userland qualification

The maintained `build-bsd bazel-test` workflow built the ARM64-selected
libdtrace, libctf, libspl, and libproc static/shared/install archives for
ARM64 and AMD64. libdtrace now follows the Makefile's AArch64 ISA source
selection (`aarch64/dt_isadep.c` and the fixed-width instruction-size helper),
while the AMD64 build retains its existing i386/x86 source set. AArch64 CTF,
SPL, and process-library dependencies are enabled in the Bazel graph.

Receipts:

- ARM64: `/usr/obj/usr/src/bazel-revival-arm64-dtrace-chain-20261210-r1/receipt.json`
- AMD64: `/usr/obj/usr/src/bazel-revival-amd64-dtrace-chain-20261210-r1/receipt.json`

Both receipts report `passed`. No DTrace runtime, probes, or integration tests
were executed. This does not qualify the complete world, kernel/module
selection, package parity, installation, repository publication, or boot.
