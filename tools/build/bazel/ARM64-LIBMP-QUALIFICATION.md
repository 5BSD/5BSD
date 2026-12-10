# ARM64 libmp qualification

The BIGNUM-backed `libmp` library now admits amd64 and aarch64. Its OpenSSL
dependency, version map, separate tests and original package archives remain
on existing targets.

## Evidence (2026-12-10 UTC, under /usr/obj/usr/src)

- `bazel-revival-arm64-libmp-20261210-r1/receipt.json`: maintained
  `build-bsd bazel-test`, 16 jobs, builds static/shared libraries, both
  existing test executables, and production/test install archives for
  aarch64.
- `bazel-revival-amd64-libmp-20261210-r1/receipt.json`: same target set passes
  the amd64 regression.
- The cross-architecture test programs were built, not executed. Full-world
  and repository qualification remain outstanding.
