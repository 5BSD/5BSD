# ARM64 Abseil and protobuf qualification

The Make-selected Abseil and protobuf library family now admits both amd64
and aarch64. Abseil's Randen hardware AES source uses the architecture flags
from `lib/libabsl/Makefile`: `-maes -msse4.1` on x86_64 and
`-march=armv8-a+crypto` on aarch64. The four protobuf child library owners
retain the existing archive, shared-library, PIE-archive, and installation
composition boundaries.

## Evidence (2026-12-10 UTC, under /usr/obj/usr/src)

- `bazel-revival-arm64-protobuf-20261210-r6/receipt.json`: maintained
  `build-bsd bazel-test`, 16 jobs, passes for `build_libraries`,
  `production_installation_archives`, and the `libprotoc` static and PIE
  archives. The artifact manifest reports no incompatible completed targets
  and includes both private shared libraries and all package archives.
- `file` identifies the produced protobuf shared libraries as ELF 64-bit
  FreeBSD AArch64 binaries.
- `bazel-revival-arm64-absl-20261210-r1/receipt.json` and
  `bazel-revival-amd64-absl-20261210-r1/receipt.json`: the independently
  requested Abseil static/shared libraries and its installation archive pass
  on both architectures. `file` identifies `libprivateabsl.so.2501` as ELF
  64-bit FreeBSD AArch64.
- `bazel-revival-amd64-protobuf-20261210-r1/receipt.json`: same maintained
  target set passes as the amd64 regression.
- The maintained `build-bsd bazel-test --bazel-inputs` frontend and backend
  already accept this explicit source graph; no new workflow or frontend
  schema was needed. These component builds do not qualify a complete world,
  package repository, installation, or boot.
