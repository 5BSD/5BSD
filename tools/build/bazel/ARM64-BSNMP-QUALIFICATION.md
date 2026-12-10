# ARM64 bsnmp qualification

The Make-selected libbsnmp sources, shared library, and existing bsnmpd ATF
program now admit amd64 and aarch64. The normal library archive and test
archive remain independent package contributions; the ARM64 test binary was
built, not executed.

## Evidence (2026-12-10 UTC, under /usr/obj/usr/src)

- `bazel-revival-arm64-bsnmp-20261210-r1/receipt.json`: maintained
  `build-bsd bazel-test`, 16 jobs, builds the static and shared libraries,
  bsnmpd test executable, production install archive, and tests archive.
- `bazel-revival-amd64-bsnmp-20261210-r1/receipt.json`: the same target set
  passes the amd64 regression.
- The maintained explicit-target `build-bsd` workflow is unchanged. Neither
  component build establishes a complete world, test execution on ARM64, or
  package repository publication.
