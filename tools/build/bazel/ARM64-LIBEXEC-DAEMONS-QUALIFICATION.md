# ARM64 base libexec daemon qualification

The Make-selected `getty`, `rpc.rquotad`, `rpc.sprayd`, `pppoed`, and
`pkg-serve` programs now admit amd64 and aarch64. The `pppoed` dependency
libnetgraph is enabled for both targets from its architecture-neutral socket,
message and debug sources. Existing production and pkg-serve test archive
boundaries are retained.

## Evidence (2026-12-10 UTC, under /usr/obj/usr/src)

- `bazel-revival-arm64-libexec-daemons-20261210-r2/receipt.json`: maintained
  `build-bsd bazel-test`, 16 jobs, builds all five programs, libnetgraph, and
  their installation archives for aarch64.
- `bazel-revival-amd64-libexec-daemons-20261210-r1/receipt.json`: same target
  set passes the amd64 regression.
- These are component builds, not complete world, repository, or runtime
  qualification.
