# ARM64 libmt qualification

The Make-selected `mtlib.c` library now admits amd64 and aarch64. Existing
SBuf/expat dependencies, installed library and manual, plus the separate
`status_test` binary remain on their existing targets.

## Evidence (2026-12-10 UTC, under /usr/obj/usr/src)

- `bazel-revival-arm64-libmt-20261210-r1/receipt.json`: maintained
  `build-bsd bazel-test`, 16 jobs, builds static/shared libraries, the test
  binary and production install archive for aarch64.
- `bazel-revival-amd64-libmt-20261210-r1/receipt.json`: same target set passes
  the amd64 regression.
- The test binary was built, not executed. Full world and repository
  publication remain outstanding.
