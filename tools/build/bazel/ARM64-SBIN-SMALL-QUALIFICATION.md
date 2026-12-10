# ARM64 general-purpose sbin qualification

The Make-selected `dmesg`, `mknod`, `swapon`, `adjkerntz`, and `rcorder`
programs now admit amd64 and aarch64. Their existing dependencies, manuals,
and package installation targets are unchanged.

## Evidence (2026-12-10 UTC, under /usr/obj/usr/src)

- `bazel-revival-arm64-sbin-small-20261210-r1/receipt.json`: maintained
  `build-bsd bazel-test`, 16 jobs, builds all five programs and their
  install archives for aarch64.
- `bazel-revival-amd64-sbin-small-20261210-r1/receipt.json`: the same target
  set passes the amd64 regression.
- These are component results, not full-world or package-repository
  qualification.
