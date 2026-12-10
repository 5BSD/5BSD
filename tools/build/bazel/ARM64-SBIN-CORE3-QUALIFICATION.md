# ARM64 core sbin qualification

The maintained `build-bsd bazel-test` workflow built md5, sysctl, and newfs,
including their install archives, for ARM64 and AMD64. Sysctl's generated
DTrace provider uses the target-specific DTrace bootstrap.

Receipts:

- ARM64: `/usr/obj/usr/src/bazel-revival-arm64-sbin-core3-20261210-r1/receipt.json`
- AMD64: `/usr/obj/usr/src/bazel-revival-amd64-sbin-core3-20261210-r1/receipt.json`

Both receipts report `passed`. This is selected program/archive coverage; it
does not qualify a complete system, kernel, package set, installation,
repository publication, or boot.
