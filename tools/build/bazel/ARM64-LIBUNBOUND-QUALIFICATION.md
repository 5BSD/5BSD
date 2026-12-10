# ARM64 libunbound qualification

The maintained `build-bsd bazel-test` workflow built libunbound's static
archive, shared library, install archive, and runtime test executable for
ARM64 and AMD64.

Receipts:

- ARM64: `/usr/obj/usr/src/bazel-revival-arm64-libunbound-20261210-r1/receipt.json`
- AMD64: `/usr/obj/usr/src/bazel-revival-amd64-libunbound-20261210-r1/receipt.json`

Both receipts report `passed`. The runtime test was cross-built, not executed.
This does not qualify a complete world, kernel, package set, installation,
repository publication, or boot.
