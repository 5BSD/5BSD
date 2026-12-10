# ARM64 libthread_db qualification

The maintained `build-bsd bazel-test` workflow built libthread_db's static
archive, shared library, and production install archive for ARM64 and AMD64.
The Bazel graph selects the existing AArch64 machine-dependent implementation
for ARM64 and the amd64 implementation for AMD64.

Receipts:

- ARM64: `/usr/obj/usr/src/bazel-revival-arm64-libthread-db-20261210-r1/receipt.json`
- AMD64: `/usr/obj/usr/src/bazel-revival-amd64-libthread-db-20261210-r1/receipt.json`

Both receipts report `passed`. No runtime tests were executed. This does not
qualify a complete world, kernel, package set, installation, repository
publication, or boot.
