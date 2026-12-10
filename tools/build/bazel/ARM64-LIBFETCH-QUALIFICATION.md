# ARM64 libfetch qualification

The maintained `build-bsd bazel-test` workflow built libfetch's static
archive, shared library, and install archive for ARM64 and AMD64. ARM64 also
generated and linked the DTrace provider objects with the target-specific
DTrace bootstrap selector.

Receipts:

- ARM64: `/usr/obj/usr/src/bazel-revival-arm64-libfetch-20261210-r1/receipt.json`
- AMD64: `/usr/obj/usr/src/bazel-revival-amd64-libfetch-20261210-r1/receipt.json`

Both receipts report `passed`. No libfetch runtime tests were executed. This
does not qualify a complete world, kernel, package set, installation,
repository publication, or boot.
