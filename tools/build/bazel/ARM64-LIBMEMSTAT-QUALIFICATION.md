# ARM64 libmemstat qualification

The maintained `build-bsd bazel-test` workflow built libmemstat's static
archive, shared library, and install archive for ARM64 and AMD64. The target
uses libkvm, whose Bazel source set includes the AArch64 minidump support.

Receipts:

- ARM64: `/usr/obj/usr/src/bazel-revival-arm64-libmemstat-20261210-r1/receipt.json`
- AMD64: `/usr/obj/usr/src/bazel-revival-amd64-libmemstat-20261210-r1/receipt.json`

Both receipts report `passed`. No runtime tests were executed. This does not
qualify a complete world, kernel, package set, installation, repository
publication, or boot.
