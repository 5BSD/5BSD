# ARM64 libprocstat qualification

The maintained `build-bsd bazel-test` workflow built libprocstat's static
archive, shared library, production install archive, and self-process test
program for ARM64 and AMD64.

Receipts:

- ARM64: `/usr/obj/usr/src/bazel-revival-arm64-libprocstat-20261210-r1/receipt.json`
- AMD64: `/usr/obj/usr/src/bazel-revival-amd64-libprocstat-20261210-r1/receipt.json`

Both receipts report `passed`. The self-process test was cross-built, not
executed. This does not qualify a complete world, kernel, package set,
installation, repository publication, or boot.
