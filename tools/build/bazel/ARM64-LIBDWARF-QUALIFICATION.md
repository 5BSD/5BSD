# ARM64 libdwarf qualification

The maintained `build-bsd bazel-test` workflow built libdwarf's static
archive, shared library, install archive, and static/shared line-test
executables for ARM64 and AMD64.

Receipts:

- ARM64: `/usr/obj/usr/src/bazel-revival-arm64-libdwarf-20261210-r1/receipt.json`
- AMD64: `/usr/obj/usr/src/bazel-revival-amd64-libdwarf-20261210-r1/receipt.json`

Both receipts report `passed`. Test executables were cross-built, not run.
This does not qualify a complete world, kernel, package set, installation,
repository publication, or boot.
