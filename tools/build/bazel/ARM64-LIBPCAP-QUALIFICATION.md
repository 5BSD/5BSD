# ARM64 libpcap qualification

The maintained `build-bsd bazel-test` workflow built libpcap's static
archive, shared library, install archive, and static/shared offline test
programs for ARM64 and AMD64.

Receipts:

- ARM64: `/usr/obj/usr/src/bazel-revival-arm64-libpcap-20261210-r1/receipt.json`
- AMD64: `/usr/obj/usr/src/bazel-revival-amd64-libpcap-20261210-r1/receipt.json`

Both receipts report `passed`. The offline test executables were built, not
run. This does not qualify a complete world, kernel, package set, installation,
repository publication, or boot.
