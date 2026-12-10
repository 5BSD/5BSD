# ARM64 core sbin qualification

The maintained `build-bsd bazel-test` workflow built reboot, shutdown,
ldconfig, and dumpon, including their package install archives, for ARM64 and
AMD64.

Receipts:

- ARM64: `/usr/obj/usr/src/bazel-revival-arm64-sbin-core4-20261210-r1/receipt.json`
- AMD64: `/usr/obj/usr/src/bazel-revival-amd64-sbin-core4-20261210-r1/receipt.json`

Both receipts report `passed`. This is a selected program/archive check; it
does not qualify the complete system, kernel, package set, installation,
repository publication, or boot.
