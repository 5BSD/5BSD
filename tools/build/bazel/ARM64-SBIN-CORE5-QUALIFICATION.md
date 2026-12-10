# ARM64 core sbin qualification

The maintained `build-bsd bazel-test` workflow built devfs, dnctl, nos-tun,
conscontrol, and mdmfs, including their install archives, for ARM64 and AMD64.

Receipts:

- ARM64: `/usr/obj/usr/src/bazel-revival-arm64-sbin-core5-20261210-r1/receipt.json`
- AMD64: `/usr/obj/usr/src/bazel-revival-amd64-sbin-core5-20261210-r1/receipt.json`

Both receipts report `passed`. This does not qualify system runtime,
complete package parity, installation, repository publication, or boot.
