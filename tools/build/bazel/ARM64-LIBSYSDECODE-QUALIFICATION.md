# ARM64 libsysdecode qualification

The maintained `build-bsd bazel-test` workflow built libsysdecode's static
archive, shared library, and install archive for ARM64 and AMD64. The Bazel
graph now exports the AArch64 Linux ABI headers and selects them for the
library. It also declares the `sys/channel.h` dependency used by flag decoding.
The ioctl generator runs on the execution host, so its runtime path now omits
the target-ABI libc and libsys files that caused an unsupported-machine error
during the initial ARM64 qualification attempt.

Receipts:

- ARM64: `/usr/obj/usr/src/bazel-revival-arm64-libsysdecode-20261210-r4/receipt.json`
- AMD64: `/usr/obj/usr/src/bazel-revival-amd64-libsysdecode-20261210-r1/receipt.json`

Both receipts report `passed`. No runtime tests were executed. This does not
qualify a complete world, kernel, package set, installation, repository
publication, or boot.
