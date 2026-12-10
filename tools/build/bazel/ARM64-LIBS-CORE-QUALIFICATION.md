# ARM64 core libraries qualification

The maintained `build-bsd bazel-test` workflow built the core BlocksRuntime,
C11 threads, nghttp2, and libcuse static/shared/install targets for ARM64 and
AMD64. The C11 threads runtime test links `libcompiler_rt` on AArch64 to
resolve the architecture's outlined atomic helpers.

Receipts:

- ARM64: `/usr/obj/usr/src/bazel-revival-arm64-libs-core-20261210-r2/receipt.json`
- AMD64: `/usr/obj/usr/src/bazel-revival-amd64-libs-core-20261210-r1/receipt.json`

Both receipts report `passed`. This qualifies selected build/archive targets;
the test binaries were cross-built but not executed. It does not qualify a
complete world, kernel, package set, installation, repository publication,
or boot.
