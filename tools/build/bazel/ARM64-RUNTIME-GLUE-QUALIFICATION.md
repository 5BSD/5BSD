# ARM64 runtime support library qualification

The maintained `build-bsd bazel-test` workflow built libdl's static/shared
libraries and install archive, libssp's shared library and install archive,
and the libgcc_s_asneeded compatibility DSO and install archive for ARM64
and AMD64. libdl now uses the existing rtld headers selected for the target
ABI.

Receipts:

- ARM64: `/usr/obj/usr/src/bazel-revival-arm64-libs-runtime-glue-20261210-r2/receipt.json`
- AMD64: `/usr/obj/usr/src/bazel-revival-amd64-libs-runtime-glue-20261210-r1/receipt.json`

Both receipts report `passed`. The libdl filter test was cross-built, not
executed. This does not qualify the complete world, package set, installation,
repository publication, or boot.
