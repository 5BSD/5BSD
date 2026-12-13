# AMD64 and ARM64 default module product candidates (2026-12-13)

The maintained recursive `module_inventory.py` queried the current `/usr/src`
Make module trees with empty source, make, and environment configuration
overrides and the saved GENERIC option headers under `/usr/obj/usr/src`. The
reports are retained in
`/usr/obj/usr/src/build-runs/module-candidates-20261213/`.

- AMD64 (`TARGET=amd64`, `TARGET_ARCH=amd64`): 735 selected leaf KMODs; all
  735 have one conservative source-derived `//sys/modules/...:module_product`
  candidate.
- ARM64 (`TARGET=arm64`, `TARGET_ARCH=aarch64`): 635 selected leaf KMODs; all
  635 have one conservative source-derived
  `//sys/modules/...:arm64_module_product` candidate.

The inventory completed without Make traversal errors. The candidate mapping
recognizes literal module macros in `BUILD.bazel`; it does not run Bazel query
or cquery, check `BsdKernelModuleInfo`, build products, compare package payloads,
or cover non-default selectors. The source worktree was dirty during both
queries; the reports are evidence for that checkout state and the saved
configuration directories, not a clean-HEAD qualification.

The inventory tool's 18 Python unit tests pass. Complete selector support still
requires Make-resolved membership, configured target/provider verification,
filtering of the combined kernel installation and pkgbase payload, and
qualification of selector combinations on both architectures.

## `ALL_MODULES` traversal coverage

After fixing nested propagation of `ALL_MODULES`, fresh traversals completed
without Make errors and found 740 AMD64 leaves and 640 ARM64 leaves. Every
selected leaf had one architecture-specific source-macro candidate. The reports
are `amd64-all-modules.json` (SHA256
`f70f6984167477f6910478df61e9cb7494cec81d4fcff4b32e52e01627556530`) and
`arm64-all-modules.json` (SHA256
`0d1b7c8b0ca33ad8bcd43517feb174f59c53cdbcdc0c64cf82c236e450d7af38`).

These runs prove Make traversal and candidate availability only. Direct `cquery`
attempts against the aggregate installation roots did not qualify graph
coverage: the isolated commands lacked the maintained frontend's complete SDK
and target build settings and failed in unrelated OpenSSL/toolchain analysis.
Use the maintained `build-bsd` path for configured provider and package
qualification after selector resolution is wired.
