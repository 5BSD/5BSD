# ARM64 BLE library qualification

The shared BLE daemon protocol library now admits amd64 and aarch64. Its
existing static/shared library targets, service and Bluetooth dependencies,
and `package=bluetooth` installation archive are unchanged.

## Evidence (2026-12-10 UTC, under /usr/obj/usr/src)

- `bazel-revival-arm64-ble-20261210-r1/receipt.json`: maintained
  `build-bsd bazel-test`, 16 jobs, builds the static archive, shared library,
  and install archive for aarch64.
- `bazel-revival-amd64-ble-20261210-r1/receipt.json`: same target set passes
  the amd64 regression.
- The current explicit-input build-bsd flow covers the same source targets;
  no frontend or backend workflow change was required. Full-world and
  repository qualification remain outstanding.
