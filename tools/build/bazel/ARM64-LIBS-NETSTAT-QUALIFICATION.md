# ARM64 crypto, RPC, file-magic and statistics library qualification

The Make-selected libcryptodesc, librpcsvc, libmagic, libstats, and libbsdstat
targets now admit amd64 and aarch64. Their source lists, generated RPC
protocol code, dependency edges and existing production/test package
boundaries remain intact.

## Evidence (2026-12-10 UTC, under /usr/obj/usr/src)

- `bazel-revival-arm64-libs-netstat-20261210-r1/receipt.json`: maintained
  `build-bsd bazel-test`, 16 jobs, builds static/shared libraries and their
  installation archives for aarch64. libcryptodesc's separate test archive
  is also generated.
- `bazel-revival-amd64-libs-netstat-20261210-r1/receipt.json`: the same target
  set passes the amd64 regression.
- This is component build evidence; full-world and package-repository gates
  remain open.
