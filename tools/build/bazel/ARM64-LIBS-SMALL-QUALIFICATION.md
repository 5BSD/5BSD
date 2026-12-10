# ARM64 portable library qualification

The Make-selected libblacklist, libpkgconf, libcalendar, and libpjdlog
libraries now admit amd64 and aarch64. Their existing dependencies and
individual installation contributions are unchanged. The existing blacklist
runtime test binary was also built for both architectures; it was not run as
part of this cross-target qualification.

## Evidence (2026-12-10 UTC, under /usr/obj/usr/src)

- `bazel-revival-arm64-libs-small-20261210-r1/receipt.json`: maintained
  `build-bsd bazel-test`, 16 jobs, builds static/shared libraries, the
  blacklist test binary and all four install archives for aarch64.
- `bazel-revival-amd64-libs-small-20261210-r1/receipt.json`: the same target
  set passes the amd64 regression.
- Full-world and repository publication remain outstanding.
