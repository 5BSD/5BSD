# ARM64 portable libexec program qualification

The Make-selected `tcpd`, `atrun`, and `revnetgroup` programs now admit amd64
and aarch64. Their configuration, NIS/PAM/libwrap dependencies, manuals and
package assignments remain on existing source-owned install targets.

## Evidence (2026-12-10 UTC, under /usr/obj/usr/src)

- `bazel-revival-arm64-libexec-small-20261210-r1/receipt.json`: maintained
  `build-bsd bazel-test`, 16 jobs, builds all three programs and their install
  archives for aarch64.
- `bazel-revival-amd64-libexec-small-20261210-r1/receipt.json`: the same
  targets pass the amd64 regression.
- These component builds do not establish full-world or repository
  publication.
