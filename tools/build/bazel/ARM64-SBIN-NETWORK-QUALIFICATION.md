# ARM64 network sbin qualification

The Make-selected `dhclient`, `nfsiod`, `ping`, `rtsol`, `route`, and
`mount_nfs` programs now admit amd64 and aarch64. Caspian-enabled targets keep
their existing policy constraint. dhclient's DTrace provider now selects the
matching target-ABI bootstrap. Existing package assignments and archives are
unchanged.

## Evidence (2026-12-10 UTC, under /usr/obj/usr/src)

- `bazel-revival-arm64-sbin-network-20261210-r1/receipt.json`: maintained
  `build-bsd bazel-test`, 16 jobs, builds the six programs and their install
  archives for aarch64, including dhclient's DTrace provider.
- `bazel-revival-amd64-sbin-network-20261210-r1/receipt.json`: the same target
  set passes the amd64 regression.
- This component qualification does not establish full-world or package
  repository publication.
