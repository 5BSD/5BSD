# ARM64 UFS sbin qualification

The maintained `build-bsd bazel-test` workflow built tunefs, fsdb, growfs,
ffsinfo, quotacheck, mksnap_ffs, restore, dump, fsck_ffs, and mdconfig, plus
their selected install archives, for ARM64 and AMD64. fsck_ffs's DTrace
provider uses the target-specific bootstrap.

Receipts:

- ARM64: `/usr/obj/usr/src/bazel-revival-arm64-ufs-sbin-20261210-r1/receipt.json`
- AMD64: `/usr/obj/usr/src/bazel-revival-amd64-ufs-sbin-20261210-r1/receipt.json`

Both receipts report `passed`. The programs and archives were cross-built;
no filesystem operations or runtime tests were performed. This does not
qualify the complete system, package set, installation, repository
publication, or boot.
