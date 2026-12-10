# ARM64 filesystem and mount program qualification

The Make-selected `clri`, `dumpfs`, `fsirand`, `fsck_msdosfs`,
`newfs_msdos`, `mount_cd9660`, `mount_msdosfs`, `mount_nullfs`,
`mount_unionfs`, `mount_virtiofs`, and `umount` programs now admit amd64 and
aarch64. The DTrace-backed FAT checker and unmount provider use the existing
target-ABI bootstrap selector, so ARM64 objects are linked with the AArch64
bootstrap generator.

## Evidence (2026-12-10 UTC, under /usr/obj/usr/src)

- `bazel-revival-arm64-sbin-fs-20261210-r2/receipt.json`: maintained
  `build-bsd bazel-test`, 16 jobs, builds all eleven programs and their
  production install archives for aarch64, including generated DTrace
  providers.
- `bazel-revival-amd64-sbin-fs-20261210-r1/receipt.json`: the same target set
  passes the amd64 regression.
- Package repositories and complete world qualification remain outstanding.
