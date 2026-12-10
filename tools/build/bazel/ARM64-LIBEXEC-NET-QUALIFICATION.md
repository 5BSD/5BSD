# ARM64 networking and sendmail libexec qualification

The Make-selected `mail.local`, `smrsh`, `tftpd`, `tftp-proxy`, `phttpget`,
and `ulog-helper` programs now admit amd64 and aarch64. This includes the
private libevent and libulog dependencies used by their existing target
graphs. tftpd's existing functional test executable and test archive are also
buildable on aarch64; the test was built but not run.

## Evidence (2026-12-10 UTC, under /usr/obj/usr/src)

- `bazel-revival-arm64-libexec-net-20261210-r4/receipt.json`: maintained
  `build-bsd bazel-test`, 16 jobs, builds all six programs, production install
  archives, and tftpd's functional test and test archive for aarch64.
- `bazel-revival-amd64-libexec-net-20261210-r1/receipt.json`: same target set
  passes the amd64 regression.
- This verifies configured builds and package archive generation for these
  components. It does not claim an installed system, full-world build or
  package repository publication.
