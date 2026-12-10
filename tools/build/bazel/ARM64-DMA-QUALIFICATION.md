# ARM64 dma qualification

Both Make-selected dma programs now admit amd64 and aarch64: the SMTP daemon
and the privileged mailbox creation helper. Their source, OpenSSL dependency,
manual and configuration installation remain on their existing targets and
the combined dma install archive.

## Evidence (2026-12-10 UTC, under /usr/obj/usr/src)

- `bazel-revival-arm64-dma-20261210-r1/receipt.json`: maintained
  `build-bsd bazel-test`, 16 jobs, builds both programs and the combined
  installation archive for aarch64.
- `file` identifies both programs as FreeBSD AArch64 PIE executables.
- `bazel-revival-amd64-dma-20261210-r1/receipt.json`: the same targets pass
  the amd64 regression.
- The existing explicit-input build-bsd frontend/backend covers these source
  targets. This component result does not imply complete world or package
  repository publication.
