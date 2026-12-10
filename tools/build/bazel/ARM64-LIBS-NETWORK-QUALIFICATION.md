# ARM64 network and system library qualification

The Make-selected libauditd, libcapimage, lib80211, libdevdctl, and libipsec
libraries now admit amd64 and aarch64. Their crypto, RPC, C++ runtime and
SBuf/XML dependencies, public/shared outputs and production install archives
remain on their current targets. The existing regdomain and IPsec policy test
binaries were also built for both architectures; they were not executed here.

## Evidence (2026-12-10 UTC, under /usr/obj/usr/src)

- `bazel-revival-arm64-libs-network-20261210-r1/receipt.json`: maintained
  `build-bsd bazel-test`, 16 jobs, builds static/shared libraries, production
  and capimage test archives, plus regdomain and IPsec policy test binaries
  for aarch64.
- `bazel-revival-amd64-libs-network-20261210-r1/receipt.json`: the same target
  set passes the amd64 regression.
- This does not establish complete world or package-repository qualification.
