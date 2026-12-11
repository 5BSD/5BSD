# Base program coverage audit (2026-12-11)

This audit compares the current Make-selected base executable and script outputs
with Bazel binary rules, install manifests, and parent installation aggregates
for the maintained amd64 and aarch64 profiles.

## Method and result

Starting at `bin`, `sbin`, `usr.bin`, `usr.sbin`, `libexec`, `rescue`, and
`stand`, recursively followed only the parent-selected, Make-resolved `SUBDIR`
edges for each profile. Queried `PROG`, `PROGS`, and `SCRIPTS` for those
selected directories after profile conditionals were applied. Separately probed
known leaf directories, including profile-disabled ones, to catch Make/Bazel
selection discrepancies. For Bazel, queried target kinds under the same seven
roots using the canonical current SDK override and offline repository config,
then checked direct targets, parent BUILD aggregates, and install manifests.

| Profile | Selected directories | `PROG` | `PROGS` | `SCRIPTS` | Total outputs |
| --- | ---: | ---: | ---: | ---: | ---: |
| amd64 | 1,022 | 662 | 267 | 443 | 1,372 |
| aarch64 | 1,022 | 663 | 266 | 443 | 1,372 |

No unmatched production `PROG` or `PROGS` output remained after accounting for
installed-name aliases: Make's `usr.bin/gh-bc` `PROG=gh-bc` installs as `bc`
(with `dc` as a hard link), and `usr.bin/xinstall` `PROG=xinstall` installs as
`install`. Both have Bazel compile targets, install manifests, and reachable
parent installation archives.

Scripts are commonly installed through generated manifest entries, so a
same-basename Bazel target is not required. For example, the three Make scripts
in `usr.bin/locate/locate` install as `/usr/libexec/locate.updatedb`,
`locate.mklocatedb`, and `locate.concatdb` through its `install_manifest` and
`//usr.bin/locate:installation_archives` aggregate. Similar explicit script
mappings are present for rescue's `dhclient_FIXED`, clang's `CC.sh`, grep's
`zgrep.sh`, and gzip's generated command aliases.

The separate known-leaf probe could not query `sbin/veriexec`: it fails while
including `src.libnames.mk` with `Invalid LIBADD ... veriexec secureboot
bearssl`. The saved `/usr/obj/usr/src/amd64.amd64/.src_opts` and
`/usr/obj/usr/src/arm64.aarch64/.src_opts` both set `WITHOUT_VERIEXEC=1` and
`WITHOUT_BEARSSL=1`, so the parent recursive Make profiles exclude this
directory. Its direct probe failure is therefore not a selected-profile
omission. The Bazel target `//sbin/veriexec:veriexec`, install manifest, and
conditional `sbin` aggregate entry are present; this profile-disabled target is
not counted in the selected output totals.

The amd64 and aarch64 selected output sets differ by one `PROG` versus one
`PROGS` entry. These counts reflect Make's current profile conditionals; they
do not claim that every optional Bazel config feature was separately enabled.
The Bazel target-kind query succeeded (24,090 labels); full Bazel analysis or
compilation was not performed by this audit.
