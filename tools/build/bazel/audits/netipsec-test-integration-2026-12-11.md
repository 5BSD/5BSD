# NetIPsec tunnel test integration (2026-12-11)

The current `tests/sys/Makefile` selects `netipsec` in both default profiles.
Its parent Makefile selects the `tunnel` subdirectory. The child Makefile
selects ten ATF shell programs: `empty`, the four AES CBC/GCM cases, the four
AESNI cases, and `chacha20_poly1305`; it also installs `utils.subr` as a
package file. Every program has Make metadata
`execenv="jail" execenv_jail_params="vnet allow.raw_sockets"`; each script's
ATF cases require root. The helper sources
`/usr/tests/sys/common/vnet.subr`, already covered by the common test archive.

Bazel now declares the parent Kyuafile include, all ten wrapper scripts,
their matching typed Kyua metadata, `utils.subr`, and separate parent/tunnel
test archives. Both archive labels are in the fail-closed candidate set.

Fresh Make outputs were generated under
`/usr/obj/usr/src/qual-netipsec-20261211/{amd64,arm64}` and separate child
directories. Parent and child Kyuafiles compare byte-for-byte between
profiles. All ten generated wrappers on each profile have the expected
`#!/usr/libexec/atf-sh` prefix and their remaining bytes match the source
scripts exactly. These are script-only targets, so no architecture-specific
ELF applies. The maintained Bazel archives remain unqualified pending a fresh
SDK receipt; this report does not claim Bazel archive parity.
