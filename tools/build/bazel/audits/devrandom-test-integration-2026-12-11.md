# devrandom test integration (2026-12-11)

The selected `tests/sys/devrandom/Makefile` builds one PIE ATF program,
`uint128_test`. Its source closure is the test itself plus
`sys/dev/random/hash.c`, `sys/crypto/rijndael/rijndael-alg-fst.c`, and
`sys/crypto/rijndael/rijndael-api-fst.c`; `hash.c` includes the Chacha
implementation. Make links `libmd`, and applies the source-root sys include
path. The Bazel target declares those exact source inputs, the `libmd` import,
and a source-rooted header provider for random and crypto headers. The output
is installed with its debug split and one-program Kyuafile; its archive is in
the fail-closed test installation candidate set.

Fresh Make builds passed in `/usr/obj/usr/src/qual-devrandom-20261211/amd64`
and `/usr/obj/usr/src/qual-devrandom-20261211/arm64`; the ARM64 command used
`clang19 --target=aarch64-unknown-freebsd16.0` with the canonical ARM64 sysroot.
Both generated Kyuafiles are byte-identical, and `file(1)` identifies the
executables as x86-64 and AArch64 PIE respectively. The final Bazel target
and archive remain unqualified until maintained `build-bsd` can analyze
against a fresh verified SDK receipt; no Bazel archive parity is claimed.
