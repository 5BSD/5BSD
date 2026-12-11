# Test archive Make requalification (2026-12-11)

This records fresh Make-side reference builds for opencrypto, netlink, and
netinet after identifying that the leaf Makefiles default `CC` to the host
compiler even when `TARGET=arm64 TARGET_ARCH=aarch64` is set. Earlier Make
outputs in the canonical object roots could therefore be stale or have the
wrong target ABI. This report is Make-only evidence; it does not qualify a
Bazel archive or establish Make/Bazel archive parity.

## Fresh Make object roots

All outputs below were built in new directories under `/usr/obj/usr/src`.
The ARM64 Make commands explicitly used:

```sh
CC='/usr/local/bin/clang19 --target=aarch64-unknown-freebsd16.0 --sysroot=/usr/obj/usr/src/arm64.aarch64/tmp'
```

Opencrypto was built with `make -C tests/sys/opencrypto TARGET=... all`,
using `MAKEOBJDIR` values under
`/usr/obj/usr/src/qual-opencrypto-20261211/{amd64.aarch64,arm64.aarch64}/tests/sys/opencrypto`.
Its three outputs (`blake2_test`, `cryptodesc_test`, `poly1305_test`) are
fresh AMD64 x86-64 and ARM64 AArch64 PIE executables. The generated Make
Kyuafile contains the three ATF registrations and `runtests` TAP registration
with `required_programs="python3"` and `required_user="root"`.

Netlink, netinet, and netinet/libalias were rebuilt with isolated object
directories under `/usr/obj/usr/src/qual-netroots-20261211/{amd64,arm64}`.
The Make selections produced 6 netlink executables, 18 netinet executables
(13 ATF programs plus five `PROGS` utilities), and 5 libalias executables on
each architecture. `file(1)` confirmed all 58 executables had the requested
architecture (29 per profile). Netinet/libalias was built separately while
the parent Make traversal was disabled to keep each suite's object files
isolated; the exact default parent Kyuafile was regenerated in its own fresh
object directory and includes `libalias/Kyuafile`. Netlink and netinet parent
Kyuafiles compare byte-for-byte between AMD64 and ARM64.

## Bazel qualification status

The opencrypto Bazel BUILD/install integration is committed as
`9b88ec54c09`, but its full archive qualification is pending a fresh verified
SDK. The maintained source-graph invocation refused the previous ARM64 SDK
because its input hash changed at
`/usr/obj/usr/src/bazel-revival-arm64-sdk-20261210-r2/root/usr/include/sys/syscall.h`.
The hash check was preserved; the stale SDK was not used to claim a pass.
After the active production buildworld finishes, restage the SDK through the
maintained build-bsd frontend and requalify the opencrypto, netlink, and
netinet archives on both architectures. Compare the new archive manifests and
installed payloads against fresh Make installation references before
claiming parity. The older Bazel archive receipts remain evidence of their
recorded Bazel runs only; they are not paired with these fresh Make references.
