# Test profile Make requalification (2026-12-11)

A review found that prior cross-Make references set `TARGET` and
`TARGET_ARCH` but not the `MACHINE`/`MACHINE_ARCH` variables used by some test
Makefiles to select architecture-specific programs. Those earlier ARM64
selection claims are superseded by the explicit profile builds recorded here.
This report is Make-side evidence only; it does not qualify Bazel archives or
establish Make/Bazel archive parity.

Every corrected build used fresh object roots under
`/usr/obj/usr/src/qual-*-profile-20261211`. AMD64 builds set
`MACHINE=amd64 MACHINE_ARCH=amd64 TARGET=amd64 TARGET_ARCH=amd64`. ARM64 builds
set `MACHINE=arm64 MACHINE_ARCH=aarch64 TARGET=arm64 TARGET_ARCH=aarch64`, and
used:

```sh
CC='/usr/local/bin/clang19 --target=aarch64-unknown-freebsd16.0 --sysroot=/usr/obj/usr/src/arm64.aarch64/tmp'
```

For opencrypto, netlink, netinet and libalias, both profiles completed their
Make builds and generated matching Kyuafiles. The opencrypto Kyuafiles include
three ATF programs and the `runtests` TAP registration. Netlink and netinet
root Kyuafiles, and libalias's child Kyuafiles, compare byte-for-byte across
profiles. Netlink, netinet, and libalias outputs were freshly rebuilt for each
architecture; the ARM64 ELFs were produced with the explicit AArch64 target
and sysroot. The parent netinet Kyuafile includes the libalias child suite.

The devrandom `uint128_test` Make build passed in both profiles; Kyuafiles are
identical and `file(1)` reports x86-64 and AArch64 PIE executables.

The kqueue root AMD64 build passed. Its ARM64 root Kyuafile was generated with
the correct profile, but compilation of `kqueue_fork.c` failed because the
existing staged `<sys/proc.h>` refers to `audit_token_t` absent from staged
`<bsm/audit.h>`. This is a stale SDK/header blocker. The separate `libkqueue`
child Make build passed in both profiles, its Kyuafiles match, and its output
ELFs are x86-64 and AArch64.

The netipsec parent and tunnel child builds passed in both profiles. Their
Kyuafiles match byte-for-byte, and all generated shell wrappers match source
bodies with the expected ATF shell shebang. No architecture-specific ELF is
produced by these script-only targets.

PMC correctly selects eight programs on AMD64 and seven on ARM64: the
AMD64-only `pmc_exterr_test` is absent from the ARM64 Kyuafile. AMD64 built
all eight programs. ARM64 generated the expected seven-program Kyuafile but
its compile stopped on the same stale staged `audit_token_t` header mismatch.

## Bazel status

These results correct Make profile selection and freshness only. Bazel
analysis/archive qualification remains pending a fresh SDK staged through the
maintained `build-bsd` workflow. Earlier direct Bazel invocations that bypassed
that workflow are not qualification evidence. Keep the test archive aggregate
fail-closed until fresh maintained AMD64 and ARM64 archive outputs are
compared against these correctly selected Make references.
