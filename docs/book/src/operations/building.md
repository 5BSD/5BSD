# Building

5BSD is built from one source tree with the FreeBSD build system: `buildworld`
and `buildkernel` produce the system, `make packages` turns it into a pkgbase
repository, and `release/` turns that repository into installer media and VM
images. 5BSD keeps the FreeBSD build because it keeps the FreeBSD ABI; what
changes is the kernel that is built, the package names that come out, and a
handful of defaults chosen for a system whose trusted computing base is
compiled in rather than loaded. This chapter covers the loop from checkout to
repository; [Installing](installing.md) and [Upgrading](upgrading.md) cover
what happens on the target.

For anything the FreeBSD Handbook already explains, such as `make.conf`,
`src.conf` mechanics, cross-building or `installworld`, read build(7) and the
Handbook. Only the 5BSD differences are here.

## Requirements

A build host running 5BSD or FreeBSD 16-CURRENT with the same major libc
version, about 30 GB free under `/usr/obj`, and a static `pkg`:
`/usr/local/sbin/pkg-static` from the `ports-mgmt/pkg` port. Release media
also needs a ports checkout containing at least `ports-mgmt/pkg`; a sparse
clone is enough:

```sh
git clone --depth 1 --sparse https://github.com/5BSD/5BSD-ports.git /usr/ports
cd /usr/ports && git sparse-checkout set ports-mgmt/pkg Mk Templates Keywords
```

## World and the GENERIC kernel

```sh
cd /usr/src
make -j$(sysctl -n hw.ncpu) buildworld
make -j$(sysctl -n hw.ncpu) buildkernel        # KERNCONF=GENERIC is the default
```

`GENERIC` is the 5BSD kernel. There is no overlay configuration: the 5BSD
block at the end of `sys/amd64/conf/GENERIC` sets `nooptions
COMPAT_FREEBSD32` and compiles in `OES`, `MAC_ABAC`, `MAC_VERIEXEC` (with
`MAC_VERIEXEC_SHA256` and `device mac_veriexec_parser`) and `device
cryptodev`; the upstream part of the file already carries `HWT_HOOKS`,
`RACCT`, `BHYVE_SNAPSHOT`, `device vsock` and `device virtio_vsock`. The
mac_capability plane itself is not an option at all: every
`sys/dev/mac_capability/*.c` file is listed as `standard` in
`sys/conf/files`, so a kernel that boots is a kernel with the plane. Any
custom configuration that starts with `include GENERIC` inherits the whole
set. `GENERIC-DEBUG` adds `INVARIANTS`, `WITNESS` and `WITNESS_SKIPSPIN` for
test kernels; `GENERIC-KASAN`, `-KCSAN` and `-KMSAN` remain as upstream ships
them.

The kernel ships as the package `5BSD-kernel-generic` (`-dbg` carries the
symbols). Kernel modules that belong to a tool travel with that tool's
package: a module Makefile that sets `PACKAGE=` is tagged through
`sys/conf/kmod.mk` and materialised into the world stage by
`Makefile.inc1`, so `bhyve`, `linux` and similar packages carry their own
`.ko` files.

Two tree-wide stances follow from the kernel. 5BSD is 64-bit only:
`share/mk/src.opts.mk` puts `LIB32` in `BROKEN_OPTIONS`, and there is no
32-bit compatibility layer to build. And with `MK_DTRACE` on, `Makefile.inc1`
stages `cddl/lib/drti` and `cddl/lib/libdtrace` early so the USDT provider
objects that most base daemons now carry link against the target-ABI
`drti.o`, including in cross builds.

## Build knobs that matter

| Knob | Default | Where | Effect |
|---|---|---|---|
| `BIND_NOW` | on | `share/mk/bsd.opts.mk` | Every binary is linked `DF_BIND_NOW`; with `RELRO` this is full RELRO. `WITHOUT_BIND_NOW` restores lazy binding. |
| `BHYVE_SNAPSHOT` | on (amd64 only) | `share/mk/src.opts.mk` | Save and restore support in bhyve(8) and bhyvectl(8). `WITHOUT_BHYVE_SNAPSHOT` disables it. |
| `LIB32` | broken | `share/mk/src.opts.mk` | Cannot be enabled. |
| `DTRACE` | on | src.conf(5) | Also controls libdtrace staging, `bsdinstruments`, `dtrace`, `dwatch` and every USDT provider in base. |
| `PMC` | on | src.conf(5) | Gates `libipt` and therefore the `bsdtrace` Intel PT tool (amd64). |
| `MALLOC_PRODUCTION` | off | src.conf(5) | Off keeps -CURRENT's debugging malloc(3) (assertions, junk filling) for development worlds. Worlds that are published as packages or release media must be built with `WITH_MALLOC_PRODUCTION=yes`; see [Production malloc for publication](#production-malloc-for-publication). |
| `KERNCONF` | `GENERIC` | build(7) | Kernel configuration(s) to build. |

The two 5BSD options are documented in `tools/build/options/WITHOUT_BIND_NOW`
and `WITHOUT_BHYVE_SNAPSHOT`, which is where src.conf(5) is generated from.

## Packages

5BSD is pkgbase-native. `share/mk/bsd.pkg.pre.mk` sets
`PKG_NAME_PREFIX=5BSD`, so every package is `5BSD-<name>`. A file's package
is decided by the `PACKAGE=` variable in the Makefile that installs it (or a
`tags=package=` entry in `etc/mtree`); the package itself is defined in
`packages/<name>/Makefile` (`PKG_SETS`, dependencies, subpackages) with its
description in `release/packages/ucl/<name>-all.ucl`. `packages/Makefile` is
the master list, and option-conditional packages are added there with
`SUBDIR.${MK_xxx}`. The 5BSD daemons that live in the `runtime` package
(BSDFilesystem, BSDPower, BSDTime, BSDExtension, BSDNamespace, BSDVM) have
no package of their own; the others (`capsule`, `switchboard`, `bsdlog`,
`bsdtrace-provider`, `oes`, `mac-abac` and so on) do, and each library and
daemon has a matching `<name>-tests` package. `release/packages/create-sets.sh`
generates the metapackages `5BSD-set-base`, `5BSD-set-kernels` and
`5BSD-set-tests` (plus `-dbg` variants); there is no `set-lib32`.

### Building the repository

```sh
cd /usr/src
make -j$(sysctl -n hw.ncpu) buildworld buildkernel
make packages PKG_CMD=/usr/local/sbin/pkg-static
```

`packages` stages world and kernel into `${OBJTOP}/worldstage` and
`${OBJTOP}/kernelstage`, creates one package per plist, and signs the
repository if `PKG_REPO_SIGNING_KEY` is set. The result lands in
`${REPODIR}/${PKG_ABI}/${PKG_VERSION}` with a `latest-built` symlink, which with the
defaults is:

```
/usr/obj/usr/src/repo/FreeBSD:16:amd64/<version>/
/usr/obj/usr/src/repo/FreeBSD:16:amd64/latest-built -> <version>
```

A candidate run (`PUBLISH_ADVANCE_LATEST=no`, which `build-bsd --candidate-publication`
or `--allow-debug-publication` sets) links the generation as `candidate-built`
instead (`PKG_BUILT_LINK`), leaves `latest-built` alone, and the hardware and
provenance steps read `candidate-built`. Any other `PUBLISH_ADVANCE_LATEST`
value is an error.

The ABI string stays `FreeBSD:16:amd64` on purpose: ports packages from the
FreeBSD repositories must keep installing (see
[Packages and Ports](../compat/packages.md)). `amd64.amd64/packages/` under
`/usr/obj` is staging, not the repository.

Two rules keep this step from failing in ways that are hard to diagnose:

*Always `buildkernel` before `make packages`.* The kernel package and every
module package are cut from the kernel stage, which `buildworld` never
touches. Packaging after a kernel or module change without rebuilding the
kernel ships stale modules, and the symptom appears at boot on the target,
not in the build. If a `git checkout` reset source mtimes so the incremental
build skipped a module, `touch` the sources and rebuild.

*Use `pkg-static`.* The dynamic `pkg` from ports tracks the newest ports ABI
and may reference libc symbol versions the tree has not adopted; the failure
is an `Undefined symbol "fts_open@FBSD_1.9"` (or similar) at signing time.
`pkg-static` carries its own libc. Do not patch base libc to satisfy the
dynamic tool; a libc symbol-version bump is a deliberate ABI change, never a
side effect of packaging. `release/Makefile` picks `/usr/local/sbin/pkg-static`
on its own when it exists; `Makefile.inc1` does not, so pass `PKG_CMD`.

### The stage-directory gotcha

`WSTAGEDIR` and `KSTAGEDIR` default to `${OBJTOP}/worldstage` and
`${OBJTOP}/kernelstage`. A previous root-owned run leaves those directories
owned by root; an unprivileged rebuild in the same object tree then fails
partway through staging with permission errors rather than at the start.
Either remove the leftovers as root or point the stage directories somewhere
you own:

```sh
make packages PKG_CMD=/usr/local/sbin/pkg-static \
    WSTAGEDIR=/usr/obj/stage/world KSTAGEDIR=/usr/obj/stage/kernel
```

The plists and the repository are unaffected by where staging happens.

### Production malloc for publication

Development worlds keep -CURRENT's debugging malloc(3): jemalloc is built
with its assertions and junk filling, which catches heap misuse early and
costs performance. Anything 5BSD publishes, meaning the combined update
repository and release media, uses production jemalloc instead. The mode is
decided when world is built, because `make packages` only packages an
existing world, so a world meant for publication is built with
`WITH_MALLOC_PRODUCTION=yes`:

```sh
make -j$(sysctl -n hw.ncpu) buildworld WITH_MALLOC_PRODUCTION=yes
```

Setting `WITH_MALLOC_PRODUCTION=yes` in src.conf(5) works too. The libc build
writes `malloc-production.stamp` into its object directory
(`${OBJTOP}/lib/libc`) only when the option is set, and removes it on every
debug build. `release/scripts/check-malloc-production.sh` enforces the rule
in three places:

- `make malloc-production-check` is a read-only check of the world in the
  object tree: the marker must be present, and the built `libc.so.7` must not
  contain jemalloc debug assertions. `make system-packages` runs it before
  packaging anything.
- `make publish-packages` checks the `libc.so.7` inside `5BSD-clibs` in
  `BASE_REPOSITORY` before it builds a complete generation or moves `latest`,
  so a base repository packaged from a debug world is never published.
- `release/Makefile` checks the world before it builds the media package
  repository or the legacy `base.txz`. `release/release.sh` builds its world
  with `WITH_MALLOC_PRODUCTION=yes` unless `RELEASE_MALLOC_PRODUCTION` is
  set to an empty value.

A refusal names the cause and the rebuild command. For a test publication
only, `ALLOW_DEBUG_MALLOC=yes` turns the refusal into a warning. Plain
`make packages` is not checked, because it only writes `latest-built`.

### Repository configuration

The standard output location already matches `/etc/pkg/5BSD.conf`:
`file:///usr/obj/usr/src/repo/${ABI}/latest`, named `5BSD-base`.
No repository override is needed for a standard `/usr/src` build. Use
`pkg update -f -r 5BSD-base` and `pkg upgrade -r 5BSD-base`; explicit `-r`
selects the entry even though it ships with `enabled: no`. Ordinary ports
operations therefore do not probe an absent build tree.

For objects built elsewhere, retain the same `MAKEOBJDIRPREFIX` and pass
`REPODIR=/usr/obj/usr/src/repo` to `make packages` to publish at the standard
location. This requires write access there but no world/kernel rebuild.
Alternatively, use `docs/pkg/5BSD.conf.sample` to override the URL.
`make packages` creates the base catalogue and updates `latest-built`
(`candidate-built` for a candidate run), not `latest`. After building a production-malloc world and the selected kernel,
`make system-packages`
packages base, builds matching hardware from the custom ports tree, and
publishes one complete generation. The native hardware stage uses unprivileged ports staging. It never installs
packages on the build host. Declared external build dependencies must be
prepared separately; unsupported prerequisites cause an explicit failure.

```sh
make -j$(sysctl -n hw.ncpu) buildworld WITH_MALLOC_PRODUCTION=yes
make -j$(sysctl -n hw.ncpu) buildkernel KERNCONF=GENERIC-NODEBUG
# Package as the normal build user.
make -j$(sysctl -n hw.ncpu) system-packages KERNCONF=GENERIC-NODEBUG \
    PORTSDIR=/usr/ports
```

`PORTSDIR` must contain the custom `https://github.com/5BSD/5BSD-ports.git`
checkout, not a second hardware ports collection. `HARDWARE_PORT_LIST` selects a list of ports within that tree;
it defaults to `release/tools/hardware-ports.<arch>` for the target
architecture. `DISTDIR` can
select an existing distfiles cache. Ports verifies fetched/cached distfiles.
All hardware compilation uses the available logical CPUs.

A target without hardware ports has a profile whose only entry is
`no-hardware-ports`; `release/tools/hardware-ports.aarch64` is one until arm64
hardware builds are added. The hardware stage then compiles nothing and needs
no ports checkout: it performs the same single-kernel and kernel-object checks,
seals the kernel package with its identity, and `publish-packages` publishes
the base packages with that kernel and no hardware packages. `publication.json`
records the scope as `complete base generation with kernel identity; no
hardware packages`. Only such a profile is accepted for a cross-built target,
for example:

```sh
make -j$(sysctl -n hw.ncpu) buildworld TARGET=arm64 TARGET_ARCH=aarch64 \
    WITH_MALLOC_PRODUCTION=yes
make -j$(sysctl -n hw.ncpu) buildkernel TARGET=arm64 TARGET_ARCH=aarch64 \
    KERNCONF=GENERIC-NODEBUG
make -j$(sysctl -n hw.ncpu) system-packages TARGET=arm64 TARGET_ARCH=aarch64 \
    KERNCONF=GENERIC-NODEBUG
```

A cross build names the repository after the target package ABI, read from the
target world in the object tree. Set `TARGET` and `TARGET_ARCH` together; one
without the other is refused. A profile that lists ports still requires a
target-native builder.

A profile is ASCII text with one entry per line and `#` comments. `build-bsd`
and the hardware stage read it by the same rules and refuse an empty profile,
an entry that is not a port origin, and `no-hardware-ports` given twice or
next to ports. `build-bsd` also passes the backend its plan reported as
`HARDWARE_BACKEND`, and the hardware stage refuses a profile that no longer
selects it.

A generation without hardware packages has nothing for `fwget` to install. On
a machine where a device selects a hardware package, hardware installation
fails instead of fetching a foreign module; a scripted installation on such a
machine needs `BSDINSTALL_SKIP_FIRMWARE`. Virtual machines without such
devices are unaffected.

If base packages already exist, avoid repackaging them:

```sh
make hardware-packages-check KERNCONF=GENERIC-NODEBUG \
    PORTSDIR=/usr/ports
make hardware-packages KERNCONF=GENERIC-NODEBUG \
    PORTSDIR=/usr/ports
make publish-packages
```

The check target is read-only and does not require root. Hardware builds use
world and source extracted from the completed base packages, plus matching
kernel objects from `KERNBUILDDIR`; later edits to the source checkout do not
silently change the packaged kernel source. Build work directories and per-port logs remain under the object/repository
tree for diagnosis; HARDWARE_WORKDIR selects a fresh work directory. `BASE_REPOSITORY` defaults to
`latest-built`; pin it to an explicit generation when running concurrent builds.
`HARDWARE_REPO` and `COMPLETE_REPOSITORY` default to that generation with
`.hardware` and `.complete` suffixes. Publication refuses existing outputs and
advances `latest` atomically only after verification. `HARDWARE_SIGNING_KEY`
optionally supplies the final repository signing key.

[Upgrading](upgrading.md). It publishes one complete base/hardware generation
and advances `latest` atomically; a failed build leaves the old update intact.

[Upgrading](upgrading.md) documents the BE checkpoint, package preview,
matching hardware collection, reboot and rollback. This chapter and that
workflow ship in the image under `/usr/share/doc/5bsd/operations/`.

## Release media

```sh
cd /usr/src/release
make obj
make memstick       # memstick.img (and mini-memstick)
make cdrom          # disc1.iso
make release        # real-release + vm-release + cloudware-release + oci-release
```

Every image is pkgbase-native. `release/Makefile` defaults `NODISTSETS=yes`
whenever pkgbase is in use, builds the world's repository with the same
`packages` target, and copies it onto the media as
`/usr/5bsd-packages/offline` together with
`release/scripts/5BSD-base-offline.conf`, so the installer never needs a
network for the base system. `release/scripts/pkgbase-stage.lua` selects the
packages, among them the kernel package: `5BSD-kernel-<name>` for the first
configuration in `KERNCONF`, or the only kernel in the repository when
`KERNCONF` is not set. The knobs:

| Variable | Meaning |
|---|---|
| `NOPKGBASE` | Put dist tarballs on the media instead of packages (the classic `installworld` path). |
| `NODISTSETS` | Omit dist sets and `MANIFEST`; defaults on with pkgbase. |
| `PKGBASE_PKG_PACKAGE`, `PKGBASE_PKG_SHA256` | A prebuilt target-architecture `pkg` package to embed instead of building it from `/usr/ports`; the checksum, name and ABI are verified. |
| `PKG_CMD` | Defaults to `/usr/local/sbin/pkg-static` when present. |
| `VOLUME_LABEL` | `5BSD_Install`; the media's `loader.conf` pins `vfs.root.mountfrom` to it. |

The installer environment written onto the media sets `capability_plane="NO"`
in `/boot/loader.conf` (the media has no installed-program ledger for a
service manager to run), `hostname="5bsd-installer"`, and an fstab from
`write_installer_fstab` in `release/scripts/tools.subr` that mounts tmpfs on
`/Capabilities/Run`, `/tmp` and `/var`. The ESP loader environment carries
`boot_policy=strict` so the EFI loader never falls into a boot pool already
on the machine. Write a memstick with `dd if=memstick.img of=/dev/daX bs=1m
status=progress`; for a VM prefer `disc1.iso`, or attach the memstick image
as a raw disk rather than a CD.

### VM and cloud images

`release/Makefile.vm` builds from packages (`release/tools/vmimage.subr`),
selects `5BSD-set-base`, `5BSD-set-kernels`, `5BSD-set-tests` and the
`5BSD-pkg-bootstrap` package so images can update themselves without the
ports `pkg`, and defaults `VMFS=zfs` with `VMFSLIST=zfs ufs`. Images get a
`zroot/usr/local` dataset, a serial console (`console="comconsole"`) so
`bhyve -l com1` can drive them, and `/etc/waspnest-build-id`. The cloud
profiles (ec2, gce, azure, oci, vagrant) draw from the `5BSD-base`
repository name, and there are Raspberry Pi profiles under `release/tools/`
that are experimental.

### Integrity baseline

`release/packages/base-integrity.sh create|check|veriexec <root> <manifest>`
records an mtree baseline of an installed root, checks a root against it,
or exports a veriexec manifest from it. It is unsigned and opt-in; see
[Verified Execution](../capability/veriexec.md) for what the kernel does
with the manifest.

## Tests

`make buildworld` builds the test suites when `MK_TESTS` is on, and they
ship as the `*-tests` packages collected in `5BSD-set-tests`. Which suites
run on a build host, which need a VM with the plane up, and which need a
plane-off boot is the subject of [Testing](../develop/testing.md); the
short version is that anything opening `/dev/mac_capability` directly needs
`capability_plane="NO"`.

## Continuous integration

The only workflow in the tree is `.github/workflows/handbook.yml`: on a push
to `main` that touches `docs/book/**` it installs mdBook 0.4.40, runs
`mdbook build docs/book`, and deploys the result to GitHub Pages. There is
no CI build of world, kernel or packages; the QEMU and bhyve gates described
in [Testing](../develop/testing.md) are run by hand.

## Status and limits

Everything above is committed. Known rough edges: src.conf(5) still prints
i386 and armv7 defaults that the 64-bit-only universe never uses; the
repository is unsigned unless you set `PKG_REPO_SIGNING_KEY`; and while
`make packages` cuts one `5BSD-kernel-<name>` package per configuration in
`KERNCONF` (`Makefile.inc1`, `create-kernel-packages`; `<name>` is the
configuration name in lower case with a hyphen for each underscore), a
repository with several kernels needs the kernel named: media that
`release/Makefile` assembles from the repository it builds take the first
word of `KERNCONF` (passed to `release/scripts/pkgbase-stage.lua`), and
`bsdinstall` takes `BSDINSTALL_KERNEL`. The installer has no menu to choose
a kernel.
