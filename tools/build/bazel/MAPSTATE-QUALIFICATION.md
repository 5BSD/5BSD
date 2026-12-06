# libmapstate, its tests and the cdb build (mapped-state library L1a, 2026-12-06)

## Graph

- `contrib/netbsd-cdb/BUILD.bazel` exports `cdbr.c`, `cdbw.c` and
  `mi_vector_hash.c` and declares `cdbw.h` and `cdbr.h` for
  `lib/libmapstate` only.  No cdb header or manual is installed, by Make or
  by Bazel.
- `lib/libmapstate/BUILD.bazel` declares:
  - `:cdb_shims`, the tool-build shims (`cdb/nbtool_config.h`,
    `cdb/namespace.h`);
  - `:cdb_objects`, the three cdb sources at WARNS 6 with
    `-Wno-cast-align -Wno-unused-parameter` (Make's
    `CWARNFLAGS.<source>`), `-DHAVE_NBTOOL_CONFIG_H=1`;
  - `:mapstate`, the six library sources at WARNS 6
    (`libc_test_copts(6)` without the program-only `-fPIE`),
    `-DHAVE_NBTOOL_CONFIG_H=1`, the same include set as Make's `CFLAGS`
    (`cdb/`, `contrib/netbsd-cdb/{include,sys/sys}`, `contrib/lmdb`),
    `bsd_small_pic` for the shared objects;
  - `:static_archive` (`libmapstate.a`: both groups);
  - `:mapstate_shared` (`libmapstate.so.1`, `Version.map` with
    `--no-undefined-version`, NEEDED libprivatelmdb, libmd and libthr);
  - `installation.bzl`: `/usr/include/mapstate.h`,
    `/usr/lib/libmapstate.{a,so.1}`, the `.so` link, the split debug file,
    `mapstate.3.gz` and its 38 hard links, tagged as Make tags them
    (`mapstate`, plus `dev` or `dbg`; the manual in `mapstate-dev`, or
    `mapstate-man` with split manuals);
  - `installation_archives`, keeping the mapstate and mapstate-tests claims
    in separate archives.
- `lib/libmapstate/tests/tests.bzl` declares the five ATF programs (PIE,
  WARNS 6, linked in Make's LIBADD order: atf-c, mapstate, lmdb, and thr
  for the concurrency test), `:cdb_test_objects` for the cdb sources
  `cdb_test` compiles itself, the Kyuafile and installation in
  `/usr/tests/lib/libmapstate`.  No case runs as a host action.
- `packages/mapstate` and `packages/mapstate-tests` build their archives
  from both libraries' manifests (liblmdb's and libmapstate's), with the
  families, layouts and manifests of L0; `mapstate` gains `man` among its
  subpackages, as Make's `SUBPACKAGES` does.
- Registration: `lib/BUILD.bazel` (`//lib/libmapstate:installation_archives`).
  The package families were registered by L0.
- `contrib/lmdb:headers` and `//lib/liblmdb:lmdb` are visible to
  `lib/libmapstate`.
- `Makefile.depend` files are added for lib/libmapstate and its tests.

## Evidence

All under `/usr/obj/5BSD-l1a-vm/bazel`.

- `sdk-r1`: a fresh SDK, prepared by maintained `libmd-plan.py --sdk-only`
  and `libmd-stage-tools.py` from `/usr/obj/usr/src/amd64.amd64` (L0's SDK
  no longer matched `/usr/src`).  The static execution tools are L0's
  (`sdk-tools.json`).
- `native-r5/receipt.json` (passed, at 85286392c1f; `native-r3` and
  `native-r4` at earlier commits): the format-5 build of
  `//lib/liblmdb:lmdb`, `:static_archive`, `//lib/libmapstate:cdb_objects`,
  `:mapstate`, `:static_archive` and
  `//lib/libmapstate/tests:cdb_test_objects`, regular and PIC.
- `parity-r1/`: compile flags and archive symbols against the Make build
  of the same commit (85286392c1f, objdir `/usr/obj/5BSD-l1a-obj`);
  `parity.py` and `aquery.sh` beside
  it reproduce them.
- Review 2 (7b7dede3ca1) changes only `mapstate.c` (one new static
  function), mapstate.3 and the tests: no source file, flag or build rule.
  The Make archive at 7b7dede3ca1 defines the same 79 globals as
  `parity-r1/make-archive-globals.txt`, so parity-r1 still stands.
- `native-r2/FAILED.json`: the selection of the shared object, the
  installation archives and both packages stops in configured-target
  analysis at `//lib/libc:shared_objects_archive` ("member_order must name
  every selected object identity exactly once"), as L0's did; with
  `--keep_going` it is the only error, so the libmapstate, test and
  package rules analyse up to their libc dependency.  This is not specific
  to libmapstate:
  `/home/koryheard/5bsd-issues/2026-12-05-bazel-libc-shared-objects-archive-member-order-stale.md`.

## Parity proven

- **Compile flags** (`parity-r1/compile-flags.json`): the 18 compile
  actions of the library (six libmapstate sources and three cdb sources,
  regular and PIC), Make's from `make -n` in `buildenv` with an empty
  objdir (`parity-r1/make-n.txt`, since parallel build logs interleave),
  Bazel's from `aquery` (`aquery.txt`).
  - Nothing is only in Make but Make's `-target` spelling; Bazel adds
    `--target=` (the same triple), `-fdebug-compilation-dir=.`,
    `-frandom-seed=` and `-resource-dir=`.
  - Equal: WARNS 6 and `-Werror`, the cdb sources' `-Wno-cast-align
    -Wno-unused-parameter`, `-DHAVE_NBTOOL_CONFIG_H=1`, `-fpic -DPIC` on
    PIC objects only, `-std=gnu17`, `-O2 -pipe`, `-g -gz=zlib`,
    `-fstack-protector-strong`, `-fno-common`.
  - Include paths are compared by the headers they resolve, not as flags:
    Make's `-I` of `lib/libmapstate/cdb`, `contrib/netbsd-cdb/include`,
    `contrib/netbsd-cdb/sys/sys` and `contrib/lmdb` against Bazel's
    `_virtual_includes` of the same headers; flag order differs (rules_cc
    puts copts after its defaults).
- **Archive symbols** (`parity-r1/*-globals.txt`): Make's `libmapstate.a`,
  Bazel's `:static_archive`, and Bazel's PIC objects define the same 79
  global symbols (the 37 public `mapstate_*` functions and the internal
  ones, all prefixed `_mapstate_` since review 1 L10), and the archives
  hold the same nine members in the same order (`*-archive-members.txt`).
- **Make's shared object** (`parity-r1/make-so-exports.txt`,
  `make-so-dynamic.txt`): SONAME `libmapstate.so.1`; NEEDED
  libprivatelmdb.so.1, libmd.so.7, libthr.so.3, libc.so.7; exactly the 37
  `mapstate_*` functions exported under the version node `MAPSTATE_1.0`,
  the cdb code and every internal symbol local.  Bazel's
  `:mapstate_shared` declares the same SONAME, dynamic dependencies and
  version script, but cannot be built (below).

## Open

- **Blocked by the libc graph:**
  - the SONAME, NEEDED vector and exported symbols of `:mapstate_shared`
    and the installed `libmapstate.so.1`;
  - the test programs' ELF contracts;
  - install-record parity (files, modes, owners, tags) and the 38 manual
    links;
  - Bazel-built package contents;
  - a guest run from Bazel-built packages.
- **Unaffected:** the Make pkgbase packages are qualified separately, by an
  install, kyua run and delete in a guest (the L1a handback).
- Make remains production/default.
