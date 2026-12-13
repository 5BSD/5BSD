# libmapstate, mapstatectl, their tests and the cdb build (mapped-state library L1a and L1b, 2026-12-06)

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
    `mapstate.3.gz` and its 42 hard links (38 in L1a; L1b adds
    `mapstate_open_stored`, `mapstate_stored_verdict`,
    `mapstate_table_count`, `mapstate_table_info`), tagged as Make tags them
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

## L1b: mapstatectl (lib/mapstate-l1b, 226f06da3f3; review 1 at d990aa67265)

- **Graph.** `usr.sbin/mapstatectl/BUILD.bazel`: `:objects` compiles
  `mapstatectl.c` as Make compiles a PIE program (WARNS 6 with `-fPIE`,
  `-DPIC`); `:mapstatectl` links it against the shared libmapstate and the
  libc ABI interface; `install_manifest` installs `/usr/sbin/mapstatectl`
  and `mapstatectl.8` in package `mapstate`, registered in
  `usr.sbin/BUILD.bazel` and `packages/mapstate`.
  `usr.sbin/mapstatectl/tests/BUILD.bazel`: `:objects` and
  `mapstatectl_test` (atf-c, mapstate, lmdb, as Make's LIBADD) with
  `//lib/libmapstate/tests:test_header`, its Kyuafile, installed in
  `/usr/tests/usr.sbin/mapstatectl` as part of `mapstate-tests`
  (`packages/mapstate-tests`).  `contrib/lmdb:headers` is visible to the
  test package.  `Makefile.depend` files are added for both directories.
- **Evidence** (under `/usr/obj/5BSD-l1b-vm/bazel`): a fresh SDK
  (`sdk-r1`, as L1a's, from `/usr/obj/usr/src/amd64.amd64`);
  `native-l1b-r2/receipt.json` passed at 226f06da3f3 for
  `//lib/liblmdb:lmdb`, `//lib/libmapstate:{cdb_objects,mapstate,static_archive}`,
  `//usr.sbin/mapstatectl:objects` and `//usr.sbin/mapstatectl/tests:objects`
  (`native-l1b-r1` at 1d019eb0233, before `-DPIC`); `parity-r1/` against
  Make at the same source (604bf905088 differs from 226f06da3f3 only in
  the BUILD files), `parity.py` and `aquery.sh` beside it.
- **Compile flags** (`parity-r1/compile-flags.json`, 22 actions): the 18
  library actions as in L1a (nothing but Make's `-target` spelling only in
  Make).  The program and its test: Make's one `.pieo` compile against
  Bazel's object; equal but for Make's `-fpie`, which its own later
  `-fPIE` overrides (Bazel has `-fPIE`), and the `-target` spelling.
- **Archive symbols**: Make's `libmapstate.a`, Bazel's `:static_archive`
  and PIC objects define the same 82 globals (79 in L1a, plus
  `mapstate_open_stored`, `mapstate_table_count`, `mapstate_table_info`),
  all `mapstate_*` or `_mapstate_*`; the same nine members in the same
  order.  Make's `libmapstate.so.1` exports the 40 `mapstate_*` functions
  under `MAPSTATE_1.0`; its NEEDED vector is unchanged.  Make's
  `mapstatectl` NEEDs libmapstate.so.1 and libc.so.7.
- **After review 1** (d990aa67265: `mapstate_stored_verdict`, identifier
  table names; no source file, flag or rule changed):
  `native-l1b-r3/receipt.json` passed at d990aa67265; `parity-r2/` has
  Make's symbols from the pkgbase build of that commit and Bazel's from
  `native-l1b-r3`.  Make's `libmapstate.a`, Bazel's `:static_archive` and
  PIC objects define the same 83 globals (plus
  `mapstate_stored_verdict`), the same nine members in the same order;
  Make's `libmapstate.so.1` exports 41 `mapstate_*` functions under
  `MAPSTATE_1.0` with the same NEEDED vector.  The compile flags of
  `parity-r1` stand (the BUILD files and their copts are unchanged).
- **Blocked as in L1a** (the libc graph): the links of `:mapstatectl` and
  `mapstatectl_test`, their ELF contracts, install-record parity and
  Bazel-built packages.  The Make packages are qualified by the guest
  pkgbase proof (`/usr/obj/5BSD-l1b-vm/PKG2-ON`, `pkg-evidence-guest-2.txt`
  and `pkg-evidence-make-packages-B.txt` at 604bf905088; `PKG3-ON` and
  `pkg-evidence-make-packages.txt` at d990aa67265).

## L1c: crash injection, fuzzing, model, soak, golden stores (lib/mapstate-l1c, 314641b2363)

- **Graph.** `lib/libmapstate/tests/tests.bzl` compiles each ATF program
  as `<program>_compile` (its object, PIE as Make) and links it as
  before; the crash and crash-state programs also compile
  `mapstate_fi.c` (the in-process fault injector).  `:fi_objects` and
  `:fi_shared` build `libmapstate_fi.so` (`libmapstate_fi/Makefile`:
  `-DFI_PRELOAD`, WARNS 6 without the program-only `-fPIE`, PIC), installed
  with the golden stores (`files/l1-{full,feat}.*`) and `mapstate_golden`
  in `/usr/tests/lib/libmapstate` as part of `mapstate-tests`.
  `test_header` carries `mapstate_fi.h`.  `tools/test/mapstate-fuzz` (the
  libFuzzer harness) is Make-only and on demand: it is not part of world,
  any package or the Bazel graph.
- **Evidence** (under `/usr/obj/5BSD-l1c-vm/bazel`): a fresh SDK
  (`sdk-r1`); `native-l1c-r1/receipt.json` passed at dd11c799495 and
  `native-l1c-r2/receipt.json` at 314641b2363, 19 targets: the library,
  `:cdb_objects`, `:static_archive`, the mapstatectl objects and those of
  its tests, `:fi_objects` and the twelve `_compile` targets.
  `aquery-l1c.sh`, `aquery-l1c.txt`, `parity-l1c.py` and `parity-l1c/`
  reproduce the comparison.
- **Compile flags** (`parity-l1c/compile-flags.json`, 52 Bazel compile
  actions against `make -n` of lib/libmapstate, its tests,
  tests/libmapstate_fi, usr.sbin/mapstatectl and its tests in `buildenv`
  with an empty objdir, `parity-l1c/make-n.txt`):
  - the library and cdb objects: as L1a (only Make's `-target` spelling;
    Bazel adds `--target=`, `-fdebug-compilation-dir=.`, `-frandom-seed=`,
    `-resource-dir=`);
  - each program source (the eleven ATF programs of the query,
    `mapstate_golden`, mapstatectl and its test, and `mapstate_fi.c` in
    the crash programs): Make's one `.pieo` against Bazel's regular and
    PIC objects, equal but for Make's `-fpie` (overridden by its later
    `-fPIE`), Bazel's `-fPIC` on the unused PIC variant, and the spellings
    above;
  - the shim: Make's `.pico` and Bazel's `:fi_objects` PIC object are
    equal but for the spellings above.  The parity run found Bazel adding
    `-fPIE` to the shim; 314641b2363 removes it.  Bazel's regular
    `:fi_objects` object has no Make counterpart (Make builds the shim
    PIC only) and no consumer.
  - Make-only rows: `cdb_test` and `mapstate_capsicum_test` (and the cdb
    sources `cdb_test` compiles itself), qualified in L1a and not in this
    query.
- **Archive symbols**: the library source is unchanged since c53cb5352b1
  (the stage of the H run and its pkgbase build).  Make's `libmapstate.a`
  (`parity/make-archive-globals.txt`), Bazel's `:static_archive` and the
  PIC objects (`parity-l1c/bazel-*-globals.txt`) define the same 83
  globals, the same nine members in the same order.  Make's
  `libmapstate.so.1` exports the 41 `mapstate_*` functions under
  `MAPSTATE_1.0` (`parity/make-so-exports.txt`).
- **Blocked as in L1a and L1b** (the libc graph): the links of the test
  programs, `mapstate_golden` and `:fi_shared`, their ELF contracts,
  install-record parity and Bazel-built packages.  The Make packages are
  qualified by the guest pkgbase proof (`/usr/obj/5BSD-l1c-vm/PKGH-ON`,
  `pkg-evidence-guest-H.txt`, `pkg-evidence-make-packages.txt`).

- **After review 1** (rebased on dev 2532a4cca24; tip b6fb4211dd9): the
  sanitized tiers lib/libmapstate/tests/san (`:mapstate_fuzz_test_compile`)
  and usr.sbin/mapstatectl/tests/san (`:mapstatectl_compile`,
  `:mapstatectl_test_compile`, a cc_binary each, installed with their
  Kyuafiles in mapstate-tests; the parent Kyuafiles include `san`).  They
  compile the library, LMDB and cdb sources (exported to them) at WARNS 2
  with `-fsanitize=address,undefined -fno-sanitize-recover=all
  -fno-omit-frame-pointer`, as the san Makefiles do; the sanitized test
  passes `-DCTL="..."` and `-DCTL_SANITIZED` through copts.
  `native-l1c-r3/receipt.json` passed at b6fb4211dd9 with 22 targets.
  `parity-l1c-r3/` (`aquery-l1c-r3.sh`, `parity-l1c.py` with a "san"
  owner): 106 Bazel compile actions against `make -n` of the seven
  directories; every pair differs only in the spellings above (Make's
  `-fpie` and `-target`; Bazel's `--target=`, `-fdebug-compilation-dir`,
  `-frandom-seed`, `-resource-dir`, and `-fPIC` on the unused PIC
  variant).  The make-only rows are L1a's programs, as before.  The
  sanitized links need the sanitizer runtimes and the libc graph:
  blocked as the other links are.

- **After the first review-1 runs** (tip 44ceb16841e: UBSAN without
  alignment, mi_vector_hash's local fix, mapstatectl's sanitizer sandbox
  call): a fresh SDK (`sdk-r2`; sdk-r1's inputs had moved with
  /usr/src); `native-l1c-r4/receipt.json` passed, 22 targets;
  `parity-l1c-r4/` against `make -n` at the same commit: 106 compile
  actions, the same differences as `parity-l1c-r3`, the san objects with
  `-fno-sanitize=alignment` on both sides.  Make's `libmapstate.a` (the
  pkgbase build of 44ceb16841e) and Bazel's `:static_archive` define the
  same 83 globals in the same nine members; `libmapstate.so.1` exports
  41 `mapstate_*` functions.

- **At the review-1 hand-back tip** (d676963a92f: the sanitized
  mapstatectl compiled with `-Dcap_ioctls_get=san_cap_ioctls_get`, the
  san Makefile and BUILD files alike): a fresh SDK (`sdk-r3`; sdk-r2's
  inputs had moved); `native-l1c-r5/receipt.json` passed, 22 targets;
  `parity-l1c-r5/` against `make -n` at the same commit: 106 compile
  actions, the same spelling-only differences, the two sanitized tiers
  compared separately (`parity-l1c.py` owners "san-lib" and "san-ctl",
  each with one Make variant).  The library sources are unchanged since
  44ceb16841e, so `parity-l1c-r4`'s archive symbols stand.

## T0: g_vcache and the power-loss tests (test/vcache-t0, 6eaea2f0941)

Evidence under `/usr/obj/5BSD-t0-vm` (run dirs keep `results/`,
`serial.log`, `.out` and `.host`; removals in `REMOVED.txt`).

- **Kernels.** GENERIC and GENERIC-TEST are each built by their own
  KERNCONF in their own kernel objdir; the `GEOM_VCACHE_TEST` marker is
  in GENERIC-TEST only. GENERIC has nothing new, so it was not relinked
  (its version string stays at 7216bc54c432).
- **Make/Bazel.** `bazel/native-t0-r2/receipt.json` passed, 23 targets at
  e3c93f54e01, on a fresh SDK. `bazel/parity-t0/` against `make -n` at
  454e0338917: 108 compile actions, the L1c spelling-only differences;
  no Makefile, BUILD or tests.bzl file changed after it. The
  `mapstate_vcache_test` program needs libgeom (`LIBADD geom`, the
  `//lib/libgeom:geom_shared` interface).
- **Packages.** PKGA-ON (454e0338917): install, kyua run and delete of
  the Make pkgbase packages in a guest, VM_CLEAN. `mapstate-tests` gains
  one program; no other file set changed.
- **Guests at the tip** (pass F; TZ5-ON ZFS root, TU5-ON UFS; GENERIC-TEST;
  `lib/libmapstate`, `usr.sbin/mapstatectl`):
  - every `mapstate_vcache_test` class case passes on both;
  - `ufs_durable_commits_lost_without_flush` (H1) holds;
  - `ufs_cut_reorder_never_served_stale` passes;
  - TZ5-ON: `zfs_durable_survives_cut_drop`, `..._cut_reorder` and
    `mapstatectl_test:load_power_loss_zfs` pass, so the in-guest ZFS
    teardown (rearm, `zpool clear`, export) works;
  - `ufs_passthrough_keeps_durable` fails on both ("batch 0 of 3"): UFS
    `fdatasync(2)` under soft updates does not make a file's extension
    durable (issue `2026-12-12-ufs-fdatasync-soft-updates-extension-not-durable.md`,
    diagnostic runs DX-ON, DY-ON, DZ-ON);
  - TU5-ON `san/mapstatectl_test:load_parser_mutations` ran out 300 s,
    as in most L1c runs (issue
    `2026-12-12-mapstatectl-san-load-parser-mutations-300s-timeout.md`).
- **Red proofs** (ZFS root, `lib/libmapstate`):
  - RK3-ON, `proof/vcache-t0-red-k3` (a cut lands every record; a full
    cache evicts the newest): fails `vcache_cut_drop`,
    `vcache_full_writes_back_oldest`, `vcache_cut_reorder_seeded` and
    `ufs_durable_commits_lost_without_flush`;
  - RJ4-ON, `proof/vcache-t0-red-j4` (a flush writes nothing;
    passthrough ignored): fails `vcache_write_back_and_flush`,
    `vcache_passthrough`, `vcache_cut_drop` and both `zfs_durable_*`
    cases, which now fail instead of hanging the guest.
- **build-bsd.** `build-bsd.c` is unchanged: it reads the ledger row.
  TS2-ON and TS3-ON (GENERIC-TEST, `usr.sbin/bsd-build` with
  `SRC_IMAGE`, TS3 also `PORTS_IMAGE`) pass `test_options_test`
  (`config_sweep`, `ledger_tree`), `kernel_test_option_test` and
  `mandatory_option_test` apart from run-out bounds under host load. The
  other failures are the guest's: no `pkg-static` (the three `*_plan`
  cases, on the dev source too, TD-ON) and Python subprocess timeouts at
  host load 75 (`configuration_composition`, `ucl_policy_normalization`,
  which pass in TD-ON at a lower load).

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
