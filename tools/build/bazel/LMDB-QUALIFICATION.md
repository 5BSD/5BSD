# libprivatelmdb and its tests (mapped-state library L0, 2026-12-05)

## Graph

- `contrib/lmdb/BUILD.bazel` exports the LMDB sources, the mtest programs and
  the licence files, and declares the private headers.
- `lib/liblmdb/BUILD.bazel` declares:
  - `:lmdb`, built from mdb.c and midl.c with lib/liblmdb/Makefile's WARNS 2
    flags (`libc_test_copts(2)` without the program-only `-fPIE`);
  - `-DMDB_USE_POSIX_MUTEX=1 -DMDB_USE_ROBUST=1`;
  - `bsd_small_pic` for the shared objects (`-fpic -DPIC`);
  - `:static_archive`;
  - `:lmdb_shared` (`libprivatelmdb.so.1`, NEEDED libthr);
  - `installation.bzl`, which installs `/usr/lib/libprivatelmdb.{a,so.1}`,
    the `.so` link, the split debug file and
    `/usr/share/licenses/lmdb/{LICENSE,COPYRIGHT}`, tagged as Make tags
    them (mapstate, plus dev or dbg);
  - `installation_archives`, which keeps the mapstate and mapstate-tests
    claims in separate archives (`bsd_library_installation_archives`).
- `lib/liblmdb/tests/tests.bzl` declares the three ATF programs, the helper
  and LMDB's mtest..mtest5:
  - PIE programs at Make's WARNS (6, or 2 for mtest);
  - linked in Make's LIBADD order: atf-c, lmdb, thr;
  - installed in `/usr/tests/lib/liblmdb` (package mapstate-tests), with the
    atf-sh wrapper of `lmdb_upstream_test` and the Kyuafile.
  - No case runs as a host action: the tests run in guests only.
- `packages/mapstate` and `packages/mapstate-tests` declare the families,
  layouts, manifests, `bsd_pkg_create` and the `mapstate_dependency`.
  - Licences: OPENLDAP and BSD2CLAUSE, logic multi.
  - Sets: minimal and tests.
- Registration: `lib/BUILD.bazel` (`//lib/liblmdb:installation_archives`) and
  `packages/BUILD.bazel` (both families).
- `Makefile.depend` files are added for lib/liblmdb and its tests.

## Evidence

All under `/usr/obj/5BSD-lmdb-l0-vm/bazel`.

- `sdk-r1`: a fresh SDK, prepared by maintained `libmd-plan.py --sdk-only`
  and `libmd-stage-tools.py` from `/usr/obj/usr/src/amd64.amd64`.
- `static-tools-r1`: the static execution tools, built by
  `static-execution-tools.py`.
- `native-r3/receipt.json` (passed): the format-5 build of `//lib/liblmdb:lmdb`
  and `:static_archive`, with the regular and PIC archives captured.
- `parity-r1/compile-flags.json`: the four compile actions (`mdb`/`midl`,
  regular and PIC), from aquery, against the Make world log.
  - The flag sets are equal: WARNS 2, both MDB_USE_* defines, no
    MDB_RPAGE_CACHE define (lmdb.h's default), `-fpic -DPIC` on PIC objects,
    `-std=gnu17`, `-g -gz=zlib`.
  - Bazel adds `--target=` (Make spells it `-target`) and
    `-fdebug-compilation-dir=.`.
  - Flag order differs: rules_cc puts copts after its defaults.
- `parity-r1/*-globals.txt` and `make-so-exports.txt`: Bazel's PIC archive
  and Make's libprivatelmdb.a define the same 90 global symbols. That
  includes the 5BSD-local `mdb_env_openat`, `mdb_env_openfd`,
  `mdb_env_verify_fd`, `mdb_env_read_fd` and `mdb_env_node_overhead`.
  Make's libprivatelmdb.so.1 exports those plus `_init`/`_fini`.
- `native-r2/FAILED.json`: the full selection (shared object, tests,
  archives, packages) stops in `//lib/libc:shared_objects_archive`, whose
  member order is stale after the Bazel freeze. This is not specific to
  liblmdb; see
  `/home/koryheard/5bsd-issues/2026-12-05-bazel-libc-shared-objects-archive-member-order-stale.md`.

## Open

- **Blocked by the libc graph:**
  - the SONAME and NEEDED vector of `:lmdb_shared` and the installed
    `.so.1`;
  - test program ELF contracts;
  - install-record parity (files, modes, owners, tags);
  - Bazel-built package contents;
  - the guest run from Bazel-built packages.
- **Unaffected:** the Make pkgbase packages are qualified separately, by an
  install, kyua run and delete in a guest (the L0 handback).
- Make remains production/default.
