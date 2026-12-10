# SPDX-License-Identifier: BSD-2-Clause
"""libmapstate test programs.

As lib/libmapstate/tests/Makefile: ATF C programs at WARNS 6, PIE, linked
against the installed shared libraries in Make's LIBADD order (atf-c,
mapstate, lmdb, then thr for the concurrency and soak tests).  cdb_test also
compiles the NetBSD cdb sources with libmapstate's tool-build shims, those
sources with -Wno-cast-align -Wno-unused-parameter as Make's CWARNFLAGS give
them.  The crash tests compile the fault-injection shim (mapstate_fi.c) in;
libmapstate_fi.so is the same shim built to be preloaded (-DFI_PRELOAD).
mapstate_golden makes the golden stores (not in the Kyuafile); the golden
files are installed in files/.  Each program's compile is its own
"<program>_compile" target, so it qualifies apart from the link.
Installation only: the cases run in a guest, never as host actions.
"""
load("@rules_cc//cc:defs.bzl", "cc_binary", "cc_import", "cc_library", "cc_shared_library")
load("//tools/build/bazel:bsd_link_sequence.bzl", "bsd_link_sequence")
load("//tools/build/bazel:bsd_install.bzl", "bsd_install_file", "bsd_install_manifest", "bsd_kyuafile")
load("//tools/build/bazel:bsd_utility_installation.bzl", "utility_installation")
load("//lib/libc:test_policy.bzl", "libc_test_copts")

_PLATFORM = ["@platforms//os:freebsd"] + select({
    "@platforms//cpu:x86_64": [], "@platforms//cpu:aarch64": [],
    "//conditions:default": ["@platforms//:incompatible"],
})
_DIRECTORY = "/usr/tests/lib/libmapstate"
_PACKAGE = "mapstate-tests"
_CDB_DEFINES = ["HAVE_NBTOOL_CONFIG_H=1"]
_CDB_INCLUDES = ["//lib/libmapstate:cdb_shims", "//contrib/netbsd-cdb:cdbw_header",
    "//contrib/netbsd-cdb:cdbr_header"]
# program: (sources, extra deps, Make LIBADD order)
_PROGRAMS = {
    "mapstate_basic_test": (["mapstate_basic_test.c", "mapstate_test.h"], [], ["atf", "mapstate", "lmdb"]),
    "mapstate_capsicum_test": (["mapstate_capsicum_test.c", "mapstate_test.h"], [], ["atf", "mapstate", "lmdb"]),
    "mapstate_concurrency_test": (["mapstate_concurrency_test.c", "mapstate_test.h"], [],
        ["atf", "mapstate", "lmdb", "thr"]),
    "mapstate_ladder_test": (["mapstate_ladder_test.c", "mapstate_test.h"], [], ["atf", "mapstate", "lmdb"]),
    "cdb_test": (["cdb_test.c"], [":cdb_test_objects"] + _CDB_INCLUDES, ["atf", "mapstate", "lmdb"]),
    # Slice L1c (design 13.3-13.8).
    "mapstate_crash_test": (["mapstate_crash_test.c", "mapstate_fi.c", "mapstate_fi.h", "mapstate_work.h",
        "mapstate_test.h"], [], ["atf", "mapstate", "lmdb"]),
    "mapstate_crashstate_test": (["mapstate_crashstate_test.c", "mapstate_fi.c", "mapstate_fi.h",
        "mapstate_work.h", "mapstate_test.h"], [], ["atf", "mapstate", "lmdb"]),
    "mapstate_kill_test": (["mapstate_kill_test.c", "mapstate_test.h"], [], ["atf", "mapstate", "lmdb"]),
    "mapstate_fuzz_test": (["mapstate_fuzz_test.c", "mapstate_work.h", "mapstate_test.h"], [],
        ["atf", "mapstate", "lmdb"]),
    "mapstate_model_test": (["mapstate_model_test.c", "mapstate_test.h"], [], ["atf", "mapstate", "lmdb"]),
    "mapstate_compat_test": (["mapstate_compat_test.c", "mapstate_golden.h", "mapstate_test.h"], [],
        ["atf", "mapstate", "lmdb"]),
    "mapstate_zinject_test": (["mapstate_zinject_test.c", "mapstate_test.h"], [], ["atf", "mapstate", "lmdb"]),
    "mapstate_soak_test": (["mapstate_soak_test.c", "mapstate_test.h"], [], ["atf", "mapstate", "lmdb", "thr"]),
    # Slice T0 (design 13.3): g_vcache, through libgeom's gctl.
    "mapstate_vcache_test": (["mapstate_vcache_test.c", "mapstate_vcache.h", "mapstate_work.h", "mapstate_test.h"],
        [], ["atf", "mapstate", "lmdb", "geom"]),
}
# Helper programs installed beside the tests, not in the Kyuafile.
_HELPERS = {
    "mapstate_golden": (["mapstate_golden.c", "mapstate_golden.h", "mapstate_test.h"], [],
        ["atf", "mapstate", "lmdb"]),
}
_GOLDEN = ["l1-full.data.mdb", "l1-full.epoch", "l1-full.dump", "l1-feat.data.mdb", "l1-feat.epoch",
    "l1-feat.dump"]

def mapstate_tests():
    for name, library, headers in [
        ("atf", "//lib/atf/libatf-c:atf_c_shared", ["//contrib/atf:c_headers"]),
        ("mapstate", "//lib/libmapstate:mapstate_shared", ["//lib/libmapstate:headers"]),
        ("lmdb", "//lib/liblmdb:lmdb_shared", ["//contrib/lmdb:headers"]),
        ("thr", "//lib/libthr:thr_shared", []),
        ("geom", "//lib/libgeom:geom_shared", ["//lib/libgeom:headers"]),
    ]:
        cc_import(name = name + "_interface", shared_library = library, deps = headers,
            target_compatible_with = _PLATFORM)
    cc_library(name = "cdb_test_objects", srcs = ["//contrib/netbsd-cdb:common/lib/libc/cdb/cdbr.c",
        "//contrib/netbsd-cdb:lib/libc/cdb/cdbw.c", "//contrib/netbsd-cdb:common/lib/libc/stdlib/mi_vector_hash.c"],
        deps = _CDB_INCLUDES, copts = libc_test_copts(6) + ["-Wno-cast-align", "-Wno-unused-parameter"],
        local_defines = _CDB_DEFINES, defines = ["PIC"], linkstatic = True, target_compatible_with = _PLATFORM)
    manifests = []
    for program, (sources, extra, libraries) in (_PROGRAMS | _HELPERS).items():
        headers = [":" + library + "_interface" for library in libraries]
        cc_library(name = program + "_compile", srcs = sources, deps = extra + headers,
            copts = libc_test_copts(6), defines = ["PIC"],
            local_defines = _CDB_DEFINES if program == "cdb_test" else [], linkstatic = True,
            target_compatible_with = _PLATFORM)
        bsd_link_sequence(name = program + "_link", deps = headers + ["//lib/libc:shared_abi_interface"])
        cc_binary(name = program, deps = [":" + program + "_compile", ":" + program + "_link"],
            linkopts = ["-pie", "-nodefaultlibs"], target_compatible_with = _PLATFORM)
        utility_installation(name = "install_" + program, program = program, manual = "", package = _PACKAGE,
            bindir = _DIRECTORY)
        manifests.append(":install_" + program)
    # libmapstate_fi.so (libmapstate_fi/Makefile): the shim, to be preloaded.
    # A shared object: WARNS 6 without the program-only -fPIE.
    cc_library(name = "fi_objects", srcs = ["mapstate_fi.c", "mapstate_fi.h"],
        copts = [flag for flag in libc_test_copts(6) if flag != "-fPIE"],
        local_defines = ["FI_PRELOAD"], features = ["bsd_small_pic"], linkstatic = True,
        target_compatible_with = _PLATFORM)
    cc_shared_library(name = "fi_shared", deps = [":fi_objects"], shared_lib_name = "libmapstate_fi.so",
        user_link_flags = ["-Wl,--fatal-warnings,--warn-shared-textrel"], target_compatible_with = _PLATFORM)
    bsd_install_file(name = "install_fi_shared", src = ":fi_shared", destination = _DIRECTORY + "/libmapstate_fi.so",
        owner = "root", group = "wheel", mode = "0444", install_tags = ["package=" + _PACKAGE])
    for f in _GOLDEN:
        bsd_install_file(name = "install_golden_" + f.replace(".", "_").replace("-", "_"), src = "files/" + f,
            destination = _DIRECTORY + "/files/" + f, owner = "root", group = "wheel", mode = "0444",
            install_tags = ["package=" + _PACKAGE])
    names = sorted(_PROGRAMS.keys())
    # san/ as the Makefile's runtime guard admits it: every _PLATFORM CPU
    # (x86_64, aarch64) has the ASAN and UBSAN runtimes.
    bsd_kyuafile(name = "kyuafile", suite = "FreeBSD", names = names, interfaces = {p: "atf" for p in names},
        subdirectories = ["san"])
    bsd_install_file(name = "install_kyuafile", src = ":kyuafile", destination = _DIRECTORY + "/Kyuafile",
        owner = "root", group = "wheel", mode = "0444", install_tags = ["package=" + _PACKAGE])
    bsd_install_manifest(name = "install_extra", entries = [":install_kyuafile", ":install_fi_shared"] + [
        ":install_golden_" + f.replace(".", "_").replace("-", "_") for f in _GOLDEN],
        visibility = ["//lib/libmapstate:__pkg__", "//packages/mapstate-tests:__pkg__"])
