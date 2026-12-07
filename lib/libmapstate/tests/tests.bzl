# SPDX-License-Identifier: BSD-2-Clause
"""libmapstate test programs.

As lib/libmapstate/tests/Makefile: ATF C programs at WARNS 6, PIE, linked
against the installed shared libraries in Make's LIBADD order (atf-c,
mapstate, lmdb, then thr for the concurrency test).  cdb_test also compiles
the NetBSD cdb sources with libmapstate's tool-build shims, those sources
with -Wno-cast-align -Wno-unused-parameter as Make's CWARNFLAGS give them.
Installation only: the cases run in a guest, never as host actions.
"""
load("@rules_cc//cc:defs.bzl", "cc_binary", "cc_import", "cc_library")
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
}

def mapstate_tests():
    for name, library, headers in [
        ("atf", "//lib/atf/libatf-c:atf_c_shared", ["//contrib/atf:c_headers"]),
        ("mapstate", "//lib/libmapstate:mapstate_shared", ["//lib/libmapstate:headers"]),
        ("lmdb", "//lib/liblmdb:lmdb_shared", ["//contrib/lmdb:headers"]),
        ("thr", "//lib/libthr:thr_shared", []),
    ]:
        cc_import(name = name + "_interface", shared_library = library, deps = headers,
            target_compatible_with = _PLATFORM)
    cc_library(name = "cdb_test_objects", srcs = ["//contrib/netbsd-cdb:common/lib/libc/cdb/cdbr.c",
        "//contrib/netbsd-cdb:lib/libc/cdb/cdbw.c", "//contrib/netbsd-cdb:common/lib/libc/stdlib/mi_vector_hash.c"],
        deps = _CDB_INCLUDES, copts = libc_test_copts(6) + ["-Wno-cast-align", "-Wno-unused-parameter"],
        local_defines = _CDB_DEFINES, defines = ["PIC"], linkstatic = True, target_compatible_with = _PLATFORM)
    manifests = []
    for program, (sources, extra, libraries) in _PROGRAMS.items():
        deps = extra + [":" + library + "_interface" for library in libraries] + ["//lib/libc:shared_abi_interface"]
        bsd_link_sequence(name = program + "_link", deps = deps)
        cc_binary(name = program, srcs = sources, deps = [":" + program + "_link"],
            copts = libc_test_copts(6), defines = ["PIC"],
            local_defines = _CDB_DEFINES if program == "cdb_test" else [],
            linkopts = ["-pie", "-nodefaultlibs"], target_compatible_with = _PLATFORM)
        utility_installation(name = "install_" + program, program = program, manual = "", package = _PACKAGE,
            bindir = _DIRECTORY)
        manifests.append(":install_" + program)
    names = sorted(_PROGRAMS.keys())
    bsd_kyuafile(name = "kyuafile", suite = "FreeBSD", names = names, interfaces = {p: "atf" for p in names})
    bsd_install_file(name = "install_kyuafile", src = ":kyuafile", destination = _DIRECTORY + "/Kyuafile",
        owner = "root", group = "wheel", mode = "0444", install_tags = ["package=" + _PACKAGE])
    bsd_install_manifest(name = "install_extra", entries = [":install_kyuafile"],
        visibility = ["//lib/libmapstate:__pkg__", "//packages/mapstate-tests:__pkg__"])
