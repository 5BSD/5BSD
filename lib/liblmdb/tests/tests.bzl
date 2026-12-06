# SPDX-License-Identifier: BSD-2-Clause
"""libprivatelmdb test programs, LMDB's own mtest programs and the shell test.

As lib/liblmdb/tests/Makefile: ATF C programs at WARNS 6, the lmdb_verify
helper at WARNS 6, contrib/lmdb/mtest*.c at WARNS 2, all PIE programs linked
against the installed shared libraries in Make's LIBADD order.  Installation
only: the cases run in a guest, never as host actions.
"""
load("@rules_cc//cc:defs.bzl", "cc_binary", "cc_import")
load("//tools/build/bazel:bsd_link_sequence.bzl", "bsd_link_sequence")
load("//tools/build/bazel:bsd_install.bzl", "bsd_install_file", "bsd_install_manifest", "bsd_kyuafile")
load("//tools/build/bazel:bsd_artifacts.bzl", "bsd_script_wrapper")
load("//tools/build/bazel:bsd_utility_installation.bzl", "utility_installation")
load("//lib/libc:test_policy.bzl", "libc_test_copts")

_PLATFORM = ["@platforms//os:freebsd"] + select({
    "@platforms//cpu:x86_64": [], "@platforms//cpu:aarch64": [],
    "//conditions:default": ["@platforms//:incompatible"],
})
_DIRECTORY = "/usr/tests/lib/liblmdb"
_PACKAGE = "mapstate-tests"
# program: (sources, WARNS, Make LIBADD order)
_PROGRAMS = {
    "lmdb_open_test": (["lmdb_open_test.c", "lmdb_test.h"], 6, ["atf", "lmdb", "thr"]),
    "lmdb_verify_test": (["lmdb_verify_test.c", "lmdb_test.h"], 6, ["atf", "lmdb"]),
    "lmdb_verify": (["lmdb_verify.c"], 6, ["lmdb"]),
    "mtest": (["//contrib/lmdb:mtest.c"], 2, ["lmdb"]),
    "mtest2": (["//contrib/lmdb:mtest2.c"], 2, ["lmdb"]),
    "mtest3": (["//contrib/lmdb:mtest3.c"], 2, ["lmdb"]),
    "mtest4": (["//contrib/lmdb:mtest4.c"], 2, ["lmdb"]),
    "mtest5": (["//contrib/lmdb:mtest5.c"], 2, ["lmdb"]),
}
_ATF = ["lmdb_open_test", "lmdb_upstream_test", "lmdb_verify_test"]

def lmdb_tests():
    for name, library, headers in [
        ("atf", "//lib/atf/libatf-c:atf_c_shared", ["//contrib/atf:c_headers"]),
        ("lmdb", "//lib/liblmdb:lmdb_shared", ["//contrib/lmdb:headers"]),
        ("thr", "//lib/libthr:thr_shared", []),
    ]:
        cc_import(name = name + "_interface", shared_library = library, deps = headers,
            target_compatible_with = _PLATFORM)
    manifests = []
    for program, (sources, warns, libraries) in _PROGRAMS.items():
        deps = [":" + library + "_interface" for library in libraries] + ["//lib/libc:shared_abi_interface"]
        bsd_link_sequence(name = program + "_link", deps = deps)
        cc_binary(name = program, srcs = sources, deps = [":" + program + "_link"],
            copts = libc_test_copts(warns), defines = ["PIC"], linkopts = ["-pie", "-nodefaultlibs"],
            target_compatible_with = _PLATFORM)
        utility_installation(name = "install_" + program, program = program, manual = "", package = _PACKAGE,
            bindir = _DIRECTORY)
        manifests.append(":install_" + program)
    bsd_script_wrapper(name = "lmdb_upstream_test", body = "lmdb_upstream_test.sh", interpreter = "/usr/libexec/atf-sh",
        cat = "@bsd_sdk//toolchain:cat", cat_runtime = ["@bsd_sdk//toolchain:cat_runtime"],
        redirect = "@bsd_sdk//toolchain:stdout_redirect")
    bsd_install_file(name = "install_shell", src = ":lmdb_upstream_test", destination = _DIRECTORY + "/lmdb_upstream_test",
        owner = "root", group = "wheel", mode = "0555", install_tags = ["package=" + _PACKAGE])
    bsd_kyuafile(name = "kyuafile", suite = "FreeBSD", names = _ATF, interfaces = {p: "atf" for p in _ATF})
    bsd_install_file(name = "install_kyuafile", src = ":kyuafile", destination = _DIRECTORY + "/Kyuafile",
        owner = "root", group = "wheel", mode = "0444", install_tags = ["package=" + _PACKAGE])
    bsd_install_manifest(name = "install_extra", entries = [":install_shell", ":install_kyuafile"],
        visibility = ["//lib/liblmdb:__pkg__", "//packages/mapstate-tests:__pkg__"])
