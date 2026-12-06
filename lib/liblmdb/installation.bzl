# SPDX-License-Identifier: BSD-2-Clause
# What Make installs for the PRIVATELIB lmdb (lib/liblmdb/Makefile): archive,
# shared object and its development link, separate debug file and the
# OpenLDAP licence (FILESGROUPS).  No header is installed.
load("//tools/build/bazel:bsd_install.bzl", "bsd_install_file", "bsd_install_link", "bsd_install_manifest")
load("//tools/build/bazel:bsd_artifacts.bzl", "bsd_debug_split", "bsd_strip_binary")

LICENSES = [
    ("//contrib/lmdb:LICENSE", "/usr/share/licenses/lmdb/LICENSE"),
    ("//contrib/lmdb:COPYRIGHT", "/usr/share/licenses/lmdb/COPYRIGHT"),
]

def library_installation(name):
    bsd_debug_split(name = name + "_debug", src = ":lmdb_shared",
        binary_name = name + "/libprivatelmdb.so.1", debug_name = name + "/libprivatelmdb.so.1.debug",
        objcopy = "@bsd_sdk//toolchain:bin/llvm-objcopy", objcopy_inputs = "@bsd_sdk//toolchain:objcopy_inputs")
    bsd_strip_binary(name = name + "_stripped", src = ":" + name + "_debug", output = name + "/stripped/libprivatelmdb.so.1",
        strip = "@bsd_sdk//toolchain:bin/llvm-strip", strip_inputs = "@bsd_sdk//toolchain:strip_inputs")
    native.filegroup(name = name + "_symbols", srcs = [":" + name + "_debug"], output_group = "debug_files")
    files = [
        (":static_archive", "/usr/lib/libprivatelmdb.a", ["package=mapstate", "dev"]),
        (":" + name + "_stripped", "/usr/lib/libprivatelmdb.so.1", ["package=mapstate"]),
        (":" + name + "_symbols", "/usr/lib/debug/usr/lib/libprivatelmdb.so.1.debug", ["package=mapstate", "dbg"]),
    ]
    files += [(source, destination, ["package=mapstate"]) for source, destination in LICENSES]
    entries = []
    for source, destination, tags in files:
        target = name + "_file_" + destination.replace("/", "_")
        bsd_install_file(name = target, src = source, destination = destination,
            owner = "root", group = "wheel", mode = "0444", install_tags = tags)
        entries.append(":" + target)
    bsd_install_link(name = name + "_link", destination = "/usr/lib/libprivatelmdb.so", target = "libprivatelmdb.so.1",
        kind = "symlink", owner = "root", group = "wheel", mode = "0755", install_tags = ["package=mapstate", "dev"])
    bsd_install_manifest(name = name, entries = entries + [":" + name + "_link"], visibility = ["//visibility:public"])
