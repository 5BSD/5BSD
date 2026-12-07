# SPDX-License-Identifier: BSD-2-Clause
# What Make installs for libmapstate (lib/libmapstate/Makefile): the header,
# the archive, the shared object and its development link, the split debug
# file, and mapstate.3 with one link per documented function (MLINKS).
load("//tools/build/bazel:bsd_install.bzl", "bsd_install_file", "bsd_install_link", "bsd_install_manifest", "bsd_compress")
load("//tools/build/bazel:bsd_artifacts.bzl", "bsd_debug_split", "bsd_strip_binary")

MANUAL_LINKS = ["libmapstate"] + ["mapstate_" + f for f in [
    "open", "open_anon", "open_stored", "stored_verdict", "close", "sync", "errdetail", "table",
    "table_state", "table_count", "table_info", "features",
    "source_get", "source_set", "view_alloc", "view_begin", "view_end", "view_free",
    "view_generation", "get", "get_copy", "get_multi", "iter", "prefixes", "txn_begin", "put",
    "del", "clear", "txn_commit", "txn_abort", "frozen_begin", "frozen_add", "frozen_commit",
    "frozen_abort", "writer_start", "writer_post", "writer_drain", "writer_stop", "verify",
    "stats", "table_stats"]]

def library_installation(name):
    bsd_debug_split(name = name + "_debug", src = ":mapstate_shared",
        binary_name = name + "/libmapstate.so.1", debug_name = name + "/libmapstate.so.1.debug",
        objcopy = "@bsd_sdk//toolchain:bin/llvm-objcopy", objcopy_inputs = "@bsd_sdk//toolchain:objcopy_inputs")
    bsd_strip_binary(name = name + "_stripped", src = ":" + name + "_debug", output = name + "/stripped/libmapstate.so.1",
        strip = "@bsd_sdk//toolchain:bin/llvm-strip", strip_inputs = "@bsd_sdk//toolchain:strip_inputs")
    native.filegroup(name = name + "_symbols", srcs = [":" + name + "_debug"], output_group = "debug_files")
    man_tags = select({"//tools/build/bazel/config:split_manpages_enabled": ["package=mapstate-man"],
        "//conditions:default": ["package=mapstate-dev"]})
    files = [
        ("mapstate.h", "/usr/include/mapstate.h", ["package=mapstate", "dev"], False),
        (":static_archive", "/usr/lib/libmapstate.a", ["package=mapstate", "dev"], False),
        (":" + name + "_stripped", "/usr/lib/libmapstate.so.1", ["package=mapstate"], False),
        (":" + name + "_symbols", "/usr/lib/debug/usr/lib/libmapstate.so.1.debug", ["package=mapstate", "dbg"], False),
    ]
    bsd_compress(name = name + "_manual", src = "mapstate.3",
        output = name + "/mapstate.3.gz", arguments = ["-cn"], compressor = "@bsd_sdk//toolchain:extra_gzip",
        redirect = "@bsd_sdk//toolchain:stdout_redirect", runtime = ["@bsd_sdk//toolchain:extra_gzip_runtime"])
    files.append((":" + name + "_manual", "/usr/share/man/man3/mapstate.3.gz", man_tags, True))
    entries = []
    for source, destination, tags, is_manual in files:
        target = name + "_file_" + destination.replace("/", "_")
        bsd_install_file(manual = is_manual, name = target, src = source, destination = destination,
            owner = "root", group = "wheel", mode = "0444", install_tags = tags)
        entries.append(":" + target)
    bsd_install_link(name = name + "_link", destination = "/usr/lib/libmapstate.so", target = "libmapstate.so.1",
        kind = "symlink", owner = "root", group = "wheel", mode = "0755", install_tags = ["package=mapstate", "dev"])
    for alias in MANUAL_LINKS:
        target = name + "_manual_" + alias
        bsd_install_link(manual = True, name = target, destination = "/usr/share/man/man3/" + alias + ".3.gz",
            target = "/usr/share/man/man3/mapstate.3.gz", kind = "hardlink",
            owner = "root", group = "wheel", mode = "0444", install_tags = man_tags)
        entries.append(":" + target)
    bsd_install_manifest(name = name, entries = entries + [":" + name + "_link"], visibility = ["//visibility:public"])
