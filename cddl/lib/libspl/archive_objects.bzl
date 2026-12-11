# SPDX-License-Identifier: BSD-2-Clause
load("//tools/build/bazel:native_cc.bzl", "bsd_cc_library")
load("@rules_cc//cc/common:cc_info.bzl", "CcInfo")

def spl_archive_objects(name, srcs):
    """Expose an ordered SPL source slice for archive-only object selection."""
    bsd_cc_library(name = name, srcs = srcs,
        hdrs = ["//sys/modules/zfs:zfs_config.h"],
        deps = ["//lib/libthr:thr"],
        implementation_deps = ["//sys/contrib/openzfs:spl_headers", "//cddl/compat/opensolaris/include:headers", "//sys/contrib/openzfs:spl_private_headers"],
        local_defines = ["IN_BASE", "HAVE_ISSETUGID"],
        copts = ["-std=c99", "-include", "sys/contrib/openzfs/include/os/freebsd/spl/sys/ccompile.h",
            "-include", "sys/modules/zfs/zfs_config.h"],
        linkstatic = True,
        target_compatible_with = ["@platforms//os:freebsd"] + select({
            "@platforms//cpu:x86_64": [],
            "@platforms//cpu:aarch64": [],
            "//conditions:default": ["@platforms//:incompatible"],
        }))

def _spl_archive_impl(ctx):
    members = []
    for group_index, group in enumerate(ctx.attr.groups):
        if OutputGroupInfo not in group:
            fail("SPL archive group has no object variants: " + str(group.label))
        output_group = "pic_objects" if ctx.attr.pic else "regular_objects"
        objects = getattr(group[OutputGroupInfo], output_group, None)
        if objects == None:
            fail("SPL archive group has no requested object variant: " + str(group.label))
        for object_index, obj in enumerate(objects.to_list()):
            member = obj.basename
            if ctx.attr.pic:
                if not member.endswith(".pic.o"):
                    fail("unexpected SPL PIC object name: " + member)
                member = member[:-len(".pic.o")] + ".pico"
            elif not member.endswith(".o"):
                fail("unexpected SPL regular object name: " + member)
            alias = ctx.actions.declare_file(ctx.label.name + "/members/%d/%d/%s" % (group_index, object_index, member))
            ctx.actions.symlink(output = alias, target_file = obj)
            members.append(alias)
    if not members:
        fail("SPL archive requires objects")
    archive = ctx.actions.declare_file("lib" + ctx.label.name + (".pic.a" if ctx.attr.pic else ".a"))
    ctx.actions.run(executable = ctx.executable.archiver,
        arguments = ["-crsD", archive.path] + [member.path for member in members],
        inputs = depset(members), tools = [ctx.attr.archiver[DefaultInfo].files_to_run],
        outputs = [archive], env = {"LC_ALL": "C"}, use_default_shell_env = False,
        mnemonic = "BSDSPLArchive")
    return [DefaultInfo(files = depset([archive]))]

bsd_spl_archive = rule(implementation = _spl_archive_impl, attrs = {
    "groups": attr.label_list(providers = [CcInfo], mandatory = True),
    "pic": attr.bool(default = False),
    "archiver": attr.label(default = Label("@bsd_sdk//toolchain:bin/llvm-ar"), executable = True, cfg = "exec", allow_files = True),
})
