# SPDX-License-Identifier: BSD-2-Clause
"""Explicit ARM64/RISC-V GENERIC tied module consumers of the kernel ABI."""
load("@rules_cc//cc:defs.bzl", "cc_library")
load(":kernel_common.bzl", "KERNEL_WARNING_FLAGS", "KERNEL_DEBUG_FLAGS")
load(":kernel_module_artifacts.bzl", "kernel_module_artifacts")
load(":kernel_source_paths.bzl", "module_source_path_maps", "module_identity_prefix_maps")
load(":bsd_ctf.bzl", "bsd_ctf_library")

_ARCH = {
    "arm64": struct(cpu = "aarch64", emulation = "aarch64elf",
        copts = ["-mgeneral-regs-only", "-ffixed-x18", "-mbranch-protection=standard", "-mno-outline-atomics",
            "-mstack-protector-guard=sysreg", "-mstack-protector-guard-reg=sp_el0", "-mstack-protector-guard-offset=0"],
        headers = ["//sys/arm/include:kernel_headers"],
        linkopts = ["--fix-cortex-a53-843419", "--no-relax", "-zbti-report=error"]),
    "riscv": struct(cpu = "riscv64", emulation = "elf64lriscv",
        copts = ["-march=rv64imafdch_zifencei_svinval", "-mabi=lp64", "-mcmodel=medium", "-mno-relax"],
        headers = [], linkopts = []),
}

def cross_generic_module_objects(arch, srcs, textual_hdrs = [], deps = [], name = "generic_module", copts = [], header_overrides = [], warning_flags = None, preinclude_headers = [], local_defines = [], additional_compiler_inputs = [], source_identity = None, general_regs_only = True, features = [], convert_ctf = True):
    if type(convert_ctf) != "bool":
        fail("convert_ctf must be a bool")
    policy = _ARCH[arch]
    name = arch + "_" + name
    # Preserve forced compatibility headers before the ordinary opt_global.h input.
    textual_hdrs = preinclude_headers + textual_hdrs
    preinclude_flags = [flag for header in preinclude_headers for flag in ["-include", "$(execpath " + header + ")"]]
    # Compatibility overlays precede ordinary headers without duplicating them.
    headers = ["//sys/" + arch + "/conf:generic_global_headers", "//sys/" + arch + "/include:kernel_headers",
        "//sys/kern:" + arch + "_generic_offset_header", "//sys/kern:vnode_headers",
        "//sys/sys:kernel_headers", "//sys/bsm:kernel_headers"] + policy.headers
    cc_library(name = name + "_objects", srcs = srcs, textual_hdrs = textual_hdrs,
        additional_compiler_inputs = textual_hdrs + additional_compiler_inputs,
        deps = header_overrides + [header for header in headers if header not in header_overrides] + deps,
        copts = preinclude_flags + ["-ffreestanding", "-fno-strict-aliasing", "-fno-common", "-include", "opt_global.h", "-fPIC",
            "-fno-omit-frame-pointer", "-mno-omit-leaf-frame-pointer", "-fwrapv", "-fstack-protector-strong", "-std=gnu17",
            "-fmacro-prefix-map=sys/=/usr/src/sys/", "-fdebug-prefix-map=sys/=/usr/src/sys/"] +
            [flag for flag in policy.copts if general_regs_only or flag != "-mgeneral-regs-only"] +
            (KERNEL_WARNING_FLAGS if warning_flags == None else warning_flags) + KERNEL_DEBUG_FLAGS +
            module_identity_prefix_maps(source_identity) +
            [mapping for source in srcs + textual_hdrs for mapping in module_source_path_maps(source, source_identity)] + copts,
        local_defines = ["_KERNEL", "KLD_MODULE", "KLD_TIED", "HAVE_KERNEL_OPTION_HEADERS", "__printf__=__freebsd_kprintf__"] + local_defines,
        features = features,
        target_compatible_with = ["@platforms//os:freebsd", "@platforms//cpu:" + policy.cpu,
            "//tools/build/bazel/kernel_toolchain:kernel"])
    bsd_ctf_library(name = name + "_ctf", library = ":" + name + "_objects",
        converter = "//cddl/usr.bin/ctfconvert:ctfconvert", preserve_debug = True,
        ctf_label_setting = "//tools/build/bazel/config:kernel_ctf_label",
        enabled = select({"//tools/build/bazel/config:kernel_ctf_enabled": True, "//conditions:default": False}) if convert_ctf else False,
        runtime = ["//cddl/lib/libspl:spl_shared", "//lib/libdwarf:dwarf_shared", "//lib/libelf:elf_shared", "//lib/libz:z_shared",
            "@bsd_sdk//toolchain:execution-runtime/lib/libc.so.7", "@bsd_sdk//toolchain:execution-runtime/lib/libsys.so.7"])
    native.filegroup(name = name + "_object_files", srcs = [":" + name + "_ctf"], output_group = "regular_objects",
        visibility = ["//visibility:public"])

def cross_generic_module(arch, module, objects, exports = [], export_all = False, package = "kernel", object_order = [], aliases = [], ctf_object_paths = [], install_directory = ""):
    policy = _ARCH[arch]
    kernel_module_artifacts(module = module, objects = objects, emulation = policy.emulation,
        shared = True, prefix = arch + "_", linkopts = policy.linkopts,
        exports = exports, export_all = export_all, package = package, object_order = object_order, aliases = aliases, ctf_object_paths = ctf_object_paths,
        linker_inputs = ["//tools/build/bazel/kernel_toolchain:link_inputs"], install_directory = install_directory)
