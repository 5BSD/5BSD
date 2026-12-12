# SPDX-License-Identifier: BSD-2-Clause
"""Keep kernel-only package inputs under the matching kernel toolchain."""
load(":bsd_install_archive.bzl", "BsdInstallArchiveSetInfo")
load(":bsd_pkg_family.bzl", "BsdPackageFamilySetInfo")

def _kernel_platform_impl(settings, attr):
    return {"//command_line_option:platforms": "//tools/build/bazel/kernel_toolchain:" + attr.architecture}

_kernel_platform = transition(
    implementation = _kernel_platform_impl,
    inputs = [],
    outputs = ["//command_line_option:platforms"],
)

def _boundary_impl(ctx):
    if len(ctx.attr.src) != 1:
        fail("kernel package boundary requires exactly one transitioned target")
    target = ctx.attr.src[0]
    result = [DefaultInfo(files = target[DefaultInfo].files)]
    if BsdInstallArchiveSetInfo in target:
        result.append(target[BsdInstallArchiveSetInfo])
    if BsdPackageFamilySetInfo in target:
        result.append(target[BsdPackageFamilySetInfo])
    if OutputGroupInfo in target:
        result.append(target[OutputGroupInfo])
    return result

_boundary = rule(
    implementation = _boundary_impl,
    attrs = {
        "src": attr.label(mandatory = True, cfg = _kernel_platform),
        "architecture": attr.string(mandatory = True, values = ["amd64", "arm64", "riscv64"]),
        "_allowlist_function_transition": attr.label(
            default = "@bazel_tools//tools/allowlists/function_transition_allowlist"),
    },
)

def bsd_kernel_package_boundary(name, src, architecture, **kwargs):
    _boundary(name = name, src = src, architecture = architecture, **kwargs)
