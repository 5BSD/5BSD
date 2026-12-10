# SPDX-License-Identifier: BSD-2-Clause
"""Apply the ARM64 kernel Makefile mapping-symbol removal step."""

def _impl(ctx):
    output = ctx.actions.declare_file(ctx.attr.output)
    ctx.actions.run(
        executable = ctx.attr.objcopy[DefaultInfo].files_to_run,
        arguments = ["--wildcard", "--strip-symbol=$[adtx]*", ctx.file.src.path, output.path],
        inputs = [ctx.file.src], tools = ctx.files.objcopy_inputs, outputs = [output],
        env = {"LC_ALL": "C"}, use_default_shell_env = False, mnemonic = "BSDArm64MappingStrip",
    )
    return [DefaultInfo(files = depset([output]))]

bsd_arm64_mapping_strip = rule(implementation = _impl, attrs = {
    "src": attr.label(allow_single_file = True, mandatory = True),
    "output": attr.string(mandatory = True),
    "objcopy": attr.label(executable = True, allow_single_file = True, cfg = "exec", mandatory = True),
    "objcopy_inputs": attr.label_list(allow_files = True, cfg = "exec"),
})
