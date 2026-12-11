# SPDX-License-Identifier: BSD-2-Clause
"""Bundle the selected kernel binary with config-generated KERNBUILDDIR inputs."""

def _impl(ctx):
    tree_files = ctx.attr.config_tree[DefaultInfo].files.to_list()
    kernel_files = ctx.attr.kernel[DefaultInfo].files.to_list()
    if len(tree_files) != 1 or not tree_files[0].is_directory:
        fail("kernel build tree requires exactly one config-generated directory artifact")
    if len(kernel_files) != 1 or kernel_files[0].is_directory:
        fail("kernel build tree requires exactly one GENERIC kernel binary")
    archive = ctx.actions.declare_file(ctx.label.name + ".tar")
    args = ctx.actions.args()
    args.add(ctx.file._runner.path)
    args.add("create")
    args.add("--arch", ctx.attr.architecture)
    args.add(tree_files[0].path)
    args.add(kernel_files[0].path)
    args.add(archive.path)
    ctx.actions.run(
        executable = ctx.attr.python[DefaultInfo].files_to_run,
        arguments = [args],
        inputs = [tree_files[0], kernel_files[0], ctx.file._runner,
                  ctx.file.python_home] + ctx.files.runtime,
        outputs = [archive],
        env = {"PYTHONHOME": ctx.file.python_home.dirname,
               "PYTHONNOUSERSITE": "1", "LC_ALL": "C"},
        use_default_shell_env = False,
        mnemonic = "BSDKernelBuildTree",
    )
    return [DefaultInfo(files = depset([archive]))]

bsd_kernel_build_tree = rule(implementation = _impl, attrs = {
    "config_tree": attr.label(mandatory = True),
    "kernel": attr.label(mandatory = True),
    "architecture": attr.string(mandatory = True,
                                 values = ["amd64", "aarch64"]),
    "python": attr.label(executable = True, allow_single_file = True,
                         cfg = "exec", mandatory = True),
    "python_home": attr.label(allow_single_file = True, cfg = "exec", mandatory = True),
    "runtime": attr.label_list(allow_files = True, cfg = "exec"),
    "_runner": attr.label(allow_single_file = True,
                          default = Label(":kernel_build_tree.py")),
})
