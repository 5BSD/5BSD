# SPDX-License-Identifier: BSD-2-Clause
"""Copy one declared file to a stable artifact name."""

def _copy(ctx):
    out = ctx.actions.declare_file(ctx.attr.output)
    ctx.actions.run(
        executable = ctx.executable.python,
        arguments = ["-B", "-c", "import sys; open(sys.argv[2], \"wb\").write(open(sys.argv[1], \"rb\").read())", ctx.file.src.path, out.path],
        inputs = [ctx.file.src, ctx.file.python_home] + ctx.files.runtime,
        outputs = [out],
        env = {"PYTHONHOME": ctx.file.python_home.dirname, "PYTHONNOUSERSITE": "1"},
        use_default_shell_env = False,
        mnemonic = "BSDNamedFile",
    )
    return [DefaultInfo(files = depset([out]))]

bsd_named_file = rule(implementation = _copy, attrs = {
    "src": attr.label(allow_single_file = True, mandatory = True),
    "output": attr.string(mandatory = True),
    "python": attr.label(executable = True, allow_single_file = True, cfg = "exec", mandatory = True),
    "python_home": attr.label(allow_single_file = True, cfg = "exec", mandatory = True),
    "runtime": attr.label_list(allow_files = True, cfg = "exec"),
})
