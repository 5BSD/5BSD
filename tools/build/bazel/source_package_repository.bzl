# SPDX-License-Identifier: BSD-2-Clause
"""Repository inputs for source packages, tied to build-bsd provenance."""

def _source_packages_impl(ctx):
    receipt = ctx.getenv("BSD_SOURCE_RECEIPT")
    python = ctx.getenv("BSD_PYTHON")
    if not receipt or not python:
        fail("BSD_SOURCE_RECEIPT and BSD_PYTHON are required for source package inputs")
    source = ctx.path(ctx.attr.source_marker).dirname
    helper = ctx.path(ctx.attr.provenance_helper)
    output = ctx.path("inputs")
    # Hashing and archiving the complete tracked source tree exceeds the
    # repository_ctx.execute default timeout on a loaded build host.
    result = ctx.execute([python, helper, "source-packages", "--receipt", receipt,
        "--source", source, "--output", output], timeout = 3600, quiet = False)
    if result.return_code != 0:
        fail("source package inventory failed: " + result.stderr)
    ctx.file("BUILD.bazel", "exports_files([\"inputs/src.tar\", \"inputs/src.json\", \"inputs/src-sys.tar\", \"inputs/src-sys.json\"])\n")

source_package_repository = repository_rule(
    implementation = _source_packages_impl,
    attrs = {
        "source_marker": attr.label(mandatory = True, allow_single_file = True),
        "provenance_helper": attr.label(mandatory = True, allow_single_file = True),
    },
    environ = ["BSD_SOURCE_RECEIPT", "BSD_PYTHON"],
    local = True,
)
