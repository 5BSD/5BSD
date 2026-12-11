# SPDX-License-Identifier: BSD-2-Clause
load(":source_identity.bzl", "source_files")
load(":bsd_dtrace.bzl", "BSDDTraceInfo", "dtrace_rewrite")
load(":bsd_fidl.bzl", "BSDFidlBindingsInfo")
load("@rules_cc//cc/common:cc_common.bzl", "cc_common")
load("@rules_cc//cc:action_names.bzl", "ACTION_NAMES")
load("@rules_cc//cc:defs.bzl", "cc_library")
load("@rules_cc//cc/common:cc_info.bzl", "CcInfo")
load("@rules_cc//cc:find_cc_toolchain.bzl", "find_cc_toolchain", "use_cc_toolchain")

def _source_alias(ctx):
    output = ctx.outputs.output
    ctx.actions.symlink(output = output, target_file = ctx.file.source)
    return [DefaultInfo(files = depset([output]))]

bsd_source_alias = rule(
    implementation = _source_alias,
    attrs = {
        "source": attr.label(allow_single_file = [".c", ".cc", ".cpp", ".cxx", ".C", ".S", ".asm"], mandatory = True),
        "output": attr.output(mandatory = True),
    },
)

BSDStaticSourceInfo = provider(fields = ["source", "flags"])

def _static_source(ctx):
    output = ctx.actions.declare_file(ctx.attr.output)
    ctx.actions.symlink(output = output, target_file = ctx.file.source)
    return [DefaultInfo(files = depset([output])),
            BSDStaticSourceInfo(source = output, flags = ctx.attr.copts)]

bsd_static_source = rule(
    implementation = _static_source,
    attrs = {
        "source": attr.label(allow_single_file = [".c", ".cc", ".cpp", ".cxx", ".C"], mandatory = True),
        "output": attr.string(mandatory = True),
        "copts": attr.string_list(),
    },
)

def _library(ctx):
    toolchain = find_cc_toolchain(ctx)
    features = cc_common.configure_features(ctx = ctx, cc_toolchain = toolchain,
        requested_features = ctx.features, unsupported_features = ctx.disabled_features)
    if not cc_common.is_enabled(feature_configuration = features, feature_name = "supports_pic"):
        fail("BSD library requires a toolchain with PIC support")
    # Compile exactly the configured variants, preserving the regular archive
    # even when Bazel optimization mode would otherwise suppress it.
    providers = [dep[BSDDTraceInfo] for dep in ctx.attr.dtrace_providers]
    if len(providers) > 1:
        fail("multiple DTrace providers require composition qualification")
    if providers and not ctx.attr.dtrace_copy_runner:
        fail("DTrace requires an execution-platform copy runner")
    provider_headers = [spec.header for spec in providers]
    bindings = [dep[BSDFidlBindingsInfo] for dep in ctx.attr.fidl_bindings]
    generated_sources = [source for binding in bindings for source in binding.sources]
    generated_headers = [header for binding in bindings for header in binding.headers] + ctx.files.generated_headers
    generated_roots = [binding.include_root for binding in bindings] + depset([header.dirname for header in ctx.files.generated_headers]).to_list()
    # cc_library source groups can list private headers in srcs. Keep them
    # available to these compilations without exporting them to consumers.
    source_extensions = ["c", "cc", "cpp", "cxx", "C", "S", "asm"]
    header_extensions = ["h", "hh", "hpp", "hxx", "inc"]
    compile_srcs = [source for source in ctx.files.srcs if source.extension in source_extensions]
    source_headers = [source for source in ctx.files.srcs if source.extension in header_extensions]
    unsupported = [source.path for source in ctx.files.srcs if source.extension not in source_extensions + header_extensions]
    if unsupported:
        fail("unsupported bsd_library srcs: " + str(unsupported))
    # Share the library's public context once. Implementation-only inputs stay
    # private to their source actions and must not propagate to consumers.
    public_context = cc_common.create_compilation_context(
        headers = depset(ctx.files.hdrs + provider_headers + generated_headers),
        includes = depset(ctx.attr.includes + [header.dirname for header in provider_headers] + generated_roots),
        defines = depset(ctx.attr.defines),
    )
    private_context = cc_common.create_compilation_context(headers = depset(ctx.files.private_hdrs + source_headers))
    compile_contexts = [public_context, private_context] + [dep[CcInfo].compilation_context for dep in ctx.attr.deps + ctx.attr.implementation_deps]

    if not ctx.attr.variants or ctx.attr.variants[0] != "regular" or len(ctx.attr.variants) != len(depset(ctx.attr.variants).to_list()):
        fail("unique library variants starting with regular required")
    for variant in ctx.attr.variants:
        if variant not in ["regular", "pic", "pie", "nossp_pic"]:
            fail("unsupported library variant: " + variant)
    if ctx.attr.archive_member_order and sorted(ctx.attr.archive_member_order.keys()) != sorted(ctx.attr.variants):
        fail("archive order inventory must cover every configured variant")
    static = [dep[BSDStaticSourceInfo] for dep in ctx.attr.static_sources]
    static_flags = {spec.source.path: spec.flags for spec in static}
    static_sources = [spec.source for spec in static]
    if len(static_flags) != len(static_sources):
        fail("duplicate static-only source")
    configured_sources = source_files(compile_srcs, ctx.attr.source_keys, "library source")
    source_keys = {file.path: key for key, file in configured_sources.items()}
    if ctx.attr.source_variants:
        if sorted(ctx.attr.source_variants.keys()) != sorted(configured_sources.keys()):
            fail("source variant inventory differs from declared sources")
        for path, selected in ctx.attr.source_variants.items():
            if not selected or len(selected) != len(depset(selected).to_list()):
                fail("nonempty unique source variants required: " + path)
            if any([variant not in ctx.attr.variants for variant in selected]):
                fail("source selects an unconfigured variant: " + path)
    textual = source_files(ctx.files.textual_inputs, ctx.attr.textual_keys, "textual input")
    objects_by_variant = {variant: [] for variant in ctx.attr.variants}
    static_archive_objects = []
    for index, source in enumerate(compile_srcs + generated_sources + static_sources):
        source_key = source_keys[source.path] if source.path in source_keys else source.short_path
        cxx = source.extension in ["cc", "cpp", "cxx", "C"]
        # FreeBSD's base CFLAGS for these Makefile groups include these two
        # options; retain them when the same source list is compiled here.
        flags = ["-pipe", "-fno-common"] + (ctx.attr.cxxopts if cxx else ctx.attr.copts) + ctx.attr.per_file_flags.get(source.basename, []) + ["-D" + define for define in ctx.attr.local_defines]
        if source.extension == "S":
            flags += ctx.attr.assembly_flags
        source_textual = []
        for path in ctx.attr.source_textual_inputs.get(source_key, []):
            if path not in textual:
                fail("missing declared textual input: " + path)
            source_textual.append(textual[path])
        source_variants = ["regular"] if source in static_sources else ctx.attr.source_variants.get(source_key, ctx.attr.variants)
        for variant in source_variants:
            pic = variant in ["pic", "nossp_pic"]
            variant_flags = ctx.attr.cxx_variant_flags if cxx else ctx.attr.variant_flags
            key = source_key + "|" + variant
            if source not in static_sources and source.path in source_keys and ctx.attr.source_variant_flags and key not in ctx.attr.source_variant_flags:
                fail("missing effective source/variant flags: " + key)
            if variant == "nossp_pic" and key not in ctx.attr.source_variant_flags:
                fail("NOSSP requires explicit effective source flags: " + key)
            effective_flags = static_flags[source.path] if source in static_sources else ctx.attr.source_variant_flags.get(key, variant_flags.get(variant, []) + flags)
            _context, compiled = cc_common.compile(
                actions = ctx.actions, feature_configuration = features,
                cc_toolchain = toolchain, srcs = [source], private_hdrs = source_textual + ctx.files.private_hdrs,
                user_compile_flags = [
                    ctx.expand_make_variables("copts", ctx.expand_location(flag,
                        targets = {str(target.label): target for target in ctx.attr.srcs + ctx.attr.hdrs + ctx.attr.private_hdrs + ctx.attr.implementation_deps + ctx.attr.deps}.values()), {})
                    for flag in effective_flags
                ],
                compilation_contexts = compile_contexts,
                disallow_pic_outputs = not pic, disallow_nopic_outputs = pic,
                name = ctx.label.name + "_" + variant + "_" + (str(index) + "_" if source in generated_sources else "") + source.basename.replace(".", "_"),
            )
            compiled_objects = compiled.pic_objects if pic else compiled.objects
            expected = ctx.attr.archive_object_names.get(key)
            if expected:
                if "/" in expected or expected in [".", ".."] or len(compiled_objects) != 1:
                    fail("one configured archive member basename required")
                original = compiled_objects[0]
                if original.basename != expected:
                    renamed = ctx.actions.declare_file(ctx.label.name + "/archive-members/" + variant + "/" + expected)
                    ctx.actions.symlink(output = renamed, target_file = original)
                    compiled_objects = [renamed]
            if source in static_sources:
                static_archive_objects.extend(compiled_objects)
            else:
                objects_by_variant[variant].extend(compiled_objects)
    archives = {}
    suffixes = {"regular": ".a", "pic": ".pic.a", "pie": "_pie.a", "nossp_pic": "_nossp_pic.a"}
    for variant in ctx.attr.variants:
        objects = objects_by_variant[variant]
        if not objects and not (variant == "regular" and static_archive_objects and not providers):
            fail("library variant has no ordinary objects: " + variant)
        for index, spec in enumerate(providers):
            rewritten, provider_object = dtrace_rewrite(ctx.actions, spec, objects,
                ctx.attr.dtrace_copy_runner[DefaultInfo].files_to_run,
                ctx.label.name + "_dtrace/" + variant + "/" + str(index),
                ctx.attr.dtrace_object_names.get(variant, spec.source.basename[:-2] + ".o"))
            objects = rewritten + [provider_object]
        # Make passes OBJS (not STATICOBJS) to DTrace and adds STATICOBJS
        # separately to the regular archive after the rewritten objects.
        if variant == "regular":
            objects += static_archive_objects
        if ctx.attr.archive_member_order:
            order = ctx.attr.archive_member_order[variant]
            members = {obj.basename: obj for obj in objects}
            if len(members) != len(objects) or len(order) != len(depset(order).to_list()):
                fail("duplicate archive member requires explicit support: " + variant)
            if sorted(order) != sorted(members.keys()):
                fail("archive members differ from configured inventory: " + variant)
            objects = [members[name] for name in order]
        objects_by_variant[variant] = objects
        suffix = suffixes[variant]
        basename = (ctx.attr.archive_basename or "lib" + ctx.label.name) + suffix
        if not basename.startswith("lib") or not basename.endswith(".a"):
            fail("native archive requires the configured lib*.a naming policy")
        # Let the public C++ API own the action and selected toolchain inputs.
        # A caller-supplied SDK filegroup can name a different archiver when this
        # library is built in the execution configuration of a composite SDK.
        # Each maintained variant already supplies its complete object list
        # and filename. Disable automatic PIC sibling creation for this archive
        # action only; compilation keeps the original per-variant PIC policy.
        archive_features = cc_common.configure_features(ctx = ctx, cc_toolchain = toolchain,
            requested_features = ctx.features, unsupported_features = ctx.disabled_features + ["supports_pic"])
        _, archive_outputs = cc_common.create_linking_context_from_compilation_outputs(
            actions = ctx.actions, name = basename[3:-2],
            feature_configuration = archive_features, cc_toolchain = toolchain,
            compilation_outputs = cc_common.create_compilation_outputs(objects = depset(objects)),
            disallow_dynamic_library = True)
        archive = archive_outputs.library_to_link.static_library
        if archive == None or archive.basename != basename:
            fail("configured archive naming differs from maintained policy: " + basename)
        variables = cc_common.create_link_variables(cc_toolchain = toolchain,
            feature_configuration = features, output_file = archive.path,
            is_using_linker = False, must_keep_debug = True)
        command = cc_common.get_memory_inefficient_command_line(
            feature_configuration = features, action_name = ACTION_NAMES.cpp_link_static_library,
            variables = variables)
        # Preserve the maintained configured archiver policy; object order is
        # passed through the public compilation-output provider above.
        if ctx.attr.arflags != ["-crsD"] or command != ["rcsD", archive.path]:
            fail("unsupported archive policy: maintained %s, configured %s" % (ctx.attr.arflags, command))
        archives[variant] = archive
    library = cc_common.create_library_to_link(actions = ctx.actions,
        feature_configuration = features, cc_toolchain = toolchain,
        static_library = archives["regular"], pic_static_library = archives.get("pic"))
    linking = cc_common.create_linking_context(linker_inputs = depset([
        cc_common.create_linker_input(owner = ctx.label, libraries = depset([library])),
    ]))
    return [DefaultInfo(files = depset([archives["regular"]])),
            cc_common.merge_cc_infos(cc_infos = [CcInfo(compilation_context = public_context, linking_context = linking)] + [dep[CcInfo] for dep in ctx.attr.deps]),
            OutputGroupInfo(nossp_pic_archive = depset([archives["nossp_pic"]] if "nossp_pic" in archives else []),
                            nossp_pic_objects = depset(objects_by_variant.get("nossp_pic", [])),
                            pic_archive = depset([archives["pic"]] if "pic" in archives else []),
                            pie_archive = depset([archives["pie"]] if "pie" in archives else []),
                            regular_objects = depset(objects_by_variant["regular"]),
                            pic_objects = depset(objects_by_variant.get("pic", [])),
                            pie_objects = depset(objects_by_variant.get("pie", [])))]

bsd_library = rule(
    implementation = _library,
    attrs = {
        "srcs": attr.label_list(allow_files = True, mandatory = True),
        "hdrs": attr.label_list(allow_files = True),
        "private_hdrs": attr.label_list(allow_files = True),
        "generated_headers": attr.label_list(allow_files = True),
        "arflags": attr.string_list(mandatory = True),
        "archive_basename": attr.string(),
        "variants": attr.string_list(default = ["regular", "pic"]),
        "variant_flags": attr.string_list_dict(),
        "cxx_variant_flags": attr.string_list_dict(),
        "deps": attr.label_list(providers = [CcInfo]),
        "implementation_deps": attr.label_list(providers = [CcInfo]),
        "dtrace_providers": attr.label_list(providers = [BSDDTraceInfo]),
        "dtrace_copy_runner": attr.label(executable = True, cfg = "exec"),
        "copts": attr.string_list(),
        "cxxopts": attr.string_list(),
        "fidl_bindings": attr.label_list(providers = [BSDFidlBindingsInfo]),
        "static_sources": attr.label_list(providers = [BSDStaticSourceInfo]),
        "assembly_flags": attr.string_list(),
        "textual_inputs": attr.label_list(allow_files = True),
        "source_keys": attr.label_keyed_string_dict(allow_files = True),
        "textual_keys": attr.label_keyed_string_dict(allow_files = True),
        "source_textual_inputs": attr.string_list_dict(),
        "archive_object_names": attr.string_dict(),
        "archive_member_order": attr.string_list_dict(),
        "dtrace_object_names": attr.string_dict(),
        "per_file_flags": attr.string_list_dict(),
        "source_variant_flags": attr.string_list_dict(),
        "source_variants": attr.string_list_dict(),
        "includes": attr.string_list(),
        "defines": attr.string_list(),
        "local_defines": attr.string_list(),
    },
    fragments = ["cpp"],
    toolchains = use_cc_toolchain(),
)

def bsd_cc_library(name, srcs, generated_headers = None, **kwargs):
    """Keep cc_library semantics for dependents and expose exact dual objects for archives."""
    if generated_headers == None:
        generated_headers = []
    cc_library(name = name, srcs = srcs, **kwargs)
    bsd_library(
        name = name + "_archive_variants",
        srcs = srcs,
        hdrs = kwargs.get("hdrs", []),
        generated_headers = generated_headers,
        private_hdrs = kwargs.get("textual_hdrs", []),
        deps = kwargs.get("deps", []),
        implementation_deps = kwargs.get("implementation_deps", []),
        copts = kwargs.get("copts", []),
        defines = kwargs.get("defines", []),
        local_defines = kwargs.get("local_defines", []),
        includes = kwargs.get("includes", []),
        features = kwargs.get("features", []),
        target_compatible_with = kwargs.get("target_compatible_with", []),
        visibility = kwargs.get("visibility", ["//lib/libc:__pkg__"]),
        variants = ["regular", "pic"],
        arflags = ["-crsD"],
    )

def _shared_alias(ctx):
    output = ctx.actions.declare_file(ctx.attr.output)
    ctx.actions.symlink(output = output, target_file = ctx.file.library)
    return [DefaultInfo(files = depset([output]), runfiles = ctx.runfiles(files = [output, ctx.file.library]))]

bsd_shared_alias = rule(
    implementation = _shared_alias,
    attrs = {
        "library": attr.label(allow_single_file = True, mandatory = True),
        "output": attr.string(mandatory = True),
    },
)


def _template(ctx):
    output = ctx.actions.declare_file(ctx.attr.output)
    if len(ctx.files.tools) != len(ctx.attr.tools):
        fail("each template tool must select exactly one executable file")
    ctx.actions.run(
        executable = ctx.executable.shell,
        arguments = [ctx.file.script.path, ctx.file.template.path, output.path] + [f.path for f in ctx.files.tools] + ctx.attr.arguments,
        inputs = [ctx.file.script, ctx.file.template] + ctx.files.dependencies,
        tools = ctx.files.tools + ctx.files.execution_runtime,
        outputs = [output], env = {"LC_ALL": "C"}, use_default_shell_env = False,
        mnemonic = "BSDTemplateGenerate",
    )
    return [DefaultInfo(files = depset([output]))]

bsd_template = rule(
    implementation = _template,
    attrs = {
        "script": attr.label(allow_single_file = True, mandatory = True),
        "template": attr.label(allow_single_file = True, mandatory = True),
        "dependencies": attr.label_list(allow_files = True),
        "output": attr.string(mandatory = True),
        "shell": attr.label(executable = True, cfg = "exec", allow_single_file = True, mandatory = True),
        "tools": attr.label_list(allow_files = True, cfg = "exec", mandatory = True),
        "execution_runtime": attr.label_list(allow_files = True, cfg = "exec"),
        "arguments": attr.string_list(mandatory = True),
    },
)
