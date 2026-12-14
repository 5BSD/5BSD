# SPDX-License-Identifier: BSD-2-Clause
"""Archive explicitly selected component groups with ordinary or PIC objects.

Unlike cc_static_library's transitive PIC preference, the installed BSD archive
contract selects a variant and includes only these groups' own objects. External
link dependencies remain the responsibility of the component's normal CcInfo.

member_order declares canonical ordinary .o identities across native .o/.pic.o/
.nopic.o spellings. Compiler variants stay separate; archive-boundary aliases restore Make member names
(.o for regular and .pico for PIC) after DTrace rewrites. All order interfaces reject missing, extra
or ambiguous selected objects.
"""
load("@rules_cc//cc/common:cc_info.bzl", "CcInfo")

BSDComponentObjectsInfo = provider(
    doc = "Ordered own compiler artifacts and their original object names.",
    fields = ["objects", "names", "archives"],
)

def _impl(ctx):
    objects = []
    for group in ctx.attr.groups:
        selected = []
        # bsd_library exports the exact source objects needed for archive
        # composition. cc_library commonly exposes only static archive inputs.
        if OutputGroupInfo in group:
            output_group = "pic_objects" if ctx.attr.pic else "regular_objects"
            outputs = getattr(group[OutputGroupInfo], output_group, None)
            if outputs != None:
                selected = outputs.to_list()
        for item in group[CcInfo].linking_context.linker_inputs.to_list():
            if not selected and item.owner == group.label:
                for library in item.libraries:
                    selected += library.pic_objects if ctx.attr.pic else library.objects
        if not selected:
            fail("component group has no requested object variant: " + str(group.label))
        objects += selected
    if len(depset(objects).to_list()) != len(objects):
        fail("component groups contain duplicate object inputs")
    if len([value for value in [ctx.attr.object_order, ctx.attr.ordered_sources, ctx.attr.member_order] if value]) > 1:
        fail("choose object_order, ordered_sources or member_order")
    order = ctx.attr.object_order
    if ctx.attr.ordered_sources:
        order = []
        for target in ctx.attr.ordered_sources:
            for source in target[DefaultInfo].files.to_list():
                if source.extension in ["c", "cc", "cpp", "cxx", "s", "S"]:
                    suffix = ".pic.o" if ctx.attr.pic else ".o"
                    order.append(source.basename[:-(len(source.extension) + 1)] + suffix)
                elif source.extension not in ["h", "hh", "hpp", "hxx", "inc"]:
                    fail("unsupported ordered archive source: " + source.path)
    if ctx.attr.member_order:
        by_member = {}
        for obj in objects:
            identity = None
            for suffix in [".nopic.o", ".pic.o", ".o"]:
                if obj.basename.endswith(suffix):
                    identity = obj.basename[:-len(suffix)] + ".o"
                    break
            if identity == None or identity in by_member:
                fail("ambiguous or unsupported archive object identity: " + obj.path)
            by_member[identity] = obj
        if sorted(ctx.attr.member_order) != sorted(by_member.keys()):
            missing = sorted([identity for identity in by_member.keys() if identity not in ctx.attr.member_order])
            absent = sorted([identity for identity in ctx.attr.member_order if identity not in by_member])
            fail("member_order must name every selected object identity exactly once; extra=" + str(missing) + "; missing=" + str(absent))
        order = [by_member[identity].basename for identity in ctx.attr.member_order]
    if ctx.attr.object_order or ctx.attr.ordered_sources or ctx.attr.member_order:
        by_name = {obj.basename: obj for obj in objects}
        if len(by_name) != len(objects) or len(depset(order).to_list()) != len(order):
            fail("explicit archive order requires unique object basenames")
        if sorted(order) != sorted(by_name.keys()):
            fail("explicit archive order must name every selected object exactly once")
        objects = [by_name[name] for name in order]
    # DTrace gives rewritten objects variant-specific filenames. Preserve the
    # selected bytes while restoring Make's stable .o archive member names.
    # Reject aliases that would make the archive ambiguous.
    archive_objects = []
    archive_names = {}
    for index, obj in enumerate(objects):
        member = obj.basename
        for suffix in [".nopic.o", ".pic.o"]:
            if member.endswith(suffix):
                member = member[:-len(suffix)] + (".pico" if ctx.attr.pic else ".o")
                break
        if member in archive_names:
            fail("archive member name collision after variant normalization: " + member)
        archive_names[member] = obj
        if member == obj.basename:
            archive_objects.append(obj)
        else:
            alias = ctx.actions.declare_file(ctx.label.name + "/members/" + str(index) + "/" + member)
            ctx.actions.symlink(output = alias, target_file = obj)
            archive_objects.append(alias)
    # Archive the selected object bytes directly. cc_common requires object
    # artifact extensions ending in .o, while Make names PIC archive members
    # .pico; llvm-ar accepts both without changing their contents.
    archive = ctx.actions.declare_file("lib" + ctx.label.name + (".pic.a" if ctx.attr.pic else ".a"))
    ctx.actions.run(
        executable = ctx.executable.archiver,
        arguments = ["-crsD", archive.path] + [obj.path for obj in archive_objects],
        inputs = depset(archive_objects),
        tools = [ctx.attr.archiver[DefaultInfo].files_to_run],
        outputs = [archive],
        env = {"LC_ALL": "C"},
        use_default_shell_env = False,
        mnemonic = "BSDComponentArchive",
    )
    return [DefaultInfo(files = depset([archive]))]

bsd_component_archive = rule(implementation = _impl,
    attrs = {"groups": attr.label_list(providers = [CcInfo], mandatory = True),
             "pic": attr.bool(default = False),
             "archiver": attr.label(default = Label("@bsd_sdk//toolchain:bin/llvm-ar"), executable = True, cfg = "exec", allow_files = True),
             "object_order": attr.string_list(),
             "member_order": attr.string_list(),
             "ordered_sources": attr.label_list(allow_files = True)})

_ComponentSources = provider(fields = ["sources", "compile_sources"])

def _sources_aspect_impl(target, ctx):
    if not hasattr(ctx.rule.files, "srcs"):
        fail("component has no declared srcs: " + str(target.label))
    return [_ComponentSources(
        sources = ctx.rule.files.srcs,
        compile_sources = [f for f in ctx.rule.files.srcs if f.extension in ["c", "cc", "cpp", "cxx", "C", "s", "S", "asm"]],
    )]

_sources_aspect = aspect(implementation = _sources_aspect_impl)

def _source_identity_archive_impl(ctx):
    """Archive each group's own objects in declared srcs order.

    Unlike member_order, source paths disambiguate equal Make member names.
    The archive intentionally retains repeated basenames when their sources
    differ, as BSD make's ar invocation does.
    """
    members = []
    seen_sources = {}
    seen_objects = {}
    for group in ctx.attr.groups:
        sources = group[_ComponentSources].compile_sources
        objects = []
        for item in group[CcInfo].linking_context.linker_inputs.to_list():
            if item.owner == group.label:
                for library in item.libraries:
                    objects += library.pic_objects if ctx.attr.pic else library.objects
        if len(sources) != len(objects):
            fail("source/object count mismatch for %s: %d sources, %d objects" % (group.label, len(sources), len(objects)))
        for i in range(len(sources)):
            source, obj = sources[i], objects[i]
            if source.extension not in ["c", "cc", "cpp", "cxx", "C", "s", "S", "asm"]:
                fail("unsupported source in source-identity archive: " + source.path)
            if source.path in seen_sources:
                fail("duplicate source identity in source-identity archive: " + source.path)
            if obj.path in seen_objects:
                fail("duplicate object identity in source-identity archive: " + obj.path)
            stem = source.basename[:-(len(source.extension) + 1)]
            if not obj.basename.startswith(stem + "."):
                fail("source/object order mismatch: %s -> %s" % (source.path, obj.path))
            seen_sources[source.path] = True
            seen_objects[obj.path] = True
            member = stem + (".pico" if ctx.attr.pic else ".o")
            alias = ctx.actions.declare_file(ctx.label.name + "/members/%d/%s" % (len(members), member))
            ctx.actions.symlink(output = alias, target_file = obj)
            members.append(alias)
    if not members:
        fail("source-identity archive requires sources")
    archive = ctx.actions.declare_file("lib" + ctx.label.name + (".pic.a" if ctx.attr.pic else ".a"))
    ctx.actions.run(executable = ctx.executable.archiver,
        arguments = ["-crsD", archive.path] + [f.path for f in members],
        inputs = depset(members), tools = [ctx.attr.archiver[DefaultInfo].files_to_run],
        outputs = [archive], env = {"LC_ALL": "C"}, use_default_shell_env = False,
        mnemonic = "BSDSourceIdentityArchive")
    return [DefaultInfo(files = depset([archive]))]

bsd_source_identity_archive = rule(implementation = _source_identity_archive_impl, attrs = {
    "groups": attr.label_list(providers = [CcInfo], aspects = [_sources_aspect], mandatory = True),
    "pic": attr.bool(default = False),
    "archiver": attr.label(default = Label("@bsd_sdk//toolchain:bin/llvm-ar"), executable = True, cfg = "exec", allow_files = True),
})


def _object(ctx):
    objects = []
    group = ctx.attr.group
    if OutputGroupInfo in group:
        output_group = "pic_objects" if ctx.attr.pic else "regular_objects"
        selected = getattr(group[OutputGroupInfo], output_group, None)
        if selected != None:
            objects = selected.to_list()
    for item in group[CcInfo].linking_context.linker_inputs.to_list():
        if not objects and item.owner == group.label:
            for library in item.libraries:
                objects += library.pic_objects if ctx.attr.pic else library.objects
    if len(objects) != 1:
        fail("single component object required for " + str(group.label))
    ctx.actions.symlink(output = ctx.outputs.out, target_file = objects[0])
    return [DefaultInfo(files = depset([ctx.outputs.out]))]

# Installed startup objects need a stable filename, without an archive wrapper.
bsd_component_object = rule(implementation = _object, attrs = {
    "group": attr.label(providers = [CcInfo], mandatory = True),
    "pic": attr.bool(default = False),
    "out": attr.output(mandatory = True),
})


def _selected_objects(ctx):
    if bool(ctx.attr.group) == bool(ctx.attr.groups):
        fail("choose group or groups for component selection")
    groups = [ctx.attr.group] if ctx.attr.group else ctx.attr.groups
    available = {}
    logical_available = {}
    for group in groups:
        for item in group[CcInfo].linking_context.linker_inputs.to_list():
            if item.owner == group.label:
                for library in item.libraries:
                    objects = library.pic_objects if ctx.attr.pic else library.objects
                    # ARM64/RISC-V module producers expose only position-
                    # independent objects. Use those when no regular object
                    # inventory exists, while keeping Make's .o names as the
                    # selection contract.
                    if not objects and not ctx.attr.pic:
                        objects = library.pic_objects
                    for obj in objects:
                        basename = obj.basename
                        if basename in available:
                            fail("ambiguous component object basename: " + basename)
                        available[basename] = obj
                        logical_name = basename
                        if basename.endswith(".pic.o"):
                            logical_name = basename[:-len(".pic.o")] + ".o"
                        if logical_name in logical_available:
                            fail("ambiguous component object basename: " + logical_name)
                        logical_available[logical_name] = obj
    if ctx.attr.object_names and ctx.attr.ordered_sources:
        fail("choose object_names or ordered_sources")
    requested = ctx.attr.object_names
    if ctx.attr.ordered_sources:
        requested = []
        for target in ctx.attr.ordered_sources:
            for source in target[DefaultInfo].files.to_list():
                if source.extension in ["c", "cc", "cpp", "cxx", "s", "S"]:
                    requested.append(source.basename[:-len(source.extension)] + "o")
                elif source.extension not in ["h", "hh", "hpp", "hxx", "inc"]:
                    fail("unsupported ordered component source: " + source.path)
        if sorted(requested) != sorted(logical_available.keys()):
            fail("ordered sources must account for every own compiler output")
    if not requested or len(requested) != len(depset(requested).to_list()):
        fail("component object selection must be nonempty and unique")
    missing = [name for name in requested if name not in available and name not in logical_available]
    if missing:
        fail("component object selection absent: " + str(missing))
    objects = [available[name] if name in available else logical_available[name] for name in requested]
    # Forward compiler artifacts directly, with source-order metadata. No archive
    # extraction, filesystem discovery or transitive linker input can expand it.
    return [DefaultInfo(files = depset(objects)),
            BSDComponentObjectsInfo(objects = objects, names = requested, archives = ctx.files.archives)]

bsd_component_selected_objects = rule(implementation = _selected_objects, attrs = {
    "group": attr.label(providers = [CcInfo]),
    "groups": attr.label_list(providers = [CcInfo]),
    "pic": attr.bool(default = False),
    "object_names": attr.string_list(),
    "ordered_sources": attr.label_list(allow_files = True),
    "archives": attr.label_list(allow_files = [".a"]),
})


def _all_objects(ctx):
    group = ctx.attr.group
    objects = []
    for item in group[CcInfo].linking_context.linker_inputs.to_list():
        if item.owner == group.label:
            for library in item.libraries:
                objects += library.pic_objects if ctx.attr.pic else library.objects
    if not objects or len(objects) != len(depset(objects).to_list()):
        fail("component must expose a nonempty unique object set: " + str(group.label))
    # Preserve full artifact paths, including equal basenames in subdirectories.
    return [DefaultInfo(files = depset(objects)),
            BSDComponentObjectsInfo(objects = objects, names = [obj.basename for obj in objects], archives = [])]

bsd_component_objects = rule(implementation = _all_objects, attrs = {
    "group": attr.label(providers = [CcInfo], mandatory = True),
    "pic": attr.bool(default = False),
})


def _sources_impl(ctx):
    rows = []
    seen = {}
    for group in ctx.attr.groups:
        sources = group[_ComponentSources].sources
        if not sources:
            fail("component has no selected sources: " + str(group.label))
        for source in sources:
            if source.path in seen:
                fail("duplicate component source: " + source.path)
            seen[source.path] = True
        rows.append({"label": str(group.label), "sources": sorted([f.short_path for f in sources])})
    output = ctx.actions.declare_file(ctx.label.name + ".json")
    ctx.actions.write(output, json.encode_indent({"components": rows}) + "\n")
    return [DefaultInfo(files = depset([output]))]

# Resolve source selections in Bazel analysis; no parsing of BUILD or Make files.
bsd_component_sources = rule(implementation = _sources_impl, attrs = {
    "groups": attr.label_list(aspects = [_sources_aspect], mandatory = True),
})
