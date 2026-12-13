# SPDX-License-Identifier: BSD-2-Clause
"""Compose base-kernel installation from typed, layout-independent module files."""
load("@bazel_skylib//rules:common_settings.bzl", "BuildSettingInfo")
load(":bsd_artifacts.bzl", "BsdDebugInfo")
load(":bsd_kernel_module.bzl", "BsdModuleLinkInfo")
load(":bsd_install.bzl", "BsdInstallFileInfo", "install_manifest_result")
load(":bsd_kernel_installation.bzl", "kernel_installation_directory")

BsdKernelModuleInfo = provider(fields = ["binary", "debug", "aliases", "package", "file_metadata", "alias_metadata", "link_recipe"])

def _product(ctx):
    info = ctx.attr.src[BsdDebugInfo]
    if not info.binary.basename.endswith(".ko"):
        fail("kernel module runtime product must end in .ko")
    if len(depset(ctx.attr.aliases).to_list()) != len(ctx.attr.aliases):
        fail("duplicate module installation alias")
    for alias in ctx.attr.aliases:
        if not alias or "/" in alias or alias in [".", "..", info.binary.basename]:
            fail("module installation aliases must be distinct basenames")
    if sorted(ctx.attr.file_metadata) != ["flags", "group", "mode", "owner"] or sorted(ctx.attr.alias_metadata) != ["group", "mode", "owner"]:
        fail("explicit module file and alias attributes required")
    files = [info.binary] + ([info.debug] if info.debug != None else [])
    return [DefaultInfo(files = depset(files)),
            BsdKernelModuleInfo(binary = info.binary, debug = info.debug,
                                aliases = ctx.attr.aliases, package = ctx.attr.package,
                                file_metadata = ctx.attr.file_metadata, alias_metadata = ctx.attr.alias_metadata,
                                link_recipe = ctx.attr.link[BsdModuleLinkInfo].recipe)]

bsd_kernel_module_product = rule(implementation = _product, attrs = {
    "src": attr.label(providers = [BsdDebugInfo], mandatory = True),
    "link": attr.label(providers = [BsdModuleLinkInfo], mandatory = True),
    "aliases": attr.string_list(), "package": attr.string(mandatory = True),
    "file_metadata": attr.string_dict(mandatory = True),
    "alias_metadata": attr.string_dict(mandatory = True),
})

BsdKernelModuleSetInfo = provider(fields = ["members", "available_members", "payload"])

def _available_members(ctx):
    members = [struct(label = target.label, product = target[BsdKernelModuleInfo])
               for target in ctx.attr.modules]
    for target in ctx.attr.module_sets:
        members.extend(target[BsdKernelModuleSetInfo].available_members)
    return members

def _module_selection(ctx):
    enabled = ctx.attr._selection_enabled[BuildSettingInfo].value
    encoded = ctx.attr._selected_products[BuildSettingInfo].value
    if not enabled and encoded:
        fail("kernel module products supplied while module selection is disabled")
    products = encoded.split(";") if encoded else []
    if len(products) != len(depset(products).to_list()):
        fail("duplicate resolved kernel module product label")
    for product in products:
        if not product.startswith("//") or ":" not in product or any([c in product for c in [";", "\n", "\r"]]):
            fail("invalid resolved kernel module product label: " + product)
    return enabled, products

def _source_label(label):
    return "//" + label.package + ":" + label.name

def _selected(members, enabled, products):
    if not enabled:
        return members
    selected = {product: True for product in products}
    return [member for member in members if _source_label(member.label) in selected]

def _module_set(ctx):
    available = _available_members(ctx)
    if any([not file.is_source for file in ctx.files.source_availability]):
        fail("module selection availability requires source-only files")
    if ctx.attr.source_availability != None and not ctx.files.source_availability:
        available = []
    enabled, products = _module_selection(ctx)
    members = _selected(available, enabled, products)
    labels, names, files, rows, recipes = {}, {}, [], [], []
    for member in members:
        label, info = _source_label(member.label), member.product
        if label in labels:
            fail("duplicate selected kernel module: " + label)
        labels[label] = True
        for name in [info.binary.basename] + info.aliases:
            if name in names:
                fail("duplicate selected module output basename: " + name)
            names[name] = label
        files.append(info.binary)
        if info.debug != None:
            files.append(info.debug)
        if info.link_recipe != None:
            recipes.append(info.link_recipe)
        rows.append(dict(label = label, runtime = info.binary.path,
            link_recipe = info.link_recipe.path if info.link_recipe != None else None,
            debug = info.debug.path if info.debug != None else None,
            aliases = info.aliases, package = info.package,
            file_metadata = info.file_metadata, alias_metadata = info.alias_metadata))
    inventory = ctx.actions.declare_file(ctx.label.name + ".json")
    ctx.actions.write(inventory, json.encode(dict(format = 1, modules = rows)) + "\n")
    payload = depset(files)
    return [DefaultInfo(files = depset([inventory], transitive = [payload])),
        OutputGroupInfo(inventory = depset([inventory]), payload = payload, metadata = depset(recipes)),
        BsdKernelModuleSetInfo(members = members, available_members = available, payload = payload)]

bsd_kernel_module_set = rule(implementation = _module_set, attrs = {
    "source_availability": attr.label(allow_files = True, doc = "Optional source-file group; an empty group excludes this optional family."),
    "modules": attr.label_list(providers = [BsdKernelModuleInfo]),
    "module_sets": attr.label_list(providers = [BsdKernelModuleSetInfo]),
    "_selection_enabled": attr.label(default = Label("//tools/build/bazel/config:kernel_module_selection_enabled"), providers = [BuildSettingInfo]),
    "_selected_products": attr.label(default = Label("//tools/build/bazel/config:kernel_module_products"), providers = [BuildSettingInfo]),
})

def _modules(ctx):
    available = _available_members(ctx)
    enabled, products = _module_selection(ctx)
    available_labels = {_source_label(member.label): True for member in available}
    missing = [product for product in products if product not in available_labels]
    if ctx.attr.validate_selection and missing:
        fail("resolved kernel module products are absent from the declared package graph: " + ", ".join(missing))
    members = _selected(available, enabled, products)
    if not members and not ctx.attr.allow_empty and not enabled:
        fail("explicit selected kernel module products required")
    base = kernel_installation_directory(ctx.attr._base[BuildSettingInfo].value)
    debug = kernel_installation_directory(ctx.attr._debug[BuildSettingInfo].value, allow_empty = True)
    entries = []
    for member in members:
        info = member.product
        tags = ["package=" + info.package]
        entries.append(BsdInstallFileInfo(source = info.binary,
            metadata = dict(info.file_metadata, type = "file", destination = base.rstrip("/") + "/" + info.binary.basename,
                            tags = tags)))
        if info.debug != None:
            entries.append(BsdInstallFileInfo(source = info.debug,
                metadata = dict(info.file_metadata, type = "file", destination = debug.rstrip("/") + base.rstrip("/") + "/" + info.debug.basename,
                                tags = tags + ["dbg"])))
        for alias in info.aliases:
            entries.append(BsdInstallFileInfo(source = None,
                metadata = dict(info.alias_metadata, type = "symlink", destination = base.rstrip("/") + "/" + alias,
                                tags = tags, link = info.binary.basename)))
    return install_manifest_result(ctx, [], entries)

bsd_kernel_module_installation = rule(implementation = _modules, attrs = {
    "allow_empty": attr.bool(default = False, doc = "Explicitly permit a source-disabled optional component, not an empty kernel image."),
    "validate_selection": attr.bool(default = False, doc = "At the complete root installation, reject resolved products outside its available module graph."),
    "modules": attr.label_list(providers = [BsdKernelModuleInfo]),
    "module_sets": attr.label_list(providers = [BsdKernelModuleSetInfo]),
    "_selection_enabled": attr.label(default = Label("//tools/build/bazel/config:kernel_module_selection_enabled"), providers = [BuildSettingInfo]),
    "_selected_products": attr.label(default = Label("//tools/build/bazel/config:kernel_module_products"), providers = [BuildSettingInfo]),
    "_base": attr.label(default = Label("//tools/build/bazel/config:kernel_base_directory"), providers = [BuildSettingInfo]),
    "_debug": attr.label(default = Label("//tools/build/bazel/config:kernel_debug_directory"), providers = [BuildSettingInfo]),
})
