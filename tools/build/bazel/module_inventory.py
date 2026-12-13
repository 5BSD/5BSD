#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Kory Heard
"""Audit Make-selected kernel module leaves against native Bazel descriptions."""
import argparse
import ast
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
import shlex
from pathlib import Path
import subprocess


# Ask Make to quote data for shell tokenization; Python parses it as data only.
# This includes source-owned option exports without maintaining an option list.
EXPORT_QUERY = '${.MAKE.EXPORTED:@v@${v}=${${v}:Q}@}'


def parse_make_exports(text):
    exports = {}
    for token in shlex.split(text):
        name, separator, value = token.partition("=")
        if not separator or not name or "\0" in name + value:
            raise ValueError("invalid exported Make variable")
        if name in exports and exports[name] != value:
            raise ValueError("conflicting exported Make variable: " + name)
        exports[name] = value
    return exports


def kernel_options(kernel_build_dir):
    options = set()
    for path in sorted(Path(kernel_build_dir).glob("opt*.h")):
        for line in path.read_text(errors="replace").splitlines():
            fields = line.split()
            if len(fields) >= 2 and fields[0] == "#define":
                options.add(fields[1])
    return sorted(options)


def kernel_option_headers(kernel_build_dir):
    """Hash every generated option header that can shape module Makefiles."""
    rows = []
    for path in sorted(Path(kernel_build_dir).glob("opt*.h")):
        rows.append({"path": str(path),
                     "sha256": hashlib.sha256(path.read_bytes()).hexdigest()})
    return rows


def parse_make_query(output):
    """Parse `make -V SUBDIR -V KMOD`, retaining the empty values."""
    lines = output.splitlines()
    if len(lines) != 2:
        raise ValueError("expected exactly SUBDIR and KMOD output lines")
    subdirs = [part for part in lines[0].split() if part != ".WAIT"]
    kmod = lines[1].strip()
    if kmod and len(kmod.split()) != 1:
        raise ValueError("expected one KMOD name")
    return subdirs, kmod


def resolve_subdir(modules_root, parent, child):
    candidate = (modules_root / parent / child).resolve(strict=False)
    root = Path(modules_root).resolve(strict=True)
    if not candidate.is_relative_to(root):
        raise ValueError("SUBDIR escapes sys/modules: " + str(child))
    return candidate.relative_to(root)


def module_description(src, relative, kmod):
    """Inventory recognized literal AMD64 and ARM64 producers without executing BUILD code.

    Header providers, comments and source exports do not produce a module.
    This deliberately does not resolve arbitrary Starlark expressions or prove
    configured target analysis. Unrecognized/computed declarations remain gaps.
    """
    directory = Path(src) / "sys/modules" / relative
    build_file = directory / "BUILD.bazel"
    declarations = []
    arm64_declarations = []
    error = ""
    if build_file.is_file():
        try:
            tree = ast.parse(build_file.read_text(), filename=str(build_file))
        except (SyntaxError, UnicodeError) as failure:
            tree = ast.Module(body=[], type_ignores=[])
            error = "BUILD source inventory parse failed: " + str(failure)
        producers = {}
        origins = {
            "//tools/build/bazel:amd64_generic_module.bzl": "amd64_generic_module",
            "//tools/build/bazel:amd64_firmware_module.bzl": "amd64_firmware_module",
        }
        calls = [node.value for node in tree.body if isinstance(node, ast.Expr)
                 and isinstance(node.value, ast.Call)]
        for call in calls:
            if not isinstance(call.func, ast.Name) or call.func.id != "load" or not call.args:
                continue
            origin = call.args[0]
            symbol = origins.get(origin.value) if isinstance(origin, ast.Constant) else None
            if symbol is None:
                continue
            for arg in call.args[1:]:
                if isinstance(arg, ast.Constant) and arg.value == symbol:
                    producers[symbol] = symbol
            for keyword in call.keywords:
                if isinstance(keyword.value, ast.Constant) and keyword.value.value == symbol:
                    producers[keyword.arg] = symbol
        # Recognize only literal ARM64 cross-build macro calls, including the
        # common unconditional [macro(arch = arch, ...) for arch in
        # ["arm64", ...]] form. Dynamic Starlark remains unrecognized.
        arm64_producers = {
            "//tools/build/bazel:cross_generic_module.bzl": "cross_generic_module",
            "//tools/build/bazel:bsd_firmware_module.bzl": "bsd_firmware_module",
        }
        arm64_names = {}
        for call in calls:
            if not isinstance(call.func, ast.Name) or call.func.id != "load" or not call.args:
                continue
            origin = call.args[0]
            symbol = arm64_producers.get(origin.value) if isinstance(origin, ast.Constant) else None
            if symbol is None:
                continue
            for arg in call.args[1:]:
                if isinstance(arg, ast.Constant) and arg.value == symbol:
                    arm64_names[arg.value] = symbol
            for keyword in call.keywords:
                if isinstance(keyword.value, ast.Constant) and keyword.value.value == symbol:
                    arm64_names[keyword.arg] = symbol
        candidates = [(call, {}) for call in calls]
        for node in tree.body:
            expression = node.value if isinstance(node, ast.Expr) else None
            if not isinstance(expression, ast.ListComp) or not isinstance(expression.elt, ast.Call):
                continue
            generators = expression.generators
            if len(generators) != 1 or generators[0].ifs or generators[0].is_async:
                continue
            generator = generators[0]
            if not isinstance(generator.target, ast.Name) or not isinstance(generator.iter, (ast.List, ast.Tuple)):
                continue
            values = generator.iter.elts
            if not all(isinstance(value, ast.Constant) and isinstance(value.value, str) for value in values):
                continue
            candidates.append((expression.elt, {generator.target.id: [value.value for value in values]}))
        for call, bindings in candidates:
            if not isinstance(call.func, ast.Name) or call.func.id not in arm64_names:
                continue
            module = next((kw.value for kw in call.keywords if kw.arg == "module"), None)
            arch = next((kw.value for kw in call.keywords if kw.arg == "arch"), None)
            arches = ([arch.value] if isinstance(arch, ast.Constant) else
                      bindings.get(arch.id, []) if isinstance(arch, ast.Name) else [])
            if isinstance(module, ast.Constant) and module.value == kmod and "arm64" in arches:
                arm64_declarations.append({"macro": arm64_names[call.func.id], "module": kmod,
                                           "line": call.lineno})
        for call in calls:
            if not isinstance(call.func, ast.Name) or call.func.id not in producers:
                continue
            module = next((kw.value for kw in call.keywords if kw.arg == "module"), None)
            if isinstance(module, ast.Constant) and module.value == kmod:
                declarations.append({"macro": producers[call.func.id], "module": kmod,
                                     "line": call.lineno})
    product_labels = {}
    # The native producer helpers expose one consistently named product
    # target per architecture. Keep this mapping conservative: it is only a
    # candidate until a Bazel query confirms the label and provider.
    amd64_macros = {"amd64_generic_module", "amd64_firmware_module"}
    arm64_macros = {"cross_generic_module", "bsd_firmware_module"}
    amd64_matches = [row for row in declarations if row["macro"] in amd64_macros]
    arm64_matches = [row for row in arm64_declarations if row["macro"] in arm64_macros]
    if len(amd64_matches) == 1:
        product_labels["amd64"] = "//sys/modules/" + (relative.as_posix() or ".") + ":module_product"
    if len(arm64_matches) == 1:
        product_labels["arm64"] = "//sys/modules/" + (relative.as_posix() or ".") + ":arm64_module_product"

    return {
        "dir": relative.as_posix() or ".",
        "kmod": kmod,
        "build_file": build_file.is_file(),
        "bazel_module_product_label_candidates": product_labels,
        "bazel_module_product_label_candidate_status": {
            "amd64": "source-macro-candidate" if len(amd64_matches) == 1 else "unresolved",
            "arm64": "source-macro-candidate" if len(arm64_matches) == 1 else "unresolved",
        },
        "direct_module_macro": any(row["macro"] == "amd64_generic_module" for row in declarations),
        "amd64_module_declarations": declarations,
        "arm64_module_declarations": arm64_declarations,
        "build_inventory_error": error,
    }


LEAF_POLICY_KEYS = ("KMODOWN", "KMODGRP", "KMODMODE", "KMODTAGS", "KMODDBGTAGS", "SYMLINKS", "${OBJS}", "${BLOB_OBJS}")
ROOT_SELECTION_VARS = ("MODULES_OVERRIDE", "MODULES_EXTRA", "WITHOUT_MODULES", "ALL_MODULES")


def parse_root_make_vars(values):
    """Parse selector assignments passed only to the sys/modules root query."""
    result = {}
    for value in values:
        name, separator, setting = value.partition("=")
        if not separator or name not in ROOT_SELECTION_VARS or "\0" in setting:
            raise ValueError("expected an allowed module selector NAME=VALUE")
        if name in result and result[name] != setting:
            raise ValueError("conflicting module selector assignment: " + name)
        result[name] = setting
    return result


def audit(src, make, target, target_arch, kernel_build_dir, srconf, make_conf, env_conf, jobs=1, leaf_policy=False, root_make_vars=None):
    src = Path(src).resolve(strict=True)
    modules_root = src / "sys/modules"
    kernel_build_dir = Path(kernel_build_dir).resolve(strict=True)
    options = " ".join(kernel_options(kernel_build_dir))
    kcsan = "\n".join(line for line in (kernel_build_dir / "opt_global.h").read_text().splitlines()
                      if "KCSAN" in line) if (kernel_build_dir / "opt_global.h").is_file() else ""
    query_keys = ["SUBDIR", "KMOD", "MACHINE", "MACHINE_ARCH"] + ([key if key.startswith("${") else "${" + key + "}" for key in LEAF_POLICY_KEYS] if leaf_policy else [])
    source_queries = []
    queue = [(Path(), {})]
    visited = {}
    contexts = []
    records = []
    errors = []
    if jobs < 1:
        raise ValueError("positive query job count required")
    root_make_vars = dict(root_make_vars or {})
    unknown_root_vars = set(root_make_vars) - set(ROOT_SELECTION_VARS)
    if unknown_root_vars:
        raise ValueError("unsupported root module selector: " + ", ".join(sorted(unknown_root_vars)))

    def query(item):
        relative, inherited = item
        command = [
            make, "-C", str(modules_root / relative), "-m", str(src / "share/mk"), "SRCTOP=" + str(src),
            # kern.post.mk supplies these before module Makefiles are parsed.
            # Some leaves use SYSDIR in .PATH before including bsd.kmod.mk.
            "SYSDIR=" + str(src / "sys"), "MODULE_TIED=yes",
            "TARGET=" + target, "TARGET_ARCH=" + target_arch,
            "MACHINE=" + target, "MACHINE_ARCH=" + target_arch,
            "KERNBUILDDIR=" + str(kernel_build_dir), "KERN_OPTS=" + options, "KCSAN_ENABLED=" + kcsan,
            "SRCCONF=" + srconf, "__MAKE_CONF=" + make_conf,
            "SRC_ENV_CONF=" + env_conf,
        ] + (["KMODDIR=/boot/kernel", "KERN_DEBUGDIR=/usr/lib/debug", "DEBUG_FLAGS=-g"] if leaf_policy else []) + [
            arg for key in query_keys + [EXPORT_QUERY] for arg in ["-V", key]
        ]
        # The real top-level make invocation propagates command-line variables
        # to recursive make processes.  The selectors that shape sys/modules'
        # SUBDIR list (MODULES_OVERRIDE, MODULES_EXTRA, WITHOUT_MODULES) are
        # evaluated at that root only, but ALL_MODULES also gates producer
        # branches inside nested Makefiles, so preserve it in every query.
        query_vars = root_make_vars if relative == Path() else {
            name: value for name, value in root_make_vars.items()
            if name == "ALL_MODULES"
        }
        command.extend(name + "=" + value for name, value in sorted(query_vars.items()))
        result = subprocess.run(command, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                env=dict(os.environ, **inherited))
        if leaf_policy:
            result.source_query = dict(argv=command, stdout=result.stdout, stderr=result.stderr,
                                       status=result.returncode, inherited=inherited)
        return result

    # Each Make query is read-only and independent once its parent has selected
    # the directory. Keep traversal, duplicate detection and diagnostics here;
    # workers never mutate the queue or substitute cached selection results.
    with ThreadPoolExecutor(max_workers=jobs) as workers:
        while queue:
            batch = []
            for relative, inherited in sorted(queue, key=lambda item: str(item[0])):
                if relative in visited:
                    if visited[relative] != inherited:
                        errors.append({"dir": relative.as_posix(), "error": "directory selected with conflicting exported Make contexts"})
                    continue
                visited[relative] = inherited
                directory = modules_root / relative
                if not directory.is_relative_to(modules_root) or not (directory / "Makefile").is_file():
                    errors.append({"dir": relative.as_posix(), "error": "selected SUBDIR has no Makefile"})
                    continue
                batch.append((relative, inherited))
            queue = []
            for (relative, inherited), result in zip(batch, workers.map(query, batch)):
                if leaf_policy:
                    source_queries.append(dict(dir=relative.as_posix(), **result.source_query))
                if result.returncode:
                    errors.append({"dir": relative.as_posix(), "error": result.stderr.strip()[-1000:]})
                    continue
                try:
                    lines = result.stdout.split("\n", len(query_keys))
                    if len(lines) != len(query_keys) + 1:
                        raise ValueError("expected SUBDIR, KMOD, MACHINE, MACHINE_ARCH and exported-variable output")
                    if lines[2:4] != [target, target_arch]:
                        raise ValueError("queried machine/architecture differs from requested target")
                    children, kmod = parse_make_query("\n".join(lines[:2]) + "\n")
                    exports = parse_make_exports(lines[-1])
                    child_context = dict(inherited, **exports)
                    contexts.append({"dir": relative.as_posix(),
                        "inherited_names": sorted(inherited), "exported_names": sorted(exports),
                        "child_context_sha256": hashlib.sha256(json.dumps(child_context, sort_keys=True).encode()).hexdigest()})
                except ValueError as error:
                    errors.append({"dir": relative.as_posix(), "error": str(error)})
                    continue
                if kmod:
                    record = module_description(src, relative, kmod)
                    if leaf_policy:
                        record["make_policy"] = dict(zip(LEAF_POLICY_KEYS, lines[4:-1], strict=True))
                    records.append(record)
                    if record["build_inventory_error"]:
                        errors.append({"dir": relative.as_posix(), "error": record["build_inventory_error"]})
                for child in children:
                    child_path = Path(child)
                    if child_path.is_absolute():
                        errors.append({"dir": relative.as_posix(), "error": "absolute SUBDIR entry: " + child})
                        continue
                    try:
                        queue.append((resolve_subdir(modules_root, relative, child_path), child_context))
                    except ValueError as error:
                        errors.append({"dir": relative.as_posix(), "error": str(error)})
    errors.sort(key=lambda record: (record["dir"], record["error"]))
    records.sort(key=lambda record: (record["dir"], record["kmod"]))
    makefiles = [p for p in modules_root.rglob("Makefile") if p.is_file() and p.parent != modules_root]
    direct_targets = sum(record["direct_module_macro"] for record in records)
    build_files = sum(record["build_file"] for record in records)
    return {
        **({"source_queries": sorted(source_queries, key=lambda row: row["dir"])} if leaf_policy else {}),
        "format": 5 if leaf_policy else 4,
        "source_make_path": str(src / "share/mk"),
        "kcsan_enabled": kcsan,
        "query_jobs": jobs,
        "exported_make_contexts": sorted(contexts, key=lambda row: row["dir"]),
        "status": "complete" if not errors else "incomplete",
        "scope": "architecture-checked recursive Make SUBDIR selection with parent-exported variable propagation; literal AMD64 and ARM64 Bazel module macro presence is a conservative source inventory, not target build or runtime qualification",
        "target": target,
        "target_arch": target_arch,
        "kernel_build_dir": str(kernel_build_dir),
        "kernel_options": kernel_options(kernel_build_dir),
        "kernel_option_headers": kernel_option_headers(kernel_build_dir),
        "system_source_dir": str(src / "sys"),
        "module_tied": True,
        "source_config": srconf,
        "make_config": make_conf,
        "source_environment_config": env_conf,
        "root_module_selection_vars": root_make_vars,
        "module_makefile_directories": len(makefiles),
        "selected_leaf_kmods": len(records),
        "selected_with_build_file": build_files,
        "selected_with_amd64_module_declaration": sum(bool(row["amd64_module_declarations"]) for row in records),
        "selected_without_amd64_module_declaration": sum(not row["amd64_module_declarations"] for row in records),
        "selected_with_arm64_module_declaration": sum(bool(row["arm64_module_declarations"]) for row in records),
        "selected_without_arm64_module_declaration": sum(not row["arm64_module_declarations"] for row in records),
        "selected_with_direct_module_macro": direct_targets,
        "selected_without_direct_module_macro": len(records) - direct_targets,
        "errors": errors,
        "modules": records,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--src", required=True)
    parser.add_argument("--make", default="/usr/bin/make")
    parser.add_argument("--target", required=True)
    parser.add_argument("--target-arch", required=True)
    parser.add_argument("--kernel-build-dir", required=True)
    parser.add_argument("--src-conf", default="/dev/null")
    parser.add_argument("--make-conf", default="/dev/null")
    parser.add_argument("--source-env-conf", default="/dev/null")
    parser.add_argument("--leaf-policy", action="store_true", help="capture original leaf installation/link policy and full source query transcripts")
    parser.add_argument("--make-var", action="append", default=[], metavar="NAME=VALUE",
                        help="set a root module selector (MODULES_OVERRIDE, MODULES_EXTRA, WITHOUT_MODULES, ALL_MODULES); repeatable")
    parser.add_argument("--output", required=True)
    parser.add_argument("--jobs", type=int, default=os.cpu_count() or 1,
                        help="maximum independent read-only Make queries (default: logical CPU count)")
    args = parser.parse_args()
    if args.jobs < 1:
        parser.error("--jobs must be positive")
    try:
        root_make_vars = parse_root_make_vars(args.make_var)
    except ValueError as error:
        parser.error(str(error))
    report = audit(args.src, args.make, args.target, args.target_arch,
                   args.kernel_build_dir, args.src_conf, args.make_conf,
                   args.source_env_conf, args.jobs, args.leaf_policy, root_make_vars)
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps({key: report[key] for key in (
        "status", "module_makefile_directories", "selected_leaf_kmods",
        "selected_with_build_file", "selected_with_direct_module_macro",
        "selected_without_direct_module_macro", "selected_with_amd64_module_declaration",
        "selected_without_amd64_module_declaration", "selected_with_arm64_module_declaration",
        "selected_without_arm64_module_declaration")}, sort_keys=True))
    return 0 if report["status"] == "complete" else 1


if __name__ == "__main__":
    raise SystemExit(main())
