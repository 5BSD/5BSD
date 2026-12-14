#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Kory Heard
"""Bind a build-bsd world/kernel request to explicit format-5 graph inputs."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import module_inventory


SELECTOR_MANIFEST = Path(__file__).with_name('package-selector-manifest.json')
_SELECTOR_DATA = json.loads(SELECTOR_MANIFEST.read_text())
PROFILE_SETTINGS = {
    label: (row['make_variable'], row['conversion'])
    for label, row in _SELECTOR_DATA['settings'].items()
    if row['class'] == 'direct-mk'
}
MODULE_SELECTOR_LABELS = {
    '//tools/build/bazel/config:modules_override': 'MODULES_OVERRIDE',
    '//tools/build/bazel/config:modules_extra': 'MODULES_EXTRA',
    '//tools/build/bazel/config:without_modules': 'WITHOUT_MODULES',
    '//tools/build/bazel/config:all_modules': 'ALL_MODULES',
}
MODULE_SELECTION_ENABLED = '//tools/build/bazel/config:kernel_module_selection_enabled'
MODULE_SELECTION_PRODUCTS = '//tools/build/bazel/config:kernel_module_products'


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


SOURCE_PROVENANCE_SCHEMA = 'org.5bsd.build-source-provenance.v1'
KERNEL_SOURCE_REVISION = '//tools/build/bazel/config:kernel_source_revision'


def source_revision_from_receipt(receipt_path, src):
    """Return an explicit kernel revision bound to the captured source state."""
    receipt = json.loads(receipt_path.read_text())
    if (not isinstance(receipt, dict) or
            receipt.get('schema') != SOURCE_PROVENANCE_SCHEMA or
            receipt.get('record') != 'source-state'):
        raise ValueError('unrecognized source provenance receipt')
    source_root = receipt.get('source_root')
    if not isinstance(source_root, str) or Path(source_root).resolve() != src.resolve(strict=True):
        raise ValueError('source provenance receipt names a different source tree')
    commit = receipt.get('git_commit')
    if not isinstance(commit, str) or not re.fullmatch(r'[0-9a-f]{40}', commit):
        raise ValueError('source provenance receipt lacks a full Git commit')
    if receipt.get('worktree') not in ('clean', 'dirty'):
        raise ValueError('source provenance receipt lacks a worktree state')
    return commit + ('-dirty' if receipt['worktree'] == 'dirty' else '')


def profile_settings(src, objtop, arch, make='make'):
    """Query equivalent package-selection options in the selected buildenv."""
    target, target_arch = {'amd64': ('amd64', 'amd64'),
                           'aarch64': ('arm64', 'aarch64'),
                           'riscv64': ('riscv', 'riscv64')}[arch]
    unmapped = sorted(label for label, row in _SELECTOR_DATA['settings'].items()
                      if row['class'] == 'unmapped-source')
    if unmapped:
        raise ValueError('unmapped source-selection settings: '+', '.join(unmapped))
    src, objtop = src.resolve(strict=True), objtop.resolve(strict=True)
    profile = objtop / '.src_opts'
    if not objtop.is_relative_to('/usr/obj') or not profile.is_file():
        raise ValueError('selected target OBJTOP must contain its authoritative .src_opts under /usr/obj')
    before = digest(profile)
    assignments = {}
    for line in profile.read_text().splitlines():
        if not line:
            continue
        if not re.fullmatch(r'[A-Z][A-Z_0-9]*=[^\s=]+', line):
            raise ValueError('unsupported target .src_opts record: '+repr(line))
        key, value = line.split('=', 1)
        if key in assignments:
            raise ValueError('duplicate target .src_opts assignment: '+key)
        assignments[key] = value
    if (assignments.get('TARGET'), assignments.get('TARGET_ARCH')) != (target, target_arch):
        raise ValueError('target .src_opts identity differs from requested architecture')
    options = [key+'='+value for key, value in assignments.items()]
    variables = [variable for variable, _ in PROFILE_SETTINGS.values()]
    inner = [make, '-C', str(src / 'lib/libmd'), *options,
             'SRCTOP='+str(src), 'OBJTOP='+str(objtop), '-V', 'OBJTOP',
             '-V', 'MACHINE', '-V', 'MACHINE_ARCH']
    for variable in variables:
        inner += ['-V', variable]
    outer = [make, '-C', str(src), *options, 'buildenv',
             'BUILDENV_SHELL='+shlex.join(inner)]
    env = dict(os.environ, MAKEOBJDIRPREFIX='/usr/obj', SRCCONF='/dev/null',
               __MAKE_CONF='/dev/null', SRC_ENV_CONF='/dev/null', LC_ALL='C')
    done = subprocess.run(outer, env=env, capture_output=True, text=True)
    if done.returncode:
        raise ValueError('selected target Make buildenv query failed: '+done.stderr+done.stdout)
    first, sep, values = done.stdout.partition('\n')
    expected = 'Entering world for '+target_arch+':'+target
    rows = values.splitlines()
    if not sep or first != expected or len(rows) != 3 + len(variables):
        raise ValueError('ambiguous selected target Make buildenv output: '+repr(done.stdout))
    if rows[:3] != [str(objtop), target, target_arch]:
        raise ValueError('selected target Make buildenv identity differs from requested OBJTOP/architecture')
    if digest(profile) != before:
        raise ValueError('selected target .src_opts changed during feature query')
    result = {}
    for label, (variable, kind), value in zip(PROFILE_SETTINGS, PROFILE_SETTINGS.values(), rows[3:]):
        if kind == 'bool':
            if value not in ('yes', 'no'):
                raise ValueError('ambiguous Make feature value '+variable+': '+repr(value))
            result[label] = value == 'yes'
        elif kind == 'tri':
            if value not in ('yes', 'no'):
                raise ValueError('ambiguous Make feature value '+variable+': '+repr(value))
            result[label] = value
        else:
            raise ValueError('unsupported profile mapping kind: '+kind)
    return result, {'path': str(profile), 'sha256': before, 'target': target,
                    'target_arch': target_arch,
                    'query': {'make': make, 'component': str(src / 'lib/libmd'),
                              'variables': variables, 'buildenv': True}}


def resolve_module_selection(src, objtop, arch, kernel, selectors, make='make',
                             src_conf='/dev/null', make_conf='/dev/null',
                             source_env_conf='/dev/null', jobs=1):
    """Resolve selectors using the same recursive Make module traversal."""
    target, target_arch, product_arch = {
        'amd64': ('amd64', 'amd64', 'amd64'),
        'aarch64': ('arm64', 'aarch64', 'arm64'),
    }.get(arch, (None, None, None))
    if target is None:
        raise ValueError('Bazel module selection supports AMD64 and ARM64 only')
    allowed = {
        'modules-override': 'MODULES_OVERRIDE',
        'modules-extra': 'MODULES_EXTRA',
        'without-modules': 'WITHOUT_MODULES',
        'all-modules': 'ALL_MODULES',
    }
    unknown = set(selectors) - set(allowed)
    if unknown:
        raise ValueError('unsupported module selector option: ' + ', '.join(sorted(unknown)))
    make_vars = {}
    for option, variable in allowed.items():
        value = selectors.get(option)
        if option == 'all-modules':
            if value:
                make_vars[variable] = 'yes'
            elif value not in (None, False):
                raise ValueError('all-modules selector must be boolean')
        elif value is not None:
            if not isinstance(value, str) or not value or any(ord(char) < 32 for char in value):
                raise ValueError(option + ' selector must be nonempty text without control characters')
            make_vars[variable] = value
    if not make_vars:
        return None
    src = Path(src).resolve(strict=True)
    objtop = Path(objtop).resolve(strict=True)
    if not objtop.is_relative_to('/usr/obj'):
        raise ValueError('module selector resolution requires the selected target OBJTOP under /usr/obj')
    kernel_build_dir = objtop / 'sys' / kernel
    if not kernel_build_dir.is_dir():
        raise ValueError('module selector resolution requires configured kernel options at ' + str(kernel_build_dir))
    make_profile_path = objtop / '.src_opts'
    if not make_profile_path.is_file() or make_profile_path.is_symlink():
        raise ValueError('module selector resolution requires the selected target .src_opts file')
    make_profile_sha256 = digest(make_profile_path)
    inventory = module_inventory.audit(
        src, make, target, target_arch, kernel_build_dir,
        src_conf, make_conf, source_env_conf, jobs=jobs,
        root_make_vars=make_vars)
    if inventory.get('status') != 'complete':
        raise ValueError('Make module selector traversal was incomplete: ' +
                         json.dumps(inventory.get('errors', []), sort_keys=True))
    labels = []
    for module in inventory.get('modules', []):
        candidates = module.get('bazel_module_product_label_candidates', {})
        label = candidates.get(product_arch)
        status = module.get('bazel_module_product_label_candidate_status', {}).get(product_arch)
        if status != 'source-macro-candidate' or not label:
            raise ValueError('selected Make module has no unique Bazel product candidate: ' +
                             module.get('dir', '<unknown>'))
        labels.append(label)
    if len(labels) != len(set(labels)):
        raise ValueError('selected Make modules resolve to duplicate Bazel product labels')
    canonical = json.dumps(inventory, sort_keys=True, separators=(',', ':')).encode()
    return {
        'format': 1,
        'architecture': arch,
        'kernel': kernel,
        'make_profile': {'path': str(make_profile_path), 'sha256': make_profile_sha256},
        'selectors': make_vars,
        'inventory_sha256': hashlib.sha256(canonical).hexdigest(),
        'product_labels': labels,
        'make_inventory': inventory,
    }


def validate_module_selection(config, target_arch):
    """Check the Make traversal record against the exact Bazel build settings."""
    settings = config.get('build-settings', {})
    selection = config.get('module-selection')
    has_enabled = MODULE_SELECTION_ENABLED in settings
    has_products = MODULE_SELECTION_PRODUCTS in settings
    if selection is None:
        if has_enabled or has_products:
            raise ValueError('kernel module selection settings lack a Make traversal record')
        return None
    if not isinstance(selection, dict) or selection.get('format') != 1:
        raise ValueError('unsupported Make module selection record')
    expected_arch = {'amd64': 'amd64', 'aarch64': 'aarch64'}.get(target_arch)
    product_arch = {'amd64': 'amd64', 'aarch64': 'arm64'}.get(target_arch)
    if expected_arch is None or selection.get('architecture') != expected_arch:
        raise ValueError('Make module selection architecture differs from Bazel target')
    inventory = selection.get('make_inventory')
    if not isinstance(inventory, dict) or inventory.get('status') != 'complete':
        raise ValueError('Make module selection requires a complete inventory')
    kernel_build_dir = inventory.get('kernel_build_dir')
    if (inventory.get('target_arch') != expected_arch or
            inventory.get('target') != {'amd64': 'amd64', 'aarch64': 'arm64'}[expected_arch] or
            not isinstance(kernel_build_dir, str) or
            Path(kernel_build_dir).name != selection.get('kernel')):
        raise ValueError('Make module inventory target/kernel identity mismatch')
    current_kernel_build = Path(kernel_build_dir).resolve(strict=True)
    headers = inventory.get('kernel_option_headers')
    if (not current_kernel_build.is_relative_to('/usr/obj') or
            inventory.get('kernel_options') != module_inventory.kernel_options(current_kernel_build) or
            headers != module_inventory.kernel_option_headers(current_kernel_build)):
        raise ValueError('generated kernel option headers changed since Make module resolution')
    if any(not isinstance(row, dict) or
           Path(row.get('path', '')).parent != current_kernel_build or
           Path(row.get('path', '')).is_symlink() for row in headers):
        raise ValueError('kernel option header evidence escapes the selected KERNBUILDDIR')
    make_profile = selection.get('make_profile')
    expected_profile = current_kernel_build.parents[1] / '.src_opts'
    if (not isinstance(make_profile, dict) or
            make_profile.get('path') != str(expected_profile) or
            expected_profile.is_symlink() or not expected_profile.is_file() or
            digest(expected_profile) != make_profile.get('sha256')):
        raise ValueError('selected target .src_opts changed since Make module resolution')
    selectors = selection.get('selectors')
    if not isinstance(selectors, dict) or not selectors or set(selectors) - {
            'MODULES_OVERRIDE', 'MODULES_EXTRA', 'WITHOUT_MODULES', 'ALL_MODULES'}:
        raise ValueError('invalid Make module selector record')
    if inventory.get('root_module_selection_vars') != selectors:
        raise ValueError('Make inventory selector values differ from the resolution record')
    modules = inventory.get('modules')
    if not isinstance(modules, list) or inventory.get('selected_leaf_kmods') != len(modules):
        raise ValueError('Make module inventory leaf count mismatch')
    labels = []
    for module in modules:
        if not isinstance(module, dict):
            raise ValueError('invalid Make module inventory row')
        candidate = module.get('bazel_module_product_label_candidates', {}).get(product_arch)
        status = module.get('bazel_module_product_label_candidate_status', {}).get(product_arch)
        if status != 'source-macro-candidate' or not isinstance(candidate, str):
            raise ValueError('Make module inventory contains an unresolved product')
        labels.append(candidate)
    if (len(labels) != len(set(labels)) or selection.get('product_labels') != labels):
        raise ValueError('Make module product labels are duplicate or differ from the inventory')
    inventory_digest = hashlib.sha256(json.dumps(
        inventory, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    if selection.get('inventory_sha256') != inventory_digest:
        raise ValueError('Make module inventory digest mismatch')
    if (settings.get(MODULE_SELECTION_ENABLED) is not True or
            settings.get(MODULE_SELECTION_PRODUCTS) != ';'.join(labels)):
        raise ValueError('Bazel module selection settings differ from Make resolution')
    return selection


def prepare(template, output, action, arch, kernel, jobs, production,
            src=None, objtop=None, make='make', allow_debug_publication=False,
            module_selectors=None, source_receipt=None):
    if kernel != 'GENERIC':
        raise ValueError('Bazel backend currently supports only the declared GENERIC kernel')
    config = json.loads(template.read_text())
    required = {'format', 'toolchain-workspace', 'toolchain-receipt', 'java-home',
                'repository-cache', 'distdirs', 'targets', 'tests'}
    optional = {'build-settings', 'target-kind', 'execution-log-format',
                'action-cache', 'build-state', 'bootstrap-sdk-receipt',
                'bootstrap-sdk-trust-store', 'bootstrap-sdk-trust-policy-sha256'}
    if (not isinstance(config, dict) or config.get('format') != 5 or
            not required <= set(config) or set(config) - required - optional):
        raise ValueError('exact format-5 source graph inputs required')
    if not isinstance(config.get('build-settings', {}), dict):
        raise ValueError('format-5 build-settings must be an object')
    selected = config.get('build-settings', {})
    source_revision = None
    if source_receipt is not None:
        if src is None:
            raise ValueError('source provenance requires the source tree')
        source_revision = source_revision_from_receipt(source_receipt, src)
    module_selectors = dict(module_selectors or {})
    if set(module_selectors) - {'modules-override', 'modules-extra', 'without-modules', 'all-modules'}:
        raise ValueError('unsupported module selector option')
    for option in ('modules-override', 'modules-extra', 'without-modules'):
        if option in module_selectors and (not isinstance(module_selectors[option], str) or
                                           not module_selectors[option]):
            raise ValueError(option + ' selector must be a nonempty string')
    if 'all-modules' in module_selectors and type(module_selectors['all-modules']) is not bool:
        raise ValueError('all-modules selector must be boolean')
    if 'module-selection' in config:
        raise ValueError('module-selection is generated internally from Make traversal')
    if MODULE_SELECTION_ENABLED in selected or MODULE_SELECTION_PRODUCTS in selected:
        raise ValueError('kernel module selection settings are generated internally from Make traversal')
    requested = [name for label, name in MODULE_SELECTOR_LABELS.items() if label in selected]
    if requested:
        raise ValueError('Bazel input template may not set Make module selectors directly: ' +
                         ', '.join(requested))
    active_selectors = any(module_selectors.get(option) for option in (
        'modules-override', 'modules-extra', 'without-modules', 'all-modules'))
    if active_selectors and action not in ('build', 'kernel', 'packages'):
        raise ValueError('module selectors require a kernel, combined build, or packages action')
    arch = {'amd64': 'amd64', 'aarch64': 'arm64', 'riscv64': 'riscv'}[arch]
    if action in ('packages', 'ports-support') and arch == 'riscv':
        raise ValueError('Bazel package builds are currently declared only for amd64 and arm64')
    if action in ('packages', 'ports-support') and not production and not allow_debug_publication:
        raise ValueError('Bazel package builds require production malloc unless debug publication is explicitly allowed')
    if allow_debug_publication and (action not in ('packages', 'ports-support') or production):
        raise ValueError('debug publication is allowed only for development/debug package builds')
    actions = ('world', 'kernel') if action == 'build' else (action,)
    outputs = []
    if action in ('packages', 'ports-support', 'world', 'build', 'kernel-tree'):
        if src is None or objtop is None:
            raise ValueError('packages/world require source and target OBJTOP for profile-bound Make feature settings')
        settings_from_profile, profile = profile_settings(src, objtop,
            {'amd64':'amd64','arm64':'aarch64','riscv':'riscv64'}[arch], make)
    else:
        settings_from_profile, profile = {}, None
    for item in actions:
        selected = dict(config)
        selected['tests'] = []
        selected['target-kind'] = 'kernel' if item in ('kernel', 'kernel-tree') else 'userland'
        settings = dict(selected.get('build-settings', {}))
        if source_revision is not None:
            settings[KERNEL_SOURCE_REVISION] = source_revision
        if item != 'kernel':
            settings.update(settings_from_profile)
        if item in ('packages', 'ports-support', 'kernel-tree'):
            # Published package and kernel-identity inputs must agree on the
            # base configuration; omit the incomplete test hierarchy.
            settings['//tools/build/bazel/config:tests'] = False
        if item in ('packages', 'ports-support', 'kernel-tree', 'world'):
            # Base outputs omit make(1); the separate ports-support root is
            # the only production package target that carries bmake and
            # /usr/share/mk. This policy is independent of .src_opts.
            settings['//tools/build/bazel/config:make'] = False
        if item in ('packages', 'world'):
            # The production package and world roots include the loader's
            # secureboot headers. Match libsecureboot's reproducible Make
            # defaults explicitly: compile the verifier with no embedded site
            # trust anchors. The source graph's low-level default remains
            # fail-closed when no policy is selected.
            settings['//tools/build/bazel/config:secureboot_policy'] = \
                '//lib/libsecureboot:build_policy.json'
            settings['//tools/build/bazel/config:secureboot_trust_anchors'] = \
                '//lib/libsecureboot:no_certificates'
            settings['//tools/build/bazel/config:secureboot_verification_certificates'] = \
                '//lib/libsecureboot:no_certificates'
        settings['//tools/build/bazel/config:malloc_production'] = bool(production)
        settings['//tools/build/bazel/config:build_jobs'] = jobs
        settings['//tools/build/bazel/config:source_packages'] = item == 'packages'
        selected['build-settings'] = settings
        if item == 'world':
            selected['targets'] = ['//:world_installation_candidates']
        elif item == 'packages':
            selected['targets'] = [f'//:{arch}_system_packages_with_kernel_identity']
        elif item == 'ports-support':
            selected['targets'] = ['//:ports_bmake_packages']
        elif item == 'kernel-tree':
            selected['targets'] = [f'//sys/{arch}/conf:generic_kernel_build_tree']
        else:
            selected['targets'] = [f'//sys/{arch}/conf:generic_kernel']
            module_installation = {
                'amd64': '//sys/modules:amd64_base_installation',
                'arm64': '//sys/modules:arm64_base_installation',
            }.get(arch)
            if module_installation is not None:
                selected['targets'].append(module_installation)
        if item in ('kernel', 'packages') and active_selectors:
            module_selection = resolve_module_selection(
                src, objtop, {'amd64': 'amd64', 'arm64': 'aarch64', 'riscv': 'riscv64'}[arch],
                kernel, module_selectors, make=make, jobs=jobs)
            selected['module-selection'] = module_selection
            selected['build-settings'][MODULE_SELECTION_ENABLED] = True
            selected['build-settings'][MODULE_SELECTION_PRODUCTS] = ';'.join(
                module_selection['product_labels'])
        dest = output if len(actions) == 1 else output.with_name(output.name + '-' + item)
        dest.write_text(json.dumps(selected, sort_keys=True, indent=2) + '\n')
        if profile and item != 'kernel':
            provenance = {'format': 1, 'profile': profile,
                          'settings': settings_from_profile,
                          'input': str(dest), 'input_sha256': digest(dest)}
            dest.with_name(dest.name + '.make-profile.json').write_text(
                json.dumps(provenance, sort_keys=True, indent=2) + '\n')
        outputs.append((item, dest))
    return outputs


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--template', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--action', choices=('build', 'world', 'kernel', 'kernel-tree', 'packages', 'ports-support'), required=True)
    parser.add_argument('--arch', choices=('amd64', 'aarch64', 'riscv64'), required=True)
    parser.add_argument('--kernel', required=True)
    parser.add_argument('--jobs', type=int, required=True)
    parser.add_argument('--production', choices=('yes', 'no'), required=True)
    parser.add_argument('--allow-debug-publication', choices=('yes', 'no'), default='no')
    parser.add_argument('--modules-override')
    parser.add_argument('--modules-extra')
    parser.add_argument('--without-modules')
    parser.add_argument('--all-modules', choices=('yes', 'no'), default='no')
    parser.add_argument('--src', type=Path)
    parser.add_argument('--objtop', type=Path)
    parser.add_argument('--source-receipt', type=Path)
    parser.add_argument('--make', default='make')
    args = parser.parse_args()
    if args.jobs < 1:
        raise ValueError('positive jobs required')
    if not args.template.is_absolute() or not args.output.is_absolute():
        raise ValueError('absolute template and output paths required')
    for action, path in prepare(args.template, args.output, args.action,
                                args.arch, args.kernel, args.jobs,
                                args.production == 'yes', args.src,
                                args.objtop, args.make,
                                args.allow_debug_publication == 'yes',
                                {key: value for key, value in {
                                    'modules-override': args.modules_override,
                                    'modules-extra': args.modules_extra,
                                    'without-modules': args.without_modules,
                                    'all-modules': args.all_modules == 'yes',
                                }.items() if value is not None and (key != 'all-modules' or value)},
                                args.source_receipt):
        print(f'{action} inputs={path}')


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as error:
        raise SystemExit(f'build-bsd Bazel inputs: {error}')
