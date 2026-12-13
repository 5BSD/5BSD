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


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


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


def prepare(template, output, action, arch, kernel, jobs, production,
            src=None, objtop=None, make='make', allow_debug_publication=False,
            module_selectors=None):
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
    module_selectors = dict(module_selectors or {})
    if set(module_selectors) - {'modules-override', 'modules-extra', 'without-modules', 'all-modules'}:
        raise ValueError('unsupported module selector option')
    for option in ('modules-override', 'modules-extra', 'without-modules'):
        if option in module_selectors and (not isinstance(module_selectors[option], str) or
                                           not module_selectors[option]):
            raise ValueError(option + ' selector must be a nonempty string')
    if 'all-modules' in module_selectors and type(module_selectors['all-modules']) is not bool:
        raise ValueError('all-modules selector must be boolean')
    requested = [name for label, name in MODULE_SELECTOR_LABELS.items() if label in selected]
    if requested:
        raise ValueError('Bazel module selection is not yet implemented; refusing requested selectors: ' +
                         ', '.join(requested))
    requested += [name for option, name in (('modules-override', 'MODULES_OVERRIDE'),
                 ('modules-extra', 'MODULES_EXTRA'), ('without-modules', 'WITHOUT_MODULES'))
                 if module_selectors.get(option)]
    if module_selectors.get('all-modules'):
        requested.append('ALL_MODULES')
    if requested:
        raise ValueError('Bazel module selection is not yet implemented; refusing requested selectors: ' +
                         ', '.join(requested))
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
                                }.items() if value is not None and (key != 'all-modules' or value)}):
        print(f'{action} inputs={path}')


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as error:
        raise SystemExit(f'build-bsd Bazel inputs: {error}')
