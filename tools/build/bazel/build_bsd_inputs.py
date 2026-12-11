#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Kory Heard
"""Bind a build-bsd world/kernel request to explicit format-5 graph inputs."""
import argparse
import json
from pathlib import Path


def prepare(template, output, action, arch, kernel, jobs, production):
    if kernel != 'GENERIC':
        raise ValueError('Bazel backend currently supports only the declared GENERIC kernel')
    config = json.loads(template.read_text())
    required = {'format', 'toolchain-workspace', 'toolchain-receipt', 'java-home',
                'repository-cache', 'distdirs', 'targets', 'tests'}
    optional = {'build-settings', 'target-kind', 'execution-log-format',
                'action-cache', 'build-state'}
    if (not isinstance(config, dict) or config.get('format') != 5 or
            not required <= set(config) or set(config) - required - optional):
        raise ValueError('exact format-5 source graph inputs required')
    if not isinstance(config.get('build-settings', {}), dict):
        raise ValueError('format-5 build-settings must be an object')
    arch = {'amd64': 'amd64', 'aarch64': 'arm64', 'riscv64': 'riscv'}[arch]
    if action == 'packages' and arch == 'riscv':
        raise ValueError('Bazel system packages are currently declared only for amd64 and arm64')
    if action == 'packages' and not production:
        raise ValueError('Bazel system package builds require production malloc')
    actions = ('world', 'kernel') if action == 'build' else (action,)
    outputs = []
    for item in actions:
        selected = dict(config)
        selected['tests'] = []
        selected['target-kind'] = 'kernel' if item == 'kernel' else 'userland'
        settings = dict(selected.get('build-settings', {}))
        settings['//tools/build/bazel/config:malloc_production'] = bool(production)
        settings['//tools/build/bazel/config:build_jobs'] = jobs
        settings['//tools/build/bazel/config:source_packages'] = item == 'packages'
        selected['build-settings'] = settings
        if item == 'world':
            selected['targets'] = ['//:world_installation_candidates']
        elif item == 'packages':
            selected['targets'] = [f'//:{arch}_system_packages']
        else:
            selected['targets'] = [f'//sys/{arch}/conf:generic_kernel']
        dest = output if len(actions) == 1 else output.with_name(output.name + '-' + item)
        dest.write_text(json.dumps(selected, sort_keys=True, indent=2) + '\n')
        outputs.append((item, dest))
    return outputs


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--template', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--action', choices=('build', 'world', 'kernel', 'packages'), required=True)
    parser.add_argument('--arch', choices=('amd64', 'aarch64', 'riscv64'), required=True)
    parser.add_argument('--kernel', required=True)
    parser.add_argument('--jobs', type=int, required=True)
    parser.add_argument('--production', choices=('yes', 'no'), required=True)
    args = parser.parse_args()
    if args.jobs < 1:
        raise ValueError('positive jobs required')
    if not args.template.is_absolute() or not args.output.is_absolute():
        raise ValueError('absolute template and output paths required')
    for action, path in prepare(args.template, args.output, args.action,
                                args.arch, args.kernel, args.jobs,
                                args.production == 'yes'):
        print(f'{action} inputs={path}')


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as error:
        raise SystemExit(f'build-bsd Bazel inputs: {error}')
