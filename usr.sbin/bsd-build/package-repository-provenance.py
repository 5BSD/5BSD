#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
"""Bind a completed system package repository to build-bsd source evidence."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

SCHEMA = 'org.5bsd.system-package-repository-provenance.v1'
SOURCE_SCHEMA = 'org.5bsd.build-source-provenance.v1'


def sha256(path):
    digest = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(block)
    return digest.hexdigest()


def manifest(path):
    try:
        data = subprocess.check_output(['tar', '-xOf', str(path), '+COMPACT_MANIFEST'])
        return json.loads(data)
    except (subprocess.CalledProcessError, json.JSONDecodeError) as error:
        raise ValueError('base package manifest is unreadable') from error


def source_identity(source):
    untracked = source.get('untracked_files')
    if not isinstance(untracked, list):
        raise ValueError('source receipt lacks untracked-file identity')
    return {
        'source_root': source.get('source_root'),
        'git_commit': source.get('git_commit'),
        'git_branch': source.get('git_branch'),
        'worktree': source.get('worktree'),
        'status_sha256': source.get('status_sha256'),
        'tracked_diff_sha256': source.get('tracked_diff_sha256'),
        'untracked_files_sha256': hashlib.sha256(json.dumps(
            untracked, sort_keys=True, separators=(',', ':')).encode()).hexdigest(),
    }


def atomic_create(path, data):
    path = Path(path)
    fd, temp = tempfile.mkstemp(prefix='.package-provenance-', dir=path.parent)
    try:
        with open(fd, 'w', encoding='utf-8') as stream:
            json.dump(data, stream, sort_keys=True, indent=2)
            stream.write('\n')
            stream.flush()
            import os
            os.fsync(stream.fileno())
        # Link is exclusive: never rewrite evidence for an existing generation.
        import os
        os.link(temp, path)
    finally:
        try:
            import os
            os.unlink(temp)
        except FileNotFoundError:
            pass


def finalize(repo_root, arch, source_receipt, built_link='latest-built'):
    if built_link not in ('latest-built', 'candidate-built'):
        raise ValueError('built link must be latest-built or candidate-built')
    root = Path(repo_root).resolve(strict=True)
    if not root.is_relative_to('/usr/obj') or not root.is_dir():
        raise ValueError('repository root must be under /usr/obj')
    parents = [path for path in root.glob('FreeBSD:*:' + arch)
               if path.is_dir() and (path / built_link).is_symlink()]
    if len(parents) != 1:
        raise ValueError('expected exactly one %s repository for target architecture' % built_link)
    parent = parents[0].resolve(strict=True)
    latest = parent / built_link
    if not latest.is_symlink():
        raise ValueError('system package %s generation is missing' % built_link)
    try:
        generation = latest.resolve(strict=True)
    except OSError as error:
        raise ValueError('%s generation is stale' % built_link) from error
    if generation.parent != parent or not generation.is_dir():
        raise ValueError('%s resolves outside the repository parent' % built_link)
    receipt_path = Path(source_receipt).resolve(strict=True)
    if not receipt_path.is_relative_to('/usr/obj'):
        raise ValueError('source receipt must be under /usr/obj')
    source = json.loads(receipt_path.read_text())
    if source.get('schema') != SOURCE_SCHEMA or source.get('record') != 'source-state':
        raise ValueError('build-bsd source provenance receipt required')
    if source.get('source_tree_stable') is not True or not isinstance(source.get('source_end'), dict):
        raise ValueError('source tree was not verified stable after package build')
    identity = source_identity(source)
    if any(not isinstance(identity[key], str) or not identity[key]
           for key in ('source_root', 'git_commit', 'git_branch', 'worktree')):
        raise ValueError('source receipt identity is incomplete')
    catalog_files = {}
    for name in ('meta', 'meta.conf', 'packagesite.pkg', 'data.pkg'):
        item = generation / name
        if item.is_symlink() or not item.is_file():
            raise ValueError('repository catalog file missing or unsafe: ' + name)
        catalog_files[name] = sha256(item)
    packages = []
    for item in generation.glob('5BSD-set-base-*.pkg'):
        if item.is_symlink() or not item.is_file():
            raise ValueError('base package archive is unsafe')
        info = manifest(item)
        if info.get('name') == '5BSD-set-base':
            packages.append((item, info))
    if len(packages) != 1:
        raise ValueError('repository must contain exactly one 5BSD-set-base package')
    archive, info = packages[0]
    abi = info.get('abi')
    if not isinstance(abi, str) or not abi.startswith('FreeBSD:'):
        raise ValueError('base package ABI is missing')
    record = {
        'schema': SCHEMA, 'record': 'system-packages', 'abi': abi,
        'generation': generation.name, 'repository_root': str(generation),
        'source_provenance_sha256': sha256(receipt_path),
        'source_identity': identity, 'catalog_files': catalog_files,
        'package_set_identity': {'name': info['name'], 'version': info['version'],
                                 'file': archive.name, 'sha256': sha256(archive)},
    }
    output = generation / 'system-packages-provenance.json'
    atomic_create(output, record)
    return record


def finalize_bazel(base_repository, import_record, repo_manifest, source_receipt,
                   complete_repository):
    """Bind an externally staged Bazel package repo to its importer evidence."""
    root = Path(base_repository).resolve(strict=True)
    if not root.is_relative_to('/usr/obj') or not root.is_dir():
        raise ValueError('Bazel base repository must be a directory under /usr/obj')
    receipt_path = Path(source_receipt).resolve(strict=True)
    if not receipt_path.is_relative_to('/usr/obj'):
        raise ValueError('source receipt must be under /usr/obj')
    source = json.loads(receipt_path.read_text())
    if (source.get('schema') != SOURCE_SCHEMA or
            source.get('record') != 'source-state' or
            source.get('source_tree_stable') is not True or
            not isinstance(source.get('source_end'), dict)):
        raise ValueError('stable build-bsd source provenance receipt required')
    imported = json.loads(Path(import_record).read_text())
    inventory = json.loads(Path(repo_manifest).read_text())
    binding = imported.get('source_osversion_binding')
    if not isinstance(binding, dict) or binding.get('status') != 'verified against source provenance':
        raise ValueError('Bazel import lacks source OSVERSION binding')
    source_hash = sha256(receipt_path)
    if binding.get('source_receipt_sha256') != source_hash:
        raise ValueError('Bazel import source receipt hash mismatch')
    if binding.get('source_sys_sys_param_h_freebsd_version') != imported.get('pkg_freebsd_version'):
        raise ValueError('Bazel package OSVERSION differs from imported source binding')
    if inventory.get('abi') != imported.get('abi') or inventory.get('package_version') != imported.get('package_version'):
        raise ValueError('Bazel base repository identity differs from importer record')
    complete = Path(complete_repository).resolve(strict=True)
    if not complete.is_relative_to('/usr/obj') or not complete.is_dir():
        raise ValueError('completed repository must be a directory under /usr/obj')
    publication_path = complete / 'publication.json'
    hardware_path = complete / 'hardware.json'
    if any(path.is_symlink() or not path.is_file() for path in
           (publication_path, hardware_path)):
        raise ValueError('completed repository lacks regular publication evidence')
    publication = json.loads(publication_path.read_text())
    hardware = json.loads(hardware_path.read_text())
    if (publication.get('format') != 1 or
            publication.get('hardware_manifest_sha256') != sha256(hardware_path) or
            hardware.get('abi') != imported.get('abi') or
            hardware.get('kernel_sha256') != imported.get('kernel_identity', {}).get('sha256') or
            publication.get('kernel_sha256') != hardware.get('kernel_sha256')):
        raise ValueError('completed publication does not match the imported package kernel identity')
    expected_packages = {item['file']: item for item in inventory.get('packages', [])}
    imported_packages = {item['file']: item for item in imported.get('packages', [])}
    if not expected_packages or expected_packages.keys() != imported_packages.keys():
        raise ValueError('Bazel repository package inventory differs from import record')
    for name, entry in expected_packages.items():
        path = root / name
        if path.is_symlink() or not path.is_file():
            raise ValueError('Bazel base package is missing or unsafe: ' + name)
        if path.stat().st_size != entry.get('size') or sha256(path) != entry.get('sha256'):
            raise ValueError('Bazel base package hash mismatch: ' + name)
        if entry.get('sha256') != imported_packages[name].get('sha256'):
            raise ValueError('Bazel base package is not importer-bound: ' + name)
    catalogue_rows = inventory.get('catalogues', [])
    if not catalogue_rows:
        raise ValueError('Bazel base repository has no recorded catalogue files')
    catalogues = {}
    for entry in catalogue_rows:
        name = entry.get('file')
        path = root / name
        if not isinstance(name, str) or path.is_symlink() or not path.is_file():
            raise ValueError('Bazel repository catalogue is missing or unsafe')
        if path.stat().st_size != entry.get('size') or sha256(path) != entry.get('sha256'):
            raise ValueError('Bazel repository catalogue hash mismatch: ' + name)
        catalogues[name] = entry['sha256']
    record = {
        'schema': SCHEMA, 'record': 'bazel-system-packages', 'abi': imported['abi'],
        'package_version': imported['package_version'], 'repository_root': str(root),
        'source_provenance_sha256': source_hash,
        'source_identity': source_identity(source),
        'source_osversion': binding['source_sys_sys_param_h_freebsd_version'],
        'complete_repository': str(complete),
        'complete_publication_sha256': sha256(publication_path),
        'complete_hardware_manifest_sha256': sha256(hardware_path),
        'qualification_receipt_sha256': imported['qualification_receipt_sha256'],
        'artifact_manifest_sha256': imported['artifact_manifest_sha256'],
        'packages': {name: entry['sha256'] for name, entry in expected_packages.items()},
        'catalogues': catalogues,
    }
    output = root / 'bazel-system-packages-provenance.json'
    atomic_create(output, record)
    return record


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--repo-root', type=Path)
    parser.add_argument('--arch', required=True)
    parser.add_argument('--built-link', default='latest-built')
    parser.add_argument('--source-receipt', type=Path, required=True)
    parser.add_argument('--bazel-base-repository', type=Path)
    parser.add_argument('--import-record', type=Path)
    parser.add_argument('--repo-manifest', type=Path)
    parser.add_argument('--complete-repository', type=Path)
    args = parser.parse_args()
    if args.bazel_base_repository:
        if not args.import_record or not args.repo_manifest or not args.complete_repository:
            parser.error('Bazel provenance requires --import-record, --repo-manifest and --complete-repository')
        record = finalize_bazel(args.bazel_base_repository, args.import_record,
                                args.repo_manifest, args.source_receipt,
                                args.complete_repository)
    else:
        if not args.repo_root:
            parser.error('legacy provenance requires --repo-root')
        record = finalize(args.repo_root, args.arch, args.source_receipt, args.built_link)
    print(json.dumps({'result': 'PASS', 'repository': record['repository_root'],
                      'receipt': str(Path(record['repository_root']) /
                                     'system-packages-provenance.json')}))


if __name__ == '__main__':
    try:
        main()
    except (OSError, KeyError, ValueError, json.JSONDecodeError) as error:
        print(f'package-repository-provenance: {error}', file=sys.stderr)
        sys.exit(1)
