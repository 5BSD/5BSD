#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Kory Heard
"""Create a Bazel source archive from a provenance-bound tracked-source tar."""
import base64
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import sys
import tarfile
import tempfile


def digest(path):
    with Path(path).open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def create(request):
    name = request['package']
    if name not in ('src', 'src-sys'):
        raise ValueError('only src and src-sys source packages are supported')
    version, prefix = request['version'], request['prefix']
    if (not re.fullmatch(r'[A-Za-z0-9_.+,-]+', version) or
            not re.fullmatch(r'[A-Za-z0-9_.+-]+', prefix)):
        raise ValueError('invalid source package identity')
    inventory = json.loads(Path(request['inventory']).read_text(encoding='utf-8'))
    if (inventory.get('format') != 1 or inventory.get('scope') != 'git-tracked source package inputs' or
            inventory.get('package') != name or
            inventory.get('archive_sha256') != digest(request['archive'])):
        raise ValueError('source input inventory/archive binding mismatch')
    entries = inventory.get('entries')
    if not isinstance(entries, list) or not entries:
        raise ValueError('nonempty source inventory required')
    seen = set()
    for entry in entries:
        raw = base64.b64decode(entry['path_b64'], validate=True)
        path = PurePosixPath(os.fsdecode(raw))
        if path.is_absolute() or not path.parts or '..' in path.parts or str(path) in seen:
            raise ValueError('unsafe or duplicate source inventory path')
        seen.add(str(path))
        if entry.get('type') not in ('file', 'symlink'):
            raise ValueError('unsupported source inventory entry type')
        if (name == 'src') == (path.parts[0] == 'sys'):
            raise ValueError('source package split differs from inventory')

    output = Path(request['output'])
    provenance_output = Path(request['provenance_output'])
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='bazel-source-package-', dir=output.parent) as temp:
        root = Path(temp)
        stage = root / 'stage'
        stage.mkdir()
        with tarfile.open(request['archive'], 'r:') as archive:
            members = archive.getmembers()
            expected = {'usr/src/' + value for value in seen}
            regular_or_symlinks = {m.name for m in members if m.isfile() or m.issym()}
            payload_members = {m.name: m for m in members if m.isfile() or m.issym()}
            if regular_or_symlinks != expected:
                raise ValueError('source tar member coverage differs from its inventory')
            for member in members:
                path = PurePosixPath(member.name)
                if (path.is_absolute() or '..' in path.parts or
                        member.name != str(path) or not (member.isfile() or member.issym() or member.isdir())):
                    raise ValueError('unsafe or unsupported source tar member')
            archive.extractall(stage, filter='data')
        for entry in entries:
            relative = os.fsdecode(base64.b64decode(entry['path_b64'], validate=True))
            payload = stage / 'usr/src' / relative
            member = payload_members['usr/src/' + relative]
            if ((entry['type'] == 'file') != member.isfile() or member.mode != entry['mode']):
                raise ValueError('source tar type/mode differs from inventory: ' + relative)
            payload_stat = payload.lstat()
            if entry['type'] == 'file' and not stat.S_ISREG(payload_stat.st_mode):
                raise ValueError('source payload is not a regular file: ' + relative)
            if entry['type'] == 'symlink' and not stat.S_ISLNK(payload_stat.st_mode):
                raise ValueError('source payload is not a symlink: ' + relative)
            # tarfile's safe data filter adds owner read/write permission while
            # extracting. Restore the archive/inventory mode after validating
            # it, so read-only source checkouts retain their exact package mode.
            if entry['type'] == 'file':
                os.chmod(payload, entry['mode'])
            if payload.lstat().st_mode & 0o7777 != entry['mode']:
                raise ValueError('source payload mode differs from inventory: ' + relative)
            if entry['type'] == 'file':
                if payload.stat().st_size != entry['size'] or digest(payload) != entry['sha256']:
                    raise ValueError('source file bytes differ from inventory: ' + relative)
            elif entry['type'] == 'symlink':
                if not payload.is_symlink():
                    raise ValueError('source symlink differs from inventory: ' + relative)
                target = os.fsencode(os.readlink(payload))
                if (base64.b64encode(target).decode('ascii') != entry['target_b64'] or
                        hashlib.sha256(target).hexdigest() != entry['sha256']):
                    raise ValueError('source symlink target differs from inventory: ' + relative)
        plist = root / 'source.plist'
        with plist.open('w', encoding='utf-8') as stream:
            stream.write('@override_prefix /usr/src\n')
            for value in sorted(seen):
                stream.write(value + '\n')
        manifest = root / 'source.ucl'
        template = Path(request['template'])
        ucl_dir = Path(request['ucl_dir'])
        subprocess.run([request['flua'], request['generator'],
            'PKGNAME', name, 'PKGGENNAME', name, 'VERSION', version,
            'PKG_NAME_PREFIX', prefix, 'PKG_MAINTAINER', request['maintainer'],
            'PKG_WWW', request['www'], 'UCLFILES', str(ucl_dir),
            str(template), str(manifest)], check=True)
        abi = subprocess.run([request['pkg'], '-o', 'ABI_FILE=' + request['abi_file'],
            'config', 'ABI'], check=True, text=True, stdout=subprocess.PIPE).stdout.strip()
        osversion_text = Path(request['osversion_header']).read_text(encoding='ascii')
        osversions = re.findall(r'(?m)^#define\s+__FreeBSD_version\s+(\d+)\s*$', osversion_text)
        if len(osversions) != 1 or not abi or any(c.isspace() for c in abi):
            raise ValueError('one target OS version and package ABI are required')
        created = root / 'repo'
        created.mkdir()
        subprocess.run([request['pkg'], '-o', 'ABI=' + abi, '-o', 'OSVERSION=' + osversions[0],
            'create', '-f', 'tzst', '-T', str(request['threads']), '-t', str(request['epoch']),
            '-M', str(manifest), '-p', str(plist), '-r', str(stage / 'usr/src'), '-o', str(created)], check=True)
        expected_name = prefix + '-' + name + '-' + version + '.pkg'
        archive_path = created / expected_name
        if not archive_path.is_file():
            raise ValueError('pkg did not create expected source archive')
        output.write_bytes(archive_path.read_bytes())
        bound_inventory = dict(inventory, package_archive_sha256=digest(output))
        provenance_output.write_text(json.dumps(bound_inventory, sort_keys=True, indent=2) + '\n',
                                     encoding='utf-8')


if __name__ == '__main__':
    create(json.loads(Path(sys.argv[1]).read_text(encoding='utf-8')))
