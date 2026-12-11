# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Kory Heard
"""Materialize and re-verify a separately acquired bootstrap SDK."""
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import stat
import tarfile
import tempfile

import bootstrap_sdk_inputs
import bootstrap_sdk_manifest

OBJ_ROOT = Path('/usr/obj').resolve()
OBJTOP = Path('/usr/obj/usr/src').resolve()


def _digest(path):
    h = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            h.update(block)
    return h.hexdigest()


def _inventory(root):
    result = {}
    for path in sorted(root.rglob('*')):
        rel = path.relative_to(root).as_posix()
        info = path.lstat()
        if stat.S_ISDIR(info.st_mode):
            continue
        if stat.S_ISREG(info.st_mode):
            result[rel] = {'type': 'file', 'mode': stat.S_IMODE(info.st_mode),
                           'sha256': _digest(path)}
        elif stat.S_ISLNK(info.st_mode):
            target = os.readlink(path)
            result[rel] = {'type': 'symlink', 'mode': stat.S_IMODE(info.st_mode),
                           'sha256': hashlib.sha256(target.encode()).hexdigest()}
        else:
            raise ValueError('unexpected non-file in bootstrap SDK workspace: ' + rel)
    return result


def _write_receipt(path, receipt):
    payload = (json.dumps(receipt, sort_keys=True, indent=2) + '\n').encode()
    fd, temporary = tempfile.mkstemp(prefix='.bootstrap-sdk-workspace-', dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.link(temporary, path)
    finally:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass


def materialize(config_path, workspace, receipt_path, *, signature_verifier=None):
    """Verify and extract an SDK into a new /usr/obj workspace, then bind it."""
    source = bootstrap_sdk_inputs.verify_input(
        config_path, signature_verifier=signature_verifier)
    sdk = source['bootstrap_sdk']
    destination = Path(workspace)
    receipt_file = Path(receipt_path)
    if not destination.is_absolute() or not receipt_file.is_absolute():
        raise ValueError('absolute bootstrap SDK workspace and receipt paths required')
    parent = destination.parent.resolve(strict=True)
    receipt_parent = receipt_file.parent.resolve(strict=True)
    if (parent == OBJ_ROOT or not parent.is_relative_to(OBJ_ROOT) or
            parent.is_relative_to(OBJTOP) or destination.exists() or destination.is_symlink() or
            receipt_parent != parent or receipt_file.exists() or receipt_file.is_symlink()):
        raise ValueError('fresh workspace and receipt in one /usr/obj directory required')
    manifest_path = Path(sdk['manifest'])
    manifest = json.loads(manifest_path.read_text())
    archive_path, strip_prefix, declared = bootstrap_sdk_manifest._validate_manifest(
        manifest, manifest_path, sdk['host_arch'], sdk['target_arch'],
        sdk['unsigned_explicitly_allowed'])
    # verify_input already checked signatures. Recheck archive digest immediately
    # before extraction to close the verification-to-use window.
    if _digest(archive_path) != sdk['archive_sha256']:
        raise ValueError('bootstrap SDK archive changed after verification')
    destination.mkdir(mode=0o755)
    try:
        with tarfile.open(archive_path, 'r:*') as archive:
            members = {bootstrap_sdk_manifest._safe_member(m.name, strip_prefix): m
                       for m in archive if not m.isdir()}
            # An archive cannot place a child beneath a symlink, regardless of
            # member order. The manifest verifier has already checked targets.
            symlinks = {p for p, r in declared.items() if r['type'] == 'symlink'}
            for path in declared:
                if any(path.startswith(link + '/') for link in symlinks):
                    raise ValueError('SDK member is below a symlink: ' + path)
            for relative in sorted(declared):
                member = members[relative]
                output = destination.joinpath(*PurePosixPath(relative).parts)
                output.parent.mkdir(parents=True, exist_ok=True)
                record = declared[relative]
                if member.isfile():
                    stream = archive.extractfile(member)
                    if stream is None:
                        raise ValueError('cannot read bootstrap SDK member: ' + relative)
                    with stream, output.open('xb') as target:
                        shutil.copyfileobj(stream, target)
                    output.chmod(record['mode'])
                elif member.issym():
                    os.symlink(member.linkname, output)
                else:
                    raise ValueError('unsupported bootstrap SDK archive member: ' + relative)
        actual = _inventory(destination)
        expected = {path: {'type': value['type'], 'mode': value['mode'],
                           'sha256': value['sha256']} for path, value in declared.items()}
        if actual != expected:
            raise ValueError('materialized bootstrap SDK differs from verified manifest')
        receipt = {
            'format': 1,
            'kind': 'materialized-external-bootstrap-sdk',
            'status': 'verified',
            'workspace': str(destination),
            'workspace_inventory': actual,
            'source_input': source,
        }
        _write_receipt(receipt_file, receipt)
        return receipt
    except BaseException:
        shutil.rmtree(destination, ignore_errors=True)
        raise


def verify_workspace(receipt_path, workspace, *, host_arch, target_arch,
                     signature_verifier=None):
    """Verify the immutable workspace bytes and external receipt before use."""
    requested_receipt = Path(receipt_path)
    requested_root = Path(workspace)
    if requested_receipt.is_symlink() or requested_root.is_symlink():
        raise ValueError('bootstrap workspace and receipt cannot be symlinks')
    receipt_file = requested_receipt.resolve(strict=True)
    root = requested_root.resolve(strict=True)
    if (not receipt_file.is_relative_to(OBJ_ROOT) or receipt_file.is_relative_to(OBJTOP) or
            not root.is_relative_to(OBJ_ROOT) or root.is_relative_to(OBJTOP) or
            not root.is_dir() or root.is_symlink()):
        raise ValueError('bootstrap workspace and receipt must be under /usr/obj outside OBJTOP')
    receipt = json.loads(receipt_file.read_text())
    if (set(receipt) != {'format', 'kind', 'status', 'workspace', 'workspace_inventory', 'source_input'} or
            receipt['format'] != 1 or receipt['kind'] != 'materialized-external-bootstrap-sdk' or
            receipt['status'] != 'verified' or Path(receipt['workspace']) != root):
        raise ValueError('exact materialized external bootstrap SDK receipt required')
    source = receipt['source_input']
    config_path = Path(source.get('input', ''))
    if (not config_path.is_absolute() or config_path.is_relative_to(OBJTOP) or
            _digest(config_path) != source.get('input_sha256')):
        raise ValueError('bootstrap SDK input configuration changed')
    fresh_source = bootstrap_sdk_inputs.verify_input(
        config_path, signature_verifier=signature_verifier)
    if fresh_source != source:
        raise ValueError('bootstrap SDK source receipt changed')
    sdk = source.get('bootstrap_sdk', {})
    if sdk.get('host_arch') != host_arch or sdk.get('target_arch') != target_arch:
        raise ValueError('bootstrap SDK receipt architecture mismatch')
    if _inventory(root) != receipt['workspace_inventory']:
        raise ValueError('materialized bootstrap SDK workspace changed')
    return receipt
