# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Kory Heard
"""Verify an externally acquired, explicitly pinned bootstrap SDK archive.

This module verifies an input contract only. It neither extracts an SDK nor
claims the artifact is trusted unless the caller supplies a signature verifier
and explicitly decides which keys that verifier trusts.
"""
import base64
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import tarfile
from urllib.parse import urlparse

ARCHES = {'amd64', 'arm64'}
HEX256 = re.compile(r'[0-9a-f]{64}\Z')
OBJTOP = Path('/usr/obj/usr/src').resolve()


def _require(condition, message):
    if not condition:
        raise ValueError(message)


def _digest(path):
    h = hashlib.sha256()
    with Path(path).open('rb') as f:
        for block in iter(lambda: f.read(1024 * 1024), b''):
            h.update(block)
    return h.hexdigest()


def _safe_member(name, strip_prefix):
    _require(isinstance(name, str) and name and '\\' not in name and '\x00' not in name,
             'archive member must be a nonempty POSIX path')
    path = PurePosixPath(name)
    _require(not path.is_absolute() and all(p not in ('', '.', '..') for p in name.split('/')),
             'unsafe archive path: ' + name)
    prefix = PurePosixPath(strip_prefix)
    _require(path.parts[:len(prefix.parts)] == prefix.parts,
             'archive member is outside strip_prefix: ' + name)
    relative = PurePosixPath(*path.parts[len(prefix.parts):])
    _require(relative.parts, 'archive member names the strip prefix itself')
    return relative.as_posix()


def _safe_link(path, target):
    _require(isinstance(target, str) and target and not target.startswith('/') and
             '\\' not in target and '\x00' not in target,
             'SDK symlink target must be relative')
    parts = list(PurePosixPath(path).parent.parts)
    for part in target.split('/'):
        if part in ('', '.'):
            continue
        if part == '..':
            _require(parts, 'SDK symlink escapes archive root: ' + path)
            parts.pop()
        else:
            parts.append(part)


def _validate_manifest(data, manifest_path, host_arch, target_arch, allow_unsigned):
    expected = {'format', 'origin', 'archive', 'strip_prefix', 'host_arch', 'target_arch', 'files'}
    _require(isinstance(data, dict) and expected <= data.keys() and data.keys() <= expected | {'signature'},
             'bootstrap SDK manifest fields do not match format 1')
    _require(type(data['format']) is int and data['format'] == 1,
             'bootstrap SDK manifest format 1 required')
    origin = data['origin']
    _require(isinstance(origin, dict) and set(origin) == {'kind', 'uri', 'release'},
             'bootstrap origin must name kind, uri, and release')
    _require(isinstance(origin['uri'], str), 'bootstrap SDK origin URI must be a string')
    uri = urlparse(origin['uri'])
    _require(origin['kind'] == 'external-release' and uri.scheme == 'https' and uri.netloc,
             'bootstrap SDK must name an HTTPS external-release origin')
    _require(isinstance(origin['release'], str) and origin['release'].strip(),
             'bootstrap release identifier required')
    archive = data['archive']
    _require(isinstance(archive, dict) and set(archive) == {'path', 'sha256'},
             'archive must name path and sha256')
    _require(isinstance(archive['path'], str) and os.path.isabs(archive['path']),
             'bootstrap archive path must be absolute')
    archive_path = Path(archive['path']).resolve(strict=True)
    _require(archive_path.is_file(), 'bootstrap archive must be a regular file')
    _require(not archive_path.is_relative_to(OBJTOP),
             'bootstrap archive must not come from the source-tree Make OBJTOP')
    _require(isinstance(archive['sha256'], str) and HEX256.fullmatch(archive['sha256']),
             'archive sha256 must be lowercase hexadecimal')
    _require(_digest(archive_path) == archive['sha256'], 'bootstrap archive digest mismatch')
    _require(isinstance(data['host_arch'], str) and data['host_arch'] in ARCHES and
             data['host_arch'] == host_arch,
             'bootstrap host architecture does not match the execution host')
    _require(isinstance(data['target_arch'], str) and data['target_arch'] in ARCHES and
             data['target_arch'] == target_arch,
             'bootstrap target architecture does not match the requested target')
    strip_prefix = data['strip_prefix']
    _require(isinstance(strip_prefix, str) and strip_prefix and
             all(p not in ('', '.', '..') for p in strip_prefix.split('/')) and
             not strip_prefix.startswith('/'), 'safe archive strip_prefix required')
    files = data['files']
    _require(isinstance(files, list) and files, 'nonempty exact SDK file inventory required')
    declared = {}
    for record in files:
        _require(isinstance(record, dict) and set(record) == {'path', 'type', 'mode', 'sha256'},
                 'SDK file record must name path, type, mode, and sha256')
        path = record['path']
        _require(isinstance(path, str) and path and not path.startswith('/') and
                 all(p not in ('', '.', '..') for p in path.split('/')),
                 'unsafe SDK relative path')
        _require(path not in declared, 'duplicate SDK file path: ' + path)
        _require(record['type'] in ('file', 'symlink'), 'unsupported SDK member type: ' + path)
        _require(type(record['mode']) is int and 0 <= record['mode'] <= 0o7777,
                 'invalid SDK mode: ' + path)
        _require(isinstance(record['sha256'], str) and HEX256.fullmatch(record['sha256']),
                 'invalid SDK file sha256: ' + path)
        declared[path] = record
    signature = data.get('signature')
    if signature is None:
        _require(allow_unsigned, 'unsigned bootstrap SDK requires explicit allow_unsigned=True')
    else:
        _require(isinstance(signature, dict) and set(signature) == {'algorithm', 'key_id', 'value'} and
                 signature['algorithm'] == 'ed25519' and isinstance(signature['key_id'], str) and
                 signature['key_id'] and isinstance(signature['value'], str),
                 'signature must name ed25519, key_id, and base64 value')
    return archive_path, strip_prefix, declared


def verify_manifest(manifest_path, *, host_arch, target_arch, signature_verifier=None,
                    allow_unsigned=False):
    """Verify archive and exact member metadata without extracting it.

    `signature_verifier`, when supplied, is called as
    `(key_id, canonical_manifest_bytes, signature_bytes) -> bool`; key trust
    policy is deliberately owned by that caller. Without a signature, callers
    must pass `allow_unsigned=True`, and the receipt marks the result unsigned.
    """
    path = Path(manifest_path).resolve(strict=True)
    data = json.loads(path.read_text())
    archive_path, strip_prefix, declared = _validate_manifest(
        data, path, host_arch, target_arch, allow_unsigned)
    signature = data.get('signature')
    signature_verified = False
    if signature is not None:
        _require(signature_verifier is not None, 'signature present but no signature verifier was supplied')
        unsigned = dict(data)
        del unsigned['signature']
        message = (json.dumps(unsigned, sort_keys=True, separators=(',', ':')) + '\n').encode()
        try:
            signature_bytes = base64.b64decode(signature['value'], validate=True)
        except (ValueError, TypeError) as error:
            raise ValueError('signature value must be valid base64') from error
        _require(signature_verifier(signature['key_id'], message, signature_bytes),
                 'bootstrap SDK signature verification failed')
        signature_verified = True
    actual = {}
    with tarfile.open(archive_path, 'r:*') as archive:
        for member in archive:
            if member.isdir():
                directory = member.name.rstrip('/')
                if directory != strip_prefix:
                    _safe_member(directory, strip_prefix)
                continue
            relative = _safe_member(member.name, strip_prefix)
            _require(relative not in actual, 'duplicate archive member: ' + relative)
            _require(relative in declared, 'undeclared archive member: ' + relative)
            record = declared[relative]
            _require(member.isfile() or member.issym(),
                     'unsupported special/hard-link SDK member: ' + relative)
            _require(stat.S_IMODE(member.mode) == record['mode'], 'SDK mode mismatch: ' + relative)
            if member.isfile():
                _require(record['type'] == 'file', 'SDK member type mismatch: ' + relative)
                stream = archive.extractfile(member)
                _require(stream is not None, 'cannot read SDK archive member: ' + relative)
                h = hashlib.sha256()
                with stream:
                    for block in iter(lambda: stream.read(1024 * 1024), b''):
                        h.update(block)
                digest = h.hexdigest()
            elif member.issym():
                _require(record['type'] == 'symlink', 'SDK member type mismatch: ' + relative)
                _safe_link(relative, member.linkname)
                digest = hashlib.sha256(member.linkname.encode()).hexdigest()
            else:
                raise ValueError('unsupported special/hard-link SDK member: ' + relative)
            _require(digest == record['sha256'], 'SDK file digest mismatch: ' + relative)
            actual[relative] = digest
    _require(actual.keys() == declared.keys(),
             'SDK archive inventory differs from manifest (missing: %s)' %
             ', '.join(sorted(declared.keys() - actual.keys())))
    unsigned = signature is None
    return {
        'format': 1,
        'status': 'verified',
        'manifest': str(path),
        'manifest_sha256': _digest(path),
        'archive': str(archive_path),
        'archive_sha256': data['archive']['sha256'],
        'host_arch': host_arch,
        'target_arch': target_arch,
        'files': len(actual),
        'snapshot': actual,
        'signature_verified': signature_verified,
        'unsigned_explicitly_allowed': unsigned and allow_unsigned,
        'signature_key_id': signature['key_id'] if signature is not None else None,
        'external_origin': data['origin'],
    }
