# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Kory Heard
"""Validate a versioned external bootstrap SDK input and write its receipt."""
import hashlib
import json
import os
from pathlib import Path
import tempfile

import bootstrap_sdk_manifest

OBJ_ROOT = Path('/usr/obj').resolve()
OBJTOP = Path('/usr/obj/usr/src').resolve()


def digest(path):
    with Path(path).open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def verify_input(config_path, *, signature_verifier=None):
    path = Path(config_path).resolve(strict=True)
    if path.is_relative_to(OBJTOP):
        raise ValueError('bootstrap SDK input manifest must not come from source-tree Make OBJTOP')
    config = json.loads(path.read_text())
    required = {'format', 'manifest', 'host_arch', 'target_arch', 'allow_unsigned'}
    if (not isinstance(config, dict) or set(config) != required or
            type(config['format']) is not int or config['format'] != 1):
        raise ValueError('exact bootstrap SDK input format 1 required')
    if type(config['allow_unsigned']) is not bool:
        raise ValueError('allow_unsigned must be an explicit boolean')
    if not isinstance(config['manifest'], str) or not config['manifest']:
        raise ValueError('bootstrap SDK manifest path required')
    manifest = Path(config['manifest'])
    if not manifest.is_absolute():
        raise ValueError('bootstrap SDK manifest path must be absolute')
    manifest = manifest.resolve(strict=True)
    if manifest.is_relative_to(OBJTOP):
        raise ValueError('bootstrap SDK manifest must not come from source-tree Make OBJTOP')
    result = bootstrap_sdk_manifest.verify_manifest(
        manifest, host_arch=config['host_arch'], target_arch=config['target_arch'],
        signature_verifier=signature_verifier, allow_unsigned=config['allow_unsigned'])
    return {
        'format': 1,
        'kind': 'external-bootstrap-sdk-input',
        'status': 'verified',
        'input': str(path),
        'input_sha256': digest(path),
        'bootstrap_sdk': result,
    }


def prepare(config_path, receipt_path, *, signature_verifier=None):
    """Verify first, then atomically write a fresh receipt under `/usr/obj`."""
    receipt = verify_input(config_path, signature_verifier=signature_verifier)
    requested = Path(receipt_path)
    if not requested.is_absolute():
        raise ValueError('bootstrap SDK receipt path must be absolute')
    parent = requested.parent.resolve(strict=True)
    output = parent / requested.name
    if (not parent.is_relative_to(OBJ_ROOT) or parent == OBJ_ROOT or
            output.exists() or requested.is_symlink()):
        raise ValueError('fresh bootstrap SDK receipt path below /usr/obj required')
    payload = (json.dumps(receipt, sort_keys=True, indent=2) + '\n').encode()
    fd, temporary = tempfile.mkstemp(prefix='.bootstrap-sdk-receipt-', dir=parent)
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.link(temporary, output)
    finally:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
    return output
