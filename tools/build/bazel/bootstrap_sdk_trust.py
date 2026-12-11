# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Kory Heard
"""Explicit, digest-pinned Ed25519 trust policy for bootstrap SDK manifests."""
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

HEX256 = re.compile(r'[0-9a-f]{64}\Z')


def load_trust_store(path, expected_sha256):
    """Return verifier and metadata for an exact format-1 key policy.

    Ed25519 verification uses the maintained OpenSSL command-line primitive.
    The policy digest covers the exact JSON bytes; each public key is separately
    hashed and must be an absolute path outside source-tree OBJTOP.
    """
    policy_path = Path(path).resolve(strict=True)
    if not isinstance(expected_sha256, str) or not HEX256.fullmatch(expected_sha256):
        raise ValueError('bootstrap SDK trust policy digest mismatch')
    policy_bytes = policy_path.read_bytes()
    # Parse the same byte snapshot whose digest was checked above. The policy
    # path is checked again by source_graph before and after Bazel actions.
    if hashlib.sha256(policy_bytes).hexdigest() != expected_sha256:
        raise ValueError('bootstrap SDK trust policy digest mismatch')
    policy = json.loads(policy_bytes)
    if (not isinstance(policy, dict) or set(policy) != {'format', 'keys'} or
            type(policy['format']) is not int or policy['format'] != 1 or
            not isinstance(policy['keys'], list) or not policy['keys']):
        raise ValueError('exact bootstrap SDK trust policy format 1 required')
    openssl = shutil.which('openssl')
    if openssl is None:
        raise ValueError('OpenSSL is required for Ed25519 bootstrap SDK verification')
    keys = {}
    objtop = Path('/usr/obj/usr/src').resolve()
    key_digests = {}
    key_paths = {}
    key_bytes = {}
    for item in policy['keys']:
        if (not isinstance(item, dict) or set(item) != {'key_id', 'public_key'} or
                not isinstance(item['key_id'], str) or not item['key_id'] or
                item['key_id'] in keys or not isinstance(item['public_key'], str) or
                not Path(item['public_key']).is_absolute()):
            raise ValueError('trust keys require unique key_id and absolute public_key path')
        key = Path(item['public_key']).resolve(strict=True)
        if not key.is_file() or key.is_relative_to(objtop):
            raise ValueError('bootstrap SDK public key must be a regular external file')
        key_data = key.read_bytes()
        keys[item['key_id']] = key
        key_digests[item['key_id']] = hashlib.sha256(key_data).hexdigest()
        key_paths[item['key_id']] = str(key)
        key_bytes[item['key_id']] = key_data

    def verify(key_id, message, signature):
        key = keys.get(key_id)
        if key is None:
            raise ValueError('unknown bootstrap SDK signature key id: ' + str(key_id))
        if len(signature) != 64:
            raise ValueError('Ed25519 signature must be exactly 64 bytes')
        with tempfile.TemporaryDirectory(prefix='bootstrap-sdk-ed25519-') as directory:
            root = Path(directory)
            message_path, signature_path = root / 'message', root / 'signature'
            message_path.write_bytes(message)
            signature_path.write_bytes(signature)
            key_path = root / 'public.pem'
            key_path.write_bytes(key_bytes[key_id])
            result = subprocess.run(
                [openssl, 'pkeyutl', '-verify', '-pubin', '-inkey', str(key_path),
                 '-rawin', '-in', str(message_path), '-sigfile', str(signature_path)],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
        return result.returncode == 0

    return verify, {'path': str(policy_path), 'policy_sha256': expected_sha256,
                    'key_sha256': key_digests, 'key_paths': key_paths}
