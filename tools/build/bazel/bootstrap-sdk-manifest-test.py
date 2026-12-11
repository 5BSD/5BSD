#!/usr/bin/env python3
"""Tests for the external bootstrap SDK archive input contract."""
import hashlib
import json
from pathlib import Path
import stat
import tarfile
import tempfile
import unittest

import bootstrap_sdk_manifest as sdk


class BootstrapSdkManifestTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.archive = self.root / 'bootstrap.tar'
        self.manifest = self.root / 'manifest.json'
        self.payload = b'externally pinned bootstrap compiler fixture\n'
        self.link = 'bin/cc'
        with tarfile.open(self.archive, 'w') as archive:
            directory = tarfile.TarInfo('seed')
            directory.type = tarfile.DIRTYPE
            directory.mode = 0o755
            archive.addfile(directory)
            tool = tarfile.TarInfo('seed/bin/compiler')
            tool.mode = 0o755
            tool.size = len(self.payload)
            import io
            archive.addfile(tool, io.BytesIO(self.payload))
            link = tarfile.TarInfo('seed/bin/cc')
            link.type = tarfile.SYMTYPE
            link.mode = 0o777
            link.linkname = 'compiler'
            archive.addfile(link)
        self.base = {
            'format': 1,
            'origin': {'kind': 'external-release', 'uri': 'https://example.invalid/sdk.tar', 'release': 'test-r1'},
            'archive': {'path': str(self.archive), 'sha256': self.digest(self.archive)},
            'strip_prefix': 'seed',
            'host_arch': 'amd64',
            'target_arch': 'arm64',
            'files': [
                {'path': 'bin/compiler', 'type': 'file', 'mode': 0o755,
                 'sha256': hashlib.sha256(self.payload).hexdigest()},
                {'path': 'bin/cc', 'type': 'symlink', 'mode': 0o777,
                 'sha256': hashlib.sha256(b'compiler').hexdigest()},
            ],
        }

    def tearDown(self):
        self.temp.cleanup()

    @staticmethod
    def digest(path):
        return hashlib.sha256(path.read_bytes()).hexdigest()

    def write_manifest(self, data=None):
        self.manifest.write_text(json.dumps(self.base if data is None else data))
        return self.manifest

    def verify(self, **kwargs):
        manifest = kwargs.pop('manifest', None)
        return sdk.verify_manifest(self.write_manifest(manifest), host_arch='amd64',
                                   target_arch='arm64', **kwargs)

    def test_verifies_archive_inventory_modes_symlinks_and_cross_arch(self):
        result = self.verify(allow_unsigned=True)
        self.assertEqual(result['status'], 'verified')
        self.assertEqual(result['files'], 2)
        self.assertEqual(result['host_arch'], 'amd64')
        self.assertEqual(result['target_arch'], 'arm64')
        self.assertFalse(result['signature_verified'])
        self.assertTrue(result['unsigned_explicitly_allowed'])

    def test_unsigned_requires_explicit_permission(self):
        with self.assertRaisesRegex(ValueError, 'allow_unsigned'):
            self.verify()

    def test_signature_trust_is_explicit_and_bound_to_canonical_manifest(self):
        data = dict(self.base)
        data['signature'] = {'algorithm': 'ed25519', 'key_id': 'release-key-1', 'value': 'AQID'}
        seen = {}

        def verifier(key_id, message, signature):
            seen.update(key_id=key_id, message=message, signature=signature)
            return key_id == 'release-key-1' and signature == b'\x01\x02\x03'

        self.assertTrue(self.verify(allow_unsigned=False, signature_verifier=verifier,
                                    manifest=data)['signature_verified'])
        self.assertIn(b'"target_arch":"arm64"', seen['message'])
        with self.assertRaisesRegex(ValueError, 'no signature verifier'):
            self.verify(manifest=data)

    def test_rejects_architecture_mode_digest_and_inventory_mismatch(self):
        with self.assertRaisesRegex(ValueError, 'execution host'):
            self.verify(manifest={**self.base, 'host_arch': 'arm64'}, allow_unsigned=True)
        wrong_mode = json.loads(json.dumps(self.base))
        wrong_mode['files'][0]['mode'] = stat.S_IMODE(0o644)
        with self.assertRaisesRegex(ValueError, 'mode mismatch'):
            self.verify(manifest=wrong_mode, allow_unsigned=True)
        wrong_hash = json.loads(json.dumps(self.base))
        wrong_hash['files'][0]['sha256'] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'digest mismatch'):
            self.verify(manifest=wrong_hash, allow_unsigned=True)
        missing = json.loads(json.dumps(self.base))
        missing['files'].pop()
        with self.assertRaisesRegex(ValueError, 'undeclared archive member'):
            self.verify(manifest=missing, allow_unsigned=True)

    def test_rejects_source_tree_make_objtop_and_non_https_origin(self):
        data = json.loads(json.dumps(self.base))
        old_objtop = sdk.OBJTOP
        make_objtop = self.root / 'obj' / 'usr' / 'src'
        make_objtop.mkdir(parents=True)
        forbidden_archive = make_objtop / 'world.tar'
        forbidden_archive.write_bytes(self.archive.read_bytes())
        sdk.OBJTOP = make_objtop
        data['archive']['path'] = str(forbidden_archive)
        try:
            with self.assertRaisesRegex(ValueError, 'Make OBJTOP'):
                self.verify(manifest=data, allow_unsigned=True)
        finally:
            sdk.OBJTOP = old_objtop
        data = json.loads(json.dumps(self.base))
        data['origin']['uri'] = 'file:///tmp/sdk.tar'
        with self.assertRaisesRegex(ValueError, 'HTTPS'):
            self.verify(manifest=data, allow_unsigned=True)

    def test_rejects_parent_escape_and_unsupported_archive_members(self):
        bad = json.loads(json.dumps(self.base))
        bad['files'][0]['path'] = '../compiler'
        with self.assertRaisesRegex(ValueError, 'unsafe SDK relative path'):
            self.verify(manifest=bad, allow_unsigned=True)
        with self.assertRaisesRegex(ValueError, 'archive member'):
            sdk._safe_member('seed/bin/compiler\x00suffix', 'seed')
        with self.assertRaisesRegex(ValueError, 'symlink target'):
            sdk._safe_link('bin/cc', 'compiler\x00suffix')
        with tarfile.open(self.archive, 'w') as archive:
            device = tarfile.TarInfo('seed/dev/null')
            device.type = tarfile.CHRTYPE
            archive.addfile(device)
        data = json.loads(json.dumps(self.base))
        data['archive']['sha256'] = self.digest(self.archive)
        data['files'] = [{'path': 'dev/null', 'type': 'file', 'mode': 0o600,
                          'sha256': '0' * 64}]
        with self.assertRaisesRegex(ValueError, 'unsupported special/hard-link'):
            self.verify(manifest=data, allow_unsigned=True)


if __name__ == '__main__':
    unittest.main()
