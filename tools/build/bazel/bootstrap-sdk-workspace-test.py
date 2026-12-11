#!/usr/bin/env python3
"""Tests safe materialization and re-verification of external bootstrap SDKs."""
import hashlib
import json
from pathlib import Path
import tarfile
import tempfile
import unittest

import bootstrap_sdk_inputs
import bootstrap_sdk_manifest
import bootstrap_sdk_workspace as workspace


class BootstrapSdkWorkspaceTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name).resolve()
        self.out = self.root / 'out'
        self.out.mkdir()
        workspace.OBJ_ROOT = self.root
        workspace.OBJTOP = self.root / 'objtop'
        bootstrap_sdk_inputs.OBJ_ROOT = self.root
        bootstrap_sdk_inputs.OBJTOP = workspace.OBJTOP
        bootstrap_sdk_manifest.OBJTOP = workspace.OBJTOP
        self.payload = b'pinned external clang bytes\n'
        self.archive = self.root / 'seed.tar'
        self.manifest = self.root / 'manifest.json'
        self.config = self.root / 'inputs.json'
        import io
        with tarfile.open(self.archive, 'w') as tar:
            directory = tarfile.TarInfo('seed')
            directory.type = tarfile.DIRTYPE
            directory.mode = 0o755
            tar.addfile(directory)
            tool = tarfile.TarInfo('seed/bin/clang')
            tool.mode = 0o755
            tool.size = len(self.payload)
            tar.addfile(tool, io.BytesIO(self.payload))
        self.manifest.write_text(json.dumps({
            'format': 1,
            'origin': {'kind': 'external-release', 'uri': 'https://example.invalid/seed.tar',
                       'release': 'seed-1'},
            'archive': {'path': str(self.archive), 'sha256': self.digest(self.archive)},
            'strip_prefix': 'seed', 'host_arch': 'amd64', 'target_arch': 'arm64',
            'files': [{'path': 'bin/clang', 'type': 'file', 'mode': 0o755,
                       'sha256': hashlib.sha256(self.payload).hexdigest()}],
        }))
        self.config.write_text(json.dumps({'format': 1, 'manifest': str(self.manifest),
                                           'host_arch': 'amd64', 'target_arch': 'arm64',
                                           'allow_unsigned': True}))

    def tearDown(self):
        self.temp.cleanup()

    @staticmethod
    def digest(path):
        return hashlib.sha256(path.read_bytes()).hexdigest()

    def test_materializes_exact_pinned_bytes_and_verifies_receipt(self):
        sdk = self.out / 'sdk'
        receipt_path = self.out / 'receipt.json'
        receipt = workspace.materialize(self.config, sdk, receipt_path)
        self.assertEqual((sdk / 'bin/clang').read_bytes(), self.payload)
        self.assertEqual(receipt['source_input']['bootstrap_sdk']['archive_sha256'],
                         self.digest(self.archive))
        verified = workspace.verify_workspace(receipt_path, sdk,
                                              host_arch='amd64', target_arch='arm64')
        self.assertEqual(verified['workspace_inventory']['bin/clang']['sha256'],
                         hashlib.sha256(self.payload).hexdigest())

    def test_modified_materialized_bytes_fail_verification(self):
        sdk = self.out / 'sdk'
        receipt_path = self.out / 'receipt.json'
        workspace.materialize(self.config, sdk, receipt_path)
        (sdk / 'bin/clang').write_bytes(b'changed')
        with self.assertRaisesRegex(ValueError, 'workspace changed'):
            workspace.verify_workspace(receipt_path, sdk, host_arch='amd64', target_arch='arm64')

    def test_receipt_architecture_mismatch_fails(self):
        sdk = self.out / 'sdk'
        receipt_path = self.out / 'receipt.json'
        workspace.materialize(self.config, sdk, receipt_path)
        with self.assertRaisesRegex(ValueError, 'architecture mismatch'):
            workspace.verify_workspace(receipt_path, sdk, host_arch='amd64', target_arch='amd64')

    def test_rejects_workspace_under_make_objtop(self):
        objtop = self.root / 'objtop'
        objtop.mkdir()
        with self.assertRaisesRegex(ValueError, '/usr/obj'):
            workspace.materialize(self.config, objtop / 'sdk', objtop / 'receipt.json')

    def test_failed_extraction_leaves_no_workspace_or_receipt(self):
        # A symlink cannot serve as a parent for a later archive member.
        import io
        with tarfile.open(self.archive, 'w') as tar:
            directory = tarfile.TarInfo('seed')
            directory.type = tarfile.DIRTYPE
            tar.addfile(directory)
            link = tarfile.TarInfo('seed/bin')
            link.type = tarfile.SYMTYPE
            link.linkname = 'elsewhere'
            link.mode = 0o777
            tar.addfile(link)
        # Refresh archive digest and declare exactly these members. Verification
        # accepts the safe relative link, while the materializer catches its
        # attempted child before creating files.
        self.manifest.write_text(json.dumps({
            'format': 1,
            'origin': {'kind': 'external-release', 'uri': 'https://example.invalid/seed.tar',
                       'release': 'seed-1'},
            'archive': {'path': str(self.archive), 'sha256': self.digest(self.archive)},
            'strip_prefix': 'seed', 'host_arch': 'amd64', 'target_arch': 'arm64',
            'files': [{'path': 'bin', 'type': 'symlink', 'mode': 0o777,
                       'sha256': hashlib.sha256(b'elsewhere').hexdigest()},
                      {'path': 'bin/clang', 'type': 'file', 'mode': 0o755,
                       'sha256': hashlib.sha256(self.payload).hexdigest()}],
        }))
        with tarfile.open(self.archive, 'a') as tar:
            child = tarfile.TarInfo('seed/bin/clang')
            child.mode = 0o755
            child.size = len(self.payload)
            tar.addfile(child, io.BytesIO(self.payload))
        # The appended archive changes its digest; make a fresh correct manifest.
        data = json.loads(self.manifest.read_text())
        data['archive']['sha256'] = self.digest(self.archive)
        self.manifest.write_text(json.dumps(data))
        sdk = self.out / 'sdk'
        receipt_path = self.out / 'receipt.json'
        with self.assertRaisesRegex(ValueError, 'below a symlink'):
            workspace.materialize(self.config, sdk, receipt_path)
        self.assertFalse(sdk.exists())
        self.assertFalse(receipt_path.exists())


if __name__ == '__main__':
    unittest.main()
