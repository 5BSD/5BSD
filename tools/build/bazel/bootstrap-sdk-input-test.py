#!/usr/bin/env python3
"""Tests the versioned external bootstrap SDK input/receipt boundary."""
import hashlib
import json
from pathlib import Path
import tempfile
import tarfile
import unittest

import bootstrap_sdk_inputs as inputs


class BootstrapSdkInputsTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.archive = self.root / 'external-sdk.tar'
        self.manifest = self.root / 'manifest.json'
        self.config = self.root / 'inputs.json'
        self.payload = b'pinned bootstrap clang bytes\n'
        with tarfile.open(self.archive, 'w') as archive:
            directory = tarfile.TarInfo('sdk')
            directory.type = tarfile.DIRTYPE
            directory.mode = 0o755
            archive.addfile(directory)
            tool = tarfile.TarInfo('sdk/bin/clang')
            tool.mode = 0o755
            tool.size = len(self.payload)
            import io
            archive.addfile(tool, io.BytesIO(self.payload))
        self.manifest_data = {
            'format': 1,
            'origin': {'kind': 'external-release', 'uri': 'https://example.invalid/sdk.tar', 'release': 'sdk-r1'},
            'archive': {'path': str(self.archive), 'sha256': self.digest(self.archive)},
            'strip_prefix': 'sdk',
            'host_arch': 'amd64',
            'target_arch': 'arm64',
            'files': [{'path': 'bin/clang', 'type': 'file', 'mode': 0o755,
                       'sha256': hashlib.sha256(self.payload).hexdigest()}],
        }
        self.write_manifest()
        self.config_data = {'format': 1, 'manifest': str(self.manifest),
                            'host_arch': 'amd64', 'target_arch': 'arm64',
                            'allow_unsigned': True}
        self.write_config()

    def tearDown(self):
        self.temp.cleanup()

    @staticmethod
    def digest(path):
        return hashlib.sha256(path.read_bytes()).hexdigest()

    def write_manifest(self):
        self.manifest.write_text(json.dumps(self.manifest_data))

    def write_config(self):
        self.config.write_text(json.dumps(self.config_data))

    def test_returns_input_and_archive_bound_receipt(self):
        receipt = inputs.verify_input(self.config)
        self.assertEqual(receipt['format'], 1)
        self.assertEqual(receipt['kind'], 'external-bootstrap-sdk-input')
        self.assertEqual(receipt['status'], 'verified')
        self.assertEqual(receipt['bootstrap_sdk']['target_arch'], 'arm64')
        self.assertEqual(receipt['bootstrap_sdk']['snapshot']['bin/clang'],
                         hashlib.sha256(self.payload).hexdigest())
        self.assertEqual(receipt['input_sha256'], self.digest(self.config))

    def test_writes_verified_receipt_only_after_all_inputs_pass(self):
        original = inputs.OBJ_ROOT
        inputs.OBJ_ROOT = self.root.resolve()
        output_dir = self.root / 'out'
        output_dir.mkdir()
        output = output_dir / 'sdk-receipt.json'
        try:
            result = inputs.prepare(self.config, output)
            self.assertEqual(result, output)
            receipt = json.loads(output.read_text())
            self.assertEqual(receipt['status'], 'verified')
            self.config_data['target_arch'] = 'amd64'
            self.write_config()
            failed_output = output_dir / 'must-not-exist.json'
            with self.assertRaisesRegex(ValueError, 'requested target'):
                inputs.prepare(self.config, failed_output)
            self.assertFalse(failed_output.exists())
        finally:
            inputs.OBJ_ROOT = original

    def test_mismatched_target_host_archive_hash_and_signature_fail(self):
        for field, value, message in (
                ('target_arch', 'amd64', 'requested target'),
                ('host_arch', 'arm64', 'execution host')):
            self.config_data[field] = value
            self.write_config()
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, message):
                inputs.verify_input(self.config)
            self.config_data[field] = 'arm64' if field == 'target_arch' else 'amd64'
        self.write_config()
        self.manifest_data['archive']['sha256'] = '0' * 64
        self.write_manifest()
        with self.assertRaisesRegex(ValueError, 'archive digest mismatch'):
            inputs.verify_input(self.config)
        self.manifest_data['archive']['sha256'] = self.digest(self.archive)
        self.manifest_data['signature'] = {'algorithm': 'ed25519', 'key_id': 'release', 'value': 'AQID'}
        self.write_manifest()
        with self.assertRaisesRegex(ValueError, 'no signature verifier'):
            inputs.verify_input(self.config)

    def test_rejects_make_objtop_manifest_before_receipt_generation(self):
        original = inputs.OBJTOP
        fake_objtop = self.root / 'obj' / 'usr' / 'src'
        fake_objtop.mkdir(parents=True)
        copied = fake_objtop / 'manifest.json'
        copied.write_bytes(self.manifest.read_bytes())
        inputs.OBJTOP = fake_objtop
        try:
            self.config_data['manifest'] = str(copied)
            self.write_config()
            with self.assertRaisesRegex(ValueError, 'Make OBJTOP'):
                inputs.verify_input(self.config)
        finally:
            inputs.OBJTOP = original

    def test_bad_input_fails_before_receipt_write_or_action(self):
        self.config_data['target_arch'] = 'amd64'
        self.write_config()
        receipt_path = self.root / 'receipt.json'
        with self.assertRaisesRegex(ValueError, 'requested target'):
            inputs.prepare(self.config, receipt_path)
        self.assertFalse(receipt_path.exists())


if __name__ == '__main__':
    unittest.main()
