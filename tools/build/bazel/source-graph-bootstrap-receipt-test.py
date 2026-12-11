#!/usr/bin/env python3
"""Tests external bootstrap toolchain-receipt workspace binding."""
import base64
import hashlib
import json
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest

import bootstrap_sdk_trust
import bootstrap_sdk_workspace
import source_graph


class ExternalToolchainReceiptTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name).resolve()
        self.sdk = self.root / 'sdk'
        self.sdk.mkdir()
        self.receipt = self.sdk / 'toolchain-receipt.json'
        self.receipt.write_text('{}\n')
        self.inventory = {'toolchain-receipt.json': {'type': 'file', 'sha256': 'fixture'}}

    def tearDown(self):
        self.temp.cleanup()

    def verify(self, path, inventory=None):
        return source_graph.external_toolchain_receipt_path(
            path, self.sdk, self.inventory if inventory is None else inventory,
            obj_root=self.root)

    def test_accepts_receipt_covered_by_materialized_sdk_inventory(self):
        self.assertEqual(self.verify(self.receipt), self.receipt)

    def test_rejects_make_objtop_or_other_external_receipt(self):
        make_objtop = self.root / 'obj' / 'usr' / 'src'
        make_objtop.mkdir(parents=True)
        make_receipt = make_objtop / 'toolchain-receipt.json'
        make_receipt.write_text('{}\n')
        with self.assertRaisesRegex(ValueError, 'inside its verified'):
            self.verify(make_receipt)

    def test_rejects_receipt_missing_from_archive_inventory(self):
        with self.assertRaisesRegex(ValueError, 'not covered'):
            self.verify(self.receipt, {})

    def test_rejects_receipt_symlink(self):
        link = self.sdk / 'receipt-link.json'
        link.symlink_to(self.receipt.name)
        self.inventory['receipt-link.json'] = {'type': 'symlink', 'sha256': 'fixture'}
        with self.assertRaisesRegex(ValueError, 'cannot be a symlink'):
            self.verify(link)

    def test_bootstrap_summary_reports_architecture_and_explicit_trust_mode(self):
        receipt = {'source_input': {'bootstrap_sdk': {
            'host_arch': 'amd64', 'target_arch': 'arm64',
            'manifest_sha256': 'a' * 64, 'archive_sha256': 'b' * 64,
            'signature_verified': False,
            'unsigned_explicitly_allowed': True,
        }}}
        summary = source_graph.bootstrap_sdk_summary(receipt)
        self.assertEqual(summary['status'], 'verified')
        self.assertEqual(summary['host_architecture'], 'amd64')
        self.assertEqual(summary['target_architecture'], 'arm64')
        self.assertEqual(summary['trust_mode'], 'explicitly-allowed-unsigned')
        self.assertIs(summary['signature_verified'], False)

    def test_bootstrap_summary_rejects_ambiguous_trust_mode(self):
        receipt = {'source_input': {'bootstrap_sdk': {
            'host_arch': 'amd64', 'target_arch': 'amd64',
            'manifest_sha256': 'a' * 64, 'archive_sha256': 'b' * 64,
            'signature_verified': False, 'unsigned_explicitly_allowed': False,
        }}}
        with self.assertRaisesRegex(ValueError, 'trust mode is inconsistent'):
            source_graph.bootstrap_sdk_summary(receipt)


class SignedBootstrapSourceGraphTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(dir='/usr/obj')
        self.root = Path(self.temp.name).resolve()
        self.private = self.root / 'private.pem'
        self.public = self.root / 'public.pem'
        subprocess.run(['openssl', 'genpkey', '-algorithm', 'ED25519',
                        '-out', str(self.private)], check=True)
        subprocess.run(['openssl', 'pkey', '-in', str(self.private), '-pubout',
                        '-out', str(self.public)], check=True)
        self.archive = self.root / 'sdk.tar'
        self.manifest = self.root / 'manifest.json'
        self.input = self.root / 'input.json'
        self.workspace = self.root / 'workspace'
        self.receipt = self.root / 'workspace-receipt.json'
        self.policy = self.root / 'trust.json'
        self.file_bytes = b'bootstrap SDK fixture\n'
        with tarfile.open(self.archive, 'w') as tar:
            info = tarfile.TarInfo('sdk-root/toolchain/toolchain-receipt.json')
            info.mode = 0o644
            info.size = len(self.file_bytes)
            import io
            tar.addfile(info, io.BytesIO(self.file_bytes))
        file_record = {
            'path': 'toolchain/toolchain-receipt.json', 'type': 'file',
            'mode': 0o644, 'sha256': hashlib.sha256(self.file_bytes).hexdigest(),
        }
        self.manifest_data = {
            'format': 1,
            'origin': {'kind': 'external-release', 'uri': 'https://example.invalid/sdk',
                       'release': 'test-fixture'},
            'archive': {'path': str(self.archive),
                        'sha256': hashlib.sha256(self.archive.read_bytes()).hexdigest()},
            'strip_prefix': 'sdk-root', 'host_arch': 'amd64',
            'target_arch': 'amd64', 'files': [file_record],
        }
        self.sign_manifest()
        self.write_policy('ephemeral-test-key')
        self.input.write_text(json.dumps({
            'format': 1, 'manifest': str(self.manifest), 'host_arch': 'amd64',
            'target_arch': 'amd64', 'allow_unsigned': False,
        }))
        config = {
            'bootstrap-sdk-trust-store': str(self.policy),
            'bootstrap-sdk-trust-policy-sha256': self.policy_digest,
        }
        verifier, _ = bootstrap_sdk_trust.load_trust_store(
            config['bootstrap-sdk-trust-store'], config['bootstrap-sdk-trust-policy-sha256'])
        bootstrap_sdk_workspace.materialize(
            self.input, self.workspace, self.receipt, signature_verifier=verifier)
        self.config = config

    def tearDown(self):
        self.temp.cleanup()

    def sign_manifest(self):
        unsigned = dict(self.manifest_data)
        canonical = (json.dumps(unsigned, sort_keys=True, separators=(',', ':')) + '\n').encode()
        message = self.root / 'signed-message'
        signature = self.root / 'signed-value'
        message.write_bytes(canonical)
        subprocess.run(['openssl', 'pkeyutl', '-sign', '-inkey', str(self.private,
                        ), '-rawin', '-in', str(message), '-out', str(signature)], check=True)
        self.manifest_data['signature'] = {
            'algorithm': 'ed25519', 'key_id': 'ephemeral-test-key',
            'value': base64.b64encode(signature.read_bytes()).decode(),
        }
        self.manifest.write_text(json.dumps(self.manifest_data, sort_keys=True) + '\n')

    def write_policy(self, key_id):
        self.policy.write_text(json.dumps({'format': 1, 'keys': [
            {'key_id': key_id, 'public_key': str(self.public)},
        ]}, sort_keys=True) + '\n')
        self.policy_digest = hashlib.sha256(self.policy.read_bytes()).hexdigest()

    def verify(self):
        return source_graph.verify_external_bootstrap_sdk(
            self.config, self.receipt, self.workspace,
            host_arch='amd64', target_arch='amd64')

    def test_signed_sdk_verifies_through_source_graph_with_bound_key_evidence(self):
        receipt = self.verify()
        sdk = receipt['source_input']['bootstrap_sdk']
        summary = source_graph.bootstrap_sdk_summary(receipt)
        self.assertTrue(sdk['signature_verified'])
        self.assertEqual(summary['trust_mode'], 'verifier-backed-signature')
        self.assertEqual(receipt['trust']['key_id'], 'ephemeral-test-key')
        self.assertEqual(receipt['trust']['key_sha256'],
                         hashlib.sha256(self.public.read_bytes()).hexdigest())
        self.assertEqual(receipt['trust']['policy_sha256'], self.policy_digest)

    def test_source_graph_rejects_unknown_key_and_bad_signature(self):
        self.write_policy('different-ephemeral-key')
        self.config['bootstrap-sdk-trust-policy-sha256'] = self.policy_digest
        with self.assertRaisesRegex(ValueError, 'unknown bootstrap SDK signature key id'):
            self.verify()

        self.write_policy('ephemeral-test-key')
        self.config['bootstrap-sdk-trust-policy-sha256'] = self.policy_digest
        self.manifest_data['signature']['value'] = base64.b64encode(b'X' * 64).decode()
        self.manifest.write_text(json.dumps(self.manifest_data, sort_keys=True) + '\n')
        with self.assertRaisesRegex(ValueError, 'signature verification failed'):
            self.verify()


if __name__ == '__main__':
    unittest.main()
