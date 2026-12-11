#!/usr/bin/env python3
"""Ephemeral-key tests for the pinned Ed25519 trust policy."""
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

import bootstrap_sdk_trust


class BootstrapSdkTrustTest(unittest.TestCase):
    def setUp(self):
        if shutil.which('openssl') is None:
            self.skipTest('OpenSSL unavailable')
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.private = self.root / 'private.pem'
        self.public = self.root / 'public.pem'
        subprocess.run(['openssl', 'genpkey', '-algorithm', 'ED25519',
                        '-out', str(self.private)], check=True)
        subprocess.run(['openssl', 'pkey', '-in', str(self.private), '-pubout',
                        '-out', str(self.public)], check=True)
        self.policy = self.root / 'trust.json'
        self.policy.write_text(json.dumps({'format': 1, 'keys': [
            {'key_id': 'ephemeral-test-key', 'public_key': str(self.public)}
        ]}, sort_keys=True) + '\n')
        self.policy_digest = hashlib.sha256(self.policy.read_bytes()).hexdigest()
        self.message = b'canonical manifest fixture\n'
        self.signature = self.root / 'signature'
        msg = self.root / 'message'
        msg.write_bytes(self.message)
        subprocess.run(['openssl', 'pkeyutl', '-sign', '-inkey', str(self.private),
                        '-rawin', '-in', str(msg), '-out', str(self.signature)], check=True)

    def tearDown(self):
        self.temp.cleanup()

    def test_verifies_ephemeral_key_and_binds_key_and_policy_digests(self):
        verify, metadata = bootstrap_sdk_trust.load_trust_store(
            self.policy, self.policy_digest)
        self.assertTrue(verify('ephemeral-test-key', self.message, self.signature.read_bytes()))
        self.assertEqual(metadata['policy_sha256'], self.policy_digest)
        self.assertEqual(metadata['key_sha256'], {
            'ephemeral-test-key': hashlib.sha256(self.public.read_bytes()).hexdigest()})

    def test_rejects_unknown_key_id_and_malformed_signature(self):
        verify, _ = bootstrap_sdk_trust.load_trust_store(self.policy, self.policy_digest)
        with self.assertRaisesRegex(ValueError, 'unknown'):
            verify('unknown', self.message, self.signature.read_bytes())
        with self.assertRaisesRegex(ValueError, '64 bytes'):
            verify('ephemeral-test-key', self.message, b'bad')

    def test_rejects_bad_signature_and_policy_digest(self):
        verify, _ = bootstrap_sdk_trust.load_trust_store(self.policy, self.policy_digest)
        self.assertFalse(verify('ephemeral-test-key', self.message + b'tamper',
                                self.signature.read_bytes()))
        with self.assertRaisesRegex(ValueError, 'policy digest mismatch'):
            bootstrap_sdk_trust.load_trust_store(self.policy, '0' * 64)


if __name__ == '__main__':
    unittest.main()
