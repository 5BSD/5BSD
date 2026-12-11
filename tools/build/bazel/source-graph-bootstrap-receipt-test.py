#!/usr/bin/env python3
"""Tests external bootstrap toolchain-receipt workspace binding."""
from pathlib import Path
import tempfile
import unittest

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


if __name__ == '__main__':
    unittest.main()
