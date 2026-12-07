#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
"""Focused tests for build-bsd source and stage provenance records."""

import importlib.util
import hashlib
import json
import os
import pathlib
import subprocess
import tempfile
import tarfile
import unittest
from unittest import mock


HERE = pathlib.Path(__file__).resolve().parent
HELPER = next(path for path in (HERE / 'source-provenance.py',
                                HERE.parent / 'source-provenance.py') if path.exists())
SPEC = importlib.util.spec_from_file_location('source_provenance', HELPER)
provenance = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(provenance)


class SourceProvenanceTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.temp.name)
        self.source = self.root / 'source'
        self.source.mkdir()
        self.git('init', '-q')
        self.git('config', 'user.email', 'test@example.invalid')
        self.git('config', 'user.name', 'Source Provenance Test')
        (self.source / 'tracked.c').write_text('int value = 1;\n')
        self.git('add', 'tracked.c')
        self.git('commit', '-qm', 'fixture')

    def tearDown(self):
        self.temp.cleanup()

    def git(self, *args):
        return subprocess.run(['git', '-C', str(self.source), *args], check=True,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout

    def test_clean_and_dirty_state_include_untracked_content(self):
        clean = self.root / 'clean.json'
        provenance.capture(self.source, clean)
        first = json.loads(clean.read_text())
        self.assertEqual(first['worktree'], 'clean')
        self.assertRegex(first['git_commit'], r'^[0-9a-f]{40,64}$')
        (self.source / 'tracked.c').write_text('int value = 2;\n')
        (self.source / 'new.c').write_text('int new_value;\n')
        dirty = self.root / 'dirty.json'
        provenance.capture(self.source, dirty)
        second = json.loads(dirty.read_text())
        self.assertEqual(second['worktree'], 'dirty')
        self.assertNotEqual(second['tracked_diff_sha256'], first['tracked_diff_sha256'])
        self.assertEqual(len(second['untracked_files']), 1)
        self.assertRegex(second['untracked_files'][0]['sha256'], r'^[0-9a-f]{64}$')

    def test_git_environment_cannot_name_another_checkout(self):
        other = self.root / 'other'
        other.mkdir()
        for args in (('init', '-q'), ('config', 'user.email', 't@example.invalid'),
                     ('config', 'user.name', 'Other')):
            subprocess.run(['git', '-C', str(other), *args], check=True)
        (other / 'other.c').write_text('int other;\n')
        subprocess.run(['git', '-C', str(other), 'add', 'other.c'], check=True)
        subprocess.run(['git', '-C', str(other), 'commit', '-qm', 'other'], check=True)
        own = self.git('rev-parse', 'HEAD').decode().strip()
        foreign = subprocess.run(['git', '-C', str(other), 'rev-parse', 'HEAD'], check=True,
                                 stdout=subprocess.PIPE).stdout.decode().strip()
        self.assertNotEqual(own, foreign)
        saved = {key: os.environ.get(key) for key in ('GIT_DIR', 'GIT_WORK_TREE')}
        os.environ['GIT_DIR'] = str(other / '.git')
        os.environ['GIT_WORK_TREE'] = str(other)
        try:
            receipt = self.root / 'env.json'
            provenance.capture(self.source, receipt)
        finally:
            for key, value in saved.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value
        self.assertEqual(json.loads(receipt.read_text())['git_commit'], own)

    def test_stage_digest_binds_payload_mode_and_symlink_target(self):
        source_receipt = self.root / 'receipt.json'
        provenance.capture(self.source, source_receipt)
        stage = self.root / 'stage'
        stage.mkdir()
        (stage / 'kernel').write_bytes(b'kernel-a')
        os.chmod(stage / 'kernel', 0o755)
        (stage / 'link').symlink_to('kernel')
        provenance.finalize(source_receipt, stage, self.source)
        receipt = json.loads(source_receipt.read_text())
        self.assertEqual(receipt['stage_tree']['entries'], 2)
        self.assertTrue(receipt['source_tree_stable'])
        first_digest = receipt['stage_tree']['sha256']
        (stage / 'kernel').write_bytes(b'kernel-b')
        second_digest = provenance.tree_digest(stage)['sha256']
        self.assertNotEqual(first_digest, second_digest)
        with self.assertRaisesRegex(ValueError, 'already has'):
            provenance.finalize(source_receipt, stage, self.source)

    def test_source_only_finalize_records_stable_source_without_fake_stage(self):
        receipt = self.root / 'source-only.json'
        provenance.capture(self.source, receipt)
        provenance.finalize(receipt, None, self.source)
        result = json.loads(receipt.read_text())
        self.assertTrue(result['source_tree_stable'])
        self.assertNotIn('stage_tree', result)

    def test_changed_source_is_recorded_and_rejected(self):
        receipt = self.root / 'changing.json'
        provenance.capture(self.source, receipt)
        stage = self.root / 'stage'
        stage.mkdir()
        (self.source / 'tracked.c').write_text('int value = 9;\n')
        with self.assertRaisesRegex(ValueError, 'source or build tool changed'):
            provenance.finalize(receipt, stage, self.source)
        result = json.loads(receipt.read_text())
        self.assertFalse(result['source_tree_stable'])
        self.assertIn('source_end', result)

    def test_capture_is_exclusive(self):
        receipt = self.root / 'receipt.json'
        provenance.capture(self.source, receipt)
        with self.assertRaises(FileExistsError):
            provenance.capture(self.source, receipt)

    def dtrace_fixture(self, path, version):
        path.write_text(f'#!/bin/sh\nprintf "%s\\n" "{version}"\n')
        path.chmod(0o755)

    def test_dtrace_tool_identity_is_recorded_and_stable(self):
        dtrace = self.root / 'dtrace'
        self.dtrace_fixture(dtrace, 'dtrace: test bootstrap 1')
        receipt_path = self.root / 'receipt.json'
        provenance.capture(self.source, receipt_path, dtrace)
        receipt = json.loads(receipt_path.read_text())
        self.assertEqual(receipt['dtrace_tool']['path'], str(dtrace))
        self.assertEqual(receipt['dtrace_tool']['version'], 'dtrace: test bootstrap 1')
        self.assertRegex(receipt['dtrace_tool']['sha256'], r'^[0-9a-f]{64}$')
        stage = self.root / 'stage'
        stage.mkdir()
        provenance.finalize(receipt_path, stage, self.source)
        self.assertTrue(json.loads(receipt_path.read_text())['source_tree_stable'])

    def test_dtrace_tool_change_invalidates_source_stability(self):
        dtrace = self.root / 'dtrace'
        self.dtrace_fixture(dtrace, 'dtrace: test bootstrap 1')
        receipt_path = self.root / 'receipt.json'
        provenance.capture(self.source, receipt_path, dtrace)
        self.dtrace_fixture(dtrace, 'dtrace: changed bootstrap 2')
        stage = self.root / 'stage'
        stage.mkdir()
        with self.assertRaisesRegex(ValueError, 'source or build tool changed'):
            provenance.finalize(receipt_path, stage, self.source)
        receipt = json.loads(receipt_path.read_text())
        self.assertFalse(receipt['source_tree_stable'])
        self.assertNotEqual(receipt['dtrace_tool']['sha256'],
                            receipt['source_end']['dtrace_tool']['sha256'])

    def test_world_check_verifies_tool_without_mutating_receipt(self):
        dtrace = self.root / 'dtrace'
        self.dtrace_fixture(dtrace, 'dtrace: test bootstrap 1')
        receipt_path = self.root / 'receipt.json'
        provenance.capture(self.source, receipt_path, dtrace)
        before = receipt_path.read_bytes()
        provenance.check_source(receipt_path, self.source)
        receipt = json.loads(receipt_path.read_text())
        self.assertNotIn('stage_tree', receipt)
        self.assertNotIn('source_tree_stable', receipt)
        self.assertEqual(receipt_path.read_bytes(), before)
        self.assertEqual(receipt['dtrace_tool']['sha256'],
                         provenance.tool_record(dtrace)['sha256'])

    def test_world_check_rejects_source_drift_without_rewriting_receipt(self):
        receipt_path = self.root / 'receipt.json'
        provenance.capture(self.source, receipt_path)
        before = receipt_path.read_bytes()
        (self.source / 'tracked.c').write_text('int value = 5;\n')
        with self.assertRaisesRegex(ValueError, 'source or build tool changed'):
            provenance.check_source(receipt_path, self.source)
        self.assertEqual(receipt_path.read_bytes(), before)

    def test_source_package_inputs_are_split_and_receipt_bound(self):
        (self.source / 'sys').mkdir()
        (self.source / 'sys' / 'kernel.c').write_text('int kernel_value;\n')
        (self.source / 'user.h').write_text('#define USER_VALUE 1\n')
        (self.source / 'source-link').symlink_to('user.h')
        self.git('add', 'sys/kernel.c', 'user.h', 'source-link')
        self.git('commit', '-qm', 'add source package fixture')
        receipt = self.root / 'receipt.json'
        provenance.capture(self.source, receipt)
        output = self.root / 'inputs'
        provenance.source_package_inputs(receipt, self.source, output)
        user = json.loads((output / 'src.json').read_text())
        kernel = json.loads((output / 'src-sys.json').read_text())
        self.assertEqual(user['source_receipt_sha256'], provenance.hash_file(receipt))
        self.assertEqual(kernel['source_binding_sha256'], user['source_binding_sha256'])
        user_paths = {os.fsdecode(__import__('base64').b64decode(row['path_b64']))
                      for row in user['entries']}
        kernel_paths = {os.fsdecode(__import__('base64').b64decode(row['path_b64']))
                        for row in kernel['entries']}
        self.assertIn('user.h', user_paths)
        self.assertIn('source-link', user_paths)
        self.assertNotIn('sys/kernel.c', user_paths)
        self.assertEqual(kernel_paths, {'sys/kernel.c'})
        user_row = next(row for row in user['entries']
                        if os.fsdecode(__import__('base64').b64decode(row['path_b64'])) == 'user.h')
        self.assertEqual(user_row['sha256'], hashlib.sha256(b'#define USER_VALUE 1\n').hexdigest())
        self.assertEqual(user['archive_sha256'], provenance.hash_file(output / 'src.tar'))
        with tarfile.open(output / 'src.tar') as archive:
            self.assertIn('usr/src/source-link', archive.getnames())
            user_bytes = archive.extractfile('usr/src/user.h').read()
            self.assertEqual(hashlib.sha256(user_bytes).hexdigest(), user_row['sha256'])
        repeated = self.root / 'repeated-inputs'
        provenance.source_package_inputs(receipt, self.source, repeated)
        for name in ('src.tar', 'src.json', 'src-sys.tar', 'src-sys.json'):
            self.assertEqual((output / name).read_bytes(), (repeated / name).read_bytes())
        (self.source / 'sys' / 'kernel.c').write_text('int changed;\n')
        with self.assertRaisesRegex(ValueError, 'source or build tool changed'):
            provenance.source_package_inputs(receipt, self.source, self.root / 'changed-inputs')

    def test_source_package_rejects_mutation_while_archiving(self):
        (self.source / 'sys').mkdir()
        (self.source / 'sys' / 'kernel.c').write_text('int kernel_value;\n')
        self.git('add', 'sys/kernel.c')
        self.git('commit', '-qm', 'add source package fixture')
        receipt = self.root / 'receipt.json'
        provenance.capture(self.source, receipt)
        original_read = provenance._HashingReader.read
        changed = False

        def mutate_after_read(reader, size=-1):
            nonlocal changed
            data = original_read(reader, size)
            if data and not changed:
                changed = True
                (self.source / 'tracked.c').write_text('int value = 2;\n')
            return data

        with mock.patch.object(provenance._HashingReader, 'read', mutate_after_read):
            with self.assertRaisesRegex(ValueError, 'source changed while archiving'):
                provenance.source_package_inputs(receipt, self.source, self.root / 'inputs')


if __name__ == '__main__':
    unittest.main()
