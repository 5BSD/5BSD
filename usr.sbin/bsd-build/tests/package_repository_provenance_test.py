#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
"""Tests for source-bound system package repository receipts."""
import importlib.util
import io
import hashlib
import json
from pathlib import Path
import tempfile
import tarfile
import unittest

HERE = Path(__file__).resolve().parent
HELPER = next(path for path in (HERE / 'package-repository-provenance.py',
                                HERE.parent / 'package-repository-provenance.py')
              if path.exists())
SPEC = importlib.util.spec_from_file_location('package_repository_provenance', HELPER)
provenance = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(provenance)


class PackageRepositoryProvenanceTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(dir='/usr/obj')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.repo = self.root / 'repo'
        self.parent = self.repo / 'FreeBSD:16:amd64'
        self.generation = self.parent / '16.test'
        self.generation.mkdir(parents=True)
        (self.parent / 'latest-built').symlink_to(self.generation.name)
        for name in ('meta', 'meta.conf', 'packagesite.pkg', 'data.pkg'):
            (self.generation / name).write_text(name)
        self.package = self.generation / '5BSD-set-base-16.test.pkg'
        payload = json.dumps({'name': '5BSD-set-base', 'version': '16.test',
                              'abi': 'FreeBSD:16:amd64'}).encode()
        with tarfile.open(self.package, 'w') as archive:
            member = tarfile.TarInfo('+COMPACT_MANIFEST')
            member.size = len(payload)
            archive.addfile(member, io.BytesIO(payload))
        self.source = self.root / 'source-provenance.json'
        self.source.write_text(json.dumps({
            'schema': provenance.SOURCE_SCHEMA, 'record': 'source-state',
            'source_root': '/usr/src', 'git_commit': 'a' * 40,
            'git_branch': 'dev', 'worktree': 'dirty',
            'status_sha256': 'b' * 64, 'tracked_diff_sha256': 'c' * 64,
            'untracked_files': [], 'source_tree_stable': True,
            'source_end': {'git_commit': 'a' * 40},
        }))

    def test_binds_receipt_to_latest_built_catalog_source_and_base_package(self):
        result = provenance.finalize(self.repo, 'amd64', self.source)
        receipt = json.loads((self.generation /
                              'system-packages-provenance.json').read_text())
        self.assertEqual(result['schema'], provenance.SCHEMA)
        self.assertEqual(receipt['generation'], self.generation.name)
        self.assertEqual(receipt['source_provenance_sha256'],
                         provenance.sha256(self.source))
        self.assertEqual(receipt['package_set_identity']['sha256'],
                         provenance.sha256(self.package))
        self.assertEqual(set(receipt['catalog_files']),
                         {'meta', 'meta.conf', 'packagesite.pkg', 'data.pkg'})

    def test_rejects_nonlatest_generation(self):
        (self.parent / 'latest-built').unlink()
        (self.parent / 'latest-built').symlink_to('missing')
        with self.assertRaisesRegex(ValueError, 'latest-built'):
            provenance.finalize(self.repo, 'amd64', self.source)

    def test_candidate_link_leaves_latest_built_alone(self):
        # A candidate generation is named by candidate-built; latest-built
        # keeps pointing at the generation consumers already read.
        other = self.parent / '16.other'
        other.mkdir()
        (self.parent / 'candidate-built').symlink_to(self.generation.name)
        (self.parent / 'latest-built').unlink()
        (self.parent / 'latest-built').symlink_to(other.name)
        result = provenance.finalize(self.repo, 'amd64', self.source,
                                     'candidate-built')
        self.assertEqual(result['generation'], self.generation.name)
        self.assertTrue((self.generation / 'system-packages-provenance.json').exists())
        self.assertFalse((other / 'system-packages-provenance.json').exists())
        self.assertEqual((self.parent / 'latest-built').readlink().name, other.name)

    def test_candidate_link_ignores_latest_built(self):
        with self.assertRaisesRegex(ValueError, 'candidate-built'):
            provenance.finalize(self.repo, 'amd64', self.source, 'candidate-built')

    def test_rejects_other_link_names(self):
        with self.assertRaisesRegex(ValueError, 'built link'):
            provenance.finalize(self.repo, 'amd64', self.source, 'latest')

    def test_rejects_unstable_source(self):
        data = json.loads(self.source.read_text())
        data['source_tree_stable'] = False
        self.source.write_text(json.dumps(data))
        with self.assertRaisesRegex(ValueError, 'not verified stable'):
            provenance.finalize(self.repo, 'amd64', self.source)

    def test_refuses_to_replace_generation_receipt(self):
        provenance.finalize(self.repo, 'amd64', self.source)
        with self.assertRaises(FileExistsError):
            provenance.finalize(self.repo, 'amd64', self.source)

    def test_bazel_candidate_binds_package_catalog_source_and_complete_publication(self):
        base = self.root / 'bazel-base' / 'FreeBSD:16:aarch64' / 'latest-built'
        base.mkdir(parents=True)
        package = base / '5BSD-kernel-generic-16.test.pkg'
        package.write_bytes(b'package bytes')
        catalogue = base / 'packagesite.txz'
        catalogue.write_bytes(b'catalogue bytes')
        package_hash = provenance.sha256(package)
        catalogue_hash = provenance.sha256(catalogue)
        source_hash = provenance.sha256(self.source)
        import_record = self.root / 'import.json'
        import_record.write_text(json.dumps({
            'status': 'staged', 'abi': 'FreeBSD:16:aarch64',
            'package_version': '16.test', 'pkg_freebsd_version': '1600027',
            'qualification_receipt_sha256': 'a' * 64,
            'artifact_manifest_sha256': 'b' * 64,
            'kernel_identity': {'sha256': 'c' * 64},
            'source_osversion_binding': {
                'status': 'verified against source provenance',
                'source_receipt_sha256': source_hash,
                'source_sys_sys_param_h_freebsd_version': '1600027'},
            'packages': [{'file': package.name, 'sha256': package_hash,
                          'freebsd_version': '1600027'}]}))
        repo_manifest = self.root / 'repo-manifest.json'
        repo_manifest.write_text(json.dumps({
            'abi': 'FreeBSD:16:aarch64', 'package_version': '16.test',
            'packages': [{'file': package.name, 'size': package.stat().st_size,
                          'sha256': package_hash}],
            'catalogues': [{'file': catalogue.name, 'size': catalogue.stat().st_size,
                            'sha256': catalogue_hash}]}))
        complete = self.root / 'complete'
        complete.mkdir()
        hardware = complete / 'hardware.json'
        hardware.write_text(json.dumps({'abi': 'FreeBSD:16:aarch64',
                                        'kernel_sha256': 'c' * 64}))
        (complete / 'publication.json').write_text(json.dumps({
            'format': 1, 'kernel_sha256': 'c' * 64,
            'hardware_manifest_sha256': provenance.sha256(hardware)}))
        record = provenance.finalize_bazel(base, import_record, repo_manifest,
                                           self.source, complete)
        self.assertEqual(record['record'], 'bazel-system-packages')
        self.assertEqual(record['complete_repository'], str(complete))
        self.assertEqual(record['packages'][package.name], package_hash)
        self.assertEqual(record['catalogues'][catalogue.name], catalogue_hash)

    def test_bazel_candidate_rejects_changed_package_hash(self):
        # Reuse the full success fixture, then mutate its package after the
        # sealed repository inventory has been written.
        base = self.root / 'bazel-base' / 'FreeBSD:16:aarch64' / 'latest-built'
        base.mkdir(parents=True)
        package = base / '5BSD-kernel-generic-16.test.pkg'
        package.write_bytes(b'package bytes')
        catalogue = base / 'packagesite.txz'
        catalogue.write_bytes(b'catalogue bytes')
        package_hash = provenance.sha256(package)
        catalogue_hash = provenance.sha256(catalogue)
        source_hash = provenance.sha256(self.source)
        imported = self.root / 'import.json'
        imported.write_text(json.dumps({
            'abi': 'FreeBSD:16:aarch64', 'package_version': '16.test',
            'pkg_freebsd_version': '1600027', 'qualification_receipt_sha256': 'a' * 64,
            'artifact_manifest_sha256': 'b' * 64, 'kernel_identity': {'sha256': 'c' * 64},
            'source_osversion_binding': {'status': 'verified against source provenance',
                'source_receipt_sha256': source_hash,
                'source_sys_sys_param_h_freebsd_version': '1600027'},
            'packages': [{'file': package.name, 'sha256': package_hash,
                          'freebsd_version': '1600027'}]}))
        manifest = self.root / 'repo.json'
        manifest.write_text(json.dumps({'abi': 'FreeBSD:16:aarch64',
            'package_version': '16.test', 'packages': [{'file': package.name,
            'size': package.stat().st_size, 'sha256': package_hash}],
            'catalogues': [{'file': catalogue.name, 'size': catalogue.stat().st_size,
                            'sha256': catalogue_hash}]}))
        package.write_bytes(b'tampered')
        complete = self.root / 'incomplete-complete'
        complete.mkdir()
        hardware = complete / 'hardware.json'
        hardware.write_text(json.dumps({'abi': 'FreeBSD:16:aarch64',
                                        'kernel_sha256': 'c' * 64}))
        (complete / 'publication.json').write_text(json.dumps({
            'format': 1, 'kernel_sha256': 'c' * 64,
            'hardware_manifest_sha256': provenance.sha256(hardware)}))
        with self.assertRaisesRegex(ValueError, 'package hash mismatch'):
            provenance.finalize_bazel(base, imported, manifest, self.source,
                                      complete)


if __name__ == '__main__':
    unittest.main(verbosity=2)
