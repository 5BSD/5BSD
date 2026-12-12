#!/usr/local/bin/python3.12
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Kory Heard
"""Unit tests for receipt-bound Bazel package candidate staging."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


SCRIPT = next(path for path in (
    Path(__file__).with_name("bazel-package-import.py"),
    Path(__file__).parents[1] / "bazel-package-import.py",
) if path.exists())
SPEC = importlib.util.spec_from_file_location("bazel_package_import", SCRIPT)
IMPORTER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(IMPORTER)


class PackageImporterTest(unittest.TestCase):
    def test_kernel_tree_path_requires_selected_architecture_transition(self):
        self.assertTrue(IMPORTER._is_kernel_tree_output(
            "bazel-out/freebsd-opt-ST-0123456789ab/bin/sys/amd64/conf/"
            "generic_kernel_build_tree.tar", "amd64"))
        self.assertFalse(IMPORTER._is_kernel_tree_output(
            "bazel-out/freebsd-opt/bin/sys/amd64/conf/"
            "generic_kernel_build_tree.tar", "amd64"))
        self.assertFalse(IMPORTER._is_kernel_tree_output(
            "bazel-out/freebsd-opt-ST-0123456789ab/bin/sys/arm64/conf/"
            "generic_kernel_build_tree.tar", "amd64"))

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.qual = self.root / "qualification"
        self.capture = self.qual / "artifacts"
        (self.capture / "files").mkdir(parents=True)
        self.candidate = self.root / "candidate-r1"
        self.pkgname = "5BSD-example"
        self.version = "16.0.test.1"
        self.basename = self.pkgname + "-" + self.version + ".pkg"
        self.payload = b"unit-test-package-archive"
        self.source = self.capture / "files" / hashlib.sha256(self.payload).hexdigest()
        self.source.write_bytes(self.payload)
        self.metadata = {
            "name": self.pkgname, "version": self.version,
            "abi": "FreeBSD:16:amd64", "arch": "freebsd:16:x86:64",
            "annotations": {"FreeBSD_version": "1600027"},
            "files": {"/boot/kernel/kernel": {"sum": "fixture"}},
        }
        self.pkg_tool = self.root / "pkg-mock.py"
        self.pkg_tool.write_text(
            "#!" + sys.executable + "\n"
            "import json, pathlib, sys\n"
            "archive = pathlib.Path(sys.argv[sys.argv.index('-F') + 1])\n"
            "print(json.dumps(json.loads(pathlib.Path(str(archive) + '.meta.json').read_text())))\n"
        )
        self.pkg_tool.chmod(0o755)
        Path(str(self.source) + ".meta.json").write_text(json.dumps(self.metadata))
        self.tar_tool = self.root / "tar-mock.py"
        self.tar_tool.write_text(
            "#!" + sys.executable + "\n"
            "import sys\n"
            "if sys.argv[-1] != '/boot/kernel/kernel':\n"
            "    raise SystemExit(1)\n"
            "sys.stdout.buffer.write(b'kernel-bytes')\n")
        self.tar_tool.chmod(0o755)
        self.arch = "amd64"
        self.target = "//:amd64_system_packages_with_kernel_identity"
        self.target_dir = "amd64_system_packages"
        self.receipt_path = self.qual / "receipt.json"
        self.manifest_path = self.capture / "manifest.json"
        self.write_documents()

    def write_documents(self):
        output = {
            "file": "files/" + self.source.name,
            "name": "bazel-out/freebsd-opt/bin/" + self.target_dir + "/" + self.basename,
            "sha256": hashlib.sha256(self.payload).hexdigest(),
            "size": len(self.payload),
            "mode": "0555",
        }
        manifest = {
            "format": 1, "bytes": len(self.payload), "incompatible_targets": [],
            "targets": [{"target": {"label": self.target, "configuration": {"id": "test"}},
                         "outputs": [output]}],
        }
        manifest_bytes = (json.dumps(manifest, separators=(",", ":")) + "\n").encode()
        self.manifest_path.write_bytes(manifest_bytes)
        receipt = {
            "status": "passed", "target_architecture": self.arch,
            "target_kind": "userland", "targets": [self.target],
            "artifacts": {"manifest": "artifacts/manifest.json",
                          "sha256": hashlib.sha256(manifest_bytes).hexdigest()},
        }
        self.receipt_path.write_text(json.dumps(receipt))

    def run_import(self):
        return IMPORTER.import_packages(self.receipt_path, self.manifest_path,
                                        self.candidate, pkg_tool=self.pkg_tool,
                                        object_root=self.root, tar_tool=self.tar_tool)

    def test_stages_verified_packages_and_provenance(self):
        result = self.run_import()
        self.assertEqual(result["status"], "staged")
        self.assertEqual(result["package_count"], 1)
        self.assertFalse(result["latest_advanced"])
        self.assertEqual(result["pkg_freebsd_version"], "1600027")
        self.assertEqual(result["source_osversion_binding"]["status"], "unverified")
        copied = self.candidate / self.basename
        self.assertEqual(copied.read_bytes(), self.payload)
        self.assertEqual(hashlib.sha256(copied.read_bytes()).hexdigest(),
                         result["packages"][0]["sha256"])
        self.assertTrue((self.candidate / "import.json").is_file())

    def test_rejects_receipt_for_other_target(self):
        self.target = "//:other"
        self.write_documents()
        with self.assertRaisesRegex(ValueError, "exactly the selected"):
            self.run_import()
        self.assertFalse(self.candidate.exists())

    def test_rejects_manifest_hash_mismatch(self):
        self.manifest_path.write_text("{}\n")
        with self.assertRaisesRegex(ValueError, "not hash-bound"):
            self.run_import()

    def test_rejects_package_payload_hash_mismatch(self):
        self.source.write_bytes(b"tampered")
        with self.assertRaisesRegex(ValueError, "pkg could not read|package"):
            self.run_import()
        self.assertFalse(self.candidate.exists())

    def test_rejects_package_symlink(self):
        self.source.unlink()
        outside = self.root / "outside.pkg"
        outside.write_bytes(self.payload)
        self.source.symlink_to(outside)
        with self.assertRaisesRegex(ValueError, "symlink"):
            self.run_import()

    def test_rejects_wrong_abi_architecture(self):
        self.metadata["abi"] = "FreeBSD:16:aarch64"
        Path(str(self.source) + ".meta.json").write_text(json.dumps(self.metadata))
        with self.assertRaisesRegex(ValueError, "ABI does not match"):
            self.run_import()

    def test_rejects_filename_version_disagreement(self):
        self.metadata["version"] = "16.0.other"
        Path(str(self.source) + ".meta.json").write_text(json.dumps(self.metadata))
        with self.assertRaisesRegex(ValueError, "filename disagrees"):
            self.run_import()

    def test_rejects_missing_freebsd_version_annotation(self):
        self.metadata["annotations"].pop("FreeBSD_version")
        Path(str(self.source) + ".meta.json").write_text(json.dumps(self.metadata))
        with self.assertRaisesRegex(ValueError, "numeric FreeBSD_version"):
            self.run_import()

    def test_rejects_existing_candidate_without_touching_it(self):
        self.candidate.mkdir()
        sentinel = self.candidate / "sentinel"
        sentinel.write_text("keep")
        with self.assertRaisesRegex(ValueError, "fresh candidate"):
            self.run_import()
        self.assertEqual(sentinel.read_text(), "keep")

    def test_accepts_arm64_only_with_arm64_label_and_metadata(self):
        self.arch = "aarch64"
        self.target = "//:arm64_system_packages_with_kernel_identity"
        self.target_dir = "arm64_system_packages"
        self.metadata.update(abi="FreeBSD:16:aarch64", arch="freebsd:16:aarch64:64")
        self.basename = self.pkgname + "-" + self.version + ".pkg"
        Path(str(self.source) + ".meta.json").write_text(json.dumps(self.metadata))
        self.write_documents()
        result = self.run_import()
        self.assertEqual(result["target_architecture"], "aarch64")

    def test_accepts_only_expected_kernel_tree_as_aggregate_side_output(self):
        manifest = json.loads(self.manifest_path.read_text())
        manifest["targets"][0]["outputs"].append({
            "name": "bazel-out/freebsd-opt-ST-0123456789ab/bin/sys/amd64/conf/generic_kernel_build_tree.tar",
            "file": "files/kernel-tree.tar",
            "sha256": hashlib.sha256(b"kernel-tree").hexdigest(),
            "size": len(b"kernel-tree"), "mode": "0444",
        })
        (self.capture / "files/kernel-tree.tar").write_bytes(b"kernel-tree")
        manifest_bytes = (json.dumps(manifest, separators=(",", ":")) + "\n").encode()
        self.manifest_path.write_bytes(manifest_bytes)
        receipt = json.loads(self.receipt_path.read_text())
        receipt["artifacts"]["sha256"] = hashlib.sha256(manifest_bytes).hexdigest()
        self.receipt_path.write_text(json.dumps(receipt))

        result = self.run_import()
        self.assertEqual(result["package_count"], 1)

        manifest["targets"][0]["outputs"][-1]["name"] = (
            "bazel-out/freebsd-opt/bin/sys/amd64/conf/unexpected.tar")
        manifest_bytes = (json.dumps(manifest, separators=(",", ":")) + "\n").encode()
        self.manifest_path.write_bytes(manifest_bytes)
        receipt["artifacts"]["sha256"] = hashlib.sha256(manifest_bytes).hexdigest()
        self.receipt_path.write_text(json.dumps(receipt))
        with self.assertRaisesRegex(ValueError, "does not belong to selected package target"):
            self.run_import()


if __name__ == "__main__":
    unittest.main()
