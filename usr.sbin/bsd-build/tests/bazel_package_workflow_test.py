#!/usr/local/bin/python3.12
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Kory Heard
"""Tests source receipt checks and the maintained Bazel publication target."""
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest


SCRIPT = next(path for path in (
    Path(__file__).with_name("bazel-package-workflow.py"),
    Path(__file__).parents[1] / "bazel-package-workflow.py",
) if path.exists())
SPEC = importlib.util.spec_from_file_location("bazel_package_workflow", SCRIPT)
WORKFLOW = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(WORKFLOW)


class BazelPackageWorkflowTest(unittest.TestCase):
    def test_source_inventory_receipt_verification(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            qualification = root / "qualification"
            capture = qualification / "artifacts"
            capture.mkdir(parents=True)
            receipt_path = root / "source.json"
            receipt = {
                "source_tree_stable": True,
                "git_commit": "a" * 40,
                "git_branch": "dev",
                "worktree": "dirty",
                "status_sha256": "b" * 64,
                "tracked_diff_sha256": "c" * 64,
                "untracked_files": [],
            }
            receipt_path.write_text(json.dumps(receipt))
            captured_hash = "d" * 64
            (qualification / "receipt.json").write_text(json.dumps({
                "inputs": {str(receipt_path.resolve()): captured_hash},
            }))
            source_binding = WORKFLOW.SourceFileLoader(
                "workflow_test_provenance", str(SCRIPT.with_name("source-provenance.py"))
            ).load_module().source_state_binding(receipt)
            outputs = []
            for package in ("src", "src-sys"):
                payload = json.dumps({
                    "format": 1,
                    "scope": "git-tracked source package inputs",
                    "package": package,
                    "source_binding_sha256": source_binding,
                    "source_receipt_sha256": captured_hash,
                }, sort_keys=True).encode()
                filename = package + "-source-inputs.json"
                path = capture / filename
                path.write_bytes(payload)
                outputs.append({
                    "name": "bazel-out/freebsd-opt/bin/arm64_system_packages/" + filename,
                    "file": filename,
                    "size": len(payload),
                    "sha256": hashlib.sha256(payload).hexdigest(),
                })
            manifest = capture / "manifest.json"
            manifest.write_text(json.dumps({"targets": [{
                "target": {"label": "//:arm64_system_packages"},
                "outputs": outputs,
            }]}))
            result = WORKFLOW.verify_source_package_inputs(
                qualification, manifest, receipt_path, "aarch64")
            self.assertEqual(set(result), {"src", "src-sys"})

    def test_publication_uses_maintained_system_packages_target(self):
        root = Path("/usr/obj/work")
        command = WORKFLOW.maintained_system_packages_command(
            src=Path("/usr/src"), jobs=16, objtop=Path("/usr/obj/usr/src/amd64.amd64"),
            arch="aarch64", abi="FreeBSD:16:aarch64",
            repository_root=root / "repo", complete=root / "repo/FreeBSD:16:aarch64/test.complete",
            base_repository=root / "base/FreeBSD:16:aarch64/latest-built",
            import_record=root / "import.json", repo_manifest=root / "manifest.json",
            hardware_repo=root / "hardware", hardware_profile=Path("/usr/src/release/tools/hardware-ports.aarch64"),
            hardware_backend="kernel-identity-only", ports=Path("/usr/obj/5BSD-ports"),
            kernel_build=root / "kernel-identity", pkg=Path("/usr/local/sbin/pkg-static"),
            source_receipt=root / "source.json", allow_debug=False)
        self.assertEqual(command[:4], ("/usr/bin/make", "-C", "/usr/src", "-j"))
        self.assertEqual(command[-1], "system-packages")
        self.assertIn("MAKEOBJDIRPREFIX=/usr/obj/usr/src", command)
        self.assertIn("PUBLISH_ADVANCE_LATEST=no", command)
        self.assertIn("HARDWARE_BACKEND=kernel-identity-only", command)
        self.assertIn("BAZEL_IMPORT_RECORD=/usr/obj/work/import.json", command)
        self.assertFalse(any("native-hardware.py" in value or
                             "hardware-packages.py" in value for value in command))
        self.assertNotIn("ALLOW_DEBUG_MALLOC=yes", command)


if __name__ == "__main__":
    unittest.main()
