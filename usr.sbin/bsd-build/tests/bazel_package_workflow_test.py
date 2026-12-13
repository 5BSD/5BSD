#!/usr/local/bin/python3.12
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Kory Heard
"""Tests source receipt checks and the maintained Bazel publication target."""
import contextlib
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest
from unittest import mock


SCRIPT = next(path for path in (
    Path(__file__).with_name("bazel-package-workflow.py"),
    Path(__file__).parents[1] / "bazel-package-workflow.py",
) if path.exists())
SPEC = importlib.util.spec_from_file_location("bazel_package_workflow", SCRIPT)
WORKFLOW = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(WORKFLOW)


class BazelPackageWorkflowTest(unittest.TestCase):
    def test_arm64_identity_backend_mismatch_stops_before_qualification(self):
        with tempfile.TemporaryDirectory(dir="/usr/obj") as temporary:
            root = Path(temporary)
            inputs = root / "inputs.json"
            ports_support_inputs = root / "ports-support-inputs.json"
            inputs.write_text("{}")
            ports_support_inputs.write_text("{}")
            argv = [
                "bazel-package-workflow.py", "--src", "/usr/src", "--obj", str(root),
                "--objtop", "/usr/obj/usr/src/arm64.aarch64", "--bazel", "/usr/bin/true",
                "--inputs", str(inputs), "--ports-support-inputs", str(ports_support_inputs),
                "--arch", "aarch64", "--jobs", "1", "--hardware-profile",
                "/usr/src/release/tools/hardware-ports.aarch64", "--hardware-backend",
                "kernel-identity-only", "--source-receipt", str(root / "source.json"),
            ]
            error = io.StringIO()
            with mock.patch.object(WORKFLOW.sys, "argv", argv), \
                    mock.patch.object(WORKFLOW, "run") as run, \
                    contextlib.redirect_stderr(error), self.assertRaises(SystemExit) as raised:
                WORKFLOW.main()
            self.assertEqual(raised.exception.code, 2)
            self.assertIn("hardware profile selects native-ports", error.getvalue())
            run.assert_not_called()

    def test_arm64_identity_profile_passes_preflight(self):
        src = Path("/usr/src")
        profile = src / "release/tools/hardware-ports.aarch64-identity"
        with tempfile.TemporaryDirectory(dir="/usr/obj") as temporary:
            root = Path(temporary)
            inputs = root / "inputs.json"
            ports_support_inputs = root / "ports-support-inputs.json"
            inputs.write_text("{}")
            ports_support_inputs.write_text("{}")
            argv = [
                "bazel-package-workflow.py", "--src", str(src), "--obj", str(root),
                "--objtop", "/usr/obj/usr/src/arm64.aarch64", "--bazel", "/usr/bin/true",
                "--inputs", str(inputs), "--ports-support-inputs", str(ports_support_inputs),
                "--arch", "aarch64", "--jobs", "1",
                "--hardware-profile", str(profile),
                "--hardware-backend", "kernel-identity-only", "--source-receipt", str(root / "source.json"),
            ]
            def stop_after_package_qualification(command):
                if "--source-receipt" in command:
                    raise RuntimeError("stop after profile preflight")
            with mock.patch.object(WORKFLOW.sys, "argv", argv), \
                    mock.patch.object(WORKFLOW, "run", side_effect=stop_after_package_qualification) as run, \
                    self.assertRaisesRegex(RuntimeError, "stop after profile preflight"):
                WORKFLOW.main()
            self.assertEqual(run.call_count, 1)
            command = run.call_args.args[0]
            self.assertIn("--source-receipt", command)
            self.assertIn("--target-arch", command)
            self.assertIn("aarch64", command)

    def test_arm64_kernel_receipt_binds_build_tree_bundle(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            qualification = root / "qualification"
            capture = qualification / "artifacts"
            capture.mkdir(parents=True)
            payload = b"ARM64 GENERIC KERNBUILDDIR bundle"
            (capture / "bundle.tar").write_bytes(payload)
            manifest = {"format": 1, "targets": [{
                "target": {"label": "//:arm64_system_packages_with_kernel_identity"},
                "outputs": [{"name": "bazel-out/freebsd-opt-ST-0123456789ab/bin/sys/arm64/conf/generic_kernel_build_tree.tar",
                             "file": "bundle.tar", "size": len(payload),
                             "sha256": hashlib.sha256(payload).hexdigest()}]}]}
            encoded = json.dumps(manifest).encode()
            (capture / "manifest.json").write_bytes(encoded)
            (qualification / "receipt.json").write_text(json.dumps({
                "status": "passed", "target_kind": "userland", "target_architecture": "aarch64",
                "targets": ["//:arm64_system_packages_with_kernel_identity"],
                "artifacts": {"manifest": "artifacts/manifest.json",
                              "sha256": hashlib.sha256(encoded).hexdigest()}}))
            kernel, digest = WORKFLOW.verify_kernel_artifact(qualification, "aarch64")
            self.assertEqual(kernel.read_bytes(), payload)
            self.assertEqual(digest, hashlib.sha256(payload).hexdigest())

    def test_ports_support_handoff_requires_receipt_and_copies_exact_package(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            qualification = root / "qualification"
            capture = qualification / "artifacts"
            capture.mkdir(parents=True)
            archive = capture / "bmake.pkg"
            archive.write_bytes(b"receipt-bound bmake archive")
            debug_archive = capture / "bmake-dbg.pkg"
            debug_archive.write_bytes(b"receipt-bound bmake debug archive")
            source_receipt = root / "source.json"
            source_receipt.write_text('{"source_tree_stable":true}\n')
            source_hash = hashlib.sha256(source_receipt.read_bytes()).hexdigest()
            row = {"name": "bazel-out/freebsd-opt/bin/ports_bmake_packages/5BSD-bmake-1.pkg",
                   "file": archive.name, "sha256": hashlib.sha256(archive.read_bytes()).hexdigest(),
                   "size": archive.stat().st_size}
            debug_row = {"name": "bazel-out/freebsd-opt/bin/ports_bmake_packages/5BSD-bmake-dbg-1.pkg",
                         "file": debug_archive.name,
                         "sha256": hashlib.sha256(debug_archive.read_bytes()).hexdigest(),
                         "size": debug_archive.stat().st_size}
            manifest = {"format": 1, "targets": [{"target": {"label": "//:ports_bmake_packages"},
                                                    "outputs": [row, debug_row]}]}
            raw_manifest = json.dumps(manifest).encode()
            (capture / "manifest.json").write_bytes(raw_manifest)
            receipt = {"status": "passed", "target_kind": "userland",
                       "target_architecture": "amd64", "targets": ["//:ports_bmake_packages"],
                       "input_sha256": {str(source_receipt.resolve()): source_hash},
                       "artifacts": {"manifest": "artifacts/manifest.json",
                                     "sha256": hashlib.sha256(raw_manifest).hexdigest()}}
            (qualification / "receipt.json").write_text(json.dumps(receipt))
            metadata = {"name": "5BSD-bmake", "version": "1", "abi": "FreeBSD:16:amd64",
                        "annotations": {"FreeBSD_version": "1600027"}}
            debug_metadata = {"name": "5BSD-bmake-dbg", "version": "1", "abi": "FreeBSD:16:amd64",
                              "annotations": {"FreeBSD_version": "1600027"}}
            output = root / "staged"
            def package_metadata(_pkg_tool, package):
                return debug_metadata if package.name == debug_archive.name else metadata
            with mock.patch.object(WORKFLOW.PACKAGE_IMPORTER, "_pkg_metadata",
                                   side_effect=package_metadata):
                copied, record = WORKFLOW.verify_ports_support_package(
                    qualification, "amd64", source_receipt,
                    {"freebsd_version": "1600027"}, output, Path("pkg-mock"))
            self.assertEqual(copied.read_bytes(), archive.read_bytes())
            self.assertFalse((output / debug_archive.name).exists())
            self.assertEqual(record["source_receipt_sha256"], source_hash)
            self.assertEqual([package["name"] for package in record["qualified_packages"]],
                             ["5BSD-bmake", "5BSD-bmake-dbg"])
            self.assertTrue((output / "ports-support.json").is_file())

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
                "input_sha256": {str(receipt_path.resolve()): captured_hash},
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
                "target": {"label": "//:arm64_system_packages_with_kernel_identity"},
                "outputs": outputs,
            }]}))
            result = WORKFLOW.verify_source_package_inputs(
                qualification, manifest, receipt_path, "aarch64")
            self.assertEqual(set(result), {"src", "src-sys"})

    def test_kernel_package_matches_receipt_bound_kernel_before_import(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            kernel = b"qualified GENERIC kernel\n"
            kernel_qualification = root / "kernel-qualification"
            kernel_capture = kernel_qualification / "artifacts"
            kernel_capture.mkdir(parents=True)
            kernel_file = kernel_capture / "kernel"
            kernel_file.write_bytes(kernel)
            import importlib.util
            helper_path = Path("/usr/src/tools/build/bazel/kernel_build_tree.py")
            helper_spec = importlib.util.spec_from_file_location("kernel_build_tree", helper_path)
            helper = importlib.util.module_from_spec(helper_spec)
            helper_spec.loader.exec_module(helper)
            config_tree = root / "config-tree"
            config_tree.mkdir()
            for name in helper.REQUIRED_PATHS:
                if name != "kernel":
                    (config_tree / name).write_bytes((name + "\n").encode())
            (config_tree / "machine").symlink_to("/usr/src/sys/amd64/include")
            bundle_path = kernel_capture / "bundle.tar"
            bundle_hash = helper.create(config_tree, kernel_file, bundle_path)
            bundle_bytes = bundle_path.read_bytes()
            kernel_manifest = {"format": 1, "targets": [{
                "target": {"label": "//:amd64_system_packages_with_kernel_identity"},
                "outputs": [{"name": "bazel-out/freebsd-opt-ST-0123456789ab/bin/sys/amd64/conf/generic_kernel_build_tree.tar",
                             "file": "bundle.tar", "size": len(bundle_bytes),
                             "sha256": bundle_hash}]}]}
            kernel_manifest_bytes = json.dumps(kernel_manifest).encode()
            (kernel_capture / "manifest.json").write_bytes(kernel_manifest_bytes)
            (kernel_qualification / "receipt.json").write_text(json.dumps({
                "status": "passed", "target_kind": "userland", "target_architecture": "amd64",
                "targets": ["//:amd64_system_packages_with_kernel_identity"],
                "artifacts": {"manifest": "artifacts/manifest.json",
                              "sha256": hashlib.sha256(kernel_manifest_bytes).hexdigest()}}))

            package_qualification = root / "package-qualification"
            package_capture = package_qualification / "artifacts"
            package_capture.mkdir(parents=True)
            package_file = package_capture / "kernel.pkg"
            with tarfile.open(package_file, "w", format=tarfile.USTAR_FORMAT) as archive:
                info = tarfile.TarInfo("./boot/kernel/kernel")
                info.size = len(kernel)
                archive.addfile(info, io.BytesIO(kernel))
            package_bytes = package_file.read_bytes()
            debug_package_file = package_capture / "kernel-dbg.pkg"
            debug_package_file.write_bytes(package_bytes)
            package_manifest = {"format": 1, "targets": [{
                "target": {"label": "//:amd64_system_packages_with_kernel_identity"},
                "outputs": [{"name": "bazel-out/freebsd-opt/bin/amd64_system_packages/5BSD-kernel-generic-1.pkg",
                             "file": "kernel.pkg", "size": len(package_bytes),
                             "sha256": hashlib.sha256(package_bytes).hexdigest()},
                            {"name": "bazel-out/freebsd-opt/bin/amd64_system_packages/5BSD-kernel-generic-dbg-1.pkg",
                             "file": "kernel-dbg.pkg", "size": len(package_bytes),
                             "sha256": hashlib.sha256(package_bytes).hexdigest()}]}]}
            package_manifest_bytes = json.dumps(package_manifest).encode()
            (package_capture / "manifest.json").write_bytes(package_manifest_bytes)
            (package_qualification / "receipt.json").write_text(json.dumps({
                "status": "passed", "target_kind": "userland", "target_architecture": "amd64",
                "targets": ["//:amd64_system_packages_with_kernel_identity"],
                "artifacts": {"manifest": "artifacts/manifest.json",
                              "sha256": hashlib.sha256(package_manifest_bytes).hexdigest()}}))

            tree = WORKFLOW.verify_kernel_package_binding(
                package_qualification, kernel_qualification, "amd64", root / "kernel-tree",
                Path("/usr/src"))
            self.assertEqual((tree / "kernel").read_bytes(), kernel)
            identity = json.loads((tree / "kernel-identity.json").read_text())
            self.assertEqual(identity["status"], "verified")
            self.assertEqual(identity["kernel_sha256"], hashlib.sha256(kernel).hexdigest())
            self.assertEqual(identity["artifact_sha256"], bundle_hash)
            self.assertIn("Make system-packages orchestrates native ports", identity["scope"])
            self.assertEqual((tree / "opt_global.h").read_bytes(), b"opt_global.h\n")

            package_receipt = package_qualification / "receipt.json"
            valid_package_receipt = package_receipt.read_bytes()
            tampered_receipt = json.loads(valid_package_receipt)
            tampered_receipt["artifacts"]["sha256"] = "0" * 64
            package_receipt.write_text(json.dumps(tampered_receipt))
            with self.assertRaisesRegex(SystemExit, "not hash-bound"):
                WORKFLOW.verify_kernel_package_binding(
                    package_qualification, kernel_qualification, "amd64", root / "tampered-receipt",
                    Path("/usr/src"))
            package_receipt.write_bytes(valid_package_receipt)

            manifest_path = kernel_capture / "manifest.json"
            altered = json.loads(manifest_path.read_text())
            altered["targets"][0]["outputs"][0]["name"] += ".unexpected"
            altered_bytes = json.dumps(altered).encode()
            manifest_path.write_bytes(altered_bytes)
            kernel_receipt_path = kernel_qualification / "receipt.json"
            altered_receipt = json.loads(kernel_receipt_path.read_text())
            altered_receipt["artifacts"]["sha256"] = hashlib.sha256(altered_bytes).hexdigest()
            kernel_receipt_path.write_text(json.dumps(altered_receipt))
            with self.assertRaisesRegex(SystemExit, "exactly one expected kernel artifact"):
                WORKFLOW.verify_kernel_artifact(kernel_qualification, "amd64")

    def test_arm64_kernel_package_matches_receipt_bound_kernel_before_import(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            kernel = b"qualified ARM64 GENERIC kernel\n"
            kernel_qualification = root / "kernel-qualification"
            capture = kernel_qualification / "artifacts"
            capture.mkdir(parents=True)
            kernel_file = capture / "kernel"
            kernel_file.write_bytes(kernel)
            helper_path = Path("/usr/src/tools/build/bazel/kernel_build_tree.py")
            helper_spec = importlib.util.spec_from_file_location("kernel_build_tree_arm64", helper_path)
            helper = importlib.util.module_from_spec(helper_spec)
            helper_spec.loader.exec_module(helper)
            config_tree = root / "config-tree"
            config_tree.mkdir()
            for name in helper.REQUIRED_PATHS:
                if name != "kernel":
                    (config_tree / name).write_bytes((name + "\n").encode())
            (config_tree / "machine").symlink_to("/usr/src/sys/arm64/include")
            bundle = capture / "bundle.tar"
            bundle_hash = helper.create(config_tree, kernel_file, bundle, architecture="aarch64")
            bundle_bytes = bundle.read_bytes()
            kernel_manifest = {"format": 1, "targets": [{
                "target": {"label": "//:arm64_system_packages_with_kernel_identity"},
                "outputs": [{"name": "bazel-out/freebsd-opt-ST-0123456789ab/bin/sys/arm64/conf/generic_kernel_build_tree.tar",
                             "file": "bundle.tar", "size": len(bundle_bytes),
                             "sha256": bundle_hash}]}]}
            kernel_manifest_bytes = json.dumps(kernel_manifest).encode()
            (capture / "manifest.json").write_bytes(kernel_manifest_bytes)
            (kernel_qualification / "receipt.json").write_text(json.dumps({
                "status": "passed", "target_kind": "userland", "target_architecture": "aarch64",
                "targets": ["//:arm64_system_packages_with_kernel_identity"],
                "artifacts": {"manifest": "artifacts/manifest.json",
                              "sha256": hashlib.sha256(kernel_manifest_bytes).hexdigest()}}))

            package_qualification = root / "package-qualification"
            package_capture = package_qualification / "artifacts"
            package_capture.mkdir(parents=True)
            package_file = package_capture / "kernel.pkg"
            with tarfile.open(package_file, "w", format=tarfile.USTAR_FORMAT) as archive:
                info = tarfile.TarInfo("./boot/kernel/kernel")
                info.size = len(kernel)
                archive.addfile(info, io.BytesIO(kernel))
            package_bytes = package_file.read_bytes()
            debug_package_file = package_capture / "kernel-dbg.pkg"
            debug_package_file.write_bytes(package_bytes)
            package_manifest = {"format": 1, "targets": [{
                "target": {"label": "//:arm64_system_packages_with_kernel_identity"},
                "outputs": [{"name": "bazel-out/freebsd-opt/bin/arm64_system_packages/5BSD-kernel-generic-1.pkg",
                             "file": "kernel.pkg", "size": len(package_bytes),
                             "sha256": hashlib.sha256(package_bytes).hexdigest()},
                            {"name": "bazel-out/freebsd-opt/bin/arm64_system_packages/5BSD-kernel-generic-dbg-1.pkg",
                             "file": "kernel-dbg.pkg", "size": len(package_bytes),
                             "sha256": hashlib.sha256(package_bytes).hexdigest()}]}]}
            package_manifest_bytes = json.dumps(package_manifest).encode()
            (package_capture / "manifest.json").write_bytes(package_manifest_bytes)
            (package_qualification / "receipt.json").write_text(json.dumps({
                "status": "passed", "target_kind": "userland", "target_architecture": "aarch64",
                "targets": ["//:arm64_system_packages_with_kernel_identity"],
                "artifacts": {"manifest": "artifacts/manifest.json",
                              "sha256": hashlib.sha256(package_manifest_bytes).hexdigest()}}))

            tree = WORKFLOW.verify_kernel_package_binding(
                package_qualification, kernel_qualification, "aarch64", root / "kernel-tree",
                Path("/usr/src"))
            self.assertEqual((tree / "kernel").read_bytes(), kernel)
            identity = json.loads((tree / "kernel-identity.json").read_text())
            self.assertEqual(identity["status"], "verified")
            self.assertEqual(identity["architecture"], "aarch64")
            self.assertEqual(identity["target"], "//sys/arm64/conf:generic_kernel_build_tree")
            self.assertEqual(identity["kernel_sha256"], hashlib.sha256(kernel).hexdigest())
            self.assertEqual(identity["artifact_sha256"], bundle_hash)
            self.assertEqual((tree / "machine").readlink(), Path("/usr/src/sys/arm64/include"))

    def test_kernel_package_mismatch_rejected_before_tree_creation(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            kernel_qualification = root / "kernel-qualification"
            capture = kernel_qualification / "artifacts"
            capture.mkdir(parents=True)
            data = b"qualified kernel"
            (capture / "kernel").write_bytes(data)
            import importlib.util
            helper_path = Path("/usr/src/tools/build/bazel/kernel_build_tree.py")
            helper_spec = importlib.util.spec_from_file_location("kernel_build_tree", helper_path)
            helper = importlib.util.module_from_spec(helper_spec)
            helper_spec.loader.exec_module(helper)
            config_tree = root / "config-tree"
            config_tree.mkdir()
            for name in helper.REQUIRED_PATHS:
                if name != "kernel":
                    (config_tree / name).write_bytes((name + "\n").encode())
            bundle_path = capture / "bundle.tar"
            bundle_hash = helper.create(config_tree, capture / "kernel", bundle_path)
            bundle_bytes = bundle_path.read_bytes()
            manifest = {"format": 1, "targets": [{
                "target": {"label": "//:amd64_system_packages_with_kernel_identity"},
                "outputs": [{"name": "bazel-out/freebsd-opt-ST-0123456789ab/bin/sys/amd64/conf/generic_kernel_build_tree.tar",
                             "file": "bundle.tar", "size": len(bundle_bytes),
                             "sha256": bundle_hash}]}]}
            payload = json.dumps(manifest).encode()
            (capture / "manifest.json").write_bytes(payload)
            (kernel_qualification / "receipt.json").write_text(json.dumps({
                "status": "passed", "target_kind": "userland", "target_architecture": "amd64",
                "targets": ["//:amd64_system_packages_with_kernel_identity"],
                "artifacts": {"manifest": "artifacts/manifest.json",
                              "sha256": hashlib.sha256(payload).hexdigest()}}))
            package_qualification = root / "package-qualification"
            pcapture = package_qualification / "artifacts"
            pcapture.mkdir(parents=True)
            package_file = pcapture / "kernel.pkg"
            with tarfile.open(package_file, "w", format=tarfile.USTAR_FORMAT) as archive:
                mismatched = b"different kernel"
                info = tarfile.TarInfo("./boot/kernel/kernel")
                info.size = len(mismatched)
                archive.addfile(info, io.BytesIO(mismatched))
            package_bytes = package_file.read_bytes()
            pmanifest = {"format": 1, "targets": [{
                "target": {"label": "//:amd64_system_packages_with_kernel_identity"},
                "outputs": [{"name": "bazel-out/freebsd-opt/bin/amd64_system_packages/5BSD-kernel-generic-1.pkg",
                             "file": "kernel.pkg", "size": len(package_bytes),
                             "sha256": hashlib.sha256(package_bytes).hexdigest()}]}]}
            pbytes = json.dumps(pmanifest).encode()
            (pcapture / "manifest.json").write_bytes(pbytes)
            (package_qualification / "receipt.json").write_text(json.dumps({
                "status": "passed", "target_kind": "userland", "target_architecture": "amd64",
                "targets": ["//:amd64_system_packages_with_kernel_identity"],
                "artifacts": {"manifest": "artifacts/manifest.json",
                              "sha256": hashlib.sha256(pbytes).hexdigest()}}))
            tree = root / "kernel-tree"
            with self.assertRaisesRegex(SystemExit, "does not match the kernel package"):
                WORKFLOW.verify_kernel_package_binding(
                    package_qualification, kernel_qualification, "amd64", tree, Path("/usr/src"))
            self.assertFalse(tree.exists())

    def test_publication_uses_maintained_system_packages_target(self):
        root = Path("/usr/obj/work")
        command = WORKFLOW.maintained_system_packages_command(
            src=Path("/usr/src"), jobs=16, objtop=Path("/usr/obj/usr/src/amd64.amd64"),
            arch="amd64", abi="FreeBSD:16:amd64",
            repository_root=root / "repo", complete=root / "repo/FreeBSD:16:amd64/test.complete",
            base_repository=root / "base/FreeBSD:16:amd64/latest-built",
            import_record=root / "import.json", repo_manifest=root / "manifest.json",
            hardware_repo=root / "hardware", hardware_profile=Path("/usr/src/release/tools/hardware-ports.amd64-identity"),
            hardware_backend="kernel-identity-only", ports=Path("/usr/obj/5BSD-ports"),
            kernel_build=root / "kernel-identity", hardware_work=root / "hardware-work",
            pkg=Path("/usr/local/sbin/pkg-static"),
            source_receipt=root / "source.json",
            ports_support_package=root / "bmake.pkg", ports_support_record=root / "bmake.json",
            allow_debug=False)
        self.assertEqual(command[:4], ("/usr/bin/make", "-C", "/usr/src", "-j"))
        self.assertEqual(command[-1], "system-packages")
        self.assertNotIn("MAKEOBJDIRPREFIX=/usr/obj/usr/src", command)
        self.assertEqual(WORKFLOW.maintained_system_packages_environment(
            objtop=Path("/usr/obj/usr/src/amd64.amd64"), base={}),
            {"MAKEOBJDIRPREFIX": "/usr/obj/usr/src"})
        self.assertIn("PUBLISH_ADVANCE_LATEST=no", command)
        self.assertIn("HARDWARE_BACKEND=kernel-identity-only", command)
        self.assertIn("HARDWARE_WORKDIR=/usr/obj/work/hardware-work", command)
        self.assertIn("BAZEL_IMPORT_RECORD=/usr/obj/work/import.json", command)
        self.assertIn("BAZEL_PORTS_SUPPORT_PACKAGE=/usr/obj/work/bmake.pkg", command)
        self.assertIn("BAZEL_PORTS_SUPPORT_RECORD=/usr/obj/work/bmake.json", command)
        self.assertFalse(any("native-hardware.py" in value or
                             "hardware-packages.py" in value for value in command))
        self.assertNotIn("ALLOW_DEBUG_MALLOC=yes", command)

        amd64 = WORKFLOW.maintained_system_packages_command(
            src=Path("/usr/src"), jobs=16, objtop=Path("/usr/obj/usr/src/amd64.amd64"),
            arch="amd64", abi="FreeBSD:16:amd64",
            repository_root=root / "repo-amd64",
            complete=root / "repo-amd64/FreeBSD:16:amd64/test.complete",
            base_repository=root / "base-amd64/FreeBSD:16:amd64/latest-built",
            import_record=root / "import-amd64.json",
            repo_manifest=root / "manifest-amd64.json", hardware_repo=root / "hardware-amd64",
            hardware_profile=Path("/usr/src/release/tools/hardware-ports.amd64"),
            hardware_backend="native-ports", ports=Path("/usr/obj/5BSD-ports"),
            kernel_build=root / "bazel-kernel-build-tree", hardware_work=root / "hardware-work-amd64",
            pkg=Path("/usr/local/sbin/pkg-static"), source_receipt=root / "source.json",
            ports_support_package=root / "bmake-amd64.pkg", ports_support_record=root / "bmake-amd64.json",
            allow_debug=False)
        self.assertEqual(amd64[-1], "system-packages")
        self.assertIn("KERNBUILDDIR=/usr/obj/work/bazel-kernel-build-tree", amd64)
        self.assertIn("HARDWARE_BACKEND=native-ports", amd64)
        self.assertIn("HARDWARE_WORKDIR=/usr/obj/work/hardware-work-amd64", amd64)
        self.assertIn("HARDWARE_PORT_LIST=/usr/src/release/tools/hardware-ports.amd64", amd64)
        self.assertIn("PORTSDIR=/usr/obj/5BSD-ports", amd64)

        arm64 = WORKFLOW.maintained_system_packages_command(
            src=Path("/usr/src"), jobs=16, objtop=Path("/usr/obj/usr/src/arm64.aarch64"),
            arch="aarch64", abi="FreeBSD:16:aarch64",
            repository_root=root / "repo-arm64",
            complete=root / "repo-arm64/FreeBSD:16:aarch64/test.complete",
            base_repository=root / "base-arm64/FreeBSD:16:aarch64/latest-built",
            import_record=root / "import-arm64.json",
            repo_manifest=root / "manifest-arm64.json", hardware_repo=root / "hardware-arm64",
            hardware_profile=Path("/usr/src/release/tools/hardware-ports.aarch64"),
            hardware_backend="native-ports", ports=Path("/usr/obj/5BSD-ports"),
            kernel_build=root / "bazel-kernel-build-tree", hardware_work=root / "hardware-work-arm64",
            pkg=Path("/usr/local/sbin/pkg-static"), source_receipt=root / "source.json",
            ports_support_package=root / "bmake-arm64.pkg", ports_support_record=root / "bmake-arm64.json")
        self.assertEqual(arm64[-1], "system-packages")
        self.assertIn("KERNBUILDDIR=/usr/obj/work/bazel-kernel-build-tree", arm64)
        self.assertIn("HARDWARE_BACKEND=native-ports", arm64)
        self.assertIn("HARDWARE_WORKDIR=/usr/obj/work/hardware-work-arm64", arm64)
        self.assertIn("HARDWARE_PORT_LIST=/usr/src/release/tools/hardware-ports.aarch64", arm64)


if __name__ == "__main__":
    unittest.main()
