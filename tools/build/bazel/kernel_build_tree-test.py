#!/usr/local/bin/python3.12
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Kory Heard
"""Tests deterministic KERNBUILDDIR bundling and hostile archive rejection."""
import hashlib
import io
from pathlib import Path
import tarfile
import tempfile
import unittest

import kernel_build_tree as tree


class KernelBuildTreeTest(unittest.TestCase):
    def fixture(self, root, architecture="amd64"):
        source = root / "config"
        source.mkdir()
        files = {
            "opt_global.h": b"#define FOO 1\n",
            "opt_platform.h": b"#define FDT 1\n",
            "config.c": b"/* generated config */\n",
            "env.c": b"/* generated env */\n",
            "hints.c": b"/* generated hints */\n",
            "device_if.h": b"/* generated device interface */\n",
            "bus_if.h": b"/* generated bus interface */\n",
            "vnode_if.h": b"/* generated vnode interface */\n",
        }
        for name, data in files.items():
            (source / name).write_bytes(data)
        include = "/usr/src/sys/amd64/include" if architecture == "amd64" else "/usr/src/sys/arm64/include"
        (source / "machine").symlink_to(include)
        kernel = root / "kernel"
        kernel.write_bytes(b"GENERIC kernel bytes\n")
        return source, kernel

    def test_deterministic_bundle_roundtrip_and_required_make_inputs(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source, kernel = self.fixture(root)
            first, second = root / "one.tar", root / "two.tar"
            digest = tree.create(source, kernel, first)
            self.assertEqual(digest, tree.create(source, kernel, second))
            self.assertEqual(first.read_bytes(), second.read_bytes())
            destination = root / "out"
            kernel_digest = tree.extract(first, destination, expected_sha256=digest)
            self.assertEqual(kernel_digest, hashlib.sha256(kernel.read_bytes()).hexdigest())
            for name in tree.REQUIRED_PATHS:
                self.assertTrue((destination / name).is_file(), name)
            self.assertEqual((destination / "machine").readlink(),
                             Path("/usr/src/sys/amd64/include"))

    def test_arm64_bundle_preserves_only_target_machine_alias(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source, kernel = self.fixture(root, "aarch64")
            archive = root / "arm64.tar"
            digest = tree.create(source, kernel, archive, "aarch64")
            destination = root / "arm64-out"
            tree.extract(archive, destination, expected_sha256=digest,
                         architecture="aarch64")
            self.assertEqual((destination / "machine").readlink(),
                             Path("/usr/src/sys/arm64/include"))
            with self.assertRaisesRegex(ValueError, "Make kernel include alias"):
                tree.extract(archive, root / "wrong-arch", architecture="amd64")

    def test_rejects_unreviewed_symlinks_at_creation(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source, kernel = self.fixture(root)
            (source / "escape").symlink_to("/etc/passwd")
            with self.assertRaisesRegex(ValueError, "Make kernel include alias"):
                tree.create(source, kernel, root / "out.tar")

    def test_materializes_processwrapper_links_to_matching_execroot_files(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            output_base = root / "bazel-root"
            relative = Path("bazel-out/freebsd-opt/bin/sys/amd64/conf/generic_config.generated")
            source = (output_base / "sandbox/processwrapper-sandbox/123/execroot/_main" / relative)
            source.mkdir(parents=True)
            artifact = output_base / "execroot/_main" / relative
            artifact.mkdir(parents=True)
            for name, data in {
                "opt_global.h": b"#define FOO 1\n",
                "opt_platform.h": b"#define FDT 1\n",
                "config.c": b"/* generated config */\n",
                "env.c": b"/* generated env */\n",
                "hints.c": b"/* generated hints */\n",
            }.items():
                (source / name).write_bytes(data)
            (source / "machine").symlink_to("/usr/src/sys/amd64/include")
            (artifact / "opt_generated.h").write_bytes(b"/* generated */\n")
            (source / "opt_generated.h").symlink_to(artifact / "opt_generated.h")
            kernel_relative = Path("bazel-out/freebsd-opt/bin/sys/amd64/conf/generic/kernel")
            kernel = (output_base / "sandbox/processwrapper-sandbox/123/execroot/_main" /
                      kernel_relative)
            kernel.parent.mkdir(parents=True)
            kernel_artifact = output_base / "execroot/_main" / kernel_relative
            kernel_artifact.parent.mkdir(parents=True)
            kernel_artifact.write_bytes(b"GENERIC kernel bytes\n")
            kernel.symlink_to(kernel_artifact)
            archive = root / "bundle.tar"
            tree.create(source, kernel, archive)
            with tarfile.open(archive) as bundle:
                member = bundle.getmember("opt_generated.h")
                self.assertTrue(member.isfile())
                self.assertEqual(bundle.extractfile(member).read(), b"/* generated */\n")
                member = bundle.getmember("kernel")
                self.assertTrue(member.isfile())
                self.assertEqual(bundle.extractfile(member).read(), b"GENERIC kernel bytes\n")

    def test_rejects_traversal_and_symlink_parent_archive_members(self):
        cases = (("../escape", tarfile.REGTYPE, ""),
                 ("config", tarfile.SYMTYPE, "/tmp"),
                 ("config/file", tarfile.REGTYPE, ""),
                 ("nested///", tarfile.DIRTYPE, ""))
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for index, (name, kind, link) in enumerate(cases):
                archive = root / (str(index) + ".tar")
                with tarfile.open(archive, "w") as output:
                    link_info = tarfile.TarInfo("config")
                    link_info.type = tarfile.SYMTYPE
                    link_info.linkname = "/tmp"
                    if index == 0:
                        info = tarfile.TarInfo(name)
                        info.size = 1
                        output.addfile(info, io.BytesIO(b"x"))
                    elif index == 3:
                        info = tarfile.TarInfo(name)
                        info.type = kind
                        output.addfile(info)
                    else:
                        output.addfile(link_info)
                        info = tarfile.TarInfo(name)
                        info.size = 1
                        output.addfile(info, io.BytesIO(b"x"))
                with self.subTest(name=name), self.assertRaises(ValueError):
                    tree.extract(archive, root / ("out" + str(index)))

    def test_rejects_tampered_hash_and_missing_required_headers(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source, kernel = self.fixture(root)
            archive = root / "bundle.tar"
            digest = tree.create(source, kernel, archive)
            with self.assertRaisesRegex(ValueError, "hash mismatch"):
                tree.extract(archive, root / "bad-hash", expected_sha256="0" * 64)
            (source / "opt_global.h").unlink()
            tree.create(source, kernel, archive)
            with self.assertRaisesRegex(ValueError, "opt_global.h"):
                tree.extract(archive, root / "missing")

    def test_rejects_hardlinks_and_special_members(self):
        for kind in (tarfile.LNKTYPE, tarfile.FIFOTYPE):
            with tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                archive = root / "bad.tar"
                with tarfile.open(archive, "w") as output:
                    info = tarfile.TarInfo("member")
                    info.type = kind
                    info.linkname = "elsewhere"
                    output.addfile(info)
                with self.subTest(kind=kind), self.assertRaisesRegex(ValueError, "unsupported"):
                    tree.extract(archive, root / "out")


if __name__ == "__main__":
    unittest.main()
