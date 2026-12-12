#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
"""Focused source-package staging contract regression test."""
import base64
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import stat
import subprocess
import tarfile
import tempfile
import unittest
from unittest import mock


DRIVER = Path(__file__).with_name('source_pkg_create.py')
SPEC = importlib.util.spec_from_file_location('source_pkg_create', DRIVER)
SOURCE_PKG_CREATE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(SOURCE_PKG_CREATE)


class SourcePackageRootTest(unittest.TestCase):
    def test_pkg_create_reads_files_from_usr_src_subtree(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            archive = root / 'src-sys.tar'
            content = b'include <bsd.own.mk>\n'
            installer = b'#!/bin/sh\nexit 0\n'
            with tarfile.open(archive, 'w') as stream:
                info = tarfile.TarInfo('usr/src/sys/Makefile')
                info.mode = 0o644
                info.size = len(content)
                stream.addfile(info, io.BytesIO(content))
                installer_info = tarfile.TarInfo('usr/src/sys/installer.rc.local')
                installer_info.mode = 0o555
                installer_info.size = len(installer)
                stream.addfile(installer_info, io.BytesIO(installer))
            inventory = root / 'src-sys.json'
            inventory.write_text(json.dumps({
                'format': 1,
                'scope': 'git-tracked source package inputs',
                'package': 'src-sys',
                'archive_sha256': hashlib.sha256(archive.read_bytes()).hexdigest(),
                'entries': [{
                    'path_b64': base64.b64encode(b'sys/Makefile').decode('ascii'),
                    'type': 'file',
                    'mode': 0o644,
                    'size': len(content),
                    'sha256': hashlib.sha256(content).hexdigest(),
                }, {
                    'path_b64': base64.b64encode(b'sys/installer.rc.local').decode('ascii'),
                    'type': 'file',
                    'mode': 0o555,
                    'size': len(installer),
                    'sha256': hashlib.sha256(installer).hexdigest(),
                }],
            }), encoding='utf-8')
            output = root / '5BSD-src-sys-16.0.pkg'
            request = {
                'package': 'src-sys', 'version': '16.0', 'prefix': '5BSD',
                'archive': str(archive), 'inventory': str(inventory),
                'output': str(output), 'provenance_output': str(root / 'provenance.json'),
                'pkg': '/fake/pkg', 'flua': '/fake/flua', 'generator': '/fake/generate.lua',
                'template': '/fake/template.ucl', 'ucl_dir': '/fake/ucl',
                'abi_file': '/fake/abi', 'osversion_header': str(root / 'param.h'),
                'threads': 1, 'epoch': 0, 'maintainer': '5BSD', 'www': 'https://example.invalid',
            }
            Path(request['osversion_header']).write_text(
                '#define __FreeBSD_version 1600027\n', encoding='ascii')

            def run(command, **kwargs):
                if command[0] == request['flua']:
                    Path(command[-1]).write_text('name: src-sys\n', encoding='utf-8')
                elif command[0] == request['pkg'] and command[-1:] == ['ABI']:
                    return subprocess.CompletedProcess(command, 0, stdout='FreeBSD:16:amd64\n')
                elif command[0] == request['pkg'] and 'create' in command:
                    package_root = Path(command[command.index('-r') + 1])
                    self.assertEqual(package_root.parts[-2:], ('usr', 'src'))
                    self.assertEqual((package_root / 'sys/Makefile').read_bytes(), content)
                    self.assertEqual(stat.S_IMODE((package_root / 'sys/installer.rc.local').stat().st_mode), 0o555)
                    package_dir = Path(command[len(command) - 1])
                    package_dir.mkdir(exist_ok=True)
                    (package_dir / '5BSD-src-sys-16.0.pkg').write_bytes(b'package')
                else:
                    self.fail('unexpected subprocess command: ' + repr(command))
                return subprocess.CompletedProcess(command, 0)

            with mock.patch.object(SOURCE_PKG_CREATE.subprocess, 'run', side_effect=run):
                SOURCE_PKG_CREATE.create(request)

            self.assertEqual(output.read_bytes(), b'package')


if __name__ == '__main__':
    unittest.main()
