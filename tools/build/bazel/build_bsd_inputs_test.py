#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
import json
from pathlib import Path
import tempfile
import unittest

import build_bsd_inputs


class BuildBsdInputsTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.template = self.root / 'template.json'
        self.output = self.root / 'world.json'
        self.template.write_text(json.dumps({
            'format': 5, 'toolchain-workspace': '/usr/obj/sdk',
            'toolchain-receipt': '/usr/obj/sdk.json', 'java-home': '/usr/local/openjdk',
            'repository-cache': '/usr/obj/cache', 'distdirs': [],
            'targets': ['//placeholder:target'], 'tests': [],
            'build-settings': {'//tools/build/bazel/config:kernel_debug': False},
        }))

    def tearDown(self):
        self.temp.cleanup()

    def load(self):
        return json.loads(self.output.read_text())

    def test_world_binds_world_label_and_production(self):
        result = build_bsd_inputs.prepare(self.template, self.output, 'world',
                                          'aarch64', 'GENERIC', 16, True)
        self.assertEqual(result, [('world', self.output)])
        config = self.load()
        self.assertEqual(config['target-kind'], 'userland')
        self.assertEqual(config['targets'], ['//:world_installation_candidates'])
        self.assertEqual(config['tests'], [])
        self.assertIs(config['build-settings']['//tools/build/bazel/config:malloc_production'], True)
        self.assertEqual(config['build-settings']['//tools/build/bazel/config:build_jobs'], 16)

    def test_build_splits_userland_and_kernel_configs(self):
        result = build_bsd_inputs.prepare(self.template, self.output, 'build',
                                          'amd64', 'GENERIC', 8, False)
        self.assertEqual([action for action, _ in result], ['world', 'kernel'])
        world = json.loads(result[0][1].read_text())
        kernel = json.loads(result[1][1].read_text())
        self.assertEqual(world['target-kind'], 'userland')
        self.assertEqual(kernel['target-kind'], 'kernel')
        self.assertEqual(kernel['targets'], ['//sys/amd64/conf:generic_kernel'])
        self.assertIs(kernel['build-settings']['//tools/build/bazel/config:malloc_production'], False)

    def test_kernel_target_maps_all_frontend_architectures_and_jobs(self):
        for arch, target in (('amd64', '//sys/amd64/conf:generic_kernel'),
                             ('aarch64', '//sys/arm64/conf:generic_kernel'),
                             ('riscv64', '//sys/riscv/conf:generic_kernel')):
            with self.subTest(arch=arch):
                build_bsd_inputs.prepare(self.template, self.output, 'kernel',
                                         arch, 'GENERIC', 11, False)
                config = self.load()
                self.assertEqual(config['targets'], [target])
                self.assertEqual(config['target-kind'], 'kernel')
                self.assertEqual(config['build-settings']['//tools/build/bazel/config:build_jobs'], 11)

    def test_packages_select_system_pkgbase_and_require_production_malloc(self):
        for arch, target in (('amd64', '//:amd64_system_packages'),
                             ('aarch64', '//:arm64_system_packages')):
            with self.subTest(arch=arch):
                build_bsd_inputs.prepare(self.template, self.output, 'packages',
                                         arch, 'GENERIC', 16, True)
                config = self.load()
                self.assertEqual(config['targets'], [target])
                self.assertEqual(config['target-kind'], 'userland')
                self.assertEqual(config['tests'], [])
                self.assertIs(config['build-settings']['//tools/build/bazel/config:malloc_production'], True)
                self.assertEqual(config['build-settings']['//tools/build/bazel/config:build_jobs'], 16)
                self.assertIs(config['build-settings']['//tools/build/bazel/config:source_packages'], True)
        with self.assertRaisesRegex(ValueError, 'production malloc'):
            build_bsd_inputs.prepare(self.template, self.output, 'packages',
                                     'amd64', 'GENERIC', 16, False)
        with self.assertRaisesRegex(ValueError, 'only for amd64 and arm64'):
            build_bsd_inputs.prepare(self.template, self.output, 'packages',
                                     'riscv64', 'GENERIC', 16, True)

    def test_rejects_unsupported_kernel_and_non_format5(self):
        with self.assertRaisesRegex(ValueError, 'only the declared GENERIC'):
            build_bsd_inputs.prepare(self.template, self.output, 'kernel',
                                     'amd64', 'CUSTOM', 8, False)
        self.template.write_text('{"format": 4}')
        with self.assertRaisesRegex(ValueError, 'format-5'):
            build_bsd_inputs.prepare(self.template, self.output, 'world',
                                     'amd64', 'GENERIC', 8, False)

    def test_source_packages_are_exclusive_to_packages_action(self):
        for action in ('build', 'world', 'kernel'):
            with self.subTest(action=action):
                build_bsd_inputs.prepare(self.template, self.output, action,
                                         'amd64', 'GENERIC', 8, False)
                path = self.output.with_name(self.output.name + '-world') if action == 'build' else self.output
                self.assertIs(json.loads(path.read_text())['build-settings']['//tools/build/bazel/config:source_packages'], False)


if __name__ == '__main__':
    unittest.main()
