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

    def test_rejects_unsupported_kernel_and_non_format5(self):
        with self.assertRaisesRegex(ValueError, 'only the declared GENERIC'):
            build_bsd_inputs.prepare(self.template, self.output, 'kernel',
                                     'amd64', 'CUSTOM', 8, False)
        self.template.write_text('{"format": 4}')
        with self.assertRaisesRegex(ValueError, 'format-5'):
            build_bsd_inputs.prepare(self.template, self.output, 'world',
                                     'amd64', 'GENERIC', 8, False)


if __name__ == '__main__':
    unittest.main()
