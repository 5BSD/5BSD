#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import build_bsd_inputs


class BuildBsdInputsTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.template = self.root / 'template.json'
        self.output = self.root / 'world.json'
        self.src = self.root / 'src'
        self.objtop = self.root / 'obj'
        self.src.mkdir()
        self.objtop.mkdir()
        (self.objtop / '.src_opts').write_text('TARGET=amd64\nTARGET_ARCH=amd64\n')
        self.template.write_text(json.dumps({
            'format': 5, 'toolchain-workspace': '/usr/obj/sdk',
            'toolchain-receipt': '/usr/obj/sdk.json', 'java-home': '/usr/local/openjdk',
            'repository-cache': '/usr/obj/cache', 'distdirs': [],
            'targets': ['//placeholder:target'], 'tests': [],
            'build-settings': {'//tools/build/bazel/config:kernel_debug': False},
        }))
        self.profile_patch = mock.patch.object(build_bsd_inputs, 'profile_settings',
            return_value=({'//tools/build/bazel/config:tests': True,
                           '//tools/build/bazel/config:tests_support': 'yes',
                           '//tools/build/bazel/config:dtrace': True,
                           '//tools/build/bazel/config:cddl': True,
                           '//tools/build/bazel/config:sendmail': False,
                           '//tools/build/bazel/config:lpr': False,
                           '//tools/build/bazel/config:fdt': False,
                           '//tools/build/bazel/config:nis': False},
                          {'path': str(self.objtop / '.src_opts'), 'sha256': 'profile'}))
        self.profile_patch.start()

    def tearDown(self):
        if self.profile_patch:
            self.profile_patch.stop()
        self.temp.cleanup()

    def prepare(self, *args):
        return build_bsd_inputs.prepare(*args, self.src, self.objtop)

    def load(self):
        return json.loads(self.output.read_text())

    def test_world_binds_world_label_and_production(self):
        result = self.prepare(self.template, self.output, 'world',
                                          'aarch64', 'GENERIC', 16, True)
        self.assertEqual(result, [('world', self.output)])
        config = self.load()
        self.assertEqual(config['target-kind'], 'userland')
        self.assertEqual(config['targets'], ['//:world_installation_candidates'])
        self.assertEqual(config['tests'], [])
        self.assertIs(config['build-settings']['//tools/build/bazel/config:malloc_production'], True)
        self.assertEqual(config['build-settings']['//tools/build/bazel/config:build_jobs'], 16)

    def test_build_splits_userland_and_kernel_configs(self):
        result = self.prepare(self.template, self.output, 'build',
                                          'amd64', 'GENERIC', 8, False)
        self.assertEqual([action for action, _ in result], ['world', 'kernel'])
        world = json.loads(result[0][1].read_text())
        kernel = json.loads(result[1][1].read_text())
        self.assertEqual(world['target-kind'], 'userland')
        self.assertEqual(kernel['target-kind'], 'kernel')
        self.assertEqual(kernel['targets'], ['//sys/amd64/conf:generic_kernel'])
        self.assertIs(kernel['build-settings']['//tools/build/bazel/config:malloc_production'], False)
        self.assertNotIn('//tools/build/bazel/config:tests', kernel['build-settings'])

    def test_kernel_target_maps_all_frontend_architectures_and_jobs(self):
        for arch, target in (('amd64', '//sys/amd64/conf:generic_kernel'),
                             ('aarch64', '//sys/arm64/conf:generic_kernel'),
                             ('riscv64', '//sys/riscv/conf:generic_kernel')):
            with self.subTest(arch=arch):
                self.prepare(self.template, self.output, 'kernel',
                                         arch, 'GENERIC', 11, False)
                config = self.load()
                self.assertEqual(config['targets'], [target])
                self.assertEqual(config['target-kind'], 'kernel')
                self.assertEqual(config['build-settings']['//tools/build/bazel/config:build_jobs'], 11)

    def test_packages_select_system_pkgbase_and_require_production_malloc(self):
        for arch, target in (('amd64', '//:amd64_system_packages'),
                             ('aarch64', '//:arm64_system_packages')):
            with self.subTest(arch=arch):
                self.prepare(self.template, self.output, 'packages',
                                         arch, 'GENERIC', 16, True)
                config = self.load()
                self.assertEqual(config['targets'], [target])
                self.assertEqual(config['target-kind'], 'userland')
                self.assertEqual(config['tests'], [])
                self.assertIs(config['build-settings']['//tools/build/bazel/config:tests'], True)
                self.assertEqual(config['build-settings']['//tools/build/bazel/config:tests_support'], 'yes')
                self.assertIs(config['build-settings']['//tools/build/bazel/config:malloc_production'], True)
                self.assertEqual(config['build-settings']['//tools/build/bazel/config:build_jobs'], 16)
                self.assertIs(config['build-settings']['//tools/build/bazel/config:source_packages'], True)
                provenance = json.loads(self.output.with_name(self.output.name + '.make-profile.json').read_text())
                self.assertEqual(provenance['input_sha256'], build_bsd_inputs.digest(self.output))
                self.assertEqual(provenance['profile']['path'], str(self.objtop / '.src_opts'))
                self.assertIs(provenance['settings']['//tools/build/bazel/config:tests'], True)
        with self.assertRaisesRegex(ValueError, 'production malloc'):
            self.prepare(self.template, self.output, 'packages',
                                     'amd64', 'GENERIC', 16, False)
        with self.assertRaisesRegex(ValueError, 'only for amd64 and arm64'):
            self.prepare(self.template, self.output, 'packages',
                                     'riscv64', 'GENERIC', 16, True)

    def test_rejects_unsupported_kernel_and_non_format5(self):
        with self.assertRaisesRegex(ValueError, 'only the declared GENERIC'):
            self.prepare(self.template, self.output, 'kernel',
                                     'amd64', 'CUSTOM', 8, False)
        self.template.write_text('{"format": 4}')
        with self.assertRaisesRegex(ValueError, 'format-5'):
            self.prepare(self.template, self.output, 'world',
                                     'amd64', 'GENERIC', 8, False)

    def test_source_packages_are_exclusive_to_packages_action(self):
        for action in ('build', 'world', 'kernel'):
            with self.subTest(action=action):
                self.prepare(self.template, self.output, action,
                                         'amd64', 'GENERIC', 8, False)
                path = self.output.with_name(self.output.name + '-world') if action == 'build' else self.output
                self.assertIs(json.loads(path.read_text())['build-settings']['//tools/build/bazel/config:source_packages'], False)

    def test_profile_settings_query_is_bound_and_maps_yes_no(self):
        self.profile_patch.stop()
        self.profile_patch = None
        self.objtop.joinpath('.src_opts').write_text('TARGET=amd64\nTARGET_ARCH=amd64\nWITH_TESTS=1\n')
        output = 'Entering world for amd64:amd64\n' + str(self.objtop) + '\namd64\namd64\nyes\nyes\nyes\nyes\nno\nno\nno\nno\n'
        completed = mock.Mock(returncode=0, stdout=output, stderr='')
        with mock.patch.object(build_bsd_inputs.Path, 'is_relative_to', return_value=True), \
             mock.patch.object(build_bsd_inputs.subprocess, 'run', return_value=completed) as run:
            values, profile = build_bsd_inputs.profile_settings(self.src, self.objtop, 'amd64')
        self.assertEqual(values, {
            '//tools/build/bazel/config:tests': True,
            '//tools/build/bazel/config:tests_support': 'yes',
            '//tools/build/bazel/config:dtrace': True,
            '//tools/build/bazel/config:cddl': True,
            '//tools/build/bazel/config:sendmail': False,
            '//tools/build/bazel/config:lpr': False,
            '//tools/build/bazel/config:fdt': False,
            '//tools/build/bazel/config:nis': False,
        })
        self.assertEqual(profile['target'], 'amd64')
        argv = run.call_args.args[0]
        self.assertIn('buildenv', argv)
        self.assertIn('TARGET_ARCH=amd64', argv)

    def test_profile_setting_rejects_ambiguous_make_value(self):
        self.profile_patch.stop()
        self.profile_patch = None
        output = 'Entering world for amd64:amd64\n' + str(self.objtop) + '\namd64\namd64\n1\nyes\nyes\nyes\nno\nno\nno\nno\n'
        completed = mock.Mock(returncode=0, stdout=output, stderr='')
        with mock.patch.object(build_bsd_inputs.Path, 'is_relative_to', return_value=True), \
             mock.patch.object(build_bsd_inputs.subprocess, 'run', return_value=completed):
            with self.assertRaisesRegex(ValueError, 'ambiguous Make feature value MK_TESTS'):
                build_bsd_inputs.profile_settings(self.src, self.objtop, 'amd64')

    def test_arm64_profile_identity_and_fdt_selection(self):
        self.profile_patch.stop()
        self.profile_patch = None
        self.objtop.joinpath('.src_opts').write_text('TARGET=arm64\nTARGET_ARCH=aarch64\nWITHOUT_FDT=1\n')
        output = 'Entering world for aarch64:arm64\n' + str(self.objtop) + '\narm64\naarch64\nyes\nyes\nyes\nyes\nno\nno\nyes\nno\n'
        completed = mock.Mock(returncode=0, stdout=output, stderr='')
        with mock.patch.object(build_bsd_inputs.Path, 'is_relative_to', return_value=True), \
             mock.patch.object(build_bsd_inputs.subprocess, 'run', return_value=completed):
            values, profile = build_bsd_inputs.profile_settings(self.src, self.objtop, 'aarch64')
        self.assertIs(values['//tools/build/bazel/config:fdt'], True)
        self.assertEqual((profile['target'], profile['target_arch']), ('arm64', 'aarch64'))


if __name__ == '__main__':
    unittest.main()
