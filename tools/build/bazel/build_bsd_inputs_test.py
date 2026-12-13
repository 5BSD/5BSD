#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
import json
from pathlib import Path
import re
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
            'bootstrap-sdk-receipt': '/usr/obj/external-sdk/receipt.json',
            'bootstrap-sdk-trust-store': '/etc/5bsd/bootstrap-sdk-trust.json',
            'bootstrap-sdk-trust-policy-sha256': 'a' * 64,
            'targets': ['//placeholder:target'], 'tests': [],
            'build-settings': {'//tools/build/bazel/config:kernel_debug': False},
        }))
        profile_values = {label: (False if kind == 'bool' else 'no')
                          for label, (_, kind) in build_bsd_inputs.PROFILE_SETTINGS.items()}
        profile_values.update({
            '//tools/build/bazel/config:tests': True,
            '//tools/build/bazel/config:tests_support': 'yes',
            '//tools/build/bazel/config:dtrace': True,
            '//tools/build/bazel/config:cddl': True,
        })
        self.profile_patch = mock.patch.object(build_bsd_inputs, 'profile_settings',
            return_value=(profile_values,
                          {'path': str(self.objtop / '.src_opts'), 'sha256': 'profile'}))
        self.profile_patch.start()

    def tearDown(self):
        if self.profile_patch:
            self.profile_patch.stop()
        self.temp.cleanup()

    def prepare(self, *args, allow_debug_publication=False, module_selectors=None):
        return build_bsd_inputs.prepare(*args, self.src, self.objtop,
                                        allow_debug_publication=allow_debug_publication,
                                        module_selectors=module_selectors)

    def load(self):
        return json.loads(self.output.read_text())

    def test_world_binds_world_label_and_production(self):
        result = self.prepare(self.template, self.output, 'world',
                                          'aarch64', 'GENERIC', 16, True)
        self.assertEqual(result, [('world', self.output)])
        config = self.load()
        self.assertEqual(config['target-kind'], 'userland')
        self.assertEqual(config['targets'], ['//:world_installation_candidates'])
        self.assertEqual(config['bootstrap-sdk-receipt'],
                         '/usr/obj/external-sdk/receipt.json')
        self.assertEqual(config['bootstrap-sdk-trust-store'],
                         '/etc/5bsd/bootstrap-sdk-trust.json')
        self.assertEqual(config['bootstrap-sdk-trust-policy-sha256'], 'a' * 64)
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
        for arch, target in (('amd64', '//:amd64_system_packages_with_kernel_identity'),
                             ('aarch64', '//:arm64_system_packages_with_kernel_identity')):
            with self.subTest(arch=arch):
                self.prepare(self.template, self.output, 'packages',
                                         arch, 'GENERIC', 16, True)
                config = self.load()
                self.assertEqual(config['targets'], [target])
                self.assertEqual(config['target-kind'], 'userland')
                self.assertEqual(config['tests'], [])
                self.assertIs(config['build-settings']['//tools/build/bazel/config:tests'], False)
                self.assertEqual(config['build-settings']['//tools/build/bazel/config:tests_support'], 'yes')
                self.assertIs(config['build-settings']['//tools/build/bazel/config:malloc_production'], True)
                self.assertEqual(config['build-settings']['//tools/build/bazel/config:build_jobs'], 16)
                self.assertIs(config['build-settings']['//tools/build/bazel/config:source_packages'], True)
                self.assertIs(config['build-settings']['//tools/build/bazel/config:make'], False)
                provenance = json.loads(self.output.with_name(self.output.name + '.make-profile.json').read_text())
                self.assertEqual(provenance['input_sha256'], build_bsd_inputs.digest(self.output))
                self.assertEqual(provenance['profile']['path'], str(self.objtop / '.src_opts'))
                self.assertIs(provenance['settings']['//tools/build/bazel/config:tests'], True)
        with self.assertRaisesRegex(ValueError, 'production malloc'):
            self.prepare(self.template, self.output, 'packages',
                                     'amd64', 'GENERIC', 16, False)
        with self.assertRaisesRegex(ValueError, 'production malloc'):
            self.prepare(self.template, self.output, 'ports-support',
                         'amd64', 'GENERIC', 16, False)
        with self.assertRaisesRegex(ValueError, 'only for amd64 and arm64'):
            self.prepare(self.template, self.output, 'packages',
                                     'riscv64', 'GENERIC', 16, True)

    def test_explicit_debug_publication_allows_both_combined_package_roots(self):
        for action in ('packages', 'ports-support'):
            with self.subTest(action=action):
                self.prepare(self.template, self.output, action,
                             'aarch64', 'GENERIC', 16, False,
                             allow_debug_publication=True)
                self.assertIs(self.load()['build-settings']['//tools/build/bazel/config:malloc_production'], False)
        with self.assertRaisesRegex(ValueError, 'only for development/debug package builds'):
            self.prepare(self.template, self.output, 'world',
                         'amd64', 'GENERIC', 16, False,
                         allow_debug_publication=True)
        with self.assertRaisesRegex(ValueError, 'only for development/debug package builds'):
            self.prepare(self.template, self.output, 'packages',
                         'amd64', 'GENERIC', 16, True,
                         allow_debug_publication=True)

    def test_ports_support_root_is_separate_and_forces_make_disabled(self):
        for arch in ('amd64', 'aarch64'):
            with self.subTest(arch=arch):
                self.prepare(self.template, self.output, 'ports-support',
                             arch, 'GENERIC', 16, True)
                config = self.load()
                self.assertEqual(config['targets'], ['//:ports_bmake_packages'])
                self.assertFalse(config['build-settings']['//tools/build/bazel/config:source_packages'])
                self.assertIs(config['build-settings']['//tools/build/bazel/config:make'], False)
                self.assertIs(config['build-settings']['//tools/build/bazel/config:tests'], False)
        profile_values = {label: (False if kind == 'bool' else 'no')
                          for label, (_, kind) in build_bsd_inputs.PROFILE_SETTINGS.items()}
        profile_values['//tools/build/bazel/config:make'] = True
        profile = {'path': str(self.objtop / '.src_opts'), 'sha256': 'profile'}
        with mock.patch.object(build_bsd_inputs, 'profile_settings',
                               return_value=(profile_values, profile)):
            for arch in ('amd64', 'aarch64'):
                self.prepare(self.template, self.output, 'packages',
                             arch, 'GENERIC', 16, True)
                self.assertIs(self.load()['build-settings']['//tools/build/bazel/config:make'], False)
                provenance = json.loads(self.output.with_name(self.output.name + '.make-profile.json').read_text())
                self.assertIs(provenance['settings']['//tools/build/bazel/config:make'], True)

    def test_kernel_tree_action_selects_architecture_bundle(self):
        for arch, label in (('amd64', '//sys/amd64/conf:generic_kernel_build_tree'),
                            ('aarch64', '//sys/arm64/conf:generic_kernel_build_tree')):
            with self.subTest(arch=arch):
                profile_values = {label: (False if kind == 'bool' else 'no')
                                  for label, (_, kind) in build_bsd_inputs.PROFILE_SETTINGS.items()}
                profile_values['//tools/build/bazel/config:make'] = True
                profile_values['//tools/build/bazel/config:tests'] = True
                profile = {'path': str(self.objtop / '.src_opts'), 'sha256': 'profile'}
                with mock.patch.object(build_bsd_inputs, 'profile_settings',
                                       return_value=(profile_values, profile)):
                    result = self.prepare(self.template, self.output, 'kernel-tree',
                                          arch, 'GENERIC', 16, True)
                self.assertEqual(result, [('kernel-tree', self.output)])
                config = self.load()
                self.assertEqual(config['target-kind'], 'kernel')
                self.assertEqual(config['targets'], [label])
                self.assertIs(config['build-settings']['//tools/build/bazel/config:tests'], False)
                self.assertIs(config['build-settings']['//tools/build/bazel/config:make'], False)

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
        self.objtop.joinpath('.src_opts').write_text('TARGET=amd64\nTARGET_ARCH=amd64\nWITH_TESTS=1\nWITHOUT_LOADER_VERIEXEC_VECTX=1\nWITHOUT_LOADER_VERIEXEC_PASS_MANIFEST=1\n')
        values = []
        for label, (_, kind) in build_bsd_inputs.PROFILE_SETTINGS.items():
            values.append('yes' if label in {
                '//tools/build/bazel/config:tests',
                '//tools/build/bazel/config:tests_support',
                '//tools/build/bazel/config:dtrace',
                '//tools/build/bazel/config:cddl'} else 'no')
        output = ('Entering world for amd64:amd64\n' + str(self.objtop) +
                  '\namd64\namd64\n' + '\n'.join(values) + '\n')
        completed = mock.Mock(returncode=0, stdout=output, stderr='')
        with mock.patch.object(build_bsd_inputs.Path, 'is_relative_to', return_value=True), \
             mock.patch.object(build_bsd_inputs.subprocess, 'run', return_value=completed) as run:
            values, profile = build_bsd_inputs.profile_settings(self.src, self.objtop, 'amd64')
        self.assertEqual(set(values), set(build_bsd_inputs.PROFILE_SETTINGS))
        self.assertIs(values['//tools/build/bazel/config:tests'], True)
        self.assertEqual(values['//tools/build/bazel/config:tests_support'], 'yes')
        self.assertIs(values['//tools/build/bazel/config:sendmail'], False)
        self.assertIs(values['//tools/build/bazel/config:lpr'], False)
        self.assertIs(values['//tools/build/bazel/config:fdt'], False)
        self.assertIs(values['//tools/build/bazel/config:nis'], False)
        self.assertIs(values['//tools/build/bazel/config:loader_veriexec_vectx'], False)
        self.assertIs(values['//tools/build/bazel/config:loader_veriexec_pass_manifest'], False)
        self.assertEqual(profile['target'], 'amd64')
        argv = run.call_args.args[0]
        self.assertIn('buildenv', argv)
        self.assertIn('TARGET_ARCH=amd64', argv)
        self.assertIn('WITHOUT_LOADER_VERIEXEC_VECTX=1', argv)
        self.assertIn('WITHOUT_LOADER_VERIEXEC_PASS_MANIFEST=1', argv)

    def test_profile_setting_rejects_ambiguous_make_value(self):
        self.profile_patch.stop()
        self.profile_patch = None
        values = ['yes' if kind == 'tri' else 'no'
                  for _, (_, kind) in build_bsd_inputs.PROFILE_SETTINGS.items()]
        values[list(build_bsd_inputs.PROFILE_SETTINGS).index(
            '//tools/build/bazel/config:tests')] = '1'
        output = ('Entering world for amd64:amd64\n' + str(self.objtop) +
                  '\namd64\namd64\n' + '\n'.join(values) + '\n')
        completed = mock.Mock(returncode=0, stdout=output, stderr='')
        with mock.patch.object(build_bsd_inputs.Path, 'is_relative_to', return_value=True), \
             mock.patch.object(build_bsd_inputs.subprocess, 'run', return_value=completed):
            with self.assertRaisesRegex(ValueError, 'ambiguous Make feature value MK_TESTS'):
                build_bsd_inputs.profile_settings(self.src, self.objtop, 'amd64')

    def test_arm64_profile_identity_and_fdt_selection(self):
        self.profile_patch.stop()
        self.profile_patch = None
        self.objtop.joinpath('.src_opts').write_text('TARGET=arm64\nTARGET_ARCH=aarch64\nWITHOUT_FDT=1\n')
        values = ['no' for _ in build_bsd_inputs.PROFILE_SETTINGS]
        values[0] = 'yes'
        values[1] = 'yes'
        fdt_index = list(build_bsd_inputs.PROFILE_SETTINGS).index('//tools/build/bazel/config:fdt')
        values[fdt_index] = 'yes'
        output = ('Entering world for aarch64:arm64\n' + str(self.objtop) +
                  '\narm64\naarch64\n' + '\n'.join(values) + '\n')
        completed = mock.Mock(returncode=0, stdout=output, stderr='')
        with mock.patch.object(build_bsd_inputs.Path, 'is_relative_to', return_value=True), \
             mock.patch.object(build_bsd_inputs.subprocess, 'run', return_value=completed):
            values, profile = build_bsd_inputs.profile_settings(self.src, self.objtop, 'aarch64')
        self.assertIs(values['//tools/build/bazel/config:fdt'], True)
        self.assertEqual((profile['target'], profile['target_arch']), ('arm64', 'aarch64'))

    def test_package_selector_manifest_covers_reachable_labels(self):
        root = Path(build_bsd_inputs.__file__).resolve().parents[3]
        manifest = json.loads((root / 'tools/build/bazel/package-selector-manifest.json').read_text())
        settings = manifest['settings']
        declared = {f'//tools/build/bazel/config:{name}' for name in re.findall(
            r'(?:bool_flag|string_flag|int_flag|label_flag|kernel_option_setting|'
            r'config_setting|selects\.config_setting_group)\(\s*name\s*=\s*"([^"]+)"',
            (root / 'tools/build/bazel/config/BUILD.bazel').read_text())}
        sources = [root / path for path in manifest['aggregate_sources']]
        if manifest.get('world_package_family_builds'):
            world_packages = (root / manifest['world_package_family_source']).read_text()
            package_names = set(re.findall(r'//packages/([^:/]+):family', world_packages))
            sources.extend(root / 'packages' / name / 'BUILD.bazel' for name in package_names)
        reachable = set()
        for path in sources:
            text = path.read_text()
            reachable.update(re.findall(r'//tools/build/bazel/config:([A-Za-z0-9_]+)', text))
        labels = {f'//tools/build/bazel/config:{name}' for name in reachable}
        self.assertTrue(labels <= set(settings), 'unclassified reachable selectors: ' +
                        ', '.join(sorted(labels - set(settings))))
        self.assertTrue(set(settings) <= declared, 'manifest labels not declared in config BUILD: ' +
                        ', '.join(sorted(set(settings) - declared)))
        self.assertEqual(set(build_bsd_inputs.PROFILE_SETTINGS), {
            label for label, row in settings.items() if row['class'] == 'direct-mk'})
        self.assertFalse([label for label, row in settings.items()
                          if row['class'] == 'unmapped-source'],
                         'source-selection selectors must have an explicit mapping or class')
        for label, row in settings.items():
            kind = row['class']
            self.assertIn(kind, {'direct-mk', 'derived', 'platform-derived',
                                 'kernel-only', 'metadata-policy'}, label)
            if kind == 'direct-mk':
                self.assertRegex(row.get('make_variable', ''), r'^MK_[A-Z0-9_]+$', label)
                self.assertIn(row.get('conversion'), {'bool', 'tri'}, label)
            elif kind in ('derived', 'platform-derived'):
                self.assertTrue(row.get('depends_on'), label)
                self.assertTrue(set(row['depends_on']) <= set(settings), label)
            else:
                self.assertTrue(row.get('reason'), label)

    def test_module_selector_inputs_are_refused_until_bazel_root_graph_supports_them(self):
        selectors = {
            'modules-override': 'foo bar',
            'modules-extra': 'baz',
            'without-modules': 'old*',
            'all-modules': True,
        }
        for action in ('world', 'packages'):
            with self.subTest(action=action), self.assertRaisesRegex(
                    ValueError, 'refusing requested selectors: MODULES_OVERRIDE, MODULES_EXTRA, WITHOUT_MODULES, ALL_MODULES'):
                self.prepare(self.template, self.output, action,
                             'amd64', 'GENERIC', 8, True,
                             module_selectors=selectors)
        config = json.loads(self.template.read_text())
        config['build-settings']['//tools/build/bazel/config:modules_override'] = 'foo'
        self.template.write_text(json.dumps(config))
        with self.assertRaisesRegex(ValueError, 'refusing requested selectors: MODULES_OVERRIDE'):
            self.prepare(self.template, self.output, 'kernel', 'amd64', 'GENERIC', 8, False)


if __name__ == '__main__':
    unittest.main()
