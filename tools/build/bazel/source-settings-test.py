#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Kory Heard
"""Typed source setting serialization, without accepting native flag injection."""
import unittest
import copy
import importlib.util
import os
from pathlib import Path
import tempfile
from unittest.mock import patch
from userland_sdk import verify_profile
from source_graph import frontend_setting_arguments, compiler_triple_settings, setting_arguments, platform_arguments, execution_log_format, action_cache_settings, prepare_action_cache, build_state_directory, validate_sdk_toolchains, source_receipt_path, _qualify


class SettingsTest(unittest.TestCase):
    def test_optional_source_receipt_is_still_bound_when_supplied(self):
        with tempfile.TemporaryDirectory(dir='/usr/obj') as directory:
            receipt = Path(directory) / 'source-provenance.json'
            receipt.write_text('{}\n')
            self.assertEqual(source_receipt_path(receipt), receipt.resolve())
            with self.assertRaisesRegex(ValueError, 'requires a source-provenance receipt'):
                source_receipt_path(None, required=True)
            self.assertIsNone(source_receipt_path(None))

    def test_source_receipt_must_be_regular_and_under_obj(self):
        with tempfile.TemporaryDirectory(dir='/usr/obj') as directory:
            root = Path(directory)
            target = root / 'source.json'
            target.write_text('{}\n')
            link = root / 'source-link.json'
            link.symlink_to(target)
            with self.assertRaisesRegex(ValueError, 'regular file under /usr/obj'):
                source_receipt_path(link)
        with tempfile.TemporaryDirectory() as directory:
            receipt = Path(directory) / 'source.json'
            receipt.write_text('{}\n')
            with self.assertRaisesRegex(ValueError, 'regular file under /usr/obj'):
                source_receipt_path(receipt)

    def test_frontend_cpu_budget(self):
        label = '//tools/build/bazel/config:build_jobs'
        self.assertEqual(frontend_setting_arguments({}, 16), ['--'+label+'=16'])
        self.assertEqual(frontend_setting_arguments({label: 16}, 16), ['--'+label+'=16'])
        for value in [0, -1, True, '16']:
            with self.assertRaises(ValueError):
                frontend_setting_arguments({}, value)
        for value in [8, True, '16']:
            with self.assertRaises(ValueError):
                frontend_setting_arguments({label: value}, 16)

    def test_compiler_triples_follow_execution_and_target_sdks(self):
        settings = {
            '//tools/build/bazel/config:llvm_host_triple': 'aarch64-unknown-freebsd16.0',
            '//tools/build/bazel/config:llvm_default_target_triple': 'aarch64-unknown-freebsd16.0',
        }
        host = {'workspace':'/usr/obj/sdk/workspace', 'receipt':'/usr/obj/sdk/toolchain-inputs.json',
                'receipt_sha256':'a'*64, 'snapshot_sha256':'b'*64}
        cross = {'format':2, 'target':'aarch64-unknown-freebsd16.0',
                 'execution_target':'x86_64-unknown-freebsd16.0', 'execution_sdk':host,
                 'inputs':{host['receipt']:host['receipt_sha256']}, 'snapshot':{}}
        self.assertEqual(compiler_triple_settings(settings, 'aarch64', 'userland', cross), {
            '//tools/build/bazel/config:llvm_host_triple': 'x86_64-unknown-freebsd16.0',
            '//tools/build/bazel/config:llvm_default_target_triple': 'aarch64-unknown-freebsd16.0',
        })
        native = {'format': 1, 'target': 'x86_64-unknown-freebsd16.0'}
        self.assertEqual(compiler_triple_settings(settings, 'aarch64', 'kernel', native), {
            '//tools/build/bazel/config:llvm_host_triple': 'x86_64-unknown-freebsd16.0',
            '//tools/build/bazel/config:llvm_default_target_triple': 'aarch64-unknown-freebsd16.0',
        })
        with self.assertRaises(ValueError):
            compiler_triple_settings(settings, 'amd64', 'userland', cross)

    def test_scalars(self):
        self.assertEqual(setting_arguments({"//cfg:enabled": True, "//cfg:jobs": 16, "//cfg:name": "two words"}),
            ["--//cfg:enabled=true", "--//cfg:jobs=16", "--//cfg:name=two words"])

    def test_false_and_empty(self):
        self.assertEqual(setting_arguments({}), [])
        self.assertEqual(setting_arguments({"//:flag": False}), ["--//:flag=false"])

    def test_invalid_labels(self):
        for key in ("--spawn_strategy", "//cfg:flag=value", "//cfg:flag\n", "@external//cfg:flag", 1):
            with self.subTest(key=key), self.assertRaises(ValueError):
                setting_arguments({key: True})

    def test_invalid_values(self):
        for value in (None, 1.5, [], {}, "newline\n", "nul\0"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                setting_arguments({"//cfg:flag": value})

    def test_invalid_container(self):
        for value in ([], None, "--flag"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                setting_arguments(value)


class ActionCacheTest(unittest.TestCase):
    def policy(self):
        return {'name':'qualification', 'max-bytes':1024**3, 'max-age-seconds':86400,
                'idle-delay-seconds':5, 'min-free-bytes':1}

    def test_disabled_has_no_directory_side_effect(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory).resolve()
            self.assertEqual(prepare_action_cache(action_cache_settings({}),root), ({'mode':'disabled'},[]))
            self.assertEqual(list(root.iterdir()),[])

    def test_policy_is_private_and_serialized(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory).resolve();record,flags=prepare_action_cache(action_cache_settings({'action-cache':self.policy()}),root)
            self.assertEqual(Path(record['path']),root/'action-caches/qualification')
            self.assertEqual(Path(record['path']).stat().st_mode & 0o777,0o700)
            self.assertEqual(record['owner_uid'],os.getuid())
            self.assertIn('--disk_cache='+record['path'],flags)
            self.assertIn('--experimental_disk_cache_gc_max_age=86400s',flags)

    def test_invalid_or_injected_policy_rejected(self):
        for value in [False, [], 'cache', {}, dict(self.policy(),name='../escape'),
                dict(self.policy(),name='a b'),dict(self.policy(),**{'max-bytes':True}),
                dict(self.policy(),**{'max-bytes':0}),dict(self.policy(),**{'idle-delay-seconds':300}),
                dict(self.policy(),**{'max-age-seconds':2**31}),dict(self.policy(),extra='--remote_cache=server')]:
            with self.subTest(value=value), self.assertRaises(ValueError):
                action_cache_settings({'action-cache':value})

    def test_symlink_and_shared_cache_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory).resolve();other=root/'other';other.mkdir();(root/'action-caches').symlink_to(other,target_is_directory=True)
            with self.assertRaisesRegex(ValueError,'symlinks'):
                prepare_action_cache(action_cache_settings({'action-cache':self.policy()}),root)
            (root/'action-caches').unlink();(root/'action-caches').mkdir(mode=0o755)
            with self.assertRaisesRegex(ValueError,'private'):
                prepare_action_cache(action_cache_settings({'action-cache':self.policy()}),root)

    def test_free_space_reserve_enforced(self):
        with tempfile.TemporaryDirectory() as directory:
            with patch('source_graph.shutil.disk_usage') as usage:
                usage.return_value.free=0
                with self.assertRaisesRegex(ValueError,'reserve'):
                    prepare_action_cache(action_cache_settings({'action-cache':self.policy()}),Path(directory).resolve())


class BuildStateTest(unittest.TestCase):
    def test_default_and_isolated_states(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory).resolve()
            self.assertEqual(build_state_directory({},root),root/'bazel-root')
            a=build_state_directory({'build-state':'cold'},root)
            b=build_state_directory({'build-state':'restored'},root)
            self.assertNotEqual(a,b)
            self.assertEqual(a.parent.stat().st_mode & 0o777,0o700)

    def test_invalid_names_and_symlinks_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory).resolve()
            for name in [True,[],{},'', '../escape','a b']:
                with self.subTest(name=name),self.assertRaises(ValueError):
                    build_state_directory({'build-state':name},root)
            (root/'isolated-builds').symlink_to(root,target_is_directory=True)
            with self.assertRaisesRegex(ValueError,'symlinks'):
                build_state_directory({'build-state':'cold'},root)


class PlatformTest(unittest.TestCase):
    def test_native_default(self):
        self.assertEqual(platform_arguments({'tests': []}, 'amd64'),
            ['--platforms=@bsd_sdk//toolchain:native', '--host_platform=@bsd_sdk//toolchain:native'])

    def test_kernel_execution_separate(self):
        for arch, platform in [('amd64', 'amd64'), ('aarch64', 'arm64'), ('riscv64', 'riscv64')]:
            flags = platform_arguments({'tests': ['//:host_artifact'], 'target-kind': 'kernel'}, arch)
            self.assertEqual(flags, ['--platforms=//tools/build/bazel/kernel_toolchain:' + platform,
                '--host_platform=@bsd_sdk//toolchain:native',
                '--extra_toolchains=//tools/build/bazel/kernel_toolchain:' + platform + '_registered'])

    def test_unqualified_profiles_rejected(self):
        for config, arch in [({'tests': []}, 'aarch64'), ({'tests': []}, 'riscv64'),
                ({'tests': [], 'target-kind': 'kernel'}, 'powerpc'),
                ({'tests': [], 'target-kind': '--extra_toolchains=//:escape'}, 'amd64')]:
            with self.subTest(config=config, arch=arch), self.assertRaises(ValueError):
                platform_arguments(config, arch)


class StandalonePlatformTest(unittest.TestCase):
    def receipt(self):
        return {'format': 1, 'target': 'x86_64-unknown-freebsd16.0',
                'freestanding_toolchains': 2, 'snapshot': {
                    'toolchain/BUILD.bazel': 'a'*64,
                    'toolchain/cc_toolchain_config.bzl': 'b'*64}}

    def test_stager_metadata_satisfies_source_consumer(self):
        spec = importlib.util.spec_from_file_location('sdk_stage',
            Path(__file__).with_name('libmd-stage-tools.py'))
        stage = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(stage)
        lines, metadata = stage.freestanding_toolchains('x86_64-unknown-freebsd16.0', '21')
        receipt = dict(self.receipt(), **metadata)
        self.assertEqual(receipt['freestanding_toolchain_count'],
                         sum(line.startswith('toolchain(') for line in lines))
        validate_sdk_toolchains(receipt)
        for arch in ['amd64', 'aarch64', 'riscv64']:
            self.assertEqual(platform_arguments({'target-kind':'standalone'}, arch, receipt)[0],
                             '--platforms=@bsd_sdk//toolchain:standalone_' + arch)

    def test_native_sdk_targets_keep_native_execution(self):
        for arch in ['amd64', 'aarch64', 'riscv64']:
            label = '@bsd_sdk//toolchain:standalone_' + arch
            self.assertEqual(platform_arguments({'target-kind':'standalone'}, arch, self.receipt()),
                ['--platforms='+label, '--host_platform=@bsd_sdk//toolchain:native'])

    def test_source_module_requires_bound_sdk_toolchains(self):
        validate_sdk_toolchains(self.receipt())
        for receipt in [None, [], {}, dict(self.receipt(), freestanding_toolchains=True),
                dict(self.receipt(), snapshot=None), dict(self.receipt(), snapshot={})]:
            with self.subTest(receipt=receipt), self.assertRaises(ValueError):
                validate_sdk_toolchains(receipt)

    def test_old_or_incomplete_capability_rejected(self):
        for value in [None, False, True, 0, 1, '2']:
            receipt = dict(self.receipt(), freestanding_toolchains=value)
            with self.subTest(value=value), self.assertRaises(ValueError):
                platform_arguments({'target-kind':'standalone'}, 'amd64', receipt)
        for receipt in [None, dict(self.receipt(), snapshot={})]:
            with self.assertRaises(ValueError):
                platform_arguments({'target-kind':'standalone'}, 'amd64', receipt)

    def test_foreign_or_unbound_composite_sdk_rejected(self):
        for arch in ['aarch64', 'riscv64']:
            receipt = dict(self.receipt(), target=arch+'-unknown-freebsd16.0')
            for selected in ['amd64', arch]:
                with self.subTest(arch=arch,selected=selected), self.assertRaises(ValueError):
                    platform_arguments({'target-kind':'standalone'}, selected, receipt)


class CrossUserlandSDKTest(unittest.TestCase):
    def receipt(self, arch):
        host = {'workspace':'/usr/obj/sdk/workspace', 'receipt':'/usr/obj/sdk/toolchain-inputs.json',
                'receipt_sha256':'a'*64, 'snapshot_sha256':'b'*64}
        return {'format':2, 'target':arch+'-unknown-freebsd16.0',
                'execution_target':'x86_64-unknown-freebsd16.0', 'execution_sdk':host,
                'inputs':{host['receipt']:host['receipt_sha256']},
                'snapshot':{'toolchain/host/'+name:'c'*64 for name in
                            ['BUILD.bazel','cc_toolchain_config.bzl','bin/clang']}}

    def test_cross_target_and_native_execution_platforms(self):
        for arch in ['aarch64','riscv64']:
            self.assertEqual(platform_arguments({},arch,self.receipt(arch)),[
                '--platforms=@bsd_sdk//toolchain:' + arch,
                '--host_platform=@bsd_sdk//toolchain:native',
                '--extra_toolchains=@bsd_sdk//toolchain/host:registered'])

    def test_incomplete_or_foreign_execution_receipt_rejected(self):
        for arch in ['aarch64','riscv64']:
            original=self.receipt(arch)
            changes=[{'format':1}, {'execution_target':original['target']},
                     {'snapshot':{}}, {'inputs':{}}, {'execution_sdk':{}},
                     {'target':'x86_64-unknown-freebsd16.0'}]
            for change in changes:
                with self.subTest(arch=arch,change=change), self.assertRaises(ValueError):
                    platform_arguments({},arch,dict(copy.deepcopy(original),**change))

    def test_native_receipt_cannot_select_foreign_target(self):
        receipt={'format':1,'target':'x86_64-unknown-freebsd16.0'}
        self.assertEqual(platform_arguments({},'amd64',receipt), platform_arguments({},'amd64'))
        for arch in ['aarch64','riscv64']:
            with self.subTest(arch=arch), self.assertRaises(ValueError):
                platform_arguments({},arch,receipt)

    def test_kernel_profiles_keep_native_execution_sdk(self):
        native={'format':1,'target':'x86_64-unknown-freebsd16.0'}
        for arch in ['amd64','aarch64','riscv64']:
            self.assertEqual(platform_arguments({'target-kind':'kernel'},arch,native),
                             platform_arguments({'target-kind':'kernel'},arch))

    def test_kernel_composite_sdk_keeps_target_and_execution_separate(self):
        for arch in ['aarch64','riscv64']:
            expected = platform_arguments({'target-kind':'kernel'}, arch)
            self.assertEqual(platform_arguments({'target-kind':'kernel'},arch,self.receipt(arch)),
                             expected + ['--extra_toolchains=@bsd_sdk//toolchain/host:registered'])

    def test_kernel_mismatched_or_incomplete_composite_sdk_rejected(self):
        for arch in ['aarch64','riscv64']:
            original=self.receipt(arch)
            other='riscv64' if arch=='aarch64' else 'aarch64'
            for selected in ['amd64', other]:
                with self.subTest(arch=arch,selected=selected), self.assertRaises(ValueError):
                    platform_arguments({'target-kind':'kernel'},selected,original)
            for change in [{'format':1}, {'execution_target':original['target']},
                           {'snapshot':{}}, {'inputs':{}}, {'execution_sdk':{}}]:
                with self.subTest(arch=arch,change=change), self.assertRaises(ValueError):
                    platform_arguments({'target-kind':'kernel'},arch,dict(copy.deepcopy(original),**change))

    def test_recorded_world_pair_requires_explicit_selection(self):
        for name,machine,machine_arch in [('amd64','amd64','amd64'),
                ('aarch64','arm64','aarch64'),('riscv64','riscv','riscv64')]:
            values={'TARGET':machine,'TARGET_ARCH':machine_arch}
            verify_profile(values,name)
            if name != 'amd64':
                with self.assertRaises(ValueError):verify_profile(values)
            with self.assertRaises(ValueError):
                verify_profile(dict(values,TARGET='amd64' if machine!='amd64' else 'arm64'),name)


class ExecutionLogFormatTest(unittest.TestCase):
    def test_default_and_explicit_formats(self):
        self.assertEqual(execution_log_format({}), 'json')
        for value in ('json', 'compact'):
            self.assertEqual(execution_log_format({'execution-log-format': value}), value)

    def test_invalid_formats_rejected(self):
        for value in (None, True, 1, [], {}, 'binary', 'COMPACT', '--execution_log_json_file=/escape'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                execution_log_format({'execution-log-format': value})


class ModuleSelectorValidationTest(unittest.TestCase):
    def test_module_selection_settings_require_make_traversal_record(self):
        from types import SimpleNamespace
        from build_bsd_inputs import MODULE_SELECTION_ENABLED
        config = {
            'format': 5,
            'toolchain-workspace': '',
            'toolchain-receipt': '',
            'java-home': '',
            'repository-cache': '',
            'distdirs': [],
            'targets': ['//sys/arm64/conf:kernel_packages'],
            'tests': [],
            'build-settings': {
                MODULE_SELECTION_ENABLED: True,
            },
        }
        with self.assertRaisesRegex(ValueError, 'module selection settings lack a Make traversal record'):
            _qualify(config, SimpleNamespace(target_arch='aarch64', output=Path('/tmp')),
                     Path('/tmp'))


if __name__ == "__main__":
    unittest.main()
