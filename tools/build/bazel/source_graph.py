# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Kory Heard
"""Run maintained BUILD targets through the build-bsd qualification frontend."""
import fcntl
import hashlib
import json
import os
import platform
import re
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import time
import tempfile
import bep_artifacts
import test_reports
import bsd_toolchain
import userland_sdk
import sdk_copy
import sdk_digests
from libmd_environment import digest


BAZEL_IDLE_SECONDS = 300
CLIENT_RUSAGE_SCOPE = "client and waited descendants; excludes persistent server"

def setting_arguments(settings):
    """Pass typed source build settings, never arbitrary native Bazel flags."""
    if not isinstance(settings, dict) or any(not isinstance(key, str) for key in settings):
        raise ValueError('build-settings must be an object')
    result = []
    for label, value in sorted(settings.items()):
        if not isinstance(label, str) or not re.fullmatch(r'//[A-Za-z0-9_./-]*:[A-Za-z0-9_.+-]+', label):
            raise ValueError('build setting must be a source target label')
        if type(value) not in (str, bool, int) or (isinstance(value, str) and any(ord(c) < 32 for c in value)):
            raise ValueError('build setting requires a scalar string, bool or integer')
        rendered = str(value).lower() if type(value) is bool else str(value)
        result.append('--' + label + '=' + rendered)
    return result



def frontend_setting_arguments(settings, jobs):
    """Bind native package scheduling to the frontend's explicit CPU budget."""
    setting_arguments(settings)
    if type(jobs) is not int or jobs <= 0:
        raise ValueError('positive frontend jobs required')
    label = '//tools/build/bazel/config:build_jobs'
    if label in settings and (type(settings[label]) is not int or settings[label] != jobs):
        raise ValueError('build_jobs must agree with frontend --jobs')
    return setting_arguments(dict(settings, **{label: jobs}))


def source_receipt_path(value, *, required=False):
    """Validate an optional provenance input; any supplied receipt is bound."""
    if value is None:
        if required:
            raise ValueError('source package graph requires a source-provenance receipt')
        return None
    receipt_input = Path(value).absolute()
    receipt = receipt_input.resolve(strict=True)
    if (receipt_input.is_symlink() or not receipt.is_file() or
            not receipt.is_relative_to('/usr/obj')):
        raise ValueError('source-provenance receipt must be a regular file under /usr/obj')
    return receipt


def compiler_triple_settings(settings, target_arch, target_kind, receipt):
    """Bind LLVM's host and target triples to the selected SDK/target split."""
    result = dict(settings)
    target = receipt.get('target')
    execution = receipt.get('execution_target') or target
    sdk_target_arch = userland_sdk.target_architecture(target)
    userland_sdk.target_architecture(execution)
    if target_kind == 'userland':
        if sdk_target_arch != target_arch:
            raise ValueError('userland SDK target differs from selected target architecture')
        target_triple = target
    else:
        # Preserve the SDK's OS ABI version while selecting the requested
        # compile target. The execution triple remains separately bound above.
        suffix = target[target.index('-unknown-freebsd'):]
        cpu = userland_sdk.ARCHITECTURES[target_arch]['triple_cpu']
        target_triple = cpu + suffix
    expected = {
        '//tools/build/bazel/config:llvm_host_triple': execution,
        '//tools/build/bazel/config:llvm_default_target_triple': target_triple,
    }
    # These values describe the toolchain split, so format-5 inputs cannot
    # accidentally make host utilities load or link against the target ABI.
    result.update(expected)
    return result


def execution_log_format(config):
    """Select Bazel's documented complete log encodings without implicit fallback."""
    value = config.get('execution-log-format', 'json')
    if value not in ('json', 'compact'):
        raise ValueError('execution-log-format must be json or compact')
    return value



def action_cache_settings(config):
    """Validate bounded local CAS policy without accepting native Bazel flags."""
    value = config.get('action-cache')
    if value is None:
        return {'mode': 'disabled'}
    fields = {'name', 'max-bytes', 'max-age-seconds', 'idle-delay-seconds', 'min-free-bytes'}
    if not isinstance(value, dict) or set(value) != fields:
        raise ValueError('action-cache requires name, max-bytes, max-age-seconds, idle-delay-seconds and min-free-bytes')
    name = value['name']
    if not isinstance(name, str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,63}', name):
        raise ValueError('action-cache name must be a simple identifier')
    for field in fields - {'name'}:
        if type(value[field]) is not int or not 0 < value[field] <= 2**63 - 1:
            raise ValueError('action-cache limits must be positive signed 64-bit integers')
    if value['max-age-seconds'] > 2**31 - 1:
        raise ValueError('action-cache age must fit positive 32-bit seconds')
    if value['idle-delay-seconds'] >= BAZEL_IDLE_SECONDS:
        raise ValueError('action-cache idle delay must be below the Bazel server idle timeout')
    return dict(value, mode='disk')


def private_state_directory(state, names):
    if state.resolve() != state or not state.is_dir():
        raise ValueError('build state must be a canonical directory')
    current = state
    for name in names:
        current = current / name
        if current.is_symlink():
            raise ValueError('private build-state directories must not be symlinks')
        current.mkdir(mode=0o700, exist_ok=True)
        info = current.stat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) & 0o077:
            raise ValueError('build-state directories must be private and owned by the builder')
    return current


def build_state_directory(config, state):
    name = config.get('build-state')
    if name is None:
        return state / 'bazel-root'
    if not isinstance(name, str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,63}', name):
        raise ValueError('build-state must be a simple identifier')
    return private_state_directory(state, ['isolated-builds', name]) / 'bazel-root'


def prepare_action_cache(policy, state):
    """Keep local action caches private and separate from module repositories."""
    if policy['mode'] == 'disabled':
        return dict(policy), []
    if state.resolve() != state or not state.is_dir():
        raise ValueError('action-cache state must be a canonical directory')
    if shutil.disk_usage(state).free < policy['min-free-bytes']:
        raise ValueError('action-cache filesystem is below the configured free-space reserve')
    current = private_state_directory(state, ['action-caches', policy['name']])
    record = dict(policy, path=str(current), owner_uid=os.getuid(),
        limits='idle garbage-collection targets plus pre-build reserve; not a hard peak disk quota')
    flags = ['--disk_cache=' + str(current),
             '--experimental_disk_cache_gc_max_size=' + str(policy['max-bytes']),
             '--experimental_disk_cache_gc_max_age=' + str(policy['max-age-seconds']) + 's',
             '--experimental_disk_cache_gc_idle_delay=' + str(policy['idle-delay-seconds']) + 's']
    return record, flags


def validate_sdk_toolchains(receipt):
    """The source module registers both hosted and standalone SDK toolchains."""
    if (not isinstance(receipt, dict) or
            type(receipt.get('freestanding_toolchains')) is not int or
            receipt['freestanding_toolchains'] != 2):
        raise ValueError('source graph requires SDK freestanding toolchain schema 2; regenerate with the maintained SDK stager')
    snapshot = receipt.get('snapshot')
    if not isinstance(snapshot, dict) or not {'toolchain/BUILD.bazel', 'toolchain/cc_toolchain_config.bzl'} <= set(snapshot):
        raise ValueError('SDK toolchain declarations must be bound in its snapshot')


def external_toolchain_receipt_path(value, workspace, inventory, *, obj_root=Path('/usr/obj')):
    """Require the schema-2 receipt itself to be part of the external SDK."""
    requested = Path(value)
    root = Path(workspace).resolve(strict=True)
    if requested.is_symlink():
        raise ValueError('external bootstrap toolchain receipt cannot be a symlink')
    receipt = requested.resolve(strict=True)
    if (not receipt.is_file() or not root.is_relative_to(obj_root) or
            root.is_relative_to(obj_root / 'usr/src') or not receipt.is_relative_to(root)):
        raise ValueError('external bootstrap toolchain receipt must be a regular file inside its verified /usr/obj workspace')
    relative = receipt.relative_to(root).as_posix()
    if relative not in inventory or inventory[relative].get('type') != 'file':
        raise ValueError('external bootstrap toolchain receipt is not covered by the SDK archive inventory')
    return receipt


def bootstrap_sdk_summary(receipt):
    """Expose only the architecture and trust result from a verified receipt."""
    sdk = receipt['source_input']['bootstrap_sdk']
    if type(sdk.get('signature_verified')) is not bool:
        raise ValueError('external bootstrap SDK signature result must be explicit')
    if (type(sdk.get('unsigned_explicitly_allowed')) is not bool or
            sdk['unsigned_explicitly_allowed'] == sdk['signature_verified']):
        raise ValueError('external bootstrap SDK trust mode is inconsistent')
    return dict(
        status='verified',
        host_architecture=sdk['host_arch'],
        target_architecture=sdk['target_arch'],
        trust_mode=('verifier-backed-signature' if sdk['signature_verified']
                    else 'explicitly-allowed-unsigned'),
        trust=receipt.get('trust'),
        manifest_sha256=sdk['manifest_sha256'],
        archive_sha256=sdk['archive_sha256'],
        signature_verified=sdk['signature_verified'])


def verify_external_bootstrap_sdk(config, receipt_path, workspace, *,
                                  host_arch, target_arch):
    """Re-verify a materialized SDK and attach its explicit trust evidence."""
    if (('bootstrap-sdk-trust-store' in config) !=
            ('bootstrap-sdk-trust-policy-sha256' in config)):
        raise ValueError('bootstrap SDK trust store and policy digest must be supplied together')
    import bootstrap_sdk_workspace
    import bootstrap_sdk_trust

    verifier = None
    trust = None
    if 'bootstrap-sdk-trust-store' in config:
        verifier, trust = bootstrap_sdk_trust.load_trust_store(
            config['bootstrap-sdk-trust-store'],
            config['bootstrap-sdk-trust-policy-sha256'])
    receipt = bootstrap_sdk_workspace.verify_workspace(
        receipt_path, workspace, host_arch=host_arch,
        target_arch=target_arch, signature_verifier=verifier)
    sdk = receipt['source_input']['bootstrap_sdk']
    if sdk['signature_verified']:
        if trust is None:
            raise ValueError('signed bootstrap SDK requires an explicit trust store')
        key_id = sdk['signature_key_id']
        if key_id not in trust['key_sha256']:
            raise ValueError('bootstrap SDK signing key is absent from trust policy')
        receipt['trust'] = dict(
            key_id=key_id, key_sha256=trust['key_sha256'][key_id],
            key_path=trust['key_paths'][key_id],
            policy_path=trust['path'], policy_sha256=trust['policy_sha256'])
    elif trust is not None:
        raise ValueError('unsigned test bootstrap SDK cannot claim a signature trust policy')
    return receipt


def platform_arguments(config, target_arch, receipt=None):
    """Separate the execution SDK from the explicitly selected target ABI."""
    kind = config.get('target-kind', 'userland')
    if kind not in ('userland', 'kernel', 'standalone'):
        raise ValueError('target-kind must be userland, kernel or standalone')
    if target_arch not in ('amd64', 'aarch64', 'riscv64'):
        raise ValueError('unsupported target architecture')
    native = '@bsd_sdk//toolchain:native'
    if kind == 'userland':
        if receipt is not None:
            userland_sdk.receipt_architecture(receipt, target_arch)
        if target_arch != 'amd64':
            if receipt is None:
                raise ValueError('cross userland requires an explicitly bound native execution SDK')
            return ['--platforms=@bsd_sdk//toolchain:' + target_arch, '--host_platform=' + native,
                    '--extra_toolchains=@bsd_sdk//toolchain/host:registered']
        return ['--platforms=' + native, '--host_platform=' + native]
    if kind == 'standalone':
        validate_sdk_toolchains(receipt)
        sdk_arch = userland_sdk.target_architecture(receipt.get('target'))
        if sdk_arch != 'amd64' and sdk_arch != target_arch:
            raise ValueError('standalone SDK target differs from selected architecture')
        userland_sdk.receipt_architecture(receipt, sdk_arch)
        name = '@bsd_sdk//toolchain:standalone_' + target_arch
        result = ['--platforms=' + name, '--host_platform=' + native]
        if sdk_arch != 'amd64':
            result.append('--extra_toolchains=@bsd_sdk//toolchain/host:registered')
        return result
    cross_execution = False
    if receipt is not None:
        sdk_arch = userland_sdk.target_architecture(receipt.get('target'))
        # A native SDK remains sufficient for freestanding cross kernels.
        # Owners needing target SDK headers must select a matching composite
        # SDK; its execution closure is independently bound to native amd64.
        if sdk_arch != 'amd64' and sdk_arch != target_arch:
            raise ValueError('kernel SDK target differs from selected architecture')
        userland_sdk.receipt_architecture(receipt, sdk_arch)
        cross_execution = sdk_arch != 'amd64'
    name = {'amd64': 'amd64', 'aarch64': 'arm64', 'riscv64': 'riscv64'}[target_arch]
    package = '//tools/build/bazel/kernel_toolchain:'
    result = ['--platforms=' + package + name, '--host_platform=' + native,
              '--extra_toolchains=' + package + name + '_registered']
    if cross_execution:
        result.append('--extra_toolchains=@bsd_sdk//toolchain/host:registered')
    return result


def _inventory_command(argv, targets, expression, host_artifacts_only=False):
    """Use the same public configured graph and settings without executing actions."""
    if not targets or list(argv[-len(targets):]) != list(targets):
        raise ValueError('configured inventory requires the exact selected target suffix')
    command = list(argv[:-len(targets)])
    operations = [index for index, value in enumerate(command) if value in ('test', 'build')]
    if len(operations) != 1:
        raise ValueError('configured inventory requires one build or test operation')
    command[operations[0]] = 'cquery'
    command = [a for a in command if not a.startswith((
        '--build_event_json_file=', '--execution_log_json_file=', '--execution_log_compact_file=',
        '--noexecution_log_sort', '--output_groups=', '--profile='))]
    fields = '"label":str(target.label),"compatible":not any([key.endswith("IncompatiblePlatformProvider") for key in providers(target)])'
    if host_artifacts_only:
        fields += ',"host_artifact":any([key.endswith("BsdHostArtifactTestInfo") for key in providers(target)])'
    # Target patterns can include both trimmed/untrimmed alias configurations,
    # or configurations retained from earlier invocations. Resolve each requested
    # root in the actual command's target configuration; duplicate checks remain
    # strict rather than arbitrarily selecting one configured result.
    expression = 'config(' + expression + ', target)'
    return command + ['--output=starlark', '--starlark:expr=json.encode({' + fields + '})', expression]


def target_inventory_command(argv, targets, selectors):
    return _inventory_command(argv, targets,
        'set(' + ' '.join(json.dumps(label) for label in selectors) + ')')


def test_inventory_command(argv, targets, tests, host_artifacts_only=False):
    """Ask the configured graph to expand requested tests/suites, preserving settings."""
    return _inventory_command(argv, targets,
        'tests(set(' + ' '.join(json.dumps(label) for label in tests) + '))', host_artifacts_only)


def parse_target_inventory(text):
    records = {}
    for line in text.splitlines():
        record = json.loads(line)
        if (not isinstance(record, dict) or set(record) != {'label', 'compatible'} or
                not isinstance(record['label'], str) or type(record['compatible']) is not bool):
            raise ValueError('configured target requires an explicit label and compatibility boolean')
        label = record['label']
        if label.startswith('@@//'):
            label = label[2:]
        # Requested labels are source labels; an alias can resolve to a canonical
        # external label. Preserve that identity rather than guessing its origin.
        if not re.fullmatch(r'(?:@@[A-Za-z0-9_.+~-]+)?//[^:\s]*:[^:\s]+', label) or label in records:
            raise ValueError('invalid or duplicate configured target: ' + label)
        records[label] = record['compatible']
    if not records:
        raise ValueError('requested targets expand to no configured targets')
    return records


def validate_target_binding(selector, selected, combined):
    if len(selected) != 1 or not set(selected).issubset(combined):
        raise ValueError('requested target has no unique combined configured binding: ' + selector)
    label, compatible = next(iter(selected.items()))
    if combined[label] != compatible:
        raise ValueError('requested target compatibility differs from combined inventory: ' + selector)
    if not compatible:
        raise ValueError('requested target is incompatible with the selected platform: ' + selector)
    return dict(requested=selector, configured=label)


def query_target_inventory(argv, targets, src, env, out, commands):
    """Resolve direct targets and aliases before the main build can execute actions."""
    report = dict(status='querying', requested=targets, configured={}, bindings=[])
    destination = out / 'target-inventory.json'

    def query(selectors, prefix):
        command = target_inventory_command(argv, targets, selectors)
        start = time.monotonic()
        with prefix.with_suffix('.stdout').open('w') as stdout, prefix.with_suffix('.stderr').open('w') as stderr:
            result = subprocess.run(command, cwd=src, env=env, stdout=stdout, stderr=stderr)
        commands.append(dict(argv=command, exit_status=result.returncode, elapsed_seconds=time.monotonic()-start))
        (out/'commands.json').write_text(json.dumps(commands, indent=2)+'\n')
        if result.returncode:
            raise RuntimeError('configured target inventory failed; see ' + prefix.with_suffix('.stderr').name)
        return parse_target_inventory(prefix.with_suffix('.stdout').read_text())

    try:
        combined = query(targets, out/'target-inventory')
        report['configured'] = combined
        for index, selector in enumerate(targets):
            selected = ({selector: combined[selector]} if selector in combined else
                        query([selector], out/('target-selector-' + str(index))))
            report['bindings'].append(validate_target_binding(selector, selected, combined))
        if {binding['configured'] for binding in report['bindings']} != set(combined):
            raise ValueError('configured target inventory contains unbound results')
        report['status'] = 'passed'
    except (ValueError, RuntimeError) as error:
        report.update(status='failed', error=str(error))
        raise
    finally:
        destination.write_text(json.dumps(report, indent=2)+'\n')


def test_artifact_command(argv, targets, tests, output, log_format):
    """Build the same configured test executables without rerunning their tests."""
    if not targets or not tests:
        raise ValueError('explicit build targets and configured tests required')
    command = list(argv[:-len(targets)])
    command[command.index('test')] = 'build'
    replacements = {
        '--build_event_json_file=': str(output / 'test-artifacts.events.json'),
        '--profile=': str(output / 'test-artifacts.profile.json.gz'),
        '--execution_log_' + log_format + '_file=': str(output / ('test-artifacts.execution.' + log_format)),
    }
    for index, argument in enumerate(command):
        for prefix, path in replacements.items():
            if argument.startswith(prefix):
                command[index] = prefix + path
    return command + list(tests)


def parse_test_inventory(text, host_artifacts_only=False):
    active, incompatible, seen = set(), set(), set()
    fields = {'label', 'compatible'} | ({'host_artifact'} if host_artifacts_only else set())
    for line in text.splitlines():
        record = json.loads(line)
        if (not isinstance(record, dict) or set(record) != fields or
                not isinstance(record['label'], str) or type(record['compatible']) is not bool or
                (host_artifacts_only and type(record['host_artifact']) is not bool)):
            raise ValueError('configured test requires an explicit label and compatibility boolean')
        if host_artifacts_only and record['compatible'] and not record['host_artifact']:
            raise ValueError('cross or kernel profiles require explicitly declared host artifact tests: ' + record['label'])
        label = record['label']
        if label.startswith('@@//'):
            label = label[2:]
        if not label.startswith('//') or ':' not in label or label in seen:
            raise ValueError('invalid or duplicate configured test: ' + label)
        seen.add(label)
        (active if record['compatible'] else incompatible).add(label)
    if not active:
        raise ValueError('requested tests expand to no compatible configured tests')
    return sorted(active), sorted(incompatible)


def validate_requested_selector(selector, text, expected, incompatible, host_artifacts_only=False):
    """Every explicit selector needs its own nonempty compatible expansion.

    A different passing test must not hide an empty suite, non-test label or
    suite alias which Bazel's tests() expression does not expand.
    """
    try:
        active, excluded = parse_test_inventory(text, host_artifacts_only=host_artifacts_only)
    except ValueError as error:
        raise ValueError('requested test selector ' + selector + ': ' + str(error)) from error
    if not set(active).issubset(expected) or not set(excluded).issubset(incompatible):
        raise ValueError('requested test selector expansion differs from combined inventory: ' + selector)
    return dict(requested=selector, expanded=active, incompatible=excluded)


def validate_selected_tests(expected, selected):
    if set(expected) != set(selected):
        raise ValueError('selected test targets differ from the explicit requested test inventory')


def test_results(events, expected):
    tests = {}
    for event in events:
        if 'testSummary' in event:
            label = event['id']['testSummary']['label']
            if label in tests:
                raise ValueError('duplicate test summary: ' + label)
            tests[label] = event['testSummary']['overallStatus']
    if set(tests) != set(expected) or any(v != 'PASSED' for v in tests.values()):
        raise ValueError('test inventory/status mismatch')
    return tests


def qualify(config, args):
    # A source checkout owns one persistent Bazel state directory. Configuration
    # and input changes remain Bazel's responsibility, not a new output root.
    src = args.src.resolve(strict=True)
    state = args.objtop.resolve(strict=True).parent / 'bazel-state' / hashlib.sha256(str(src).encode()).hexdigest()
    if not state.is_relative_to('/usr/obj') or state.is_relative_to(src):
        raise ValueError('persistent build state must be under /usr/obj outside source')
    out = args.output.resolve()
    if out == state or out.is_relative_to(state) or state.is_relative_to(out):
        raise ValueError('evidence output must not overlap persistent build state')
    state.mkdir(parents=True, exist_ok=True)
    with (state / 'frontend.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        _qualify(config, args, state)


def _qualify(config, args, state):
    required={'format','toolchain-workspace','toolchain-receipt','java-home',
              'repository-cache','distdirs','targets','tests'}
    optional = {'build-settings', 'target-kind', 'execution-log-format', 'action-cache',
                'build-state', 'bootstrap-sdk-receipt', 'bootstrap-sdk-trust-store',
                'bootstrap-sdk-trust-policy-sha256'}
    if not required <= set(config) or set(config) - required - optional or type(config['format']) is not int or config['format']!=5:
        raise ValueError('exact format-5 source graph configuration required')
    module_selectors = config.get('build-settings', {})
    if not isinstance(module_selectors, dict):
        raise ValueError('build-settings must be an object')
    unsupported_selector_labels = {
        '//tools/build/bazel/config:modules_override': 'MODULES_OVERRIDE',
        '//tools/build/bazel/config:modules_extra': 'MODULES_EXTRA',
        '//tools/build/bazel/config:without_modules': 'WITHOUT_MODULES',
        '//tools/build/bazel/config:all_modules': 'ALL_MODULES',
    }
    selected_module_inputs = [name for label, name in unsupported_selector_labels.items()
                              if label in module_selectors]
    if selected_module_inputs:
        raise ValueError('Bazel kernel module selection is not yet implemented; refusing requested selectors: ' +
                         ', '.join(selected_module_inputs))
    cache_policy = action_cache_settings(config)
    log_format = execution_log_format(config)
    log_path = args.output.resolve() / ('execution.' + log_format)
    profile_path = args.output.resolve() / 'profile.json.gz'
    for key in ('targets','tests'):
        values=config[key]
        if not isinstance(values,list) or len(values)!=len(set(values)) or any(
            not isinstance(v,str) or not v.startswith('//') or ':' not in v or
            any(c in v for c in '* \n\r') or '...' in v for v in values):
            raise ValueError('explicit unique source target labels required: '+key)
    if not config['targets']:raise ValueError('nonempty targets required')
    if not set(config['tests'])<=set(config['targets']):raise ValueError('tests must be selected targets')
    selected={}
    for key in ('toolchain-workspace','toolchain-receipt','java-home','repository-cache'):
        path=Path(config[key])
        if not path.is_absolute():raise ValueError('absolute input required: '+key)
        selected[key]=path.resolve(strict=True)
    if not isinstance(config['distdirs'],list):raise ValueError('distdirs must be a list')
    distdirs=[]
    for value in config['distdirs']:
        path=Path(value)
        if not path.is_absolute() or not path.is_dir():raise ValueError('absolute distdir required')
        distdirs.append(path.resolve())
    out=args.output.resolve();src=args.src.resolve(strict=True)
    protected=[src,args.objtop.resolve(strict=True),*selected.values(),*distdirs]
    if (not args.output.is_absolute() or args.output.is_symlink() or out.exists() or
        out==Path('/usr/obj') or not out.is_relative_to('/usr/obj') or
        any(p==out or p.is_relative_to(out) or (p.is_dir() and out.is_relative_to(p)) for p in protected)):
        raise ValueError('fresh nonoverlapping /usr/obj output required')
    sdk=selected['toolchain-workspace'];receipt=json.loads(selected['toolchain-receipt'].read_text())
    bootstrap_receipt = None
    trust_metadata = None
    if ('bootstrap-sdk-receipt' not in config and
            ('bootstrap-sdk-trust-store' in config or
             'bootstrap-sdk-trust-policy-sha256' in config)):
        raise ValueError('bootstrap SDK trust policy requires a bootstrap SDK receipt')
    if 'bootstrap-sdk-receipt' in config:
        bootstrap_path = Path(config['bootstrap-sdk-receipt'])
        if not bootstrap_path.is_absolute():
            raise ValueError('absolute external bootstrap SDK receipt required')
        bootstrap_path = bootstrap_path.resolve(strict=True)
        if (not bootstrap_path.is_relative_to('/usr/obj') or
                bootstrap_path.is_relative_to(args.objtop.resolve(strict=True)) or
                not bootstrap_path.is_file()):
            raise ValueError('external bootstrap SDK receipt must be a file under /usr/obj outside OBJTOP')
        import bootstrap_sdk_inputs
        import bootstrap_sdk_manifest
        import bootstrap_sdk_trust
        host_arch = {'amd64': 'amd64', 'x86_64': 'amd64',
                     'arm64': 'arm64', 'aarch64': 'arm64'}.get(platform.machine().lower())
        if host_arch is None:
            raise ValueError('unsupported bootstrap SDK execution host architecture')
        bootstrap_target = {'amd64': 'amd64', 'aarch64': 'arm64',
                            'arm64': 'arm64'}.get(args.target_arch)
        if bootstrap_target is None:
            raise ValueError('external bootstrap SDK supports amd64 and arm64 targets only')
        bootstrap_receipt = verify_external_bootstrap_sdk(
            config, bootstrap_path, sdk, host_arch=host_arch,
            target_arch=bootstrap_target)
        trust_metadata = bootstrap_receipt.get('trust')
    validate_sdk_toolchains(receipt)
    platforms = platform_arguments(config, args.target_arch, receipt)
    settings = frontend_setting_arguments(compiler_triple_settings(
        config.get('build-settings', {}), args.target_arch,
        config.get('target-kind', 'userland'), receipt), args.jobs)
    source_packages = config.get('build-settings', {}).get('//tools/build/bazel/config:source_packages', False)
    if type(source_packages) is not bool:
        raise ValueError('source_packages must be an explicit boolean build setting')
    source_receipt = source_receipt_path(args.source_receipt,
                                         required=source_packages)
    host_artifacts_only = config.get('target-kind') in ('kernel', 'standalone') or args.target_arch != 'amd64'
    verification = {}
    for field in ('inputs', 'execution_host_dependencies'):
        verification[field] = sdk_digests.verify(receipt[field], jobs=args.jobs,
            prefix='SDK input changed: ')
    verification['snapshot'] = sdk_digests.verify(receipt['snapshot'], root=sdk,
        jobs=args.jobs, prefix='SDK snapshot changed: ')
    bound_files=[args.inputs.resolve(),args.bazel.resolve(),selected['toolchain-receipt'],Path(__file__).resolve(),Path(bep_artifacts.__file__).resolve(),Path(test_reports.__file__).resolve(),Path(userland_sdk.__file__).resolve(),Path(sdk_copy.__file__).resolve(),Path(sdk_digests.__file__).resolve(),Path(bsd_toolchain.__file__).resolve(),src/'MODULE.bazel',src/'MODULE.bazel.lock',src/'REPO.bazel']
    if bootstrap_receipt is not None:
        external_toolchain_receipt_path(
            config['toolchain-receipt'], sdk,
            bootstrap_receipt['workspace_inventory'])
        for field in ('inputs', 'execution_host_dependencies'):
            records = receipt.get(field)
            if not isinstance(records, dict):
                raise ValueError('external bootstrap toolchain receipt lacks ' + field)
            for value in records:
                dependency = Path(value).resolve()
                if (dependency.is_relative_to(args.objtop.resolve(strict=True)) or
                        dependency.is_relative_to('/usr/obj/usr/src')):
                    raise ValueError('external bootstrap toolchain receipt depends on source-tree Make OBJTOP: ' + value)
        import bootstrap_sdk_workspace
        bound_files.extend([bootstrap_path, Path(bootstrap_sdk_workspace.__file__).resolve(),
                            Path(bootstrap_sdk_inputs.__file__).resolve(),
                            Path(bootstrap_sdk_manifest.__file__).resolve(),
                            Path(bootstrap_sdk_trust.__file__).resolve()])
        if trust_metadata is not None:
            bound_files.append(Path(trust_metadata['path']))
            bound_files.append(Path(trust_metadata['key_path']))
    if source_receipt:
        bound_files.append(source_receipt)
    bindings={str(p):digest(p) for p in bound_files}
    if trust_metadata is not None:
        if (bindings[trust_metadata['policy_path']] != trust_metadata['policy_sha256'] or
                bindings[trust_metadata['key_path']] != trust_metadata['key_sha256']):
            raise ValueError('bootstrap SDK trust input changed during verification')
    out.mkdir(parents=True)
    module = 'module(name="bsd_sdk",version="0.0.0")\nbazel_dep(name="rules_cc",version="0.2.17")\nbazel_dep(name="platforms",version="1.0.0")\n'
    sdk_key = hashlib.sha256(json.dumps(dict(snapshot=receipt['snapshot'], module=module),sort_keys=True).encode()).hexdigest()
    repositories=state/'sdks';repositories.mkdir(exist_ok=True)
    repository=repositories/sdk_key
    if not repository.exists():
        temporary=Path(tempfile.mkdtemp(prefix='staging-',dir=repositories))
        try:
            shutil.copytree(sdk/'toolchain',temporary/'toolchain',symlinks=True,copy_function=sdk_copy.copy2)
            (temporary/'MODULE.bazel').write_text(module)
            temporary.rename(repository)
        finally:
            if temporary.exists():shutil.rmtree(temporary)
    if repository.is_symlink() or (repository/'MODULE.bazel').read_text()!=module:
        raise ValueError('cached SDK module changed')
    actual={str(p.relative_to(repository)) for p in (repository/'toolchain').rglob('*') if p.is_file()}
    if actual!=set(receipt['snapshot']):raise ValueError('cached SDK file inventory changed')
    verification['cached_snapshot'] = sdk_digests.verify(receipt['snapshot'],
        root=repository, jobs=args.jobs, prefix='cached SDK input changed: ')
    (out/'sdk-verification.json').write_text(json.dumps(dict(
        scope='full-content verification; logical bytes are not physical disk I/O',
        jobs=args.jobs, phases=verification), indent=2)+'\n')
    cache_digest, cache_entries = bsd_toolchain.verify_repository_cache(selected['repository-cache'])
    distdir_digest, distdir_files = bsd_toolchain.verify_distdirs(distdirs)
    staged_cache = out / 'repository-cache'
    bsd_toolchain.stage_repository_cache(
        {'repository_cache': str(selected['repository-cache'])}, staged_cache,
        copy_function=sdk_copy.copy2)
    staged_digest, staged_entries = bsd_toolchain.verify_repository_cache(staged_cache)
    if (staged_digest, staged_entries) != (cache_digest, cache_entries):
        raise ValueError('staged repository cache differs from the verified input')
    user_root = build_state_directory(config, state)
    action_cache, cache_flags = prepare_action_cache(cache_policy, state)
    commands=[]
    try:
        argv=[str(args.bazel),'--ignore_all_rc_files','--max_idle_secs='+str(BAZEL_IDLE_SECONDS),
              '--server_javabase='+str(selected['java-home']),
              '--output_user_root='+str(user_root),
              'test' if config['tests'] else 'build','--override_module=bsd_sdk='+str(repository),
              # Repository rules use JAVA_HOME to register the Java toolchain;
              # the server JDK flag alone does not bind that discovery.
              '--repo_env=JAVA_HOME='+str(selected['java-home']),
              '--lockfile_mode=error','--repository_disable_download','--repository_cache='+str(staged_cache),
              *platforms, *cache_flags,
              # Complete independent actions to expose all reachable failures in
              # one qualification run. The nonzero result below still fails it.
              '--keep_going',
              '--jobs='+str(args.jobs),'--compilation_mode=opt','--strip=never',
              '--experimental_action_resource_set',
              # Extend Bazel defaults so build-only test targets retain runfiles.
              '--output_groups=+metadata,+directory_metadata',
              '--symlink_prefix='+str(out/'bazel-'),'--build_event_json_file='+str(out/'events.json'),
              '--profile='+str(profile_path),
              '--execution_log_'+log_format+'_file='+str(log_path),'--noexecution_log_sort',
              *['--distdir='+str(p) for p in distdirs],*settings,*config['targets']]
        if source_packages:
            command_index = argv.index('test' if config['tests'] else 'build')
            argv[command_index + 1:command_index + 1] = [
                '--repo_env=BSD_SOURCE_RECEIPT=' + str(source_receipt),
                '--repo_env=BSD_PYTHON=' + sys.executable]
        env=dict(os.environ,JAVA_HOME=str(selected['java-home']),LC_ALL='C',BAZEL_DO_NOT_DETECT_CPP_TOOLCHAIN='1')
        query_target_inventory(argv, config['targets'], src, env, out, commands)
        expected, incompatible, selector_inventories = [], [], []
        if config['tests']:
            query = test_inventory_command(argv, config['targets'], config['tests'], host_artifacts_only=host_artifacts_only)
            start = time.monotonic()
            with (out/'test-inventory.stdout').open('w') as stdout, (out/'test-inventory.stderr').open('w') as stderr:
                result = subprocess.run(query, cwd=src, env=env, stdout=stdout, stderr=stderr)
            commands.append(dict(argv=query,exit_status=result.returncode,elapsed_seconds=time.monotonic()-start))
            (out/'commands.json').write_text(json.dumps(commands,indent=2)+'\n')
            if result.returncode:
                raise RuntimeError('configured test inventory failed; see test-inventory.stderr')
            expected, incompatible = parse_test_inventory((out/'test-inventory.stdout').read_text(), host_artifacts_only=host_artifacts_only)
            selector_inventories = []
            for index, selector in enumerate(config['tests']):
                if selector in expected:
                    # The combined query already proves this direct test. Only
                    # suites/aliases/patterns need another configured query.
                    selector_inventories.append(dict(requested=selector, expanded=[selector], incompatible=[]))
                    continue
                query = test_inventory_command(argv, config['targets'], [selector], host_artifacts_only=host_artifacts_only)
                prefix = out / ('test-selector-' + str(index))
                start = time.monotonic()
                with prefix.with_suffix('.stdout').open('w') as stdout, prefix.with_suffix('.stderr').open('w') as stderr:
                    result = subprocess.run(query, cwd=src, env=env, stdout=stdout, stderr=stderr)
                commands.append(dict(argv=query,exit_status=result.returncode,elapsed_seconds=time.monotonic()-start))
                (out/'commands.json').write_text(json.dumps(commands,indent=2)+'\n')
                if result.returncode:
                    raise RuntimeError('requested test selector query failed: ' + selector)
                selector_inventories.append(validate_requested_selector(selector,
                    prefix.with_suffix('.stdout').read_text(), expected, incompatible,
                    host_artifacts_only=host_artifacts_only))
                selector_inventories[-1]['query_sha256'] = digest(prefix.with_suffix('.stdout'))
            if host_artifacts_only:
                # bazel test executes test rules in targets even if the caller
                # omitted them from tests. Validate that whole selection first.
                query = test_inventory_command(argv, config['targets'], config['targets'], host_artifacts_only=True)
                with (out/'selected-test-inventory.stdout').open('w') as stdout, (out/'selected-test-inventory.stderr').open('w') as stderr:
                    result = subprocess.run(query, cwd=src, env=env, stdout=stdout, stderr=stderr)
                commands.append(dict(argv=query,exit_status=result.returncode))
                (out/'commands.json').write_text(json.dumps(commands,indent=2)+'\n')
                if result.returncode:
                    raise RuntimeError('selected target test inventory failed; see selected-test-inventory.stderr')
                selected_tests, excluded = parse_test_inventory((out/'selected-test-inventory.stdout').read_text(), host_artifacts_only=True)
                validate_selected_tests(expected, selected_tests)
                incompatible = sorted(set(incompatible) | set(excluded))
        start=time.monotonic()
        with (out/'bazel.stdout').open('w') as stdout,(out/'bazel.stderr').open('w') as stderr:
            result=subprocess.run(['/usr/bin/time','-l',*argv],cwd=src,
                env=env,stdout=stdout,stderr=stderr)
        commands.append(dict(argv=argv,exit_status=result.returncode,elapsed_seconds=time.monotonic()-start,rusage_scope=CLIENT_RUSAGE_SCOPE))
        (out/'commands.json').write_text(json.dumps(commands,indent=2)+'\n')
        if result.returncode:raise RuntimeError('native source graph failed; see bazel.stderr')
        (out/'test-inventory.json').write_text(json.dumps(dict(requested=config['tests'],expanded=expected,incompatible=incompatible,selectors=selector_inventories,selected_inventory_sha256=digest(out/'selected-test-inventory.stdout') if (out/'selected-test-inventory.stdout').exists() else None),indent=2)+'\n')
        with (out/'events.json').open() as stream:
            tests = test_results((json.loads(line) for line in stream), expected)
        with (out/'events.json').open() as stream:
            reports = test_reports.snapshot((json.loads(line) for line in stream), out/'test-reports', expected)
        # Cached test results need not materialize their executable inputs.
        # An ordinary build requests those outputs with the exact same profile;
        # main BEP digests still have to match every file frozen below.
        test_artifact_build = None
        if expected:
            materialize = test_artifact_command(argv, config['targets'], expected, out, log_format)
            start = time.monotonic()
            with (out/'test-artifacts.stdout').open('w') as stdout, (out/'test-artifacts.stderr').open('w') as stderr:
                result = subprocess.run(['/usr/bin/time', '-l', *materialize], cwd=src, env=env, stdout=stdout, stderr=stderr)
            commands.append(dict(phase='test-artifacts', argv=materialize, exit_status=result.returncode, elapsed_seconds=time.monotonic()-start, rusage_scope=CLIENT_RUSAGE_SCOPE))
            (out/'commands.json').write_text(json.dumps(commands,indent=2)+'\n')
            if result.returncode:
                raise RuntimeError('test executable build failed; see test-artifacts.stderr')
            artifact_events = out / 'test-artifacts.events.json'
            artifact_log = out / ('test-artifacts.execution.' + log_format)
            test_artifact_build = dict(targets=expected,
                profile=dict(path=str(out/'test-artifacts.profile.json.gz'), sha256=digest(out/'test-artifacts.profile.json.gz')),
                events=dict(path=str(artifact_events), sha256=digest(artifact_events)),
                execution_log=dict(format=log_format, path=str(artifact_log), sha256=digest(artifact_log), bytes=artifact_log.stat().st_size))
        artifacts = bep_artifacts.snapshot(out/'events.json', out/'artifacts', incompatible=incompatible)
        for name,value in bindings.items():
            if digest(Path(name))!=value:raise ValueError('qualification input changed: '+name)
        if bsd_toolchain.verify_repository_cache(selected['repository-cache']) != (cache_digest, cache_entries):
            raise ValueError('verified repository cache input changed during qualification')
        if bsd_toolchain.verify_distdirs(distdirs) != (distdir_digest, distdir_files):
            raise ValueError('verified distdir inputs changed during qualification')
        staged_cache_after = bsd_toolchain.verify_repository_cache(staged_cache)
        log_digest = digest(log_path)
        limitations = ['time -l measures '+CLIENT_RUSAGE_SCOPE+'; not complete build resource accounting.',
                       'Bazel PASSED describes action success; see test_reports for passing, skipped and expected-failure case counts.',
                       'No source-built bootstrap qualification, package parity, publication or performance comparison established.',
                       'No installation performed.']
        if bootstrap_receipt is None:
            limitations.append('Prepared Make-built SDK; no world/kernel/bootstrap qualification.')
        else:
            trust_mode = bootstrap_sdk_summary(bootstrap_receipt)['trust_mode']
            limitations.append('External bootstrap SDK workspace bytes were verified using ' +
                                trust_mode + ' trust; associated toolchain receipt inputs were checked to exclude source-tree Make OBJTOP.')
        (out/'receipt.json').write_text(json.dumps(dict(status='passed',scope='selected maintained BUILD targets',target_architecture=args.target_arch,target_kind=config.get('target-kind','userland'),action_cache=action_cache,test_execution=('host-artifacts' if host_artifacts_only else 'userland') if config['tests'] else 'none',targets=config['targets'],tests=tests,test_reports=reports,target_inventory_sha256=digest(out/'target-inventory.json'),test_inventory_sha256=digest(out/'test-inventory.json'),test_artifact_build=test_artifact_build,artifacts=artifacts,build_state=str(state),bazel_output_user_root=str(user_root),sdk_repository=str(repository),external_bootstrap_sdk=({'receipt':str(bootstrap_path),**bootstrap_sdk_summary(bootstrap_receipt)} if bootstrap_receipt else None),input_sha256=bindings,sdk_verification=dict(path=str(out/'sdk-verification.json'),sha256=digest(out/'sdk-verification.json'),phases=verification),offline_inputs={'repository_cache':str(selected['repository-cache']),'repository_cache_sha256':cache_digest,'repository_cache_entries':cache_entries,'staged_repository_cache':str(staged_cache),'staged_repository_cache_before':{'sha256':staged_digest,'entries':staged_entries},'staged_repository_cache_after':{'sha256':staged_cache_after[0],'entries':staged_cache_after[1]},'distdirs':len(distdirs),'distdir_sha256':distdir_digest,'distdir_files':distdir_files,'source_inputs_unchanged':True},profile=dict(path=str(profile_path),sha256=digest(profile_path)),execution_log_sha256=log_digest,execution_log=dict(format=log_format,path=str(log_path),bytes=log_path.stat().st_size,sha256=log_digest),limitations=limitations),indent=2)+'\n')
        print(out/'receipt.json')
    except Exception as error:
        failure = dict(status='failed', error=str(error), input_sha256=bindings)
        if profile_path.is_file():
            try:
                failure['profile'] = dict(path=str(profile_path), sha256=digest(profile_path))
            except Exception as capture_error:
                failure['profile_capture_error'] = str(capture_error)
        if (out/'events.json').is_file():
            failure['events_sha256'] = digest(out/'events.json')
            try:
                failure['test_reports'] = test_reports.snapshot_failure(
                    out/'events.json', out/'failure-test-reports')
            except Exception as capture_error:
                # Keep the original build failure even if diagnostics are incomplete.
                failure['test_report_capture_error'] = str(capture_error)
        (out/'FAILED.json').write_text(json.dumps(failure,indent=2)+'\n')
        raise
