#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Kory Heard
"""Build a release-specific hardware repository; never consume upstream kmods.

The build root must be a disposable, native-architecture 5BSD build jail with
pkg, the release source/build trees and a pinned ports tree. No host installation
or module loading is performed. See docs/book/src/develop/packaging.md.
"""
import argparse
import fnmatch
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile


_closure_spec = importlib.util.spec_from_file_location('package_closure',
    Path(__file__).resolve().parents[2] / 'tools/build/capimage/package_closure.py')
package_closure = importlib.util.module_from_spec(_closure_spec)
_closure_spec.loader.exec_module(package_closure)


# Reserved default pkg repository catalogues, never installable package archives.
REPOSITORY_CATALOGUES = frozenset(('data.pkg', 'packagesite.pkg', 'files.pkg', 'meta.pkg'))


def run(*args, **kwargs):
    try:
        return subprocess.run([str(a) for a in args], check=True, text=True, **kwargs)
    except subprocess.CalledProcessError as error:
        # Queries capture their output for parsing, but failures must remain
        # visible in the build log (loader and database diagnostics included).
        for output in (error.stdout, error.stderr):
            if output:
                print(output, file=sys.stderr, end='' if output.endswith('\n') else '\n')
        raise


def manifest(path):
    return json.loads(run('tar', '-xOf', path, '+MANIFEST', capture_output=True).stdout)


def sha256(path):
    with open(path, 'rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def kernel_hash(package):
    with tempfile.TemporaryDirectory() as tmp:
        entries = run('tar', '-tf', package, capture_output=True).stdout.splitlines()
        member = next((n for n in entries if n.lstrip('./') == 'boot/kernel/kernel'), None)
        if member is None:
            raise ValueError('kernel package has no kernel')
        run('tar', '-xf', package, '-C', tmp, member)
        return sha256(Path(tmp) / 'boot/kernel/kernel')


def closure(packages, seeds):
    selected = {}
    pending = list(seeds)
    while pending:
        name = pending.pop()
        if name in selected:
            continue
        if name not in packages:
            raise ValueError('missing hardware dependency: ' + name)
        selected[name] = packages[name]
        pending.extend(packages[name][1].get('deps', {}))
    return selected


def create(pkg, output, meta, payload=None):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp) / 'root'
        root.mkdir()
        if meta['name'].startswith('5BSD-hardware-abi-'):
            identity = root / 'usr/share/5bsd/hardware-abi'
            identity.parent.mkdir(parents=True)
            identity.write_text(meta['annotations']['5BSD_kernel_sha256'] + '\n')
            meta['directories'] = {'/usr/share/5bsd': {
                'uname': 'root', 'gname': 'wheel', 'perm': '0755'}}
            meta['files'] = {'/usr/share/5bsd/hardware-abi': {
                'sum': sha256(identity), 'uname': 'root', 'gname': 'wheel',
                'perm': '0644'}}
        if payload:
            run('tar', '-xf', payload, '-C', root, '--exclude', '+*')
        m = Path(tmp) / 'manifest.json'
        m.write_text(json.dumps(meta))
        run(pkg, 'create', '-r', root, '-M', m, '-o', output)
    return output / (meta['name'] + '-' + meta['version'] + '.pkg')


def inventory(directory):
    result = {}
    for p in sorted(directory.glob('*.pkg')):
        if p.name in REPOSITORY_CATALOGUES:
            continue  # pkg repository catalogues are not package archives.
        m = manifest(p)
        if m['name'] in result:
            raise ValueError('duplicate package: ' + m['name'])
        result[m['name']] = (p, m)
    return result


def package_kind(meta):
    files = list(meta.get('files', {}))
    if any(re.search(r'\.ko(?:\.(?:gz|xz|zst))?$', f) for f in files):
        return 'module'
    if not files:
        return 'meta'
    # Only data-only firmware packages can be independent of the kernel.
    # Other support packages remain conservative, including executable helpers.
    data_paths = ('/boot/firmware/', '/usr/share/firmware/', '/usr/local/share/')
    if ('firmware' in meta['name'] and not meta.get('scripts') and
            not meta.get('deps') and all(f.startswith(data_paths) for f in files)):
        return 'firmware'
    return 'support'


def hardware_version(meta, epoch):
    if package_kind(meta) == 'firmware':
        return meta['version']
    version, _, old_epoch = meta['version'].partition(',')
    return version + ',' + str(max(epoch, int(old_epoch or '0') + 1))


def raw_gpu_firmware(pkg, output, package, meta):
    """Remove executable wrappers from locally built GPU firmware packages.

    Preserve the exact blob between the wrapper's binary start/end symbols.
    FreeBSD's firmware loader accepts this data under /boot/firmware using the
    same registered name. The extension broker must never execute a firmware
    wrapper merely to read device data.
    """
    if (not meta['name'].startswith('gpu-firmware-') or
            not meta.get('origin', '').startswith('graphics/gpu-firmware-') or
            package_kind(meta) != 'module'):
        return package, meta
    if meta.get('deps'):
        raise ValueError('GPU firmware wrapper has dependencies: ' + meta['name'])
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp) / 'root'
        root.mkdir()
        run('tar', '-xf', package, '-C', root, '--exclude', '+*')
        converted = dict(meta)
        converted['files'] = {}
        converted.pop('scripts', None)
        # Preserve source-declared directory metadata, including license
        # parents. Moving firmware files does not authorize dropping it.
        converted.pop('flatsize', None)
        sbom_path = '/usr/local/share/sbom/pc/' + meta['name'] + '.pc'
        for name, attrs in meta['files'].items():
            if (name.startswith('/usr/local/share/licenses/') or
                    name == sbom_path):
                converted['files'][name] = attrs
                continue
            if not re.fullmatch(r'/boot/modules/[a-zA-Z0-9_]+\.ko', name):
                raise ValueError('unexpected GPU firmware payload: ' + name)
            module = root / name.lstrip('/')
            stem = module.stem
            symbols = run('nm', '-P', '-S', module, capture_output=True).stdout
            found = {}
            for line in symbols.splitlines():
                parts = line.split()
                if len(parts) >= 3 and parts[0] in (
                        '_binary_' + stem + '_start', '_binary_' + stem + '_end'):
                    if parts[1] not in ('r', 'R') or parts[0] in found:
                        raise ValueError('invalid firmware symbols: ' + name)
                    found[parts[0]] = int(parts[2], 16)
            if len(found) != 2:
                raise ValueError('missing firmware symbols: ' + name)
            section = Path(tmp) / 'rodata'
            run('objcopy', '-O', 'binary', '-j', '.rodata', module, section)
            data = section.read_bytes()
            start, end = (found['_binary_' + stem + '_' + suffix]
                          for suffix in ('start', 'end'))
            if not 0 <= start < end <= len(data):
                raise ValueError('invalid firmware bounds: ' + name)
            target = root / 'boot/firmware' / stem
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data[start:end])
            converted['files']['/boot/firmware/' + stem] = {
                'sum': sha256(target), 'uname': 'root', 'gname': 'wheel',
                'perm': '0444'}
            module.unlink()
        if package_kind(converted) != 'firmware':
            raise ValueError('GPU conversion did not produce data-only firmware')
        m = Path(tmp) / 'manifest.json'
        m.write_text(json.dumps(converted))
        run(pkg, 'create', '-r', root, '-M', m, '-o', output)
        archive = output / (converted['name'] + '-' + converted['version'] + '.pkg')
        return archive, manifest(archive)


def seal(args):
    with tempfile.TemporaryDirectory() as tmp:
        return seal_with_firmware(args, Path(tmp))


def seal_with_firmware(args, firmware_output):
    """Called only after a clean source build, never on fetched module packages."""
    if args.epoch <= 0:
        raise ValueError('release epoch must be positive')
    out = args.output.resolve()
    if out.exists() and any(out.iterdir()):
        raise ValueError('output must be empty: ' + str(out))
    out.mkdir(parents=True, exist_ok=True)
    km = manifest(args.kernel_package)
    if not re.fullmatch(r'5BSD-kernel-[a-z0-9]+(?:-[a-z0-9]+)*', km['name']):
        raise ValueError('expected a 5BSD kernel package')
    digest = kernel_hash(args.kernel_package)
    token = '5BSD-hardware-abi-' + digest
    tokenmeta = dict(name=token, version='1', origin='5bsd-hardware/abi',
                     comment='Hardware ABI for ' + km['name'],
                     desc='Exact release kernel identity for hardware packages.',
                     maintainer='root@localhost', www='https://github.com/5BSD/5BSD',
                     prefix='/', abi=km['abi'], arch=km.get('arch', km['abi']),
                     annotations={'5BSD_kernel_sha256': digest})
    tokenfile = create(args.pkg, out, tokenmeta)
    dep = {token: {'origin': '5bsd-hardware/abi', 'version': '1'}}
    inputs = inventory(args.packages)
    selected = closure(inputs, args.seeds)
    selected = {name: raw_gpu_firmware(args.pkg, firmware_output, p, m)
                for name, (p, m) in selected.items()}
    records = {}
    for name, (p, original) in selected.items():
        m = dict(original)
        has_modules = package_kind(original) == 'module'
        if (has_modules and m['abi'] != km['abi']) or not fnmatch.fnmatchcase(km['abi'], m['abi']):
            raise ValueError('wrong architecture: ' + name)
        m['abi'], m['arch'] = km['abi'], km.get('arch', km['abi'])
        hardware_name = 'bmake' if name == '5BSD-bmake' else name
        m['name'] = '5BSD-hw-' + hardware_name
        m['origin'] = '5bsd-hardware/' + hardware_name
        kind = package_kind(original)
        m['version'] = hardware_version(original, args.epoch)
        # Raw firmware is data, so it has no exact-kernel dependency. Kernel
        # modules, metapackages and support helpers remain release-coordinated.
        m['deps'] = {} if kind == 'firmware' else dict(dep)
        for d in original.get('deps', {}):
            # fwget selects firmware for detected GPUs separately. Keep the
            # complete collection on the ISO without installing every GPU's
            # firmware through the upstream driver metaport.
            if name == 'drm-kmod' and d == 'gpu-firmware-kmod':
                continue
            dm = selected[d][1]
            m['deps']['5BSD-hw-' + d] = {
                'origin': '5bsd-hardware/' + d,
                'version': hardware_version(dm, args.epoch)}
        m.setdefault('annotations', {}).update({
            '5BSD_hardware_original': name, '5BSD_hardware_kind': kind})
        if kind != 'firmware':
            m['annotations']['5BSD_kernel_sha256'] = digest
        else:
            m['annotations'].pop('5BSD_kernel_sha256', None)
        # An upstream package cannot silently replace our namespaced package.
        m.pop('conflicts', None)
        built = create(args.pkg, out, m, p)
        records[hardware_name] = {'package': m['name'], 'file': built.name,
                         'sha256': sha256(built), 'kind': m['annotations']['5BSD_hardware_kind']}
    km['vital'] = True
    km.setdefault('deps', {}).update(dep)
    km.setdefault('annotations', {})['5BSD_kernel_sha256'] = digest
    kernel = create(args.pkg, out, km, args.kernel_package)
    run(args.pkg, 'repo', out)
    (out / 'hardware.json').write_text(json.dumps({
        'format': 1, 'kernel_sha256': digest, 'kernel_package': kernel.name,
        'osversion': int(km.get('annotations', {}).get('FreeBSD_version', 0)),
        'kernel_package_sha256': sha256(kernel), 'abi': km['abi'],
        'epoch': args.epoch, 'token_sha256': sha256(tokenfile), 'packages': records}, indent=2) + '\n')


def build(args):
    root = args.root.resolve()
    if root == Path('/'):
        raise ValueError('a disposable build root is required')
    for value in (args.source, args.kernel_build, args.ports):
        if not re.fullmatch(r'/[a-zA-Z0-9_./+-]+', value) or '..' in Path(value).parts:
            raise ValueError('build paths must be absolute inside the build root')
    src = root / args.source.lstrip('/')
    obj = root / args.kernel_build.lstrip('/')
    if sha256(obj / 'kernel') != kernel_hash(args.kernel_package):
        raise ValueError('kernel build directory does not match the release kernel package')
    version = re.search(r'^#define\s+__FreeBSD_version\s+(\d+)',
                        (src / 'sys/sys/param.h').read_text(), re.M).group(1)
    packages = root / 'var/tmp/5bsd-hardware-packages'
    if packages.exists():
        raise ValueError('use a fresh build root; package staging already exists')
    # Refuse installed ports so package-recursive cannot reuse an upstream
    # hardware dependency. A freshly bootstrapped pkg is the only exception.
    installed = run('chroot', root, 'pkg', 'query', '%n', capture_output=True).stdout.splitlines()
    if any(not (n == 'pkg' or n.startswith('5BSD-')) for n in installed):
        raise ValueError('build root contains ports; start with clean 5BSD world and pkg')
    packages.mkdir(parents=True)
    # Ports builds sanitize the environment. Put these in the jail make.conf
    # so every recursive dependency build receives the same kernel settings.
    with (root / 'etc/make.conf').open('a') as conf:
        conf.write('\n# 5BSD release hardware build\nSRC_BASE=' + args.source +
                   '\nOSVERSION=' + version + '\nMAKE_ENV+= KERNBUILDDIR=' +
                   args.kernel_build + '\n')
    seeds = []
    builds = []
    for line in args.port_list.read_text().splitlines():
        line = line.split('#', 1)[0].strip()
        if not line:
            continue
        if not re.fullmatch(r'[a-z0-9+_.-]+/[a-zA-Z0-9+_.-]+(@[a-zA-Z0-9+_.-]+)?', line):
            raise ValueError('invalid port origin: ' + line)
        origin, _, flavor = line.partition('@')
        options = ['BATCH=yes', 'SRC_BASE=' + args.source, 'OSVERSION=' + version,
                   'PACKAGES=/var/tmp/5bsd-hardware-packages']
        if flavor:
            options.append('FLAVOR=' + flavor)
        command = ['chroot', root, 'env', 'KERNBUILDDIR=' + args.kernel_build,
                   'SYSDIR=' + args.source + '/sys', 'make', '-C', args.ports + '/' + origin]
        name = run(*command, *options, '-V', 'PKGBASE', capture_output=True).stdout.strip()
        if not name:
            raise ValueError('port has no PKGBASE: ' + origin)
        builds.append((command, options))
        seeds.append(name)
    # Clear every selected port and its dependencies before compiling any of
    # them. Cleaning between builds discards freshly built shared dependencies
    # and needlessly recompiles them for each subsequent profile entry.
    for command, options in builds:
        run(*command, *options, 'clean', 'clean-depends')
    for command, options in builds:
        run(*command, *options, 'package-recursive')
    args.packages = packages / 'All'
    args.seeds = seeds
    # Fail if a fwget-selected package is missing from the release closure.
    available = closure(inventory(args.packages), seeds)
    for f in (src / 'usr.sbin/fwget').rglob('*'):
        if not f.is_file() or f.suffix in ('.8', '.md'):
            continue
        for group in re.findall(r'addpkg\s+"([^"]+)"', f.read_text(errors='replace')):
            for name in group.split():
                if '$' not in name and name not in available:
                    raise ValueError('fwget package missing from hardware profile: ' + name)
    seal(args)


def verify(directory, kernel=None):
    info = json.loads((directory / 'hardware.json').read_text())
    if info['format'] != 1:
        raise ValueError('unsupported hardware repository format')
    if kernel and kernel_hash(kernel) != info['kernel_sha256']:
        raise ValueError('hardware repository was built for a different kernel')
    for record in list(info['packages'].values()) + [{
            'file': info['kernel_package'], 'sha256': info['kernel_package_sha256']}]:
        name = record['file']
        if Path(name).name != name or sha256(directory / name) != record['sha256']:
            raise ValueError('hardware package checksum mismatch: ' + name)
    # Verify the ABI token too; pkg repo metadata authenticates archives when
    # the published repository is signed using the normal release signing key.
    token = directory / ('5BSD-hardware-abi-' + info['kernel_sha256'] + '-1.pkg')
    if sha256(token) != info['token_sha256']:
        raise ValueError('hardware identity checksum mismatch')
    tm = manifest(token)
    if tm.get('annotations', {}).get('5BSD_kernel_sha256') != info['kernel_sha256']:
        raise ValueError('invalid hardware ABI token')
    return info


def merge_hardware(repository, base, pkg):
    """Assemble an unpublished repository, preserving exact kernel identity."""
    info = verify(repository)
    verify(repository, base / info['kernel_package'])
    names = [r['file'] for r in info['packages'].values()] + [
        info['kernel_package'], '5BSD-hardware-abi-' + info['kernel_sha256'] + '-1.pkg']
    for name in names:
        target = base / name
        if (target.exists() and name != info['kernel_package'] and
                sha256(target) != sha256(repository / name)):
            raise ValueError('conflicting base/hardware archive: ' + name)
        shutil.copy2(repository / name, target)
    shutil.copy2(repository / 'hardware.json', base / 'hardware.json')
    verify(base)
    run(pkg, 'repo', base)
    return info


def copy_public_key(source, destination):
    """Emit only a parsed public key, never arbitrary supplied PEM contents."""
    with os.fdopen(os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > 1048576:
            raise ValueError('public key must be a bounded regular file')
        data = stream.read(1048577)
    if (len(data) > 1048576 or not re.fullmatch(
            br'\s*-----BEGIN (PUBLIC KEY|RSA PUBLIC KEY)-----[\r\n]+[A-Za-z0-9+/=\r\n]+-----END \1-----\s*', data)):
        raise ValueError('trust input requires public-key-only PEM')
    result = subprocess.run(['/usr/bin/openssl', 'pkey', '-pubin', '-pubout'],
        input=data, capture_output=True, check=True, timeout=60,
        env={'PATH': '/sbin:/bin:/usr/sbin:/usr/bin', 'LC_ALL': 'C', 'OPENSSL_CONF': '/dev/null'})
    with Path(destination).open('xb') as stream:
        stream.write(result.stdout)


def verify_catalogue_public_key(repository, public_key, pkg, abi, osversion=None,
                                verify_archives=False):
    """Verify an offline catalogue using only the consumer public trust key.

    The database, cache, trust file, and repository configuration are private;
    neither host package state nor a permissive ambient repository is used.
    """
    if osversion is None:
        osversion = run(pkg, 'config', 'OSVERSION', capture_output=True).stdout.strip()
    if not str(osversion).isdigit():
        raise ValueError('invalid repository OS version')
    with tempfile.TemporaryDirectory(prefix='5bsd-verify-') as work:
        work = Path(work)
        public = work / 'repository.pub'
        copy_public_key(public_key, public)
        repos = work / 'repos'
        repos.mkdir()
        # pkg's file transport opens the literal path after file://; it does
        # not percent-decode URI paths. JSON handles configuration escaping.
        definition = {'bsd_build_verify': {
            'url': 'file://' + str(repository.resolve()), 'enabled': True,
            'signature_type': 'pubkey', 'pubkey': str(public),
            'mirror_type': 'none'}}
        (repos / 'verify.conf').write_text(json.dumps(definition) + '\n')
        for name in ('db', 'cache'):
            (work / name).mkdir()
        command = [pkg, '-C', '/dev/null', '-R', repos,
            '-o', 'ABI=' + abi, '-o', 'OSVERSION=' + str(osversion),
            '-o', 'PKG_DBDIR=' + str(work / 'db'),
            '-o', 'PKG_CACHEDIR=' + str(work / 'cache'),
            '-o', 'PKG_ENABLE_PLUGINS=no', '-o', 'REPO_AUTOUPDATE=no']
        pkg_env = dict(os.environ, INSTALL_AS_USER='yes')
        result = run(*command, 'update', '-f', '-r', 'bsd_build_verify',
                     capture_output=True, env=pkg_env)
        # Some pkg versions return success after removing an invalidly signed
        # catalogue. Never interpret that exit status as verification evidence.
        if result.stderr:
            raise ValueError('pkg catalogue verification diagnostic: ' + result.stderr.strip())
        result = run(*command, 'rquery', '-U', '-r', 'bsd_build_verify',
                     '%n-%v', capture_output=True, env=pkg_env)
        if result.stderr:
            raise ValueError('pkg catalogue query diagnostic: ' + result.stderr.strip())
        expected = sorted(meta['name'] + '-' + meta['version']
                          for _, meta in inventory(repository).values())
        if not expected or sorted(result.stdout.splitlines()) != expected:
            raise ValueError('verified catalogue package inventory mismatch')
        if verify_archives:
            # Fetch through the authenticated catalogue so pkg checks each
            # archive hash, not merely its unauthenticated manifest name.
            # The private cache is removed on both success and failure.
            result = run(*command, 'fetch', '-U', '-y', '-a', '-r',
                         'bsd_build_verify', capture_output=True, env=pkg_env)
            if result.stderr:
                raise ValueError('pkg archive verification diagnostic: ' + result.stderr.strip())


def verify_signed_catalogue(repository, key, pkg, abi, osversion=None):
    """Verify a publication with the public half of its signing key."""
    with tempfile.TemporaryDirectory(prefix='.trust-', dir=repository.parent) as work:
        public = Path(work) / 'repository.pub'
        run('openssl', 'pkey', '-in', key, '-pubout', '-out', public)
        verify_catalogue_public_key(repository, public, pkg, abi, osversion,
                                    verify_archives=True)




def copy_signed_repository(repository, output, public_key, pkg, abi, osversion):
    """Copy a signed catalogue unchanged into a new offline repository.

    Subsetting or running pkg repo here would discard the original signature.
    Verify the copied catalogue against explicit consumer trust before exposing
    the destination. Fetch every copied package into a private temporary cache
    to check its payload hash against the authenticated catalogue.
    """
    repository = repository.resolve(strict=True)
    output = output.absolute()
    parent = output.parent.resolve(strict=True)
    output = parent / output.name
    if output.exists() or output.is_symlink():
        raise ValueError('offline repository destination already exists')
    if output == repository or repository in output.parents:
        raise ValueError('offline repository cannot be inside its source')
    for path in repository.rglob('*'):
        if path.is_symlink() or not (path.is_file() or path.is_dir()):
            raise ValueError('unsupported offline repository entry: ' + str(path))
    verify_catalogue_public_key(repository, public_key, pkg, abi, osversion)
    with tempfile.TemporaryDirectory(prefix='.offline-', dir=parent) as work:
        candidate = Path(work) / 'repository'
        shutil.copytree(repository, candidate)
        verify_catalogue_public_key(candidate, public_key, pkg, abi, osversion,
                                    verify_archives=True)
        # Do not merge with a previous generation or overwrite its catalogue.
        if output.exists() or output.is_symlink():
            raise ValueError('offline repository destination already exists')
        candidate.rename(output)
    return output


def validate_package_payloads(candidate):
    """Check actual archive objects and metadata closure for a selected system."""
    spec = importlib.util.spec_from_file_location('package_inventory',
        Path(__file__).resolve().parents[2] / 'tools/build/capimage/package_inventory.py')
    reader = importlib.util.module_from_spec(spec); spec.loader.exec_module(reader)
    combined = reader.inventory_packages(path for path, _ in inventory(candidate).values())
    package_closure.require_selected_set(p['manifest'] for p in combined['packages'])


def writes_schema_1000(package):
    """Whether a pkg archive's libpkg still writes 5BSD's schema 1000."""
    members = [n for n in run('tar', '-tf', package,
                              capture_output=True).stdout.splitlines()
               if re.search(r'(^|/)(sbin/pkg-static|lib/libpkg\.so[.0-9]*)$', n)]
    for member in members:
        data = subprocess.run(['tar', '-xOf', str(package), member],
                              capture_output=True, check=True).stdout
        if b'pkg_lua_script_legacy' in data:
            return True
    return False


def add_bootstrap_package(source, expected, candidate, info):
    """Pin an explicitly selected pkg archive before catalogue construction.

    The expected hash identifies the publisher's input; it is not an upstream
    provenance signature. The combined catalogue subsequently authenticates it.
    """
    source = Path(source)
    if (not re.fullmatch(r'[0-9a-fA-F]{64}', expected or '') or
            source.suffix != '.pkg' or source.name in REPOSITORY_CATALOGUES or
            source.is_symlink() or not source.is_file()):
        raise ValueError('bootstrap pkg requires a regular .pkg archive and SHA256')
    if 'pkg' in inventory(candidate):
        raise ValueError('base input already contains pkg; do not supply a second bootstrap')
    target = candidate / source.name
    if target.exists() or target.is_symlink():
        raise ValueError('bootstrap pkg archive filename conflicts with publication')
    shutil.copyfile(source, target)
    actual = sha256(target)
    if actual != expected.lower():
        raise ValueError('bootstrap pkg SHA256 mismatch')
    meta = manifest(target)
    if meta.get('name') != 'pkg':
        raise ValueError('bootstrap archive is not the pkg package')
    # pkg's self-upgrade takes the highest version in any enabled repository
    # regardless of priority.  5BSD's port carries PORTEPOCH so that no
    # FreeBSD pkg ever compares newer and silently replaces 5BSD's libpkg
    # fixes.  A bootstrap without an epoch is either a stock pkg or 5BSD's
    # pkg from before the epoch (2.9.4), which the next FreeBSD release would
    # replace.  This proves "has an epoch", not "is 5BSD's pkg".
    if not re.fullmatch(r'[^,]+,[1-9][0-9]*', str(meta.get('version', ''))):
        raise ValueError('bootstrap pkg must be 5BSD\'s pkg with a port epoch '
                         '(version X,N); a newer FreeBSD pkg would replace it')
    # 5BSD's pkg before 2.9.4_1,1 (including the epoch-only pkg-2.9.4,1)
    # kept the database at its own schema 1000, which a stock pkg refuses to
    # write; 2.9.4_1,1 is back on FreeBSD's schema and converts such a
    # database once.  The schema 1000 migration's table name identifies a
    # libpkg that still writes schema 1000.
    if writes_schema_1000(target):
        raise ValueError('bootstrap pkg writes 5BSD\'s former package database '
                         'schema 1000; use pkg-2.9.4_1,1 or later')
    if meta.get('abi') != info['abi']:
        raise ValueError('bootstrap pkg architecture mismatch')
    version = meta.get('annotations', {}).get('FreeBSD_version')
    target_version = info.get('osversion')
    if (not str(version).isdigit() or not str(target_version).isdigit() or
            int(version) > int(target_version)):
        raise ValueError('bootstrap pkg OS version is missing or newer than target')
    return {'file': target.name, 'sha256': actual, 'version': meta['version']}


def add_application_packages(selection_path, candidate, info):
    """Copy a pinned format-1 application selection, retaining package identities.

    Closure is checked against the completed candidate, because base/hardware
    may supply application dependencies. Format-2 repository selection is not
    supported here yet. Input hashes pin bytes; they do not authenticate origin.
    """
    spec = importlib.util.spec_from_file_location('package_inventory',
        Path(__file__).resolve().parents[2] / 'tools/build/capimage/package_inventory.py')
    reader = importlib.util.module_from_spec(spec); spec.loader.exec_module(reader)
    fd = os.open(selection_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError('application selection must be a regular file')
        raw = stream.read(64 * 1024 * 1024 + 1)
    if len(raw) > 64 * 1024 * 1024:
        raise ValueError('application selection too large')
    selected = json.loads(raw, object_pairs_hook=reader.unique_object,
                          parse_constant=reader.invalid_constant)
    if (not isinstance(selected, dict) or set(selected) != {'format', 'archives'} or
            type(selected['format']) is not int or selected['format'] != 1 or
            not isinstance(selected['archives'], list) or not selected['archives']):
        raise ValueError('application publication requires format-1 nonempty archive selection; format 2 unsupported')
    names = set(inventory(candidate))
    sources, records = set(), []
    for row in selected['archives']:
        if not isinstance(row, dict) or set(row) != {'path', 'sha256'}:
            raise ValueError('invalid application archive binding')
        value, expected = row['path'], row['sha256']
        if (not isinstance(value, str) or not value.startswith('/') or '\0' in value or
                any(part in ('', '.', '..') for part in value.split('/')[1:]) or
                value in sources or not isinstance(expected, str) or
                re.fullmatch('[0-9a-f]{64}', expected) is None):
            raise ValueError('invalid or duplicate application archive binding')
        sources.add(value)
        source = Path(value)
        if (source.is_symlink() or not source.is_file() or source.suffix != '.pkg' or
                source.name in REPOSITORY_CATALOGUES):
            raise ValueError('application requires a regular .pkg archive')
        target = candidate / source.name
        if target.exists() or target.is_symlink():
            raise ValueError('application archive filename conflicts with publication')
        shutil.copyfile(source, target)
        if sha256(target) != expected:
            raise ValueError('application archive SHA256 mismatch')
        package = reader.inventory_archive(target)
        meta, name = package['manifest'], package['name']
        if name.startswith('5BSD-') or name in names:
            raise ValueError('application has reserved or duplicate package identity: ' + name)
        if any(path == '/boot' or path.startswith('/boot/')
               for path in set(package['entries']) | set(reader.package_directories(package))):
            raise ValueError('application selection cannot supply system boot namespace objects')
        if not isinstance(meta.get('abi'), str) or not fnmatch.fnmatchcase(info['abi'], meta['abi']):
            raise ValueError('application package architecture mismatch: ' + name)
        version = meta.get('annotations', {}).get('FreeBSD_version')
        if (not str(version).isdigit() or not str(info.get('osversion')).isdigit() or
                int(version) > int(info['osversion'])):
            raise ValueError('application package OS version missing or newer than target: ' + name)
        names.add(name)
        records.append(dict(name=name, version=package['version'], file=target.name, sha256=expected))
    # Check payload ownership and metadata against the full selected system.
    validate_package_payloads(candidate)
    return {'selection_sha256': hashlib.sha256(raw).hexdigest(),
            'packages': sorted(records, key=lambda row: row['name'])}


def publication_scope(info, applications):
    """Say what the generation holds; a profile without ports seals no hardware."""
    if info['packages']:
        return ('complete base, matching hardware and selected applications generation'
                if applications is not None else
                'complete base and matching hardware generation')
    return ('complete base and selected applications generation with kernel identity; '
            'no hardware packages' if applications is not None else
            'complete base generation with kernel identity; no hardware packages')


def publish(args):
    """Publish a complete generation, optionally advancing latest atomically."""
    bootstrap = getattr(args, 'pkg_package', None)
    bootstrap_hash = getattr(args, 'pkg_package_sha256', None)
    if bool(bootstrap) != bool(bootstrap_hash):
        raise ValueError('bootstrap pkg archive and SHA256 must be supplied together')
    base = args.base_repository.resolve(strict=True)
    output = args.output.absolute()
    parent = output.parent.resolve(strict=True)
    output = parent / output.name
    if output.name in ('latest', 'latest-built', 'candidate-built') or output.exists() or output.is_symlink():
        raise ValueError('publication requires a new generation directory')
    # Serialize publishers, including their final latest exchange. Building a
    # base generation never writes this pointer.
    with (parent / '.publish.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if output.exists() or output.is_symlink():
            raise ValueError('publication generation already exists')
        info = verify(args.repository)
        verify(args.repository, base / info['kernel_package'])
        with tempfile.TemporaryDirectory(prefix='.publish-', dir=parent) as temp:
            candidate = Path(temp) / 'repository'
            candidate.mkdir()
            packages = inventory(base)
            for name, (archive, meta) in packages.items():
                if not fnmatch.fnmatchcase(info['abi'], meta['abi']):
                    raise ValueError('base package architecture mismatch: ' + name)
                if ('/boot/kernel/kernel' in meta.get('files', {}) and
                        archive.name != info['kernel_package']):
                    raise ValueError('multiple kernel configurations in publication')
                if name.startswith(('5BSD-hw-', '5BSD-hardware-abi-')):
                    raise ValueError('base input already contains hardware packages')
                shutil.copy2(archive, candidate / archive.name)
            bootstrap_record = (add_bootstrap_package(bootstrap, bootstrap_hash,
                candidate, info) if bootstrap is not None else None)
            merge_hardware(args.repository, candidate, args.pkg)
            application_selection = getattr(args, 'application_selection', None)
            application_record = (add_application_packages(application_selection, candidate, info)
                                  if application_selection is not None else None)
            if bootstrap_record is not None and application_record is None:
                validate_package_payloads(candidate)
            # Adding applications changes the catalogue assembled by merge_hardware.
            if application_record is not None:
                run(args.pkg, 'repo', candidate)
            # Check dependencies using the actual combined package manifests.
            combined = inventory(candidate)
            closure(combined, list(combined))
            package_closure.require_shared_libraries(meta for _, meta in combined.values())
            if args.signing_key:
                run(args.pkg, 'repo', candidate, args.signing_key)
                verify_signed_catalogue(candidate, args.signing_key, args.pkg, info['abi'], info.get('osversion'))
            verify(candidate)
            (candidate / 'publication.json').write_text(json.dumps({
                'format': 1, 'kernel_sha256': info['kernel_sha256'],
                'hardware_manifest_sha256': sha256(candidate / 'hardware.json'),
                'package_count': len(combined),
                'bootstrap_pkg': bootstrap_record,
                'applications': application_record,
                'scope': publication_scope(info, application_record)}, indent=2) + '\n')
            candidate.rename(output)
            if not getattr(args, 'no_latest', False):
                pointer = Path(temp) / 'latest'
                pointer.symlink_to(output.name)
                pointer.replace(parent / 'latest')
    return output


def hints_generator(value):
    if value is None:
        raise ValueError('media requires an explicit kldxref executable')
    path = Path(value)
    if not path.is_absolute() or path.is_symlink() or not path.is_file() or not os.access(path, os.X_OK):
        raise ValueError('kldxref must be an absolute regular executable')
    return path.resolve(strict=True)


def stage(args):
    if args.media:
        hints_generator(getattr(args, 'kldxref', None))
    info = verify(args.repository, args.kernel_package)
    if args.base_repository:
        base = args.base_repository.resolve()
        latest = base.parent / 'latest'
        if ((base / 'publication.json').exists() or (base / 'publication.json').is_symlink() or
                (latest.is_symlink() and latest.resolve() == base)):
            raise ValueError('cannot stage into a published generation; use publish')
        merge_hardware(args.repository, base, args.pkg)
    if args.media:
        if sha256(args.media / 'boot/kernel/kernel') != info['kernel_sha256']:
            raise ValueError('live media kernel does not match the hardware repository')
        dest = args.media / 'usr/obj/usr/src/repo' / info['abi'] / 'media'
        dest.mkdir(parents=True, exist_ok=True)
        offline = args.media / 'usr/5bsd-packages/offline'
        if offline.is_dir():
            for archive in offline.glob('*.pkg'):
                shutil.copy2(archive, dest / archive.name)
        shutil.copytree(args.repository, dest, dirs_exist_ok=True)
        run(args.pkg, 'repo', dest)
        latest = dest.parent / 'latest'
        if latest.is_symlink():
            latest.unlink()
        latest.symlink_to('media')
        # Install firmware on the live media too: Wi-Fi is needed before the
        # target exists. Do not install the kernel package into this root.
        repos = args.media / 'etc/pkg'
        repos.mkdir(parents=True, exist_ok=True)
        (repos / '5BSD-base.conf').write_text(
            '5BSD-base: { url: "file:///usr/obj/usr/src/repo/${ABI}/latest", enabled: no }\n')
        with (args.media / 'METALOG').open('a') as metalog:
            metalog.write('./etc/pkg/5BSD-base.conf type=file uname=root gname=wheel mode=0644\n')
            for directory in [args.media / 'usr/obj', args.media / 'usr/obj/usr',
                    args.media / 'usr/obj/usr/src', args.media / 'usr/obj/usr/src/repo']:
                metalog.write('./' + str(directory.relative_to(args.media)) +
                              ' type=dir uname=root gname=wheel mode=0755\n')
            for path in sorted((args.media / 'usr/obj/usr/src/repo').rglob('*')):
                name = './' + str(path.relative_to(args.media))
                kind = ('type=link link=' + str(path.readlink()) if path.is_symlink()
                        else 'type=dir mode=0755' if path.is_dir() else 'type=file mode=0644')
                metalog.write(name + ' uname=root gname=wheel ' + kind + '\n')
        install_live_firmware(args.media, args.repository, args.pkg, info, args.kldxref)


def install_live_firmware(media, repository, pkg, info, kldxref, public_key=None):
    generator = hints_generator(kldxref)
    generator_hash = sha256(generator)
    live = [r['package'] for n, r in info['packages'].items()
            if n.startswith(('wifi-firmware-', 'gpu-firmware-')) or
            n in ('iwmbt-firmware', 'rtlbt-firmware')]
    if live:
        # --rootdir redirects payloads only. Explicitly isolate the package
        # database, cache and repository configuration from the build host.
        with tempfile.TemporaryDirectory() as config:
            definition = {'url': 'file://' + str(repository.resolve()), 'enabled': True}
            if public_key is not None:
                definition.update(signature_type='pubkey', pubkey=str(public_key))
            Path(config, 'hardware.conf').write_text(
                json.dumps({'5BSD-base': definition}) + '\n')
            target_options = ['-o', 'ABI=' + info['abi']]
            if info.get('osversion'):
                target_options += ['-o', 'OSVERSION=' + str(info['osversion'])]
            run(pkg, '-r', media, *target_options,
                '-o', 'METALOG=METALOG',
                '-o', 'PKG_DBDIR=' + str(media / 'var/db/pkg'),
                '-o', 'PKG_CACHEDIR=' + str(media / 'var/cache/pkg'),
                '-o', 'REPOS_DIR=' + config,
                'install', '-y', '-r', '5BSD-base', *live,
                env=dict(os.environ, INSTALL_AS_USER='yes'))

    # INSTALL_AS_USER suppresses pkg scripts, including kldxref. Build the
    # module index explicitly so the live kernel can locate firmware names.
    modules = media / 'boot/modules'
    if modules.exists() and any(modules.glob('*.ko')):
        run(generator, modules)
        if sha256(generator) != generator_hash:
            raise ValueError('kldxref changed during hints generation')
        hints = modules / 'linker.hints'
        if hints.is_symlink() or not hints.is_file():
            raise ValueError('live hardware modules have no linker.hints')
        with (media / 'METALOG').open('a') as metalog:
            metalog.write('./boot/modules/linker.hints type=file uname=root gname=wheel mode=0644\n')
        print('MODULE_HINTS_GENERATED ' + json.dumps({'generator': str(generator),
            'generator_sha256': generator_hash, 'hints_sha256': sha256(hints),
            'scope': 'trusted-builder-media', 'inputs_authenticated': False}, sort_keys=True))


def stage_signed_media(args):
    """Stage a complete signed publication and explicit trust on live media."""
    hints_generator(getattr(args, 'kldxref', None))
    if args.media.is_symlink():
        raise ValueError('media root must not be a symlink')
    media = args.media.resolve(strict=True)
    if media == Path('/'):
        raise ValueError('media requires an alternate root')
    for name in ('usr', 'boot', 'boot/kernel', 'etc', 'var', 'var/db', 'var/cache'):
        path = media / name
        if path.is_symlink() or (path.exists() and not path.is_dir()):
            raise ValueError('invalid media directory: ' + name)
    repository = args.repository.resolve(strict=True)
    info = verify(repository)
    publication = json.loads((repository / 'publication.json').read_text())
    if (publication.get('format') != 1 or
            publication.get('kernel_sha256') != info['kernel_sha256'] or
            publication.get('hardware_manifest_sha256') != sha256(repository / 'hardware.json')):
        raise ValueError('inconsistent complete publication')
    if sha256(media / 'boot/kernel/kernel') != info['kernel_sha256']:
        raise ValueError('live media kernel does not match the publication')
    names = inventory(repository)
    if not {'pkg', '5BSD-set-base'} <= set(names):
        raise ValueError('media publication must contain pkg and the base set')
    for key in (args.public_key, args.code_public_key):
        if key.is_symlink() or not key.is_file():
            raise ValueError('media trust key must be a regular file')
    for path in repository.rglob('*'):
        if any(c.isspace() for c in str(path.relative_to(repository))):
            raise ValueError('unsupported whitespace in media repository filename')
    destination = media / 'usr/5bsd-packages'
    if destination.exists() or destination.is_symlink():
        raise ValueError('signed media package destination already exists')
    with tempfile.TemporaryDirectory(prefix='.signed-media-', dir=media / 'usr') as temp:
        prepared = Path(temp) / 'packages'
        prepared.mkdir()
        keys = prepared / 'keys'
        keys.mkdir()
        copy_public_key(args.public_key, keys / 'repository.pub')
        copy_public_key(args.code_public_key, keys / 'code.pub')
        copy_signed_repository(repository, prepared / 'offline', keys / 'repository.pub',
                               args.pkg, info['abi'], info.get('osversion'))
        verify(prepared / 'offline')
        repos = prepared / 'repos'
        repos.mkdir()
        (repos / '5BSD-base-offline.conf').write_text(json.dumps({'5BSD-base': {
            'url': 'file:///usr/5bsd-packages/offline', 'enabled': True,
            'signature_type': 'pubkey', 'pubkey': '/usr/5bsd-packages/keys/repository.pub',
            'mirror_type': 'none'}}) + '\n')
        prepared.rename(destination)
    with (media / 'METALOG').open('a') as metalog:
        for path in [destination, *sorted(destination.rglob('*'))]:
            kind = 'dir mode=0755' if path.is_dir() else 'file mode=0644'
            metalog.write('./' + str(path.relative_to(media)) +
                          ' type=' + kind + ' uname=root gname=wheel\n')
    install_live_firmware(media, destination / 'offline', args.pkg, info,
                          args.kldxref, destination / 'keys/repository.pub')


def main():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest='action', required=True)
    b = sub.add_parser('build')
    b.add_argument('--root', type=Path, required=True)
    b.add_argument('--source', default='/usr/src')
    b.add_argument('--kernel-build', required=True)
    b.add_argument('--ports', default='/usr/ports')
    b.add_argument('--port-list', type=Path, required=True)
    b.add_argument('--kernel-package', type=Path, required=True)
    b.add_argument('--output', type=Path, required=True)
    b.add_argument('--epoch', type=int, required=True)
    s = sub.add_parser('stage')
    s.add_argument('--repository', type=Path, required=True)
    s.add_argument('--kernel-package', type=Path)
    s.add_argument('--base-repository', type=Path)
    s.add_argument('--media', type=Path)
    s.add_argument('--kldxref', type=Path)
    pub = sub.add_parser('publish')
    pub.add_argument('--repository', type=Path, required=True)
    pub.add_argument('--base-repository', type=Path, required=True)
    pub.add_argument('--output', type=Path, required=True)
    pub.add_argument('--signing-key', type=Path)
    pub.add_argument('--pkg-package', type=Path)
    pub.add_argument('--pkg-package-sha256')
    pub.add_argument('--application-selection', type=Path,
        help='format-1 hash-bound application archives; format 2 is unsupported')
    pub.add_argument('--no-latest', action='store_true',
        help='retain the verified generation without advancing the repository channel')
    offline = sub.add_parser('copy-signed-repository',
        help='preserve and verify a complete signed offline catalogue')
    offline.add_argument('--repository', type=Path, required=True)
    offline.add_argument('--output', type=Path, required=True)
    offline.add_argument('--public-key', type=Path, required=True)
    offline.add_argument('--abi', required=True)
    offline.add_argument('--osversion', required=True)
    media = sub.add_parser('stage-signed-media')
    media.add_argument('--repository', type=Path, required=True)
    media.add_argument('--media', type=Path, required=True)
    media.add_argument('--kldxref', type=Path, required=True)
    media.add_argument('--public-key', type=Path, required=True)
    media.add_argument('--code-public-key', type=Path, required=True)
    for parser in (b, s, pub, offline, media):
        parser.add_argument('--pkg', default='/usr/local/sbin/pkg-static')
    args = p.parse_args()
    try:
        if args.action == 'build':
            build(args)
        elif args.action == 'copy-signed-repository':
            copy_signed_repository(args.repository, args.output,
                args.public_key, args.pkg, args.abi, args.osversion)
        elif args.action == 'stage-signed-media':
            stage_signed_media(args)
        elif args.action == 'publish':
            publish(args)
        else:
            stage(args)
    except (ValueError, OSError, subprocess.CalledProcessError) as e:
        p.exit(1, str(e) + '\n')


if __name__ == '__main__':
    main()
