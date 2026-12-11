#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
"""Record source state and a deterministic digest of a completed stage."""

import argparse
import base64
import datetime
import hashlib
import json
import os
import stat
import subprocess
import sys
import tempfile


SCHEMA = 'org.5bsd.build-source-provenance.v1'


def run_git(source, *args):
    return subprocess.run(['git', '-C', source, *args], check=True,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout


def hash_file(path):
    digest = hashlib.sha256()
    with open(path, 'rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(block)
    return digest.hexdigest()


def tool_record(path):
    path = os.path.realpath(path)
    info = os.stat(path)
    if not stat.S_ISREG(info.st_mode) or not os.access(path, os.X_OK):
        raise ValueError(f'{path}: build tool must be an executable regular file')
    version = subprocess.run([path, '-V'], check=True, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, text=True).stdout.strip()
    return {'path': path, 'mode': stat.S_IMODE(info.st_mode), 'size': info.st_size,
            'sha256': hash_file(path), 'version': version}


def untracked_record(source, relative):
    path = os.path.join(source, os.fsdecode(relative))
    info = os.lstat(path)
    record = {'path_b64': base64.b64encode(relative).decode('ascii'),
              'mode': stat.S_IMODE(info.st_mode)}
    if stat.S_ISREG(info.st_mode):
        record.update(type='file', size=info.st_size, sha256=hash_file(path))
    elif stat.S_ISLNK(info.st_mode):
        target = os.fsencode(os.readlink(path))
        record.update(type='symlink', target_b64=base64.b64encode(target).decode('ascii'),
                      sha256=hashlib.sha256(target).hexdigest())
    elif stat.S_ISDIR(info.st_mode):
        children = []
        for root, dirs, files in os.walk(path, topdown=True, followlinks=False):
            dirs.sort()
            files.sort()
            for name in dirs + files:
                child = os.path.join(root, name)
                rel = os.fsencode(os.path.relpath(child, source))
                children.append(untracked_record(source, rel))
        payload = json.dumps(children, sort_keys=True, separators=(',', ':')).encode()
        record.update(type='directory', sha256=hashlib.sha256(payload).hexdigest(),
                      entries=children)
    else:
        record.update(type='special', rdev=info.st_rdev)
    return record


def source_snapshot(source, dtrace=None):
    source = os.path.realpath(source)
    head = run_git(source, 'rev-parse', '--verify', 'HEAD').decode().strip()
    branch = run_git(source, 'branch', '--show-current').decode().strip()
    status = run_git(source, 'status', '--porcelain=v1', '-z', '--untracked-files=all')
    diff = run_git(source, 'diff', '--binary', 'HEAD', '--')
    records = [item for item in status.split(b'\0') if item]
    untracked = []
    for item in records:
        if item.startswith(b'?? '):
            untracked.append(untracked_record(source, item[3:]))
    snapshot = {
        'captured_at_utc': datetime.datetime.now(datetime.timezone.utc).isoformat(),
        'source_root': source,
        'git_commit': head,
        'git_branch': branch,
        'worktree': 'clean' if not records else 'dirty',
        'status_records_b64': [base64.b64encode(item).decode('ascii') for item in records],
        'status_sha256': hashlib.sha256(status).hexdigest(),
        'tracked_diff_sha256': hashlib.sha256(diff).hexdigest(),
        'untracked_files': untracked,
    }
    if dtrace:
        snapshot['dtrace_tool'] = tool_record(dtrace)
    return snapshot


def capture(source, output, dtrace=None):
    receipt = {'schema': SCHEMA, 'record': 'source-state',
               **source_snapshot(source, dtrace)}
    write_exclusive(output, receipt)


def tree_digest(stage):
    stage = os.path.realpath(stage)
    entries = []
    for root, dirs, files in os.walk(stage, topdown=True, followlinks=False):
        dirs.sort()
        files.sort()
        names = list(dirs)
        for name in names:
            path = os.path.join(root, name)
            if os.path.islink(path):
                dirs.remove(name)
                files.append(name)
        for name in dirs + files:
            path = os.path.join(root, name)
            rel = os.fsencode(os.path.relpath(path, stage))
            info = os.lstat(path)
            entry = {'path_b64': base64.b64encode(rel).decode('ascii'),
                     'mode': stat.S_IMODE(info.st_mode)}
            if stat.S_ISREG(info.st_mode):
                entry.update(type='file', size=info.st_size, sha256=hash_file(path))
            elif stat.S_ISDIR(info.st_mode):
                entry['type'] = 'directory'
            elif stat.S_ISLNK(info.st_mode):
                target = os.fsencode(os.readlink(path))
                entry.update(type='symlink', target_b64=base64.b64encode(target).decode('ascii'),
                             sha256=hashlib.sha256(target).hexdigest())
            else:
                entry.update(type='special', rdev=info.st_rdev)
            entries.append(entry)
    entries.sort(key=lambda item: item['path_b64'])
    payload = json.dumps(entries, sort_keys=True, separators=(',', ':')).encode()
    return {'root': stage, 'entries': len(entries), 'sha256': hashlib.sha256(payload).hexdigest(),
            'digest_scope': 'sorted relative paths, file type, mode, and file bytes or symlink target; excludes ownership and timestamps'}


def write_exclusive(path, data):
    parent = os.path.dirname(os.path.abspath(path))
    fd, temporary = tempfile.mkstemp(prefix='.source-provenance-', dir=parent)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, 'w', encoding='utf-8') as stream:
            json.dump(data, stream, sort_keys=True, indent=2)
            stream.write('\n')
            stream.flush()
            os.fsync(stream.fileno())
        if os.path.exists(path):
            raise FileExistsError(path)
        os.link(temporary, path)
    finally:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass


def finish_source(receipt_path, source, stage=None):
    with open(receipt_path, encoding='utf-8') as stream:
        receipt = json.load(stream)
    if receipt.get('schema') != SCHEMA or receipt.get('record') != 'source-state':
        raise ValueError('unrecognized source provenance receipt')
    if stage is not None and 'stage_tree' in receipt:
        raise ValueError('receipt already has a stage digest')
    if stage is not None:
        receipt['stage_tree'] = tree_digest(stage)
    dtrace = receipt.get('dtrace_tool', {}).get('path')
    ending = source_snapshot(source, dtrace)
    keys = ('git_commit', 'git_branch', 'worktree', 'status_sha256',
            'tracked_diff_sha256', 'untracked_files', 'dtrace_tool')
    receipt['source_end'] = ending
    receipt['source_tree_stable'] = all(receipt.get(key) == ending.get(key) for key in keys)
    directory = os.path.dirname(os.path.abspath(receipt_path))
    fd, temporary = tempfile.mkstemp(prefix='.source-provenance-', dir=directory)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, 'w', encoding='utf-8') as stream:
            json.dump(receipt, stream, sort_keys=True, indent=2)
            stream.write('\n')
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, receipt_path)
    finally:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
    if not receipt['source_tree_stable']:
        raise ValueError('source or build tool changed during the build; provenance is not stable')


def finalize(receipt_path, stage, source):
    finish_source(receipt_path, source, stage)


def check_source(receipt_path, source):
    with open(receipt_path, encoding='utf-8') as stream:
        receipt = json.load(stream)
    if receipt.get('schema') != SCHEMA or receipt.get('record') != 'source-state':
        raise ValueError('unrecognized source provenance receipt')
    dtrace = receipt.get('dtrace_tool', {}).get('path')
    ending = source_snapshot(source, dtrace)
    keys = ('git_commit', 'git_branch', 'worktree', 'status_sha256',
            'tracked_diff_sha256', 'untracked_files', 'dtrace_tool')
    if not all(receipt.get(key) == ending.get(key) for key in keys):
        raise ValueError('source or build tool changed during the build; provenance is not stable')
    if receipt.get('source_tree_stable') is False:
        raise ValueError('source provenance receipt records an unstable source tree')


def main():
    parser = argparse.ArgumentParser()
    modes = parser.add_subparsers(dest='mode', required=True)
    first = modes.add_parser('capture')
    first.add_argument('--source', required=True)
    first.add_argument('--output', required=True)
    first.add_argument('--dtrace')
    final = modes.add_parser('finalize')
    final.add_argument('--receipt', required=True)
    final.add_argument('--stage')
    final.add_argument('--source', required=True)
    check = modes.add_parser('check')
    check.add_argument('--receipt', required=True)
    check.add_argument('--source', required=True)
    args = parser.parse_args()
    if args.mode == 'capture':
        capture(args.source, args.output, args.dtrace)
    elif args.mode == 'finalize':
        finalize(args.receipt, args.stage, args.source)
    else:
        check_source(args.receipt, args.source)


if __name__ == '__main__':
    try:
        main()
    except (OSError, subprocess.CalledProcessError, ValueError) as error:
        print(f'source-provenance: {error}', file=sys.stderr)
        sys.exit(1)
