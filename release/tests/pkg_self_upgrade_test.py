#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Kory Heard
"""pkg upgrade with 5BSD-base, 5BSD-ports and FreeBSD-ports leaves 5BSD's pkg.

5BSD's pkg (5BSD-ports ports-mgmt/pkg) carries libpkg fixes a stock pkg
lacks, and before 2.9.4_1,1 it wrote its own database schema 1000, which a
stock FreeBSD pkg refuses to write (pkg_schema_test.py).  pkg's self-upgrade check
(libpkg new_pkg_version) ignores repository priority and pinning and takes
the highest version in any enabled repository, so a newer FreeBSD pkg at
priority 0 replaces 5BSD's.  5BSD's pkg therefore carries PORTEPOCH 1, and
the base publication refuses a bootstrap pkg without an epoch.

The cases install synthetic packages named pkg into a scratch root with the
real pkg solver (PKG_SELF_UPGRADE_PKG, default /usr/local/sbin/pkg-static;
use 5BSD's pkg-static), so they need no network and no root.  bsd_build_test
runs this file (case pkg_self_upgrade); a missing pkg-static fails the run.  The control
case shows the upstream selection that made the epoch necessary.
"""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

PKG = os.environ.get('PKG_SELF_UPGRADE_PKG', '/usr/local/sbin/pkg-static')
FREEBSD_PKG = '2.10.0'
# After replacing itself pkg re-executes getprogname() through PATH (main.c
# EX_NEEDRESTART); keep that re-execution on the pkg under test.
PATH = os.path.dirname(os.path.abspath(PKG)) + ':' + os.environ.get('PATH', '')


class SelfUpgrade(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # A missing pkg-static is a failure, not a skip: without it nothing
        # here is tested.  Name the pkg-static used, so a run shows whether
        # it exercised 5BSD's libpkg or a stock one.
        if not os.access(PKG, os.X_OK):
            raise RuntimeError('pkg-static required: %s is not executable '
                               '(set PKG_SELF_UPGRADE_PKG)' % PKG)
        version = subprocess.run([PKG, '-v'], capture_output=True, text=True,
                                 timeout=30, check=True).stdout.strip()
        print('pkg under test: %s %s' % (PKG, version), file=sys.stderr)

    def setUp(self):
        self.base = Path(tempfile.mkdtemp(prefix='pkg-self-upgrade-'))
        self.addCleanup(shutil.rmtree, self.base, ignore_errors=True)
        self.abi = self.run_pkg('-C', '/dev/null', 'config', 'ABI').strip()
        self.osversion = self.run_pkg('-C', '/dev/null', 'config',
                                      'OSVERSION').strip()
        self.counter = 0

    def run_pkg(self, *args, check=True):
        result = subprocess.run([PKG, *map(str, args)], capture_output=True,
                                text=True, timeout=120,
                                env=dict(os.environ, INSTALL_AS_USER='yes',
                                         ASSUME_ALWAYS_YES='yes',
                                         IGNORE_OSVERSION='yes',
                                         PATH=PATH))
        if check and result.returncode != 0:
            self.fail('pkg %s failed (%d):\n%s%s' % (' '.join(map(str, args)),
                      result.returncode, result.stdout, result.stderr))
        return result.stdout

    def package(self, repo, name, version, origin):
        """Create one package archive in repository directory repo."""
        self.counter += 1
        root = self.base / ('payload%d' % self.counter)
        path = root / 'usr/local/share/pkg-self-upgrade' / name
        path.parent.mkdir(parents=True)
        path.write_text('%s %s from %s\n' % (name, version, repo.name))
        digest = subprocess.check_output(['sha256', '-q', str(path)],
                                         text=True).strip()
        meta = dict(name=name, version=version, origin=origin,
                    abi=self.abi, arch=self.abi.lower(), prefix='/usr/local',
                    comment='test', desc='test', maintainer='test@example.org',
                    www='https://example.org',
                    files={'/usr/local/share/pkg-self-upgrade/' + name: digest},
                    annotations={'FreeBSD_version': self.osversion})
        manifest = self.base / ('manifest%d.json' % self.counter)
        manifest.write_text(json.dumps(meta))
        repo.mkdir(exist_ok=True)
        self.run_pkg('create', '-r', root, '-M', manifest, '-o', repo)

    def repositories(self, fivebsd_pkg):
        """The installed media's three repositories, highest priority first."""
        base = self.base / '5BSD-base'
        ports = self.base / '5BSD-ports'
        freebsd = self.base / 'FreeBSD-ports'
        self.package(base, 'pkg', fivebsd_pkg, 'ports-mgmt/pkg')
        self.package(base, '5BSD-runtime', '16.snap1', 'base/runtime')
        self.package(ports, 'podman', '5.0', 'sysutils/podman')
        self.package(freebsd, 'pkg', FREEBSD_PKG, 'ports-mgmt/pkg')
        self.package(freebsd, 'podman', '5.1', 'sysutils/podman')
        self.package(freebsd, 'firefox', '140.0', 'www/firefox')
        conf = self.base / 'repos'
        conf.mkdir()
        lines = []
        for repo, priority in ((base, 200), (ports, 100), (freebsd, 0)):
            self.run_pkg('repo', repo)
            lines.append('%s: { url: "file://%s", mirror_type: none, '
                         'signature_type: none, enabled: yes, priority: %d }'
                         % (repo.name, repo, priority))
        (conf / 'media.conf').write_text('\n'.join(lines) + '\n')
        self.root = self.base / 'root'
        (self.root / 'var/db/pkg').mkdir(parents=True)
        self.common = ('-C', '/dev/null', '-R', conf, '-r', self.root,
                       '-o', 'ABI=' + self.abi,
                       '-o', 'OSVERSION=' + self.osversion,
                       '-o', 'PKG_CACHEDIR=%s' % (self.base / 'cache'),
                       '-o', 'REPO_AUTOUPDATE=no')
        self.run_pkg(*self.common, 'update', '-f')
        # The installer installs pkg and base from 5BSD-base, and the user
        # installs a 5BSD port.
        self.run_pkg(*self.common, 'install', '-y', '-r', '5BSD-base',
                     'pkg', '5BSD-runtime')
        self.run_pkg(*self.common, 'install', '-y', '-r', '5BSD-ports',
                     'podman')

    def installed(self, name):
        return self.run_pkg(*self.common, 'query', '%v %R', name).strip()

    def test_epoch_keeps_5bsd_pkg(self):
        """A full upgrade with all three repositories keeps 5BSD's pkg."""
        self.repositories('2.9.4,1')
        out = self.run_pkg(*self.common, 'upgrade', '-y')
        self.assertNotIn('New version of pkg detected', out)
        self.assertEqual(self.installed('pkg'), '2.9.4,1 5BSD-base')
        # Priority still decides for other packages: the 5BSD port stays.
        self.assertEqual(self.installed('podman'), '5.0 5BSD-ports')
        # FreeBSD-ports still supplies packages 5BSD lacks, and installing
        # one does not bring FreeBSD's pkg.
        self.run_pkg(*self.common, 'install', '-y', 'firefox')
        self.assertEqual(self.installed('firefox'), '140.0 FreeBSD-ports')
        self.assertEqual(self.installed('pkg'), '2.9.4,1 5BSD-base')
        # A forced reinstall of everything keeps the repository pkg came
        # from while a 5BSD repository carries pkg.  (With no 5BSD pkg in
        # any enabled repository, upgrade -f installs FreeBSD's: 5BSD
        # repositories must publish pkg.)
        self.run_pkg(*self.common, 'upgrade', '-f', '-y')
        self.assertEqual(self.installed('pkg'), '2.9.4,1 5BSD-base')
        # Exactly one pkg is registered.
        names = self.run_pkg(*self.common, 'query', '%n').split()
        self.assertEqual(names.count('pkg'), 1)

    def test_epoch_reaches_existing_installations(self):
        """A machine with the unepoched 2.9.4 moves to 5BSD's 2.9.4,1."""
        self.repositories('2.9.4')
        base = self.base / '5BSD-base'
        (base / 'pkg-2.9.4.pkg').unlink()
        self.package(base, 'pkg', '2.9.4,1', 'ports-mgmt/pkg')
        self.run_pkg('repo', base)
        self.run_pkg(*self.common, 'update', '-f')
        self.run_pkg(*self.common, 'upgrade', '-y')
        self.assertEqual(self.installed('pkg'), '2.9.4,1 5BSD-base')

    def test_upstream_self_upgrade_ignores_priority(self):
        """Control: without the epoch FreeBSD's newer pkg wins at priority 0.

        This is upstream libpkg behaviour (pkg_jobs.c jobs_solve_install_
        upgrade clears conservative and pinning for the pkg self-upgrade);
        it is what replaced 5BSD's pkg on the 2026-12-27 laptop.  If this
        case starts failing, upstream changed the selection: re-examine the
        epoch before removing it.
        """
        self.repositories('2.9.4')
        out = self.run_pkg(*self.common, 'upgrade', '-y')
        self.assertIn('New version of pkg detected', out)
        self.assertEqual(self.installed('pkg'), FREEBSD_PKG + ' FreeBSD-ports')


if __name__ == '__main__':
    unittest.main()
