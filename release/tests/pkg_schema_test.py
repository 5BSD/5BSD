#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Kory Heard
"""5BSD's pkg keeps FreeBSD's database schema and the order of Lua scripts.

From 2026-10-21 to 2026-12-27, 5BSD's pkg (5BSD-ports ports-mgmt/pkg
2.9.4) moved the local database to its own schema 1000, so that a package's
several Lua scripts of one phase kept their order.  A stock FreeBSD pkg
refuses schema 1000, so when FreeBSD's pkg 2.10.0 replaced 5BSD's on a
laptop, every pkg command failed (5bsd-issues 2026-12-27).  5BSD's pkg
2.9.4_1,1 is back on FreeBSD's schema 42: it keeps the order by reading the
scripts back by rowid, and it converts a schema 1000 database back once
(design 5bsd-designs/pkg-schema-realign.md).

The cases use real pkg binaries on scratch roots and need no network and no
root.  Every input is required; a missing one fails the run:

  PKG_SCHEMA_NEW            5BSD pkg-static 2.9.4_1,1 (schema 42)
  PKG_SCHEMA_OLD            5BSD pkg-static 2.9.4 (schema 1000), e.g. from
                            the 2026-12-23 stick's pkg-2.9.4.pkg
  PKG_SCHEMA_STOCK          FreeBSD pkg-static 2.10.0
  PKG_SCHEMA_NEW_ARCHIVE    pkg-2.9.4_1,1.pkg
  PKG_SCHEMA_OLD_ARCHIVE    pkg-2.9.4.pkg (schema 1000)
  PKG_SCHEMA_STOCK_ARCHIVE  FreeBSD's pkg-2.10.0.pkg
"""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

INPUTS = ('PKG_SCHEMA_NEW', 'PKG_SCHEMA_OLD', 'PKG_SCHEMA_STOCK',
          'PKG_SCHEMA_NEW_ARCHIVE', 'PKG_SCHEMA_OLD_ARCHIVE',
          'PKG_SCHEMA_STOCK_ARCHIVE')

PRE_DEINSTALL = 'pre-deinstall'
POST_DEINSTALL = 'post-deinstall'


def body(tag):
    """A Lua script that appends its tag to /log in the package root."""
    return ("local f = io.open('/log', 'a') f:write('%s\\n') f:close()"
            % tag)


class Schema(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.inputs = {}
        for name in INPUTS:
            path = os.environ.get(name, '')
            if not path or not os.path.isfile(path):
                raise RuntimeError('%s is required (see the module '
                                   'docstring), got %r' % (name, path))
            cls.inputs[name] = path
        for name in ('PKG_SCHEMA_NEW', 'PKG_SCHEMA_OLD', 'PKG_SCHEMA_STOCK'):
            version = subprocess.run([cls.inputs[name], '-v'],
                                     capture_output=True, text=True,
                                     timeout=30, check=True).stdout.strip()
            print('%s: %s %s' % (name, cls.inputs[name], version),
                  file=sys.stderr)
        cls.new = cls.inputs['PKG_SCHEMA_NEW']
        cls.old = cls.inputs['PKG_SCHEMA_OLD']
        cls.stock = cls.inputs['PKG_SCHEMA_STOCK']

    def setUp(self):
        self.base = Path(tempfile.mkdtemp(prefix='pkg-schema-'))
        self.addCleanup(shutil.rmtree, self.base, ignore_errors=True)
        self.root = self.base / 'root'
        (self.root / 'var/db/pkg').mkdir(parents=True)
        self.db = self.root / 'var/db/pkg/local.sqlite'
        self.norepos = self.base / 'repos'
        self.norepos.mkdir()
        self.abi = self.pkg(self.new, '-C', '/dev/null', 'config',
                            'ABI', root=False).strip()
        self.counter = 0

    # helpers

    def pkg(self, binary, *args, root=True, check=True):
        cmd = [binary]
        if root:
            # No repositories: the cases never read the host's.
            cmd += ['-C', '/dev/null', '-R', str(self.norepos),
                    '-r', str(self.root)]
        cmd += [str(a) for a in args]
        result = subprocess.run(cmd, capture_output=True, text=True,
                                timeout=300,
                                env=dict(os.environ, INSTALL_AS_USER='yes',
                                         ASSUME_ALWAYS_YES='yes',
                                         IGNORE_OSVERSION='yes'))
        if check and result.returncode != 0:
            self.fail('%s failed (%d):\n%s%s' % (' '.join(cmd),
                      result.returncode, result.stdout, result.stderr))
        self.last = result
        return result.stdout

    def package(self, name, scripts):
        """Create package name with Lua scripts {phase: [body, ...]}."""
        self.counter += 1
        payload = self.base / ('payload%d' % self.counter)
        path = payload / 'usr/local/share/pkg-schema' / name
        path.parent.mkdir(parents=True)
        path.write_text(name + '\n')
        digest = subprocess.check_output(['sha256', '-q', str(path)],
                                         text=True).strip()
        meta = dict(name=name, version='1', origin='test/' + name,
                    abi=self.abi, arch=self.abi.lower(), prefix='/usr/local',
                    comment='test', desc='test',
                    maintainer='test@example.org', www='https://example.org',
                    files={'/usr/local/share/pkg-schema/' + name: digest},
                    lua_scripts=scripts)
        manifest = self.base / ('manifest%d.json' % self.counter)
        manifest.write_text(json.dumps(meta))
        out = self.base / 'out'
        out.mkdir(exist_ok=True)
        self.pkg(self.new, 'create', '-r', payload, '-M', manifest, '-o',
                 out, root=False)
        return out / ('%s-1.pkg' % name)

    def install(self, binary, archive):
        self.pkg(binary, 'add', '-M', archive)

    def raw(self, binary, name):
        """The package's Lua scripts as the database returns them."""
        out = self.pkg(binary, 'info', '-R', '--raw-format', 'json-compact',
                       name)
        (manifest,) = json.loads(out)
        return manifest.get('lua_scripts', {})

    def log(self):
        path = self.root / 'log'
        return path.read_text().split() if path.exists() else []

    def sql(self, query):
        """Run SQL on the scratch database through pkg's own SQLite shell
        (pkg shell opens the file directly: no schema upgrade)."""
        result = subprocess.run(
            [self.new, '-C', '/dev/null', '-o',
             'PKG_DBDIR=%s' % self.db.parent, 'shell', '-json', '-bail'],
            input=query + ';\n', capture_output=True, text=True, timeout=120)
        if result.returncode != 0 or result.stderr.strip():
            self.fail('SQL %r failed:\n%s' % (query, result.stderr))
        rows, text, pos = [], result.stdout, 0
        decoder = json.JSONDecoder()
        while True:
            while pos < len(text) and text[pos].isspace():
                pos += 1
            if pos == len(text):
                return rows
            result, pos = decoder.raw_decode(text, pos)
            rows += [tuple(r.values()) for r in result]

    def user_version(self):
        return self.sql('PRAGMA user_version')[0][0]

    def seed_and_victim(self, binary):
        """victim's scripts are ordered A, B, C, but 'seed' registers the
        same bodies first in the order C, B, A, so their lua_script ids
        run opposite to victim's order."""
        seed = {PRE_DEINSTALL: [body('C'), body('B'), body('A')],
                POST_DEINSTALL: [body('c'), body('b'), body('a')]}
        victim = {PRE_DEINSTALL: [body('A'), body('B'), body('C')],
                  POST_DEINSTALL: [body('a'), body('b'), body('c')]}
        self.install(binary, self.package('seed', seed))
        self.install(binary, self.package('victim', victim))
        return victim

    def assert_premise(self):
        """victim's rows in lua_script id order are not its order."""
        ids = self.sql('SELECT s.lua_script FROM pkg_lua_script AS p '
                       'JOIN lua_script AS s USING(lua_script_id) '
                       'JOIN packages AS k ON k.id = p.package_id '
                       "WHERE k.name = 'victim' AND p.type = 2 "
                       'ORDER BY p.lua_script_id')
        self.assertEqual([r[0] for r in ids],
                         [body('C'), body('B'), body('A')])

    def assert_stock_42(self):
        self.assertEqual(self.user_version(), 42)
        columns = [r[1] for r in self.sql(
            "SELECT * FROM pragma_table_info('pkg_lua_script')")]
        self.assertEqual(columns, ['package_id', 'lua_script_id', 'type'])
        self.assertEqual(self.sql(
            "SELECT count(*) FROM sqlite_master WHERE type = 'index' AND "
            "name = 'pkg_lua_script_package_id'"), [(1,)])
        self.assertEqual(self.sql('PRAGMA foreign_key_check'), [])

    # cases

    def test_order_from_database(self):
        """Deinstall scripts, loaded from the database, keep their order."""
        victim = self.seed_and_victim(self.new)
        self.assertEqual(self.user_version(), 42)
        self.assert_premise()
        self.assertEqual(self.raw(self.new, 'victim'), victim)
        self.pkg(self.new, 'delete', '-y', 'victim')
        self.assertEqual(self.log(), ['A', 'B', 'C', 'a', 'b', 'c'])

    def test_order_without_order_by_red(self):
        """Red: through the UNIQUE index, an unordered read-back is wrong.

        Without pkg_lua_script_package_id the planner reads victim's rows
        through UNIQUE(package_id, lua_script_id), in lua_script id order.
        FreeBSD's pkg (no ORDER BY) then returns C, B, A; 5BSD's pkg still
        returns A, B, C.
        """
        victim = self.seed_and_victim(self.new)
        self.sql('DROP INDEX pkg_lua_script_package_id')
        self.assertEqual(self.raw(self.stock, 'victim')[PRE_DEINSTALL],
                         [body('C'), body('B'), body('A')])
        self.assertEqual(self.raw(self.new, 'victim'), victim)

    def test_vacuum_keeps_order(self):
        """Order survives row churn and VACUUM."""
        victim = self.seed_and_victim(self.new)
        filler = {PRE_DEINSTALL: [body('F%d' % i) for i in range(30)]}
        self.install(self.new, self.package('filler', filler))
        late = {PRE_DEINSTALL: [body('B'), body('F3'), body('A')]}
        # filler's rows hold the highest rowids; deleting it lets the next
        # registration reuse them.
        self.pkg(self.new, 'delete', '-y', 'filler')
        self.install(self.new, self.package('late', late))
        self.sql('VACUUM')
        for binary in (self.new, self.stock):
            self.assertEqual(self.raw(binary, 'victim'), victim)
            self.assertEqual(self.raw(binary, 'late'), late)
        self.pkg(self.new, 'delete', '-y', 'victim', 'late')
        log = self.log()
        self.assertEqual(log[:30], ['F%d' % i for i in range(30)])
        rest = log[30:]
        self.assertEqual(sorted([rest[:3], rest[3:6]]),
                         sorted([['A', 'B', 'C'], ['B', 'F3', 'A']]))

    def test_downgrade_real_1000_database(self):
        """5BSD's former pkg's schema 1000 database converts to 42."""
        victim = self.seed_and_victim(self.old)
        dup = {'post-install': [body('X')],
               PRE_DEINSTALL: [body('X'), body('X'), body('Y')],
               POST_DEINSTALL: [body('X')]}
        self.install(self.old, self.package('dup', dup))
        self.assertEqual(self.user_version(), 1000)
        # Control: FreeBSD's pkg refuses to write schema 1000 (read-only
        # commands open it without the version check).
        self.pkg(self.stock, 'lock', '-y', 'seed', check=False)
        self.assertNotEqual(self.last.returncode, 0)
        self.assertIn('incompatible', self.last.stderr)
        # A read-only command converts it (the database is writable).
        self.pkg(self.new, 'info')
        # On stderr, so the output of the command that converts is kept.
        self.assertIn('converted the package database from 5BSD schema '
                      '1000 to version 42', self.last.stderr)
        self.assertNotIn('converted', self.last.stdout)
        self.assert_stock_42()
        self.assertEqual(self.raw(self.new, 'victim'), victim)
        # Repeats of a body within one package become their own bodies.
        mark = lambda k: body('X') + '\n-- pkg-dup:%d' % k
        expect = {'post-install': [body('X')],
                  PRE_DEINSTALL: [mark(1), mark(2), body('Y')],
                  POST_DEINSTALL: [mark(3)]}
        self.assertEqual(self.raw(self.new, 'dup'), expect)
        # FreeBSD's pkg now reads it, with the same order.
        self.assertEqual(self.raw(self.stock, 'victim'), victim)
        self.assertEqual(self.raw(self.stock, 'dup'), expect)
        # Every script still runs.
        open(self.root / 'log', 'w').close()
        self.pkg(self.new, 'delete', '-y', 'dup')
        self.assertEqual(self.log(), ['X', 'X', 'Y', 'X'])
        # FreeBSD's pkg can register into it, and 5BSD's pkg reads that.
        later = {PRE_DEINSTALL: [body('B'), body('A')]}
        self.install(self.stock, self.package('later', later))
        self.assertEqual(self.user_version(), 42)
        self.assertEqual(self.raw(self.new, 'later'), later)

    def test_downgrade_is_atomic(self):
        """A conversion that fails leaves the schema 1000 database."""
        self.seed_and_victim(self.old)
        self.assertEqual(self.user_version(), 1000)
        before = self.sql('SELECT package_id, lua_script_id, type, position '
                          'FROM pkg_lua_script ORDER BY 1, 3, 4')
        # A table in the way makes the conversion's ALTER TABLE fail
        # after BEGIN.
        self.sql('CREATE TABLE pkg_lua_script_5bsd(x)')
        self.pkg(self.new, 'info', '-q', check=False)
        self.assertNotEqual(self.last.returncode, 0)
        self.assertEqual(self.user_version(), 1000)
        self.assertEqual(self.sql('SELECT package_id, lua_script_id, type, '
                                  'position FROM pkg_lua_script '
                                  'ORDER BY 1, 3, 4'), before)
        self.sql('DROP TABLE pkg_lua_script_5bsd')
        self.pkg(self.new, 'info', '-q')
        self.assert_stock_42()

    def test_concurrent_first_opens(self):
        """Several pkg commands opening a schema 1000 database at once: one
        converts it, the others find it converted under the write lock.

        A pkg shell holds BEGIN IMMEDIATE (confirmed by its output) while
        the commands start, so they read version 1000 and then queue on the
        lock; the round repeats on fresh copies of one 1000 database.
        """
        self.seed_and_victim(self.old)
        self.assertEqual(self.user_version(), 1000)
        template = self.base / 'template.sqlite'
        shutil.copyfile(self.db, template)
        rounds, width = 10, 6
        failures = []
        for r in range(rounds):
            for f in self.db.parent.iterdir():
                f.unlink()
            shutil.copyfile(template, self.db)
            holder = subprocess.Popen(
                [self.new, '-C', '/dev/null', '-o',
                 'PKG_DBDIR=%s' % self.db.parent, 'shell'],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
            holder.stdin.write("BEGIN IMMEDIATE; SELECT 'held';\n")
            holder.stdin.flush()
            self.assertEqual(holder.stdout.readline().strip(), 'held')
            env = dict(os.environ, INSTALL_AS_USER='yes')
            procs = [subprocess.Popen(
                [self.new, '-C', '/dev/null', '-R', str(self.norepos),
                 '-r', str(self.root), 'info', '-q'],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                env=env) for _ in range(width)]
            holder.stdin.write('ROLLBACK;\n')
            holder.stdin.close()
            holder.wait(timeout=60)
            holder.stdout.close()
            for proc in procs:
                out, err = proc.communicate(timeout=120)
                if proc.returncode != 0:
                    failures.append('round %d: rc %d: %s' %
                                    (r, proc.returncode, err.strip()[:300]))
            self.assertEqual(self.user_version(), 42)
        self.assertEqual(failures, [])
        self.assert_stock_42()

    def test_readonly_1000_database(self):
        """A user who may not write a schema 1000 database reads it in
        order and leaves it unconverted."""
        if os.geteuid() == 0:
            self.skipTest('needs a user that file modes restrict (not root)')
        victim = self.seed_and_victim(self.old)
        self.assertEqual(self.user_version(), 1000)
        files = list(self.db.parent.iterdir())
        for f in files:
            os.chmod(f, 0o444)
        os.chmod(self.db.parent, 0o555)
        try:
            self.assertEqual(self.raw(self.new, 'victim'), victim)
            self.assertEqual(self.raw(self.stock, 'victim'), victim)
            self.pkg(self.new, 'lock', '-y', 'seed', check=False)
            self.assertNotEqual(self.last.returncode, 0)
            self.assertNotIn('converted', self.last.stderr)
        finally:
            os.chmod(self.db.parent, 0o755)
            for f in files:
                os.chmod(f, 0o644)
        self.assertEqual(self.user_version(), 1000)

    def test_laptop_recovery(self):
        """The 2026-12-27 laptop: FreeBSD's pkg 2.10.0 replaced 5BSD's 2.9.4
        on a schema 1000 database; reinstalling 5BSD's pkg 2.9.4_1,1
        converts the database, and FreeBSD's pkg can read it afterwards,
        so no lock is needed to keep it readable."""
        self.install(self.old, self.inputs['PKG_SCHEMA_OLD_ARCHIVE'])
        self.install(self.old, self.inputs['PKG_SCHEMA_STOCK_ARCHIVE'])
        self.assertEqual(self.user_version(), 1000)
        installed = self.root / 'usr/local/sbin/pkg-static'
        self.assertEqual(self.pkg(str(installed), '-v', root=False).strip(),
                         '2.10.0')
        self.pkg(str(installed), 'lock', '-y', 'pkg', check=False)
        self.assertNotEqual(self.last.returncode, 0)
        self.assertIn('database version 1000 is newer than and incompatible',
                      self.last.stderr)
        # Recovery: 5BSD's pkg-static from the 5BSD archive.
        self.pkg(self.new, 'add', '-f', '-M',
                 self.inputs['PKG_SCHEMA_NEW_ARCHIVE'])
        self.assertEqual(self.pkg(str(installed), '-v', root=False).strip(),
                         '2.9.4')
        self.assert_stock_42()
        self.assertEqual(self.pkg(str(installed), 'query', '%v', 'pkg')
                         .strip(), '2.9.4_1,1')
        self.assertEqual(self.pkg(self.stock, 'query', '%v', 'pkg').strip(),
                         '2.9.4_1,1')


if __name__ == '__main__':
    unittest.main()
