#!/usr/bin/env python3
"""Offline fixture control tests; fake sockets only, never opens PF or a network."""
import contextlib
import io
import os
import pathlib
import runpy
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

FIXTURE = pathlib.Path(__file__).with_name('udp_state_cond_fixture.py')


class FixtureTests(unittest.TestCase):
    def execute(self, directory, failure=None):
        records = []
        clock = [0.0]

        class Socket:
            def __init__(self, *args):
                pass
            def __enter__(self):
                return self
            def __exit__(self, *args):
                pass
            def bind(self, peer):
                self.bound = peer
            def settimeout(self, seconds):
                self.timeout = seconds
            def sendto(self, token, peer):
                self.token, self.peer = token, peer
                records.append((self.bound, token, peer, self.timeout))
            def recvfrom(self, count):
                if failure == 'timeout':
                    raise TimeoutError('injected timeout')
                return self.token, ('192.0.2.2', 5353) if failure == 'peer' else self.peer

        def sleep(seconds):
            clock[0] += 1000 if failure == 'lifetime' else seconds

        ready, done = directory / 'ready', directory / 'done'
        fake_socket = types.SimpleNamespace(socket=Socket, AF_INET=2, SOCK_DGRAM=2)
        fake_time = types.SimpleNamespace(monotonic=lambda: clock[0], sleep=sleep)
        with patch.dict(sys.modules, socket=fake_socket, time=fake_time), \
             patch.object(sys, 'argv', [str(FIXTURE), 'churn', str(ready), str(done)]), \
             patch.dict(os.environ, PF_UDP_FIXTURE_LIFETIME='900'), \
             contextlib.redirect_stdout(io.StringIO()):
            try:
                runpy.run_path(str(FIXTURE), run_name='__main__')
            except SystemExit as exc:
                outcome = exc.code
            except (RuntimeError, TimeoutError) as exc:
                outcome = str(exc)
        return records, outcome, ready, done

    def test_success_requires_all_64_unique_source_tuples(self):
        with tempfile.TemporaryDirectory() as temp:
            records, result, ready, done = self.execute(pathlib.Path(temp))
            self.assertEqual(result, 0)
            self.assertTrue(ready.exists())
            self.assertEqual(done.read_text(), '64')
            self.assertEqual([r[0][1] for r in records], list(range(43000, 43064)))
            self.assertTrue(all(r[2] == ('192.0.2.100', 5353) for r in records))

    def test_wrong_peer_does_not_publish_completion(self):
        with tempfile.TemporaryDirectory() as temp:
            records, result, ready, done = self.execute(pathlib.Path(temp), 'peer')
            self.assertIn('source mismatch', result)
            self.assertFalse(ready.exists())
            self.assertFalse(done.exists())

    def test_timeout_does_not_publish_completion(self):
        with tempfile.TemporaryDirectory() as temp:
            _, result, ready, done = self.execute(pathlib.Path(temp), 'timeout')
            self.assertEqual(result, 'injected timeout')
            self.assertFalse(ready.exists())
            self.assertFalse(done.exists())

    def test_lifetime_expiration_is_distinct_failure(self):
        with tempfile.TemporaryDirectory() as temp:
            records, result, ready, done = self.execute(pathlib.Path(temp), 'lifetime')
            self.assertEqual(result, 'creation fixture lifetime exhausted')
            self.assertEqual(len(records), 1)
            self.assertTrue(ready.exists())
            self.assertFalse(done.exists())


if __name__ == '__main__':
    unittest.main(verbosity=2)
