#!/usr/bin/env python3
"""Source/ABI-shape checks only: does not compile C or open /dev/pf."""
import argparse
import ctypes as c
import pathlib
import re
import unittest

parser = argparse.ArgumentParser()
parser.add_argument('--source', type=pathlib.Path, default=pathlib.Path('/usr/src'))
parser.add_argument('--candidate', type=pathlib.Path)
args = parser.parse_args()


def read(name):
    if args.candidate:
        return (args.candidate / name).read_text()
    prefix = 'contrib/openbsd-pf/sys/net' if name in ('pfvar.h', 'pf_ioctl.c') else 'tests/sys/netpfil/pf/openbsd'
    return (args.source / prefix / name).read_text()


class Key(c.Structure):
    _fields_ = [('addr', c.c_uint32 * 2), ('port', c.c_uint16 * 2),
                ('rdomain', c.c_uint16), ('af', c.c_uint8), ('reserved', c.c_uint8)]


class Request(c.Structure):
    _fields_ = [('id', c.c_uint64), ('creatorid', c.c_uint32), ('version', c.c_uint32),
                ('flags', c.c_uint32), ('result', c.c_uint32), ('ticket', c.c_uint32),
                ('proto', c.c_uint8), ('direction', c.c_uint8), ('reserved0', c.c_uint16),
                ('key', Key * 2), ('ifname', c.c_char * 16), ('anchor', c.c_char * 1024),
                ('owner', c.c_char * 64), ('generation', c.c_char * 64),
                ('reserved', c.c_uint32 * 4)]


class Contract(unittest.TestCase):
    def test_fixed_layout_matches_header_declarations(self):
        # Compare actual declarations with the independently specified layout.
        text = read('pfvar.h')
        for name, model in [('pf_udp_cond_key', Key), ('pfioc_udp_cond', Request)]:
            body = re.search(r'struct ' + name + r'\s*\{(.*?)\};', text, re.S).group(1)
            body = re.sub(r'/\*.*?\*/', '', body, flags=re.S)
            fields = re.findall(r'(?:u_int(?:8|16|32|64)_t|uint(?:8|16|32|64)_t|char|struct pf_udp_cond_key)\s+(\w+)(?:\[(\d+)\])?\s*;', body)
            self.assertEqual([name for name, _ in fields], [name for name, _ in model._fields_])
            self.assertNotIn('*', body)
        self.assertEqual(c.sizeof(Key), 16)
        self.assertEqual(c.sizeof(Request), 1248)
        self.assertEqual([Request.key.offset, Request.anchor.offset, Request.reserved.offset], [32, 80, 1232])

    def test_command_number_unique(self):
        commands = re.findall(r"#define\s+(\w+)\s+_IO\w*\('D',\s*(\d+)", read('pfvar.h'))
        self.assertEqual([name for name, number in commands if number == '240'], ['DIOCUDPSTATECOND'])

    def test_write_and_securelevel_not_whitelisted(self):
        # New switch dispatch follows existing access checks; it must never
        # appear in either read-only/securelevel allowlist before dispatch.
        text = read('pf_ioctl.c')
        start = text.index('\npfioctl(')
        end = text.index('\tcase DIOCSTART:', start)
        self.assertNotIn('DIOCUDPSTATECOND', text[start:end])
        self.assertEqual(text.count('case DIOCUDPSTATECOND:'), 1)

    def test_exact_key_comparison_has_no_wildcard(self):
        text = read('pf_ioctl.c')
        body = text.split('pf_udp_cond_key_equal(', 1)[1].split('\n}', 1)[0]
        for member in ['af', 'rdomain', 'addr[0].addr32[0]', 'addr[1].addr32[0]', 'port[0]', 'port[1]']:
            self.assertIn('b->' + member + ' ==', body)
        self.assertIn('b->proto == IPPROTO_UDP', body)
        self.assertNotIn('memcmp', body)

    def test_test_helper_abi_assertions_and_no_mutation_fallback(self):
        text = read('udp_state_cond.c')
        self.assertIn('IOCPARM_LEN(DIOCUDPSTATECOND) == 1248', text)
        self.assertEqual(text.count('ioctl(fd, DIOCKILLSTATES,'), 1)
        self.assertIn('TEST ONLY, never fallback', text)
        self.assertNotIn('DIOCCLRSTATES', text)


    def test_transaction_fence_precedes_state_lock(self):
        text = read('pf_ioctl.c')
        body = text.split('pf_udp_state_cond(uint32_t unit,', 1)[1].split('\nint\npfioctl', 1)[0]
        for required in ['pf_find_trans(unit, q->ticket)',
                         'trans->pft_type != PF_TRANS_GETRULE',
                         'trans->pftgr_anchor != rs->anchor',
                         'trans->pftgr_version != rs->rules.active.version',
                         'alias->pft_ticket != q->ticket']:
            self.assertIn(required, body)
        self.assertIn('rw_assert_wrlock(&pfioctl_rw)', body)
        self.assertLess(body.index('pf_find_trans(unit, q->ticket)'), body.index('NET_LOCK()'))
        self.assertLess(body.index('alias->pft_ticket != q->ticket'), body.index('NET_LOCK()'))
        self.assertLess(body.index('PF_LOCK()'), body.index('trans->pftgr_anchor != rs->anchor'))
        self.assertNotIn('active.version != q->ticket', body)
        self.assertLess(body.index('trans->pftgr_version'), body.index('PF_STATE_ENTER_WRITE()'))
        self.assertIn('pf_udp_state_cond(minor(dev),', text)

    def test_helper_does_not_persist_live_authorization(self):
        text = read('udp_state_cond.c')
        capture = text.split('capture(int fd,', 1)[1].split('static void\nmatrix', 1)[0]
        self.assertIn('DIOCXEND, &rules.ticket', capture)
        self.assertIn('q.ticket = 0;', capture)
        self.assertIn('q->ticket != 0', text.split('read_request(', 1)[1].split('static void\npresent', 1)[0])
        self.assertIn('acquire_fence(fd, &q)', text)
        self.assertIn('release_fence(fd, &q)', text)
        self.assertIn('PF_ANCHOR_STACK_MAX * 8 + 1', text)
        self.assertIn('expect(other, q, PF_UDP_COND_STALE, 0)', text)
        self.assertIn('released rule transaction remained usable', text)

unittest.main(argv=['source-check'], verbosity=2)
