"""Synthetic operand-index and xref-query tests (no game data)."""

from collections import defaultdict
import hashlib
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
from types import SimpleNamespace
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import xref_index as XI  # noqa: E402
import xref as XQ  # noqa: E402


class OperandClassificationTest(unittest.TestCase):
    def test_access_sizes_bases_and_absolute_addresses(self):
        cases = [
            ('mov BYTE PTR [esi+0x173],al', 'write', 1, 'esi', 0x173, None),
            ('add DWORD PTR [eax+ebx*4-0x10],ecx', 'rw', 4, 'eax', -0x10, None),
            ('cmp DWORD PTR ds:0x55d20b,0x0', 'read', 4, None, 0x55d20b, 0x55d20b),
            ('lea eax,[ebp+0x33c]', 'none', None, 'ebp', 0x33c, None),
            ('movups XMMWORD PTR [eax+0x2b8],xmm0', 'unknown', 16, 'eax', 0x2b8, None),
        ]
        for text, access, size, base, displacement, absolute in cases:
            with self.subTest(text=text):
                memory = XI.parse_instruction(0x401000, text, b'\x90')['memories'][0]
                self.assertEqual((access, size, base, displacement, absolute),
                                 (memory['access'], memory['size'], memory['base'],
                                  memory['displacement'], memory['absolute']))

    def test_rep_string_bases_and_direct_targets(self):
        stos = XI.parse_instruction(0x401000, 'rep stos DWORD PTR es:[edi],eax', b'\xf3\xab')
        self.assertEqual(('rep_stos', 'edi', None),
                         (stos['bulk_kind'], stos['bulk_write_base'], stos['bulk_read_base']))
        movs = XI.parse_instruction(0x401000, 'rep movs DWORD PTR es:[edi],DWORD PTR ds:[esi]', b'\xf3\xa5')
        self.assertEqual(('rep_movs', 'edi', 'esi'),
                         (movs['bulk_kind'], movs['bulk_write_base'], movs['bulk_read_base']))
        call = XI.parse_instruction(0x401000, 'call 0x4683e0', b'\xe8\0\0\0\0')
        self.assertEqual(('call', 0x4683E0), (call['direct_kind'], call['direct_target']))


class XrefQueryTest(unittest.TestCase):
    def setUp(self):
        self.conn = sqlite3.connect(':memory:')
        self.conn.row_factory = sqlite3.Row
        XI.create_schema(self.conn)
        self.entry, self.target = 0x401000, 0x402000
        self.inventory = {'target_id': 'synthetic', 'executable_sha256': 'a' * 64,
                          'image_base': 0x400000, 'functions': [{
                              'entry_va': self.entry, 'rva': 0x1000, 'name': 'FUN_00401000',
                              'section': '.text', 'body_ranges': [[self.entry, self.entry + 0x100]],
                              'calls': [], 'thunk_targets': []}]}
        self.conn.execute('INSERT INTO functions VALUES (?, ?, ?, ?, ?)',
                          (self.entry, 'FUN_00401000', '.text', '[[4198400,4198656]]', 0x100))
        self.conn.execute('INSERT INTO data_items VALUES (?, ?, ?, ?)', (0x5000, 0x5010, '.data', 'global_block'))
        instructions = [
            'mov BYTE PTR [esi+0x173],al',
            'cmp BYTE PTR [esi+0x173],0x1',
            'mov BYTE PTR [edi+0x173],bl',
            'lea eax,[esi+0x173]',
            'mov eax,DWORD PTR ds:0x5004',
            'call 0x402000',
            'rep stos DWORD PTR es:[edi],eax',
        ]
        for index, text in enumerate(instructions):
            insn = XI.parse_instruction(self.entry + index * 16, text, b'\x90')
            self.conn.execute('INSERT INTO instructions VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                              (insn['va'], self.entry, insn['mnemonic'], text, 1, b'\x90', '[]',
                               insn['direct_kind'], insn['direct_target'], insn['bulk_kind'],
                               insn['bulk_name'], insn['bulk_write_base'], insn['bulk_read_base']))
            for memory in insn['memories']:
                self.conn.execute('INSERT INTO operands VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                                  (insn['va'], memory['position'], memory['access'], memory['size'],
                                   memory['base'], memory['index'], memory['scale'],
                                   memory['displacement'], memory['absolute'], memory['expression'],
                                   memory['text'], memory['parse_error']))
            for immediate in insn['immediates']:
                self.conn.execute('INSERT INTO immediates VALUES (?, ?, ?)',
                                  (insn['va'], immediate['position'], immediate['value']))
        self.repo = SimpleNamespace(items={}, notes=defaultdict(list), names=defaultdict(list),
                                    target={'target_id': 'synthetic', 'executable_sha256': 'a' * 64,
                                            'image_base': 0x400000})
        self.pe = SimpleNamespace(section_of=lambda va: '.data' if 0x5000 <= va < 0x5010 else '.text')

    def tearDown(self):
        self.conn.close()

    def query(self, *argv):
        args = XQ.parser().parse_args(list(argv))
        return XQ.query_index(self.conn, args, self.repo, self.inventory, self.pe)

    def test_offset_access_base_size_and_function_filters(self):
        result = self.query('--writes-offset', '0x173', '--base', 'esi', '--size', '1')
        self.assertEqual((1, 1), (result['total_sites'], result['total_groups']))
        result = self.query('--reads-offset', '0x173')
        self.assertEqual(1, result['total_sites'])
        self.assertEqual(3, self.query('--offset', '0x173')['total_sites'])  # lea is excluded
        self.assertEqual(0, self.query('--writes-offset', '0x173', '--base', 'ebx')['total_sites'])
        with self.assertRaisesRegex(ValueError, 'not inside'):
            self.query('--writes-offset', '0x173', '--in-function', '0x403000')

    def test_global_inside_data_item_calls_immediates_and_bulk(self):
        result = self.query('--reads-global', '0x5008')
        self.assertEqual(1, result['total_sites'])
        self.assertEqual('global_block', result['functions'][0]['sites'][0]['data_item']['name'])
        self.assertEqual(1, self.query('--calls', '0x402000')['total_sites'])
        self.assertEqual(1, self.query('--imm', '1')['total_sites'])
        bulk = self.query('--bulk', '--base', 'edi')
        self.assertEqual(1, bulk['total_sites'])
        self.assertEqual('rep_stos', bulk['functions'][0]['sites'][0]['bulk_kind'])

    def test_inventory_reference_counts_must_match(self):
        target = {'reference_analysis': {'counts': {'internal_functions': 2}}}
        with self.assertRaisesRegex(ValueError, 'internal_functions'):
            XI.validate_inventory_counts({'counts': {'internal_functions': 1}}, target)

    def test_index_identity_mismatch_fails_closed(self):
        meta = {row['key']: row['value'] for row in self.conn.execute('SELECT key, value FROM meta')}
        meta.update(schema_version='1', decoder=XI.DECODER, target_id='synthetic',
                    executable_sha256='a' * 64, image_base=str(0x400000),
                    inventory_sha256='b' * 64, function_count='1')
        self.conn.executemany('INSERT OR REPLACE INTO meta VALUES (?, ?)', meta.items())
        with self.assertRaisesRegex(ValueError, 'inventory_sha256'):
            XQ.verify_index(self.conn, SimpleNamespace(sha256='a' * 64, image_base=0x400000),
                            self.inventory, 'c' * 64)


if __name__ == '__main__':
    unittest.main()
