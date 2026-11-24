"""Synthetic tests for tools/function_context.py (no game data)."""

import importlib.util
from pathlib import Path
import shutil
import struct
import sys
import unittest

TOOLS = Path(__file__).resolve().parents[1] / 'tools'
sys.path.insert(0, str(TOOLS))
spec = importlib.util.spec_from_file_location('function_context', TOOLS / 'function_context.py')
FC = importlib.util.module_from_spec(spec)
spec.loader.exec_module(FC)
SW = FC.SW


class FakePE:
    """Minimal stand-in exposing the PinnedPE surface used by Context."""

    def __init__(self, base, code):
        self.image_base, self.sha256, self.code, self.va = base, 'd' * 64, code, base + 0x1000

    def read_va(self, start, end):
        if not (self.va <= start < end <= self.va + len(self.code)):
            raise ValueError('outside')
        return self.code[start - self.va:end - self.va]

    def digest_va(self, start, end):
        import hashlib
        return hashlib.sha256(self.read_va(start, end)).hexdigest()


BASE = 0x400000
# f1: call f2; ret    f2: mov eax,1; ret
CODE = bytes([0xE8]) + struct.pack('<i', 0x10 - 5) + bytes([0xC3]) + b'\x90' * 10 + \
    bytes([0xB8, 1, 0, 0, 0, 0xC3])
F1, F2 = BASE + 0x1000, BASE + 0x1010
INVENTORY = {
    'executable_sha256': 'd' * 64, 'image_base': BASE, 'external_functions': [],
    'functions': [
        {'entry_va': F1, 'name': 'FUN_f1', 'is_thunk': False, 'body_ranges': [[F1, F1 + 6]],
         'calls': [{'kind': 'internal', 'va': F2}]},
        {'entry_va': F2, 'name': 'FUN_f2', 'is_thunk': False, 'body_ranges': [[F2, F2 + 6]],
         'calls': []},
    ],
}


@unittest.skipUnless(shutil.which('objdump'), 'objdump is required')
class ContextTest(unittest.TestCase):
    def setUp(self):
        self.context = FC.Context(FakePE(BASE, CODE), INVENTORY)

    def test_disassembly_names_call_targets_and_lists_relations(self):
        result = self.context.build(F1)
        self.assertEqual(['00401000: call 0x401010  ; FUN_f2', '00401005: ret'],
                         result['disassembly'])
        self.assertEqual([{'kind': 'static', 'va_start': F1, 'va_end': F1 + 6}],
                         result['allowed_static_evidence'])
        self.assertEqual([{'va': F1, 'name': 'FUN_f1'}], self.context.build(F2)['callers'])

    def test_budget_truncates_and_unknown_entry_is_refused(self):
        result = self.context.build(F1, max_chars=40)
        self.assertTrue(result['disassembly_truncated'])
        self.assertEqual(1, len(result['disassembly']))
        with self.assertRaises(ValueError):
            self.context.build(F1 + 1)

    def test_data_view_is_marked_not_citable(self):
        pe = FakePE(BASE, CODE)
        pe.read_data, pe.section_of = pe.read_va, lambda va: '.text'
        view = FC.data_view(pe, F2, F2 + 4)
        self.assertEqual(['000001b8'], view['dwords'])
        self.assertFalse(view['citable'])

    def test_owner_hint_for_interior_address(self):
        self.assertEqual(F1, self.context.owner_hint(F1 + 2)['inside_function'])

    def test_inventory_must_match_executable(self):
        with self.assertRaises(ValueError):
            FC.Context(FakePE(BASE, CODE), dict(INVENTORY, executable_sha256='e' * 64))


if __name__ == '__main__':
    unittest.main()
