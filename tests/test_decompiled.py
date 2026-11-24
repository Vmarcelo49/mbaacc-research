"""Synthetic tests for decompilation-cache identity and lookup refusal."""

import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import decompiled as DC  # noqa: E402


class DecompiledLookupTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.files = self.root / 'files'
        self.files.mkdir()
        self.entry = 0x401000
        self.sha = 'a' * 64
        self.inventory_hash = 'b' * 64
        self.target = {'target_id': 'synthetic',
                       'executable': {'sha256': self.sha, 'image_base': '0x400000'},
                       'reference_analysis': {'version': '12.2'}}
        self.inventory = {'functions': [{'entry_va': self.entry, 'rva': 0x1000,
                                        'name': 'FUN_00401000',
                                        'body_ranges': [[self.entry, self.entry + 4]]}]}
        self.c = ('// Ghidra decompiler HYPOTHESIS; not static evidence.\n'
                  f'// executable_sha256={self.sha}\n'
                  f'// inventory_sha256={self.inventory_hash}\n'
                  '// function_entry=0x00401000\n'
                  '// function_body=4198400:4198404\n\nint f(void) { return 1; }\n')
        (self.files / '00401000.c').write_text(self.c, encoding='utf-8')
        self.row = {'entry_va': self.entry, 'body_ranges': '4198400:4198404',
                    'file': '00401000.c', 'status': 'ok',
                    'sha256': hashlib.sha256(self.c.encode()).hexdigest()}
        self.manifest = {'schema_version': 1, 'target_id': 'synthetic',
                         'executable_sha256': self.sha, 'image_base': 0x400000,
                         'inventory_sha256': self.inventory_hash, 'ghidra_version': '12.2',
                         'exporter_version': 1, 'function_count': 1, 'decompiled_count': 1,
                         'functions': [self.row]}

    def test_verified_lookup_marks_hypothesis_not_evidence(self):
        DC.verify_manifest_identity(self.manifest, self.target, self.inventory, self.inventory_hash)
        metadata, c = DC.lookup(self.manifest, self.inventory['functions'][0], self.files,
                                self.target, self.inventory_hash)
        self.assertTrue(metadata['hypothesis'])
        self.assertFalse(metadata['evidence'])
        self.assertIn('int f(void)', c)

    def test_identity_mismatch_is_refused(self):
        self.manifest['executable_sha256'] = 'c' * 64
        with self.assertRaisesRegex(ValueError, 'identity mismatch'):
            DC.verify_manifest_identity(self.manifest, self.target, self.inventory, self.inventory_hash)

    def test_body_and_file_hash_mismatches_are_refused(self):
        self.row['body_ranges'] = '4198400:4198408'
        with self.assertRaisesRegex(ValueError, 'body mismatch'):
            DC.lookup(self.manifest, self.inventory['functions'][0], self.files,
                      self.target, self.inventory_hash)
        self.row['body_ranges'] = '4198400:4198404'
        self.row['sha256'] = 'd' * 64
        with self.assertRaisesRegex(ValueError, 'hash mismatch'):
            DC.lookup(self.manifest, self.inventory['functions'][0], self.files,
                      self.target, self.inventory_hash)

    def test_outside_function_has_nearest_boundary_hint(self):
        self.assertIsNone(DC.owner(self.inventory, self.entry + 4))
        hint = DC.nearest(self.inventory, self.entry + 8)
        self.assertEqual(self.entry, hint['nearest_preceding_function']['entry_va'])
        self.assertEqual(4, hint['nearest_preceding_function']['distance'])


if __name__ == '__main__':
    unittest.main()
