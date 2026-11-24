import importlib.util
from pathlib import Path
import subprocess
import sys
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / 'tools' / 'build_queue.py'
SPEC = importlib.util.spec_from_file_location('build_queue', SCRIPT)
QUEUE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(QUEUE)
BASE = 0x400000
SHA = 'a' * 64
TARGET = {'target_id': 'test', 'executable': {'image_base': '0x00400000', 'sha256': SHA}}


def function(offset, *ranges, is_thunk=False):
    return {'entry_va': BASE + offset, 'rva': offset, 'name': f'FUN_{BASE + offset:08x}',
            'is_thunk': is_thunk, 'body_ranges': [[BASE + lo, BASE + hi] for lo, hi in ranges]}


def inventory():
    return {'schema_version': 1, 'target_id': 'test', 'image_base': BASE,
            'executable_sha256': SHA, 'external_functions': [{}], 'functions': [
                function(0x10, (0x10, 0x14), (0x20, 0x25)), function(0x30, (0x30, 0x34)),
                function(0x40, (0x40, 0x44)), function(0x50, (0x50, 0x54), is_thunk=True)]}


def ref(offset, kind='symbol', line=1, name=None):
    row = {'va': BASE + offset, 'path': 'notes.md', 'line': line, 'kind': kind,
           'token': f'FUN_{BASE + offset:08x}'}
    if name is not None:
        row['proposed_name'] = name
    return row


def report(source, *references):
    return {'source': source, 'revision': 'a' * 40, 'tree_mode': 'commit',
            'files': {'notes.md': {'sha256': 'b' * 64, 'origin': 'commit'}},
            'references': list(references)}


class FunctionIndexTest(unittest.TestCase):
    def test_discontiguous_body_and_exclusive_bounds(self):
        index = QUEUE.FunctionIndex(inventory(), TARGET)
        for offset, result in [(0x10, ('entry', BASE + 0x10)), (0x14, ('unresolved', None)),
                               (0x20, ('interior', BASE + 0x10)), (0x24, ('interior', BASE + 0x10)),
                               (0x25, ('unresolved', None)), (0x50, ('entry', BASE + 0x50))]:
            with self.subTest(offset=offset):
                self.assertEqual(result, index.resolve(BASE + offset))

    def test_bad_pin_and_overlapping_ranges_are_rejected(self):
        invalid = inventory()
        invalid['executable_sha256'] = 'b' * 64
        with self.assertRaisesRegex(ValueError, 'pinned'):
            QUEUE.FunctionIndex(invalid, TARGET)
        invalid = inventory()
        invalid['functions'][0]['body_ranges'].append([BASE + 0x33, BASE + 0x36])
        with self.assertRaisesRegex(ValueError, 'overlapping'):
            QUEUE.FunctionIndex(invalid, TARGET)


class QueueTest(unittest.TestCase):
    def test_stage_priority_references_conflicts_and_non_entries(self):
        rem = report('remake', ref(0x30), ref(0x30), ref(0x10, 'address'), ref(0x50, 'address'),
                     ref(0x22, 'label', name='interior_example'), ref(0x25))
        leg = report('legacy', ref(0x30, 'label', name='historical_a'),
                     ref(0x30, 'label', 2, 'historical_b'), ref(0x10, 'label', 3, 'historical_c'),
                     ref(0x40))
        queue = QUEUE.build_queue(inventory(), [leg, rem], TARGET)
        candidates = queue['candidates']
        self.assertEqual([('remake', 0x30), ('legacy', 0x10), ('legacy', 0x40), ('address_hints', 0x50)],
                         [(candidate['stage'], candidate['rva']) for candidate in candidates])
        self.assertEqual(['remake', 'legacy'], candidates[0]['sources'])
        self.assertEqual(['historical_a', 'historical_b'], candidates[0]['historical_name_candidates'])
        self.assertEqual([BASE + 0x22], candidates[1]['interior_label_vas'])
        self.assertTrue(candidates[0]['multiple_historical_names'])
        self.assertEqual(3, len(candidates[0]['references']))
        self.assertTrue(candidates[-1]['is_thunk'])
        self.assertTrue(all(candidate['name_status'] == candidate['category_status'] == 'unreviewed'
                            for candidate in candidates))
        self.assertEqual([(0x22, 'interior', BASE + 0x10), (0x25, 'unresolved', None)],
                         [(row['va'] - BASE, row['resolution'], row['owner_entry_va'])
                          for row in queue['non_entry_references']])
        self.assertEqual(1, queue['summary']['both_sources_symbol_or_label_entries'])
        self.assertEqual(0, queue['summary']['accepted_names'])
        self.assertEqual(queue, QUEUE.build_queue(inventory(), [rem, leg], TARGET))
        self.assertEqual('b' * 64, queue['sources']['legacy']['files']['notes.md']['sha256'])

    def test_review_batches_are_disjoint_and_do_not_mix_stages(self):
        queue = QUEUE.build_queue(inventory(), [report('remake', ref(0x10), ref(0x30)),
                           report('legacy', ref(0x30), ref(0x40), ref(0x50, 'address'))], TARGET)
        batches = QUEUE.review_batches(queue, 1)
        self.assertEqual(['remake-001', 'remake-002', 'legacy-001', 'address_hints-001'],
                         [batch['batch_id'] for batch in batches])
        self.assertEqual(len(queue['candidates']), len({e['entry_va'] for b in batches for e in b['entries']}))
        with self.assertRaisesRegex(ValueError, 'positive'):
            QUEUE.review_batches(queue, 0)

    def test_bad_reference_provenance(self):
        entry = ref(0x10)
        entry['path'] = 'missing.md'
        with self.assertRaisesRegex(ValueError, 'invalid reference'):
            QUEUE.build_queue(inventory(), [report('remake', entry)], TARGET)
        source = report('remake')
        source['files']['notes.md']['sha256'] = 'not-a-hash'
        with self.assertRaisesRegex(ValueError, 'invalid file provenance'):
            QUEUE.build_queue(inventory(), [source], TARGET)

    def test_unrecognized_or_misleading_reference_kind(self):
        for entry in (ref(0x10, 'Address'), ref(0x10, 'address', name='historical')):
            with self.subTest(entry=entry), self.assertRaisesRegex(ValueError, 'invalid reference'):
                QUEUE.build_queue(inventory(), [report('remake', entry)], TARGET)

    def test_cli_validates_arguments_before_reading_inputs(self):
        result = subprocess.run([sys.executable, str(SCRIPT), '--help'], capture_output=True, text=True)
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn('--remake-rev', result.stdout)
        result = subprocess.run([sys.executable, str(SCRIPT), '--remake-rev', 'HEAD'],
                                capture_output=True, text=True)
        self.assertEqual(2, result.returncode)
        self.assertIn('at least one', result.stderr)

    def test_reports_inventory_count_mismatch(self):
        target = dict(TARGET, reference_analysis={'counts': {'internal_functions': 5,
                      'external_functions': 1, 'internal_thunks': 1, 'total_functions': 6}})
        with self.assertRaisesRegex(ValueError, 'inventory counts differ'):
            QUEUE.build_queue(inventory(), [], target)


if __name__ == '__main__':
    unittest.main()
