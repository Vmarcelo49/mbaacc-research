import hashlib
import importlib.util
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import build_queue as QUEUE  # noqa: E402
import make_packets as PACKETS  # noqa: E402

SCRIPT = Path(__file__).resolve().parents[1] / 'tools' / 'make_packets.py'
BASE = 0x400000
SHA = 'a' * 64
TARGET = {'target_id': 'test', 'executable': {'image_base': '0x00400000', 'sha256': SHA}}


def function(offset, *, thunk=False, calls=()):
    return {
        'entry_va': BASE + offset, 'rva': offset,
        'name': ('thunk_' if thunk else '') + f'FUN_{BASE + offset:08x}',
        'is_thunk': thunk, 'section': '.text', 'body_bytes': 16,
        'body_ranges': [[BASE + offset, BASE + offset + 16]],
        'calls': list(calls),
        'thunk_targets': [{'va': BASE + 0x10, 'name': f'FUN_{BASE + 0x10:08x}',
                           'external': False}] if thunk else [],
    }


def inventory():
    return {
        'schema_version': 1, 'target_id': 'test', 'image_base': BASE,
        'executable_sha256': SHA, 'external_functions': [],
        'functions': [
            function(0x10),
            function(0x30, calls=[
                {'kind': 'internal', 'va': BASE + 0x10, 'name': 'FUN_00400010', 'sites': 2},
                {'kind': 'external', 'name': 'CreateFileA', 'sites': 1},
            ]),
            function(0x40),
            function(0x50, thunk=True),
        ],
    }


def reference(offset, source, path, line, kind='symbol', name=None):
    row = {'source': source, 'va': BASE + offset, 'path': path, 'line': line,
           'kind': kind, 'token': f'FUN_{BASE + offset:08x}', 'strength': 'strong',
           'confidence': 'generic', 'markers': []}
    if name is not None:
        row['proposed_name'] = name
        row['name_class'] = 'descriptive'
    return row


def source_report(source, files, refs, tree_mode='worktree', revision='b' * 40):
    return {'source': source, 'revision': revision, 'tree_mode': tree_mode,
            'files': files, 'references': refs}


class PacketFixture:
    def __init__(self, root: Path):
        self.root = root
        self.source = root / 'source'
        self.source.mkdir()
        self.remake_notes = self.source / 'notes.md'
        self.remake_notes.write_text(
            'first line about 0x400010\n'
            'context for the function\n'
            'FUN_00400010 is the first strong anchor\n'
            'context after the symbol\n',
            encoding='utf-8')
        self.legacy_notes = self.source / 'legacy.md'
        self.legacy_notes.write_text('mbaa_old_label at 0x400030\n', encoding='utf-8')
        remake_files = {'notes.md': self._meta(self.remake_notes, 'worktree')}
        legacy_files = {'legacy.md': self._meta(self.legacy_notes, 'commit')}
        reports = [
            source_report('remake', remake_files, [
                reference(0x10, 'remake', 'notes.md', 1, 'address'),
                reference(0x10, 'remake', 'notes.md', 3, 'symbol'),
                reference(0x30, 'remake', 'notes.md', 3, 'symbol'),
                reference(0x40, 'remake', 'notes.md', 1, 'address'),
            ]),
            source_report('legacy', legacy_files, [
                reference(0x30, 'legacy', 'legacy.md', 1, 'label', 'mbaa_old_label'),
            ], tree_mode='commit'),
        ]
        inv = inventory()
        self.inventory_raw = (QUEUE.canonical_json(inv)).encode('utf-8')
        self.queue = QUEUE.build_queue(inv, reports, TARGET)
        self.queue['inventory_sha256'] = hashlib.sha256(self.inventory_raw).hexdigest()
        self.queue['review_batches'] = QUEUE.review_batches(self.queue, 1)
        self.queue_raw = QUEUE.canonical_json(self.queue).encode('utf-8')
        (self.root / 'inventory.json').write_bytes(self.inventory_raw)
        (self.root / 'queue.json').write_bytes(self.queue_raw)
        (self.root / 'target.json').write_bytes(
            QUEUE.canonical_json(TARGET).encode('utf-8'))

    @staticmethod
    def _meta(path: Path, origin: str) -> dict:
        data = path.read_bytes()
        return {
            'sha256': hashlib.sha256(data).hexdigest(),
            'origin': origin,
            'content_blob_sha1': hashlib.sha1(data).hexdigest(),
            'index_blob_sha1': None if origin == 'commit' else hashlib.sha1(data).hexdigest(),
            'size_bytes': len(data),
            'line_count': len(data.decode('utf-8').splitlines()),
        }

    def limits(self, **changes):
        values = {'context_lines': 1, 'line_chars': 200, 'max_chars': 900,
                  'excerpts_per_entry': 3}
        values.update(changes)
        return values

    def context(self, **changes):
        limits = self.limits(**changes)
        inv, inv_raw = PACKETS.load_json(self.root / 'inventory.json')
        queue, queue_raw = PACKETS.load_json(self.root / 'queue.json')
        target, _ = PACKETS.load_json(self.root / 'target.json')
        return PACKETS.Context(inv, inv_raw, queue, queue_raw, target,
                               {'remake': self.source, 'legacy': self.source}, limits,
                               paths={'inventory': self.root / 'inventory.json',
                                      'queue': self.root / 'queue.json',
                                      'target': self.root / 'target.json'})

    def run_cli(self, output: Path, *extra):
        command = [sys.executable, str(SCRIPT),
                   '--inventory', str(self.root / 'inventory.json'),
                   '--queue', str(self.root / 'queue.json'),
                   '--target', str(self.root / 'target.json'),
                   '--remake', str(self.source), '--legacy', str(self.source),
                   '--output-dir', str(output), *map(str, extra)]
        return subprocess.run(command, capture_output=True, text=True)


class HistoricalPacketTest(unittest.TestCase):
    def test_packets_are_deterministic_and_anchored_to_queue(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fixture = PacketFixture(root)
            first, second = root / 'one', root / 'two'
            self.assertEqual(0, fixture.run_cli(first).returncode)
            self.assertEqual(0, fixture.run_cli(second).returncode)
            names = sorted(path.name for path in first.glob('historical-*.json'))
            self.assertEqual(['historical-address_hints-001.json',
                              'historical-remake-001.json', 'historical-remake-002.json'],
                             names)
            self.assertTrue((first / PACKETS.INDEX_NAME).exists())
            for name in names:
                self.assertEqual((first / name).read_bytes(), (second / name).read_bytes())
                packet = json.loads((first / name).read_text(encoding='utf-8'))
                self.assertEqual(f"historical-{packet['batch_id']}", packet['packet_id'])
                self.assertEqual(SHA, packet['executable_sha256'])
                self.assertEqual(hashlib.sha256(fixture.inventory_raw).hexdigest(),
                                 packet['inventory_sha256'])
                self.assertEqual(hashlib.sha256(fixture.queue_raw).hexdigest(),
                                 packet['queue_sha256'])
                without_digest = {k: v for k, v in packet.items() if k != 'packet_sha256'}
                self.assertEqual(packet['packet_sha256'], hashlib.sha256(
                    QUEUE.canonical_json(without_digest).encode('utf-8')).hexdigest())
                self.assertEqual(len(packet['entries']), len(packet['proposal_skeleton']['rows']))
                for row in packet['proposal_skeleton']['rows']:
                    self.assertEqual('unknown', row['origin'])
                    self.assertEqual('unknown', row['outcome'])
                    self.assertIsNone(row['category'])
                    self.assertIsNone(row['name'])
                    self.assertTrue(all(anchor['kind'] == 'history' for anchor in row['evidence']))
            index = json.loads((first / PACKETS.INDEX_NAME).read_text(encoding='utf-8'))
            self.assertEqual(3, index['summary']['historical'])
            self.assertEqual(3, len(index['packets']))
            self.assertTrue(all(row['path'].endswith('.json') for row in index['packets']))

    def test_batch_filter_and_determinism_of_set_id(self):
        with tempfile.TemporaryDirectory() as tmp:
            fixture = PacketFixture(Path(tmp))
            result = fixture.run_cli(Path(tmp) / 'out', '--batch-id', 'remake-001')
            self.assertEqual(0, result.returncode, result.stderr)
            summary = json.loads(result.stdout)
            self.assertEqual(['historical-remake-001'], summary['packets'])
            self.assertEqual(1, summary['historical_packets'])
            self.assertEqual(1, len(json.loads((Path(tmp) / 'out' / PACKETS.INDEX_NAME)
                                               .read_text())['packets']))
            bad = fixture.run_cli(Path(tmp) / 'bad', '--batch-id', 'missing-999')
            self.assertEqual(1, bad.returncode)
            self.assertIn('unknown batch', bad.stderr)

    def test_mismatched_inventory_digest_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            fixture = PacketFixture(Path(tmp))
            queue = dict(fixture.queue)
            queue['inventory_sha256'] = 'c' * 64
            (fixture.root / 'queue.json').write_bytes(QUEUE.canonical_json(queue).encode('utf-8'))
            with self.assertRaisesRegex(ValueError, 'inventory digest'):
                fixture.context()


class ExcerptTest(unittest.TestCase):
    def test_sha_verification_and_bounded_snippet(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / 'long.md'
            line = 'FUN_00400010 ' + 'X' * 900
            path.write_text('header\n' + line + '\nfooter\n', encoding='utf-8')
            meta = {'sha256': hashlib.sha256(path.read_bytes()).hexdigest(),
                    'origin': 'worktree', 'content_blob_sha1': 'x',
                    'index_blob_sha1': None}
            reader = PACKETS.ExcerptReader({'remake': root}, context_lines=1,
                                           line_chars=120, max_chars=200, per_entry=1)
            ref = {'source': 'remake', 'path': 'long.md', 'line': 2, 'token': 'FUN_00400010'}
            excerpt, status = reader.get(ref, meta)
            self.assertEqual('ok', status)
            self.assertLessEqual(excerpt['chars'], 200)
            self.assertLessEqual(excerpt['line_end'] - excerpt['line_start'] + 1, 3)
            self.assertTrue(excerpt['truncated'])
            self.assertIn('FUN_00400010', excerpt['text'])
            self.assertEqual(meta['sha256'], excerpt['verified_sha256'])
            self.assertFalse(excerpt['tracked_in_index'])

            path.write_text('tampered\n', encoding='utf-8')
            excerpt, status = reader.get(ref, meta)
            self.assertIsNone(excerpt)
            self.assertEqual('sha_mismatch', status)

            commit_meta = dict(meta, origin='commit')
            path.write_text('header\n' + line + '\nfooter\n', encoding='utf-8')
            excerpt, status = reader.get(ref, commit_meta)
            self.assertIsNone(excerpt)
            self.assertEqual('commit_source', status)

            ref = dict(ref, path='missing.md')
            excerpt, status = reader.get(ref, meta)
            self.assertIsNone(excerpt)
            self.assertEqual('unreadable', status)

    def test_fun_and_legacy_labels_are_selected_before_weak_addresses(self):
        def ref(path, line, token, name=None):
            row = {'source': 'remake', 'path': path, 'line': line, 'kind': 'address',
                   'token': token, 'strength': 'weak'}
            if name:
                row['proposed_name'] = name
                row['strength'] = 'strong'
            return row

        refs = [ref('a.md', 1, '0x400010'), ref('a.md', 2, '0x400010'),
                ref('a.md', 3, '0x400010'), ref('z.md', 4, 'FUN_00400010')]
        reader = PACKETS.ExcerptReader({}, context_lines=1, line_chars=200,
                                       max_chars=900, per_entry=1)
        self.assertEqual({3}, reader.choose(refs))
        refs[3]['token'] = '0x400010'
        refs[3]['proposed_name'] = 'mbaa_old_label'
        self.assertEqual({3}, reader.choose(refs))
        refs[2]['token'] = 'FUN_00400010'
        refs[2]['strength'] = 'strong'
        reader.per_entry = 2
        self.assertEqual({2, 3}, reader.choose(refs))


class DiscoveryPacketTest(unittest.TestCase):
    def test_discovery_uses_ledger_set_and_inventory_relations(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fixture = PacketFixture(root)
            db = root / 'ledger.sqlite3'
            connection = sqlite3.connect(db)
            connection.execute('CREATE TABLE items (entry_va INTEGER, phase TEXT)')
            connection.executemany('INSERT INTO items VALUES (?, ?)', [
                (BASE + 0x10, 'discovery'), (BASE + 0x30, 'discovery'),
                (BASE + 0xdead, 'discovery'), (BASE + 0x40, 'historical'),
            ])
            connection.commit()
            connection.close()
            export = root / 'export.json'
            export.write_text(json.dumps([{'entry_va': BASE + 0x50}]), encoding='utf-8')
            output = root / 'out'
            result = fixture.run_cli(output, '--discovery', '--ledger', db,
                                     '--ledger-export', export)
            self.assertEqual(0, result.returncode, result.stderr)
            packets = list(output.glob('discovery-*.json'))
            self.assertEqual(1, len(packets))
            packet = json.loads(packets[0].read_text(encoding='utf-8'))
            by_va = {row['entry_va']: row for row in packet['entries']}
            self.assertEqual({'0x00400010', '0x00400030', '0x00400050'}, set(by_va))
            self.assertEqual([f'0x{BASE + 0xdead:08x}'], packet['unresolved_vas'])
            self.assertTrue(by_va['0x00400010']['in_queue'])
            internal = [call for call in by_va['0x00400030']['calls']
                        if call['kind'] == 'internal']
            self.assertEqual(1, len(internal))
            self.assertEqual(2, internal[0]['sites'])
            self.assertEqual('0x00400010', internal[0]['va'])
            self.assertTrue(any(row['entry_va'] == '0x00400030'
                                for row in by_va['0x00400010']['callers']))
            self.assertTrue(by_va['0x00400050']['thunks']['is_thunk'])
            self.assertEqual(['0x00400010'], [target['va']
                             for target in by_va['0x00400050']['thunks']['targets']])
            self.assertTrue(any(row['entry_va'] == '0x00400050'
                                for row in by_va['0x00400010']['thunks']['callers']))
            self.assertIn('ledger-sqlite', packet['function_set']['kind'])
            self.assertEqual(3, packet['summary']['entries'])
            for row in packet['proposal_skeleton']['rows']:
                self.assertTrue(all(item['kind'] == 'static' for item in row['evidence']))
                self.assertTrue(all(0 <= item['va_start'] < item['va_end'] < 2 ** 32
                                    for item in row['evidence']))
                self.assertEqual('unknown', row['origin'])
            again = fixture.run_cli(root / 'again', '--discovery', '--ledger', db,
                                    '--ledger-export', export)
            self.assertEqual(0, again.returncode, again.stderr)
            other = list((root / 'again').glob('discovery-*.json'))[0]
            self.assertEqual(packet, json.loads(other.read_text(encoding='utf-8')))

    def test_empty_function_set_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            fixture = PacketFixture(Path(tmp))
            result = fixture.run_cli(Path(tmp) / 'out', '--discovery')
            self.assertEqual(1, result.returncode)
            self.assertIn('at least one function', result.stderr)


class CliSafetyTest(unittest.TestCase):
    def test_source_checkouts_are_only_read_and_bad_options_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            fixture = PacketFixture(Path(tmp))
            before = {p.name: p.read_bytes() for p in fixture.source.glob('*.md')}
            output = fixture.source / 'nested' / 'out'
            blocked = fixture.run_cli(output)
            self.assertEqual(1, blocked.returncode)
            self.assertIn('source checkout', blocked.stderr)
            self.assertFalse(output.exists())
            bad = fixture.run_cli(Path(tmp) / 'out', '--context-lines', '99')
            self.assertEqual(2, bad.returncode)
            self.assertIn('excerpt bounds', bad.stderr)
            ok = fixture.run_cli(Path(tmp) / 'out')
            self.assertEqual(0, ok.returncode, ok.stderr)
            self.assertEqual(before, {p.name: p.read_bytes()
                                      for p in fixture.source.glob('*.md')})

    def test_help_lists_packet_options(self):
        result = subprocess.run([sys.executable, str(SCRIPT), '--help'],
                                capture_output=True, text=True)
        self.assertEqual(0, result.returncode, result.stderr)
        for flag in ('--ledger-export', '--ledger', '--function-set', '--batch-id',
                     '--max-excerpt-chars'):
            self.assertIn(flag, result.stdout)


if __name__ == '__main__':
    unittest.main()
