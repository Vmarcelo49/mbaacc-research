"""Exercise research search against a synthetic, pinned snapshot."""

from contextlib import closing, redirect_stdout, redirect_stderr
import hashlib
import io
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import search_research as search  # noqa: E402


class ResearchSearchTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        self.db = root / 'snapshot with space.sqlite3'
        inv, queue = root / 'inventory.json', root / 'queue.json'
        self.paths = ['--inventory', str(inv), '--queue', str(queue), '--db', str(self.db)]
        a, b = 0x401000, 0x402000
        target = dict(target_id='test', executable_sha256='a' * 64, image_base=0x400000)

        def dump(path, obj):
            path.write_text(json.dumps(obj), encoding='utf-8')
            return hashlib.sha256(path.read_bytes()).hexdigest()

        inventory_sha256 = dump(inv, dict(target, external_functions=[], functions=[
            dict(entry_va=a, rva=0x1000, name='FUN_00401000', is_thunk=False,
                 body_ranges=[[a, a + 16]], thunk_targets=[], calls=[
                     dict(kind='internal', va=b, name='FUN_00402000', sites=1),
                     dict(kind='external', name='ReadFile', sites=2),
                 ]),
            dict(entry_va=b, rva=0x2000, name='FUN_00402000', is_thunk=True,
                 body_ranges=[[b, b + 8]], calls=[],
                 thunk_targets=[dict(va=10, name='PlaySoundA', external=True)]),
        ]))
        reference = dict(source='remake', path='notes/parser.md', line=16, token='FUN_00401000', va=a)
        queue_sha256 = dump(queue, dict(target, inventory_sha256=inventory_sha256, candidates=[
            dict(entry_va=a, historical_name_candidates=['mbaa_parse_character'], references=[reference]),
        ], non_entry_references=[
            dict(owner_entry_va=a, resolution='interior', references=[dict(reference, va=a + 2)]),
            dict(owner_entry_va=None, resolution='unresolved', references=[dict(reference, va=123)]),
        ]))
        with closing(sqlite3.connect(self.db)) as conn, conn:
            conn.executescript('''
                CREATE TABLE meta (key TEXT, value TEXT);
                CREATE TABLE items (entry_va INTEGER, phase TEXT, batch_id TEXT, status TEXT, consensus TEXT);
                CREATE TABLE submissions (submission_id TEXT, kind TEXT, verdict TEXT, reviewer TEXT,
                                          document TEXT, created_at INTEGER);
            ''')
            conn.execute('INSERT INTO meta VALUES (?, ?)', ('identity', json.dumps(dict(
                target, inventory_sha256=inventory_sha256, queue_sha256=queue_sha256))))
            conn.executemany('INSERT INTO items VALUES (?, ?, ?, ?, ?)', [
                (a, 'discovery', 'batch', 'accepted', '{"category":"assets"}'),
                (b, 'discovery', 'batch', 'pending', None),
            ])
            for idx, (kind, verdict, category, summary) in enumerate([
                ('proposal', 'accepted', 'assets', 'Parses character data.'),
                ('review', 'accepted', 'effects', 'Handles a particle request.'),
                ('review', 'rejected', 'effects', 'Searchable rejected claim.'),
            ]):
                row = dict(entry_va=a, category=category, name=None, outcome='lead', summary=summary,
                           limits='Moon format unclear.', evidence=[])
                conn.execute('INSERT INTO submissions VALUES (?, ?, ?, ?, ?, ?)', (
                    f'sub-{idx}', kind, verdict, f'w{idx}', json.dumps({'rows': [row]}), idx))

    def query(self, *args):
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(search.main([*self.paths, '--json', *args]), 0)
        return json.loads(out.getvalue())

    def test_combined_filters_keep_consensus_and_note_separate(self):
        result = self.query('--topic', 'effects', '--confirmed-topic', 'assets', '--text', 'PARTICLE',
                            '--external', 'ReadFile', '--source', 'remake', '--ref', 'parser.md')
        hit, = result['functions']
        self.assertEqual(hit['consensus']['category'], 'assets')
        self.assertEqual(hit['matched_notes'][0]['submission_id'], 'sub-1')
        self.assertEqual(hit['matched_external'], ['ReadFile'])
        self.assertEqual(len(hit['matched_references']), 2)
        self.assertEqual(self.query('--topic', 'effects', '--text', 'parses')['total'], 0)

    def test_regex_fields_rejected_and_names(self):
        self.assertEqual(self.query('--regex', '--text', 'particle|example')['total'], 1)
        self.assertEqual(self.query('--text', 'particle|example')['total'], 0)
        self.assertEqual(self.query('--text', 'moon')['total'], 0)
        self.assertEqual(self.query('--field', 'limits', '--text', 'moon')['total'], 1)
        self.assertEqual(self.query('--text', 'rejected')['total'], 0)
        self.assertEqual(self.query('--include-rejected', '--text', 'rejected')['total'], 1)
        self.assertEqual(self.query('--symbol', 'mbaa_parse')['total'], 1)

    def test_edges_interiors_and_unresolved(self):
        self.assertEqual(self.query('--to', '0x402000')['functions'][0]['entry_va'], 0x401000)
        hit, = self.query('--called-by', '0x401000', '--external', 'PlaySoundA', '--details')['functions']
        self.assertEqual(hit['callers'], [0x401000])
        self.assertEqual(hit['outgoing'][0]['relation'], 'thunk')
        hit, = self.query('--va', '0x401002', '--ref-va', '0x401002')['functions']
        self.assertEqual(hit['matched_references'][0]['resolution'], 'interior')
        self.assertEqual(self.query('--unresolved', '--ref-va', '123')['references'][0]['va'], 123)

    def test_exclude_text_and_consensus_ranking(self):
        self.assertEqual(0, self.query('--text', 'particle', '--exclude-text', 'particle')['total'])
        self.assertEqual(1, self.query('--text', 'particle', '--exclude-text', 'exception')['total'])
        with closing(sqlite3.connect(self.db)) as conn, conn:
            conn.execute('UPDATE items SET consensus = ? WHERE entry_va = ?',
                         (json.dumps({'category': 'effects'}), 0x402000))
            conn.execute('UPDATE items SET consensus = NULL WHERE entry_va = ?', (0x401000,))
            row = dict(entry_va=0x402000, category='effects', name=None, outcome='supported',
                       summary='Particle second hit.', limits='', evidence=[])
            conn.execute('INSERT INTO submissions VALUES (?, ?, ?, ?, ?, ?)',
                         ('sub-rank', 'review', 'accepted', 'w', json.dumps({'rows': [row]}), 99))
        hits = self.query('--text', 'particle')['functions']
        self.assertEqual([0x402000, 0x401000], [hit['entry_va'] for hit in hits])
        hits = self.query('--text', 'particle', '--rank', 'va')['functions']
        self.assertEqual([0x401000, 0x402000], [hit['entry_va'] for hit in hits])

    def test_unowned_va_reports_nearest_functions(self):
        result = self.query('--va', '0x403000')
        self.assertEqual([], result['functions'])
        hint = result['address_hint']
        self.assertEqual('not inside any inventory function (unanalyzed code or data)', hint['message'])
        self.assertEqual(0x402000, hint['nearest_preceding_function']['entry_va'])
        self.assertIsNone(hint['nearest_following_function'])

    def test_snapshot_mismatch_fails_closed(self):
        queue = Path(self.paths[3])
        queue.write_text(queue.read_text(encoding='utf-8') + '\n', encoding='utf-8')
        err = io.StringIO()
        with redirect_stderr(err):
            self.assertEqual(search.main(self.paths), 1)
        self.assertIn('ledger does not match', err.getvalue())
