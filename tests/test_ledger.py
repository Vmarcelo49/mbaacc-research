"""Synthetic tests for tools/ledger.py.

Only synthetic inventory and queue data are used; databases live in temporary
directories under local-data/ because the ledger refuses any other location.
"""

import hashlib
import importlib.util
import io
import json
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / 'tools'


def load(name):
    spec = importlib.util.spec_from_file_location(name, TOOLS / f'{name}.py')
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


L = load('ledger')

BASE = 0x400000
SHA = 'c' * 64
TARGET = {'target_id': 'synthetic', 'executable': {'image_base': '0x00400000', 'sha256': SHA}}
# Six functions: two per historical phase would be too many; use one remake,
# one legacy, one address hint and three discovery entries.
OFFSETS = (0x100, 0x200, 0x300, 0x400, 0x500, 0x600)
REMAKE, LEGACY, HINT, D1, D2, D3 = (BASE + offset for offset in OFFSETS)


class Clock:
    def __init__(self, now=1000.0):
        self.now = now

    def __call__(self):
        return self.now


def row(va, *, evidence=None, category=None, name=None, origin='unknown', outcome='unknown'):
    return {'entry_va': va, 'category': category, 'name': name, 'origin': origin,
            'outcome': outcome, 'summary': 'synthetic summary', 'limits': 'synthetic',
            'evidence': evidence or [{'kind': 'static', 'va_start': va, 'va_end': va + 0x10}]}


def doc(batch_id, rows, kind=None, reviewer=None):
    value = {'batch_id': batch_id, 'rows': rows}
    if kind:
        value.update(schema_version=1, kind=kind)
    if reviewer:
        value['reviewer'] = reviewer
    return value


class LedgerCase(unittest.TestCase):
    def setUp(self):
        L.LOCAL_DATA.mkdir(exist_ok=True)
        self.temp = tempfile.TemporaryDirectory(dir=L.LOCAL_DATA)
        self.addCleanup(self.temp.cleanup)
        self.dir = Path(self.temp.name)
        self.inventory_path = self.dir / 'inventory.json'
        self.inventory_path.write_text(json.dumps({
            'schema_version': 1, 'target_id': 'synthetic', 'executable_sha256': SHA,
            'image_base': BASE, 'external_functions': [],
            'functions': [{
                'entry_va': BASE + offset, 'rva': offset, 'name': f'FUN_{BASE + offset:08x}',
                'is_thunk': False, 'body_ranges': [[BASE + offset, BASE + offset + 0x40]],
                'calls': ([{'kind': 'internal', 'va': D2, 'name': 'FUN_x'}]
                          if offset == 0x400 else []),
            } for offset in OFFSETS],
        }, sort_keys=True), encoding='utf-8')
        inventory_sha = hashlib.sha256(self.inventory_path.read_bytes()).hexdigest()

        def candidate(va, stage, source):
            return {'entry_va': va, 'stage': stage, 'historical_name_candidates': [],
                    'references': [{'source': source, 'path': 'notes.md', 'line': 7}]}
        self.queue_path = self.dir / 'queue.json'
        self.queue_path.write_text(json.dumps({
            'schema_version': 1, 'target_id': 'synthetic', 'executable_sha256': SHA,
            'inventory_sha256': inventory_sha, 'image_base': BASE,
            'review_order': ['remake', 'legacy', 'address_hints'],
            'candidates': [candidate(REMAKE, 'remake', 'remake'),
                           candidate(LEGACY, 'legacy', 'legacy'),
                           candidate(HINT, 'address_hints', 'remake')],
            'review_batches': [
                {'batch_id': 'remake-001', 'stage': 'remake', 'entries': [{'entry_va': REMAKE}]},
                {'batch_id': 'legacy-001', 'stage': 'legacy', 'entries': [{'entry_va': LEGACY}]},
                {'batch_id': 'address_hints-001', 'stage': 'address_hints',
                 'entries': [{'entry_va': f'0x{HINT:08x}'}]},
            ],
        }), encoding='utf-8')
        self.clock = Clock()

    def make(self, name='main.sqlite3', **kwargs):
        ledger = L.Ledger(self.dir / name, clock=self.clock, target=TARGET)
        return ledger

    def production(self, **kwargs):
        ledger = self.make()
        ledger.init(self.queue_path, inventory_path=self.inventory_path, **kwargs)
        return ledger

    def pilot(self, vas=None, **kwargs):
        ledger = self.make('pilot.sqlite3')
        ledger.init(None, inventory_path=self.inventory_path, discovery_only=True,
                    discovery_vas=vas, **kwargs)
        return ledger

    def triage_all(self, ledger):
        for batch, va, source in (('remake-001', REMAKE, 'remake'), ('legacy-001', LEGACY, 'legacy'),
                                  ('address_hints-001', HINT, 'remake')):
            ledger.triage_batch(doc(batch, [row(va, evidence=[
                {'kind': 'history', 'source': source, 'path': 'notes.md', 'line': 7}])]),
                actor='lead', reviewer='historian')

    def item(self, ledger, item_id):
        with sqlite3.connect(str(ledger.db_path)) as conn:
            conn.row_factory = sqlite3.Row
            return dict(conn.execute('SELECT * FROM items WHERE item_id = ?', (item_id,)).fetchone())

    def proposal(self, ledger, worker, claim, **decision):
        return ledger.submit(doc(claim['batch_id'], [row(claim['entry_va'], **decision)],
                                 kind='proposal'),
                             worker=worker, item_id=claim['item_id'], token=claim['token'])


class InitTest(LedgerCase):
    def test_production_counts_and_idempotency(self):
        ledger = self.production()
        again = ledger.init(self.queue_path, inventory_path=self.inventory_path)
        self.assertTrue(again['reused'])
        self.assertEqual({'pending': 1}, again['items']['remake'])
        self.assertEqual({'pending': 3}, again['items']['discovery'])
        with self.assertRaisesRegex(L.LedgerError, 'different inputs'):
            ledger.init(self.queue_path, inventory_path=self.inventory_path, max_attempts=5)

    def test_discovery_batch_ids_match_packet_identity(self):
        ledger = self.production()
        batches = ledger.batches()['batches']
        self.assertEqual(1, len(batches))
        self.assertEqual([D1, D2, D3], batches[0]['entry_vas'])
        self.assertEqual(L.discovery_batch_id([D3, D1, D2]), batches[0]['batch_id'])

    def test_relations_record_callers(self):
        ledger = self.production()
        self.assertEqual([D1], json.loads(self.item(ledger, f'disc-{D2:08x}')['callers']))

    def test_pilot_rules(self):
        with self.assertRaisesRegex(L.LedgerError, 'pilot'):
            self.make().init(None, inventory_path=self.inventory_path, discovery_only=True)
        ledger = self.pilot([D2])
        self.assertEqual({'pending': 1}, ledger.status()['phases']['discovery'])
        with self.assertRaisesRegex(L.LedgerError, 'historical phases are disabled'):
            ledger.claim('w1', 'remake')
        with self.assertRaisesRegex(L.LedgerError, 'inventory entry'):
            self.make('pilot-2.sqlite3').init(None, inventory_path=self.inventory_path,
                                               discovery_only=True, discovery_vas=[D2 + 4])

    def test_claim_cap_has_a_hard_ceiling_and_can_change(self):
        with self.assertRaisesRegex(L.LedgerError, 'max active claims'):
            self.production(max_active_claims=65)
        ledger = self.production(max_active_claims=1)
        self.triage_all(ledger)
        ledger.claim('w1', 'discovery')
        with self.assertRaisesRegex(L.LedgerError, 'cap reached'):
            ledger.claim('w2', 'discovery')
        self.assertEqual(1, ledger.set_cap(2, actor='lead')['previous'])
        self.assertEqual(1, len(ledger.claim('w2', 'discovery')['claims']))
        self.assertEqual(2, ledger.status()['max_active_claims'])

    def test_release_worker_returns_live_claims(self):
        ledger = self.production()
        self.triage_all(ledger)
        claims = ledger.claim('gone', 'discovery', count=2)['claims']
        result = ledger.release_worker('gone', actor='lead')
        self.assertEqual([c['item_id'] for c in claims],
                         [r['item_id'] for r in result['released']])
        self.assertEqual(('pending', 1), (self.item(ledger, claims[0]['item_id'])['status'],
                                          self.item(ledger, claims[0]['item_id'])['attempts']))
        with self.assertRaisesRegex(L.LedgerError, 'stale'):
            self.proposal(ledger, 'gone', claims[0])

    def test_db_must_live_under_local_data(self):
        with tempfile.TemporaryDirectory() as outside, redirect_stderr(io.StringIO()):
            code = L.main(['--db', str(Path(outside) / 'x.sqlite3'), 'status'])
        self.assertEqual(1, code)


class BarrierAndTriageTest(LedgerCase):
    def test_barrier_opens_only_after_every_earlier_phase_closes(self):
        ledger = self.production()
        with self.assertRaisesRegex(L.LedgerError, 'waits for earlier phases'):
            ledger.claim('w1', 'discovery')
        with self.assertRaisesRegex(L.LedgerError, 'waits for earlier phases'):
            ledger.claim('w1', 'legacy')
        self.triage_all(ledger)
        self.assertTrue(ledger.status()['claimable']['discovery'])
        self.assertEqual(3, len(ledger.claim('w1', 'discovery', count=5)['claims']))

    def test_triage_is_idempotent_and_refuses_other_documents(self):
        ledger = self.production()
        document = doc('remake-001', [row(REMAKE)])
        self.assertFalse(ledger.triage_batch(document, actor='lead')['reused'])
        self.assertTrue(ledger.triage_batch(document, actor='lead')['reused'])
        changed = doc('remake-001', [row(REMAKE, outcome='lead')])
        with self.assertRaisesRegex(L.LedgerError, 'different document'):
            ledger.triage_batch(changed, actor='lead')

    def test_triage_requires_exact_coverage_and_queued_history(self):
        ledger = self.production()
        with self.assertRaisesRegex(L.LedgerError, 'cover the batch'):
            ledger.triage_batch(doc('remake-001', [row(REMAKE), row(LEGACY)]), actor='lead')
        bad = doc('remake-001', [row(REMAKE, evidence=[
            {'kind': 'history', 'source': 'remake', 'path': 'other.md', 'line': 1}])])
        with self.assertRaisesRegex(L.LedgerError, 'not queued'):
            ledger.triage_batch(bad, actor='lead')
        self.triage_all(ledger)
        batch = ledger.batches()['batches'][0]['batch_id']
        with self.assertRaisesRegex(L.LedgerError, 'only historical'):
            ledger.triage_batch(doc(batch, [row(D1), row(D2), row(D3)]), actor='lead')

    def test_static_range_must_stay_inside_one_body(self):
        ledger = self.production()
        crossing = doc('remake-001', [row(REMAKE, evidence=[
            {'kind': 'static', 'va_start': REMAKE + 0x30, 'va_end': REMAKE + 0x50}])])
        with self.assertRaisesRegex(L.LedgerError, 'inside one body'):
            ledger.triage_batch(crossing, actor='lead')


class ClaimFencingTest(LedgerCase):
    def setUp(self):
        super().setUp()
        self.ledger = self.pilot([D1, D2, D3], max_attempts=2, max_active_claims=2)

    def test_claim_cap_is_enforced(self):
        self.assertEqual(2, len(self.ledger.claim('w1', 'discovery', count=3)['claims']))
        with self.assertRaisesRegex(L.LedgerError, 'cap reached'):
            self.ledger.claim('w2', 'discovery')

    def test_tokens_are_monotonic_and_stale_answers_are_refused(self):
        first = self.ledger.claim('w1', 'discovery', lease_seconds=60)['claims'][0]
        self.clock.now += 61
        second = self.ledger.claim('w2', 'discovery', count=2)['claims']
        reclaimed = next(c for c in second if c['item_id'] == first['item_id'])
        self.assertGreater(reclaimed['token'], first['token'])
        self.assertEqual(1, reclaimed['attempts'])
        with self.assertRaisesRegex(L.LedgerError, 'stale'):
            self.proposal(self.ledger, 'w1', first)
        with self.assertRaisesRegex(L.LedgerError, 'worker mismatch'):
            self.proposal(self.ledger, 'w1', dict(reclaimed))
        self.assertEqual('proposed', self.proposal(self.ledger, 'w2', reclaimed)['status'])

    def test_renew_extends_and_fail_counts_attempts_until_blocked(self):
        claim = self.ledger.claim('w1', 'discovery', lease_seconds=60)['claims'][0]
        self.clock.now += 50
        self.ledger.renew('w1', claim['item_id'], claim['token'], lease_seconds=60)
        self.clock.now += 50
        self.assertEqual('pending', self.ledger.fail('w1', claim['item_id'], claim['token'],
                                                     reason='boom')['status'])
        again = self.ledger.claim('w1', 'discovery')['claims'][0]
        self.assertEqual(claim['item_id'], again['item_id'])
        result = self.ledger.fail('w1', again['item_id'], again['token'], reason='boom')
        self.assertEqual(('blocked', 2), (result['status'], result['attempts']))
        attention = self.ledger.status()['needs_attention']
        self.assertEqual([(claim['item_id'], 'boom')],
                         [(i['item_id'], i['last_error']) for i in attention])

    def test_submission_is_validated_against_the_claim(self):
        claim = self.ledger.claim('w1', 'discovery')['claims'][0]
        wrong_batch = doc('discovery-00000000', [row(claim['entry_va'])], kind='proposal')
        with self.assertRaisesRegex(L.LedgerError, 'batch does not match'):
            self.ledger.submit(wrong_batch, worker='w1', item_id=claim['item_id'],
                               token=claim['token'])
        other = doc(claim['batch_id'], [row(D3)], kind='proposal')
        with self.assertRaisesRegex(L.LedgerError, 'does not match item'):
            self.ledger.submit(other, worker='w1', item_id=claim['item_id'], token=claim['token'])
        foreign = doc(claim['batch_id'], [row(claim['entry_va'])], kind='proposal', reviewer='w9')
        with self.assertRaisesRegex(L.LedgerError, 'reviewer must be the worker'):
            self.ledger.submit(foreign, worker='w1', item_id=claim['item_id'],
                               token=claim['token'])
        # Failed validation leaves the claim live.
        self.assertEqual('claimed', self.item(self.ledger, claim['item_id'])['status'])


class ReviewAndReconcileTest(LedgerCase):
    def setUp(self):
        super().setUp()
        self.ledger = self.pilot([D1, D2])

    def propose_all(self, worker='author', **decision):
        claims = self.ledger.claim(worker, 'discovery', count=2)['claims']
        for claim in claims:
            self.proposal(self.ledger, worker, claim, **decision)
        return claims

    def review(self, worker, claim, **decision):
        return self.ledger.submit(doc(claim['batch_id'], [row(claim['entry_va'], **decision)],
                                      kind='review'),
                                  worker=worker, item_id=claim['item_id'], token=claim['token'])

    def test_author_cannot_review_own_proposal(self):
        self.propose_all()
        self.assertEqual([], self.ledger.claim('author', 'discovery', review=True)['claims'])
        claims = self.ledger.claim('second', 'discovery', count=2, review=True)['claims']
        self.assertEqual('review', claims[0]['role'])
        self.assertEqual(2, len(claims))

    def test_review_kind_must_match_role(self):
        self.propose_all()
        claim = self.ledger.claim('second', 'discovery', review=True)['claims'][0]
        with self.assertRaisesRegex(L.LedgerError, 'stale claim'):
            self.proposal(self.ledger, 'second', claim)

    def test_reconcile_compares_decisions_only(self):
        self.propose_all(category='rng', name='mbaa_rng_draw', origin='game', outcome='supported')
        first, second = self.ledger.claim('second', 'discovery', count=2, review=True)['claims']
        self.review('second', first, category='rng', name='mbaa_rng_draw', origin='game',
                    outcome='supported')
        self.review('second', second, category='rng', name='mbaa_other', origin='game',
                    outcome='supported')
        with self.assertRaisesRegex(L.LedgerError, 'differ from both reviewers'):
            self.ledger.reconcile(actor='author')
        result = self.ledger.reconcile(actor='lead')
        self.assertEqual((1, 1), (result['accepted'], result['contested']))
        self.assertEqual('accepted', self.item(self.ledger, first['item_id'])['status'])
        contested = self.item(self.ledger, second['item_id'])
        self.assertEqual(('contested', 'decision mismatch: name'),
                         (contested['status'], contested['last_error']))

        exported = self.ledger.export_accepted(first['batch_id'], self.dir / 'export')
        self.assertEqual(1, exported['entries'])
        self.assertEqual({'proposal': ['author'], 'review': ['second']}, exported['reviewers'])
        proposal = json.loads(Path(exported['files']['proposal']).read_text())
        self.assertEqual([first['entry_va']], [r['entry_va'] for r in proposal['rows']])
        with self.assertRaisesRegex(L.LedgerError, 'inside'):
            self.ledger.export_accepted(first['batch_id'], Path(tempfile.gettempdir()) / 'x')

    def test_null_and_unknown_category_are_the_same_conclusion(self):
        self.propose_all(category=None)
        for claim in self.ledger.claim('second', 'discovery', count=2, review=True)['claims']:
            self.review('second', claim, category='unknown')
        self.assertEqual(2, self.ledger.reconcile(actor='lead')['accepted'])

    def test_consensus_keeps_the_weaker_common_claim(self):
        first = {'category': 'assets', 'name': 'mbaa_x', 'origin': 'game', 'outcome': 'supported'}
        agreed, conflicts = L.consensus(first, dict(first, name=None, outcome='lead'))
        self.assertEqual(([], {'category': 'assets', 'name': None, 'origin': 'game',
                               'outcome': 'lead'}), (conflicts, agreed))
        agreed, conflicts = L.consensus(first, dict(first, category=None, origin='unknown'))
        self.assertEqual(([], None, 'unknown'), (conflicts, agreed['category'], agreed['origin']))
        self.assertEqual(['category'], L.consensus(first, dict(first, category='ui'))[1])
        self.assertEqual(['origin'], L.consensus(first, dict(first, origin='library'))[1])
        self.assertEqual(['outcome'], L.consensus(first, dict(first, outcome='unknown'))[1])
        agreed, _ = L.consensus(dict(first, outcome='lead'), dict(first, outcome='unknown'))
        self.assertEqual((None, 'unknown'), (agreed['name'], agreed['outcome']))

    def test_recheck_disputed_applies_consensus(self):
        self.propose_all(category='ui', outcome='lead')
        for claim in self.ledger.claim('second', 'discovery', count=2, review=True)['claims']:
            self.review('second', claim, category=None, outcome='lead')
        with sqlite3.connect(str(self.ledger.db_path)) as conn:
            conn.execute("UPDATE items SET status = 'disputed', "
                         "last_error = 'decision mismatch: category' WHERE status = 'reviewed'")
        self.assertEqual(0, self.ledger.reconcile(actor='lead')['accepted'])
        self.assertEqual(2, self.ledger.reconcile(actor='lead', recheck_disputed=True)['accepted'])

    def test_tiebreak_is_blind_third_decision(self):
        self.propose_all(category='ui', origin='game', outcome='lead')
        for claim in self.ledger.claim('second', 'discovery', count=2, review=True)['claims']:
            self.review('second', claim, category='rendering', origin='game', outcome='lead')
        self.assertEqual(2, self.ledger.reconcile(actor='lead')['contested'])
        # neither earlier author may break the tie
        self.assertEqual([], self.ledger.claim('author', 'discovery', tiebreak=True)['claims'])
        self.assertEqual([], self.ledger.claim('second', 'discovery', tiebreak=True)['claims'])
        first, second = self.ledger.claim('third', 'discovery', count=2, tiebreak=True)['claims']
        self.assertEqual('tiebreak', first['role'])
        self.review('third', first, category='ui', origin='game', outcome='lead')
        self.review('third', second, category='audio', origin='game', outcome='lead')
        result = self.ledger.reconcile(actor='lead')
        self.assertEqual((1, 1), (result['accepted'], result['disputed']))
        accepted = self.item(self.ledger, first['item_id'])
        self.assertEqual('ui', json.loads(accepted['consensus'])['category'])
        disputed = self.item(self.ledger, second['item_id'])
        self.assertTrue(disputed['last_error'].startswith('unresolved after tiebreak'))
        with sqlite3.connect(str(self.ledger.db_path)) as conn:
            kinds = sorted(r[0] for r in conn.execute(
                'SELECT kind FROM submissions WHERE item_id = ?', (first['item_id'],)))
        self.assertEqual(['proposal', 'review', 'tiebreak'], kinds)

    def test_old_disputes_can_be_contested(self):
        self.propose_all(category='ui')
        for claim in self.ledger.claim('second', 'discovery', count=2, review=True)['claims']:
            self.review('second', claim, category='audio')
        with sqlite3.connect(str(self.ledger.db_path)) as conn:
            conn.execute("UPDATE items SET status = 'disputed', "
                         "last_error = 'decision mismatch: category' WHERE status = 'reviewed'")
        self.assertEqual(2, self.ledger.contest_disputes(actor='lead')['contested'])
        self.assertEqual(2, len(self.ledger.claim('third', 'discovery', count=2,
                                                  tiebreak=True)['claims']))

    def test_failed_tiebreak_returns_to_contested(self):
        self.propose_all(category='ui')
        for claim in self.ledger.claim('second', 'discovery', count=2, review=True)['claims']:
            self.review('second', claim, category='audio')
        self.ledger.reconcile(actor='lead')
        claim = self.ledger.claim('third', 'discovery', tiebreak=True)['claims'][0]
        self.assertEqual('contested', self.ledger.fail('third', claim['item_id'],
                                                       claim['token'])['status'])

    def test_reject_and_close(self):
        claims = self.propose_all()
        with sqlite3.connect(str(self.ledger.db_path)) as conn:
            sid = conn.execute('SELECT proposal_id FROM items WHERE item_id = ?',
                               (claims[0]['item_id'],)).fetchone()[0]
        result = self.ledger.reject(sid, reason='uncited claim', actor='lead')
        self.assertEqual(('pending', 1), (result['status'], result['attempts']))
        with self.assertRaisesRegex(L.LedgerError, 'not open'):
            self.ledger.reject(sid, reason='again', actor='lead')
        closed = self.ledger.close(claims[1]['item_id'], status='deferred', reason='data section',
                                   actor='lead')
        self.assertEqual('deferred', closed['status'])
        claim = self.ledger.claim('w1', 'discovery')['claims'][0]
        with self.assertRaisesRegex(L.LedgerError, 'only unclaimed'):
            self.ledger.close(claim['item_id'], status='blocked', reason='x', actor='lead')

    def test_events_record_the_full_history(self):
        self.propose_all()
        with sqlite3.connect(str(self.ledger.db_path)) as conn:
            actions = [r[0] for r in conn.execute('SELECT action FROM events ORDER BY id')]
        self.assertEqual(['init', 'claim', 'claim', 'submit', 'submit'], actions)


class CliTest(LedgerCase):
    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = L.main(['--db', str(self.dir / 'pilot-cli.sqlite3'), *argv])
        return code, out.getvalue(), err.getvalue()

    def test_cli_round_trip_and_backup(self):
        # The CLI uses the real target manifest, so only refusal paths and
        # read-only commands that do not need the pinned target are exercised.
        code, _, err = self.run_cli('status')
        self.assertEqual(1, code)
        self.assertIn('not initialized', err)
        ledger = L.Ledger(self.dir / 'pilot-cli.sqlite3', clock=self.clock, target=TARGET)
        ledger.init(None, inventory_path=self.inventory_path, discovery_only=True)
        code, out, _ = self.run_cli('batches', '--output', str(self.dir / 'batches.json'))
        self.assertEqual(0, code, out)
        listing = json.loads((self.dir / 'batches.json').read_text())
        self.assertEqual(6, len(listing['batches'][0]['entry_vas']))
        code, out, _ = self.run_cli('backup', '--output', str(self.dir / 'b' / 'copy.sqlite3'))
        self.assertEqual(0, code)
        with sqlite3.connect(json.loads(out)['backup']) as conn:
            self.assertEqual(6, conn.execute('SELECT COUNT(*) FROM items').fetchone()[0])


if __name__ == '__main__':
    unittest.main()
