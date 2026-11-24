"""Synthetic tests for tools/coordinate.py."""

import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest

TOOLS = Path(__file__).resolve().parents[1] / 'tools'
sys.path.insert(0, str(TOOLS))
sys.path.insert(0, str(TOOLS.parent / 'tests'))
import test_ledger as TL  # noqa: E402

spec = importlib.util.spec_from_file_location('coordinate', TOOLS / 'coordinate.py')
C = importlib.util.module_from_spec(spec)
spec.loader.exec_module(C)
L = C.L


class CoordinatorTest(TL.LedgerCase):
    def setUp(self):
        super().setUp()
        self.ledger = L.Ledger(self.dir / 'pilot.sqlite3', clock=self.clock, target=TL.TARGET)
        self.ledger.init(None, inventory_path=self.inventory_path, discovery_only=True)
        self.coordinator = C.Coordinator(self.ledger.db_path, self.dir / 'state.json',
                                         Path('/bin/true'), clock=self.clock, ledger=self.ledger)
        self.coordinator.configure(max_workers=3, items_per_worker=2)

    def submit(self, worker, kind='proposal', **decision):
        claim = self.ledger.claim(worker, 'discovery', review=kind == 'review')['claims'][0]
        self.ledger.submit(TL.doc(claim['batch_id'], [TL.row(claim['entry_va'], **decision)],
                                  kind=kind),
                           worker=worker, item_id=claim['item_id'], token=claim['token'])
        return claim

    def test_operational_worker_ceiling_is_ten(self):
        with self.assertRaisesRegex(C.CoordinatorError, '1..10'):
            self.coordinator.configure(max_workers=11)
        self.assertEqual(3, self.coordinator.configure(max_workers=3)['max_workers'])

    def test_tick_starts_proposers_with_exact_prompts_and_respects_slots(self):
        report = self.coordinator.tick()
        self.assertEqual('START', report['action'])
        # six pending items, two per worker, three slots
        self.assertEqual(['w0001-p', 'w0002-p', 'w0003-p'], [w['name'] for w in report['start']])
        prompt = report['start'][0]['prompt']
        self.assertIn('W=w0001-p', prompt)
        self.assertIn('Stop after 2 items', prompt)
        self.assertNotIn('--review', prompt)
        self.assertEqual('WAIT', self.coordinator.tick()['action'])

    def test_reviews_are_preferred_and_independent(self):
        self.coordinator.tick()
        for worker in ('w0001-p', 'w0002-p'):
            self.submit(worker)
            self.submit(worker)
            self.assertEqual(0, self.coordinator.done(worker)['released_claims'])
        report = self.coordinator.tick()
        roles = [(w['name'], w['role']) for w in report['start']]
        self.assertEqual([('w0004-v', 'review'), ('w0005-v', 'review')], roles)
        self.assertIn('--review', report['start'][0]['prompt'])
        self.assertIn('Independence is mandatory', report['start'][0]['prompt'])

    def test_done_releases_leftover_claims_and_tick_reconciles(self):
        self.coordinator.tick()
        leftover = self.ledger.claim('w0001-p', 'discovery')['claims'][0]
        self.assertEqual(1, self.coordinator.done('w0001-p')['released_claims'])
        self.assertEqual('pending', self.item(self.ledger, leftover['item_id'])['status'])
        first = self.submit('w0002-p', category='rng', origin='game', outcome='supported')
        claim = self.ledger.claim('w0009-v', 'discovery', review=True)['claims'][0]
        self.assertEqual(first['item_id'], claim['item_id'])
        self.ledger.submit(TL.doc(claim['batch_id'], [TL.row(claim['entry_va'], category='rng',
                                                              origin='game', outcome='supported')],
                                  kind='review'),
                           worker='w0009-v', item_id=claim['item_id'], token=claim['token'])
        self.assertEqual({'accepted': 1, 'contested': 0, 'disputed': 0},
                         self.coordinator.tick()['reconciled_now'])

    def test_restart_forgets_previous_session_workers(self):
        self.coordinator.tick()
        self.ledger.claim('w0002-p', 'discovery')
        result = self.coordinator.restart()
        self.assertEqual((['w0001-p', 'w0002-p', 'w0003-p'], 1),
                         (result['forgotten_workers'], result['released_claims']))
        self.assertEqual(['w0004-p', 'w0005-p', 'w0006-p'],
                         [w['name'] for w in self.coordinator.tick()['start']])

    def test_progress_verdicts(self):
        self.assertEqual('NOT_STARTED', self.coordinator.progress()['verdict'])
        self.coordinator.tick()
        first = self.submit('w0001-p', category='rng', name='mbaa_rng_draw', origin='game',
                            outcome='supported')
        self.submit('w0002-v', kind='review', category='rng', name='mbaa_rng_draw',
                    origin='game', outcome='supported')
        self.coordinator.tick()
        report = self.coordinator.progress()
        self.assertEqual(('RUNNING', '1/6 (16.7%)', 1, 1), (
            report['verdict'], report['closed'], report['accepted_with_name'],
            report['settled_last']['1h']))
        self.assertIsNotNone(report['eta_hours'])
        self.clock.now += 3 * 3600
        self.assertEqual('STALLED', self.coordinator.progress()['verdict'])
        with sqlite_conn(self.ledger) as conn:
            conn.execute("UPDATE items SET status = 'deferred' WHERE status != 'accepted'")
        self.assertEqual('FINISHED', self.coordinator.progress()['verdict'])

    def test_contested_items_get_tiebreak_workers_first(self):
        self.coordinator.tick()
        for worker in ('w0001-p', 'w0002-p'):
            self.submit(worker, category='ui')
            self.coordinator.done(worker)
        self.submit('w0009-v', kind='review', category='audio')
        self.submit('w0009-v', kind='review', category='audio')
        report = self.coordinator.tick()
        self.assertEqual(2, report['reconciled_now']['contested'])
        roles = [w['role'] for w in report['start']]
        self.assertEqual('tiebreak', roles[0])
        self.assertIn('--tiebreak', report['start'][0]['prompt'])
        self.assertIn('Independence is mandatory', report['start'][0]['prompt'])

    def test_idle_workers_are_retired(self):
        self.coordinator.tick()
        claim = self.ledger.claim('w0001-p', 'discovery', lease_seconds=86400)['claims'][0]
        self.clock.now += 91 * 60
        report = self.coordinator.tick()
        self.assertIn('w0001-p', report['retired_idle'])
        self.assertEqual('pending', self.item(self.ledger, claim['item_id'])['status'])

    def test_finished_and_pause(self):
        self.ledger.close('disc-00400100', status='blocked', reason='synthetic', actor='lead')
        state = json.loads((self.dir / 'state.json').read_text())
        state['settings']['alarm_blocked'] = 1
        (self.dir / 'state.json').write_text(json.dumps(state))
        report = self.coordinator.tick()
        self.assertEqual(('PAUSE', []), (report['action'], report['start']))
        state['settings']['alarm_blocked'] = 100
        (self.dir / 'state.json').write_text(json.dumps(state))
        with sqlite_conn(self.ledger) as conn:
            conn.execute("UPDATE items SET status = 'deferred' WHERE status != 'blocked'")
        self.assertEqual('FINISHED', self.coordinator.tick()['action'])


def sqlite_conn(ledger):
    import sqlite3
    return sqlite3.connect(str(ledger.db_path))


if __name__ == '__main__':
    unittest.main()
