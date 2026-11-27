"""Tests for reviewer pairing in catalog publication."""

import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import build_catalog as BC  # noqa: E402


class AgreeingPairTests(unittest.TestCase):
    def submission(self, name, *, category, origin='game', outcome='supported', name_value=None):
        row = {'entry_va': 0x401000, 'category': category, 'name': name_value,
               'origin': origin, 'outcome': outcome}
        return {'submission_id': name, 'reviewer': name, 'document': json.dumps({'rows': [row]})}

    def item(self, agreed, *, primary='p1', review='v1', tiebreak=None):
        return {'proposal_id': primary, 'review_id': review, 'tiebreak_id': tiebreak,
                'consensus': json.dumps(agreed)}

    def test_original_pair_is_used_without_tiebreak(self):
        submissions = {'p1': self.submission('p1', category='combat'),
                       'v1': self.submission('v1', category='combat')}
        agreed = {'category': 'combat', 'name': None, 'origin': 'game', 'outcome': 'supported'}
        first, second, conclusion = BC.agreeing_pair(self.item(agreed), submissions)
        self.assertEqual(('p1', 'v1'), (first['reviewer'], second['reviewer']))
        self.assertEqual(agreed, conclusion)

    def test_weaker_agreement_is_used(self):
        submissions = {'p1': self.submission('p1', category='combat'),
                       'v1': self.submission('v1', category=None)}
        agreed = {'category': None, 'name': None, 'origin': 'game', 'outcome': 'supported'}
        first, second, conclusion = BC.agreeing_pair(self.item(agreed), submissions)
        self.assertEqual(('p1', 'v1'), (first['reviewer'], second['reviewer']))
        self.assertIsNone(conclusion['category'])

    def test_tiebreak_pairs_with_agreeing_proposal(self):
        submissions = {
            'p1': self.submission('p1', category='input'),
            'v1': self.submission('v1', category='combat'),
            't1': self.submission('t1', category='input'),
        }
        agreed = {'category': 'input', 'name': None, 'origin': 'game', 'outcome': 'supported'}
        first, second, _ = BC.agreeing_pair(self.item(agreed, tiebreak='t1'), submissions)
        self.assertEqual(('p1', 't1'), (first['reviewer'], second['reviewer']))

    def test_tiebreak_pairs_with_agreeing_review(self):
        submissions = {
            'p1': self.submission('p1', category='input'),
            'v1': self.submission('v1', category='combat'),
            't1': self.submission('t1', category='combat'),
        }
        agreed = {'category': 'combat', 'name': None, 'origin': 'game', 'outcome': 'supported'}
        first, second, _ = BC.agreeing_pair(self.item(agreed, tiebreak='t1'), submissions)
        self.assertEqual(('v1', 't1'), (first['reviewer'], second['reviewer']))

    def test_disagreeing_tiebreak_is_rejected(self):
        submissions = {
            'p1': self.submission('p1', category='input'),
            'v1': self.submission('v1', category='combat'),
            't1': self.submission('t1', category='audio'),
        }
        agreed = {'category': 'input', 'name': None, 'origin': 'game', 'outcome': 'supported'}
        first, second, reason = BC.agreeing_pair(self.item(agreed, tiebreak='t1'), submissions)
        self.assertIsNone(first)
        self.assertIsNone(second)
        self.assertEqual('no original decision agrees with the tiebreak', reason)

    def test_weak_consensus_is_not_published(self):
        submissions = {'p1': self.submission('p1', category='combat', outcome='lead'),
                       'v1': self.submission('v1', category='combat')}
        agreed = {'category': 'combat', 'name': None, 'origin': 'game', 'outcome': 'lead'}
        first, second, reason = BC.agreeing_pair(self.item(agreed), submissions)
        self.assertIsNone(first)
        self.assertIsNone(second)
        self.assertEqual('agreed outcome is not supported', reason)

    def test_same_reviewer_is_rejected(self):
        submissions = {'p1': self.submission('p1', category='combat'),
                       'v1': self.submission('p1', category='combat')}
        agreed = {'category': 'combat', 'name': None, 'origin': 'game', 'outcome': 'supported'}
        first, second, reason = BC.agreeing_pair(self.item(agreed), submissions)
        self.assertIsNone(first)
        self.assertIsNone(second)
        self.assertEqual('the two decisions share a reviewer', reason)


if __name__ == '__main__':
    unittest.main()
