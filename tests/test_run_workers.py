"""Synthetic, bounded tests for tools/run_workers.py.

No real dsh invocation, no hosted model call, no publication and no game data
is used.  A tiny local script stands in for the one-shot runner and a pilot
ledger SQLite file is built from synthetic inventory data under local-data/.
"""

import contextlib
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / 'tools'


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / filename)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module  # dataclasses resolve postponed annotations via sys.modules
    spec.loader.exec_module(module)
    return module


RW = load('run_workers', 'run_workers.py')
LEDGER = load('ledger', 'ledger.py')

BASE = 0x400000
SHA = 'a' * 64
TARGET = {'target_id': 'synthetic', 'executable': {
    'image_base': '0x00400000', 'sha256': SHA}}


FAKE_RUNNER = '''#!/usr/bin/env python3
import json, os, subprocess, sys, time
plan_path = os.environ['FAKE_RUNNER_PLAN']
log_path = os.environ['FAKE_RUNNER_LOG']
prompt = json.loads(sys.stdin.read())
with open(log_path, 'a', encoding='utf-8') as stream:
    stream.write(json.dumps({'argv': sys.argv[1:], 'prompt': prompt}) + '\\n')
plan = json.load(open(plan_path, encoding='utf-8'))
session = plan.get('session_id', 'session-synthetic')
def emit(event):
    print(json.dumps(event, separators=(',', ':')), flush=True)
emit({'type': 'session', 'sessionId': session, 'cwd': '/synthetic'})
emit({'type': 'status', 'phase': 'turn_start', 'turn': 1})
mode = plan.get('mode', 'valid')
if mode == 'error_event':
    emit({'type': 'error', 'message': 'synthetic failure'})
    sys.exit(0)
if mode == 'sleep':
    marker = plan['child_marker']
    subprocess.Popen([sys.executable, '-c',
        'import time,pathlib;time.sleep(10);pathlib.Path(%r).write_text("child-lived")' % marker],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(10)
    sys.exit(0)
if mode == 'bad_json':
    text = 'not json at all'
elif mode == 'extra_keys':
    text = json.dumps({'schema_version': 1, 'kind': 'proposal', 'unexpected': True,
                       'batch_id': prompt['output_contract']['batch_id'], 'reviewer': prompt['output_contract']['reviewer'],
                       'rows': []})
else:
    anchor = prompt['allowed_evidence'][0]
    if mode == 'bad_evidence':
        anchor = {'kind': 'static', 'va_start': 0x401000, 'va_end': 0x401010}
    if mode == 'empty_summary':
        summary = ''
    else:
        summary = 'synthetic gameplay paraphrase'
    text = json.dumps({
        'schema_version': 1, 'kind': 'proposal', 'batch_id': prompt['output_contract']['batch_id'],
        'reviewer': prompt['output_contract']['reviewer'], 'rows': [{
            'entry_va': prompt['claim']['entry_va'], 'category': 'unknown', 'name': None,
            'origin': 'unknown', 'outcome': 'unknown', 'summary': summary,
            'evidence': [anchor], 'limits': 'synthetic fixture only'}]})
reason = plan.get('reason', {'kind': 'completed'})
emit({'type': 'final', 'sessionId': session, 'reason': reason, 'text': text})
if mode == 'nonzero':
    sys.exit(3)
'''


class RunnerCase(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(dir=RW.LOCAL_DATA)
        self.directory = Path(self.temp.name)
        self.addCleanup(self.temp.cleanup)
        self.db = self.directory / 'pilot-ledger.sqlite3'
        self.inventory_path = self.directory / 'inventory.json'
        self.inventory_path.write_text(json.dumps({
            'schema_version': 1, 'target_id': 'synthetic', 'executable_sha256': SHA,
            'image_base': BASE,
            'functions': [{
                'entry_va': BASE + offset, 'rva': offset,
                'name': f'FUN_{BASE + offset:08x}', 'is_thunk': False,
                'body_ranges': [[BASE + offset, BASE + offset + 0x10]], 'calls': [],
            } for offset in (0x10, 0x20)],
            'external_functions': [],
        }, sort_keys=True), encoding='utf-8')
        self.ledger = LEDGER.Ledger(self.db, clock=lambda: 1000.0, target=TARGET)
        self.ledger.init(None, inventory_path=self.inventory_path, discovery_only=True)
        with sqlite3.connect(str(self.db)) as conn:
            self.batch_id = conn.execute(
                'SELECT DISTINCT batch_id FROM items').fetchone()[0]

        self.packet_path = self.directory / 'discovery-synthetic.json'
        self.index_path = self.directory / 'index.json'
        self.write_packets()

        self.runner_path = self.directory / 'fake-dsh'
        self.runner_path.write_text(FAKE_RUNNER, encoding='utf-8')
        self.runner_path.chmod(0o700)
        self.plan_path = self.directory / 'plan.json'
        self.log_path = self.directory / 'runner-log.jsonl'
        self.set_plan()
        env = mock.patch.dict(os.environ, {
            'FAKE_RUNNER_PLAN': str(self.plan_path),
            'FAKE_RUNNER_LOG': str(self.log_path),
        })
        env.start()
        self.addCleanup(env.stop)
        self.config = RW.Config(
            db=self.db, packets=self.index_path, log_dir=self.directory / 'logs',
            workers=1, phase='discovery', timeout=RW.MIN_TIMEOUT,
            runner=str(self.runner_path), allow_fake_runner=True,
            worker_id='reviewer-test')

    def set_plan(self, **values):
        self.plan_path.write_text(json.dumps(values), encoding='utf-8')

    def write_packets(self, *, tamper=False):
        entries, skeletons = [], []
        for offset in (0x10, 0x20):
            va = BASE + offset
            entries.append({
                'entry_va': f'0x{va:08x}', 'rva': f'0x{offset:08x}',
                'ghidra_name': f'FUN_{va:08x}', 'body_ranges': [
                    [f'0x{va:08x}', f'0x{va + 0x10:08x}']], 'evidence': [],
            })
            skeletons.append({
                'entry_va': f'0x{va:08x}',
                'evidence': [{'kind': 'static', 'va_start': va, 'va_end': va + 0x10}],
            })
        packet = {
            'schema_version': 1, 'packet_id': 'discovery-synthetic', 'kind': 'discovery',
            'batch_id': self.batch_id, 'target_sha256': SHA, 'entries': entries,
            'proposal_skeleton': {'kind': 'proposal', 'batch_id': self.batch_id,
                                  'rows': skeletons},
            'packet_sha256': '',
        }
        packet.pop('packet_sha256')  # make_packets.py hashes before adding this field
        packet['packet_sha256'] = hashlib.sha256(
            RW.canonical_json(packet).encode('utf-8')).hexdigest()
        full_digest = hashlib.sha256(RW.canonical_json(packet).encode('utf-8')).hexdigest()
        written = dict(packet)
        if tamper:
            written['target_sha256'] = 'b' * 64
        self.packet_path.write_text(RW.canonical_json(written) + '\n', encoding='utf-8')
        self.index_path.write_text(RW.canonical_json({
            'schema_version': 1, 'packets': [{
                'packet_id': 'discovery-synthetic', 'kind': 'discovery',
                'batch_id': self.batch_id, 'path': str(self.packet_path),
                'sha256': full_digest, 'entries': len(entries),
            }],
        }) + '\n', encoding='utf-8')

    def status(self):
        with sqlite3.connect(str(self.db)) as conn:
            return {
                'items': conn.execute(
                    'SELECT item_id, status, attempts, last_error FROM items'
                ).fetchall(),
                'submissions': conn.execute(
                    'SELECT kind, verdict FROM submissions').fetchall(),
                'events': [row[0] for row in conn.execute(
                    'SELECT action FROM events ORDER BY ts')],
            }

    def read_log(self):
        return [json.loads(line) for line in self.log_path.read_text(
            encoding='utf-8').splitlines()]


class PreflightAndConfigTest(RunnerCase):
    def test_no_credential_provider_fails_closed_without_claim(self):
        summary = RW.run_round(self.config.__class__(
            **{**self.config.__dict__, 'allow_fake_runner': False, 'runner': 'dsh'}))
        self.assertFalse(summary['preflight']['ok'])
        self.assertEqual(0, summary['claims'])
        self.assertEqual(0, summary['real_attempts'])
        self.assertEqual([], summary['attempts'])
        self.assertIn('no real attempt', summary['fatal'])
        self.assertEqual(2, len(self.status()['items']))
        self.assertTrue(all(row[1] == 'pending' for row in self.status()['items']))
        self.assertNotIn('claim', self.status()['events'])
        self.assertFalse(self.log_path.exists())

    def test_preflight_only_does_not_touch_ledger_or_runner(self):
        config = RW.Config(**{**self.config.__dict__, 'preflight_only': True})
        summary = RW.run_round(config)
        self.assertEqual(0, summary['claims'])
        self.assertTrue(summary['preflight']['ok'])
        self.assertFalse(self.log_path.exists())
        self.assertNotIn('claim', self.status()['events'])

    def test_explicit_credential_env_is_presence_only(self):
        config = RW.Config(**{**self.config.__dict__, 'allow_fake_runner': False,
                              'credential_env': ('DSH_SYNTHETIC_CRED',),
                              'preflight_only': True})
        with mock.patch.dict(os.environ, {'DSH_SYNTHETIC_CRED': ''}):
            self.assertFalse(RW.run_round(config)['preflight']['ok'])
        with mock.patch.dict(os.environ, {'DSH_SYNTHETIC_CRED': 'present'}):
            result = RW.run_round(config)
        self.assertTrue(result['preflight']['ok'])
        self.assertTrue(result['preflight']['real_attempts_allowed'])
        self.assertEqual(['DSH_SYNTHETIC_CRED'], result['preflight']['present_env'])
        self.assertNotIn('present', json.dumps(result['preflight']['present_env']))

    def test_bounds_and_unintended_dirs_are_refused(self):
        cases = [
            ({'workers': 0}, 'workers'),
            ({'workers': 21}, 'workers'),
            ({'timeout': 901}, 'timeout'),
            ({'lease': 5}, 'lease'),
            ({'phase': 'publish'}, 'phase'),
            ({'db': ROOT / 'ledger.sqlite3'}, 'local-data'),
            ({'log_dir': ROOT / 'somewhere'}, 'local-data'),
            ({'packets': self.directory / 'index.txt'}, 'end in'),
        ]
        for changes, expected in cases:
            with self.subTest(changes=changes):
                try:
                    RW.run_round(RW.Config(**{**self.config.__dict__, **changes}))
                except RW.RunnerError as exc:
                    self.assertIn(expected, str(exc))
                else:
                    self.fail(f'expected RunnerError containing {expected!r}')
        with mock.patch.object(sys, 'argv', ['run_workers.py', '--workers', '21',
                                             '--preflight-only']):
            with contextlib.redirect_stdout(io.StringIO()), \
                    contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(2, RW.main(['--workers', '21', '--preflight-only']))
        with self.assertRaisesRegex(RW.RunnerError, 'custom --runner'):
            RW.run_round(RW.Config(**{**self.config.__dict__, 'runner': 'dsh'}))

    def test_no_key_material_reaches_a_prompt(self):
        secret = 'synthetic-key-should-not-leak'
        packets = RW.PacketIndex(self.index_path)
        packet, entry, skeleton = packets.find(self.batch_id, BASE + 0x10)
        claim = {'item_id': 'disc-00000010', 'token': 1, 'batch_id': self.batch_id,
                 'entry_va': BASE + 0x10, 'ghidra_name': 'FUN_' + secret, 'attempts': 0}
        with mock.patch.dict(os.environ, {'ANTHROPIC_API_KEY': secret}):
            prompt = RW.build_prompt(self.config, claim, packet, entry, skeleton)
        self.assertNotIn(secret, prompt)
        self.assertIn('[REDACTED]', prompt)
        custom = 'DSH_SYNTHETIC_PRIVATE_CRED'
        config = RW.Config(**{**self.config.__dict__, 'credential_env': (custom,)})
        with mock.patch.dict(os.environ, {custom: secret}):
            prompt = RW.build_prompt(config, claim, packet, entry, skeleton)
        self.assertNotIn(secret, prompt)


class BoundedRoundTest(RunnerCase):
    def test_valid_proposal_is_submitted_and_logs_are_retained(self):
        summary = RW.run_round(self.config)
        self.assertEqual(0, summary['exit_code'])
        self.assertEqual(1, summary['claims'])
        self.assertEqual(1, summary['submitted'])
        self.assertEqual(0, summary['failed'])
        self.assertFalse(summary['preflight']['real_attempts_allowed'])
        self.assertEqual(0, summary['real_attempts'])
        receipt = summary['attempts'][0]
        self.assertEqual('reviewer-test', receipt['submission']['reviewer'])
        self.assertEqual('proposed', receipt['submission']['status'])
        self.assertGreater(summary['budget']['lease_seconds'],
                           summary['budget']['wall_seconds'])

        attempt_dir = self.directory / 'logs' / 'discovery' / (
            receipt['item_id'] + '-attempt-1')
        for name in ('prompt.json', 'events.jsonl', 'stderr.log', 'invocation.json',
                     'proposal.json', 'receipt.json'):
            self.assertTrue((attempt_dir / name).is_file(), name)
        invocation = json.loads((attempt_dir / 'invocation.json').read_text())
        self.assertEqual(
            ['--profile', 'headless', '--json', '--permission-mode', 'read-only',
             '--approval-policy', 'never', '-'], invocation['command'][1:])
        self.assertNotIn('--add-dir', invocation['command'])
        self.assertIs(invocation['fake_runner'], True)
        self.assertGreater(invocation['budget']['lease_seconds'],
                           invocation['budget']['wall_seconds'])
        events = [json.loads(line) for line in (attempt_dir / 'events.jsonl').read_text(
            encoding='utf-8').splitlines()]
        self.assertEqual(['session', 'status', 'final'], [event['type'] for event in events])
        self.assertEqual(['--profile', 'headless', '--json', '--permission-mode',
                          'read-only', '--approval-policy', 'never', '-'],
                         self.read_log()[0]['argv'])

        state = self.status()
        self.assertEqual([('proposal', 'proposed')], state['submissions'])
        self.assertEqual([('disc-00400010', 'submitted', 0, None),
                          ('disc-00400020', 'pending', 0, None)], state['items'])
        self.assertIn('submit', state['events'])
        self.assertNotIn('accept', state['events'])
        self.assertTrue(summary['no_publish'])
        self.assertTrue(summary['no_daemon'])

    def test_two_workers_are_bounded_by_available_claims(self):
        config = RW.Config(**{**self.config.__dict__, 'workers': 20})
        summary = RW.run_round(config)
        self.assertEqual(2, summary['claims'])
        self.assertEqual(2, summary['submitted'])
        self.assertEqual(2, len(self.read_log()))

    def test_packet_hash_mismatch_is_refused_before_claim(self):
        self.write_packets(tamper=True)
        with self.assertRaisesRegex(RW.RunnerError, 'hash mismatch'):
            RW.run_round(self.config)
        self.assertNotIn('claim', self.status()['events'])

    def test_missing_packet_fences_the_claim(self):
        self.index_path.write_text(RW.canonical_json({
            'schema_version': 1, 'packets': []}) + '\n', encoding='utf-8')
        summary = RW.run_round(self.config)
        self.assertEqual(1, summary['missing_packets'])
        self.assertEqual(1, summary['failed'])
        self.assertEqual(0, summary['submitted'])
        self.assertIn('no packet matches', summary['attempts'][0]['error'])
        state = self.status()
        self.assertEqual('pending', state['items'][0][1])
        self.assertEqual(1, state['items'][0][2])
        self.assertIn('fail', state['events'])


class InvalidOutputTest(RunnerCase):
    def assert_fenced(self, **plan):
        self.set_plan(**plan)
        summary = RW.run_round(self.config)
        self.assertEqual(1, summary['failed'], summary)
        self.assertEqual(0, summary['submitted'])
        self.assertEqual(1, summary['exit_code'])
        receipt = summary['attempts'][0]
        self.assertIn('error', receipt)
        self.assertIn('fenced', receipt)
        self.assertEqual('pending', self.status()['items'][0][1])
        self.assertEqual(1, self.status()['items'][0][2])
        self.assertIn('fail', self.status()['events'])
        self.assertEqual([], self.status()['submissions'])
        return receipt

    def test_bad_json_is_fenced(self):
        self.assertIn('final proposal', self.assert_fenced(mode='bad_json')['error'])

    def test_extra_keys_are_fenced(self):
        self.assertIn('document keys', self.assert_fenced(mode='extra_keys')['error'])

    def test_invalid_evidence_is_fenced(self):
        self.assertIn('outside the packet', self.assert_fenced(mode='bad_evidence')['error'])

    def test_error_event_is_fenced(self):
        self.assertIn('error event', self.assert_fenced(mode='error_event')['error'])

    def test_non_completed_final_is_fenced(self):
        receipt = self.assert_fenced(reason={'kind': 'cancelled'})
        self.assertIn('not a completed turn', receipt['error'])

    def test_nonzero_exit_is_fenced(self):
        receipt = self.assert_fenced(mode='nonzero')
        self.assertIn('exited with 3', receipt['error'])

    def test_wall_timeout_cancels_the_whole_process_group(self):
        marker = self.directory / 'child-lived'
        self.set_plan(mode='sleep', sleep=10, child_marker=str(marker))
        with mock.patch.object(RW, 'MIN_TIMEOUT', 1), \
                mock.patch.object(RW, 'KILL_GRACE_SECONDS', 1):
            config = RW.Config(**{**self.config.__dict__, 'timeout': 1})
            receipt = self.assert_fenced_for(config)
        self.assertIn('wall timeout', receipt['error'])
        self.assertTrue(receipt['invocation']['timed_out'])
        time.sleep(0.3)
        self.assertFalse(marker.exists(), 'child process survived process-group kill')

    def assert_fenced_for(self, config):
        summary = RW.run_round(config)
        self.assertEqual(1, summary['failed'], summary)
        self.assertEqual(0, summary['submitted'])
        return summary['attempts'][0]


if __name__ == '__main__':
    unittest.main()
