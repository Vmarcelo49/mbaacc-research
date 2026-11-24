import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


TOOLS = Path(__file__).resolve().parents[1] / 'tools'
REVIEW = TOOLS / 'review_schema.py'
PUBLISH = TOOLS / 'publish_catalog.py'


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


RS = load('review_schema', REVIEW)
# Share the module instance so publish_catalog's ValidationError is the same class.
sys.modules['review_schema'] = RS
PC = load('publish_catalog', PUBLISH)

BASE = 0x400000
SHA = 'a' * 64
TARGET = {'target_id': 'test', 'executable': {'image_base': '0x00400000', 'sha256': SHA}}
ANCHORS = {0x10: ('remake', 'docs/a.md', 5), 0x30: ('legacy', 'docs/b.md', 9),
           0x40: ('remake', 'docs/c.md', 7)}


def function(offset, *ranges):
    return {'entry_va': BASE + offset, 'rva': offset,
            'name': f'FUN_{BASE + offset:08x}', 'is_thunk': False,
            'body_ranges': [[BASE + lo, BASE + hi] for lo, hi in ranges]}


def inventory():
    return {
        'schema_version': 1, 'target_id': 'test', 'executable_sha256': SHA,
        'image_base': BASE, 'external_functions': [{}],
        'functions': [function(0x10, (0x10, 0x14), (0x20, 0x25)),
                      function(0x30, (0x30, 0x34)),
                      function(0x40, (0x40, 0x44))],
    }


def queue():
    return {
        'schema_version': 1, 'target_id': 'test', 'executable_sha256': SHA,
        'image_base': BASE, 'inventory_sha256': 'b' * 64,
        'review_batches': [{
            'batch_id': 'remake-001', 'stage': 'remake', 'entries': [
                {'entry_va': f'0x{BASE + offset:08x}', 'rva': f'0x{offset:08x}'}
                for offset in (0x10, 0x30)
            ],
        }],
        'candidates': [
            {'entry_va': BASE + offset, 'references': [
                {'source': source, 'path': path, 'line': line, 'kind': 'symbol',
                 'token': f'FUN_{BASE + offset:08x}'}]}
            for offset, (source, path, line) in ANCHORS.items()
        ],
    }


def row(offset=0x10, **overrides):
    source, path, line = ANCHORS[offset]
    item = {
        'entry_va': BASE + offset,
        'category': 'rendering',
        'name': 'mbaa_load_texture',
        'origin': 'game',
        'outcome': 'supported',
        'summary': 'Loads a texture from a file.',
        'evidence': [
            {'kind': 'history', 'source': source, 'path': path, 'line': line},
            {'kind': 'static', 'va_start': BASE + offset, 'va_end': BASE + offset + 3},
        ],
        'limits': 'Only the successful branch was checked.',
    }
    item.update(overrides)
    return item


def proposal(rows=None, **extra):
    document = {'batch_id': 'remake-001',
                'rows': [row(0x10), row(0x30)] if rows is None else rows}
    document.update(extra)
    return document


class FakePE:
    def __init__(self):
        self.calls = []

    def digest_va(self, start, end):
        self.calls.append((start, end))
        return hashlib.sha256(f'{start}:{end}'.encode('utf-8')).hexdigest()


def references():
    return {'target': TARGET, 'inventory': inventory(), 'queue': queue(),
            'inventory_digest': 'b' * 64}


class StructureTest(unittest.TestCase):
    def test_minimal_worker_document_is_accepted(self):
        document = proposal()
        normalized = RS.validate_structure(document)
        self.assertEqual('remake-001', normalized['batch_id'])
        self.assertEqual([BASE + 0x10, BASE + 0x30],
                         [item['entry_va'] for item in normalized['rows']])
        self.assertEqual({'kind', 'source', 'path', 'line'},
                         set(normalized['rows'][0]['evidence'][0]))
        self.assertEqual([], normalized['rows'][0]['technical_reviewers'])

    def test_optional_metadata_is_accepted(self):
        document = proposal(kind='review', reviewer='reviewer-b', schema_version=1,
                            ledger_id='sub-9', arbitrary_worker_field='ignored')
        normalized = RS.validate_structure(document)
        self.assertEqual('reviewer-b', normalized['reviewer'])
        self.assertEqual('review', normalized['kind'])

    def test_missing_or_malformed_document(self):
        for document in ({'rows': []}, {'batch_id': 'remake-001'}, [],
                         proposal(rows=[]), proposal(rows=[row(), row()])):
            with self.subTest(document=document), self.assertRaises(RS.ValidationError):
                RS.validate_structure(document)

    def test_invalid_row_fields(self):
        changes = [
            {'category': 'unknown_category'}, {'name': 'FUN_00401000'},
            {'name': 'mbaa_Bad Name'}, {'origin': 'compiler'}, {'outcome': 'accepted'},
            {'entry_va': '0x401000'}, {'summary': None}, {'limits': 42},
            {'evidence': {}}, {'technical_reviewers': [3]},
        ]
        for change in changes:
            with self.subTest(change=change), self.assertRaises(RS.ValidationError):
                RS.validate_structure(proposal([row(**change), row(0x30)]))

    def test_nullable_fields_and_extra_row_keys(self):
        RS.validate_structure(proposal([row(category=None, name=None), row(0x30)]))
        with self.assertRaises(RS.ValidationError):
            RS.validate_structure(proposal([row(unexpected=1), row(0x30)]))

    def test_evidence_shapes_are_exact(self):
        bad = [
            {'kind': 'trace', 'path': 'docs/a.md', 'line': 5},
            {'kind': 'history', 'source': 'game', 'path': 'docs/a.md', 'line': 5},
            {'kind': 'history', 'source': 'remake', 'path': '../docs/a.md', 'line': 5},
            {'kind': 'history', 'source': 'remake', 'path': '/docs/a.md', 'line': 5},
            {'kind': 'history', 'source': 'remake', 'path': 'docs/a.md', 'line': 0},
            {'kind': 'static', 'va_start': BASE + 0x10, 'va_end': BASE + 0x10},
            {'kind': 'static', 'va_start': BASE + 0x10, 'va_end': BASE + 0x10, 'line': 1},
        ]
        for item in bad:
            with self.subTest(item=item), self.assertRaises(RS.ValidationError):
                RS.validate_structure(proposal([row(evidence=[item]), row(0x30)]))


class SemanticTest(unittest.TestCase):
    def test_full_validation_passes(self):
        report = RS.validate_document(proposal(), **references())
        self.assertEqual({True}, set(report['checks'].values()))
        self.assertEqual(2, report['rows'])
        self.assertEqual(2, report['counts']['static_evidence'])
        self.assertEqual(2, report['counts']['history_evidence'])
        self.assertEqual(2, report['counts']['supported'])
        self.assertEqual({}, report['static_digests'])  # PE verification is optional

    def test_pe_digests_are_attached(self):
        pe = FakePE()
        report = RS.validate_document(proposal(), pe=pe, **references())
        self.assertEqual(2, len(report['static_digests']))
        self.assertEqual(2, len(pe.calls))
        for key, value in report['static_digests'].items():
            self.assertEqual(64, len(value))
            self.assertIn(':', key)

    def test_exact_batch_coverage(self):
        for rows in ([row(0x10)], [row(0x10), row(0x30), row(0x40)],
                     [row(0x10), row(0x10)]):
            with self.subTest(rows=rows), self.assertRaisesRegex(RS.ValidationError,
                                                                  '(coverage|duplicate)'):
                RS.validate_document(proposal(rows), **references())
        with self.assertRaisesRegex(RS.ValidationError, 'unknown batch_id'):
            RS.validate_document(proposal(batch_id='legacy-001'), **references())

    def test_history_anchor_must_exist_in_queue(self):
        for change in ({'source': 'legacy'}, {'path': 'docs/missing.md'}, {'line': 6}):
            item = {'kind': 'history', 'source': 'remake', 'path': 'docs/a.md', 'line': 5}
            item.update(change)
            with self.subTest(change=change), self.assertRaisesRegex(RS.ValidationError,
                                                                      'history anchor'):
                RS.validate_document(proposal([row(evidence=[item]), row(0x30)]), **references())

    def test_static_ranges_are_inside_pinned_body(self):
        invalid_ranges = [
            (BASE + 0x14, BASE + 0x16),   # gap between body ranges
            (BASE + 0x13, BASE + 0x32),   # crosses into the next function
            (BASE + 0x10, BASE + 0x26),   # extends past the discontiguous body
        ]
        for start, end in invalid_ranges:
            item = {'kind': 'static', 'va_start': start, 'va_end': end}
            with self.subTest(start=start), self.assertRaisesRegex(RS.ValidationError,
                                                                    'static range'):
                RS.validate_document(
                    proposal([row(evidence=[item]), row(0x30)]), **references())

    def test_pin_mismatches_are_rejected(self):
        refs = references()
        refs['inventory']['executable_sha256'] = 'c' * 64
        with self.assertRaisesRegex(RS.ValidationError, 'pinned'):
            RS.validate_document(proposal(), **refs)
        refs = references()
        refs['queue']['executable_sha256'] = 'c' * 64
        with self.assertRaisesRegex(RS.ValidationError, 'queue does not match'):
            RS.validate_document(proposal(), **refs)
        refs = references()
        refs['inventory']['image_base'] = BASE + 0x1000
        with self.assertRaisesRegex(RS.ValidationError, 'pinned'):
            RS.validate_document(proposal(), **refs)
        refs = references()
        refs['inventory_digest'] = 'd' * 64
        with self.assertRaisesRegex(RS.ValidationError, 'inventory digest'):
            RS.validate_document(proposal(), **refs)

    def test_external_discovery_batch_authorization(self):
        authorization = {
            'batch_id': 'discovery-001',
            'entries': [{'entry_va': BASE + 0x10, 'rva': 0x10}],
            'candidates': [{'entry_va': BASE + 0x10, 'references': []}],
        }
        document = {'batch_id': 'discovery-001', 'rows': [row(evidence=[
            {'kind': 'static', 'va_start': BASE + 0x10, 'va_end': BASE + 0x12}])]}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'auth.json'
            path.write_text(json.dumps(authorization), encoding='utf-8')
            loaded = RS.load_batch_authorization(path)
        report = RS.validate_document(document, target=TARGET, inventory=inventory(),
                                      queue=loaded)
        self.assertFalse(report['checks']['queue_pin'])
        self.assertTrue(report['checks']['batch_coverage'])
        self.assertTrue(report['checks']['static_ranges'])
        document['rows'][0]['evidence'].append(
            {'kind': 'history', 'source': 'remake', 'path': 'docs/a.md', 'line': 5})
        with self.assertRaisesRegex(RS.ValidationError, 'history anchor'):
            RS.validate_document(document, target=TARGET, inventory=inventory(), queue=loaded)


class PublicationTest(unittest.TestCase):
    def setUp(self):
        self.refs = references()
        self.first = proposal(reviewer='reviewer-a')
        second_rows = [
            row(0x10, evidence=[
                {'kind': 'history', 'source': 'remake', 'path': 'docs/a.md', 'line': 5},
                {'kind': 'static', 'va_start': BASE + 0x11, 'va_end': BASE + 0x13}]),
            row(0x30, outcome='lead', evidence=[
                {'kind': 'static', 'va_start': BASE + 0x31, 'va_end': BASE + 0x33}]),
        ]
        self.second = proposal(second_rows, reviewer='reviewer-b', kind='review')
        self.pe = FakePE()

    def publish(self, **overrides):
        options = dict(primary_reviewer=None, second_reviewer=None,
                       coordinator='coordinator', pe=FakePE())
        second = overrides.pop('second', self.second)
        options.update(overrides)
        return PC.publish(self.first, second, target=self.refs['target'],
                          inventory=self.refs['inventory'], queue=self.refs['queue'],
                          inventory_digest=self.refs['inventory_digest'], **options)

    def test_two_reviewers_publish_only_supported_entries(self):
        report = self.publish(pe=self.pe)
        catalog = report['catalog']
        self.assertEqual([BASE + 0x10], [entry['entry_va'] for entry in catalog['entries']])
        self.assertEqual(0x10, catalog['entries'][0]['rva'])
        self.assertEqual(['reviewer-a', 'reviewer-b'], catalog['entries'][0]['reviewers'])
        self.assertIn('does not support', report['skipped'][0]['reason'])
        self.assertEqual(['reviewer-a', 'reviewer-b'],
                         [catalog['reviewers']['primary'], catalog['reviewers']['second']])
        self.assertEqual(4, len(self.pe.calls))  # two documents, two static anchors each
        digests = [item['digest'] for item in catalog['entries'][0]['evidence']
                   if item['kind'] == 'static']
        self.assertEqual(2, len(digests))
        self.assertTrue(all(len(value) == 64 for value in digests))
        self.assertTrue(catalog['summary']['pe_verified'])
        self.assertEqual('queue', catalog['batch_source'])
        self.assertEqual(report, self.publish(pe=FakePE()))

    def test_distinct_explicit_reviewers_and_coordinator(self):
        with self.assertRaisesRegex(RS.ValidationError, 'distinct'):
            self.publish(second=proposal(reviewer='reviewer-a'),
                         second_reviewer='reviewer-a')
        with self.assertRaisesRegex(RS.ValidationError, 'second reviewer must be provided'):
            self.publish(second_reviewer=None, second=proposal(reviewer=None))
        with self.assertRaisesRegex(RS.ValidationError, 'coordinator'):
            self.publish(coordinator='reviewer-b')
        with self.assertRaisesRegex(RS.ValidationError, 'disagrees'):
            self.publish(primary_reviewer='someone-else')

    def test_independent_decision_must_match(self):
        self.second['rows'][0]['category'] = 'input'
        with self.assertRaisesRegex(RS.ValidationError, 'decision mismatch'):
            self.publish()

    def test_each_reviewer_needs_a_static_range(self):
        self.second['rows'][0]['evidence'] = [
            {'kind': 'history', 'source': 'remake', 'path': 'docs/a.md', 'line': 5}]
        self.second['rows'][1]['outcome'] = 'supported'
        report = self.publish()
        self.assertEqual([BASE + 0x30],
                         [entry['entry_va'] for entry in report['catalog']['entries']])
        self.assertEqual(1, len(report['skipped']))
        self.assertIn('static range', report['skipped'][0]['reason'])

    def test_no_supported_entries_is_rejected(self):
        self.first['rows'][0]['outcome'] = 'unknown'
        with self.assertRaisesRegex(RS.ValidationError, 'no independently supported'):
            self.publish()

    def test_invalid_second_review_evidence_is_rejected(self):
        self.second['rows'][0]['evidence'].append(
            {'kind': 'history', 'source': 'legacy', 'path': 'docs/b.md', 'line': 9})
        with self.assertRaisesRegex(RS.ValidationError, 'history anchor'):
            self.publish()

    def test_publication_requires_pinned_pe(self):
        with self.assertRaisesRegex(RS.ValidationError, 'pinned PE verifier'):
            self.publish(pe=None)
        report = self.publish(pe=None, require_pe=False)
        self.assertFalse(report['catalog']['summary']['pe_verified'])

    def test_category_only_when_both_reviewers_omit_name(self):
        self.first['rows'][0]['name'] = None
        self.second['rows'][0]['name'] = None
        entry = self.publish()['catalog']['entries'][0]
        self.assertEqual('rendering', entry['category'])
        self.assertIsNone(entry['name'])

    def test_name_disagreement_is_never_silently_accepted(self):
        self.second['rows'][0]['name'] = 'mbaa_other_name'
        self.second['rows'][1]['outcome'] = 'supported'
        report = self.publish()
        self.assertEqual([BASE + 0x30],
                         [entry['entry_va'] for entry in report['catalog']['entries']])
        self.assertIn('name disagreement', report['skipped'][0]['reason'])
        selected = self.publish(name_disagreement='category-only')
        entry = selected['catalog']['entries'][0]
        self.assertEqual('rendering', entry['category'])
        self.assertIsNone(entry['name'])
        self.assertEqual('category-only', entry['name_disagreement']['resolution'])
        self.assertEqual([BASE + 0x10], selected['name_disagreements'])
        self.first['rows'][0]['category'] = None
        self.first['rows'][0]['name'] = None
        self.second['rows'][0]['category'] = None
        self.second['rows'][0]['name'] = None
        report = self.publish()
        self.assertEqual([BASE + 0x30],
                         [entry['entry_va'] for entry in report['catalog']['entries']])
        self.assertIn('no accepted category', report['skipped'][0]['reason'])

    def test_docs_without_reviewer_use_explicit_cli_identities(self):
        first, second = proposal(), proposal([row(0x10), row(0x30)])
        report = PC.publish(first, second, coordinator='coordinator',
                            primary_reviewer='worker-a', second_reviewer='reviewer-b',
                            pe=FakePE(),
                            **{key: self.refs[key]
                               for key in ('target', 'inventory', 'queue')})
        self.assertEqual(['worker-a', 'reviewer-b'],
                         [report['catalog']['entries'][0]['reviewers'][0],
                          report['catalog']['entries'][0]['reviewers'][1]])


class CliTest(unittest.TestCase):
    def run_cli(self, script, *arguments):
        return subprocess.run([sys.executable, str(script), *arguments],
                              capture_output=True, text=True)

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.directory = Path(self.temporary.name)
        self.addCleanup(self.temporary.cleanup)
        self.files = {}
        for name, value in (('proposal.json', proposal(reviewer='reviewer-a')),
                            ('review.json', proposal(reviewer='reviewer-b')),
                            ('target.json', TARGET), ('inventory.json', inventory()),
                            ('queue.json', queue())):
            path = self.directory / name
            path.write_text(json.dumps(value), encoding='utf-8')
            self.files[name] = path

    def common(self, *extra):
        return [str(self.files[name]) for name in
                ('proposal.json', 'review.json', 'target.json', 'inventory.json', 'queue.json')], extra

    def test_review_schema_cli(self):
        result = self.run_cli(REVIEW, '--help')
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn('--structure-only', result.stdout)
        arguments, _ = self.common()
        result = self.run_cli(REVIEW, '--proposal', arguments[0], '--queue', arguments[4],
                              '--inventory', arguments[3], '--target', arguments[2])
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertTrue(json.loads(result.stdout)['checks']['static_ranges'])
        result = self.run_cli(REVIEW, '--proposal', arguments[0], '--structure-only')
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertFalse(json.loads(result.stdout)['checks']['pin'])

    def test_review_schema_cli_accepts_external_batch_file(self):
        auth = self.directory / 'auth.json'
        auth.write_text(json.dumps({
            'batch_id': 'discovery-001',
            'entries': [{'entry_va': BASE + 0x10, 'rva': 0x10}],
        }), encoding='utf-8')
        document = {'batch_id': 'discovery-001', 'rows': [row(evidence=[
            {'kind': 'static', 'va_start': BASE + 0x10, 'va_end': BASE + 0x12}])]}
        path = self.directory / 'discovery.json'
        path.write_text(json.dumps(document), encoding='utf-8')
        result = self.run_cli(REVIEW, '--proposal', str(path), '--batch-file', str(auth),
                              '--target', str(self.files['target.json']),
                              '--inventory', str(self.files['inventory.json']))
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertFalse(json.loads(result.stdout)['checks']['queue_pin'])

    def test_publication_cli_requires_explicit_second_review(self):
        arguments, _ = self.common()
        result = self.run_cli(PUBLISH, '--proposal', arguments[0], '--coordinator', 'c',
                              '--second-reviewer', 'reviewer-b')
        self.assertEqual(2, result.returncode)
        self.assertIn('second-review', result.stderr)

    def test_publication_cli_dry_run_and_output_guard(self):
        arguments, _ = self.common()
        base = ['--proposal', arguments[0], '--second-review', arguments[1],
                '--coordinator', 'coordinator', '--second-reviewer', 'reviewer-b',
                '--target', arguments[2], '--inventory', arguments[3],
                '--queue', arguments[4]]
        result = self.run_cli(PUBLISH, *base)
        self.assertEqual(0, result.returncode, result.stderr)
        payload = json.loads(result.stdout)
        self.assertEqual('built', payload['status'])
        self.assertEqual(2, len(payload['catalog']['entries']))
        result = self.run_cli(PUBLISH, *base, '--output', str(self.directory / 'out.json'))
        self.assertEqual(2, result.returncode)  # outside local-data/
        self.assertFalse((self.directory / 'out.json').exists())
        result = self.run_cli(PUBLISH, *base, '--output', str(RS.LOCAL_DATA / 'never-written.json'))
        self.assertEqual(2, result.returncode)  # no --exe means no publication
        self.assertIn('--exe', result.stderr)
        self.assertFalse((RS.LOCAL_DATA / 'never-written.json').exists())


if __name__ == '__main__':
    unittest.main()
