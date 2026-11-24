#!/usr/bin/env python3
"""Validate review proposals and reviews against the pinned queue and inventory.

A decision document is intentionally small: ``{"batch_id":..., "rows":[...]}``.
Every other top-level key (``schema_version``, ``kind``, ``reviewer``,
``ledger_id``, ...) is optional and validated only when present, so documents
produced by early batch workers remain acceptable.  Structural validation is
always applied; semantic validation (batch coverage, history anchors, static
ranges and the executable pin) is opt-in through the supplied reference files.
"""

import argparse
from bisect import bisect_right
from collections import Counter
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import sys


ROOT = Path(__file__).resolve().parents[1]
LOCAL_DATA = ROOT / 'local-data'
TARGET = ROOT / 'targets' / 'mbaacc-107-rev140.json'
DEFAULT_INVENTORY = LOCAL_DATA / 'inventory.json'
DEFAULT_QUEUE = LOCAL_DATA / 'queue' / 'queue.json'

SCHEMA_VERSION = 1
MAX_VA = 2 ** 32
MAX_TEXT = 280

CATEGORIES = frozenset({
    'match_flow', 'input', 'animation', 'movement', 'collision', 'combat',
    'effects', 'rendering', 'audio', 'assets', 'ui', 'rng', 'platform', 'unknown',
})
ORIGINS = ('game', 'library', 'unknown')
OUTCOMES = ('supported', 'lead', 'unknown')
KINDS = ('proposal', 'review')
HISTORY_SOURCES = ('remake', 'legacy')

ROW_KEYS = frozenset({
    'entry_va', 'category', 'name', 'origin', 'outcome', 'summary', 'evidence', 'limits',
})
ROW_OPTIONAL_KEYS = frozenset({'technical_reviewers'})
HISTORY_KEYS = frozenset({'kind', 'source', 'path', 'line'})
STATIC_KEYS = frozenset({'kind', 'va_start', 'va_end'})

NAME_RE = re.compile(r'mbaa_[a-z0-9]+(?:_[a-z0-9]+)*\Z')
BATCH_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]*\Z')
SHA_RE = re.compile(r'[0-9a-f]{64}\Z')


class ValidationError(ValueError):
    """A decision document violates the review contract."""


def canonical_json(value):
    return json.dumps(value, sort_keys=True, indent=2, ensure_ascii=True, allow_nan=False) + '\n'


def digest(value):
    return hashlib.sha256(canonical_json(value).encode('utf-8')).hexdigest()


def document_digest(doc):
    return digest(doc)


def evidence_signature(item):
    """Exact, order-stable identity of one evidence anchor."""
    if item['kind'] == 'history':
        return ('history', item['source'], item['path'], item['line'])
    return ('static', item['va_start'], item['va_end'])


def decision_signature(row):
    """The independently reviewable conclusion carried by a row."""
    return (row['category'], row['name'], row['origin'], row['outcome'])


def load_json(path):
    return json.loads(Path(path).read_bytes())


def _is_int(value):
    return type(value) is int


def _text(value, label, *, allow_empty=True):
    if not isinstance(value, str):
        raise ValidationError(f'{label} must be a string')
    if len(value) > MAX_TEXT:
        raise ValidationError(f'{label} exceeds {MAX_TEXT} characters')
    if not allow_empty and not value.strip():
        raise ValidationError(f'{label} must not be empty')
    return value


def normalize_va(value):
    """Accept both the queue's hex strings and integer VAs."""
    if _is_int(value):
        va = value
    elif isinstance(value, str) and re.fullmatch(r'0x[0-9a-fA-F]{1,8}', value):
        va = int(value, 16)
    else:
        raise ValidationError(f'invalid entry VA {value!r}')
    if not 0 <= va < MAX_VA:
        raise ValidationError(f'entry VA out of range {value!r}')
    return va


def _validate_evidence(item, label):
    if not isinstance(item, dict):
        raise ValidationError(f'{label} must be an object')
    kind = item.get('kind')
    if kind == 'history':
        if set(item) != HISTORY_KEYS:
            raise ValidationError(f'{label} history anchor needs exactly {sorted(HISTORY_KEYS)}')
        source = item['source']
        if source not in HISTORY_SOURCES:
            raise ValidationError(f'{label} has invalid history source {source!r}')
        path = item['path']
        if not isinstance(path, str) or not path:
            raise ValidationError(f'{label} has invalid history path')
        relative = PurePosixPath(path)
        if (relative.is_absolute() or not relative.parts or '..' in relative.parts
                or relative.as_posix() != path):
            raise ValidationError(f'{label} history path must be a relative POSIX path')
        line = item['line']
        if not _is_int(line) or line < 1:
            raise ValidationError(f'{label} has invalid history line')
        return {'kind': 'history', 'source': source, 'path': path, 'line': line}
    if kind == 'static':
        if set(item) != STATIC_KEYS:
            raise ValidationError(f'{label} static anchor needs exactly {sorted(STATIC_KEYS)}')
        start, end = item['va_start'], item['va_end']
        if not (_is_int(start) and _is_int(end) and 0 <= start < end < MAX_VA):
            raise ValidationError(f'{label} has invalid static range')
        return {'kind': 'static', 'va_start': start, 'va_end': end}
    raise ValidationError(f'{label} has unknown evidence kind {kind!r}')


def _validate_row(row, index):
    label = f'rows[{index}]'
    if not isinstance(row, dict):
        raise ValidationError(f'{label} must be an object')
    missing = ROW_KEYS - set(row)
    if missing:
        raise ValidationError(f'{label} missing {sorted(missing)}')
    unknown = set(row) - ROW_KEYS - ROW_OPTIONAL_KEYS
    if unknown:
        raise ValidationError(f'{label} has unknown keys {sorted(unknown)}')

    entry_va = row['entry_va']
    if not _is_int(entry_va) or not 0 <= entry_va < MAX_VA:
        raise ValidationError(f'{label} entry_va must be an integer VA')

    category = row['category']
    if category is not None and (not isinstance(category, str) or category not in CATEGORIES):
        raise ValidationError(f'{label} has invalid category {category!r}')
    name = row['name']
    if name is not None and (not isinstance(name, str) or not NAME_RE.fullmatch(name)):
        raise ValidationError(f'{label} has invalid name {name!r}')
    if row['origin'] not in ORIGINS:
        raise ValidationError(f'{label} has invalid origin {row["origin"]!r}')
    if row['outcome'] not in OUTCOMES:
        raise ValidationError(f'{label} has invalid outcome {row["outcome"]!r}')

    summary = _text(row['summary'], f'{label}.summary')
    limits = _text(row['limits'], f'{label}.limits')
    evidence = row['evidence']
    if not isinstance(evidence, list):
        raise ValidationError(f'{label}.evidence must be a list')
    anchors = [_validate_evidence(item, f'{label}.evidence[{i}]')
               for i, item in enumerate(evidence)]
    reviewers = row.get('technical_reviewers', [])
    if (not isinstance(reviewers, list)
            or any(not isinstance(item, str) or not item.strip() for item in reviewers)):
        raise ValidationError(f'{label}.technical_reviewers must be a list of names')
    return {
        'entry_va': entry_va,
        'category': category,
        'name': name,
        'origin': row['origin'],
        'outcome': row['outcome'],
        'summary': summary,
        'limits': limits,
        'evidence': anchors,
        'technical_reviewers': list(reviewers),
    }


def validate_structure(doc):
    """Validate the canonical contract; return normalized rows and metadata."""
    if not isinstance(doc, dict):
        raise ValidationError('decision document must be a JSON object')
    if 'batch_id' not in doc or 'rows' not in doc:
        raise ValidationError('decision document requires batch_id and rows')
    batch_id = doc['batch_id']
    if not isinstance(batch_id, str) or not BATCH_RE.fullmatch(batch_id):
        raise ValidationError('invalid batch_id')
    if 'schema_version' in doc and (not _is_int(doc['schema_version'])
                                    or doc['schema_version'] != SCHEMA_VERSION):
        raise ValidationError('unsupported schema_version')
    if 'kind' in doc and doc['kind'] not in KINDS:
        raise ValidationError('invalid kind')
    for key in ('reviewer', 'ledger_id'):
        if key in doc and (not isinstance(doc[key], str) or not doc[key].strip()):
            raise ValidationError(f'invalid {key}')

    rows = doc['rows']
    if not isinstance(rows, list) or not rows:
        raise ValidationError('rows must be a non-empty list')
    normalized = []
    seen = set()
    for index, row in enumerate(rows):
        item = _validate_row(row, index)
        if item['entry_va'] in seen:
            raise ValidationError(f'duplicate entry_va {item["entry_va"]:#x} in rows')
        seen.add(item['entry_va'])
        normalized.append(item)
    return {
        'schema_version': doc.get('schema_version', SCHEMA_VERSION),
        'kind': doc.get('kind'),
        'reviewer': doc.get('reviewer'),
        'ledger_id': doc.get('ledger_id'),
        'batch_id': batch_id,
        'rows': normalized,
    }


class PinIndex:
    """Entry points and half-open body ranges of the pinned inventory."""

    def __init__(self, inventory, target):
        if not isinstance(target, dict) or not isinstance(target.get('executable'), dict):
            raise ValidationError('invalid target manifest')
        executable = target['executable']
        base = executable.get('image_base')
        base = int(base, 16) if isinstance(base, str) else base
        sha = executable.get('sha256')
        if not _is_int(base) or not 0 <= base < MAX_VA:
            raise ValidationError('invalid target image base')
        if not isinstance(sha, str) or not SHA_RE.fullmatch(sha):
            raise ValidationError('invalid target SHA-256')
        self.image_base, self.sha256, self.target_id = base, sha, target.get('target_id')
        if (not isinstance(inventory, dict)
                or inventory.get('schema_version') != SCHEMA_VERSION
                or inventory.get('target_id') != self.target_id
                or inventory.get('executable_sha256') != self.sha256
                or self.base_or_none(inventory) != base):
            raise ValidationError('inventory does not match the pinned executable')

        self.entries = {}
        ranges = []
        for function in inventory.get('functions', []):
            if not isinstance(function, dict):
                raise ValidationError('invalid inventory function')
            va, rva = function.get('entry_va'), function.get('rva')
            if not _is_int(va) or not base <= va < MAX_VA:
                raise ValidationError('invalid inventory entry VA')
            if not _is_int(rva) or rva != va - base:
                raise ValidationError(f'inconsistent inventory RVA at {va:#x}')
            body = function.get('body_ranges')
            if not isinstance(body, list) or not body:
                raise ValidationError(f'missing body ranges at {va:#x}')
            converted = []
            for pair in body:
                if (not isinstance(pair, list) or len(pair) != 2
                        or not all(_is_int(value) for value in pair)):
                    raise ValidationError(f'invalid body range at {va:#x}')
                start, end = pair
                if not base <= start < end <= MAX_VA:
                    raise ValidationError(f'invalid body range at {va:#x}')
                converted.append((start, end))
                ranges.append((start, end, va))
            if not any(start <= va < end for start, end in converted):
                raise ValidationError(f'body does not contain entry {va:#x}')
            if va in self.entries:
                raise ValidationError(f'duplicate inventory entry {va:#x}')
            self.entries[va] = {'rva': rva, 'body_ranges': tuple(converted),
                                'is_thunk': function.get('is_thunk') is True}
        ranges.sort()
        for (_, previous_end, _), (start, _, _) in zip(ranges, ranges[1:]):
            if previous_end > start:
                raise ValidationError('overlapping inventory function bodies')
        self.ranges, self.starts = ranges, [item[0] for item in ranges]

    @staticmethod
    def base_or_none(inventory):
        value = inventory.get('image_base') if isinstance(inventory, dict) else None
        return int(value, 16) if isinstance(value, str) else value

    def resolve(self, va):
        if va in self.entries:
            return 'entry', va
        position = bisect_right(self.starts, va) - 1
        if position >= 0:
            _, end, owner = self.ranges[position]
            if va < end:
                return 'interior', owner
        return 'unresolved', None


def load_batch_authorization(path):
    """Load a queue-shaped file or a minimal external discovery authorization."""
    document = load_json(path)
    if not isinstance(document, dict):
        raise ValidationError('batch authorization must be a JSON object')
    if 'review_batches' in document:
        return document
    if 'batch_id' in document and isinstance(document.get('entries'), list):
        return {
            'schema_version': document.get('schema_version', SCHEMA_VERSION),
            'review_batches': [{'batch_id': document['batch_id'],
                                'entries': document['entries']}],
            'candidates': document.get('candidates', []),
            **({key: document[key] for key in
                ('target_id', 'executable_sha256', 'image_base', 'inventory_sha256')
                if key in document}),
        }
    raise ValidationError('batch authorization needs review_batches or batch_id+entries')


def check_queue_pin(queue, target):
    """Verify a queue pin; return False for minimal external authorizations."""
    if not isinstance(queue, dict):
        raise ValidationError('queue must be a JSON object')
    pin_fields = ('target_id', 'executable_sha256', 'image_base')
    if not any(field in queue for field in pin_fields):
        return False
    if queue.get('schema_version') != SCHEMA_VERSION or not all(
            field in queue for field in pin_fields):
        raise ValidationError('unsupported queue schema')
    executable = target['executable']
    base = executable['image_base']
    base = int(base, 16) if isinstance(base, str) else base
    if (queue.get('target_id') != target.get('target_id')
            or queue.get('executable_sha256') != executable['sha256']
            or PinIndex.base_or_none(queue) != base):
        raise ValidationError('queue does not match the pinned executable')
    return True


def validate_coverage(doc, queue):
    """Require the rows to cover the batch exactly, once per entry."""
    batches = queue.get('review_batches')
    if not isinstance(batches, list):
        raise ValidationError('queue has no review_batches')
    batch = next((item for item in batches
                  if isinstance(item, dict) and item.get('batch_id') == doc['batch_id']), None)
    if batch is None:
        raise ValidationError(f'unknown batch_id {doc["batch_id"]!r}')
    expected = {normalize_va(item['entry_va'] if isinstance(item, dict) else item)
                for item in batch.get('entries', [])}
    actual = [row['entry_va'] for row in doc['rows']]
    if len(actual) != len(set(actual)):
        raise ValidationError('duplicate entry_va in rows')
    missing, extra = expected - set(actual), set(actual) - expected
    if missing or extra:
        raise ValidationError(
            f'batch coverage mismatch for {doc["batch_id"]}: '
            f'missing {sorted(f"{va:#x}" for va in missing)}, '
            f'extra {sorted(f"{va:#x}" for va in extra)}')
    return batch


def validate_history_anchors(rows, queue):
    """Every history anchor must be a real reference of that queued entry."""
    anchors = {}
    for candidate in queue.get('candidates', []):
        if not isinstance(candidate, dict) or 'entry_va' not in candidate:
            raise ValidationError('invalid queue candidate')
        va = normalize_va(candidate['entry_va'])
        found = set()
        references = candidate.get('references', [])
        if not isinstance(references, list):
            raise ValidationError(f'invalid queue references at {va:#x}')
        for reference in references:
            if not isinstance(reference, dict):
                raise ValidationError(f'invalid queue reference at {va:#x}')
            source, path, line = (reference.get('source'), reference.get('path'),
                                  reference.get('line'))
            if source in HISTORY_SOURCES and isinstance(path, str) and _is_int(line):
                found.add((source, path, line))
        anchors[va] = found
    count = 0
    for row in rows:
        for item in row['evidence']:
            if item['kind'] != 'history':
                continue
            key = (item['source'], item['path'], item['line'])
            if key not in anchors.get(row['entry_va'], set()):
                raise ValidationError(
                    f'history anchor {key} is not in the queue for entry {row["entry_va"]:#x}')
            count += 1
    return count


def validate_static_ranges(rows, index, *, pe=None):
    """Static anchors must lie inside the entry's pinned body, half-open."""
    digests = {}
    for row in rows:
        va = row['entry_va']
        function = index.entries.get(va)
        if function is None:
            raise ValidationError(f'entry {va:#x} is not in the pinned inventory')
        for item in row['evidence']:
            if item['kind'] != 'static':
                continue
            start, end = item['va_start'], item['va_end']
            if not any(lo <= start and end <= hi for lo, hi in function['body_ranges']):
                raise ValidationError(
                    f'static range [{start:#x}, {end:#x}) is outside the body of {va:#x}')
            if (index.resolve(start)[1] != va or index.resolve(end - 1)[1] != va):
                raise ValidationError(
                    f'static range [{start:#x}, {end:#x}) crosses a function boundary at {va:#x}')
            if pe is not None:
                try:
                    digests[f'{va:#x}:{start:#x}-{end:#x}'] = pe.digest_va(start, end)
                except Exception as exc:  # a PE-backed verifier may reject the range
                    raise ValidationError(
                        f'PE verifier rejected [{start:#x}, {end:#x}) at {va:#x}: {exc}') from exc
    return digests


def validate_document(doc, *, queue=None, inventory=None, target=None,
                      inventory_digest=None, pe=None, require_kind=None,
                      require_reviewer=False):
    """Validate a decision document and return a deterministic report.

    Raises ValidationError on the first violation.  Reference files are
    optional; each supplied pair enables the corresponding semantic check.
    """
    normalized = validate_structure(doc)
    if require_kind is not None and normalized['kind'] != require_kind:
        raise ValidationError(f'kind must be {require_kind!r}')
    if require_reviewer and not normalized['reviewer']:
        raise ValidationError('reviewer is required')

    checks = {'structure': True, 'pin': False, 'queue_pin': False, 'batch_coverage': False,
              'history_anchors': False, 'static_ranges': False}
    index = None
    if (inventory is not None) != (target is not None):
        raise ValidationError('inventory and target must be supplied together')
    if target is not None:
        index = PinIndex(inventory, target)
        checks['pin'] = True
    if queue is not None:
        if target is None:
            raise ValidationError('queue validation requires the pinned target')
        checks['queue_pin'] = check_queue_pin(queue, target)
        if (inventory_digest is not None and queue.get('inventory_sha256') is not None
                and inventory_digest != queue['inventory_sha256']):
            raise ValidationError('inventory digest does not match the queue pin')
        validate_coverage(normalized, queue)
        checks['batch_coverage'] = True
        history_count = validate_history_anchors(normalized['rows'], queue)
        checks['history_anchors'] = True
    else:
        history_count = sum(item['kind'] == 'history'
                            for row in normalized['rows'] for item in row['evidence'])
    if index is not None:
        static_digests = validate_static_ranges(normalized['rows'], index, pe=pe)
        checks['static_ranges'] = True
    else:
        static_digests = {}

    outcomes = Counter(row['outcome'] for row in normalized['rows'])
    return {
        'schema_version': SCHEMA_VERSION,
        'batch_id': normalized['batch_id'],
        'kind': normalized['kind'],
        'reviewer': normalized['reviewer'],
        'document_digest': document_digest(doc),
        'rows': len(normalized['rows']),
        'checks': checks,
        'counts': {
            'history_evidence': history_count,
            'static_evidence': sum(item['kind'] == 'static'
                                   for row in normalized['rows'] for item in row['evidence']),
            'supported': outcomes['supported'],
            'lead': outcomes['lead'],
            'unknown': outcomes['unknown'],
        },
        'static_digests': static_digests,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--proposal', type=Path, required=True,
                        help='decision document to validate')
    parser.add_argument('--queue', type=Path, default=DEFAULT_QUEUE)
    parser.add_argument('--batch-file', type=Path,
                        help='explicit queue-shaped or minimal discovery batch authorization')
    parser.add_argument('--inventory', type=Path, default=DEFAULT_INVENTORY)
    parser.add_argument('--target', type=Path, default=TARGET)
    parser.add_argument('--inventory-digest', help='expected SHA-256 of the inventory file bytes')
    parser.add_argument('--structure-only', action='store_true',
                        help='skip queue/inventory/pin checks')
    args = parser.parse_args(argv)
    try:
        doc = load_json(args.proposal)
        references = {}
        if not args.structure_only:
            references = {
                'queue': (load_batch_authorization(args.batch_file) if args.batch_file
                          else load_json(args.queue)),
                'inventory': load_json(args.inventory),
                'target': load_json(args.target),
                'inventory_digest': args.inventory_digest,
            }
        report = validate_document(doc, **references)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f'review_schema: {exc}', file=sys.stderr)
        return 1
    print(canonical_json(report), end='')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
