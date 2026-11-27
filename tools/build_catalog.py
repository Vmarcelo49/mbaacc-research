#!/usr/bin/env python3
"""Build the published function catalog from accepted ledger decisions.

Publication stays explicit: this tool only writes catalog files with --apply.
Every entry goes through publish_catalog.publish(), so both decisions must be
supported, their agreed conclusion must match the ledger consensus, and every
static anchor must verify against the pinned executable.

Tie-broken items use the two decisions that actually agreed (an original
reviewer plus the blind tiebreak reviewer), never a pair that disagreed.
"""

import argparse
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import sqlite3
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ledger as L  # noqa: E402
import publish_catalog as PC  # noqa: E402
import review_schema as RS  # noqa: E402
import static_witness as SW  # noqa: E402


CATALOG_DIR = RS.ROOT / 'catalog'
ENTRIES_FILE = CATALOG_DIR / 'entries.json'
INDEX_FILE = CATALOG_DIR / 'index.json'


class BuildError(Exception):
    """The ledger or pinned inputs cannot support a publication."""


def _sha256(path):
    digest = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


def _row(submission):
    document = json.loads(submission['document'])
    rows = document.get('rows', [])
    if len(rows) != 1:
        raise BuildError(f'submission {submission["submission_id"]} has {len(rows)} rows')
    return rows[0]


def agreeing_pair(item, submissions):
    """Return (primary submission, second submission, agreed conclusion).

    Returns ``(None, None, reason)`` when the item cannot be published. A
    tie-broken item is published only from the original decision that agreed
    with the blind third decision; the untouched, disagreeing review is never
    presented as a second supporting opinion.
    """
    agreed = json.loads(item['consensus']) if item['consensus'] else None
    if not agreed or agreed.get('outcome') != 'supported':
        return None, None, 'agreed outcome is not supported'
    original = submissions.get(item['proposal_id'])
    review = submissions.get(item['review_id'])
    if original is None or review is None:
        return None, None, 'missing original decision document'
    primary, second = original, review
    if item['tiebreak_id']:
        third = submissions.get(item['tiebreak_id'])
        if third is None:
            return None, None, 'missing tiebreak decision document'
        primary = None
        for earlier in (original, review):
            candidate, conflicts = L.consensus(_row(earlier), _row(third))
            if not conflicts and L.canonical(candidate) == L.canonical(agreed):
                primary = earlier
                break
        if primary is None:
            return None, None, 'no original decision agrees with the tiebreak'
        second = third
    if primary['reviewer'] == second['reviewer']:
        return None, None, 'the two decisions share a reviewer'
    return primary, second, agreed


def _agreed_row(row, agreed):
    """Keep each reviewer's own evidence but use only their agreed conclusion."""
    result = dict(row)
    result.update(agreed)
    return result


def build(args):
    db_path = L.under_local_data(Path(args.db).resolve(), '--db')
    target = RS.load_json(args.target)
    inventory = RS.load_json(args.inventory)
    pe = SW.PinnedPE.from_path(Path(args.exe), target)

    conn = sqlite3.connect(f'file:{db_path}?mode=ro', uri=True)
    conn.row_factory = sqlite3.Row
    try:
        identity_row = conn.execute("SELECT value FROM meta WHERE key = 'identity'").fetchone()
        if identity_row is None:
            raise BuildError('ledger has no identity record')
        identity = json.loads(identity_row['value'])
        if (identity['target_id'] != target['target_id']
                or identity['executable_sha256'] != target['executable']['sha256']
                or identity['image_base'] != pe.image_base):
            raise BuildError('ledger identity does not match the pinned target')
        inventory_digest = _sha256(args.inventory)
        if (identity['inventory_sha256'] != inventory_digest
                or inventory.get('target_id') != target['target_id']):
            raise BuildError('ledger identity does not match the pinned inventory')

        submissions = {row['submission_id']: row
                       for row in conn.execute('SELECT * FROM submissions')}
        items = conn.execute("SELECT * FROM items WHERE status = 'accepted' ORDER BY seq").fetchall()
    finally:
        conn.close()

    groups = defaultdict(list)
    rejected = Counter()
    for item in items:
        primary, second, agreed = agreeing_pair(item, submissions)
        if primary is None:
            rejected[agreed] += 1
            continue
        key = (item['batch_id'], primary['reviewer'], second['reviewer'])
        groups[key].append((item, agreed, _row(primary), _row(second)))

    entries = []
    skipped = Counter()
    failed_groups = []
    for (batch_id, primary_reviewer, second_reviewer), rows in sorted(groups.items()):
        proposal_doc = {
            'schema_version': RS.SCHEMA_VERSION,
            'kind': 'proposal',
            'batch_id': batch_id,
            'rows': [_agreed_row(row, agreed) for _, agreed, row, _ in rows],
        }
        review_doc = {
            'schema_version': RS.SCHEMA_VERSION,
            'kind': 'review',
            'batch_id': batch_id,
            'rows': [_agreed_row(row, agreed) for _, agreed, _, row in rows],
        }
        authorization = {
            'schema_version': RS.SCHEMA_VERSION,
            'target_id': identity['target_id'],
            'executable_sha256': identity['executable_sha256'],
            'image_base': identity['image_base'],
            'inventory_sha256': inventory_digest,
            'candidates': [],
            'review_batches': [{'batch_id': batch_id, 'entries': [
                {'entry_va': item['entry_va'], 'rva': item['rva']}
                for item, _, _, _ in rows]}],
        }
        try:
            report = PC.publish(
                proposal_doc, review_doc,
                coordinator=args.coordinator,
                target=target, inventory=inventory, queue=authorization,
                primary_reviewer=primary_reviewer, second_reviewer=second_reviewer,
                inventory_digest=inventory_digest, pe=pe,
                name_disagreement='skip',
            )
        except RS.ValidationError as exc:
            skipped[f'validation: {exc}'] += len(rows)
            failed_groups.append({
                'batch_id': batch_id,
                'primary': primary_reviewer,
                'second': second_reviewer,
                'entry_vas': [item['entry_va'] for item, _, _, _ in rows],
                'error': str(exc),
            })
            continue
        catalog = report['catalog']
        entries.extend(catalog['entries'])
        for item in report['skipped']:
            skipped[item['reason']] += 1

    entries.sort(key=lambda entry: entry['entry_va'])
    vas = [entry['entry_va'] for entry in entries]
    if len(vas) != len(set(vas)):
        raise BuildError('the same entry was published more than once')

    names = {function['entry_va']: function['name'] for function in inventory['functions']}
    summary = {
        'published_entries': len(entries),
        'named_entries': sum(bool(entry['name']) for entry in entries),
        'reviewer_pairs': len(groups),
        'pe_verified': True,
        'skipped_entries': sum(skipped.values()) + sum(rejected.values()),
    }
    catalog_doc = {
        'schema_version': RS.SCHEMA_VERSION,
        'kind': 'published_catalog',
        'target_id': target['target_id'],
        'executable_sha256': target['executable']['sha256'],
        'image_base': pe.image_base,
        'inventory_sha256': inventory_digest,
        'ledger_sha256': _sha256(db_path),
        'coordinator': args.coordinator,
        'generator': 'tools/build_catalog.py',
        'summary': summary,
        'entries': entries,
    }
    index_doc = {
        'schema_version': RS.SCHEMA_VERSION,
        'kind': 'catalog_index',
        'target_id': target['target_id'],
        'executable_sha256': target['executable']['sha256'],
        'image_base': pe.image_base,
        'entries': [
            {'entry_va': entry['entry_va'], 'rva': entry['rva'],
             'ghidra_name': names.get(entry['entry_va']), 'category': entry['category'],
             'name': entry['name'], 'origin': entry['origin'],
             'reviewers': entry['reviewers']}
            for entry in entries
        ],
    }
    report = {
        'summary': summary,
        'rejected': dict(sorted(rejected.items())),
        'skipped': dict(sorted(skipped.items())),
        'failed_groups': failed_groups,
        'categories': dict(sorted(Counter(entry['category'] for entry in entries).items(),
                                  key=lambda pair: (-pair[1], str(pair[0])))),
    }
    if args.apply:
        _atomic_write(ENTRIES_FILE, catalog_doc)
        _atomic_write(INDEX_FILE, index_doc)
        report['written'] = [str(ENTRIES_FILE.relative_to(RS.ROOT)),
                             str(INDEX_FILE.relative_to(RS.ROOT))]
    else:
        report['written'] = []
        report['note'] = 'dry run; pass --apply to write catalog/'
    return report


def _atomic_write(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + '.tmp')
    temporary.write_text(RS.canonical_json(value) + '\n', encoding='utf-8')
    temporary.replace(path)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--db', type=Path, default=RS.LOCAL_DATA / 'ledger' / 'main.sqlite3')
    parser.add_argument('--target', type=Path, default=RS.TARGET)
    parser.add_argument('--inventory', type=Path, default=RS.DEFAULT_INVENTORY)
    parser.add_argument('--exe', type=Path, required=True, help='pinned executable for PE checks')
    parser.add_argument('--coordinator', required=True, help='coordinator identity')
    parser.add_argument('--apply', action='store_true', help='write catalog/entries.json and index.json')
    args = parser.parse_args(argv)
    try:
        result = build(args)
    except (BuildError, RS.ValidationError, ValueError, OSError, sqlite3.Error) as exc:
        parser.exit(1, f'build_catalog: {exc}\n')
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
