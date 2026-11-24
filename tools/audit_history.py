#!/usr/bin/env python3
"""Verify historical triage coverage and the bytes behind cited source lines."""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path, PurePosixPath
import subprocess
import sys

from review_schema import validate_document

ROOT = Path(__file__).resolve().parents[1]


def read_json(path):
    return json.loads(Path(path).read_bytes())


def source_lines(root, snapshot, relative):
    path = PurePosixPath(relative)
    if not path.parts or path.is_absolute() or '..' in path.parts:
        raise ValueError(f'invalid history path: {relative!r}')
    expected = snapshot['files'][relative]
    if expected['origin'] == 'commit':
        revision = snapshot['revision']
        if len(revision) not in (40, 64) or any(ch not in '0123456789abcdef' for ch in revision):
            raise ValueError('invalid source revision')
        data = subprocess.run(['git', '-C', str(root), 'show', f'{revision}:{relative}'],
                              capture_output=True, check=True, timeout=25).stdout
    elif expected['origin'] == 'worktree':
        absolute = (root / relative).resolve()
        if not absolute.is_relative_to(root.resolve()):
            raise ValueError(f'worktree citation escapes checkout: {relative!r}')
        data = absolute.read_bytes()
    else:
        raise ValueError(f'unknown source origin for {relative!r}')
    if hashlib.sha256(data).hexdigest() != expected['sha256']:
        raise ValueError(f'source changed since queue snapshot: {relative}')
    return data.decode('utf-8-sig').splitlines()


def audit(reviews, queue, inventory, target, inventory_digest, roots, phases):
    cache = {}
    report = {}
    for phase in phases:
        counts = Counter()
        for batch in queue['review_batches']:
            if batch['stage'] != phase:
                continue
            batch_id = batch['batch_id']
            proposal = read_json(reviews / f'{batch_id}.json')
            if proposal['batch_id'] != batch_id:
                raise ValueError(f'file must contain the matching batch {batch_id}')
            validate_document(proposal, queue=queue, inventory=inventory, target=target,
                              inventory_digest=inventory_digest)
            counts['batches'] += 1
            for row in proposal['rows']:
                counts['entries'] += 1
                counts[row['outcome']] += 1
                counts['named_proposals'] += row['name'] is not None
                counts['categorized_proposals'] += row['category'] not in (None, 'unknown')
                if row['outcome'] == 'supported' and not row['evidence']:
                    raise ValueError(f'{batch_id} {row["entry_va"]:#x}: missing evidence')
                for anchor in row['evidence']:
                    if anchor['kind'] != 'history':
                        continue
                    source, path, line = anchor['source'], anchor['path'], anchor['line']
                    key = (source, path)
                    if key not in cache:
                        cache[key] = source_lines(roots[source], queue['sources'][source], path)
                    if not 1 <= line <= len(cache[key]):
                        raise ValueError(f'{source}:{path}:{line} is outside the cited file')
                    counts['checked_history_anchors'] += 1
        report[phase] = dict(sorted(counts.items()))
    return {'phases': report, 'source_files_hash_checked': len(cache),
            'interpretations_accepted': 0}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--reviews', type=Path, default=ROOT/'local-data'/'reviews')
    parser.add_argument('--queue', type=Path, default=ROOT/'local-data'/'queue'/'queue.json')
    parser.add_argument('--inventory', type=Path, default=ROOT/'local-data'/'inventory.json')
    parser.add_argument('--remake', type=Path, required=True)
    parser.add_argument('--legacy', type=Path, required=True)
    parser.add_argument('--phase', choices=('remake', 'legacy', 'address_hints'), action='append')
    args = parser.parse_args(argv)
    try:
        inventory = args.inventory.read_bytes()
        report = audit(args.reviews, read_json(args.queue), json.loads(inventory),
                       read_json(ROOT/'targets'/'mbaacc-107-rev140.json'),
                       hashlib.sha256(inventory).hexdigest(),
                       {'remake': args.remake, 'legacy': args.legacy},
                       args.phase or ('remake', 'legacy', 'address_hints'))
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        print(f'audit_history: {exc}', file=sys.stderr)
        return 1
    print(json.dumps(report, sort_keys=True, indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
