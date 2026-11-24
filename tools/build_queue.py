#!/usr/bin/env python3
"""Resolve historical evidence against a pinned function inventory."""

import argparse
from bisect import bisect_right
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import sys
from tempfile import NamedTemporaryFile


ROOT = Path(__file__).resolve().parents[1]
LOCAL_DATA = ROOT / 'local-data'
TARGET = ROOT / 'targets' / 'mbaacc-107-rev140.json'
SOURCE_ORDER = ('remake', 'legacy')
SALIENT_KINDS = frozenset({'symbol', 'label'})
REFERENCE_KINDS = SALIENT_KINDS | {'address'}
RESOLUTIONS = ('entry', 'interior', 'unresolved')
HEX_SHA = re.compile(r'[0-9a-f]{64}')
GIT_HASH = re.compile(r'(?:[0-9a-f]{40}|[0-9a-f]{64})')


def canonical_json(value):
    return json.dumps(value, sort_keys=True, indent=2, ensure_ascii=True, allow_nan=False) + '\n'


def review_batches(queue, batch_size):
    if batch_size < 1:
        raise ValueError('batch size must be positive')
    groups = []
    for stage in queue['review_order']:
        rows = [row for row in queue['candidates'] if row['stage'] == stage]
        for index in range(0, len(rows), batch_size):
            functions = rows[index:index + batch_size]
            groups.append({
                'batch_id': f'{stage}-{index // batch_size + 1:03d}',
                'stage': stage,
                'entries': [{
                    'entry_va': f"0x{row['entry_va']:08x}",
                    'rva': f"0x{row['rva']:08x}",
                    'historical_names': row['historical_name_candidates'],
                    'references': len(row['references']),
                } for row in functions],
            })
    return groups


def atomic_write(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        with NamedTemporaryFile(mode='w', encoding='utf-8', newline='\n',
                                dir=path.parent, delete=False) as stream:
            temporary = Path(stream.name)
            stream.write(canonical_json(value))
        temporary.replace(path)
    finally:
        if temporary is not None and temporary.exists():
            temporary.unlink()


class FunctionIndex:
    def __init__(self, inventory, target):
        executable = target['executable']
        self.image_base = int(executable['image_base'], 16)
        self.sha256 = executable['sha256']
        if (inventory['schema_version'] != 1 or inventory['target_id'] != target['target_id']
                or inventory['executable_sha256'] != self.sha256
                or inventory['image_base'] != self.image_base):
            raise ValueError('inventory does not match the pinned executable')
        expected = target.get('reference_analysis', {}).get('counts')
        if expected is not None:
            actual = {
                'internal_functions': len(inventory['functions']),
                'external_functions': len(inventory['external_functions']),
                'internal_thunks': sum(f['is_thunk'] is True for f in inventory['functions']),
            }
            actual['total_functions'] = actual['internal_functions'] + actual['external_functions']
            if any(actual[key] != expected[key] for key in actual):
                raise ValueError(f'inventory counts differ from the reference analysis: {actual}; '
                                 f'expected {expected}')
        self.entries = {}
        ranges = []
        for function in inventory['functions']:
            entry = function['entry_va']
            if not isinstance(entry, int) or entry < self.image_base:
                raise ValueError(f'invalid function entry {entry!r}')
            if entry in self.entries or function['rva'] != entry - self.image_base:
                raise ValueError(f'duplicate entry or inconsistent RVA at {entry:#x}')
            self.entries[entry] = function
            body = function['body_ranges']
            if not any(start <= entry < end for start, end in body):
                raise ValueError(f'body does not contain entry {entry:#x}')
            for start, end in body:
                if not self.image_base <= start < end <= 2**32:
                    raise ValueError(f'invalid body range at {entry:#x}: [{start:#x}, {end:#x})')
                ranges.append((start, end, entry))
        ranges.sort()
        for (_, end, _), (start, _, _) in zip(ranges, ranges[1:]):
            if end > start:
                raise ValueError(f'overlapping function bodies at {start:#x}')
        self.ranges = ranges
        self.starts = [r[0] for r in ranges]

    def resolve(self, va):
        if va in self.entries:
            return 'entry', va
        position = bisect_right(self.starts, va) - 1
        if position >= 0:
            _, end, owner = self.ranges[position]
            if va < end:
                return 'interior', owner
        return 'unresolved', None


def count_resolutions(addresses, index):
    counts = Counter(index.resolve(va)[0] for va in addresses)
    return {key: counts[key] for key in RESOLUTIONS}


def validate_source(report):
    source = report['source']
    tree_mode = report['tree_mode']
    if tree_mode not in ('commit', 'worktree') or not GIT_HASH.fullmatch(report['revision']):
        raise ValueError(f'invalid Git provenance for source {source}')
    for path, provenance in report['files'].items():
        relative = PurePosixPath(path)
        if (relative.is_absolute() or not relative.parts or '..' in relative.parts
                or relative.as_posix() != path
                or not HEX_SHA.fullmatch(provenance['sha256'])
                or provenance['origin'] not in ('commit', 'worktree')
                or (tree_mode == 'commit' and provenance['origin'] != 'commit')):
            raise ValueError(f'invalid file provenance for {source}: {path!r}')


def build_queue(inventory, source_reports, target, *, inventory_digest=None):
    index = FunctionIndex(inventory, target)
    reports = {}
    for report in source_reports:
        source = report['source']
        if source not in SOURCE_ORDER or source in reports:
            raise ValueError(f'unknown or duplicate source {source!r}')
        reports[source] = report

    locations = defaultdict(list)
    sources = {}
    source_summary = {}
    for source in SOURCE_ORDER:
        if source not in reports:
            continue
        report = reports[source]
        validate_source(report)
        sources[source] = {key: report[key] for key in ('source', 'revision', 'tree_mode', 'files')}
        if 'coverage' in report:
            sources[source]['coverage'] = report['coverage']
        labels = set()
        symbols = set()
        distinct = set()
        distinct_salient = set()
        total = 0
        seen = set()
        for original in report['references']:
            ref = {'source': source, **original}
            if (ref['source'] != source or ref['path'] not in report['files']
                    or type(ref['line']) is not int or ref['line'] < 1
                    or type(ref['va']) is not int or not 0 <= ref['va'] < 2**32
                    or ref['kind'] not in REFERENCE_KINDS or not isinstance(ref['token'], str)
                    or ('proposed_name' in ref and (ref['kind'] not in SALIENT_KINDS
                                                   or not isinstance(ref['proposed_name'], str)))):
                raise ValueError(f'invalid reference in source {source}: {ref!r}')
            signature = canonical_json(ref)
            if signature in seen:
                continue
            seen.add(signature)
            va = ref['va']
            locations[va].append(ref)
            distinct.add(va)
            if ref['kind'] in SALIENT_KINDS:
                distinct_salient.add(va)
            if ref['kind'] == 'symbol':
                symbols.add(va)
            if ref.get('proposed_name'):
                labels.add(va)
            total += 1
        source_summary[source] = {
            'references': total,
            'distinct_addresses': len(distinct),
            'symbol_addresses': len(symbols),
            'named_label_addresses': len(labels),
            'resolution': count_resolutions(distinct, index),
            'symbol_resolution': count_resolutions(symbols, index),
            'named_label_resolution': count_resolutions(labels, index),
            'symbol_or_label_resolution': count_resolutions(distinct_salient, index),
        }

    candidate_entries = {}
    other_addresses = []
    interior_by_owner = defaultdict(list)
    for va, refs in sorted(locations.items()):
        refs.sort(key=lambda r: (SOURCE_ORDER.index(r['source']), r['path'], r['line'], r['kind'],
                                 r['token'], r.get('proposed_name', ''), canonical_json(r)))
        resolution, owner = index.resolve(va)
        if resolution == 'entry':
            candidate_entries[va] = refs
        else:
            other_addresses.append({
                'va': va, 'resolution': resolution, 'owner_entry_va': owner, 'references': refs,
            })
            if resolution == 'interior' and any(r['kind'] in SALIENT_KINDS for r in refs):
                interior_by_owner[owner].append(va)

    candidates = []
    new_by_stage = Counter()
    for va, refs in sorted(candidate_entries.items()):
        function = index.entries[va]
        names = sorted({r['proposed_name'] for r in refs if r.get('proposed_name')})
        direct_sources = {r['source'] for r in refs if r['kind'] in SALIENT_KINDS}
        stage = next((source for source in SOURCE_ORDER if source in direct_sources), 'address_hints')
        candidates.append({
            'entry_va': va,
            'rva': function['rva'],
            'ghidra_name': function['name'],
            'is_thunk': function['is_thunk'],
            'stage': stage,
            'sources': [source for source in SOURCE_ORDER if any(r['source'] == source for r in refs)],
            'category_status': 'unreviewed',
            'name_status': 'unreviewed',
            'historical_name_candidates': names,
            'multiple_historical_names': len(names) > 1,
            'interior_label_vas': interior_by_owner[va],
            'references': refs,
        })
        new_by_stage[stage] += 1
    stage_order = (*SOURCE_ORDER, 'address_hints')
    candidates.sort(key=lambda row: (stage_order.index(row['stage']), row['entry_va']))

    salient_by_source = {
        source: {row['entry_va'] for row in candidates if any(
            r['source'] == source and r['kind'] in SALIENT_KINDS for r in row['references'])}
        for source in SOURCE_ORDER
    }
    return {
        'schema_version': 1,
        'target_id': target['target_id'],
        'executable_sha256': index.sha256,
        'image_base': index.image_base,
        'inventory_sha256': inventory_digest,
        'review_order': list(stage_order),
        'sources': sources,
        'summary': {
            'internal_inventory_entries': len(index.entries),
            'external_inventory_entries': len(inventory['external_functions']),
            'sources': source_summary,
            'both_sources_symbol_or_label_entries': len(salient_by_source['remake'] & salient_by_source['legacy']),
            'total_distinct_addresses': len(locations),
            'queued_entries': len(candidates),
            'entries_by_stage': {stage: new_by_stage[stage] for stage in stage_order},
            'entries_with_historical_names': sum(bool(row['historical_name_candidates']) for row in candidates),
            'entries_with_multiple_historical_names': sum(row['multiple_historical_names'] for row in candidates),
            'interior_addresses': sum(row['resolution'] == 'interior' for row in other_addresses),
            'unresolved_addresses': sum(row['resolution'] == 'unresolved' for row in other_addresses),
            'coverage_without_queue': len(index.entries) - len(candidates),
            'accepted_categories': 0,
            'accepted_names': 0,
        },
        'candidates': candidates,
        'non_entry_references': other_addresses,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--inventory', type=Path, default=LOCAL_DATA / 'inventory.json')
    parser.add_argument('--remake', type=Path, help='optional mbaacc-remake source checkout')
    parser.add_argument('--remake-rev', help='read an exact Git tree rather than the working tree')
    parser.add_argument('--legacy', type=Path, help='optional MBAA-Decomp source checkout')
    parser.add_argument('--legacy-rev', help='read an exact Git tree rather than the working tree')
    parser.add_argument('--output', type=Path, default=LOCAL_DATA / 'queue' / 'queue.json')
    parser.add_argument('--batch-size', type=int, default=32,
                        help='maximum entries in each disjoint review batch (default: 32)')
    args = parser.parse_args(argv)
    if not (args.remake or args.legacy):
        parser.error('supply at least one of --remake or --legacy')
    if args.batch_size < 1:
        parser.error('--batch-size must be positive')
    for path, revision, name in ((args.remake, args.remake_rev, 'remake'),
                                 (args.legacy, args.legacy_rev, 'legacy')):
        if revision and not path:
            parser.error(f'--{name}-rev also requires --{name}')
    output = args.output.resolve()
    if (not output.is_relative_to(LOCAL_DATA) or output.suffix != '.json'
            or output == args.inventory.resolve()):
        parser.error('--output must be a separate JSON file under this repository\'s local-data/')
    try:
        from source_evidence import scan_repository

        raw = args.inventory.read_bytes()
        inventory = json.loads(raw)
        target = json.loads(TARGET.read_bytes())
        # Gate source scans on the pinned inventory rather than an arbitrary input image.
        FunctionIndex(inventory, target)
        reports = [scan_repository(path, source, revision) for source, path, revision in (
            ('remake', args.remake, args.remake_rev), ('legacy', args.legacy, args.legacy_rev)
        ) if path is not None]
        queue = build_queue(inventory, reports, target,
                            inventory_digest=hashlib.sha256(raw).hexdigest())
        queue['review_batches'] = review_batches(queue, args.batch_size)
        queue['summary']['review_batches_by_stage'] = dict(Counter(
            batch['stage'] for batch in queue['review_batches']))
        atomic_write(output, queue)
    except (ImportError, OSError, ValueError, KeyError, TypeError, RuntimeError) as exc:
        print(f'build_queue: {exc}', file=sys.stderr)
        return 1
    print(canonical_json(queue['summary']), end='')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
