#!/usr/bin/env python3
"""Search the pinned function inventory, research decisions and historical references."""

import argparse
from collections import defaultdict
from contextlib import closing
import hashlib
import json
from pathlib import Path
import re
import sqlite3
import sys

ROOT = Path(__file__).resolve().parents[1]
LOCAL = ROOT / 'local-data'
DEFAULT_TARGET = ROOT / 'targets' / 'mbaacc-107-rev140.json'
DEFAULT_EXE = ROOT.parent / 'mbaacc-remake' / 'MBAACC' / 'MBAA.exe'
OUTSIDE_MESSAGE = 'not inside any inventory function (unanalyzed code or data)'


def load(path):
    raw = path.read_bytes()
    return json.loads(raw), hashlib.sha256(raw).hexdigest()


def address(value):
    try:
        return int(value, 16 if value.lower().startswith('0x') else 10)
    except ValueError as exc:
        raise argparse.ArgumentTypeError('expected a decimal address or 0x-prefixed hex') from exc


def ref_text(ref):
    return f"{ref['source']}:{ref['path']}:{ref['line']} {ref.get('token', '')}"


class Research:
    def __init__(self, inventory_path, queue_path, db):
        inventory, inventory_digest = load(inventory_path)
        queue, queue_digest = load(queue_path)
        self.functions = {f['entry_va']: f for f in inventory['functions']}
        self.refs, self.callers, self.notes = (defaultdict(list) for _ in range(3))
        self.external_callers = defaultdict(list)
        self.edges = {}
        self.unresolved = []
        self.items = {}
        self.names = defaultdict(list)
        self.target = {key: inventory[key] for key in
                       ('target_id', 'executable_sha256', 'image_base')}
        if (any(queue[key] != val for key, val in self.target.items())
                or queue['inventory_sha256'] != inventory_digest):
            raise ValueError('queue and inventory are not from the same snapshot')
        for entry in queue['candidates']:
            va = entry['entry_va']
            self.names[va] = entry['historical_name_candidates']
            self.refs[va].extend(dict(ref, resolution='entry') for ref in entry['references'])
        for entry in queue['non_entry_references']:
            owner = entry['owner_entry_va']
            dest = self.unresolved if owner is None else self.refs[owner]
            dest.extend(dict(ref, resolution=entry['resolution']) for ref in entry['references'])
        # Inventory call edges are authoritative for this query; the ledger truncates relations.
        for va, f in self.functions.items():
            self.edges[va] = [dict(call, relation='call') for call in f['calls']]
            self.edges[va].extend(
                dict(target, relation='thunk', kind='external' if target['external'] else 'internal')
                for target in f['thunk_targets'])
            for edge in self.edges[va]:
                if (edge['relation'] == 'call' and edge['kind'] == 'internal'
                        and edge.get('va') in self.functions):
                    self.callers[edge['va']].append(va)
        for external in inventory['external_functions']:
            for label in external.get('callers', []):
                va = int(label, 16)
                if va in self.functions:
                    self.external_callers[va].append(external['name'])
        uri = db.resolve().as_uri() + '?mode=ro'
        with closing(sqlite3.connect(uri, uri=True)) as conn:
            conn.row_factory = sqlite3.Row
            conn.execute('BEGIN')  # All ledger reads see the same snapshot during worker writes.
            identity_row = conn.execute("SELECT value FROM meta WHERE key = 'identity'").fetchone()
            if identity_row is None:
                raise ValueError('ledger is not initialized')
            identity = json.loads(identity_row['value'])
            expected = dict(self.target, inventory_sha256=inventory_digest, queue_sha256=queue_digest)
            if any(identity.get(key) != value for key, value in expected.items()):
                raise ValueError('ledger does not match the inventory and historical queue snapshot')
            for item in conn.execute('SELECT entry_va, phase, batch_id, status, consensus FROM items'):
                row = dict(item)
                row['consensus'] = json.loads(row['consensus'] or 'null')
                self.items[row['entry_va']] = row
            for sub in conn.execute('SELECT submission_id, kind, verdict, reviewer, document '
                                    'FROM submissions ORDER BY created_at, submission_id'):
                meta = {key: sub[key] for key in ('submission_id', 'kind', 'verdict', 'reviewer')}
                for row in json.loads(sub['document'])['rows']:
                    self.notes[row['entry_va']].append(dict(row, **meta))

    def owner_entry(self, va: int) -> int | None:
        for entry, function in self.functions.items():
            if any(start <= va < end for start, end in function['body_ranges']):
                return entry
        return None

    def address_hint(self, va: int, pe=None) -> dict:
        preceding, following = None, None
        for entry, function in self.functions.items():
            for start, end in function['body_ranges']:
                if end <= va and (preceding is None or end > preceding['body_boundary_va']):
                    preceding = {'entry_va': entry, 'ghidra_name': function['name'],
                                 'body_boundary_va': end, 'distance': va - end}
                if start > va and (following is None or start < following['body_boundary_va']):
                    following = {'entry_va': entry, 'ghidra_name': function['name'],
                                 'body_boundary_va': start, 'distance': start - va}
        return {'va': va, 'section': pe.section_of(va) if pe is not None else None,
                'message': OUTSIDE_MESSAGE, 'nearest_preceding_function': preceding,
                'nearest_following_function': following}

    def query(self, args):
        hits = []
        for va, f in sorted(self.functions.items()):
            if args.va is not None and not any(lo <= args.va < hi for lo, hi in f['body_ranges']):
                continue
            item = self.items.get(va, {})
            consensus = item.get('consensus') or {}
            if ((args.status and item.get('status') not in args.status)
                    or (args.phase and item.get('phase') not in args.phase)
                    or (args.confirmed_topic and consensus.get('category') not in args.confirmed_topic)
                    or (args.called_by is not None and args.called_by not in self.callers[va])):
                continue
            notes = [n for n in self.notes[va] if args.include_rejected or n['verdict'] != 'rejected']
            symbols = sorted({name for name in (
                f['name'], consensus.get('name'), *self.names[va], *(n['name'] for n in notes)
            ) if name and any(term.search(name) for term in args.symbol)})
            if any(not any(term.search(name) for name in symbols) for term in args.symbol):
                continue
            matched_notes = [n for n in notes if (args.topic or args.text) and (
                (not args.topic or n['category'] in args.topic)
                and all(term.search(' '.join(n.get(key) or '' for key in args.fields))
                        for term in args.text)
                and not any(term.search(' '.join(n.get(key) or '' for key in args.fields))
                            for term in args.exclude_text))]
            if (args.text or args.topic) and not matched_notes:
                if args.text or consensus.get('category') not in args.topic:
                    continue
            imports = {edge['name'] for edge in self.edges[va] if edge['kind'] == 'external'}
            imports.update(self.external_callers[va])
            matched_imports = sorted(name for name in imports
                                     if any(term.search(name) for term in args.external))
            if any(not any(term.search(name) for name in matched_imports) for term in args.external):
                continue
            matched_edges = [edge for edge in self.edges[va] if args.to is not None
                             and edge['kind'] != 'external' and edge.get('va') == args.to]
            if args.to is not None and not matched_edges:
                continue
            refs = self.refs[va]
            matched_refs = [ref for ref in refs if (
                (not args.source or ref['source'] in args.source)
                and all(term.search(ref_text(ref)) for term in args.ref)
                and (args.ref_va is None or ref['va'] == args.ref_va))]
            if (args.source or args.ref or args.ref_va is not None) and not matched_refs:
                continue
            hit = {
                'entry_va': va, 'rva': f['rva'], 'ghidra_name': f['name'],
                'is_thunk': f['is_thunk'], 'phase': item.get('phase'), 'batch_id': item.get('batch_id'),
                'status': item.get('status'), 'consensus': consensus or None,
                'historical_names': self.names[va], 'matched_notes': matched_notes,
                'matched_symbols': symbols,
                'matched_external': matched_imports, 'matched_edges': matched_edges,
                'matched_references': matched_refs if (args.ref or args.source or args.ref_va is not None) else [],
                'reference_count': len(refs),
            }
            if args.details:
                hit.update(notes=notes, outgoing=self.edges[va], external_names=sorted(imports),
                           callers=sorted(set(self.callers[va])), references=refs,
                           body_ranges=f['body_ranges'])
            hits.append(hit)
        if args.rank == 'consensus' and args.text:
            hits.sort(key=lambda hit: (not bool((hit['consensus'] or {}).get('category')), hit['entry_va']))
        return hits


def parser():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--inventory', type=Path, default=LOCAL / 'inventory.json')
    p.add_argument('--queue', type=Path, default=LOCAL / 'queue' / 'queue.json')
    p.add_argument('--db', type=Path, default=LOCAL / 'ledger' / 'main.sqlite3')
    p.add_argument('--topic', action='append', default=[], help='category in a research note (OR)')
    p.add_argument('--confirmed-topic', action='append', default=[], help='consensus category (OR)')
    p.add_argument('--text', action='append', default=[], help='match text in a single note (AND)')
    p.add_argument('--exclude-text', action='append', default=[], help='exclude a matching term from the same note (AND NOT)')
    p.add_argument('--field', dest='fields', action='append', choices=['summary', 'limits', 'name'],
                   help='fields for --text; default: summary and proposed name')
    p.add_argument('--external', action='append', default=[], help='external call/thunk name (AND)')
    p.add_argument('--symbol', action='append', default=[],
                   help='Ghidra, proposed, consensus or historical name (AND)')
    p.add_argument('--ref', action='append', default=[], help='historical source:path:line or token (AND)')
    p.add_argument('--ref-va', type=address, help='address mentioned by a historical reference')
    p.add_argument('--source', action='append', default=[], choices=['remake', 'legacy'])
    p.add_argument('--va', type=address, help='function entry or an address inside its body')
    p.add_argument('--exe', type=Path, default=DEFAULT_EXE, help='pinned PE used to label sections for unowned VAs')
    p.add_argument('--target', type=Path, default=DEFAULT_TARGET)
    p.add_argument('--to', type=address, help='outgoing inventory call/address/thunk target')
    p.add_argument('--called-by', type=address, help='entry of an incoming internal caller')
    p.add_argument('--status', action='append', default=[])
    p.add_argument('--phase', action='append', default=[])
    p.add_argument('--regex', action='store_true', help='enable case-insensitive regex; default: literal')
    p.add_argument('--include-rejected', action='store_true')
    p.add_argument('--details', action='store_true', help='show all notes, edges and references per hit')
    p.add_argument('--unresolved', action='store_true', help='list unowned historical references instead of functions')
    p.add_argument('--json', action='store_true')
    p.add_argument('--rank', choices=['va', 'consensus'], help='text default: consensus category first, then VA')
    p.add_argument('--limit', type=int, default=20, help='max results (0: all); default order: VA')
    return p


def render(hits, details, show_notes, show_limits):
    for hit in hits:
        consensus = hit['consensus'] or {}
        print(f"{hit['entry_va']:#010x}  RVA {hit['rva']:#08x}  {hit['ghidra_name']}  "
              f"[{hit['phase'] or '-'} / {hit['status'] or '-'}]  "
              f"{consensus.get('category') or '-'}  {consensus.get('name') or '-'}")
        if hit['historical_names']:
            print('  historical names: ' + ', '.join(hit['historical_names']))
        if hit['matched_symbols']:
            print('  matching symbols (not necessarily accepted): ' + ', '.join(hit['matched_symbols']))
        for note in hit.get('notes', hit['matched_notes'] if show_notes else []):
            print(f"  {note['kind']}/{note['verdict']} {note['submission_id']} "
                  f"[{note['category'] or '-'} / {note['outcome']}]: {note['summary']}")
            if note.get('name'):
                print(f"    proposed name: {note['name']}")
            if details or show_limits:
                print(f"    limits: {note['limits']}")
            if details:
                print(f"    evidence: {json.dumps(note['evidence'])}")
        for ref in hit.get('references', hit['matched_references']):
            print(f"  ref [{ref['resolution']}]: {ref_text(ref)}")
        for external in hit.get('external_names', hit['matched_external']):
            print(f'  external: {external}')
        for edge in hit.get('outgoing', hit['matched_edges']):
            target = '' if edge['kind'] == 'external' or 'va' not in edge else f"{edge['va']:#010x} "
            print(f"  {edge['relation']} [{edge['kind']}]: {target}{edge.get('name', '')}")
        if details and hit['callers']:
            print('  callers: ' + ', '.join(f'{va:#010x}' for va in hit['callers']))


def main(argv=None):
    p = parser()
    args = p.parse_args(argv)
    if args.limit < 0:
        p.error('--limit must be nonnegative')
    if args.unresolved and any((args.va is not None, args.called_by is not None,
                                args.to is not None, args.topic, args.confirmed_topic, args.text,
                                args.external, args.symbol, args.status, args.phase)):
        p.error('--unresolved only supports historical reference filters')
    if args.exclude_text and not args.text:
        p.error('--exclude-text requires --text')
    if args.rank is None:
        args.rank = 'consensus' if args.text else 'va'
    args.fields = args.fields or ['summary', 'name']
    try:
        for field in ('text', 'exclude_text', 'external', 'ref', 'symbol'):
            setattr(args, field, [re.compile(value if args.regex else re.escape(value), re.IGNORECASE)
                                  for value in getattr(args, field)])
        repo = Research(args.inventory, args.queue, args.db)
        pe = None
        if args.exe.is_file() and args.target.is_file():
            target = json.loads(args.target.read_bytes())
            if target.get('executable', {}).get('sha256') == repo.target.get('executable_sha256'):
                import static_witness as SW
                pe = SW.PinnedPE.from_path(args.exe, target)
            elif args.exe != DEFAULT_EXE or args.target != DEFAULT_TARGET:
                raise ValueError('executable/target do not match the research snapshot')
        if args.unresolved:
            hits = [ref for ref in repo.unresolved
                    if (not args.source or ref['source'] in args.source)
                    and (args.ref_va is None or ref['va'] == args.ref_va)
                    and all(term.search(ref_text(ref)) for term in args.ref)]
            hits.sort(key=lambda ref: (ref['va'], ref['source'], ref['path'], ref['line']))
        else:
            hits = repo.query(args)
        shown = hits[:args.limit] if args.limit else hits
        hint = None
        if not args.unresolved and not hits and args.va is not None and repo.owner_entry(args.va) is None:
            hint = repo.address_hint(args.va, pe)
        if args.json:
            print(json.dumps({'target': repo.target, 'total': len(hits), 'shown': len(shown),
                              'address_hint': hint,
                              'references' if args.unresolved else 'functions': shown}, ensure_ascii=False))
        else:
            print(f'{len(shown)}/{len(hits)} {"references" if args.unresolved else "functions"}')
            if hint is not None:
                print(f"{hint['va']:#010x}  section={hint['section'] or '-'}")
                print(hint['message'])
                for label in ('nearest_preceding_function', 'nearest_following_function'):
                    row = hint[label]
                    if row:
                        print(f"  {label}: {row['entry_va']:#010x} {row['ghidra_name']} "
                              f"body_boundary={row['body_boundary_va']:#010x} distance={row['distance']}")
            if args.unresolved:
                for ref in shown:
                    print(f"{ref['va']:#010x}  {ref_text(ref)}")
            else:
                render(shown, args.details, bool(args.text or args.topic), 'limits' in args.fields)
    except (OSError, ValueError, KeyError, sqlite3.Error, re.error) as exc:
        print(f'search_research: {exc}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
