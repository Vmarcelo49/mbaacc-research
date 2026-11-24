#!/usr/bin/env python3
"""Query the PE-verified operand xref index and read-only research ledger.

Offset matches are displacement matches, not struct-type matches.  Absolute
addresses are resolved only when an instruction has no base/index register.
"""

from __future__ import annotations

import argparse
from collections import OrderedDict
from contextlib import closing
import json
from pathlib import Path
import re
import sqlite3
import sys

TOOLS = Path(__file__).resolve().parent
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))
import search_research as search  # noqa: E402
import xref_index as XI  # noqa: E402

DEFAULT_INDEX = XI.LOCAL / 'xref' / 'index.sqlite3'


def address(value):
    try:
        number = int(value, 16 if value.lower().startswith('0x') else 10)
    except ValueError as exc:
        raise argparse.ArgumentTypeError('expected a decimal address or 0x-prefixed hex') from exc
    if number < 0:
        raise argparse.ArgumentTypeError('address/offset must be nonnegative')
    return number


def readonly(path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(path.resolve().as_uri() + '?mode=ro', uri=True)
    conn.row_factory = sqlite3.Row
    conn.execute('PRAGMA query_only=ON')
    return conn


def verify_index(conn: sqlite3.Connection, pe, inventory: dict, inventory_hash: str) -> dict:
    meta = {row['key']: row['value'] for row in conn.execute('SELECT key, value FROM meta')}
    expected = {
        'schema_version': str(XI.SCHEMA_VERSION), 'decoder': XI.DECODER,
        'target_id': inventory['target_id'], 'executable_sha256': pe.sha256,
        'image_base': str(pe.image_base), 'inventory_sha256': inventory_hash,
        'function_count': str(len(inventory['functions'])),
    }
    mismatches = [key for key, value in expected.items() if meta.get(key) != value]
    if mismatches:
        raise ValueError('xref index identity mismatch: ' + ', '.join(mismatches))
    if conn.execute('PRAGMA quick_check').fetchone()[0] != 'ok':
        raise ValueError('xref index failed SQLite quick_check')
    return meta


def owner_entry(inventory: dict, va: int) -> int:
    for function in inventory['functions']:
        if any(start <= va < end for start, end in function['body_ranges']):
            return function['entry_va']
    raise ValueError(f'{va:#x} is not inside any inventory function body')


def data_item_for(conn: sqlite3.Connection, va: int) -> sqlite3.Row | None:
    return conn.execute('''SELECT start, end, section, name FROM data_items
                           WHERE start <= ? AND ? < end
                           ORDER BY end - start LIMIT 1''', (va, va)).fetchone()


def memory_query(conn: sqlite3.Connection, args, entry: int | None, item) -> list[dict]:
    clauses, params = [], []
    if args.writes_offset is not None or args.reads_offset is not None or args.offset is not None:
        value = args.writes_offset if args.writes_offset is not None else args.reads_offset if args.reads_offset is not None else args.offset
        clauses.append('o.displacement = ?')
        params.append(value)
    if args.writes_offset is not None:
        clauses.append("o.access IN ('write', 'rw')")
    elif args.reads_offset is not None:
        clauses.append("o.access IN ('read', 'rw')")
    elif args.offset is not None:
        clauses.append("o.access IN ('read', 'write', 'rw', 'unknown')")
    global_arg = args.writes_global if args.writes_global is not None else args.reads_global if args.reads_global is not None else getattr(args, 'global')
    if global_arg is not None:
        if item is None:
            clauses.append('o.absolute = ?')
            params.append(global_arg)
        else:
            clauses.append('o.absolute >= ? AND o.absolute < ?')
            params.extend((item['start'], item['end']))
        if args.writes_global is not None:
            clauses.append("o.access IN ('write', 'rw')")
        elif args.reads_global is not None:
            clauses.append("o.access IN ('read', 'rw')")
        else:
            clauses.append("o.access IN ('read', 'write', 'rw', 'unknown')")
    if args.base:
        clauses.append('o.base = ?')
        params.append(args.base.lower())
    if args.size is not None:
        clauses.append('o.size = ?')
        params.append(args.size)
    if entry is not None:
        clauses.append('i.function_entry = ?')
        params.append(entry)
    where = ' AND '.join(clauses) if clauses else '0'
    rows = conn.execute(f'''SELECT i.va, i.function_entry, i.mnemonic, i.text, i.size,
                                   i.direct_kind, i.direct_target, i.bulk_kind, i.bulk_name,
                                   i.bulk_write_base, i.bulk_read_base,
                                   o.position, o.access, o.size AS operand_size, o.base,
                                   o.index_reg, o.scale, o.displacement, o.absolute,
                                   o.expression, o.parse_error
                            FROM operands o JOIN instructions i ON i.va = o.va
                            WHERE {where}
                            ORDER BY i.function_entry, i.va, o.position''', params)
    return [dict(row) for row in rows]


def instruction_query(conn: sqlite3.Connection, args, entry: int | None) -> list[dict]:
    clauses, params = [], []
    if args.calls is not None:
        clauses.append("i.direct_kind = 'call' AND i.direct_target = ?")
        params.append(args.calls)
    if args.bulk:
        clauses.append('i.bulk_kind IS NOT NULL')
    if entry is not None:
        clauses.append('i.function_entry = ?')
        params.append(entry)
    if args.base:
        clauses.append("(i.bulk_write_base = ? OR i.bulk_read_base = ?)")
        params.extend((args.base.lower(), args.base.lower()))
    if args.size is not None:
        clauses.append("EXISTS (SELECT 1 FROM operands o WHERE o.va = i.va AND o.size = ?)")
        params.append(args.size)
    if args.imm is not None:
        clauses.append('EXISTS (SELECT 1 FROM immediates x WHERE x.va = i.va AND x.value = ?)')
        params.append(args.imm)
    where = ' AND '.join(clauses) if clauses else '0'
    rows = conn.execute(f'''SELECT i.va, i.function_entry, i.mnemonic, i.text, i.size,
                                   i.direct_kind, i.direct_target, i.bulk_kind, i.bulk_name,
                                   i.bulk_write_base, i.bulk_read_base
                            FROM instructions i WHERE {where}
                            ORDER BY i.function_entry, i.va''', params)
    return [dict(row) for row in rows]


def ledger_header(repo, function: dict, entry: int) -> dict:
    item = repo.items.get(entry, {})
    consensus = item.get('consensus') or {}
    accepted = [note for note in repo.notes[entry]
                if note.get('verdict') == 'accepted' and note.get('summary')]
    triaged = [note for note in repo.notes[entry]
               if note.get('verdict') == 'triaged' and note.get('summary')]
    note = accepted[-1] if accepted else triaged[0] if triaged else None
    summary = (note['summary'].splitlines()[0] if note else '')
    return {
        'entry_va': entry, 'rva': function['rva'], 'ghidra_name': function['name'],
        'section': function.get('section'), 'phase': item.get('phase'),
        'status': item.get('status'), 'consensus_category': consensus.get('category'),
        'consensus_name': consensus.get('name'), 'summary': summary,
        'summary_submission': note.get('submission_id') if note else None,
        'note_category': note.get('category') if note else None,
        'note_name': note.get('name') if note else None,
        'best_category': consensus.get('category') or (note.get('category') if note else None),
        'best_name': consensus.get('name') or (note.get('name') if note else None)
                    or (repo.names[entry][0] if repo.names[entry] else None),
        'body_ranges': function['body_ranges'],
    }


def query_index(conn: sqlite3.Connection, args, repo, inventory: dict, pe) -> dict:
    entry = owner_entry(inventory, args.in_function) if args.in_function is not None else None
    global_arg = args.writes_global if args.writes_global is not None else args.reads_global if args.reads_global is not None else getattr(args, 'global')
    item = data_item_for(conn, global_arg) if global_arg is not None else None
    memory_mode = any(value is not None for value in (
        args.writes_offset, args.reads_offset, args.offset,
        args.writes_global, args.reads_global, getattr(args, 'global')))
    rows = memory_query(conn, args, entry, item) if memory_mode else instruction_query(conn, args, entry)
    functions = {function['entry_va']: function for function in inventory['functions']}
    groups = OrderedDict()
    for row in rows:
        group = groups.setdefault(row['function_entry'], {
            **ledger_header(repo, functions[row['function_entry']], row['function_entry']), 'sites': []})
        if item is not None:
            row['data_item'] = dict(item)
            row['section'] = item['section']
        elif row.get('absolute') is not None:
            row['section'] = pe.section_of(row['absolute'])
        elif global_arg is not None:
            row['section'] = pe.section_of(global_arg)
        if row.get('direct_target') is not None:
            target = functions.get(row['direct_target'])
            row['direct_target_name'] = target['name'] if target else None
        group['sites'].append(row)
    shown_groups = list(groups.values())[:args.limit] if args.limit else list(groups.values())
    query = {name: getattr(args, name) for name in (
        'writes_offset', 'reads_offset', 'offset', 'writes_global', 'reads_global',
        'global', 'imm', 'calls', 'bulk', 'base', 'size', 'in_function')}
    result = {
        'target': repo.target, 'query': query, 'total_groups': len(groups),
        'shown_groups': len(shown_groups), 'total_sites': len(rows),
        'shown_sites': sum(len(group['sites']) for group in shown_groups),
        'functions': shown_groups,
        'limits': [
            'Offset matches use instruction displacements, not struct types.',
            'Computed pointers and call arguments are not resolved to dataflow.',
            'Unknown mnemonic accesses are labeled unknown; lea has no access.',
            'Bulk calls are hints; rep stos/movs expose their implicit string bases.',
        ],
    }
    if global_arg is not None:
        result['global_lookup'] = {
            'address': global_arg, 'section': item['section'] if item else pe.section_of(global_arg),
            'data_item': dict(item) if item else None,
        }
    return result


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument('--index', type=Path, default=DEFAULT_INDEX)
    p.add_argument('--exe', type=Path, default=XI.DEFAULT_EXE)
    p.add_argument('--target', type=Path, default=XI.DEFAULT_TARGET)
    p.add_argument('--inventory', type=Path, default=XI.DEFAULT_INVENTORY)
    p.add_argument('--queue', type=Path, default=search.LOCAL / 'queue' / 'queue.json')
    p.add_argument('--db', type=Path, default=search.LOCAL / 'ledger' / 'main.sqlite3')
    primary = p.add_mutually_exclusive_group(required=True)
    primary.add_argument('--writes-offset', type=address)
    primary.add_argument('--reads-offset', type=address)
    primary.add_argument('--offset', type=address, help='any known or unknown access (excluding lea)')
    primary.add_argument('--writes-global', type=address)
    primary.add_argument('--reads-global', type=address)
    primary.add_argument('--global', dest='global', type=address, help='any access to an absolute data address')
    primary.add_argument('--imm', type=address, help='literal immediate operand')
    primary.add_argument('--calls', type=address, help='direct call sites to a target VA')
    primary.add_argument('--bulk', action='store_true', help='rep stos/movs and known bulk-memory call sites')
    p.add_argument('--base', help='memory base register, e.g. esi (bulk: string base)')
    p.add_argument('--size', type=int, help='memory operand size in bytes')
    p.add_argument('--in-function', type=address, help='restrict to the function containing this VA')
    p.add_argument('--json', action='store_true')
    p.add_argument('--verbose', action='store_true', help='show index, scale, absolute and parse details')
    p.add_argument('--limit', type=int, default=20, help='maximum function groups (0: all)')
    return p


def hex_value(value):
    return 'unset' if value is None else f'{value:#x}' if value >= 0 else f'-{abs(value):#x}'


def render(result: dict, verbose: bool = False) -> None:
    print(f"{result['shown_sites']}/{result['total_sites']} sites in "
          f"{result['shown_groups']}/{result['total_groups']} functions")
    print('target=' + result['target']['executable_sha256'])
    lookup = result.get('global_lookup')
    if lookup:
        print(f"global={lookup['address']:#x} section={lookup['section'] or '-'}")
        if lookup['data_item']:
            item = lookup['data_item']
            print(f"  data item: {item['name']} [{item['start']:#x},{item['end']:#x})")
    for group in result['functions']:
        print(f"\n{group['entry_va']:#010x} {group['ghidra_name']} "
              f"[{group['best_category'] or '-'} / {group['best_name'] or '-'}] "
              f"({group['status'] or '-'})")
        if group['summary']:
            print(f"  summary: {group['summary']}")
        for site in group['sites']:
            detail = ''
            if 'access' in site:
                detail = f" access={site['access']} size={site['operand_size']}"
                if site['base'] or verbose:
                    detail += f" base={site['base'] or '-'}"
                if site['index_reg'] or verbose:
                    detail += f" index={site['index_reg'] or '-'}*{site['scale']}"
                detail += f" disp={hex_value(site['displacement'])}"
                if site['absolute'] is not None or verbose:
                    detail += f" absolute={hex_value(site['absolute'])}"
                if site.get('section'):
                    detail += f" section={site['section']}"
                if verbose and site.get('parse_error'):
                    detail += f" parse_error={site['parse_error']}"
                if site.get('data_item'):
                    detail += f" item={site['data_item']['name']} [{site['data_item']['start']:#x},{site['data_item']['end']:#x})"
            if site.get('bulk_name'):
                detail += f" bulk={site['bulk_name']}"
                if site.get('bulk_write_base') or verbose:
                    detail += f" write_base={site['bulk_write_base'] or '-'}"
                if site.get('bulk_read_base') or verbose:
                    detail += f" read_base={site['bulk_read_base'] or '-'}"
            if site.get('direct_target') is not None:
                detail += f" target={site['direct_target']:#x} {site.get('direct_target_name') or '-'}"
            print(f"  {site['va']:08x}: {site['text']}{detail}")
    print('\nlimits: ' + '; '.join(result['limits']))


def main(argv=None) -> int:
    p = parser()
    args = p.parse_args(argv)
    if args.limit < 0:
        p.error('--limit must be nonnegative')
    if args.size is not None and args.size <= 0:
        p.error('--size must be positive')
    if args.base and not re.fullmatch(r'[a-z][a-z0-9]*', args.base, re.I):
        p.error('--base must be a register name')
    try:
        pe, _target, inventory, inventory_hash = XI.load_identity(args.exe, args.target, args.inventory)
        repo = search.Research(args.inventory, args.queue, args.db)
        with closing(readonly(args.index)) as conn:
            meta = verify_index(conn, pe, inventory, inventory_hash)
            result = query_index(conn, args, repo, inventory, pe)
        result['index'] = {
            'path': str(args.index), 'instruction_count': int(meta['instruction_count']),
            'memory_operand_count': int(meta['memory_operand_count']),
            'unknown_access_count': int(meta['unknown_access_count']),
            'memory_parse_error_count': int(meta['memory_parse_error_count']),
        }
        if args.json:
            print(json.dumps(result, ensure_ascii=False))
        else:
            render(result, args.verbose)
        return 0
    except (OSError, ValueError, KeyError, sqlite3.Error) as exc:
        print(f'xref: {exc}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
