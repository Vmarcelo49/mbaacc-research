#!/usr/bin/env python3
"""Print cached Ghidra C for the inventory function containing a VA.

Decompiler output is a HYPOTHESIS, not evidence. Cite PE-verified instruction
ranges from function_context.py/static_witness.py instead.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

TOOLS = Path(__file__).resolve().parent
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))
import xref_index as XI  # noqa: E402

DEFAULT_DECOMP = XI.LOCAL / 'decomp'
OUTSIDE_MESSAGE = 'not inside any inventory function (unanalyzed code or data)'
FILE_RE = re.compile(r'^[0-9a-f]{8}\.c$')


def address(value):
    try:
        return int(value, 16 if value.lower().startswith('0x') else 10)
    except ValueError as exc:
        raise argparse.ArgumentTypeError('expected a decimal address or 0x-prefixed hex') from exc


def owner(inventory: dict, va: int) -> dict | None:
    for function in inventory['functions']:
        if any(start <= va < end for start, end in function['body_ranges']):
            return function
    return None


def nearest(inventory: dict, va: int) -> dict:
    preceding = following = None
    for function in inventory['functions']:
        for start, end in function['body_ranges']:
            if end <= va and (preceding is None or end > preceding['body_boundary_va']):
                preceding = {'entry_va': function['entry_va'], 'body_boundary_va': end,
                             'distance': va - end}
            if start > va and (following is None or start < following['body_boundary_va']):
                following = {'entry_va': function['entry_va'], 'body_boundary_va': start,
                             'distance': start - va}
    return {'message': OUTSIDE_MESSAGE, 'nearest_preceding_function': preceding,
            'nearest_following_function': following}


def verify_manifest_identity(manifest: dict, target: dict, inventory: dict,
                             inventory_hash: str) -> None:
    expected = {
        'schema_version': 1, 'target_id': target['target_id'],
        'executable_sha256': target['executable']['sha256'],
        'image_base': int(target['executable']['image_base'], 16),
        'inventory_sha256': inventory_hash,
        'ghidra_version': target['reference_analysis']['version'],
        'exporter_version': 1,
    }
    mismatches = [key for key, value in expected.items() if manifest.get(key) != value]
    if mismatches:
        raise ValueError('decompiled cache identity mismatch: ' + ', '.join(mismatches))
    if not isinstance(manifest.get('functions'), list) or not manifest['functions']:
        raise ValueError('decompiled cache has no function manifest')
    if manifest.get('function_count') != len(manifest['functions']):
        raise ValueError('decompiled cache function_count mismatch')


def lookup(manifest: dict, function: dict, files_dir: Path, target: dict,
           inventory_hash: str) -> tuple[dict, str]:
    entry = function['entry_va']
    rows = [row for row in manifest['functions'] if row.get('entry_va') == entry]
    if len(rows) != 1:
        raise ValueError(f'{entry:#x} is not present in this decompilation cache selection')
    row = rows[0]
    body = ','.join(f'{start}:{end}' for start, end in function['body_ranges'])
    if row.get('body_ranges') != body:
        raise ValueError(f'decompiled function body mismatch at {entry:#x}')
    if row.get('status') != 'ok':
        raise ValueError(f'Ghidra decompilation failed for {entry:#x}')
    name = row.get('file')
    if not isinstance(name, str) or not FILE_RE.fullmatch(name):
        raise ValueError('unsafe decompiled filename')
    path = files_dir / name
    if path.resolve().parent != files_dir.resolve():
        raise ValueError('decompiled path escapes cache directory')
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != row.get('sha256'):
        raise ValueError(f'decompiled file hash mismatch at {entry:#x}')
    c = raw.decode('utf-8')
    header = c[:1200]
    for needle in (target['executable']['sha256'], inventory_hash, f'function_entry=0x{entry:08x}'):
        if needle not in header:
            raise ValueError(f'decompiled header identity mismatch at {entry:#x}')
    metadata = {key: row[key] for key in ('entry_va', 'body_ranges', 'file', 'sha256', 'status')}
    metadata.update(ghidra_name=function['name'], hypothesis=True,
                    evidence=False, cite_with='function_context.py/static_witness.py')
    return metadata, c


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument('--va', required=True, type=address)
    p.add_argument('--exe', type=Path, default=XI.DEFAULT_EXE)
    p.add_argument('--target', type=Path, default=XI.DEFAULT_TARGET)
    p.add_argument('--inventory', type=Path, default=XI.DEFAULT_INVENTORY)
    p.add_argument('--decomp', type=Path, default=DEFAULT_DECOMP)
    p.add_argument('--json', action='store_true')
    return p


def main(argv=None) -> int:
    args = parser().parse_args(argv)
    try:
        pe, target, inventory, inventory_hash = XI.load_identity(args.exe, args.target, args.inventory)
        function = owner(inventory, args.va)
        if function is None:
            hint = nearest(inventory, args.va)
            hint.update(va=args.va, section=pe.section_of(args.va))
            if args.json:
                print(json.dumps({'error': OUTSIDE_MESSAGE, 'address_hint': hint}, indent=2))
            else:
                print(f'{args.va:#010x} section={hint["section"] or "-"}: {OUTSIDE_MESSAGE}')
                for label in ('nearest_preceding_function', 'nearest_following_function'):
                    row = hint[label]
                    if row:
                        print(f'  {label}: {row["entry_va"]:#010x} distance={row["distance"]}')
            return 1
        manifest_path = args.decomp / 'manifest.json'
        manifest = json.loads(manifest_path.read_bytes())
        verify_manifest_identity(manifest, target, inventory, inventory_hash)
        metadata, c = lookup(manifest, function, args.decomp / 'files', target, inventory_hash)
        if args.json:
            print(json.dumps({'target': {key: target[key] for key in ('target_id', 'executable')},
                              'inventory_sha256': inventory_hash, 'function': metadata,
                              'c': c}, ensure_ascii=False))
        else:
            print('# Ghidra decompiler HYPOTHESIS; not evidence.')
            print('# Cite the PE-verified range with function_context.py/static_witness.py.')
            print(f'# entry={function["entry_va"]:#010x} body={metadata["body_ranges"]}')
            print(c)
        return 0
    except (OSError, ValueError, KeyError, json.JSONDecodeError, UnicodeError) as exc:
        print(f'decompiled: {exc}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
