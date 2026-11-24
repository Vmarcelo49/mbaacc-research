#!/usr/bin/env python3
"""Build a deterministic operand-level xref index for the pinned PE.

Every instruction is decoded from the SHA-256-verified executable snapshot and
must lie in one inventory function body.  The SQLite cache is an analysis aid,
not evidence: cite PE-verified ranges with function_context/static_witness.
"""

from __future__ import annotations

import argparse
import bisect
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import sys
import tempfile
import time

TOOLS = Path(__file__).resolve().parent
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))
import static_witness as SW  # noqa: E402
from export_inventory import validate_inventory  # noqa: E402

ROOT = TOOLS.parent
LOCAL = ROOT / 'local-data'
DEFAULT_TARGET = ROOT / 'targets' / 'mbaacc-107-rev140.json'
DEFAULT_INVENTORY = LOCAL / 'inventory.json'
DEFAULT_EXE = ROOT.parent / 'mbaacc-remake' / 'MBAACC' / 'MBAA.exe'
DEFAULT_OUTPUT = LOCAL / 'xref' / 'index.sqlite3'
DEFAULT_DATA_ITEMS = LOCAL / 'xref' / 'data_items.json'
SCHEMA_VERSION = 1
DECODER = 'GNU objdump 2.47 x86 Intel syntax'

# This entry is explicitly described as a CRT-style memory-fill helper by
# ledger submission tri-66c226c9a6ce575c5a88.  It is a call-site hint only; the
# destination argument is not resolved to a struct type.
REVIEWED_BULK_TARGETS = {0x4E6340: 'memset'}

_PREFIXES = {'rep', 'repz', 'repnz', 'repe', 'repne', 'lock', 'bnd', 'data16', 'addr32'}
_REGISTER = re.compile(r'^(?:[er]?(?:ax|bx|cx|dx|sp|bp|si|di)|[abcd][lh]|sil|dil|spl|bpl|st(?:([0-7]))?|cr[0-9]|dr[0-7])$', re.I)
_NUMBER = re.compile(r'^[+-]?(?:0x[0-9a-f]+|[0-9]+)$', re.I)
_SIZE = {
    'BYTE': 1, 'WORD': 2, 'DWORD': 4, 'QWORD': 8, 'TBYTE': 10,
    'XMMWORD': 16, 'YMMWORD': 32, 'ZMMWORD': 64,
}
_STRING_SIZE = {'b': 1, 'w': 2, 'd': 4, 'q': 8}


def file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def validate_inventory_counts(inventory: dict, target: dict) -> None:
    expected = target.get('reference_analysis', {}).get('counts', {})
    observed = inventory.get('counts', {})
    for key in ('internal_functions', 'internal_thunks', 'external_functions', 'total_functions'):
        if key not in expected or observed.get(key) != expected[key]:
            raise ValueError(f'inventory count mismatch for {key}')


def load_identity(exe: Path, target_path: Path, inventory_path: Path) -> tuple[SW.PinnedPE, dict, dict, str]:
    target = json.loads(target_path.read_bytes())
    inventory = json.loads(inventory_path.read_bytes())
    pe = SW.PinnedPE.from_path(exe, target)
    validate_inventory(inventory, target, pe.sha256)
    validate_inventory_counts(inventory, target)
    if inventory.get('target_id') != target.get('target_id'):
        raise ValueError('inventory target_id does not match the target manifest')
    return pe, target, inventory, file_sha256(inventory_path)


def split_operands(text: str) -> list[str]:
    """Split Intel operands without splitting commas inside an address."""
    result, start, depth = [], 0, 0
    for index, char in enumerate(text):
        if char == '[':
            depth += 1
        elif char == ']':
            depth -= 1
        elif char == ',' and depth == 0:
            result.append(text[start:index].strip())
            start = index + 1
    tail = text[start:].strip()
    if tail:
        result.append(tail)
    return result


def parse_number(text: str) -> int:
    return int(text, 16 if text.lower().lstrip('+-').startswith('0x') else 10)


def memory_operand(operand: str, position: int) -> dict | None:
    """Parse one objdump Intel memory operand; return None for non-memory."""
    match = re.search(r'\[([^\]]+)\]', operand)
    if not match:
        absolute_match = re.fullmatch(
            r'(?:(?:(?:BYTE|WORD|DWORD|QWORD|TBYTE|XMMWORD|YMMWORD|ZMMWORD)\s+PTR\s+)?'
            r'[a-z]{2}:|(?:BYTE|WORD|DWORD|QWORD|TBYTE|XMMWORD|YMMWORD|ZMMWORD)\s+PTR\s+)'
            r'([+-]?(?:0x[0-9a-f]+|[0-9]+))', operand, re.I)
        if not absolute_match:
            return None
        value = parse_number(absolute_match.group(1))
        size_match = re.search(r'\b(BYTE|WORD|DWORD|QWORD|TBYTE|XMMWORD|YMMWORD|ZMMWORD)\s+PTR\b', operand, re.I)
        size = _SIZE[size_match.group(1).upper()] if size_match else None
        return {'position': position, 'size': size, 'base': None, 'index': None,
                'scale': 1, 'displacement': value, 'absolute': value,
                'expression': absolute_match.group(1).lower(), 'text': operand,
                'parse_error': None}
    size = None
    size_match = re.search(r'\b(BYTE|WORD|DWORD|QWORD|TBYTE|XMMWORD|YMMWORD|ZMMWORD)\s+PTR\b', operand, re.I)
    if size_match:
        size = _SIZE[size_match.group(1).upper()]
    expression = re.sub(r'\s+', '', match.group(1).lower())
    expression = re.sub(r'^[a-z]{2}:', '', expression)
    base = index_reg = None
    scale = 1
    displacement = 0
    absolute = None
    error = None
    try:
        terms = re.findall(r'[+-]?[^+-]+', expression)
        if not terms:
            raise ValueError('empty address expression')
        for term in terms:
            sign = -1 if term.startswith('-') else 1
            body = term.lstrip('+-')
            if '*' in body:
                register, factor = body.split('*', 1)
                if not _REGISTER.fullmatch(register) or factor not in ('1', '2', '4', '8'):
                    raise ValueError(f'unsupported indexed term {term!r}')
                if index_reg is not None:
                    raise ValueError('multiple index registers')
                index_reg, scale = register, int(factor) * sign
            elif _REGISTER.fullmatch(body):
                if base is not None:
                    raise ValueError('multiple base registers')
                base = body
            elif _NUMBER.fullmatch(body):
                displacement += sign * parse_number(body)
            else:
                raise ValueError(f'unsupported address term {term!r}')
        if base is None and index_reg is None:
            absolute = displacement
    except ValueError as exc:
        error = str(exc)
        base = index_reg = None
        absolute = None
    return {
        'position': position, 'size': size, 'base': base, 'index': index_reg,
        'scale': scale, 'displacement': displacement, 'absolute': absolute,
        'expression': expression, 'text': operand, 'parse_error': error,
    }


def classify_access(mnemonic: str, position: int, operand_count: int) -> str:
    """Conservative access table; unlisted mnemonics/positions are unknown."""
    if mnemonic == 'lea':
        return 'none'
    if mnemonic in ('mov', 'movzx', 'movsx'):
        return 'write' if position == 0 else 'read' if position == 1 else 'unknown'
    if mnemonic in ('add', 'sub', 'and', 'or', 'xor'):
        return 'rw' if position == 0 else 'read' if position == 1 else 'unknown'
    if mnemonic in ('inc', 'dec', 'neg', 'not'):
        return 'rw' if position == 0 else 'unknown'
    if mnemonic in ('shl', 'shr', 'sar', 'rol', 'ror'):
        return 'rw' if position == 0 else 'read' if position == 1 else 'unknown'
    if mnemonic in {'seta', 'setae', 'setb', 'setbe', 'setc', 'sete', 'setg', 'setge',
                    'setl', 'setle', 'setna', 'setnae', 'setnb', 'setnbe', 'setnc', 'setne',
                    'setng', 'setnge', 'setnl', 'setnle', 'setno', 'setnp', 'setns', 'setnz',
                    'seto', 'setp', 'setpe', 'setpo', 'sets', 'setz'}:
        return 'write' if position == 0 else 'unknown'
    if mnemonic == 'xchg':
        return 'rw' if position < operand_count else 'unknown'
    if mnemonic == 'cmpxchg':
        return 'rw' if position == 0 else 'read' if position == 1 else 'unknown'
    if mnemonic == 'pop':
        return 'write' if position == 0 else 'unknown'
    if mnemonic == 'push':
        return 'read' if position == 0 else 'unknown'
    if mnemonic in ('cmp', 'test'):
        return 'read'
    if mnemonic in ('fld', 'fild'):
        return 'read' if position == 0 else 'unknown'
    if mnemonic in ('fst', 'fstp', 'fist', 'fistp', 'fnstsw'):
        return 'write' if position == 0 else 'unknown'
    if mnemonic == 'stos':
        return 'write' if position == 0 else 'unknown'
    if mnemonic == 'movs':
        return 'write' if position == 0 else 'read' if position == 1 else 'unknown'
    if mnemonic == 'call' or mnemonic.startswith('j'):
        return 'read' if position == 0 else 'unknown'
    return 'unknown'


def parse_instruction(va: int, text: str, raw: bytes = b'') -> dict:
    """Decode objdump text into the normalized instruction/operand records."""
    match = re.match(r'^((?:(?:rep|repz|repnz|repe|repne|lock|bnd|data16|addr32)\s+)*)(\S+)\s*(.*)$', text, re.I)
    if not match:
        raise ValueError(f'cannot parse instruction text at {va:#x}: {text!r}')
    prefixes = [token.lower() for token in match.group(1).split()]
    mnemonic = match.group(2).lower()
    operands = split_operands(match.group(3))
    normalized = mnemonic
    inferred_size = None
    for stem in ('stos', 'movs', 'lods', 'scas', 'cmps'):
        if mnemonic.startswith(stem) and mnemonic[len(stem):] in _STRING_SIZE:
            normalized = stem
            inferred_size = _STRING_SIZE[mnemonic[len(stem):]]
            break
    memories, immediates = [], []
    for position, operand in enumerate(operands):
        memory = memory_operand(operand, position)
        if memory is not None:
            if memory['size'] is None:
                memory['size'] = inferred_size
            memory['access'] = classify_access(normalized, position, len(operands))
            memories.append(memory)
        elif _NUMBER.fullmatch(operand):
            immediates.append({'position': position, 'value': parse_number(operand)})
    direct_kind = None
    direct_target = None
    if normalized == 'call' or normalized.startswith('j'):
        direct_kind = 'call' if normalized == 'call' else 'jump'
        if immediates:
            direct_target = immediates[0]['value']
    repeated = any(prefix in ('rep', 'repz', 'repnz', 'repe', 'repne') for prefix in prefixes)
    bulk_kind = bulk_name = bulk_write_base = bulk_read_base = None
    if repeated and normalized in ('stos', 'movs'):
        bulk_kind = 'rep_stos' if normalized == 'stos' else 'rep_movs'
        bulk_name = f'rep {normalized}'
        bulk_write_base = memories[0]['base'] if memories and memories[0]['base'] else 'edi'
        if normalized == 'movs':
            bulk_read_base = memories[1]['base'] if len(memories) > 1 and memories[1]['base'] else 'esi'
    return {
        'va': va, 'size': len(raw), 'raw': raw, 'mnemonic': normalized,
        'text': text, 'prefixes': prefixes, 'memories': memories,
        'immediates': immediates, 'direct_kind': direct_kind,
        'direct_target': direct_target, 'bulk_kind': bulk_kind,
        'bulk_name': bulk_name, 'bulk_write_base': bulk_write_base,
        'bulk_read_base': bulk_read_base,
    }


def known_bulk_targets(inventory: dict) -> dict[int, str]:
    targets = dict(REVIEWED_BULK_TARGETS)
    pattern = re.compile(r'^_?(?:memset|memcpy|memmove|memcmp|strcpy|strncpy|strcat|strncat|wcscpy|wcsncpy)$', re.I)
    for function in inventory['functions']:
        for target in function.get('thunk_targets', []):
            name = target.get('name') or ''
            if target.get('external') and pattern.fullmatch(name):
                targets[function['entry_va']] = name
    return targets


def body_clusters(inventory: dict) -> tuple[list[tuple[int, int]], list[tuple[int, int, int]]]:
    """Merge only touching body ranges; gaps may contain data or unanalyzed code."""
    ranges = sorted((start, end, function['entry_va'])
                    for function in inventory['functions']
                    for start, end in function['body_ranges'] if start < end)
    clusters: list[tuple[int, int]] = []
    owners: list[tuple[int, int, int]] = []
    for start, end, entry in ranges:
        if owners and start < owners[-1][1]:
            raise ValueError(f'overlapping inventory bodies at {start:#x}')
        if clusters and start == clusters[-1][1]:
            clusters[-1] = (clusters[-1][0], end)
        else:
            clusters.append((start, end))
        owners.append((start, end, entry))
    return clusters, owners


def read_span(pe: SW.PinnedPE, start: int, end: int) -> bytes:
    """Read a long code span through bounded, verified PE reads."""
    pieces = []
    for offset in range(start, end, SW.MAX_RANGE):
        pieces.append(pe.read_va(offset, min(end, offset + SW.MAX_RANGE)))
    return b''.join(pieces)


def decode_cluster(pe: SW.PinnedPE, start: int, end: int) -> list[dict]:
    data = read_span(pe, start, end)
    with tempfile.TemporaryFile() as stream:
        stream.write(data)
        stream.flush()
        proc = subprocess.run(
            ['/usr/bin/objdump', '-D', '-b', 'binary', '-m', 'i386', '-M', 'intel',
             '-w', '--insn-width=16', f'--adjust-vma={start:#x}',
             f'/proc/self/fd/{stream.fileno()}'],
            pass_fds=(stream.fileno(),), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, check=True, timeout=120,
            env={'LC_ALL': 'C', 'LANG': 'C', 'PATH': '/usr/bin:/bin'})
    result = []
    for line in proc.stdout.splitlines():
        columns = line.strip().split('\t')
        if len(columns) < 3 or not columns[0].endswith(':'):
            continue
        try:
            va = int(columns[0][:-1], 16)
            raw = bytes.fromhex(columns[1].strip())
            text = ' '.join(columns[2].split())
        except ValueError as exc:
            raise ValueError(f'unsupported objdump output line: {line!r}') from exc
        if not raw or va < start or va + len(raw) > end:
            raise ValueError(f'decoder produced an out-of-range instruction at {va:#x}')
        result.append(parse_instruction(va, text, raw))
    return result


def load_data_items(path: Path | None, target: dict, inventory_hash: str) -> tuple[list[dict], str | None]:
    if path is None or not path.exists():
        return [], None
    raw = path.read_bytes()
    data = json.loads(raw)
    expected = {'schema_version': SCHEMA_VERSION, 'target_id': target['target_id'],
                'executable_sha256': target['executable']['sha256'],
                'image_base': int(target['executable']['image_base'], 16),
                'inventory_sha256': inventory_hash}
    if any(data.get(key) != value for key, value in expected.items()):
        raise ValueError('data-item export identity does not match target/inventory')
    items = data.get('items')
    if not isinstance(items, list):
        raise ValueError('data-item export items must be an array')
    previous = None
    for item in items:
        start, end = item.get('start'), item.get('end')
        if type(start) is not int or type(end) is not int or not start < end:
            raise ValueError('invalid data-item range')
        if previous is not None and start < previous:
            raise ValueError('data-item ranges overlap or are not sorted')
        if not isinstance(item.get('section'), str) or not isinstance(item.get('name'), str):
            raise ValueError('data-item section and name must be strings')
        previous = end
    return items, hashlib.sha256(raw).hexdigest()


def create_schema(conn: sqlite3.Connection) -> None:
    conn.executescript('''
        PRAGMA page_size=4096;
        PRAGMA journal_mode=OFF;
        PRAGMA synchronous=OFF;
        PRAGMA user_version=1;
        CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID;
        CREATE TABLE functions (
            entry_va INTEGER PRIMARY KEY, name TEXT NOT NULL, section TEXT NOT NULL,
            body_ranges TEXT NOT NULL, body_bytes INTEGER NOT NULL
        );
        CREATE TABLE instructions (
            va INTEGER PRIMARY KEY, function_entry INTEGER NOT NULL, mnemonic TEXT NOT NULL,
            text TEXT NOT NULL, size INTEGER NOT NULL, raw BLOB NOT NULL,
            prefixes TEXT NOT NULL, direct_kind TEXT, direct_target INTEGER,
            bulk_kind TEXT, bulk_name TEXT, bulk_write_base TEXT, bulk_read_base TEXT,
            FOREIGN KEY(function_entry) REFERENCES functions(entry_va)
        );
        CREATE TABLE operands (
            va INTEGER NOT NULL, position INTEGER NOT NULL, access TEXT NOT NULL,
            size INTEGER, base TEXT, index_reg TEXT, scale INTEGER NOT NULL,
            displacement INTEGER NOT NULL, absolute INTEGER, expression TEXT NOT NULL,
            text TEXT NOT NULL, parse_error TEXT,
            PRIMARY KEY(va, position), FOREIGN KEY(va) REFERENCES instructions(va)
        ) WITHOUT ROWID;
        CREATE TABLE immediates (
            va INTEGER NOT NULL, position INTEGER NOT NULL, value INTEGER NOT NULL,
            PRIMARY KEY(va, position), FOREIGN KEY(va) REFERENCES instructions(va)
        ) WITHOUT ROWID;
        CREATE TABLE data_items (
            start INTEGER NOT NULL, end INTEGER NOT NULL, section TEXT NOT NULL,
            name TEXT NOT NULL, PRIMARY KEY(start, end)
        ) WITHOUT ROWID;
        CREATE INDEX idx_instructions_function ON instructions(function_entry, va);
        CREATE INDEX idx_instructions_target ON instructions(direct_kind, direct_target);
        CREATE INDEX idx_operands_offset ON operands(displacement, access, base, size);
        CREATE INDEX idx_operands_absolute ON operands(absolute, access);
        CREATE INDEX idx_operands_va_access ON operands(va, access);
        CREATE INDEX idx_immediates_value ON immediates(value, va);
    ''')


def build_index(exe: Path, target_path: Path, inventory_path: Path, output: Path,
                data_items_path: Path | None = DEFAULT_DATA_ITEMS) -> dict:
    started = time.perf_counter()
    pe, target, inventory, inventory_hash = load_identity(exe, target_path, inventory_path)
    items, data_hash = load_data_items(data_items_path, target, inventory_hash)
    clusters, owners = body_clusters(inventory)
    sections = {section.name for section in pe.sections}
    for function in inventory['functions']:
        if function.get('section') not in sections:
            raise ValueError(f"inventory function {function['entry_va']:#x} has an unknown section")
    owner_starts = [row[0] for row in owners]
    bulk_targets = known_bulk_targets(inventory)
    output.parent.mkdir(parents=True, exist_ok=True)
    temporary = output.with_name(output.name + '.tmp')
    if temporary.exists():
        temporary.unlink()
    counts = {'instructions': 0, 'memory_operands': 0, 'unknown_access': 0,
              'unknown_mnemonics': set(), 'parse_errors': 0, 'clusters': len(clusters)}
    try:
        with sqlite3.connect(temporary) as conn:
            create_schema(conn)
            conn.executemany('INSERT INTO functions VALUES (?, ?, ?, ?, ?)', [
                (f['entry_va'], f['name'], f['section'], json.dumps(f['body_ranges'], separators=(',', ':')),
                 sum(end - start for start, end in f['body_ranges']))
                for f in inventory['functions']])
            conn.executemany('INSERT INTO data_items VALUES (?, ?, ?, ?)', [
                (item['start'], item['end'], item['section'], item['name']) for item in items])
            for number, (start, end) in enumerate(clusters, 1):
                instructions = decode_cluster(pe, start, end)
                for insn in instructions:
                    index = bisect.bisect_right(owner_starts, insn['va']) - 1
                    if index < 0:
                        raise ValueError(f'no owner for instruction {insn["va"]:#x}')
                    owner_start, owner_end, entry = owners[index]
                    if not owner_start <= insn['va'] < owner_end:
                        raise ValueError(f'instruction {insn["va"]:#x} is outside inventory bodies')
                    if insn['direct_kind'] == 'call' and insn['direct_target'] in bulk_targets:
                        insn['bulk_kind'] = 'known_call'
                        insn['bulk_name'] = bulk_targets[insn['direct_target']]
                    conn.execute('INSERT INTO instructions VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)', [
                        insn['va'], entry, insn['mnemonic'], insn['text'], insn['size'],
                        insn['raw'], json.dumps(insn['prefixes'], separators=(',', ':')),
                        insn['direct_kind'], insn['direct_target'], insn['bulk_kind'],
                        insn['bulk_name'], insn['bulk_write_base'], insn['bulk_read_base']])
                    for memory in insn['memories']:
                        conn.execute('INSERT INTO operands VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)', [
                            insn['va'], memory['position'], memory['access'], memory['size'],
                            memory['base'], memory['index'], memory['scale'], memory['displacement'],
                            memory['absolute'], memory['expression'], memory['text'], memory['parse_error']])
                        counts['memory_operands'] += 1
                        counts['unknown_access'] += memory['access'] == 'unknown'
                        counts['parse_errors'] += memory['parse_error'] is not None
                    conn.executemany('INSERT INTO immediates VALUES (?, ?, ?)', [
                        (insn['va'], item['position'], item['value']) for item in insn['immediates']])
                    if any(memory['access'] == 'unknown' for memory in insn['memories']):
                        counts['unknown_mnemonics'].add(insn['mnemonic'])
                    counts['instructions'] += 1
                if number % 250 == 0 or number == len(clusters):
                    print(f'[xref] decoded {number}/{len(clusters)} clusters, {counts["instructions"]} instructions', flush=True)
            meta = {
                'schema_version': str(SCHEMA_VERSION), 'decoder': DECODER,
                'target_id': target['target_id'], 'executable_sha256': pe.sha256,
                'image_base': str(pe.image_base), 'inventory_sha256': inventory_hash,
                'data_items_sha256': data_hash or '', 'function_count': str(len(inventory['functions'])),
                'instruction_count': str(counts['instructions']),
                'memory_operand_count': str(counts['memory_operands']),
                'unknown_access_count': str(counts['unknown_access']),
                'memory_parse_error_count': str(counts['parse_errors']),
                'unknown_mnemonics': json.dumps(sorted(counts['unknown_mnemonics']), separators=(',', ':')),
            }
            conn.executemany('INSERT INTO meta VALUES (?, ?)', sorted(meta.items()))
            integrity = conn.execute('PRAGMA integrity_check').fetchone()[0]
            if integrity != 'ok':
                raise ValueError(f'index integrity check failed: {integrity}')
        os.replace(temporary, output)
    finally:
        if temporary.exists():
            temporary.unlink()
    elapsed = time.perf_counter() - started
    counts['elapsed_seconds'] = round(elapsed, 3)
    counts['index_bytes'] = output.stat().st_size
    counts['unknown_mnemonics'] = sorted(counts['unknown_mnemonics'])
    return counts


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--exe', type=Path, default=DEFAULT_EXE)
    parser.add_argument('--target', type=Path, default=DEFAULT_TARGET)
    parser.add_argument('--inventory', type=Path, default=DEFAULT_INVENTORY)
    parser.add_argument('--output', type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument('--data-items', type=Path, default=DEFAULT_DATA_ITEMS)
    args = parser.parse_args(argv)
    try:
        if args.output.resolve().parent != (LOCAL / 'xref').resolve():
            raise ValueError(f'--output must be a direct child of {LOCAL / "xref"}')
        counts = build_index(args.exe, args.target, args.inventory, args.output, args.data_items)
        print(json.dumps(counts, indent=2, sort_keys=True))
        print(f'[xref] index={args.output} bytes={counts["index_bytes"]} elapsed={counts["elapsed_seconds"]:.3f}s')
        return 0
    except (OSError, ValueError, KeyError, sqlite3.Error, subprocess.SubprocessError) as exc:
        print(f'xref_index: {exc}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
