#!/usr/bin/env python3
"""Bounded, PE-verified working context for one inventory function.

The context is what a research worker needs to form a proposal for one entry:
the function's body ranges, a size-capped Intel-syntax disassembly decoded
from the pinned executable (never from a second read of the source path), the
calls it makes, the functions that call it, and the exact static evidence
anchors a decision may cite. Output is local working data under
``local-data/``; it is never catalog content.

    python3 tools/function_context.py --exe /path/to/MBAA.exe --entry 0x421c10
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile

TOOLS = Path(__file__).resolve().parent
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))
import static_witness as SW  # noqa: E402

ROOT = TOOLS.parent
DEFAULT_TARGET = ROOT / 'targets' / 'mbaacc-107-rev140.json'
DEFAULT_INVENTORY = ROOT / 'local-data' / 'inventory.json'
DEFAULT_MAX_CHARS = 9000
MAX_RELATIONS = 48
_LINE = re.compile(r'^\s*([0-9a-f]+):\s+(.*\S)\s*$')
_TARGET = re.compile(r'\b0x([0-9a-f]{6,8})\b')


def disassemble(pe: SW.PinnedPE, start: int, end: int) -> list[tuple[int, str]]:
    """Decode one range of the verified image with objdump; return (va, text)."""
    data = pe.read_va(start, end)
    with tempfile.TemporaryFile() as stream:
        stream.write(data)
        stream.flush()
        proc = subprocess.run(
            ['objdump', '-D', '-b', 'binary', '-m', 'i386', '-M', 'intel',
             '--no-show-raw-insn', f'--adjust-vma={start:#x}', f'/proc/self/fd/{stream.fileno()}'],
            pass_fds=(stream.fileno(),), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            text=True, check=True, timeout=30, env={'LC_ALL': 'C', 'PATH': '/usr/bin:/bin'})
    lines = []
    for line in proc.stdout.splitlines():
        match = _LINE.match(line)
        if match:
            lines.append((int(match.group(1), 16), ' '.join(match.group(2).split())))
    return lines


class Context:
    def __init__(self, pe: SW.PinnedPE, inventory: dict):
        if inventory.get('executable_sha256') != pe.sha256 or inventory.get('image_base') != pe.image_base:
            raise ValueError('inventory does not match the pinned executable')
        self.pe = pe
        self.functions = {f['entry_va']: f for f in inventory['functions']}
        self.externals = {f['entry_va']: f for f in inventory.get('external_functions', [])
                          if isinstance(f.get('entry_va'), int)}
        self.callers: dict[int, set[int]] = {}
        for function in inventory['functions']:
            for call in function.get('calls', []):
                if isinstance(call.get('va'), int):
                    self.callers.setdefault(call['va'], set()).add(function['entry_va'])

    def owner_hint(self, va: int) -> dict:
        """Where an address that is not an entry lives: inside a function, or data."""
        for entry, function in self.functions.items():
            if any(lo <= va < hi for lo, hi in function['body_ranges']):
                return {'inside_function': entry, 'inside_function_hex': f'{entry:#x}'}
        return {'section': self.pe.section_of(va) if hasattr(self.pe, 'section_of') else None}

    def label(self, va: int) -> str | None:
        function = self.functions.get(va) or self.externals.get(va)
        return function.get('name') if function else None

    def build(self, entry: int, *, max_chars: int = DEFAULT_MAX_CHARS) -> dict:
        function = self.functions.get(entry)
        if function is None:
            raise ValueError(f'{entry:#x} is not an inventory function entry')
        ranges = [tuple(pair) for pair in function['body_ranges']]
        listing, used, truncated = [], 0, False
        for start, end in ranges:
            for chunk in range(start, end, SW.MAX_RANGE):
                for va, text in disassemble(self.pe, chunk, min(end, chunk + SW.MAX_RANGE)):
                    names = sorted({self.label(int(t, 16)) for t in _TARGET.findall(text)} - {None})
                    line = f'{va:08x}: {text}' + (f'  ; {", ".join(names)}' if names else '')
                    if used + len(line) + 1 > max_chars:
                        truncated = True
                        break
                    listing.append(line)
                    used += len(line) + 1
                if truncated:
                    break
            if truncated:
                break
        calls = [{'va': c.get('va'), 'kind': c.get('kind'),
                  'name': c.get('name') or (self.label(c['va']) if isinstance(c.get('va'), int)
                                            else None)}
                 for c in function.get('calls', [])]
        callers = sorted(self.callers.get(entry, ()))
        return {
            'entry_va': entry, 'rva': entry - self.pe.image_base,
            'ghidra_name': function.get('name'), 'is_thunk': function.get('is_thunk') is True,
            'body_ranges': [list(pair) for pair in ranges],
            'body_bytes': sum(end - start for start, end in ranges),
            'allowed_static_evidence': [{'kind': 'static', 'va_start': start, 'va_end': end}
                                        for start, end in ranges],
            'calls': calls[:MAX_RELATIONS], 'calls_truncated': len(calls) > MAX_RELATIONS,
            'callers': [{'va': va, 'name': self.label(va)} for va in callers[:MAX_RELATIONS]],
            'callers_truncated': len(callers) > MAX_RELATIONS,
            'disassembly': listing, 'disassembly_truncated': truncated,
            'range_sha256': [self.pe.digest_va(start, end) if end - start <= SW.MAX_RANGE else None
                             for start, end in ranges],
        }


def data_view(pe, start: int, end: int) -> dict:
    """Hex, ASCII and little-endian dwords of a data range, with pointer labels."""
    data = pe.read_data(start, end)
    dwords = [int.from_bytes(data[i:i + 4], 'little') for i in range(0, len(data) - 3, 4)]
    return {'va_start': start, 'va_end': end, 'section': pe.section_of(start),
            'hex': data.hex(), 'ascii': ''.join(chr(b) if 32 <= b < 127 else '.' for b in data),
            'dwords': [f'{value:08x}' for value in dwords],
            'citable': False}


def load(exe: Path, target_path: Path = DEFAULT_TARGET,
         inventory_path: Path = DEFAULT_INVENTORY) -> Context:
    target = json.loads(Path(target_path).read_bytes())
    inventory = json.loads(Path(inventory_path).read_bytes())
    return Context(SW.PinnedPE.from_path(exe, target), inventory)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--exe', required=True, type=Path)
    parser.add_argument('--target', type=Path, default=DEFAULT_TARGET)
    parser.add_argument('--inventory', type=Path, default=DEFAULT_INVENTORY)
    parser.add_argument('--data', nargs=2, action='append', default=[], metavar=('START', 'END'),
                        type=lambda text: int(text, 0),
                        help='also dump a data range from any section (repeatable, not citable)')
    parser.add_argument('--entry', action='append', default=[],
                        type=lambda text: int(text, 0), help='entry VA (repeatable)')
    parser.add_argument('--max-chars', type=int, default=DEFAULT_MAX_CHARS,
                        help='disassembly character budget per function')
    args = parser.parse_args(argv)
    if not 200 <= args.max_chars <= 200_000:
        parser.error('--max-chars must be in 200..200000')
    try:
        context = load(args.exe, args.target, args.inventory)
        if not args.entry and not args.data:
            raise ValueError('give at least one --entry or --data range')
        functions = []
        for va in args.entry:
            try:
                functions.append(context.build(va, max_chars=args.max_chars))
            except ValueError as exc:
                # One bad address (data, interior label) must not hide the others.
                hint = context.owner_hint(va)
                functions.append({'entry_va': va, 'error': str(exc), **hint})
        result = {'functions': functions,
                  'data': [data_view(context.pe, start, end) for start, end in args.data]}
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        print(f'function_context: {exc}', file=sys.stderr)
        return 1
    print(json.dumps(result, indent=1))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
