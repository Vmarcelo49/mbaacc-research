#!/usr/bin/env python3
"""Bounded, PE-verified context for inventory functions and interior VAs.

Resolve any interior VA with --at, request an instruction-aligned citable range
with --range, or inspect a complete entry with --entry. Disassembly is decoded
from the pinned executable snapshot, never from a second read of the source.
Output is local working data under local-data/ and is never catalog content.

    python3 tools/function_context.py --at 0x46999f
    python3 tools/function_context.py --entry 0x470fc0 --range 0x470fc0 0x471100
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
DEFAULT_EXE = ROOT.parent / 'mbaacc-remake' / 'MBAACC' / 'MBAA.exe'
DEFAULT_MAX_CHARS = 9000
MAX_RELATIONS = 48
_LINE = re.compile(r'^\s*([0-9a-f]+):\s+(.*\S)\s*$')
_TARGET = re.compile(r'\b0x([0-9a-f]{6,8})\b')
OUTSIDE_MESSAGE = 'not inside any inventory function (unanalyzed code or data)'


def read_span(pe: SW.PinnedPE, start: int, end: int) -> bytes:
    """Read a long span via bounded reads from the verified snapshot."""
    return b''.join(pe.read_va(offset, min(end, offset + SW.MAX_RANGE))
                    for offset in range(start, end, SW.MAX_RANGE))


def disassemble_span(pe: SW.PinnedPE, start: int, end: int) -> list[tuple[int, str]]:
    """Decode a whole span once, never splitting an instruction at a read chunk."""
    data = read_span(pe, start, end)
    with tempfile.TemporaryFile() as stream:
        stream.write(data)
        stream.flush()
        proc = subprocess.run(
            ['objdump', '-D', '-b', 'binary', '-m', 'i386', '-M', 'intel',
             '--no-show-raw-insn', f'--adjust-vma={start:#x}', f'/proc/self/fd/{stream.fileno()}'],
            pass_fds=(stream.fileno(),), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            text=True, check=True, timeout=120, env={'LC_ALL': 'C', 'PATH': '/usr/bin:/bin'})
    lines = []
    for line in proc.stdout.splitlines():
        match = _LINE.match(line)
        if match:
            lines.append((int(match.group(1), 16), ' '.join(match.group(2).split())))
    return lines


def disassemble(pe: SW.PinnedPE, start: int, end: int) -> list[tuple[int, str]]:
    """Compatibility wrapper for one bounded range."""
    return disassemble_span(pe, start, end)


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

    def owner_entry(self, va: int) -> int | None:
        for entry, function in self.functions.items():
            if any(lo <= va < hi for lo, hi in function['body_ranges']):
                return entry
        return None

    def owner_hint(self, va: int) -> dict:
        """Describe an interior VA or the nearest bodies around an unowned VA."""
        owner = self.owner_entry(va)
        if owner is not None:
            return {'inside_function': owner, 'inside_function_hex': f'{owner:#x}'}
        preceding, following = None, None
        for entry, function in self.functions.items():
            for start, end in function['body_ranges']:
                if end <= va and (preceding is None or end > preceding['body_boundary_va']):
                    preceding = {'entry_va': entry, 'ghidra_name': function.get('name'),
                                 'body_boundary_va': end, 'distance': va - end}
                if start > va and (following is None or start < following['body_boundary_va']):
                    following = {'entry_va': entry, 'ghidra_name': function.get('name'),
                                 'body_boundary_va': start, 'distance': start - va}
        return {
            'section': self.pe.section_of(va) if hasattr(self.pe, 'section_of') else None,
            'message': OUTSIDE_MESSAGE,
            'nearest_preceding_function': preceding,
            'nearest_following_function': following,
        }

    def label(self, va: int) -> str | None:
        function = self.functions.get(va) or self.externals.get(va)
        return function.get('name') if function else None

    def _function(self, entry: int) -> dict:
        function = self.functions.get(entry)
        if function is None:
            raise ValueError(f'{entry:#x} is not an inventory function entry')
        return function

    def _decoded(self, function: dict) -> list[dict]:
        decoded = []
        for range_index, (start, end) in enumerate(function['body_ranges']):
            instructions = disassemble_span(self.pe, start, end)
            for index, (va, body_text) in enumerate(instructions):
                next_va = instructions[index + 1][0] if index + 1 < len(instructions) else end
                decoded.append({'va': va, 'text': body_text, 'next_va': next_va,
                                'range_index': range_index})
        return decoded

    def _line(self, instruction: dict) -> str:
        names = sorted({self.label(int(value, 16)) for value in _TARGET.findall(instruction['text'])} - {None})
        return f"{instruction['va']:08x}: {instruction['text']}" + (f'  ; {", ".join(names)}' if names else '')

    def _metadata(self, entry: int, function: dict) -> dict:
        ranges = [tuple(pair) for pair in function['body_ranges']]
        calls = [{'va': call.get('va'), 'kind': call.get('kind'),
                  'name': call.get('name') or (self.label(call['va']) if isinstance(call.get('va'), int) else None)}
                 for call in function.get('calls', [])]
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
        }

    def _body_hashes(self, function: dict) -> list[str | None]:
        return [self.pe.digest_va(start, end) if end - start <= SW.MAX_RANGE else None
                for start, end in function['body_ranges']]

    @staticmethod
    def _window_evidence(selected: list[dict]) -> list[dict]:
        evidence = []
        for instruction in selected:
            if (evidence and evidence[-1]['range_index'] == instruction['range_index']
                    and evidence[-1]['va_end'] == instruction['va']):
                evidence[-1]['va_end'] = instruction['next_va']
            else:
                evidence.append({'range_index': instruction['range_index'],
                                 'kind': 'static', 'va_start': instruction['va'],
                                 'va_end': instruction['next_va']})
        return evidence

    def _hash_evidence(self, evidence: list[dict]) -> list[dict]:
        return [{'kind': item['kind'], 'va_start': item['va_start'], 'va_end': item['va_end'],
                 'range_sha256': self.pe.digest_va(item['va_start'], item['va_end'])}
                for item in evidence]

    def build(self, entry: int, *, max_chars: int = DEFAULT_MAX_CHARS) -> dict:
        function = self._function(entry)
        result = self._metadata(entry, function)
        listing, used, truncated = [], 0, False
        for instruction in self._decoded(function):
            line = self._line(instruction)
            if used + len(line) + 1 > max_chars:
                truncated = True
                break
            listing.append(line)
            used += len(line) + 1
        result.update(disassembly=listing, disassembly_truncated=truncated,
                      range_sha256=self._body_hashes(function))
        return result

    def build_at(self, entry: int, at: int, *, before: int = 40, after: int = 40,
                 max_chars: int = DEFAULT_MAX_CHARS) -> dict:
        function = self._function(entry)
        if self.owner_entry(at) != entry:
            raise ValueError(f'{at:#x} is not inside inventory function {entry:#x}')
        decoded = self._decoded(function)
        if not decoded:
            raise ValueError(f'function {entry:#x} has no decodable instructions')
        center = max((index for index, insn in enumerate(decoded) if insn['va'] <= at), default=0)
        start_index = max(0, center - before)
        stop_index = min(len(decoded), center + after + 1)
        selected = decoded[start_index:stop_index]
        listing, used, truncated = [], 0, False
        included = []
        for instruction in selected:
            line = self._line(instruction)
            if used + len(line) + 1 > max_chars:
                truncated = True
                break
            listing.append(line)
            included.append(instruction)
            used += len(line) + 1
        evidence = self._hash_evidence(self._window_evidence(included))
        result = self._metadata(entry, function)
        result.update(
            at_va=at, center_va=decoded[center]['va'], disassembly=listing,
            disassembly_truncated=truncated, body_range_sha256=self._body_hashes(function),
            range_sha256=[item['range_sha256'] for item in evidence],
            window={'before_requested': before, 'after_requested': after,
                    'before_returned': center - start_index,
                    'after_returned': stop_index - 1 - center,
                    'instructions_returned': len(included), 'evidence': evidence})
        return result

    def build_range(self, entry: int, start: int, end: int, *,
                    max_chars: int = DEFAULT_MAX_CHARS) -> dict:
        function = self._function(entry)
        if not any(lo <= start < end <= hi for lo, hi in function['body_ranges']):
            raise ValueError('range must lie within one contiguous function body range')
        decoded = [insn for insn in self._decoded(function) if start <= insn['va'] < end]
        if not decoded or decoded[0]['va'] != start or decoded[-1]['next_va'] != end:
            raise ValueError('range boundaries must match decoded instruction boundaries')
        listing, used, truncated = [], 0, False
        for instruction in decoded:
            line = self._line(instruction)
            if used + len(line) + 1 > max_chars:
                truncated = True
                break
            listing.append(line)
            used += len(line) + 1
        digest = self.pe.digest_va(start, end)
        result = self._metadata(entry, function)
        result.update(requested_range=[start, end], disassembly=listing,
                      disassembly_truncated=truncated, body_range_sha256=self._body_hashes(function),
                      range_sha256=[digest], window={'evidence': [
                          {'kind': 'static', 'va_start': start, 'va_end': end, 'range_sha256': digest}]})
        return result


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
    parser.add_argument('--exe', type=Path, default=DEFAULT_EXE)
    parser.add_argument('--target', type=Path, default=DEFAULT_TARGET)
    parser.add_argument('--inventory', type=Path, default=DEFAULT_INVENTORY)
    parser.add_argument('--data', nargs=2, action='append', default=[], metavar=('START', 'END'),
                        type=lambda value: int(value, 0),
                        help='also dump a data range from any section (repeatable, not citable)')
    parser.add_argument('--entry', action='append', default=[],
                        type=lambda value: int(value, 0), help='entry VA (repeatable)')
    parser.add_argument('--at', action='append', default=[],
                        type=lambda value: int(value, 0), help='interior VA; resolve its function and window it')
    parser.add_argument('--range', dest='ranges', nargs=2, action='append', default=[],
                        metavar=('START', 'END'), type=lambda value: int(value, 0),
                        help='one citable instruction-aligned range within a function')
    parser.add_argument('--before', type=int, default=40, help='instructions before --at (default: 40)')
    parser.add_argument('--after', type=int, default=40, help='instructions after --at (default: 40)')
    parser.add_argument('--max-chars', type=int, default=DEFAULT_MAX_CHARS,
                        help='disassembly character budget per function/window')
    args = parser.parse_args(argv)
    if not 200 <= args.max_chars <= 200_000:
        parser.error('--max-chars must be in 200..200000 (200000 cap)')
    if args.before < 0 or args.after < 0:
        parser.error('--before and --after must be nonnegative')
    if args.ranges and (len(args.entry) != len(args.ranges) or args.at):
        parser.error('--range requires one --entry per range and cannot be combined with --at')
    if not args.entry and not args.at and not args.data:
        parser.error('give at least one --entry, --at or --data range')
    try:
        context = load(args.exe, args.target, args.inventory)
        functions = []
        if not args.ranges:
            for va in args.entry:
                try:
                    functions.append(context.build(va, max_chars=args.max_chars))
                except ValueError as exc:
                    functions.append({'entry_va': va, 'error': str(exc), **context.owner_hint(va)})
        for index, (start, end) in enumerate(args.ranges):
            va = args.entry[index]
            try:
                functions.append(context.build_range(va, start, end, max_chars=args.max_chars))
            except ValueError as exc:
                functions.append({'entry_va': va, 'requested_range': [start, end], 'error': str(exc)})
        for va in args.at:
            entry = context.owner_entry(va)
            if entry is None:
                functions.append({'at_va': va, 'error': OUTSIDE_MESSAGE, **context.owner_hint(va)})
                continue
            try:
                functions.append(context.build_at(entry, va, before=args.before, after=args.after,
                                                   max_chars=args.max_chars))
            except ValueError as exc:
                functions.append({'at_va': va, 'entry_va': entry, 'error': str(exc)})
        result = {'functions': functions,
                  'data': [data_view(context.pe, start, end) for start, end in args.data]}
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        print(f'function_context: {exc}', file=sys.stderr)
        return 1
    print(json.dumps(result, indent=1))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
