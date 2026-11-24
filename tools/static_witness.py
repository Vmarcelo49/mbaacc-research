#!/usr/bin/env python3
"""Read and fingerprint bounded static evidence from the pinned PE32 image."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_TARGET = ROOT / 'targets' / 'mbaacc-107-rev140.json'
DEFAULT_INVENTORY = ROOT / 'local-data' / 'inventory.json'
MAX_RANGE = 0x4000


@dataclass(frozen=True)
class Section:
    name: str
    va: int
    virtual_size: int
    raw_offset: int
    raw_size: int
    executable: bool


class PinnedPE:
    def __init__(self, data: bytes, target: dict):
        expected = target['executable']
        self.sha256 = hashlib.sha256(data).hexdigest()
        if len(data) != expected['size_bytes'] or self.sha256 != expected['sha256']:
            raise ValueError('executable does not match the pinned size and SHA-256')
        if data[:2] != b'MZ' or len(data) < 64:
            raise ValueError('invalid DOS header')
        pe, = struct.unpack_from('<I', data, 0x3c)
        if pe + 24 > len(data) or data[pe:pe + 4] != b'PE\0\0':
            raise ValueError('invalid PE signature')
        machine, count = struct.unpack_from('<HH', data, pe + 4)
        optional_size, = struct.unpack_from('<H', data, pe + 20)
        opt = pe + 24
        table = opt + optional_size
        if (machine != 0x14c or optional_size < 32 or count == 0
                or table + 40 * count > len(data)
                or struct.unpack_from('<H', data, opt)[0] != 0x10b):
            raise ValueError('invalid PE32 i386 headers')
        self.image_base, = struct.unpack_from('<I', data, opt + 28)
        if self.image_base != int(expected['image_base'], 16):
            raise ValueError('PE image base does not match the target')
        entry_rva = struct.unpack_from('<I', data, opt + 16)[0]
        if 'entry_va' in expected and self.image_base + entry_rva != int(expected['entry_va'], 16):
            raise ValueError('PE entry point does not match the target')
        sections = []
        for offset in range(table, table + 40 * count, 40):
            name = data[offset:offset + 8].split(b'\0', 1)[0].decode('ascii', 'replace')
            size, rva, raw_size, raw_offset = struct.unpack_from('<IIII', data, offset + 8)
            flags, = struct.unpack_from('<I', data, offset + 36)
            if raw_size and raw_offset + raw_size > len(data):
                raise ValueError(f'truncated section {name!r}')
            sections.append(Section(name, self.image_base + rva, size or raw_size,
                                    raw_offset, raw_size, bool(flags & 0x20000000)))
        self.sections = tuple(sections)
        self._data = data

    @classmethod
    def from_path(cls, path: Path, target: dict) -> PinnedPE:
        with Path(path).open('rb') as stream:
            data = stream.read(target['executable']['size_bytes'] + 1)
        return cls(data, target)

    def read_va(self, start: int, end: int) -> bytes:
        if type(start) is not int or type(end) is not int or not 0 < end - start <= MAX_RANGE:
            raise ValueError(f'expected a positive range of at most {MAX_RANGE:#x} bytes')
        members = [s for s in self.sections if s.executable and s.va <= start
                   and end <= s.va + min(s.virtual_size, s.raw_size)]
        if len(members) != 1:
            raise ValueError('range must lie within one initialized executable section')
        section = members[0]
        offset = section.raw_offset + start - section.va
        return self._data[offset:offset + end - start]

    def read_data(self, start: int, end: int) -> bytes:
        """Read a bounded range from any section (corroboration, never citable evidence).

        Bytes past a section's initialized raw data are virtual zero fill."""
        if type(start) is not int or type(end) is not int or not 0 < end - start <= MAX_RANGE:
            raise ValueError(f'expected a positive range of at most {MAX_RANGE:#x} bytes')
        members = [s for s in self.sections if s.va <= start and end <= s.va + s.virtual_size]
        if len(members) != 1:
            raise ValueError('range must lie within one section')
        section = members[0]
        result = bytearray(end - start)
        initialized_end = section.va + min(section.virtual_size, section.raw_size)
        if start < initialized_end:
            stop = min(end, initialized_end)
            offset = section.raw_offset + start - section.va
            result[:stop - start] = self._data[offset:offset + stop - start]
        return bytes(result)

    def section_of(self, va: int) -> str | None:
        for section in self.sections:
            if section.va <= va < section.va + section.virtual_size:
                return section.name
        return None

    def digest_va(self, start: int, end: int) -> str:
        return hashlib.sha256(self.read_va(start, end)).hexdigest()


def witness(pe: PinnedPE, inventory: dict, entry: int, start: int, end: int) -> dict:
    if inventory['executable_sha256'] != pe.sha256 or inventory['image_base'] != pe.image_base:
        raise ValueError('inventory does not match the pinned executable')
    rows = [row for row in inventory['functions'] if row['entry_va'] == entry]
    if len(rows) != 1:
        raise ValueError('expected one inventory function entry')
    row = rows[0]
    if not any(lo <= start < end <= hi for lo, hi in row['body_ranges']):
        raise ValueError('evidence must be within one contiguous function body range')
    return {'entry_va': entry, 'rva': entry - pe.image_base, 'kind': 'static',
            'va_start': start, 'va_end': end, 'range_sha256': pe.digest_va(start, end)}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--exe', required=True, type=Path)
    parser.add_argument('--target', type=Path, default=DEFAULT_TARGET)
    parser.add_argument('--inventory', type=Path, default=DEFAULT_INVENTORY)
    parser.add_argument('--entry', required=True, type=lambda text: int(text, 0))
    parser.add_argument('start', type=lambda text: int(text, 0))
    parser.add_argument('end', type=lambda text: int(text, 0))
    parser.add_argument('--disassemble', action='store_true',
                        help='also show a bounded Intel-syntax disassembly on stderr')
    args = parser.parse_args(argv)
    try:
        target = json.loads(args.target.read_bytes())
        inventory = json.loads(args.inventory.read_bytes())
        pinned = PinnedPE.from_path(args.exe, target)
        result = witness(pinned, inventory, args.entry, args.start, args.end)
        if args.disassemble:
            # Decode the verified snapshot, never a second read of the source path.
            import tempfile
            with tempfile.TemporaryFile() as stream:
                stream.write(pinned.read_va(args.start, args.end))
                stream.flush()
                proc = subprocess.run(['objdump', '-D', '-b', 'binary', '-m', 'i386', '-M', 'intel',
                                       f'--adjust-vma={args.start}', f'/proc/self/fd/{stream.fileno()}'],
                                      pass_fds=(stream.fileno(),), stdout=subprocess.PIPE,
                                      text=True, check=True, timeout=30)
            sys.stderr.write(proc.stdout)
        print(json.dumps(result, sort_keys=True))
        return 0
    except (OSError, ValueError, KeyError, struct.error, subprocess.SubprocessError) as exc:
        print(f'static_witness: {exc}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
