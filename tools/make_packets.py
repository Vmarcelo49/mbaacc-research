#!/usr/bin/env python3
"""Build deterministic, bounded local evidence packets for batch reviewers.

The inputs are the pinned Ghidra inventory, the consolidated review queue and,
optionally, read-only historical source checkouts. Packets carry metadata,
hash-verified short text excerpts and call relations derived from the inventory.
No disassembly, pseudocode, function body bytes or bulk source material is
copied into a packet. Source checkouts are only read; all output goes to
local-data/packets (or an explicit output directory outside those checkouts).
"""

from __future__ import annotations

import argparse
from collections import defaultdict
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import sqlite3
import sys
from typing import Any

_TOOLS = Path(__file__).resolve().parent
if str(_TOOLS) not in sys.path:
    sys.path.insert(0, str(_TOOLS))
from build_queue import (  # noqa: E402  (path setup must precede the import)
    SOURCE_ORDER, FunctionIndex, atomic_write, canonical_json, validate_source,
)

ROOT = _TOOLS.parent
LOCAL_DATA = ROOT / 'local-data'
TARGET = ROOT / 'targets' / 'mbaacc-107-rev140.json'
DEFAULT_INVENTORY = LOCAL_DATA / 'inventory.json'
DEFAULT_QUEUE = LOCAL_DATA / 'queue' / 'queue.json'
DEFAULT_OUTPUT = LOCAL_DATA / 'packets'
INDEX_NAME = 'index.json'

SCHEMA_VERSION = 1
MAX_CONTEXT_LINES = 4
MAX_LINE_CHARS = 400
MAX_EXCERPT_CHARS = 4096
MAX_EXCERPTS_PER_ENTRY = 6
MAX_RELATIONS = 64
FUN_TOKEN_RE = re.compile(r'\b(?:FUNC|FUN)_[0-9A-Fa-f]{6,8}\b')
LEGACY_LABEL_RE = re.compile(r'\bmbaa_[A-Za-z0-9_]+\b')
HEX_CHARS_RE = re.compile(r'[0-9A-Fa-f]{6,8}\Z')


def hex_va(value: int) -> str:
    return f'0x{value:08x}'


def parse_va(value: Any) -> int:
    """Accept an integer, a 0x-prefixed string or a bare hex/digit string."""
    if isinstance(value, bool):
        raise ValueError('invalid address')
    if isinstance(value, int):
        va = value
    elif isinstance(value, str):
        token = value.strip()
        if token.lower().startswith('0x'):
            va = int(token[2:], 16)
        elif HEX_CHARS_RE.fullmatch(token):
            va = int(token, 16)
        elif token.isdecimal():
            va = int(token, 10)
        else:
            raise ValueError(f'invalid address {value!r}')
    else:
        raise ValueError(f'invalid address {value!r}')
    if not 0 <= va < 2 ** 32:
        raise ValueError(f'address out of range: {value!r}')
    return va


def display_path(path: Path) -> str:
    """Use a stable workspace-relative path, never an absolute host path."""
    return os.path.relpath(path.resolve(), ROOT).replace(os.sep, '/')


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_json(path: Path) -> tuple[dict, bytes]:
    raw = path.read_bytes()
    try:
        value = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f'invalid JSON in {display_path(path)}: {exc}') from exc
    return value, raw


def _safe_relative(path: str) -> PurePosixPath:
    relative = PurePosixPath(path)
    if relative.is_absolute() or not relative.parts or '..' in relative.parts:
        raise ValueError(f'unsafe source path: {path!r}')
    return relative


def _truncate_line(line: str, limit: int) -> tuple[str, bool]:
    if len(line) <= limit:
        return line, False
    return line[:limit] + '...', True


class ExcerptReader:
    """Read sha-verified local text files and return tightly bounded excerpts."""

    def __init__(self, roots: dict[str, Path], *, context_lines: int, line_chars: int,
                 max_chars: int, per_entry: int):
        self.roots = roots
        self.context_lines = context_lines
        self.line_chars = line_chars
        self.max_chars = max_chars
        self.per_entry = per_entry
        self._cache: dict[str, list[str]] = {}
        self.stats: dict[str, int] = defaultdict(int)

    def _load(self, source: str, path: str) -> tuple[str, tuple[str, list[str]] | None]:
        """Re-hash the current file bytes on every use; cache decoded lines by digest."""
        root = self.roots.get(source)
        if root is None:
            return 'source_unavailable', None
        try:
            relative = _safe_relative(path)
            full = (root / relative).resolve()
            if not full.is_relative_to(root.resolve()):
                return 'unsafe_path', None
            data = full.read_bytes()
        except (OSError, ValueError):
            return 'unreadable', None
        digest = sha256_bytes(data)
        lines = self._cache.get(digest)
        if lines is None:
            try:
                lines = data.decode('utf-8').splitlines()
            except UnicodeDecodeError:
                return 'decode_error', None
            self._cache[digest] = lines
        return 'ok', (digest, lines)

    def get(self, ref: dict, meta: dict) -> tuple[dict | None, str]:
        """Return an excerpt only for a worktree file whose sha matches provenance."""
        if meta.get('origin') != 'worktree':
            return None, 'commit_source'
        status, loaded = self._load(ref['source'], ref['path'])
        if status != 'ok' or loaded is None:
            return None, status
        digest, lines = loaded
        if digest != meta.get('sha256'):
            return None, 'sha_mismatch'
        line = ref['line']
        if not 1 <= line <= len(lines):
            return None, 'line_out_of_range'

        focus = line - 1
        kept: list[tuple[int, str]] = []
        focus_text, cut = _truncate_line(lines[focus], self.line_chars)
        kept.append((focus, focus_text))
        used = len(focus_text)
        truncated = cut
        for distance in range(1, self.context_lines + 1):
            for index in (focus - distance, focus + distance):
                if not 0 <= index < len(lines):
                    continue
                text, cut = _truncate_line(lines[index], self.line_chars)
                cost = len(text) + 1
                if used + cost <= self.max_chars:
                    kept.append((index, text))
                    used += cost
                    truncated = truncated or cut
                else:
                    truncated = True
        kept.sort(key=lambda item: item[0])
        excerpt = {
            'path': ref['path'],
            'focus_line': line,
            'line_start': kept[0][0] + 1,
            'line_end': kept[-1][0] + 1,
            'text': '\n'.join(text for _, text in kept),
            'chars': used,
            'truncated': truncated,
            'verified_sha256': digest,
            'file_origin': meta['origin'],
            'tracked_in_index': bool(meta.get('index_blob_sha1')),
        }
        return excerpt, 'ok'

    def choose(self, refs: list[dict]) -> set[int]:
        """Pick a bounded set of references, FUN/FUNC and legacy labels first."""
        def priority(item: tuple[int, dict]) -> tuple:
            index, ref = item
            text = ' '.join(str(ref.get(key, '')) for key in
                            ('token', 'proposed_name', 'observed_name'))
            salient = bool(FUN_TOKEN_RE.search(text) or LEGACY_LABEL_RE.search(text))
            return (0 if salient else 1, 0 if ref.get('strength') == 'strong' else 1,
                    SOURCE_ORDER.index(ref['source']) if ref['source'] in SOURCE_ORDER else 99,
                    ref['path'], ref['line'], index)
        ranked = sorted(enumerate(refs), key=priority)
        return {index for index, _ in ranked[:self.per_entry]}

    def record(self, status: str) -> None:
        self.stats[status] += 1


class Context:
    """Validated inputs shared by all packets in one generation run."""

    def __init__(self, inventory: dict, inventory_raw: bytes, queue: dict, queue_raw: bytes,
                 target: dict, roots: dict[str, Path], limits: dict[str, int],
                 paths: dict[str, Path] | None = None):
        self.index = FunctionIndex(inventory, target)
        self.inventory = inventory
        self.queue = queue
        self.target = target
        self.roots = roots
        self.limits = limits
        self.paths = paths or {
            'inventory': DEFAULT_INVENTORY, 'queue': DEFAULT_QUEUE, 'target': TARGET,
        }
        self.inventory_sha256 = sha256_bytes(inventory_raw)
        self.queue_sha256 = sha256_bytes(queue_raw)
        self.target_sha256 = target['executable']['sha256']
        if (queue.get('schema_version') != SCHEMA_VERSION
                or queue.get('target_id') != target['target_id']
                or queue.get('executable_sha256') != self.target_sha256
                or queue.get('image_base') != self.index.image_base):
            raise ValueError('queue does not match the pinned target and inventory')
        if queue.get('inventory_sha256') not in (None, self.inventory_sha256):
            raise ValueError('queue inventory digest does not match the given inventory')
        self.sources: dict[str, dict] = {}
        for source, report in queue.get('sources', {}).items():
            validate_source(report)
            self.sources[source] = report
        self.candidates: dict[int, dict] = {}
        for row in queue.get('candidates', []):
            va = parse_va(row['entry_va'])
            if va in self.candidates or va not in self.index.entries:
                raise ValueError(f'invalid queue candidate at {hex_va(va)}')
            self.candidates[va] = row
        self.batches: dict[str, dict] = {}
        for batch in queue.get('review_batches', []):
            batch_id = batch['batch_id']
            if batch_id in self.batches:
                raise ValueError(f'duplicate review batch {batch_id}')
            for entry in batch['entries']:
                va = parse_va(entry['entry_va'])
                candidate = self.candidates.get(va)
                if candidate is None or candidate['stage'] != batch['stage']:
                    raise ValueError(f'batch {batch_id} has an inconsistent entry {hex_va(va)}')
            self.batches[batch_id] = batch
        self.reader = ExcerptReader(
            roots,
            context_lines=limits['context_lines'],
            line_chars=limits['line_chars'],
            max_chars=limits['max_chars'],
            per_entry=limits['excerpts_per_entry'],
        )

    def file_meta(self, source: str, path: str) -> dict:
        report = self.sources.get(source)
        if report is None or path not in report['files']:
            raise ValueError(f'missing file provenance for {source}:{path}')
        return report['files'][path]

    def provenance(self, used: dict[str, set[str]] | None = None) -> dict:
        sources = {}
        for source in SOURCE_ORDER:
            if source not in self.sources:
                continue
            report = self.sources[source]
            files = report['files']
            if used is not None:
                files = {path: files[path] for path in sorted(used.get(source, ()))
                         if path in files}
            sources[source] = {
                'revision': report['revision'],
                'tree_mode': report['tree_mode'],
                'files': files,
            }
        return {
            'target': {'path': display_path(self.paths['target']),
                       'sha256': sha256_bytes(self.paths['target'].read_bytes())},
            'inventory': {'path': display_path(self.paths['inventory']),
                          'sha256': self.inventory_sha256},
            'queue': {'path': display_path(self.paths['queue']), 'sha256': self.queue_sha256},
            'sources': sources,
        }

    def common(self, packet_id: str, kind: str, batch_id: str | None = None,
               used: dict[str, set[str]] | None = None) -> dict:
        packet = {
            'schema_version': SCHEMA_VERSION,
            'packet_id': packet_id,
            'kind': kind,
            'batch_id': batch_id,
            'generated_by': 'tools/make_packets.py',
            'target_id': self.target['target_id'],
            'target_sha256': self.target_sha256,
            'executable_sha256': self.target_sha256,
            'inventory_sha256': self.inventory_sha256,
            'queue_sha256': self.queue_sha256,
            'provenance': self.provenance(used),
            'limits': {
                **self.limits,
                'max_relations': MAX_RELATIONS,
                'excluded': ['disassembly', 'pseudocode', 'body bytes', 'bulk source text'],
                'excerpt_policy': ('short worktree text excerpts only; file sha256 is '
                                   'verified against queue provenance before inclusion; '
                                   'commit-mode sources provide metadata only'),
            },
        }
        return packet


def finish_packet(packet: dict) -> dict:
    packet['packet_sha256'] = sha256_bytes(canonical_json(packet).encode('utf-8'))
    return packet


def proposal_skeleton(batch_id: str, rows: list[dict]) -> dict:
    # The reviewer field is intentionally absent: it is optional in the schema
    # and must be supplied by the reviewer, not invented by the packet builder.
    return {
        'schema_version': SCHEMA_VERSION,
        'kind': 'proposal',
        'batch_id': batch_id,
        'rows': rows,
    }


def empty_row(entry_va: int, evidence: list[dict]) -> dict:
    return {
        'entry_va': entry_va,
        'category': None,
        'name': None,
        'origin': 'unknown',
        'outcome': 'unknown',
        'summary': '',
        'evidence': evidence,
        'limits': '',
    }


def history_anchors(candidate: dict, cap: int = 8) -> list[dict]:
    seen = set()
    anchors = []
    for ref in candidate.get('references', []):
        key = (ref['source'], ref['path'], ref['line'])
        if key in seen:
            continue
        seen.add(key)
        anchors.append({'kind': 'history', 'source': ref['source'],
                        'path': ref['path'], 'line': ref['line']})
        if len(anchors) == cap:
            break
    return anchors


def build_historical_packet(batch: dict, ctx: Context) -> dict:
    batch_id = batch['batch_id']
    used: dict[str, set[str]] = defaultdict(set)
    for batch_entry in batch['entries']:
        candidate = ctx.candidates[parse_va(batch_entry['entry_va'])]
        for ref in candidate.get('references', []):
            used[ref['source']].add(ref['path'])
    packet = ctx.common(f'historical-{batch_id}', 'historical', batch_id, used)
    packet['stage'] = batch['stage']
    entries = []
    skeleton_rows = []
    for batch_entry in batch['entries']:
        va = parse_va(batch_entry['entry_va'])
        candidate = ctx.candidates[va]
        function = ctx.index.entries[va]
        refs = sorted(candidate.get('references', []),
                      key=lambda r: (SOURCE_ORDER.index(r['source'])
                                     if r['source'] in SOURCE_ORDER else 99,
                                     r['path'], r['line'], r['kind'], r['token']))
        chosen = ctx.reader.choose(refs)
        evidence = []
        for index, ref in enumerate(refs):
            meta = ctx.file_meta(ref['source'], ref['path'])
            item = {
                'source': ref['source'],
                'path': ref['path'],
                'line': ref['line'],
                'kind': ref['kind'],
                'token': ref['token'],
                'va': hex_va(ref['va']),
                'strength': ref.get('strength'),
                'confidence': ref.get('confidence'),
                'markers': list(ref.get('markers', [])),
                'file_sha256': meta['sha256'],
                'file_origin': meta['origin'],
                'content_blob_sha1': meta.get('content_blob_sha1'),
                'index_blob_sha1': meta.get('index_blob_sha1'),
            }
            for key in ('proposed_name', 'observed_name', 'evidence'):
                if key in ref:
                    item[key] = ref[key]
            if index in chosen:
                excerpt, status = ctx.reader.get(ref, meta)
                item['excerpt'] = excerpt
            else:
                status = 'not_selected'
                item['excerpt'] = None
            item['excerpt_status'] = status
            ctx.reader.record(status)
            evidence.append(item)
        entries.append({
            'entry_va': hex_va(va),
            'rva': hex_va(function['rva']),
            'ghidra_name': function['name'],
            'is_thunk': function['is_thunk'],
            'stage': candidate['stage'],
            'sources': candidate['sources'],
            'category_status': candidate['category_status'],
            'name_status': candidate['name_status'],
            'historical_name_candidates': candidate['historical_name_candidates'],
            'multiple_historical_names': candidate['multiple_historical_names'],
            'interior_label_vas': [hex_va(v) for v in candidate['interior_label_vas']],
            'body_ranges': [[hex_va(lo), hex_va(hi)] for lo, hi in function['body_ranges']],
            'evidence': evidence,
        })
        skeleton_rows.append(empty_row(va, history_anchors(candidate)))
    packet['entries'] = entries
    packet['proposal_skeleton'] = proposal_skeleton(batch_id, skeleton_rows)
    packet['summary'] = {
        'entries': len(entries),
        'references': sum(len(row['evidence']) for row in entries),
        'excerpts_included': sum(row['excerpt'] is not None
                                 for entry in entries for row in entry['evidence']),
        'entries_with_historical_names': sum(bool(row['historical_name_candidates'])
                                             for row in entries),
    }
    return finish_packet(packet)


def calls_for(function: dict, thunk_vas: set[int]) -> tuple[list[dict], int]:
    rows = []
    for call in function.get('calls', []):
        target = call.get('va') if isinstance(call.get('va'), int) else None
        rows.append({
            'kind': call.get('kind'),
            'va': hex_va(target) if target is not None else None,
            'name': call.get('name'),
            'sites': call.get('sites'),
            'is_thunk': target in thunk_vas,
        })
    rows.sort(key=lambda row: (row['kind'] or '', row['va'] or '', row['name'] or '',
                               -(row['sites'] or 0)))
    return rows[:MAX_RELATIONS], max(0, len(rows) - MAX_RELATIONS)


def build_relation_maps(inventory: dict) -> tuple[dict[int, list[dict]], dict[int, list[dict]]]:
    callers: dict[int, list[dict]] = defaultdict(list)
    thunk_callers: dict[int, list[dict]] = defaultdict(list)
    for function in inventory.get('functions', []):
        for call in function.get('calls', []):
            if call.get('kind') == 'internal' and isinstance(call.get('va'), int):
                callers[call['va']].append({
                    'entry_va': function['entry_va'], 'name': function['name'],
                    'sites': call.get('sites'), 'is_thunk': function.get('is_thunk', False),
                })
        if function.get('is_thunk'):
            for target in function.get('thunk_targets', []):
                if isinstance(target.get('va'), int):
                    thunk_callers[target['va']].append({
                        'entry_va': function['entry_va'], 'name': function['name'],
                    })
    for rows in callers.values():
        rows.sort(key=lambda row: (row['entry_va'], row['name'] or ''))
    for rows in thunk_callers.values():
        rows.sort(key=lambda row: (row['entry_va'], row['name'] or ''))
    return callers, thunk_callers


def build_discovery_packet(function_set: list[int], set_source: dict, ctx: Context) -> dict:
    unique = sorted(set(function_set))
    set_id = hashlib.sha256(canonical_json({'entry_vas': unique}).encode('utf-8')).hexdigest()[:8]
    packet_id = f'discovery-{set_id}'
    # Discovery packets cite no history files: keep source revisions, not file maps.
    packet = ctx.common(packet_id, 'discovery', packet_id, used={})
    packet['function_set'] = set_source
    packet['function_set']['entry_vas'] = [hex_va(va) for va in unique]
    callers, thunk_callers = build_relation_maps(ctx.inventory)
    thunk_vas = {function['entry_va'] for function in ctx.inventory.get('functions', [])
                 if function.get('is_thunk')}
    entries = []
    skeleton_rows = []
    unresolved = []
    for va in unique:
        if va not in ctx.index.entries:
            unresolved.append(hex_va(va))
            continue
        function = ctx.index.entries[va]
        calls, calls_cut = calls_for(function, thunk_vas)
        incoming = callers.get(va, [])
        targets = sorted(function.get('thunk_targets', []),
                         key=lambda t: (t.get('va', 0), t.get('name') or ''))
        thunks = {
            'is_thunk': function['is_thunk'],
            'targets': [{
                'va': hex_va(t['va']) if isinstance(t.get('va'), int) else None,
                'name': t.get('name'),
                'external': t.get('external'),
            } for t in targets[:MAX_RELATIONS]],
            'callers': thunk_callers.get(va, [])[:MAX_RELATIONS],
        }
        candidate = ctx.candidates.get(va)
        entries.append({
            'entry_va': hex_va(va),
            'rva': hex_va(function['rva']),
            'ghidra_name': function['name'],
            'section': function.get('section'),
            'body_bytes': function.get('body_bytes'),
            'body_ranges': [[hex_va(lo), hex_va(hi)] for lo, hi in function['body_ranges']],
            'in_queue': candidate is not None,
            'historical_name_candidates': candidate['historical_name_candidates']
            if candidate else [],
            'calls': calls,
            'calls_truncated': calls_cut,
            'callers': [{
                **row,
                'entry_va': hex_va(row['entry_va']),
            } for row in incoming[:MAX_RELATIONS]],
            'callers_truncated': max(0, len(incoming) - MAX_RELATIONS),
            'thunks': {
                **thunks,
                'targets': [{
                    **target,
                    'va': hex_va(int(target['va'], 16)) if target['va'] else None,
                } for target in thunks['targets']],
                'callers': [{
                    **row,
                    'entry_va': hex_va(row['entry_va']),
                } for row in thunks['callers']],
            },
        })
        static = [{'kind': 'static', 'va_start': lo, 'va_end': hi}
                  for lo, hi in function['body_ranges'][:8]]
        skeleton_rows.append(empty_row(va, static))
    packet['entries'] = entries
    packet['proposal_skeleton'] = proposal_skeleton(packet_id, skeleton_rows)
    packet['unresolved_vas'] = unresolved
    packet['summary'] = {
        'requested': len(unique),
        'entries': len(entries),
        'unresolved': len(unresolved),
        'calls': sum(len(row['calls']) for row in entries),
        'callers': sum(len(row['callers']) for row in entries),
        'thunk_entries': sum(row['thunks']['is_thunk'] for row in entries),
    }
    return finish_packet(packet)


def values_from_json(value: Any) -> list[int]:
    if isinstance(value, dict):
        for key in ('items', 'entries', 'rows', 'functions', 'entry_vas', 'vas', 'functions_set'):
            if key in value:
                return values_from_json(value[key])
        raise ValueError('function-set JSON has no recognizable list')
    if not isinstance(value, list):
        raise ValueError('function-set JSON must be a list or contain one')
    result = []
    for item in value:
        if isinstance(item, dict):
            item = item.get('entry_va', item.get('va', item.get('entry', item.get('function'))))
        if item is None:
            continue
        result.append(parse_va(item))
    return result


def values_from_text(text: str) -> list[int]:
    return [parse_va(token) for token in re.split(r'[\s,;]+', text.strip()) if token]


def values_from_ledger_db(path: Path, phase: str | None) -> list[int]:
    """Read function VAs from a ledger SQLite file without opening it for write."""
    uri = 'file:' + path.resolve().as_posix() + '?mode=ro'
    connection = sqlite3.connect(uri, uri=True)
    try:
        tables = [row[0] for row in connection.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table'")]
        result = []
        for table in sorted(tables):
            columns = {row[1] for row in connection.execute(
                f'PRAGMA table_info("{table}")')}
            if 'entry_va' not in columns:
                continue
            query = f'SELECT entry_va FROM "{table}"'
            params: tuple = ()
            if phase and 'phase' in columns:
                query += ' WHERE phase = ?'
                params = (phase,)
            for row in connection.execute(query, params):
                try:
                    result.append(parse_va(row[0]))
                except ValueError:
                    continue
        return result
    finally:
        connection.close()


def validate_output_dir(output: Path, roots: dict[str, Path], inputs: list[Path]) -> None:
    resolved = output.resolve()
    for source, root in roots.items():
        if resolved == root.resolve() or resolved.is_relative_to(root.resolve()):
            raise ValueError(f'--output-dir must not be inside the {source} source checkout')
    for path in inputs:
        if resolved == path.resolve():
            raise ValueError('output path collides with an input file')


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--inventory', type=Path, default=DEFAULT_INVENTORY)
    parser.add_argument('--queue', type=Path, default=DEFAULT_QUEUE)
    parser.add_argument('--target', type=Path, default=TARGET)
    parser.add_argument('--output-dir', type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument('--remake', type=Path, help='read-only remake checkout for local excerpts')
    parser.add_argument('--legacy', type=Path, help='read-only MBAA-Decomp checkout')
    parser.add_argument('--batch-id', action='append', default=[],
                        help='emit only this queue batch (repeatable)')
    parser.add_argument('--discovery', action='store_true',
                        help='also emit a discovery packet for the supplied function set')
    parser.add_argument('--functions', type=Path,
                        help='JSON file with a function set (VAs or rows with entry_va)')
    parser.add_argument('--function-set', help='comma- or whitespace-separated hex VAs')
    parser.add_argument('--ledger-export', type=Path,
                        help='JSON export from ledger export --kind discovery')
    parser.add_argument('--ledger', type=Path, help='read-only ledger SQLite file')
    parser.add_argument('--ledger-batches', type=Path,
                        help='JSON from "ledger.py batches --output": one discovery packet per batch')
    parser.add_argument('--no-historical', action='store_true',
                        help='skip historical packets (use with --ledger-batches)')
    parser.add_argument('--ledger-phase', default='discovery',
                        help='phase filter when reading ledger SQLite (default: discovery)')
    parser.add_argument('--context-lines', type=int, default=1)
    parser.add_argument('--max-line-chars', type=int, default=200)
    parser.add_argument('--max-excerpt-chars', type=int, default=900)
    parser.add_argument('--excerpts-per-entry', type=int, default=3)
    args = parser.parse_args(argv)

    limits = {
        'context_lines': args.context_lines,
        'line_chars': args.max_line_chars,
        'max_chars': args.max_excerpt_chars,
        'excerpts_per_entry': args.excerpts_per_entry,
    }
    if not (0 <= limits['context_lines'] <= MAX_CONTEXT_LINES
            and 40 <= limits['line_chars'] <= MAX_LINE_CHARS
            and 120 <= limits['max_chars'] <= MAX_EXCERPT_CHARS
            and 0 <= limits['excerpts_per_entry'] <= MAX_EXCERPTS_PER_ENTRY):
        parser.error('excerpt bounds are outside the supported range (see --help)')
    roots: dict[str, Path] = {}
    for source, root in (('remake', args.remake), ('legacy', args.legacy)):
        if root is not None:
            if not root.is_dir():
                parser.error(f'--{source} must be an existing directory')
            roots[source] = root.resolve()
    inputs = [args.inventory, args.queue, args.target]
    if args.functions:
        inputs.append(args.functions)
    if args.ledger_export:
        inputs.append(args.ledger_export)
    if args.ledger:
        inputs.append(args.ledger)
    if args.ledger_batches:
        inputs.append(args.ledger_batches)
    try:
        validate_output_dir(args.output_dir, roots, inputs)
        inventory, inventory_raw = load_json(args.inventory)
        queue, queue_raw = load_json(args.queue)
        target, _ = load_json(args.target)
        ctx = Context(inventory, inventory_raw, queue, queue_raw, target, roots, limits,
                      paths={'inventory': args.inventory, 'queue': args.queue, 'target': args.target})
        unknown = set(args.batch_id) - set(ctx.batches)
        if unknown:
            raise ValueError(f'unknown batch id(s): {", ".join(sorted(unknown))}')
        packets: list[dict] = []
        selected = args.batch_id or ([] if args.no_historical else sorted(ctx.batches))
        for batch_id in selected:
            packets.append(build_historical_packet(ctx.batches[batch_id], ctx))

        set_source = None
        vas: list[int] = []
        if args.functions:
            value, raw = load_json(args.functions)
            vas.extend(values_from_json(value))
            set_source = {'kind': 'functions-file', 'path': display_path(args.functions),
                          'sha256': sha256_bytes(raw)}
        if args.function_set:
            vas.extend(values_from_text(args.function_set))
            set_source = set_source or {'kind': 'inline', 'path': None,
                                        'sha256': sha256_bytes(args.function_set.encode('utf-8'))}
        if args.ledger_export:
            value, raw = load_json(args.ledger_export)
            vas.extend(values_from_json(value))
            set_source = {'kind': 'ledger-export', 'path': display_path(args.ledger_export),
                          'sha256': sha256_bytes(raw)}
        if args.ledger:
            vas.extend(values_from_ledger_db(args.ledger, args.ledger_phase))
            set_source = {'kind': 'ledger-sqlite', 'path': display_path(args.ledger),
                          'sha256': sha256_bytes(args.ledger.read_bytes()),
                          'phase': args.ledger_phase}
        if args.ledger_batches:
            value, raw = load_json(args.ledger_batches)
            listing = value.get('batches') if isinstance(value, dict) else None
            if not isinstance(listing, list) or not listing:
                raise ValueError('--ledger-batches needs a non-empty "batches" list')
            for batch in listing:
                batch_vas = values_from_json(batch.get('entry_vas'))
                packet = build_discovery_packet(batch_vas, {
                    'kind': 'ledger-batches', 'path': display_path(args.ledger_batches),
                    'sha256': sha256_bytes(raw)}, ctx)
                if packet['batch_id'] != batch.get('batch_id'):
                    raise ValueError(f"ledger batch {batch.get('batch_id')!r} does not match "
                                     f"packet identity {packet['batch_id']!r}")
                packets.append(packet)
        if args.discovery or set_source is not None:
            if not vas:
                raise ValueError('discovery packet requires at least one function VA')
            assert set_source is not None
            packets.append(build_discovery_packet(vas, set_source, ctx))

        entries = []
        for packet in packets:
            path = args.output_dir / f"{packet['packet_id']}.json"
            atomic_write(path, packet)
            payload = canonical_json(packet).encode('utf-8')
            entries.append({
                'packet_id': packet['packet_id'],
                'kind': packet['kind'],
                'batch_id': packet['batch_id'],
                'path': display_path(path),
                'sha256': sha256_bytes(payload),
                'bytes': len(payload),
                'entries': len(packet['entries']),
            })
        index = {
            'schema_version': SCHEMA_VERSION,
            'index_id': 'packets-index',
            'generated_by': 'tools/make_packets.py',
            'target_id': ctx.target['target_id'],
            'target_sha256': ctx.target_sha256,
            'inventory_sha256': ctx.inventory_sha256,
            'queue_sha256': ctx.queue_sha256,
            'packets': entries,
            'summary': {
                'historical': sum(row['kind'] == 'historical' for row in entries),
                'discovery': sum(row['kind'] == 'discovery' for row in entries),
                'entries': sum(row['entries'] for row in entries),
                'excerpt_status': dict(sorted(ctx.reader.stats.items())),
            },
        }
        atomic_write(args.output_dir / INDEX_NAME, index)
        summary = {
            'output_dir': display_path(args.output_dir),
            'index': display_path(args.output_dir / INDEX_NAME),
            'historical_packets': index['summary']['historical'],
            'discovery_packets': index['summary']['discovery'],
            'entries': index['summary']['entries'],
            'excerpt_status': index['summary']['excerpt_status'],
            'packets': [row['packet_id'] for row in entries],
        }
    except (ImportError, OSError, ValueError, KeyError, TypeError, RuntimeError,
            sqlite3.Error) as exc:
        print(f'make_packets: {exc}', file=sys.stderr)
        return 1
    print(canonical_json(summary), end='')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
