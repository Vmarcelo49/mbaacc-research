"""Run one explicit, bounded round of headless game-research workers.

This tool is deliberately narrow: it claims a small number of items from the
work ledger, builds one read-only prompt per claim from a locally generated
evidence packet, invokes the installed ``dsh`` one-shot CLI with stdin, checks
the machine-readable event stream, and stores only valid proposals back into
the ledger.  It never publishes, never accepts a proposal, never starts a
daemon and never loops.  A model answer is parsed as inert JSON; no command or
tool call from the answer is interpreted or executed, and the headless CLI is
forced into ``read-only`` / ``never`` so it cannot change the checkout.

Typical use (after a packet index and a ledger exist)::

    python3 tools/run_workers.py --workers 2 --timeout 120 --phase discovery

With no configured credential provider the round fails closed *before* any
claim and reports ``real_attempts: 0``.  Use ``--preflight-only`` to inspect
that decision without touching the ledger.  ``--allow-fake-runner`` is a
synthetic-test switch: it only works together with a custom ``--runner`` and
never enables a real hosted call.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass, field
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import time
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
LOCAL_DATA = ROOT / 'local-data'
TOOLS = ROOT / 'tools'
DEFAULT_DB = LOCAL_DATA / 'ledger' / 'ledger.sqlite3'
DEFAULT_PACKETS = LOCAL_DATA / 'packets' / 'index.json'
DEFAULT_LOG_DIR = LOCAL_DATA / 'run-workers'
DEFAULT_RUNNER = 'dsh'
LEDGER_CLI = TOOLS / 'ledger.py'

SCHEMA_VERSION = 1
PHASES = ('remake', 'legacy', 'address_hints', 'discovery')
MIN_WORKERS = 1
MAX_WORKERS = 20
MIN_TIMEOUT = 5
MAX_TIMEOUT = 900
DEFAULT_TIMEOUT = 180
LEASE_MARGIN_SECONDS = 60
MAX_LEASE_SECONDS = 86400

# Per-invocation budget.  These are retained in every receipt and enforced on
# the captured diagnostics; the wall timeout bounds how much the runner can do.
MAX_PROMPT_CHARS = 16000
MAX_STDOUT_BYTES = 2_000_000
MAX_STDERR_BYTES = 200_000
MAX_EVENTS = 2000
MAX_FINAL_CHARS = 20000
MAX_DOCUMENT_BYTES = 256_000
KILL_GRACE_SECONDS = 3
LEDGER_TIMEOUT_SECONDS = 30

CATEGORIES = frozenset({
    'match_flow', 'input', 'animation', 'movement', 'collision', 'combat',
    'effects', 'rendering', 'audio', 'assets', 'ui', 'rng', 'platform', 'unknown',
})
ORIGINS = frozenset({'game', 'library', 'unknown'})
OUTCOMES = frozenset({'supported', 'lead', 'unknown'})
NAME_RE = re.compile(r'mbaa_[a-z0-9]+(?:_[a-z0-9]+)*\Z')
BATCH_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]*\Z')
HEX_VA_RE = re.compile(r'0x[0-9a-fA-F]{1,8}\Z')
DOCUMENT_KEYS = frozenset({'schema_version', 'kind', 'batch_id', 'reviewer', 'rows'})
ROW_KEYS = frozenset({'entry_va', 'category', 'name', 'origin', 'outcome',
                      'summary', 'evidence', 'limits'})
HISTORY_KEYS = frozenset({'kind', 'source', 'path', 'line'})
STATIC_KEYS = frozenset({'kind', 'va_start', 'va_end'})
MAX_TEXT_CHARS = 280
ROLES = frozenset({'proposal', 'review'})
MAX_CODE_CHARS = 8000

# Presence-only credential check.  Values are read but never logged, embedded
# in a prompt, or written to a receipt.
DEFAULT_CREDENTIAL_ENV = (
    'ANTHROPIC_API_KEY', 'ANTHROPIC_AUTH_TOKEN', 'OPENAI_API_KEY',
    'DEEPSEEK_API_KEY', 'DSH_API_KEY',
)
CREDENTIAL_FILES = (ROOT / '.env', Path.home() / '.dsh' / '.env')


class RunnerError(Exception):
    """A safe-to-report configuration, protocol or ledger failure."""


@dataclass
class Config:
    root: Path = ROOT
    db: Path = DEFAULT_DB
    packets: Path = DEFAULT_PACKETS
    log_dir: Path = DEFAULT_LOG_DIR
    workers: int = 1
    phase: str = 'discovery'
    timeout: int = DEFAULT_TIMEOUT
    lease: int | None = None
    runner: str = DEFAULT_RUNNER
    allow_fake_runner: bool = False
    credential_env: tuple[str, ...] = ()
    worker_id: str = 'headless-worker'
    preflight_only: bool = False
    role: str = 'proposal'
    exe: Path | None = None

    @property
    def local_data(self) -> Path:
        return self.root / 'local-data'

    @property
    def effective_lease(self) -> int:
        return self.lease if self.lease is not None else self.timeout + LEASE_MARGIN_SECONDS

    @property
    def budget(self) -> dict[str, Any]:
        return {
            'wall_seconds': self.timeout,
            'lease_seconds': self.effective_lease,
            'max_prompt_chars': MAX_PROMPT_CHARS,
            'max_stdout_bytes': MAX_STDOUT_BYTES,
            'max_stderr_bytes': MAX_STDERR_BYTES,
            'max_events': MAX_EVENTS,
            'max_final_chars': MAX_FINAL_CHARS,
            'max_document_bytes': MAX_DOCUMENT_BYTES,
            'max_rows': 1,
            'max_invocations': self.workers,
        }


@dataclass
class Invocation:
    """Captured, bounded evidence for one model invocation."""

    attempt_dir: Path
    returncode: int | None = None
    timed_out: bool = False
    stdout_size: int = 0
    stderr_size: int = 0
    stdout_truncated: bool = False
    stderr_truncated: bool = False
    stdout_path: str = ''
    stderr_path: str = ''
    prompt_path: str = ''
    stdout_file: Path | None = None
    stderr_file: Path | None = None
    events: list[dict] = field(default_factory=list)
    final_text: str | None = None

    def receipt(self) -> dict[str, Any]:
        return {
            'attempt_dir': relative(self.attempt_dir),
            'returncode': self.returncode,
            'timed_out': self.timed_out,
            'stdout_bytes': self.stdout_size,
            'stderr_bytes': self.stderr_size,
            'stdout_truncated': self.stdout_truncated,
            'stderr_truncated': self.stderr_truncated,
            'event_count': len(self.events),
            'event_types': [event.get('type') for event in self.events],
            'stdout_log': self.stdout_path,
            'stderr_log': self.stderr_path,
            'prompt': self.prompt_path,
            'final_chars': len(self.final_text or ''),
        }


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, indent=2, ensure_ascii=True, allow_nan=False)


def relative(path: Path) -> str:
    try:
        return path.resolve().relative_to(ROOT.resolve()).as_posix()
    except ValueError:
        return str(path.resolve())


def _reject_constant(value: str) -> None:
    raise ValueError(f'non-JSON constant {value!r}')


def strict_json(text: str, label: str) -> Any:
    try:
        return json.loads(text, parse_constant=_reject_constant)
    except (ValueError, UnicodeDecodeError) as exc:
        raise RunnerError(f'invalid JSON in {label}: {exc}') from exc


def atomic_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + '.tmp')
    temporary.write_text(canonical_json(value) + '\n', encoding='utf-8', newline='\n')
    temporary.replace(path)


def load_json(path: Path, label: str) -> Any:
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise RunnerError(f'cannot read {label} {path}: {exc}') from exc
    return strict_json(raw.decode('utf-8'), label)


def _int_in(value: Any, low: int, high: int) -> bool:
    return type(value) is int and low <= value <= high


def validate_config(config: Config) -> Config:
    """Refuse paths outside local-data and values outside documented bounds."""
    if not _int_in(config.workers, MIN_WORKERS, MAX_WORKERS):
        raise RunnerError(f'--workers must be in {MIN_WORKERS}..{MAX_WORKERS}')
    if config.phase not in PHASES:
        raise RunnerError(f'unknown phase {config.phase!r}')
    if not _int_in(config.timeout, MIN_TIMEOUT, MAX_TIMEOUT):
        raise RunnerError(f'--timeout must be in {MIN_TIMEOUT}..{MAX_TIMEOUT}')
    if config.lease is not None and not _int_in(config.lease, 1, MAX_LEASE_SECONDS):
        raise RunnerError(f'--lease must be in 1..{MAX_LEASE_SECONDS}')
    if config.effective_lease <= config.timeout:
        raise RunnerError('lease must be strictly longer than the wall timeout')
    if not isinstance(config.worker_id, str) or not config.worker_id.strip():
        raise RunnerError('--worker-id must be a non-empty string')
    if any(char in config.worker_id for char in ('\n', '\r', '\x00')):
        raise RunnerError('invalid --worker-id')
    if config.role not in ROLES:
        raise RunnerError(f'--role must be one of {sorted(ROLES)}')
    if config.role == 'review' and config.phase != 'discovery':
        raise RunnerError('independent review is a discovery step')
    if config.exe is not None and not Path(config.exe).is_file():
        raise RunnerError(f'--exe is not a file: {config.exe}')
    if config.allow_fake_runner and config.runner == DEFAULT_RUNNER:
        raise RunnerError('--allow-fake-runner requires a custom --runner')

    base = config.local_data.resolve()
    config.db = _inside_local(config.db.resolve(), base, '--db', ('.sqlite3', '.db'))
    config.packets = _inside_local(config.packets.resolve(), base, '--packets', ('.json',))
    config.log_dir = _inside_local(config.log_dir.resolve(), base, '--log-dir', ())
    if config.packets == config.db:
        raise RunnerError('--packets and --db must be different files')
    if not config.packets.is_file():
        raise RunnerError(f'--packets is not a file: {config.packets}')
    if config.log_dir.exists() and not config.log_dir.is_dir():
        raise RunnerError(f'--log-dir is not a directory: {config.log_dir}')
    return config


def _inside_local(path: Path, base: Path, label: str, suffixes: tuple[str, ...]) -> Path:
    if path != base and not path.is_relative_to(base):
        raise RunnerError(f'{label} must be inside local-data/: {path}')
    if suffixes and path.suffix not in suffixes:
        raise RunnerError(f'{label} must end in {sorted(suffixes)}: {path}')
    return path


def credential_preflight(config: Config) -> dict[str, Any]:
    """Presence-only check of a configured credential provider.

    No value is returned, logged or used in a prompt.  An explicit
    ``--credential-env`` list replaces the default provider names; this is the
    documented override for a user-managed credential store.  Setting
    ``--allow-fake-runner`` with a custom runner acknowledges a synthetic test
    and is the only other way past this gate.
    """
    names = tuple(config.credential_env) or DEFAULT_CREDENTIAL_ENV
    if any(not re.fullmatch(r'[A-Z][A-Z0-9_]*', name) for name in names):
        raise RunnerError('--credential-env expects upper-case environment variable names')
    found = [name for name in names if os.environ.get(name, '').strip()]
    files = [relative(path) for path in CREDENTIAL_FILES if path.is_file()]
    configured = bool(found or files)
    allowed = configured or config.allow_fake_runner
    return {
        'ok': allowed,
        'real_attempts_allowed': configured,
        'checked_env': list(names),
        'present_env': found,
        'present_files': files,
        'fake_runner_acknowledged': config.allow_fake_runner,
        'reason': ('credential provider present' if configured else
                   'synthetic fake runner acknowledged; no real hosted call is made'
                   if allowed else
                   'no configured credential provider; no real attempt was made'),
    }


def _redact(text: str, extra_names: tuple[str, ...] = ()) -> str:
    """Defence in depth: never let a credential value reach a prompt or log."""
    for name in (*DEFAULT_CREDENTIAL_ENV, *extra_names):
        value = os.environ.get(name, '').strip()
        if len(value) >= 8:
            text = text.replace(value, '[REDACTED]')
    return text


class PacketIndex:
    """Read-only view of make_packets.py output, keyed by (batch, entry VA)."""

    def __init__(self, index_path: Path):
        index = load_json(index_path, 'packet index')
        if not isinstance(index, dict) or index.get('schema_version') != SCHEMA_VERSION:
            raise RunnerError('unsupported packet index schema')
        rows = index.get('packets')
        if not isinstance(rows, list):
            raise RunnerError('packet index has no packets list')
        self.index_path = index_path
        self.index = index
        self.by_key: dict[tuple[str, int], tuple[dict, dict, dict]] = {}
        seen: set[str] = set()
        for row in rows:
            packet_id = row.get('packet_id')
            if not isinstance(packet_id, str) or packet_id in seen:
                raise RunnerError('duplicate or invalid packet id in index')
            seen.add(packet_id)
            path = (index_path.parent / Path(row.get('path', '')).name).resolve()
            if not path.is_relative_to(index_path.parent.resolve()) or not path.is_file():
                raise RunnerError(f'packet file is missing or outside the index directory: {path}')
            packet = load_json(path, 'packet')
            if not isinstance(packet, dict):
                raise RunnerError(f'invalid packet structure: {packet_id}')
            # make_packets.py hashes the packet before adding packet_sha256,
            # and the index hashes the finished packet including that field.
            body = {key: value for key, value in packet.items() if key != 'packet_sha256'}
            body_digest = hashlib.sha256(canonical_json(body).encode('utf-8')).hexdigest()
            digest = hashlib.sha256(canonical_json(packet).encode('utf-8')).hexdigest()
            if (digest != row.get('sha256')
                    or body_digest != packet.get('packet_sha256')):
                raise RunnerError(f'packet hash mismatch: {packet_id}')
            if packet.get('packet_id') != packet_id or not isinstance(packet.get('entries'), list):
                raise RunnerError(f'invalid packet structure: {packet_id}')
            skeleton_root = packet.get('proposal_skeleton')
            if not isinstance(skeleton_root, dict) or not isinstance(
                    skeleton_root.get('rows'), list):
                raise RunnerError(f'packet has no proposal skeleton: {packet_id}')
            skeletons = {}
            for skeleton in skeleton_root['rows']:
                if not isinstance(skeleton, dict):
                    raise RunnerError(f'invalid packet skeleton row: {packet_id}')
                va = parse_va(skeleton.get('entry_va'))
                skeletons[va] = skeleton
            for entry in packet['entries']:
                va = parse_va(entry.get('entry_va'))
                key = (packet.get('batch_id'), va)
                if key in self.by_key:
                    raise RunnerError(f'duplicate packet entry {packet_id}:{va:#x}')
                self.by_key[key] = (packet, entry, skeletons.get(va, {}))

    def find(self, batch_id: Any, entry_va: Any) -> tuple[dict, dict, dict] | None:
        if not isinstance(batch_id, str):
            return None
        return self.by_key.get((batch_id, entry_va))


def parse_va(value: Any) -> int:
    if type(value) is int and 0 <= value < 2 ** 32:
        return value
    if isinstance(value, str) and HEX_VA_RE.fullmatch(value):
        return int(value, 16)
    raise RunnerError(f'invalid entry VA {value!r} in packet')


def allowed_evidence(packet: dict, entry: dict, skeleton: dict) -> set[str]:
    """Exact evidence anchors that may appear in a proposal for this entry."""
    allowed: set[str] = set()
    for item in skeleton.get('evidence', []):
        key = evidence_key(item)
        if key is not None:
            allowed.add(key)
    for item in entry.get('evidence', []):
        if not isinstance(item, dict) or item.get('source') not in ('remake', 'legacy'):
            continue
        path, line = item.get('path'), item.get('line')
        if isinstance(path, str) and type(line) is int and line >= 1:
            allowed.add(canonical_json({'kind': 'history', 'source': item['source'],
                                        'path': path, 'line': line}))
    for pair in entry.get('body_ranges', []):
        if not isinstance(pair, list) or len(pair) != 2:
            continue
        try:
            start, end = parse_va(pair[0]), parse_va(pair[1])
        except RunnerError:
            continue
        if start < end:
            allowed.add(canonical_json({'kind': 'static', 'va_start': start, 'va_end': end}))
    return allowed


def evidence_key(item: Any) -> str | None:
    if not isinstance(item, dict):
        return None
    if item.get('kind') == 'history' and set(item) == HISTORY_KEYS:
        if (item.get('source') in ('remake', 'legacy') and isinstance(item.get('path'), str)
                and type(item.get('line')) is int and item['line'] >= 1):
            return canonical_json(item)
    if item.get('kind') == 'static' and set(item) == STATIC_KEYS:
        start, end = item.get('va_start'), item.get('va_end')
        if type(start) is int and type(end) is int and 0 <= start < end < 2 ** 32:
            return canonical_json({'kind': 'static', 'va_start': start, 'va_end': end})
    return None


def build_prompt(config: Config, claim: dict, packet: dict, entry: dict,
                 skeleton: dict, code: dict | None = None) -> str:
    """Build a compact prompt.  It contains only packet data, never secrets.

    ``code`` is an optional PE-verified context from tools/function_context.py.
    A review prompt never contains the proposal it reviews.
    """
    evidence = allowed_evidence(packet, entry, skeleton)
    example = sorted(evidence)[0] if evidence else canonical_json(
        {'kind': 'static', 'va_start': claim['entry_va'],
         'va_end': claim['entry_va'] + 4})
    payload = {
        'task': ('Review one function of the pinned MBAACC game executable using only '
                 'the supplied local evidence. This is benign gameplay-structure '
                 'research, not security or offensive work.'),
        'role': (
            'independent review: decide from the evidence alone; another worker made a '
            'separate proposal that is deliberately not shown' if config.role == 'review'
            else 'proposal'),
        'rules': [
            'Do not run commands, open files, create files, or change anything.',
            'Answer with exactly one JSON object and no prose, code fence or commentary.',
            'Use only the supplied evidence; cite exact anchors and admit uncertainty.',
            'A category or name must be null unless the evidence supports it.',
        ],
        'output_contract': {
            'schema_version': SCHEMA_VERSION,
            'kind': config.role,
            'batch_id': claim['batch_id'],
            'reviewer': config.worker_id,
            'rows': [{
                'entry_va': claim['entry_va'],
                'category': 'one of the allowed categories or null',
                'name': 'mbaa_snake_case or null',
                'origin': 'game | library | unknown',
                'outcome': 'supported | lead | unknown',
                'summary': 'short original paraphrase (<=280 chars)',
                'evidence': ['one or more exact anchors copied from allowed_evidence'],
                'limits': 'short statement of remaining uncertainty (<=280 chars)',
            }],
        },
        'allowed_categories': sorted(CATEGORIES),
        'allowed_evidence': [strict_json(value, 'allowed evidence')
                             for value in sorted(evidence)],
        'example_anchor': strict_json(example, 'example anchor'),
        'claim': {
            key: claim.get(key) for key in (
                'entry_va', 'rva', 'ghidra_name', 'historical_names', 'calls',
                'callers', 'thunk_targets', 'attempts')
        },
        'packet': {
            'packet_id': packet.get('packet_id'),
            'kind': packet.get('kind'),
            'batch_id': packet.get('batch_id'),
            'target_sha256': packet.get('target_sha256'),
            'entry': entry,
        },
        'code': code,
        'budget': {
            'answer_chars': MAX_FINAL_CHARS,
            'summary_chars': MAX_TEXT_CHARS,
            'one_row_only': True,
            'no_tools': True,
        },
    }
    if code is None:
        payload.pop('code')
    text = canonical_json(payload)
    if len(text) > MAX_PROMPT_CHARS and code is not None:
        # Shrink the disassembly first; mark the cut so the model knows.
        listing = list(code.get('disassembly', []))
        while listing and len(canonical_json(payload)) > MAX_PROMPT_CHARS:
            listing = listing[:max(0, len(listing) * 3 // 4)]
            payload['code'] = dict(code, disassembly=listing, disassembly_truncated=True)
        text = canonical_json(payload)
    if len(text) > MAX_PROMPT_CHARS:
        # Keep the contract and claim, drop the bulky packet entry excerpt.
        payload['packet']['entry'] = {
            key: entry.get(key) for key in (
                'entry_va', 'rva', 'ghidra_name', 'historical_name_candidates',
                'body_ranges', 'calls', 'callers', 'thunks')
        }
        text = canonical_json(payload)
    if len(text) > MAX_PROMPT_CHARS:
        raise RunnerError('prompt exceeds the per-invocation character budget')
    return _redact(text, config.credential_env)


def run_invocation(config: Config, prompt: str, attempt_dir: Path) -> Invocation:
    """Invoke the one-shot runner with a wall timeout and process-group kill."""
    attempt_dir.mkdir(parents=True, exist_ok=True)
    prompt_path = attempt_dir / 'prompt.json'
    prompt_path.write_text(prompt, encoding='utf-8', newline='\n')
    stdout_path = attempt_dir / 'events.jsonl'
    stderr_path = attempt_dir / 'stderr.log'
    invocation = Invocation(
        attempt_dir=attempt_dir, stdout_path=relative(stdout_path),
        stderr_path=relative(stderr_path), prompt_path=relative(prompt_path),
        stdout_file=stdout_path, stderr_file=stderr_path)

    command = [config.runner, '--profile', 'headless', '--json',
               '--permission-mode', 'read-only', '--approval-policy', 'never', '-']
    if isinstance(config.runner, str) and '/' in config.runner:
        runner_path = Path(config.runner).resolve()
        if not runner_path.is_file():
            raise RunnerError(f'--runner is not a file: {runner_path}')

    started = time.monotonic()
    proc = subprocess.Popen(
        command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, start_new_session=True)
    payload = prompt.encode('utf-8')
    timed_out = False
    try:
        out, err = proc.communicate(input=payload, timeout=config.timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        _terminate_group(proc)
        try:
            out, err = proc.communicate(timeout=KILL_GRACE_SECONDS)
        except subprocess.TimeoutExpired:
            _kill_group(proc)
            out, err = proc.communicate()
    invocation.returncode = proc.returncode
    invocation.timed_out = timed_out
    invocation.stdout_size = len(out)
    invocation.stderr_size = len(err)
    invocation.stdout_truncated = len(out) > MAX_STDOUT_BYTES
    invocation.stderr_truncated = len(err) > MAX_STDERR_BYTES
    stdout_path.write_bytes(out[:MAX_STDOUT_BYTES])
    stderr_path.write_bytes(err[:MAX_STDERR_BYTES])
    receipt = {
        'command': command, 'budget': config.budget, 'timed_out': timed_out,
        'returncode': proc.returncode, 'elapsed_seconds': round(time.monotonic() - started, 3),
        'fake_runner': config.allow_fake_runner,
    }
    atomic_json(attempt_dir / 'invocation.json', receipt)
    return invocation


def _signal_group(proc: subprocess.Popen, sig: int) -> bool:
    try:
        os.killpg(os.getpgid(proc.pid), sig)
        return True
    except (ProcessLookupError, PermissionError, OSError):
        return False


def _terminate_group(proc: subprocess.Popen) -> None:
    if proc.poll() is not None:
        return
    _signal_group(proc, signal.SIGTERM)


def _kill_group(proc: subprocess.Popen) -> None:
    if proc.poll() is not None:
        return
    _signal_group(proc, signal.SIGKILL)


def parse_events(invocation: Invocation) -> dict[str, Any]:
    """Require exit zero, a session event and a completed final event."""
    if invocation.timed_out:
        raise RunnerError('invocation exceeded the wall timeout')
    if invocation.returncode != 0:
        raise RunnerError(f'runner exited with {invocation.returncode}')
    if invocation.stdout_truncated or invocation.stderr_truncated:
        raise RunnerError('captured diagnostics exceeded their byte budget')
    try:
        text = (invocation.stdout_file or invocation.attempt_dir / 'events.jsonl').read_bytes().decode(
            'utf-8')
    except (OSError, UnicodeDecodeError) as exc:
        raise RunnerError(f'cannot decode event stream: {exc}') from exc
    events = []
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            raise RunnerError(f'blank line in event stream at line {number}')
        event = strict_json(line, f'event line {number}')
        if not isinstance(event, dict) or not isinstance(event.get('type'), str):
            raise RunnerError(f'invalid event at line {number}')
        events.append(event)
        if len(events) > MAX_EVENTS:
            raise RunnerError('event stream exceeds the event budget')
    invocation.events = events
    if any(event.get('type') == 'error' for event in events):
        raise RunnerError('runner emitted an error event')
    sessions = [event for event in events if event.get('type') == 'session']
    finals = [event for event in events if event.get('type') == 'final']
    if len(sessions) != 1 or not isinstance(sessions[0].get('sessionId'), str) \
            or not sessions[0]['sessionId'].strip():
        raise RunnerError('expected exactly one session event with a sessionId')
    if len(finals) != 1:
        raise RunnerError('expected exactly one final event')
    final = finals[0]
    if final.get('sessionId') != sessions[0]['sessionId']:
        raise RunnerError('final event session does not match the session event')
    reason = final.get('reason')
    if not isinstance(reason, dict) or reason.get('kind') != 'completed':
        raise RunnerError('final event is not a completed turn')
    text = final.get('text')
    if not isinstance(text, str) or len(text) > MAX_FINAL_CHARS:
        raise RunnerError('final event has no usable text within the character budget')
    invocation.final_text = text
    return {'session_id': sessions[0]['sessionId'], 'reason': reason,
            'event_count': len(events)}


def _review_schema():
    path = TOOLS / 'review_schema.py'
    try:
        spec = importlib.util.spec_from_file_location('review_schema_runner', path)
        if spec is None or spec.loader is None:
            raise ImportError('cannot load review_schema')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    except Exception as exc:  # fail closed on an unusable schema module
        raise RunnerError(f'cannot load review_schema: {exc}') from exc


def parse_proposal(text: str, config: Config, claim: dict,
                   packet: dict, entry: dict, skeleton: dict) -> dict[str, Any]:
    """Parse the final text as inert, strict JSON and validate every field."""
    document = strict_json(text, 'final proposal')
    if not isinstance(document, dict) or set(document) != DOCUMENT_KEYS:
        raise RunnerError('proposal must have exactly the document keys')
    if document.get('schema_version') != SCHEMA_VERSION:
        raise RunnerError('unsupported proposal schema_version')
    if document.get('kind') != config.role:
        raise RunnerError(f'document kind must be "{config.role}"')
    if not isinstance(document.get('batch_id'), str) or not BATCH_RE.fullmatch(
            document['batch_id']):
        raise RunnerError('invalid proposal batch_id')
    if document['batch_id'] != claim['batch_id'] or document['batch_id'] != packet.get('batch_id'):
        raise RunnerError('proposal batch does not match the claim and packet')
    if document.get('reviewer') != config.worker_id:
        raise RunnerError('proposal reviewer does not match the worker identity')
    rows = document.get('rows')
    if not isinstance(rows, list) or len(rows) != 1 or not isinstance(rows[0], dict):
        raise RunnerError('proposal must carry exactly one row')
    row = rows[0]
    if set(row) != ROW_KEYS:
        raise RunnerError('proposal row has the wrong keys')
    if type(row['entry_va']) is not int or row['entry_va'] != claim['entry_va']:
        raise RunnerError('proposal entry_va does not match the claim')
    if row['category'] is not None and (
            not isinstance(row['category'], str) or row['category'] not in CATEGORIES):
        raise RunnerError('invalid proposal category')
    if row['name'] is not None and (
            not isinstance(row['name'], str) or not NAME_RE.fullmatch(row['name'])):
        raise RunnerError('invalid proposal name')
    if row['origin'] not in ORIGINS or row['outcome'] not in OUTCOMES:
        raise RunnerError('invalid proposal origin or outcome')
    for key in ('summary', 'limits'):
        value = row[key]
        if not isinstance(value, str) or len(value) > MAX_TEXT_CHARS:
            raise RunnerError(f'invalid proposal {key}')
    if not row['summary'].strip():
        raise RunnerError('proposal summary must not be empty')
    evidence = row['evidence']
    if not isinstance(evidence, list) or not 1 <= len(evidence) <= 64:
        raise RunnerError('proposal evidence must have 1..64 anchors')
    keys = [evidence_key(item) for item in evidence]
    if any(key is None for key in keys):
        raise RunnerError('proposal has an invalid evidence anchor')
    if len(set(keys)) != len(keys):
        raise RunnerError('proposal has duplicate evidence anchors')
    permitted = allowed_evidence(packet, entry, skeleton)
    if not set(keys) <= permitted:
        raise RunnerError('proposal cites evidence outside the packet batch')
    _review_schema().validate_structure(document)
    return document


def ledger_cli(config: Config, *arguments: str) -> dict[str, Any]:
    command = [sys.executable, str(LEDGER_CLI), '--db', str(config.db), *arguments]
    try:
        proc = subprocess.run(command, capture_output=True, timeout=LEDGER_TIMEOUT_SECONDS)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RunnerError(f'ledger invocation failed: {exc}') from exc
    if proc.returncode != 0:
        detail = proc.stderr.decode('utf-8', 'replace').strip().splitlines()
        raise RunnerError('ledger ' + arguments[0] + ' failed: '
                          + (detail[-1] if detail else f'exit {proc.returncode}'))
    result = strict_json(proc.stdout.decode('utf-8'), 'ledger output')
    if not isinstance(result, dict):
        raise RunnerError('ledger output is not an object')
    return result


def _fail_claim(config: Config, claim: dict, reason: str, receipt: dict) -> dict[str, Any]:
    try:
        outcome = ledger_cli(config, 'fail', '--worker', config.worker_id,
                             '--item-id', str(claim['item_id']),
                             '--token', str(claim['token']), '--reason', reason[:400])
    except RunnerError as exc:
        outcome = {'error': str(exc)}
    receipt['fenced'] = outcome
    return outcome


def run_round(config: Config) -> dict[str, Any]:
    """Execute exactly one bounded round; never publish or start a daemon."""
    config = validate_config(config)
    preflight = credential_preflight(config)
    summary: dict[str, Any] = {
        'schema_version': SCHEMA_VERSION,
        'kind': 'headless-round',
        'phase': config.phase,
        'role': config.role,
        'code_context': config.exe is not None,
        'workers': config.workers,
        'budget': config.budget,
        'preflight': preflight,
        'real_attempts': 0,
        'claims': 0,
        'submitted': 0,
        'failed': 0,
        'missing_packets': 0,
        'attempts': [],
        'no_publish': True,
        'no_daemon': True,
    }
    if config.preflight_only:
        return summary
    if not preflight['ok']:
        summary['fatal'] = preflight['reason']
        return summary

    packets = PacketIndex(config.packets)
    code_context = None
    if config.exe is not None:
        try:
            if str(TOOLS) not in sys.path:
                sys.path.insert(0, str(TOOLS))
            import function_context as FC
            code_context = FC.load(config.exe)
        except (ImportError, OSError, ValueError, KeyError) as exc:
            raise RunnerError(f'cannot load PE-verified code context: {exc}') from exc
    claim_args = ['claim', '--worker', config.worker_id, '--phase', config.phase,
                  '--count', str(config.workers), '--lease-seconds', str(config.effective_lease)]
    if config.role == 'review':
        claim_args.append('--review')
    claim_result = ledger_cli(config, *claim_args)
    claims = claim_result.get('claims', [])
    if not isinstance(claims, list):
        raise RunnerError('ledger claim returned no claims list')
    summary['claims'] = len(claims)
    summary['claim_meta'] = {key: value for key, value in claim_result.items()
                             if key != 'claims'}

    for claim in claims:
        if not isinstance(claim, dict) or not _int_in(claim.get('token'), 1, 2 ** 31 - 1):
            raise RunnerError('ledger returned an invalid claim')
        entry_va = claim.get('entry_va')
        if type(entry_va) is not int:
            raise RunnerError('ledger claim has no integer entry_va')
        match = packets.find(claim.get('batch_id'), entry_va)
        label = f"{claim['item_id']}-attempt-{int(claim.get('attempts', 0)) + 1}"
        if config.role == 'review':
            label = f"{claim['item_id']}-review-{int(claim.get('attempts', 0)) + 1}"
        attempt_dir = config.log_dir / config.phase / label
        receipt: dict[str, Any] = {
            'item_id': claim['item_id'], 'token': claim['token'],
            'batch_id': claim.get('batch_id'), 'entry_va': entry_va,
            'attempt': int(claim.get('attempts', 0)) + 1,
            'attempt_dir': relative(attempt_dir),
        }
        try:
            if match is None:
                summary['missing_packets'] += 1
                raise RunnerError('no packet matches the claimed batch and entry VA')
            packet, entry, skeleton = match
            code = None
            if code_context is not None:
                try:
                    code = code_context.build(entry_va, max_chars=MAX_CODE_CHARS)
                except (ValueError, OSError, subprocess.SubprocessError) as exc:
                    raise RunnerError(f'code context failed: {exc}') from exc
                code = {key: code[key] for key in (
                    'disassembly', 'disassembly_truncated', 'callers', 'calls', 'body_bytes')}
            prompt = build_prompt(config, claim, packet, entry, skeleton, code)
            invocation = run_invocation(config, prompt, attempt_dir)
            receipt['invocation'] = invocation.receipt()
            if preflight['real_attempts_allowed'] and not config.allow_fake_runner:
                summary['real_attempts'] += 1
            event_info = parse_events(invocation)
            receipt['events'] = event_info
            document = parse_proposal(invocation.final_text or '', config, claim,
                                      packet, entry, skeleton)
            document_path = attempt_dir / f'{config.role}.json'
            document_path.write_text(canonical_json(document) + '\n', encoding='utf-8',
                                     newline='\n')
            if document_path.stat().st_size > MAX_DOCUMENT_BYTES:
                raise RunnerError('proposal exceeds the document byte budget')
            receipt['proposal'] = relative(document_path)
            result = ledger_cli(config, 'submit', '--worker', config.worker_id,
                                '--document', str(document_path),
                                '--item-id', str(claim['item_id']),
                                '--token', str(claim['token']))
            receipt['submission'] = result
            summary['submitted'] += 1
        except RunnerError as exc:
            receipt['error'] = str(exc)
            summary['failed'] += 1
            _fail_claim(config, claim, exc.args[0] if exc.args else 'runner_failed', receipt)
        finally:
            atomic_json(attempt_dir / 'receipt.json', receipt)
            summary['attempts'].append(receipt)
    summary['exit_code'] = 0 if not summary['failed'] else 1
    return summary


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--db', type=Path, default=DEFAULT_DB,
                        help='ledger database under local-data/')
    parser.add_argument('--packets', type=Path, default=DEFAULT_PACKETS,
                        help='packet index JSON under local-data/')
    parser.add_argument('--log-dir', type=Path, default=DEFAULT_LOG_DIR,
                        help='captured attempt logs under local-data/')
    parser.add_argument('--workers', type=int, default=1,
                        help=f'number of claims/invocations ({MIN_WORKERS}..{MAX_WORKERS})')
    parser.add_argument('--phase', choices=PHASES, default='discovery',
                        help='ledger phase to claim (default: discovery)')
    parser.add_argument('--timeout', type=int, default=DEFAULT_TIMEOUT,
                        help=f'wall timeout per invocation in seconds ({MIN_TIMEOUT}..{MAX_TIMEOUT})')
    parser.add_argument('--lease-seconds', type=int, default=None,
                        help='claim lease; defaults to timeout + 60 and must be longer')
    parser.add_argument('--runner', default=DEFAULT_RUNNER,
                        help='one-shot runner command; default is the installed dsh')
    parser.add_argument('--allow-fake-runner', action='store_true',
                        help='synthetic tests only: acknowledge a custom --runner and '
                             'skip the credential gate; never enables a hosted call')
    parser.add_argument('--credential-env', action='append', default=[],
                        metavar='NAME', help='explicit credential provider variable name '
                                             '(user-managed store; presence checked only)')
    parser.add_argument('--worker-id', default='headless-worker',
                        help='ledger worker identity, also used as proposal reviewer')
    parser.add_argument('--role', choices=sorted(ROLES), default='proposal',
                        help='proposal (first decision) or review (independent second decision)')
    parser.add_argument('--exe', type=Path,
                        help='pinned MBAA.exe; adds a bounded PE-verified disassembly to prompts')
    parser.add_argument('--preflight-only', action='store_true',
                        help='validate paths and credential policy without claiming or invoking')
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    config = Config(
        db=args.db, packets=args.packets, log_dir=args.log_dir,
        workers=args.workers, phase=args.phase, timeout=args.timeout,
        lease=args.lease_seconds, runner=args.runner,
        allow_fake_runner=args.allow_fake_runner,
        credential_env=tuple(args.credential_env), worker_id=args.worker_id,
        preflight_only=args.preflight_only, role=args.role, exe=args.exe,
    )
    try:
        summary = run_round(config)
    except RunnerError as exc:
        print(f'run_workers: {exc}', file=sys.stderr)
        return 2
    print(canonical_json(summary))
    return summary.get('exit_code', 0)


if __name__ == '__main__':
    raise SystemExit(main())
