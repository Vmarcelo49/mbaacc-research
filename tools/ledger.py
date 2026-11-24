#!/usr/bin/env python3
"""Durable, resumable work ledger for the function catalog research.

State lives in one SQLite file under ``local-data/``. Work items are function
entries of the pinned inventory, grouped into fixed batches and ordered in four
phases::

    remake -> legacy -> address_hints -> discovery

A phase can be claimed only after every item of the earlier phases is closed
(``triaged``, ``accepted``, ``disputed``, ``deferred`` or ``blocked``). Items
that are still ``pending``, ``claimed``, ``submitted``, ``reviewing`` or
``reviewed`` keep the barrier shut, so a failure is never skipped silently.

Every claim carries a fencing token from a monotonically increasing counter and
an expiry. A late answer with an old token is refused. Expired, failed and
rejected attempts consume a bounded number of retries; an item that runs out is
``blocked`` with its last error visible in ``status``.

Discovery items need two decisions from distinct identities: a proposal and an
independent review that does not see the proposal. ``reconcile`` marks a pair
``accepted`` when the conclusions (category, name, origin, outcome) agree and
``disputed`` otherwise. Neither state publishes anything: catalog publication
stays in ``publish_catalog.py``. Submitted documents are stored as inert data;
nothing from a worker is imported or executed.
"""

import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import sys
import time

_TOOLS = Path(__file__).resolve().parent
if str(_TOOLS) not in sys.path:
    sys.path.insert(0, str(_TOOLS))
from build_queue import canonical_json as packet_json  # noqa: E402
import review_schema as RS  # noqa: E402

ROOT = _TOOLS.parent
LOCAL_DATA = ROOT / 'local-data'
TARGET = ROOT / 'targets' / 'mbaacc-107-rev140.json'
DEFAULT_DB = LOCAL_DATA / 'ledger' / 'ledger.sqlite3'

SCHEMA_VERSION = 1
PHASES = ('remake', 'legacy', 'address_hints', 'discovery')
HISTORICAL = PHASES[:3]
OPEN = ('pending', 'claimed', 'submitted', 'reviewing', 'reviewed',
        'contested', 'tiebreaking', 'tiebroken')
LIVE = ('claimed', 'reviewing', 'tiebreaking')
CLOSED = ('triaged', 'accepted', 'disputed', 'deferred', 'blocked')
DECISION_KEYS = ('category', 'name', 'origin', 'outcome')
MAX_ACTIVE_CLAIMS = 64  # hard ceiling; each ledger stores its own cap (default 20)
DEFAULT_ACTIVE_CLAIMS = 10
MAX_LEASE_SECONDS = 86400
DEFAULT_LEASE_SECONDS = 600
DEFAULT_BATCH_SIZE = 32
MAX_RELATIONS = 64


class LedgerError(Exception):
    """A validation, fencing or state error that is safe to show to a caller."""


def require(condition, message):
    if not condition:
        raise LedgerError(message)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True,
                      allow_nan=False)


def digest(value):
    return hashlib.sha256(canonical(value).encode('utf-8')).hexdigest()


def discovery_batch_id(entry_vas):
    """Same identity tools/make_packets.py derives for a discovery packet."""
    payload = packet_json({'entry_vas': sorted(set(entry_vas))}).encode('utf-8')
    return 'discovery-' + hashlib.sha256(payload).hexdigest()[:8]


OUTCOME_RANK = {'unknown': 0, 'lead': 1, 'supported': 2}


def consensus(first, second):
    """Greatest conclusion both decisions support, or the list of real conflicts.

    Two independent decisions agree on what both claim. Where one decision
    claims less (no category, no name, unknown origin, a weaker outcome), the
    consensus keeps the weaker claim. Real conflicts stay disputes: two
    different categories, two different names, game against library, or
    'supported' against 'unknown'.
    """
    conflicts, result = [], {}
    for key in ('category', 'name'):
        a, b = first[key], second[key]
        a = None if a == 'unknown' else a
        b = None if b == 'unknown' else b
        if a is not None and b is not None and a != b:
            conflicts.append(key)
        result[key] = a if a == b else None
    a, b = first['origin'], second['origin']
    if 'unknown' not in (a, b) and a != b:
        conflicts.append('origin')
    result['origin'] = a if a == b else 'unknown'
    ranks = OUTCOME_RANK[first['outcome']], OUTCOME_RANK[second['outcome']]
    if abs(ranks[0] - ranks[1]) > 1:
        conflicts.append('outcome')
    result['outcome'] = min(first['outcome'], second['outcome'], key=OUTCOME_RANK.get)
    if result['outcome'] == 'unknown':
        result['name'] = None
    if result['category'] is None and first['category'] == second['category'] == 'unknown':
        result['category'] = 'unknown'
    return result, conflicts


def load_json(path, label):
    try:
        raw = Path(path).read_bytes()
        return json.loads(raw), raw
    except (OSError, ValueError) as exc:
        raise LedgerError(f'cannot read {label} {path}: {exc}') from exc


def under_local_data(path, label):
    resolved = Path(path).resolve()
    require(resolved.is_relative_to(LOCAL_DATA.resolve()) and resolved != LOCAL_DATA.resolve(),
            f'{label} must be inside {LOCAL_DATA}')
    return resolved


def body_contains(ranges, start, end):
    return any(lo <= start < end <= hi for lo, hi in ranges)


class Ledger:
    """One ledger database. Every public method runs in a single transaction."""

    def __init__(self, db_path, *, clock=None, target=None):
        self.db_path = Path(db_path)
        self.clock = clock or time.time
        self._target = target

    # -- storage -----------------------------------------------------------

    def _connect(self):
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path), timeout=30, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute('PRAGMA busy_timeout = 30000')
        conn.execute('PRAGMA journal_mode = WAL')
        self._schema(conn)  # executescript commits implicitly: keep it outside transactions
        columns = {row[1] for row in conn.execute('PRAGMA table_info(items)')}
        for column, ddl in (('consensus', 'consensus TEXT'), ('tiebreak_id', 'tiebreak_id TEXT'),
                            ('tiebreak_attempts',
                             'tiebreak_attempts INTEGER NOT NULL DEFAULT 0')):
            if column not in columns:
                try:
                    conn.execute(f'ALTER TABLE items ADD COLUMN {ddl}')
                except sqlite3.OperationalError as exc:  # a concurrent process added it first
                    if 'duplicate column' not in str(exc):
                        raise
        return conn

    @contextmanager
    def _tx(self, write=True):
        conn = self._connect()
        try:
            conn.execute('BEGIN IMMEDIATE' if write else 'BEGIN')
            yield conn
            conn.execute('COMMIT')
        except BaseException:
            conn.execute('ROLLBACK')
            raise
        finally:
            conn.close()

    def _schema(self, conn):
        conn.executescript('''
            CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS items(
                item_id TEXT PRIMARY KEY, seq INTEGER NOT NULL, phase TEXT NOT NULL,
                batch_id TEXT NOT NULL, entry_va INTEGER NOT NULL, rva INTEGER NOT NULL,
                ghidra_name TEXT, historical_names TEXT NOT NULL, refs TEXT NOT NULL,
                body_ranges TEXT NOT NULL, calls TEXT NOT NULL, callers TEXT NOT NULL,
                thunk_targets TEXT NOT NULL, status TEXT NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0, review_attempts INTEGER NOT NULL DEFAULT 0,
                token INTEGER NOT NULL DEFAULT 0, claimed_by TEXT, lease_expires_at REAL,
                proposal_id TEXT, review_id TEXT, last_error TEXT, updated_at REAL,
                consensus TEXT, tiebreak_id TEXT, tiebreak_attempts INTEGER NOT NULL DEFAULT 0);
            CREATE INDEX IF NOT EXISTS items_phase ON items(phase, status, seq);
            CREATE TABLE IF NOT EXISTS submissions(
                submission_id TEXT PRIMARY KEY, item_id TEXT, batch_id TEXT NOT NULL,
                kind TEXT NOT NULL, reviewer TEXT NOT NULL, digest TEXT NOT NULL,
                document TEXT NOT NULL, verdict TEXT NOT NULL, created_at REAL NOT NULL);
            CREATE TABLE IF NOT EXISTS events(
                id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL, action TEXT NOT NULL,
                actor TEXT, item_id TEXT, submission_id TEXT, detail TEXT);
        ''')

    @staticmethod
    def _meta(conn, key, default=None):
        row = conn.execute('SELECT value FROM meta WHERE key = ?', (key,)).fetchone()
        return default if row is None else json.loads(row['value'])

    @staticmethod
    def _event(conn, ts, action, *, actor=None, item_id=None, submission_id=None, detail=None):
        conn.execute('INSERT INTO events(ts, action, actor, item_id, submission_id, detail) '
                     'VALUES (?, ?, ?, ?, ?, ?)',
                     (ts, action, actor, item_id, submission_id,
                      None if detail is None else canonical(detail)))

    @staticmethod
    def _next_token(conn):
        token = Ledger._meta(conn, 'token_counter', 0) + 1
        conn.execute("UPDATE meta SET value = ? WHERE key = 'token_counter'", (json.dumps(token),))
        return token

    def _item(self, conn, item_id):
        row = conn.execute('SELECT * FROM items WHERE item_id = ?', (item_id,)).fetchone()
        require(row is not None, f'unknown item {item_id!r}')
        return row

    # -- initialization ----------------------------------------------------

    def init(self, queue_path=None, *, inventory_path=None, max_attempts=3,
             max_active_claims=DEFAULT_ACTIVE_CLAIMS, batch_size=DEFAULT_BATCH_SIZE,
             discovery_only=False, discovery_vas=None):
        """Create the ledger. Identical inputs are a no-op; different inputs are refused."""
        require(isinstance(max_attempts, int) and 1 <= max_attempts <= 20, 'invalid max attempts')
        require(isinstance(max_active_claims, int) and 1 <= max_active_claims <= MAX_ACTIVE_CLAIMS,
                f'max active claims must be 1..{MAX_ACTIVE_CLAIMS}')
        require(isinstance(batch_size, int) and 1 <= batch_size <= 256, 'invalid batch size')
        require(inventory_path is not None, 'init requires --inventory')
        if discovery_only:
            require('pilot' in self.db_path.name.lower(),
                    '--discovery-only needs a database file name containing "pilot"')
            require(queue_path is None, '--discovery-only must not load a historical queue')
        else:
            require(queue_path is not None, 'a production ledger requires --queue')
            require(discovery_vas is None, '--discovery-vas is only valid with --discovery-only')
        target = self._target or load_json(TARGET, 'target manifest')[0]
        inventory, inventory_raw = load_json(inventory_path, 'inventory')
        try:
            index = RS.PinIndex(inventory, target)
        except (RS.ValidationError, KeyError, TypeError) as exc:
            raise LedgerError(f'inventory does not match the pinned target: {exc}') from exc
        functions = {f['entry_va']: f for f in inventory['functions']}
        callers = {}
        for function in inventory['functions']:
            for call in function.get('calls', []):
                if isinstance(call.get('va'), int) and call['va'] in functions:
                    callers.setdefault(call['va'], set()).add(function['entry_va'])

        def relations(va):
            function = functions[va]
            calls = [{'kind': c.get('kind'), 'va': c.get('va'), 'name': c.get('name')}
                     for c in function.get('calls', [])][:MAX_RELATIONS]
            return (calls, sorted(callers.get(va, ()))[:MAX_RELATIONS],
                    function.get('thunk_targets', [])[:MAX_RELATIONS])

        rows = []
        queue_digest = None
        historical = set()
        if not discovery_only:
            queue, queue_raw = load_json(queue_path, 'queue')
            queue_digest = hashlib.sha256(queue_raw).hexdigest()
            inventory_digest = hashlib.sha256(inventory_raw).hexdigest()
            require(queue.get('inventory_sha256') == inventory_digest,
                    'queue was built from a different inventory snapshot')
            require(queue.get('executable_sha256') == target['executable']['sha256'],
                    'queue does not match the pinned executable')
            require(tuple(queue.get('review_order', ()))[:3] == HISTORICAL,
                    'queue review order must start with remake, legacy, address_hints')
            candidates = {c['entry_va']: c for c in queue['candidates']}
            for batch in queue['review_batches']:
                require(batch['stage'] in HISTORICAL, f'unexpected batch stage {batch["stage"]!r}')
                for entry in batch['entries']:
                    va = RS.normalize_va(entry['entry_va'])
                    require(va in functions and va in candidates and va not in historical,
                            f'batch entry {va:#x} is unknown or duplicated')
                    historical.add(va)
                    candidate = candidates[va]
                    refs = sorted({(r['source'], r['path'], r['line'])
                                   for r in candidate['references']
                                   if r.get('source') in RS.HISTORY_SOURCES})
                    rows.append((batch['stage'], batch['batch_id'], va,
                                 candidate.get('historical_name_candidates', []),
                                 [list(r) for r in refs]))
            require(historical == set(candidates), 'queue batches do not cover every candidate')
        if discovery_vas is not None:
            wanted = sorted(set(discovery_vas))
            require(wanted and all(va in functions for va in wanted),
                    'every discovery VA must be an inventory entry')
        else:
            wanted = sorted(va for va in functions if va not in historical)
        for start in range(0, len(wanted), batch_size):
            group = wanted[start:start + batch_size]
            batch_id = discovery_batch_id(group)
            rows.extend(('discovery', batch_id, va, [], []) for va in group)

        identity = {
            'schema_version': SCHEMA_VERSION, 'target_id': target['target_id'],
            'executable_sha256': target['executable']['sha256'], 'image_base': index.image_base,
            'inventory_sha256': hashlib.sha256(inventory_raw).hexdigest(),
            'queue_sha256': queue_digest, 'mode': 'discovery_pilot' if discovery_only else 'production',
            'max_attempts': max_attempts, 'max_active_claims': max_active_claims,
            'batch_size': batch_size, 'item_digest': digest([r[:3] for r in rows]),
        }
        now = self.clock()
        with self._tx() as conn:
            existing = self._meta(conn, 'identity')
            if existing is not None:
                require(existing == identity,
                        'ledger already exists with different inputs; use a new --db path')
                return dict(identity, reused=True, items=self._phase_counts(conn))
            conn.execute("INSERT INTO meta VALUES ('identity', ?)", (canonical(identity),))
            conn.execute("INSERT INTO meta VALUES ('token_counter', '0')")
            for seq, (phase, batch_id, va, names, refs) in enumerate(rows):
                calls, incoming, thunks = relations(va)
                function = functions[va]
                conn.execute(
                    'INSERT INTO items(item_id, seq, phase, batch_id, entry_va, rva, ghidra_name, '
                    'historical_names, refs, body_ranges, calls, callers, thunk_targets, status, '
                    "updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?)",
                    (('hist-' if phase in HISTORICAL else 'disc-') + f'{va:08x}', seq, phase,
                     batch_id, va, function['rva'], function['name'], canonical(names),
                     canonical(refs), canonical(function['body_ranges']), canonical(calls),
                     canonical(incoming), canonical(thunks), now))
            self._event(conn, now, 'init', detail={'items': len(rows), 'mode': identity['mode']})
            return dict(identity, reused=False, items=self._phase_counts(conn))

    # -- shared state rules ------------------------------------------------

    @staticmethod
    def _phase_counts(conn):
        result = {phase: {} for phase in PHASES}
        for row in conn.execute('SELECT phase, status, COUNT(*) AS n FROM items GROUP BY 1, 2'):
            result[row['phase']][row['status']] = row['n']
        return result

    def _settings(self, conn):
        identity = self._meta(conn, 'identity')
        require(identity is not None, 'ledger is not initialized')
        cap = self._meta(conn, 'max_active_claims')
        return identity if cap is None else dict(identity, max_active_claims=cap)

    def set_cap(self, max_active_claims, *, actor):
        """Change the live-claim cap without touching the ledger identity."""
        require(isinstance(max_active_claims, int) and 1 <= max_active_claims <= MAX_ACTIVE_CLAIMS,
                f'max active claims must be 1..{MAX_ACTIVE_CLAIMS}')
        now = self.clock()
        with self._tx() as conn:
            before = self._settings(conn)['max_active_claims']
            conn.execute("INSERT OR REPLACE INTO meta VALUES ('max_active_claims', ?)",
                         (json.dumps(max_active_claims),))
            self._event(conn, now, 'set-cap', actor=actor,
                        detail={'before': before, 'after': max_active_claims})
            return {'max_active_claims': max_active_claims, 'previous': before}

    def release_worker(self, worker, *, actor, reason='worker_ended'):
        """Return every live claim of a worker that has stopped (counts as an attempt)."""
        require(isinstance(worker, str) and worker.strip(), 'worker must be a non-empty string')
        now = self.clock()
        released = []
        with self._tx() as conn:
            self._settings(conn)
            self._reap(conn, now)
            for item in conn.execute("SELECT * FROM items WHERE claimed_by = ? AND status IN "
                                     "('claimed', 'reviewing', 'tiebreaking') ORDER BY seq", (worker,)).fetchall():
                status, attempts = self._retry(conn, item, now, error=reason,
                                               review=item['status'])
                self._event(conn, now, 'release', actor=actor, item_id=item['item_id'],
                            detail={'worker': worker, 'token': item['token'], 'status': status})
                released.append({'item_id': item['item_id'], 'status': status,
                                 'attempts': attempts})
        return {'worker': worker, 'released': released}

    def _retry(self, conn, item, now, *, error, review):
        """Return a claim to its queue, or block the item when it is out of attempts."""
        limit = self._settings(conn)['max_attempts']
        if review == 'tiebreaking':
            attempts = item['tiebreak_attempts'] + 1
            status = 'disputed' if attempts >= limit else 'contested'
            conn.execute('UPDATE items SET status = ?, tiebreak_attempts = ?, token = 0, '
                         'claimed_by = NULL, lease_expires_at = NULL, last_error = ?, '
                         'updated_at = ? WHERE item_id = ?',
                         (status, attempts, ('decision mismatch: ' + error)[:400]
                          if status == 'contested' else
                          ('tiebreak exhausted: ' + error)[:400], now, item['item_id']))
            return status, attempts
        if review in (True, 'reviewing'):
            attempts = item['review_attempts'] + 1
            status = 'blocked' if attempts >= limit else 'submitted'
            conn.execute('UPDATE items SET status = ?, review_attempts = ?, token = 0, '
                         'claimed_by = NULL, lease_expires_at = NULL, last_error = ?, '
                         'updated_at = ? WHERE item_id = ?',
                         (status, attempts, error[:400], now, item['item_id']))
        else:
            attempts = item['attempts'] + 1
            status = 'blocked' if attempts >= limit else 'pending'
            conn.execute('UPDATE items SET status = ?, attempts = ?, token = 0, claimed_by = NULL, '
                         'lease_expires_at = NULL, proposal_id = NULL, last_error = ?, '
                         'updated_at = ? WHERE item_id = ?',
                         (status, attempts, error[:400], now, item['item_id']))
        return status, attempts

    def _reap(self, conn, now):
        expired = conn.execute("SELECT * FROM items WHERE status IN ('claimed', 'reviewing', "
                               "'tiebreaking') "
                               'AND lease_expires_at <= ?', (now,)).fetchall()
        for item in expired:
            status, attempts = self._retry(conn, item, now, error='lease_expired',
                                           review=item['status'])
            self._event(conn, now, 'expire', actor=item['claimed_by'], item_id=item['item_id'],
                        detail={'token': item['token'], 'status': status, 'attempts': attempts})

    @staticmethod
    def _barrier(conn, phase):
        earlier = PHASES[:PHASES.index(phase)]
        if not earlier:
            return []
        marks = ','.join('?' * len(earlier))
        states = ','.join('?' * len(OPEN))
        return [dict(row) for row in conn.execute(
            f'SELECT phase, COUNT(*) AS unresolved FROM items WHERE phase IN ({marks}) '
            f'AND status IN ({states}) GROUP BY phase ORDER BY phase', (*earlier, *OPEN))]

    def _authorize(self, conn, item_id, worker, token, now, state):
        item = self._item(conn, item_id)
        if item['status'] != state:
            reason = 'lease expired' if item['last_error'] == 'lease_expired' else 'not active'
            raise LedgerError(f'stale claim for {item_id}: {reason}')
        require(isinstance(token, int) and token == item['token'], f'stale token for {item_id}')
        require(item['claimed_by'] == worker, f'worker mismatch for {item_id}')
        require(item['lease_expires_at'] > now, f'stale claim for {item_id}: lease expired')
        return item

    # -- worker commands ---------------------------------------------------

    def claim(self, worker, phase, *, count=1, lease_seconds=DEFAULT_LEASE_SECONDS, review=False,
              tiebreak=False):
        require(isinstance(worker, str) and worker.strip(), 'worker must be a non-empty string')
        require(phase in PHASES, f'unknown phase {phase!r}')
        require(isinstance(count, int) and 1 <= count <= MAX_ACTIVE_CLAIMS, 'invalid claim count')
        require(isinstance(lease_seconds, int) and 1 <= lease_seconds <= MAX_LEASE_SECONDS,
                'invalid lease seconds')
        require(not (review and tiebreak), 'choose --review or --tiebreak, not both')
        require(not (review or tiebreak) or phase == 'discovery',
                'independent review is a discovery step')
        now = self.clock()
        with self._tx() as conn:
            settings = self._settings(conn)
            self._reap(conn, now)
            if settings['mode'] == 'discovery_pilot':
                require(phase == 'discovery', 'pilot ledger: historical phases are disabled')
            blocked = self._barrier(conn, phase)
            require(not blocked, f'phase {phase} waits for earlier phases: {canonical(blocked)}')
            active = conn.execute("SELECT COUNT(*) FROM items WHERE status IN "
                                  "('claimed', 'reviewing', 'tiebreaking')").fetchone()[0]
            cap = settings['max_active_claims']
            room = min(count, cap - active)
            require(room > 0, f'active claim cap reached ({active}/{cap})')
            if tiebreak:
                # A third, blind decision by someone who wrote neither earlier decision.
                rows = conn.execute(
                    "SELECT i.* FROM items i JOIN submissions p ON p.submission_id = i.proposal_id "
                    "JOIN submissions r ON r.submission_id = i.review_id "
                    "WHERE i.phase = ? AND i.status = 'contested' AND p.reviewer != ? "
                    'AND r.reviewer != ? ORDER BY i.seq LIMIT ?',
                    (phase, worker, worker, room)).fetchall()
            elif review:
                # A reviewer never sees, and may not be, the proposal's author.
                rows = conn.execute(
                    "SELECT i.* FROM items i JOIN submissions s ON s.submission_id = i.proposal_id "
                    "WHERE i.phase = ? AND i.status = 'submitted' AND s.reviewer != ? "
                    'ORDER BY i.seq LIMIT ?', (phase, worker, room)).fetchall()
            else:
                rows = conn.execute("SELECT * FROM items WHERE phase = ? AND status = 'pending' "
                                    'ORDER BY seq LIMIT ?', (phase, room)).fetchall()
            claims = []
            for item in rows:
                token = self._next_token(conn)
                live = 'tiebreaking' if tiebreak else 'reviewing' if review else 'claimed'
                conn.execute('UPDATE items SET status = ?, token = ?, claimed_by = ?, '
                             'lease_expires_at = ?, updated_at = ? WHERE item_id = ?',
                             (live, token, worker, now + lease_seconds, now, item['item_id']))
                self._event(conn, now, {'tiebreaking': 'tiebreak-claim', 'reviewing': 'review-claim',
                                        'claimed': 'claim'}[live], actor=worker,
                            item_id=item['item_id'], detail={'token': token})
                claims.append({
                    'item_id': item['item_id'], 'token': token, 'phase': phase,
                    'role': 'tiebreak' if tiebreak else 'review' if review else 'proposal',
                    'batch_id': item['batch_id'],
                    'entry_va': item['entry_va'], 'rva': item['rva'],
                    'ghidra_name': item['ghidra_name'],
                    'historical_names': json.loads(item['historical_names']),
                    'calls': json.loads(item['calls']), 'callers': json.loads(item['callers']),
                    'thunk_targets': json.loads(item['thunk_targets']),
                    'attempts': item['tiebreak_attempts' if tiebreak else
                                     'review_attempts' if review else 'attempts'],
                    'lease_expires_at': now + lease_seconds,
                })
            return {'claims': claims, 'worker': worker, 'phase': phase, 'requested': count,
                    'active_claims': active + len(claims), 'max_active_claims': cap}

    def renew(self, worker, item_id, token, *, lease_seconds=DEFAULT_LEASE_SECONDS):
        require(isinstance(lease_seconds, int) and 1 <= lease_seconds <= MAX_LEASE_SECONDS,
                'invalid lease seconds')
        now = self.clock()
        with self._tx() as conn:
            self._reap(conn, now)
            item = self._item(conn, item_id)
            state = item['status'] if item['status'] in LIVE else 'claimed'
            self._authorize(conn, item_id, worker, token, now, state)
            conn.execute('UPDATE items SET lease_expires_at = ?, updated_at = ? WHERE item_id = ?',
                         (now + lease_seconds, now, item_id))
            self._event(conn, now, 'renew', actor=worker, item_id=item_id, detail={'token': token})
            return {'item_id': item_id, 'token': token, 'lease_expires_at': now + lease_seconds}

    def fail(self, worker, item_id, token, *, reason='worker_failed'):
        now = self.clock()
        with self._tx() as conn:
            self._reap(conn, now)
            item = self._item(conn, item_id)
            state = item['status'] if item['status'] in LIVE else 'claimed'
            item = self._authorize(conn, item_id, worker, token, now, state)
            status, attempts = self._retry(conn, item, now, error=reason or 'worker_failed',
                                           review=state)
            self._event(conn, now, 'fail', actor=worker, item_id=item_id,
                        detail={'token': token, 'reason': reason, 'status': status})
            return {'item_id': item_id, 'status': status, 'attempts': attempts}

    def _check_row(self, item, row):
        require(row['entry_va'] == item['entry_va'],
                f"row {row['entry_va']:#x} does not match item {item['entry_va']:#x}")
        require(row['evidence'], f"{item['item_id']}: at least one evidence anchor is required")
        refs = {tuple(ref) for ref in json.loads(item['refs'])}
        ranges = json.loads(item['body_ranges'])
        for anchor in row['evidence']:
            if anchor['kind'] == 'history':
                key = (anchor['source'], anchor['path'], anchor['line'])
                require(key in refs, f"{item['item_id']}: history anchor {key} is not queued")
            else:
                require(body_contains(ranges, anchor['va_start'], anchor['va_end']),
                        f"{item['item_id']}: static range is not inside one body range")

    def submit(self, document, *, worker, item_id, token):
        """Store a proposal or an independent review for the caller's live claim."""
        require(isinstance(worker, str) and worker.strip(), 'worker must be a non-empty string')
        try:
            normalized = RS.validate_structure(document)
        except RS.ValidationError as exc:
            raise LedgerError(f'invalid decision document: {exc}') from exc
        require(normalized['kind'] in ('proposal', 'review'), 'kind must be proposal or review')
        require(normalized['reviewer'] in (None, worker), 'document reviewer must be the worker')
        require(len(normalized['rows']) == 1, 'a claimed decision carries exactly one row')
        now = self.clock()
        with self._tx() as conn:
            self._reap(conn, now)
            current = self._item(conn, item_id)['status']
            if normalized['kind'] == 'proposal':
                state = 'claimed'
            else:
                state = 'tiebreaking' if current == 'tiebreaking' else 'reviewing'
            item = self._authorize(conn, item_id, worker, token, now, state)
            require(normalized['batch_id'] == item['batch_id'], 'document batch does not match claim')
            self._check_row(item, document['rows'][0])
            stored = dict(document, reviewer=worker)
            kind = 'tiebreak' if state == 'tiebreaking' else normalized['kind']
            sid = 'sub-' + digest([item_id, kind, worker, token, stored])[:20]
            conn.execute('INSERT INTO submissions VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
                         (sid, item_id, item['batch_id'], kind, worker,
                          digest(stored), canonical(stored), 'proposed', now))
            column, status = {'claimed': ('proposal_id', 'submitted'),
                              'reviewing': ('review_id', 'reviewed'),
                              'tiebreaking': ('tiebreak_id', 'tiebroken')}[state]
            conn.execute(f'UPDATE items SET status = ?, {column} = ?, token = 0, claimed_by = NULL, '
                         'lease_expires_at = NULL, updated_at = ? WHERE item_id = ?',
                         (status, sid, now, item_id))
            self._event(conn, now, 'submit', actor=worker, item_id=item_id, submission_id=sid,
                        detail={'kind': normalized['kind'], 'token': token})
            return {'submission_id': sid, 'item_id': item_id, 'kind': normalized['kind'],
                    'reviewer': worker, 'status': 'proposed', 'item_status': status}

    # -- coordinator commands ----------------------------------------------

    def triage_batch(self, document, *, actor, reviewer=None):
        """Close a complete historical batch from one validated offline document.

        Triage records that a batch was read and its citations exist; it is a
        terminal work state, never acceptance or publication.
        """
        require(isinstance(actor, str) and actor.strip(), 'actor must be a non-empty string')
        try:
            normalized = RS.validate_structure(document)
        except RS.ValidationError as exc:
            raise LedgerError(f'invalid decision document: {exc}') from exc
        author = normalized['reviewer'] or reviewer or actor
        stored_digest = digest(document)
        now = self.clock()
        with self._tx() as conn:
            batch = normalized['batch_id']
            items = {row['entry_va']: row for row in conn.execute(
                'SELECT * FROM items WHERE batch_id = ?', (batch,))}
            require(items, f'unknown batch {batch!r}')
            require({item['phase'] for item in items.values()} <= set(HISTORICAL),
                    'only historical batches can be triaged')
            rows = {row['entry_va']: row for row in document['rows']}
            require(set(rows) == set(items), f'{batch}: rows must cover the batch exactly')
            sid = 'tri-' + stored_digest[:20]
            prior = conn.execute('SELECT digest FROM submissions WHERE batch_id = ? AND kind = '
                                 "'triage'", (batch,)).fetchone()
            if prior is not None:
                require(prior['digest'] == stored_digest,
                        f'{batch} was already triaged from a different document')
                return {'batch_id': batch, 'status': 'triaged', 'items': len(items), 'reused': True}
            require(all(item['status'] == 'pending' for item in items.values()),
                    f'{batch}: every item must be pending before offline triage')
            for va, item in items.items():
                self._check_row(item, rows[va])
            conn.execute('INSERT INTO submissions VALUES (?, NULL, ?, ?, ?, ?, ?, ?, ?)',
                         (sid, batch, 'triage', author, stored_digest, canonical(document),
                          'triaged', now))
            conn.execute("UPDATE items SET status = 'triaged', proposal_id = ?, updated_at = ? "
                         'WHERE batch_id = ?', (sid, now, batch))
            self._event(conn, now, 'triage-batch', actor=actor, submission_id=sid,
                        detail={'batch_id': batch, 'items': len(items), 'author': author})
            return {'batch_id': batch, 'status': 'triaged', 'items': len(items), 'reused': False}

    def reconcile(self, *, actor, recheck_disputed=False):
        """Settle every reviewed discovery item by comparing conclusions only.

        ``accepted`` items record the consensus decision in ``items.consensus``.
        ``recheck_disputed`` re-applies the rule to automatic disputes.
        """
        require(isinstance(actor, str) and actor.strip(), 'actor must be a non-empty string')
        now = self.clock()
        settled = {'accepted': [], 'contested': [], 'disputed': []}
        with self._tx() as conn:
            states = ("('reviewed', 'disputed', 'contested')" if recheck_disputed
                      else "('reviewed')")
            for item in conn.execute(f"SELECT * FROM items WHERE status IN {states} "
                                     'AND review_id IS NOT NULL ORDER BY seq').fetchall():
                if item['status'] == 'disputed' and not (item['last_error'] or '').startswith(
                        'decision mismatch'):
                    continue
                docs = {}
                for column in ('proposal_id', 'review_id'):
                    sub = conn.execute('SELECT * FROM submissions WHERE submission_id = ?',
                                       (item[column],)).fetchone()
                    docs[column] = sub
                proposal, review = docs['proposal_id'], docs['review_id']
                require(actor not in (proposal['reviewer'], review['reviewer']),
                        'the reconciling actor must differ from both reviewers')
                first = json.loads(proposal['document'])['rows'][0]
                second = json.loads(review['document'])['rows'][0]
                agreed, differing = consensus(first, second)
                agree = not differing
                # A conflict first goes to a blind third decision.
                status = 'accepted' if agree else 'contested'
                conn.execute('UPDATE items SET status = ?, last_error = ?, consensus = ?, '
                             'updated_at = ? WHERE item_id = ?',
                             (status, None if agree else 'decision mismatch: ' + ','.join(differing),
                              canonical(agreed) if agree else None, now, item['item_id']))
                conn.execute('UPDATE submissions SET verdict = ? WHERE submission_id IN (?, ?)',
                             (status, proposal['submission_id'], review['submission_id']))
                self._event(conn, now, 'reconcile', actor=actor, item_id=item['item_id'],
                            detail={'status': status, 'differing': differing})
                settled[status].append(item['item_id'])
            for item in conn.execute("SELECT * FROM items WHERE status = 'tiebroken' "
                                     'ORDER BY seq').fetchall():
                docs = [conn.execute('SELECT * FROM submissions WHERE submission_id = ?',
                                     (item[column],)).fetchone()
                        for column in ('proposal_id', 'review_id', 'tiebreak_id')]
                require(actor not in {doc['reviewer'] for doc in docs},
                        'the reconciling actor must differ from every reviewer')
                first, second, third = (json.loads(doc['document'])['rows'][0] for doc in docs)
                settled_row, conflicts = None, []
                for earlier in (first, second):
                    agreed, differing = consensus(earlier, third)
                    if not differing:
                        settled_row = agreed
                        break
                    conflicts.extend(differing)
                status = 'accepted' if settled_row else 'disputed'
                error = None if settled_row else 'unresolved after tiebreak: ' + ','.join(
                    sorted(set(conflicts)))
                conn.execute('UPDATE items SET status = ?, last_error = ?, consensus = ?, '
                             'updated_at = ? WHERE item_id = ?',
                             (status, error, canonical(settled_row) if settled_row else None,
                              now, item['item_id']))
                conn.execute('UPDATE submissions SET verdict = ? WHERE submission_id IN (?, ?, ?)',
                             (status, *(doc['submission_id'] for doc in docs)))
                self._event(conn, now, 'reconcile', actor=actor, item_id=item['item_id'],
                            detail={'status': status, 'tiebreak': True})
                settled[status].append(item['item_id'])
        contested = settled.pop('contested', [])
        return {'accepted': len(settled['accepted']), 'contested': len(contested),
                'disputed': len(settled['disputed']),
                'items': dict(settled, contested=contested)}

    def contest_disputes(self, *, actor):
        """Send two-decision disputes (no tiebreak yet) to a blind third decision."""
        now = self.clock()
        with self._tx() as conn:
            rows = conn.execute("SELECT item_id FROM items WHERE status = 'disputed' "
                                "AND tiebreak_id IS NULL AND review_id IS NOT NULL "
                                "AND last_error LIKE 'decision mismatch%'").fetchall()
            for row in rows:
                conn.execute("UPDATE items SET status = 'contested', updated_at = ? "
                             'WHERE item_id = ?', (now, row['item_id']))
                self._event(conn, now, 'contest', actor=actor, item_id=row['item_id'])
            return {'contested': len(rows)}

    def reject(self, submission_id, *, reason, actor):
        """Discard an open submission and send its item back for another attempt."""
        require(isinstance(reason, str) and reason.strip(), 'reason must be a non-empty string')
        now = self.clock()
        with self._tx() as conn:
            sub = conn.execute('SELECT * FROM submissions WHERE submission_id = ?',
                               (submission_id,)).fetchone()
            require(sub is not None and sub['verdict'] == 'proposed',
                    f'submission {submission_id!r} is not open')
            item = self._item(conn, sub['item_id'])
            review = sub['kind'] == 'review'
            expected = 'reviewed' if review else 'submitted'
            require(item['status'] == expected, f'item {item["item_id"]} is not awaiting this decision')
            conn.execute("UPDATE submissions SET verdict = 'rejected' WHERE submission_id = ?",
                         (submission_id,))
            if review:
                conn.execute('UPDATE items SET review_id = NULL WHERE item_id = ?', (item['item_id'],))
            status, attempts = self._retry(conn, item, now, error='rejected: ' + reason,
                                           review='reviewing' if review else 'claimed')
            self._event(conn, now, 'reject', actor=actor, item_id=item['item_id'],
                        submission_id=submission_id, detail={'reason': reason, 'status': status})
            return {'item_id': item['item_id'], 'status': status, 'attempts': attempts}

    def close(self, item_id, *, status, reason, actor):
        """Close an open, unclaimed item as deferred or blocked, with a visible reason."""
        require(status in ('deferred', 'blocked'), 'close status must be deferred or blocked')
        require(isinstance(reason, str) and reason.strip(), 'reason must be a non-empty string')
        now = self.clock()
        with self._tx() as conn:
            item = self._item(conn, item_id)
            require(item['status'] in ('pending', 'submitted', 'reviewed'),
                    f'item {item_id} is {item["status"]}; only unclaimed open items can be closed')
            conn.execute('UPDATE items SET status = ?, last_error = ?, updated_at = ? '
                         'WHERE item_id = ?', (status, reason[:400], now, item_id))
            self._event(conn, now, 'close', actor=actor, item_id=item_id,
                        detail={'status': status, 'reason': reason})
            return {'item_id': item_id, 'status': status}

    # -- reporting ---------------------------------------------------------

    def status(self, *, phase=None):
        now = self.clock()
        with self._tx() as conn:
            settings = self._settings(conn)
            self._reap(conn, now)
            counts = self._phase_counts(conn)
            leases = [dict(row) for row in conn.execute(
                "SELECT item_id, status, claimed_by, token, lease_expires_at FROM items "
                "WHERE status IN ('claimed', 'reviewing', 'tiebreaking') ORDER BY seq")]
            blocked = [dict(row) for row in conn.execute(
                "SELECT item_id, phase, batch_id, attempts, review_attempts, last_error FROM items "
                "WHERE status IN ('blocked', 'disputed') ORDER BY seq LIMIT 200")]
            # contested items are open work for tiebreak workers, not human attention
            phases = [phase] if phase else list(PHASES)
            return {
                'mode': settings['mode'], 'max_active_claims': settings['max_active_claims'],
                'max_attempts': settings['max_attempts'],
                'phases': {name: counts[name] for name in phases},
                # True only when the phase is unbarriered and has work of that kind left.
                'claimable': {name: not self._barrier(conn, name)
                              and counts[name].get('pending', 0) > 0 for name in phases},
                'reviewable': {name: not self._barrier(conn, name)
                               and counts[name].get('submitted', 0) > 0 for name in phases},
                'active_leases': leases, 'needs_attention': blocked,
            }

    def batches(self, *, phase='discovery', status='pending'):
        """List batches with at least one item in the given status, for packet building."""
        with self._tx(write=False) as conn:
            result = {}
            for row in conn.execute('SELECT batch_id, entry_va FROM items WHERE phase = ? '
                                    'ORDER BY seq', (phase,)):
                result.setdefault(row['batch_id'], []).append(row['entry_va'])
            wanted = {row['batch_id'] for row in conn.execute(
                'SELECT DISTINCT batch_id FROM items WHERE phase = ? AND status = ?',
                (phase, status))}
        return {'batches': [{'batch_id': batch, 'entry_vas': vas}
                            for batch, vas in result.items() if batch in wanted]}

    def export_accepted(self, batch_id, output_dir):
        """Write the agreed decisions of one batch as inputs for publish_catalog.py."""
        output_dir = under_local_data(output_dir, 'export directory')
        with self._tx(write=False) as conn:
            settings = self._settings(conn)
            items = conn.execute("SELECT * FROM items WHERE batch_id = ? AND status = 'accepted' "
                                 'ORDER BY seq', (batch_id,)).fetchall()
            require(items, f'{batch_id} has no accepted items')
            docs = {'proposal': [], 'review': []}
            reviewers = {'proposal': set(), 'review': set()}
            for item in items:
                for kind, column in (('proposal', 'proposal_id'), ('review', 'review_id')):
                    sub = conn.execute('SELECT * FROM submissions WHERE submission_id = ?',
                                       (item[column],)).fetchone()
                    row = json.loads(sub['document'])['rows'][0]
                    if item['consensus']:
                        row.update(json.loads(item['consensus']))
                    docs[kind].append(row)
                    reviewers[kind].add(sub['reviewer'])
        output_dir.mkdir(parents=True, exist_ok=True)
        authorization = {
            'schema_version': SCHEMA_VERSION, 'target_id': settings['target_id'],
            'executable_sha256': settings['executable_sha256'], 'image_base': settings['image_base'],
            'inventory_sha256': settings['inventory_sha256'], 'candidates': [],
            'review_batches': [{'batch_id': batch_id, 'entries': [
                {'entry_va': item['entry_va'], 'rva': item['rva']} for item in items]}],
        }
        written = {}
        for name, value in (('authorization', authorization),
                            *((kind, {'schema_version': SCHEMA_VERSION, 'kind': kind,
                                      'batch_id': batch_id, 'rows': rows})
                              for kind, rows in docs.items())):
            path = output_dir / f'{name}.json'
            path.write_text(json.dumps(value, sort_keys=True, indent=2) + '\n', encoding='utf-8')
            written[name] = str(path)
        return {'batch_id': batch_id, 'entries': len(items), 'files': written,
                'reviewers': {kind: sorted(names) for kind, names in reviewers.items()}}

    def backup(self, output_path=None):
        stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
        target = under_local_data(output_path or self.db_path.parent / 'backups' /
                                  f'{self.db_path.stem}-{stamp}.sqlite3', 'backup')
        require(target != self.db_path.resolve(), 'backup must not overwrite the ledger')
        target.parent.mkdir(parents=True, exist_ok=True)
        source = self._connect()
        destination = sqlite3.connect(str(target))
        try:
            source.backup(destination)
        finally:
            destination.close()
            source.close()
        return {'backup': str(target), 'bytes': target.stat().st_size}


def build_parser():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--db', type=Path, default=DEFAULT_DB, help='ledger file under local-data/')
    commands = parser.add_subparsers(dest='command', required=True)

    init = commands.add_parser('init', help='create the ledger from the queue and inventory')
    init.add_argument('--queue', type=Path)
    init.add_argument('--inventory', type=Path, required=True)
    init.add_argument('--max-attempts', type=int, default=3)
    init.add_argument('--max-active-claims', type=int, default=DEFAULT_ACTIVE_CLAIMS)
    init.add_argument('--batch-size', type=int, default=DEFAULT_BATCH_SIZE)
    init.add_argument('--discovery-only', action='store_true',
                      help='isolated pilot ledger; the file name must contain "pilot"')
    init.add_argument('--discovery-vas', help='pilot only: comma-separated entry VAs')

    claim = commands.add_parser('claim', help='claim pending items (or reviews) in one phase')
    claim.add_argument('--worker', required=True)
    claim.add_argument('--phase', required=True, choices=PHASES)
    claim.add_argument('--count', type=int, default=1)
    claim.add_argument('--lease-seconds', type=int, default=DEFAULT_LEASE_SECONDS)
    claim.add_argument('--review', action='store_true',
                       help='claim submitted proposals for an independent second review')
    claim.add_argument('--tiebreak', action='store_true',
                       help='claim contested items for a blind third decision')

    for name, text in (('renew', 'extend a live lease'), ('fail', 'give a claim back')):
        sub = commands.add_parser(name, help=text)
        sub.add_argument('--worker', required=True)
        sub.add_argument('--item-id', required=True)
        sub.add_argument('--token', type=int, required=True)
        if name == 'renew':
            sub.add_argument('--lease-seconds', type=int, default=DEFAULT_LEASE_SECONDS)
        else:
            sub.add_argument('--reason', default='worker_failed')

    submit = commands.add_parser('submit', help='store a proposal or review for a live claim')
    submit.add_argument('--worker', required=True)
    submit.add_argument('--document', type=Path, required=True)
    submit.add_argument('--item-id', required=True)
    submit.add_argument('--token', type=int, required=True)

    triage = commands.add_parser('triage-batch', help='close one historical batch from a review file')
    triage.add_argument('--document', type=Path, required=True)
    triage.add_argument('--actor', required=True)
    triage.add_argument('--reviewer', help='author identity when the document has none')

    reconcile = commands.add_parser('reconcile', help='settle reviewed items as accepted or disputed')
    reconcile.add_argument('--actor', required=True)
    reconcile.add_argument('--recheck-disputed', action='store_true',
                           help='re-apply the consensus rule to automatic disputes')

    contest = commands.add_parser('contest-disputes',
                                  help='send unresolved two-decision disputes to a tiebreak')
    contest.add_argument('--actor', default='coordinator')

    reject = commands.add_parser('reject', help='discard an open submission and retry the item')
    reject.add_argument('--submission', required=True)
    reject.add_argument('--reason', required=True)
    reject.add_argument('--actor', default='coordinator')

    close = commands.add_parser('close', help='close an unclaimed item as deferred or blocked')
    close.add_argument('--item-id', required=True)
    close.add_argument('--status', choices=('deferred', 'blocked'), required=True)
    close.add_argument('--reason', required=True)
    close.add_argument('--actor', default='coordinator')

    cap = commands.add_parser('set-cap', help='change the live-claim cap (1..64)')
    cap.add_argument('--max-active-claims', type=int, required=True)
    cap.add_argument('--actor', default='coordinator')

    release = commands.add_parser('release-worker', help='return the live claims of a stopped worker')
    release.add_argument('--worker', required=True)
    release.add_argument('--actor', default='coordinator')
    release.add_argument('--reason', default='worker_ended')

    status = commands.add_parser('status', help='progress, live leases and items needing attention')
    status.add_argument('--phase', choices=PHASES)

    batches = commands.add_parser('batches', help='list batches for packet building')
    batches.add_argument('--phase', choices=PHASES, default='discovery')
    batches.add_argument('--status', default='pending')
    batches.add_argument('--output', type=Path, help='write the list as JSON under local-data/')

    export = commands.add_parser('export', help='write accepted decisions of one batch')
    export.add_argument('--batch-id', required=True)
    export.add_argument('--output-dir', type=Path, required=True)

    backup = commands.add_parser('backup', help='consistent SQLite snapshot')
    backup.add_argument('--output', type=Path)
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        db = under_local_data(args.db, '--db')
        ledger = Ledger(db)
        if args.command == 'init':
            vas = None
            if args.discovery_vas:
                vas = [RS.normalize_va(token.strip()) for token in args.discovery_vas.split(',')
                       if token.strip()]
            result = ledger.init(args.queue, inventory_path=args.inventory,
                                 max_attempts=args.max_attempts,
                                 max_active_claims=args.max_active_claims,
                                 batch_size=args.batch_size, discovery_only=args.discovery_only,
                                 discovery_vas=vas)
        elif args.command == 'claim':
            result = ledger.claim(args.worker, args.phase, count=args.count,
                                  lease_seconds=args.lease_seconds, review=args.review,
                                  tiebreak=args.tiebreak)
        elif args.command == 'renew':
            result = ledger.renew(args.worker, args.item_id, args.token,
                                  lease_seconds=args.lease_seconds)
        elif args.command == 'fail':
            result = ledger.fail(args.worker, args.item_id, args.token, reason=args.reason)
        elif args.command == 'submit':
            document = load_json(args.document, 'document')[0]
            result = ledger.submit(document, worker=args.worker, item_id=args.item_id,
                                   token=args.token)
        elif args.command == 'triage-batch':
            document = load_json(args.document, 'document')[0]
            result = ledger.triage_batch(document, actor=args.actor, reviewer=args.reviewer)
        elif args.command == 'reconcile':
            result = ledger.reconcile(actor=args.actor, recheck_disputed=args.recheck_disputed)
        elif args.command == 'contest-disputes':
            result = ledger.contest_disputes(actor=args.actor)
        elif args.command == 'reject':
            result = ledger.reject(args.submission, reason=args.reason, actor=args.actor)
        elif args.command == 'close':
            result = ledger.close(args.item_id, status=args.status, reason=args.reason,
                                  actor=args.actor)
        elif args.command == 'set-cap':
            result = ledger.set_cap(args.max_active_claims, actor=args.actor)
        elif args.command == 'release-worker':
            result = ledger.release_worker(args.worker, actor=args.actor, reason=args.reason)
        elif args.command == 'status':
            result = ledger.status(phase=args.phase)
        elif args.command == 'batches':
            result = ledger.batches(phase=args.phase, status=args.status)
            if args.output:
                path = under_local_data(args.output, '--output')
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8')
                result = {'output': str(path), 'batches': len(result['batches'])}
        elif args.command == 'export':
            result = ledger.export_accepted(args.batch_id, args.output_dir)
        else:
            result = ledger.backup(args.output)
    except (LedgerError, sqlite3.Error) as exc:
        print(f'ledger: {exc}', file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True, indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
