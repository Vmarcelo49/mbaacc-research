#!/usr/bin/env python3
"""Mechanical dispatcher for the discovery loop (see docs/LOOP.md).

The coordinator agent makes no planning decisions. It runs ``tick``, starts
exactly the workers the tick lists (verbatim prompts), and runs ``done`` for
every worker that finishes. All state is in the ledger and in a small JSON
file under ``local-data/coordinator/``; a new session continues where the
previous one stopped.

    python3 tools/coordinate.py restart
    python3 tools/coordinate.py tick
    python3 tools/coordinate.py done --worker w0007-p
    python3 tools/coordinate.py show
"""

import argparse
import json
import math
from pathlib import Path
import sys
import time

TOOLS = Path(__file__).resolve().parent
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))
import ledger as L  # noqa: E402

ROOT = TOOLS.parent
DEFAULT_DB = L.LOCAL_DATA / 'ledger' / 'main.sqlite3'
DEFAULT_STATE = L.LOCAL_DATA / 'coordinator' / 'state.json'
DEFAULT_EXE = Path('/home/marcelo/Projects/mbaacc-remake/MBAACC/MBAA.exe')
COORDINATOR_ID = 'coordinator'
MAX_OPERATIONAL_WORKERS = 10
DEFAULTS = {
    'max_workers': 10,          # conservative default after rate limiting
    'items_per_worker': 6,      # each worker stops after this many items
    'lease_seconds': 3600,
    'idle_minutes': 90,         # no ledger activity for this long: worker presumed gone
    'backup_hours': 6,
    'alarm_window': 200,        # last N reconciled discovery items
    'alarm_dispute_rate': 0.5,  # pause when disputes exceed this share of the window
    'alarm_blocked': 50,        # pause when this many items are blocked
}

PROMPT = """You are a reverse-engineering research worker in {root} (MBAACC game \
executable function cataloging). Read docs/WORKER_PROTOCOL.md first and follow it exactly \
in the {role_upper} role.

DB={db}
EXE={exe} (read-only)
W={worker}
Claim command: python3 tools/ledger.py --db {db} claim --worker {worker} --phase discovery \
--count 1 --lease-seconds {lease}{review_flag}
Stop after {limit} items, or as soon as a claim returns an empty claims list.
{independence}Use only the binary as evidence. Do not modify tools or files outside \
local-data/work/{worker}/; touch the DB only through ledger.py commands. Use LC_ALL=C.
Write any tool or protocol problem you hit to local-data/work/{worker}/notes.md.

Your final answer must be exactly one line: DONE {worker} <number of items submitted>"""

INDEPENDENCE = ("Independence is mandatory: do not read other workers' directories under "
                "local-data/work/, do not query any SQLite file directly, do not read "
                "local-data/reviews/ or local-data/pilot/.\n")


class CoordinatorError(Exception):
    pass


def load_state(path):
    if not path.exists():
        return {'schema_version': 1, 'next_id': 1, 'active': {}, 'finished': 0,
                'last_backup': 0, 'settings': dict(DEFAULTS)}
    state = json.loads(path.read_text(encoding='utf-8'))
    state['settings'] = {**DEFAULTS, **state.get('settings', {})}
    return state


def save_state(path, state):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + '.tmp')
    temporary.write_text(json.dumps(state, indent=2, sort_keys=True) + '\n', encoding='utf-8')
    temporary.replace(path)


class Coordinator:
    def __init__(self, db=DEFAULT_DB, state_path=DEFAULT_STATE, exe=DEFAULT_EXE, *,
                 clock=time.time, ledger=None):
        self.db = L.under_local_data(db, '--db')
        self.state_path = L.under_local_data(state_path, '--state')
        self.exe = Path(exe)
        self.clock = clock
        self.ledger = ledger or L.Ledger(self.db, clock=clock)

    def _counts(self):
        with self.ledger._tx(write=False) as conn:
            rows = dict(conn.execute("SELECT status, COUNT(*) FROM items WHERE phase = 'discovery' "
                                     'GROUP BY status').fetchall())
            live = {row[0]: row[1] for row in conn.execute(
                "SELECT claimed_by, COUNT(*) FROM items WHERE status IN ('claimed', 'reviewing', "
                "'tiebreaking') "
                'GROUP BY claimed_by')}
            window = DEFAULTS['alarm_window']
            recent = [row[0] for row in conn.execute(
                "SELECT status FROM items WHERE phase = 'discovery' AND status IN "
                "('accepted', 'disputed') ORDER BY updated_at DESC LIMIT ?", (window,))]
        return rows, live, recent

    def _last_activity(self, worker):
        with self.ledger._tx(write=False) as conn:
            row = conn.execute('SELECT MAX(ts) FROM events WHERE actor = ?', (worker,)).fetchone()
        return row[0]

    def _prompt(self, worker, role, settings):
        blind = role in ('review', 'tiebreak')
        return PROMPT.format(
            root=ROOT, role_upper=role.upper(), db=self.db.relative_to(ROOT), exe=self.exe,
            worker=worker, lease=settings['lease_seconds'],
            review_flag={'review': ' --review', 'tiebreak': ' --tiebreak'}.get(role, ''),
            limit=settings['items_per_worker'], independence=INDEPENDENCE if blind else '')

    def tick(self):
        """Reconcile, check alarms, retire idle workers and list workers to start."""
        state = load_state(self.state_path)
        settings = state['settings']
        now = self.clock()
        reconciled = self.ledger.reconcile(actor=COORDINATOR_ID)
        retired = []
        for worker, info in sorted(state['active'].items()):
            last = max(info['started'], self._last_activity(worker) or 0)
            if now - last > settings['idle_minutes'] * 60:
                self.ledger.release_worker(worker, actor=COORDINATOR_ID, reason='worker_idle')
                del state['active'][worker]
                retired.append(worker)
        counts, live, recent = self._counts()
        pending = counts.get('pending', 0)
        awaiting_review = counts.get('submitted', 0)
        blocked = counts.get('blocked', 0)
        disputes = recent.count('disputed')
        report = {
            'reconciled_now': {k: reconciled[k] for k in ('accepted', 'contested', 'disputed')},
            'discovery': counts, 'active_workers': sorted(state['active']),
            'retired_idle': retired, 'start': [],
        }
        backup_due = now - state.get('last_backup', 0) > settings['backup_hours'] * 3600
        if backup_due:
            report['backup'] = self.ledger.backup()['backup']
            state['last_backup'] = now

        alarm = None
        if blocked >= settings['alarm_blocked']:
            alarm = f'{blocked} items are blocked'
        elif len(recent) >= 40 and disputes / len(recent) > settings['alarm_dispute_rate']:
            alarm = f'{disputes} of the last {len(recent)} reconciled items are disputed'
        contested = counts.get('contested', 0)
        open_work = sum(counts.get(status, 0) for status in L.OPEN)
        if alarm:
            report['action'] = 'PAUSE'
            report['reason'] = alarm + '; do not start workers, report this to the user'
        elif open_work == 0 and not state['active']:
            report['action'] = 'FINISHED'
            report['reason'] = 'no discovery work is left'
        else:
            free = settings['max_workers'] - len(state['active'])
            per = settings['items_per_worker']
            active_roles = [info['role'] for info in state['active'].values()]
            want = {
                'tiebreak': max(0, math.ceil(contested / per) - active_roles.count('tiebreak')),
                'review': max(0, math.ceil(awaiting_review / per) - active_roles.count('review')),
                'proposal': max(0, math.ceil(pending / per) - active_roles.count('proposal')),
            }
            # Settle work already paid for first: tiebreaks, then reviews, then proposals.
            plan = []
            for role in ('tiebreak', 'review', 'proposal'):
                number = min(free, want[role])
                free -= number
                plan.append((role, number))
            suffix = {'tiebreak': 't', 'review': 'v', 'proposal': 'p'}
            for role, number in plan:
                for _ in range(number):
                    worker = f"w{state['next_id']:04d}-{suffix[role]}"
                    state['next_id'] += 1
                    state['active'][worker] = {'role': role, 'started': now}
                    report['start'].append({'name': worker, 'role': role,
                                            'prompt': self._prompt(worker, role, settings)})
            report['action'] = 'START' if report['start'] else 'WAIT'
            report['reason'] = (f"start all {len(report['start'])} listed workers in ONE message "
                                '(parallel subagent calls), then wait for completions'
                                if report['start'] else
                                'all slots busy or no startable work; wait for a worker to finish')
        save_state(self.state_path, state)
        return report

    def done(self, worker):
        """Record a finished worker and return any claims it left behind."""
        state = load_state(self.state_path)
        info = state['active'].pop(worker, None)
        released = self.ledger.release_worker(worker, actor=COORDINATOR_ID,
                                              reason='worker_ended')['released']
        with self.ledger._tx(write=False) as conn:
            submitted = conn.execute("SELECT COUNT(*) FROM submissions WHERE reviewer = ? AND "
                                     "kind IN ('proposal', 'review', 'tiebreak')",
                                     (worker,)).fetchone()[0]
        state['finished'] += 1
        save_state(self.state_path, state)
        return {'worker': worker, 'known': info is not None, 'submitted': submitted,
                'released_claims': len(released), 'next': 'run tick'}

    def restart(self):
        """Start of a new coordinator session: earlier workers are gone, free their claims."""
        state = load_state(self.state_path)
        released = {}
        for worker in sorted(state['active']):
            result = self.ledger.release_worker(worker, actor=COORDINATOR_ID,
                                                reason='coordinator_restart')
            released[worker] = len(result['released'])
        state['active'] = {}
        save_state(self.state_path, state)
        return {'forgotten_workers': sorted(released), 'released_claims': sum(released.values()),
                'next': 'run tick'}

    def progress(self):
        """Human answer to "are we done, are we moving?" (read-only)."""
        state = load_state(self.state_path)
        now = self.clock()
        with self.ledger._tx(write=False) as conn:
            counts = dict(conn.execute("SELECT status, COUNT(*) FROM items WHERE phase = "
                                       "'discovery' GROUP BY status").fetchall())
            last_event = conn.execute("SELECT MAX(ts) FROM events WHERE action IN "
                                      "('claim', 'review-claim', 'submit', 'renew')").fetchone()[0]

            def closed_since(seconds):
                return conn.execute(
                    "SELECT COUNT(*) FROM events WHERE action = 'reconcile' AND ts >= ?",
                    (now - seconds,)).fetchone()[0]
            submits = {window: conn.execute(
                "SELECT COUNT(*) FROM events WHERE action = 'submit' AND ts >= ?",
                (now - seconds,)).fetchone()[0] for window, seconds in (('1h', 3600), ('24h', 86400))}
            settled = {window: closed_since(seconds)
                       for window, seconds in (('1h', 3600), ('24h', 86400))}
            accepted = [dict(row) for row in conn.execute(
                "SELECT i.consensus, s.document FROM items i JOIN submissions s "
                "ON s.submission_id = i.proposal_id WHERE i.status = 'accepted'")]
        total = sum(counts.values())
        closed = sum(counts.get(status, 0) for status in L.CLOSED)
        open_items = total - closed
        rows = [json.loads(item['consensus']) if item['consensus']
                else json.loads(item['document'])['rows'][0] for item in accepted]
        named = sum(1 for row in rows if row['name'])
        categorized = sum(1 for row in rows if row['category'] not in (None, 'unknown'))
        idle_minutes = None if last_event is None else round((now - last_event) / 60, 1)
        rate = max(settled['1h'], settled['24h'] / 24)  # items per hour
        if open_items == 0:
            verdict = 'FINISHED'
        elif last_event is None:
            verdict = 'NOT_STARTED'
        elif idle_minutes > state['settings']['idle_minutes']:
            verdict = 'STALLED'
        else:
            verdict = 'RUNNING'
        return {
            'verdict': verdict,
            'closed': f'{closed}/{total} ({100 * closed / total:.1f}%)' if total else '0/0',
            'open': open_items,
            'by_status': counts,
            'accepted': counts.get('accepted', 0),
            'accepted_with_category': categorized,
            'accepted_with_name': named,
            'disputed': counts.get('disputed', 0),
            'blocked': counts.get('blocked', 0),
            'settled_last': settled,
            'submissions_last': submits,
            'minutes_since_worker_activity': idle_minutes,
            'eta_hours': round(open_items / rate, 1) if rate else None,
            'active_workers': len(state['active']),
        }

    def show(self):
        state = load_state(self.state_path)
        counts, live, recent = self._counts()
        return {'settings': state['settings'], 'active': state['active'],
                'finished_workers': state['finished'], 'discovery': counts, 'live_claims': live,
                'recent_dispute_rate': (round(recent.count('disputed') / len(recent), 3)
                                        if recent else None)}

    def configure(self, **values):
        state = load_state(self.state_path)
        for key, value in values.items():
            if value is None:
                continue
            if key == 'max_workers' and not 1 <= value <= MAX_OPERATIONAL_WORKERS:
                raise CoordinatorError(f'max_workers must be 1..{MAX_OPERATIONAL_WORKERS} for this deployment')
            if key == 'items_per_worker' and not 1 <= value <= 50:
                raise CoordinatorError('items_per_worker must be 1..50')
            state['settings'][key] = value
        # One claim per worker at a time; the ledger cap follows the worker cap.
        self.ledger.set_cap(state['settings']['max_workers'], actor=COORDINATOR_ID)
        save_state(self.state_path, state)
        return state['settings']


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--db', type=Path, default=DEFAULT_DB)
    parser.add_argument('--state', type=Path, default=DEFAULT_STATE)
    parser.add_argument('--exe', type=Path, default=DEFAULT_EXE)
    commands = parser.add_subparsers(dest='command', required=True)
    commands.add_parser('tick', help='reconcile and list the workers to start now')
    done = commands.add_parser('done', help='record one finished worker')
    done.add_argument('--worker', required=True)
    commands.add_parser('show', help='settings, active workers and progress')
    commands.add_parser('progress', help='verdict: NOT_STARTED, RUNNING, STALLED or FINISHED')
    commands.add_parser('restart', help='first command of every new coordinator session')
    config = commands.add_parser('configure', help='operator settings (humans only)')
    config.add_argument('--max-workers', type=int)
    config.add_argument('--items-per-worker', type=int)
    config.add_argument('--idle-minutes', type=int)
    args = parser.parse_args(argv)
    try:
        if not args.exe.is_file():
            raise CoordinatorError(f'executable not found: {args.exe}')
        coordinator = Coordinator(args.db, args.state, args.exe)
        if args.command == 'tick':
            result = coordinator.tick()
        elif args.command == 'done':
            result = coordinator.done(args.worker)
        elif args.command == 'progress':
            result = coordinator.progress()
        elif args.command == 'restart':
            result = coordinator.restart()
        elif args.command == 'show':
            result = coordinator.show()
        else:
            result = coordinator.configure(max_workers=args.max_workers,
                                           items_per_worker=args.items_per_worker,
                                           idle_minutes=args.idle_minutes)
    except (CoordinatorError, L.LedgerError, OSError, ValueError) as exc:
        print(f'coordinate: {exc}', file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
