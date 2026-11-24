#!/usr/bin/env python3
"""Export cached Ghidra decompilation hypotheses from the private read-only project.

Pilot mode selects the four large combat functions plus the 50 most-cited queue
entries. Full mode selects every inventory function. Canonical C files and the
manifest are deterministic; timing/status sidecars are local run diagnostics.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time

TOOLS = Path(__file__).resolve().parent
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))
import export_inventory as EI  # noqa: E402
import xref_index as XI  # noqa: E402

ROOT = TOOLS.parent
LOCAL = ROOT / 'local-data'
DEFAULT_TARGET = XI.DEFAULT_TARGET
DEFAULT_INVENTORY = XI.DEFAULT_INVENTORY
DEFAULT_EXE = XI.DEFAULT_EXE
DEFAULT_QUEUE = LOCAL / 'queue' / 'queue.json'
DEFAULT_PROJECT_LOCATION = LOCAL / 'ghidra'
DEFAULT_OUTPUT = LOCAL / 'decomp'
BIG_FUNCTIONS = (0x470FC0, 0x4772B0, 0x4693E0, 0x46DE50)
FILE_RE = re.compile(r'^[0-9a-f]{8}\.c$')


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


def select_entries(inventory: dict, queue_path: Path, mode: str) -> list[int]:
    entries = {function['entry_va'] for function in inventory['functions']}
    if mode == 'all':
        return sorted(entries)
    if mode != 'pilot':
        raise ValueError('mode must be pilot or all')
    queue = json.loads(queue_path.read_bytes())
    ranked = sorted(queue['candidates'], key=lambda row: (-len(row['references']), row['entry_va']))
    selected = set(BIG_FUNCTIONS)
    for row in ranked:
        if len(selected) >= 54:
            break
        selected.add(row['entry_va'])
    missing = selected - entries
    if missing:
        raise ValueError('pilot selection contains non-inventory entries: ' + ', '.join(hex(va) for va in sorted(missing)))
    return sorted(selected)


def validate_manifest(manifest: dict, target: dict, inventory: dict, inventory_hash: str,
                      expected_entries: list[int], files_dir: Path) -> dict:
    expected = {
        'schema_version': 1, 'target_id': target['target_id'],
        'executable_sha256': target['executable']['sha256'],
        'image_base': int(target['executable']['image_base'], 16),
        'inventory_sha256': inventory_hash,
        'ghidra_version': target['reference_analysis']['version'],
        'exporter_version': 1, 'function_count': len(expected_entries),
    }
    mismatches = [key for key, value in expected.items() if manifest.get(key) != value]
    if mismatches:
        raise ValueError('decompilation manifest identity mismatch: ' + ', '.join(mismatches))
    rows = manifest.get('functions')
    if not isinstance(rows, list) or [row.get('entry_va') for row in rows] != expected_entries:
        raise ValueError('decompilation manifest function selection mismatch')
    by_entry = {function['entry_va']: function for function in inventory['functions']}
    succeeded = 0
    for row in rows:
        entry = row['entry_va']
        function = by_entry[entry]
        body = ','.join(f'{start}:{end}' for start, end in function['body_ranges'])
        if row.get('body_ranges') != body:
            raise ValueError(f'decompilation body mismatch at {entry:#x}')
        if row.get('status') == 'ok':
            name = row.get('file')
            if not isinstance(name, str) or not FILE_RE.fullmatch(name):
                raise ValueError(f'unsafe decompilation filename at {entry:#x}')
            path = files_dir / name
            if path.resolve().parent != files_dir.resolve():
                raise ValueError('decompilation path escapes output directory')
            if sha256_file(path) != row.get('sha256'):
                raise ValueError(f'decompilation hash mismatch at {entry:#x}')
            header = path.read_text(encoding='utf-8')[:1200]
            for needle in (target['executable']['sha256'], inventory_hash, f'function_entry=0x{entry:08x}'):
                if needle not in header:
                    raise ValueError(f'decompilation header identity mismatch at {entry:#x}')
            succeeded += 1
        elif row.get('status') != 'failed':
            raise ValueError(f'invalid decompilation status at {entry:#x}')
    if manifest.get('decompiled_count') != succeeded:
        raise ValueError('decompiled_count does not match successful files')
    return {'functions': len(rows), 'decompiled': succeeded, 'failed': len(rows) - succeeded}


def publish_files(stage: Path, final: Path) -> None:
    final.parent.mkdir(parents=True, exist_ok=True)
    backup = final.with_name(final.name + '.previous')
    if backup.exists():
        if backup.resolve().parent != final.parent.resolve():
            raise ValueError('unsafe decompilation backup path')
        shutil.rmtree(backup)
    if final.exists():
        os.replace(final, backup)
    os.replace(stage, final)
    if backup.exists():
        if backup.resolve().parent != final.parent.resolve():
            raise ValueError('unsafe decompilation cleanup path')
        shutil.rmtree(backup)


def run(args) -> dict:
    target = EI.read_target(args.target)
    inventory = json.loads(args.inventory.read_bytes())
    exe = args.exe.resolve()
    actual_sha = EI.sha256_file(exe)
    if actual_sha != target['executable']['sha256'] or exe.stat().st_size != target['executable']['size_bytes']:
        raise ValueError('executable does not match the pinned target')
    inventory_hash = sha256_file(args.inventory)
    EI.validate_inventory(inventory, target, actual_sha)
    XI.validate_inventory_counts(inventory, target)
    queue = json.loads(args.queue.read_bytes())
    if queue.get('inventory_sha256') != inventory_hash or queue.get('executable_sha256') != actual_sha:
        raise ValueError('queue does not match the inventory/target')
    ghidra_dir, ghidra_version, analyze = EI.find_ghidra(target['reference_analysis']['version'])
    jdk_dir, jdk_version, _java = EI.find_jdk()
    project_location = args.project_location.resolve()
    project_name = args.project_name or target['target_id'].replace('-', '_')
    EI.validate_project_name(project_name, '--project-name')
    if not (project_location / f'{project_name}.gpr').is_file():
        raise ValueError(f'Ghidra project not found: {project_location / (project_name + ".gpr")}')
    identity_path = project_location / 'project_identity.json'
    identity = json.loads(identity_path.read_bytes())
    for key, expected in {
        'target_id': target['target_id'], 'executable_sha256': actual_sha,
        'image_base': int(target['executable']['image_base'], 16),
        'language_id': 'x86:LE:32:default', 'compiler_spec_id': 'windows',
        'ghidra_version': ghidra_version, 'jdk_version': jdk_version,
    }.items():
        if identity.get(key) != expected:
            raise ValueError(f'Ghidra project identity mismatch: {key}')
    output = args.output.resolve()
    if output != (LOCAL / 'decomp').resolve():
        raise ValueError(f'--output must be {LOCAL / "decomp"}')
    if not (TOOLS / 'ghidra' / 'ExportDecompilation.java').is_file():
        raise ValueError('ExportDecompilation.java is missing')
    entries = select_entries(inventory, args.queue, args.mode)
    by_entry = {function['entry_va']: function for function in inventory['functions']}
    stage = output / '.stage'
    if stage.exists():
        shutil.rmtree(stage)
    files_stage = stage / 'files'
    files_stage.mkdir(parents=True)
    list_path = stage / 'functions.tsv'
    lines = []
    for entry in entries:
        function = by_entry[entry]
        body = ','.join(f'{start}:{end}' for start, end in function['body_ranges'])
        lines.append(f'{entry:08x}\t{function["name"]}\t{body}\n')
    list_path.write_text(''.join(lines), encoding='utf-8')
    staged_manifest = files_stage / 'manifest.json'
    staged_status = stage / 'status.json'
    staged_data = stage / 'data_items.json'
    script_args = [str(files_stage), str(staged_status), actual_sha, target['target_id'],
                   str(int(target['executable']['image_base'], 16)), inventory_hash,
                   ghidra_version, str(list_path), '1', str(staged_data)]
    command = [str(analyze), str(project_location), project_name, '-process', exe.name,
               '-noanalysis', '-readOnly', '-max-cpu', '4', '-scriptPath', str(TOOLS / 'ghidra'),
               '-postScript', 'ExportDecompilation.java', *script_args]
    env = os.environ.copy()
    env.update(JAVA_HOME=str(jdk_dir), LC_ALL='C', LANG='C')
    print(f'[decomp] mode={args.mode} functions={len(entries)} ghidra={ghidra_version} '
          f'project={project_location / (project_name + ".gpr")}', flush=True)
    started = time.perf_counter()
    try:
        completed = subprocess.run(command, cwd=ROOT, env=env, capture_output=True,
                                   text=True, errors='replace', timeout=args.timeout, check=False)
        log = completed.stdout + '\n' + completed.stderr
        returncode = completed.returncode
    except subprocess.TimeoutExpired as exc:
        stdout = exc.stdout.decode('utf-8', 'replace') if isinstance(exc.stdout, bytes) else (exc.stdout or '')
        stderr = exc.stderr.decode('utf-8', 'replace') if isinstance(exc.stderr, bytes) else (exc.stderr or '')
        log = stdout + '\n' + stderr + '\n[driver] timeout\n'
        returncode = 124
    (output / 'headless.log').write_text(log, encoding='utf-8')
    if returncode != 0:
        tail = '\n'.join(log.strip().splitlines()[-30:])
        raise ValueError(f'analyzeHeadless exited with {returncode}\n{tail}')
    status = json.loads(staged_status.read_bytes())
    if not status.get('ok'):
        raise ValueError('Ghidra decompilation export failed: ' + '; '.join(status.get('errors', [])))
    manifest = json.loads(staged_manifest.read_bytes())
    counts = validate_manifest(manifest, target, inventory, inventory_hash, entries, files_stage)
    data_items, data_hash = XI.load_data_items(staged_data, target, inventory_hash)
    if len(data_items) != manifest.get('data_item_count'):
        raise ValueError('data-item count mismatch')
    elapsed = time.perf_counter() - started
    os.replace(staged_manifest, stage / 'manifest.json')
    publish_files(files_stage, output / 'files')
    os.replace(stage / 'manifest.json', output / 'manifest.json')
    os.replace(staged_status, output / 'status.json')
    data_final = LOCAL / 'xref' / 'data_items.json'
    data_final.parent.mkdir(parents=True, exist_ok=True)
    os.replace(staged_data, data_final)
    shutil.rmtree(stage)
    total_bytes = sum(path.stat().st_size for path in (output / 'files').iterdir() if path.is_file())
    return {'mode': args.mode, **counts, 'elapsed_seconds': round(elapsed, 3),
            'total_ms': status['total_ms'], 'min_function_ms': status['min_function_ms'],
            'max_function_ms': status['max_function_ms'], 'bytes': total_bytes,
            'data_items': len(data_items), 'data_items_sha256': data_hash,
            'manifest_sha256': sha256_file(output / 'manifest.json')}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--mode', choices=['pilot', 'all'], default='pilot')
    parser.add_argument('--exe', type=Path, default=DEFAULT_EXE)
    parser.add_argument('--target', type=Path, default=DEFAULT_TARGET)
    parser.add_argument('--inventory', type=Path, default=DEFAULT_INVENTORY)
    parser.add_argument('--queue', type=Path, default=DEFAULT_QUEUE)
    parser.add_argument('--project-location', type=Path, default=DEFAULT_PROJECT_LOCATION)
    parser.add_argument('--project-name', default=None)
    parser.add_argument('--output', type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument('--timeout', type=int, default=5400, help='overall headless timeout in seconds')
    args = parser.parse_args(argv)
    if args.timeout <= 0:
        parser.error('--timeout must be positive')
    try:
        print(json.dumps(run(args), indent=2, sort_keys=True))
        return 0
    except (OSError, ValueError, KeyError, json.JSONDecodeError, subprocess.SubprocessError) as exc:
        print(f'export_decompilation: {exc}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
