"""Black-box tests for tools/export_inventory.py.

Everything except the final artifacts is synthetic: a temporary executable and
target manifest, plus a fake Ghidra/JDK toolchain whose analyzeHeadless
stand-in writes staged status/inventory files from the script arguments it
receives. Final outputs use uniquely named files inside the repository's real
local-data/ (the exporter enforces that root) and are removed on teardown. No
real user path, Ghidra installation, JDK, or game binary is required.
"""

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
import uuid


REPO_ROOT = Path(__file__).resolve().parents[1]
LOCAL_DATA = (REPO_ROOT / 'local-data').resolve()
SCRIPT = REPO_ROOT / 'tools' / 'export_inventory.py'
BASE = 0x400000
TARGET_ID = 'test-target'
PROJECT_NAME = 'test_target'
PAYLOAD = b'SYNTHETIC-MBAA-EXE-PAYLOAD'


# Stand-in for analyzeHeadless. It records every invocation, touches a launch
# sentinel, and writes the staged files the Python driver expects. Its behavior
# is selected with FAKE_HEADLESS_BEHAVIOR so failure paths stay deterministic.
FAKE_HEADLESS = '''#!/usr/bin/env python3
# Synthetic analyzeHeadless used only by tests.
import json
import os
import sys

args = sys.argv[1:]

calls = os.environ.get("FAKE_HEADLESS_CALLS")
if calls:
    with open(calls, "a", encoding="utf-8") as handle:
        handle.write(json.dumps(args) + "\\n")

sentinel = os.environ.get("FAKE_HEADLESS_SENTINEL")
if sentinel:
    with open(sentinel, "a", encoding="utf-8"):
        pass

if "-postScript" not in args:
    sys.stderr.write("fake-headless: missing -postScript\\n")
    sys.exit(9)
pos = args.index("-postScript")
script_args = args[pos + 2:pos + 10]
if len(script_args) != 8:
    sys.stderr.write("fake-headless: expected 8 script arguments\\n")
    sys.exit(9)
out_path, status_path, sha, target_id, base_s, counts_s, mode, version = script_args
base = int(base_s)
behavior = os.environ.get("FAKE_HEADLESS_BEHAVIOR", "ok")

# Real Ghidra creates the project file on import; mirror that so reuse can be
# exercised by a second run.
if "-import" in args:
    gpr = os.path.join(args[0], args[1] + ".gpr")
    with open(gpr, "w", encoding="utf-8") as handle:
        handle.write("fake ghidra project\\n")


def dump(path, obj):
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(obj, handle, sort_keys=True)
        handle.write("\\n")


def make_status(ok, timed_out=False, errors=None):
    return {"ok": ok, "status_version": 1, "analysis_timed_out": timed_out,
            "errors": errors or []}


entry = base + 0x1000
inventory = {
    "schema_version": 1,
    "target_id": target_id,
    "executable_sha256": sha,
    "image_base": base,
    "functions": [{
        "entry_va": entry,
        "rva": 0x1000,
        "name": "FUN_%08x" % entry,
        "is_thunk": False,
        "section": ".text",
        "body_ranges": [[entry, entry + 0x10]],
        "calls": [],
        "thunk_targets": [],
    }],
    "external_functions": [],
    "counts": {
        "internal_functions": 1,
        "internal_functions_in_text": 1,
        "internal_thunks": 0,
        "external_functions": 0,
        "total_functions": 1,
    },
    "tool": {"name": "Ghidra", "version": "12.2"},
}

if behavior == "ok":
    dump(out_path, inventory)
    dump(status_path, make_status(True))
elif behavior == "fail_status":
    dump(status_path, make_status(False, errors=["synthetic export failure"]))
elif behavior == "no_status":
    dump(out_path, inventory)
elif behavior == "timeout":
    dump(status_path, make_status(True, timed_out=True))
elif behavior == "status_ok_no_output":
    dump(status_path, make_status(True))
elif behavior == "bad_inventory":
    inventory["counts"]["internal_functions"] = 2
    dump(out_path, inventory)
    dump(status_path, make_status(True))
elif behavior == "rc_nonzero_ok_status":
    # A lying status sidecar must not override a nonzero headless exit.
    dump(out_path, inventory)
    dump(status_path, make_status(True))
    sys.stderr.write("fake-headless: synthetic nonzero exit\\n")
    sys.exit(1)
else:
    sys.stderr.write("fake-headless: unknown behavior " + behavior + "\\n")
    sys.exit(9)

print("FAKE_HEADLESS_OK mode=" + mode)
'''


FAKE_JAVA = '#!/bin/sh\necho \'openjdk version "21.0.1" 2023-10-17\' >&2\n'


class ExportInventoryCLITest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix='mbaacc-export-test-')
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

        # Synthetic read-only inputs live outside the repository.
        self.inputs = self.root / 'inputs'
        self.inputs.mkdir()
        self.exe = self.inputs / 'MBAA.exe'
        self.exe.write_bytes(PAYLOAD)
        self.sha = hashlib.sha256(PAYLOAD).hexdigest()
        self.target = self.inputs / 'target.json'
        self.write_target()

        # The exporter confines writable artifacts to local-data/. Use unique
        # names so these tests never collide with a real export or each other.
        LOCAL_DATA.mkdir(parents=True, exist_ok=True)
        self.token = uuid.uuid4().hex[:12]
        self.output = LOCAL_DATA / f'inventory_test_{self.token}.json'
        self.status = self.output.with_name(self.output.stem + '.status.json')
        self.project = LOCAL_DATA / f'ghidra_test_{self.token}'
        self.external = LOCAL_DATA / f'external_test_{self.token}'
        self.alias_target = LOCAL_DATA / f'inventory_aliaspin_{self.token}.json'
        self.alias_exe = LOCAL_DATA / f'inventory_aliasexe_{self.token}.json'
        self.addCleanup(self.cleanup_artifacts)

        self.env = self.make_toolchain()

    # ------------------------------------------------------------------
    # Fixture helpers
    # ------------------------------------------------------------------

    def cleanup_artifacts(self):
        for path in (self.output, self.status, self.alias_target, self.alias_exe):
            if path.parent == LOCAL_DATA and path.is_file():
                path.unlink()
        for directory in (self.project, self.external):
            if directory.parent == LOCAL_DATA and directory.is_dir():
                shutil.rmtree(directory, ignore_errors=True)

    def write_target(self, *, sha=None, size=None, schema_version=1, version='12.2',
                     path=None):
        data = {
            'schema_version': schema_version,
            'target_id': TARGET_ID,
            'executable': {
                'filename': 'MBAA.exe',
                'build_label': 'synthetic build',
                'sha256': self.sha if sha is None else sha,
                'size_bytes': len(PAYLOAD) if size is None else size,
                'format': 'PE32',
                'architecture': 'i386',
                'image_base': '0x00400000',
                'entry_va': '0x00401000',
            },
            'reference_analysis': {
                'tool': 'Ghidra',
                'version': version,
                'language_id': 'x86:LE:32:default',
                'counts': {
                    'internal_functions': 1,
                    'internal_thunks': 0,
                    'external_functions': 0,
                    'total_functions': 1,
                },
            },
        }
        (path or self.target).write_text(
            json.dumps(data, indent=2) + '\n', encoding='utf-8')

    def make_toolchain(self):
        ghidra = self.root / 'fake-ghidra'
        (ghidra / 'Ghidra').mkdir(parents=True)
        (ghidra / 'support').mkdir(parents=True)
        (ghidra / 'Ghidra' / 'application.properties').write_text(
            'application.version=12.2\n', encoding='utf-8')
        launcher = ghidra / 'support' / 'analyzeHeadless'
        launcher.write_text(FAKE_HEADLESS, encoding='utf-8')
        launcher.chmod(0o755)

        jdk = self.root / 'fake-jdk'
        (jdk / 'bin').mkdir(parents=True)
        java = jdk / 'bin' / 'java'
        java.write_text(FAKE_JAVA, encoding='utf-8')
        java.chmod(0o755)

        env = os.environ.copy()
        env.update({
            'GHIDRA_HOME': str(ghidra),
            'JAVA_HOME': str(jdk),
            'LC_ALL': 'C',
            'LANG': 'C',
            'FAKE_HEADLESS_SENTINEL': str(self.root / 'headless-launched.sentinel'),
            'FAKE_HEADLESS_CALLS': str(self.root / 'headless-calls.jsonl'),
            'FAKE_HEADLESS_BEHAVIOR': 'ok',
        })
        return env

    def env_with(self, behavior):
        env = self.env.copy()
        env['FAKE_HEADLESS_BEHAVIOR'] = behavior
        return env

    def invoke(self, *, exe=None, target=None, output=None, project=None,
               extra=(), env=None):
        cmd = [
            sys.executable, str(SCRIPT),
            '--exe', str(exe or self.exe),
            '--target', str(target or self.target),
            '--output', str(output or self.output),
            '--project-location', str(project or self.project),
        ]
        cmd.extend(extra)
        return subprocess.run(
            cmd, cwd=str(REPO_ROOT), env=env or self.env,
            capture_output=True, text=True, timeout=60, check=False,
        )

    def calls(self):
        path = Path(self.env['FAKE_HEADLESS_CALLS'])
        if not path.is_file():
            return []
        return [json.loads(line) for line in path.read_text(encoding='utf-8').splitlines()
                if line.strip()]

    @staticmethod
    def script_args(call):
        pos = call.index('-postScript')
        return call[pos + 2:pos + 10]

    @property
    def sentinel(self):
        return Path(self.env['FAKE_HEADLESS_SENTINEL'])

    @property
    def stage(self):
        return self.project / 'stage'

    @property
    def staged_output(self):
        return self.stage / self.output.name

    @property
    def staged_status(self):
        return self.stage / self.status.name

    # ------------------------------------------------------------------
    # Preflight: identity checks must happen before any headless launch
    # ------------------------------------------------------------------

    def test_wrong_executable_sha_fails_before_launching_headless(self):
        self.exe.write_bytes(b'a completely different executable')
        self.write_target(sha='f' * 64, size=self.exe.stat().st_size)

        result = self.invoke()

        self.assertEqual(2, result.returncode, result.stdout + result.stderr)
        self.assertIn('wrong executable SHA-256', result.stderr)
        self.assertFalse(self.output.exists())
        self.assertFalse(self.sentinel.exists())
        self.assertEqual([], self.calls())

    def test_wrong_executable_size_fails_before_launching_headless(self):
        self.write_target(size=self.exe.stat().st_size + 1)

        result = self.invoke()

        self.assertEqual(2, result.returncode, result.stdout + result.stderr)
        self.assertIn('unexpected executable size', result.stderr)
        self.assertFalse(self.sentinel.exists())
        self.assertEqual([], self.calls())

    def test_missing_executable_fails_in_preflight(self):
        result = self.invoke(exe=self.root / 'missing.exe')

        self.assertEqual(2, result.returncode, result.stdout + result.stderr)
        self.assertIn('executable not found', result.stderr)
        self.assertFalse(self.sentinel.exists())

    def test_unsupported_target_schema_fails_in_preflight(self):
        self.write_target(schema_version=99)

        result = self.invoke()

        self.assertEqual(2, result.returncode, result.stdout + result.stderr)
        self.assertIn('schema_version', result.stderr)
        self.assertFalse(self.sentinel.exists())

    def test_nonpositive_analysis_timeout_fails_before_launch(self):
        result = self.invoke(extra=['--analysis-timeout', '0'])

        self.assertEqual(2, result.returncode, result.stdout + result.stderr)
        self.assertIn('must be positive', result.stderr)
        self.assertFalse(self.sentinel.exists())

    def test_existing_project_identity_mismatch_refuses_reuse(self):
        self.project.mkdir(parents=True)
        (self.project / (PROJECT_NAME + '.gpr')).write_text('fake\n', encoding='utf-8')
        (self.project / 'project_identity.json').write_text(
            json.dumps({'executable_sha256': 'b' * 64}) + '\n', encoding='utf-8')

        result = self.invoke()

        self.assertEqual(2, result.returncode, result.stdout + result.stderr)
        self.assertIn('identity mismatch', result.stderr)
        self.assertIn('refusing read-only reuse', result.stderr)
        self.assertFalse(self.sentinel.exists())
        self.assertEqual([], self.calls())

    # ------------------------------------------------------------------
    # Path containment: invalid destinations are rejected before launch
    # ------------------------------------------------------------------

    def test_output_outside_local_data_is_rejected(self):
        outside = self.root / 'inventory.json'

        result = self.invoke(output=outside)

        self.assertEqual(2, result.returncode, result.stdout + result.stderr)
        self.assertIn('--output must be a direct child of ' + str(LOCAL_DATA), result.stderr)
        self.assertIn(str(outside), result.stderr)
        self.assertFalse(outside.exists())
        self.assertFalse(self.sentinel.exists())
        self.assertEqual([], self.calls())

    def test_output_nested_below_local_data_is_rejected(self):
        nested = LOCAL_DATA / f'nested_{self.token}' / 'inventory.json'
        self.addCleanup(lambda: shutil.rmtree(nested.parent, ignore_errors=True)
                        if nested.parent.parent == LOCAL_DATA else None)

        result = self.invoke(output=nested)

        self.assertEqual(2, result.returncode, result.stdout + result.stderr)
        self.assertIn('--output must be a direct child of ' + str(LOCAL_DATA), result.stderr)
        self.assertFalse(nested.exists())
        self.assertFalse(self.sentinel.exists())

    def test_output_basename_must_match_inventory_pattern(self):
        bad_name = LOCAL_DATA / f'notes_test_{self.token}.json'

        result = self.invoke(output=bad_name)

        self.assertEqual(2, result.returncode, result.stdout + result.stderr)
        self.assertIn('--output basename must match inventory*.json', result.stderr)
        self.assertFalse(bad_name.exists())
        self.assertFalse(self.sentinel.exists())

    def test_project_location_outside_local_data_is_rejected(self):
        result = self.invoke(project=self.root / 'outside-project')

        self.assertEqual(2, result.returncode, result.stdout + result.stderr)
        self.assertIn('--project-location must be a directory under ' + str(LOCAL_DATA),
                      result.stderr)
        self.assertFalse(self.sentinel.exists())
        self.assertEqual([], self.calls())

    def test_project_location_equal_to_local_data_is_rejected(self):
        result = self.invoke(project=LOCAL_DATA)

        self.assertEqual(2, result.returncode, result.stdout + result.stderr)
        self.assertIn('--project-location must be a directory under ' + str(LOCAL_DATA),
                      result.stderr)
        self.assertFalse(self.sentinel.exists())

    def test_missing_external_project_outside_local_data_is_rejected(self):
        result = self.invoke(extra=['--existing-project', str(self.root / 'nope'), 'External'])

        self.assertEqual(2, result.returncode, result.stdout + result.stderr)
        self.assertIn('--existing-project LOCATION must be a directory under ' + str(LOCAL_DATA),
                      result.stderr)
        self.assertFalse(self.sentinel.exists())

    def test_missing_external_project_inside_local_data_fails(self):
        result = self.invoke(extra=['--existing-project', str(self.external), 'External'])

        self.assertEqual(2, result.returncode, result.stdout + result.stderr)
        self.assertIn('external Ghidra project not found', result.stderr)
        self.assertFalse(self.sentinel.exists())

    def test_unsafe_project_name_is_rejected(self):
        result = self.invoke(extra=['--project-name', '../evil'])

        self.assertEqual(2, result.returncode, result.stdout + result.stderr)
        self.assertIn('invalid --project-name', result.stderr)
        self.assertFalse(self.sentinel.exists())

    def test_output_aliasing_target_manifest_is_rejected(self):
        self.write_target(path=self.alias_target)

        result = self.invoke(target=self.alias_target, output=self.alias_target)

        self.assertEqual(2, result.returncode, result.stdout + result.stderr)
        self.assertIn('--output must not alias the target manifest', result.stderr)
        self.assertFalse(self.sentinel.exists())
        self.assertEqual([], self.calls())

    def test_output_aliasing_executable_is_rejected(self):
        self.alias_exe.write_bytes(PAYLOAD)

        result = self.invoke(exe=self.alias_exe, output=self.alias_exe)

        self.assertEqual(2, result.returncode, result.stdout + result.stderr)
        self.assertIn('refusing to overwrite the executable via --output', result.stderr)
        self.assertFalse(self.sentinel.exists())
        self.assertEqual([], self.calls())

    # ------------------------------------------------------------------
    # Deterministic fake-headless success paths
    # ------------------------------------------------------------------

    def test_successful_export_is_validated_from_staged_artifacts(self):
        result = self.invoke()

        self.assertEqual(0, result.returncode, result.stdout + result.stderr)
        self.assertTrue(self.output.is_file())
        self.assertTrue(self.status.is_file())
        data = json.loads(self.output.read_text(encoding='utf-8'))
        self.assertEqual(TARGET_ID, data['target_id'])
        self.assertEqual(self.sha, data['executable_sha256'])
        self.assertEqual(str(self.output),
                         json.loads(self.status.read_text(encoding='utf-8'))['output'])
        self.assertIn('output=' + str(self.output), result.stdout)
        self.assertIn('output_sha256=', result.stdout)

        # Ghidra only ever sees the private staging paths; validated artifacts
        # are then published to their final local-data destinations.
        self.assertEqual(1, len(self.calls()))
        self.assertTrue(self.sentinel.exists())
        self.assertEqual([
            str(self.staged_output),
            str(self.staged_status),
            self.sha,
            TARGET_ID,
            str(BASE),
            '1,0,0,1',
            'import',
            '1',
        ], self.script_args(self.calls()[0]))
        self.assertFalse(self.staged_output.exists())
        self.assertFalse(self.staged_status.exists())

    def test_artifacts_are_published_only_inside_local_data(self):
        stale = self.stage / 'stale.json'
        self.stage.mkdir(parents=True)
        stale.write_text('previous stage leftovers\n', encoding='utf-8')

        result = self.invoke()

        self.assertEqual(0, result.returncode, result.stdout + result.stderr)
        self.assertEqual(LOCAL_DATA, self.output.parent)
        self.assertEqual(LOCAL_DATA, self.status.parent)
        self.assertFalse(stale.exists())
        self.assertEqual([], list(self.stage.iterdir()))
        self.assertEqual({'headless.log', 'project_identity.json', PROJECT_NAME + '.gpr', 'stage'},
                         {p.name for p in self.project.iterdir()})
        self.assertEqual({'MBAA.exe', 'target.json'},
                         {p.name for p in self.inputs.iterdir()})
        self.assertNotIn(str(REPO_ROOT / 'local-data' / 'inventory.json'), result.stdout)
        self.assertEqual(str(self.staged_output), self.script_args(self.calls()[0])[0])

    def test_second_run_reuses_project_without_analysis(self):
        first = self.invoke()
        self.assertEqual(0, first.returncode, first.stdout + first.stderr)
        first_bytes = self.output.read_bytes()
        self.assertTrue((self.project / (PROJECT_NAME + '.gpr')).is_file())

        second = self.invoke()
        self.assertEqual(0, second.returncode, second.stdout + second.stderr)

        calls = self.calls()
        self.assertEqual(2, len(calls))
        self.assertIn('-import', calls[0])
        self.assertIn('-process', calls[1])
        self.assertIn('-noanalysis', calls[1])
        self.assertIn('-readOnly', calls[1])
        self.assertNotIn('-import', calls[1])
        self.assertEqual('reuse', self.script_args(calls[1])[6])
        self.assertEqual(first_bytes, self.output.read_bytes())

    def test_force_import_overwrites_reusable_project(self):
        first = self.invoke()
        self.assertEqual(0, first.returncode, first.stdout + first.stderr)

        second = self.invoke(extra=['--force-import'])
        self.assertEqual(0, second.returncode, second.stdout + second.stderr)

        calls = self.calls()
        self.assertEqual(2, len(calls))
        self.assertIn('-import', calls[1])
        self.assertIn('-overwrite', calls[1])
        self.assertEqual('import', self.script_args(calls[1])[6])

    def test_external_project_is_processed_read_only(self):
        self.external.mkdir()
        (self.external / 'External.gpr').write_text('fake\n', encoding='utf-8')

        result = self.invoke(extra=['--existing-project', str(self.external), 'External'])

        self.assertEqual(0, result.returncode, result.stdout + result.stderr)
        call = self.calls()[0]
        self.assertEqual(str(self.external), call[0])
        self.assertEqual('External', call[1])
        self.assertIn('-process', call)
        self.assertIn('-noanalysis', call)
        self.assertIn('-readOnly', call)
        self.assertNotIn('-import', call)
        self.assertEqual('external', self.script_args(call)[6])
        self.assertFalse((self.project / 'project_identity.json').exists())

    # ------------------------------------------------------------------
    # Failure paths: no partial publication, prior good artifacts preserved
    # ------------------------------------------------------------------

    def test_headless_and_status_failures_never_publish(self):
        cases = (
            ('fail_status', 3, 'export script failed'),
            ('no_status', 3, 'no status file'),
            ('timeout', 3, 'analysis timeout'),
            ('status_ok_no_output', 3, 'inventory file was not written'),
            ('bad_inventory', 4, 'counts.internal_functions does not match functions length'),
            ('rc_nonzero_ok_status', 3, 'analyzeHeadless exited with code 1'),
        )
        for behavior, code, message in cases:
            with self.subTest(behavior=behavior):
                # A fresh successful run gives each failure case a prior good
                # output to protect.
                ok = self.invoke()
                self.assertEqual(0, ok.returncode, ok.stdout + ok.stderr)
                output_bytes = self.output.read_bytes()
                status_bytes = self.status.read_bytes()
                identity_bytes = (self.project / 'project_identity.json').read_bytes()

                result = self.invoke(env=self.env_with(behavior))

                self.assertEqual(code, result.returncode,
                                 result.stdout + result.stderr)
                self.assertIn(message, result.stderr)
                self.assertEqual(output_bytes, self.output.read_bytes())
                self.assertEqual(status_bytes, self.status.read_bytes())
                self.assertEqual(identity_bytes,
                                 (self.project / 'project_identity.json').read_bytes())
                # Staged evidence stays for diagnostics but is never published.
                self.assertTrue(self.stage.is_dir())

    def test_failure_without_prior_output_does_not_create_final_files(self):
        result = self.invoke(env=self.env_with('fail_status'))

        self.assertEqual(3, result.returncode, result.stdout + result.stderr)
        self.assertFalse(self.output.exists())
        self.assertFalse(self.status.exists())
        self.assertFalse((self.project / 'project_identity.json').exists())
        self.assertTrue(self.stage.is_dir())


if __name__ == '__main__':
    unittest.main()
