#!/usr/bin/env python3
"""Export a deterministic, target-validated function inventory from MBAA.exe.

The driver is deliberately independent of any other project: it imports the
user-supplied executable into a private Ghidra project under ``local-data/``
and runs ``tools/ghidra/ExportInventory.java`` as a headless post-script.
Repeated runs reuse that project in ``-process -readOnly -noanalysis`` mode, so
they never re-analyze or write to the Ghidra database, and never touch the
source project.

Usage:
    python3 tools/export_inventory.py --exe PATH [--output local-data/inventory.json]

Exit codes: 0 success, 2 preflight failure, 3 headless failure,
4 inventory validation failure.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
LOCAL_DATA = (REPO_ROOT / "local-data").resolve()
DEFAULT_TARGET = REPO_ROOT / "targets" / "mbaacc-107-rev140.json"
DEFAULT_OUTPUT = LOCAL_DATA / "inventory.json"
DEFAULT_PROJECT_LOCATION = LOCAL_DATA / "ghidra"
SCRIPT_DIR = Path(__file__).resolve().parent / "ghidra"
JAVA_SCRIPT = "ExportInventory.java"
EXPORTER_VERSION = 1
SCHEMA_VERSION = 1

EXPECTED_LANGUAGE = "x86:LE:32:default"
EXPECTED_CSPEC = "windows"
OUTPUT_NAME_RE = re.compile(r"^inventory.*\.json$")
PROJECT_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")

# Fields recorded alongside a freshly imported project. A repeat run only
# reuses the project when all of these agree with the current toolchain/target.
IDENTITY_FIELDS = (
    "target_id",
    "executable_sha256",
    "image_base",
    "language_id",
    "compiler_spec_id",
    "ghidra_version",
    "exporter_version",
)


class ExportError(Exception):
    """Base class for driver failures, with an exit-code hint."""

    exit_code = 2


class PreflightError(ExportError):
    exit_code = 2


class HeadlessError(ExportError):
    exit_code = 3


class ValidationError(ExportError):
    exit_code = 4


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def read_target(path: Path) -> dict[str, Any]:
    if not path.is_file():
        raise PreflightError(f"target manifest not found: {path}")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise PreflightError(f"cannot read target manifest {path}: {exc}") from exc
    if data.get("schema_version") != SCHEMA_VERSION:
        raise PreflightError("unsupported target manifest schema_version")
    return data


def find_ghidra(version_hint: str | None) -> tuple[Path, str, Path]:
    """Return (install_dir, version, analyzeHeadless path)."""
    explicit = os.environ.get("GHIDRA_HOME")
    candidates: list[Path] = []
    if explicit:
        candidates.append(Path(explicit).expanduser())
    else:
        opt = Path.home() / ".local" / "opt"
        candidates.extend(sorted(opt.glob("ghidra_*")))

    seen: set[Path] = set()
    best: tuple[Path, str, Path] | None = None
    for candidate in candidates:
        candidate = candidate.resolve()
        if candidate in seen or not candidate.is_dir():
            continue
        seen.add(candidate)
        props = candidate / "Ghidra" / "application.properties"
        launcher = candidate / "support" / "analyzeHeadless"
        if not props.is_file() or not launcher.is_file():
            continue
        try:
            version = read_property(props, "application.version")
        except PreflightError:
            continue
        if best is None or (version_hint and version == version_hint):
            best = (candidate, version, launcher)
            if version_hint and version == version_hint:
                break
    if best is None:
        raise PreflightError(
            "Ghidra not found; set GHIDRA_HOME or place ghidra_* under ~/.local/opt"
        )
    return best


def read_property(props_path: Path, key: str) -> str:
    for line in props_path.read_text(encoding="utf-8", errors="replace").splitlines():
        if line.startswith(key + "="):
            return line.split("=", 1)[1].strip()
    raise PreflightError(f"property {key} missing in {props_path}")


def find_jdk() -> tuple[Path, str, Path]:
    """Return (jdk_home, java_version, java binary path)."""
    explicit = os.environ.get("JAVA_HOME")
    candidates: list[Path] = []
    if explicit:
        candidates.append(Path(explicit).expanduser())
    else:
        opt = Path.home() / ".local" / "opt"
        candidates.extend(sorted(opt.glob("jdk-*"), reverse=True))

    for candidate in candidates:
        candidate = candidate.resolve()
        java = candidate / "bin" / "java"
        if not java.is_file() or not os.access(java, os.X_OK):
            continue
        try:
            result = subprocess.run(
                [str(java), "-version"],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            continue
        match = re.search(r'openjdk version "([^"]+)"', result.stderr + result.stdout)
        version = match.group(1) if match else "unknown"
        return candidate, version, java
    raise PreflightError("JDK not found; set JAVA_HOME or place jdk-* under ~/.local/opt")


def is_within(path: Path, root: Path) -> bool:
    """True when path is root itself or lies beneath it (both already resolved)."""
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def validate_project_name(name: str, label: str) -> str:
    if not name or not PROJECT_NAME_RE.fullmatch(name) or ".." in name:
        raise PreflightError(
            f"invalid {label}: {name!r} (use a single safe path component)"
        )
    return name


def validate_paths(
    args: argparse.Namespace, target_path: Path, exe: Path, target_id: str
) -> dict[str, Path | str | tuple[Path, str] | None]:
    """Confine every writable artifact to the repository's ignored local-data area."""
    output = args.output.expanduser().resolve()
    if output.parent != LOCAL_DATA:
        raise PreflightError(
            f"--output must be a direct child of {LOCAL_DATA}, got {output}"
        )
    if not OUTPUT_NAME_RE.fullmatch(output.name):
        raise PreflightError(
            f"--output basename must match inventory*.json, got {output.name!r}"
        )

    project_location = args.project_location.expanduser().resolve()
    if project_location == LOCAL_DATA or not is_within(project_location, LOCAL_DATA):
        raise PreflightError(
            f"--project-location must be a directory under {LOCAL_DATA}, got {project_location}"
        )
    project_name = validate_project_name(
        args.project_name or target_id.replace("-", "_"), "--project-name"
    )

    external: tuple[Path, str] | None = None
    if args.existing_project:
        ext_location = Path(args.existing_project[0]).expanduser().resolve()
        if ext_location == LOCAL_DATA or not is_within(ext_location, LOCAL_DATA):
            raise PreflightError(
                "--existing-project LOCATION must be a directory under " + str(LOCAL_DATA)
            )
        ext_name = validate_project_name(args.existing_project[1], "--existing-project NAME")
        external = (ext_location, ext_name)

    status = output.with_name(output.stem + ".status.json")
    identity = project_location / "project_identity.json"
    log = project_location / "headless.log"
    stage = project_location / "stage"
    staged_output = stage / output.name
    staged_status = stage / status.name

    if any(is_within(path, stage) for path in (exe, target_path)):
        raise PreflightError("the executable and target manifest must not be inside the staging directory")
    if external is not None and is_within(external[0], stage):
        raise PreflightError("the existing project must not be inside the staging directory")
    if log.is_symlink() or (project_location / (identity.name + ".tmp")).is_symlink():
        raise PreflightError("project log and temporary identity must not be symlinks")

    for guard in (output, status):
        if guard == exe:
            raise PreflightError(f"refusing to overwrite the executable via --output: {guard}")
        if guard == target_path:
            raise PreflightError(f"--output must not alias the target manifest: {guard}")
        if guard in (identity, log):
            raise PreflightError(f"--output must not alias project metadata: {guard}")
        if is_within(guard, project_location):
            raise PreflightError(f"--output must not be inside the Ghidra project: {guard}")
    if staged_output == staged_status:
        raise PreflightError("staged output and status paths collide")

    return {
        "output": output,
        "status": status,
        "project_location": project_location,
        "project_name": project_name,
        "external": external,
        "identity": identity,
        "log": log,
        "stage": stage,
        "staged_output": staged_output,
        "staged_status": staged_status,
    }


def write_json(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def publish(source: Path, destination: Path) -> None:
    """Atomically move a validated staged artifact into its final location."""
    destination.parent.mkdir(parents=True, exist_ok=True)
    os.replace(source, destination)


def load_identity(path: Path) -> dict[str, Any] | None:
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    return data if isinstance(data, dict) else None


def decide_mode(
    project_location: Path,
    project_name: str,
    identity_path: Path,
    expected_identity: dict[str, Any],
    external_project: tuple[Path, str] | None,
    force_import: bool,
) -> str:
    """Choose import, project reuse, or explicit external read-only project."""
    if external_project is not None:
        location, name = external_project
        gpr = location / f"{name}.gpr"
        if not gpr.is_file():
            raise PreflightError(f"external Ghidra project not found: {gpr}")
        return "external"

    gpr = project_location / f"{project_name}.gpr"
    if not gpr.is_file() or force_import:
        return "import"
    identity = load_identity(identity_path)
    if identity is None:
        raise PreflightError(
            f"project exists but has no usable identity file ({identity_path}); "
            "re-run with --force-import to rebuild it"
        )
    mismatches = [
        field for field in IDENTITY_FIELDS if identity.get(field) != expected_identity.get(field)
    ]
    if mismatches:
        raise PreflightError(
            "existing project identity mismatch for " + ", ".join(mismatches)
            + "; refusing read-only reuse (use --force-import to rebuild)"
        )
    # The headless -process step is the final authority on the program's presence.
    return "reuse"


def build_command(
    analyze: Path,
    location: Path,
    project_name: str,
    mode: str,
    exe: Path,
    program_name: str,
    timeout: int,
    script_path: Path,
    script_args: list[str],
    force_import: bool,
) -> list[str]:
    cmd = [str(analyze), str(location), project_name]
    if mode == "import":
        cmd += ["-import", str(exe)]
        if force_import:
            cmd.append("-overwrite")
        cmd += [
            "-processor", EXPECTED_LANGUAGE,
            "-cspec", EXPECTED_CSPEC,
            "-analysisTimeoutPerFile", str(timeout),
        ]
    else:
        cmd += ["-process", program_name, "-noanalysis", "-readOnly"]
    cmd += ["-scriptPath", str(script_path), "-postScript", JAVA_SCRIPT]
    cmd += script_args
    return cmd


def run_headless(cmd: list[str], log_path: Path, overall_timeout: int) -> tuple[int, str]:
    env = os.environ.copy()
    env["LC_ALL"] = "C"
    env["LANG"] = "C"
    try:
        completed = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=overall_timeout,
            env=env,
            cwd=str(REPO_ROOT),
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        stdout = exc.stdout.decode("utf-8", "replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        stderr = exc.stderr.decode("utf-8", "replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        combined = stdout + "\n" + stderr
        log_path.parent.mkdir(parents=True, exist_ok=True)
        log_path.write_text(combined + "\n[driver] overall subprocess timeout\n", encoding="utf-8")
        raise HeadlessError(
            f"analyzeHeadless exceeded the overall {overall_timeout}s timeout "
            "(likely import analysis timeout)"
        ) from exc
    except OSError as exc:
        raise HeadlessError(f"cannot launch analyzeHeadless: {exc}") from exc

    combined = completed.stdout + "\n" + completed.stderr
    log_path.parent.mkdir(parents=True, exist_ok=True)
    log_path.write_text(combined, encoding="utf-8")
    return completed.returncode, combined


def parse_status(path: Path) -> dict[str, Any] | None:
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    return data if isinstance(data, dict) else None


def check_status(status: dict[str, Any] | None, log: str, output_path: Path) -> None:
    if status is None:
        tail = "\n".join(log.strip().splitlines()[-25:])
        raise HeadlessError(
            "headless run produced no status file; the export script did not complete\n" + tail
        )
    if status.get("analysis_timed_out"):
        raise HeadlessError("import analysis timeout reported by Ghidra")
    if not status.get("ok"):
        errors = status.get("errors") or ["unknown error"]
        raise HeadlessError("export script failed: " + "; ".join(str(e) for e in errors))
    if not output_path.is_file():
        raise HeadlessError("status ok but inventory file was not written")


def require_int(value: Any, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValidationError(f"{label} must be an integer, got {type(value).__name__}")
    return value


def validate_inventory(data: Any, expected: dict[str, Any], exe_sha: str) -> dict[str, Any]:
    if not isinstance(data, dict):
        raise ValidationError("inventory root must be an object")
    if data.get("schema_version") != SCHEMA_VERSION:
        raise ValidationError("schema_version must be 1")
    if data.get("target_id") != expected["target_id"]:
        raise ValidationError("target_id mismatch")
    if data.get("executable_sha256") != exe_sha:
        raise ValidationError("executable_sha256 mismatch")
    image_base = require_int(data.get("image_base"), "image_base")
    if image_base != int(expected["executable"]["image_base"], 16):
        raise ValidationError("image_base mismatch")

    functions = data.get("functions")
    externals = data.get("external_functions")
    if not isinstance(functions, list) or not isinstance(externals, list):
        raise ValidationError("functions and external_functions must be arrays")

    previous: tuple[int, str] | None = None
    thunks = 0
    in_text = 0
    for index, func in enumerate(functions):
        if not isinstance(func, dict):
            raise ValidationError(f"functions[{index}] must be an object")
        entry = require_int(func.get("entry_va"), f"functions[{index}].entry_va")
        rva = require_int(func.get("rva"), f"functions[{index}].rva")
        if rva != entry - image_base:
            raise ValidationError(f"functions[{index}].rva is inconsistent with entry_va")
        name = func.get("name")
        if not isinstance(name, str):
            raise ValidationError(f"functions[{index}].name must be a string")
        if not isinstance(func.get("is_thunk"), bool):
            raise ValidationError(f"functions[{index}].is_thunk must be a boolean")
        ranges = func.get("body_ranges")
        if not isinstance(ranges, list):
            raise ValidationError(f"functions[{index}].body_ranges must be an array")
        last_end: int | None = None
        for j, pair in enumerate(ranges):
            if not isinstance(pair, list) or len(pair) != 2:
                raise ValidationError(f"body_ranges[{j}] must be [start, end)")
            start = require_int(pair[0], "body range start")
            end = require_int(pair[1], "body range end")
            if end < start:
                raise ValidationError("body range end must not precede start")
            if last_end is not None and start < last_end:
                raise ValidationError("body_ranges must be sorted and non-overlapping")
            last_end = end
        calls = func.get("calls")
        if not isinstance(calls, list):
            raise ValidationError(f"functions[{index}].calls must be an array")
        targets = func.get("thunk_targets")
        if not isinstance(targets, list):
            raise ValidationError(f"functions[{index}].thunk_targets must be an array")
        if func["is_thunk"]:
            thunks += 1
        if func.get("section") == ".text":
            in_text += 1

        current = (entry, name)
        if previous is not None and current < previous:
            raise ValidationError("functions must be sorted by (entry_va, name)")
        previous = current

    counts = data.get("counts")
    if not isinstance(counts, dict):
        raise ValidationError("counts must be an object")
    for key in (
        "internal_functions",
        "internal_functions_in_text",
        "internal_thunks",
        "external_functions",
        "total_functions",
    ):
        require_int(counts.get(key), "counts." + key)
    if counts["internal_functions"] != len(functions):
        raise ValidationError("counts.internal_functions does not match functions length")
    if counts["external_functions"] != len(externals):
        raise ValidationError("counts.external_functions does not match external_functions length")
    if counts["total_functions"] != len(functions) + len(externals):
        raise ValidationError("counts.total_functions is inconsistent")
    if counts["internal_thunks"] != thunks:
        raise ValidationError("counts.internal_thunks is inconsistent")
    if counts["internal_functions_in_text"] != in_text:
        raise ValidationError("counts.internal_functions_in_text is inconsistent")

    tool = data.get("tool")
    if not isinstance(tool, dict) or tool.get("name") != "Ghidra":
        raise ValidationError("tool metadata must identify Ghidra")
    return counts


def parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Export a deterministic Ghidra inventory for the pinned MBAACC target."
    )
    parser.add_argument("--exe", required=True, type=Path, help="path to MBAA.exe (read-only input)")
    parser.add_argument(
        "--output", type=Path, default=DEFAULT_OUTPUT,
        help="inventory JSON path (default: local-data/inventory.json)",
    )
    parser.add_argument(
        "--target", type=Path, default=DEFAULT_TARGET,
        help="target manifest used for identity validation",
    )
    parser.add_argument(
        "--project-location", type=Path, default=DEFAULT_PROJECT_LOCATION,
        help="directory holding the private Ghidra project (default: local-data/ghidra)",
    )
    parser.add_argument(
        "--project-name", default=None,
        help="Ghidra project name (default: derived from target_id)",
    )
    parser.add_argument(
        "--existing-project", nargs=2, metavar=("LOCATION", "NAME"), default=None,
        help="optional explicit existing Ghidra project, always processed read-only",
    )
    parser.add_argument(
        "--force-import", action="store_true",
        help="rebuild the private project even if one already exists",
    )
    parser.add_argument(
        "--analysis-timeout", type=int, default=900,
        help="Ghidra -analysisTimeoutPerFile in seconds (default: 900)",
    )
    parser.add_argument("--verbose", action="store_true", help="print the headless log tail")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        if args.analysis_timeout <= 0:
            raise PreflightError("--analysis-timeout must be positive")

        target = read_target(args.target)
        target_id = target["target_id"]
        expected_sha = str(target["executable"]["sha256"]).lower()
        expected_size = int(target["executable"]["size_bytes"])
        image_base = int(str(target["executable"]["image_base"]), 16)

        exe = args.exe.expanduser().resolve()
        if not exe.is_file():
            raise PreflightError(f"executable not found: {exe}")
        actual_sha = sha256_file(exe)
        if actual_sha != expected_sha:
            raise PreflightError(
                f"wrong executable SHA-256: got {actual_sha}, expected {expected_sha}"
            )
        actual_size = exe.stat().st_size
        if actual_size != expected_size:
            raise PreflightError(
                f"unexpected executable size: got {actual_size}, expected {expected_size}"
            )

        ghidra_dir, ghidra_version, analyze = find_ghidra(
            str(target.get("reference_analysis", {}).get("version", ""))
        )
        jdk_dir, jdk_version, _java = find_jdk()
        if not (SCRIPT_DIR / JAVA_SCRIPT).is_file():
            raise PreflightError(f"export script not found: {SCRIPT_DIR / JAVA_SCRIPT}")

        paths = validate_paths(args, args.target.expanduser().resolve(), exe, target_id)
        output_path = paths["output"]
        status_path = paths["status"]
        project_location = paths["project_location"]
        project_name = paths["project_name"]
        identity_path = paths["identity"]
        log_path = paths["log"]
        stage = paths["stage"]
        staged_output = paths["staged_output"]
        staged_status = paths["staged_status"]

        project_location.mkdir(parents=True, exist_ok=True)
        # Fresh private staging area: Ghidra writes here first. Final artifacts
        # from earlier runs stay intact until this run validates completely.
        if stage.exists():
            shutil.rmtree(stage)
        stage.mkdir(parents=True)

        ref_counts = target["reference_analysis"]["counts"]
        expected_counts = [
            int(ref_counts["internal_functions"]),
            int(ref_counts["internal_thunks"]),
            int(ref_counts["external_functions"]),
            int(ref_counts["total_functions"]),
        ]
        identity = {
            "schema_version": SCHEMA_VERSION,
            "target_id": target_id,
            "executable_sha256": actual_sha,
            "image_base": image_base,
            "language_id": EXPECTED_LANGUAGE,
            "compiler_spec_id": EXPECTED_CSPEC,
            "ghidra_version": ghidra_version,
            "jdk_version": jdk_version,
            "exporter_version": EXPORTER_VERSION,
        }

        external = paths["external"]
        mode = decide_mode(
            project_location, project_name, identity_path, identity,
            external, args.force_import,
        )

        # Ghidra writes to the staging area; final artifacts are published only
        # after success, so a failed run never destroys a previous good export.
        script_args = [
            str(staged_output),
            str(staged_status),
            actual_sha,
            target_id,
            str(image_base),
            ",".join(str(n) for n in expected_counts),
            mode,
            str(EXPORTER_VERSION),
        ]
        location, name = external if external else (project_location, project_name)
        cmd = build_command(
            analyze, location, name, mode, exe, exe.name, args.analysis_timeout,
            SCRIPT_DIR, script_args, args.force_import,
        )
        overall_timeout = args.analysis_timeout + (600 if mode == "import" else 300)

        print("[inventory] mode=" + mode + " target=" + target_id)
        print("[inventory] exe=" + str(exe) + " sha256=" + actual_sha)
        print("[inventory] ghidra=" + str(ghidra_dir) + " (" + ghidra_version + ")")
        print("[inventory] jdk=" + str(jdk_dir) + " (" + jdk_version + ")")
        print("[inventory] launching analyzeHeadless (analysis timeout "
              + str(args.analysis_timeout) + "s) ...", flush=True)

        returncode, log = run_headless(cmd, log_path, overall_timeout)
        if returncode != 0:
            tail = "\n".join(log.strip().splitlines()[-25:])
            raise HeadlessError(
                f"analyzeHeadless exited with code {returncode}\n" + tail
            )
        status = parse_status(staged_status)
        check_status(status, log, staged_output)

        data = json.loads(staged_output.read_text(encoding="utf-8"))
        counts = validate_inventory(data, target, actual_sha)

        # Atomic publication of validated artifacts. The sidecar is rewritten to
        # point at the final output path rather than the private staging path.
        status["output"] = str(output_path)
        staged_status.write_text(
            json.dumps(status, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        publish(staged_output, output_path)
        publish(staged_status, status_path)
        if external is None and mode == "import":
            identity_tmp = project_location / (identity_path.name + ".tmp")
            write_json(identity_tmp, identity)
            publish(identity_tmp, identity_path)

        output_sha = sha256_file(output_path)
        print("[inventory] headless exit=" + str(returncode))
        print(
            "[inventory] counts: internal=" + str(counts["internal_functions"])
            + " in_text=" + str(counts["internal_functions_in_text"])
            + " thunks=" + str(counts["internal_thunks"])
            + " external=" + str(counts["external_functions"])
            + " total=" + str(counts["total_functions"])
        )
        match = data.get("reference_comparison", {}).get("matches", {})
        print("[inventory] reference match=" + str(match))
        print("[inventory] output=" + str(output_path))
        print("[inventory] output_sha256=" + output_sha)
        if args.verbose:
            print("--- headless log tail ---")
            print("\n".join(log.strip().splitlines()[-40:]))
        return 0
    except ExportError as exc:
        print("[inventory] ERROR: " + str(exc), file=sys.stderr)
        return exc.exit_code
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
        print("[inventory] ERROR: " + str(exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
