#!/usr/bin/env python3
"""Read-only evidence indexing for the optional MBAACC source repositories.

The scanner only reads bytes through Git object storage or the worktree. It
never imports or executes scanned code, never checks out a revision, and never
writes into a scanned repository. Every reference keeps the exact Git path,
one-based line number, matched spelling, a content digest and fixed markers;
no source snippet is copied into the result.
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import os
import re
import stat
import subprocess
from pathlib import Path

MAX_FILE_BYTES = 4 * 1024 * 1024
MAX_LINE_CHARS = 4000
MAX_BARE_VA_PER_LINE = 4
MAX_PAIRS_PER_LINE = 4

# The pinned build maps code around image_base 0x400000; bare addresses are
# only weak hints inside this code window, so data pointers, hashes and
# counters outside it do not flood the index. FUN_/FUNC_ tokens are unbounded.
BARE_VA_MIN = 0x00400000
BARE_VA_MAX = 0x00520000

_HEX = "[0-9A-Fa-f]"

# Ghidra-style generic symbols, case-insensitive, with optional 0x and a
# bounded 6-8 hex digits so long hashes and short constants cannot match.
FUNC_RE = re.compile(
    r"\b(?:FUNC|FUN)_(?:0[xX])?(" + _HEX + r"{6,8})\b", re.IGNORECASE
)
VA_RE = re.compile(
    r"(?<![0-9A-Za-z_])0[xX](" + _HEX + r"{6,8})(?:[uUlL])?(?![0-9A-Za-z_])"
)
IDENT_RE = re.compile(r"(?<![0-9A-Za-z_])[A-Za-z_][A-Za-z0-9_]{2,}(?![0-9A-Za-z_])")
HEX_LITERAL_RE = re.compile(r"(?:0[xX])?" + _HEX + r"{6,8}\Z")
SHORT_HASH_RE = re.compile(r"[0-9a-f]{40}\Z")

TEXT_SUFFIXES = frozenset(
    """py pyi go c h cc cpp cxx hpp hh hxx java js jsx ts tsx rs rb sh bash zsh
    fish ps1 bat cmd md markdown rst txt log json jsonl jsonc yaml yml toml ini
    cfg conf xml html css sql proto csv tsv mod sum lock gradle cmake mk awk sed
    lua pl php swift kt kts scala dart vue svelte graphql tf hcl properties env
    sample example template patch diff asm inc def idl""".split()
)
TEXT_BASENAMES = re.compile(
    r"^(?:Makefile|makefile|GNUmakefile|Dockerfile|README|LICENSE|NOTICE|"
    r"CHANGELOG|BUILD|WORKSPACE|Jenkinsfile)(?:\..*)?$"
)
DOT_TEXT_NAMES = frozenset(
    {".gitignore", ".gitattributes", ".gitmodules", ".env.example"}
)
SKIP_DIRS = frozenset(
    {".git", "__pycache__", ".pytest_cache", "node_modules", ".venv", "venv"}
)
MARKER_TAGS = ("GUESS", "CONFIRMADO", "CONFIRMED", "ANCHOR")
STOPWORDS = frozenset(
    """address addr code data type function func name value comment notes note
    range offset hash sha256 bytes tick frame table source target confirmed
    guess anchor entry interior read write call helper state sequence symbol
    endereco significado funcao funçao tipo nome valores""".split()
)
PAIR_CONTAINER_RE = re.compile(r"RENAMES|ADDRS|SYMBOLS|NAMES", re.IGNORECASE)
SEPARATOR_RE = re.compile(r"^(?:->|=>|=|:|\u2192|@|#)$")
LABEL_PREFIXES = ("mbaa_", "CC_", "DAT_", "g_", "FUN_", "FUNC_", "SUB_")
NON_LABEL_PREFIXES = ("param_", "local_", "start_va", "description")

SKIP_REASONS = (
    "git_internal",
    "skipped_dir",
    "no_suffix",
    "non_text_suffix",
    "symlink",
    "special_file",
    "oversize",
    "binary",
    "decode_error",
    "io_error",
    "outside_root",
)


class GitFailure(RuntimeError):
    """A git command failed; the message intentionally omits command output."""


def _run_git(cwd: Path, *args: str, data: bytes | None = None) -> bytes:
    """Run git with fixed arguments, never through a shell."""
    try:
        proc = subprocess.run(
            ["git", "-C", str(cwd), *args],
            input=data,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
    except OSError as exc:
        raise GitFailure("git unavailable") from exc
    if proc.returncode != 0:
        raise GitFailure("git command failed: " + " ".join(args[:2]))
    return proc.stdout


def _decode_path(raw: bytes) -> str:
    """Git paths are bytes; keep unusual bytes recoverable without mutation."""
    return raw.decode("utf-8", "surrogateescape")


def _git_context(root: Path) -> dict:
    """Find the enclosing Git repository and the root's prefix inside it."""
    try:
        top_raw = _run_git(root, "rev-parse", "--show-toplevel")
    except GitFailure:
        return {"available": False, "top": root, "prefix": ""}
    top = Path(os.fsdecode(top_raw).strip())
    try:
        rel = root.relative_to(top)
        prefix = "" if rel == Path(".") else rel.as_posix()
    except ValueError:
        prefix = ""
    return {"available": True, "top": top, "prefix": prefix}


def _resolve_commit(cwd: Path, revision: str | None) -> str:
    """Resolve HEAD or an explicit revision to a full commit hash."""
    if revision is None:
        spec = "HEAD"
    else:
        if not isinstance(revision, str) or not revision or revision.startswith("-"):
            raise ValueError("invalid revision")
        spec = revision
    try:
        raw = _run_git(cwd, "rev-parse", "--verify", "--end-of-options", spec + "^{commit}")
    except GitFailure as exc:
        raise ValueError("revision could not be resolved") from exc
    commit = os.fsdecode(raw).strip()
    if not SHORT_HASH_RE.fullmatch(commit):
        raise ValueError("revision did not resolve to a commit hash")
    return commit


def _git_blob_sha1(data: bytes) -> str:
    """Compute Git's raw blob object id for the exact bytes read."""
    header = b"blob " + str(len(data)).encode("ascii") + b"\0"
    return hashlib.sha1(header + data).hexdigest()


def _text_scope(rel: str) -> str | None:
    """Return a skip reason for files outside the safe text scope."""
    parts = rel.split("/")
    if any(part in SKIP_DIRS for part in parts[:-1]):
        return "skipped_dir"
    name = parts[-1]
    if TEXT_BASENAMES.match(name) or name in DOT_TEXT_NAMES:
        return None
    if "." not in name:
        return "no_suffix"
    if name.rsplit(".", 1)[-1].lower() in TEXT_SUFFIXES:
        return None
    return "non_text_suffix"


def _markers(text: str) -> list[str]:
    """Only fixed strength tags are recorded, never surrounding prose."""
    upper = text.upper()
    return [tag for tag in MARKER_TAGS if tag in upper]


def _plausible_name(token: str) -> bool:
    if not token or token in STOPWORDS or token.endswith("_"):
        return False
    if not (token[0].isalpha() or token[0] == "_"):
        return False
    if not all(ch.isalnum() or ch == "_" for ch in token):
        return False
    if token.startswith(("mbaa_", "CC_", "FRAME_", "FUN_", "FUNC_")):
        return True
    if "_" in token:
        return len(token) >= 5
    return len(token) >= 10 and token.lower() != token.upper()


def _plausible_label(name: str) -> bool:
    """A stageable proposed name must be a well-formed legacy mbaa_* label."""
    return name.startswith("mbaa_") and len(name) > 5 and _plausible_name(name)


def _nearby_alias(line: str, va_span: tuple[int, int]) -> str | None:
    """Remember a rejected historical alias on weak address evidence."""
    for match in IDENT_RE.finditer(line):
        token = match.group(0)
        if token.startswith("mbaa_") or token.lower().startswith(NON_LABEL_PREFIXES):
            continue
        if not (token.startswith(LABEL_PREFIXES) or token.count("_") >= 2):
            continue
        bridge = line[
            min(va_span[1], match.span()[1]) : max(va_span[0], match.span()[0])
        ]
        if len(bridge) <= 40 and _bridge_ok(bridge):
            return token
    return None


def _name_class(name: str) -> str:
    """Separate generic auto-symbols from descriptive labels and guesses."""
    if re.match(r"^(?:FUN|FUNC|DAT|SUB)_[0-9A-Fa-f]{4,}$", name):
        return "generic"
    if name.upper().endswith("_GUESS"):
        return "guess"
    return "descriptive"


def _bridge_ok(bridge: str) -> bool:
    """Accept short code-formatting/table separators between a VA and a name."""
    stripped = bridge.strip().strip("`*[](){}\"'| \t")
    return not stripped or bool(SEPARATOR_RE.match(stripped))


def _other_span_inside(
    span_a: tuple[int, int],
    span_b: tuple[int, int],
    others: list[tuple[int, int]],
) -> bool:
    lo = min(span_a[1], span_b[1])
    hi = max(span_a[0], span_b[0])
    return any(lo < start and end < hi for start, end in others)


def _textual_pairs(line: str) -> list[tuple]:
    """Find VA/name pairs in prose, logs and Markdown table rows."""
    vas: list[tuple[int, tuple[int, int], str]] = []
    for match in FUNC_RE.finditer(line):
        vas.append((int(match.group(1), 16), match.span(), match.group(0)))
    for match in VA_RE.finditer(line):
        vas.append((int(match.group(1), 16), match.span(), match.group(0)))
    vas.sort(key=lambda item: item[1][0])

    names: list[tuple[str, tuple[int, int]]] = []
    for match in IDENT_RE.finditer(line):
        token = match.group(0)
        if FUNC_RE.fullmatch(token) or not _plausible_label(token):
            continue
        names.append((token, match.span()))

    va_spans = [item[1] for item in vas]
    name_spans = [item[1] for item in names]
    pairs: list[tuple] = []
    for va, va_span, va_token in vas:
        best = None
        for name, name_span in names:
            if _other_span_inside(va_span, name_span, va_spans):
                continue
            if _other_span_inside(va_span, name_span, name_spans):
                continue
            bridge = line[
                min(va_span[1], name_span[1]) : max(va_span[0], name_span[0])
            ]
            if len(bridge) > 160 or not _bridge_ok(bridge):
                continue
            distance = abs(name_span[0] - va_span[1])
            score = (0 if name.startswith("mbaa_") else 1, distance)
            if best is None or score < best[0]:
                best = (score, name, name_span)
        if best is not None:
            pairs.append((va, va_span, va_token, best[1], best[2], "text"))
            if len(pairs) >= MAX_PAIRS_PER_LINE:
                break
    return pairs


def _va_from_constant(value: object) -> tuple[int, str] | None:
    if isinstance(value, bool) or not isinstance(value, (int, str)):
        return None
    if isinstance(value, int):
        if 0 <= value <= 0xFFFFFFFF:
            return value, "0x" + format(value, "X")
        return None
    token = value.strip()
    if not HEX_LITERAL_RE.fullmatch(token):
        return None
    text = token[2:] if token[:2].lower() == "0x" else token
    return int(text, 16), token


def _ast_literal_pair(element: ast.AST) -> tuple[int, str, str, str] | None:
    """Read a (VA, name[, comment]) literal tuple without evaluating it."""
    if not isinstance(element, (ast.Tuple, ast.List)) or len(element.elts) < 2:
        return None
    va = _va_from_constant(getattr(element.elts[0], "value", None))
    name = getattr(element.elts[1], "value", None)
    if va is None or not isinstance(name, str) or not _plausible_name(name):
        return None
    comment = ""
    if len(element.elts) > 2:
        extra = getattr(element.elts[2], "value", None)
        if isinstance(extra, str):
            comment = extra
    return va[0], va[1], name, comment


def _ast_pairs(value: ast.AST) -> list[tuple[int, int, str, str, str]]:
    pairs: list[tuple[int, int, str, str, str]] = []
    if isinstance(value, (ast.List, ast.Tuple)):
        for element in value.elts:
            pair = _ast_literal_pair(element)
            if pair is not None:
                pairs.append((getattr(element, "lineno", 0), *pair))
    elif isinstance(value, ast.Dict):
        for key, item in zip(value.keys, value.values):
            va = _va_from_constant(getattr(key, "value", None))
            name = getattr(item, "value", None)
            if va is not None and isinstance(name, str) and _plausible_name(name):
                pairs.append((getattr(key, "lineno", 0), va[0], va[1], name, ""))
    return pairs


def _apply_disposition(ref: dict) -> None:
    """Keep data-like names as non-stageable address evidence, not labels."""
    if ref["kind"] != "label":
        return
    name = ref.get("proposed_name", "")
    reasons: list[str] = []
    if (
        ref["address_class"] == "data"
        or name.startswith(("g_", "CC_", "DAT_", "SUB_"))
        or name.upper().endswith("_ADDR")
    ):
        reasons.append("data_name")
    if not BARE_VA_MIN <= ref["va"] < BARE_VA_MAX:
        reasons.append("data_address")
    if ref["name_class"] == "generic":
        reasons.append("generic_name")
    if not reasons:
        return
    ref["kind"] = "address"
    ref["stageable"] = False
    ref["disposition_reason"] = ",".join(reasons)
    ref["observed_name"] = ref.pop("proposed_name")
    ref["observed_name_token"] = ref.get("name_token")


def _make_ref(
    *,
    source: str,
    path: str,
    line: int,
    va: int,
    token: str,
    span: tuple[int, int],
    kind: str,
    evidence: str,
    strength: str,
    confidence: str,
    name_class: str,
    address_class: str,
    markers: list[str],
    proposed_name: str | None = None,
    name_token: str | None = None,
    name_span: tuple[int, int] | None = None,
    pair_layout: str | None = None,
    evidence_node: str | None = None,
    stageable: bool = True,
    observed_name: str | None = None,
) -> dict:
    ref = {
        "source": source,
        "va": va,
        "path": path,
        "line": line,
        "token": token,
        "kind": kind,
        "proposed_name": proposed_name,
        "evidence": evidence,
        "strength": strength,
        "confidence": confidence,
        "name_class": name_class,
        "address_class": address_class,
        "entry_status": "unverified",
        "accepted": False,
        "stageable": stageable,
        "span": [span[0], span[1]],
        "column": span[0] + 1,
        "end_column": span[1],
        "digest": hashlib.sha256(token.encode("utf-8")).hexdigest(),
        "markers": markers,
        "occurrences": 1,
    }
    if proposed_name is None:
        ref.pop("proposed_name")
    else:
        ref["name_digest"] = hashlib.sha256(
            (name_token or proposed_name).encode("utf-8")
        ).hexdigest()
    if name_token is not None:
        ref["name_token"] = name_token
    if name_span is not None:
        ref["name_span"] = [name_span[0], name_span[1]]
    if pair_layout is not None:
        ref["pair_layout"] = pair_layout
    if evidence_node is not None:
        ref["evidence_node"] = evidence_node
    if observed_name is not None:
        ref["observed_name"] = observed_name
        ref["observed_name_digest"] = hashlib.sha256(
            observed_name.encode("utf-8")
        ).hexdigest()
    _apply_disposition(ref)
    return ref


def _add_ref(store: dict, ref: dict) -> None:
    key = (
        ref["path"],
        ref["line"],
        ref["va"],
        ref["kind"],
        ref["evidence"],
        ref["token"],
        ref.get("name_token"),
    )
    existing = store.get(key)
    if existing is None:
        store[key] = ref
        return
    existing["occurrences"] += 1
    existing["span"][0] = min(existing["span"][0], ref["span"][0])
    existing["span"][1] = max(existing["span"][1], ref["span"][1])
    existing["column"] = existing["span"][0] + 1
    existing["end_column"] = existing["span"][1]


def _span_in_line(line: str, token: str) -> tuple[int, int]:
    start = line.find(token)
    if start < 0:
        return (0, 0)
    return (start, start + len(token))


def _extract_ast_refs(
    text: str, path: str, source: str, store: dict, coverage: dict
) -> None:
    """Extract literal VA/name containers structurally; never import or exec."""
    try:
        tree = ast.parse(text)
    except SyntaxError:
        coverage["ast_syntax_errors"] += 1
        return
    coverage["ast_files_parsed"] += 1
    lines = text.splitlines()
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            targets, value = node.targets, node.value
        elif isinstance(node, ast.AnnAssign):
            targets, value = [node.target], node.value
        else:
            continue
        target_name = None
        if len(targets) == 1 and isinstance(targets[0], ast.Name):
            target_name = targets[0].id
        pairs = _ast_pairs(value)
        if not pairs:
            continue
        if target_name is not None and not PAIR_CONTAINER_RE.search(target_name):
            if len(pairs) < 2:
                continue
        elif target_name is None and len(pairs) < 2:
            continue
        address_class = "data" if target_name and "ADDR" in target_name.upper() else "function"
        for lineno, va, va_token, name, comment in pairs:
            if not (1 <= lineno <= len(lines)):
                continue
            line = lines[lineno - 1]
            span = _span_in_line(line, va_token)
            name_span = _span_in_line(line, name)
            markers = _markers(comment)
            name_class = _name_class(name)
            guess = name_class == "guess" or "GUESS" in markers
            confidence = (
                "guess" if guess else "generic" if name_class == "generic" else "confirmed"
            )
            _add_ref(
                store,
                _make_ref(
                    source=source,
                    path=path,
                    line=lineno,
                    va=va,
                    token=va_token,
                    span=span,
                    name_span=name_span,
                    kind="label",
                    evidence="ast_rename",
                    strength="strong",
                    confidence=confidence,
                    name_class=name_class,
                    address_class=address_class,
                    markers=markers,
                    proposed_name=name,
                    name_token=name,
                    evidence_node=target_name,
                ),
            )
            coverage["ast_pairs"] += 1


def _scan_text(
    text: str, path: str, source: str, store: dict, coverage: dict
) -> None:
    lines = text.splitlines()
    coverage["lines_scanned"] += len(lines)
    for lineno, line in enumerate(lines, 1):
        if len(line) > MAX_LINE_CHARS:
            coverage["wide_lines_skipped"] += 1
            continue
        markers = _markers(line)
        strong_spans: list[tuple[int, int]] = []
        for match in FUNC_RE.finditer(line):
            va = int(match.group(1), 16)
            strong_spans.append(match.span())
            _add_ref(
                store,
                _make_ref(
                    source=source,
                    path=path,
                    line=lineno,
                    va=va,
                    token=match.group(0),
                    span=match.span(),
                    kind="symbol",
                    evidence="func_token",
                    strength="strong",
                    confidence="generic",
                    name_class="generic",
                    address_class="function",
                    markers=markers,
                ),
            )
        # Textual pairs are a legacy extraction: remake prose anchors loose
        # identifiers to VAs and was a large source of false positives.
        pairs = _textual_pairs(line) if source == "legacy" else []
        for va, va_span, va_token, name, name_span, layout in pairs:
            strong_spans.append(va_span)
            name_class = _name_class(name)
            guess = name_class == "guess" or "GUESS" in markers
            confidence = (
                "guess" if guess else "generic" if name_class == "generic" else "candidate"
            )
            _add_ref(
                store,
                _make_ref(
                    source=source,
                    path=path,
                    line=lineno,
                    va=va,
                    token=va_token,
                    span=va_span,
                    name_span=name_span,
                    kind="label",
                    evidence="va_name_pair",
                    strength="strong",
                    confidence=confidence,
                    name_class=name_class,
                    address_class="unknown",
                    markers=markers,
                    proposed_name=name,
                    name_token=name,
                    pair_layout=layout,
                ),
            )
        bare = 0
        for match in VA_RE.finditer(line):
            if bare >= MAX_BARE_VA_PER_LINE:
                coverage["bare_va_capped"] += 1
                break
            if any(match.span()[0] < end and start < match.span()[1]
                   for start, end in strong_spans):
                continue
            va = int(match.group(1), 16)
            if not BARE_VA_MIN <= va < BARE_VA_MAX:
                coverage["bare_va_out_of_range"] += 1
                continue
            _add_ref(
                store,
                _make_ref(
                    source=source,
                    path=path,
                    line=lineno,
                    va=va,
                    token=match.group(0),
                    span=match.span(),
                    kind="address",
                    evidence="bare_va",
                    strength="weak",
                    confidence="generic",
                    name_class="generic",
                    address_class="unknown",
                    markers=markers,
                    stageable=False,
                    observed_name=_nearby_alias(line, match.span()),
                ),
            )
            bare += 1
    if source == "legacy":
        _extract_ast_refs(text, path, source, store, coverage)


def _fresh_coverage(revision: str | None, git_available: bool) -> dict:
    return {
        "git": git_available,
        "resolved_revision": revision,
        "candidate_files": 0,
        "included_files": 0,
        "skipped": {reason: 0 for reason in SKIP_REASONS},
        "bytes_scanned": 0,
        "lines_scanned": 0,
        "wide_lines_skipped": 0,
        "bare_va_capped": 0,
        "bare_va_out_of_range": 0,
        "bare_va_range": [BARE_VA_MIN, BARE_VA_MAX],
        "ast_files_parsed": 0,
        "ast_syntax_errors": 0,
        "ast_pairs": 0,
        "references_by_evidence": {},
        "references_by_strength": {},
        "notes": [
            "Bare 0x addresses are weak kind='address' hints, capped at four "
            "per line, limited to the pinned code window, sorted after strong "
            "evidence and marked stageable=False (direct staging accepts only "
            "kind 'symbol' or 'label').",
            "Textual VA/name pairs are extracted only for legacy; FUN_/FUNC_ "
            "tokens are indexed for both sources without an address bound.",
            "Data-like names (g_*, CC_*, DAT_*, *_ADDR, data containers, "
            "out-of-code-window VAs) become kind='address' with observed_name "
            "instead of a stageable proposed_name.",
            "References store names, digests, pointers, numbers and fixed "
            "markers only; no source line text is copied.",
            "No reference is verified against the target; accepted is always "
            "false and legacy confidence is never treated as acceptance.",
            "Legacy labels describe a differently identified build; every "
            "address is cross-build evidence until checked against the target.",
        ],
        "conflicting_names": {},
    }


def _worktree_paths(ctx: dict, coverage: dict) -> tuple[list[str], dict[str, str]]:
    if not ctx["available"]:
        paths: list[str] = []
        for dirpath, dirnames, filenames in os.walk(ctx["top"], followlinks=False):
            dirnames[:] = [
                name
                for name in dirnames
                if name not in SKIP_DIRS
                and not os.path.islink(os.path.join(dirpath, name))
            ]
            for filename in filenames:
                full = os.path.join(dirpath, filename)
                if os.path.islink(full):
                    coverage["skipped"]["symlink"] += 1
                    continue
                paths.append(Path(os.path.relpath(full, ctx["top"])).as_posix())
        return paths, {}

    raw = _run_git(
        ctx["top"],
        "ls-files",
        "--cached",
        "--others",
        "--exclude-standard",
        "--full-name",
        "-z",
    )
    paths = [_decode_path(item) for item in raw.split(b"\0") if item]
    index_raw = _run_git(ctx["top"], "ls-files", "--stage", "-z")
    index: dict[str, str] = {}
    for entry in index_raw.split(b"\0"):
        if not entry:
            continue
        header, _, path = entry.partition(b"\t")
        fields = header.split()
        if len(fields) >= 2:
            index[_decode_path(path)] = fields[1].decode("ascii", "replace")
    return paths, index


def _finish(
    source: str,
    revision: str | None,
    tree_mode: str,
    files: dict,
    refs: dict,
    coverage: dict,
) -> dict:
    ordered = sorted(
        refs.values(),
        key=lambda ref: (
            0 if ref["strength"] == "strong" else 1,
            ref["path"],
            ref["line"],
            ref["span"][0],
            ref["va"],
            ref["kind"],
            ref["evidence"],
        ),
    )
    coverage["included_files"] = len(files)
    by_evidence: dict[str, int] = {}
    by_strength: dict[str, int] = {}
    by_kind: dict[str, int] = {}
    for ref in ordered:
        by_evidence[ref["evidence"]] = by_evidence.get(ref["evidence"], 0) + 1
        by_strength[ref["strength"]] = by_strength.get(ref["strength"], 0) + 1
        by_kind[ref["kind"]] = by_kind.get(ref["kind"], 0) + 1
    coverage["references_by_evidence"] = dict(sorted(by_evidence.items()))
    coverage["references_by_strength"] = dict(sorted(by_strength.items()))
    coverage["references_by_kind"] = dict(sorted(by_kind.items()))
    names_by_va: dict[int, set[str]] = {}
    for ref in ordered:
        name = ref.get("proposed_name") or ref.get("observed_name")
        if name:
            names_by_va.setdefault(ref["va"], set()).add(name)
    coverage["conflicting_names"] = {
        format(va, "08X"): sorted(names)
        for va, names in sorted(names_by_va.items())
        if len(names) > 1
    }
    return {
        "source": source,
        "revision": revision,
        "tree_mode": tree_mode,
        "files": dict(sorted(files.items())),
        "references": ordered,
        "coverage": coverage,
    }


def _scan_worktree(root: Path, source: str, ctx: dict) -> dict:
    try:
        revision = _resolve_commit(ctx["top"], None) if ctx["available"] else None
    except ValueError:
        revision = None
    coverage = _fresh_coverage(revision, ctx["available"])
    paths, index = _worktree_paths(ctx, coverage)
    coverage["candidate_files"] = len(paths)
    files: dict[str, dict] = {}
    refs: dict[tuple, dict] = {}
    prefix = ctx["prefix"]
    for rel_repo in sorted(paths):
        if prefix and not (
            rel_repo == prefix or rel_repo.startswith(prefix + "/")
        ):
            coverage["skipped"]["outside_root"] += 1
            continue
        rel = rel_repo[len(prefix) + 1 :] if prefix else rel_repo
        if not rel:
            continue
        parts = rel.split("/")
        if ".git" in parts:
            coverage["skipped"]["git_internal"] += 1
            continue
        full = ctx["top"] / rel_repo
        if os.path.islink(full):
            coverage["skipped"]["symlink"] += 1
            continue
        reason = _text_scope(rel)
        if reason:
            coverage["skipped"][reason] += 1
            continue
        try:
            info = os.lstat(full)
        except OSError:
            coverage["skipped"]["io_error"] += 1
            continue
        if not stat.S_ISREG(info.st_mode):
            coverage["skipped"]["special_file"] += 1
            continue
        if info.st_size > MAX_FILE_BYTES:
            coverage["skipped"]["oversize"] += 1
            continue
        try:
            data = full.read_bytes()
        except OSError:
            coverage["skipped"]["io_error"] += 1
            continue
        if b"\0" in data:
            coverage["skipped"]["binary"] += 1
            continue
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            coverage["skipped"]["decode_error"] += 1
            continue
        files[rel] = {
            "sha256": hashlib.sha256(data).hexdigest(),
            "origin": "worktree",
            "content_blob_sha1": _git_blob_sha1(data),
            "index_blob_sha1": index.get(rel_repo),
            "size_bytes": len(data),
            "line_count": len(text.splitlines()),
        }
        coverage["bytes_scanned"] += len(data)
        _scan_text(text, rel, source, refs, coverage)
    return _finish(source, revision, "worktree", files, refs, coverage)


def _scan_commit(root: Path, source: str, revision: str | None, ctx: dict) -> dict:
    if not ctx["available"]:
        raise ValueError("commit mode requires a Git repository")
    commit = _resolve_commit(ctx["top"], revision)
    coverage = _fresh_coverage(commit, True)
    raw = _run_git(ctx["top"], "ls-tree", "-r", "-z", commit)
    entries: list[tuple[str, str, str, str]] = []
    for item in raw.split(b"\0"):
        if not item:
            continue
        header, _, path = item.partition(b"\t")
        fields = header.split()
        if len(fields) != 3:
            continue
        entries.append(
            (
                fields[0].decode("ascii", "replace"),
                fields[1].decode("ascii", "replace"),
                fields[2].decode("ascii", "replace"),
                _decode_path(path),
            )
        )
    coverage["candidate_files"] = len(entries)
    files: dict[str, dict] = {}
    refs: dict[tuple, dict] = {}
    prefix = ctx["prefix"]
    for mode, obj_type, blob, rel_repo in sorted(entries, key=lambda item: item[3]):
        if mode in ("120000", "160000") or obj_type != "blob":
            coverage["skipped"]["symlink" if mode == "120000" else "special_file"] += 1
            continue
        if prefix and not (
            rel_repo == prefix or rel_repo.startswith(prefix + "/")
        ):
            coverage["skipped"]["outside_root"] += 1
            continue
        rel = rel_repo[len(prefix) + 1 :] if prefix else rel_repo
        if not rel or ".git" in rel.split("/"):
            coverage["skipped"]["git_internal"] += 1
            continue
        reason = _text_scope(rel)
        if reason:
            coverage["skipped"][reason] += 1
            continue
        try:
            data = _run_git(ctx["top"], "cat-file", "blob", blob)
        except GitFailure:
            coverage["skipped"]["io_error"] += 1
            continue
        if len(data) > MAX_FILE_BYTES:
            coverage["skipped"]["oversize"] += 1
            continue
        if b"\0" in data:
            coverage["skipped"]["binary"] += 1
            continue
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            coverage["skipped"]["decode_error"] += 1
            continue
        files[rel] = {
            "sha256": hashlib.sha256(data).hexdigest(),
            "origin": "commit",
            "content_blob_sha1": blob,
            "index_blob_sha1": None,
            "size_bytes": len(data),
            "line_count": len(text.splitlines()),
        }
        coverage["bytes_scanned"] += len(data)
        _scan_text(text, rel, source, refs, coverage)
    return _finish(source, commit, "commit", files, refs, coverage)


def scan_repository(root: Path, source: str, revision: str | None = None) -> dict:
    """Index one source repository in worktree or committed-tree mode.

    ``source`` selects the extraction profile: ``remake`` for FUN/FUNC symbol
    references, ``legacy`` for those plus textual VA/name pairs and structural
    Python RENAMES extraction. ``revision=None`` scans the worktree; otherwise
    the resolved commit is read from Git objects without touching the checkout.
    """
    if source not in ("remake", "legacy"):
        raise ValueError("source must be 'remake' or 'legacy'")
    root = Path(root).resolve()
    if not root.is_dir():
        raise ValueError("root must be an existing directory")
    ctx = _git_context(root)
    if revision is None:
        return _scan_worktree(root, source, ctx)
    return _scan_commit(root, source, revision, ctx)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", required=True, help="repository root to scan")
    parser.add_argument("--source", required=True, choices=("remake", "legacy"))
    parser.add_argument("--revision", help="commit to read instead of the worktree")
    parser.add_argument("--out", help="optional JSON output path")
    args = parser.parse_args(argv)
    result = scan_repository(Path(args.root), args.source, args.revision)
    payload = json.dumps(result, ensure_ascii=False, sort_keys=True, indent=2)
    if args.out:
        Path(args.out).write_text(payload + "\n", encoding="utf-8")
    else:
        print(payload)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
