"""Synthetic-repository tests for the read-only source evidence scanner."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tools.source_evidence import scan_repository  # noqa: E402


def git(repo: Path, *args: str) -> str:
    result = subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        capture_output=True,
        text=True,
    )
    return result.stdout.strip()


class SourceEvidenceTests(unittest.TestCase):
    """Build tiny repositories so every path and line is fully known."""

    def new_repo(self) -> Path:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name) / "repo"
        root.mkdir()
        subprocess.run(["git", "init", "-q", str(root)], check=True)
        git(root, "config", "user.email", "test@example.invalid")
        git(root, "config", "user.name", "Test")
        return root

    def write(self, root: Path, rel: str, text: str) -> Path:
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path

    def commit(self, root: Path, message: str = "init") -> str:
        git(root, "add", "-A")
        git(root, "commit", "-q", "-m", message)
        return git(root, "rev-parse", "HEAD")

    def refs_for(self, result: dict, path: str) -> list[dict]:
        return [ref for ref in result["references"] if ref["path"] == path]

    def test_worktree_provenance_and_scope(self) -> None:
        root = self.new_repo()
        self.write(root, ".gitignore", "*.log\n")
        tracked = "Line with FUN_00401230 here\n"
        self.write(root, "docs/a.md", tracked)
        binary = root / "docs" / "b.md"
        binary.parent.mkdir(parents=True, exist_ok=True)
        binary.write_bytes(b"\x00FUN_00401230")
        self.write(root, "docs/c.bin", "FUN_00401230\n")
        os.symlink("a.md", root / "docs" / "link.md")
        head = self.commit(root)
        self.write(root, "tools/new.md", "FUNC_0x46b980\n")
        self.write(root, "ignored.log", "FUN_00401830\n")

        result = scan_repository(root, "remake")
        self.assertEqual(result["source"], "remake")
        self.assertEqual(result["revision"], head)
        self.assertEqual(result["tree_mode"], "worktree")
        self.assertIn("docs/a.md", result["files"])
        self.assertIn("tools/new.md", result["files"])
        for name in ("ignored.log", "docs/link.md", "docs/b.md", "docs/c.bin"):
            self.assertNotIn(name, result["files"])
        record = result["files"]["docs/a.md"]
        self.assertEqual(record["origin"], "worktree")
        self.assertEqual(
            record["sha256"], hashlib.sha256(tracked.encode("utf-8")).hexdigest()
        )
        self.assertRegex(record["content_blob_sha1"], r"^[0-9a-f]{40}$")
        self.assertRegex(record["index_blob_sha1"], r"^[0-9a-f]{40}$")
        self.assertIsNone(result["files"]["tools/new.md"]["index_blob_sha1"])
        self.assertEqual(
            {ref["va"] for ref in self.refs_for(result, "docs/a.md") if ref["evidence"] == "func_token"},
            {0x00401230},
        )
        self.assertEqual(result["coverage"]["skipped"]["symlink"], 1)
        self.assertEqual(result["coverage"]["skipped"]["binary"], 1)

    def test_commit_mode_reads_objects_and_keeps_checkout(self) -> None:
        root = self.new_repo()
        original = "FUN_00401230\n"
        self.write(root, "docs/a.md", original)
        os.symlink("a.md", root / "docs" / "link.md")
        commit = self.commit(root)
        self.write(root, "docs/a.md", "FUN_00456789\n")
        before = git(root, "status", "--porcelain")

        result = scan_repository(root, "remake", commit)
        self.assertEqual(result["revision"], commit)
        self.assertEqual(result["tree_mode"], "commit")
        self.assertEqual(result["files"]["docs/a.md"]["origin"], "commit")
        self.assertEqual(
            result["files"]["docs/a.md"]["sha256"],
            hashlib.sha256(original.encode("utf-8")).hexdigest(),
        )
        self.assertEqual(result["files"]["docs/a.md"]["content_blob_sha1"],
                         git(root, "rev-parse", commit + ":docs/a.md"))
        self.assertNotIn("docs/link.md", result["files"])
        vas = {ref["va"] for ref in result["references"]}
        self.assertIn(0x00401230, vas)
        self.assertNotIn(0x00456789, vas)
        self.assertEqual(git(root, "status", "--porcelain"), before)
        self.assertEqual((root / "docs" / "a.md").read_text(), "FUN_00456789\n")

        short = scan_repository(root, "remake", commit[:8])
        self.assertEqual(short["revision"], commit)
        with self.assertRaises(ValueError):
            scan_repository(root, "remake", "does-not-exist")

    def test_func_tokens_case_insensitive_and_bounded(self) -> None:
        root = self.new_repo()
        text = "\n".join(
            [
                "FUN_00401230",
                "func_0x46b980 note",
                "FUNC_00401770 and fun_401770",
                "FUN_0040123 seven digits",
                "FUN_12345 too short",
                "FUN_004012300 too long",
                "sha256 6d1415ca9573100e86a779ac2f81e9bedd322664e3daeae0229a67d13720310a",
            ]
        ) + "\n"
        self.write(root, "docs/symbols.md", text)
        result = scan_repository(root, "remake")
        tokens = [
            ref
            for ref in self.refs_for(result, "docs/symbols.md")
            if ref["evidence"] == "func_token"
        ]
        self.assertEqual(
            {ref["va"] for ref in tokens},
            {0x00401230, 0x0046B980, 0x00401770, 0x0040123},
        )
        by_line: dict[int, set[str]] = {}
        for ref in tokens:
            by_line.setdefault(ref["line"], set()).add(ref["token"])
        self.assertEqual(by_line[1], {"FUN_00401230"})
        self.assertEqual(by_line[2], {"func_0x46b980"})
        self.assertEqual(by_line[3], {"FUNC_00401770", "fun_401770"})
        self.assertEqual(by_line[4], {"FUN_0040123"})
        self.assertTrue(all(ref["kind"] == "symbol" for ref in tokens))
        self.assertTrue(all(ref["strength"] == "strong" for ref in tokens))
        self.assertTrue(all(ref["accepted"] is False for ref in tokens))
        self.assertEqual(
            tokens[0]["digest"], hashlib.sha256(b"FUN_00401230").hexdigest()
        )

    def test_bare_va_is_weak_and_sorted_below_strong(self) -> None:
        root = self.new_repo()
        self.write(
            root,
            "docs/mixed.md",
            "FUN_00401230\n"
            "0x00401230 and 0x00499999\n"
            "0x00401770 -> mbaa_winmain\n",
        )
        result = scan_repository(root, "legacy")
        weak = [ref for ref in result["references"] if ref["evidence"] == "bare_va"]
        self.assertTrue(weak)
        self.assertTrue(all(ref["strength"] == "weak" for ref in weak))
        self.assertTrue(all(ref["kind"] == "address" for ref in weak))
        self.assertTrue(all(ref["stageable"] is False for ref in weak))
        self.assertIn(0x00499999, {ref["va"] for ref in weak})
        self.assertNotIn("proposed_name", weak[0])
        order = {ref["evidence"]: index for index, ref in enumerate(result["references"])}
        self.assertLess(order["func_token"], order["va_name_pair"])
        self.assertLess(order["va_name_pair"], order["bare_va"])
        self.assertEqual(result["coverage"]["references_by_strength"]["weak"], len(weak))

    def test_legacy_ast_renames_without_execution(self) -> None:
        root = self.new_repo()
        marker = root / "side_effect.txt"
        source = (
            "RENAMES = [\n"
            '    ("0x00401770", "mbaa_winmain", "WinMain"),\n'
            '    ("0x00401830", "mbaa_init_qpc_GUESS", "guess comment"),\n'
            "]\n"
            'PLAYER_ADDRS = [("0x555130", "g_player1", "Player 1")]\n'
            f"with open({str(marker)!r}, 'w') as handle:\n"
            '    handle.write("executed")\n'
        )
        self.write(root, "ghidra/apply.py", source)
        result = scan_repository(root, "legacy")
        self.assertFalse(marker.exists(), "scanner must not import scanned code")
        refs = [
            ref
            for ref in result["references"]
            if ref["evidence"] == "ast_rename"
        ]
        self.assertEqual(len(refs), 3)
        by_va = {ref["va"]: ref for ref in refs}
        self.assertEqual(by_va[0x00401770]["proposed_name"], "mbaa_winmain")
        self.assertEqual(by_va[0x00401770]["line"], 2)
        self.assertEqual(by_va[0x00401770]["confidence"], "confirmed")
        self.assertEqual(by_va[0x00401830]["confidence"], "guess")
        self.assertEqual(by_va[0x00401830]["name_class"], "guess")
        self.assertEqual(by_va[0x555130]["address_class"], "data")
        self.assertEqual(by_va[0x00401770]["evidence_node"], "RENAMES")
        self.assertEqual(by_va[0x555130]["evidence_node"], "PLAYER_ADDRS")
        self.assertTrue(all(ref["accepted"] is False for ref in refs))
        self.assertEqual(by_va[0x00401770]["kind"], "label")
        self.assertTrue(by_va[0x00401770]["stageable"])
        self.assertEqual(by_va[0x555130]["kind"], "address")
        self.assertEqual(by_va[0x555130]["observed_name"], "g_player1")
        self.assertNotIn("proposed_name", by_va[0x555130])
        self.assertFalse(by_va[0x555130]["stageable"])
        self.assertNotIn("guess comment", json.dumps(result))

    def test_legacy_textual_pairs_and_conflicts(self) -> None:
        root = self.new_repo()
        self.write(
            root,
            "docs/notes.md",
            "| Symbol | Address | Name |\n"
            "| --- | --- | --- |\n"
            "| `CC_WINDOW_PROC_ADDR` | `0x40D4C0` | `mbaa_window_proc` |\n"
            "0x0046CA40 -> mbaa_command_input_match_GUESS\n"
            "mbaa_rng_step = 0x00421a80\n"
            "mbaa_frame_parse_AF (0x00409177)\n"
            "0x00409177 | mbaa_frame_parse_AFX\n"
            "CC_D3DX9_OBJ_ADDR @ 0x0076e7d4\n"
            "g_round_state_phase @ 0x00562a6f\n"
            "prefix mbaa_load_ 0x00400000\n"
            "hash 6d1415ca9573100e86a779ac2f81e9bedd322664e3daeae0229a67d13720310a\n",
        )
        result = scan_repository(root, "legacy")
        pairs = [
            ref
            for ref in result["references"]
            if ref["evidence"] == "va_name_pair"
        ]
        by_va: dict[int, list[dict]] = {}
        for ref in pairs:
            by_va.setdefault(ref["va"], []).append(ref)
        self.assertEqual(by_va[0x0040D4C0][0]["proposed_name"], "mbaa_window_proc")
        self.assertEqual(by_va[0x0046CA40][0]["line"], 4)
        self.assertEqual(by_va[0x0046CA40][0]["confidence"], "guess")
        self.assertEqual(by_va[0x00421A80][0]["proposed_name"], "mbaa_rng_step")
        self.assertEqual(by_va[0x00409177][0]["proposed_name"], "mbaa_frame_parse_AF")
        self.assertEqual(by_va[0x00409177][1]["proposed_name"], "mbaa_frame_parse_AFX")
        self.assertTrue(all(ref["accepted"] is False for ref in pairs))
        self.assertTrue(all(ref["pair_layout"] == "text" for ref in pairs))
        self.assertFalse(
            any(ref.get("proposed_name") == "mbaa_load_" for ref in pairs)
        )
        self.assertNotIn(0x6D1415CA9573100E, {ref["va"] for ref in result["references"]})
        self.assertIn("00409177", result["coverage"]["conflicting_names"])

    def test_determinism_no_snippets_and_invalid_inputs(self) -> None:
        root = self.new_repo()
        self.write(
            root,
            "docs/a.md",
            "FUN_00401230 mbaa_winmain @ 0x00401770 distinctive sentinel phrase here\n",
        )
        self.commit(root)
        first = scan_repository(root, "legacy")
        second = scan_repository(root, "legacy")
        self.assertEqual(
            json.dumps(first, sort_keys=True), json.dumps(second, sort_keys=True)
        )
        dumped = json.dumps(first, ensure_ascii=False)
        self.assertNotIn("distinctive sentinel phrase here", dumped)
        self.assertNotIn("content", first["files"]["docs/a.md"])
        with self.assertRaises(ValueError):
            scan_repository(root, "unknown")
        with self.assertRaises(ValueError):
            scan_repository(root / "missing-directory", "legacy")

    def test_remake_has_no_textual_pairs_and_bare_va_is_bounded(self) -> None:
        root = self.new_repo()
        self.write(
            root,
            "docs/remake.md",
            "0x00401770 -> mbaa_winmain\n"
            "0x00450000 0x00765123 0xff000000\n"
            "FUN_00765123 stays indexable above the code window\n",
        )
        result = scan_repository(root, "remake")
        self.assertFalse(
            any(ref["evidence"] == "va_name_pair" for ref in result["references"])
        )
        weak = [ref for ref in result["references"] if ref["evidence"] == "bare_va"]
        self.assertEqual({ref["va"] for ref in weak}, {0x00401770, 0x00450000})
        self.assertTrue(all(ref["kind"] == "address" for ref in weak))
        self.assertEqual(result["coverage"]["bare_va_out_of_range"], 2)
        self.assertIn(
            0x00765123,
            {ref["va"] for ref in result["references"] if ref["evidence"] == "func_token"},
        )

    def test_pair_names_must_be_anchored_code_identifiers(self) -> None:
        root = self.new_repo()
        self.write(
            root,
            "docs/names.md",
            "Description: 0x00401770\n"
            "param_11 = 0x00401830\n"
            "local_11 @ 0x00401900\n"
            "0x00400000 is a bare address in prose\n"
            "camera_calc_x @ 0x0044b1b0\n"
            "mbaa_winmain (0x00401770)\n"
            "ghidra_set_bookmark -> 0x00421a80\n"
            "CC_WINDOW_PROC_ADDR @ 0x0040d4c0\n",
        )
        result = scan_repository(root, "legacy")
        pairs = [ref for ref in result["references"] if ref["evidence"] == "va_name_pair"]
        self.assertEqual({ref["proposed_name"] for ref in pairs}, {"mbaa_winmain"})
        self.assertEqual({ref["va"] for ref in pairs}, {0x00401770})
        aliases = {
            ref["va"]: ref.get("observed_name")
            for ref in result["references"]
            if ref["evidence"] == "bare_va"
        }
        self.assertEqual(aliases.get(0x0044B1B0), "camera_calc_x")
        self.assertEqual(aliases.get(0x00421A80), "ghidra_set_bookmark")
        self.assertEqual(aliases.get(0x0040D4C0), "CC_WINDOW_PROC_ADDR")
        self.assertTrue(
            all(ref["kind"] == "address" for ref in result["references"]
                if ref["evidence"] == "bare_va")
        )

    def test_seed_style_files_are_preserved(self) -> None:
        root = self.new_repo()
        self.write(
            root,
            "local-data/ghidra-seeds.txt",
            "0x46b980\tfunction\tFUN_0046b980\n"
            "0x46ba10\tfunction\tFUN_0046ba10\n",
        )
        result = scan_repository(root, "remake")
        path = "local-data/ghidra-seeds.txt"
        self.assertIn(path, result["files"])
        vas = {
            ref["va"]
            for ref in self.refs_for(result, path)
            if ref["evidence"] == "func_token"
        }
        self.assertTrue({0x46B980, 0x46BA10}.issubset(vas))

    def test_directory_without_git_is_still_scannable(self) -> None:
        root = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: subprocess.run(["rm", "-rf", str(root)], check=False))
        self.write(root, "notes.md", "FUN_00401770\n")
        result = scan_repository(root, "remake")
        self.assertFalse(result["coverage"]["git"])
        self.assertIsNone(result["revision"])
        self.assertEqual(result["tree_mode"], "worktree")
        self.assertEqual({ref["va"] for ref in result["references"]}, {0x00401770})


if __name__ == "__main__":
    unittest.main()
