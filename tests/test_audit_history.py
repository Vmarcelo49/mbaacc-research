import hashlib
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

TOOLS = Path(__file__).resolve().parents[1] / 'tools'
sys.path.insert(0, str(TOOLS))
from audit_history import source_lines


class SourceSnapshotTest(unittest.TestCase):
    def test_worktree_change_is_not_a_valid_citation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            file = root / 'notes.md'
            original = b'one\ntwo\n'
            file.write_bytes(original)
            snap = {'files': {'notes.md': {'origin': 'worktree',
                    'sha256': hashlib.sha256(original).hexdigest()}}}
            self.assertEqual(['one', 'two'], source_lines(root, snap, 'notes.md'))
            file.write_bytes(b'one\nnew\n')
            with self.assertRaisesRegex(ValueError, 'source changed'):
                source_lines(root, snap, 'notes.md')
            with self.assertRaisesRegex(ValueError, 'invalid history path'):
                source_lines(root, snap, '../notes.md')

    def test_commit_citations_ignore_worktree_changes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            def git(*args):
                return subprocess.check_output(['git', '-C', str(root), *args], stderr=subprocess.PIPE)
            git('init', '-q')
            file = root / 'notes.md'
            source = b'old line\n'
            file.write_bytes(source)
            git('add', 'notes.md')
            git('-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.org', 'commit', '-qm', 'Fixture')
            file.write_bytes(b'changed\n')
            snap = {'revision': git('rev-parse', 'HEAD').decode().strip(), 'files': {
                    'notes.md': {'origin': 'commit', 'sha256': hashlib.sha256(source).hexdigest()}}}
            self.assertEqual(['old line'], source_lines(root, snap, 'notes.md'))


if __name__ == '__main__':
    unittest.main()
