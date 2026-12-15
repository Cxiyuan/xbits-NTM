from __future__ import annotations

import subprocess
import unittest
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[2]
HELPER = REPO_ROOT / "poc" / "suricata-rules" / "build_local_provenance.sh"
BUILDER = REPO_ROOT / "poc" / "suricata-rules" / "build_local.sh"


class BuildLocalProvenanceTests(unittest.TestCase):
    def resolve(
        self,
        head: str,
        requested: str = "",
        allow_dirty: str = "0",
        dirty_status: str = "",
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [
                "bash",
                "-c",
                'set -euo pipefail; source "$1"; '
                'resolve_local_build_provenance "$2" "$3" "$4" "$5"',
                "bash",
                str(HELPER),
                head,
                requested,
                allow_dirty,
                dirty_status,
            ],
            check=False,
            text=True,
            capture_output=True,
        )

    def test_clean_head_build_records_clean_source(self) -> None:
        head = "1" * 40
        result = self.resolve(head)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), f"{head}\tfalse")

    def test_dirty_worktree_requires_opt_in_and_is_recorded(self) -> None:
        head = "2" * 40
        rejected = self.resolve(head, dirty_status=" M poc/file")
        self.assertNotEqual(rejected.returncode, 0)
        self.assertIn("working tree is dirty", rejected.stderr)

        allowed = self.resolve(
            head, allow_dirty="1", dirty_status=" M poc/file"
        )
        self.assertEqual(allowed.returncode, 0, allowed.stderr)
        self.assertEqual(allowed.stdout.strip(), f"{head}\ttrue")

    def test_non_head_source_commit_requires_allow_dirty(self) -> None:
        head = "3" * 40
        requested = "4" * 40
        rejected = self.resolve(head, requested=requested)
        self.assertNotEqual(rejected.returncode, 0)
        self.assertIn("--source-commit differs from HEAD", rejected.stderr)

    def test_non_head_source_commit_is_always_recorded_dirty(self) -> None:
        head = "5" * 40
        requested = "6" * 40
        result = self.resolve(head, requested=requested, allow_dirty="1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), f"{requested}\ttrue")

    def test_builder_uses_shared_provenance_resolver(self) -> None:
        text = BUILDER.read_text(encoding="utf-8")
        self.assertIn('source "$SCRIPT_DIR/build_local_provenance.sh"', text)
        self.assertIn("resolve_local_build_provenance", text)


if __name__ == "__main__":
    unittest.main()
