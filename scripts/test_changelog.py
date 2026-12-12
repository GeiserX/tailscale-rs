"""Exercise the same stdin/stdout interface used by release-please.yml."""

from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().with_name("changelog.py")
HISTORY = "# Changelog\n\n## Unreleased\n\n### Features\n\n* A historical note.\n\n"
CURRENT = "## [0.65.0](compare/v0.64.0...v0.65.0) (2026-12-12)\n\n### Features\n\n* Summary (#8)\n\n"
OLD = "## [0.64.0](compare/v0.63.0...v0.64.0) (2026-12-11)\n\n* Older change.\n"
LOG = HISTORY + CURRENT + OLD
ASSEMBLE = ("assemble", "0.65.0", "--previous", "0.64.0")


class ChangelogTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.pending = self.root / "changelog.d"
        self.pending.mkdir()
        self.add("README.md", "# Instructions")

    def add(self, name, text):
        (self.pending / name).write_text(text, encoding="utf-8")

    def run_script(self, *args, text=LOG, success=True):
        result = subprocess.run(
            [sys.executable, "-I", str(SCRIPT), *args],
            input=text, text=True, capture_output=True, cwd=self.root,
        )
        if success:
            self.assertEqual(result.returncode, 0, result.stderr)
        else:
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout, "")
        return result.stdout

    def test_assemble_and_publish_only_current_version(self):
        self.add("z.md", "* Last\n")
        self.add("a.md", "* First\n  * Migration step\n")
        preview = self.run_script("preview")
        self.assertEqual(preview, "* First\n  * Migration step\n* Last\n")
        log = self.run_script(*ASSEMBLE)
        self.assertTrue(log.startswith(HISTORY + CURRENT))
        self.assertTrue(log.endswith(OLD))
        self.assertEqual(self.run_script(*ASSEMBLE, text=log), log)
        notes = self.run_script("notes", "0.65.0", text=log)
        self.assertEqual(notes, CURRENT + "### Change details\n\n" + preview)

    def test_standing_pr_picks_up_corrections_and_deletions(self):
        self.add("entry.md", "* First draft")
        log = self.run_script(*ASSEMBLE)
        self.add("entry.md", "* Corrected")
        log = self.run_script(*ASSEMBLE, text=log)
        self.assertNotIn("First draft", log)
        self.assertEqual(log.count("Corrected"), 1)
        (self.pending / "entry.md").unlink()
        self.assertEqual(self.run_script(*ASSEMBLE, text=log), LOG)

    def test_patch_release_does_not_republish_previous_fragments(self):
        self.add("entry.md", "* Only once")
        log = self.run_script(*ASSEMBLE)
        (self.pending / "entry.md").unlink()
        patch = "### [0.65.1](compare/v0.65.0...v0.65.1)\n\n### Bug Fixes\n\n* Fix\n\n"
        text = log.replace(HISTORY, HISTORY + patch)
        args = ("assemble", "0.65.1", "--previous", "0.65.0")
        self.assertEqual(self.run_script(*args, text=text), text)
        self.assertEqual(self.run_script("notes", "0.65.1", text=text), "")
        self.add("new.md", "- New details")
        updated = self.run_script(*args, text=text)
        self.assertTrue(updated.endswith(log[len(HISTORY):]))
        self.assertEqual(self.run_script("notes", "0.65.1", text=updated),
                         patch + "### Change details\n\n- New details\n")

    def test_refuse_stale_or_missing_release(self):
        self.add("pending.md", "* Pending")
        self.run_script(*ASSEMBLE, text=HISTORY + OLD, success=False)
        self.run_script("assemble", "0.65.0", "--previous", "0.65.0", success=False)
        self.run_script("notes", "0.64.0", success=False)

    def test_shell_comments_in_fenced_examples(self):
        for fence in ("```", "~~~~"):
            with self.subTest(fence=fence):
                entry = f"* Update the client\n\n  {fence}sh\n  # explanation\n  echo ok\n  {fence}"
                self.add("example.md", entry)
                self.assertEqual(self.run_script("preview"), entry + "\n")
                log = self.run_script(*ASSEMBLE)
                self.assertIn(entry, self.run_script("notes", "0.65.0", text=log))
                self.add("example.md", entry + "\n  ## Real heading")
                self.run_script("preview", success=False)

    def test_fence_starting_on_the_bullet_line(self):
        entry = "- ~~~sh\n  # example\n  ~~~"
        self.add("example.md", entry)
        self.assertEqual(self.run_script("preview"), entry + "\n")

    def test_fence_requires_a_matching_close(self):
        for close in ("```", "~~~~", "```` trailing"):
            with self.subTest(close=close):
                self.add("example.md", f"* Example\n  ````sh\n  echo ok\n  {close}")
                self.run_script("preview", success=False)
        self.add("example.md", "* Example\n  ````sh\n  ```\n  # comment\n  `````")
        self.run_script("preview")

    def test_refuse_bad_fragments(self):
        for entry in ("", "plain text", "* One\n## [1.2.3]", "* <!-- changelog.d -->"):
            with self.subTest(entry=entry):
                self.add("bad.md", entry)
                self.run_script(*ASSEMBLE, success=False)
        self.add("bad.md", "* Example\n  ~~~\n## [1.2.3]\n  ~~~")
        self.run_script(*ASSEMBLE, success=False)
        (self.pending / "bad.md").unlink()
        (self.pending / "bad.md").symlink_to("README.md")
        self.run_script(*ASSEMBLE, success=False)


if __name__ == "__main__":
    unittest.main()
