import json
import subprocess
import unittest
from unittest.mock import patch

from scripts.select_scanner_release import select_scanner_release, verified_main_ancestor

OLD = "a" * 40
NEW = "b" * 40


class ScannerReleasePinTests(unittest.TestCase):
    def test_scheduled_pin_never_follows_main_without_explicit_selection(self):
        selected = []
        def verify(sha):
            selected.append(sha)
            return True
        self.assertEqual(select_scanner_release("", OLD, verify), OLD)
        self.assertEqual(selected, [OLD])
        with self.assertRaisesRegex(RuntimeError, "Set SCAN_RELEASE_BUILD"):
            select_scanner_release("", "", verify)
        self.assertEqual(selected, [OLD])

    def test_explicit_dispatch_takes_precedence_but_incompatible_or_invalid_never_falls_back(self):
        selected = []
        def verify(sha):
            selected.append(sha)
            return sha == NEW
        self.assertEqual(select_scanner_release(NEW, OLD, verify), NEW)
        self.assertEqual(select_scanner_release(NEW, "", verify), NEW)
        with self.assertRaisesRegex(RuntimeError, "full lowercase"):
            select_scanner_release("main", OLD, verify)
        with self.assertRaisesRegex(RuntimeError, "not a verified ancestor"):
            select_scanner_release(OLD, NEW, verify)
        self.assertEqual(selected, [NEW, NEW, OLD])

    def test_read_only_compare_checks_exact_main_ancestry(self):
        repo = "preethamak/IDE_Scanner"
        data = {"status": "ahead", "behind_by": 0, "merge_base_commit": {"sha": OLD}}
        response = subprocess.CompletedProcess(args=[], returncode=0, stdout=json.dumps(data), stderr="")
        with patch("scripts.select_scanner_release.subprocess.run", return_value=response) as run:
            self.assertTrue(verified_main_ancestor(repo, OLD))
            self.assertEqual(run.call_args.args[0], ["gh", "api", f"repos/{repo}/compare/{OLD}...main"])
        data["behind_by"] = 1
        with patch("scripts.select_scanner_release.subprocess.run", return_value=subprocess.CompletedProcess(args=[], returncode=0, stdout=json.dumps(data), stderr="")):
            self.assertFalse(verified_main_ancestor(repo, OLD))
        with patch("scripts.select_scanner_release.subprocess.run", side_effect=subprocess.TimeoutExpired("gh", 30)):
            self.assertFalse(verified_main_ancestor(repo, OLD))
        with patch("scripts.select_scanner_release.subprocess.run") as run:
            self.assertFalse(verified_main_ancestor(repo, "main"))
            self.assertFalse(verified_main_ancestor("../evil", OLD))
            run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
