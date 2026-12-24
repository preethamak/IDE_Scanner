import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts.callback_receipt import bundle_digest, receipt_path, resolve_replay_contract, write_callback_receipt
from scripts import replay_scan_callback

JOB_ID = "550e8400-e29b-41d4-a716-446655440000"
OTHER_ID = "650e8400-e29b-41d4-a716-446655440000"


class CallbackReceiptTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.bundle = Path(self.tmp.name) / f"{JOB_ID}.json"
        self.bundle.write_text('{"extensions":[]}', encoding="utf-8")

    def tearDown(self):
        self.tmp.cleanup()

    def receipt(self):
        write_callback_receipt(self.bundle, {"id": JOB_ID, "scan_purpose": "public_intelligence", "target_platform": "linux-x64"}, "a"*40)

    def test_prepared_replay_inherits_exact_original_claim_and_digest(self):
        self.receipt()
        data = json.loads(receipt_path(self.bundle).read_text())
        self.assertEqual(data["bundle_sha256"], bundle_digest(self.bundle))
        self.assertEqual(data["scanner_build"], "a"*40)
        self.assertEqual(resolve_replay_contract(self.bundle, JOB_ID, prepared=True), ("public_intelligence", "linux-x64"))
        with self.assertRaisesRegex(ValueError, "differs from original"):
            resolve_replay_contract(self.bundle, JOB_ID, explicit_purpose="user_request", prepared=True)
        with self.assertRaisesRegex(ValueError, "differs from original"):
            resolve_replay_contract(self.bundle, JOB_ID, explicit_platform="darwin-x64")
        with self.assertRaisesRegex(ValueError, "exact stored bundle"):
            resolve_replay_contract(self.bundle, OTHER_ID, prepared=True)

    def test_legacy_artifact_default_remains_legacy_and_prepared_requires_original_purpose(self):
        self.assertEqual(resolve_replay_contract(self.bundle, JOB_ID), ("", ""))
        self.assertEqual(resolve_replay_contract(self.bundle, JOB_ID, explicit_platform="linux-x64"), ("", "linux-x64"))
        with self.assertRaisesRegex(ValueError, "verified original"):
            resolve_replay_contract(self.bundle, JOB_ID, prepared=True)
        self.assertEqual(resolve_replay_contract(self.bundle, JOB_ID, explicit_purpose="benchmark", prepared=True), ("benchmark", ""))

    def test_corrupt_receipt_or_modified_bundle_never_reaches_callback(self):
        self.receipt()
        self.bundle.write_text('{"extensions":[{}]}', encoding="utf-8")
        with patch.dict(os.environ, {"SCAN_JOB_ID": JOB_ID, "SCAN_PREPARE_REPORT_OBJECTS": "1"}, clear=True), patch.object(
            replay_scan_callback.callback_scan, "main"
        ) as callback, self.assertRaisesRegex(ValueError, "exact stored bundle"):
            replay_scan_callback.main([str(self.bundle)])
        callback.assert_not_called()

    def test_replay_passes_exact_receipt_purpose_through_existing_signed_callback(self):
        self.receipt()
        seen = []
        def invoke(args):
            seen.append((args, os.environ.get("SCAN_PURPOSE"), os.environ.get("SCAN_TARGET_PLATFORM")))
            return 0
        with patch.dict(os.environ, {"SCAN_JOB_ID": JOB_ID, "SCAN_PREPARE_REPORT_OBJECTS": "1", "SCAN_PURPOSE": "unknown"}, clear=True), patch.object(
            replay_scan_callback.callback_scan, "main", side_effect=invoke
        ):
            self.assertEqual(replay_scan_callback.main([str(self.bundle)]), 0)
            self.assertEqual(os.environ["SCAN_PURPOSE"], "unknown")
        self.assertEqual(seen, [([str(self.bundle)], "public_intelligence", "linux-x64")])

    def test_workflow_requires_explicit_prepared_replay_without_changing_default(self):
        workflow = (Path(__file__).parents[1] / ".github/workflows/retry-scan-callback.yml").read_text(encoding="utf-8")
        self.assertIn("default: legacy", workflow)
        self.assertIn("SCAN_PURPOSE: ${{ inputs.scan_purpose }}", workflow)
        self.assertIn("inputs.callback_protocol == 'prepared'", workflow)
        self.assertIn('python scripts/replay_scan_callback.py "$bundle"', workflow)
        self.assertIn("SCAN_CALLBACK_SECRET: ${{ secrets.SCAN_CALLBACK_SECRET }}", workflow)


if __name__ == "__main__":
    unittest.main()
