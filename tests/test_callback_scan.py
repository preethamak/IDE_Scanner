import io
import unittest
from unittest.mock import MagicMock, patch
import urllib.error
import gzip
import json
import os
import sys
import shutil
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory

from scripts import callback_scan


class CallbackScanTests(unittest.TestCase):
    def test_callback_wrapper_contains_validated_target_platform(self) -> None:
        with TemporaryDirectory() as tmp:
            bundle = Path(tmp) / "bundle.json"
            bundle.write_text('{"extensions":[]}', encoding="utf-8")
            environment = {"SCAN_JOB_ID": "job-1", "SCAN_TARGET_PLATFORM": "Darwin-X64"}
            with patch.dict(os.environ, environment, clear=True), patch.object(
                sys, "argv", ["callback_scan.py", str(bundle)]
            ), patch.object(callback_scan, "submit_callback", return_value="ok") as submit:
                self.assertEqual(callback_scan.main(), 0)
            wrapper = json.loads(gzip.decompress(submit.call_args.args[0]))
            self.assertEqual(wrapper["target_platform"], "darwin-x64")
            self.assertEqual(wrapper["bundle"], {"extensions": []})
            self.assertNotIn("prepared_report_objects", wrapper)

    @unittest.skipUnless(shutil.which("node"), "Node runtime required for opt-in prepared contract")
    def test_opt_in_callback_contains_verified_candidates_and_original_bundle(self) -> None:
        bundle_value = {"metadata": {"profile": "deep"}, "extensions": [{
            "extension_id": "fixture.example", "version": "1.0.0",
            "findings": [{"rule_id": "fixture", "evidence": {"raw": "not in public stored report"}}],
            "artifact_inventory": {"source_previews": [{"path": "src/a.js", "content": "fixture ⚙️"}]}
        }]}
        with TemporaryDirectory() as tmp:
            bundle = Path(tmp) / "bundle.json"
            bundle.write_text(json.dumps(bundle_value), encoding="utf-8")
            environment = {"SCAN_JOB_ID": "job-1", "SCAN_PURPOSE": "public_intelligence",
                           "SCAN_PREPARE_REPORT_OBJECTS": "1", "PATH": os.environ.get("PATH", os.defpath)}
            with patch.dict(os.environ, environment, clear=True), patch.object(callback_scan, "submit_callback", return_value="ok") as submit:
                self.assertEqual(callback_scan.main([str(bundle)]), 0)
            wrapper = json.loads(gzip.decompress(submit.call_args.args[0]))
            self.assertEqual(wrapper["bundle"], bundle_value)
            self.assertNotIn("scan_purpose", wrapper)
            prepared = wrapper["prepared_report_objects"]
            self.assertEqual(prepared["format"], "abscissa-prepared-report-objects-v1")
            import base64
            import hashlib
            raw = gzip.decompress(base64.b64decode(prepared["report"]["gzip_base64"]))
            self.assertEqual(hashlib.sha256(raw).hexdigest(), prepared["report"]["raw_sha256"])
            self.assertEqual(len(raw), prepared["report"]["raw_bytes"])
            detail = json.loads(raw)["extensions"][0]
            self.assertNotIn("evidence", detail["findings"][0])
            self.assertNotIn("source_previews", detail["artifact_inventory"])
            preview = prepared["previews"][0]
            self.assertEqual(preview["path"], "src/a.js")
            self.assertEqual(json.loads(gzip.decompress(base64.b64decode(preview["gzip_base64"]))), "fixture ⚙️")

    def test_prepared_mode_requires_known_claim_purpose_without_network(self) -> None:
        with TemporaryDirectory() as tmp:
            bundle = Path(tmp) / "bundle.json"
            bundle.write_text('{"extensions":[]}', encoding="utf-8")
            with patch.dict(os.environ, {"SCAN_JOB_ID": "job-1", "SCAN_PREPARE_REPORT_OBJECTS": "1", "SCAN_PURPOSE": "unknown"}, clear=True), patch.object(
                callback_scan, "submit_callback"
            ) as submit, self.assertRaisesRegex(RuntimeError, "known claim scan purpose"):
                callback_scan.main([str(bundle)])
            submit.assert_not_called()

    def test_prepared_helper_does_not_inherit_callback_secret(self) -> None:
        fake = subprocess.CompletedProcess(args=[], returncode=0, stdout=b'{"format":"abscissa-prepared-report-objects-v1"}', stderr=b"")
        with patch.dict(os.environ, {"PATH": "/fixture/bin", "SCAN_CALLBACK_SECRET": "private", "SCAN_RUNNER_SECRET": "private"}, clear=True), patch.object(
            callback_scan.subprocess, "run", return_value=fake
        ) as invoke:
            callback_scan.prepare_report_objects({"extensions": []}, "benchmark")
        env = invoke.call_args.kwargs["env"]
        self.assertEqual(env, {"PATH": "/fixture/bin"})

    def test_opt_in_transport_bounds_fail_closed_without_truncation(self) -> None:
        value = {"job_id": "job-1", "bundle": {"extensions":[]}, "prepared_report_objects": {}}
        with patch.object(callback_scan, "MAX_DECODED_CALLBACK_BYTES", 10), self.assertRaisesRegex(RuntimeError, "decoded transport bound"):
            callback_scan.encoded_payload(value)
        with patch.object(callback_scan, "MAX_CALLBACK_BYTES", 10), self.assertRaisesRegex(RuntimeError, "compressed transport bound"):
            callback_scan.encoded_payload(value)

    def test_callback_rejects_invalid_target_platform(self) -> None:
        with patch.dict(os.environ, {"SCAN_JOB_ID": "job-1", "SCAN_TARGET_PLATFORM": "x\nevil=y"}, clear=True), patch.object(
            callback_scan, "submit_callback"
        ) as submit, self.assertRaisesRegex(RuntimeError, "target platform"):
            callback_scan.main()
        submit.assert_not_called()
    def test_retries_transient_upstream_failure(self) -> None:
        transient = urllib.error.HTTPError(
            "https://example.invalid/callback",
            503,
            "Service unavailable",
            {},
            io.BytesIO(b"temporary outage"),
        )
        response = MagicMock()
        response.__enter__.return_value.read.return_value = b'{"scan_id":"scan-1"}'

        with (
            patch.dict(callback_scan.os.environ, {"SCAN_CALLBACK_SECRET": "secret", "SCAN_CALLBACK_URL": "https://example.invalid/callback", "SCAN_INTERNAL_ALLOWED_HOSTS": "example.invalid"}),
            patch.object(callback_scan.urllib.request, "urlopen", side_effect=[transient, response]) as urlopen,
            patch.object(callback_scan.time, "sleep") as sleep,
        ):
            result = callback_scan.submit_callback(b"payload")

        self.assertEqual(result, '{"scan_id":"scan-1"}')
        self.assertEqual(urlopen.call_count, 2)
        sleep.assert_called_once_with(2)

    def test_recognizes_legacy_wrapped_supabase_520_as_transient(self) -> None:
        detail = "gateway.supabase.co | 520: Web server is returning an unknown error"

        self.assertTrue(callback_scan.is_retryable_http_error(422, detail))

    def test_does_not_retry_semantic_rejection(self) -> None:
        rejected = urllib.error.HTTPError(
            "https://example.invalid/callback",
            422,
            "Unprocessable Entity",
            {},
            io.BytesIO(b"invalid scan bundle"),
        )

        with (
            patch.dict(callback_scan.os.environ, {"SCAN_CALLBACK_SECRET": "secret", "SCAN_CALLBACK_URL": "https://example.invalid/callback", "SCAN_INTERNAL_ALLOWED_HOSTS": "example.invalid"}),
            patch.object(callback_scan.urllib.request, "urlopen", side_effect=rejected) as urlopen,
            patch.object(callback_scan.time, "sleep") as sleep,
            self.assertRaisesRegex(RuntimeError, "HTTP 422"),
        ):
            callback_scan.submit_callback(b"payload")

        urlopen.assert_called_once()
        sleep.assert_not_called()
