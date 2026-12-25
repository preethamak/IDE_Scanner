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


    def test_storage_deferral_stops_after_one_signed_submission_without_sleep(self) -> None:
        for status, code, state, retry in (
            (507, "scan_storage_capacity_exceeded", "result_saved", None),
            (429, "daily_read_quota", "processing_completed", "43200"),
            (429, "daily_write_quota", None, "60"),
        ):
            with self.subTest(status=status, code=code):
                body = json.dumps({"code": code, "callback_state": state, "error": "fixture-private-provider-detail"}).encode()
                error = urllib.error.HTTPError(
                    "https://example.invalid/callback", status, "Storage deferred",
                    {"Retry-After": retry} if retry is not None else {}, io.BytesIO(body),
                )
                with (
                    patch.dict(callback_scan.os.environ, {"SCAN_CALLBACK_SECRET": "fixture-secret", "SCAN_CALLBACK_URL": "https://example.invalid/callback", "SCAN_INTERNAL_ALLOWED_HOSTS": "example.invalid"}),
                    patch.object(callback_scan.urllib.request, "urlopen", side_effect=error) as urlopen,
                    patch.object(callback_scan.time, "sleep") as sleep,
                    self.assertRaises(callback_scan.CallbackStorageDeferred) as raised,
                ):
                    callback_scan.submit_callback(b"exact-payload")
                urlopen.assert_called_once()
                self.assertEqual(urlopen.call_args.args[0].data, b"exact-payload")
                sleep.assert_not_called()
                self.assertEqual(raised.exception.code, code)
                self.assertEqual(raised.exception.callback_state, state)
                self.assertEqual(raised.exception.retry_after_seconds, int(retry) if retry else None)
                self.assertNotIn("fixture-private-provider-detail", str(raised.exception))

    def test_unknown_or_truncated_429_preserves_ordinary_bounded_retry(self) -> None:
        for body in (b'{"code":"rate_limited"}', b'{"code":"scan_storage_capacity_exceeded"}',
                     b'{"code":"daily_read_quota","padding":"' + b"x" * 3000 + b'"}', b"gateway HTML", b"[" * 1000 + b"]" * 1000,
                     b'{"code":"rate_limited","code":"daily_read_quota"}',
                     b'{"code":"daily_read_quota","nested":{"x":1,"x":2}}',
                     b'{"code":"daily_read_quota","value":NaN}',
                     b'{"code":"daily_read_quota","value":Infinity}',
                     b'{"code":"daily_read_quota","value":1e9999}'):
            with self.subTest(body=body[:35]):
                fp = io.BytesIO(body)
                error = urllib.error.HTTPError("https://example.invalid/callback", 429, "Too many requests",
                                               {"Retry-After": "86400"}, fp)
                response = MagicMock()
                response.__enter__.return_value.read.return_value = b'{"scan_id":"fixture"}'
                with (
                    patch.dict(callback_scan.os.environ, {"SCAN_CALLBACK_SECRET": "fixture-secret", "SCAN_CALLBACK_URL": "https://example.invalid/callback", "SCAN_INTERNAL_ALLOWED_HOSTS": "example.invalid"}),
                    patch.object(callback_scan.urllib.request, "urlopen", side_effect=[error, response]) as urlopen,
                    patch.object(callback_scan.time, "sleep") as sleep,
                    patch.object(fp, "read", wraps=fp.read) as read,
                ):
                    self.assertEqual(callback_scan.submit_callback(b"exact-payload"), '{"scan_id":"fixture"}')
                self.assertEqual(urlopen.call_count, 2)
                sleep.assert_called_once_with(2)
                read.assert_called_once_with(callback_scan.MAX_CALLBACK_ERROR_BYTES + 1)

    def test_deferral_does_not_trust_unbounded_reset_or_arbitrary_state(self) -> None:
        for retry_after in (None, "", "0", "-1", "86401", "1e6", "99999999999999", "tomorrow"):
            deferred = callback_scan.storage_deferral(
                429, b'{"code":"daily_read_quota","callback_state":"fixture-private-state"}', retry_after,
            )
            self.assertIsNotNone(deferred)
            self.assertIsNone(deferred.retry_after_seconds)
            self.assertIsNone(deferred.callback_state)
            self.assertNotIn("fixture-private-state", str(deferred))
        self.assertIsNone(callback_scan.storage_deferral(503, b'{"code":"daily_read_quota"}', "60"))


    def test_redirected_response_cannot_trigger_storage_deferral_on_another_endpoint(self) -> None:
        configured = "https://example.invalid/callback?scope=one"
        for redirected in (
            "https://example.invalid/other?scope=one",
            "https://example.invalid/callback?scope=two",
        ):
            with self.subTest(redirected=redirected):
                error = urllib.error.HTTPError(
                    redirected, 429, "Too many requests", {"Retry-After": "43200"},
                    io.BytesIO(b'{"code":"daily_read_quota"}'),
                )
                response = MagicMock()
                response.__enter__.return_value.read.return_value = b'{"scan_id":"fixture"}'
                with (
                    patch.dict(callback_scan.os.environ, {"SCAN_CALLBACK_SECRET": "fixture-secret", "SCAN_CALLBACK_URL": configured, "SCAN_INTERNAL_ALLOWED_HOSTS": "example.invalid"}),
                    patch.object(callback_scan.urllib.request, "urlopen", side_effect=[error, response]) as urlopen,
                    patch.object(callback_scan.time, "sleep") as sleep,
                ):
                    self.assertEqual(callback_scan.submit_callback(b"exact-payload"), '{"scan_id":"fixture"}')
                self.assertEqual(urlopen.call_count, 2)
                sleep.assert_called_once_with(2)

    def test_endpoint_identity_normalizes_origin_but_preserves_path_and_query(self) -> None:
        configured = "https://EXAMPLE.invalid:443/callback?scope=one"
        self.assertTrue(callback_scan.same_callback_endpoint(configured, "https://example.invalid/callback?scope=one"))
        for response_url in (
            "https://example.invalid/callback?scope=two", "https://example.invalid/callback/",
            "https://example.invalid/other?scope=one", "https://other.invalid/callback?scope=one",
            "http://example.invalid/callback?scope=one", "https://example.invalid:444/callback?scope=one", "https://example.invalid:0/callback?scope=one",
            "https://user@example.invalid/callback?scope=one",
        ):
            self.assertFalse(callback_scan.same_callback_endpoint(configured, response_url))

    def test_exact_endpoint_507_defers_but_redirected_507_retains_existing_nonretry_error(self) -> None:
        configured = "https://example.invalid/callback"
        error = urllib.error.HTTPError("https://example.invalid/other", 507, "Storage unavailable", {},
                                      io.BytesIO(b'{"code":"scan_storage_capacity_exceeded"}'))
        with (
            patch.dict(callback_scan.os.environ, {"SCAN_CALLBACK_SECRET": "fixture-secret", "SCAN_CALLBACK_URL": configured, "SCAN_INTERNAL_ALLOWED_HOSTS": "example.invalid"}),
            patch.object(callback_scan.urllib.request, "urlopen", side_effect=error) as urlopen,
            patch.object(callback_scan.time, "sleep") as sleep,
            self.assertRaises(RuntimeError) as raised,
        ):
            callback_scan.submit_callback(b"exact-payload")
        self.assertNotIsInstance(raised.exception, callback_scan.CallbackStorageDeferred)
        urlopen.assert_called_once()
        sleep.assert_not_called()
