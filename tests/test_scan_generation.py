"""Offline generation counterpart contract; every HTTP/acquisition path mocked."""
from __future__ import annotations

import gzip
import hashlib
import hmac
import json
import os
import tempfile
import unittest
import urllib.error
import urllib.request
from io import BytesIO
from pathlib import Path
from unittest.mock import patch

from scripts import callback_receipt, callback_scan, claim_scan, enqueue_scan, replay_scan_callback, run_scan_worker, scan_generation

GEN = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
OLD = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
JOB = "550e8400-e29b-41d4-a716-446655440000"
OTHER_JOB = "650e8400-e29b-41d4-a716-446655440000"
SCAN = "750e8400-e29b-41d4-a716-446655440000"
ATTEMPT = {"attempt_count": 1, "runner_id": "github-actions", "github_run_id": 7, "scanner_build": "a" * 40}
WORKER_ATTEMPT = {**ATTEMPT, "runner_id": "github-actions-0"}
ORIGIN = scan_generation.STAGING_ORIGIN
ENDPOINTS = scan_generation.ENDPOINTS


class Response:
    def __init__(self, endpoint, payload=None, status=200, raw=None):
        self.endpoint = endpoint
        self.body = raw if raw is not None else json.dumps(payload or {}).encode()
        self.status = status
        self.read_calls = []

    def geturl(self):
        return self.endpoint

    def read(self, limit=-1):
        self.read_calls.append(limit)
        return self.body if limit < 0 else self.body[:limit]

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False


def environment(**updates):
    return {
        "SCAN_GENERATION_ORIGIN": ORIGIN,
        "SCAN_GENERATION_ID": GEN,
        "SCAN_INTERNAL_ALLOWED_HOSTS": "testui.abscissa.dev",
        "SCAN_CLAIM_URLS": ENDPOINTS["claim"],
        "SCAN_ENQUEUE_URL": ENDPOINTS["enqueue"],
        "SCAN_CALLBACK_URL": ENDPOINTS["callback"],
        "SCAN_RUNNER_SECRET": "fixture-runner-not-real",
        "SCAN_CALLBACK_SECRET": "fixture-signature-not-real",
        "SCAN_GITHUB_SHA": "a" * 40,
        "SCAN_GITHUB_RUN_ID": "7",
        "IDE_SCANNER_BUILD_SHA": "a" * 40,
        "SCAN_EXTENSION_ID": "publisher.extension",
        "SCAN_EXTENSION_VERSION": "1.0.0",
        "SCAN_PURPOSE": "public_intelligence",
        "SCAN_TARGET_PLATFORM": "linux-x64",
        "SCAN_JOB_ID": JOB,
        "SCAN_EMPTY_CLAIM_RETRIES": "0",
        "SCAN_JOBS_PER_WORKER": "1",
        **updates,
    }


def claimed(**updates):
    return {
        "id": JOB, "extension_id": "publisher.extension", "version": "1.0.0",
        "scan_purpose": "public_intelligence", "target_platform": "linux-x64", "registry": "vs-marketplace",
        "callback_url": ENDPOINTS["callback"], "scan_generation": GEN, "scan_attempt": ATTEMPT,
        **updates,
    }


def fixture_bundle():
    return {"extensions": [{"extension_id": "publisher.extension", "version": "1.0.0", "artifact_identity": {"extension_id": "publisher.extension", "version": "1.0.0", "target_platform": "linux-x64", "sha256": "a"*64, "registry": "vs-marketplace", "requested_registry": "vs-marketplace", "requested_target_platform": "linux-x64", "original_registry_artifact": False}}]}


def enqueued(**updates):
    return {"scan_generation": GEN, "jobs": [{
        "id": JOB, "extension_id": "publisher.extension", "version": "1.0.0",
        "scan_purpose": "public_intelligence", "status": "queued",
    }], **updates}


class GenerationTransportTests(unittest.TestCase):
    def test_partial_invalid_or_unverified_mode_never_guesses_legacy(self):
        with patch.dict(os.environ, {}, clear=True):
            self.assertIsNone(scan_generation.configured_generation())
        for updates in [
            {"SCAN_GENERATION_ORIGIN": "https://abscissa.dev"},
            {"SCAN_GENERATION_ORIGIN": ORIGIN + "/"},
            {"SCAN_GENERATION_ID": ""},
            {"SCAN_GENERATION_ID": GEN + "\n"},
            {"SCAN_GENERATION_ID": GEN.upper()},
            {"SCAN_GENERATION_ID": "unknown"},
            {"SCAN_INTERNAL_ALLOWED_HOSTS": "abscissa.dev,testui.abscissa.dev"},
            {"SCAN_PREPARE_REPORT_OBJECTS": "1"},
        ]:
            with self.subTest(updates=updates), patch.dict(os.environ, environment(**updates), clear=True):
                with self.assertRaises(scan_generation.GenerationProtocolError):
                    scan_generation.configured_generation()
        with patch.dict(os.environ, {"SCAN_GENERATION_ID": GEN}, clear=True):
            with self.assertRaises(scan_generation.GenerationProtocolError):
                scan_generation.configured_generation()

    def test_enqueue_echo_and_claim_route_include_exact_generation(self):
        with patch.dict(os.environ, environment(), clear=True), patch(
            "urllib.request.urlopen", return_value=Response(ENDPOINTS["enqueue"], enqueued())
        ) as open_url, patch.object(enqueue_scan, "write_outputs") as outputs:
            self.assertEqual(enqueue_scan.main(), 0)
            request = open_url.call_args.args[0]
            self.assertEqual(request.full_url, ENDPOINTS["enqueue"])
            self.assertEqual(json.loads(request.data)["scan_generation"], GEN)
            self.assertEqual(request.get_header("Authorization"), "Bearer fixture-runner-not-real")
            outputs.assert_called_once_with({"has_job": "true", "job_id": JOB, "scan_generation": GEN})
        with patch.dict(os.environ, environment(), clear=True), patch(
            "urllib.request.urlopen", return_value=Response(ENDPOINTS["claim"], claimed())
        ) as open_url, patch.object(claim_scan, "write_outputs") as outputs:
            self.assertEqual(claim_scan.main(), 0)
            request = open_url.call_args.args[0]
            self.assertEqual(request.full_url, ENDPOINTS["claim"])
            self.assertEqual(json.loads(request.data)["scan_generation"], GEN)
            self.assertEqual(outputs.call_args.args[0]["scan_generation"], GEN)
            self.assertEqual(outputs.call_args.args[0]["callback_url"], ENDPOINTS["callback"])

    def test_production_or_fallback_routes_rejected_before_bearer_request(self):
        for updates, call in [
            ({"SCAN_ENQUEUE_URL": "https://abscissa.dev/api/internal/scan-jobs/enqueue"}, enqueue_scan.main),
            ({"SCAN_ENQUEUE_URL": ENDPOINTS["enqueue"] + "?fallback=1"}, enqueue_scan.main),
            ({"SCAN_CLAIM_URLS": "https://abscissa.dev/api/internal/scan-jobs/claim"}, claim_scan.main),
            ({"SCAN_CLAIM_URLS": ENDPOINTS["claim"] + ",https://abscissa.dev/api/internal/scan-jobs/claim"}, claim_scan.main),
            ({"SCAN_CLAIM_URL": "https://abscissa.dev/api/internal/scan-jobs/claim"}, claim_scan.main),
            ({"SCAN_CALLBACK_URL": "https://abscissa.dev/api/internal/scan-results"}, lambda: callback_scan.main([])),
            ({"SCAN_CALLBACK_URL": ORIGIN + "/wrong-path"}, lambda: callback_scan.main([])),
        ]:
            with self.subTest(updates=updates), patch.dict(os.environ, environment(**updates), clear=True), patch(
                "urllib.request.urlopen"
            ) as open_url:
                with self.assertRaises(scan_generation.GenerationProtocolError):
                    call()
                open_url.assert_not_called()

    def test_stale_or_malformed_returned_claim_never_publishes_outputs(self):
        cases = [
            Response(ENDPOINTS["claim"], {k: v for k, v in claimed().items() if k not in ("scan_generation", "scan_attempt")}),
            Response(ENDPOINTS["claim"], claimed(scan_attempt=None)),
            Response(ENDPOINTS["claim"], claimed(registry=None)),
            Response(ENDPOINTS["claim"], claimed(registry="openvsx")),
            Response(ENDPOINTS["claim"], claimed(extension_id="Publisher.extension")),
            Response(ENDPOINTS["claim"], claimed(target_platform="")),
            Response(ENDPOINTS["claim"], claimed(scan_attempt={**ATTEMPT, "attempt_count": True})),
            Response(ENDPOINTS["claim"], claimed(scan_attempt={**ATTEMPT, "runner_id": "wrong"})),
            Response(ENDPOINTS["claim"], claimed(scan_attempt={**ATTEMPT, "github_run_id": 8})),
            Response(ENDPOINTS["claim"], claimed(scan_generation=OLD)),
            Response(ENDPOINTS["claim"], claimed(scan_generation=None)),
            Response(ENDPOINTS["claim"], claimed(callback_url="https://abscissa.dev/api/internal/scan-results")),
            Response(ENDPOINTS["claim"], claimed(callback_url=ORIGIN + "/different")),
            Response(ENDPOINTS["claim"], claimed(id=OTHER_JOB)),
            Response(ENDPOINTS["claim"], claimed(version="1\nunsafe=true")),
            Response(ENDPOINTS["claim"], claimed(scan_purpose=None)),
            Response("https://abscissa.dev/api/internal/scan-jobs/claim", claimed()),
            Response(ORIGIN + "/different", claimed()),
            Response("https://abscissa.dev/api/internal/scan-jobs/claim", status=204),
            Response(ENDPOINTS["claim"], raw=b'{"scan_generation":"wrong","scan_generation":"'+GEN.encode()+b'"}'),
            Response(ENDPOINTS["claim"], raw=b"x" * (scan_generation.MAX_CONTROL_RESPONSE_BYTES + 1)),
        ]
        for response in cases:
            with self.subTest(response=response.geturl()), patch.dict(os.environ, environment(), clear=True), patch(
                "urllib.request.urlopen", return_value=response
            ) as open_url, patch.object(claim_scan, "write_outputs") as outputs:
                with self.assertRaises(scan_generation.GenerationProtocolError):
                    claim_scan.main()
                open_url.assert_called_once()
                outputs.assert_not_called()

    def test_enqueue_rejects_wrong_receipt_generation_and_job_identity(self):
        cases = [
            Response(ENDPOINTS["enqueue"], enqueued(scan_generation=OLD)),
            Response(ENDPOINTS["enqueue"], enqueued(scan_generation=None)),
            Response(ENDPOINTS["enqueue"], enqueued(jobs=[{"id": JOB, "extension_id": "different.extension", "version": "1.0.0", "scan_purpose": "public_intelligence"}])),
            Response("https://abscissa.dev/api/internal/scan-jobs/enqueue", enqueued()),
        ]
        for response in cases:
            with self.subTest(response=response.geturl()), patch.dict(os.environ, environment(), clear=True), patch(
                "urllib.request.urlopen", return_value=response
            ) as open_url, patch.object(enqueue_scan, "write_outputs") as outputs:
                with self.assertRaises(scan_generation.GenerationProtocolError):
                    enqueue_scan.main()
                open_url.assert_called_once()
                outputs.assert_not_called()

    def test_generation_transport_never_follows_redirects(self):
        handler = scan_generation.RejectGenerationRedirect()
        request = urllib.request.Request(ENDPOINTS["claim"], data=b"{}", method="POST")
        for destination in [ENDPOINTS["claim"], ORIGIN + "/different", "https://abscissa.dev/api/internal/scan-jobs/claim"]:
            with self.assertRaises(scan_generation.GenerationProtocolError):
                handler.redirect_request(request, None, 307, "redirect", {}, destination)

    def test_worker_rejects_stale_claim_before_acquisition_or_failure_callback(self):
        for job in [claimed(scan_generation=OLD), claimed(callback_url="https://abscissa.dev/api/internal/scan-results")]:
            with self.subTest(job=job), patch.dict(os.environ, environment(), clear=True), patch.object(
                run_scan_worker, "require_runtime_preflight"
            ), patch.object(run_scan_worker.Path, "mkdir"), patch(
                "urllib.request.urlopen", return_value=Response(ENDPOINTS["claim"], job)
            ) as open_url, patch.object(run_scan_worker, "run_scan") as acquire, patch.object(
                run_scan_worker, "submit_result"
            ) as submit, patch.object(run_scan_worker, "report_failure") as failure:
                self.assertEqual(run_scan_worker.main(), 2)
                open_url.assert_called_once()
                acquire.assert_not_called()
                submit.assert_not_called()
                failure.assert_not_called()

    def test_failure_callback_hmac_covers_exact_generation_bytes(self):
        with patch.dict(os.environ, environment(SCAN_ERROR="synthetic failure", SCAN_ATTEMPT_JSON=json.dumps(ATTEMPT)), clear=True), patch(
            "urllib.request.urlopen", return_value=Response(ENDPOINTS["callback"], {"status": "failed"})
        ) as open_url:
            self.assertEqual(callback_scan.main([]), 0)
            request = open_url.call_args.args[0]
            self.assertEqual(request.full_url, ENDPOINTS["callback"])
            self.assertEqual(request.get_header("X-ide-scanner-signature"), hmac.new(
                b"fixture-signature-not-real", request.data, hashlib.sha256
            ).hexdigest())
            body = json.loads(gzip.decompress(request.data))
            self.assertEqual(body["scan_generation"], GEN)
            self.assertEqual(body["job_id"], JOB)
            self.assertEqual(body["error"], "synthetic failure")
            self.assertEqual(body["scan_attempt"], ATTEMPT)
            self.assertNotIn("bundle", body)

    def test_callback_wrong_receipt_endpoint_stops_and_stale_low_level_payload_never_leaves(self):
        payload = callback_scan.encoded_payload({"job_id": JOB, "scan_generation": GEN, "scan_attempt": ATTEMPT, "error": "fixture"})
        with patch.dict(os.environ, environment(), clear=True), patch(
            "urllib.request.urlopen", return_value=Response("https://abscissa.dev/api/internal/scan-results", {"status": "failed"})
        ) as open_url, patch.object(callback_scan.time, "sleep") as sleep:
            with self.assertRaises(scan_generation.GenerationProtocolError):
                callback_scan.submit_callback(payload)
            open_url.assert_called_once()
            sleep.assert_not_called()
        with patch.dict(os.environ, environment(), clear=True), patch("urllib.request.urlopen") as open_url:
            with self.assertRaises(scan_generation.GenerationProtocolError):
                callback_scan.submit_callback(callback_scan.encoded_payload({"job_id": JOB, "scan_generation": OLD, "error": "fixture"}))
            open_url.assert_not_called()

    def test_failure_retry_uses_exact_original_signed_bytes(self):
        with patch.dict(os.environ, environment(SCAN_ATTEMPT_JSON=json.dumps(ATTEMPT)), clear=True), patch(
            "urllib.request.urlopen", side_effect=[urllib.error.URLError("fixture timeout"),
            Response(ENDPOINTS["callback"], {"status": "failed"})]
        ) as open_url, patch.object(callback_scan.time, "sleep"):
            self.assertEqual(callback_scan.main([]), 0)
            first, second = (call.args[0] for call in open_url.call_args_list)
            self.assertEqual(first.data, second.data)
            self.assertEqual(first.get_header("X-ide-scanner-signature"), second.get_header("X-ide-scanner-signature"))

    def test_generation_callback_rejection_is_not_retried(self):
        for status in (404, 409):
            with self.subTest(status=status), patch.dict(os.environ, environment(SCAN_ATTEMPT_JSON=json.dumps(ATTEMPT)), clear=True), patch(
                "urllib.request.urlopen", side_effect=urllib.error.HTTPError(
                    ENDPOINTS["callback"], status, "rejected", {}, BytesIO(b"untrusted body")
                )
            ) as open_url, patch.object(callback_scan.time, "sleep") as sleep:
                with self.assertRaises(scan_generation.GenerationProtocolError):
                    callback_scan.main([])
                open_url.assert_called_once()
                sleep.assert_not_called()

    def test_fresh_unknown_callback_error_does_not_echo_provider_text(self):
        with patch.dict(os.environ, environment(SCAN_ATTEMPT_JSON=json.dumps(ATTEMPT)), clear=True), patch(
            "urllib.request.urlopen", side_effect=urllib.error.HTTPError(
                ENDPOINTS["callback"], 422, "reject", {}, BytesIO(b"synthetic sensitive source detail")
            )
        ) as open_url:
            with self.assertRaises(RuntimeError) as error:
                callback_scan.main([])
            self.assertNotIn("sensitive source detail", str(error.exception))
            open_url.assert_called_once()

    def test_fresh_build_context_and_unsupported_registry_fail_before_network(self):
        for updates, call in [
            ({"SCAN_GITHUB_SHA": "A" * 40}, claim_scan.main),
            ({"SCAN_GITHUB_SHA": "a" * 40 + "\n"}, claim_scan.main),
            ({"SCAN_REGISTRY": "openvsx"}, enqueue_scan.main),
        ]:
            with self.subTest(updates=updates), patch.dict(os.environ, environment(**updates), clear=True), patch(
                "urllib.request.urlopen"
            ) as open_url:
                with self.assertRaises(scan_generation.GenerationProtocolError):
                    call()
                open_url.assert_not_called()
        with patch.dict(os.environ, environment(IDE_SCANNER_BUILD_SHA="b"*40), clear=True), patch.object(
            run_scan_worker, "require_runtime_preflight"
        ) as preflight, patch("urllib.request.urlopen") as open_url, patch.object(
            run_scan_worker.subprocess, "Popen"
        ) as acquire:
            self.assertEqual(run_scan_worker.main(), 2)
            preflight.assert_not_called()
            open_url.assert_not_called()
            with self.assertRaises(scan_generation.GenerationProtocolError):
                run_scan_worker.run_scan(claimed(), Path("/synthetic/bundle.json"))
            acquire.assert_not_called()
        with patch.dict(os.environ, {}, clear=True), patch.object(run_scan_worker.subprocess, "Popen") as acquire:
            with self.assertRaises(scan_generation.GenerationProtocolError):
                run_scan_worker.run_scan(claimed(), Path("/synthetic/bundle.json"))
            acquire.assert_not_called()

    def test_legacy_direct_transport_rejects_known_fresh_gzip_envelope(self):
        endpoint = "https://abscissa.dev/api/internal/scan-results"
        env = {
            "SCAN_CALLBACK_URL": endpoint, "SCAN_INTERNAL_ALLOWED_HOSTS": "abscissa.dev",
            "SCAN_CALLBACK_SECRET": "fixture",
        }
        for generation in (GEN, None):
            with self.subTest(generation=generation), patch.dict(os.environ, env, clear=True), patch(
                "urllib.request.urlopen"
            ) as open_url:
                payload = gzip.compress(json.dumps({"job_id": JOB, "scan_generation": generation, "error": "fixture"}).encode())
                with self.assertRaises(scan_generation.GenerationProtocolError):
                    callback_scan.submit_callback(payload)
                open_url.assert_not_called()
        # Explicit attempt even without a generation is never legacy.
        with patch.dict(os.environ, env, clear=True), patch("urllib.request.urlopen") as open_url:
            with self.assertRaises(scan_generation.GenerationProtocolError):
                callback_scan.submit_callback(gzip.compress(json.dumps({"job_id": JOB, "scan_attempt": None, "error": "fixture"}).encode()))
            open_url.assert_not_called()
        with patch.dict(os.environ, env, clear=True), patch("urllib.request.urlopen") as open_url:
            with self.assertRaises(scan_generation.GenerationProtocolError):
                callback_scan.submit_callback(gzip.compress(json.dumps({"job_id": JOB, "provider_request": None, "error": "fixture"}).encode()))
            open_url.assert_not_called()
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "bundle.json"; path.write_text("{}")
            callback_receipt.receipt_path(path).write_text(json.dumps({"provider_request": None}))
            with self.assertRaises(ValueError):
                callback_receipt.reject_fresh_receipt_in_legacy(path)
        # Omitted-field, valid legacy bytes still sign and send unchanged.
        payload = gzip.compress(json.dumps({"job_id": JOB, "error": "fixture"}).encode())
        with patch.dict(os.environ, env, clear=True), patch(
            "urllib.request.urlopen", return_value=Response(endpoint, {"status": "failed"})
        ) as open_url:
            self.assertEqual(json.loads(callback_scan.submit_callback(payload)), {"status": "failed"})
            self.assertEqual(open_url.call_args.args[0].data, payload)

    def test_legacy_missing_generation_stays_legacy_and_never_accepts_staging_echo(self):
        old_url = "https://abscissa.dev/api/internal/scan-jobs/claim"
        env = {"SCAN_CLAIM_URLS": old_url, "SCAN_RUNNER_SECRET": "fixture", "SCAN_GITHUB_SHA": "a"*40}
        legacy_job = {k: v for k, v in claimed(callback_url="https://abscissa.dev/api/internal/scan-results").items() if k not in ("scan_generation", "scan_attempt")}
        with patch.dict(os.environ, env, clear=True), patch("urllib.request.urlopen", return_value=Response(old_url, legacy_job)) as open_url:
            self.assertEqual(claim_scan.claim_job(old_url), legacy_job)
            self.assertNotIn("scan_generation", json.loads(open_url.call_args.args[0].data))
        with patch.dict(os.environ, env, clear=True), patch("urllib.request.urlopen", return_value=Response(old_url, claimed())):
            with self.assertRaises(scan_generation.GenerationProtocolError):
                claim_scan.claim_job(old_url)
        with patch.dict(os.environ, {**env, "SCAN_CLAIM_URLS": ENDPOINTS["claim"]}, clear=True), patch(
            "urllib.request.urlopen"
        ) as open_url:
            with self.assertRaises(scan_generation.GenerationProtocolError):
                claim_scan.main()
            open_url.assert_not_called()

    def test_fresh_worker_uses_provider_and_maps_openvsx_logical_slot(self):
        for registry, platform, expected in [("vs-marketplace", "linux-x64", "linux-x64"), ("openvsx", "universal", None)]:
            with self.subTest(registry=registry), patch.dict(os.environ, environment(IDE_SCANNER_ARTIFACT_STORE="/synthetic"), clear=True), patch.object(run_scan_worker, "isolated_worker_command", side_effect=lambda command: command), patch.object(run_scan_worker.subprocess, "Popen") as popen:
                popen.return_value.wait.return_value = 1
                self.assertFalse(run_scan_worker.run_scan(claimed(registry=registry, target_platform=platform), Path("/synthetic/bundle.json")))
                command = popen.call_args.args[0]
                self.assertEqual(command[command.index("--exact-registry")+1], registry)
                if expected is None:
                    self.assertNotIn("--target-platform", command)
                else:
                    self.assertEqual(command[command.index("--target-platform")+1], expected)

    def test_fresh_acquisition_child_does_not_receive_control_plane_secrets(self):
        with patch.dict(os.environ, environment(IDE_SCANNER_ARTIFACT_STORE="/synthetic"), clear=True), patch.object(
            run_scan_worker.subprocess, "Popen"
        ) as popen:
            popen.return_value.wait.return_value = 1
            self.assertFalse(run_scan_worker.run_scan(claimed(), Path("/synthetic/bundle.json")))
            child = popen.call_args.kwargs["env"]
            for key in ("SCAN_RUNNER_SECRET", "SCAN_CALLBACK_SECRET", "SCAN_GENERATION_ID", "SCAN_CLAIM_URLS", "SCAN_CALLBACK_URL"):
                self.assertNotIn(key, child)


class GenerationReceiptTests(unittest.TestCase):
    def test_worker_actual_success_path_and_generation_bound_replay(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            def fake_scan(_job, bundle, **_opts):
                bundle.write_text(json.dumps(fixture_bundle()), encoding="utf-8")
                return True
            with patch.dict(os.environ, environment(IDE_SCANNER_WORKER_ARTIFACTS=tmp), clear=True), patch.object(
                run_scan_worker, "require_runtime_preflight"
            ), patch.object(run_scan_worker, "run_scan", side_effect=fake_scan), patch(
                "urllib.request.urlopen", side_effect=[
                    Response(ENDPOINTS["claim"], claimed(scan_attempt=WORKER_ATTEMPT)),
                    Response(ENDPOINTS["callback"], {"scan_id": SCAN}),
                ]
            ) as open_url:
                self.assertEqual(run_scan_worker.main(), 0)
                self.assertEqual(open_url.call_count, 2)
                wrapper = json.loads(gzip.decompress(open_url.call_args_list[1].args[0].data))
                self.assertEqual(wrapper["scan_generation"], GEN)
                self.assertEqual(wrapper["bundle"], fixture_bundle())
                self.assertEqual(wrapper["provider_request"], scan_generation.provider_request_from_claim(claimed()))
                self.assertEqual(wrapper["scan_attempt"], WORKER_ATTEMPT)
                original_wire = open_url.call_args_list[1].args[0].data
            bundle = root / (JOB + "-attempt-1.json")
            receipt = json.loads(callback_receipt.receipt_path(bundle).read_text())
            self.assertEqual(receipt["format"], callback_receipt.GENERATION_RECEIPT_FORMAT)
            self.assertEqual(receipt["scan_generation"], GEN)
            self.assertEqual(receipt["bundle_sha256"], callback_receipt.bundle_digest(bundle))
            with patch.dict(os.environ, environment(), clear=True), patch(
                "urllib.request.urlopen", return_value=Response(ENDPOINTS["callback"], {"scan_id": SCAN})
            ) as open_url:
                self.assertEqual(replay_scan_callback.main([str(bundle)]), 0)
                request = open_url.call_args.args[0]
                self.assertEqual(json.loads(gzip.decompress(request.data))["scan_generation"], GEN)
                self.assertEqual(request.data, original_wire)
                self.assertEqual(request.get_header("X-ide-scanner-signature"), hmac.new(
                    b"fixture-signature-not-real", request.data, hashlib.sha256
                ).hexdigest())
            receipt_path = callback_receipt.receipt_path(bundle)
            original_receipt = receipt_path.read_bytes()
            with patch.dict(os.environ, environment(), clear=True), patch.object(callback_receipt, "_receipt_snapshot", wraps=callback_receipt._receipt_snapshot) as read_receipt, patch("urllib.request.urlopen", return_value=Response(ENDPOINTS["callback"], {"scan_id": SCAN})):
                self.assertEqual(callback_scan.main([str(bundle)]), 0)
                read_receipt.assert_called_once()
            receipt_path.write_text(json.dumps({**receipt, "scan_attempt": {**WORKER_ATTEMPT, "attempt_count": 2}}))
            with patch.dict(os.environ, environment(), clear=True), patch("urllib.request.urlopen") as open_url:
                with self.assertRaises(scan_generation.GenerationProtocolError):
                    callback_scan.main([str(bundle)])
                open_url.assert_not_called()
            receipt_path.write_text(json.dumps({**receipt, "provider_request": {**receipt["provider_request"], "registry": "openvsx", "target_platform": "universal"}}))
            with patch.dict(os.environ, environment(), clear=True), patch("urllib.request.urlopen") as request:
                with self.assertRaises(scan_generation.GenerationProtocolError):
                    callback_scan.main([str(bundle)])
                request.assert_not_called()
            receipt_path.write_bytes(original_receipt)
            wire_path = callback_receipt.wire_path(bundle)
            wire_path.write_bytes(original_wire + b"x")
            with patch.dict(os.environ, environment(), clear=True), patch("urllib.request.urlopen") as open_url:
                with self.assertRaises(scan_generation.GenerationProtocolError):
                    callback_scan.main([str(bundle)])
                open_url.assert_not_called()
            with patch.dict(os.environ, environment(SCAN_GENERATION_ID=OLD), clear=True), patch(
                "urllib.request.urlopen"
            ) as open_url:
                with self.assertRaises(ValueError):
                    replay_scan_callback.main([str(bundle)])
                open_url.assert_not_called()
            with patch.dict(os.environ, {"SCAN_JOB_ID": JOB}, clear=True), patch("urllib.request.urlopen") as open_url:
                with self.assertRaises(ValueError):
                    replay_scan_callback.main([str(bundle)])
                with self.assertRaises(ValueError):
                    callback_scan.main([str(bundle)])
                open_url.assert_not_called()

    def test_fresh_replay_requires_original_receipt_and_digest(self):
        with tempfile.TemporaryDirectory() as tmp:
            bundle = Path(tmp) / (JOB + ".json")
            bundle.write_text(json.dumps(fixture_bundle()), encoding="utf-8")
            with patch.dict(os.environ, environment(), clear=True), patch("urllib.request.urlopen") as open_url:
                with self.assertRaises(ValueError):
                    replay_scan_callback.main([str(bundle)])
                callback_receipt.write_callback_receipt(bundle, {k: v for k, v in claimed().items() if k not in ("scan_generation", "scan_attempt")}, "a"*40)
                with self.assertRaises(ValueError):
                    replay_scan_callback.main([str(bundle)])
                with self.assertRaises(ValueError):
                    callback_receipt.write_callback_receipt(bundle, claimed(), "")
                callback_receipt.receipt_path(bundle).unlink()
                callback_receipt.write_callback_receipt(bundle, claimed(), "a"*40)
                with patch.dict(os.environ, environment(SCAN_GITHUB_SHA="b"*40, IDE_SCANNER_BUILD_SHA="b"*40), clear=True):
                    with self.assertRaises(ValueError):
                        replay_scan_callback.main([str(bundle)])
                bundle.write_text('{"extensions":[{}]}', encoding="utf-8")
                with self.assertRaises(scan_generation.GenerationProtocolError):
                    callback_scan.main([str(bundle)])
                open_url.assert_not_called()
