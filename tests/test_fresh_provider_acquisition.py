"""Parked exact-provider acquisition: only offline fixtures, no origin proof."""
from __future__ import annotations

import gzip
import hashlib
import hmac
import json
import os
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from ide_scanner.scanner import scan_marketplace_extension
from scripts import run_scan_worker, scan_generation, callback_scan, callback_receipt
from ide_scanner import cli, registry as registry_module
from types import SimpleNamespace
from io import BytesIO

ENDPOINTS = scan_generation.ENDPOINTS
GEN = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'
JOB = '550e8400-e29b-41d4-a716-446655440000'
SCAN = '750e8400-e29b-41d4-a716-446655440000'
WORKER_ATTEMPT = {'attempt_count':1, 'runner_id':'github-actions-0','github_run_id':7,'scanner_build':'a'*40}

def environment(**updates):
    return {'SCAN_GENERATION_ORIGIN':scan_generation.STAGING_ORIGIN,'SCAN_GENERATION_ID':GEN,'SCAN_INTERNAL_ALLOWED_HOSTS':scan_generation.STAGING_HOST,'SCAN_CLAIM_URLS':ENDPOINTS['claim'],'SCAN_CALLBACK_URL':ENDPOINTS['callback'],'SCAN_RUNNER_SECRET':'fixture-runner-not-real','SCAN_CALLBACK_SECRET':'fixture-signature-not-real','SCAN_GITHUB_SHA':'a'*40,'SCAN_GITHUB_RUN_ID':'7','IDE_SCANNER_BUILD_SHA':'a'*40,'SCAN_JOB_ID':JOB,'SCAN_JOBS_PER_WORKER':'1',**updates}

def claimed(**updates):
    return {'id':JOB,'extension_id':'publisher.extension','version':'1.0.0','scan_purpose':'public_intelligence','scan_generation':GEN,'callback_url':ENDPOINTS['callback'],**updates}

class Response(BytesIO):
    status = 200
    def __init__(self, endpoint, payload):
        super().__init__(json.dumps(payload).encode()); self.endpoint=endpoint
    def geturl(self): return self.endpoint


class FreshProviderTests(unittest.TestCase):
    def test_cli_wires_exact_registry_to_scan_request(self):
        with patch.object(cli, "scan_targets", side_effect=RuntimeError("stop at acquisition")) as scan:
            with self.assertRaisesRegex(RuntimeError, "stop at acquisition"):
                cli.main(["scan","--extension-id","publisher.extension","--version","1.0.0","--exact-registry","openvsx"])
            self.assertEqual(scan.call_args.kwargs["marketplace_exact_registry"], "openvsx")
            self.assertEqual(scan.call_args.kwargs["marketplace_scan_ids"], ["publisher.extension"])

    def test_exact_downloader_is_called_and_manifest_scanned_without_provenance_claim(self):
        for registry, platform, slot in (("vs-marketplace", "linux-x64", "linux-x64"), ("vs-marketplace", "universal", "universal"), ("openvsx", None, "universal")):
            with self.subTest(registry=registry), tempfile.TemporaryDirectory() as temp:
                artifact = Path(temp) / "extension.vsix"
                with zipfile.ZipFile(artifact, "w") as archive:
                    archive.writestr("extension/package.json", json.dumps({"name":"Extension","publisher":"Publisher","version":"1.0.0","engines":{"vscode":"*"}}))
                def download(identifier, *, version, target_platform, registry_out, exact_registry):
                    self.assertEqual((identifier, version, target_platform, exact_registry), ("publisher.extension", "1.0.0", None if slot == "universal" else platform, registry))
                    registry_out.update(registry=registry, extension_id=identifier, version=version, target_platform=target_platform or "")
                    return artifact
                with patch("ide_scanner.scanner.download_marketplace_vsix", side_effect=download) as fetch:
                    report = scan_marketplace_extension("publisher.extension", version="1.0.0", target_platform=platform, exact_registry=registry)
                fetch.assert_called_once()
                self.assertEqual(report.extension_id, "publisher.extension")
                self.assertEqual(report.version, "1.0.0")
                self.assertEqual(report.artifact_identity["requested_registry"], registry)
                self.assertEqual(report.artifact_identity["requested_target_platform"], slot)
                self.assertIs(report.artifact_identity["original_registry_artifact"], False)
                self.assertEqual(report.artifact_identity["target_platform"], slot)
                self.assertEqual(report.artifact_identity["extension_id"], "publisher.extension")
                self.assertEqual(report.artifact_identity["observed_transport_target_platform"], "" if slot == "universal" else platform)
                self.assertFalse(report.artifact_identity["signature"]["verified"])

    def test_openvsx_reputation_does_not_use_marketplace(self):
        ext = SimpleNamespace(extension_id="publisher.extension", repository="")
        with patch.object(registry_module, "_fetch_removed_packages") as removed, patch.object(registry_module, "_fetch_marketplace_metadata_many") as marketplace, patch.object(registry_module, "_check_osv_many", return_value=({}, [])), patch.object(registry_module, "_fetch_repository_metadata_many", return_value=({}, [])):
            result = registry_module.enrich_registry([ext], online=True, exact_registry="openvsx")
            removed.assert_not_called(); marketplace.assert_not_called()
            self.assertEqual(result["findings"], [])
            self.assertEqual(result["errors"][0]["source"], "openvsx-reputation")

    def test_wrong_provider_bundle_rejected_before_network(self):
        request = {"extension_id": "publisher.extension", "version": "1.0.0", "registry": "openvsx", "target_platform": "universal"}
        bundle = {"extensions":[{"extension_id":"publisher.extension","version":"1.0.0","artifact_identity":{"extension_id":"publisher.extension","version":"1.0.0","target_platform":"universal","sha256":"a"*64,"registry":"vs-marketplace","requested_registry":"vs-marketplace","requested_target_platform":"universal","original_registry_artifact":False}}]}
        with tempfile.TemporaryDirectory() as temp, patch.dict(os.environ, environment(), clear=True), patch("urllib.request.urlopen") as network:
            path = Path(temp)/"report.json"; path.write_text(json.dumps(bundle))
            with self.assertRaises(ValueError):
                callback_receipt.write_callback_receipt(path, claimed(scan_attempt=WORKER_ATTEMPT, registry="openvsx", target_platform="universal"), "a"*40)
            payload = callback_scan.encoded_payload({"job_id":JOB,"scan_generation":GEN,"scan_attempt":WORKER_ATTEMPT,"provider_request":request,"bundle":bundle})
            with self.assertRaises(scan_generation.GenerationProtocolError):
                callback_scan.submit_callback(payload)
            network.assert_not_called()

    def test_worker_signed_result_checks_claimed_provider_slot(self):
        with tempfile.TemporaryDirectory() as temp:
            def child(command, **kwargs):
                self.assertEqual(command[command.index("--exact-registry")+1], "openvsx")
                self.assertNotIn("--target-platform", command)
                output = Path(command[command.index("--output")+1])
                output.write_text(json.dumps({"extensions":[{"extension_id":"publisher.extension","version":"1.0.0","artifact_identity":{"extension_id":"publisher.extension","version":"1.0.0","target_platform":"universal","sha256":"a"*64,"registry":"openvsx","requested_registry":"openvsx","requested_target_platform":"universal","original_registry_artifact":False}}]}))
                return type("Process", (), {"wait": lambda self, timeout: 0})()
            with patch.dict(os.environ, environment(IDE_SCANNER_WORKER_ARTIFACTS=temp, IDE_SCANNER_ARTIFACT_STORE=temp, SCAN_TARGET_PLATFORM="universal"), clear=True), patch.object(run_scan_worker, "require_runtime_preflight"), patch.object(run_scan_worker, "isolated_worker_command", side_effect=lambda command: command), patch.object(run_scan_worker.subprocess, "Popen", side_effect=child), patch("urllib.request.urlopen", side_effect=[Response(ENDPOINTS["claim"], claimed(scan_attempt=WORKER_ATTEMPT, registry="openvsx", target_platform="universal")), Response(ENDPOINTS["callback"], {"scan_id":SCAN})]) as request:
                self.assertEqual(run_scan_worker.main(), 0)
                sent = request.call_args_list[1].args[0]
                self.assertEqual(sent.get_header("X-ide-scanner-signature"), hmac.new(b"fixture-signature-not-real", sent.data, hashlib.sha256).hexdigest())
                body = json.loads(gzip.decompress(sent.data))
                self.assertEqual(body["bundle"]["extensions"][0]["artifact_identity"]["requested_registry"], "openvsx")
                self.assertEqual(set(body), {"job_id", "scan_generation", "scan_attempt", "provider_request", "bundle"})
                self.assertEqual(body["bundle"]["extensions"][0]["artifact_identity"]["target_platform"], "universal")
                self.assertEqual(body["provider_request"], {"extension_id":"publisher.extension","version":"1.0.0","registry":"openvsx","target_platform":"universal"})
                self.assertEqual(body["scan_attempt"], WORKER_ATTEMPT)

    def test_sender_rejects_conflicting_canonical_identity_and_extra_wire_fields(self):
        request = {"extension_id":"publisher.extension","version":"1.0.0","registry":"vs-marketplace","target_platform":"universal"}
        identity = {**request,"sha256":"a"*64,"requested_registry":request["registry"],"requested_target_platform":"universal","original_registry_artifact":False}
        detail = {"extension_id":"publisher.extension","version":"1.0.0","artifact_identity":identity}
        bundle = {"extensions":[detail]}
        wrapper = {"job_id":JOB,"scan_generation":GEN,"scan_attempt":WORKER_ATTEMPT,"provider_request":request,"bundle":bundle}
        self.assertTrue(scan_generation.provider_bundle_matches(bundle, request))
        for bad in ({**identity,"target_platform":""},{**identity,"target_platform":"win32-x64"},{**identity,"extension_id":"Publisher.Extension"},{**identity,"original_registry_artifact":True}):
            self.assertFalse(scan_generation.provider_bundle_matches({"extensions":[{**detail,"artifact_identity":bad}]},request))
        self.assertFalse(scan_generation.provider_bundle_matches({"extensions":{"wrong.extension":detail}},request))
        self.assertTrue(scan_generation.provider_bundle_matches({"extensions":{"publisher.extension":detail}},request))
        self.assertFalse(scan_generation.provider_bundle_matches({"extensions":[{**detail,"target_platform":"linux-x64"}]},request))
        with patch.dict(os.environ, environment(), clear=True), patch("urllib.request.urlopen") as network:
            for extra in ({"target_platform":"universal"},{"prepared_report_objects":{}},{"provenanceVerified":True}):
                with self.assertRaises(scan_generation.GenerationProtocolError):
                    callback_scan.submit_callback(callback_scan.encoded_payload({**wrapper,**extra}))
            network.assert_not_called()

    def test_fresh_failure_wire_has_only_job_attempt_generation_error(self):
        with patch.dict(os.environ, environment(SCAN_ATTEMPT_JSON=json.dumps(WORKER_ATTEMPT),SCAN_ERROR="fixture failure"), clear=True), patch("urllib.request.urlopen",return_value=Response(ENDPOINTS["callback"],{"status":"failed"})) as network:
            self.assertEqual(callback_scan.main([]),0)
            sent = network.call_args.args[0]
            body = json.loads(gzip.decompress(sent.data))
            self.assertEqual(set(body),{"job_id","scan_generation","scan_attempt","error"})
            self.assertEqual(body["scan_attempt"], WORKER_ATTEMPT)

    def test_real_report_bundle_to_signed_callback(self):
        """The actual worker bundle format, not a manually assembled report."""
        root = Path(__file__).resolve().parents[1]
        script = root / "tests/fixtures/fresh_callback_cross_boundary/generate.py"
        with tempfile.TemporaryDirectory() as temp:
            output = Path(temp) / "generated"
            env = {**os.environ, "PYTHONPATH": os.pathsep.join((str(root / "src"), str(root))),
                   "PYTHONDONTWRITEBYTECODE": "1"}
            result = subprocess.run([sys.executable, str(script), str(output)], cwd=root, env=env,
                                    capture_output=True, text=True, timeout=120)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            wire = (output / "wire.gz").read_bytes()
            self.assertEqual((output / "signature.txt").read_text(),
                             hmac.new((output / "fixture_hmac_key.txt").read_bytes(), wire, hashlib.sha256).hexdigest())
            callback = json.loads(gzip.decompress(wire))
            self.assertEqual(list(callback["bundle"]["extensions"]), ["fixture.sample"])
            self.assertFalse(callback["bundle"]["extensions"]["fixture.sample"]["artifact_identity"]["original_registry_artifact"])
