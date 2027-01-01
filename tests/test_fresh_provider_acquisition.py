"""Parked exact-provider acquisition: only offline fixtures, no origin proof."""
from __future__ import annotations

import gzip
import hashlib
import hmac
import json
import os
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from ide_scanner.scanner import scan_marketplace_extension
from scripts import callback_receipt, run_scan_worker
from tests.test_scan_generation import environment, claimed, Response, ENDPOINTS, SCAN, WORKER_ATTEMPT


class FreshProviderTests(unittest.TestCase):
    def test_exact_downloader_is_called_and_manifest_scanned_without_provenance_claim(self):
        for registry, platform, slot in (("vs-marketplace", "linux-x64", "linux-x64"), ("openvsx", None, "universal")):
            with self.subTest(registry=registry), tempfile.TemporaryDirectory() as temp:
                artifact = Path(temp) / "extension.vsix"
                with zipfile.ZipFile(artifact, "w") as archive:
                    archive.writestr("extension/package.json", json.dumps({"name":"extension","publisher":"publisher","version":"1.0.0","engines":{"vscode":"*"}}))
                def download(identifier, *, version, target_platform, registry_out, exact_registry):
                    self.assertEqual((identifier, version, target_platform, exact_registry), ("publisher.extension", "1.0.0", platform, registry))
                    registry_out.update(registry=registry, extension_id=identifier, version=version, target_platform=platform or "")
                    return artifact
                with patch("ide_scanner.scanner.download_marketplace_vsix", side_effect=download) as fetch:
                    report = scan_marketplace_extension("publisher.extension", version="1.0.0", target_platform=platform, exact_registry=registry)
                fetch.assert_called_once()
                self.assertEqual(report.extension_id, "publisher.extension")
                self.assertEqual(report.version, "1.0.0")
                self.assertEqual(report.artifact_identity["requested_registry"], registry)
                self.assertEqual(report.artifact_identity["requested_target_platform"], slot)
                self.assertIs(report.artifact_identity["original_registry_artifact"], False)
                self.assertEqual(report.artifact_identity["target_platform"], platform or "")
                self.assertFalse(report.artifact_identity["signature"]["verified"])

    def test_worker_signed_result_checks_claimed_provider_slot(self):
        with tempfile.TemporaryDirectory() as temp:
            def child(command, **kwargs):
                self.assertEqual(command[command.index("--exact-registry")+1], "openvsx")
                self.assertNotIn("--target-platform", command)
                output = Path(command[command.index("--output")+1])
                output.write_text(json.dumps({"extensions":[{"extension_id":"publisher.extension","version":"1.0.0","artifact_identity":{"sha256":"a"*64,"registry":"openvsx","requested_registry":"openvsx","requested_target_platform":"universal","original_registry_artifact":False}}]}))
                return type("Process", (), {"wait": lambda self, timeout: 0})()
            with patch.dict(os.environ, environment(IDE_SCANNER_WORKER_ARTIFACTS=temp, IDE_SCANNER_ARTIFACT_STORE=temp, SCAN_TARGET_PLATFORM="universal"), clear=True), patch.object(run_scan_worker, "require_runtime_preflight"), patch.object(run_scan_worker, "isolated_worker_command", side_effect=lambda command: command), patch.object(run_scan_worker.subprocess, "Popen", side_effect=child), patch("urllib.request.urlopen", side_effect=[Response(ENDPOINTS["claim"], claimed(scan_attempt=WORKER_ATTEMPT, registry="openvsx", target_platform="universal")), Response(ENDPOINTS["callback"], {"scan_id":SCAN})]) as request:
                self.assertEqual(run_scan_worker.main(), 0)
                sent = request.call_args_list[1].args[0]
                self.assertEqual(sent.get_header("X-ide-scanner-signature"), hmac.new(b"fixture-signature-not-real", sent.data, hashlib.sha256).hexdigest())
                body = json.loads(gzip.decompress(sent.data))
                self.assertEqual(body["bundle"]["extensions"][0]["artifact_identity"]["requested_registry"], "openvsx")
                self.assertEqual(body["target_platform"], "universal")
                self.assertEqual(body["scan_attempt"], WORKER_ATTEMPT)
