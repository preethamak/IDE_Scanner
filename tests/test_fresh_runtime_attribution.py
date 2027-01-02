"""Offline attribution regression: fake runtime observations are unit data, not runtime proof."""
from __future__ import annotations

import copy
import json
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import MagicMock, patch

from ide_scanner.scanner import (
    _apply_sandbox_observations,
    _apply_sandbox_provider,
    _merge_dynamic_runtime_bundle,
    _runtime_observations_for_report,
    _is_exact_fresh_runtime_report,
    scan_marketplace_extension,
)


class FreshRuntimeAttributionTests(unittest.TestCase):
    def fixture(self):
        """Two distinct artifacts with identical canonical extension ID/version."""
        runtime = {"extensions": {}, "runs": [], "required_extension_ids": [], "runtime_required_instances": []}
        reports = []
        expected = []
        with tempfile.TemporaryDirectory() as temp:
            for index, publisher, name in ((1, "Fixture", "Sample"), (2, "FIXTURE", "SAMPLE")):
                with self.subTest(index=index):
                    path = Path(temp) / f"{index}.vsix"
                    with zipfile.ZipFile(path, "w") as archive:
                        archive.writestr("extension/package.json", json.dumps({
                            "name": name, "publisher": publisher, "version": "1.2.3",
                            "engines": {"vscode": "*"}, "main": "./extension.js", "activationEvents": ["*"],
                        }))
                        archive.writestr("extension/extension.js", f"exports.activate=()=>{index};")
                    def download(identifier, *, version, target_platform, registry_out, exact_registry):
                        registry_out.update(registry=exact_registry, extension_id=identifier,
                                            version=version, target_platform=target_platform or "")
                        return path
                    observations = [{"kind": "entrypoint_executed", "returncode": 0}]
                    if index == 2:
                        observations.append({"kind": "filesystem_write", "path": "/workspace/fixture-only.txt"})
                    runtime_result = {
                        "mode": "executed",
                        "extensions": {f"{publisher}.{name}": observations},
                        "plan": {"instrumentation": {"entrypoint_status": "executed",
                                                      "external_syscall_trace": {"requested": True, "available": True}}},
                    }
                    with patch("ide_scanner.scanner.download_marketplace_vsix", side_effect=download), \
                        patch("ide_scanner.scanner.artifact_store_from_environment", return_value=None), \
                        patch("ide_scanner.scanner.run_sandbox", return_value=runtime_result):
                        report = scan_marketplace_extension("fixture.sample", version="1.2.3",
                                                            target_platform="universal", exact_registry="vs-marketplace",
                                                            dynamic_runtime=True, runtime_bundle=runtime)
                    self.assertEqual(report.extension_id, "fixture.sample")
                    self.assertEqual(report.artifact_identity["observed_extension_id"], f"{publisher}.{name}")
                    reports.append(report)
                    expected.append(observations)
        self.assertNotEqual(reports[0].instance_id, reports[1].instance_id)
        self.assertNotEqual(reports[0].artifact_hash, reports[1].artifact_hash)
        return reports, expected, _merge_dynamic_runtime_bundle({"extensions": {}, "metadata": {}}, runtime)

    def test_mixed_case_and_same_id_version_keep_exact_instance_observations(self):
        reports, expected, bundle = self.fixture()
        self.assertEqual(set(bundle["extensions"]), {report.instance_id for report in reports})
        for report, observations in zip(reports, expected):
            self.assertEqual(bundle["extensions"][report.instance_id], observations)
        _apply_sandbox_observations(reports, bundle["extensions"], metadata=bundle["metadata"])
        _apply_sandbox_provider(reports, bundle)
        for report, observations in zip(reports, expected):
            provider = report.analysis_coverage["providers"]["dynamic_sandbox"]
            self.assertEqual(provider["status"], "completed")
            self.assertEqual(provider["observation_count"], len(observations))
            self.assertEqual(report.capability_assessment["behavioral_verification"]["observation_count"], len(observations))
        self.assertNotIn("runtime-filesystem-write", {f.rule_id for f in reports[0].findings})
        self.assertIn("runtime-filesystem-write", {f.rule_id for f in reports[1].findings})
        self.assertNotEqual(reports[0].analysis_coverage["providers"]["dynamic_sandbox"]["observation_count"],
                            reports[1].analysis_coverage["providers"]["dynamic_sandbox"]["observation_count"])

    def test_missing_ambiguous_or_wrong_instance_evidence_cannot_complete(self):
        reports, _, bundle = self.fixture()
        key = reports[0].instance_id
        def move_to_legacy_label(b):
            b["extensions"]["fixture.sample"] = b["extensions"].pop(key)
        def duplicate_run(b):
            b["metadata"]["runtime_runs"].append(copy.deepcopy(b["metadata"]["runtime_runs"][0]))
        def wrong_artifact(b):
            b["metadata"]["runtime_runs"][0]["artifact_sha256"] = "0" * 64
        def wrong_observed_id(b):
            b["metadata"]["runtime_runs"][0]["extension_id"] = "Another.Sample"
        def wrong_count(b):
            b["metadata"]["runtime_runs"][0]["observation_count"] += 1
        def missing_required_instance(b):
            b["metadata"]["runtime_required_instances"].remove(key)
        def empty_observations(b):
            b["extensions"][key] = []
            b["metadata"]["runtime_runs"][0]["observation_count"] = 0
        for mutate in (move_to_legacy_label, duplicate_run, wrong_artifact, wrong_observed_id,
                       wrong_count, missing_required_instance, empty_observations):
            with self.subTest(mutate=mutate.__name__):
                candidate, rows = copy.deepcopy(bundle), copy.deepcopy(reports)
                # Distinct capabilities visibly exist in the raw diagnostic data,
                # but a wrong or missing exact receipt must never attribute them.
                candidate["extensions"][key].extend([
                    {"kind": "process_exec", "command": "fixture-only"},
                    {"kind": "network_attempt", "host": "fixture.invalid"},
                ])
                candidate["metadata"]["runtime_runs"][0]["observation_count"] = len(candidate["extensions"][key])
                mutate(candidate)
                raw_before = copy.deepcopy(candidate)
                first_findings = len(rows[0].findings)
                _apply_sandbox_observations(rows, candidate["extensions"], metadata=candidate["metadata"])
                self.assertEqual(len(rows[0].findings), first_findings)
                _apply_sandbox_provider(rows, candidate)
                first = rows[0].analysis_coverage["providers"]["dynamic_sandbox"]
                second = rows[1].analysis_coverage["providers"]["dynamic_sandbox"]
                self.assertEqual(first["status"], "failed")
                self.assertTrue(first["required"])
                self.assertFalse(first["external_syscall_trace"])
                self.assertFalse(first["external_syscall_trace_available"])
                self.assertFalse(first["executed"])
                self.assertEqual(first["execution"], "not-run")
                self.assertEqual(first["mode"], "unverified")
                self.assertEqual(first["runtime_run_status"], "missing")
                self.assertEqual(first["observation_count"], 0)
                self.assertGreater(first["error_count"], 0)
                behavioral = rows[0].capability_assessment["behavioral_verification"]
                self.assertEqual(behavioral["status"], "failed")
                self.assertFalse(behavioral["matches_declaration"])
                self.assertEqual(behavioral["observed_capabilities"], [])
                self.assertEqual(behavioral["undeclared_capabilities"], [])
                self.assertEqual(behavioral["observation_count"], 0)
                self.assertEqual(candidate, raw_before)
                self.assertEqual(second["status"], "completed")
        duplicated = [reports[0], copy.deepcopy(reports[0]), reports[1]]
        _apply_sandbox_provider(duplicated, bundle)
        self.assertEqual([r.analysis_coverage["providers"]["dynamic_sandbox"]["status"] for r in duplicated],
                         ["failed", "failed", "completed"])
        for report in duplicated[:2]:
            provider = report.analysis_coverage["providers"]["dynamic_sandbox"]
            self.assertEqual(provider["observation_count"], 0)
            self.assertFalse(provider["executed"])
            self.assertEqual(provider["runtime_run_status"], "missing")

    def test_legacy_non_dictionary_identity_does_not_enter_exact_mode(self):
        report = MagicMock()
        report.extension_id = "publisher.extension"
        report.instance_id = "legacy-instance"
        observations = [{"kind": "entrypoint_executed"}]
        self.assertFalse(_is_exact_fresh_runtime_report(report))
        self.assertEqual(_runtime_observations_for_report({"publisher.extension": observations}, report), observations)
        report.artifact_identity = {"requested_registry": "unknown"}
        self.assertFalse(_is_exact_fresh_runtime_report(report))
