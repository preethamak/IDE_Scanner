from __future__ import annotations

import io
import json
import urllib.error
import os
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest

from scripts import run_scan_worker


def test_bounded_jobs_rejects_unbounded_worker_drain() -> None:
    assert run_scan_worker.bounded_jobs("8") == 8
    for value in ("0", "33", "not-a-number"):
        try:
            run_scan_worker.bounded_jobs(value)
        except RuntimeError:
            pass
        else:
            raise AssertionError(f"expected {value!r} to be rejected")


def test_bounded_retries_rejects_unbounded_claim_retries() -> None:
    assert run_scan_worker.bounded_retries("5") == 5
    for value in ("-1", "17", "not-a-number"):
        try:
            run_scan_worker.bounded_retries(value)
        except RuntimeError:
            pass
        else:
            raise AssertionError(f"expected {value!r} to be rejected")


def test_bounded_job_timeout_rejects_unbounded_scan_processes() -> None:
    assert run_scan_worker.bounded_job_timeout("300") == 300
    for value in ("59", "1801", "not-a-number"):
        try:
            run_scan_worker.bounded_job_timeout(value)
        except RuntimeError:
            pass
        else:
            raise AssertionError(f"expected {value!r} to be rejected")


def test_scan_timeout_kills_the_entire_process_group(tmp_path: Path) -> None:
    class TimedOutProcess:
        pid = 1234

        def __init__(self) -> None:
            self.wait_calls = 0

        def wait(self, timeout: int) -> int:
            self.wait_calls += 1
            if self.wait_calls == 1:
                raise subprocess.TimeoutExpired("scanner", timeout)
            return -9

    process = TimedOutProcess()
    job = {
        "id": "job-timeout",
        "extension_id": "publisher.extension",
        "version": "1.0.0",
    }
    with patch.dict("os.environ", {"IDE_SCANNER_ARTIFACT_STORE": str(tmp_path)}, clear=True), patch.object(
        run_scan_worker.subprocess, "Popen", return_value=process
    ) as popen, patch.object(run_scan_worker.os, "killpg") as killpg:
        assert run_scan_worker.run_scan(job, tmp_path / "scan.json", timeout_seconds=60) is False

    popen.assert_called_once()
    assert popen.call_args.kwargs["start_new_session"] is False
    killpg.assert_called_once_with(1234, run_scan_worker.signal.SIGKILL)
    assert process.wait_calls == 2


def test_public_scan_worker_omits_raw_evidence_to_bound_public_storage(tmp_path: Path) -> None:
    class CompletedProcess:
        pid = 1234

        def wait(self, timeout: int) -> int:
            return 0

        def poll(self) -> int:
            return 0

    with patch.dict("os.environ", {"IDE_SCANNER_ARTIFACT_STORE": str(tmp_path)}, clear=True), patch.object(
        run_scan_worker.subprocess, "Popen", return_value=CompletedProcess()
    ) as popen, patch.object(run_scan_worker, "bundle_has_immutable_identity", return_value=True):
        (tmp_path / "scan.json").touch()
        assert run_scan_worker.run_scan(
            {
                "id": "public-job",
                "extension_id": "publisher.extension",
                "version": "1.0.0",
                "scan_purpose": "public_intelligence",
            },
            tmp_path / "scan.json",
            timeout_seconds=60,
        ) is True

    command = popen.call_args.args[0]
    assert "--include-raw-evidence" not in command


def test_user_scan_worker_keeps_raw_evidence_opt_in(tmp_path: Path) -> None:
    class CompletedProcess:
        pid = 1234

        def wait(self, timeout: int) -> int:
            return 0

        def poll(self) -> int:
            return 0

    with patch.dict("os.environ", {"IDE_SCANNER_ARTIFACT_STORE": str(tmp_path)}, clear=True), patch.object(
        run_scan_worker.subprocess, "Popen", return_value=CompletedProcess()
    ) as popen, patch.object(run_scan_worker, "bundle_has_immutable_identity", return_value=True):
        (tmp_path / "scan.json").touch()
        assert run_scan_worker.run_scan(
            {
                "id": "user-job",
                "extension_id": "publisher.extension",
                "version": "1.0.0",
                "scan_purpose": "user_request",
            },
            tmp_path / "scan.json",
            timeout_seconds=60,
        ) is True

    command = popen.call_args.args[0]
    assert "--include-raw-evidence" in command


def test_bundle_identity_contract_rejects_acquisition_failure(tmp_path: Path) -> None:
    bundle = tmp_path / "scan.json"
    bundle.write_text(
        json.dumps({
            "extensions": {
                "extensions/example.unknown.json": {
                    "extension_id": "example.extension",
                    "version": "unknown",
                    "source": "marketplace-error",
                }
            }
        }),
        encoding="utf-8",
    )
    assert run_scan_worker.bundle_has_immutable_identity(
        bundle,
        {"extension_id": "example.extension", "version": "1.0.0"},
    ) is False


def test_bundle_identity_contract_accepts_exact_artifact(tmp_path: Path) -> None:
    bundle = tmp_path / "scan.json"
    digest = "a" * 64
    bundle.write_text(
        json.dumps({
            "extensions": {
                "extensions/example.extension-1.0.0.json": {
                    "extension_id": "example.extension",
                    "version": "1.0.0",
                    "artifact_identity": {
                        "extension_id": "example.extension",
                        "version": "1.0.0",
                        "sha256": digest,
                    },
                }
            }
        }),
        encoding="utf-8",
    )
    assert run_scan_worker.bundle_has_immutable_identity(
        bundle,
        {"extension_id": "example.extension", "version": "1.0.0"},
    ) is True


def test_scan_failure_reason_exposes_bounded_manifest_failure(tmp_path: Path) -> None:
    bundle = tmp_path / "scan.json"
    bundle.write_text(
        json.dumps({
            "extensions": [{
                "extension_id": "Codium.qodogen",
                "version": "0.14.2",
                "artifact_inventory": {
                    "skipped_reason": "VSIX did not contain an extension package.json",
                },
            }]
        }),
        encoding="utf-8",
    )
    reason = run_scan_worker.scan_failure_reason(
        bundle,
        {"extension_id": "Codium.qodogen", "version": "0.14.2"},
    )
    assert reason == (
        "Deep Scan failed before a canonical report was produced for "
        "Codium.qodogen@0.14.2: VSIX did not contain an extension package.json"
    )


def test_worker_drains_until_claim_endpoint_is_empty(tmp_path: Path) -> None:
    job = {
        "id": "job-1",
        "extension_id": "publisher.extension",
        "version": "1.0.0",
        "callback_url": "https://example.invalid/callback",
    }
    with patch.dict(
        "os.environ",
        {
            "SCAN_CLAIM_URLS": "https://example.invalid/claim",
            "SCAN_RUNNER_ID": "runner-1",
            "SCAN_JOBS_PER_WORKER": "4",
            "SCAN_EMPTY_CLAIM_RETRIES": "0",
            "IDE_SCANNER_WORKER_ARTIFACTS": str(tmp_path),
        },
        clear=True,
    ), patch.object(run_scan_worker.claim_scan, "urllib") as urllib_module, patch.object(
        run_scan_worker.claim_scan, "claim_job", side_effect=[job, None]
    ) as claim_job, patch.object(run_scan_worker, "run_scan", return_value=True) as run_scan, patch.object(
        run_scan_worker, "submit_result", return_value=True
    ) as submit_result, patch.object(run_scan_worker, "sandbox_preflight", return_value={"status": "ready"}):
        assert run_scan_worker.main() == 0

    assert claim_job.call_count == 2
    assert run_scan.call_count == 1
    assert submit_result.call_count == 1
    urllib_module.request.install_opener.assert_called_once()


def test_worker_retries_transient_empty_claim(tmp_path: Path) -> None:
    job = {
        "id": "job-1",
        "extension_id": "publisher.extension",
        "version": "1.0.0",
        "callback_url": "https://example.invalid/callback",
    }
    with patch.dict(
        "os.environ",
        {
            "SCAN_CLAIM_URLS": "https://example.invalid/claim",
            "SCAN_RUNNER_ID": "runner-1",
            "SCAN_JOBS_PER_WORKER": "1",
            "SCAN_EMPTY_CLAIM_RETRIES": "1",
            "IDE_SCANNER_WORKER_ARTIFACTS": str(tmp_path),
        },
        clear=True,
    ), patch.object(run_scan_worker.claim_scan, "urllib") as urllib_module, patch.object(
        run_scan_worker.claim_scan, "claim_job", side_effect=[None, job]
    ) as claim_job, patch.object(run_scan_worker, "run_scan", return_value=True), patch.object(
        run_scan_worker, "submit_result", return_value=True
    ), patch.object(run_scan_worker.time, "sleep") as sleep, patch.object(
        run_scan_worker, "sandbox_preflight", return_value={"status": "ready"}
    ):
        assert run_scan_worker.main() == 0

    assert claim_job.call_count == 2
    sleep.assert_called_once_with(0.2)
    urllib_module.request.install_opener.assert_called_once()


def test_worker_retries_transient_claim_error(tmp_path: Path) -> None:
    job = {
        "id": "job-1",
        "extension_id": "publisher.extension",
        "version": "1.0.0",
        "callback_url": "https://example.invalid/callback",
    }
    with patch.dict(
        "os.environ",
        {
            "SCAN_CLAIM_URLS": "https://example.invalid/claim",
            "SCAN_RUNNER_ID": "runner-1",
            "SCAN_JOBS_PER_WORKER": "1",
            "SCAN_CLAIM_ERROR_RETRIES": "1",
            "IDE_SCANNER_WORKER_ARTIFACTS": str(tmp_path),
        },
        clear=True,
    ), patch.object(run_scan_worker.claim_scan, "urllib") as urllib_module, patch.object(
        run_scan_worker.claim_scan, "claim_job", side_effect=[RuntimeError("Scan claim returned HTTP 503"), job]
    ) as claim_job, patch.object(run_scan_worker, "run_scan", return_value=True), patch.object(
        run_scan_worker, "submit_result", return_value=True
    ), patch.object(run_scan_worker.time, "sleep") as sleep, patch.object(
        run_scan_worker, "sandbox_preflight", return_value={"status": "ready"}
    ):
        assert run_scan_worker.main() == 0

    assert claim_job.call_count == 2
    sleep.assert_called_once_with(0.5)
    urllib_module.request.install_opener.assert_called_once()


def test_failed_scan_is_reported_without_failing_the_worker_run(tmp_path: Path) -> None:
    job = {
        "id": "job-1",
        "extension_id": "publisher.extension",
        "version": "1.0.0",
        "callback_url": "https://example.invalid/callback",
    }
    with patch.dict(
        "os.environ",
        {
            "SCAN_CLAIM_URLS": "https://example.invalid/claim",
            "SCAN_RUNNER_ID": "runner-1",
            "SCAN_JOBS_PER_WORKER": "1",
            "IDE_SCANNER_WORKER_ARTIFACTS": str(tmp_path),
        },
        clear=True,
    ), patch.object(run_scan_worker.claim_scan, "urllib") as urllib_module, patch.object(
        run_scan_worker.claim_scan, "claim_job", return_value=job
    ), patch.object(run_scan_worker, "run_scan", return_value=False), patch.object(
        run_scan_worker,
        "scan_failure_reason",
        return_value="bounded reason",
    ), patch.object(
        run_scan_worker, "submit_result", return_value=True
    ) as submit_result, patch.object(run_scan_worker, "sandbox_preflight", return_value={"status": "ready"}):
        assert run_scan_worker.main() == 0

    submit_result.assert_called_once_with(job, None, error_message="bounded reason")
    urllib_module.request.install_opener.assert_called_once()


def test_worker_refuses_to_claim_when_runtime_preflight_is_unavailable() -> None:
    with patch.object(
        run_scan_worker,
        "sandbox_preflight",
        return_value={"status": "unavailable", "error": "namespace denied"},
    ):
        try:
            run_scan_worker.require_runtime_preflight()
        except RuntimeError as error:
            assert "namespace denied" in str(error)
        else:
            raise AssertionError("worker must refuse an unavailable runtime sandbox")


def test_worker_exits_before_claiming_when_runtime_preflight_is_unavailable() -> None:
    with patch.dict("os.environ", {}, clear=True), patch.object(
        run_scan_worker,
        "sandbox_preflight",
        return_value={"status": "unavailable", "error": "namespace denied"},
    ), patch.object(run_scan_worker.claim_scan, "claim_job") as claim_job:
        assert run_scan_worker.main() == 2
    claim_job.assert_not_called()


def test_submit_result_passes_server_bound_purpose_to_callback(tmp_path: Path) -> None:
    bundle = tmp_path / "bundle.json"
    bundle.write_text('{"extensions":[]}', encoding="utf-8")
    seen = []
    def callback(args):
        seen.append((args, os.environ.get("SCAN_PURPOSE")))
        return 0
    job = {"id": "550e8400-e29b-41d4-a716-446655440000", "callback_url": "https://example.invalid/callback", "scan_purpose": "public_intelligence"}
    with patch.dict(os.environ, {"SCAN_PURPOSE": "stale"}, clear=False), patch.object(run_scan_worker.callback_scan, "main", side_effect=callback):
        assert run_scan_worker.submit_result(job, bundle)
        assert os.environ["SCAN_PURPOSE"] == "stale"
    assert seen == [([str(bundle)], "public_intelligence")]
    receipt = json.loads(bundle.with_suffix(".callback.json").read_text())
    assert receipt["job_id"] == job["id"]
    assert receipt["scan_purpose"] == "public_intelligence"
    assert receipt["bundle_sha256"] == run_scan_worker.callback_receipt.bundle_digest(bundle)


@pytest.mark.parametrize(("status", "code", "retry_after"), [
    (507, "scan_storage_capacity_exceeded", None),
    (429, "daily_read_quota", "43200"),
    (429, "daily_write_quota", "60"),
])
def test_storage_deferral_stops_claim_drain_and_preserves_exact_replay_artifact(
    tmp_path: Path, status: int, code: str, retry_after: str | None,
) -> None:
    job = {
        "id": "550e8400-e29b-41d4-a716-446655440000",
        "extension_id": "fixture.extension", "version": "1.0.0",
        "callback_url": "https://example.invalid/callback",
        "scan_purpose": "public_intelligence",
    }
    exact = b'{"extensions":[{"extension_id":"fixture.extension","version":"1.0.0"}]}\n'
    bundle = tmp_path / f"{job['id']}.json"

    def produce_bundle(_job, path, *, timeout_seconds):
        path.write_bytes(exact)
        return True

    error = urllib.error.HTTPError(
        job["callback_url"], status, "Storage unavailable",
        {"Retry-After": retry_after} if retry_after is not None else {},
        io.BytesIO(json.dumps({"code": code, "callback_state": "result_saved"}).encode()),
    )
    with patch.dict(os.environ, {
        "SCAN_CLAIM_URLS": "https://example.invalid/claim",
        "SCAN_INTERNAL_ALLOWED_HOSTS": "example.invalid",
        "SCAN_CALLBACK_SECRET": "fixture-secret",
        "SCAN_JOBS_PER_WORKER": "4",
        "SCAN_EMPTY_CLAIM_RETRIES": "0",
        "IDE_SCANNER_WORKER_ARTIFACTS": str(tmp_path),
    }, clear=True), patch.object(run_scan_worker, "sandbox_preflight", return_value={"status": "ready"}), patch.object(
        run_scan_worker.claim_scan, "claim_job", side_effect=[job, None]
    ) as claim, patch.object(run_scan_worker, "run_scan", side_effect=produce_bundle) as scan, patch.object(
        run_scan_worker.callback_scan.urllib.request, "urlopen", side_effect=error
    ) as submit, patch.object(run_scan_worker, "report_failure") as fail, patch.object(run_scan_worker.time, "sleep") as sleep:
        assert run_scan_worker.main() == 1

    claim.assert_called_once()
    scan.assert_called_once()
    submit.assert_called_once()
    fail.assert_not_called()
    sleep.assert_not_called()
    assert bundle.read_bytes() == exact
    receipt = json.loads(bundle.with_suffix(".callback.json").read_text())
    assert receipt["job_id"] == job["id"]
    assert receipt["scan_purpose"] == job["scan_purpose"]
    assert receipt["bundle_sha256"] == run_scan_worker.callback_receipt.bundle_digest(bundle)


def test_storage_deferral_on_failure_callback_does_not_submit_another_failure(tmp_path: Path) -> None:
    job = {
        "id": "550e8400-e29b-41d4-a716-446655440000",
        "extension_id": "fixture.extension", "version": "1.0.0",
        "callback_url": "https://example.invalid/callback",
    }
    error = run_scan_worker.callback_scan.CallbackStorageDeferred(507, "scan_storage_capacity_exceeded", None, None)
    with patch.dict(os.environ, {
        "SCAN_CLAIM_URLS": "https://example.invalid/claim",
        "SCAN_JOBS_PER_WORKER": "4",
        "SCAN_EMPTY_CLAIM_RETRIES": "0",
        "IDE_SCANNER_WORKER_ARTIFACTS": str(tmp_path),
    }, clear=True), patch.object(run_scan_worker, "sandbox_preflight", return_value={"status": "ready"}), patch.object(
        run_scan_worker.claim_scan, "claim_job", side_effect=[job, None]
    ) as claim, patch.object(run_scan_worker, "run_scan", side_effect=RuntimeError("fixture scanner failure")), patch.object(
        run_scan_worker.callback_scan, "main", side_effect=error
    ) as submit:
        assert run_scan_worker.main() == 1
    claim.assert_called_once()
    submit.assert_called_once_with([])


@pytest.mark.parametrize("status", [429, 507])
def test_storage_response_at_claim_does_not_retry_or_send_callback(status: int) -> None:
    with patch.object(run_scan_worker.claim_scan, "claim_job", side_effect=RuntimeError(f"Scan claim returned HTTP {status}")) as claim, patch.object(
        run_scan_worker.time, "sleep"
    ) as sleep:
        with pytest.raises(RuntimeError, match=f"HTTP {status}"):
            run_scan_worker.claim_with_retries("https://example.invalid/claim", job_id=None, runner_suffix="0", retries=5, error_retries=8)
    claim.assert_called_once()
    sleep.assert_not_called()
