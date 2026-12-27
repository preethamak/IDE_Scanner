from __future__ import annotations

import io
import json
import urllib.error
from http.client import HTTPException, IncompleteRead
from pathlib import Path
from unittest.mock import patch

import pytest

from scripts import run_scan_worker


URL = "https://example.invalid/claim?scope=fixture"


def fixture_environment(tmp_path: Path) -> dict[str, str]:
    return {
        "SCAN_CLAIM_URLS": URL,
        "SCAN_RUNNER_SECRET": "fixture-secret",
        "SCAN_INTERNAL_ALLOWED_HOSTS": "example.invalid",
        "SCAN_GITHUB_SHA": "a" * 40,
        "SCAN_JOBS_PER_WORKER": "4",
        "SCAN_EMPTY_CLAIM_RETRIES": "5",
        "SCAN_CLAIM_ERROR_RETRIES": "8",
        "IDE_SCANNER_WORKER_ARTIFACTS": str(tmp_path),
    }


@pytest.mark.parametrize(("status", "code", "retry", "expected_retry"), [
    (507, "scan_storage_capacity_exceeded", None, None),
    (429, "daily_read_quota", "43200", 43200),
    (429, "daily_write_quota", "60", 60),
    (429, "daily_write_quota", "86401", None),
])
def test_worker_reports_typed_claim_deferral_without_claim_retry_or_scan(
    tmp_path: Path, capsys, status: int, code: str, retry: str | None, expected_retry: int | None,
) -> None:
    message = (
        "Scan storage is at capacity; operator intervention is required."
        if status == 507 else
        f"The scan queue is paused until the D1 daily row-{'read' if code == 'daily_read_quota' else 'write'} limit resets."
    )
    body = json.dumps({"code": code, "error": message}).encode()
    response = urllib.error.HTTPError(URL, status, "fixture", {"Retry-After": retry} if retry else {}, io.BytesIO(body))
    with patch.dict("os.environ", fixture_environment(tmp_path), clear=True), patch.object(
        run_scan_worker, "sandbox_preflight", return_value={"status": "ready"}
    ), patch.object(run_scan_worker.claim_scan.urllib.request, "urlopen", side_effect=response) as transport, patch.object(
        run_scan_worker, "run_scan"
    ) as scan, patch.object(run_scan_worker, "submit_result") as submit, patch.object(
        run_scan_worker, "report_failure"
    ) as fail, patch.object(run_scan_worker.time, "sleep") as sleep:
        assert run_scan_worker.main() == 1

    transport.assert_called_once()
    scan.assert_not_called()
    submit.assert_not_called()
    fail.assert_not_called()
    sleep.assert_not_called()
    captured = capsys.readouterr()
    assert json.loads(captured.out) == {
        "completed": 0, "failures": 0, "max_jobs": 4,
        "claim_deferred": {"http_status": status, "code": code, "retry_after_seconds": expected_retry},
    }
    assert message not in captured.out + captured.err
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize(("status", "body", "response_url"), [
    (507, b'{"code":"other"}', URL),
    (429, b'{"code":"scan_storage_capacity_exceeded"}', URL),
    (429, b'{"code":"daily_read_quota","code":"daily_write_quota"}', URL),
    (429, b'{"code":"daily_read_quota","bad":NaN}', URL),
    (507, b'{"code":"scan_storage_capacity_exceeded","pad":"' + b'x' * 2100 + b'"}', URL),
    (507, b'<html>gateway</html>', URL),
    (507, b'{"code":"scan_storage_capacity_exceeded"}', "https://example.invalid/other?scope=fixture"),
    (429, b'{"code":"daily_read_quota"}', "https://example.invalid/claim?scope=other"),
])
def test_worker_keeps_unrecognized_claim_responses_as_ordinary_failures(
    tmp_path: Path, capsys, status: int, body: bytes, response_url: str,
) -> None:
    response = urllib.error.HTTPError(response_url, status, "fixture", {}, io.BytesIO(body))
    with patch.dict("os.environ", fixture_environment(tmp_path), clear=True), patch.object(
        run_scan_worker, "sandbox_preflight", return_value={"status": "ready"}
    ), patch.object(run_scan_worker.claim_scan.urllib.request, "urlopen", side_effect=response) as transport, patch.object(
        run_scan_worker, "run_scan"
    ) as scan, patch.object(run_scan_worker, "submit_result") as submit, patch.object(
        run_scan_worker, "report_failure"
    ) as fail, patch.object(run_scan_worker.time, "sleep") as sleep:
        with pytest.raises(RuntimeError, match=f"Scan claim returned HTTP {status}"):
            run_scan_worker.main()

    transport.assert_called_once()
    scan.assert_not_called()
    submit.assert_not_called()
    fail.assert_not_called()
    sleep.assert_not_called()
    assert "claim_deferred" not in capsys.readouterr().out
    assert list(tmp_path.iterdir()) == []


def test_worker_omits_untrusted_callback_fields_in_typed_claim_response(tmp_path: Path, capsys) -> None:
    body = json.dumps({
        "code": "scan_storage_capacity_exceeded",
        "error": "private-provider-detail",
        "callback_state": "result_saved",
    }).encode()
    response = urllib.error.HTTPError(URL, 507, "fixture", {}, io.BytesIO(body))
    with patch.dict("os.environ", fixture_environment(tmp_path), clear=True), patch.object(
        run_scan_worker, "sandbox_preflight", return_value={"status": "ready"}
    ), patch.object(run_scan_worker.claim_scan.urllib.request, "urlopen", side_effect=response) as transport, patch.object(
        run_scan_worker, "run_scan"
    ) as scan, patch.object(run_scan_worker, "submit_result") as submit, patch.object(
        run_scan_worker, "report_failure"
    ) as fail, patch.object(run_scan_worker.time, "sleep") as sleep:
        assert run_scan_worker.main() == 1
    transport.assert_called_once()
    scan.assert_not_called()
    submit.assert_not_called()
    fail.assert_not_called()
    sleep.assert_not_called()
    captured = capsys.readouterr()
    assert json.loads(captured.out)["claim_deferred"] == {
        "http_status": 507, "code": "scan_storage_capacity_exceeded", "retry_after_seconds": None,
    }
    assert "private-provider-detail" not in captured.out + captured.err
    assert "result_saved" not in captured.out + captured.err
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize(("method", "stream_failure"), [
    ("read", IncompleteRead(b'{"code":"scan_storage_capacity_exceeded"', 100)),
    ("read", HTTPException("fixture stream failed")),
    ("close", OSError("fixture close failed")),
    ("close", HTTPException("fixture close failed")),
])
def test_worker_retains_original_claim_failure_for_response_stream_errors(
    tmp_path: Path, capsys, method: str, stream_failure: Exception,
) -> None:
    response = urllib.error.HTTPError(
        URL, 507, "fixture", {}, io.BytesIO(b'{"code":"scan_storage_capacity_exceeded"}'),
    )
    with patch.dict("os.environ", fixture_environment(tmp_path), clear=True), patch.object(
        run_scan_worker, "sandbox_preflight", return_value={"status": "ready"}
    ), patch.object(run_scan_worker.claim_scan.urllib.request, "urlopen", side_effect=response) as transport, patch.object(
        response, method, side_effect=stream_failure
    ) as stream, patch.object(run_scan_worker, "run_scan") as scan, patch.object(
        run_scan_worker, "submit_result"
    ) as submit, patch.object(run_scan_worker, "report_failure") as fail, patch.object(
        run_scan_worker.time, "sleep"
    ) as sleep:
        with pytest.raises(RuntimeError, match="Scan claim returned HTTP 507") as raised:
            run_scan_worker.main()
    assert raised.value.__cause__ is response
    transport.assert_called_once()
    stream.assert_called_once()
    scan.assert_not_called()
    submit.assert_not_called()
    fail.assert_not_called()
    sleep.assert_not_called()
    assert "claim_deferred" not in capsys.readouterr().out
    assert list(tmp_path.iterdir()) == []
