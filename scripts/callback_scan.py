from __future__ import annotations

import hashlib
import hmac
import gzip
import json
import os
import sys
import subprocess
import time
import urllib.request
import urllib.error
import re
from pathlib import Path

try:
    from scripts.secure_http import install_secure_opener, validate_endpoint_url
except ModuleNotFoundError:  # Direct `python scripts/callback_scan.py` execution.
    from secure_http import install_secure_opener, validate_endpoint_url  # type: ignore[no-redef]

CALLBACK_ATTEMPTS = 4
CALLBACK_RETRY_DELAYS_SECONDS = (2, 5, 10)
RETRYABLE_HTTP_STATUSES = frozenset({408, 425, 429, 500, 502, 503, 504})
TRANSIENT_UPSTREAM_MARKERS = (
    "cloudflare",
    "gateway.supabase.co",
    "status 520",
    "temporarily unavailable",
    "web server is returning an unknown error",
)
USER_AGENT = "ide-scanner-github-actions/1"
MAX_CALLBACK_BYTES = 10 * 1024 * 1024
MAX_DECODED_CALLBACK_BYTES = 50 * 1024 * 1024
MAX_PREPARED_OUTPUT_BYTES = 12 * 1024 * 1024
KNOWN_SCAN_PURPOSES = frozenset({"public_intelligence", "benchmark", "user_request", "guest_trial", "team_badge"})


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    bundle_path = Path(argv[0]) if argv else None
    target_platform = os.environ.get("SCAN_TARGET_PLATFORM", "").strip().lower()
    if target_platform and not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,31}", target_platform):
        raise RuntimeError("target platform is invalid")
    value = {"job_id": os.environ["SCAN_JOB_ID"], "target_platform": target_platform or None}
    if bundle_path and bundle_path.exists():
        prepare_enabled = os.environ.get("SCAN_PREPARE_REPORT_OBJECTS") == "1"
        if prepare_enabled and bundle_path.stat().st_size > MAX_DECODED_CALLBACK_BYTES:
            raise RuntimeError("Prepared report bundle exceeds callback bound")
        value["bundle"] = json.loads(bundle_path.read_text(encoding="utf-8"))
        if prepare_enabled:
            purpose = os.environ.get("SCAN_PURPOSE", "")
            if purpose not in KNOWN_SCAN_PURPOSES:
                raise RuntimeError("Prepared report requires a known claim scan purpose")
            value["prepared_report_objects"] = prepare_report_objects(value["bundle"], purpose)
    else:
        value["error"] = os.environ.get("SCAN_ERROR", "Deep Scan workflow failed before producing a report.")
    payload = encoded_payload(value)
    print(submit_callback(payload))
    return 0


def submit_callback(payload: bytes) -> str:
    validate_endpoint_url(
        os.environ["SCAN_CALLBACK_URL"],
        label="scan callback URL",
        allowed_hosts_env="SCAN_INTERNAL_ALLOWED_HOSTS",
    )
    install_secure_opener()
    last_error: BaseException | None = None
    for attempt in range(CALLBACK_ATTEMPTS):
        try:
            with urllib.request.urlopen(signed_request(payload), timeout=60) as response:
                return response.read().decode()
        except urllib.error.HTTPError as error:
            detail = error.read().decode("utf-8", errors="replace")[:2000]
            last_error = RuntimeError(f"Scan callback returned HTTP {error.code}: {detail}")
            if not is_retryable_http_error(error.code, detail):
                raise last_error from error
        except (urllib.error.URLError, TimeoutError) as error:
            last_error = error
        if attempt < CALLBACK_ATTEMPTS - 1:
            time.sleep(CALLBACK_RETRY_DELAYS_SECONDS[attempt])
    raise RuntimeError(f"Scan callback failed after {CALLBACK_ATTEMPTS} attempts: {last_error}") from last_error


def is_retryable_http_error(status: int, detail: str) -> bool:
    if status in RETRYABLE_HTTP_STATUSES:
        return True
    normalized = detail.lower()
    return status == 422 and any(marker in normalized for marker in TRANSIENT_UPSTREAM_MARKERS)


def prepare_report_objects(bundle: object, purpose: str) -> dict[str, object]:
    """Run the exact JS compaction/encoding contract outside the web Worker.

    Only the signed callback receives the resulting compressed candidates. The
    helper has no API credentials, arbitrary URL or object-store access.
    """
    if purpose not in KNOWN_SCAN_PURPOSES:
        raise RuntimeError("Prepared report requires a known claim scan purpose")
    input_bytes = json.dumps({"bundle": bundle, "scan_purpose": purpose}, separators=(",", ":"), allow_nan=False).encode()
    if len(input_bytes) > MAX_DECODED_CALLBACK_BYTES:
        raise RuntimeError("Prepared report input exceeds callback bound")
    helper = Path(__file__).with_name("prepare_report_objects.mjs")
    try:
        result = subprocess.run(
            ["node", str(helper)], input=input_bytes, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            timeout=60, check=False,
            env={"PATH": os.environ.get("PATH", os.defpath)},
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise RuntimeError("Prepared report helper is unavailable or timed out") from error
    # Do not print helper stderr: malformed report data can contain sensitive
    # evidence, and errors should remain generic on this transport boundary.
    if result.returncode != 0 or not result.stdout or len(result.stdout) > MAX_PREPARED_OUTPUT_BYTES:
        raise RuntimeError("Prepared report helper rejected or exceeded its output bound")
    prepared = json.loads(result.stdout)
    if not isinstance(prepared, dict) or prepared.get("format") != "abscissa-prepared-report-objects-v1":
        raise RuntimeError("Prepared report helper returned an invalid contract")
    return prepared


def encoded_payload(value: dict[str, object]) -> bytes:
    prepared = "prepared_report_objects" in value
    raw = json.dumps(value, separators=(",", ":"), allow_nan=not prepared).encode()
    if prepared and len(raw) > MAX_DECODED_CALLBACK_BYTES:
        raise RuntimeError("Prepared callback exceeds decoded transport bound")
    payload = gzip.compress(raw, compresslevel=9)
    if prepared and len(payload) > MAX_CALLBACK_BYTES:
        raise RuntimeError("Prepared callback exceeds compressed transport bound")
    return payload


def signed_request(payload: bytes) -> urllib.request.Request:
    signature = hmac.new(os.environ["SCAN_CALLBACK_SECRET"].encode(), payload, hashlib.sha256).hexdigest()
    return urllib.request.Request(os.environ["SCAN_CALLBACK_URL"], data=payload, method="POST", headers={"Content-Type": "application/json", "Content-Encoding": "gzip", "X-IDE-Scanner-Signature": signature, "User-Agent": USER_AGENT})


if __name__ == "__main__":
    raise SystemExit(main())
