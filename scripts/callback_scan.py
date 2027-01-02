from __future__ import annotations

import hashlib
import hmac
import gzip
import io
import json
import math
import os
import sys
import subprocess
import time
import urllib.request
import urllib.error
import re
import zlib
from pathlib import Path
from urllib.parse import urlsplit

try:
    from scripts import scan_generation, callback_receipt
    from scripts.secure_http import install_secure_opener, validate_endpoint_url
except ModuleNotFoundError:  # Direct `python scripts/callback_scan.py` execution.
    import scan_generation  # type: ignore[no-redef]
    import callback_receipt  # type: ignore[no-redef]
    from secure_http import install_secure_opener, validate_endpoint_url  # type: ignore[no-redef]

MAX_CALLBACK_ERROR_BYTES = 2000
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


class CallbackStorageDeferred(RuntimeError):
    """Trusted callback response requires operator recovery or the UTC reset."""

    def __init__(self, status: int, code: str, retry_after_seconds: int | None, callback_state: str | None):
        self.status = status
        self.code = code
        self.retry_after_seconds = retry_after_seconds
        self.callback_state = callback_state
        message = f"Scan callback deferred (HTTP {status}, {code})."
        if retry_after_seconds is not None:
            message += f" Retry after {retry_after_seconds} seconds."
        if callback_state == "result_saved":
            message += " Result was saved; reconciliation remains deferred."
        elif callback_state == "processing_completed":
            message += " Callback processing completed; reconciliation remains deferred."
        super().__init__(message + " Preserve the exact callback evidence for replay.")


def same_callback_endpoint(configured: str, response_url: str) -> bool:
    """Only classify a response from the configured HTTPS path and query.

    The existing opener still permits same-origin redirects. Those responses
    keep their legacy retry behavior unless the exact endpoint is unchanged.
    """
    def identity(value: str) -> tuple[str, str, int, str, str] | None:
        try:
            url = urlsplit(value)
            if url.scheme.lower() != "https" or not url.hostname or url.username is not None or url.password is not None:
                return None
            return (url.scheme.lower(), url.hostname.lower().rstrip("."), url.port if url.port is not None else 443, url.path or "/", url.query)
        except (AttributeError, TypeError, ValueError):
            return None

    expected = identity(configured)
    return expected is not None and expected == identity(response_url)


def strict_json_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate callback response key")
        result[key] = value
    return result


def reject_json_constant(_value: str) -> object:
    raise ValueError("Invalid callback response constant")


def finite_json_float(value: str) -> float:
    number = float(value)
    if not math.isfinite(number):
        raise ValueError("Invalid callback response number")
    return number


def storage_deferral(status: int, raw: bytes, retry_after: str | None) -> CallbackStorageDeferred | None:
    """Recognize only exact status/code pairs from the validated HTTPS endpoint.

    A provider outage, proxy HTML, arbitrary 429, or truncated body must retain
    existing bounded retry behavior. The reset hint is for reporting only.
    """
    if status not in (429, 507) or len(raw) > MAX_CALLBACK_ERROR_BYTES:
        return None
    try:
        body = json.loads(raw.decode("utf-8"), object_pairs_hook=strict_json_object, parse_constant=reject_json_constant, parse_float=finite_json_float)
    except (UnicodeDecodeError, ValueError, RecursionError):
        return None
    if not isinstance(body, dict):
        return None
    code = body.get("code")
    if status == 507 and code != "scan_storage_capacity_exceeded":
        return None
    if status == 429 and code not in ("daily_read_quota", "daily_write_quota"):
        return None
    seconds = None
    if status == 429 and isinstance(retry_after, str) and re.fullmatch(r"[0-9]{1,5}", retry_after):
        value = int(retry_after)
        if 1 <= value <= 86400:
            seconds = value
    state = body.get("callback_state")
    if state not in ("result_saved", "processing_completed"):
        state = None
    return CallbackStorageDeferred(status, code, seconds, state)


def main(argv: list[str] | None = None) -> int:
    generation = scan_generation.configured_generation()
    if generation is not None:
        scan_generation.validate_control_endpoint(os.environ.get("SCAN_CALLBACK_URL", ""), "callback", generation)
    argv = sys.argv[1:] if argv is None else argv
    bundle_path = Path(argv[0]) if argv else None
    target_platform = os.environ.get("SCAN_TARGET_PLATFORM", "").strip().lower()
    if target_platform and not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,31}", target_platform):
        raise RuntimeError("target platform is invalid")
    value = {"job_id": os.environ["SCAN_JOB_ID"], "target_platform": target_platform or None}
    bundle_content: bytes | None = None
    stored_wire: bytes | None = None
    if generation is not None:
        if not scan_generation.JOB_RE.fullmatch(value["job_id"]):
            raise scan_generation.GenerationProtocolError("Fresh callback job identity is invalid.")
        value.pop("target_platform")
        value["scan_generation"] = generation
        if bundle_path is not None:
            if not bundle_path.is_file() or bundle_path.is_symlink() or bundle_path.stat().st_size > MAX_DECODED_CALLBACK_BYTES:
                raise scan_generation.GenerationProtocolError("Fresh callback bundle is missing or invalid.")
            try:
                with bundle_path.open("rb") as stream:
                    bundle_content = stream.read(MAX_DECODED_CALLBACK_BYTES + 1)
                if len(bundle_content) > MAX_DECODED_CALLBACK_BYTES:
                    raise ValueError("oversize bundle")
                stored_wire = callback_receipt.read_fresh_wire(
                    bundle_path, value["job_id"], generation, bundle_content, scan_generation.replay_build_context(),
                    os.environ.get("SCAN_PURPOSE", ""), target_platform, MAX_CALLBACK_BYTES,
                )
            except (OSError, ValueError) as error:
                raise scan_generation.GenerationProtocolError("Fresh callback requires the exact generation-bound receipt.") from error
            # No recompression on replay, even across Python versions.
            result = submit_callback(stored_wire, expected_generation=generation)
            print(fresh_callback_receipt(result, True))
            return 0
        value["scan_attempt"] = scan_generation.attempt_from_environment()
    elif bundle_path and bundle_path.exists():
        # A known fresh artifact cannot be silently sent by the old direct
        # CLI. Legacy artifacts/receipts retain their original path.
        callback_receipt.reject_fresh_receipt_in_legacy(bundle_path)
    if bundle_content is not None or (bundle_path and bundle_path.exists()):
        prepare_enabled = os.environ.get("SCAN_PREPARE_REPORT_OBJECTS") == "1"
        if prepare_enabled and bundle_path.stat().st_size > MAX_DECODED_CALLBACK_BYTES:
            raise RuntimeError("Prepared report bundle exceeds callback bound")
        value["bundle"] = json.loads(bundle_content) if bundle_content is not None else json.loads(bundle_path.read_text(encoding="utf-8"))
        if prepare_enabled:
            purpose = os.environ.get("SCAN_PURPOSE", "")
            if purpose not in KNOWN_SCAN_PURPOSES:
                raise RuntimeError("Prepared report requires a known claim scan purpose")
            value["prepared_report_objects"] = prepare_report_objects(value["bundle"], purpose)
    else:
        value["error"] = os.environ.get("SCAN_ERROR", "Deep Scan workflow failed before producing a report.")
    payload = encoded_payload(value)
    result = submit_callback(payload, expected_generation=generation) if generation is not None else submit_callback(payload)
    if generation is not None:
        result = fresh_callback_receipt(result, "bundle" in value)
    print(result)
    return 0


def fresh_callback_receipt(raw: str, has_bundle: bool) -> str:
    try:
        receipt = json.loads(raw)
    except (TypeError, ValueError):
        raise scan_generation.GenerationProtocolError("Fresh callback did not return a valid receipt.") from None
    if not isinstance(receipt, dict):
        raise scan_generation.GenerationProtocolError("Fresh callback did not return a valid receipt.")
    scan_id = receipt.get("scan_id")
    valid_scan = isinstance(scan_id, str) and scan_generation.GENERATION_RE.fullmatch(scan_id)
    if has_bundle and valid_scan and set(receipt) == {"scan_id"}:
        return json.dumps({"scan_id": scan_id})
    if not has_bundle and receipt == {"status": "failed"}:
        return json.dumps({"status": "failed"})
    raise scan_generation.GenerationProtocolError("Fresh callback did not return a verified result receipt.")


def validate_fresh_callback_payload(payload: bytes, generation: str) -> None:
    # The direct transport helper can also be called by replay clients.
    # Preserve the exact signed bytes, but refuse a missing/stale identity
    # before passing any report data to urllib.
    try:
        if len(payload) > MAX_CALLBACK_BYTES:
            raise ValueError("oversize")
        with gzip.GzipFile(fileobj=io.BytesIO(payload)) as stream:
            raw = stream.read(MAX_DECODED_CALLBACK_BYTES + 1)
        if len(raw) > MAX_DECODED_CALLBACK_BYTES:
            raise ValueError("oversize")
        value = json.loads(raw, object_pairs_hook=scan_generation.unique_json_object, parse_constant=reject_json_constant, parse_float=finite_json_float)
        scan_generation.verify_generation_echo(value, generation)
        attempt = scan_generation.parse_attempt(value.get("scan_attempt"))
        if "SCAN_ATTEMPT_JSON" in os.environ and scan_generation.attempt_from_environment() != attempt:
            raise ValueError("Wrong callback attempt context")
        if "bundle" in value:
            request = scan_generation.parse_provider_request(value.get("provider_request"))
            if not scan_generation.provider_bundle_matches(value["bundle"], request):
                raise ValueError("Fresh callback provider request differs from bundle")
        expected_keys = {"job_id", "scan_generation", "scan_attempt"} | ({"bundle", "provider_request"} if "bundle" in value else {"error"})
        if (
            not isinstance(value, dict)
            or set(value) != expected_keys
            or value.get("job_id") != os.environ.get("SCAN_JOB_ID")
            or not scan_generation.JOB_RE.fullmatch(str(value.get("job_id") or ""))
            or ("error" in value) == ("bundle" in value)
            or ("error" in value and not isinstance(value["error"], str))
            or ("bundle" in value and not isinstance(value["bundle"], dict))
            or "prepared_report_objects" in value
        ):
            raise ValueError("wrong callback contract")
    except (OSError, EOFError, ValueError, TypeError, RecursionError, zlib.error) as error:
        raise scan_generation.GenerationProtocolError("Fresh signed callback payload does not match the selected generation.") from error


def reject_fresh_callback_in_legacy(payload: bytes) -> None:
    """A direct transport caller must not forward a known fresh envelope.

    Check the normal gzip wire format within the receiver's existing bounds.
    Legacy opaque/malformed payloads retain their old error handling; a valid
    JSON object with a generation field is never a legacy callback.
    """
    if not payload.startswith(b"\x1f\x8b"):
        return
    if len(payload) > MAX_CALLBACK_BYTES:
        raise RuntimeError("Callback exceeds compressed transport bound")
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(payload)) as stream:
            raw = stream.read(MAX_DECODED_CALLBACK_BYTES + 1)
    except (OSError, EOFError, zlib.error):
        return
    if len(raw) > MAX_DECODED_CALLBACK_BYTES:
        raise RuntimeError("Callback exceeds decoded transport bound")
    try:
        value = json.loads(raw)
    except (TypeError, ValueError, RecursionError):
        return
    scan_generation.verify_generation_echo(value, None)


def submit_callback(payload: bytes, *, expected_generation: str | None = None) -> str:
    generation = scan_generation.configured_generation()
    if expected_generation is not None and generation != expected_generation:
        raise scan_generation.GenerationProtocolError("Fresh callback mode changed before submission.")
    configured_url = os.environ["SCAN_CALLBACK_URL"]
    scan_generation.validate_control_endpoint(configured_url, "callback", generation)
    validate_endpoint_url(
        configured_url,
        label="scan callback URL",
        allowed_hosts_env="SCAN_INTERNAL_ALLOWED_HOSTS",
    )
    if generation is None:
        reject_fresh_callback_in_legacy(payload)
        install_secure_opener()
    else:
        validate_fresh_callback_payload(payload, generation)
        scan_generation.install_generation_opener()
    last_error: BaseException | None = None
    for attempt in range(CALLBACK_ATTEMPTS):
        try:
            request = signed_request(payload, configured_url) if generation is not None else signed_request(payload)
            with urllib.request.urlopen(request, timeout=60) as response:
                if generation is not None:
                    if response.status != 200:
                        raise scan_generation.GenerationProtocolError("Fresh callback did not return HTTP 200.")
                    return json.dumps(scan_generation.read_control_json(response, configured_url))
                return response.read().decode()
        except urllib.error.HTTPError as error:
            if generation is not None:
                try:
                    scan_generation.validate_response_endpoint(error, configured_url)
                    if error.code in (404, 409):
                        raise scan_generation.GenerationProtocolError("Fresh callback was rejected by the selected generation.")
                except scan_generation.GenerationProtocolError:
                    error.close()
                    raise
            try:
                raw = error.read(MAX_CALLBACK_ERROR_BYTES + 1)
                retry_after = error.headers.get("Retry-After") if error.headers else None
                response_url = error.geturl()
            finally:
                error.close()
            deferred = storage_deferral(error.code, raw, retry_after) if same_callback_endpoint(configured_url, response_url) else None
            if deferred is not None:
                raise deferred from None
            detail = raw[:MAX_CALLBACK_ERROR_BYTES].decode("utf-8", errors="replace")
            last_error = RuntimeError(f"Fresh callback returned HTTP {error.code}.") if generation is not None else RuntimeError(f"Scan callback returned HTTP {error.code}: {detail}")
            if not is_retryable_http_error(error.code, detail):
                if generation is not None:
                    raise last_error from None
                raise last_error from error
        except (urllib.error.URLError, TimeoutError) as error:
            last_error = RuntimeError("Fresh callback transport failed.") if generation is not None else error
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
    fresh = "scan_generation" in value
    raw = json.dumps(value, separators=(",", ":"), allow_nan=not (prepared or fresh)).encode()
    if (prepared or fresh) and len(raw) > MAX_DECODED_CALLBACK_BYTES:
        raise RuntimeError(("Prepared" if prepared else "Fresh") + " callback exceeds decoded transport bound")
    payload = gzip.compress(raw, compresslevel=9)
    if (prepared or fresh) and len(payload) > MAX_CALLBACK_BYTES:
        raise RuntimeError(("Prepared" if prepared else "Fresh") + " callback exceeds compressed transport bound")
    return payload


def signed_request(payload: bytes, fixed_url: str | None = None) -> urllib.request.Request:
    endpoint = fixed_url if fixed_url is not None else os.environ["SCAN_CALLBACK_URL"]
    if fixed_url is not None:
        generation = scan_generation.configured_generation()
        if generation is None:
            raise scan_generation.GenerationProtocolError("Fresh callback mode changed before signing.")
        scan_generation.validate_control_endpoint(endpoint, "callback", generation)
    signature = hmac.new(os.environ["SCAN_CALLBACK_SECRET"].encode(), payload, hashlib.sha256).hexdigest()
    return urllib.request.Request(endpoint, data=payload, method="POST", headers={"Content-Type": "application/json", "Content-Encoding": "gzip", "X-IDE-Scanner-Signature": signature, "User-Agent": USER_AGENT})


if __name__ == "__main__":
    raise SystemExit(main())
