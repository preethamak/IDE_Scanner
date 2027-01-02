"""Disabled-by-default, staging-only scan transport contract (#238 receiver).

This module does not configure or dispatch a runner. The generation UUID is
an opaque routing identity, not a credential, lease or publication proof.
"""
from __future__ import annotations

import json
import math
import os
import re
import urllib.request
from urllib.parse import urlsplit

STAGING_ORIGIN = "https://testui.abscissa.dev"
STAGING_HOST = "testui.abscissa.dev"
ENDPOINTS = {
    "enqueue": STAGING_ORIGIN + "/api/internal/scan-jobs/enqueue",
    "claim": STAGING_ORIGIN + "/api/internal/scan-jobs/claim",
    "callback": STAGING_ORIGIN + "/api/internal/scan-results",
}
GENERATION_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")
JOB_RE = re.compile(r"(?:candidate-)?[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}", re.I)
EXTENSION_RE = re.compile(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_.-]+")
VERSION_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9.+_-]{0,79}")
TARGET_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,31}")
BUILD_RE = re.compile(r"[0-9a-f]{40}")
PURPOSES = frozenset({"benchmark", "public_intelligence", "user_request", "guest_trial", "team_badge"})
MAX_CONTROL_RESPONSE_BYTES = 64 * 1024
MAX_SAFE_INTEGER = 9007199254740991
ATTEMPT_KEYS = {"attempt_count", "runner_id", "github_run_id", "scanner_build"}


def parse_attempt(value: object) -> dict[str, object]:
    """Same four-field contract as web #242, including JSON safe integers."""
    if not isinstance(value, dict) or set(value) != ATTEMPT_KEYS:
        raise GenerationProtocolError("Fresh scan attempt is missing or malformed.")
    for key in ("attempt_count", "github_run_id"):
        if type(value[key]) is not int or not 0 < value[key] <= MAX_SAFE_INTEGER:
            raise GenerationProtocolError("Fresh scan attempt integer is invalid.")
    runner, build = value["runner_id"], value["scanner_build"]
    if not isinstance(runner, str) or not re.fullmatch(r"[a-zA-Z0-9._:-]{1,120}", runner) or not isinstance(build, str) or not BUILD_RE.fullmatch(build):
        raise GenerationProtocolError("Fresh scan attempt identity is invalid.")
    return {key: value[key] for key in ("attempt_count", "runner_id", "github_run_id", "scanner_build")}


def attempt_from_environment() -> dict[str, object]:
    try:
        return parse_attempt(json.loads(os.environ.get("SCAN_ATTEMPT_JSON", ""), object_pairs_hook=unique_json_object))
    except (ValueError, TypeError) as error:
        raise GenerationProtocolError("Fresh callback needs the exact claim attempt.") from error


def validate_claim_attempt(job: dict, request: dict) -> None:
    attempt = parse_attempt(job.get("scan_attempt"))
    if attempt["runner_id"] != request["runner_id"] or attempt["github_run_id"] != int(request["github_run_id"]) or attempt["scanner_build"] != request["github_sha"]:
        raise GenerationProtocolError("Fresh scan claim attempt differs from request.")


class GenerationProtocolError(RuntimeError):
    """A generation/origin mismatch must stop before acquisition/callback."""


def valid_generation_id(value: object) -> bool:
    return isinstance(value, str) and GENERATION_RE.fullmatch(value) is not None


def configured_generation() -> str | None:
    # Absence of both keys preserves the old transport exactly. Partial or
    # explicitly empty configuration must not silently switch to production.
    if "SCAN_GENERATION_ORIGIN" not in os.environ and "SCAN_GENERATION_ID" not in os.environ:
        return None
    origin = os.environ.get("SCAN_GENERATION_ORIGIN")
    generation = os.environ.get("SCAN_GENERATION_ID")
    if origin != STAGING_ORIGIN or not valid_generation_id(generation):
        raise GenerationProtocolError("Fresh scan generation requires the exact staging origin and canonical generation UUID.")
    if os.environ.get("SCAN_INTERNAL_ALLOWED_HOSTS") != STAGING_HOST:
        raise GenerationProtocolError("Fresh scan generation requires the staging-only callback host.")
    if os.environ.get("SCAN_PREPARE_REPORT_OBJECTS") == "1":
        raise GenerationProtocolError("Prepared report writes are unavailable in the fresh scan generation.")
    assert isinstance(generation, str)  # validated above
    return generation


def require_scanner_build(generation: str | None, *, worker: bool = False) -> None:
    if generation is None:
        return
    claim_build = os.environ.get("SCAN_GITHUB_SHA", "")
    if not BUILD_RE.fullmatch(claim_build) or (worker and os.environ.get("IDE_SCANNER_BUILD_SHA") != claim_build):
        raise GenerationProtocolError("Fresh scanner acquisition requires matching exact lowercase claim and report build identities.")


def replay_build_context() -> str | None:
    # A replay may not have a current checkout/build environment. If one is
    # supplied, it must agree with the receipt rather than silently retarget it.
    builds = [os.environ[key] for key in ("SCAN_GITHUB_SHA", "IDE_SCANNER_BUILD_SHA") if os.environ.get(key)]
    if any(not BUILD_RE.fullmatch(build) for build in builds) or len(set(builds)) > 1:
        raise GenerationProtocolError("Fresh callback build context is invalid or inconsistent.")
    return builds[0] if builds else None


def validate_control_endpoint(url: str, operation: str, generation: str | None) -> None:
    if generation is not None:
        if not valid_generation_id(generation) or url != ENDPOINTS[operation]:
            raise GenerationProtocolError("Fresh scan generation endpoint does not match the exact staging route.")
        return
    # An accidentally supplied staging URL must never get the legacy bearer
    # payload without an explicit generation. Other legacy hosts/contracts
    # continue through the existing secure_http validation.
    try:
        is_staging = (urlsplit(url).hostname or "").lower().rstrip(".") == STAGING_HOST
    except (ValueError, AttributeError, TypeError):
        is_staging = False
    if is_staging:
        raise GenerationProtocolError("Staging scan endpoints require explicit fresh generation configuration.")


def validate_claim_urls(generation: str | None) -> list[str]:
    configured = os.environ.get("SCAN_CLAIM_URLS") or os.environ.get("SCAN_CLAIM_URL", "")
    urls = [url.strip() for url in configured.split(",") if url.strip()]
    if not urls:
        raise RuntimeError("SCAN_CLAIM_URLS or SCAN_CLAIM_URL is required")
    if generation is not None:
        # Exactly one route, no CSV fallback, no hidden second variable.
        if any(key in os.environ and os.environ[key] != ENDPOINTS["claim"] for key in ("SCAN_CLAIM_URLS", "SCAN_CLAIM_URL")) or urls != [ENDPOINTS["claim"]]:
            raise GenerationProtocolError("Fresh scan generation requires one exact staging claim endpoint.")
    for url in urls:
        validate_control_endpoint(url, "claim", generation)
    return urls


class RejectGenerationRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        # Do not forward the bearer or signed body even within the same origin
        # to an unverified path. The generation protocol has no redirect leg.
        raise GenerationProtocolError("Fresh scan generation redirects are not permitted.")


def install_generation_opener() -> None:
    urllib.request.install_opener(urllib.request.build_opener(RejectGenerationRedirect()))


def validate_response_endpoint(response, endpoint: str) -> None:
    try:
        if response.geturl() == endpoint:
            return
    except (AttributeError, TypeError, ValueError):
        pass
    raise GenerationProtocolError("Fresh scan response did not come from the exact staging endpoint.")


def unique_json_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate")
        result[key] = value
    return result


def _reject_constant(_value: str):
    raise ValueError("invalid constant")


def _finite_float(value: str) -> float:
    number = float(value)
    if not math.isfinite(number):
        raise ValueError("invalid number")
    return number


def read_control_json(response, endpoint: str) -> dict[str, object]:
    validate_response_endpoint(response, endpoint)
    try:
        raw = response.read(MAX_CONTROL_RESPONSE_BYTES + 1)
        if len(raw) > MAX_CONTROL_RESPONSE_BYTES:
            raise ValueError("oversize")
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_json_object, parse_constant=_reject_constant, parse_float=_finite_float)
    except (OSError, ValueError, TypeError, RecursionError) as error:
        raise GenerationProtocolError("Fresh scan response is missing or invalid.") from error
    if not isinstance(value, dict):
        raise GenerationProtocolError("Fresh scan response is missing or invalid.")
    return value


def verify_generation_echo(payload: object, generation: str | None) -> None:
    if generation is None:
        if isinstance(payload, dict) and ("scan_generation" in payload or "scan_attempt" in payload or "provider_request" in payload):
            raise GenerationProtocolError("Legacy scan response unexpectedly contains a generation identity.")
        return
    if not isinstance(payload, dict) or payload.get("scan_generation") != generation:
        raise GenerationProtocolError("Scan response does not match the selected generation.")


def validate_claim(job: object, generation: str | None, expected_job_id: str | None = None) -> None:
    verify_generation_echo(job, generation)
    if generation is None:
        if isinstance(job, dict) and isinstance(job.get("callback_url"), str):
            validate_control_endpoint(job["callback_url"], "callback", None)
        return
    if not isinstance(job, dict):
        raise GenerationProtocolError("Fresh scan claim is incomplete.")
    job_id, extension, version = job.get("id"), job.get("extension_id"), job.get("version")
    purpose, platform = job.get("scan_purpose"), job.get("target_platform")
    if (
        not isinstance(job_id, str) or not JOB_RE.fullmatch(job_id)
        or (expected_job_id is not None and job_id != expected_job_id)
        or not isinstance(extension, str) or len(extension) > 200 or not re.fullmatch(r"[a-z0-9][a-z0-9_-]*\.[a-z0-9][a-z0-9_.-]*", extension)
        or not isinstance(version, str) or not VERSION_RE.fullmatch(version)
        or purpose not in ("benchmark", "public_intelligence")
        or not isinstance(platform, str) or not TARGET_RE.fullmatch(platform)
        or job.get("registry") not in ("vs-marketplace", "openvsx")
        or (job.get("registry") == "openvsx" and platform != "universal")
        or not isinstance(job.get("callback_url"), str)
    ):
        raise GenerationProtocolError("Fresh scan claim identity is missing or invalid.")
    attempt = parse_attempt(job.get("scan_attempt"))
    if os.environ.get("SCAN_GITHUB_SHA") and attempt["scanner_build"] != os.environ["SCAN_GITHUB_SHA"]:
        raise GenerationProtocolError("Fresh claim attempt has a different scanner build.")
    validate_control_endpoint(job["callback_url"], "callback", generation)


PROVIDER_REQUEST_KEYS = {"extension_id", "version", "registry", "target_platform"}


def parse_provider_request(value: object) -> dict[str, str]:
    if not isinstance(value, dict) or set(value) != PROVIDER_REQUEST_KEYS:
        raise GenerationProtocolError("Fresh provider request is missing or malformed.")
    extension, version, registry, platform = (value[key] for key in ("extension_id", "version", "registry", "target_platform"))
    if (not isinstance(extension, str) or len(extension) > 200 or not re.fullmatch(r"[a-z0-9][a-z0-9_-]*\.[a-z0-9][a-z0-9_.-]*", extension)
            or not isinstance(version, str) or not VERSION_RE.fullmatch(version)
            or registry not in ("vs-marketplace", "openvsx")
            or not isinstance(platform, str) or not TARGET_RE.fullmatch(platform)
            or (registry == "openvsx" and platform != "universal")):
        raise GenerationProtocolError("Fresh provider request identity is invalid.")
    return {key: value[key] for key in ("extension_id", "version", "registry", "target_platform")}


def provider_request_from_claim(job: dict) -> dict[str, str]:
    return parse_provider_request({key: job.get(key) for key in PROVIDER_REQUEST_KEYS})


def provider_bundle_matches(bundle: object, request: object) -> bool:
    """Only check the local requested slot; never infer origin or acquisition proof."""
    target = parse_provider_request(request)
    if not isinstance(bundle, dict):
        return False
    rows = bundle.get("extensions")
    details = ([rows[target["extension_id"]]] if set(rows) == {target["extension_id"]} else []) if isinstance(rows, dict) else rows
    if not isinstance(details, list) or len(details) != 1 or not isinstance(details[0], dict):
        return False
    detail = details[0]
    identity = detail.get("artifact_identity")
    if not isinstance(identity, dict):
        return False
    digest = identity.get("sha256")
    return (all(identity.get(key) == value for key, value in target.items())
            and all(key not in detail or detail[key] == value for key, value in target.items())
            and ("source" not in detail or detail["source"] == target["registry"])
            and ("artifact_sha256" not in detail or detail["artifact_sha256"] == digest)
            and identity.get("requested_registry") == target["registry"]
            and identity.get("requested_target_platform") == target["target_platform"]
            and identity.get("original_registry_artifact") is False
            and isinstance(digest, str) and re.fullmatch(r"[0-9a-f]{64}", digest) is not None)
