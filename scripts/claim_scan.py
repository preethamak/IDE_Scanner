from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
import re

try:
    from scripts import scan_generation
    from scripts.secure_http import SameOriginPostRedirect, validate_endpoint_url
except ModuleNotFoundError:  # Direct `python scripts/claim_scan.py` execution.
    import scan_generation  # type: ignore[no-redef]
    from secure_http import SameOriginPostRedirect, validate_endpoint_url  # type: ignore[no-redef]

TARGET_PLATFORM_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}$")
USER_AGENT = "ide-scanner-github-actions/1"
KNOWN_SCAN_PURPOSES = frozenset({"public_intelligence", "benchmark", "user_request", "guest_trial", "team_badge"})


def main() -> int:
    generation = scan_generation.configured_generation()
    if generation is None:
        urllib.request.install_opener(urllib.request.build_opener(_PostPreservingRedirect()))
    else:
        scan_generation.install_generation_opener()
    for claim_url in claim_urls():
        job = claim_job(claim_url)
        if job is None:
            continue
        scan_generation.validate_claim(job, generation, os.environ.get("SCAN_JOB_ID") or None)
        required = ("id", "extension_id", "version", "callback_url")
        if not all(job.get(key) for key in required):
            raise RuntimeError("Scan claim response is incomplete")
        target_platform = str(job.get("target_platform") or "").strip().lower()
        if target_platform and not TARGET_PLATFORM_RE.fullmatch(target_platform):
            raise RuntimeError("Scan claim target platform is invalid")
        validate_endpoint_url(
            str(job["callback_url"]),
            label="scan callback URL",
            allowed_hosts_env="SCAN_INTERNAL_ALLOWED_HOSTS",
        )
        purpose = job.get("scan_purpose")
        outputs = {
            "has_job": "true",
            "job_id": str(job["id"]),
            "extension_id": str(job["extension_id"]),
            "version": str(job["version"]),
            "callback_url": str(job["callback_url"]),
            "target_platform": target_platform,
        }
        if isinstance(purpose, str) and purpose in KNOWN_SCAN_PURPOSES:
            outputs["scan_purpose"] = purpose
        if generation is not None:
            outputs["scan_generation"] = generation
            outputs["registry"] = str(job["registry"])
            outputs["scan_attempt"] = json.dumps(scan_generation.parse_attempt(job["scan_attempt"]), separators=(",", ":"))
        write_outputs(outputs)
        print(f"Claimed {job['extension_id']}@{job['version']} from {claim_url}")
        return 0

    write_outputs({"has_job": "false"})
    return 0


def claim_urls() -> list[str]:
    return scan_generation.validate_claim_urls(scan_generation.configured_generation())


def claim_job(
    claim_url: str,
    *,
    job_id: str | None = None,
    runner_suffix: str = "",
) -> dict[str, object] | None:
    generation = scan_generation.configured_generation()
    scan_generation.validate_control_endpoint(claim_url, "claim", generation)
    if generation is not None:
        scan_generation.require_scanner_build(generation)
        # Even a direct claim_job caller must not bypass the exact endpoint
        # and no-redirect transport; legacy opener behavior stays unchanged.
        scan_generation.validate_claim_urls(generation)
        scan_generation.install_generation_opener()
    payload = {
        "runner_id": f"{os.environ.get('SCAN_RUNNER_ID', 'github-actions')}-{runner_suffix}".rstrip("-"),
        "job_id": job_id if job_id else (os.environ.get("SCAN_JOB_ID") or None),
        "github_run_id": os.environ.get("SCAN_GITHUB_RUN_ID") or None,
        "github_sha": os.environ.get("SCAN_GITHUB_SHA") or None,
    }
    if generation is not None:
        run = payload["github_run_id"]
        if not isinstance(run, str) or not re.fullmatch(r"[1-9][0-9]{0,15}", run):
            raise scan_generation.GenerationProtocolError("Fresh claim requires canonical run identity.")
        scan_generation.parse_attempt({"attempt_count": 1, "runner_id": payload["runner_id"], "github_run_id": int(run), "scanner_build": payload["github_sha"]})
        payload["scan_generation"] = generation
    validate_endpoint_url(claim_url, label="scan claim URL")
    request = urllib.request.Request(
        claim_url,
        data=json.dumps(payload).encode(),
        method="POST",
        headers={
            "Authorization": f"Bearer {os.environ['SCAN_RUNNER_SECRET']}",
            "Content-Type": "application/json",
            "User-Agent": USER_AGENT,
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            if generation is not None:
                scan_generation.validate_response_endpoint(response, claim_url)
            if response.status == 204:
                return None
            if generation is not None and response.status != 200:
                raise scan_generation.GenerationProtocolError("Fresh claim did not return HTTP 200 or 204.")
            job = (scan_generation.read_control_json(response, claim_url)
                   if generation is not None else json.loads(response.read().decode()))
            scan_generation.validate_claim(job, generation, payload["job_id"])
            if generation is not None:
                scan_generation.validate_claim_attempt(job, payload)
            return job
    except urllib.error.HTTPError as error:
        if generation is not None:
            try:
                scan_generation.validate_response_endpoint(error, claim_url)
            except scan_generation.GenerationProtocolError:
                error.close()
                raise
        if error.code == 204:
            return None
        raise RuntimeError(f"Scan claim returned HTTP {error.code} from {claim_url}") from error


class _PostPreservingRedirect(SameOriginPostRedirect):
    """Compatibility name used by the worker and its transport tests."""


def write_outputs(values: dict[str, str]) -> None:
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
        for key, value in values.items():
            output.write(f"{key}={value}\n")


if __name__ == "__main__":
    raise SystemExit(main())
