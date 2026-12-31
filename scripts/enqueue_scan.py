from __future__ import annotations

import json
import os
import urllib.request
import re

try:
    from scripts import scan_generation
    from scripts.secure_http import install_secure_opener, validate_endpoint_url
except ModuleNotFoundError:  # Direct `python scripts/enqueue_scan.py` execution.
    import scan_generation  # type: ignore[no-redef]
    from secure_http import install_secure_opener, validate_endpoint_url  # type: ignore[no-redef]

TARGET_PLATFORM_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}$")
USER_AGENT = "ide-scanner-github-actions/1"


def main() -> int:
    generation = scan_generation.configured_generation()
    extension_id = os.environ.get("SCAN_EXTENSION_ID", "").strip()
    version = os.environ.get("SCAN_EXTENSION_VERSION", "").strip()
    purpose = os.environ.get("SCAN_PURPOSE", "").strip()
    target_platform = os.environ.get("SCAN_TARGET_PLATFORM", "").strip().lower()
    if target_platform and not TARGET_PLATFORM_RE.fullmatch(target_platform):
        raise RuntimeError("target platform is invalid")
    if not extension_id and not version:
        write_outputs({"has_job": "false"})
        return 0
    if not all((extension_id, version, purpose)):
        raise RuntimeError("extension id, version, and purpose must be provided together")
    scan_generation.require_scanner_build(generation)
    if generation is not None and (
        not scan_generation.EXTENSION_RE.fullmatch(extension_id)
        or not scan_generation.VERSION_RE.fullmatch(version)
        or purpose not in ("public_intelligence", "benchmark")
        or os.environ.get("SCAN_REGISTRY", "vs-marketplace") != "vs-marketplace"
    ):
        raise scan_generation.GenerationProtocolError("Fresh enqueue requires exact canonical work identity.")
    endpoint = os.environ["SCAN_ENQUEUE_URL"]
    scan_generation.validate_control_endpoint(endpoint, "enqueue", generation)
    validate_endpoint_url(endpoint, label="scan enqueue URL")
    if generation is None:
        install_secure_opener()
    else:
        scan_generation.install_generation_opener()
    value = {
        "jobs": [{
            "extension_id": extension_id,
            "version": version,
            "scan_purpose": purpose,
            "registry": os.environ.get("SCAN_REGISTRY", "vs-marketplace"),
            "scanner_build": os.environ.get("SCAN_GITHUB_SHA", ""),
            "target_platform": target_platform or None,
        }]
    }
    if generation is not None:
        value["scan_generation"] = generation
    payload = json.dumps(value).encode()
    request = urllib.request.Request(
        endpoint,
        data=payload,
        method="POST",
        headers={
            "Authorization": f"Bearer {os.environ['SCAN_RUNNER_SECRET']}",
            "Content-Type": "application/json",
            "User-Agent": USER_AGENT,
        },
    )
    with urllib.request.urlopen(request, timeout=60) as response:
        if generation is not None and response.status != 200:
            raise scan_generation.GenerationProtocolError("Fresh enqueue did not return HTTP 200.")
        body = (scan_generation.read_control_json(response, endpoint)
                if generation is not None else json.loads(response.read().decode()))
    scan_generation.verify_generation_echo(body, generation)
    jobs = body.get("jobs") if isinstance(body, dict) else None
    if not isinstance(jobs, list) or not jobs or not isinstance(jobs[0], dict) or not jobs[0].get("id"):
        raise RuntimeError("Canonical enqueue response did not contain a scan job")
    job_id = str(jobs[0]["id"])
    outputs = {"has_job": "true", "job_id": job_id}
    if generation is not None:
        job = jobs[0]
        if (
            len(jobs) != 1 or not isinstance(job, dict)
            or not isinstance(job.get("id"), str) or not scan_generation.JOB_RE.fullmatch(job_id)
            or not isinstance(job.get("extension_id"), str)
            or job["extension_id"].lower() != extension_id.lower()
            or job.get("version") != version or job.get("scan_purpose") != purpose
        ):
            raise scan_generation.GenerationProtocolError("Fresh enqueue receipt does not match the requested job.")
        outputs["scan_generation"] = generation
    write_outputs(outputs)
    print(f"Queued {extension_id}@{version} as {purpose} job {job_id}")
    return 0


def write_outputs(values: dict[str, str]) -> None:
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
        for key, value in values.items():
            output.write(f"{key}={value}\n")


if __name__ == "__main__":
    raise SystemExit(main())
