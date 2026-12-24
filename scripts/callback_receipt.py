from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
from pathlib import Path

RECEIPT_FORMAT = "abscissa-scanner-callback-receipt-v1"
KNOWN_SCAN_PURPOSES = frozenset({"public_intelligence", "benchmark", "user_request", "guest_trial", "team_badge"})
JOB_RE = re.compile(r"^(?:candidate-)?[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$", re.I)
TARGET_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}$")
DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")
BUILD_RE = re.compile(r"^[0-9a-f]{40}$")


def bundle_digest(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def receipt_path(bundle_path: Path) -> Path:
    return bundle_path.with_suffix(".callback.json")


def write_callback_receipt(bundle_path: Path, job: dict[str, object], scanner_build: str = "") -> None:
    """Persist only exact replay metadata beside the existing worker artifact.

    No callback URL, token, source code or report content is copied into the
    receipt. The receiver still independently verifies canonical job purpose.
    """
    job_id = str(job.get("id") or "")
    if not JOB_RE.fullmatch(job_id) or bundle_path.is_symlink() or not bundle_path.is_file():
        raise ValueError("Invalid callback receipt job identity or bundle")
    platform = str(job.get("target_platform") or "").strip().lower()
    if platform and not TARGET_RE.fullmatch(platform):
        raise ValueError("Invalid callback receipt target platform")
    purpose = job.get("scan_purpose")
    if not isinstance(purpose, str) or purpose not in KNOWN_SCAN_PURPOSES:
        purpose = None
    build = scanner_build.strip().lower()
    if build and not BUILD_RE.fullmatch(build):
        raise ValueError("Invalid callback receipt scanner build")
    payload = {
        "format": RECEIPT_FORMAT,
        "job_id": job_id,
        "scan_purpose": purpose,
        "target_platform": platform,
        "scanner_build": build or None,
        "bundle_sha256": bundle_digest(bundle_path),
    }
    path = receipt_path(bundle_path)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, prefix=".callback-", delete=False) as handle:
            temporary = Path(handle.name)
            handle.write(json.dumps(payload, separators=(",", ":")))
        os.replace(temporary, path)
    finally:
        if temporary is not None and temporary.exists():
            temporary.unlink()


def resolve_replay_contract(
    bundle_path: Path,
    job_id: str,
    explicit_purpose: str = "",
    explicit_platform: str = "",
    prepared: bool = False,
) -> tuple[str, str]:
    """Return original scan purpose/platform only after receipt parity.

    Old artifacts without a receipt continue to work in legacy mode. A
    prepared replay of an old artifact requires the operator to supply the
    independently verified original claim purpose.
    """
    if not JOB_RE.fullmatch(job_id) or bundle_path.is_symlink() or not bundle_path.is_file():
        raise ValueError("Invalid exact callback replay identity")
    purpose = explicit_purpose if explicit_purpose != "unknown" else ""
    if purpose and purpose not in KNOWN_SCAN_PURPOSES:
        raise ValueError("Replay scan purpose is unknown")
    platform = explicit_platform.strip().lower()
    if platform and not TARGET_RE.fullmatch(platform):
        raise ValueError("Replay target platform is invalid")
    path = receipt_path(bundle_path)
    if path.is_symlink():
        raise ValueError("Invalid callback receipt")
    if path.exists():
        if path.is_symlink() or not path.is_file() or path.stat().st_size > 4096:
            raise ValueError("Invalid callback receipt")
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as error:
            raise ValueError("Invalid callback receipt") from error
        keys = {"format", "job_id", "scan_purpose", "target_platform", "scanner_build", "bundle_sha256"}
        if not isinstance(payload, dict) or set(payload) != keys:
            raise ValueError("Invalid callback receipt")
        original_purpose = payload["scan_purpose"]
        original_platform = payload["target_platform"]
        build = payload["scanner_build"]
        digest = payload["bundle_sha256"]
        if (
            payload["format"] != RECEIPT_FORMAT
            or payload["job_id"] != job_id
            or (original_purpose is not None and (not isinstance(original_purpose, str) or original_purpose not in KNOWN_SCAN_PURPOSES))
            or not isinstance(original_platform, str)
            or (original_platform and not TARGET_RE.fullmatch(original_platform))
            or (build is not None and (not isinstance(build, str) or not BUILD_RE.fullmatch(build)))
            or not isinstance(digest, str)
            or not DIGEST_RE.fullmatch(digest)
            or digest != bundle_digest(bundle_path)
        ):
            raise ValueError("Callback receipt does not match the exact stored bundle")
        if purpose and original_purpose and purpose != original_purpose:
            raise ValueError("Replay purpose differs from original claim receipt")
        if platform and platform != original_platform:
            raise ValueError("Replay target platform differs from original claim receipt")
        purpose = original_purpose or purpose
        platform = original_platform
    if prepared and purpose not in KNOWN_SCAN_PURPOSES:
        raise ValueError("Prepared replay requires the verified original claim scan purpose")
    return purpose, platform
