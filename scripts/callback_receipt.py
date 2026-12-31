from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
from pathlib import Path

try:
    from scripts.scan_generation import valid_generation_id, unique_json_object
except ModuleNotFoundError:  # direct script execution
    from scan_generation import valid_generation_id, unique_json_object  # type: ignore[no-redef]

RECEIPT_FORMAT = "abscissa-scanner-callback-receipt-v1"
GENERATION_RECEIPT_FORMAT = "abscissa-scanner-callback-receipt-v2"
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
    generation = job.get("scan_generation")
    if "scan_generation" in job and (not valid_generation_id(generation) or not BUILD_RE.fullmatch(scanner_build)):
        raise ValueError("Invalid callback receipt generation or scanner build")
    payload = {
        "format": GENERATION_RECEIPT_FORMAT if generation is not None else RECEIPT_FORMAT,
        "job_id": job_id,
        "scan_purpose": purpose,
        "target_platform": platform,
        "scanner_build": build or None,
        "bundle_sha256": bundle_digest(bundle_path),
    }
    if generation is not None:
        payload["scan_generation"] = generation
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
    scan_generation: str | None = None,
    bundle_content: bytes | None = None,
    scanner_build: str | None = None,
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
    if scan_generation is not None and (not valid_generation_id(scan_generation) or prepared):
        raise ValueError("Fresh replay generation is invalid or prepared writes are unavailable")
    path = receipt_path(bundle_path)
    if scan_generation is not None and not path.exists():
        raise ValueError("Fresh replay requires the original generation-bound receipt")
    if path.is_symlink():
        raise ValueError("Invalid callback receipt")
    if path.exists():
        if path.is_symlink() or not path.is_file() or path.stat().st_size > 4096:
            raise ValueError("Invalid callback receipt")
        try:
            raw = path.read_text(encoding="utf-8")
            payload = json.loads(raw, object_pairs_hook=unique_json_object) if scan_generation is not None else json.loads(raw)
        except (OSError, ValueError) as error:
            raise ValueError("Invalid callback receipt") from error
        keys = {"format", "job_id", "scan_purpose", "target_platform", "scanner_build", "bundle_sha256"}
        if scan_generation is not None:
            keys.add("scan_generation")
        if not isinstance(payload, dict) or set(payload) != keys:
            raise ValueError("Callback receipt generation or shape is invalid")
        if scan_generation is not None and payload.get("scan_generation") != scan_generation:
            raise ValueError("Callback receipt does not match the selected generation")
        original_purpose = payload["scan_purpose"]
        original_platform = payload["target_platform"]
        build = payload["scanner_build"]
        if scan_generation is not None and (not isinstance(build, str) or not BUILD_RE.fullmatch(build) or (scanner_build is not None and build != scanner_build)):
            raise ValueError("Fresh callback receipt does not match the selected scanner build")
        digest = payload["bundle_sha256"]
        if (
            payload["format"] != (GENERATION_RECEIPT_FORMAT if scan_generation is not None else RECEIPT_FORMAT)
            or payload["job_id"] != job_id
            or (original_purpose is not None and (not isinstance(original_purpose, str) or original_purpose not in KNOWN_SCAN_PURPOSES))
            or not isinstance(original_platform, str)
            or (original_platform and not TARGET_RE.fullmatch(original_platform))
            or (build is not None and (not isinstance(build, str) or not BUILD_RE.fullmatch(build)))
            or not isinstance(digest, str)
            or not DIGEST_RE.fullmatch(digest)
            or digest != (hashlib.sha256(bundle_content).hexdigest() if bundle_content is not None else bundle_digest(bundle_path))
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


def reject_fresh_receipt_in_legacy(bundle_path: Path) -> None:
    """Do not silently retarget an explicitly generation-bound artifact.

    Old direct callback invocations did not require a receipt. Keep them
    compatible; the canonical replay helper validates all receipts strictly.
    """
    path = receipt_path(bundle_path)
    try:
        if not path.is_file() or path.is_symlink() or path.stat().st_size > 4096:
            return
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return
    if isinstance(payload, dict) and ("scan_generation" in payload or payload.get("format") == GENERATION_RECEIPT_FORMAT):
        raise ValueError("A generation-bound callback receipt cannot be replayed in legacy mode")
