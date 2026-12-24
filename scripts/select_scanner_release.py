from __future__ import annotations

import json
import os
import re
import subprocess
from collections.abc import Callable
from pathlib import Path

BUILD_RE = re.compile(r"^[0-9a-f]{40}$")
REPOSITORY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*/[A-Za-z0-9][A-Za-z0-9_.-]*$")


def select_scanner_release(explicit_build: str, release_build: str, verify: Callable[[str], bool]) -> str:
    """Choose exactly the explicit dispatch build or operator-pinned release.

    Scheduled runs and dispatches without an explicit build fail closed when
    the release is unconfigured. Never infer scanner main's latest SHA.
    """
    selected = explicit_build if explicit_build else release_build
    if not selected:
        raise RuntimeError("Set SCAN_RELEASE_BUILD to a verified scanner release SHA before running scheduled workers.")
    if not BUILD_RE.fullmatch(selected):
        raise RuntimeError("Selected scanner release must be a full lowercase 40-character commit SHA.")
    if not verify(selected):
        raise RuntimeError("Selected scanner release is not a verified ancestor of scanner main.")
    return selected


def verified_main_ancestor(repository: str, sha: str) -> bool:
    """Read-only GitHub compare; refuse non-main or inaccessible commit refs."""
    if not REPOSITORY_RE.fullmatch(repository) or not BUILD_RE.fullmatch(sha):
        return False
    try:
        result = subprocess.run(
            ["gh", "api", f"repos/{repository}/compare/{sha}...main"],
            capture_output=True, text=True, timeout=30, check=False,
        )
        if result.returncode != 0:
            return False
        data = json.loads(result.stdout)
        return (
            isinstance(data, dict)
            and data.get("behind_by") == 0
            and data.get("merge_base_commit", {}).get("sha") == sha
            and data.get("status") in {"identical", "ahead"}
        )
    except (OSError, subprocess.TimeoutExpired, ValueError, AttributeError):
        # No credential, provider response or internal GitHub diagnostic is
        # printed; an unavailable verification is not approval to run.
        return False


def main() -> int:
    selected = select_scanner_release(
        os.environ.get("EXPLICIT_SCANNER_BUILD", ""),
        os.environ.get("SCAN_RELEASE_BUILD", ""),
        lambda sha: verified_main_ancestor(os.environ["GITHUB_REPOSITORY"], sha),
    )
    with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as output:
        output.write(f"scanner_build={selected}\n")
    print(f"Verified scanner release {selected[:12]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
