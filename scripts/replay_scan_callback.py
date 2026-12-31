from __future__ import annotations

import os
import sys
from pathlib import Path

try:
    from scripts import callback_scan, scan_generation
    from scripts.callback_receipt import resolve_replay_contract
except ModuleNotFoundError:  # direct script execution
    import callback_scan  # type: ignore[no-redef]
    import scan_generation  # type: ignore[no-redef]
    from callback_receipt import resolve_replay_contract  # type: ignore[no-redef]


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1:
        raise ValueError("Exact stored bundle path required")
    generation = scan_generation.configured_generation()
    bundle = Path(args[0])
    purpose, platform = resolve_replay_contract(
        bundle,
        os.environ["SCAN_JOB_ID"],
        os.environ.get("SCAN_PURPOSE", ""),
        os.environ.get("SCAN_TARGET_PLATFORM", ""),
        os.environ.get("SCAN_PREPARE_REPORT_OBJECTS") == "1",
        scan_generation=generation,
        scanner_build=scan_generation.replay_build_context() if generation is not None else None,
    )
    saved = {name: os.environ.get(name) for name in ("SCAN_PURPOSE", "SCAN_TARGET_PLATFORM")}
    try:
        os.environ.update({"SCAN_PURPOSE": purpose, "SCAN_TARGET_PLATFORM": platform})
        return callback_scan.main([str(bundle)])
    finally:
        for name, previous in saved.items():
            if previous is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = previous


if __name__ == "__main__":
    raise SystemExit(main())
