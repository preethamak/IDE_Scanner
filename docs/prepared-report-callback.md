# Scanner-prepared report object callback (opt-in, v1)

The normal deep-scan callback remains unchanged unless the repository/workflow sets `SCAN_PREPARE_REPORT_OBJECTS=1`. Enable only after the web receiver and bound scanner build support the same versioned contract; this change does not set that variable or provision storage.

The authenticated claim supplies a known server-bound `scan_purpose`. Existing public/benchmark scanner behavior then omits raw-evidence output, while user/private or unknown claims retain it. Prepared mode refuses unknown/missing purpose rather than guessing. The scanner invokes the local Node helper with the exact Python callback bundle serialized to JSON (using Node's serialization rules avoids cross-language digest drift), no inherited runner/callback tokens, and no bucket/object-store credentials.

The helper can be used with an offline synthetic JSON fixture:

```sh
node scripts/prepare_report_objects.mjs < fixture-input.json > prepared-fixture.json
```

Input is exactly `{"bundle": {...}, "scan_purpose": "public_intelligence"}`; output is compressed candidates only, not an authenticated callback. Treat real report files and prepared objects as private evidence and never publish or log them. The actual callback signs the full gzip envelope with the existing secret and includes original bundle plus optional prepared attachment. The web independently revalidates canonical job/build, compacts using server-owned purpose, verifies every record/preview byte and hash, and derives private object keys. The scanner cannot authorize publication or storage by supplying metadata.

Transport limits: 16 MiB decompressed per prepared object, four previews, 8 MiB aggregate compressed objects, 12 MiB local helper output, existing 50 MiB decoded and 10 MiB compressed callback envelope. Oversized opt-in callbacks fail without dropping evidence or truncating data. Existing unprepared mode preserves compatibility.

The byte-for-byte shared JS protocol v1 and compaction v1 must be updated together with the receiver. The fixture test checks exact public/private SHA-256 vectors and preview bounds. Run the scanner tests with `python -m pytest tests/test_callback_scan.py tests/test_claim_scan.py tests/test_run_scan_worker.py tests/test_prepared_report_objects.py` (Node available for opt-in tests).

Local public-fixture and larger synthetic measurements show compressed callback size roughly doubles while scanner-side gzip saves Worker compression CPU. Large verification can still exceed free Worker CPU at p95, so activation requires real isolated staging measurements and authorized backend setup; no scoped storage credentials or production writer flags are supplied by this PR.
