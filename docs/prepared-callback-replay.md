# Compatible callback replay after scanner-prepared objects

This is a prerequisite for any future **prepared-only** writer activation. Existing manual retry defaults to legacy mode; no repository variable, dispatch or production configuration is changed by this code.

A successful scan stores a small `<job-id>.callback.json` receipt next to the existing worker report artifact. It contains the exact original claimed job ID, known server-selected purpose (or null if a stale claim did not supply one), platform, bound scanner build and SHA-256 of the stored bundle file. It contains no callback secrets, URLs, report or source-preview body. If a receipt cannot be saved, the original callback path remains usable; a future prepared retry must supply independently verified original purpose.

The existing manual retry workflow accepts:
- `callback_protocol=legacy` (default, preserves old artifact replay), `prepared` (only after a compatible receiver is available), or `inherit` (operator's configured scanner preparation variable).
- `scan_purpose` from the original claim, required for prepared replay of historical artifacts without a known receipt purpose.
- Optional original platform; mismatch with a receipt is rejected, never changed to make a callback pass.

The replay helper checks exact job identity, receipt format/digest, immutable stored bundle bytes, and any explicit purpose/platform against the receipt before calling the same HMAC-signed callback sender. For historical artifacts without a receipt, legacy replay is preserved; prepared replay requires the operator to verify and select the original purpose from the claimed job record. The receiver independently uses its database-bound purpose and canonical gates, so an operator override is not publication authority.

The existing worker-1 artifact lookup is unchanged. This PR does not dispatch a retry or make prepared-only mode mandatory. Keep prepared object writes disabled until the scanner/web compatible release, archive/metadata ACL parity, real Worker CPU and transport measurements, and operator approval are in place.
