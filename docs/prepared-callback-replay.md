# Compatible callback replay after scanner-prepared objects

This is a prerequisite for any future **prepared-only** writer activation. Existing manual retry defaults to legacy mode; no repository variable, dispatch or production configuration is changed by this code.

A successful scan stores a small `<job-id>.callback.json` receipt next to the existing worker report artifact. It contains the exact original claimed job ID, known server-selected purpose (or null if a stale claim did not supply one), platform, bound scanner build and SHA-256 of the stored bundle file. It contains no callback secrets, URLs, report or source-preview body. If a receipt cannot be saved, the original callback path remains usable; a future prepared retry must supply independently verified original purpose.

The existing manual retry workflow accepts:
- `callback_protocol=legacy` (default, preserves old artifact replay), `prepared` (only after a compatible receiver is available), or `inherit` (operator's configured scanner preparation variable).
- `scan_purpose` from the original claim, required for prepared replay of historical artifacts without a known receipt purpose.
- Optional original platform; mismatch with a receipt is rejected, never changed to make a callback pass.

The replay helper checks exact job identity, receipt format/digest, immutable stored bundle bytes, and any explicit purpose/platform against the receipt before calling the same HMAC-signed callback sender. For historical artifacts without a receipt, legacy replay is preserved; prepared replay requires the operator to verify and select the original purpose from the claimed job record. The receiver independently uses its database-bound purpose and canonical gates, so an operator override is not publication authority.

The existing worker-1 artifact lookup is unchanged. This PR does not dispatch a retry or make prepared-only mode mandatory. Keep prepared object writes disabled until the scanner/web compatible release, archive/metadata ACL parity, real Worker CPU and transport measurements, and operator approval are in place.


### Storage deferral and replay

The web callback receiver distinguishes a full storage generation (HTTP 507,
`scan_storage_capacity_exceeded`) from explicit daily quota (HTTP 429,
`daily_read_quota` or `daily_write_quota`). The validated HTTPS callback
client recognizes only those exact status/code pairs in a bounded, strict JSON
response from the configured callback path and query (duplicate keys and
nonstandard constants are rejected; redirected responses keep legacy behavior),
stops that submission after one response, and stops claiming further work.
It does not send a second failure callback, mark the scan rejected, or sleep
a runner until the UTC reset. The existing bundle and optional verified
receipt remain available for operator-authorized exact replay when a report
bundle exists. A failure-only callback may have no replayable report; do not
invent one. A valid
numeric Retry-After is information, not a sleep instruction. If the receiver
says `result_saved`, the result may already be durable and replay can
reconcile its batch idempotently; `processing_completed` is not durable
event proof. Generic 429/503, network errors and legacy transient responses
retain the existing bounded retry policy. A 429 or 507 at initial claim
never claims a job or creates a callback.

This change is code-only and stacked on the parked prepared-callback replay
lane. It does not release a scanner, set the release/build pin, dispatch
scans, or authorize a replay.
