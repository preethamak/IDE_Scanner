# Draft: staging-only scan-generation transport

This is a **source-only**, disabled-by-default counterpart to the GuardRails web
receiver [PR #238](https://github.com/preethamak/IDE_Scanner_web/pull/238) and its attempt fence [#242](https://github.com/preethamak/IDE_Scanner_web/pull/242).
It is stacked on the parked scanner #81, #83, #84, #85 sequence, exact #85 head
`8de02bbdb07a82e791a878cbfef2804c387ba200`. It is not a promoted scanner build.
No workflow, repository variable, secret, pin, binding or hosted service is
changed. Do not merge, dispatch or activate on this PR alone. The separate #82
operator release pin and the exact trusted scanner holdout pairing remain release
prerequisites.

## Explicit configuration contract (not activation instructions)

Future isolated staging rehearsal would require **both** exact operator-selected
`SCAN_GENERATION_ORIGIN=https://testui.abscissa.dev` and
`SCAN_GENERATION_ID=<canonical lowercase UUID for the current writer>`, plus a
staging-only callback allowed host `SCAN_INTERNAL_ALLOWED_HOSTS=testui.abscissa.dev`.
The example UUID is intentionally omitted. The UUID is an opaque routing value,
not a token, worker lease or proof of a physical database identity. Partial,
empty, noncanonical or production-origin declarations fail closed.

The only permitted fresh-mode endpoints are the exact three returned by the
paired receiver contract:

- `https://testui.abscissa.dev/api/internal/scan-jobs/enqueue`
- `https://testui.abscissa.dev/api/internal/scan-jobs/claim`
- `https://testui.abscissa.dev/api/internal/scan-results`

There is no claim URL list fallback in fresh mode and no redirect, even to the
same origin. The existing production workflow still targets
`https://abscissa.dev/api/internal/scan-jobs/claim`; it is deliberately
**not** wired for fresh mode. Its default omitted-field transport is unchanged.
A staging endpoint or explicit returned generation is rejected in legacy mode.
Scanner prepared object mode remains incompatible with fresh staging, matching
the receiver's guard. The generation is not embedded in an artifact identifier
or inferred from a prior job. Fresh enqueue is restricted to Marketplace
requests; the receiver's job/claim contract still lacks a registry identity
receipt. This is not provider-bound acquisition or Open VSX correctness proof.
Only independently verified synthetic/curated Marketplace fixtures could be
considered in a later authorized rehearsal. A provider-aware claim, acquisition
and exact artifact contract is still required before broader intake.

## Exact request/response and replay boundaries

Canonical enqueue and claim include `scan_generation`. The authenticated
successful response must come from the exact expected route and echo the exact
generation; canonical enqueue also binds the one returned job identity,
extension, version and purpose. Claim validates the exact selected job (when
specified), artifact identity, purpose/platform and exact staging callback
before exposing outputs or invoking acquisition. The worker repeats the
generation/endpoint boundary outside the failure-callback branch, and requires
exact lowercase claim and report build environment SHAs to agree. That is not
proof of the actual checkout: the release pin/HEAD/holdout gate remains separate.
A mismatched
claim cannot lead to an artifact download or a failure callback. The fresh
acquisition subprocess does not inherit the worker's control-plane credentials
or generation/route variables.

The claim reply includes the exact four-field `scan_attempt`: positive safe integer
`attempt_count` and `github_run_id`, canonical runner ID and lowercase build SHA.
The scanner compares runner, run and build with the authenticated request before
acquisition or emitting claim outputs. Success and error callbacks include the
generation and exact attempt in the existing gzip JSON
HMAC envelope. The sender refuses an invalid/missing/stale identity before
transmitting, bounds decoded and compressed payload size, and accepts only the
expected staging response shape. HTTP 404/409 or a response endpoint mismatch
stops the worker rather than retrying/draining or sending another error
callback. Existing typed 429/507 storage deferral semantics remain intact.

Fresh successful bundles require attempt-bound receipt v3: generation, original
job, purpose/platform, scanner build, attempt, exact bundle digest and exact
compressed callback digest. The worker saves the compressed callback beside the
bundle before transport and uses a per-attempt artifact name. Replays use the
captured bytes, never recompression. Missing, changed or v1/v2 receipts cannot
be promoted to fresh mode; fresh receipts/envelopes are rejected in legacy mode.
The receipt is not an authorization token. Receiver verification of the current
running attempt and its atomic terminal receipt remains authoritative.

Failure callbacks require the current exact claim attempt. Bounded in-process
retries re-sign the same captured gzip bytes, but there is no durable cross-process
failure-only replay path in this draft. Unknown callback outcomes stop the fresh
worker, without sending a different terminal callback or draining more jobs.

## Verification and remaining gates

`python -m unittest discover -s tests -p test_scan_generation.py -v`
exercises actual sender/worker functions with mocked HTTP endpoints and
synthetic artifacts. It does not run Marketplace acquisition, a live scanner,
staging claims or callbacks. Existing scanner tests cover the default legacy
workflow and prepared-object stack separately.

Before any future hosted rehearsal: independently verify the actual isolated
resource IDs/ACLs, queue drain and writer freeze, staging-only runner credentials,
and scanner/origin-bound dispatch wiring. Neither this sender nor #238 has
authorized a web dispatch workflow; #238 keeps user/guest intake and old main
scanner dispatch disabled. Verify the paired receiver, exact scanner release
pin/holdout and storage/CPU/quota/cutover rollback. Keep production unaffected;
no live canary, state mutation, merge or release is authorized here.


## Provider-qualified acquisition groundwork (inactive)

The optional `exact_registry` argument to `download_marketplace_vsix` selects
exactly `vs-marketplace` or `openvsx`, requires a canonical lowercase bare ID
and pinned version, checks registry-reported name/version, and prevents the
legacy metadata and download fallback from crossing providers. Open VSX
platform-qualified requests are rejected because the existing resolver does not
select variants. **VS Marketplace currently exposes only its selected (usually
latest) release in the normalized metadata.** The explicit path intentionally
rejects historical versions when that metadata does not describe the requested
version; it never substitutes the latest artifact.

The explicit Marketplace path uses the official gallery package endpoint
rather than trusting an arbitrary metadata asset URL. Open VSX requires an
initial exact `open-vsx.org` HTTPS URL. The existing bounded public redirect
handler is unchanged: a selected initial endpoint is not evidence of final
provider origin. No cryptographic signature, exact platform, archive manifest
or independent registry digest is asserted by this primitive. In particular,
selected metadata's integrity properties cannot be applied to a different
official download endpoint/variant. Output records that mismatch of scope
without marking digest verification complete.

A future caller must use the existing bounded archive identity checks
(`scan_vsix` with expected ID/version), compare the actual package digest and
platform to independent registry observations scoped to the exact selected
bytes, and record a separately verified acquisition receipt linked to the
claim attempt. The current claim has no provider field and neither the worker
nor report callback uses this opt-in API. Do not enable the draft stack or use
these synthetic transport tests as attestation. Legacy caller behavior is
unchanged.

## Parked canonical callback successor

Fresh success wire shape is exactly `job_id`, `scan_generation`, `scan_attempt`, `provider_request`, `bundle`; failure is exactly `job_id`, `scan_generation`, `scan_attempt`, `error`. The redundant top-level target platform is legacy-only. Receipt v5 binds and replays those original compressed bytes; v4 and earlier fresh receipts are not regenerated or migrated. The local receipt still records target platform as replay context.

Exact acquisition uses explicit logical `universal` without sending a native targetPlatform selector, and retains empty download-route metadata in `observed_transport_target_platform`. This is not observation of the archive platform. The report has canonical lowercase extension ID and exact logical registry/platform, with manifest-reported identity retained separately. `original_registry_artifact` remains false; neither request, transport route, checksum nor scanner signature establishes independent provider provenance. Map keys and duplicate outer fields must match. No activation, dispatch, workflow or release changes.

### Exact scanner → web adapter fixture (parked)

The production worker uses `--format bundle.json` rather than the raw scanner report. The legacy builder keys details by archive member path, e.g. `extensions/fixture.sample@1.2.3.json`; this conflicts with the fresh single canonical identity fence. Only `--exact-registry ... --format bundle.json` uses the new fresh callback builder mode, which emits one canonical extension key and matches leaderboard and summary references. All legacy report JSON and ZIP member paths are unchanged. This does not assert provider provenance.

On a clean scanner checkout containing this successor, run the helper with an unused local output directory. It uses the actual scanner analysis and report builder, v5 receipt and actual HMAC callback transport with mocked provider download and mocked HTTP response. No network is required; fixtures include only a created synthetic VSIX and ephemeral test secrets. Then copy the verifier into the exact web staging checkout (`2b045abf2b06a66cc6416378c50f381b2bac858c`) and run the real Vitest adapter and compactor entry. The Python CLI imports unrelated MCP dependencies, so the standalone helper uses the actual analysis and bundle functions invoked by that CLI.

```sh
# From scanner repository root, with its dependencies installed:
PYTHONPATH=src:. python -B tests/fixtures/fresh_callback_cross_boundary/generate.py /tmp/new-fresh-fixture
# From web repository root, with dependencies installed:
cp /path/to/scanner/tests/fixtures/fresh_callback_cross_boundary/verify.test.mjs scripts/cross-boundary-generated-fixture.test.mjs
CROSS_BOUNDARY_FIXTURE=/tmp/new-fresh-fixture npx vitest run scripts/cross-boundary-generated-fixture.test.mjs
# Remove the temporary copied verifier from this isolated checkout when done.
```

The verifier reads the exact generated gzip and HMAC, never reserializes the callback. It validates actual scan metadata, digest, logical universal identity and reference consistency; synthetic Marketplace capture and test-only receipt match structurally but yield no consumable evidence. Without independent authority the adapter rejects, and the canonical report quarantine rejects because offline analyzers are incomplete. The compactor still preserves canonical identity. These are local fixture results, not a successful live public scan.

Observed local proof on patched scanner working tree over #91 and exact web staging above: 16,248 compressed bytes (100,268 decoded), SHA-256 `25d35d7cc17662ec5326e07a551d49da92482997da72d476de7355f064338677`, synthetic VSIX SHA-256 `ea661b5e216b8c32ee6265c776b3666794b594daeb243dce6fc426cb3c1d36a6`, compacted 99,282 bytes and two previews. The web canonical gate reported controlled runtime execution and external syscall tracing required; no report admitted. Timestamps, commit identity, archive timestamp, ephemeral key and report environment vary between executions, so verify freshly produced digest/HMAC rather than expecting these sample hashes.

### Owner-approved isolated runtime diagnostic (parked draft only)

The separate `Fresh synthetic runtime diagnostic` workflow is restricted to this same-repository draft successor to the #92 branch. It is not a production scan, and does not modify the production gate or publication path. Only read-only repository checkout permission is used; credentials are not persisted. Tool installation is the existing GitHub-hosted CI setup. The fixture stage drops to the normal runner user inside an additional network namespace, then uses the scanner's unchanged inner Bubblewrap and external strace boundary. The synthetic fixture has one harmless JS activation entrypoint and no credentials, network behavior or subprocesses. Genuine preflight, required controlled runtime execution, trace, executable coverage and locally installed analyzer completion are assertions, not manufactured evidence. The registry/dependency provider stays unavailable: no unrelated or invented registry replay is substituted.

The seven short-retention diagnostic files contain synthetic VSIX bytes, exact gzip, ephemeral synthetic HMAC key/signature, claim and actual scanner preflight/runtime summary. On the authorized web checkout, copy the existing `verify.test.mjs` helper as described above; set `CROSS_BOUNDARY_RUNTIME_DIAGNOSTIC=1` in addition to `CROSS_BOUNDARY_FIXTURE` pointed at the extracted diagnostic artifact. This requires the real web runtime gate to accept the genuine runtime evidence while the incomplete report is still rejected by quarantine and native capture remains non-consumable. No provider or publication authority is enrolled.
