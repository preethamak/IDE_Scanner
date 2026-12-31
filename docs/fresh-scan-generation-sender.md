# Draft: staging-only scan-generation transport

This is a **source-only**, disabled-by-default counterpart to the GuardRails web
receiver [PR #238](https://github.com/preethamak/IDE_Scanner_web/pull/238).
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

Success and error callbacks include the generation in the existing gzip JSON
HMAC envelope. The sender refuses an invalid/missing/stale identity before
transmitting, bounds decoded and compressed payload size, and accepts only the
expected staging response shape. HTTP 404/409 or a response endpoint mismatch
stops the worker rather than retrying/draining or sending another error
callback. Existing typed 429/507 storage deferral semantics remain intact.

Fresh successful bundles require the generation-bound receipt v2 (generation,
original job, purpose/platform, scanner build and exact bundle digest). The
receipt is not an authorization token. The sender checks the digest against the
same bounded bytes it places in the callback. Legacy receipt v1 and older
omitted receipts cannot be promoted to a fresh generation; fresh receipt v2
cannot be replayed through the legacy helper or known legacy direct callback.
The low-level legacy sender also performs a bounded gzip preflight, rejecting
any known valid JSON envelope with an explicit generation field before sending.
A changed UUID or modified bundle is rejected before the signed request.
An omitted/deleted sidecar cannot be reconstructed from historical bytes.
Only the checked replay helper should be used for a later independently
authorized recovery, with verified original receipt and same staging identity.
A failure-only callback relies on the currently validated claim and has no
bundle receipt. This does not add same-generation attempt fencing.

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
