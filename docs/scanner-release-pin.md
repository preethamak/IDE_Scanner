# Explicit scanner release pin (operator-controlled)

Routine commits to scanner main must not silently change the scheduled Deep Scan worker build or invalidate the pinned web publication cohort. This change adds the release-selection preflight; **it does not change repository variables, dispatch scans, or activate any release**.

## Current verified release candidate to pin

Read-only verification on 2026-12-24 found the current scanner main and the most recent web recovery target at:

- Scanner repository Actions variable `SCAN_RELEASE_BUILD`: `66aa6ac75971e140e5056cfa1637971a5d1042c8`
- Web repository paired Actions variables `PUBLICATION_SCANNER_BUILD`: same exact SHA, and `PUBLICATION_SCANNER_HOLDOUT_RUN`: `49676069858`.
- Exact successful trusted Publication accuracy holdout run: [49676069858](https://github.com/preethamak/IDE_Scanner/actions/runs/49676069858), unique named artifact `scanner-publication-accuracy-gate`, verified unexpired on 2026-12-24 (expires 2027-01-14T23:48:06Z). Reverify before any release operation.

That pair freezes the selected **recovery build**. It is not an assertion that the active public registry already has that build's reports; the last verified active release reported older scanner build c82d5c60e13d78ad71f90a01909e1c15058a619b.

## Before merging this workflow change

An authorized operator must explicitly configure and verify the scanner repository `SCAN_RELEASE_BUILD` to the selected full SHA. The web publication selector must independently use the paired scanner build + exact trusted holdout run above (or a newly approved compatible pair). Do not set only one web override. No variable-writing command is executed here.

After the workflow change:
- Scheduled scans and manual dispatches without `scanner_build` require the operator pin. Missing, malformed or unverifiable pins fail once in the release-selection job **before worker matrix or queue claim**. No implicit latest main fallback.
- A workflow dispatch carrying an explicit full `scanner_build` takes precedence for exact publication work. It is accepted only after read-only GitHub comparison proves the commit is on scanner main history. A failed explicit selection never falls back to the release pin.
- Every worker checks out that exact SHA, checks actual Git HEAD, and passes the same selected SHA into queue claim, enqueuing and canonical scanner report metadata. Main's workflow/orchestration may change separately; the selected scanner source and recorded build remain explicit.
- A scanner main merge still triggers its production gate and a succeeding trusted holdout workflow; neither alone authorizes changing the release pin or published cohort.

## A new scanner release

1. Verify source, exact build CI and main-history ancestry. Keep current production pin.
2. Obtain the trusted successful holdout for the same full SHA and confirm the unique artifact is present and unexpired. Verify web receiver protocol compatibility, queue/fresh metadata capacity, ACL/archive parity and staged scan/report validation.
3. Approve an intentional scanner release switch, together with a full scanner SHA and its exact holdout run. Update coordinated pins only under that release decision, not as a side-effect of a routine code merge or green PR.
4. Observe the next scheduled worker and publication recovery selection. Confirm claimed scanner SHA, exact report identities and active manifest verification. Keep old read paths and previous manifest intact if new scans fail. Do not silently switch on missing or expired holdout; obtain a new trusted release/attestation decision before expiry.

Prepared-only callback storage is a separate opt-in. It also requires compatible retry purpose/attachment handling and measured real staging CPU, transport, storage and ACL parity. The release pin alone does not provision or activate object storage.
