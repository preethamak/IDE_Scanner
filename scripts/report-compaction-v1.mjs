import { createHash } from "node:crypto";

// This pure v1 contract is mirrored byte-for-byte in web and scanner repos.
// The web always recomputes the result after server-side admission, so scanner
// version drift can fail safely but cannot bypass the canonical report gate.
export const REPORT_COMPACTION_VERSION = "abscissa-report-compaction-v1";
const MAX_STORED_PREVIEWS = 4;
const MAX_STORED_PREVIEW_CHARS = 8_192;
const MAX_STORED_FILE_ROWS = 2_000;
function jsonObject(value) { return value && typeof value === "object" && !Array.isArray(value) ? value : {}; }
function array(value) { return Array.isArray(value) ? value : []; }

export function compactCloudflareBundle(bundle, scanPurpose = "") {
  const previews = [];
  const publicStorage = ["public_intelligence", "benchmark"].includes(scanPurpose);
  const compactDetail = (detail) => {
    const inventory = jsonObject(detail.artifact_inventory);
    const rawFiles = array(inventory.files);
    const allHashes = array(inventory._all_file_hashes);
    for (const raw of array(inventory.source_previews)) {
      if (previews.length >= MAX_STORED_PREVIEWS) break;
      const candidate = jsonObject(raw);
      const path = String(candidate.path || "");
      const content = String(candidate.content || "");
      if (!path || !content || path.includes("\\") || path.split("/").some((part) => !part || part === "." || part === "..")) continue;
      const clipped = content.slice(0, MAX_STORED_PREVIEW_CHARS);
      previews.push({
        path,
        content: clipped,
        content_sha256: createHash("sha256").update(clipped).digest("hex"),
        truncated: Boolean(candidate.truncated) || clipped.length < content.length,
      });
    }
    const compactInventory = { ...inventory };
    delete compactInventory.source_previews;
    delete compactInventory._all_file_hashes;
    if (rawFiles.length > MAX_STORED_FILE_ROWS) {
      compactInventory.files = rawFiles.slice(0, MAX_STORED_FILE_ROWS);
      compactInventory.files_truncated = true;
    }
    compactInventory.file_count = Math.max(rawFiles.length, allHashes.length);
    const compacted = { ...detail, artifact_inventory: compactInventory };
    if (publicStorage) {
      // Public reports need the bounded finding graph, summaries and source
      // references. Raw evidence duplicates source snippets in every report
      // and is not part of the publication contract; accepting it here would
      // let a stale worker exhaust D1 even after the worker-side guard.
      compacted.findings = array(detail.findings).map((item) => {
        const finding = jsonObject(item);
        const withoutRawEvidence = { ...finding };
        delete withoutRawEvidence.evidence;
        return withoutRawEvidence;
      });
      const evidence = jsonObject(detail.evidence);
      compacted.evidence = Object.fromEntries(
        Object.entries(evidence).map(([key, value]) => {
          const record = jsonObject(value);
          const withoutRaw = { ...record };
          delete withoutRaw.raw;
          return [key, withoutRaw];
        }),
      );
    }
    return compacted;
  };
  const extensions = Array.isArray(bundle.extensions)
    ? bundle.extensions.map((detail) => compactDetail(jsonObject(detail)))
    : bundle.extensions && typeof bundle.extensions === "object"
      ? Object.fromEntries(Object.entries(bundle.extensions).map(([key, detail]) => [key, compactDetail(jsonObject(detail))]))
      : bundle.extensions;
  return { bundle: { ...bundle, extensions }, previews };
}

