import { createHash } from "node:crypto";
import { gzipSync } from "node:zlib";
import { compactCloudflareBundle, REPORT_COMPACTION_VERSION } from "./report-compaction-v1.mjs";

// Shared transport contract. Attachments are merely untrusted compressed
// candidates; authoritative report identity, purpose, admission and storage
// keys are derived by the receiver from the job-bound canonical bundle.
export const PREPARED_REPORT_OBJECT_FORMAT = "abscissa-prepared-report-objects-v1";
export const MAX_PREPARED_RAW_BYTES = 16 * 1024 * 1024;
export const MAX_PREPARED_COMPRESSED_BYTES = 8 * 1024 * 1024;
export const MAX_PREPARED_PREVIEWS = 4;
export const SCAN_PURPOSES = Object.freeze(["public_intelligence", "benchmark", "user_request", "guest_trial", "team_badge"]);

export function prepareReportObjects(bundle, purpose) {
  if (!bundle || typeof bundle !== "object" || Array.isArray(bundle) || !SCAN_PURPOSES.includes(purpose)) {
    throw new Error("Prepared report objects require a bundle and known scan purpose.");
  }
  const compacted = compactCloudflareBundle(bundle, purpose);
  let totalCompressedBytes = 0;
  function encode(json) {
    const raw = Buffer.from(json, "utf8");
    if (!raw.length || raw.length > MAX_PREPARED_RAW_BYTES || raw.toString("utf8") !== json) {
      throw new Error("Prepared report exceeds raw storage bound.");
    }
    const body = gzipSync(raw, { level: 6 });
    totalCompressedBytes += body.length;
    if (!body.length || totalCompressedBytes > MAX_PREPARED_COMPRESSED_BYTES) throw new Error("Prepared report attachments exceed compressed transport bound.");
    return {
      raw_sha256: createHash("sha256").update(raw).digest("hex"),
      raw_bytes: raw.length,
      gzip_base64: body.toString("base64"),
    };
  }
  const report = encode(JSON.stringify(compacted.bundle));
  const previews = compacted.previews.map(preview => ({ path: preview.path, ...encode(JSON.stringify(preview.content)) }));
  if (previews.length > MAX_PREPARED_PREVIEWS) throw new Error("Prepared report exceeded preview bound.");
  return { format: PREPARED_REPORT_OBJECT_FORMAT, compaction: REPORT_COMPACTION_VERSION, report, previews };
}
