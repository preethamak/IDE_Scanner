import { prepareReportObjects } from "./prepared-report-protocol-v1.mjs";

const MAX_INPUT_BYTES = 50 * 1024 * 1024;
let total = 0;
const chunks = [];
for await (const value of process.stdin) {
  const chunk = Buffer.from(value);
  total += chunk.length;
  if (total > MAX_INPUT_BYTES) throw new Error("Prepared report input exceeds callback bound.");
  chunks.push(chunk);
}
const input = JSON.parse(Buffer.concat(chunks).toString("utf8"));
if (!input || typeof input !== "object" || Array.isArray(input)
  || Object.keys(input).length !== 2 || !Object.hasOwn(input,"bundle") || !Object.hasOwn(input,"scan_purpose")) {
  throw new Error("Prepared report input must include bundle and scan purpose.");
}
process.stdout.write(JSON.stringify(prepareReportObjects(input.bundle,input.scan_purpose)));
