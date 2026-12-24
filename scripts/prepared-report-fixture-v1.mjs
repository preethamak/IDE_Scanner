// Deterministic cross-repo v1 compaction vector. Both repos must reproduce
// these raw hashes; server still independently verifies every real callback.
export function preparedContractFixture() {
  return {
    metadata: { profile: "deep", scanner_build: "a".repeat(40), numberFormatting: [1, -0, 1e-7, 1e21], unicode: "fixture 🌐" },
    extensions: {
      "2": {
        extension_id: "fixture.example", version: "1.0.0",
        artifact_identity: { extension_id: "fixture.example", version: "1.0.0", sha256: "b".repeat(64) },
        artifact_inventory: {
          files: Array.from({length:2005},(_,i)=>({path:`src/module-${i}.js`,sha256:"c".repeat(64),size_bytes:i+1})),
          _all_file_hashes: Array.from({length:2010},(_,i)=>String(i)),
          source_previews: [
            {path:"../unsafe.js",content:"ignored"},
            {path:"src/a.js",content:"const value = \"⚙️\";"},
            {path:"src/b.js",content:"x".repeat(8191)+"🌐",truncated:false},
            {path:"src/c.js",content:"bounded c",truncated:true},
            {path:"src/d.js",content:"bounded d"},
            {path:"src/e.js",content:"beyond preview cap"},
          ],
        },
        findings: [{finding_id:"fixture",severity:"MEDIUM",summary:"keep",evidence:{raw:"strip public only"}}],
        evidence: { static:{ raw:"strip public only", summary:"keep" } },
      },
    },
  };
}
