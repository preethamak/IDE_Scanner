import assert from "node:assert/strict";
import { createHash, createHmac, generateKeyPairSync, sign } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { gunzipSync } from "node:zlib";
import { it } from "vitest";
import { verifyNativeAcquisitionEvidence } from "./native-acquisition-evidence.mjs";
import { MARKETPLACE_CAPTURE_DOMAIN, marketplaceRehearsalQuery, rehearseMarketplaceCapture } from "./marketplace-capture-rehearsal.mjs";
import { ACQUISITION_DOMAIN } from "./independent-acquisition-rehearsal.mjs";
import { deriveQuarantineProjection } from "./report-quarantine-rehearsal.mjs";
import { compactCloudflareBundle } from "./report-compaction-v1.mjs";
import { publicCanonicalError } from "../lib/publicCanonicalContract";
import { publicRuntimeError } from "../lib/publicRuntimeContract";
const sha = bytes=>createHash("sha256").update(bytes).digest("hex");
const iso = minute=>new Date(Date.UTC(2027,0,1,12,minute)).toISOString();
it("consumes actual scanner-signed wire unchanged but never authorizes synthetic provenance",()=>{
  const base=process.env.CROSS_BOUNDARY_FIXTURE;
  assert.ok(base);
  const wire=readFileSync(join(base,"wire.gz"));
  const bytes=readFileSync(join(base,"original.vsix"));
  const claim=JSON.parse(readFileSync(join(base,"claim.json"),"utf8"));
  const payload=JSON.parse(gunzipSync(wire).toString("utf8"));
  const {bundle}=payload, provider_request=claim.provider_request, attempt=claim.attempt;
  assert.equal(readFileSync(join(base,"signature.txt"),"utf8"),createHmac("sha256",readFileSync(join(base,"fixture_hmac_key.txt"),"utf8")).update(wire).digest("hex"));
  assert.deepEqual(Object.keys(payload).sort(),["bundle","job_id","provider_request","scan_attempt","scan_generation"]);
  assert.deepEqual(Object.keys(bundle.extensions),[provider_request.extension_id]);
  const detail=bundle.extensions[provider_request.extension_id];
  assert.equal(bundle.metadata.scanner_build,attempt.scanner_build);
  assert.equal(detail.artifact_identity.sha256,sha(bytes));
  assert.equal(detail.artifact_identity.target_platform,"universal");
  assert.equal(detail.artifact_identity.original_registry_artifact,false);
  assert.equal(bundle.leaderboard.extensions[0].detail_ref,provider_request.extension_id);
  assert.equal(bundle.summary.top_risk_extensions[0].detail_ref,provider_request.extension_id);
  const authenticatedCallback={wire_body:wire,content_encoding:"gzip",body_sha256:sha(wire),scanner_principal:"fixture-scanner"};
  const listing_id="11111111-1111-4111-8111-111111111111";
  const {publicKey,privateKey}=generateKeyPairSync("ed25519");
  const key_sha256=sha(publicKey.export({type:"spki",format:"der"}));
  const authority={authority_id:"fixture-authority",scanner_principal:"fixture-scanner",registry:"vs-marketplace",
    public_key_pem:publicKey.export({type:"spki",format:"pem"}),key_sha256,not_before:iso(0),not_after:iso(30),revoked:false};
  const query=marketplaceRehearsalQuery(provider_request);
  const fallback="https://fixture.gallery.vsassets.io/_apis/public/gallery/publisher/Fixture/extension/Sample/1.2.3/assetbyname";
  const asset="Microsoft.VisualStudio.Services.VSIXPackage", url=fallback+"/"+asset;
  const metadata={results:[{extensions:[{extensionId:listing_id,extensionName:"Sample",
    publisher:{publisherId:"22222222-2222-4222-8222-222222222222",publisherName:"Fixture"},flags:"public",
    versions:[{version:"1.2.3",lastUpdated:"2026-12-30T12:00:00Z",fallbackAssetUri:fallback,
      files:[{assetType:asset,source:"https://untrusted.invalid/no"}]}]}]}]};
  function response(method,url,request_body,content_type,body,minute) {
    return {method,request_url:url,request_body,response_url:url,redirects:[],status:200,content_type,content_encoding:"identity",
      content_length:body.length,body,started_at:iso(minute),completed_at:iso(minute+1)};
  }
  const meta=minute=>response(query.method,query.url,query.body,"application/json",Buffer.from(JSON.stringify(metadata)),minute);
  const capture={before:meta(1),download:response("GET",url,null,"application/octet-stream",bytes,3),after:meta(5)};
  const result=rehearseMarketplaceCapture({providerRequest:provider_request,expectedArtifact:{artifact_sha256:sha(bytes),artifact_bytes:bytes.length},
    ...capture,claimedAt:iso(0),now:iso(8)});
  assert.equal(result.matched,true);
  const registryIntegrityReadback=Buffer.from(MARKETPLACE_CAPTURE_DOMAIN+JSON.stringify(result.integrityEvidence));
  const binding={scan_generation:claim.scan_generation,job_id:claim.job_id,provider_request,listing_id,attempt,
    callback_sha256:sha(wire),artifact_sha256:sha(bytes),artifact_bytes:bytes.length};
  const receipt={schema_version:1,method:"independent-exact-registry-download-sha256",evidence_id:"fixture-receipt",authority_id:authority.authority_id,
    key_sha256,binding,registry_integrity_sha256:result.registry_integrity_sha256,observed_at:iso(6),issued_at:iso(7),expires_at:iso(10)};
  const payloadText=JSON.stringify(receipt);
  const envelope={payload:payloadText,signature:sign(null,Buffer.from(ACQUISITION_DOMAIN+payloadText),privateKey).toString("hex")};
  const input={claim,authenticatedCallback,authority,envelope,capture,registryIntegrityReadback,now:iso(8)};
  assert.deepEqual(verifyNativeAcquisitionEvidence(input),{reason:"provider-provenance-unverified",receiptBound:true,provenanceVerified:false,
    activationAuthorized:false,consumableEvidence:null});
  assert.deepEqual(verifyNativeAcquisitionEvidence({...input,authority:null}),{reason:"callback-binding-mismatch",receiptBound:false,
    provenanceVerified:false,activationAuthorized:false,consumableEvidence:null});
  const compacted=compactCloudflareBundle(bundle,"public_intelligence");
  assert.deepEqual(Object.keys(compacted.bundle.extensions),[provider_request.extension_id]);
  assert.equal(compacted.bundle.extensions[provider_request.extension_id].artifact_identity.original_registry_artifact,false);
  const readback={storage_generation:"00000000-0000-4000-8000-000000000003",report:Buffer.from(JSON.stringify(compacted.bundle)),
    previews:compacted.previews.map(p=>({path:p.path,bytes:Buffer.from(JSON.stringify(p.content))}))};
  const canonical=publicCanonicalError(true,bundle.metadata.schema_version,detail,bundle.metadata,attempt.scanner_build,provider_request.extension_id,provider_request.version);
  assert.equal(detail.analysis_status,"incomplete");
  const runtimeGate=publicRuntimeError(bundle.metadata,detail.analysis_coverage,provider_request.extension_id);
  if(process.env.CROSS_BOUNDARY_RUNTIME_DIAGNOSTIC==="1"){
    const summary=JSON.parse(readFileSync(join(base,"runtime-summary.json"),"utf8"));
    const preflight=JSON.parse(readFileSync(join(base,"runtime-preflight.json"),"utf8"));
    assert.equal(preflight.status,"ready");
    assert.equal(summary.diagnostic_only,true);
    assert.equal(summary.scanner_build,attempt.scanner_build);
    assert.equal(summary.artifact_sha256,sha(bytes));
    assert.equal(summary.wire_sha256,sha(wire));
    assert.equal(summary.wire_bytes,wire.length);
    assert.deepEqual(summary.runtime,bundle.metadata.intelligence_snapshot.dynamic_sandbox);
    assert.deepEqual(summary.provider,detail.analysis_coverage.providers.dynamic_sandbox);
    assert.deepEqual(summary.behavioral_verification,detail.capability_assessment.behavioral_verification);
    assert.equal(summary.runtime.runtime_runs.length,1);
    const run=summary.runtime.runtime_runs[0];
    assert.equal(run.artifact_sha256,sha(bytes));
    assert.equal(run.extension_id,detail.artifact_identity.observed_extension_id);
    assert.equal(run.version,detail.artifact_identity.version);
    assert.ok(summary.runtime.runtime_required_instances.includes(run.instance_id));
    assert.ok(run.observation_count>0);
    assert.equal(summary.provider.observation_count,run.observation_count);
    assert.equal(summary.runtime.observation_count,run.observation_count);
    assert.equal(summary.behavioral_verification.observation_count,run.observation_count);
    const kinds=summary.runtime.observed_kinds[run.extension_id];
    assert.ok(kinds.includes("entrypoint_executed"));
    const map={process_exec:"process_execution",network_attempt:"network",unexpected_network:"network"};
    const observed=[...new Set(kinds.filter(k=>Object.hasOwn(map,k)).map(k=>map[k]))].sort();
    assert.deepEqual(summary.behavioral_verification.observed_capabilities,observed);
    assert.ok(summary.behavioral_verification.undeclared_capabilities.every(k=>observed.includes(k)));
    assert.equal(summary.behavioral_verification.matches_declaration,summary.behavioral_verification.undeclared_capabilities.length===0);
    assert.equal(summary.dependency_intelligence,"unavailable");
    assert.equal(runtimeGate,null);
    assert.equal(detail.analysis_coverage.executable_file_coverage_percent,100);
  }
  assert.deepEqual(deriveQuarantineProjection({receipt,callbackBytes:wire,contentEncoding:"gzip",scanPurpose:"public_intelligence",readback}),
    {ok:false,reason:"canonical-report-rejected"});
  console.log(JSON.stringify({wire_sha256:sha(wire),wire_bytes:wire.length,artifact_sha256:sha(bytes),canonical,runtimeGate,compacted_bytes:readback.report.length,
    previews:readback.previews.length,adapter:"provider-provenance-unverified",quarantine:"canonical-report-rejected"}));
});

