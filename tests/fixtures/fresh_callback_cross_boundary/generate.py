"""Generate only a local synthetic VSIX and v5 signed callback (no network)."""
import os, json, zipfile, hashlib, hmac, gzip, io, shutil, sys, subprocess, secrets
from pathlib import Path
from unittest.mock import patch
from ide_scanner.scanner import scan_targets, DEEP_REQUIRED_PROVIDERS
from ide_scanner.report_bundle import build_report_bundle
from ide_scanner.sandbox_runner import sandbox_preflight
from scripts import callback_scan, callback_receipt, scan_generation
if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] != '--runtime-diagnostic'):
    raise SystemExit('usage: generate.py NEW_OUTPUT_DIRECTORY [--runtime-diagnostic]')
RUNTIME_DIAGNOSTIC = len(sys.argv) == 3
ROOT=Path(sys.argv[1]).resolve(); ROOT.mkdir()
GEN='aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'; JOB='550e8400-e29b-41d4-a716-446655440000'; BUILD=subprocess.check_output(['git','rev-parse','HEAD'],text=True).strip(); SCAN='750e8400-e29b-41d4-a716-446655440000'
ATTEMPT={'attempt_count':1,'runner_id':'github-actions-0','github_run_id':7,'scanner_build':BUILD}
SLOT={'extension_id':'fixture.sample','version':'1.2.3','registry':'vs-marketplace','target_platform':'universal'}
CLAIM={'id':JOB,**SLOT,'scan_purpose':'public_intelligence','scan_generation':GEN,'scan_attempt':ATTEMPT,'callback_url':scan_generation.ENDPOINTS['callback']}
KEY=secrets.token_hex(32)
(ROOT/'fixture_hmac_key.txt').write_text(KEY)
ENV={'PATH':os.environ.get('PATH',os.defpath),'HOME':str(ROOT),'SCAN_GENERATION_ORIGIN':scan_generation.STAGING_ORIGIN,'SCAN_GENERATION_ID':GEN,'SCAN_INTERNAL_ALLOWED_HOSTS':scan_generation.STAGING_HOST,'SCAN_CLAIM_URLS':scan_generation.ENDPOINTS['claim'],'SCAN_CALLBACK_URL':scan_generation.ENDPOINTS['callback'],'SCAN_RUNNER_SECRET':'fixture-runner-not-real','SCAN_CALLBACK_SECRET':KEY,'SCAN_GITHUB_SHA':BUILD,'SCAN_GITHUB_RUN_ID':'7','IDE_SCANNER_BUILD_SHA':BUILD,'SCAN_JOB_ID':JOB,'SCAN_JOBS_PER_WORKER':'1','SCAN_ATTEMPT_JSON':json.dumps(ATTEMPT),'SCAN_TARGET_PLATFORM':'universal','SCAN_PURPOSE':'public_intelligence','IDE_SCANNER_ARTIFACT_STORE':str(ROOT/'preserved')}
if RUNTIME_DIAGNOSTIC:
    # Require the existing approved runtime setup; never silently downgrade.
    if os.environ.get("GUARDRAILS_RUNTIME_EXTERNAL_TRACE") != "1" or os.environ.get("GUARDRAILS_RUNTIME_BWRAP_SUDO") != "1":
        raise SystemExit("Runtime diagnostic needs the existing controlled strace/Bubblewrap setup")
    ENV.update(GUARDRAILS_RUNTIME_EXTERNAL_TRACE="1", GUARDRAILS_RUNTIME_BWRAP_SUDO="1",
               SEMGREP_SEND_METRICS="off")
artifact=ROOT/'original.vsix'
with zipfile.ZipFile(artifact,'w') as z:
    manifest = {'name':'Sample','publisher':'Fixture','version':'1.2.3','engines':{'vscode':'*'}}
    if RUNTIME_DIAGNOSTIC:
        manifest.update(main='./extension.js', activationEvents=['*'])
        # Harmless deterministic activation, no network, credentials or subprocesses.
        z.writestr('extension/extension.js', 'exports.activate = function () { return 42; }; exports.deactivate = function () {};\n')
    else:
        manifest['contributes']={'themes':[{'label':'Fixture','uiTheme':'vs-dark','path':'./theme.json'}]}
        z.writestr('extension/theme.json',json.dumps({'name':'Fixture','colors':{'editor.background':'#101010'},'tokenColors':[]}))
    z.writestr('extension/package.json',json.dumps(manifest))
path=ROOT/'report.json'
def fake_download(identifier,*,version,target_platform,registry_out,exact_registry):
    assert (identifier,version,target_platform,exact_registry)==('fixture.sample','1.2.3',None,'vs-marketplace')
    registry_out.update(registry=exact_registry,extension_id=identifier,version=version,target_platform='')
    target=ROOT/'download.vsix'; shutil.copyfile(artifact,target); return target
class Response(io.BytesIO):
    status=200
    def geturl(self): return scan_generation.ENDPOINTS['callback']
def fake_send(req,*a,**kw):
    assert req.full_url==scan_generation.ENDPOINTS['callback']
    assert req.get_header('X-ide-scanner-signature')==hmac.new(KEY.encode(),req.data,hashlib.sha256).hexdigest()
    (ROOT/'wire.gz').write_bytes(req.data)
    (ROOT/'signature.txt').write_text(req.get_header('X-ide-scanner-signature'))
    return Response(json.dumps({'scan_id':SCAN}).encode())
with patch.dict(os.environ,ENV,clear=True), patch('ide_scanner.scanner.download_marketplace_vsix',side_effect=fake_download),patch('urllib.request.urlopen',side_effect=AssertionError('unexpected network')),patch('socket.create_connection',side_effect=AssertionError('unexpected network')),patch('socket.socket.connect',side_effect=AssertionError('unexpected network')),patch('socket.socket.connect_ex',side_effect=AssertionError('unexpected network')):
    if RUNTIME_DIAGNOSTIC:
        preflight=sandbox_preflight()
        (ROOT/'runtime-preflight.json').write_text(json.dumps(preflight,indent=2))
        assert preflight.get('status')=='ready', 'Genuine controlled runtime preflight unavailable'
    report=scan_targets([],marketplace_scan_ids=['fixture.sample'],marketplace_version='1.2.3',marketplace_exact_registry='vs-marketplace',marketplace_target_platform='universal',online=False,required_providers=DEEP_REQUIRED_PROVIDERS,dynamic_runtime=True)
    legacy=build_report_bundle(report,profile='deep',source='marketplace',include_raw_evidence=False)
    assert list(legacy['extensions'])==['extensions/fixture.sample@1.2.3.json']
    bundle=build_report_bundle(report,profile='deep',source='marketplace',include_raw_evidence=False,fresh_callback=True)
    assert list(bundle['extensions'])==['fixture.sample']
    assert bundle['leaderboard']['extensions'][0]['detail_ref']=='fixture.sample'
    assert bundle['summary']['top_risk_extensions'][0]['detail_ref']=='fixture.sample'
    # Refuse ambiguous raw data rather than silently overwriting one map key.
    for rows in ([], [report['extensions'][0], report['extensions'][0]], [report['extensions'][0], None]):
        try:
            build_report_bundle({**report, 'extensions': rows}, fresh_callback=True)
        except ValueError:
            pass
        else:
            raise AssertionError('Ambiguous fresh extension rows were accepted')
    path.write_text(json.dumps(bundle, indent=2))
    bundle=json.loads(path.read_text()); d=bundle['extensions']['fixture.sample']
    print('metadata', {k:bundle['metadata'].get(k) for k in ['schema_version','scanner_build','scanner_version','profile','policy_version','ruleset_version']})
    assert d['artifact_identity']['original_registry_artifact'] is False
    assert d['artifact_identity']['sha256']==hashlib.sha256(artifact.read_bytes()).hexdigest()
    print('status',d.get('analysis_status'),d.get('decision'))
    if RUNTIME_DIAGNOSTIC:
        runtime=bundle['metadata']['intelligence_snapshot']['dynamic_sandbox']
        providers=d['analysis_coverage']['providers']
        provider=providers['dynamic_sandbox']
        assert runtime.get('execution')=='controlled-bubblewrap' and runtime.get('executed') is True
        assert runtime.get('external_syscall_trace_available') is True and runtime.get('external_syscall_trace') is True
        assert provider.get('required') is True and provider.get('status')=='completed'
        assert provider.get('executed') is True and provider.get('external_syscall_trace') is True
        assert provider.get('runtime_run_status')=='completed'
        runs=runtime.get('runtime_runs')
        assert isinstance(runs,list) and len(runs)==1
        run=runs[0]
        assert run['instance_id'] in runtime['runtime_required_instances']
        assert run['extension_id']==d['artifact_identity']['observed_extension_id']
        assert run['version']==d['artifact_identity']['version']
        assert run['artifact_sha256']==d['artifact_identity']['sha256']
        assert run['status']=='completed' and run['external_syscall_trace'] is True
        assert run['observation_count']>0
        assert provider['observation_count']==run['observation_count']==runtime['observation_count']
        kinds=runtime['observed_kinds'][run['extension_id']]
        assert 'entrypoint_executed' in kinds
        capability_map={'process_exec':'process_execution','network_attempt':'network','unexpected_network':'network'}
        expected_observed=sorted({capability_map[k] for k in kinds if k in capability_map})
        behavioral=d['capability_assessment']['behavioral_verification']
        assert behavioral['status']=='complete'
        assert behavioral['observation_count']==provider['observation_count']
        assert behavioral['observed_capabilities']==expected_observed
        assert set(behavioral['undeclared_capabilities']).issubset(expected_observed)
        assert behavioral['matches_declaration']==(not behavioral['undeclared_capabilities'])
        assert d['analysis_coverage']['executable_file_coverage_percent']==100
        assert providers['semgrep']['status']=='completed' and providers['yara']['status']=='completed'
        # Do not manufacture registry or dependency intelligence for the fictional listing.
        assert providers['dependency_intelligence']['status']=='unavailable'
        assert d['analysis_status']=='incomplete'
        (ROOT/'runtime-summary.json').write_text(json.dumps({
            'diagnostic_only':True, 'scanner_build':BUILD, 'runtime':runtime, 'provider':provider, 'behavioral_verification':behavioral,
            'dependency_intelligence':providers['dependency_intelligence']['status'],
            'analysis_status':d['analysis_status'], 'artifact_sha256':d['artifact_identity']['sha256']},indent=2))
    callback_receipt.write_callback_receipt(path,CLAIM,BUILD)
    with patch('urllib.request.urlopen',side_effect=fake_send):
        print('callback return',callback_scan.main([str(path)]))
    body=(ROOT/'wire.gz').read_bytes()
    assert body==callback_receipt.wire_path(path).read_bytes()
    print('wire digest',hashlib.sha256(body).hexdigest(),'compressed',len(body),'decoded',len(gzip.decompress(body)))
    if RUNTIME_DIAGNOSTIC:
        summary=json.loads((ROOT/'runtime-summary.json').read_text())
        summary.update(wire_sha256=hashlib.sha256(body).hexdigest(),wire_bytes=len(body),decoded_bytes=len(gzip.decompress(body)))
        (ROOT/'runtime-summary.json').write_text(json.dumps(summary,indent=2))
(ROOT/'claim.json').write_text(json.dumps({'scan_generation':GEN,'job_id':JOB,'provider_request':SLOT,'attempt':ATTEMPT,'claimed_at':'2027-01-01T12:00:00.000Z'}))

