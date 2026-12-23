import test from 'node:test';
import assert from 'node:assert/strict';
import {validateRetainedAdPlan,validateAttendedReconciliation,validateGatewayApproval,validateRetainedUnknownJobs,validateNativeRecoveryClosure,decodePublicCurl} from '../scripts/abit-remote-retained-ad-inspect.mjs';
const fixture=()=>{
 const ids={candidate:'a'.repeat(40),ciRun:'21',priorCommit:'b'.repeat(40),priorRun:'20'};
 const provider='ad-with-existing-google-migration',testFiles=['tests/example.test.mjs'];
 const tapHash='1'.repeat(64),priorInstallerHash='2'.repeat(64);
 const services={gateway:{MainPID:'10'}};
 const baseline={provider,readOnly:true,activationPermitted:false,testFiles,services};
 const ci={schema:1,phase:'verified',commit:ids.candidate,runId:ids.ciRun,remoteHeadVerified:ids.candidate,testExitCode:0,
  testSummary:{pass:10,fail:0},verifyCurrentAdRequested:true,deployBrandingRequested:false,activateAdRequested:false,
  baseline:structuredClone(baseline),testFiles,sourceBefore:ids.candidate,tapSHA256:tapHash};
 const prior={schema:1,phase:'activated',sourceCommit:ids.priorCommit,runId:ids.priorRun,provider,
  configurationChangeVerified:true,servicesAfter:structuredClone(services)};
 return {ids,ci,baseline,prior,tapHash,priorIsAncestor:true,priorInstallerHash,
  publicInstallerHash:priorInstallerHash,candidateInstallerHash:'3'.repeat(64)};
};
test('retained AD plan identifies the rollback source from distinct running activation evidence, never sourceBefore',()=>{
 const f=fixture(), r=validateRetainedAdPlan(f);
 assert.equal(r.rollbackSource,f.ids.priorCommit);
 assert.equal(r.activationPermitted,false);
 assert.equal(r.activationAttempted,false);
});
test('AD plan refuses old activation modes, inconsistent test evidence, and inexact source',()=>{
 for(const mutate of [f=>f.ci.activateAdRequested=true,f=>f.ci.deployBrandingRequested=true,f=>f.ci.verifyCurrentAdRequested=false,
   f=>f.ci.testSummary.fail=1,f=>f.baseline.activationPermitted=true,f=>f.tapHash='9'.repeat(64),f=>f.ci.commit='c'.repeat(40)]){
  const f=fixture();mutate(f);assert.throws(()=>validateRetainedAdPlan(f),{code:'CURRENT_AD_CI_EVIDENCE_MISMATCH'});
 }
});
test('AD plan refuses stale activation receipts, unknown installer bytes and nonancestor rollback',()=>{
 for(const mutate of [f=>f.prior.servicesAfter.gateway.MainPID='11',f=>f.prior.phase='preflight',f=>f.priorIsAncestor=false]){
  const f=fixture();mutate(f);assert.throws(()=>validateRetainedAdPlan(f),{code:'RUNNING_RELEASE_RECEIPT_MISMATCH'});
 }
 const f=fixture();f.publicInstallerHash=f.candidateInstallerHash;
 assert.throws(()=>validateRetainedAdPlan(f),{code:'PUBLIC_INSTALLER_BASELINE_MISMATCH'});
});

test('retained gateway activation requires the exact explicit approval and inspected rollback source',()=>{
 const {ids,ci}=fixture(), approval='chat-approved-fixture';
 Object.assign(ci,{retainedGatewayActivationRequested:true,retainedGatewayApproval:approval,retainedAdInspection:{status:'read_only_release_preflight_passed',rollbackSource:ids.priorCommit,priorActivationRun:ids.priorRun}});
 assert.doesNotThrow(()=>validateGatewayApproval(ci,approval,ids));
 for(const altered of [{...ci,retainedGatewayActivationRequested:false},{...ci,retainedGatewayApproval:'different'},{...ci,retainedAdInspection:{...ci.retainedAdInspection,rollbackSource:'c'.repeat(40)}}])
  assert.throws(()=>validateGatewayApproval(altered,approval,ids),{code:'EXACT_RETAINED_GATEWAY_APPROVAL_REQUIRED'});
});

test('exact approved expired unknown job stays intact; no other unfinished jobs permitted',()=>{
 const approval='chat-20261221-retain-10b3dcbc-linux-release';
 const row={id:'10b3dcbc-5dbe-40a2-a1a7-ec2cb0eec656',kind:'file_write',state:'outcome_unknown',
 request_id:'intermarket-gl-sid-20261218-bundle-001-v1',request_hash:'6ff826dd45ee5255e5446935e39dbec4050994949e2e5b3a7c03b12431177756',
 expires_at:1797541671546,finished_at:null,result:'opaque fixture'};
 const now=row.expires_at+1;
 const retained=validateRetainedUnknownJobs([row],approval,now);
 assert.equal(retained.jobId,row.id);
 assert.equal(retained.state,'outcome_unknown');
 assert.equal(retained.rowSHA256.length,64);
 assert.notEqual(validateRetainedUnknownJobs([{...row,result:'changed'}],approval,now).rowSHA256,retained.rowSHA256);
 for(const rows of [[{...row,id:'other'}],[{...row,state:'running'}],[row,{...row,id:'other'}],[{...row,kind:'shell'}],[{...row,request_hash:'different'}],[{...row,finished_at:now}]]){
  assert.throws(()=>validateRetainedUnknownJobs(rows,approval,now),{code:'UNFINISHED_REMOTE_JOBS'});
 }
 assert.throws(()=>validateRetainedUnknownJobs([row],'unapproved',now),{code:'UNFINISHED_REMOTE_JOBS'});
 assert.throws(()=>validateRetainedUnknownJobs([row],approval,row.expires_at),{code:'UNFINISHED_REMOTE_JOBS'});
 assert.equal(validateRetainedUnknownJobs([{...row,state:'completed'}],'unapproved',now),null);
});

test('public TLS readback validates exact bytes, status trailer and size bound',()=>{
 const bytes=Buffer.from([0,255,10,42]);
 const r=decodePublicCurl(Buffer.concat([bytes,Buffer.from('\n200')]),4);
 assert.equal(r.status,200);assert.deepEqual(r.bytes,bytes);
 assert.throws(()=>decodePublicCurl(Buffer.concat([bytes,Buffer.from('\n200')]),3),{code:'PUBLIC_RESPONSE_TOO_LARGE'});
 assert.throws(()=>decodePublicCurl(Buffer.from('body\n000'),4),{code:'PUBLIC_RESPONSE_INVALID'});
});

test('shell-only release requires exact successful Linux maintenance and matching unchanged installer',()=>{
 const f=fixture(),approval='chat-20261221-linux-bash-fix-verified-job-close';
 f.ids.priorRun='11317';f.ids.priorCommit='657cd8e582fd811b40f15764bb1e6e33fa47e691';f.ci.retainedGatewayActivationRequested=true;f.ci.retainedGatewayApproval=approval;
 // Prior maintenance proves current process identities and the exact scoped grant.
 const scope={hostname:'abit-dev-linux'};
 f.prior={phase:'verified',runId:f.ids.priorRun,commit:f.ids.priorCommit,testExitCode:0,testSummary:{fail:0},verifyCurrentAdRequested:true,linuxAccessGrant:{phase:'verified',servicesRestored:true,unrelatedServicesUnchanged:true,retainedJobPreserved:true,scope}};
 f.shellMaintenance={stage:'verified',grant:{phase:'device_access_verified',scope},after:structuredClone(f.baseline.services)};
 f.candidateInstallerHash=f.priorInstallerHash;
 assert.doesNotThrow(()=>validateRetainedAdPlan(f));
 f.shellMaintenance.after.gateway.MainPID='changed';assert.throws(()=>validateRetainedAdPlan(f),{code:'RUNNING_LINUX_MAINTENANCE_RECEIPT_MISMATCH'});
});

test('explicit attended release retains the prior verified gateway and exact historical job only',()=>{
 const f=fixture(),approval='chat-20261221-attended-audited-hold';
 f.ids.priorRun='11319';f.ids.priorCommit='30e845592f6cf01432579119cc13b3159a564bd3';
 f.ci.retainedGatewayActivationRequested=true;f.ci.retainedGatewayApproval=approval;
 f.ci.attendedArtifact={run:'11323',sha256:'4'.repeat(64)};
 f.prior={schema:1,phase:'verified',candidate:f.ids.priorCommit,ciRun:'11319',protectedStateUnchanged:true,servicesAfter:structuredClone(f.baseline.services)};
 f.candidateInstallerHash=f.priorInstallerHash;
 assert.doesNotThrow(()=>validateRetainedAdPlan(f));
 f.ci.attendedArtifact.run='different';assert.throws(()=>validateRetainedAdPlan(f),{code:'RUNNING_ATTENDED_RELEASE_RECEIPT_MISMATCH'});
 const row={id:'10b3dcbc-5dbe-40a2-a1a7-ec2cb0eec656',kind:'file_write',state:'outcome_unknown',
 request_id:'intermarket-gl-sid-20261218-bundle-001-v1',request_hash:'6ff826dd45ee5255e5446935e39dbec4050994949e2e5b3a7c03b12431177756',
 expires_at:1797541671546,finished_at:null};
 assert.equal(validateRetainedUnknownJobs([row],approval,row.expires_at+1).state,'outcome_unknown');
 assert.throws(()=>validateRetainedUnknownJobs([row,{...row,id:'different'}],approval,row.expires_at+1),{code:'UNFINISHED_REMOTE_JOBS'});
});

test('attended retry update requires exact prior rollout and tested new artifact',()=>{
 const f=fixture();f.ci.retainedGatewayActivationRequested=true;f.ci.retainedGatewayApproval='chat-20261221-attended-retry-update';
 f.ids.priorRun='11324';f.ids.priorCommit='a32b1e244e83c3083056333597f8ea2ccba4a064';
 f.ci.attendedArtifact={run:'11325',sha256:'4'.repeat(64)};
 f.prior={schema:1,phase:'verified',candidate:f.ids.priorCommit,ciRun:'11324',protectedStateUnchanged:true,servicesAfter:structuredClone(f.baseline.services)};
 f.candidateInstallerHash=f.priorInstallerHash;
 assert.doesNotThrow(()=>validateRetainedAdPlan(f));
 f.ci.attendedArtifact.run='11323';assert.throws(()=>validateRetainedAdPlan(f),{code:'RUNNING_ATTENDED_RELEASE_RECEIPT_MISMATCH'});
});

test('network retry update binds exact previous release and new CI artifact',()=>{
 const f=fixture();f.ci.retainedGatewayActivationRequested=true;f.ci.retainedGatewayApproval='chat-20261221-attended-network-retry';
 f.ids.priorRun='11326';f.ids.priorCommit='94f96f6427b0fd94a74b0aaf71b9fb0b7f66ba12';
 f.ci.attendedArtifact={run:'11327',sha256:'4'.repeat(64)};
 f.prior={schema:1,phase:'verified',candidate:f.ids.priorCommit,ciRun:'11326',protectedStateUnchanged:true,servicesAfter:structuredClone(f.baseline.services)};
 f.candidateInstallerHash=f.priorInstallerHash;
 assert.doesNotThrow(()=>validateRetainedAdPlan(f));
 f.ci.attendedArtifact.run='11325';assert.throws(()=>validateRetainedAdPlan(f),{code:'RUNNING_ATTENDED_RELEASE_RECEIPT_MISMATCH'});
});

test('reconciliation accepts only the original failed transport outcome and exact independent verified state',()=>{
 const commit='cbbddb2770543cbf988c3cb796b01af28d9ed247',hash='922447990d4193c005ab7f96c1214a59dc4c81b0689ea7ea3fdb61322be0f4fa';
 const gateway='abit-remote-gateway.service';
 const staged={'gateway/ABiT.Remote.Client.exe':hash,'gateway/attended-release.json':'new'};
 const baseline={commit,protectedHashes:{'gateway/ABiT.Remote.Client.exe':'old','gateway/attended-release.json':'old','other':'same'},services:{[gateway]:{MainPID:'10',ActiveState:'active'},mesh:{MainPID:'20'}}};
 const after={...structuredClone(baseline),protectedHashes:{...baseline.protectedHashes,...staged},services:{...baseline.services,[gateway]:{MainPID:'11',ActiveState:'active'}}};
 const prior={schema:1,phase:'activation_outcome_unverified',failureCode:'PUBLIC_HTTPS_TRANSPORT_FAILED',activationAttempted:true,candidate:commit,ciRun:'11328',attendedArtifact:{run:'11327',sha256:hash,staged}};
 const original={phase:'verified',runId:'11328',commit,pipelineFailureCode:'PUBLIC_HTTPS_TRANSPORT_FAILED',testExitCode:0,testSummary:{fail:0},retainedGatewayActivationRequested:true,baseline};
 const verified={phase:'verified',runId:'11331',commit,sourceBefore:commit,remoteHeadVerified:commit,verifyCurrentAdRequested:true,retainedGatewayActivationRequested:false,deployBrandingRequested:false,activateAdRequested:false,testExitCode:0,testSummary:{pass:549,fail:0},baseline:after};
 const current={...structuredClone(after),commit:'a'.repeat(40)};
 assert.doesNotThrow(()=>validateAttendedReconciliation(prior,{original,verified},current));
 for(const changed of [{...current,protectedHashes:{...current.protectedHashes,other:'changed'}},{...current,services:{...current.services,mesh:{MainPID:'21'}}}])assert.throws(()=>validateAttendedReconciliation(prior,{original,verified},changed),{code:'ATTENDED_PRIOR_RECONCILIATION_MISMATCH'});
 assert.throws(()=>validateAttendedReconciliation({...prior,phase:'verified'},{original,verified},current),{code:'ATTENDED_PRIOR_RECONCILIATION_MISMATCH'});
 assert.throws(()=>validateAttendedReconciliation(prior,{original,verified:{...verified,retainedGatewayActivationRequested:true}},current),{code:'ATTENDED_PRIOR_RECONCILIATION_MISMATCH'});
});

test('staff OAuth rollout requires exact verified prior release, unchanged EXE, private pending hash, and no live staff config',()=>{
 const build=()=>{
  const f=fixture();f.ids.priorRun='11332';f.ids.priorCommit='1a59d5bad7be9458a216a1f27c67bc0a353c80a0';
  f.ci.retainedGatewayActivationRequested=true;f.ci.retainedGatewayApproval='chat-20261222-erp-staff-attended-live';
  f.baseline.protectedHashes={'gateway/ABiT.Remote.Client.exe':'4'.repeat(64),'staff-oauth.pending.json':'5'.repeat(64)};f.ci.baseline=structuredClone(f.baseline);
  f.prior={schema:1,phase:'verified',candidate:f.ids.priorCommit,ciRun:f.ids.priorRun,protectedStateUnchanged:true,servicesAfter:structuredClone(f.baseline.services),attendedArtifact:{run:'11330',sha256:'4'.repeat(64)}};
  f.candidateInstallerHash=f.priorInstallerHash;return f;
 };
 assert.equal(validateRetainedAdPlan(build()).status,'read_only_release_preflight_passed');
 for(const mutate of [f=>f.prior.phase='failed',f=>f.prior.ciRun='11331',f=>f.prior.attendedArtifact.sha256='6'.repeat(64),f=>delete f.baseline.protectedHashes['staff-oauth.pending.json'],f=>f.baseline.protectedHashes['gateway/staff-oauth.json']='5'.repeat(64)]){
  const f=build();mutate(f);f.ci.baseline=structuredClone(f.baseline);assert.throws(()=>validateRetainedAdPlan(f),{code:'STAFF_RELEASE_RECEIPT_MISMATCH'});
 }
});

test('staff login recovery preserves exact live OAuth configuration and previous verified gateway',()=>{
 const build=()=>{const f=fixture();f.ids.priorRun='11340';f.ids.priorCommit='4b00f81b986314a83029306e5028aa082197743a';f.ci.retainedGatewayActivationRequested=true;f.ci.retainedGatewayApproval='chat-20261222-mcp-staff-login-recovery';f.baseline.protectedHashes={'staff-oauth.pending.json':'5'.repeat(64),'gateway/staff-oauth.json':'5'.repeat(64)};f.ci.baseline=structuredClone(f.baseline);f.prior={schema:1,phase:'verified',candidate:f.ids.priorCommit,ciRun:f.ids.priorRun,protectedStateUnchanged:true,staffLoginPageVerified:true,staffAnonymousDownloadDenied:true,servicesAfter:structuredClone(f.baseline.services)};f.candidateInstallerHash=f.priorInstallerHash;return f;};
 assert.equal(validateRetainedAdPlan(build()).status,'read_only_release_preflight_passed');
 for(const mutate of [f=>f.prior.staffLoginPageVerified=false,f=>f.prior.ciRun='11332',f=>f.baseline.protectedHashes['gateway/staff-oauth.json']='6'.repeat(64)]){const f=build();mutate(f);f.ci.baseline=structuredClone(f.baseline);assert.throws(()=>validateRetainedAdPlan(f),{code:'STAFF_RECOVERY_RECEIPT_MISMATCH'});}
});

test('unified staff login preserves exact live OAuth configuration and previous verified gateway',()=>{
 const build=()=>{const f=fixture();f.ids.priorRun='11341';f.ids.priorCommit='4f20db7fb6b23f0131998c1c83c90fdd7a04ddf1';f.ci.retainedGatewayActivationRequested=true;f.ci.retainedGatewayApproval='chat-20261222-mcp-unified-staff-login';f.baseline.protectedHashes={'staff-oauth.pending.json':'5'.repeat(64),'gateway/staff-oauth.json':'5'.repeat(64)};f.ci.baseline=structuredClone(f.baseline);f.prior={schema:1,phase:'verified',candidate:f.ids.priorCommit,ciRun:f.ids.priorRun,protectedStateUnchanged:true,staffLoginPageVerified:true,staffAnonymousDownloadDenied:true,servicesAfter:structuredClone(f.baseline.services)};f.candidateInstallerHash=f.priorInstallerHash;return f;};
 assert.equal(validateRetainedAdPlan(build()).status,'read_only_release_preflight_passed');
 for(const mutate of [f=>f.prior.staffLoginPageVerified=false,f=>f.prior.ciRun='11332',f=>f.baseline.protectedHashes['gateway/staff-oauth.json']='6'.repeat(64)]){const f=build();mutate(f);f.ci.baseline=structuredClone(f.baseline);assert.throws(()=>validateRetainedAdPlan(f),{code:'STAFF_UNIFIED_RECEIPT_MISMATCH'});}
});

test('approved staff password login preserves exact live OAuth configuration and previous verified gateway',()=>{
 const build=()=>{const f=fixture();f.ids.priorRun='11342';f.ids.priorCommit='ac2eaa82cc89ef0ff476ca96b34aac893faac7cf';f.ci.retainedGatewayActivationRequested=true;f.ci.retainedGatewayApproval='chat-20261222-mcp-13-staff-password';f.baseline.protectedHashes={'staff-oauth.pending.json':'5'.repeat(64),'gateway/staff-oauth.json':'5'.repeat(64)};f.ci.baseline=structuredClone(f.baseline);f.prior={schema:1,phase:'verified',candidate:f.ids.priorCommit,ciRun:f.ids.priorRun,protectedStateUnchanged:true,staffLoginPageVerified:true,staffAnonymousDownloadDenied:true,servicesAfter:structuredClone(f.baseline.services)};f.candidateInstallerHash=f.priorInstallerHash;return f;};
 assert.equal(validateRetainedAdPlan(build()).status,'read_only_release_preflight_passed');
 for(const mutate of [f=>f.prior.staffLoginPageVerified=false,f=>f.prior.ciRun='11332',f=>f.baseline.protectedHashes['gateway/staff-oauth.json']='6'.repeat(64)]){const f=build();mutate(f);f.ci.baseline=structuredClone(f.baseline);assert.throws(()=>validateRetainedAdPlan(f),{code:'STAFF_PASSWORD_RECEIPT_MISMATCH'});}
});

test('staff ERP transport fix preserves exact live OAuth configuration and previous verified gateway',()=>{
 const build=()=>{const f=fixture();f.ids.priorRun='11343';f.ids.priorCommit='1046087cddc9f535342d9783027ea96cd0db99f8';f.ci.retainedGatewayActivationRequested=true;f.ci.retainedGatewayApproval='chat-20261222-mcp-13-staff-transport';f.baseline.protectedHashes={'staff-oauth.pending.json':'5'.repeat(64),'gateway/staff-oauth.json':'5'.repeat(64)};f.ci.baseline=structuredClone(f.baseline);f.prior={schema:1,phase:'verified',candidate:f.ids.priorCommit,ciRun:f.ids.priorRun,protectedStateUnchanged:true,staffLoginPageVerified:true,staffAnonymousDownloadDenied:true,servicesAfter:structuredClone(f.baseline.services)};f.candidateInstallerHash=f.priorInstallerHash;return f;};
 assert.equal(validateRetainedAdPlan(build()).status,'read_only_release_preflight_passed');
 for(const mutate of [f=>f.prior.staffLoginPageVerified=false,f=>f.prior.ciRun='11332',f=>f.baseline.protectedHashes['gateway/staff-oauth.json']='6'.repeat(64)]){const f=build();mutate(f);f.ci.baseline=structuredClone(f.baseline);assert.throws(()=>validateRetainedAdPlan(f),{code:'STAFF_TRANSPORT_RECEIPT_MISMATCH'});}
});

test('ERP redirect fix preserves exact live OAuth configuration and previous verified gateway',()=>{
 const build=()=>{const f=fixture();f.ids.priorRun='11344';f.ids.priorCommit='1a4e50f1a0c30629732d3314dbde2ce076c85f47';f.ci.retainedGatewayActivationRequested=true;f.ci.retainedGatewayApproval='chat-20261222-mcp-13-staff-redirect';f.baseline.protectedHashes={'staff-oauth.pending.json':'5'.repeat(64),'gateway/staff-oauth.json':'5'.repeat(64)};f.ci.baseline=structuredClone(f.baseline);f.prior={schema:1,phase:'verified',candidate:f.ids.priorCommit,ciRun:f.ids.priorRun,protectedStateUnchanged:true,staffLoginPageVerified:true,staffAnonymousDownloadDenied:true,servicesAfter:structuredClone(f.baseline.services)};f.candidateInstallerHash=f.priorInstallerHash;return f;};
 assert.equal(validateRetainedAdPlan(build()).status,'read_only_release_preflight_passed');
 for(const mutate of [f=>f.prior.staffLoginPageVerified=false,f=>f.prior.ciRun='11332',f=>f.baseline.protectedHashes['gateway/staff-oauth.json']='6'.repeat(64)]){const f=build();mutate(f);f.ci.baseline=structuredClone(f.baseline);assert.throws(()=>validateRetainedAdPlan(f),{code:'STAFF_REDIRECT_RECEIPT_MISMATCH'});}
});

test('single login form preserves exact live OAuth configuration and previous verified gateway',()=>{
 const build=()=>{const f=fixture();f.ids.priorRun='11345';f.ids.priorCommit='dd18fa1e3e48dd4912df8a94b356d272e476dc55';f.ci.retainedGatewayActivationRequested=true;f.ci.retainedGatewayApproval='chat-20261222-mcp-13-single-login';f.baseline.protectedHashes={'staff-oauth.pending.json':'5'.repeat(64),'gateway/staff-oauth.json':'5'.repeat(64)};f.ci.baseline=structuredClone(f.baseline);f.prior={schema:1,phase:'verified',candidate:f.ids.priorCommit,ciRun:f.ids.priorRun,protectedStateUnchanged:true,staffLoginPageVerified:true,staffAnonymousDownloadDenied:true,servicesAfter:structuredClone(f.baseline.services)};f.candidateInstallerHash=f.priorInstallerHash;return f;};
 assert.equal(validateRetainedAdPlan(build()).status,'read_only_release_preflight_passed');
 for(const mutate of [f=>f.prior.staffLoginPageVerified=false,f=>f.prior.ciRun='11332',f=>f.baseline.protectedHashes['gateway/staff-oauth.json']='6'.repeat(64)]){const f=build();mutate(f);f.ci.baseline=structuredClone(f.baseline);assert.throws(()=>validateRetainedAdPlan(f),{code:'SINGLE_LOGIN_RECEIPT_MISMATCH'});}
});

test('approved profile fix preserves exact live OAuth configuration and previous verified gateway',()=>{
 const build=()=>{const f=fixture();f.ids.priorRun='11346';f.ids.priorCommit='a0713703df9153bf2aa97e1c16705eb6931772fd';f.ci.retainedGatewayActivationRequested=true;f.ci.retainedGatewayApproval='chat-20261222-mcp-13-approved-profile';f.baseline.protectedHashes={'staff-oauth.pending.json':'5'.repeat(64),'gateway/staff-oauth.json':'5'.repeat(64)};f.ci.baseline=structuredClone(f.baseline);f.prior={schema:1,phase:'verified',candidate:f.ids.priorCommit,ciRun:f.ids.priorRun,protectedStateUnchanged:true,staffLoginPageVerified:true,staffAnonymousDownloadDenied:true,servicesAfter:structuredClone(f.baseline.services)};f.candidateInstallerHash=f.priorInstallerHash;return f;};
 assert.equal(validateRetainedAdPlan(build()).status,'read_only_release_preflight_passed');
 for(const mutate of [f=>f.prior.staffLoginPageVerified=false,f=>f.prior.ciRun='11332',f=>f.baseline.protectedHashes['gateway/staff-oauth.json']='6'.repeat(64)]){const f=build();mutate(f);f.ci.baseline=structuredClone(f.baseline);assert.throws(()=>validateRetainedAdPlan(f),{code:'APPROVED_PROFILE_RECEIPT_MISMATCH'});}
});

test('desktop connect release retains the prior verified gateway and exact historical job only',()=>{
 const f=fixture(),approval='chat-20261222-desktop-connect';
 f.ids.priorRun='11347';f.ids.priorCommit='d1369e56a47271ab6518cb1076e9e3ace845af12';
 f.ci.retainedGatewayActivationRequested=true;f.ci.retainedGatewayApproval=approval;
 f.ci.attendedArtifact={run:'11348',sha256:'4'.repeat(64)};
 f.prior={schema:1,phase:'verified',candidate:f.ids.priorCommit,ciRun:'11347',protectedStateUnchanged:true,servicesAfter:structuredClone(f.baseline.services)};
 f.candidateInstallerHash=f.priorInstallerHash;
 assert.doesNotThrow(()=>validateRetainedAdPlan(f));
 f.ci.attendedArtifact.run='different';assert.throws(()=>validateRetainedAdPlan(f),{code:'RUNNING_ATTENDED_RELEASE_RECEIPT_MISMATCH'});
 const row={id:'10b3dcbc-5dbe-40a2-a1a7-ec2cb0eec656',kind:'file_write',state:'outcome_unknown',
 request_id:'intermarket-gl-sid-20261218-bundle-001-v1',request_hash:'6ff826dd45ee5255e5446935e39dbec4050994949e2e5b3a7c03b12431177756',
 expires_at:1797541671546,finished_at:null};
 assert.equal(validateRetainedUnknownJobs([row],approval,row.expires_at+1).state,'outcome_unknown');
 assert.throws(()=>validateRetainedUnknownJobs([row,{...row,id:'different'}],approval,row.expires_at+1),{code:'UNFINISHED_REMOTE_JOBS'});
});

test('responsive layout release retains the prior verified gateway and exact historical job only',()=>{
 const f=fixture(),approval='chat-20261222-window-layout';
 f.ids.priorRun='11349';f.ids.priorCommit='73c518fbb999b8350fd63b014456b22252e36ff2';
 f.ci.retainedGatewayActivationRequested=true;f.ci.retainedGatewayApproval=approval;
 f.ci.attendedArtifact={run:'11350',sha256:'4'.repeat(64)};
 f.prior={schema:1,phase:'verified',candidate:f.ids.priorCommit,ciRun:'11349',protectedStateUnchanged:true,servicesAfter:structuredClone(f.baseline.services)};
 f.candidateInstallerHash=f.priorInstallerHash;
 assert.doesNotThrow(()=>validateRetainedAdPlan(f));
 f.ci.attendedArtifact.run='different';assert.throws(()=>validateRetainedAdPlan(f),{code:'RUNNING_ATTENDED_RELEASE_RECEIPT_MISMATCH'});
 const row={id:'10b3dcbc-5dbe-40a2-a1a7-ec2cb0eec656',kind:'file_write',state:'outcome_unknown',
 request_id:'intermarket-gl-sid-20261218-bundle-001-v1',request_hash:'6ff826dd45ee5255e5446935e39dbec4050994949e2e5b3a7c03b12431177756',
 expires_at:1797541671546,finished_at:null};
 assert.equal(validateRetainedUnknownJobs([row],approval,row.expires_at+1).state,'outcome_unknown');
 assert.throws(()=>validateRetainedUnknownJobs([row,{...row,id:'different'}],approval,row.expires_at+1),{code:'UNFINISHED_REMOTE_JOBS'});
});

test('native recovery binds the verified maintenance and independent live baseline, rejects drift',()=>{
 const f=fixture();
 f.ids.priorRun='11363';
 f.ids.priorCommit='c93b94449642ab89d8c87a62bd9d57d39f23509e';
 const liveCommit='3e385ff49efc91a220e33ad1936145f6aef57424';
 f.ci.retainedGatewayActivationRequested=true;
 f.ci.retainedGatewayApproval='chat-20261223-native-read-recovery-reconciled-jobs';
 f.prior={phase:'verified',runId:'11363',commit:f.ids.priorCommit,testExitCode:0,testSummary:{fail:0},
  dev02RdpTrustActivation:{phase:'verified',candidate:f.ids.priorCommit,servicesRestored:true,unrelatedServicesUnchanged:true}};
 f.baseline.services={gateway:{Id:'gateway',MainPID:'10',ActiveState:'active',SubState:'running'}};
 f.baseline.protectedHashes={config:'fixture'};
 f.ci.baseline=structuredClone(f.baseline);
 f.nativeRecovery={reconciliation:closureFixture(),maintenance:{phase:'verified',runId:'11363',candidate:f.ids.priorCommit,after:structuredClone(f.baseline.services)},
  verified:{phase:'verified',runId:'11372',commit:liveCommit,sourceBefore:liveCommit,verifyCurrentAdRequested:true,
   retainedGatewayActivationRequested:false,testExitCode:0,testSummary:{pass:582,fail:0},baseline:structuredClone(f.baseline)}};
 f.candidateInstallerHash=f.priorInstallerHash;
 assert.equal(validateRetainedAdPlan(f).activationPermitted,false);
 for(const mutate of [g=>g.nativeRecovery.maintenance.after.gateway.MainPID='11',
  g=>g.nativeRecovery.verified.baseline.protectedHashes.config='changed',g=>g.nativeRecovery.verified.phase='testing',
  g=>g.nativeRecovery.verified.retainedGatewayActivationRequested=true,g=>g.prior.dev02RdpTrustActivation.servicesRestored=false,
  g=>g.priorIsAncestor=false]){
  const changed=structuredClone(f);mutate(changed);
  assert.throws(()=>validateRetainedAdPlan(changed),{code:'NATIVE_RECOVERY_PRIOR_RECEIPT_MISMATCH'});
 }
 const changed=structuredClone(f);changed.candidateInstallerHash='3'.repeat(64);
 assert.throws(()=>validateRetainedAdPlan(changed),{code:'PUBLIC_INSTALLER_BASELINE_MISMATCH'});
});
function closureFixture(){return {
  "phase": "verified",
  "approval": "chat-20261223-reconcile-two-verified-prelaunch-jobs",
  "run": "11380",
  "closed": [
    {
      "jobId": "10b3dcbc-5dbe-40a2-a1a7-ec2cb0eec656",
      "state": "rejected",
      "code": "VERIFIED_NEVER_DISPATCHED"
    },
    {
      "jobId": "b44a9fec-2533-45bc-9c68-7b6b67e9ff21",
      "state": "rejected",
      "code": "VERIFIED_NEVER_DISPATCHED"
    }
  ],
  "backupSHA256": "44ba9ffa82f0dc60ec6e524731438e19f0d5399826c05c3bf2d699bdc55bcee8",
  "servicesUnchanged": true
};}
test('native recovery requires exact verified closure and rejects changed receipt',()=>{
 const f=closureFixture();
 assert.doesNotThrow(()=>validateNativeRecoveryClosure(f));
 for(const mutate of [g=>g.closed.pop(),g=>g.closed[0].state='outcome_unknown',g=>g.closed[1].code='OTHER',g=>g.servicesUnchanged=false,g=>g.backupSHA256='changed',g=>g.approval='wrong']){
  const changed=structuredClone(f);mutate(changed);
  assert.throws(()=>validateNativeRecoveryClosure(changed),{code:'NATIVE_RECOVERY_CLOSURE_UNVERIFIED'});
 }
});
