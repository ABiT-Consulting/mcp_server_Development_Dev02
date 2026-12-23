import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { DatabaseSync, backup } from 'node:sqlite';
import { setTimeout as delay } from 'node:timers/promises';
import { captureCurrentAdCIBaseline, CURRENT_AD_CI_PROVIDER, releaseGuards as g } from './abit-remote-activate.mjs';

const sha256 = value => createHash('sha256').update(value).digest('hex');
const same = (left,right) => JSON.stringify(left) === JSON.stringify(right);
const commitId = /^[a-f0-9]{40}$/;
const runId = /^[0-9]{1,16}$/;
const fail = code => { throw Object.assign(new Error(code),{code}); };
const requireValue = (condition,code) => { if (!condition) fail(code); };
function assertIdentifiers(ids) {
  requireValue(commitId.test(ids.candidate) && commitId.test(ids.priorCommit) &&
    runId.test(ids.ciRun) && runId.test(ids.priorRun) &&
    ids.candidate !== ids.priorCommit && ids.ciRun !== ids.priorRun,'EXACT_DISTINCT_RELEASE_IDS_REQUIRED');
}

export function validateRetainedAdPlan({ids,ci,baseline,prior,tapHash,priorIsAncestor,publicInstallerHash,priorInstallerHash,candidateInstallerHash,shellMaintenance=null,priorReconciliation=null,nativeRecovery=null}) {
  assertIdentifiers(ids);
  requireValue(ci?.schema === 1 && ci.phase === 'verified' && ci.commit === ids.candidate &&
    ci.runId === ids.ciRun && ci.remoteHeadVerified === ids.candidate && ci.testExitCode === 0 &&
    ci.testSummary?.pass > 0 && ci.testSummary?.fail === 0 && ci.verifyCurrentAdRequested === true &&
    ci.deployBrandingRequested === false && ci.activateAdRequested === false &&
    baseline?.provider === CURRENT_AD_CI_PROVIDER && baseline.readOnly === true &&
    baseline.activationPermitted === false && same(ci.baseline,baseline) &&
    same(ci.testFiles,baseline.testFiles) && commitId.test(ci.sourceBefore) &&
    /^[a-f0-9]{64}$/.test(tapHash) && tapHash === ci.tapSHA256,'CURRENT_AD_CI_EVIDENCE_MISMATCH');
  if(ci.retainedGatewayApproval===nativeRecoveryApproval) {
    validateNativeRecoveryPrior({ids,ci,baseline,prior,priorIsAncestor,nativeRecovery});
  } else if(shellMaintenance) {
    requireValue(ci.retainedGatewayActivationRequested===true && ci.retainedGatewayApproval===shellFixApproval &&
      ids.priorRun==='11317' && ids.priorCommit==='657cd8e582fd811b40f15764bb1e6e33fa47e691' &&
      prior?.phase==='verified' && prior.runId===ids.priorRun && prior.commit===ids.priorCommit &&
      prior.testExitCode===0 && prior.testSummary?.fail===0 && prior.verifyCurrentAdRequested===true &&
      prior.linuxAccessGrant?.phase==='verified' && prior.linuxAccessGrant.servicesRestored===true &&
      prior.linuxAccessGrant.unrelatedServicesUnchanged===true && prior.linuxAccessGrant.retainedJobPreserved===true &&
      same(prior.linuxAccessGrant.scope,shellMaintenance.grant?.scope) && shellMaintenance.grant?.phase==='device_access_verified' &&
      shellMaintenance.stage==='verified' && priorIsAncestor===true &&
      Object.keys(baseline.services).every(u=>['Id','MainPID','ActiveState','SubState'].every(k=>baseline.services[u][k]===shellMaintenance.after?.[u]?.[k])),
      'RUNNING_LINUX_MAINTENANCE_RECEIPT_MISMATCH');
  } else if(ci.retainedGatewayApproval===approvedProfileApproval) {
    requireValue(ci.retainedGatewayActivationRequested===true && ids.priorRun==='11346' &&
      ids.priorCommit==='a0713703df9153bf2aa97e1c16705eb6931772fd' && prior?.schema===1 &&
      prior.phase==='verified' && prior.candidate===ids.priorCommit && prior.ciRun===ids.priorRun &&
      prior.protectedStateUnchanged===true && prior.staffLoginPageVerified===true && prior.staffAnonymousDownloadDenied===true &&
      priorIsAncestor===true && same(prior.servicesAfter,baseline.services) &&
      /^[a-f0-9]{64}$/.test(baseline.protectedHashes?.['staff-oauth.pending.json']||'') &&
      baseline.protectedHashes['gateway/staff-oauth.json']===baseline.protectedHashes['staff-oauth.pending.json'],'APPROVED_PROFILE_RECEIPT_MISMATCH');
  } else if(ci.retainedGatewayApproval===singleLoginApproval) {
    requireValue(ci.retainedGatewayActivationRequested===true && ids.priorRun==='11345' &&
      ids.priorCommit==='dd18fa1e3e48dd4912df8a94b356d272e476dc55' && prior?.schema===1 &&
      prior.phase==='verified' && prior.candidate===ids.priorCommit && prior.ciRun===ids.priorRun &&
      prior.protectedStateUnchanged===true && prior.staffLoginPageVerified===true && prior.staffAnonymousDownloadDenied===true &&
      priorIsAncestor===true && same(prior.servicesAfter,baseline.services) &&
      /^[a-f0-9]{64}$/.test(baseline.protectedHashes?.['staff-oauth.pending.json']||'') &&
      baseline.protectedHashes['gateway/staff-oauth.json']===baseline.protectedHashes['staff-oauth.pending.json'],'SINGLE_LOGIN_RECEIPT_MISMATCH');
  } else if(ci.retainedGatewayApproval===staffRedirectApproval) {
    requireValue(ci.retainedGatewayActivationRequested===true && ids.priorRun==='11344' &&
      ids.priorCommit==='1a4e50f1a0c30629732d3314dbde2ce076c85f47' && prior?.schema===1 &&
      prior.phase==='verified' && prior.candidate===ids.priorCommit && prior.ciRun===ids.priorRun &&
      prior.protectedStateUnchanged===true && prior.staffLoginPageVerified===true && prior.staffAnonymousDownloadDenied===true &&
      priorIsAncestor===true && same(prior.servicesAfter,baseline.services) &&
      /^[a-f0-9]{64}$/.test(baseline.protectedHashes?.['staff-oauth.pending.json']||'') &&
      baseline.protectedHashes['gateway/staff-oauth.json']===baseline.protectedHashes['staff-oauth.pending.json'],'STAFF_REDIRECT_RECEIPT_MISMATCH');
  } else if(ci.retainedGatewayApproval===staffTransportApproval) {
    requireValue(ci.retainedGatewayActivationRequested===true && ids.priorRun==='11343' &&
      ids.priorCommit==='1046087cddc9f535342d9783027ea96cd0db99f8' && prior?.schema===1 &&
      prior.phase==='verified' && prior.candidate===ids.priorCommit && prior.ciRun===ids.priorRun &&
      prior.protectedStateUnchanged===true && prior.staffLoginPageVerified===true && prior.staffAnonymousDownloadDenied===true &&
      priorIsAncestor===true && same(prior.servicesAfter,baseline.services) &&
      /^[a-f0-9]{64}$/.test(baseline.protectedHashes?.['staff-oauth.pending.json']||'') &&
      baseline.protectedHashes['gateway/staff-oauth.json']===baseline.protectedHashes['staff-oauth.pending.json'],'STAFF_TRANSPORT_RECEIPT_MISMATCH');
  } else if(ci.retainedGatewayApproval===staffPasswordApproval) {
    requireValue(ci.retainedGatewayActivationRequested===true && ids.priorRun==='11342' &&
      ids.priorCommit==='ac2eaa82cc89ef0ff476ca96b34aac893faac7cf' && prior?.schema===1 &&
      prior.phase==='verified' && prior.candidate===ids.priorCommit && prior.ciRun===ids.priorRun &&
      prior.protectedStateUnchanged===true && prior.staffLoginPageVerified===true && prior.staffAnonymousDownloadDenied===true &&
      priorIsAncestor===true && same(prior.servicesAfter,baseline.services) &&
      /^[a-f0-9]{64}$/.test(baseline.protectedHashes?.['staff-oauth.pending.json']||'') &&
      baseline.protectedHashes['gateway/staff-oauth.json']===baseline.protectedHashes['staff-oauth.pending.json'],'STAFF_PASSWORD_RECEIPT_MISMATCH');
  } else if(ci.retainedGatewayApproval===staffUnifiedApproval) {
    requireValue(ci.retainedGatewayActivationRequested===true && ids.priorRun==='11341' &&
      ids.priorCommit==='4f20db7fb6b23f0131998c1c83c90fdd7a04ddf1' && prior?.schema===1 &&
      prior.phase==='verified' && prior.candidate===ids.priorCommit && prior.ciRun===ids.priorRun &&
      prior.protectedStateUnchanged===true && prior.staffLoginPageVerified===true && prior.staffAnonymousDownloadDenied===true &&
      priorIsAncestor===true && same(prior.servicesAfter,baseline.services) &&
      /^[a-f0-9]{64}$/.test(baseline.protectedHashes?.['staff-oauth.pending.json']||'') &&
      baseline.protectedHashes['gateway/staff-oauth.json']===baseline.protectedHashes['staff-oauth.pending.json'],'STAFF_UNIFIED_RECEIPT_MISMATCH');
  } else if(ci.retainedGatewayApproval===staffRecoveryApproval) {
    requireValue(ci.retainedGatewayActivationRequested===true && ids.priorRun==='11340' &&
      ids.priorCommit==='4b00f81b986314a83029306e5028aa082197743a' && prior?.schema===1 &&
      prior.phase==='verified' && prior.candidate===ids.priorCommit && prior.ciRun===ids.priorRun &&
      prior.protectedStateUnchanged===true && prior.staffLoginPageVerified===true && prior.staffAnonymousDownloadDenied===true &&
      priorIsAncestor===true && same(prior.servicesAfter,baseline.services) &&
      /^[a-f0-9]{64}$/.test(baseline.protectedHashes?.['staff-oauth.pending.json']||'') &&
      baseline.protectedHashes['gateway/staff-oauth.json']===baseline.protectedHashes['staff-oauth.pending.json'],'STAFF_RECOVERY_RECEIPT_MISMATCH');
  } else if(ci.retainedGatewayApproval===staffApproval) {
    requireValue(ci.retainedGatewayActivationRequested===true && ids.priorRun==='11332' &&
      ids.priorCommit==='1a59d5bad7be9458a216a1f27c67bc0a353c80a0' && prior?.schema===1 &&
      prior.phase==='verified' && prior.candidate===ids.priorCommit && prior.ciRun===ids.priorRun &&
      prior.protectedStateUnchanged===true && priorIsAncestor===true && same(prior.servicesAfter,baseline.services) &&
      prior.attendedArtifact?.run==='11330' && baseline.protectedHashes?.['gateway/ABiT.Remote.Client.exe']===prior.attendedArtifact.sha256 &&
      /^[a-f0-9]{64}$/.test(baseline.protectedHashes?.['staff-oauth.pending.json']||'') &&
      !baseline.protectedHashes?.['gateway/staff-oauth.json'],'STAFF_RELEASE_RECEIPT_MISMATCH');
  } else if(ci.retainedGatewayApproval===attendedMonitorApproval) {
    requireValue(ci.retainedGatewayActivationRequested===true && ids.priorRun==='11328' && ids.priorCommit==='cbbddb2770543cbf988c3cb796b01af28d9ed247' && priorIsAncestor===true &&
      ci.attendedArtifact?.run==='11330' && ci.attendedArtifact.sha256==='f7e69faaa67cb9683bcaea9cb3fd082b8fa8ba4e91fe229c49568fc5ebde02c4' && ci.attendedArtifact.bytes===71650197,
      'RUNNING_ATTENDED_MONITOR_SCOPE_MISMATCH');
    validateAttendedReconciliation(prior,priorReconciliation,baseline);
  } else if(isAttendedApproval(ci.retainedGatewayApproval)) {
    requireValue(ci.retainedGatewayActivationRequested===true && ids.priorRun===attendedReleaseProfile(ci.retainedGatewayApproval).priorRun &&
      ids.priorCommit===attendedReleaseProfile(ci.retainedGatewayApproval).priorCommit &&
      prior?.schema===1 && prior.phase==='verified' && prior.candidate===ids.priorCommit &&
      prior.ciRun===ids.priorRun && prior.protectedStateUnchanged===true &&
      priorIsAncestor===true && same(prior.servicesAfter,baseline.services) &&
      ci.attendedArtifact?.run===attendedReleaseProfile(ci.retainedGatewayApproval).artifactRun && /^[a-f0-9]{64}$/.test(ci.attendedArtifact?.sha256||''),
      'RUNNING_ATTENDED_RELEASE_RECEIPT_MISMATCH');
  } else requireValue(prior?.schema === 1 && prior.phase === 'activated' && prior.sourceCommit === ids.priorCommit &&
    prior.runId === ids.priorRun && prior.provider === CURRENT_AD_CI_PROVIDER && prior.configurationChangeVerified === true &&
    priorIsAncestor === true && same(prior.servicesAfter,baseline.services),'RUNNING_RELEASE_RECEIPT_MISMATCH');
  requireValue(/^[a-f0-9]{64}$/.test(priorInstallerHash) && /^[a-f0-9]{64}$/.test(candidateInstallerHash) &&
    (nativeRecovery || shellMaintenance || isAttendedApproval(ci.retainedGatewayApproval) || ci.retainedGatewayApproval===staffApproval || ci.retainedGatewayApproval===staffRecoveryApproval || ci.retainedGatewayApproval===staffUnifiedApproval || ci.retainedGatewayApproval===staffPasswordApproval || ci.retainedGatewayApproval===staffTransportApproval || ci.retainedGatewayApproval===staffRedirectApproval || ci.retainedGatewayApproval===singleLoginApproval || ci.retainedGatewayApproval===approvedProfileApproval ? candidateInstallerHash === priorInstallerHash : candidateInstallerHash !== priorInstallerHash) && priorInstallerHash === publicInstallerHash,'PUBLIC_INSTALLER_BASELINE_MISMATCH');
  return {
    status:'read_only_release_preflight_passed', candidate:ids.candidate, ciRun:ids.ciRun,
    rollbackSource:ids.priorCommit, priorActivationRun:ids.priorRun,
    provider:CURRENT_AD_CI_PROVIDER, liveInstallerMatchesPrior:true,
    activationPermitted:false, activationAttempted:false,
    remaining:['review_gateway_only_rollout_and_exact_source_rollback','verify_consistent_backup_and_restore','review_release_scope_and_acceptance']
  };
}

// A failed transport postcheck is never rewritten into success. Reconcile the exact
// original attempt against a separately successful no-activation CI snapshot.
export function validateAttendedReconciliation(prior,evidence,current) {
  const code='ATTENDED_PRIOR_RECONCILIATION_MISMATCH';
  const {original,verified}=evidence||{};
  const commit='cbbddb2770543cbf988c3cb796b01af28d9ed247';
  requireValue(prior?.schema===1 && prior.phase==='activation_outcome_unverified' && prior.failureCode==='PUBLIC_HTTPS_TRANSPORT_FAILED' &&
    prior.activationAttempted===true && prior.candidate===commit && prior.ciRun==='11328' &&
    original?.phase==='verified' && original.runId==='11328' && original.commit===commit && original.pipelineFailureCode==='PUBLIC_HTTPS_TRANSPORT_FAILED' &&
    original.testExitCode===0 && original.testSummary?.fail===0 && original.retainedGatewayActivationRequested===true &&
    verified?.phase==='verified' && verified.runId==='11331' && verified.commit===commit && verified.sourceBefore===commit &&
    verified.remoteHeadVerified===commit && verified.verifyCurrentAdRequested===true && verified.retainedGatewayActivationRequested===false &&
    verified.deployBrandingRequested===false && verified.activateAdRequested===false && verified.testExitCode===0 && verified.testSummary?.pass>0 && verified.testSummary?.fail===0 &&
    prior.attendedArtifact?.run==='11327' && prior.attendedArtifact.sha256==='922447990d4193c005ab7f96c1214a59dc4c81b0689ea7ea3fdb61322be0f4fa',code);
  const staged=prior.attendedArtifact.staged,old=original.baseline,after=verified.baseline;
  requireValue(old && after && staged && Object.keys(staged).sort().join(',')==='gateway/ABiT.Remote.Client.exe,gateway/attended-release.json' &&
    staged['gateway/ABiT.Remote.Client.exe']===prior.attendedArtifact.sha256 &&
    same(after.protectedHashes,Object.fromEntries(Object.entries({...old.protectedHashes,...staged}).sort(([a],[b])=>a<b?-1:a>b?1:0))) &&
    same(stableBaseline(after),stableBaseline({...old,protectedHashes:after.protectedHashes})) &&
    after.services['abit-remote-gateway.service'].MainPID!==old.services['abit-remote-gateway.service'].MainPID &&
    same({...after.services['abit-remote-gateway.service'],MainPID:old.services['abit-remote-gateway.service'].MainPID},old.services['abit-remote-gateway.service']) &&
    same({...current,commit},after),code);
}
function readPinnedReceipt(name,expected) {
  const filename=path.join(g.runtime,name);
  requireValue(g.hashFile(filename,{privateFile:true})===expected,'ATTENDED_PRIOR_RECEIPT_HASH_MISMATCH');
  return readReceipt(name);
}

function readReceipt(name) {
  const filename=path.join(g.runtime,name);
  g.noLinks(filename);
  g.regularFile(filename,{privateFile:true});
  return JSON.parse(fs.readFileSync(filename,'utf8'));
}
function git(args) {
  const result=spawnSync('git',args,{cwd:g.repository,timeout:10000,encoding:null,maxBuffer:1024*1024});
  requireValue(!result.error && result.status === 0,'GIT_RELEASE_READ_FAILED');
  return result.stdout;
}
// One explicitly approved historical uncertainty; all other unfinished jobs still block.
// Exact, one-release gateway-only recovery. Requires the separately approved
// preservation of the two expired unknown job receipts; no replay or mutation.
const nativeRecoveryApproval='chat-20261223-native-read-recovery-preserve-expired-jobs';
const nativePriorCommit='c93b94449642ab89d8c87a62bd9d57d39f23509e';
const nativeBaselineCommit='3e385ff49efc91a220e33ad1936145f6aef57424';
export function validateNativeRecoveryPrior({ids,ci,baseline,prior,priorIsAncestor,nativeRecovery}) {
  const code='NATIVE_RECOVERY_PRIOR_RECEIPT_MISMATCH';
  const {maintenance,verified}=nativeRecovery||{};
  requireValue(ci.retainedGatewayActivationRequested===true &&
    ci.retainedGatewayApproval===nativeRecoveryApproval &&
    ids.priorRun==='11363' && ids.priorCommit===nativePriorCommit &&
    priorIsAncestor===true &&
    prior?.phase==='verified' && prior.runId==='11363' && prior.commit===nativePriorCommit &&
    prior.testExitCode===0 && prior.testSummary?.fail===0 &&
    prior.dev02RdpTrustActivation?.phase==='verified' &&
    prior.dev02RdpTrustActivation.candidate===nativePriorCommit &&
    prior.dev02RdpTrustActivation.servicesRestored===true &&
    prior.dev02RdpTrustActivation.unrelatedServicesUnchanged===true &&
    maintenance?.phase==='verified' && maintenance.runId==='11363' &&
    maintenance.candidate===nativePriorCommit &&
    verified?.phase==='verified' && verified.runId==='11372' &&
    verified.commit===nativeBaselineCommit && verified.sourceBefore===nativeBaselineCommit &&
    verified.verifyCurrentAdRequested===true && verified.retainedGatewayActivationRequested===false &&
    verified.testExitCode===0 && verified.testSummary?.pass>0 && verified.testSummary?.fail===0 &&
    same(Object.keys(maintenance.after||{}).sort(),Object.keys(baseline.services||{}).sort()) &&
    Object.keys(baseline.services).every(u=>['Id','MainPID','ActiveState','SubState'].every(k=>baseline.services[u][k]===maintenance.after[u][k])),
    code);
  // Every protected/runtime/service field must remain identical to the newer
  // independent verified production baseline. Only source commit/test set may differ.
  const comparable=({commit,testFiles,...rest})=>rest;
  requireValue(same(comparable(baseline),comparable(verified.baseline)),code);
}
export function validateNativeRecoveryJobs(rows,approval,now=Date.now()) {
  requireValue(approval===nativeRecoveryApproval,'EXACT_NATIVE_RECOVERY_APPROVAL_REQUIRED');
  const expected=[
    ['10b3dcbc-5dbe-40a2-a1a7-ec2cb0eec656','file_write',1797541671546,'79ac6784f4fac3b69293a65388fccdc88342c74acae297bf23f2af06e59f23cc'],
    ['b44a9fec-2533-45bc-9c68-7b6b67e9ff21','shell',1798036741264,'781c73f126a16f284ed33ce42eacf246ced3c52cc52c53e58f3c1d379b9bbd26']
  ];
  const unfinished=rows.filter(row=>!terminalJobStates.has(row.state));
  requireValue(unfinished.length===expected.length,'UNFINISHED_REMOTE_JOBS');
  return expected.map(([id,kind,expiry,digest])=>{
    const row=unfinished.find(r=>r.id===id);
    requireValue(row?.kind===kind && row.state==='outcome_unknown' && row.finished_at===null &&
      row.expires_at===expiry && expiry<now && sha256(JSON.stringify(row))===digest,'UNFINISHED_REMOTE_JOBS');
    return {jobId:id,state:row.state,rowSHA256:digest};
  });
}
const shellFixApproval='chat-20261221-linux-bash-fix-verified-job-close';
const attendedApproval='chat-20261221-attended-audited-hold';
const attendedUpdateApproval='chat-20261221-attended-retry-update';
const attendedNetworkApproval='chat-20261221-attended-network-retry';
const layoutApproval='chat-20261222-window-layout';
const desktopApproval='chat-20261222-desktop-connect';
const attendedMonitorApproval='chat-20261221-attended-monitor-update';
const staffApproval='chat-20261222-erp-staff-attended-live';
const staffRecoveryApproval='chat-20261222-mcp-staff-login-recovery';
const approvedProfileApproval='chat-20261222-mcp-13-approved-profile';
const singleLoginApproval='chat-20261222-mcp-13-single-login';
const staffRedirectApproval='chat-20261222-mcp-13-staff-redirect';
const staffTransportApproval='chat-20261222-mcp-13-staff-transport';
const staffPasswordApproval='chat-20261222-mcp-13-staff-password';
const staffUnifiedApproval='chat-20261222-mcp-unified-staff-login';
const isAttendedApproval=approval=>[attendedApproval,attendedUpdateApproval,attendedNetworkApproval,layoutApproval,desktopApproval,attendedMonitorApproval].includes(approval);
const attendedReleaseProfile=approval=>({
 [attendedApproval]:{priorRun:'11319',priorCommit:'30e845592f6cf01432579119cc13b3159a564bd3',artifactRun:'11323',artifactCommit:'7067b2b3a77de99af42828edc6f691bb74b62c6d'},
 [attendedUpdateApproval]:{priorRun:'11324',priorCommit:'a32b1e244e83c3083056333597f8ea2ccba4a064',artifactRun:'11325',artifactCommit:'9e2446023b4f474e33d2e2c0f517305c54b2fc16',oldRun:'11323',oldHash:'0816c8bebef41d0bdf755fdfb69bf58512bfb2059bad1f5a3aeaef72b9991fd3'},
 [layoutApproval]:{priorRun:'11349',priorCommit:'73c518fbb999b8350fd63b014456b22252e36ff2',artifactRun:'11350',artifactCommit:'a9f9492f7dcdea2045a4e44fcc298d5230da0402',oldRun:'11348',oldHash:'35233b85def4e0413ce86e5d4c8cc3073c822a011abedd33073817343f52f124'},
 [desktopApproval]:{priorRun:'11347',priorCommit:'d1369e56a47271ab6518cb1076e9e3ace845af12',artifactRun:'11348',artifactCommit:'e1658e6a35056b6a55e280d0db77061f0c238a41',oldRun:'11330',oldHash:'f7e69faaa67cb9683bcaea9cb3fd082b8fa8ba4e91fe229c49568fc5ebde02c4'},
 [attendedMonitorApproval]:{priorRun:'11328',priorCommit:'cbbddb2770543cbf988c3cb796b01af28d9ed247',artifactRun:'11330',artifactCommit:'b3b6c340552f0ea9251733922a586dd7d127d16b',oldRun:'11327',oldHash:'922447990d4193c005ab7f96c1214a59dc4c81b0689ea7ea3fdb61322be0f4fa'},
 [attendedNetworkApproval]:{priorRun:'11326',priorCommit:'94f96f6427b0fd94a74b0aaf71b9fb0b7f66ba12',artifactRun:'11327',artifactCommit:'a1a9a2f7d7599550ea30e8c4024f0f12754d486c',oldRun:'11325',oldHash:'a5903b4ee9ff0a4deea3585466edf604f3fc8470210af74f5b808ecd93851782'}
})[approval];
const retainedUnknownApproval='chat-20261221-retain-10b3dcbc-linux-release';
const terminalJobStates=new Set(['completed','failed','timed_out','cancelled','rejected','expired']);
export function validateRetainedUnknownJobs(rows,approval,now=Date.now()) {
  const unfinished=rows.filter(row=>!terminalJobStates.has(row.state));
  if (!unfinished.length) return null;
  requireValue([retainedUnknownApproval,attendedApproval,attendedUpdateApproval,attendedNetworkApproval,layoutApproval,desktopApproval,attendedMonitorApproval,staffApproval,staffRecoveryApproval,staffUnifiedApproval,staffPasswordApproval,staffTransportApproval,staffRedirectApproval,singleLoginApproval,approvedProfileApproval].includes(approval) && unfinished.length===1,'UNFINISHED_REMOTE_JOBS');
  const row=unfinished[0];
  requireValue(row.id==='10b3dcbc-5dbe-40a2-a1a7-ec2cb0eec656' &&
    row.kind==='file_write' && row.state==='outcome_unknown' &&
    row.request_id==='intermarket-gl-sid-20261218-bundle-001-v1' &&
    row.request_hash==='6ff826dd45ee5255e5446935e39dbec4050994949e2e5b3a7c03b12431177756' &&
    row.expires_at===1797541671546 && row.expires_at<now && row.finished_at===null,
    'UNFINISHED_REMOTE_JOBS');
  return {jobId:row.id,state:row.state,rowSHA256:sha256(JSON.stringify(row))};
}
export function validateShellFixUnfinished(rows,approval,now=Date.now()){
  requireValue(approval===shellFixApproval,'EXACT_LINUX_SHELL_APPROVAL_REQUIRED');
  const unfinished=rows.filter(row=>!terminalJobStates.has(row.state));
  const linux=unfinished.find(row=>row.id==='7da1f93b-35ef-4344-8b6c-ffcdacea501a');
  requireValue(unfinished.length===2 && linux?.kind==='shell' && linux.state==='outcome_unknown' &&
    linux.request_id==='linux-ad-grant-11317-hostname-verify' && linux.request_hash==='4b5d55459a06de64630f929cc2c1c661cc1fcd3dd2cac6b5b02dc65c3a75bf36' &&
    linux.finished_at===null && linux.expires_at<=now &&
    sha256(JSON.stringify(linux))==='627b7a2cc28b1d41adb8bf12bff9528d1f6831f9a10b21edaf13140dad721754','UNFINISHED_REMOTE_JOBS');
  const older=validateRetainedUnknownJobs(unfinished.filter(row=>row!==linux),retainedUnknownApproval,now);
  requireValue(older?.rowSHA256==='41fbd0ef28098c4e3ecab7354ecdc42563818cd6c022f355cc9705a46bcaf2db','UNFINISHED_REMOTE_JOBS');
  return [older,{jobId:linux.id,state:linux.state,rowSHA256:sha256(JSON.stringify(linux))}];
}
function inspectUnfinishedJobs(ci) {
  if (ci.retainedGatewayActivationRequested!==true || ![retainedUnknownApproval,shellFixApproval,attendedApproval,attendedUpdateApproval,attendedNetworkApproval,layoutApproval,desktopApproval,attendedMonitorApproval,staffApproval,staffRecoveryApproval,staffUnifiedApproval,staffPasswordApproval,staffTransportApproval,staffRedirectApproval,singleLoginApproval,approvedProfileApproval,nativeRecoveryApproval].includes(ci.retainedGatewayApproval)) {
    g.assertNoUnfinishedJobs(); return null;
  }
  const filename=path.join(g.runtime,'gateway/jobs.sqlite');
  g.noLinks(filename);g.regularFile(filename,{privateFile:true});
  const db=new DatabaseSync(filename,{readOnly:true});
  try {
    db.exec('PRAGMA query_only=ON');
    const rows=db.prepare("SELECT * FROM remote_jobs WHERE state NOT IN ('completed','failed','timed_out','cancelled','rejected','expired') ORDER BY id").all();
    return ci.retainedGatewayApproval===nativeRecoveryApproval ? validateNativeRecoveryJobs(rows,ci.retainedGatewayApproval) : ci.retainedGatewayApproval===shellFixApproval ? validateShellFixUnfinished(rows,ci.retainedGatewayApproval) : validateRetainedUnknownJobs(rows,ci.retainedGatewayApproval);
  } finally {db.close();}
}
// Public verification is read-only. Retry temporary transport failures, never service actions.
export function decodePublicCurl(output,maximumBytes) {
  requireValue(Buffer.isBuffer(output) && output.length>=4 && output.length<=maximumBytes+4,'PUBLIC_RESPONSE_TOO_LARGE');
  const trailer=output.subarray(-4).toString('ascii');
  requireValue(/^\n[1-5][0-9]{2}$/.test(trailer),'PUBLIC_RESPONSE_INVALID');
  return {status:Number(trailer.slice(1)),bytes:output.subarray(0,-4)};
}
async function fetchRetainedPublic(relative,maximumBytes=1048576) {
  requireValue(['/health','/install/windows.ps1','/install/linux.sh','/connect','/attended/download','/login','/staff/login','/staff/attended/download'].includes(relative),'PUBLIC_PATH_NOT_APPROVED');
  for(let attempt=0;attempt<3;attempt++){
    const result=spawnSync('/usr/bin/curl',['--disable','--proto','=https','--connect-timeout','4','--max-time','7',
      '--max-filesize',String(maximumBytes),'--silent','--show-error','--output','-','--write-out','\n%{http_code}',g.publicOrigin+relative],
      {cwd:g.repository,timeout:9000,encoding:null,maxBuffer:maximumBytes+1024});
    if(!result.error && result.status===0) return decodePublicCurl(result.stdout,maximumBytes);
    if(attempt<2)await delay(500);
  }
  fail('PUBLIC_HTTPS_TRANSPORT_FAILED');
}
async function retainedHealth(){
  const response=await fetchRetainedPublic('/health',65536);
  requireValue(response.status===200,'PUBLIC_HEALTH_HTTP_FAILED');
  let body;try{body=JSON.parse(response.bytes.toString('utf8'));}catch{fail('PUBLIC_HEALTH_INVALID');}
  requireValue(body.status==='ok'&&body.service==='abit-remote','PUBLIC_HEALTH_INVALID');
  return {status:body.status,service:body.service,version:body.version};
}
export async function inspectRetainedAdRelease(ids) {
  assertIdentifiers(ids);
  const baseline=captureCurrentAdCIBaseline(ids.candidate);
  const stem=ids.ciRun+'-'+ids.candidate.slice(0,12);
  const ci=readReceipt('ar-ci-'+stem+'.json');
  const shellFix=ci.retainedGatewayApproval===shellFixApproval;
  const nativeMode=ci.retainedGatewayApproval===nativeRecoveryApproval;
  const prior=nativeMode?readPinnedReceipt('ar-ci-11363-c93b94449642.json','272fd8303c782248687ecb19b19d59ffbfacd37b64e0a5ebb89ab3918326aa6b'):readReceipt(((isAttendedApproval(ci.retainedGatewayApproval)||ci.retainedGatewayApproval===staffApproval||ci.retainedGatewayApproval===staffRecoveryApproval||ci.retainedGatewayApproval===staffUnifiedApproval||ci.retainedGatewayApproval===staffPasswordApproval||ci.retainedGatewayApproval===staffTransportApproval||ci.retainedGatewayApproval===staffRedirectApproval||ci.retainedGatewayApproval===singleLoginApproval||ci.retainedGatewayApproval===approvedProfileApproval)?'ar-retained-gateway-activation-':shellFix?'ar-ci-':'ar-ad-activation-')+ids.priorRun+'-'+ids.priorCommit.slice(0,12)+'.json');
  const priorReconciliation=ci.retainedGatewayApproval===attendedMonitorApproval?{
    original:readPinnedReceipt('ar-ci-11328-cbbddb277054.json','a91bc970f07eb53a8a90501ec4b93dce1158125f66108e515ea0c98a5be84511'),
    verified:readPinnedReceipt('ar-ci-11331-cbbddb277054.json','b71740b20cc8d50314406c8261458ece9753864e919c0b6a3421fe8dad540d01')
  }:null;
  if(priorReconciliation){
    readPinnedReceipt('ar-retained-gateway-activation-11328-cbbddb277054.json','a59f29b864513106e99ab3eea4a839596cbf3876a4712fd82cf492e0b3995310');
    for(const r of Object.values(priorReconciliation))requireValue(g.hashFile(path.join(g.runtime,'ar-ci-'+r.runId+'-'+r.commit.slice(0,12)+'.tap'),{privateFile:true})===r.tapSHA256,'ATTENDED_PRIOR_TAP_MISMATCH');
  }
  const nativeRecovery=nativeMode?{
    maintenance:readPinnedReceipt('ar-dev02-rdp-trust-11363.json','e39b8c05e4d65c45d06c2dd1b69008073216331e08537076a9a9a4fc8618f9b2'),
    verified:readPinnedReceipt('ar-ci-11372-3e385ff49efc.json','1a05423562b724a0a24c86a9a2e67649bd43617e606caa31a296064e9f5d2e10')
  }:null;
  if(nativeMode){
    const tested='d3da17ee0b4098077e0ac96dc427df0e32c8f744';
    git(['merge-base','--is-ancestor',tested,ids.candidate]);
    const allowed=new Set(['scripts/abit-remote-retained-ad-inspect.mjs','tests/abit-remote-retained-ad-inspect.test.mjs','azure-pipelines-abit-remote.yml']);
    const changes=git(['diff','--name-only',tested,ids.candidate]).toString('utf8').trim().split('\n');
    requireValue(changes.length===allowed.size&&changes.every(p=>allowed.has(p)),'NATIVE_RECOVERY_SCOPE_MISMATCH');
  }
  const shellMaintenance=shellFix?readReceipt('ar-linux-access-service-'+ids.priorRun+'.json'):null;
  if(isAttendedApproval(ci.retainedGatewayApproval)){
    const allowed=new Set(['ABIT_REMOTE_ATTENDED_CLIENT.md','azure-pipelines-abit-attended-client.yml','azure-pipelines-abit-remote.yml','scripts/abit-remote-activate.mjs','scripts/abit-remote-retained-ad-inspect.mjs','src/AbitRemoteClient.cs','src/AbitRemoteClient.csproj','src/AbitRemoteClient.manifest','src/AbitRemoteRetry.cs','tests/AbitRemoteRetryTests.cs','tests/AbitRemoteRetryTests.csproj','src/abit-attended-operator.html','src/abit-attended-operator.js','src/abit-attended-support.mjs','src/abit-remote-platform.mjs','src/abit-remote-ui.html','src/abit-remote-ui.js','tests/abit-attended-support.test.mjs','tests/abit-remote-platform.test.mjs','tests/abit-remote-retained-ad-inspect.test.mjs']);
    const changes=git(['diff','--name-only',ids.priorCommit,ids.candidate]).toString('utf8').trim().split('\n');
    requireValue(changes.length>0&&changes.every(p=>allowed.has(p)),'ATTENDED_RELEASE_SCOPE_MISMATCH');
    requireValue(git(['diff','--name-only',attendedReleaseProfile(ci.retainedGatewayApproval).artifactCommit,ids.candidate,'--','src/AbitRemoteClient.cs','src/AbitRemoteClient.csproj','src/AbitRemoteClient.manifest','src/AbitRemoteRetry.cs']).length===0,'ARTIFACT_SOURCE_MISMATCH');
  }
  if(ci.retainedGatewayApproval===layoutApproval){
    const receipt=readPinnedReceipt('ar-retained-gateway-activation-11349-73c518fbb999.json','40ad5afa361abd31ec71f695954117ac58dd7bf07f8002c52f8629505d072f01');
    const priorCI=readPinnedReceipt('ar-ci-11349-73c518fbb999.json','8c2699cb8c470bbdec4b7c41ab3290916c3674e81aff959513c6dfecdcd19c74');
    const expected={...priorCI.baseline.protectedHashes,...receipt.attendedArtifact.staged};
    requireValue(receipt.staffLoginPageVerified===true&&receipt.staffAnonymousDownloadDenied===true&&same(expected,baseline.protectedHashes),'LAYOUT_BASELINE_CHANGED');
  }
  if(ci.retainedGatewayApproval===desktopApproval){
    const receipt=readPinnedReceipt('ar-retained-gateway-activation-11347-d1369e56a472.json','b81a5a02cbcda70d3d813c724481140a8870976618684aa6151e2120d9c19acc');
    const priorCI=readPinnedReceipt('ar-ci-11347-d1369e56a472.json','da3b88f52074c0a1e37893251f255fd2453e75cb500b263b8b7f9997663128c8');
    requireValue(receipt.staffLoginPageVerified===true&&receipt.staffAnonymousDownloadDenied===true&&same(priorCI.baseline.protectedHashes,baseline.protectedHashes),'DESKTOP_BASELINE_CHANGED');
  }
  if(ci.retainedGatewayApproval===approvedProfileApproval){
    const allowed=new Set(['src/abit-erp-staff-auth.mjs','tests/abit-erp-staff-auth.test.mjs','scripts/abit-remote-retained-ad-inspect.mjs','tests/abit-remote-retained-ad-inspect.test.mjs']);
    const changes=git(['diff','--name-only',ids.priorCommit,ids.candidate]).toString('utf8').trim().split('\n');
    requireValue(changes.length>0&&changes.every(p=>allowed.has(p)),'APPROVED_PROFILE_SCOPE_MISMATCH');
    requireValue(g.hashFile(path.join(g.runtime,'ar-retained-gateway-activation-11346-a0713703df91.json'),{privateFile:true})==='f17514f7fa55d6307bfbbb6c5116c1a0df9c4a5365e6f17bfddae828d3e55800','APPROVED_PROFILE_PRIOR_RECEIPT_HASH_MISMATCH');
    const priorCI=readPinnedReceipt('ar-ci-11346-a0713703df91.json','d3e2d8e04bd6bdd62998cc8c173829e9f78e4620d453f342ca5ebf58ca034e90');
    requireValue(same(priorCI.baseline.protectedHashes,baseline.protectedHashes),'APPROVED_PROFILE_CONFIG_CHANGED');
  }
  if(ci.retainedGatewayApproval===singleLoginApproval){
    const allowed=new Set(['src/abit-remote-auth.mjs','tests/abit-remote-platform.test.mjs','scripts/abit-remote-retained-ad-inspect.mjs','tests/abit-remote-retained-ad-inspect.test.mjs']);
    const changes=git(['diff','--name-only',ids.priorCommit,ids.candidate]).toString('utf8').trim().split('\n');
    requireValue(changes.length>0&&changes.every(p=>allowed.has(p)),'SINGLE_LOGIN_SCOPE_MISMATCH');
    requireValue(g.hashFile(path.join(g.runtime,'ar-retained-gateway-activation-11345-dd18fa1e3e48.json'),{privateFile:true})==='ddb98aab7f99525bc497fa17000836b39ca60aef090c431167fe341b6531ef3f','SINGLE_LOGIN_PRIOR_RECEIPT_HASH_MISMATCH');
    const priorCI=readPinnedReceipt('ar-ci-11345-dd18fa1e3e48.json','31c6844d761affe2d7cf306ee694ed290417c77c756fcedf95e9a7549e9a6a3f');
    requireValue(same(priorCI.baseline.protectedHashes,baseline.protectedHashes),'SINGLE_LOGIN_CONFIG_CHANGED');
  }
  if(ci.retainedGatewayApproval===staffRedirectApproval){
    const allowed=new Set(['src/abit-remote-auth.mjs','tests/abit-remote-platform.test.mjs','src/abit-erp-staff-auth.mjs','tests/abit-erp-staff-auth.test.mjs','scripts/abit-remote-retained-ad-inspect.mjs','tests/abit-remote-retained-ad-inspect.test.mjs']);
    const changes=git(['diff','--name-only',ids.priorCommit,ids.candidate]).toString('utf8').trim().split('\n');
    requireValue(changes.length>0&&changes.every(p=>allowed.has(p)),'STAFF_REDIRECT_SCOPE_MISMATCH');
    requireValue(g.hashFile(path.join(g.runtime,'ar-retained-gateway-activation-11344-1a4e50f1a0c3.json'),{privateFile:true})==='a0687524da2d231f252eed2315cb7d9c13261cc6239f1aa95bc72cf6d84e5b7b','STAFF_REDIRECT_PRIOR_RECEIPT_HASH_MISMATCH');
    const priorCI=readPinnedReceipt('ar-ci-11344-1a4e50f1a0c3.json','74e423f75ad8e4cb03b071bc20843b81a88f7bc7b0deb74385dd7c5b52a31d0f');
    requireValue(same(priorCI.baseline.protectedHashes,baseline.protectedHashes),'STAFF_REDIRECT_CONFIG_CHANGED');
  }
  if(ci.retainedGatewayApproval===staffTransportApproval){
    const allowed=new Set(['src/abit-erp-staff-auth.mjs','tests/abit-erp-staff-auth.test.mjs','scripts/abit-remote-retained-ad-inspect.mjs','tests/abit-remote-retained-ad-inspect.test.mjs']);
    const changes=git(['diff','--name-only',ids.priorCommit,ids.candidate]).toString('utf8').trim().split('\n');
    requireValue(changes.length>0&&changes.every(p=>allowed.has(p)),'STAFF_TRANSPORT_SCOPE_MISMATCH');
    requireValue(g.hashFile(path.join(g.runtime,'ar-retained-gateway-activation-11343-1046087cddc9.json'),{privateFile:true})==='f19931b5f376d9b77bbb7ca5027815cfee67520febb29089ce8e3708b2e8fe92','STAFF_TRANSPORT_PRIOR_RECEIPT_HASH_MISMATCH');
    const priorCI=readPinnedReceipt('ar-ci-11343-1046087cddc9.json','703bd0786c0df545f575473561644ee5b1490c7beec47a9f80a5cbcd88d2bf25');
    requireValue(same(priorCI.baseline.protectedHashes,baseline.protectedHashes),'STAFF_TRANSPORT_CONFIG_CHANGED');
  }
  if(ci.retainedGatewayApproval===staffPasswordApproval){
    const allowed=new Set(['src/abit-remote-auth.mjs','src/abit-erp-staff-auth.mjs','src/abit-remote-platform.mjs','tests/abit-erp-staff-auth.test.mjs','tests/abit-remote-platform.test.mjs','scripts/abit-remote-retained-ad-inspect.mjs','tests/abit-remote-retained-ad-inspect.test.mjs']);
    const changes=git(['diff','--name-only',ids.priorCommit,ids.candidate]).toString('utf8').trim().split('\n');
    requireValue(changes.length>0&&changes.every(p=>allowed.has(p)),'STAFF_PASSWORD_SCOPE_MISMATCH');
    requireValue(g.hashFile(path.join(g.runtime,'ar-retained-gateway-activation-11342-ac2eaa82cc89.json'),{privateFile:true})==='8d15b1d0e9f90d3d7e974e11d3602d59cb253002dea54a8a7746f87833390627','STAFF_PASSWORD_PRIOR_RECEIPT_HASH_MISMATCH');
    const priorCI=readPinnedReceipt('ar-ci-11342-ac2eaa82cc89.json','40bad0afc0b37c695847d9f5707898550c91e55da4833b60f74e373db741d6e8');
    requireValue(same(priorCI.baseline.protectedHashes,baseline.protectedHashes),'STAFF_PASSWORD_CONFIG_CHANGED');
  }
  if(ci.retainedGatewayApproval===staffUnifiedApproval){
    const allowed=new Set(['src/abit-remote-auth.mjs','src/abit-erp-staff-auth.mjs','src/abit-remote-platform.mjs','tests/abit-erp-staff-auth.test.mjs','tests/abit-remote-platform.test.mjs','scripts/abit-remote-retained-ad-inspect.mjs','tests/abit-remote-retained-ad-inspect.test.mjs']);
    const changes=git(['diff','--name-only',ids.priorCommit,ids.candidate]).toString('utf8').trim().split('\n');
    requireValue(changes.length>0&&changes.every(p=>allowed.has(p)),'STAFF_UNIFIED_SCOPE_MISMATCH');
    requireValue(g.hashFile(path.join(g.runtime,'ar-retained-gateway-activation-11341-4f20db7fb6b2.json'),{privateFile:true})==='6277435d7a2ebc30e19afdc4440f194595d27b595028b274312b3e4a7d1f316e','STAFF_UNIFIED_PRIOR_RECEIPT_HASH_MISMATCH');
    const priorCI=readPinnedReceipt('ar-ci-11341-4f20db7fb6b2.json','1aef798825dcd8bd49845b6781546e511c78a5f88cdde2aecbe447074e9b4c82');
    requireValue(same(priorCI.baseline.protectedHashes,baseline.protectedHashes),'STAFF_UNIFIED_CONFIG_CHANGED');
  }
  if(ci.retainedGatewayApproval===staffRecoveryApproval){
    const allowed=new Set(['src/abit-erp-staff-auth.mjs','src/abit-remote-platform.mjs','tests/abit-erp-staff-auth.test.mjs','scripts/abit-remote-retained-ad-inspect.mjs','tests/abit-remote-retained-ad-inspect.test.mjs']);
    const changes=git(['diff','--name-only',ids.priorCommit,ids.candidate]).toString('utf8').trim().split('\n');
    requireValue(changes.length>0&&changes.every(p=>allowed.has(p)),'STAFF_RECOVERY_SCOPE_MISMATCH');
    requireValue(g.hashFile(path.join(g.runtime,'ar-retained-gateway-activation-11340-4b00f81b9863.json'),{privateFile:true})==='975265aa67c66151d2ee40a8c94141f8106d6903af9b5a94a402b1b963e7209a','STAFF_RECOVERY_PRIOR_RECEIPT_HASH_MISMATCH');
    const priorCI=readPinnedReceipt('ar-ci-11340-4b00f81b9863.json','f74b2c751f643af055da95c355fea488c467fbe5a4bbb143cdb3fbb8ca5da5c9');
    const expected={...priorCI.baseline.protectedHashes,'gateway/staff-oauth.json':priorCI.baseline.protectedHashes['staff-oauth.pending.json']};
    requireValue(same(Object.fromEntries(Object.entries(expected).sort(([a],[b])=>a<b?-1:a>b?1:0)),baseline.protectedHashes),'STAFF_RECOVERY_CONFIG_CHANGED');
  }
  if(ci.retainedGatewayApproval===staffApproval){
    const allowed=new Set(['src/abit-erp-staff-auth.mjs','src/abit-staff-eligibility.mjs','src/abit-remote-platform.mjs','src/abit-remote-auth.mjs','src/abit-attended-operator.js','src/abit-attended-support.mjs','tests/abit-erp-staff-auth.test.mjs','tests/abit-staff-eligibility.test.mjs','scripts/abit-remote-activate.mjs','scripts/abit-remote-retained-ad-inspect.mjs','tests/abit-remote-retained-ad-inspect.test.mjs']);
    const changes=git(['diff','--name-only',ids.priorCommit,ids.candidate]).toString('utf8').trim().split('\n');
    requireValue(changes.length>0&&changes.every(p=>allowed.has(p)),'STAFF_RELEASE_SCOPE_MISMATCH');
    requireValue(g.hashFile(path.join(g.runtime,'ar-retained-gateway-activation-11332-1a59d5bad7be.json'),{privateFile:true})==='d5c3642da0877ffa0d8d20a1da6e55f04484b0aab938b2c05bdfcb32b38c7deb','STAFF_PRIOR_RECEIPT_HASH_MISMATCH');
  }
  if(shellFix){
    const allowed=new Set(['src/abit-mesh-client.mjs','src/abit-remote-service.mjs','tests/abit-mesh-client.test.mjs','tests/abit-remote-service.test.mjs','scripts/abit-remote-retained-ad-inspect.mjs','tests/abit-remote-retained-ad-inspect.test.mjs']);
    const changes=git(['diff','--name-only',ids.priorCommit,ids.candidate]).toString('utf8').trim().split('\n');
    requireValue(changes.length===allowed.size && changes.every(p=>allowed.has(p)),'LINUX_SHELL_RELEASE_SCOPE_MISMATCH');
  }
  const tap=path.join(g.runtime,'ar-ci-'+stem+'.tap');
  g.noLinks(tap);
  const tapHash=g.hashFile(tap,{privateFile:true});
  git(['merge-base','--is-ancestor',ids.priorCommit,ids.candidate]);
  const retainedUnknown=inspectUnfinishedJobs(ci);
  if(ci.retainedGatewayApproval===layoutApproval||ci.retainedGatewayApproval===desktopApproval||ci.retainedGatewayApproval===staffApproval||ci.retainedGatewayApproval===staffRecoveryApproval||ci.retainedGatewayApproval===staffUnifiedApproval||ci.retainedGatewayApproval===staffPasswordApproval||ci.retainedGatewayApproval===staffTransportApproval||ci.retainedGatewayApproval===staffRedirectApproval||ci.retainedGatewayApproval===singleLoginApproval||ci.retainedGatewayApproval===approvedProfileApproval)requireValue(same(retainedUnknown,prior.preflight.retainedUnknown),'UNFINISHED_JOB_STATE_CHANGED');
  if(priorReconciliation){
    requireValue(same(retainedUnknown,prior.preflight.retainedUnknown),'UNFINISHED_JOB_STATE_CHANGED');
    const denied=await fetchRetainedPublic('/attended/download',65536);
    requireValue(denied.status===401,'ANONYMOUS_ATTENDED_DOWNLOAD_NOT_DENIED');
    const linux=await fetchRetainedPublic('/install/linux.sh',262144),connect=await fetchRetainedPublic('/connect');
    requireValue(linux.status===200&&sha256(linux.bytes)===sha256(git(['show',ids.priorCommit+':scripts/abit-connect-linux.sh']))&&connect.status===200&&connect.bytes.toString('utf8').includes('linuxInstallCommand'),'ATTENDED_PRIOR_PUBLIC_RECONCILIATION_FAILED');
  }
  const health=await retainedHealth();
  const published=await fetchRetainedPublic('/install/windows.ps1',262144);
  requireValue(published.status === 200 && published.bytes.length > 0,'PUBLIC_INSTALLER_UNAVAILABLE');
  const candidateHash=sha256(git(['show',ids.candidate+':scripts/abit-connect-windows.ps1']));
  const result=validateRetainedAdPlan({ids,ci,baseline,prior,tapHash,priorIsAncestor:true,
    publicInstallerHash:sha256(published.bytes),
    priorInstallerHash:sha256(git(['show',ids.priorCommit+':scripts/abit-connect-windows.ps1'])),
    candidateInstallerHash:candidateHash,shellMaintenance,priorReconciliation,nativeRecovery});
  requireValue(same(captureCurrentAdCIBaseline(ids.candidate),baseline),'BASELINE_CHANGED_DURING_READ');
  requireValue(same(inspectUnfinishedJobs(ci),retainedUnknown),'UNFINISHED_JOB_STATE_CHANGED');
  return {...result,health:health.status,retainedUnknown,...(priorReconciliation?{priorActivationReconciledByRun:"11331",originalActivationPhase:"activation_outcome_unverified"}:{})};
}

// Separate activation contract: read-only inspection remains the default.
export function validateGatewayApproval(ci,approval,ids) {
  requireValue(typeof approval==='string' && /^[A-Za-z0-9][A-Za-z0-9._:-]{5,127}$/.test(approval) &&
    ci?.retainedGatewayActivationRequested === true && ci.retainedGatewayApproval === approval &&
    ci.commit===ids.candidate && ci.runId===ids.ciRun && ci.retainedAdInspection?.status==='read_only_release_preflight_passed' &&
    ci.retainedAdInspection?.rollbackSource===ids.priorCommit && ci.retainedAdInspection?.priorActivationRun===ids.priorRun,
    'EXACT_RETAINED_GATEWAY_APPROVAL_REQUIRED');
}
function stableBaseline(baseline) {
  const {services,...other}=baseline;
  return { ...other, services:Object.fromEntries(Object.entries(services).filter(([name])=>name!=='abit-remote-gateway.service')) };
}
function stageStaffOAuth(ci){
  const source=path.join(g.runtime,'staff-oauth.pending.json'),target=path.join(g.runtime,'gateway/staff-oauth.json');
  g.noLinks(source);const st=g.regularFile(source,{privateFile:true});
  requireValue(st.size>0&&st.size<=16384&&st.nlink===1&&!fs.existsSync(target),'PRIVATE_STAFF_STAGE_INVALID');
  const bytes=fs.readFileSync(source),digest=sha256(bytes);
  requireValue(digest===ci.baseline.protectedHashes['staff-oauth.pending.json'],'STAFF_CONFIG_HASH_MISMATCH');
  const d=JSON.parse(bytes.toString('utf8'));
  requireValue(d.schema===1&&typeof d.clientId==='string'&&d.clientId.length>=8&&typeof d.clientSecret==='string'&&d.clientSecret.length>=32&&Array.isArray(d.approvedUsers)&&d.approvedUsers.length===13&&new Set(d.approvedUsers).size===13&&d.approvedUsers.every(u=>typeof u==='string'&&/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(u)),'STAFF_PROFILE_INVALID');
  const fd=fs.openSync(target,fs.constants.O_CREAT|fs.constants.O_EXCL|fs.constants.O_WRONLY|fs.constants.O_NOFOLLOW,0o600);
  try{fs.writeFileSync(fd,bytes);fs.fsyncSync(fd);}finally{fs.closeSync(fd);}
  return {'gateway/staff-oauth.json':digest};
}
function stageAttendedArtifact(ci){
  const dir=process.env.ATTENDED_ARTIFACT_PATH;
  requireValue(typeof dir==='string'&&path.isAbsolute(dir),'ATTENDED_ARTIFACT_PATH_REQUIRED');
  const source=path.join(dir,'ABiT.Remote.Client.exe'), root=path.join(g.runtime,'gateway');
  g.noLinks(source);const st=g.regularFile(source);
  requireValue(st.size>=2&&st.size<=134217728&&g.hashFile(source)===ci.attendedArtifact.sha256,'ATTENDED_ARTIFACT_HASH_MISMATCH');
  const exe=path.join(root,'ABiT.Remote.Client.exe'), manifest=path.join(root,'attended-release.json');
  const bytes=fs.readFileSync(source);
  requireValue(bytes.subarray(0,2).toString()==='MZ','ATTENDED_ARTIFACT_INVALID');
  const profile={schema:1,operators:['user/console/~ad:S-1-5-21-2761477701-903393555-3608614079-34117'],sha256:ci.attendedArtifact.sha256,artifactRun:ci.attendedArtifact.run};
  function writeExclusive(filename,data){
    const fd=fs.openSync(filename,fs.constants.O_CREAT|fs.constants.O_EXCL|fs.constants.O_WRONLY|fs.constants.O_NOFOLLOW,0o600);
    try{fs.writeFileSync(fd,data);fs.fsyncSync(fd);}finally{fs.closeSync(fd);}
  }
  if(attendedReleaseProfile(ci.retainedGatewayApproval).oldRun){
    // Preserve exact prior binary and manifest for rollback; no directory or DB restore.
    const oldProfile=readReceipt('gateway/attended-release.json');
    requireValue(oldProfile.artifactRun===attendedReleaseProfile(ci.retainedGatewayApproval).oldRun&&same(oldProfile.operators,profile.operators)&&
      oldProfile.sha256===attendedReleaseProfile(ci.retainedGatewayApproval).oldHash&&
      g.hashFile(exe,{privateFile:true})===oldProfile.sha256&&
      g.hashFile(manifest,{privateFile:true})===ci.baseline.protectedHashes['gateway/attended-release.json'],'ATTENDED_PRIOR_ARTIFACT_MISMATCH');
    const oldExe=fs.readFileSync(exe),oldManifest=fs.readFileSync(manifest);
    const prefix=path.join(g.runtime,'ar-attended-rollback-'+ci.runId);
    writeExclusive(prefix+'.exe',oldExe);writeExclusive(prefix+'.json',oldManifest);
    requireValue(g.hashFile(prefix+'.exe',{privateFile:true})===oldProfile.sha256&&g.hashFile(prefix+'.json',{privateFile:true})===ci.baseline.protectedHashes['gateway/attended-release.json'],'ATTENDED_ROLLBACK_HASH_MISMATCH');
    const nextExe=exe+'.'+ci.runId+'.tmp',nextManifest=manifest+'.'+ci.runId+'.tmp';
    writeExclusive(nextExe,bytes);writeExclusive(nextManifest,Buffer.from(JSON.stringify(profile,null,2)+'\n'));
    try{fs.renameSync(nextExe,exe);fs.renameSync(nextManifest,manifest);}
    catch(error){const restoreExe=exe+'.'+ci.runId+'.restore',restoreManifest=manifest+'.'+ci.runId+'.restore';writeExclusive(restoreExe,oldExe);writeExclusive(restoreManifest,oldManifest);fs.renameSync(restoreExe,exe);fs.renameSync(restoreManifest,manifest);throw error;}
  }else{
    requireValue(!fs.existsSync(exe)&&!fs.existsSync(manifest),'ATTENDED_RELEASE_ALREADY_PRESENT');
    writeExclusive(exe,bytes);
    g.writeRecord(manifest,profile,true);
  }
  return {'gateway/ABiT.Remote.Client.exe':g.hashFile(exe,{privateFile:true}),'gateway/attended-release.json':g.hashFile(manifest,{privateFile:true})};
}
async function backupDatabase(name,stem) {
  const source=path.join(g.runtime,'gateway',name+'.sqlite'), target=path.join(g.runtime,'ar-retained-'+stem+'-'+name+'.sqlite');
  g.noLinks(source); g.regularFile(source,{privateFile:true});
  const fd=fs.openSync(target,fs.constants.O_CREAT|fs.constants.O_EXCL|fs.constants.O_NOFOLLOW|fs.constants.O_WRONLY,0o600);
  fs.closeSync(fd);
  const db=new DatabaseSync(source,{readOnly:true});
  try { await backup(db,target); } finally { db.close(); }
  g.noLinks(target); g.regularFile(target,{privateFile:true});
  const copy=new DatabaseSync(target,{readOnly:true});
  try { requireValue(copy.prepare('PRAGMA quick_check').all().every(row=>Object.values(row)[0]==='ok'),'DATABASE_BACKUP_INTEGRITY_FAILED'); }
  finally { copy.close(); }
  return {file:path.basename(target),sha256:g.hashFile(target,{privateFile:true}),bytes:fs.statSync(target).size};
}
export async function activateRetainedGateway(ids,approval) {
  assertIdentifiers(ids);
  const stem=ids.ciRun+'-'+ids.candidate.slice(0,12);
  const ci=readReceipt('ar-ci-'+stem+'.json');
  validateGatewayApproval(ci,approval,ids);
  const preflight=await inspectRetainedAdRelease(ids);
  const before=captureCurrentAdCIBaseline(ids.candidate);
  requireValue(same(before,ci.baseline),'STATE_CHANGED_AFTER_CI');
  const lockPath=path.join(g.runtime,'ar-retained-gateway-activation.lock');
  const lock=fs.openSync(lockPath,fs.constants.O_CREAT|fs.constants.O_EXCL|fs.constants.O_WRONLY|fs.constants.O_NOFOLLOW,0o600);
  const receipt=path.join(g.runtime,'ar-retained-gateway-activation-'+stem+'.json');
  let record={schema:1,phase:'preflight',candidate:ids.candidate,ciRun:ids.ciRun,rollbackSource:ids.priorCommit,priorActivationRun:ids.priorRun,approval,activationAttempted:false,preflight};
  let created=false;
  try {
    g.writeRecord(receipt,record,true); created=true;
    // Online consistent backups, for recovery evidence only. No production database restore.
    record.backups=[await backupDatabase('auth',stem),await backupDatabase('jobs',stem)];
    record.rollbackInstructions=['Exact prior runtime source is retained in Git history. If activation fails, reconcile service state and prepare a reviewed forward rollback commit restoring prior gateway source; preserve additive database tables and all grants, device IDs, keys and configuration. Never restore these snapshots automatically or replay a remote job.'];
    g.writeRecord(receipt,record);
    requireValue(same(captureCurrentAdCIBaseline(ids.candidate),before),'STATE_CHANGED_BEFORE_RESTART');
    requireValue(same(inspectUnfinishedJobs(ci),preflight.retainedUnknown),'UNFINISHED_JOB_STATE_CHANGED');
    let expectedAfter=before;
    if(approval===staffApproval){
      const staged=stageStaffOAuth(ci);
      expectedAfter={...before,protectedHashes:Object.fromEntries(Object.entries({...before.protectedHashes,...staged}).sort(([a],[b])=>a<b?-1:a>b?1:0))};
      requireValue(same(captureCurrentAdCIBaseline(ids.candidate),expectedAfter),'STAFF_STAGING_CHANGED_PROTECTED_STATE');
      record.staffConfigStaged=true;g.writeRecord(receipt,record);
    }
    if(isAttendedApproval(approval)){
      const staged=stageAttendedArtifact(ci);
      expectedAfter={...before,protectedHashes:Object.fromEntries(Object.entries({...before.protectedHashes,...staged}).sort(([a],[b])=>a<b?-1:a>b?1:0))};
      requireValue(same(captureCurrentAdCIBaseline(ids.candidate),expectedAfter),'ATTENDED_STAGING_CHANGED_PROTECTED_STATE');
      record.attendedArtifact={...ci.attendedArtifact,staged,operatorOnly:true};
      g.writeRecord(receipt,record);
    }
    record.activationAttempted=true; record.phase='gateway_restart_requested'; g.writeRecord(receipt,record);
    const result=g.systemctl(['restart','abit-remote-gateway.service'],{timeout:25000,allowFailure:true});
    requireValue(!result.error && result.status===0,'GATEWAY_RESTART_OUTCOME_UNVERIFIED');
    let after, health;
    for (let attempt=0;attempt<10;attempt++) {
      try {
        after=captureCurrentAdCIBaseline(ids.candidate);
        requireValue(after.services['abit-remote-gateway.service'].MainPID!==before.services['abit-remote-gateway.service'].MainPID,'GATEWAY_PID_UNCHANGED');
        health=await retainedHealth(); break;
      } catch(error) { if(attempt===9)throw error; await delay(1000); }
    }
    requireValue(same(stableBaseline(after),stableBaseline(expectedAfter)),'UNRELATED_RELEASE_STATE_CHANGED');
    const win=await fetchRetainedPublic('/install/windows.ps1',262144),linux=await fetchRetainedPublic('/install/linux.sh',262144),connect=await fetchRetainedPublic('/connect');
    requireValue(win.status===200 && sha256(win.bytes)===sha256(git(['show',ids.candidate+':scripts/abit-connect-windows.ps1'])),'WINDOWS_INSTALLER_MISMATCH');
    requireValue(linux.status===200 && sha256(linux.bytes)===sha256(git(['show',ids.candidate+':scripts/abit-connect-linux.sh'])),'LINUX_INSTALLER_MISMATCH');
    requireValue(connect.status===200 && connect.bytes.toString('utf8').includes('linuxInstallCommand'),'LINUX_CONNECT_PAGE_MISSING');
    requireValue(same(inspectUnfinishedJobs(ci),preflight.retainedUnknown),'UNFINISHED_JOB_STATE_CHANGED');
    if(isAttendedApproval(approval)){
      const denied=await fetchRetainedPublic('/attended/download',65536);
      requireValue(denied.status===401,'ANONYMOUS_ATTENDED_DOWNLOAD_NOT_DENIED');
      record.anonymousDownloadDenied=true;
    }
    if(approval===singleLoginApproval||approval===approvedProfileApproval||approval===desktopApproval||approval===layoutApproval){
      const login=await fetchRetainedPublic('/login',65536),denied=await fetchRetainedPublic('/staff/attended/download',65536);
      const html=login.bytes.toString('utf8');
      requireValue(login.status===200&&html.includes('action="/login"')&&html.includes('name="password"')&&!html.includes('/staff/login')&&!html.includes('Sign in with ERP staff account')&&denied.status===403,'SINGLE_LOGIN_POSTCHECK_FAILED');
      record.staffLoginPageVerified=true;record.staffAnonymousDownloadDenied=true;
    }
    if(approval===staffUnifiedApproval||approval===staffPasswordApproval||approval===staffTransportApproval||approval===staffRedirectApproval){
      const login=await fetchRetainedPublic('/login',65536),old=await fetchRetainedPublic('/staff/login',65536),denied=await fetchRetainedPublic('/staff/attended/download',65536);
      requireValue(login.status===200&&login.bytes.toString('utf8').includes('action="/staff/login"')&&login.bytes.toString('utf8').includes('Sign in with ERP staff account')&&old.status===303&&denied.status===403,'STAFF_UNIFIED_PUBLIC_POSTCHECK_FAILED');
      record.staffLoginPageVerified=true;record.staffAnonymousDownloadDenied=true;
    }
    if(approval===staffApproval||approval===staffRecoveryApproval){
      const login=await fetchRetainedPublic('/staff/login',65536),denied=await fetchRetainedPublic('/staff/attended/download',65536);
      requireValue(login.status===200&&login.bytes.toString('utf8').includes('Continue to ERP')&&denied.status===403,'STAFF_PUBLIC_POSTCHECK_FAILED');
      record.staffLoginPageVerified=true;record.staffAnonymousDownloadDenied=true;
    }
    record={...record,phase:'verified',verifiedAt:new Date().toISOString(),servicesBefore:before.services,servicesAfter:after.services,health,linuxInstallerSHA256:sha256(linux.bytes),windowsInstallerSHA256:sha256(win.bytes),protectedStateUnchanged:true};
    g.writeRecord(receipt,record);
    return {phase:'verified',candidate:ids.candidate,ciRun:ids.ciRun,rollbackSource:ids.priorCommit,linuxInstaller:'HTTP 200; source hash matches',windowsInstaller:'HTTP 200; source hash matches',health:health.status,backupsVerified:true,protectedStateUnchanged:true,retainedUnknown:preflight.retainedUnknown};
  } catch(error) {
    if (created) {
      record.phase=record.activationAttempted?'activation_outcome_unverified':'preflight_failed';
      record.failureCode=/^[A-Z0-9_]{3,100}$/.test(error.code||'')?error.code:'RETAINED_GATEWAY_ACTIVATION_ERROR';
      g.writeRecord(receipt,record);
    }
    throw error;
  } finally { fs.closeSync(lock); fs.unlinkSync(lockPath); }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    requireValue(process.argv.length === 6 || (process.argv.length===8 && process.argv[6]==='--activate-gateway'),'FOUR_EXACT_RELEASE_IDS_REQUIRED');
    const [candidate,ciRun,priorCommit,priorRun]=process.argv.slice(2);
    const ids={candidate,ciRun,priorCommit,priorRun};
    console.log(JSON.stringify(process.argv.length===8 ? await activateRetainedGateway(ids,process.argv[7]) : await inspectRetainedAdRelease(ids)));
  } catch(error) {
    console.error(JSON.stringify({status:'preflight_blocked',code:/^[A-Z0-9_]{3,100}$/.test(error.code||'')?error.code:'RELEASE_PREFLIGHT_ERROR',activationAttempted:process.argv.length===8?null:false}));
    process.exitCode=1;
  }
}
