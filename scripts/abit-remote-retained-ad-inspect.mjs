import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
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

export function validateRetainedAdPlan({ids,ci,baseline,prior,tapHash,priorIsAncestor,publicInstallerHash,priorInstallerHash,candidateInstallerHash}) {
  assertIdentifiers(ids);
  requireValue(ci?.schema === 1 && ci.phase === 'verified' && ci.commit === ids.candidate &&
    ci.runId === ids.ciRun && ci.remoteHeadVerified === ids.candidate && ci.testExitCode === 0 &&
    ci.testSummary?.pass > 0 && ci.testSummary?.fail === 0 && ci.verifyCurrentAdRequested === true &&
    ci.deployBrandingRequested === false && ci.activateAdRequested === false &&
    baseline?.provider === CURRENT_AD_CI_PROVIDER && baseline.readOnly === true &&
    baseline.activationPermitted === false && same(ci.baseline,baseline) &&
    same(ci.testFiles,baseline.testFiles) && commitId.test(ci.sourceBefore) &&
    /^[a-f0-9]{64}$/.test(tapHash) && tapHash === ci.tapSHA256,'CURRENT_AD_CI_EVIDENCE_MISMATCH');
  requireValue(prior?.schema === 1 && prior.phase === 'activated' && prior.sourceCommit === ids.priorCommit &&
    prior.runId === ids.priorRun && prior.provider === CURRENT_AD_CI_PROVIDER && prior.configurationChangeVerified === true &&
    priorIsAncestor === true && same(prior.servicesAfter,baseline.services),'RUNNING_RELEASE_RECEIPT_MISMATCH');
  requireValue(/^[a-f0-9]{64}$/.test(priorInstallerHash) && /^[a-f0-9]{64}$/.test(candidateInstallerHash) &&
    candidateInstallerHash !== priorInstallerHash && priorInstallerHash === publicInstallerHash,'PUBLIC_INSTALLER_BASELINE_MISMATCH');
  return {
    status:'read_only_release_preflight_passed', candidate:ids.candidate, ciRun:ids.ciRun,
    rollbackSource:ids.priorCommit, priorActivationRun:ids.priorRun,
    provider:CURRENT_AD_CI_PROVIDER, liveInstallerMatchesPrior:true,
    activationPermitted:false, activationAttempted:false,
    remaining:['review_gateway_only_rollout_and_exact_source_rollback','verify_consistent_backup_and_restore','review_release_scope_and_acceptance']
  };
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
export async function inspectRetainedAdRelease(ids) {
  assertIdentifiers(ids);
  const baseline=captureCurrentAdCIBaseline(ids.candidate);
  const stem=ids.ciRun+'-'+ids.candidate.slice(0,12);
  const ci=readReceipt('ar-ci-'+stem+'.json');
  const prior=readReceipt('ar-ad-activation-'+ids.priorRun+'-'+ids.priorCommit.slice(0,12)+'.json');
  const tap=path.join(g.runtime,'ar-ci-'+stem+'.tap');
  g.noLinks(tap);
  const tapHash=g.hashFile(tap,{privateFile:true});
  git(['merge-base','--is-ancestor',ids.priorCommit,ids.candidate]);
  g.assertNoUnfinishedJobs();
  const health=await g.health();
  const published=await g.fetchPublic('/install/windows.ps1',262144);
  requireValue(published.status === 200 && published.bytes.length > 0,'PUBLIC_INSTALLER_UNAVAILABLE');
  const candidateHash=sha256(git(['show',ids.candidate+':scripts/abit-connect-windows.ps1']));
  const result=validateRetainedAdPlan({ids,ci,baseline,prior,tapHash,priorIsAncestor:true,
    publicInstallerHash:sha256(published.bytes),
    priorInstallerHash:sha256(git(['show',ids.priorCommit+':scripts/abit-connect-windows.ps1'])),
    candidateInstallerHash:candidateHash});
  requireValue(same(captureCurrentAdCIBaseline(ids.candidate),baseline),'BASELINE_CHANGED_DURING_READ');
  g.assertNoUnfinishedJobs();
  return {...result,health:health.status};
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    requireValue(process.argv.length === 6,'FOUR_EXACT_RELEASE_IDS_REQUIRED');
    const [candidate,ciRun,priorCommit,priorRun]=process.argv.slice(2);
    console.log(JSON.stringify(await inspectRetainedAdRelease({candidate,ciRun,priorCommit,priorRun})));
  } catch(error) {
    console.error(JSON.stringify({status:'preflight_blocked',code:/^[A-Z0-9_]{3,100}$/.test(error.code||'')?error.code:'RELEASE_PREFLIGHT_ERROR',activationAttempted:false}));
    process.exitCode=1;
  }
}
