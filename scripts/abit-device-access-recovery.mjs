/**
 * One-time DEV-02 access recovery by the real local service operator.
 * Preview never opens a native datastore. Apply requires an approved plan,
 * effective offline service masks, and a separately reviewed service handover.
 * No login cookie, password reset, global role, or automatic service control.
 */
import fs from 'node:fs';
import path from 'node:path';
import { createHash, randomUUID } from 'node:crypto';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { DatabaseSync } from 'node:sqlite';
import {validateRetainedUnknownJobs} from './abit-remote-retained-ad-inspect.mjs';
import { releaseGuards as g, accessRecoveryDriverHashes, currentAdNativeHashes } from './abit-remote-activate.mjs';

export const ACCESS_RECOVERY_SCOPE = Object.freeze({
  userId: 'user/console/~ad:S-1-5-21-2761477701-903393555-3608614079-34117',
  email: 'jam.kamran@abitcons.com',
  nodeId: 'node/console/xqoml2ziSW8BIZaRAm6hlyk7TBN8RTYvTrB8y23ez2NNVEUSTWEFRzoqQt8FM5Qw',
  groupId: 'mesh/console/$I5m56SIJb$WVUiMUUBOx43Bx8x9ZPBWM2A4SKElynUeQnca2nmizn57mMlQ@UcY',
  googleId: 'user/console/~oidc:112153271305684052297',
  recoveryId: 'user/console/imran',
  hostname: 'DEV-02', rights: 131080, groupNodeCount: 2
});
const UID = 722237112;
const UNITS = ['abit-remote-gateway.service', 'abit-remote-mesh.service'];
const ACTOR = 'jimran@abitcons.com';
const TEST = 'tests/abit-device-access-recovery.test.mjs';
const DB = path.join(g.runtime, 'meshcentral.db');
const GLOBAL_LOCK = path.join(g.runtime,'ar-dev02-access.maintenance.json');
const MAX = 128 * 1024 * 1024;
const AUTH_FIELDS = ['_id','type','domain','name','email','meshid','links','siteadmin','realms','groups','consent','flags','creatorid','deleted','disabled'];
// The same previously approved retained job used by Linux access recovery.
// Fresh read-only reconciliation on 2026-12-22 returned NOT_FOUND, with
// originalCommandDispatchAttempted=false. Bind the exact post-inspection row;
// do not alter its state, repeat its operation, or admit another unknown job.
const DEV02_RETAINED_JOB_SHA256 = '79ac6784f4fac3b69293a65388fccdc88342c74acae297bf23f2af06e59f23cc';
const own = (v,k) => Object.prototype.hasOwnProperty.call(v,k);
const sha = value => createHash('sha256').update(value).digest('hex');
const canonical = value => Array.isArray(value) ? value.map(canonical) :
  value && typeof value === 'object' ? Object.fromEntries(Object.keys(value).sort().map(k => [k,canonical(value[k])])) : value;
const packed = value => JSON.stringify(canonical(value));
const equal = (a,b) => packed(a) === packed(b);
export class AccessRecoveryError extends Error {
  constructor(code) { super(code); this.code = code; }
}
const need = (condition,code) => { if (!condition) throw new AccessRecoveryError(code); };
const codeOf = e => e instanceof AccessRecoveryError ? e.code : 'ACCESS_RECOVERY_FAILED';
export const escapeLinkKey = key => key.replaceAll('%','%25').replaceAll('.','%2E').replaceAll('$','%24').replaceAll(',','%2C');
const unescapeLinkKey = key => key.replaceAll('%2C',',').replaceAll('%2E','.').replaceAll('%24','$').replaceAll('%25','%');
const scope = ACCESS_RECOVERY_SCOPE;
const link = (record,id) => record?.links?.[escapeLinkKey(id)];

export function parseNativeSnapshot(raw) {
  need(typeof raw === 'string' && Buffer.byteLength(raw) > 0 && Buffer.byteLength(raw) <= MAX,'NATIVE_SNAPSHOT_INVALID');
  const records = new Map(), indexes = new Map();
  for (const line of raw.split(/\r?\n/)) {
    if (!line.trim()) continue;
    let item;
    try { item = JSON.parse(line); } catch { throw new AccessRecoveryError('NATIVE_SNAPSHOT_INVALID'); }
    need(item && typeof item === 'object' && !Array.isArray(item),'NATIVE_SNAPSHOT_INVALID');
    if (typeof item._id === 'string') {
      need(item._id.length > 0 && item._id.length <= 2048,'NATIVE_RECORD_ID_INVALID');
      if (own(item,'$$deleted')) {
        need(item.$$deleted === true && Object.keys(item).every(k => ['_id','$$deleted'].includes(k)),'NATIVE_TOMBSTONE_INVALID');
        records.delete(item._id);
      } else {
        for (const key of Object.keys(item.links || {})) {
          need(escapeLinkKey(unescapeLinkKey(key)) === key,'NONCANONICAL_LINK_KEY');
        }
        records.set(item._id,item);
      }
    } else if (own(item,'$$indexCreated')) {
      const index = item.$$indexCreated;
      need(Object.keys(item).length === 1 && index && typeof index.fieldName === 'string' &&
        ['type','domain','meshid','nodeid','email'].includes(index.fieldName) &&
        Object.keys(index).every(k => ['fieldName','unique','sparse'].includes(k)) &&
        [undefined,false,true].includes(index.unique) && [undefined,false,true].includes(index.sparse),
      'UNSUPPORTED_NATIVE_INDEX');
      indexes.set(index.fieldName,{fieldName:index.fieldName,unique:index.unique ?? false,sparse:index.sparse ?? false});
    } else if (own(item,'$$indexRemoved')) {
      need(Object.keys(item).length === 1 && typeof item.$$indexRemoved === 'string','UNSUPPORTED_NATIVE_INDEX');
      indexes.delete(item.$$indexRemoved);
    } else {
      throw new AccessRecoveryError('UNSUPPORTED_NATIVE_RECORD');
    }
  }
  need(records.size > 0,'EMPTY_NATIVE_SNAPSHOT');
  return {records,indexes};
}
function logical(snapshot) {
  return {records:[...snapshot.records].sort(([a],[b]) => a.localeCompare(b)),
    indexes:[...snapshot.indexes].sort(([a],[b]) => a.localeCompare(b))};
}
function authorization(snapshot) {
  return [...snapshot.records].filter(([,v]) => ['node','mesh','user','ugrp'].includes(v.type))
    .sort(([a],[b]) => a.localeCompare(b))
    .map(([id,v]) => [id,Object.fromEntries(AUTH_FIELDS.filter(k => own(v,k)).map(k => [k,v[k]]))]);
}
export function inspectRecoveryScope(raw,{granted=false}={}) {
  const snapshot = parseNativeSnapshot(raw);
  const {records} = snapshot;
  const user = records.get(scope.userId), node = records.get(scope.nodeId), group = records.get(scope.groupId);
  need(user?.type === 'user' && user.domain === 'console' && user.email === scope.email &&
    (user.siteadmin ?? 0) === 0 && user.disabled !== true && user.deleted !== true,'EXACT_AD_IDENTITY_REQUIRED');
  need(node?.type === 'node' && node.domain === 'console' && node.name === scope.hostname &&
    node.meshid === scope.groupId,'EXACT_DEV02_REQUIRED');
  need(group?.type === 'mesh' && group.domain === 'console','EXACT_PILOT_GROUP_REQUIRED');
  const members = [...records.values()].filter(v => v.type === 'node' && v.meshid === scope.groupId).map(v => v._id).sort();
  need(members.length === scope.groupNodeCount && members.includes(scope.nodeId),'PILOT_MEMBERSHIP_CHANGED');
  need(link(records.get(scope.googleId),scope.nodeId)?.rights === scope.rights &&
    link(node,scope.googleId)?.rights === scope.rights,'EXISTING_GOOGLE_GRANT_CHANGED');
  need(link(records.get(scope.recoveryId),scope.groupId)?.rights === 131087 &&
    link(group,scope.recoveryId)?.rights === 131087,'EXISTING_MANAGEMENT_GRANT_CHANGED');
  need(!link(user,scope.groupId) && !link(group,scope.userId),'UNEXPECTED_AD_GROUP_GRANT');
  if (granted) {
    need(equal(link(user,scope.nodeId),{rights:scope.rights}) &&
      equal(link(node,scope.userId),{rights:scope.rights}),'EXACT_DIRECT_GRANT_NOT_VERIFIED');
  } else {
    need(!link(user,scope.nodeId) && !link(node,scope.userId),'EXISTING_DIRECT_GRANT_REQUIRES_RECONCILIATION');
  }
  return {schema:1,scope,groupMembers:members,recordCount:records.size,
    authorizationSHA256:sha(packed(authorization(snapshot))),logicalSHA256:sha(packed(logical(snapshot))),
    indexesSHA256:sha(packed([...snapshot.indexes].sort(([a],[b])=>a.localeCompare(b))))};
}
export function verifyRecoveryTransition(beforeRaw,afterRaw) {
  const before = parseNativeSnapshot(beforeRaw), after = parseNativeSnapshot(afterRaw);
  inspectRecoveryScope(beforeRaw);
  const afterProof = inspectRecoveryScope(afterRaw,{granted:true});
  const expected = structuredClone(before);
  for (const [id,target] of [[scope.userId,scope.nodeId],[scope.nodeId,scope.userId]]) {
    const record = expected.records.get(id);
    record.links = {...(record.links || {}),[escapeLinkKey(target)]:{rights:scope.rights}};
  }
  need(equal(logical(expected),logical(after)),'UNRELATED_NATIVE_DATA_CHANGED');
  return {changedRecords:2,changedLinks:2,allOtherLogicalDataPreserved:true,
    originalLogicalSHA256:sha(packed(logical(before))),committedLogicalSHA256:afterProof.logicalSHA256,
    recordCount:after.records.size,indexesSHA256:afterProof.indexesSHA256};
}
export function assertOfflineServiceStates(states) {
  need(states && typeof states === 'object','SERVICE_STATE_REQUIRED');
  for (const unit of UNITS) {
    const s = states[unit];
    need(s?.Id === unit && s.ActiveState === 'inactive' && s.SubState === 'dead' &&
      s.MainPID === '0' && s.LoadState === 'masked' && ['masked','masked-runtime'].includes(s.UnitFileState),
    'EFFECTIVE_OFFLINE_MASK_REQUIRED');
  }
  return true;
}
export function validateRecoveryCi(ci,{commit,runId}) {
  need(ci?.schema === 1 && ci.phase === 'verified' && ci.commit === commit && ci.runId === runId &&
    ci.testExitCode === 0 && ci.testSummary?.fail === 0 && ci.testSummary?.pass > 0 &&
    ci.testFiles?.includes(TEST) && ci.baseline?.provider === 'ad-with-existing-google-migration' &&
    ci.baseline?.readOnly === true && ci.baseline?.activationPermitted === false &&
    ci.verifyCurrentAdRequested === true,'VERIFIED_AD_RECOVERY_CI_REQUIRED');
  return true;
}
function assertPlan(plan) {
  need(plan?.schema === 1 && plan.phase === 'prepared' && equal(plan.scope,scope) &&
    /^[a-f0-9]{40}$/.test(plan.commit || '') && /^[0-9]{1,16}$/.test(plan.runId || '') &&
    plan.actor === ACTOR && plan.actorUid === UID && plan.database === DB &&
    plan.native?.authorizationSHA256 && plan.native?.indexesSHA256 &&
    plan.protectedHashes && plan.nativeHashes && plan.driverHashes && plan.ciSHA256,'REVIEWED_PLAN_INVALID');
}
export function assertArtifactAbsent(filename) {
  try { fs.lstatSync(filename); }
  catch (error) {
    if(error.code==='ENOENT')return true;
    throw new AccessRecoveryError('ARTIFACT_STATE_UNAVAILABLE');
  }
  throw new AccessRecoveryError('EXISTING_RECOVERY_REQUIRES_RECONCILIATION');
}
function artifactPresent(filename) {
  try { fs.lstatSync(filename); return true; }
  catch(error){if(error.code==='ENOENT')return false;throw new AccessRecoveryError('ARTIFACT_STATE_UNAVAILABLE');}
}
function noLinks(filename) {
  let current = path.resolve(filename);
  while (true) {
    const s = fs.lstatSync(current);
    need(!s.isSymbolicLink(),'SYMLINK_DENIED');
    if (current === path.dirname(current)) break;
    current = path.dirname(current);
  }
}
function privateFile(filename,maximum=MAX) {
  noLinks(filename);
  const s = fs.lstatSync(filename);
  need(s.isFile() && s.nlink === 1 && s.uid === UID && (s.mode & 0o777) === 0o600 &&
    s.size > 0 && s.size <= maximum,'PRIVATE_FILE_REQUIRED');
  return s;
}
function bytes(filename,maximum=MAX) {
  const s = privateFile(filename,maximum);
  const fd = fs.openSync(filename,fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
  try {
    const f = fs.fstatSync(fd), raw = fs.readFileSync(fd), after = fs.fstatSync(fd);
    need(f.dev === s.dev && f.ino === s.ino && raw.length === s.size &&
      f.size === after.size && f.mtimeMs === after.mtimeMs && f.ctimeMs === after.ctimeMs,
    'FILE_CHANGED_DURING_READ');
    return raw;
  } finally { fs.closeSync(fd); }
}
function syncDirectory(directory) {
  const fd = fs.openSync(directory,fs.constants.O_RDONLY | fs.constants.O_DIRECTORY | fs.constants.O_NOFOLLOW);
  try { fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
}
function writeNew(filename,data) {
  need(path.dirname(filename) === g.runtime,'PRIVATE_RUNTIME_PATH_REQUIRED');
  const fd = fs.openSync(filename,fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW,0o600);
  try { fs.writeFileSync(fd,data); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
  syncDirectory(g.runtime);
}
function outputNames(commit,runId) {
  need(/^[a-f0-9]{40}$/.test(commit || '') && /^[0-9]{1,16}$/.test(runId || ''),'EXACT_RELEASE_REQUIRED');
  const prefix = path.join(g.runtime,'ar-dev02-access-'+runId+'-'+commit.slice(0,12));
  return {plan:prefix+'.plan.json',receipt:prefix+'.receipt.json',backup:prefix+'.native.before.db',
    candidate:prefix+'.native.candidate.db'};
}
function driverMetadata() {
  const require=createRequire(import.meta.url);
  const fromMesh=createRequire(require.resolve('meshcentral/package.json'));
  return {hashes:accessRecoveryDriverHashes(),load:()=>fromMesh('@seald-io/nedb')};
}
function serviceStates() {
  return Object.fromEntries(UNITS.map(unit => {
    const out = g.systemctl(['show',unit,'--property=Id,MainPID,ActiveState,SubState,LoadState,UnitFileState']).stdout;
    const state = Object.fromEntries(out.trim().split('\n').map(line => line.split(/=(.*)/s).slice(0,2)));
    return [unit,state];
  }));
}
export function isKnownNativeWriterCommand(commandLine) {
  const argv=String(commandLine).split('\0').filter(Boolean);
  if(!argv.length)return false;
  const executable=argv[0].replaceAll('\\','/').split('/').at(-1);
  const node=/^node(?:js|[-v0-9.]*)?(?:\.exe)?$/i.test(executable);
  if(argv.some(arg=>/(?:^|[\\/])abit-mesh-start\.mjs(?:$|\s)/i.test(arg)))return true;
  if(!node)return false;
  // A directory entry point, bare module, eval/require, or private datapath all
  // identify a possible native writer. Only process argv is inspected privately.
  return argv.slice(1).some(arg=>/meshcentral/i.test(arg) ||
    arg===g.runtime || arg.startsWith(g.runtime+'/') || arg.includes('='+g.runtime));
}
function assertNoNativeWriter() {
  for (const name of fs.readdirSync('/proc')) {
    if (!/^[0-9]+$/.test(name) || Number(name) === process.pid) continue;
    const directory = '/proc/'+name;
    try {
      if (fs.statSync(directory).uid !== UID) continue;
      const cmd = fs.readFileSync(path.join(directory,'cmdline'),'utf8');
      need(!isKnownNativeWriterCommand(cmd),'NATIVE_WRITER_RUNNING');
    } catch (e) {
      if (e.code === 'ENOENT' || e.code === 'ESRCH') continue;
      if (e instanceof AccessRecoveryError) throw e;
      throw new AccessRecoveryError('NATIVE_WRITER_SCAN_UNAVAILABLE');
    }
  }
}
export function validateDev02RetainedJobs(rows) {
  let retained;
  try { retained=validateRetainedUnknownJobs(rows,'chat-20261221-retain-10b3dcbc-linux-release'); }
  catch { throw new AccessRecoveryError('UNFINISHED_REMOTE_JOBS'); }
  need(retained===null || retained.rowSHA256===DEV02_RETAINED_JOB_SHA256,'UNFINISHED_JOB_STATE_CHANGED');
  return retained;
}
export function assertNoJobs() {
  const filename = path.join(g.runtime,'gateway/jobs.sqlite');
  privateFile(filename);
  const db = new DatabaseSync(filename,{readOnly:true});
  try {
    db.exec('PRAGMA query_only=ON');
    const rows=db.prepare("SELECT * FROM remote_jobs WHERE state NOT IN ('completed','failed','timed_out','cancelled','rejected','expired') ORDER BY id").all();
    return validateDev02RetainedJobs(rows);
  } finally { db.close(); }
}
function activeAdSessionCount() {
  const filename = path.join(g.runtime,'gateway/auth.sqlite');
  privateFile(filename);
  const db = new DatabaseSync(filename,{readOnly:true});
  try {
    db.exec('PRAGMA query_only=ON');
    const count = Number(db.prepare('SELECT count(*) AS count FROM auth_sessions WHERE user_id=? AND email=? AND expires_at>?')
      .get(scope.userId,scope.email,Math.floor(Date.now()/1000)).count);
    need(count > 0,'VERIFIED_AD_SESSION_REQUIRED');
    return count;
  } finally { db.close(); }
}
function assertRuntime(commit) {
  g.assertSource(commit);
  need(process.getuid() === UID,'SERVICE_OPERATOR_IDENTITY_REQUIRED');
  const info = fs.lstatSync(g.runtime);
  need(info.isDirectory() && info.uid === UID && (info.mode & 0o777) === 0o700,'PRIVATE_RUNTIME_REQUIRED');
}
function ciEvidence(commit,runId) {
  const filename = path.join(g.runtime,'ar-ci-'+runId+'-'+commit.slice(0,12)+'.json');
  const raw = bytes(filename,4*1024*1024), ci = JSON.parse(raw.toString('utf8'));
  validateRecoveryCi(ci,{commit,runId});
  return {path:filename,sha256:sha(raw),ci};
}
function offline() {
  assertOfflineServiceStates(serviceStates()); assertNoNativeWriter(); assertNoJobs();
}
function writeReceipt(filename,initial) {
  writeNew(filename,Buffer.from(packed(initial)+'\n'));
  const nonce = initial.nonce;
  return next => {
    const before = bytes(filename,4*1024*1024);
    const saved = JSON.parse(before.toString('utf8'));
    need(saved.nonce === nonce && saved.planSHA256 === initial.planSHA256,'RECEIPT_CHANGED');
    const temporary = filename+'.next';
    writeNew(temporary,Buffer.from(packed(next)+'\n'));
    need(sha(bytes(filename,4*1024*1024)) === sha(before),'RECEIPT_CHANGED');
    fs.renameSync(temporary,filename); syncDirectory(g.runtime);
  };
}
function claimMaintenanceLock(planSHA256,paths,evidence) {
  const record={schema:1,nonce:randomUUID(),actor:ACTOR,actorUid:UID,scope,planSHA256,
    plan:paths.plan,receipt:paths.receipt,claimedAt:Date.now(),retainedForReview:true,...evidence};
  const raw=Buffer.from(packed(record)+'\n');writeNew(GLOBAL_LOCK,raw);
  const info=privateFile(GLOBAL_LOCK,4*1024*1024),fingerprint=sha(raw);
  return {identity:{nonce:record.nonce,sha256:fingerprint},assertHeld:()=>{
    const current=privateFile(GLOBAL_LOCK,4*1024*1024);
    need(current.dev===info.dev && current.ino===info.ino &&
      sha(bytes(GLOBAL_LOCK,4*1024*1024))===fingerprint,'MAINTENANCE_LOCK_CHANGED');
  }};
}
export async function stageNativeGrant(filename,Datastore) {
  assertArtifactAbsent(filename+'~');
  const store = new Datastore({filename,autoload:false,corruptAlertThreshold:0,
    timestampData:false,modes:{fileMode:0o600,dirMode:0o700}});
  try {
    await store.loadDatabaseAsync();
    for (const [id,target] of [[scope.userId,scope.nodeId],[scope.nodeId,scope.userId]]) {
      const result = await store.updateAsync({_id:id},
        {$set:{['links.'+escapeLinkKey(target)]:{rights:scope.rights}}},
        {upsert:false,multi:false,returnUpdatedDocs:false});
      need(result?.numAffected === 1 && result.upsert === false,'EXACT_TWO_EXISTING_RECORDS_REQUIRED');
    }
    assertArtifactAbsent(filename+'~');
    await store.compactDatafileAsync();
    assertArtifactAbsent(filename+'~');
  } finally { store.stopAutocompaction(); }
}
/** Transaction seam for isolated fixtures; production supplies all operations below. */
export async function executeRecoveryTransaction({plan,planSHA256,approvalReference},ops) {
  assertPlan(plan);
  need(/^[a-f0-9]{64}$/.test(planSHA256 || '') &&
    /^[A-Za-z0-9][A-Za-z0-9._:-]{5,127}$/.test(approvalReference || ''),'EXPLICIT_APPROVAL_REQUIRED');
  ops.assertOffline(); ops.revalidate();
  const before = ops.readNative();
  const beforeProof = inspectRecoveryScope(before.toString('utf8'));
  need(beforeProof.authorizationSHA256 === plan.native.authorizationSHA256 &&
    beforeProof.indexesSHA256 === plan.native.indexesSHA256,'REVIEWED_NATIVE_AUTHORIZATION_CHANGED');
  const lock=ops.claimGlobalLock({beforeSHA256:sha(before),beforeLogicalSHA256:beforeProof.logicalSHA256});
  need(lock && typeof lock.assertHeld==='function' && /^[a-f0-9]{64}$/.test(lock.identity?.sha256||'') &&
    typeof lock.identity?.nonce==='string','GLOBAL_MAINTENANCE_LOCK_REQUIRED');
  lock.assertHeld();
  need(sha(ops.readNative())===sha(before),'NATIVE_DATABASE_CHANGED');
  const record = {schema:1,phase:'intent_recorded',nonce:randomUUID(),scope,actor:ACTOR,actorUid:UID,
    commit:plan.commit,runId:plan.runId,planSHA256,approvalReference,createdAt:Date.now(),
    beforeSHA256:sha(before),beforeLogicalSHA256:beforeProof.logicalSHA256,
    passwordOrMfaChanged:false,globalOrGroupGrantChanged:false,humanLoginClaimed:false,maintenanceLock:lock.identity};
  const publish = ops.beginReceipt(record);
  let commitAttempted = false;
  try {
    lock.assertHeld();ops.backup(before);
    await ops.stage(before);
    const candidate = ops.readCandidate();
    const proof = verifyRecoveryTransition(before.toString('utf8'),candidate.toString('utf8'));
    Object.assign(record,{phase:'candidate_verified',candidateSHA256:sha(candidate),proof});
    publish(record);
    lock.assertHeld();ops.assertOffline(); ops.revalidate();
    need(sha(ops.readNative()) === record.beforeSHA256,'NATIVE_DATABASE_CHANGED');
    need(sha(ops.readCandidate()) === record.candidateSHA256,'CANDIDATE_CHANGED');
    Object.assign(record,{phase:'commit_pending'}); publish(record);
    lock.assertHeld();ops.assertOffline(); ops.revalidate();
    need(sha(ops.readNative()) === record.beforeSHA256,'NATIVE_DATABASE_CHANGED');
    need(sha(ops.readCandidate()) === record.candidateSHA256,'CANDIDATE_CHANGED');
    // Any exception from this point may follow a successful atomic replacement.
    commitAttempted = true;
    ops.replaceCandidate(); ops.sync();
    lock.assertHeld();const after = ops.readNative();
    need(sha(after) === record.candidateSHA256,'COMMITTED_BYTES_NOT_VERIFIED');
    verifyRecoveryTransition(before.toString('utf8'),after.toString('utf8'));
    Object.assign(record,{phase:'committed_verified',completedAt:Date.now()}); publish(record);
    return {phase:record.phase,scope,proof,receiptSHA256:ops.receiptHash()};
  } catch (error) {
    Object.assign(record,{phase:commitAttempted?'outcome_unverified':'not_committed',
      failureCode:codeOf(error),requiresReconciliation:true,doNotReplay:true});
    try { publish(record); } catch {}
    throw new AccessRecoveryError(commitAttempted?'COMMIT_OUTCOME_REQUIRES_RECONCILIATION':codeOf(error));
  }
}
export function parseRecoveryArguments(args) {
  const mode = args[0];
  need(['--inspect','--prepare','--apply','--verify','--reconcile'].includes(mode),'EXPLICIT_MODE_REQUIRED');
  const allowed = new Set(['--expected-commit','--run-id','--reviewed-plan-sha256','--approval-reference']);
  const values = {};
  for (let i=1;i<args.length;i+=2) {
    need(allowed.has(args[i]) && !own(values,args[i]) && typeof args[i+1] === 'string' && !args[i+1].startsWith('--'),
      'INVALID_RECOVERY_ARGUMENTS');
    values[args[i]]=args[i+1];
  }
  const commit=values['--expected-commit'],runId=values['--run-id'];
  outputNames(commit,runId);
  const planSHA256=values['--reviewed-plan-sha256'],approvalReference=values['--approval-reference'];
  if (['--apply','--verify','--reconcile'].includes(mode)) need(/^[a-f0-9]{64}$/.test(planSHA256||''),'REVIEWED_PLAN_HASH_REQUIRED');
  if (mode==='--apply') need(/^[A-Za-z0-9][A-Za-z0-9._:-]{5,127}$/.test(approvalReference||''),'EXPLICIT_APPROVAL_REQUIRED');
  if (['--inspect','--prepare'].includes(mode)) need(!planSHA256 && !approvalReference,'UNEXPECTED_APPROVAL_ARGUMENT');
  return {mode,commit,runId,planSHA256,approvalReference};
}
export function reconcileRecoveryArtifacts({planSHA256,commit,runId,paths,mode},ops) {
  need(['--verify','--reconcile'].includes(mode),'READ_ONLY_RECONCILIATION_MODE_REQUIRED');
  const lockRaw=ops.readLock(),lock=JSON.parse(lockRaw.toString('utf8'));
  need(lock.schema===1 && lock.planSHA256===planSHA256 && equal(lock.scope,scope) && lock.actor===ACTOR &&
    lock.actorUid===UID && lock.plan===paths.plan && lock.receipt===paths.receipt,'MAINTENANCE_LOCK_CHANGED');
  const current=ops.readCurrent();
  if(mode==='--reconcile' && sha(current)===lock.beforeSHA256)return {
    phase:'reconciled_original_bytes',receiptPresent:ops.receiptPresent(),
    backupPresent:ops.backupPresent(),requiresOperatorReview:true,doNotReplay:true,scope};
  const receiptRaw=ops.readReceipt(),receipt=JSON.parse(receiptRaw.toString('utf8'));
  need(receipt.schema===1 && equal(receipt.scope,scope) && receipt.commit===commit && receipt.runId===runId &&
    receipt.planSHA256===planSHA256 && receipt.actor===ACTOR && receipt.actorUid===UID &&
    receipt.passwordOrMfaChanged===false && receipt.globalOrGroupGrantChanged===false && receipt.humanLoginClaimed===false,
    'RECEIPT_SCOPE_CHANGED');
  need(lock.nonce===receipt.maintenanceLock?.nonce && sha(lockRaw)===receipt.maintenanceLock?.sha256 &&
    receipt.beforeSHA256===lock.beforeSHA256,'MAINTENANCE_LOCK_CHANGED');
  const backup=ops.readBackup();
  need(sha(backup)===receipt.beforeSHA256,'BACKUP_CHANGED');
  need(sha(current)===receipt.candidateSHA256,'OUTCOME_NOT_RECONCILED');
  const proof=verifyRecoveryTransition(backup.toString('utf8'),current.toString('utf8'));
  if(mode==='--verify')need(receipt.phase==='committed_verified' && equal(receipt.proof,proof),'COMMITTED_RECEIPT_REQUIRED');
  return {phase:mode==='--verify'?'device_access_verified':'reconciled_candidate_bytes',
    receiptPhase:receipt.phase,proof,scope,receiptSHA256:sha(receiptRaw),
    ...(mode==='--reconcile'?{requiresOperatorReview:true,doNotReplay:true}:{})};
}

export async function recoverDev02Access(options) {
  const {mode,commit,runId,planSHA256,approvalReference}=options;
  assertRuntime(commit);
  const paths=outputNames(commit,runId),driver=driverMetadata();
  if (mode==='--inspect') {
    const native=inspectRecoveryScope(bytes(DB).toString('utf8'));
    return {phase:'inspected_read_only',scope,native,activeAdSessions:activeAdSessionCount(),databaseModified:false};
  }
  const ci=ciEvidence(commit,runId);
  if (mode==='--prepare') {
    need(equal(g.protectedHashes(),ci.ci.baseline.protectedHashes) && equal(currentAdNativeHashes(),ci.ci.baseline.nativeHashes) &&
      equal(driver.hashes,ci.ci.baseline.recoveryDriverHashes),'TESTED_RUNTIME_CHANGED');
    for(const filename of [GLOBAL_LOCK,paths.plan,paths.receipt,paths.receipt+'.next',paths.candidate,paths.candidate+'~',paths.backup])assertArtifactAbsent(filename);
    const native=inspectRecoveryScope(bytes(DB).toString('utf8'));
    const plan={schema:1,phase:'prepared',scope,commit,runId,actor:ACTOR,actorUid:UID,database:DB,
      native,activeAdSessions:activeAdSessionCount(),ciSHA256:ci.sha256,
      protectedHashes:g.protectedHashes(),nativeHashes:currentAdNativeHashes(),driverHashes:driver.hashes,preparedAt:Date.now(),
      serviceRequirement:'Both exact units effectively masked, inactive/dead, MainPID0; no native writer or other unfinished jobs; exact previously approved audited hold retained.',
      retainedUnknownJob:assertNoJobs(),
      serviceControlPerformed:false,authorizationScope:'Only two direct-device links; no password, MFA, group or global role change.'};
    const raw=Buffer.from(packed(plan)+'\n');writeNew(paths.plan,raw);
    return {phase:'prepared',plan:paths.plan,planSHA256:sha(raw),scope,databaseModified:false,serviceControlPerformed:false};
  }
  const planRaw=bytes(paths.plan,4*1024*1024),plan=JSON.parse(planRaw.toString('utf8'));
  need(sha(planRaw)===planSHA256,'REVIEWED_PLAN_HASH_MISMATCH'); assertPlan(plan);
  need(plan.commit===commit && plan.runId===runId && plan.ciSHA256===ci.sha256,'PLAN_RELEASE_CHANGED');
  const revalidate=({requireSession=true}={})=>{
    assertRuntime(commit);
    need(equal(g.protectedHashes(),plan.protectedHashes) && equal(currentAdNativeHashes(),plan.nativeHashes) &&
      equal(driverMetadata().hashes,plan.driverHashes),
      'PROTECTED_STATE_CHANGED');
    if(requireSession)activeAdSessionCount();
    need(equal(assertNoJobs(),plan.retainedUnknownJob),'UNFINISHED_JOB_STATE_CHANGED');
  };
  if (mode==='--verify' || mode==='--reconcile') {
    offline();revalidate({requireSession:false});
    return reconcileRecoveryArtifacts({planSHA256,commit,runId,paths,mode},{
      readLock:()=>bytes(GLOBAL_LOCK,4*1024*1024),readCurrent:()=>bytes(DB),
      readReceipt:()=>bytes(paths.receipt,4*1024*1024),readBackup:()=>bytes(paths.backup),
      receiptPresent:()=>artifactPresent(paths.receipt),backupPresent:()=>artifactPresent(paths.backup)
    });
  }
  need(mode==='--apply','EXPLICIT_APPLY_REQUIRED');
  for (const filename of [GLOBAL_LOCK,paths.receipt,paths.receipt+'.next',paths.backup,paths.candidate,paths.candidate+'~'])assertArtifactAbsent(filename);
  const originalInfo=privateFile(DB);
  const originalIdentity={dev:originalInfo.dev,ino:originalInfo.ino};
  const originalMask=process.umask(0o077);
  try {
    return await executeRecoveryTransaction({plan,planSHA256,approvalReference},{
      assertOffline:offline,claimGlobalLock:evidence=>claimMaintenanceLock(planSHA256,paths,evidence),revalidate:()=>{
        revalidate();const current=privateFile(DB);
        need(current.dev===originalIdentity.dev && current.ino===originalIdentity.ino,'NATIVE_DATABASE_REPLACED');
      },readNative:()=>bytes(DB),
      beginReceipt:record=>writeReceipt(paths.receipt,record),
      backup:raw=>{writeNew(paths.backup,raw);need(sha(bytes(paths.backup))===sha(raw),'BACKUP_NOT_VERIFIED');},
      stage:async raw=>{
        writeNew(paths.candidate,raw);
        await stageNativeGrant(paths.candidate,driver.load());
        assertArtifactAbsent(paths.candidate+'~');
        privateFile(paths.candidate);
        const fd=fs.openSync(paths.candidate,fs.constants.O_RDWR|fs.constants.O_NOFOLLOW);
        try{fs.fsyncSync(fd);}finally{fs.closeSync(fd);}
      },
      readCandidate:()=>bytes(paths.candidate),
      replaceCandidate:()=>fs.renameSync(paths.candidate,DB),
      sync:()=>syncDirectory(g.runtime),
      receiptHash:()=>sha(bytes(paths.receipt,4*1024*1024))
    });
  } finally {process.umask(originalMask);}
}

if(process.argv[1] && path.resolve(process.argv[1])===fileURLToPath(import.meta.url)){
  try{process.stdout.write(JSON.stringify(await recoverDev02Access(parseRecoveryArguments(process.argv.slice(2))))+'\n');}
  catch(error){process.stderr.write(JSON.stringify({phase:'not_verified',code:codeOf(error),
    note:'Inspect the private receipt and actual database state. Do not replay, restart services, reset credentials or restore a database automatically.'})+'\n');process.exitCode=1;}
}
