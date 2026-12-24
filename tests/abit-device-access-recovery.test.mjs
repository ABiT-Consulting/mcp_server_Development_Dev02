import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {createHash} from 'node:crypto';
import {createRequire} from 'node:module';
import {
  ACCESS_RECOVERY_SCOPE as S, AccessRecoveryError, escapeLinkKey, parseNativeSnapshot,
  inspectRecoveryScope, verifyRecoveryTransition, assertOfflineServiceStates,
  validateRecoveryCi, assertArtifactAbsent, stageNativeGrant, executeRecoveryTransaction,
  reconcileRecoveryArtifacts, parseRecoveryArguments, isKnownNativeWriterCommand, validateDev02RetainedJobs
} from '../scripts/abit-device-access-recovery.mjs';

// Isolated synthetic fixtures only. No real runtime, credentials, service control,
// auth constructors, directory calls, or native permission changes are invoked.
const COMMIT='a'.repeat(40),RUN='12345',PLAN_SHA='b'.repeat(64);
const ROOT='/srv/abit-dev-linux/mcp_server_Development_Dev02/.runtime/abit-remote-release';
const PATHS={plan:ROOT+'/fixture.plan.json',receipt:ROOT+'/fixture.receipt.json'};
const sha=x=>createHash('sha256').update(x).digest('hex');
const wire=x=>Buffer.from(JSON.stringify(x)+'\n');
const clone=x=>structuredClone(x);
const code=value=>e=>e?.code===value;
const fail=value=>{throw new AccessRecoveryError(value);};
const INDEXES=['type','domain','meshid','nodeid','email'].map(fieldName=>({$$indexCreated:{
  fieldName,...(['meshid','nodeid','email'].includes(fieldName)?{sparse:true}:{})
}}));
function fixtureRecords(){
  return [
    {_id:S.userId,type:'user',domain:'console',name:'jam.kamran',email:S.email,siteadmin:0,
      links:{[escapeLinkKey('mesh/console/other$group.v1,part%42')]:{rights:4294967295}},
      privateMetadata:{preserve:'synthetic-ad-metadata'},lastlogin:123},
    {_id:S.nodeId,type:'node',domain:'console',name:S.hostname,meshid:S.groupId,
      links:{[escapeLinkKey(S.googleId)]:{rights:S.rights}},agent:{id:4,version:0},
      privateCertificate:'synthetic-private-agent-material',date:{$$date:1700000000000}},
    {_id:S.groupId,type:'mesh',domain:'console',name:'Original pilot',
      links:{[escapeLinkKey(S.recoveryId)]:{rights:131087}},creatorid:S.recoveryId},
    {_id:S.googleId,type:'user',domain:'console',name:'Old Google user',siteadmin:0,
      links:{[escapeLinkKey(S.nodeId)]:{rights:S.rights}},providerSecret:'synthetic-original-provider-state'},
    {_id:S.recoveryId,type:'user',domain:'console',name:'imran',siteadmin:0,
      links:{[escapeLinkKey(S.groupId)]:{rights:131087}},hash:'synthetic-password-hash',
      salt:'synthetic-password-salt',otpsecret:'synthetic-totp-material',otpkeys:{keys:[{p:1,u:false}]}},
    {_id:'node/console/other-pilot-node',type:'node',domain:'console',name:'ABIT-DEV-LINUX',
      meshid:S.groupId,agent:{id:6,version:0},links:{}},
    {_id:'LoginCookieEncryptionKey',type:'server',value:'synthetic-private-master-material'},
    {_id:'DatabaseIdentifier',value:'synthetic-original-database-identity'}
  ];
}
function raw(records=fixtureRecords(),indexes=INDEXES){
  return [...indexes,...records].map(x=>JSON.stringify(x)).join('\n')+'\n';
}
function granted(before){
  const snapshot=parseNativeSnapshot(before);
  for(const [id,target] of [[S.userId,S.nodeId],[S.nodeId,S.userId]]){
    const r=snapshot.records.get(id);r.links={...(r.links||{}),[escapeLinkKey(target)]:{rights:S.rights}};
  }
  return raw([...snapshot.records.values()],[...snapshot.indexes.values()].map(v=>({$$indexCreated:v})));
}
function plan(before=raw(),extra={}){
  return {schema:1,phase:'prepared',scope:clone(S),commit:COMMIT,runId:RUN,
    actor:'jimran@abitcons.com',actorUid:722237112,database:ROOT+'/meshcentral.db',
    native:inspectRecoveryScope(before),protectedHashes:{configuration:'c'.repeat(64)},
    nativeHashes:{native:'d'.repeat(64)},driverHashes:{driver:'e'.repeat(64)},ciSHA256:'f'.repeat(64),...extra};
}
function masked(){
  return Object.fromEntries(['abit-remote-gateway.service','abit-remote-mesh.service'].map(Id=>[Id,{
    Id,ActiveState:'inactive',SubState:'dead',MainPID:'0',LoadState:'masked',UnitFileState:'masked'
  }]));
}
function ci(extra={}){
  return {schema:1,phase:'verified',commit:COMMIT,runId:RUN,testExitCode:0,
    testSummary:{pass:490,fail:0},testFiles:['tests/abit-device-access-recovery.test.mjs'],
    verifyCurrentAdRequested:true,baseline:{provider:'ad-with-existing-google-migration',
      readOnly:true,activationPermitted:false},...extra};
}
function transactionFixture({before=raw(),shared={claimed:false},overrides={}}={}){
  const state={native:Buffer.from(before),backup:undefined,candidate:undefined,receipt:undefined,
    lockRaw:undefined,lockLost:false,replaceCount:0,offlineChecks:0,revalidations:0,events:[]};
  const p=plan(before);
  const ops={
    assertOffline(){state.offlineChecks++;state.events.push('offline');assertOfflineServiceStates(masked());},
    revalidate(){state.revalidations++;state.events.push('revalidate');},
    claimGlobalLock(evidence){
      if(shared.claimed)fail('GLOBAL_LOCK_ALREADY_EXISTS');
      shared.claimed=true;
      const lock={schema:1,nonce:'synthetic-unique-lock',actor:'jimran@abitcons.com',actorUid:722237112,
        scope:clone(S),planSHA256:PLAN_SHA,plan:PATHS.plan,receipt:PATHS.receipt,...evidence};
      state.lockRaw=wire(lock);
      return {identity:{nonce:lock.nonce,sha256:sha(state.lockRaw)},
        assertHeld(){if(state.lockLost)fail('MAINTENANCE_LOCK_CHANGED');}};
    },
    readNative:()=>Buffer.from(state.native),
    beginReceipt(record){
      if(state.receipt)fail('EXISTING_RECEIPT');
      state.receipt=clone(record);state.events.push('intent');
      return next=>{state.receipt=clone(next);state.events.push(next.phase);};
    },
    backup(bytes){state.backup=Buffer.from(bytes);state.events.push('backup');},
    async stage(bytes){state.candidate=Buffer.from(granted(bytes.toString('utf8')));state.events.push('stage');},
    readCandidate:()=>Buffer.from(state.candidate),
    replaceCandidate(){state.replaceCount++;state.native=Buffer.from(state.candidate);state.events.push('replace');},
    sync(){state.events.push('sync');},
    receiptHash:()=>sha(wire(state.receipt)),
    ...overrides
  };
  return {state,ops,p,shared,input:{plan:p,planSHA256:PLAN_SHA,approvalReference:'chat-explicit-dev02-access-approval'}};
}
function reconciliation(f,mode='--reconcile',overrides={}){
  return reconcileRecoveryArtifacts({planSHA256:PLAN_SHA,commit:COMMIT,runId:RUN,paths:PATHS,mode},{
    readLock:()=>Buffer.from(f.state.lockRaw),readCurrent:()=>Buffer.from(f.state.native),
    readReceipt:()=>wire(f.state.receipt),readBackup:()=>Buffer.from(f.state.backup),
    receiptPresent:()=>!!f.state.receipt,backupPresent:()=>!!f.state.backup,...overrides
  });
}

test('preview reads latest native records and tombstones without mutating input or requiring a datastore',()=>{
  const base=raw(),extra={_id:'temporary-record',value:'synthetic-temporary'};
  const supplied=base+JSON.stringify(extra)+'\n'+JSON.stringify({_id:extra._id,$$deleted:true})+'\n';
  const proof=inspectRecoveryScope(supplied);
  assert.equal(proof.recordCount,fixtureRecords().length);
  assert.equal(proof.authorizationSHA256,inspectRecoveryScope(base).authorizationSHA256);
  assert.equal(base,raw());
  assert.equal(proof.scope.rights,131080);
});
test('review binding ignores harmless presence records while preserving every execution-time record',()=>{
  const before=raw(),records=fixtureRecords();
  records.find(v=>v._id===S.nodeId).lastconnect=123456;
  records.push({_id:'agent-presence-fixture',type:'lastconnect',time:123456});
  const changed=raw(records);
  assert.equal(inspectRecoveryScope(before).authorizationSHA256,inspectRecoveryScope(changed).authorizationSHA256);
  assert.notEqual(inspectRecoveryScope(before).logicalSHA256,inspectRecoveryScope(changed).logicalSHA256);
  assert.equal(verifyRecoveryTransition(changed,granted(changed)).allOtherLogicalDataPreserved,true);
});
test('exact two-link transition preserves credentials, certificates, escaped links, indexes and other nodes',()=>{
  const before=raw(),after=granted(before),proof=verifyRecoveryTransition(before,after);
  assert.equal(proof.changedRecords,2);
  assert.equal(proof.changedLinks,2);
  const a=parseNativeSnapshot(before).records,b=parseNativeSnapshot(after).records;
  for(const id of [S.recoveryId,S.googleId,S.groupId,'LoginCookieEncryptionKey','node/console/other-pilot-node']){
    assert.deepEqual(b.get(id),a.get(id));
  }
  assert.equal(b.get(S.userId).siteadmin,0);
  assert.deepEqual(b.get(S.userId).links[escapeLinkKey(S.nodeId)],{rights:131080});
  assert.deepEqual(b.get(S.nodeId).links[escapeLinkKey(S.userId)],{rights:131080});
  assert.equal(escapeLinkKey('node/console/a$b.c,d%25'),'node/console/a%24b%2Ec%2Cd%2525');
});
test('preview rejects wrong AD identity, moved device, changed old grants and whole-group access',()=>{
  for(const change of [
    rows=>rows.find(v=>v._id===S.userId).email='someone@example.invalid',
    rows=>rows.find(v=>v._id===S.userId).siteadmin=4294967295,
    rows=>rows.find(v=>v._id===S.nodeId).name='A-DIFFERENT-SERVER',
    rows=>rows.find(v=>v._id===S.nodeId).meshid='mesh/console/another',
    rows=>rows.find(v=>v._id===S.googleId).links[escapeLinkKey(S.nodeId)].rights=4294967295,
    rows=>rows.find(v=>v._id===S.userId).links[escapeLinkKey(S.groupId)]={rights:131080}
  ]){
    const rows=fixtureRecords();change(rows);
    assert.throws(()=>inspectRecoveryScope(raw(rows)),AccessRecoveryError);
  }
});
test('existing or conflicting direct grants require reconciliation, including a one-sided link',()=>{
  for(const rights of [131080,4294967295,8]){
    const rows=fixtureRecords();
    rows.find(v=>v._id===S.userId).links[escapeLinkKey(S.nodeId)]={rights};
    assert.throws(()=>inspectRecoveryScope(raw(rows)),code('EXISTING_DIRECT_GRANT_REQUIRES_RECONCILIATION'));
  }
});
test('transition rejects every unrelated secret, role, node, group and index change',()=>{
  for(const mutate of [
    snap=>snap.records.get(S.recoveryId).hash='changed',
    snap=>snap.records.get(S.recoveryId).otpsecret='changed',
    snap=>snap.records.get('LoginCookieEncryptionKey').value='changed',
    snap=>snap.records.get(S.nodeId).privateCertificate='changed',
    snap=>snap.records.get(S.groupId).name='changed',
    snap=>snap.records.get('node/console/other-pilot-node').name='changed',
    snap=>snap.records.delete('DatabaseIdentifier'),
    snap=>snap.indexes.delete('email')
  ]){
    const before=raw(),snapshot=parseNativeSnapshot(granted(before));mutate(snapshot);
    const after=raw([...snapshot.records.values()],[...snapshot.indexes.values()].map(v=>({$$indexCreated:v})));
    assert.throws(()=>verifyRecoveryTransition(before,after),code('UNRELATED_NATIVE_DATA_CHANGED'));
  }
});
test('unsupported or TTL indexes are rejected before driver loading can alter semantics',()=>{
  for(const index of [
    {fieldName:'email',expireAfterSeconds:30},{fieldName:'unknown'},{fieldName:'type',unique:'false'}
  ]){
    assert.throws(()=>parseNativeSnapshot(raw(fixtureRecords(),[{$$indexCreated:index}])),code('UNSUPPORTED_NATIVE_INDEX'));
  }
});
test('service gate requires both effective masks and stopped main processes',()=>{
  assert.equal(assertOfflineServiceStates(masked()),true);
  for(const [key,value] of [['LoadState','loaded'],['UnitFileState','enabled'],['ActiveState','active'],
    ['SubState','running'],['MainPID','123']]){
    const states=masked();states['abit-remote-mesh.service'][key]=value;
    assert.throws(()=>assertOfflineServiceStates(states),code('EFFECTIVE_OFFLINE_MASK_REQUIRED'));
  }
  const states=masked();delete states['abit-remote-gateway.service'];
  assert.throws(()=>assertOfflineServiceStates(states),code('EFFECTIVE_OFFLINE_MASK_REQUIRED'));
});
test('recovery evidence accepts only exact AD-retained verified CI with its security test',()=>{
  assert.equal(validateRecoveryCi(ci(),{commit:COMMIT,runId:RUN}),true);
  for(const value of [
    ci({verifyCurrentAdRequested:false}),ci({phase:'started'}),ci({commit:'c'.repeat(40)}),
    ci({testExitCode:1}),ci({testSummary:{pass:490,fail:1}}),ci({testFiles:[]}),
    ci({baseline:{provider:'google',readOnly:true,activationPermitted:false}}),
    ci({baseline:{provider:'ad-with-existing-google-migration',readOnly:true,activationPermitted:true}})
  ]){
    assert.throws(()=>validateRecoveryCi(value,{commit:COMMIT,runId:RUN}),code('VERIFIED_AD_RECOVERY_CI_REQUIRED'));
  }
});
test('CLI refuses unreviewed paths, principals, broad rights, replay switches and missing approval',()=>{
  assert.equal(parseRecoveryArguments(['--inspect','--expected-commit',COMMIT,'--run-id',RUN]).mode,'--inspect');
  for(const args of [
    ['--apply','--expected-commit',COMMIT,'--run-id',RUN,'--reviewed-plan-sha256',PLAN_SHA],
    ['--prepare','--expected-commit',COMMIT,'--run-id',RUN,'--force','true'],
    ['--prepare','--expected-commit',COMMIT,'--run-id',RUN,'--database','/tmp/other'],
    ['--prepare','--expected-commit',COMMIT,'--run-id',RUN,'--rights','4294967295'],
    ['--prepare','--expected-commit',COMMIT,'--run-id',RUN,'--user','another']
  ])assert.throws(()=>parseRecoveryArguments(args),AccessRecoveryError);
});
test('transaction commits once, preserves full logical state and verifies from a fresh receipt',async()=>{
  const f=transactionFixture();
  const result=await executeRecoveryTransaction(f.input,f.ops);
  assert.equal(result.phase,'committed_verified');
  assert.equal(f.state.replaceCount,1);
  assert.equal(f.shared.claimed,true,'one-time maintenance ownership remains recorded');
  assert.equal(f.state.receipt.passwordOrMfaChanged,false);
  assert.equal(f.state.receipt.humanLoginClaimed,false);
  assert.equal(f.state.receipt.proof.changedRecords,2);
  assert.equal(f.state.offlineChecks,3);
  assert.equal(reconciliation(f,'--verify').phase,'device_access_verified');
});
test('running service and wrong reviewed target fail before any lock or backup',async()=>{
  const f=transactionFixture({overrides:{assertOffline(){fail('NATIVE_WRITER_RUNNING');}}});
  await assert.rejects(executeRecoveryTransaction(f.input,f.ops),code('NATIVE_WRITER_RUNNING'));
  assert.equal(f.shared.claimed,false);
  assert.equal(f.state.backup,undefined);
  const changed=transactionFixture();
  changed.input.plan.scope.userId='user/console/another';
  await assert.rejects(executeRecoveryTransaction(changed.input,changed.ops),code('REVIEWED_PLAN_INVALID'));
  assert.equal(changed.shared.claimed,false);
});
test('concurrent native change during staging prevents replacement and preserves the changed original',async()=>{
  const f=transactionFixture();
  f.ops.stage=async bytes=>{
    f.state.candidate=Buffer.from(granted(bytes.toString('utf8')));
    f.state.native=Buffer.from(bytes.toString('utf8')+JSON.stringify({_id:'concurrent-native-record',value:1})+'\n');
  };
  await assert.rejects(executeRecoveryTransaction(f.input,f.ops),code('NATIVE_DATABASE_CHANGED'));
  assert.equal(f.state.replaceCount,0);
  assert.equal(f.state.receipt.phase,'not_committed');
  assert.ok(f.state.native.toString().includes('concurrent-native-record'));
});
test('source change after commit_pending is caught before atomic replacement',async()=>{
  const f=transactionFixture();
  f.ops.revalidate=()=>{
    f.state.revalidations++;
    if(f.state.revalidations===3)fail('SOURCE_REVISION_MISMATCH');
  };
  await assert.rejects(executeRecoveryTransaction(f.input,f.ops),code('SOURCE_REVISION_MISMATCH'));
  assert.equal(f.state.replaceCount,0);
  assert.equal(f.state.receipt.phase,'not_committed');
});
test('crash before backup reconciles unchanged bytes without requiring receipt or backup contents',async()=>{
  const f=transactionFixture({overrides:{backup(){fail('BACKUP_CREATION_FAILED');}}});
  await assert.rejects(executeRecoveryTransaction(f.input,f.ops),code('BACKUP_CREATION_FAILED'));
  assert.equal(f.state.backup,undefined);
  const result=reconciliation(f,'--reconcile',{
    readReceipt(){throw new Error('Original-byte reconciliation must not read receipt');},
    readBackup(){throw new Error('Original-byte reconciliation must not read absent backup');}
  });
  assert.equal(result.phase,'reconciled_original_bytes');
  assert.equal(result.backupPresent,false);
  assert.equal(result.doNotReplay,true);
});
test('crash after global lock but before intent receipt is likewise reconciled read-only',async()=>{
  const f=transactionFixture({overrides:{beginReceipt(){fail('INTENT_CREATION_FAILED');}}});
  await assert.rejects(executeRecoveryTransaction(f.input,f.ops),code('INTENT_CREATION_FAILED'));
  assert.equal(f.state.receipt,undefined);
  assert.equal(reconciliation(f).phase,'reconciled_original_bytes');
  assert.equal(reconciliation(f).receiptPresent,false);
  assert.equal(f.shared.claimed,true);
});
test('partial backup cannot block proving unchanged original, and never proves a committed candidate',async()=>{
  const f=transactionFixture();
  f.ops.backup=bytes=>{f.state.backup=bytes.subarray(0,12);fail('PARTIAL_BACKUP_FAILURE');};
  await assert.rejects(executeRecoveryTransaction(f.input,f.ops),code('PARTIAL_BACKUP_FAILURE'));
  assert.equal(reconciliation(f).phase,'reconciled_original_bytes');
  f.state.native=Buffer.from(granted(raw()));
  f.state.receipt.candidateSHA256=sha(f.state.native);
  assert.throws(()=>reconciliation(f),code('BACKUP_CHANGED'));
});
test('failure after atomic replacement is outcome_unknown and cannot be claimed verified or replayed',async()=>{
  const f=transactionFixture();
  const replace=f.ops.replaceCandidate;
  f.ops.replaceCandidate=()=>{replace();fail('DISPATCH_REPLY_LOST');};
  await assert.rejects(executeRecoveryTransaction(f.input,f.ops),code('COMMIT_OUTCOME_REQUIRES_RECONCILIATION'));
  assert.equal(f.state.replaceCount,1);
  assert.equal(f.state.receipt.phase,'outcome_unverified');
  assert.equal(reconciliation(f).phase,'reconciled_candidate_bytes');
  assert.throws(()=>reconciliation(f,'--verify'),code('COMMITTED_RECEIPT_REQUIRED'));
  await assert.rejects(executeRecoveryTransaction(f.input,f.ops),AccessRecoveryError);
  assert.equal(f.state.replaceCount,1);
});
test('global lock excludes a second run ID while the first stage is in progress',async()=>{
  const shared={claimed:false},first=transactionFixture({shared}),second=transactionFixture({shared});
  second.input.plan.runId='12346';
  let release,started;
  const gate=new Promise(resolve=>{release=resolve;});
  const entered=new Promise(resolve=>{started=resolve;});
  const originalStage=first.ops.stage;
  first.ops.stage=async bytes=>{await originalStage(bytes);started();await gate;};
  const running=executeRecoveryTransaction(first.input,first.ops);
  await entered;
  await assert.rejects(executeRecoveryTransaction(second.input,second.ops),code('GLOBAL_LOCK_ALREADY_EXISTS'));
  assert.equal(second.state.backup,undefined);
  release();await running;
  assert.equal(first.state.replaceCount,1);
  assert.equal(second.state.replaceCount,0);
});
test('lost maintenance lock ownership stops before publication',async()=>{
  const f=transactionFixture(),originalStage=f.ops.stage;
  f.ops.stage=async bytes=>{await originalStage(bytes);f.state.lockLost=true;};
  await assert.rejects(executeRecoveryTransaction(f.input,f.ops),code('MAINTENANCE_LOCK_CHANGED'));
  assert.equal(f.state.replaceCount,0);
});
test('real pinned NeDB API stages two exact links and preserves typed dates and existing indexes',async t=>{
  const directory=fs.mkdtempSync(path.join(os.tmpdir(),'abit-access-recovery-fixture-'));
  t.after(()=>fs.rmSync(directory,{recursive:true,force:true}));
  const filename=path.join(directory,'native.candidate.db'),before=raw();
  fs.writeFileSync(filename,before,{mode:0o600});
  const require=createRequire(import.meta.url),fromMesh=createRequire(require.resolve('meshcentral/package.json'));
  assert.equal(fromMesh('@seald-io/nedb/package.json').version,'4.1.2');
  const Datastore=fromMesh('@seald-io/nedb');
  await stageNativeGrant(filename,Datastore);
  const after=fs.readFileSync(filename,'utf8');
  assert.equal(verifyRecoveryTransition(before,after).changedLinks,2);
  assertArtifactAbsent(filename+'~');
});
test('dangling compaction symlink is rejected before constructing a driver',{skip:process.platform==='win32'},async t=>{
  const directory=fs.mkdtempSync(path.join(os.tmpdir(),'abit-access-recovery-link-'));
  t.after(()=>fs.rmSync(directory,{recursive:true,force:true}));
  const filename=path.join(directory,'native.candidate.db'),target=path.join(directory,'absent-target');
  fs.writeFileSync(filename,raw(),{mode:0o600});
  fs.symlinkSync(target,filename+'~');
  assert.equal(fs.existsSync(filename+'~'),false,'fixture is genuinely dangling');
  assert.throws(()=>assertArtifactAbsent(filename+'~'),code('EXISTING_RECOVERY_REQUIRES_RECONCILIATION'));
  let constructed=0;
  class ForbiddenDriver{constructor(){constructed++;}}
  await assert.rejects(stageNativeGrant(filename,ForbiddenDriver),code('EXISTING_RECOVERY_REQUIRES_RECONCILIATION'));
  assert.equal(constructed,0);
  assert.equal(fs.existsSync(target),false);
});

test('native writer scan covers file, directory, module, eval and private-datapath entry points',()=>{
  for(const argv of [
    ['/usr/bin/node','/repo/scripts/abit-mesh-start.mjs'],
    ['/usr/bin/node','/repo/node_modules/meshcentral/meshcentral.js'],
    ['/usr/bin/node','node_modules/meshcentral'],
    ['node','meshcentral','--datapath',ROOT],
    ['node','-e',"require('meshcentral').CreateMeshCentral()"],
    ['node24','unreviewed-wrapper.js','--datapath='+ROOT]
  ])assert.equal(isKnownNativeWriterCommand(argv.join('\0')),true,argv[1]);
  assert.equal(isKnownNativeWriterCommand(['/usr/bin/node','/repo/scripts/abit-device-access-recovery.mjs'].join('\0')),false);
  assert.equal(isKnownNativeWriterCommand(['/usr/bin/node','/repo/src/unrelated-server.js'].join('\0')),false);
});


test('DEV-02 maintenance allows terminal jobs only or the exact approved retained row fingerprint',()=>{
  assert.equal(validateDev02RetainedJobs([]),null);
  assert.equal(validateDev02RetainedJobs([{state:'completed'}]),null);
  for(const state of ['running','queued','outcome_unknown'])assert.throws(()=>validateDev02RetainedJobs([{id:'unrelated',state}]),code('UNFINISHED_REMOTE_JOBS'));
  const identity={id:'10b3dcbc-5dbe-40a2-a1a7-ec2cb0eec656',kind:'file_write',state:'outcome_unknown',request_id:'intermarket-gl-sid-20261218-bundle-001-v1',request_hash:'6ff826dd45ee5255e5446935e39dbec4050994949e2e5b3a7c03b12431177756',expires_at:1797541671546,finished_at:null};
  assert.throws(()=>validateDev02RetainedJobs([identity]),code('UNFINISHED_JOB_STATE_CHANGED'));
  assert.throws(()=>validateDev02RetainedJobs([identity,{id:'another',state:'running'}]),code('UNFINISHED_REMOTE_JOBS'));
});
