import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync} from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {createHash} from 'node:crypto';
import {RemoteJobStore} from '../src/abit-remote-jobs.mjs';
import {RemoteService,approvedLinuxPrelaunchMissing} from '../src/abit-remote-service.mjs';

async function until(fn,timeout=3000){const until=Date.now()+timeout;while(Date.now()<until){const value=fn();if(value)return value;await new Promise(r=>setTimeout(r,10));}throw new Error('Timed out waiting for fixture');}
function fixture({staged=false}={}){
  const directory=mkdtempSync(path.join(os.tmpdir(),'abit-service-')),ctx={userId:'user/console/alice',meshCookie:'fixture'};
  const jobs=new RemoteJobStore({dbPath:path.join(directory,'jobs.sqlite'),keyFile:path.join(directory,'jobs.key')});
  const records=new Map(),launches=[],operations=[],devices=[{_id:'node/console/one',osdesc:'Windows',conn:1}];
  let onLaunch,onCancel,onPrepare,onWrite;
  const prepareCalls=[],fileWrites=[],uploads=new Map();
  const stagedFiles=[{kind:'runtime',name:'runtime.cjs',content:'fixture runtime'},{kind:'request',name:'request.json',content:'fixture request'}]
    .map(file=>({...file,sha256:createHash('sha256').update(file.content).digest('hex')}));
  const envelopeFactory=p=>({command:'launch:'+p.jobId,statusCommand:'status:'+p.jobId,cancelCommand:'cancel:'+p.jobId,parse:JSON.parse,
    ...(staged?{staged:true,prepareCommand:'prepare:'+p.jobId,parsePrepare:JSON.parse,stagedFiles}:{} )});
  const meshFactory=()=>({
    async connect(){return {_id:ctx.userId};},async listDevices(){return devices;},close(){},
    async runCommand({command}){
      operations.push(command);const [action,id]=command.split(':');
      if(action==='prepare'){
        prepareCalls.push(id);
        const directory=path.win32.join('C:\\private',id);
        const prepared={status:'prepared',code:'PREPARED',directory,files:stagedFiles.map(file=>({...file,path:path.win32.join(directory,file.name),currentSha256:uploads.get(path.win32.join(directory,file.name))??null}))};
        return {output:JSON.stringify(onPrepare?await onPrepare(prepared,id,prepareCalls.filter(value=>value===id).length):prepared)};
      }
      if(action==='launch'){
        launches.push(id);const record={status:'running',code:'ACCEPTED',output:'',exitCode:null};records.set(id,record);
        if(onLaunch)return {output:JSON.stringify(await onLaunch(record,id))};
      }
      if(action==='cancel'){
        if(onCancel)return {output:JSON.stringify(await onCancel(records.get(id),id))};
        records.set(id,{status:'cancelled',code:'CANCELLED',output:'',exitCode:null});
      }
      return {output:JSON.stringify(records.get(id)||{status:'outcome_unknown',code:'NOT_FOUND',output:''})};
    },
    async writeFile(input){
      fileWrites.push(input);
      if(onWrite)await onWrite(input);
      uploads.set(path.win32.join(input.path.directory,input.path.name),createHash('sha256').update(input.data).digest('hex'));
    }
  });
  const service=new RemoteService({jobs,meshFactory,envelopeFactory});service.pollIntervalMs=5;
  const submit=(request,command='fixture')=>service.submitShell(ctx,{device_id:devices[0]._id,request_id:request,command,timeout_ms:1000});
  return {ctx,jobs,service,records,launches,operations,devices,submit,prepareCalls,fileWrites,set onLaunch(value){onLaunch=value;},set onCancel(value){onCancel=value;},set onPrepare(value){onPrepare=value;},set onWrite(value){onWrite=value;},
    async close(){await service.stop();jobs.close();rmSync(directory,{recursive:true,force:true});}};
}
test('duplicate client retry dispatches only once and preserves terminal result',async()=>{
  const f=fixture();try{
    f.onLaunch=async record=>({...record,status:'completed',code:'OK',exitCode:0,output:'done'});
    const a=await f.submit('duplicate-001'),b=await f.submit('duplicate-001');
    assert.equal(a.jobId,b.jobId);await f.service.waitForIdle();assert.equal(f.launches.length,1);
    assert.equal(f.jobs.get(f.ctx.userId,a.jobId).result.output,'done');
    await assert.rejects(f.submit('duplicate-001','different'),error=>error.code==='REQUEST_CONFLICT');
  }finally{await f.close();}
});
test('commands on one device serialize and queued cancellation never dispatches',async()=>{
  const f=fixture();try{
    const a=await f.submit('sequence-001');
    await until(()=>f.launches.length===1);
    const b=await f.submit('sequence-002');
    assert.equal(f.launches.length,1);
    await f.service.cancelJob(f.ctx,b.jobId);
    assert.equal(f.jobs.get(f.ctx.userId,b.jobId).state,'cancelled');
    f.records.set(a.jobId,{status:'completed',code:'OK',exitCode:0,output:''});
    await f.service.waitForIdle();assert.deepEqual(f.launches,[a.jobId]);
  }finally{await f.close();}
});
test('uncertain dispatch blocks subsequent commands until receipt-only reconciliation',async()=>{
  const f=fixture();try{
    f.onLaunch=async()=>{throw Object.assign(new Error('Connection lost after dispatch'),{code:'OUTCOME_UNKNOWN'});};
    const a=await f.submit('unknown-0001');await f.service.waitForIdle();
    assert.equal(f.jobs.get(f.ctx.userId,a.jobId).state,'outcome_unknown');
    const b=await f.submit('unknown-0002');await f.service.waitForIdle();
    assert.equal(f.jobs.get(f.ctx.userId,b.jobId).state,'rejected');assert.equal(f.launches.length,1);
    f.records.set(a.jobId,{status:'completed',code:'OK',exitCode:0,output:'receipt says completed'});
    await f.service.reconcileJob(f.ctx,a.jobId);assert.equal(f.launches.length,1);
    assert.equal(f.operations.at(-1),'status:'+a.jobId);
    f.onLaunch=async record=>({...record,status:'completed',code:'OK',exitCode:0});
    const c=await f.submit('unknown-0003');await f.service.waitForIdle();
    assert.equal(f.jobs.get(f.ctx.userId,c.jobId).state,'completed');assert.equal(f.launches.length,2);
  }finally{await f.close();}
});
test('running cancellation is confirmed only by a target receipt',async()=>{
  const f=fixture();try{
    const a=await f.submit('cancel-00001');await until(()=>f.launches.length===1);
    const request=await f.service.cancelJob(f.ctx,a.jobId);
    assert.ok(['cancel_requested','cancelled'].includes(request.state));
    await f.service.waitForIdle();assert.equal(f.jobs.get(f.ctx.userId,a.jobId).state,'cancelled');
    assert.ok(f.operations.includes('cancel:'+a.jobId));
  }finally{await f.close();}
});
test('cancellation while launcher acknowledgement is pending is sent once after the receipt',async()=>{
  const f=fixture();let release;
  const acknowledgement=new Promise(resolve=>{release=resolve;});
  try{
    f.onLaunch=async record=>{await acknowledgement;return record;};
    const job=await f.submit('cancel-launch-001');
    await until(()=>f.launches.length===1);
    assert.equal(f.jobs.get(f.ctx.userId,job.jobId).result.code,'DISPATCHING');
    const requested=await f.service.cancelJob(f.ctx,job.jobId);
    assert.equal(requested.state,'cancel_requested');
    await f.service.cancelJob(f.ctx,job.jobId);
    assert.equal((await f.service.reconcileJob(f.ctx,job.jobId)).state,'cancel_requested');
    assert.equal(f.operations.filter(command=>command.startsWith('status:')).length,0,'Reconciliation must not compete with the live launcher');
    assert.equal(f.operations.filter(command=>command.startsWith('cancel:')).length,0,'Cancel must not compete with the pending launcher for the agent slot');
    release();
    await f.service.waitForIdle();
    assert.equal(f.jobs.get(f.ctx.userId,job.jobId).state,'cancelled');
    assert.deepEqual(f.launches,[job.jobId]);
    assert.equal(f.operations.filter(command=>command==='cancel:'+job.jobId).length,1);
  }finally{release();await f.close();}
});
test('receipt-only reconciliation preserves pending cancellation until target exit',async()=>{
  const f=fixture();try{
    f.onLaunch=async()=>{throw Object.assign(new Error('Lost launch response'),{code:'OUTCOME_UNKNOWN'});};
    const job=await f.submit('cancel-orphan-001');await f.service.waitForIdle();
    assert.equal(f.jobs.get(f.ctx.userId,job.jobId).state,'outcome_unknown');
    f.onCancel=async record=>({...record,status:'cancel_requested',code:'CANCEL_REQUESTED'});
    assert.equal((await f.service.cancelJob(f.ctx,job.jobId)).state,'cancel_requested');
    const waiting=await f.service.reconcileJob(f.ctx,job.jobId);
    assert.equal(waiting.state,'cancel_requested');
    assert.equal(waiting.result.status,'running');
    f.records.set(job.jobId,{status:'cancelled',code:'CANCELLED',output:'',exitCode:null});
    assert.equal((await f.service.reconcileJob(f.ctx,job.jobId)).state,'cancelled');
    assert.equal(f.launches.length,1);
    assert.equal(f.operations.filter(command=>command==='cancel:'+job.jobId).length,1);
  }finally{await f.close();}
});
test('cancellation during private staging never dispatches the original command',async()=>{
  const f=fixture();let release;
  const staging=new Promise(resolve=>{release=resolve;});
  const originalFactory=f.service.envelopeFactory;
  f.service.envelopeFactory=parameters=>({...originalFactory(parameters),staged:true});
  f.service.stageEnvelope=async()=>{await staging;};
  try{
    const job=await f.submit('cancel-staging-001');
    await until(()=>f.jobs.get(f.ctx.userId,job.jobId).result?.code==='PREPARING');
    assert.equal((await f.service.cancelJob(f.ctx,job.jobId)).state,'cancel_requested');
    release();await f.service.waitForIdle();
    assert.equal(f.jobs.get(f.ctx.userId,job.jobId).state,'cancelled');
    assert.equal(f.launches.length,0);assert.equal(f.operations.length,0);
  }finally{release();await f.close();}
});
test('gateway shutdown does not rerun or invent completion of a running target',async()=>{
  const f=fixture();try{
    const a=await f.submit('shutdown-001');await until(()=>f.launches.length===1);
    await f.service.stop();const job=f.jobs.get(f.ctx.userId,a.jobId);
    assert.equal(job.state,'outcome_unknown');assert.equal(job.result.code,'GATEWAY_STOPPING');
    assert.equal(f.launches.length,1);
  }finally{await f.close();}
});


for(const scenario of [
  {name:'prepare transport',code:'OUTCOME_UNKNOWN',prepare:()=>{throw Object.assign(new Error('Preparation response lost'),{code:'OUTCOME_UNKNOWN',outcome:'unknown'});}},
  {name:'prepare receipt',code:'NO_RESULT',prepare:()=>({status:'outcome_unknown',code:'NO_RESULT'})},
  {name:'upload transport',code:'OUTCOME_UNKNOWN',write:()=>{throw Object.assign(new Error('Upload acknowledgement lost'),{code:'OUTCOME_UNKNOWN',outcome:'unknown'});}},
  {name:'verification transport',code:'OUTCOME_UNKNOWN',prepare:(prepared,_id,count)=>{if(count===2)throw Object.assign(new Error('Verification response lost'),{code:'OUTCOME_UNKNOWN',outcome:'unknown'});return prepared;}},
  {name:'verification receipt',code:'INVALID_PREPARE_RESULT',prepare:(prepared,_id,count)=>count===2?{status:'outcome_unknown',code:'INVALID_PREPARE_RESULT'}:prepared},
]){
  test(scenario.name+' uncertainty stays fenced without launching the original command',async()=>{
    const f=fixture({staged:true});try{
      f.onPrepare=scenario.prepare;f.onWrite=scenario.write;
      const job=await f.submit('staging-uncertain-001');await f.service.waitForIdle();
      const result=f.jobs.get(f.ctx.userId,job.jobId);
      assert.equal(result.state,'outcome_unknown');assert.equal(result.terminal,false);assert.equal(result.reconciliationRequired,true);
      assert.equal(result.finishedAt,null);assert.equal(result.result.code,scenario.code);
      assert.equal(result.result.phase,'staging');assert.equal(result.result.originalCommandDispatchAttempted,false);
      assert.equal(f.launches.length,0);
      const operationCount=f.operations.length,writeCount=f.fileWrites.length;
      assert.equal((await f.submit('staging-uncertain-001')).jobId,job.jobId);
      const blocked=await f.submit('staging-uncertain-002');await f.service.waitForIdle();
      assert.equal(f.jobs.get(f.ctx.userId,blocked.jobId).result.code,'DEVICE_UNCERTAIN');
      assert.equal(f.operations.length,operationCount);assert.equal(f.fileWrites.length,writeCount);
      const reconciled=await f.service.reconcileJob(f.ctx,job.jobId);
      assert.equal(reconciled.state,'outcome_unknown');assert.equal(reconciled.result.code,'NOT_FOUND');
      assert.equal(reconciled.result.originalCommandDispatchAttempted,false);
      assert.equal(f.operations.at(-1),'status:'+job.jobId);
      assert.equal(f.launches.length,0);assert.equal(f.fileWrites.length,writeCount);
    }finally{await f.close();}
  });
}
test('uncertain staging takes precedence over pending pre-launch cancellation',async()=>{
  const f=fixture({staged:true});let release;
  const pending=new Promise(resolve=>{release=resolve;});
  f.onPrepare=async()=>{await pending;throw Object.assign(new Error('Lost prepare response'),{code:'OUTCOME_UNKNOWN',outcome:'unknown'});};
  try{
    const job=await f.submit('uncertain-stage-cancel');
    await until(()=>f.prepareCalls.length===1);
    assert.equal((await f.service.cancelJob(f.ctx,job.jobId)).state,'cancel_requested');
    release();await f.service.waitForIdle();
    const result=f.jobs.get(f.ctx.userId,job.jobId);
    assert.equal(result.state,'outcome_unknown');assert.equal(result.terminal,false);
    assert.equal(result.result.originalCommandDispatchAttempted,false);
    assert.equal(f.launches.length,0);assert.equal(f.operations.filter(command=>command.startsWith('cancel:')).length,0);
  }finally{release();await f.close();}
});
test('known preflight and preparation failures remain terminal rejections',async()=>{
  for(const phase of ['validation','staging']){
    const f=fixture({staged:true});try{
      if(phase==='validation')f.devices[0].conn=0;
      else f.onPrepare=()=>({status:'rejected',code:'STAGING_PERMISSIONS'});
      const job=await f.submit('known-rejection-'+phase);await f.service.waitForIdle();
      const result=f.jobs.get(f.ctx.userId,job.jobId);
      assert.equal(result.state,'rejected');assert.equal(result.terminal,true);assert.equal(result.reconciliationRequired,false);
      assert.equal(result.result.phase,phase);assert.equal(result.result.originalCommandDispatchAttempted,false);
      assert.equal(f.launches.length,0);assert.equal(f.jobs.hasUnresolvedJob(job.deviceId,'other-job'),false);
    }finally{await f.close();}
  }
});
test('an initial launcher rejection remains terminal and is never relaunched',async()=>{
  const f=fixture();try{
    f.onLaunch=()=>({status:'rejected',code:'NODE_RUNTIME_INVALID',output:''});
    const job=await f.submit('known-launch-rejection');await f.service.waitForIdle();
    const result=f.jobs.get(f.ctx.userId,job.jobId);
    assert.equal(result.state,'rejected');assert.equal(result.result.phase,'launch');
    assert.equal(result.result.originalCommandDispatchAttempted,true);
    const operations=f.operations.length;
    assert.equal((await f.service.reconcileJob(f.ctx,job.jobId)).state,'rejected');
    assert.equal(f.operations.length,operations);assert.equal(f.launches.length,1);
  }finally{await f.close();}
});
test('a live status helper rejection cannot finalize the original command',async()=>{
  const f=fixture();try{
    f.onLaunch=(record,id)=>{f.records.set(id,{status:'rejected',code:'NODE_REQUIRED',output:''});return record;};
    const job=await f.submit('live-status-rejection');await f.service.waitForIdle();
    const result=f.jobs.get(f.ctx.userId,job.jobId);
    assert.equal(result.state,'outcome_unknown');assert.equal(result.terminal,false);
    assert.equal(result.result.status,'outcome_unknown');assert.equal(result.result.inspectionStatus,'rejected');
    assert.equal(result.result.code,'NODE_REQUIRED');assert.equal(result.result.phase,'status');
    assert.equal(result.result.originalCommandDispatchAttempted,true);
    assert.equal(f.jobs.hasUnresolvedJob(job.deviceId,'other-job'),true);assert.equal(f.launches.length,1);
  }finally{await f.close();}
});
test('a live cancellation helper rejection remains unresolved',async()=>{
  const f=fixture();try{
    f.onCancel=()=>({status:'rejected',code:'JOB_CONFLICT',output:''});
    const job=await f.submit('live-cancel-rejection');await until(()=>f.launches.length===1);
    await f.service.cancelJob(f.ctx,job.jobId);await f.service.waitForIdle();
    const result=f.jobs.get(f.ctx.userId,job.jobId);
    assert.equal(result.state,'outcome_unknown');assert.equal(result.terminal,false);
    assert.equal(result.result.code,'JOB_CONFLICT');assert.equal(result.result.phase,'cancel');
    assert.equal(result.result.inspectionStatus,'rejected');assert.equal(f.launches.length,1);
    assert.equal(f.operations.filter(command=>command==='cancel:'+job.jobId).length,1);
  }finally{await f.close();}
});
test('reconciliation and detached cancellation helper rejections retain the fence',async()=>{
  const f=fixture();try{
    f.onLaunch=()=>{throw Object.assign(new Error('Lost launcher response'),{code:'OUTCOME_UNKNOWN',outcome:'unknown'});};
    const job=await f.submit('inspection-rejections');await f.service.waitForIdle();
    f.records.set(job.jobId,{status:'rejected',code:'NODE_RUNTIME_INVALID',output:''});
    const status=await f.service.reconcileJob(f.ctx,job.jobId);
    assert.equal(status.state,'outcome_unknown');assert.equal(status.result.inspectionStatus,'rejected');
    assert.equal(status.result.originalCommandDispatchAttempted,true);
    f.onCancel=()=>({status:'rejected',code:'JOB_CONFLICT',output:''});
    const cancelled=await f.service.cancelJob(f.ctx,job.jobId);
    assert.equal(cancelled.state,'outcome_unknown');assert.equal(cancelled.result.cancellationConfirmed,false);
    assert.equal(cancelled.result.phase,'cancel');assert.equal(cancelled.result.inspectionStatus,'rejected');
    assert.equal(f.jobs.hasUnresolvedJob(job.deviceId,'other-job'),true);assert.equal(f.launches.length,1);
    f.records.set(job.jobId,{status:'completed',code:'OK',exitCode:0,output:'verified completion'});
    assert.equal((await f.service.reconcileJob(f.ctx,job.jobId)).state,'completed');
    assert.equal(f.launches.length,1);
  }finally{await f.close();}
});
test('legacy rejection normalization permits only receipt inspection and never requeues',async()=>{
  const f=fixture();try{
    const job=f.jobs.create({ownerId:f.ctx.userId,deviceId:f.devices[0]._id,requestId:'legacy-unknown-001',kind:'shell',
      parameters:{command:'legacy command',shell:'powershell',platform:'win32',timeoutMs:1000,maxOutputBytes:131072,journalDirectory:f.service.journalDirectory}}).job;
    f.jobs.transition(f.ctx.userId,job.jobId,'running');
    f.jobs.transition(f.ctx.userId,job.jobId,'rejected',{code:'OUTCOME_UNKNOWN',message:'Legacy transport response lost'});
    f.jobs.restoreLegacyUncertainty();
    const pending=await f.service.reconcileJob(f.ctx,job.jobId);
    assert.equal(pending.state,'outcome_unknown');assert.equal(pending.result.code,'NOT_FOUND');
    assert.equal(Object.hasOwn(pending.result,'originalCommandDispatchAttempted'),false,'Legacy records must not invent dispatch evidence');
    assert.deepEqual(f.operations,['status:'+job.jobId]);assert.equal(f.launches.length,0);
    const blocked=await f.submit('legacy-blocked-001');await f.service.waitForIdle();
    assert.equal(f.jobs.get(f.ctx.userId,blocked.jobId).result.code,'DEVICE_UNCERTAIN');
    assert.deepEqual(f.operations,['status:'+job.jobId]);
    f.records.set(job.jobId,{status:'completed',code:'OK',exitCode:0,output:'existing target receipt'});
    assert.equal((await f.service.reconcileJob(f.ctx,job.jobId)).state,'completed');
    assert.equal(f.launches.length,0);
  }finally{await f.close();}
});

test('only exact approved Linux acceptance job can close on fresh missing receipt with no dispatch',()=>{
 const ctx={userId:'user/console/~ad:S-1-5-21-2761477701-903393555-3608614079-34117'};
 const job={jobId:'7da1f93b-35ef-4344-8b6c-ffcdacea501a',deviceId:'node/console/CQ96Xslzn8wJfOpwMwGJaYvl5Y5gEb464yh1Yfu4i3tnYo59PqSnFCjj9Yb$6OlP',requestId:'linux-ad-grant-11317-hostname-verify',kind:'shell',state:'outcome_unknown',result:{originalCommandDispatchAttempted:false}};
 const parameters={platform:'linux'},result={schema:1,jobId:job.jobId,originalCommandDispatchAttempted:false,status:'outcome_unknown',code:'NOT_FOUND',exitCode:null,startedAt:null,finishedAt:null};
 assert.equal(approvedLinuxPrelaunchMissing(ctx,job,parameters,result),true);
 for(const patch of [{originalCommandDispatchAttempted:true},{code:'NO_RESULT'},{startedAt:'time'},{jobId:'other'},{status:'running'}]) assert.equal(approvedLinuxPrelaunchMissing(ctx,job,parameters,{...result,...patch}),false);
 for(const patch of [{jobId:'other'},{kind:'file_write'},{result:{}},{result:{originalCommandDispatchAttempted:true}}])assert.equal(approvedLinuxPrelaunchMissing(ctx,{...job,...patch},parameters,result),false);
 assert.equal(approvedLinuxPrelaunchMissing({userId:'other'},job,parameters,result),false);
});

function rdpFixture() {
  const f=fixture({staged:true});
  f.ctx.userId='user/console/~ad:S-1-5-21-2761477701-903393555-3608614079-34117';
  f.devices[0]._id='node/console/mkuXKXSggqQa1G0zZq9yW3NzFWVPfQQM4ULd@23@284gYvbNdkp1wRbN5g3aiiu1';
  const factory=f.service.envelopeFactory;
  f.service.envelopeFactory=p=>({...factory(p),requestHash:'a'.repeat(64)});
  return f;
}
function missingReceipt(id) {
  return {jobId:id,schema:1,requestHash:'a'.repeat(64),status:'outcome_unknown',code:'NOT_FOUND',
    replayed:false,output:'',outputTruncated:false,exitCode:null,startedAt:null,finishedAt:null,
    receiptPath:path.win32.join(String.raw`C:\Windows\system32\config\systemprofile\.abit-remote\jobs`,id+'.json')};
}
for(const patch of [null,{code:'NO_RESULT'},{startedAt:'date'},{receiptPath:'other'},{jobId:'different'},{requestHash:'b'.repeat(64)},{replayed:true}]) {
  test('RDP-FBR staging inspection '+JSON.stringify(patch),async()=>{
    const f=rdpFixture();
    try {
      f.onPrepare=(_,id)=>{
        f.records.set(id,{...missingReceipt(id),...patch});
        return {status:'outcome_unknown',code:'NO_RESULT'};
      };
      const job=await f.submit('rdp-staging-loss');
      await f.service.waitForIdle();
      const result=f.jobs.get(f.ctx.userId,job.jobId);
      assert.equal(result.state,patch?'outcome_unknown':'rejected');
      if(!patch)assert.equal(result.result.code,'VERIFIED_NEVER_DISPATCHED');
      assert.deepEqual(f.operations,['prepare:'+job.jobId,'status:'+job.jobId]);
      assert.equal((await f.submit('rdp-staging-loss')).jobId,job.jobId);
      f.onPrepare=undefined;
      f.onLaunch=()=>({status:'completed',code:'OK',exitCode:0,output:''});
      const next=await f.submit('rdp-fresh-check');
      await f.service.waitForIdle();
      assert.deepEqual(f.launches,patch?[]:[next.jobId]);
      assert.equal(f.jobs.get(f.ctx.userId,next.jobId).result.code,patch?'DEVICE_UNCERTAIN':'OK');
    } finally {await f.close();}
  });
}
test('RDP-FBR launch uncertainty remains blocked even with matching missing receipt',async()=>{
  const f=rdpFixture();
  try {
    f.onLaunch=(_,id)=>{f.records.set(id,missingReceipt(id));throw Object.assign(new Error('lost'),{code:'OUTCOME_UNKNOWN'});};
    const j=await f.submit('rdp-launch-loss');
    await f.service.waitForIdle();
    assert.equal((await f.service.reconcileJob(f.ctx,j.jobId)).state,'outcome_unknown');
    assert.deepEqual(f.launches,[j.jobId]);
  } finally {await f.close();}
});
