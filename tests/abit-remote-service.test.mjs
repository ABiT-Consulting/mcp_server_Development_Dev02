import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync} from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {RemoteJobStore} from '../src/abit-remote-jobs.mjs';
import {RemoteService} from '../src/abit-remote-service.mjs';

async function until(fn,timeout=3000){const until=Date.now()+timeout;while(Date.now()<until){const value=fn();if(value)return value;await new Promise(r=>setTimeout(r,10));}throw new Error('Timed out waiting for fixture');}
function fixture(){
  const directory=mkdtempSync(path.join(os.tmpdir(),'abit-service-')),ctx={userId:'user/console/alice',meshCookie:'fixture'};
  const jobs=new RemoteJobStore({dbPath:path.join(directory,'jobs.sqlite'),keyFile:path.join(directory,'jobs.key')});
  const records=new Map(),launches=[],operations=[],devices=[{_id:'node/console/one',osdesc:'Windows',conn:1}];
  let onLaunch,onCancel;
  const envelopeFactory=p=>({command:'launch:'+p.jobId,statusCommand:'status:'+p.jobId,cancelCommand:'cancel:'+p.jobId,parse:JSON.parse});
  const meshFactory=()=>({
    async connect(){return {_id:ctx.userId};},async listDevices(){return devices;},close(){},
    async runCommand({command}){
      operations.push(command);const [action,id]=command.split(':');
      if(action==='launch'){
        launches.push(id);const record={status:'running',code:'ACCEPTED',output:'',exitCode:null};records.set(id,record);
        if(onLaunch)return {output:JSON.stringify(await onLaunch(record,id))};
      }
      if(action==='cancel'){
        if(onCancel)return {output:JSON.stringify(await onCancel(records.get(id),id))};
        records.set(id,{status:'cancelled',code:'CANCELLED',output:'',exitCode:null});
      }
      return {output:JSON.stringify(records.get(id)||{status:'outcome_unknown',code:'NOT_FOUND',output:''})};
    }
  });
  const service=new RemoteService({jobs,meshFactory,envelopeFactory});service.pollIntervalMs=5;
  const submit=(request,command='fixture')=>service.submitShell(ctx,{device_id:devices[0]._id,request_id:request,command,timeout_ms:1000});
  return {ctx,jobs,service,records,launches,operations,devices,submit,set onLaunch(value){onLaunch=value;},set onCancel(value){onCancel=value;},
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
