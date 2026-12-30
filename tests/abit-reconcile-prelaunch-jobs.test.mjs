import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import path from 'node:path';
import {RemoteJobStore} from '../src/abit-remote-jobs.mjs';
import {buildCommandEnvelope} from '../src/abit-command-envelope.mjs';
import {reconcileVerifiedJobs} from '../scripts/abit-reconcile-prelaunch-jobs.mjs';
function fixture(t){
 const dir=mkdtempSync(path.join(tmpdir(),'abit-prelaunch-test-'));let now=100000000;
 const store=new RemoteJobStore({dbPath:path.join(dir,'jobs.sqlite'),keyFile:path.join(dir,'jobs.key'),now:()=>now});
 t.after(()=>{store.close();rmSync(dir,{recursive:true,force:true});});
 const owner='synthetic-owner', scope=[];
 for(const kind of ['file_write','shell']){
  const parameters={command:'Write-Output test',shell:'powershell',platform:'win32',timeoutMs:1000,maxOutputBytes:1024,journalDirectory:'~/.abit-remote/jobs'};
  const {job}=store.create({ownerId:owner,deviceId:'node/fixture/'+kind,requestId:'fixture-'+kind,kind,parameters,queueTtlMs:100});
  const env=buildCommandEnvelope({jobId:job.jobId,...parameters,staged:true});
  store.transition(owner,job.jobId,'running');
  store.transition(owner,job.jobId,'outcome_unknown',{schema:1,jobId:job.jobId,requestHash:env.requestHash,status:'outcome_unknown',code:'NOT_FOUND',phase:'status',originalCommandDispatchAttempted:false,replayed:false,exitCode:null,startedAt:null,finishedAt:null,output:'',receiptPath:env.receiptPath});
  const row=store.row(owner,job.jobId);scope.push({id:row.id,device:row.device_id,kind,requestId:row.request_id,requestHash:row.request_hash});
 }
 now+=1000;return {store,owner,scope,now};
}
test('two verified prelaunch receipts close atomically as rejected with audit, never completed',t=>{
 const {store,owner,scope,now}=fixture(t);const result=reconcileVerifiedJobs(store,scope,owner,now);
 assert.equal(result.length,2);for(const x of result){assert.equal(x.code,'VERIFIED_NEVER_DISPATCHED');assert.equal(x.state,'rejected');}
 assert.equal(store.auditLog(owner).filter(x=>x.event==='job.prelaunch_reconciled').length,2);
});
test('dispatch evidence mismatch rolls back both and an unrelated unfinished job blocks closure',t=>{
 const {store,owner,scope,now}=fixture(t);const j=store.get(owner,scope[1].id);
 store.transition(owner,j.jobId,'outcome_unknown',{...j.result,originalCommandDispatchAttempted:true});
 assert.throws(()=>reconcileVerifiedJobs(store,scope,owner,now),{code:'PRELAUNCH_RECEIPT_UNVERIFIED'});
 for(const x of scope)assert.equal(store.get(owner,x.id).state,'outcome_unknown');
 store.create({ownerId:owner,deviceId:'node/other',requestId:'other-request',kind:'shell',parameters:{}});
 assert.throws(()=>reconcileVerifiedJobs(store,scope,owner,now),{code:'OTHER_UNFINISHED_JOBS_OR_CHANGED_SCOPE'});
});

test('approved explicit Windows LocalSystem receipt path matches only the exact device receipt',t=>{
 const {store,owner,scope,now}=fixture(t);
 for(const expected of scope){
  const j=store.get(owner,expected.id);
  expected.receiptPath=path.win32.join(String.raw`C:\Windows\system32\config\systemprofile\.abit-remote\jobs`,expected.id+'.json');
  store.transition(owner,expected.id,'outcome_unknown',{...j.result,receiptPath:expected.receiptPath});
 }
 const j=store.get(owner,scope[1].id);
 store.transition(owner,j.jobId,'outcome_unknown',{...j.result,receiptPath:path.win32.join(String.raw`C:\Other\.abit-remote\jobs`,j.jobId+'.json')});
 assert.throws(()=>reconcileVerifiedJobs(store,scope,owner,now),{code:'PRELAUNCH_RECEIPT_UNVERIFIED'});
 for(const x of scope)assert.equal(store.get(owner,x.id).state,'outcome_unknown');
 store.transition(owner,j.jobId,'outcome_unknown',{...j.result,receiptPath:scope[1].receiptPath});
 assert.equal(reconcileVerifiedJobs(store,scope,owner,now).length,2);
});
