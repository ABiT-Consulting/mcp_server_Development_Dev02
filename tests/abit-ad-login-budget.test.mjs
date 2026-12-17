import test from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {chmod, mkdtemp, mkdir, rm, writeFile, readFile} from 'node:fs/promises';
import {existsSync} from 'node:fs';
import {Worker} from 'node:worker_threads';
import {execFile} from 'node:child_process';
import {promisify} from 'node:util';
import os from 'node:os';
import path from 'node:path';
import {
  prepareAdLoginBudget, assertAdLoginBudget, createAdLoginBudget,
  AD_LOGIN_ATTEMPTS, AD_LOGIN_WINDOW_MS
} from '../src/abit-ad-login-budget.mjs';

const SID='S-1-5-21-111-222-333-1001',OTHER='S-1-5-21-111-222-333-1002';
const moduleUrl=new URL('../src/abit-ad-login-budget.mjs',import.meta.url).href;
const run=promisify(execFile);
function generic(error){return error?.code==='AD_AUTH_FAILED'&&error.message==='Active Directory sign-in failed.';}
async function fixture(t,{prepare=true}={}){
  const directory=await mkdtemp(path.join(os.tmpdir(),'abit-ad-budget-'));
  t.after(()=>rm(directory,{recursive:true,force:true}));
  const runtime=path.join(directory,'gateway');await mkdir(runtime,{mode:0o700});
  const databasePath=path.join(runtime,'auth.sqlite'),keyPath=path.join(runtime,'auth.key');
  await writeFile(keyPath,'synthetic-original-private-key',{mode:0o600});
  const db=new DatabaseSync(databasePath);
  db.exec("PRAGMA journal_mode=WAL; CREATE TABLE auth_meta(key TEXT PRIMARY KEY,value TEXT NOT NULL); CREATE TABLE auth_sessions(sid TEXT PRIMARY KEY,user_id TEXT,expires_at INTEGER); INSERT INTO auth_meta VALUES('resource','https://mcp.example.test/mcp'),('preserved','existing-authority'); INSERT INTO auth_sessions VALUES('existing-session','user/console/~oidc:old',9999999999);");
  if(prepare)prepareAdLoginBudget(db);
  db.close();await chmod(databasePath,0o600);
  return {directory,runtime,databasePath,keyPath};
}
function inspect(databasePath,fn){
  const db=new DatabaseSync(databasePath);
  try{return fn(db);}finally{db.close();}
}
test('two attempts reserve a true rolling900s window without success or boundary resets',async t=>{
  const {databasePath}=await fixture(t);
  let time=1000000;const reserve=createAdLoginBudget({now:()=>time});
  assert.deepEqual(assertAdLoginBudget(databasePath),{ready:true,version:1,attempts:2,windowMs:900000});
  assert.equal(AD_LOGIN_ATTEMPTS,2);assert.equal(AD_LOGIN_WINDOW_MS,900000);
  assert.deepEqual(reserve({databasePath,sid:SID}),{reserved:true});
  time=1899999;assert.deepEqual(reserve({databasePath,sid:SID}),{reserved:true});
  assert.throws(()=>reserve({databasePath,sid:SID}),generic);
  time=1900000;assert.deepEqual(reserve({databasePath,sid:SID}),{reserved:true});
  assert.throws(()=>reserve({databasePath,sid:SID}),generic);
  time=2799998;assert.throws(()=>reserve({databasePath,sid:SID}),generic);
  time=2799999;assert.deepEqual(reserve({databasePath,sid:SID}),{reserved:true});
  assert.deepEqual(reserve({databasePath,sid:OTHER}),{reserved:true});
});
test('existing sessions, keys and reservations survive normal schema reinitialization',async t=>{
  const {databasePath,keyPath}=await fixture(t);
  const key=await readFile(keyPath),reserve=createAdLoginBudget({now:()=>1000000});
  reserve({databasePath,sid:SID});reserve({databasePath,sid:SID});
  inspect(databasePath,db=>{
    prepareAdLoginBudget(db);
    assert.equal(db.prepare("SELECT value FROM auth_meta WHERE key='preserved'").get().value,'existing-authority');
    assert.equal(db.prepare("SELECT user_id FROM auth_sessions WHERE sid='existing-session'").get().user_id,'user/console/~oidc:old');
  });
  assert.throws(()=>reserve({databasePath,sid:SID}),generic);
  assert.deepEqual(await readFile(keyPath),key);
});
test('separate restarted credential processes share the same durable SID budget',async t=>{
  const {databasePath}=await fixture(t);
  const code=[
    "import {createAdLoginBudget} from "+JSON.stringify(moduleUrl)+";",
    "try{const result=createAdLoginBudget({now:()=>1000000})({databasePath:process.argv[1],sid:process.argv[2]});console.log(JSON.stringify(result));}",
    "catch(error){console.log(JSON.stringify({code:error.code,message:error.message}));}"
  ].join('\n');
  const attempt=async()=>JSON.parse((await run(process.execPath,['--input-type=module','-e',code,databasePath,SID])).stdout);
  assert.deepEqual(await attempt(),{reserved:true});
  assert.deepEqual(await attempt(),{reserved:true});
  assert.deepEqual(await attempt(),{code:'AD_AUTH_FAILED',message:'Active Directory sign-in failed.'});
});
test('simultaneous independent callers atomically reserve at most two in-flight checks',async t=>{
  const {databasePath}=await fixture(t),gate=new SharedArrayBuffer(4),state=new Int32Array(gate),workers=[];
  const code=String.raw`
    const{parentPort,workerData}=require('node:worker_threads');
    (async()=>{
      const{createAdLoginBudget}=await import(workerData.moduleUrl);
      parentPort.postMessage('ready');
      const state=new Int32Array(workerData.gate);Atomics.wait(state,0,0);
      try{parentPort.postMessage(createAdLoginBudget({now:()=>1000000})({databasePath:workerData.databasePath,sid:workerData.sid}));}
      catch(error){parentPort.postMessage({code:error.code,message:error.message});}
    })().catch(error=>{parentPort.postMessage({unexpected:error.message});process.exitCode=1;});
  `;
  const results=[],ready=[];
  try{
    for(let index=0;index<6;index++){
      const worker=new Worker(code,{eval:true,workerData:{moduleUrl,databasePath,sid:SID,gate}});workers.push(worker);
      ready.push(new Promise((resolve,reject)=>{worker.once('error',reject);worker.once('message',value=>{assert.equal(value,'ready');resolve();});}));
      results.push(new Promise((resolve,reject)=>{worker.on('error',reject);worker.on('message',value=>{if(value!=='ready')resolve(value);});}));
    }
    await Promise.all(ready);Atomics.store(state,0,1);Atomics.notify(state,0);
    const responses=await Promise.all(results);
    assert.equal(responses.filter(value=>value.reserved===true).length,2);
    assert.equal(responses.filter(value=>value.code==='AD_AUTH_FAILED').length,4);
    assert.equal(inspect(databasePath,db=>db.prepare('SELECT COUNT(*) AS count FROM auth_ad_login_budget').get().count),1);
  }finally{await Promise.all(workers.map(worker=>worker.terminate()));}
});
test('missing, unprepared, malformed and unavailable storage cannot reset the budget',async t=>{
  const {databasePath,runtime}=await fixture(t,{prepare:false});
  const reserve=createAdLoginBudget({now:()=>1000000});
  assert.throws(()=>assertAdLoginBudget(databasePath),generic);
  assert.throws(()=>reserve({databasePath,sid:SID}),generic);
  const missing=path.join(runtime,'missing','auth.sqlite');
  assert.throws(()=>reserve({databasePath:missing,sid:SID}),generic);assert.equal(existsSync(missing),false);
  assert.throws(()=>reserve({databasePath:'auth.sqlite',sid:SID}),generic);
  inspect(databasePath,db=>prepareAdLoginBudget(db));
  for(const sid of ['',SID.toLowerCase(),SID+'-1','S-1-5-21-111-222-333-4294967296']){
    assert.throws(()=>reserve({databasePath,sid}),generic);
  }
  reserve({databasePath,sid:SID});
  inspect(databasePath,db=>db.prepare("UPDATE auth_meta SET value='wrong' WHERE key='ad_login_budget_version'").run());
  assert.throws(()=>reserve({databasePath,sid:SID}),generic);
  assert.throws(()=>inspect(databasePath,db=>prepareAdLoginBudget(db)),generic);
});
test('clock rollback and corrupt saved timestamps fail closed without extra password checks',async t=>{
  const {databasePath}=await fixture(t);
  createAdLoginBudget({now:()=>1000000})({databasePath,sid:SID});
  assert.throws(()=>createAdLoginBudget({now:()=>999999})({databasePath,sid:SID}),generic);
  inspect(databasePath,db=>db.prepare('UPDATE auth_ad_login_budget SET latest_at=? WHERE sid=?').run('malformed',SID));
  assert.throws(()=>createAdLoginBudget({now:()=>2000000})({databasePath,sid:SID}),generic);
  for(const now of [()=>NaN,()=>-1,()=>1.5])assert.throws(()=>createAdLoginBudget({now})({databasePath,sid:OTHER}),generic);
});
