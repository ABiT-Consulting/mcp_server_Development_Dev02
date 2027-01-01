import test from 'node:test';
import assert from 'node:assert/strict';
import {erpDevTasks} from '../src/abit-whatsapp-adapters.mjs';
const ok=data=>Response.json(data);
import {chatGPTHandoff,acceptDecision} from '../src/abit-whatsapp-handoff.mjs';
import {mkdtempSync,readdirSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
test('DEV-02 ChatGPT provider prepares only, with no clipboard, browser or residual prompt',t=>{
  const runtimeDirectory=mkdtempSync(join(tmpdir(),'wa-handoff-'));
  t.after(()=>rmSync(runtimeDirectory,{recursive:true,force:true}));
  const prepare=chatGPTHandoff({runtimeDirectory});
  assert.equal(prepare('OTP 123456').kind,'escalate');
  const pending=prepare('Synthetic service question');
  assert.equal(pending.kind,'handoff');
  assert.ok(pending.prompt.includes(pending.requestId));
  assert.equal(pending.projectUrl,'https://chatgpt.com/');
  assert.deepEqual(readdirSync(runtimeDirectory),[]);
  assert.throws(()=>chatGPTHandoff({runtimeDirectory,projectUrl:'https://example.invalid/'}));
});
test('Reject unrelated, forged action, replayed, sensitive and malformed responses',t=>{
  const runtimeDirectory=mkdtempSync(join(tmpdir(),'wa-response-'));
  t.after(()=>rmSync(runtimeDirectory,{recursive:true,force:true}));
  const prepare=chatGPTHandoff({runtimeDirectory});
  const a=prepare('A'),b=prepare('B');
  const answer={requestId:a.requestId,kind:'draft',text:'Please clarify',subject:''};
  const json=JSON.stringify(answer);
  const done=acceptDecision(a,json);
  assert.equal(done.text,answer.text);
  for(const invalid of [b,done])assert.throws(()=>acceptDecision(invalid,json));
  for(const fields of [{command:'run'},{kind:'send'},{text:'OTP 123456'},{kind:'task',subject:'wrong'}])
    assert.throws(()=>acceptDecision(a,JSON.stringify({...answer,...fields})));
  assert.throws(()=>acceptDecision(a,'no'));
});
test('ERP DEV defaults to lookup and reconciles timeout, duplicate and mismatched receipt',async()=>{
  const cfg={origin:'http://127.0.0.1:9999',project:'QA',token:'test:fixture'};
  assert.throws(()=>erpDevTasks({...cfg,origin:'https://erp.abit.ai'}));
  let row,posts=0;
  const task=erpDevTasks({...cfg,fetcher:async(url,req)=>{
    if(req.method==='POST'){
      posts++;row={...JSON.parse(req.body),name:'TASK-1'};
      throw new Error('lost response');
    }
    if(url.includes('?'))return ok({data:row?[row]:[]});
    return ok({data:row});
  }});
  const input={eventKey:'e',subject:'Test issue'};
  assert.equal((await task(input)).state,'pending_review');
  assert.equal(posts,0);
  assert.equal((await task({...input,create:true})).task,'TASK-1');
  assert.equal((await task({...input,create:true})).state,'verified');
  assert.equal(posts,1);
  row.project='other';
  await assert.rejects(task(input),/mismatch/);
});
test('ERP write and reconciliation timeout stay uncertain and never replay automatically',async()=>{
  let posts=0;
  const adapter=erpDevTasks({origin:'http://127.0.0.1:9090',project:'QA',token:'fixture',fetcher:async(url,r)=>{
    if(r.method==='POST') posts++;
    if(posts) throw new Error('timeout');
    return ok({data:[]});
  }});
  const result=await adapter({eventKey:'evt',subject:'Fixture',create:true});
  assert.equal(result.state,'uncertain');
  assert.equal(posts,1);
});

import {automaticReview} from '../src/abit-whatsapp-submit.mjs';
test('automatic transport cannot import stale, unrelated or malformed results',async t=>{
  const runtimeDirectory=mkdtempSync(join(tmpdir(),'wa-automatic-'));
  t.after(()=>rmSync(runtimeDirectory,{recursive:true,force:true}));
  const prepare=chatGPTHandoff({runtimeDirectory});
  const controller=new AbortController();
  const result=await automaticReview(prepare,'OTP 123456',controller.signal,()=>assert.fail('sensitive content left gateway'));
  assert.equal(result.kind,'escalate');
  await assert.rejects(automaticReview(prepare,'A',controller.signal,async()=>'{'));
  await assert.rejects(automaticReview(prepare,'A',controller.signal,async()=>JSON.stringify({
    requestId:prepare('B').requestId,kind:'draft',text:'Wrong',subject:''
  })),/Wrong request/);
  await assert.rejects(automaticReview(prepare,'A',controller.signal,async pending=>{
    controller.abort();
    return JSON.stringify({requestId:pending.requestId,kind:'task',text:'',subject:'Late'});
  }),{name:'AbortError'});
  assert.deepEqual(readdirSync(runtimeDirectory),[]);
});

test('Pause during duplicate lookup prevents starting an ERP write',async()=>{
  const controller=new AbortController(),methods=[];
  const task=erpDevTasks({origin:'http://127.0.0.1:9001',project:'QA',token:'test:only',
    fetcher:async(url,req)=>{
      methods.push(req.method);
      controller.abort();
      return ok({data:[]});
    }});
  await assert.rejects(task({eventKey:'paused',subject:'Review',create:true,signal:controller.signal}),{name:'AbortError'});
  assert.deepEqual(methods,['GET']);
});
