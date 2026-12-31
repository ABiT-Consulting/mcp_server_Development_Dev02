import test from 'node:test';
import assert from 'node:assert/strict';
import {openAIReviews,erpDevTasks} from '../src/abit-whatsapp-adapters.mjs';
const ok=data=>Response.json(data);
test('Responses API contract, no storage, sensitive text and refusals fail closed',async()=>{
  let calls=0;
  const ai=openAIReviews({apiKey:'fixture',model:'test-model',fetcher:async(url,r)=>{
    calls++;
    assert.equal(url,'https://api.openai.com/v1/responses');
    assert.equal(r.redirect,'error');
    const b=JSON.parse(r.body);
    assert.equal(b.store,false);
    assert.equal(b.text.format.strict,true);
    assert.equal(b.tools,undefined);
    return ok({status:'completed',output:[{type:'message',role:'assistant',content:[calls===1?
      {type:'output_text',text:JSON.stringify({kind:'draft',text:'Konsa project?',subject:''})}:{type:'refusal'}]}]});
  }});
  assert.equal((await ai('OTP 123456')).kind,'escalate');
  assert.equal((await ai('Help?')).text,'Konsa project?');
  assert.equal((await ai('Help?')).kind,'escalate');
  assert.equal(calls,2);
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
test('AI service errors never become actions or raw provider output',async()=>{
  const review=openAIReviews({apiKey:'fixture',model:'fixture',fetcher:async()=>new Response('private',{status:429})});
  await assert.rejects(review('Any update?'),{message:'Provider unavailable'});
});
