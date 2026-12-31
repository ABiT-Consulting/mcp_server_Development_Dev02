import test from 'node:test';
import assert from 'node:assert/strict';
import { SimulationWorker } from '../src/abit-whatsapp-worker.mjs';
import { SimulationInbox } from '../src/abit-whatsapp-store.mjs';

test('10 synthetic proposals including duplicate tasks, malformed actions, cross-chat and takeover',t=>{
  const config={account:'qa',tab:'t',generation:'g'};
  const inbox=new SimulationInbox({...config,owner:'qa',device:'node/qa',chats:['a','b'],senders:['u']});
  t.after(()=>inbox.close());
  const worker=new SimulationWorker(inbox,['a']);
  for(let n=1;n<=10;n++) inbox.receive({...config,chat:n===7?'b':'a',message:'m'+n,
    sender:'u',text:'Synthetic request '+n,outgoing:false});
  const task=reference=>({kind:'task',reference});
  for(let n=1;n<=4;n++) assert.equal(worker.review('a',n,task('QA-'+n)).task,'SIM-'+n);
  assert.equal(worker.review('a',5,task('QA-1')).task,'SIM-1');
  assert.equal(worker.review('a',5,task('QA-2')).task,'SIM-1');
  assert.equal(worker.review('a',6,{...task('QA-2'),command:'forbidden'}).state,'review');
  assert.equal(worker.review('a',7,task('QA-3')).state,'blocked');
  assert.equal(worker.review('b',7,task('QA-3')).state,'review');
  assert.equal(worker.review('a',8,{kind:'send'}).state,'review');
  assert.equal(worker.review('a',9,{kind:'draft',text:'Please provide a reference'}).state,'draft');
  inbox.pause();
  assert.equal(worker.review('a',10,task('QA-5')).state,'blocked');
});
