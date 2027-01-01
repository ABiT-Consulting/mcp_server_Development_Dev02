import test from 'node:test';
import assert from 'node:assert/strict';
import { SimulationInbox } from '../src/abit-whatsapp-store.mjs';
const config = {owner:'qa',device:'node/test',account:'fixture',tab:'tab1',generation:'g1',
  chats:['a','b','direct'],senders:['member']};
const base = {account:'fixture',tab:'tab1',generation:'g1',chat:'a',message:'id1',
  sender:'member',text:'Synthetic status?',outgoing:false};
test('100 synthetic inputs across three chats with overlap, replay and blocked senders', t => {
  const store = new SimulationInbox(config);
  t.after(()=>store.close());
  const counts = {};
  for(let i=0;i<100;i++){
    const e = {...base,chat:config.chats[i%3],message:'m'+(i%75)};
    if(i>=90) e.sender='outsider';
    const result=store.receive(e);
    counts[result]=(counts[result]||0)+1;
  }
  assert.deepEqual(counts,{recorded:75,duplicate:15,denied:10});
  assert.deepEqual(store.list().map(c=>c.count),[25,25,25]);
  assert.equal(store.read('a',1,1).items[0].message,'m3');
});
test('fail closed on mismatched identity, stale events, own replies and conflicts', t => {
  const store = new SimulationInbox(config);
  t.after(()=>store.close());
  for(const key of ['tab','generation','account','sender','chat'])
    assert.equal(store.receive({...base,[key]:'wrong'}),'denied');
  assert.equal(store.receive({...base,outgoing:true}),'ignored');
  assert.equal(store.receive({...base,message:''}),'invalid');
  assert.equal(store.receive(base),'recorded');
  assert.equal(store.receive({...base,text:'changed'}),'conflict');
  assert.equal(store.receive({...base,chat:'b'}),'recorded');
  assert.throws(()=>store.read('private'));
  assert.throws(()=>store.read('a',0,51));
  store.pause();
  assert.equal(store.receive({...base,message:'new'}),'paused');
  assert.equal(store.read('a').total,1);
});

test('atomic group batches preserve complete long text, reject partial conflicts and isolate identifiers',t=>{
  const store=new SimulationInbox(config);
  t.after(()=>store.close());
  const text='Long line\n'.repeat(5000)+'End';
  const events=Array.from({length:100},(_,i)=>({...base,message:'group'+i,text:i===0?text:'Question'}));
  assert.equal(store.receiveBatch(events).length,100);
  assert.equal(store.read('a',0,1).items[0].body,text);
  assert.deepEqual(store.receiveBatch(events),[]);
  assert.throws(()=>store.receiveBatch([{...base,chat:'b'},{...events[0],text:'conflict'}]));
  assert.equal(store.read('b').total,0);
  assert.deepEqual(store.receiveBatch([{...events[0],chat:'b'}]),[101]);
  assert.equal(store.latest().total,101);
  assert.equal(store.latest().items.at(-1).chat,'b');
});
