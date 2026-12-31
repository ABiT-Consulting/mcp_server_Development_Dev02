import test from 'node:test';
import assert from 'node:assert/strict';
import { chromium } from 'playwright';
import { observeFixture } from '../src/abit-whatsapp-observer.mjs';
import { SimulationInbox } from '../src/abit-whatsapp-store.mjs';

test('offline tab observes unread fixture, respects typing and stops after account switch',async t=>{
  const browser=await chromium.launch({headless:true});
  t.after(()=>browser.close());
  const page=await browser.newPage({offline:true});
  const requests=[];
  await page.route('**/*',route=>{requests.push(route.request().url());return route.abort();});
  const binding={account:'qa',tab:'t',generation:'g',chats:['a','b'],senders:['member']};
  const inbox=new SimulationInbox({...binding,owner:'qa',device:'node/test'});
  t.after(()=>inbox.close());
  await page.setContent(`<main data-fixture="whatsapp-simulation" data-account="qa" data-tab="t" data-generation="g">
    <section data-chat="a" data-state="open"></section>
    <section data-chat="b" data-state="unread" hidden></section>
    <section data-chat="private" data-state="unread"></section>
  </main>`);
  await page.addScriptTag({content:observeFixture.toString()});
  const events=await page.evaluate(async binding=>{
    const root=document.querySelector('main'), events=[];
    const tick=()=>new Promise(resolve=>setTimeout(resolve,0));
    window.observeFixture(root,binding,e=>events.push(e));
    const add=(chat,message,direction='incoming')=>{
      const p=document.createElement('p');
      Object.assign(p.dataset,{message,sender:'member',direction});
      p.textContent='fixture';
      root.querySelector('[data-chat="'+chat+'"]').append(p);
    };
    root.dataset.typing='true';
    add('a','one');add('b','two');add('private','secret');add('a','own','outgoing');
    await tick();
    if(events.length) throw new Error('captured during typing');
    root.dataset.typing='false';
    await tick();
    root.dataset.account='other';add('a','wrong');
    await tick();
    root.dataset.account='qa';add('b','stale');
    await tick();
    return events;
  },binding);
  assert.deepEqual(events.map(e=>e.message),['one','two']);
  assert.deepEqual(events.map(e=>inbox.receive(e)),['recorded','recorded']);
  assert.deepEqual(requests,[]);
});
