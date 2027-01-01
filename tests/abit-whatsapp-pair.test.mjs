import {createHash} from 'node:crypto';
import test from 'node:test';
import assert from 'node:assert/strict';
import {pairingServer} from '../scripts/abit-whatsapp-pair.mjs';
import {chromium} from 'playwright';
import {mkdtempSync,readFileSync,writeFileSync,rmSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';

test('Local pairing accepts only a metadata grant and never opens a chat before a matching attended grant',{timeout:60000},async t=>{
  assert.throws(()=>pairingServer('invalid'));
  const dir=mkdtempSync(join(tmpdir(),'wa-local-'));
  let server,browser;
  t.after(async()=>{await browser?.close();server?.close();rmSync(dir,{recursive:true,force:true});});
  const manifest=JSON.parse(readFileSync('src/abit-whatsapp-manifest.json'));
  manifest.host_permissions=['http://127.0.0.1/*'];
  writeFileSync(join(dir,'manifest.json'),JSON.stringify(manifest));
  const probe=pairingServer('a'.repeat(32));
  await new Promise(r=>probe.listen(0,'127.0.0.1',r));
  const port=probe.address().port,origin='http://127.0.0.1:'+port;
  await new Promise(r=>probe.close(r));
  writeFileSync(join(dir,manifest.background.service_worker),readFileSync('src/abit-whatsapp-extension.js','utf8')
    .replace('http://127.0.0.1:43895',origin).replace('https://web.whatsapp.com',origin));
  browser=await chromium.launchPersistentContext('',{channel:'chromium',headless:true,
    args:['--disable-extensions-except='+dir,'--load-extension='+dir]});
  const sw=browser.serviceWorkers()[0]||await browser.waitForEvent('serviceworker',{timeout:10000});
  server=pairingServer(new URL(sw.url()).hostname);
  await new Promise(r=>server.listen(port,'127.0.0.1',r));
  const chat=await browser.newPage(),ui=await browser.newPage();
  const posts=[];
  await browser.route('**/*',route=>{
    const req=route.request();
    if(req.url()===origin+'/fixture')return route.fulfill({contentType:'text/html',body:
      '<div id="pane-side"><div role="row"><span title="Abit"></span><span aria-label="4 unread messages">PRIVATE</span></div></div>'});
    if(new URL(req.url()).origin!==origin)return route.abort();
    if(req.method()==='POST')posts.push([req.url(),req.postData()]);
    return route.continue();
  });
  await chat.goto(origin+'/fixture');
  await chat.evaluate(()=>{window.clicks=0;document.onclick=()=>window.clicks++;});
  await ui.goto(origin);
  await ui.getByText('Click the ABiT',{exact:false}).waitFor({timeout:8000});
  await sw.evaluate(async()=>bind((await chrome.tabs.query({})).find(t=>t.url?.endsWith('/fixture'))));
  await ui.getByText('4 unread',{exact:false}).waitFor({timeout:8000});
  assert.equal((await fetch(origin+'/status').then(r=>r.json())).count,4);
  assert.equal((await fetch(origin+'/badge/unread/5',{method:'POST'})).status,403);
  assert.deepEqual(posts,[[origin+'/badge/unread/4',null]]);
  // An opaque row ID or a visible group JID previously hid the row from diagnostics.
  await chat.evaluate(()=>{
    const row=document.querySelector('[role=row]');
    row.dataset.id='opaque';
    row.firstChild.title='\u200eAbit\u200f';
    row.lastChild.ariaLabel='5 unread messages';
  });
  await ui.getByText('5 unread',{exact:false}).waitFor({timeout:8000});
  await chat.evaluate(()=>{
    const row=document.querySelector('[role=row]');
    row.dataset.jid='1234@g.us';
    row.lastChild.ariaLabel='6 unread messages';
  });
  await ui.getByText('6 unread',{exact:false}).waitFor({timeout:8000});
  assert.equal(await sw.evaluate(async()=>!!(await chrome.storage.session.get('bound')).bound.groups[0].jid),false);
  await chat.evaluate(()=>{
    const row=document.querySelector('[role=row]');
    const copy=row.cloneNode(true);copy.dataset.jid='4321@g.us';row.after(copy);
  });
  await ui.getByText('ambiguous',{exact:false}).waitFor({timeout:8000});
  assert.doesNotMatch(JSON.stringify(posts),/PRIVATE|g.us|opaque|ABiT/);
  assert.equal(await chat.evaluate(()=>window.clicks),0);
  await ui.getByRole('button').click();
  await ui.getByText('Stopped',{exact:true}).waitFor();
  assert.equal(await sw.evaluate(async()=>!!(await chrome.storage.session.get('bound')).bound),false);
  const ref=createHash('sha256').update(JSON.stringify(['Abit','12345678900','Hello'])).digest('hex');
  const pair=async()=>{
    await new Promise(r=>{server.close(r);server.closeAllConnections();});
    server=pairingServer(new URL(sw.url()).hostname,ref);
    await new Promise(r=>server.listen(port,'127.0.0.1',r));
    await ui.goto(origin);
    await ui.getByText('Click the ABiT',{exact:false}).waitFor({timeout:8000});
    await sw.evaluate(async()=>bind((await chrome.tabs.query({})).find(t=>t.url?.endsWith('/fixture'))));
  };
  await chat.evaluate(()=>{
    document.body.innerHTML='<div id="pane-side"><div role="row"><span title="Abit">Abit</span><div>+1 234 567 8900: Different</div><span aria-label="1 unread message">1</span></div></div>';
    document.querySelector('[role=row]').onclick=()=>{
      document.body.insertAdjacentHTML('beforeend','<div id="main"><header><span title="Abit">Abit</span></header><div role="separator">1 unread message</div><div data-id="false_99@g.us_msg_12345678900@c.us"><div data-pre-plain-text="qa"><span class="selectable-text">Hello</span></div></div></div>');
    };
  });
  await pair();
  await ui.getByText('preview-changed',{exact:false}).waitFor({timeout:10000});
  assert.equal(await chat.evaluate(()=>window.clicks),0);
  await chat.evaluate(()=>{document.querySelector('[role=row] div').textContent='+1 234 567 8900: Hello';});
  await pair();
  await ui.getByText('Verified one incoming',{exact:false}).waitFor({timeout:12000});
  const claim=reference=>fetch(origin+'/claim',{method:'POST',headers:{'X-Reference':reference}});
  assert.equal((await claim('wrong')).status,403);
  const status=await fetch(origin+'/status').then(r=>r.json());
  assert.equal(status.state,'captured');
  assert.doesNotMatch(JSON.stringify(status),/Hello|12345678900/);
  assert.deepEqual(await (await claim(ref)).json(),{text:'Hello'});
  assert.equal((await claim(ref)).status,403);
  assert.equal(await chat.evaluate(()=>window.clicks),1);
  assert.equal(await sw.evaluate(async()=>!!(await chrome.storage.session.get('bound')).bound),false);
});
