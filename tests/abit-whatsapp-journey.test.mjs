import {createServer} from 'node:net';
import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,readFileSync,writeFileSync,rmSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {chromium} from 'playwright';
import {createRemotePlatform} from '../src/abit-remote-platform.mjs';

test('MV3 + dashboard + scoped capture + ChatGPT handoff draft/task + ERP DEV receipt and pause', {timeout:90000},async t=>{
  const ext=mkdtempSync(join(tmpdir(),'wa-qa-ext-')),runtime=mkdtempSync(join(tmpdir(),'wa-qa-runtime-'));
  let browser,platform;
  t.after(async()=>{
    await browser?.close();await platform?.close();
    for(const dir of [ext,runtime])rmSync(dir,{recursive:true,force:true});
  });
  const manifest=JSON.parse(readFileSync('src/abit-whatsapp-manifest.json'));
  assert.deepEqual(manifest.permissions,['activeTab','scripting','storage']);
  assert.equal(manifest.host_permissions,undefined);
  // Simulate the toolbar grant on a local fixture only. The packaged manifest has no host permissions.
  manifest.host_permissions=['http://127.0.0.1/*'];
  writeFileSync(join(ext,'manifest.json'),JSON.stringify(manifest));
  const probe=createServer();
  await new Promise(resolve=>probe.listen(0,'127.0.0.1',resolve));
  const port=probe.address().port;
  await new Promise(resolve=>probe.close(resolve));
  const origin='http://127.0.0.1:'+port;
  const source=readFileSync('src/abit-whatsapp-extension.js','utf8').replace('http://127.0.0.1:43895',origin).replace('https://web.whatsapp.com',origin);
  writeFileSync(join(ext,manifest.background.service_worker),source);
  browser=await chromium.launchPersistentContext('',{channel:'chromium',headless:true,
    args:['--disable-extensions-except='+ext,'--load-extension='+ext]});
  const sw=browser.serviceWorkers()[0]||await browser.waitForEvent('serviceworker',{timeout:10000});
  const extension=new URL(sw.url()).hostname;
  const me={userId:'user/console/qa',sessionId:'qa-session',displayName:'QA',email:'qa@example.invalid'};
  const device='node/console/one';
  let signedIn=true,allowed=true, creates=0, record;
  const config={
    scope:{groups:['Alpha','Beta','Gamma','Delta'].map((label,i)=>({label,jid:(20+i)+'@g.us'})),owner:me.userId,device,account:'fixture',chat:'10@g.us',senders:['11@c.us'],extension},
    handoff:{},
    erp:{origin:'http://127.0.0.1:9001',token:'test:only',project:'QA',fetcher:async(url,req)=>{
      if(req.method==='POST'){creates++;record={name:'TASK-7',...JSON.parse(req.body)};}
      return Response.json({data:url.includes('?')?(record?[record]:[]):record});
    }}
  };
  platform=createRemotePlatform({publicUrl:origin,runtimeDirectory:runtime,whatsappDev:config,
    auth:{install(){},authenticateDashboard:()=>signedIn?me:null,dashboardCsrf:()=> 'csrf',
      requireDashboardCsrf(req){if(req.headers['x-csrf-token']!=='csrf')throw Object.assign(new Error(),{status:403});},close(){}},
    meshFactory:()=>({connect:async()=>({_id:me.userId}),listDevices:async()=>allowed?
      [{_id:device,name:'QA',meshid:'mesh/console/qa',conn:1,agent:{id:4}}]:[],listGroups:async()=>[],close(){}})});
  await new Promise((resolve,reject)=>platform.server.once('error',reject).listen(port,'127.0.0.1',resolve));
  const blocked=[];
  await browser.route('**/*',route=>{
    if(new URL(route.request().url()).origin!==origin){blocked.push(route.request().url());return route.abort();}
    if(route.request().url()===origin+'/test-chat')return route.fulfill({contentType:'text/html',body:
      '<div id="main"><div class="message-in" data-id="false_10@g.us_old_11@c.us"></div></div>'});
    return route.continue();
  });
  const ui=await browser.newPage(),chat=await browser.newPage();
  ui.setDefaultTimeout(10000);
  ui.on('pageerror',e=>console.error(e.message));
  await chat.goto(origin+'/test-chat');
  await ui.goto(origin);
  const wait=async value=>{
    try{await ui.locator('#waDev').getByText(value,{exact:false}).first().waitFor();}
    catch(error){console.error(value,await ui.locator('#waStatus').textContent());throw error;}
  };
  await wait('Ready to pair');
  await ui.click('#waPair');await wait('Click the extension');
  await sw.evaluate(async()=>{const tab=(await chrome.tabs.query({})).find(t=>t.url?.endsWith('/test-chat'));await bind(tab);});
  await wait('Connected');
  await chat.evaluate(()=>{
    for(const [id,body,sender] of [['one','Question?',11],['two','Test issue',11],['three','Private',12]]){
      const row=document.createElement('div');row.className='message-in';row.dataset.id='false_10@g.us_'+id+'_'+sender+'@c.us';
      row.innerHTML='<div data-pre-plain-text="test"><span class="selectable-text"></span></div>';
      row.querySelector('span').textContent=body;document.querySelector('#main').append(row);
    }
  });
  await wait('2 messages');
  assert.equal(creates,0);
  assert.equal(await ui.locator('#waInbox').getByText('Private').count(),0);
  const article=body=>ui.locator('#waInbox article').filter({hasText:body}).locator('button');
  const complete=async(body,kind,text,subject)=>{
    const row=ui.locator('#waInbox article').filter({hasText:body});
    const prompt=await row.getByLabel('ChatGPT prompt').inputValue();
    assert.ok(prompt.includes(body));
    const {requestId}=JSON.parse(prompt.split('\n')[2]);
    assert.equal(await row.locator('a').getAttribute('href'),'https://chatgpt.com/');
    await row.getByLabel('ChatGPT response JSON').fill(JSON.stringify({requestId,kind,text,subject}));
    await row.getByText('Import decision').click();
  };
  await article('Question?').click();await complete('Question?','draft','Please clarify','');await wait('Please clarify');
  await article('Test issue').click();await complete('Test issue','task','','Check QA');await wait('Create DEV task');
  assert.equal(creates,0);
  ui.once('dialog',d=>d.accept());await article('Test issue').click();await wait('TASK-7');
  assert.equal(creates,1);
  ui.once('dialog',d=>d.accept());
  await ui.check('#waAuto');
  await chat.evaluate(()=>{
    const row=document.querySelector('.message-in[data-id*="_one_"]').cloneNode(true);
    row.dataset.id='false_10@g.us_four_11@c.us';
    row.querySelector('span').textContent='Second issue';document.querySelector('#main').append(row);
  });
  await ui.locator('#waInbox article').filter({hasText:'Second issue'}).getByText('Import decision').waitFor();
  assert.equal(creates,1);
  const nonce=await sw.evaluate(async()=> (await chrome.storage.session.get('bound')).bound.nonce);
  await ui.click('#waPause');await wait('Paused.');
  assert.equal(await ui.getByLabel('ChatGPT prompt').count(),0);
  assert.equal(await ui.isChecked('#waAuto'),false);
  const stale=await ui.evaluate(async nonce=>(await fetch('/api/whatsapp/dev',{method:'POST',
    headers:{'content-type':'application/json','x-csrf-token':'csrf','x-abit-session':'qa-session'},
    body:JSON.stringify({op:'capture',messages:[],nonce})})).status,nonce);
  assert.equal(stale,409);
  // No active thread. The worker may inspect only metadata from approved sidebar rows.
  await chat.evaluate(()=>{
    window.clicks=0;
    document.addEventListener('click',()=>window.clicks++);
    document.body.innerHTML='<div id="pane-side"></div>';
    const pane=document.querySelector('#pane-side');
    for(const [title,jid,n] of [['Alpha','20@g.us',3],['Beta','',7],['Gamma','',2],['Gamma','',3],['Other','40@g.us',9]]){
      const row=document.createElement('div');row.setAttribute('role','row');
      if(jid)row.dataset.jid=jid;
      row.innerHTML='<span title="'+title+'"></span><span>NO_PRIVATE_PREVIEW</span><span aria-label="'+n+' unread messages"></span>';
      pane.append(row);
    }
  });
  const posted=[];
  ui.on('request',request=>{if(request.url().endsWith('/whatsapp/dev'))posted.push(request.postDataJSON());});
  await ui.click('#waWatch');await wait('Click the extension');
  await sw.evaluate(async()=>{const tab=(await chrome.tabs.query({})).find(t=>t.url?.endsWith('/test-chat'));await bind(tab);});
  await wait('Alpha · 3 unread · ID matched');
  await wait('Beta · 7 unread · Name only');
  await wait('Gamma · ambiguous');
  await wait('Delta · not-visible');
  await chat.evaluate(()=>{
    document.querySelector('#pane-side [aria-label]').setAttribute('aria-label','5 unread messages');
    document.querySelector('#pane-side').children[1].remove();
  });
  await wait('Alpha · 5 unread · ID matched · 1 changes');
  await wait('Beta · not-visible');
  assert.equal(await chat.evaluate(()=>window.clicks),0);
  assert.equal(await ui.locator('#waAuto').isDisabled(),true);
  assert.equal(creates,1);
  assert.ok(posted.some(item=>item.op==='observe'));
  assert.doesNotMatch(JSON.stringify(posted),/NO_PRIVATE_PREVIEW|Other|40@g.us|messages/);
  // This click handler exists only in the synthetic loopback fixture.
  await chat.evaluate(()=>{
    const row=document.querySelector('[data-jid="20@g.us"]');
    row.onclick=()=>{
      document.querySelector('#main')?.remove();
      const main=document.createElement('main');main.id='main';
      main.innerHTML='<div data-id="false_20@g.us_pre_11@c.us">HISTORY</div><div role="separator">5 unread messages</div>';
      for(let i=0;i<5;i++){
        const n=document.createElement('div');
        n.dataset.id='false_20@g.us_item'+i+'_'+(window.deny&&i===4?'99':'11')+'@c.us';
        n.innerHTML='<div data-pre-plain-text="qa"><span class="selectable-text">Fixture '+i+'<br>second line <img alt="✓"> &lt;b&gt;</span></div>';
        main.append(n);
      }
      document.body.append(main);
    };
  });
  const open=ui.getByRole('button',{name:'Open and review Alpha'});
  assert.equal(await ui.getByRole('button',{name:'Open and review Beta'}).count(),0);
  ui.once('dialog',d=>d.dismiss());await open.click();
  assert.equal(await chat.evaluate(()=>window.clicks),0);
  ui.once('dialog',d=>d.accept());await open.click();
  await wait('5 unread texts');
  assert.deepEqual(await ui.locator('#waTexts p').allTextContents(),
    Array.from({length:5},(_,i)=>'Fixture '+i+'\nsecond line ✓ <b>'));
  assert.equal(await ui.locator('#waTexts b').count(),0);
  assert.equal(await chat.evaluate(()=>window.clicks),1);
  await chat.evaluate(()=>{window.deny=true;});
  ui.once('dialog',d=>d.accept());await open.click();
  await wait('No partial text shown');
  assert.equal(await ui.locator('#waTexts p').count(),0);
  assert.doesNotMatch(JSON.stringify(posted),/Fixture|HISTORY|second line/);
  assert.equal(creates,1);
  const pin=await sw.evaluate(async()=> (await chrome.storage.session.get('bound')).bound.nonce);
  const invalid=await ui.evaluate(async nonce=>(await fetch('/api/whatsapp/dev',{method:'POST',
    headers:{'content-type':'application/json','x-csrf-token':'csrf','x-abit-session':'qa-session'},
    body:JSON.stringify({op:'capture',messages:[],nonce})})).status,pin);
  assert.equal(invalid,409);
  await ui.click('#waPause');await wait('Paused.');
  assert.equal(await ui.getByLabel('ChatGPT prompt').count(),0);
  assert.equal(await ui.locator('#waCounts').textContent(),'');
  allowed=false;
  const status=await ui.evaluate(async()=> (await fetch('/api/whatsapp/dev',{method:'POST',
    headers:{'content-type':'application/json','x-csrf-token':'csrf','x-abit-session':'qa-session'},body:'{"op":"status"}'})).status);
  assert.equal(status,409);assert.deepEqual(blocked,[]);
  signedIn=false;
  await ui.click('#waPause');
  await ui.locator('#waDev').waitFor({state:'hidden'});
  assert.equal(await ui.locator('#waInbox').textContent(),'');
});
