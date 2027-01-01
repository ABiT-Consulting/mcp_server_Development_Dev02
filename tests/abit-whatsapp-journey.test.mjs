import {createServer} from 'node:net';
import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,readFileSync,writeFileSync,rmSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {chromium} from 'playwright';
import {createRemotePlatform} from '../src/abit-remote-platform.mjs';

test('MV3 + dashboard + scoped capture + ChatGPT handoff draft/task + ERP DEV receipt and pause', {timeout:540000},async t=>{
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
  const actual=process.env.ABIT_WA_CONNECTED_QA==='1';
  let submitted=0;
  const config={
    scope:{groups:['Alpha','Beta','Gamma','Delta'].map((label,i)=>({label,jid:(20+i)+'@g.us'})),owner:me.userId,device,account:'fixture',chat:'10@g.us',senders:['11@c.us'],extension},
    handoff:{},
    erpFile:actual?'.runtime/wa-erp-dev.json':undefined,
    testSubmit:actual?undefined:async({requestId,prompt},signal)=>{
      submitted++;
      if(prompt.includes('Pause fixture'))return new Promise((resolve,reject)=>{
        signal.addEventListener('abort',()=>reject(Error('paused')),{once:true});
      });
      const draft=prompt.includes('refresh a web page');
      return JSON.stringify({requestId,kind:draft?'draft':'task',text:draft?'Press F5.':'',subject:draft?'':'Check QA'});
    },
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
    for(const [id,body,sender] of [['one','How do I refresh a web page in Chrome on Windows?',11],['two','Please log a support ticket to investigate the reproducible blank report on the DEV dashboard.',11],['three','Private',12]]){
      const row=document.createElement('div');row.className='message-in';row.dataset.id='false_10@g.us_'+id+'_'+sender+'@c.us';
      row.innerHTML='<div data-pre-plain-text="test"><span class="selectable-text"></span></div>';
      row.querySelector('span').textContent=body;document.querySelector('#main').append(row);
    }
  });
  await wait('2 messages');
  assert.equal(await ui.locator('#waInbox').getByText('Private').count(),0);
  const outcome=async(msg,kind,ms=95000)=>{
    const row=ui.locator('#waInbox article').filter({hasText:msg});
    await row.locator('p').nth(1).filter({hasText:kind}).waitFor({timeout:ms});
    return row.locator('p').nth(1).textContent();
  };
  const draft=await outcome('refresh a web page',/^draft · /);
  assert.ok(draft.length>9);
  const receipt=await outcome('log a support ticket',/verified · TASK-/);
  assert.equal(await ui.locator('#waInbox textarea, #waInbox button').count(),0);
  if(actual){
    const id=receipt.match(/verified · (TASK-[A-Za-z0-9-]+)$/)?.[1];
    assert.ok(id);
    console.log('Connected synthetic browser journey: automatic ChatGPT draft and verified DEV receipt',id);
  }else{
    assert.equal(creates,1);assert.equal(submitted,2);
    await chat.evaluate(()=>{
      const row=document.querySelector('.message-in[data-id*="_one_"]').cloneNode(true);
      row.dataset.id='false_10@g.us_four_11@c.us';
      row.querySelector('span').textContent='Pause fixture';document.querySelector('#main').append(row);
    });
    await outcome('Pause fixture','reviewing',12000);
    assert.equal(submitted,3);
  }
  const writesBeforePause=creates;
  const nonce=await sw.evaluate(async()=> (await chrome.storage.session.get('bound')).bound.nonce);
  await ui.click('#waPause');await wait('Paused.');
  assert.equal(await ui.getByLabel('ChatGPT prompt').count(),0);
  if(!actual)await outcome('Pause fixture','cancelled',10000);
  const stale=await ui.evaluate(async nonce=>(await fetch('/api/whatsapp/dev',{method:'POST',
    headers:{'content-type':'application/json','x-csrf-token':'csrf','x-abit-session':'qa-session'},
    body:JSON.stringify({op:'capture',messages:[],nonce})})).status,nonce);
  assert.equal(stale,409);
  assert.equal(await ui.evaluate(async nonce=>(await fetch('/api/whatsapp/dev',{method:'POST',
    headers:{'content-type':'application/json','x-csrf-token':'csrf','x-abit-session':'qa-session'},
    body:JSON.stringify({op:'complete',seq:1,response:'{}',nonce})})).status,nonce),409);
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
  const probeResult=await sw.evaluate(async()=>{
    const tab=(await chrome.tabs.query({})).find(t=>t.url?.endsWith('/test-chat'));
    const result=await bind(tab);
    return {result,paired:!!(await chrome.storage.session.get('bound')).bound};
  });
  assert.deepEqual(probeResult,{result:{status:'layout',rows:5,groups:2,unread:2},paired:false});
  assert.equal(await chat.evaluate(()=>window.clicks),0);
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
  assert.equal(await ui.locator('#waAuto').count(),0);
  assert.equal(creates,writesBeforePause);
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
  assert.equal(creates,writesBeforePause);
  const pin=await sw.evaluate(async()=> (await chrome.storage.session.get('bound')).bound.nonce);
  const invalid=await ui.evaluate(async nonce=>(await fetch('/api/whatsapp/dev',{method:'POST',
    headers:{'content-type':'application/json','x-csrf-token':'csrf','x-abit-session':'qa-session'},
    body:JSON.stringify({op:'capture',messages:[],nonce})})).status,pin);
  assert.equal(invalid,409);
  await ui.click('#waPause');await wait('Paused.');
  assert.equal(await ui.getByLabel('ChatGPT prompt').count(),0);
  assert.equal(await ui.locator('#waCounts').textContent(),'');
  // Automatic mode needs one pairing, then no operator clicks or prompt/import controls.
  await chat.evaluate(()=>{
    window.opened=[];
    document.body.innerHTML='<div id="pane-side"></div>';
    for(const [jid,label,count] of [['20@g.us','Alpha',2],['21@g.us','Beta',1],['22@g.us','Gamma',2],['','Delta',1],['55@g.us','Other',3]]){
      const row=document.createElement('div');
      row.setAttribute('role','row');
      if(jid)row.dataset.jid=jid;
      row.innerHTML='<span title="'+label+'"></span><span aria-label="'+count+' unread messages"></span>';
      row.onclick=()=>{
        window.opened.push(label);
        row.lastChild.removeAttribute('aria-label');
        document.querySelector('#main')?.remove();
        const main=document.createElement('main');main.id='main';
        main.innerHTML='<div data-id="false_'+jid+'_old_11@c.us">OLD_PRIVATE</div><div role="separator">'+count+' unread messages</div>';
        for(let n=0;n<count;n++){
          const item=document.createElement('div');
          item.dataset.id='false_'+jid+'_same'+n+'_'+(label==='Gamma'&&n===1?'99':'11')+'@c.us';
          item.innerHTML='<div data-pre-plain-text="test"><span class="selectable-text">'+
            (label==='Gamma'?'DENIED_PRIVATE':label+' question '+n+'<br>How do I refresh a web page in Chrome on Windows?')+'</span></div>';
          main.append(item);
        }
        document.body.append(main);
      };
      document.querySelector('#pane-side').append(row);
    }
  });
  posted.length=0;
  const before=submitted;
  await ui.click('#waGroupReview');await wait('Click the extension');
  await sw.evaluate(async()=>{const tab=(await chrome.tabs.query({})).find(t=>t.url?.endsWith('/test-chat'));await bind(tab);});
  await wait('Alpha · 2 unread');
  await ui.locator('#waCounts').getByText('Incomplete or unsupported').waitFor({timeout:25000});
  assert.deepEqual(await chat.evaluate(()=>window.opened),['Alpha','Beta','Gamma']);
  for(const msg of ['Alpha question 0','Alpha question 1','Beta question 0'])await outcome(msg,/^draft · /);
  const accepted=posted.filter(p=>p.op==='group-batch'&&p.messages);
  assert.deepEqual(accepted.map(b=>[b.jid,b.messages.length]),[['20@g.us',2],['21@g.us',1]]);
  assert.equal(accepted[0].messages[1].text,'Alpha question 1\nHow do I refresh a web page in Chrome on Windows?');
  assert.doesNotMatch(JSON.stringify(posted),/DENIED_PRIVATE|OLD_PRIVATE/);
  assert.equal(await ui.evaluate(async json=>(await fetch('/api/whatsapp/dev',{method:'POST',
    headers:{'content-type':'application/json','x-csrf-token':'csrf','x-abit-session':'qa-session'},body:JSON.stringify(json)})).status,accepted[0]),409);
  // A repeated badge reopens the same complete set but cannot re-submit the same events.
  await chat.evaluate(()=>document.querySelector('[data-jid="21@g.us"]').lastChild.setAttribute('aria-label','1 unread message'));
  await wait('0 new of 1 verified');
  await chat.evaluate(()=>{
    const row=document.querySelector('#main').lastChild.cloneNode(true);
    row.dataset.id='false_21@g.us_later_11@c.us';
    row.querySelector('span').textContent='Later question: How do I refresh a web page in Chrome on Windows?';
    document.querySelector('#main').append(row);
  });
  try{
    await ui.locator('#waInbox article').filter({hasText:'Later question'}).waitFor({timeout:15000});
    await outcome('Later question',/^draft · /,actual?95000:10000);
  }catch(error){
    console.log('Follow diagnostics',await ui.locator('#waStatus').textContent(),posted.slice(-6).map(p=>p.op),
      await ui.locator('#waCounts').textContent(),await chat.evaluate(()=>window.opened));
    throw error;
  }
  if(!actual)assert.equal(submitted-before,4);
  assert.equal(creates,writesBeforePause);
  console.log('Group review verified: two groups, three unread drafts, one follow-up, blocked sender, no replay. Connected:',actual);
  await ui.click('#waPause');await wait('Paused.');
  allowed=false;
  const status=await ui.evaluate(async()=> (await fetch('/api/whatsapp/dev',{method:'POST',
    headers:{'content-type':'application/json','x-csrf-token':'csrf','x-abit-session':'qa-session'},body:'{"op":"status"}'})).status);
  assert.equal(status,409);assert.deepEqual(blocked,[]);
  signedIn=false;
  // Session expiration can already have hidden Pause on a scheduled refresh.
  // Refocus and refresh the dashboard itself, then require hidden and empty inbox.
  await ui.bringToFront();
  await ui.evaluate(()=>document.dispatchEvent(new Event('visibilitychange')));
  await ui.locator('#waDev').waitFor({state:'hidden'});
  assert.equal(await ui.locator('#waInbox').textContent(),'');
});
