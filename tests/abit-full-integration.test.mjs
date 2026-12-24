import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import {createHash,randomBytes,randomUUID} from 'node:crypto';
import {readFileSync,existsSync,writeFileSync,mkdtempSync,rmSync} from 'node:fs';
import {execFileSync} from 'node:child_process';
import path from 'node:path';
import os from 'node:os';
import {Client} from '@modelcontextprotocol/sdk/client/index.js';
import {StreamableHTTPClientTransport} from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import {createRemotePlatform} from '../src/abit-remote-platform.mjs';
import {runMeshPilot} from '../scripts/abit-mesh-pilot.mjs';

const enabled=process.env.ABIT_RUN_NATIVE_INTEGRATION==='1';
const hidden=(html,name)=>{const found=html.match(new RegExp('name="'+name+'" value="([^"]+)"'));assert.ok(found,'Expected '+name+' field');return found[1];};
async function freePort(){const s=http.createServer();await new Promise(r=>s.listen(0,'127.0.0.1',r));const port=s.address().port;await new Promise(r=>s.close(r));return port;}
async function oauthGrant(base,account){
  const jar=new Map();
  const call=async(route,{method='GET',json,form,authorization}={})=>{
    const headers={};if(jar.size)headers.Cookie=[...jar].map(([k,v])=>k+'='+v).join('; ');
    if(method!=='GET')headers.Origin=base;
    if(authorization)headers.Authorization=authorization;
    let body;if(json){body=JSON.stringify(json);headers['Content-Type']='application/json';}
    if(form){body=new URLSearchParams(form);headers['Content-Type']='application/x-www-form-urlencoded';}
    const response=await fetch(base+route,{method,headers,body,redirect:'manual'});
    for(const line of response.headers.getSetCookie()){
      const first=line.split(';')[0],at=first.indexOf('='),key=first.slice(0,at),value=first.slice(at+1);
      if(value)jar.set(key,value);else jar.delete(key);
    }
    const text=await response.text();
    return {status:response.status,location:response.headers.get('location'),text,json:response.headers.get('content-type')?.includes('application/json')?JSON.parse(text):null};
  };
  const registration=await call('/register',{method:'POST',json:{client_name:'ABiT native integration fixture',redirect_uris:['http://127.0.0.1:48999/callback'],token_endpoint_auth_method:'none'}});
  assert.equal(registration.status,201,'OAuth client registration');
  const client=registration.json,login=await call('/login');
  const signed=await call('/login',{method:'POST',form:{username:account.username,password:account.password,csrf:hidden(login.text,'csrf')}});
  assert.equal(signed.status,303,'Native account password delegation');
  const verifier=randomBytes(32).toString('base64url');
  const challenge=createHash('sha256').update(verifier).digest('base64url');
  const pending=await call('/authorize?'+new URLSearchParams({client_id:client.client_id,redirect_uri:client.redirect_uris[0],response_type:'code',code_challenge:challenge,code_challenge_method:'S256',scope:'mcp:tools',resource:base+'/mcp',state:'native-test'}));
  assert.equal(pending.status,303,'OAuth authorization');
  const consent=await call(pending.location);assert.equal(consent.status,200,'OAuth consent');
  const approved=await call('/consent',{method:'POST',form:{request:hidden(consent.text,'request'),csrf:hidden(consent.text,'csrf'),decision:'allow'}});
  assert.equal(approved.status,303,'OAuth consent response');
  const code=new URL(approved.location).searchParams.get('code');
  const token=await call('/token',{method:'POST',form:{grant_type:'authorization_code',client_id:client.client_id,code,code_verifier:verifier,redirect_uri:client.redirect_uris[0],resource:base+'/mcp'}});
  assert.equal(token.status,200,'OAuth code exchange');
  const sdk=new Client({name:'abit-native-integration',version:'1.0.0'});
  await sdk.connect(new StreamableHTTPClientTransport(new URL(base+'/mcp'),{requestInit:{headers:{Authorization:'Bearer '+token.json.access_token}}}));
  return {sdk,jar,call,accessToken:token.json.access_token,refreshToken:token.json.refresh_token};
}
function jsonResult(response){
  assert.notEqual(response.isError,true,response.content?.find(c=>c.type==='text')?.text||'MCP operation failed');
  return JSON.parse(response.content.find(c=>c.type==='text').text);
}
async function tool(client,name,args={}){return jsonResult(await client.callTool({name,arguments:args}));}
async function waitJob(client,id,timeout=180000){
  const deadline=Date.now()+timeout;let result;
  while(Date.now()<deadline){
    result=await tool(client,'get_job',{job_id:id});
    if(result.terminal)return result;
    if(result.state==='outcome_unknown'){
      result=await tool(client,'reconcile_job',{job_id:id});if(result.terminal)return result;
    }
    await new Promise(r=>setTimeout(r,250));
  }
  throw new Error('Job did not finish: '+JSON.stringify({jobId:id,state:result?.state,result:result?.result}));
}
test('real OAuth -> MCP -> granted native Windows agent -> durable files, cancellation and browser', {skip:!enabled,timeout:900000},async()=>{
  const checks=[]; const originalPush=checks.push.bind(checks); checks.push=(value)=>{console.log(JSON.stringify({event:'gateway-check',name:value}));return originalPush(value);};
  const report=await runMeshPilot({watchdogMs:900000,progress:event=>console.log(JSON.stringify({pilot:event})),onReady:async context=>{
    const port=await freePort(),base='http://127.0.0.1:'+port;
    const remoteRoot=path.join(context.fixtureDirectory,'browser-runtime');
    const gatewayRuntime=mkdtempSync(path.join(context.runtimeDirectory,'gateway-'));
    const gateway=createRemotePlatform({
      publicUrl:base,meshBaseUrl:context.baseUrl,tlsCa:context.tlsCa,
      runtimeDirectory:gatewayRuntime,
      remoteJournalDirectory:path.join(context.fixtureDirectory,'jobs'),
      remoteBrowserRoot:remoteRoot,pollIntervalMs:300
    });
    await new Promise(resolve=>gateway.server.listen(port,'127.0.0.1',resolve));
    let positive,negative,fixture;
    try{
      positive=await oauthGrant(base,context.operator);negative=await oauthGrant(base,context.denied);
      const who=await tool(positive.sdk,'who_am_i');assert.equal(who.userId,context.operator.userId);checks.push('real-oauth-pkce-native-account');
      const devices=await tool(positive.sdk,'list_devices');assert.ok(devices.some(d=>d.deviceId===context.deviceId&&d.online));
      assert.equal((await tool(negative.sdk,'list_devices')).length,0);checks.push('per-user-device-grants');
      const input={device_id:context.deviceId,request_id:randomUUID(),command:'Write-Output ("ABIT_HOST="+$env:COMPUTERNAME)',shell:'powershell',timeout_ms:60000};
      const submitted=await tool(positive.sdk,'run_shell',input),duplicate=await tool(positive.sdk,'run_shell',input);assert.equal(duplicate.jobId,submitted.jobId);
      const completed=await waitJob(positive.sdk,submitted.jobId);assert.equal(completed.state,'completed',JSON.stringify(completed.result));assert.match(completed.result.output,new RegExp(os.hostname(),'i'));checks.push('selected-host-shell-and-idempotency');
      const editPath=path.join(context.fixtureDirectory,'gateway-edit.txt'),large='ABiT-large-file\n'.repeat(50000);
      const created=await tool(positive.sdk,'write_text_file',{device_id:context.deviceId,request_id:randomUUID(),path:editPath,content:large,expected_sha256:'new'});
      const createdResult=await waitJob(positive.sdk,created.jobId);assert.equal(createdResult.state,'completed',JSON.stringify(createdResult.result));assert.equal(readFileSync(editPath,'utf8'),large);
      const read=await tool(positive.sdk,'read_text_file',{device_id:context.deviceId,path:editPath});assert.equal(read.sha256,createHash('sha256').update(large).digest('hex'));
      const changed=await tool(positive.sdk,'write_text_file',{device_id:context.deviceId,request_id:randomUUID(),path:editPath,content:'verified replacement',expected_sha256:read.sha256});
      const changedResult=await waitJob(positive.sdk,changed.jobId);assert.equal(changedResult.state,'completed',JSON.stringify(changedResult.result));
      const details=JSON.parse(changedResult.result.output.trim());assert.equal(readFileSync(details.backup,'utf8'),large);assert.equal(readFileSync(editPath,'utf8'),'verified replacement');
      const stale=await tool(positive.sdk,'write_text_file',{device_id:context.deviceId,request_id:randomUUID(),path:editPath,content:'must not overwrite',expected_sha256:read.sha256});
      const conflict=await waitJob(positive.sdk,stale.jobId);assert.equal(conflict.state,'failed');assert.equal(readFileSync(editPath,'utf8'),'verified replacement');checks.push('large-file-create-backup-edit-conflict');

      const long=await tool(positive.sdk,'run_shell',{device_id:context.deviceId,request_id:randomUUID(),command:'Start-Sleep -Seconds 90; Write-Output "MUST_NOT_COMPLETE"',timeout_ms:120000});
      const readyUntil=Date.now()+90000;
      while(Date.now()<readyUntil){const state=await tool(positive.sdk,'get_job',{job_id:long.jobId});if(state.state==='running'&&state.result?.code!=='PREPARING')break;if(state.terminal)throw new Error('Long job failed before cancel: '+JSON.stringify(state.result));await new Promise(r=>setTimeout(r,300));}
      await tool(positive.sdk,'cancel_job',{job_id:long.jobId});
      const cancelled=await waitJob(positive.sdk,long.jobId);assert.equal(cancelled.state,'cancelled',JSON.stringify(cancelled.result));checks.push('live-native-child-cancellation');
      const otherJob=await negative.sdk.callTool({name:'get_job',arguments:{job_id:submitted.jobId}});assert.equal(otherJob.isError,true);checks.push('cross-user-job-denial');

      fixture=http.createServer((req,res)=>{res.setHeader('Content-Type','text/html');res.end('<!doctype html><title>Selected server browser proof</title><label>Name <input id="name" aria-label="Name"></label><button id="save" onclick="document.getElementById(\'status\').textContent=\'Saved \'+document.getElementById(\'name\').value">Save</button><p id="status">Ready</p>');});
      await new Promise(resolve=>fixture.listen(0,'127.0.0.1',resolve));
      const prepare=await tool(positive.sdk,'prepare_browser',{device_id:context.deviceId,request_id:randomUUID()});
      const prepared=await waitJob(positive.sdk,prepare.jobId,300000);assert.equal(prepared.state,'completed',JSON.stringify(prepared.result));checks.push('target-browser-install-health');
      const common={device_id:context.deviceId,client_id:'pilot',environment_id:'isolated-fixture',profile:'operator'};
      async function browser(action,session_id,options={}){
        const operation=await tool(positive.sdk,'browser_action',{...common,request_id:randomUUID(),action,session_id,options});
        const job=await waitJob(positive.sdk,operation.jobId);assert.equal(job.state,'completed',JSON.stringify(job.result));
        const response=await positive.sdk.callTool({name:'get_browser_result',arguments:{job_id:operation.jobId}});
        return {job,json:jsonResult(response),response};
      }
      const opened=await browser('open',undefined,{name:'native-mcp-proof',url:'http://127.0.0.1:'+fixture.address().port});
      const session=opened.json.result.sessionId;assert.ok(session);assert.equal(opened.json.result.deviceEvidence.hostname.toLowerCase(),os.hostname().toLowerCase());
      const snapshot=await browser('snapshot',session);
      const inputRef=snapshot.json.result.elements.find(e=>e.name==='Name'),saveRef=snapshot.json.result.elements.find(e=>e.name==='Save');
      assert.ok(inputRef);assert.ok(saveRef);
      await browser('fill',session,{ref:inputRef.ref,value:'ABiT proof'});
      await browser('click',session,{ref:saveRef.ref});
      const after=await browser('snapshot',session);assert.match(after.json.result.text,/Saved ABiT proof/);
      const shot=await browser('screenshot',session);
      const image=shot.response.content.find(block=>block.type==='image');assert.equal(image?.mimeType,'image/jpeg');assert.ok(Buffer.from(image.data,'base64').length>1000);
      writeFileSync(path.join(context.runtimeDirectory,'gateway-browser-proof.jpg'),Buffer.from(image.data,'base64'));
      await browser('close',session);checks.push('target-browser-observed-actions-and-image');
      const route=await positive.call('/console/');assert.equal(route.status,200);assert.match(route.text,/MeshCentral|ABiT|meshCentral|meshserver|mainarea/i);checks.push('authenticated-native-console-proxy');
      const me=await positive.call('/api/me');assert.equal(me.status,200);assert.equal(me.json.userId,context.operator.userId);
      const dashboard=await positive.call('/');assert.equal(dashboard.status,200);assert.match(dashboard.text,/ABiT/);checks.push('real-account-dashboard');
      console.log(JSON.stringify({event:'gateway-native-proof',checks,version:'0.1.0-preview'}));
    }finally{
      const helper=path.join(remoteRoot,'browser-helper.mjs');
      if(existsSync(helper))try{execFileSync(process.execPath,[helper,'stop','--root',path.join(remoteRoot,'browser'),'--token-file',path.join(remoteRoot,'browser.key')],{timeout:15000,stdio:'pipe'});}catch{}
      if(fixture)await new Promise(resolve=>fixture.close(resolve));
      await positive?.sdk.close();await negative?.sdk.close();await gateway.close();rmSync(gatewayRuntime,{recursive:true,force:true});
    }
  }});
  assert.equal(report.status,'passed');assert.equal(report.cleanup.processesStopped,true);assert.ok(checks.includes('real-account-dashboard'));
});
