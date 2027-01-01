import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,writeFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import path from 'node:path';
import os from 'node:os';
import http from 'node:http';
import {createErpStaffProvider,createErpStaffSessions,erpTransport} from '../src/abit-erp-staff-auth.mjs';
import {createRemotePlatform} from '../src/abit-remote-platform.mjs';
const staff='staff@example.test',publicUrl='https://remote.example.test',clientId='fixture-client-id',clientSecret='fixture-only-not-live-secret',token='test-token-long-enough-for-validation';
const now=Date.now();
function mockProvider({active=true,enabled=1,scope='openid',aud=clientId,user=staff}={}){
 const calls=[];
 const fetcher=async(url,opts)=>{
  calls.push({url,opts});let value;
  if(url.endsWith('.get_token'))value={access_token:token,token_type:'Bearer',scope:'openid'};
  else if(url.endsWith('.introspect_token'))value={active,client_id:clientId,iss:'https://erp.abit.ai',aud,exp:Math.floor(now/1000)+300,scope};
  else if(url.endsWith('get_logged_user'))value={message:user};
  else if(url.includes('frappe.client.get_value?'))value={message:{name:user,enabled,user_type:'System User'}};
  else if(url.endsWith('.revoke_token'))value={};
  else assert.fail('unexpected endpoint');
  return new Response(JSON.stringify(value),{status:200});
 };
 return {calls,provider:createErpStaffProvider({clientId,clientSecret,approvedUsers:[staff],publicUrl,fetcher,now:()=>now})};
}
test('ERP OAuth uses pinned redirect, code + PKCE, canonical principal and restricted identity read',async()=>{
 const {provider,calls}=mockProvider();
 const url=new URL(provider.begin({state:'fixture-state',challenge:'fixture-challenge'}));
 assert.equal(url.origin,'https://erp.abit.ai');assert.equal(url.searchParams.get('scope'),'openid');assert.equal(url.searchParams.get('code_challenge_method'),'S256');
 assert.equal(url.searchParams.get('redirect_uri'),publicUrl+'/staff/callback');
 const result=await provider.complete({code:'test-code',verifier:'test-verifier'});
 assert.equal(result.proof.user,staff);assert.equal(calls[0].opts.body.get('code_verifier'),'test-verifier');
 assert.equal(calls[0].opts.redirect,'error');assert.equal(calls[0].opts.headers.Authorization,undefined);assert.equal(calls[0].opts.body.get('client_id'),clientId);assert.equal(calls[0].opts.body.get('client_secret'),clientSecret);assert.equal(calls[2].opts.headers.Authorization,'Bearer '+token);
 assert.deepEqual(JSON.parse(new URL(calls[3].url).searchParams.get('fieldname')),['name','enabled','user_type']);
 await provider.revoke(result.tokens);assert.match(calls.at(-1).url,/revoke_token$/);
});
test('wrong OAuth audience, non-openid scope, inactive token, unapproved or disabled staff denied and token revoked',async()=>{
 for(const settings of [{aud:'other'},{scope:'openid all'},{active:false},{user:'external@example.test'},{enabled:0}]){
  const {provider,calls}=mockProvider(settings);
  await assert.rejects(provider.complete({code:'fixture',verifier:'fixture'}));
  assert.match(calls.at(-1).url,/revoke_token$/);
 }
});
test('staff-only browser flow binds state, isolates native routes, requires CSRF and client consent, delivers input, revokes on logout',async()=>{
 const runtime=mkdtempSync(path.join(os.tmpdir(),'abit-erp-staff-test-'));
 const exe=Buffer.from('MZ-fixture-executable');
 writeFileSync(path.join(runtime,'ABiT.Remote.Client.exe'),exe,{mode:0o600});
 let verified=true,revokeCount=0,completed=0;
 const provider={begin({state}){return 'https://erp.abit.ai/login?state='+state;},async complete(){completed++;return {tokens:{access:'fixture'},proof:{user:staff,expiresAt:Date.now()+60000}};},async verify(){if(verified==='unavailable')throw Object.assign(Error('temporary'),{status:503});if(!verified)throw Error('disabled');return {user:staff,expiresAt:Date.now()+60000};},async revoke(){revokeCount++;}};
 const auth={install(){},authenticateDashboard(){return null;},authenticateBearer(){return null;},dashboardCsrf(){return null;},close(){}};
 const reserve=http.createServer();await new Promise(resolve=>reserve.listen(0,'127.0.0.1',resolve));const port=reserve.address().port;await new Promise(resolve=>reserve.close(resolve));
 const platform=createRemotePlatform({publicUrl,internalHosts:['127.0.0.1:'+port],runtimeDirectory:runtime,auth,enableAttendedSupport:true,attendedOperators:['user/console/native'],attendedClientSha256:createHash('sha256').update(exe).digest('hex'),staffOAuth:{provider}});
 await new Promise(resolve=>platform.server.listen(port,'127.0.0.1',resolve));
 const base='http://127.0.0.1:'+platform.server.address().port;
 const req=(route,opts={})=>fetch(base+route,{...opts,headers:{Host:'remote.example.test',...(opts.headers||{})},redirect:'manual'});
 const cookie=(r,kind)=>r.headers.getSetCookie().find(v=>v.startsWith('__Secure-abit_staff_'+kind+'=')).split(';')[0];
 try{
  assert.equal((await req('/staff/attended/download')).status,403);
  const publicLogin=await req('/staff/login');assert.equal(publicLogin.status,303);assert.equal(publicLogin.headers.get('location'),'/login');
  assert.equal((await req('/staff/login',{method:'POST'})).status,403);
  const start=await req('/staff/login',{method:'POST',headers:{Origin:publicUrl}});assert.equal(start.status,303);
  const flowCookie=cookie(start,'flow'),state=new URL(start.headers.get('location')).searchParams.get('state');
  assert.equal((await req('/staff/callback?state=wrong&code=invalid',{headers:{Cookie:flowCookie}})).status,403);
  assert.equal(completed,0);
  const done=await req('/staff/callback?state='+state+'&code=valid',{headers:{Cookie:flowCookie}});
  assert.equal(done.status,303);assert.equal(done.headers.get("location"),"/staff/workspace");assert.equal(completed,1);
  const sessionCookie=cookie(done,'session');
  const me=await req('/staff/api/me',{headers:{Cookie:sessionCookie}}).then(r=>r.json());
  assert.equal(me.email,staff);assert.equal(me.meshCookie,undefined);
  for(const route of ['/api/devices','/api/jobs','/mcp','/staff/api/devices','/staff/api/jobs']){
   const r=await req(route,{method:route==='/mcp'?'POST':'GET',headers:{Cookie:sessionCookie}});assert.ok([401,404].includes(r.status),route+' '+r.status);
  }
  const download=await req('/staff/attended/download',{headers:{Cookie:sessionCookie}});
  assert.deepEqual(Buffer.from(await download.arrayBuffer()),exe);
  const post=(route,body,headers={})=>req(route,{method:'POST',headers:{'Content-Type':'application/json',...headers},body:JSON.stringify(body)});
  const host=await post('/attended-host/register',{}).then(r=>r.json());
  const headers={Cookie:sessionCookie,Origin:publicUrl,'X-CSRF-Token':me.csrf,'X-ABiT-Session':me.sessionId};
  assert.equal((await post('/staff/api/attended/request',{id:host.id,control:true},{Cookie:sessionCookie,Origin:publicUrl})).status,403);
  const call=(action,b)=>post('/staff/api/attended/'+action,b,headers);
  const request=await call('request',{id:host.id,control:true}).then(r=>r.json());
  const own={id:host.id,requestId:request.requestId},hostHeaders={Authorization:'Bearer '+host.token};
  const hostCall=(action,b)=>post('/attended-host/'+host.id+'/'+action,b,hostHeaders);
  assert.equal((await call('input',{...own,seq:1,event:{kind:'key',key:'Enter'}})).status,403);
  await hostCall('decision',{requestId:own.requestId,accept:true,monitors:1});
  const jpeg=Buffer.from([255,216,255,224,10,20,255,217]).toString('base64');
  const f=await hostCall('frame',{requestId:own.requestId,jpeg,monitor:0,displayRevision:0}).then(r=>r.json());
  assert.equal((await call('status',own).then(r=>r.json())).frame.jpeg,jpeg);
  for(const event of [{kind:'click',button:'left',x:.2,y:.4},{kind:'text',text:'QA'},{kind:'key',key:'Enter'}])assert.equal((await call('input',{...own,seq:f.seq,event})).status,200);
  assert.equal((await hostCall('poll',{}).then(r=>r.json())).events.length,3);
  assert.equal((await req('/staff/logout',{method:'POST',headers:{Cookie:sessionCookie,Origin:publicUrl,'Content-Type':'application/x-www-form-urlencoded'},body:'csrf='+me.csrf})).status,303);
  assert.equal(revokeCount,1);assert.equal((await hostCall('poll',{}).then(r=>r.json())).request.state,'stopped');
  assert.equal((await req('/staff/api/me',{headers:{Cookie:sessionCookie}})).status,401);
  assert.equal((await req('/staff/callback?state='+state+'&code=valid',{headers:{Cookie:flowCookie}})).status,403);
  const start2=await req('/staff/login',{method:'POST',headers:{Origin:publicUrl}});const state2=new URL(start2.headers.get('location')).searchParams.get('state');
  const done2=await req('/staff/callback?state='+state2+'&code=valid',{headers:{Cookie:cookie(start2,'flow')}});const cookie2=cookie(done2,'session');
  assert.equal((await req('/staff/api/me',{headers:{Cookie:cookie2}})).status,200);
  verified='unavailable';await new Promise(resolve=>setTimeout(resolve,5100));
  assert.equal((await req('/staff/attended',{headers:{Cookie:cookie2}})).status,503);
  assert.equal(revokeCount,1);
  assert.equal((await req('/staff/workspace',{headers:{Cookie:cookie2}})).status,503);
  verified=true;assert.equal((await req('/staff/api/me',{headers:{Cookie:cookie2}})).status,200);
  const landing=await req('/staff/login',{headers:{Cookie:cookie2}});assert.equal(landing.status,303);assert.equal(landing.headers.get('location'),'/staff/workspace');
  verified=false;await new Promise(resolve=>setTimeout(resolve,5100));
  assert.equal((await req('/staff/api/me',{headers:{Cookie:cookie2}})).status,403);assert.equal(revokeCount,2);
 }finally{await platform.close();rmSync(runtime,{recursive:true,force:true});}
});

test('password uses the existing ERP session and verifies identity before granting any access',async()=>{
 for(const kind of ['staff','other','guest','mfa','mismatch','disabled','bad','boolean','duplicate','conflicting','omitted','portal','wrong-profile','missing-enabled']){
  let posts=0;
  const user=kind==='other'?'other@example.test':staff;
  const fetcher=async(url,opts)=>{
   assert.equal(opts.redirect,'error');
   if(url==='https://erp.abit.ai/api/method/login'){
    posts++;assert.equal(opts.body.get('usr'),user);assert.equal(opts.body.get('pwd'),'fixture');
    const headers=new Headers({'Set-Cookie':'sid=fixture-session-123456789; HttpOnly; Secure'});
    if(kind==='duplicate')headers.append('Set-Cookie','sid=fixture-session-123456789; Secure');
    if(kind==='conflicting')headers.append('Set-Cookie','sid=fixture-session-987654321; Secure');
    return Response.json(kind==='mfa'?{verification:{}}:{message:'Logged In'},{status:kind==='bad'?401:200,headers});
   }
   assert.equal(opts.headers.Cookie,'sid=fixture-session-123456789');
   if(url.endsWith('get_logged_user'))return Response.json({message:kind==='guest'?'Guest':kind==='mismatch'?'wrong@example.test':user});
   if(url.includes('frappe.client.get_value')){
    assert.deepEqual(JSON.parse(new URL(url).searchParams.get('fieldname')),['name','enabled']);
    return Response.json({message:{name:kind==='wrong-profile'?'other@example.test':user,
     enabled:kind==='missing-enabled'?undefined:kind==='disabled'?0:kind==='boolean'?true:1,
     user_type:kind==='omitted'?undefined:kind==='portal'?'Website User':'System User'}});
   }
   assert.ok(url.endsWith('/logout'));return Response.json({});
  };
  const provider=createErpStaffProvider({clientId,clientSecret,approvedUsers:[staff],publicUrl,fetcher});
  const result=provider.passwordLogin(user,'fixture');
  if(['staff','boolean','duplicate','omitted','portal'].includes(kind))assert.equal((await result).proof.attended,true);
  else await assert.rejects(result);
  assert.equal(posts,kind==='other'?0:1);
 }
});

test('ERP transport rejects foreign origins, redirects and cancelled calls before sending',async()=>{
 const signal=AbortSignal.timeout(5000);
 for(const url of ['https://other.example.test/api/method/login','http://erp.abit.ai/api/method/login','https://foo@erp.abit.ai/api/method/login','https://erp.abit.ai/login'])
  await assert.rejects(erpTransport(url,{signal,redirect:'error'}));
 await assert.rejects(erpTransport('https://erp.abit.ai/api/method/login',{signal,redirect:'follow'}));
 await assert.rejects(erpTransport('https://erp.abit.ai/api/method/login',{signal:AbortSignal.abort(),redirect:'error'}));
});
test('transient portal read retries once, password submission never retries',async()=>{
 for(const failPost of [false,true]){
  let posts=0,reads=0;
  const fetcher=async(url,opts)=>{
   if(opts.method==='POST'){
    posts++;if(failPost)throw Object.assign(Error('timeout'),{code:'ETIMEDOUT'});
    return Response.json({message:'Logged In'},{headers:{'Set-Cookie':'sid=fixture-session-123456789; HttpOnly; Secure'}});
   }
   if(url.endsWith('get_logged_user')){
    if(++reads===1)throw Error('timeout');
    return Response.json({message:staff});
   }
   return Response.json({message:{name:staff,enabled:1,user_type:'System User'}});
  };
  const provider=createErpStaffProvider({clientId,clientSecret,approvedUsers:[staff],publicUrl,fetcher});
  const result=provider.passwordLogin(staff,'fixture');
  if(failPost)await assert.rejects(result,{status:503});
  else assert.equal((await result).proof.user,staff);
  assert.equal(posts,1);assert.equal(reads,failPost?0:2);
 }
});

test('approved portal identity must match the submitted address and remain enabled at recheck',async()=>{
 const another='another@example.test';
 let active=1,principal=staff;
 const fetcher=async url=>{
  if(url.endsWith('/login'))return Response.json({message:'Logged In'},{headers:{'Set-Cookie':'sid=fixture-session-123456789; Secure; HttpOnly'}});
  if(url.endsWith('get_logged_user'))return Response.json({message:principal});
  if(url.includes('frappe.client.get_value'))return Response.json({message:{name:principal,enabled:active}});
  assert.ok(url.endsWith('/logout'));return Response.json({});
 };
 const provider=createErpStaffProvider({clientId,clientSecret,approvedUsers:[staff,another],publicUrl,fetcher});
 const result=await provider.passwordLogin(staff,'fixture');
 assert.equal(result.proof.attended,true);
 active=0;await assert.rejects(provider.verify(result.tokens));
 active=1;principal=another;await assert.rejects(provider.passwordLogin(staff,'fixture'));
});

test('verified active support crosses 15 minutes but respects inactivity and absolute expiry',async t=>{
 for(const activeMinutes of [0,20,59]){
  let time=0,ended=0;
  const proof={user:staff,attended:true,expiresAt:7200000};
  const sessions=createErpStaffSessions({publicUrl,now:()=>time,onEnded:()=>ended++,provider:{
   async passwordLogin(){return {tokens:{sid:'fixture'},proof};},
   async verify(){return proof;},async revoke(){}
  }});
  t.after(()=>sessions.close());
  const req={headers:{origin:publicUrl}};
  let expiry;
  const res={cookie(name,value,opts){
   assert.equal(opts.secure,true);assert.equal(opts.httpOnly,true);
   req.headers.cookie=name+'='+value;expiry=time+opts.maxAge;
  },redirect(){}};
  await sessions.loginPassword(req,res,staff,'fixture','/attended');
  assert.equal(expiry,900000);
  for(let minute=1;minute<=activeMinutes;minute++){
   time=minute*60000;
   const s=await sessions.authenticate(req);
   sessions.renewActiveSupport(req,res,s);
   assert.equal(expiry,Math.min(time+900000,3600000));
  }
  time=expiry;
  await assert.rejects(sessions.authenticate(req),e=>e.status===401);
  assert.equal(ended,1);
 }
});

test('pairing requires active ERPNext profile and separates recreated accounts',async()=>{
 const {verifyPairingUser}=await import('../src/abit-erp-pairing.mjs');
 let created='2026-12-30 02:00:00.123456',revoked=0;
 const provider=createErpStaffProvider({clientId,clientSecret,approvedUsers:[staff],publicUrl,pairingIdentity:true,fetcher:async url=>{
   if(url.endsWith('/login'))return Response.json({message:'Logged In'},{headers:{'Set-Cookie':'sid=fixture-session-123456789; Secure'}});
   if(url.endsWith('get_logged_user'))return Response.json({message:staff});
   if(url.includes('get_value'))return Response.json({message:{name:staff,enabled:1,creation:created}});
   assert.ok(url.endsWith('/logout'));revoked++;return Response.json({});
 }});
 const first=await verifyPairingUser(provider,staff,'fixture');
 assert.match(first.abitImmutableId,/^~erp:[a-f0-9]{64}$/);
 assert.deepEqual(first.memberOf,[]);
 created='2026-12-31 02:00:00';
 assert.notEqual((await verifyPairingUser(provider,staff,'fixture')).abitImmutableId,first.abitImmutableId);
 created=undefined;
 await assert.rejects(verifyPairingUser(provider,staff,'fixture'));
 await assert.rejects(verifyPairingUser(provider,'other@example.test','fixture'));
 assert.equal(revoked,3);
});

test('remembered staff sign-in uses only the verified provider lifetime and remains revocable',async t=>{
 let time=0,enabled=true;const proof={user:staff,attended:true,expiresAt:1800000};
 const sessions=createErpStaffSessions({publicUrl,now:()=>time,provider:{
   async passwordLogin(){return {tokens:{sid:'fixture'},proof};},
   async verify(){if(!enabled)throw Object.assign(Error('disabled'),{status:403});return proof;},async revoke(){}
 }});
 t.after(()=>sessions.close());
 const req={headers:{origin:publicUrl}};
 let maxAge;
 const res={cookie(name,value,opts){req.headers.cookie=name+'='+value;maxAge=opts.maxAge;assert.ok(opts.secure&&opts.httpOnly);},redirect(){}};
 await sessions.loginPassword(req,res,staff,'fixture','/',true);
 assert.equal(maxAge,1800000);
 time=960000;assert.equal((await sessions.authenticate(req)).ctx.scope,'attended-only');
 enabled=false;time+=6000;
 await assert.rejects(sessions.authenticate(req),e=>e.status===403);
 await assert.rejects(sessions.authenticate(req),e=>e.status===401);
});

test('opt-in staff session renews against the live provider before each proof expires, without retaining a password',async t=>{
 let time=0,allowed=true,renewals=0,loginCount=0,revoked=0;
 const proof=()=>({user:staff,attended:true,expiresAt:time+3600000});
 const sessions=createErpStaffSessions({publicUrl,now:()=>time,provider:{
  async passwordLogin(){loginCount++;return {tokens:{sid:'fixture',expiresAt:3600000},proof:proof()};},
  async verify(tokens){if(!allowed)throw Object.assign(Error('denied'),{status:403});return {user:staff,attended:true,expiresAt:tokens.expiresAt};},
  async renewPasswordSession(tokens){assert.equal(tokens.sid,'fixture');assert.ok(tokens.expiresAt>time);if(!allowed)throw Object.assign(Error('denied'),{status:403});renewals++;return {tokens:{sid:'fixture',expiresAt:time+3600000},proof:proof()};},
  async revoke(){revoked++;}
 }});
 t.after(()=>sessions.close());
 const req={headers:{origin:publicUrl}};
 const res={cookie(name,value,opts){req.headers.cookie=name+'='+value;assert.equal(opts.maxAge,400*86400000);},redirect(){}};
 await sessions.loginPassword(req,res,staff,'fixture-password','/',true);
 for(let i=1;i<=4;i++){
  time+=3360000;let rolling=0;delete req._abitStaffRememberRenewed;
  req.method='GET';req.res={headersSent:false,cookie(_name,_value,opts){assert.equal(opts.maxAge,400*86400000);rolling++;}};
  assert.equal((await sessions.authenticate(req)).ctx.scope,'attended-only');assert.equal(rolling,1);
 }
 assert.equal(loginCount,1);assert.equal(renewals,4);
 allowed=false;time+=3360000;
 await assert.rejects(sessions.authenticate(req),e=>e.status===403);
 assert.equal(revoked,1);
 await assert.rejects(sessions.authenticate(req),e=>e.status===401);
});

test('remembered staff browser cookie survives a gateway restart with encrypted-store adapter, then requires fresh ERP proof',async t=>{
 let time=0,verifications=0,revoked=0;
 const stored=new Map(),rememberStore={load:()=>[...stored.values()].map(value=>structuredClone(value)),save:(key,value)=>stored.set(key,{key,...structuredClone(value)}),remove:key=>stored.delete(key)};
 const provider={
  async passwordLogin(){return {tokens:{sid:'fixture',expiresAt:3600000},proof:{user:staff,attended:true,expiresAt:3600000}};},
  async verify(tokens){verifications++;return {user:staff,attended:true,expiresAt:tokens.expiresAt};},
  async renewPasswordSession(tokens){return {tokens:{...tokens,expiresAt:time+3600000},proof:{user:staff,attended:true,expiresAt:time+3600000}};},
  async revoke(){revoked++;}
 };
 let s=createErpStaffSessions({publicUrl,now:()=>time,provider,rememberStore});
 t.after(()=>s.close());
 const req={headers:{origin:publicUrl}},res={cookie(name,value){req.headers.cookie=name+'='+value;},redirect(){}};
 await s.loginPassword(req,res,staff,'fixture','/',true);
 assert.equal(stored.size,1);s.close();assert.equal(revoked,0);
 time=10000;s=createErpStaffSessions({publicUrl,now:()=>time,provider,rememberStore});
 assert.equal((await s.authenticate(req)).ctx.email,staff);assert.equal(verifications,1);
 time=3360000;await s.authenticate(req);assert.equal([...stored.values()][0].until,time+3600000);
});
