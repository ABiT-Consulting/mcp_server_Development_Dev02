import test from 'node:test';
import assert from 'node:assert/strict';
import express from 'express';
import { createServer } from 'node:http';
import { DatabaseSync } from 'node:sqlite';
import { randomBytes, createHash } from 'node:crypto';
import { mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createRemoteAuth } from '../src/abit-remote-auth.mjs';
import { validateAdConfiguration } from '../src/abit-ad-profile.mjs';
import { GOOGLE_CALLBACK } from '../src/abit-google-signin.mjs';

const SID='S-1-5-21-111-222-333',PASSWORD='synthetic-only-ad-password-83';
const configuration=validateAdConfiguration({realm:'ABITCONS.COM',upnSuffix:'abitcons.com',dcHostname:'devserver16.abitcons.com',searchBase:'DC=abitcons,DC=com',domainSid:SID,netbiosDomain:'ABITCONSULTING',requiredGroupSids:[SID+'-513']});
const GOOGLE='123456789-syntheticclient.apps.googleusercontent.com',SUB='101234567890123456789';
const hidden=(html,name='csrf')=>html.match(new RegExp('name="'+name+'" value="([^"]+)"'))?.[1];
const opaque=()=>randomBytes(32).toString('base64url');
const digest=value=>createHash('sha256').update(value).digest('base64url');
const uid=rid=>'user/console/~ad:'+SID+'-'+rid;
async function fixture(t,overrides={}) {
  const directory=mkdtempSync(join(tmpdir(),'abit-ad-signin-')),server=createServer();
  await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
  let clock=Date.now();
  const f={directory,base:'http://127.0.0.1:'+server.address().port,calls:[],ended:[],statusCalls:[],workEnded:[],statusAllowed:new Map()};
  f.advance=seconds=>{clock+=seconds*1000;};
  t.after(async()=>{server.closeAllConnections();await new Promise(resolve=>server.close(resolve));f.auth?.close();rmSync(directory,{recursive:true,force:true});});
  const googleBackend={
    async begin(){
      const state=opaque(),p=new URLSearchParams({client_id:GOOGLE,redirect_uri:f.base+GOOGLE_CALLBACK,response_type:'code',scope:'openid profile email',code_challenge:opaque(),code_challenge_method:'S256',state,nonce:opaque(),prompt:'select_account'});
      return {url:'https://accounts.google.com/o/oauth2/v2/auth?'+p,state,cookie:'synthetic-google-flow-cookie'};
    },
    async complete(){return {cookie:'synthetic-google-account-cookie',identity:{_id:'user/console/~oidc:'+SUB,name:'Legacy Google user',email:'legacy@gmail.com',emailVerified:true}};}
  };
  f.options={
    publicUrl:f.base,meshBaseUrl:'http://127.0.0.1:39999/console/',
    dbPath:join(directory,'auth.sqlite'),keyFile:join(directory,'auth.key'),ad:configuration,
    persistentAuthorization:true,now:()=>clock,adStatusCheck:async input=>{f.statusCalls.push(input.sid);if(f.statusPause)await f.statusPause;if(f.statusError)throw new Error('synthetic-private-directory-detail');return {allowed:f.statusAllowed.get(input.sid)!==false};},onWorkIdentityEnded:userId=>f.workEnded.push(userId),allowedRedirectUris:['https://chatgpt.com/connector_platform_oauth_redirect'],
    googleMesh:googleBackend,
    loginMesh:async input=>{
      f.calls.push({username:input.username,token:input.token,passwordUsed:input.password===PASSWORD});
      if(f.backendError)throw new Error('synthetic-private-backend-detail');
      const who=input.username.toLowerCase().startsWith('jamal.nasir@')?'jamal.nasir':'jam.kamran';
      return {cookie:'synthetic-private-ad-cookie-'+who,identity:{_id:uid(who==='jam.kamran'?1001:1002),name:who,email:who+'@abitcons.com',emailVerified:false},...f.resultOverride};
    },
    onSessionEnded:sid=>f.ended.push(sid),...overrides
  };
  let app;
  f.restart=(options={})=>{
    f.auth?.close();f.options={...f.options,...options};app=express();
    f.auth=createRemoteAuth(f.options);f.auth.install(app);
    app.get('/session',(req,res)=>{const s=f.auth.authenticateDashboard(req);return s?res.json({userId:s.userId,sessionId:s.sessionId,scope:s.scope,expiresAt:s.expiresAt,csrf:f.auth.dashboardCsrf(req)}):res.sendStatus(401);});
    app.get('/console/identity',async(req,res)=>{const s=f.auth.authenticateDashboard(req);if(!s)return res.sendStatus(401);await f.auth.requireWorkIdentity(s);return res.json({userId:s.userId,sessionId:s.sessionId,scope:s.scope});});
    app.get('/who',async(req,res)=>{const s=await f.auth.authenticateBearer(req);return s?res.json({userId:s.userId}):res.sendStatus(401);});
    app.use((err,req,res,next)=>res.status(500).send('Safe fixture error'));
  };
  f.restart();server.on('request',(req,res)=>app(req,res));
  f.call=async(path,{method='GET',jar,form,json,headers={}}={})=>{
    const h={...headers};if(jar?.size)h.Cookie=[...jar].map(([k,v])=>k+'='+v).join('; ');
    if(method!=='GET'&&!Object.hasOwn(h,'Origin'))h.Origin=f.base;
    let body;if(form){h['Content-Type']='application/x-www-form-urlencoded';body=new URLSearchParams(Object.entries(form).filter(([,v])=>v!==undefined));}
    if(json){h['Content-Type']='application/json';body=JSON.stringify(json);}
    const r=await fetch(f.base+path,{method,headers:h,body,redirect:'manual'});
    if(jar)for(const line of r.headers.getSetCookie()){const pair=line.split(';',1)[0],i=pair.indexOf('='),key=pair.slice(0,i),value=pair.slice(i+1);if(value)jar.set(key,value);else jar.delete(key);}
    const text=await r.text();
    return {status:r.status,text,headers:r.headers,location:r.headers.get('location'),data:r.headers.get('content-type')?.includes('application/json')?JSON.parse(text):null};
  };
  f.login=async(jar,username='jam.kamran@abitcons.com',extra={})=>{
    const page=await f.call('/login',{jar});
    return f.call('/login',{method:'POST',jar,form:{csrf:hidden(page.text),username,password:PASSWORD,...extra}});
  };
  return f;
}
async function issue(f,jar,client,{exchange=true}={}) {
  if(!client){const r=await f.call('/register',{method:'POST',json:{client_name:'Synthetic AD connector',redirect_uris:['https://chatgpt.com/connector_platform_oauth_redirect'],token_endpoint_auth_method:'none'}});assert.equal(r.status,201,r.text);client=r.data;}
  const verifier=opaque(),start=await f.call('/authorize?'+new URLSearchParams({client_id:client.client_id,redirect_uri:client.redirect_uris[0],response_type:'code',code_challenge:digest(verifier),code_challenge_method:'S256',scope:'mcp:tools',resource:f.base+'/mcp',state:'ad-test-state'}),{jar});
  assert.equal(start.status,303,start.text);assert.ok(start.location.startsWith('/consent?'));
  const page=await f.call(start.location,{jar});
  const accepted=await f.call('/consent',{method:'POST',jar,form:{request:hidden(page.text,'request'),csrf:hidden(page.text),decision:'allow'}});
  assert.equal(accepted.status,303,accepted.text);
  const code=new URL(accepted.location).searchParams.get('code');
  if(!exchange)return {client,code,verifier};
  const token=await f.call('/token',{method:'POST',form:{grant_type:'authorization_code',client_id:client.client_id,code,code_verifier:verifier,redirect_uri:client.redirect_uris[0],resource:f.base+'/mcp'}});
  assert.equal(token.status,200,token.text);return {client,tokens:token.data};
}
test('AD sign-in presents company credentials, branded same-origin content and no additional app authenticator',async t=>{
  const f=await fixture(t),page=await f.call('/login');
  assert.equal(page.status,200);assert.match(page.text,/Windows Active Directory/);assert.match(page.text,/jam\.kamran@abitcons\.com/);
  assert.match(page.text,/\/assets\/ar-logo\.png/);assert.match(page.headers.get('content-security-policy'),/img-src 'self'/);
  assert.doesNotMatch(page.text,/Continue with Google|Continue with Microsoft|name="token"|Set up your authenticator/);
  assert.doesNotMatch(page.headers.get('content-security-policy'),/accounts\.google|login\.microsoft/);
  for(const route of ['/setup','/mfa/setup','/mfa/cancel'])assert.equal((await f.call(route)).status,404);
  assert.equal((await f.call('/api/setup/approve',{method:'POST',json:{}})).status,404);
});
test('company login uses native SID and keeps password and native cookies out of durable plaintext',async t=>{
  const f=await fixture(t),jar=new Map(),r=await f.login(jar,'JAM.KAMRAN@ABITCONS.COM');
  assert.equal(r.status,303,r.text);assert.equal((await f.call('/session',{jar})).data.userId,uid(1001));
  assert.deepEqual(f.calls,[{username:'JAM.KAMRAN@ABITCONS.COM',token:undefined,passwordUsed:true}]);
  const bytes=readdirSync(f.directory).filter(n=>n!=='auth.key').map(n=>readFileSync(join(f.directory,n)).toString('utf8')).join('');
  assert.ok(!bytes.includes(PASSWORD));assert.ok(!bytes.includes('synthetic-private-ad-cookie'));
  assert.ok(!r.headers.getSetCookie().join(';').includes('synthetic-private-ad-cookie'));
});
test('AD public form rejects local tokens, wrong domains and verification-code substitution before native login',async t=>{
  const f=await fixture(t),jar=new Map();
  for(const name of ['jam.kamran','~t:synthetic-token','user/console/local','jam.kamran@gmail.com','jam.kamran@abitcons.com.attacker.invalid','jam.kamran\\@abitcons.com']){
    const r=await f.login(jar,name);assert.equal(r.status,400,name);assert.doesNotMatch(r.text,new RegExp(PASSWORD));
  }
  assert.equal((await f.login(jar,'jam.kamran@abitcons.com',{token:'123456'})).status,400);assert.equal(f.calls.length,0);
});
test('wrong-origin and replayed AD login forms never establish a native identity',async t=>{
  const f=await fixture(t),jar=new Map(),page=await f.call('/login',{jar}),form={csrf:hidden(page.text),username:'jam.kamran@abitcons.com',password:PASSWORD};
  assert.equal((await f.call('/login',{method:'POST',jar,form,headers:{Origin:'https://attacker.invalid'}})).status,403);assert.equal(f.calls.length,0);
  assert.equal((await f.call('/login',{method:'POST',jar,form})).status,303);
  assert.equal((await f.call('/login',{method:'POST',jar,form})).status,403);assert.equal(f.calls.length,1);
});
test('directory failures and mismatched native identities cannot fall back to another account or MFA enrollment',async t=>{
  const f=await fixture(t),jar=new Map();f.backendError=true;
  const failure=await f.login(jar);assert.equal(failure.status,401);assert.match(failure.text,/wait 15 minutes before trying again/);assert.doesNotMatch(failure.text,/synthetic-private-backend-detail|synthetic-only-ad-password/);f.backendError=false;
  for(const change of [
    {identity:{_id:'user/console/local',email:'jam.kamran@abitcons.com'}},
    {identity:{_id:'user/console/~oidc:'+SUB,email:'jam.kamran@abitcons.com'}},
    {identity:{_id:'user/console/~ad:S-1-5-21-444-555-666-1001',email:'jam.kamran@abitcons.com'}},
    {identity:{_id:uid(1002),email:'jamal.nasir@abitcons.com'}},
    {enrollmentRequired:true}
  ]){f.resultOverride=change;assert.equal((await f.login(jar)).status,502);assert.equal((await f.call('/session',{jar})).status,401);}
});
test('one connector has separate AD identities, grants and targeted directory revocation',async t=>{
  const f=await fixture(t),kamran=new Map(),jamal=new Map();
  assert.equal((await f.login(kamran)).status,303);const k=await issue(f,kamran);
  assert.equal((await f.login(jamal,'jamal.nasir@abitcons.com')).status,303);const j=await issue(f,jamal,k.client);
  const who=token=>f.call('/who',{headers:{Authorization:'Bearer '+token}});
  assert.equal((await who(k.tokens.access_token)).data.userId,uid(1001));assert.equal((await who(j.tokens.access_token)).data.userId,uid(1002));
  assert.throws(()=>f.auth.revokeWorkIdentity('user/console/~oidc:'+SUB));assert.throws(()=>f.auth.revokeWorkIdentity(uid(1001),'unknown-event'));
  const revoked=f.auth.revokeWorkIdentity(uid(1001),'directory-group-removed');assert.equal(revoked.revokedGrants,1);assert.equal(revoked.endedSessions,1);assert.equal(f.ended.length,1);
  assert.equal((await who(k.tokens.access_token)).status,401);assert.equal((await who(j.tokens.access_token)).status,200);
  assert.equal((await f.call('/session',{jar:kamran})).status,401);assert.equal((await f.call('/session',{jar:jamal})).status,200);
  const refresh=await f.call('/token',{method:'POST',form:{grant_type:'refresh_token',client_id:k.client.client_id,refresh_token:k.tokens.refresh_token,resource:f.base+'/mcp'}});
  assert.equal(refresh.status,400);
});
test('temporary Google migration remains explicit and keeps legacy grants separate from AD',async t=>{
  const f=await fixture(t,{googleClientId:GOOGLE,adGoogleMigration:true}),oldJar=new Map(),adJar=new Map();
  const page=await f.call('/login',{jar:oldJar});assert.match(page.text,/Existing Google sign-in during migration/);
  const start=await f.call('/login/google',{method:'POST',jar:oldJar,form:{csrf:hidden(page.text)}});assert.equal(start.status,303,start.text);
  const state=new URL(start.location).searchParams.get('state'),finish=await f.call(GOOGLE_CALLBACK+'?'+new URLSearchParams({code:'synthetic-code',state}),{jar:oldJar});
  assert.equal(finish.status,303,finish.text);assert.equal((await f.call('/session',{jar:oldJar})).data.userId,'user/console/~oidc:'+SUB);
  const legacy=await issue(f,oldJar);assert.equal((await f.login(adJar)).status,303);const ad=await issue(f,adJar,legacy.client);
  f.auth.revokeWorkIdentity(uid(1001),'directory-disabled');
  assert.equal((await f.call('/who',{headers:{Authorization:'Bearer '+legacy.tokens.access_token}})).data.userId,'user/console/~oidc:'+SUB);
  assert.equal((await f.call('/who',{headers:{Authorization:'Bearer '+ad.tokens.access_token}})).status,401);
});
test('mixed AD providers and implicit Google migration are rejected before authentication',async t=>{
  for(const overrides of [{googleClientId:GOOGLE},{adGoogleMigration:true},{ad:undefined,adGoogleMigration:true,googleClientId:GOOGLE},{adGoogleMigration:'1'}]){
    await assert.rejects(fixture(t,overrides),/reviewed identity provider/);
  }
});

test('AD directory eligibility is rechecked at 300 seconds and revokes only the disabled SID',async t=>{
  const f=await fixture(t),kamran=new Map(),jamal=new Map();
  await f.login(kamran);const k=await issue(f,kamran);await f.login(jamal,'jamal.nasir@abitcons.com');const j=await issue(f,jamal,k.client);
  const ctx=await f.auth.authenticateBearer({headers:{authorization:'Bearer '+k.tokens.access_token}});
  const proof=await f.auth.requireWorkIdentity(ctx);assert.ok(Number.isInteger(proof.expiresAt));assert.equal(f.statusCalls.length,2);
  f.statusAllowed.set(SID+'-1001',false);f.advance(299);
  assert.equal((await f.call('/who',{headers:{Authorization:'Bearer '+k.tokens.access_token}})).status,200);assert.equal(f.statusCalls.length,2);
  f.advance(1);
  assert.equal((await f.call('/who',{headers:{Authorization:'Bearer '+k.tokens.access_token}})).status,401);
  assert.equal((await f.call('/who',{headers:{Authorization:'Bearer '+j.tokens.access_token}})).status,200);
  assert.deepEqual(f.workEnded,[uid(1001)]);assert.equal(f.ended.length,1);
  await assert.rejects(f.auth.requireWorkIdentity(ctx),e=>e.code==='AD_DIRECTORY_DENIED');
  assert.equal((await f.call('/session',{jar:kamran})).status,401);assert.equal((await f.call('/session',{jar:jamal})).status,200);
});
test('an expired positive proof plus directory outage denies use without consuming refresh or revoking permanent authorization',async t=>{
  const f=await fixture(t),jar=new Map();await f.login(jar);const grant=await issue(f,jar);
  f.advance(300);f.statusError=true;
  const stopped=await f.call('/session',{jar});assert.equal(stopped.status,503);assert.doesNotMatch(stopped.text,/synthetic-private-directory-detail/);
  const fields={grant_type:'refresh_token',client_id:grant.client.client_id,refresh_token:grant.tokens.refresh_token,resource:f.base+'/mcp'};
  const retry=await f.call('/token',{method:'POST',form:fields});assert.equal(retry.data.error,'temporarily_unavailable');assert.deepEqual(f.workEnded,[uid(1001)]);
  f.advance(5);f.statusError=false;
  assert.equal((await f.call('/session',{jar})).status,200);
  const recovered=await f.call('/token',{method:'POST',form:fields});assert.equal(recovered.status,200,recovered.text);
  assert.equal((await f.call('/who',{headers:{Authorization:'Bearer '+recovered.data.access_token}})).data.userId,uid(1001));
});
test('parallel stale-proof requests share one directory check and cannot restore a concurrently revoked authority',async t=>{
  const f=await fixture(t),jar=new Map();await f.login(jar);const grant=await issue(f,jar);
  const ctx=await f.auth.authenticateBearer({headers:{authorization:'Bearer '+grant.tokens.access_token}});
  f.advance(300);let release;f.statusPause=new Promise(resolve=>{release=resolve;});
  const checks=[f.auth.requireWorkIdentity(ctx),f.auth.requireWorkIdentity(ctx),f.auth.requireWorkIdentity(ctx)];
  await new Promise(resolve=>setImmediate(resolve));assert.equal(f.statusCalls.length,2);
  f.auth.revokeWorkIdentity(uid(1001),'admin-revoked');release();
  const outcomes=await Promise.allSettled(checks);assert.ok(outcomes.every(value=>value.status==='rejected'));
  assert.equal((await f.call('/who',{headers:{Authorization:'Bearer '+grant.tokens.access_token}})).status,401);assert.deepEqual(f.workEnded,[uid(1001)]);
});


test('Google-only rollback fences preserved AD authority and restores it only when AD is enabled again',async t=>{
  const f=await fixture(t,{googleClientId:GOOGLE,adGoogleMigration:true}),adJar=new Map(),oldJar=new Map();
  await f.login(adJar);const ad=await issue(f,adJar);
  const adSession=(await f.call('/session',{jar:adJar})).data;
  const context=await f.auth.authenticateBearer({headers:{authorization:'Bearer '+ad.tokens.access_token}});
  const pendingCode=await issue(f,adJar,ad.client,{exchange:false});
  const verifier=opaque(),pendingRequest=await f.call('/authorize?'+new URLSearchParams({
    client_id:ad.client.client_id,redirect_uri:ad.client.redirect_uris[0],response_type:'code',
    code_challenge:digest(verifier),code_challenge_method:'S256',scope:'mcp:tools',resource:f.base+'/mcp'
  }),{jar:adJar});
  const consentPage=await f.call(pendingRequest.location,{jar:adJar});
  const pendingConsent={request:hidden(consentPage.text,'request'),csrf:hidden(consentPage.text),decision:'allow'};
  const page=await f.call('/login',{jar:oldJar});
  const start=await f.call('/login/google',{method:'POST',jar:oldJar,form:{csrf:hidden(page.text)}});
  const state=new URL(start.location).searchParams.get('state');
  assert.equal((await f.call(GOOGLE_CALLBACK+'?'+new URLSearchParams({code:'synthetic-code',state}),{jar:oldJar})).status,303);
  const legacy=await issue(f,oldJar,ad.client);
  function snapshot(){
    const db=new DatabaseSync(f.options.dbPath,{readOnly:true});
    try{return {
      sessions:db.prepare('SELECT sid,user_id,expires_at FROM auth_sessions WHERE user_id=? ORDER BY sid').all(uid(1001)),
      grants:db.prepare('SELECT gid,user_id,revoked,expires_at FROM auth_grants WHERE user_id=? ORDER BY gid').all(uid(1001)),
      tokens:db.prepare('SELECT token_hash,kind,consumed,expires_at FROM auth_tokens WHERE grant_id IN (SELECT gid FROM auth_grants WHERE user_id=?) ORDER BY token_hash').all(uid(1001)),
      codes:db.prepare('SELECT code_hash,used,expires_at FROM auth_codes WHERE grant_id IN (SELECT gid FROM auth_grants WHERE user_id=?) ORDER BY code_hash').all(uid(1001))
    };}finally{db.close();}
  }
  const before=snapshot(),originalKey=readFileSync(f.options.keyFile),proofCount=f.statusCalls.length;
  const refresh=grant=>f.call('/token',{method:'POST',form:{grant_type:'refresh_token',client_id:grant.client.client_id,refresh_token:grant.tokens.refresh_token,resource:f.base+'/mcp'}});
  const exchange=()=>f.call('/token',{method:'POST',form:{grant_type:'authorization_code',client_id:pendingCode.client.client_id,code:pendingCode.code,code_verifier:pendingCode.verifier,redirect_uri:pendingCode.client.redirect_uris[0],resource:f.base+'/mcp'}});
  f.restart({ad:undefined,adGoogleMigration:false});
  assert.equal((await f.call('/session',{jar:adJar})).status,401);
  assert.equal((await f.call('/who',{headers:{Authorization:'Bearer '+ad.tokens.access_token}})).status,401);
  await assert.rejects(f.auth.requireWorkIdentity(context),e=>e.code==='AD_DIRECTORY_DENIED');
  const consent=await f.call(pendingRequest.location,{jar:adJar});assert.equal(consent.status,303);assert.ok(consent.location.startsWith('/login?'));
  assert.equal((await f.call('/consent',{method:'POST',jar:adJar,form:pendingConsent})).status,403);
  assert.equal((await refresh(ad)).data.error,'invalid_grant');
  assert.equal((await exchange()).data.error,'invalid_grant');
  assert.equal((await f.login(new Map())).status,401,'a native AD result cannot create new authority while disabled');
  assert.equal(f.statusCalls.length,proofCount,'disabled provider never falls back to bypassing or calling the directory');
  assert.deepEqual(snapshot(),before);assert.deepEqual(readFileSync(f.options.keyFile),originalKey);
  assert.equal((await f.call('/session',{jar:oldJar})).data.userId,'user/console/~oidc:'+SUB);
  assert.equal((await f.call('/who',{headers:{Authorization:'Bearer '+legacy.tokens.access_token}})).status,200);
  assert.equal((await refresh(legacy)).status,200);

  f.restart({ad:configuration,adGoogleMigration:true});
  assert.equal((await f.call('/session',{jar:adJar})).data.sessionId,adSession.sessionId);
  assert.equal((await f.call('/who',{headers:{Authorization:'Bearer '+ad.tokens.access_token}})).status,200);
  assert.equal((await refresh(ad)).status,200,'provider-disable denial never consumes the preserved refresh');
  assert.equal((await exchange()).status,200,'provider-disable denial never consumes the preserved code');
  assert.equal((await f.call('/consent',{method:'POST',jar:adJar,form:pendingConsent})).status,303);
  assert.ok(f.statusCalls.length>proofCount,'restored AD mode requires a fresh directory proof');
});

const RECOVERY_ID='user/console/imran',RECOVERY_TOTP='123456',RECOVERY_SECRET='JBSWY3DPEHPK3PXP';
async function recoveryFixture(t,{enrolled=false}={}) {
  const state={enrolled,loginCalls:[],enrollmentCalls:[]};
  const f=await fixture(t,{
    googleClientId:GOOGLE,adGoogleMigration:true,
    loginMesh:async input=>{
      state.loginCalls.push({username:input.username,token:input.token});
      if(input.username.toLowerCase()!=='imran'||input.password!==PASSWORD)throw new Error('synthetic incorrect recovery credentials');
      if(state.enrolled&&input.token!==RECOVERY_TOTP)throw Object.assign(new Error('synthetic MFA challenge'),{code:'MFA_REQUIRED'});
      return {cookie:'synthetic-private-recovery-cookie',identity:{_id:state.identity||RECOVERY_ID,name:'imran',email:''},enrollmentRequired:!state.enrolled};
    },
    enrollmentMesh:async input=>{
      state.enrollmentCalls.push({operation:input.operation,userId:input.userId});
      assert.equal(input.userId,RECOVERY_ID);
      if(input.operation==='begin')return {secret:RECOVERY_SECRET};
      assert.equal(input.secret,RECOVERY_SECRET);
      if(input.token!==RECOVERY_TOTP)return {success:false};
      state.enrolled=true;return {success:true};
    }
  });
  f.recovery=(jar,extra={})=>f.login(jar,'imran',{mode:'local-recovery',...extra});
  f.state=state;
  f.rows=()=>{const db=new DatabaseSync(f.options.dbPath,{readOnly:true});try{return {sessions:db.prepare('SELECT user_id FROM auth_sessions').all().map(row=>({...row})),enrollments:db.prepare('SELECT user_id FROM auth_enrollments').all().map(row=>({...row})),grants:db.prepare('SELECT user_id FROM auth_grants').all().map(row=>({...row}))};}finally{db.close();}};
  return f;
}
test('migration recovery accepts only its explicit form and exact verified existing native identity',async t=>{
  const f=await recoveryFixture(t,{enrolled:true}),jar=new Map();
  const page=await f.call('/login',{jar});assert.match(page.text,/Administrator recovery/);
  for(const name of ['imran','another-local','abit-platform-bootstrap','~t:synthetic','jam.kamran@abitcons.com']){
    const extra=name==='imran'?{}:{mode:'local-recovery'};
    assert.equal((await f.login(jar,name,extra)).status,400);
  }
  assert.equal(f.state.loginCalls.length,0);
  const form=await f.call('/login',{jar});
  assert.equal((await f.call('/login',{method:'POST',jar,headers:{Origin:'https://outside.example.invalid'},form:{csrf:hidden(form.text),mode:'local-recovery',username:'imran',password:PASSWORD,token:RECOVERY_TOTP}})).status,403);
  assert.equal(f.state.loginCalls.length,0);
  f.state.identity=uid(1001);
  assert.equal((await f.recovery(jar,{token:RECOVERY_TOTP})).status,502);
  assert.deepEqual(f.rows(),{sessions:[],enrollments:[],grants:[]});
  f.restart({ad:configuration,adGoogleMigration:false,googleClientId:undefined});
  assert.doesNotMatch((await f.call('/login')).text,/Administrator recovery/);
  assert.equal((await f.recovery(jar,{token:RECOVERY_TOTP})).status,400);
});
test('password-verified imran enrollment is isolated and requires a fresh MFA sign-in before console access',async t=>{
  const f=await recoveryFixture(t),jar=new Map();
  let r=await f.recovery(jar);assert.equal(r.status,303);assert.equal(r.location,'/mfa/setup');
  assert.deepEqual(f.rows(),{sessions:[],enrollments:[{user_id:RECOVERY_ID}],grants:[]});
  assert.equal((await f.call('/console/identity',{jar})).status,401);
  assert.equal((await f.call('/who',{jar})).status,401);
  const setup=await f.call('/mfa/setup',{jar});assert.equal(setup.status,200);assert.match(setup.text,/Set up your authenticator/);
  assert.equal((await f.call('/mfa/setup',{method:'POST',jar,headers:{Origin:'https://outside.example.invalid'},form:{csrf:hidden(setup.text),token:RECOVERY_TOTP}})).status,403);
  assert.equal(f.state.enrollmentCalls.length,1);
  r=await f.call('/mfa/setup',{method:'POST',jar,form:{csrf:hidden(setup.text),token:RECOVERY_TOTP}});
  assert.equal(r.status,303);assert.match(r.location,/setup=complete/);
  assert.deepEqual(f.rows(),{sessions:[],enrollments:[],grants:[]});
  assert.equal((await f.call('/console/identity',{jar})).status,401);
  assert.equal((await f.recovery(jar)).status,401);
  assert.equal((await f.recovery(jar,{token:'000000'})).status,401);
  r=await f.recovery(jar,{token:RECOVERY_TOTP});assert.equal(r.status,303);assert.equal(r.location,'/console/');
  const identity=await f.call('/console/identity',{jar});assert.equal(identity.status,200);assert.equal(identity.data.userId,RECOVERY_ID);
  assert.equal((await f.call('/',{jar})).location,'/console/');
  for(const route of ['/connect','/pair/approve','/api/devices','/api/setup/approve','/consent?request='+opaque()]){
    assert.equal((await f.call(route,{jar})).status,403,route);
  }
  const request=opaque();
  assert.equal((await f.call('/consent',{method:'POST',jar,form:{request,csrf:'synthetic',decision:'allow'}})).status,403);
  await assert.rejects(f.auth.requireWorkIdentity({userId:RECOVERY_ID,sessionId:identity.data.sessionId,scope:'mcp:tools'}));
  assert.equal(f.rows().grants.length,0);assert.equal(f.statusCalls.length,0);
  assert.equal((await f.call('/mfa/setup',{jar})).status,404);
});
test('recovery setup GET POST and cancel never accept an AD or different local enrollment owner',async t=>{
  const f=await recoveryFixture(t),jar=new Map();await f.recovery(jar);
  for(const wrong of [uid(1001),'user/console/another-local']){
    const db=new DatabaseSync(f.options.dbPath);try{db.prepare('UPDATE auth_enrollments SET user_id=?').run(wrong);}finally{db.close();}
    for(const [route,method] of [['/mfa/setup','GET'],['/mfa/setup','POST'],['/mfa/cancel','POST']]){
      assert.equal((await f.call(route,{method,jar,form:method==='POST'?{csrf:'synthetic',token:RECOVERY_TOTP}:undefined})).status,404);
    }
  }
  assert.equal(f.state.enrollmentCalls.length,0);assert.equal(f.rows().sessions.length,0);
  const db=new DatabaseSync(f.options.dbPath);try{db.prepare('UPDATE auth_enrollments SET user_id=?').run(RECOVERY_ID);}finally{db.close();}
  const setup=await f.call('/mfa/setup',{jar});assert.equal(setup.status,200);
  assert.equal((await f.call('/mfa/cancel',{method:'POST',jar,form:{csrf:hidden(setup.text)}})).status,303);
  assert.deepEqual(f.rows(),{sessions:[],enrollments:[],grants:[]});
});
test('AD migration retains old local records but denies their OAuth code bearer and refresh authority',async t=>{
  const f=await fixture(t,{ad:undefined,googleClientId:GOOGLE}),jar=new Map();
  f.resultOverride={cookie:'synthetic-local-pre-migration-cookie',identity:{_id:RECOVERY_ID,name:'imran',email:''}};
  assert.equal((await f.login(jar,'imran')).status,303);
  const issued=await issue(f,jar),pending=await issue(f,jar,issued.client,{exchange:false});
  const snapshot=()=>{const db=new DatabaseSync(f.options.dbPath,{readOnly:true});try{return {grants:db.prepare('SELECT gid,user_id,expires_at,revoked FROM auth_grants ORDER BY gid').all(),codes:db.prepare('SELECT code_hash,used FROM auth_codes ORDER BY code_hash').all(),tokens:db.prepare('SELECT token_hash,consumed,expires_at FROM auth_tokens ORDER BY token_hash').all()};}finally{db.close();}};
  const before=snapshot();
  f.restart({ad:configuration,googleClientId:GOOGLE,adGoogleMigration:true});
  assert.equal((await f.call('/console/identity',{jar})).status,200);
  assert.equal((await f.call('/who',{headers:{Authorization:'Bearer '+issued.tokens.access_token}})).status,401);
  assert.equal((await f.call('/token',{method:'POST',form:{grant_type:'refresh_token',client_id:issued.client.client_id,refresh_token:issued.tokens.refresh_token,resource:f.base+'/mcp'}})).status,400);
  assert.equal((await f.call('/token',{method:'POST',form:{grant_type:'authorization_code',client_id:issued.client.client_id,code:pending.code,code_verifier:pending.verifier,redirect_uri:issued.client.redirect_uris[0],resource:f.base+'/mcp'}})).status,400);
  assert.equal((await f.call('/authorize?'+new URLSearchParams({client_id:issued.client.client_id,redirect_uri:issued.client.redirect_uris[0],response_type:'code',code_challenge:digest(opaque()),code_challenge_method:'S256',scope:'mcp:tools',resource:f.base+'/mcp'}),{jar})).status,403);
  assert.deepEqual(snapshot(),before);
  f.restart({ad:undefined,adGoogleMigration:false});
  assert.equal((await f.call('/who',{headers:{Authorization:'Bearer '+issued.tokens.access_token}})).status,200);
});
