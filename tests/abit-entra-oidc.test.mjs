import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, randomBytes, sign } from 'node:crypto';
import { createServer } from 'node:http';
import { mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import vm from 'node:vm';
import { Issuer, Strategy } from 'openid-client';
import { validateEntraConfiguration, entraIssuer, entraAuthorizationEndpoint, entraUserFromClaims, isEntraNativeIdentity } from '../src/abit-entra-profile.mjs';
import { MESH_OIDC_PATCH, patchMeshOidcSource } from '../scripts/abit-mesh-oidc-patch.mjs';
import { MESH_AD_PATCH, restoreGoogleOidcSource as restoreGoogleFromAd } from '../scripts/abit-mesh-ad-patch.mjs';
import { MESH_ENTRA_OIDC_PATCH, ENTRA_OPTIONS_SOURCE, ENTRA_OPTIONS_MARKER, patchMeshEntraOidcSource, restoreGoogleOidcSource, applyEntraOidcPatch, inspectEntraOidcPatch, verifyEntraOidcPatch } from '../scripts/abit-mesh-entra-patch.mjs';
import { buildReleasePlan } from '../scripts/abit-remote-configure.mjs';
import { validateMeshConfiguration } from '../scripts/abit-mesh-start.mjs';
import { verifyPairingIdentityProvider } from '../src/abit-device-pairing-release.mjs';

const TENANT='11111111-1111-4111-8111-111111111111', CLIENT='22222222-2222-4222-8222-222222222222';
const OBJECT='33333333-3333-4333-8333-333333333333', OTHER='44444444-4444-4444-8444-444444444444';
const GROUP='55555555-5555-4555-8555-555555555555';
const config=validateEntraConfiguration({tenantId:TENANT,clientId:CLIENT,requiredGroupIds:[GROUP]});
const sha=value=>createHash('sha256').update(value).digest('hex');
const claims=extra=>({iss:entraIssuer(config),tid:TENANT,aud:CLIENT,ver:'2.0',oid:OBJECT,sub:'fixture-subject',nonce:randomBytes(32).toString('base64url'),acct:0,preferred_username:'jam.kamran@abitcons.com',name:'Synthetic work user',groups:[GROUP],...extra});
const require=createRequire(import.meta.url), meshRoot=path.dirname(require.resolve('meshcentral/package.json'));
const installed=await readFile(path.join(meshRoot,'webserver.js')), installedHash=sha(installed);
const googleBytes=installedHash===MESH_AD_PATCH.patchedSha256?restoreGoogleFromAd(installed):patchMeshOidcSource(installed);
const patched=patchMeshEntraOidcSource(googleBytes);
const nativeStart=patched.toString('utf8').indexOf('function entraUserFromClaims(');
const nativeEnd=patched.toString('utf8').indexOf('function GetAbitGoogleOidcUser(',nativeStart);
const nativePolicy=vm.runInNewContext(patched.toString('utf8').slice(nativeStart,nativeEnd)+';entraUserFromClaims');
const normalized=value=>Array.isArray(value)?value.map(normalized):value&&typeof value==='object'?Object.fromEntries(Object.entries(value).map(([k,v])=>[k.toLowerCase(),normalized(v)])):value;
const env={ABIT_ENTRA_TENANT_ID:TENANT,ABIT_ENTRA_CLIENT_ID:CLIENT,ABIT_ENTRA_CLIENT_SECRET:'synthetic-private-client-credential',ABIT_ENTRA_REQUIRED_GROUP_IDS:GROUP};

test('work-account configuration requires one concrete organizational tenant and bounded explicit policy',()=>{
  assert.equal(config.tenantId,TENANT);
  assert.deepEqual(config.upnDomains,['abitcons.com']);
  for(const bad of [
    undefined,{}, {...config,tenantId:'common'}, {...config,tenantId:'organizations'},
    {...config,tenantId:'9188040d-6c67-4c5b-b112-36a304b66dad'},
    {...config,clientId:'not-a-client'}, {...config,requiredGroupIds:[GROUP,GROUP]},
    {...config,requiredGroupIds:'all'}, {...config,upnDomains:[]}, {...config,upnDomains:['*.abitcons.com']},
    {...config,issuer:'https://attacker.invalid'}, {...config,clientSecret:'not-a-public-option'}
  ]) assert.throws(()=>validateEntraConfiguration(bad));
});
test('immutable tenant/object identity survives UPN changes and never links by mail',()=>{
  const first=entraUserFromClaims(claims(),null,config);
  assert.equal(first.sid,'~entra:'+TENANT+':'+OBJECT);
  assert.equal(first.email_verified,false);
  for(const key of ['groups','siteadmin','client_secret','id_token','access_token'])assert.equal(Object.hasOwn(first,key),false);
  assert.equal(entraUserFromClaims(claims({preferred_username:'renamed@abitcons.com'}),null,config).sid,first.sid);
  assert.notEqual(entraUserFromClaims(claims({oid:OTHER}),null,config).sid,first.sid);
  assert.equal(isEntraNativeIdentity({_id:'user/console/'+first.sid,email:first.email},config),true);
  assert.equal(isEntraNativeIdentity({_id:'user/console/~oidc:'+OBJECT,email:first.email},config),false);
  assert.equal(isEntraNativeIdentity({_id:'user/console/~entra:'+OTHER+':'+OBJECT,email:first.email},config),false);
});
test('native policy rejects guest, app, missing identity and cross-tenant/provider substitutions without fallback',()=>{
  for(const change of [
    {iss:'https://login.microsoftonline.com/common/v2.0'},{tid:OTHER},{aud:OTHER},{ver:'1.0'},
    {oid:undefined},{oid:'not-guid'},{sub:undefined},{nonce:undefined},{nonce:'short'},
    {acct:1},{acct:'1'},{acct:undefined},{acct:false},{idtyp:'app'},
    {preferred_username:'guest#EXT#@abitcons.com'},{preferred_username:'outside@example.invalid'},
    {preferred_username:'bad\n@abitcons.com'}, {preferred_username:undefined,upn:undefined,email:'jam.kamran@abitcons.com'}
  ])assert.equal(nativePolicy(claims(change),null,config),null,JSON.stringify(change));
  const value=claims();
  assert.equal(nativePolicy(value,{sub:'different'},config),null);
  assert.equal(nativePolicy(value,{sub:value.sub,oid:OTHER},config),null);
  assert.equal(nativePolicy(value,{sub:value.sub,tid:OTHER},config),null);
  assert.equal(nativePolicy(null,null,config),null);
});
test('required-group removal or incomplete group claims deny fresh authentication without Graph lookup',()=>{
  for(const change of [
    {groups:[]},{groups:[OTHER]},{groups:undefined},{groups:'all'},{groups:['invalid']},
    {hasgroups:true},{hasgroups:false},
    {_claim_names:{groups:'src1'},_claim_sources:{src1:{endpoint:'https://attacker.invalid/do-not-follow'}}}
  ])assert.equal(nativePolicy(claims(change),null,config),null);
  assert.ok(nativePolicy(claims(),null,config));
  assert.equal(nativePolicy(claims(),null,{...config,requiredGroupIds:[GROUP,OTHER]}),null);
  assert.ok(nativePolicy(claims({groups:[GROUP,OTHER]}),null,{...config,requiredGroupIds:[GROUP,OTHER]}));
});
test('native patch composes exact reviewed bytes, is idempotent, and restores exact Google source',()=>{
  assert.equal(sha(patched),MESH_ENTRA_OIDC_PATCH.patchedSha256);
  assert.deepEqual(patchMeshEntraOidcSource(patched),patched);
  assert.equal(sha(restoreGoogleOidcSource(patched)),MESH_OIDC_PATCH.patchedSha256);
  assert.deepEqual(restoreGoogleOidcSource(patched),googleBytes);
  assert.throws(()=>patchMeshEntraOidcSource(Buffer.concat([installed,Buffer.from('\n// unreviewed edit')])));
  assert.throws(()=>restoreGoogleOidcSource(Buffer.concat([patched,Buffer.from('\n// unreviewed edit')])));
  assert.doesNotThrow(()=>new vm.Script(patched.toString('utf8')));
  const text=patched.toString('utf8');
  assert.ok(text.indexOf('return done(null, entraUser);')<text.indexOf('// If profile is null/undefined or roles are requested'));
  const mfa=s=>s.slice(s.indexOf('obj.force2factorPending = function'),s.indexOf('obj.force2factorPending = function')+1500);
  assert.equal(mfa(text),mfa(googleBytes.toString('utf8')));
});
test('explicit native patch and rollback modify only disposable fixtures',async t=>{
  const directory=await mkdtemp(path.join(os.tmpdir(),'abit-entra-native-test-'));
  t.after(()=>rm(directory,{recursive:true,force:true}));
  await writeFile(path.join(directory,'package.json'),JSON.stringify({name:'meshcentral',version:'1.3.2'}));
  await writeFile(path.join(directory,'webserver.js'),googleBytes);
  assert.equal((await inspectEntraOidcPatch({meshRoot:directory})).state,'unpatched');
  await assert.rejects(verifyEntraOidcPatch({meshRoot:directory}),e=>e.code==='MESH_ENTRA_PATCH_REQUIRED');
  assert.equal((await applyEntraOidcPatch({meshRoot:directory})).changed,true);
  assert.equal((await applyEntraOidcPatch({meshRoot:directory})).changed,false);
  assert.equal((await verifyEntraOidcPatch({meshRoot:directory})).sourceSha256,MESH_ENTRA_OIDC_PATCH.patchedSha256);
  assert.equal((await applyEntraOidcPatch({meshRoot:directory,restoreGoogle:true})).restoredGoogle,true);
  assert.equal(sha(await readFile(path.join(directory,'webserver.js'))),MESH_OIDC_PATCH.patchedSha256);
  assert.deepEqual((await readdir(directory)).sort(),['package.json','webserver.js']);
});
test('release generator and startup guard accept only reviewed tenant configuration and retain default Google behavior',()=>{
  const plan=buildReleasePlan({publicUrl:'https://mcp.abit.ai',entraOidc:true,devicePairing:true},env);
  const details=validateMeshConfiguration(plan.meshConfig,plan.output);
  assert.equal(details.entraOidc,true);assert.equal(details.googleOidc,false);
  assert.deepEqual(details.entra,config);
  assert.equal(plan.gatewayEnv.ABIT_ENTRA_CLIENT_SECRET,undefined);
  assert.equal(plan.gatewayEnv.ABIT_GOOGLE_CLIENT_ID,undefined);
  assert.equal(plan.meshConfig.domains.console.authStrategies.oidc.client.client_secret,env.ABIT_ENTRA_CLIENT_SECRET);
  assert.equal(plan.entraOidc.memberClaimRequired,true);
  assert.equal(verifyPairingIdentityProvider({plan:details,config:normalized(plan.meshConfig),entra:config}),'entra');
  assert.throws(()=>verifyPairingIdentityProvider({plan:details,config:normalized(plan.meshConfig),entra:{...config,tenantId:OTHER}}));
  assert.throws(()=>verifyPairingIdentityProvider({plan:details,config:normalized(plan.meshConfig),entra:{...config,requiredGroupIds:[]}}));
  assert.throws(()=>verifyPairingIdentityProvider({plan:details,config:normalized(plan.meshConfig),entra:config,googleClientId:'conflicting-google-id'}));
  assert.throws(()=>buildReleasePlan({publicUrl:'https://mcp.abit.ai',entraOidc:true,googleOidc:true},env));
  assert.throws(()=>buildReleasePlan({publicUrl:'https://mcp.abit.ai',entraOidc:true},{...env,ABIT_ENTRA_CLIENT_SECRET:undefined}));
  assert.equal(buildReleasePlan({publicUrl:'https://mcp.abit.ai'},env).entraOidcConfigured,undefined);
  for(const mutate of [
    c=>{c.domains.console.authStrategies.oidc.custom.tenant_id='common';},
    c=>{c.domains.console.authStrategies.oidc.custom.claims={sid:'email'};},
    c=>{c.domains.console.authStrategies.oidc.options={usePKCE:false};},
    c=>{c.domains.console.authStrategies.oidc.groups={recursive:true};},
    c=>{c.domains.console.authStrategies.oidc.newAccountsRights=['fulladmin'];},
    c=>{c.domains.console.newAccountsUserGroups=['arbitrary'];},
    c=>{c.domains.console.authStrategies.oidc.client.redirect_uri='https://other.invalid/callback';},
    c=>{c.domains.console.auth='ldap';}
  ]){const changed=structuredClone(plan.meshConfig);mutate(changed);assert.throws(()=>validateMeshConfiguration(changed,plan.output));}
});
function options(){
  const source=ENTRA_OPTIONS_SOURCE.slice(0,ENTRA_OPTIONS_SOURCE.indexOf(ENTRA_OPTIONS_MARKER));
  const context={preset:'azure',issuer:{issuer:entraIssuer(config)},strategy:{custom:{tenant_id:TENANT},options:{usePKCE:false,params:{scope:'unapproved',login_hint:'old@example.invalid'}}}};
  vm.runInNewContext(source,context);
  assert.equal(context.strategy.options.usePKCE,'S256');
  assert.equal(context.strategy.options.params.response_type,'code');
  assert.equal(context.strategy.options.params.scope,'openid profile email');
  assert.equal(Object.hasOwn(context.strategy.options.params,'login_hint'),false);
  assert.throws(()=>vm.runInNewContext(source,{...context,issuer:{issuer:'https://attacker.invalid'}}),/ABIT_ENTRA_ISSUER_INVALID/);
  return context.strategy.options;
}
function passport(strategy,req,options={}){
  return new Promise(resolve=>{
    const timer=setTimeout(()=>resolve({type:'timeout'}),5000);
    const end=value=>{clearTimeout(timer);resolve(value);};
    strategy.redirect=url=>end({type:'redirect',url});strategy.success=user=>end({type:'success',user});
    strategy.fail=()=>end({type:'fail'});strategy.error=()=>end({type:'error'});
    strategy.authenticate(req,options);
  });
}
test('real pinned OIDC verifies state, PKCE, nonce, signatures and tenant/member/group policy before native identity',async t=>{
  const {publicKey,privateKey}=generateKeyPairSync('rsa',{modulusLength:2048});
  const jwk={...publicKey.export({format:'jwk'}),kid:'fixture-key',alg:'RS256',use:'sig'};
  let nonce,override={},tokenCalls=0,tokenRequest;
  const jwt=value=>{
    const data=Buffer.from(JSON.stringify({alg:'RS256',kid:'fixture-key'})).toString('base64url')+'.'+Buffer.from(JSON.stringify(value)).toString('base64url');
    const signature=sign('RSA-SHA256',Buffer.from(data),privateKey);if(override.badSignature)signature.fill(0);
    return data+'.'+signature.toString('base64url');
  };
  const server=createServer(async(req,res)=>{
    res.setHeader('content-type','application/json');
    if(req.url==='/jwks')return res.end(JSON.stringify({keys:[jwk]}));
    if(req.url==='/userinfo')return res.end(JSON.stringify({sub:override.userinfoSub||'fixture-subject'}));
    if(req.url!=='/token'){res.statusCode=404;return res.end('{}');}
    tokenCalls++;const chunks=[];for await(const chunk of req)chunks.push(chunk);
    tokenRequest=new URLSearchParams(Buffer.concat(chunks).toString('utf8'));
    const now=Math.floor(Date.now()/1000),value=claims({iat:now,exp:now+60,nonce,...override});
    delete value.userinfoSub;delete value.badSignature;
    res.end(JSON.stringify({token_type:'Bearer',access_token:'synthetic-access-token',id_token:jwt(value)}));
  });
  await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
  t.after(()=>{server.closeAllConnections();return new Promise(resolve=>server.close(resolve));});
  const base='http://127.0.0.1:'+server.address().port;
  const issuer=new Issuer({issuer:entraIssuer(config),authorization_endpoint:entraAuthorizationEndpoint(config),token_endpoint:base+'/token',userinfo_endpoint:base+'/userinfo',jwks_uri:base+'/jwks',code_challenge_methods_supported:['S256']});
  const client=new issuer.Client({client_id:CLIENT,client_secret:'synthetic-client-secret',redirect_uris:['https://mcp.abit.ai/console/auth-oidc-callback'],response_types:['code']});
  function strategy(){return new Strategy({...options(),client,sessionKey:'oidc-console'},function(tokenSet,profile,done){const user=nativePolicy(tokenSet.claims(),profile,config);return user?done(null,user):done(null,false);});}
  for(const mode of ['valid','wrong-state','wrong-nonce','wrong-issuer','wrong-audience','wrong-signature','expired-token','wrong-tenant','missing-oid','guest','missing-acct','group-removed','group-overage','userinfo-sub-mismatch']){
    await t.test(mode,async()=>{
      override={};nonce=randomBytes(32).toString('base64url');const session={};
      const start=await passport(strategy(),{method:'GET',url:'/console/auth-oidc',session},{nonce,prompt:'select_account'});
      assert.equal(start.type,'redirect');const url=new URL(start.url),state=url.searchParams.get('state'),challenge=url.searchParams.get('code_challenge');
      assert.equal(url.origin+url.pathname,entraAuthorizationEndpoint(config));
      assert.equal(url.searchParams.get('code_challenge_method'),'S256');assert.equal(url.searchParams.get('nonce'),nonce);
      assert.equal(url.searchParams.get('scope'),'openid profile email');
      if(mode==='wrong-nonce')override.nonce='wrong-synthetic-nonce';
      if(mode==='wrong-issuer')override.iss='https://attacker.invalid';
      if(mode==='wrong-audience')override.aud=OTHER;
      if(mode==='wrong-signature')override.badSignature=true;
      if(mode==='expired-token')override.exp=Math.floor(Date.now()/1000)-3600;
      if(mode==='wrong-tenant')override.tid=OTHER;
      if(mode==='missing-oid')override.oid=undefined;
      if(mode==='guest')override.acct=1;
      if(mode==='missing-acct')override.acct=undefined;
      if(mode==='group-removed')override.groups=[];
      if(mode==='group-overage'){override._claim_names={groups:'src1'};override._claim_sources={src1:{endpoint:'https://attacker.invalid/not-called'}};}
      if(mode==='userinfo-sub-mismatch')override.userinfoSub='wrong-subject';
      const before=tokenCalls,callback={method:'GET',url:'/console/auth-oidc-callback?code=synthetic-code&state='+encodeURIComponent(mode==='wrong-state'?'bad-state':state),session};
      const done=await passport(strategy(),callback);assert.notEqual(done.type,'timeout');assert.equal(done.type==='success',mode==='valid');
      if(mode==='wrong-state')assert.equal(tokenCalls,before);
      if(mode==='valid'){assert.equal(sha(Buffer.from(tokenRequest.get('code_verifier'))),Buffer.from(challenge,'base64url').toString('hex'));assert.equal(done.user.sid,'~entra:'+TENANT+':'+OBJECT);}
      assert.equal(Object.hasOwn(session,'oidc-console'),false);
      const replay=await passport(strategy(),callback);assert.notEqual(replay.type,'success');assert.notEqual(replay.type,'timeout');
    });
  }
});
test('all native and provider fixture checks preserve installed upstream bytes',async()=>{assert.equal(sha(await readFile(path.join(meshRoot,'webserver.js'))),installedHash);});
