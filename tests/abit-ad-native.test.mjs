import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import vm from 'node:vm';
import { validateAdConfiguration, adNativeConfiguration, adConfigurationFromNative, adUserFromResult, isAdNativeIdentity } from '../src/abit-ad-profile.mjs';
import { MESH_OIDC_PATCH, patchMeshOidcSource } from '../scripts/abit-mesh-oidc-patch.mjs';
import { MESH_AD_PATCH, AD_IDENTITY_SOURCE, AD_MIGRATION_SOURCE, AD_MIGRATION_MARKER, patchMeshAdSource, patchMeshAdUserSource, restoreMeshAdUserSource, restoreGoogleOidcSource, applyAdPatch, inspectAdPatch, verifyAdPatch } from '../scripts/abit-mesh-ad-patch.mjs';
import { MESH_SECURITY_PATCH } from '../scripts/abit-mesh-security-patch.mjs';
import { buildReleasePlan } from '../scripts/abit-remote-configure.mjs';
import { validateMeshConfiguration, preflightMesh, launchMesh } from '../scripts/abit-mesh-start.mjs';
import { verifyPairingIdentityProvider } from '../src/abit-device-pairing-release.mjs';

const SID='S-1-5-21-111-222-333', USER_SID=SID+'-1001', GROUP=SID+'-513';
const config=validateAdConfiguration({realm:'ABITCONS.COM',upnSuffix:'abitcons.com',dcHostname:'devserver16.abitcons.com',searchBase:'DC=abitcons,DC=com',domainSid:SID,netbiosDomain:'ABITCONSULTING',requiredGroupSids:[GROUP]});
const env={ABIT_AD_REALM:config.realm,ABIT_AD_UPN_SUFFIX:config.upnSuffix,ABIT_AD_DC_HOSTNAME:config.dcHostname,ABIT_AD_SEARCH_BASE:config.searchBase,ABIT_AD_DOMAIN_SID:SID,ABIT_AD_NETBIOS_DOMAIN:config.netbiosDomain,ABIT_AD_REQUIRED_GROUP_SIDS:GROUP,ABIT_GOOGLE_CLIENT_ID:'123456789-syntheticclient.apps.googleusercontent.com',ABIT_GOOGLE_CLIENT_SECRET:'synthetic-secret'};
const result=extra=>({sid:USER_SID,userPrincipalName:'jam.kamran@abitcons.com',samAccountName:'jam.kamran',displayName:'Synthetic AD user',groupSids:[GROUP],accountEnabled:true,accountLocked:false,accountExpired:false,passwordExpired:false,...extra});
const sha=value=>createHash('sha256').update(value).digest('hex');
const require=createRequire(import.meta.url),meshRoot=path.dirname(require.resolve('meshcentral/package.json'));
const installed=await readFile(path.join(meshRoot,'webserver.js')),installedHash=sha(installed);
const google=installedHash===MESH_AD_PATCH.patchedSha256?restoreGoogleOidcSource(installed):patchMeshOidcSource(installed);
const patched=patchMeshAdSource(google),text=patched.toString('utf8');
const currentUser=await readFile(path.join(meshRoot,'meshuser.js')),installedUserHash=sha(currentUser);
const installedUser=restoreMeshAdUserSource(currentUser),patchedUser=patchMeshAdUserSource(installedUser);
const normalize=value=>Array.isArray(value)?value.map(normalize):value&&typeof value==='object'?Object.fromEntries(Object.entries(value).map(([k,v])=>[k.toLowerCase(),normalize(v)])):value;
function nativeFixture(adapterResult=result(),erpProvider=null) {
  const log=[],saved=[],users={},adapterCalls=[],adapter={validateAdConfiguration,authenticateAd:async input=>{
    adapterCalls.push(input.username);
    assert.equal(input.username,'jam.kamran@abitcons.com'); assert.equal(input.password,'synthetic-AD-password');
    assert.equal(input.databasePath,path.join(os.tmpdir(),'abit-native-fixture','gateway','auth.sqlite'));
    if(adapterResult instanceof Error)throw adapterResult;return adapterResult;
  }};
  let syncCalls=0;
  const db={Remove(){},SetUser(user){saved.push(structuredClone(user));},Set(){}};
  const parent={debug:(...v)=>log.push(v.join(' ')),authLog:(...v)=>log.push(v.join(' ')),DispatchEvent(){},db,config:{settings:{abitadloginattemptdatabase:path.join(os.tmpdir(),'abit-native-fixture','gateway','auth.sqlite')}}};
  const obj={users,db,parent,args:{},common:{validateStrArray:Array.isArray},CloneSafeUser:v=>({...v}),userGroups:{}};
  const start=text.indexOf('    obj.authenticate = function (name, pass, domain, fn) {');
  const end=text.indexOf('\r\n    /*',start);
  assert.ok(start>0&&end>start);
  // Only the fixed adapter import is substituted. All native provisioning,
  // SID mapping, privileges, errors and callback behavior execute from pinned bytes.
  const native=text.slice(start,end).replace('import(adapterUrl)','Promise.resolve(adapter)')
    .replace("import(new URL('abit-erp-pairing.mjs', adapterUrl).href)","Promise.resolve(erpProvider)");
  assert.notEqual(native,text.slice(start,end));
  vm.runInNewContext(AD_IDENTITY_SOURCE+'\n'+native,{obj,parent,db,adapter,erpProvider,require:name=>name==='./pass'?require(path.join(meshRoot,'pass.js')):require(name),__dirname:meshRoot,Buffer,console:{log:()=>assert.fail('Unexpected native console output')},syncExternalUserGroups(){syncCalls++;return false;}});
  const domain={id:'console',auth:'abit-ad',abitad:adNativeConfiguration(config),ldapuserkey:'abitImmutableId',ldapusername:'samAccountName',ldapuseremail:'userPrincipalName',ldapuserrealname:'displayName',newaccounts:false,newaccountsrights:[]};
  return {users,saved,log,domain,parent,obj,adapterCalls,syncCalls:()=>syncCalls,login:(username='jam.kamran@abitcons.com',password='synthetic-AD-password')=>new Promise(resolve=>obj.authenticate(username,password,domain,(error,userId)=>resolve({error,userId})))};
}
test('AD policy maps immutable domain SID identity without binding rights to email',()=>{
  assert.deepEqual(adConfigurationFromNative(adNativeConfiguration(config)),config);
  assert.equal(adUserFromResult(result(),config).abitImmutableId,'~ad:'+USER_SID);
  assert.equal(adUserFromResult(result({userPrincipalName:'renamed@abitcons.com'}),config).abitImmutableId,'~ad:'+USER_SID);
  assert.notEqual(adUserFromResult(result({sid:SID+'-1002'}),config).abitImmutableId,'~ad:'+USER_SID);
  assert.equal(isAdNativeIdentity({_id:'user/console/~ad:'+USER_SID,email:'jam.kamran@abitcons.com'},config),true);
  for(const identity of [{_id:'user/console/~oidc:1001',email:'jam.kamran@abitcons.com'},{_id:'user/other/~ad:'+USER_SID,email:'jam.kamran@abitcons.com'},{_id:'user/console/~ad:'+USER_SID,email:'outside@example.invalid'}])assert.equal(isAdNativeIdentity(identity,config),false);
  assert.throws(()=>adConfigurationFromNative({...adNativeConfiguration(config),bind_password:'forbidden'}));
});
test('AD native result rejects wrong domain, incomplete status, disabled, locked, expired and missing group proofs',()=>{
  for(const change of [{sid:'S-1-5-21-444-555-666-1001'},{sid:SID+'-0001'},{sid:SID+'-4294967296'},{accountEnabled:false},{accountEnabled:undefined},{accountLocked:true},{accountExpired:true},{passwordExpired:true},{passwordExpired:undefined},{groupSids:[]},{groupSids:[SID+'-999']},{userPrincipalName:'outside@example.invalid'},{userPrincipalName:'x\n@abitcons.com'}])assert.equal(adUserFromResult(result(change),config),null,JSON.stringify(change));
});
test('direct AD patch is exact, idempotent, syntactically valid and reverses to reviewed Google bytes',()=>{
  assert.equal(sha(patched),MESH_AD_PATCH.patchedSha256);
  assert.deepEqual(patchMeshAdSource(patched),patched);assert.deepEqual(restoreGoogleOidcSource(patched),google);
  assert.throws(()=>patchMeshAdSource(Buffer.concat([installed,Buffer.from('\n// changed')])));
  assert.throws(()=>restoreGoogleOidcSource(Buffer.concat([patched,Buffer.from('\n// changed')])));
  assert.doesNotThrow(()=>new vm.Script(text));
  assert.equal(sha(patchedUser),MESH_AD_PATCH.userPatchedSha256);assert.deepEqual(patchMeshAdUserSource(patchedUser),patchedUser);assert.deepEqual(restoreMeshAdUserSource(patchedUser),installedUser);assert.doesNotThrow(()=>new vm.Script(patchedUser.toString('utf8')));
  const mfa=s=>s.slice(s.indexOf('obj.force2factorPending = function'),s.indexOf('obj.force2factorPending = function')+1500);
  assert.equal(mfa(text),mfa(google.toString('utf8')));
});
test('explicit AD patch/rollback writes only disposable native fixtures',async t=>{
  const dir=await mkdtemp(path.join(os.tmpdir(),'abit-ad-native-'));t.after(()=>rm(dir,{recursive:true,force:true}));
  await writeFile(path.join(dir,'package.json'),JSON.stringify({name:'meshcentral',version:'1.3.2'}));await writeFile(path.join(dir,'webserver.js'),google);await writeFile(path.join(dir,'meshuser.js'),installedUser);
  assert.equal((await inspectAdPatch({meshRoot:dir})).state,'unpatched');
  await assert.rejects(verifyAdPatch({meshRoot:dir}),e=>e.code==='MESH_AD_PATCH_REQUIRED');
  await writeFile(path.join(dir,'meshuser.js'),patchedUser);assert.equal((await inspectAdPatch({meshRoot:dir})).state,'partial');await assert.rejects(verifyAdPatch({meshRoot:dir}),e=>e.code==='MESH_AD_PATCH_REQUIRED');
  assert.equal((await applyAdPatch({meshRoot:dir})).changed,true);assert.equal((await applyAdPatch({meshRoot:dir})).changed,false);
  assert.equal((await verifyAdPatch({meshRoot:dir})).sourceSha256,MESH_AD_PATCH.patchedSha256);
  await applyAdPatch({meshRoot:dir,restoreGoogle:true});assert.equal(sha(await readFile(path.join(dir,'webserver.js'))),MESH_OIDC_PATCH.patchedSha256);
  assert.deepEqual(await readFile(path.join(dir,'meshuser.js')),installedUser);assert.deepEqual((await readdir(dir)).sort(),['meshuser.js','package.json','webserver.js']);
});
test('native first AD login never gains first-user admin, group rights or verified-mail assumptions',async()=>{
  const f=nativeFixture(),login=await f.login();assert.equal(login.error,null);assert.equal(login.userId,'user/console/~ad:'+USER_SID);
  const user=f.users[login.userId];assert.ok(user);assert.equal(user.siteadmin,undefined);assert.equal(user.links,undefined);assert.equal(user.emailVerified,false);assert.equal(f.syncCalls(),0);
  assert.equal(user.salt,undefined);assert.equal(user.hash,undefined);assert.ok(!JSON.stringify(f.saved).includes('synthetic-AD-password'));assert.ok(!f.log.join(' ').includes('synthetic-AD-password'));
});
test('native returning AD user keeps explicit existing device links and never inherits a same-name local identity',async()=>{
  const f=nativeFixture();f.users['user/console/jam.kamran']={_id:'user/console/jam.kamran',domain:'console',siteadmin:4294967295,email:'jam.kamran@abitcons.com'};
  assert.equal((await f.login()).error,null);const id='user/console/~ad:'+USER_SID;
  f.users[id].links={'mesh/console/synthetic-server':{rights:8}};
  assert.equal((await f.login()).error,null);assert.deepEqual(f.users[id].links,{'mesh/console/synthetic-server':{rights:8}});assert.equal(f.users[id].siteadmin,undefined);assert.equal(f.syncCalls(),0);
});
test('native directory rejection cannot fall back to local credentials or create an identity',async()=>{
  for(const value of [new Error('synthetic-sensitive-directory-detail'),result({accountEnabled:false}),result({groupSids:[]}),result({sid:'S-1-5-21-444-555-666-1001'})]) {
    const f=nativeFixture(value),reply=await f.login();assert.equal(reply.error.message,'invalid password');assert.equal(reply.userId,undefined);assert.deepEqual(Object.keys(f.users),[]);assert.equal(f.saved.length,0);assert.doesNotMatch(f.log.join(' '),/synthetic-sensitive-directory-detail|synthetic-AD-password/);
  }
});
test('temporary native Google migration accepts existing immutable identity only',()=>{
  const source=AD_MIGRATION_SOURCE.slice(0,AD_MIGRATION_SOURCE.lastIndexOf(AD_MIGRATION_MARKER));
  const check=vm.runInNewContext('(function(req,res,domain,obj,getQueryPortion){'+source+'\nreturn true;})');
  const existing='~oidc:101234567890123456789';
  function run({sid=existing,strategy='oidc',migration=true,known=true,preset='google'}={}) {
    const req={user:{sid,strategy},session:{}},res={redirect(value){this.location=value;}},domain={id:'console',auth:'abit-ad',url:'/console/',abitad_google_migration:migration,authstrategies:{oidc:{custom:{preset}}}},obj={users:known?{['user/console/'+existing]:{_id:'user/console/'+existing}}:{}};
    return {allowed:check(req,res,domain,obj,()=>''),res,req};
  }
  assert.equal(run().allowed,true);
  for(const options of [{known:false},{sid:'~oidc:999999999999999999999'},{migration:false},{strategy:'google'},{sid:'~ad:'+USER_SID},{preset:'azure'}]){const r=run(options);assert.equal(r.allowed,undefined);assert.equal(r.req.session.messageid,111);assert.equal(r.res.location,'/console/');}
});
test('strict direct AD release policy and pairing bind the same native domain SID and groups',()=>{
  const plan=buildReleasePlan({adAuth:true,devicePairing:true},env),details=validateMeshConfiguration(plan.meshConfig,plan.output),native=normalize(plan.meshConfig);
  assert.equal(details.adAuth,true);assert.equal(details.googleOidc,false);assert.equal(details.adGoogleMigration,false);assert.deepEqual(details.ad,config);
  assert.equal(details.adLoginAttemptDatabase,path.join(plan.output,'gateway','auth.sqlite'));
  assert.equal(plan.meshConfig.settings.abitAdLoginAttemptDatabase,plan.meshConfig.settings.abitDeviceAdmissionDatabase);
  assert.equal(plan.gatewayEnv.ABIT_AD_ENABLED,'1');assert.equal(plan.gatewayEnv.ABIT_GOOGLE_CLIENT_ID,undefined);assert.equal(plan.gatewayEnv.ABIT_AD_BIND_PASSWORD,undefined);
  assert.equal(verifyPairingIdentityProvider({plan:details,config:native,ad:config}),'ad');
  for(const other of [{...config,requiredGroupSids:[SID+'-999']},{...config,domainSid:'S-1-5-21-444-555-666',requiredGroupSids:['S-1-5-21-444-555-666-513']}])assert.throws(()=>verifyPairingIdentityProvider({plan:details,config:native,ad:other}));
  assert.throws(()=>verifyPairingIdentityProvider({plan:details,config:native,googleClientId:env.ABIT_GOOGLE_CLIENT_ID}));
});
test('explicit migration is required on gateway, native mode and reviewed Google client together',()=>{
  const p=buildReleasePlan({adAuth:true,googleOidc:true,adGoogleMigration:true},env),d=validateMeshConfiguration(p.meshConfig,p.output),c=normalize(p.meshConfig);
  assert.equal(d.adGoogleMigration,true);assert.equal(d.googleOidc,true);
  assert.equal(verifyPairingIdentityProvider({plan:d,config:c,ad:config,adGoogleMigration:true,googleClientId:env.ABIT_GOOGLE_CLIENT_ID}),'ad-google-migration');
  for(const bad of [{},{adGoogleMigration:false},{googleClientId:'999-wrong.apps.googleusercontent.com'}])assert.throws(()=>verifyPairingIdentityProvider({plan:d,config:c,ad:config,...bad}));
  for(const options of [{adAuth:true,googleOidc:true},{adGoogleMigration:true},{adAuth:true,adGoogleMigration:true},{adAuth:true,entraOidc:true}])assert.throws(()=>buildReleasePlan(options,env));
});
test('startup refuses native LDAP escape hatches, implicit grants and inactive AD metadata',()=>{
  const p=buildReleasePlan({adAuth:true},env);
  for(const change of [
    c=>{c.domains.console.auth='ldap';},c=>{c.domains.console.auth='local';},c=>{c.domains.console.ldapOptions={url:'ldap://outside.invalid'};},
    c=>{c.domains.console.ldapUserKey='mail';},c=>{c.domains.console.ldapSaveUserToFile='sensitive.json';},
    c=>{c.domains.console.ldapSiteAdminGroups=[GROUP];},c=>{c.domains.console.ldapSyncWithUserGroups=true;},
    c=>{c.domains.console.newAccountsRights=4294967295;},c=>{c.domains.console.newAccountsUserGroups=['mesh/console/sensitive'];},
    c=>{c.domains.console.abitad.required_group_sids=[];},c=>{c.domains.console.abitad.bindPassword='forbidden';},
    c=>{c.domains.console.abitad_google_migration=true;},c=>{c.domains.console.passwordRequirements.skip2factor=true;},
    c=>{delete c.settings.abitAdLoginAttemptDatabase;},c=>{c.settings.abitAdLoginAttemptDatabase=path.join(p.output,'other','auth.sqlite');},
    c=>{c.settings.abitDeviceAdmissionDatabase=path.join(p.output,'other','auth.sqlite');}
  ]){const c=structuredClone(p.meshConfig);change(c);assert.throws(()=>validateMeshConfiguration(c,p.output));}
  const ordinary=buildReleasePlan({},env);ordinary.meshConfig.domains.console.abitad=adNativeConfiguration(config);assert.throws(()=>validateMeshConfiguration(ordinary.meshConfig,ordinary.output));
  assert.equal(buildReleasePlan({},env).adAuthConfigured,undefined);
});
test('native preflight requires Linux and the exact direct AD patch before launch',async t=>{
  const dir=await mkdtemp(path.join(os.tmpdir(),'abit-ad-preflight-'));t.after(()=>rm(dir,{recursive:true,force:true}));
  const plan=buildReleasePlan({adAuth:true},env),file=path.join(dir,'config.json');plan.meshConfig.settings.filesPath=path.join(dir,'server-files');plan.meshConfig.settings.abitAdLoginAttemptDatabase=path.join(dir,'gateway','auth.sqlite');await writeFile(file,JSON.stringify(plan.meshConfig));
  const options={configPath:file,platform:'linux',env:{},privacyCheck(){},adRuntimeVerifier:async()=>({ready:true,version:1}),adLoginBudgetVerifier:async databasePath=>{assert.equal(databasePath,path.join(dir,'gateway','auth.sqlite'));return {ready:true,version:1,attempts:2,windowMs:900000};},lookup(name){return name==='meshcentral'?{name,version:'1.3.2',filename:path.join(meshRoot,'package.json'),dependencies:{}}:{version:name==='ws'?'8.23.2':'1.4.5'};},securityVerifier:async()=>({...MESH_SECURITY_PATCH,state:'patched',sourceSha256:MESH_SECURITY_PATCH.patchedSha256}),adVerifier:async()=>({...MESH_AD_PATCH,state:'patched',sourceSha256:MESH_AD_PATCH.patchedSha256,userSha256:MESH_AD_PATCH.userPatchedSha256})};
  const checked=await preflightMesh(options);assert.equal(checked.adPatch.sourceSha256,MESH_AD_PATCH.patchedSha256);assert.equal(checked.adPatch.userSha256,MESH_AD_PATCH.userPatchedSha256);assert.deepEqual(checked.adRuntime,{ready:true,version:1});assert.equal(checked.oidcPatch,undefined);
  assert.deepEqual(checked.adLoginBudget,{ready:true,version:1,attempts:2,windowMs:900000});
  await assert.rejects(preflightMesh({...options,adLoginBudgetVerifier:async()=>({ready:true,version:1,attempts:4,windowMs:900000})}),e=>e.code==='AD_LOGIN_BUDGET_REQUIRED');
  await assert.rejects(preflightMesh({...options,adLoginBudgetVerifier:async()=>{throw new Error('private database unavailable');}}),e=>e.code==='AD_LOGIN_BUDGET_REQUIRED'&&!e.message.includes('private database unavailable'));
  let spawned=0;
  await assert.rejects(launchMesh(checked,{...options,spawnImpl(){spawned++;},adLoginBudgetVerifier:async()=>{throw new Error('lost durable account history');}}),e=>e.code==='AD_LOGIN_BUDGET_REQUIRED');
  assert.equal(spawned,0);
  await assert.rejects(preflightMesh({...options,adRuntimeVerifier:async()=>({ready:false,version:1})}),e=>e.code==='AD_RUNTIME_REQUIRED');
  await assert.rejects(preflightMesh({...options,adRuntimeVerifier:async()=>{throw new Error('unavailable private verifier');}}),e=>e.code==='AD_RUNTIME_REQUIRED'&&!e.message.includes('unavailable private verifier'));
  await assert.rejects(preflightMesh({...options,platform:'win32'}),e=>e.code==='AD_PLATFORM_REQUIRED');
  await assert.rejects(preflightMesh({...options,adVerifier:async()=>({...MESH_AD_PATCH,state:'patched',sourceSha256:MESH_OIDC_PATCH.patchedSha256})}),e=>e.code==='MESH_AD_PATCH_REQUIRED');
});
test('all AD native fixture tests preserve installed Mesh bytes',async()=>{assert.equal(sha(await readFile(path.join(meshRoot,'webserver.js'))),installedHash);assert.equal(sha(await readFile(path.join(meshRoot,'meshuser.js'))),installedUserHash);});

test('migration recovery verifies only the existing imran local password without changing identity or rights',async()=>{
  const f=nativeFixture(),password='synthetic-local-recovery-password',salt='synthetic-local-recovery-salt';
  const hash=await new Promise((resolve,reject)=>require(path.join(meshRoot,'pass.js')).hash(password,salt,(error,value)=>error?reject(error):resolve(value),0));
  const user={type:'user',_id:'user/console/imran',domain:'console',name:'imran',salt,hash,siteadmin:0,links:{'mesh/console/existing':{rights:131087}}};
  f.users[user._id]=user;f.parent.certificates={CommonName:'mcp.example.invalid'};
  f.domain.abitad_google_migration=true;f.domain.passwordrequirements={force2factor:true};
  const before=structuredClone(user);
  assert.equal((await f.login('imran',password)).userId,user._id);
  assert.equal((await f.login('IMRAN',password)).userId,user._id);
  assert.ok((await f.login('imran','incorrect-synthetic-password')).error);
  assert.equal(f.adapterCalls.length,0);assert.deepEqual(user,before);assert.equal(f.saved.length,0);
  for(const change of [
    ()=>{f.domain.abitad_google_migration=false;},
    ()=>{f.domain.passwordrequirements.force2factor=false;},
    ()=>{f.domain.passwordrequirements.skip2factor=['127.0.0.1'];},
    ()=>{f.parent.config.settings.no2factorauth=true;},
    ()=>{f.obj.args.nousers=true;},
    ()=>{f.parent.certificates.CommonName='localhost';},
    ()=>{user.siteadmin=32;},
    ()=>{delete user.hash;}
  ]){
    f.domain.abitad_google_migration=true;f.domain.passwordrequirements={force2factor:true};
    delete f.parent.config.settings.no2factorauth;f.obj.args.nousers=false;f.parent.certificates.CommonName='mcp.example.invalid';
    Object.assign(user,before);change();
    const denied=await f.login('imran',password);assert.ok(denied.error);assert.equal(denied.userId,undefined);
  }
  Object.assign(user,before);f.domain.passwordrequirements={force2factor:true};
  for(const name of ['abit-platform-bootstrap','user/console/imran','imran@abitcons.com','another-local']){
    assert.ok((await f.login(name,password)).error);
  }
  assert.equal(f.saved.length,0);assert.deepEqual(user,before);
});
test('native recovery retains pending MFA and requires a factor after setup without remembered or IP skips',()=>{
  const start=text.indexOf('    function checkUserOneTimePasswordSkip('),end=text.indexOf('    // Check the 2-step auth token',start);
  assert.ok(start>0&&end>start);
  const parent={config:{settings:{}},certificates:{CommonName:'mcp.example.invalid'}};
  const obj={parent,args:{}},domain={id:'console',auth:'abit-ad',abitad_google_migration:true,passwordrequirements:{force2factor:true,skip2factor:['127.0.0.1']}};
  const user={_id:'user/console/imran',domain:'console'},req={clientIp:'127.0.0.1',headers:{cookie:'twofactor=synthetic-remembered-cookie'}};
  const context=vm.createContext({parent,obj,require:()=>{throw new Error('Recovery must not enter the IP skip matcher');}});
  const checks=vm.runInContext(AD_IDENTITY_SOURCE+'\n'+text.slice(start,end)+';({skip:checkUserOneTimePasswordSkip,required:checkUserOneTimePasswordRequired})',context);
  assert.equal(checks.skip(domain,user,req,null),null);
  assert.equal(checks.required(domain,user,req,null),false);
  delete domain.passwordrequirements.skip2factor;
  assert.equal(obj.force2factorPending(domain,user,req),true);
  user.otpsecret='JBSWY3DPEHPK3PXP';
  assert.equal(checks.skip(domain,user,req,null),null);assert.equal(checks.required(domain,user,req,null),true);
  assert.equal(obj.force2factorPending(domain,user,req),false);
  assert.equal(checks.skip(domain,user,req,{tokenName:'existing-internal-token'}).twoFactorType,'tokenlogin');
  assert.equal(checks.required(domain,user,req,{tokenName:'existing-internal-token'}),false);
  const otp=s=>s.slice(s.indexOf('    function checkUserOneTimePassword(req,'),s.indexOf('    // Return a U2F hardware key challenge'));
  assert.equal(otp(text),otp(google.toString('utf8')));
  assert.equal(obj.force2factorPending(domain,{_id:'user/console/~ad:'+USER_SID,domain:'console'},req),false);
});

test('ERP pairing provisions a separate unprivileged native owner and never calls AD',async()=>{
  const {verifyPairingUser}=await import('../src/abit-erp-pairing.mjs');
  const email='operator@example.test';
  const f=nativeFixture(null,{authenticateErpPairing:async input=>{
    assert.equal(input.email,email);
    return verifyPairingUser({
      async passwordLogin(name,pwd){
        if(pwd!=='test-only')throw Error('denied');
        return {tokens:{},proof:{user:name,attended:true,created:'2026-12-30 01:02:03',expiresAt:Date.now()+5000}};
      },async revoke(){}
    },input.email,input.password);
  }});
  assert.ok((await f.login('erp-pair:'+email,'bad')).error);
  const login=await f.login('erp-pair:'+email,'test-only');
  assert.equal(login.error,null);
  assert.match(login.userId,/^user\/console\/~erp:[a-f0-9]{64}$/);
  const owner=f.users[login.userId];
  assert.equal(owner.email,email);
  assert.equal(owner.siteadmin,undefined);
  assert.equal(owner.links,undefined);
  assert.equal(f.adapterCalls.length,0);
  assert.equal((await f.login('erp-pair:'+email,'test-only')).userId,login.userId);
});
